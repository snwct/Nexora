// SPDX-License-Identifier: GPL-3.0-or-later

package edge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/budget"
	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/device"
	"github.com/nexora-net/nexora/internal/dns"
	"github.com/nexora-net/nexora/internal/engine"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/management"
	"github.com/nexora-net/nexora/internal/path"
	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/relay"
	"github.com/nexora-net/nexora/internal/remotemgmt"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
	"github.com/nexora-net/nexora/internal/sni"
	"github.com/nexora-net/nexora/internal/telemetry"
	"github.com/nexora-net/nexora/internal/transport/nativetcp"
	"github.com/nexora-net/nexora/internal/transport/nativeudp"
	"github.com/nexora-net/nexora/internal/transport/tcpfallback"
)

type edgeSocketKey struct {
	gatewayID string
	pathID    uint32
}

// EdgeDaemon orchestrates Edge sessions, WAN-bound UDP sockets, explicit TCP
// degraded fallback, Linux TUN/nftables integration, and the local management API.
type EdgeDaemon struct {
	mu       sync.RWMutex
	reloadMu sync.Mutex

	cfg        *config.Config
	configPath string
	startedAt  time.Time
	policyEng *policy.Engine
	devices   *device.Directory
	budgets   *budget.Manager
	telemetry *telemetry.Collector

	nodes          map[string]*engine.Node
	egressNodeMap  atomic.Pointer[map[uint32]*engine.Node]
	tunMap         atomic.Pointer[map[uint32]*linux.TUN]
	mgmtEndpoints  map[string]*remotemgmt.Endpoint
	sockets        map[edgeSocketKey]*nativeudp.Conn
	tcpPaths       map[edgeSocketKey]*nativetcp.PathConn
	tuns           map[uint32]*linux.TUN
	fallback       map[string]*tcpfallback.Carrier
	resolvedGWIPs  map[string][]netip.Addr
	localAddrMu    sync.Mutex
	localAddrCache map[uint64]netip.Addr
	localAddrAt    time.Time
	netPlan        *linux.NetPlan
	dnsFwd         *dns.Forwarder
	sniRouter      *sni.Router
	apiSrv         *management.Server
	txWake         chan struct{}
	nftMu          sync.Mutex
	nftPending     map[string]map[netip.Addr]uint32
	nftNotify      chan struct{}
	wg             sync.WaitGroup
}

func NewEdgeDaemon(cfg *config.Config) (*EdgeDaemon, error) {
	if cfg.Role != "edge" {
		return nil, errors.New("daemon: expected role=edge")
	}
	snap, err := cfg.TakeCompiledPolicy()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	bMgr := budget.NewManager(20_000_000)
	for _, w := range cfg.WANs {
		if w.Enabled {
			bMgr.SetWANBudget(w.ID, w.UplinkBps, w.DownlinkBps, now)
		}
	}
	for _, eg := range cfg.Egresses {
		bMgr.SetEgressBudget(eg.ID, eg.UplinkBps, eg.DownlinkBps, now)
	}
	d := &EdgeDaemon{
		cfg:           cfg,
		startedAt:     now,
		policyEng:     policy.NewEngine(snap, policy.NewDNSCache(8192)),
		devices:       device.NewDirectory(cfg.CompileDeviceSnapshot(), cfg.DeviceObserver.LeaseFiles),
		budgets:       bMgr,
		telemetry:     telemetry.NewCollector(),
		nodes:          make(map[string]*engine.Node),
		mgmtEndpoints:  make(map[string]*remotemgmt.Endpoint),
		sockets:        make(map[edgeSocketKey]*nativeudp.Conn),
		tcpPaths:       make(map[edgeSocketKey]*nativetcp.PathConn),
		tuns:           make(map[uint32]*linux.TUN),
		fallback:       make(map[string]*tcpfallback.Carrier),
		resolvedGWIPs:  make(map[string][]netip.Addr),
		localAddrCache: make(map[uint64]netip.Addr),
		txWake:         make(chan struct{}, 1),
		nftPending:     make(map[string]map[netip.Addr]uint32),
		nftNotify:      make(chan struct{}, 1),
	}
	d.updateDeviceExcludedIfaces(cfg)
	emptyEg := make(map[uint32]*engine.Node)
	d.egressNodeMap.Store(&emptyEg)
	emptyTun := make(map[uint32]*linux.TUN)
	d.tunMap.Store(&emptyTun)
	d.dnsFwd = dns.NewForwarder(d.buildDNSConfig(cfg))
	d.sniRouter = sni.NewRouter(d.buildSNIConfig(cfg))
	d.apiSrv = management.NewServer(cfg.Observability.ListenAddr, cfg.Observability.APIToken, d)
	return d, nil
}

func (d *EdgeDaemon) wanMarkLookup(wanID uint32) uint32 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.cfg.Platform.EnableLinuxNet {
		return 0
	}
	for _, w := range d.cfg.WANs {
		if w.ID == wanID && w.Enabled {
			return w.Mark
		}
	}
	return 0
}

func (d *EdgeDaemon) egressMarkLookup(egID uint32) uint32 {
	d.mu.RLock()
	cfg := d.cfg
	d.mu.RUnlock()
	if !cfg.Platform.EnableLinuxNet {
		return 0
	}
	return linux.EgressMark(cfg, egID)
}

func (d *EdgeDaemon) signalTxWake() {
	select {
	case d.txWake <- struct{}{}:
	default:
	}
}

func (d *EdgeDaemon) rebuildEgressNodeMapLocked() {
	m := make(map[uint32]*engine.Node, len(d.cfg.Egresses))
	for _, eg := range d.cfg.Egresses {
		if n := d.nodes[eg.GatewayID]; n != nil {
			m[eg.ID] = n
		}
	}
	d.egressNodeMap.Store(&m)
}

// egressLocalAddrLookup picks a local host IP inside identity.allowed_prefixes
// (and matching routed_prefix when IPv6) with a 30s TTL cache so DNS queries
// and SNI dials never execute per-request net.InterfaceAddrs() netlink dumps.
func (d *EdgeDaemon) egressLocalAddrLookup(egID uint32, isV6 bool) netip.Addr {
	key := (uint64(egID) << 1)
	if isV6 {
		key |= 1
	}
	now := time.Now()
	d.localAddrMu.Lock()
	if now.Sub(d.localAddrAt) < 30*time.Second {
		if a, ok := d.localAddrCache[key]; ok {
			d.localAddrMu.Unlock()
			return a
		}
	} else {
		clear(d.localAddrCache)
		d.localAddrAt = now
	}
	d.localAddrMu.Unlock()

	a := d.computeEgressLocalAddr(egID, isV6)
	d.localAddrMu.Lock()
	d.localAddrCache[key] = a
	if d.localAddrAt.IsZero() {
		d.localAddrAt = now
	}
	d.localAddrMu.Unlock()
	return a
}

func (d *EdgeDaemon) computeEgressLocalAddr(egID uint32, isV6 bool) netip.Addr {
	d.mu.RLock()
	cfg := d.cfg
	d.mu.RUnlock()

	var allowed []netip.Prefix
	for _, raw := range cfg.Identity.AllowedPrefixes {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Zone() == "" && p.Addr().Is6() == isV6 {
			allowed = append(allowed, p)
		}
	}
	if len(allowed) == 0 {
		return netip.Addr{}
	}

	var routedV6 []netip.Prefix
	if isV6 {
		for _, eg := range cfg.Egresses {
			if eg.ID == egID && eg.IPv6Mode == "routed_prefix" {
				for _, raw := range eg.IPv6Prefixes {
					if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Zone() == "" && p.Addr().Is6() {
						routedV6 = append(routedV6, p)
					}
				}
				break
			}
		}
	}

	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}
	}
	for _, ifa := range ifaces {
		var ip net.IP
		switch v := ifa.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		a = a.Unmap()
		if !a.IsValid() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.Is6() != isV6 {
			continue
		}
		inAllowed := false
		for _, p := range allowed {
			if p.Contains(a) {
				inAllowed = true
				break
			}
		}
		if !inAllowed {
			continue
		}
		if len(routedV6) > 0 {
			inRouted := false
			for _, p := range routedV6 {
				if p.Contains(a) {
					inRouted = true
					break
				}
			}
			if !inRouted {
				continue
			}
		}
		return a
	}
	return netip.Addr{}
}

func (d *EdgeDaemon) buildDNSConfig(cfg *config.Config) dns.ForwarderConfig {
	listenAddr := ""
	if cfg.DNS.Enabled {
		listenAddr = cfg.DNS.ListenAddr
	}
	directUps := cfg.DNS.DirectUpstreams
	if len(directUps) == 0 {
		directUps = cfg.DNS.Upstreams
	}
	remoteUps := cfg.DNS.RemoteUpstreams
	if len(remoteUps) == 0 {
		remoteUps = cfg.DNS.Upstreams
	}
	var allowSources []netip.Prefix
	if len(cfg.DNS.AllowSources) > 0 {
		allowSources = make([]netip.Prefix, 0, len(cfg.DNS.AllowSources)+2)
		allowSources = append(allowSources, netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"))
		for _, raw := range cfg.DNS.AllowSources {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Zone() == "" {
				allowSources = append(allowSources, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
			}
		}
	}
	var directMark uint32
	if cfg.Platform.EnableLinuxNet {
		directMark = linux.DirectMark(cfg)
	}
	return dns.ForwarderConfig{
		ListenAddr:             listenAddr,
		Protocol:               cfg.DNS.Protocol,
		AllowSources:           allowSources,
		DirectUpstreams:        directUps,
		RemoteUpstreams:        remoteUps,
		EgressUpstreams:        cfg.DNS.EgressUpstreams,
		BootstrapUpstreams:     cfg.DNS.BootstrapUpstreams,
		FilterAAAAOnV6Disabled: cfg.DNS.FilterAAAAOnV6Disabled,
		MinTTLSec:              cfg.DNS.MinTTLSec,
		MaxTTLSec:              cfg.DNS.MaxTTLSec,
		DirectMark:             directMark,
		EgressMarkFn:           d.egressMarkLookup,
		EgressLocalAddrFn:      d.egressLocalAddrLookup,
		WANMarkFn:              d.wanMarkLookup,
		Policy:                 d.policyEng,
		OnResolve: func(_ string, dec policy.Decision, ips []dns.AnswerIP) {
			d.syncDynamicNFTSet(dec, ips, true)
		},
	}
}

func (d *EdgeDaemon) buildSNIConfig(cfg *config.Config) sni.RouterConfig {
	var directMark uint32
	if cfg.Platform.EnableLinuxNet {
		directMark = linux.DirectMark(cfg)
	}
	return sni.RouterConfig{
		Enabled:           cfg.SNI.Enabled,
		Mode:              cfg.SNI.Mode,
		ListenAddr:        cfg.SNI.ListenAddr,
		DirectMark:        directMark,
		EgressMarkFn:      d.egressMarkLookup,
		EgressLocalAddrFn: d.egressLocalAddrLookup,
		WANMarkFn:         d.wanMarkLookup,
		Policy:            d.policyEng,
		OnSNIMatch: func(serverName string, dec policy.Decision, dstIP netip.Addr) {
			d.mu.RLock()
			ttl := d.cfg.SNI.CacheIPTTLSec
			d.mu.RUnlock()
			if ttl == 0 {
				ttl = 300
			}
			d.policyEng.DNS().Record(serverName, dstIP, netip.Addr{}, time.Duration(ttl)*time.Second, "sni", time.Now())
			// Async coalesced nft sync so TUN ObserveL3Packet never blocks on subprocess exec (H-6).
			d.syncDynamicNFTSet(dec, []dns.AnswerIP{{Addr: dstIP, TTL: ttl}}, false)
		},
	}
}

func resolveDynamicNFTSetNames(cfg *config.Config, dec policy.Decision) (setV4, setV6 string) {
	// Never pollute global destination-only nft sets with Tier 7 defaults or
	// source-scoped per-device rules (C-10).
	if dec.RuleID == "tier7-default" || dec.IsSrcScoped {
		return "", ""
	}
	switch dec.Action {
	case policy.ActionBlock:
		return "block_dyn_v4", "block_dyn_v6"
	case policy.ActionDirect:
		if dec.DirectWANID > 0 {
			for _, w := range cfg.WANs {
				if w.ID == dec.DirectWANID && w.Enabled && w.Mark != 0 {
					return fmt.Sprintf("direct_wan_%d_dyn_v4", w.ID), fmt.Sprintf("direct_wan_%d_dyn_v6", w.ID)
				}
			}
		}
		return "direct_dyn_v4", "direct_dyn_v6"
	case policy.ActionEgress:
		if dec.EgressID == 0 {
			return "", ""
		}
		setV4 = fmt.Sprintf("eg_%d_dyn_v4", dec.EgressID)
		for _, eg := range cfg.Egresses {
			if eg.ID == dec.EgressID && eg.IPv6Mode != "disabled" && eg.IPv6Mode != "" {
				setV6 = fmt.Sprintf("eg_%d_dyn_v6", dec.EgressID)
				break
			}
		}
		return setV4, setV6
	default:
		return "", ""
	}
}

func (d *EdgeDaemon) syncDynamicNFTSet(dec policy.Decision, ips []dns.AnswerIP, syncNow bool) {
	d.mu.RLock()
	cfg := d.cfg
	d.mu.RUnlock()
	if !cfg.Platform.EnableLinuxNet || len(ips) == 0 {
		return
	}
	setV4, setV6 := resolveDynamicNFTSetNames(cfg, dec)
	if setV4 == "" && setV6 == "" {
		return
	}

	var v4, v6 []netip.Addr
	var maxTTL uint32
	for _, it := range ips {
		if it.Addr.Zone() != "" {
			continue
		}
		a := it.Addr.Unmap()
		if !a.IsValid() {
			continue
		}
		if it.TTL > maxTTL {
			maxTTL = it.TTL
		}
		if a.Is6() {
			v6 = append(v6, a)
		} else {
			v4 = append(v4, a)
		}
	}
	if maxTTL == 0 {
		maxTTL = 120
	}

	if syncNow {
		table := cfg.Platform.NFTTable
		if !config.ValidNFTTable(table) {
			table = "nexora"
		}
		var batch []linux.DynamicSetUpdate
		if len(v4) > 0 && setV4 != "" {
			batch = append(batch, linux.DynamicSetUpdate{SetName: setV4, IPs: v4, TTLSec: maxTTL})
		}
		if len(v6) > 0 && setV6 != "" {
			batch = append(batch, linux.DynamicSetUpdate{SetName: setV6, IPs: v6, TTLSec: maxTTL})
		}
		if len(batch) > 0 {
			_ = linux.ApplyDynamicSetBatch(table, batch)
		}
		return
	}

	d.enqueueNFTBatch(setV4, v4, maxTTL)
	d.enqueueNFTBatch(setV6, v6, maxTTL)
}

func (d *EdgeDaemon) enqueueNFTBatch(setName string, ips []netip.Addr, ttlSec uint32) {
	if setName == "" || len(ips) == 0 {
		return
	}
	d.nftMu.Lock()
	m := d.nftPending[setName]
	if m == nil {
		m = make(map[netip.Addr]uint32, len(ips))
		d.nftPending[setName] = m
	}
	// Bound total pending elements to protect memory under extreme bursts.
	if len(m) < 4096 {
		for _, ip := range ips {
			if cur, ok := m[ip]; !ok || ttlSec > cur {
				m[ip] = ttlSec
			}
		}
	}
	d.nftMu.Unlock()
	select {
	case d.nftNotify <- struct{}{}:
	default:
	}
}

func (d *EdgeDaemon) runNFTSyncWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-d.nftNotify:
			// Brief coalescing window to merge concurrent SNI observations into one nft exec.
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Millisecond):
			}
			d.flushNFTPending()
		}
	}
}

func (d *EdgeDaemon) flushNFTPending() {
	d.nftMu.Lock()
	if len(d.nftPending) == 0 {
		d.nftMu.Unlock()
		return
	}
	pending := d.nftPending
	d.nftPending = make(map[string]map[netip.Addr]uint32)
	d.nftMu.Unlock()

	d.mu.RLock()
	cfg := d.cfg
	d.mu.RUnlock()
	if !cfg.Platform.EnableLinuxNet {
		return
	}
	table := cfg.Platform.NFTTable
	if !config.ValidNFTTable(table) {
		table = "nexora"
	}
	var updates []linux.DynamicSetUpdate
	for setName, byIP := range pending {
		byTTL := make(map[uint32][]netip.Addr)
		for ip, ttl := range byIP {
			byTTL[ttl] = append(byTTL[ttl], ip)
		}
		for ttl, list := range byTTL {
			updates = append(updates, linux.DynamicSetUpdate{
				SetName: setName,
				IPs:     list,
				TTLSec:  ttl,
			})
		}
	}
	if len(updates) > 0 {
		_ = linux.ApplyDynamicSetBatch(table, updates)
	}
}

// Run starts the management API, configures Linux TUN/netplan (if enabled),
// bootstraps Gateway sessions, and runs the data plane until ctx is canceled.
func (d *EdgeDaemon) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	d.mu.RLock()
	listenAddr := d.cfg.Observability.ListenAddr
	enableLinux := d.cfg.Platform.EnableLinuxNet
	gateways := append([]config.GatewayConfig(nil), d.cfg.Gateways...)
	d.mu.RUnlock()

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		log.Printf("nexora-edge management listening on http://%s", listenAddr)
		if err := d.apiSrv.Start(); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("nexora-edge management stopped: %v", err)
		}
	}()

	stopAll := func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer shutCancel()
		_ = d.apiSrv.Shutdown(shutCtx)
		d.closeAllSockets()
		// Close TUNs & rollback netplan BEFORE wg.Wait() so readTUNLoop unblocks cleanly (C-2).
		d.cleanupLinuxNetworking()
		d.wg.Wait()
	}

	if enableLinux {
		if err := d.setupLinuxNetworking(); err != nil {
			stopAll()
			return fmt.Errorf("linux network setup: %w", err)
		}
		defer d.cleanupLinuxNetworking()

		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.runNFTSyncWorker(ctx)
		}()
	}

	if d.dnsFwd != nil {
		if err := d.dnsFwd.Start(ctx); err != nil {
			stopAll()
			return fmt.Errorf("dns forwarder start: %w", err)
		}
		defer d.dnsFwd.Wait()
		if st := d.dnsFwd.Stats(); st.Enabled {
			log.Printf("nexora-edge DNS listening on %s (protocol=%s udp=%t tcp=%t)", st.ListenAddr, st.Protocol, st.ListenUDP, st.ListenTCP)
		}
	}
	if d.sniRouter != nil {
		if err := d.sniRouter.Start(ctx); err != nil {
			stopAll()
			return fmt.Errorf("sni router start: %w", err)
		}
		defer d.sniRouter.Wait()
	}

	if d.devices != nil {
		d.devices.Refresh(ctx)
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			tk := time.NewTicker(10 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tk.C:
					d.devices.Refresh(ctx)
				}
			}
		}()
	}

	for _, gw := range gateways {
		if !gw.Enabled {
			continue
		}
		gwID := gw.ID
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.runGatewaySessionLoop(ctx, gwID)
		}()
	}

	maintTick := time.NewTicker(25 * time.Millisecond)
	defer maintTick.Stop()
	pacingTimer := time.NewTimer(time.Hour)
	if !pacingTimer.Stop() {
		select {
		case <-pacingTimer.C:
		default:
		}
	}
	defer pacingTimer.Stop()
	pacingArmed := false
	armPacing := func(need bool) {
		if need && !pacingArmed {
			pacingTimer.Reset(1 * time.Millisecond)
			pacingArmed = true
		}
	}
	txBuf := make([]engine.OutboundDatagram, 0, 256)
	for {
		select {
		case <-ctx.Done():
			stopAll()
			return nil
		case <-d.txWake:
			var hasPending bool
			txBuf, hasPending = d.drainAllNodesTx(time.Now(), txBuf)
			armPacing(hasPending)
		case <-pacingTimer.C:
			pacingArmed = false
			var hasPending bool
			txBuf, hasPending = d.drainAllNodesTx(time.Now(), txBuf)
			armPacing(hasPending)
		case now := <-maintTick.C:
			var hasPending bool
			txBuf, hasPending = d.stepAllNodes(now, txBuf)
			armPacing(hasPending)
		}
	}
}

func (d *EdgeDaemon) setupLinuxNetworking() error {
	d.mu.Lock()
	cfg := d.cfg
	opened := make(map[uint32]*linux.TUN, len(cfg.Egresses))
	for _, eg := range cfg.Egresses {
		tun, err := linux.OpenTUN(eg.TUNName, int(eg.TUNMTU))
		if err != nil {
			for _, t := range opened {
				_ = t.Close()
			}
			d.mu.Unlock()
			return err
		}
		opened[eg.ID] = tun
	}
	plan := linux.BuildNetPlan(cfg)
	if err := linux.Apply(plan); err != nil {
		for _, t := range opened {
			_ = t.Close()
		}
		d.mu.Unlock()
		return err
	}
	d.tuns = opened
	d.netPlan = &plan
	tunSnap := make(map[uint32]*linux.TUN, len(opened))
	for k, v := range opened {
		tunSnap[k] = v
	}
	d.tunMap.Store(&tunSnap)
	d.mu.Unlock()

	for egID, tun := range opened {
		d.wg.Add(1)
		go func(id uint32, t *linux.TUN) {
			defer d.wg.Done()
			d.readTUNLoop(id, t)
		}(egID, tun)
	}
	return nil
}

func (d *EdgeDaemon) cleanupLinuxNetworking() {
	d.mu.Lock()
	plan := d.netPlan
	tuns := d.tuns
	d.tuns = make(map[uint32]*linux.TUN)
	d.netPlan = nil
	emptyTun := make(map[uint32]*linux.TUN)
	d.tunMap.Store(&emptyTun)
	d.mu.Unlock()

	for _, t := range tuns {
		_ = t.Close()
	}
	if plan != nil {
		_ = linux.Rollback(*plan)
	}
}

func (d *EdgeDaemon) updateDeviceExcludedIfaces(cfg *config.Config) {
	if d.devices == nil || cfg == nil {
		return
	}
	excl := make([]string, 0, len(cfg.WANs)+len(cfg.Egresses))
	for _, w := range cfg.WANs {
		if w.Interface != "" {
			excl = append(excl, w.Interface)
		}
	}
	for _, eg := range cfg.Egresses {
		if eg.TUNName != "" {
			excl = append(excl, eg.TUNName)
		}
	}
	d.devices.SetExcludedInterfaces(excl)
}

func isIPv6LinkLocalOrMulticast(pkt []byte) bool {
	if len(pkt) < 40 || (pkt[0]>>4) != 6 {
		return false
	}
	// Source fe80::/10 or destination ff00::/8 / fe80::/10 are local-link noise.
	if pkt[8] == 0xfe && (pkt[9]&0xc0) == 0x80 {
		return true
	}
	if pkt[24] == 0xff || (pkt[24] == 0xfe && (pkt[25]&0xc0) == 0x80) {
		return true
	}
	return false
}

func (d *EdgeDaemon) readTUNLoop(egressID uint32, tun *linux.TUN) {
	for {
		bp := engine.AcquirePacketBuf()
		buf := *bp
		n, err := tun.Read(buf[engine.PacketBufHeadroom : engine.PacketBufHeadroom+2048])
		if err != nil {
			engine.ReleasePacketBuf(bp)
			return
		}
		pkt := buf[engine.PacketBufHeadroom : engine.PacketBufHeadroom+n]
		if isIPv6LinkLocalOrMulticast(pkt) {
			engine.ReleasePacketBuf(bp)
			continue
		}
		now := time.Now()
		if d.sniRouter != nil {
			d.sniRouter.ObserveL3Packet(pkt, now)
		}
		var target *engine.Node
		if m := d.egressNodeMap.Load(); m != nil {
			target = (*m)[egressID]
		}
		if target != nil {
			_, _ = target.SubmitOwnedIPPacketForEgress(pkt, bp, egressID, now)
		} else {
			engine.ReleasePacketBuf(bp)
		}
	}
}

func (d *EdgeDaemon) runGatewaySessionLoop(ctx context.Context, gwID string) {
	backoff := time.Second
	var sessionEpoch uint32 = 1
	for {
		if ctx.Err() != nil {
			return
		}
		d.mu.RLock()
		var gw config.GatewayConfig
		found := false
		for _, cand := range d.cfg.Gateways {
			if cand.ID == gwID && cand.Enabled {
				gw = cand
				found = true
				break
			}
		}
		d.mu.RUnlock()
		if !found {
			return
		}
		connected, err := d.connectGateway(ctx, gw, sessionEpoch)
		if err != nil {
			d.telemetry.RecordEvent("warn", "session", fmt.Sprintf("gateway %s session ended: %v", gw.Name, err), time.Now())
		}
		if connected {
			backoff = time.Second
		}
		sessionEpoch++
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}
}

func (d *EdgeDaemon) connectGateway(ctx context.Context, gw config.GatewayConfig, sessionEpoch uint32) (bool, error) {
	d.mu.RLock()
	cfg := d.cfg
	d.mu.RUnlock()

	if len(gw.UDPEndpoints) == 0 {
		return false, errors.New("edge: gateway has no udp_endpoints configured")
	}
	var udpEPv4, udpEPv6 netip.AddrPort
	var resolvedIPs []netip.Addr
	for _, ep := range gw.UDPEndpoints {
		ap, rerr := d.resolveEndpoint(ctx, ep, gw.AddrFamily)
		if rerr != nil {
			continue
		}
		resolvedIPs = append(resolvedIPs, ap.Addr())
		if ap.Addr().Is6() {
			if !udpEPv6.IsValid() {
				udpEPv6 = ap
			}
		} else {
			if !udpEPv4.IsValid() {
				udpEPv4 = ap
			}
		}
	}
	remoteAP := udpEPv4
	if gw.AddrFamily == 6 && udpEPv6.IsValid() {
		remoteAP = udpEPv6
	} else if !remoteAP.IsValid() {
		remoteAP = udpEPv6
	}
	if !remoteAP.IsValid() {
		return false, fmt.Errorf("edge: unable to resolve any udp_endpoint for gateway %s", gw.ID)
	}

	bootAddr, err := d.resolveEndpoint(ctx, gw.BootstrapAddr, gw.AddrFamily)
	if err != nil {
		return false, fmt.Errorf("edge: resolve bootstrap_addr %q: %w", gw.BootstrapAddr, err)
	}
	resolvedIPs = append(resolvedIPs, bootAddr.Addr())

	// Store resolved Gateway IPs and insert into non-interval bypass_dyn_* sets (M-4).
	d.mu.Lock()
	d.resolvedGWIPs[gw.ID] = resolvedIPs
	d.mu.Unlock()
	if cfg.Platform.EnableLinuxNet {
		table := cfg.Platform.NFTTable
		if !config.ValidNFTTable(table) {
			table = "nexora"
		}
		var b4, b6 []netip.Addr
		for _, a := range resolvedIPs {
			a = a.Unmap()
			if !a.IsValid() || a.Zone() != "" {
				continue
			}
			if a.Is6() {
				b6 = append(b6, a)
			} else {
				b4 = append(b4, a)
			}
		}
		var batch []linux.DynamicSetUpdate
		if len(b4) > 0 {
			batch = append(batch, linux.DynamicSetUpdate{SetName: "bypass_dyn_v4", IPs: b4, TTLSec: 86400})
		}
		if len(b6) > 0 {
			batch = append(batch, linux.DynamicSetUpdate{SetName: "bypass_dyn_v6", IPs: b6, TTLSec: 86400})
		}
		if len(batch) > 0 {
			_ = linux.ApplyDynamicSetBatch(table, batch)
		}
	}
	cred, err := cfg.EdgeCredential()
	if err != nil {
		return false, err
	}

	dialer := &net.Dialer{
		Timeout: 8 * time.Second,
	}
	if cfg.Platform.EnableLinuxNet {
		dialer.Control = linux.DialControlWithMark(linux.DirectMark(cfg))
	}
	conn, err := dialer.DialContext(ctx, "tcp", bootAddr.String())
	if err != nil {
		return false, err
	}

	useNativeTCP := strings.EqualFold(strings.TrimSpace(gw.TransportMode), "tcp")
	supCaps := protocol.AllSupportedCapsV1
	optCaps := protocol.DefaultOptionalCaps
	if !gw.AllowTCPFallback || useNativeTCP {
		supCaps &^= protocol.CapTCPFallback
		optCaps &^= protocol.CapTCPFallback
	}

	var sid [16]byte
	_, _ = rand.Read(sid[:])
	boot, err := security.ClientBootstrap(conn, cred, sid, sessionEpoch, security.BootstrapConfig{
		LocalSupportedCaps: supCaps,
		LocalRequiredCaps:  protocol.DefaultRequiredCaps,
		LocalOptionalCaps:  optCaps,
		LocalBootEpoch:     uint64(d.startedAt.UnixNano()),
	})
	if err != nil {
		_ = conn.Close()
		return false, err
	}

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	rawParams, err := boot.Receiver.ReadOpen(boot.Reader)
	if err != nil {
		_ = conn.Close()
		return false, err
	}
	frames, err := protocol.DecodeFrames(rawParams)
	if err != nil || len(frames) == 0 || frames[0].Type != protocol.FrameSessionParameters {
		_ = conn.Close()
		return false, errors.New("edge: invalid SESSION_PARAMETERS from gateway")
	}
	params, err := protocol.DecodeSessionParameters(frames[0].Body)
	if err != nil {
		_ = conn.Close()
		return false, err
	}
	ackWire, _ := protocol.AppendFrame(nil, protocol.ControlAck{MsgIDs: []uint64{params.ControlMsgID}}.Encode())
	if err := boot.Sender.SealWrite(conn, ackWire); err != nil {
		_ = conn.Close()
		return false, err
	}
	_ = conn.SetDeadline(time.Time{})

	keepFallback := !useNativeTCP && gw.AllowTCPFallback && (boot.NegotiatedCaps&protocol.CapTCPFallback) != 0
	var fbCarrier *tcpfallback.Carrier
	if keepFallback {
		fbCarrier = tcpfallback.NewCarrier(conn, boot.Reader, boot.Sender, boot.Receiver)
	} else {
		// Bootstrap TCP is closed immediately; data paths run independently (§4.2).
		_ = conn.Close()
	}

	sess := session.New(session.Config{
		Bootstrap:     boot,
		RoleIsGateway: false,
		LocalBoot:     uint64(d.startedAt.UnixNano()),
		SuspendTTL:    time.Duration(cfg.Limits.SuspendTTLSec) * time.Second,
		MaxFlows:      cfg.Limits.MaxFlows,
		MaxPaths:      cfg.Limits.MaxPaths,
		Egresses:      params.Egresses,
	})
	sess.ApplyParameters(params)

	originEdgeID := cfg.DeviceObserver.OriginEdgeID
	if originEdgeID == "" {
		originEdgeID = cfg.Identity.KeyRef
	}
	node := engine.NewNode(engine.NodeConfig{
		Role:         engine.RoleEdge,
		LocalNodeID:  originEdgeID,
		Session:      sess,
		Policy:       d.policyEng,
		Devices:      d.devices,
		Budgets:      d.budgets,
		Recovery:        cfg.RecoveryPolicy(),
		ScheduleMode:    cfg.ScheduleMode(),
		PriorityPolicy:  cfg.PriorityPolicy(),
		WANWeights:      cfg.Scheduler.WANWeights,
		WANPriorities:   cfg.Scheduler.WANPriorities,
		OverflowUtilPct: cfg.Scheduler.OverflowUtilPct,
		Telemetry:       d.telemetry,
		OnTxReady:    d.signalTxWake,
	})

	mgmtEP := remotemgmt.NewEndpoint(sess, nil)
	node.SetMgmtFrameHandler(mgmtEP.HandleFrame)

	d.mu.Lock()
	d.nodes[gw.ID] = node
	d.mgmtEndpoints[gw.ID] = mgmtEP
	if fbCarrier != nil {
		d.fallback[gw.ID] = fbCarrier
	}
	d.rebuildEgressNodeMapLocked()
	d.mu.Unlock()
	defer func() {
		mgmtEP.Close()
		d.mu.Lock()
		if d.nodes[gw.ID] == node {
			delete(d.nodes, gw.ID)
			d.rebuildEgressNodeMapLocked()
		}
		if d.mgmtEndpoints[gw.ID] == mgmtEP {
			delete(d.mgmtEndpoints, gw.ID)
		}
		d.mu.Unlock()
	}()

	d.telemetry.RecordEvent("info", "session", fmt.Sprintf("session established with gateway %s (epoch=%d)", gw.Name, sessionEpoch), time.Now())

	var localWG sync.WaitGroup
	pathCtx, pathCancel := context.WithCancel(ctx)
	defer pathCancel()

	var openedKeys []edgeSocketKey
	var closeOnce sync.Once
	closeLocalResources := func() {
		closeOnce.Do(func() {
			if fbCarrier != nil {
				_ = fbCarrier.Close()
			}
			d.mu.Lock()
			if fbCarrier != nil && d.fallback[gw.ID] == fbCarrier {
				delete(d.fallback, gw.ID)
			}
			for _, k := range openedKeys {
				if c, ok := d.sockets[k]; ok {
					_ = c.Close()
					delete(d.sockets, k)
				}
				if tc, ok := d.tcpPaths[k]; ok {
					_ = tc.Close()
					delete(d.tcpPaths, k)
				}
			}
			d.mu.Unlock()
		})
	}
	defer closeLocalResources()

	type wanPathHandle struct {
		wan       config.WANConfig
		pathID    uint32
		epoch     uint32
		af        uint8
		remoteEP  netip.AddrPort
		uconn     *nativeudp.Conn
		tconn     *nativetcp.PathConn
		path      *path.Path
		failedAt  time.Time
		retryWait time.Duration
	}
	var wanHandles []*wanPathHandle

	attachTCPPath := func(wh *wanPathHandle) error {
		netw := "tcp4"
		if wh.af == 6 {
			netw = "tcp6"
		}
		dialCfg := nativetcp.DialConfig{
			Network:    netw,
			LocalAddr:  wh.wan.NormalizedLocalBindAddr(),
			RemoteAddr: bootAddr.String(),
		}
		if cfg.Platform.EnableLinuxNet {
			dialCfg.Device = wh.wan.Interface
			dialCfg.Mark = wh.wan.Mark
		}
		rawConn, err := nativetcp.Dial(pathCtx, dialCfg)
		if err != nil {
			return err
		}
		ke, secret := sess.CurrentKeyMaterial()
		att, err := security.ClientTCPAttach(rawConn, security.TCPAttachParams{
			SessionID:      sess.ID,
			SessionEpoch:   sess.Epoch,
			KeyEpoch:       ke,
			EpochSecret:    secret,
			PathID:         wh.pathID,
			PathEpoch:      wh.epoch,
			WANID:           wh.wan.ID,
			AddrFamily:      wh.af,
			Priority:        uint8(wh.wan.EffectivePriority()),
			DownlinkWeight:  wh.wan.EffectiveDownlinkWeight(),
			DownlinkCapKbps: wh.wan.DownlinkCapKbps(),
		}, time.Now)
		if err != nil {
			_ = rawConn.Close()
			return err
		}
		now := time.Now()
		np := path.NewPath(path.PathConfig{
			SessionID:    sess.ID,
			SessionEpoch: sess.Epoch,
			KeyEpoch:     ke,
			EpochSecret:  secret,
			ID:           wh.pathID,
			Epoch:        wh.epoch,
			WANID:        wh.wan.ID,
			WANName:      wh.wan.Name,
			AddrFamily:   wh.af,
			Carrier:      protocol.CarrierNativeTCP,
			Weight:       wh.wan.EffectiveUplinkWeight(),
			Priority:     wh.wan.EffectivePriority(),
			SoftCapBps:   wh.wan.UplinkBps,
			LocalAddr:    netip.AddrPort{},
			RemoteAddr:   bootAddr,
		})
		np.MarkVerified()
		_ = np.Transition(path.StateValidating, "", now)
		_ = np.Transition(path.StateWarmup, "", now)
		_ = np.Transition(path.StateActive, "", now)

		var pc *nativetcp.PathConn
		pc = nativetcp.NewPathConn(rawConn, att.Reader, att.Sender, att.Receiver, d.signalTxWake, func(_ error) {
			_ = np.Transition(path.StateFailed, "native_tcp_io_error", time.Now())
		})
		if err := node.AddPath(np, wh.wan.BottleneckGroup, wh.wan.Independent); err != nil {
			_ = pc.Close()
			return err
		}
		node.SetPathExternalMetrics(wh.pathID, func(now time.Time, wireBytes int) engine.ExternalPathMetrics {
			m := pc.Metrics(now, wireBytes)
			return engine.ExternalPathMetrics{
				SRTT:            m.SRTT,
				RTTVar:          m.RTTVar,
				MinRTT:          m.MinRTT,
				OneWayDelay:     m.OneWayDelay,
				DeliveryRateBps: m.DeliveryRateBps,
				PacingRateBps:   m.PacingRateBps,
				LossRate:        m.LossRate,
				CwndBytes:       m.CwndBytes,
				InFlightBytes:   m.InFlightBytes,
				CanSend:         m.CanSend,
			}
		}, pc.ObserveAppRTT)

		skey := edgeSocketKey{gatewayID: gw.ID, pathID: wh.pathID}
		d.mu.Lock()
		oldConn := d.tcpPaths[skey]
		d.tcpPaths[skey] = pc
		d.mu.Unlock()
		if oldConn != nil && oldConn != pc {
			_ = oldConn.Close()
		}
		wh.tconn = pc
		wh.path = np

		localWG.Add(1)
		go func(c *nativetcp.PathConn, p *path.Path) {
			defer localWG.Done()
			d.readNativeTCPLoop(pathCtx, gw.ID, node, p, c)
		}(pc, np)
		return nil
	}

	var pathID uint32 = 1
	for _, w := range cfg.WANs {
		if !w.Enabled {
			continue
		}
		pid := pathID
		pathID++
		if useNativeTCP {
			af := uint8(4)
			if bootAddr.Addr().Is6() {
				af = 6
			}
			skey := edgeSocketKey{gatewayID: gw.ID, pathID: pid}
			openedKeys = append(openedKeys, skey)
			wh := &wanPathHandle{
				wan:       w,
				pathID:    pid,
				epoch:     1,
				af:        af,
				remoteEP:  bootAddr,
				retryWait: 3 * time.Second,
			}
			wanHandles = append(wanHandles, wh)
			if err := attachTCPPath(wh); err != nil {
				d.telemetry.RecordEvent("warn", "path", fmt.Sprintf("wan %s native_tcp attach failed: %v", w.Name, err), time.Now())
			} else {
				d.telemetry.RecordEvent("info", "path", fmt.Sprintf("wan %s native_tcp path %d attached (epoch=1)", w.Name, pid), time.Now())
			}
			continue
		}

		// Select per-WAN family-matched Gateway UDP endpoint (M-13).
		wHasV4, wHasV6 := w.PrefersAddrFamilies()
		ep := remoteAP
		if wHasV6 && !wHasV4 && udpEPv6.IsValid() {
			ep = udpEPv6
		} else if wHasV4 && !wHasV6 && udpEPv4.IsValid() {
			ep = udpEPv4
		}
		af := uint8(4)
		netw := "udp4"
		if ep.Addr().Is6() {
			af = 6
			netw = "udp6"
		}
		sockCfg := nativeudp.SocketConfig{
			Network:      netw,
			LocalAddr:    w.NormalizedLocalBindAddr(),
			DontFragment: true,
			RecvBuffer:   2 * 1024 * 1024,
			SendBuffer:   2 * 1024 * 1024,
		}
		if cfg.Platform.EnableLinuxNet {
			sockCfg.Device = w.Interface
			sockCfg.Mark = w.Mark
		}
		uconn, err := nativeudp.Listen(pathCtx, sockCfg)
		if err != nil {
			d.telemetry.RecordEvent("warn", "path", fmt.Sprintf("wan %s socket bind failed: %v", w.Name, err), time.Now())
			continue
		}
		ke, secret := sess.CurrentKeyMaterial()
		p := path.NewPath(path.PathConfig{
			SessionID:    sess.ID,
			SessionEpoch: sess.Epoch,
			KeyEpoch:     ke,
			EpochSecret:  secret,
			ID:           pid,
			Epoch:        1,
			WANID:        w.ID,
			WANName:      w.Name,
			AddrFamily:   af,
			Carrier:      protocol.CarrierNativeUDP,
			Weight:       w.EffectiveUplinkWeight(),
			Priority:     w.EffectivePriority(),
			SoftCapBps:   w.UplinkBps,
			LocalAddr:    uconn.LocalAddrPort(),
			RemoteAddr:   ep,
		})
		p.MarkVerified()
		_ = node.AddPath(p, w.BottleneckGroup, w.Independent)

		skey := edgeSocketKey{gatewayID: gw.ID, pathID: pid}
		d.mu.Lock()
		d.sockets[skey] = uconn
		d.mu.Unlock()
		openedKeys = append(openedKeys, skey)

		wanHandles = append(wanHandles, &wanPathHandle{
			wan:       w,
			pathID:    pid,
			epoch:     1,
			af:        af,
			remoteEP:  ep,
			uconn:     uconn,
			path:      p,
			retryWait: 5 * time.Second,
		})

		d.sendInitialPathJoin(node, p, uconn, w.ID)

		localWG.Add(1)
		go func(c *nativeudp.Conn) {
			defer localWG.Done()
			d.readUDPLoop(pathCtx, gw.ID, node, c)
		}(uconn)
	}

	// Register explicit TCP degraded carrier path if negotiated (§17.2).
	if fbCarrier != nil {
		fbPathID := pathID
		ke, secret := sess.CurrentKeyMaterial()
		fbAF := uint8(4)
		if remoteAP.Addr().Is6() {
			fbAF = 6
		}
		fbPath := path.NewPath(path.PathConfig{
			SessionID:    sess.ID,
			SessionEpoch: sess.Epoch,
			KeyEpoch:     ke,
			EpochSecret:  secret,
			ID:           fbPathID,
			Epoch:        1,
			WANID:        0,
			WANName:      "tcp-degraded",
			AddrFamily:   fbAF,
			Carrier:      protocol.CarrierTCPDegraded,
			RemoteAddr:   remoteAP,
		})
		fbPath.MarkVerified()
		now := time.Now()
		_ = fbPath.Transition(path.StateValidating, "", now)
		_ = fbPath.Transition(path.StateWarmup, "", now)
		_ = fbPath.Transition(path.StateDegraded, "tcp_fallback_standby", now)
		_ = node.AddPath(fbPath, "", true)

		localWG.Add(1)
		go func() {
			defer localWG.Done()
			d.readFallbackLoop(pathCtx, gw.ID, node, fbPath, fbCarrier)
		}()
	}

	// Monitor session state so Edge automatically reconnects when Session transitions to CLOSED,
	// and automatically revives FAILED native UDP WAN paths with incremented PathEpoch so a
	// transient WAN/Wi-Fi hiccup never traps the session permanently on tcp-degraded.
	// Always close sockets & fbCarrier BEFORE localWG.Wait() to prevent shutdown deadlocks (C-3).
	watch := time.NewTicker(500 * time.Millisecond)
	defer watch.Stop()
	for {
		select {
		case <-pathCtx.Done():
			closeLocalResources()
			localWG.Wait()
			return true, nil
		case now := <-watch.C:
			if sess.State() == session.StateClosed {
				pathCancel()
				closeLocalResources()
				localWG.Wait()
				return true, errors.New("session closed")
			}
			for _, wh := range wanHandles {
				if useNativeTCP {
					needsReconnect := wh.path == nil || wh.path.State() == path.StateFailed || (wh.tconn != nil && (wh.tconn.Closed() || wh.tconn.NeedsRekey(now)))
					if !needsReconnect {
						wh.failedAt = time.Time{}
						wh.retryWait = 3 * time.Second
						continue
					}
					if wh.tconn != nil && !wh.tconn.Closed() && wh.tconn.NeedsRekey(now) {
						// Proactive seamless rekey before 30m/16GiB TCP record limit.
						wh.epoch++
						if err := attachTCPPath(wh); err != nil {
							d.telemetry.RecordEvent("warn", "path", fmt.Sprintf("rekey native_tcp path %d failed: %v", wh.pathID, err), now)
						} else {
							d.telemetry.RecordEvent("info", "path", fmt.Sprintf("rekeyed native_tcp path %d (wan=%s epoch=%d)", wh.pathID, wh.wan.Name, wh.epoch), now)
						}
						continue
					}
					if wh.failedAt.IsZero() {
						wh.failedAt = now
						continue
					}
					if now.Sub(wh.failedAt) < wh.retryWait {
						continue
					}
					wh.epoch++
					wh.failedAt = now
					if err := attachTCPPath(wh); err != nil {
						if wh.retryWait < 20*time.Second {
							wh.retryWait *= 2
						}
						d.telemetry.RecordEvent("warn", "path", fmt.Sprintf("reviving native_tcp path %d (wan=%s epoch=%d) failed: %v", wh.pathID, wh.wan.Name, wh.epoch, err), now)
					} else {
						wh.failedAt = time.Time{}
						wh.retryWait = 3 * time.Second
						d.telemetry.RecordEvent("info", "path", fmt.Sprintf("revived native_tcp path %d (wan=%s epoch=%d)", wh.pathID, wh.wan.Name, wh.epoch), now)
					}
					continue
				}
				st := wh.path.State()
				if st == path.StateActive || st == path.StateWarmup {
					wh.failedAt = time.Time{}
					wh.retryWait = 5 * time.Second
					continue
				}
				if st != path.StateFailed {
					continue
				}
				if wh.failedAt.IsZero() {
					wh.failedAt = now
					continue
				}
				if now.Sub(wh.failedAt) < wh.retryWait {
					continue
				}
				wh.epoch++
				ke, secret := sess.CurrentKeyMaterial()
				np := path.NewPath(path.PathConfig{
					SessionID:    sess.ID,
					SessionEpoch: sess.Epoch,
					KeyEpoch:     ke,
					EpochSecret:  secret,
					ID:           wh.pathID,
					Epoch:        wh.epoch,
					WANID:        wh.wan.ID,
					WANName:      wh.wan.Name,
					AddrFamily:   wh.af,
					Carrier:      protocol.CarrierNativeUDP,
					Weight:       wh.wan.EffectiveUplinkWeight(),
					Priority:     wh.wan.EffectivePriority(),
					SoftCapBps:   wh.wan.UplinkBps,
					LocalAddr:    wh.uconn.LocalAddrPort(),
					RemoteAddr:   wh.remoteEP,
				})
				np.MarkVerified()
				if err := node.AddPath(np, wh.wan.BottleneckGroup, wh.wan.Independent); err == nil {
					wh.path = np
					wh.failedAt = time.Time{}
					if wh.retryWait < 30*time.Second {
						wh.retryWait *= 2
					}
					d.sendInitialPathJoin(node, np, wh.uconn, wh.wan.ID)
					d.telemetry.RecordEvent("info", "path", fmt.Sprintf("reviving failed path %d (wan=%s epoch=%d)", wh.pathID, wh.wan.Name, wh.epoch), now)
				}
			}
		}
	}
}

func (d *EdgeDaemon) sendInitialPathJoin(node *engine.Node, p *path.Path, c *nativeudp.Conn, wanID uint32) {
	now := time.Now()
	ch, err := p.StartValidation(now)
	if err != nil {
		return
	}
	joinID := node.Session.Control.NextID()
	p.SetJoinMsgID(joinID)
	join := protocol.PathJoin{
		ControlMsgID: joinID,
		PathID:       p.ID,
		PathEpoch:    p.Epoch,
		WANID:        wanID,
		AddrFamily:   p.AddrFamily,
		MTUHint:      p.MTU.EffectiveOuterDatagram(),
		Carrier:      p.Carrier,
		Token:        node.Session.PathJoinToken(p.ID, p.Epoch),
	}
	if dg, ok := node.SealControlOnPath(p.ID, []protocol.Frame{join.Encode(), ch.Encode()}, protocol.OuterFlagProbe|protocol.OuterFlagControlPriority, p.Remote(), now); ok {
		_, _ = c.WriteTo(dg.Wire, dg.RemoteAddr)
	}
}

func (d *EdgeDaemon) readUDPLoop(ctx context.Context, gwID string, node *engine.Node, c *nativeudp.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	const rxBatchSize = 32
	slab := make([]byte, rxBatchSize*2048)
	var batch [rxBatchSize]nativeudp.BatchReadPacket
	for i := range batch {
		batch[i].Buf = slab[i*2048 : (i+1)*2048]
	}
	var res engine.InboundResult
	immOut := make([]engine.OutboundDatagram, 0, 16)
	for {
		cnt, err := c.ReadBatch(batch[:])
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		now := time.Now()
		immOut = immOut[:0]
		for i := 0; i < cnt; i++ {
			pkt := &batch[i]
			if pkt.N <= 0 {
				continue
			}
			node.HandleInboundDatagramInto(pkt.Addr, pkt.Buf[:pkt.N], now, &res)
			if len(res.DeliverIP) > 0 {
				d.deliverToTUNs(res.DeliverIP)
			}
			if len(res.ImmediateOut) > 0 {
				immOut = append(immOut, res.ImmediateOut...)
			}
		}
		if len(immOut) > 0 {
			d.sendDatagrams(gwID, immOut)
		}
	}
}

func (d *EdgeDaemon) readNativeTCPLoop(ctx context.Context, gwID string, node *engine.Node, p *path.Path, c *nativetcp.PathConn) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() {
		_ = p.Transition(path.StateFailed, "native_tcp_closed", time.Now())
		_ = c.Close()
		skey := edgeSocketKey{gatewayID: gwID, pathID: p.ID}
		d.mu.Lock()
		if d.tcpPaths[skey] == c {
			delete(d.tcpPaths, skey)
		}
		d.mu.Unlock()
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		plain, err := c.RecvFrames()
		if err != nil {
			return
		}
		res := node.HandleNativeTCPFrames(p.ID, plain, time.Now())
		d.deliverToTUNs(res.DeliverIP)
		d.sendDatagrams(gwID, res.ImmediateOut)
	}
}

func (d *EdgeDaemon) readFallbackLoop(ctx context.Context, gwID string, node *engine.Node, fbPath *path.Path, c *tcpfallback.Carrier) {
	defer func() {
		_ = fbPath.Transition(path.StateFailed, "tcp_fallback_closed", time.Now())
		_ = c.Close()
		d.mu.Lock()
		if d.fallback[gwID] == c {
			delete(d.fallback, gwID)
		}
		d.mu.Unlock()
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		plain, err := c.RecvFrames()
		if err != nil {
			return
		}
		res := node.HandleDegradedFrames(fbPath.ID, plain, time.Now())
		d.deliverToTUNs(res.DeliverIP)
		d.sendDatagrams(gwID, res.ImmediateOut)
	}
}

func (d *EdgeDaemon) drainAllNodesTx(now time.Time, txBuf []engine.OutboundDatagram) ([]engine.OutboundDatagram, bool) {
	d.mu.RLock()
	type entry struct {
		gwID string
		node *engine.Node
	}
	var listBuf [8]entry
	list := listBuf[:0]
	for id, n := range d.nodes {
		list = append(list, entry{gwID: id, node: n})
	}
	d.mu.RUnlock()

	hasPending := false
	for _, e := range list {
		txBuf = e.node.StepTransmitInto(txBuf, now, 256)
		d.sendDatagrams(e.gwID, txBuf)
		if len(txBuf) >= 256 {
			d.signalTxWake()
		} else if e.node.Queue.UsedBytes() > 0 {
			hasPending = true
		}
	}
	return txBuf, hasPending
}

func (d *EdgeDaemon) stepAllNodes(now time.Time, txBuf []engine.OutboundDatagram) ([]engine.OutboundDatagram, bool) {
	d.mu.RLock()
	type entry struct {
		gwID string
		node *engine.Node
	}
	var listBuf [8]entry
	list := listBuf[:0]
	for id, n := range d.nodes {
		list = append(list, entry{gwID: id, node: n})
	}
	d.mu.RUnlock()

	hasPending := false
	for _, e := range list {
		txBuf = e.node.StepTransmitInto(txBuf, now, 256)
		d.sendDatagrams(e.gwID, txBuf)
		if len(txBuf) >= 256 {
			d.signalTxWake()
		} else if e.node.Queue.UsedBytes() > 0 {
			hasPending = true
		}
		expired := e.node.TickMaintenance(now)
		d.deliverToTUNs(expired)
	}
	return txBuf, hasPending
}

func (d *EdgeDaemon) sendDatagrams(gwID string, dgrams []engine.OutboundDatagram) {
	if len(dgrams) == 0 {
		return
	}
	var lastPathID uint32
	var lastConn *nativeudp.Conn
	var batchBuf [64]nativeudp.BatchDatagram
	batch := batchBuf[:0]
	flushBatch := func() {
		if len(batch) > 0 && lastConn != nil {
			lastConn.WriteBatch(batch)
			batch = batch[:0]
		}
	}
	for i := range dgrams {
		dg := &dgrams[i]
		if dg.Carrier == protocol.CarrierNativeTCP {
			flushBatch()
			d.mu.RLock()
			tc := d.tcpPaths[edgeSocketKey{gatewayID: gwID, pathID: dg.PathID}]
			d.mu.RUnlock()
			if tc != nil {
				bp := dg.PoolBuf
				dg.PoolBuf = nil
				var rel func()
				if bp != nil {
					rel = func() { engine.ReleasePacketBuf(bp) }
				}
				tc.Enqueue(dg.Wire, rel)
			}
			continue
		}
		if dg.Carrier == protocol.CarrierTCPDegraded {
			flushBatch()
			d.mu.RLock()
			fb := d.fallback[gwID]
			node := d.nodes[gwID]
			d.mu.RUnlock()
			if fb != nil {
				if err := fb.SendFrames(dg.Wire); err != nil {
					_ = fb.Close()
					d.mu.Lock()
					if d.fallback[gwID] == fb {
						delete(d.fallback, gwID)
					}
					d.mu.Unlock()
					if node != nil {
						if p, ok := node.Paths.Get(dg.PathID); ok {
							_ = p.Transition(path.StateFailed, "tcp_fallback_send_error", time.Now())
						}
					}
				}
			}
			continue
		}
		if dg.PathID != lastPathID || lastConn == nil {
			flushBatch()
			d.mu.RLock()
			lastConn = d.sockets[edgeSocketKey{gatewayID: gwID, pathID: dg.PathID}]
			d.mu.RUnlock()
			lastPathID = dg.PathID
		}
		if lastConn != nil {
			batch = append(batch, nativeudp.BatchDatagram{Data: dg.Wire, Addr: dg.RemoteAddr})
			if len(batch) == len(batchBuf) {
				flushBatch()
			}
		}
	}
	flushBatch()
	for i := range dgrams {
		dgrams[i].Release()
	}
}

func (d *EdgeDaemon) deliverToTUNs(pkts []engine.DeliveredPacket) {
	if len(pkts) == 0 {
		return
	}
	tuns := d.tunMap.Load()
	for i := range pkts {
		dp := &pkts[i]
		if dp.EgressID != 0 && tuns != nil {
			if tun := (*tuns)[dp.EgressID]; tun != nil {
				_, _ = tun.Write(dp.Data)
			}
		}
		dp.Release()
	}
}

func (d *EdgeDaemon) closeAllSockets() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, ep := range d.mgmtEndpoints {
		ep.Close()
		delete(d.mgmtEndpoints, k)
	}
	for k, c := range d.sockets {
		_ = c.Close()
		delete(d.sockets, k)
	}
	for k, tc := range d.tcpPaths {
		_ = tc.Close()
		delete(d.tcpPaths, k)
	}
	for k, fb := range d.fallback {
		_ = fb.Close()
		delete(d.fallback, k)
	}
}

// --- management.Provider implementation ---

func (d *EdgeDaemon) Status() management.StatusPayload {
	d.mu.RLock()
	cfg := d.cfg
	nodes := make([]*engine.Node, 0, len(d.nodes))
	for _, n := range d.nodes {
		nodes = append(nodes, n)
	}
	d.mu.RUnlock()

	now := time.Now()
	st := management.StatusPayload{
		Role:          "edge",
		UptimeSeconds: int64(now.Sub(d.startedAt).Seconds()),
		ConfigVersion: cfg.Version,
		Counters:      d.telemetry.SnapshotCounters(),
		Budgets:       d.budgets.Snapshot(),
		MemoryWarnCap: cfg.Limits.MemoryWarnBytes,
	}
	if d.dnsFwd != nil {
		st.DNS = d.dnsFwd.Stats()
	}
	if d.sniRouter != nil {
		st.SNI = d.sniRouter.Stats()
	}
	var waitSum float64
	var waitNodes int
	for _, n := range nodes {
		ke, _ := n.Session.CurrentKeyMaterial()
		st.Sessions = append(st.Sessions, management.SessionStatus{
			SessionTag:     hex.EncodeToString(n.Session.Tag[:]),
			SessionEpoch:   n.Session.Epoch,
			State:          n.Session.State().String(),
			NetworkDomain:  n.Session.NetworkDomain,
			KeyEpoch:       ke,
			KeyRef:         n.Session.Credential.KeyRef,
			ActiveFlows:    n.Flows.ActiveCount(),
			MaxFlows:       n.Session.MaxFlows(),
			ActivePaths:    len(n.Paths.List()),
			MaxPaths:       n.Session.MaxPaths(),
			TUNMTU:         n.Session.TUNMTU(),
			PendingControl: n.Session.Control.PendingCount(),
		})
		st.Paths = append(st.Paths, n.PathSnapshots(now)...)
		rs := n.Reorder.Stats()
		st.Reorder.UsedBytes += rs.UsedBytes
		st.Reorder.MaxBytes += rs.MaxBytes
		st.Reorder.DuplicatesDrop += rs.DuplicatesDrop
		st.Reorder.GapsSkipped += rs.GapsSkipped
		st.Reorder.LateDelivered += rs.LateDelivered
		st.Reorder.QueueDrops += rs.QueueDrops
		if rs.AvgWaitMs > 0 {
			waitSum += rs.AvgWaitMs
			waitNodes++
		}
		ra := n.Reasm.Stats()
		st.Reassembly.UsedBytes += ra.UsedBytes
		st.Reassembly.ActiveEntries += ra.ActiveEntries
		st.Reassembly.Completed += ra.Completed
		st.Reassembly.DropsMemory += ra.DropsMemory
		st.Reassembly.DropsTimeout += ra.DropsTimeout
		st.Reassembly.DropsInvalid += ra.DropsInvalid
		rc := n.Recovery.Stats()
		st.Recovery.UsedBytes += rc.UsedBytes
		st.Recovery.Pending += rc.Pending
		st.Recovery.RepairBytes += rc.RepairBytes
		st.Recovery.DupBytes += rc.DupBytes
		st.Recovery.Abandoned += rc.Abandoned
	}
	if waitNodes > 0 {
		st.Reorder.AvgWaitMs = waitSum / float64(waitNodes)
	}
	return st
}

func (d *EdgeDaemon) Paths() []telemetry.PathMetricSnapshot {
	return d.Status().Paths
}

func (d *EdgeDaemon) Flows(limit int) []flow.FlowSummary {
	if limit <= 0 {
		limit = 128
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []flow.FlowSummary
	for _, n := range d.nodes {
		out = append(out, n.Flows.SnapshotSummaries(limit-len(out))...)
		if len(out) >= limit {
			return out[:limit]
		}
	}
	return out
}

func (d *EdgeDaemon) Rules() []management.RuleStatus {
	snap := d.policyEng.Current()
	if snap == nil {
		return nil
	}
	out := make([]management.RuleStatus, 0, len(snap.Rules))
	for _, r := range snap.Rules {
		cls := ""
		if r.HasClass {
			cls = r.Class.String()
		}
		out = append(out, management.RuleStatus{
			ID:          r.ID,
			Tier:        r.Tier,
			Priority:    r.Priority,
			Action:      string(r.Action),
			EgressID:    r.EgressID,
			EgressGroup: r.EgressGroup,
			DirectWANID: r.DirectWANID,
			Domains:     r.Domains,
			SNIs:        r.SNIs,
			Class:       cls,
			Hits:        r.Hits(),
		})
	}
	return out
}

func (d *EdgeDaemon) Devices() []device.StatusEntry {
	if d.devices == nil {
		return nil
	}
	return d.devices.Status()
}

func (d *EdgeDaemon) Relays() []relay.TargetStatus { return nil }

func (d *EdgeDaemon) CloseFlows(flowID uint64, originEdgeID, deviceID string) int {
	d.mu.RLock()
	nodes := make([]*engine.Node, 0, len(d.nodes))
	for _, n := range d.nodes {
		nodes = append(nodes, n)
	}
	d.mu.RUnlock()
	now := time.Now()
	closed := 0
	for _, n := range nodes {
		if flowID != 0 {
			if n.CloseFlow(flowID, 2, now) {
				closed++
			}
		} else {
			closed += len(n.CloseFlowsByDevice(originEdgeID, deviceID, now))
		}
	}
	return closed
}

func (d *EdgeDaemon) History() []telemetry.TimeSeriesPoint { return d.telemetry.History() }
func (d *EdgeDaemon) Events() []telemetry.Event            { return d.telemetry.Events() }

func (d *EdgeDaemon) RedactedConfig() *config.Config {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.cfg.RedactedCopy()
}

func (d *EdgeDaemon) ParseCandidateConfig(raw []byte) (*config.Config, error) {
	d.mu.RLock()
	base := d.cfg
	d.mu.RUnlock()
	return config.ParseWithBaseline(raw, base)
}

func (d *EdgeDaemon) ValidateReload(newCfg *config.Config) config.ReloadDiff {
	d.mu.RLock()
	oldCfg := d.cfg
	d.mu.RUnlock()
	return config.Diff(oldCfg, newCfg)
}

func (d *EdgeDaemon) ApplyReload(newCfg *config.Config) (config.ReloadDiff, error) {
	if err := newCfg.Validate(); err != nil {
		return config.ReloadDiff{Valid: false}, err
	}
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()

	d.mu.RLock()
	oldCfg := d.cfg
	d.mu.RUnlock()

	diff := config.Diff(oldCfg, newCfg)
	if !diff.Valid {
		return diff, errors.New("reload rejected: invalid transition")
	}
	newSnap, err := newCfg.TakeCompiledPolicy()
	if err != nil {
		return diff, err
	}

	now := time.Now()
	enableLinux := newCfg.Platform.EnableLinuxNet
	var newRuleset string
	if enableLinux && !diff.RequiresDaemonRestart {
		// Validate & apply nftables BEFORE committing userspace state so kernel
		// and userspace never diverge on a failed nftables transaction (H-7, H-11).
		newPlan := linux.BuildNetPlan(newCfg)
		if err := linux.ApplyNFTRuleset(newPlan.NFTRuleset); err != nil {
			return diff, fmt.Errorf("live nftables reload failed: %w", err)
		}
		newRuleset = newPlan.NFTRuleset
	}

	if d.dnsFwd != nil {
		if err := d.dnsFwd.Reconfigure(d.buildDNSConfig(newCfg)); err != nil {
			return diff, fmt.Errorf("edge dns reconfigure failed: %w", err)
		}
	}

	d.mu.Lock()
	d.policyEng.Swap(newSnap)
	for _, w := range newCfg.WANs {
		if w.Enabled {
			d.budgets.SetWANBudget(w.ID, w.UplinkBps, w.DownlinkBps, now)
		}
	}
	for _, eg := range newCfg.Egresses {
		d.budgets.SetEgressBudget(eg.ID, eg.UplinkBps, eg.DownlinkBps, now)
	}
	recPol := newCfg.RecoveryPolicy()
	schedMode := newCfg.ScheduleMode()
	prioPolicy := newCfg.PriorityPolicy()
	wanWeightByID := make(map[uint32]uint32, len(newCfg.WANs))
	wanPrioByID := make(map[uint32]uint32, len(newCfg.WANs))
	wanCapByID := make(map[uint32]uint64, len(newCfg.WANs))
	for _, w := range newCfg.WANs {
		if w.Enabled {
			wanWeightByID[w.ID] = w.EffectiveUplinkWeight()
			wanPrioByID[w.ID] = w.EffectivePriority()
			wanCapByID[w.ID] = w.UplinkBps
		}
	}
	for _, n := range d.nodes {
		n.Recovery.UpdatePolicy(recPol)
		n.SetScheduleConfig(schedMode, newCfg.Scheduler.WANWeights)
		n.SetPriorityConfig(prioPolicy, newCfg.Scheduler.WANPriorities, newCfg.Scheduler.OverflowUtilPct)
		for _, p := range n.Paths.List() {
			if wt, ok := wanWeightByID[p.WANID]; ok {
				p.SetWeight(wt)
			}
			if pr, ok := wanPrioByID[p.WANID]; ok {
				p.SetPriority(pr)
			}
			if cp, ok := wanCapByID[p.WANID]; ok {
				p.SetSoftCapBps(cp)
			}
		}
	}
	d.cfg = newCfg
	d.rebuildEgressNodeMapLocked()
	d.localAddrMu.Lock()
	d.localAddrAt = time.Time{}
	d.localAddrMu.Unlock()
	if newRuleset != "" && d.netPlan != nil {
		// Preserve original RollbackArgv/Rollback for TUN & ip rules created at startup (H-7).
		d.netPlan.NFTRuleset = newRuleset
	}
	gwIPs := make([]netip.Addr, 0)
	for _, list := range d.resolvedGWIPs {
		gwIPs = append(gwIPs, list...)
	}
	d.mu.Unlock()

	if d.devices != nil {
		d.devices.Swap(newCfg.CompileDeviceSnapshot())
		d.updateDeviceExcludedIfaces(newCfg)
	}
	if d.sniRouter != nil {
		d.sniRouter.UpdateConfig(d.buildSNIConfig(newCfg))
	}
	d.mu.RLock()
	cfgPath := d.configPath
	d.mu.RUnlock()
	if cfgPath != "" && !strings.HasPrefix(cfgPath, "/var/run/") {
		if err := config.SaveFileAtomic(cfgPath, newCfg); err != nil {
			log.Printf("nexora-edge persist config %s warning: %v", cfgPath, err)
		}
	}

	// Re-seed dynamic nftables sets from live DNSCache + DDNS Gateway IPs after atomic table rebuild (H-7).
	if newRuleset != "" {
		table := newCfg.Platform.NFTTable
		if !config.ValidNFTTable(table) {
			table = "nexora"
		}
		var batch []linux.DynamicSetUpdate
		var b4, b6 []netip.Addr
		for _, a := range gwIPs {
			a = a.Unmap()
			if !a.IsValid() || a.Zone() != "" {
				continue
			}
			if a.Is6() {
				b6 = append(b6, a)
			} else {
				b4 = append(b4, a)
			}
		}
		if len(b4) > 0 {
			batch = append(batch, linux.DynamicSetUpdate{SetName: "bypass_dyn_v4", IPs: b4, TTLSec: 86400})
		}
		if len(b6) > 0 {
			batch = append(batch, linux.DynamicSetUpdate{SetName: "bypass_dyn_v6", IPs: b6, TTLSec: 86400})
		}
		for _, entry := range d.policyEng.DNS().Snapshot(now) {
			if entry.ClientIP.IsValid() {
				// Client-scoped DNS mappings are kept per-client in DNSCache without polluting global sets.
				continue
			}
			dec := d.policyEng.EvaluateDomain(entry.Domain, netip.Addr{}, now)
			setV4, setV6 := resolveDynamicNFTSetNames(newCfg, dec)
			ttl := uint32(entry.Remaining / time.Second)
			if ttl == 0 {
				ttl = 1
			}
			if entry.IP.Is6() && setV6 != "" {
				batch = append(batch, linux.DynamicSetUpdate{SetName: setV6, IPs: []netip.Addr{entry.IP}, TTLSec: ttl})
			} else if entry.IP.Is4() && setV4 != "" {
				batch = append(batch, linux.DynamicSetUpdate{SetName: setV4, IPs: []netip.Addr{entry.IP}, TTLSec: ttl})
			}
		}
		if len(batch) > 0 {
			_ = linux.ApplyDynamicSetBatch(table, batch)
		}
	}

	d.telemetry.RecordEvent("info", "policy", fmt.Sprintf("hot-reloaded config v%d (domains=%v)", newCfg.Version, diff.ChangedDomains), now)
	return diff, nil
}

func (d *EdgeDaemon) resolveEndpoint(ctx context.Context, raw string, addrFamily uint8) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(raw); err == nil && ap.Addr().Zone() == "" {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	d.mu.RLock()
	hasBootstrap := len(d.cfg.DNS.BootstrapUpstreams) > 0
	d.mu.RUnlock()
	if d.dnsFwd != nil {
		ips, berr := d.dnsFwd.ResolveBootstrap(ctx, host)
		if berr == nil && len(ips) > 0 {
			for _, ip := range ips {
				if (addrFamily == 6 && ip.Is6()) || (addrFamily != 6 && ip.Is4()) {
					return netip.AddrPortFrom(ip, uint16(port)), nil
				}
			}
			return netip.AddrPortFrom(ips[0], uint16(port)), nil
		}
		if hasBootstrap {
			// Do not fall back to unmarked OS resolver when explicit BootstrapUpstreams are configured (M-13).
			return netip.AddrPort{}, fmt.Errorf("bootstrap resolve %q: %w", host, berr)
		}
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve %q: %w", host, err)
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		if (addrFamily == 6 && ip.Is6()) || (addrFamily != 6 && ip.Is4()) {
			return netip.AddrPortFrom(ip, uint16(port)), nil
		}
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

func (d *EdgeDaemon) InjectDNS(domain string, ip netip.Addr, ttlSec uint32) (policy.Decision, error) {
	if d.dnsFwd == nil {
		return policy.Decision{}, errors.New("dns forwarder unavailable")
	}
	return d.dnsFwd.InjectManual(domain, ip, ttlSec), nil
}

func (d *EdgeDaemon) DrainPath(sessionTag string, pathID uint32) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	now := time.Now()
	for _, n := range d.nodes {
		if sessionTag != "" && hex.EncodeToString(n.Session.Tag[:]) != sessionTag {
			continue
		}
		if p, ok := n.Paths.Get(pathID); ok {
			if err := p.Transition(path.StateDraining, "admin_drain", now); err != nil {
				return err
			}
			cid := n.Session.Control.NextID()
			n.Session.Control.Enqueue(cid, protocol.PathRetire{
				ControlMsgID: cid,
				PathID:       p.ID,
				PathEpoch:    p.Epoch,
				ReasonCode:   1,
			}.Encode(), now)
			d.telemetry.RecordEvent("info", "path", fmt.Sprintf("path %d placed into DRAINING", pathID), now)
			return nil
		}
	}
	return path.ErrPathNotFound
}

func (d *EdgeDaemon) TriggerRekey() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var errs []error
	for _, n := range d.nodes {
		if _, err := n.Session.InitiateKeyUpdate(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (d *EdgeDaemon) ExportDiagnostics() ([]byte, error) {
	return d.telemetry.ExportDiagnostics(map[string]any{
		"status": d.Status(),
		"rules":  d.Rules(),
		"config": d.RedactedConfig(),
	})
}
