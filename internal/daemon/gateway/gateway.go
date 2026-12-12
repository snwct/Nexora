// SPDX-License-Identifier: GPL-3.0-or-later

package gateway

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sort"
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
	"github.com/nexora-net/nexora/internal/mihomo"
	"github.com/nexora-net/nexora/internal/path"
	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/relay"
	"github.com/nexora-net/nexora/internal/remotemgmt"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
	"github.com/nexora-net/nexora/internal/telemetry"
	"github.com/nexora-net/nexora/internal/transport/nativetcp"
	"github.com/nexora-net/nexora/internal/transport/nativeudp"
	"github.com/nexora-net/nexora/internal/transport/tcpfallback"
)

const (
	maxConcurrentBootstraps = 64
	maxPathJoinPerSecond    = 32
	maxPreAuthJoinPerIPSec  = 16
)

type sessionKey struct {
	tag   [8]byte
	epoch uint32
}

type gatewayTCPKey struct {
	sk     sessionKey
	pathID uint32
}

type peerEpochKey struct {
	edgeID [16]byte
	domain uint32
}

type peerEpochState struct {
	bootEpoch    uint64
	sessionEpoch uint32
}

type ipRateEntry struct {
	win time.Time
	cnt int
}

type downlinkRoute struct {
	prefix netip.Prefix
	node   *engine.Node
}

// GatewayDaemon listens for authenticated Edge TCP bootstraps, terminates
// multi-path UDP sessions and optional degraded TCP carriers, enforces the
// Gateway RX/TX budget matrix, and forwards verified packets to per-egress TUNs.
type GatewayDaemon struct {
	mu       sync.RWMutex
	reloadMu sync.Mutex

	cfg          *config.Config
	configPath   string
	startedAt    time.Time
	matcher      security.PeerMatcher
	replayCache  *security.HelloReplayCache
	bootSlots    chan struct{}
	budgets      *budget.Manager
	matrix       budget.GatewayMatrix
	telemetry    *telemetry.Collector

	nodes              map[sessionKey]*engine.Node
	downlinkIdx        atomic.Pointer[[]downlinkRoute]
	tunMap             atomic.Pointer[map[uint32]*linux.TUN]
	fallbacks          map[sessionKey]*tcpfallback.Carrier
	tcpPaths           map[gatewayTCPKey]*nativetcp.PathConn
	mgmtEndpoints      map[sessionKey]*remotemgmt.Endpoint
	peerEpochs         map[peerEpochKey]peerEpochState // monotonic SessionEpoch guard per (Edge, Domain, BootEpoch)
	joinRateWin        time.Time
	joinRateCnt        int
	preAuthJoinIP      map[netip.Addr]ipRateEntry
	udpConn            *nativeudp.Conn
	tuns               map[uint32]*linux.TUN
	netPlan            *linux.NetPlan
	dnsFwd             *dns.Forwarder
	relayRouter        *relay.Router
	mihomoEng          *mihomo.Engine
	mihomoCancel       context.CancelFunc
	relayNodes         map[string]*engine.Node
	relayMgmtEndpoints map[string]*remotemgmt.Endpoint
	relaySockets       map[relaySocketKey]*nativeudp.Conn
	relayFallbacks     map[string]*tcpfallback.Carrier
	relayCancels       map[string]context.CancelFunc
	relayRunCtx        context.Context
	txWake             chan struct{}
	apiSrv             *management.Server
	leaseV             uint64
	wg                 sync.WaitGroup
}

func NewGatewayDaemon(cfg *config.Config) (*GatewayDaemon, error) {
	if cfg.Role != "gateway" {
		return nil, errors.New("daemon: expected role=gateway")
	}
	creds, err := cfg.GatewayCredentials()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	matrix := budget.GatewayMatrix{
		Mode:          budget.MeteringMode(cfg.GatewayBudget.MeteringMode),
		RxCapBps:      cfg.GatewayBudget.RxCapBps,
		TxCapBps:      cfg.GatewayBudget.TxCapBps,
		CombinedBps:   cfg.GatewayBudget.CombinedBps,
		ReservedBps:   cfg.GatewayBudget.ReservedBps,
		AlphaUplink:   cfg.GatewayBudget.AlphaUplink,
		AlphaDownlink: cfg.GatewayBudget.AlphaDownlink,
	}
	bMgr := budget.NewManager(20_000_000)
	safeUp, safeDown := matrix.ComputeSafeRates()
	for _, eg := range cfg.Egresses {
		up, down := eg.UplinkBps, eg.DownlinkBps
		if safeUp > 0 && (up == 0 || up > safeUp) {
			up = safeUp
		}
		if safeDown > 0 && (down == 0 || down > safeDown) {
			down = safeDown
		}
		bMgr.SetEgressBudget(eg.ID, up, down, now)
	}
	mihomoEng, err := cfg.TakeCompiledMihomo()
	if err != nil {
		return nil, err
	}
	g := &GatewayDaemon{
		cfg:            cfg,
		startedAt:      now,
		matcher:        security.NewPeerMatcher(creds),
		replayCache:    security.NewHelloReplayCache(4096),
		bootSlots:      make(chan struct{}, maxConcurrentBootstraps),
		budgets:        bMgr,
		matrix:         matrix,
		telemetry:      telemetry.NewCollector(),
		nodes:              make(map[sessionKey]*engine.Node),
		fallbacks:          make(map[sessionKey]*tcpfallback.Carrier),
		tcpPaths:           make(map[gatewayTCPKey]*nativetcp.PathConn),
		mgmtEndpoints:      make(map[sessionKey]*remotemgmt.Endpoint),
		peerEpochs:         make(map[peerEpochKey]peerEpochState),
		preAuthJoinIP:      make(map[netip.Addr]ipRateEntry),
		tuns:               make(map[uint32]*linux.TUN),
		mihomoEng:          mihomoEng,
		relayRouter:        relay.NewRouter(cfg.Identity.KeyRef, cfg.Mihomo.DefaultDirectLabel, cfg.Mihomo.UnmatchedAction, mihomoEng, buildRelayTargetSpecs(cfg)),
		relayNodes:         make(map[string]*engine.Node),
		relayMgmtEndpoints: make(map[string]*remotemgmt.Endpoint),
		relaySockets:       make(map[relaySocketKey]*nativeudp.Conn),
		relayFallbacks:     make(map[string]*tcpfallback.Carrier),
		txWake:             make(chan struct{}, 1),
		relayCancels:       make(map[string]context.CancelFunc),
	}
	g.dnsFwd = dns.NewForwarder(g.buildDNSConfig(cfg))
	g.apiSrv = management.NewServer(cfg.Observability.ListenAddr, cfg.Observability.APIToken, g)
	return g, nil
}

func buildRelayTargetSpecs(cfg *config.Config) []relay.TargetSpec {
	out := make([]relay.TargetSpec, 0, len(cfg.Relays))
	for _, rl := range cfg.Relays {
		out = append(out, relay.TargetSpec{
			Name:           rl.Name,
			DisplayName:    rl.DisplayName,
			Enabled:        rl.Enabled,
			EgressID:       rl.EgressID,
			EgressEpoch:    rl.EgressEpoch,
			OnFailure:      rl.OnFailure,
			FallbackTarget: rl.FallbackTarget,
		})
	}
	return out
}

func (g *GatewayDaemon) buildDNSConfig(cfg *config.Config) dns.ForwarderConfig {
	listenAddr := ""
	if cfg.DNS.Enabled {
		listenAddr = cfg.DNS.ListenAddr
	}
	upstreams := cfg.DNS.Upstreams
	if len(upstreams) == 0 {
		upstreams = cfg.DNS.DirectUpstreams
	}
	if len(upstreams) == 0 {
		upstreams = cfg.DNS.RemoteUpstreams
	}

	// Automatically restrict Gateway DNS to loopback, authorized peer LAN prefixes,
	// configured Egress TUN subnets, and any explicit dns.allow_sources CIDRs so
	// Gateway never acts as a public open DNS resolver.
	seen := make(map[netip.Prefix]struct{})
	var allowSources []netip.Prefix
	addPfx := func(p netip.Prefix) {
		if !p.IsValid() || p.Addr().Zone() != "" {
			return
		}
		norm := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		if _, dup := seen[norm]; dup {
			return
		}
		seen[norm] = struct{}{}
		allowSources = append(allowSources, norm)
	}
	addPfx(netip.MustParsePrefix("127.0.0.0/8"))
	addPfx(netip.MustParsePrefix("::1/128"))
	for _, peer := range cfg.Peers {
		for _, raw := range peer.AllowedPrefixes {
			if p, err := netip.ParsePrefix(raw); err == nil {
				addPfx(p)
			}
		}
	}
	for _, eg := range cfg.Egresses {
		if eg.TUNAddrV4 != "" {
			if p, err := netip.ParsePrefix(eg.TUNAddrV4); err == nil {
				addPfx(p)
			}
		}
		if eg.TUNAddrV6 != "" {
			if p, err := netip.ParsePrefix(eg.TUNAddrV6); err == nil {
				addPfx(p)
			}
		}
	}
	for _, raw := range cfg.DNS.AllowSources {
		if p, err := netip.ParsePrefix(raw); err == nil {
			addPfx(p)
		}
	}

	return dns.ForwarderConfig{
		ListenAddr:      listenAddr,
		Protocol:        cfg.DNS.Protocol,
		AllowSources:    allowSources,
		DirectUpstreams: upstreams,
		MinTTLSec:       cfg.DNS.MinTTLSec,
		MaxTTLSec:       cfg.DNS.MaxTTLSec,
	}
}

func (g *GatewayDaemon) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	g.mu.RLock()
	listenAddr := g.cfg.Observability.ListenAddr
	listenTCP := g.cfg.Identity.ListenTCP
	listenUDP := g.cfg.Identity.ListenUDP
	enableLinux := g.cfg.Platform.EnableLinuxNet
	g.mu.RUnlock()

	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		log.Printf("nexora-gateway management listening on http://%s", listenAddr)
		if err := g.apiSrv.Start(); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("nexora-gateway management stopped: %v", err)
		}
	}()

	var tcpLn net.Listener
	var uconn *nativeudp.Conn
	stopAll := func() {
		cancel()
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		if uconn != nil {
			_ = uconn.Close()
		}
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = g.apiSrv.Shutdown(shutCtx)
		g.closeAllFallbacks()
		g.stopAllRelays()
		// Close TUNs & rollback netplan BEFORE wg.Wait() so readTUNLoop unblocks cleanly (C-2).
		g.cleanupLinuxNetworking()
		if g.dnsFwd != nil {
			g.dnsFwd.Wait()
		}
		g.wg.Wait()
	}

	g.mu.Lock()
	g.relayRunCtx = ctx
	relaysInit := slices.Clone(g.cfg.Relays)
	mihomoInit := g.mihomoEng
	var mhCtx context.Context
	if mihomoInit != nil {
		mhCtx, g.mihomoCancel = context.WithCancel(ctx)
	}
	g.mu.Unlock()
	if mihomoInit != nil && mhCtx != nil {
		mihomoInit.StartProviderRefreshes(mhCtx)
	}
	g.startConfiguredRelays(ctx, relaysInit)

	if enableLinux {
		if err := g.setupLinuxNetworking(); err != nil {
			stopAll()
			return fmt.Errorf("gateway linux setup: %w", err)
		}
		defer g.cleanupLinuxNetworking()
	}

	if g.dnsFwd != nil {
		if err := g.dnsFwd.Start(ctx); err != nil {
			stopAll()
			return fmt.Errorf("gateway dns forwarder start: %w", err)
		}
		defer g.dnsFwd.Wait()
		if st := g.dnsFwd.Stats(); st.Enabled {
			log.Printf("nexora-gateway DNS listening on %s (protocol=%s udp=%t tcp=%t)", st.ListenAddr, st.Protocol, st.ListenUDP, st.ListenTCP)
		}
	}

	var err error
	tcpLn, err = net.Listen("tcp", listenTCP)
	if err != nil {
		stopAll()
		return fmt.Errorf("listen tcp %s: %w", listenTCP, err)
	}
	defer tcpLn.Close()
	log.Printf("nexora-gateway bootstrap TCP listening on %s", listenTCP)

	// Select dual-stack / IPv6-capable network when ListenUDP binds IPv6 or wildcard.
	udpNet := "udp4"
	if ap, err := netip.ParseAddrPort(listenUDP); err == nil && ap.Addr().Is6() {
		udpNet = "udp6"
	} else if host, _, err := net.SplitHostPort(listenUDP); err == nil && (host == "" || host == "::") {
		udpNet = "udp"
	}
	uconn, err = nativeudp.Listen(ctx, nativeudp.SocketConfig{
		Network:      udpNet,
		LocalAddr:    listenUDP,
		DontFragment: true,
		RecvBuffer:   4 * 1024 * 1024,
		SendBuffer:   4 * 1024 * 1024,
	})
	if err != nil {
		stopAll()
		return fmt.Errorf("listen udp %s: %w", listenUDP, err)
	}
	defer uconn.Close()
	g.udpConn = uconn
	log.Printf("nexora-gateway data UDP listening on %s (%s)", listenUDP, udpNet)

	g.wg.Add(2)
	go func() {
		defer g.wg.Done()
		g.acceptBootstrapLoop(ctx, tcpLn)
	}()
	go func() {
		defer g.wg.Done()
		g.readUDPLoop(ctx, uconn)
	}()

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
	leaseTick := time.NewTicker(5 * time.Second)
	defer leaseTick.Stop()
	txBuf := make([]engine.OutboundDatagram, 0, 256)

	for {
		select {
		case <-ctx.Done():
			stopAll()
			return nil
		case <-g.txWake:
			var hasPending bool
			txBuf, hasPending = g.drainNodesTx(time.Now(), txBuf)
			armPacing(hasPending)
		case <-pacingTimer.C:
			pacingArmed = false
			var hasPending bool
			txBuf, hasPending = g.drainNodesTx(time.Now(), txBuf)
			armPacing(hasPending)
		case now := <-maintTick.C:
			var hasPending bool
			txBuf, hasPending = g.stepNodes(now, txBuf)
			armPacing(hasPending)
		case now := <-leaseTick.C:
			g.reapDeadSessions(now)
			g.broadcastBudgetLeases(now)
		}
	}
}

func (g *GatewayDaemon) signalTxWake() {
	select {
	case g.txWake <- struct{}{}:
	default:
	}
}

func (g *GatewayDaemon) rebuildDownlinkIndexLocked() {
	var routes []downlinkRoute
	for _, n := range g.nodes {
		for _, pfx := range n.Session.Credential.AllowedPrefixes {
			routes = append(routes, downlinkRoute{prefix: pfx, node: n})
		}
	}
	// Most-specific prefix first for deterministic longest-prefix match.
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].prefix.Bits() > routes[j].prefix.Bits()
	})
	g.downlinkIdx.Store(&routes)
}

func (g *GatewayDaemon) setupLinuxNetworking() error {
	g.mu.Lock()
	cfg := g.cfg
	opened := make(map[uint32]*linux.TUN, len(cfg.Egresses))
	for _, eg := range cfg.Egresses {
		tun, err := linux.OpenTUN(eg.TUNName, int(eg.TUNMTU))
		if err != nil {
			for _, t := range opened {
				_ = t.Close()
			}
			g.mu.Unlock()
			return err
		}
		opened[eg.ID] = tun
	}
	plan := linux.BuildNetPlan(cfg)
	if err := linux.Apply(plan); err != nil {
		for _, t := range opened {
			_ = t.Close()
		}
		g.mu.Unlock()
		return err
	}
	g.tuns = opened
	g.netPlan = &plan
	tunSnap := make(map[uint32]*linux.TUN, len(opened))
	for k, v := range opened {
		tunSnap[k] = v
	}
	g.tunMap.Store(&tunSnap)
	g.mu.Unlock()

	for egID, tun := range opened {
		g.wg.Add(1)
		go func(id uint32, t *linux.TUN) {
			defer g.wg.Done()
			g.readTUNLoop(id, t)
		}(egID, tun)
	}
	return nil
}

func (g *GatewayDaemon) cleanupLinuxNetworking() {
	g.mu.Lock()
	plan := g.netPlan
	tuns := g.tuns
	g.tuns = make(map[uint32]*linux.TUN)
	g.netPlan = nil
	emptyTun := make(map[uint32]*linux.TUN)
	g.tunMap.Store(&emptyTun)
	g.mu.Unlock()

	if plan != nil {
		_ = linux.Rollback(*plan)
	}
	for _, t := range tuns {
		_ = t.Close()
	}
}

func extractDstIP(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 20 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return netip.AddrFrom4([4]byte(pkt[16:20])), true
	case 6:
		if len(pkt) < 40 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(pkt[24:40])), true
	default:
		return netip.Addr{}, false
	}
}

func (g *GatewayDaemon) readTUNLoop(egressID uint32, tun *linux.TUN) {
	for {
		bp := engine.AcquirePacketBuf()
		buf := *bp
		n, err := tun.Read(buf[engine.PacketBufHeadroom : engine.PacketBufHeadroom+2048])
		if err != nil {
			engine.ReleasePacketBuf(bp)
			return
		}
		pkt := buf[engine.PacketBufHeadroom : engine.PacketBufHeadroom+n]
		dstIP, ok := extractDstIP(pkt)
		if !ok {
			engine.ReleasePacketBuf(bp)
			continue
		}
		now := time.Now()
		dispatched := false
		if routes := g.downlinkIdx.Load(); routes != nil {
			for _, rt := range *routes {
				if rt.prefix.Contains(dstIP) && rt.node.Session.Credential.AllowsEgress(egressID) {
					_, _ = rt.node.SubmitOwnedIPPacketForEgress(pkt, bp, egressID, now)
					dispatched = true
					break
				}
			}
		}
		if !dispatched {
			engine.ReleasePacketBuf(bp)
		}
	}
}

func (g *GatewayDaemon) acceptBootstrapLoop(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case g.bootSlots <- struct{}{}:
			g.wg.Add(1)
			go func(c net.Conn) {
				defer g.wg.Done()
				defer func() { <-g.bootSlots }()
				g.handleBootstrapConn(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (g *GatewayDaemon) handleBootstrapConn(ctx context.Context, conn net.Conn) {
	keepConn := false
	defer func() {
		if !keepConn {
			_ = conn.Close()
		}
	}()

	// Peek first 24 bytes (16B salt + 8B tag) to transparently demux Native TCP
	// path attach handshakes from fresh ClientHello bootstraps with zero plaintext header.
	_ = conn.SetDeadline(time.Now().Add(security.HandshakeTimeout))
	br := bufio.NewReaderSize(conn, 64*1024)
	if hdr, err := br.Peek(24); err == nil {
		var tag [8]byte
		copy(tag[:], hdr[16:24])
		if sk, node, ok := g.findActiveSessionByTag(tag); ok {
			keepConn = g.handleTCPPathAttach(ctx, conn, br, sk, node)
			return
		}
	}

	g.mu.RLock()
	matcher := g.matcher
	cfg := g.cfg
	matrix := g.matrix
	g.mu.RUnlock()

	boot, err := security.ServerBootstrapWithReader(conn, br, matcher, security.BootstrapConfig{
		LocalSupportedCaps: protocol.AllSupportedCapsV1,
		LocalRequiredCaps:  protocol.DefaultRequiredCaps,
		LocalOptionalCaps:  protocol.DefaultOptionalCaps,
		LocalBootEpoch:     uint64(g.startedAt.UnixNano()),
		ReplayCache:        g.replayCache,
	})
	if err != nil {
		return
	}

	// Enforce post-handshake confirmation deadline to prevent Slowloris hangs (C-1).
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}

	safeUp, safeDown := matrix.ComputeSafeRates()
	var authEgresses []protocol.AuthorizedEgress
	var negotiatedMTU uint16
	for _, eg := range cfg.Egresses {
		if !boot.Credential.AllowsEgress(eg.ID) {
			continue
		}
		if eg.TUNMTU >= protocol.DefaultTUNMTU && (negotiatedMTU == 0 || eg.TUNMTU < negotiatedMTU) {
			negotiatedMTU = eg.TUNMTU
		}
		up, down := eg.UplinkBps, eg.DownlinkBps
		if safeUp > 0 && (up == 0 || up > safeUp) {
			up = safeUp
		}
		if safeDown > 0 && (down == 0 || down > safeDown) {
			down = safeDown
		}
		var v6 uint8
		switch eg.IPv6Mode {
		case "routed_prefix":
			v6 = 1
		case "nat66":
			v6 = 2
		}
		authEgresses = append(authEgresses, protocol.AuthorizedEgress{
			EgressID:        eg.ID,
			EgressEpoch:     eg.Epoch,
			UplinkRateBps:   up,
			DownlinkRateBps: down,
			IPv6Mode:        v6,
		})
	}
	if negotiatedMTU == 0 {
		negotiatedMTU = protocol.DefaultTUNMTU
	}

	sess := session.New(session.Config{
		Bootstrap:     boot,
		RoleIsGateway: true,
		LocalBoot:     uint64(g.startedAt.UnixNano()),
		SuspendTTL:    time.Duration(cfg.Limits.SuspendTTLSec) * time.Second,
		MaxFlows:      cfg.Limits.MaxFlows,
		MaxPaths:      cfg.Limits.MaxPaths,
		TUNMTU:        negotiatedMTU,
		Egresses:      authEgresses,
	})
	paramMsgID := sess.Control.NextID()
	params := protocol.SessionParameters{
		ControlMsgID:   paramMsgID,
		ConfigVersion:  cfg.Version,
		MaxFlows:       cfg.Limits.MaxFlows,
		MaxPaths:       cfg.Limits.MaxPaths,
		IdleTimeoutSec: 300,
		SuspendTTLSec:  cfg.Limits.SuspendTTLSec,
		TUNMTU:         negotiatedMTU,
		Egresses:       authEgresses,
	}
	wireParams, _ := protocol.AppendFrame(nil, params.Encode())
	if err := boot.Sender.SealWrite(conn, wireParams); err != nil {
		return
	}

	// Strictly verify authenticated client CONTROL_ACK matching paramMsgID
	// (proves live client holds X25519 private key and prevents C-1 replay hijack).
	ackPlain, err := boot.Receiver.ReadOpen(boot.Reader)
	if err != nil {
		return
	}
	ackFrames, err := protocol.DecodeFrames(ackPlain)
	if err != nil || len(ackFrames) == 0 || ackFrames[0].Type != protocol.FrameControlAck {
		return
	}
	cack, err := protocol.DecodeControlAck(ackFrames[0].Body)
	if err != nil || !slices.Contains(cack.MsgIDs, paramMsgID) {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	node := engine.NewNode(engine.NodeConfig{
		Role:         engine.RoleGateway,
		LocalNodeID:  cfg.Identity.KeyRef,
		Session:      sess,
		Budgets:      g.budgets,
		Recovery:        cfg.RecoveryPolicy(),
		ScheduleMode:    cfg.ScheduleMode(),
		PriorityPolicy:  cfg.PriorityPolicy(),
		WANWeights:      cfg.Scheduler.WANWeights,
		WANPriorities:   cfg.Scheduler.WANPriorities,
		OverflowUtilPct: cfg.Scheduler.OverflowUtilPct,
		Telemetry:       g.telemetry,
		OnTxReady:    g.signalTxWake,
	})
	node.SetOnFlowClosed(func(fid uint64) {
		g.relayRouter.OnFlowClosed(node, fid, time.Now())
	})
	mgmtEP := remotemgmt.NewEndpoint(sess, func(rctx context.Context, op string, body []byte) (uint16, []byte) {
		return g.handleRemoteMgmtRPC(rctx, sess, op, body)
	})
	node.SetMgmtFrameHandler(mgmtEP.HandleFrame)
	sk := sessionKey{tag: sess.Tag, epoch: sess.Epoch}
	pk := peerEpochKey{edgeID: boot.Credential.EdgeID, domain: sess.NetworkDomain}

	g.mu.Lock()
	// Refuse regressed SessionEpoch within the same peer BootEpoch (C-1, M-15).
	if prev, exists := g.peerEpochs[pk]; exists && boot.PeerBootEpoch == prev.bootEpoch && sess.Epoch <= prev.sessionEpoch {
		g.mu.Unlock()
		mgmtEP.Close()
		return
	}
	if _, dup := g.nodes[sk]; dup {
		g.mu.Unlock()
		mgmtEP.Close()
		return
	}
	// Evict any superseded older session belonging to the same Edge + Domain.
	for oldKey, oldNode := range g.nodes {
		if oldNode.Session.CurrentCredential().EdgeID == boot.Credential.EdgeID && oldNode.Session.NetworkDomain == sess.NetworkDomain {
			_ = oldNode.Session.Transition(session.StateClosed)
			delete(g.nodes, oldKey)
			if oldEP, ok := g.mgmtEndpoints[oldKey]; ok {
				oldEP.Close()
				delete(g.mgmtEndpoints, oldKey)
			}
			if oldFB, ok := g.fallbacks[oldKey]; ok {
				_ = oldFB.Close()
				delete(g.fallbacks, oldKey)
			}
			for tk, tc := range g.tcpPaths {
				if tk.sk == oldKey {
					_ = tc.Close()
					delete(g.tcpPaths, tk)
				}
			}
		}
	}
	g.peerEpochs[pk] = peerEpochState{bootEpoch: boot.PeerBootEpoch, sessionEpoch: sess.Epoch}
	g.nodes[sk] = node
	g.mgmtEndpoints[sk] = mgmtEP
	g.rebuildDownlinkIndexLocked()

	var fbCarrier *tcpfallback.Carrier
	if (boot.NegotiatedCaps & protocol.CapTCPFallback) != 0 {
		fbCarrier = tcpfallback.NewCarrier(conn, boot.Reader, boot.Sender, boot.Receiver)
		g.fallbacks[sk] = fbCarrier
		keepConn = true
	}
	g.mu.Unlock()

	g.telemetry.RecordEvent("info", "session", fmt.Sprintf("accepted edge %s (domain=%d epoch=%d)", boot.Credential.KeyRef, sess.NetworkDomain, sess.Epoch), time.Now())

	if fbCarrier != nil {
		// Register standby TCP degraded path and read until closed.
		fbPathID := uint32(65000)
		ke, sec := sess.CurrentKeyMaterial()
		var remoteAP netip.AddrPort
		if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
			remoteAP = ta.AddrPort()
		}
		fbPath := path.NewPath(path.PathConfig{
			SessionID:    sess.ID,
			SessionEpoch: sess.Epoch,
			KeyEpoch:     ke,
			EpochSecret:  sec,
			ID:           fbPathID,
			Epoch:        1,
			WANID:        0,
			WANName:      "tcp-degraded",
			AddrFamily:   4,
			Carrier:      protocol.CarrierTCPDegraded,
			RemoteAddr:   remoteAP,
		})
		fbPath.MarkVerified()
		now := time.Now()
		_ = fbPath.Transition(path.StateValidating, "", now)
		_ = fbPath.Transition(path.StateWarmup, "", now)
		_ = fbPath.Transition(path.StateDegraded, "tcp_fallback_standby", now)
		_ = node.AddPath(fbPath, "", true)

		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			defer func() {
				_ = fbPath.Transition(path.StateFailed, "tcp_fallback_closed", time.Now())
				_ = fbCarrier.Close()
				g.mu.Lock()
				if g.fallbacks[sk] == fbCarrier {
					delete(g.fallbacks, sk)
				}
				g.mu.Unlock()
			}()
			for {
				if ctx.Err() != nil || sess.State() == session.StateClosed {
					return
				}
				plain, err := fbCarrier.RecvFrames()
				if err != nil {
					return
				}
				res := node.HandleDegradedFrames(fbPathID, plain, time.Now())
				g.deliverInbound(node, res.DeliverIP, time.Now())
				g.sendDatagrams(sk, res.ImmediateOut)
			}
		}()
	}
}

func (g *GatewayDaemon) findActiveSessionByTag(tag [8]byte) (sessionKey, *engine.Node, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var bestKey sessionKey
	var bestNode *engine.Node
	for sk, node := range g.nodes {
		if sk.tag == tag && node.Session.State() != session.StateClosed {
			if bestNode == nil || sk.epoch > bestKey.epoch {
				bestKey = sk
				bestNode = node
			}
		}
	}
	return bestKey, bestNode, bestNode != nil
}

func (g *GatewayDaemon) handleTCPPathAttach(ctx context.Context, conn net.Conn, br *bufio.Reader, sk sessionKey, node *engine.Node) bool {
	sess := node.Session
	ke, sec := sess.CurrentKeyMaterial()
	att, err := security.ServerTCPAttach(conn, br, sess.ID, sess.Epoch, sec, g.replayCache, time.Now)
	if err != nil {
		return false
	}

	var remoteAP netip.AddrPort
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		if addr, ok := netip.AddrFromSlice(ta.IP); ok {
			remoteAP = netip.AddrPortFrom(addr.Unmap(), uint16(ta.Port))
		}
	}
	now := time.Now()
	p := path.NewPath(path.PathConfig{
		SessionID:    sess.ID,
		SessionEpoch: sess.Epoch,
		KeyEpoch:     ke,
		EpochSecret:  sec,
		ID:           att.PathID,
		Epoch:        att.PathEpoch,
		WANID:        att.WANID,
		WANName:      fmt.Sprintf("edge-wan-%d", att.WANID),
		AddrFamily:   att.AddrFamily,
		Carrier:      protocol.CarrierNativeTCP,
		Weight:       att.DownlinkWeight,
		Priority:     uint32(att.Priority),
		SoftCapBps:   uint64(att.DownlinkCapKbps) * 1000,
		RemoteAddr:   remoteAP,
	})
	p.MarkVerified()
	_ = p.Transition(path.StateValidating, "", now)
	_ = p.Transition(path.StateWarmup, "", now)
	_ = p.Transition(path.StateActive, "", now)

	var pc *nativetcp.PathConn
	pc = nativetcp.NewPathConn(conn, att.Reader, att.Sender, att.Receiver, g.signalTxWake, func(_ error) {
		_ = p.Transition(path.StateFailed, "native_tcp_io_error", time.Now())
	})
	if err := node.AddPath(p, "", true); err != nil {
		_ = pc.Close()
		return true
	}
	node.SetPathExternalMetrics(att.PathID, func(now time.Time, wireBytes int) engine.ExternalPathMetrics {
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

	if sess.State() == session.StateSuspended {
		_ = sess.Transition(session.StateActive)
	}

	tk := gatewayTCPKey{sk: sk, pathID: att.PathID}
	g.mu.Lock()
	oldConn := g.tcpPaths[tk]
	g.tcpPaths[tk] = pc
	g.mu.Unlock()
	if oldConn != nil && oldConn != pc {
		_ = oldConn.Close()
	}

	g.telemetry.RecordEvent("info", "path", fmt.Sprintf("attached native_tcp path %d (wan=%d epoch=%d remote=%s)", att.PathID, att.WANID, att.PathEpoch, remoteAP), now)

	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		stop := context.AfterFunc(ctx, func() { _ = pc.Close() })
		defer stop()
		defer func() {
			_ = p.Transition(path.StateFailed, "native_tcp_closed", time.Now())
			_ = pc.Close()
			g.mu.Lock()
			if g.tcpPaths[tk] == pc {
				delete(g.tcpPaths, tk)
			}
			g.mu.Unlock()
		}()
		for {
			if ctx.Err() != nil || sess.State() == session.StateClosed {
				return
			}
			plain, err := pc.RecvFrames()
			if err != nil {
				return
			}
			rxNow := time.Now()
			res := node.HandleNativeTCPFrames(att.PathID, plain, rxNow)
			g.deliverInbound(node, res.DeliverIP, rxNow)
			g.sendDatagrams(sk, res.ImmediateOut)
		}
	}()
	return true
}

func (g *GatewayDaemon) readUDPLoop(ctx context.Context, c *nativeudp.Conn) {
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
	var immSK sessionKey
	for {
		cnt, err := c.ReadBatch(batch[:])
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		now := time.Now()
		var lastSK sessionKey
		var lastNode *engine.Node
		immOut = immOut[:0]
		for i := 0; i < cnt; i++ {
			pkt := &batch[i]
			n := pkt.N
			if n <= protocol.OuterOverhead {
				continue
			}
			buf := pkt.Buf[:n]
			hdr, err := protocol.UnmarshalOuterHeader(buf[:protocol.OuterHeaderSize])
			if err != nil || hdr.Direction != protocol.DirectionUplink {
				continue
			}
			sk := sessionKey{tag: hdr.SessionTag, epoch: hdr.SessionEpoch}
			node := lastNode
			if node == nil || sk != lastSK {
				g.mu.RLock()
				node = g.nodes[sk]
				g.mu.RUnlock()
				lastSK = sk
				lastNode = node
			}
			if node == nil {
				continue
			}
			remote := pkt.Addr
			existing, exists := node.Paths.Get(hdr.PathID)
			var joinChallenge *path.Path
			if !exists || hdr.PathEpoch > existing.Epoch {
				joinChallenge = g.handlePathJoinCandidate(sk, node, hdr, remote, buf, now)
			}
			node.HandleInboundDatagramParsedInto(hdr, remote, buf, now, &res)
			if len(res.DeliverIP) > 0 {
				g.deliverInbound(node, res.DeliverIP, now)
			}
			if len(res.ImmediateOut) > 0 {
				if len(immOut) > 0 && immSK != sk {
					g.sendDatagrams(immSK, immOut)
					immOut = immOut[:0]
				}
				immSK = sk
				immOut = append(immOut, res.ImmediateOut...)
			}
			if joinChallenge != nil {
				if ch, err := joinChallenge.StartValidation(now); err == nil {
					if dg, ok := node.SealControlOnPath(joinChallenge.ID, []protocol.Frame{ch.Encode()}, protocol.OuterFlagProbe, remote, now); ok {
						if len(immOut) > 0 && immSK != sk {
							g.sendDatagrams(immSK, immOut)
							immOut = immOut[:0]
						}
						immSK = sk
						immOut = append(immOut, dg)
					}
				}
			}
		}
		if len(immOut) > 0 {
			g.sendDatagrams(immSK, immOut)
		}
	}
}

func (g *GatewayDaemon) allowPreAuthJoinIP(addr netip.Addr, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.preAuthJoinIP) > 4096 {
		clear(g.preAuthJoinIP)
	}
	ent := g.preAuthJoinIP[addr]
	if now.Sub(ent.win) >= time.Second {
		ent.win = now
		ent.cnt = 0
	}
	if ent.cnt >= maxPreAuthJoinPerIPSec {
		g.preAuthJoinIP[addr] = ent
		return false
	}
	ent.cnt++
	g.preAuthJoinIP[addr] = ent
	return true
}

func (g *GatewayDaemon) allowPathJoin(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.joinRateWin) >= time.Second {
		g.joinRateWin = now
		g.joinRateCnt = 0
	}
	if g.joinRateCnt >= maxPathJoinPerSecond {
		return false
	}
	g.joinRateCnt++
	return true
}

func (g *GatewayDaemon) handlePathJoinCandidate(sk sessionKey, node *engine.Node, hdr protocol.OuterHeader, remote netip.AddrPort, wire []byte, now time.Time) *path.Path {
	// Reject stale/reaped epochs before any crypto work (H-6).
	if hdr.PathEpoch <= node.Paths.HighestEpoch(hdr.PathID) {
		return nil
	}
	if !g.allowPreAuthJoinIP(remote.Addr().Unmap(), now) {
		return nil
	}
	if _, exists := node.Paths.Get(hdr.PathID); !exists && len(node.Paths.List()) >= int(node.Session.MaxPaths()) {
		return nil
	}
	ke, secret := node.Session.CurrentKeyMaterial()
	if hdr.KeyEpoch != ke {
		return nil
	}
	// Derive ONLY UplinkCipher for pre-auth AEAD verification (no full Path/DPLPMTUD allocation, H-6).
	probeCipher := security.NewPathCipher(security.PathCipherConfig{
		SessionID:    node.Session.ID,
		SessionEpoch: node.Session.Epoch,
		PathID:       hdr.PathID,
		PathEpoch:    hdr.PathEpoch,
		Direction:    protocol.DirectionUplink,
		EpochSecret:  secret,
		KeyEpoch:     ke,
	})
	_, plain, err := probeCipher.Open(wire, nil)
	if err != nil {
		return nil
	}
	frames, err := protocol.DecodeFrames(plain)
	if err != nil {
		return nil
	}
	var verifiedJoin bool
	var joinMsg protocol.PathJoin
	for _, fr := range frames {
		if fr.Type == protocol.FramePathJoin {
			m, err := protocol.DecodePathJoin(fr.Body)
			if err != nil || m.PathID != hdr.PathID || m.PathEpoch != hdr.PathEpoch || m.Carrier != protocol.CarrierNativeUDP || m.ControlMsgID == 0 {
				continue
			}
			if node.Session.VerifyPathJoinToken(m.PathID, m.PathEpoch, m.Token) {
				joinMsg = m
				verifiedJoin = true
				break
			}
		}
	}
	if !verifiedJoin {
		return nil
	}
	// Charge authenticated join rate limit AFTER AEAD + token verification (H-6).
	if !g.allowPathJoin(now) {
		return nil
	}
	if !node.Session.Control.RecordInbound(joinMsg.ControlMsgID) {
		return nil
	}

	var af uint8 = 4
	if remote.Addr().Is6() {
		af = 6
	}
	p2 := path.NewPath(path.PathConfig{
		SessionID:    node.Session.ID,
		SessionEpoch: node.Session.Epoch,
		KeyEpoch:     ke,
		EpochSecret:  secret,
		ID:           hdr.PathID,
		Epoch:        hdr.PathEpoch,
		WANID:        joinMsg.WANID,
		WANName:      fmt.Sprintf("edge-wan-%d", joinMsg.WANID),
		AddrFamily:   af,
		Carrier:      protocol.CarrierNativeUDP,
		RemoteAddr:   remote,
	})
	_ = p2.Transition(path.StateValidating, "", now)
	// Gateway already enforces its own NIC cap via gateway_budget; treat each
	// Edge WAN path independently so LIA coupling does not throttle multi-WAN recovery.
	if err := node.AddPath(p2, "gateway-nic", true); err != nil {
		return nil
	}
	return p2
}

func (g *GatewayDaemon) drainNodesTx(now time.Time, txBuf []engine.OutboundDatagram) ([]engine.OutboundDatagram, bool) {
	g.mu.RLock()
	type entry struct {
		sk   sessionKey
		node *engine.Node
	}
	var listBuf [16]entry
	list := listBuf[:0]
	for k, n := range g.nodes {
		list = append(list, entry{sk: k, node: n})
	}
	g.mu.RUnlock()

	hasPending := false
	for _, e := range list {
		txBuf = e.node.StepTransmitInto(txBuf, now, 256)
		g.sendDatagrams(e.sk, txBuf)
		if len(txBuf) >= 256 {
			g.signalTxWake()
		} else if e.node.Queue.UsedBytes() > 0 {
			hasPending = true
		}
	}
	txBuf = g.drainRelayNodesTx(now, txBuf)
	return txBuf, hasPending
}

func (g *GatewayDaemon) stepNodes(now time.Time, txBuf []engine.OutboundDatagram) ([]engine.OutboundDatagram, bool) {
	g.mu.RLock()
	type entry struct {
		sk   sessionKey
		node *engine.Node
	}
	var listBuf [16]entry
	list := listBuf[:0]
	for k, n := range g.nodes {
		list = append(list, entry{sk: k, node: n})
	}
	g.mu.RUnlock()

	hasPending := false
	for _, e := range list {
		txBuf = e.node.StepTransmitInto(txBuf, now, 256)
		g.sendDatagrams(e.sk, txBuf)
		if len(txBuf) >= 256 {
			g.signalTxWake()
		} else if e.node.Queue.UsedBytes() > 0 {
			hasPending = true
		}
		expired := e.node.TickMaintenance(now)
		g.deliverInbound(e.node, expired, now)
	}
	txBuf = g.stepRelayNodes(now, txBuf)
	return txBuf, hasPending
}

func (g *GatewayDaemon) reapDeadSessions(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	changed := false
	for sk, n := range g.nodes {
		if len(n.Paths.List()) == 0 && now.Sub(n.Session.CreatedAt()) >= n.Session.SuspendTTL() {
			_ = n.Session.Transition(session.StateClosed)
		}
		if n.Session.State() == session.StateClosed {
			delete(g.nodes, sk)
			changed = true
			if ep, ok := g.mgmtEndpoints[sk]; ok {
				ep.Close()
				delete(g.mgmtEndpoints, sk)
			}
			if fb, ok := g.fallbacks[sk]; ok {
				_ = fb.Close()
				delete(g.fallbacks, sk)
			}
			for tk, tc := range g.tcpPaths {
				if tk.sk == sk {
					_ = tc.Close()
					delete(g.tcpPaths, tk)
				}
			}
		}
	}
	if changed {
		g.rebuildDownlinkIndexLocked()
	}
}

func (g *GatewayDaemon) broadcastBudgetLeases(now time.Time) {
	g.mu.Lock()
	g.leaseV++
	ver := g.leaseV
	safeUp, safeDown := g.matrix.ComputeSafeRates()
	type entry struct {
		sk   sessionKey
		node *engine.Node
	}
	list := make([]entry, 0, len(g.nodes))
	for k, n := range g.nodes {
		if n.Session.State() == session.StateActive {
			list = append(list, entry{sk: k, node: n})
		}
	}
	g.mu.Unlock()
	if len(list) == 0 {
		return
	}
	shareUp := safeUp / uint64(len(list))
	shareDown := safeDown / uint64(len(list))
	// Send periodic versioned GATEWAY_BUDGET leases as best-effort control frames
	// (no ControlMsgID -> avoids 9x unackable retransmission storm in ControlQueue).
	for _, e := range list {
		paths := e.node.Paths.Schedulable()
		if len(paths) == 0 {
			continue
		}
		var frames []protocol.Frame
		for _, eg := range e.node.Session.AuthorizedEgressList() {
			frames = append(frames, protocol.GatewayBudget{
				Version:         ver,
				ValidForMs:      15000,
				EgressID:        eg.EgressID,
				UplinkRateBps:   shareUp,
				DownlinkRateBps: shareDown,
				BurstBytes:      65536,
			}.Encode())
		}
		if len(frames) > 0 {
			if dg, ok := e.node.SealControlOnPath(paths[0].ID, frames, protocol.OuterFlagControlPriority, paths[0].Remote(), now); ok {
				g.sendDatagrams(e.sk, []engine.OutboundDatagram{dg})
			}
		}
	}
}

func (g *GatewayDaemon) sendDatagrams(sk sessionKey, dgrams []engine.OutboundDatagram) {
	if len(dgrams) == 0 {
		return
	}
	var batchBuf [64]nativeudp.BatchDatagram
	batch := batchBuf[:0]
	flushBatch := func() {
		if len(batch) > 0 && g.udpConn != nil {
			g.udpConn.WriteBatch(batch)
			batch = batch[:0]
		}
	}
	for i := range dgrams {
		dg := &dgrams[i]
		if dg.Carrier == protocol.CarrierNativeTCP {
			flushBatch()
			g.mu.RLock()
			tc := g.tcpPaths[gatewayTCPKey{sk: sk, pathID: dg.PathID}]
			g.mu.RUnlock()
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
			g.mu.RLock()
			fb := g.fallbacks[sk]
			node := g.nodes[sk]
			g.mu.RUnlock()
			if fb != nil {
				if err := fb.SendFrames(dg.Wire); err != nil {
					_ = fb.Close()
					g.mu.Lock()
					if g.fallbacks[sk] == fb {
						delete(g.fallbacks, sk)
					}
					g.mu.Unlock()
					if node != nil {
						if p, ok := node.Paths.Get(dg.PathID); ok {
							_ = p.Transition(path.StateFailed, "tcp_fallback_send_error", time.Now())
						}
					}
				}
			}
			continue
		}
		if g.udpConn != nil && dg.RemoteAddr.IsValid() {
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

func (g *GatewayDaemon) deliverInbound(inNode *engine.Node, pkts []engine.DeliveredPacket, now time.Time) {
	if len(pkts) == 0 {
		return
	}
	tuns := g.tunMap.Load()
	for i := range pkts {
		dp := &pkts[i]
		writeLocal, localEgID := g.relayRouter.HandleInboundDelivered(inNode, *dp, now)
		if writeLocal && localEgID != 0 && tuns != nil {
			if tun := (*tuns)[localEgID]; tun != nil {
				_, _ = tun.Write(dp.Data)
			}
		}
		dp.Release()
	}
}

func (g *GatewayDaemon) closeAllFallbacks() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, ep := range g.mgmtEndpoints {
		ep.Close()
		delete(g.mgmtEndpoints, k)
	}
	for k, fb := range g.fallbacks {
		_ = fb.Close()
		delete(g.fallbacks, k)
	}
	for tk, tc := range g.tcpPaths {
		_ = tc.Close()
		delete(g.tcpPaths, tk)
	}
}

// --- management.Provider implementation ---

func (g *GatewayDaemon) Status() management.StatusPayload {
	g.mu.RLock()
	cfg := g.cfg
	nodes := make([]*engine.Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		nodes = append(nodes, n)
	}
	g.mu.RUnlock()

	now := time.Now()
	st := management.StatusPayload{
		Role:          "gateway",
		UptimeSeconds: int64(now.Sub(g.startedAt).Seconds()),
		ConfigVersion: cfg.Version,
		Counters:      g.telemetry.SnapshotCounters(),
		Budgets:       g.budgets.Snapshot(),
		MemoryWarnCap: cfg.Limits.MemoryWarnBytes,
	}
	if g.dnsFwd != nil {
		st.DNS = g.dnsFwd.Stats()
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

func (g *GatewayDaemon) Paths() []telemetry.PathMetricSnapshot { return g.Status().Paths }

func (g *GatewayDaemon) Flows(limit int) []flow.FlowSummary {
	if limit <= 0 {
		limit = 128
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []flow.FlowSummary
	for _, n := range g.nodes {
		out = append(out, n.Flows.SnapshotSummaries(limit-len(out))...)
		if len(out) >= limit {
			return out[:limit]
		}
	}
	return out
}

func (g *GatewayDaemon) Rules() []management.RuleStatus {
	if g.relayRouter == nil {
		return nil
	}
	hits := g.relayRouter.MihomoRuleStats()
	out := make([]management.RuleStatus, 0, len(hits))
	for idx, h := range hits {
		out = append(out, management.RuleStatus{
			ID:       h.Rule,
			Policy:   h.Policy,
			Tier:     4,
			Priority: idx + 1,
			Action:   h.Target,
			Hits:     h.Hits,
		})
	}
	return out
}

func (g *GatewayDaemon) Devices() []device.StatusEntry {
	g.mu.RLock()
	nodes := make([]*engine.Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		nodes = append(nodes, n)
	}
	g.mu.RUnlock()

	type devKey struct{ edge, id string }
	merged := make(map[devKey]*device.StatusEntry)
	for _, n := range nodes {
		for _, f := range n.Flows.SnapshotSummaries(512) {
			edge := f.OriginEdgeID
			if edge == "" {
				edge = n.Session.Credential.KeyRef
			}
			id := f.DeviceID
			name := f.DeviceName
			if id == "" {
				id = f.Src
			}
			if name == "" {
				name = id
			}
			k := devKey{edge: edge, id: id}
			st, ok := merged[k]
			if !ok {
				st = &device.StatusEntry{
					OriginEdgeID: edge,
					DeviceID:     f.DeviceID,
					Name:         name,
					Tags:         slices.Clone(f.DeviceTags),
					Registered:   f.DeviceID != "",
				}
				merged[k] = st
			}
			if f.Src != "" && !slices.Contains(st.ObservedIPs, f.Src) {
				st.ObservedIPs = append(st.ObservedIPs, f.Src)
			}
		}
	}
	out := make([]device.StatusEntry, 0, len(merged))
	for _, v := range merged {
		sort.Strings(v.ObservedIPs)
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].OriginEdgeID != out[j].OriginEdgeID {
			return out[i].OriginEdgeID < out[j].OriginEdgeID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func (g *GatewayDaemon) Relays() []relay.TargetStatus {
	if g.relayRouter == nil {
		return nil
	}
	return g.relayRouter.Status()
}

func (g *GatewayDaemon) CloseFlows(flowID uint64, originEdgeID, deviceID string) int {
	g.mu.RLock()
	nodes := make([]*engine.Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		nodes = append(nodes, n)
	}
	g.mu.RUnlock()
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
func (g *GatewayDaemon) History() []telemetry.TimeSeriesPoint { return g.telemetry.History() }
func (g *GatewayDaemon) Events() []telemetry.Event            { return g.telemetry.Events() }

func (g *GatewayDaemon) RedactedConfig() *config.Config {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg.RedactedCopy()
}

func (g *GatewayDaemon) ParseCandidateConfig(raw []byte) (*config.Config, error) {
	g.mu.RLock()
	base := g.cfg
	g.mu.RUnlock()
	return config.ParseWithBaseline(raw, base)
}

func (g *GatewayDaemon) ValidateReload(n *config.Config) config.ReloadDiff {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return config.Diff(g.cfg, n)
}

func (g *GatewayDaemon) ApplyReload(newCfg *config.Config) (config.ReloadDiff, error) {
	if err := newCfg.Validate(); err != nil {
		return config.ReloadDiff{Valid: false}, err
	}
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()

	g.mu.RLock()
	oldCfg := g.cfg
	g.mu.RUnlock()

	diff := config.Diff(oldCfg, newCfg)
	if !diff.Valid {
		return diff, errors.New("reload rejected")
	}
	creds, err := newCfg.GatewayCredentials()
	if err != nil {
		return diff, err
	}
	newMihomo, err := newCfg.TakeCompiledMihomo()
	if err != nil {
		return diff, err
	}

	var newRuleset string
	if newCfg.Platform.EnableLinuxNet && !diff.RequiresDaemonRestart && !slices.Equal(oldCfg.DNS.AllowSources, newCfg.DNS.AllowSources) {
		newPlan := linux.BuildNetPlan(newCfg)
		if err := linux.ApplyNFTRuleset(newPlan.NFTRuleset); err != nil {
			return diff, fmt.Errorf("gateway live nftables reload failed: %w", err)
		}
		newRuleset = newPlan.NFTRuleset
	}

	if g.dnsFwd != nil {
		if err := g.dnsFwd.Reconfigure(g.buildDNSConfig(newCfg)); err != nil {
			return diff, fmt.Errorf("gateway dns reconfigure failed: %w", err)
		}
	}

	g.mu.Lock()
	g.matcher = security.NewPeerMatcher(creds)
	g.matrix = budget.GatewayMatrix{
		Mode:          budget.MeteringMode(newCfg.GatewayBudget.MeteringMode),
		RxCapBps:      newCfg.GatewayBudget.RxCapBps,
		TxCapBps:      newCfg.GatewayBudget.TxCapBps,
		CombinedBps:   newCfg.GatewayBudget.CombinedBps,
		ReservedBps:   newCfg.GatewayBudget.ReservedBps,
		AlphaUplink:   newCfg.GatewayBudget.AlphaUplink,
		AlphaDownlink: newCfg.GatewayBudget.AlphaDownlink,
	}
	now := time.Now()
	safeUp, safeDown := g.matrix.ComputeSafeRates()
	for _, eg := range newCfg.Egresses {
		up, down := eg.UplinkBps, eg.DownlinkBps
		if safeUp > 0 && (up == 0 || up > safeUp) {
			up = safeUp
		}
		if safeDown > 0 && (down == 0 || down > safeDown) {
			down = safeDown
		}
		g.budgets.SetEgressBudget(eg.ID, up, down, now)
	}
	// Close active sessions whose crypto credentials/egresses/prefixes changed;
	// hot-update non-crypto peer policy (tags, relay targets, remote mgmt) in place.
	credByKey := make(map[peerEpochKey]security.Credential, len(creds))
	for _, c := range creds {
		credByKey[peerEpochKey{edgeID: c.EdgeID, domain: c.NetworkDomain}] = c
	}
	recPol := newCfg.RecoveryPolicy()
	for sk, n := range g.nodes {
		curCred := n.Session.CurrentCredential()
		pk := peerEpochKey{edgeID: curCred.EdgeID, domain: n.Session.NetworkDomain}
		nc, ok := credByKey[pk]
		if !ok || !peerCryptoEqual(curCred, nc) {
			_ = n.Session.Transition(session.StateClosed)
			delete(g.nodes, sk)
			if ep, exists := g.mgmtEndpoints[sk]; exists {
				ep.Close()
				delete(g.mgmtEndpoints, sk)
			}
			if fb, exists := g.fallbacks[sk]; exists {
				_ = fb.Close()
				delete(g.fallbacks, sk)
			}
			for tk, tc := range g.tcpPaths {
				if tk.sk == sk {
					_ = tc.Close()
					delete(g.tcpPaths, tk)
				}
			}
			continue
		}
		n.Session.UpdatePeerPolicy(nc)
		n.Recovery.UpdatePolicy(recPol)
		n.SetScheduleConfig(newCfg.ScheduleMode(), newCfg.Scheduler.WANWeights)
		n.SetPriorityConfig(newCfg.PriorityPolicy(), newCfg.Scheduler.WANPriorities, newCfg.Scheduler.OverflowUtilPct)
	}
	g.cfg = newCfg
	g.rebuildDownlinkIndexLocked()
	oldMihomoCancel := g.mihomoCancel
	g.mihomoEng = newMihomo
	if newRuleset != "" && g.netPlan != nil {
		g.netPlan.NFTRuleset = newRuleset
	}
	runCtx := g.relayRunCtx
	var nextMihomoCtx context.Context
	if newMihomo != nil && runCtx != nil {
		nextMihomoCtx, g.mihomoCancel = context.WithCancel(runCtx)
	} else {
		g.mihomoCancel = nil
	}
	g.mu.Unlock()

	if oldMihomoCancel != nil {
		oldMihomoCancel()
	}
	if g.relayRouter != nil {
		g.relayRouter.UpdatePolicy(newMihomo, newCfg.Mihomo.DefaultDirectLabel, newCfg.Mihomo.UnmatchedAction, buildRelayTargetSpecs(newCfg))
	}
	if newMihomo != nil && nextMihomoCtx != nil {
		newMihomo.StartProviderRefreshes(nextMihomoCtx)
	}
	if runCtx != nil && slices.Contains(diff.ChangedDomains, "relays") {
		g.reconcileRelays(runCtx, oldCfg.Relays, newCfg.Relays)
	}
	g.telemetry.RecordEvent("info", "policy", fmt.Sprintf("gateway reloaded config v%d", newCfg.Version), now)
	return diff, nil
}

func (g *GatewayDaemon) DrainPath(sessionTag string, pathID uint32) error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	now := time.Now()
	for _, n := range g.nodes {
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
			return nil
		}
	}
	return path.ErrPathNotFound
}

func (g *GatewayDaemon) TriggerRekey() error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	var errs []error
	for _, n := range g.nodes {
		if _, err := n.Session.InitiateKeyUpdate(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (g *GatewayDaemon) InjectDNS(_ string, _ netip.Addr, _ uint32) (policy.Decision, error) {
	return policy.Decision{}, errors.New("dns injection is only supported on edge")
}

func (g *GatewayDaemon) ExportDiagnostics() ([]byte, error) {
	return g.telemetry.ExportDiagnostics(map[string]any{
		"status":  g.Status(),
		"devices": g.Devices(),
		"relays":  g.Relays(),
		"rules":   g.Rules(),
		"config":  g.RedactedConfig(),
	})
}
