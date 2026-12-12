// SPDX-License-Identifier: GPL-3.0-or-later

package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/policy"
)

const (
	defaultDNSTimeout = 3 * time.Second
	maxDNSMessageSize = 4096
	defaultMinTTLSec  = 30
	defaultMaxTTLSec  = 3600
	maxCacheEntries   = 4096
	maxTCPQueriesConn = 64
)

var dnsMsgPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxDNSMessageSize)
		return &b
	},
}

// Stats tracks live plain UDP/TCP DNS resolution behavior on Edge or Gateway.
type Stats struct {
	Enabled        bool   `json:"enabled"`
	ListenAddr     string `json:"listen_addr,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
	ListenUDP      bool   `json:"listen_udp"`
	ListenTCP      bool   `json:"listen_tcp"`
	QueriesTotal   uint64 `json:"queries_total"`
	UDPQueries     uint64 `json:"udp_queries"`
	TCPQueries     uint64 `json:"tcp_queries"`
	DeniedQueries  uint64 `json:"denied_queries"`
	CacheHits      uint64 `json:"cache_hits"`
	DirectQueries  uint64 `json:"direct_queries"`
	EgressQueries  uint64 `json:"egress_queries"`
	BlockedQueries uint64 `json:"blocked_queries"`
	AAAAFiltered   uint64 `json:"aaaa_filtered"`
	UpstreamErrors uint64 `json:"upstream_errors"`
	InjectedIPs    uint64 `json:"injected_ips"`
}

// ResolveCallback is invoked synchronously BEFORE replying to the client so
// kernel nftables dynamic sets are populated ahead of the client's first SYN.
type ResolveCallback func(domain string, dec policy.Decision, ips []AnswerIP)

// ForwarderConfig configures the plain UDP/TCP DNS forwarder on Edge or Gateway.
type ForwarderConfig struct {
	ListenAddr             string
	Protocol               string              // "both" (default), "udp", or "tcp"
	AllowSources           []netip.Prefix      // optional source CIDR ACL (empty = allow all)
	DirectUpstreams        []string            // local ISP / Gateway default DNS (udp:// or tcp://)
	RemoteUpstreams        []string            // remote DNS (used for Edge egress rules by default)
	EgressUpstreams        map[uint32][]string // optional per-egress upstream overrides
	BootstrapUpstreams     []string            // independent resolvers for Gateway hostnames (§9.4)
	FilterAAAAOnV6Disabled bool                // strip AAAA when matched Egress has ipv6_mode=disabled
	MinTTLSec              uint32
	MaxTTLSec              uint32
	DirectMark             uint32              // SO_MARK for direct/bootstrap queries (exempt from TUN)
	EgressMarkFn           func(uint32) uint32 // maps egressID -> fwmark so remote queries ride that TUN
	EgressLocalAddrFn      func(egressID uint32, isV6 bool) netip.Addr
	WANMarkFn              func(uint32) uint32 // maps direct_wan_id -> WAN SO_MARK
	Policy                 *policy.Engine
	OnResolve              ResolveCallback
	NowFunc                func() time.Time
}

type cacheKey struct {
	name          string
	qtype         uint16
	qclass        uint16
	configVersion uint32
	action        policy.Action
	egressID      uint32
	directWANID   uint32
}

type cacheEntry struct {
	resp       []byte
	ttlOffsets []uint16
	ips        []AnswerIP
	storedAt   time.Time
	expiresAt  time.Time
}

type inflightCall struct {
	done chan struct{}
	resp []byte
	ips  []AnswerIP
	ttl  time.Duration
	ok   bool
}

// Forwarder implements plain UDP and TCP DNS forwarding (RFC 1035 / RFC 7766)
// with split-horizon routing on Edge, source ACLs on Gateway, AAAA hygiene,
// DNSCache population, and synchronous nftables hooks.
type Forwarder struct {
	mu  sync.RWMutex
	cfg ForwarderConfig

	lifeMu    sync.Mutex
	parentCtx context.Context
	runCancel context.CancelFunc

	cacheMu    sync.Mutex
	cache      map[cacheKey]cacheEntry
	inflightMu sync.Mutex
	inflight   map[cacheKey]*inflightCall

	udpConn net.PacketConn
	tcpLn   net.Listener
	wg      sync.WaitGroup

	queriesTotal   atomic.Uint64
	udpQueries     atomic.Uint64
	tcpQueries     atomic.Uint64
	deniedQueries  atomic.Uint64
	cacheHits      atomic.Uint64
	directQueries  atomic.Uint64
	egressQueries  atomic.Uint64
	blockedQueries atomic.Uint64
	aaaaFiltered   atomic.Uint64
	upstreamErrors atomic.Uint64
	injectedIPs    atomic.Uint64
}

func normalizeProtocol(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "udp":
		return "udp"
	case "tcp":
		return "tcp"
	default:
		return "both"
	}
}

func NewForwarder(cfg ForwarderConfig) *Forwarder {
	cfg.Protocol = normalizeProtocol(cfg.Protocol)
	if cfg.MinTTLSec == 0 {
		cfg.MinTTLSec = defaultMinTTLSec
	}
	if cfg.MaxTTLSec == 0 {
		cfg.MaxTTLSec = defaultMaxTTLSec
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	return &Forwarder{
		cfg:      cfg,
		cache:    make(map[cacheKey]cacheEntry, 256),
		inflight: make(map[cacheKey]*inflightCall, 32),
	}
}

// UpdateConfig hot-reloads upstream lists, ACLs, and flags without restarting sockets.
func (f *Forwarder) UpdateConfig(cfg ForwarderConfig) {
	cfg.Protocol = normalizeProtocol(cfg.Protocol)
	if cfg.MinTTLSec == 0 {
		cfg.MinTTLSec = defaultMinTTLSec
	}
	if cfg.MaxTTLSec == 0 {
		cfg.MaxTTLSec = defaultMaxTTLSec
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	f.mu.Lock()
	f.cfg = cfg
	f.mu.Unlock()
	f.cacheMu.Lock()
	clear(f.cache)
	f.cacheMu.Unlock()
}

func (f *Forwarder) Stats() Stats {
	f.mu.RLock()
	addr := f.cfg.ListenAddr
	proto := normalizeProtocol(f.cfg.Protocol)
	hasUDP := f.udpConn != nil
	hasTCP := f.tcpLn != nil
	f.mu.RUnlock()
	return Stats{
		Enabled:        addr != "",
		ListenAddr:     addr,
		Protocol:       proto,
		ListenUDP:      hasUDP,
		ListenTCP:      hasTCP,
		QueriesTotal:   f.queriesTotal.Load(),
		UDPQueries:     f.udpQueries.Load(),
		TCPQueries:     f.tcpQueries.Load(),
		DeniedQueries:  f.deniedQueries.Load(),
		CacheHits:      f.cacheHits.Load(),
		DirectQueries:  f.directQueries.Load(),
		EgressQueries:  f.egressQueries.Load(),
		BlockedQueries: f.blockedQueries.Load(),
		AAAAFiltered:   f.aaaaFiltered.Load(),
		UpstreamErrors: f.upstreamErrors.Load(),
		InjectedIPs:    f.injectedIPs.Load(),
	}
}

func (f *Forwarder) UDPAddr() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.udpConn == nil {
		return ""
	}
	return f.udpConn.LocalAddr().String()
}

func (f *Forwarder) TCPAddr() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.tcpLn == nil {
		return ""
	}
	return f.tcpLn.Addr().String()
}

// Start binds UDP and/or TCP listeners on cfg.ListenAddr (default: both) until ctx is cancelled.
func (f *Forwarder) Start(ctx context.Context) error {
	f.lifeMu.Lock()
	defer f.lifeMu.Unlock()
	f.parentCtx = ctx
	return f.startLocked(ctx)
}

func (f *Forwarder) startLocked(parentCtx context.Context) error {
	f.mu.RLock()
	addr := f.cfg.ListenAddr
	proto := normalizeProtocol(f.cfg.Protocol)
	f.mu.RUnlock()
	if addr == "" {
		return nil
	}
	wantUDP := proto == "both" || proto == "udp"
	wantTCP := proto == "both" || proto == "tcp"

	var udpConn net.PacketConn
	var tcpLn net.Listener
	var err error
	if wantUDP {
		udpConn, err = net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("dns listen udp %s: %w", addr, err)
		}
	}
	if wantTCP {
		tcpLn, err = net.Listen("tcp", addr)
		if err != nil {
			if udpConn != nil {
				_ = udpConn.Close()
			}
			return fmt.Errorf("dns listen tcp %s: %w", addr, err)
		}
	}
	runCtx, runCancel := context.WithCancel(parentCtx)
	f.runCancel = runCancel
	f.mu.Lock()
	f.udpConn = udpConn
	f.tcpLn = tcpLn
	f.mu.Unlock()

	context.AfterFunc(runCtx, func() {
		if udpConn != nil {
			_ = udpConn.Close()
		}
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
	})

	if udpConn != nil {
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.serveUDP(runCtx, udpConn)
		}()
	}
	if tcpLn != nil {
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			f.serveTCP(runCtx, tcpLn)
		}()
	}
	return nil
}

func (f *Forwarder) stopListenersLocked() {
	if f.runCancel != nil {
		f.runCancel()
		f.runCancel = nil
	}
	f.mu.Lock()
	udpConn := f.udpConn
	tcpLn := f.tcpLn
	f.udpConn = nil
	f.tcpLn = nil
	f.mu.Unlock()
	if udpConn != nil {
		_ = udpConn.Close()
	}
	if tcpLn != nil {
		_ = tcpLn.Close()
	}
	f.wg.Wait()
}

// Reconfigure hot-reloads DNS settings, restarting UDP/TCP listeners live if
// ListenAddr or Protocol changed, and restoring previous listeners if binding fails.
func (f *Forwarder) Reconfigure(cfg ForwarderConfig) error {
	cfg.Protocol = normalizeProtocol(cfg.Protocol)
	if cfg.MinTTLSec == 0 {
		cfg.MinTTLSec = defaultMinTTLSec
	}
	if cfg.MaxTTLSec == 0 {
		cfg.MaxTTLSec = defaultMaxTTLSec
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}

	f.lifeMu.Lock()
	defer f.lifeMu.Unlock()

	f.mu.RLock()
	oldCfg := f.cfg
	oldProto := normalizeProtocol(oldCfg.Protocol)
	hasRunning := f.udpConn != nil || f.tcpLn != nil
	f.mu.RUnlock()

	if f.parentCtx == nil || f.parentCtx.Err() != nil {
		f.UpdateConfig(cfg)
		return nil
	}

	needRestart := oldCfg.ListenAddr != cfg.ListenAddr || oldProto != cfg.Protocol || (cfg.ListenAddr != "" && !hasRunning) || (cfg.ListenAddr == "" && hasRunning)
	if !needRestart {
		f.UpdateConfig(cfg)
		return nil
	}

	f.stopListenersLocked()
	f.UpdateConfig(cfg)
	if cfg.ListenAddr == "" {
		return nil
	}
	if err := f.startLocked(f.parentCtx); err != nil {
		f.UpdateConfig(oldCfg)
		if oldCfg.ListenAddr != "" {
			_ = f.startLocked(f.parentCtx)
		}
		return err
	}
	return nil
}

func (f *Forwarder) Wait() {
	f.wg.Wait()
}

func (f *Forwarder) isSourceAllowed(clientIP netip.Addr) bool {
	f.mu.RLock()
	acls := f.cfg.AllowSources
	f.mu.RUnlock()
	if len(acls) == 0 {
		return true
	}
	if !clientIP.IsValid() {
		return false
	}
	ip := clientIP.Unmap()
	for _, pfx := range acls {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func (f *Forwarder) serveUDP(ctx context.Context, pc net.PacketConn) {
	sem := make(chan struct{}, 128)
	if uc, ok := pc.(*net.UDPConn); ok {
		for {
			bp := dnsMsgPool.Get().(*[]byte)
			buf := (*bp)[:maxDNSMessageSize]
			n, remote, err := uc.ReadFromUDPAddrPort(buf)
			if err != nil {
				dnsMsgPool.Put(bp)
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			clientIP := remote.Addr().Unmap()
			if !f.isSourceAllowed(clientIP) {
				dnsMsgPool.Put(bp)
				f.deniedQueries.Add(1)
				continue
			}
			select {
			case sem <- struct{}{}:
				f.wg.Add(1)
				go func(pbuf *[]byte, plen int, peer netip.AddrPort, cIP netip.Addr) {
					defer f.wg.Done()
					defer func() {
						dnsMsgPool.Put(pbuf)
						<-sem
					}()
					payload := (*pbuf)[:plen]
					f.udpQueries.Add(1)
					resp := f.HandleWire(ctx, payload, cIP)
					if len(resp) > 0 {
						maxUDP := ClientUDPPayloadSize(payload)
						resp = TruncateForUDP(resp, maxUDP)
						_, _ = uc.WriteToUDPAddrPort(resp, peer)
					}
				}(bp, n, remote, clientIP)
			default:
				dnsMsgPool.Put(bp)
			}
		}
	}

	for {
		bp := dnsMsgPool.Get().(*[]byte)
		buf := (*bp)[:maxDNSMessageSize]
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			dnsMsgPool.Put(bp)
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		clientIP := extractClientAddr(remote)
		if !f.isSourceAllowed(clientIP) {
			dnsMsgPool.Put(bp)
			f.deniedQueries.Add(1)
			continue
		}
		select {
		case sem <- struct{}{}:
			f.wg.Add(1)
			go func(pbuf *[]byte, plen int, peer net.Addr, cIP netip.Addr) {
				defer f.wg.Done()
				defer func() {
					dnsMsgPool.Put(pbuf)
					<-sem
				}()
				payload := (*pbuf)[:plen]
				f.udpQueries.Add(1)
				resp := f.HandleWire(ctx, payload, cIP)
				if len(resp) > 0 {
					maxUDP := ClientUDPPayloadSize(payload)
					resp = TruncateForUDP(resp, maxUDP)
					_, _ = pc.WriteTo(resp, peer)
				}
			}(bp, n, remote, clientIP)
		default:
			dnsMsgPool.Put(bp)
		}
	}
}

func (f *Forwarder) serveTCP(ctx context.Context, ln net.Listener) {
	sem := make(chan struct{}, 64)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		clientIP := extractClientAddr(conn.RemoteAddr())
		if !f.isSourceAllowed(clientIP) {
			f.deniedQueries.Add(1)
			_ = conn.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
			f.wg.Add(1)
			go func(c net.Conn, cIP netip.Addr) {
				defer f.wg.Done()
				defer func() { <-sem }()
				defer c.Close()

				stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
				defer stopClose()

				bp := dnsMsgPool.Get().(*[]byte)
				defer dnsMsgPool.Put(bp)
				buf := (*bp)[:maxDNSMessageSize]

				// Support RFC 7766 persistent multi-query TCP connections (up to 64 queries/conn).
				var frameBuf [2 + maxDNSMessageSize]byte
				for qCount := 0; qCount < maxTCPQueriesConn; qCount++ {
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					var lenBuf [2]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
					if msgLen < 12 || msgLen > maxDNSMessageSize {
						return
					}
					req := buf[:msgLen]
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					f.tcpQueries.Add(1)
					resp := f.HandleWire(ctx, req, cIP)
					if len(resp) == 0 || len(resp) > 65535 {
						return
					}
					if len(resp) <= maxDNSMessageSize {
						binary.BigEndian.PutUint16(frameBuf[:2], uint16(len(resp)))
						copy(frameBuf[2:], resp)
						if _, err := c.Write(frameBuf[:2+len(resp)]); err != nil {
							return
						}
					} else {
						out := make([]byte, 2+len(resp))
						binary.BigEndian.PutUint16(out[:2], uint16(len(resp)))
						copy(out[2:], resp)
						if _, err := c.Write(out); err != nil {
							return
						}
					}
				}
			}(conn, clientIP)
		default:
			_ = conn.Close()
		}
	}
}

// HandleWire processes one raw RFC 1035 DNS request and returns the wire reply.
func (f *Forwarder) HandleWire(ctx context.Context, req []byte, clientIP netip.Addr) []byte {
	f.queriesTotal.Add(1)
	if IsResponse(req) {
		return nil
	}
	q, err := ParseQuestion(req)
	if err != nil {
		return nil
	}

	f.mu.RLock()
	cfg := f.cfg
	f.mu.RUnlock()
	now := cfg.NowFunc()

	cacheClientIP := clientIP
	if clientIP.IsValid() && clientIP.IsLoopback() {
		cacheClientIP = netip.Addr{}
	}

	var dec policy.Decision
	if cfg.Policy != nil {
		dec = cfg.Policy.EvaluateDomain(q.Name, cacheClientIP, now)
	} else {
		dec = policy.Decision{Action: policy.ActionDirect, RuleID: "no-policy"}
	}

	if dec.Action == policy.ActionBlock {
		f.blockedQueries.Add(1)
		reply, _ := BuildSimpleReply(req, RCodeNXDomain)
		return reply
	}

	// Suppress AAAA when routed to an IPv6-disabled Egress.
	if q.QType == TypeAAAA && dec.Action == policy.ActionEgress && cfg.FilterAAAAOnV6Disabled && cfg.Policy != nil {
		if snap := cfg.Policy.Current(); snap != nil {
			if eg, ok := snap.Egresses[dec.EgressID]; ok && (eg.IPv6Mode == policy.IPv6Disabled || eg.IPv6Mode == "") {
				f.aaaaFiltered.Add(1)
				reply, _ := BuildSimpleReply(req, RCodeNoError)
				return reply
			}
		}
	}

	ck := cacheKey{
		name:          q.Name,
		qtype:         q.QType,
		qclass:        q.QClass,
		configVersion: dec.ConfigVersion,
		action:        dec.Action,
		egressID:      dec.EgressID,
		directWANID:   dec.DirectWANID,
	}
	if cached, ok := f.lookupCache(ck, now); ok {
		f.cacheHits.Add(1)
		var elapsed uint32
		if d := now.Sub(cached.storedAt); d > 0 {
			elapsed = uint32(d / time.Second)
		}
		out := make([]byte, len(cached.resp))
		copy(out, cached.resp)
		subtractCachedTTLs(out, cached.ttlOffsets, elapsed)
		if len(out) >= 2 {
			binary.BigEndian.PutUint16(out[0:2], q.ID)
		}
		if cfg.Policy != nil && len(cached.ips) > 0 {
			rem := cached.expiresAt.Sub(now)
			if rem < time.Second {
				rem = time.Second
			}
			for _, item := range cached.ips {
				cfg.Policy.DNS().Record(q.Name, item.Addr, cacheClientIP, rem, "dns_cache_hit", now)
			}
		}
		return out
	}

	// Singleflight deduplication: coalesce concurrent identical cache-miss queries.
	f.inflightMu.Lock()
	if call, ok := f.inflight[ck]; ok {
		f.inflightMu.Unlock()
		select {
		case <-call.done:
			if call.ok && len(call.resp) >= 12 {
				out := make([]byte, len(call.resp))
				copy(out, call.resp)
				binary.BigEndian.PutUint16(out[0:2], q.ID)
				if cfg.Policy != nil && len(call.ips) > 0 {
					for _, item := range call.ips {
						cfg.Policy.DNS().Record(q.Name, item.Addr, cacheClientIP, call.ttl, "dns_singleflight", now)
					}
				}
				return out
			}
		case <-ctx.Done():
			reply, _ := BuildSimpleReply(req, RCodeServFail)
			return reply
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	f.inflight[ck] = call
	f.inflightMu.Unlock()
	defer func() {
		f.inflightMu.Lock()
		delete(f.inflight, ck)
		f.inflightMu.Unlock()
		close(call.done)
	}()

	var upstreams []string
	var mark uint32
	var localAddrFn func(isV6 bool) netip.Addr
	if dec.Action == policy.ActionDirect {
		f.directQueries.Add(1)
		upstreams = cfg.DirectUpstreams
		if len(upstreams) == 0 {
			upstreams = cfg.RemoteUpstreams
		}
		if dec.DirectWANID > 0 && cfg.WANMarkFn != nil {
			mark = cfg.WANMarkFn(dec.DirectWANID)
		}
		if mark == 0 {
			mark = cfg.DirectMark
		}
	} else {
		f.egressQueries.Add(1)
		usedDirectFallback := false
		if cfg.EgressUpstreams != nil && len(cfg.EgressUpstreams[dec.EgressID]) > 0 {
			upstreams = cfg.EgressUpstreams[dec.EgressID]
		} else {
			upstreams = cfg.RemoteUpstreams
		}
		if len(upstreams) == 0 {
			upstreams = cfg.DirectUpstreams
			usedDirectFallback = true
		}
		if usedDirectFallback {
			mark = cfg.DirectMark
		} else {
			if cfg.EgressMarkFn != nil {
				mark = cfg.EgressMarkFn(dec.EgressID)
			}
			if cfg.EgressLocalAddrFn != nil && dec.EgressID != 0 {
				egID := dec.EgressID
				localAddrFn = func(isV6 bool) netip.Addr {
					return cfg.EgressLocalAddrFn(egID, isV6)
				}
			}
		}
	}

	if len(upstreams) == 0 {
		f.upstreamErrors.Add(1)
		reply, _ := BuildSimpleReply(req, RCodeServFail)
		return reply
	}

	var resp []byte
	var ips []AnswerIP
	var rcode uint16
	var fallbackResp []byte
	var fallbackIPs []AnswerIP
	var fallbackRC uint16
	var lastErr error
	for _, up := range upstreams {
		cand, err := exchangeUpstream(ctx, up, mark, localAddrFn, req)
		if err != nil || len(cand) < 12 {
			lastErr = err
			continue
		}
		candIPs, rc, perr := ExtractAnswerIPs(cand)
		if perr != nil {
			lastErr = perr
			continue
		}
		if rc == RCodeServFail || rc == RCodeRefused {
			fallbackResp = cand
			fallbackIPs = candIPs
			fallbackRC = rc
			lastErr = fmt.Errorf("upstream rcode %d", rc)
			continue
		}
		resp = cand
		ips = candIPs
		rcode = rc
		lastErr = nil
		break
	}
	if len(resp) < 12 && len(fallbackResp) >= 12 {
		resp = fallbackResp
		ips = fallbackIPs
		rcode = fallbackRC
		lastErr = nil
	}
	if lastErr != nil || len(resp) < 12 {
		f.upstreamErrors.Add(1)
		reply, _ := BuildSimpleReply(req, RCodeServFail)
		return reply
	}

	if rcode == RCodeNoError && len(ips) > 0 {
		clamped := make([]AnswerIP, 0, len(ips))
		minTTL := cfg.MaxTTLSec
		for _, item := range ips {
			ttl := item.TTL
			if ttl < cfg.MinTTLSec {
				ttl = cfg.MinTTLSec
			}
			if ttl > cfg.MaxTTLSec {
				ttl = cfg.MaxTTLSec
			}
			if ttl < minTTL {
				minTTL = ttl
			}
			clamped = append(clamped, AnswerIP{Addr: item.Addr, TTL: ttl})
			if cfg.Policy != nil {
				cfg.Policy.DNS().Record(q.Name, item.Addr, cacheClientIP, time.Duration(ttl)*time.Second, "dns_forwarder", now)
			}
		}
		// Clamp client-facing RR TTLs in-place and capture TTL byte offsets for O(k) cache hits.
		ttlOffsets, _ := rewriteTTLsInPlace(resp, cfg.MinTTLSec, cfg.MaxTTLSec, 0, true)
		f.injectedIPs.Add(uint64(len(clamped)))
		if cfg.OnResolve != nil {
			cfg.OnResolve(q.Name, dec, clamped)
		}
		if !IsTruncated(resp) {
			f.storeCache(ck, resp, ttlOffsets, clamped, now, now.Add(time.Duration(minTTL)*time.Second))
		}
		call.resp = resp
		call.ips = clamped
		call.ttl = time.Duration(minTTL) * time.Second
		call.ok = true
	} else {
		call.resp = resp
		call.ok = true
	}
	return resp
}

// ResolveBootstrap resolves a Gateway hostname via BootstrapUpstreams using
// DirectMark so tunnel startup never depends on the tunnel itself (§9.4).
func (f *Forwarder) ResolveBootstrap(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && addr.Zone() == "" {
		return []netip.Addr{addr.Unmap()}, nil
	}
	f.mu.RLock()
	ups := append([]string(nil), f.cfg.BootstrapUpstreams...)
	if len(ups) == 0 {
		ups = append([]string(nil), f.cfg.DirectUpstreams...)
	}
	mark := f.cfg.DirectMark
	f.mu.RUnlock()
	if len(ups) == 0 {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			ip = ip.Unmap()
			if ip.IsValid() && ip.Zone() == "" {
				out = append(out, ip)
			}
		}
		return out, nil
	}

	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	baseID := binary.BigEndian.Uint16(idBuf[:])

	var addrs []netip.Addr
	seen := make(map[netip.Addr]struct{})
	for idx, qtype := range []uint16{TypeA, TypeAAAA} {
		qWire, err := BuildQuery(baseID+uint16(idx), host, qtype)
		if err != nil {
			continue
		}
		for _, up := range ups {
			resp, err := exchangeUpstream(ctx, up, mark, nil, qWire)
			if err != nil {
				continue
			}
			ips, rcode, perr := ExtractAnswerIPs(resp)
			if perr != nil || rcode != RCodeNoError {
				continue
			}
			for _, item := range ips {
				ip := item.Addr.Unmap()
				if !ip.IsValid() || ip.Zone() != "" {
					continue
				}
				if qtype == TypeA && !ip.Is4() {
					continue
				}
				if qtype == TypeAAAA && !ip.Is6() {
					continue
				}
				if _, dup := seen[ip]; !dup {
					seen[ip] = struct{}{}
					addrs = append(addrs, ip)
				}
			}
			break
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("bootstrap dns: unable to resolve %q", host)
	}
	return addrs, nil
}

// InjectManual manually records a domain->IP mapping (e.g. from dnsmasq hook
// or management API) and triggers the same nftables sync callback.
func (f *Forwarder) InjectManual(domain string, addr netip.Addr, ttlSec uint32) policy.Decision {
	f.mu.RLock()
	cfg := f.cfg
	f.mu.RUnlock()
	now := cfg.NowFunc()
	if ttlSec < cfg.MinTTLSec {
		ttlSec = cfg.MinTTLSec
	}
	if ttlSec > cfg.MaxTTLSec {
		ttlSec = cfg.MaxTTLSec
	}
	var dec policy.Decision
	if cfg.Policy != nil {
		dec = cfg.Policy.EvaluateDomain(domain, netip.Addr{}, now)
		cfg.Policy.DNS().Record(domain, addr, netip.Addr{}, time.Duration(ttlSec)*time.Second, "api_inject", now)
	}
	f.injectedIPs.Add(1)
	if cfg.OnResolve != nil {
		cfg.OnResolve(domain, dec, []AnswerIP{{Addr: addr, TTL: ttlSec}})
	}
	return dec
}

func (f *Forwarder) lookupCache(k cacheKey, now time.Time) (cacheEntry, bool) {
	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()
	e, ok := f.cache[k]
	if !ok || now.After(e.expiresAt) {
		if ok {
			delete(f.cache, k)
		}
		return cacheEntry{}, false
	}
	return e, true
}

func (f *Forwarder) storeCache(k cacheKey, resp []byte, ttlOffsets []uint16, ips []AnswerIP, now, exp time.Time) {
	f.cacheMu.Lock()
	defer f.cacheMu.Unlock()
	if len(f.cache) >= maxCacheEntries {
		for ck, ce := range f.cache {
			if now.After(ce.expiresAt) {
				delete(f.cache, ck)
			}
		}
		// Partial eviction (25%) avoids full-cache stampede when all entries are hot.
		if len(f.cache) >= maxCacheEntries {
			evict := maxCacheEntries / 4
			for ck := range f.cache {
				delete(f.cache, ck)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	cp := make([]byte, len(resp))
	copy(cp, resp)
	ipsCopy := append([]AnswerIP(nil), ips...)
	f.cache[k] = cacheEntry{resp: cp, ttlOffsets: ttlOffsets, ips: ipsCopy, storedAt: now, expiresAt: exp}
}

// exchangeUpstream supports plain udp://host:port (default) and tcp://host:port.
// Encrypted DNS schemes (tls://, https://) are intentionally unsupported.
func exchangeUpstream(ctx context.Context, rawSpec string, mark uint32, localAddrFn func(isV6 bool) netip.Addr, req []byte) ([]byte, error) {
	if len(req) < 12 {
		return nil, ErrMalformedDNS
	}
	scheme := "udp"
	addr := strings.TrimSpace(rawSpec)
	if idx := strings.Index(addr, "://"); idx > 0 {
		scheme = strings.ToLower(addr[:idx])
		addr = addr[idx+3:]
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		cleanHost := strings.Trim(addr, "[]")
		addr = net.JoinHostPort(cleanHost, "53")
	}

	makeDialer := func(proto string) *net.Dialer {
		d := &net.Dialer{
			Timeout: defaultDNSTimeout,
			Control: linux.DialControlWithMark(mark),
		}
		if localAddrFn != nil {
			host, _, err := net.SplitHostPort(addr)
			if err == nil {
				if dstIP, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && dstIP.Zone() == "" {
					src := localAddrFn(dstIP.Unmap().Is6())
					if src.IsValid() && src.Zone() == "" && src.Is6() == dstIP.Unmap().Is6() {
						if proto == "udp" {
							d.LocalAddr = &net.UDPAddr{IP: src.AsSlice()}
						} else {
							d.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
						}
					}
				}
			}
		}
		return d
	}

	switch scheme {
	case "udp":
		conn, err := makeDialer("udp").DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(defaultDNSTimeout))
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		bp := dnsMsgPool.Get().(*[]byte)
		buf := (*bp)[:maxDNSMessageSize]
		var resp []byte
		for tries := 0; tries < 8; tries++ {
			n, err := conn.Read(buf)
			if err != nil {
				dnsMsgPool.Put(bp)
				return nil, err
			}
			// Verify QR=1 and exact TXID match before accepting UDP reply (H-4).
			if n >= 12 && IsResponse(buf[:n]) && buf[0] == req[0] && buf[1] == req[1] {
				resp = make([]byte, n)
				copy(resp, buf[:n])
				break
			}
		}
		dnsMsgPool.Put(bp)
		if len(resp) < 12 {
			return nil, ErrMalformedDNS
		}
		// Automatically retry over TCP when UDP upstream returns TC=1 (H-5).
		if IsTruncated(resp) {
			if tcpConn, err := makeDialer("tcp").DialContext(ctx, "tcp", addr); err == nil {
				defer tcpConn.Close()
				if full, err := exchangeStreamDNS(tcpConn, req); err == nil {
					return full, nil
				}
			}
		}
		return resp, nil

	case "tcp":
		conn, err := makeDialer("tcp").DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		return exchangeStreamDNS(conn, req)

	default:
		return nil, fmt.Errorf("dns: unsupported upstream scheme %q (use udp:// or tcp://)", scheme)
	}
}

func exchangeStreamDNS(conn net.Conn, req []byte) ([]byte, error) {
	_ = conn.SetDeadline(time.Now().Add(defaultDNSTimeout))
	if len(req) <= maxDNSMessageSize {
		var frame [2 + maxDNSMessageSize]byte
		binary.BigEndian.PutUint16(frame[:2], uint16(len(req)))
		copy(frame[2:], req)
		if _, err := conn.Write(frame[:2+len(req)]); err != nil {
			return nil, err
		}
	} else {
		frame := make([]byte, 2+len(req))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(req)))
		copy(frame[2:], req)
		if _, err := conn.Write(frame); err != nil {
			return nil, err
		}
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(hdr[:]))
	if respLen < 12 || respLen > maxDNSMessageSize {
		return nil, ErrMalformedDNS
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if !IsResponse(resp) || resp[0] != req[0] || resp[1] != req[1] {
		return nil, ErrMalformedDNS
	}
	return resp, nil
}

func extractClientAddr(a net.Addr) netip.Addr {
	switch v := a.(type) {
	case *net.UDPAddr:
		if addr, ok := netip.AddrFromSlice(v.IP); ok {
			return addr.Unmap()
		}
	case *net.TCPAddr:
		if addr, ok := netip.AddrFromSlice(v.IP); ok {
			return addr.Unmap()
		}
	}
	return netip.Addr{}
}
