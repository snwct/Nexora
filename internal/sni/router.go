// SPDX-License-Identifier: GPL-3.0-or-later

package sni

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/policy"
)

var sniPeekPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

// Stats tracks transparent SNI routing and passive TUN TLS/QUIC observation.
type Stats struct {
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode,omitempty"` // off, observe, redirect
	ListenAddr    string `json:"listen_addr,omitempty"`
	TotalConns    uint64 `json:"total_conns"`
	MatchedSNI    uint64 `json:"matched_sni"`
	DirectConns   uint64 `json:"direct_conns"`
	EgressConns   uint64 `json:"egress_conns"`
	BlockedConns  uint64 `json:"blocked_conns"`
	FallbackConns uint64 `json:"fallback_conns"`
	QUICObserved  uint64 `json:"quic_observed"`
}

// MatchCallback notifies the daemon when an SNI hostname is observed so it can
// cache the mapping in DNSCache and kernel nftables dynamic sets.
type MatchCallback func(serverName string, dec policy.Decision, dstIP netip.Addr)

// RouterConfig configures optional transparent TLS SNI routing and passive TUN observation.
type RouterConfig struct {
	Enabled           bool
	Mode              string // "observe" or "redirect"
	ListenAddr        string // e.g. ":9443" when Mode == "redirect"
	DirectMark        uint32
	EgressMarkFn      func(uint32) uint32
	EgressLocalAddrFn func(egressID uint32, isV6 bool) netip.Addr
	WANMarkFn         func(uint32) uint32
	Policy            *policy.Engine
	OnSNIMatch        MatchCallback
	NowFunc           func() time.Time
	// OriginalDstFn and DialContext override OS-level hooks in unit tests.
	OriginalDstFn func(net.Conn) (netip.AddrPort, error)
	DialContext   func(ctx context.Context, network, addr string, mark uint32) (net.Conn, error)
}

// Router peeks plaintext TLS ClientHello SNI without decrypting or modifying
// TLS traffic, and dials either local direct WAN or the selected Egress TUN.
type Router struct {
	cfgPtr atomic.Pointer[RouterConfig]

	mu         sync.RWMutex
	ln         net.Listener
	listenPort atomic.Uint32
	wg         sync.WaitGroup

	localIPsMu sync.Mutex
	localIPsAt time.Time
	localIPs   map[netip.Addr]struct{}

	totalConns    atomic.Uint64
	matchedSNI    atomic.Uint64
	directConns   atomic.Uint64
	egressConns   atomic.Uint64
	blockedConns  atomic.Uint64
	fallbackConns atomic.Uint64
	quicObserved  atomic.Uint64
}

func NewRouter(cfg RouterConfig) *Router {
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	r := &Router{}
	c := cfg
	r.cfgPtr.Store(&c)
	return r
}

func (r *Router) UpdateConfig(cfg RouterConfig) {
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	c := cfg
	r.cfgPtr.Store(&c)
}

func (r *Router) Stats() Stats {
	cfg := r.cfgPtr.Load()
	if cfg == nil {
		return Stats{Mode: "off"}
	}
	mode := cfg.Mode
	if !cfg.Enabled {
		mode = "off"
	}
	return Stats{
		Enabled:       cfg.Enabled,
		Mode:          mode,
		ListenAddr:    cfg.ListenAddr,
		TotalConns:    r.totalConns.Load(),
		MatchedSNI:    r.matchedSNI.Load(),
		DirectConns:   r.directConns.Load(),
		EgressConns:   r.egressConns.Load(),
		BlockedConns:  r.blockedConns.Load(),
		FallbackConns: r.fallbackConns.Load(),
		QUICObserved:  r.quicObserved.Load(),
	}
}

// Start launches the transparent TCP SNI redirect listener when Mode == "redirect".
func (r *Router) Start(ctx context.Context) error {
	cfg := r.cfgPtr.Load()
	if cfg == nil || !cfg.Enabled || cfg.Mode != "redirect" || cfg.ListenAddr == "" {
		return nil
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("sni router listen %s: %w", cfg.ListenAddr, err)
	}
	var lport uint16
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		lport = uint16(ta.Port)
	}
	r.mu.Lock()
	r.ln = ln
	r.mu.Unlock()
	r.listenPort.Store(uint32(lport))

	context.AfterFunc(ctx, func() { _ = ln.Close() })

	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		r.acceptLoop(ctx, ln)
	}()
	return nil
}

func (r *Router) Wait() {
	r.wg.Wait()
}

func (r *Router) acceptLoop(ctx context.Context, ln net.Listener) {
	sem := make(chan struct{}, 512)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
			r.wg.Add(1)
			go func(c net.Conn) {
				defer r.wg.Done()
				defer func() { <-sem }()
				r.handleConn(ctx, c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (r *Router) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	r.totalConns.Add(1)

	cfg := r.cfgPtr.Load()
	if cfg == nil {
		return
	}
	lport := uint16(r.listenPort.Load())

	var origDst netip.AddrPort
	var err error
	if cfg.OriginalDstFn != nil {
		origDst, err = cfg.OriginalDstFn(client)
	} else if tc, ok := client.(*net.TCPConn); ok {
		origDst, err = getOriginalDst(tc)
	} else {
		err = errors.New("unsupported conn type")
	}
	if err != nil || !origDst.IsValid() || origDst.Addr().Zone() != "" {
		return
	}
	origDst = netip.AddrPortFrom(origDst.Addr().Unmap(), origDst.Port())
	if r.isSelfRedirect(client, origDst, lport) {
		return
	}

	// Peek initial TLS ClientHello using a pooled buffer (non-TLS passes through on first read).
	_ = client.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	bp := sniPeekPool.Get().(*[]byte)
	tmp := (*bp)[:2048]
	var buf []byte
	var sniName string
	for len(buf) < maxTLSRecordLen+5 {
		n, rerr := client.Read(tmp)
		if n > 0 {
			if len(buf) == 0 {
				// Fast path: check directly in tmp before copying/growing.
				if name, complete := ExtractTLSSNI(tmp[:n]); complete {
					sniName = name
					buf = tmp[:n]
					break
				}
				buf = make([]byte, n, 2048)
				copy(buf, tmp[:n])
			} else {
				buf = append(buf, tmp[:n]...)
				if name, complete := ExtractTLSSNI(buf); complete {
					sniName = name
					break
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	_ = client.SetReadDeadline(time.Time{})
	if len(buf) == 0 {
		sniPeekPool.Put(bp)
		return
	}

	var clientIP netip.Addr
	if ta, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			clientIP = a.Unmap()
		}
	}
	now := cfg.NowFunc()

	var dec policy.Decision
	if cfg.Policy != nil {
		dec = cfg.Policy.EvaluateSNI(sniName, clientIP, origDst.Addr(), origDst.Port(), flow.ProtoTCP, now)
	} else {
		dec = policy.Decision{Action: policy.ActionDirect}
	}

	if sniName != "" {
		r.matchedSNI.Add(1)
		if cfg.OnSNIMatch != nil {
			cfg.OnSNIMatch(sniName, dec, origDst.Addr())
		}
	} else {
		r.fallbackConns.Add(1)
	}

	if dec.Action == policy.ActionBlock {
		sniPeekPool.Put(bp)
		r.blockedConns.Add(1)
		return
	}

	var mark uint32
	var localSrc netip.Addr
	if dec.Action == policy.ActionDirect {
		r.directConns.Add(1)
		if dec.DirectWANID > 0 && cfg.WANMarkFn != nil {
			mark = cfg.WANMarkFn(dec.DirectWANID)
		}
		if mark == 0 {
			mark = cfg.DirectMark
		}
	} else {
		r.egressConns.Add(1)
		if cfg.EgressMarkFn != nil {
			mark = cfg.EgressMarkFn(dec.EgressID)
		}
		if cfg.EgressLocalAddrFn != nil && dec.EgressID != 0 {
			localSrc = cfg.EgressLocalAddrFn(dec.EgressID, origDst.Addr().Is6())
		}
	}

	var upstream net.Conn
	if cfg.DialContext != nil {
		upstream, err = cfg.DialContext(ctx, "tcp", origDst.String(), mark)
	} else {
		dialer := &net.Dialer{
			Timeout: 8 * time.Second,
			Control: linux.DialControlWithMark(mark),
		}
		if localSrc.IsValid() && localSrc.Zone() == "" && localSrc.Is6() == origDst.Addr().Is6() {
			dialer.LocalAddr = &net.TCPAddr{IP: localSrc.AsSlice()}
		}
		upstream, err = dialer.DialContext(ctx, "tcp", origDst.String())
	}
	if err != nil {
		sniPeekPool.Put(bp)
		return
	}
	defer upstream.Close()

	// Replay the exact untouched ClientHello / initial bytes with bounded deadline (H-8).
	_ = upstream.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, werr := upstream.Write(buf)
	sniPeekPool.Put(bp)
	if werr != nil {
		return
	}
	_ = upstream.SetWriteDeadline(time.Time{})

	// Ensure context cancellation immediately unblocks both splice directions without an extra goroutine.
	stopClose := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopClose()

	// Bidirectional splice: run one direction in a helper goroutine and the other inline (2 goroutines total).
	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	_, _ = io.Copy(upstream, client)
	if tc, ok := upstream.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	// Allow up to 10s for the reverse half-closed direction to drain cleanly, then force close.
	timer := time.AfterFunc(10*time.Second, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	<-done
	timer.Stop()
}

func (r *Router) isSelfRedirect(client net.Conn, origDst netip.AddrPort, listenPort uint16) bool {
	dstAddr := origDst.Addr().Unmap()
	if client != nil {
		if ta, ok := client.LocalAddr().(*net.TCPAddr); ok {
			if la, ok := netip.AddrFromSlice(ta.IP); ok {
				if netip.AddrPortFrom(la.Unmap(), uint16(ta.Port)) == origDst {
					return true
				}
			}
		}
	}
	if listenPort != 0 && origDst.Port() == listenPort {
		if dstAddr.IsLoopback() || dstAddr.IsUnspecified() || r.isLocalInterfaceAddr(dstAddr) {
			return true
		}
	}
	return false
}

func (r *Router) isLocalInterfaceAddr(addr netip.Addr) bool {
	now := time.Now()
	r.localIPsMu.Lock()
	if r.localIPs == nil || now.Sub(r.localIPsAt) > 30*time.Second {
		m := make(map[netip.Addr]struct{}, 16)
		if ifaces, err := net.InterfaceAddrs(); err == nil {
			for _, ifa := range ifaces {
				var ip net.IP
				switch v := ifa.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if a, ok := netip.AddrFromSlice(ip); ok {
					m[a.Unmap()] = struct{}{}
				}
			}
		}
		r.localIPs = m
		r.localIPsAt = now
	}
	_, ok := r.localIPs[addr]
	r.localIPsMu.Unlock()
	return ok
}

// ObserveL3Packet passively inspects an L3 IPv4/IPv6 packet from TUN for a
// plaintext TLS ClientHello SNI (TCP) or QUIC v1/v2 Initial SNI (UDP).
// When matched, it invokes OnSNIMatch to update DNSCache and nftables dynamic sets.
func (r *Router) ObserveL3Packet(ipPkt []byte, now time.Time) (string, bool) {
	cfg := r.cfgPtr.Load()
	if cfg == nil || !cfg.Enabled || len(ipPkt) < 28 {
		return "", false
	}

	ver := ipPkt[0] >> 4
	var srcIP, dstIP netip.Addr
	var proto uint8
	var l4 []byte

	switch ver {
	case 4:
		ihl := int(ipPkt[0]&0x0f) * 4
		if ihl < 20 || len(ipPkt) <= ihl {
			return "", false
		}
		if (binary.BigEndian.Uint16(ipPkt[6:8]) & 0x1fff) != 0 {
			return "", false
		}
		proto = ipPkt[9]
		l4 = ipPkt[ihl:]
		// Early byte check BEFORE extracting netip.Addr for non-ClientHello packets.
		switch proto {
		case flow.ProtoTCP:
			if len(l4) < 25 {
				return "", false
			}
			dataOff := int(l4[12]>>4) * 4
			if dataOff < 20 || len(l4) < dataOff+5 || l4[dataOff] != tlsContentTypeHandshake || l4[dataOff+1] != 0x03 {
				return "", false
			}
		case flow.ProtoUDP:
			if len(l4) < 48 || (l4[8]&0xc0) != 0xc0 {
				return "", false
			}
		default:
			return "", false
		}
		srcIP = netip.AddrFrom4([4]byte(ipPkt[12:16]))
		dstIP = netip.AddrFrom4([4]byte(ipPkt[16:20]))
	case 6:
		if len(ipPkt) < 48 {
			return "", false
		}
		proto = ipPkt[6]
		l4 = ipPkt[40:]
		for hops := 0; hops < 8; hops++ {
			switch proto {
			case 0, 43, 60:
				if len(l4) < 2 {
					return "", false
				}
				hdrLen := (int(l4[1]) + 1) * 8
				if len(l4) <= hdrLen {
					return "", false
				}
				proto = l4[0]
				l4 = l4[hdrLen:]
			case 44:
				if len(l4) <= 8 {
					return "", false
				}
				if (binary.BigEndian.Uint16(l4[2:4]) & 0xfff8) != 0 {
					return "", false
				}
				proto = l4[0]
				l4 = l4[8:]
			case 51:
				if len(l4) < 2 {
					return "", false
				}
				hdrLen := (int(l4[1]) + 2) * 4
				if len(l4) <= hdrLen {
					return "", false
				}
				proto = l4[0]
				l4 = l4[hdrLen:]
			default:
				hops = 8
			}
		}
		switch proto {
		case flow.ProtoTCP:
			if len(l4) < 25 {
				return "", false
			}
			dataOff := int(l4[12]>>4) * 4
			if dataOff < 20 || len(l4) < dataOff+5 || l4[dataOff] != tlsContentTypeHandshake || l4[dataOff+1] != 0x03 {
				return "", false
			}
		case flow.ProtoUDP:
			if len(l4) < 48 || (l4[8]&0xc0) != 0xc0 {
				return "", false
			}
		default:
			return "", false
		}
		srcIP = netip.AddrFrom16([16]byte(ipPkt[8:24]))
		dstIP = netip.AddrFrom16([16]byte(ipPkt[24:40]))
	default:
		return "", false
	}

	var dstPort uint16
	var sniName string
	switch proto {
	case flow.ProtoTCP:
		dataOff := int(l4[12]>>4) * 4
		dstPort = binary.BigEndian.Uint16(l4[2:4])
		name, complete := ExtractTLSSNI(l4[dataOff:])
		if !complete || name == "" {
			return "", false
		}
		sniName = name
	case flow.ProtoUDP:
		dstPort = binary.BigEndian.Uint16(l4[2:4])
		name, ok := ExtractQUICSNI(l4[8:])
		if !ok || name == "" {
			return "", false
		}
		sniName = name
		r.quicObserved.Add(1)
	}

	r.matchedSNI.Add(1)
	if cfg.Policy != nil {
		dec := cfg.Policy.EvaluateSNI(sniName, srcIP, dstIP, dstPort, proto, now)
		if cfg.OnSNIMatch != nil {
			cfg.OnSNIMatch(sniName, dec, dstIP)
		}
	}
	return sniName, true
}
