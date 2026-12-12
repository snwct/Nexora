// SPDX-License-Identifier: GPL-3.0-or-later

package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/policy"
)

func startMockDNSServer(t *testing.T, v4 netip.Addr, v6 netip.Addr, ttl uint32) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock dns listen: %v", err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := ParseQuestion(buf[:n])
			if err != nil {
				continue
			}
			resp := buildMockDNSResponse(buf[:n], q, v4, v6, ttl)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return "udp://" + pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func buildMockDNSResponse(req []byte, q Question, v4, v6 netip.Addr, ttl uint32) []byte {
	out := make([]byte, 0, q.EndOff+32)
	out = append(out, req[:q.EndOff]...)
	binary.BigEndian.PutUint16(out[2:4], 0x8180) // QR=1, RD=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(out[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)

	if q.QType == TypeA && v4.IsValid() {
		binary.BigEndian.PutUint16(out[6:8], 1)
		out = append(out, 0xc0, 0x0c) // pointer to question name at offset 12
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], TypeA)
		binary.BigEndian.PutUint16(rr[2:4], ClassIN)
		binary.BigEndian.PutUint32(rr[4:8], ttl)
		binary.BigEndian.PutUint16(rr[8:10], 4)
		out = append(out, rr[:]...)
		a4 := v4.As4()
		out = append(out, a4[:]...)
	} else if q.QType == TypeAAAA && v6.IsValid() {
		binary.BigEndian.PutUint16(out[6:8], 1)
		out = append(out, 0xc0, 0x0c)
		var rr [10]byte
		binary.BigEndian.PutUint16(rr[0:2], TypeAAAA)
		binary.BigEndian.PutUint16(rr[2:4], ClassIN)
		binary.BigEndian.PutUint32(rr[4:8], ttl)
		binary.BigEndian.PutUint16(rr[8:10], 16)
		out = append(out, rr[:]...)
		a16 := v6.As16()
		out = append(out, a16[:]...)
	} else {
		binary.BigEndian.PutUint16(out[6:8], 0)
	}
	return out
}

func TestSplitHorizonDNSBlockDirectEgressAndAAAAFilter(t *testing.T) {
	directUp, stopDirect := startMockDNSServer(t, netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8:1::10"), 120)
	defer stopDirect()
	remoteUp, stopRemote := startMockDNSServer(t, netip.MustParseAddr("203.0.113.20"), netip.MustParseAddr("2001:db8:2::20"), 180)
	defer stopRemote()

	now := time.Unix(1796900000, 0)
	snap := &policy.Snapshot{
		Version: 1,
		Egresses: map[uint32]*policy.EgressSpec{
			1: {ID: 1, Name: "eg-v4only", Epoch: 1, Healthy: true, IPv6Mode: policy.IPv6Disabled},
			2: {ID: 2, Name: "eg-v6", Epoch: 1, Healthy: true, IPv6Mode: policy.IPv6NAT66},
		},
		Rules: []*policy.Rule{
			{ID: "r-block", Tier: 2, Priority: 1, Domains: []string{"ads.example.com"}, Action: policy.ActionBlock},
			{ID: "r-direct", Tier: 4, Priority: 1, Domains: []string{"cn.example.com"}, Action: policy.ActionDirect, DirectWANID: 1},
			{ID: "r-v6eg", Tier: 4, Priority: 2, Domains: []string{"v6.example.com"}, Action: policy.ActionEgress, EgressID: 2},
		},
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 1,
	}
	pol := policy.NewEngine(snap, policy.NewDNSCache(256))

	var mu sync.Mutex
	var resolved []struct {
		domain string
		dec    policy.Decision
		ips    []AnswerIP
	}

	fwd := NewForwarder(ForwarderConfig{
		ListenAddr:             "127.0.0.1:0",
		DirectUpstreams:        []string{directUp},
		RemoteUpstreams:        []string{remoteUp},
		BootstrapUpstreams:     []string{directUp},
		FilterAAAAOnV6Disabled: true,
		MinTTLSec:              30,
		MaxTTLSec:              600,
		Policy:                 pol,
		NowFunc:                func() time.Time { return now },
		OnResolve: func(domain string, dec policy.Decision, ips []AnswerIP) {
			mu.Lock()
			resolved = append(resolved, struct {
				domain string
				dec    policy.Decision
				ips    []AnswerIP
			}{domain, dec, ips})
			mu.Unlock()
		},
	})

	ctx := context.Background()
	client := netip.MustParseAddr("192.168.1.50")

	// 1. Blocked domain -> NXDOMAIN immediately.
	qBlock, _ := BuildQuery(1, "tracker.ads.example.com", TypeA)
	rBlock := fwd.HandleWire(ctx, qBlock, client)
	_, rcode, err := ExtractAnswerIPs(rBlock)
	if err != nil || rcode != RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN for blocked domain, rcode=%d err=%v", rcode, err)
	}

	// 2. Direct domain -> routed to directUp (198.51.100.10), populates DNSCache & OnResolve.
	qDirect, _ := BuildQuery(2, "www.cn.example.com", TypeA)
	rDirect := fwd.HandleWire(ctx, qDirect, client)
	ips, rcode, err := ExtractAnswerIPs(rDirect)
	if err != nil || rcode != RCodeNoError || len(ips) != 1 || ips[0].Addr.String() != "198.51.100.10" {
		t.Fatalf("expected direct upstream IP 198.51.100.10, got %+v rcode=%d err=%v", ips, rcode, err)
	}
	if dom, ok := pol.DNS().Lookup(netip.MustParseAddr("198.51.100.10"), client, now); !ok || dom != "www.cn.example.com" {
		t.Fatalf("expected DNSCache populated for direct domain, got ok=%v dom=%q", ok, dom)
	}

	// 3. Default egress (IPv6 disabled): A query hits remoteUp, AAAA query is stripped to empty NOERROR.
	qRemA, _ := BuildQuery(3, "global.example.org", TypeA)
	rRemA := fwd.HandleWire(ctx, qRemA, client)
	ips, rcode, _ = ExtractAnswerIPs(rRemA)
	if rcode != RCodeNoError || len(ips) != 1 || ips[0].Addr.String() != "203.0.113.20" {
		t.Fatalf("expected remote upstream IP 203.0.113.20, got %+v", ips)
	}
	qRemAAAA, _ := BuildQuery(4, "global.example.org", TypeAAAA)
	rRemAAAA := fwd.HandleWire(ctx, qRemAAAA, client)
	ips6, rcode6, _ := ExtractAnswerIPs(rRemAAAA)
	if rcode6 != RCodeNoError || len(ips6) != 0 {
		t.Fatalf("expected AAAA filtered to empty NOERROR on IPv6-disabled egress, got %+v rcode=%d", ips6, rcode6)
	}

	// 4. Egress 2 (IPv6 nat66 enabled): AAAA query passes through.
	qV6Eg, _ := BuildQuery(5, "app.v6.example.com", TypeAAAA)
	rV6Eg := fwd.HandleWire(ctx, qV6Eg, client)
	ips6, rcode6, _ = ExtractAnswerIPs(rV6Eg)
	if rcode6 != RCodeNoError || len(ips6) != 1 || ips6[0].Addr.String() != "2001:db8:2::20" {
		t.Fatalf("expected AAAA passed through on IPv6-enabled egress, got %+v", ips6)
	}

	// 5. Cache hit preserves request ID.
	qRemA2, _ := BuildQuery(999, "global.example.org", TypeA)
	rRemA2 := fwd.HandleWire(ctx, qRemA2, client)
	if binary.BigEndian.Uint16(rRemA2[0:2]) != 999 {
		t.Fatalf("expected cached response to rewrite transaction ID to 999")
	}

	// 6. Bootstrap resolver resolves independently via BootstrapUpstreams.
	bootIPs, err := fwd.ResolveBootstrap(ctx, "gw.example.net")
	if err != nil || len(bootIPs) == 0 || bootIPs[0].String() != "198.51.100.10" {
		t.Fatalf("ResolveBootstrap failed: ips=%v err=%v", bootIPs, err)
	}

	st := fwd.Stats()
	if st.BlockedQueries != 1 || st.DirectQueries != 1 || st.EgressQueries != 2 || st.AAAAFiltered != 1 || st.CacheHits != 1 {
		t.Fatalf("unexpected DNS stats: %+v", st)
	}
}

func TestWireCyclicCompressionPointerRejected(t *testing.T) {
	// Malformed DNS message with self-referential pointer at offset 12 -> 0xc00c.
	malformed := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
	}
	if _, err := ParseQuestion(malformed); err == nil {
		t.Fatalf("expected cyclic compression pointer to return ErrMalformedDNS")
	}
	// Pointer into 12-byte header (offset 0) must also be rejected (L1).
	hdrPtr := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x01, 0x00, 0x01,
	}
	if _, err := ParseQuestion(hdrPtr); err == nil {
		t.Fatalf("expected header-targeting pointer to return ErrMalformedDNS")
	}
}

func TestDNSRejectsIncomingResponseTXIDMismatchAndDecrementsCachedTTL(t *testing.T) {
	// Mock upstream that sends one wrong-TXID spoof packet before the real response.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := ParseQuestion(buf[:n])
			if err != nil {
				continue
			}
			spoof := buildMockDNSResponse(buf[:n], q, netip.MustParseAddr("198.18.0.99"), netip.Addr{}, 300)
			spoof[0] ^= 0xff // mismatched TXID
			_, _ = pc.WriteTo(spoof, addr)

			realResp := buildMockDNSResponse(buf[:n], q, netip.MustParseAddr("203.0.113.77"), netip.Addr{}, 7200)
			_, _ = pc.WriteTo(realResp, addr)
		}
	}()

	now := time.Unix(1796900000, 0)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	pol := policy.NewEngine(&policy.Snapshot{
		Version:       1,
		DefaultAction: policy.ActionDirect,
	}, policy.NewDNSCache(256))
	fwd := NewForwarder(ForwarderConfig{
		DirectUpstreams: []string{"udp://" + pc.LocalAddr().String()},
		MinTTLSec:       30,
		MaxTTLSec:       300,
		Policy:          pol,
		NowFunc:         nowFn,
	})

	// 1. Incoming packet with QR=1 must be dropped (H-4).
	q, _ := BuildQuery(42, "example.com", TypeA)
	qrSet := append([]byte(nil), q...)
	qrSet[2] |= 0x80
	if resp := fwd.HandleWire(context.Background(), qrSet, netip.MustParseAddr("192.168.1.10")); resp != nil {
		t.Fatalf("expected QR=1 packet dropped, got %d bytes", len(resp))
	}

	// 2. Spoofed TXID packet is skipped; real reply's 7200s TTL is clamped to MaxTTLSec=300 (H-4, H-5).
	clientA := netip.MustParseAddr("192.168.1.10")
	clientB := netip.MustParseAddr("192.168.1.20")
	r1 := fwd.HandleWire(context.Background(), q, clientA)
	ips1, rc1, err := ExtractAnswerIPs(r1)
	if err != nil || rc1 != RCodeNoError || len(ips1) != 1 || ips1[0].Addr.String() != "203.0.113.77" || ips1[0].TTL != 300 {
		t.Fatalf("unexpected first answer (expected real IP & clamped TTL=300): ips=%+v rc=%d err=%v", ips1, rc1, err)
	}

	// 3. Advance clock by 45s -> Client B gets cache hit with TTL=255 AND gets its own DNSCache record (H-5).
	nowMu.Lock()
	now = now.Add(45 * time.Second)
	nowMu.Unlock()
	q2, _ := BuildQuery(99, "example.com", TypeA)
	r2 := fwd.HandleWire(context.Background(), q2, clientB)
	ips2, rc2, err := ExtractAnswerIPs(r2)
	if err != nil || rc2 != RCodeNoError || len(ips2) != 1 || ips2[0].TTL != 255 {
		t.Fatalf("expected cached TTL decremented to 255, got ips=%+v rc=%d err=%v", ips2, rc2, err)
	}
	if dom, ok := pol.DNS().Lookup(netip.MustParseAddr("203.0.113.77"), clientB, nowFn()); !ok || dom != "example.com" {
		t.Fatalf("expected cache hit to refresh DNSCache for clientB, got ok=%v dom=%q", ok, dom)
	}

	// 4. UpdateConfig must flush cache and remain race-free under -race (H-5/M-17).
	fwd.UpdateConfig(ForwarderConfig{
		DirectUpstreams: []string{"udp://" + pc.LocalAddr().String()},
		MinTTLSec:       30,
		MaxTTLSec:       120,
		Policy:          pol,
		NowFunc:         nowFn,
	})
	q3, _ := BuildQuery(100, "example.com", TypeA)
	r3 := fwd.HandleWire(context.Background(), q3, clientA)
	ips3, _, _ := ExtractAnswerIPs(r3)
	if len(ips3) != 1 || ips3[0].TTL != 120 {
		t.Fatalf("expected UpdateConfig to flush cache and apply new MaxTTLSec=120, got %+v", ips3)
	}
}

func startMockTCPDNSServer(t *testing.T, v4 netip.Addr, v6 netip.Addr, ttl uint32) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock tcp dns listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var lb [2]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(lb[:]))
					req := make([]byte, n)
					if _, err := io.ReadFull(conn, req); err != nil {
						return
					}
					q, err := ParseQuestion(req)
					if err != nil {
						return
					}
					resp := buildMockDNSResponse(req, q, v4, v6, ttl)
					var ob [2]byte
					binary.BigEndian.PutUint16(ob[:], uint16(len(resp)))
					if _, err := conn.Write(ob[:]); err != nil {
						return
					}
					if _, err := conn.Write(resp); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return "tcp://" + ln.Addr().String(), func() { _ = ln.Close() }
}

func TestGatewayPlainUDPTCPForwarderPersistentTCPAndACL(t *testing.T) {
	tcpUp, stopTCP := startMockTCPDNSServer(t, netip.MustParseAddr("198.51.100.55"), netip.Addr{}, 120)
	defer stopTCP()

	// Gateway-mode forwarder (Policy == nil) supporting BOTH UDP & TCP listeners with ACL.
	fwd := NewForwarder(ForwarderConfig{
		ListenAddr:      "127.0.0.1:0",
		Protocol:        "both",
		AllowSources:    []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		DirectUpstreams: []string{tcpUp},
		MinTTLSec:       30,
		MaxTTLSec:       600,
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := fwd.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start gateway forwarder: %v", err)
	}
	defer func() {
		cancel()
		fwd.Wait()
	}()

	if fwd.UDPAddr() == "" || fwd.TCPAddr() == "" {
		t.Fatalf("expected both UDP and TCP bound, got udp=%q tcp=%q", fwd.UDPAddr(), fwd.TCPAddr())
	}

	// 1. Plain UDP query to Gateway forwarder -> forwarded upstream over TCP.
	uConn, err := net.DialTimeout("udp", fwd.UDPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer uConn.Close()
	_ = uConn.SetDeadline(time.Now().Add(3 * time.Second))
	qUDP, _ := BuildQuery(101, "udp.gateway.test", TypeA)
	if _, err := uConn.Write(qUDP); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := uConn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	ips, rc, err := ExtractAnswerIPs(buf[:n])
	if err != nil || rc != RCodeNoError || len(ips) != 1 || ips[0].Addr.String() != "198.51.100.55" {
		t.Fatalf("unexpected UDP reply: ips=%+v rc=%d err=%v", ips, rc, err)
	}

	// 2. Persistent TCP connection sending 2 sequential queries (RFC 7766).
	tConn, err := net.DialTimeout("tcp", fwd.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	defer tConn.Close()
	_ = tConn.SetDeadline(time.Now().Add(3 * time.Second))
	for i, name := range []string{"first.tcp.test", "second.tcp.test"} {
		qTCP, _ := BuildQuery(uint16(200+i), name, TypeA)
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(qTCP)))
		if _, err := tConn.Write(lb[:]); err != nil {
			t.Fatalf("tcp write len %d: %v", i, err)
		}
		if _, err := tConn.Write(qTCP); err != nil {
			t.Fatalf("tcp write body %d: %v", i, err)
		}
		var rb [2]byte
		if _, err := io.ReadFull(tConn, rb[:]); err != nil {
			t.Fatalf("tcp read len %d: %v", i, err)
		}
		resp := make([]byte, binary.BigEndian.Uint16(rb[:]))
		if _, err := io.ReadFull(tConn, resp); err != nil {
			t.Fatalf("tcp read body %d: %v", i, err)
		}
		tIPs, tRC, err := ExtractAnswerIPs(resp)
		if err != nil || tRC != RCodeNoError || len(tIPs) != 1 || tIPs[0].Addr.String() != "198.51.100.55" {
			t.Fatalf("unexpected TCP reply %d: ips=%+v rc=%d err=%v", i, tIPs, tRC, err)
		}
	}

	st := fwd.Stats()
	if !st.ListenUDP || !st.ListenTCP || st.Protocol != "both" || st.UDPQueries != 1 || st.TCPQueries != 2 {
		t.Fatalf("unexpected gateway DNS stats: %+v", st)
	}

	// 3. Hot-reload ACL to exclude 127.0.0.1 -> TCP client is denied and DeniedQueries increments.
	fwd.UpdateConfig(ForwarderConfig{
		ListenAddr:      "127.0.0.1:0",
		Protocol:        "both",
		AllowSources:    []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
		DirectUpstreams: []string{tcpUp},
	})
	deniedConn, err := net.DialTimeout("tcp", fwd.TCPAddr(), 2*time.Second)
	if err == nil {
		_ = deniedConn.SetDeadline(time.Now().Add(time.Second))
		var b [1]byte
		_, _ = deniedConn.Read(b[:]) // expects EOF/close from server ACL rejection
		_ = deniedConn.Close()
	}
	deadline := time.Now().Add(time.Second)
	for fwd.Stats().DeniedQueries == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fwd.Stats().DeniedQueries == 0 {
		t.Fatalf("expected DeniedQueries > 0 after ACL rejection, stats=%+v", fwd.Stats())
	}

	// 4. Encrypted upstream scheme tls:// must be rejected by exchangeUpstream.
	if _, err := exchangeUpstream(ctx, "tls://1.1.1.1:853#cloudflare-dns.com", 0, nil, qUDP); err == nil {
		t.Fatalf("expected exchangeUpstream to reject tls:// scheme")
	}

	// 5. Single-protocol modes ("tcp" only / "udp" only).
	tcpOnly := NewForwarder(ForwarderConfig{ListenAddr: "127.0.0.1:0", Protocol: "tcp", DirectUpstreams: []string{tcpUp}})
	ctx2, cancel2 := context.WithCancel(context.Background())
	if err := tcpOnly.Start(ctx2); err != nil {
		cancel2()
		t.Fatalf("Start tcp-only: %v", err)
	}
	if tcpOnly.UDPAddr() != "" || tcpOnly.TCPAddr() == "" {
		cancel2()
		tcpOnly.Wait()
		t.Fatalf("expected tcp-only listener, got udp=%q tcp=%q", tcpOnly.UDPAddr(), tcpOnly.TCPAddr())
	}
	cancel2()
	tcpOnly.Wait()

	udpOnly := NewForwarder(ForwarderConfig{ListenAddr: "127.0.0.1:0", Protocol: "udp", DirectUpstreams: []string{tcpUp}})
	ctx3, cancel3 := context.WithCancel(context.Background())
	if err := udpOnly.Start(ctx3); err != nil {
		cancel3()
		t.Fatalf("Start udp-only: %v", err)
	}
	if udpOnly.UDPAddr() == "" || udpOnly.TCPAddr() != "" {
		cancel3()
		udpOnly.Wait()
		t.Fatalf("expected udp-only listener, got udp=%q tcp=%q", udpOnly.UDPAddr(), udpOnly.TCPAddr())
	}
	cancel3()
	udpOnly.Wait()
}

func TestForwarderReconfigureLive(t *testing.T) {
	up, stopUp := startMockDNSServer(t, netip.MustParseAddr("198.51.100.42"), netip.Addr{}, 60)
	defer stopUp()
	fwd := NewForwarder(ForwarderConfig{
		ListenAddr:      "127.0.0.1:0",
		Protocol:        "udp",
		DirectUpstreams: []string{up},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		fwd.Wait()
	}()
	if err := fwd.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if fwd.UDPAddr() == "" || fwd.TCPAddr() != "" {
		t.Fatalf("expected udp-only initially, got udp=%q tcp=%q", fwd.UDPAddr(), fwd.TCPAddr())
	}

	// Reconfigure live to TCP-only.
	if err := fwd.Reconfigure(ForwarderConfig{
		ListenAddr:      "127.0.0.1:0",
		Protocol:        "tcp",
		DirectUpstreams: []string{up},
	}); err != nil {
		t.Fatalf("Reconfigure tcp: %v", err)
	}
	if fwd.UDPAddr() != "" || fwd.TCPAddr() == "" {
		t.Fatalf("expected tcp-only after reconfigure, got udp=%q tcp=%q", fwd.UDPAddr(), fwd.TCPAddr())
	}

	// Reconfigure live to disabled.
	if err := fwd.Reconfigure(ForwarderConfig{ListenAddr: "", Protocol: "both"}); err != nil {
		t.Fatalf("Reconfigure disabled: %v", err)
	}
	if fwd.UDPAddr() != "" || fwd.TCPAddr() != "" {
		t.Fatalf("expected disabled listeners, got udp=%q tcp=%q", fwd.UDPAddr(), fwd.TCPAddr())
	}
}
