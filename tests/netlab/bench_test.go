// SPDX-License-Identifier: GPL-3.0-or-later

package netlab

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/dns"
	"github.com/nexora-net/nexora/internal/feedback"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/mihomo"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/sni"
)

func BenchmarkDataPlaneE2E(b *testing.B) {
	now := time.Unix(1700000000, 0)
	tStub := &testing.T{}
	env := setupPair(tStub, []*linkSpec{
		{id: 1, rateBps: 10_000_000_000, oneWay: 1 * time.Millisecond},
		{id: 2, rateBps: 10_000_000_000, oneWay: 1 * time.Millisecond},
	}, nil, now)

	edgeSrc := netip.MustParseAddrPort("192.0.2.10:50000")
	gwSrc := netip.MustParseAddrPort("198.51.100.10:4433")

	for i := 0; i < 4; i++ {
		env.now = env.now.Add(10 * time.Millisecond)
		*env.clock = env.now
		for _, dg := range env.edge.StepTransmit(env.now, 64) {
			res := env.gw.HandleInboundDatagram(edgeSrc, dg.Wire, env.now)
			for _, rdg := range res.ImmediateOut {
				_ = env.edge.HandleInboundDatagram(gwSrc, rdg.Wire, env.now)
			}
		}
		for _, dg := range env.gw.StepTransmit(env.now, 64) {
			res := env.edge.HandleInboundDatagram(gwSrc, dg.Wire, env.now)
			for _, rdg := range res.ImmediateOut {
				_ = env.gw.HandleInboundDatagram(edgeSrc, rdg.Wire, env.now)
			}
		}
	}

	pkt := makeIPv4TCPPacket("192.168.10.10", "1.1.1.1", 40000, 443, 1, 1160)
	const batch = 16
	b.SetBytes(int64(len(pkt)) * batch)
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		env.now = env.now.Add(200 * time.Microsecond)
		*env.clock = env.now
		for j := 0; j < batch; j++ {
			_, _ = env.edge.SubmitIPPacketForEgress(pkt, 1, env.now)
		}
		dgs := env.edge.StepTransmit(env.now, 64)
		for idx := range dgs {
			res := env.gw.HandleInboundDatagram(edgeSrc, dgs[idx].Wire, env.now)
			dgs[idx].Release()
			for j := range res.DeliverIP {
				res.DeliverIP[j].Release()
			}
			for j := range res.ImmediateOut {
				r2 := env.edge.HandleInboundDatagram(gwSrc, res.ImmediateOut[j].Wire, env.now)
				res.ImmediateOut[j].Release()
				for k := range r2.DeliverIP {
					r2.DeliverIP[k].Release()
				}
			}
		}
		gwDgs := env.gw.StepTransmit(env.now, 32)
		for idx := range gwDgs {
			r2 := env.edge.HandleInboundDatagram(gwSrc, gwDgs[idx].Wire, env.now)
			gwDgs[idx].Release()
			for k := range r2.DeliverIP {
				r2.DeliverIP[k].Release()
			}
		}
	}
}

func BenchmarkPathTrackerAck(b *testing.B) {
	tr := feedback.NewPathTracker(1, 1, protocol.DirectionUplink)
	now := time.Unix(1700000000, 0)
	var pn uint64 = 1
	for i := 0; i < 1024; i++ {
		tr.OnPacketSent(feedback.SentPacket{
			PacketNumber:     pn,
			SentAt:           now,
			WireBytes:        1280,
			AckEliciting:     true,
			InFlight:         true,
			FlowID:           1,
			FlowPacketNumber: pn,
		})
		pn++
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ackStart := pn - 1024
		for j := 0; j < 16; j++ {
			tr.OnPacketSent(feedback.SentPacket{
				PacketNumber:     pn,
				SentAt:           now,
				WireBytes:        1280,
				AckEliciting:     true,
				InFlight:         true,
				FlowID:           1,
				FlowPacketNumber: pn,
			})
			pn++
		}
		now = now.Add(time.Millisecond)
		ack := protocol.PacketAck{
			AckPathID:    1,
			AckPathEpoch: 1,
			AckDirection: protocol.DirectionUplink,
			LargestAcked: ackStart + 15,
			AckDelayUs:   100,
			Ranges:       []protocol.AckRange{{Start: ackStart, End: ackStart + 15}},
		}
		_ = tr.OnAckReceived(ack, now)
	}
}

func BenchmarkPolicyEvaluate(b *testing.B) {
	rules := make([]*policy.Rule, 50)
	for i := range rules {
		domains := make([]string, 10)
		for j := range domains {
			domains[j] = fmt.Sprintf("sub%d.example-%d.com", j, i)
		}
		rules[i] = &policy.Rule{
			ID:       fmt.Sprintf("r-%d", i),
			Tier:     4,
			Priority: i + 1,
			Action:   policy.ActionEgress,
			EgressID: 1,
			Domains:  domains,
			SNIs:     domains,
		}
	}
	snap := &policy.Snapshot{
		Version: 1,
		Egresses: map[uint32]*policy.EgressSpec{
			1: {ID: 1, Name: "gw", Epoch: 1, GatewayID: "gw-1", Healthy: true},
		},
		Rules:         rules,
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 1,
	}
	cache := policy.NewDNSCache(4096)
	now := time.Unix(1700000000, 0)
	cache.Record("api.sub9.example-49.com", netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("192.168.1.10"), 300*time.Second, "dns", now)
	eng := policy.NewEngine(snap, cache)
	meta := flow.IPMeta{
		Version: 4,
		Proto:   flow.ProtoTCP,
		SrcIP:   netip.MustParseAddr("192.168.1.10"),
		DstIP:   netip.MustParseAddr("93.184.216.34"),
		SrcPort: 50000,
		DstPort: 443,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Evaluate(meta, now)
		_ = eng.EvaluateSNI("api.sub9.example-49.com", meta.SrcIP, meta.DstIP, 443, flow.ProtoTCP, now)
	}
}

func BenchmarkMihomoEvaluate(b *testing.B) {
	rules := make([]string, 0, 200)
	for i := 0; i < 190; i++ {
		rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,service-%d.example.org,DIRECT", i))
	}
	rules = append(rules,
		"IP-CIDR,10.0.0.0/8,DIRECT",
		"DOMAIN-SUFFIX,target-hit.example.com,RELAY-HK",
		"MATCH,DIRECT",
	)
	spec := mihomo.Spec{
		Enabled: true,
		Rules:   rules,
		TagBindings: []mihomo.TagBinding{
			{ID: "vip-bind", Priority: 1, AnyTags: []string{"vip"}, Policy: "default"},
		},
	}
	eng, err := mihomo.Compile(spec, map[string]struct{}{"DIRECT": {}, "RELAY-HK": {}})
	if err != nil {
		b.Fatalf("Compile: %v", err)
	}
	meta := mihomo.Metadata{
		SrcIP:   netip.MustParseAddr("192.168.1.20"),
		DstIP:   netip.MustParseAddr("8.8.8.8"),
		DstPort: 443,
		Network: "tcp",
		Domain:  "www.target-hit.example.com",
		Tags:    []string{"vip", "gaming"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Evaluate(meta)
	}
}

func BenchmarkGeoDomainMatcher(b *testing.B) {
	runtime.GC()
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	dm := mihomo.NewDomainMatcher()
	for i := 0; i < 20000; i++ {
		dm.AddSuffix(fmt.Sprintf("domain-%d.example.com", i))
	}
	runtime.GC()
	runtime.ReadMemStats(&m2)
	var delta float64
	if m2.HeapAlloc > m1.HeapAlloc {
		delta = float64(m2.HeapAlloc-m1.HeapAlloc) / 1024.0
	}
	b.ReportMetric(delta, "heap-KiB")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = dm.Match("sub.domain-19999.example.com")
		_ = dm.Match("miss.not-in-set.example.net")
	}
}

func BenchmarkDNSWireParseRewrite(b *testing.B) {
	resp := make([]byte, 0, 128)
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x1234)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], 2)
	resp = append(resp, hdr...)
	resp = append(resp, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0)
	resp = append(resp, 0, 1, 0, 1)
	resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 216, 34)
	resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 93, 184, 216, 35)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = dns.ParseQuestion(resp)
		_, _, _ = dns.ExtractAnswerIPs(resp)
		_, _ = dns.RewriteResponseTTLs(resp, 30, 300, 10)
	}
}

func BenchmarkSNIExtractTLS(b *testing.B) {
	host := "api.example.com"
	sniExt := make([]byte, 0, 9+len(host))
	sniExt = append(sniExt, 0, 0)
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(5+len(host)))
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(3+len(host)))
	sniExt = append(sniExt, 0)
	sniExt = binary.BigEndian.AppendUint16(sniExt, uint16(len(host)))
	sniExt = append(sniExt, host...)

	ch := make([]byte, 0, 128)
	ch = append(ch, 0x03, 0x03)
	ch = append(ch, make([]byte, 32)...)
	ch = append(ch, 0)
	ch = append(ch, 0, 2, 0x13, 0x01)
	ch = append(ch, 1, 0)
	ch = binary.BigEndian.AppendUint16(ch, uint16(len(sniExt)))
	ch = append(ch, sniExt...)

	hs := make([]byte, 4+len(ch))
	hs[0] = 1
	hs[1] = byte(len(ch) >> 16)
	hs[2] = byte(len(ch) >> 8)
	hs[3] = byte(len(ch))
	copy(hs[4:], ch)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = sni.ExtractTLSSNI(rec)
	}
}

func BenchmarkPathCipherSealOpen(b *testing.B) {
	var sid [16]byte
	var root32 [32]byte
	copy(root32[:], "0123456789abcdef0123456789abcdef")
	copy(sid[:], "fedcba9876543210")
	cfg := security.PathCipherConfig{
		SessionID:    sid,
		SessionEpoch: 1,
		PathID:       1,
		PathEpoch:    1,
		Direction:    protocol.DirectionUplink,
		EpochSecret:  root32,
		KeyEpoch:     0,
	}
	tx := security.NewPathCipher(cfg)
	rx := security.NewPathCipher(cfg)
	plain := make([]byte, 1280)
	b.SetBytes(1280)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wire, _, _, err := tx.Seal(protocol.OuterFlagAckEliciting, plain, nil)
		if err != nil {
			b.Fatal(err)
		}
		_, _, err = rx.Open(wire, nil)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFlowTableHotPath(b *testing.B) {
	tbl := flow.NewTable(4096, false)
	now := time.Unix(1700000000, 0)
	tuple := flow.Tuple{
		NetworkDomain: 1,
		EgressEpoch:   1,
		Proto:         flow.ProtoTCP,
		SrcIP:         netip.MustParseAddr("192.168.1.10"),
		DstIP:         netip.MustParseAddr("1.1.1.1"),
		SrcPort:       45000,
		DstPort:       443,
	}
	binding := flow.RouteBinding{
		EgressID:     1,
		AllowedPaths: []uint32{1, 2},
		DeviceTags:   []string{"vip", "gaming"},
		VisitedNodes: []string{"edge-1"},
	}
	_, _, _ = tbl.GetOrCreate(tuple, binding, now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f, _ := tbl.LookupByTuple(tuple)
		f.RecordTx(1280, now)
		_ = f.GetBinding()
	}
}
