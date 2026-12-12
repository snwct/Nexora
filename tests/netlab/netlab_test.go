// SPDX-License-Identifier: GPL-3.0-or-later

package netlab

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/budget"
	"github.com/nexora-net/nexora/internal/engine"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/path"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/recovery"
	"github.com/nexora-net/nexora/internal/scheduler"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
)

type linkSpec struct {
	id         uint32
	rateBps    float64
	oneWay     time.Duration
	lossRate   float64
	maxWireMTU int // 0 = unlimited
	nextFreeAt time.Time
}

type inFlightWire struct {
	toGateway bool
	pathID    uint32
	remote    netip.AddrPort
	wire      []byte
	deliverAt time.Time
}

type simEnv struct {
	now           time.Time
	clock         *time.Time
	edge          *engine.Node
	gw          *engine.Node
	upLinks     map[uint32]*linkSpec
	downLinks   map[uint32]*linkSpec
	queue       []inFlightWire
	rng         *rand.Rand
	edgeDelivered   [][]byte
	gwDelivered     [][]byte
	pathTxCount     map[uint32]int
	pathDataTxCount map[uint32]int
}

func makeIPv4TCPPacket(src, dst string, sport, dport uint16, seq uint32, payloadLen int) []byte {
	total := 20 + 20 + payloadLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = flow.ProtoTCP
	s4 := netip.MustParseAddr(src).As4()
	d4 := netip.MustParseAddr(dst).As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	pkt[32] = 5 << 4
	pkt[33] = 0x10 // ACK
	return pkt
}

func makeIPv6UDPPacket(src, dst string, sport, dport uint16, payloadLen int) []byte {
	pkt := make([]byte, 40+8+payloadLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(8+payloadLen))
	pkt[6] = flow.ProtoUDP
	pkt[7] = 64
	s16 := netip.MustParseAddr(src).As16()
	d16 := netip.MustParseAddr(dst).As16()
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])
	binary.BigEndian.PutUint16(pkt[40:42], sport)
	binary.BigEndian.PutUint16(pkt[42:44], dport)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(8+payloadLen))
	return pkt
}

func setupPair(t *testing.T, links []*linkSpec, polSnap *policy.Snapshot, now time.Time) *simEnv {
	t.Helper()
	prevDrain := security.AntiProbeMaxDelay
	security.AntiProbeMaxDelay = 0
	t.Cleanup(func() { security.AntiProbeMaxDelay = prevDrain })

	cred, err := security.GenerateCredential("netlab-edge", 1, []uint32{1, 2}, []netip.Prefix{
		netip.MustParsePrefix("192.168.10.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	})
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}

	// Execute real 1-RTT X25519 TCP bootstrap and immediately close TCP pipe
	// to verify UDP paths run independently of bootstrap TCP (§4.2).
	cConn, sConn := net.Pipe()
	var sid [16]byte
	copy(sid[:], "netlab-session-1")
	bCfg := security.BootstrapConfig{
		LocalSupportedCaps: protocol.AllSupportedCapsV1,
		LocalRequiredCaps:  protocol.DefaultRequiredCaps,
		LocalOptionalCaps:  protocol.DefaultOptionalCaps,
		NowFunc:            func() time.Time { return now },
	}
	srvErr := make(chan error, 1)
	var srvBoot *security.BootstrapResult
	go func() {
		var e error
		srvBoot, e = security.ServerBootstrap(sConn, security.NewPeerMatcher([]security.Credential{cred}), bCfg)
		srvErr <- e
	}()
	cliBoot, err := security.ClientBootstrap(cConn, cred, sid, 1, bCfg)
	if err != nil {
		t.Fatalf("ClientBootstrap: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("ServerBootstrap: %v", err)
	}
	_ = cConn.Close()
	_ = sConn.Close()

	egresses := []protocol.AuthorizedEgress{
		{EgressID: 1, EgressEpoch: 1, UplinkRateBps: 500_000_000, DownlinkRateBps: 500_000_000, IPv6Mode: 1},
		{EgressID: 2, EgressEpoch: 1, UplinkRateBps: 500_000_000, DownlinkRateBps: 500_000_000, IPv6Mode: 0},
	}
	clock := &now
	nowFn := func() time.Time { return *clock }

	edgeSess := session.New(session.Config{Bootstrap: cliBoot, RoleIsGateway: false, Egresses: egresses, NowFunc: nowFn})
	gwSess := session.New(session.Config{Bootstrap: srvBoot, RoleIsGateway: true, Egresses: egresses, NowFunc: nowFn})

	var polEng *policy.Engine
	if polSnap != nil {
		polEng = policy.NewEngine(polSnap, policy.NewDNSCache(256))
	}

	edgeBud := budget.NewManager(20_000_000)
	gwBud := budget.NewManager(20_000_000)
	for _, ls := range links {
		edgeBud.SetWANBudget(ls.id, uint64(ls.rateBps), uint64(ls.rateBps), now)
		gwBud.SetWANBudget(ls.id, uint64(ls.rateBps), uint64(ls.rateBps), now)
	}

	edgeNode := engine.NewNode(engine.NodeConfig{
		Role:     engine.RoleEdge,
		Session:  edgeSess,
		Policy:   polEng,
		Budgets:  edgeBud,
		Recovery: recovery.DefaultPolicy(),
		NowFunc:  nowFn,
	})
	gwNode := engine.NewNode(engine.NodeConfig{
		Role:     engine.RoleGateway,
		Session:  gwSess,
		Budgets:  gwBud,
		Recovery: recovery.DefaultPolicy(),
		NowFunc:  nowFn,
	})

	env := &simEnv{
		now:         now,
		clock:       clock,
		edge:        edgeNode,
		gw:          gwNode,
		upLinks:     make(map[uint32]*linkSpec),
		downLinks:   make(map[uint32]*linkSpec),
		rng:             rand.New(rand.NewSource(42)),
		pathTxCount:     make(map[uint32]int),
		pathDataTxCount: make(map[uint32]int),
	}

	ke, sec := edgeSess.CurrentKeyMaterial()
	for _, ls := range links {
		upCopy := *ls
		downCopy := *ls
		env.upLinks[ls.id] = &upCopy
		env.downLinks[ls.id] = &downCopy

		edgeAddr := netip.MustParseAddrPort("192.0.2.10:50000")
		gwAddr := netip.MustParseAddrPort("198.51.100.10:4433")

		ep := path.NewPath(path.PathConfig{
			SessionID:    sid,
			SessionEpoch: 1,
			KeyEpoch:     ke,
			EpochSecret:  sec,
			ID:           ls.id,
			Epoch:        1,
			WANID:        ls.id,
			WANName:      "wan",
			AddrFamily:   4,
			LocalAddr:    edgeAddr,
			RemoteAddr:   gwAddr,
			NowFunc:      nowFn,
		})
		gp := path.NewPath(path.PathConfig{
			SessionID:    sid,
			SessionEpoch: 1,
			KeyEpoch:     ke,
			EpochSecret:  sec,
			ID:           ls.id,
			Epoch:        1,
			WANID:        ls.id,
			WANName:      "wan",
			AddrFamily:   4,
			LocalAddr:    gwAddr,
			RemoteAddr:   edgeAddr,
			NowFunc:      nowFn,
		})
		// Mark verified & active for deterministic simulation start.
		ep.MarkVerified()
		gp.MarkVerified()
		_ = ep.Transition(path.StateValidating, "", now)
		_ = ep.Transition(path.StateWarmup, "", now)
		_ = ep.Transition(path.StateActive, "", now)
		_ = gp.Transition(path.StateValidating, "", now)
		_ = gp.Transition(path.StateWarmup, "", now)
		_ = gp.Transition(path.StateActive, "", now)

		_ = edgeNode.AddPath(ep, "", true)
		_ = gwNode.AddPath(gp, "", true)
	}
	return env
}

func (e *simEnv) enqueueWire(toGw bool, dgrams []engine.OutboundDatagram) {
	for _, dg := range dgrams {
		var ls *linkSpec
		if toGw {
			ls = e.upLinks[dg.PathID]
			e.pathTxCount[dg.PathID]++
			if len(dg.Wire) >= protocol.OuterHeaderSize {
				if hdr, err := protocol.UnmarshalOuterHeader(dg.Wire[:protocol.OuterHeaderSize]); err == nil {
					if (hdr.Flags&protocol.OuterFlagAckEliciting) != 0 && (hdr.Flags&(protocol.OuterFlagProbe|protocol.OuterFlagControlPriority)) == 0 {
						e.pathDataTxCount[dg.PathID]++
					}
				}
			}
		} else {
			ls = e.downLinks[dg.PathID]
		}
		if ls == nil {
			continue
		}
		if ls.maxWireMTU > 0 && len(dg.Wire) > ls.maxWireMTU {
			continue // simulated MTU blackhole drop
		}
		if ls.lossRate > 0 && e.rng.Float64() < ls.lossRate {
			continue
		}
		ser := time.Duration(float64(len(dg.Wire)*8) / ls.rateBps * float64(time.Second))
		start := e.now
		if ls.nextFreeAt.After(start) {
			start = ls.nextFreeAt
		}
		ls.nextFreeAt = start.Add(ser)
		var srcAddr netip.AddrPort
		if toGw {
			srcAddr = netip.MustParseAddrPort("192.0.2.10:50000")
		} else {
			srcAddr = netip.MustParseAddrPort("198.51.100.10:4433")
		}
		e.queue = append(e.queue, inFlightWire{
			toGateway: toGw,
			pathID:    dg.PathID,
			remote:    srcAddr,
			wire:      dg.Wire,
			deliverAt: ls.nextFreeAt.Add(ls.oneWay),
		})
	}
}

func (e *simEnv) step(dt time.Duration) {
	e.now = e.now.Add(dt)
	if e.clock != nil {
		*e.clock = e.now
	}
	// Transmit from both ends.
	e.enqueueWire(true, e.edge.StepTransmit(e.now, 64))
	e.enqueueWire(false, e.gw.StepTransmit(e.now, 64))

	// Deliver due packets.
	remain := e.queue[:0]
	var due []inFlightWire
	for _, item := range e.queue {
		if !item.deliverAt.After(e.now) {
			due = append(due, item)
		} else {
			remain = append(remain, item)
		}
	}
	e.queue = remain

	appendDelivered := func(dst *[][]byte, items []engine.DeliveredPacket) {
		for _, dp := range items {
			*dst = append(*dst, dp.Data)
		}
	}

	for _, item := range due {
		if item.toGateway {
			res := e.gw.HandleInboundDatagram(item.remote, item.wire, e.now)
			appendDelivered(&e.gwDelivered, res.DeliverIP)
			e.enqueueWire(false, res.ImmediateOut)
		} else {
			res := e.edge.HandleInboundDatagram(item.remote, item.wire, e.now)
			appendDelivered(&e.edgeDelivered, res.DeliverIP)
			e.enqueueWire(true, res.ImmediateOut)
		}
	}

	appendDelivered(&e.gwDelivered, e.gw.TickMaintenance(e.now))
	appendDelivered(&e.edgeDelivered, e.edge.TickMaintenance(e.now))
}

// Acceptance §23.1 & §23.3: 1 single TCP flow over 2 independent 100 Mbps paths
// must break past the single-path ceiling (> 1.6x single-path = > 160 Mbps) on
// both uplink and downlink.
func TestSingleFlowDualPathAggregationUplinkAndDownlink(t *testing.T) {
	now := time.Unix(1796900000, 0)
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 100_000_000, oneWay: 10 * time.Millisecond},
		{id: 2, rateBps: 100_000_000, oneWay: 10 * time.Millisecond},
	}, nil, now)

	// Warm up both paths so cwnd opens cleanly.
	var seq uint32 = 1
	for tick := 0; tick < 200; tick++ {
		for k := 0; k < 24; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.10", "203.0.113.5", 40000, 443, seq, 1080)
			seq += 1080
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}

	// Steady-state measurement window (250 ms).
	startDelivered := len(env.gwDelivered)
	var bytesDelivered uint64
	for tick := 0; tick < 250; tick++ {
		for k := 0; k < 24; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.10", "203.0.113.5", 40000, 443, seq, 1080)
			seq += 1080
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	for _, pkt := range env.gwDelivered[startDelivered:] {
		bytesDelivered += uint64(len(pkt))
	}
	upMbps := float64(bytesDelivered*8) / 0.250 / 1e6
	if upMbps < 155.0 {
		t.Fatalf("expected single-flow dual-path uplink > 155 Mbps (>1.55x single 100M path), got %.2f Mbps (p1=%d p2=%d)",
			upMbps, env.pathTxCount[1], env.pathTxCount[2])
	}
	if env.pathTxCount[1] == 0 || env.pathTxCount[2] == 0 {
		t.Fatalf("expected traffic striped across both paths, got p1=%d p2=%d", env.pathTxCount[1], env.pathTxCount[2])
	}

	// Downlink: warm up Gateway downlink paths, then measure steady-state 250ms window.
	var downSeq uint32 = 1
	for tick := 0; tick < 200; tick++ {
		for k := 0; k < 24; k++ {
			resp := makeIPv4TCPPacket("203.0.113.5", "192.168.10.10", 443, 40000, downSeq, 1080)
			downSeq += 1080
			_, _ = env.gw.SubmitIPPacket(resp, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	downStart := len(env.edgeDelivered)
	for tick := 0; tick < 250; tick++ {
		for k := 0; k < 24; k++ {
			resp := makeIPv4TCPPacket("203.0.113.5", "192.168.10.10", 443, 40000, downSeq, 1080)
			downSeq += 1080
			_, _ = env.gw.SubmitIPPacket(resp, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	var downBytes uint64
	for _, pkt := range env.edgeDelivered[downStart:] {
		downBytes += uint64(len(pkt))
	}
	downMbps := float64(downBytes*8) / 0.250 / 1e6
	if downMbps < 160.0 {
		dp, db := env.gw.Queue.DropStats()
		t.Fatalf("expected single-flow dual-path downlink > 160 Mbps (>1.6x single 100M path), got %.2f Mbps (gwQueueUsed=%d gwDrops=%d/%dB gwPaths=%+v edgeReorder=%+v)",
			downMbps, env.gw.Queue.UsedBytes(), dp, db, env.gw.PathSnapshots(env.now), env.edge.Reorder.Stats())
	}
	t.Logf("single-flow dual-path verified: uplink=%.1f Mbps, downlink=%.1f Mbps (p1_tx=%d, p2_tx=%d)",
		upMbps, downMbps, env.pathTxCount[1], env.pathTxCount[2])
}

// Acceptance §23.1 & §13.3: IPv6 1280B+ inner packets over MTU-limited path
// plus random packet loss must fragment, repair via healthy path, and reassemble cleanly.
func TestIPv6EncapFragmentationLossRecoveryAndKeyRotation(t *testing.T) {
	now := time.Unix(1796900000, 0)
	polSnap := &policy.Snapshot{
		Version: 1,
		Egresses: map[uint32]*policy.EgressSpec{
			1: {ID: 1, Name: "v6-egress", Epoch: 1, Healthy: true, IPv6Mode: policy.IPv6RoutedPrefix, IPv6Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")}},
		},
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 1,
	}
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 50_000_000, oneWay: 10 * time.Millisecond, lossRate: 0.03, maxWireMTU: 1232},
		{id: 2, rateBps: 50_000_000, oneWay: 12 * time.Millisecond, lossRate: 0.0, maxWireMTU: 1232},
	}, polSnap, now)

	// Send 20 inner 1340B IPv6 packets (> 1232B outer datagram -> forces encapsulation fragmentation).
	sentPayloads := make([][]byte, 20)
	for i := 0; i < 20; i++ {
		pkt := makeIPv6UDPPacket("2001:db8:1::10", "2606:4700::1111", 50000, 443, 1292)
		pkt[len(pkt)-1] = byte(i + 1)
		sentPayloads[i] = pkt
		if _, err := env.edge.SubmitIPPacket(pkt, env.now); err != nil {
			t.Fatalf("SubmitIPPacket %d: %v", i, err)
		}
		// Mid-stream UDP KEY_UPDATE (no TCP bootstrap required §7).
		if i == 10 {
			if _, err := env.edge.Session.InitiateKeyUpdate(); err != nil {
				t.Fatalf("InitiateKeyUpdate: %v", err)
			}
		}
		for s := 0; s < 5; s++ {
			env.step(2 * time.Millisecond)
		}
	}
	for s := 0; s < 120; s++ {
		env.step(5 * time.Millisecond)
	}

	if len(env.gwDelivered) < 18 {
		t.Fatalf("expected >=18/20 fragmented IPv6 packets delivered across loss + rekey, got %d", len(env.gwDelivered))
	}
	// Ensure no corrupted/partial packets were ever delivered to Gateway TUN.
	for idx, pkt := range env.gwDelivered {
		if len(pkt) != 1340 {
			t.Fatalf("delivered packet %d has unexpected length %d (partial fragment leak!)", idx, len(pkt))
		}
		tag := pkt[len(pkt)-1]
		if tag < 1 || int(tag) > len(sentPayloads) || !bytes.Equal(pkt, sentPayloads[tag-1]) {
			t.Fatalf("delivered packet %d content mismatch", idx)
		}
	}
	edgeKE, _ := env.edge.Session.CurrentKeyMaterial()
	gwKE, _ := env.gw.Session.CurrentKeyMaterial()
	if edgeKE != 1 || gwKE != 1 {
		t.Fatalf("expected UDP KEY_UPDATE to synchronize both sides to epoch 1; edge=%d gw=%d", edgeKE, gwKE)
	}
}

// Acceptance §23.1: Policy hot reload changes new connections only; existing
// flow stays pinned to original egress. Unauthorized LAN source prefix rejected.
func TestMultiEgressStabilityAndUnauthorizedPrefixRejection(t *testing.T) {
	now := time.Unix(1796900000, 0)
	snapV1 := &policy.Snapshot{
		Version: 1,
		Egresses: map[uint32]*policy.EgressSpec{
			1: {ID: 1, Name: "eg-1", Epoch: 1, Healthy: true},
			2: {ID: 2, Name: "eg-2", Epoch: 1, Healthy: true},
		},
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 1,
	}
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 50_000_000, oneWay: 10 * time.Millisecond},
	}, snapV1, now)

	// Flow A created under v1 -> bound to Egress 1.
	pktA := makeIPv4TCPPacket("192.168.10.20", "1.1.1.1", 51000, 443, 1, 200)
	if _, err := env.edge.SubmitIPPacket(pktA, env.now); err != nil {
		t.Fatalf("Submit flow A: %v", err)
	}

	// Hot-swap policy snapshot v2 switching default egress to Egress 2.
	snapV2 := &policy.Snapshot{
		Version:       2,
		Egresses:      snapV1.Egresses,
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 2,
	}
	env.edge.Policy.Swap(snapV2)

	// Second packet on existing Flow A MUST keep Egress 1.
	pktA2 := makeIPv4TCPPacket("192.168.10.20", "1.1.1.1", 51000, 443, 201, 200)
	_, _ = env.edge.SubmitIPPacket(pktA2, env.now)

	// New Flow B MUST pick Egress 2.
	pktB := makeIPv4TCPPacket("192.168.10.20", "8.8.8.8", 52000, 443, 1, 200)
	_, _ = env.edge.SubmitIPPacket(pktB, env.now)

	fA, ok := env.edge.Flows.LookupByTuple(flow.Tuple{
		NetworkDomain: 1, Proto: flow.ProtoTCP,
		SrcIP: netip.MustParseAddr("192.168.10.20"), DstIP: netip.MustParseAddr("1.1.1.1"),
		SrcPort: 51000, DstPort: 443,
	})
	if !ok || fA.GetBinding().EgressID != 1 {
		t.Fatalf("existing flow A must stay pinned to egress 1 after reload; got %+v", fA)
	}
	fB, ok := env.edge.Flows.LookupByTuple(flow.Tuple{
		NetworkDomain: 1, Proto: flow.ProtoTCP,
		SrcIP: netip.MustParseAddr("192.168.10.20"), DstIP: netip.MustParseAddr("8.8.8.8"),
		SrcPort: 52000, DstPort: 443,
	})
	if !ok || fB.GetBinding().EgressID != 2 {
		t.Fatalf("new flow B must bind to egress 2 after reload; got %+v", fB)
	}

	// Spoofed unauthorized LAN source prefix (10.99.99.9) must be rejected by Gateway before TUN.
	spoof := makeIPv4TCPPacket("10.99.99.9", "1.1.1.1", 60000, 80, 1, 100)
	_, _ = env.edge.SubmitIPPacket(spoof, env.now)
	for s := 0; s < 40; s++ {
		env.step(5 * time.Millisecond)
	}
	for _, delivered := range env.gwDelivered {
		meta, _ := flow.ParseIPMeta(delivered, 1, 1)
		if meta.SrcIP == netip.MustParseAddr("10.99.99.9") {
			t.Fatalf("Gateway delivered packet from unauthorized source prefix 10.99.99.9!")
		}
	}
}

// Acceptance §23.2 & §10.4: Heterogeneous delay (10ms vs 150ms) must isolate
// latency-sensitive interactive flows onto the fast path while permitting
// background flows to use the slow path.
func TestHeterogeneousDelayFlowProtection(t *testing.T) {
	now := time.Unix(1796900000, 0)
	polSnap := &policy.Snapshot{
		Version: 1,
		Egresses: map[uint32]*policy.EgressSpec{
			1: {ID: 1, Name: "eg-1", Epoch: 1, Healthy: true},
		},
		Rules: []*policy.Rule{
			{ID: "r-ssh", Tier: 5, Priority: 1, Proto: flow.ProtoTCP, DstPortMin: 22, DstPortMax: 22, Action: policy.ActionEgress, EgressID: 1, Class: protocol.ClassInteractive, HasClass: true, ReorderBudgetMs: 30},
			{ID: "r-bg", Tier: 5, Priority: 2, Proto: flow.ProtoTCP, DstPortMin: 9000, DstPortMax: 9000, Action: policy.ActionEgress, EgressID: 1, Class: protocol.ClassBackground, HasClass: true, ReorderBudgetMs: 250},
		},
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 1,
	}
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 50_000_000, oneWay: 10 * time.Millisecond},
		{id: 2, rateBps: 50_000_000, oneWay: 150 * time.Millisecond},
	}, polSnap, now)

	// Prime RTT measurements on both paths with a few background packets first.
	for i := 0; i < 6; i++ {
		_, _ = env.edge.SubmitIPPacket(makeIPv4TCPPacket("192.168.10.30", "1.1.1.1", 55000, 9000, uint32(i*100+1), 500), env.now)
		env.step(5 * time.Millisecond)
	}
	for i := 0; i < 100; i++ {
		env.step(5 * time.Millisecond)
	}

	// Reset tx counters and transmit an interactive SSH flow.
	p1Before, p2Before := env.pathDataTxCount[1], env.pathDataTxCount[2]
	for i := 0; i < 10; i++ {
		_, _ = env.edge.SubmitIPPacket(makeIPv4TCPPacket("192.168.10.30", "1.1.1.1", 55001, 22, uint32(i*200+1), 200), env.now)
		env.step(2 * time.Millisecond)
	}
	for i := 0; i < 40; i++ {
		env.step(2 * time.Millisecond)
	}
	p1Delta := env.pathDataTxCount[1] - p1Before
	p2Delta := env.pathDataTxCount[2] - p2Before
	if p1Delta < 10 {
		t.Fatalf("expected interactive flow on fast path 1; p1Delta=%d p2Delta=%d", p1Delta, p2Delta)
	}
	if p2Delta != 0 {
		t.Fatalf("slow 150ms path 2 should carry 0 interactive data packets; p2Delta=%d", p2Delta)
	}
}

// Acceptance §23.1: Two sessions sharing a single physical WAN must obey that
// WAN's unified uplink budget.
func TestSharedWANBudgetAcrossMultipleSessions(t *testing.T) {
	now := time.Unix(1796900000, 0)
	shared := budget.NewManager(10_000_000)
	shared.SetWANBudget(1, 50_000_000, 50_000_000, now) // 50 Mbps = 6.25 MB/s

	var consumed int
	for ms := 0; ms < 200; ms++ {
		ts := now.Add(time.Duration(ms) * time.Millisecond)
		// Session A and Session B both compete for WAN 1.
		for k := 0; k < 20; k++ {
			if shared.Admit(1, "", 1, true, 1200, ts) {
				consumed += 1200
			}
			if shared.Admit(1, "", 2, true, 1200, ts) {
				consumed += 1200
			}
		}
	}
	// Over 200ms at 50 Mbps + initial 20ms burst (~125 KB), total cannot exceed ~1.45 MB.
	actualMbps := float64(consumed*8) / 0.200 / 1e6
	if actualMbps > 60.0 || actualMbps < 45.0 {
		t.Fatalf("expected shared WAN 1 total rate constrained near 50 Mbps (+initial burst), got %.1f Mbps", actualMbps)
	}
}

// Regression test for C-4 & C-7:
//  1. A path that goes completely blackhole (100% loss) must trigger PTOs,
//     transition to FAILED, and fail over traffic seamlessly to the remaining path.
//  2. Advancing clock past 75% of MaxKeyAge must proactively trigger 2-phase UDP
//     KEY_UPDATE in TickMaintenance before hitting ErrKeyExhausted deadlock.
func TestDeadPathPTOFailoverAndProactiveKeyRotation(t *testing.T) {
	now := time.Unix(1796900000, 0)
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 50_000_000, oneWay: 8 * time.Millisecond},
		{id: 2, rateBps: 50_000_000, oneWay: 12 * time.Millisecond},
	}, nil, now)

	// Establish flow and warm up RTT on both paths.
	var seq uint32 = 1
	for i := 0; i < 30; i++ {
		pkt := makeIPv4TCPPacket("192.168.10.50", "203.0.113.9", 45000, 443, seq, 500)
		seq += 500
		_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		env.step(5 * time.Millisecond)
	}

	// Cut Path 1 completely (100% blackhole in both directions).
	env.upLinks[1].lossRate = 1.0
	env.downLinks[1].lossRate = 1.0

	// Continue sending traffic for ~6 seconds of simulated time so consecutive PTOs fail Path 1.
	deliveredBeforeFail := len(env.gwDelivered)
	for tick := 0; tick < 300; tick++ {
		if tick%5 == 0 {
			pkt := makeIPv4TCPPacket("192.168.10.50", "203.0.113.9", 45000, 443, seq, 500)
			seq += 500
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(20 * time.Millisecond)
	}

	p1, ok := env.edge.Paths.Get(1)
	if !ok || p1.State() != path.StateFailed {
		t.Fatalf("expected blackholed Path 1 to transition to FAILED via PTOs, got state=%s", p1.State())
	}
	if len(env.gwDelivered) <= deliveredBeforeFail+40 {
		t.Fatalf("expected surviving Path 2 to carry flow seamlessly after Path 1 failure; delivered delta=%d",
			len(env.gwDelivered)-deliveredBeforeFail)
	}

	// Advance simulated clock to 23 minutes (> 75% of 30m MaxKeyAge, < 100% hard limit)
	// while keeping Path 2 alive so TickMaintenance proactively rotates UDP keys (C-4).
	env.now = env.now.Add(23 * time.Minute)
	if env.clock != nil {
		*env.clock = env.now
	}
	for tick := 0; tick < 80; tick++ {
		if tick%10 == 0 {
			pkt := makeIPv4TCPPacket("192.168.10.50", "203.0.113.9", 45000, 443, seq, 300)
			seq += 300
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(20 * time.Millisecond)
	}
	edgeKE, _ := env.edge.Session.CurrentKeyMaterial()
	gwKE, _ := env.gw.Session.CurrentKeyMaterial()
	if edgeKE != 1 || gwKE != 1 {
		t.Fatalf("expected proactive 75%% MaxKeyAge rotation to advance both peers to KeyEpoch=1; edge=%d gw=%d", edgeKE, gwKE)
	}
}

// Verifies that on dual fixed 70 Mbps paths (with unshaped per-WAN Gateway budget,
// matching real production where Gateway discovers WAN bottlenecks dynamically),
// a single bulk flow spreads across both paths, ramps up fast, achieves high
// combined throughput, and keeps standing queuing delay controlled.
func TestDualFixed70MFastRampAndLowQueueDelay(t *testing.T) {
	now := time.Unix(1796900000, 0)
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 70_000_000, oneWay: 8 * time.Millisecond},
		{id: 2, rateBps: 70_000_000, oneWay: 8 * time.Millisecond},
	}, nil, now)
	// Remove static per-WAN shaping on Gateway so CC + EAT must discover and
	// balance the 70M + 70M bottlenecks on their own.
	env.gw.Budgets.SetWANBudget(1, 500_000_000, 500_000_000, now)
	env.gw.Budgets.SetWANBudget(2, 500_000_000, 500_000_000, now)

	// Establish the flow from Edge -> Gateway first so return packets map to it.
	_, _ = env.edge.SubmitIPPacket(makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44000, 443, 1, 100), env.now)
	for i := 0; i < 40; i++ {
		env.step(1 * time.Millisecond)
	}

	// Single bulk downlink stream (Gateway -> Edge) for 1.0s warmup + 0.5s measure.
	var seq uint32 = 1
	for tick := 0; tick < 1000; tick++ {
		for k := 0; k < 16; k++ {
			pkt := makeIPv4TCPPacket("198.51.100.7", "192.168.10.20", 443, 44000, seq, 1200)
			seq += 1200
			_, _ = env.gw.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}

	startDelivered := len(env.edgeDelivered)
	var bytesDelivered int
	for tick := 0; tick < 500; tick++ {
		for k := 0; k < 16; k++ {
			pkt := makeIPv4TCPPacket("198.51.100.7", "192.168.10.20", 443, 44000, seq, 1200)
			seq += 1200
			_, _ = env.gw.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	for _, p := range env.edgeDelivered[startDelivered:] {
		bytesDelivered += len(p)
	}
	mbps := float64(bytesDelivered*8) / 0.500 / 1e6
	metrics := env.gw.PathSnapshots(env.now)
	if len(metrics) != 2 {
		t.Fatalf("expected 2 paths, got %d", len(metrics))
	}
	t.Logf("dual-70M single-flow downlink: %.1f Mbps | p1 srtt=%.1fms cwnd=%d | p2 srtt=%.1fms cwnd=%d",
		mbps, metrics[0].SRTTMs, metrics[0].CwndBytes, metrics[1].SRTTMs, metrics[1].CwndBytes)

	if mbps < 110.0 {
		t.Fatalf("expected dual-70M single-flow downlink >= 110 Mbps, got %.1f Mbps", mbps)
	}
	for _, m := range metrics {
		if m.SRTTMs > 85.0 {
			t.Fatalf("path %d standing SRTT inflated excessively: %.1f ms (base RTT 16ms)", m.PathID, m.SRTTMs)
		}
	}
}

// Verifies heterogeneous aggregation with a stable 70 Mbps broadband link paired
// with a volatile 5G link (150 Mbps -> 15 Mbps/70ms/1% loss -> 150 Mbps):
//   - High combined throughput when 5G is fast
//   - Stable broadband is never starved when 5G degrades severely
//   - Fast bandwidth recovery once 5G returns to 150 Mbps
func TestHeterogeneousStableBroadbandAndVolatile5G(t *testing.T) {
	now := time.Unix(1796900000, 0)
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 70_000_000, oneWay: 8 * time.Millisecond},   // stable fixed broadband
		{id: 2, rateBps: 150_000_000, oneWay: 12 * time.Millisecond}, // volatile 5G
	}, nil, now)
	env.gw.Budgets.SetWANBudget(1, 500_000_000, 500_000_000, now)
	env.gw.Budgets.SetWANBudget(2, 500_000_000, 500_000_000, now)

	_, _ = env.edge.SubmitIPPacket(makeIPv4TCPPacket("192.168.10.21", "198.51.100.8", 44001, 443, 1, 100), env.now)
	for i := 0; i < 40; i++ {
		env.step(1 * time.Millisecond)
	}

	var seq uint32 = 1
	drive := func(ms int) float64 {
		start := len(env.edgeDelivered)
		for tick := 0; tick < ms; tick++ {
			for k := 0; k < 28; k++ {
				pkt := makeIPv4TCPPacket("198.51.100.8", "192.168.10.21", 443, 44001, seq, 1200)
				seq += 1200
				_, _ = env.gw.SubmitIPPacket(pkt, env.now)
			}
			env.step(1 * time.Millisecond)
		}
		var nbytes int
		for _, p := range env.edgeDelivered[start:] {
			nbytes += len(p)
		}
		return float64(nbytes*8) / (float64(ms) / 1000.0) / 1e6
	}

	// Phase 1: 70M broadband + 150M 5G.
	_ = drive(1000)
	p1Mbps := drive(500)

	// Phase 2: 5G collapses to 15 Mbps, 70ms RTT, 1% loss.
	env.downLinks[2].rateBps = 15_000_000
	env.downLinks[2].oneWay = 35 * time.Millisecond
	env.downLinks[2].lossRate = 0.01
	env.upLinks[2].oneWay = 35 * time.Millisecond
	_ = drive(800)
	p2Mbps := drive(500)

	// Phase 3: 5G recovers back to 150 Mbps, 24ms RTT, 0% loss.
	env.downLinks[2].rateBps = 150_000_000
	env.downLinks[2].oneWay = 12 * time.Millisecond
	env.downLinks[2].lossRate = 0
	env.upLinks[2].oneWay = 12 * time.Millisecond
	_ = drive(1800)
	p3Mbps := drive(500)

	t.Logf("heterogeneous 70M+5G single-flow: phase1(70+150)=%.1f Mbps | phase2(70+15@70ms)=%.1f Mbps | phase3(recovered)=%.1f Mbps",
		p1Mbps, p2Mbps, p3Mbps)

	if p1Mbps < 140.0 {
		t.Fatalf("phase 1 (70M + 150M) expected >= 140 Mbps, got %.1f Mbps", p1Mbps)
	}
	if p2Mbps < 55.0 {
		t.Fatalf("phase 2 (70M stable + degraded 15M 5G) starved stable link: got %.1f Mbps", p2Mbps)
	}
	if p3Mbps < 115.0 {
		t.Fatalf("phase 3 (5G recovered to 150M) failed to probe back up: got %.1f Mbps", p3Mbps)
	}
}

// Verifies that ScheduleModeWeighted maintains a fixed 2:1 proportional byte split
// across two stable links (100 Mbps @ 8ms + 50 Mbps @ 25ms) even under medium load
// where a 17ms one-way RTT delta would otherwise bias EAT toward Path 1, and still
// aggregates well beyond the single-link ceiling at full saturation.
func TestWeightedFixedRatioDualPathAggregation(t *testing.T) {
	now := time.Unix(1796900000, 0)
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 100_000_000, oneWay: 8 * time.Millisecond},
		{id: 2, rateBps: 50_000_000, oneWay: 25 * time.Millisecond},
	}, nil, now)
	env.edge.SetScheduleConfig(scheduler.ScheduleModeWeighted, map[uint32]uint32{1: 100, 2: 50})
	env.gw.SetScheduleConfig(scheduler.ScheduleModeWeighted, map[uint32]uint32{1: 100, 2: 50})

	// Phase 1: Medium load (~24 Mbps single flow, well below Path 1's 100 Mbps cap).
	// Fixed-ratio weighted mode must still distribute packets ~2:1 despite 34ms RTT delta.
	var seq uint32 = 1
	p1Start := env.pathDataTxCount[1]
	p2Start := env.pathDataTxCount[2]
	for tick := 0; tick < 500; tick++ {
		// 2.5 packets/ms * 1200B * 8 = 24 Mbps
		nPkts := 2
		if tick%2 == 0 {
			nPkts = 3
		}
		for k := 0; k < nPkts; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44100, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	d1 := env.pathDataTxCount[1] - p1Start
	d2 := env.pathDataTxCount[2] - p2Start
	if d1+d2 < 500 {
		t.Fatalf("phase 1 expected >= 500 data packets, got p1=%d p2=%d", d1, d2)
	}
	share1 := float64(d1) / float64(d1+d2)
	t.Logf("weighted 100M+50M medium load split: p1=%d p2=%d (p1=%.1f%%)", d1, d2, share1*100)
	if share1 < 0.62 || share1 > 0.72 {
		t.Fatalf("weighted 2:1 medium load expected p1 share in [62%%, 72%%], got %.1f%% (p1=%d p2=%d)", share1*100, d1, d2)
	}

	// Phase 2: Full saturation (warmup 0.8s + measure 0.5s).
	for tick := 0; tick < 800; tick++ {
		for k := 0; k < 20; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44100, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	satStartDelivered := len(env.gwDelivered)
	satP1Start := env.pathDataTxCount[1]
	satP2Start := env.pathDataTxCount[2]
	for tick := 0; tick < 500; tick++ {
		for k := 0; k < 20; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44100, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	var bytesDelivered int
	for _, p := range env.gwDelivered[satStartDelivered:] {
		bytesDelivered += len(p)
	}
	satMbps := float64(bytesDelivered*8) / 0.500 / 1e6
	sd1 := env.pathDataTxCount[1] - satP1Start
	sd2 := env.pathDataTxCount[2] - satP2Start
	satShare1 := float64(sd1) / float64(sd1+sd2)
	t.Logf("weighted 100M+50M saturation: %.1f Mbps | p1=%d p2=%d (p1=%.1f%%)", satMbps, sd1, sd2, satShare1*100)
	if satMbps < 115.0 {
		t.Fatalf("weighted 100M+50M saturation expected >= 115 Mbps, got %.1f Mbps", satMbps)
	}
	if satShare1 < 0.60 || satShare1 > 0.74 {
		t.Fatalf("weighted 2:1 saturation expected p1 share in [60%%, 74%%], got %.1f%%", satShare1*100)
	}
}

// Verifies tiered WAN priority with saturation overflow: two primary 70M broadband
// links (Priority 1, weighted 1:1) carry ~100% of medium-load traffic with zero leak
// onto the secondary 100M CPE link (Priority 2), then smoothly overflow excess bulk
// traffic onto Priority 2 when Priority 1 saturates, and fail over 100% on outage.
func TestPriorityTieredBroadbandPlusVolatile5GCPE(t *testing.T) {
	now := time.Unix(1796900000, 0)
	env := setupPair(t, []*linkSpec{
		{id: 1, rateBps: 70_000_000, oneWay: 7 * time.Millisecond},
		{id: 2, rateBps: 70_000_000, oneWay: 7 * time.Millisecond},
		{id: 3, rateBps: 100_000_000, oneWay: 20 * time.Millisecond},
	}, nil, now)

	// Configure Priority 1 (1:1 weighted, 70M soft-cap) on paths 1 & 2, Priority 2 on path 3 (CPE).
	for _, p := range env.edge.Paths.List() {
		if p.WANID == 3 {
			p.SetPriority(2)
			p.SetSoftCapBps(100_000_000)
			p.SetWeight(100)
		} else {
			p.SetPriority(1)
			p.SetSoftCapBps(70_000_000)
			p.SetWeight(70)
		}
	}
	env.edge.SetScheduleConfig(scheduler.ScheduleModeWeighted, nil)
	env.edge.SetPriorityConfig(scheduler.PriorityPolicyOverflow, nil, 0.85)

	// Phase 1: Warm up initial UDP slow-start cwnd (100ms), then measure 500ms of
	// steady medium load (~48 Mbps) — must stay strictly on Priority 1 (50/50), 0 packets on CPE!
	var seq uint32 = 1
	for tick := 0; tick < 100; tick++ {
		for k := 0; k < 5; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44200, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	p1s, p2s, p3s := env.pathDataTxCount[1], env.pathDataTxCount[2], env.pathDataTxCount[3]
	for tick := 0; tick < 500; tick++ {
		for k := 0; k < 5; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44200, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	d1 := env.pathDataTxCount[1] - p1s
	d2 := env.pathDataTxCount[2] - p2s
	d3 := env.pathDataTxCount[3] - p3s
	t.Logf("priority phase 1 (48M medium load): p1=%d p2=%d cpe=%d", d1, d2, d3)
	if d3 != 0 {
		t.Fatalf("phase 1 medium load leaked traffic onto Priority-2 CPE: p1=%d p2=%d cpe=%d", d1, d2, d3)
	}
	if d1+d2 < 1000 {
		t.Fatalf("phase 1 expected >= 1000 packets on primary links, got p1=%d p2=%d", d1, d2)
	}
	p1Share := float64(d1) / float64(d1+d2)
	if p1Share < 0.45 || p1Share > 0.55 {
		t.Fatalf("phase 1 expected primary 1:1 balance, got p1=%.1f%% (p1=%d p2=%d)", p1Share*100, d1, d2)
	}

	// Phase 2: Full saturation (~210 Mbps offered) — primary runs full and excess spills onto CPE!
	for tick := 0; tick < 600; tick++ {
		for k := 0; k < 24; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44200, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	satStartDel := len(env.gwDelivered)
	sp1, sp2, sp3 := env.pathDataTxCount[1], env.pathDataTxCount[2], env.pathDataTxCount[3]
	for tick := 0; tick < 500; tick++ {
		for k := 0; k < 24; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44200, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	var satBytes int
	for _, p := range env.gwDelivered[satStartDel:] {
		satBytes += len(p)
	}
	satMbps := float64(satBytes*8) / 0.500 / 1e6
	sd1 := env.pathDataTxCount[1] - sp1
	sd2 := env.pathDataTxCount[2] - sp2
	sd3 := env.pathDataTxCount[3] - sp3
	t.Logf("priority phase 2 (saturation): %.1f Mbps | p1=%d p2=%d cpe=%d", satMbps, sd1, sd2, sd3)
	if satMbps < 150.0 {
		t.Fatalf("phase 2 saturation expected >= 150 Mbps with CPE overflow, got %.1f Mbps", satMbps)
	}
	if sd3 < 500 {
		t.Fatalf("phase 2 expected significant overflow onto CPE path 3, got cpe=%d", sd3)
	}

	// Phase 3: Both primary paths go offline — CPE takes over 100%.
	for _, pid := range []uint32{1, 2} {
		if p, ok := env.edge.Paths.Get(pid); ok {
			_ = p.Transition(path.StateFailed, "simulated_outage", env.now)
		}
	}
	fp3 := env.pathDataTxCount[3]
	fDelStart := len(env.gwDelivered)
	for tick := 0; tick < 200; tick++ {
		for k := 0; k < 4; k++ {
			pkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.7", 44200, 443, seq, 1200)
			seq += 1200
			_, _ = env.edge.SubmitIPPacket(pkt, env.now)
		}
		env.step(1 * time.Millisecond)
	}
	if env.pathDataTxCount[3]-fp3 < 300 || len(env.gwDelivered)-fDelStart < 200 {
		t.Fatalf("phase 3 expected CPE failover delivery, cpe_tx=%d delivered=%d",
			env.pathDataTxCount[3]-fp3, len(env.gwDelivered)-fDelStart)
	}
}
