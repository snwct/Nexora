// SPDX-License-Identifier: GPL-3.0-or-later

package netlab

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/device"
	"github.com/nexora-net/nexora/internal/engine"
	"github.com/nexora-net/nexora/internal/mihomo"
	"github.com/nexora-net/nexora/internal/path"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/recovery"
	"github.com/nexora-net/nexora/internal/relay"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
)

func makeIPv6TCPPacket(srcIP, dstIP string, srcPort, dstPort uint16, seq uint32, payloadLen int) []byte {
	total := 40 + 20 + payloadLen
	p := make([]byte, total)
	p[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(p[4:6], uint16(20+payloadLen))
	p[6] = 6 // TCP
	p[7] = 64
	s := netip.MustParseAddr(srcIP).As16()
	d := netip.MustParseAddr(dstIP).As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	binary.BigEndian.PutUint16(p[40:42], srcPort)
	binary.BigEndian.PutUint16(p[42:44], dstPort)
	binary.BigEndian.PutUint32(p[44:48], seq)
	p[52] = 0x50
	return p
}

type threeHopEnv struct {
	now          time.Time
	clock        *time.Time
	devices      *device.Directory
	edgePolicy   *policy.Engine
	edgeNode     *engine.Node
	mainInNode   *engine.Node
	mainRouter   *relay.Router
	mainOutNode  *engine.Node
	hkNode       *engine.Node
	hkRouter     *relay.Router
	edgeReceived [][]byte
	mainLocalOut [][]byte
	hkLocalOut   [][]byte
}

func (e *threeHopEnv) pump(steps int, dt time.Duration) {
	for i := 0; i < steps; i++ {
		e.now = e.now.Add(dt)
		*e.clock = e.now

		// 1. Edge -> Main Gateway (multi-path UDP)
		for _, dg := range e.edgeNode.StepTransmit(e.now, 32) {
			res := e.mainInNode.HandleInboundDatagram(netip.MustParseAddrPort("198.51.100.2:40000"), dg.Wire, e.now)
			for _, dp := range res.DeliverIP {
				if writeLocal, _ := e.mainRouter.HandleInboundDelivered(e.mainInNode, dp, e.now); writeLocal {
					e.mainLocalOut = append(e.mainLocalOut, dp.Data)
				}
			}
			for _, imm := range res.ImmediateOut {
				_ = e.edgeNode.HandleInboundDatagram(netip.MustParseAddrPort("198.51.100.10:4433"), imm.Wire, e.now)
			}
		}

		// 2. Main Gateway outbound relay -> HK Gateway
		if e.mainOutNode != nil {
			for _, dg := range e.mainOutNode.StepTransmit(e.now, 32) {
				res := e.hkNode.HandleInboundDatagram(netip.MustParseAddrPort("198.51.100.10:41000"), dg.Wire, e.now)
				for _, dp := range res.DeliverIP {
					if writeLocal, _ := e.hkRouter.HandleInboundDelivered(e.hkNode, dp, e.now); writeLocal {
						e.hkLocalOut = append(e.hkLocalOut, dp.Data)
					}
				}
				for _, imm := range res.ImmediateOut {
					_ = e.mainOutNode.HandleInboundDatagram(netip.MustParseAddrPort("203.0.113.50:4433"), imm.Wire, e.now)
				}
			}
		}

		// 3. HK Gateway downlink -> Main Gateway outbound relay -> HandleRelayReturn -> Main Inbound Node
		for _, dg := range e.hkNode.StepTransmit(e.now, 32) {
			if e.mainOutNode != nil {
				res := e.mainOutNode.HandleInboundDatagram(netip.MustParseAddrPort("203.0.113.50:4433"), dg.Wire, e.now)
				for _, dp := range res.DeliverIP {
					e.mainRouter.HandleRelayReturn(e.mainOutNode, dp, e.now)
				}
				for _, imm := range res.ImmediateOut {
					_ = e.hkNode.HandleInboundDatagram(netip.MustParseAddrPort("198.51.100.10:41000"), imm.Wire, e.now)
				}
			}
		}

		// 4. Main Gateway downlink -> Edge
		for _, dg := range e.mainInNode.StepTransmit(e.now, 32) {
			res := e.edgeNode.HandleInboundDatagram(netip.MustParseAddrPort("198.51.100.10:4433"), dg.Wire, e.now)
			for _, dp := range res.DeliverIP {
				e.edgeReceived = append(e.edgeReceived, dp.Data)
			}
			for _, imm := range res.ImmediateOut {
				_ = e.mainInNode.HandleInboundDatagram(netip.MustParseAddrPort("198.51.100.2:40000"), imm.Wire, e.now)
			}
		}

		// 5. Maintenance ticks
		for _, dp := range e.mainInNode.TickMaintenance(e.now) {
			if writeLocal, _ := e.mainRouter.HandleInboundDelivered(e.mainInNode, dp, e.now); writeLocal {
				e.mainLocalOut = append(e.mainLocalOut, dp.Data)
			}
		}
		if e.mainOutNode != nil {
			for _, dp := range e.mainOutNode.TickMaintenance(e.now) {
				e.mainRouter.HandleRelayReturn(e.mainOutNode, dp, e.now)
			}
		}
		for _, dp := range e.hkNode.TickMaintenance(e.now) {
			if writeLocal, _ := e.hkRouter.HandleInboundDelivered(e.hkNode, dp, e.now); writeLocal {
				e.hkLocalOut = append(e.hkLocalOut, dp.Data)
			}
		}
		for _, dp := range e.edgeNode.TickMaintenance(e.now) {
			e.edgeReceived = append(e.edgeReceived, dp.Data)
		}
	}
}

func newPairedNodes(t *testing.T, cred security.Credential, clientNodeID, serverNodeID string, devs *device.Directory, pol *policy.Engine, clk *time.Time, numPaths int) (*engine.Node, *engine.Node) {
	t.Helper()
	var sid [16]byte
	sid[0] = 0x55
	var root [32]byte
	root[0] = 0x77
	egs := []protocol.AuthorizedEgress{{EgressID: 1, EgressEpoch: 1, UplinkRateBps: 100_000_000, DownlinkRateBps: 100_000_000, IPv6Mode: 2}}
	cBoot := &security.BootstrapResult{SessionID: sid, SessionEpoch: 1, SessionRoot: root, Credential: cred, NegotiatedCaps: protocol.AllSupportedCapsV1}
	sBoot := &security.BootstrapResult{SessionID: sid, SessionEpoch: 1, SessionRoot: root, Credential: cred, NegotiatedCaps: protocol.AllSupportedCapsV1}
	cSess := session.New(session.Config{Bootstrap: cBoot, RoleIsGateway: false, MaxFlows: 1024, MaxPaths: 8, Egresses: egs, NowFunc: func() time.Time { return *clk }})
	sSess := session.New(session.Config{Bootstrap: sBoot, RoleIsGateway: true, MaxFlows: 1024, MaxPaths: 8, Egresses: egs, NowFunc: func() time.Time { return *clk }})

	cNode := engine.NewNode(engine.NodeConfig{Role: engine.RoleEdge, LocalNodeID: clientNodeID, Session: cSess, Policy: pol, Devices: devs, Recovery: recovery.DefaultPolicy(), NowFunc: func() time.Time { return *clk }})
	sNode := engine.NewNode(engine.NodeConfig{Role: engine.RoleGateway, LocalNodeID: serverNodeID, Session: sSess, Recovery: recovery.DefaultPolicy(), NowFunc: func() time.Time { return *clk }})

	ke, sec := cSess.CurrentKeyMaterial()
	for i := 1; i <= numPaths; i++ {
		pid := uint32(i)
		cp := path.NewPath(path.PathConfig{SessionID: cSess.ID, SessionEpoch: 1, KeyEpoch: ke, EpochSecret: sec, ID: pid, Epoch: 1, WANID: pid, WANName: "wan", AddrFamily: 4, Carrier: protocol.CarrierNativeUDP, RemoteAddr: netip.MustParseAddrPort("198.51.100.10:4433")})
		sp := path.NewPath(path.PathConfig{SessionID: sSess.ID, SessionEpoch: 1, KeyEpoch: ke, EpochSecret: sec, ID: pid, Epoch: 1, WANID: pid, WANName: "wan", AddrFamily: 4, Carrier: protocol.CarrierNativeUDP, RemoteAddr: netip.MustParseAddrPort("198.51.100.2:40000")})
		cp.MarkVerified()
		sp.MarkVerified()
		_ = cp.Transition(path.StateValidating, "", *clk)
		_ = cp.Transition(path.StateWarmup, "", *clk)
		_ = cp.Transition(path.StateActive, "", *clk)
		_ = sp.Transition(path.StateValidating, "", *clk)
		_ = sp.Transition(path.StateWarmup, "", *clk)
		_ = sp.Transition(path.StateActive, "", *clk)
		_ = cNode.AddPath(cp, "", true)
		_ = sNode.AddPath(sp, "", true)
	}
	return cNode, sNode
}

// End-to-end 3-node acceptance test matching the user specification:
// Home Edge (devices + MAC/IPv4/IPv6 + DNSCache ambiguity)
//   -> Main Gateway (tag -> Mihomo sub-rules -> local exit OR HK-NEXT relay)
//   -> HK Gateway (terminal exit preserving origin_edge_id + device_id + tags)
//   + return path without rule re-evaluation
//   + live tag change (existing flow stays pinned, new flow uses new tag, explicit close cuts over)
//   + HK outage fail-closed (never silently leaks HK traffic to Main Gateway DIRECT).
func TestThreeNodeDeviceTagMihomoSubRulesAndRelayAcceptance(t *testing.T) {
	now := time.Unix(1796900000, 0)
	clk := now

	// 1. Edge Device Directory: Sherry-Mac (MAC-bound, smart-route + unauthorized tag test), LivingRoom-TV (untagged).
	devs := device.NewDirectory(device.CompileSnapshot("home-router", 1, []device.Entry{
		{
			ID:                "device-001",
			Name:              "Sherry-Mac",
			MACs:              []string{"aa:bb:cc:dd:ee:01"},
			Tags:              []string{"personal", "smart-route", "untrusted-evil-tag"},
			RequireTagRouting: true,
		},
		{
			ID:   "device-002",
			Name: "LivingRoom-TV",
			IPs:  []netip.Addr{netip.MustParseAddr("192.168.10.30")},
		},
	}), nil)
	devs.ObserveNeighbor(device.ObservedPeer{IP: netip.MustParseAddr("192.168.10.20"), MAC: "aa:bb:cc:dd:ee:01", Source: "arp", UpdatedAt: now})
	devs.ObserveNeighbor(device.ObservedPeer{IP: netip.MustParseAddr("fd7e:6e78:10::20"), MAC: "aa:bb:cc:dd:ee:01", Source: "neigh", UpdatedAt: now})

	// Edge DNSCache with unambiguous hints + one ambiguous shared CDN IP.
	dnsCache := policy.NewDNSCache(256)
	dnsCache.Record("news.qq.com", netip.MustParseAddr("198.51.100.88"), netip.MustParseAddr("192.168.10.20"), 5*time.Minute, "dns_client", now)
	dnsCache.Record("www.google.com", netip.MustParseAddr("142.250.190.46"), netip.MustParseAddr("192.168.10.20"), 5*time.Minute, "dns_client", now)
	// Shared CDN IP 203.0.113.99 resolves to TWO distinct domains for Sherry-Mac -> MUST be treated as ambiguous/unknown!
	dnsCache.Record("news.qq.com", netip.MustParseAddr("203.0.113.99"), netip.MustParseAddr("192.168.10.20"), 5*time.Minute, "dns_client", now)
	dnsCache.Record("foreign.cdn.example", netip.MustParseAddr("203.0.113.99"), netip.MustParseAddr("192.168.10.20"), 5*time.Minute, "dns_client", now)

	edgePol := policy.NewEngine(&policy.Snapshot{
		Version: 1,
		Egresses: map[uint32]*policy.EgressSpec{
			1: {ID: 1, Name: "main-tunnel", Epoch: 1, Healthy: true, IPv6Mode: policy.IPv6NAT66},
		},
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 1,
	}, dnsCache)

	// 2. Hop 1: Home Edge <-> Main Gateway (2 WAN paths; server only authorizes personal, smart-route, hk-only).
	credHop1, _ := security.GenerateCredential("home-router", 1, []uint32{1}, []netip.Prefix{
		netip.MustParsePrefix("192.168.10.0/24"),
		netip.MustParsePrefix("fd7e:6e78:10::/48"),
	})
	credHop1.AllowedTags = []string{"personal", "smart-route", "hk-only"}
	credHop1.AllowedRelayTargets = []string{"HK-NEXT"}
	edgeNode, mainInNode := newPairedNodes(t, credHop1, "home-router", "gw-main", devs, edgePol, &clk, 2)

	// 3. Hop 2: Main Gateway outbound relay <-> HK Gateway (HK preserves all tags for visibility).
	credHop2, _ := security.GenerateCredential("main-to-hk", 1, []uint32{1}, []netip.Prefix{
		netip.MustParsePrefix("192.168.10.0/24"),
		netip.MustParsePrefix("fd7e:6e78:10::/48"),
	})
	credHop2.AllowedTags = []string{"*"}
	mainOutNode, hkNode := newPairedNodes(t, credHop2, "gw-main", "gw-hk", nil, nil, &clk, 2)

	// 4. Compile native Mihomo rules on Main Gateway & HK Gateway.
	mainMihomo, err := mihomo.Compile(mihomo.Spec{
		Enabled:     true,
		GeoIPData:   map[string][]string{"CN": {"223.5.5.0/24", "2400:3200::/32"}},
		GeoSiteData: map[string][]string{"cn": {"qq.com"}},
		TagBindings: []mihomo.TagBinding{
			{ID: "bind-hk", Priority: 10, RequireTags: []string{"hk-only"}, Policy: "hk-only"},
			{ID: "bind-smart", Priority: 20, RequireTags: []string{"smart-route"}, Policy: "cn-direct-hk"},
		},
		RulesYAML: `
rules:
  - MATCH,DIRECT

sub-rules:
  cn-direct-hk:
    - GEOSITE,cn,DIRECT
    - GEOIP,CN,DIRECT,no-resolve
    - MATCH,HK-NEXT

  hk-only:
    - MATCH,HK-NEXT
`,
	}, map[string]struct{}{"HK-NEXT": {}})
	if err != nil {
		t.Fatalf("compile main Mihomo: %v", err)
	}
	hkMihomo, err := mihomo.Compile(mihomo.Spec{Enabled: true, Rules: []string{"MATCH,DIRECT"}}, nil)
	if err != nil {
		t.Fatalf("compile hk Mihomo: %v", err)
	}

	mainRouter := relay.NewRouter("gw-main", "主节点直出", "reject", mainMihomo, []relay.TargetSpec{
		{Name: "HK-NEXT", DisplayName: "香港节点", Enabled: true, EgressID: 1, EgressEpoch: 1, OnFailure: "reject"},
	})
	mainRouter.BindTargetNode("HK-NEXT", mainOutNode)
	hkRouter := relay.NewRouter("gw-hk", "香港出口", "reject", hkMihomo, nil)

	mainInNode.SetOnFlowClosed(func(fid uint64) { mainRouter.OnFlowClosed(mainInNode, fid, clk) })
	mainOutNode.SetOnFlowClosed(func(fid uint64) { mainRouter.OnFlowClosed(mainOutNode, fid, clk) })

	env := &threeHopEnv{
		now:         now,
		clock:       &clk,
		devices:     devs,
		edgePolicy:  edgePol,
		edgeNode:    edgeNode,
		mainInNode:  mainInNode,
		mainRouter:  mainRouter,
		mainOutNode: mainOutNode,
		hkNode:      hkNode,
		hkRouter:    hkRouter,
	}

	// --- Scenario A: LivingRoom-TV (untagged) visits Google -> Main Gateway DIRECT (never HK) ---
	tvPkt := makeIPv4TCPPacket("192.168.10.30", "142.250.190.46", 50001, 443, 1, 200)
	if _, err := edgeNode.SubmitIPPacket(tvPkt, env.now); err != nil {
		t.Fatalf("submit TV pkt: %v", err)
	}
	env.pump(12, 10*time.Millisecond)
	if len(env.mainLocalOut) != 1 || len(env.hkLocalOut) != 0 {
		t.Fatalf("expected TV to exit Main Gateway only; main=%d hk=%d", len(env.mainLocalOut), len(env.hkLocalOut))
	}

	// --- Scenario B: Sherry-Mac (smart-route) visits CN GEOSITE (news.qq.com) -> Main Gateway DIRECT ---
	cnPkt := makeIPv4TCPPacket("192.168.10.20", "198.51.100.88", 50002, 443, 1, 200)
	if _, err := edgeNode.SubmitIPPacket(cnPkt, env.now); err != nil {
		t.Fatalf("submit CN pkt: %v", err)
	}
	env.pump(12, 10*time.Millisecond)
	if len(env.mainLocalOut) != 2 || len(env.hkLocalOut) != 0 {
		t.Fatalf("expected Sherry-Mac CN domain to exit Main Gateway; main=%d hk=%d", len(env.mainLocalOut), len(env.hkLocalOut))
	}

	// --- Scenario C: Sherry-Mac (smart-route) visits Google -> Relayed to HK Gateway + Return Path ---
	googlePkt := makeIPv4TCPPacket("192.168.10.20", "142.250.190.46", 50003, 443, 1, 200)
	if _, err := edgeNode.SubmitIPPacket(googlePkt, env.now); err != nil {
		t.Fatalf("submit Google pkt: %v", err)
	}
	env.pump(20, 10*time.Millisecond)
	if len(env.mainLocalOut) != 2 || len(env.hkLocalOut) != 1 {
		t.Fatalf("expected Sherry-Mac Google traffic relayed to HK Gateway; main=%d hk=%d", len(env.mainLocalOut), len(env.hkLocalOut))
	}

	// Verify HK Gateway sees preserved origin device identity & authorized tags ONLY (evil tag stripped!).
	hkFlows := hkNode.Flows.SnapshotSummaries(16)
	if len(hkFlows) != 1 {
		t.Fatalf("expected 1 relayed flow on HK Gateway, got %d", len(hkFlows))
	}
	hf := hkFlows[0]
	if hf.OriginEdgeID != "home-router" || hf.DeviceID != "device-001" || hf.DeviceName != "Sherry-Mac" ||
		hf.DomainHint != "www.google.com" || hf.HopBudget != protocol.DefaultFlowHopBudget-1 ||
		hf.ExitDisplay != "香港出口" || !slices.Equal(hf.DeviceTags, []string{"personal", "smart-route"}) {
		t.Fatalf("HK Gateway did not preserve expected origin device/tag context: %+v", hf)
	}

	// Verify return packet from HK internet -> HK TUN -> Main Gateway (no rule re-eval) -> Edge -> Sherry-Mac!
	googleReply := makeIPv4TCPPacket("142.250.190.46", "192.168.10.20", 443, 50003, 10, 300)
	if _, err := hkNode.SubmitIPPacketForEgress(googleReply, 1, env.now); err != nil {
		t.Fatalf("HK submit return pkt: %v", err)
	}
	env.pump(20, 10*time.Millisecond)
	if len(env.edgeReceived) != 1 {
		t.Fatalf("expected 1 return packet delivered back to Edge via relay map, got %d", len(env.edgeReceived))
	}

	// --- Scenario D: Ambiguous shared CDN IP (203.0.113.99) treated as unknown domain -> MATCH,HK-NEXT ---
	cdnPkt := makeIPv4TCPPacket("192.168.10.20", "203.0.113.99", 50004, 443, 1, 150)
	_, _ = edgeNode.SubmitIPPacket(cdnPkt, env.now)
	env.pump(20, 10*time.Millisecond)
	if len(env.hkLocalOut) != 2 {
		t.Fatalf("expected ambiguous CDN IP not falsely matched as GEOSITE,cn (should go HK-NEXT); hk=%d main=%d", len(env.hkLocalOut), len(env.mainLocalOut))
	}

	// --- Scenario E: IPv6 CN GEOIP -> Main DIRECT; IPv6 UDP foreign -> HK Relay + Return ---
	v6CN := makeIPv6TCPPacket("fd7e:6e78:10::20", "2400:3200::1", 51001, 443, 1, 100)
	_, _ = edgeNode.SubmitIPPacket(v6CN, env.now)
	env.pump(12, 10*time.Millisecond)
	if len(env.mainLocalOut) != 3 {
		t.Fatalf("expected IPv6 CN GEOIP to exit Main Gateway; main=%d", len(env.mainLocalOut))
	}
	v6UDP := makeIPv6UDPPacket("fd7e:6e78:10::20", "2606:4700::1111", 51002, 443, 100)
	_, _ = edgeNode.SubmitIPPacket(v6UDP, env.now)
	env.pump(20, 10*time.Millisecond)
	if len(env.hkLocalOut) != 3 {
		t.Fatalf("expected IPv6 UDP foreign to relay to HK Gateway; hk=%d", len(env.hkLocalOut))
	}
	v6UDPReply := makeIPv6UDPPacket("2606:4700::1111", "fd7e:6e78:10::20", 443, 51002, 120)
	if _, err := hkNode.SubmitIPPacketForEgress(v6UDPReply, 1, env.now); err != nil {
		t.Fatalf("HK submit IPv6 UDP return: %v", err)
	}
	env.pump(20, 10*time.Millisecond)
	if len(env.edgeReceived) != 2 {
		t.Fatalf("expected IPv6 UDP return packet delivered to Edge; received=%d", len(env.edgeReceived))
	}

	// --- Scenario F: Modify device tag (smart-route -> hk-only): old flow stays Main, new flow goes HK ---
	devs.Swap(device.CompileSnapshot("home-router", 2, []device.Entry{
		{ID: "device-001", Name: "Sherry-Mac", MACs: []string{"aa:bb:cc:dd:ee:01"}, Tags: []string{"hk-only"}, RequireTagRouting: true},
		{ID: "device-002", Name: "LivingRoom-TV", IPs: []netip.Addr{netip.MustParseAddr("192.168.10.30")}},
	}))
	// Existing CN flow (srcPort 50002) MUST remain pinned to Main Gateway!
	cnPkt2 := makeIPv4TCPPacket("192.168.10.20", "198.51.100.88", 50002, 443, 201, 200)
	_, _ = edgeNode.SubmitIPPacket(cnPkt2, env.now)
	env.pump(12, 10*time.Millisecond)
	if len(env.mainLocalOut) != 4 || len(env.hkLocalOut) != 3 {
		t.Fatalf("existing flow must stay pinned on Main Gateway after tag change; main=%d hk=%d", len(env.mainLocalOut), len(env.hkLocalOut))
	}
	// Brand new CN flow (srcPort 50009) sees updated tag hk-only -> relayed to HK Gateway!
	cnNewFlow := makeIPv4TCPPacket("192.168.10.20", "198.51.100.88", 50009, 443, 1, 200)
	_, _ = edgeNode.SubmitIPPacket(cnNewFlow, env.now)
	env.pump(20, 10*time.Millisecond)
	if len(env.hkLocalOut) != 4 {
		t.Fatalf("new flow after tag change to hk-only must route to HK Gateway; hk=%d main=%d", len(env.hkLocalOut), len(env.mainLocalOut))
	}

	// Explicit device flow close cuts over old flows cleanly.
	closed := edgeNode.CloseFlowsByDevice("home-router", "device-001", env.now)
	if len(closed) == 0 {
		t.Fatalf("expected CloseFlowsByDevice to retire Sherry-Mac active flows")
	}
	env.pump(12, 10*time.Millisecond)

	// --- Scenario G: HK Gateway outage -> fail-closed REJECT (NEVER silently leak to Main DIRECT!) ---
	mainRouter.UnbindTargetNode("HK-NEXT", mainOutNode, env.now)
	env.mainOutNode = nil

	mainCountBeforeOutage := len(env.mainLocalOut)
	hkCountBeforeOutage := len(env.hkLocalOut)
	outagePkt := makeIPv4TCPPacket("192.168.10.20", "142.250.190.46", 59999, 443, 1, 120)
	_, _ = edgeNode.SubmitIPPacket(outagePkt, env.now)
	env.pump(15, 10*time.Millisecond)
	if len(env.mainLocalOut) != mainCountBeforeOutage || len(env.hkLocalOut) != hkCountBeforeOutage {
		t.Fatalf("HK outage with on_failure=reject MUST NOT leak to Main Gateway DIRECT; main delta=%d hk delta=%d",
			len(env.mainLocalOut)-mainCountBeforeOutage, len(env.hkLocalOut)-hkCountBeforeOutage)
	}

	// Meanwhile, untagged LivingRoom-TV (default DIRECT) STILL exits Main Gateway normally!
	tvDuringOutage := makeIPv4TCPPacket("192.168.10.30", "142.250.190.46", 59998, 443, 1, 120)
	_, _ = edgeNode.SubmitIPPacket(tvDuringOutage, env.now)
	env.pump(12, 10*time.Millisecond)
	if len(env.mainLocalOut) != mainCountBeforeOutage+1 {
		t.Fatalf("default DIRECT device (LivingRoom-TV) must still exit Main Gateway during HK outage")
	}
}

func TestMissingRequiredFlowContextRejectedNeverLeakedAsDirect(t *testing.T) {
	now := time.Unix(1796900000, 0)
	clk := now
	cred, _ := security.GenerateCredential("strict-edge", 1, []uint32{1}, []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")})
	cred.RequireFlowContext = true
	_, gwNode := newPairedNodes(t, cred, "strict-edge", "gw-main", nil, nil, &clk, 1)

	// Send legacy 29-byte FlowOpen WITHOUT FlowContext to a Gateway requiring context.
	fo := protocol.FlowOpen{
		ControlMsgID:    1,
		FlowID:          77,
		EgressID:        1,
		EgressEpoch:     1,
		Class:           protocol.ClassBulk,
		Delivery:        protocol.DeliveryBoundedOrdered,
		ReorderBudgetMs: 120,
	}
	// Inject via HandleDegradedFrames or wire frame on path 1.
	wire, _ := protocol.AppendFrame(nil, fo.Encode())
	gwNode.HandleDegradedFrames(1, wire, now)
	if _, exists := gwNode.Flows.LookupByID(77); exists {
		t.Fatalf("Gateway MUST reject FLOW_OPEN missing required FlowContext and never register flow")
	}
}
