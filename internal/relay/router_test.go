// SPDX-License-Identifier: GPL-3.0-or-later

package relay

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/engine"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/mihomo"
	"github.com/nexora-net/nexora/internal/path"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/recovery"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
)

func makeTCPv4(src, dst string, sport, dport uint16) []byte {
	p := make([]byte, 40)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 40)
	p[8] = 64
	p[9] = 6
	s := netip.MustParseAddr(src).As4()
	d := netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[20:22], sport)
	binary.BigEndian.PutUint16(p[22:24], dport)
	p[32] = 0x50
	return p
}

func makeTestNode(role engine.Role, localID string, now time.Time) *engine.Node {
	cred, _ := security.GenerateCredential(localID, 1, []uint32{1}, []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")})
	cred.AllowedTags = []string{"*"}
	var sid [16]byte
	sid[0] = 1
	var root [32]byte
	root[0] = 2
	egs := []protocol.AuthorizedEgress{{EgressID: 1, EgressEpoch: 1}}
	boot := &security.BootstrapResult{SessionID: sid, SessionEpoch: 1, SessionRoot: root, Credential: cred, NegotiatedCaps: protocol.AllSupportedCapsV1}
	sess := session.New(session.Config{Bootstrap: boot, RoleIsGateway: role == engine.RoleGateway, MaxFlows: 128, MaxPaths: 4, Egresses: egs, NowFunc: func() time.Time { return now }})
	n := engine.NewNode(engine.NodeConfig{Role: role, LocalNodeID: localID, Session: sess, Recovery: recovery.DefaultPolicy(), NowFunc: func() time.Time { return now }})
	ke, sec := sess.CurrentKeyMaterial()
	p := path.NewPath(path.PathConfig{SessionID: sid, SessionEpoch: 1, KeyEpoch: ke, EpochSecret: sec, ID: 1, Epoch: 1, WANID: 1, WANName: "w1", AddrFamily: 4, Carrier: protocol.CarrierNativeUDP, RemoteAddr: netip.MustParseAddrPort("198.51.100.1:4433")})
	p.MarkVerified()
	_ = p.Transition(path.StateValidating, "", now)
	_ = p.Transition(path.StateWarmup, "", now)
	_ = p.Transition(path.StateActive, "", now)
	_ = n.AddPath(p, "", true)
	return n
}

func TestRelayRouterFailurePoliciesHopBudgetAndLoopGuard(t *testing.T) {
	now := time.Unix(1796900000, 0)
	eng, err := mihomo.Compile(mihomo.Spec{
		Enabled: true,
		TagBindings: []mihomo.TagBinding{
			{ID: "b1", Priority: 1, RequireTags: []string{"to-hk"}, Policy: "p-hk"},
			{ID: "b2", Priority: 2, RequireTags: []string{"to-dir"}, Policy: "p-dir"},
		},
		Rules: []string{"MATCH,DIRECT"},
		SubRules: map[string][]string{
			"p-hk":  {"MATCH,HK-MAIN"},
			"p-dir": {"MATCH,SG-DIRECT-FALLBACK"},
		},
	}, map[string]struct{}{"HK-MAIN": {}, "HK-BACKUP": {}, "SG-DIRECT-FALLBACK": {}})
	if err != nil {
		t.Fatalf("compile mihomo: %v", err)
	}

	backupNode := makeTestNode(engine.RoleEdge, "gw-main", now)
	router := NewRouter("gw-main", "主节点直出", "reject", eng, []TargetSpec{
		{Name: "HK-MAIN", DisplayName: "香港主节点", Enabled: true, EgressID: 1, EgressEpoch: 1, OnFailure: "fallback", FallbackTarget: "HK-BACKUP"},
		{Name: "HK-BACKUP", DisplayName: "香港备用节点", Enabled: true, EgressID: 1, EgressEpoch: 1, OnFailure: "reject"},
		{Name: "SG-DIRECT-FALLBACK", DisplayName: "新加坡节点", Enabled: true, EgressID: 1, EgressEpoch: 1, OnFailure: "direct"},
	})
	// HK-MAIN is disconnected; HK-BACKUP is connected.
	router.BindTargetNode("HK-BACKUP", backupNode)

	inNode := makeTestNode(engine.RoleGateway, "gw-main", now)
	pkt := makeTCPv4("192.168.10.20", "142.250.190.46", 41001, 443)

	// 1. HK-MAIN down with on_failure=fallback -> routes to healthy HK-BACKUP!
	_, _ = inNode.Flows.RegisterRemote(1, flow.Tuple{NetworkDomain: 1}, flow.RouteBinding{
		EgressID: 1, EgressEpoch: 1, DeviceTags: []string{"to-hk"}, HopBudget: 3, VisitedNodes: []string{"home-router"},
	}, now)
	local, _ := router.HandleInboundDelivered(inNode, engine.DeliveredPacket{EgressID: 1, FlowID: 1, Data: pkt}, now)
	if local {
		t.Fatalf("expected fallback relay to HK-BACKUP, not local TUN")
	}
	f1, _ := inNode.Flows.LookupByID(1)
	if f1.GetBinding().RelayTarget != "HK-BACKUP" {
		t.Fatalf("expected pinned relay target HK-BACKUP, got %+v", f1.GetBinding())
	}

	// 2. SG-DIRECT-FALLBACK down with explicit on_failure=direct -> exits local TUN!
	_, _ = inNode.Flows.RegisterRemote(2, flow.Tuple{NetworkDomain: 1}, flow.RouteBinding{
		EgressID: 1, EgressEpoch: 1, DeviceTags: []string{"to-dir"}, HopBudget: 3, VisitedNodes: []string{"home-router"},
	}, now)
	local2, eg2 := router.HandleInboundDelivered(inNode, engine.DeliveredPacket{EgressID: 1, FlowID: 2, Data: pkt}, now)
	if !local2 || eg2 != 1 {
		t.Fatalf("expected explicit on_failure=direct to exit local TUN, got local=%v eg=%d", local2, eg2)
	}

	// 3. HopBudget == 1 cannot relay further -> rejected (never leaked to local TUN).
	_, _ = inNode.Flows.RegisterRemote(3, flow.Tuple{NetworkDomain: 1}, flow.RouteBinding{
		EgressID: 1, EgressEpoch: 1, DeviceTags: []string{"to-hk"}, HopBudget: 1, VisitedNodes: []string{"home-router"},
	}, now)
	local3, _ := router.HandleInboundDelivered(inNode, engine.DeliveredPacket{EgressID: 1, FlowID: 3, Data: pkt}, now)
	if local3 {
		t.Fatalf("expected HopBudget==1 rejected, not local TUN")
	}
	if _, still := inNode.Flows.LookupByID(3); still {
		t.Fatalf("expected HopBudget-exhausted flow closed")
	}

	// 4. VisitedNodes containing local node -> loop rejected!
	_, _ = inNode.Flows.RegisterRemote(4, flow.Tuple{NetworkDomain: 1}, flow.RouteBinding{
		EgressID: 1, EgressEpoch: 1, DeviceTags: []string{"to-hk"}, HopBudget: 4, VisitedNodes: []string{"home-router", "gw-main"},
	}, now)
	local4, _ := router.HandleInboundDelivered(inNode, engine.DeliveredPacket{EgressID: 1, FlowID: 4, Data: pkt}, now)
	if local4 {
		t.Fatalf("expected loop flow rejected, not local TUN")
	}
	if _, still := inNode.Flows.LookupByID(4); still {
		t.Fatalf("expected loop flow closed")
	}
}
