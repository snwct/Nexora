// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/protocol"
)

func TestSevenTierPolicyAndIPv6Compatibility(t *testing.T) {
	now := time.Unix(1796900000, 0)
	dns := NewDNSCache(128)
	dns.Record("stream.example.org", netip.MustParseAddr("203.0.113.50"), netip.MustParseAddr("192.168.1.10"), time.Minute, "dnsmasq", now)

	snap := &Snapshot{
		Version: 4,
		LocalPrefixes: []netip.Prefix{
			netip.MustParsePrefix("192.168.0.0/16"),
		},
		Egresses: map[uint32]*EgressSpec{
			1: {ID: 1, Name: "gw-a", Epoch: 1, Healthy: true, IPv6Mode: IPv6RoutedPrefix, IPv6Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")}},
			2: {ID: 2, Name: "gw-b", Epoch: 1, Healthy: true, IPv6Mode: IPv6Disabled},
		},
		Groups: map[string]EgressGroup{
			"primary": {Name: "primary", Strategy: "priority", EgressIDs: []uint32{1, 2}},
		},
		Rules: []*Rule{
			{ID: "r-block", Tier: 2, DstPrefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, Action: ActionBlock},
			{ID: "r-domain", Tier: 4, Domains: []string{"example.org"}, Action: ActionEgress, EgressID: 2, Class: protocol.ClassStreaming, HasClass: true},
		},
		DefaultAction: ActionEgress,
		DefaultGroup:  "primary",
	}

	eng := NewEngine(snap, dns)

	// Tier 1 local bypass.
	d1 := eng.Evaluate(flow.IPMeta{Version: 4, SrcIP: netip.MustParseAddr("192.168.1.10"), DstIP: netip.MustParseAddr("192.168.1.1")}, now)
	if d1.Action != ActionDirect || d1.RuleID != "tier1-local" {
		t.Fatalf("expected tier1 local direct, got %+v", d1)
	}

	// Tier 2 block.
	d2 := eng.Evaluate(flow.IPMeta{Version: 4, SrcIP: netip.MustParseAddr("192.168.1.10"), DstIP: netip.MustParseAddr("198.51.100.9")}, now)
	if d2.Action != ActionBlock || d2.RuleID != "r-block" {
		t.Fatalf("expected block rule hit, got %+v", d2)
	}

	// Tier 4 domain rule.
	d3 := eng.Evaluate(flow.IPMeta{Version: 4, SrcIP: netip.MustParseAddr("192.168.1.10"), DstIP: netip.MustParseAddr("203.0.113.50")}, now)
	if d3.Action != ActionEgress || d3.EgressID != 2 || d3.Class != protocol.ClassStreaming {
		t.Fatalf("expected domain rule -> egress 2 streaming, got %+v", d3)
	}

	// IPv6 source compatibility check: source inside routed prefix succeeds on egress 1, outside fails.
	d4 := eng.Evaluate(flow.IPMeta{Version: 6, SrcIP: netip.MustParseAddr("2001:db8:1::10"), DstIP: netip.MustParseAddr("2606:4700::1")}, now)
	if d4.Action != ActionEgress || d4.EgressID != 1 {
		t.Fatalf("expected compatible ipv6 source to use egress 1, got %+v", d4)
	}
	d5 := eng.Evaluate(flow.IPMeta{Version: 6, SrcIP: netip.MustParseAddr("2001:db8:99::10"), DstIP: netip.MustParseAddr("2606:4700::1")}, now)
	if d5.Action != ActionDirect {
		t.Fatalf("expected incompatible ipv6 source on fail-open to fall back direct, got %+v", d5)
	}
}
