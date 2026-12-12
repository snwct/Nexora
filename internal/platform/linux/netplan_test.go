// SPDX-License-Identifier: GPL-3.0-or-later

package linux

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/nexora-net/nexora/internal/config"
)

func TestBuildNetPlanValidNftSyntaxAndNoIPRuleReplace(t *testing.T) {
	edgeJSON := `{
  "version": 1,
  "role": "edge",
  "identity": {
    "key_ref": "edge-plan",
    "edge_id": "11111111111111111111111111111111",
    "gateway_id": "22222222222222222222222222222222",
    "handle": "3333333333333333",
    "psk": "44444444444444444444444444444444",
    "network_domain": 1,
    "allowed_egresses": [1, 2],
    "allowed_prefixes": ["192.168.1.0/24"]
  },
  "wans": [
    {
      "id": 1, "name": "wan1", "interface": "eth1",
      "gateway_via": "192.0.2.1",
      "mark": "0x101", "route_table": 101,
      "uplink_bps": 100000000, "downlink_bps": 100000000, "enabled": true
    },
    {
      "id": 2, "name": "wan2", "interface": "eth2",
      "gateway_via": "2001:db8:2::1",
      "mark": "0x102", "route_table": 102,
      "uplink_bps": 100000000, "downlink_bps": 100000000, "enabled": true
    }
  ],
  "gateways": [
    {
      "id": "gw-a", "name": "GW",
      "bootstrap_addr": "198.51.100.10:4433",
      "udp_endpoints": ["198.51.100.10:4433", "[2001:db8:99::10]:4433"],
      "addr_family": 4, "enabled": true
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "eg1", "epoch": 1, "gateway_id": "gw-a",
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.2/30",
      "ipv6_mode": "disabled", "uplink_bps": 100000000, "downlink_bps": 100000000
    },
    {
      "id": 2, "name": "eg2", "epoch": 1, "gateway_id": "gw-a",
      "tun_name": "nexora1", "tun_mtu": 1400, "tun_addr_v4": "100.64.201.2/30",
      "ipv6_mode": "disabled", "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "policies": {
    "local_prefixes": ["192.168.0.0/16"],
    "default_action": "egress",
    "default_egress": 1
  },
  "platform": {
    "enable_linux_net": true,
    "nft_table": "nexora",
    "mark_mask": "0x00ff0000",
    "mark_shift": 16,
    "route_rule_base_prio": 12000,
    "swanix_compat": true
  },
  "observability": { "listen_addr": "127.0.0.1:9480" }
}`
	cfg, err := config.Parse([]byte(edgeJSON))
	if err != nil {
		t.Fatalf("Parse edge: %v", err)
	}
	plan := BuildNetPlan(cfg)

	// C-2: Never emit invalid nft unary '~' or two-register bitwise OR.
	if strings.Contains(plan.NFTRuleset, "~0x") || strings.Contains(plan.NFTRuleset, "~") {
		t.Fatalf("NFTRuleset contains invalid '~' operator:\n%s", plan.NFTRuleset)
	}
	if strings.Contains(plan.NFTRuleset, ") | (") {
		t.Fatalf("NFTRuleset contains unsupported two-register bitwise OR:\n%s", plan.NFTRuleset)
	}
	// Verify loop prevention bypasses: local/bcast/mcast fib, RFC special-use ranges, WAN iifname, UDP endpoints, and both TUNs.
	for _, must := range []string{
		"fib daddr type { local, broadcast, multicast, anycast } return",
		"127.0.0.0/8",
		"224.0.0.0/4",
		"fe80::/10",
		`iifname "eth1" return`,
		`iifname "eth2" return`,
		`iifname "nexora0" return`,
		`iifname "nexora1" return`,
		"198.51.100.10/32",
		"2001:db8:99::10/128",
		"ip daddr @bypass_v4 return",
		"ip6 daddr @bypass_v6 return",
		"ip daddr @bypass_dyn_v4 return",
		"ip6 daddr @bypass_dyn_v6 return",
		"ip daddr @direct_dyn_v4",
		"ip daddr @eg_1_dyn_v4",
		"chain prerouting_default",
		"priority -90",
		`oifname "nexora0" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1240 tcp option maxseg size set 1240`,
		`iifname "nexora0" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1240 tcp option maxseg size set 1240`,
		`oifname "nexora1" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > 1360 tcp option maxseg size set 1360`,
	} {
		if !strings.Contains(plan.NFTRuleset, must) {
			t.Fatalf("NFTRuleset missing expected guard %q:\n%s", must, plan.NFTRuleset)
		}
	}
	// Disabled IPv6 egresses must NEVER reference undefined @eg_1_dyn_v6 / @eg_2_dyn_v6 sets.
	if strings.Contains(plan.NFTRuleset, "@eg_1_dyn_v6") || strings.Contains(plan.NFTRuleset, "@eg_2_dyn_v6") {
		t.Fatalf("NFTRuleset referenced undefined IPv6 dynamic set:\n%s", plan.NFTRuleset)
	}

	// C-2: Never emit nonexistent `ip rule replace`.
	joinedIP := strings.Join(plan.IPCommands, "\n")
	if strings.Contains(joinedIP, "rule replace") {
		t.Fatalf("IPCommands must not use nonexistent 'ip rule replace':\n%s", joinedIP)
	}
	if !strings.Contains(joinedIP, "ip -6 route replace default via 2001:db8:2::1 dev eth2 table 102") {
		t.Fatalf("expected IPv6 WAN default route in IPCommands:\n%s", joinedIP)
	}
	if len(plan.IPArgv) != len(plan.IPCommands) || len(plan.RollbackArgv) != len(plan.Rollback) {
		t.Fatalf("structured argv slice lengths diverged from printable commands")
	}
}

func TestGatewayNetPlanFiltersPeerAllowedEgresses(t *testing.T) {
	gwJSON := `{
  "version": 1,
  "role": "gateway",
  "identity": {
    "key_ref": "gw-1",
    "gateway_id": "22222222222222222222222222222222",
    "network_domain": 1,
    "listen_tcp": "0.0.0.0:4433",
    "listen_udp": "0.0.0.0:4433"
  },
  "peers": [
    {
      "key_ref": "edge-1",
      "edge_id": "11111111111111111111111111111111",
      "handle": "3333333333333333",
      "psk": "44444444444444444444444444444444",
      "network_domain": 1,
      "allowed_egresses": [1],
      "allowed_prefixes": ["192.168.10.0/24"]
    },
    {
      "key_ref": "edge-2",
      "edge_id": "55555555555555555555555555555555",
      "handle": "6666666666666666",
      "psk": "77777777777777777777777777777777",
      "network_domain": 1,
      "allowed_egresses": [2],
      "allowed_prefixes": ["192.168.20.0/24"]
    }
  ],
  "egresses": [
    { "id": 1, "name": "eg1", "epoch": 1, "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.1/30", "snat_interface": "eth0", "ipv6_mode": "disabled" },
    { "id": 2, "name": "eg2", "epoch": 1, "tun_name": "nexora1", "tun_mtu": 1280, "tun_addr_v4": "100.64.201.1/30", "snat_interface": "eth0", "ipv6_mode": "disabled" }
  ],
  "platform": { "enable_linux_net": true, "nft_table": "nexora" },
  "observability": { "listen_addr": "127.0.0.1:9481" }
}`
	cfg, err := config.Parse([]byte(gwJSON))
	if err != nil {
		t.Fatalf("Parse gateway: %v", err)
	}
	plan := BuildNetPlan(cfg)
	joined := strings.Join(plan.IPCommands, "\n")
	if !strings.Contains(joined, "ip -4 route replace 192.168.10.0/24 dev nexora0") {
		t.Fatalf("missing edge-1 route on nexora0:\n%s", joined)
	}
	if strings.Contains(joined, "192.168.10.0/24 dev nexora1") {
		t.Fatalf("edge-1 prefix leaked onto unauthorized egress nexora1:\n%s", joined)
	}
	if !strings.Contains(joined, "ip -4 route replace 192.168.20.0/24 dev nexora1") {
		t.Fatalf("missing edge-2 route on nexora1:\n%s", joined)
	}
}

func TestEdgeNetPlanCompiledStaticRulesSNIRedirectAndIPv6SourceGuard(t *testing.T) {
	edgeJSON := `{
  "version": 1,
  "role": "edge",
  "identity": {
    "key_ref": "edge-full",
    "edge_id": "11111111111111111111111111111111",
    "gateway_id": "22222222222222222222222222222222",
    "handle": "3333333333333333",
    "psk": "44444444444444444444444444444444",
    "network_domain": 1,
    "allowed_egresses": [1, 2],
    "allowed_prefixes": ["192.168.1.0/24", "2001:db8:10::/48"]
  },
  "wans": [
    {
      "id": 1, "name": "wan1", "interface": "eth1.20",
      "gateway_via": "192.0.2.1", "gateway_via_v6": "2001:db8:1::1",
      "mark": "0x101", "route_table": 101,
      "uplink_bps": 100000000, "downlink_bps": 100000000, "enabled": true
    }
  ],
  "gateways": [
    {
      "id": "gw-a", "name": "GW",
      "bootstrap_addr": "198.51.100.10:4433",
      "udp_endpoints": ["198.51.100.10:4433"],
      "addr_family": 4, "enabled": true
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "eg-v6-routed", "epoch": 1, "gateway_id": "gw-a",
      "tun_name": "nexora0", "tun_mtu": 1280,
      "tun_addr_v4": "100.64.200.2/30", "tun_addr_v6": "fd00:100::2/64",
      "ipv6_mode": "routed_prefix", "ipv6_prefixes": ["2001:db8:10::/48"],
      "uplink_bps": 100000000, "downlink_bps": 100000000
    },
    {
      "id": 2, "name": "eg-v4-only", "epoch": 1, "gateway_id": "gw-a",
      "tun_name": "nexora1", "tun_mtu": 1280, "tun_addr_v4": "100.64.201.2/30",
      "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "policies": {
    "local_prefixes": ["192.168.0.0/16"],
    "rules": [
      { "id": "blk-ip", "tier": 2, "priority": 1, "dst_prefixes": ["198.18.0.0/15"], "action": "block" },
      { "id": "dir-wan1", "tier": 3, "priority": 1, "dst_prefixes": ["203.0.113.0/24"], "action": "direct", "direct_wan_id": 1 },
      { "id": "pin-eg2", "tier": 3, "priority": 2, "dst_prefixes": ["198.51.100.0/24"], "action": "egress", "egress_id": 2 },
      { "id": "tier5-tcp", "tier": 5, "priority": 1, "proto": 6, "dst_port_min": 8080, "dst_port_max": 8080, "action": "egress", "egress_id": 2 }
    ],
    "default_action": "egress",
    "default_egress": 1
  },
  "dns": {
    "enabled": true,
    "listen_addr": "127.0.0.1:5353",
    "protocol": "both",
    "direct_upstreams": ["udp://223.5.5.5:53"],
    "remote_upstreams": ["tcp://1.1.1.1:53"],
    "filter_aaaa_on_v6_disabled": true
  },
  "sni": {
    "enabled": true,
    "mode": "redirect",
    "listen_addr": ":9443",
    "ports": [443, 8443]
  },
  "platform": {
    "enable_linux_net": true,
    "nft_table": "nexora",
    "mark_mask": "0x00ff0000",
    "mark_shift": 16,
    "route_rule_base_prio": 12000
  },
  "observability": { "listen_addr": "127.0.0.1:9480" }
}`
	cfg, err := config.Parse([]byte(edgeJSON))
	if err != nil {
		t.Fatalf("Parse edge full: %v", err)
	}
	plan := BuildNetPlan(cfg)
	for _, must := range []string{
		"ip daddr { 198.18.0.0/15 } drop",
		"ip daddr { 203.0.113.0/24 } meta mark set 0x101 ct mark set 0x101 return",
		"ip daddr { 198.51.100.0/24 } meta mark set meta mark & 0xff00ffff | 0x00020000",
		"ip6 saddr { 2001:db8:10::/48 } meta mark set meta mark & 0xff00ffff | 0x00010000",
		"meta nfproto ipv6 ct mark set ct mark & 0xff00ffff | 0x00ff0000 return",
		"chain sni_prerouting",
		"ct mark & 0x00ff0000 != 0 return",
		"tcp dport { 443, 8443 } redirect to :9443",
		"chain input_sni",
		`iifname "eth1.20" tcp dport 9443 drop`,
		"chain prerouting_default",
	} {
		if !strings.Contains(plan.NFTRuleset, must) {
			t.Fatalf("NFTRuleset missing %q:\n%s", must, plan.NFTRuleset)
		}
	}
	// Verify strict tier ordering: Tier 2/3 static rules < Tier 4 dynamic sets < Tier 5 static rules < sni_prerouting < prerouting_default (C-7, C-10).
	posTier2 := strings.Index(plan.NFTRuleset, "ip daddr { 198.18.0.0/15 } drop")
	posDyn := strings.Index(plan.NFTRuleset, "ip daddr @direct_dyn_v4")
	posTier5 := strings.Index(plan.NFTRuleset, "tcp dport 8080")
	posSNI := strings.Index(plan.NFTRuleset, "chain sni_prerouting")
	posDef := strings.Index(plan.NFTRuleset, "chain prerouting_default")
	if !(posTier2 < posDyn && posDyn < posTier5 && posTier5 < posSNI && posSNI < posDef) {
		t.Fatalf("unexpected nft chain/tier ordering: tier2=%d dyn=%d tier5=%d sni=%d def=%d", posTier2, posDyn, posTier5, posSNI, posDef)
	}
	joinedIP := strings.Join(plan.IPCommands, "\n")
	for _, must := range []string{
		"sysctl -w net.ipv6.conf.all.forwarding=1",
		"sysctl -w net.ipv6.conf.eth1/20.accept_ra=2",
		"sysctl -w net.ipv4.conf.eth1/20.rp_filter=2",
		"ip -4 route replace default via 192.0.2.1 dev eth1.20 table 101 metric 10",
		"ip -6 route replace default via 2001:db8:1::1 dev eth1.20 table 101 metric 10",
	} {
		if !strings.Contains(joinedIP, must) {
			t.Fatalf("IPCommands missing %q:\n%s", must, joinedIP)
		}
	}
}

func TestAddDynamicSetElementsRejectsIPv6ZoneInjection(t *testing.T) {
	zoned, err := netip.ParseAddr("fe80::1%eth0\nflush ruleset")
	if err != nil {
		t.Fatalf("expected Go netip.ParseAddr to accept arbitrary zone string for test setup: %v", err)
	}
	if err := AddDynamicSetElements("nexora", "direct_dyn_v6", []netip.Addr{zoned}, 60); err == nil {
		t.Fatalf("AddDynamicSetElements MUST reject zoned IPv6 address to prevent nft script injection")
	}
}

func TestGatewayNetPlanDNSInputGuard(t *testing.T) {
	gwJSON := `{
  "version": 1,
  "role": "gateway",
  "identity": {
    "key_ref": "gw-dns",
    "gateway_id": "22222222222222222222222222222222",
    "network_domain": 1,
    "listen_tcp": "0.0.0.0:4433",
    "listen_udp": "0.0.0.0:4433"
  },
  "peers": [
    {
      "key_ref": "edge-1",
      "edge_id": "11111111111111111111111111111111",
      "handle": "3333333333333333",
      "psk": "44444444444444444444444444444444",
      "network_domain": 1,
      "allowed_egresses": [1, 2],
      "allowed_prefixes": ["192.168.1.0/24"]
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "eg-1", "epoch": 1,
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.1/30",
      "snat_interface": "eth0", "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    },
    {
      "id": 2, "name": "eg-2", "epoch": 1,
      "tun_name": "nexora1", "tun_mtu": 1280, "tun_addr_v4": "100.64.201.1/30",
      "snat_interface": "eth0", "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "dns": {
    "enabled": true,
    "listen_addr": ":5353",
    "protocol": "both",
    "upstreams": ["udp://1.1.1.1:53", "tcp://8.8.8.8:53"],
    "allow_sources": ["10.99.0.0/24"]
  },
  "platform": { "enable_linux_net": true, "nft_table": "nexora" },
  "observability": { "listen_addr": "127.0.0.1:9481" }
}`
	cfg, err := config.Parse([]byte(gwJSON))
	if err != nil {
		t.Fatalf("Parse gateway DNS config: %v", err)
	}
	plan := BuildNetPlan(cfg)
	for _, must := range []string{
		"chain output {",
		"type route hook output priority mangle; policy accept;",
		"chain input_dns {",
		"ct state established,related accept",
		`iifname "lo" udp dport 5353 accept`,
		`iifname "lo" tcp dport 5353 accept`,
		`iifname "nexora0" udp dport 5353 accept`,
		`iifname "nexora0" tcp dport 5353 accept`,
		`iifname "nexora1" udp dport 5353 accept`,
		`iifname "nexora1" tcp dport 5353 accept`,
		"ip saddr 10.99.0.0/24 udp dport 5353 accept",
		"ip saddr 10.99.0.0/24 tcp dport 5353 accept",
		`iifname "eth0" udp dport 5353 drop`,
		`iifname "eth0" tcp dport 5353 drop`,
	} {
		if !strings.Contains(plan.NFTRuleset, must) {
			t.Fatalf("gateway NFTRuleset missing %q:\n%s", must, plan.NFTRuleset)
		}
	}
	// Verify snat_interface "eth0" drop rules are deduplicated across multiple egresses.
	if strings.Count(plan.NFTRuleset, `iifname "eth0" udp dport 5353 drop`) != 1 {
		t.Fatalf("expected deduplicated eth0 udp drop rule:\n%s", plan.NFTRuleset)
	}

	// TCP-only protocol must omit UDP dport rules.
	cfg.DNS.Protocol = "tcp"
	tcpPlan := BuildNetPlan(cfg)
	if strings.Contains(tcpPlan.NFTRuleset, "udp dport 5353") {
		t.Fatalf("tcp-only gateway DNS should not emit udp dport rules:\n%s", tcpPlan.NFTRuleset)
	}
	if !strings.Contains(tcpPlan.NFTRuleset, `iifname "eth0" tcp dport 5353 drop`) {
		t.Fatalf("tcp-only gateway DNS missing tcp drop rule:\n%s", tcpPlan.NFTRuleset)
	}
}
