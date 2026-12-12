// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func baseValidEdgeJSON() string {
	return `{
  "version": 1,
  "role": "edge",
  "identity": {
    "key_ref": "edge-test",
    "edge_id": "11111111111111111111111111111111",
    "gateway_id": "22222222222222222222222222222222",
    "handle": "3333333333333333",
    "psk": "44444444444444444444444444444444",
    "network_domain": 1,
    "allowed_egresses": [1],
    "allowed_prefixes": ["192.168.1.0/24"]
  },
  "wans": [
    {
      "id": 1,
      "name": "wan1",
      "interface": "eth1",
      "mark": "0x101",
      "route_table": 101,
      "uplink_bps": "10000000000",
      "downlink_bps": "10000000000",
      "independent": true,
      "cost": 10,
      "enabled": true
    }
  ],
  "gateways": [
    {
      "id": "gw-a",
      "name": "Gateway A",
      "bootstrap_addr": "198.51.100.10:4433",
      "udp_endpoints": ["198.51.100.10:4433"],
      "addr_family": 4,
      "allow_tcp_fallback": true,
      "enabled": true
    }
  ],
  "egresses": [
    {
      "id": 1,
      "name": "eg-1",
      "epoch": 1,
      "gateway_id": "gw-a",
      "tun_name": "nexora0",
      "tun_mtu": 1280,
      "tun_addr_v4": "100.64.200.2/30",
      "ipv6_mode": "disabled",
      "uplink_bps": "5000000000",
      "downlink_bps": "5000000000",
      "cost": 10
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
    "mark_mask": "0xff000000",
    "mark_shift": 24,
    "route_rule_base_prio": 12000,
    "swanix_compat": true
  },
  "observability": {
    "listen_addr": "127.0.0.1:9480",
    "api_token": "secret-token-123"
  }
}`
}

func TestConfig32BitStringFlexUintAndRedactedBaseline(t *testing.T) {
	cfg, err := Parse([]byte(baseValidEdgeJSON()))
	if err != nil {
		t.Fatalf("Parse valid 32-bit string config failed: %v", err)
	}
	if cfg.WANs[0].UplinkBps != 10_000_000_000 {
		t.Fatalf("expected 10Gbps parsed from string, got %d", cfg.WANs[0].UplinkBps)
	}
	if cfg.WANs[0].Mark != 0x101 {
		t.Fatalf("expected hex mark 0x101, got 0x%x", cfg.WANs[0].Mark)
	}
	if cfg.Platform.MarkMask != 0xff000000 {
		t.Fatalf("expected high-bit hex mark_mask 0xff000000, got 0x%x", cfg.Platform.MarkMask)
	}

	// Redacted copy must mask secrets without mutating original.
	red := cfg.RedactedCopy()
	if red.Identity.PSK != RedactedPlaceholder || red.Observability.APIToken != RedactedPlaceholder {
		t.Fatalf("RedactedCopy failed to mask secrets")
	}
	if cfg.Identity.PSK != "44444444444444444444444444444444" {
		t.Fatalf("RedactedCopy mutated original config")
	}

	// Submitting redacted placeholders with baseline must preserve live secrets.
	redJSON := strings.ReplaceAll(baseValidEdgeJSON(), `"44444444444444444444444444444444"`, `"`+RedactedPlaceholder+`"`)
	redJSON = strings.ReplaceAll(redJSON, `"secret-token-123"`, `"`+RedactedPlaceholder+`"`)
	reloaded, err := ParseWithBaseline([]byte(redJSON), cfg)
	if err != nil {
		t.Fatalf("ParseWithBaseline failed: %v", err)
	}
	if reloaded.Identity.PSK != cfg.Identity.PSK || reloaded.Observability.APIToken != cfg.Observability.APIToken {
		t.Fatalf("ParseWithBaseline did not restore redacted secrets")
	}

	// Diff must detect daemon restart required when platform/limits/observability change.
	reloaded.Platform.NFTTable = "nexora_alt"
	diff := Diff(cfg, reloaded)
	if !diff.RequiresDaemonRestart {
		t.Fatalf("expected RequiresDaemonRestart=true on platform change, got %+v", diff)
	}
}

func TestConfigValidationRejectsInjectionZeroPSKAndUnknownFields(t *testing.T) {
	cases := []struct {
		name string
		mut  func(string) string
	}{
		{
			name: "zero_psk",
			mut:  func(s string) string { return strings.ReplaceAll(s, "44444444444444444444444444444444", "00000000000000000000000000000000") },
		},
		{
			name: "nft_table_injection",
			mut:  func(s string) string { return strings.ReplaceAll(s, `"nexora"`, `"nexora\nflush ruleset"`) },
		},
		{
			name: "wan_interface_sysctl_injection",
			mut:  func(s string) string { return strings.ReplaceAll(s, `"eth1"`, `"eth1 kernel.core_pattern=/tmp/x"`) },
		},
		{
			name: "tun_name_injection",
			mut:  func(s string) string { return strings.ReplaceAll(s, `"nexora0"`, `"nexora0\" ; flush ruleset"`) },
		},
		{
			name: "invalid_tun_cidr",
			mut:  func(s string) string { return strings.ReplaceAll(s, `"100.64.200.2/30"`, `"not-a-cidr"`) },
		},
		{
			name: "unknown_json_field",
			mut:  func(s string) string { return strings.Replace(s, `"role": "edge",`, `"role": "edge", "typo_field": 123,`, 1) },
		},
		{
			name: "ipv6_zone_in_gateway_via",
			mut: func(s string) string {
				return strings.Replace(s, `"interface": "eth1",`, `"interface": "eth1", "gateway_via_v6": "fe80::1%eth1\nflush ruleset",`, 1)
			},
		},
		{
			name: "wan_zero_mark_with_route_table",
			mut:  func(s string) string { return strings.Replace(s, `"mark": "0x101",`, `"mark": "0x0",`, 1) },
		},
		{
			name: "sni_redirect_loopback_rejected",
			mut: func(s string) string {
				return strings.Replace(s, `"policies": {`, `"sni": {"enabled": true, "mode": "redirect", "listen_addr": "127.0.0.1:9443", "ports": [443]}, "policies": {`, 1)
			},
		},
		{
			name: "non_loopback_api_without_token",
			mut: func(s string) string {
				s = strings.Replace(s, `"127.0.0.1:9480"`, `"0.0.0.0:9480"`, 1)
				return strings.Replace(s, `"api_token": "secret-token-123"`, `"api_token": ""`, 1)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.mut(baseValidEdgeJSON()))); err == nil {
				t.Fatalf("expected Parse/Validate failure for %s", tc.name)
			}
		})
	}
}

func TestLeadingZeroDecimalAnd64BitLimitsStrings(t *testing.T) {
	raw := strings.Replace(baseValidEdgeJSON(), `"uplink_bps": "10000000000",`, `"uplink_bps": "080000000",`, 1)
	raw = strings.Replace(raw, `"observability": {`, `"limits": {"total_cache_bytes": "536870912", "memory_warn_bytes": "5368709120"}, "observability": {`, 1)
	cfg, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse leading-zero & 64-bit string limits failed: %v", err)
	}
	if cfg.WANs[0].UplinkBps != 80_000_000 {
		t.Fatalf("expected base-10 80000000 (not octal error), got %d", cfg.WANs[0].UplinkBps)
	}
	if cfg.Limits.TotalCacheBytes != 536870912 || cfg.Limits.MemoryWarnBytes != 5368709120 {
		t.Fatalf("expected 64-bit string limits parsed cleanly, got cache=%d mem=%d", cfg.Limits.TotalCacheBytes, cfg.Limits.MemoryWarnBytes)
	}

	// Structural WAN interface change must require daemon restart (H-7).
	cfg2, _ := Parse([]byte(raw))
	cfg2.WANs[0].Interface = "eth9"
	diff := Diff(cfg, cfg2)
	if !diff.RequiresDaemonRestart {
		t.Fatalf("expected RequiresDaemonRestart=true when WAN interface changes, got %+v", diff)
	}
}

func TestPlainUDPTCPDNSConfigAndGatewayValidation(t *testing.T) {
	// Edge rejects encrypted DNS schemes (tls://, https://) and unknown dns.protocol.
	for _, tc := range []struct {
		name string
		dns  string
	}{
		{
			name: "edge_rejects_dot_tls",
			dns:  `"dns": {"enabled": true, "listen_addr": "127.0.0.1:5353", "protocol": "both", "remote_upstreams": ["tls://1.1.1.1:853#cloudflare-dns.com"]},`,
		},
		{
			name: "edge_rejects_doh_https",
			dns:  `"dns": {"enabled": true, "listen_addr": "127.0.0.1:5353", "protocol": "both", "remote_upstreams": ["https://1.1.1.1/dns-query"]},`,
		},
		{
			name: "edge_rejects_bad_protocol",
			dns:  `"dns": {"enabled": true, "listen_addr": "127.0.0.1:5353", "protocol": "dot", "direct_upstreams": ["udp://1.1.1.1:53"]},`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(baseValidEdgeJSON(), `"policies": {`, tc.dns+`"policies": {`, 1)
			if _, err := Parse([]byte(raw)); err == nil {
				t.Fatalf("expected Parse failure for %s", tc.name)
			}
		})
	}

	// Gateway accepts plain UDP + TCP DNS config and defaults protocol to "both".
	gwBase := `{
  "version": 1,
  "role": "gateway",
  "identity": {
    "key_ref": "gw-a",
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
      "allowed_prefixes": ["192.168.1.0/24"]
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "eg-1", "epoch": 1,
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.1/30",
      "snat_interface": "eth0", "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "dns": {
    "enabled": true,
    "listen_addr": ":5353",
    "upstreams": ["udp://1.1.1.1:53", "tcp://8.8.8.8:53"],
    "allow_sources": ["10.99.0.0/24"]
  },
  "observability": { "listen_addr": "127.0.0.1:9481" }
}`
	gwCfg, err := Parse([]byte(gwBase))
	if err != nil {
		t.Fatalf("Parse valid Gateway DNS config failed: %v", err)
	}
	if gwCfg.DNS.Protocol != "both" {
		t.Fatalf("expected default gateway dns.protocol=both, got %q", gwCfg.DNS.Protocol)
	}

	// Gateway rejects tls:// upstream and empty upstreams when enabled.
	if _, err := Parse([]byte(strings.Replace(gwBase, `"udp://1.1.1.1:53"`, `"tls://1.1.1.1:853#cloudflare-dns.com"`, 1))); err == nil {
		t.Fatalf("expected Gateway Parse to reject tls:// upstream")
	}
	if _, err := Parse([]byte(strings.Replace(gwBase, `["udp://1.1.1.1:53", "tcp://8.8.8.8:53"]`, `[]`, 1))); err == nil {
		t.Fatalf("expected Gateway Parse to reject enabled DNS with empty upstreams")
	}

	// Changing dns.protocol hot-reloads via dns.Forwarder.Reconfigure without daemon restart.
	gwTCP, err := Parse([]byte(strings.Replace(gwBase, `"listen_addr": ":5353",`, `"listen_addr": ":5353", "protocol": "tcp",`, 1)))
	if err != nil {
		t.Fatalf("Parse gateway tcp-only DNS config failed: %v", err)
	}
	diff := Diff(gwCfg, gwTCP)
	if diff.RequiresDaemonRestart || !slices.Contains(diff.ChangedDomains, "dns") {
		t.Fatalf("expected live hot-reload for dns.protocol change, got %+v", diff)
	}

	// Updating peer tag/remote-mgmt policy must NOT require session restart, while PSK change must.
	gwPolicy := gwCfg.RedactedCopy()
	gwPolicy, err = ParseWithBaseline([]byte(strings.Replace(gwBase, `"allowed_prefixes": ["192.168.1.0/24"]`, `"allowed_prefixes": ["192.168.1.0/24"], "allowed_tags": ["smart-route"], "allow_remote_mgmt": true`, 1)), gwCfg)
	if err != nil {
		t.Fatalf("Parse peer policy update: %v", err)
	}
	diffPol := Diff(gwCfg, gwPolicy)
	if diffPol.RequiresSessionRestart || !slices.Contains(diffPol.ChangedDomains, "peer_policy") {
		t.Fatalf("expected peer_policy hot-reload without session restart, got %+v", diffPol)
	}

	// Verify SaveFileAtomic writes and reloads cleanly.
	savePath := filepath.Join(t.TempDir(), "gateway.json")
	if err := SaveFileAtomic(savePath, gwPolicy); err != nil {
		t.Fatalf("SaveFileAtomic: %v", err)
	}
	reloaded, err := LoadFile(savePath)
	if err != nil || !reloaded.Peers[0].AllowRemoteMgmt || !slices.Equal(reloaded.Peers[0].AllowedTags, []string{"smart-route"}) {
		t.Fatalf("LoadFile after SaveFileAtomic mismatch: err=%v peer=%+v", err, reloaded)
	}
}

func TestDevicesMihomoAndRelayConfigValidationAndRedaction(t *testing.T) {
	gwRelayJSON := `{
  "version": 1,
  "role": "gateway",
  "identity": {
    "key_ref": "gw-main",
    "gateway_id": "22222222222222222222222222222222",
    "network_domain": 1,
    "listen_tcp": "0.0.0.0:4433",
    "listen_udp": "0.0.0.0:4433"
  },
  "peers": [
    {
      "key_ref": "home-router",
      "edge_id": "11111111111111111111111111111111",
      "handle": "3333333333333333",
      "psk": "44444444444444444444444444444444",
      "network_domain": 1,
      "allowed_egresses": [1],
      "allowed_prefixes": ["192.168.10.0/24"],
      "allowed_tags": ["personal", "smart-route", "hk-only"],
      "allowed_relay_targets": ["HK-NEXT"]
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "main-direct", "epoch": 1,
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.1/30",
      "snat_interface": "eth0", "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "relays": [
    {
      "name": "HK-NEXT",
      "display_name": "香港节点",
      "enabled": true,
      "gateway": {
        "id": "gw-hk",
        "name": "HK Gateway",
        "bootstrap_addr": "203.0.113.50:4433",
        "udp_endpoints": ["203.0.113.50:4433"],
        "addr_family": 4,
        "allow_tcp_fallback": true,
        "enabled": true
      },
      "identity": {
        "key_ref": "main-to-hk",
        "edge_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "gateway_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "handle": "cccccccccccccccc",
        "psk": "dddddddddddddddddddddddddddddddd",
        "network_domain": 1,
        "allowed_egresses": [1],
        "allowed_prefixes": ["192.168.10.0/24"]
      },
      "egress_id": 1,
      "egress_epoch": 1,
      "on_failure": "reject"
    }
  ],
  "mihomo": {
    "enabled": true,
    "default_direct_label": "主节点直出",
    "geoip_data": { "CN": ["223.5.5.0/24"] },
    "geosite_data": { "cn": ["qq.com"] },
    "tag_bindings": [
      { "id": "b-hk", "priority": 10, "require_tags": ["hk-only"], "policy": "hk-only" },
      { "id": "b-smart", "priority": 20, "require_tags": ["smart-route"], "policy": "cn-direct-hk" }
    ],
    "rules": ["MATCH,DIRECT"],
    "sub_rules": {
      "cn-direct-hk": ["GEOSITE,cn,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,HK-NEXT"],
      "hk-only": ["MATCH,HK-NEXT"]
    }
  },
  "observability": { "listen_addr": "127.0.0.1:9481" }
}`
	cfg, err := Parse([]byte(gwRelayJSON))
	if err != nil {
		t.Fatalf("Parse Gateway Mihomo+Relay config failed: %v", err)
	}
	red := cfg.RedactedCopy()
	if red.Relays[0].Identity.PSK != RedactedPlaceholder {
		t.Fatalf("expected relay PSK redacted, got %q", red.Relays[0].Identity.PSK)
	}
	redJSON := strings.ReplaceAll(gwRelayJSON, "dddddddddddddddddddddddddddddddd", RedactedPlaceholder)
	restored, err := ParseWithBaseline([]byte(redJSON), cfg)
	if err != nil || restored.Relays[0].Identity.PSK != "dddddddddddddddddddddddddddddddd" {
		t.Fatalf("ParseWithBaseline failed to restore relay PSK: err=%v", err)
	}

	// Reject unknown Mihomo target in sub-rule.
	if _, err := Parse([]byte(strings.ReplaceAll(gwRelayJSON, "MATCH,HK-NEXT", "MATCH,UNKNOWN-NODE"))); err == nil {
		t.Fatalf("expected Parse to reject unknown Mihomo target")
	}

	// Edge device config validation + zero-disruption hot-reload diff.
	edgeDev := strings.Replace(baseValidEdgeJSON(), `"policies": {`, `"devices": [{"id":"device-001","name":"Sherry-Mac","macs":["aa:bb:cc:dd:ee:01"],"tags":["personal","smart-route"]}], "policies": {`, 1)
	eCfg1, err := Parse([]byte(edgeDev))
	if err != nil {
		t.Fatalf("Parse Edge device config failed: %v", err)
	}
	eCfg2, err := Parse([]byte(strings.Replace(edgeDev, `"smart-route"`, `"hk-only"`, 1)))
	if err != nil {
		t.Fatalf("Parse Edge device update failed: %v", err)
	}
	eDiff := Diff(eCfg1, eCfg2)
	if eDiff.RequiresDaemonRestart || eDiff.RequiresSessionRestart {
		t.Fatalf("device tag updates must be zero-disruption hot-reloadable, got %+v", eDiff)
	}
	// Reject invalid MAC address.
	if _, err := Parse([]byte(strings.Replace(edgeDev, "aa:bb:cc:dd:ee:01", "not-a-mac", 1))); err == nil {
		t.Fatalf("expected invalid device MAC rejected")
	}
}
