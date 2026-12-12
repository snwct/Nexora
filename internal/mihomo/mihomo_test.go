// SPDX-License-Identifier: GPL-3.0-or-later

package mihomo

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// Helper to synthesize V2Ray/MetaCubeX protobuf geoip.dat & geosite.dat for tests.
func appendProtoBytes(dst []byte, fieldNum uint64, val []byte) []byte {
	dst = binary.AppendUvarint(dst, (fieldNum<<3)|2)
	dst = binary.AppendUvarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func appendProtoVarint(dst []byte, fieldNum, val uint64) []byte {
	dst = binary.AppendUvarint(dst, (fieldNum<<3)|0)
	return binary.AppendUvarint(dst, val)
}

func buildTestGeoDatFiles(t *testing.T) (geoIPPath, geoSitePath string) {
	t.Helper()
	dir := t.TempDir()

	// Build geoip.dat: CN -> 223.5.5.0/24 and 2400:3200::/32
	var cidr1, cidr2, entryIP, geoIPDat []byte
	cidr1 = appendProtoBytes(cidr1, 1, []byte{223, 5, 5, 0})
	cidr1 = appendProtoVarint(cidr1, 2, 24)
	a6 := netip.MustParseAddr("2400:3200::").As16()
	cidr2 = appendProtoBytes(cidr2, 1, a6[:])
	cidr2 = appendProtoVarint(cidr2, 2, 32)
	entryIP = appendProtoBytes(entryIP, 1, []byte("CN"))
	entryIP = appendProtoBytes(entryIP, 2, cidr1)
	entryIP = appendProtoBytes(entryIP, 2, cidr2)
	geoIPDat = appendProtoBytes(geoIPDat, 1, entryIP)
	geoIPPath = filepath.Join(dir, "geoip.dat")
	if err := os.WriteFile(geoIPPath, geoIPDat, 0o600); err != nil {
		t.Fatalf("write geoip.dat: %v", err)
	}

	// Build geosite.dat: cn -> domain:qq.com, full:cn.example.org
	var d1, d2, entrySite, geoSiteDat []byte
	d1 = appendProtoVarint(d1, 1, 2) // Domain (suffix)
	d1 = appendProtoBytes(d1, 2, []byte("qq.com"))
	d2 = appendProtoVarint(d2, 1, 3) // Full
	d2 = appendProtoBytes(d2, 2, []byte("cn.example.org"))
	entrySite = appendProtoBytes(entrySite, 1, []byte("cn"))
	entrySite = appendProtoBytes(entrySite, 2, d1)
	entrySite = appendProtoBytes(entrySite, 2, d2)
	geoSiteDat = appendProtoBytes(geoSiteDat, 1, entrySite)
	geoSitePath = filepath.Join(dir, "geosite.dat")
	if err := os.WriteFile(geoSitePath, geoSiteDat, 0o600); err != nil {
		t.Fatalf("write geosite.dat: %v", err)
	}
	return geoIPPath, geoSitePath
}

func TestMihomoTagToSubRulesGeoDatProvidersAndLogicalCombinators(t *testing.T) {
	geoIPPath, geoSitePath := buildTestGeoDatFiles(t)
	dir := t.TempDir()

	// Create a local Mihomo rule-provider (domain behavior, yaml payload).
	provFile := filepath.Join(dir, "streaming.yaml")
	if err := os.WriteFile(provFile, []byte("payload:\n  - '+.netflix.com'\n  - '.hulu.com'\n"), 0o600); err != nil {
		t.Fatalf("write provider: %v", err)
	}

	yamlRules := `
rule-providers:
  streaming:
    type: file
    behavior: domain
    path: ` + provFile + `

rules:
  - MATCH,DIRECT

sub-rules:
  cn-direct-hk:
    - AND,((DEVICE-TAG,guest),(RULE-SET,streaming),(NETWORK,udp)),REJECT
    - GEOSITE,cn,DIRECT
    - GEOIP,CN,DIRECT,no-resolve
    - RULE-SET,streaming,HK-NEXT
    - MATCH,HK-NEXT

  hk-only:
    - MATCH,HK-NEXT
`
	known := map[string]struct{}{"HK-NEXT": {}}
	eng, err := Compile(Spec{
		Enabled:    true,
		RulesYAML:  yamlRules,
		GeoIPDat:   geoIPPath,
		GeoSiteDat: geoSitePath,
		TagBindings: []TagBinding{
			{ID: "bind-smart", Priority: 20, RequireTags: []string{"smart-route"}, Policy: "cn-direct-hk"},
			{ID: "bind-hk", Priority: 10, RequireTags: []string{"hk-only"}, Policy: "hk-only"},
		},
	}, known)
	if err != nil {
		t.Fatalf("Compile Mihomo engine failed: %v", err)
	}

	// 1. Untagged device (TV) -> default rules -> DIRECT.
	decTV := eng.Evaluate(Metadata{
		Network: "tcp",
		SrcIP:   netip.MustParseAddr("192.168.10.50"),
		DstIP:   netip.MustParseAddr("142.250.190.46"),
		DstPort: 443,
		Domain:  "www.google.com",
	})
	if !decTV.Matched || decTV.PolicyName != "default" || decTV.Target != TargetDirect {
		t.Fatalf("expected TV default->DIRECT, got %+v", decTV)
	}

	// 2. Sherry-Mac (smart-route): CN domain via GEOSITE -> DIRECT; CN IPv6 via GEOIP -> DIRECT; foreign -> HK-NEXT.
	decCNDom := eng.Evaluate(Metadata{
		Network: "tcp",
		SrcIP:   netip.MustParseAddr("192.168.10.20"),
		DstIP:   netip.MustParseAddr("198.51.100.1"),
		DstPort: 443,
		Domain:  "news.qq.com",
		Tags:    []string{"personal", "smart-route"},
	})
	if !decCNDom.Matched || decCNDom.PolicyName != "cn-direct-hk" || decCNDom.Target != TargetDirect || decCNDom.RuleType != "GEOSITE" {
		t.Fatalf("expected CN GEOSITE -> DIRECT, got %+v", decCNDom)
	}

	decCNIPv6 := eng.Evaluate(Metadata{
		Network: "tcp",
		SrcIP:   netip.MustParseAddr("2001:db8:10::20"),
		DstIP:   netip.MustParseAddr("2400:3200::1"),
		DstPort: 443,
		Tags:    []string{"smart-route"},
	})
	if !decCNIPv6.Matched || decCNIPv6.Target != TargetDirect || decCNIPv6.RuleType != "GEOIP" {
		t.Fatalf("expected CN IPv6 GEOIP -> DIRECT, got %+v", decCNIPv6)
	}

	decGlobal := eng.Evaluate(Metadata{
		Network: "tcp",
		SrcIP:   netip.MustParseAddr("192.168.10.20"),
		DstIP:   netip.MustParseAddr("142.250.190.46"),
		DstPort: 443,
		Domain:  "www.google.com",
		Tags:    []string{"smart-route"},
	})
	if !decGlobal.Matched || decGlobal.PolicyName != "cn-direct-hk" || decGlobal.Target != "HK-NEXT" {
		t.Fatalf("expected foreign target -> HK-NEXT, got %+v", decGlobal)
	}

	// 3. Multi-tag priority: hk-only (prio 10) ALWAYS beats smart-route (prio 20) regardless of Tags slice order!
	for _, order := range [][]string{{"smart-route", "hk-only"}, {"hk-only", "smart-route"}} {
		dec := eng.Evaluate(Metadata{
			Network: "tcp",
			DstIP:   netip.MustParseAddr("223.5.5.5"),
			Domain:  "www.qq.com",
			Tags:    order,
		})
		if !dec.Matched || dec.PolicyName != "hk-only" || dec.Target != "HK-NEXT" {
			t.Fatalf("priority must be independent of tag order %v: got %+v", order, dec)
		}
	}

	// 4. Complex AND(DEVICE-TAG, RULE-SET, NETWORK) rule blocks guest UDP streaming.
	decGuestUDP := eng.Evaluate(Metadata{
		Network: "udp",
		DstIP:   netip.MustParseAddr("198.51.100.77"),
		DstPort: 443,
		Domain:  "cdn.netflix.com",
		Tags:    []string{"smart-route", "guest"},
	})
	if !decGuestUDP.Matched || decGuestUDP.Target != TargetReject || decGuestUDP.RuleType != "AND" {
		t.Fatalf("expected guest UDP streaming REJECT via AND combinator, got %+v", decGuestUDP)
	}
}

func TestMihomoStrictCompileValidationAndNoSilentDirectFallback(t *testing.T) {
	// Unknown target must fail compile immediately.
	if _, err := Compile(Spec{
		Enabled: true,
		Rules:   []string{"MATCH,NON_EXISTENT_NODE"},
	}, map[string]struct{}{"HK-NEXT": {}}); err == nil {
		t.Fatalf("expected compile error for unknown target NON_EXISTENT_NODE")
	}

	// Unknown sub-rule in TagBinding must fail compile immediately.
	if _, err := Compile(Spec{
		Enabled: true,
		Rules:   []string{"MATCH,DIRECT"},
		TagBindings: []TagBinding{
			{ID: "bad", Priority: 1, RequireTags: []string{"x"}, Policy: "missing-sub"},
		},
	}, nil); err == nil {
		t.Fatalf("expected compile error for unknown tag binding sub-rule")
	}

	// SUB-RULE cycle must fail compile immediately.
	if _, err := Compile(Spec{
		Enabled: true,
		SubRules: map[string][]string{
			"a": {"SUB-RULE,(NETWORK,tcp),b"},
			"b": {"SUB-RULE,(NETWORK,tcp),a"},
		},
	}, nil); err == nil {
		t.Fatalf("expected compile error for sub-rule cycle")
	}

	// Unmatched rule list must return Matched=false (NEVER fabricate DIRECT).
	eng, err := Compile(Spec{
		Enabled: true,
		Rules:   []string{"DOMAIN,only.example.com,HK-NEXT"},
	}, map[string]struct{}{"HK-NEXT": {}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	dec := eng.Evaluate(Metadata{Network: "tcp", DstIP: netip.MustParseAddr("1.1.1.1")})
	if dec.Matched || dec.Target != "" {
		t.Fatalf("unmatched policy must not silently fall back to DIRECT, got %+v", dec)
	}
}
