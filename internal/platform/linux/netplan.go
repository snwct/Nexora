// SPDX-License-Identifier: GPL-3.0-or-later

package linux

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexora-net/nexora/internal/config"
)

const nftExecTimeout = 5 * time.Second

// DynamicSetUpdate represents one batched nftables dynamic set insertion.
type DynamicSetUpdate struct {
	SetName string
	IPs     []netip.Addr
	TTLSec  uint32
}

func sysctlIface(iface string) string {
	// Linux sysctl paths replace '.' in VLAN/sub-interface names (e.g. eth0.2) with '/'.
	return strings.ReplaceAll(iface, ".", "/")
}

func dedupSortedStrings(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func validNFTSetName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// NetPlan holds a reviewable, isolated nftables ruleset and structured argv
// iproute2/sysctl commands (never parsed via strings.Fields) that never flush
// existing system firewall tables (§15.1-15.3).
type NetPlan struct {
	NFTRuleset   string     `json:"nft_ruleset"`
	IPCommands   []string   `json:"ip_commands"`
	Rollback     []string   `json:"rollback_commands"`
	IPArgv       [][]string `json:"-"`
	RollbackArgv [][]string `json:"-"`
	Notes        []string   `json:"notes,omitempty"`
}

func (p *NetPlan) addCmd(argv ...string) {
	p.IPArgv = append(p.IPArgv, argv)
	p.IPCommands = append(p.IPCommands, strings.Join(argv, " "))
}

func (p *NetPlan) addRollback(argv ...string) {
	p.RollbackArgv = append(p.RollbackArgv, argv)
	p.Rollback = append(p.Rollback, strings.Join(argv, " "))
}

// MarkMaskAndShift resolves the isolated Nexora fwmark mask and shift.
func MarkMaskAndShift(cfg *config.Config) (mask uint32, shift uint32) {
	mask = cfg.Platform.MarkMask
	if mask == 0 {
		mask = 0x00ff0000
	}
	shift = cfg.Platform.MarkShift
	if cfg.Platform.MarkMask == 0 && shift == 0 {
		shift = 16
	}
	return mask, shift
}

// EgressMark computes the fwmark value inside MarkMask for egressID.
func EgressMark(cfg *config.Config, egressID uint32) uint32 {
	mask, shift := MarkMaskAndShift(cfg)
	return (egressID << shift) & mask
}

// DirectMark returns a reserved non-zero fwmark value inside MarkMask that
// never collides with any configured Egress ID. It is used both to pin direct
// flows in conntrack (preventing mid-connection drift after DNS TTL expiry)
// and to mark direct outbound sockets from Nexora's DNS/SNI services.
func DirectMark(cfg *config.Config) uint32 {
	mask, shift := MarkMaskAndShift(cfg)
	used := make(map[uint32]bool, len(cfg.Egresses))
	for _, eg := range cfg.Egresses {
		used[(eg.ID<<shift)&mask] = true
	}
	maxVal := mask >> shift
	for v := maxVal; v >= 1; v-- {
		cand := (v << shift) & mask
		if cand != 0 && !used[cand] {
			return cand
		}
	}
	return mask
}

// BuildNetPlan generates the Edge or Gateway Linux networking plan from cfg.
// All dynamic identifiers are validated before interpolation (C-2, C-3).
func BuildNetPlan(cfg *config.Config) NetPlan {
	table := cfg.Platform.NFTTable
	if !config.ValidNFTTable(table) {
		table = "nexora"
	}
	if cfg.Role == "gateway" {
		return buildGatewayNetPlan(cfg, table)
	}
	return buildEdgeNetPlan(cfg, table)
}

func buildEdgeNetPlan(cfg *config.Config, table string) NetPlan {
	var nft strings.Builder
	var plan NetPlan

	mask, shift := MarkMaskAndShift(cfg)
	invMask := ^mask
	directMark := DirectMark(cfg)

	egMap := make(map[uint32]config.EgressConfig, len(cfg.Egresses))
	hasAnyIPv6Egress := false
	for _, eg := range cfg.Egresses {
		egMap[eg.ID] = eg
		if eg.IPv6Mode != "disabled" && eg.IPv6Mode != "" {
			hasAnyIPv6Egress = true
		}
	}
	grpMap := make(map[string]config.EgressGroupConfig, len(cfg.EgressGroups))
	for _, g := range cfg.EgressGroups {
		grpMap[g.Name] = g
	}
	wanMap := make(map[uint32]config.WANConfig, len(cfg.WANs))
	hasAnyIPv6WAN := false
	for _, w := range cfg.WANs {
		wanMap[w.ID] = w
		if w.GatewayViaV6 != "" {
			hasAnyIPv6WAN = true
		} else if a, err := netip.ParseAddr(w.GatewayVia); err == nil && a.Is6() {
			hasAnyIPv6WAN = true
		}
	}

	resolveEgress := func(egID uint32, groupName string) (config.EgressConfig, bool) {
		if egID != 0 {
			eg, ok := egMap[egID]
			return eg, ok
		}
		if groupName != "" {
			if grp, ok := grpMap[groupName]; ok {
				for _, id := range grp.EgressIDs {
					if eg, ok := egMap[id]; ok {
						return eg, true
					}
				}
			}
		}
		return config.EgressConfig{}, false
	}

	// Collect static bypass prefixes (RFC special-use ranges + local_prefixes + Gateway IP literals).
	var bypassV4, bypassV6 []string
	seenV4 := make(map[string]bool)
	seenV6 := make(map[string]bool)
	addBypassPfx := func(pfx netip.Prefix) {
		addr := pfx.Addr().Unmap()
		if !addr.IsValid() || addr.Zone() != "" {
			return
		}
		norm := netip.PrefixFrom(addr, pfx.Bits()).Masked()
		s := norm.String()
		if addr.Is6() {
			if !seenV6[s] {
				seenV6[s] = true
				bypassV6 = append(bypassV6, s)
			}
		} else {
			if !seenV4[s] {
				seenV4[s] = true
				bypassV4 = append(bypassV4, s)
			}
		}
	}
	for _, special := range []string{
		"127.0.0.0/8",
		"169.254.0.0/16",
		"224.0.0.0/4",
		"255.255.255.255/32",
		"::1/128",
		"fe80::/10",
		"ff00::/8",
	} {
		addBypassPfx(netip.MustParsePrefix(special))
	}
	for _, rawPfx := range cfg.Policies.LocalPrefixes {
		if pfx, err := netip.ParsePrefix(rawPfx); err == nil {
			addBypassPfx(pfx)
		}
	}
	for _, gw := range cfg.Gateways {
		if addr, ok := parseHostAddr(gw.BootstrapAddr); ok {
			addBypassPfx(netip.PrefixFrom(addr, addr.BitLen()))
		}
		for _, ep := range gw.UDPEndpoints {
			if addr, ok := parseHostAddr(ep); ok {
				addBypassPfx(netip.PrefixFrom(addr, addr.BitLen()))
			}
		}
	}
	sort.Strings(bypassV4)
	sort.Strings(bypassV6)

	nft.WriteString(fmt.Sprintf("table inet %s\n", table))
	nft.WriteString(fmt.Sprintf("delete table inet %s\n", table))
	nft.WriteString(fmt.Sprintf("table inet %s {\n", table))

	// Static bypass sets (special-use + local prefixes + static Gateway IPs) and
	// separate non-interval dynamic bypass sets for DDNS-resolved Gateway IPs (M-4).
	writeIntervalSet(&nft, "bypass_v4", "ipv4_addr", bypassV4)
	writeIntervalSet(&nft, "bypass_v6", "ipv6_addr", bypassV6)
	nft.WriteString("  set bypass_dyn_v4 { type ipv4_addr; flags timeout; }\n")
	nft.WriteString("  set bypass_dyn_v6 { type ipv6_addr; flags timeout; }\n")

	// Dynamic DNS/SNI sets populated with per-element TTL.
	nft.WriteString("  set block_dyn_v4 { type ipv4_addr; flags timeout; }\n")
	nft.WriteString("  set block_dyn_v6 { type ipv6_addr; flags timeout; }\n")
	nft.WriteString("  set direct_dyn_v4 { type ipv4_addr; flags timeout; }\n")
	nft.WriteString("  set direct_dyn_v6 { type ipv6_addr; flags timeout; }\n")
	for _, w := range cfg.WANs {
		if w.Enabled && w.Mark != 0 {
			nft.WriteString(fmt.Sprintf("  set direct_wan_%d_dyn_v4 { type ipv4_addr; flags timeout; }\n", w.ID))
			nft.WriteString(fmt.Sprintf("  set direct_wan_%d_dyn_v6 { type ipv6_addr; flags timeout; }\n", w.ID))
		}
	}
	for _, eg := range cfg.Egresses {
		nft.WriteString(fmt.Sprintf("  set eg_%d_dyn_v4 { type ipv4_addr; flags timeout; }\n", eg.ID))
		if eg.IPv6Mode != "disabled" && eg.IPv6Mode != "" {
			nft.WriteString(fmt.Sprintf("  set eg_%d_dyn_v6 { type ipv6_addr; flags timeout; }\n", eg.ID))
		}
	}
	nft.WriteString("\n")

	// Chain: prerouting (mangle, priority -150) — RouteBinding restoration and Tiers 1–5.
	// Tier 7 default intentionally runs AFTER sni_prerouting (dstnat -100) in
	// prerouting_default (priority -90) so undecided TLS flows can be inspected by SNI (C-7).
	nft.WriteString("  chain prerouting {\n")
	nft.WriteString("    type filter hook prerouting priority mangle; policy accept;\n")
	nft.WriteString("    fib daddr type { local, broadcast, multicast, anycast } return\n")
	for _, w := range cfg.WANs {
		if w.Enabled && config.ValidIfaceName(w.Interface) {
			nft.WriteString(fmt.Sprintf("    iifname \"%s\" return\n", w.Interface))
		}
	}
	for _, eg := range cfg.Egresses {
		if config.ValidIfaceName(eg.TUNName) {
			nft.WriteString(fmt.Sprintf("    iifname \"%s\" return\n", eg.TUNName))
		}
	}

	// Restore pinned conntrack RouteBindings (both direct and per-egress) without
	// unary '~' or two-register bitwise OR (compatible with Linux < 6.13 / OpenWrt 23.05+ C-2).
	nft.WriteString(fmt.Sprintf("    ct mark & 0x%08x == 0x%08x return\n", mask, directMark))
	for _, w := range cfg.WANs {
		if w.Enabled && w.Mark != 0 && (w.Mark&mask) == 0 {
			nft.WriteString(fmt.Sprintf("    ct mark == 0x%x meta mark set 0x%x return\n", w.Mark, w.Mark))
		}
	}
	for _, eg := range cfg.Egresses {
		egMark := (eg.ID << shift) & mask
		if egMark == 0 {
			continue
		}
		nft.WriteString(fmt.Sprintf("    ct mark & 0x%08x == 0x%08x meta mark set meta mark & 0x%08x | 0x%08x return\n",
			mask, egMark, invMask, egMark))
	}

	// Tier 1: Static & dynamic bypass (local prefixes, special-use ranges, Gateway endpoints).
	nft.WriteString("    ip daddr @bypass_v4 return\n")
	nft.WriteString("    ip6 daddr @bypass_v6 return\n")
	nft.WriteString("    ip daddr @bypass_dyn_v4 return\n")
	nft.WriteString("    ip6 daddr @bypass_dyn_v6 return\n")

	// Sort compiled static IP/CIDR/proto/port rules by Tier asc, Priority asc (C-10).
	sortedRules := slices.Clone(cfg.Policies.Rules)
	sort.SliceStable(sortedRules, func(i, j int) bool {
		if sortedRules[i].Tier != sortedRules[j].Tier {
			return sortedRules[i].Tier < sortedRules[j].Tier
		}
		return sortedRules[i].Priority < sortedRules[j].Priority
	})

	// Tiers 2 & 3: Explicit block and admin device/CIDR static rules run BEFORE Tier 4 dynamic sets.
	for _, r := range sortedRules {
		if r.Tier > 3 || len(r.Domains) > 0 || len(r.SNIs) > 0 {
			continue
		}
		emitCompiledStaticRule(&nft, r, resolveEgress, wanMap, invMask, mask, shift, directMark)
	}

	// Tier 4: Dynamic DNS / SNI sets (TTL-scoped, pinned to conntrack on match).
	nft.WriteString("    ip daddr @block_dyn_v4 drop\n")
	nft.WriteString("    ip6 daddr @block_dyn_v6 drop\n")
	nft.WriteString(fmt.Sprintf("    ip daddr @direct_dyn_v4 ct mark set ct mark & 0x%08x | 0x%08x return\n", invMask, directMark))
	nft.WriteString(fmt.Sprintf("    ip6 daddr @direct_dyn_v6 ct mark set ct mark & 0x%08x | 0x%08x return\n", invMask, directMark))
	for _, w := range cfg.WANs {
		if w.Enabled && w.Mark != 0 {
			nft.WriteString(fmt.Sprintf("    ip daddr @direct_wan_%d_dyn_v4 meta mark set 0x%x ct mark set 0x%x return\n", w.ID, w.Mark, w.Mark))
			nft.WriteString(fmt.Sprintf("    ip6 daddr @direct_wan_%d_dyn_v6 meta mark set 0x%x ct mark set 0x%x return\n", w.ID, w.Mark, w.Mark))
		}
	}
	for _, eg := range cfg.Egresses {
		egMark := (eg.ID << shift) & mask
		if egMark == 0 {
			continue
		}
		nft.WriteString(fmt.Sprintf("    ip daddr @eg_%d_dyn_v4 meta mark set meta mark & 0x%08x | 0x%08x ct mark set ct mark & 0x%08x | 0x%08x return\n",
			eg.ID, invMask, egMark, invMask, egMark))
		if eg.IPv6Mode != "disabled" && eg.IPv6Mode != "" {
			writeIPv6EgressMatchRule(&nft, eg, fmt.Sprintf("ip6 daddr @eg_%d_dyn_v6", eg.ID), invMask, egMark, directMark, false)
		}
	}

	// Tier 5: Static protocol/port/cost rules run AFTER Tier 4 dynamic sets (C-10).
	for _, r := range sortedRules {
		if r.Tier <= 3 || len(r.Domains) > 0 || len(r.SNIs) > 0 {
			continue
		}
		emitCompiledStaticRule(&nft, r, resolveEgress, wanMap, invMask, mask, shift, directMark)
	}
	nft.WriteString("  }\n\n")

	// Chain: output (route) — exempt outer WAN sockets, direct DNS/SNI sockets, and explicit Egress-marked sockets.
	nft.WriteString("  chain output {\n")
	nft.WriteString("    type route hook output priority mangle; policy accept;\n")
	nft.WriteString(fmt.Sprintf("    meta mark & 0x%08x == 0x%08x return\n", mask, directMark))
	for _, w := range cfg.WANs {
		if w.Enabled && w.Mark != 0 {
			nft.WriteString(fmt.Sprintf("    meta mark 0x%x return\n", w.Mark))
		}
	}
	for _, eg := range cfg.Egresses {
		egMark := (eg.ID << shift) & mask
		if egMark != 0 {
			nft.WriteString(fmt.Sprintf("    meta mark & 0x%08x == 0x%08x return\n", mask, egMark))
		}
	}
	nft.WriteString("  }\n\n")

	// Optional Chains: sni_prerouting (dstnat -100) + input_sni (filter 0) when
	// transparent TLS SNI router is enabled in redirect mode (C-6, C-7).
	if cfg.SNI.Enabled && cfg.SNI.Mode == "redirect" && cfg.SNI.ListenAddr != "" {
		if host, pStr, err := net.SplitHostPort(cfg.SNI.ListenAddr); err == nil {
			if sniPort, err := strconv.Atoi(pStr); err == nil && sniPort > 0 && sniPort <= 65535 {
				ports := cfg.SNI.Ports
				if len(ports) == 0 {
					ports = []uint16{443}
				}
				seenPort := make(map[uint16]bool, len(ports))
				portStrs := make([]string, 0, len(ports))
				for _, pt := range ports {
					if pt == 0 || seenPort[pt] {
						continue
					}
					seenPort[pt] = true
					portStrs = append(portStrs, strconv.Itoa(int(pt)))
				}
				protoFilter := ""
				cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
				if cleanHost != "" && cleanHost != "::" {
					if ip, err := netip.ParseAddr(cleanHost); err == nil && ip.Zone() == "" {
						ip = ip.Unmap()
						if ip.Is4() {
							protoFilter = "meta nfproto ipv4 "
						} else if ip.Is6() {
							protoFilter = "meta nfproto ipv6 "
						}
					}
				}
				nft.WriteString("  chain sni_prerouting {\n")
				nft.WriteString("    type nat hook prerouting priority dstnat; policy accept;\n")
				nft.WriteString("    fib daddr type { local, broadcast, multicast, anycast } return\n")
				for _, w := range cfg.WANs {
					if w.Enabled && config.ValidIfaceName(w.Interface) {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" return\n", w.Interface))
					}
				}
				for _, eg := range cfg.Egresses {
					if config.ValidIfaceName(eg.TUNName) {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" return\n", eg.TUNName))
					}
				}
				// Skip any flow already pinned by Tiers 2-5 in prerouting (direct, egress, or WAN).
				nft.WriteString(fmt.Sprintf("    ct mark & 0x%08x != 0 return\n", mask))
				for _, w := range cfg.WANs {
					if w.Enabled && w.Mark != 0 && (w.Mark&mask) == 0 {
						nft.WriteString(fmt.Sprintf("    ct mark == 0x%x return\n", w.Mark))
					}
				}
				nft.WriteString("    ip daddr @bypass_v4 return\n")
				nft.WriteString("    ip6 daddr @bypass_v6 return\n")
				nft.WriteString("    ip daddr @bypass_dyn_v4 return\n")
				nft.WriteString("    ip6 daddr @bypass_dyn_v6 return\n")
				nft.WriteString(fmt.Sprintf("    %stcp dport { %s } redirect to :%d\n", protoFilter, strings.Join(portStrs, ", "), sniPort))
				nft.WriteString("  }\n\n")

				// Block direct WAN / TUN access to the wildcard local SNI redirect port (C-6).
				nft.WriteString("  chain input_sni {\n")
				nft.WriteString("    type filter hook input priority filter; policy accept;\n")
				for _, w := range cfg.WANs {
					if w.Enabled && config.ValidIfaceName(w.Interface) {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport %d drop\n", w.Interface, sniPort))
					}
				}
				for _, eg := range cfg.Egresses {
					if config.ValidIfaceName(eg.TUNName) {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport %d drop\n", eg.TUNName, sniPort))
					}
				}
				nft.WriteString("  }\n\n")
			}
		}
	}

	// Optional Chain: input_dns — when Edge DNS binds a non-loopback address,
	// block unsolicited WAN queries while preserving LAN access and reply packets.
	if cfg.DNS.Enabled && cfg.DNS.ListenAddr != "" {
		if host, pStr, err := net.SplitHostPort(cfg.DNS.ListenAddr); err == nil {
			if dnsPort, err := strconv.Atoi(pStr); err == nil && dnsPort > 0 && dnsPort <= 65535 {
				cleanHost := strings.Trim(strings.TrimSpace(host), "[]")
				isLoopback := false
				if ip, err := netip.ParseAddr(cleanHost); err == nil && ip.Unmap().IsLoopback() {
					isLoopback = true
				}
				if !isLoopback {
					dnsProto := normalizeDNSProto(cfg.DNS.Protocol)
					var wanIfaces []string
					for _, w := range cfg.WANs {
						if w.Enabled && config.ValidIfaceName(w.Interface) {
							wanIfaces = append(wanIfaces, w.Interface)
						}
					}
					wanIfaces = dedupSortedStrings(wanIfaces)
					if len(wanIfaces) > 0 {
						nft.WriteString("  chain input_dns {\n")
						nft.WriteString("    type filter hook input priority filter; policy accept;\n")
						nft.WriteString("    ct state established,related accept\n")
						for _, iface := range wanIfaces {
							if dnsProto == "both" || dnsProto == "udp" {
								nft.WriteString(fmt.Sprintf("    iifname \"%s\" udp dport %d drop\n", iface, dnsPort))
							}
							if dnsProto == "both" || dnsProto == "tcp" {
								nft.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport %d drop\n", iface, dnsPort))
							}
						}
						nft.WriteString("  }\n\n")
					}
				}
			}
		}
	}

	// Chain: prerouting_default (priority -90 = dstnat + 10) — Tier 7 fallback for flows
	// not decided in Tiers 1-5 and not redirected locally by sni_prerouting (C-7).
	nft.WriteString("  chain prerouting_default {\n")
	nft.WriteString("    type filter hook prerouting priority -90; policy accept;\n")
	nft.WriteString("    fib daddr type { local, broadcast, multicast, anycast } return\n")
	for _, w := range cfg.WANs {
		if w.Enabled && config.ValidIfaceName(w.Interface) {
			nft.WriteString(fmt.Sprintf("    iifname \"%s\" return\n", w.Interface))
		}
	}
	for _, eg := range cfg.Egresses {
		if config.ValidIfaceName(eg.TUNName) {
			nft.WriteString(fmt.Sprintf("    iifname \"%s\" return\n", eg.TUNName))
		}
	}
	nft.WriteString(fmt.Sprintf("    ct mark & 0x%08x != 0 return\n", mask))
	for _, w := range cfg.WANs {
		if w.Enabled && w.Mark != 0 && (w.Mark&mask) == 0 {
			nft.WriteString(fmt.Sprintf("    ct mark == 0x%x return\n", w.Mark))
		}
	}
	nft.WriteString("    ip daddr @bypass_v4 return\n")
	nft.WriteString("    ip6 daddr @bypass_v6 return\n")
	nft.WriteString("    ip daddr @bypass_dyn_v4 return\n")
	nft.WriteString("    ip6 daddr @bypass_dyn_v6 return\n")

	defAction := cfg.Policies.DefaultAction
	if defAction == "" {
		defAction = "egress"
	}
	switch defAction {
	case "direct":
		nft.WriteString(fmt.Sprintf("    ct mark set ct mark & 0x%08x | 0x%08x return\n", invMask, directMark))
	case "block":
		nft.WriteString("    drop\n")
	default:
		defEg, ok := resolveEgress(cfg.Policies.DefaultEgress, cfg.Policies.DefaultGroup)
		if !ok && len(cfg.Egresses) > 0 {
			defEg = cfg.Egresses[0]
			ok = true
		}
		if ok {
			egMark := (defEg.ID << shift) & mask
			if egMark != 0 {
				nft.WriteString(fmt.Sprintf("    meta nfproto ipv4 meta mark set meta mark & 0x%08x | 0x%08x ct mark set ct mark & 0x%08x | 0x%08x return\n",
					invMask, egMark, invMask, egMark))
				writeIPv6EgressMatchRule(&nft, defEg, "", invMask, egMark, directMark, cfg.Policies.DefaultFailClosed)
			}
		}
	}
	nft.WriteString("  }\n\n")

	// Chain: forward_mss — bidirectional TCP MSS clamping (only clamp when size > mss, M-3, §13.4).
	nft.WriteString("  chain forward_mss {\n")
	nft.WriteString("    type filter hook forward priority mangle; policy accept;\n")
	for _, eg := range cfg.Egresses {
		if !config.ValidIfaceName(eg.TUNName) {
			continue
		}
		mss4 := int(eg.TUNMTU) - 40
		mss6 := int(eg.TUNMTU) - 60
		nft.WriteString(fmt.Sprintf("    oifname \"%s\" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n", eg.TUNName, mss4, mss4))
		nft.WriteString(fmt.Sprintf("    iifname \"%s\" meta nfproto ipv4 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n", eg.TUNName, mss4, mss4))
		nft.WriteString(fmt.Sprintf("    oifname \"%s\" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n", eg.TUNName, mss6, mss6))
		nft.WriteString(fmt.Sprintf("    iifname \"%s\" meta nfproto ipv6 tcp flags & (syn | rst) == syn tcp option maxseg size > %d tcp option maxseg size set %d\n", eg.TUNName, mss6, mss6))
	}
	nft.WriteString("  }\n")
	nft.WriteString("}\n")

	prio := cfg.Platform.RouteRuleBasePrio
	if prio == 0 {
		prio = 12000
	}

	// Enable IPv6 forwarding and preserve RA default routes on WANs when IPv6 is active (§16).
	if hasAnyIPv6Egress || hasAnyIPv6WAN {
		plan.addCmd("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
		for _, w := range cfg.WANs {
			if w.Enabled && config.ValidIfaceName(w.Interface) {
				plan.addCmd("sysctl", "-w", "net.ipv6.conf."+sysctlIface(w.Interface)+".accept_ra=2")
			}
		}
	}

	// Configure each Egress TUN device and its policy rules.
	for idx, eg := range cfg.Egresses {
		if !config.ValidIfaceName(eg.TUNName) {
			continue
		}
		egTable := strconv.Itoa(200 + int(eg.ID))
		egMark := (eg.ID << shift) & mask
		markSpec := fmt.Sprintf("0x%08x/0x%08x", egMark, mask)
		pStr := strconv.Itoa(prio + idx)

		if eg.IPv6Mode == "disabled" || eg.IPv6Mode == "" {
			plan.addCmd("sysctl", "-w", "net.ipv6.conf."+sysctlIface(eg.TUNName)+".disable_ipv6=1")
		}
		plan.addCmd("ip", "link", "set", "dev", eg.TUNName, "mtu", strconv.Itoa(int(eg.TUNMTU)), "txqueuelen", "1000", "up")
		if pfx, err := netip.ParsePrefix(eg.TUNAddrV4); err == nil && pfx.Addr().Is4() {
			plan.addCmd("ip", "-4", "addr", "replace", pfx.String(), "dev", eg.TUNName)
		}
		if pfx, err := netip.ParsePrefix(eg.TUNAddrV6); err == nil && pfx.Addr().Is6() {
			plan.addCmd("ip", "-6", "addr", "replace", pfx.String(), "dev", eg.TUNName)
		}
		plan.addCmd("ip", "-4", "route", "replace", "default", "dev", eg.TUNName, "table", egTable)
		plan.addCmd("ip", "-4", "rule", "add", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
		plan.addRollback("ip", "-4", "rule", "del", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
		plan.addRollback("ip", "-4", "route", "flush", "table", egTable)

		if eg.IPv6Mode != "disabled" && eg.IPv6Mode != "" {
			plan.addCmd("ip", "-6", "route", "replace", "default", "dev", eg.TUNName, "table", egTable)
			plan.addCmd("ip", "-6", "rule", "add", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
			plan.addRollback("ip", "-6", "rule", "del", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
			plan.addRollback("ip", "-6", "route", "flush", "table", egTable)
		}
	}

	// Configure dedicated WAN routing tables (supports single-stack IPv4, single-stack IPv6,
	// or dual-stack via gateway_via + gateway_via_v6 on the same physical WAN).
	for idx, w := range cfg.WANs {
		if !w.Enabled || w.RouteTable == 0 || w.Mark == 0 || !config.ValidIfaceName(w.Interface) {
			continue
		}
		rtStr := strconv.Itoa(w.RouteTable)
		markHex := fmt.Sprintf("0x%x", w.Mark)
		pStr := strconv.Itoa(prio + 100 + idx)

		var via4, via6 netip.Addr
		wantV4, wantV6 := false, false
		if w.GatewayVia != "" {
			if a, err := netip.ParseAddr(w.GatewayVia); err == nil && a.Zone() == "" {
				if a.Is6() {
					via6 = a
					wantV6 = true
				} else {
					via4 = a
					wantV4 = true
				}
			}
		}
		if w.GatewayViaV6 != "" {
			if a6, err := netip.ParseAddr(w.GatewayViaV6); err == nil && a6.Zone() == "" && a6.Is6() {
				via6 = a6
				wantV6 = true
			}
		}
		if !wantV4 && !wantV6 {
			if a, ok := parseHostAddr(w.LocalAddr); ok && a.Is6() {
				wantV6 = true
			} else {
				wantV4 = true
			}
		}

		if wantV4 {
			if via4.IsValid() {
				plan.addCmd("ip", "-4", "route", "replace", "default", "via", via4.String(), "dev", w.Interface, "table", rtStr, "metric", "10")
			} else {
				plan.addCmd("ip", "-4", "route", "replace", "default", "dev", w.Interface, "table", rtStr, "metric", "10")
			}
			plan.addCmd("ip", "-4", "route", "replace", "blackhole", "default", "table", rtStr, "metric", "9999")
			plan.addCmd("ip", "-4", "rule", "add", "fwmark", markHex, "lookup", rtStr, "priority", pStr)
			plan.addRollback("ip", "-4", "rule", "del", "fwmark", markHex, "lookup", rtStr, "priority", pStr)
			plan.addRollback("ip", "-4", "route", "flush", "table", rtStr)
			plan.addCmd("sysctl", "-w", "net.ipv4.conf."+sysctlIface(w.Interface)+".rp_filter=2")
		}
		if wantV6 {
			if via6.IsValid() {
				plan.addCmd("ip", "-6", "route", "replace", "default", "via", via6.String(), "dev", w.Interface, "table", rtStr, "metric", "10")
			} else {
				plan.addCmd("ip", "-6", "route", "replace", "default", "dev", w.Interface, "table", rtStr, "metric", "10")
			}
			plan.addCmd("ip", "-6", "route", "replace", "blackhole", "default", "table", rtStr, "metric", "9999")
			plan.addCmd("ip", "-6", "rule", "add", "fwmark", markHex, "lookup", rtStr, "priority", pStr)
			plan.addRollback("ip", "-6", "rule", "del", "fwmark", markHex, "lookup", rtStr, "priority", pStr)
			plan.addRollback("ip", "-6", "route", "flush", "table", rtStr)
		}
	}

	plan.addRollback("nft", "delete", "table", "inet", table)
	plan.NFTRuleset = nft.String()
	if cfg.Platform.SwanixCompat {
		plan.Notes = append(plan.Notes, fmt.Sprintf("Swanix compatibility active: Nexora uses isolated mark mask 0x%08x (shift %d, direct pin 0x%08x) and priority range %d+.", mask, shift, directMark, prio))
	}
	if cfg.DNS.Enabled {
		plan.Notes = append(plan.Notes, fmt.Sprintf("Built-in split-horizon DNS forwarder active on %s (protocol=%s); dynamic nft sets sync automatically on resolution.", cfg.DNS.ListenAddr, normalizeDNSProto(cfg.DNS.Protocol)))
	}
	if cfg.SNI.Enabled {
		plan.Notes = append(plan.Notes, fmt.Sprintf("SNI routing active in mode=%s (ports=%v).", cfg.SNI.Mode, cfg.SNI.Ports))
	}
	return plan
}

func writeIntervalSet(nft *strings.Builder, name, elemType string, elems []string) {
	if len(elems) == 0 {
		nft.WriteString(fmt.Sprintf("  set %s { type %s; flags interval; auto-merge; }\n", name, elemType))
		return
	}
	nft.WriteString(fmt.Sprintf("  set %s { type %s; flags interval; auto-merge; elements = { %s }; }\n",
		name, elemType, strings.Join(elems, ", ")))
}

// writeIPv6EgressMatchRule emits an IPv6 marking/drop rule honoring eg.IPv6Mode (§16).
// When failClosed is false and IPv6 does not match the egress's source prefix (or IPv6
// is disabled on the egress), it explicitly pins directMark so traffic does not fall
// through to a different NAT66/default egress (H-3).
func writeIPv6EgressMatchRule(nft *strings.Builder, eg config.EgressConfig, extraMatch string, invMask, egMark, directMark uint32, failClosed bool) {
	prefix := ""
	if extraMatch != "" {
		prefix = extraMatch + " "
	}
	switch eg.IPv6Mode {
	case "nat66":
		if extraMatch == "" {
			nft.WriteString(fmt.Sprintf("    meta nfproto ipv6 meta mark set meta mark & 0x%08x | 0x%08x ct mark set ct mark & 0x%08x | 0x%08x return\n",
				invMask, egMark, invMask, egMark))
		} else {
			nft.WriteString(fmt.Sprintf("    %smeta mark set meta mark & 0x%08x | 0x%08x ct mark set ct mark & 0x%08x | 0x%08x return\n",
				prefix, invMask, egMark, invMask, egMark))
		}
	case "routed_prefix":
		if len(eg.IPv6Prefixes) > 0 {
			var valid []string
			for _, raw := range eg.IPv6Prefixes {
				if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() && p.Addr().Zone() == "" {
					valid = append(valid, p.Masked().String())
				}
			}
			valid = dedupSortedStrings(valid)
			if len(valid) > 0 {
				nft.WriteString(fmt.Sprintf("    %sip6 saddr { %s } meta mark set meta mark & 0x%08x | 0x%08x ct mark set ct mark & 0x%08x | 0x%08x return\n",
					prefix, strings.Join(valid, ", "), invMask, egMark, invMask, egMark))
			}
		}
		if failClosed {
			if extraMatch == "" {
				nft.WriteString("    meta nfproto ipv6 drop\n")
			} else {
				nft.WriteString(fmt.Sprintf("    %sdrop\n", prefix))
			}
		} else {
			if extraMatch == "" {
				nft.WriteString(fmt.Sprintf("    meta nfproto ipv6 ct mark set ct mark & 0x%08x | 0x%08x return\n", invMask, directMark))
			} else {
				nft.WriteString(fmt.Sprintf("    %sct mark set ct mark & 0x%08x | 0x%08x return\n", prefix, invMask, directMark))
			}
		}
	default: // disabled
		if failClosed {
			if extraMatch == "" {
				nft.WriteString("    meta nfproto ipv6 drop\n")
			} else {
				nft.WriteString(fmt.Sprintf("    %sdrop\n", prefix))
			}
		} else {
			if extraMatch == "" {
				nft.WriteString(fmt.Sprintf("    meta nfproto ipv6 ct mark set ct mark & 0x%08x | 0x%08x return\n", invMask, directMark))
			} else {
				nft.WriteString(fmt.Sprintf("    %sct mark set ct mark & 0x%08x | 0x%08x return\n", prefix, invMask, directMark))
			}
		}
	}
}

func emitCompiledStaticRule(
	nft *strings.Builder,
	r config.RuleConfig,
	resolveEgress func(uint32, string) (config.EgressConfig, bool),
	wanMap map[uint32]config.WANConfig,
	invMask, mask, shift, directMark uint32,
) {
	var src4, src6, dst4, dst6 []string
	for _, s := range r.SrcPrefixes {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Zone() == "" {
			if p.Addr().Is6() {
				src6 = append(src6, p.Masked().String())
			} else {
				src4 = append(src4, p.Masked().String())
			}
		}
	}
	for _, s := range r.DstPrefixes {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Zone() == "" {
			if p.Addr().Is6() {
				dst6 = append(dst6, p.Masked().String())
			} else {
				dst4 = append(dst4, p.Masked().String())
			}
		}
	}
	src4 = dedupSortedStrings(src4)
	src6 = dedupSortedStrings(src6)
	dst4 = dedupSortedStrings(dst4)
	dst6 = dedupSortedStrings(dst6)

	hasSrc := len(r.SrcPrefixes) > 0
	hasDst := len(r.DstPrefixes) > 0

	// Determine which IP families this rule applies to.
	matchV4 := (!hasSrc || len(src4) > 0) && (!hasDst || len(dst4) > 0) && r.Proto != 58
	matchV6 := (!hasSrc || len(src6) > 0) && (!hasDst || len(dst6) > 0) && r.Proto != 1

	// Build L4 protocol/port clauses.
	l4Clauses := buildL4MatchClauses(r.Proto, r.DstPortMin, r.DstPortMax)

	emitForFamily := func(isV6 bool, srcs, dsts []string) {
		var base []string
		if !isV6 {
			if len(srcs) == 0 && len(dsts) == 0 {
				base = append(base, "meta nfproto ipv4")
			}
			if len(srcs) > 0 {
				base = append(base, "ip saddr { "+strings.Join(srcs, ", ")+" }")
			}
			if len(dsts) > 0 {
				base = append(base, "ip daddr { "+strings.Join(dsts, ", ")+" }")
			}
		} else {
			if len(srcs) == 0 && len(dsts) == 0 {
				base = append(base, "meta nfproto ipv6")
			}
			if len(srcs) > 0 {
				base = append(base, "ip6 saddr { "+strings.Join(srcs, ", ")+" }")
			}
			if len(dsts) > 0 {
				base = append(base, "ip6 daddr { "+strings.Join(dsts, ", ")+" }")
			}
		}

		for _, l4 := range l4Clauses {
			parts := append([]string(nil), base...)
			if l4 != "" {
				parts = append(parts, l4)
			}
			matchExpr := strings.Join(parts, " ")
			switch r.Action {
			case "block":
				nft.WriteString(fmt.Sprintf("    %s drop\n", matchExpr))
			case "direct":
				if w, ok := wanMap[r.DirectWANID]; ok && w.Enabled && w.Mark != 0 {
					nft.WriteString(fmt.Sprintf("    %s meta mark set 0x%x ct mark set 0x%x return\n", matchExpr, w.Mark, w.Mark))
				} else {
					nft.WriteString(fmt.Sprintf("    %s ct mark set ct mark & 0x%08x | 0x%08x return\n", matchExpr, invMask, directMark))
				}
			case "egress":
				eg, ok := resolveEgress(r.EgressID, r.EgressGroup)
				if !ok {
					if r.FailClosed {
						nft.WriteString(fmt.Sprintf("    %s drop\n", matchExpr))
					}
					continue
				}
				egMark := (eg.ID << shift) & mask
				if egMark == 0 {
					continue
				}
				if !isV6 {
					nft.WriteString(fmt.Sprintf("    %s meta mark set meta mark & 0x%08x | 0x%08x ct mark set ct mark & 0x%08x | 0x%08x return\n",
						matchExpr, invMask, egMark, invMask, egMark))
				} else {
					writeIPv6EgressMatchRule(nft, eg, matchExpr, invMask, egMark, directMark, r.FailClosed)
				}
			}
		}
	}

	if matchV4 {
		emitForFamily(false, src4, dst4)
	}
	if matchV6 {
		emitForFamily(true, src6, dst6)
	}
}

func buildL4MatchClauses(proto uint8, portMin, portMax uint16) []string {
	portExpr := ""
	if portMin > 0 {
		if portMax == 0 || portMax == portMin {
			portExpr = strconv.Itoa(int(portMin))
		} else {
			portExpr = fmt.Sprintf("%d-%d", portMin, portMax)
		}
	}
	switch proto {
	case 0:
		if portExpr == "" {
			return []string{""}
		}
		return []string{"tcp dport " + portExpr, "udp dport " + portExpr}
	case 6:
		if portExpr == "" {
			return []string{"meta l4proto tcp"}
		}
		return []string{"tcp dport " + portExpr}
	case 17:
		if portExpr == "" {
			return []string{"meta l4proto udp"}
		}
		return []string{"udp dport " + portExpr}
	case 1:
		return []string{"meta l4proto icmp"}
	case 58:
		return []string{"meta l4proto ipv6-icmp"}
	default:
		return []string{fmt.Sprintf("meta l4proto %d", proto)}
	}
}

func buildGatewayNetPlan(cfg *config.Config, table string) NetPlan {
	var nft strings.Builder
	var plan NetPlan

	mask, shift := MarkMaskAndShift(cfg)
	invMask := ^mask
	multiEgress := len(cfg.Egresses) > 1
	prio := cfg.Platform.RouteRuleBasePrio
	if prio == 0 {
		prio = 12000
	}

	nft.WriteString(fmt.Sprintf("table inet %s\n", table))
	nft.WriteString(fmt.Sprintf("delete table inet %s\n", table))
	nft.WriteString(fmt.Sprintf("table inet %s {\n", table))
	if multiEgress {
		// Pin per-egress conntrack mark on ingress TUN packets and restore on return packets
		// so peers allowed on multiple egresses route replies back to the originating TUN.
		nft.WriteString("  chain prerouting {\n")
		nft.WriteString("    type filter hook prerouting priority mangle; policy accept;\n")
		for _, eg := range cfg.Egresses {
			egMark := (eg.ID << shift) & mask
			if egMark == 0 || !config.ValidIfaceName(eg.TUNName) {
				continue
			}
			nft.WriteString(fmt.Sprintf("    iifname \"%s\" ct mark set ct mark & 0x%08x | 0x%08x return\n", eg.TUNName, invMask, egMark))
		}
		for _, eg := range cfg.Egresses {
			egMark := (eg.ID << shift) & mask
			if egMark == 0 {
				continue
			}
			nft.WriteString(fmt.Sprintf("    ct mark & 0x%08x == 0x%08x meta mark set meta mark & 0x%08x | 0x%08x return\n",
				mask, egMark, invMask, egMark))
		}
		nft.WriteString("  }\n")
		if cfg.DNS.Enabled {
			// Restore per-egress conntrack mark on locally-originated DNS replies so
			// multi-egress Gateways return answers via the originating Egress TUN.
			nft.WriteString("  chain output {\n")
			nft.WriteString("    type route hook output priority mangle; policy accept;\n")
			for _, eg := range cfg.Egresses {
				egMark := (eg.ID << shift) & mask
				if egMark == 0 {
					continue
				}
				nft.WriteString(fmt.Sprintf("    ct mark & 0x%08x == 0x%08x meta mark set meta mark & 0x%08x | 0x%08x return\n",
					mask, egMark, invMask, egMark))
			}
			nft.WriteString("  }\n")
		}
	}
	if cfg.DNS.Enabled && cfg.DNS.ListenAddr != "" {
		if _, pStr, err := net.SplitHostPort(cfg.DNS.ListenAddr); err == nil {
			if dnsPort, err := strconv.Atoi(pStr); err == nil && dnsPort > 0 && dnsPort <= 65535 {
				dnsProto := normalizeDNSProto(cfg.DNS.Protocol)
				wantUDP := dnsProto == "both" || dnsProto == "udp"
				wantTCP := dnsProto == "both" || dnsProto == "tcp"

				var tunIfaces, snatIfaces []string
				for _, eg := range cfg.Egresses {
					if config.ValidIfaceName(eg.TUNName) {
						tunIfaces = append(tunIfaces, eg.TUNName)
					}
					if config.ValidIfaceName(eg.SNATInterface) {
						snatIfaces = append(snatIfaces, eg.SNATInterface)
					}
				}
				tunIfaces = dedupSortedStrings(tunIfaces)
				snatIfaces = dedupSortedStrings(snatIfaces)

				var extraV4, extraV6 []string
				for _, raw := range cfg.DNS.AllowSources {
					if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Zone() == "" {
						norm := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked().String()
						if p.Addr().Unmap().Is6() {
							extraV6 = append(extraV6, norm)
						} else {
							extraV4 = append(extraV4, norm)
						}
					}
				}
				extraV4 = dedupSortedStrings(extraV4)
				extraV6 = dedupSortedStrings(extraV6)

				nft.WriteString("  chain input_dns {\n")
				nft.WriteString("    type filter hook input priority filter; policy accept;\n")
				nft.WriteString("    ct state established,related accept\n")
				if wantUDP {
					nft.WriteString(fmt.Sprintf("    iifname \"lo\" udp dport %d accept\n", dnsPort))
				}
				if wantTCP {
					nft.WriteString(fmt.Sprintf("    iifname \"lo\" tcp dport %d accept\n", dnsPort))
				}
				for _, tun := range tunIfaces {
					if wantUDP {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" udp dport %d accept\n", tun, dnsPort))
					}
					if wantTCP {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport %d accept\n", tun, dnsPort))
					}
				}
				for _, pfx := range extraV4 {
					if wantUDP {
						nft.WriteString(fmt.Sprintf("    ip saddr %s udp dport %d accept\n", pfx, dnsPort))
					}
					if wantTCP {
						nft.WriteString(fmt.Sprintf("    ip saddr %s tcp dport %d accept\n", pfx, dnsPort))
					}
				}
				for _, pfx := range extraV6 {
					if wantUDP {
						nft.WriteString(fmt.Sprintf("    ip6 saddr %s udp dport %d accept\n", pfx, dnsPort))
					}
					if wantTCP {
						nft.WriteString(fmt.Sprintf("    ip6 saddr %s tcp dport %d accept\n", pfx, dnsPort))
					}
				}
				for _, snat := range snatIfaces {
					if wantUDP {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" udp dport %d drop\n", snat, dnsPort))
					}
					if wantTCP {
						nft.WriteString(fmt.Sprintf("    iifname \"%s\" tcp dport %d drop\n", snat, dnsPort))
					}
				}
				nft.WriteString("  }\n")
			}
		}
	}
	nft.WriteString("  chain postrouting {\n")
	nft.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n")
	for _, eg := range cfg.Egresses {
		if config.ValidIfaceName(eg.TUNName) && config.ValidIfaceName(eg.SNATInterface) {
			nft.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" meta nfproto ipv4 masquerade\n", eg.TUNName, eg.SNATInterface))
			if eg.IPv6Mode == "nat66" {
				nft.WriteString(fmt.Sprintf("    iifname \"%s\" oifname \"%s\" meta nfproto ipv6 masquerade\n", eg.TUNName, eg.SNATInterface))
			}
		}
	}
	nft.WriteString("  }\n")
	nft.WriteString("  chain forward {\n")
	nft.WriteString("    type filter hook forward priority filter; policy accept;\n")
	for _, eg := range cfg.Egresses {
		if config.ValidIfaceName(eg.TUNName) {
			nft.WriteString(fmt.Sprintf("    iifname \"%s\" accept\n", eg.TUNName))
			nft.WriteString(fmt.Sprintf("    oifname \"%s\" ct state established,related accept\n", eg.TUNName))
		}
	}
	nft.WriteString("  }\n")
	nft.WriteString("}\n")

	plan.addCmd("sysctl", "-w", "net.ipv4.ip_forward=1")
	v6ForwardAdded := false
	mainRouted := make(map[string]bool)
	for idx, eg := range cfg.Egresses {
		if !config.ValidIfaceName(eg.TUNName) {
			continue
		}
		if eg.IPv6Mode == "disabled" || eg.IPv6Mode == "" {
			plan.addCmd("sysctl", "-w", "net.ipv6.conf."+sysctlIface(eg.TUNName)+".disable_ipv6=1")
		}
		plan.addCmd("ip", "link", "set", "dev", eg.TUNName, "mtu", strconv.Itoa(int(eg.TUNMTU)), "txqueuelen", "1000", "up")
		if pfx, err := netip.ParsePrefix(eg.TUNAddrV4); err == nil && pfx.Addr().Is4() {
			plan.addCmd("ip", "-4", "addr", "replace", pfx.String(), "dev", eg.TUNName)
		}
		if pfx, err := netip.ParsePrefix(eg.TUNAddrV6); err == nil && pfx.Addr().Is6() {
			plan.addCmd("ip", "-6", "addr", "replace", pfx.String(), "dev", eg.TUNName)
			if !v6ForwardAdded {
				plan.addCmd("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
				v6ForwardAdded = true
			}
		}
		if !v6ForwardAdded && eg.IPv6Mode != "disabled" && eg.IPv6Mode != "" {
			plan.addCmd("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
			v6ForwardAdded = true
		}

		egTable := strconv.Itoa(200 + int(eg.ID))
		egMark := (eg.ID << shift) & mask
		markSpec := fmt.Sprintf("0x%08x/0x%08x", egMark, mask)
		pStr := strconv.Itoa(prio + idx)
		hasV4Table, hasV6Table := false, false

		for _, peer := range cfg.Peers {
			if len(peer.AllowedEgresses) > 0 && !slices.Contains(peer.AllowedEgresses, eg.ID) {
				continue
			}
			for _, rawPfx := range peer.AllowedPrefixes {
				pfx, err := netip.ParsePrefix(rawPfx)
				if err != nil || pfx.Addr().Zone() != "" {
					continue
				}
				pfxStr := pfx.Masked().String()
				if pfx.Addr().Is6() {
					if !mainRouted[pfxStr] {
						mainRouted[pfxStr] = true
						plan.addCmd("ip", "-6", "route", "replace", pfxStr, "dev", eg.TUNName)
						plan.addRollback("ip", "-6", "route", "del", pfxStr, "dev", eg.TUNName)
					}
					if multiEgress && egMark != 0 {
						plan.addCmd("ip", "-6", "route", "replace", pfxStr, "dev", eg.TUNName, "table", egTable)
						hasV6Table = true
					}
				} else {
					if !mainRouted[pfxStr] {
						mainRouted[pfxStr] = true
						plan.addCmd("ip", "-4", "route", "replace", pfxStr, "dev", eg.TUNName)
						plan.addRollback("ip", "-4", "route", "del", pfxStr, "dev", eg.TUNName)
					}
					if multiEgress && egMark != 0 {
						plan.addCmd("ip", "-4", "route", "replace", pfxStr, "dev", eg.TUNName, "table", egTable)
						hasV4Table = true
					}
				}
			}
		}
		if hasV4Table {
			plan.addCmd("ip", "-4", "rule", "add", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
			plan.addRollback("ip", "-4", "rule", "del", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
			plan.addRollback("ip", "-4", "route", "flush", "table", egTable)
		}
		if hasV6Table {
			plan.addCmd("ip", "-6", "rule", "add", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
			plan.addRollback("ip", "-6", "rule", "del", "fwmark", markSpec, "lookup", egTable, "priority", pStr)
			plan.addRollback("ip", "-6", "route", "flush", "table", egTable)
		}
	}
	plan.addRollback("nft", "delete", "table", "inet", table)
	plan.NFTRuleset = nft.String()
	plan.Notes = append(plan.Notes, "Gateway preserves non-overlapping LAN prefixes per NetworkDomain; return packets map via conntrack back to Egress TUN.")
	if cfg.DNS.Enabled {
		plan.Notes = append(plan.Notes, fmt.Sprintf("Built-in Gateway DNS forwarder active on %s (protocol=%s); input_dns restricts public WAN access while allowing TUN peers and loopback.", cfg.DNS.ListenAddr, normalizeDNSProto(cfg.DNS.Protocol)))
	}
	return plan
}

func normalizeDNSProto(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "udp":
		return "udp"
	case "tcp":
		return "tcp"
	default:
		return "both"
	}
}

// Apply executes the NetPlan atomically (nft -c validation before apply,
// idempotent ip rule del-before-add) and rolls back on failure (§15.2).
func Apply(plan NetPlan) error {
	if err := ApplyNFTRuleset(plan.NFTRuleset); err != nil {
		return err
	}

	for _, argv := range plan.IPArgv {
		if len(argv) == 0 {
			continue
		}
		if len(argv) >= 4 && argv[0] == "ip" && argv[2] == "rule" && argv[3] == "add" {
			delArgv := slices.Clone(argv)
			delArgv[3] = "del"
			delCtx, delCancel := context.WithTimeout(context.Background(), nftExecTimeout)
			_ = exec.CommandContext(delCtx, delArgv[0], delArgv[1:]...).Run()
			delCancel()
		}
		cmdCtx, cmdCancel := context.WithTimeout(context.Background(), nftExecTimeout)
		cmd := exec.CommandContext(cmdCtx, argv[0], argv[1:]...)
		out, err := cmd.CombinedOutput()
		cmdCancel()
		if err != nil {
			// IPv6 accept_ra sysctl may fail on IPv4-only interfaces; keep non-fatal (H-2).
			if argv[0] == "sysctl" && len(argv) >= 3 && strings.Contains(argv[2], ".accept_ra=") {
				continue
			}
			_ = Rollback(plan)
			return fmt.Errorf("command %q failed: %w (%s)", strings.Join(argv, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// ApplyNFTRuleset atomically reloads only the nftables ruleset (used when
// policies hot-reload without touching TUN interfaces or ip rules).
func ApplyNFTRuleset(ruleset string) error {
	checkCtx, checkCancel := context.WithTimeout(context.Background(), nftExecTimeout)
	defer checkCancel()
	checkCmd := exec.CommandContext(checkCtx, "nft", "-c", "-f", "-")
	checkCmd.Stdin = strings.NewReader(ruleset)
	if out, err := checkCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft validation failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	applyCtx, applyCancel := context.WithTimeout(context.Background(), nftExecTimeout)
	defer applyCancel()
	applyNFT := exec.CommandContext(applyCtx, "nft", "-f", "-")
	applyNFT.Stdin = strings.NewReader(ruleset)
	if out, err := applyNFT.CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// AddDynamicSetElements inserts IP addresses with TTL into a Nexora nftables
// dynamic timeout set (e.g. direct_dyn_v4, eg_1_dyn_v6, bypass_dyn_v4).
// Rejects invalid or IPv6-zoned addresses to prevent nft script injection (C-1).
func AddDynamicSetElements(table, setName string, ips []netip.Addr, ttlSec uint32) error {
	return ApplyDynamicSetBatch(table, []DynamicSetUpdate{{
		SetName: setName,
		IPs:     ips,
		TTLSec:  ttlSec,
	}})
}

// ApplyDynamicSetBatch coalesces multiple dynamic set element insertions into a
// single bounded-timeout nft transaction.
func ApplyDynamicSetBatch(table string, updates []DynamicSetUpdate) error {
	if !config.ValidNFTTable(table) {
		return fmt.Errorf("invalid nft table name %q", table)
	}
	var script strings.Builder
	for _, u := range updates {
		if len(u.IPs) == 0 {
			continue
		}
		if !validNFTSetName(u.SetName) {
			return fmt.Errorf("invalid nft set name %q", u.SetName)
		}
		seen := make(map[netip.Addr]struct{}, len(u.IPs))
		wroteAny := false
		for _, raw := range u.IPs {
			if raw.Zone() != "" {
				return fmt.Errorf("zoned IP address %q rejected for nft set %s", raw.String(), u.SetName)
			}
			ip := raw.Unmap()
			if !ip.IsValid() {
				return fmt.Errorf("invalid IP address %q rejected for nft set %s", raw.String(), u.SetName)
			}
			if _, dup := seen[ip]; dup {
				continue
			}
			seen[ip] = struct{}{}
			if !wroteAny {
				script.WriteString("add element inet ")
				script.WriteString(table)
				script.WriteByte(' ')
				script.WriteString(u.SetName)
				script.WriteString(" { ")
				wroteAny = true
			} else {
				script.WriteString(", ")
			}
			script.WriteString(ip.String())
			if u.TTLSec > 0 {
				script.WriteString(" timeout ")
				script.WriteString(strconv.FormatUint(uint64(u.TTLSec), 10))
				script.WriteByte('s')
			}
		}
		if wroteAny {
			script.WriteString(" }\n")
		}
	}
	if script.Len() == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft dynamic batch on %s: %w (%s)", table, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Rollback removes Nexora-owned nft table, routes, and policy rules only.
func Rollback(plan NetPlan) error {
	var firstErr error
	for _, argv := range plan.RollbackArgv {
		if len(argv) == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), nftExecTimeout)
		err := exec.CommandContext(ctx, argv[0], argv[1:]...).Run()
		cancel()
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// PropagateECNDecap implements RFC 6040 §4 decapsulation ECN rules (§13.4).
func PropagateECNDecap(innerPkt []byte, outerECN uint8) {
	if len(innerPkt) < 20 || outerECN != 0x03 {
		return
	}
	ver := innerPkt[0] >> 4
	if ver == 4 {
		innerECN := innerPkt[1] & 0x03
		if innerECN == 0x01 || innerECN == 0x02 {
			oldTOS := innerPkt[1]
			innerPkt[1] = (innerPkt[1] & 0xfc) | 0x03
			updateIPv4HeaderChecksum(innerPkt, oldTOS, innerPkt[1])
		}
	} else if ver == 6 && len(innerPkt) >= 40 {
		tclass := ((innerPkt[0] & 0x0f) << 4) | (innerPkt[1] >> 4)
		innerECN := tclass & 0x03
		if innerECN == 0x01 || innerECN == 0x02 {
			tclass = (tclass & 0xfc) | 0x03
			innerPkt[0] = (innerPkt[0] & 0xf0) | (tclass >> 4)
			innerPkt[1] = (innerPkt[1] & 0x0f) | (tclass << 4)
		}
	}
}

func updateIPv4HeaderChecksum(pkt []byte, oldByte, newByte byte) {
	if len(pkt) < 20 {
		return
	}
	sum := uint32(^binary.BigEndian.Uint16(pkt[10:12]))
	sum += uint32(^uint16(oldByte)) + uint32(newByte)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
}

func parseHostAddr(s string) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && a.Zone() == "" {
		return a.Unmap(), true
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		if a, err2 := netip.ParseAddr(strings.Trim(h, "[]")); err2 == nil && a.Zone() == "" {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}
