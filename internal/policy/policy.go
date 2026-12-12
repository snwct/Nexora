// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/protocol"
)

type Action string

const (
	ActionDirect Action = "direct"
	ActionEgress Action = "egress"
	ActionBlock  Action = "block"
)

type IPv6Mode string

const (
	IPv6Disabled     IPv6Mode = "disabled"
	IPv6RoutedPrefix IPv6Mode = "routed_prefix"
	IPv6NAT66        IPv6Mode = "nat66"
)

// EgressSpec describes one configured remote or local egress domain.
type EgressSpec struct {
	ID           uint32
	Name         string
	Epoch        uint32
	GatewayID    string // empty for local direct WAN egress
	Healthy      bool
	ActiveFlows  int64
	Cost         int
	IPv6Mode     IPv6Mode
	IPv6Prefixes []netip.Prefix // routed prefixes valid on this egress
	AllowedPaths []uint32
}

// EgressGroup selects ONE healthy concrete Egress for a new connection (§3.1).
type EgressGroup struct {
	Name      string
	Strategy  string // "priority", "least_flows", "lowest_cost"
	EgressIDs []uint32
}

// Rule represents an admin routing/classification rule in Tiers 2-5 (§9.1).
type Rule struct {
	ID              string
	Tier            int // 2=block, 3=admin_device_cidr, 4=domain/sni, 5=proto_port_cost
	Priority        int
	SrcPrefixes     []netip.Prefix
	DstPrefixes     []netip.Prefix
	Domains         []string // suffix match e.g. "example.com"
	SNIs            []string // TLS/QUIC SNI suffix match e.g. "apple.com"
	Proto           uint8    // 0 = any
	DstPortMin      uint16
	DstPortMax      uint16
	Action          Action
	EgressID        uint32
	EgressGroup     string
	DirectWANID     uint32 // optional physical WAN ID for ActionDirect
	Class           protocol.TrafficClass
	HasClass        bool
	FailClosed      bool
	ReorderBudgetMs uint16
	hits            atomic.Uint64

	// Pre-normalized fields populated by Snapshot.prepare().
	normHosts     []string
	hasHostPred   bool
	maxPort       uint16
	defaultReason string
}

func (r *Rule) Hits() uint64 {
	return r.hits.Load()
}

// Decision is the explainable output of evaluating a new connection (§9.1).
type Decision struct {
	Action          Action
	EgressID        uint32
	EgressEpoch     uint32
	DirectWANID     uint32
	AllowedPaths    []uint32
	Class           protocol.TrafficClass
	Delivery        protocol.DeliveryMode
	ReorderBudgetMs uint16
	FailClosed      bool
	IsSrcScoped     bool // true when matched rule had src_prefixes (must not pollute global nft sets)
	RuleID          string
	ConfigVersion   uint32
	Reason          string
}

type dnsCacheKey struct {
	ip       netip.Addr
	clientIP netip.Addr // zero = shared across all LAN clients
}

type dnsRecord struct {
	domain    string
	expiresAt time.Time
	source    string
}

// dnsBucket inlines up to 4 distinct live domains for CDN ambiguity detection
// without per-bucket heap slice allocations.
type dnsBucket struct {
	records [4]dnsRecord
	count   uint8
}

// DomainHint captures a reliable domain association for a destination IP,
// explicitly marking multi-domain shared CDN IPs as Ambiguous so policy
// treats them as unknown rather than misattributing them.
type DomainHint struct {
	Domain    string
	Source    string
	TTL       time.Duration
	Ambiguous bool
}

// CachedDomainIP is a point-in-time live DNSCache record used to re-seed
// dynamic nftables sets after an atomic ruleset reload.
type CachedDomainIP struct {
	Domain    string
	IP        netip.Addr
	ClientIP  netip.Addr
	Remaining time.Duration
}

// DNSCache records controlled-resolver domain -> IP mappings with bounded
// capacity, multi-client isolation, and shared-CDN ambiguity detection (§9.4).
type DNSCache struct {
	count   atomic.Int32
	mu      sync.RWMutex
	entries map[dnsCacheKey]*dnsBucket
	order   []dnsCacheKey
	head    int
	maxSize int
}

func NewDNSCache(maxSize int) *DNSCache {
	if maxSize <= 0 {
		maxSize = 8192
	}
	return &DNSCache{
		entries: make(map[dnsCacheKey]*dnsBucket),
		maxSize: maxSize,
	}
}

func normHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(h, ".")
	for i := 0; i < len(h); i++ {
		if h[i] >= 'A' && h[i] <= 'Z' {
			return strings.ToLower(h)
		}
	}
	return h
}

func normPattern(p string) string {
	p = strings.TrimSpace(p)
	p = strings.TrimSuffix(p, ".")
	p = strings.TrimPrefix(p, "*.")
	for i := 0; i < len(p); i++ {
		if p[i] >= 'A' && p[i] <= 'Z' {
			return strings.ToLower(p)
		}
	}
	return p
}

func (c *DNSCache) Record(domain string, ip netip.Addr, clientIP netip.Addr, ttl time.Duration, source string, now time.Time) {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || domain == "" {
		return
	}
	if clientIP.IsValid() {
		clientIP = clientIP.Unmap()
	}
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	key := dnsCacheKey{ip: ip, clientIP: clientIP}
	normDom := normHost(domain)
	if normDom == "" {
		return
	}
	exp := now.Add(ttl)

	c.mu.Lock()
	defer c.mu.Unlock()
	b, exists := c.entries[key]
	if !exists {
		if len(c.entries) >= c.maxSize {
			// Sweep expired buckets first; compact order slice in-place without backing-array leak.
			live := c.order[:0]
			for i := c.head; i < len(c.order); i++ {
				k := c.order[i]
				if bk, ok := c.entries[k]; ok && bucketHasLive(bk, now) {
					live = append(live, k)
				} else {
					delete(c.entries, k)
				}
			}
			c.order = live
			c.head = 0
			for len(c.entries) >= c.maxSize && c.head < len(c.order) {
				oldest := c.order[c.head]
				c.order[c.head] = dnsCacheKey{}
				c.head++
				delete(c.entries, oldest)
			}
			if c.head > 0 && c.head*2 >= len(c.order) {
				n := copy(c.order, c.order[c.head:])
				clear(c.order[n:])
				c.order = c.order[:n]
				c.head = 0
			}
		}
		b = &dnsBucket{}
		c.entries[key] = b
		c.order = append(c.order, key)
		c.count.Store(int32(len(c.entries)))
	}

	// Prune expired records in this bucket and update/append normDom in-place.
	kept := 0
	updated := false
	for i := 0; i < int(b.count); i++ {
		r := b.records[i]
		if now.After(r.expiresAt) {
			continue
		}
		if r.domain == normDom {
			r.expiresAt = exp
			r.source = source
			updated = true
		}
		b.records[kept] = r
		kept++
	}
	if !updated {
		if kept >= 4 {
			copy(b.records[0:3], b.records[1:4])
			kept = 3
		}
		b.records[kept] = dnsRecord{domain: normDom, expiresAt: exp, source: source}
		kept++
	}
	for i := kept; i < int(b.count); i++ {
		b.records[i] = dnsRecord{}
	}
	b.count = uint8(kept)
}

func bucketHasLive(b *dnsBucket, now time.Time) bool {
	if b == nil {
		return false
	}
	for i := 0; i < int(b.count); i++ {
		if !now.After(b.records[i].expiresAt) {
			return true
		}
	}
	return false
}

func resolveBucket(b *dnsBucket, now time.Time, fallbackSrc string) (DomainHint, bool) {
	if b == nil {
		return DomainHint{}, false
	}
	var found *dnsRecord
	liveCount := 0
	for i := 0; i < int(b.count); i++ {
		r := &b.records[i]
		if now.After(r.expiresAt) {
			continue
		}
		liveCount++
		if found == nil {
			found = r
		}
	}
	if liveCount == 0 {
		return DomainHint{}, false
	}
	if liveCount > 1 {
		return DomainHint{Ambiguous: true}, true
	}
	src := found.source
	if src == "" {
		src = fallbackSrc
	}
	rem := found.expiresAt.Sub(now)
	if rem < time.Second {
		rem = time.Second
	}
	return DomainHint{Domain: found.domain, Source: src, TTL: rem}, true
}

// LookupDetailed resolves an unambiguous domain hint for (ip, clientIP).
func (c *DNSCache) LookupDetailed(ip netip.Addr, clientIP netip.Addr, now time.Time) DomainHint {
	if c.count.Load() == 0 {
		return DomainHint{}
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return DomainHint{}
	}
	if clientIP.IsValid() {
		clientIP = clientIP.Unmap()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if clientIP.IsValid() {
		if h, ok := resolveBucket(c.entries[dnsCacheKey{ip: ip, clientIP: clientIP}], now, "dns_client"); ok {
			return h
		}
	}
	if h, ok := resolveBucket(c.entries[dnsCacheKey{ip: ip}], now, "dns_shared"); ok {
		return h
	}
	return DomainHint{}
}

func (c *DNSCache) Lookup(ip netip.Addr, clientIP netip.Addr, now time.Time) (string, bool) {
	if c.count.Load() == 0 {
		return "", false
	}
	h := c.LookupDetailed(ip, clientIP, now)
	if h.Ambiguous || h.Domain == "" {
		return "", false
	}
	return h.Domain, true
}

// Snapshot returns all non-expired entries (used to re-seed nft dynamic sets after reload).
func (c *DNSCache) Snapshot(now time.Time) []CachedDomainIP {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]CachedDomainIP, 0, len(c.entries))
	for k, b := range c.entries {
		if b == nil {
			continue
		}
		for i := 0; i < int(b.count); i++ {
			e := b.records[i]
			rem := e.expiresAt.Sub(now)
			if rem <= 0 {
				continue
			}
			out = append(out, CachedDomainIP{
				Domain:    e.domain,
				IP:        k.ip,
				ClientIP:  k.clientIP,
				Remaining: rem,
			})
		}
	}
	return out
}

// Snapshot is an immutable compiled policy table swapped atomically on hot reload.
type Snapshot struct {
	Version        uint32
	LocalPrefixes  []netip.Prefix
	Egresses       map[uint32]*EgressSpec
	Groups         map[string]EgressGroup
	Rules          []*Rule // pre-sorted by (Tier asc, Priority asc)
	DefaultAction  Action
	DefaultEgress  uint32
	DefaultGroup   string
	DefaultFailCls bool

	hasHostRules bool
	hostIndex    map[string][]int
	nonHostRules []int
	prepared     bool
}

func (s *Snapshot) prepare() {
	if s == nil || s.prepared {
		return
	}
	for idx, r := range s.Rules {
		r.maxPort = r.DstPortMax
		if r.maxPort == 0 {
			r.maxPort = r.DstPortMin
		}
		r.defaultReason = "matched rule " + r.ID
		total := len(r.Domains) + len(r.SNIs)
		if total > 0 {
			r.hasHostPred = true
			s.hasHostRules = true
			hosts := make([]string, 0, total)
			for _, d := range r.Domains {
				if nd := normPattern(d); nd != "" {
					hosts = append(hosts, nd)
				}
			}
			for _, sn := range r.SNIs {
				if ns := normPattern(sn); ns != "" {
					dup := false
					for _, ex := range hosts {
						if ex == ns {
							dup = true
							break
						}
					}
					if !dup {
						hosts = append(hosts, ns)
					}
				}
			}
			r.normHosts = hosts
			if len(hosts) > 0 {
				if s.hostIndex == nil {
					s.hostIndex = make(map[string][]int, len(s.Rules)*2)
				}
				for _, h := range hosts {
					s.hostIndex[h] = append(s.hostIndex[h], idx)
				}
			}
		} else {
			s.nonHostRules = append(s.nonHostRules, idx)
		}
	}
	s.prepared = true
}

func (s *Snapshot) findBestRule(meta flow.IPMeta, domain string, hasDomain bool, sniName string, hasSNI bool) *Rule {
	bestIdx := len(s.Rules)
	for _, idx := range s.nonHostRules {
		if ruleMatchesNoHost(s.Rules[idx], meta) {
			bestIdx = idx
			break
		}
	}
	if len(s.hostIndex) > 0 {
		if hasDomain && domain != "" {
			bestIdx = s.scanHostIndex(domain, meta, bestIdx)
		}
		if hasSNI && sniName != "" && sniName != domain {
			bestIdx = s.scanHostIndex(sniName, meta, bestIdx)
		}
	}
	if bestIdx < len(s.Rules) {
		return s.Rules[bestIdx]
	}
	return nil
}

func (s *Snapshot) scanHostIndex(host string, meta flow.IPMeta, bestIdx int) int {
	cur := host
	for {
		if list := s.hostIndex[cur]; len(list) > 0 {
			for _, idx := range list {
				if idx >= bestIdx {
					break
				}
				if ruleMatchesNoHost(s.Rules[idx], meta) {
					bestIdx = idx
					break
				}
			}
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	return bestIdx
}

// Engine evaluates new connections strictly in the 7-tier priority order (§9.1)
// and enforces IPv6 source-address compatibility (§16).
type Engine struct {
	snap atomic.Pointer[Snapshot]
	dns  *DNSCache
}

func NewEngine(initial *Snapshot, dns *DNSCache) *Engine {
	if dns == nil {
		dns = NewDNSCache(8192)
	}
	e := &Engine{dns: dns}
	if initial != nil {
		initial.prepare()
		e.snap.Store(initial)
	}
	return e
}

// Swap atomically installs a validated policy snapshot for new connections.
func (e *Engine) Swap(next *Snapshot) {
	if next != nil {
		next.prepare()
	}
	e.snap.Store(next)
}

func (e *Engine) Current() *Snapshot {
	return e.snap.Load()
}

func (e *Engine) DNS() *DNSCache {
	return e.dns
}

// Evaluate determines the egress, traffic class, delivery mode, and explanation
// for a new connection.
func (e *Engine) Evaluate(meta flow.IPMeta, now time.Time) Decision {
	snap := e.snap.Load()
	if snap == nil {
		return Decision{
			Action: ActionDirect,
			Class:  protocol.ClassBulk,
			RuleID: "builtin-no-snapshot",
			Reason: "no policy snapshot loaded",
		}
	}

	// Tier 1: Local network, loopback, link-local, multicast, broadcast, management.
	if isLocalOrLinkScope(meta.DstIP, snap.LocalPrefixes) {
		return Decision{
			Action:        ActionDirect,
			Class:         protocol.ClassControl,
			Delivery:      protocol.DeliveryUnordered,
			RuleID:        "tier1-local",
			ConfigVersion: snap.Version,
			Reason:        "local/link-local/multicast destination",
		}
	}

	var domain string
	var hasDomain bool
	if snap.hasHostRules {
		domain, hasDomain = e.dns.Lookup(meta.DstIP, meta.SrcIP, now)
	}

	// Tiers 2..5: Indexed rule match preserving exact (Tier asc, Priority asc) order.
	if r := snap.findBestRule(meta, domain, hasDomain, "", false); r != nil {
		r.hits.Add(1)
		dec := finalizeDecision(snap, meta, r.Action, r.EgressID, r.EgressGroup, r.DirectWANID, r.Class, r.HasClass, r.FailClosed, r.ReorderBudgetMs, r.ID, ruleReason(r, domain, ""))
		dec.IsSrcScoped = len(r.SrcPrefixes) > 0
		return dec
	}

	// Tiers 6..7: Default group / default egress.
	return finalizeDecision(snap, meta, snap.DefaultAction, snap.DefaultEgress, snap.DefaultGroup, 0, protocol.ClassBulk, false, snap.DefaultFailCls, 0, "tier7-default", "default policy")
}

// EvaluateDomain determines the split-horizon routing decision for a DNS query
// name (before any destination IP exists).
func (e *Engine) EvaluateDomain(domain string, clientIP netip.Addr, now time.Time) Decision {
	snap := e.snap.Load()
	if snap == nil {
		return Decision{
			Action: ActionDirect,
			Class:  protocol.ClassControl,
			RuleID: "builtin-no-snapshot",
			Reason: "no policy snapshot loaded",
		}
	}
	norm := normHost(domain)
	meta := flow.IPMeta{Version: 4, SrcIP: clientIP, Proto: flow.ProtoUDP, DstPort: 53}

	bestIdx := len(snap.Rules)
	for _, idx := range snap.nonHostRules {
		r := snap.Rules[idx]
		if len(r.DstPrefixes) > 0 || r.Proto != 0 || r.DstPortMin != 0 || r.DstPortMax != 0 {
			continue
		}
		if len(r.SrcPrefixes) == 0 || !clientIP.IsValid() || !anyPrefixContains(r.SrcPrefixes, clientIP) {
			continue
		}
		bestIdx = idx
		break
	}
	if norm != "" && len(snap.hostIndex) > 0 {
		cur := norm
		for {
			if list := snap.hostIndex[cur]; len(list) > 0 {
				for _, idx := range list {
					if idx >= bestIdx {
						break
					}
					r := snap.Rules[idx]
					if len(r.DstPrefixes) > 0 || r.Proto != 0 || r.DstPortMin != 0 || r.DstPortMax != 0 {
						continue
					}
					if len(r.SrcPrefixes) > 0 && (!clientIP.IsValid() || !anyPrefixContains(r.SrcPrefixes, clientIP)) {
						continue
					}
					bestIdx = idx
					break
				}
			}
			dot := strings.IndexByte(cur, '.')
			if dot < 0 || dot+1 >= len(cur) {
				break
			}
			cur = cur[dot+1:]
		}
	}
	if bestIdx < len(snap.Rules) {
		r := snap.Rules[bestIdx]
		r.hits.Add(1)
		if !r.hasHostPred {
			dec := finalizeDecision(snap, meta, r.Action, r.EgressID, r.EgressGroup, r.DirectWANID, r.Class, r.HasClass, r.FailClosed, r.ReorderBudgetMs, r.ID, "matched client rule "+r.ID+" (domain="+norm+")")
			dec.IsSrcScoped = true
			return dec
		}
		dec := finalizeDecision(snap, meta, r.Action, r.EgressID, r.EgressGroup, r.DirectWANID, r.Class, r.HasClass, r.FailClosed, r.ReorderBudgetMs, r.ID, "matched dns rule "+r.ID+" (domain="+norm+")")
		dec.IsSrcScoped = len(r.SrcPrefixes) > 0
		return dec
	}
	return finalizeDecision(snap, meta, snap.DefaultAction, snap.DefaultEgress, snap.DefaultGroup, 0, protocol.ClassControl, false, snap.DefaultFailCls, 0, "tier7-default", "default dns policy")
}

// EvaluateSNI evaluates a TLS/QUIC connection carrying an observed SNI hostname
// together with its IP/port tuple.
func (e *Engine) EvaluateSNI(sniName string, srcIP, dstIP netip.Addr, dstPort uint16, proto uint8, now time.Time) Decision {
	snap := e.snap.Load()
	if snap == nil {
		return Decision{
			Action: ActionDirect,
			Class:  protocol.ClassBulk,
			RuleID: "builtin-no-snapshot",
			Reason: "no policy snapshot loaded",
		}
	}
	ver := uint8(4)
	if dstIP.IsValid() && dstIP.Is6() {
		ver = 6
	}
	meta := flow.IPMeta{
		Version: ver,
		SrcIP:   srcIP,
		DstIP:   dstIP,
		Proto:   proto,
		DstPort: dstPort,
	}
	if isLocalOrLinkScope(dstIP, snap.LocalPrefixes) {
		return Decision{
			Action:        ActionDirect,
			Class:         protocol.ClassControl,
			Delivery:      protocol.DeliveryUnordered,
			RuleID:        "tier1-local",
			ConfigVersion: snap.Version,
			Reason:        "local/link-local/multicast destination",
		}
	}

	normSNI := normHost(sniName)
	hasSNI := normSNI != ""
	var domain string
	var hasDomain bool
	if hasSNI {
		domain = normSNI
		hasDomain = true
	} else if snap.hasHostRules {
		domain, hasDomain = e.dns.Lookup(dstIP, srcIP, now)
	}

	if r := snap.findBestRule(meta, domain, hasDomain, normSNI, hasSNI); r != nil {
		r.hits.Add(1)
		dec := finalizeDecision(snap, meta, r.Action, r.EgressID, r.EgressGroup, r.DirectWANID, r.Class, r.HasClass, r.FailClosed, r.ReorderBudgetMs, r.ID, ruleReason(r, domain, normSNI))
		dec.IsSrcScoped = len(r.SrcPrefixes) > 0
		return dec
	}
	return finalizeDecision(snap, meta, snap.DefaultAction, snap.DefaultEgress, snap.DefaultGroup, 0, protocol.ClassBulk, false, snap.DefaultFailCls, 0, "tier7-default", "default policy")
}

func finalizeDecision(
	snap *Snapshot,
	meta flow.IPMeta,
	action Action,
	egressID uint32,
	groupName string,
	directWANID uint32,
	class protocol.TrafficClass,
	hasClass bool,
	failClosed bool,
	reorderMs uint16,
	ruleID string,
	reason string,
) Decision {
	if !hasClass {
		class = defaultClass(meta)
	}
	delivery, defaultReorder := defaultDeliveryForClass(class)
	if reorderMs == 0 {
		reorderMs = defaultReorder
	}
	dec := Decision{
		Action:          action,
		DirectWANID:     directWANID,
		Class:           class,
		Delivery:        delivery,
		ReorderBudgetMs: reorderMs,
		FailClosed:      failClosed,
		RuleID:          ruleID,
		ConfigVersion:   snap.Version,
		Reason:          reason,
	}
	if action == ActionBlock || action == ActionDirect {
		return dec
	}

	var selected *EgressSpec
	if groupName != "" {
		if grp, ok := snap.Groups[groupName]; ok {
			selected = pickHealthyEgress(snap, grp)
			if selected != nil {
				dec.Reason = reason + "; group=" + groupName + " -> " + selected.Name
			}
		}
	} else if eg, ok := snap.Egresses[egressID]; ok && eg.Healthy {
		selected = eg
	}

	if selected == nil {
		if failClosed {
			dec.Action = ActionBlock
			dec.Reason = reason + "; fail-closed (no healthy egress)"
			return dec
		}
		dec.Action = ActionDirect
		dec.Reason = reason + "; fail-open to local direct"
		return dec
	}

	if meta.Version == 6 {
		if !isIPv6SourceCompatible(meta.SrcIP, selected) {
			if failClosed {
				dec.Action = ActionBlock
				dec.Reason = reason + "; rejected ipv6 source incompatible with egress mode=" + string(selected.IPv6Mode)
			} else {
				dec.Action = ActionDirect
				dec.Reason = reason + "; ipv6 egress disabled/incompatible, direct fallback"
			}
			return dec
		}
	}

	dec.EgressID = selected.ID
	dec.EgressEpoch = selected.Epoch
	dec.AllowedPaths = selected.AllowedPaths
	return dec
}

func isIPv6SourceCompatible(src netip.Addr, eg *EgressSpec) bool {
	switch eg.IPv6Mode {
	case IPv6Disabled, "":
		return false
	case IPv6NAT66:
		return src.IsValid() && src.Is6()
	case IPv6RoutedPrefix:
		if len(eg.IPv6Prefixes) == 0 {
			return false
		}
		for _, p := range eg.IPv6Prefixes {
			if p.Contains(src) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func pickHealthyEgress(snap *Snapshot, grp EgressGroup) *EgressSpec {
	var best *EgressSpec
	for _, id := range grp.EgressIDs {
		eg, ok := snap.Egresses[id]
		if !ok || !eg.Healthy {
			continue
		}
		if best == nil {
			best = eg
			continue
		}
		switch grp.Strategy {
		case "least_flows":
			if eg.ActiveFlows < best.ActiveFlows {
				best = eg
			}
		case "lowest_cost":
			if eg.Cost < best.Cost {
				best = eg
			}
		default:
		}
	}
	return best
}

func isLocalOrLinkScope(dst netip.Addr, locals []netip.Prefix) bool {
	if !dst.IsValid() {
		return true
	}
	if dst.IsLoopback() || dst.IsLinkLocalUnicast() || dst.IsLinkLocalMulticast() || dst.IsMulticast() {
		return true
	}
	if dst.Is4() && dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	for _, p := range locals {
		if p.Contains(dst) {
			return true
		}
	}
	return false
}

func ruleMatchesNoHost(r *Rule, meta flow.IPMeta) bool {
	if r.Proto != 0 && r.Proto != meta.Proto {
		return false
	}
	if r.DstPortMin != 0 {
		if meta.DstPort < r.DstPortMin || meta.DstPort > r.maxPort {
			return false
		}
	}
	if len(r.SrcPrefixes) > 0 && !anyPrefixContains(r.SrcPrefixes, meta.SrcIP) {
		return false
	}
	if len(r.DstPrefixes) > 0 && !anyPrefixContains(r.DstPrefixes, meta.DstIP) {
		return false
	}
	return true
}

func anyPrefixContains(list []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func ruleReason(r *Rule, domain, sniName string) string {
	if len(r.SNIs) > 0 && sniName != "" {
		return "matched rule " + r.ID + " (sni=" + sniName + ")"
	}
	if len(r.Domains) > 0 && domain != "" {
		return "matched rule " + r.ID + " (domain=" + domain + ")"
	}
	if r.defaultReason != "" {
		return r.defaultReason
	}
	return "matched rule " + r.ID
}

// defaultClass assigns conservative baseline class without assuming UDP==game (§9.3).
func defaultClass(meta flow.IPMeta) protocol.TrafficClass {
	if meta.Proto == flow.ProtoICMPv4 || meta.Proto == flow.ProtoICMPv6 {
		return protocol.ClassControl
	}
	if meta.DstPort == 53 || meta.DstPort == 853 {
		return protocol.ClassControl
	}
	return protocol.ClassBulk
}

func defaultDeliveryForClass(c protocol.TrafficClass) (protocol.DeliveryMode, uint16) {
	switch c {
	case protocol.ClassControl:
		return protocol.DeliveryUnordered, 30
	case protocol.ClassRealtime:
		return protocol.DeliveryUnordered, 25
	case protocol.ClassInteractive:
		return protocol.DeliveryBoundedOrdered, 40
	case protocol.ClassStreaming:
		return protocol.DeliveryBoundedOrdered, 100
	case protocol.ClassBulk:
		return protocol.DeliveryBoundedOrdered, 120
	case protocol.ClassBackground:
		return protocol.DeliveryBoundedOrdered, 200
	default:
		return protocol.DeliveryBoundedOrdered, 120
	}
}
