// SPDX-License-Identifier: GPL-3.0-or-later

package mihomo

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

const (
	TargetDirect     = "DIRECT"
	TargetReject     = "REJECT"
	TargetRejectDrop = "REJECT-DROP"
	maxSubRuleDepth  = 8
)

// Metadata is the adapter input constructed from a Nexora Flow + FlowContext.
type Metadata struct {
	Network      string // "tcp", "udp", "icmp", etc.
	SrcIP        netip.Addr
	DstIP        netip.Addr
	SrcPort      uint16
	DstPort      uint16
	Domain       string // reliable unambiguous domain hint (empty if unknown/ambiguous)
	OriginEdgeID string
	DeviceID     string
	DeviceName   string
	Tags         []string
}

// TagBinding maps device tags (with explicit priority) to a Mihomo sub-rule policy.
type TagBinding struct {
	ID          string   `json:"id"`
	Priority    int      `json:"priority"`
	OriginEdges []string `json:"origin_edges,omitempty"`
	RequireTags []string `json:"require_tags,omitempty"`
	AnyTags     []string `json:"any_tags,omitempty"`
	ExcludeTags []string `json:"exclude_tags,omitempty"`
	Policy      string   `json:"policy"` // sub-rule name, or "default"
}

// Spec describes a node's Mihomo rule engine configuration (YAML and/or JSON).
type Spec struct {
	Enabled       bool                        `json:"enabled"`
	RulesFile     string                      `json:"rules_file,omitempty"`
	RulesYAML     string                      `json:"rules_yaml,omitempty"`
	GeoIPMMDB     string                      `json:"geoip_mmdb,omitempty"`
	GeoIPDat      string                      `json:"geoip_dat,omitempty"`
	GeoSiteDat    string                      `json:"geosite_dat,omitempty"`
	GeoIPData     map[string][]string         `json:"geoip_data,omitempty"`
	GeoSiteData   map[string][]string         `json:"geosite_data,omitempty"`
	TagBindings   []TagBinding                `json:"tag_bindings,omitempty"`
	RuleProviders map[string]RuleProviderSpec `json:"rule_providers,omitempty"`
	Rules         []string                    `json:"rules,omitempty"`
	SubRules      map[string][]string         `json:"sub_rules,omitempty"`
}

// Decision is the explainable routing outcome produced by the Mihomo adapter.
// It NEVER silently falls back to DIRECT when a target is unavailable.
type Decision struct {
	PolicyName string
	BindingID  string
	RuleText   string
	RuleType   string
	Target     string
	Matched    bool
}

// RuleHit summarizes cumulative hits for one compiled Mihomo rule.
type RuleHit struct {
	Policy string `json:"policy"`
	Rule   string `json:"rule"`
	Target string `json:"target"`
	Hits   uint64 `json:"hits"`
}

type matcher interface {
	Match(meta Metadata) bool
}

type compiledRule struct {
	raw      string
	ruleType string
	m        matcher
	target   string
	subRule  string // non-empty for SUB-RULE jumps
	hits     atomic.Uint64
}

// Engine is an immutable compiled Mihomo policy adapter (tag -> sub-rules -> target).
type Engine struct {
	geo          *GeoDB
	providers    *ProviderHost
	tagBindings  []TagBinding
	defaultRules []*compiledRule
	subRules     map[string][]*compiledRule
}

// Close releases resources (such as memory-mapped MMDB files) held by the engine.
func (e *Engine) Close() {
	if e != nil && e.geo != nil {
		e.geo.Close()
	}
}

type yamlRuleDoc struct {
	Rules         []string
	SubRules      map[string][]string
	RuleProviders map[string]RuleProviderSpec
}

// collectGeoRefs scans rule lines to discover which GEOSITE categories and GEOIP
// codes are actually referenced, allowing demand-filtered GeoDB loading.
func collectGeoRefs(lines []string, wantSite, wantIP map[string]struct{}) {
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		collectGeoRefsExpr(line, wantSite, wantIP)
	}
}

func collectGeoRefsExpr(expr string, wantSite, wantIP map[string]struct{}) {
	expr = strings.TrimSpace(expr)
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") && isSingleParenGroup(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	parts, err := splitTopLevel(expr)
	if err != nil || len(parts) < 2 {
		return
	}
	rt := strings.ToUpper(parts[0])
	switch rt {
	case "GEOSITE":
		cat := strings.ToLower(strings.TrimSpace(parts[1]))
		cat = strings.TrimPrefix(cat, "!")
		if cat != "" {
			wantSite[cat] = struct{}{}
		}
	case "GEOIP":
		cc := strings.ToUpper(strings.TrimSpace(parts[1]))
		if cc != "" && cc != "PRIVATE" && cc != "LAN" {
			wantIP[cc] = struct{}{}
		}
	case "SUB-RULE":
		collectGeoRefsExpr(parts[1], wantSite, wantIP)
	case "AND", "OR", "NOT":
		inner := strings.TrimSpace(parts[1])
		if strings.HasPrefix(inner, "(") && strings.HasSuffix(inner, ")") && isSingleParenGroup(inner) {
			if sub, err := splitTopLevel(strings.TrimSpace(inner[1 : len(inner)-1])); err == nil {
				for _, s := range sub {
					collectGeoRefsExpr(s, wantSite, wantIP)
				}
			}
		}
	}
}

// Compile loads GeoDBs, rule-providers, YAML/JSON rules & sub-rules, and strictly
// validates all policy, provider, sub-rule, and target references at load time.
func Compile(spec Spec, knownTargets map[string]struct{}) (*Engine, error) {
	var doc yamlRuleDoc
	if strings.TrimSpace(spec.RulesFile) != "" {
		raw, err := os.ReadFile(spec.RulesFile)
		if err != nil {
			return nil, fmt.Errorf("mihomo read rules_file %s: %w", spec.RulesFile, err)
		}
		parsed, err := parseRuleDocYAML(raw)
		if err != nil {
			return nil, fmt.Errorf("mihomo parse rules_file %s: %w", spec.RulesFile, err)
		}
		doc = parsed
	}
	if strings.TrimSpace(spec.RulesYAML) != "" {
		inlineDoc, err := parseRuleDocYAML([]byte(spec.RulesYAML))
		if err != nil {
			return nil, fmt.Errorf("mihomo parse rules_yaml: %w", err)
		}
		if len(inlineDoc.Rules) > 0 {
			doc.Rules = append(doc.Rules, inlineDoc.Rules...)
		}
		if doc.SubRules == nil {
			doc.SubRules = make(map[string][]string)
		}
		for k, v := range inlineDoc.SubRules {
			doc.SubRules[k] = append([]string(nil), v...)
		}
		if doc.RuleProviders == nil {
			doc.RuleProviders = make(map[string]RuleProviderSpec)
		}
		for k, v := range inlineDoc.RuleProviders {
			doc.RuleProviders[k] = v
		}
	}

	// Merge structured JSON fields on top of YAML.
	if len(spec.Rules) > 0 {
		doc.Rules = append(doc.Rules, spec.Rules...)
	}
	if doc.SubRules == nil {
		doc.SubRules = make(map[string][]string)
	}
	for k, v := range spec.SubRules {
		doc.SubRules[k] = append([]string(nil), v...)
	}
	if doc.RuleProviders == nil {
		doc.RuleProviders = make(map[string]RuleProviderSpec)
	}
	for k, v := range spec.RuleProviders {
		doc.RuleProviders[k] = v
	}

	// Discover referenced GEOSITE / GEOIP categories so we only load needed subsets from
	// potentially 50+ MB geosite.dat / geoip.dat files. If a classical provider exists
	// (especially HTTP-refreshed), fall back to loading all categories.
	hasDynamicClassical := false
	for _, ps := range doc.RuleProviders {
		if strings.EqualFold(strings.TrimSpace(ps.Behavior), "classical") {
			hasDynamicClassical = true
			break
		}
	}
	var wantSite, wantIP map[string]struct{}
	if !hasDynamicClassical {
		wantSite = make(map[string]struct{})
		wantIP = make(map[string]struct{})
		collectGeoRefs(doc.Rules, wantSite, wantIP)
		for _, lines := range doc.SubRules {
			collectGeoRefs(lines, wantSite, wantIP)
		}
	}

	geo := NewGeoDB()
	if strings.TrimSpace(spec.GeoIPMMDB) != "" {
		if wantIP == nil || len(wantIP) > 0 {
			if err := geo.LoadMMDBFile(spec.GeoIPMMDB); err != nil {
				return nil, err
			}
		}
	}
	if strings.TrimSpace(spec.GeoIPDat) != "" {
		if err := geo.LoadGeoIPDatFileFiltered(spec.GeoIPDat, wantIP); err != nil {
			geo.Close()
			return nil, err
		}
	}
	if strings.TrimSpace(spec.GeoSiteDat) != "" {
		if err := geo.LoadGeoSiteDatFileFiltered(spec.GeoSiteDat, wantSite); err != nil {
			geo.Close()
			return nil, err
		}
	}
	for cc, cidrs := range spec.GeoIPData {
		if err := geo.AddInlineGeoIP(cc, cidrs); err != nil {
			geo.Close()
			return nil, err
		}
	}
	for cat, doms := range spec.GeoSiteData {
		if err := geo.AddInlineGeoSite(cat, doms); err != nil {
			geo.Close()
			return nil, err
		}
	}

	// Register rule-providers before parsing rules so RULE-SET references validate strictly.
	providers := NewProviderHost()
	provNames := make([]string, 0, len(doc.RuleProviders))
	for name := range doc.RuleProviders {
		provNames = append(provNames, name)
	}
	sort.Strings(provNames)
	for _, name := range provNames {
		if err := providers.Register(name, doc.RuleProviders[name], geo); err != nil {
			geo.Close()
			return nil, err
		}
	}

	validTarget := func(t string) bool {
		switch t {
		case TargetDirect, TargetReject, TargetRejectDrop:
			return true
		}
		_, ok := knownTargets[t]
		return ok
	}

	compileList := func(listName string, lines []string) ([]*compiledRule, error) {
		out := make([]*compiledRule, 0, len(lines))
		for idx, raw := range lines {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			cr, err := parseRuleLine(line, geo, providers)
			if err != nil {
				return nil, fmt.Errorf("mihomo %s[%d] %q: %w", listName, idx, line, err)
			}
			if cr.subRule != "" {
				if _, exists := doc.SubRules[cr.subRule]; !exists {
					return nil, fmt.Errorf("mihomo %s[%d]: unknown sub-rule %q", listName, idx, cr.subRule)
				}
			} else if !validTarget(cr.target) {
				return nil, fmt.Errorf("mihomo %s[%d]: unknown target %q (must be DIRECT, REJECT, REJECT-DROP, or a configured relay/egress)", listName, idx, cr.target)
			}
			out = append(out, cr)
		}
		return out, nil
	}

	defRules, err := compileList("rules", doc.Rules)
	if err != nil {
		geo.Close()
		return nil, err
	}
	subCompiled := make(map[string][]*compiledRule, len(doc.SubRules))
	for name, lines := range doc.SubRules {
		list, err := compileList("sub-rules."+name, lines)
		if err != nil {
			geo.Close()
			return nil, err
		}
		subCompiled[name] = list
	}

	// Detect static SUB-RULE cycles at compile time.
	for name := range subCompiled {
		if err := checkSubRuleCycle(name, subCompiled, make(map[string]int)); err != nil {
			geo.Close()
			return nil, err
		}
	}

	// Validate & deterministically sort outer tag -> sub-rule bindings by Priority asc.
	bindings := make([]TagBinding, 0, len(spec.TagBindings))
	for idx, tb := range spec.TagBindings {
		tb.ID = strings.TrimSpace(tb.ID)
		if tb.ID == "" {
			tb.ID = fmt.Sprintf("binding-%d", idx+1)
		}
		tb.Policy = strings.TrimSpace(tb.Policy)
		if tb.Policy == "" {
			geo.Close()
			return nil, fmt.Errorf("mihomo tag_bindings[%d] (%s): policy is required", idx, tb.ID)
		}
		if tb.Policy != "default" {
			if _, ok := subCompiled[tb.Policy]; !ok {
				geo.Close()
				return nil, fmt.Errorf("mihomo tag_bindings[%d] (%s): unknown sub-rule policy %q", idx, tb.ID, tb.Policy)
			}
		}
		if len(tb.RequireTags) == 0 && len(tb.AnyTags) == 0 && len(tb.OriginEdges) == 0 {
			geo.Close()
			return nil, fmt.Errorf("mihomo tag_bindings[%d] (%s): at least one of require_tags, any_tags, or origin_edges is required", idx, tb.ID)
		}
		tb.OriginEdges = slices.Clone(tb.OriginEdges)
		tb.RequireTags = slices.Clone(tb.RequireTags)
		tb.AnyTags = slices.Clone(tb.AnyTags)
		tb.ExcludeTags = slices.Clone(tb.ExcludeTags)
		bindings = append(bindings, tb)
	}
	sort.SliceStable(bindings, func(i, j int) bool {
		return bindings[i].Priority < bindings[j].Priority
	})

	return &Engine{
		geo:          geo,
		providers:    providers,
		tagBindings:  bindings,
		defaultRules: defRules,
		subRules:     subCompiled,
	}, nil
}

func checkSubRuleCycle(name string, subs map[string][]*compiledRule, state map[string]int) error {
	if state[name] == 1 {
		return fmt.Errorf("mihomo sub-rule cycle detected at %q", name)
	}
	if state[name] == 2 {
		return nil
	}
	state[name] = 1
	for _, r := range subs[name] {
		if r.subRule != "" {
			if err := checkSubRuleCycle(r.subRule, subs, state); err != nil {
				return err
			}
		}
	}
	state[name] = 2
	return nil
}

// StartProviderRefreshes runs periodic background updates for HTTP rule-providers.
func (e *Engine) StartProviderRefreshes(ctx context.Context) {
	if e != nil && e.providers != nil {
		e.providers.StartRefreshLoop(ctx)
	}
}

// SelectPolicy resolves the outer tag -> sub-rule binding deterministically by
// binding Priority (independent of the order of tags in meta.Tags).
func (e *Engine) SelectPolicy(meta Metadata) (policyName, bindingID string) {
	if e == nil || len(e.tagBindings) == 0 {
		return "default", ""
	}
	// Fast zero-alloc path for the common case (<= 8 device tags).
	if len(meta.Tags) <= 8 {
		for i := range e.tagBindings {
			b := &e.tagBindings[i]
			if len(b.OriginEdges) > 0 && !slices.Contains(b.OriginEdges, meta.OriginEdgeID) {
				continue
			}
			ok := true
			for _, req := range b.RequireTags {
				if !slices.Contains(meta.Tags, req) {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			if len(b.AnyTags) > 0 {
				anyHit := false
				for _, a := range b.AnyTags {
					if slices.Contains(meta.Tags, a) {
						anyHit = true
						break
					}
				}
				if !anyHit {
					continue
				}
			}
			for _, ex := range b.ExcludeTags {
				if slices.Contains(meta.Tags, ex) {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			return b.Policy, b.ID
		}
		return "default", ""
	}
	tagSet := make(map[string]struct{}, len(meta.Tags))
	for _, t := range meta.Tags {
		tagSet[t] = struct{}{}
	}
	for i := range e.tagBindings {
		b := &e.tagBindings[i]
		if len(b.OriginEdges) > 0 && !slices.Contains(b.OriginEdges, meta.OriginEdgeID) {
			continue
		}
		ok := true
		for _, req := range b.RequireTags {
			if _, has := tagSet[req]; !has {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if len(b.AnyTags) > 0 {
			anyHit := false
			for _, a := range b.AnyTags {
				if _, has := tagSet[a]; has {
					anyHit = true
					break
				}
			}
			if !anyHit {
				continue
			}
		}
		for _, ex := range b.ExcludeTags {
			if _, has := tagSet[ex]; has {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		return b.Policy, b.ID
	}
	return "default", ""
}

// Evaluate selects a sub-rule policy from device tags and runs Mihomo rules.
// If no rule matches, returns Decision{Matched: false} (never silently returns DIRECT).
func (e *Engine) Evaluate(meta Metadata) Decision {
	if e == nil {
		return Decision{}
	}
	switch meta.Network {
	case "tcp", "udp", "icmp", "icmpv6", "":
	default:
		meta.Network = strings.ToLower(strings.TrimSpace(meta.Network))
	}
	if meta.Domain != "" {
		meta.Domain = normDomain(meta.Domain)
	}
	if meta.SrcIP.IsValid() && meta.SrcIP.Is4In6() {
		meta.SrcIP = meta.SrcIP.Unmap()
	}
	if meta.DstIP.IsValid() && meta.DstIP.Is4In6() {
		meta.DstIP = meta.DstIP.Unmap()
	}

	polName, bindID := e.SelectPolicy(meta)
	rules := e.defaultRules
	if polName != "default" {
		rules = e.subRules[polName]
	}
	return e.evalList(polName, bindID, rules, meta, 0)
}

func (e *Engine) evalList(policyName, bindingID string, list []*compiledRule, meta Metadata, depth int) Decision {
	if depth > maxSubRuleDepth {
		return Decision{PolicyName: policyName, BindingID: bindingID}
	}
	for _, r := range list {
		if !r.m.Match(meta) {
			continue
		}
		r.hits.Add(1)
		if r.subRule != "" {
			if sub := e.subRules[r.subRule]; len(sub) > 0 {
				if dec := e.evalList(r.subRule, bindingID, sub, meta, depth+1); dec.Matched {
					return dec
				}
			}
			continue
		}
		return Decision{
			PolicyName: policyName,
			BindingID:  bindingID,
			RuleText:   r.raw,
			RuleType:   r.ruleType,
			Target:     r.target,
			Matched:    true,
		}
	}
	return Decision{PolicyName: policyName, BindingID: bindingID}
}

// RuleStats returns hit counts for all compiled default rules and sub-rules.
func (e *Engine) RuleStats() []RuleHit {
	if e == nil {
		return nil
	}
	var out []RuleHit
	for _, r := range e.defaultRules {
		tgt := r.target
		if r.subRule != "" {
			tgt = "SUB-RULE:" + r.subRule
		}
		out = append(out, RuleHit{Policy: "default", Rule: r.raw, Target: tgt, Hits: r.hits.Load()})
	}
	names := make([]string, 0, len(e.subRules))
	for k := range e.subRules {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, r := range e.subRules[name] {
			tgt := r.target
			if r.subRule != "" {
				tgt = "SUB-RULE:" + r.subRule
			}
			out = append(out, RuleHit{Policy: name, Rule: r.raw, Target: tgt, Hits: r.hits.Load()})
		}
	}
	return out
}

// --- Mihomo Rule Parser & Concrete Matchers ---

// splitTopLevel splits s on commas outside balanced parentheses.
func splitTopLevel(s string) ([]string, error) {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("unbalanced ')' in rule")
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, errors.New("unbalanced '(' in rule")
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts, nil
}

func parseRuleLine(line string, geo *GeoDB, providers *ProviderHost) (*compiledRule, error) {
	parts, err := splitTopLevel(line)
	if err != nil {
		return nil, err
	}
	if len(parts) < 2 {
		return nil, errors.New("rule must have at least type and target")
	}
	rType := strings.ToUpper(parts[0])
	if rType == "MATCH" {
		if len(parts) != 2 || parts[1] == "" {
			return nil, errors.New("MATCH requires exactly one target")
		}
		return &compiledRule{
			raw:      line,
			ruleType: "MATCH",
			m:        matchAlways{},
			target:   parts[1],
		}, nil
	}
	if rType == "SUB-RULE" {
		if len(parts) != 3 || parts[1] == "" || parts[2] == "" {
			return nil, errors.New("SUB-RULE requires (condition) and sub-rule name")
		}
		inner := strings.TrimSpace(parts[1])
		if strings.HasPrefix(inner, "(") && strings.HasSuffix(inner, ")") {
			inner = inner[1 : len(inner)-1]
		}
		m, err := parseMatcherOnly(inner, geo, providers)
		if err != nil {
			return nil, err
		}
		return &compiledRule{
			raw:      line,
			ruleType: "SUB-RULE",
			m:        m,
			subRule:  parts[2],
		}, nil
	}
	if len(parts) < 3 {
		return nil, fmt.Errorf("rule %s requires payload and target", rType)
	}
	payload := parts[1]
	target := parts[2]
	if target == "" {
		return nil, fmt.Errorf("rule %s has empty target", rType)
	}
	for _, opt := range parts[3:] {
		if !strings.EqualFold(opt, "no-resolve") && !strings.EqualFold(opt, "src") {
			return nil, fmt.Errorf("unsupported rule option %q", opt)
		}
	}
	m, err := buildMatcher(rType, payload, geo, providers)
	if err != nil {
		return nil, err
	}
	return &compiledRule{
		raw:      line,
		ruleType: rType,
		m:        m,
		target:   target,
	}, nil
}

// parseMatcherOnly parses a target-less condition (used inside AND/OR/NOT, SUB-RULE, and classical rule-providers).
func parseMatcherOnly(expr string, geo *GeoDB, providers *ProviderHost) (matcher, error) {
	expr = strings.TrimSpace(expr)
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") && isSingleParenGroup(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	parts, err := splitTopLevel(expr)
	if err != nil {
		return nil, err
	}
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid condition %q", expr)
	}
	rType := strings.ToUpper(parts[0])
	return buildMatcher(rType, parts[1], geo, providers)
}

func isSingleParenGroup(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func buildMatcher(rType, payload string, geo *GeoDB, providers *ProviderHost) (matcher, error) {
	switch rType {
	case "DOMAIN":
		d := normDomain(payload)
		if d == "" {
			return nil, errors.New("empty DOMAIN payload")
		}
		return matchDomainExact(d), nil
	case "DOMAIN-SUFFIX":
		d := normDomain(strings.TrimPrefix(payload, "."))
		if d == "" {
			return nil, errors.New("empty DOMAIN-SUFFIX payload")
		}
		return matchDomainSuffix(d), nil
	case "DOMAIN-KEYWORD":
		k := strings.ToLower(strings.TrimSpace(payload))
		if k == "" {
			return nil, errors.New("empty DOMAIN-KEYWORD payload")
		}
		return matchDomainKeyword(k), nil
	case "DOMAIN-REGEX":
		re, err := regexp.Compile(payload)
		if err != nil {
			return nil, fmt.Errorf("invalid DOMAIN-REGEX: %w", err)
		}
		return matchDomainRegex{re: re}, nil
	case "GEOSITE":
		cat := strings.ToLower(strings.TrimSpace(payload))
		if cat == "" {
			return nil, errors.New("empty GEOSITE payload")
		}
		neg := false
		if strings.HasPrefix(cat, "!") {
			neg = true
			cat = cat[1:]
		}
		var dm *DomainMatcher
		if geo != nil {
			dm = geo.geoSite[cat]
		}
		return matchGeoSite{dm: dm, neg: neg}, nil
	case "GEOIP":
		cc := strings.ToUpper(strings.TrimSpace(payload))
		if cc == "" {
			return nil, errors.New("empty GEOIP payload")
		}
		if geo == nil {
			return matchGeoIP{code: cc}, nil
		}
		if cc == "PRIVATE" || cc == "LAN" {
			return matchGeoIP{set: geo.privateIP, code: cc}, nil
		}
		return matchGeoIP{set: geo.geoIP[cc], mmdb: geo.mmdb, code: cc}, nil
	case "IP-CIDR", "IP-CIDR6":
		p, err := netip.ParsePrefix(strings.TrimSpace(payload))
		if err != nil || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("invalid %s %q", rType, payload)
		}
		return matchDstCIDR{pfx: netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()}, nil
	case "SRC-IP-CIDR":
		p, err := netip.ParsePrefix(strings.TrimSpace(payload))
		if err != nil || p.Addr().Zone() != "" {
			return nil, fmt.Errorf("invalid SRC-IP-CIDR %q", payload)
		}
		return matchSrcCIDR{pfx: netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()}, nil
	case "DST-PORT":
		pr, err := parsePortSpec(payload)
		if err != nil {
			return nil, fmt.Errorf("invalid DST-PORT %q: %w", payload, err)
		}
		return matchPort{ranges: pr, isSrc: false}, nil
	case "SRC-PORT":
		pr, err := parsePortSpec(payload)
		if err != nil {
			return nil, fmt.Errorf("invalid SRC-PORT %q: %w", payload, err)
		}
		return matchPort{ranges: pr, isSrc: true}, nil
	case "NETWORK":
		nw := strings.ToLower(strings.TrimSpace(payload))
		if nw != "tcp" && nw != "udp" && nw != "icmp" && nw != "icmpv6" {
			return nil, fmt.Errorf("invalid NETWORK %q", payload)
		}
		return matchNetwork(nw), nil
	case "DEVICE-TAG":
		tag := strings.TrimSpace(payload)
		if tag == "" {
			return nil, errors.New("empty DEVICE-TAG payload")
		}
		return matchDeviceTag(tag), nil
	case "RULE-SET":
		if providers == nil {
			return nil, fmt.Errorf("RULE-SET %q cannot be nested inside classical provider", payload)
		}
		rp, ok := providers.Get(strings.TrimSpace(payload))
		if !ok {
			return nil, fmt.Errorf("unknown rule-provider %q", payload)
		}
		return matchRuleSet{rp: rp}, nil
	case "AND", "OR", "NOT":
		return parseLogicalMatcher(rType, payload, geo, providers)
	default:
		return nil, fmt.Errorf("unsupported Mihomo rule type %q", rType)
	}
}

func parseLogicalMatcher(op, payload string, geo *GeoDB, providers *ProviderHost) (matcher, error) {
	inner := strings.TrimSpace(payload)
	if !strings.HasPrefix(inner, "(") || !strings.HasSuffix(inner, ")") || !isSingleParenGroup(inner) {
		return nil, fmt.Errorf("%s payload must be enclosed in parentheses: %q", op, payload)
	}
	inner = strings.TrimSpace(inner[1 : len(inner)-1])
	parts, err := splitTopLevel(inner)
	if err != nil {
		return nil, err
	}
	if op == "NOT" && len(parts) != 1 {
		return nil, fmt.Errorf("NOT requires exactly 1 sub-condition, got %d", len(parts))
	}
	if (op == "AND" || op == "OR") && len(parts) < 2 {
		return nil, fmt.Errorf("%s requires at least 2 sub-conditions, got %d", op, len(parts))
	}
	subs := make([]matcher, 0, len(parts))
	for _, p := range parts {
		m, err := parseMatcherOnly(p, geo, providers)
		if err != nil {
			return nil, err
		}
		subs = append(subs, m)
	}
	return matchLogical{op: op, subs: subs}, nil
}

type portRange struct{ lo, hi uint16 }

func parsePortSpec(s string) ([]portRange, error) {
	tokens := strings.Split(strings.TrimSpace(s), "/")
	out := make([]portRange, 0, len(tokens))
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(tok, "-"); ok {
			lo, err1 := strconv.ParseUint(strings.TrimSpace(loStr), 10, 16)
			hi, err2 := strconv.ParseUint(strings.TrimSpace(hiStr), 10, 16)
			if err1 != nil || err2 != nil || lo == 0 || hi == 0 || lo > hi {
				return nil, fmt.Errorf("bad port range %q", tok)
			}
			out = append(out, portRange{lo: uint16(lo), hi: uint16(hi)})
		} else {
			p, err := strconv.ParseUint(tok, 10, 16)
			if err != nil || p == 0 {
				return nil, fmt.Errorf("bad port %q", tok)
			}
			out = append(out, portRange{lo: uint16(p), hi: uint16(p)})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty port list")
	}
	return out, nil
}

type matchAlways struct{}

func (matchAlways) Match(Metadata) bool { return true }

type matchDomainExact string

func (m matchDomainExact) Match(meta Metadata) bool { return meta.Domain != "" && meta.Domain == string(m) }

type matchDomainSuffix string

func (m matchDomainSuffix) Match(meta Metadata) bool {
	d := meta.Domain
	if d == "" {
		return false
	}
	s := string(m)
	if len(d) == len(s) {
		return d == s
	}
	return len(d) > len(s) && d[len(d)-len(s)-1] == '.' && d[len(d)-len(s):] == s
}

type matchDomainKeyword string

func (m matchDomainKeyword) Match(meta Metadata) bool {
	return meta.Domain != "" && strings.Contains(meta.Domain, string(m))
}

type matchDomainRegex struct{ re *regexp.Regexp }

func (m matchDomainRegex) Match(meta Metadata) bool { return meta.Domain != "" && m.re.MatchString(meta.Domain) }

type matchGeoSite struct {
	dm  *DomainMatcher
	neg bool
}

func (m matchGeoSite) Match(meta Metadata) bool {
	if meta.Domain == "" {
		return false
	}
	matched := m.dm != nil && m.dm.MatchNormalized(meta.Domain)
	if m.neg {
		return !matched
	}
	return matched
}

type matchGeoIP struct {
	set  *CIDRSet
	mmdb *mmdbReader
	code string
}

func (m matchGeoIP) Match(meta Metadata) bool {
	if !meta.DstIP.IsValid() || meta.DstIP.Zone() != "" {
		return false
	}
	if m.set != nil && m.set.Contains(meta.DstIP) {
		return true
	}
	if m.mmdb != nil {
		return m.mmdb.MatchCountryISO(meta.DstIP, m.code)
	}
	return false
}

type matchDstCIDR struct{ pfx netip.Prefix }

func (m matchDstCIDR) Match(meta Metadata) bool { return meta.DstIP.IsValid() && m.pfx.Contains(meta.DstIP) }

type matchSrcCIDR struct{ pfx netip.Prefix }

func (m matchSrcCIDR) Match(meta Metadata) bool { return meta.SrcIP.IsValid() && m.pfx.Contains(meta.SrcIP) }

type matchPort struct {
	ranges []portRange
	isSrc  bool
}

func (m matchPort) Match(meta Metadata) bool {
	p := meta.DstPort
	if m.isSrc {
		p = meta.SrcPort
	}
	for _, r := range m.ranges {
		if p >= r.lo && p <= r.hi {
			return true
		}
	}
	return false
}

type matchNetwork string

func (m matchNetwork) Match(meta Metadata) bool { return meta.Network == string(m) }

type matchDeviceTag string

func (m matchDeviceTag) Match(meta Metadata) bool { return slices.Contains(meta.Tags, string(m)) }

type matchRuleSet struct{ rp *RuleProvider }

func (m matchRuleSet) Match(meta Metadata) bool { return m.rp.Match(meta) }

type matchLogical struct {
	op   string
	subs []matcher
}

func (m matchLogical) Match(meta Metadata) bool {
	switch m.op {
	case "AND":
		for _, s := range m.subs {
			if !s.Match(meta) {
				return false
			}
		}
		return true
	case "OR":
		for _, s := range m.subs {
			if s.Match(meta) {
				return true
			}
		}
		return false
	case "NOT":
		return !m.subs[0].Match(meta)
	default:
		return false
	}
}
