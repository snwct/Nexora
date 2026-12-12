// SPDX-License-Identifier: GPL-3.0-or-later

package mihomo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"
)

const (
	domFlagExact  uint32 = 1 << 0
	domFlagSuffix uint32 = 1 << 1
	domFlagStrict uint32 = 1 << 2
	domFlagMask   uint32 = 0x7

	domMaxLen   = (1 << 13) - 1 // 8191 bytes (DNS max is 255)
	fnvOffset64 = 14695981039346656037
	fnvPrime64  = 1099511628211
)

// domSlot is a pointer-free 8-byte open-addressed hash table slot indexing into arena.
//   off  == 0 means empty slot (arena[0] is reserved as a sentinel byte).
//   meta packs: [31:16] 16-bit hash tag | [15:3] 13-bit length | [2:0] match flags.
type domSlot struct {
	off  uint32
	meta uint32
}

// DomainMatcher indexes exact domains, suffix domains, strict subdomains, keywords,
// and regexes using a single pointer-free byte arena and open-addressed hash table.
type DomainMatcher struct {
	arena    []byte
	slots    []domSlot
	count    int
	keywords []string
	regexes  []*regexp.Regexp
}

func NewDomainMatcher() *DomainMatcher {
	return &DomainMatcher{}
}

func normDomain(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func hashReverseBytes(b []byte) uint64 {
	h := uint64(fnvOffset64)
	for i := len(b) - 1; i >= 0; i-- {
		h ^= uint64(b[i])
		h *= fnvPrime64
	}
	return h
}

func hashReverseString(s string) uint64 {
	h := uint64(fnvOffset64)
	for i := len(s) - 1; i >= 0; i-- {
		h ^= uint64(s[i])
		h *= fnvPrime64
	}
	return h
}

func (m *DomainMatcher) ensureCapacity(add int) {
	need := m.count + add
	if len(m.slots) == 0 {
		sz := 16
		for sz*7 < need*10 {
			sz <<= 1
		}
		m.slots = make([]domSlot, sz)
		if len(m.arena) == 0 {
			m.arena = []byte{0} // sentinel byte so off==0 is always empty
		}
		return
	}
	if need*10 < len(m.slots)*7 {
		return
	}
	newSz := len(m.slots) << 1
	for newSz*7 < need*10 {
		newSz <<= 1
	}
	newSlots := make([]domSlot, newSz)
	mask := uint32(newSz - 1)
	for _, sl := range m.slots {
		if sl.off == 0 {
			continue
		}
		n := (sl.meta >> 3) & domMaxLen
		h := hashReverseBytes(m.arena[sl.off : sl.off+n])
		idx := uint32(h) & mask
		for newSlots[idx].off != 0 {
			idx = (idx + 1) & mask
		}
		newSlots[idx] = sl
	}
	m.slots = newSlots
}

func (m *DomainMatcher) insert(d string, flag uint32) {
	if len(d) == 0 || len(d) > domMaxLen {
		return
	}
	m.ensureCapacity(1)
	h := hashReverseString(d)
	tagLen := (uint32(h>>48) << 16) | (uint32(len(d)) << 3)
	mask := uint32(len(m.slots) - 1)
	idx := uint32(h) & mask
	for {
		sl := m.slots[idx]
		if sl.off == 0 {
			off := uint32(len(m.arena))
			m.arena = append(m.arena, d...)
			m.slots[idx] = domSlot{off: off, meta: tagLen | flag}
			m.count++
			return
		}
		if (sl.meta & ^domFlagMask) == tagLen {
			if string(m.arena[sl.off:sl.off+uint32(len(d))]) == d {
				m.slots[idx].meta |= flag
				return
			}
		}
		idx = (idx + 1) & mask
	}
}

func (m *DomainMatcher) probeBytes(sub []byte, h uint64, wantFlags uint32) bool {
	if len(m.slots) == 0 || len(sub) > domMaxLen {
		return false
	}
	tagLen := (uint32(h>>48) << 16) | (uint32(len(sub)) << 3)
	mask := uint32(len(m.slots) - 1)
	idx := uint32(h) & mask
	n := uint32(len(sub))
	for {
		sl := m.slots[idx]
		if sl.off == 0 {
			return false
		}
		if (sl.meta & ^domFlagMask) == tagLen && (sl.meta&wantFlags) != 0 {
			if bytes.Equal(m.arena[sl.off:sl.off+n], sub) {
				return true
			}
		}
		idx = (idx + 1) & mask
	}
}

func (m *DomainMatcher) probeString(sub string, h uint64, wantFlags uint32) bool {
	if len(m.slots) == 0 || len(sub) > domMaxLen {
		return false
	}
	tagLen := (uint32(h>>48) << 16) | (uint32(len(sub)) << 3)
	mask := uint32(len(m.slots) - 1)
	idx := uint32(h) & mask
	n := uint32(len(sub))
	for {
		sl := m.slots[idx]
		if sl.off == 0 {
			return false
		}
		if (sl.meta & ^domFlagMask) == tagLen && (sl.meta&wantFlags) != 0 {
			if string(m.arena[sl.off:sl.off+n]) == sub {
				return true
			}
		}
		idx = (idx + 1) & mask
	}
}

func (m *DomainMatcher) AddFull(d string) {
	if nd := normDomain(d); nd != "" {
		m.insert(nd, domFlagExact)
	}
}

func (m *DomainMatcher) AddSuffix(d string) {
	if nd := normDomain(strings.TrimPrefix(strings.TrimSpace(d), ".")); nd != "" {
		m.insert(nd, domFlagSuffix)
	}
}

func (m *DomainMatcher) AddStrictSubdomain(d string) {
	if nd := normDomain(strings.TrimPrefix(strings.TrimSpace(d), ".")); nd != "" {
		m.insert(nd, domFlagStrict)
	}
}

func (m *DomainMatcher) AddKeyword(k string) {
	if nk := strings.ToLower(strings.TrimSpace(k)); nk != "" {
		m.keywords = append(m.keywords, nk)
	}
}

func (m *DomainMatcher) AddRegex(expr string) error {
	re, err := regexp.Compile(expr)
	if err != nil {
		return err
	}
	m.regexes = append(m.regexes, re)
	return nil
}

// AddMihomoDomainPattern parses Clash/Mihomo domain provider entries:
//   - "+.example.com" -> suffix (matches apex + any subdomain)
//   - ".example.com"  -> strict subdomain (matches *.example.com)
//   - "*.example.com" -> single-label wildcard regex
//   - "example.com"   -> exact domain
func (m *DomainMatcher) AddMihomoDomainPattern(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "#") {
		return nil
	}
	if strings.HasPrefix(s, "+.") {
		m.AddSuffix(s[2:])
		return nil
	}
	if strings.HasPrefix(s, ".") {
		m.AddStrictSubdomain(s[1:])
		return nil
	}
	if strings.Contains(s, "*") {
		var b strings.Builder
		b.WriteString("^")
		for i := 0; i < len(s); i++ {
			if s[i] == '*' {
				b.WriteString(`[^.]+`)
			} else {
				b.WriteString(regexp.QuoteMeta(s[i : i+1]))
			}
		}
		b.WriteString("$")
		return m.AddRegex("(?i)" + b.String())
	}
	m.AddFull(s)
	return nil
}

// MatchNormalized matches a domain that is already lowercase and trimmed (no trailing dot).
func (m *DomainMatcher) MatchNormalized(d string) bool {
	if m == nil || d == "" {
		return false
	}
	if m.count > 0 {
		h := uint64(fnvOffset64)
		for i := len(d) - 1; i >= 0; i-- {
			h ^= uint64(d[i])
			h *= fnvPrime64
			if i == 0 {
				if m.probeString(d, h, domFlagExact|domFlagSuffix) {
					return true
				}
			} else if d[i-1] == '.' {
				if m.probeString(d[i:], h, domFlagSuffix|domFlagStrict) {
					return true
				}
			}
		}
	}
	for _, kw := range m.keywords {
		if strings.Contains(d, kw) {
			return true
		}
	}
	for _, re := range m.regexes {
		if re.MatchString(d) {
			return true
		}
	}
	return false
}

func (m *DomainMatcher) Match(domain string) bool {
	if m == nil || domain == "" {
		return false
	}
	// Fast path: trim spaces/trailing dot and check if already lowercase.
	start, end := 0, len(domain)
	for start < end && (domain[start] == ' ' || domain[start] == '\t') {
		start++
	}
	for end > start && (domain[end-1] == ' ' || domain[end-1] == '\t') {
		end--
	}
	if end > start && domain[end-1] == '.' {
		end--
	}
	if start >= end {
		return false
	}
	s := domain[start:end]
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return m.MatchNormalized(s)
	}
	if len(s) <= 256 && len(m.keywords) == 0 && len(m.regexes) == 0 {
		var buf [256]byte
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		b := buf[:len(s)]
		h := uint64(fnvOffset64)
		for i := len(b) - 1; i >= 0; i-- {
			h ^= uint64(b[i])
			h *= fnvPrime64
			if i == 0 {
				if m.probeBytes(b, h, domFlagExact|domFlagSuffix) {
					return true
				}
			} else if b[i-1] == '.' {
				if m.probeBytes(b[i:], h, domFlagSuffix|domFlagStrict) {
					return true
				}
			}
		}
		return false
	}
	return m.MatchNormalized(strings.ToLower(s))
}

// CIDRSet performs fast sorted interval lookup over IPv4 and IPv6 prefixes.
type CIDRSet struct {
	v4 []v4Range
	v6 []v6Range
}

type v4Range struct {
	lo uint32
	hi uint32
}

type v6Range struct {
	loHi, loLo uint64
	hiHi, hiLo uint64
}

func (s *CIDRSet) AddPrefix(p netip.Prefix) {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return
	}
	addr := p.Addr().Unmap()
	norm := netip.PrefixFrom(addr, p.Bits()).Masked()
	if addr.Is4() {
		a4 := norm.Addr().As4()
		lo := binary.BigEndian.Uint32(a4[:])
		var mask uint32
		if norm.Bits() > 0 {
			mask = ^uint32(0) << (32 - norm.Bits())
		}
		hi := lo | ^mask
		s.v4 = append(s.v4, v4Range{lo: lo, hi: hi})
		return
	}
	a16 := norm.Addr().As16()
	loHi := binary.BigEndian.Uint64(a16[0:8])
	loLo := binary.BigEndian.Uint64(a16[8:16])
	var hiHi, hiLo uint64
	b := norm.Bits()
	if b == 0 {
		hiHi, hiLo = ^uint64(0), ^uint64(0)
	} else if b <= 64 {
		maskHi := ^uint64(0) << (64 - b)
		hiHi = loHi | ^maskHi
		hiLo = ^uint64(0)
	} else {
		maskLo := ^uint64(0) << (128 - b)
		hiHi = loHi
		hiLo = loLo | ^maskLo
	}
	s.v6 = append(s.v6, v6Range{loHi: loHi, loLo: loLo, hiHi: hiHi, hiLo: hiLo})
}

func (s *CIDRSet) AddString(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return nil
	}
	if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Zone() == "" {
		s.AddPrefix(p)
		return nil
	}
	if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" {
		a = a.Unmap()
		s.AddPrefix(netip.PrefixFrom(a, a.BitLen()))
		return nil
	}
	return fmt.Errorf("invalid cidr %q", raw)
}

func cmp128(aHi, aLo, bHi, bLo uint64) int {
	if aHi < bHi {
		return -1
	}
	if aHi > bHi {
		return 1
	}
	if aLo < bLo {
		return -1
	}
	if aLo > bLo {
		return 1
	}
	return 0
}

func addOne128(hi, lo uint64) (uint64, uint64, bool) {
	if lo == ^uint64(0) {
		if hi == ^uint64(0) {
			return hi, lo, false
		}
		return hi + 1, 0, true
	}
	return hi, lo + 1, true
}

// Finalize sorts and merges overlapping/adjacent ranges for O(log N) lookup.
func (s *CIDRSet) Finalize() {
	if len(s.v4) > 1 {
		sort.Slice(s.v4, func(i, j int) bool {
			if s.v4[i].lo != s.v4[j].lo {
				return s.v4[i].lo < s.v4[j].lo
			}
			return s.v4[i].hi < s.v4[j].hi
		})
		out := s.v4[:0]
		for _, r := range s.v4 {
			if len(out) == 0 {
				out = append(out, r)
				continue
			}
			last := &out[len(out)-1]
			if r.lo <= last.hi || (last.hi != ^uint32(0) && r.lo == last.hi+1) {
				if r.hi > last.hi {
					last.hi = r.hi
				}
			} else {
				out = append(out, r)
			}
		}
		s.v4 = out
	}
	if len(s.v6) > 1 {
		sort.Slice(s.v6, func(i, j int) bool {
			if c := cmp128(s.v6[i].loHi, s.v6[i].loLo, s.v6[j].loHi, s.v6[j].loLo); c != 0 {
				return c < 0
			}
			return cmp128(s.v6[i].hiHi, s.v6[i].hiLo, s.v6[j].hiHi, s.v6[j].hiLo) < 0
		})
		out := s.v6[:0]
		for _, r := range s.v6 {
			if len(out) == 0 {
				out = append(out, r)
				continue
			}
			last := &out[len(out)-1]
			nextHi, nextLo, ok := addOne128(last.hiHi, last.hiLo)
			if cmp128(r.loHi, r.loLo, last.hiHi, last.hiLo) <= 0 || (ok && cmp128(r.loHi, r.loLo, nextHi, nextLo) == 0) {
				if cmp128(r.hiHi, r.hiLo, last.hiHi, last.hiLo) > 0 {
					last.hiHi, last.hiLo = r.hiHi, r.hiLo
				}
			} else {
				out = append(out, r)
			}
		}
		s.v6 = out
	}
}

func (s *CIDRSet) Contains(ip netip.Addr) bool {
	if s == nil || !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if ip.Is4() {
		if len(s.v4) == 0 {
			return false
		}
		a4 := ip.As4()
		v := binary.BigEndian.Uint32(a4[:])
		lo, hi := 0, len(s.v4)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if s.v4[mid].hi < v {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		return lo < len(s.v4) && s.v4[lo].lo <= v && v <= s.v4[lo].hi
	}
	if len(s.v6) == 0 {
		return false
	}
	a16 := ip.As16()
	vHi := binary.BigEndian.Uint64(a16[0:8])
	vLo := binary.BigEndian.Uint64(a16[8:16])
	lo, hi := 0, len(s.v6)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if cmp128(s.v6[mid].hiHi, s.v6[mid].hiLo, vHi, vLo) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(s.v6) &&
		cmp128(s.v6[lo].loHi, s.v6[lo].loLo, vHi, vLo) <= 0 &&
		cmp128(vHi, vLo, s.v6[lo].hiHi, s.v6[lo].hiLo) <= 0
}

// GeoDB aggregates GeoIP (MMDB, geoip.dat, inline CIDRs, built-in PRIVATE/LAN)
// and GeoSite (geosite.dat, inline domain lists).
type GeoDB struct {
	mmdb      *mmdbReader
	geoIP     map[string]*CIDRSet       // uppercase country code -> CIDRSet
	geoSite   map[string]*DomainMatcher // lowercase category (or category@attr) -> DomainMatcher
	privateIP *CIDRSet
}

func NewGeoDB() *GeoDB {
	priv := &CIDRSet{}
	for _, c := range []string{
		"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
		"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		priv.AddPrefix(netip.MustParsePrefix(c))
	}
	priv.Finalize()
	return &GeoDB{
		geoIP:     make(map[string]*CIDRSet),
		geoSite:   make(map[string]*DomainMatcher),
		privateIP: priv,
	}
}

// Close releases any memory-mapped GeoIP files held by GeoDB.
func (g *GeoDB) Close() {
	if g != nil && g.mmdb != nil {
		g.mmdb.Close()
		g.mmdb = nil
	}
}

// AddInlineGeoIP registers custom/inline CIDRs for a GeoIP country code (e.g. "CN").
func (g *GeoDB) AddInlineGeoIP(code string, cidrs []string) error {
	cc := strings.ToUpper(strings.TrimSpace(code))
	if cc == "" {
		return errors.New("mihomo: empty geoip code")
	}
	set := g.geoIP[cc]
	if set == nil {
		set = &CIDRSet{}
		g.geoIP[cc] = set
	}
	for _, raw := range cidrs {
		if err := set.AddString(raw); err != nil {
			return fmt.Errorf("geoip %s: %w", cc, err)
		}
	}
	set.Finalize()
	return nil
}

// AddInlineGeoSite registers custom/inline domain patterns for a GeoSite category (e.g. "cn").
func (g *GeoDB) AddInlineGeoSite(category string, patterns []string) error {
	cat := strings.ToLower(strings.TrimSpace(category))
	if cat == "" {
		return errors.New("mihomo: empty geosite category")
	}
	dm := g.geoSite[cat]
	if dm == nil {
		dm = NewDomainMatcher()
		g.geoSite[cat] = dm
	}
	for _, raw := range patterns {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(s, "full:"):
			dm.AddFull(s[5:])
		case strings.HasPrefix(s, "domain:"):
			dm.AddSuffix(s[7:])
		case strings.HasPrefix(s, "keyword:"):
			dm.AddKeyword(s[8:])
		case strings.HasPrefix(s, "regexp:"):
			if err := dm.AddRegex(s[7:]); err != nil {
				return fmt.Errorf("geosite %s regexp %q: %w", cat, s, err)
			}
		default:
			if strings.HasPrefix(s, "+.") || strings.HasPrefix(s, ".") || strings.Contains(s, "*") {
				if err := dm.AddMihomoDomainPattern(s); err != nil {
					return fmt.Errorf("geosite %s pattern %q: %w", cat, s, err)
				}
			} else {
				dm.AddSuffix(s)
			}
		}
	}
	return nil
}

// LoadMMDBFile loads (via read-only mmap on Linux) a standard MaxMind Country.mmdb file.
func (g *GeoDB) LoadMMDBFile(path string) error {
	data, unmap, err := loadMMDBData(path)
	if err != nil {
		return fmt.Errorf("read mmdb %s: %w", path, err)
	}
	r, err := parseMMDB(data)
	if err != nil {
		if unmap != nil {
			unmap()
		}
		return fmt.Errorf("parse mmdb %s: %w", path, err)
	}
	r.unmap = unmap
	if g.mmdb != nil {
		g.mmdb.Close()
	}
	g.mmdb = r
	return nil
}

// LoadGeoIPDatFile loads a V2Ray/MetaCubeX protobuf geoip.dat file.
func (g *GeoDB) LoadGeoIPDatFile(path string) error {
	return g.LoadGeoIPDatFileFiltered(path, nil)
}

// LoadGeoIPDatFileFiltered loads only the requested uppercase country codes (all if want == nil).
func (g *GeoDB) LoadGeoIPDatFileFiltered(path string, want map[string]struct{}) error {
	if want != nil && len(want) == 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read geoip.dat %s: %w", path, err)
	}
	return g.loadGeoIPDatBytesFiltered(data, want)
}

// LoadGeoIPDatBytes parses V2Ray/MetaCubeX geoip.dat protobuf wire bytes.
func (g *GeoDB) LoadGeoIPDatBytes(data []byte) error {
	return g.loadGeoIPDatBytesFiltered(data, nil)
}

func (g *GeoDB) loadGeoIPDatBytesFiltered(data []byte, want map[string]struct{}) error {
	off := 0
	for off < len(data) {
		fieldNum, wireType, err := readProtoTag(data, &off)
		if err != nil {
			return fmt.Errorf("geoip.dat tag: %w", err)
		}
		if fieldNum == 1 && wireType == 2 {
			entryBytes, err := readProtoBytes(data, &off)
			if err != nil {
				return fmt.Errorf("geoip.dat entry: %w", err)
			}
			cc, set, err := parseGeoIPEntry(entryBytes, want)
			if err != nil {
				return err
			}
			if cc != "" && set != nil {
				if existing := g.geoIP[cc]; existing != nil {
					existing.v4 = append(existing.v4, set.v4...)
					existing.v6 = append(existing.v6, set.v6...)
					existing.Finalize()
				} else {
					set.Finalize()
					g.geoIP[cc] = set
				}
			}
		} else {
			if err := skipProtoField(data, &off, wireType); err != nil {
				return err
			}
		}
	}
	return nil
}

// LoadGeoSiteDatFile loads a V2Ray/MetaCubeX protobuf geosite.dat file.
func (g *GeoDB) LoadGeoSiteDatFile(path string) error {
	return g.LoadGeoSiteDatFileFiltered(path, nil)
}

// LoadGeoSiteDatFileFiltered loads only the requested lowercase categories (all if want == nil).
func (g *GeoDB) LoadGeoSiteDatFileFiltered(path string, want map[string]struct{}) error {
	if want != nil && len(want) == 0 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read geosite.dat %s: %w", path, err)
	}
	return g.loadGeoSiteDatBytesFiltered(data, want)
}

// LoadGeoSiteDatBytes parses V2Ray/MetaCubeX geosite.dat protobuf wire bytes.
func (g *GeoDB) LoadGeoSiteDatBytes(data []byte) error {
	return g.loadGeoSiteDatBytesFiltered(data, nil)
}

func (g *GeoDB) loadGeoSiteDatBytesFiltered(data []byte, want map[string]struct{}) error {
	// Precompute base categories (e.g. "cn" from "cn@!cn" or "cn@ads") for O(1) entry skip.
	var wantBase map[string]struct{}
	if want != nil {
		wantBase = make(map[string]struct{}, len(want))
		for k := range want {
			if base, _, ok := strings.Cut(k, "@"); ok {
				wantBase[base] = struct{}{}
			} else {
				wantBase[k] = struct{}{}
			}
		}
	}
	off := 0
	for off < len(data) {
		fieldNum, wireType, err := readProtoTag(data, &off)
		if err != nil {
			return fmt.Errorf("geosite.dat tag: %w", err)
		}
		if fieldNum == 1 && wireType == 2 {
			entryBytes, err := readProtoBytes(data, &off)
			if err != nil {
				return fmt.Errorf("geosite.dat entry: %w", err)
			}
			if err := g.parseGeoSiteEntry(entryBytes, want, wantBase); err != nil {
				return err
			}
		} else {
			if err := skipProtoField(data, &off, wireType); err != nil {
				return err
			}
		}
	}
	return nil
}

// MatchGeoIP tests whether ip belongs to country code (e.g. "CN", "PRIVATE", "LAN").
func (g *GeoDB) MatchGeoIP(code string, ip netip.Addr) bool {
	if g == nil || !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	cc := strings.ToUpper(strings.TrimSpace(code))
	if cc == "PRIVATE" || cc == "LAN" {
		return g.privateIP.Contains(ip)
	}
	if set, ok := g.geoIP[cc]; ok && set.Contains(ip) {
		return true
	}
	if g.mmdb != nil {
		return g.mmdb.MatchCountryISO(ip, cc)
	}
	return false
}

// MatchGeoSite tests whether domain belongs to a GeoSite category (supports
// optional "@attr" suffix and "!" prefix negation).
func (g *GeoDB) MatchGeoSite(expr, domain string) bool {
	if g == nil || domain == "" {
		return false
	}
	cat := strings.ToLower(strings.TrimSpace(expr))
	neg := false
	if strings.HasPrefix(cat, "!") {
		neg = true
		cat = cat[1:]
	}
	dm := g.geoSite[cat]
	matched := dm != nil && dm.Match(domain)
	if neg {
		return !matched
	}
	return matched
}

// --- Minimal Protobuf Wire Decoder for V2Ray/MetaCubeX geoip.dat & geosite.dat ---

func readVarint(b []byte, off *int) (uint64, error) {
	v, n := binary.Uvarint(b[*off:])
	if n <= 0 {
		return 0, errors.New("malformed protobuf varint")
	}
	*off += n
	return v, nil
}

func readProtoTag(b []byte, off *int) (uint64, uint64, error) {
	tag, err := readVarint(b, off)
	if err != nil {
		return 0, 0, err
	}
	return tag >> 3, tag & 0x7, nil
}

func readProtoBytes(b []byte, off *int) ([]byte, error) {
	n, err := readVarint(b, off)
	if err != nil {
		return nil, err
	}
	if n > uint64(len(b)-*off) {
		return nil, errors.New("protobuf length out of bounds")
	}
	res := b[*off : *off+int(n)]
	*off += int(n)
	return res, nil
}

func skipProtoField(b []byte, off *int, wireType uint64) error {
	switch wireType {
	case 0:
		_, err := readVarint(b, off)
		return err
	case 1:
		if len(b)-*off < 8 {
			return errors.New("truncated fixed64")
		}
		*off += 8
		return nil
	case 2:
		_, err := readProtoBytes(b, off)
		return err
	case 5:
		if len(b)-*off < 4 {
			return errors.New("truncated fixed32")
		}
		*off += 4
		return nil
	default:
		return fmt.Errorf("unsupported protobuf wire type %d", wireType)
	}
}

func peekProtoStringField1(b []byte) (string, bool) {
	off := 0
	for off < len(b) {
		fn, wt, err := readProtoTag(b, &off)
		if err != nil {
			return "", false
		}
		if fn == 1 && wt == 2 {
			raw, err := readProtoBytes(b, &off)
			if err != nil {
				return "", false
			}
			return strings.TrimSpace(string(raw)), true
		}
		if err := skipProtoField(b, &off, wt); err != nil {
			return "", false
		}
	}
	return "", false
}

func parseGeoIPEntry(b []byte, want map[string]struct{}) (string, *CIDRSet, error) {
	if want != nil {
		rawCC, ok := peekProtoStringField1(b)
		if !ok {
			return "", nil, nil
		}
		if _, needed := want[strings.ToUpper(rawCC)]; !needed {
			return "", nil, nil
		}
	}
	off := 0
	var cc string
	set := &CIDRSet{}
	for off < len(b) {
		fn, wt, err := readProtoTag(b, &off)
		if err != nil {
			return "", nil, err
		}
		switch {
		case fn == 1 && wt == 2:
			raw, err := readProtoBytes(b, &off)
			if err != nil {
				return "", nil, err
			}
			cc = strings.ToUpper(strings.TrimSpace(string(raw)))
		case fn == 2 && wt == 2:
			cb, err := readProtoBytes(b, &off)
			if err != nil {
				return "", nil, err
			}
			if pfx, ok := parseGeoIPCIDR(cb); ok {
				set.AddPrefix(pfx)
			}
		default:
			if err := skipProtoField(b, &off, wt); err != nil {
				return "", nil, err
			}
		}
	}
	return cc, set, nil
}

func parseGeoIPCIDR(b []byte) (netip.Prefix, bool) {
	off := 0
	var ipBytes []byte
	var pfxLen uint32
	for off < len(b) {
		fn, wt, err := readProtoTag(b, &off)
		if err != nil {
			return netip.Prefix{}, false
		}
		switch {
		case fn == 1 && wt == 2:
			ipBytes, err = readProtoBytes(b, &off)
			if err != nil {
				return netip.Prefix{}, false
			}
		case fn == 2 && wt == 0:
			v, err := readVarint(b, &off)
			if err != nil {
				return netip.Prefix{}, false
			}
			pfxLen = uint32(v)
		default:
			if err := skipProtoField(b, &off, wt); err != nil {
				return netip.Prefix{}, false
			}
		}
	}
	addr, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	if int(pfxLen) > addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, int(pfxLen)).Masked(), true
}

func (g *GeoDB) parseGeoSiteEntry(b []byte, want, wantBase map[string]struct{}) error {
	rawCode, ok := peekProtoStringField1(b)
	if !ok || rawCode == "" {
		return nil
	}
	code := strings.ToLower(rawCode)
	if wantBase != nil {
		if _, needed := wantBase[code]; !needed {
			return nil
		}
	}
	wantPlain := want == nil
	if !wantPlain {
		_, wantPlain = want[code]
	}

	addTo := func(key string, typ uint64, val string) {
		dm := g.geoSite[key]
		if dm == nil {
			dm = NewDomainMatcher()
			g.geoSite[key] = dm
		}
		switch typ {
		case 0: // Plain (keyword)
			dm.AddKeyword(val)
		case 1: // Regex
			_ = dm.AddRegex(val)
		case 2: // Domain (suffix)
			dm.AddSuffix(val)
		case 3: // Full
			dm.AddFull(val)
		}
	}

	off := 0
	var attrsBuf [4]string
	for off < len(b) {
		fn, wt, err := readProtoTag(b, &off)
		if err != nil {
			return err
		}
		if fn == 2 && wt == 2 {
			db, err := readProtoBytes(b, &off)
			if err != nil {
				return err
			}
			var typ uint64
			var val string
			attrs := attrsBuf[:0]
			doff := 0
			for doff < len(db) {
				dfn, dwt, err := readProtoTag(db, &doff)
				if err != nil {
					return err
				}
				switch {
				case dfn == 1 && dwt == 0:
					typ, err = readVarint(db, &doff)
				case dfn == 2 && dwt == 2:
					vb, err2 := readProtoBytes(db, &doff)
					err = err2
					val = string(vb)
				case dfn == 3 && dwt == 2:
					ab, err2 := readProtoBytes(db, &doff)
					err = err2
					if err == nil {
						aoff := 0
						for aoff < len(ab) {
							afn, awt, aerr := readProtoTag(ab, &aoff)
							if aerr != nil {
								break
							}
							if afn == 1 && awt == 2 {
								if kb, kerr := readProtoBytes(ab, &aoff); kerr == nil {
									attrs = append(attrs, strings.ToLower(string(kb)))
								}
							} else {
								_ = skipProtoField(ab, &aoff, awt)
							}
						}
					}
				default:
					err = skipProtoField(db, &doff, dwt)
				}
				if err != nil {
					return err
				}
			}
			if val == "" {
				continue
			}
			if wantPlain {
				addTo(code, typ, val)
			}
			for _, attr := range attrs {
				if attr == "" {
					continue
				}
				akey := code + "@" + attr
				if want != nil {
					if _, ok := want[akey]; !ok {
						continue
					}
				}
				addTo(akey, typ, val)
			}
		} else {
			if err := skipProtoField(b, &off, wt); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- Pure-Go MaxMind MMDB Reader (Country.mmdb / GeoLite2-Country.mmdb) ---

var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

type mmdbReader struct {
	data       []byte
	unmap      func()
	nodeCount  uint
	recordSize uint // 24, 28, or 32 bits
	ipVersion  uint // 4 or 6
	treeSize   uint
	dataStart  uint
	ipv4Start  uint
}

func (r *mmdbReader) Close() {
	if r != nil && r.unmap != nil {
		r.unmap()
		r.unmap = nil
		r.data = nil
	}
}

func parseMMDB(data []byte) (*mmdbReader, error) {
	idx := bytes.LastIndex(data, mmdbMetadataMarker)
	if idx < 0 {
		return nil, errors.New("mmdb metadata marker not found")
	}
	metaOff := uint(idx + len(mmdbMetadataMarker))
	r := &mmdbReader{data: data, dataStart: metaOff}
	val, _, err := r.decodeValue(metaOff, 0)
	if err != nil {
		return nil, fmt.Errorf("decode mmdb metadata: %w", err)
	}
	meta, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("mmdb metadata is not a map")
	}
	nc, _ := asUint(meta["node_count"])
	rs, _ := asUint(meta["record_size"])
	iv, _ := asUint(meta["ip_version"])
	if nc == 0 || (rs != 24 && rs != 28 && rs != 32) || (iv != 4 && iv != 6) {
		return nil, fmt.Errorf("unsupported mmdb header node_count=%d record_size=%d ip_version=%d", nc, rs, iv)
	}
	nodeByteSize := (rs * 2) / 8
	treeSize := nc * nodeByteSize
	if treeSize+16 > uint(idx) {
		return nil, errors.New("mmdb search tree exceeds file size")
	}
	r.nodeCount = nc
	r.recordSize = rs
	r.ipVersion = iv
	r.treeSize = treeSize
	r.dataStart = treeSize + 16
	if iv == 6 {
		node := uint(0)
		for i := 0; i < 96 && node < r.nodeCount; i++ {
			node = r.readNode(node, 0)
		}
		r.ipv4Start = node
	}
	return r, nil
}

func (r *mmdbReader) readNode(node, bit uint) uint {
	nodeBytes := (r.recordSize * 2) / 8
	base := node * nodeBytes
	switch r.recordSize {
	case 24:
		if bit == 0 {
			return uint(r.data[base])<<16 | uint(r.data[base+1])<<8 | uint(r.data[base+2])
		}
		return uint(r.data[base+3])<<16 | uint(r.data[base+4])<<8 | uint(r.data[base+5])
	case 28:
		mid := r.data[base+3]
		if bit == 0 {
			return uint(mid>>4)<<24 | uint(r.data[base])<<16 | uint(r.data[base+1])<<8 | uint(r.data[base+2])
		}
		return uint(mid&0x0f)<<24 | uint(r.data[base+4])<<16 | uint(r.data[base+5])<<8 | uint(r.data[base+6])
	case 32:
		if bit == 0 {
			return uint(binary.BigEndian.Uint32(r.data[base : base+4]))
		}
		return uint(binary.BigEndian.Uint32(r.data[base+4 : base+8]))
	default:
		return r.nodeCount
	}
}

func (r *mmdbReader) lookupDataOff(ip netip.Addr) (uint, bool) {
	ip = ip.Unmap()
	if !ip.IsValid() || len(r.data) == 0 {
		return 0, false
	}
	var a4 [4]byte
	var a16 [16]byte
	var bytesIP []byte
	var node uint
	if ip.Is4() {
		a4 = ip.As4()
		bytesIP = a4[:]
		if r.ipVersion == 6 {
			node = r.ipv4Start
		}
	} else {
		if r.ipVersion == 4 {
			return 0, false
		}
		a16 = ip.As16()
		bytesIP = a16[:]
	}
	for i := 0; i < len(bytesIP)*8 && node < r.nodeCount; i++ {
		b := (bytesIP[i>>3] >> (7 - uint(i&7))) & 1
		node = r.readNode(node, uint(b))
	}
	if node <= r.nodeCount {
		return 0, false
	}
	return (node - r.nodeCount) - 16 + r.dataStart, true
}

// MatchCountryISO checks if ip resolves to uppercase ISO code cc with zero allocations.
func (r *mmdbReader) MatchCountryISO(ip netip.Addr, cc string) bool {
	dataOff, ok := r.lookupDataOff(ip)
	if !ok {
		return false
	}
	raw := r.lookupISOBytes(dataOff, 0)
	if len(raw) == 0 || len(raw) != len(cc) {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c != cc[i] {
			return false
		}
	}
	return true
}

func (r *mmdbReader) LookupCountryISO(ip netip.Addr) string {
	dataOff, ok := r.lookupDataOff(ip)
	if !ok {
		return ""
	}
	raw := r.lookupISOBytes(dataOff, 0)
	if len(raw) == 0 {
		return ""
	}
	return strings.ToUpper(string(raw))
}

// decodeHeader decodes one MMDB field header without allocating, resolving pointers optionally.
func (r *mmdbReader) decodeHeader(off uint) (typ byte, size uint, next uint, isPtr bool, ptrTarget uint, ok bool) {
	if off >= uint(len(r.data)) {
		return 0, 0, off, false, 0, false
	}
	ctrl := r.data[off]
	off++
	typ = ctrl >> 5
	if typ == 1 {
		ptrSize := (ctrl >> 3) & 0x3
		v := uint(ctrl & 0x7)
		var ptr uint
		switch ptrSize {
		case 0:
			if off >= uint(len(r.data)) {
				return 0, 0, off, false, 0, false
			}
			ptr = (v << 8) | uint(r.data[off])
			off++
		case 1:
			if off+1 >= uint(len(r.data)) {
				return 0, 0, off, false, 0, false
			}
			ptr = ((v << 16) | uint(r.data[off])<<8 | uint(r.data[off+1])) + 2048
			off += 2
		case 2:
			if off+2 >= uint(len(r.data)) {
				return 0, 0, off, false, 0, false
			}
			ptr = ((v << 24) | uint(r.data[off])<<16 | uint(r.data[off+1])<<8 | uint(r.data[off+2])) + 526336
			off += 3
		case 3:
			if off+3 >= uint(len(r.data)) {
				return 0, 0, off, false, 0, false
			}
			ptr = uint(binary.BigEndian.Uint32(r.data[off : off+4]))
			off += 4
		}
		return 1, 0, off, true, r.dataStart + ptr, true
	}
	if typ == 0 {
		if off >= uint(len(r.data)) {
			return 0, 0, off, false, 0, false
		}
		typ = r.data[off] + 7
		off++
	}
	size = uint(ctrl & 0x1f)
	switch size {
	case 29:
		if off >= uint(len(r.data)) {
			return 0, 0, off, false, 0, false
		}
		size = 29 + uint(r.data[off])
		off++
	case 30:
		if off+1 >= uint(len(r.data)) {
			return 0, 0, off, false, 0, false
		}
		size = 285 + uint(binary.BigEndian.Uint16(r.data[off:off+2]))
		off += 2
	case 31:
		if off+2 >= uint(len(r.data)) {
			return 0, 0, off, false, 0, false
		}
		size = 65821 + (uint(r.data[off])<<16 | uint(r.data[off+1])<<8 | uint(r.data[off+2]))
		off += 3
	}
	return typ, size, off, false, 0, true
}

func (r *mmdbReader) decodeStringBytes(off uint, depth int) ([]byte, uint, bool) {
	if depth > 8 {
		return nil, off, false
	}
	typ, size, next, isPtr, target, ok := r.decodeHeader(off)
	if !ok {
		return nil, off, false
	}
	if isPtr {
		b, _, ok2 := r.decodeStringBytes(target, depth+1)
		return b, next, ok2
	}
	if typ != 2 || next+size > uint(len(r.data)) {
		return nil, next, false
	}
	return r.data[next : next+size], next + size, true
}

func (r *mmdbReader) skipValue(off uint, depth int) (uint, bool) {
	if depth > 16 {
		return off, false
	}
	typ, size, next, isPtr, _, ok := r.decodeHeader(off)
	if !ok {
		return off, false
	}
	if isPtr {
		return next, true
	}
	switch typ {
	case 7: // Map
		cur := next
		for i := uint(0); i < size; i++ {
			cur, ok = r.skipValue(cur, depth+1)
			if !ok {
				return cur, false
			}
			cur, ok = r.skipValue(cur, depth+1)
			if !ok {
				return cur, false
			}
		}
		return cur, true
	case 11: // Array
		cur := next
		for i := uint(0); i < size; i++ {
			cur, ok = r.skipValue(cur, depth+1)
			if !ok {
				return cur, false
			}
		}
		return cur, true
	case 14: // Boolean (value encoded in size)
		return next, true
	default:
		if next+size > uint(len(r.data)) {
			return next, false
		}
		return next + size, true
	}
}

// extractMapISOBytes walks a single-level MMDB map to find key "iso_code" without allocating.
func (r *mmdbReader) extractMapISOBytes(off uint, depth int) []byte {
	if depth > 8 {
		return nil
	}
	typ, size, cur, isPtr, target, ok := r.decodeHeader(off)
	if !ok {
		return nil
	}
	if isPtr {
		return r.extractMapISOBytes(target, depth+1)
	}
	if typ != 7 {
		return nil
	}
	for i := uint(0); i < size; i++ {
		k, valOff, ok := r.decodeStringBytes(cur, depth+1)
		if !ok {
			return nil
		}
		if string(k) == "iso_code" {
			iso, _, ok := r.decodeStringBytes(valOff, depth+1)
			if ok {
				return iso
			}
			return nil
		}
		cur, ok = r.skipValue(valOff, depth+1)
		if !ok {
			return nil
		}
	}
	return nil
}

// lookupISOBytes extracts country.iso_code -> registered_country.iso_code -> iso_code
// directly from the MMDB byte slice with zero heap allocations.
func (r *mmdbReader) lookupISOBytes(off uint, depth int) []byte {
	if depth > 8 {
		return nil
	}
	typ, size, cur, isPtr, target, ok := r.decodeHeader(off)
	if !ok {
		return nil
	}
	if isPtr {
		return r.lookupISOBytes(target, depth+1)
	}
	if typ != 7 {
		return nil
	}
	var regISO, directISO []byte
	for i := uint(0); i < size; i++ {
		k, valOff, ok := r.decodeStringBytes(cur, depth+1)
		if !ok {
			return nil
		}
		switch string(k) {
		case "country":
			if iso := r.extractMapISOBytes(valOff, depth+1); len(iso) > 0 {
				return iso
			}
		case "registered_country":
			if len(regISO) == 0 {
				regISO = r.extractMapISOBytes(valOff, depth+1)
			}
		case "iso_code":
			if len(directISO) == 0 {
				if iso, _, ok2 := r.decodeStringBytes(valOff, depth+1); ok2 {
					directISO = iso
				}
			}
		}
		cur, ok = r.skipValue(valOff, depth+1)
		if !ok {
			break
		}
	}
	if len(regISO) > 0 {
		return regISO
	}
	return directISO
}

func asUint(v any) (uint, bool) {
	switch x := v.(type) {
	case uint64:
		return uint(x), true
	case int64:
		if x >= 0 {
			return uint(x), true
		}
	}
	return 0, false
}

// decodeValue is used only once at startup to parse the tiny MMDB metadata map.
func (r *mmdbReader) decodeValue(off uint, depth int) (any, uint, error) {
	if depth > 16 || off >= uint(len(r.data)) {
		return nil, off, errors.New("mmdb decode out of bounds")
	}
	typ, size, next, isPtr, target, ok := r.decodeHeader(off)
	if !ok {
		return nil, off, errors.New("mmdb truncated header")
	}
	if isPtr {
		val, _, err := r.decodeValue(target, depth+1)
		return val, next, err
	}
	switch typ {
	case 2: // UTF-8 string
		if next+size > uint(len(r.data)) {
			return nil, next, errors.New("mmdb truncated string")
		}
		return string(r.data[next : next+size]), next + size, nil
	case 3, 4, 8, 9, 10, 15:
		if next+size > uint(len(r.data)) {
			return nil, next, errors.New("mmdb truncated scalar")
		}
		if typ == 9 {
			return decodeBigUint(r.data[next : next+size]), next + size, nil
		}
		return r.data[next : next+size], next + size, nil
	case 5, 6:
		if next+size > uint(len(r.data)) {
			return nil, next, errors.New("mmdb truncated uint")
		}
		return decodeBigUint(r.data[next : next+size]), next + size, nil
	case 7: // Map
		m := make(map[string]any, min(size, 64))
		cur := next
		for i := uint(0); i < size; i++ {
			k, nextOff, err := r.decodeValue(cur, depth+1)
			if err != nil {
				return nil, nextOff, err
			}
			v, nextOff2, err := r.decodeValue(nextOff, depth+1)
			if err != nil {
				return nil, nextOff2, err
			}
			cur = nextOff2
			if ks, ok := k.(string); ok {
				m[ks] = v
			}
		}
		return m, cur, nil
	case 11: // Array
		arr := make([]any, 0, min(size, 64))
		cur := next
		for i := uint(0); i < size; i++ {
			v, nextOff, err := r.decodeValue(cur, depth+1)
			if err != nil {
				return nil, nextOff, err
			}
			cur = nextOff
			arr = append(arr, v)
		}
		return arr, cur, nil
	case 14: // Boolean
		return size != 0, next, nil
	default:
		if next+size > uint(len(r.data)) {
			return nil, next, errors.New("mmdb truncated unknown")
		}
		return nil, next + size, nil
	}
}

func decodeBigUint(b []byte) uint64 {
	var out uint64
	for _, x := range b {
		out = (out << 8) | uint64(x)
	}
	return out
}
