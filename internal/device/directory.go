// SPDX-License-Identifier: GPL-3.0-or-later

package device

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Entry describes one registered device in the Edge Device Directory.
// IP/MAC/hostname/prefix bindings identify the device; ID is its stable
// identity; Tags are passed to downstream policy evaluation.
type Entry struct {
	ID                string
	Name              string
	MACs              []string
	IPs               []netip.Addr
	Prefixes          []netip.Prefix
	Hostnames         []string
	Tags              []string
	RequireTagRouting bool
}

// ObservedPeer records a live neighbor/DHCP observation for a LAN IP.
type ObservedPeer struct {
	IP        netip.Addr
	MAC       string
	Hostname  string
	Interface string
	Source    string // "arp", "neigh", "dhcp", "manual"
	UpdatedAt time.Time
}

// Resolved is the point-in-time device identity and tag snapshot attached to a new Flow.
type Resolved struct {
	OriginEdgeID      string
	DeviceID          string
	DeviceName        string
	Tags              []string
	TagRevision       uint32
	ObservedIP        netip.Addr
	ObservedMAC       string
	Hostname          string
	RequireTagRouting bool
	Matched           bool
}

// StatusEntry is the API/UI representation of a registered or dynamically observed device.
type StatusEntry struct {
	OriginEdgeID      string   `json:"origin_edge_id"`
	DeviceID          string   `json:"device_id,omitempty"`
	Name              string   `json:"name,omitempty"`
	Tags              []string `json:"tags,omitempty"`
	TagRevision       uint32   `json:"tag_revision"`
	BoundIPs          []string `json:"bound_ips,omitempty"`
	BoundMACs         []string `json:"bound_macs,omitempty"`
	ObservedIPs       []string `json:"observed_ips,omitempty"`
	ObservedMAC       string   `json:"observed_mac,omitempty"`
	Hostname          string   `json:"hostname,omitempty"`
	RequireTagRouting bool     `json:"require_tag_routing,omitempty"`
	Registered        bool     `json:"registered"`
}

type prefixBinding struct {
	prefix netip.Prefix
	entry  *Entry
}

// Snapshot is an immutable, versioned device index swapped atomically on reload.
type Snapshot struct {
	OriginEdgeID string
	Revision     uint32
	entries      []*Entry
	byID         map[string]*Entry
	byIP         map[netip.Addr]*Entry
	byMAC        map[string]*Entry
	byHostname   map[string]*Entry
	prefixes     []prefixBinding // sorted longest prefix first
}

// NormalizeMAC canonicalizes an IEEE 802 MAC address to lowercase colon form.
func NormalizeMAC(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) < 6 {
		return "", false
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}

// NormalizeTag cleans and validates a device tag string.
func NormalizeTag(raw string) string {
	return strings.TrimSpace(raw)
}

// CompileSnapshot compiles entries into an immutable fast-lookup Snapshot.
func CompileSnapshot(originEdgeID string, revision uint32, rawEntries []Entry) *Snapshot {
	if revision == 0 {
		revision = 1
	}
	s := &Snapshot{
		OriginEdgeID: strings.TrimSpace(originEdgeID),
		Revision:     revision,
		entries:      make([]*Entry, 0, len(rawEntries)),
		byID:         make(map[string]*Entry, len(rawEntries)),
		byIP:         make(map[netip.Addr]*Entry),
		byMAC:        make(map[string]*Entry),
		byHostname:   make(map[string]*Entry),
	}
	for _, src := range rawEntries {
		id := strings.TrimSpace(src.ID)
		if id == "" {
			continue
		}
		e := &Entry{
			ID:                id,
			Name:              strings.TrimSpace(src.Name),
			RequireTagRouting: src.RequireTagRouting,
		}
		if e.Name == "" {
			e.Name = id
		}
		seenTag := make(map[string]struct{}, len(src.Tags))
		for _, t := range src.Tags {
			nt := NormalizeTag(t)
			if nt == "" {
				continue
			}
			if _, dup := seenTag[nt]; dup {
				continue
			}
			seenTag[nt] = struct{}{}
			e.Tags = append(e.Tags, nt)
		}
		for _, m := range src.MACs {
			if nm, ok := NormalizeMAC(m); ok {
				e.MACs = append(e.MACs, nm)
				if _, exists := s.byMAC[nm]; !exists {
					s.byMAC[nm] = e
				}
			}
		}
		for _, ip := range src.IPs {
			ip = ip.Unmap()
			if !ip.IsValid() || ip.Zone() != "" {
				continue
			}
			e.IPs = append(e.IPs, ip)
			if _, exists := s.byIP[ip]; !exists {
				s.byIP[ip] = e
			}
		}
		for _, p := range src.Prefixes {
			if !p.IsValid() || p.Addr().Zone() != "" {
				continue
			}
			norm := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
			e.Prefixes = append(e.Prefixes, norm)
			s.prefixes = append(s.prefixes, prefixBinding{prefix: norm, entry: e})
		}
		for _, h := range src.Hostnames {
			nh := strings.ToLower(strings.TrimSpace(h))
			if nh == "" || nh == "*" {
				continue
			}
			e.Hostnames = append(e.Hostnames, nh)
			if _, exists := s.byHostname[nh]; !exists {
				s.byHostname[nh] = e
			}
		}
		s.entries = append(s.entries, e)
		s.byID[id] = e
	}
	sort.SliceStable(s.prefixes, func(i, j int) bool {
		return s.prefixes[i].prefix.Bits() > s.prefixes[j].prefix.Bits()
	})
	return s
}

const maxObservedPeers = 4096

// Directory resolves LAN source IPs to stable DeviceID + Tags by combining the
// configured device bindings with live OS neighbor (ARP/NDP) and DHCP tables.
type Directory struct {
	snap     atomic.Pointer[Snapshot]
	obsCount atomic.Int32

	obsMu          sync.RWMutex
	observed       map[netip.Addr]ObservedPeer
	excludedIfaces map[string]struct{}
	leaseFiles     []string
	arpFile        string
}

func NewDirectory(initial *Snapshot, leaseFiles []string) *Directory {
	if initial == nil {
		initial = CompileSnapshot("", 1, nil)
	}
	if len(leaseFiles) == 0 {
		leaseFiles = []string{"/tmp/dhcp.leases", "/var/lib/misc/dnsmasq.leases"}
	}
	d := &Directory{
		observed:       make(map[netip.Addr]ObservedPeer, 128),
		excludedIfaces: make(map[string]struct{}),
		leaseFiles:     slices.Clone(leaseFiles),
		arpFile:        "/proc/net/arp",
	}
	d.snap.Store(initial)
	return d
}

// Swap atomically installs a new device directory snapshot (existing flows keep
// their captured snapshot; new flows see the new TagRevision and Tags).
func (d *Directory) Swap(next *Snapshot) {
	if next != nil {
		d.snap.Store(next)
	}
}

func (d *Directory) Current() *Snapshot {
	return d.snap.Load()
}

// SetExcludedInterfaces configures non-LAN interfaces (such as WAN uplinks and
// tunnel interfaces) whose ARP/NDP neighbors must be excluded from the LAN device list.
func (d *Directory) SetExcludedInterfaces(ifaces []string) {
	m := make(map[string]struct{}, len(ifaces))
	for _, name := range ifaces {
		name = strings.TrimSpace(name)
		if name != "" {
			m[name] = struct{}{}
		}
	}
	d.obsMu.Lock()
	d.excludedIfaces = m
	for ip, p := range d.observed {
		if p.Interface != "" {
			if _, excl := m[p.Interface]; excl {
				delete(d.observed, ip)
			}
		}
	}
	d.obsCount.Store(int32(len(d.observed)))
	d.obsMu.Unlock()
}

// ObserveNeighbor records or merges a neighbor/DHCP observation for peer.IP.
func (d *Directory) ObserveNeighbor(peer ObservedPeer) {
	p, ok := normalizeObservedPeer(peer)
	if !ok {
		return
	}
	d.obsMu.Lock()
	if p.Interface != "" {
		if _, excl := d.excludedIfaces[p.Interface]; excl {
			d.obsMu.Unlock()
			return
		}
	}
	d.mergeObservedLocked(p)
	d.obsCount.Store(int32(len(d.observed)))
	d.obsMu.Unlock()
}

func normalizeObservedPeer(peer ObservedPeer) (ObservedPeer, bool) {
	ip := peer.IP.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsLoopback() {
		return ObservedPeer{}, false
	}
	peer.IP = ip
	if peer.MAC != "" {
		if nm, ok := NormalizeMAC(peer.MAC); ok {
			peer.MAC = nm
		} else {
			peer.MAC = ""
		}
	}
	peer.Hostname = strings.ToLower(strings.TrimSpace(peer.Hostname))
	if peer.Hostname == "*" {
		peer.Hostname = ""
	}
	if peer.UpdatedAt.IsZero() {
		peer.UpdatedAt = time.Now()
	}
	return peer, true
}

func (d *Directory) mergeObservedLocked(peer ObservedPeer) {
	if cur, ok := d.observed[peer.IP]; ok {
		if peer.MAC == "" {
			peer.MAC = cur.MAC
		}
		if peer.Hostname == "" {
			peer.Hostname = cur.Hostname
		}
		if peer.Interface == "" {
			peer.Interface = cur.Interface
		}
		d.observed[peer.IP] = peer
		return
	}
	if len(d.observed) >= maxObservedPeers {
		// Evict one arbitrary non-manual entry to keep memory strictly bounded.
		for k, v := range d.observed {
			if v.Source != "manual" {
				delete(d.observed, k)
				break
			}
		}
	}
	d.observed[peer.IP] = peer
}

// Resolve identifies the LAN device originating srcIP using:
// 1. Static IP binding, 2. Dynamic neighbor MAC -> MAC binding,
// 3. DHCP hostname -> Hostname binding, 4. Longest-prefix subnet binding.
func (d *Directory) Resolve(srcIP netip.Addr) Resolved {
	ip := srcIP.Unmap()
	snap := d.snap.Load()
	if snap == nil {
		return Resolved{ObservedIP: ip}
	}
	res := Resolved{
		OriginEdgeID: snap.OriginEdgeID,
		TagRevision:  snap.Revision,
		ObservedIP:   ip,
	}
	if !ip.IsValid() || ip.Zone() != "" {
		return res
	}

	var obs ObservedPeer
	var hasObs bool
	if d.obsCount.Load() > 0 {
		d.obsMu.RLock()
		obs, hasObs = d.observed[ip]
		d.obsMu.RUnlock()
		if hasObs {
			res.ObservedMAC = obs.MAC
			res.Hostname = obs.Hostname
		}
	}

	var matched *Entry
	if e, ok := snap.byIP[ip]; ok {
		matched = e
	}
	if matched == nil && hasObs && obs.MAC != "" {
		if e, ok := snap.byMAC[obs.MAC]; ok {
			matched = e
		}
	}
	if matched == nil && hasObs && obs.Hostname != "" {
		if e, ok := snap.byHostname[obs.Hostname]; ok {
			matched = e
		}
	}
	if matched == nil {
		for _, pb := range snap.prefixes {
			if pb.prefix.Contains(ip) {
				matched = pb.entry
				break
			}
		}
	}
	if matched != nil {
		res.DeviceID = matched.ID
		res.DeviceName = matched.Name
		// Snapshot entries are immutable; share Tags slice without per-flow allocation.
		res.Tags = matched.Tags
		res.RequireTagRouting = matched.RequireTagRouting
		res.Matched = true
	}
	return res
}

// Status returns a merged, sorted snapshot of all registered devices (with live
// observed IPs/MACs) plus active unregistered neighbors seen on the LAN.
func (d *Directory) Status() []StatusEntry {
	snap := d.snap.Load()
	if snap == nil {
		return nil
	}
	d.obsMu.RLock()
	obsCopy := make([]ObservedPeer, 0, len(d.observed))
	for _, o := range d.observed {
		obsCopy = append(obsCopy, o)
	}
	d.obsMu.RUnlock()

	outByID := make(map[string]*StatusEntry, len(snap.entries))
	out := make([]StatusEntry, 0, len(snap.entries)+len(obsCopy))
	for _, e := range snap.entries {
		st := StatusEntry{
			OriginEdgeID:      snap.OriginEdgeID,
			DeviceID:          e.ID,
			Name:              e.Name,
			Tags:              slices.Clone(e.Tags),
			TagRevision:       snap.Revision,
			BoundMACs:         slices.Clone(e.MACs),
			RequireTagRouting: e.RequireTagRouting,
			Registered:        true,
		}
		for _, ip := range e.IPs {
			st.BoundIPs = append(st.BoundIPs, ip.String())
		}
		out = append(out, st)
		outByID[e.ID] = &out[len(out)-1]
	}

	var unregistered []StatusEntry
	unregByMAC := make(map[string]int, 32)
	for _, o := range obsCopy {
		r := d.Resolve(o.IP)
		if r.Matched {
			if st, ok := outByID[r.DeviceID]; ok {
				ipStr := o.IP.String()
				if !slices.Contains(st.ObservedIPs, ipStr) {
					st.ObservedIPs = append(st.ObservedIPs, ipStr)
				}
				if st.ObservedMAC == "" && o.MAC != "" {
					st.ObservedMAC = o.MAC
				}
				if st.Hostname == "" && o.Hostname != "" {
					st.Hostname = o.Hostname
				}
			}
			continue
		}
		ipStr := o.IP.String()
		if o.MAC != "" {
			if idx, exists := unregByMAC[o.MAC]; exists {
				entry := &unregistered[idx]
				if !slices.Contains(entry.ObservedIPs, ipStr) {
					entry.ObservedIPs = append(entry.ObservedIPs, ipStr)
				}
				if entry.Hostname == "" && o.Hostname != "" {
					entry.Hostname = o.Hostname
					entry.Name = o.Hostname
				} else if entry.Hostname == "" && o.IP.Is4() && strings.Contains(entry.Name, ":") {
					entry.Name = ipStr
				}
				continue
			}
		}
		name := o.Hostname
		if name == "" {
			name = ipStr
		}
		if o.MAC != "" {
			unregByMAC[o.MAC] = len(unregistered)
		}
		unregistered = append(unregistered, StatusEntry{
			OriginEdgeID: snap.OriginEdgeID,
			Name:         name,
			TagRevision:  snap.Revision,
			ObservedIPs:  []string{ipStr},
			ObservedMAC:  o.MAC,
			Hostname:     o.Hostname,
			Registered:   false,
		})
	}
	for i := range unregistered {
		sortObservedIPs(unregistered[i].ObservedIPs)
	}
	sort.Slice(unregistered, func(i, j int) bool {
		return unregistered[i].Name < unregistered[j].Name
	})
	for i := range out {
		sortObservedIPs(out[i].ObservedIPs)
	}
	return append(out, unregistered...)
}

func sortObservedIPs(ips []string) {
	sort.Slice(ips, func(i, j int) bool {
		iV6 := strings.Contains(ips[i], ":")
		jV6 := strings.Contains(ips[j], ":")
		if iV6 != jV6 {
			return !iV6 // IPv4 first for cleaner display
		}
		return ips[i] < ips[j]
	})
}

// Refresh scans local ARP, DHCP lease files, and Linux neighbor table (when on Linux).
func (d *Directory) Refresh(ctx context.Context) {
	now := time.Now()
	var peers []ObservedPeer

	if f, err := os.Open(d.arpFile); err == nil {
		peers = append(peers, ParseProcARP(f, now)...)
		_ = f.Close()
	}
	for _, path := range d.leaseFiles {
		if f, err := os.Open(path); err == nil {
			peers = append(peers, ParseDHCPLeases(f, now)...)
			_ = f.Close()
		}
	}
	if runtime.GOOS == "linux" {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, err := exec.CommandContext(cctx, "ip", "neigh", "show").Output()
		cancel()
		if err == nil && len(out) > 0 {
			peers = append(peers, ParseIPNeighOutput(bytes.NewReader(out), now)...)
		}
	}
	// Batch all neighbor merges and stale evictions under a single lock acquisition.
	d.obsMu.Lock()
	for _, p := range peers {
		if p.Interface != "" {
			if _, excl := d.excludedIfaces[p.Interface]; excl {
				continue
			}
		}
		if np, ok := normalizeObservedPeer(p); ok {
			d.mergeObservedLocked(np)
		}
	}
	for ip, p := range d.observed {
		if p.Source != "manual" && now.Sub(p.UpdatedAt) > 30*time.Minute {
			delete(d.observed, ip)
		}
	}
	d.obsCount.Store(int32(len(d.observed)))
	d.obsMu.Unlock()
}

// ParseProcARP parses Linux /proc/net/arp entries.
func ParseProcARP(r io.Reader, now time.Time) []ObservedPeer {
	var out []ObservedPeer
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			if strings.HasPrefix(line, "IP address") {
				continue
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if fields[2] == "0x0" {
			continue // incomplete ARP entry
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil || ip.Zone() != "" {
			continue
		}
		mac, ok := NormalizeMAC(fields[3])
		if !ok {
			continue
		}
		out = append(out, ObservedPeer{
			IP:        ip.Unmap(),
			MAC:       mac,
			Interface: fields[5],
			Source:    "arp",
			UpdatedAt: now,
		})
	}
	return out
}

// ParseDHCPLeases parses dnsmasq / OpenWrt /tmp/dhcp.leases lines:
// `<expiry> <mac> <ip> <hostname> <client-id>`
func ParseDHCPLeases(r io.Reader, now time.Time) []ObservedPeer {
	var out []ObservedPeer
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		mac, ok := NormalizeMAC(fields[1])
		if !ok {
			continue
		}
		ip, err := netip.ParseAddr(fields[2])
		if err != nil || ip.Zone() != "" {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(fields[3]))
		if host == "*" {
			host = ""
		}
		out = append(out, ObservedPeer{
			IP:        ip.Unmap(),
			MAC:       mac,
			Hostname:  host,
			Source:    "dhcp",
			UpdatedAt: now,
		})
	}
	return out
}

// ParseIPNeighOutput parses `ip neigh show` (both IPv4 and IPv6) output.
func ParseIPNeighOutput(r io.Reader, now time.Time) []ObservedPeer {
	var out []ObservedPeer
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		state := strings.ToUpper(fields[len(fields)-1])
		if state == "FAILED" || state == "INCOMPLETE" {
			continue
		}
		ip, err := netip.ParseAddr(fields[0])
		if err != nil || ip.Zone() != "" {
			continue
		}
		var iface, mac string
		for i := 1; i+1 < len(fields); i++ {
			switch fields[i] {
			case "dev":
				iface = fields[i+1]
			case "lladdr":
				if nm, ok := NormalizeMAC(fields[i+1]); ok {
					mac = nm
				}
			}
		}
		if mac == "" {
			continue
		}
		out = append(out, ObservedPeer{
			IP:        ip.Unmap(),
			MAC:       mac,
			Interface: iface,
			Source:    "neigh",
			UpdatedAt: now,
		})
	}
	return out
}
