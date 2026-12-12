// SPDX-License-Identifier: GPL-3.0-or-later

package device

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDirectoryResolveByIPMACHostnameAndPrefix(t *testing.T) {
	now := time.Unix(1796900000, 0)
	snap := CompileSnapshot("home-router", 3, []Entry{
		{
			ID:                "device-001",
			Name:              "Sherry-Mac",
			MACs:              []string{"AA:BB:CC:DD:EE:01"},
			Tags:              []string{"personal", "smart-route", "personal"},
			RequireTagRouting: true,
		},
		{
			ID:        "device-002",
			Name:      "Test-Box",
			Hostnames: []string{"test-box"},
			Tags:      []string{"hk-only"},
		},
		{
			ID:       "device-003",
			Name:     "Lab-Subnet",
			Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")},
			Tags:     []string{"lab"},
		},
		{
			ID:       "device-004",
			Name:     "Lab-Host-Override",
			Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.50.10/32")},
			Tags:     []string{"lab-vip"},
		},
	})
	dir := NewDirectory(snap, nil)

	// Simulate DHCP lease + ARP + ip neigh observations.
	arpText := `IP address       HW type     Flags       HW address            Mask     Device
192.168.10.20    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan
192.168.10.99    0x1         0x0         00:00:00:00:00:00     *        br-lan
`
	for _, p := range ParseProcARP(strings.NewReader(arpText), now) {
		dir.ObserveNeighbor(p)
	}
	dhcpText := `1796999999 aa:bb:cc:dd:ee:02 192.168.10.30 Test-Box 01:aa:bb:cc:dd:ee:02
1796999999 aa:bb:cc:dd:ee:03 192.168.10.40 * *
`
	for _, p := range ParseDHCPLeases(strings.NewReader(dhcpText), now) {
		dir.ObserveNeighbor(p)
	}
	neighText := `2001:db8:10::20 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE
2001:db8:10::99 dev br-lan FAILED
`
	for _, p := range ParseIPNeighOutput(strings.NewReader(neighText), now) {
		dir.ObserveNeighbor(p)
	}

	// 1. MAC match works on BOTH IPv4 (ARP) and IPv6 (ip neigh) and survives IP changes!
	rMacV4 := dir.Resolve(netip.MustParseAddr("192.168.10.20"))
	if !rMacV4.Matched || rMacV4.OriginEdgeID != "home-router" || rMacV4.DeviceID != "device-001" ||
		rMacV4.DeviceName != "Sherry-Mac" || !rMacV4.RequireTagRouting || rMacV4.TagRevision != 3 ||
		!slices.Equal(rMacV4.Tags, []string{"personal", "smart-route"}) {
		t.Fatalf("unexpected MAC IPv4 resolve: %+v", rMacV4)
	}
	rMacV6 := dir.Resolve(netip.MustParseAddr("2001:db8:10::20"))
	if !rMacV6.Matched || rMacV6.DeviceID != "device-001" || !slices.Equal(rMacV6.Tags, []string{"personal", "smart-route"}) {
		t.Fatalf("unexpected MAC IPv6 resolve: %+v", rMacV6)
	}

	// 2. Hostname match via DHCP lease.
	rHost := dir.Resolve(netip.MustParseAddr("192.168.10.30"))
	if !rHost.Matched || rHost.DeviceID != "device-002" || !slices.Equal(rHost.Tags, []string{"hk-only"}) {
		t.Fatalf("unexpected DHCP hostname resolve: %+v", rHost)
	}

	// 3. Longest-prefix match selects /32 over /24.
	rPfx := dir.Resolve(netip.MustParseAddr("192.168.50.10"))
	if !rPfx.Matched || rPfx.DeviceID != "device-004" {
		t.Fatalf("expected /32 longest prefix match device-004, got %+v", rPfx)
	}
	rPfx2 := dir.Resolve(netip.MustParseAddr("192.168.50.11"))
	if !rPfx2.Matched || rPfx2.DeviceID != "device-003" {
		t.Fatalf("expected /24 prefix match device-003, got %+v", rPfx2)
	}

	// 4. Unregistered LAN device retains OriginEdgeID and observed MAC without tags.
	rUnreg := dir.Resolve(netip.MustParseAddr("192.168.10.40"))
	if rUnreg.Matched || rUnreg.OriginEdgeID != "home-router" || rUnreg.ObservedMAC != "aa:bb:cc:dd:ee:03" || len(rUnreg.Tags) != 0 {
		t.Fatalf("unexpected unregistered resolve: %+v", rUnreg)
	}

	// 5. Status() merges observed IPs onto registered devices and lists unregistered peers.
	st := dir.Status()
	foundMac := false
	foundUnreg := false
	for _, s := range st {
		if s.DeviceID == "device-001" && s.Registered && len(s.ObservedIPs) == 2 {
			foundMac = true
		}
		if !s.Registered && s.ObservedMAC == "aa:bb:cc:dd:ee:03" {
			foundUnreg = true
		}
	}
	if !foundMac || !foundUnreg {
		t.Fatalf("Status() merge unexpected: %+v", st)
	}

	// 6. Atomic Swap updates Revision & Tags for subsequent Resolve calls.
	snap2 := CompileSnapshot("home-router", 4, []Entry{
		{ID: "device-001", Name: "Sherry-Mac", MACs: []string{"aa:bb:cc:dd:ee:01"}, Tags: []string{"hk-only"}},
	})
	dir.Swap(snap2)
	rAfter := dir.Resolve(netip.MustParseAddr("192.168.10.20"))
	if rAfter.TagRevision != 4 || !slices.Equal(rAfter.Tags, []string{"hk-only"}) {
		t.Fatalf("Swap did not update device tags/revision: %+v", rAfter)
	}
}

func TestDirectoryExcludesWANAndMergesUnregisteredByMAC(t *testing.T) {
	now := time.Unix(1796900000, 0)
	dir := NewDirectory(CompileSnapshot("edge-home", 1, nil), nil)
	dir.SetExcludedInterfaces([]string{"phy1-sta0", "nexora0"})

	// WAN neighbor and link-local IPv6 must be ignored.
	dir.ObserveNeighbor(ObservedPeer{IP: netip.MustParseAddr("10.23.180.1"), MAC: "f0:33:e5:b5:26:6e", Interface: "phy1-sta0", Source: "arp", UpdatedAt: now})
	dir.ObserveNeighbor(ObservedPeer{IP: netip.MustParseAddr("fe80::1234"), MAC: "2e:5f:c6:22:c6:8a", Interface: "br-lan", Source: "neigh", UpdatedAt: now})

	// Same LAN device observed with IPv4 DHCP + two privacy ULA IPv6 addresses.
	dir.ObserveNeighbor(ObservedPeer{IP: netip.MustParseAddr("192.168.1.249"), MAC: "2e:5f:c6:22:c6:8a", Hostname: "oneplus-13s", Interface: "br-lan", Source: "dhcp", UpdatedAt: now})
	dir.ObserveNeighbor(ObservedPeer{IP: netip.MustParseAddr("fd40::1"), MAC: "2e:5f:c6:22:c6:8a", Interface: "br-lan", Source: "neigh", UpdatedAt: now})
	dir.ObserveNeighbor(ObservedPeer{IP: netip.MustParseAddr("fd40::2"), MAC: "2e:5f:c6:22:c6:8a", Interface: "br-lan", Source: "neigh", UpdatedAt: now})

	st := dir.Status()
	if len(st) != 1 {
		t.Fatalf("expected exactly 1 merged LAN device, got %d: %+v", len(st), st)
	}
	if st[0].Name != "oneplus-13s" || st[0].ObservedMAC != "2e:5f:c6:22:c6:8a" {
		t.Fatalf("unexpected merged device metadata: %+v", st[0])
	}
	if !slices.Equal(st[0].ObservedIPs, []string{"192.168.1.249", "fd40::1", "fd40::2"}) {
		t.Fatalf("expected IPv4-first merged IPs, got %+v", st[0].ObservedIPs)
	}
}
