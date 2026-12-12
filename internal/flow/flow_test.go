// SPDX-License-Identifier: GPL-3.0-or-later

package flow

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestParseIPMetaTruncatedICMPv4AndICMPv6Quote(t *testing.T) {
	// RFC 792 minimal ICMPv4 Destination Unreachable (Fragmentation Needed) containing
	// 20B outer IPv4 + 8B ICMP header + 20B quoted IPv4 + ONLY 8B of quoted TCP header.
	pkt := make([]byte, 20+8+20+8)
	// Outer IPv4: 198.51.100.1 -> 192.168.1.10 (ICMP)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = ProtoICMPv4
	copy(pkt[12:16], netip.MustParseAddr("198.51.100.1").AsSlice())
	copy(pkt[16:20], netip.MustParseAddr("192.168.1.10").AsSlice())
	// ICMP type=3 (Dest Unreach), code=4 (Frag Needed)
	pkt[20] = 3
	pkt[21] = 4

	// Quoted inner IPv4 packet originally had totalLen=1500, truncated here to 28B!
	q := pkt[28:]
	q[0] = 0x45
	binary.BigEndian.PutUint16(q[2:4], 1500) // larger than quoted slice!
	q[8] = 64
	q[9] = ProtoTCP
	copy(q[12:16], netip.MustParseAddr("192.168.1.10").AsSlice())
	copy(q[16:20], netip.MustParseAddr("203.0.113.5").AsSlice())
	binary.BigEndian.PutUint16(q[20:22], 54321) // quoted src port
	binary.BigEndian.PutUint16(q[22:24], 443)   // quoted dst port

	meta, err := ParseIPMeta(pkt, 1, 0)
	if err != nil {
		t.Fatalf("ParseIPMeta truncated ICMPv4 quote failed: %v", err)
	}
	if !meta.IsICMPError || meta.EmbeddedTuple == nil {
		t.Fatalf("expected IsICMPError=true with EmbeddedTuple, got %+v", meta)
	}
	if meta.EmbeddedTuple.Proto != ProtoTCP || meta.EmbeddedTuple.SrcPort != 54321 || meta.EmbeddedTuple.DstPort != 443 {
		t.Fatalf("unexpected correlated tuple: %+v", meta.EmbeddedTuple)
	}

	// ICMPv6 Packet Too Big (type=2) with truncated inner TCP header (8 bytes).
	v6 := make([]byte, 40+8+40+8)
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], uint16(8+40+8))
	v6[6] = ProtoICMPv6
	v6[7] = 64
	copy(v6[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(v6[24:40], netip.MustParseAddr("2001:db8:1::10").AsSlice())
	v6[40] = 2 // Packet Too Big

	q6 := v6[48:]
	q6[0] = 0x60
	binary.BigEndian.PutUint16(q6[4:6], 1400) // original payload len > truncated slice
	q6[6] = ProtoTCP
	q6[7] = 64
	copy(q6[8:24], netip.MustParseAddr("2001:db8:1::10").AsSlice())
	copy(q6[24:40], netip.MustParseAddr("2606:4700::1111").AsSlice())
	binary.BigEndian.PutUint16(q6[40:42], 51234)
	binary.BigEndian.PutUint16(q6[42:44], 443)

	meta6, err := ParseIPMeta(v6, 1, 0)
	if err != nil {
		t.Fatalf("ParseIPMeta truncated ICMPv6 quote failed: %v", err)
	}
	if !meta6.IsICMPError || meta6.EmbeddedTuple == nil || meta6.EmbeddedTuple.Proto != ProtoTCP || meta6.EmbeddedTuple.SrcPort != 51234 || meta6.EmbeddedTuple.DstPort != 443 {
		t.Fatalf("unexpected correlated IPv6 tuple: %+v", meta6)
	}
}

func TestFlowTableConcurrentBindAndRetireNoRace(t *testing.T) {
	tbl := NewTable(256, true)
	now := time.Unix(1796900000, 0)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 1; i <= 50; i++ {
				fid := uint64(worker*100 + i)
				tup := Tuple{
					NetworkDomain: 1,
					Proto:         ProtoTCP,
					SrcIP:         netip.MustParseAddr("192.168.1.10"),
					DstIP:         netip.MustParseAddr("203.0.113.5"),
					SrcPort:       uint16(10000 + fid),
					DstPort:       443,
				}
				_, _ = tbl.RegisterRemote(fid, Tuple{}, RouteBinding{EgressID: 1, EgressEpoch: 1}, now)
				tbl.BindTuple(fid, tup)
				_, _ = tbl.LookupByTuple(tup)
				tbl.Retire(fid, now)
			}
		}(g)
	}
	wg.Wait()

	if tbl.ActiveCount() != 0 {
		t.Fatalf("expected 0 active flows after retire, got %d", tbl.ActiveCount())
	}
	// Verify no zombie entries remain in tuple index.
	for i := 1; i <= 50; i++ {
		tup := Tuple{
			NetworkDomain: 1,
			Proto:         ProtoTCP,
			SrcIP:         netip.MustParseAddr("192.168.1.10"),
			DstIP:         netip.MustParseAddr("203.0.113.5"),
			SrcPort:       uint16(10000 + i),
			DstPort:       443,
		}
		if _, ok := tbl.LookupByTuple(tup); ok {
			t.Fatalf("zombie tuple entry remained after Retire for %+v", tup)
		}
	}
}
