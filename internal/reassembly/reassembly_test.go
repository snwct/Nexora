// SPDX-License-Identifier: GPL-3.0-or-later

package reassembly

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

func TestReassemblySplitMergeAndConflictRejection(t *testing.T) {
	now := time.Unix(1796900000, 0)
	orig := bytes.Repeat([]byte{0xab, 0xcd}, 700) // 1400B packet

	parts, offsets, err := SplitPacket(orig, 600)
	if err != nil || len(parts) != 3 {
		t.Fatalf("SplitPacket failed: n=%d err=%v", len(parts), err)
	}

	a := NewAssembler(1024*1024, 150*time.Millisecond)
	// Deliver out of order: part 2, part 0, duplicate part 0, then part 1.
	for _, idx := range []int{2, 0, 0, 1} {
		pkt, done, err := a.Push(1, protocol.DirectionUplink, protocol.IPFragment{
			FlowID:           1,
			FlowPacketNumber: 7,
			TotalLength:      uint16(len(orig)),
			FragOffset:       offsets[idx],
			Class:            protocol.ClassBulk,
			Payload:          parts[idx],
		}, now)
		if err != nil {
			t.Fatalf("Push idx=%d failed: %v", idx, err)
		}
		if idx == 1 {
			if !done || !bytes.Equal(pkt, orig) {
				t.Fatalf("reassembled packet mismatch")
			}
		} else if done {
			t.Fatalf("completed prematurely at idx=%d", idx)
		}
	}

	// Conflicting partial overlap must be rejected.
	_, _, _ = a.Push(1, protocol.DirectionUplink, protocol.IPFragment{
		FlowID: 1, FlowPacketNumber: 8, TotalLength: 100, FragOffset: 0, Class: protocol.ClassBulk, Payload: make([]byte, 50),
	}, now)
	_, _, err = a.Push(1, protocol.DirectionUplink, protocol.IPFragment{
		FlowID: 1, FlowPacketNumber: 8, TotalLength: 100, FragOffset: 25, Class: protocol.ClassBulk, Payload: make([]byte, 50),
	}, now)
	if !errors.Is(err, ErrConflictFragment) {
		t.Fatalf("expected ErrConflictFragment, got %v", err)
	}

	// Incomplete packet drops cleanly on timeout.
	if dropped := a.ReapExpired(now.Add(200 * time.Millisecond)); dropped != 1 {
		t.Fatalf("expected 1 expired incomplete packet dropped, got %d", dropped)
	}
}
