// SPDX-License-Identifier: GPL-3.0-or-later

package reorder

import (
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

func TestBoundedOrderedGapSkipAndLatePacket(t *testing.T) {
	now := time.Unix(1796900000, 0)
	mgr := NewManager(1024 * 1024)
	fb := mgr.GetOrCreate(1, protocol.DeliveryBoundedOrdered, protocol.ClassBulk, 50*time.Millisecond)

	// Packet 1 delivers immediately.
	if out := fb.Push(1, []byte("p1"), now); len(out) != 1 || string(out[0]) != "p1" {
		t.Fatalf("expected immediate delivery of p1")
	}
	// Packet 3 buffers waiting for 2; duplicate 1 is dropped.
	if out := fb.Push(1, []byte("p1"), now); len(out) != 0 {
		t.Fatalf("duplicate p1 must be dropped")
	}
	if out := fb.Push(3, []byte("p3"), now); len(out) != 0 {
		t.Fatalf("p3 should wait for missing p2")
	}
	// After 60ms (> 50ms budget), FlushExpired skips gap 2 and delivers 3.
	flushed := fb.FlushExpired(now.Add(60 * time.Millisecond))
	if len(flushed) != 1 || string(flushed[0]) != "p3" {
		t.Fatalf("expected p3 flushed after deadline, got %+v", flushed)
	}
	// Late packet 2 arrives: delivered non-blockingly once, then duplicate dropped.
	late := fb.Push(2, []byte("p2"), now.Add(65*time.Millisecond))
	if len(late) != 1 || string(late[0]) != "p2" {
		t.Fatalf("expected late BULK packet p2 delivered non-blockingly")
	}
	if dup := fb.Push(2, []byte("p2"), now.Add(66*time.Millisecond)); len(dup) != 0 {
		t.Fatalf("second arrival of late p2 must be deduplicated")
	}
}

func TestPressureSheddingDoesNotPoisonDedupOrLoopFlushExpired(t *testing.T) {
	now := time.Unix(1796900000, 0)
	mgr := NewManager(200) // tiny global cap to trigger onPressure
	bulk := mgr.GetOrCreate(1, protocol.DeliveryBoundedOrdered, protocol.ClassBulk, 50*time.Millisecond)
	rt := mgr.GetOrCreate(2, protocol.DeliveryBoundedOrdered, protocol.ClassRealtime, 25*time.Millisecond)

	// Buffer out-of-order packets in BULK flow consuming 150B.
	_ = bulk.Push(2, make([]byte, 80), now)
	_ = bulk.Push(3, make([]byte, 70), now)
	// Pushing 100B into REALTIME triggers shedLowerPriority -> bulk.trimBytes.
	_ = rt.Push(2, make([]byte, 100), now)

	// Evicted bulk FPN=2 must NOT be marked as replayed in dedup, so a repair arrival delivers it (C-5).
	if out := bulk.Push(1, []byte("p1"), now.Add(5*time.Millisecond)); len(out) != 1 {
		t.Fatalf("expected bulk FPN=1 delivered")
	}
	if out := bulk.Push(2, []byte("p2-repair"), now.Add(6*time.Millisecond)); len(out) < 1 || string(out[0]) != "p2-repair" {
		t.Fatalf("evicted bulk FPN=2 must remain deliverable on repair, got %+v", out)
	}
	// FlushExpired must always terminate cleanly.
	_ = mgr.FlushAllExpired(now.Add(5 * time.Second))
	if mgr.Stats().UsedBytes != 0 {
		t.Fatalf("expected 0 used bytes after FlushAllExpired, got %d", mgr.Stats().UsedBytes)
	}
}
