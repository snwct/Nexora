// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

func TestEATSelectorExcludesSlowPathDraggingFastPath(t *testing.T) {
	now := time.Unix(1796900000, 0)
	sel := NewPathSelector()

	cands := []PathCandidate{
		{
			PathID:           1,
			Carrier:          protocol.CarrierNativeUDP,
			Schedulable:      true,
			CwndAvailable:    true,
			BudgetAvailable:  true,
			EffectiveRateBps: 100_000_000,
			OneWayDelay:      10 * time.Millisecond,
			RTTVar:           2 * time.Millisecond,
		},
		{
			PathID:           2,
			Carrier:          protocol.CarrierNativeUDP,
			Schedulable:      true,
			CwndAvailable:    true,
			BudgetAvailable:  true,
			EffectiveRateBps: 100_000_000,
			OneWayDelay:      150 * time.Millisecond, // 140ms slower than path 1
			RTTVar:           10 * time.Millisecond,
		},
	}

	// Interactive flow with 40ms reorder budget must exclude slow path 2 (§10.4).
	res := sel.Select(PacketItem{
		FlowID:          1,
		Class:           protocol.ClassInteractive,
		ReorderBudgetMs: 40,
		Payload:         make([]byte, 1200),
	}, cands, now)
	if !res.Selected || res.PathID != 1 {
		t.Fatalf("expected path 1 selected, got %+v", res)
	}
	if reason := res.ExcludedReasons[2]; reason != "delay_delta_exceeds_reorder_budget" {
		t.Fatalf("expected slow path 2 excluded with delay_delta_exceeds_reorder_budget, got %q", reason)
	}
}

func TestDeviceFairnessPreventsMultiFlowStarvation(t *testing.T) {
	fq := NewFairQueue(1024 * 1024)
	// Device A opens 20 flows; Device B has 1 flow.
	for fid := uint64(1); fid <= 20; fid++ {
		fq.Enqueue(PacketItem{FlowID: fid, DeviceKey: "192.168.1.10", Class: protocol.ClassBulk, Payload: make([]byte, 1000)})
	}
	for i := 0; i < 10; i++ {
		fq.Enqueue(PacketItem{FlowID: 100, DeviceKey: "192.168.1.20", Class: protocol.ClassBulk, Payload: make([]byte, 1000)})
	}

	devA, devB := 0, 0
	for i := 0; i < 16; i++ {
		item, ok := fq.Dequeue()
		if !ok {
			break
		}
		if item.DeviceKey == "192.168.1.10" {
			devA++
		} else {
			devB++
		}
	}
	if devB < 6 || devA < 6 {
		t.Fatalf("expected balanced device fairness despite 20:1 flow ratio; devA=%d devB=%d", devA, devB)
	}
}

// Regression test for C-6: when RTTVar > ReorderBudgetMs on a single path (or
// the fastest path), PathSelector must NEVER exclude the fastest admissible path.
func TestPathSelectorNeverDeadlocksOnHighRTTVar(t *testing.T) {
	now := time.Unix(1796900000, 0)
	sel := NewPathSelector()

	cands := []PathCandidate{
		{
			PathID:           1,
			Carrier:          protocol.CarrierNativeUDP,
			Schedulable:      true,
			CwndAvailable:    true,
			BudgetAvailable:  true,
			EffectiveRateBps: 50_000_000,
			OneWayDelay:      60 * time.Millisecond,
			RTTVar:           50 * time.Millisecond, // > 25ms Realtime ReorderBudgetMs!
		},
	}
	res := sel.Select(PacketItem{
		FlowID:          1,
		Class:           protocol.ClassRealtime,
		ReorderBudgetMs: 25,
		Payload:         make([]byte, 300),
	}, cands, now)
	if !res.Selected || res.PathID != 1 {
		t.Fatalf("sole/fastest path with high RTTVar must not deadlock: %+v", res)
	}
}

// Regression test: FairQueue must dequeue jumbo inner IP packets (> 4500B up to 9000B).
func TestFairQueueJumboPacketProgress(t *testing.T) {
	fq := NewFairQueue(1024 * 1024)
	jumbo := make([]byte, protocol.MaxInnerIPPacket)
	if !fq.Enqueue(PacketItem{FlowID: 1, DeviceKey: "10.0.0.1", Class: protocol.ClassBackground, Payload: jumbo}) {
		t.Fatalf("expected 9000B jumbo packet to enqueue")
	}
	got, ok := fq.Dequeue()
	if !ok || len(got.Payload) != protocol.MaxInnerIPPacket {
		t.Fatalf("expected 9000B jumbo packet to dequeue cleanly, ok=%v len=%d", ok, len(got.Payload))
	}
}

// Regression test for C-4: CarrierTCPDegraded must remain isolated whenever ANY
// schedulable native UDP path exists, even while UDP cwnd/pacing is momentarily busy.
func TestDegradedTCPIsolatedWhileNativeUDPCwndFull(t *testing.T) {
	now := time.Unix(1796900000, 0)
	sel := NewPathSelector()

	cands := []PathCandidate{
		{
			PathID:           1,
			Carrier:          protocol.CarrierNativeUDP,
			Schedulable:      true,
			CwndAvailable:    false, // temporarily congested
			BudgetAvailable:  true,
			EffectiveRateBps: 50_000_000,
			OneWayDelay:      15 * time.Millisecond,
		},
		{
			PathID:           2,
			Carrier:          protocol.CarrierTCPDegraded,
			Schedulable:      true,
			CwndAvailable:    true,
			BudgetAvailable:  true,
			EffectiveRateBps: 50_000_000,
			OneWayDelay:      20 * time.Millisecond,
			Degraded:         true,
		},
	}

	res := sel.Select(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: make([]byte, 1200)}, cands, now)
	if res.Selected || res.Unroutable {
		t.Fatalf("TCP degraded carrier must NOT steal traffic while native UDP is schedulable: %+v", res)
	}
	if res.ExcludedReasons[2] != "degraded_carrier_isolated" {
		t.Fatalf("expected TCP degraded isolated reason, got %+v", res.ExcludedReasons)
	}

	// Once native UDP becomes non-schedulable (FAILED), TCP degraded takes over.
	cands[0].Schedulable = false
	res2 := sel.Select(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: make([]byte, 1200)}, cands, now)
	if !res2.Selected || res2.PathID != 2 {
		t.Fatalf("expected TCP degraded path 2 selected when all native UDP paths unavailable, got %+v", res2)
	}
}
