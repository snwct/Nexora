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

func TestWeightedAndEqualSchedulerByteAccuracyAndFailover(t *testing.T) {
	now := time.Unix(1796900000, 0)

	t.Run("equal_ignores_rtt_delta_and_balances_bytes", func(t *testing.T) {
		sel := NewPathSelector()
		sel.SetMode(ScheduleModeEqual)
		cands := []PathCandidate{
			{
				PathID:           1,
				Carrier:          protocol.CarrierNativeTCP,
				Schedulable:      true,
				CwndAvailable:    true,
				BudgetAvailable:  true,
				EffectiveRateBps: 100_000_000,
				OneWayDelay:      10 * time.Millisecond,
				Weight:           100, // ignored in ScheduleModeEqual
			},
			{
				PathID:           2,
				Carrier:          protocol.CarrierNativeTCP,
				Schedulable:      true,
				CwndAvailable:    true,
				BudgetAvailable:  true,
				EffectiveRateBps: 100_000_000,
				OneWayDelay:      70 * time.Millisecond, // 60ms slower
				Weight:           1,
			},
		}
		big := make([]byte, 1340)
		small := make([]byte, 52)
		var b1, b2 int
		for i := 0; i < 1000; i++ {
			p := big
			if i%3 == 0 {
				p = small
			}
			res := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, ReorderBudgetMs: 25, Payload: p}, cands, now)
			if !res.Selected {
				t.Fatalf("step %d: expected path selected", i)
			}
			if res.PathID == 1 {
				b1 += len(p)
			} else {
				b2 += len(p)
			}
		}
		share1 := float64(b1) / float64(b1+b2)
		if share1 < 0.49 || share1 > 0.51 {
			t.Fatalf("equal mode expected ~50/50 byte split despite 60ms RTT delta, got p1=%.2f%% (b1=%d b2=%d)", share1*100, b1, b2)
		}
	})

	t.Run("weighted_2_to_1_smooth_and_scale_invariant", func(t *testing.T) {
		for _, weights := range [][2]uint32{{2, 1}, {100, 50}} {
			sel := NewPathSelector()
			sel.SetMode(ScheduleModeWeighted)
			cands := []PathCandidate{
				{
					PathID:           1,
					Carrier:          protocol.CarrierNativeTCP,
					Schedulable:      true,
					CwndAvailable:    true,
					BudgetAvailable:  true,
					EffectiveRateBps: 100_000_000,
					OneWayDelay:      8 * time.Millisecond,
					Weight:           weights[0],
				},
				{
					PathID:           2,
					Carrier:          protocol.CarrierNativeTCP,
					Schedulable:      true,
					CwndAvailable:    true,
					BudgetAvailable:  true,
					EffectiveRateBps: 50_000_000,
					OneWayDelay:      55 * time.Millisecond,
					Weight:           weights[1],
				},
			}
			sizes := [][]byte{make([]byte, 1340), make([]byte, 500), make([]byte, 64)}
			var b1, b2 int
			maxConsecBytes1, curConsecBytes1 := 0, 0
			for i := 0; i < 1200; i++ {
				p := sizes[i%len(sizes)]
				res := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: p}, cands, now)
				if !res.Selected {
					t.Fatalf("weights=%v step %d: expected selected", weights, i)
				}
				if res.PathID == 1 {
					b1 += len(p)
					curConsecBytes1 += len(p)
					if curConsecBytes1 > maxConsecBytes1 {
						maxConsecBytes1 = curConsecBytes1
					}
				} else {
					b2 += len(p)
					curConsecBytes1 = 0
				}
			}
			share1 := float64(b1) / float64(b1+b2)
			if share1 < 0.65 || share1 > 0.68 {
				t.Fatalf("weights=%v expected ~66.7%% byte share on path 1, got %.2f%% (b1=%d b2=%d)", weights, share1*100, b1, b2)
			}
			// Byte-accurate 2:1 WFQ: after one 1340B packet on Path 2, Path 1 earns ~2x wire bytes.
			if maxConsecBytes1 > 4500 {
				t.Fatalf("weights=%v expected smooth byte interleaving (max consecutive bytes <= 4500), got %d", weights, maxConsecBytes1)
			}
			// With uniform MTU packets, 2:1 must interleave at most 2 consecutive packets on Path 1.
			selUniform := NewPathSelector()
			selUniform.SetMode(ScheduleModeWeighted)
			uniform := make([]byte, 1340)
			maxRun1, curRun1 := 0, 0
			for i := 0; i < 300; i++ {
				res := selUniform.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: uniform}, cands, now)
				if res.PathID == 1 {
					curRun1++
					if curRun1 > maxRun1 {
						maxRun1 = curRun1
					}
				} else {
					curRun1 = 0
				}
			}
			if maxRun1 > 2 {
				t.Fatalf("weights=%v uniform 2:1 expected max consecutive run <= 2, got %d", weights, maxRun1)
			}
		}
	})

	t.Run("weighted_anti_catchup_after_outage", func(t *testing.T) {
		sel := NewPathSelector()
		sel.SetMode(ScheduleModeWeighted)
		cands := []PathCandidate{
			{PathID: 1, Carrier: protocol.CarrierNativeTCP, Schedulable: false, CwndAvailable: true, BudgetAvailable: true, Weight: 2},
			{PathID: 2, Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: true, BudgetAvailable: true, Weight: 1},
		}
		pkt := make([]byte, 1340)
		// Path 1 is offline while Path 2 transfers ~10 MB.
		for i := 0; i < 8000; i++ {
			res := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
			if !res.Selected || res.PathID != 2 {
				t.Fatalf("outage step %d: expected path 2, got %+v", i, res)
			}
		}
		// Path 1 recovers; next 30 packets must immediately resume smooth 2:1 (no burst flood).
		cands[0].Schedulable = true
		p1Count, p2Count := 0, 0
		for i := 0; i < 30; i++ {
			res := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
			if !res.Selected {
				t.Fatalf("recovery step %d: expected selected", i)
			}
			if res.PathID == 1 {
				p1Count++
			} else {
				p2Count++
			}
		}
		if p1Count < 18 || p1Count > 22 || p2Count < 8 || p2Count > 12 {
			t.Fatalf("expected immediate smooth 2:1 recovery without catch-up burst, got p1=%d p2=%d", p1Count, p2Count)
		}
	})

	t.Run("weighted_respects_cwnd_and_exclude_path", func(t *testing.T) {
		sel := NewPathSelector()
		sel.SetMode(ScheduleModeWeighted)
		cands := []PathCandidate{
			{PathID: 1, Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: false, BudgetAvailable: true, Weight: 2},
			{PathID: 2, Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: true, BudgetAvailable: true, Weight: 1},
		}
		pkt := make([]byte, 1200)
		for i := 0; i < 10; i++ {
			res := sel.Select(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
			if !res.Selected || res.PathID != 2 {
				t.Fatalf("expected path 2 while path 1 cwnd full, got %+v", res)
			}
			if res.ExcludedReasons[1] != "cwnd_full" {
				t.Fatalf("expected path 1 excluded reason cwnd_full, got %+v", res.ExcludedReasons)
			}
		}
		// Both blocked -> transient backpressure (not unroutable).
		cands[1].CwndAvailable = false
		resBlocked := sel.Select(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
		if resBlocked.Selected || resBlocked.Unroutable {
			t.Fatalf("expected transient backpressure when all cwnds full, got %+v", resBlocked)
		}
		// ExcludePathID prefers alternate path when available.
		cands[0].CwndAvailable = true
		cands[1].CwndAvailable = true
		resEx := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, ExcludePathID: 1, Payload: pkt}, cands, now)
		if !resEx.Selected || resEx.PathID != 2 {
			t.Fatalf("expected ExcludePathID=1 to pick path 2, got %+v", resEx)
		}
	})

	t.Run("select_fast_zero_allocs", func(t *testing.T) {
		cands := []PathCandidate{
			{PathID: 1, Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: true, BudgetAvailable: true, Weight: 80},
			{PathID: 2, Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: true, BudgetAvailable: true, Weight: 40},
		}
		item := PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: make([]byte, 1200)}
		for _, mode := range []ScheduleMode{ScheduleModeEqual, ScheduleModeWeighted} {
			sel := NewPathSelector()
			sel.SetMode(mode)
			allocs := testing.AllocsPerRun(200, func() {
				res := sel.SelectFast(item, cands, now)
				if !res.Selected {
					t.Fatal("unexpected non-selection")
				}
			})
			if allocs != 0 {
				t.Fatalf("mode=%s expected 0 allocs in SelectFast, got %.2f", mode, allocs)
			}
		}
	})
}

func TestPriorityTieredOverflowAndStrictFailover(t *testing.T) {
	now := time.Unix(1796900000, 0)
	pkt := make([]byte, 1340)

	makeCands := func() []PathCandidate {
		return []PathCandidate{
			{
				PathID: 1, WANID: 1, Priority: 1, Weight: 80,
				Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: true, BudgetAvailable: true,
				EffectiveRateBps: 80_000_000, OneWayDelay: 6 * time.Millisecond, RTTVar: 2 * time.Millisecond,
			},
			{
				PathID: 2, WANID: 2, Priority: 1, Weight: 80,
				Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: true, BudgetAvailable: true,
				EffectiveRateBps: 80_000_000, OneWayDelay: 8 * time.Millisecond, RTTVar: 2 * time.Millisecond,
			},
			{
				PathID: 3, WANID: 3, Priority: 2, Weight: 250,
				Carrier: protocol.CarrierNativeTCP, Schedulable: true, CwndAvailable: true, BudgetAvailable: true,
				EffectiveRateBps: 150_000_000, OneWayDelay: 16 * time.Millisecond, RTTVar: 6 * time.Millisecond,
			},
		}
	}

	t.Run("overflow_normal_load_stays_on_primary_1_to_1", func(t *testing.T) {
		sel := NewPathSelector()
		sel.SetMode(ScheduleModeWeighted)
		sel.SetPriorityPolicy(PriorityPolicyOverflow)
		cands := makeCands()

		counts := map[uint32]int{}
		for i := 0; i < 200; i++ {
			res := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
			if !res.Selected {
				t.Fatalf("step %d: expected selected", i)
			}
			counts[res.PathID]++
		}
		if counts[3] != 0 {
			t.Fatalf("expected 0 packets on secondary CPE during normal load, got %d", counts[3])
		}
		if counts[1] != 100 || counts[2] != 100 {
			t.Fatalf("expected exact 100/100 primary 1:1 split, got p1=%d p2=%d", counts[1], counts[2])
		}
	})

	t.Run("overflow_spills_bulk_when_primary_saturated_keeps_interactive_on_primary", func(t *testing.T) {
		sel := NewPathSelector()
		sel.SetMode(ScheduleModeWeighted)
		sel.SetPriorityPolicy(PriorityPolicyOverflow)
		cands := makeCands()
		cands[0].SoftSaturated = true
		cands[1].SoftSaturated = true

		// Bulk traffic must spill cleanly onto Priority-2 CPE.
		resBulk := sel.Select(PacketItem{FlowID: 1, Class: protocol.ClassBulk, ReorderBudgetMs: 120, Payload: pkt}, cands, now)
		if !resBulk.Selected || resBulk.PathID != 3 {
			t.Fatalf("expected saturated primary to spill Bulk to path 3, got %+v", resBulk)
		}
		if resBulk.ExcludedReasons[1] != "primary_saturated_overflow" {
			t.Fatalf("expected primary_saturated_overflow reason for path 1, got %+v", resBulk.ExcludedReasons)
		}

		// Latency-sensitive classes must stay strictly on Priority-1 primary links!
		for _, cls := range []protocol.TrafficClass{protocol.ClassControl, protocol.ClassRealtime, protocol.ClassInteractive} {
			res := sel.SelectFast(PacketItem{FlowID: 2, Class: cls, ReorderBudgetMs: 40, Payload: pkt[:120]}, cands, now)
			if !res.Selected || res.PathID == 3 {
				t.Fatalf("class=%v must remain on Priority-1 primary links when soft-saturated, got %+v", cls, res)
			}
		}

		// Verify overflow packets on path 3 did NOT corrupt Tier-1's 1:1 virtual clock.
		cands[0].SoftSaturated = false
		cands[1].SoftSaturated = false
		p1, p2 := 0, 0
		for i := 0; i < 40; i++ {
			res := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
			if res.PathID == 1 {
				p1++
			} else if res.PathID == 2 {
				p2++
			}
		}
		if p1 < 19 || p1 > 21 || p2 < 19 || p2 > 21 {
			t.Fatalf("expected Tier-1 1:1 clock undisturbed after Tier-2 overflow, got p1=%d p2=%d", p1, p2)
		}
	})

	t.Run("overflow_rejects_severely_lagging_secondary_and_uses_primary_headroom", func(t *testing.T) {
		sel := NewPathSelector()
		sel.SetMode(ScheduleModeWeighted)
		sel.SetPriorityPolicy(PriorityPolicyOverflow)
		cands := makeCands()
		cands[0].SoftSaturated = true
		cands[1].SoftSaturated = true
		// Evening 5G spike: 160ms one-way + 40ms jitter exceeds 120ms Bulk reorder budget.
		cands[2].OneWayDelay = 160 * time.Millisecond
		cands[2].RTTVar = 40 * time.Millisecond

		res := sel.SelectFast(PacketItem{FlowID: 1, Class: protocol.ClassBulk, ReorderBudgetMs: 120, Payload: pkt}, cands, now)
		if !res.Selected || res.PathID == 3 {
			t.Fatalf("expected congested high-RTT secondary to be skipped in favor of primary headroom, got %+v", res)
		}
	})

	t.Run("overflow_and_strict_failover_when_primary_offline", func(t *testing.T) {
		for _, pol := range []PriorityPolicy{PriorityPolicyOverflow, PriorityPolicyStrict} {
			sel := NewPathSelector()
			sel.SetMode(ScheduleModeWeighted)
			sel.SetPriorityPolicy(pol)
			cands := makeCands()
			cands[0].Schedulable = false
			cands[1].Schedulable = false

			for _, cls := range []protocol.TrafficClass{protocol.ClassControl, protocol.ClassInteractive, protocol.ClassBulk} {
				res := sel.SelectFast(PacketItem{FlowID: 1, Class: cls, Payload: pkt}, cands, now)
				if !res.Selected || res.PathID != 3 {
					t.Fatalf("policy=%s class=%v expected failover to path 3, got %+v", pol, cls, res)
				}
			}
		}
	})

	t.Run("strict_mode_never_spills_while_primary_online", func(t *testing.T) {
		sel := NewPathSelector()
		sel.SetMode(ScheduleModeEAT)
		sel.SetPriorityPolicy(PriorityPolicyStrict)
		cands := makeCands()
		cands[0].SoftSaturated = true
		cands[1].SoftSaturated = true

		res1 := sel.Select(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
		if !res1.Selected || res1.PathID == 3 {
			t.Fatalf("strict mode must never spill when primary is soft-saturated: %+v", res1)
		}
		if res1.ExcludedReasons[3] != "lower_priority_strict" {
			t.Fatalf("expected lower_priority_strict reason for path 3, got %+v", res1.ExcludedReasons)
		}

		// Even when both primary paths are momentarily cwnd_full, strict mode waits instead of spilling.
		cands[0].CwndAvailable = false
		cands[1].CwndAvailable = false
		res2 := sel.Select(PacketItem{FlowID: 1, Class: protocol.ClassBulk, Payload: pkt}, cands, now)
		if res2.Selected || res2.Unroutable {
			t.Fatalf("strict mode must wait (not spill to path 3) while primary paths are online but cwnd_full: %+v", res2)
		}
	})

	t.Run("multi_tier_select_fast_zero_allocs", func(t *testing.T) {
		cands := makeCands()
		item := PacketItem{FlowID: 1, Class: protocol.ClassBulk, ReorderBudgetMs: 120, Payload: pkt}
		for _, mode := range []ScheduleMode{ScheduleModeEAT, ScheduleModeWeighted} {
			for _, pol := range []PriorityPolicy{PriorityPolicyOverflow, PriorityPolicyStrict} {
				sel := NewPathSelector()
				sel.SetMode(mode)
				sel.SetPriorityPolicy(pol)
				allocs := testing.AllocsPerRun(200, func() {
					res := sel.SelectFast(item, cands, now)
					if !res.Selected {
						t.Fatal("unexpected non-selection")
					}
				})
				if allocs != 0 {
					t.Fatalf("mode=%s policy=%s expected 0 allocs in SelectFast, got %.2f", mode, pol, allocs)
				}
			}
		}
	})
}
