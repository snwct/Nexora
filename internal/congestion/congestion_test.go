// SPDX-License-Identifier: GPL-3.0-or-later

package congestion

import (
	"testing"
	"time"
)

func TestCoupledLIAGrowthAndLossRecovery(t *testing.T) {
	coord := NewCouplingCoordinator()
	coord.Recompute([]PathStateInput{
		{PathID: 1, CwndBytes: 50000, RTTSeconds: 0.02, MaxDatagram: 1280, SharedGroup: "shared-isp"},
		{PathID: 2, CwndBytes: 50000, RTTSeconds: 0.02, MaxDatagram: 1280, SharedGroup: "shared-isp"},
		{PathID: 3, CwndBytes: 50000, RTTSeconds: 0.02, MaxDatagram: 1280, Independent: true},
	})
	if coord.GrowthScale(1) >= 1.0 {
		t.Fatalf("expected coupled shared path growth scale < 1.0, got %f", coord.GrowthScale(1))
	}
	if coord.GrowthScale(3) != 1.0 {
		t.Fatalf("expected independent path growth scale = 1.0, got %f", coord.GrowthScale(3))
	}

	pc := NewPathController(1, 1280, coord)
	now := time.Unix(1796900000, 0)
	pc.OnPacketSent(now, 1280, true)
	before := pc.Snapshot().CwndBytes
	pc.OnLoss(1280, now, now.Add(20*time.Millisecond))
	after := pc.Snapshot().CwndBytes
	if after >= before {
		t.Fatalf("expected cwnd reduction on loss: before=%d after=%d", before, after)
	}
	// Second loss within same recovery window must not reduce cwnd again.
	pc.OnLoss(1280, now, now.Add(25*time.Millisecond))
	if pc.Snapshot().CwndBytes != after {
		t.Fatalf("expected single cwnd reduction per recovery RTT")
	}
}
