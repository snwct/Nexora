// SPDX-License-Identifier: GPL-3.0-or-later

package budget

import (
	"testing"
	"time"
)

func TestGatewayMatrixAndLeaseExpiry(t *testing.T) {
	// Combined 200 Mbps RX+TX with 1.06 overhead must keep single-direction user ceiling < 100 Mbps.
	m := GatewayMatrix{
		Mode:          MeterCombinedRXTX,
		CombinedBps:   200_000_000,
		ReservedBps:   10_000_000,
		AlphaUplink:   1.06,
		AlphaDownlink: 1.06,
	}
	up, down := m.ComputeSafeRates()
	if up > 95_000_000 || down > 95_000_000 || up == 0 {
		t.Fatalf("unexpected combined 200M safe rates: up=%d down=%d", up, down)
	}

	now := time.Unix(1796900000, 0)
	mgr := NewManager(15_000_000)
	mgr.SetWANBudget(1, 100_000_000, 100_000_000, now)
	if !mgr.ApplyGatewayLease(10, Lease{
		Version:         2,
		ExpiresAt:       now.Add(10 * time.Second),
		UplinkRateBps:   80_000_000,
		DownlinkRateBps: 80_000_000,
	}, now) {
		t.Fatalf("expected lease v2 to apply")
	}
	// Stale version must be ignored.
	if mgr.ApplyGatewayLease(10, Lease{Version: 1, UplinkRateBps: 500_000_000}, now) {
		t.Fatalf("expected stale lease v1 to be rejected")
	}
	if eff := mgr.EffectiveRateBps(200_000_000, 1, "", 10, true); eff != 80_000_000 {
		t.Fatalf("expected effective rate capped by lease 80Mbps, got %.0f", eff)
	}

	// After lease expiry, effective rate shrinks to conservative fallback 15 Mbps.
	mgr.EnforceLeaseExpiry(now.Add(15 * time.Second))
	if eff := mgr.EffectiveRateBps(200_000_000, 1, "", 10, true); eff != 15_000_000 {
		t.Fatalf("expected expired lease fallback to 15Mbps, got %.0f", eff)
	}
}
