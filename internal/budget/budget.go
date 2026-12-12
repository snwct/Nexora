// SPDX-License-Identifier: GPL-3.0-or-later

package budget

import (
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// MeteringMode defines how a Gateway's public NIC bandwidth cap is accounted (§14).
type MeteringMode string

const (
	MeterPerDirection MeteringMode = "per_direction"   // RX <= Crx and TX <= Ctx independently
	MeterCombinedRXTX MeteringMode = "combined_rx_tx"  // (αu+1)*U + (αd+1)*D <= Ctotal
	MeterTXOnly       MeteringMode = "tx_only"         // U + αd*D <= Ctx
)

// TokenBucket implements deterministic rate/burst admission with injectable time.
type TokenBucket struct {
	rateAtom  atomic.Uint64 // fast lock-free read of rateBps
	mu        sync.Mutex
	rateBps   uint64  // bits per second (0 = unlimited)
	burstB    float64 // bytes
	tokensB   float64 // bytes
	lastRefil time.Time
}

func NewTokenBucket(rateBps uint64, burstBytes uint32, now time.Time) *TokenBucket {
	b := float64(burstBytes)
	if b == 0 && rateBps > 0 {
		b = math.Max(16384, float64(rateBps)/8.0*0.02)
	}
	tb := &TokenBucket{
		rateBps:   rateBps,
		burstB:    b,
		tokensB:   b,
		lastRefil: now,
	}
	tb.rateAtom.Store(rateBps)
	return tb
}

func (tb *TokenBucket) UpdateLimit(rateBps uint64, burstBytes uint32, now time.Time) {
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.refillLocked(now)
	tb.rateBps = rateBps
	tb.rateAtom.Store(rateBps)
	if burstBytes > 0 {
		tb.burstB = float64(burstBytes)
	} else if rateBps > 0 {
		tb.burstB = math.Max(16384, float64(rateBps)/8.0*0.02)
	}
	if tb.tokensB > tb.burstB {
		tb.tokensB = tb.burstB
	}
}

func (tb *TokenBucket) refillLocked(now time.Time) {
	if tb.rateBps == 0 {
		return
	}
	if tb.lastRefil.IsZero() {
		tb.lastRefil = now
		return
	}
	if !now.After(tb.lastRefil) {
		return
	}
	elapsed := now.Sub(tb.lastRefil).Seconds()
	tb.tokensB += (float64(tb.rateBps) / 8.0) * elapsed
	if tb.tokensB > tb.burstB {
		tb.tokensB = tb.burstB
	}
	tb.lastRefil = now
}

// TryConsume checks and consumes bytes from the bucket without blocking.
func (tb *TokenBucket) TryConsume(bytes int, now time.Time) bool {
	if bytes <= 0 || tb.rateAtom.Load() == 0 {
		return true
	}
	tb.mu.Lock()
	if tb.rateBps == 0 {
		tb.mu.Unlock()
		return true
	}
	tb.refillLocked(now)
	if tb.tokensB < float64(bytes) {
		tb.mu.Unlock()
		return false
	}
	tb.tokensB -= float64(bytes)
	tb.mu.Unlock()
	return true
}

// CanConsume reports whether bytes are currently available without consuming them.
func (tb *TokenBucket) CanConsume(bytes int, now time.Time) bool {
	if bytes <= 0 || tb.rateAtom.Load() == 0 {
		return true
	}
	tb.mu.Lock()
	if tb.rateBps == 0 {
		tb.mu.Unlock()
		return true
	}
	tb.refillLocked(now)
	ok := tb.tokensB >= float64(bytes)
	tb.mu.Unlock()
	return ok
}

// AvailableBytes reports currently available burst tokens.
func (tb *TokenBucket) AvailableBytes(now time.Time) float64 {
	tb.mu.Lock()
	tb.refillLocked(now)
	v := tb.tokensB
	tb.mu.Unlock()
	return v
}

func (tb *TokenBucket) RateBps() uint64 {
	return tb.rateAtom.Load()
}

// Lease represents a versioned, time-bounded Gateway resource budget (§14.1).
type Lease struct {
	Version         uint64
	ExpiresAt       time.Time
	UplinkRateBps   uint64
	DownlinkRateBps uint64
	BurstBytes      uint32
}

// GatewayMatrix computes feasible user uplink (U) and downlink (D) budgets
// given server NIC metering mode, overhead factors (αu, αd >= 1.0), and local
// reserved bandwidth (§14).
type GatewayMatrix struct {
	Mode          MeteringMode
	RxCapBps      uint64
	TxCapBps      uint64
	CombinedBps   uint64
	ReservedBps   uint64
	AlphaUplink   float64 // >= 1.0 encapsulation + recovery overhead
	AlphaDownlink float64 // >= 1.0
}

// ComputeSafeRates returns maximum sustainable uplink and downlink wire rates
// respecting Gateway RX/TX equations.
func (m GatewayMatrix) ComputeSafeRates() (uplinkBps, downlinkBps uint64) {
	au := math.Max(1.0, m.AlphaUplink)
	ad := math.Max(1.0, m.AlphaDownlink)
	switch m.Mode {
	case MeterCombinedRXTX:
		avail := subClamp(m.CombinedBps, m.ReservedBps)
		// (αu + 1)*U + (αd + 1)*D <= avail; allocate fair split for full-duplex capability
		// while permitting either direction up to avail / (α + 1) when idle.
		return uint64(float64(avail) / (au + 1.0)), uint64(float64(avail) / (ad + 1.0))
	case MeterTXOnly:
		txAvail := subClamp(m.TxCapBps, m.ReservedBps)
		return txAvail, uint64(float64(txAvail) / ad)
	default: // MeterPerDirection
		rxAvail := subClamp(m.RxCapBps, m.ReservedBps)
		txAvail := subClamp(m.TxCapBps, m.ReservedBps)
		// Gateway RX = αu*U + D <= Crx; Gateway TX = U + αd*D <= Ctx
		upMax := math.Min(float64(rxAvail)/au, float64(txAvail))
		downMax := math.Min(float64(rxAvail), float64(txAvail)/ad)
		return uint64(upMax), uint64(downMax)
	}
}

func subClamp(a, b uint64) uint64 {
	if a <= b {
		return 0
	}
	return a - b
}

// Manager coordinates hierarchical WAN, BottleneckGroup, Egress, and Gateway
// lease budgets so multiple Sessions/Paths sharing physical links obey unified caps.
type Manager struct {
	mu sync.RWMutex

	wanUp         map[uint32]*TokenBucket
	wanDown       map[uint32]*TokenBucket
	groupBuckets  map[string]*TokenBucket
	egressUp      map[uint32]*TokenBucket
	egressDown    map[uint32]*TokenBucket
	gatewayLeases map[uint32]Lease
	gatewayUp     map[uint32]*TokenBucket
	gatewayDown   map[uint32]*TokenBucket

	conservativeFallbackBps uint64
}

func NewManager(conservativeFallbackBps uint64) *Manager {
	if conservativeFallbackBps == 0 {
		conservativeFallbackBps = 20_000_000 // 20 Mbps safe fallback on expired lease
	}
	return &Manager{
		wanUp:                   make(map[uint32]*TokenBucket),
		wanDown:                 make(map[uint32]*TokenBucket),
		groupBuckets:            make(map[string]*TokenBucket),
		egressUp:                make(map[uint32]*TokenBucket),
		egressDown:              make(map[uint32]*TokenBucket),
		gatewayLeases:           make(map[uint32]Lease),
		gatewayUp:               make(map[uint32]*TokenBucket),
		gatewayDown:             make(map[uint32]*TokenBucket),
		conservativeFallbackBps: conservativeFallbackBps,
	}
}

func (m *Manager) SetWANBudget(wanID uint32, upBps, downBps uint64, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tb, ok := m.wanUp[wanID]; ok {
		tb.UpdateLimit(upBps, 0, now)
	} else {
		m.wanUp[wanID] = NewTokenBucket(upBps, 0, now)
	}
	if tb, ok := m.wanDown[wanID]; ok {
		tb.UpdateLimit(downBps, 0, now)
	} else {
		m.wanDown[wanID] = NewTokenBucket(downBps, 0, now)
	}
}

func (m *Manager) SetGroupBudget(group string, rateBps uint64, now time.Time) {
	if group == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if tb, ok := m.groupBuckets[group]; ok {
		tb.UpdateLimit(rateBps, 0, now)
	} else {
		m.groupBuckets[group] = NewTokenBucket(rateBps, 0, now)
	}
}

func (m *Manager) SetEgressBudget(egressID uint32, upBps, downBps uint64, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tb, ok := m.egressUp[egressID]; ok {
		tb.UpdateLimit(upBps, 0, now)
	} else {
		m.egressUp[egressID] = NewTokenBucket(upBps, 0, now)
	}
	if tb, ok := m.egressDown[egressID]; ok {
		tb.UpdateLimit(downBps, 0, now)
	} else {
		m.egressDown[egressID] = NewTokenBucket(downBps, 0, now)
	}
}

// ApplyGatewayLease updates an authoritative versioned Gateway lease (§14.1).
// Older versions are ignored.
func (m *Manager) ApplyGatewayLease(egressID uint32, lease Lease, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.gatewayLeases[egressID]; ok && lease.Version <= cur.Version {
		return false
	}
	m.gatewayLeases[egressID] = lease
	if tb, ok := m.gatewayUp[egressID]; ok {
		tb.UpdateLimit(lease.UplinkRateBps, lease.BurstBytes, now)
	} else {
		m.gatewayUp[egressID] = NewTokenBucket(lease.UplinkRateBps, lease.BurstBytes, now)
	}
	if tb, ok := m.gatewayDown[egressID]; ok {
		tb.UpdateLimit(lease.DownlinkRateBps, lease.BurstBytes, now)
	} else {
		m.gatewayDown[egressID] = NewTokenBucket(lease.DownlinkRateBps, lease.BurstBytes, now)
	}
	return true
}

// EnforceLeaseExpiry shrinks expired Gateway leases to conservative fallback limits.
func (m *Manager) EnforceLeaseExpiry(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for egID, lease := range m.gatewayLeases {
		if !lease.ExpiresAt.IsZero() && now.After(lease.ExpiresAt) {
			if tb := m.gatewayUp[egID]; tb != nil && tb.RateBps() > m.conservativeFallbackBps {
				tb.UpdateLimit(m.conservativeFallbackBps, 0, now)
			}
			if tb := m.gatewayDown[egID]; tb != nil && tb.RateBps() > m.conservativeFallbackBps {
				tb.UpdateLimit(m.conservativeFallbackBps, 0, now)
			}
		}
	}
}

// CanAdmit checks whether wireBytes can currently be admitted across all
// applicable budgets without consuming tokens (zero heap allocations).
func (m *Manager) CanAdmit(wanID uint32, group string, egressID uint32, uplink bool, wireBytes int, now time.Time) bool {
	if wireBytes <= 0 {
		return true
	}
	var arr [4]*TokenBucket
	n := m.collectBucketsInto(&arr, wanID, group, egressID, uplink)
	for i := 0; i < n; i++ {
		if !arr[i].CanConsume(wireBytes, now) {
			return false
		}
	}
	return true
}

// CheckAndRate combines CanAdmit and EffectiveRateBps under a single RLock with zero allocations.
func (m *Manager) CheckAndRate(wanID uint32, group string, egressID uint32, uplink bool, wireBytes int, ccPacingBps float64, now time.Time) (bool, float64) {
	var arr [4]*TokenBucket
	n := m.collectBucketsInto(&arr, wanID, group, egressID, uplink)
	eff := ccPacingBps
	canAdmit := true
	for i := 0; i < n; i++ {
		tb := arr[i]
		r := float64(tb.rateAtom.Load())
		if r > 0 && (eff <= 0 || r < eff) {
			eff = r
		}
		if canAdmit && wireBytes > 0 && !tb.CanConsume(wireBytes, now) {
			canAdmit = false
		}
	}
	return canAdmit, eff
}

// Admit checks and consumes wireBytes across all applicable budget levels
// (WAN, BottleneckGroup, Egress, Gateway Lease) with zero heap allocations.
func (m *Manager) Admit(wanID uint32, group string, egressID uint32, uplink bool, wireBytes int, now time.Time) bool {
	var arr [4]*TokenBucket
	n := m.collectBucketsInto(&arr, wanID, group, egressID, uplink)
	if n == 0 {
		return true
	}
	if n == 1 {
		return arr[0].TryConsume(wireBytes, now)
	}
	for i := 0; i < n; i++ {
		if !arr[i].CanConsume(wireBytes, now) {
			return false
		}
	}
	for i := 0; i < n; i++ {
		if !arr[i].TryConsume(wireBytes, now) {
			return false
		}
	}
	return true
}

func (m *Manager) collectBucketsInto(dst *[4]*TokenBucket, wanID uint32, group string, egressID uint32, uplink bool) int {
	m.mu.RLock()
	n := 0
	if uplink {
		if tb := m.wanUp[wanID]; tb != nil {
			dst[n] = tb
			n++
		}
		if tb := m.egressUp[egressID]; tb != nil {
			dst[n] = tb
			n++
		}
		if tb := m.gatewayUp[egressID]; tb != nil {
			dst[n] = tb
			n++
		}
	} else {
		if tb := m.wanDown[wanID]; tb != nil {
			dst[n] = tb
			n++
		}
		if tb := m.egressDown[egressID]; tb != nil {
			dst[n] = tb
			n++
		}
		if tb := m.gatewayDown[egressID]; tb != nil {
			dst[n] = tb
			n++
		}
	}
	if group != "" {
		if tb := m.groupBuckets[group]; tb != nil {
			dst[n] = tb
			n++
		}
	}
	m.mu.RUnlock()
	return n
}

// EffectiveRateBps returns min(ccPacingBps, wan, group, egress, gateway).
func (m *Manager) EffectiveRateBps(ccPacingBps float64, wanID uint32, group string, egressID uint32, uplink bool) float64 {
	var arr [4]*TokenBucket
	n := m.collectBucketsInto(&arr, wanID, group, egressID, uplink)
	eff := ccPacingBps
	for i := 0; i < n; i++ {
		r := float64(arr[i].rateAtom.Load())
		if r > 0 && (eff <= 0 || r < eff) {
			eff = r
		}
	}
	return eff
}

// SummarySnapshot returns configured limits for telemetry and GUI display.
type SummarySnapshot struct {
	WANUpBps      map[uint32]uint64 `json:"wan_up_bps"`
	WANDownBps    map[uint32]uint64 `json:"wan_down_bps"`
	EgressUpBps   map[uint32]uint64 `json:"egress_up_bps"`
	EgressDownBps map[uint32]uint64 `json:"egress_down_bps"`
	GroupBps      map[string]uint64 `json:"group_bps"`
}

func (m *Manager) Snapshot() SummarySnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := SummarySnapshot{
		WANUpBps:      make(map[uint32]uint64, len(m.wanUp)),
		WANDownBps:    make(map[uint32]uint64, len(m.wanDown)),
		EgressUpBps:   make(map[uint32]uint64, len(m.egressUp)),
		EgressDownBps: make(map[uint32]uint64, len(m.egressDown)),
		GroupBps:      make(map[string]uint64, len(m.groupBuckets)),
	}
	for k, v := range m.wanUp {
		out.WANUpBps[k] = v.RateBps()
	}
	for k, v := range m.wanDown {
		out.WANDownBps[k] = v.RateBps()
	}
	for k, v := range m.egressUp {
		out.EgressUpBps[k] = v.RateBps()
	}
	for k, v := range m.egressDown {
		out.EgressDownBps[k] = v.RateBps()
	}
	for k, v := range m.groupBuckets {
		out.GroupBps[k] = v.RateBps()
	}
	return out
}
