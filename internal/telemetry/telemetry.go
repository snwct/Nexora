// SPDX-License-Identifier: GPL-3.0-or-later

package telemetry

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MaxHistoryPoints = 120 // 2 minutes at 1s interval
	MaxEvents        = 256
)

// Event represents an operational timeline record (path state change, reload, failover, etc.).
type Event struct {
	Timestamp int64  `json:"timestamp"`
	Severity  string `json:"severity"` // info, warn, error
	Category  string `json:"category"` // session, path, policy, budget, mtu, security
	Message   string `json:"message"`
}

// PathMetricSnapshot holds per-path directional metrics for API/charts.
type PathMetricSnapshot struct {
	SessionTag        string  `json:"session_tag,omitempty"`
	PathID            uint32  `json:"path_id"`
	PathEpoch         uint32  `json:"path_epoch"`
	WANID             uint32  `json:"wan_id"`
	WANName           string  `json:"wan_name"`
	Priority          uint32  `json:"priority"`
	State             string  `json:"state"`
	Carrier           string  `json:"carrier"`
	CarrierDegraded   bool    `json:"carrier_degraded"`
	RemoteAddr        string  `json:"remote_addr"`
	EffectiveOuterMTU uint16  `json:"effective_outer_mtu"`
	SRTTMs            float64 `json:"srtt_ms"`
	RTTVarMs          float64 `json:"rtt_var_ms"`
	MinRTTMs          float64 `json:"min_rtt_ms"`
	LossRate          float64 `json:"loss_rate"`
	InFlightBytes     int     `json:"inflight_bytes"`
	CwndBytes         int     `json:"cwnd_bytes"`
	PacingRateBps     float64 `json:"pacing_rate_bps"`
	DeliveryRateBps   float64 `json:"delivery_rate_bps"`
	TxWireBps         float64 `json:"tx_wire_bps"`
	RxWireBps         float64 `json:"rx_wire_bps"`
	WeightPct         float64 `json:"weight_pct"`
	FailReason        string  `json:"fail_reason,omitempty"`
}

// TimeSeriesPoint captures 1-second aggregate rates for live charts.
type TimeSeriesPoint struct {
	Timestamp            int64              `json:"ts"`
	UserDeliveredUpBps   float64            `json:"user_delivered_up_bps"`
	UserDeliveredDownBps float64            `json:"user_delivered_down_bps"`
	OuterWireUpBps       float64            `json:"outer_wire_up_bps"`
	OuterWireDownBps     float64            `json:"outer_wire_down_bps"`
	RepairBps            float64            `json:"repair_bps"`
	ReorderWaitMs        float64            `json:"reorder_wait_ms"`
	PPS                  float64            `json:"pps"`
	PathRTTMs            map[uint32]float64 `json:"path_rtt_ms"`
	PathRateBps          map[uint32]float64 `json:"path_rate_bps"`
	PathLossPct          map[uint32]float64 `json:"path_loss_pct"`
}

type pathSample struct {
	pathID  uint32
	rttMs   float64
	rateBps float64
	lossPct float64
}

type historyEntry struct {
	timestamp            int64
	userDeliveredUpBps   float64
	userDeliveredDownBps float64
	outerWireUpBps       float64
	outerWireDownBps     float64
	repairBps            float64
	reorderWaitMs        float64
	pps                  float64
	paths                []pathSample
}

func (h *historyEntry) toPoint() TimeSeriesPoint {
	pt := TimeSeriesPoint{
		Timestamp:            h.timestamp,
		UserDeliveredUpBps:   h.userDeliveredUpBps,
		UserDeliveredDownBps: h.userDeliveredDownBps,
		OuterWireUpBps:       h.outerWireUpBps,
		OuterWireDownBps:     h.outerWireDownBps,
		RepairBps:            h.repairBps,
		ReorderWaitMs:        h.reorderWaitMs,
		PPS:                  h.pps,
		PathRTTMs:            make(map[uint32]float64, len(h.paths)),
		PathRateBps:          make(map[uint32]float64, len(h.paths)),
		PathLossPct:          make(map[uint32]float64, len(h.paths)),
	}
	for _, p := range h.paths {
		pt.PathRTTMs[p.pathID] = p.rttMs
		pt.PathRateBps[p.pathID] = p.rateBps
		pt.PathLossPct[p.pathID] = p.lossPct
	}
	return pt
}

// Counters strictly separate user payload, inner IP, outer wire, repair, duplicate,
// and control bytes so repair/dup traffic is never misreported as user goodput (§19.4).
type Counters struct {
	UserPayloadDeliveredUp   uint64 `json:"user_payload_delivered_up_bytes"`
	UserPayloadDeliveredDown uint64 `json:"user_payload_delivered_down_bytes"`
	InnerIPBytesUp           uint64 `json:"inner_ip_up_bytes"`
	InnerIPBytesDown         uint64 `json:"inner_ip_down_bytes"`
	OuterWireBytesUp         uint64 `json:"outer_wire_up_bytes"`
	OuterWireBytesDown       uint64 `json:"outer_wire_down_bytes"`
	RepairBytes              uint64 `json:"repair_bytes"`
	DuplicateBytes           uint64 `json:"duplicate_bytes"`
	ControlBytes             uint64 `json:"control_bytes"`
	ReassemblyDrops          uint64 `json:"reassembly_drop"`
	QueueDrops               uint64 `json:"queue_drop"`
	PacketsProcessed         uint64 `json:"packets_processed"`
}

// Collector aggregates live counters, ring-buffered time-series history, and operational events.
// TX and RX hot counters sit on separate cache lines to eliminate cross-core false sharing.
type Collector struct {
	// TX-side hot counters
	innerIPUp      atomic.Uint64
	outerWireUp    atomic.Uint64
	repairBytes    atomic.Uint64
	duplicateBytes atomic.Uint64
	controlBytes   atomic.Uint64
	queueDrops     atomic.Uint64
	packetsTotal   atomic.Uint64
	_              [8]byte

	// RX-side hot counters (separate cache line)
	userDeliveredUp   atomic.Uint64
	userDeliveredDown atomic.Uint64
	innerIPDown       atomic.Uint64
	outerWireDown     atomic.Uint64
	reassemblyDrops   atomic.Uint64
	_                 [24]byte

	mu           sync.RWMutex
	lastSampleAt time.Time
	lastSnap     Counters
	histRing     [MaxHistoryPoints]historyEntry
	histHead     int
	histCount    int
	evRing       [MaxEvents]Event
	evHead       int
	evCount      int
}

func NewCollector() *Collector {
	return &Collector{
		lastSampleAt: time.Now(),
	}
}

func (c *Collector) AddUserDelivered(uplink bool, n int) {
	if n <= 0 {
		return
	}
	if uplink {
		c.userDeliveredUp.Add(uint64(n))
	} else {
		c.userDeliveredDown.Add(uint64(n))
	}
}

func (c *Collector) AddInnerIP(uplink bool, n int) {
	if n <= 0 {
		return
	}
	if uplink {
		c.innerIPUp.Add(uint64(n))
	} else {
		c.innerIPDown.Add(uint64(n))
	}
	c.packetsTotal.Add(1)
}

func (c *Collector) AddOuterWire(uplink bool, n int) {
	if n <= 0 {
		return
	}
	if uplink {
		c.outerWireUp.Add(uint64(n))
	} else {
		c.outerWireDown.Add(uint64(n))
	}
}

func (c *Collector) AddRepair(n int) {
	if n > 0 {
		c.repairBytes.Add(uint64(n))
	}
}

func (c *Collector) AddDuplicate(n int) {
	if n > 0 {
		c.duplicateBytes.Add(uint64(n))
	}
}

func (c *Collector) AddControl(n int) {
	if n > 0 {
		c.controlBytes.Add(uint64(n))
	}
}

func (c *Collector) AddReassemblyDrop(n uint64) { c.reassemblyDrops.Add(n) }
func (c *Collector) AddQueueDrop(n uint64)      { c.queueDrops.Add(n) }

func (c *Collector) SnapshotCounters() Counters {
	return Counters{
		UserPayloadDeliveredUp:   c.userDeliveredUp.Load(),
		UserPayloadDeliveredDown: c.userDeliveredDown.Load(),
		InnerIPBytesUp:           c.innerIPUp.Load(),
		InnerIPBytesDown:         c.innerIPDown.Load(),
		OuterWireBytesUp:         c.outerWireUp.Load(),
		OuterWireBytesDown:       c.outerWireDown.Load(),
		RepairBytes:              c.repairBytes.Load(),
		DuplicateBytes:           c.duplicateBytes.Load(),
		ControlBytes:             c.controlBytes.Load(),
		ReassemblyDrops:          c.reassemblyDrops.Load(),
		QueueDrops:               c.queueDrops.Load(),
		PacketsProcessed:         c.packetsTotal.Load(),
	}
}

func (c *Collector) RecordEvent(severity, category, msg string, now time.Time) {
	c.mu.Lock()
	idx := (c.evHead + c.evCount) % MaxEvents
	if c.evCount == MaxEvents {
		c.evHead = (c.evHead + 1) % MaxEvents
	} else {
		c.evCount++
	}
	c.evRing[idx] = Event{
		Timestamp: now.Unix(),
		Severity:  severity,
		Category:  category,
		Message:   msg,
	}
	c.mu.Unlock()
}

func (c *Collector) Events() []Event {
	c.mu.RLock()
	out := make([]Event, c.evCount)
	for i := 0; i < c.evCount; i++ {
		out[i] = c.evRing[(c.evHead+i)%MaxEvents]
	}
	c.mu.RUnlock()
	return out
}

// Sample computes a 1-second rate point and writes it into the ring buffer without
// retaining 3 maps per sample in memory.
func (c *Collector) Sample(now time.Time, reorderWaitMs float64, paths []PathMetricSnapshot) TimeSeriesPoint {
	cur := c.SnapshotCounters()
	c.mu.Lock()

	dt := now.Sub(c.lastSampleAt).Seconds()
	if dt <= 0.05 {
		dt = 1.0
	}
	rate := func(nowVal, prevVal uint64) float64 {
		if nowVal <= prevVal {
			return 0
		}
		return float64(nowVal-prevVal) * 8.0 / dt
	}
	pps := 0.0
	if cur.PacketsProcessed > c.lastSnap.PacketsProcessed {
		pps = float64(cur.PacketsProcessed-c.lastSnap.PacketsProcessed) / dt
	}

	idx := (c.histHead + c.histCount) % MaxHistoryPoints
	if c.histCount == MaxHistoryPoints {
		c.histHead = (c.histHead + 1) % MaxHistoryPoints
	} else {
		c.histCount++
	}
	slot := &c.histRing[idx]
	ps := slot.paths[:0]
	if cap(ps) < len(paths) {
		ps = make([]pathSample, 0, len(paths))
	}
	for _, p := range paths {
		ps = append(ps, pathSample{
			pathID:  p.PathID,
			rttMs:   p.SRTTMs,
			rateBps: p.DeliveryRateBps,
			lossPct: p.LossRate * 100.0,
		})
	}
	*slot = historyEntry{
		timestamp:            now.Unix(),
		userDeliveredUpBps:   rate(cur.UserPayloadDeliveredUp, c.lastSnap.UserPayloadDeliveredUp),
		userDeliveredDownBps: rate(cur.UserPayloadDeliveredDown, c.lastSnap.UserPayloadDeliveredDown),
		outerWireUpBps:       rate(cur.OuterWireBytesUp, c.lastSnap.OuterWireBytesUp),
		outerWireDownBps:     rate(cur.OuterWireBytesDown, c.lastSnap.OuterWireBytesDown),
		repairBps:            rate(cur.RepairBytes, c.lastSnap.RepairBytes),
		reorderWaitMs:        reorderWaitMs,
		pps:                  pps,
		paths:                ps,
	}
	c.lastSampleAt = now
	c.lastSnap = cur
	pt := slot.toPoint()
	c.mu.Unlock()
	return pt
}

func (c *Collector) History() []TimeSeriesPoint {
	c.mu.RLock()
	out := make([]TimeSeriesPoint, c.histCount)
	for i := 0; i < c.histCount; i++ {
		out[i] = c.histRing[(c.histHead+i)%MaxHistoryPoints].toPoint()
	}
	c.mu.RUnlock()
	return out
}

// ExportDiagnostics returns a redacted JSON diagnostic bundle (never includes secrets).
func (c *Collector) ExportDiagnostics(extra map[string]any) ([]byte, error) {
	bundle := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"counters":     c.SnapshotCounters(),
		"history":      c.History(),
		"events":       c.Events(),
	}
	for k, v := range extra {
		bundle[k] = v
	}
	return json.MarshalIndent(bundle, "", "  ")
}
