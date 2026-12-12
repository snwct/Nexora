// SPDX-License-Identifier: GPL-3.0-or-later

package reorder

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	DefaultGlobalMaxBytes = 3 * 1024 * 1024 // 3 MiB shared RX reorder pool
	DefaultBulkFlowMax    = 1536 * 1024     // 1.5 MiB dynamic ceiling per active BULK flow
	DefaultOtherFlowMax   = 256 * 1024
	MaxForwardFPNJump     = 32768 // bounds spoofed/corrupted huge FPN jumps

	dedupWidth = 512 // 64 bytes per flow (down from 512 bytes)
	dedupWords = dedupWidth / 64
	dedupMask  = dedupWidth - 1
)

// compactDedup is a 512-packet sliding bitmap (64 bytes instead of 512 bytes).
type compactDedup struct {
	highest uint64
	bits    [dedupWords]uint64
}

func (w *compactDedup) isReplayed(seq uint64) bool {
	if seq == 0 {
		return true
	}
	if w.highest == 0 || seq > w.highest {
		return false
	}
	if w.highest-seq >= dedupWidth {
		return true
	}
	slot := seq & dedupMask
	return (w.bits[slot>>6] & (uint64(1) << (slot & 63))) != 0
}

func (w *compactDedup) mark(seq uint64) {
	if seq == 0 {
		return
	}
	if w.highest == 0 {
		w.highest = seq
		slot := seq & dedupMask
		w.bits[slot>>6] |= uint64(1) << (slot & 63)
		return
	}
	if seq > w.highest {
		diff := seq - w.highest
		if diff >= dedupWidth {
			w.bits = [dedupWords]uint64{}
		} else {
			for p := w.highest + 1; p <= seq; p++ {
				slot := p & dedupMask
				w.bits[slot>>6] &^= uint64(1) << (slot & 63)
			}
		}
		w.highest = seq
	} else if w.highest-seq >= dedupWidth {
		return
	}
	slot := seq & dedupMask
	w.bits[slot>>6] |= uint64(1) << (slot & 63)
}

type bufferedPacket struct {
	fpn        uint64
	payload    []byte
	arrivedAt  time.Time
	deadlineAt time.Time
}

// FlowBuffer handles per-flow deduplication and UNORDERED / BOUNDED_ORDERED
// delivery without any session-global head-of-line blocking.
type FlowBuffer struct {
	mu           sync.Mutex
	flowID       uint64
	budget       time.Duration
	globalUsed   *atomic.Int64
	globalMax    int64
	onPressure   func(needBytes int, requesterClass protocol.TrafficClass)
	nextExpected uint64
	dedup        compactDedup
	held         map[uint64]*bufferedPacket // lazily allocated on first out-of-order packet
	gapWaitSince time.Time

	deliveredPkts  uint64
	dupDropped     uint64
	expiredDropped uint64
	gapsSkipped    uint64
	lateDelivered  uint64
	queueDrops     uint64
	totalWaitMs    float64
	waitSamples    uint64

	flowMaxBytes int
	heldBytes    int
	mode         protocol.DeliveryMode
	class        protocol.TrafficClass
}

func NewFlowBuffer(
	flowID uint64,
	mode protocol.DeliveryMode,
	class protocol.TrafficClass,
	budget time.Duration,
	flowMaxBytes int,
	globalUsed *atomic.Int64,
	globalMax int64,
) *FlowBuffer {
	if budget <= 0 {
		budget = 120 * time.Millisecond
	}
	if flowMaxBytes <= 0 {
		if class == protocol.ClassBulk {
			flowMaxBytes = DefaultBulkFlowMax
		} else {
			flowMaxBytes = DefaultOtherFlowMax
		}
	}
	if globalUsed == nil {
		globalUsed = &atomic.Int64{}
	}
	if globalMax <= 0 {
		globalMax = DefaultGlobalMaxBytes
	}
	return &FlowBuffer{
		flowID:       flowID,
		mode:         mode,
		class:        class,
		budget:       budget,
		flowMaxBytes: flowMaxBytes,
		globalUsed:   globalUsed,
		globalMax:    globalMax,
		nextExpected: 1,
	}
}

// PushFast is a zero-allocation fast path for steady-state in-order or unordered
// packets: when only one packet is ready for immediate delivery, it returns
// (pkt, nil) without allocating a [][]byte slice.
func (b *FlowBuffer) PushFast(fpn uint64, payload []byte, now time.Time) (single []byte, batch [][]byte) {
	if fpn == 0 || len(payload) == 0 {
		return nil, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.dedup.isReplayed(fpn) {
		b.dupDropped++
		return nil, nil
	}
	if fpn > b.nextExpected+MaxForwardFPNJump {
		b.queueDrops++
		return nil, nil
	}

	if b.mode == protocol.DeliveryUnordered {
		b.dedup.mark(fpn)
		b.deliveredPkts++
		return payload, nil
	}

	if fpn < b.nextExpected {
		if b.class == protocol.ClassRealtime {
			b.expiredDropped++
			return nil, nil
		}
		b.dedup.mark(fpn)
		b.deliveredPkts++
		b.lateDelivered++
		return payload, nil
	}

	if fpn == b.nextExpected {
		b.dedup.mark(fpn)
		b.deliveredPkts++
		b.nextExpected++
		if len(b.held) == 0 {
			b.gapWaitSince = time.Time{}
			return payload, nil
		}
		out := make([][]byte, 1, 4)
		out[0] = payload
		out = b.drainContiguousLocked(out, now)
		if len(b.held) == 0 {
			b.gapWaitSince = time.Time{}
		}
		return nil, out
	}

	return nil, b.bufferOutOfOrderLocked(fpn, payload, now)
}

// Push accepts a complete logical IP packet identified by FlowPacketNumber and
// returns zero or more IP packets ready to write to TUN immediately.
func (b *FlowBuffer) Push(fpn uint64, payload []byte, now time.Time) [][]byte {
	single, batch := b.PushFast(fpn, payload, now)
	if single != nil {
		return [][]byte{single}
	}
	return batch
}

func (b *FlowBuffer) bufferOutOfOrderLocked(fpn uint64, payload []byte, now time.Time) [][]byte {
	if b.held != nil {
		if _, exists := b.held[fpn]; exists {
			b.dupDropped++
			return nil
		}
	}

	var out [][]byte
	sz := len(payload)
	for len(b.held) > 0 && b.heldBytes+sz > b.flowMaxBytes {
		out = b.advancePastOldestGapLocked(out, now)
	}
	if b.globalUsed.Load()+int64(sz) > b.globalMax && b.onPressure != nil && b.class < protocol.ClassBulk {
		b.mu.Unlock()
		b.onPressure(sz, b.class)
		b.mu.Lock()
		if b.dedup.isReplayed(fpn) {
			b.dupDropped++
			return out
		}
		if fpn < b.nextExpected {
			if b.class == protocol.ClassRealtime {
				b.expiredDropped++
				return out
			}
			b.dedup.mark(fpn)
			b.deliveredPkts++
			b.lateDelivered++
			return append(out, payload)
		}
		if fpn == b.nextExpected {
			b.dedup.mark(fpn)
			b.deliveredPkts++
			b.nextExpected++
			out = append(out, payload)
			out = b.drainContiguousLocked(out, now)
			if len(b.held) == 0 {
				b.gapWaitSince = time.Time{}
			}
			return out
		}
		if b.held != nil {
			if _, exists := b.held[fpn]; exists {
				b.dupDropped++
				return out
			}
		}
	}
	for len(b.held) > 0 && b.globalUsed.Load()+int64(sz) > b.globalMax {
		out = b.advancePastOldestGapLocked(out, now)
	}
	if b.heldBytes+sz > b.flowMaxBytes || b.globalUsed.Load()+int64(sz) > b.globalMax {
		b.queueDrops++
		return out
	}

	if b.held == nil {
		b.held = make(map[uint64]*bufferedPacket, 8)
	}
	cp := make([]byte, sz)
	copy(cp, payload)
	b.held[fpn] = &bufferedPacket{
		fpn:        fpn,
		payload:    cp,
		arrivedAt:  now,
		deadlineAt: now.Add(b.budget),
	}
	b.heldBytes += sz
	b.globalUsed.Add(int64(sz))
	if b.gapWaitSince.IsZero() {
		b.gapWaitSince = now
	}
	return out
}

// FlushExpired advances past any gap that exceeded ReorderBudgetMs so no flow
// ever stalls indefinitely.
func (b *FlowBuffer) FlushExpired(now time.Time) [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.held) == 0 || b.gapWaitSince.IsZero() {
		return nil
	}
	if now.Sub(b.gapWaitSince) < b.budget {
		return nil
	}
	var out [][]byte
	for len(b.held) > 0 && !b.gapWaitSince.IsZero() && now.Sub(b.gapWaitSince) >= b.budget {
		out = b.advancePastOldestGapLocked(out, now)
	}
	return out
}

func (b *FlowBuffer) trimBytes(targetBytes int, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	freed := 0
	for len(b.held) > 0 && freed < targetBytes {
		var minKey uint64
		first := true
		for k := range b.held {
			if first || k < minKey {
				minKey = k
				first = false
			}
		}
		pkt := b.held[minKey]
		delete(b.held, minKey)
		sz := len(pkt.payload)
		b.heldBytes -= sz
		b.globalUsed.Add(-int64(sz))
		b.queueDrops++
		freed += sz
	}
	b.recomputeGapWaitLocked()
	return freed
}

func (b *FlowBuffer) recomputeGapWaitLocked() {
	if len(b.held) == 0 {
		b.gapWaitSince = time.Time{}
		return
	}
	var earliest time.Time
	for _, pkt := range b.held {
		if earliest.IsZero() || pkt.arrivedAt.Before(earliest) {
			earliest = pkt.arrivedAt
		}
	}
	b.gapWaitSince = earliest
}

func (b *FlowBuffer) drainContiguousLocked(out [][]byte, now time.Time) [][]byte {
	for {
		pkt, ok := b.held[b.nextExpected]
		if !ok {
			break
		}
		delete(b.held, b.nextExpected)
		b.heldBytes -= len(pkt.payload)
		b.globalUsed.Add(-int64(len(pkt.payload)))
		waitMs := now.Sub(pkt.arrivedAt).Seconds() * 1000
		if waitMs > 0 {
			b.totalWaitMs += waitMs
			b.waitSamples++
		}
		b.dedup.mark(pkt.fpn)
		b.deliveredPkts++
		b.nextExpected++
		out = append(out, pkt.payload)
	}
	b.recomputeGapWaitLocked()
	return out
}

func (b *FlowBuffer) advancePastOldestGapLocked(out [][]byte, now time.Time) [][]byte {
	if len(b.held) == 0 {
		b.gapWaitSince = time.Time{}
		return out
	}
	var minKey uint64
	hasMin := false
	for k, pkt := range b.held {
		if k < b.nextExpected {
			delete(b.held, k)
			b.heldBytes -= len(pkt.payload)
			b.globalUsed.Add(-int64(len(pkt.payload)))
			b.expiredDropped++
			continue
		}
		if !hasMin || k < minKey {
			minKey = k
			hasMin = true
		}
	}
	if !hasMin {
		b.gapWaitSince = time.Time{}
		return out
	}
	if minKey > b.nextExpected {
		b.gapsSkipped += minKey - b.nextExpected
		b.nextExpected = minKey
	}
	return b.drainContiguousLocked(out, now)
}

func (b *FlowBuffer) Release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.heldBytes > 0 {
		b.globalUsed.Add(-int64(b.heldBytes))
		b.heldBytes = 0
	}
	if b.held != nil {
		clear(b.held)
	}
}

// Manager coordinates per-flow reorder buffers sharing a hard global memory cap.
type Manager struct {
	mu         sync.RWMutex
	buffers    map[uint64]*FlowBuffer
	globalUsed atomic.Int64
	globalMax  int64
}

func NewManager(globalMaxBytes int64) *Manager {
	if globalMaxBytes <= 0 {
		globalMaxBytes = DefaultGlobalMaxBytes
	}
	return &Manager{
		buffers:   make(map[uint64]*FlowBuffer),
		globalMax: globalMaxBytes,
	}
}

func (m *Manager) GetOrCreate(flowID uint64, mode protocol.DeliveryMode, class protocol.TrafficClass, budget time.Duration) *FlowBuffer {
	m.mu.RLock()
	fb, ok := m.buffers[flowID]
	m.mu.RUnlock()
	if ok {
		return fb
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if fb, ok := m.buffers[flowID]; ok {
		return fb
	}
	fb = NewFlowBuffer(flowID, mode, class, budget, 0, &m.globalUsed, m.globalMax)
	fb.onPressure = m.shedLowerPriority
	m.buffers[flowID] = fb
	return fb
}

func (m *Manager) shedLowerPriority(needBytes int, requesterClass protocol.TrafficClass) {
	m.mu.RLock()
	var victims []*FlowBuffer
	for _, fb := range m.buffers {
		if fb.class > requesterClass {
			victims = append(victims, fb)
		}
	}
	m.mu.RUnlock()
	now := time.Now()
	freed := 0
	for _, v := range victims {
		freed += v.trimBytes(needBytes-freed, now)
		if freed >= needBytes {
			break
		}
	}
}

func (m *Manager) Remove(flowID uint64) {
	m.mu.Lock()
	fb, ok := m.buffers[flowID]
	if ok {
		delete(m.buffers, flowID)
	}
	m.mu.Unlock()
	if ok {
		fb.Release()
	}
}

func (m *Manager) FlushAllExpired(now time.Time) map[uint64][][]byte {
	if m.globalUsed.Load() == 0 {
		return nil
	}
	m.mu.RLock()
	list := make([]*FlowBuffer, 0, len(m.buffers))
	for _, fb := range m.buffers {
		list = append(list, fb)
	}
	m.mu.RUnlock()
	var res map[uint64][][]byte
	for _, fb := range list {
		if pkts := fb.FlushExpired(now); len(pkts) > 0 {
			if res == nil {
				res = make(map[uint64][][]byte)
			}
			res[fb.flowID] = pkts
		}
	}
	return res
}

type AggregateStats struct {
	UsedBytes      int64   `json:"used_bytes"`
	MaxBytes       int64   `json:"max_bytes"`
	AvgWaitMs      float64 `json:"avg_wait_ms"`
	DuplicatesDrop uint64  `json:"duplicates_dropped"`
	GapsSkipped    uint64  `json:"gaps_skipped"`
	LateDelivered  uint64  `json:"late_delivered"`
	QueueDrops     uint64  `json:"queue_drops"`
}

func (m *Manager) Stats() AggregateStats {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := AggregateStats{
		UsedBytes: m.globalUsed.Load(),
		MaxBytes:  m.globalMax,
	}
	var totalWait float64
	var samples uint64
	for _, fb := range m.buffers {
		fb.mu.Lock()
		st.DuplicatesDrop += fb.dupDropped
		st.GapsSkipped += fb.gapsSkipped
		st.LateDelivered += fb.lateDelivered
		st.QueueDrops += fb.queueDrops
		totalWait += fb.totalWaitMs
		samples += fb.waitSamples
		fb.mu.Unlock()
	}
	if samples > 0 {
		st.AvgWaitMs = totalWait / float64(samples)
	}
	return st
}
