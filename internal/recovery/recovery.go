// SPDX-License-Identifier: GPL-3.0-or-later

package recovery

import (
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	DefaultMaxMemoryBytes = 2 * 1024 * 1024 // 2 MiB recovery cache cap
	ratioWindowDuration   = 5 * time.Second
	recBufPoolMax         = 2048
)

var (
	recPayloadPool = sync.Pool{New: func() any { b := make([]byte, recBufPoolMax); return &b }}
	recEntryPool   = sync.Pool{New: func() any { return new(Entry) }}
)

func allocRecPayload(sz int) ([]byte, *[]byte) {
	if sz <= recBufPoolMax {
		bp := recPayloadPool.Get().(*[]byte)
		return (*bp)[:sz], bp
	}
	return make([]byte, sz), nil
}

func freeRecEntry(e *Entry) {
	if e.poolBuf != nil {
		recPayloadPool.Put(e.poolBuf)
		e.poolBuf = nil
	}
	e.Payload = nil
	recEntryPool.Put(e)
}

// PacketID identifies one logical packet or encapsulation fragment for bounded ARQ.
type PacketID struct {
	FlowID           uint64
	FlowPacketNumber uint64
	FragOffset       uint16
}

// Entry holds a copy of a transmitted logical payload awaiting confirmation.
type Entry struct {
	ID           PacketID
	SentAt       time.Time
	Deadline     time.Time
	Payload      []byte
	poolBuf      *[]byte
	EgressID     uint32
	OriginalPath uint32
	Attempts     int
	MaxAttempts  int
	TotalLength  uint16 // 0 for unfragmented IP_DATA
	Class        protocol.TrafficClass
}

// Policy controls bounded recovery and explicit realtime duplication (§12.3).
type Policy struct {
	DefaultMaxAttempts int
	DefaultDeadline    time.Duration
	AllowRealtimeDup   bool
	MaxRepairByteRatio float64
}

func DefaultPolicy() Policy {
	return Policy{
		DefaultMaxAttempts: 1,
		DefaultDeadline:    150 * time.Millisecond,
		AllowRealtimeDup:   false,
		MaxRepairByteRatio: 0.15,
	}
}

func sanitizePolicy(p Policy) Policy {
	if p.DefaultDeadline <= 0 {
		p.DefaultDeadline = 150 * time.Millisecond
	}
	if p.MaxRepairByteRatio <= 0 || p.MaxRepairByteRatio > 1.0 {
		p.MaxRepairByteRatio = 0.15
	}
	if p.DefaultMaxAttempts < 0 {
		p.DefaultMaxAttempts = 0
	}
	return p
}

// Manager implements bounded, finite ARQ recovery over a sliding byte-ratio window.
// TCP degraded carriers bypass this manager completely (§12.3).
type Manager struct {
	mu          sync.Mutex
	policy      Policy
	entries     map[PacketID]*Entry
	usedBytes   int
	maxBytes    int
	repairBytes uint64
	dupBytes    uint64
	abandoned   uint64

	// Sliding window for repair/dup ratio enforcement so bulk bursts do not
	// bank unlimited future repair credit.
	winStart       time.Time
	winSentBytes   uint64
	winExtraBytes  uint64
	prevSentBytes  uint64
	prevExtraBytes uint64
}

func NewManager(maxBytes int, pol Policy) *Manager {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMemoryBytes
	}
	return &Manager{
		policy:   sanitizePolicy(pol),
		entries:  make(map[PacketID]*Entry),
		maxBytes: maxBytes,
	}
}

func (m *Manager) UpdatePolicy(pol Policy) {
	m.mu.Lock()
	m.policy = sanitizePolicy(pol)
	m.mu.Unlock()
}

func (m *Manager) rollWindowLocked(now time.Time) {
	if m.winStart.IsZero() {
		m.winStart = now
		return
	}
	elapsed := now.Sub(m.winStart)
	if elapsed >= 2*ratioWindowDuration {
		m.prevSentBytes = 0
		m.prevExtraBytes = 0
		m.winSentBytes = 0
		m.winExtraBytes = 0
		m.winStart = now
	} else if elapsed >= ratioWindowDuration {
		m.prevSentBytes = m.winSentBytes
		m.prevExtraBytes = m.winExtraBytes
		m.winSentBytes = 0
		m.winExtraBytes = 0
		m.winStart = now
	}
}

func (m *Manager) withinRatioLocked(extraBytes int, now time.Time) bool {
	m.rollWindowLocked(now)
	baseSent := m.prevSentBytes + m.winSentBytes
	baseExtra := m.prevExtraBytes + m.winExtraBytes
	// Allow small bootstrap allowance (8 KiB) before enforcing strict ratio.
	if baseSent < 8192 {
		return baseExtra+uint64(extraBytes) <= 8192
	}
	return float64(baseExtra+uint64(extraBytes))/float64(baseSent) <= m.policy.MaxRepairByteRatio
}

// CanDuplicateRealtime checks whether explicit realtime duplication is permitted
// without charging quota yet (caller invokes RecordDuplicateRealtime only after seal).
func (m *Manager) CanDuplicateRealtime(class protocol.TrafficClass, payloadLen int, now time.Time) bool {
	if class != protocol.ClassRealtime {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.policy.AllowRealtimeDup {
		return false
	}
	return m.withinRatioLocked(payloadLen, now)
}

// RecordDuplicateRealtime accounts for a realtime duplicate after transmission succeeds.
func (m *Manager) RecordDuplicateRealtime(payloadLen int, now time.Time) {
	if payloadLen <= 0 {
		return
	}
	m.mu.Lock()
	m.rollWindowLocked(now)
	m.dupBytes += uint64(payloadLen)
	m.winExtraBytes += uint64(payloadLen)
	m.mu.Unlock()
}

// Track stores a newly sent logical packet eligible for bounded recovery.
func (m *Manager) Track(e Entry, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rollWindowLocked(now)
	m.winSentBytes += uint64(len(e.Payload))

	if e.Class == protocol.ClassRealtime || e.Class == protocol.ClassBackground {
		return false
	}
	if e.MaxAttempts == 0 {
		e.MaxAttempts = m.policy.DefaultMaxAttempts
	}
	if e.MaxAttempts <= 0 {
		return false
	}
	if e.Deadline.IsZero() {
		e.Deadline = now.Add(m.policy.DefaultDeadline)
	}
	sz := len(e.Payload)
	if m.usedBytes+sz > m.maxBytes {
		m.reapExpiredLocked(now)
		if m.usedBytes+sz > m.maxBytes {
			return false
		}
	}
	cp, bp := allocRecPayload(sz)
	copy(cp, e.Payload)
	ent := recEntryPool.Get().(*Entry)
	*ent = e
	ent.Payload = cp
	ent.poolBuf = bp
	ent.SentAt = now
	if prev, ok := m.entries[e.ID]; ok {
		m.usedBytes -= len(prev.Payload)
		freeRecEntry(prev)
	}
	m.entries[e.ID] = ent
	m.usedBytes += sz
	return true
}

// Confirm removes a logical packet once acknowledged on any path.
func (m *Manager) Confirm(id PacketID) {
	m.mu.Lock()
	if e, ok := m.entries[id]; ok {
		m.deleteLocked(id, e)
	}
	m.mu.Unlock()
}

// ConfirmBatch removes multiple logical packets under a single lock acquisition.
func (m *Manager) ConfirmBatch(ids []PacketID) {
	if len(ids) == 0 {
		return
	}
	m.mu.Lock()
	for _, id := range ids {
		if e, ok := m.entries[id]; ok {
			m.deleteLocked(id, e)
		}
	}
	m.mu.Unlock()
}

// OnPacketLost evaluates whether a lost transmission qualifies for one timely,
// budgeted protocol-layer recovery attempt on another healthy path.
func (m *Manager) OnPacketLost(id PacketID, now time.Time) (*Entry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	if !ok {
		return nil, false
	}
	if now.After(e.Deadline) || e.Attempts >= e.MaxAttempts {
		m.deleteLocked(id, e)
		m.abandoned++
		return nil, false
	}
	if !m.withinRatioLocked(len(e.Payload), now) {
		m.deleteLocked(id, e)
		m.abandoned++
		return nil, false
	}
	e.Attempts++
	m.repairBytes += uint64(len(e.Payload))
	m.winExtraBytes += uint64(len(e.Payload))
	cp := *e
	cp.poolBuf = nil
	cp.Payload = append([]byte(nil), e.Payload...)
	return &cp, true
}

func (m *Manager) ReapExpired(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reapExpiredLocked(now)
}

func (m *Manager) reapExpiredLocked(now time.Time) int {
	n := 0
	for id, e := range m.entries {
		if now.After(e.Deadline) {
			m.deleteLocked(id, e)
			m.abandoned++
			n++
		}
	}
	return n
}

func (m *Manager) deleteLocked(id PacketID, e *Entry) {
	delete(m.entries, id)
	m.usedBytes -= len(e.Payload)
	if m.usedBytes < 0 {
		m.usedBytes = 0
	}
	freeRecEntry(e)
}

type Stats struct {
	UsedBytes   int    `json:"used_bytes"`
	Pending     int    `json:"pending"`
	RepairBytes uint64 `json:"repair_bytes"`
	DupBytes    uint64 `json:"duplicate_bytes"`
	Abandoned   uint64 `json:"abandoned"`
}

func (m *Manager) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Stats{
		UsedBytes:   m.usedBytes,
		Pending:     len(m.entries),
		RepairBytes: m.repairBytes,
		DupBytes:    m.dupBytes,
		Abandoned:   m.abandoned,
	}
}
