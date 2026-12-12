// SPDX-License-Identifier: GPL-3.0-or-later

package reassembly

import (
	"errors"
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	DefaultMaxMemoryBytes = 1536 * 1024 // 1.5 MiB slice of global RX buffer cap
	DefaultTimeout        = 150 * time.Millisecond
)

var (
	ErrConflictFragment = errors.New("reassembly: overlapping or mismatched fragment")
	ErrTooManyFragments = errors.New("reassembly: exceeds maximum fragment count")
	ErrMemoryExhausted  = errors.New("reassembly: memory budget exhausted")
)

// Key uniquely identifies a logical IP packet being reassembled.
type Key struct {
	SessionEpoch     uint32
	FlowID           uint64
	Direction        protocol.Direction
	FlowPacketNumber uint64
}

type fragSpan struct {
	start uint16
	end   uint16
}

type entry struct {
	key       Key
	createdAt time.Time
	buf       []byte
	spans     [protocol.MaxFragmentsPerPacket]fragSpan
	filled    int
	fragCount int
	totalLen  uint16
}

// Assembler performs authenticated, bounded encapsulation-layer fragment
// reassembly (§13.3). Incomplete packets are dropped on timeout and never
// emitted as partial fragments.
type Assembler struct {
	mu           sync.Mutex
	entries      map[Key]*entry
	usedBytes    int
	maxBytes     int
	timeout      time.Duration
	dropsMemory  uint64
	dropsTimeout uint64
	dropsInvalid uint64
	completed    uint64
}

func NewAssembler(maxBytes int, timeout time.Duration) *Assembler {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxMemoryBytes
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Assembler{
		entries:  make(map[Key]*entry),
		maxBytes: maxBytes,
		timeout:  timeout,
	}
}

// Push inserts an authenticated IPFragment. Returns the complete IP packet when
// all bytes [0, TotalLength) have arrived without conflict.
func (a *Assembler) Push(sessionEpoch uint32, dir protocol.Direction, f protocol.IPFragment, now time.Time) ([]byte, bool, error) {
	if f.TotalLength == 0 || int(f.TotalLength) > protocol.MaxInnerIPPacket ||
		len(f.Payload) == 0 || int(f.FragOffset)+len(f.Payload) > int(f.TotalLength) {
		a.mu.Lock()
		a.dropsInvalid++
		a.mu.Unlock()
		return nil, false, protocol.ErrInvalidFragment
	}

	key := Key{
		SessionEpoch:     sessionEpoch,
		FlowID:           f.FlowID,
		Direction:        dir,
		FlowPacketNumber: f.FlowPacketNumber,
	}
	start := f.FragOffset
	end := uint16(int(f.FragOffset) + len(f.Payload))

	a.mu.Lock()
	defer a.mu.Unlock()

	e, ok := a.entries[key]
	if !ok {
		if a.usedBytes+int(f.TotalLength) > a.maxBytes {
			// Try reaping expired entries first before rejecting.
			a.reapExpiredLocked(now)
			if a.usedBytes+int(f.TotalLength) > a.maxBytes {
				a.dropsMemory++
				return nil, false, ErrMemoryExhausted
			}
		}
		e = &entry{
			key:       key,
			totalLen:  f.TotalLength,
			buf:       make([]byte, f.TotalLength),
			createdAt: now,
		}
		a.entries[key] = e
		a.usedBytes += int(f.TotalLength)
	}

	if e.totalLen != f.TotalLength {
		a.dropsInvalid++
		return nil, false, ErrConflictFragment
	}

	// Exact duplicate fragment is ignored idempotently; partial overlap is rejected.
	for i := 0; i < e.fragCount; i++ {
		sp := e.spans[i]
		if sp.start == start && sp.end == end {
			return nil, false, nil
		}
		if start < sp.end && end > sp.start {
			a.dropsInvalid++
			return nil, false, ErrConflictFragment
		}
	}
	if e.fragCount >= protocol.MaxFragmentsPerPacket {
		a.deleteEntryLocked(key, e)
		a.dropsInvalid++
		return nil, false, ErrTooManyFragments
	}

	copy(e.buf[start:end], f.Payload)
	e.spans[e.fragCount] = fragSpan{start: start, end: end}
	e.filled += int(end - start)
	e.fragCount++

	if e.filled == int(e.totalLen) {
		pkt := e.buf
		a.deleteEntryLocked(key, e)
		a.completed++
		return pkt, true, nil
	}
	return nil, false, nil
}

// ReapExpired drops incomplete packets older than timeout.
func (a *Assembler) ReapExpired(now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reapExpiredLocked(now)
}

func (a *Assembler) reapExpiredLocked(now time.Time) int {
	dropped := 0
	for k, e := range a.entries {
		if now.Sub(e.createdAt) >= a.timeout {
			a.deleteEntryLocked(k, e)
			a.dropsTimeout++
			dropped++
		}
	}
	return dropped
}

func (a *Assembler) deleteEntryLocked(k Key, e *entry) {
	delete(a.entries, k)
	a.usedBytes -= int(e.totalLen)
	if a.usedBytes < 0 {
		a.usedBytes = 0
	}
}

type Stats struct {
	UsedBytes    int    `json:"used_bytes"`
	ActiveEntries int   `json:"active_entries"`
	Completed    uint64 `json:"completed"`
	DropsMemory  uint64 `json:"drops_memory"`
	DropsTimeout uint64 `json:"drops_timeout"`
	DropsInvalid uint64 `json:"drops_invalid"`
}

func (a *Assembler) Stats() Stats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Stats{
		UsedBytes:     a.usedBytes,
		ActiveEntries: len(a.entries),
		Completed:     a.completed,
		DropsMemory:   a.dropsMemory,
		DropsTimeout:  a.dropsTimeout,
		DropsInvalid:  a.dropsInvalid,
	}
}

// SplitPacket fragments an inner IP packet into <= MaxFragmentsPerPacket slices
// each bounded by maxFragPayload.
func SplitPacket(ipPkt []byte, maxFragPayload int) ([][]byte, []uint16, error) {
	if len(ipPkt) == 0 || len(ipPkt) > protocol.MaxInnerIPPacket || maxFragPayload <= 0 {
		return nil, nil, protocol.ErrInvalidFragment
	}
	count := (len(ipPkt) + maxFragPayload - 1) / maxFragPayload
	if count > protocol.MaxFragmentsPerPacket {
		return nil, nil, ErrTooManyFragments
	}
	parts := make([][]byte, 0, count)
	offsets := make([]uint16, 0, count)
	for off := 0; off < len(ipPkt); off += maxFragPayload {
		end := min(off+maxFragPayload, len(ipPkt))
		parts = append(parts, ipPkt[off:end])
		offsets = append(offsets, uint16(off))
	}
	return parts, offsets, nil
}
