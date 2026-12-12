// SPDX-License-Identifier: GPL-3.0-or-later

package feedback

import (
	"math"
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
)

const (
	PacketLossThreshold    = 3
	MaxPacketLossThreshold = 16
	TimeLossThresholdNum   = 9
	TimeLossThresholdDen   = 8
	DefaultInitialRTT      = 50 * time.Millisecond
	DefaultMaxAckDelay     = 5 * time.Millisecond
	DefaultAckBatchTrigger = 2
	SteadyAckBatchTrigger  = 8
	SteadyAckWarmupPackets = 32
	MaxTrackedSentPackets  = 4096 // power of 2
	sentRingMask           = MaxTrackedSentPackets - 1
	MaxSpuriousHistory     = 2048 // power of 2
	spuriousWords          = MaxSpuriousHistory / 64
)

// AckReceiver tracks received packet numbers on one (PathID, PathEpoch, Direction)
// within a sliding window and generates merged PacketAck frames without ACK loops.
type AckReceiver struct {
	mu                sync.Mutex
	ranges            []protocol.AckRange // sorted descending by End
	largestRxAt       time.Time
	firstUnackedAt    time.Time
	maxAckDelay       time.Duration
	ackElicitingCount int
	ackBatchTrigger   int
	totalRx           uint64
	pathID            uint32
	pathEpoch         uint32
	direction         protocol.Direction
}

func NewAckReceiver(pathID, pathEpoch uint32, dir protocol.Direction) *AckReceiver {
	return &AckReceiver{
		pathID:          pathID,
		pathEpoch:       pathEpoch,
		direction:       dir,
		ranges:          make([]protocol.AckRange, 0, 8),
		maxAckDelay:     DefaultMaxAckDelay,
		ackBatchTrigger: DefaultAckBatchTrigger,
	}
}

// OnPacketReceived records an authenticated packet number. ACK-only packets
// (ackEliciting=false) are tracked in ranges but do not trigger an ACK send.
func (r *AckReceiver) OnPacketReceived(pn uint64, ackEliciting bool, now time.Time) {
	if pn == 0 {
		return
	}
	r.mu.Lock()
	if len(r.ranges) == 0 || pn > r.ranges[0].End {
		r.largestRxAt = now
	}
	r.insertRangeLocked(pn)
	if ackEliciting {
		if r.ackElicitingCount == 0 {
			r.firstUnackedAt = now
		}
		r.ackElicitingCount++
		r.totalRx++
	}
	r.mu.Unlock()
}

func (r *AckReceiver) insertRangeLocked(pn uint64) {
	// Fast path: monotonic in-order packet extends ranges[0].End directly.
	if len(r.ranges) > 0 && pn == r.ranges[0].End+1 {
		r.ranges[0].End = pn
		if r.ranges[0].End > security.ReplayWindowWidth {
			r.trimLocked(r.ranges[0].End - security.ReplayWindowWidth + 1)
		}
		return
	}
	inserted := false
	for i := range r.ranges {
		rng := &r.ranges[i]
		if pn >= rng.Start && pn <= rng.End {
			return
		}
		if pn == rng.End+1 {
			rng.End = pn
			inserted = true
			break
		}
		if pn+1 == rng.Start {
			rng.Start = pn
			inserted = true
			break
		}
		if pn > rng.End {
			r.ranges = append(r.ranges, protocol.AckRange{})
			copy(r.ranges[i+1:], r.ranges[i:])
			r.ranges[i] = protocol.AckRange{Start: pn, End: pn}
			inserted = true
			break
		}
	}
	if !inserted {
		r.ranges = append(r.ranges, protocol.AckRange{Start: pn, End: pn})
	}
	largest := r.ranges[0].End
	var minKeep uint64 = 1
	if largest > security.ReplayWindowWidth {
		minKeep = largest - security.ReplayWindowWidth + 1
	}
	r.trimLocked(minKeep)
}

func (r *AckReceiver) trimLocked(minKeep uint64) {
	out := r.ranges[:0]
	for _, rng := range r.ranges {
		if rng.End < minKeep {
			continue
		}
		if rng.Start < minKeep {
			rng.Start = minKeep
		}
		if len(out) > 0 && rng.End+1 >= out[len(out)-1].Start {
			if rng.Start < out[len(out)-1].Start {
				out[len(out)-1].Start = rng.Start
			}
			continue
		}
		out = append(out, rng)
		if len(out) >= protocol.MaxAckRanges {
			break
		}
	}
	r.ranges = out
}

// ShouldSendAck reports whether an ACK should be emitted now.
// During steady-state contiguous reception it coalesces up to SteadyAckBatchTrigger
// packets (capped by maxAckDelay=5ms) to cut reverse ACK PPS by 4x on half-duplex
// Wi-Fi links, while immediately reverting to ackBatchTrigger=2 on any gap or warmup.
func (r *AckReceiver) ShouldSendAck(now time.Time, immediate bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ranges) == 0 || r.ackElicitingCount == 0 {
		return false
	}
	if immediate {
		return true
	}
	trigger := r.ackBatchTrigger
	if len(r.ranges) == 1 && r.totalRx >= SteadyAckWarmupPackets && trigger < SteadyAckBatchTrigger {
		trigger = SteadyAckBatchTrigger
	}
	if r.ackElicitingCount >= trigger {
		return true
	}
	return !r.firstUnackedAt.IsZero() && now.Sub(r.firstUnackedAt) >= r.maxAckDelay
}

// PeekAck builds a PacketAck without clearing the pending trigger until CommitAck.
func (r *AckReceiver) PeekAck(now time.Time, crossPath bool) (protocol.PacketAck, bool) {
	return r.PeekAckInto(now, crossPath, nil)
}

// PeekAckInto builds a PacketAck copying ranges into dst[:0] to avoid heap allocation.
func (r *AckReceiver) PeekAckInto(now time.Time, crossPath bool, dst []protocol.AckRange) (protocol.PacketAck, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.ranges) == 0 {
		return protocol.PacketAck{}, false
	}
	delayUs := uint32(0)
	if !r.largestRxAt.IsZero() && now.After(r.largestRxAt) {
		d := now.Sub(r.largestRxAt).Microseconds()
		if d > math.MaxUint32 {
			d = math.MaxUint32
		}
		delayUs = uint32(d)
	}
	var flags uint8
	if crossPath {
		flags |= protocol.AckFlagCrossPath
	}
	var copied []protocol.AckRange
	if cap(dst) >= len(r.ranges) {
		copied = dst[:len(r.ranges)]
	} else {
		copied = make([]protocol.AckRange, len(r.ranges))
	}
	copy(copied, r.ranges)
	return protocol.PacketAck{
		AckPathID:    r.pathID,
		AckPathEpoch: r.pathEpoch,
		AckDirection: r.direction,
		Flags:        flags,
		LargestAcked: copied[0].End,
		AckDelayUs:   delayUs,
		Ranges:       copied,
	}, true
}

// CommitAck clears the pending ACK trigger after the ACK datagram is sealed.
func (r *AckReceiver) CommitAck() {
	r.mu.Lock()
	r.ackElicitingCount = 0
	r.firstUnackedAt = time.Time{}
	r.mu.Unlock()
}

// BuildAck builds and immediately commits an ACK frame.
func (r *AckReceiver) BuildAck(now time.Time, crossPath bool) (protocol.PacketAck, bool) {
	ack, ok := r.PeekAck(now, crossPath)
	if ok {
		r.CommitAck()
	}
	return ack, ok
}

// SentPacket holds bounded transmission metadata for loss detection, RTT, and recovery.
// Fields are packed to minimize struct padding.
type SentPacket struct {
	SentAt           time.Time
	PacketNumber     uint64
	FlowID           uint64
	FlowPacketNumber uint64
	DeliveredAtSend  uint64
	WireBytes        int
	FragOffset       uint16
	TotalLength      uint16
	AckEliciting     bool
	InFlight         bool
	IsProbe          bool // MTU probe: excluded from cwnd/lossEWMA per RFC 8899 §4.1
	IsRepair         bool
	IsControl        bool
	AppLimited       bool
}

type sentSlot struct {
	pkt    SentPacket
	active bool
}

// lostBitset tracks recently declared-lost PNs in a compact 256-byte sliding bitmap.
type lostBitset struct {
	highest uint64
	count   int
	bits    [spuriousWords]uint64
}

func (b *lostBitset) mark(pn uint64) {
	if pn == 0 {
		return
	}
	if b.highest == 0 {
		b.highest = pn
		slot := pn & (MaxSpuriousHistory - 1)
		b.bits[slot>>6] |= 1 << (slot & 63)
		b.count = 1
		return
	}
	if pn > b.highest {
		diff := pn - b.highest
		if diff >= MaxSpuriousHistory {
			b.bits = [spuriousWords]uint64{}
			b.count = 0
		} else {
			for p := b.highest + 1; p <= pn; p++ {
				slot := p & (MaxSpuriousHistory - 1)
				mask := uint64(1) << (slot & 63)
				if (b.bits[slot>>6] & mask) != 0 {
					b.bits[slot>>6] &^= mask
					b.count--
				}
			}
		}
		b.highest = pn
	} else if b.highest-pn >= MaxSpuriousHistory {
		return
	}
	slot := pn & (MaxSpuriousHistory - 1)
	mask := uint64(1) << (slot & 63)
	if (b.bits[slot>>6] & mask) == 0 {
		b.bits[slot>>6] |= mask
		b.count++
	}
}

func (b *lostBitset) testAndClear(pn uint64) bool {
	if b.count == 0 || b.highest == 0 || pn == 0 || pn > b.highest || b.highest-pn >= MaxSpuriousHistory {
		return false
	}
	slot := pn & (MaxSpuriousHistory - 1)
	mask := uint64(1) << (slot & 63)
	if (b.bits[slot>>6] & mask) == 0 {
		return false
	}
	b.bits[slot>>6] &^= mask
	b.count--
	return true
}

// AckOutcome summarizes packets acknowledged and declared lost by one PacketAck.
type AckOutcome struct {
	AckedPackets       []SentPacket
	LostPackets        []SentPacket
	SpuriousPackets    []uint64
	LargestAckedSentAt time.Time
	SamePathRTTSample  time.Duration
	CrossPathSample    time.Duration
	DeliveryRateBps    float64
	AckedBytes         int
	LostBytes          int
	MaxAckedWireBytes  int
	Valid              bool
}

func (o *AckOutcome) Reset() {
	o.AckedPackets = o.AckedPackets[:0]
	o.LostPackets = o.LostPackets[:0]
	o.SpuriousPackets = o.SpuriousPackets[:0]
	o.LargestAckedSentAt = time.Time{}
	o.SamePathRTTSample = 0
	o.CrossPathSample = 0
	o.DeliveryRateBps = 0
	o.AckedBytes = 0
	o.LostBytes = 0
	o.MaxAckedWireBytes = 0
	o.Valid = false
}

// PathStats exposes observable per-path directional measurements.
type PathStats struct {
	SRTT            time.Duration
	RTTVar          time.Duration
	MinRTT          time.Duration
	LatestRTT       time.Duration
	CrossPathRTT    time.Duration
	OneWayDelayEst  time.Duration
	DelayConfidence float64
	InFlightBytes   int
	LossRate        float64
	DeliveryRateBps float64
	SentPackets     uint64
	AckedPackets    uint64
	LostPackets     uint64
	SpuriousLosses  uint64
	PTOCount        int
	HighestSentPN   uint64
	LargestAckedPN  uint64
}

// PathTracker implements per-path, per-direction RTT estimation (separating
// same-path vs cross-path ACKs), RFC 9002 loss detection, PTO, and delivery rate
// backed by a zero-allocation O(1) power-of-2 ring buffer.
type PathTracker struct {
	mu sync.Mutex

	sent            []sentSlot // lazily allocated [MaxTrackedSentPackets]
	oldestPN        uint64
	activeCount     int
	declaredLost    lostBitset
	highestSent     uint64
	largestAcked    uint64
	inFlightBytes   int
	deliveredBytes  uint64
	rateWindowStart time.Time
	rateWindowBytes uint64
	deliveryRateBps float64

	sRTT            time.Duration
	rttVar          time.Duration
	minRTT          time.Duration
	latestRTT       time.Duration
	crossPathRTT    time.Duration
	rttSamples      uint64
	maxAckDelay     time.Duration
	lastAckElicitAt time.Time
	lastPTOAt       time.Time

	sentCount       uint64
	ackedCount      uint64
	lostCount       uint64
	spuriousCount   uint64
	packetThreshold uint64
	lossEWMA        float64

	ptoCount  int
	pathID    uint32
	pathEpoch uint32
	direction protocol.Direction
	hasRTT    bool
}

func NewPathTracker(pathID, pathEpoch uint32, dir protocol.Direction) *PathTracker {
	return &PathTracker{
		pathID:          pathID,
		pathEpoch:       pathEpoch,
		direction:       dir,
		sRTT:            DefaultInitialRTT,
		rttVar:          DefaultInitialRTT / 2,
		maxAckDelay:     DefaultMaxAckDelay,
		packetThreshold: PacketLossThreshold,
	}
}

// OnPacketSent registers a transmitted packet in this path's own PN space.
// Returns evictedInFlightBytes (if history ring evicted an old in-flight entry)
// so PathController releases matching inFlight bytes.
func (t *PathTracker) OnPacketSent(pkt SentPacket) (evictedInFlightBytes int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if pkt.PacketNumber == 0 {
		return 0
	}
	if pkt.PacketNumber > t.highestSent {
		t.highestSent = pkt.PacketNumber
	}
	t.sentCount++
	if (!pkt.AckEliciting && !pkt.InFlight) || pkt.IsProbe {
		return 0
	}
	if t.sent == nil {
		t.sent = make([]sentSlot, MaxTrackedSentPackets)
	}
	pkt.DeliveredAtSend = t.deliveredBytes
	idx := pkt.PacketNumber & sentRingMask
	if old := &t.sent[idx]; old.active {
		if old.pkt.InFlight {
			t.inFlightBytes -= old.pkt.WireBytes
			if t.inFlightBytes < 0 {
				t.inFlightBytes = 0
			}
			evictedInFlightBytes += old.pkt.WireBytes
		}
		old.active = false
		t.activeCount--
	}
	t.sent[idx] = sentSlot{pkt: pkt, active: true}
	t.activeCount++
	if t.oldestPN == 0 || pkt.PacketNumber < t.oldestPN {
		t.oldestPN = pkt.PacketNumber
	} else if pkt.PacketNumber >= MaxTrackedSentPackets && pkt.PacketNumber-MaxTrackedSentPackets+1 > t.oldestPN {
		t.oldestPN = pkt.PacketNumber - MaxTrackedSentPackets + 1
	}
	t.lastAckElicitAt = pkt.SentAt
	if pkt.InFlight {
		t.inFlightBytes += pkt.WireBytes
	}
	return evictedInFlightBytes
}

func (t *PathTracker) advanceOldestLocked() {
	if t.activeCount == 0 || t.sent == nil {
		t.oldestPN = 0
		return
	}
	for t.oldestPN <= t.highestSent {
		slot := &t.sent[t.oldestPN&sentRingMask]
		if slot.active && slot.pkt.PacketNumber == t.oldestPN {
			return
		}
		t.oldestPN++
	}
	t.oldestPN = 0
}

// OnAckReceived validates an incoming PacketAck for this path/direction,
// updates RTT, releases in-flight bytes, and runs O(acked) loss detection.
func (t *PathTracker) OnAckReceived(ack protocol.PacketAck, now time.Time) AckOutcome {
	var out AckOutcome
	t.OnAckReceivedInto(ack, now, &out)
	return out
}

// OnAckReceivedInto populates caller-provided outcome (resetting slices while
// reusing backing arrays for zero-allocation ACK processing).
func (t *PathTracker) OnAckReceivedInto(ack protocol.PacketAck, now time.Time, outcome *AckOutcome) {
	outcome.Reset()
	t.mu.Lock()
	defer t.mu.Unlock()

	if ack.AckPathID != t.pathID || ack.AckPathEpoch != t.pathEpoch || ack.AckDirection != t.direction {
		return
	}
	if ack.LargestAcked == 0 || ack.LargestAcked > t.highestSent || len(ack.Ranges) == 0 {
		return
	}
	for i, rng := range ack.Ranges {
		if rng.Start == 0 || rng.End < rng.Start || rng.End > t.highestSent {
			return
		}
		if i > 0 && rng.End >= ack.Ranges[i-1].Start {
			return
		}
	}

	outcome.Valid = true
	largestAdvanced := ack.LargestAcked > t.largestAcked
	crossPath := (ack.Flags & protocol.AckFlagCrossPath) != 0

	var highestNewlyAcked SentPacket
	hasHighest := false

	// Iterate ranges from lowest to highest so AckedPackets is naturally sorted ascending (no sort.Slice).
	// Clamp scan lower bound to oldestPN (when no declaredLost entries exist) so a 4096-wide cumulative
	// ACK range only visits actually unacknowledged PNs (O(newly_acked) instead of O(4096)!).
	if t.sent != nil && (t.activeCount > 0 || t.declaredLost.count > 0) {
		var minScan uint64 = 1
		if t.declaredLost.count == 0 {
			if t.oldestPN > 0 {
				minScan = t.oldestPN
			} else {
				minScan = t.highestSent + 1
			}
		} else {
			if t.highestSent > MaxTrackedSentPackets {
				minScan = t.highestSent - MaxTrackedSentPackets + 1
			}
			if t.declaredLost.highest > MaxSpuriousHistory && t.declaredLost.highest-MaxSpuriousHistory+1 < minScan {
				minScan = t.declaredLost.highest - MaxSpuriousHistory + 1
			}
		}
		for i := len(ack.Ranges) - 1; i >= 0; i-- {
			rng := ack.Ranges[i]
			if rng.End < minScan {
				continue
			}
			lo := rng.Start
			if lo < minScan {
				lo = minScan
			}
			hi := rng.End
			for pn := lo; pn <= hi; pn++ {
				slot := &t.sent[pn&sentRingMask]
				if slot.active && slot.pkt.PacketNumber == pn {
					pkt := slot.pkt
					slot.active = false
					t.activeCount--
					if pkt.InFlight {
						t.inFlightBytes -= pkt.WireBytes
						if t.inFlightBytes < 0 {
							t.inFlightBytes = 0
						}
						outcome.AckedBytes += pkt.WireBytes
					}
					if pkt.WireBytes > outcome.MaxAckedWireBytes {
						outcome.MaxAckedWireBytes = pkt.WireBytes
					}
					t.deliveredBytes += uint64(pkt.WireBytes)
					t.ackedCount++
					t.lossEWMA *= 0.96
					outcome.AckedPackets = append(outcome.AckedPackets, pkt)
					highestNewlyAcked = pkt
					hasHighest = true
				} else if t.declaredLost.count > 0 && t.declaredLost.testAndClear(pn) {
					t.spuriousCount++
					// Adapt packet-reordering threshold per RFC 9002 §6.1.1 so minor
					// Wi-Fi/ECMP UDP reordering does not keep causing false losses.
					if t.packetThreshold < MaxPacketLossThreshold {
						t.packetThreshold = min(t.packetThreshold+2, MaxPacketLossThreshold)
					}
					t.lossEWMA *= 0.85
					outcome.SpuriousPackets = append(outcome.SpuriousPackets, pn)
				}
			}
		}
		t.advanceOldestLocked()
	}

	if ack.LargestAcked > t.largestAcked {
		t.largestAcked = ack.LargestAcked
	}
	if len(outcome.AckedPackets) > 0 {
		t.ptoCount = 0
		t.lastPTOAt = time.Time{}
	}
	if hasHighest {
		outcome.LargestAckedSentAt = highestNewlyAcked.SentAt
	}

	// Update delivery rate estimate (reset window after idle gap > 1s).
	if outcome.AckedBytes > 0 {
		if t.rateWindowStart.IsZero() || now.Sub(t.rateWindowStart) > time.Second {
			t.rateWindowStart = now
			t.rateWindowBytes = uint64(outcome.AckedBytes)
		} else {
			t.rateWindowBytes += uint64(outcome.AckedBytes)
			elapsed := now.Sub(t.rateWindowStart)
			if elapsed >= 50*time.Millisecond {
				instBps := float64(t.rateWindowBytes*8) / elapsed.Seconds()
				if t.deliveryRateBps == 0 {
					t.deliveryRateBps = instBps
				} else if instBps > t.deliveryRateBps {
					// Track upward bandwidth probes and 5G surges rapidly.
					t.deliveryRateBps = 0.50*t.deliveryRateBps + 0.50*instBps
				} else {
					t.deliveryRateBps = 0.75*t.deliveryRateBps + 0.25*instBps
				}
				t.rateWindowStart = now
				t.rateWindowBytes = 0
			}
		}
		outcome.DeliveryRateBps = t.deliveryRateBps
	}

	// Update RTT strictly per RFC 9002 §5.1: only when LargestAcked strictly
	// advances and is itself newly acknowledged and ack-eliciting.
	if largestAdvanced && hasHighest &&
		highestNewlyAcked.PacketNumber == ack.LargestAcked &&
		highestNewlyAcked.AckEliciting &&
		now.After(highestNewlyAcked.SentAt) {
		rawRTT := now.Sub(highestNewlyAcked.SentAt)
		if crossPath {
			t.crossPathRTT = rawRTT
			outcome.CrossPathSample = rawRTT
		} else {
			t.updateRTTLocked(rawRTT, time.Duration(ack.AckDelayUs)*time.Microsecond)
			outcome.SamePathRTTSample = rawRTT
		}
	}

	// Run O(lost) per-path loss detection starting from oldestPN.
	t.detectLostLocked(now, &outcome.LostPackets, &outcome.LostBytes)
}

func (t *PathTracker) updateRTTLocked(latestRTT, ackDelay time.Duration) {
	if latestRTT <= 0 {
		latestRTT = time.Millisecond
	}
	t.latestRTT = latestRTT
	t.rttSamples++
	if !t.hasRTT {
		t.minRTT = latestRTT
		t.sRTT = latestRTT
		t.rttVar = latestRTT / 2
		t.hasRTT = true
		return
	}
	if latestRTT < t.minRTT {
		t.minRTT = latestRTT
	}
	if ackDelay > t.maxAckDelay {
		ackDelay = t.maxAckDelay
	}
	adjusted := latestRTT
	if adjusted > t.minRTT+ackDelay {
		adjusted -= ackDelay
	}
	diff := t.sRTT - adjusted
	if diff < 0 {
		diff = -diff
	}
	t.rttVar = (3*t.rttVar + diff) / 4
	t.sRTT = (7*t.sRTT + adjusted) / 8
}

func (t *PathTracker) lossDelayLocked() time.Duration {
	base := t.sRTT
	if t.latestRTT > base {
		base = t.latestRTT
	}
	d := (base * TimeLossThresholdNum) / TimeLossThresholdDen
	if d < time.Millisecond {
		d = time.Millisecond
	}
	return d
}

// DetectTimeouts runs time-threshold loss detection independent of incoming ACKs.
func (t *PathTracker) DetectTimeouts(now time.Time) []SentPacket {
	t.mu.Lock()
	defer t.mu.Unlock()
	var lost []SentPacket
	var lostBytes int
	t.detectLostLocked(now, &lost, &lostBytes)
	return lost
}

func (t *PathTracker) detectLostLocked(now time.Time, out *[]SentPacket, lostBytes *int) {
	if t.largestAcked == 0 || t.activeCount == 0 || t.sent == nil || t.oldestPN == 0 {
		return
	}
	lossDelay := t.lossDelayLocked()
	lostSendTime := now.Add(-lossDelay)

	limit := t.largestAcked
	if limit > t.highestSent {
		limit = t.highestSent
	}
	pktThresh := t.packetThreshold
	if pktThresh < PacketLossThreshold {
		pktThresh = PacketLossThreshold
	}
	// Because PNs are sent monotonically in time, once a live packet is neither
	// packet-threshold-lost nor time-threshold-lost, no higher PN can be lost.
	for pn := t.oldestPN; pn <= limit; pn++ {
		slot := &t.sent[pn&sentRingMask]
		if !slot.active || slot.pkt.PacketNumber != pn {
			continue
		}
		pktLost := (t.largestAcked >= pn+pktThresh) || !slot.pkt.SentAt.After(lostSendTime)
		if !pktLost {
			break
		}
		pkt := slot.pkt
		slot.active = false
		t.activeCount--
		if pkt.InFlight {
			t.inFlightBytes -= pkt.WireBytes
			if t.inFlightBytes < 0 {
				t.inFlightBytes = 0
			}
			*lostBytes += pkt.WireBytes
		}
		t.lostCount++
		t.lossEWMA = 0.96*t.lossEWMA + 0.04
		t.declaredLost.mark(pn)
		*out = append(*out, pkt)
	}
	t.advanceOldestLocked()
}

// CheckPTO reports whether a Probe Timeout has fired while ack-eliciting packets
// remain unacknowledged.
func (t *PathTracker) CheckPTO(now time.Time) (fired bool, ptoCount int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.activeCount == 0 {
		return false, t.ptoCount
	}
	pto := t.ptoDurationLocked()
	var ref time.Time
	if t.ptoCount > 0 && !t.lastPTOAt.IsZero() {
		ref = t.lastPTOAt
	} else {
		t.advanceOldestLocked()
		if t.oldestPN > 0 && t.sent != nil {
			slot := &t.sent[t.oldestPN&sentRingMask]
			if slot.active && slot.pkt.PacketNumber == t.oldestPN {
				ref = slot.pkt.SentAt
			}
		}
		if ref.IsZero() {
			ref = t.lastAckElicitAt
		}
	}
	if ref.IsZero() || now.Sub(ref) < pto {
		return false, t.ptoCount
	}
	t.ptoCount++
	t.lastPTOAt = now
	return true, t.ptoCount
}

// DrainAllInFlightAsLost releases all remaining tracked packets when a path
// transitions to StateFailed so recovery can re-send them on healthy paths.
func (t *PathTracker) DrainAllInFlightAsLost() (lost []SentPacket, lostBytes int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.activeCount == 0 || t.sent == nil {
		return nil, 0
	}
	lost = make([]SentPacket, 0, t.activeCount)
	for pn := t.oldestPN; pn <= t.highestSent; pn++ {
		slot := &t.sent[pn&sentRingMask]
		if !slot.active || slot.pkt.PacketNumber != pn {
			continue
		}
		if slot.pkt.InFlight {
			lostBytes += slot.pkt.WireBytes
		}
		lost = append(lost, slot.pkt)
		slot.active = false
	}
	t.activeCount = 0
	t.oldestPN = 0
	t.inFlightBytes = 0
	return lost, lostBytes
}

func (t *PathTracker) ptoDurationLocked() time.Duration {
	v := 4 * t.rttVar
	if v < time.Millisecond {
		v = time.Millisecond
	}
	base := t.sRTT + v + t.maxAckDelay
	shift := min(t.ptoCount, 4)
	return base << shift
}

// Stats returns a snapshot of directional path metrics.
func (t *PathTracker) Stats() PathStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	conf := 0.2
	if t.hasRTT {
		conf = math.Min(1.0, 0.35+float64(t.rttSamples)*0.08)
	}
	return PathStats{
		SRTT:            t.sRTT,
		RTTVar:          t.rttVar,
		MinRTT:          t.minRTT,
		LatestRTT:       t.latestRTT,
		CrossPathRTT:    t.crossPathRTT,
		OneWayDelayEst:  t.sRTT / 2,
		DelayConfidence: conf,
		InFlightBytes:   t.inFlightBytes,
		LossRate:        t.lossEWMA,
		DeliveryRateBps: t.deliveryRateBps,
		SentPackets:     t.sentCount,
		AckedPackets:    t.ackedCount,
		LostPackets:     t.lostCount,
		SpuriousLosses:  t.spuriousCount,
		PTOCount:        t.ptoCount,
		HighestSentPN:   t.highestSent,
		LargestAckedPN:  t.largestAcked,
	}
}
