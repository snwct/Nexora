// SPDX-License-Identifier: GPL-3.0-or-later

package congestion

import (
	"math"
	"sync"
	"time"
)

const (
	DefaultMaxDatagram   = 1280
	InitialCwndPackets   = 10
	MinCwndPackets       = 2
	DefaultPacingGain    = 1.25
	LossBetaNumerator    = 7 // 0.7 conservative NewReno reduction for wireless/multi-WAN links
	LossBetaDenominator  = 10
	MinPacingRateBytesPS = 64 * 1024 // 512 Kbps floor so paths can always probe
)

// PathStateInput feeds a path's current congestion state into the CouplingCoordinator.
type PathStateInput struct {
	PathID      uint32
	CwndBytes   float64
	RTTSeconds  float64
	MaxDatagram float64
	SharedGroup string
	Independent bool
}

// CouplingCoordinator computes RFC 6356-inspired byte-adapted LIA growth
// scales across paths sharing a bottleneck group without ever overwriting
// a PathController's cwnd directly (§11.4).
type CouplingCoordinator struct {
	mu     sync.RWMutex
	alphas map[uint32]float64
	groups map[string][]PathStateInput
}

func NewCouplingCoordinator() *CouplingCoordinator {
	return &CouplingCoordinator{
		alphas: make(map[uint32]float64, 8),
		groups: make(map[string][]PathStateInput, 4),
	}
}

// Recompute updates per-path growth factors for paths grouped by SharedGroup.
func (c *CouplingCoordinator) Recompute(inputs []PathStateInput) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, s := range c.groups {
		c.groups[k] = s[:0]
	}
	clear(c.alphas)

	for _, in := range inputs {
		if in.Independent {
			c.alphas[in.PathID] = 1.0
			continue
		}
		g := in.SharedGroup
		if g == "" {
			g = "default-coupled"
		}
		c.groups[g] = append(c.groups[g], in)
	}

	for _, members := range c.groups {
		if len(members) == 0 {
			continue
		}
		if len(members) == 1 {
			c.alphas[members[0].PathID] = 1.0
			continue
		}
		var cwndTotal float64
		var maxRatio float64
		var sumRate float64
		for _, m := range members {
			rtt := math.Max(m.RTTSeconds, 0.001)
			cwnd := math.Max(m.CwndBytes, m.MaxDatagram*MinCwndPackets)
			cwndTotal += cwnd
			ratio := cwnd / (rtt * rtt)
			if ratio > maxRatio {
				maxRatio = ratio
			}
			sumRate += cwnd / rtt
		}
		alpha := 1.0
		if sumRate > 0 {
			alpha = cwndTotal * maxRatio / (sumRate * sumRate)
		}
		if alpha < 0.15 {
			alpha = 0.15
		}
		if alpha > 1.0 {
			alpha = 1.0
		}
		for _, m := range members {
			scale := math.Min(1.0, alpha*(m.CwndBytes/math.Max(cwndTotal, 1.0)))
			if scale < 0.15 {
				scale = 0.15
			}
			c.alphas[m.PathID] = scale
		}
	}
}

// GrowthScale returns the coordinator's current coupled growth multiplier for pathID.
func (c *CouplingCoordinator) GrowthScale(pathID uint32) float64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if v, ok := c.alphas[pathID]; ok {
		return v
	}
	return 1.0
}

// PathController is the sole owner of cwnd, ssthresh, recovery state, and pacing
// for a single native UDP path direction (§11.4).
type PathController struct {
	mu sync.Mutex

	pathID          uint32
	maxDatagram     int
	cwnd            float64
	ssthresh        float64
	priorCwnd       float64
	priorSSThresh   float64
	minCwnd         float64
	maxCwnd         float64
	inFlight        int
	recoveryStartAt time.Time
	pacingRateBps    float64 // bytes per second
	nextSendAt       time.Time
	lastSRTT         time.Duration
	minRTT           time.Duration
	minRTTCur        time.Duration
	minRTTPrev       time.Duration
	minRTTWinStart   time.Time
	bwCurBytesPS     float64
	bwPrevBytesPS    float64
	bwWinStart       time.Time
	probeCycleIdx    int
	probePhaseAt     time.Time
	lastDelayBackoff time.Time
	coordinator      *CouplingCoordinator
}

func NewPathController(pathID uint32, maxDatagram int, coord *CouplingCoordinator) *PathController {
	if maxDatagram <= 0 {
		maxDatagram = DefaultMaxDatagram
	}
	initCwnd := float64(InitialCwndPackets * maxDatagram)
	return &PathController{
		pathID:        pathID,
		maxDatagram:   maxDatagram,
		cwnd:          initCwnd,
		ssthresh:      math.MaxFloat64,
		minCwnd:       float64(MinCwndPackets * maxDatagram),
		maxCwnd:       8 * 1024 * 1024,
		pacingRateBps: 2.0 * initCwnd / 0.05,
		lastSRTT:      50 * time.Millisecond,
		coordinator:   coord,
	}
}

func (p *PathController) SetMaxDatagram(sz int) {
	if sz <= 0 {
		return
	}
	p.mu.Lock()
	p.maxDatagram = sz
	p.minCwnd = float64(MinCwndPackets * sz)
	if p.cwnd < p.minCwnd {
		p.cwnd = p.minCwnd
	}
	p.mu.Unlock()
}

// CanSend reports whether adding wireBytes fits within cwnd.
func (p *PathController) CanSend(wireBytes int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return float64(p.inFlight+wireBytes) <= p.cwnd
}

// NextSendTime returns the pacer's earliest permitted transmit instant.
func (p *PathController) NextSendTime(now time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.nextSendAt.Before(now) {
		return now
	}
	return p.nextSendAt
}

// BurstLead returns the permitted pacing burst tolerance (min 2ms, up to 4
// datagrams capped at 10ms) so initial slow-start windows are not artificially
// stalled while steady-state high-rate paths remain smoothly paced.
func (p *PathController) BurstLead() time.Duration {
	p.mu.Lock()
	rate := math.Max(p.pacingRateBps, MinPacingRateBytesPS)
	burstBytes := float64(4 * p.maxDatagram)
	p.mu.Unlock()
	d := time.Duration(burstBytes / rate * float64(time.Second))
	if d < 2*time.Millisecond {
		return 2 * time.Millisecond
	}
	if d > 10*time.Millisecond {
		return 10 * time.Millisecond
	}
	return d
}

// OnPacketSent accounts for in-flight bytes and advances the pacer schedule
// for congestion-controlled (inFlight) packets per RFC 9002.
func (p *PathController) OnPacketSent(now time.Time, wireBytes int, inFlight bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !inFlight {
		return
	}
	p.inFlight += wireBytes
	rate := math.Max(p.pacingRateBps, MinPacingRateBytesPS)
	interval := time.Duration(float64(wireBytes) / rate * float64(time.Second))
	base := p.nextSendAt
	if base.Before(now) {
		base = now
	}
	p.nextSendAt = base.Add(interval)
	if maxAhead := now.Add(25 * time.Millisecond); p.nextSendAt.After(maxAhead) {
		p.nextSendAt = maxAhead
	}
}

// ReleaseInFlight decrements inFlight when sent-history eviction drops an old record.
func (p *PathController) ReleaseInFlight(bytes int) {
	if bytes <= 0 {
		return
	}
	p.mu.Lock()
	p.inFlight -= bytes
	if p.inFlight < 0 {
		p.inFlight = 0
	}
	p.mu.Unlock()
}

// UpdateDeliveryRate feeds measured path delivery rate and baseline minRTT so
// ProbeBW tracks true link capacity (both fixed broadband and volatile 5G) while
// keeping standing queue delay low.
func (p *PathController) UpdateDeliveryRate(deliveryRateBps float64, minRTT time.Duration, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if minRTT > 0 {
		if p.minRTT == 0 || minRTT < p.minRTT {
			p.minRTT = minRTT
		}
		if p.minRTTCur == 0 || minRTT < p.minRTTCur {
			p.minRTTCur = minRTT
		}
	}
	if p.minRTTWinStart.IsZero() {
		p.minRTTWinStart = now
	} else if elapsed := now.Sub(p.minRTTWinStart); elapsed >= 30*time.Second {
		p.minRTTPrev = p.minRTTCur
		p.minRTTCur = p.lastSRTT
		p.minRTTWinStart = now
		p.recomputeMinRTTLocked()
	} else if elapsed >= 15*time.Second {
		p.minRTTPrev = p.minRTTCur
		p.minRTTCur = 0
		p.minRTTWinStart = now
		p.recomputeMinRTTLocked()
	}
	if deliveryRateBps <= 0 {
		return
	}
	bwBytesPS := deliveryRateBps / 8.0
	if p.bwWinStart.IsZero() {
		p.bwWinStart = now
	} else if elapsed := now.Sub(p.bwWinStart); elapsed >= 10*time.Second {
		p.bwPrevBytesPS = 0
		p.bwCurBytesPS = 0
		p.bwWinStart = now
	} else if elapsed >= 5*time.Second {
		p.bwPrevBytesPS = p.bwCurBytesPS
		p.bwCurBytesPS = 0
		p.bwWinStart = now
	}
	// Only accept delivery-rate samples as capacity indicators when the path has
	// meaningful in-flight volume (or exceeds current peak) so idle/half-loaded
	// flows never artificially depress estimated capacity.
	if bwBytesPS > p.bwCurBytesPS && (float64(p.inFlight) >= 0.45*p.cwnd || p.inFlight >= 16*p.maxDatagram || bwBytesPS > p.bwMaxLocked()) {
		p.bwCurBytesPS = bwBytesPS
	}
	p.advanceProbePhaseLocked(now)
	p.updatePacingLocked()
}

func (p *PathController) advanceProbePhaseLocked(now time.Time) {
	refRTT := p.lastSRTT
	if refRTT <= 0 {
		refRTT = p.minRTT
	}
	// Each phase spans >= 100ms (at least two 50ms delivery-rate windows) so
	// ProbeUp measurements capture newly available capacity cleanly.
	phaseDur := max(3*refRTT, 100*time.Millisecond)
	if phaseDur > 200*time.Millisecond {
		phaseDur = 200 * time.Millisecond
	}
	if p.probePhaseAt.IsZero() {
		p.probePhaseAt = now
		return
	}
	if now.Sub(p.probePhaseAt) >= phaseDur {
		p.probeCycleIdx = (p.probeCycleIdx + 1) % 6
		p.probePhaseAt = now
	}
}

func (p *PathController) queueThresholdsLocked() (queueThresh, backoffThresh time.Duration) {
	// Account for normal Wi-Fi TXOP / ACK-batching jitter (typically 6-10ms above
	// lucky minRTT samples) while keeping real bufferbloat tightly bounded on
	// both fixed broadband and 5G links.
	queueThresh = max(14*time.Millisecond, p.minRTT/2)
	backoffThresh = max(24*time.Millisecond, p.minRTT)
	return queueThresh, backoffThresh
}

func (p *PathController) bwMaxLocked() float64 {
	if p.bwCurBytesPS >= p.bwPrevBytesPS {
		return p.bwCurBytesPS
	}
	return p.bwPrevBytesPS
}

func (p *PathController) recomputeMinRTTLocked() {
	var best time.Duration
	if p.minRTTCur > 0 {
		best = p.minRTTCur
	}
	if p.minRTTPrev > 0 && (best == 0 || p.minRTTPrev < best) {
		best = p.minRTTPrev
	}
	if best > 0 {
		p.minRTT = best
	}
}

// OnAck updates cwnd (Startup or ProbeBW congestion avoidance with delay-gradient
// queue protection) and pacing rate.
func (p *PathController) OnAck(ackedBytes int, sRTT time.Duration, largestAckedSentAt time.Time, appLimited bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ackedBytes > 0 {
		p.inFlight -= ackedBytes
		if p.inFlight < 0 {
			p.inFlight = 0
		}
	}
	if sRTT > 0 {
		p.lastSRTT = sRTT
		if p.minRTTCur == 0 || sRTT < p.minRTTCur {
			p.minRTTCur = sRTT
			p.recomputeMinRTTLocked()
		}
	}
	p.advanceProbePhaseLocked(now)

	// Delay-gradient queue protection: if standing queue delay exceeds the
	// radio-jitter-aware backoff threshold (e.g. saturated link or 5G rate drop),
	// gently trim cwnd before severe bufferbloat or tail-drop occurs.
	standingDelay := time.Duration(0)
	if p.minRTT > 0 && p.lastSRTT > p.minRTT {
		standingDelay = p.lastSRTT - p.minRTT
	}
	queueThresh, backoffThresh := p.queueThresholdsLocked()
	if standingDelay > backoffThresh && p.cwnd > p.minCwnd*4 {
		backoffInterval := max(2*p.lastSRTT, 30*time.Millisecond)
		if p.lastDelayBackoff.IsZero() || now.Sub(p.lastDelayBackoff) >= backoffInterval {
			p.lastDelayBackoff = now
			p.cwnd = math.Max(p.minCwnd*4, p.cwnd*0.88)
			if p.cwnd < p.ssthresh {
				p.ssthresh = p.cwnd
			}
			p.updatePacingLocked()
			return
		}
	}

	inRecovery := !p.recoveryStartAt.IsZero() && !largestAckedSentAt.IsZero() && !largestAckedSentAt.After(p.recoveryStartAt)
	if !appLimited && !inRecovery && ackedBytes > 0 {
		if p.cwnd < p.ssthresh {
			p.cwnd += float64(ackedBytes)
		} else {
			scale := 1.0
			if p.coordinator != nil {
				scale = p.coordinator.GrowthScale(p.pathID)
			}
			inc := scale * float64(p.maxDatagram) * float64(ackedBytes) / math.Max(p.cwnd, p.minCwnd)
			// Scalable ProbeUp when the bottleneck has no real standing queue and no
			// recent loss or delay backoff: allows volatile 5G surges (e.g. 15M->150M)
			// and single-flow ramp-ups on Wi-Fi/broadband to reclaim full capacity
			// within ~0.5-1.0s instead of creeping linearly at +1 MSS/RTT.
			quietLoss := p.recoveryStartAt.IsZero() || now.Sub(p.recoveryStartAt) >= 400*time.Millisecond
			quietDelay := p.lastDelayBackoff.IsZero() || now.Sub(p.lastDelayBackoff) >= 300*time.Millisecond
			if p.minRTT > 0 && standingDelay < queueThresh && quietLoss && quietDelay {
				var probeFrac float64
				if p.probeCycleIdx == 0 {
					probeFrac = 0.25 * scale
				} else if p.probeCycleIdx >= 2 && standingDelay < (queueThresh*2)/3 {
					probeFrac = 0.10 * scale
				}
				if multInc := probeFrac * float64(ackedBytes); multInc > inc {
					inc = multInc
				}
			}
			p.cwnd += inc
			// Only apply BDP ceiling when standing queue confirms the bottleneck is
			// actually saturated; use max(sRTT, minRTT) so Wi-Fi ACK jitter does not
			// under-estimate BDP.
			if bw := p.bwMaxLocked(); bw > 0 && p.minRTT > 0 && standingDelay >= queueThresh {
				mult := 1.8
				if p.probeCycleIdx == 0 {
					mult = 2.2
				}
				bdpRTT := max(p.lastSRTT, p.minRTT)
				bdpCap := math.Max(mult*bw*bdpRTT.Seconds(), 96*1024)
				if p.cwnd > bdpCap {
					p.cwnd = bdpCap
				}
			}
		}
		if p.cwnd > p.maxCwnd {
			p.cwnd = p.maxCwnd
		}
	}
	p.updatePacingLocked()
}

// OnLoss reduces cwnd at most once per recovery window (NewReno style) and
// releases lost bytes from inFlight.
func (p *PathController) OnLoss(lostBytes int, latestLostSentAt time.Time, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lostBytes > 0 {
		p.inFlight -= lostBytes
		if p.inFlight < 0 {
			p.inFlight = 0
		}
	}
	if !p.recoveryStartAt.IsZero() && !latestLostSentAt.After(p.recoveryStartAt) {
		return
	}
	p.recoveryStartAt = now
	p.priorCwnd = p.cwnd
	p.priorSSThresh = p.ssthresh
	p.cwnd = math.Max(p.minCwnd, p.cwnd*LossBetaNumerator/LossBetaDenominator)
	p.ssthresh = p.cwnd
	p.updatePacingLocked()
}

// OnSpuriousLoss undoes the most recent cwnd reduction when packets declared
// lost via packet-threshold reordering arrive shortly thereafter (RFC 5682),
// while capping ssthresh once cwnd is large to avoid re-entering unbounded slow start.
func (p *PathController) OnSpuriousLoss(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.priorCwnd <= 0 || p.recoveryStartAt.IsZero() {
		return
	}
	undoWindow := max(4*p.lastSRTT, 200*time.Millisecond)
	if now.Sub(p.recoveryStartAt) <= undoWindow {
		if p.priorCwnd > p.cwnd {
			p.cwnd = p.priorCwnd
		}
		if p.priorSSThresh > p.ssthresh {
			if p.priorSSThresh > 512*1024 && p.cwnd >= 128*1024 {
				p.ssthresh = p.cwnd
			} else {
				p.ssthresh = p.priorSSThresh
			}
		}
		p.recoveryStartAt = time.Time{}
		p.updatePacingLocked()
	}
	p.priorCwnd = 0
	p.priorSSThresh = 0
}

// ExitSlowStartIfInflated exits slow start early (HyStart style) once queuing
// delay builds above baseline minRTT, preventing Wi-Fi/access bufferbloat bursts.
func (p *PathController) ExitSlowStartIfInflated(sRTT, minRTT time.Duration) {
	if sRTT <= 0 || minRTT <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cwnd < p.ssthresh && p.cwnd >= 64*1024 {
		if sRTT > minRTT+15*time.Millisecond && sRTT > minRTT*2 {
			p.ssthresh = p.cwnd
			p.updatePacingLocked()
		}
	}
}

func (p *PathController) updatePacingLocked() {
	// Pace using smoothed RTT (not minRTT) so Wi-Fi/cellular jitter does not
	// create 2-3x micro-bursts above cwnd/sRTT that overflow access AP queues.
	baseRTT := p.lastSRTT
	if baseRTT <= 0 {
		baseRTT = p.minRTT
	}
	rttSec := math.Max(baseRTT.Seconds(), 0.001)
	gain := DefaultPacingGain
	standingDelay := time.Duration(0)
	if p.minRTT > 0 && p.lastSRTT > p.minRTT {
		standingDelay = p.lastSRTT - p.minRTT
	}
	queueThresh, backoffThresh := p.queueThresholdsLocked()
	if p.cwnd < p.ssthresh {
		gain = 2.0
	} else {
		switch p.probeCycleIdx {
		case 0:
			// ProbeUp: probe 35% above current estimate to capture free/5G capacity.
			gain = 1.35
		case 1:
			// Drain: if real queue built up during ProbeUp, drain at 0.85x.
			if standingDelay >= queueThresh {
				gain = 0.85
			} else {
				gain = 1.10
			}
		default:
			if standingDelay >= backoffThresh {
				gain = 0.90
			} else {
				gain = 1.12
			}
		}
	}
	rate := gain * p.cwnd / rttSec
	// Only clamp pacing to bwMax when real standing queue confirms bottleneck
	// saturation (never self-throttle a half-loaded Wi-Fi/broadband path!).
	if p.cwnd >= p.ssthresh && p.minRTT > 0 && standingDelay >= queueThresh {
		if bw := p.bwMaxLocked(); bw > 0 {
			bwCap := math.Max(gain*bw, 4*1024*1024)
			if rate > bwCap {
				rate = bwCap
			}
		}
	}
	if rate < MinPacingRateBytesPS {
		rate = MinPacingRateBytesPS
	}
	p.pacingRateBps = rate
}

type Snapshot struct {
	CwndBytes       int
	SSThreshBytes   int
	InFlightBytes   int
	PacingRateBytes float64
	PacingRateBps   float64
}

// SchedState holds all fields needed by the path selector in one lock acquisition.
type SchedState struct {
	NextSendAt    time.Time
	BurstLead     time.Duration
	PacingRateBps float64
	CwndBytes     int
	InFlightBytes int
	CanSend       bool
}

// SchedStateSnapshot returns congestion & pacing state under a single mutex lock.
func (p *PathController) SchedStateSnapshot(now time.Time, wireBytes int) SchedState {
	p.mu.Lock()
	nextSend := p.nextSendAt
	if nextSend.Before(now) {
		nextSend = now
	}
	rate := math.Max(p.pacingRateBps, MinPacingRateBytesPS)
	burstBytes := float64(8 * p.maxDatagram)
	st := SchedState{
		NextSendAt:    nextSend,
		PacingRateBps: p.pacingRateBps * 8,
		CwndBytes:     int(p.cwnd),
		InFlightBytes: p.inFlight,
		CanSend:       float64(p.inFlight+wireBytes) <= p.cwnd,
	}
	p.mu.Unlock()
	d := time.Duration(burstBytes / rate * float64(time.Second))
	if d < 3*time.Millisecond {
		d = 3 * time.Millisecond
	} else if d > 10*time.Millisecond {
		d = 10 * time.Millisecond
	}
	st.BurstLead = d
	return st
}

func (p *PathController) Snapshot() Snapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	sst := int(p.ssthresh)
	if p.ssthresh > math.MaxInt/2 {
		sst = -1
	}
	return Snapshot{
		CwndBytes:       int(p.cwnd),
		SSThreshBytes:   sst,
		InFlightBytes:   p.inFlight,
		PacingRateBytes: p.pacingRateBps,
		PacingRateBps:   p.pacingRateBps * 8,
	}
}
