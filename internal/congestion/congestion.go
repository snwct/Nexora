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
	minCwnd         float64
	maxCwnd         float64
	inFlight        int
	recoveryStartAt time.Time
	pacingRateBps   float64 // bytes per second
	nextSendAt      time.Time
	lastSRTT        time.Duration
	coordinator     *CouplingCoordinator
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

// OnAck updates cwnd (slow start or LIA-scaled congestion avoidance, skipped
// while in active recovery) and pacing rate.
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
			p.cwnd += inc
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
	p.cwnd = math.Max(p.minCwnd, p.cwnd*LossBetaNumerator/LossBetaDenominator)
	p.ssthresh = p.cwnd
	p.updatePacingLocked()
}

func (p *PathController) updatePacingLocked() {
	rttSec := math.Max(p.lastSRTT.Seconds(), 0.001)
	gain := DefaultPacingGain
	if p.cwnd < p.ssthresh {
		gain = 2.0
	}
	rate := gain * p.cwnd / rttSec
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
	burstBytes := float64(4 * p.maxDatagram)
	st := SchedState{
		NextSendAt:    nextSend,
		PacingRateBps: p.pacingRateBps * 8,
		CwndBytes:     int(p.cwnd),
		InFlightBytes: p.inFlight,
		CanSend:       float64(p.inFlight+wireBytes) <= p.cwnd,
	}
	p.mu.Unlock()
	d := time.Duration(burstBytes / rate * float64(time.Second))
	if d < 2*time.Millisecond {
		d = 2 * time.Millisecond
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
