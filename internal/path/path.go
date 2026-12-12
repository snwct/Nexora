// SPDX-License-Identifier: GPL-3.0-or-later

package path

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
)

type State uint8

const (
	StateDiscovered State = iota
	StateValidating
	StateWarmup
	StateActive
	StateDegraded
	StateDraining
	StateFailed
)

func (s State) String() string {
	switch s {
	case StateDiscovered:
		return "DISCOVERED"
	case StateValidating:
		return "VALIDATING"
	case StateWarmup:
		return "WARMUP"
	case StateActive:
		return "ACTIVE"
	case StateDegraded:
		return "DEGRADED"
	case StateDraining:
		return "DRAINING"
	case StateFailed:
		return "FAILED"
	default:
		return fmt.Sprintf("PATH_STATE(%d)", s)
	}
}

var (
	ErrMaxPathsReached    = errors.New("path: active path limit reached")
	ErrPathNotFound       = errors.New("path: path not found")
	ErrIllegalTransition  = errors.New("path: illegal path state transition")
	ErrAmplificationLimit = errors.New("path: unverified address anti-amplification budget exceeded")
	ErrChallengeMismatch  = errors.New("path: challenge nonce mismatch")
	ErrStalePathEpoch     = errors.New("path: stale or replayed path epoch")
)

// AntiAmplificationGuard enforces RFC 9000 §8.1 3x response budget for
// unverified remote addresses prior to PATH_CHALLENGE/PATH_RESPONSE completion.
type AntiAmplificationGuard struct {
	verified atomic.Bool // lock-free fast path once verified
	mu       sync.Mutex
	rxBytes  uint64
	txBytes  uint64
}

func (g *AntiAmplificationGuard) RecordRx(n int) {
	if n <= 0 || g.verified.Load() {
		return
	}
	g.mu.Lock()
	g.rxBytes += uint64(n)
	g.mu.Unlock()
}

func (g *AntiAmplificationGuard) AllowTx(n int) bool {
	if n <= 0 || g.verified.Load() {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.verified.Load() {
		return true
	}
	limit := g.rxBytes * protocol.MaxUnverifiedAmplificationFactor
	if g.txBytes+uint64(n) > limit {
		return false
	}
	g.txBytes += uint64(n)
	return true
}

func (g *AntiAmplificationGuard) MarkVerified() {
	g.verified.Store(true)
}

func (g *AntiAmplificationGuard) Verified() bool {
	return g.verified.Load()
}

// DPLPMTUD implements RFC 8899 style datagram packetization layer PMTU
// discovery per path, including blackhole fallback and periodic raise probes.
type DPLPMTUD struct {
	effectiveAtom  atomic.Uint32 // lock-free read of effectiveOuter
	mu             sync.Mutex
	ladder         []uint16
	currentIdx     int
	effectiveOuter uint16
	probeInFlight  bool
	probeSize      uint16
	probeToken     uint64
	probeSentAt    time.Time
	probeRetries   int
	maxRetries     int
	blackholeCount int
	lastProbeDone  time.Time
	raiseInterval  time.Duration
}

func NewDPLPMTUD(addrFamily uint8) *DPLPMTUD {
	ladder := []uint16{1232, 1280, 1360, 1420, 1472}
	if addrFamily == 6 {
		ladder = []uint16{1232, 1280, 1360, 1420, 1452}
	}
	m := &DPLPMTUD{
		ladder:         ladder,
		currentIdx:     0,
		effectiveOuter: ladder[0],
		maxRetries:     3,
		raiseInterval:  5 * time.Minute,
	}
	m.effectiveAtom.Store(uint32(ladder[0]))
	return m
}

func (m *DPLPMTUD) EffectiveOuterDatagram() uint16 {
	return uint16(m.effectiveAtom.Load())
}

// MaxInnerPayload returns the maximum single IP packet payload fitting in one
// unfragmented IP_DATA frame over this path's confirmed outer datagram budget.
func (m *DPLPMTUD) MaxInnerPayload() int {
	outer := int(m.effectiveAtom.Load())
	overhead := protocol.OuterOverhead + protocol.FrameHeaderSize + protocol.IPDataHeaderSize
	if outer <= overhead {
		return 0
	}
	return outer - overhead
}

// NextProbe emits an MTU_PROBE when a larger step is ready or a previous probe timed out.
func (m *DPLPMTUD) NextProbe(pathID, pathEpoch uint32, now time.Time) (protocol.MTUProbe, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.probeInFlight {
		if now.Sub(m.probeSentAt) < 1*time.Second {
			return protocol.MTUProbe{}, false
		}
		m.probeRetries++
		if m.probeRetries >= m.maxRetries {
			m.probeInFlight = false
			m.probeRetries = 0
			m.lastProbeDone = now
			return protocol.MTUProbe{}, false
		}
	} else {
		nextIdx := m.currentIdx + 1
		if nextIdx >= len(m.ladder) {
			return protocol.MTUProbe{}, false
		}
		if !m.lastProbeDone.IsZero() && now.Sub(m.lastProbeDone) < m.raiseInterval {
			return protocol.MTUProbe{}, false
		}
		m.probeSize = m.ladder[nextIdx]
		m.probeToken++
		m.probeRetries = 0
		m.probeInFlight = true
	}
	m.probeSentAt = now
	padLen := int(m.probeSize) - protocol.OuterOverhead - protocol.FrameHeaderSize - 18
	if padLen < 0 {
		padLen = 0
	}
	return protocol.MTUProbe{
		PathID:    pathID,
		PathEpoch: pathEpoch,
		ProbeSize: m.probeSize,
		Token:     m.probeToken,
		PadLen:    padLen,
	}, true
}

// OnProbeAck promotes the confirmed path datagram size when a matching probe succeeds.
func (m *DPLPMTUD) OnProbeAck(ack protocol.MTUProbeAck, expectedPathID, expectedPathEpoch uint32, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ack.PathID != expectedPathID || ack.PathEpoch != expectedPathEpoch {
		return false
	}
	if !m.probeInFlight || ack.Token != m.probeToken || ack.ProbeSize != m.probeSize {
		return false
	}
	m.probeInFlight = false
	m.probeRetries = 0
	m.blackholeCount = 0
	for i, sz := range m.ladder {
		if sz == ack.ProbeSize && i > m.currentIdx {
			m.currentIdx = i
			m.effectiveOuter = sz
			m.effectiveAtom.Store(uint32(sz))
			break
		}
	}
	if m.currentIdx == len(m.ladder)-1 {
		m.lastProbeDone = now
	}
	return true
}

// RecordLargePacketAck resets blackhole detection counter when a packet > base MTU succeeds.
func (m *DPLPMTUD) RecordLargePacketAck(wireBytes int) {
	m.mu.Lock()
	if wireBytes > int(m.ladder[0]) {
		m.blackholeCount = 0
	}
	m.mu.Unlock()
}

// OnBlackholeSignal drops the confirmed outer datagram back to base (1232B) when
// consecutive large packets (> 1232B) fail.
func (m *DPLPMTUD) OnBlackholeSignal(now time.Time) (dropped bool, newOuter uint16) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blackholeCount++
	if m.blackholeCount >= 3 && m.currentIdx > 0 {
		m.currentIdx = 0
		m.effectiveOuter = m.ladder[0]
		m.effectiveAtom.Store(uint32(m.ladder[0]))
		m.probeInFlight = false
		m.probeRetries = 0
		m.blackholeCount = 0
		m.lastProbeDone = now
		return true, m.effectiveOuter
	}
	return false, m.effectiveOuter
}

// CandidateRebind tracks an unverified new remote address during NAT rebinding.
type CandidateRebind struct {
	RemoteAddr netip.AddrPort
	Nonce      [16]byte
	CreatedAt  time.Time
	LastSentAt time.Time
	Guard      AntiAmplificationGuard
}

// Path represents one validated (or validating) transport instance within a Session.
type Path struct {
	mu sync.RWMutex

	ID         uint32
	Epoch      uint32
	WANID      uint32
	WANName    string
	AddrFamily uint8
	Carrier    protocol.CarrierType
	LocalAddr  netip.AddrPort
	RemoteAddr netip.AddrPort

	stateAtom    atomic.Uint32
	weightAtom   atomic.Uint32
	priorityAtom atomic.Uint32
	softCapAtom  atomic.Uint64
	lastRxNs     atomic.Int64
	lastTxNs   atomic.Int64
	remoteAtom atomic.Pointer[netip.AddrPort]

	state          State
	stateChangedAt time.Time
	failReason     string

	challengeNonce   [16]byte
	challengeSent    time.Time
	challengeRetries int
	joinMsgID        uint64
	guard            AntiAmplificationGuard
	candidate        *CandidateRebind

	warmupSamples int
	warmupTarget  int
	degradeTicks  int
	recoverTicks  int

	MTU            *DPLPMTUD
	UplinkCipher   *security.PathCipher
	DownlinkCipher *security.PathCipher
}

type PathConfig struct {
	SessionID    [16]byte
	SessionEpoch uint32
	KeyEpoch     uint32
	EpochSecret  [32]byte
	ID           uint32
	Epoch        uint32
	WANID        uint32
	WANName      string
	AddrFamily   uint8
	Carrier      protocol.CarrierType
	Weight       uint32 // fixed-ratio scheduling weight (0 -> 1)
	Priority     uint32 // WAN priority tier: smaller = higher priority (0 -> 1)
	SoftCapBps   uint64 // optional per-direction capacity hint (bps) for tiered overflow detection
	LocalAddr    netip.AddrPort
	RemoteAddr   netip.AddrPort
	NowFunc      func() time.Time
}

func NewPath(cfg PathConfig) *Path {
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	if cfg.AddrFamily != 6 {
		cfg.AddrFamily = 4
	}
	if cfg.Carrier == 0 {
		cfg.Carrier = protocol.CarrierNativeUDP
	}
	up := security.NewPathCipher(security.PathCipherConfig{
		SessionID:    cfg.SessionID,
		SessionEpoch: cfg.SessionEpoch,
		PathID:       cfg.ID,
		PathEpoch:    cfg.Epoch,
		Direction:    protocol.DirectionUplink,
		EpochSecret:  cfg.EpochSecret,
		KeyEpoch:     cfg.KeyEpoch,
		NowFunc:      nowFn,
	})
	down := security.NewPathCipher(security.PathCipherConfig{
		SessionID:    cfg.SessionID,
		SessionEpoch: cfg.SessionEpoch,
		PathID:       cfg.ID,
		PathEpoch:    cfg.Epoch,
		Direction:    protocol.DirectionDownlink,
		EpochSecret:  cfg.EpochSecret,
		KeyEpoch:     cfg.KeyEpoch,
		NowFunc:      nowFn,
	})
	now := nowFn()
	p := &Path{
		ID:             cfg.ID,
		Epoch:          cfg.Epoch,
		WANID:          cfg.WANID,
		WANName:        cfg.WANName,
		AddrFamily:     cfg.AddrFamily,
		Carrier:        cfg.Carrier,
		LocalAddr:      cfg.LocalAddr,
		RemoteAddr:     cfg.RemoteAddr,
		state:          StateDiscovered,
		stateChangedAt: now,
		warmupTarget:   3,
		MTU:            NewDPLPMTUD(cfg.AddrFamily),
		UplinkCipher:   up,
		DownlinkCipher: down,
	}
	p.stateAtom.Store(uint32(StateDiscovered))
	p.weightAtom.Store(cfg.Weight)
	prio := cfg.Priority
	if prio == 0 {
		prio = 1
	}
	p.priorityAtom.Store(prio)
	p.softCapAtom.Store(cfg.SoftCapBps)
	p.lastRxNs.Store(now.UnixNano())
	r := cfg.RemoteAddr
	p.remoteAtom.Store(&r)
	return p
}

func (p *Path) setStateLocked(next State, now time.Time) {
	p.state = next
	p.stateAtom.Store(uint32(next))
	p.stateChangedAt = now
}

func (p *Path) State() State {
	return State(p.stateAtom.Load())
}

func (p *Path) Weight() uint32 {
	return p.weightAtom.Load()
}

func (p *Path) SetWeight(w uint32) {
	p.weightAtom.Store(w)
}

func (p *Path) Priority() uint32 {
	if pr := p.priorityAtom.Load(); pr > 0 {
		return pr
	}
	return 1
}

func (p *Path) SetPriority(prio uint32) {
	if prio == 0 {
		prio = 1
	}
	p.priorityAtom.Store(prio)
}

func (p *Path) SoftCapBps() uint64 {
	return p.softCapAtom.Load()
}

func (p *Path) SetSoftCapBps(bps uint64) {
	p.softCapAtom.Store(bps)
}

func (p *Path) StateChangedAt() time.Time {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.stateChangedAt
}

func (p *Path) LastRxAt() time.Time {
	ns := p.lastRxNs.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (p *Path) LastTxAt() time.Time {
	ns := p.lastTxNs.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (p *Path) JoinMsgID() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.joinMsgID
}

func (p *Path) SetJoinMsgID(id uint64) {
	p.mu.Lock()
	p.joinMsgID = id
	p.mu.Unlock()
}

func (p *Path) FailReason() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.failReason
}

func (p *Path) Remote() netip.AddrPort {
	if r := p.remoteAtom.Load(); r != nil {
		return *r
	}
	return netip.AddrPort{}
}

func (p *Path) Transition(next State, reason string, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !isLegalPathTransition(p.state, next) {
		return fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, p.state, next)
	}
	p.setStateLocked(next, now)
	if reason != "" {
		p.failReason = reason
	}
	return nil
}

func isLegalPathTransition(from, to State) bool {
	if from == to {
		return true
	}
	switch from {
	case StateDiscovered:
		return to == StateValidating || to == StateFailed
	case StateValidating:
		return to == StateWarmup || to == StateFailed
	case StateWarmup:
		return to == StateActive || to == StateDegraded || to == StateDraining || to == StateFailed
	case StateActive:
		return to == StateDegraded || to == StateDraining || to == StateFailed
	case StateDegraded:
		return to == StateActive || to == StateDraining || to == StateFailed
	case StateDraining:
		return to == StateFailed
	case StateFailed:
		return false
	default:
		return false
	}
}

// StartValidation generates a fresh PATH_CHALLENGE nonce and moves to VALIDATING.
func (p *Path) StartValidation(now time.Time) (protocol.PathChallenge, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state == StateDiscovered {
		p.setStateLocked(StateValidating, now)
	}
	if _, err := rand.Read(p.challengeNonce[:]); err != nil {
		return protocol.PathChallenge{}, err
	}
	p.challengeSent = now
	p.challengeRetries = 0
	return protocol.PathChallenge{
		PathID:    p.ID,
		PathEpoch: p.Epoch,
		Nonce:     p.challengeNonce,
	}, nil
}

// RetryValidation re-emits the active PATH_CHALLENGE while VALIDATING; fails after max retries.
func (p *Path) RetryValidation(now time.Time, retryInterval time.Duration, maxRetries int) (ch protocol.PathChallenge, shouldSend bool, timedOut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != StateValidating || p.challengeSent.IsZero() {
		return protocol.PathChallenge{}, false, false
	}
	if now.Sub(p.challengeSent) < retryInterval {
		return protocol.PathChallenge{}, false, false
	}
	if p.challengeRetries >= maxRetries {
		p.setStateLocked(StateFailed, now)
		p.failReason = "validation_timeout"
		return protocol.PathChallenge{}, false, true
	}
	p.challengeRetries++
	p.challengeSent = now
	return protocol.PathChallenge{
		PathID:    p.ID,
		PathEpoch: p.Epoch,
		Nonce:     p.challengeNonce,
	}, true, false
}

// VerifyChallengeResponse checks PATH_RESPONSE against an active non-zero challenge
// and transitions VALIDATING -> WARMUP.
func (p *Path) VerifyChallengeResponse(resp protocol.PathResponse, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.challengeSent.IsZero() || resp.PathID != p.ID || resp.PathEpoch != p.Epoch {
		return ErrChallengeMismatch
	}
	if subtle.ConstantTimeCompare(resp.Nonce[:], p.challengeNonce[:]) != 1 {
		return ErrChallengeMismatch
	}
	clear(p.challengeNonce[:])
	p.challengeSent = time.Time{}
	p.guard.MarkVerified()
	p.lastRxNs.Store(now.UnixNano())
	if p.state == StateValidating || p.state == StateDiscovered {
		p.setStateLocked(StateWarmup, now)
		p.warmupSamples = 0
	}
	return nil
}

// RecordWarmupAck advances WARMUP -> ACTIVE once sufficient clean ACK samples arrive.
func (p *Path) RecordWarmupAck(now time.Time) bool {
	p.lastRxNs.Store(now.UnixNano())
	if State(p.stateAtom.Load()) != StateWarmup {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != StateWarmup {
		return false
	}
	p.warmupSamples++
	if p.warmupSamples >= p.warmupTarget {
		p.setStateLocked(StateActive, now)
		return true
	}
	return false
}

// UpdateHealth applies hysteresis before toggling ACTIVE <-> DEGRADED.
func (p *Path) UpdateHealth(lossRate float64, rttInflation float64, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != StateActive && p.state != StateDegraded {
		return
	}
	bad := lossRate >= 0.05 || rttInflation >= 2.5
	good := lossRate <= 0.01 && rttInflation <= 1.5
	if p.state == StateActive {
		if bad {
			p.degradeTicks++
			if p.degradeTicks >= 3 {
				p.setStateLocked(StateDegraded, now)
				p.failReason = "loss_or_latency_degraded"
				p.degradeTicks = 0
				p.recoverTicks = 0
			}
		} else {
			p.degradeTicks = 0
		}
	} else if p.state == StateDegraded {
		if good {
			p.recoverTicks++
			if p.recoverTicks >= 5 {
				p.setStateLocked(StateActive, now)
				p.failReason = ""
				p.recoverTicks = 0
			}
		} else {
			p.recoverTicks = 0
		}
	}
}

// BeginCandidateRebind starts or updates NAT rebinding validation for a newly
// observed source address without overwriting RemoteAddr until verified.
// Enforces 3x anti-amplification and rate-limits candidate challenge retransmissions.
func (p *Path) BeginCandidateRebind(addr netip.AddrPort, rxBytes int, now time.Time) (ch protocol.PathChallenge, shouldSend bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.candidate != nil && now.Sub(p.candidate.CreatedAt) > 15*time.Second {
		p.candidate = nil
	}
	if p.candidate != nil && p.candidate.RemoteAddr == addr {
		p.candidate.Guard.RecordRx(rxBytes)
		if now.Sub(p.candidate.LastSentAt) < 500*time.Millisecond {
			return protocol.PathChallenge{}, false, nil
		}
		p.candidate.LastSentAt = now
		return protocol.PathChallenge{
			PathID:    p.ID,
			PathEpoch: p.Epoch,
			Nonce:     p.candidate.Nonce,
		}, true, nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return protocol.PathChallenge{}, false, err
	}
	cand := &CandidateRebind{
		RemoteAddr: addr,
		Nonce:      nonce,
		CreatedAt:  now,
		LastSentAt: now,
	}
	cand.Guard.RecordRx(rxBytes)
	p.candidate = cand
	return protocol.PathChallenge{
		PathID:    p.ID,
		PathEpoch: p.Epoch,
		Nonce:     nonce,
	}, true, nil
}

// AllowCandidateTx enforces RFC 9000 §8.1 3x anti-amplification on an unverified
// candidate NAT-rebind address before emitting challenge bytes.
func (p *Path) AllowCandidateTx(addr netip.AddrPort, wireBytes int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.candidate == nil || p.candidate.RemoteAddr != addr {
		return false
	}
	return p.candidate.Guard.AllowTx(wireBytes)
}

// CompleteCandidateRebind promotes a verified NAT-rebound address.
func (p *Path) CompleteCandidateRebind(addr netip.AddrPort, nonce [16]byte, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.candidate == nil || p.candidate.RemoteAddr != addr {
		return false
	}
	if subtle.ConstantTimeCompare(p.candidate.Nonce[:], nonce[:]) != 1 {
		return false
	}
	p.RemoteAddr = addr
	r := addr
	p.remoteAtom.Store(&r)
	p.candidate = nil
	p.lastRxNs.Store(now.UnixNano())
	return true
}

func (p *Path) RecordRx(n int, now time.Time) {
	p.guard.RecordRx(n)
	p.lastRxNs.Store(now.UnixNano())
}

func (p *Path) RecordTx(now time.Time) {
	p.lastTxNs.Store(now.UnixNano())
}

func (p *Path) AllowUnverifiedTx(n int) bool {
	return p.guard.AllowTx(n)
}

func (p *Path) MarkVerified() {
	p.guard.MarkVerified()
}

func (p *Path) IsSchedulable() bool {
	st := State(p.stateAtom.Load())
	return st == StateActive || st == StateWarmup || st == StateDegraded
}

func (p *Path) StageKeys(newKeyEpoch uint32, epochSecret [32]byte) error {
	if err := p.UplinkCipher.StageKeyEpoch(newKeyEpoch, epochSecret); err != nil {
		return err
	}
	return p.DownlinkCipher.StageKeyEpoch(newKeyEpoch, epochSecret)
}

func (p *Path) ClearStagedKeys() {
	p.UplinkCipher.ClearStagedKeyEpoch()
	p.DownlinkCipher.ClearStagedKeyEpoch()
}

func (p *Path) PromoteStagedKeys(overlap time.Duration) {
	p.UplinkCipher.PromoteStagedKeyEpoch(overlap)
	p.DownlinkCipher.PromoteStagedKeyEpoch(overlap)
}

func (p *Path) RotateKeys(newKeyEpoch uint32, epochSecret [32]byte, overlap time.Duration) error {
	if err := p.UplinkCipher.InstallKeyEpoch(newKeyEpoch, epochSecret, overlap); err != nil {
		return err
	}
	return p.DownlinkCipher.InstallKeyEpoch(newKeyEpoch, epochSecret, overlap)
}

// Manager tracks all paths belonging to one Session up to MaxPaths and enforces
// monotonically increasing PathEpoch per PathID across path reaps (H-6).
type Manager struct {
	mu           sync.RWMutex
	maxPaths     int
	paths        map[uint32]*Path
	highestEpoch map[uint32]uint32
}

func NewManager(maxPaths int) *Manager {
	if maxPaths <= 0 {
		maxPaths = 16
	}
	return &Manager{
		maxPaths:     maxPaths,
		paths:        make(map[uint32]*Path),
		highestEpoch: make(map[uint32]uint32),
	}
}

func (m *Manager) Add(p *Path) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, seen := m.highestEpoch[p.ID]; seen && p.Epoch <= prev {
		return ErrStalePathEpoch
	}
	if _, exists := m.paths[p.ID]; !exists && len(m.paths) >= m.maxPaths {
		return ErrMaxPathsReached
	}
	m.paths[p.ID] = p
	m.highestEpoch[p.ID] = p.Epoch
	return nil
}

func (m *Manager) HighestEpoch(id uint32) uint32 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.highestEpoch[id]
}

func (m *Manager) Get(id uint32) (*Path, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.paths[id]
	return p, ok
}

func (m *Manager) Remove(id uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.paths, id)
}

// ReapFailed removes paths stuck in StateFailed beyond graceTTL so PathManager
// slots cannot be permanently exhausted.
func (m *Manager) ReapFailed(now time.Time, graceTTL time.Duration) []uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var reaped []uint32
	for id, p := range m.paths {
		if p.State() == StateFailed && now.Sub(p.StateChangedAt()) >= graceTTL {
			delete(m.paths, id)
			reaped = append(reaped, id)
		}
	}
	return reaped
}

func (m *Manager) List() []*Path {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Path, 0, len(m.paths))
	for _, p := range m.paths {
		out = append(out, p)
	}
	return out
}

func (m *Manager) Schedulable() []*Path {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Path, 0, len(m.paths))
	for _, p := range m.paths {
		if p.IsSchedulable() {
			out = append(out, p)
		}
	}
	return out
}

// HasSchedulable reports whether at least one path is schedulable with zero allocations.
func (m *Manager) HasSchedulable() bool {
	m.mu.RLock()
	for _, p := range m.paths {
		if p.IsSchedulable() {
			m.mu.RUnlock()
			return true
		}
	}
	m.mu.RUnlock()
	return false
}

func (m *Manager) StageAllKeys(newEpoch uint32, secret [32]byte) {
	for _, p := range m.List() {
		_ = p.StageKeys(newEpoch, secret)
	}
}

func (m *Manager) ClearAllStagedKeys() {
	for _, p := range m.List() {
		p.ClearStagedKeys()
	}
}

func (m *Manager) PromoteAllStagedKeys(overlap time.Duration) {
	for _, p := range m.List() {
		p.PromoteStagedKeys(overlap)
	}
}

func (m *Manager) RotateAllKeys(newEpoch uint32, secret [32]byte, overlap time.Duration) {
	for _, p := range m.List() {
		_ = p.RotateKeys(newEpoch, secret, overlap)
	}
}
