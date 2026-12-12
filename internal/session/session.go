// SPDX-License-Identifier: GPL-3.0-or-later

package session

import (
	"bytes"
	"crypto/rand"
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
	StateNew State = iota
	StateAuthenticating
	StateActive
	StateSuspended
	StateDraining
	StateClosed
)

func (s State) String() string {
	switch s {
	case StateNew:
		return "NEW"
	case StateAuthenticating:
		return "AUTHENTICATING"
	case StateActive:
		return "ACTIVE"
	case StateSuspended:
		return "SUSPENDED"
	case StateDraining:
		return "DRAINING"
	case StateClosed:
		return "CLOSED"
	default:
		return fmt.Sprintf("STATE(%d)", s)
	}
}

const (
	MaxPendingControl        = 4096
	PriorityControlHeadroom  = 128 // reserved for KEY_UPDATE / KEY_CONFIRM / SESSION_CLOSE / PATH_RETIRE
	MaxAckOutbox             = 1024
)

func isPriorityControlFrame(t uint8) bool {
	switch t {
	case protocol.FrameKeyUpdate, protocol.FrameKeyConfirm, protocol.FrameSessionClose, protocol.FramePathRetire, protocol.FramePathJoin:
		return true
	default:
		return false
	}
}

var (
	ErrIllegalTransition  = errors.New("session: illegal state transition")
	ErrUnauthorizedEgress = errors.New("session: unauthorized egress or epoch mismatch")
	ErrUnauthorizedSource = errors.New("session: source address outside authorized prefixes")
	ErrSessionClosed      = errors.New("session: session is closed")
	ErrKeyUpdatePending   = errors.New("session: key update already in progress")
	ErrControlQueueFull   = errors.New("session: control queue capacity reached")
)

type pendingControl struct {
	id         uint64
	frame      protocol.Frame
	sentAt     time.Time
	nextRetry  time.Time
	retries    int
	maxRetries int
	onExhaust  func()
}

// ControlQueue provides bounded, reliable, idempotent control-frame delivery
// over any validated path without a globally ordered byte stream.
type ControlQueue struct {
	pendingCnt   atomic.Int32 // fast lock-free empty check for CollectDueBounded
	ackOutCnt    atomic.Int32 // fast lock-free empty check for PeekControlAcks
	mu           sync.Mutex
	nextID       uint64
	pending      map[uint64]*pendingControl
	seenRing     []uint64
	seenHead     int
	seenCount    int
	seenSet      map[uint64]struct{}
	maxSeen      int
	ackOutbox    []uint64
	ackOutSet    map[uint64]struct{}
	baseRetryRTO time.Duration
}

func NewControlQueue() *ControlQueue {
	return &ControlQueue{
		nextID:       1,
		pending:      make(map[uint64]*pendingControl),
		seenSet:      make(map[uint64]struct{}),
		ackOutSet:    make(map[uint64]struct{}),
		maxSeen:      4096,
		baseRetryRTO: 200 * time.Millisecond,
	}
}

// NextID allocates the next monotonic ControlMsgID.
func (q *ControlQueue) NextID() uint64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	id := q.nextID
	q.nextID++
	return id
}

// Enqueue registers a reliable control frame for delivery and bounded retries.
func (q *ControlQueue) Enqueue(id uint64, frame protocol.Frame, now time.Time) bool {
	return q.EnqueueWithCallback(id, frame, now, nil)
}

func (q *ControlQueue) EnqueueWithCallback(id uint64, frame protocol.Frame, now time.Time, onExhaust func()) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if _, exists := q.pending[id]; !exists {
		limit := MaxPendingControl
		if !isPriorityControlFrame(frame.Type) {
			limit = MaxPendingControl - PriorityControlHeadroom
		}
		if len(q.pending) >= limit {
			return false
		}
	}
	q.pending[id] = &pendingControl{
		id:         id,
		frame:      frame,
		sentAt:     now,
		nextRetry:  now,
		maxRetries: 8,
		onExhaust:  onExhaust,
	}
	q.pendingCnt.Store(int32(len(q.pending)))
	return true
}

// Cancel removes a queued control message (e.g. losing a concurrent KEY_UPDATE tie-break).
func (q *ControlQueue) Cancel(id uint64) {
	if id == 0 {
		return
	}
	q.mu.Lock()
	delete(q.pending, id)
	q.pendingCnt.Store(int32(len(q.pending)))
	q.mu.Unlock()
}

// MarkAcked retires acknowledged outbound control messages.
func (q *ControlQueue) MarkAcked(ids []uint64) {
	if len(ids) == 0 {
		return
	}
	q.mu.Lock()
	for _, id := range ids {
		delete(q.pending, id)
	}
	q.pendingCnt.Store(int32(len(q.pending)))
	q.mu.Unlock()
}

// CollectDue returns outbound control frames ready to transmit, bounded by maxFrames
// and maxPayloadBytes so coalesced datagrams stay inside confirmed MTU.
func (q *ControlQueue) CollectDue(now time.Time, maxFrames int) []protocol.Frame {
	return q.CollectDueBounded(now, maxFrames, 0)
}

func (q *ControlQueue) CollectDueBounded(now time.Time, maxFrames int, maxPayloadBytes int) []protocol.Frame {
	if q.pendingCnt.Load() == 0 {
		return nil
	}
	q.mu.Lock()
	var out []protocol.Frame
	var exhausted []func()
	usedBytes := 0
	for pass := 0; pass < 2; pass++ {
		wantPriority := pass == 0
		for id, pc := range q.pending {
			if isPriorityControlFrame(pc.frame.Type) != wantPriority {
				continue
			}
			if now.Before(pc.nextRetry) {
				continue
			}
			if pc.retries > pc.maxRetries {
				delete(q.pending, id)
				if pc.onExhaust != nil {
					exhausted = append(exhausted, pc.onExhaust)
				}
				continue
			}
			frameBytes := protocol.FrameHeaderSize + len(pc.frame.Body)
			if maxPayloadBytes > 0 && usedBytes > 0 && usedBytes+frameBytes > maxPayloadBytes {
				break
			}
			out = append(out, pc.frame)
			usedBytes += frameBytes
			backoff := q.baseRetryRTO << min(pc.retries, 4)
			pc.retries++
			pc.sentAt = now
			pc.nextRetry = now.Add(backoff)
			if maxFrames > 0 && len(out) >= maxFrames {
				break
			}
		}
		if maxFrames > 0 && len(out) >= maxFrames {
			break
		}
	}
	q.pendingCnt.Store(int32(len(q.pending)))
	q.mu.Unlock()

	for _, fn := range exhausted {
		fn()
	}
	return out
}

// RecordInbound marks an incoming ControlMsgID as seen and queues a deduplicated CONTROL_ACK.
// Returns true if this message is new (should be applied), false if duplicate.
func (q *ControlQueue) RecordInbound(id uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if id == 0 {
		return true
	}
	if _, queued := q.ackOutSet[id]; !queued && len(q.ackOutbox) < MaxAckOutbox {
		q.ackOutSet[id] = struct{}{}
		q.ackOutbox = append(q.ackOutbox, id)
		q.ackOutCnt.Store(int32(len(q.ackOutbox)))
	}
	if _, exists := q.seenSet[id]; exists {
		return false
	}
	q.seenSet[id] = struct{}{}
	if len(q.seenRing) == 0 {
		q.seenRing = make([]uint64, q.maxSeen)
	}
	if q.seenCount >= q.maxSeen {
		evict := q.seenRing[q.seenHead]
		delete(q.seenSet, evict)
		q.seenHead++
		if q.seenHead == len(q.seenRing) {
			q.seenHead = 0
		}
		q.seenCount--
	}
	tail := (q.seenHead + q.seenCount) % len(q.seenRing)
	q.seenRing[tail] = id
	q.seenCount++
	return true
}

// PeekControlAcks returns up to maxIDs pending CONTROL_ACK IDs without removing them.
func (q *ControlQueue) PeekControlAcks(maxIDs int) ([]uint64, bool) {
	if q.ackOutCnt.Load() == 0 {
		return nil, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.ackOutbox) == 0 {
		return nil, false
	}
	if maxIDs <= 0 || maxIDs > 64 {
		maxIDs = 64
	}
	n := min(len(q.ackOutbox), maxIDs)
	ids := make([]uint64, n)
	copy(ids, q.ackOutbox[:n])
	return ids, true
}

// CommitControlAcks removes the first count acknowledged IDs after sealing succeeds.
func (q *ControlQueue) CommitControlAcks(count int) {
	if count <= 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if count >= len(q.ackOutbox) {
		clear(q.ackOutSet)
		q.ackOutbox = q.ackOutbox[:0]
		q.ackOutCnt.Store(0)
		return
	}
	for _, id := range q.ackOutbox[:count] {
		delete(q.ackOutSet, id)
	}
	copy(q.ackOutbox, q.ackOutbox[count:])
	q.ackOutbox = q.ackOutbox[:len(q.ackOutbox)-count]
	q.ackOutCnt.Store(int32(len(q.ackOutbox)))
}

// PendingCount returns how many outbound control frames await acknowledgement.
func (q *ControlQueue) PendingCount() int {
	return int(q.pendingCnt.Load())
}

// Session represents an authenticated Edge <-> Gateway logical relationship in
// one NetworkDomain, completely decoupled from any single TCP or UDP socket.
type Session struct {
	mu sync.RWMutex

	ID             [16]byte
	Tag            [8]byte
	Epoch          uint32
	NetworkDomain  uint32
	RoleIsGateway  bool
	Credential     security.Credential
	NegotiatedCaps uint64
	LocalBootEpoch uint64
	PeerBootEpoch  uint64

	sessionRoot   [32]byte
	keyEpoch      uint32
	epochSecret   [32]byte
	stagedEpoch   uint32
	stagedSecret  [32]byte
	stagedSalt    [16]byte
	stagedMsgID   uint64
	stagedAt      time.Time
	stateAtom      atomic.Uint32
	keyPendingAtom atomic.Bool
	keyPending     bool

	state       State
	createdAt   time.Time
	suspendedAt time.Time
	suspendTTL  time.Duration
	maxFlows    uint32
	maxPaths    uint16
	tunMTU      uint16
	egresses    map[uint32]protocol.AuthorizedEgress
	nowFn       func() time.Time

	Control *ControlQueue

	onKeyStaged  func(newEpoch uint32, newSecret [32]byte)
	onKeyAbort   func()
	onKeyRotated func(newEpoch uint32, newSecret [32]byte)
	onKeyConfirm func(confirmedEpoch uint32)
}

type Config struct {
	Bootstrap     *security.BootstrapResult
	RoleIsGateway bool
	LocalBoot     uint64
	SuspendTTL    time.Duration
	MaxFlows      uint32
	MaxPaths      uint16
	TUNMTU        uint16
	Egresses      []protocol.AuthorizedEgress
	NowFunc       func() time.Time
}

func New(cfg Config) *Session {
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	suspendTTL := cfg.SuspendTTL
	if suspendTTL <= 0 {
		suspendTTL = 60 * time.Second
	}
	maxFlows := cfg.MaxFlows
	if maxFlows == 0 {
		maxFlows = 16384
	}
	maxPaths := cfg.MaxPaths
	if maxPaths == 0 {
		maxPaths = 16
	}
	tunMTU := cfg.TUNMTU
	if tunMTU == 0 {
		tunMTU = protocol.DefaultTUNMTU
	}
	var tag [8]byte
	copy(tag[:], cfg.Bootstrap.SessionID[:8])
	egMap := make(map[uint32]protocol.AuthorizedEgress, len(cfg.Egresses))
	for _, eg := range cfg.Egresses {
		egMap[eg.EgressID] = eg
	}
	s := &Session{
		ID:             cfg.Bootstrap.SessionID,
		Tag:            tag,
		Epoch:          cfg.Bootstrap.SessionEpoch,
		NetworkDomain:  cfg.Bootstrap.NetworkDomain,
		RoleIsGateway:  cfg.RoleIsGateway,
		Credential:     cfg.Bootstrap.Credential,
		NegotiatedCaps: cfg.Bootstrap.NegotiatedCaps,
		LocalBootEpoch: cfg.LocalBoot,
		PeerBootEpoch:  cfg.Bootstrap.PeerBootEpoch,
		sessionRoot:    cfg.Bootstrap.SessionRoot,
		keyEpoch:       0,
		epochSecret:    cfg.Bootstrap.SessionRoot,
		state:          StateActive,
		createdAt:      nowFn(),
		suspendTTL:     suspendTTL,
		maxFlows:       maxFlows,
		maxPaths:       maxPaths,
		tunMTU:         tunMTU,
		egresses:       egMap,
		nowFn:          nowFn,
		Control:        NewControlQueue(),
	}
	s.stateAtom.Store(uint32(StateActive))
	return s
}

func (s *Session) SetKeyHooks(onRotate func(uint32, [32]byte), onConfirm func(uint32)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onKeyRotated = onRotate
	s.onKeyConfirm = onConfirm
}

func (s *Session) SetKeyStageHooks(onStage func(uint32, [32]byte), onAbort func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onKeyStaged = onStage
	s.onKeyAbort = onAbort
}

func (s *Session) State() State {
	return State(s.stateAtom.Load())
}

// Transition validates and performs a Session state transition.
func (s *Session) Transition(next State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !isLegalSessionTransition(s.state, next) {
		return fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, s.state, next)
	}
	s.state = next
	s.stateAtom.Store(uint32(next))
	if next == StateSuspended {
		s.suspendedAt = s.nowFn()
	} else if next == StateActive {
		s.suspendedAt = time.Time{}
	}
	return nil
}

func isLegalSessionTransition(from, to State) bool {
	if from == to {
		return true
	}
	switch from {
	case StateNew:
		return to == StateAuthenticating || to == StateClosed
	case StateAuthenticating:
		return to == StateActive || to == StateClosed
	case StateActive:
		return to == StateSuspended || to == StateDraining || to == StateClosed
	case StateSuspended:
		return to == StateActive || to == StateDraining || to == StateClosed
	case StateDraining:
		return to == StateClosed
	case StateClosed:
		return false
	default:
		return false
	}
}

// CheckSuspendExpiry transitions a SUSPENDED session to CLOSED once SuspendTTL elapses.
func (s *Session) CheckSuspendExpiry() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == StateSuspended && !s.suspendedAt.IsZero() && s.nowFn().Sub(s.suspendedAt) >= s.suspendTTL {
		s.state = StateClosed
		s.stateAtom.Store(uint32(StateClosed))
		return true
	}
	return false
}

// PathJoinToken derives the authentication token for adding a new path to this session.
func (s *Session) PathJoinToken(pathID, pathEpoch uint32) [16]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return security.DerivePathJoinToken(s.sessionRoot, s.ID, s.Epoch, pathID, pathEpoch)
}

// VerifyPathJoinToken verifies a peer PATH_JOIN token.
func (s *Session) VerifyPathJoinToken(pathID, pathEpoch uint32, token [16]byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return security.VerifyPathJoinToken(s.sessionRoot, s.ID, s.Epoch, pathID, pathEpoch, token)
}

// CurrentKeyMaterial returns the active KeyEpoch and epoch secret for new PathCiphers.
func (s *Session) CurrentKeyMaterial() (uint32, [32]byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keyEpoch, s.epochSecret
}

// IsKeyUpdatePending reports whether a 2-phase KEY_UPDATE is currently in progress.
func (s *Session) IsKeyUpdatePending() bool {
	return s.keyPendingAtom.Load()
}

// PendingKeyMaterial returns the currently staged key epoch and secret if a
// 2-phase KEY_UPDATE is in flight so newly added paths can stage it too (H-8).
func (s *Session) PendingKeyMaterial() (uint32, [32]byte, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.keyPending {
		return 0, [32]byte{}, false
	}
	return s.stagedEpoch, s.stagedSecret, true
}

// PromoteOnPeerEpoch promotes a staged key epoch if an authenticated inbound
// datagram proves the peer has already switched to stagedEpoch (even if
// KEY_CONFIRM was dropped in flight, H-8).
func (s *Session) PromoteOnPeerEpoch(peerEpoch uint32) bool {
	s.mu.Lock()
	var hook func(uint32)
	var cancelMsgID uint64
	promoted := false
	if s.keyPending && peerEpoch == s.stagedEpoch {
		cancelMsgID = s.stagedMsgID
		s.keyEpoch = s.stagedEpoch
		s.epochSecret = s.stagedSecret
		s.stagedEpoch = 0
		s.stagedMsgID = 0
		s.stagedAt = time.Time{}
		clear(s.stagedSecret[:])
		clear(s.stagedSalt[:])
		s.keyPending = false
		s.keyPendingAtom.Store(false)
		hook = s.onKeyConfirm
		promoted = true
	}
	s.mu.Unlock()
	if cancelMsgID != 0 {
		s.Control.Cancel(cancelMsgID)
	}
	if hook != nil {
		hook(peerEpoch)
	}
	return promoted
}

// CheckKeyUpdateTimeout aborts a stuck 2-phase KEY_UPDATE after timeout so a
// lost KEY_CONFIRM never livelocks subsequent rotations (H-8).
func (s *Session) CheckKeyUpdateTimeout(now time.Time, timeout time.Duration) bool {
	s.mu.Lock()
	if !s.keyPending || s.stagedAt.IsZero() || now.Sub(s.stagedAt) < timeout {
		s.mu.Unlock()
		return false
	}
	cancelMsgID := s.stagedMsgID
	abortHook := s.onKeyAbort
	s.keyPending = false
	s.keyPendingAtom.Store(false)
	s.stagedEpoch = 0
	s.stagedMsgID = 0
	s.stagedAt = time.Time{}
	clear(s.stagedSecret[:])
	clear(s.stagedSalt[:])
	s.mu.Unlock()
	if cancelMsgID != 0 {
		s.Control.Cancel(cancelMsgID)
	}
	if abortHook != nil {
		abortHook()
	}
	return true
}

// InitiateKeyUpdate stages KeyEpoch+1 for decryption and enqueues KEY_UPDATE
// encrypted under the current key epoch so the peer can decrypt it reliably;
// outbound send switches once KEY_CONFIRM is received.
func (s *Session) InitiateKeyUpdate() (protocol.KeyUpdate, error) {
	s.mu.Lock()
	if s.state != StateActive {
		s.mu.Unlock()
		return protocol.KeyUpdate{}, ErrSessionClosed
	}
	if s.keyPending {
		s.mu.Unlock()
		return protocol.KeyUpdate{}, ErrKeyUpdatePending
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		s.mu.Unlock()
		return protocol.KeyUpdate{}, err
	}
	prev := s.keyEpoch
	next := prev + 1
	nextSecret := security.DeriveNextEpochSecret(s.epochSecret, next, salt)
	msgID := s.Control.NextID()
	now := s.nowFn()
	s.stagedEpoch = next
	s.stagedSecret = nextSecret
	s.stagedSalt = salt
	s.stagedMsgID = msgID
	s.stagedAt = now
	s.keyPending = true
	s.keyPendingAtom.Store(true)
	stageHook := s.onKeyStaged
	rotHook := s.onKeyRotated
	abortHook := s.onKeyAbort
	if stageHook == nil {
		s.keyEpoch = next
		s.epochSecret = nextSecret
	}
	s.mu.Unlock()

	if stageHook != nil {
		stageHook(next, nextSecret)
	} else if rotHook != nil {
		rotHook(next, nextSecret)
	}
	ku := protocol.KeyUpdate{
		ControlMsgID: msgID,
		NewKeyEpoch:  next,
		PrevKeyEpoch: prev,
		Salt:         salt,
	}
	ok := s.Control.EnqueueWithCallback(msgID, ku.Encode(), now, func() {
		// Clear stuck keyPending if retries exhaust so session can re-attempt or close.
		s.mu.Lock()
		if s.keyPending && s.stagedMsgID == msgID {
			s.keyPending = false
			s.keyPendingAtom.Store(false)
			s.stagedEpoch = 0
			s.stagedMsgID = 0
			s.stagedAt = time.Time{}
			clear(s.stagedSecret[:])
			clear(s.stagedSalt[:])
		}
		s.mu.Unlock()
		if abortHook != nil {
			abortHook()
		}
	})
	if !ok {
		s.mu.Lock()
		s.keyPending = false
		s.keyPendingAtom.Store(false)
		s.stagedEpoch = 0
		s.stagedMsgID = 0
		s.mu.Unlock()
		if abortHook != nil {
			abortHook()
		}
		return protocol.KeyUpdate{}, ErrControlQueueFull
	}
	return ku, nil
}

// HandleKeyUpdate applies a peer-initiated KEY_UPDATE idempotently with
// deterministic tie-breaking if both sides initiated simultaneously (C-5).
func (s *Session) HandleKeyUpdate(ku protocol.KeyUpdate) error {
	if !s.Control.RecordInbound(ku.ControlMsgID) {
		return nil
	}
	s.mu.Lock()
	if ku.NewKeyEpoch <= s.keyEpoch {
		s.mu.Unlock()
		return nil
	}
	if ku.PrevKeyEpoch != s.keyEpoch || ku.NewKeyEpoch != s.keyEpoch+1 {
		s.mu.Unlock()
		return security.ErrInvalidKeyUpdate
	}

	var cancelMsgID uint64
	var abortHook func()
	if s.keyPending && ku.NewKeyEpoch == s.stagedEpoch {
		// Deterministic tie-breaker: Gateway wins concurrent KEY_UPDATE (or lexicographically larger salt if equal role).
		localWins := s.RoleIsGateway
		if bytes.Equal(ku.Salt[:], s.stagedSalt[:]) {
			localWins = true
		}
		if localWins {
			// Ignore peer's losing KEY_UPDATE; peer will abort its staged key and confirm ours.
			s.mu.Unlock()
			return nil
		}
		// Local side loses tie-break: abort local staged key & cancel local KEY_UPDATE retry.
		cancelMsgID = s.stagedMsgID
		abortHook = s.onKeyAbort
		s.keyPending = false
		s.keyPendingAtom.Store(false)
		s.stagedEpoch = 0
		s.stagedMsgID = 0
		s.stagedAt = time.Time{}
		clear(s.stagedSecret[:])
		clear(s.stagedSalt[:])
	}

	nextSecret := security.DeriveNextEpochSecret(s.epochSecret, ku.NewKeyEpoch, ku.Salt)
	s.keyEpoch = ku.NewKeyEpoch
	s.epochSecret = nextSecret
	hook := s.onKeyRotated
	now := s.nowFn()
	s.mu.Unlock()

	if cancelMsgID != 0 {
		s.Control.Cancel(cancelMsgID)
	}
	if abortHook != nil {
		abortHook()
	}
	if hook != nil {
		hook(ku.NewKeyEpoch, nextSecret)
	}
	cid := s.Control.NextID()
	kc := protocol.KeyConfirm{
		ControlMsgID:      cid,
		ConfirmedKeyEpoch: ku.NewKeyEpoch,
	}
	s.Control.Enqueue(cid, kc.Encode(), now)
	return nil
}

// HandleKeyConfirm completes a pending key rotation only when ConfirmedKeyEpoch
// exactly matches our staged epoch, promoting outbound send keys while preserving
// the overlap receive window for slow paths.
func (s *Session) HandleKeyConfirm(kc protocol.KeyConfirm) {
	if !s.Control.RecordInbound(kc.ControlMsgID) {
		return
	}
	s.mu.Lock()
	var hook func(uint32)
	if s.keyPending && kc.ConfirmedKeyEpoch == s.stagedEpoch {
		s.keyEpoch = s.stagedEpoch
		s.epochSecret = s.stagedSecret
		s.stagedEpoch = 0
		s.stagedMsgID = 0
		s.stagedAt = time.Time{}
		clear(s.stagedSecret[:])
		clear(s.stagedSalt[:])
		s.keyPending = false
		s.keyPendingAtom.Store(false)
		hook = s.onKeyConfirm
	}
	s.mu.Unlock()
	if hook != nil {
		hook(kc.ConfirmedKeyEpoch)
	}
}

// AuthorizeFlow enforces Gateway-side egress, non-zero epoch, and source-prefix
// authorization (fail-closed if no authorized egresses are configured).
func (s *Session) AuthorizeFlow(egressID, egressEpoch uint32, srcAddr netip.Addr) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state == StateClosed {
		return ErrSessionClosed
	}
	if egressID == 0 || egressEpoch == 0 || !s.Credential.AllowsEgress(egressID) {
		return ErrUnauthorizedEgress
	}
	eg, ok := s.egresses[egressID]
	if !ok || eg.EgressEpoch != egressEpoch {
		return ErrUnauthorizedEgress
	}
	// Fail closed when AllowedPrefixes is empty for any real source address (H-10).
	if srcAddr.IsValid() {
		if len(s.Credential.AllowedPrefixes) == 0 || !s.Credential.AllowsSourcePrefix(srcAddr) {
			return ErrUnauthorizedSource
		}
	}
	return nil
}

// ApplyParameters stores negotiated session parameters received during bootstrap or update.
func (s *Session) ApplyParameters(p protocol.SessionParameters) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.MaxFlows > 0 {
		s.maxFlows = p.MaxFlows
	}
	if p.MaxPaths > 0 {
		s.maxPaths = p.MaxPaths
	}
	if p.SuspendTTLSec > 0 {
		s.suspendTTL = time.Duration(p.SuspendTTLSec) * time.Second
	}
	if p.TUNMTU >= protocol.DefaultTUNMTU {
		s.tunMTU = p.TUNMTU
	}
	if len(p.Egresses) > 0 {
		egMap := make(map[uint32]protocol.AuthorizedEgress, len(p.Egresses))
		for _, eg := range p.Egresses {
			egMap[eg.EgressID] = eg
		}
		s.egresses = egMap
	}
}

// AuthorizedEgressList returns a snapshot of authorized egresses.
func (s *Session) AuthorizedEgressList() []protocol.AuthorizedEgress {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]protocol.AuthorizedEgress, 0, len(s.egresses))
	for _, eg := range s.egresses {
		out = append(out, eg)
	}
	return out
}

func (s *Session) MaxFlows() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.maxFlows
}

func (s *Session) MaxPaths() uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.maxPaths
}

func (s *Session) TUNMTU() uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tunMTU
}

func (s *Session) CreatedAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.createdAt
}

func (s *Session) SuspendTTL() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.suspendTTL
}

// CurrentCredential returns a thread-safe snapshot of the session's active peer credential.
func (s *Session) CurrentCredential() security.Credential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.Credential
}

// UpdatePeerPolicy hot-updates non-cryptographic authorization policy fields
// (tags, flow-context requirement, relay targets, remote management) without
// disconnecting the live session.
func (s *Session) UpdatePeerPolicy(nc security.Credential) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Credential.AllowedTags = append([]string(nil), nc.AllowedTags...)
	s.Credential.DefaultTags = append([]string(nil), nc.DefaultTags...)
	s.Credential.RequireFlowContext = nc.RequireFlowContext
	s.Credential.AllowedRelayTargets = append([]string(nil), nc.AllowedRelayTargets...)
	s.Credential.AllowRemoteMgmt = nc.AllowRemoteMgmt
}
