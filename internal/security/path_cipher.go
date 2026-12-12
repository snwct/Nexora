// SPDX-License-Identifier: GPL-3.0-or-later

package security

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	MaxKeyPackets    uint64 = 1 << 24
	MaxKeyBytes      uint64 = 1 << 34
	MaxKeyAge               = 30 * time.Minute
	KeyOverlapWindow        = 30 * time.Second
)

var (
	ErrKeyExhausted     = errors.New("security: traffic key usage limit reached")
	ErrReplayDetected   = errors.New("security: replayed or out-of-window packet")
	ErrUnknownKeyEpoch  = errors.New("security: unknown or retired key epoch")
	ErrHeaderMismatch   = errors.New("security: packet header does not match path scope")
	ErrAuthFailed       = errors.New("security: packet authentication failed")
	ErrInvalidKeyUpdate = errors.New("security: invalid key epoch transition")
)

type keySlot struct {
	aead        cipher.AEAD
	packets     atomic.Uint64
	bytes       atomic.Uint64
	installedNs int64
	retireNs    int64 // non-zero only for previous overlapping receive key
	epoch       uint32
}

type keyRing struct {
	current *keySlot
	prev    *keySlot
	staged  *keySlot
}

// PathCipher provides directional AEAD protection, strictly monotonic
// PacketNumber allocation, anti-replay, and overlapping KeyEpoch rotation for a
// single (SessionID, SessionEpoch, PathID, PathEpoch, Direction).
// Seal and Open execute AES-GCM without holding any mutex.
type PathCipher struct {
	keys       atomic.Pointer[keyRing]
	nextPN     atomic.Uint64
	maxPackets uint64
	maxBytes   uint64
	maxAgeNs   int64

	sessionID    [16]byte
	sessionTag   [8]byte
	sessionEpoch uint32
	pathID       uint32
	pathEpoch    uint32
	direction    protocol.Direction
	nowFn        func() time.Time

	rotMu sync.Mutex // serializes rare key-rotation mutations only

	replayMu sync.Mutex
	replay   *ReplayWindow // allocated lazily on RX only (saves 512B on TX ciphers)
}

type PathCipherConfig struct {
	SessionID    [16]byte
	SessionEpoch uint32
	PathID       uint32
	PathEpoch    uint32
	Direction    protocol.Direction
	EpochSecret  [32]byte
	KeyEpoch     uint32
	NowFunc      func() time.Time
	MaxPackets   uint64
	MaxBytes     uint64
	MaxAge       time.Duration
}

func NewPathCipher(cfg PathCipherConfig) *PathCipher {
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	maxPkts := cfg.MaxPackets
	if maxPkts == 0 {
		maxPkts = MaxKeyPackets
	}
	maxBytes := cfg.MaxBytes
	if maxBytes == 0 {
		maxBytes = MaxKeyBytes
	}
	maxAge := cfg.MaxAge
	if maxAge == 0 {
		maxAge = MaxKeyAge
	}
	var tag [8]byte
	copy(tag[:], cfg.SessionID[:8])
	secret := DerivePathKey(cfg.EpochSecret, cfg.SessionID, cfg.SessionEpoch, cfg.PathID, cfg.PathEpoch, cfg.Direction, cfg.KeyEpoch)
	cur := &keySlot{
		epoch:       cfg.KeyEpoch,
		aead:        NewAES128GCM(secret),
		installedNs: nowFn().UnixNano(),
	}
	pc := &PathCipher{
		sessionID:    cfg.SessionID,
		sessionTag:   tag,
		sessionEpoch: cfg.SessionEpoch,
		pathID:       cfg.PathID,
		pathEpoch:    cfg.PathEpoch,
		direction:    cfg.Direction,
		nowFn:        nowFn,
		maxPackets:   maxPkts,
		maxBytes:     maxBytes,
		maxAgeNs:     int64(maxAge),
	}
	pc.keys.Store(&keyRing{current: cur})
	return pc
}

// StageKeyEpoch prepares KeyEpoch+1 for decryption while keeping current active
// for outbound encryption until peer confirms KEY_UPDATE via KEY_CONFIRM.
func (c *PathCipher) StageKeyEpoch(newKeyEpoch uint32, epochSecret [32]byte) error {
	c.rotMu.Lock()
	defer c.rotMu.Unlock()
	ring := c.keys.Load()
	if ring.current.epoch == math.MaxUint16 || newKeyEpoch != ring.current.epoch+1 {
		return ErrInvalidKeyUpdate
	}
	secret := DerivePathKey(epochSecret, c.sessionID, c.sessionEpoch, c.pathID, c.pathEpoch, c.direction, newKeyEpoch)
	staged := &keySlot{
		epoch:       newKeyEpoch,
		aead:        NewAES128GCM(secret),
		installedNs: c.nowFn().UnixNano(),
	}
	c.keys.Store(&keyRing{current: ring.current, prev: ring.prev, staged: staged})
	return nil
}

// PromoteStagedKeyEpoch switches outbound encryption to the previously staged KeyEpoch
// and moves the old active key into the overlap receive slot. PacketNumber never resets.
func (c *PathCipher) PromoteStagedKeyEpoch(overlap time.Duration) {
	c.rotMu.Lock()
	defer c.rotMu.Unlock()
	ring := c.keys.Load()
	if ring.staged == nil {
		return
	}
	if overlap <= 0 {
		overlap = KeyOverlapWindow
	}
	now := c.nowFn().UnixNano()
	old := &keySlot{
		epoch:       ring.current.epoch,
		aead:        ring.current.aead,
		installedNs: ring.current.installedNs,
		retireNs:    now + int64(overlap),
	}
	old.packets.Store(ring.current.packets.Load())
	old.bytes.Store(ring.current.bytes.Load())
	c.keys.Store(&keyRing{current: ring.staged, prev: old})
}

// ClearStagedKeyEpoch drops a cancelled staged key epoch (used on concurrent KEY_UPDATE tie-break).
func (c *PathCipher) ClearStagedKeyEpoch() {
	c.rotMu.Lock()
	ring := c.keys.Load()
	if ring.staged != nil {
		c.keys.Store(&keyRing{current: ring.current, prev: ring.prev})
	}
	c.rotMu.Unlock()
}

// InstallKeyEpoch installs KeyEpoch+1 immediately for both send and receive,
// retaining the prior epoch for overlap decryption. PacketNumber never resets.
func (c *PathCipher) InstallKeyEpoch(newKeyEpoch uint32, epochSecret [32]byte, overlap time.Duration) error {
	c.rotMu.Lock()
	defer c.rotMu.Unlock()
	ring := c.keys.Load()
	if newKeyEpoch == ring.current.epoch {
		return nil
	}
	if ring.current.epoch == math.MaxUint16 || newKeyEpoch != ring.current.epoch+1 {
		return ErrInvalidKeyUpdate
	}
	if overlap <= 0 {
		overlap = KeyOverlapWindow
	}
	now := c.nowFn().UnixNano()
	old := &keySlot{
		epoch:       ring.current.epoch,
		aead:        ring.current.aead,
		installedNs: ring.current.installedNs,
		retireNs:    now + int64(overlap),
	}
	old.packets.Store(ring.current.packets.Load())
	old.bytes.Store(ring.current.bytes.Load())
	secret := DerivePathKey(epochSecret, c.sessionID, c.sessionEpoch, c.pathID, c.pathEpoch, c.direction, newKeyEpoch)
	cur := &keySlot{
		epoch:       newKeyEpoch,
		aead:        NewAES128GCM(secret),
		installedNs: now,
	}
	c.keys.Store(&keyRing{current: cur, prev: old})
	return nil
}

// RetirePreviousKey explicitly drops the prior overlap key after KEY_CONFIRM.
func (c *PathCipher) RetirePreviousKey(confirmedEpoch uint32) {
	c.rotMu.Lock()
	ring := c.keys.Load()
	if ring.prev != nil && confirmedEpoch >= ring.current.epoch {
		c.keys.Store(&keyRing{current: ring.current, staged: ring.staged})
	}
	c.rotMu.Unlock()
}

// NeedsKeyUpdate reports whether the active key has crossed 75% of its packet,
// byte, or age limits.
func (c *PathCipher) NeedsKeyUpdate() bool {
	cur := c.keys.Load().current
	return cur.packets.Load() >= (c.maxPackets*3)/4 ||
		cur.bytes.Load() >= (c.maxBytes*3)/4 ||
		c.nowFn().UnixNano()-cur.installedNs >= (c.maxAgeNs*3)/4
}

// KeyEpoch returns the active encryption key epoch.
func (c *PathCipher) KeyEpoch() uint32 {
	return c.keys.Load().current.epoch
}

// Seal encrypts payload with the 24-byte outer header as AAD and returns the
// full UDP datagram bytes along with the assigned PacketNumber and KeyEpoch.
// If dst has sufficient capacity (including aliasing payload at dst[OuterHeaderSize:]),
// Seal encrypts directly into dst with zero allocations.
func (c *PathCipher) Seal(flags uint8, payload []byte, dst []byte) ([]byte, uint64, uint32, error) {
	if len(payload) == 0 {
		return nil, 0, 0, protocol.ErrMalformedFrame
	}
	cur := c.keys.Load().current
	pkts := cur.packets.Load()
	usedBytes := cur.bytes.Load()
	if pkts >= c.maxPackets || uint64(len(payload)) > c.maxBytes-usedBytes {
		return nil, 0, 0, ErrKeyExhausted
	}
	// Check key age every 256 packets or when close to limits to avoid per-packet clock syscalls.
	if (pkts&255) == 0 && c.nowFn().UnixNano()-cur.installedNs >= c.maxAgeNs {
		return nil, 0, 0, ErrKeyExhausted
	}
	pn := c.nextPN.Add(1)
	if pn > protocol.MaxPacketNumber {
		return nil, 0, 0, ErrKeyExhausted
	}
	epoch := cur.epoch
	hdr := protocol.OuterHeader{
		Version:      protocol.VersionV1,
		Flags:        flags,
		Direction:    c.direction,
		SessionTag:   c.sessionTag,
		SessionEpoch: c.sessionEpoch,
		PathID:       c.pathID,
		PathEpoch:    c.pathEpoch,
		KeyEpoch:     epoch,
		PacketNumber: pn,
	}
	total := protocol.OuterHeaderSize + len(payload) + protocol.AuthTagSize
	if cap(dst) < total {
		dst = make([]byte, protocol.OuterHeaderSize, total+12)
	} else {
		dst = dst[:protocol.OuterHeaderSize]
	}
	if err := protocol.MarshalOuterHeader(dst, hdr); err != nil {
		return nil, 0, 0, err
	}
	var nonce []byte
	if cap(dst) >= total+12 {
		nonce = dst[total : total+12]
	} else {
		var tmp [12]byte
		nonce = tmp[:]
	}
	binary.BigEndian.PutUint32(nonce[0:4], epoch)
	binary.BigEndian.PutUint64(nonce[4:12], pn)
	out := cur.aead.Seal(dst, nonce, payload, dst[:protocol.OuterHeaderSize])
	cur.packets.Add(1)
	cur.bytes.Add(uint64(len(payload)))
	return out, pn, epoch, nil
}

// Open validates the outer header, anti-replay window, key epoch (current or
// valid overlap previous), and AEAD authentication tag.
func (c *PathCipher) Open(packet []byte, dst []byte) (protocol.OuterHeader, []byte, error) {
	if len(packet) <= protocol.OuterOverhead {
		return protocol.OuterHeader{}, nil, protocol.ErrShortBuffer
	}
	hdr, err := protocol.UnmarshalOuterHeader(packet[:protocol.OuterHeaderSize])
	if err != nil {
		return protocol.OuterHeader{}, nil, err
	}
	plain, err := c.OpenHeader(hdr, packet, dst)
	if err != nil {
		return protocol.OuterHeader{}, nil, err
	}
	return hdr, plain, nil
}

// OpenHeader decrypts packet using an already-parsed OuterHeader, avoiding
// redundant outer-header unmarshaling on the Gateway/Edge RX hot path.
// If dst aliases packet[OuterHeaderSize:OuterHeaderSize], decryption is in-place (zero alloc).
func (c *PathCipher) OpenHeader(hdr protocol.OuterHeader, packet []byte, dst []byte) ([]byte, error) {
	if len(packet) <= protocol.OuterOverhead {
		return nil, protocol.ErrShortBuffer
	}
	if hdr.SessionTag != c.sessionTag ||
		hdr.SessionEpoch != c.sessionEpoch ||
		hdr.PathID != c.pathID ||
		hdr.PathEpoch != c.pathEpoch ||
		hdr.Direction != c.direction {
		return nil, ErrHeaderMismatch
	}

	// Fast anti-replay pre-check before AEAD work.
	c.replayMu.Lock()
	if c.replay != nil && c.replay.IsReplayed(hdr.PacketNumber) {
		c.replayMu.Unlock()
		return nil, ErrReplayDetected
	}
	c.replayMu.Unlock()

	ring := c.keys.Load()
	var slot *keySlot
	switch {
	case hdr.KeyEpoch == ring.current.epoch:
		slot = ring.current
	case ring.staged != nil && hdr.KeyEpoch == ring.staged.epoch:
		slot = ring.staged
	case ring.prev != nil && hdr.KeyEpoch == ring.prev.epoch:
		if c.nowFn().UnixNano() > ring.prev.retireNs {
			c.rotMu.Lock()
			cur := c.keys.Load()
			if cur.prev == ring.prev {
				c.keys.Store(&keyRing{current: cur.current, staged: cur.staged})
			}
			c.rotMu.Unlock()
			return nil, ErrUnknownKeyEpoch
		}
		slot = ring.prev
	default:
		return nil, ErrUnknownKeyEpoch
	}

	plainLen := len(packet) - protocol.OuterOverhead
	if slot.packets.Load() >= c.maxPackets || uint64(plainLen) > c.maxBytes-slot.bytes.Load() {
		return nil, ErrKeyExhausted
	}
	ctLen := len(packet) - protocol.OuterHeaderSize
	if cap(dst) < plainLen {
		dst = make([]byte, 0, ctLen+12)
	} else {
		dst = dst[:0]
	}
	var nonce []byte
	if cap(dst) >= ctLen+12 {
		nonce = dst[ctLen : ctLen+12]
	} else {
		var tmp [12]byte
		nonce = tmp[:]
	}
	binary.BigEndian.PutUint32(nonce[0:4], hdr.KeyEpoch)
	binary.BigEndian.PutUint64(nonce[4:12], hdr.PacketNumber)
	plain, err := slot.aead.Open(dst, nonce, packet[protocol.OuterHeaderSize:], packet[:protocol.OuterHeaderSize])
	if err != nil {
		return nil, ErrAuthFailed
	}

	// Authenticated packet consumes its packet number regardless of inner frame validity.
	c.replayMu.Lock()
	if c.replay == nil {
		c.replay = &ReplayWindow{}
	}
	if c.replay.IsReplayed(hdr.PacketNumber) {
		c.replayMu.Unlock()
		return nil, ErrReplayDetected
	}
	c.replay.Mark(hdr.PacketNumber)
	c.replayMu.Unlock()

	slot.packets.Add(1)
	slot.bytes.Add(uint64(len(plain)))
	return plain, nil
}
