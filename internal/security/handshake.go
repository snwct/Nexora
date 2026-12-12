// SPDX-License-Identifier: GPL-3.0-or-later

package security

import (
	"bufio"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	ClientHelloSize = 136 // 16B salt + 8B peer_tag + 96B encrypted + 16B tag
	ServerHelloSize = 128 // 16B salt + 96B encrypted + 16B tag
	helloPlainSize  = 96

	HelloStatusAccept          uint8 = 0x00
	HelloStatusVersionMismatch uint8 = 0x01
	HelloStatusUnsupportedCap  uint8 = 0x02
	HelloStatusUnauthorized    uint8 = 0x03
	HelloStatusSessionLimit    uint8 = 0x04

	maxClockSkewSeconds = 30
	defaultReplayCap    = 4096
)

var (
	// AntiProbeMaxDelay caps the silent drain period for unrecognized ClientHello probes.
	// Tests may set this to 0.
	AntiProbeMaxDelay = 2500 * time.Millisecond

	// HandshakeTimeout caps each bootstrap handshake flight.
	HandshakeTimeout = 10 * time.Second

	activeProbeSlots = make(chan struct{}, 32)

	ErrHandshakeFailed  = errors.New("security: bootstrap handshake failed")
	ErrClockSkew        = errors.New("security: peer timestamp out of tolerance")
	ErrRejectedByServer = errors.New("security: server rejected handshake")
	ErrHelloReplay      = errors.New("security: replayed ClientHello")
)

// HelloReplayCache deduplicates ClientHello hashes across the 2*maxClockSkewSeconds
// window to prevent passive eavesdropper replay attacks (C-1).
type HelloReplayCache struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
	ring    [][32]byte
	head    int
	count   int
	ttl     time.Duration
	maxSize int
}

func NewHelloReplayCache(maxSize int) *HelloReplayCache {
	if maxSize <= 0 {
		maxSize = defaultReplayCap
	}
	return &HelloReplayCache{
		entries: make(map[[32]byte]time.Time, min(maxSize, 256)),
		ttl:     time.Duration(2*maxClockSkewSeconds+5) * time.Second,
		maxSize: maxSize,
	}
}

// CheckAndInsert returns true if the ClientHello digest was already seen within TTL.
func (c *HelloReplayCache) CheckAndInsert(ch []byte, now time.Time) bool {
	sum := sha256.Sum256(ch)
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.count > 0 {
		head := c.ring[c.head]
		if ts, ok := c.entries[head]; !ok || now.Sub(ts) >= c.ttl {
			delete(c.entries, head)
			c.head++
			if c.head == len(c.ring) {
				c.head = 0
			}
			c.count--
			continue
		}
		break
	}
	if ts, exists := c.entries[sum]; exists && now.Sub(ts) < c.ttl {
		return true
	}
	if len(c.ring) == 0 {
		c.ring = make([][32]byte, c.maxSize)
	}
	if c.count >= c.maxSize {
		old := c.ring[c.head]
		delete(c.entries, old)
		c.head++
		if c.head == len(c.ring) {
			c.head = 0
		}
		c.count--
	}
	tail := (c.head + c.count) % len(c.ring)
	c.ring[tail] = sum
	c.count++
	c.entries[sum] = now
	return false
}

// BootstrapConfig configures either side of the v1 TCP bootstrap handshake.
type BootstrapConfig struct {
	LocalSupportedCaps uint64
	LocalRequiredCaps  uint64
	LocalOptionalCaps  uint64
	LocalBootEpoch     uint64
	ReplayCache        *HelloReplayCache // optional; recommended on Gateway
	NowFunc            func() time.Time
}

// BootstrapResult contains the authenticated session root and encrypted bootstrap
// record channel produced by a successful 1-RTT X25519 + PSK handshake.
type BootstrapResult struct {
	SessionID      [16]byte
	SessionEpoch   uint32
	NetworkDomain  uint32
	SessionRoot    [32]byte
	NegotiatedCaps uint64
	PeerBootEpoch  uint64
	Credential     Credential
	Sender         *RecordDirection
	Receiver       *RecordDirection
	Reader         *bufio.Reader
}

func serverHelloMaterial(helloMat, clientHello, serverSalt []byte) (keyInput, aad []byte) {
	chHash := sha256.Sum256(clientHello)
	keyInput = make([]byte, 0, len(helloMat)+len(serverSalt)+32)
	keyInput = append(keyInput, helloMat...)
	keyInput = append(keyInput, serverSalt...)
	keyInput = append(keyInput, chHash[:]...)
	aad = make([]byte, 0, len(clientHello)+len(serverSalt))
	aad = append(aad, clientHello...)
	aad = append(aad, serverSalt...)
	return keyInput, aad
}

func validTimestamp(ts int64, now time.Time) bool {
	cur := now.Unix()
	diff := cur - ts
	if diff < 0 {
		diff = -diff
	}
	return diff <= maxClockSkewSeconds
}

// ClientBootstrap performs the Edge-side 1-RTT authenticated TCP bootstrap.
// No 0-RTT application data is sent in v1.
func ClientBootstrap(
	conn net.Conn,
	cred Credential,
	sessionID [16]byte,
	sessionEpoch uint32,
	cfg BootstrapConfig,
) (*BootstrapResult, error) {
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	if cfg.LocalSupportedCaps == 0 {
		cfg.LocalSupportedCaps = protocol.AllSupportedCapsV1
	}
	if cfg.LocalRequiredCaps == 0 {
		cfg.LocalRequiredCaps = protocol.DefaultRequiredCaps
	}
	if cfg.LocalOptionalCaps == 0 {
		cfg.LocalOptionalCaps = protocol.DefaultOptionalCaps
	}
	if sessionEpoch == 0 {
		sessionEpoch = 1
	}

	if err := conn.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	defer conn.SetDeadline(time.Time{})

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var prefix [24]byte
	if _, err := rand.Read(prefix[:16]); err != nil {
		return nil, err
	}
	tag := PeerTag(cred, prefix[:16])
	copy(prefix[16:24], tag[:])

	var plain [helloPlainSize]byte
	binary.BigEndian.PutUint16(plain[0:2], protocol.VersionV1)
	plain[2] = protocol.CipherSuiteAES128GCM
	plain[3] = 0
	binary.BigEndian.PutUint64(plain[4:12], uint64(nowFn().Unix()))
	copy(plain[12:28], sessionID[:])
	binary.BigEndian.PutUint32(plain[28:32], sessionEpoch)
	binary.BigEndian.PutUint32(plain[32:36], cred.NetworkDomain)
	binary.BigEndian.PutUint64(plain[36:44], cfg.LocalRequiredCaps)
	binary.BigEndian.PutUint64(plain[44:52], cfg.LocalOptionalCaps)
	binary.BigEndian.PutUint64(plain[52:60], cfg.LocalBootEpoch)
	copy(plain[64:96], priv.PublicKey().Bytes())

	hMat := helloMaterial(cred, prefix[:16], protocol.VersionV1)
	defer clear(hMat)
	chAEAD := NewAES128GCM(Derive(ctxClientHelloKey, hMat))
	var zeroNonce [12]byte
	ch := chAEAD.Seal(prefix[:], zeroNonce[:], plain[:], prefix[:])
	if len(ch) != ClientHelloSize {
		return nil, ErrHandshakeFailed
	}
	if err := writeAll(conn, ch); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 4*1024)
	var sh [ServerHelloSize]byte
	if _, err := io.ReadFull(br, sh[:]); err != nil {
		return nil, err
	}
	shKeyIn, shAAD := serverHelloMaterial(hMat, ch, sh[:16])
	defer clear(shKeyIn)
	shAEAD := NewAES128GCM(Derive(ctxServerHelloKey, shKeyIn))
	shPlain, err := shAEAD.Open(nil, zeroNonce[:], sh[16:], shAAD)
	if err != nil || len(shPlain) != helloPlainSize {
		return nil, ErrHandshakeFailed
	}
	if binary.BigEndian.Uint16(shPlain[0:2]) != protocol.VersionV1 || shPlain[3] != 0 {
		return nil, protocol.ErrBadVersion
	}
	status := shPlain[2]
	if status != HelloStatusAccept {
		if status == HelloStatusUnsupportedCap {
			return nil, protocol.ErrUnsupportedCaps
		}
		return nil, ErrRejectedByServer
	}
	if !validTimestamp(int64(binary.BigEndian.Uint64(shPlain[4:12])), nowFn()) {
		return nil, ErrClockSkew
	}
	if subtle.ConstantTimeCompare(shPlain[12:28], sessionID[:]) != 1 ||
		binary.BigEndian.Uint32(shPlain[28:32]) != sessionEpoch {
		return nil, ErrHandshakeFailed
	}
	negotiatedCaps := binary.BigEndian.Uint64(shPlain[32:40])
	// Verify all required capabilities are set AND no unsupported bits were injected.
	if cfg.LocalRequiredCaps&^negotiatedCaps != 0 || negotiatedCaps&^cfg.LocalSupportedCaps != 0 {
		return nil, protocol.ErrUnsupportedCaps
	}
	peerBootEpoch := binary.BigEndian.Uint64(shPlain[40:48])

	serverPub, err := ecdh.X25519().NewPublicKey(shPlain[64:96])
	if err != nil {
		return nil, ErrHandshakeFailed
	}
	dhSecret, err := priv.ECDH(serverPub)
	if err != nil {
		return nil, ErrHandshakeFailed
	}
	defer clear(dhSecret)
	root := DeriveSessionRoot(hMat, sessionID, sessionEpoch, dhSecret, sh[:16], ch, sh[:])
	return &BootstrapResult{
		SessionID:      sessionID,
		SessionEpoch:   sessionEpoch,
		NetworkDomain:  cred.NetworkDomain,
		SessionRoot:    root,
		NegotiatedCaps: negotiatedCaps,
		PeerBootEpoch:  peerBootEpoch,
		Credential:     cred,
		Sender:         NewRecordDirection(root, protocol.DirectionUplink),
		Receiver:       NewRecordDirection(root, protocol.DirectionDownlink),
		Reader:         br,
	}, nil
}

// ServerBootstrap performs the Gateway-side 1-RTT authenticated TCP bootstrap.
// Unrecognized or replayed ClientHello packets trigger bounded silent anti-probe draining.
func ServerBootstrap(
	conn net.Conn,
	matcher PeerMatcher,
	cfg BootstrapConfig,
) (*BootstrapResult, error) {
	return ServerBootstrapWithReader(conn, bufio.NewReaderSize(conn, 4*1024), matcher, cfg)
}

// ServerBootstrapWithReader performs ServerBootstrap using an already-created
// bufio.Reader (allowing the listener to Peek and demux Native TCP path attaches
// without revealing any plaintext protocol header).
func ServerBootstrapWithReader(
	conn net.Conn,
	br *bufio.Reader,
	matcher PeerMatcher,
	cfg BootstrapConfig,
) (*BootstrapResult, error) {
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	if cfg.LocalSupportedCaps == 0 {
		cfg.LocalSupportedCaps = protocol.AllSupportedCapsV1
	}
	if cfg.LocalRequiredCaps == 0 {
		cfg.LocalRequiredCaps = protocol.DefaultRequiredCaps
	}
	if err := conn.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	defer conn.SetDeadline(time.Time{})

	if br == nil {
		br = bufio.NewReaderSize(conn, 4*1024)
	}
	var ch [ClientHelloSize]byte
	if _, err := io.ReadFull(br, ch[:]); err != nil {
		return nil, err
	}
	cred, ok := matcher(ch[:16], ch[16:24])
	if !ok {
		silentDrainProbe(conn)
		return nil, ErrUnauthorized
	}

	hMat := helloMaterial(cred, ch[:16], protocol.VersionV1)
	defer clear(hMat)
	chAEAD := NewAES128GCM(Derive(ctxClientHelloKey, hMat))
	var zeroNonce [12]byte
	chPlain, err := chAEAD.Open(nil, zeroNonce[:], ch[24:], ch[:24])
	if err != nil || len(chPlain) != helloPlainSize {
		silentDrainProbe(conn)
		return nil, ErrHandshakeFailed
	}

	now := nowFn()
	ver := binary.BigEndian.Uint16(chPlain[0:2])
	suite := chPlain[2]
	flags := chPlain[3]
	ts := int64(binary.BigEndian.Uint64(chPlain[4:12]))
	var sessionID [16]byte
	copy(sessionID[:], chPlain[12:28])
	sessionEpoch := binary.BigEndian.Uint32(chPlain[28:32])
	domain := binary.BigEndian.Uint32(chPlain[32:36])
	peerReq := binary.BigEndian.Uint64(chPlain[36:44])
	peerOpt := binary.BigEndian.Uint64(chPlain[44:52])
	peerBootEpoch := binary.BigEndian.Uint64(chPlain[52:60])

	if ver != protocol.VersionV1 || suite != protocol.CipherSuiteAES128GCM || flags != 0 || sessionEpoch == 0 {
		silentDrainProbe(conn)
		return nil, protocol.ErrBadVersion
	}
	if !validTimestamp(ts, now) {
		silentDrainProbe(conn)
		return nil, ErrClockSkew
	}
	if cfg.ReplayCache != nil && cfg.ReplayCache.CheckAndInsert(ch[:], now) {
		silentDrainProbe(conn)
		return nil, ErrHelloReplay
	}
	if domain != cred.NetworkDomain {
		_ = sendServerReject(conn, hMat, ch[:], sessionID, sessionEpoch, HelloStatusUnauthorized, now)
		return nil, ErrUnauthorized
	}
	clientPub, err := ecdh.X25519().NewPublicKey(chPlain[64:96])
	if err != nil {
		silentDrainProbe(conn)
		return nil, ErrHandshakeFailed
	}

	negotiated, err := protocol.NegotiateCaps(cfg.LocalSupportedCaps, cfg.LocalRequiredCaps, peerReq, peerOpt)
	if err != nil {
		_ = sendServerReject(conn, hMat, ch[:], sessionID, sessionEpoch, HelloStatusUnsupportedCap, now)
		return nil, err
	}

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	// Perform X25519 ECDH BEFORE transmitting ServerHello Accept (rejects low-order points early).
	dhSecret, err := priv.ECDH(clientPub)
	if err != nil {
		silentDrainProbe(conn)
		return nil, ErrHandshakeFailed
	}
	defer clear(dhSecret)

	var serverSalt [16]byte
	if _, err := rand.Read(serverSalt[:]); err != nil {
		return nil, err
	}
	var shPlain [helloPlainSize]byte
	binary.BigEndian.PutUint16(shPlain[0:2], protocol.VersionV1)
	shPlain[2] = HelloStatusAccept
	shPlain[3] = 0
	binary.BigEndian.PutUint64(shPlain[4:12], uint64(now.Unix()))
	copy(shPlain[12:28], sessionID[:])
	binary.BigEndian.PutUint32(shPlain[28:32], sessionEpoch)
	binary.BigEndian.PutUint64(shPlain[32:40], negotiated)
	binary.BigEndian.PutUint64(shPlain[40:48], cfg.LocalBootEpoch)
	copy(shPlain[64:96], priv.PublicKey().Bytes())

	shKeyIn, shAAD := serverHelloMaterial(hMat, ch[:], serverSalt[:])
	defer clear(shKeyIn)
	shAEAD := NewAES128GCM(Derive(ctxServerHelloKey, shKeyIn))
	sh := shAEAD.Seal(serverSalt[:], zeroNonce[:], shPlain[:], shAAD)
	if err := writeAll(conn, sh); err != nil {
		return nil, err
	}

	root := DeriveSessionRoot(hMat, sessionID, sessionEpoch, dhSecret, serverSalt[:], ch[:], sh)
	return &BootstrapResult{
		SessionID:      sessionID,
		SessionEpoch:   sessionEpoch,
		NetworkDomain:  domain,
		SessionRoot:    root,
		NegotiatedCaps: negotiated,
		PeerBootEpoch:  peerBootEpoch,
		Credential:     cred,
		Sender:         NewRecordDirection(root, protocol.DirectionDownlink),
		Receiver:       NewRecordDirection(root, protocol.DirectionUplink),
		Reader:         br,
	}, nil
}

func sendServerReject(conn net.Conn, hMat, ch []byte, sessionID [16]byte, sessionEpoch uint32, status uint8, now time.Time) error {
	var serverSalt [16]byte
	_, _ = rand.Read(serverSalt[:])
	var shPlain [helloPlainSize]byte
	binary.BigEndian.PutUint16(shPlain[0:2], protocol.VersionV1)
	shPlain[2] = status
	binary.BigEndian.PutUint64(shPlain[4:12], uint64(now.Unix()))
	copy(shPlain[12:28], sessionID[:])
	binary.BigEndian.PutUint32(shPlain[28:32], sessionEpoch)
	shKeyIn, shAAD := serverHelloMaterial(hMat, ch, serverSalt[:])
	defer clear(shKeyIn)
	shAEAD := NewAES128GCM(Derive(ctxServerHelloKey, shKeyIn))
	var zeroNonce [12]byte
	sh := shAEAD.Seal(serverSalt[:], zeroNonce[:], shPlain[:], shAAD)
	return writeAll(conn, sh)
}

func silentDrainProbe(conn net.Conn) {
	if AntiProbeMaxDelay <= 0 {
		return
	}
	select {
	case activeProbeSlots <- struct{}{}:
		defer func() { <-activeProbeSlots }()
	default:
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(AntiProbeMaxDelay))
	var discard [512]byte
	_, _ = io.CopyBuffer(io.Discard, io.LimitReader(conn, 8192), discard[:])
}
