// SPDX-License-Identifier: GPL-3.0-or-later

package security

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

func testCredential(t *testing.T) Credential {
	t.Helper()
	cred, err := GenerateCredential("edge-home-1", 1, []uint32{10, 20}, []netip.Prefix{
		netip.MustParsePrefix("192.168.10.0/24"),
		netip.MustParsePrefix("fd00:10::/64"),
	})
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	return cred
}

func TestPeerTagDomainSeparation(t *testing.T) {
	cred := testCredential(t)
	salt := bytes.Repeat([]byte{0x42}, 16)
	nexoraTag := PeerTag(cred, salt)

	var foreignMat [40]byte
	copy(foreignMat[0:16], cred.PSK[:])
	copy(foreignMat[16:24], cred.Handle[:])
	copy(foreignMat[24:40], salt)
	foreignTag := Derive("foreign v1 peer tag", foreignMat[:])

	if bytes.Equal(nexoraTag[:], foreignTag[:8]) {
		t.Fatalf("Nexora peer tag must be domain-separated from other context strings")
	}
	if MatchCredential(cred, salt, foreignTag[:8]) {
		t.Fatalf("foreign domain tag must not authenticate against Nexora matcher")
	}
}

func TestBootstrapHandshakeAndRecordExchange(t *testing.T) {
	prevDrain := AntiProbeMaxDelay
	AntiProbeMaxDelay = 0
	defer func() { AntiProbeMaxDelay = prevDrain }()

	cred := testCredential(t)
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	var sid [16]byte
	copy(sid[:], "nexora-session-1")
	now := time.Unix(1796900000, 0)
	cfg := BootstrapConfig{
		LocalSupportedCaps: protocol.AllSupportedCapsV1,
		LocalRequiredCaps:  protocol.DefaultRequiredCaps,
		LocalOptionalCaps:  protocol.DefaultOptionalCaps,
		LocalBootEpoch:     77,
		NowFunc:            func() time.Time { return now },
	}

	errCh := make(chan error, 1)
	var srvRes *BootstrapResult
	go func() {
		var err error
		srvRes, err = ServerBootstrap(sConn, NewPeerMatcher([]Credential{cred}), cfg)
		errCh <- err
	}()

	cliRes, err := ClientBootstrap(cConn, cred, sid, 1, cfg)
	if err != nil {
		t.Fatalf("ClientBootstrap: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("ServerBootstrap: %v", err)
	}
	if cliRes.SessionRoot != srvRes.SessionRoot {
		t.Fatalf("session root mismatch between edge and gateway")
	}
	if cliRes.NegotiatedCaps != protocol.AllSupportedCapsV1 {
		t.Fatalf("unexpected negotiated caps: 0x%x", cliRes.NegotiatedCaps)
	}

	// Verify bidirectional encrypted TCP records.
	msg := []byte("session-parameters-payload")
	go func() {
		_ = srvRes.Sender.SealWrite(sConn, msg)
	}()
	got, err := cliRes.Receiver.ReadOpen(cliRes.Reader)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("record exchange failed: got=%q err=%v", got, err)
	}
}

func TestPathCipherSealOpenReplayAndKeyRotation(t *testing.T) {
	var sid [16]byte
	copy(sid[:], "session-vector-1")
	root := Derive("test root", []byte("seed"))

	now := time.Unix(1796900000, 0)
	nowFn := func() time.Time { return now }

	tx := NewPathCipher(PathCipherConfig{
		SessionID:    sid,
		SessionEpoch: 2,
		PathID:       3,
		PathEpoch:    1,
		Direction:    protocol.DirectionUplink,
		EpochSecret:  root,
		KeyEpoch:     0,
		NowFunc:      nowFn,
		MaxPackets:   10,
	})
	rx := NewPathCipher(PathCipherConfig{
		SessionID:    sid,
		SessionEpoch: 2,
		PathID:       3,
		PathEpoch:    1,
		Direction:    protocol.DirectionUplink,
		EpochSecret:  root,
		KeyEpoch:     0,
		NowFunc:      nowFn,
		MaxPackets:   10,
	})

	wire1, pn1, ke1, err := tx.Seal(protocol.OuterFlagAckEliciting, []byte("pkt-one"), nil)
	if err != nil || pn1 != 1 || ke1 != 0 {
		t.Fatalf("Seal 1 failed: pn=%d ke=%d err=%v", pn1, ke1, err)
	}
	wire2, pn2, _, err := tx.Seal(protocol.OuterFlagAckEliciting, []byte("pkt-two"), nil)
	if err != nil || pn2 != 2 {
		t.Fatalf("Seal 2 failed: pn=%d err=%v", pn2, err)
	}

	// Tampering AAD (outer header) must fail authentication.
	tampered := bytes.Clone(wire1)
	tampered[1] ^= protocol.OuterFlagProbe
	if _, _, err := rx.Open(tampered, nil); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on AAD tamper, got %v", err)
	}

	// Out-of-order receive (2 then 1) succeeds, then replay of 2 fails.
	hdr2, p2, err := rx.Open(wire2, nil)
	if err != nil || hdr2.PacketNumber != 2 || string(p2) != "pkt-two" {
		t.Fatalf("Open 2 failed: %v %q", err, p2)
	}
	if _, _, err := rx.Open(wire2, nil); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Rotate to KeyEpoch 1; PacketNumber must keep incrementing (3) without reset.
	salt := [16]byte{1, 2, 3, 4}
	nextRoot := DeriveNextEpochSecret(root, 1, salt)
	if err := tx.InstallKeyEpoch(1, nextRoot, 30*time.Second); err != nil {
		t.Fatalf("tx InstallKeyEpoch: %v", err)
	}
	if err := rx.InstallKeyEpoch(1, nextRoot, 30*time.Second); err != nil {
		t.Fatalf("rx InstallKeyEpoch: %v", err)
	}

	// In-flight packet 1 from KeyEpoch 0 still decrypts during overlap window.
	hdr1, p1, err := rx.Open(wire1, nil)
	if err != nil || hdr1.KeyEpoch != 0 || string(p1) != "pkt-one" {
		t.Fatalf("overlap Open 1 failed: %v %q", err, p1)
	}

	wire3, pn3, ke3, err := tx.Seal(protocol.OuterFlagAckEliciting, []byte("pkt-three"), nil)
	if err != nil || pn3 != 3 || ke3 != 1 {
		t.Fatalf("post-rotate Seal 3 failed: pn=%d ke=%d err=%v", pn3, ke3, err)
	}
	hdr3, p3, err := rx.Open(wire3, nil)
	if err != nil || hdr3.KeyEpoch != 1 || hdr3.PacketNumber != 3 || string(p3) != "pkt-three" {
		t.Fatalf("Open 3 failed: %v %q", err, p3)
	}

	// After retirement, KeyEpoch 0 packets must be rejected.
	rx.RetirePreviousKey(1)
	wireOld := bytes.Clone(wire1)
	// Force unseen PN=99 with KeyEpoch 0 header to test retired key rejection.
	wireOld[23] = 99
	if _, _, err := rx.Open(wireOld, nil); !errors.Is(err, ErrUnknownKeyEpoch) {
		t.Fatalf("expected ErrUnknownKeyEpoch after retirement, got %v", err)
	}
}

func TestReplayWindowEdgeCases(t *testing.T) {
	var rw ReplayWindow
	if !rw.IsReplayed(0) {
		t.Fatalf("PN=0 must be rejected")
	}
	rw.Mark(1)
	if !rw.IsReplayed(1) {
		t.Fatalf("duplicate PN=1 must be rejected")
	}
	rw.Mark(ReplayWindowWidth + 10)
	if !rw.IsReplayed(10) {
		t.Fatalf("PN behind 4096 window must be rejected")
	}
	if rw.IsReplayed(11) {
		t.Fatalf("PN inside 4096 window must be accepted")
	}
	rw.Mark(11)
	if !rw.IsReplayed(11) {
		t.Fatalf("marked PN=11 must now be rejected")
	}
}

// Regression test for C-1: passive eavesdropper replaying a captured 136-byte
// ClientHello within the 60s window must be rejected by HelloReplayCache.
func TestServerBootstrapRejectsClientHelloReplay(t *testing.T) {
	prevDrain := AntiProbeMaxDelay
	AntiProbeMaxDelay = 0
	defer func() { AntiProbeMaxDelay = prevDrain }()

	now := time.Unix(1796900000, 0)
	cred, err := GenerateCredential("edge-replay", 1, []uint32{1}, nil)
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	matcher := NewPeerMatcher([]Credential{cred})
	cache := NewHelloReplayCache(0)
	cfg := BootstrapConfig{
		LocalSupportedCaps: protocol.AllSupportedCapsV1,
		LocalRequiredCaps:  protocol.DefaultRequiredCaps,
		LocalOptionalCaps:  protocol.DefaultOptionalCaps,
		ReplayCache:        cache,
		NowFunc:            func() time.Time { return now },
	}

	// Capture the first 136 bytes (ClientHello) while allowing the first handshake to succeed.
	cConn, sConn := net.Pipe()
	captured := make([]byte, 0, ClientHelloSize)
	tapConn := &captureReadConn{Conn: sConn, limit: ClientHelloSize, buf: &captured}

	var sid [16]byte
	copy(sid[:], "replay-session-1")
	srvErr := make(chan error, 1)
	go func() {
		_, e := ServerBootstrap(tapConn, matcher, cfg)
		srvErr <- e
	}()
	if _, err := ClientBootstrap(cConn, cred, sid, 1, cfg); err != nil {
		t.Fatalf("initial ClientBootstrap failed: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("initial ServerBootstrap failed: %v", err)
	}
	_ = cConn.Close()
	_ = sConn.Close()

	if len(captured) != ClientHelloSize {
		t.Fatalf("expected %d captured ClientHello bytes, got %d", ClientHelloSize, len(captured))
	}

	// Replay the exact captured ClientHello bytes on a new connection.
	rc, rs := net.Pipe()
	go func() {
		_, _ = rc.Write(captured)
		_ = rc.Close()
	}()
	_, err = ServerBootstrap(rs, matcher, cfg)
	_ = rs.Close()
	if !errors.Is(err, ErrHelloReplay) {
		t.Fatalf("expected ErrHelloReplay on replayed ClientHello, got %v", err)
	}
}

type captureReadConn struct {
	net.Conn
	limit int
	buf   *[]byte
}

func (c *captureReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && len(*c.buf) < c.limit {
		need := c.limit - len(*c.buf)
		if n < need {
			need = n
		}
		*c.buf = append(*c.buf, p[:need]...)
	}
	return n, err
}
