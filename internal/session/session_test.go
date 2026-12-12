// SPDX-License-Identifier: GPL-3.0-or-later

package session

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
)

func testSession(t *testing.T, nowFn func() time.Time) *Session {
	t.Helper()
	cred, err := security.GenerateCredential("edge-test", 1, []uint32{10}, []netip.Prefix{
		netip.MustParsePrefix("10.0.1.0/24"),
	})
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	var sid [16]byte
	copy(sid[:], "session-unit-001")
	boot := &security.BootstrapResult{
		SessionID:      sid,
		SessionEpoch:   1,
		NetworkDomain:  1,
		SessionRoot:    security.Derive("unit", []byte("root")),
		NegotiatedCaps: protocol.AllSupportedCapsV1,
		Credential:     cred,
	}
	return New(Config{
		Bootstrap: boot,
		Egresses: []protocol.AuthorizedEgress{
			{EgressID: 10, EgressEpoch: 2, UplinkRateBps: 100_000_000, DownlinkRateBps: 100_000_000},
		},
		SuspendTTL: 60 * time.Second,
		NowFunc:    nowFn,
	})
}

func TestSessionLifecycleAndAuthorization(t *testing.T) {
	now := time.Unix(1796900000, 0)
	s := testSession(t, func() time.Time { return now })

	if err := s.AuthorizeFlow(10, 2, netip.MustParseAddr("10.0.1.50")); err != nil {
		t.Fatalf("expected authorized flow: %v", err)
	}
	if err := s.AuthorizeFlow(99, 1, netip.MustParseAddr("10.0.1.50")); !errors.Is(err, ErrUnauthorizedEgress) {
		t.Fatalf("expected ErrUnauthorizedEgress, got %v", err)
	}
	if err := s.AuthorizeFlow(10, 1, netip.MustParseAddr("10.0.1.50")); !errors.Is(err, ErrUnauthorizedEgress) {
		t.Fatalf("expected egress epoch mismatch rejection, got %v", err)
	}
	if err := s.AuthorizeFlow(10, 2, netip.MustParseAddr("192.168.99.5")); !errors.Is(err, ErrUnauthorizedSource) {
		t.Fatalf("expected ErrUnauthorizedSource, got %v", err)
	}

	if err := s.Transition(StateSuspended); err != nil {
		t.Fatalf("suspend transition: %v", err)
	}
	now = now.Add(61 * time.Second)
	if !s.CheckSuspendExpiry() || s.State() != StateClosed {
		t.Fatalf("expected suspended session to expire into CLOSED")
	}
	if err := s.Transition(StateActive); !errors.Is(err, ErrIllegalTransition) {
		t.Fatalf("expected ErrIllegalTransition from CLOSED -> ACTIVE, got %v", err)
	}
}

func TestControlQueueIdempotencyAndKeyRotation(t *testing.T) {
	now := time.Unix(1796900000, 0)
	edge := testSession(t, func() time.Time { return now })
	gw := testSession(t, func() time.Time { return now })

	var edgeRotated, gwRotated uint32
	var edgeConfirmed uint32
	edge.SetKeyHooks(func(e uint32, _ [32]byte) { edgeRotated = e }, func(e uint32) { edgeConfirmed = e })
	gw.SetKeyHooks(func(e uint32, _ [32]byte) { gwRotated = e }, nil)

	ku, err := edge.InitiateKeyUpdate()
	if err != nil || edgeRotated != 1 {
		t.Fatalf("InitiateKeyUpdate failed: err=%v epoch=%d", err, edgeRotated)
	}
	// Duplicate KEY_UPDATE must be idempotent.
	if err := gw.HandleKeyUpdate(ku); err != nil {
		t.Fatalf("HandleKeyUpdate first: %v", err)
	}
	if err := gw.HandleKeyUpdate(ku); err != nil {
		t.Fatalf("HandleKeyUpdate duplicate: %v", err)
	}
	if gwRotated != 1 {
		t.Fatalf("expected gateway key epoch 1, got %d", gwRotated)
	}
	due := gw.Control.CollectDue(now, 4)
	if len(due) != 1 || due[0].Type != protocol.FrameKeyConfirm {
		t.Fatalf("expected KEY_CONFIRM queued on gateway, got %+v", due)
	}
	kc, err := protocol.DecodeKeyConfirm(due[0].Body)
	if err != nil {
		t.Fatalf("DecodeKeyConfirm: %v", err)
	}
	edge.HandleKeyConfirm(kc)
	if edgeConfirmed != 1 {
		t.Fatalf("expected edge confirmation for epoch 1, got %d", edgeConfirmed)
	}
}

// Regression test for C-5: concurrent Edge and Gateway KEY_UPDATE initiation
// must deterministically break ties (Gateway wins) so both peers converge to the
// exact same KeyEpoch=1 secret without desync.
func TestConcurrentKeyUpdateDeterministicTieBreak(t *testing.T) {
	now := time.Unix(1796900000, 0)
	nowFn := func() time.Time { return now }
	cred, err := security.GenerateCredential("edge-tie", 1, []uint32{1}, nil)
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	var sid [16]byte
	copy(sid[:], "tiebreak-sess-01")
	root := security.Derive("tiebreak", []byte("shared-root"))
	boot := &security.BootstrapResult{
		SessionID:      sid,
		SessionEpoch:   1,
		NetworkDomain:  1,
		SessionRoot:    root,
		NegotiatedCaps: protocol.AllSupportedCapsV1,
		Credential:     cred,
	}
	edge := New(Config{Bootstrap: boot, RoleIsGateway: false, NowFunc: nowFn})
	gw := New(Config{Bootstrap: boot, RoleIsGateway: true, NowFunc: nowFn})

	var edgeStaged, gwStaged bool
	edge.SetKeyStageHooks(
		func(uint32, [32]byte) { edgeStaged = true },
		func() { edgeStaged = false },
	)
	gw.SetKeyStageHooks(
		func(uint32, [32]byte) { gwStaged = true },
		func() { gwStaged = false },
	)

	// Both sides initiate KEY_UPDATE to epoch 1 simultaneously with distinct salts.
	edgeKU, err := edge.InitiateKeyUpdate()
	if err != nil || !edgeStaged {
		t.Fatalf("edge InitiateKeyUpdate: staged=%v err=%v", edgeStaged, err)
	}
	gwKU, err := gw.InitiateKeyUpdate()
	if err != nil || !gwStaged {
		t.Fatalf("gw InitiateKeyUpdate: staged=%v err=%v", gwStaged, err)
	}

	// Gateway receives Edge's concurrent KEY_UPDATE: Gateway MUST win and ignore Edge's.
	if err := gw.HandleKeyUpdate(edgeKU); err != nil {
		t.Fatalf("gw HandleKeyUpdate: %v", err)
	}
	// Edge receives Gateway's concurrent KEY_UPDATE: Edge MUST abort its staged key and install Gateway's.
	if err := edge.HandleKeyUpdate(gwKU); err != nil {
		t.Fatalf("edge HandleKeyUpdate: %v", err)
	}
	if edgeStaged {
		t.Fatalf("expected Edge staged key cleared on tie-break defeat")
	}

	// Edge emits KEY_CONFIRM for Gateway's epoch 1; Gateway promotes staged key.
	due := edge.Control.CollectDue(now, 4)
	var kc protocol.KeyConfirm
	foundKC := false
	for _, fr := range due {
		if fr.Type == protocol.FrameKeyConfirm {
			var err error
			kc, err = protocol.DecodeKeyConfirm(fr.Body)
			if err != nil {
				t.Fatalf("DecodeKeyConfirm: %v", err)
			}
			foundKC = true
		}
	}
	if !foundKC {
		t.Fatalf("expected KEY_CONFIRM queued by Edge after accepting Gateway's winning KEY_UPDATE")
	}
	gw.HandleKeyConfirm(kc)

	edgeEpoch, edgeSec := edge.CurrentKeyMaterial()
	gwEpoch, gwSec := gw.CurrentKeyMaterial()
	if edgeEpoch != 1 || gwEpoch != 1 || edgeSec != gwSec {
		t.Fatalf("peers diverged after concurrent KEY_UPDATE: edge=(e=%d,%x) gw=(e=%d,%x)",
			edgeEpoch, edgeSec[:4], gwEpoch, gwSec[:4])
	}
}

func TestAuthorizeFlowFailsClosedOnEmptyPrefixesAndKeyPendingRecovery(t *testing.T) {
	now := time.Unix(1796900000, 0)
	nowFn := func() time.Time { return now }
	cred, err := security.GenerateCredential("edge-empty-pfx", 1, []uint32{1}, nil)
	if err != nil {
		t.Fatalf("GenerateCredential: %v", err)
	}
	var sid [16]byte
	copy(sid[:], "empty-pfx-sess01")
	boot := &security.BootstrapResult{
		SessionID:      sid,
		SessionEpoch:   1,
		NetworkDomain:  1,
		SessionRoot:    security.Derive("unit", []byte("root2")),
		NegotiatedCaps: protocol.AllSupportedCapsV1,
		Credential:     cred,
	}
	s := New(Config{
		Bootstrap: boot,
		Egresses:  []protocol.AuthorizedEgress{{EgressID: 1, EgressEpoch: 1}},
		NowFunc:   nowFn,
	})
	// H-10: empty AllowedPrefixes must fail closed on real source IP.
	if err := s.AuthorizeFlow(1, 1, netip.MustParseAddr("10.0.0.5")); !errors.Is(err, ErrUnauthorizedSource) {
		t.Fatalf("expected ErrUnauthorizedSource when AllowedPrefixes is empty, got %v", err)
	}

	// H-8: CheckKeyUpdateTimeout aborts stuck keyPending cleanly; PromoteOnPeerEpoch promotes on peer traffic.
	aborted := false
	confirmed := uint32(0)
	s.SetKeyStageHooks(func(uint32, [32]byte) {}, func() { aborted = true })
	s.SetKeyHooks(nil, func(e uint32) { confirmed = e })

	if _, err := s.InitiateKeyUpdate(); err != nil {
		t.Fatalf("InitiateKeyUpdate #1: %v", err)
	}
	now = now.Add(25 * time.Second)
	if !s.CheckKeyUpdateTimeout(now, 20*time.Second) || !aborted || s.IsKeyUpdatePending() {
		t.Fatalf("expected stuck keyPending aborted after timeout")
	}

	if _, err := s.InitiateKeyUpdate(); err != nil {
		t.Fatalf("InitiateKeyUpdate #2: %v", err)
	}
	stagedEpoch, _, pending := s.PendingKeyMaterial()
	if !pending || stagedEpoch != 1 {
		t.Fatalf("expected staged epoch 1 pending")
	}
	if !s.PromoteOnPeerEpoch(1) || confirmed != 1 || s.IsKeyUpdatePending() {
		t.Fatalf("expected PromoteOnPeerEpoch to promote epoch 1 cleanly")
	}
}
