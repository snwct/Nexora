// SPDX-License-Identifier: GPL-3.0-or-later

package path

import (
	"net/netip"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
)

func TestPathValidationAntiAmplificationAndNATRebind(t *testing.T) {
	now := time.Unix(1796900000, 0)
	var sid [16]byte
	copy(sid[:], "path-test-sess-1")
	p := NewPath(PathConfig{
		SessionID:    sid,
		SessionEpoch: 1,
		EpochSecret:  security.Derive("path-test", []byte("root")),
		ID:           1,
		Epoch:        1,
		WANID:        1,
		WANName:      "wan1",
		AddrFamily:   4,
		LocalAddr:    netip.MustParseAddrPort("192.0.2.10:50000"),
		RemoteAddr:   netip.MustParseAddrPort("198.51.100.1:4433"),
		NowFunc:      func() time.Time { return now },
	})

	// Anti-amplification: 3x received bytes before verification.
	p.RecordRx(100, now)
	if !p.AllowUnverifiedTx(300) {
		t.Fatalf("expected 300B <= 3x100B to be allowed")
	}
	if p.AllowUnverifiedTx(1) {
		t.Fatalf("expected exceeding 3x amplification budget to be denied")
	}

	ch, err := p.StartValidation(now)
	if err != nil || p.State() != StateValidating {
		t.Fatalf("StartValidation failed: state=%s err=%v", p.State(), err)
	}
	if err := p.VerifyChallengeResponse(protocol.PathResponse{
		PathID:    ch.PathID,
		PathEpoch: ch.PathEpoch,
		Nonce:     ch.Nonce,
	}, now); err != nil {
		t.Fatalf("VerifyChallengeResponse failed: %v", err)
	}
	if p.State() != StateWarmup {
		t.Fatalf("expected WARMUP, got %s", p.State())
	}
	for i := 0; i < 3; i++ {
		p.RecordWarmupAck(now)
	}
	if p.State() != StateActive {
		t.Fatalf("expected ACTIVE after warmup, got %s", p.State())
	}

	// NAT rebind must not overwrite RemoteAddr before candidate challenge completes.
	newAddr := netip.MustParseAddrPort("198.51.100.2:55111")
	candCh, emit, err := p.BeginCandidateRebind(newAddr, 120, now)
	if err != nil || !emit {
		t.Fatalf("BeginCandidateRebind: emit=%v err=%v", emit, err)
	}
	if p.Remote() == newAddr {
		t.Fatalf("unverified NAT rebind address must not replace active RemoteAddr")
	}
	if !p.CompleteCandidateRebind(newAddr, candCh.Nonce, now) {
		t.Fatalf("expected verified candidate rebind to succeed")
	}
	if p.Remote() != newAddr {
		t.Fatalf("expected RemoteAddr updated after candidate verification")
	}
}

func TestDPLPMTUDLadderAndBlackholeRecovery(t *testing.T) {
	now := time.Unix(1796900000, 0)
	m := NewDPLPMTUD(4)
	if m.EffectiveOuterDatagram() != 1232 {
		t.Fatalf("expected base 1232, got %d", m.EffectiveOuterDatagram())
	}

	// Climb two ladder steps: 1280, 1360.
	for _, want := range []uint16{1280, 1360} {
		probe, ok := m.NextProbe(1, 1, now)
		if !ok || probe.ProbeSize != want {
			t.Fatalf("expected probe %d, got ok=%v size=%d", want, ok, probe.ProbeSize)
		}
		if !m.OnProbeAck(protocol.MTUProbeAck{
			PathID:    1,
			PathEpoch: 1,
			ProbeSize: probe.ProbeSize,
			Token:     probe.Token,
		}, 1, 1, now) {
			t.Fatalf("OnProbeAck failed for %d", want)
		}
		if m.EffectiveOuterDatagram() != want {
			t.Fatalf("expected effective %d, got %d", want, m.EffectiveOuterDatagram())
		}
	}

	// Simulate MTU blackhole (3 consecutive large-packet failures).
	dropped := false
	for i := 0; i < 3; i++ {
		d, _ := m.OnBlackholeSignal(now)
		dropped = dropped || d
	}
	if !dropped || m.EffectiveOuterDatagram() != 1232 {
		t.Fatalf("expected blackhole fallback to 1232, dropped=%v effective=%d", dropped, m.EffectiveOuterDatagram())
	}
}
