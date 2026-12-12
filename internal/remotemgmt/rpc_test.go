// SPDX-License-Identifier: GPL-3.0-or-later

package remotemgmt

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
)

func newTestSessionPair(t *testing.T) (*session.Session, *session.Session) {
	t.Helper()
	var sid [16]byte
	sid[0] = 0x55
	var root [32]byte
	root[0] = 0xaa
	cred := security.Credential{
		KeyRef:          "edge-test",
		NetworkDomain:   1,
		AllowedEgresses: []uint32{1},
		AllowRemoteMgmt: true,
	}
	boot := &security.BootstrapResult{
		SessionID:      sid,
		SessionEpoch:   1,
		NetworkDomain:  1,
		SessionRoot:    root,
		NegotiatedCaps: protocol.AllSupportedCapsV1,
		Credential:     cred,
	}
	edge := session.New(session.Config{Bootstrap: boot, RoleIsGateway: false})
	gw := session.New(session.Config{Bootstrap: boot, RoleIsGateway: true})
	_ = edge.Transition(session.StateActive)
	_ = gw.Transition(session.StateActive)
	return edge, gw
}

func TestChunkAndAssemblerOutOfOrderAndGzip(t *testing.T) {
	var msgID atomic.Uint64
	// Use high-entropy domain labels mixed with repeated JSON syntax so gzip compresses
	// cleanly while still spanning multiple chunks.
	var sb strings.Builder
	var x uint64 = 0x9e3779b97f4a7c15
	const hexChars = "0123456789abcdef"
	for i := 0; i < 300; i++ {
		sb.WriteString(`{"rule":"DOMAIN-SUFFIX,svc-`)
		for j := 0; j < 12; j++ {
			x ^= x << 13
			x ^= x >> 7
			x ^= x << 17
			sb.WriteByte(hexChars[x&0xf])
		}
		sb.WriteString(`.example.net","target":"HK-NEXT","action":"relay"},`)
	}
	payload := []byte(sb.String())
	frames, err := ChunkMessage(false, 7, 0, "config.apply", payload, func() uint64 { return msgID.Add(1) })
	if err != nil {
		t.Fatalf("ChunkMessage: %v", err)
	}
	if len(frames) < 2 {
		t.Fatalf("expected >= 2 chunks for %dB payload (compressed), got %d", len(payload), len(frames))
	}
	if (frames[0].Flags & protocol.MgmtFlagGzip) == 0 {
		t.Fatalf("expected gzip flag on JSON payload")
	}

	asm := NewAssembler()
	now := time.Now()
	// Feed in reverse order to verify out-of-order reassembly.
	for i := len(frames) - 1; i >= 0; i-- {
		msg, done, err := asm.Push(frames[i], now)
		if err != nil {
			t.Fatalf("Push chunk %d: %v", i, err)
		}
		if i > 0 && done {
			t.Fatalf("unexpected early completion at chunk %d", i)
		}
		if i == 0 {
			if !done {
				t.Fatalf("expected completion on final chunk")
			}
			if msg.Op != "config.apply" || !bytes.Equal(msg.Body, payload) {
				t.Fatalf("reassembled mismatch: op=%q len=%d want=%d", msg.Op, len(msg.Body), len(payload))
			}
		}
	}
}

func TestAssemblerDefeatsZipBomb(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	big := bytes.Repeat([]byte("A"), protocol.MgmtMaxPayloadBytes+4096)
	_, _ = zw.Write(big)
	_ = zw.Close()
	raw := buf.Bytes()
	chunkCount := uint16((len(raw) + protocol.MgmtMaxChunkPayload - 1) / protocol.MgmtMaxChunkPayload)

	asm := NewAssembler()
	var lastErr error
	for i := uint16(0); i < chunkCount; i++ {
		start := int(i) * protocol.MgmtMaxChunkPayload
		end := min(start+protocol.MgmtMaxChunkPayload, len(raw))
		op := ""
		if i == 0 {
			op = "config.apply"
		}
		_, _, lastErr = asm.Push(protocol.MgmtFrame{
			ControlMsgID: uint64(i + 1),
			RequestID:    1,
			ChunkIndex:   i,
			ChunkCount:   chunkCount,
			Flags:        protocol.MgmtFlagGzip,
			Op:           op,
			Payload:      raw[start:end],
		}, time.Now())
	}
	if !errors.Is(lastErr, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge on zip bomb, got %v", lastErr)
	}
}

func TestEndpointRoundTripOverControlQueue(t *testing.T) {
	edgeSess, gwSess := newTestSessionPair(t)
	gwEP := NewEndpoint(gwSess, func(_ context.Context, op string, body []byte) (uint16, []byte) {
		return 200, append([]byte("echo:"+op+":"), body...)
	})
	edgeEP := NewEndpoint(edgeSess, nil)
	defer gwEP.Close()
	defer edgeEP.Close()

	// Pump ControlQueue frames between Edge and Gateway in background.
	stop := make(chan struct{})
	go func() {
		tk := time.NewTicker(2 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-tk.C:
				for _, fr := range edgeSess.Control.CollectDueBounded(now, 8, 1100) {
					if mf, err := protocol.DecodeMgmtFrame(fr.Type, fr.Body); err == nil {
						if gwSess.Control.RecordInbound(mf.ControlMsgID) {
							gwEP.HandleFrame(mf, now)
						}
					}
				}
				if acks, ok := gwSess.Control.PeekControlAcks(32); ok {
					gwSess.Control.CommitControlAcks(len(acks))
					edgeSess.Control.MarkAcked(acks)
				}
				for _, fr := range gwSess.Control.CollectDueBounded(now, 8, 1100) {
					if mf, err := protocol.DecodeMgmtFrame(fr.Type, fr.Body); err == nil {
						if edgeSess.Control.RecordInbound(mf.ControlMsgID) {
							edgeEP.HandleFrame(mf, now)
						}
					}
				}
				if acks, ok := edgeSess.Control.PeekControlAcks(32); ok {
					edgeSess.Control.CommitControlAcks(len(acks))
					gwSess.Control.MarkAcked(acks)
				}
			}
		}
	}()
	defer close(stop)

	reqPayload := []byte(strings.Repeat("mihomo-rule-line-12345\n", 150))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	code, resp, err := edgeEP.Call(ctx, "config.apply", reqPayload)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	want := append([]byte("echo:config.apply:"), reqPayload...)
	if code != 200 || !bytes.Equal(resp, want) {
		t.Fatalf("unexpected response code=%d len=%d want=%d", code, len(resp), len(want))
	}
}
