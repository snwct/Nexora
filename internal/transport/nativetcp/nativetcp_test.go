// SPDX-License-Identifier: GPL-3.0-or-later

package nativetcp

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/security"
)

func TestTCPAttachAndCoalescedPathConn(t *testing.T) {
	prevDrain := security.AntiProbeMaxDelay
	security.AntiProbeMaxDelay = 0
	t.Cleanup(func() { security.AntiProbeMaxDelay = prevDrain })

	var sid [16]byte
	copy(sid[:], "nativetcp-sess01")
	var sec [32]byte
	copy(sec[:], "0123456789abcdef0123456789abcdef")

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	replay := security.NewHelloReplayCache(64)
	srvCh := make(chan *security.TCPAttachResult, 1)
	errCh := make(chan error, 1)
	go func() {
		br := bufio.NewReaderSize(sConn, 64*1024)
		res, err := security.ServerTCPAttach(sConn, br, sid, 1, sec, replay, time.Now)
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- res
	}()

	cliRes, err := security.ClientTCPAttach(cConn, security.TCPAttachParams{
		SessionID:       sid,
		SessionEpoch:    1,
		KeyEpoch:        0,
		EpochSecret:     sec,
		PathID:          1,
		PathEpoch:       1,
		WANID:           1,
		AddrFamily:      4,
		Priority:        2,
		DownlinkWeight:  80,
		DownlinkCapKbps: 80000,
	}, time.Now)
	if err != nil {
		t.Fatalf("ClientTCPAttach: %v", err)
	}
	var srvRes *security.TCPAttachResult
	select {
	case err := <-errCh:
		t.Fatalf("ServerTCPAttach: %v", err)
	case srvRes = <-srvCh:
	}

	if srvRes.PathID != 1 || srvRes.WANID != 1 || srvRes.PathEpoch != 1 ||
		srvRes.Priority != 2 || srvRes.DownlinkWeight != 80 || srvRes.DownlinkCapKbps != 80000 {
		t.Fatalf("unexpected server attach metadata: %+v", srvRes)
	}

	cliPC := NewPathConn(cConn, cliRes.Reader, cliRes.Sender, cliRes.Receiver, nil, nil)
	srvPC := NewPathConn(sConn, srvRes.Reader, srvRes.Sender, srvRes.Receiver, nil, nil)
	defer cliPC.Close()
	defer srvPC.Close()

	// Send several payloads and verify ordered lossless delivery.
	want := bytes.Repeat([]byte("nexora-native-tcp-payload-"), 40)
	recvErr := make(chan error, 1)
	go func() {
		var got []byte
		for len(got) < len(want)*4 {
			plain, err := srvPC.RecvFrames()
			if err != nil {
				recvErr <- err
				return
			}
			got = append(got, plain...)
		}
		if !bytes.Equal(got, bytes.Repeat(want, 4)) {
			recvErr <- ErrConnClosed
			return
		}
		recvErr <- nil
	}()

	for i := 0; i < 4; i++ {
		if !cliPC.Enqueue(append([]byte(nil), want...), nil) {
			t.Fatalf("Enqueue %d failed", i)
		}
	}
	if err := <-recvErr; err != nil {
		t.Fatalf("RecvFrames mismatch/error: %v", err)
	}
	m := cliPC.Metrics(time.Now(), 1400)
	if !m.CanSend || m.SRTT <= 0 || m.PacingRateBps <= 0 {
		t.Fatalf("unexpected PathMetrics: %+v", m)
	}
}
