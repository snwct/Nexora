// SPDX-License-Identifier: GPL-3.0-or-later

package security

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	TCPAttachReqSize   = 80 // 16B client_salt + 8B session_tag + 40B encrypted + 16B GCM tag
	TCPAttachRespSize  = 48 // 16B server_salt + 16B encrypted + 16B GCM tag
	tcpAttachPlainSize = 40
	tcpAttachRespPlain = 16

	ctxTCPAttachReq  = "Nexora v2 tcp attach req"
	ctxTCPAttachResp = "Nexora v2 tcp attach resp"
	ctxTCPPathRoot   = "Nexora v2 tcp path root"
)

var (
	ErrTCPAttachFailed = errors.New("security: tcp path attach failed")
)

// TCPAttachParams carries the metadata required to authenticate and bind an
// independent Native TCP data path to an already-established Nexora session.
type TCPAttachParams struct {
	SessionID      [16]byte
	SessionEpoch   uint32
	KeyEpoch       uint32
	EpochSecret    [32]byte
	PathID         uint32
	PathEpoch      uint32
	WANID           uint32
	AddrFamily      uint8
	Priority        uint8  // WAN priority tier: smaller = higher priority (0 -> 1)
	DownlinkWeight  uint32 // optional fixed-ratio downlink weight advertised by Edge (0 -> 1)
	DownlinkCapKbps uint32 // optional downlink capacity hint in kbps for tiered overflow (0 = unknown)
}

// TCPAttachResult holds the validated path parameters and isolated per-path
// encrypted TCP record directions produced by a successful attach handshake.
type TCPAttachResult struct {
	PathID          uint32
	PathEpoch       uint32
	WANID           uint32
	AddrFamily      uint8
	Priority        uint8
	SessionEpoch    uint32
	KeyEpoch        uint32
	DownlinkWeight  uint32
	DownlinkCapKbps uint32
	Sender          *RecordDirection
	Receiver       *RecordDirection
	Reader         *bufio.Reader
}

// SessionAttachLookup resolves an active session by its 8-byte SessionTag and
// returns its SessionID, SessionEpoch, and EpochSecret for the requested keyEpoch
// (or current keyEpoch when lookupKeyEpoch == 0).
type SessionAttachLookup func(sessionTag [8]byte) (sessionID [16]byte, sessionEpoch uint32, keyEpoch uint32, epochSecret [32]byte, ok bool)

func deriveTCPAttachReqKey(epochSecret [32]byte, sessionID [16]byte, clientSalt []byte) [32]byte {
	var m [64]byte
	copy(m[0:32], epochSecret[:])
	copy(m[32:48], sessionID[:])
	copy(m[48:64], clientSalt[:16])
	return Derive(ctxTCPAttachReq, m[:])
}

func deriveTCPAttachRespKey(epochSecret [32]byte, sessionID [16]byte, req []byte, serverSalt []byte) [32]byte {
	h := sha256.Sum256(req)
	var m [96]byte
	copy(m[0:32], epochSecret[:])
	copy(m[32:48], sessionID[:])
	copy(m[48:64], serverSalt[:16])
	copy(m[64:96], h[:])
	return Derive(ctxTCPAttachResp, m[:])
}

func deriveTCPPathRoot(
	epochSecret [32]byte,
	sessionID [16]byte,
	sessionEpoch uint32,
	pathID uint32,
	pathEpoch uint32,
	clientSalt []byte,
	serverSalt []byte,
) [32]byte {
	var m [92]byte
	copy(m[0:32], epochSecret[:])
	copy(m[32:48], sessionID[:])
	binary.BigEndian.PutUint32(m[48:52], sessionEpoch)
	binary.BigEndian.PutUint32(m[52:56], pathID)
	binary.BigEndian.PutUint32(m[56:60], pathEpoch)
	copy(m[60:76], clientSalt[:16])
	copy(m[76:92], serverSalt[:16])
	return Derive(ctxTCPPathRoot, m[:])
}

// ClientTCPAttach executes the 1-RTT DPI-resistant authenticated TCP path attach
// handshake on a per-WAN TCP connection.
func ClientTCPAttach(conn net.Conn, p TCPAttachParams, nowFn func() time.Time) (*TCPAttachResult, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	if p.PathID == 0 || p.PathEpoch == 0 || p.SessionEpoch == 0 {
		return nil, ErrTCPAttachFailed
	}
	if err := conn.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	defer conn.SetDeadline(time.Time{})

	var clientSalt [16]byte
	if _, err := rand.Read(clientSalt[:]); err != nil {
		return nil, err
	}

	var plain [tcpAttachPlainSize]byte
	binary.BigEndian.PutUint16(plain[0:2], protocol.VersionV1)
	plain[2] = p.AddrFamily
	plain[3] = p.Priority
	binary.BigEndian.PutUint64(plain[4:12], uint64(nowFn().Unix()))
	binary.BigEndian.PutUint32(plain[12:16], p.SessionEpoch)
	binary.BigEndian.PutUint32(plain[16:20], p.PathID)
	binary.BigEndian.PutUint32(plain[20:24], p.PathEpoch)
	binary.BigEndian.PutUint32(plain[24:28], p.WANID)
	binary.BigEndian.PutUint32(plain[28:32], p.KeyEpoch)
	binary.BigEndian.PutUint32(plain[32:36], p.DownlinkWeight)
	binary.BigEndian.PutUint32(plain[36:40], p.DownlinkCapKbps)

	var req [TCPAttachReqSize]byte
	copy(req[0:16], clientSalt[:])
	copy(req[16:24], p.SessionID[:8])
	reqAEAD := NewAES128GCM(deriveTCPAttachReqKey(p.EpochSecret, p.SessionID, clientSalt[:]))
	var zeroNonce [12]byte
	reqAEAD.Seal(req[24:24], zeroNonce[:], plain[:], req[:24])

	if err := writeAll(conn, req[:]); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	var resp [TCPAttachRespSize]byte
	if _, err := io.ReadFull(br, resp[:]); err != nil {
		return nil, err
	}

	respAEAD := NewAES128GCM(deriveTCPAttachRespKey(p.EpochSecret, p.SessionID, req[:], resp[:16]))
	var aad [TCPAttachReqSize + 16]byte
	copy(aad[:TCPAttachReqSize], req[:])
	copy(aad[TCPAttachReqSize:], resp[:16])
	respPlain, err := respAEAD.Open(nil, zeroNonce[:], resp[16:], aad[:])
	if err != nil || len(respPlain) != tcpAttachRespPlain {
		return nil, ErrTCPAttachFailed
	}
	if respPlain[0] != HelloStatusAccept ||
		binary.BigEndian.Uint32(respPlain[4:8]) != p.SessionEpoch ||
		binary.BigEndian.Uint32(respPlain[8:12]) != p.PathID ||
		binary.BigEndian.Uint32(respPlain[12:16]) != p.PathEpoch {
		return nil, ErrTCPAttachFailed
	}

	pathRoot := deriveTCPPathRoot(p.EpochSecret, p.SessionID, p.SessionEpoch, p.PathID, p.PathEpoch, clientSalt[:], resp[:16])
	return &TCPAttachResult{
		PathID:          p.PathID,
		PathEpoch:       p.PathEpoch,
		WANID:           p.WANID,
		AddrFamily:      p.AddrFamily,
		Priority:        p.Priority,
		SessionEpoch:    p.SessionEpoch,
		KeyEpoch:        p.KeyEpoch,
		DownlinkWeight:  p.DownlinkWeight,
		DownlinkCapKbps: p.DownlinkCapKbps,
		Sender:          NewRecordDirection(pathRoot, protocol.DirectionUplink),
		Receiver:       NewRecordDirection(pathRoot, protocol.DirectionDownlink),
		Reader:         br,
	}, nil
}

// ServerTCPAttach validates a Gateway-side TCP path attach handshake using an
// already-peeked bufio.Reader on the shared :4433 TCP listener.
func ServerTCPAttach(
	conn net.Conn,
	br *bufio.Reader,
	sessionID [16]byte,
	sessionEpoch uint32,
	epochSecret [32]byte,
	replay *HelloReplayCache,
	nowFn func() time.Time,
) (*TCPAttachResult, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := conn.SetDeadline(time.Now().Add(HandshakeTimeout)); err != nil {
		return nil, err
	}
	defer conn.SetDeadline(time.Time{})

	if br == nil {
		br = bufio.NewReaderSize(conn, 64*1024)
	}
	var req [TCPAttachReqSize]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return nil, err
	}

	reqAEAD := NewAES128GCM(deriveTCPAttachReqKey(epochSecret, sessionID, req[:16]))
	var zeroNonce [12]byte
	plain, err := reqAEAD.Open(nil, zeroNonce[:], req[24:], req[:24])
	if err != nil || len(plain) != tcpAttachPlainSize {
		silentDrainProbe(conn)
		return nil, ErrTCPAttachFailed
	}

	now := nowFn()
	ver := binary.BigEndian.Uint16(plain[0:2])
	af := plain[2]
	prio := plain[3]
	ts := int64(binary.BigEndian.Uint64(plain[4:12]))
	reqSessEpoch := binary.BigEndian.Uint32(plain[12:16])
	pathID := binary.BigEndian.Uint32(plain[16:20])
	pathEpoch := binary.BigEndian.Uint32(plain[20:24])
	wanID := binary.BigEndian.Uint32(plain[24:28])
	keyEpoch := binary.BigEndian.Uint32(plain[28:32])
	downWeight := binary.BigEndian.Uint32(plain[32:36])
	downCapKbps := binary.BigEndian.Uint32(plain[36:40])

	if ver != protocol.VersionV1 || (af != 4 && af != 6) || reqSessEpoch != sessionEpoch || pathID == 0 || pathEpoch == 0 {
		silentDrainProbe(conn)
		return nil, ErrTCPAttachFailed
	}
	if !validTimestamp(ts, now) {
		silentDrainProbe(conn)
		return nil, ErrClockSkew
	}
	if replay != nil && replay.CheckAndInsert(req[:], now) {
		silentDrainProbe(conn)
		return nil, ErrHelloReplay
	}

	var serverSalt [16]byte
	if _, err := rand.Read(serverSalt[:]); err != nil {
		return nil, err
	}
	var respPlain [tcpAttachRespPlain]byte
	respPlain[0] = HelloStatusAccept
	binary.BigEndian.PutUint32(respPlain[4:8], sessionEpoch)
	binary.BigEndian.PutUint32(respPlain[8:12], pathID)
	binary.BigEndian.PutUint32(respPlain[12:16], pathEpoch)

	var resp [TCPAttachRespSize]byte
	copy(resp[:16], serverSalt[:])
	respAEAD := NewAES128GCM(deriveTCPAttachRespKey(epochSecret, sessionID, req[:], serverSalt[:]))
	var aad [TCPAttachReqSize + 16]byte
	copy(aad[:TCPAttachReqSize], req[:])
	copy(aad[TCPAttachReqSize:], serverSalt[:])
	respAEAD.Seal(resp[16:16], zeroNonce[:], respPlain[:], aad[:])

	if err := writeAll(conn, resp[:]); err != nil {
		return nil, err
	}

	pathRoot := deriveTCPPathRoot(epochSecret, sessionID, sessionEpoch, pathID, pathEpoch, req[:16], serverSalt[:])
	// Ensure reader buffer is sized for high-throughput coalesced records.
	if br.Size() < 64*1024 {
		br = bufio.NewReaderSize(br, 64*1024)
	}
	return &TCPAttachResult{
		PathID:          pathID,
		PathEpoch:       pathEpoch,
		WANID:           wanID,
		AddrFamily:      af,
		Priority:        prio,
		SessionEpoch:    sessionEpoch,
		KeyEpoch:        keyEpoch,
		DownlinkWeight:  downWeight,
		DownlinkCapKbps: downCapKbps,
		Sender:          NewRecordDirection(pathRoot, protocol.DirectionDownlink),
		Receiver:       NewRecordDirection(pathRoot, protocol.DirectionUplink),
		Reader:         br,
	}, nil
}
