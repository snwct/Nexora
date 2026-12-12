// SPDX-License-Identifier: GPL-3.0-or-later

package protocol

import (
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
)

// Frame represents a single inner protocol frame inside an encrypted payload.
type Frame struct {
	Type  uint8
	Flags uint8
	Body  []byte
}

// AppendFrame appends an encoded frame (4-byte header + body) to dst.
func AppendFrame(dst []byte, f Frame) ([]byte, error) {
	if len(f.Body) > math.MaxUint16 {
		return nil, ErrPayloadTooLarge
	}
	dst = append(dst, f.Type, f.Flags)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(f.Body)))
	dst = append(dst, f.Body...)
	return dst, nil
}

// IsKnownFrameType reports whether frame type code is defined in Nexora.
func IsKnownFrameType(t uint8) bool {
	switch t {
	case FrameSessionParameters, FrameSessionClose, FrameControlAck,
		FramePathJoin, FramePathChallenge, FramePathResponse, FramePathRetire,
		FrameFlowOpen, FrameFlowAccept, FrameFlowClose, FrameFlowSync,
		FrameIPData, FrameIPFragment,
		FramePacketAck, FrameGatewayBudget,
		FrameKeyUpdate, FrameKeyConfirm,
		FramePing, FrameMTUProbe, FrameMTUProbeAck,
		FrameMgmtReq, FrameMgmtResp:
		return true
	default:
		return false
	}
}

// DecodeFrames decodes one or more coalesced frames from a decrypted payload.
func DecodeFrames(payload []byte) ([]Frame, error) {
	return DecodeFramesInto(payload, nil)
}

// DecodeFramesInto appends decoded frames from payload into dst[:0], avoiding
// heap allocation when the caller supplies a stack-backed slice.
func DecodeFramesInto(payload []byte, dst []Frame) ([]Frame, error) {
	if len(payload) == 0 {
		return nil, ErrMalformedFrame
	}
	frames := dst[:0]
	off := 0
	for off < len(payload) {
		if len(payload)-off < FrameHeaderSize {
			return nil, ErrMalformedFrame
		}
		ft := payload[off]
		fl := payload[off+1]
		blen := int(binary.BigEndian.Uint16(payload[off+2 : off+4]))
		off += FrameHeaderSize
		if len(payload)-off < blen {
			return nil, ErrMalformedFrame
		}
		body := payload[off : off+blen]
		off += blen

		if !IsKnownFrameType(ft) {
			if ft < OptionalFrameMin {
				return nil, ErrUnknownCritical
			}
			continue
		}
		frames = append(frames, Frame{Type: ft, Flags: fl, Body: body})
	}
	return frames, nil
}

// --- Session Family ---

type AuthorizedEgress struct {
	EgressID        uint32
	EgressEpoch     uint32
	UplinkRateBps   uint64
	DownlinkRateBps uint64
	IPv6Mode        uint8 // 0=disabled, 1=routed_prefix, 2=nat66
}

type SessionParameters struct {
	ControlMsgID   uint64
	ConfigVersion  uint32
	MaxFlows       uint32
	MaxPaths       uint16
	IdleTimeoutSec uint16
	SuspendTTLSec  uint16
	TUNMTU         uint16
	Egresses       []AuthorizedEgress
}

func (m SessionParameters) Encode() Frame {
	b := make([]byte, 26+len(m.Egresses)*25)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint32(b[8:12], m.ConfigVersion)
	binary.BigEndian.PutUint32(b[12:16], m.MaxFlows)
	binary.BigEndian.PutUint16(b[16:18], m.MaxPaths)
	binary.BigEndian.PutUint16(b[18:20], m.IdleTimeoutSec)
	binary.BigEndian.PutUint16(b[20:22], m.SuspendTTLSec)
	binary.BigEndian.PutUint16(b[22:24], m.TUNMTU)
	binary.BigEndian.PutUint16(b[24:26], uint16(len(m.Egresses)))
	off := 26
	for _, eg := range m.Egresses {
		binary.BigEndian.PutUint32(b[off:off+4], eg.EgressID)
		binary.BigEndian.PutUint32(b[off+4:off+8], eg.EgressEpoch)
		binary.BigEndian.PutUint64(b[off+8:off+16], eg.UplinkRateBps)
		binary.BigEndian.PutUint64(b[off+16:off+24], eg.DownlinkRateBps)
		b[off+24] = eg.IPv6Mode
		off += 25
	}
	return Frame{Type: FrameSessionParameters, Body: b}
}

func DecodeSessionParameters(b []byte) (SessionParameters, error) {
	if len(b) < 26 {
		return SessionParameters{}, ErrMalformedFrame
	}
	count := int(binary.BigEndian.Uint16(b[24:26]))
	if len(b) != 26+count*25 {
		return SessionParameters{}, ErrMalformedFrame
	}
	out := SessionParameters{
		ControlMsgID:   binary.BigEndian.Uint64(b[0:8]),
		ConfigVersion:  binary.BigEndian.Uint32(b[8:12]),
		MaxFlows:       binary.BigEndian.Uint32(b[12:16]),
		MaxPaths:       binary.BigEndian.Uint16(b[16:18]),
		IdleTimeoutSec: binary.BigEndian.Uint16(b[18:20]),
		SuspendTTLSec:  binary.BigEndian.Uint16(b[20:22]),
		TUNMTU:         binary.BigEndian.Uint16(b[22:24]),
		Egresses:       make([]AuthorizedEgress, count),
	}
	off := 26
	for i := 0; i < count; i++ {
		out.Egresses[i] = AuthorizedEgress{
			EgressID:        binary.BigEndian.Uint32(b[off : off+4]),
			EgressEpoch:     binary.BigEndian.Uint32(b[off+4 : off+8]),
			UplinkRateBps:   binary.BigEndian.Uint64(b[off+8 : off+16]),
			DownlinkRateBps: binary.BigEndian.Uint64(b[off+16 : off+24]),
			IPv6Mode:        b[off+24],
		}
		off += 25
	}
	return out, nil
}

type SessionClose struct {
	ControlMsgID uint64
	ErrorCode    uint16
	Reason       string
}

func (m SessionClose) Encode() Frame {
	reason := []byte(m.Reason)
	if len(reason) > 256 {
		reason = reason[:256]
	}
	b := make([]byte, 12+len(reason))
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint16(b[8:10], m.ErrorCode)
	binary.BigEndian.PutUint16(b[10:12], uint16(len(reason)))
	copy(b[12:], reason)
	return Frame{Type: FrameSessionClose, Body: b}
}

func DecodeSessionClose(b []byte) (SessionClose, error) {
	if len(b) < 12 {
		return SessionClose{}, ErrMalformedFrame
	}
	rlen := int(binary.BigEndian.Uint16(b[10:12]))
	if len(b) != 12+rlen {
		return SessionClose{}, ErrMalformedFrame
	}
	return SessionClose{
		ControlMsgID: binary.BigEndian.Uint64(b[0:8]),
		ErrorCode:    binary.BigEndian.Uint16(b[8:10]),
		Reason:       string(b[12:]),
	}, nil
}

type ControlAck struct {
	MsgIDs []uint64
}

func (m ControlAck) Encode() Frame {
	count := len(m.MsgIDs)
	if count > 256 {
		count = 256
	}
	b := make([]byte, 2+count*8)
	binary.BigEndian.PutUint16(b[0:2], uint16(count))
	for i := 0; i < count; i++ {
		binary.BigEndian.PutUint64(b[2+i*8:10+i*8], m.MsgIDs[i])
	}
	return Frame{Type: FrameControlAck, Body: b}
}

func DecodeControlAck(b []byte) (ControlAck, error) {
	if len(b) < 2 {
		return ControlAck{}, ErrMalformedFrame
	}
	count := int(binary.BigEndian.Uint16(b[0:2]))
	if count > 256 || len(b) != 2+count*8 {
		return ControlAck{}, ErrMalformedFrame
	}
	ids := make([]uint64, count)
	for i := 0; i < count; i++ {
		ids[i] = binary.BigEndian.Uint64(b[2+i*8 : 10+i*8])
	}
	return ControlAck{MsgIDs: ids}, nil
}

// --- Path Family ---

type PathJoin struct {
	ControlMsgID uint64
	PathID       uint32
	PathEpoch    uint32
	WANID        uint32
	AddrFamily   uint8 // 4 or 6
	MTUHint      uint16
	Carrier      CarrierType
	Token        [16]byte
}

func (m PathJoin) Encode() Frame {
	b := make([]byte, 40)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint32(b[8:12], m.PathID)
	binary.BigEndian.PutUint32(b[12:16], m.PathEpoch)
	binary.BigEndian.PutUint32(b[16:20], m.WANID)
	b[20] = m.AddrFamily
	binary.BigEndian.PutUint16(b[21:23], m.MTUHint)
	b[23] = uint8(m.Carrier)
	copy(b[24:40], m.Token[:])
	return Frame{Type: FramePathJoin, Body: b}
}

func DecodePathJoin(b []byte) (PathJoin, error) {
	if len(b) != 40 {
		return PathJoin{}, ErrMalformedFrame
	}
	var out PathJoin
	out.ControlMsgID = binary.BigEndian.Uint64(b[0:8])
	out.PathID = binary.BigEndian.Uint32(b[8:12])
	out.PathEpoch = binary.BigEndian.Uint32(b[12:16])
	out.WANID = binary.BigEndian.Uint32(b[16:20])
	out.AddrFamily = b[20]
	out.MTUHint = binary.BigEndian.Uint16(b[21:23])
	out.Carrier = CarrierType(b[23])
	copy(out.Token[:], b[24:40])
	if out.PathID == 0 || out.PathEpoch == 0 || (out.AddrFamily != 4 && out.AddrFamily != 6) ||
		(out.Carrier != CarrierNativeUDP && out.Carrier != CarrierTCPDegraded && out.Carrier != CarrierNativeTCP) {
		return PathJoin{}, ErrMalformedFrame
	}
	return out, nil
}

type PathChallenge struct {
	PathID    uint32
	PathEpoch uint32
	Nonce     [16]byte
}

func (m PathChallenge) Encode() Frame {
	b := make([]byte, 24)
	binary.BigEndian.PutUint32(b[0:4], m.PathID)
	binary.BigEndian.PutUint32(b[4:8], m.PathEpoch)
	copy(b[8:24], m.Nonce[:])
	return Frame{Type: FramePathChallenge, Body: b}
}

func DecodePathChallenge(b []byte) (PathChallenge, error) {
	if len(b) != 24 {
		return PathChallenge{}, ErrMalformedFrame
	}
	var out PathChallenge
	out.PathID = binary.BigEndian.Uint32(b[0:4])
	out.PathEpoch = binary.BigEndian.Uint32(b[4:8])
	copy(out.Nonce[:], b[8:24])
	return out, nil
}

type PathResponse struct {
	PathID        uint32
	PathEpoch     uint32
	Nonce         [16]byte
	RxTimestampUs uint64
}

func (m PathResponse) Encode() Frame {
	b := make([]byte, 32)
	binary.BigEndian.PutUint32(b[0:4], m.PathID)
	binary.BigEndian.PutUint32(b[4:8], m.PathEpoch)
	copy(b[8:24], m.Nonce[:])
	binary.BigEndian.PutUint64(b[24:32], m.RxTimestampUs)
	return Frame{Type: FramePathResponse, Body: b}
}

func DecodePathResponse(b []byte) (PathResponse, error) {
	if len(b) != 32 {
		return PathResponse{}, ErrMalformedFrame
	}
	var out PathResponse
	out.PathID = binary.BigEndian.Uint32(b[0:4])
	out.PathEpoch = binary.BigEndian.Uint32(b[4:8])
	copy(out.Nonce[:], b[8:24])
	out.RxTimestampUs = binary.BigEndian.Uint64(b[24:32])
	return out, nil
}

type PathRetire struct {
	ControlMsgID uint64
	PathID       uint32
	PathEpoch    uint32
	ReasonCode   uint16
}

func (m PathRetire) Encode() Frame {
	b := make([]byte, 18)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint32(b[8:12], m.PathID)
	binary.BigEndian.PutUint32(b[12:16], m.PathEpoch)
	binary.BigEndian.PutUint16(b[16:18], m.ReasonCode)
	return Frame{Type: FramePathRetire, Body: b}
}

func DecodePathRetire(b []byte) (PathRetire, error) {
	if len(b) != 18 {
		return PathRetire{}, ErrMalformedFrame
	}
	return PathRetire{
		ControlMsgID: binary.BigEndian.Uint64(b[0:8]),
		PathID:       binary.BigEndian.Uint32(b[8:12]),
		PathEpoch:    binary.BigEndian.Uint32(b[12:16]),
		ReasonCode:   binary.BigEndian.Uint16(b[16:18]),
	}, nil
}

// --- Flow Family ---

const (
	MaxFlowContextTags    = 16
	MaxFlowContextVisited = 8
	MaxFlowContextIDLen   = 64
	MaxFlowContextTagLen  = 48
	MaxFlowContextDomain  = 253
	DefaultFlowHopBudget  = 4
)

// FlowContext carries stable origin device identity, immutable tag snapshot,
// reliable domain hint, and multi-hop loop/budget tracking inside FLOW_OPEN.
type FlowContext struct {
	OriginEdgeID string
	DeviceID     string
	DeviceName   string
	TagRevision  uint32
	HopBudget    uint8
	OriginSrcIP  netip.Addr
	DomainHint   string
	DomainSource uint8
	DomainTTLSec uint32
	Tags         []string
	VisitedNodes []string
}

func (c *FlowContext) Clone() *FlowContext {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Tags = slices.Clone(c.Tags)
	cp.VisitedNodes = slices.Clone(c.VisitedNodes)
	return &cp
}

func appendU16Str(dst []byte, s string, maxLen int) []byte {
	b := []byte(s)
	if len(b) > maxLen {
		b = b[:maxLen]
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(b)))
	return append(dst, b...)
}

func appendU8Str(dst []byte, s string, maxLen int) []byte {
	b := []byte(s)
	if len(b) > maxLen {
		b = b[:maxLen]
	}
	dst = append(dst, uint8(len(b)))
	return append(dst, b...)
}

func readU16Str(b []byte, off *int, maxLen int) (string, error) {
	if *off+2 > len(b) {
		return "", ErrMalformedFrame
	}
	n := int(binary.BigEndian.Uint16(b[*off : *off+2]))
	*off += 2
	if n > maxLen || *off+n > len(b) {
		return "", ErrMalformedFrame
	}
	s := string(b[*off : *off+n])
	*off += n
	return s, nil
}

func readU8Str(b []byte, off *int, maxLen int) (string, error) {
	if *off+1 > len(b) {
		return "", ErrMalformedFrame
	}
	n := int(b[*off])
	*off++
	if n > maxLen || *off+n > len(b) {
		return "", ErrMalformedFrame
	}
	s := string(b[*off : *off+n])
	*off += n
	return s, nil
}

func encodeFlowContext(dst []byte, c *FlowContext) []byte {
	dst = appendU16Str(dst, c.OriginEdgeID, MaxFlowContextIDLen)
	dst = appendU16Str(dst, c.DeviceID, MaxFlowContextIDLen)
	dst = appendU16Str(dst, c.DeviceName, MaxFlowContextIDLen)
	dst = binary.BigEndian.AppendUint32(dst, c.TagRevision)
	dst = append(dst, c.HopBudget)
	if c.OriginSrcIP.IsValid() && c.OriginSrcIP.Zone() == "" {
		ip := c.OriginSrcIP.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			dst = append(dst, 4)
			dst = append(dst, a4[:]...)
		} else {
			a16 := ip.As16()
			dst = append(dst, 16)
			dst = append(dst, a16[:]...)
		}
	} else {
		dst = append(dst, 0)
	}
	dst = appendU16Str(dst, c.DomainHint, MaxFlowContextDomain)
	dst = append(dst, c.DomainSource)
	dst = binary.BigEndian.AppendUint32(dst, c.DomainTTLSec)

	tagCnt := len(c.Tags)
	if tagCnt > MaxFlowContextTags {
		tagCnt = MaxFlowContextTags
	}
	dst = append(dst, uint8(tagCnt))
	for i := 0; i < tagCnt; i++ {
		dst = appendU8Str(dst, c.Tags[i], MaxFlowContextTagLen)
	}

	visCnt := len(c.VisitedNodes)
	if visCnt > MaxFlowContextVisited {
		visCnt = MaxFlowContextVisited
	}
	dst = append(dst, uint8(visCnt))
	for i := 0; i < visCnt; i++ {
		dst = appendU8Str(dst, c.VisitedNodes[i], MaxFlowContextTagLen)
	}
	return dst
}

func decodeFlowContext(b []byte) (*FlowContext, error) {
	off := 0
	var c FlowContext
	var err error
	if c.OriginEdgeID, err = readU16Str(b, &off, MaxFlowContextIDLen); err != nil {
		return nil, err
	}
	if c.DeviceID, err = readU16Str(b, &off, MaxFlowContextIDLen); err != nil {
		return nil, err
	}
	if c.DeviceName, err = readU16Str(b, &off, MaxFlowContextIDLen); err != nil {
		return nil, err
	}
	if off+6 > len(b) {
		return nil, ErrMalformedFrame
	}
	c.TagRevision = binary.BigEndian.Uint32(b[off : off+4])
	off += 4
	c.HopBudget = b[off]
	off++
	ipLen := int(b[off])
	off++
	switch ipLen {
	case 0:
	case 4:
		if off+4 > len(b) {
			return nil, ErrMalformedFrame
		}
		var a4 [4]byte
		copy(a4[:], b[off:off+4])
		c.OriginSrcIP = netip.AddrFrom4(a4)
		off += 4
	case 16:
		if off+16 > len(b) {
			return nil, ErrMalformedFrame
		}
		var a16 [16]byte
		copy(a16[:], b[off:off+16])
		c.OriginSrcIP = netip.AddrFrom16(a16)
		off += 16
	default:
		return nil, ErrMalformedFrame
	}
	if c.DomainHint, err = readU16Str(b, &off, MaxFlowContextDomain); err != nil {
		return nil, err
	}
	if off+6 > len(b) {
		return nil, ErrMalformedFrame
	}
	c.DomainSource = b[off]
	off++
	c.DomainTTLSec = binary.BigEndian.Uint32(b[off : off+4])
	off += 4
	tagCnt := int(b[off])
	off++
	if tagCnt > MaxFlowContextTags {
		return nil, ErrMalformedFrame
	}
	if tagCnt > 0 {
		c.Tags = make([]string, tagCnt)
		for i := 0; i < tagCnt; i++ {
			if c.Tags[i], err = readU8Str(b, &off, MaxFlowContextTagLen); err != nil {
				return nil, err
			}
		}
	}
	if off+1 > len(b) {
		return nil, ErrMalformedFrame
	}
	visCnt := int(b[off])
	off++
	if visCnt > MaxFlowContextVisited {
		return nil, ErrMalformedFrame
	}
	if visCnt > 0 {
		c.VisitedNodes = make([]string, visCnt)
		for i := 0; i < visCnt; i++ {
			if c.VisitedNodes[i], err = readU8Str(b, &off, MaxFlowContextTagLen); err != nil {
				return nil, err
			}
		}
	}
	if off != len(b) {
		return nil, ErrMalformedFrame
	}
	return &c, nil
}

type FlowOpen struct {
	ControlMsgID    uint64
	FlowID          uint64
	EgressID        uint32
	EgressEpoch     uint32
	Class           TrafficClass
	Delivery        DeliveryMode
	ReorderBudgetMs uint16
	Flags           uint8
	Context         *FlowContext
}

func (m FlowOpen) Encode() Frame {
	flags := m.Flags
	if m.Context != nil {
		flags |= FlowOpenFlagHasContext
	}
	b := make([]byte, 29, 128)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint64(b[8:16], m.FlowID)
	binary.BigEndian.PutUint32(b[16:20], m.EgressID)
	binary.BigEndian.PutUint32(b[20:24], m.EgressEpoch)
	b[24] = uint8(m.Class)
	b[25] = uint8(m.Delivery)
	binary.BigEndian.PutUint16(b[26:28], m.ReorderBudgetMs)
	b[28] = flags
	if m.Context != nil {
		b = encodeFlowContext(b, m.Context)
	}
	return Frame{Type: FrameFlowOpen, Body: b}
}

func DecodeFlowOpen(b []byte) (FlowOpen, error) {
	if len(b) < 29 {
		return FlowOpen{}, ErrMalformedFrame
	}
	out := FlowOpen{
		ControlMsgID:    binary.BigEndian.Uint64(b[0:8]),
		FlowID:          binary.BigEndian.Uint64(b[8:16]),
		EgressID:        binary.BigEndian.Uint32(b[16:20]),
		EgressEpoch:     binary.BigEndian.Uint32(b[20:24]),
		Class:           TrafficClass(b[24]),
		Delivery:        DeliveryMode(b[25]),
		ReorderBudgetMs: binary.BigEndian.Uint16(b[26:28]),
		Flags:           b[28],
	}
	if out.FlowID == 0 || out.Class >= NumTrafficClasses || out.Delivery > DeliveryReliableControl || (out.Flags&^FlowOpenFlagValidMask) != 0 {
		return FlowOpen{}, ErrMalformedFrame
	}
	if (out.Flags & FlowOpenFlagHasContext) == 0 {
		if len(b) != 29 {
			return FlowOpen{}, ErrMalformedFrame
		}
		return out, nil
	}
	ctx, err := decodeFlowContext(b[29:])
	if err != nil {
		return FlowOpen{}, err
	}
	out.Context = ctx
	return out, nil
}

type FlowAccept struct {
	ControlMsgID uint64
	FlowID       uint64
	Status       uint8 // 0=ok, 1=unauthorized_egress, 2=epoch_mismatch, 3=limit_exceeded
	EgressEpoch  uint32
}

func (m FlowAccept) Encode() Frame {
	b := make([]byte, 21)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint64(b[8:16], m.FlowID)
	b[16] = m.Status
	binary.BigEndian.PutUint32(b[17:21], m.EgressEpoch)
	return Frame{Type: FrameFlowAccept, Body: b}
}

func DecodeFlowAccept(b []byte) (FlowAccept, error) {
	if len(b) != 21 {
		return FlowAccept{}, ErrMalformedFrame
	}
	return FlowAccept{
		ControlMsgID: binary.BigEndian.Uint64(b[0:8]),
		FlowID:       binary.BigEndian.Uint64(b[8:16]),
		Status:       b[16],
		EgressEpoch:  binary.BigEndian.Uint32(b[17:21]),
	}, nil
}

type FlowClose struct {
	ControlMsgID uint64
	FlowID       uint64
	ReasonCode   uint16
}

func (m FlowClose) Encode() Frame {
	b := make([]byte, 18)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint64(b[8:16], m.FlowID)
	binary.BigEndian.PutUint16(b[16:18], m.ReasonCode)
	return Frame{Type: FrameFlowClose, Body: b}
}

func DecodeFlowClose(b []byte) (FlowClose, error) {
	if len(b) != 18 {
		return FlowClose{}, ErrMalformedFrame
	}
	return FlowClose{
		ControlMsgID: binary.BigEndian.Uint64(b[0:8]),
		FlowID:       binary.BigEndian.Uint64(b[8:16]),
		ReasonCode:   binary.BigEndian.Uint16(b[16:18]),
	}, nil
}

type FlowSync struct {
	FlowID uint64
	Reason uint8
}

func (m FlowSync) Encode() Frame {
	b := make([]byte, 9)
	binary.BigEndian.PutUint64(b[0:8], m.FlowID)
	b[8] = m.Reason
	return Frame{Type: FrameFlowSync, Body: b}
}

func DecodeFlowSync(b []byte) (FlowSync, error) {
	if len(b) != 9 {
		return FlowSync{}, ErrMalformedFrame
	}
	return FlowSync{FlowID: binary.BigEndian.Uint64(b[0:8]), Reason: b[8]}, nil
}

// --- Data Family ---

const (
	IPDataHeaderSize     = 17
	IPFragmentHeaderSize = 21
)

type IPData struct {
	FlowID           uint64
	FlowPacketNumber uint64
	Class            TrafficClass
	Flags            uint8
	Payload          []byte
}

// AppendIPDataBody appends an encoded IPData body (without FrameHeader) to dst.
func AppendIPDataBody(dst []byte, m IPData) ([]byte, error) {
	if m.FlowID == 0 || len(m.Payload) == 0 || len(m.Payload) > MaxInnerIPPacket {
		return nil, ErrMalformedFrame
	}
	n := len(dst)
	need := n + IPDataHeaderSize + len(m.Payload)
	if cap(dst) >= need {
		dst = dst[:need]
	} else {
		nb := make([]byte, need)
		copy(nb, dst)
		dst = nb
	}
	b := dst[n:]
	binary.BigEndian.PutUint64(b[0:8], m.FlowID)
	binary.BigEndian.PutUint64(b[8:16], m.FlowPacketNumber)
	b[16] = (uint8(m.Class) << 4) | (m.Flags & 0x0f)
	copy(b[17:], m.Payload)
	return dst, nil
}

// AppendIPDataFrame appends a framed IPData (4B header + body) to dst without intermediate allocs.
func AppendIPDataFrame(dst []byte, m IPData) ([]byte, error) {
	if m.FlowID == 0 || len(m.Payload) == 0 || len(m.Payload) > MaxInnerIPPacket {
		return nil, ErrMalformedFrame
	}
	bodyLen := IPDataHeaderSize + len(m.Payload)
	if bodyLen > math.MaxUint16 {
		return nil, ErrPayloadTooLarge
	}
	n := len(dst)
	need := n + FrameHeaderSize + bodyLen
	if cap(dst) >= need {
		dst = dst[:need]
	} else {
		nb := make([]byte, need)
		copy(nb, dst)
		dst = nb
	}
	b := dst[n:]
	b[0] = FrameIPData
	b[1] = 0
	binary.BigEndian.PutUint16(b[2:4], uint16(bodyLen))
	binary.BigEndian.PutUint64(b[4:12], m.FlowID)
	binary.BigEndian.PutUint64(b[12:20], m.FlowPacketNumber)
	b[20] = (uint8(m.Class) << 4) | (m.Flags & 0x0f)
	copy(b[21:], m.Payload)
	return dst, nil
}

func (m IPData) Encode() (Frame, error) {
	b, err := AppendIPDataBody(nil, m)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Type: FrameIPData, Body: b}, nil
}

func DecodeIPData(b []byte) (IPData, error) {
	if len(b) <= IPDataHeaderSize || len(b)-IPDataHeaderSize > MaxInnerIPPacket {
		return IPData{}, ErrMalformedFrame
	}
	cf := b[16]
	out := IPData{
		FlowID:           binary.BigEndian.Uint64(b[0:8]),
		FlowPacketNumber: binary.BigEndian.Uint64(b[8:16]),
		Class:            TrafficClass(cf >> 4),
		Flags:            cf & 0x0f,
		Payload:          b[17:],
	}
	if out.FlowID == 0 || out.Class >= NumTrafficClasses {
		return IPData{}, ErrMalformedFrame
	}
	return out, nil
}

type IPFragment struct {
	FlowID           uint64
	FlowPacketNumber uint64
	TotalLength      uint16
	FragOffset       uint16
	Class            TrafficClass
	Flags            uint8
	Payload          []byte
}

// AppendIPFragmentFrame appends a framed IPFragment (4B header + body) directly to dst.
func AppendIPFragmentFrame(dst []byte, m IPFragment) ([]byte, error) {
	if m.FlowID == 0 || m.TotalLength == 0 || int(m.TotalLength) > MaxInnerIPPacket ||
		len(m.Payload) == 0 || int(m.FragOffset)+len(m.Payload) > int(m.TotalLength) {
		return nil, ErrInvalidFragment
	}
	bodyLen := IPFragmentHeaderSize + len(m.Payload)
	if bodyLen > math.MaxUint16 {
		return nil, ErrPayloadTooLarge
	}
	n := len(dst)
	need := n + FrameHeaderSize + bodyLen
	if cap(dst) >= need {
		dst = dst[:need]
	} else {
		nb := make([]byte, need)
		copy(nb, dst)
		dst = nb
	}
	b := dst[n:]
	b[0] = FrameIPFragment
	b[1] = 0
	binary.BigEndian.PutUint16(b[2:4], uint16(bodyLen))
	binary.BigEndian.PutUint64(b[4:12], m.FlowID)
	binary.BigEndian.PutUint64(b[12:20], m.FlowPacketNumber)
	binary.BigEndian.PutUint16(b[20:22], m.TotalLength)
	binary.BigEndian.PutUint16(b[22:24], m.FragOffset)
	b[24] = (uint8(m.Class) << 4) | (m.Flags & 0x0f)
	copy(b[25:], m.Payload)
	return dst, nil
}

func (m IPFragment) Encode() (Frame, error) {
	if m.FlowID == 0 || m.TotalLength == 0 || int(m.TotalLength) > MaxInnerIPPacket ||
		len(m.Payload) == 0 || int(m.FragOffset)+len(m.Payload) > int(m.TotalLength) {
		return Frame{}, ErrInvalidFragment
	}
	b := make([]byte, IPFragmentHeaderSize+len(m.Payload))
	binary.BigEndian.PutUint64(b[0:8], m.FlowID)
	binary.BigEndian.PutUint64(b[8:16], m.FlowPacketNumber)
	binary.BigEndian.PutUint16(b[16:18], m.TotalLength)
	binary.BigEndian.PutUint16(b[18:20], m.FragOffset)
	b[20] = (uint8(m.Class) << 4) | (m.Flags & 0x0f)
	copy(b[21:], m.Payload)
	return Frame{Type: FrameIPFragment, Body: b}, nil
}

func DecodeIPFragment(b []byte) (IPFragment, error) {
	if len(b) <= IPFragmentHeaderSize {
		return IPFragment{}, ErrInvalidFragment
	}
	cf := b[20]
	out := IPFragment{
		FlowID:           binary.BigEndian.Uint64(b[0:8]),
		FlowPacketNumber: binary.BigEndian.Uint64(b[8:16]),
		TotalLength:      binary.BigEndian.Uint16(b[16:18]),
		FragOffset:       binary.BigEndian.Uint16(b[18:20]),
		Class:            TrafficClass(cf >> 4),
		Flags:            cf & 0x0f,
		Payload:          b[21:],
	}
	if out.FlowID == 0 || out.Class >= NumTrafficClasses ||
		out.TotalLength == 0 || int(out.TotalLength) > MaxInnerIPPacket ||
		len(out.Payload) == 0 || int(out.FragOffset)+len(out.Payload) > int(out.TotalLength) {
		return IPFragment{}, ErrInvalidFragment
	}
	return out, nil
}

// --- Feedback Family ---

// AckRange encodes a contiguous inclusive range of acknowledged packet numbers [Start, End].
type AckRange struct {
	Start uint64
	End   uint64
}

type PacketAck struct {
	AckPathID    uint32
	AckPathEpoch uint32
	AckDirection Direction
	Flags        uint8 // AckFlagCrossPath if returned via a different path
	LargestAcked uint64
	AckDelayUs   uint32
	Ranges       []AckRange // sorted descending by End; Ranges[0].End == LargestAcked
}

// AppendPacketAckFrame encodes PacketAck with 4B FrameHeader directly into dst.
func AppendPacketAckFrame(dst []byte, m PacketAck) ([]byte, error) {
	if len(m.Ranges) == 0 || len(m.Ranges) > MaxAckRanges {
		return nil, ErrTooManyAckRanges
	}
	bodyLen := 24 + len(m.Ranges)*8
	n := len(dst)
	need := n + FrameHeaderSize + bodyLen
	if cap(dst) >= need {
		dst = dst[:need]
	} else {
		nb := make([]byte, need)
		copy(nb, dst)
		dst = nb
	}
	dst[n] = FramePacketAck
	dst[n+1] = 0
	binary.BigEndian.PutUint16(dst[n+2:n+4], uint16(bodyLen))
	b := dst[n+4:]
	binary.BigEndian.PutUint32(b[0:4], m.AckPathID)
	binary.BigEndian.PutUint32(b[4:8], m.AckPathEpoch)
	b[8] = uint8(m.AckDirection)
	b[9] = m.Flags
	binary.BigEndian.PutUint64(b[10:18], m.LargestAcked)
	binary.BigEndian.PutUint32(b[18:22], m.AckDelayUs)
	binary.BigEndian.PutUint16(b[22:24], uint16(len(m.Ranges)))
	off := 24
	prevLow := m.LargestAcked + 1
	for i, r := range m.Ranges {
		if r.Start == 0 || r.End < r.Start {
			return nil, ErrMalformedFrame
		}
		if i == 0 {
			if r.End != m.LargestAcked {
				return nil, ErrMalformedFrame
			}
			binary.BigEndian.PutUint32(b[off:off+4], 0)
			binary.BigEndian.PutUint32(b[off+4:off+8], uint32(r.End-r.Start+1))
		} else {
			if r.End+1 >= prevLow {
				return nil, ErrMalformedFrame
			}
			gap := prevLow - r.End - 1
			binary.BigEndian.PutUint32(b[off:off+4], uint32(gap))
			binary.BigEndian.PutUint32(b[off+4:off+8], uint32(r.End-r.Start+1))
		}
		prevLow = r.Start
		off += 8
	}
	return dst, nil
}

func (m PacketAck) Encode() (Frame, error) {
	raw, err := AppendPacketAckFrame(nil, m)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Type: FramePacketAck, Body: raw[FrameHeaderSize:]}, nil
}

func DecodePacketAck(b []byte) (PacketAck, error) {
	return DecodePacketAckInto(b, nil)
}

func DecodePacketAckInto(b []byte, dst []AckRange) (PacketAck, error) {
	if len(b) < 24 {
		return PacketAck{}, ErrMalformedFrame
	}
	rcount := int(binary.BigEndian.Uint16(b[22:24]))
	if rcount == 0 || rcount > MaxAckRanges || len(b) != 24+rcount*8 {
		return PacketAck{}, ErrMalformedFrame
	}
	var ranges []AckRange
	if cap(dst) >= rcount {
		ranges = dst[:rcount]
	} else {
		ranges = make([]AckRange, rcount)
	}
	out := PacketAck{
		AckPathID:    binary.BigEndian.Uint32(b[0:4]),
		AckPathEpoch: binary.BigEndian.Uint32(b[4:8]),
		AckDirection: Direction(b[8]),
		Flags:        b[9],
		LargestAcked: binary.BigEndian.Uint64(b[10:18]),
		AckDelayUs:   binary.BigEndian.Uint32(b[18:22]),
		Ranges:       ranges,
	}
	if out.LargestAcked == 0 || (out.AckDirection != DirectionUplink && out.AckDirection != DirectionDownlink) {
		return PacketAck{}, ErrMalformedFrame
	}
	off := 24
	var prevLow uint64
	for i := 0; i < rcount; i++ {
		gap := uint64(binary.BigEndian.Uint32(b[off : off+4]))
		rlen := uint64(binary.BigEndian.Uint32(b[off+4 : off+8]))
		off += 8
		if rlen == 0 {
			return PacketAck{}, ErrMalformedFrame
		}
		var end uint64
		if i == 0 {
			if gap != 0 {
				return PacketAck{}, ErrMalformedFrame
			}
			end = out.LargestAcked
		} else {
			if prevLow <= gap+1 {
				return PacketAck{}, ErrMalformedFrame
			}
			end = prevLow - gap - 1
		}
		if end < rlen {
			return PacketAck{}, ErrMalformedFrame
		}
		start := end - rlen + 1
		out.Ranges[i] = AckRange{Start: start, End: end}
		prevLow = start
	}
	return out, nil
}

// --- Budget Family ---

type GatewayBudget struct {
	Version         uint64
	ValidForMs      uint32
	EgressID        uint32
	UplinkRateBps   uint64
	DownlinkRateBps uint64
	BurstBytes      uint32
}

func (m GatewayBudget) Encode() Frame {
	b := make([]byte, 36)
	binary.BigEndian.PutUint64(b[0:8], m.Version)
	binary.BigEndian.PutUint32(b[8:12], m.ValidForMs)
	binary.BigEndian.PutUint32(b[12:16], m.EgressID)
	binary.BigEndian.PutUint64(b[16:24], m.UplinkRateBps)
	binary.BigEndian.PutUint64(b[24:32], m.DownlinkRateBps)
	binary.BigEndian.PutUint32(b[32:36], m.BurstBytes)
	return Frame{Type: FrameGatewayBudget, Body: b}
}

func DecodeGatewayBudget(b []byte) (GatewayBudget, error) {
	if len(b) != 36 {
		return GatewayBudget{}, ErrMalformedFrame
	}
	return GatewayBudget{
		Version:         binary.BigEndian.Uint64(b[0:8]),
		ValidForMs:      binary.BigEndian.Uint32(b[8:12]),
		EgressID:        binary.BigEndian.Uint32(b[12:16]),
		UplinkRateBps:   binary.BigEndian.Uint64(b[16:24]),
		DownlinkRateBps: binary.BigEndian.Uint64(b[24:32]),
		BurstBytes:      binary.BigEndian.Uint32(b[32:36]),
	}, nil
}

// --- Security Epoch Family ---

type KeyUpdate struct {
	ControlMsgID uint64
	NewKeyEpoch  uint32
	PrevKeyEpoch uint32
	Salt         [16]byte
}

func (m KeyUpdate) Encode() Frame {
	b := make([]byte, 32)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint32(b[8:12], m.NewKeyEpoch)
	binary.BigEndian.PutUint32(b[12:16], m.PrevKeyEpoch)
	copy(b[16:32], m.Salt[:])
	return Frame{Type: FrameKeyUpdate, Body: b}
}

func DecodeKeyUpdate(b []byte) (KeyUpdate, error) {
	if len(b) != 32 {
		return KeyUpdate{}, ErrMalformedFrame
	}
	var out KeyUpdate
	out.ControlMsgID = binary.BigEndian.Uint64(b[0:8])
	out.NewKeyEpoch = binary.BigEndian.Uint32(b[8:12])
	out.PrevKeyEpoch = binary.BigEndian.Uint32(b[12:16])
	copy(out.Salt[:], b[16:32])
	if out.NewKeyEpoch != out.PrevKeyEpoch+1 {
		return KeyUpdate{}, ErrMalformedFrame
	}
	return out, nil
}

type KeyConfirm struct {
	ControlMsgID      uint64
	ConfirmedKeyEpoch uint32
}

func (m KeyConfirm) Encode() Frame {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint32(b[8:12], m.ConfirmedKeyEpoch)
	return Frame{Type: FrameKeyConfirm, Body: b}
}

func DecodeKeyConfirm(b []byte) (KeyConfirm, error) {
	if len(b) != 12 {
		return KeyConfirm{}, ErrMalformedFrame
	}
	return KeyConfirm{
		ControlMsgID:      binary.BigEndian.Uint64(b[0:8]),
		ConfirmedKeyEpoch: binary.BigEndian.Uint32(b[8:12]),
	}, nil
}

// --- Probe & Recovery Family ---

type Ping struct {
	Seq             uint64
	SendTimestampUs uint64
	Flags           uint8
}

func (m Ping) Encode() Frame {
	b := make([]byte, 17)
	binary.BigEndian.PutUint64(b[0:8], m.Seq)
	binary.BigEndian.PutUint64(b[8:16], m.SendTimestampUs)
	b[16] = m.Flags
	return Frame{Type: FramePing, Body: b}
}

func DecodePing(b []byte) (Ping, error) {
	if len(b) != 17 {
		return Ping{}, ErrMalformedFrame
	}
	return Ping{
		Seq:             binary.BigEndian.Uint64(b[0:8]),
		SendTimestampUs: binary.BigEndian.Uint64(b[8:16]),
		Flags:           b[16],
	}, nil
}

type MTUProbe struct {
	PathID    uint32
	PathEpoch uint32
	ProbeSize uint16
	Token     uint64
	PadLen    int
}

func (m MTUProbe) Encode() (Frame, error) {
	if m.PadLen < 0 || 18+m.PadLen > math.MaxUint16 {
		return Frame{}, ErrPayloadTooLarge
	}
	b := make([]byte, 18+m.PadLen)
	binary.BigEndian.PutUint32(b[0:4], m.PathID)
	binary.BigEndian.PutUint32(b[4:8], m.PathEpoch)
	binary.BigEndian.PutUint16(b[8:10], m.ProbeSize)
	binary.BigEndian.PutUint64(b[10:18], m.Token)
	return Frame{Type: FrameMTUProbe, Body: b}, nil
}

func DecodeMTUProbe(b []byte) (MTUProbe, error) {
	if len(b) < 18 {
		return MTUProbe{}, ErrMalformedFrame
	}
	for _, z := range b[18:] {
		if z != 0 {
			return MTUProbe{}, ErrMalformedFrame
		}
	}
	return MTUProbe{
		PathID:    binary.BigEndian.Uint32(b[0:4]),
		PathEpoch: binary.BigEndian.Uint32(b[4:8]),
		ProbeSize: binary.BigEndian.Uint16(b[8:10]),
		Token:     binary.BigEndian.Uint64(b[10:18]),
		PadLen:    len(b) - 18,
	}, nil
}

type MTUProbeAck struct {
	PathID    uint32
	PathEpoch uint32
	ProbeSize uint16
	Token     uint64
}

func (m MTUProbeAck) Encode() Frame {
	b := make([]byte, 18)
	binary.BigEndian.PutUint32(b[0:4], m.PathID)
	binary.BigEndian.PutUint32(b[4:8], m.PathEpoch)
	binary.BigEndian.PutUint16(b[8:10], m.ProbeSize)
	binary.BigEndian.PutUint64(b[10:18], m.Token)
	return Frame{Type: FrameMTUProbeAck, Body: b}
}

func DecodeMTUProbeAck(b []byte) (MTUProbeAck, error) {
	if len(b) != 18 {
		return MTUProbeAck{}, ErrMalformedFrame
	}
	return MTUProbeAck{
		PathID:    binary.BigEndian.Uint32(b[0:4]),
		PathEpoch: binary.BigEndian.Uint32(b[4:8]),
		ProbeSize: binary.BigEndian.Uint16(b[8:10]),
		Token:     binary.BigEndian.Uint64(b[10:18]),
	}, nil
}

// --- In-Tunnel Remote Management Family (CapRemoteMgmt) ---

// MgmtFrame carries one chunk of a reliable, authenticated in-tunnel management
// RPC request (FrameMgmtReq) or response (FrameMgmtResp) over ControlQueue.
type MgmtFrame struct {
	IsResponse   bool
	ControlMsgID uint64
	RequestID    uint64
	ChunkIndex   uint16
	ChunkCount   uint16
	Flags        uint8
	StatusCode   uint16
	Op           string
	Payload      []byte
}

func (m MgmtFrame) Encode() (Frame, error) {
	if m.ChunkCount == 0 || m.ChunkCount > MgmtMaxChunks || m.ChunkIndex >= m.ChunkCount {
		return Frame{}, ErrMalformedFrame
	}
	if m.Flags&^MgmtFlagValidMask != 0 {
		return Frame{}, ErrMalformedFrame
	}
	op := []byte(m.Op)
	if len(op) > MgmtMaxOpLen {
		return Frame{}, ErrPayloadTooLarge
	}
	if len(m.Payload) > MgmtMaxChunkPayload {
		return Frame{}, ErrPayloadTooLarge
	}
	b := make([]byte, 26+len(op)+len(m.Payload))
	binary.BigEndian.PutUint64(b[0:8], m.ControlMsgID)
	binary.BigEndian.PutUint64(b[8:16], m.RequestID)
	binary.BigEndian.PutUint16(b[16:18], m.ChunkIndex)
	binary.BigEndian.PutUint16(b[18:20], m.ChunkCount)
	b[20] = m.Flags
	binary.BigEndian.PutUint16(b[21:23], m.StatusCode)
	b[23] = uint8(len(op))
	off := 24
	copy(b[off:off+len(op)], op)
	off += len(op)
	binary.BigEndian.PutUint16(b[off:off+2], uint16(len(m.Payload)))
	off += 2
	copy(b[off:], m.Payload)

	ft := FrameMgmtReq
	if m.IsResponse {
		ft = FrameMgmtResp
	}
	return Frame{Type: ft, Body: b}, nil
}

func DecodeMgmtFrame(ft uint8, b []byte) (MgmtFrame, error) {
	if ft != FrameMgmtReq && ft != FrameMgmtResp {
		return MgmtFrame{}, ErrMalformedFrame
	}
	if len(b) < 26 {
		return MgmtFrame{}, ErrMalformedFrame
	}
	out := MgmtFrame{
		IsResponse:   ft == FrameMgmtResp,
		ControlMsgID: binary.BigEndian.Uint64(b[0:8]),
		RequestID:    binary.BigEndian.Uint64(b[8:16]),
		ChunkIndex:   binary.BigEndian.Uint16(b[16:18]),
		ChunkCount:   binary.BigEndian.Uint16(b[18:20]),
		Flags:        b[20],
		StatusCode:   binary.BigEndian.Uint16(b[21:23]),
	}
	if out.ChunkCount == 0 || out.ChunkCount > MgmtMaxChunks || out.ChunkIndex >= out.ChunkCount {
		return MgmtFrame{}, ErrMalformedFrame
	}
	if out.Flags&^MgmtFlagValidMask != 0 {
		return MgmtFrame{}, ErrMalformedFrame
	}
	opLen := int(b[23])
	if opLen > MgmtMaxOpLen || len(b) < 26+opLen {
		return MgmtFrame{}, ErrMalformedFrame
	}
	out.Op = string(b[24 : 24+opLen])
	off := 24 + opLen
	payLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if payLen > MgmtMaxChunkPayload || len(b) != off+payLen {
		return MgmtFrame{}, ErrMalformedFrame
	}
	out.Payload = make([]byte, payLen)
	copy(out.Payload, b[off:])
	return out, nil
}
