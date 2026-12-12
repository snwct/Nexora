// SPDX-License-Identifier: GPL-3.0-or-later

package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	VersionV1        uint16 = 0x0200 // v2 compact wire format
	OuterVersionByte uint8  = 0x02

	CipherSuiteAES128GCM uint8 = 0x01

	OuterHeaderSize = 24
	AuthTagSize     = 16
	OuterOverhead   = OuterHeaderSize + AuthTagSize
	FrameHeaderSize = 4
	MaxPacketNumber = (uint64(1) << 48) - 1

	DefaultTUNMTU         = 1280
	MinIPv6SafeDatagram   = 1232
	DefaultOuterWireIPv4  = 1472
	DefaultOuterWireIPv6  = 1452
	MaxDatagramSize       = 65507
	MaxInnerIPPacket      = 9000
	MaxFragmentsPerPacket = 8
	MaxAckRanges          = 64

	// MaxUnverifiedAmplificationFactor bounds bytes sent to an unverified
	// remote address before PATH_CHALLENGE/PATH_RESPONSE succeeds (RFC 9000 §8).
	MaxUnverifiedAmplificationFactor = 3
)

// Direction identifies unidirectional packet flow and key domain.
type Direction uint8

const (
	DirectionUplink   Direction = 0x00 // Edge -> Gateway
	DirectionDownlink Direction = 0x01 // Gateway -> Edge
)

func (d Direction) String() string {
	switch d {
	case DirectionUplink:
		return "uplink"
	case DirectionDownlink:
		return "downlink"
	default:
		return fmt.Sprintf("dir(%d)", d)
	}
}

func (d Direction) Opposite() Direction {
	if d == DirectionUplink {
		return DirectionDownlink
	}
	return DirectionUplink
}

// CarrierType identifies the active physical carrier for a path.
type CarrierType uint8

const (
	CarrierNativeUDP   CarrierType = 1
	CarrierTCPDegraded CarrierType = 2
	CarrierNativeTCP   CarrierType = 3
)

func (c CarrierType) String() string {
	switch c {
	case CarrierNativeUDP:
		return "native_udp"
	case CarrierTCPDegraded:
		return "tcp_degraded"
	case CarrierNativeTCP:
		return "native_tcp"
	default:
		return fmt.Sprintf("carrier(%d)", c)
	}
}

// TrafficClass determines queue priority, scheduling weights, and recovery limits.
type TrafficClass uint8

const (
	ClassControl     TrafficClass = 0
	ClassRealtime    TrafficClass = 1
	ClassInteractive TrafficClass = 2
	ClassStreaming   TrafficClass = 3
	ClassBulk        TrafficClass = 4
	ClassBackground  TrafficClass = 5
	NumTrafficClasses             = 6
)

func (c TrafficClass) String() string {
	switch c {
	case ClassControl:
		return "control"
	case ClassRealtime:
		return "realtime"
	case ClassInteractive:
		return "interactive"
	case ClassStreaming:
		return "streaming"
	case ClassBulk:
		return "bulk"
	case ClassBackground:
		return "background"
	default:
		return "bulk"
	}
}

func ParseTrafficClass(s string) TrafficClass {
	switch s {
	case "control", "CONTROL":
		return ClassControl
	case "realtime", "REALTIME":
		return ClassRealtime
	case "interactive", "INTERACTIVE":
		return ClassInteractive
	case "streaming", "STREAMING":
		return ClassStreaming
	case "bulk", "BULK", "balanced", "BALANCED":
		return ClassBulk
	case "background", "BACKGROUND":
		return ClassBackground
	default:
		return ClassBulk
	}
}

// DeliveryMode governs per-flow receive ordering and reliability.
type DeliveryMode uint8

const (
	DeliveryUnordered       DeliveryMode = 0
	DeliveryBoundedOrdered  DeliveryMode = 1
	DeliveryReliableControl DeliveryMode = 2
)

func (m DeliveryMode) String() string {
	switch m {
	case DeliveryUnordered:
		return "unordered"
	case DeliveryBoundedOrdered:
		return "bounded_ordered"
	case DeliveryReliableControl:
		return "reliable_control"
	default:
		return fmt.Sprintf("delivery(%d)", m)
	}
}

// Capability bits negotiated during bootstrap handshake.
const (
	CapNativeUDP     uint64 = 1 << 0
	CapTCPFallback   uint64 = 1 << 1
	CapEncapFragment uint64 = 1 << 2
	CapIPv6Inner     uint64 = 1 << 3
	CapMultiEgress   uint64 = 1 << 4
	CapKeyUpdate     uint64 = 1 << 5
	CapDPLPMTUD      uint64 = 1 << 6
	CapFlowContext   uint64 = 1 << 8
	CapRemoteMgmt    uint64 = 1 << 9

	DefaultRequiredCaps = CapNativeUDP | CapEncapFragment | CapKeyUpdate
	DefaultOptionalCaps = CapTCPFallback | CapIPv6Inner | CapMultiEgress | CapDPLPMTUD | CapFlowContext | CapRemoteMgmt
	AllSupportedCapsV1  = DefaultRequiredCaps | DefaultOptionalCaps
)

// Outer packet header flags (bits 0..6; bit 7 encodes Direction on the wire).
const (
	OuterFlagAckEliciting    uint8 = 1 << 0
	OuterFlagControlPriority uint8 = 1 << 1
	OuterFlagProbe           uint8 = 1 << 2
	OuterFlagSingleData      uint8 = 1 << 3 // payload is raw IPData body (no 4B FrameHeader)
	OuterFlagValidMask       uint8 = OuterFlagAckEliciting | OuterFlagControlPriority | OuterFlagProbe | OuterFlagSingleData
)

// FrameType identifies inner protocol frames.
// Values < 0x80 are critical (unknown types cause rejection).
// Values >= 0x80 are optional extensions (unknown types are ignored).
const (
	FrameSessionParameters uint8 = 0x02
	FrameSessionClose      uint8 = 0x03
	FrameControlAck        uint8 = 0x04

	FramePathJoin      uint8 = 0x10
	FramePathChallenge uint8 = 0x11
	FramePathResponse  uint8 = 0x12
	FramePathRetire    uint8 = 0x13

	FrameFlowOpen   uint8 = 0x20
	FrameFlowAccept uint8 = 0x21
	FrameFlowClose  uint8 = 0x22
	FrameFlowSync   uint8 = 0x23

	FrameIPData     uint8 = 0x30
	FrameIPFragment uint8 = 0x31

	FramePacketAck uint8 = 0x40

	FrameGatewayBudget uint8 = 0x52

	FrameKeyUpdate  uint8 = 0x60
	FrameKeyConfirm uint8 = 0x61

	FramePing        uint8 = 0x70
	FrameMTUProbe    uint8 = 0x71
	FrameMTUProbeAck uint8 = 0x72

	FrameMgmtReq  uint8 = 0x81
	FrameMgmtResp uint8 = 0x82

	OptionalFrameMin uint8 = 0x80
)

// Remote management frame flags & bounds (CapRemoteMgmt).
const (
	MgmtFlagGzip        uint8 = 1 << 0
	MgmtFlagValidMask   uint8 = MgmtFlagGzip
	MgmtMaxOpLen              = 64
	MgmtMaxChunkPayload       = 900
	MgmtMaxChunks             = 512
	MgmtMaxPayloadBytes       = 512 * 1024
)

// Data frame flags.
const (
	DataFlagDuplicate uint8 = 1 << 0
	DataFlagRepair    uint8 = 1 << 1
)

// FlowOpen flags and FlowAccept status codes.
const (
	FlowOpenFlagHasContext        uint8 = 1 << 0
	FlowOpenFlagRequireTagRouting uint8 = 1 << 1
	FlowOpenFlagValidMask         uint8 = FlowOpenFlagHasContext | FlowOpenFlagRequireTagRouting

	FlowAcceptOK                 uint8 = 0
	FlowAcceptUnauthorizedEgress uint8 = 1
	FlowAcceptEpochMismatch      uint8 = 2
	FlowAcceptLimitExceeded      uint8 = 3
	FlowAcceptMissingContext     uint8 = 4
	FlowAcceptHopLoopOrBudget    uint8 = 5
)

// DomainHintSource identifies where a FlowContext domain hint originated.
const (
	DomainSourceNone      uint8 = 0
	DomainSourceDNSClient uint8 = 1
	DomainSourceDNSShared uint8 = 2
	DomainSourceSNI       uint8 = 3
	DomainSourceManual    uint8 = 4
)

func DomainSourceName(src uint8) string {
	switch src {
	case DomainSourceDNSClient:
		return "dns_client"
	case DomainSourceDNSShared:
		return "dns_shared"
	case DomainSourceSNI:
		return "sni"
	case DomainSourceManual:
		return "manual"
	default:
		return ""
	}
}

// PacketAck flags.
const (
	AckFlagCrossPath uint8 = 1 << 0
)

var (
	ErrShortBuffer       = errors.New("protocol: buffer too short")
	ErrBadVersion        = errors.New("protocol: unsupported version")
	ErrBadFlags          = errors.New("protocol: invalid header flags")
	ErrBadDirection      = errors.New("protocol: invalid direction")
	ErrBadPacketNumber   = errors.New("protocol: packet number must be >= 1")
	ErrUnsupportedCaps   = errors.New("protocol: required peer capabilities not supported")
	ErrUnknownCritical   = errors.New("protocol: unknown critical frame type")
	ErrMalformedFrame    = errors.New("protocol: malformed frame body")
	ErrInvalidFragment   = errors.New("protocol: invalid fragment bounds")
	ErrTooManyAckRanges  = errors.New("protocol: ack range count exceeds limit")
	ErrPayloadTooLarge   = errors.New("protocol: payload exceeds limit")
)

// NegotiateCaps checks mutual required capabilities and returns the intersection
// of supported capabilities. Unknown optional bits are dropped silently; unknown
// required bits cause negotiation to fail.
func NegotiateCaps(localSupported, localRequired, peerRequired, peerOptional uint64) (uint64, error) {
	if peerRequired&^localSupported != 0 {
		return 0, ErrUnsupportedCaps
	}
	peerSupported := peerRequired | peerOptional
	if localRequired&^peerSupported != 0 {
		return 0, ErrUnsupportedCaps
	}
	return localSupported & peerSupported, nil
}

// OuterHeader is the 24-byte authenticated outer header of every UDP datagram.
type OuterHeader struct {
	Version      uint16
	Flags        uint8
	Direction    Direction
	SessionTag   [8]byte
	SessionEpoch uint32
	PathID       uint32
	PathEpoch    uint32
	KeyEpoch     uint32
	PacketNumber uint64
}

// MarshalOuterHeader encodes h into dst (must be >= 24 bytes).
func MarshalOuterHeader(dst []byte, h OuterHeader) error {
	if len(dst) < OuterHeaderSize {
		return ErrShortBuffer
	}
	if h.Version != VersionV1 {
		return ErrBadVersion
	}
	if h.Flags&^OuterFlagValidMask != 0 {
		return ErrBadFlags
	}
	if h.Direction != DirectionUplink && h.Direction != DirectionDownlink {
		return ErrBadDirection
	}
	if h.SessionEpoch == 0 || h.SessionEpoch > 0xffff || h.PathID == 0 || h.PathID > 0xffff || h.PathEpoch == 0 || h.PathEpoch > 0xffff || h.KeyEpoch > 0xffff {
		return ErrMalformedFrame
	}
	if h.PacketNumber == 0 || h.PacketNumber > MaxPacketNumber {
		return ErrBadPacketNumber
	}
	dst[0] = OuterVersionByte
	dst[1] = h.Flags | (uint8(h.Direction) << 7)
	copy(dst[2:10], h.SessionTag[:])
	binary.BigEndian.PutUint16(dst[10:12], uint16(h.SessionEpoch))
	binary.BigEndian.PutUint16(dst[12:14], uint16(h.PathID))
	binary.BigEndian.PutUint16(dst[14:16], uint16(h.PathEpoch))
	binary.BigEndian.PutUint16(dst[16:18], uint16(h.KeyEpoch))
	dst[18] = byte(h.PacketNumber >> 40)
	dst[19] = byte(h.PacketNumber >> 32)
	dst[20] = byte(h.PacketNumber >> 24)
	dst[21] = byte(h.PacketNumber >> 16)
	dst[22] = byte(h.PacketNumber >> 8)
	dst[23] = byte(h.PacketNumber)
	return nil
}

// UnmarshalOuterHeader parses the 24-byte outer datagram header.
func UnmarshalOuterHeader(src []byte) (OuterHeader, error) {
	if len(src) < OuterHeaderSize {
		return OuterHeader{}, ErrShortBuffer
	}
	if src[0] != OuterVersionByte {
		return OuterHeader{}, ErrBadVersion
	}
	fb := src[1]
	flags := fb & 0x7f
	if flags&^OuterFlagValidMask != 0 {
		return OuterHeader{}, ErrBadFlags
	}
	var h OuterHeader
	h.Version = VersionV1
	h.Flags = flags
	h.Direction = Direction(fb >> 7)
	copy(h.SessionTag[:], src[2:10])
	h.SessionEpoch = uint32(binary.BigEndian.Uint16(src[10:12]))
	h.PathID = uint32(binary.BigEndian.Uint16(src[12:14]))
	h.PathEpoch = uint32(binary.BigEndian.Uint16(src[14:16]))
	h.KeyEpoch = uint32(binary.BigEndian.Uint16(src[16:18]))
	h.PacketNumber = uint64(src[18])<<40 | uint64(src[19])<<32 | uint64(src[20])<<24 |
		uint64(src[21])<<16 | uint64(src[22])<<8 | uint64(src[23])
	if h.SessionEpoch == 0 || h.PathID == 0 || h.PathEpoch == 0 {
		return OuterHeader{}, ErrMalformedFrame
	}
	if h.PacketNumber == 0 {
		return OuterHeader{}, ErrBadPacketNumber
	}
	return h, nil
}
