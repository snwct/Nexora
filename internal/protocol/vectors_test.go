// SPDX-License-Identifier: GPL-3.0-or-later

package protocol

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestOuterHeaderVectors(t *testing.T) {
	hdr := OuterHeader{
		Version:      VersionV1,
		Flags:        OuterFlagAckEliciting | OuterFlagControlPriority,
		Direction:    DirectionUplink,
		SessionTag:   [8]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88},
		SessionEpoch: 3,
		PathID:       7,
		PathEpoch:    2,
		KeyEpoch:     1,
		PacketNumber: 42,
	}
	buf := make([]byte, OuterHeaderSize)
	if err := MarshalOuterHeader(buf, hdr); err != nil {
		t.Fatalf("MarshalOuterHeader failed: %v", err)
	}
	got, err := UnmarshalOuterHeader(buf)
	if err != nil {
		t.Fatalf("UnmarshalOuterHeader failed: %v", err)
	}
	if got != hdr {
		t.Fatalf("header mismatch: got %+v want %+v", got, hdr)
	}

	// Reject unknown version.
	badVer := bytes.Clone(buf)
	badVer[0] = 0x01
	if _, err := UnmarshalOuterHeader(badVer); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("expected ErrBadVersion, got %v", err)
	}

	// Reject PacketNumber == 0.
	badPN := bytes.Clone(buf)
	clear(badPN[18:24])
	if _, err := UnmarshalOuterHeader(badPN); !errors.Is(err, ErrBadPacketNumber) {
		t.Fatalf("expected ErrBadPacketNumber, got %v", err)
	}

	// Reject invalid flags.
	badFlags := bytes.Clone(buf)
	badFlags[1] |= 0x40
	if _, err := UnmarshalOuterHeader(badFlags); !errors.Is(err, ErrBadFlags) {
		t.Fatalf("expected ErrBadFlags, got %v", err)
	}
}

func TestCapabilityNegotiationMatrix(t *testing.T) {
	// Normal intersection drops unknown optional bits.
	got, err := NegotiateCaps(AllSupportedCapsV1, DefaultRequiredCaps, DefaultRequiredCaps, CapTCPFallback|(1<<60))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != (DefaultRequiredCaps | CapTCPFallback) {
		t.Fatalf("unexpected negotiated caps: 0x%x", got)
	}

	// Unknown required peer capability must fail.
	if _, err := NegotiateCaps(AllSupportedCapsV1, DefaultRequiredCaps, DefaultRequiredCaps|(1<<55), 0); !errors.Is(err, ErrUnsupportedCaps) {
		t.Fatalf("expected ErrUnsupportedCaps, got %v", err)
	}

	// Missing local required capability must fail.
	if _, err := NegotiateCaps(AllSupportedCapsV1, DefaultRequiredCaps|CapIPv6Inner, DefaultRequiredCaps, 0); !errors.Is(err, ErrUnsupportedCaps) {
		t.Fatalf("expected ErrUnsupportedCaps, got %v", err)
	}
}

func TestCoalescedFramesAndExtensionPolicy(t *testing.T) {
	openFrame := FlowOpen{
		ControlMsgID:    10,
		FlowID:          1,
		EgressID:        100,
		EgressEpoch:     1,
		Class:           ClassBulk,
		Delivery:        DeliveryBoundedOrdered,
		ReorderBudgetMs: 80,
	}.Encode()
	dataFrame, err := (IPData{
		FlowID:           1,
		FlowPacketNumber: 1,
		Class:            ClassBulk,
		Payload:          []byte{0x45, 0x00, 0x00, 0x1c, 1, 2, 3, 4},
	}).Encode()
	if err != nil {
		t.Fatalf("encode IPData: %v", err)
	}
	optUnknown := Frame{Type: 0x99, Body: []byte("ext-ignored")}

	var wire []byte
	for _, f := range []Frame{openFrame, dataFrame, optUnknown} {
		wire, err = AppendFrame(wire, f)
		if err != nil {
			t.Fatalf("AppendFrame: %v", err)
		}
	}
	decoded, err := DecodeFrames(wire)
	if err != nil {
		t.Fatalf("DecodeFrames: %v", err)
	}
	if len(decoded) != 2 {
		t.Fatalf("expected 2 decoded frames (ignoring optional), got %d", len(decoded))
	}
	fo, err := DecodeFlowOpen(decoded[0].Body)
	if err != nil || fo.FlowID != 1 || fo.EgressID != 100 {
		t.Fatalf("DecodeFlowOpen mismatch: %+v err=%v", fo, err)
	}
	ipd, err := DecodeIPData(decoded[1].Body)
	if err != nil || ipd.FlowPacketNumber != 1 || len(ipd.Payload) != 8 {
		t.Fatalf("DecodeIPData mismatch: %+v err=%v", ipd, err)
	}

	// Unknown critical frame (< 0x80) must reject the datagram.
	critWire, _ := AppendFrame(nil, Frame{Type: 0x3f, Body: []byte{1, 2, 3}})
	if _, err := DecodeFrames(critWire); !errors.Is(err, ErrUnknownCritical) {
		t.Fatalf("expected ErrUnknownCritical, got %v", err)
	}
}

func TestPacketAckAndFragmentValidation(t *testing.T) {
	ack := PacketAck{
		AckPathID:    2,
		AckPathEpoch: 1,
		AckDirection: DirectionUplink,
		Flags:        AckFlagCrossPath,
		LargestAcked: 100,
		AckDelayUs:   1500,
		Ranges: []AckRange{
			{Start: 95, End: 100},
			{Start: 88, End: 90},
			{Start: 10, End: 10},
		},
	}
	f, err := ack.Encode()
	if err != nil {
		t.Fatalf("PacketAck encode: %v", err)
	}
	got, err := DecodePacketAck(f.Body)
	if err != nil {
		t.Fatalf("PacketAck decode: %v", err)
	}
	if got.LargestAcked != 100 || got.Flags != AckFlagCrossPath || len(got.Ranges) != 3 {
		t.Fatalf("unexpected ack decoded: %+v", got)
	}
	for i := range ack.Ranges {
		if got.Ranges[i] != ack.Ranges[i] {
			t.Fatalf("range %d mismatch: got %+v want %+v", i, got.Ranges[i], ack.Ranges[i])
		}
	}

	// Reject out-of-bounds fragment.
	if _, err := (IPFragment{
		FlowID:           1,
		FlowPacketNumber: 5,
		TotalLength:      100,
		FragOffset:       90,
		Class:            ClassBulk,
		Payload:          make([]byte, 20),
	}).Encode(); !errors.Is(err, ErrInvalidFragment) {
		t.Fatalf("expected ErrInvalidFragment, got %v", err)
	}
}

func TestFlowOpenWithContextAndMalformedRejection(t *testing.T) {
	ctxIn := &FlowContext{
		OriginEdgeID: "home-router",
		DeviceID:     "device-001",
		DeviceName:   "Sherry-Mac",
		TagRevision:  7,
		HopBudget:    4,
		OriginSrcIP:  netip.MustParseAddr("192.168.10.20"),
		DomainHint:   "www.google.com",
		DomainSource: DomainSourceDNSClient,
		DomainTTLSec: 180,
		Tags:         []string{"personal", "smart-route"},
		VisitedNodes: []string{"home-router", "gw-main"},
	}
	fo := FlowOpen{
		ControlMsgID:    99,
		FlowID:          101,
		EgressID:        1,
		EgressEpoch:     2,
		Class:           ClassInteractive,
		Delivery:        DeliveryBoundedOrdered,
		ReorderBudgetMs: 40,
		Flags:           FlowOpenFlagRequireTagRouting,
		Context:         ctxIn,
	}
	fr := fo.Encode()
	got, err := DecodeFlowOpen(fr.Body)
	if err != nil {
		t.Fatalf("DecodeFlowOpen with context: %v", err)
	}
	if got.Context == nil || got.Context.OriginEdgeID != "home-router" || got.Context.DeviceID != "device-001" ||
		got.Context.DeviceName != "Sherry-Mac" || got.Context.TagRevision != 7 || got.Context.HopBudget != 4 ||
		got.Context.OriginSrcIP != ctxIn.OriginSrcIP || got.Context.DomainHint != "www.google.com" ||
		got.Context.DomainSource != DomainSourceDNSClient || got.Context.DomainTTLSec != 180 ||
		!slices.Equal(got.Context.Tags, ctxIn.Tags) || !slices.Equal(got.Context.VisitedNodes, ctxIn.VisitedNodes) ||
		(got.Flags&FlowOpenFlagRequireTagRouting) == 0 || (got.Flags&FlowOpenFlagHasContext) == 0 {
		t.Fatalf("FlowOpen context round-trip mismatch: %+v ctx=%+v", got, got.Context)
	}

	// IPv6 OriginSrcIP round-trip.
	foV6 := fo
	ctxV6 := ctxIn.Clone()
	ctxV6.OriginSrcIP = netip.MustParseAddr("2001:db8:10::20")
	foV6.Context = ctxV6
	gotV6, err := DecodeFlowOpen(foV6.Encode().Body)
	if err != nil || gotV6.Context == nil || gotV6.Context.OriginSrcIP != ctxV6.OriginSrcIP {
		t.Fatalf("IPv6 FlowContext decode failed: %+v err=%v", gotV6, err)
	}

	// Trailing garbage must be rejected.
	badTrail := append(bytes.Clone(fr.Body), 0xff)
	if _, err := DecodeFlowOpen(badTrail); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("expected ErrMalformedFrame on trailing bytes, got %v", err)
	}
	// Truncated context must be rejected.
	if _, err := DecodeFlowOpen(fr.Body[:35]); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("expected ErrMalformedFrame on truncated context, got %v", err)
	}
	// Unknown flag bit must be rejected.
	badFlag := bytes.Clone(fr.Body)
	badFlag[28] |= 0x80
	if _, err := DecodeFlowOpen(badFlag); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("expected ErrMalformedFrame on unknown FlowOpen flag, got %v", err)
	}
}

func TestMgmtFrameRoundTripAndBounds(t *testing.T) {
	req := MgmtFrame{
		IsResponse:   false,
		ControlMsgID: 42,
		RequestID:    99,
		ChunkIndex:   0,
		ChunkCount:   2,
		Flags:        MgmtFlagGzip,
		StatusCode:   0,
		Op:           "config.apply",
		Payload:      []byte(`{"version":2}`),
	}
	fr, err := req.Encode()
	if err != nil {
		t.Fatalf("Encode req: %v", err)
	}
	if fr.Type != FrameMgmtReq {
		t.Fatalf("expected FrameMgmtReq, got 0x%02x", fr.Type)
	}
	got, err := DecodeMgmtFrame(fr.Type, fr.Body)
	if err != nil {
		t.Fatalf("DecodeMgmtFrame req: %v", err)
	}
	if got.IsResponse || got.ControlMsgID != 42 || got.RequestID != 99 || got.ChunkIndex != 0 || got.ChunkCount != 2 ||
		got.Flags != MgmtFlagGzip || got.Op != "config.apply" || !bytes.Equal(got.Payload, req.Payload) {
		t.Fatalf("MgmtFrame round-trip mismatch: %+v", got)
	}

	resp := MgmtFrame{
		IsResponse:   true,
		ControlMsgID: 43,
		RequestID:    99,
		ChunkIndex:   1,
		ChunkCount:   2,
		StatusCode:   200,
		Payload:      []byte("ok"),
	}
	fr2, err := resp.Encode()
	if err != nil || fr2.Type != FrameMgmtResp {
		t.Fatalf("Encode resp failed: err=%v type=0x%02x", err, fr2.Type)
	}
	got2, err := DecodeMgmtFrame(fr2.Type, fr2.Body)
	if err != nil || !got2.IsResponse || got2.StatusCode != 200 || string(got2.Payload) != "ok" {
		t.Fatalf("DecodeMgmtFrame resp mismatch: %+v err=%v", got2, err)
	}

	// Oversized chunk payload rejected.
	badSize := req
	badSize.Payload = make([]byte, MgmtMaxChunkPayload+1)
	if _, err := badSize.Encode(); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}

	// Invalid chunk index / unknown flags / trailing bytes rejected.
	badFlag := bytes.Clone(fr.Body)
	badFlag[20] |= 0x04
	if _, err := DecodeMgmtFrame(FrameMgmtReq, badFlag); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("expected ErrMalformedFrame on bad flags, got %v", err)
	}
	badTrail := append(bytes.Clone(fr.Body), 0x00)
	if _, err := DecodeMgmtFrame(FrameMgmtReq, badTrail); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("expected ErrMalformedFrame on trailing bytes, got %v", err)
	}
}
