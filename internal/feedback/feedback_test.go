// SPDX-License-Identifier: GPL-3.0-or-later

package feedback

import (
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

func TestAckRangesCrossPathRTTAndLossDetection(t *testing.T) {
	now := time.Unix(1796900000, 0)
	rx := NewAckReceiver(1, 1, protocol.DirectionUplink)
	tx := NewPathTracker(1, 1, protocol.DirectionUplink)

	for pn := uint64(1); pn <= 5; pn++ {
		tx.OnPacketSent(SentPacket{
			PacketNumber: pn,
			SentAt:       now,
			WireBytes:    1200,
			AckEliciting: true,
			InFlight:     true,
		})
	}

	// Receive 1, 3, 4, 5 (packet 2 missing -> packet threshold 3 should mark 2 lost).
	rxTime := now.Add(20 * time.Millisecond)
	rx.OnPacketReceived(1, true, rxTime)
	rx.OnPacketReceived(3, true, rxTime)
	rx.OnPacketReceived(4, true, rxTime)
	rx.OnPacketReceived(5, true, rxTime)

	ack, ok := rx.BuildAck(rxTime.Add(1*time.Millisecond), false)
	if !ok || len(ack.Ranges) != 2 {
		t.Fatalf("expected 2 ACK ranges, got ok=%v ranges=%+v", ok, ack.Ranges)
	}

	out := tx.OnAckReceived(ack, now.Add(25*time.Millisecond))
	if !out.Valid || len(out.AckedPackets) != 4 {
		t.Fatalf("expected 4 acked packets, got %+v", out)
	}
	if len(out.LostPackets) != 1 || out.LostPackets[0].PacketNumber != 2 {
		t.Fatalf("expected packet 2 declared lost, got %+v", out.LostPackets)
	}
	st := tx.Stats()
	if st.SRTT != 25*time.Millisecond {
		t.Fatalf("expected same-path SRTT=25ms, got %v", st.SRTT)
	}

	// Cross-path ACK must confirm delivery without overwriting same-path SRTT.
	tx.OnPacketSent(SentPacket{PacketNumber: 6, SentAt: now.Add(30 * time.Millisecond), WireBytes: 1200, AckEliciting: true, InFlight: true})
	crossAck := protocol.PacketAck{
		AckPathID:    1,
		AckPathEpoch: 1,
		AckDirection: protocol.DirectionUplink,
		Flags:        protocol.AckFlagCrossPath,
		LargestAcked: 6,
		Ranges:       []protocol.AckRange{{Start: 6, End: 6}},
	}
	outCross := tx.OnAckReceived(crossAck, now.Add(230*time.Millisecond))
	if !outCross.Valid || len(outCross.AckedPackets) != 1 {
		t.Fatalf("expected cross-path ack to confirm PN=6")
	}
	st2 := tx.Stats()
	if st2.SRTT != 25*time.Millisecond {
		t.Fatalf("cross-path ACK must not corrupt same-path SRTT; got %v", st2.SRTT)
	}
	if st2.CrossPathRTT != 200*time.Millisecond {
		t.Fatalf("expected CrossPathRTT=200ms, got %v", st2.CrossPathRTT)
	}

	// Unsent PN in ACK must be rejected without mutating state.
	badAck := protocol.PacketAck{
		AckPathID:    1,
		AckPathEpoch: 1,
		AckDirection: protocol.DirectionUplink,
		LargestAcked: 999,
		Ranges:       []protocol.AckRange{{Start: 999, End: 999}},
	}
	if res := tx.OnAckReceived(badAck, now.Add(240*time.Millisecond)); res.Valid {
		t.Fatalf("expected invalid ACK for unsent packet to be rejected")
	}
}
