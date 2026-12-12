// SPDX-License-Identifier: GPL-3.0-or-later

package sni

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/policy"
)

// captureRealTLSClientHello uses Go's crypto/tls to emit a real RFC 8446 ClientHello.
func captureRealTLSClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	cConn, sConn := net.Pipe()
	done := make(chan struct{})
	var buf bytes.Buffer
	go func() {
		defer close(done)
		tmp := make([]byte, 4096)
		n, _ := sConn.Read(tmp)
		buf.Write(tmp[:n])
		_ = sConn.Close()
	}()
	tlsConn := tls.Client(cConn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
	})
	_ = tlsConn.Handshake()
	_ = cConn.Close()
	<-done
	if buf.Len() < 40 {
		t.Fatalf("failed to capture TLS ClientHello")
	}
	return buf.Bytes()
}

func buildQUICInitialPacket(t *testing.T, ver uint32, dcid []byte, clientHelloHS []byte) []byte {
	t.Helper()
	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	var firstByte byte
	if ver == quicVersion1 {
		salt = quicV1Salt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
		firstByte = 0xc0 | 0x01 // Long header, Fixed, Initial(00), 2-byte PN
	} else {
		salt = quicV2Salt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
		firstByte = 0xd0 | 0x01 // Long header, Fixed, Initial(01), 2-byte PN
	}

	// Build CRYPTO frame (type 0x06, offset 0, len varint, data) + padding so ciphertext >= 20B.
	var plain bytes.Buffer
	plain.WriteByte(0x06)
	plain.WriteByte(0x00) // offset 0
	if len(clientHelloHS) < 64 {
		plain.WriteByte(byte(len(clientHelloHS)))
	} else {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], 0x4000|uint16(len(clientHelloHS)))
		plain.Write(l[:])
	}
	plain.Write(clientHelloHS)
	for plain.Len() < 64 {
		plain.WriteByte(0x00) // PADDING
	}

	pn := uint16(1)
	remLen := 2 + plain.Len() + 16 // 2B PN + ciphertext + 16B tag

	var hdr bytes.Buffer
	hdr.WriteByte(firstByte)
	var vBuf [4]byte
	binary.BigEndian.PutUint32(vBuf[:], ver)
	hdr.Write(vBuf[:])
	hdr.WriteByte(byte(len(dcid)))
	hdr.Write(dcid)
	hdr.WriteByte(0) // SCID len = 0
	hdr.WriteByte(0) // Token len = 0
	var rlBuf [2]byte
	binary.BigEndian.PutUint16(rlBuf[:], 0x4000|uint16(remLen))
	hdr.Write(rlBuf[:])
	pnOff := hdr.Len()
	var pnBytes [2]byte
	binary.BigEndian.PutUint16(pnBytes[:], pn)
	hdr.Write(pnBytes[:])
	aad := hdr.Bytes()

	initialSecret := hkdfExtractSHA256Into(nil, salt, dcid)
	clientSecret := hkdfExpandLabelSHA256Into(nil, initialSecret, "client in", 32)
	key := hkdfExpandLabelSHA256Into(nil, clientSecret, keyLabel, 16)
	iv := hkdfExpandLabelSHA256Into(nil, clientSecret, ivLabel, 12)
	hpKey := hkdfExpandLabelSHA256Into(nil, clientSecret, hpLabel, 16)

	var nonce [12]byte
	copy(nonce[:], iv)
	var pn64 [8]byte
	binary.BigEndian.PutUint64(pn64[:], uint64(pn))
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pn64[i]
	}

	blk, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(blk)
	ct := aead.Seal(nil, nonce[:], plain.Bytes(), aad)

	pkt := make([]byte, len(aad)+len(ct))
	copy(pkt, aad)
	copy(pkt[len(aad):], ct)

	// Apply AES-128-ECB header protection.
	hpBlk, _ := aes.NewCipher(hpKey)
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

func TestExtractTLSSNIValidFragmentedAndNonTLS(t *testing.T) {
	ch := captureRealTLSClientHello(t, "cdn.direct.example.com")

	// Partial buffer reports complete=false.
	if name, complete := ExtractTLSSNI(ch[:20]); complete || name != "" {
		t.Fatalf("expected incomplete on truncated ClientHello, got name=%q complete=%v", name, complete)
	}
	// Complete record extracts exact lowercase SNI.
	name, complete := ExtractTLSSNI(ch)
	if !complete || name != "cdn.direct.example.com" {
		t.Fatalf("expected cdn.direct.example.com, got name=%q complete=%v", name, complete)
	}
	// Non-TLS banner finishes immediately without SNI.
	if name, complete := ExtractTLSSNI([]byte("SSH-2.0-OpenSSH_9.6\r\n")); !complete || name != "" {
		t.Fatalf("expected non-TLS immediate passthrough, got name=%q complete=%v", name, complete)
	}
}

func TestExtractQUICSNIV1AndV2(t *testing.T) {
	chRecord := captureRealTLSClientHello(t, "quic.direct.example.org")
	// Strip 5-byte TLS record header to get raw ClientHello handshake message.
	chHS := chRecord[5:]
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

	for _, tc := range []struct {
		name string
		ver  uint32
	}{
		{"QUICv1", quicVersion1},
		{"QUICv2", quicVersion2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := buildQUICInitialPacket(t, tc.ver, dcid, chHS)
			got, ok := ExtractQUICSNI(pkt)
			if !ok || got != "quic.direct.example.org" {
				t.Fatalf("%s ExtractQUICSNI failed: ok=%v got=%q", tc.name, ok, got)
			}
		})
	}
}

func TestRouterTransparentSNIRoutingAndL3Observe(t *testing.T) {
	// Echo upstream server verifying verbatim ClientHello replay.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAP := netip.MustParseAddrPort(echoLn.Addr().String())

	snap := &policy.Snapshot{
		Version: 1,
		Egresses: map[uint32]*policy.EgressSpec{
			1: {ID: 1, Name: "eg1", Epoch: 1, Healthy: true, IPv6Mode: policy.IPv6Disabled},
			2: {ID: 2, Name: "eg2", Epoch: 1, Healthy: true, IPv6Mode: policy.IPv6NAT66},
		},
		Rules: []*policy.Rule{
			{ID: "block-sni", Tier: 2, Priority: 1, SNIs: []string{"blocked.example.com"}, Action: policy.ActionBlock},
			{ID: "direct-sni", Tier: 4, Priority: 1, SNIs: []string{"direct.example.com"}, Action: policy.ActionDirect, DirectWANID: 1},
			{ID: "eg2-sni", Tier: 4, Priority: 2, SNIs: []string{"media.example.com"}, Action: policy.ActionEgress, EgressID: 2},
		},
		DefaultAction: policy.ActionEgress,
		DefaultEgress: 1,
	}
	pol := policy.NewEngine(snap, policy.NewDNSCache(256))

	var mu sync.Mutex
	seen := make(map[string]policy.Decision)
	var dialedMarks []uint32

	router := NewRouter(RouterConfig{
		Enabled:    true,
		Mode:       "redirect",
		ListenAddr: "127.0.0.1:0",
		DirectMark: 0x00ff0000,
		WANMarkFn: func(wanID uint32) uint32 {
			if wanID == 1 {
				return 0x101
			}
			return 0
		},
		EgressMarkFn: func(egID uint32) uint32 { return egID << 16 },
		Policy:       pol,
		OriginalDstFn: func(net.Conn) (netip.AddrPort, error) {
			return netip.MustParseAddrPort("203.0.113.50:443"), nil
		},
		DialContext: func(ctx context.Context, network, _ string, mark uint32) (net.Conn, error) {
			mu.Lock()
			dialedMarks = append(dialedMarks, mark)
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, echoAP.String())
		},
		OnSNIMatch: func(serverName string, dec policy.Decision, _ netip.Addr) {
			mu.Lock()
			seen[serverName] = dec
			mu.Unlock()
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := router.Start(ctx); err != nil {
		t.Fatalf("router start: %v", err)
	}
	routerAddr := router.ln.Addr().String()

	// 1. Direct SNI: forwarded verbatim to echo upstream and matched as ActionDirect (WAN #1).
	chDirect := captureRealTLSClientHello(t, "api.direct.example.com")
	conn1, err := net.DialTimeout("tcp", routerAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial direct: %v", err)
	}
	_, _ = conn1.Write(chDirect)
	_ = conn1.(*net.TCPConn).CloseWrite()
	echoed, _ := io.ReadAll(conn1)
	_ = conn1.Close()
	if !bytes.Equal(echoed, chDirect) {
		t.Fatalf("expected verbatim ClientHello replay for direct SNI (got %d vs %d bytes)", len(echoed), len(chDirect))
	}

	// 2. Blocked SNI: closed without echoing anything.
	chBlock := captureRealTLSClientHello(t, "ads.blocked.example.com")
	conn2, err := net.DialTimeout("tcp", routerAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial block: %v", err)
	}
	_, _ = conn2.Write(chBlock)
	_ = conn2.(*net.TCPConn).CloseWrite()
	blockedResp, _ := io.ReadAll(conn2)
	_ = conn2.Close()
	if len(blockedResp) != 0 {
		t.Fatalf("expected blocked SNI connection closed with 0 bytes, got %d", len(blockedResp))
	}

	// 3. Passive L3 QUIC Initial observation on IPv6 UDP packet.
	chQuic := captureRealTLSClientHello(t, "stream.media.example.com")
	qPayload := buildQUICInitialPacket(t, quicVersion1, []byte{1, 2, 3, 4, 5, 6, 7, 8}, chQuic[5:])
	v6Pkt := make([]byte, 40+8+len(qPayload))
	v6Pkt[0] = 0x60
	binary.BigEndian.PutUint16(v6Pkt[4:6], uint16(8+len(qPayload)))
	v6Pkt[6] = flow.ProtoUDP
	v6Pkt[7] = 64
	copy(v6Pkt[8:24], netip.MustParseAddr("2001:db8:1::10").AsSlice())
	copy(v6Pkt[24:40], netip.MustParseAddr("2606:4700::1111").AsSlice())
	binary.BigEndian.PutUint16(v6Pkt[40:42], 51000)
	binary.BigEndian.PutUint16(v6Pkt[42:44], 443)
	binary.BigEndian.PutUint16(v6Pkt[44:46], uint16(8+len(qPayload)))
	copy(v6Pkt[48:], qPayload)

	obsName, ok := router.ObserveL3Packet(v6Pkt, time.Now())
	if !ok || obsName != "stream.media.example.com" {
		t.Fatalf("ObserveL3Packet QUIC failed: ok=%v name=%q", ok, obsName)
	}

	mu.Lock()
	decDirect := seen["api.direct.example.com"]
	decBlock := seen["ads.blocked.example.com"]
	decMedia := seen["stream.media.example.com"]
	marks := append([]uint32(nil), dialedMarks...)
	mu.Unlock()
	if len(marks) != 1 || marks[0] != 0x101 {
		t.Fatalf("expected direct SNI connection dialed with WAN 1 mark 0x101, got %x", marks)
	}
	if decDirect.Action != policy.ActionDirect || decDirect.DirectWANID != 1 {
		t.Fatalf("expected ActionDirect WAN 1 for direct SNI, got %+v", decDirect)
	}
	if decBlock.Action != policy.ActionBlock {
		t.Fatalf("expected ActionBlock for blocked SNI, got %+v", decBlock)
	}
	if decMedia.Action != policy.ActionEgress || decMedia.EgressID != 2 {
		t.Fatalf("expected ActionEgress 2 for media QUIC SNI, got %+v", decMedia)
	}
	st := router.Stats()
	if st.BlockedConns != 1 || st.DirectConns != 1 || st.QUICObserved != 1 {
		t.Fatalf("unexpected router stats: %+v", st)
	}
}

func TestFragmentedShortClientHelloQUICAckAndIPv6ExtHeaders(t *testing.T) {
	// 1. ClientHello split so first TLS record carries only 2 bytes (H-9).
	ch := captureRealTLSClientHello(t, "frag.example.com")
	hs := ch[5:]
	rec1 := append([]byte{0x16, 0x03, 0x01, 0x00, 0x02}, hs[:2]...)
	if name, complete := ExtractTLSSNI(rec1); complete || name != "" {
		t.Fatalf("expected 2-byte first ClientHello record to request more bytes, got name=%q complete=%v", name, complete)
	}
	var rec2 []byte
	rec2 = append(rec2, 0x16, 0x03, 0x01, byte(len(hs[2:])>>8), byte(len(hs[2:])))
	rec2 = append(rec2, hs[2:]...)
	combined := append(append([]byte(nil), rec1...), rec2...)
	if name, complete := ExtractTLSSNI(combined); !complete || name != "frag.example.com" {
		t.Fatalf("expected fragmented ClientHello SNI frag.example.com, got name=%q complete=%v", name, complete)
	}

	// 2. QUIC frames with leading ACK (1 extra range) before CRYPTO must extract SNI (H-11).
	var plain bytes.Buffer
	plain.Write([]byte{0x02, 0x05, 0x01, 0x01, 0x00, 0x01, 0x00}) // ACK frame: largest=5, delay=1, rangeCnt=1, first=0, gap=1, len=0
	plain.WriteByte(0x06)                                         // CRYPTO
	plain.WriteByte(0x00)                                         // offset 0
	var cl [2]byte
	binary.BigEndian.PutUint16(cl[:], 0x4000|uint16(len(hs)))
	plain.Write(cl[:])
	plain.Write(hs)
	if name, ok := extractSNIFromQUICFrames(plain.Bytes()); !ok || name != "frag.example.com" {
		t.Fatalf("expected CRYPTO after ACK frame to extract SNI, got ok=%v name=%q", ok, name)
	}

	// Non-contiguous CRYPTO chunks (missing offset 0..3) must be rejected (H-11).
	var hole bytes.Buffer
	hole.WriteByte(0x06)
	hole.WriteByte(0x10) // offset 16 (gap 0..15 uncovered)
	hole.Write(cl[:])
	hole.Write(hs)
	if name, ok := extractSNIFromQUICFrames(hole.Bytes()); ok || name != "" {
		t.Fatalf("expected non-contiguous CRYPTO chunks rejected, got ok=%v name=%q", ok, name)
	}

	// 3. ObserveL3Packet walks IPv6 Hop-by-Hop extension header and skips non-initial fragments (H-10).
	router := NewRouter(RouterConfig{Enabled: true, Mode: "observe"})
	tcpSeg := make([]byte, 20+len(ch))
	binary.BigEndian.PutUint16(tcpSeg[0:2], 50000)
	binary.BigEndian.PutUint16(tcpSeg[2:4], 443)
	tcpSeg[12] = 5 << 4 // 20B TCP header
	copy(tcpSeg[20:], ch)

	// IPv6 header -> Hop-by-Hop (proto=0, 8B) -> TCP (proto=6)
	hbh := []byte{flow.ProtoTCP, 0, 0, 0, 0, 0, 0, 0}
	v6 := make([]byte, 40+len(hbh)+len(tcpSeg))
	v6[0] = 0x60
	binary.BigEndian.PutUint16(v6[4:6], uint16(len(hbh)+len(tcpSeg)))
	v6[6] = 0 // Hop-by-Hop
	v6[7] = 64
	copy(v6[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(v6[24:40], netip.MustParseAddr("2001:db8::2").AsSlice())
	copy(v6[40:], hbh)
	copy(v6[48:], tcpSeg)
	if name, ok := router.ObserveL3Packet(v6, time.Now()); !ok || name != "frag.example.com" {
		t.Fatalf("expected ObserveL3Packet to walk IPv6 extension header, got ok=%v name=%q", ok, name)
	}

	// IPv6 header -> non-initial Fragment header (proto=44, offset=8) must be dropped.
	fragHdr := []byte{flow.ProtoTCP, 0, 0x00, 0x08, 0, 0, 0, 1}
	v6Frag := make([]byte, 40+len(fragHdr)+len(tcpSeg))
	copy(v6Frag, v6[:40])
	v6Frag[6] = 44
	copy(v6Frag[40:], fragHdr)
	copy(v6Frag[48:], tcpSeg)
	if name, ok := router.ObserveL3Packet(v6Frag, time.Now()); ok || name != "" {
		t.Fatalf("expected non-initial IPv6 fragment ignored, got ok=%v name=%q", ok, name)
	}
}
