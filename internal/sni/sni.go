// SPDX-License-Identifier: GPL-3.0-or-later

package sni

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

const (
	tlsContentTypeHandshake = 0x16
	tlsHandshakeClientHello = 0x01
	tlsExtServerName        = 0x0000
	tlsNameTypeHostName     = 0x00
	maxTLSRecordLen         = 16384
)

// NormalizeHostname cleans and validates a DNS/SNI hostname.
func NormalizeHostname(h string) string {
	start, end := 0, len(h)
	for start < end && (h[start] == ' ' || h[start] == '\t' || h[start] == '\r' || h[start] == '\n') {
		start++
	}
	for end > start && (h[end-1] == ' ' || h[end-1] == '\t' || h[end-1] == '\r' || h[end-1] == '\n') {
		end--
	}
	if end > start && h[end-1] == '.' {
		end--
	}
	h = h[start:end]
	if len(h) >= 2 && h[0] == '*' && h[1] == '.' {
		h = h[2:]
	}
	if len(h) == 0 || len(h) > 253 {
		return ""
	}
	hasUpper := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return ""
	}
	if !hasUpper {
		return h
	}
	return strings.ToLower(h)
}

func normalizeHostnameBytes(b []byte) string {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	if end > start && b[end-1] == '.' {
		end--
	}
	b = b[start:end]
	if len(b) >= 2 && b[0] == '*' && b[1] == '.' {
		b = b[2:]
	}
	if len(b) == 0 || len(b) > 253 {
		return ""
	}
	var buf [253]byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		} else if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
			return ""
		}
		buf[i] = c
	}
	return string(buf[:len(b)])
}

// ExtractTLSSNI inspects a raw TLS record stream starting at a ClientHello and
// returns the SNI hostname if present. complete is false when the buffer looks
// like a valid TLS Handshake record header that needs more bytes.
func ExtractTLSSNI(data []byte) (serverName string, complete bool) {
	if len(data) < 5 {
		return "", false
	}
	if data[0] != tlsContentTypeHandshake || data[1] != 0x03 {
		return "", true // not a TLS handshake record
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recLen == 0 || recLen > maxTLSRecordLen {
		return "", true
	}
	if len(data) < 5+recLen {
		return "", false // need more bytes
	}
	// Fast zero-copy path: >99.9% of TLS ClientHellos fit inside the first record.
	firstPayload := data[5 : 5+recLen]
	if recLen >= 4 {
		if firstPayload[0] != tlsHandshakeClientHello {
			return "", true
		}
		hsLen := int(firstPayload[1])<<16 | int(firstPayload[2])<<8 | int(firstPayload[3])
		if 4+hsLen <= recLen {
			name, _ := ExtractClientHelloSNI(firstPayload[:4+hsLen])
			return name, true
		}
	}

	// Slow path: reassemble adjacent handshake records when ClientHello spans multiple records.
	var hsBuf []byte
	pos := 0
	for pos+5 <= len(data) && data[pos] == tlsContentTypeHandshake && data[pos+1] == 0x03 {
		rLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if rLen == 0 || rLen > maxTLSRecordLen || pos+5+rLen > len(data) {
			break
		}
		hsBuf = append(hsBuf, data[pos+5:pos+5+rLen]...)
		pos += 5 + rLen
		if len(hsBuf) >= 4 {
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if len(hsBuf) >= 4+hsLen {
				break
			}
		}
	}
	if len(hsBuf) < 4 {
		if len(hsBuf) > 0 && hsBuf[0] == tlsHandshakeClientHello && len(data) < maxTLSRecordLen+5 {
			return "", false
		}
		return "", true
	}
	if hsBuf[0] != tlsHandshakeClientHello {
		return "", true
	}
	hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
	if len(hsBuf) < 4+hsLen {
		if len(data) < maxTLSRecordLen+5 {
			return "", false
		}
		return "", true
	}
	name, _ := ExtractClientHelloSNI(hsBuf[:4+hsLen])
	return name, true
}

// ExtractClientHelloSNI extracts the SNI hostname from a TLS Handshake message
// (starting at the 4-byte handshake header: msg_type=0x01 + uint24 length).
// Used by both raw TLS and QUIC CRYPTO frame SNI extraction.
func ExtractClientHelloSNI(hs []byte) (string, bool) {
	if len(hs) < 4 || hs[0] != tlsHandshakeClientHello {
		return "", false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		return "", false
	}
	body := hs[4 : 4+hsLen]
	// Legacy version (2B) + Random (32B) + SessionID length (1B)
	if len(body) < 35 {
		return "", false
	}
	off := 34
	sidLen := int(body[off])
	off++
	if off+sidLen+2 > len(body) {
		return "", false
	}
	off += sidLen

	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+csLen+1 > len(body) {
		return "", false
	}
	off += csLen

	// Compression methods
	compLen := int(body[off])
	off++
	if off+compLen+2 > len(body) {
		return "", false
	}
	off += compLen

	// Extensions
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotal > len(body) {
		return "", false
	}
	extEnd := off + extTotal
	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			return "", false
		}
		if extType == tlsExtServerName {
			return parseSNIExtension(body[off : off+extLen])
		}
		off += extLen
	}
	return "", false
}

func parseSNIExtension(ext []byte) (string, bool) {
	if len(ext) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(ext[0:2]))
	if 2+listLen > len(ext) {
		return "", false
	}
	off := 2
	end := 2 + listLen
	for off+3 <= end {
		nameType := ext[off]
		nameLen := int(binary.BigEndian.Uint16(ext[off+1 : off+3]))
		off += 3
		if off+nameLen > end {
			return "", false
		}
		if nameType == tlsNameTypeHostName {
			name := normalizeHostnameBytes(ext[off : off+nameLen])
			if name != "" {
				return name, true
			}
		}
		off += nameLen
	}
	return "", false
}

// RFC 9001 §5.2 (QUIC v1) and RFC 9369 (QUIC v2) Initial salts.
var (
	quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicV2Salt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

const (
	quicVersion1 uint32 = 0x00000001
	quicVersion2 uint32 = 0x6b3343cf
)

// ExtractQUICSNI decrypts a QUIC v1/v2 client Initial packet using the public
// RFC 9001 Initial keys derived from DCID and extracts the TLS ClientHello SNI.
// No TLS decryption or MITM occurs; QUIC Initial keys are public per RFC 9001.
func ExtractQUICSNI(pkt []byte) (string, bool) {
	if len(pkt) < 40 {
		return "", false
	}
	first := pkt[0]
	// Long header (0x80) + Fixed bit (0x40)
	if (first & 0xc0) != 0xc0 {
		return "", false
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	pktType := (first >> 4) & 0x03

	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch ver {
	case quicVersion1:
		if pktType != 0x00 {
			return "", false
		}
		salt = quicV1Salt
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		if pktType != 0x01 {
			return "", false
		}
		salt = quicV2Salt
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return "", false
	}

	off := 5
	if off >= len(pkt) {
		return "", false
	}
	dcidLen := int(pkt[off])
	off++
	if dcidLen > 20 || off+dcidLen >= len(pkt) {
		return "", false
	}
	dcid := pkt[off : off+dcidLen]
	off += dcidLen

	scidLen := int(pkt[off])
	off++
	if scidLen > 20 || off+scidLen >= len(pkt) {
		return "", false
	}
	off += scidLen

	// Token length + token
	tokLen, n, ok := readQUICVarint(pkt[off:])
	if !ok || tokLen > uint64(len(pkt)-off-n) {
		return "", false
	}
	off += n + int(tokLen)

	// Packet payload length (PN + ciphertext + 16B tag)
	remLen, n, ok := readQUICVarint(pkt[off:])
	if !ok || remLen < 20 || remLen > uint64(len(pkt)-off-n) {
		return "", false
	}
	off += n
	pnOffset := off
	pktEnd := pnOffset + int(remLen)

	// Header protection sample starts 4 bytes after pnOffset (16 bytes).
	if pnOffset+4+16 > pktEnd {
		return "", false
	}
	sample := pkt[pnOffset+4 : pnOffset+20]

	var initialSecretBuf, clientSecretBuf, keyBuf, ivBuf, hpKeyBuf [32]byte
	initialSecret := hkdfExtractSHA256Into(initialSecretBuf[:0], salt, dcid)
	clientSecret := hkdfExpandLabelSHA256Into(clientSecretBuf[:0], initialSecret, "client in", 32)
	key := hkdfExpandLabelSHA256Into(keyBuf[:0], clientSecret, keyLabel, 16)
	iv := hkdfExpandLabelSHA256Into(ivBuf[:0], clientSecret, ivLabel, 12)
	hpKey := hkdfExpandLabelSHA256Into(hpKeyBuf[:0], clientSecret, hpLabel, 16)

	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return "", false
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], sample)

	unmaskedFirst := first ^ (mask[0] & 0x0f)
	pnLen := int(unmaskedFirst&0x03) + 1
	if pnOffset+pnLen+16 > pktEnd {
		return "", false
	}

	var hdrStack [128]byte
	var hdr []byte
	if pnOffset+pnLen <= len(hdrStack) {
		hdr = hdrStack[:pnOffset+pnLen]
	} else {
		hdr = make([]byte, pnOffset+pnLen)
	}
	copy(hdr, pkt[:pnOffset+pnLen])
	hdr[0] = unmaskedFirst
	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] ^= mask[1+i]
		pn = (pn << 8) | uint64(hdr[pnOffset+i])
	}

	var nonce [12]byte
	copy(nonce[:], iv)
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= pnBuf[i]
	}

	blk, err := aes.NewCipher(key)
	if err != nil {
		return "", false
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return "", false
	}
	var plainStack [1500]byte
	var plainDst []byte
	if pktEnd-(pnOffset+pnLen) <= len(plainStack) {
		plainDst = plainStack[:0]
	}
	plain, err := aead.Open(plainDst, nonce[:], pkt[pnOffset+pnLen:pktEnd], hdr)
	if err != nil {
		return "", false
	}
	return extractSNIFromQUICFrames(plain)
}

func extractSNIFromQUICFrames(plain []byte) (string, bool) {
	type chunk struct {
		offset uint64
		data   []byte
	}
	var chunksBuf [4]chunk
	chunks := chunksBuf[:0]
	off := 0
	for off < len(plain) {
		ft := plain[off]
		off++
		switch ft {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x06: // CRYPTO frame
			cOff, n1, ok := readQUICVarint(plain[off:])
			if !ok {
				return "", false
			}
			off += n1
			cLen, n2, ok := readQUICVarint(plain[off:])
			if !ok || cLen > uint64(len(plain)-off-n2) {
				return "", false
			}
			off += n2
			chunks = append(chunks, chunk{offset: cOff, data: plain[off : off+int(cLen)]})
			off += int(cLen)
		case 0x02, 0x03: // ACK / ACK_ECN frame
			var rangeCount uint64
			for k := 0; k < 4; k++ {
				v, n, ok := readQUICVarint(plain[off:])
				if !ok {
					return "", false
				}
				if k == 2 {
					rangeCount = v
				}
				off += n
			}
			if rangeCount > 256 {
				return "", false
			}
			for r := uint64(0); r < rangeCount; r++ {
				for j := 0; j < 2; j++ {
					_, n, ok := readQUICVarint(plain[off:])
					if !ok {
						return "", false
					}
					off += n
				}
			}
			if ft == 0x03 {
				for j := 0; j < 3; j++ {
					_, n, ok := readQUICVarint(plain[off:])
					if !ok {
						return "", false
					}
					off += n
				}
			}
			continue
		default:
			goto reassemble
		}
	}

reassemble:
	if len(chunks) == 0 {
		return "", false
	}
	if len(chunks) == 1 && chunks[0].offset == 0 {
		return ExtractClientHelloSNI(chunks[0].data)
	}
	var maxEnd uint64
	for _, ch := range chunks {
		if ch.offset < 4096 {
			end := ch.offset + uint64(len(ch.data))
			if end > 4096 {
				end = 4096
			}
			if end > maxEnd {
				maxEnd = end
			}
		}
	}
	if maxEnd < 40 {
		return "", false
	}
	buf := make([]byte, maxEnd)
	covered := make([]bool, maxEnd)
	for _, ch := range chunks {
		if ch.offset >= maxEnd {
			continue
		}
		n := copy(buf[ch.offset:], ch.data)
		for i := 0; i < n; i++ {
			covered[int(ch.offset)+i] = true
		}
	}
	for i := 0; i < 4; i++ {
		if !covered[i] {
			return "", false
		}
	}
	if buf[0] != tlsHandshakeClientHello {
		return "", false
	}
	hsLen := int(buf[1])<<16 | int(buf[2])<<8 | int(buf[3])
	need := 4 + hsLen
	if need > len(buf) {
		return "", false
	}
	for i := 4; i < need; i++ {
		if !covered[i] {
			return "", false
		}
	}
	return ExtractClientHelloSNI(buf[:need])
}

func readQUICVarint(b []byte) (val uint64, consumed int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	val = uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, n, true
}

func hkdfExtractSHA256Into(dst, salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(dst)
}

func hkdfExpandLabelSHA256Into(dst, secret []byte, label string, length int) []byte {
	var infoBuf [64]byte
	fullLen := 6 + len(label)
	infoBuf[0] = byte(length >> 8)
	infoBuf[1] = byte(length)
	infoBuf[2] = byte(fullLen)
	copy(infoBuf[3:], "tls13 ")
	copy(infoBuf[9:], label)
	infoBuf[9+len(label)] = 0x00
	infoBuf[10+len(label)] = 0x01
	mac := hmac.New(sha256.New, secret)
	mac.Write(infoBuf[:11+len(label)])
	sum := mac.Sum(dst)
	return sum[:length]
}
