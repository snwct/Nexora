// SPDX-License-Identifier: GPL-3.0-or-later

package dns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
	TypeOPT   uint16 = 41
	ClassIN   uint16 = 1

	RCodeNoError  uint16 = 0
	RCodeServFail uint16 = 2
	RCodeNXDomain uint16 = 3
	RCodeRefused  uint16 = 5
)

var ErrMalformedDNS = errors.New("dns: malformed wire message")

// IsResponse reports whether the DNS header QR bit (bit 15) is set.
func IsResponse(msg []byte) bool {
	return len(msg) >= 12 && (binary.BigEndian.Uint16(msg[2:4])&0x8000) != 0
}

// IsTruncated reports whether the DNS header TC bit (bit 9) is set.
func IsTruncated(msg []byte) bool {
	return len(msg) >= 12 && (binary.BigEndian.Uint16(msg[2:4])&0x0200) != 0
}

// skipDNSName validates and skips an RFC 1035 domain name with zero allocations.
func skipDNSName(msg []byte, off int) (int, error) {
	jumped := false
	endOff := off
	jumps := 0
	totalLen := 0
	for {
		if off >= len(msg) {
			return 0, ErrMalformedDNS
		}
		l := msg[off]
		if l == 0 {
			if !jumped {
				endOff = off + 1
			}
			return endOff, nil
		}
		if (l & 0xc0) == 0xc0 {
			if off+1 >= len(msg) {
				return 0, ErrMalformedDNS
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if ptr < 12 || ptr >= off {
				return 0, ErrMalformedDNS
			}
			if !jumped {
				endOff = off + 2
				jumped = true
			}
			off = ptr
			jumps++
			if jumps > 16 {
				return 0, ErrMalformedDNS
			}
			continue
		}
		if (l & 0xc0) != 0 {
			return 0, ErrMalformedDNS
		}
		off++
		if off+int(l) > len(msg) {
			return 0, ErrMalformedDNS
		}
		off += int(l)
		totalLen += int(l) + 1
		if totalLen > 256 {
			return 0, ErrMalformedDNS
		}
	}
}

// ClientUDPPayloadSize inspects a DNS query's Additional section for an EDNS0
// OPT record and returns the advertised UDP payload limit (default 512 bytes).
func ClientUDPPayloadSize(req []byte) int {
	const defaultLimit = 512
	if len(req) < 12 {
		return defaultLimit
	}
	arCount := int(binary.BigEndian.Uint16(req[10:12]))
	if arCount == 0 {
		return defaultLimit
	}
	qdCount := int(binary.BigEndian.Uint16(req[4:6]))
	anCount := int(binary.BigEndian.Uint16(req[6:8]))
	nsCount := int(binary.BigEndian.Uint16(req[8:10]))
	off := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(req, off)
		if err != nil || next+4 > len(req) {
			return defaultLimit
		}
		off = next + 4
	}
	for i := 0; i < anCount+nsCount; i++ {
		next, err := skipDNSName(req, off)
		if err != nil || next+10 > len(req) {
			return defaultLimit
		}
		rdlen := int(binary.BigEndian.Uint16(req[next+8 : next+10]))
		if next+10+rdlen > len(req) {
			return defaultLimit
		}
		off = next + 10 + rdlen
	}
	for i := 0; i < arCount; i++ {
		next, err := skipDNSName(req, off)
		if err != nil || next+10 > len(req) {
			return defaultLimit
		}
		rtype := binary.BigEndian.Uint16(req[next : next+2])
		rclass := binary.BigEndian.Uint16(req[next+2 : next+4])
		rdlen := int(binary.BigEndian.Uint16(req[next+8 : next+10]))
		if next+10+rdlen > len(req) {
			return defaultLimit
		}
		if rtype == TypeOPT {
			sz := int(rclass)
			if sz < defaultLimit {
				sz = defaultLimit
			}
			if sz > 4096 {
				sz = 4096
			}
			return sz
		}
		off = next + 10 + rdlen
	}
	return defaultLimit
}

// TruncateForUDP caps a DNS wire response to maxBytes by emitting a valid
// RFC 1035 TC=1 header+question reply when the full response exceeds maxBytes.
func TruncateForUDP(resp []byte, maxBytes int) []byte {
	if maxBytes < 512 {
		maxBytes = 512
	}
	if len(resp) <= maxBytes || len(resp) < 12 {
		return resp
	}
	endOff := 12
	if binary.BigEndian.Uint16(resp[4:6]) > 0 {
		if next, err := skipDNSName(resp, 12); err == nil && next+4 <= len(resp) {
			endOff = next + 4
		}
	}
	if endOff == 12 || endOff > maxBytes {
		out := make([]byte, 12)
		copy(out, resp[:12])
		binary.BigEndian.PutUint16(out[2:4], binary.BigEndian.Uint16(out[2:4])|0x0200)
		binary.BigEndian.PutUint16(out[4:6], 0)
		binary.BigEndian.PutUint16(out[6:8], 0)
		binary.BigEndian.PutUint16(out[8:10], 0)
		binary.BigEndian.PutUint16(out[10:12], 0)
		return out
	}
	out := make([]byte, endOff)
	copy(out, resp[:endOff])
	binary.BigEndian.PutUint16(out[2:4], binary.BigEndian.Uint16(out[2:4])|0x0200)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

// RewriteResponseTTLs returns a copy of msg with all non-OPT resource record
// TTLs clamped to [clampMin, clampMax] (when non-zero) and optionally
// decremented by subtract seconds (floored at 1s).
func RewriteResponseTTLs(msg []byte, clampMin, clampMax, subtract uint32) ([]byte, bool) {
	if len(msg) < 12 {
		return msg, false
	}
	out := make([]byte, len(msg))
	copy(out, msg)
	if _, ok := rewriteTTLsInPlace(out, clampMin, clampMax, subtract, false); !ok {
		return msg, false
	}
	return out, true
}

func rewriteTTLsInPlace(out []byte, clampMin, clampMax, subtract uint32, collectOffsets bool) ([]uint16, bool) {
	qdCount := int(binary.BigEndian.Uint16(out[4:6]))
	anCount := int(binary.BigEndian.Uint16(out[6:8]))
	nsCount := int(binary.BigEndian.Uint16(out[8:10]))
	arCount := int(binary.BigEndian.Uint16(out[10:12]))

	off := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(out, off)
		if err != nil || next+4 > len(out) {
			return nil, false
		}
		off = next + 4
	}
	totalRR := anCount + nsCount + arCount
	var offsets []uint16
	if collectOffsets && totalRR > 0 {
		offsets = make([]uint16, 0, totalRR)
	}
	for i := 0; i < totalRR; i++ {
		next, err := skipDNSName(out, off)
		if err != nil || next+10 > len(out) {
			return nil, false
		}
		rtype := binary.BigEndian.Uint16(out[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(out[next+8 : next+10]))
		if next+10+rdlen > len(out) {
			return nil, false
		}
		if rtype != TypeOPT {
			ttl := binary.BigEndian.Uint32(out[next+4 : next+8])
			if clampMin > 0 && ttl < clampMin {
				ttl = clampMin
			}
			if clampMax > 0 && ttl > clampMax {
				ttl = clampMax
			}
			if subtract > 0 {
				if ttl > subtract {
					ttl -= subtract
				} else {
					ttl = 1
				}
			}
			binary.BigEndian.PutUint32(out[next+4:next+8], ttl)
			if collectOffsets && next+8 <= 0xffff {
				offsets = append(offsets, uint16(next+4))
			}
		}
		off = next + 10 + rdlen
	}
	return offsets, true
}

// subtractCachedTTLs updates cached RR TTL fields directly by saved byte offsets in O(k).
func subtractCachedTTLs(msg []byte, offsets []uint16, subtract uint32) {
	if subtract == 0 {
		return
	}
	for _, off := range offsets {
		o := int(off)
		if o+4 > len(msg) {
			continue
		}
		ttl := binary.BigEndian.Uint32(msg[o : o+4])
		if ttl > subtract {
			ttl -= subtract
		} else {
			ttl = 1
		}
		binary.BigEndian.PutUint32(msg[o:o+4], ttl)
	}
}

// Question describes the primary question in a DNS query or response.
type Question struct {
	ID     uint16
	Flags  uint16
	Name   string
	QType  uint16
	QClass uint16
	EndOff int // byte offset right after the question section
}

// AnswerIP represents an extracted A or AAAA record with its TTL.
type AnswerIP struct {
	Addr netip.Addr
	TTL  uint32
}

// ParseQuestion parses the DNS header and first question without allocating
// unbounded structures or looping on cyclic RFC 1035 compression pointers.
func ParseQuestion(msg []byte) (Question, error) {
	if len(msg) < 12 {
		return Question{}, ErrMalformedDNS
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return Question{}, ErrMalformedDNS
	}
	name, off, err := decodeDNSNameLower(msg, 12)
	if err != nil || off+4 > len(msg) {
		return Question{}, ErrMalformedDNS
	}
	qtype := binary.BigEndian.Uint16(msg[off : off+2])
	qclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
	return Question{
		ID:     id,
		Flags:  flags,
		Name:   name,
		QType:  qtype,
		QClass: qclass,
		EndOff: off + 4,
	}, nil
}

// BuildQuery builds a standard recursive IN query for name and qtype.
func BuildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	var nameBuf [256]byte
	n, err := encodeDNSNameInto(nameBuf[:0], name)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 12+len(n)+4)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(out[4:6], 1)      // QDCOUNT=1
	copy(out[12:], n)
	off := 12 + len(n)
	binary.BigEndian.PutUint16(out[off:off+2], qtype)
	binary.BigEndian.PutUint16(out[off+2:off+4], ClassIN)
	return out, nil
}

// BuildSimpleReply constructs an empty DNS response (e.g. NXDOMAIN for blocked
// domains, or empty NOERROR when stripping AAAA on IPv6-disabled egresses).
func BuildSimpleReply(req []byte, rcode uint16) ([]byte, error) {
	if len(req) < 12 || binary.BigEndian.Uint16(req[4:6]) == 0 {
		return nil, ErrMalformedDNS
	}
	flags := binary.BigEndian.Uint16(req[2:4])
	off, err := skipDNSName(req, 12)
	if err != nil || off+4 > len(req) {
		return nil, ErrMalformedDNS
	}
	endOff := off + 4
	out := make([]byte, endOff)
	copy(out, req[:endOff])
	// QR=1, preserve OPCODE & RD, set RA=1, set RCODE.
	respFlags := uint16(0x8080) | (flags & 0x7900) | (rcode & 0x000f)
	binary.BigEndian.PutUint16(out[2:4], respFlags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT=1
	binary.BigEndian.PutUint16(out[6:8], 0) // ANCOUNT=0
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out, nil
}

// ExtractAnswerIPs walks the Answer section of a DNS response and extracts all
// valid IPv4 (A) and IPv6 (AAAA) records along with their TTLs.
func ExtractAnswerIPs(msg []byte) ([]AnswerIP, uint16, error) {
	if len(msg) < 12 {
		return nil, 0, ErrMalformedDNS
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	rcode := flags & 0x000f
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(msg, off)
		if err != nil || next+4 > len(msg) {
			return nil, rcode, ErrMalformedDNS
		}
		off = next + 4
	}

	var out []AnswerIP
	if anCount > 0 {
		out = make([]AnswerIP, 0, min(anCount, 8))
	}
	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(msg, off)
		if err != nil || next+10 > len(msg) {
			return out, rcode, ErrMalformedDNS
		}
		off = next
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return out, rcode, ErrMalformedDNS
		}
		rdata := msg[off : off+rdlen]
		off += rdlen
		if rclass != ClassIN {
			continue
		}
		switch rtype {
		case TypeA:
			if rdlen == 4 {
				out = append(out, AnswerIP{Addr: netip.AddrFrom4([4]byte(rdata)), TTL: ttl})
			}
		case TypeAAAA:
			if rdlen == 16 {
				out = append(out, AnswerIP{Addr: netip.AddrFrom16([16]byte(rdata)), TTL: ttl})
			}
		}
	}
	return out, rcode, nil
}

// decodeDNSNameLower decodes an RFC 1035 domain name into a stack buffer,
// lowercasing ASCII in-place so only a single string allocation occurs.
func decodeDNSNameLower(msg []byte, off int) (string, int, error) {
	var buf [256]byte
	n := 0
	jumped := false
	endOff := off
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, ErrMalformedDNS
		}
		l := msg[off]
		if l == 0 {
			if !jumped {
				endOff = off + 1
			}
			break
		}
		if (l & 0xc0) == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, ErrMalformedDNS
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if ptr < 12 || ptr >= off {
				return "", 0, ErrMalformedDNS
			}
			if !jumped {
				endOff = off + 2
				jumped = true
			}
			off = ptr
			jumps++
			if jumps > 16 {
				return "", 0, ErrMalformedDNS
			}
			continue
		}
		if (l & 0xc0) != 0 {
			return "", 0, ErrMalformedDNS
		}
		off++
		ll := int(l)
		if off+ll > len(msg) {
			return "", 0, ErrMalformedDNS
		}
		if n > 0 {
			if n >= 255 {
				return "", 0, ErrMalformedDNS
			}
			buf[n] = '.'
			n++
		}
		if n+ll > 255 {
			return "", 0, ErrMalformedDNS
		}
		for i := 0; i < ll; i++ {
			c := msg[off+i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[n+i] = c
		}
		n += ll
		off += ll
	}
	return string(buf[:n]), endOff, nil
}

func encodeDNSNameInto(dst []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return append(dst, 0), nil
	}
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			lblLen := i - start
			if lblLen == 0 || lblLen > 63 {
				return nil, ErrMalformedDNS
			}
			dst = append(dst, byte(lblLen))
			dst = append(dst, name[start:i]...)
			start = i + 1
		}
	}
	dst = append(dst, 0)
	if len(dst) > 255 {
		return nil, ErrMalformedDNS
	}
	return dst, nil
}
