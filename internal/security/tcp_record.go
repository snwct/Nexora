// SPDX-License-Identifier: GPL-3.0-or-later

package security

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	MaxTCPRecordPayload = 65400
	tcpRecordOverhead   = 2 + protocol.AuthTagSize // 2B masked length + 16B payload GCM tag
	tcpRetainCapMax     = 65536
)

var (
	ErrTCPRecordLimit = errors.New("security: tcp record limit exceeded")
	ErrTCPRecordAuth  = errors.New("security: tcp record authentication failed")
)

// RecordDirection provides encrypted framing over TCP for the bootstrap
// parameter exchange and explicit TCP degraded fallback carrier.
// Each record uses a 2-byte AES-masked length authenticated as AAD of a single
// AES-128-GCM payload cipher (half the AEAD work and 16B less overhead).
type RecordDirection struct {
	mu          sync.Mutex
	root        [32]byte
	direction   protocol.Direction
	epoch       uint32
	next        uint64
	recordCount uint64
	byteCount   uint64
	started     time.Time
	lengthBlock cipher.Block
	payloadAEAD cipher.AEAD
	sealed      []byte
}

func NewRecordDirection(sessionRoot [32]byte, dir protocol.Direction) *RecordDirection {
	d := &RecordDirection{root: sessionRoot, direction: dir}
	d.Install(0, [16]byte{})
	return d
}

func (d *RecordDirection) Install(epoch uint32, salt [16]byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var m [53]byte
	copy(m[0:32], d.root[:])
	m[32] = byte(d.direction)
	binary.BigEndian.PutUint32(m[33:37], epoch)
	copy(m[37:53], salt[:])
	lenSec := Derive(ctxTCPRecordLength, m[:])
	blk, err := aes.NewCipher(lenSec[:16])
	if err != nil {
		panic(err)
	}
	d.lengthBlock = blk
	d.payloadAEAD = NewAES128GCM(Derive(ctxTCPRecordPayload, m[:]))
	d.epoch = epoch
	d.recordCount = 0
	d.byteCount = 0
	d.started = time.Now()
}

func (d *RecordDirection) nonceLocked() (n [12]byte) {
	binary.BigEndian.PutUint32(n[0:4], d.epoch)
	binary.BigEndian.PutUint64(n[4:12], d.next)
	return
}

func (d *RecordDirection) lengthMaskLocked(nonce [12]byte) [2]byte {
	var in, out [16]byte
	copy(in[:12], nonce[:])
	d.lengthBlock.Encrypt(out[:], in[:])
	return [2]byte{out[0], out[1]}
}

func (d *RecordDirection) SealWrite(w io.Writer, plain []byte) error {
	if len(plain) == 0 || len(plain) > MaxTCPRecordPayload {
		return ErrTCPRecordLimit
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.next == math.MaxUint64 || d.recordCount >= MaxKeyPackets || uint64(len(plain)) > MaxKeyBytes-d.byteCount {
		return ErrTCPRecordLimit
	}
	if (d.recordCount&255) == 0 && time.Since(d.started) >= MaxKeyAge {
		return ErrTCPRecordLimit
	}
	nonce := d.nonceLocked()
	mask := d.lengthMaskLocked(nonce)
	var aad [6]byte
	binary.BigEndian.PutUint32(aad[0:4], d.epoch)
	aad[4] = byte(len(plain)>>8) ^ mask[0]
	aad[5] = byte(len(plain)) ^ mask[1]

	need := len(plain) + tcpRecordOverhead
	var buf []byte
	if cap(d.sealed) >= need {
		buf = d.sealed[:2]
	} else {
		buf = make([]byte, 2, max(need, 2048))
	}
	buf[0] = aad[4]
	buf[1] = aad[5]
	b := d.payloadAEAD.Seal(buf, nonce[:], plain, aad[:])
	if cap(b) <= tcpRetainCapMax {
		d.sealed = b
	} else {
		d.sealed = nil
	}
	d.next++
	d.recordCount++
	d.byteCount += uint64(len(plain))
	return writeAll(w, b)
}

// NeedsRekey reports whether this TCP record direction has passed 75% of its
// lifetime or byte budget so callers can proactively refresh the connection.
func (d *RecordDirection) NeedsRekey(now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.Sub(d.started) >= (MaxKeyAge*3)/4 {
		return true
	}
	if d.byteCount >= (MaxKeyBytes*3)/4 || d.recordCount >= (MaxKeyPackets*3)/4 {
		return true
	}
	return false
}

func (d *RecordDirection) ReadOpen(r io.Reader) ([]byte, error) {
	return d.ReadOpenInto(r, nil)
}

// ReadOpenInto decrypts the next TCP record into dst (reusing its backing array
// when large enough) for zero-allocation steady-state reception.
func (d *RecordDirection) ReadOpenInto(r io.Reader, dst []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var aad [6]byte
	binary.BigEndian.PutUint32(aad[0:4], d.epoch)
	if _, err := io.ReadFull(r, aad[4:6]); err != nil {
		return nil, err
	}
	nonce := d.nonceLocked()
	mask := d.lengthMaskLocked(nonce)
	n := int(aad[4]^mask[0])<<8 | int(aad[5]^mask[1])
	if n == 0 || n > MaxTCPRecordPayload || d.next == math.MaxUint64 || d.recordCount >= MaxKeyPackets || uint64(n) > MaxKeyBytes-d.byteCount {
		return nil, ErrTCPRecordLimit
	}
	if (d.recordCount&255) == 0 && time.Since(d.started) >= MaxKeyAge {
		return nil, ErrTCPRecordLimit
	}
	need := n + protocol.AuthTagSize
	var cipherBuf []byte
	if cap(dst) >= need {
		cipherBuf = dst[:need]
	} else {
		cipherBuf = make([]byte, need)
	}
	if _, err := io.ReadFull(r, cipherBuf); err != nil {
		return nil, err
	}
	plain, err := d.payloadAEAD.Open(cipherBuf[:0], nonce[:], cipherBuf, aad[:])
	if err != nil {
		return nil, ErrTCPRecordAuth
	}
	d.next++
	d.recordCount++
	d.byteCount += uint64(len(plain))
	return plain, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
