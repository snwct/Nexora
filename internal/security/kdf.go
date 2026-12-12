// SPDX-License-Identifier: GPL-3.0-or-later

package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	ctxClientHelloKey   = "Nexora v2 client hello key"
	ctxServerHelloKey   = "Nexora v2 server hello key"
	ctxSessionRoot      = "Nexora v2 session root"
	ctxTCPRecordLength  = "Nexora v2 tcp record length"
	ctxTCPRecordPayload = "Nexora v2 tcp record payload"
	ctxPathKey          = "Nexora v2 path key"
	ctxPathToken        = "Nexora v2 path token"
	ctxKeyEpochNext     = "Nexora v2 key epoch next"
)

// Derive performs domain-separated SHA-256 key derivation with length-prefixed context.
func Derive(context string, material []byte) [32]byte {
	h := sha256.New()
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(context)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(context))
	_, _ = h.Write(material)
	var secret [32]byte
	h.Sum(secret[:0])
	return secret
}

// NewAES128GCM constructs an AES-128-GCM AEAD from the first 16 bytes of secret.
func NewAES128GCM(secret [32]byte) cipher.AEAD {
	block, err := aes.NewCipher(secret[:16])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

func helloMaterial(c Credential, clientSalt []byte, ver uint16) []byte {
	m := make([]byte, 0, 74)
	m = append(m, c.PSK[:]...)
	m = append(m, c.EdgeID[:]...)
	m = append(m, c.GatewayID[:]...)
	m = append(m, c.Handle[:]...)
	m = append(m, clientSalt[:16]...)
	m = binary.BigEndian.AppendUint16(m, ver)
	return m
}

// DeriveSessionRoot binds credentials, session identity, epoch, ephemeral X25519
// shared secret, salts, and full handshake transcript into the 32-byte session root.
func DeriveSessionRoot(
	helloMat []byte,
	sessionID [16]byte,
	sessionEpoch uint32,
	dhSecret []byte,
	serverSalt []byte,
	clientHello []byte,
	serverHello []byte,
) [32]byte {
	th := sha256.New()
	_, _ = th.Write(clientHello)
	_, _ = th.Write(serverHello)
	var transcript [32]byte
	th.Sum(transcript[:0])

	m := make([]byte, 0, len(helloMat)+16+4+len(dhSecret)+len(serverSalt)+len(transcript))
	m = append(m, helloMat...)
	m = append(m, sessionID[:]...)
	m = binary.BigEndian.AppendUint32(m, sessionEpoch)
	m = append(m, dhSecret...)
	m = append(m, serverSalt...)
	m = append(m, transcript[:]...)
	return Derive(ctxSessionRoot, m)
}

// DeriveNextEpochSecret steps a session root secret forward during KEY_UPDATE.
func DeriveNextEpochSecret(prev [32]byte, newKeyEpoch uint32, salt [16]byte) [32]byte {
	var m [52]byte
	copy(m[0:32], prev[:])
	binary.BigEndian.PutUint32(m[32:36], newKeyEpoch)
	copy(m[36:52], salt[:])
	return Derive(ctxKeyEpochNext, m[:])
}

// DerivePathKey derives the directional AES-128-GCM secret for one Path instance
// and KeyEpoch.
func DerivePathKey(
	epochSecret [32]byte,
	sessionID [16]byte,
	sessionEpoch uint32,
	pathID uint32,
	pathEpoch uint32,
	dir protocol.Direction,
	keyEpoch uint32,
) [32]byte {
	var m [65]byte
	copy(m[0:32], epochSecret[:])
	copy(m[32:48], sessionID[:])
	binary.BigEndian.PutUint32(m[48:52], sessionEpoch)
	binary.BigEndian.PutUint32(m[52:56], pathID)
	binary.BigEndian.PutUint32(m[56:60], pathEpoch)
	m[60] = byte(dir)
	binary.BigEndian.PutUint32(m[61:65], keyEpoch)
	return Derive(ctxPathKey, m[:])
}

// DerivePathJoinToken computes the 16-byte authentication token authorizing a
// new Path instance to join an existing Session without re-running TCP bootstrap.
func DerivePathJoinToken(sessionRoot [32]byte, sessionID [16]byte, sessionEpoch, pathID, pathEpoch uint32) [16]byte {
	var m [60]byte
	copy(m[0:32], sessionRoot[:])
	copy(m[32:48], sessionID[:])
	binary.BigEndian.PutUint32(m[48:52], sessionEpoch)
	binary.BigEndian.PutUint32(m[52:56], pathID)
	binary.BigEndian.PutUint32(m[56:60], pathEpoch)
	d := Derive(ctxPathToken, m[:])
	return [16]byte(d[:16])
}

// VerifyPathJoinToken validates a PATH_JOIN token in constant time.
func VerifyPathJoinToken(sessionRoot [32]byte, sessionID [16]byte, sessionEpoch, pathID, pathEpoch uint32, got [16]byte) bool {
	want := DerivePathJoinToken(sessionRoot, sessionID, sessionEpoch, pathID, pathEpoch)
	return subtle.ConstantTimeCompare(want[:], got[:]) == 1
}
