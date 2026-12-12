// SPDX-License-Identifier: GPL-3.0-or-later

package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

const (
	ctxPeerTag = "Nexora v1 peer tag"
)

var (
	ErrInvalidCredential = errors.New("security: invalid credential encoding")
	ErrUnauthorized      = errors.New("security: unauthorized peer or egress")
)

// Credential defines a provisioned Edge <-> Gateway trust relationship.
// KeyRef is a non-secret identifier suitable for logs and telemetry.
type Credential struct {
	KeyRef              string
	EdgeID              [16]byte
	GatewayID           [16]byte
	Handle              [8]byte
	PSK                 [16]byte
	NetworkDomain       uint32
	AllowedEgresses     []uint32
	AllowedPrefixes     []netip.Prefix
	AllowedTags         []string
	DefaultTags         []string
	RequireFlowContext  bool
	AllowedRelayTargets []string
	AllowRemoteMgmt     bool
}

// PeerMatcher resolves a ClientHello (ClientSalt, PeerTag) without exposing
// plaintext peer handles on the wire.
type PeerMatcher func(salt, tag []byte) (Credential, bool)

// PeerTag computes the 8-byte stealth tag bound to the Nexora v1 domain.
func PeerTag(c Credential, clientSalt []byte) [8]byte {
	var m [40]byte
	copy(m[0:16], c.PSK[:])
	copy(m[16:24], c.Handle[:])
	copy(m[24:40], clientSalt[:16])
	d := Derive(ctxPeerTag, m[:])
	return [8]byte(d[:8])
}

// MatchCredential performs constant-time peer tag verification.
func MatchCredential(c Credential, salt, tag []byte) bool {
	if len(salt) != 16 || len(tag) != 8 {
		return false
	}
	expected := PeerTag(c, salt)
	return subtle.ConstantTimeCompare(expected[:], tag) == 1
}

// NewPeerMatcher returns a matcher scanning all configured credentials in
// constant-time per entry without early side-channel exit on tag bytes.
func NewPeerMatcher(creds []Credential) PeerMatcher {
	list := slices.Clone(creds)
	return func(salt, tag []byte) (Credential, bool) {
		var matched Credential
		found := false
		for _, c := range list {
			if MatchCredential(c, salt, tag) && !found {
				matched = c
				found = true
			}
		}
		return matched, found
	}
}

// AllowsEgress checks whether this credential authorizes the requested EgressID.
func (c Credential) AllowsEgress(egressID uint32) bool {
	if len(c.AllowedEgresses) == 0 {
		return false
	}
	return slices.Contains(c.AllowedEgresses, egressID)
}

// AllowsSourcePrefix validates that addr belongs to an authorized LAN source prefix.
func (c Credential) AllowsSourcePrefix(addr netip.Addr) bool {
	if !addr.IsValid() || len(c.AllowedPrefixes) == 0 {
		return false
	}
	for _, p := range c.AllowedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// FilterClientTags intersects client-claimed tags with this authenticated Edge's
// server-side AllowedTags whitelist and appends any server-assigned DefaultTags.
// Client-claimed tags are never trusted unless authorized by AllowedTags (or "*").
func (c Credential) FilterClientTags(claimed []string) []string {
	allowAll := slices.Contains(c.AllowedTags, "*")
	seen := make(map[string]struct{}, len(claimed)+len(c.DefaultTags))
	var out []string
	for _, t := range claimed {
		if t == "" {
			continue
		}
		if !allowAll && !slices.Contains(c.AllowedTags, t) {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	for _, t := range c.DefaultTags {
		if t == "" {
			continue
		}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

// AllowsRelayTarget checks whether this authenticated Edge is permitted to use
// a given named relay target on this node. Empty AllowedRelayTargets allows all
// targets defined on the node; non-empty restricts strictly to listed names (or "*").
func (c Credential) AllowsRelayTarget(target string) bool {
	if len(c.AllowedRelayTargets) == 0 {
		return true
	}
	return slices.Contains(c.AllowedRelayTargets, "*") || slices.Contains(c.AllowedRelayTargets, target)
}

// GenerateCredential creates a random credential set for provisioning.
func GenerateCredential(keyRef string, domain uint32, egresses []uint32, prefixes []netip.Prefix) (Credential, error) {
	var c Credential
	c.KeyRef = keyRef
	c.NetworkDomain = domain
	c.AllowedEgresses = slices.Clone(egresses)
	c.AllowedPrefixes = slices.Clone(prefixes)
	for _, dst := range [][]byte{c.EdgeID[:], c.GatewayID[:], c.Handle[:], c.PSK[:]} {
		if _, err := rand.Read(dst); err != nil {
			return Credential{}, err
		}
	}
	return c, nil
}

// ParseHexFixed decodes a hex string into dst of exact byte length.
func ParseHexFixed(s string, dst []byte) error {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != len(dst) {
		return fmt.Errorf("%w: expected %d bytes", ErrInvalidCredential, len(dst))
	}
	copy(dst, raw)
	return nil
}
