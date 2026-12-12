//go:build !linux

// SPDX-License-Identifier: GPL-3.0-or-later

package sni

import (
	"errors"
	"net"
	"net/netip"
)

func getOriginalDst(conn *net.TCPConn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("sni: transparent REDIRECT original dst requires Linux")
}
