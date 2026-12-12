//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package sni

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	soOriginalDst     = 80 // SO_ORIGINAL_DST (IPv4)
	ip6tSoOriginalDst = 80 // IP6T_SO_ORIGINAL_DST (IPv6)
)

// getOriginalDst retrieves the pre-REDIRECT destination address of an accepted
// TCP connection using Linux conntrack SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST.
func getOriginalDst(conn *net.TCPConn) (netip.AddrPort, error) {
	rc, err := conn.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var out netip.AddrPort
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		var sa4 unix.RawSockaddrInet4
		sa4Len := uint32(unsafe.Sizeof(sa4))
		_, _, e1 := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			uintptr(unix.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&sa4)),
			uintptr(unsafe.Pointer(&sa4Len)),
			0,
		)
		if e1 == 0 && sa4.Family == unix.AF_INET {
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa4.Port))[:])
			out = netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), port)
			return
		}

		var sa6 unix.RawSockaddrInet6
		sa6Len := uint32(unsafe.Sizeof(sa6))
		_, _, e2 := unix.Syscall6(
			unix.SYS_GETSOCKOPT,
			fd,
			uintptr(unix.SOL_IPV6),
			uintptr(ip6tSoOriginalDst),
			uintptr(unsafe.Pointer(&sa6)),
			uintptr(unsafe.Pointer(&sa6Len)),
			0,
		)
		if e2 == 0 && sa6.Family == unix.AF_INET6 {
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa6.Port))[:])
			addr := netip.AddrFrom16(sa6.Addr).Unmap()
			out = netip.AddrPortFrom(addr, port)
			return
		}
		sockErr = errors.New("sni: unable to query SO_ORIGINAL_DST")
	}); err != nil {
		return netip.AddrPort{}, err
	}
	return out, sockErr
}
