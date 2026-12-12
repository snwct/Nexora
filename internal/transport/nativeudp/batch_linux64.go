// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux && (amd64 || arm64 || riscv64)

package nativeudp

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

const maxBatchMmsg = 64

type mmsghdr64 struct {
	Hdr unix.Msghdr
	Len uint32
	_   [4]byte
}

func fillSockaddr(addr netip.AddrPort, sa4 *unix.RawSockaddrInet4, sa6 *unix.RawSockaddrInet6) (unsafe.Pointer, uint32, bool) {
	if !addr.IsValid() {
		return nil, 0, false
	}
	ip := addr.Addr()
	var portBE [2]byte
	binary.BigEndian.PutUint16(portBE[:], addr.Port())
	port := *(*uint16)(unsafe.Pointer(&portBE[0]))
	if ip.Is4() {
		*sa4 = unix.RawSockaddrInet4{
			Family: unix.AF_INET,
			Port:   port,
			Addr:   ip.As4(),
		}
		return unsafe.Pointer(sa4), unix.SizeofSockaddrInet4, true
	}
	*sa6 = unix.RawSockaddrInet6{
		Family: unix.AF_INET6,
		Port:   port,
		Addr:   ip.As16(),
	}
	return unsafe.Pointer(sa6), unix.SizeofSockaddrInet6, true
}

// WriteBatch transmits multiple UDP datagrams in a single Linux sendmmsg(2)
// syscall (zero heap allocations), falling back to WriteTo for single items.
func (c *Conn) WriteBatch(dgrams []BatchDatagram) int {
	n := len(dgrams)
	if n == 0 {
		return 0
	}
	if n == 1 {
		if _, err := c.udp.WriteToUDPAddrPort(dgrams[0].Data, dgrams[0].Addr); err == nil {
			return 1
		}
		return 0
	}
	rc, err := c.udp.SyscallConn()
	if err != nil {
		return c.writeBatchFallback(dgrams)
	}
	sentTotal := 0
	var msgs [maxBatchMmsg]mmsghdr64
	var iovs [maxBatchMmsg]unix.Iovec
	var sa4s [maxBatchMmsg]unix.RawSockaddrInet4
	var sa6s [maxBatchMmsg]unix.RawSockaddrInet6

	for off := 0; off < n; {
		chunk := n - off
		if chunk > maxBatchMmsg {
			chunk = maxBatchMmsg
		}
		cnt := 0
		for i := 0; i < chunk; i++ {
			dg := &dgrams[off+i]
			if len(dg.Data) == 0 {
				continue
			}
			saPtr, saLen, ok := fillSockaddr(dg.Addr, &sa4s[cnt], &sa6s[cnt])
			if !ok {
				continue
			}
			iovs[cnt].Base = &dg.Data[0]
			iovs[cnt].SetLen(len(dg.Data))
			msgs[cnt].Hdr = unix.Msghdr{
				Name:    (*byte)(saPtr),
				Namelen: saLen,
				Iov:     &iovs[cnt],
				Iovlen:  1,
			}
			msgs[cnt].Len = 0
			cnt++
		}
		off += chunk
		if cnt == 0 {
			continue
		}
		var sent int
		var sysErr unix.Errno
		ctrlErr := rc.Write(func(fd uintptr) bool {
			r1, _, errno := unix.Syscall6(
				unix.SYS_SENDMMSG,
				fd,
				uintptr(unsafe.Pointer(&msgs[0])),
				uintptr(cnt),
				uintptr(unix.MSG_DONTWAIT),
				0,
				0,
			)
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			sysErr = errno
			if errno == 0 {
				sent = int(r1)
			}
			return true
		})
		if ctrlErr != nil || sysErr != 0 {
			sentTotal += c.writeBatchFallback(dgrams[off-chunk : off])
			continue
		}
		sentTotal += sent
	}
	return sentTotal
}

func parseSockaddr(raw *unix.RawSockaddrAny, namelen uint32) netip.AddrPort {
	if namelen < 2 {
		return netip.AddrPort{}
	}
	switch raw.Addr.Family {
	case unix.AF_INET:
		if namelen < unix.SizeofSockaddrInet4 {
			return netip.AddrPort{}
		}
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(raw))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port)
	case unix.AF_INET6:
		if namelen < unix.SizeofSockaddrInet6 {
			return netip.AddrPort{}
		}
		sa := (*unix.RawSockaddrInet6)(unsafe.Pointer(raw))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr).Unmap(), port)
	default:
		return netip.AddrPort{}
	}
}

// ReadBatch receives up to len(pkts) UDP datagrams in a single Linux recvmmsg(2)
// syscall integrated with Go's netpoller (zero extra latency on single packets,
// up to 32-64x fewer syscalls under bulk load).
func (c *Conn) ReadBatch(pkts []BatchReadPacket) (int, error) {
	n := len(pkts)
	if n == 0 {
		return 0, nil
	}
	if n == 1 {
		sz, addr, err := c.udp.ReadFromUDPAddrPort(pkts[0].Buf)
		if err != nil {
			return 0, err
		}
		pkts[0].N = sz
		pkts[0].Addr = addr
		return 1, nil
	}
	rc, err := c.udp.SyscallConn()
	if err != nil {
		sz, addr, rerr := c.udp.ReadFromUDPAddrPort(pkts[0].Buf)
		if rerr != nil {
			return 0, rerr
		}
		pkts[0].N = sz
		pkts[0].Addr = addr
		return 1, nil
	}
	if n > maxBatchMmsg {
		n = maxBatchMmsg
	}
	var msgs [maxBatchMmsg]mmsghdr64
	var iovs [maxBatchMmsg]unix.Iovec
	var addrs [maxBatchMmsg]unix.RawSockaddrAny
	for i := 0; i < n; i++ {
		if len(pkts[i].Buf) == 0 {
			n = i
			break
		}
		iovs[i].Base = &pkts[i].Buf[0]
		iovs[i].SetLen(len(pkts[i].Buf))
		msgs[i].Hdr = unix.Msghdr{
			Name:    (*byte)(unsafe.Pointer(&addrs[i])),
			Namelen: unix.SizeofSockaddrAny,
			Iov:     &iovs[i],
			Iovlen:  1,
		}
		msgs[i].Len = 0
	}
	if n == 0 {
		return 0, nil
	}
	var recvd int
	var sysErr unix.Errno
	ctrlErr := rc.Read(func(fd uintptr) bool {
		r1, _, errno := unix.Syscall6(
			unix.SYS_RECVMMSG,
			fd,
			uintptr(unsafe.Pointer(&msgs[0])),
			uintptr(n),
			uintptr(unix.MSG_DONTWAIT),
			0,
			0,
		)
		if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
			return false
		}
		sysErr = errno
		if errno == 0 {
			recvd = int(r1)
		}
		return true
	})
	if ctrlErr != nil {
		return 0, ctrlErr
	}
	if sysErr != 0 {
		return 0, sysErr
	}
	for i := 0; i < recvd; i++ {
		pkts[i].N = int(msgs[i].Len)
		pkts[i].Addr = parseSockaddr(&addrs[i], msgs[i].Hdr.Namelen)
	}
	return recvd, nil
}

func (c *Conn) writeBatchFallback(dgrams []BatchDatagram) int {
	sent := 0
	for i := range dgrams {
		if _, err := c.udp.WriteToUDPAddrPort(dgrams[i].Data, dgrams[i].Addr); err == nil {
			sent++
		}
	}
	return sent
}
