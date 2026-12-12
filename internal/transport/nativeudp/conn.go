// SPDX-License-Identifier: GPL-3.0-or-later

package nativeudp

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// SocketConfig configures a physical WAN-bound or Gateway listening UDP socket.
type SocketConfig struct {
	Network      string // "udp4" or "udp6"
	LocalAddr    string
	Device       string // Linux SO_BINDTODEVICE
	Mark         uint32 // Linux SO_MARK for WAN policy routing table
	DontFragment bool   // Prevent outer IPv4/IPv6 fragmentation (DPLPMTUD)
	RecvBuffer   int
	SendBuffer   int
}

// Conn wraps a zero-allocation *net.UDPConn configured with Linux WAN options.
type Conn struct {
	udp *net.UDPConn
}

// Listen opens a UDP socket configured with Linux WAN binding/mark/DF options.
func Listen(ctx context.Context, cfg SocketConfig) (*Conn, error) {
	network := cfg.Network
	if network == "" {
		network = "udp4"
	}
	lc := net.ListenConfig{
		Control: applySocketOptions(cfg),
	}
	pc, err := lc.ListenPacket(ctx, network, cfg.LocalAddr)
	if err != nil {
		return nil, err
	}
	return &Conn{udp: pc.(*net.UDPConn)}, nil
}

func (c *Conn) LocalAddrPort() netip.AddrPort {
	if addr, ok := c.udp.LocalAddr().(*net.UDPAddr); ok {
		return addr.AddrPort()
	}
	return netip.AddrPort{}
}

func (c *Conn) Close() error {
	return c.udp.Close()
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.udp.SetReadDeadline(t)
}

// ReadFrom reads a single datagram into dst using zero-alloc ReadFromUDPAddrPort.
func (c *Conn) ReadFrom(dst []byte) (int, netip.AddrPort, error) {
	return c.udp.ReadFromUDPAddrPort(dst)
}

// BatchDatagram describes one UDP packet for batched transmission.
type BatchDatagram struct {
	Data []byte
	Addr netip.AddrPort
}

// BatchReadPacket holds one receive buffer and decoded source address for ReadBatch.
type BatchReadPacket struct {
	Buf  []byte
	N    int
	Addr netip.AddrPort
}

// WriteTo sends a single datagram to dstAddr using zero-alloc WriteToUDPAddrPort.
func (c *Conn) WriteTo(b []byte, dstAddr netip.AddrPort) (int, error) {
	return c.udp.WriteToUDPAddrPort(b, dstAddr)
}
