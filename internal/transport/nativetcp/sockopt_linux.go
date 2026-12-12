// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package nativetcp

import (
	"fmt"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func applyDialSocketOptions(cfg DialConfig) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			if cfg.Mark != 0 {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(cfg.Mark)); e != nil {
					sockErr = fmt.Errorf("setsockopt SO_MARK=%d: %w", cfg.Mark, e)
					return
				}
			}
			if cfg.Device != "" {
				if e := unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, cfg.Device); e != nil {
					sockErr = fmt.Errorf("setsockopt SO_BINDTODEVICE=%s: %w", cfg.Device, e)
					return
				}
			}
			tuneTCPSocketFD(int(fd), cfg.SendBuffer, cfg.RecvBuffer, cfg.NotSentLowat, cfg.UserTimeout)
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}

func tuneAcceptedConn(conn net.Conn, sendBuf, recvBuf, notSentLowat int, userTimeout time.Duration) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		tuneTCPSocketFD(int(fd), sendBuf, recvBuf, notSentLowat, userTimeout)
	})
}

func tuneTCPSocketFD(fd int, sendBuf, recvBuf, notSentLowat int, userTimeout time.Duration) {
	// Use CUBIC on persistent outer tunnel TCP sockets to avoid Linux BBRv1's
	// app_limited low-bandwidth trap after idle periods on multi-WAN Wi-Fi/5G links.
	_ = unix.SetsockoptString(fd, unix.IPPROTO_TCP, unix.TCP_CONGESTION, "cubic")
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NODELAY, 1)
	if notSentLowat <= 0 {
		notSentLowat = defaultNotSentLowat
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, notSentLowat)
	if userTimeout <= 0 {
		userTimeout = defaultUserTimeout
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(userTimeout.Milliseconds()))
	if recvBuf > 0 {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, recvBuf)
	}
	if sendBuf > 0 {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, sendBuf)
	}
}

type kernelTCPStats struct {
	valid           bool
	srtt            time.Duration
	rttVar          time.Duration
	minRTT          time.Duration
	deliveryRateBps float64
	pacingRateBps   float64
	cwndBytes       int
	unackedBytes    int
	outqBytes       int
	totalRetrans    uint32
	segsOut         uint32
}

func queryKernelTCPStats(conn net.Conn) kernelTCPStats {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return kernelTCPStats{}
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return kernelTCPStats{}
	}
	var st kernelTCPStats
	_ = rc.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil || info == nil {
			return
		}
		st.valid = true
		if info.Rtt > 0 {
			st.srtt = time.Duration(info.Rtt) * time.Microsecond
		}
		if info.Rttvar > 0 {
			st.rttVar = time.Duration(info.Rttvar) * time.Microsecond
		}
		if info.Min_rtt > 0 {
			st.minRTT = time.Duration(info.Min_rtt) * time.Microsecond
		}
		if info.Delivery_rate > 0 {
			st.deliveryRateBps = float64(info.Delivery_rate) * 8.0
		}
		// Kernel sets Pacing_rate to ^uint64(0) when unset/unlimited; ignore sentinel.
		if info.Pacing_rate > 0 && info.Pacing_rate < (1<<50) {
			st.pacingRateBps = float64(info.Pacing_rate) * 8.0
		}
		mss := int(info.Snd_mss)
		if mss <= 0 {
			mss = 1400
		}
		st.cwndBytes = int(info.Snd_cwnd) * mss
		st.unackedBytes = int(info.Unacked) * mss
		st.totalRetrans = info.Total_retrans
		st.segsOut = info.Segs_out
		if outq, err := unix.IoctlGetInt(int(fd), unix.TIOCOUTQ); err == nil && outq >= 0 {
			st.outqBytes = outq
		}
	})
	return st
}
