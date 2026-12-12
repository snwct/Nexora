// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package nativeudp

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

func applySocketOptions(cfg SocketConfig) func(network, address string, c syscall.RawConn) error {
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
			if cfg.DontFragment {
				if network == "udp6" {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
				} else {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
				}
			}
			if cfg.RecvBuffer > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, cfg.RecvBuffer)
			}
			if cfg.SendBuffer > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, cfg.SendBuffer)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}
