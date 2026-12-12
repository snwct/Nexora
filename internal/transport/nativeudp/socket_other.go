// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package nativeudp

import "syscall"

func applySocketOptions(cfg SocketConfig) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		return nil
	}
}
