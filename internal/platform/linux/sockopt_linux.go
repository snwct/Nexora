//go:build linux

// SPDX-License-Identifier: GPL-3.0-or-later

package linux

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// DialControlWithMark sets SO_MARK on an outbound socket before connect().
func DialControlWithMark(mark uint32) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(network, address string, c syscall.RawConn) error {
		var setErr error
		if err := c.Control(func(fd uintptr) {
			setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return setErr
	}
}
