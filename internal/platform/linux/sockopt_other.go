//go:build !linux

// SPDX-License-Identifier: GPL-3.0-or-later

package linux

import "syscall"

// DialControlWithMark is a no-op on non-Linux hosts.
func DialControlWithMark(mark uint32) func(network, address string, c syscall.RawConn) error {
	return nil
}
