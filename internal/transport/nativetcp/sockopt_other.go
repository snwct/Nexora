// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package nativetcp

import (
	"net"
	"syscall"
	"time"
)

func applyDialSocketOptions(_ DialConfig) func(network, address string, c syscall.RawConn) error {
	return nil
}

func tuneAcceptedConn(conn net.Conn, _, _, _ int, _ time.Duration) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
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

func queryKernelTCPStats(_ net.Conn) kernelTCPStats {
	return kernelTCPStats{}
}
