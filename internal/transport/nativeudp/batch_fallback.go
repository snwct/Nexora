// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !(linux && (amd64 || arm64 || riscv64))

package nativeudp

// WriteBatch sends each datagram sequentially on platforms without 64-bit Linux sendmmsg.
func (c *Conn) WriteBatch(dgrams []BatchDatagram) int {
	sent := 0
	for i := range dgrams {
		if _, err := c.udp.WriteToUDPAddrPort(dgrams[i].Data, dgrams[i].Addr); err == nil {
			sent++
		}
	}
	return sent
}

// ReadBatch reads one datagram on platforms without 64-bit Linux recvmmsg.
func (c *Conn) ReadBatch(pkts []BatchReadPacket) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	n, addr, err := c.udp.ReadFromUDPAddrPort(pkts[0].Buf)
	if err != nil {
		return 0, err
	}
	pkts[0].N = n
	pkts[0].Addr = addr
	return 1, nil
}
