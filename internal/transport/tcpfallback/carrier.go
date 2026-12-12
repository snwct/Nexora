// SPDX-License-Identifier: GPL-3.0-or-later

package tcpfallback

import (
	"bufio"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
)

const sendWriteTimeout = 2 * time.Second

var (
	ErrCarrierClosed = errors.New("tcpfallback: degraded carrier is closed")
	ErrCarrierDrain  = errors.New("tcpfallback: degraded carrier is draining")
)

// Carrier implements the explicit degraded TCP carrier (§17.2).
// TCP handles underlying reliability and congestion control; Nexora disables
// protocol-layer data ARQ on this carrier while retaining admission budgets.
type Carrier struct {
	conn     net.Conn
	reader   *bufio.Reader
	sender   *security.RecordDirection
	receiver *security.RecordDirection

	draining atomic.Bool
	closed   atomic.Bool
	txBytes  atomic.Uint64
	rxBytes  atomic.Uint64
	writeMu  sync.Mutex
	readMu   sync.Mutex
}

func NewCarrier(conn net.Conn, br *bufio.Reader, sender, receiver *security.RecordDirection) *Carrier {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
		_ = tc.SetNoDelay(true)
	}
	if br == nil {
		br = bufio.NewReaderSize(conn, 32*1024)
	}
	return &Carrier{
		conn:     conn,
		reader:   br,
		sender:   sender,
		receiver: receiver,
	}
}

func (c *Carrier) Type() protocol.CarrierType {
	return protocol.CarrierTCPDegraded
}

func (c *Carrier) StartDrain() {
	c.draining.Store(true)
}

func (c *Carrier) IsDraining() bool {
	return c.draining.Load()
}

func (c *Carrier) SendFrames(payload []byte) error {
	if c.closed.Load() {
		return ErrCarrierClosed
	}
	if c.draining.Load() {
		return ErrCarrierDrain
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(sendWriteTimeout))
	if err := c.sender.SealWrite(c.conn, payload); err != nil {
		return err
	}
	_ = c.conn.SetWriteDeadline(time.Time{})
	c.txBytes.Add(uint64(len(payload)))
	return nil
}

func (c *Carrier) RecvFrames() ([]byte, error) {
	if c.closed.Load() {
		return nil, ErrCarrierClosed
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	plain, err := c.receiver.ReadOpen(c.reader)
	if err != nil {
		return nil, err
	}
	c.rxBytes.Add(uint64(len(plain)))
	return plain, nil
}

func (c *Carrier) Stats() (txBytes, rxBytes uint64) {
	return c.txBytes.Load(), c.rxBytes.Load()
}

func (c *Carrier) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.conn.Close()
}
