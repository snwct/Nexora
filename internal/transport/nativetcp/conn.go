// SPDX-License-Identifier: GPL-3.0-or-later

package nativetcp

import (
	"bufio"
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/security"
)

const (
	defaultSendBuffer     = 1024 * 1024 // 1 MiB socket buffer (capped dynamically via NOTSENT_LOWAT + backpressure)
	defaultRecvBuffer     = 2 * 1024 * 1024
	defaultNotSentLowat   = 64 * 1024 // 64 KiB kernel unsent low-watermark (feeds CUBIC smoothly without multi-MB bloat)
	defaultUserTimeout    = 5 * time.Second
	defaultKeepAlive      = 15 * time.Second
	defaultWriteTimeout   = 4 * time.Second
	coalesceMaxBytes      = 48 * 1024 // safely below security.MaxTCPRecordPayload (65400)
	maxUserspaceQueue     = 192 * 1024
	minEffectiveQueue     = 128 * 1024
	maxEffectiveQueue     = 512 * 1024
	startupRateFloorBps   = 80_000_000 // 80 Mbps initial floor so multi-WAN ramps both paths evenly
	idleProbeRateFloorBps = 40_000_000 // 40 Mbps floor when a path is idle so EAT never starves a quiet WAN
	metricsCacheTTL       = 15 * time.Millisecond
)

var (
	ErrConnClosed = errors.New("nativetcp: path connection closed")
)

// DialConfig configures a per-WAN Native TCP data connection bound via
// SO_MARK and SO_BINDTODEVICE on Linux.
type DialConfig struct {
	Network      string // "tcp4", "tcp6", or "tcp"
	LocalAddr    string // optional local IP bind
	RemoteAddr   string
	Device       string
	Mark         uint32
	SendBuffer   int
	RecvBuffer   int
	NotSentLowat int
	UserTimeout  time.Duration
	Timeout      time.Duration
}

// Dial opens a tuned, per-WAN bound TCP connection to the Gateway.
func Dial(ctx context.Context, cfg DialConfig) (net.Conn, error) {
	netw := cfg.Network
	if netw == "" {
		netw = "tcp"
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	if cfg.SendBuffer <= 0 {
		cfg.SendBuffer = defaultSendBuffer
	}
	if cfg.RecvBuffer <= 0 {
		cfg.RecvBuffer = defaultRecvBuffer
	}
	if cfg.NotSentLowat <= 0 {
		cfg.NotSentLowat = defaultNotSentLowat
	}
	if cfg.UserTimeout <= 0 {
		cfg.UserTimeout = defaultUserTimeout
	}

	var localAddr net.Addr
	if cfg.LocalAddr != "" {
		if ip := net.ParseIP(cfg.LocalAddr); ip != nil {
			localAddr = &net.TCPAddr{IP: ip, Port: 0}
		}
	}

	d := net.Dialer{
		Timeout:   timeout,
		LocalAddr: localAddr,
		KeepAlive: defaultKeepAlive,
		Control:   applyDialSocketOptions(cfg),
	}
	conn, err := d.DialContext(ctx, netw, cfg.RemoteAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(defaultKeepAlive)
	}
	return conn, nil
}

// PathMetrics is a zero-allocation snapshot of a Native TCP path's live kernel
// and queue telemetry consumed by the EAT PathSelector and telemetry API.
type PathMetrics struct {
	SRTT            time.Duration
	RTTVar          time.Duration
	MinRTT          time.Duration
	OneWayDelay     time.Duration
	DeliveryRateBps float64
	PacingRateBps   float64
	LossRate        float64
	CwndBytes       int
	InFlightBytes   int
	CanSend         bool
}

type queuedFrame struct {
	data    []byte
	release func()
}

// PathConn manages one high-throughput Native TCP data tunnel for a single WAN.
// Writes are coalesced asynchronously (up to 48 KiB per encrypted TCP record) so
// the daemon main loop never blocks on socket I/O while kernel BBR + TCP_INFO
// + SIOCOUTQ provide exact per-path pacing, RTT, and backpressure to EAT.
type PathConn struct {
	conn     net.Conn
	reader   *bufio.Reader
	sender   *security.RecordDirection
	receiver *security.RecordDirection

	onTxDrained func()
	onError     func(error)

	closed atomic.Bool
	done   chan struct{}

	txMu          sync.Mutex
	txQueue       []queuedFrame
	txHead        int
	txQueuedBytes atomic.Int64
	txWake        chan struct{}

	readMu  sync.Mutex
	readBuf []byte

	// Cached kernel TCP_INFO + app-level fallback RTT/loss stats.
	statMu           sync.Mutex
	lastSampleNs     atomic.Int64
	cached           PathMetrics
	prevRetrans      uint32
	prevSegsOut      uint32
	lossEWMA         float64
	appSRTT          time.Duration
	appMinRTT        time.Duration
	appRTTVar        time.Duration
	txBytes          atomic.Uint64
	rxBytes          atomic.Uint64
	createdAt        time.Time
}

// NewPathConn wraps an authenticated TCP connection and starts its coalescing
// writer goroutine. Call Close() when tearing down the path.
func NewPathConn(
	conn net.Conn,
	br *bufio.Reader,
	sender *security.RecordDirection,
	receiver *security.RecordDirection,
	onTxDrained func(),
	onError func(error),
) *PathConn {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(defaultKeepAlive)
	}
	tuneAcceptedConn(conn, defaultSendBuffer, defaultRecvBuffer, defaultNotSentLowat, defaultUserTimeout)
	if br == nil {
		br = bufio.NewReaderSize(conn, 64*1024)
	}
	pc := &PathConn{
		conn:        conn,
		reader:      br,
		sender:      sender,
		receiver:    receiver,
		onTxDrained: onTxDrained,
		onError:     onError,
		done:        make(chan struct{}),
		txQueue:     make([]queuedFrame, 0, 64),
		txWake:      make(chan struct{}, 1),
		readBuf:     make([]byte, 0, 65536),
		createdAt:   time.Now(),
		cached: PathMetrics{
			SRTT:            20 * time.Millisecond,
			RTTVar:          5 * time.Millisecond,
			MinRTT:          20 * time.Millisecond,
			OneWayDelay:     10 * time.Millisecond,
			DeliveryRateBps: startupRateFloorBps,
			PacingRateBps:   startupRateFloorBps,
			CwndBytes:       minEffectiveQueue,
			CanSend:         true,
		},
	}
	go pc.writeLoop()
	return pc
}

func (c *PathConn) LocalAddrPort() netip.AddrPort {
	if ta, ok := c.conn.LocalAddr().(*net.TCPAddr); ok {
		if addr, ok := netip.AddrFromSlice(ta.IP); ok {
			return netip.AddrPortFrom(addr.Unmap(), uint16(ta.Port))
		}
	}
	return netip.AddrPort{}
}

func (c *PathConn) RemoteAddrPort() netip.AddrPort {
	if ta, ok := c.conn.RemoteAddr().(*net.TCPAddr); ok {
		if addr, ok := netip.AddrFromSlice(ta.IP); ok {
			return netip.AddrPortFrom(addr.Unmap(), uint16(ta.Port))
		}
	}
	return netip.AddrPort{}
}

// ObserveAppRTT records an application-level Ping/Pong RTT sample (primarily
// used on non-Linux hosts where TCP_INFO is unavailable).
func (c *PathConn) ObserveAppRTT(rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	c.statMu.Lock()
	if c.appSRTT == 0 {
		c.appSRTT = rtt
		c.appMinRTT = rtt
		c.appRTTVar = rtt / 2
	} else {
		if rtt < c.appMinRTT {
			c.appMinRTT = rtt
		}
		diff := c.appSRTT - rtt
		if diff < 0 {
			diff = -diff
		}
		c.appRTTVar = (3*c.appRTTVar + diff) / 4
		c.appSRTT = (7*c.appSRTT + rtt) / 8
	}
	c.statMu.Unlock()
}

// NeedsRekey reports whether either TCP record direction is approaching MaxKeyAge
// or MaxKeyBytes and should be proactively refreshed on a new PathEpoch.
func (c *PathConn) NeedsRekey(now time.Time) bool {
	return c.sender.NeedsRekey(now) || c.receiver.NeedsRekey(now)
}

// Enqueue appends pre-encoded Nexora frames to the non-blocking async TX queue.
// When release is non-nil, it is invoked once the frame bytes have been copied
// into the coalescing write buffer (or immediately if Enqueue returns false).
func (c *PathConn) Enqueue(frames []byte, release func()) bool {
	if c.closed.Load() || len(frames) == 0 {
		if release != nil {
			release()
		}
		return false
	}
	c.txMu.Lock()
	if c.closed.Load() {
		c.txMu.Unlock()
		if release != nil {
			release()
		}
		return false
	}
	c.txQueue = append(c.txQueue, queuedFrame{data: frames, release: release})
	c.txQueuedBytes.Add(int64(len(frames)))
	c.txMu.Unlock()

	select {
	case c.txWake <- struct{}{}:
	default:
	}
	return true
}

func (c *PathConn) writeLoop() {
	coalesce := make([]byte, 0, coalesceMaxBytes+2048)
	for {
		select {
		case <-c.done:
			c.drainAndReleaseQueue()
			return
		case <-c.txWake:
		}

		for {
			if c.closed.Load() {
				c.drainAndReleaseQueue()
				return
			}
			coalesce = coalesce[:0]
			var drainedBytes int64
			c.txMu.Lock()
			for c.txHead < len(c.txQueue) {
				it := c.txQueue[c.txHead]
				if len(coalesce) > 0 && len(coalesce)+len(it.data) > coalesceMaxBytes {
					break
				}
				coalesce = append(coalesce, it.data...)
				c.txQueue[c.txHead] = queuedFrame{}
				c.txHead++
				drainedBytes += int64(len(it.data))
				if it.release != nil {
					it.release()
				}
			}
			if c.txHead == len(c.txQueue) {
				c.txQueue = c.txQueue[:0]
				c.txHead = 0
			} else if c.txHead >= 32 && c.txHead*2 >= len(c.txQueue) {
				n := copy(c.txQueue, c.txQueue[c.txHead:])
				clear(c.txQueue[n:])
				c.txQueue = c.txQueue[:n]
				c.txHead = 0
			}
			remaining := len(c.txQueue) - c.txHead
			c.txMu.Unlock()

			if len(coalesce) == 0 {
				break
			}
			c.txQueuedBytes.Add(-drainedBytes)

			_ = c.conn.SetWriteDeadline(time.Now().Add(defaultWriteTimeout))
			err := c.sender.SealWrite(c.conn, coalesce)
			_ = c.conn.SetWriteDeadline(time.Time{})
			if err != nil {
				c.Close()
				if c.onError != nil {
					c.onError(err)
				}
				c.drainAndReleaseQueue()
				return
			}
			c.txBytes.Add(uint64(len(coalesce)))
			if c.onTxDrained != nil {
				c.onTxDrained()
			}
			if remaining == 0 {
				break
			}
		}
	}
}

func (c *PathConn) drainAndReleaseQueue() {
	c.txMu.Lock()
	for i := c.txHead; i < len(c.txQueue); i++ {
		if c.txQueue[i].release != nil {
			c.txQueue[i].release()
		}
		c.txQueue[i] = queuedFrame{}
	}
	c.txQueue = c.txQueue[:0]
	c.txHead = 0
	c.txQueuedBytes.Store(0)
	c.txMu.Unlock()
}

// RecvFrames reads and decrypts the next coalesced TCP record into the internal
// reusable buffer. The returned slice is valid until the next RecvFrames call.
func (c *PathConn) RecvFrames() ([]byte, error) {
	if c.closed.Load() {
		return nil, ErrConnClosed
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	plain, err := c.receiver.ReadOpenInto(c.reader, c.readBuf)
	if err != nil {
		return nil, err
	}
	if cap(plain) <= 65536 {
		c.readBuf = plain[:0]
	}
	c.rxBytes.Add(uint64(len(plain)))
	return plain, nil
}

// Metrics returns cached kernel TCP_INFO + live userspace queue backpressure.
// Syscalls are refreshed at most once every 15ms so hot-path scheduling calls
// remain allocation-free and lock-light.
func (c *PathConn) Metrics(now time.Time, wireBytes int) PathMetrics {
	userQ := int(c.txQueuedBytes.Load())
	if userQ < 0 {
		userQ = 0
	}
	nowNs := now.UnixNano()
	lastNs := c.lastSampleNs.Load()

	c.statMu.Lock()
	if nowNs-lastNs >= int64(metricsCacheTTL) {
		c.refreshLocked(now, nowNs)
	}
	m := c.cached
	c.statMu.Unlock()

	totalInFlight := m.InFlightBytes + userQ
	m.InFlightBytes = totalInFlight

	// When a path is currently idle (< 8 KiB in flight), lift stale low rates to
	// idleProbeRateFloorBps so EAT never starves a quiet WAN after idle periods.
	if totalInFlight < 8*1024 {
		if m.PacingRateBps < idleProbeRateFloorBps {
			m.PacingRateBps = idleProbeRateFloorBps
		}
		if m.DeliveryRateBps < idleProbeRateFloorBps {
			m.DeliveryRateBps = idleProbeRateFloorBps
		}
	}

	// Compute dynamic BDP-bounded in-flight limit using smoothed RTT and pacing/
	// delivery rate so CUBIC stays 100% fed on 70M-150M+ links while preventing
	// multi-megabyte TCP send-buffer bloat.
	rateBytesPS := math.Max(m.PacingRateBps, m.DeliveryRateBps) / 8.0
	if rateBytesPS < float64(startupRateFloorBps)/8.0 && now.Sub(c.createdAt) < 2*time.Second {
		rateBytesPS = float64(startupRateFloorBps) / 8.0
	}
	rttSec := math.Max(m.SRTT.Seconds(), 0.015)
	maxInFlight := int(2.0*rateBytesPS*rttSec) + 64*1024
	if maxInFlight < minEffectiveQueue {
		maxInFlight = minEffectiveQueue
	}
	if maxInFlight > maxEffectiveQueue {
		maxInFlight = maxEffectiveQueue
	}
	m.CwndBytes = maxInFlight
	m.CanSend = !c.closed.Load() && userQ+wireBytes <= maxUserspaceQueue && totalInFlight+wireBytes <= maxInFlight
	return m
}

func (c *PathConn) refreshLocked(now time.Time, nowNs int64) {
	c.lastSampleNs.Store(nowNs)
	ks := queryKernelTCPStats(c.conn)
	if ks.valid {
		srtt := ks.srtt
		if srtt <= 0 {
			srtt = 15 * time.Millisecond
		}
		minRTT := ks.minRTT
		if minRTT <= 0 || minRTT > srtt {
			minRTT = srtt
		}
		rttVar := ks.rttVar
		if rttVar <= 0 {
			rttVar = srtt / 4
		}

		// Estimate rolling retransmit loss rate from TCP_INFO deltas.
		if ks.segsOut > c.prevSegsOut {
			dSegs := ks.segsOut - c.prevSegsOut
			var dRetr uint32
			if ks.totalRetrans >= c.prevRetrans {
				dRetr = ks.totalRetrans - c.prevRetrans
			}
			instLoss := float64(dRetr) / float64(dSegs)
			if instLoss > 1.0 {
				instLoss = 1.0
			}
			c.lossEWMA = 0.75*c.lossEWMA + 0.25*instLoss
			c.prevSegsOut = ks.segsOut
			c.prevRetrans = ks.totalRetrans
		} else {
			c.lossEWMA *= 0.90
		}

		deliv := ks.deliveryRateBps
		pacing := ks.pacingRateBps
		if pacing <= 0 {
			pacing = deliv
		}
		if deliv <= 0 && pacing > 0 {
			deliv = pacing
		}
		if now.Sub(c.createdAt) < 2*time.Second {
			if pacing < startupRateFloorBps {
				pacing = startupRateFloorBps
			}
			if deliv < startupRateFloorBps {
				deliv = startupRateFloorBps
			}
		}
		if pacing < 4_000_000 {
			pacing = 4_000_000
		}

		inFlight := ks.outqBytes
		if ks.unackedBytes > inFlight {
			inFlight = ks.unackedBytes
		}

		c.cached = PathMetrics{
			SRTT:            srtt,
			RTTVar:          rttVar,
			MinRTT:          minRTT,
			OneWayDelay:     srtt / 2,
			DeliveryRateBps: deliv,
			PacingRateBps:   pacing,
			LossRate:        c.lossEWMA,
			CwndBytes:       max(ks.cwndBytes, minEffectiveQueue),
			InFlightBytes:   inFlight,
			CanSend:         true,
		}
		return
	}

	// Non-Linux fallback (e.g., macOS tests): rely on Ping/Pong RTT & userspace queue.
	srtt := c.appSRTT
	if srtt <= 0 {
		srtt = 20 * time.Millisecond
	}
	minRTT := c.appMinRTT
	if minRTT <= 0 {
		minRTT = srtt
	}
	rttVar := c.appRTTVar
	if rttVar <= 0 {
		rttVar = 5 * time.Millisecond
	}
	c.cached = PathMetrics{
		SRTT:            srtt,
		RTTVar:          rttVar,
		MinRTT:          minRTT,
		OneWayDelay:     srtt / 2,
		DeliveryRateBps: startupRateFloorBps,
		PacingRateBps:   startupRateFloorBps,
		LossRate:        0,
		CwndBytes:       minEffectiveQueue,
		InFlightBytes:   0,
		CanSend:         true,
	}
}

// Type returns protocol.CarrierNativeTCP.
func (c *PathConn) Type() protocol.CarrierType {
	return protocol.CarrierNativeTCP
}

// Close shuts down the underlying TCP connection and wakes the writer goroutine.
func (c *PathConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	close(c.done)
	_ = c.conn.SetDeadline(time.Now())
	return c.conn.Close()
}

// Closed reports whether Close has been called.
func (c *PathConn) Closed() bool {
	return c.closed.Load()
}

// Stats returns cumulative plaintext payload bytes transmitted and received.
func (c *PathConn) Stats() (txBytes, rxBytes uint64) {
	return c.txBytes.Load(), c.rxBytes.Load()
}
