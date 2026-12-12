// SPDX-License-Identifier: GPL-3.0-or-later

package remotemgmt

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/session"
)

const (
	maxInFlightReasm    = 8
	maxPendingCalls     = 16
	maxConcurrentServer = 4
	reasmTTL            = 15 * time.Second
	gzipThresholdBytes  = 512

	statusOK                  uint16 = 200
	statusTooManyRequests     uint16 = 429
	statusInternalServerError uint16 = 500
	statusNotImplemented      uint16 = 501
)

var (
	gzipWriterPool = sync.Pool{
		New: func() any {
			zw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
			return zw
		},
	}
	gzipReaderPool sync.Pool
)

var (
	ErrUnsupported     = errors.New("remotemgmt: peer did not negotiate remote management capability")
	ErrSessionInactive = errors.New("remotemgmt: session is not active")
	ErrTooManyCalls    = errors.New("remotemgmt: too many concurrent remote management requests")
	ErrQueueFull       = errors.New("remotemgmt: control queue saturated")
	ErrPayloadTooLarge = errors.New("remotemgmt: payload exceeds 512 KiB limit")
	ErrCorruptPayload  = errors.New("remotemgmt: corrupt or truncated payload")
	ErrDeliveryFailed  = errors.New("remotemgmt: remote management frame delivery exhausted")
)

// Message is a complete reassembled in-tunnel management RPC request or response.
type Message struct {
	IsResponse bool
	RequestID  uint64
	StatusCode uint16
	Op         string
	Body       []byte
}

// Handler executes an incoming remote management RPC request on the server node.
type Handler func(ctx context.Context, op string, reqBody []byte) (statusCode uint16, respBody []byte)

// ChunkMessage compresses (when beneficial) and chunks a management RPC payload
// into MTU-safe protocol.MgmtFrame messages for reliable ControlQueue transport.
func ChunkMessage(isResp bool, reqID uint64, status uint16, op string, body []byte, nextMsgID func() uint64) ([]protocol.MgmtFrame, error) {
	if len(body) > protocol.MgmtMaxPayloadBytes {
		return nil, ErrPayloadTooLarge
	}
	if len(op) > protocol.MgmtMaxOpLen {
		return nil, fmt.Errorf("remotemgmt: op %q exceeds %d bytes", op, protocol.MgmtMaxOpLen)
	}

	wire := body
	var flags uint8
	if len(body) > gzipThresholdBytes {
		var buf bytes.Buffer
		zw := gzipWriterPool.Get().(*gzip.Writer)
		zw.Reset(&buf)
		_, werr := zw.Write(body)
		cerr := zw.Close()
		gzipWriterPool.Put(zw)
		if werr == nil && cerr == nil && buf.Len() < len(body) {
			wire = buf.Bytes()
			flags |= protocol.MgmtFlagGzip
		}
	}

	if len(wire) > protocol.MgmtMaxChunks*protocol.MgmtMaxChunkPayload {
		return nil, ErrPayloadTooLarge
	}

	chunkCount := 1
	if len(wire) > 0 {
		chunkCount = (len(wire) + protocol.MgmtMaxChunkPayload - 1) / protocol.MgmtMaxChunkPayload
	}
	if chunkCount > protocol.MgmtMaxChunks {
		return nil, ErrPayloadTooLarge
	}

	frames := make([]protocol.MgmtFrame, 0, chunkCount)
	for i := 0; i < chunkCount; i++ {
		start := i * protocol.MgmtMaxChunkPayload
		end := min(start+protocol.MgmtMaxChunkPayload, len(wire))
		chunkOp := ""
		if i == 0 {
			chunkOp = op
		}
		var part []byte
		if end > start {
			part = make([]byte, end-start)
			copy(part, wire[start:end])
		}
		frames = append(frames, protocol.MgmtFrame{
			IsResponse:   isResp,
			ControlMsgID: nextMsgID(),
			RequestID:    reqID,
			ChunkIndex:   uint16(i),
			ChunkCount:   uint16(chunkCount),
			Flags:        flags,
			StatusCode:   status,
			Op:           chunkOp,
			Payload:      part,
		})
	}
	return frames, nil
}

type reasmKey struct {
	isResp bool
	reqID  uint64
}

type reasmEntry struct {
	createdAt  time.Time
	chunkCount uint16
	received   int
	flags      uint8
	statusCode uint16
	op         string
	chunks     [][]byte
	totalBytes int
}

// Assembler reassembles chunked MgmtFrame sequences with strict memory and TTL bounds.
type Assembler struct {
	mu      sync.Mutex
	entries map[reasmKey]*reasmEntry
}

func NewAssembler() *Assembler {
	return &Assembler{entries: make(map[reasmKey]*reasmEntry)}
}

// Push inserts one decoded MgmtFrame and returns the complete Message once all chunks arrive.
func (a *Assembler) Push(m protocol.MgmtFrame, now time.Time) (Message, bool, error) {
	if m.ChunkCount == 0 || m.ChunkCount > protocol.MgmtMaxChunks || m.ChunkIndex >= m.ChunkCount {
		return Message{}, false, ErrCorruptPayload
	}

	a.mu.Lock()
	for k, e := range a.entries {
		if now.Sub(e.createdAt) > reasmTTL {
			delete(a.entries, k)
		}
	}

	key := reasmKey{isResp: m.IsResponse, reqID: m.RequestID}
	ent, ok := a.entries[key]
	if !ok {
		if len(a.entries) >= maxInFlightReasm {
			a.mu.Unlock()
			return Message{}, false, ErrTooManyCalls
		}
		ent = &reasmEntry{
			createdAt:  now,
			chunkCount: m.ChunkCount,
			flags:      m.Flags,
			statusCode: m.StatusCode,
			chunks:     make([][]byte, m.ChunkCount),
		}
		a.entries[key] = ent
	}
	if ent.chunkCount != m.ChunkCount || ent.flags != m.Flags || ent.statusCode != m.StatusCode {
		delete(a.entries, key)
		a.mu.Unlock()
		return Message{}, false, ErrCorruptPayload
	}
	if m.ChunkIndex == 0 {
		ent.op = m.Op
	}
	if ent.chunks[m.ChunkIndex] == nil {
		cp := make([]byte, len(m.Payload))
		copy(cp, m.Payload)
		ent.chunks[m.ChunkIndex] = cp
		ent.received++
		ent.totalBytes += len(cp)
		if ent.totalBytes > protocol.MgmtMaxPayloadBytes {
			delete(a.entries, key)
			a.mu.Unlock()
			return Message{}, false, ErrPayloadTooLarge
		}
	}

	if ent.received < int(ent.chunkCount) {
		a.mu.Unlock()
		return Message{}, false, nil
	}

	delete(a.entries, key)
	a.mu.Unlock()

	// Join and decompress outside a.mu so concurrent RPC frames never stall.
	joined := make([]byte, 0, ent.totalBytes)
	for _, c := range ent.chunks {
		joined = append(joined, c...)
	}

	body := joined
	if (ent.flags & protocol.MgmtFlagGzip) != 0 {
		rd := bytes.NewReader(joined)
		var zr *gzip.Reader
		var err error
		if pooled := gzipReaderPool.Get(); pooled != nil {
			zr = pooled.(*gzip.Reader)
			err = zr.Reset(rd)
		} else {
			zr, err = gzip.NewReader(rd)
		}
		if err != nil {
			return Message{}, false, ErrCorruptPayload
		}
		decompressed, rerr := io.ReadAll(io.LimitReader(zr, protocol.MgmtMaxPayloadBytes+1))
		_ = zr.Close()
		gzipReaderPool.Put(zr)
		if rerr != nil {
			return Message{}, false, ErrCorruptPayload
		}
		if len(decompressed) > protocol.MgmtMaxPayloadBytes {
			return Message{}, false, ErrPayloadTooLarge
		}
		body = decompressed
	}

	return Message{
		IsResponse: m.IsResponse,
		RequestID:  m.RequestID,
		StatusCode: ent.statusCode,
		Op:         ent.op,
		Body:       body,
	}, true, nil
}

type callResult struct {
	status uint16
	body   []byte
	err    error
}

// Endpoint attaches client & server in-tunnel RPC handling onto a live Session.
type Endpoint struct {
	sess    *session.Session
	asm     *Assembler
	nextReq atomic.Uint64

	mu      sync.Mutex
	pending map[uint64]chan callResult
	handler Handler
	closed  bool

	srvSlots chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewEndpoint(sess *session.Session, handler Handler) *Endpoint {
	ctx, cancel := context.WithCancel(context.Background())
	return &Endpoint{
		sess:     sess,
		asm:      NewAssembler(),
		pending:  make(map[uint64]chan callResult),
		handler:  handler,
		srvSlots: make(chan struct{}, maxConcurrentServer),
		ctx:      ctx,
		cancel:   cancel,
	}
}

// Close cancels in-flight RPC handlers and wakes all waiting callers.
func (e *Endpoint) Close() {
	e.cancel()
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	for id, ch := range e.pending {
		select {
		case ch <- callResult{err: ErrSessionInactive}:
		default:
		}
		delete(e.pending, id)
	}
	e.mu.Unlock()
}

// SupportsRemoteMgmt reports whether both peers negotiated CapRemoteMgmt.
func (e *Endpoint) SupportsRemoteMgmt() bool {
	return e != nil && e.sess != nil && (e.sess.NegotiatedCaps&protocol.CapRemoteMgmt) != 0
}

// Call executes one remote management RPC over the encrypted session tunnel.
func (e *Endpoint) Call(ctx context.Context, op string, reqBody []byte) (uint16, []byte, error) {
	if e == nil || e.sess == nil {
		return 0, nil, ErrSessionInactive
	}
	if !e.SupportsRemoteMgmt() {
		return 0, nil, ErrUnsupported
	}
	if st := e.sess.State(); st != session.StateActive && st != session.StateSuspended {
		return 0, nil, ErrSessionInactive
	}

	reqID := e.nextReq.Add(1)
	chunks, err := ChunkMessage(false, reqID, 0, op, reqBody, e.sess.Control.NextID)
	if err != nil {
		return 0, nil, err
	}

	ch := make(chan callResult, 1)
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return 0, nil, ErrSessionInactive
	}
	if len(e.pending) >= maxPendingCalls {
		e.mu.Unlock()
		return 0, nil, ErrTooManyCalls
	}
	e.pending[reqID] = ch
	e.mu.Unlock()

	cleanup := func() {
		e.mu.Lock()
		delete(e.pending, reqID)
		e.mu.Unlock()
	}

	now := time.Now()
	enqueued := make([]uint64, 0, len(chunks))
	for _, mf := range chunks {
		fr, encErr := mf.Encode()
		if encErr != nil {
			for _, cid := range enqueued {
				e.sess.Control.Cancel(cid)
			}
			cleanup()
			return 0, nil, encErr
		}
		ok := e.sess.Control.EnqueueWithCallback(mf.ControlMsgID, fr, now, func() {
			e.failPending(reqID, ErrDeliveryFailed)
		})
		if !ok {
			for _, cid := range enqueued {
				e.sess.Control.Cancel(cid)
			}
			cleanup()
			return 0, nil, ErrQueueFull
		}
		enqueued = append(enqueued, mf.ControlMsgID)
	}

	select {
	case res := <-ch:
		return res.status, res.body, res.err
	case <-ctx.Done():
		cleanup()
		for _, cid := range enqueued {
			e.sess.Control.Cancel(cid)
		}
		return 0, nil, ctx.Err()
	case <-e.ctx.Done():
		cleanup()
		return 0, nil, ErrSessionInactive
	}
}

func (e *Endpoint) failPending(reqID uint64, err error) {
	e.mu.Lock()
	ch, ok := e.pending[reqID]
	if ok {
		delete(e.pending, reqID)
	}
	e.mu.Unlock()
	if ok {
		select {
		case ch <- callResult{err: err}:
		default:
		}
	}
}

// HandleFrame feeds a deduplicated inbound MgmtFrame into the endpoint.
func (e *Endpoint) HandleFrame(m protocol.MgmtFrame, now time.Time) {
	if e == nil {
		return
	}
	msg, complete, err := e.asm.Push(m, now)
	if err != nil {
		if m.IsResponse {
			e.failPending(m.RequestID, err)
		}
		return
	}
	if !complete {
		return
	}

	if msg.IsResponse {
		e.mu.Lock()
		ch, ok := e.pending[msg.RequestID]
		if ok {
			delete(e.pending, msg.RequestID)
		}
		e.mu.Unlock()
		if ok {
			select {
			case ch <- callResult{status: msg.StatusCode, body: msg.Body}:
			default:
			}
		}
		return
	}

	e.mu.Lock()
	h := e.handler
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return
	}
	if h == nil {
		e.sendResponse(msg.RequestID, statusNotImplemented, []byte(`{"error":"remote management handler not configured"}`))
		return
	}

	select {
	case e.srvSlots <- struct{}{}:
		go func(req Message) {
			defer func() { <-e.srvSlots }()
			callCtx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
			defer cancel()
			code, resp := h(callCtx, req.Op, req.Body)
			if code == 0 {
				code = statusOK
			}
			e.sendResponse(req.RequestID, code, resp)
		}(msg)
	default:
		e.sendResponse(msg.RequestID, statusTooManyRequests, []byte(`{"error":"remote management busy"}`))
	}
}

func (e *Endpoint) sendResponse(reqID uint64, status uint16, body []byte) {
	chunks, err := ChunkMessage(true, reqID, status, "", body, e.sess.Control.NextID)
	if err != nil {
		chunks, err = ChunkMessage(true, reqID, statusInternalServerError, "", []byte(`{"error":"response payload exceeds remote management limit"}`), e.sess.Control.NextID)
		if err != nil {
			return
		}
	}
	now := time.Now()
	for _, mf := range chunks {
		fr, err := mf.Encode()
		if err != nil {
			return
		}
		if !e.sess.Control.Enqueue(mf.ControlMsgID, fr, now) {
			return
		}
	}
}
