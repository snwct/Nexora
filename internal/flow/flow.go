// SPDX-License-Identifier: GPL-3.0-or-later

package flow

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	NumShards       = 16
	shardMask       = NumShards - 1
	DefaultMaxFlows = 16384
	ProtoICMPv4     = 1
	ProtoTCP        = 6
	ProtoUDP        = 17
	ProtoICMPv6     = 58
)

var (
	ErrInvalidIPPacket = errors.New("flow: invalid IPv4/IPv6 packet")
	ErrMaxFlowsReached = errors.New("flow: maximum active flows reached")
	ErrRetiredFlowID   = errors.New("flow: flow ID already retired")
)

// IPMeta holds parsed L3/L4 metadata from a raw IPv4 or IPv6 packet.
type IPMeta struct {
	Version       uint8
	SrcIP         netip.Addr
	DstIP         netip.Addr
	Proto         uint8
	SrcPort       uint16
	DstPort       uint16
	DSCP          uint8
	ECN           uint8
	IsIPFragment  bool
	IPFragmentID  uint32
	TCPFinOrRst   bool
	TCPSyn        bool
	IsICMPError   bool
	EmbeddedTuple *Tuple
}

// Tuple uniquely identifies an inner L3/L4 flow within a NetworkDomain.
type Tuple struct {
	NetworkDomain uint32
	EgressEpoch   uint32
	Proto         uint8
	SrcIP         netip.Addr
	DstIP         netip.Addr
	SrcPort       uint16
	DstPort       uint16
}

func (t Tuple) Reverse() Tuple {
	return Tuple{
		NetworkDomain: t.NetworkDomain,
		EgressEpoch:   t.EgressEpoch,
		Proto:         t.Proto,
		SrcIP:         t.DstIP,
		DstIP:         t.SrcIP,
		SrcPort:       t.DstPort,
		DstPort:       t.SrcPort,
	}
}

func (t Tuple) hash() uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	mix := func(v uint64) {
		h ^= v
		h *= prime64
	}
	mix(uint64(t.NetworkDomain)<<32 | uint64(t.EgressEpoch))
	mix(uint64(t.Proto)<<32 | uint64(t.SrcPort)<<16 | uint64(t.DstPort))
	if t.SrcIP.Is4() {
		a := t.SrcIP.As4()
		mix(uint64(binary.LittleEndian.Uint32(a[:])))
	} else if t.SrcIP.IsValid() {
		a := t.SrcIP.As16()
		mix(binary.LittleEndian.Uint64(a[0:8]))
		mix(binary.LittleEndian.Uint64(a[8:16]))
	}
	if t.DstIP.Is4() {
		a := t.DstIP.As4()
		mix(uint64(binary.LittleEndian.Uint32(a[:])))
	} else if t.DstIP.IsValid() {
		a := t.DstIP.As16()
		mix(binary.LittleEndian.Uint64(a[0:8]))
		mix(binary.LittleEndian.Uint64(a[8:16]))
	}
	return h
}

// ParseIPMeta extracts IPv4/IPv6 headers, L4 ports, DSCP/ECN, and ICMP error quotes.
func ParseIPMeta(pkt []byte, domain, egressEpoch uint32) (IPMeta, error) {
	if len(pkt) < 20 {
		return IPMeta{}, ErrInvalidIPPacket
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		return parseIPv4(pkt, domain, egressEpoch, true)
	case 6:
		return parseIPv6(pkt, domain, egressEpoch, true)
	default:
		return IPMeta{}, ErrInvalidIPPacket
	}
}

func parseIPv4(pkt []byte, domain, egressEpoch uint32, parseICMPQuote bool) (IPMeta, error) {
	if len(pkt) < 20 {
		return IPMeta{}, ErrInvalidIPPacket
	}
	ihl := int(pkt[0]&0x0f) * 4
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if ihl < 20 || len(pkt) < ihl || totalLen < ihl {
		return IPMeta{}, ErrInvalidIPPacket
	}
	// RFC 792 ICMP error quotes carry truncated copies of the original IP packet.
	if totalLen > len(pkt) {
		if parseICMPQuote {
			return IPMeta{}, ErrInvalidIPPacket
		}
		totalLen = len(pkt)
	}
	var src4, dst4 [4]byte
	copy(src4[:], pkt[12:16])
	copy(dst4[:], pkt[16:20])
	fragField := binary.BigEndian.Uint16(pkt[6:8])
	fragOff := fragField & 0x1fff
	moreFrags := (fragField & 0x2000) != 0

	meta := IPMeta{
		Version:      4,
		SrcIP:        netip.AddrFrom4(src4),
		DstIP:        netip.AddrFrom4(dst4),
		Proto:        pkt[9],
		DSCP:         pkt[1] >> 2,
		ECN:          pkt[1] & 0x03,
		IsIPFragment: fragOff != 0 || moreFrags,
		IPFragmentID: uint32(binary.BigEndian.Uint16(pkt[4:6])),
	}
	payload := pkt[ihl:totalLen]
	if fragOff == 0 {
		parseL4(payload, &meta, domain, egressEpoch, parseICMPQuote)
	}
	return meta, nil
}

func parseIPv6(pkt []byte, domain, egressEpoch uint32, parseICMPQuote bool) (IPMeta, error) {
	if len(pkt) < 40 {
		return IPMeta{}, ErrInvalidIPPacket
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	end := 40 + payloadLen
	if end > len(pkt) {
		if parseICMPQuote {
			return IPMeta{}, ErrInvalidIPPacket
		}
		end = len(pkt)
	}
	var src16, dst16 [16]byte
	copy(src16[:], pkt[8:24])
	copy(dst16[:], pkt[24:40])
	tclass := ((pkt[0] & 0x0f) << 4) | (pkt[1] >> 4)
	nextHdr := pkt[6]
	off := 40
	isFrag := false
	var fragID uint32

	for steps := 0; steps < 8 && off < end; steps++ {
		switch nextHdr {
		case 0, 43, 60:
			if off+2 > end {
				return IPMeta{}, ErrInvalidIPPacket
			}
			hdrLen := (int(pkt[off+1]) + 1) * 8
			if off+hdrLen > end {
				return IPMeta{}, ErrInvalidIPPacket
			}
			nextHdr = pkt[off]
			off += hdrLen
		case 44:
			if off+8 > end {
				return IPMeta{}, ErrInvalidIPPacket
			}
			isFrag = true
			fragOff := binary.BigEndian.Uint16(pkt[off+2:off+4]) >> 3
			fragID = binary.BigEndian.Uint32(pkt[off+4 : off+8])
			nextHdr = pkt[off]
			off += 8
			if fragOff != 0 {
				return IPMeta{
					Version:      6,
					SrcIP:        netip.AddrFrom16(src16),
					DstIP:        netip.AddrFrom16(dst16),
					Proto:        nextHdr,
					DSCP:         tclass >> 2,
					ECN:          tclass & 0x03,
					IsIPFragment: true,
					IPFragmentID: fragID,
				}, nil
			}
		default:
			goto doneExt
		}
	}
doneExt:
	meta := IPMeta{
		Version:      6,
		SrcIP:        netip.AddrFrom16(src16),
		DstIP:        netip.AddrFrom16(dst16),
		Proto:        nextHdr,
		DSCP:         tclass >> 2,
		ECN:          tclass & 0x03,
		IsIPFragment: isFrag,
		IPFragmentID: fragID,
	}
	if off < end {
		parseL4(pkt[off:end], &meta, domain, egressEpoch, parseICMPQuote)
	}
	return meta, nil
}

func parseL4(payload []byte, meta *IPMeta, domain, egressEpoch uint32, parseICMPQuote bool) {
	switch meta.Proto {
	case ProtoTCP:
		// Standard RFC 792 ICMP errors quote only the first 8 bytes of TCP header (ports + seq).
		if len(payload) >= 4 {
			meta.SrcPort = binary.BigEndian.Uint16(payload[0:2])
			meta.DstPort = binary.BigEndian.Uint16(payload[2:4])
		}
		if len(payload) >= 14 {
			flags := payload[13]
			meta.TCPFinOrRst = (flags & 0x05) != 0
			meta.TCPSyn = (flags & 0x02) != 0
		}
	case ProtoUDP:
		if len(payload) >= 4 {
			meta.SrcPort = binary.BigEndian.Uint16(payload[0:2])
			meta.DstPort = binary.BigEndian.Uint16(payload[2:4])
		}
	case ProtoICMPv4:
		if len(payload) >= 8 {
			typ := payload[0]
			if typ == 3 || typ == 4 || typ == 11 || typ == 12 {
				meta.IsICMPError = true
				if parseICMPQuote && len(payload) >= 28 {
					if q, err := parseIPv4(payload[8:], domain, egressEpoch, false); err == nil {
						qt := Tuple{
							NetworkDomain: domain,
							EgressEpoch:   egressEpoch,
							Proto:         q.Proto,
							SrcIP:         q.SrcIP,
							DstIP:         q.DstIP,
							SrcPort:       q.SrcPort,
							DstPort:       q.DstPort,
						}
						meta.EmbeddedTuple = &qt
					}
				}
			}
		}
	case ProtoICMPv6:
		if len(payload) >= 8 {
			typ := payload[0]
			if typ >= 1 && typ <= 4 {
				meta.IsICMPError = true
				if parseICMPQuote && len(payload) >= 48 {
					if q, err := parseIPv6(payload[8:], domain, egressEpoch, false); err == nil {
						qt := Tuple{
							NetworkDomain: domain,
							EgressEpoch:   egressEpoch,
							Proto:         q.Proto,
							SrcIP:         q.SrcIP,
							DstIP:         q.DstIP,
							SrcPort:       q.SrcPort,
							DstPort:       q.DstPort,
						}
						meta.EmbeddedTuple = &qt
					}
				}
			}
		}
	}
}

// RouteBinding pins a Flow to a single Egress (or relay next-hop) for its entire lifetime (§9.2).
type RouteBinding struct {
	EgressID          uint32
	EgressEpoch       uint32
	SessionTag        [8]byte
	AllowedPaths      []uint32
	Class             protocol.TrafficClass
	Delivery          protocol.DeliveryMode
	ReorderBudgetMs   uint16
	FailClosed        bool
	RuleID            string
	ConfigVersion     uint32
	Reason            string
	DeviceKey         string
	OriginEdgeID      string
	DeviceID          string
	DeviceName        string
	DeviceTags        []string
	TagRevision       uint32
	OriginSrcIP       netip.Addr
	DomainHint        string
	DomainSource      uint8
	DomainTTLSec      uint32
	HopBudget         uint8
	VisitedNodes      []string
	RequireTagRouting bool
	PolicyName        string
	MatchedRule       string
	ExitDisplay       string
	RelayTarget       string
	DispatchResolved  bool
	DispatchAction    string // "", "local_tun", "relay", "reject"
}

// RelayPin caches a direct pointer to the paired relay node & flow ID on a Flow
// so steady-state relayed packets bypass global map locks and binding clones.
type RelayPin struct {
	PeerNode   any
	PeerFlowID uint64
	PeerFlow   *Flow
}

// ReorderRef boxes a *reorder.FlowBuffer pointer behind an atomic.Pointer on Flow.
type ReorderRef struct {
	Val any
}

// Flow tracks per-connection state and independent directional FlowPacketNumbers.
// Hot-path fields (binding, lastActiveNs, accepted, hasTuple, reorderBuf, relayPin)
// are accessed lock-free via atomics.
type Flow struct {
	ID         uint64
	CreatedAt  time.Time
	Tuple      Tuple
	Binding    RouteBinding
	LastActive time.Time
	Accepted   bool
	Closing    bool

	mu           sync.RWMutex
	bindingPtr   atomic.Pointer[RouteBinding]
	lastActiveNs atomic.Int64
	acceptedAtom atomic.Bool
	hasTupleAtom atomic.Bool
	ReorderBuf   atomic.Pointer[ReorderRef]
	RelayPin     atomic.Pointer[RelayPin]

	upFPN   atomic.Uint64
	downFPN atomic.Uint64
	txBytes atomic.Uint64
	rxBytes atomic.Uint64
	txPkts  atomic.Uint64
	rxPkts  atomic.Uint64
}

func newFlow(id uint64, tup Tuple, binding RouteBinding, now time.Time, accepted bool) *Flow {
	bCopy := binding
	bCopy.AllowedPaths = slices.Clone(binding.AllowedPaths)
	bCopy.DeviceTags = slices.Clone(binding.DeviceTags)
	bCopy.VisitedNodes = slices.Clone(binding.VisitedNodes)
	f := &Flow{
		ID:         id,
		Tuple:      tup,
		Binding:    bCopy,
		CreatedAt:  now,
		LastActive: now,
		Accepted:   accepted,
	}
	f.bindingPtr.Store(&bCopy)
	f.lastActiveNs.Store(now.UnixNano())
	f.acceptedAtom.Store(accepted)
	f.hasTupleAtom.Store(tup.SrcIP.IsValid())
	return f
}

func (f *Flow) HasTuple() bool {
	return f.hasTupleAtom.Load()
}

func (f *Flow) NextFPN(dir protocol.Direction) uint64 {
	if dir == protocol.DirectionUplink {
		return f.upFPN.Add(1)
	}
	return f.downFPN.Add(1)
}

func (f *Flow) RecordTx(n int, now time.Time) {
	f.txBytes.Add(uint64(n))
	f.txPkts.Add(1)
	f.lastActiveNs.Store(now.UnixNano())
}

func (f *Flow) RecordRx(n int, now time.Time) {
	f.rxBytes.Add(uint64(n))
	f.rxPkts.Add(1)
	f.lastActiveNs.Store(now.UnixNano())
}

// FastBinding returns a read-only immutable RouteBinding snapshot with zero locks
// and zero slice clones. Callers MUST NOT mutate returned slices.
func (f *Flow) FastBinding() *RouteBinding {
	if p := f.bindingPtr.Load(); p != nil {
		return p
	}
	f.mu.RLock()
	cp := f.Binding
	f.mu.RUnlock()
	return &cp
}

func (f *Flow) GetBinding() RouteBinding {
	p := f.FastBinding()
	b := *p
	if len(p.AllowedPaths) > 0 {
		b.AllowedPaths = slices.Clone(p.AllowedPaths)
	}
	if len(p.DeviceTags) > 0 {
		b.DeviceTags = slices.Clone(p.DeviceTags)
	}
	if len(p.VisitedNodes) > 0 {
		b.VisitedNodes = slices.Clone(p.VisitedNodes)
	}
	return b
}

// PinDispatch records the immutable first-packet routing decision on a Gateway
// or relay node so subsequent packets bypass rule re-evaluation.
func (f *Flow) PinDispatch(policyName, matchedRule, exitDisplay, relayTarget, dispatchAction, reason string) {
	f.mu.Lock()
	f.Binding.PolicyName = policyName
	f.Binding.MatchedRule = matchedRule
	if matchedRule != "" {
		f.Binding.RuleID = matchedRule
	}
	f.Binding.ExitDisplay = exitDisplay
	f.Binding.RelayTarget = relayTarget
	f.Binding.DispatchAction = dispatchAction
	f.Binding.DispatchResolved = true
	if reason != "" {
		f.Binding.Reason = reason
	}
	snap := f.Binding
	f.bindingPtr.Store(&snap)
	f.mu.Unlock()
}

func (f *Flow) SetAccepted() {
	f.acceptedAtom.Store(true)
	f.mu.Lock()
	f.Accepted = true
	f.mu.Unlock()
}

func (f *Flow) IsAccepted() bool {
	return f.acceptedAtom.Load()
}

type FlowSummary struct {
	ID            uint64   `json:"id"`
	Proto         uint8    `json:"proto"`
	Src           string   `json:"src"`
	Dst           string   `json:"dst"`
	SrcPort       uint16   `json:"src_port"`
	DstPort       uint16   `json:"dst_port"`
	EgressID      uint32   `json:"egress_id"`
	EgressEpoch   uint32   `json:"egress_epoch"`
	Class         string   `json:"class"`
	RuleID        string   `json:"rule_id"`
	Reason        string   `json:"reason"`
	ConfigVersion uint32   `json:"config_version"`
	OriginEdgeID  string   `json:"origin_edge_id,omitempty"`
	DeviceID      string   `json:"device_id,omitempty"`
	DeviceName    string   `json:"device_name,omitempty"`
	DeviceTags    []string `json:"device_tags,omitempty"`
	DomainHint    string   `json:"domain_hint,omitempty"`
	PolicyName    string   `json:"policy_name,omitempty"`
	MatchedRule   string   `json:"matched_rule,omitempty"`
	ExitDisplay   string   `json:"exit_display,omitempty"`
	RelayTarget   string   `json:"relay_target,omitempty"`
	HopBudget     uint8    `json:"hop_budget,omitempty"`
	TxBytes       uint64   `json:"tx_bytes"`
	RxBytes       uint64   `json:"rx_bytes"`
	TxPackets     uint64   `json:"tx_packets"`
	RxPackets     uint64   `json:"rx_packets"`
	CreatedAt     int64    `json:"created_at"`
	LastActive    int64    `json:"last_active"`
}

func (f *Flow) Summary() FlowSummary {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return FlowSummary{
		ID:            f.ID,
		Proto:         f.Tuple.Proto,
		Src:           f.Tuple.SrcIP.String(),
		Dst:           f.Tuple.DstIP.String(),
		SrcPort:       f.Tuple.SrcPort,
		DstPort:       f.Tuple.DstPort,
		EgressID:      f.Binding.EgressID,
		EgressEpoch:   f.Binding.EgressEpoch,
		Class:         f.Binding.Class.String(),
		RuleID:        f.Binding.RuleID,
		Reason:        f.Binding.Reason,
		ConfigVersion: f.Binding.ConfigVersion,
		OriginEdgeID:  f.Binding.OriginEdgeID,
		DeviceID:      f.Binding.DeviceID,
		DeviceName:    f.Binding.DeviceName,
		DeviceTags:    slices.Clone(f.Binding.DeviceTags),
		DomainHint:    f.Binding.DomainHint,
		PolicyName:    f.Binding.PolicyName,
		MatchedRule:   f.Binding.MatchedRule,
		ExitDisplay:   f.Binding.ExitDisplay,
		RelayTarget:   f.Binding.RelayTarget,
		HopBudget:     f.Binding.HopBudget,
		TxBytes:       f.txBytes.Load(),
		RxBytes:       f.rxBytes.Load(),
		TxPackets:     f.txPkts.Load(),
		RxPackets:     f.rxPkts.Load(),
		CreatedAt:     f.CreatedAt.Unix(),
		LastActive:    f.lastActiveNs.Load() / int64(time.Second),
	}
}

type idShard struct {
	mu      sync.RWMutex
	byID    map[uint64]*Flow
	retired map[uint64]time.Time
}

type tupShard struct {
	mu      sync.RWMutex
	byTuple map[Tuple]*Flow
}

// Table is a 64-shard concurrent Flow registry enforcing strict lock ordering
// (idShard.mu -> Flow.mu -> tupShard.mu) to prevent races and zombie-flow leaks.
type Table struct {
	idShards  [NumShards]idShard
	tupShards [NumShards]tupShard
	maxFlows  int64
	activeCnt atomic.Int64
	nextID    atomic.Uint64
	isGateway bool
}

func NewTable(maxFlows int, isGateway bool) *Table {
	if maxFlows <= 0 {
		maxFlows = DefaultMaxFlows
	}
	t := &Table{
		maxFlows:  int64(maxFlows),
		isGateway: isGateway,
	}
	if isGateway {
		t.nextID.Store(0)
	} else {
		t.nextID.Store(1)
	}
	for i := 0; i < NumShards; i++ {
		t.idShards[i].byID = make(map[uint64]*Flow)
		t.idShards[i].retired = make(map[uint64]time.Time)
		t.tupShards[i].byTuple = make(map[Tuple]*Flow)
	}
	return t
}

func (t *Table) allocID() uint64 {
	if t.isGateway {
		return t.nextID.Add(2)
	}
	return t.nextID.Add(2) - 2
}

func (t *Table) idShard(id uint64) *idShard {
	return &t.idShards[id&shardMask]
}

func (t *Table) tupShard(tup Tuple) *tupShard {
	return &t.tupShards[tup.hash()&shardMask]
}

func (t *Table) reserveSlot() bool {
	for {
		cur := t.activeCnt.Load()
		if cur >= t.maxFlows {
			return false
		}
		if t.activeCnt.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// LookupByTuple finds an active Flow by forward or reverse tuple.
func (t *Table) LookupByTuple(tup Tuple) (*Flow, bool) {
	sh := t.tupShard(tup)
	sh.mu.RLock()
	f, ok := sh.byTuple[tup]
	sh.mu.RUnlock()
	if ok {
		return f, true
	}
	rev := tup.Reverse()
	rsh := t.tupShard(rev)
	rsh.mu.RLock()
	f, ok = rsh.byTuple[rev]
	rsh.mu.RUnlock()
	return f, ok
}

// LookupByID finds an active Flow by FlowID.
func (t *Table) LookupByID(id uint64) (*Flow, bool) {
	sh := t.idShard(id)
	sh.mu.RLock()
	f, ok := sh.byID[id]
	sh.mu.RUnlock()
	return f, ok
}

// GetOrCreate atomically looks up or creates a Flow for tup without TOCTOU races.
func (t *Table) GetOrCreate(tup Tuple, binding RouteBinding, now time.Time) (*Flow, bool, error) {
	if f, ok := t.LookupByTuple(tup); ok {
		return f, false, nil
	}
	if !t.reserveSlot() {
		return nil, false, ErrMaxFlowsReached
	}

	id := t.allocID()
	f := newFlow(id, tup, binding, now, false)

	// Lock tupShard first only to verify no concurrent creator won, then insert cleanly.
	tsh := t.tupShard(tup)
	tsh.mu.Lock()
	if existing, ok := tsh.byTuple[tup]; ok {
		tsh.mu.Unlock()
		t.activeCnt.Add(-1)
		return existing, false, nil
	}
	tsh.byTuple[tup] = f
	tsh.mu.Unlock()

	ish := t.idShard(id)
	ish.mu.Lock()
	ish.byID[id] = f
	ish.mu.Unlock()
	return f, true, nil
}

// RegisterRemote registers a peer-initiated FlowID idempotently.
func (t *Table) RegisterRemote(id uint64, tup Tuple, binding RouteBinding, now time.Time) (*Flow, error) {
	if id == 0 {
		return nil, ErrRetiredFlowID
	}
	ish := t.idShard(id)
	ish.mu.Lock()
	if existing, ok := ish.byID[id]; ok {
		ish.mu.Unlock()
		return existing, nil
	}
	if _, retired := ish.retired[id]; retired {
		ish.mu.Unlock()
		return nil, ErrRetiredFlowID
	}
	if !t.reserveSlot() {
		ish.mu.Unlock()
		return nil, ErrMaxFlowsReached
	}
	f := newFlow(id, tup, binding, now, true)
	ish.byID[id] = f
	if tup.SrcIP.IsValid() {
		tsh := t.tupShard(tup)
		tsh.mu.Lock()
		tsh.byTuple[tup] = f
		tsh.mu.Unlock()
	}
	ish.mu.Unlock()
	return f, nil
}

// BindTuple atomically indexes an existing remote-registered flow under its
// inner 5-tuple using strict lock order (idShard.mu -> Flow.mu -> tupShard.mu).
func (t *Table) BindTuple(id uint64, tup Tuple) (*Flow, bool) {
	if !tup.SrcIP.IsValid() {
		return nil, false
	}
	ish := t.idShard(id)
	ish.mu.RLock()
	f, ok := ish.byID[id]
	if !ok {
		ish.mu.RUnlock()
		return nil, false
	}
	f.mu.Lock()
	if f.Closing || f.Tuple.SrcIP.IsValid() {
		f.mu.Unlock()
		ish.mu.RUnlock()
		return f, !f.Closing
	}
	f.Tuple = tup
	f.hasTupleAtom.Store(true)
	tsh := t.tupShard(tup)
	tsh.mu.Lock()
	tsh.byTuple[tup] = f
	tsh.mu.Unlock()
	f.mu.Unlock()
	ish.mu.RUnlock()
	return f, true
}

// Retire removes a flow and remembers its ID briefly so late packets cannot revive it.
func (t *Table) Retire(id uint64, now time.Time) bool {
	ish := t.idShard(id)
	ish.mu.Lock()
	f, ok := ish.byID[id]
	if !ok {
		ish.mu.Unlock()
		return false
	}
	delete(ish.byID, id)
	ish.retired[id] = now

	f.mu.Lock()
	f.Closing = true
	tup := f.Tuple
	if tup.SrcIP.IsValid() {
		tsh := t.tupShard(tup)
		tsh.mu.Lock()
		if cur, exists := tsh.byTuple[tup]; exists && cur.ID == id {
			delete(tsh.byTuple, tup)
		}
		tsh.mu.Unlock()
	}
	f.mu.Unlock()
	ish.mu.Unlock()

	t.activeCnt.Add(-1)
	return true
}

// RetireByFilter explicitly retires active flows matching originEdgeID/deviceID
// so operators can force immediate re-evaluation after changing device tags.
func (t *Table) RetireByFilter(originEdgeID, deviceID string, now time.Time) []uint64 {
	var matched []uint64
	for i := 0; i < NumShards; i++ {
		ish := &t.idShards[i]
		var toRetire []uint64
		ish.mu.RLock()
		for id, f := range ish.byID {
			f.mu.RLock()
			matchOrigin := originEdgeID == "" || f.Binding.OriginEdgeID == originEdgeID
			matchDev := deviceID == "" || f.Binding.DeviceID == deviceID
			f.mu.RUnlock()
			if matchOrigin && matchDev {
				toRetire = append(toRetire, id)
			}
		}
		ish.mu.RUnlock()
		for _, id := range toRetire {
			if t.Retire(id, now) {
				matched = append(matched, id)
			}
		}
	}
	return matched
}

// ReapIdle retires flows idle longer than idleTTL (with shorter TTLs for
// unanswered zero-RX flows and short-lived UDP flows to keep router memory lean),
// prunes old retired tombstones, and returns retired FlowIDs for reorder cleanup.
func (t *Table) ReapIdle(now time.Time, idleTTL, retiredTTL time.Duration) []uint64 {
	var reaped []uint64
	nowNs := now.UnixNano()
	idleNs := int64(idleTTL)
	unansweredNs := int64(min(idleTTL, 30*time.Second))
	udpIdleNs := int64(min(idleTTL, 90*time.Second))
	for i := 0; i < NumShards; i++ {
		ish := &t.idShards[i]
		var toRetire []uint64
		ish.mu.Lock()
		for id, f := range ish.byID {
			age := nowNs - f.lastActiveNs.Load()
			if age < unansweredNs {
				continue
			}
			ttl := idleNs
			if f.rxPkts.Load() == 0 {
				ttl = unansweredNs
			} else if age >= udpIdleNs {
				f.mu.RLock()
				isUDP := f.Tuple.Proto == ProtoUDP
				f.mu.RUnlock()
				if isUDP {
					ttl = udpIdleNs
				}
			}
			if age >= ttl {
				toRetire = append(toRetire, id)
			}
		}
		for id, ts := range ish.retired {
			if now.Sub(ts) >= retiredTTL {
				delete(ish.retired, id)
			}
		}
		ish.mu.Unlock()
		for _, id := range toRetire {
			if t.Retire(id, now) {
				reaped = append(reaped, id)
			}
		}
	}
	return reaped
}

func (t *Table) ActiveCount() int64 {
	return t.activeCnt.Load()
}

// SnapshotSummaries returns up to limit active flow summaries for API/GUI inspection.
func (t *Table) SnapshotSummaries(limit int) []FlowSummary {
	if limit <= 0 {
		limit = 256
	}
	out := make([]FlowSummary, 0, min(limit, int(t.activeCnt.Load())))
	for i := 0; i < NumShards; i++ {
		ish := &t.idShards[i]
		ish.mu.RLock()
		for _, f := range ish.byID {
			out = append(out, f.Summary())
			if len(out) >= limit {
				ish.mu.RUnlock()
				return out
			}
		}
		ish.mu.RUnlock()
	}
	return out
}
