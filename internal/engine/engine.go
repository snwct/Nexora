// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/budget"
	"github.com/nexora-net/nexora/internal/congestion"
	"github.com/nexora-net/nexora/internal/device"
	"github.com/nexora-net/nexora/internal/feedback"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/path"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/reassembly"
	"github.com/nexora-net/nexora/internal/recovery"
	"github.com/nexora-net/nexora/internal/reorder"
	"github.com/nexora-net/nexora/internal/scheduler"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
	"github.com/nexora-net/nexora/internal/telemetry"
)

type Role uint8

const (
	RoleEdge    Role = 0
	RoleGateway Role = 1

	maxConsecutivePTOs   = 5
	pathDeadRxTimeout    = 30 * time.Second
	pathIdleKeepalive    = 10 * time.Second
	pathDrainGrace       = 5 * time.Second
	keyPendingTimeout    = 20 * time.Second
	maxFlowClosePerTick  = 256
	pathValidateInterval = 500 * time.Millisecond
	pathValidateRetries  = 6
	preOpenMaxFlows      = 256
	preOpenMaxPktsFlow   = 4
	preOpenHoldTTL       = 250 * time.Millisecond

	// PacketBufHeadroom reserves enough leading bytes before an inner IP packet
	// for OuterHeader (24B) + FrameHeader (4B) + IPDataHeader (17B) = 45B (rounded to 48B).
	// The trailing +16B provides slack space for zero-alloc AEAD nonce construction.
	PacketBufHeadroom = 48
	PacketBufSize     = PacketBufHeadroom + 2048 + protocol.AuthTagSize + 16
)

var (
	pktBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, PacketBufSize)
			return &b
		},
	}
	ackOutcomePool = sync.Pool{
		New: func() any {
			return &feedback.AckOutcome{
				AckedPackets: make([]feedback.SentPacket, 0, 32),
				LostPackets:  make([]feedback.SentPacket, 0, 8),
			}
		},
	}
)

// AcquirePacketBuf returns a pooled packet buffer sized for zero-copy TUN -> encrypt -> UDP.
func AcquirePacketBuf() *[]byte {
	return pktBufPool.Get().(*[]byte)
}

// ReleasePacketBuf returns a pooled packet buffer obtained from AcquirePacketBuf.
func ReleasePacketBuf(bp *[]byte) {
	if bp != nil && cap(*bp) >= PacketBufSize {
		*bp = (*bp)[:PacketBufSize]
		pktBufPool.Put(bp)
	}
}

// DeliveredPacket binds a decrypted/reordered inner IP packet to its target EgressID and FlowID.
type DeliveredPacket struct {
	EgressID uint32
	FlowID   uint64
	Data     []byte
	PoolBuf  *[]byte // optional pooled buffer; callers may invoke Release() after writing to TUN
}

// Release returns any pooled payload buffer back to the packet pool.
func (d *DeliveredPacket) Release() {
	if d.PoolBuf != nil {
		ReleasePacketBuf(d.PoolBuf)
		d.PoolBuf = nil
		d.Data = nil
	}
}

type preOpenPacket struct {
	fpn  uint64
	data []byte
}

type preOpenBucket struct {
	createdAt time.Time
	pkts      []preOpenPacket
}

// OutboundDatagram represents an encrypted UDP datagram (or degraded TCP frame
// bundle when Carrier == CarrierTCPDegraded) emitted for transmission.
type OutboundDatagram struct {
	PathID     uint32
	WANID      uint32
	RemoteAddr netip.AddrPort
	Wire       []byte
	PoolBuf    *[]byte // optional backing buffer; callers may invoke Release() after send
	Carrier    protocol.CarrierType
}

// Release returns any pooled wire buffer back to the packet pool.
func (d *OutboundDatagram) Release() {
	if d.PoolBuf != nil {
		ReleasePacketBuf(d.PoolBuf)
		d.PoolBuf = nil
		d.Wire = nil
	}
}

// InboundResult captures packets delivered to TUN and immediate responses.
type InboundResult struct {
	DeliverIP    []DeliveredPacket
	ImmediateOut []OutboundDatagram
	Dropped      int
}

// Reset clears the slices for reuse across packets without heap allocations.
func (r *InboundResult) Reset() {
	clear(r.DeliverIP)
	r.DeliverIP = r.DeliverIP[:0]
	clear(r.ImmediateOut)
	r.ImmediateOut = r.ImmediateOut[:0]
	r.Dropped = 0
}

// ExternalPathMetrics supplies live kernel-level congestion, RTT, and queue
// backpressure metrics for stream-based native paths (e.g. CarrierNativeTCP).
type ExternalPathMetrics struct {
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

type pathRuntime struct {
	p          *path.Path
	group      string
	indep      bool
	txMu       sync.Mutex // serializes Seal + txTracker.OnPacketSent + cc.OnPacketSent
	txTracker  *feedback.PathTracker
	rxAck      *feedback.AckReceiver
	cc         *congestion.PathController
	extMetrics func(now time.Time, wireBytes int) ExternalPathMetrics
	observeRTT func(rtt time.Duration)
	txWire     atomic.Uint64
	rxWire     atomic.Uint64
	rateMu     sync.Mutex
	lastTxRate float64
	lastRxRate float64
	prevTxWire uint64
	prevRxWire uint64
	lastRateAt time.Time
	softMu     sync.Mutex
	softTokens float64
	softLastNs int64
}

const (
	defaultOverflowUtilRatio = 0.85
	softCapBurstBytes        = 24 * 1024
)

func (rt *pathRuntime) refillSoftLocked(now time.Time, softRateBytesPS float64) {
	nowNs := now.UnixNano()
	if rt.softLastNs == 0 {
		rt.softTokens = softCapBurstBytes
		rt.softLastNs = nowNs
		return
	}
	if nowNs > rt.softLastNs {
		dt := float64(nowNs-rt.softLastNs) / 1e9
		rt.softTokens += dt * softRateBytesPS
		if rt.softTokens > softCapBurstBytes {
			rt.softTokens = softCapBurstBytes
		}
		rt.softLastNs = nowNs
	}
}

func (rt *pathRuntime) isSoftCapSaturated(wireBytes int, capBps uint64, utilRatio float64, now time.Time) bool {
	if capBps == 0 || utilRatio <= 0 {
		return false
	}
	softRateBytesPS := float64(capBps) * utilRatio / 8.0
	if softRateBytesPS <= 0 {
		return false
	}
	rt.softMu.Lock()
	rt.refillSoftLocked(now, softRateBytesPS)
	sat := rt.softTokens < float64(wireBytes)
	rt.softMu.Unlock()
	return sat
}

func (rt *pathRuntime) consumeSoftCap(wireBytes int, capBps uint64, utilRatio float64, now time.Time) {
	if capBps == 0 || utilRatio <= 0 || wireBytes <= 0 {
		return
	}
	softRateBytesPS := float64(capBps) * utilRatio / 8.0
	if softRateBytesPS <= 0 {
		return
	}
	rt.softMu.Lock()
	rt.refillSoftLocked(now, softRateBytesPS)
	rt.softTokens -= float64(wireBytes)
	if rt.softTokens < 0 {
		rt.softTokens = 0
	}
	rt.softMu.Unlock()
}

// Node is the shared L3 multi-path aggregation core used by both Edge and
// Gateway (§20: single implementation parameterized by Role).
type Node struct {
	mu sync.RWMutex

	Role        Role
	SendDir     protocol.Direction
	RecvDir     protocol.Direction
	LocalNodeID string
	Session     *session.Session
	Paths       *path.Manager
	Flows       *flow.Table
	Policy      *policy.Engine
	Devices     *device.Directory
	Budgets     *budget.Manager
	Coupling    *congestion.CouplingCoordinator
	Queue       *scheduler.FairQueue
	Selector    *scheduler.PathSelector
	Recovery    *recovery.Manager
	Reasm       *reassembly.Assembler
	Reorder     *reorder.Manager
	Telemetry   *telemetry.Collector

	runtimes         map[uint32]*pathRuntime
	rtSlice          atomic.Pointer[[]*pathRuntime] // lock-free read snapshot of runtimes
	wanWeights       atomic.Pointer[map[uint32]uint32]
	wanPriorities    atomic.Pointer[map[uint32]uint32]
	overflowUtilBits atomic.Uint64 // math.Float64bits(ratio in (0,1])
	pingSeq          atomic.Uint64
	ctrlRotateIdx    atomic.Uint64
	lastCouplingNs   atomic.Int64
	lastTimerCheckNs atomic.Int64
	flowSyncRecent   map[uint64]time.Time
	preOpenMu        sync.Mutex
	preOpen          map[uint64]*preOpenBucket
	onFlowClosed     func(flowID uint64)
	onTxReady        func()
	mgmtMu           sync.RWMutex
	onMgmtFrame      func(protocol.MgmtFrame, time.Time)
	lastSampleAt     time.Time
	lastReapAt       time.Time
	nowFn            func() time.Time
}

type NodeConfig struct {
	Role         Role
	LocalNodeID  string
	Session      *session.Session
	Policy       *policy.Engine
	Devices      *device.Directory
	Budgets      *budget.Manager
	Recovery     recovery.Policy
	ScheduleMode    scheduler.ScheduleMode
	PriorityPolicy  scheduler.PriorityPolicy
	WANWeights      map[uint32]uint32
	WANPriorities   map[uint32]uint32
	OverflowUtilPct float64
	Telemetry       *telemetry.Collector
	OnFlowClosed func(flowID uint64)
	OnTxReady    func()
	NowFunc      func() time.Time
}

func NewNode(cfg NodeConfig) *Node {
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	sendDir := protocol.DirectionUplink
	recvDir := protocol.DirectionDownlink
	isGw := cfg.Role == RoleGateway
	if isGw {
		sendDir = protocol.DirectionDownlink
		recvDir = protocol.DirectionUplink
	}
	if cfg.Budgets == nil {
		cfg.Budgets = budget.NewManager(20_000_000)
	}
	if cfg.Telemetry == nil {
		cfg.Telemetry = telemetry.NewCollector()
	}
	n := &Node{
		Role:           cfg.Role,
		SendDir:        sendDir,
		RecvDir:        recvDir,
		LocalNodeID:    cfg.LocalNodeID,
		Session:        cfg.Session,
		Paths:          path.NewManager(int(cfg.Session.MaxPaths())),
		Flows:          flow.NewTable(int(cfg.Session.MaxFlows()), isGw),
		Policy:         cfg.Policy,
		Devices:        cfg.Devices,
		Budgets:        cfg.Budgets,
		Coupling:       congestion.NewCouplingCoordinator(),
		Queue:          scheduler.NewFairQueue(scheduler.DefaultMaxQueueBytes),
		Selector:       scheduler.NewPathSelector(),
		Recovery:       recovery.NewManager(recovery.DefaultMaxMemoryBytes, cfg.Recovery),
		Reasm:          reassembly.NewAssembler(reassembly.DefaultMaxMemoryBytes, reassembly.DefaultTimeout),
		Reorder:        reorder.NewManager(reorder.DefaultGlobalMaxBytes),
		Telemetry:      cfg.Telemetry,
		runtimes:       make(map[uint32]*pathRuntime),
		flowSyncRecent: make(map[uint64]time.Time),
		preOpen:        make(map[uint64]*preOpenBucket),
		onFlowClosed:   cfg.OnFlowClosed,
		onTxReady:      cfg.OnTxReady,
		nowFn:          nowFn,
	}
	emptyRts := make([]*pathRuntime, 0)
	n.rtSlice.Store(&emptyRts)
	n.SetScheduleConfig(cfg.ScheduleMode, cfg.WANWeights)
	n.SetPriorityConfig(cfg.PriorityPolicy, cfg.WANPriorities, cfg.OverflowUtilPct)
	// Wire 2-phase UDP KEY_UPDATE hooks; keep KeyOverlapWindow intact after confirm
	// so in-flight datagrams on slower WANs decrypt cleanly.
	cfg.Session.SetKeyStageHooks(
		func(newEpoch uint32, newSecret [32]byte) {
			n.Paths.StageAllKeys(newEpoch, newSecret)
			n.Telemetry.RecordEvent("info", "security", fmt.Sprintf("staged key epoch %d (awaiting peer confirm)", newEpoch), n.nowFn())
		},
		func() {
			n.Paths.ClearAllStagedKeys()
		},
	)
	cfg.Session.SetKeyHooks(
		func(newEpoch uint32, newSecret [32]byte) {
			n.Paths.RotateAllKeys(newEpoch, newSecret, security.KeyOverlapWindow)
			n.Telemetry.RecordEvent("info", "security", fmt.Sprintf("installed key epoch %d", newEpoch), n.nowFn())
		},
		func(confirmed uint32) {
			n.Paths.PromoteAllStagedKeys(security.KeyOverlapWindow)
			n.Telemetry.RecordEvent("info", "security", fmt.Sprintf("confirmed key epoch %d (overlap window active)", confirmed), n.nowFn())
		},
	)
	return n
}

// AddPath registers a transport path along with its per-direction tracker,
// ACK generator, congestion controller, and bottleneck group assignment.
func (n *Node) AddPath(p *path.Path, bottleneckGroup string, independent bool) error {
	// If a 2-phase KEY_UPDATE is already in progress, stage its key on the new path immediately (H-8).
	if stagedEpoch, stagedSec, pending := n.Session.PendingKeyMaterial(); pending {
		_ = p.StageKeys(stagedEpoch, stagedSec)
	}
	if err := n.Paths.Add(p); err != nil {
		return err
	}
	rt := &pathRuntime{
		p:          p,
		group:      bottleneckGroup,
		indep:      independent,
		txTracker:  feedback.NewPathTracker(p.ID, p.Epoch, n.SendDir),
		rxAck:      feedback.NewAckReceiver(p.ID, p.Epoch, n.RecvDir),
		cc:         congestion.NewPathController(p.ID, int(p.MTU.EffectiveOuterDatagram()), n.Coupling),
		lastRateAt: n.nowFn(),
	}
	n.mu.Lock()
	n.runtimes[p.ID] = rt
	n.rebuildRuntimeSliceLocked()
	n.mu.Unlock()
	if n.Session.State() == session.StateSuspended && p.IsSchedulable() {
		_ = n.Session.Transition(session.StateActive)
	}
	n.recomputeCoupling()
	n.Telemetry.RecordEvent("info", "path", fmt.Sprintf("added path %d (epoch=%d wan=%s carrier=%s)", p.ID, p.Epoch, p.WANName, p.Carrier), n.nowFn())
	return nil
}

func (n *Node) rebuildRuntimeSliceLocked() {
	s := make([]*pathRuntime, 0, len(n.runtimes))
	for _, rt := range n.runtimes {
		s = append(s, rt)
	}
	n.rtSlice.Store(&s)
}

func (n *Node) runtimeList() []*pathRuntime {
	if p := n.rtSlice.Load(); p != nil {
		return *p
	}
	return nil
}

func (n *Node) lookupRuntime(pathID uint32) *pathRuntime {
	for _, rt := range n.runtimeList() {
		if rt.p.ID == pathID {
			return rt
		}
	}
	return nil
}

// SetOnTxReady registers a non-blocking wakeup callback fired when packets are enqueued.
func (n *Node) SetOnTxReady(fn func()) {
	n.mu.Lock()
	n.onTxReady = fn
	n.mu.Unlock()
}

func (n *Node) signalTxReady() {
	if n.onTxReady != nil {
		n.onTxReady()
	}
}

// SetMgmtFrameHandler registers the callback invoked for deduplicated inbound
// remote management frames (FrameMgmtReq / FrameMgmtResp).
func (n *Node) SetMgmtFrameHandler(fn func(protocol.MgmtFrame, time.Time)) {
	n.mgmtMu.Lock()
	n.onMgmtFrame = fn
	n.mgmtMu.Unlock()
}

// SealControlOnPath seals control/probe frames on a specific registered path while
// keeping txTracker synchronized with PathCipher's PacketNumber (fixes Gateway PATH_CHALLENGE desync).
func (n *Node) SealControlOnPath(pathID uint32, frames []protocol.Frame, flags uint8, remote netip.AddrPort, now time.Time) (OutboundDatagram, bool) {
	rt := n.lookupRuntime(pathID)
	if rt == nil {
		return OutboundDatagram{}, false
	}
	return n.encryptFramesOnPath(rt, frames, flags, 0, 0, 0, 0, 0, false, true, false, remote, now)
}

// SetScheduleConfig atomically updates the path scheduling mode and optional
// per-WAN weight overrides (safe for live hot-reload).
func (n *Node) SetScheduleConfig(mode scheduler.ScheduleMode, wanWeights map[uint32]uint32) {
	n.Selector.SetMode(mode)
	if len(wanWeights) > 0 {
		cp := make(map[uint32]uint32, len(wanWeights))
		for k, v := range wanWeights {
			if v > 0 {
				cp[k] = v
			}
		}
		n.wanWeights.Store(&cp)
	} else {
		n.wanWeights.Store(nil)
	}
}

func (n *Node) effectivePathWeight(p *path.Path) uint32 {
	if wm := n.wanWeights.Load(); wm != nil {
		if w := (*wm)[p.WANID]; w > 0 {
			return w
		}
	}
	if w := p.Weight(); w > 0 {
		return w
	}
	return 1
}

// SetPriorityConfig atomically updates multi-tier WAN priority policy,
// optional per-WAN priority overrides, and the soft-saturation utilization ratio.
func (n *Node) SetPriorityConfig(policy scheduler.PriorityPolicy, wanPriorities map[uint32]uint32, overflowUtilPct float64) {
	n.Selector.SetPriorityPolicy(policy)
	if len(wanPriorities) > 0 {
		cp := make(map[uint32]uint32, len(wanPriorities))
		for k, v := range wanPriorities {
			if v > 0 {
				cp[k] = v
			}
		}
		n.wanPriorities.Store(&cp)
	} else {
		n.wanPriorities.Store(nil)
	}
	ratio := overflowUtilPct
	if ratio > 1.0 && ratio <= 100.0 {
		ratio = ratio / 100.0
	}
	if ratio <= 0 || ratio > 1.0 {
		ratio = defaultOverflowUtilRatio
	}
	n.overflowUtilBits.Store(math.Float64bits(ratio))
}

func (n *Node) overflowUtilRatio() float64 {
	if bits := n.overflowUtilBits.Load(); bits != 0 {
		if r := math.Float64frombits(bits); r > 0 && r <= 1.0 {
			return r
		}
	}
	return defaultOverflowUtilRatio
}

func (n *Node) effectivePathPriority(p *path.Path) uint32 {
	if pm := n.wanPriorities.Load(); pm != nil {
		if pr := (*pm)[p.WANID]; pr > 0 {
			return pr
		}
	}
	return p.Priority()
}

// SetPathExternalMetrics attaches a live kernel-metric provider (e.g. Linux
// TCP_INFO + SIOCOUTQ) for a CarrierNativeTCP path.
func (n *Node) SetPathExternalMetrics(pathID uint32, metricsFn func(time.Time, int) ExternalPathMetrics, rttFn func(time.Duration)) {
	n.mu.Lock()
	if rt, ok := n.runtimes[pathID]; ok {
		rt.extMetrics = metricsFn
		rt.observeRTT = rttFn
	}
	n.mu.Unlock()
}

func (n *Node) recomputeCoupling() {
	rts := n.runtimeList()
	var buf [16]congestion.PathStateInput
	inputs := buf[:0]
	for _, rt := range rts {
		if !rt.p.IsSchedulable() || rt.p.Carrier != protocol.CarrierNativeUDP {
			continue
		}
		cs := rt.cc.Snapshot()
		fs := rt.txTracker.Stats()
		inputs = append(inputs, congestion.PathStateInput{
			PathID:      rt.p.ID,
			CwndBytes:   float64(cs.CwndBytes),
			RTTSeconds:  fs.SRTT.Seconds(),
			MaxDatagram: float64(rt.p.MTU.EffectiveOuterDatagram()),
			SharedGroup: rt.group,
			Independent: rt.indep,
		})
	}
	n.Coupling.Recompute(inputs)
}

func (n *Node) sendCipher(p *path.Path) *security.PathCipher {
	if n.SendDir == protocol.DirectionUplink {
		return p.UplinkCipher
	}
	return p.DownlinkCipher
}

func (n *Node) recvCipher(p *path.Path) *security.PathCipher {
	if n.RecvDir == protocol.DirectionUplink {
		return p.UplinkCipher
	}
	return p.DownlinkCipher
}

// SubmitIPPacket ingests a complete IPv4/IPv6 packet from TUN, resolves or
// preserves its RouteBinding, assigns a directional FlowPacketNumber, and
// enqueues it into the hierarchical fair queue.
func (n *Node) SubmitIPPacket(ipPkt []byte, now time.Time) (directOut bool, err error) {
	return n.SubmitIPPacketForEgress(ipPkt, 0, now)
}

// SubmitIPPacketForEgress ingests an IPv4/IPv6 packet associated with a
// specific TUN egressID (when non-zero).
func (n *Node) SubmitIPPacketForEgress(ipPkt []byte, egressID uint32, now time.Time) (directOut bool, err error) {
	return n.SubmitOwnedIPPacketForEgress(ipPkt, nil, egressID, now)
}

// SubmitOwnedIPPacketForEgress ingests an IP packet; when poolBuf is non-nil,
// ipPkt MUST be a subslice of *poolBuf starting at PacketBufHeadroom, transferring
// ownership to the TX queue with zero copies.
func (n *Node) SubmitOwnedIPPacketForEgress(ipPkt []byte, poolBuf *[]byte, egressID uint32, now time.Time) (directOut bool, err error) {
	if n.Session.State() == session.StateClosed {
		ReleasePacketBuf(poolBuf)
		return false, session.ErrSessionClosed
	}
	meta, err := flow.ParseIPMeta(ipPkt, n.Session.NetworkDomain, 0)
	if err != nil {
		ReleasePacketBuf(poolBuf)
		return false, err
	}

	tup := flow.Tuple{
		NetworkDomain: n.Session.NetworkDomain,
		Proto:         meta.Proto,
		SrcIP:         meta.SrcIP,
		DstIP:         meta.DstIP,
		SrcPort:       meta.SrcPort,
		DstPort:       meta.DstPort,
	}

	var f *flow.Flow
	var ok bool
	if meta.IsICMPError && meta.EmbeddedTuple != nil {
		f, ok = n.Flows.LookupByTuple(*meta.EmbeddedTuple)
	}
	if !ok {
		f, ok = n.Flows.LookupByTuple(tup)
	}

	if !ok {
		if n.Role == RoleGateway {
			ReleasePacketBuf(poolBuf)
			return false, errors.New("engine: unknown downlink flow on gateway")
		}
		var dec policy.Decision
		if n.Policy != nil {
			dec = n.Policy.Evaluate(meta, now)
		} else {
			egs := n.Session.AuthorizedEgressList()
			egID, egEpoch := uint32(1), uint32(1)
			if len(egs) > 0 {
				egID, egEpoch = egs[0].EgressID, egs[0].EgressEpoch
			}
			dec = policy.Decision{
				Action:          policy.ActionEgress,
				EgressID:        egID,
				EgressEpoch:     egEpoch,
				Class:           protocol.ClassBulk,
				Delivery:        protocol.DeliveryBoundedOrdered,
				ReorderBudgetMs: 120,
				RuleID:          "default-egress",
				Reason:          "default aggregation",
			}
		}
		if dec.Action == policy.ActionBlock {
			ReleasePacketBuf(poolBuf)
			return false, errors.New("policy: blocked by " + dec.RuleID)
		}
		if egressID != 0 {
			if dec.Action == policy.ActionDirect || dec.EgressID != egressID {
				dec.Action = policy.ActionEgress
				dec.EgressID = egressID
				dec.EgressEpoch = n.resolveEgressEpoch(egressID)
				if dec.Class == 0 && dec.Delivery == 0 {
					dec.Class = protocol.ClassBulk
					dec.Delivery = protocol.DeliveryBoundedOrdered
					dec.ReorderBudgetMs = 120
				}
			}
		} else if dec.Action == policy.ActionDirect {
			ReleasePacketBuf(poolBuf)
			return true, nil
		}
		if dec.EgressEpoch == 0 {
			dec.EgressEpoch = n.resolveEgressEpoch(dec.EgressID)
		}
		binding := flow.RouteBinding{
			EgressID:        dec.EgressID,
			EgressEpoch:     dec.EgressEpoch,
			SessionTag:      n.Session.Tag,
			AllowedPaths:    dec.AllowedPaths,
			Class:           dec.Class,
			Delivery:        dec.Delivery,
			ReorderBudgetMs: dec.ReorderBudgetMs,
			FailClosed:      dec.FailClosed,
			RuleID:          dec.RuleID,
			ConfigVersion:   dec.ConfigVersion,
			Reason:          dec.Reason,
			DeviceKey:       meta.SrcIP.String(),
			OriginEdgeID:    n.LocalNodeID,
			OriginSrcIP:     meta.SrcIP.Unmap(),
			HopBudget:       protocol.DefaultFlowHopBudget,
			ExitDisplay:     fmt.Sprintf("远端隧道出口 #%d", dec.EgressID),
		}
		if binding.OriginEdgeID == "" {
			binding.OriginEdgeID = n.Session.Credential.KeyRef
		}
		if binding.OriginEdgeID != "" {
			binding.VisitedNodes = []string{binding.OriginEdgeID}
		}
		if n.Devices != nil {
			dev := n.Devices.Resolve(meta.SrcIP)
			if dev.OriginEdgeID != "" {
				binding.OriginEdgeID = dev.OriginEdgeID
				binding.VisitedNodes = []string{dev.OriginEdgeID}
			}
			binding.DeviceID = dev.DeviceID
			binding.DeviceName = dev.DeviceName
			binding.DeviceTags = dev.Tags
			binding.TagRevision = dev.TagRevision
			binding.RequireTagRouting = dev.RequireTagRouting
			if dev.DeviceID != "" {
				binding.DeviceKey = dev.DeviceID
			}
		}
		if n.Policy != nil {
			hint := n.Policy.DNS().LookupDetailed(meta.DstIP, meta.SrcIP, now)
			if !hint.Ambiguous && hint.Domain != "" {
				binding.DomainHint = hint.Domain
				binding.DomainTTLSec = uint32(hint.TTL / time.Second)
				switch hint.Source {
				case "dns_client", "dns", "dns_cache_hit":
					binding.DomainSource = protocol.DomainSourceDNSClient
				case "dns_shared":
					binding.DomainSource = protocol.DomainSourceDNSShared
				case "sni":
					binding.DomainSource = protocol.DomainSourceSNI
				case "manual":
					binding.DomainSource = protocol.DomainSourceManual
				default:
					binding.DomainSource = protocol.DomainSourceDNSClient
				}
			}
		}
		var created bool
		f, created, err = n.Flows.GetOrCreate(tup, binding, now)
		if err != nil {
			ReleasePacketBuf(poolBuf)
			n.Telemetry.AddQueueDrop(1)
			return false, err
		}
		if created {
			cid := n.Session.Control.NextID()
			fo := n.buildFlowOpen(cid, f.ID, binding)
			n.Session.Control.Enqueue(cid, fo.Encode(), now)
		}
	}

	binding := f.FastBinding()
	if n.Role == RoleGateway {
		if egressID != 0 && binding.EgressID != egressID {
			ReleasePacketBuf(poolBuf)
			return false, session.ErrUnauthorizedEgress
		}
		if len(n.Session.Credential.AllowedPrefixes) == 0 || !n.Session.Credential.AllowsSourcePrefix(meta.DstIP) {
			ReleasePacketBuf(poolBuf)
			return false, session.ErrUnauthorizedSource
		}
	}
	if err := n.enqueueFlowPacketOwned(f, binding, ipPkt, poolBuf, now); err != nil {
		return false, err
	}
	return false, nil
}

func (n *Node) resolveEgressEpoch(egressID uint32) uint32 {
	for _, eg := range n.Session.AuthorizedEgressList() {
		if eg.EgressID == egressID && eg.EgressEpoch > 0 {
			return eg.EgressEpoch
		}
	}
	return 1
}

// StepTransmit drives PTO/loss timers, control/ACK emission, and EAT data scheduling.
func (n *Node) StepTransmit(now time.Time, maxDatagrams int) []OutboundDatagram {
	if maxDatagrams <= 0 {
		maxDatagrams = 64
	}
	var out []OutboundDatagram
	if used := n.Queue.UsedBytes(); used > 0 {
		capHint := used/1024 + 4
		if capHint > maxDatagrams {
			capHint = maxDatagrams
		}
		out = make([]OutboundDatagram, 0, capHint)
	}
	return n.StepTransmitInto(out, now, maxDatagrams)
}

// StepTransmitInto appends outbound datagrams into caller-owned slice out to avoid allocations.
func (n *Node) StepTransmitInto(out []OutboundDatagram, now time.Time, maxDatagrams int) []OutboundDatagram {
	if maxDatagrams <= 0 {
		maxDatagrams = 64
	}
	if n.Session.State() == session.StateClosed {
		return out[:0]
	}
	out = out[:0]

	// 1. Check loss timeouts, PTO probes, validation retries, and budget leases
	// at most every 5ms so high-frequency event-driven TX bursts stay lean.
	nowNs := now.UnixNano()
	lastTimer := n.lastTimerCheckNs.Load()
	if lastTimer == 0 || nowNs-lastTimer >= int64(5*time.Millisecond) {
		if n.lastTimerCheckNs.CompareAndSwap(lastTimer, nowNs) {
			out = n.processLossAndPTOInto(out, now)
			n.Budgets.EnforceLeaseExpiry(now)
		}
	}

	// 2. Emit pending ACKs, reliable control frames, and MTU probes.
	out = n.emitControlAndAcksInto(out, now)

	// 3. Dequeue data packets and schedule over eligible paths via EAT.
	const maxDeferred = 8
	var deferredBuf [maxDeferred]scheduler.PacketItem
	deferred := deferredBuf[:0]
	var candBuf [16]scheduler.PathCandidate

	for len(out) < maxDatagrams {
		item, ok := n.Queue.Dequeue()
		if !ok {
			break
		}
		candidates := n.buildCandidatesInto(candBuf[:0], item.EgressID, len(item.Payload), now)
		if len(candidates) == 0 {
			deferred = append(deferred, item)
			break
		}
		sel := n.Selector.SelectFast(item, candidates, now)
		if !sel.Selected {
			if sel.Unroutable {
				ReleasePacketBuf(item.PoolBuf)
				n.Telemetry.AddQueueDrop(1)
				continue
			}
			deferred = append(deferred, item)
			if len(deferred) >= maxDeferred {
				break
			}
			continue
		}

		rt := n.lookupRuntime(sel.PathID)
		if rt == nil {
			ReleasePacketBuf(item.PoolBuf)
			continue
		}

		before := len(out)
		// Check realtime dup eligibility BEFORE sealItemOnPath consumes item.PoolBuf in-place.
		wantDup := !item.IsRepair && !item.IsDuplicate && item.Class == protocol.ClassRealtime &&
			n.Recovery.CanDuplicateRealtime(item.Class, len(item.Payload), now)
		var dupPayload []byte
		if wantDup {
			dupPayload = append([]byte(nil), item.Payload...)
		}
		out = n.sealItemOnPathInto(out, rt, &item, now)
		if len(out) == before {
			deferred = append(deferred, item)
			if len(deferred) >= maxDeferred {
				break
			}
			continue
		}

		if wantDup {
			dupItem := item
			dupItem.Payload = dupPayload
			dupItem.PoolBuf = nil
			dupItem.IsDuplicate = true
			dupItem.ExcludePathID = sel.PathID
			sel2 := n.Selector.SelectFast(dupItem, candidates, now)
			if sel2.Selected && sel2.PathID != sel.PathID {
				if rt2 := n.lookupRuntime(sel2.PathID); rt2 != nil {
					b2 := len(out)
					out = n.sealItemOnPathInto(out, rt2, &dupItem, now)
					if len(out) > b2 {
						n.Recovery.RecordDuplicateRealtime(len(dupPayload), now)
						n.Telemetry.AddDuplicate(len(dupPayload))
					}
				}
			}
		}
	}
	for i := len(deferred) - 1; i >= 0; i-- {
		n.Queue.RequeueFront(deferred[i])
	}

	return out
}

func (n *Node) buildCandidatesInto(dst []scheduler.PathCandidate, egressID uint32, payloadLen int, now time.Time) []scheduler.PathCandidate {
	rts := n.runtimeList()
	cands := dst[:0]
	uplink := n.SendDir == protocol.DirectionUplink
	for _, rt := range rts {
		st := rt.p.State()
		schedulable := st == path.StateActive || st == path.StateWarmup || st == path.StateDegraded
		if rt.p.Carrier == protocol.CarrierNativeTCP {
			wireNeed := payloadLen + protocol.FrameHeaderSize + protocol.IPDataHeaderSize + 18
			var em ExternalPathMetrics
			if rt.extMetrics != nil {
				em = rt.extMetrics(now, wireNeed)
			} else {
				em = ExternalPathMetrics{
					SRTT:            20 * time.Millisecond,
					RTTVar:          5 * time.Millisecond,
					MinRTT:          20 * time.Millisecond,
					OneWayDelay:     10 * time.Millisecond,
					DeliveryRateBps: 80_000_000,
					PacingRateBps:   80_000_000,
					CwndBytes:       96 * 1024,
					CanSend:         true,
				}
			}
			refRate := max(em.PacingRateBps, em.DeliveryRateBps)
			budgetOK, effRate := n.Budgets.CheckAndRate(rt.p.WANID, rt.group, egressID, uplink, wireNeed, refRate, now)
			if effRate <= 0 {
				effRate = refRate
			}
			utilRatio := n.overflowUtilRatio()
			softSat := rt.isSoftCapSaturated(wireNeed, rt.p.SoftCapBps(), utilRatio, now)
			if !softSat && em.CwndBytes > 0 {
				if em.InFlightBytes >= int(float64(em.CwndBytes)*0.70) {
					softSat = true
				} else if effRate > 0 {
					drainSec := float64(em.InFlightBytes) / math.Max(effRate/8.0, 64*1024)
					if drainSec >= 0.020 {
						softSat = true
					}
				}
			}
			cands = append(cands, scheduler.PathCandidate{
				PathID:           rt.p.ID,
				WANID:            rt.p.WANID,
				Priority:         n.effectivePathPriority(rt.p),
				Weight:           n.effectivePathWeight(rt.p),
				Carrier:          rt.p.Carrier,
				Schedulable:      schedulable,
				CwndAvailable:    em.CanSend,
				BudgetAvailable:  budgetOK,
				PacingBlocked:    false,
				SoftSaturated:    softSat,
				NextSendAt:       now,
				EffectiveRateBps: effRate,
				OneWayDelay:      em.OneWayDelay,
				RTTVar:           em.RTTVar,
				LossRate:         em.LossRate,
				MaxInnerPayload:  protocol.MaxInnerIPPacket,
				InFlightBytes:    em.InFlightBytes,
				CwndBytes:        em.CwndBytes,
				Degraded:         st == path.StateDegraded,
			})
			continue
		}
		maxPayload := rt.p.MTU.MaxInnerPayload()
		wireNeed := payloadLen + protocol.OuterOverhead + protocol.IPDataHeaderSize
		if maxPayload > 0 && payloadLen > maxPayload {
			frags := (payloadLen + maxPayload - 5) / max(maxPayload-4, 256)
			wireNeed = payloadLen + frags*(protocol.OuterOverhead+protocol.FrameHeaderSize+protocol.IPFragmentHeaderSize)
		}
		ccSt := rt.cc.SchedStateSnapshot(now, wireNeed)
		fbStats := rt.txTracker.Stats()
		cwndOK := true
		pacingBlocked := false
		nextSend := now
		if rt.p.Carrier == protocol.CarrierNativeUDP {
			cwndOK = ccSt.CanSend
			nextSend = ccSt.NextSendAt
			pacingBlocked = nextSend.After(now.Add(ccSt.BurstLead))
		}
		budgetOK, effRate := n.Budgets.CheckAndRate(rt.p.WANID, rt.group, egressID, uplink, wireNeed, ccSt.PacingRateBps, now)
		if effRate <= 0 {
			effRate = ccSt.PacingRateBps
		}
		utilRatio := n.overflowUtilRatio()
		softSat := rt.isSoftCapSaturated(wireNeed, rt.p.SoftCapBps(), utilRatio, now)
		if !softSat && rt.p.Carrier == protocol.CarrierNativeUDP && ccSt.CwndBytes > 0 {
			if ccSt.InFlightBytes >= int(float64(ccSt.CwndBytes)*0.75) {
				softSat = true
			} else if effRate > 0 {
				drainSec := float64(ccSt.InFlightBytes) / math.Max(effRate/8.0, 64*1024)
				if drainSec >= 0.020 {
					softSat = true
				}
			}
		}
		cands = append(cands, scheduler.PathCandidate{
			PathID:           rt.p.ID,
			WANID:            rt.p.WANID,
			Priority:         n.effectivePathPriority(rt.p),
			Weight:           n.effectivePathWeight(rt.p),
			Carrier:          rt.p.Carrier,
			Schedulable:      schedulable,
			CwndAvailable:    cwndOK,
			BudgetAvailable:  budgetOK,
			PacingBlocked:    pacingBlocked,
			SoftSaturated:    softSat,
			NextSendAt:       nextSend,
			EffectiveRateBps: effRate,
			OneWayDelay:      fbStats.OneWayDelayEst,
			RTTVar:           fbStats.RTTVar,
			LossRate:         fbStats.LossRate,
			MaxInnerPayload:  maxPayload,
			InFlightBytes:    ccSt.InFlightBytes,
			CwndBytes:        ccSt.CwndBytes,
			Degraded:         st == path.StateDegraded || rt.p.Carrier == protocol.CarrierTCPDegraded,
		})
	}
	return cands
}

func (n *Node) sealItemOnPathInto(out []OutboundDatagram, rt *pathRuntime, item *scheduler.PacketItem, now time.Time) []OutboundDatagram {
	maxInner := rt.p.MTU.MaxInnerPayload()
	if maxInner < 256 {
		maxInner = 256
	}

	var dataFlags uint8
	if item.IsRepair {
		dataFlags |= protocol.DataFlagRepair
	}
	if item.IsDuplicate {
		dataFlags |= protocol.DataFlagDuplicate
	}

	var extraBuf [1]protocol.Frame
	extraFrames := extraBuf[:0]
	if !item.FlowAccepted && n.Role == RoleEdge {
		f := item.Flow
		if f == nil {
			f, _ = n.Flows.LookupByID(item.FlowID)
		}
		if f != nil && !f.IsAccepted() {
			b := f.FastBinding()
			extraFrames = append(extraFrames, protocol.FlowOpen{
				ControlMsgID:    0,
				FlowID:          f.ID,
				EgressID:        b.EgressID,
				EgressEpoch:     b.EgressEpoch,
				Class:           b.Class,
				Delivery:        b.Delivery,
				ReorderBudgetMs: b.ReorderBudgetMs,
			}.Encode())
		}
	}

	assignFPN := func() uint64 {
		if item.FlowPacketNumber != 0 {
			return item.FlowPacketNumber
		}
		if item.Flow != nil {
			item.FlowPacketNumber = item.Flow.NextFPN(n.SendDir)
		} else if f, ok := n.Flows.LookupByID(item.FlowID); ok {
			item.FlowPacketNumber = f.NextFPN(n.SendDir)
		}
		return item.FlowPacketNumber
	}

	// Single fragment repair.
	if item.TotalLength > 0 {
		var scratch [PacketBufSize]byte
		plain, err := protocol.AppendIPFragmentFrame(scratch[:0], protocol.IPFragment{
			FlowID:           item.FlowID,
			FlowPacketNumber: item.FlowPacketNumber,
			TotalLength:      item.TotalLength,
			FragOffset:       item.FragOffset,
			Class:            item.Class,
			Flags:            dataFlags,
			Payload:          item.Payload,
		})
		if err != nil {
			ReleasePacketBuf(item.PoolBuf)
			return out
		}
		if dg, ok := n.encryptRawPayloadOnPath(rt, plain, nil, protocol.OuterFlagAckEliciting, item.EgressID, item.FlowID, item.FlowPacketNumber, item.FragOffset, item.TotalLength, item.IsRepair, false, false, netip.AddrPort{}, now); ok {
			ReleasePacketBuf(item.PoolBuf)
			return append(out, dg)
		}
		return out
	}

	extraOverhead := 0
	for _, ef := range extraFrames {
		extraOverhead += protocol.FrameHeaderSize + len(ef.Body)
	}

	// Fast path: single unfragmented IP_DATA on native UDP with no extraFrames.
	// Uses OuterFlagSingleData + in-place encryption inside item.PoolBuf (ZERO copies, ZERO allocs!).
	if len(extraFrames) == 0 && len(item.Payload) <= maxInner && rt.p.Carrier == protocol.CarrierNativeUDP {
		if dg, ok := n.sealSingleIPDataFast(rt, item, dataFlags, now); ok {
			return append(out, dg)
		}
		return out
	}

	if len(item.Payload)+extraOverhead <= maxInner || rt.p.Carrier == protocol.CarrierTCPDegraded || rt.p.Carrier == protocol.CarrierNativeTCP {
		fpn := assignFPN()
		var scratch [PacketBufSize]byte
		plain := scratch[:0]
		var err error
		for _, ef := range extraFrames {
			plain, err = protocol.AppendFrame(plain, ef)
			if err != nil {
				ReleasePacketBuf(item.PoolBuf)
				return out
			}
		}
		plain, err = protocol.AppendIPDataFrame(plain, protocol.IPData{
			FlowID:           item.FlowID,
			FlowPacketNumber: fpn,
			Class:            item.Class,
			Flags:            dataFlags,
			Payload:          item.Payload,
		})
		if err != nil {
			ReleasePacketBuf(item.PoolBuf)
			return out
		}
		if dg, ok := n.encryptRawPayloadOnPath(rt, plain, nil, protocol.OuterFlagAckEliciting, item.EgressID, item.FlowID, fpn, 0, 0, item.IsRepair, false, false, netip.AddrPort{}, now); ok {
			if !item.IsRepair && !item.IsDuplicate && rt.p.Carrier == protocol.CarrierNativeUDP {
				n.Recovery.Track(recovery.Entry{
					ID:           recovery.PacketID{FlowID: item.FlowID, FlowPacketNumber: fpn},
					Class:        item.Class,
					EgressID:     item.EgressID,
					OriginalPath: rt.p.ID,
					Payload:      item.Payload,
				}, now)
			}
			ReleasePacketBuf(item.PoolBuf)
			return append(out, dg)
		}
		return out
	}

	// Encapsulation-layer fragmentation: pre-check aggregate cwnd & budget across ALL fragments.
	maxFragPayload := maxInner - 4
	parts, offsets, err := reassembly.SplitPacket(item.Payload, maxFragPayload)
	if err != nil {
		ReleasePacketBuf(item.PoolBuf)
		n.Telemetry.AddQueueDrop(1)
		return out
	}
	totalWire := 0
	for i, part := range parts {
		totalWire += protocol.OuterOverhead + protocol.FrameHeaderSize + protocol.IPFragmentHeaderSize + len(part)
		if i == 0 && len(extraFrames) > 0 && len(part)+extraOverhead <= maxFragPayload {
			totalWire += extraOverhead
		}
	}
	uplink := n.SendDir == protocol.DirectionUplink
	if rt.p.Carrier == protocol.CarrierNativeUDP && !rt.cc.CanSend(totalWire) {
		return out
	}
	if !n.Budgets.CanAdmit(rt.p.WANID, rt.group, item.EgressID, uplink, totalWire, now) {
		return out
	}

	fpn := assignFPN()
	var scratch [PacketBufSize]byte
	emitted := false
	for i, part := range parts {
		plain := scratch[:0]
		if i == 0 && len(extraFrames) > 0 && len(part)+extraOverhead <= maxFragPayload {
			for _, ef := range extraFrames {
				plain, err = protocol.AppendFrame(plain, ef)
				if err != nil {
					break
				}
			}
		}
		plain, err = protocol.AppendIPFragmentFrame(plain, protocol.IPFragment{
			FlowID:           item.FlowID,
			FlowPacketNumber: fpn,
			TotalLength:      uint16(len(item.Payload)),
			FragOffset:       offsets[i],
			Class:            item.Class,
			Flags:            dataFlags,
			Payload:          part,
		})
		if err != nil {
			continue
		}
		dg, ok := n.encryptRawPayloadOnPath(rt, plain, nil, protocol.OuterFlagAckEliciting, item.EgressID, item.FlowID, fpn, offsets[i], uint16(len(item.Payload)), item.IsRepair, false, false, netip.AddrPort{}, now)
		if !ok {
			break
		}
		emitted = true
		out = append(out, dg)
		if !item.IsRepair && !item.IsDuplicate && rt.p.Carrier == protocol.CarrierNativeUDP {
			n.Recovery.Track(recovery.Entry{
				ID:           recovery.PacketID{FlowID: item.FlowID, FlowPacketNumber: fpn, FragOffset: offsets[i]},
				TotalLength:  uint16(len(item.Payload)),
				Class:        item.Class,
				EgressID:     item.EgressID,
				OriginalPath: rt.p.ID,
				Payload:      part,
			}, now)
		}
	}
	if emitted {
		ReleasePacketBuf(item.PoolBuf)
	}
	return out
}

// sealSingleIPDataFast encodes & encrypts a single unfragmented IP_DATA packet
// using OuterFlagSingleData. When item.PoolBuf is present, both the 17-byte IPData
// header and AES-GCM ciphertext are written IN-PLACE with ZERO heap allocations!
func (n *Node) sealSingleIPDataFast(rt *pathRuntime, item *scheduler.PacketItem, dataFlags uint8, now time.Time) (OutboundDatagram, bool) {
	payLen := len(item.Payload)
	plainLen := protocol.IPDataHeaderSize + payLen
	wireLen := plainLen + protocol.OuterOverhead
	uplink := n.SendDir == protocol.DirectionUplink

	dest := rt.p.Remote()
	if !rt.p.AllowUnverifiedTx(wireLen) {
		return OutboundDatagram{}, false
	}
	if !rt.cc.CanSend(wireLen) {
		return OutboundDatagram{}, false
	}
	if !n.Budgets.Admit(rt.p.WANID, rt.group, item.EgressID, uplink, wireLen, now) {
		return OutboundDatagram{}, false
	}

	// Assign FPN only after admission succeeds so queue drops never create phantom FPN gaps.
	fpn := item.FlowPacketNumber
	if fpn == 0 {
		if item.Flow != nil {
			fpn = item.Flow.NextFPN(n.SendDir)
		} else if f, ok := n.Flows.LookupByID(item.FlowID); ok {
			fpn = f.NextFPN(n.SendDir)
		}
		item.FlowPacketNumber = fpn
	}

	// Track recovery BEFORE in-place encryption overwrites item.Payload!
	if !item.IsRepair && !item.IsDuplicate {
		n.Recovery.Track(recovery.Entry{
			ID:           recovery.PacketID{FlowID: item.FlowID, FlowPacketNumber: fpn},
			Class:        item.Class,
			EgressID:     item.EgressID,
			OriginalPath: rt.p.ID,
			Payload:      item.Payload,
		}, now)
	}

	var plain []byte
	var dst []byte
	outPool := item.PoolBuf
	if outPool != nil && len(*outPool) >= PacketBufHeadroom+payLen+protocol.AuthTagSize {
		buf := *outPool
		// Write 17B IPData header directly before item.Payload at [PacketBufHeadroom-17 : PacketBufHeadroom].
		plainStart := PacketBufHeadroom - protocol.IPDataHeaderSize
		hdrStart := plainStart - protocol.OuterHeaderSize
		plain = buf[plainStart : PacketBufHeadroom+payLen]
		plain[0] = byte(item.FlowID >> 56)
		plain[1] = byte(item.FlowID >> 48)
		plain[2] = byte(item.FlowID >> 40)
		plain[3] = byte(item.FlowID >> 32)
		plain[4] = byte(item.FlowID >> 24)
		plain[5] = byte(item.FlowID >> 16)
		plain[6] = byte(item.FlowID >> 8)
		plain[7] = byte(item.FlowID)
		plain[8] = byte(fpn >> 56)
		plain[9] = byte(fpn >> 48)
		plain[10] = byte(fpn >> 40)
		plain[11] = byte(fpn >> 32)
		plain[12] = byte(fpn >> 24)
		plain[13] = byte(fpn >> 16)
		plain[14] = byte(fpn >> 8)
		plain[15] = byte(fpn)
		plain[16] = (uint8(item.Class) << 4) | (dataFlags & 0x0f)
		// Seal in-place starting at hdrStart; AEAD dst overlaps plain cleanly at [plainStart:].
		dst = buf[hdrStart:hdrStart]
	} else {
		var err error
		var scratch [PacketBufSize]byte
		plain, err = protocol.AppendIPDataBody(scratch[:0], protocol.IPData{
			FlowID:           item.FlowID,
			FlowPacketNumber: fpn,
			Class:            item.Class,
			Flags:            dataFlags,
			Payload:          item.Payload,
		})
		if err != nil {
			return OutboundDatagram{}, false
		}
		if wireLen <= PacketBufSize {
			outPool = AcquirePacketBuf()
			dst = (*outPool)[:0]
		}
	}

	outerFlags := protocol.OuterFlagAckEliciting | protocol.OuterFlagSingleData
	rt.txMu.Lock()
	cipher := n.sendCipher(rt.p)
	wire, pn, _, err := cipher.Seal(outerFlags, plain, dst)
	if err != nil {
		rt.txMu.Unlock()
		ReleasePacketBuf(outPool)
		if errors.Is(err, security.ErrKeyExhausted) {
			_ = n.Session.Transition(session.StateClosed)
			n.Telemetry.RecordEvent("error", "security", "key exhausted before rotation completed; closing session", now)
		}
		return OutboundDatagram{}, false
	}
	evicted := rt.txTracker.OnPacketSent(feedback.SentPacket{
		PacketNumber:     pn,
		SentAt:           now,
		WireBytes:        len(wire),
		AckEliciting:     true,
		InFlight:         true,
		FlowID:           item.FlowID,
		FlowPacketNumber: fpn,
		IsRepair:         item.IsRepair,
	})
	if evicted > 0 {
		rt.cc.ReleaseInFlight(evicted)
	}
	rt.cc.OnPacketSent(now, len(wire), true)
	rt.txMu.Unlock()

	rt.txWire.Add(uint64(len(wire)))
	rt.consumeSoftCap(len(wire), rt.p.SoftCapBps(), n.overflowUtilRatio(), now)
	rt.p.RecordTx(now)
	n.Telemetry.AddOuterWire(uplink, len(wire))
	if item.IsRepair {
		n.Telemetry.AddRepair(len(wire))
	}
	return OutboundDatagram{
		PathID:     rt.p.ID,
		WANID:      rt.p.WANID,
		RemoteAddr: dest,
		Wire:       wire,
		PoolBuf:    outPool,
		Carrier:    protocol.CarrierNativeUDP,
	}, true
}

func (n *Node) encryptFramesOnPath(
	rt *pathRuntime,
	frames []protocol.Frame,
	outerFlags uint8,
	egressID uint32,
	flowID uint64,
	fpn uint64,
	fragOff uint16,
	totalLen uint16,
	isRepair bool,
	isControl bool,
	isProbe bool,
	overrideRemote netip.AddrPort,
	now time.Time,
) (OutboundDatagram, bool) {
	var scratch [PacketBufSize]byte
	plain := scratch[:0]
	var err error
	for _, f := range frames {
		plain, err = protocol.AppendFrame(plain, f)
		if err != nil {
			return OutboundDatagram{}, false
		}
	}
	return n.encryptRawPayloadOnPath(rt, plain, nil, outerFlags, egressID, flowID, fpn, fragOff, totalLen, isRepair, isControl, isProbe, overrideRemote, now)
}

func (n *Node) encryptRawPayloadOnPath(
	rt *pathRuntime,
	plain []byte,
	poolBuf *[]byte,
	outerFlags uint8,
	egressID uint32,
	flowID uint64,
	fpn uint64,
	fragOff uint16,
	totalLen uint16,
	isRepair bool,
	isControl bool,
	isProbe bool,
	overrideRemote netip.AddrPort,
	now time.Time,
) (OutboundDatagram, bool) {
	uplink := n.SendDir == protocol.DirectionUplink
	if rt.p.Carrier == protocol.CarrierTCPDegraded || rt.p.Carrier == protocol.CarrierNativeTCP {
		if !isControl && !n.Budgets.Admit(rt.p.WANID, rt.group, egressID, uplink, len(plain), now) {
			return OutboundDatagram{}, false
		}
		var wire []byte
		var outPool *[]byte
		if len(plain) <= PacketBufSize {
			outPool = AcquirePacketBuf()
			wire = append((*outPool)[:0], plain...)
		} else {
			wire = append([]byte(nil), plain...)
		}
		rt.txWire.Add(uint64(len(wire)))
		rt.p.RecordTx(now)
		n.Telemetry.AddOuterWire(uplink, len(wire))
		if isControl {
			n.Telemetry.AddControl(len(wire))
		}
		return OutboundDatagram{
			PathID:     rt.p.ID,
			WANID:      rt.p.WANID,
			RemoteAddr: rt.p.Remote(),
			Wire:       wire,
			PoolBuf:    outPool,
			Carrier:    rt.p.Carrier,
		}, true
	}

	wireLen := len(plain) + protocol.OuterOverhead
	dest := rt.p.Remote()
	if overrideRemote.IsValid() && overrideRemote != dest {
		if !rt.p.AllowCandidateTx(overrideRemote, wireLen) {
			return OutboundDatagram{}, false
		}
		dest = overrideRemote
	} else {
		if !rt.p.AllowUnverifiedTx(wireLen) {
			return OutboundDatagram{}, false
		}
	}

	if !isControl && !isProbe {
		if !rt.cc.CanSend(wireLen) {
			return OutboundDatagram{}, false
		}
		if !n.Budgets.Admit(rt.p.WANID, rt.group, egressID, uplink, wireLen, now) {
			return OutboundDatagram{}, false
		}
	}

	var dst []byte
	outPool := poolBuf
	if outPool == nil && wireLen <= PacketBufSize {
		outPool = AcquirePacketBuf()
		dst = (*outPool)[:0]
	}

	rt.txMu.Lock()
	cipher := n.sendCipher(rt.p)
	wire, pn, _, err := cipher.Seal(outerFlags, plain, dst)
	if err != nil {
		rt.txMu.Unlock()
		if poolBuf == nil {
			ReleasePacketBuf(outPool)
		}
		if errors.Is(err, security.ErrKeyExhausted) {
			_ = n.Session.Transition(session.StateClosed)
			n.Telemetry.RecordEvent("error", "security", "key exhausted before rotation completed; closing session", now)
		}
		return OutboundDatagram{}, false
	}

	ackEliciting := (outerFlags & protocol.OuterFlagAckEliciting) != 0
	inFlight := ackEliciting && !isProbe
	evicted := rt.txTracker.OnPacketSent(feedback.SentPacket{
		PacketNumber:     pn,
		SentAt:           now,
		WireBytes:        len(wire),
		AckEliciting:     ackEliciting,
		InFlight:         inFlight,
		IsProbe:          isProbe,
		FlowID:           flowID,
		FlowPacketNumber: fpn,
		FragOffset:       fragOff,
		TotalLength:      totalLen,
		IsRepair:         isRepair,
		IsControl:        isControl,
	})
	if evicted > 0 {
		rt.cc.ReleaseInFlight(evicted)
	}
	rt.cc.OnPacketSent(now, len(wire), inFlight)
	rt.txMu.Unlock()
	rt.txWire.Add(uint64(len(wire)))
	rt.consumeSoftCap(len(wire), rt.p.SoftCapBps(), n.overflowUtilRatio(), now)
	rt.p.RecordTx(now)
	n.Telemetry.AddOuterWire(uplink, len(wire))
	if isRepair {
		n.Telemetry.AddRepair(len(wire))
	}
	if isControl {
		n.Telemetry.AddControl(len(wire))
	}
	return OutboundDatagram{
		PathID:     rt.p.ID,
		WANID:      rt.p.WANID,
		RemoteAddr: dest,
		Wire:       wire,
		PoolBuf:    outPool,
		Carrier:    protocol.CarrierNativeUDP,
	}, true
}

func (n *Node) selectControlPathsInto(dst []*pathRuntime) []*pathRuntime {
	rts := n.runtimeList()
	var udpOtherBuf [16]*pathRuntime
	var tcpOtherBuf [16]*pathRuntime
	activeClean := dst[:0]
	udpOther := udpOtherBuf[:0]
	tcpOther := tcpOtherBuf[:0]
	for _, rt := range rts {
		st := rt.p.State()
		if st != path.StateActive && st != path.StateWarmup && st != path.StateDegraded {
			continue
		}
		if rt.p.Carrier == protocol.CarrierTCPDegraded {
			tcpOther = append(tcpOther, rt)
			continue
		}
		if st == path.StateActive && rt.txTracker.Stats().PTOCount == 0 {
			activeClean = append(activeClean, rt)
		} else {
			udpOther = append(udpOther, rt)
		}
	}
	pool := activeClean
	if len(pool) == 0 && len(udpOther) > 0 {
		pool = append(dst[:0], udpOther...)
	}
	if len(pool) == 0 && len(tcpOther) > 0 {
		pool = append(dst[:0], tcpOther...)
	}
	for i := 1; i < len(pool); i++ {
		for j := i; j > 0 && controlPathScore(pool[j]) < controlPathScore(pool[j-1]); j-- {
			pool[j], pool[j-1] = pool[j-1], pool[j]
		}
	}
	return pool
}

func controlPathScore(rt *pathRuntime) float64 {
	fb := rt.txTracker.Stats()
	score := float64(max(fb.SRTT, time.Millisecond)) * (1.0 + 10.0*fb.LossRate)
	if rt.p.State() == path.StateDegraded {
		score *= 4.0
	}
	if rt.p.Carrier == protocol.CarrierTCPDegraded {
		score *= 8.0
	}
	return score
}

func (n *Node) emitControlAndAcksInto(out []OutboundDatagram, now time.Time) []OutboundDatagram {
	rts := n.runtimeList()
	if len(rts) == 0 {
		return out
	}

	var ctrlPathBuf [16]*pathRuntime
	var ctrlPaths []*pathRuntime
	var bestHealthy *pathRuntime
	ensureCtrlPaths := func() {
		if ctrlPaths == nil {
			ctrlPaths = n.selectControlPathsInto(ctrlPathBuf[:0])
			if len(ctrlPaths) > 0 {
				bestHealthy = ctrlPaths[0]
			}
		}
	}

	var ackRangeBuf [16]protocol.AckRange

	// Emit per-path ACKs (same-path preferred; cross-path fallback if receive path degraded/failed).
	for _, rt := range rts {
		if rt.p.Carrier != protocol.CarrierNativeUDP || !rt.rxAck.ShouldSendAck(now, false) {
			continue
		}
		target := rt
		crossPath := false
		if !target.p.IsSchedulable() {
			ensureCtrlPaths()
			if bestHealthy != nil && bestHealthy.p.Carrier == protocol.CarrierNativeUDP {
				target = bestHealthy
				crossPath = true
			}
		}
		if ack, ok := rt.rxAck.PeekAckInto(now, crossPath, ackRangeBuf[:0]); ok {
			if dg, ok := n.encryptAckOnPath(target, ack, now); ok {
				rt.rxAck.CommitAck()
				out = append(out, dg)
			}
		}
	}

	// Fast skip when no pending control frames or control ACKs exist.
	hasCtrlAcks := false
	if _, ok := n.Session.Control.PeekControlAcks(1); ok {
		hasCtrlAcks = true
	}
	if !hasCtrlAcks && n.Session.Control.PendingCount() == 0 {
		goto probes
	}

	ensureCtrlPaths()
	if bestHealthy == nil {
		return out
	}

	for burst := 0; burst < 4; burst++ {
		ctrlTarget := ctrlPaths[n.ctrlRotateIdx.Add(1)%uint64(len(ctrlPaths))]
		maxCtrlBytes := int(ctrlTarget.p.MTU.EffectiveOuterDatagram()) - protocol.OuterOverhead
		if maxCtrlBytes < 256 {
			maxCtrlBytes = 256
		}

		var ctrlFrames []protocol.Frame
		var ackIDsCount int
		usedCtrl := 0
		if ids, ok := n.Session.Control.PeekControlAcks(32); ok {
			cf := protocol.ControlAck{MsgIDs: ids}.Encode()
			if protocol.FrameHeaderSize+len(cf.Body) <= maxCtrlBytes {
				ctrlFrames = append(ctrlFrames, cf)
				ackIDsCount = len(ids)
				usedCtrl += protocol.FrameHeaderSize + len(cf.Body)
			}
		}
		due := n.Session.Control.CollectDueBounded(now, 8, maxCtrlBytes-usedCtrl)
		ctrlFrames = append(ctrlFrames, due...)
		if len(ctrlFrames) == 0 {
			break
		}
		if dg, ok := n.encryptFramesOnPath(ctrlTarget, ctrlFrames, protocol.OuterFlagAckEliciting|protocol.OuterFlagControlPriority, 0, 0, 0, 0, 0, false, true, false, netip.AddrPort{}, now); ok {
			if ackIDsCount > 0 {
				n.Session.Control.CommitControlAcks(ackIDsCount)
			}
			out = append(out, dg)
		} else {
			break
		}
		if len(due) == 0 {
			break
		}
	}

probes:
	for _, rt := range rts {
		if rt.p.State() == path.StateActive && rt.p.Carrier == protocol.CarrierNativeUDP {
			if probe, ok := rt.p.MTU.NextProbe(rt.p.ID, rt.p.Epoch, now); ok {
				if fr, err := probe.Encode(); err == nil {
					if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{fr}, protocol.OuterFlagProbe, 0, 0, 0, 0, 0, false, true, true, netip.AddrPort{}, now); ok {
						out = append(out, dg)
					}
				}
			}
		}
	}

	return out
}

// encryptAckOnPath encodes a PACKET_ACK frame directly into a pooled buffer at
// offset OuterHeaderSize and seals in-place with zero heap allocations.
func (n *Node) encryptAckOnPath(rt *pathRuntime, ack protocol.PacketAck, now time.Time) (OutboundDatagram, bool) {
	if rt.p.Carrier == protocol.CarrierTCPDegraded || rt.p.Carrier == protocol.CarrierNativeTCP {
		var scratch [600]byte
		raw, err := protocol.AppendPacketAckFrame(scratch[:0], ack)
		if err != nil {
			return OutboundDatagram{}, false
		}
		return n.encryptRawPayloadOnPath(rt, raw, nil, 0, 0, 0, 0, 0, 0, false, true, false, netip.AddrPort{}, now)
	}
	outPool := AcquirePacketBuf()
	buf := *outPool
	plain, err := protocol.AppendPacketAckFrame(buf[protocol.OuterHeaderSize:protocol.OuterHeaderSize], ack)
	if err != nil {
		ReleasePacketBuf(outPool)
		return OutboundDatagram{}, false
	}
	wireLen := len(plain) + protocol.OuterOverhead
	dest := rt.p.Remote()
	if !rt.p.AllowUnverifiedTx(wireLen) {
		ReleasePacketBuf(outPool)
		return OutboundDatagram{}, false
	}
	uplink := n.SendDir == protocol.DirectionUplink

	rt.txMu.Lock()
	cipher := n.sendCipher(rt.p)
	wire, pn, _, err := cipher.Seal(0, plain, buf[:0])
	if err != nil {
		rt.txMu.Unlock()
		ReleasePacketBuf(outPool)
		if errors.Is(err, security.ErrKeyExhausted) {
			_ = n.Session.Transition(session.StateClosed)
			n.Telemetry.RecordEvent("error", "security", "key exhausted before rotation completed; closing session", now)
		}
		return OutboundDatagram{}, false
	}
	evicted := rt.txTracker.OnPacketSent(feedback.SentPacket{
		PacketNumber: pn,
		SentAt:       now,
		WireBytes:    len(wire),
		IsControl:    true,
	})
	if evicted > 0 {
		rt.cc.ReleaseInFlight(evicted)
	}
	rt.cc.OnPacketSent(now, len(wire), false)
	rt.txMu.Unlock()

	rt.txWire.Add(uint64(len(wire)))
	rt.consumeSoftCap(len(wire), rt.p.SoftCapBps(), n.overflowUtilRatio(), now)
	rt.p.RecordTx(now)
	n.Telemetry.AddOuterWire(uplink, len(wire))
	n.Telemetry.AddControl(len(wire))
	return OutboundDatagram{
		PathID:     rt.p.ID,
		WANID:      rt.p.WANID,
		RemoteAddr: dest,
		Wire:       wire,
		PoolBuf:    outPool,
		Carrier:    protocol.CarrierNativeUDP,
	}, true
}

// HandleInboundDatagram authenticates, decrypts, and dispatches one UDP datagram.
func (n *Node) HandleInboundDatagram(remote netip.AddrPort, wire []byte, now time.Time) InboundResult {
	var res InboundResult
	n.HandleInboundDatagramInto(remote, wire, now, &res)
	return res
}

// HandleInboundDatagramInto writes inbound delivery results into caller-owned res.
func (n *Node) HandleInboundDatagramInto(remote netip.AddrPort, wire []byte, now time.Time, res *InboundResult) {
	res.Reset()
	if len(wire) <= protocol.OuterOverhead {
		res.Dropped++
		return
	}
	hdr, err := protocol.UnmarshalOuterHeader(wire[:protocol.OuterHeaderSize])
	if err != nil || hdr.SessionTag != n.Session.Tag || hdr.SessionEpoch != n.Session.Epoch || hdr.Direction != n.RecvDir {
		res.Dropped++
		return
	}
	n.HandleInboundDatagramParsedInto(hdr, remote, wire, now, res)
}

// HandleInboundDatagramParsed decrypts and dispatches a datagram whose OuterHeader
// was already parsed by the caller (e.g. Gateway demux), eliminating redundant header parsing.
func (n *Node) HandleInboundDatagramParsed(hdr protocol.OuterHeader, remote netip.AddrPort, wire []byte, now time.Time) InboundResult {
	var res InboundResult
	n.HandleInboundDatagramParsedInto(hdr, remote, wire, now, &res)
	return res
}

// HandleInboundDatagramParsedInto writes inbound delivery results into caller-owned res
// to avoid per-packet DeliverIP / ImmediateOut slice allocations on hot RX loops.
func (n *Node) HandleInboundDatagramParsedInto(hdr protocol.OuterHeader, remote netip.AddrPort, wire []byte, now time.Time, res *InboundResult) {
	res.Reset()
	rt := n.lookupRuntime(hdr.PathID)
	if rt == nil || rt.p.Epoch != hdr.PathEpoch {
		res.Dropped++
		return
	}

	cipher := n.recvCipher(rt.p)
	plainLen := len(wire) - protocol.OuterOverhead
	var plainDst []byte
	var plainPool *[]byte
	if plainLen <= PacketBufSize {
		plainPool = AcquirePacketBuf()
		plainDst = (*plainPool)[:0]
	}
	plain, err := cipher.OpenHeader(hdr, wire, plainDst)
	if err != nil {
		ReleasePacketBuf(plainPool)
		res.Dropped++
		return
	}
	if n.Session.IsKeyUpdatePending() {
		n.Session.PromoteOnPeerEpoch(hdr.KeyEpoch)
	}

	rt.rxWire.Add(uint64(len(wire)))
	n.Telemetry.AddOuterWire(n.RecvDir == protocol.DirectionUplink, len(wire))
	rt.p.RecordRx(len(wire), now)

	ackEliciting := (hdr.Flags & protocol.OuterFlagAckEliciting) != 0
	rt.rxAck.OnPacketReceived(hdr.PacketNumber, ackEliciting, now)

	immediateAck := (hdr.Flags & (protocol.OuterFlagControlPriority | protocol.OuterFlagProbe)) != 0

	// Fast path: single raw IP_DATA payload (no 4B FrameHeader, zero []Frame allocation!).
	if (hdr.Flags & protocol.OuterFlagSingleData) != 0 {
		m, err := protocol.DecodeIPData(plain)
		if err != nil {
			ReleasePacketBuf(plainPool)
			res.Dropped++
			return
		}
		n.deliverLogicalPacket(rt, m.FlowID, m.FlowPacketNumber, m.Payload, plainPool, now, res)
		if len(res.DeliverIP) == 0 {
			ReleasePacketBuf(plainPool)
		}
	} else {
		var frameBuf [8]protocol.Frame
		frames, err := protocol.DecodeFramesInto(plain, frameBuf[:0])
		if err != nil {
			ReleasePacketBuf(plainPool)
			res.Dropped++
			return
		}
		for _, fr := range frames {
			n.handleFrame(rt, remote, len(wire), fr, plainPool, now, res)
		}
		if len(res.DeliverIP) == 0 {
			ReleasePacketBuf(plainPool)
		}
	}

	// Safe NAT rebinding check with 3x anti-amplification on candidate address.
	if remote.IsValid() {
		if curRemote := rt.p.Remote(); curRemote.IsValid() && remote != curRemote {
			if candCh, shouldSend, err := rt.p.BeginCandidateRebind(remote, len(wire), now); err == nil && shouldSend {
				if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{candCh.Encode()}, protocol.OuterFlagProbe, 0, 0, 0, 0, 0, false, true, true, remote, now); ok {
					res.ImmediateOut = append(res.ImmediateOut, dg)
				}
			}
		}
	}

	if rt.rxAck.ShouldSendAck(now, immediateAck) {
		target := rt
		crossPath := false
		if !target.p.IsSchedulable() {
			var ctrlBuf [16]*pathRuntime
			if ctrls := n.selectControlPathsInto(ctrlBuf[:0]); len(ctrls) > 0 && ctrls[0].p.Carrier == protocol.CarrierNativeUDP {
				target = ctrls[0]
				crossPath = true
			}
		}
		var ackRangeBuf [16]protocol.AckRange
		if ack, ok := rt.rxAck.PeekAckInto(now, crossPath, ackRangeBuf[:0]); ok {
			if dg, ok := n.encryptAckOnPath(target, ack, now); ok {
				rt.rxAck.CommitAck()
				res.ImmediateOut = append(res.ImmediateOut, dg)
			}
		}
	}
}

// HandleDegradedFrames processes decrypted inner frames received over a tcpfallback.Carrier.
func (n *Node) HandleDegradedFrames(pathID uint32, plain []byte, now time.Time) InboundResult {
	return n.HandleStreamFrames(pathID, plain, now)
}

// HandleNativeTCPFrames processes decrypted coalesced inner frames received over a nativetcp.PathConn.
func (n *Node) HandleNativeTCPFrames(pathID uint32, plain []byte, now time.Time) InboundResult {
	return n.HandleStreamFrames(pathID, plain, now)
}

// HandleStreamFrames processes decrypted inner frames received over any reliable
// stream carrier (CarrierNativeTCP or CarrierTCPDegraded).
func (n *Node) HandleStreamFrames(pathID uint32, plain []byte, now time.Time) InboundResult {
	var res InboundResult
	rt := n.lookupRuntime(pathID)
	if rt == nil {
		res.Dropped++
		return res
	}
	rt.rxWire.Add(uint64(len(plain)))
	n.Telemetry.AddOuterWire(n.RecvDir == protocol.DirectionUplink, len(plain))
	rt.p.RecordRx(len(plain), now)
	var frameBuf [32]protocol.Frame
	frames, err := protocol.DecodeFramesInto(plain, frameBuf[:0])
	if err != nil {
		res.Dropped++
		return res
	}
	for _, fr := range frames {
		n.handleFrame(rt, rt.p.Remote(), len(plain), fr, nil, now, &res)
	}
	return res
}

func (n *Node) handleFrame(rt *pathRuntime, remote netip.AddrPort, wireLen int, fr protocol.Frame, plainPool *[]byte, now time.Time, res *InboundResult) {
	switch fr.Type {
	case protocol.FrameControlAck:
		if m, err := protocol.DecodeControlAck(fr.Body); err == nil {
			n.Session.Control.MarkAcked(m.MsgIDs)
		}

	case protocol.FrameSessionClose:
		if m, err := protocol.DecodeSessionClose(fr.Body); err == nil {
			if n.Session.Control.RecordInbound(m.ControlMsgID) {
				_ = n.Session.Transition(session.StateClosed)
				n.Telemetry.RecordEvent("warn", "session", fmt.Sprintf("peer closed session (code=%d reason=%s)", m.ErrorCode, m.Reason), now)
			}
		}

	case protocol.FramePing:
		// Ping elicits immediate ACK via OuterFlagProbe/AckEliciting; no extra state mutation needed.

	case protocol.FramePathChallenge:
		if m, err := protocol.DecodePathChallenge(fr.Body); err == nil {
			if m.PathID != rt.p.ID || m.PathEpoch != rt.p.Epoch {
				return
			}
			resp := protocol.PathResponse{
				PathID:        m.PathID,
				PathEpoch:     m.PathEpoch,
				Nonce:         m.Nonce,
				RxTimestampUs: uint64(now.UnixMicro()),
			}
			if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{resp.Encode()}, protocol.OuterFlagProbe, 0, 0, 0, 0, 0, false, true, true, remote, now); ok {
				res.ImmediateOut = append(res.ImmediateOut, dg)
			}
		}

	case protocol.FramePathResponse:
		if m, err := protocol.DecodePathResponse(fr.Body); err == nil {
			if remote.IsValid() && rt.p.Remote().IsValid() && remote != rt.p.Remote() {
				if rt.p.CompleteCandidateRebind(remote, m.Nonce, now) {
					n.Telemetry.RecordEvent("info", "path", fmt.Sprintf("path %d NAT rebind verified -> %s", rt.p.ID, remote), now)
				}
				return
			}
			if err := rt.p.VerifyChallengeResponse(m, now); err == nil {
				if n.Session.State() == session.StateSuspended {
					_ = n.Session.Transition(session.StateActive)
				}
				n.Telemetry.RecordEvent("info", "path", fmt.Sprintf("path %d validated -> WARMUP", rt.p.ID), now)
			}
		}

	case protocol.FramePathRetire:
		if m, err := protocol.DecodePathRetire(fr.Body); err == nil {
			if n.Session.Control.RecordInbound(m.ControlMsgID) {
				if p, ok := n.Paths.Get(m.PathID); ok && p.Epoch == m.PathEpoch {
					_ = p.Transition(path.StateDraining, "peer_retired", now)
					n.Telemetry.RecordEvent("info", "path", fmt.Sprintf("peer retired path %d (reason=%d)", m.PathID, m.ReasonCode), now)
				}
			}
		}

	case protocol.FrameMTUProbe:
		if m, err := protocol.DecodeMTUProbe(fr.Body); err == nil {
			if m.PathID != rt.p.ID || m.PathEpoch != rt.p.Epoch || wireLen < int(m.ProbeSize) {
				return
			}
			ack := protocol.MTUProbeAck{
				PathID:    m.PathID,
				PathEpoch: m.PathEpoch,
				ProbeSize: m.ProbeSize,
				Token:     m.Token,
			}
			if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{ack.Encode()}, protocol.OuterFlagProbe, 0, 0, 0, 0, 0, false, true, true, remote, now); ok {
				res.ImmediateOut = append(res.ImmediateOut, dg)
			}
		}

	case protocol.FrameMTUProbeAck:
		if m, err := protocol.DecodeMTUProbeAck(fr.Body); err == nil {
			if rt.p.MTU.OnProbeAck(m, rt.p.ID, rt.p.Epoch, now) {
				rt.cc.SetMaxDatagram(int(rt.p.MTU.EffectiveOuterDatagram()))
				n.Telemetry.RecordEvent("info", "mtu", fmt.Sprintf("path %d MTU promoted to %dB", rt.p.ID, rt.p.MTU.EffectiveOuterDatagram()), now)
			}
		}

	case protocol.FrameKeyUpdate:
		if m, err := protocol.DecodeKeyUpdate(fr.Body); err == nil {
			_ = n.Session.HandleKeyUpdate(m)
		}

	case protocol.FrameKeyConfirm:
		if m, err := protocol.DecodeKeyConfirm(fr.Body); err == nil {
			n.Session.HandleKeyConfirm(m)
		}

	case protocol.FrameGatewayBudget:
		if m, err := protocol.DecodeGatewayBudget(fr.Body); err == nil {
			n.Budgets.ApplyGatewayLease(m.EgressID, budget.Lease{
				Version:         m.Version,
				ExpiresAt:       now.Add(time.Duration(m.ValidForMs) * time.Millisecond),
				UplinkRateBps:   m.UplinkRateBps,
				DownlinkRateBps: m.DownlinkRateBps,
				BurstBytes:      m.BurstBytes,
			}, now)
		}

	case protocol.FramePacketAck:
		var ackRangeBuf [16]protocol.AckRange
		if ack, err := protocol.DecodePacketAckInto(fr.Body, ackRangeBuf[:0]); err == nil {
			n.handlePacketAck(ack, now)
		}

	case protocol.FrameFlowOpen:
		if m, err := protocol.DecodeFlowOpen(fr.Body); err == nil {
			n.handleFlowOpen(rt, m, now, res)
		}

	case protocol.FrameFlowAccept:
		if m, err := protocol.DecodeFlowAccept(fr.Body); err == nil {
			if n.Session.Control.RecordInbound(m.ControlMsgID) {
				if f, ok := n.Flows.LookupByID(m.FlowID); ok {
					if m.Status == 0 {
						f.SetAccepted()
					} else {
						n.Flows.Retire(m.FlowID, now)
						n.Reorder.Remove(m.FlowID)
						n.notifyFlowClosed(m.FlowID)
					}
				}
			}
		}

	case protocol.FrameFlowClose:
		if m, err := protocol.DecodeFlowClose(fr.Body); err == nil {
			if n.Session.Control.RecordInbound(m.ControlMsgID) {
				n.Flows.Retire(m.FlowID, now)
				n.Reorder.Remove(m.FlowID)
				n.notifyFlowClosed(m.FlowID)
			}
		}

	case protocol.FrameFlowSync:
		if m, err := protocol.DecodeFlowSync(fr.Body); err == nil {
			// Rate-limit FLOW_SYNC responses per FlowID to prevent control queue floods.
			n.mu.Lock()
			last := n.flowSyncRecent[m.FlowID]
			if now.Sub(last) < 500*time.Millisecond {
				n.mu.Unlock()
				return
			}
			n.flowSyncRecent[m.FlowID] = now
			n.mu.Unlock()
			if f, ok := n.Flows.LookupByID(m.FlowID); ok {
				b := f.GetBinding()
				cid := n.Session.Control.NextID()
				n.Session.Control.Enqueue(cid, n.buildFlowOpen(cid, f.ID, b).Encode(), now)
			}
		}

	case protocol.FrameMgmtReq, protocol.FrameMgmtResp:
		if m, err := protocol.DecodeMgmtFrame(fr.Type, fr.Body); err == nil {
			if n.Session.Control.RecordInbound(m.ControlMsgID) {
				n.mgmtMu.RLock()
				fn := n.onMgmtFrame
				n.mgmtMu.RUnlock()
				if fn != nil {
					fn(m, now)
				}
			}
		}

	case protocol.FrameIPData:
		if m, err := protocol.DecodeIPData(fr.Body); err == nil {
			n.deliverLogicalPacket(rt, m.FlowID, m.FlowPacketNumber, m.Payload, plainPool, now, res)
		}

	case protocol.FrameIPFragment:
		if m, err := protocol.DecodeIPFragment(fr.Body); err == nil {
			// Check Flow authorization BEFORE allocating in shared reassembly buffer (anti-DoS).
			if _, exists := n.Flows.LookupByID(m.FlowID); !exists {
				n.maybeSendFlowSync(rt, m.FlowID, now, res)
				res.Dropped++
				return
			}
			pkt, complete, err := n.Reasm.Push(n.Session.Epoch, n.RecvDir, m, now)
			if err != nil {
				n.Telemetry.AddReassemblyDrop(1)
				res.Dropped++
				return
			}
			if complete {
				n.deliverLogicalPacket(rt, m.FlowID, m.FlowPacketNumber, pkt, nil, now, res)
			}
		}
	}
}

func (n *Node) maybeSendFlowSync(rt *pathRuntime, flowID uint64, now time.Time, res *InboundResult) {
	if n.Role != RoleGateway {
		return
	}
	n.mu.Lock()
	if now.Sub(n.flowSyncRecent[flowID]) < 500*time.Millisecond {
		n.mu.Unlock()
		return
	}
	if len(n.flowSyncRecent) > 4096 {
		clear(n.flowSyncRecent)
	}
	n.flowSyncRecent[flowID] = now
	n.mu.Unlock()
	syncFrame := protocol.FlowSync{FlowID: flowID, Reason: 1}.Encode()
	if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{syncFrame}, protocol.OuterFlagControlPriority, 0, 0, 0, 0, 0, false, true, false, netip.AddrPort{}, now); ok {
		res.ImmediateOut = append(res.ImmediateOut, dg)
	}
}

func (n *Node) handlePacketAck(ack protocol.PacketAck, now time.Time) {
	rt := n.lookupRuntime(ack.AckPathID)
	if rt == nil {
		return
	}
	outcome := ackOutcomePool.Get().(*feedback.AckOutcome)
	rt.txTracker.OnAckReceivedInto(ack, now, outcome)
	if !outcome.Valid {
		ackOutcomePool.Put(outcome)
		return
	}

	if len(outcome.AckedPackets) > 0 {
		var confirmBuf [32]recovery.PacketID
		ids := confirmBuf[:0]
		for i := range outcome.AckedPackets {
			ap := &outcome.AckedPackets[i]
			if ap.FlowID != 0 {
				ids = append(ids, recovery.PacketID{
					FlowID:           ap.FlowID,
					FlowPacketNumber: ap.FlowPacketNumber,
					FragOffset:       ap.FragOffset,
				})
			}
		}
		if len(ids) > 0 {
			n.Recovery.ConfirmBatch(ids)
		}
	}

	if outcome.MaxAckedWireBytes > 0 {
		rt.p.MTU.RecordLargePacketAck(outcome.MaxAckedWireBytes)
	}

	st := rt.txTracker.Stats()
	if outcome.AckedBytes > 0 && rt.p.Carrier == protocol.CarrierNativeUDP {
		if rt.p.RecordWarmupAck(now) {
			n.Telemetry.RecordEvent("info", "path", fmt.Sprintf("path %d warmup complete -> ACTIVE", rt.p.ID), now)
		}
		rt.cc.OnAck(outcome.AckedBytes, st.SRTT, outcome.LargestAckedSentAt, false, now)
		if outcome.DeliveryRateBps > 0 {
			rt.cc.UpdateDeliveryRate(outcome.DeliveryRateBps, st.MinRTT, now)
		}
		rt.cc.ExitSlowStartIfInflated(st.SRTT, st.MinRTT)
	}

	ackedBytes := outcome.AckedBytes
	if len(outcome.SpuriousPackets) > 0 && rt.p.Carrier == protocol.CarrierNativeUDP {
		rt.cc.OnSpuriousLoss(now)
	}
	hasLoss := len(outcome.LostPackets) > 0
	if hasLoss {
		latestSent := outcome.LostPackets[len(outcome.LostPackets)-1].SentAt
		if outcome.LostBytes > 0 && rt.p.Carrier == protocol.CarrierNativeUDP {
			rt.cc.OnLoss(outcome.LostBytes, latestSent, now)
		}
		for _, lp := range outcome.LostPackets {
			if lp.WireBytes > protocol.MinIPv6SafeDatagram && outcome.MaxAckedWireBytes <= protocol.MinIPv6SafeDatagram {
				if dropped, newOuter := rt.p.MTU.OnBlackholeSignal(now); dropped {
					rt.cc.SetMaxDatagram(int(newOuter))
					n.Telemetry.RecordEvent("warn", "mtu", fmt.Sprintf("path %d MTU blackhole detected -> %dB", rt.p.ID, newOuter), now)
				}
				break
			}
		}
		n.scheduleRepairs(outcome.LostPackets, rt.p.ID, now)
	}
	ackOutcomePool.Put(outcome)

	rttInflation := 1.0
	if st.MinRTT > 0 {
		// Floor baseline RTT at 35ms so normal loaded queuing on low-latency
		// Wi-Fi/broadband links (e.g. 6ms -> 35-55ms under full saturation) does
		// not flap DEGRADED (+30ms penalty); EAT balances queuing smoothly while
		// genuine bufferbloat (>87ms) or >=5% loss still degrades the path.
		baseRTT := max(st.MinRTT, 35*time.Millisecond)
		rttInflation = float64(st.SRTT) / float64(baseRTT)
	}
	rt.p.UpdateHealth(st.LossRate, rttInflation, now)

	// Immediately wake TX loop when an ACK frees cwnd/in-flight capacity and packets await.
	if (ackedBytes > 0 || hasLoss) && n.Queue.UsedBytes() > 0 {
		n.signalTxReady()
	}

	// Throttle coupling recomputation to every 100ms (or immediately on loss) instead of every ACK.
	nowNs := now.UnixNano()
	lastC := n.lastCouplingNs.Load()
	if hasLoss || nowNs-lastC >= int64(100*time.Millisecond) {
		if n.lastCouplingNs.CompareAndSwap(lastC, nowNs) {
			n.recomputeCoupling()
		}
	}
}

func (n *Node) processLossAndPTOInto(probes []OutboundDatagram, now time.Time) []OutboundDatagram {
	rts := n.runtimeList()
	for _, rt := range rts {
		st := rt.p.State()
		if st == path.StateFailed {
			continue
		}

		// Retransmit PATH_JOIN + PATH_CHALLENGE during VALIDATING; transition to FAILED on timeout (H-7).
		if st == path.StateValidating {
			ch, shouldSend, timedOut := rt.p.RetryValidation(now, pathValidateInterval, pathValidateRetries)
			if timedOut {
				n.Telemetry.RecordEvent("warn", "path", fmt.Sprintf("path %d validation timed out -> FAILED", rt.p.ID), now)
				continue
			}
			if shouldSend {
				frames := make([]protocol.Frame, 0, 2)
				if n.Role == RoleEdge && rt.p.Carrier == protocol.CarrierNativeUDP {
					joinID := rt.p.JoinMsgID()
					if joinID == 0 {
						joinID = n.Session.Control.NextID()
						rt.p.SetJoinMsgID(joinID)
					}
					frames = append(frames, protocol.PathJoin{
						ControlMsgID: joinID,
						PathID:       rt.p.ID,
						PathEpoch:    rt.p.Epoch,
						WANID:        rt.p.WANID,
						AddrFamily:   rt.p.AddrFamily,
						MTUHint:      rt.p.MTU.EffectiveOuterDatagram(),
						Carrier:      rt.p.Carrier,
						Token:        n.Session.PathJoinToken(rt.p.ID, rt.p.Epoch),
					}.Encode())
				}
				frames = append(frames, ch.Encode())
				if dg, ok := n.encryptFramesOnPath(rt, frames, protocol.OuterFlagProbe, 0, 0, 0, 0, 0, false, true, true, netip.AddrPort{}, now); ok {
					probes = append(probes, dg)
				}
			}
			continue
		}

		// Transition draining paths to FAILED once in-flight drains or grace expires so ReapFailed reclaims slots (M-19).
		if st == path.StateDraining {
			if rt.txTracker.Stats().InFlightBytes == 0 || now.Sub(rt.p.StateChangedAt()) >= pathDrainGrace {
				_ = rt.p.Transition(path.StateFailed, "drained", now)
				n.recomputeCoupling()
			}
			continue
		}

		if rt.p.Carrier == protocol.CarrierTCPDegraded {
			continue
		}
		if rt.p.Carrier == protocol.CarrierNativeTCP {
			// Native TCP relies on kernel BBR + TCP_USER_TIMEOUT; emit lightweight
			// keepalive PING frames only when the path is completely idle.
			if rt.p.IsSchedulable() && now.Sub(rt.p.LastRxAt()) >= pathIdleKeepalive && now.Sub(rt.p.LastTxAt()) >= pathIdleKeepalive {
				ping := protocol.Ping{
					Seq:             n.pingSeq.Add(1),
					SendTimestampUs: uint64(now.UnixMicro()),
				}.Encode()
				if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{ping}, 0, 0, 0, 0, 0, 0, false, true, false, netip.AddrPort{}, now); ok {
					probes = append(probes, dg)
				}
			}
			continue
		}

		// Standard time-threshold loss detection.
		lost := rt.txTracker.DetectTimeouts(now)
		if len(lost) > 0 {
			var lostBytes int
			var latestSent time.Time
			for _, lp := range lost {
				if lp.InFlight {
					lostBytes += lp.WireBytes
				}
				if lp.SentAt.After(latestSent) {
					latestSent = lp.SentAt
				}
			}
			if lostBytes > 0 {
				rt.cc.OnLoss(lostBytes, latestSent, now)
			}
			n.scheduleRepairs(lost, rt.p.ID, now)
		}

		// Emit periodic keepalive PING on silent idle UDP paths so silent blackholes
		// trigger PTOs and fail cleanly instead of remaining ACTIVE indefinitely (M-19).
		if rt.p.IsSchedulable() && rt.txTracker.Stats().InFlightBytes == 0 &&
			now.Sub(rt.p.LastRxAt()) >= pathIdleKeepalive && now.Sub(rt.p.LastTxAt()) >= pathIdleKeepalive {
			ping := protocol.Ping{
				Seq:             n.pingSeq.Add(1),
				SendTimestampUs: uint64(now.UnixMicro()),
			}.Encode()
			if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{ping}, protocol.OuterFlagProbe|protocol.OuterFlagAckEliciting, 0, 0, 0, 0, 0, false, true, false, netip.AddrPort{}, now); ok {
				probes = append(probes, dg)
			}
		}

		// Drive per-path PTO probes; mark DEGRADED at 2 PTOs to steer new traffic
		// away quickly, and fail path after maxConsecutivePTOs or dead Rx timeout (C-7).
		if fired, ptoCnt := rt.txTracker.CheckPTO(now); fired {
			if ptoCnt >= 2 && rt.p.State() == path.StateActive {
				_ = rt.p.Transition(path.StateDegraded, "pto_consecutive", now)
				n.Telemetry.RecordEvent("warn", "path", fmt.Sprintf("path %d degraded after %d consecutive PTOs", rt.p.ID, ptoCnt), now)
			}
			if (ptoCnt >= maxConsecutivePTOs && now.Sub(rt.p.LastRxAt()) >= 5*time.Second) || now.Sub(rt.p.LastRxAt()) >= pathDeadRxTimeout {
				if err := rt.p.Transition(path.StateFailed, "pto_dead_timeout", now); err == nil {
					allLost, lostBytes := rt.txTracker.DrainAllInFlightAsLost()
					if lostBytes > 0 {
						rt.cc.ReleaseInFlight(lostBytes)
					}
					n.scheduleRepairs(allLost, rt.p.ID, now)
					n.Telemetry.RecordEvent("warn", "path", fmt.Sprintf("path %d failed after %d consecutive PTOs", rt.p.ID, ptoCnt), now)
					n.recomputeCoupling()
				}
				continue
			}
			ping := protocol.Ping{
				Seq:             n.pingSeq.Add(1),
				SendTimestampUs: uint64(now.UnixMicro()),
			}.Encode()
			if dg, ok := n.encryptFramesOnPath(rt, []protocol.Frame{ping}, protocol.OuterFlagProbe|protocol.OuterFlagAckEliciting, 0, 0, 0, 0, 0, false, true, false, netip.AddrPort{}, now); ok {
				probes = append(probes, dg)
			}
		}
	}
	return probes
}

func (n *Node) scheduleRepairs(lost []feedback.SentPacket, failedPathID uint32, now time.Time) {
	for _, lp := range lost {
		if lp.FlowID == 0 {
			continue
		}
		ent, ok := n.Recovery.OnPacketLost(recovery.PacketID{
			FlowID:           lp.FlowID,
			FlowPacketNumber: lp.FlowPacketNumber,
			FragOffset:       lp.FragOffset,
		}, now)
		if !ok {
			continue
		}
		var allowed []uint32
		reorderMs := uint16(120)
		devKey := "repair"
		if f, ok := n.Flows.LookupByID(ent.ID.FlowID); ok {
			b := f.GetBinding()
			allowed = b.AllowedPaths
			reorderMs = b.ReorderBudgetMs
			devKey = b.DeviceKey
		}
		if !n.Queue.Enqueue(scheduler.PacketItem{
			FlowID:           ent.ID.FlowID,
			FlowPacketNumber: ent.ID.FlowPacketNumber,
			DeviceKey:        devKey,
			EgressID:         ent.EgressID,
			Class:            ent.Class,
			ReorderBudgetMs:  reorderMs,
			AllowedPaths:     allowed,
			ExcludePathID:    failedPathID,
			IsRepair:         true,
			FragOffset:       ent.ID.FragOffset,
			TotalLength:      ent.TotalLength,
			Payload:          ent.Payload,
			EnqueuedAt:       now,
		}) {
			n.Telemetry.AddQueueDrop(1)
		}
	}
}

func (n *Node) buildFlowOpen(cid, flowID uint64, b flow.RouteBinding) protocol.FlowOpen {
	fo := protocol.FlowOpen{
		ControlMsgID:    cid,
		FlowID:          flowID,
		EgressID:        b.EgressID,
		EgressEpoch:     b.EgressEpoch,
		Class:           b.Class,
		Delivery:        b.Delivery,
		ReorderBudgetMs: b.ReorderBudgetMs,
	}
	if b.RequireTagRouting {
		fo.Flags |= protocol.FlowOpenFlagRequireTagRouting
	}
	if (n.Session.NegotiatedCaps & protocol.CapFlowContext) != 0 {
		fo.Context = &protocol.FlowContext{
			OriginEdgeID: b.OriginEdgeID,
			DeviceID:     b.DeviceID,
			DeviceName:   b.DeviceName,
			TagRevision:  b.TagRevision,
			HopBudget:    b.HopBudget,
			OriginSrcIP:  b.OriginSrcIP,
			DomainHint:   b.DomainHint,
			DomainSource: b.DomainSource,
			DomainTTLSec: b.DomainTTLSec,
			Tags:         slices.Clone(b.DeviceTags),
			VisitedNodes: slices.Clone(b.VisitedNodes),
		}
	}
	return fo
}

func (n *Node) notifyFlowClosed(flowID uint64) {
	n.mu.RLock()
	fn := n.onFlowClosed
	n.mu.RUnlock()
	if fn != nil {
		fn(flowID)
	}
}

// SetOnFlowClosed registers a callback fired whenever a flow closes or is reaped.
func (n *Node) SetOnFlowClosed(fn func(flowID uint64)) {
	n.mu.Lock()
	n.onFlowClosed = fn
	n.mu.Unlock()
}

// SubmitRelayedPacket creates or reuses an outbound flow on a relay Node (RoleEdge)
// while preserving the original FlowContext (origin_edge_id, device_id, tags, domain_hint,
// decremented hop_budget, visited_nodes) inside FLOW_OPEN.
func (n *Node) SubmitRelayedPacket(
	ipPkt []byte,
	egressID, egressEpoch uint32,
	ctx *protocol.FlowContext,
	class protocol.TrafficClass,
	delivery protocol.DeliveryMode,
	reorderMs uint16,
	exitDisplay string,
	now time.Time,
) (uint64, bool, error) {
	if n.Session.State() == session.StateClosed {
		return 0, false, session.ErrSessionClosed
	}
	meta, err := flow.ParseIPMeta(ipPkt, n.Session.NetworkDomain, 0)
	if err != nil {
		return 0, false, err
	}
	if egressEpoch == 0 {
		egressEpoch = n.resolveEgressEpoch(egressID)
	}
	if reorderMs == 0 {
		reorderMs = 120
	}
	binding := flow.RouteBinding{
		EgressID:        egressID,
		EgressEpoch:     egressEpoch,
		SessionTag:      n.Session.Tag,
		Class:           class,
		Delivery:        delivery,
		ReorderBudgetMs: reorderMs,
		RuleID:          "relay-forward",
		Reason:          "relayed next-hop",
		DeviceKey:       meta.SrcIP.String(),
		ExitDisplay:     exitDisplay,
		HopBudget:       protocol.DefaultFlowHopBudget,
	}
	if ctx != nil {
		binding.OriginEdgeID = ctx.OriginEdgeID
		binding.DeviceID = ctx.DeviceID
		binding.DeviceName = ctx.DeviceName
		binding.DeviceTags = slices.Clone(ctx.Tags)
		binding.TagRevision = ctx.TagRevision
		binding.OriginSrcIP = ctx.OriginSrcIP
		binding.DomainHint = ctx.DomainHint
		binding.DomainSource = ctx.DomainSource
		binding.DomainTTLSec = ctx.DomainTTLSec
		binding.HopBudget = ctx.HopBudget
		binding.VisitedNodes = slices.Clone(ctx.VisitedNodes)
		if ctx.DeviceID != "" {
			binding.DeviceKey = ctx.OriginEdgeID + "/" + ctx.DeviceID
		}
	}
	tup := flow.Tuple{
		NetworkDomain: n.Session.NetworkDomain,
		Proto:         meta.Proto,
		SrcIP:         meta.SrcIP,
		DstIP:         meta.DstIP,
		SrcPort:       meta.SrcPort,
		DstPort:       meta.DstPort,
	}
	f, created, err := n.Flows.GetOrCreate(tup, binding, now)
	if err != nil {
		n.Telemetry.AddQueueDrop(1)
		return 0, false, err
	}
	if created {
		cid := n.Session.Control.NextID()
		n.Session.Control.Enqueue(cid, n.buildFlowOpen(cid, f.ID, binding).Encode(), now)
	}
	if err := n.enqueueFlowPacketOwned(f, f.FastBinding(), ipPkt, nil, now); err != nil {
		return f.ID, created, err
	}
	return f.ID, created, nil
}

// SubmitExistingFlowPacket sends ipPkt directly on an already-opened FlowID.
func (n *Node) SubmitExistingFlowPacket(flowID uint64, ipPkt []byte, now time.Time) error {
	if n.Session.State() == session.StateClosed {
		return session.ErrSessionClosed
	}
	f, ok := n.Flows.LookupByID(flowID)
	if !ok {
		return errors.New("engine: flow not found")
	}
	return n.SubmitExistingFlow(f, ipPkt, now)
}

// SubmitExistingFlow sends ipPkt on a caller-pinned *flow.Flow with zero shard lookup
// and zero RouteBinding slice clones (used by relay fast path).
func (n *Node) SubmitExistingFlow(f *flow.Flow, ipPkt []byte, now time.Time) error {
	if n.Session.State() == session.StateClosed {
		return session.ErrSessionClosed
	}
	b := f.FastBinding()
	if n.Role == RoleGateway {
		meta, err := flow.ParseIPMeta(ipPkt, n.Session.NetworkDomain, 0)
		if err != nil {
			return err
		}
		if len(n.Session.Credential.AllowedPrefixes) == 0 || !n.Session.Credential.AllowsSourcePrefix(meta.DstIP) {
			return session.ErrUnauthorizedSource
		}
	}
	return n.enqueueFlowPacketOwned(f, b, ipPkt, nil, now)
}

func (n *Node) enqueueFlowPacketOwned(f *flow.Flow, binding *flow.RouteBinding, ipPkt []byte, poolBuf *[]byte, now time.Time) error {
	n.Telemetry.AddInnerIP(n.SendDir == protocol.DirectionUplink, len(ipPkt))
	f.RecordTx(len(ipPkt), now)

	var payload []byte
	var bp *[]byte
	if poolBuf != nil {
		payload = ipPkt
		bp = poolBuf
	} else if len(ipPkt) <= 2048 {
		bp = AcquirePacketBuf()
		buf := *bp
		copy(buf[PacketBufHeadroom:], ipPkt)
		payload = buf[PacketBufHeadroom : PacketBufHeadroom+len(ipPkt)]
	} else {
		payload = make([]byte, len(ipPkt))
		copy(payload, ipPkt)
	}

	// FlowPacketNumber is assigned lazily on transmission so queue drops/sheds
	// never leave phantom FPN holes that stall the receiver's reorder buffer.
	item := scheduler.PacketItem{
		FlowID:          f.ID,
		Flow:            f,
		DeviceKey:       binding.DeviceKey,
		EgressID:        binding.EgressID,
		Class:           binding.Class,
		ReorderBudgetMs: binding.ReorderBudgetMs,
		AllowedPaths:    binding.AllowedPaths,
		Payload:         payload,
		PoolBuf:         bp,
		EnqueuedAt:      now,
		FlowAccepted:    f.IsAccepted(),
	}
	if !n.Queue.Enqueue(item) {
		ReleasePacketBuf(bp)
		n.Telemetry.AddQueueDrop(1)
		return errors.New("engine: tx queue full")
	}
	n.signalTxReady()
	return nil
}

// CloseFlow explicitly retires flowID, clears its reorder state, notifies relay hooks,
// and signals FLOW_CLOSE to the peer.
func (n *Node) CloseFlow(flowID uint64, reasonCode uint16, now time.Time) bool {
	if !n.Flows.Retire(flowID, now) {
		return false
	}
	n.Reorder.Remove(flowID)
	cid := n.Session.Control.NextID()
	n.Session.Control.Enqueue(cid, protocol.FlowClose{
		ControlMsgID: cid,
		FlowID:       flowID,
		ReasonCode:   reasonCode,
	}.Encode(), now)
	n.notifyFlowClosed(flowID)
	return true
}

// CloseFlowsByDevice retires all active flows matching originEdgeID/deviceID so
// tag updates can take effect immediately when requested by the operator.
func (n *Node) CloseFlowsByDevice(originEdgeID, deviceID string, now time.Time) []uint64 {
	closed := n.Flows.RetireByFilter(originEdgeID, deviceID, now)
	for _, fid := range closed {
		n.Reorder.Remove(fid)
		cid := n.Session.Control.NextID()
		n.Session.Control.Enqueue(cid, protocol.FlowClose{
			ControlMsgID: cid,
			FlowID:       fid,
			ReasonCode:   2, // explicit admin cutover
		}.Encode(), now)
		n.notifyFlowClosed(fid)
	}
	return closed
}

func (n *Node) handleFlowOpen(rt *pathRuntime, m protocol.FlowOpen, now time.Time, res *InboundResult) {
	if m.ControlMsgID != 0 && !n.Session.Control.RecordInbound(m.ControlMsgID) {
		return
	}
	status := protocol.FlowAcceptOK
	cred := n.Session.CurrentCredential()
	if n.Role == RoleGateway {
		if err := n.Session.AuthorizeFlow(m.EgressID, m.EgressEpoch, netip.Addr{}); err != nil {
			status = protocol.FlowAcceptUnauthorizedEgress
		}
		if status == protocol.FlowAcceptOK && (cred.RequireFlowContext || (m.Flags&protocol.FlowOpenFlagRequireTagRouting) != 0) && m.Context == nil {
			status = protocol.FlowAcceptMissingContext
		}
		if status == protocol.FlowAcceptOK && m.Context != nil {
			if m.Context.HopBudget == 0 || (n.LocalNodeID != "" && slices.Contains(m.Context.VisitedNodes, n.LocalNodeID)) {
				status = protocol.FlowAcceptHopLoopOrBudget
			}
		}
	}
	if status == protocol.FlowAcceptOK {
		binding := flow.RouteBinding{
			EgressID:          m.EgressID,
			EgressEpoch:       m.EgressEpoch,
			SessionTag:        n.Session.Tag,
			Class:             m.Class,
			Delivery:          m.Delivery,
			ReorderBudgetMs:   m.ReorderBudgetMs,
			RequireTagRouting: (m.Flags & protocol.FlowOpenFlagRequireTagRouting) != 0,
			OriginEdgeID:      cred.KeyRef,
			HopBudget:         protocol.DefaultFlowHopBudget,
		}
		if m.Context != nil {
			if m.Context.OriginEdgeID != "" {
				binding.OriginEdgeID = m.Context.OriginEdgeID
			}
			binding.DeviceID = m.Context.DeviceID
			binding.DeviceName = m.Context.DeviceName
			binding.DeviceTags = cred.FilterClientTags(m.Context.Tags)
			binding.TagRevision = m.Context.TagRevision
			binding.OriginSrcIP = m.Context.OriginSrcIP
			binding.DomainHint = m.Context.DomainHint
			binding.DomainSource = m.Context.DomainSource
			binding.DomainTTLSec = m.Context.DomainTTLSec
			binding.HopBudget = m.Context.HopBudget
			binding.VisitedNodes = slices.Clone(m.Context.VisitedNodes)
			if binding.DeviceID != "" {
				binding.DeviceKey = binding.OriginEdgeID + "/" + binding.DeviceID
			}
		} else {
			binding.DeviceTags = cred.FilterClientTags(nil)
		}
		if _, err := n.Flows.RegisterRemote(m.FlowID, flow.Tuple{NetworkDomain: n.Session.NetworkDomain}, binding, now); err != nil {
			status = protocol.FlowAcceptLimitExceeded
		}
	}
	if m.ControlMsgID != 0 {
		cid := n.Session.Control.NextID()
		n.Session.Control.Enqueue(cid, protocol.FlowAccept{
			ControlMsgID: cid,
			FlowID:       m.FlowID,
			Status:       status,
			EgressEpoch:  m.EgressEpoch,
		}.Encode(), now)
	}

	// Drain or discard any IP_DATA packets held while waiting for FLOW_OPEN + FlowContext.
	n.preOpenMu.Lock()
	held := n.preOpen[m.FlowID]
	delete(n.preOpen, m.FlowID)
	n.preOpenMu.Unlock()
	if held != nil && status == protocol.FlowAcceptOK && rt != nil && res != nil {
		for _, hp := range held.pkts {
			n.deliverLogicalPacket(rt, m.FlowID, hp.fpn, hp.data, nil, now, res)
		}
	}
}

func (n *Node) holdPreOpenPacket(flowID, fpn uint64, ipPkt []byte, now time.Time) bool {
	n.preOpenMu.Lock()
	defer n.preOpenMu.Unlock()
	b, exists := n.preOpen[flowID]
	if !exists {
		if len(n.preOpen) >= preOpenMaxFlows {
			return false
		}
		b = &preOpenBucket{createdAt: now}
		n.preOpen[flowID] = b
	}
	if len(b.pkts) >= preOpenMaxPktsFlow {
		return false
	}
	cp := make([]byte, len(ipPkt))
	copy(cp, ipPkt)
	b.pkts = append(b.pkts, preOpenPacket{fpn: fpn, data: cp})
	return true
}

func (n *Node) deliverLogicalPacket(rt *pathRuntime, flowID, fpn uint64, ipPkt []byte, plainPool *[]byte, now time.Time, res *InboundResult) {
	f, ok := n.Flows.LookupByID(flowID)
	if !ok {
		if !n.holdPreOpenPacket(flowID, fpn, ipPkt, now) {
			res.Dropped++
		}
		n.maybeSendFlowSync(rt, flowID, now, res)
		return
	}

	b := f.FastBinding()
	if n.Role == RoleGateway {
		meta, err := flow.ParseIPMeta(ipPkt, n.Session.NetworkDomain, 0)
		if err != nil {
			res.Dropped++
			return
		}
		if err := n.Session.AuthorizeFlow(b.EgressID, b.EgressEpoch, meta.SrcIP); err != nil {
			n.Telemetry.RecordEvent("warn", "security", fmt.Sprintf("rejected unauthorized packet src=%s egress=%d", meta.SrcIP, b.EgressID), now)
			res.Dropped++
			return
		}
		if !f.HasTuple() {
			tup := flow.Tuple{
				NetworkDomain: n.Session.NetworkDomain,
				Proto:         meta.Proto,
				SrcIP:         meta.SrcIP,
				DstIP:         meta.DstIP,
				SrcPort:       meta.SrcPort,
				DstPort:       meta.DstPort,
			}
			n.Flows.BindTuple(f.ID, tup)
		}
	}

	var fb *reorder.FlowBuffer
	if ref := f.ReorderBuf.Load(); ref != nil {
		fb = ref.Val.(*reorder.FlowBuffer)
	} else {
		budget := time.Duration(b.ReorderBudgetMs) * time.Millisecond
		if budget <= 0 {
			budget = 120 * time.Millisecond
		}
		if b.Class == protocol.ClassBulk {
			if adapt := n.adaptiveBulkReorderBudget(budget); adapt < budget {
				budget = adapt
			}
		}
		fb = n.Reorder.GetOrCreate(flowID, b.Delivery, b.Class, budget)
		f.ReorderBuf.Store(&flow.ReorderRef{Val: fb})
	}
	single, ready := fb.PushFast(fpn, ipPkt, now)
	if single != nil {
		f.RecordRx(len(single), now)
		n.Telemetry.AddUserDelivered(n.RecvDir == protocol.DirectionUplink, len(single))
		res.DeliverIP = append(res.DeliverIP, DeliveredPacket{EgressID: b.EgressID, FlowID: flowID, Data: single, PoolBuf: plainPool})
		return
	}
	for i, pkt := range ready {
		f.RecordRx(len(pkt), now)
		n.Telemetry.AddUserDelivered(n.RecvDir == protocol.DirectionUplink, len(pkt))
		var bp *[]byte
		if i == 0 {
			bp = plainPool
		}
		res.DeliverIP = append(res.DeliverIP, DeliveredPacket{EgressID: b.EgressID, FlowID: flowID, Data: pkt, PoolBuf: bp})
	}
}

func (n *Node) adaptiveBulkReorderBudget(configured time.Duration) time.Duration {
	rts := n.runtimeList()
	var maxSRTT time.Duration
	hasTCP := false
	now := n.nowFn()
	for _, rt := range rts {
		if (rt.p.Carrier != protocol.CarrierNativeUDP && rt.p.Carrier != protocol.CarrierNativeTCP) || !rt.p.IsSchedulable() {
			continue
		}
		var s time.Duration
		if rt.p.Carrier == protocol.CarrierNativeTCP {
			hasTCP = true
			if rt.extMetrics != nil {
				s = rt.extMetrics(now, 0).SRTT
			}
		} else {
			s = rt.txTracker.Stats().SRTT
		}
		if s > maxSRTT {
			maxSRTT = s
		}
	}
	if maxSRTT <= 0 {
		return configured
	}
	floor := 45 * time.Millisecond
	pad := 25 * time.Millisecond
	if hasTCP {
		// Native TCP is lossless per path; waiting slightly longer avoids premature
		// gap skips when one WAN experiences a brief Wi-Fi/5G TCP retransmit.
		floor = 80 * time.Millisecond
		pad = 40 * time.Millisecond
	}
	adapt := 4*maxSRTT + pad
	if adapt < floor {
		adapt = floor
	}
	if adapt < configured {
		return adapt
	}
	return configured
}

// TickMaintenance flushes expired reorder gaps, triggers proactive 75% key
// rotation (C-4), manages Session SUSPENDED/CLOSED lifecycle, cleans up reaped
// flows/paths, and samples 1s telemetry.
func (n *Node) TickMaintenance(now time.Time) (expiredDeliver []DeliveredPacket) {
	if dropped := n.Reasm.ReapExpired(now); dropped > 0 {
		n.Telemetry.AddReassemblyDrop(uint64(dropped))
	}
	n.Recovery.ReapExpired(now)

	flushed := n.Reorder.FlushAllExpired(now)
	for fid, pkts := range flushed {
		egID := uint32(0)
		if f, ok := n.Flows.LookupByID(fid); ok {
			egID = f.GetBinding().EgressID
		}
		// Never emit orphaned packets whose flow was already retired (H-10).
		if egID == 0 {
			continue
		}
		for _, pkt := range pkts {
			n.Telemetry.AddUserDelivered(n.RecvDir == protocol.DirectionUplink, len(pkt))
			expiredDeliver = append(expiredDeliver, DeliveredPacket{EgressID: egID, FlowID: fid, Data: pkt})
		}
	}

	// Reap expired pre-open held packets whose FLOW_OPEN never arrived.
	n.preOpenMu.Lock()
	for fid, b := range n.preOpen {
		if now.Sub(b.createdAt) >= preOpenHoldTTL {
			delete(n.preOpen, fid)
		}
	}
	n.preOpenMu.Unlock()

	// Expire stuck 2-phase KEY_UPDATE so dropped KEY_CONFIRM never livelocks rotation (H-8).
	if n.Session.CheckKeyUpdateTimeout(now, keyPendingTimeout) {
		n.Telemetry.RecordEvent("warn", "security", "key update confirmation timed out; aborted staged epoch", now)
	}

	// Proactive 75% key-rotation check across BOTH send and receive ciphers (handles
	// asymmetric downlink-heavy traffic hitting 16 GiB before uplink, C-4 & H-8).
	if n.Role == RoleEdge && n.Session.State() == session.StateActive && !n.Session.IsKeyUpdatePending() {
		n.mu.RLock()
		needRekey := false
		for _, rt := range n.runtimes {
			if rt.p.Carrier == protocol.CarrierNativeUDP && rt.p.IsSchedulable() &&
				(n.sendCipher(rt.p).NeedsKeyUpdate() || n.recvCipher(rt.p).NeedsKeyUpdate()) {
				needRekey = true
				break
			}
		}
		n.mu.RUnlock()
		if needRekey {
			if _, err := n.Session.InitiateKeyUpdate(); err == nil {
				n.Telemetry.RecordEvent("info", "security", "initiated proactive UDP KEY_UPDATE at 75% key threshold", now)
			}
		}
	}

	// Periodic idle flow & failed path reaping every 2 seconds (not every 10ms).
	n.mu.Lock()
	doReap := n.lastReapAt.IsZero() || now.Sub(n.lastReapAt) >= 2*time.Second
	if doReap {
		n.lastReapAt = now
	}
	doSample := n.lastSampleAt.IsZero() || now.Sub(n.lastSampleAt) >= time.Second
	if doSample {
		n.lastSampleAt = now
	}
	n.mu.Unlock()

	if doReap {
		reapedFlows := n.Flows.ReapIdle(now, 3*time.Minute, 30*time.Second)
		for idx, fid := range reapedFlows {
			n.Reorder.Remove(fid)
			n.notifyFlowClosed(fid)
			if idx >= maxFlowClosePerTick {
				continue
			}
			cid := n.Session.Control.NextID()
			n.Session.Control.Enqueue(cid, protocol.FlowClose{
				ControlMsgID: cid,
				FlowID:       fid,
				ReasonCode:   1, // idle timeout
			}.Encode(), now)
		}
		reapedPaths := n.Paths.ReapFailed(now, 30*time.Second)
		if len(reapedPaths) > 0 {
			n.mu.Lock()
			for _, pid := range reapedPaths {
				delete(n.runtimes, pid)
			}
			n.rebuildRuntimeSliceLocked()
			n.mu.Unlock()
		}

		// Session SUSPENDED / CLOSED supervision when all paths become unavailable.
		if len(n.Paths.List()) > 0 && len(n.Paths.Schedulable()) == 0 {
			if n.Session.State() == session.StateActive {
				_ = n.Session.Transition(session.StateSuspended)
				n.Telemetry.RecordEvent("warn", "session", "all paths unavailable -> SUSPENDED", now)
			}
		}
		if n.Session.CheckSuspendExpiry() {
			n.Telemetry.RecordEvent("error", "session", "session suspend TTL expired -> CLOSED", now)
		}
	}

	if doSample {
		pathSnaps := n.PathSnapshots(now)
		reoStats := n.Reorder.Stats()
		n.Telemetry.Sample(now, reoStats.AvgWaitMs, pathSnaps)
	}
	return expiredDeliver
}

// PathSnapshots builds live observable path status and normalized weight shares.
func (n *Node) PathSnapshots(now time.Time) []telemetry.PathMetricSnapshot {
	rts := n.runtimeList()

	out := make([]telemetry.PathMetricSnapshot, 0, len(rts))
	var totalRate float64
	for _, rt := range rts {
		txCur := rt.txWire.Load()
		rxCur := rt.rxWire.Load()
		rt.rateMu.Lock()
		dt := now.Sub(rt.lastRateAt).Seconds()
		if dt >= 0.5 {
			rt.lastTxRate = float64(txCur-rt.prevTxWire) * 8.0 / dt
			rt.lastRxRate = float64(rxCur-rt.prevRxWire) * 8.0 / dt
			rt.prevTxWire = txCur
			rt.prevRxWire = rxCur
			rt.lastRateAt = now
		}
		txRate := rt.lastTxRate
		rxRate := rt.lastRxRate
		rt.rateMu.Unlock()

		fb := rt.txTracker.Stats()
		cc := rt.cc.Snapshot()
		if rt.p.Carrier == protocol.CarrierNativeTCP && rt.extMetrics != nil {
			em := rt.extMetrics(now, 0)
			fb.SRTT = em.SRTT
			fb.RTTVar = em.RTTVar
			fb.MinRTT = em.MinRTT
			fb.LossRate = em.LossRate
			fb.InFlightBytes = em.InFlightBytes
			fb.DeliveryRateBps = em.DeliveryRateBps
			cc.CwndBytes = em.CwndBytes
			cc.PacingRateBps = em.PacingRateBps
		}
		rate := fb.DeliveryRateBps
		if rate <= 0 {
			rate = txRate
		}
		totalRate += rate
		srttMs := float64(fb.SRTT.Microseconds()) / 1000.0
		if math.IsNaN(srttMs) || math.IsInf(srttMs, 0) {
			srttMs = 0
		}
		out = append(out, telemetry.PathMetricSnapshot{
			SessionTag:        hex.EncodeToString(n.Session.Tag[:]),
			PathID:            rt.p.ID,
			PathEpoch:         rt.p.Epoch,
			WANID:             rt.p.WANID,
			WANName:           rt.p.WANName,
			Priority:          n.effectivePathPriority(rt.p),
			State:             rt.p.State().String(),
			Carrier:           rt.p.Carrier.String(),
			CarrierDegraded:   rt.p.Carrier == protocol.CarrierTCPDegraded,
			RemoteAddr:        rt.p.Remote().String(),
			EffectiveOuterMTU: rt.p.MTU.EffectiveOuterDatagram(),
			SRTTMs:            srttMs,
			RTTVarMs:          float64(fb.RTTVar.Microseconds()) / 1000.0,
			MinRTTMs:          float64(fb.MinRTT.Microseconds()) / 1000.0,
			LossRate:          fb.LossRate,
			InFlightBytes:     fb.InFlightBytes,
			CwndBytes:         cc.CwndBytes,
			PacingRateBps:     cc.PacingRateBps,
			DeliveryRateBps:   fb.DeliveryRateBps,
			TxWireBps:         txRate,
			RxWireBps:         rxRate,
			FailReason:        rt.p.FailReason(),
		})
	}
	if totalRate > 0 {
		for i := range out {
			r := out[i].DeliveryRateBps
			if r <= 0 {
				r = out[i].TxWireBps
			}
			out[i].WeightPct = (r / totalRate) * 100.0
		}
	}
	return out
}
