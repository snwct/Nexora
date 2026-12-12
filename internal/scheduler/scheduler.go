// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"math"
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/protocol"
)

const (
	DefaultMaxQueueBytes = 3 * 1024 * 1024 // 3 MiB TX queue hard cap
	maxDeficitCap        = 32768           // prevents 32-bit int overflow on OpenWrt
	deviceDRRQuantum     = 2048            // per-device DRR byte slice per round
	flowDRRQuantum       = 1500            // per-flow DRR byte slice per round
)

// PacketItem represents a single logical IP packet or repair fragment queued
// for path selection and transmission. Fields are ordered to avoid padding.
type PacketItem struct {
	EnqueuedAt       time.Time
	Payload          []byte
	AllowedPaths     []uint32
	DeviceKey        string
	FlowID           uint64
	FlowPacketNumber uint64
	Flow             *flow.Flow // optional direct pointer for lazy FPN assignment & lock-free acceptance check
	PoolBuf          *[]byte    // optional backing pooled buffer to release after seal/send
	EgressID         uint32
	ExcludePathID    uint32 // set on repair/duplicate attempts to prefer another path
	ReorderBudgetMs  uint16
	FragOffset       uint16
	TotalLength      uint16
	Class            protocol.TrafficClass
	IsRepair         bool
	IsDuplicate      bool
	FlowAccepted     bool
}

var (
	flowQueuePool = sync.Pool{New: func() any {
		return &flowQueue{items: ringQueue{buf: make([]PacketItem, 8)}}
	}}
	deviceQueuePool = sync.Pool{New: func() any {
		return &deviceQueue{flows: make(map[uint64]*flowQueue, 4), order: make([]uint64, 0, 4)}
	}}
)

func getFlowQueue(flowID uint64) *flowQueue {
	fq := flowQueuePool.Get().(*flowQueue)
	fq.flowID = flowID
	fq.deficit = 0
	fq.active = false
	fq.items.head = 0
	fq.items.count = 0
	return fq
}

func putFlowQueue(fq *flowQueue) {
	if len(fq.items.buf) > 32 {
		fq.items.buf = make([]PacketItem, 8)
	}
	fq.items.head = 0
	fq.items.count = 0
	flowQueuePool.Put(fq)
}

func getDeviceQueue(key string) *deviceQueue {
	dq := deviceQueuePool.Get().(*deviceQueue)
	dq.deviceKey = key
	dq.deficit = 0
	dq.active = false
	dq.cursor = 0
	dq.order = dq.order[:0]
	return dq
}

func putDeviceQueue(dq *deviceQueue) {
	dq.deviceKey = ""
	clear(dq.flows)
	dq.order = dq.order[:0]
	dq.cursor = 0
	deviceQueuePool.Put(dq)
}

// ringQueue is an O(1) push-front / push-back / pop-front deque that zeroes
// popped slots so payload backing arrays are never pinned in heap.
type ringQueue struct {
	buf   []PacketItem
	head  int
	count int
}

func (r *ringQueue) len() int { return r.count }

func (r *ringQueue) grow() {
	newCap := len(r.buf) * 2
	if newCap < 8 {
		newCap = 8
	}
	nb := make([]PacketItem, newCap)
	for i := 0; i < r.count; i++ {
		nb[i] = r.buf[(r.head+i)%len(r.buf)]
	}
	r.buf = nb
	r.head = 0
}

func (r *ringQueue) pushBack(it PacketItem) {
	if r.count == len(r.buf) {
		r.grow()
	}
	idx := (r.head + r.count) % len(r.buf)
	r.buf[idx] = it
	r.count++
}

func (r *ringQueue) pushFront(it PacketItem) {
	if r.count == len(r.buf) {
		r.grow()
	}
	r.head = (r.head - 1 + len(r.buf)) % len(r.buf)
	r.buf[r.head] = it
	r.count++
}

func (r *ringQueue) peekFrontLen() int {
	return len(r.buf[r.head].Payload)
}

func (r *ringQueue) popFront() PacketItem {
	it := r.buf[r.head]
	r.buf[r.head] = PacketItem{} // clear references for GC
	r.head = (r.head + 1) % len(r.buf)
	r.count--
	return it
}

func (r *ringQueue) popBack() PacketItem {
	idx := (r.head + r.count - 1) % len(r.buf)
	it := r.buf[idx]
	r.buf[idx] = PacketItem{}
	r.count--
	return it
}

type flowQueue struct {
	flowID  uint64
	deficit int
	active  bool
	items   ringQueue
}

type deviceQueue struct {
	deviceKey string
	deficit   int
	active    bool
	flows     map[uint64]*flowQueue
	order     []uint64
	cursor    int
}

type classBucket struct {
	class       protocol.TrafficClass
	quantum     int
	deficit     int
	active      bool
	maxShareCap float64
	devices     map[string]*deviceQueue
	order       []string
	cursor      int
	queuedBytes int
}

// FairQueue implements 32-bit-safe hierarchical Device -> Class -> Flow DRR
// fairness with bounded TX memory, O(1) RequeueFront, and priority shedding
// of BACKGROUND traffic (§10.1).
type FairQueue struct {
	mu           sync.Mutex
	buckets      [protocol.NumTrafficClasses]*classBucket
	maxBytes     int
	usedBytes    int
	droppedBytes uint64
	droppedPkts  uint64
	classCursor  int
}

func NewFairQueue(maxBytes int) *FairQueue {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxQueueBytes
	}
	quanta := [protocol.NumTrafficClasses]int{
		protocol.ClassControl:     2048,
		protocol.ClassRealtime:    3072,
		protocol.ClassInteractive: 4096,
		protocol.ClassStreaming:   4096,
		protocol.ClassBulk:        6144,
		protocol.ClassBackground:  1536,
	}
	caps := [protocol.NumTrafficClasses]float64{
		protocol.ClassControl:     0.15,
		protocol.ClassRealtime:    0.35,
		protocol.ClassInteractive: 1.0,
		protocol.ClassStreaming:   1.0,
		protocol.ClassBulk:        1.0,
		protocol.ClassBackground:  0.50,
	}
	fq := &FairQueue{maxBytes: maxBytes}
	for i := 0; i < protocol.NumTrafficClasses; i++ {
		fq.buckets[i] = &classBucket{
			class:       protocol.TrafficClass(i),
			quantum:     quanta[i],
			maxShareCap: caps[i],
			devices:     make(map[string]*deviceQueue),
		}
	}
	return fq
}

// Enqueue adds item to the hierarchical fair queue, shedding BACKGROUND first
// when the global TX cap is reached (§18.4).
func (q *FairQueue) Enqueue(item PacketItem) bool {
	sz := len(item.Payload)
	if sz == 0 || sz > protocol.MaxInnerIPPacket {
		return false
	}
	if item.Class >= protocol.NumTrafficClasses {
		item.Class = protocol.ClassBulk
	}
	if item.DeviceKey == "" {
		item.DeviceKey = "default"
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	if q.usedBytes+sz > q.maxBytes {
		if item.Class < protocol.ClassBackground {
			q.shedClassLocked(protocol.ClassBackground, sz)
		}
		if q.usedBytes+sz > q.maxBytes {
			q.droppedPkts++
			q.droppedBytes += uint64(sz)
			return false
		}
	}

	b := q.buckets[item.Class]
	if b.maxShareCap < 1.0 && float64(b.queuedBytes+sz) > float64(q.maxBytes)*b.maxShareCap {
		q.droppedPkts++
		q.droppedBytes += uint64(sz)
		return false
	}

	dq, ok := b.devices[item.DeviceKey]
	if !ok {
		dq = getDeviceQueue(item.DeviceKey)
		b.devices[item.DeviceKey] = dq
		b.order = append(b.order, item.DeviceKey)
	}
	fq, ok := dq.flows[item.FlowID]
	if !ok {
		fq = getFlowQueue(item.FlowID)
		dq.flows[item.FlowID] = fq
		dq.order = append(dq.order, item.FlowID)
	}
	fq.items.pushBack(item)
	b.queuedBytes += sz
	q.usedBytes += sz
	return true
}

// RequeueFront restores an unsent dequeued packet to the head of its flow queue
// in O(1) so intra-flow FlowPacketNumber ordering is never scrambled.
func (q *FairQueue) RequeueFront(item PacketItem) {
	sz := len(item.Payload)
	if sz == 0 {
		return
	}
	if item.Class >= protocol.NumTrafficClasses {
		item.Class = protocol.ClassBulk
	}
	if item.DeviceKey == "" {
		item.DeviceKey = "default"
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	b := q.buckets[item.Class]
	dq, ok := b.devices[item.DeviceKey]
	if !ok {
		dq = getDeviceQueue(item.DeviceKey)
		b.devices[item.DeviceKey] = dq
		b.order = append(b.order, "")
		copy(b.order[1:], b.order)
		b.order[0] = item.DeviceKey
		b.cursor = 0
	}
	fq, ok := dq.flows[item.FlowID]
	if !ok {
		fq = getFlowQueue(item.FlowID)
		dq.flows[item.FlowID] = fq
		dq.order = append(dq.order, 0)
		copy(dq.order[1:], dq.order)
		dq.order[0] = item.FlowID
		dq.cursor = 0
	}
	fq.items.pushFront(item)
	// Refund DRR deficits charged during Dequeue so transiently blocked items do
	// not burn flow/device/class fairness quotas (M-14).
	fq.deficit = capDeficit(fq.deficit + sz)
	dq.deficit = capDeficit(dq.deficit + sz)
	b.deficit = capDeficit(b.deficit + sz)
	b.queuedBytes += sz
	q.usedBytes += sz
}

func (q *FairQueue) shedClassLocked(c protocol.TrafficClass, needBytes int) {
	b := q.buckets[c]
	freed := 0
	for len(b.order) > 0 && freed < needBytes {
		devKey := b.order[len(b.order)-1]
		dq := b.devices[devKey]
		if len(dq.order) == 0 {
			delete(b.devices, devKey)
			putDeviceQueue(dq)
			b.order = b.order[:len(b.order)-1]
			continue
		}
		fid := dq.order[len(dq.order)-1]
		fq := dq.flows[fid]
		if fq.items.len() == 0 {
			delete(dq.flows, fid)
			putFlowQueue(fq)
			dq.order = dq.order[:len(dq.order)-1]
			continue
		}
		last := fq.items.popBack()
		sz := len(last.Payload)
		freed += sz
		b.queuedBytes -= sz
		q.usedBytes -= sz
		q.droppedPkts++
		q.droppedBytes += uint64(sz)
		if fq.items.len() == 0 {
			delete(dq.flows, fid)
			putFlowQueue(fq)
			dq.order = dq.order[:len(dq.order)-1]
		}
		if len(dq.order) == 0 {
			delete(b.devices, devKey)
			putDeviceQueue(dq)
			b.order = b.order[:len(b.order)-1]
		}
	}
}

func capDeficit(d int) int {
	if d > maxDeficitCap {
		return maxDeficitCap
	}
	if d < 0 {
		return 0
	}
	return d
}

// Dequeue pops the next packet using capped weighted Class -> Device -> Flow DRR.
// Quantum is added only when entering a fresh round for a class/device/flow,
// guaranteeing balanced byte-level fairness even across 20:1 flow ratios and
// jumbo packets up to MaxInnerIPPacket (9000B).
func (q *FairQueue) Dequeue() (PacketItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.usedBytes == 0 {
		return PacketItem{}, false
	}
	for pass := 0; pass < 8; pass++ {
		for step := 0; step < protocol.NumTrafficClasses; step++ {
			idx := (q.classCursor + step) % protocol.NumTrafficClasses
			b := q.buckets[idx]
			if len(b.order) == 0 {
				b.deficit = 0
				b.active = false
				continue
			}
			if !b.active {
				b.deficit = capDeficit(b.deficit + b.quantum)
				b.active = true
			}
			if item, ok := q.dequeueFromBucketLocked(b); ok {
				if len(b.order) == 0 {
					b.deficit = 0
					b.active = false
					q.classCursor = (idx + 1) % protocol.NumTrafficClasses
				} else if b.deficit < b.nextPacketSize() {
					b.active = false
					q.classCursor = (idx + 1) % protocol.NumTrafficClasses
				} else {
					q.classCursor = idx
				}
				return item, true
			}
			// Bucket did not have enough deficit this round; yield to next class.
			b.active = false
			q.classCursor = (idx + 1) % protocol.NumTrafficClasses
		}
	}
	// Guaranteed progress for jumbo packets up to MaxInnerIPPacket.
	for i := 0; i < protocol.NumTrafficClasses; i++ {
		b := q.buckets[i]
		if len(b.order) > 0 {
			b.deficit = maxDeficitCap
			b.active = true
			if item, ok := q.dequeueFromBucketLocked(b); ok {
				if len(b.order) == 0 {
					b.deficit = 0
					b.active = false
				}
				return item, true
			}
		}
	}
	return PacketItem{}, false
}

func (dq *deviceQueue) nextPacketSize() int {
	if len(dq.order) == 0 {
		return 0
	}
	cur := dq.cursor
	if cur >= len(dq.order) {
		cur = 0
	}
	fq := dq.flows[dq.order[cur]]
	if fq == nil || fq.items.len() == 0 {
		return 0
	}
	return fq.items.peekFrontLen()
}

func (b *classBucket) nextPacketSize() int {
	if len(b.order) == 0 {
		return 0
	}
	cur := b.cursor
	if cur >= len(b.order) {
		cur = 0
	}
	dq := b.devices[b.order[cur]]
	if dq == nil {
		return 0
	}
	return dq.nextPacketSize()
}

func (q *FairQueue) dequeueFromBucketLocked(b *classBucket) (PacketItem, bool) {
	nDevs := len(b.order)
	for tries := 0; tries < nDevs && len(b.order) > 0; tries++ {
		if b.cursor >= len(b.order) {
			b.cursor = 0
		}
		devKey := b.order[b.cursor]
		dq := b.devices[devKey]
		if len(dq.order) == 0 {
			delete(b.devices, devKey)
			putDeviceQueue(dq)
			b.order = append(b.order[:b.cursor], b.order[b.cursor+1:]...)
			continue
		}
		if !dq.active {
			dq.deficit = capDeficit(dq.deficit + deviceDRRQuantum)
			dq.active = true
		}

		nFlows := len(dq.order)
		for ftries := 0; ftries < nFlows && len(dq.order) > 0; ftries++ {
			if dq.cursor >= len(dq.order) {
				dq.cursor = 0
			}
			fid := dq.order[dq.cursor]
			fq := dq.flows[fid]
			if fq.items.len() == 0 {
				delete(dq.flows, fid)
				putFlowQueue(fq)
				dq.order = append(dq.order[:dq.cursor], dq.order[dq.cursor+1:]...)
				continue
			}
			if !fq.active {
				fq.deficit = capDeficit(fq.deficit + flowDRRQuantum)
				fq.active = true
			}
			sz := fq.items.peekFrontLen()
			if sz > fq.deficit && b.deficit >= maxDeficitCap {
				fq.deficit = sz
				dq.deficit = max(dq.deficit, sz)
			}
			if sz <= fq.deficit && sz <= dq.deficit && sz <= b.deficit {
				head := fq.items.popFront()
				fq.deficit -= sz
				dq.deficit -= sz
				b.deficit -= sz
				b.queuedBytes -= sz
				q.usedBytes -= sz
				if fq.items.len() == 0 {
					delete(dq.flows, fid)
					putFlowQueue(fq)
					dq.order = append(dq.order[:dq.cursor], dq.order[dq.cursor+1:]...)
				} else if fq.deficit < fq.items.peekFrontLen() {
					fq.active = false
					dq.cursor = (dq.cursor + 1) % len(dq.order)
				}
				if len(dq.order) == 0 {
					delete(b.devices, devKey)
					putDeviceQueue(dq)
					b.order = append(b.order[:b.cursor], b.order[b.cursor+1:]...)
				} else if dq.deficit < dq.nextPacketSize() {
					dq.active = false
					b.cursor = (b.cursor + 1) % len(b.order)
				}
				return head, true
			}
			if sz > fq.deficit {
				fq.active = false
				dq.cursor = (dq.cursor + 1) % len(dq.order)
				continue
			}
			if sz > dq.deficit {
				dq.active = false
				if len(b.order) > 0 {
					b.cursor = (b.cursor + 1) % len(b.order)
				}
				break
			}
			return PacketItem{}, false
		}
		if len(dq.order) == 0 {
			delete(b.devices, devKey)
			putDeviceQueue(dq)
			b.order = append(b.order[:b.cursor], b.order[b.cursor+1:]...)
		} else if dq.active {
			dq.active = false
			if len(b.order) > 0 {
				b.cursor = (b.cursor + 1) % len(b.order)
			}
		}
	}
	return PacketItem{}, false
}

func (q *FairQueue) UsedBytes() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.usedBytes
}

func (q *FairQueue) DropStats() (pkts, bytes uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.droppedPkts, q.droppedBytes
}

// PathCandidate describes the live admission and timing metrics of one candidate path.
type PathCandidate struct {
	NextSendAt       time.Time
	EffectiveRateBps float64 // bits/sec = min(cc pacing, WAN, egress, gateway)
	OneWayDelay      time.Duration
	RTTVar           time.Duration
	LossRate         float64
	MaxInnerPayload  int
	PathID           uint32
	WANID            uint32
	Carrier          protocol.CarrierType
	Schedulable      bool
	CwndAvailable    bool
	BudgetAvailable  bool
	PacingBlocked    bool
	Degraded         bool
}

// SelectionResult exposes the winning path, optional exclusion reasons, and whether
// a non-selection is permanent for the current path set (Unroutable) vs transient.
type SelectionResult struct {
	EstimatedEAT    time.Time
	ExcludedReasons map[uint32]string
	PathID          uint32
	Selected        bool
	Unroutable      bool
}

// PathSelector chooses the minimum Estimated Arrival Time path while preventing
// slow or lossy paths from stalling fast paths.
type PathSelector struct{}

func NewPathSelector() *PathSelector {
	return &PathSelector{}
}

// SelectFast executes EAT path selection with ZERO heap allocations (omitting ExcludedReasons).
func (s *PathSelector) SelectFast(item PacketItem, candidates []PathCandidate, now time.Time) SelectionResult {
	return s.selectImpl(item, candidates, now, false)
}

func (s *PathSelector) Select(item PacketItem, candidates []PathCandidate, now time.Time) SelectionResult {
	return s.selectImpl(item, candidates, now, true)
}

func (s *PathSelector) selectImpl(item PacketItem, candidates []PathCandidate, now time.Time, recordReasons bool) SelectionResult {
	var res SelectionResult
	if recordReasons {
		res.ExcludedReasons = make(map[uint32]string, len(candidates))
	}
	if len(candidates) == 0 {
		return res
	}

	hasPolicyMatch := false
	hasSchedulableNativeUDP := false
	fastestDelay := time.Duration(math.MaxInt64)
	var fastestPathID uint32

	for i := range candidates {
		c := &candidates[i]
		if !c.Schedulable || !pathAllowed(c.PathID, item.AllowedPaths) {
			continue
		}
		hasPolicyMatch = true
		if c.Carrier == protocol.CarrierNativeUDP {
			hasSchedulableNativeUDP = true
		}
		admissible := c.CwndAvailable && c.BudgetAvailable && !c.PacingBlocked && (item.ExcludePathID == 0 || c.PathID != item.ExcludePathID)
		if !admissible {
			continue
		}
		if hasSchedulableNativeUDP && c.Carrier == protocol.CarrierTCPDegraded {
			continue
		}
		if c.OneWayDelay < fastestDelay {
			fastestDelay = c.OneWayDelay
			fastestPathID = c.PathID
		}
	}
	if !hasPolicyMatch {
		res.Unroutable = true
		return res
	}
	if hasSchedulableNativeUDP {
		fastestDelay = time.Duration(math.MaxInt64)
		fastestPathID = 0
		for i := range candidates {
			c := &candidates[i]
			if !c.Schedulable || !pathAllowed(c.PathID, item.AllowedPaths) || c.Carrier == protocol.CarrierTCPDegraded {
				continue
			}
			admissible := c.CwndAvailable && c.BudgetAvailable && !c.PacingBlocked && (item.ExcludePathID == 0 || c.PathID != item.ExcludePathID)
			if !admissible {
				continue
			}
			if c.OneWayDelay < fastestDelay {
				fastestDelay = c.OneWayDelay
				fastestPathID = c.PathID
			}
		}
	}
	if fastestDelay == time.Duration(math.MaxInt64) {
		fastestDelay = 0
	}

	reorderLimit := time.Duration(item.ReorderBudgetMs) * time.Millisecond
	if reorderLimit <= 0 {
		reorderLimit = 120 * time.Millisecond
	}

	var bestID uint32
	var bestEAT time.Time
	found := false

	var fallbackID uint32
	var fallbackEAT time.Time
	hasFallback := false

	wireBytes := len(item.Payload) + protocol.OuterOverhead + protocol.IPDataHeaderSize
	for i := range candidates {
		c := &candidates[i]
		if !c.Schedulable {
			if recordReasons {
				res.ExcludedReasons[c.PathID] = "path_not_schedulable"
			}
			continue
		}
		if !pathAllowed(c.PathID, item.AllowedPaths) {
			if recordReasons {
				res.ExcludedReasons[c.PathID] = "policy_path_excluded"
			}
			continue
		}
		if hasSchedulableNativeUDP && c.Carrier == protocol.CarrierTCPDegraded {
			if recordReasons {
				res.ExcludedReasons[c.PathID] = "degraded_carrier_isolated"
			}
			continue
		}
		if !c.CwndAvailable {
			if recordReasons {
				res.ExcludedReasons[c.PathID] = "cwnd_full"
			}
			continue
		}
		if !c.BudgetAvailable {
			if recordReasons {
				res.ExcludedReasons[c.PathID] = "budget_exhausted"
			}
			continue
		}
		if c.PacingBlocked {
			if recordReasons {
				res.ExcludedReasons[c.PathID] = "pacing_wait"
			}
			continue
		}

		rateBytesPS := math.Max(c.EffectiveRateBps/8.0, 64*1024)
		txStart := c.NextSendAt
		if txStart.Before(now) {
			txStart = now
		}
		serDelay := time.Duration(float64(wireBytes) / rateBytesPS * float64(time.Second))
		riskPenalty := computeRiskPenalty(*c, item)
		eat := txStart.Add(serDelay + c.OneWayDelay + riskPenalty)

		if !hasFallback || eat.Before(fallbackEAT) {
			hasFallback = true
			fallbackID = c.PathID
			fallbackEAT = eat
		}

		if item.Class != protocol.ClassBackground && fastestPathID != 0 && c.PathID != fastestPathID {
			delta := (c.OneWayDelay - fastestDelay) + c.RTTVar
			if delta > reorderLimit {
				if recordReasons {
					res.ExcludedReasons[c.PathID] = "delay_delta_exceeds_reorder_budget"
				}
				continue
			}
		}

		if !found || eat.Before(bestEAT) {
			found = true
			bestID = c.PathID
			bestEAT = eat
		}
	}

	if found {
		res.Selected = true
		res.PathID = bestID
		res.EstimatedEAT = bestEAT
		return res
	}
	if hasFallback {
		res.Selected = true
		res.PathID = fallbackID
		res.EstimatedEAT = fallbackEAT
	}
	return res
}

func computeRiskPenalty(c PathCandidate, item PacketItem) time.Duration {
	var penalty time.Duration
	jitterWeight := 1.0
	lossMsPerPct := 5.0
	switch item.Class {
	case protocol.ClassControl, protocol.ClassRealtime:
		jitterWeight = 2.5
		lossMsPerPct = 15.0
	case protocol.ClassInteractive:
		jitterWeight = 1.5
		lossMsPerPct = 10.0
	case protocol.ClassBackground:
		jitterWeight = 0.5
		lossMsPerPct = 2.0
	}
	penalty += time.Duration(float64(c.RTTVar) * jitterWeight)
	penalty += time.Duration(c.LossRate * 100.0 * lossMsPerPct * float64(time.Millisecond))
	if c.Degraded {
		penalty += 30 * time.Millisecond
	}
	if (item.IsRepair || item.IsDuplicate) && item.ExcludePathID != 0 && c.PathID == item.ExcludePathID {
		penalty += 250 * time.Millisecond
	}
	return penalty
}

func pathAllowed(pathID uint32, allowed []uint32) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, id := range allowed {
		if id == pathID {
			return true
		}
	}
	return false
}
