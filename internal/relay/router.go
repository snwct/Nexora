// SPDX-License-Identifier: GPL-3.0-or-later

package relay

import (
	"fmt"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexora-net/nexora/internal/engine"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/mihomo"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/session"
)

// TargetSpec describes the routing/failure semantics of one outbound protocol next-hop.
type TargetSpec struct {
	Name           string
	DisplayName    string
	Enabled        bool
	EgressID       uint32
	EgressEpoch    uint32
	OnFailure      string // "reject" (default), "fallback", "direct"
	FallbackTarget string
}

// TargetStatus is the API/UI summary of one outbound relay target.
type TargetStatus struct {
	Name           string `json:"name"`
	DisplayName    string `json:"display_name"`
	Enabled        bool   `json:"enabled"`
	Connected      bool   `json:"connected"`
	State          string `json:"state"`
	OnFailure      string `json:"on_failure"`
	FallbackTarget string `json:"fallback_target,omitempty"`
	ActiveFlows    int64  `json:"active_flows"`
	ActivePaths    int    `json:"active_paths"`
}

// FlowRef uniquely identifies a Flow within a specific Nexora Session.
type FlowRef struct {
	SessionTag   [8]byte
	SessionEpoch uint32
	FlowID       uint64
}

type targetState struct {
	spec        TargetSpec
	node        *engine.Node
	activeFlows atomic.Int64
}

func (t *targetState) isHealthy() bool {
	if !t.spec.Enabled || t.node == nil {
		return false
	}
	if t.node.Session.State() != session.StateActive {
		return false
	}
	return t.node.Paths.HasSchedulable()
}

type mappedOut struct {
	targetName string
	outRef     FlowRef
	outNode    *engine.Node
}

type mappedIn struct {
	targetName string
	inRef      FlowRef
	inNode     *engine.Node
}

// Router executes node-local Mihomo tag->sub-rule decisions on decrypted Flow
// packets and manages bidirectional (inbound Session/Flow <-> outbound Session/Flow)
// relay mappings while preserving original device identity across hops.
type Router struct {
	mu              sync.RWMutex
	localNodeID     string
	directLabel     string
	unmatchedAction string // "reject" (default) or "direct"
	mihomoEng       *mihomo.Engine
	targets         map[string]*targetState

	mapMu   sync.RWMutex
	inToOut map[FlowRef]mappedOut
	outToIn map[FlowRef]mappedIn
}

func NewRouter(localNodeID, directLabel, unmatchedAction string, eng *mihomo.Engine, specs []TargetSpec) *Router {
	if directLabel == "" {
		directLabel = "主节点直出"
	}
	if unmatchedAction == "" {
		unmatchedAction = "reject"
	}
	r := &Router{
		localNodeID:     localNodeID,
		directLabel:     directLabel,
		unmatchedAction: unmatchedAction,
		mihomoEng:       eng,
		targets:         make(map[string]*targetState, len(specs)),
		inToOut:         make(map[FlowRef]mappedOut),
		outToIn:         make(map[FlowRef]mappedIn),
	}
	for _, sp := range specs {
		r.targets[sp.Name] = &targetState{spec: sp}
	}
	return r
}

// UpdatePolicy hot-reloads the Mihomo engine and target failure policies
// without disturbing live outbound relay nodes or already-mapped flows.
func (r *Router) UpdatePolicy(eng *mihomo.Engine, directLabel, unmatchedAction string, specs []TargetSpec) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if directLabel != "" {
		r.directLabel = directLabel
	}
	if unmatchedAction != "" {
		r.unmatchedAction = unmatchedAction
	}
	r.mihomoEng = eng

	nextTargets := make(map[string]*targetState, len(specs))
	for _, sp := range specs {
		if existing, ok := r.targets[sp.Name]; ok {
			existing.spec = sp
			nextTargets[sp.Name] = existing
		} else {
			nextTargets[sp.Name] = &targetState{spec: sp}
		}
	}
	r.targets = nextTargets
}

// BindTargetNode attaches a live outbound engine.Node to targetName.
func (r *Router) BindTargetNode(targetName string, node *engine.Node) {
	r.mu.Lock()
	ts, ok := r.targets[targetName]
	if !ok {
		ts = &targetState{spec: TargetSpec{Name: targetName, DisplayName: targetName, Enabled: true, EgressID: 1, EgressEpoch: 1, OnFailure: "reject"}}
		r.targets[targetName] = ts
	}
	ts.node = node
	r.mu.Unlock()
}

// UnbindTargetNode detaches node from targetName and tears down mappings bound to that session.
func (r *Router) UnbindTargetNode(targetName string, node *engine.Node, now time.Time) {
	r.mu.Lock()
	if ts, ok := r.targets[targetName]; ok && ts.node == node {
		ts.node = nil
	}
	r.mu.Unlock()

	if node == nil {
		return
	}
	// Clean up mappings referencing the disconnected outbound session.
	var staleIn []mappedIn
	r.mapMu.Lock()
	for outRef, mi := range r.outToIn {
		if outRef.SessionTag == node.Session.Tag && outRef.SessionEpoch == node.Session.Epoch {
			delete(r.outToIn, outRef)
			delete(r.inToOut, mi.inRef)
			staleIn = append(staleIn, mi)
		}
	}
	r.mapMu.Unlock()

	r.mu.RLock()
	ts := r.targets[targetName]
	r.mu.RUnlock()
	if ts != nil && len(staleIn) > 0 {
		ts.activeFlows.Add(-int64(len(staleIn)))
	}
	for _, mi := range staleIn {
		if mi.inNode != nil {
			if inFlow, ok := mi.inNode.Flows.LookupByID(mi.inRef.FlowID); ok {
				inFlow.RelayPin.Store(nil)
			}
			mi.inNode.CloseFlow(mi.inRef.FlowID, 3, now)
		}
	}
}

// HandleInboundDelivered evaluates (on first packet) or applies (on subsequent
// packets) the pinned dispatch decision for a decrypted inbound packet.
// Returns (true, localEgressID) when the packet should exit via this node's TUN;
// returns (false, 0) when the packet was relayed to a next-hop or rejected.
func (r *Router) HandleInboundDelivered(inNode *engine.Node, dp engine.DeliveredPacket, now time.Time) (writeLocalTUN bool, localEgressID uint32) {
	if inNode == nil || dp.FlowID == 0 {
		return false, 0
	}
	f, ok := inNode.Flows.LookupByID(dp.FlowID)
	if !ok {
		return false, 0
	}
	b := f.FastBinding()

	// Fast path: Flow already has an immutable dispatch binding (zero clones, zero mapMu locks).
	if b.DispatchResolved {
		switch b.DispatchAction {
		case "local_tun":
			return true, b.EgressID
		case "reject":
			return false, 0
		case "relay":
			if pin := f.RelayPin.Load(); pin != nil && pin.PeerNode != nil && pin.PeerFlow != nil {
				_ = pin.PeerNode.(*engine.Node).SubmitExistingFlow(pin.PeerFlow, dp.Data, now)
				return false, 0
			}
			inRef := FlowRef{
				SessionTag:   inNode.Session.Tag,
				SessionEpoch: inNode.Session.Epoch,
				FlowID:       dp.FlowID,
			}
			r.mapMu.RLock()
			mo, mapped := r.inToOut[inRef]
			r.mapMu.RUnlock()
			if !mapped || mo.outNode == nil {
				return false, 0
			}
			_ = mo.outNode.SubmitExistingFlowPacket(mo.outRef.FlowID, dp.Data, now)
			return false, 0
		default:
			return true, b.EgressID
		}
	}

	inRef := FlowRef{
		SessionTag:   inNode.Session.Tag,
		SessionEpoch: inNode.Session.Epoch,
		FlowID:       dp.FlowID,
	}

	// First-packet decision path.
	r.mu.RLock()
	eng := r.mihomoEng
	directLabel := r.directLabel
	unmatchedAction := r.unmatchedAction
	localNodeID := r.localNodeID
	r.mu.RUnlock()

	if eng == nil {
		f.PinDispatch("default", "local-egress", directLabel, "", "local_tun", "direct local exit")
		return true, b.EgressID
	}

	meta, err := flow.ParseIPMeta(dp.Data, inNode.Session.NetworkDomain, 0)
	if err != nil {
		return false, 0
	}
	mMeta := mihomo.Metadata{
		Network:      protoNetworkName(meta.Proto),
		SrcIP:        meta.SrcIP,
		DstIP:        meta.DstIP,
		SrcPort:      meta.SrcPort,
		DstPort:      meta.DstPort,
		Domain:       b.DomainHint,
		OriginEdgeID: b.OriginEdgeID,
		DeviceID:     b.DeviceID,
		DeviceName:   b.DeviceName,
		Tags:         b.DeviceTags,
	}
	dec := eng.Evaluate(mMeta)
	if !dec.Matched {
		if unmatchedAction == "direct" {
			f.PinDispatch(dec.PolicyName, "UNMATCHED", directLabel, "", "local_tun", "unmatched explicit direct")
			return true, b.EgressID
		}
		f.PinDispatch(dec.PolicyName, "UNMATCHED", "拒绝 (无匹配规则)", "", "reject", "unmatched fail-closed reject")
		inNode.CloseFlow(dp.FlowID, 4, now)
		return false, 0
	}

	switch dec.Target {
	case mihomo.TargetDirect:
		f.PinDispatch(dec.PolicyName, dec.RuleText, directLabel, "", "local_tun", "mihomo direct")
		return true, b.EgressID
	case mihomo.TargetReject, mihomo.TargetRejectDrop:
		f.PinDispatch(dec.PolicyName, dec.RuleText, "拒绝 (REJECT)", "", "reject", "mihomo reject")
		inNode.CloseFlow(dp.FlowID, 4, now)
		return false, 0
	}

	// Relay next-hop execution with hop budget, loop detection, peer authorization,
	// and explicit failure policy (NEVER silent DIRECT fallback).
	if b.HopBudget <= 1 {
		f.PinDispatch(dec.PolicyName, dec.RuleText, "拒绝 (跳数耗尽)", dec.Target, "reject", "hop_budget_exhausted")
		inNode.CloseFlow(dp.FlowID, 5, now)
		return false, 0
	}
	if localNodeID != "" && slices.Contains(b.VisitedNodes, localNodeID) {
		f.PinDispatch(dec.PolicyName, dec.RuleText, "拒绝 (转发环路)", dec.Target, "reject", "relay_loop_detected")
		inNode.CloseFlow(dp.FlowID, 5, now)
		return false, 0
	}

	targetName := dec.Target
	var visitedBuf [4]string
	visitedTargets := visitedBuf[:0]
	for targetName != "" {
		if slices.Contains(visitedTargets, targetName) {
			f.PinDispatch(dec.PolicyName, dec.RuleText, "拒绝 (回退环路)", targetName, "reject", "fallback_cycle")
			inNode.CloseFlow(dp.FlowID, 5, now)
			return false, 0
		}
		visitedTargets = append(visitedTargets, targetName)

		if !inNode.Session.CurrentCredential().AllowsRelayTarget(targetName) {
			f.PinDispatch(dec.PolicyName, dec.RuleText, "拒绝 (未授权目标)", targetName, "reject", "unauthorized_relay_target")
			inNode.CloseFlow(dp.FlowID, 4, now)
			return false, 0
		}

		r.mu.RLock()
		ts := r.targets[targetName]
		var outNode *engine.Node
		var spec TargetSpec
		healthy := false
		if ts != nil {
			spec = ts.spec
			outNode = ts.node
			healthy = ts.isHealthy()
		}
		r.mu.RUnlock()

		if ts == nil {
			f.PinDispatch(dec.PolicyName, dec.RuleText, "拒绝 (未知节点)", targetName, "reject", "unknown_relay_target")
			inNode.CloseFlow(dp.FlowID, 4, now)
			return false, 0
		}

		if healthy && outNode != nil {
			nextVisited := slices.Clone(b.VisitedNodes)
			if localNodeID != "" && !slices.Contains(nextVisited, localNodeID) {
				nextVisited = append(nextVisited, localNodeID)
			}
			nextCtx := &protocol.FlowContext{
				OriginEdgeID: b.OriginEdgeID,
				DeviceID:     b.DeviceID,
				DeviceName:   b.DeviceName,
				TagRevision:  b.TagRevision,
				HopBudget:    b.HopBudget - 1,
				OriginSrcIP:  b.OriginSrcIP,
				DomainHint:   b.DomainHint,
				DomainSource: b.DomainSource,
				DomainTTLSec: b.DomainTTLSec,
				Tags:         slices.Clone(b.DeviceTags),
				VisitedNodes: nextVisited,
			}
			if !nextCtx.OriginSrcIP.IsValid() {
				nextCtx.OriginSrcIP = meta.SrcIP.Unmap()
			}
			exitLabel := fmt.Sprintf("%s (%s)", spec.DisplayName, spec.Name)
			outFlowID, _, err := outNode.SubmitRelayedPacket(
				dp.Data,
				spec.EgressID,
				spec.EgressEpoch,
				nextCtx,
				b.Class,
				b.Delivery,
				b.ReorderBudgetMs,
				exitLabel,
				now,
			)
			if err == nil && outFlowID != 0 {
				outRef := FlowRef{
					SessionTag:   outNode.Session.Tag,
					SessionEpoch: outNode.Session.Epoch,
					FlowID:       outFlowID,
				}
				r.mapMu.Lock()
				r.inToOut[inRef] = mappedOut{targetName: spec.Name, outRef: outRef, outNode: outNode}
				r.outToIn[outRef] = mappedIn{targetName: spec.Name, inRef: inRef, inNode: inNode}
				r.mapMu.Unlock()
				if outFlow, ok := outNode.Flows.LookupByID(outFlowID); ok {
					f.RelayPin.Store(&flow.RelayPin{PeerNode: outNode, PeerFlowID: outFlowID, PeerFlow: outFlow})
					outFlow.RelayPin.Store(&flow.RelayPin{PeerNode: inNode, PeerFlowID: dp.FlowID, PeerFlow: f})
				}
				ts.activeFlows.Add(1)
				f.PinDispatch(dec.PolicyName, dec.RuleText, exitLabel, spec.Name, "relay", "mihomo relay -> "+spec.Name)
				return false, 0
			}
		}

		// Target unavailable or submit failed: honor explicit OnFailure policy.
		switch spec.OnFailure {
		case "fallback":
			targetName = spec.FallbackTarget
			continue
		case "direct":
			label := fmt.Sprintf("%s (%s 故障降级)", directLabel, spec.DisplayName)
			f.PinDispatch(dec.PolicyName, dec.RuleText, label, "", "local_tun", "relay_unavailable_explicit_direct")
			return true, b.EgressID
		default: // "reject" (fail-closed)
			label := fmt.Sprintf("拒绝 (%s 不可用)", spec.DisplayName)
			f.PinDispatch(dec.PolicyName, dec.RuleText, label, spec.Name, "reject", "relay_unavailable_fail_closed")
			inNode.CloseFlow(dp.FlowID, 5, now)
			return false, 0
		}
	}

	f.PinDispatch(dec.PolicyName, dec.RuleText, "拒绝 (中继不可用)", dec.Target, "reject", "relay_exhausted")
	inNode.CloseFlow(dp.FlowID, 5, now)
	return false, 0
}

// HandleRelayReturn maps a return packet received from an outbound next-hop
// straight back to the originating inbound Session/Flow WITHOUT re-running rules.
func (r *Router) HandleRelayReturn(outNode *engine.Node, dp engine.DeliveredPacket, now time.Time) bool {
	if outNode == nil || dp.FlowID == 0 {
		return false
	}
	if outFlow, ok := outNode.Flows.LookupByID(dp.FlowID); ok {
		if pin := outFlow.RelayPin.Load(); pin != nil && pin.PeerNode != nil && pin.PeerFlow != nil {
			return pin.PeerNode.(*engine.Node).SubmitExistingFlow(pin.PeerFlow, dp.Data, now) == nil
		}
	}
	outRef := FlowRef{
		SessionTag:   outNode.Session.Tag,
		SessionEpoch: outNode.Session.Epoch,
		FlowID:       dp.FlowID,
	}
	r.mapMu.RLock()
	mi, ok := r.outToIn[outRef]
	r.mapMu.RUnlock()
	if !ok || mi.inNode == nil {
		return false
	}
	return mi.inNode.SubmitExistingFlowPacket(mi.inRef.FlowID, dp.Data, now) == nil
}

// OnFlowClosed cleans up bidirectional relay state and propagates closure to the paired hop.
func (r *Router) OnFlowClosed(node *engine.Node, flowID uint64, now time.Time) {
	if node == nil || flowID == 0 {
		return
	}
	ref := FlowRef{
		SessionTag:   node.Session.Tag,
		SessionEpoch: node.Session.Epoch,
		FlowID:       flowID,
	}
	var pairedNode *engine.Node
	var pairedFlow uint64
	var targetName string

	r.mapMu.Lock()
	if mo, ok := r.inToOut[ref]; ok {
		delete(r.inToOut, ref)
		delete(r.outToIn, mo.outRef)
		pairedNode = mo.outNode
		pairedFlow = mo.outRef.FlowID
		targetName = mo.targetName
	} else if mi, ok := r.outToIn[ref]; ok {
		delete(r.outToIn, ref)
		delete(r.inToOut, mi.inRef)
		pairedNode = mi.inNode
		pairedFlow = mi.inRef.FlowID
		targetName = mi.targetName
	}
	r.mapMu.Unlock()

	if targetName != "" {
		r.mu.RLock()
		if ts := r.targets[targetName]; ts != nil {
			ts.activeFlows.Add(-1)
		}
		r.mu.RUnlock()
	}
	if pairedNode != nil && pairedFlow != 0 {
		pairedNode.CloseFlow(pairedFlow, 1, now)
	}
}

// Status returns sorted live summaries of all configured outbound relay targets.
func (r *Router) Status() []TargetStatus {
	r.mu.RLock()
	names := make([]string, 0, len(r.targets))
	for k := range r.targets {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]TargetStatus, 0, len(names))
	for _, name := range names {
		ts := r.targets[name]
		st := TargetStatus{
			Name:           ts.spec.Name,
			DisplayName:    ts.spec.DisplayName,
			Enabled:        ts.spec.Enabled,
			OnFailure:      ts.spec.OnFailure,
			FallbackTarget: ts.spec.FallbackTarget,
			ActiveFlows:    max(int64(0), ts.activeFlows.Load()),
			State:          "DISCONNECTED",
		}
		if ts.node != nil {
			st.State = ts.node.Session.State().String()
			st.ActivePaths = len(ts.node.Paths.Schedulable())
			st.Connected = ts.isHealthy()
		}
		out = append(out, st)
	}
	r.mu.RUnlock()
	return out
}

// MihomoRuleStats exposes hit counters for all compiled Mihomo rules on this node.
func (r *Router) MihomoRuleStats() []mihomo.RuleHit {
	r.mu.RLock()
	eng := r.mihomoEng
	r.mu.RUnlock()
	if eng == nil {
		return nil
	}
	return eng.RuleStats()
}

func protoNetworkName(p uint8) string {
	switch p {
	case flow.ProtoTCP:
		return "tcp"
	case flow.ProtoUDP:
		return "udp"
	case flow.ProtoICMPv4:
		return "icmp"
	case flow.ProtoICMPv6:
		return "icmpv6"
	default:
		return ""
	}
}
