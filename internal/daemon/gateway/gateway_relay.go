// SPDX-License-Identifier: GPL-3.0-or-later

package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/engine"
	"github.com/nexora-net/nexora/internal/path"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/remotemgmt"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
	"github.com/nexora-net/nexora/internal/transport/nativeudp"
	"github.com/nexora-net/nexora/internal/transport/tcpfallback"
)

type relaySocketKey struct {
	targetName string
	pathID     uint32
}

func (g *GatewayDaemon) startConfiguredRelays(ctx context.Context, relays []config.RelayTargetConfig) {
	for _, rl := range relays {
		if !rl.Enabled {
			continue
		}
		g.launchRelayTarget(ctx, rl)
	}
}

func (g *GatewayDaemon) launchRelayTarget(parent context.Context, rl config.RelayTargetConfig) {
	rctx, rcancel := context.WithCancel(parent)
	g.mu.Lock()
	if prev, ok := g.relayCancels[rl.Name]; ok {
		prev()
	}
	g.relayCancels[rl.Name] = rcancel
	g.mu.Unlock()

	g.wg.Add(1)
	go func(target config.RelayTargetConfig) {
		defer g.wg.Done()
		defer rcancel()
		g.runRelayTargetLoop(rctx, target)
	}(rl)
}

func (g *GatewayDaemon) stopAllRelays() {
	g.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(g.relayCancels))
	for k, c := range g.relayCancels {
		cancels = append(cancels, c)
		delete(g.relayCancels, k)
	}
	for k, c := range g.relaySockets {
		_ = c.Close()
		delete(g.relaySockets, k)
	}
	for k, fb := range g.relayFallbacks {
		_ = fb.Close()
		delete(g.relayFallbacks, k)
	}
	for k, ep := range g.relayMgmtEndpoints {
		ep.Close()
		delete(g.relayMgmtEndpoints, k)
	}
	g.mu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func (g *GatewayDaemon) reconcileRelays(ctx context.Context, oldRelays, newRelays []config.RelayTargetConfig) {
	oldByName := make(map[string]config.RelayTargetConfig, len(oldRelays))
	for _, rl := range oldRelays {
		oldByName[rl.Name] = rl
	}
	newByName := make(map[string]config.RelayTargetConfig, len(newRelays))
	for _, rl := range newRelays {
		newByName[rl.Name] = rl
	}

	for name := range oldByName {
		nr, exists := newByName[name]
		if !exists || !nr.Enabled {
			g.mu.Lock()
			if c, ok := g.relayCancels[name]; ok {
				c()
				delete(g.relayCancels, name)
			}
			g.mu.Unlock()
		}
	}
	for name, nr := range newByName {
		if !nr.Enabled {
			continue
		}
		prev, existed := oldByName[name]
		if !existed || !prev.Enabled || !relayConnectEqual(prev, nr) {
			g.launchRelayTarget(ctx, nr)
		}
	}
}

func relayConnectEqual(a, b config.RelayTargetConfig) bool {
	if a.EgressID != b.EgressID || a.EgressEpoch != b.EgressEpoch {
		return false
	}
	if a.Gateway.ID != b.Gateway.ID || a.Gateway.Enabled != b.Gateway.Enabled ||
		a.Gateway.BootstrapAddr != b.Gateway.BootstrapAddr || a.Gateway.AddrFamily != b.Gateway.AddrFamily ||
		a.Gateway.AllowTCPFallback != b.Gateway.AllowTCPFallback ||
		!slices.Equal(a.Gateway.UDPEndpoints, b.Gateway.UDPEndpoints) {
		return false
	}
	if a.Identity.KeyRef != b.Identity.KeyRef || a.Identity.EdgeID != b.Identity.EdgeID ||
		a.Identity.GatewayID != b.Identity.GatewayID || a.Identity.Handle != b.Identity.Handle ||
		a.Identity.PSK != b.Identity.PSK || a.Identity.NetworkDomain != b.Identity.NetworkDomain ||
		!slices.Equal(a.Identity.AllowedEgresses, b.Identity.AllowedEgresses) ||
		!slices.Equal(a.Identity.AllowedPrefixes, b.Identity.AllowedPrefixes) {
		return false
	}
	return slices.Equal(a.WANs, b.WANs)
}

func (g *GatewayDaemon) runRelayTargetLoop(ctx context.Context, rl config.RelayTargetConfig) {
	backoff := time.Second
	var sessionEpoch uint32 = 1
	for {
		if ctx.Err() != nil {
			return
		}
		connected, err := g.connectRelayTarget(ctx, rl, sessionEpoch)
		if err != nil && ctx.Err() == nil {
			g.telemetry.RecordEvent("warn", "relay", fmt.Sprintf("relay %s session ended: %v", rl.Name, err), time.Now())
		}
		if connected {
			backoff = time.Second
		}
		sessionEpoch++
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 15*time.Second {
				backoff *= 2
			}
		}
	}
}

func (g *GatewayDaemon) resolveRelayEndpoint(ctx context.Context, raw string, addrFamily uint8) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(raw); err == nil && ap.Addr().Zone() == "" {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := net.LookupPort("udp", portStr)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("resolve relay %q: %w", host, err)
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.Zone() != "" {
			continue
		}
		if (addrFamily == 6 && ip.Is6()) || (addrFamily != 6 && ip.Is4()) {
			return netip.AddrPortFrom(ip, uint16(port)), nil
		}
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

func (g *GatewayDaemon) connectRelayTarget(ctx context.Context, rl config.RelayTargetConfig, sessionEpoch uint32) (bool, error) {
	g.mu.RLock()
	cfg := g.cfg
	g.mu.RUnlock()

	cred, err := cfg.RelayCredential(rl)
	if err != nil {
		return false, err
	}
	var udpEPv4, udpEPv6 netip.AddrPort
	for _, ep := range rl.Gateway.UDPEndpoints {
		ap, rerr := g.resolveRelayEndpoint(ctx, ep, rl.Gateway.AddrFamily)
		if rerr != nil {
			continue
		}
		if ap.Addr().Is6() {
			if !udpEPv6.IsValid() {
				udpEPv6 = ap
			}
		} else {
			if !udpEPv4.IsValid() {
				udpEPv4 = ap
			}
		}
	}
	remoteAP := udpEPv4
	if rl.Gateway.AddrFamily == 6 && udpEPv6.IsValid() {
		remoteAP = udpEPv6
	} else if !remoteAP.IsValid() {
		remoteAP = udpEPv6
	}
	if !remoteAP.IsValid() {
		return false, fmt.Errorf("relay %s: unable to resolve udp_endpoints", rl.Name)
	}
	bootAP, err := g.resolveRelayEndpoint(ctx, rl.Gateway.BootstrapAddr, rl.Gateway.AddrFamily)
	if err != nil {
		return false, fmt.Errorf("relay %s resolve bootstrap: %w", rl.Name, err)
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", bootAP.String())
	if err != nil {
		return false, err
	}

	supCaps := protocol.AllSupportedCapsV1
	optCaps := protocol.DefaultOptionalCaps
	if !rl.Gateway.AllowTCPFallback {
		supCaps &^= protocol.CapTCPFallback
		optCaps &^= protocol.CapTCPFallback
	}
	var sid [16]byte
	_, _ = rand.Read(sid[:])
	boot, err := security.ClientBootstrap(conn, cred, sid, sessionEpoch, security.BootstrapConfig{
		LocalSupportedCaps: supCaps,
		LocalRequiredCaps:  protocol.DefaultRequiredCaps,
		LocalOptionalCaps:  optCaps,
		LocalBootEpoch:     uint64(g.startedAt.UnixNano()),
	})
	if err != nil {
		_ = conn.Close()
		return false, err
	}

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	rawParams, err := boot.Receiver.ReadOpen(boot.Reader)
	if err != nil {
		_ = conn.Close()
		return false, err
	}
	frames, err := protocol.DecodeFrames(rawParams)
	if err != nil || len(frames) == 0 || frames[0].Type != protocol.FrameSessionParameters {
		_ = conn.Close()
		return false, errors.New("relay: invalid SESSION_PARAMETERS from next-hop")
	}
	params, err := protocol.DecodeSessionParameters(frames[0].Body)
	if err != nil {
		_ = conn.Close()
		return false, err
	}
	ackWire, _ := protocol.AppendFrame(nil, protocol.ControlAck{MsgIDs: []uint64{params.ControlMsgID}}.Encode())
	if err := boot.Sender.SealWrite(conn, ackWire); err != nil {
		_ = conn.Close()
		return false, err
	}
	_ = conn.SetDeadline(time.Time{})

	keepFallback := rl.Gateway.AllowTCPFallback && (boot.NegotiatedCaps&protocol.CapTCPFallback) != 0
	var fbCarrier *tcpfallback.Carrier
	if keepFallback {
		fbCarrier = tcpfallback.NewCarrier(conn, boot.Reader, boot.Sender, boot.Receiver)
	} else {
		_ = conn.Close()
	}

	sess := session.New(session.Config{
		Bootstrap:     boot,
		RoleIsGateway: false,
		LocalBoot:     uint64(g.startedAt.UnixNano()),
		SuspendTTL:    time.Duration(cfg.Limits.SuspendTTLSec) * time.Second,
		MaxFlows:      cfg.Limits.MaxFlows,
		MaxPaths:      cfg.Limits.MaxPaths,
		Egresses:      params.Egresses,
	})
	sess.ApplyParameters(params)

	node := engine.NewNode(engine.NodeConfig{
		Role:        engine.RoleEdge,
		LocalNodeID: cfg.Identity.KeyRef,
		Session:     sess,
		Budgets:     g.budgets,
		Recovery:    cfg.RecoveryPolicy(),
		Telemetry:   g.telemetry,
		OnTxReady:   g.signalTxWake,
	})
	node.SetOnFlowClosed(func(fid uint64) {
		g.relayRouter.OnFlowClosed(node, fid, time.Now())
	})
	relayMgmtEP := remotemgmt.NewEndpoint(sess, nil)
	node.SetMgmtFrameHandler(relayMgmtEP.HandleFrame)

	g.mu.Lock()
	g.relayNodes[rl.Name] = node
	g.relayMgmtEndpoints[rl.Name] = relayMgmtEP
	if fbCarrier != nil {
		g.relayFallbacks[rl.Name] = fbCarrier
	}
	g.mu.Unlock()
	g.relayRouter.BindTargetNode(rl.Name, node)

	defer func() {
		relayMgmtEP.Close()
		g.relayRouter.UnbindTargetNode(rl.Name, node, time.Now())
		g.mu.Lock()
		if g.relayNodes[rl.Name] == node {
			delete(g.relayNodes, rl.Name)
		}
		if g.relayMgmtEndpoints[rl.Name] == relayMgmtEP {
			delete(g.relayMgmtEndpoints, rl.Name)
		}
		g.mu.Unlock()
	}()

	g.telemetry.RecordEvent("info", "relay", fmt.Sprintf("relay %s connected to %s (epoch=%d)", rl.Name, rl.Gateway.BootstrapAddr, sessionEpoch), time.Now())

	var localWG sync.WaitGroup
	pathCtx, pathCancel := context.WithCancel(ctx)
	defer pathCancel()

	var openedKeys []relaySocketKey
	var closeOnce sync.Once
	closeLocal := func() {
		closeOnce.Do(func() {
			if fbCarrier != nil {
				_ = fbCarrier.Close()
			}
			g.mu.Lock()
			if fbCarrier != nil && g.relayFallbacks[rl.Name] == fbCarrier {
				delete(g.relayFallbacks, rl.Name)
			}
			for _, k := range openedKeys {
				if c, ok := g.relaySockets[k]; ok {
					_ = c.Close()
					delete(g.relaySockets, k)
				}
			}
			g.mu.Unlock()
		})
	}
	defer closeLocal()

	// Build outbound WAN list (falls back to single default socket if relay.wans is empty).
	wans := rl.WANs
	if len(wans) == 0 {
		wans = []config.WANConfig{{
			ID:          1,
			Name:        "relay-default",
			Enabled:     true,
			Independent: true,
		}}
	}

	var pathID uint32 = 1
	for _, w := range wans {
		if !w.Enabled {
			continue
		}
		wHasV4, wHasV6 := w.PrefersAddrFamilies()
		ep := remoteAP
		if wHasV6 && !wHasV4 && udpEPv6.IsValid() {
			ep = udpEPv6
		} else if wHasV4 && !wHasV6 && udpEPv4.IsValid() {
			ep = udpEPv4
		}
		af := uint8(4)
		netw := "udp4"
		if ep.Addr().Is6() {
			af = 6
			netw = "udp6"
		}
		g.mu.RLock()
		enableLinuxNet := g.cfg.Platform.EnableLinuxNet
		g.mu.RUnlock()
		sockCfg := nativeudp.SocketConfig{
			Network:      netw,
			LocalAddr:    w.NormalizedLocalBindAddr(),
			DontFragment: true,
			RecvBuffer:   2 * 1024 * 1024,
			SendBuffer:   2 * 1024 * 1024,
		}
		if enableLinuxNet {
			sockCfg.Device = w.Interface
			sockCfg.Mark = w.Mark
		}
		uconn, uerr := nativeudp.Listen(pathCtx, sockCfg)
		if uerr != nil {
			continue
		}
		pid := pathID
		pathID++
		ke, sec := sess.CurrentKeyMaterial()
		p := path.NewPath(path.PathConfig{
			SessionID:    sess.ID,
			SessionEpoch: sess.Epoch,
			KeyEpoch:     ke,
			EpochSecret:  sec,
			ID:           pid,
			Epoch:        1,
			WANID:        w.ID,
			WANName:      w.Name,
			AddrFamily:   af,
			Carrier:      protocol.CarrierNativeUDP,
			RemoteAddr:   ep,
		})
		_ = p.Transition(path.StateValidating, "", time.Now())
		_ = node.AddPath(p, w.BottleneckGroup, w.Independent)

		sk := relaySocketKey{targetName: rl.Name, pathID: pid}
		g.mu.Lock()
		g.relaySockets[sk] = uconn
		g.mu.Unlock()
		openedKeys = append(openedKeys, sk)

		cid := sess.Control.NextID()
		join := protocol.PathJoin{
			ControlMsgID: cid,
			PathID:       pid,
			PathEpoch:    1,
			WANID:        w.ID,
			AddrFamily:   af,
			MTUHint:      uint16(p.MTU.EffectiveOuterDatagram()),
			Carrier:      protocol.CarrierNativeUDP,
			Token:        sess.PathJoinToken(pid, 1),
		}
		if dg, ok := node.SealControlOnPath(pid, []protocol.Frame{join.Encode()}, protocol.OuterFlagProbe|protocol.OuterFlagAckEliciting, ep, time.Now()); ok {
			_, _ = uconn.WriteTo(dg.Wire, ep)
		}

		localWG.Add(1)
		go func(c *nativeudp.Conn) {
			defer localWG.Done()
			g.readRelayUDPLoop(pathCtx, rl.Name, node, c)
		}(uconn)
	}

	if fbCarrier != nil {
		fbPathID := uint32(65000)
		ke, sec := sess.CurrentKeyMaterial()
		fbPath := path.NewPath(path.PathConfig{
			SessionID:    sess.ID,
			SessionEpoch: sess.Epoch,
			KeyEpoch:     ke,
			EpochSecret:  sec,
			ID:           fbPathID,
			Epoch:        1,
			WANID:        0,
			WANName:      "relay-tcp-degraded",
			AddrFamily:   rl.Gateway.AddrFamily,
			Carrier:      protocol.CarrierTCPDegraded,
			RemoteAddr:   bootAP,
		})
		fbPath.MarkVerified()
		now := time.Now()
		_ = fbPath.Transition(path.StateValidating, "", now)
		_ = fbPath.Transition(path.StateWarmup, "", now)
		_ = fbPath.Transition(path.StateDegraded, "relay_tcp_fallback_standby", now)
		_ = node.AddPath(fbPath, "", true)

		localWG.Add(1)
		go func() {
			defer localWG.Done()
			defer func() {
				_ = fbPath.Transition(path.StateFailed, "relay_tcp_fallback_closed", time.Now())
				_ = fbCarrier.Close()
			}()
			for {
				if pathCtx.Err() != nil || sess.State() == session.StateClosed {
					return
				}
				plain, rerr := fbCarrier.RecvFrames()
				if rerr != nil {
					return
				}
				now := time.Now()
				res := node.HandleDegradedFrames(fbPathID, plain, now)
				for _, dp := range res.DeliverIP {
					g.relayRouter.HandleRelayReturn(node, dp, now)
				}
				g.sendRelayDatagrams(rl.Name, res.ImmediateOut)
			}
		}()
	}

	if len(openedKeys) == 0 && fbCarrier == nil {
		return false, fmt.Errorf("relay %s: no usable UDP socket or TCP fallback", rl.Name)
	}

	watch := time.NewTicker(1 * time.Second)
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			pathCancel()
			closeLocal()
			localWG.Wait()
			return true, nil
		case <-watch.C:
			if sess.State() == session.StateClosed {
				pathCancel()
				closeLocal()
				localWG.Wait()
				return true, errors.New("relay session closed")
			}
		}
	}
}

func (g *GatewayDaemon) readRelayUDPLoop(ctx context.Context, targetName string, node *engine.Node, c *nativeudp.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	buf := make([]byte, 2048)
	var res engine.InboundResult
	for {
		n, remote, err := c.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		now := time.Now()
		node.HandleInboundDatagramInto(remote, buf[:n], now, &res)
		for i := range res.DeliverIP {
			g.relayRouter.HandleRelayReturn(node, res.DeliverIP[i], now)
			res.DeliverIP[i].Release()
		}
		g.sendRelayDatagrams(targetName, res.ImmediateOut)
	}
}

func (g *GatewayDaemon) drainRelayNodesTx(now time.Time, txBuf []engine.OutboundDatagram) []engine.OutboundDatagram {
	g.mu.RLock()
	type entry struct {
		name string
		node *engine.Node
	}
	var listBuf [8]entry
	list := listBuf[:0]
	for name, n := range g.relayNodes {
		list = append(list, entry{name: name, node: n})
	}
	g.mu.RUnlock()

	for _, e := range list {
		txBuf = e.node.StepTransmitInto(txBuf, now, 256)
		g.sendRelayDatagrams(e.name, txBuf)
		if len(txBuf) >= 256 {
			g.signalTxWake()
		}
	}
	return txBuf
}

func (g *GatewayDaemon) stepRelayNodes(now time.Time, txBuf []engine.OutboundDatagram) []engine.OutboundDatagram {
	g.mu.RLock()
	type entry struct {
		name string
		node *engine.Node
	}
	var listBuf [8]entry
	list := listBuf[:0]
	for name, n := range g.relayNodes {
		list = append(list, entry{name: name, node: n})
	}
	g.mu.RUnlock()

	for _, e := range list {
		txBuf = e.node.StepTransmitInto(txBuf, now, 256)
		g.sendRelayDatagrams(e.name, txBuf)
		expired := e.node.TickMaintenance(now)
		for i := range expired {
			g.relayRouter.HandleRelayReturn(e.node, expired[i], now)
			expired[i].Release()
		}
	}
	return txBuf
}

func (g *GatewayDaemon) sendRelayDatagrams(targetName string, dgrams []engine.OutboundDatagram) {
	if len(dgrams) == 0 {
		return
	}
	var lastPathID uint32
	var lastConn *nativeudp.Conn
	for i := range dgrams {
		dg := &dgrams[i]
		if dg.Carrier == protocol.CarrierTCPDegraded {
			g.mu.RLock()
			fb := g.relayFallbacks[targetName]
			rn := g.relayNodes[targetName]
			g.mu.RUnlock()
			if fb != nil {
				if err := fb.SendFrames(dg.Wire); err != nil {
					_ = fb.Close()
					g.mu.Lock()
					if g.relayFallbacks[targetName] == fb {
						delete(g.relayFallbacks, targetName)
					}
					g.mu.Unlock()
					if rn != nil {
						if p, ok := rn.Paths.Get(dg.PathID); ok {
							_ = p.Transition(path.StateFailed, "relay_tcp_send_error", time.Now())
						}
					}
				}
			}
			dg.Release()
			continue
		}
		if dg.PathID != lastPathID || lastConn == nil {
			dKey := relaySocketKey{targetName: targetName, pathID: dg.PathID}
			g.mu.RLock()
			lastConn = g.relaySockets[dKey]
			g.mu.RUnlock()
			lastPathID = dg.PathID
		}
		if lastConn != nil && dg.RemoteAddr.IsValid() {
			_, _ = lastConn.WriteTo(dg.Wire, dg.RemoteAddr)
		}
		dg.Release()
	}
}
