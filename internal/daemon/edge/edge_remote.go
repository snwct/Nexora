// SPDX-License-Identifier: GPL-3.0-or-later

package edge

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/nexora-net/nexora/internal/management"
	"github.com/nexora-net/nexora/internal/remotemgmt"
	"github.com/nexora-net/nexora/internal/session"
)

func jsonErrBody(msg string) []byte {
	b, err := json.Marshal(map[string]string{"error": msg})
	if err != nil {
		return []byte(`{"error":"json encode failed"}`)
	}
	return b
}

// SetConfigPath records the Edge config path for optional atomic persistence on
// non-ephemeral Linux deployments (skipped for OpenWrt /var/run/nexora/*.json).
func (d *EdgeDaemon) SetConfigPath(path string) {
	d.mu.Lock()
	d.configPath = strings.TrimSpace(path)
	d.mu.Unlock()
}

// RemoteTargets returns all configured remote Gateways with live tunnel and
// remote-management capability status.
func (d *EdgeDaemon) RemoteTargets() []management.RemoteTargetInfo {
	d.mu.RLock()
	defer d.mu.RUnlock()

	out := make([]management.RemoteTargetInfo, 0, len(d.cfg.Gateways))
	for _, gw := range d.cfg.Gateways {
		info := management.RemoteTargetInfo{
			ID:            gw.ID,
			Name:          gw.Name,
			Kind:          "gateway",
			BootstrapAddr: gw.BootstrapAddr,
		}
		if info.Name == "" {
			info.Name = gw.ID
		}
		if n, ok := d.nodes[gw.ID]; ok && n != nil {
			st := n.Session.State()
			info.Connected = st == session.StateActive || st == session.StateSuspended
			info.SessionTag = hex.EncodeToString(n.Session.Tag[:])
			info.ActivePaths = len(n.Paths.Schedulable())
		}
		if ep, ok := d.mgmtEndpoints[gw.ID]; ok && ep != nil {
			info.RemoteMgmtSupported = ep.SupportsRemoteMgmt()
		}
		out = append(out, info)
	}
	return out
}

// RemoteCall executes an authenticated, encrypted management RPC against a
// connected Gateway (and optionally 1 hop further to its relay target).
func (d *EdgeDaemon) RemoteCall(ctx context.Context, targetID, relayTarget, op string, reqBody []byte) (int, []byte, error) {
	targetID = strings.TrimSpace(targetID)
	relayTarget = strings.TrimSpace(relayTarget)
	op = strings.TrimSpace(op)
	if targetID == "" || op == "" {
		return http.StatusBadRequest, jsonErrBody("gateway target and op required"), nil
	}

	d.mu.RLock()
	ep := d.mgmtEndpoints[targetID]
	d.mu.RUnlock()
	if ep == nil {
		return http.StatusServiceUnavailable, jsonErrBody(fmt.Sprintf("gateway %q is not connected", targetID)), nil
	}

	fullOp := op
	if relayTarget != "" {
		fullOp = "relay:" + relayTarget + "/" + op
	}
	code, resp, err := ep.Call(ctx, fullOp, reqBody)
	if err != nil {
		switch {
		case errors.Is(err, remotemgmt.ErrUnsupported):
			return http.StatusNotImplemented, jsonErrBody(fmt.Sprintf("gateway %q does not support in-tunnel remote management", targetID)), nil
		case errors.Is(err, remotemgmt.ErrSessionInactive):
			return http.StatusServiceUnavailable, jsonErrBody(fmt.Sprintf("gateway %q session is not active", targetID)), nil
		default:
			return 0, nil, err
		}
	}
	return int(code), resp, nil
}
