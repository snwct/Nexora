// SPDX-License-Identifier: GPL-3.0-or-later

package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/management"
	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/remotemgmt"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/session"
	"github.com/nexora-net/nexora/internal/version"
)

const maxRemoteRulesFileRead = 256 * 1024

// SetConfigPath configures the on-disk JSON file path used to persist remotely
// applied or reloaded Gateway configurations across restarts.
func (g *GatewayDaemon) SetConfigPath(path string) {
	g.mu.Lock()
	g.configPath = strings.TrimSpace(path)
	g.mu.Unlock()
}

func marshalJSONBody(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"error":"json encode failed"}`)
	}
	return b
}

func jsonErrBody(msg string) []byte {
	return marshalJSONBody(map[string]string{"error": msg})
}

type remoteConfigRequest struct {
	Config             json.RawMessage `json:"config,omitempty"`
	Patch              json.RawMessage `json:"patch,omitempty"`
	Persist            *bool           `json:"persist,omitempty"`
	ConfirmSelfLockout bool            `json:"confirm_self_lockout,omitempty"`
}

type remoteConfigPatch struct {
	Mihomo        *config.MihomoConfig        `json:"mihomo,omitempty"`
	DNS           *config.DNSConfig           `json:"dns,omitempty"`
	Relays        *[]config.RelayTargetConfig `json:"relays,omitempty"`
	Peers         *[]config.PeerAuthConfig    `json:"peers,omitempty"`
	Egresses      *[]config.EgressConfig      `json:"egresses,omitempty"`
	GatewayBudget *config.GatewayBudgetConfig `json:"gateway_budget,omitempty"`
	Recovery      *config.RecoveryConfig      `json:"recovery,omitempty"`
	Scheduler     *config.SchedulerConfig     `json:"scheduler,omitempty"`
}

func (g *GatewayDaemon) handleRemoteMgmtRPC(ctx context.Context, sess *session.Session, op string, reqBody []byte) (uint16, []byte) {
	cred := sess.CurrentCredential()
	op = strings.TrimSpace(op)

	if op == "ping" {
		g.mu.RLock()
		cfg := g.cfg
		cfgPath := g.configPath
		g.mu.RUnlock()
		return http.StatusOK, marshalJSONBody(map[string]any{
			"node_id":           cfg.Identity.KeyRef,
			"role":              cfg.Role,
			"version":           version.Version,
			"config_version":    cfg.Version,
			"allow_remote_mgmt": cred.AllowRemoteMgmt,
			"persist_supported": cfgPath != "",
			"peer_key_ref":      cred.KeyRef,
		})
	}

	if !cred.AllowRemoteMgmt {
		return http.StatusForbidden, jsonErrBody(fmt.Sprintf(
			"remote management disabled for peer %q; set peers[].allow_remote_mgmt=true on gateway %q",
			cred.KeyRef, g.nodeID(),
		))
	}

	// Single-hop forwarding to an authorized outbound relay target ("relay:<name>/<subop>").
	if rest, isRelay := strings.CutPrefix(op, "relay:"); isRelay {
		target, subOp, ok := strings.Cut(rest, "/")
		target = strings.TrimSpace(target)
		subOp = strings.TrimSpace(subOp)
		if !ok || target == "" || subOp == "" {
			return http.StatusBadRequest, jsonErrBody("invalid relay op format (expected relay:<target>/<op>)")
		}
		if strings.HasPrefix(subOp, "relay:") {
			return http.StatusBadRequest, jsonErrBody("nested multi-hop remote management exceeds 1-hop limit")
		}
		if !cred.AllowsRelayTarget(target) {
			return http.StatusForbidden, jsonErrBody(fmt.Sprintf("peer %q is not authorized to manage relay target %q", cred.KeyRef, target))
		}
		g.mu.RLock()
		ep := g.relayMgmtEndpoints[target]
		g.mu.RUnlock()
		if ep == nil {
			return http.StatusServiceUnavailable, jsonErrBody(fmt.Sprintf("relay target %q is not connected", target))
		}
		code, resp, err := ep.Call(ctx, subOp, reqBody)
		if err != nil {
			if errors.Is(err, remotemgmt.ErrUnsupported) {
				return http.StatusNotImplemented, jsonErrBody(fmt.Sprintf("relay target %q does not support remote management", target))
			}
			return http.StatusBadGateway, jsonErrBody(fmt.Sprintf("relay %q RPC %q failed: %v", target, subOp, err))
		}
		return code, resp
	}

	switch op {
	case "status":
		st := g.Status()
		st.Version = version.Version
		st.Commit = version.Commit
		g.mu.RLock()
		cfg := g.cfg
		cfgPath := g.configPath
		g.mu.RUnlock()
		return http.StatusOK, marshalJSONBody(map[string]any{
			"node_id":           cfg.Identity.KeyRef,
			"config_path":       cfgPath,
			"persist_supported": cfgPath != "",
			"allow_remote_mgmt": true,
			"status":            st,
			"relays":            g.Relays(),
		})

	case "config.get":
		g.mu.RLock()
		cfg := g.cfg.RedactedCopy()
		cfgPath := g.configPath
		rulesFile := g.cfg.Mihomo.RulesFile
		rulesYAML := g.cfg.Mihomo.RulesYAML
		g.mu.RUnlock()

		effectiveYAML := rulesYAML
		if strings.TrimSpace(effectiveYAML) == "" && strings.TrimSpace(rulesFile) != "" {
			if f, err := os.Open(rulesFile); err == nil {
				if data, rerr := io.ReadAll(io.LimitReader(f, maxRemoteRulesFileRead)); rerr == nil {
					effectiveYAML = string(data)
				}
				_ = f.Close()
			}
		}
		return http.StatusOK, marshalJSONBody(map[string]any{
			"node_id":              cfg.Identity.KeyRef,
			"config_path":          cfgPath,
			"persist_supported":    cfgPath != "",
			"config":               cfg,
			"effective_rules_yaml": effectiveYAML,
		})

	case "config.validate":
		newCfg, _, err := g.parseRemoteConfigEnvelope(reqBody)
		if err != nil {
			return http.StatusBadRequest, jsonErrBody(err.Error())
		}
		diff := g.ValidateReload(newCfg)
		risk, reason := checkRemoteSelfLockout(cred, newCfg)
		return http.StatusOK, marshalJSONBody(map[string]any{
			"valid":               diff.Valid,
			"diff":                diff,
			"self_lockout_risk":   risk,
			"self_lockout_reason": reason,
		})

	case "config.apply":
		newCfg, env, err := g.parseRemoteConfigEnvelope(reqBody)
		if err != nil {
			return http.StatusBadRequest, jsonErrBody(err.Error())
		}
		risk, reason := checkRemoteSelfLockout(cred, newCfg)
		if risk && !env.ConfirmSelfLockout {
			return http.StatusConflict, marshalJSONBody(map[string]any{
				"error":               "remote apply blocked by self-lockout protection: " + reason,
				"self_lockout_risk":   true,
				"self_lockout_reason": reason,
			})
		}
		g.mu.RLock()
		oldVer := g.cfg.Version
		cfgPath := g.configPath
		g.mu.RUnlock()
		if newCfg.Version <= oldVer {
			newCfg.Version = oldVer + 1
		}
		diff, err := g.ApplyReload(newCfg)
		if err != nil {
			return http.StatusBadRequest, marshalJSONBody(map[string]any{
				"error": err.Error(),
				"diff":  diff,
			})
		}
		persistWant := true
		if env.Persist != nil {
			persistWant = *env.Persist
		}
		persisted := false
		persistWarn := ""
		if persistWant && cfgPath != "" {
			if err := config.SaveFileAtomic(cfgPath, newCfg); err != nil {
				persistWarn = fmt.Sprintf("live reload applied, but saving %s failed: %v", cfgPath, err)
			} else {
				persisted = true
			}
		} else if persistWant && cfgPath == "" {
			persistWarn = "gateway has no -config path configured; changes applied in memory only"
		}
		g.telemetry.RecordEvent("info", "remote_mgmt", fmt.Sprintf("peer %s applied gateway config v%d (persisted=%t)", cred.KeyRef, newCfg.Version, persisted), time.Now())
		return http.StatusOK, marshalJSONBody(map[string]any{
			"status":          "applied",
			"version":         newCfg.Version,
			"diff":            diff,
			"persisted":       persisted,
			"config_path":     cfgPath,
			"persist_warning": persistWarn,
		})

	case "rules":
		return http.StatusOK, marshalJSONBody(map[string]any{"rules": g.Rules()})

	case "flows":
		limit := 128
		if len(reqBody) > 0 {
			var q struct {
				Limit int `json:"limit"`
			}
			if json.Unmarshal(reqBody, &q) == nil && q.Limit > 0 && q.Limit <= 2048 {
				limit = q.Limit
			}
		}
		return http.StatusOK, marshalJSONBody(map[string]any{"flows": g.Flows(limit)})

	case "devices":
		return http.StatusOK, marshalJSONBody(map[string]any{"devices": g.Devices()})

	case "relays":
		return http.StatusOK, marshalJSONBody(map[string]any{"relays": g.Relays()})

	case "events":
		return http.StatusOK, marshalJSONBody(map[string]any{"events": g.Events()})

	case "netplan":
		return http.StatusOK, marshalJSONBody(linux.BuildNetPlan(g.RedactedConfig()))

	case "flows.close":
		var req struct {
			FlowID       uint64 `json:"flow_id,omitempty"`
			OriginEdgeID string `json:"origin_edge_id,omitempty"`
			DeviceID     string `json:"device_id,omitempty"`
		}
		if err := json.Unmarshal(reqBody, &req); err != nil {
			return http.StatusBadRequest, jsonErrBody("invalid json")
		}
		if req.FlowID == 0 && strings.TrimSpace(req.OriginEdgeID) == "" && strings.TrimSpace(req.DeviceID) == "" {
			return http.StatusBadRequest, jsonErrBody("flow_id, origin_edge_id, or device_id required")
		}
		closed := g.CloseFlows(req.FlowID, strings.TrimSpace(req.OriginEdgeID), strings.TrimSpace(req.DeviceID))
		return http.StatusOK, marshalJSONBody(map[string]any{"status": "closed", "closed_flows": closed})

	case "rekey":
		if err := g.TriggerRekey(); err != nil {
			return http.StatusBadRequest, jsonErrBody(err.Error())
		}
		return http.StatusOK, marshalJSONBody(map[string]string{"status": "rekey_initiated"})

	case "diag":
		b, err := g.ExportDiagnostics()
		if err != nil {
			return http.StatusInternalServerError, jsonErrBody(err.Error())
		}
		return http.StatusOK, b

	default:
		return http.StatusNotFound, jsonErrBody(fmt.Sprintf("unknown remote management op %q", op))
	}
}

func (g *GatewayDaemon) nodeID() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.cfg.Identity.KeyRef
}

// parseRemoteConfigEnvelope accepts either:
//  1. A full Gateway JSON config document directly, OR
//  2. An envelope {"config": {...}, "persist": true, "confirm_self_lockout": false}, OR
//  3. A section patch envelope {"patch": {"mihomo": ..., "dns": ..., "relays": ..., "peers": ...}, "persist": true}.
func (g *GatewayDaemon) parseRemoteConfigEnvelope(raw []byte) (*config.Config, remoteConfigRequest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, remoteConfigRequest{}, errors.New("empty config request body")
	}
	var env remoteConfigRequest
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, remoteConfigRequest{}, fmt.Errorf("invalid json: %w", err)
	}
	_, hasCfg := probe["config"]
	_, hasPatch := probe["patch"]
	if !hasCfg && !hasPatch {
		// Direct full Gateway JSON document.
		cfg, err := g.ParseCandidateConfig(trimmed)
		if err != nil {
			return nil, env, err
		}
		if cfg.Role != "gateway" {
			return nil, env, errors.New("candidate config role must be 'gateway'")
		}
		return cfg, env, nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, env, fmt.Errorf("invalid remote config envelope: %w", err)
	}

	if len(bytes.TrimSpace(env.Config)) > 0 {
		cfg, err := g.ParseCandidateConfig(env.Config)
		if err != nil {
			return nil, env, err
		}
		if cfg.Role != "gateway" {
			return nil, env, errors.New("candidate config role must be 'gateway'")
		}
		return cfg, env, nil
	}

	// Apply structured section patch on top of a redacted copy of live config,
	// then pass through ParseCandidateConfig so redacted secrets are restored.
	var p remoteConfigPatch
	pdec := json.NewDecoder(bytes.NewReader(env.Patch))
	pdec.DisallowUnknownFields()
	if err := pdec.Decode(&p); err != nil {
		return nil, env, fmt.Errorf("invalid config patch: %w", err)
	}

	merged := g.RedactedConfig()
	if p.Mihomo != nil {
		merged.Mihomo = *p.Mihomo
	}
	if p.DNS != nil {
		merged.DNS = *p.DNS
	}
	if p.Relays != nil {
		merged.Relays = *p.Relays
	}
	if p.Peers != nil {
		merged.Peers = *p.Peers
	}
	if p.Egresses != nil {
		merged.Egresses = *p.Egresses
	}
	if p.GatewayBudget != nil {
		merged.GatewayBudget = *p.GatewayBudget
	}
	if p.Recovery != nil {
		merged.Recovery = *p.Recovery
	}
	if p.Scheduler != nil {
		merged.Scheduler = *p.Scheduler
	}
	encoded, err := json.Marshal(merged)
	if err != nil {
		return nil, env, err
	}
	cfg, err := g.ParseCandidateConfig(encoded)
	if err != nil {
		return nil, env, err
	}
	return cfg, env, nil
}

// checkRemoteSelfLockout warns/blocks if a remote Edge tries to delete its own
// peer entry, rotate its own active handle/PSK, or turn off its own allow_remote_mgmt.
func checkRemoteSelfLockout(caller security.Credential, candidate *config.Config) (bool, string) {
	callerEdgeHex := strings.ToLower(hex.EncodeToString(caller.EdgeID[:]))
	callerHandleHex := strings.ToLower(hex.EncodeToString(caller.Handle[:]))
	for _, peer := range candidate.Peers {
		if strings.ToLower(strings.TrimSpace(peer.EdgeID)) != callerEdgeHex {
			continue
		}
		if peer.NetworkDomain != 0 && peer.NetworkDomain != caller.NetworkDomain {
			continue
		}
		if !peer.AllowRemoteMgmt {
			return true, fmt.Sprintf("peer %q sets allow_remote_mgmt=false", peer.KeyRef)
		}
		if strings.ToLower(strings.TrimSpace(peer.Handle)) != callerHandleHex {
			return true, fmt.Sprintf("peer %q changes active handle", peer.KeyRef)
		}
		return false, ""
	}
	return true, fmt.Sprintf("requesting edge %q removed from gateway peers", caller.KeyRef)
}

func peerCryptoEqual(a, b security.Credential) bool {
	return a.EdgeID == b.EdgeID &&
		a.GatewayID == b.GatewayID &&
		a.Handle == b.Handle &&
		a.PSK == b.PSK &&
		a.NetworkDomain == b.NetworkDomain &&
		slices.Equal(a.AllowedEgresses, b.AllowedEgresses) &&
		slices.Equal(a.AllowedPrefixes, b.AllowedPrefixes)
}

// RemoteTargets exposes Gateway's configured outbound next-hop relays as
// manageable remote targets when accessed from Gateway's own local API/UI.
func (g *GatewayDaemon) RemoteTargets() []management.RemoteTargetInfo {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]management.RemoteTargetInfo, 0, len(g.cfg.Relays))
	for _, rl := range g.cfg.Relays {
		info := management.RemoteTargetInfo{
			ID:            rl.Name,
			Name:          rl.DisplayName,
			Kind:          "relay",
			BootstrapAddr: rl.Gateway.BootstrapAddr,
		}
		if info.Name == "" {
			info.Name = rl.Name
		}
		if n, ok := g.relayNodes[rl.Name]; ok && n != nil {
			st := n.Session.State()
			info.Connected = st == session.StateActive || st == session.StateSuspended
			info.SessionTag = hex.EncodeToString(n.Session.Tag[:])
			info.ActivePaths = len(n.Paths.Schedulable())
		}
		if ep, ok := g.relayMgmtEndpoints[rl.Name]; ok && ep != nil {
			info.RemoteMgmtSupported = ep.SupportsRemoteMgmt()
		}
		out = append(out, info)
	}
	return out
}

// RemoteCall executes an in-tunnel management RPC against one of this
// Gateway's outbound next-hop relay targets (e.g. HK-NEXT).
func (g *GatewayDaemon) RemoteCall(ctx context.Context, targetID, _ string, op string, reqBody []byte) (int, []byte, error) {
	targetID = strings.TrimSpace(targetID)
	op = strings.TrimSpace(op)
	if targetID == "" || op == "" {
		return http.StatusBadRequest, jsonErrBody("relay target and op required"), nil
	}
	g.mu.RLock()
	ep := g.relayMgmtEndpoints[targetID]
	g.mu.RUnlock()
	if ep == nil {
		return http.StatusServiceUnavailable, jsonErrBody(fmt.Sprintf("relay target %q is not connected", targetID)), nil
	}
	code, resp, err := ep.Call(ctx, op, reqBody)
	if err != nil {
		if errors.Is(err, remotemgmt.ErrUnsupported) {
			return http.StatusNotImplemented, jsonErrBody(fmt.Sprintf("relay target %q does not support remote management", targetID)), nil
		}
		return 0, nil, err
	}
	return int(code), resp, nil
}
