// SPDX-License-Identifier: GPL-3.0-or-later

package management

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexora-net/nexora/internal/budget"
	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/device"
	"github.com/nexora-net/nexora/internal/dns"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/reassembly"
	"github.com/nexora-net/nexora/internal/recovery"
	"github.com/nexora-net/nexora/internal/relay"
	"github.com/nexora-net/nexora/internal/reorder"
	"github.com/nexora-net/nexora/internal/sni"
	"github.com/nexora-net/nexora/internal/telemetry"
	"github.com/nexora-net/nexora/internal/version"
	"github.com/nexora-net/nexora/web"
)

const maxRequestBodyBytes = 2 * 1024 * 1024

// RuleStatus summarizes one policy rule (or Mihomo rule) and its cumulative match count.
type RuleStatus struct {
	ID          string   `json:"id"`
	Policy      string   `json:"policy,omitempty"`
	Tier        int      `json:"tier"`
	Priority    int      `json:"priority"`
	Action      string   `json:"action"`
	EgressID    uint32   `json:"egress_id,omitempty"`
	EgressGroup string   `json:"egress_group,omitempty"`
	DirectWANID uint32   `json:"direct_wan_id,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	SNIs        []string `json:"snis,omitempty"`
	Class       string   `json:"class,omitempty"`
	Hits        uint64   `json:"hits"`
}

// SessionStatus exposes non-secret session state.
type SessionStatus struct {
	SessionTag     string `json:"session_tag"`
	SessionEpoch   uint32 `json:"session_epoch"`
	State          string `json:"state"`
	NetworkDomain  uint32 `json:"network_domain"`
	KeyEpoch       uint32 `json:"key_epoch"`
	KeyRef         string `json:"key_ref"`
	ActiveFlows    int64  `json:"active_flows"`
	MaxFlows       uint32 `json:"max_flows"`
	ActivePaths    int    `json:"active_paths"`
	MaxPaths       uint16 `json:"max_paths"`
	TUNMTU         uint16 `json:"tun_mtu"`
	PendingControl int    `json:"pending_control"`
}

// StatusPayload is the primary dashboard and CLI status response.
type StatusPayload struct {
	Role          string                         `json:"role"`
	Version       string                         `json:"version"`
	Commit        string                         `json:"commit"`
	UptimeSeconds int64                          `json:"uptime_seconds"`
	ConfigVersion uint32                         `json:"config_version"`
	Sessions      []SessionStatus                `json:"sessions"`
	Paths         []telemetry.PathMetricSnapshot `json:"paths"`
	Counters      telemetry.Counters             `json:"counters"`
	Reorder       reorder.AggregateStats         `json:"reorder"`
	Reassembly    reassembly.Stats               `json:"reassembly"`
	Recovery      recovery.Stats                 `json:"recovery"`
	Budgets       budget.SummarySnapshot         `json:"budgets"`
	DNS           dns.Stats                      `json:"dns"`
	SNI           sni.Stats                      `json:"sni"`
	MemoryAlloc   uint64                         `json:"memory_alloc_bytes"`
	MemorySys     uint64                         `json:"memory_sys_bytes"`
	MemoryWarnCap uint64                         `json:"memory_warn_bytes"`
	Goroutines    int                            `json:"goroutines"`
}

// RemoteTargetInfo describes a connected remote Gateway (or downstream relay
// hop) manageable over the authenticated Nexora session tunnel.
type RemoteTargetInfo struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Kind                string `json:"kind"` // "gateway" or "relay"
	ViaGateway          string `json:"via_gateway,omitempty"`
	RelayName           string `json:"relay_name,omitempty"`
	BootstrapAddr       string `json:"bootstrap_addr,omitempty"`
	Connected           bool   `json:"connected"`
	RemoteMgmtSupported bool   `json:"remote_mgmt_supported"`
	SessionTag          string `json:"session_tag,omitempty"`
	ActivePaths         int    `json:"active_paths"`
	NodeID              string `json:"node_id,omitempty"`
	Version             string `json:"version,omitempty"`
	ConfigVersion       uint32 `json:"config_version,omitempty"`
	AllowRemoteMgmt     *bool  `json:"allow_remote_mgmt,omitempty"`
	PersistSupported    *bool  `json:"persist_supported,omitempty"`
	ProbeError          string `json:"probe_error,omitempty"`
}

// Provider bridges the local HTTP API to the live Edge or Gateway daemon.
type Provider interface {
	Status() StatusPayload
	Paths() []telemetry.PathMetricSnapshot
	Flows(limit int) []flow.FlowSummary
	Rules() []RuleStatus
	Devices() []device.StatusEntry
	Relays() []relay.TargetStatus
	CloseFlows(flowID uint64, originEdgeID, deviceID string) int
	History() []telemetry.TimeSeriesPoint
	Events() []telemetry.Event
	RedactedConfig() *config.Config
	ParseCandidateConfig(raw []byte) (*config.Config, error)
	ValidateReload(newCfg *config.Config) config.ReloadDiff
	ApplyReload(newCfg *config.Config) (config.ReloadDiff, error)
	DrainPath(sessionTag string, pathID uint32) error
	TriggerRekey() error
	InjectDNS(domain string, ip netip.Addr, ttlSec uint32) (policy.Decision, error)
	ExportDiagnostics() ([]byte, error)
	RemoteTargets() []RemoteTargetInfo
	RemoteCall(ctx context.Context, targetID, relayTarget, op string, reqBody []byte) (int, []byte, error)
}

// Server serves the local management REST API and embedded Web console with
// CSRF, DNS-rebinding, header, timeout, and strict JSON content-type guards.
type Server struct {
	listenAddr string
	listenHost string
	tokenMu    sync.RWMutex
	reloadMu   sync.Mutex
	apiToken   string
	provider   Provider
	httpSrv    *http.Server
}

func NewServer(listenAddr, apiToken string, provider Provider) *Server {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		host = listenAddr
	}
	s := &Server{
		listenAddr: listenAddr,
		listenHost: host,
		apiToken:   apiToken,
		provider:   provider,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/status", s.guard(http.MethodGet, s.handleStatus))
	mux.HandleFunc("/api/v1/paths", s.guard(http.MethodGet, s.handlePaths))
	mux.HandleFunc("/api/v1/flows", s.guard(http.MethodGet, s.handleFlows))
	mux.HandleFunc("/api/v1/rules", s.guard(http.MethodGet, s.handleRules))
	mux.HandleFunc("/api/v1/devices", s.guard(http.MethodGet, s.handleDevices))
	mux.HandleFunc("/api/v1/relays", s.guard(http.MethodGet, s.handleRelays))
	mux.HandleFunc("/api/v1/history", s.guard(http.MethodGet, s.handleHistory))
	mux.HandleFunc("/api/v1/events", s.guard(http.MethodGet, s.handleEvents))
	mux.HandleFunc("/api/v1/config", s.guard(http.MethodGet, s.handleConfig))
	mux.HandleFunc("/api/v1/netplan", s.guard(http.MethodGet, s.handleNetplan))
	mux.HandleFunc("/api/v1/diagnostics", s.guard(http.MethodGet, s.handleDiagnostics))

	mux.HandleFunc("/api/v1/config/validate", s.guard(http.MethodPost, s.handleConfigValidate))
	mux.HandleFunc("/api/v1/config/reload", s.guard(http.MethodPost, s.handleConfigReload))
	mux.HandleFunc("/api/v1/path/drain", s.guard(http.MethodPost, s.handlePathDrain))
	mux.HandleFunc("/api/v1/session/rekey", s.guard(http.MethodPost, s.handleRekey))
	mux.HandleFunc("/api/v1/dns/inject", s.guard(http.MethodPost, s.handleDNSInject))
	mux.HandleFunc("/api/v1/flows/close", s.guard(http.MethodPost, s.handleFlowsClose))

	mux.HandleFunc("/api/v1/gateways", s.guard(http.MethodGet, s.handleRemoteGateways))
	mux.HandleFunc("/api/v1/gateways/", s.handleRemoteGatewayDispatch)

	sub, err := fs.Sub(web.Assets, "assets")
	if err == nil {
		fsHandler := http.FileServer(http.FS(sub))
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			setSecurityHeaders(w)
			if !s.validHost(r.Host) {
				http.Error(w, "invalid host", http.StatusForbidden)
				return
			}
			fsHandler.ServeHTTP(w, r)
		})
	}

	s.httpSrv = &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 * 1024,
	}
	return s
}

func (s *Server) UpdateAPIToken(token string) {
	s.tokenMu.Lock()
	s.apiToken = token
	s.tokenMu.Unlock()
}

func (s *Server) Start() error {
	return s.httpSrv.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpSrv.Shutdown(ctx)
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

// validHost defends against DNS-rebinding attacks targeting local loopback APIs.
func (s *Server) validHost(reqHost string) bool {
	if reqHost == "" {
		return false
	}
	h := reqHost
	if splitH, _, err := net.SplitHostPort(reqHost); err == nil {
		h = splitH
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	lh := strings.Trim(strings.ToLower(s.listenHost), "[]")
	if lh == "" || lh == "0.0.0.0" || lh == "::" {
		// Wildcard bind: allow raw IP literals (LAN/management IP) or matching host.
		_, err := netip.ParseAddr(h)
		return err == nil
	}
	return h == lh
}

func (s *Server) guard(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if !s.validHost(r.Host) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden host"})
			return
		}
		if r.Method != method {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": method + " required"})
			return
		}
		// CSRF defense: reject cross-site browser requests and require JSON on POST.
		if fetchSite := strings.ToLower(r.Header.Get("Sec-Fetch-Site")); fetchSite == "cross-site" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-site request rejected"})
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(u.Host, r.Host) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin request rejected"})
				return
			}
		}
		if method == http.MethodPost {
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/json" {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type: application/json required"})
				return
			}
		}

		// Strict Bearer token verification (never read token from URL query string).
		s.tokenMu.RLock()
		tok := s.apiToken
		s.tokenMu.RUnlock()
		if tok != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(tok)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="nexora"`)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func readMemMetrics() (allocBytes, sysBytes uint64) {
	samples := [2]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
	}
	metrics.Read(samples[:])
	if samples[0].Value.Kind() == metrics.KindUint64 {
		allocBytes = samples[0].Value.Uint64()
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		sysBytes = samples[1].Value.Uint64()
	}
	return allocBytes, sysBytes
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.provider.Status()
	st.Version = version.Version
	st.Commit = version.Commit
	st.MemoryAlloc, st.MemorySys = readMemMetrics()
	st.Goroutines = runtime.NumGoroutine()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handlePaths(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"paths": s.provider.Paths()})
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	limit := 128
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2048 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"flows": s.provider.Flows(limit)})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"rules": s.provider.Rules()})
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"devices": s.provider.Devices()})
}

func (s *Server) handleRelays(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"relays": s.provider.Relays()})
}

func (s *Server) handleFlowsClose(w http.ResponseWriter, r *http.Request) {
	body, code, err := readBoundedBody(w, r, 4096)
	if err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		FlowID       uint64 `json:"flow_id,omitempty"`
		OriginEdgeID string `json:"origin_edge_id,omitempty"`
		DeviceID     string `json:"device_id,omitempty"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if req.FlowID == 0 && strings.TrimSpace(req.DeviceID) == "" && strings.TrimSpace(req.OriginEdgeID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "flow_id, device_id, or origin_edge_id required"})
		return
	}
	closed := s.provider.CloseFlows(req.FlowID, strings.TrimSpace(req.OriginEdgeID), strings.TrimSpace(req.DeviceID))
	writeJSON(w, http.StatusOK, map[string]any{"status": "closed", "closed_flows": closed})
}

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"points": s.provider.History()})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"events": s.provider.Events()})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.provider.RedactedConfig())
}

func (s *Server) handleNetplan(w http.ResponseWriter, r *http.Request) {
	cfg := s.provider.RedactedConfig()
	writeJSON(w, http.StatusOK, linux.BuildNetPlan(cfg))
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, int, error) {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, http.StatusRequestEntityTooLarge, errors.New("request body exceeds size limit")
		}
		return nil, http.StatusBadRequest, err
	}
	return body, http.StatusOK, nil
}

func (s *Server) handleConfigValidate(w http.ResponseWriter, r *http.Request) {
	body, code, err := readBoundedBody(w, r, maxRequestBodyBytes)
	if err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	cfg, err := s.provider.ParseCandidateConfig(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.provider.ValidateReload(cfg))
}

func (s *Server) handleConfigReload(w http.ResponseWriter, r *http.Request) {
	body, code, err := readBoundedBody(w, r, maxRequestBodyBytes)
	if err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	cfg, err := s.provider.ParseCandidateConfig(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	diff, err := s.provider.ApplyReload(cfg)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "diff": diff})
		return
	}
	s.UpdateAPIToken(cfg.Observability.APIToken)
	writeJSON(w, http.StatusOK, map[string]any{"status": "reloaded", "diff": diff})
}

func (s *Server) handlePathDrain(w http.ResponseWriter, r *http.Request) {
	body, code, err := readBoundedBody(w, r, 4096)
	if err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		SessionTag string `json:"session_tag,omitempty"`
		PathID     uint32 `json:"path_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.PathID == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid path_id required"})
		return
	}
	if err := s.provider.DrainPath(req.SessionTag, req.PathID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "draining", "path_id": req.PathID})
}

func (s *Server) handleRekey(w http.ResponseWriter, r *http.Request) {
	if _, code, err := readBoundedBody(w, r, 4096); err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	if err := s.provider.TriggerRekey(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "rekey_initiated"})
}

func (s *Server) handleDNSInject(w http.ResponseWriter, r *http.Request) {
	body, code, err := readBoundedBody(w, r, 4096)
	if err != nil {
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}
	var req struct {
		Domain string `json:"domain"`
		IP     string `json:"ip"`
		TTLSec uint32 `json:"ttl_sec,omitempty"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	dom := sni.NormalizeHostname(req.Domain)
	if dom == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid domain required"})
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.IP))
	if err != nil || ip.Zone() != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid zoneless ip required"})
		return
	}
	dec, err := s.provider.InjectDNS(dom, ip.Unmap(), req.TTLSec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "injected",
		"domain":        dom,
		"ip":            ip.Unmap().String(),
		"action":        dec.Action,
		"egress_id":     dec.EgressID,
		"direct_wan_id": dec.DirectWANID,
		"rule_id":       dec.RuleID,
	})
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	data, err := s.provider.ExportDiagnostics()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="nexora-diagnostics.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

type remotePingResp struct {
	NodeID           string `json:"node_id"`
	Version          string `json:"version"`
	ConfigVersion    uint32 `json:"config_version"`
	AllowRemoteMgmt  bool   `json:"allow_remote_mgmt"`
	PersistSupported bool   `json:"persist_supported"`
}

func applyRemotePing(t *RemoteTargetInfo, body []byte) {
	var p remotePingResp
	if json.Unmarshal(body, &p) == nil {
		t.NodeID = p.NodeID
		t.Version = p.Version
		t.ConfigVersion = p.ConfigVersion
		allow := p.AllowRemoteMgmt
		persist := p.PersistSupported
		t.AllowRemoteMgmt = &allow
		t.PersistSupported = &persist
	}
}

func (s *Server) handleRemoteGateways(w http.ResponseWriter, r *http.Request) {
	targets := s.provider.RemoteTargets()
	probe := r.URL.Query().Get("probe") != "0"
	if probe && len(targets) > 0 {
		var extraMu sync.Mutex
		var extraRelays []RemoteTargetInfo
		var wg sync.WaitGroup
		for i := range targets {
			if !targets[i].Connected || !targets[i].RemoteMgmtSupported {
				continue
			}
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				pctx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
				defer cancel()
				code, body, err := s.provider.RemoteCall(pctx, targets[idx].ID, targets[idx].RelayName, "ping", nil)
				if err != nil {
					targets[idx].ProbeError = err.Error()
					return
				}
				if code != http.StatusOK {
					targets[idx].ProbeError = "HTTP " + strconv.Itoa(code)
					return
				}
				applyRemotePing(&targets[idx], body)
				// Discover 2nd-hop connected relay targets on direct Gateways when authorized.
				if targets[idx].Kind == "gateway" && targets[idx].AllowRemoteMgmt != nil && *targets[idx].AllowRemoteMgmt {
					rc, rbody, rerr := s.provider.RemoteCall(pctx, targets[idx].ID, "", "relays", nil)
					if rerr == nil && rc == http.StatusOK {
						var rlist struct {
							Relays []relay.TargetStatus `json:"relays"`
						}
						if json.Unmarshal(rbody, &rlist) == nil {
							for _, rl := range rlist.Relays {
								if !rl.Enabled {
									continue
								}
								rt := RemoteTargetInfo{
									ID:                  targets[idx].ID,
									Name:                targets[idx].Name + " → " + firstNonEmpty(rl.DisplayName, rl.Name),
									Kind:                "relay",
									ViaGateway:          targets[idx].ID,
									RelayName:           rl.Name,
									Connected:           rl.Connected,
									RemoteMgmtSupported: rl.Connected,
									ActivePaths:         rl.ActivePaths,
								}
								if rl.Connected {
									pc2, pb2, pe2 := s.provider.RemoteCall(pctx, targets[idx].ID, rl.Name, "ping", nil)
									if pe2 == nil && pc2 == http.StatusOK {
										applyRemotePing(&rt, pb2)
									} else if pe2 != nil {
										rt.ProbeError = pe2.Error()
									}
								}
								extraMu.Lock()
								extraRelays = append(extraRelays, rt)
								extraMu.Unlock()
							}
						}
					}
				}
			}()
		}
		wg.Wait()
		if len(extraRelays) > 0 {
			targets = append(targets, extraRelays...)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func (s *Server) handleRemoteGatewayDispatch(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/gateways/")
	gwRaw, subPath, ok := strings.Cut(rest, "/")
	if !ok || gwRaw == "" || subPath == "" {
		s.guard(r.Method, func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid remote gateway endpoint"})
		})(w, r)
		return
	}
	gwID, err := url.PathUnescape(gwRaw)
	if err != nil || strings.TrimSpace(gwID) == "" || strings.ContainsAny(gwID, "/\\") || gwID == "." || gwID == ".." {
		s.guard(r.Method, func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid gateway id"})
		})(w, r)
		return
	}
	relayTarget := strings.TrimSpace(r.URL.Query().Get("relay"))
	if strings.ContainsAny(relayTarget, "/\\") || relayTarget == "." || relayTarget == ".." {
		s.guard(r.Method, func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid relay target"})
		})(w, r)
		return
	}

	var wantMethod, op string
	var bodyLimit int64 = 4096
	switch subPath {
	case "ping":
		wantMethod, op = http.MethodGet, "ping"
	case "status":
		wantMethod, op = http.MethodGet, "status"
	case "config":
		wantMethod, op = http.MethodGet, "config.get"
	case "rules":
		wantMethod, op = http.MethodGet, "rules"
	case "flows":
		wantMethod, op = http.MethodGet, "flows"
	case "devices":
		wantMethod, op = http.MethodGet, "devices"
	case "relays":
		wantMethod, op = http.MethodGet, "relays"
	case "events":
		wantMethod, op = http.MethodGet, "events"
	case "netplan":
		wantMethod, op = http.MethodGet, "netplan"
	case "diagnostics":
		wantMethod, op = http.MethodGet, "diag"
	case "config/validate":
		wantMethod, op, bodyLimit = http.MethodPost, "config.validate", maxRequestBodyBytes
	case "config/apply":
		wantMethod, op, bodyLimit = http.MethodPost, "config.apply", maxRequestBodyBytes
	case "flows/close":
		wantMethod, op, bodyLimit = http.MethodPost, "flows.close", 4096
	case "rekey":
		wantMethod, op, bodyLimit = http.MethodPost, "rekey", 4096
	default:
		s.guard(r.Method, func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown remote gateway operation"})
		})(w, r)
		return
	}

	s.guard(wantMethod, func(w http.ResponseWriter, r *http.Request) {
		var reqBody []byte
		if wantMethod == http.MethodPost {
			var code int
			var err error
			reqBody, code, err = readBoundedBody(w, r, bodyLimit)
			if err != nil {
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
		} else if op == "flows" {
			limit := 128
			if v := r.URL.Query().Get("limit"); v != "" {
				if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2048 {
					limit = n
				}
			}
			reqBody, _ = json.Marshal(map[string]int{"limit": limit})
		}

		callCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		statusCode, respBody, err := s.provider.RemoteCall(callCtx, gwID, relayTarget, op, reqBody)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		if statusCode < 100 || statusCode > 599 {
			statusCode = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if op == "diag" && statusCode == http.StatusOK {
			w.Header().Set("Content-Disposition", `attachment; filename="nexora-gateway-diagnostics.json"`)
		}
		w.WriteHeader(statusCode)
		if len(respBody) == 0 {
			_, _ = w.Write([]byte("{}"))
			return
		}
		_, _ = w.Write(respBody)
	})(w, r)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
