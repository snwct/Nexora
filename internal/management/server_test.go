// SPDX-License-Identifier: GPL-3.0-or-later

package management

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/device"
	"github.com/nexora-net/nexora/internal/flow"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/relay"
	"github.com/nexora-net/nexora/internal/telemetry"
)

type stubProvider struct{}

func (stubProvider) Status() StatusPayload                          { return StatusPayload{Role: "edge"} }
func (stubProvider) Paths() []telemetry.PathMetricSnapshot          { return nil }
func (stubProvider) Flows(int) []flow.FlowSummary                   { return nil }
func (stubProvider) Rules() []RuleStatus                            { return nil }
func (stubProvider) Devices() []device.StatusEntry                  { return nil }
func (stubProvider) Relays() []relay.TargetStatus                   { return nil }
func (stubProvider) CloseFlows(uint64, string, string) int          { return 1 }
func (stubProvider) History() []telemetry.TimeSeriesPoint           { return nil }
func (stubProvider) Events() []telemetry.Event                      { return nil }
func (stubProvider) RedactedConfig() *config.Config                 { return &config.Config{Role: "edge"} }
func (stubProvider) ParseCandidateConfig([]byte) (*config.Config, error) { return &config.Config{Role: "edge"}, nil }
func (stubProvider) ValidateReload(*config.Config) config.ReloadDiff     { return config.ReloadDiff{Valid: true} }
func (stubProvider) ApplyReload(*config.Config) (config.ReloadDiff, error) {
	return config.ReloadDiff{Valid: true}, nil
}
func (stubProvider) DrainPath(string, uint32) error { return nil }
func (stubProvider) TriggerRekey() error            { return nil }
func (stubProvider) InjectDNS(string, netip.Addr, uint32) (policy.Decision, error) {
	return policy.Decision{Action: policy.ActionDirect, RuleID: "stub"}, nil
}
func (stubProvider) ExportDiagnostics() ([]byte, error) { return []byte(`{"ok":true}`), nil }
func (stubProvider) RemoteTargets() []RemoteTargetInfo {
	return []RemoteTargetInfo{{ID: "gw-main", Name: "Main", Kind: "gateway", Connected: true, RemoteMgmtSupported: true}}
}
func (stubProvider) RemoteCall(_ context.Context, targetID, relayTarget, op string, _ []byte) (int, []byte, error) {
	return http.StatusOK, []byte(`{"target":"` + targetID + `","relay":"` + relayTarget + `","op":"` + op + `"}`), nil
}

func TestManagementSecurityGuards(t *testing.T) {
	srv := NewServer("127.0.0.1:9480", "top-secret-token", stubProvider{})
	h := srv.httpSrv.Handler

	doReq := func(method, target, host string, hdrs map[string]string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		req.Host = host
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Reject DNS-rebinding Host header.
	if rec := doReq(http.MethodGet, "/api/v1/status", "attacker.example:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
	}, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host, got %d", rec.Code)
	}

	// 2. Reject missing Bearer token and reject query-string ?token=... bypass.
	if rec := doReq(http.MethodGet, "/api/v1/status?token=top-secret-token", "127.0.0.1:9480", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for query-string token, got %d", rec.Code)
	}

	// 3. Reject cross-site Sec-Fetch-Site and cross-origin Origin on POST.
	if rec := doReq(http.MethodPost, "/api/v1/session/rekey", "127.0.0.1:9480", map[string]string{
		"Authorization":  "Bearer top-secret-token",
		"Content-Type":   "application/json",
		"Sec-Fetch-Site": "cross-site",
	}, []byte(`{}`)); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site Sec-Fetch-Site, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/session/rekey", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
		"Content-Type":  "application/json",
		"Origin":        "https://evil.example",
	}, []byte(`{}`)); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	// 4. Reject non-JSON Content-Type on POST (prevents text/plain simple-request CSRF).
	if rec := doReq(http.MethodPost, "/api/v1/session/rekey", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
		"Content-Type":  "text/plain",
	}, []byte(`{}`)); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain POST, got %d", rec.Code)
	}

	// 5. Reject wrong HTTP method on GET endpoint.
	if rec := doReq(http.MethodPost, "/api/v1/status", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
	}, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST on GET endpoint, got %d", rec.Code)
	}

	// 6. Reject oversized POST body with 413.
	big := bytes.Repeat([]byte("a"), 5000)
	if rec := doReq(http.MethodPost, "/api/v1/path/drain", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
		"Content-Type":  "application/json",
	}, big); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized drain body, got %d", rec.Code)
	}

	// 7. Accept valid Bearer + JSON request and check security headers.
	rec := doReq(http.MethodPost, "/api/v1/session/rekey", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
		"Content-Type":  "application/json",
		"Origin":        "http://127.0.0.1:9480",
	}, []byte(`{}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for authorized same-origin POST, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security response headers: %+v", rec.Header())
	}

	// 8. DNS inject endpoint validates domain and IP.
	if rec := doReq(http.MethodPost, "/api/v1/dns/inject", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
		"Content-Type":  "application/json",
	}, []byte(`{"domain":"bad domain!","ip":"1.2.3.4"}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid dns inject domain, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/dns/inject", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
		"Content-Type":  "application/json",
	}, []byte(`{"domain":"direct.example.com","ip":"fe80::1%eth0\nflush ruleset","ttl_sec":300}`)); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for zoned IPv6 dns inject (C-1), got %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/dns/inject", "127.0.0.1:9480", map[string]string{
		"Authorization": "Bearer top-secret-token",
		"Content-Type":  "application/json",
	}, []byte(`{"domain":"direct.example.com","ip":"203.0.113.5","ttl_sec":300}`)); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid dns inject, got %d (%s)", rec.Code, rec.Body.String())
	}
}
