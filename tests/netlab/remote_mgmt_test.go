// SPDX-License-Identifier: GPL-3.0-or-later

package netlab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/daemon/edge"
	"github.com/nexora-net/nexora/internal/daemon/gateway"
	"github.com/nexora-net/nexora/internal/security"
)

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeTCPAddr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func freeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freeUDPAddr: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

// TestEdgeRemoteManagementOfMainAndHKGateways verifies full live end-to-end
// in-tunnel remote management from Edge's local Management HTTP API to both
// Main Gateway (1-hop) and HK Gateway (2-hop through Main Gateway), including:
//   - default-deny authorization (403 when allow_remote_mgmt=false)
//   - secret redaction & preservation on remote apply
//   - live Mihomo rules + DNS + peer tag hot-reload without dropping session
//   - atomic config persistence on Gateway disk
//   - self-lockout protection (409 Conflict)
func TestEdgeRemoteManagementOfMainAndHKGateways(t *testing.T) {
	prevAntiProbe := security.AntiProbeMaxDelay
	security.AntiProbeMaxDelay = 0
	t.Cleanup(func() { security.AntiProbeMaxDelay = prevAntiProbe })

	tmpDir := t.TempDir()
	mainTCP := freeTCPAddr(t)
	mainUDP := freeUDPAddr(t)
	mainAPI := freeTCPAddr(t)
	hkTCP := freeTCPAddr(t)
	hkUDP := freeUDPAddr(t)
	hkAPI := freeTCPAddr(t)
	edgeAPI := freeTCPAddr(t)

	// External Mihomo YAML file on Main Gateway to verify effective_rules_yaml loading.
	rulesFile := filepath.Join(tmpDir, "main-rules.yaml")
	if err := os.WriteFile(rulesFile, []byte("rules:\n  - MATCH,DIRECT\nsub-rules:\n  cn-direct-hk:\n    - DOMAIN-SUFFIX,cn.example,DIRECT\n    - MATCH,HK-NEXT\n"), 0o600); err != nil {
		t.Fatalf("write rulesFile: %v", err)
	}

	hkCfgPath := filepath.Join(tmpDir, "hk-gateway.json")
	hkRaw := fmt.Sprintf(`{
  "version": 1,
  "role": "gateway",
  "identity": {
    "key_ref": "gw-hk",
    "gateway_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "network_domain": 1,
    "listen_tcp": %q,
    "listen_udp": %q
  },
  "peers": [
    {
      "key_ref": "main-to-hk",
      "edge_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "handle": "cccccccccccccccc",
      "psk": "dddddddddddddddddddddddddddddddd",
      "network_domain": 1,
      "allowed_egresses": [1],
      "allowed_prefixes": ["192.168.10.0/24"],
      "allowed_tags": ["*"],
      "allow_remote_mgmt": true
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "hk-exit", "epoch": 1,
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.201.1/30",
      "snat_interface": "eth0", "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "mihomo": {
    "enabled": true,
    "default_direct_label": "香港出口",
    "rules": ["MATCH,DIRECT"]
  },
  "platform": { "enable_linux_net": false },
  "observability": { "listen_addr": %q }
}`, hkTCP, hkUDP, hkAPI)

	mainCfgPath := filepath.Join(tmpDir, "main-gateway.json")
	mainRaw := fmt.Sprintf(`{
  "version": 1,
  "role": "gateway",
  "identity": {
    "key_ref": "gw-main",
    "gateway_id": "22222222222222222222222222222222",
    "network_domain": 1,
    "listen_tcp": %q,
    "listen_udp": %q
  },
  "peers": [
    {
      "key_ref": "home-router",
      "edge_id": "11111111111111111111111111111111",
      "handle": "3333333333333333",
      "psk": "44444444444444444444444444444444",
      "network_domain": 1,
      "allowed_egresses": [1],
      "allowed_prefixes": ["192.168.10.0/24"],
      "allowed_tags": ["smart-route"],
      "allowed_relay_targets": ["HK-NEXT"],
      "allow_remote_mgmt": false
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "main-direct", "epoch": 1,
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.1/30",
      "snat_interface": "eth0", "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "relays": [
    {
      "name": "HK-NEXT",
      "display_name": "香港节点",
      "enabled": true,
      "gateway": {
        "id": "gw-hk", "name": "HK",
        "bootstrap_addr": %q,
        "udp_endpoints": [%q],
        "addr_family": 4,
        "allow_tcp_fallback": true,
        "enabled": true
      },
      "identity": {
        "key_ref": "main-to-hk",
        "edge_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "gateway_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "handle": "cccccccccccccccc",
        "psk": "dddddddddddddddddddddddddddddddd",
        "network_domain": 1,
        "allowed_egresses": [1],
        "allowed_prefixes": ["192.168.10.0/24"]
      },
      "egress_id": 1,
      "egress_epoch": 1,
      "on_failure": "reject"
    }
  ],
  "mihomo": {
    "enabled": true,
    "rules_file": %q,
    "default_direct_label": "主节点直出",
    "unmatched_action": "reject",
    "tag_bindings": [
      { "id": "smart", "priority": 10, "require_tags": ["smart-route"], "policy": "cn-direct-hk" }
    ]
  },
  "platform": { "enable_linux_net": false },
  "observability": { "listen_addr": %q }
}`, mainTCP, mainUDP, hkTCP, hkUDP, rulesFile, mainAPI)

	edgeRaw := fmt.Sprintf(`{
  "version": 1,
  "role": "edge",
  "identity": {
    "key_ref": "home-router",
    "edge_id": "11111111111111111111111111111111",
    "gateway_id": "22222222222222222222222222222222",
    "handle": "3333333333333333",
    "psk": "44444444444444444444444444444444",
    "network_domain": 1,
    "allowed_egresses": [1],
    "allowed_prefixes": ["192.168.10.0/24"]
  },
  "wans": [
    {
      "id": 1, "name": "wan1", "interface": "eth1",
      "mark": "0x101", "route_table": 101,
      "uplink_bps": 100000000, "downlink_bps": 100000000,
      "independent": true, "cost": 10, "enabled": true
    }
  ],
  "gateways": [
    {
      "id": "gw-main", "name": "Main Gateway",
      "bootstrap_addr": %q,
      "udp_endpoints": [%q],
      "addr_family": 4,
      "allow_tcp_fallback": true,
      "enabled": true
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "main-egress", "epoch": 1, "gateway_id": "gw-main",
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.2/30",
      "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "policies": {
    "local_prefixes": ["192.168.10.0/24"],
    "default_action": "egress",
    "default_egress": 1
  },
  "platform": { "enable_linux_net": false },
  "observability": { "listen_addr": %q, "api_token": "edge-test-token" }
}`, mainTCP, mainUDP, edgeAPI)

	hkCfg, err := config.Parse([]byte(hkRaw))
	if err != nil {
		t.Fatalf("parse hkCfg: %v", err)
	}
	mainCfg, err := config.Parse([]byte(mainRaw))
	if err != nil {
		t.Fatalf("parse mainCfg: %v", err)
	}
	edgeCfg, err := config.Parse([]byte(edgeRaw))
	if err != nil {
		t.Fatalf("parse edgeCfg: %v", err)
	}

	hkDaemon, err := gateway.NewGatewayDaemon(hkCfg)
	if err != nil {
		t.Fatalf("NewGatewayDaemon(hk): %v", err)
	}
	hkDaemon.SetConfigPath(hkCfgPath)

	mainDaemon, err := gateway.NewGatewayDaemon(mainCfg)
	if err != nil {
		t.Fatalf("NewGatewayDaemon(main): %v", err)
	}
	mainDaemon.SetConfigPath(mainCfgPath)

	edgeDaemon, err := edge.NewEdgeDaemon(edgeCfg)
	if err != nil {
		t.Fatalf("NewEdgeDaemon: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 3)
	go func() { errCh <- hkDaemon.Run(ctx) }()
	go func() { errCh <- mainDaemon.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)
	go func() { errCh <- edgeDaemon.Run(ctx) }()
	defer func() {
		cancel()
		for i := 0; i < 3; i++ {
			select {
			case <-errCh:
			case <-time.After(3 * time.Second):
			}
		}
	}()

	httpClient := &http.Client{Timeout: 8 * time.Second}
	apiCall := func(method, path string, body any) (int, []byte) {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, "http://"+edgeAPI+path, r)
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		req.Header.Set("Authorization", "Bearer edge-test-token")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return 0, []byte(err.Error())
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	// Wait until Edge -> Main and Main -> HK tunnels are connected.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		code, body := apiCall(http.MethodGet, "/api/v1/gateways?probe=1", nil)
		if code == http.StatusOK && strings.Contains(string(body), `"connected":true`) && strings.Contains(string(body), `"allow_remote_mgmt":false`) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// 1. Default-deny check: allow_remote_mgmt=false must return 403 Forbidden.
	code, body := apiCall(http.MethodGet, "/api/v1/gateways/gw-main/config", nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 when allow_remote_mgmt=false, got HTTP %d: %s", code, string(body))
	}

	// Enable allow_remote_mgmt live on Main Gateway (hot-update without dropping session!).
	enabledMainCfg, err := config.Parse([]byte(strings.Replace(mainRaw, `"allow_remote_mgmt": false`, `"allow_remote_mgmt": true`, 1)))
	if err != nil {
		t.Fatalf("parse enabledMainCfg: %v", err)
	}
	if _, err := mainDaemon.ApplyReload(enabledMainCfg); err != nil {
		t.Fatalf("mainDaemon.ApplyReload enable remote mgmt: %v", err)
	}

	// Wait for 2nd-hop HK relay to show up in GET /api/v1/gateways discovery.
	var foundHK bool
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		code, body = apiCall(http.MethodGet, "/api/v1/gateways?probe=1", nil)
		if code == http.StatusOK && strings.Contains(string(body), `"relay_name":"HK-NEXT"`) && strings.Contains(string(body), `"node_id":"gw-hk"`) {
			foundHK = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !foundHK {
		t.Fatalf("expected GET /api/v1/gateways to discover 2nd-hop HK-NEXT relay, got: %s", string(body))
	}

	// 2. Fetch Main Gateway config over encrypted tunnel: secrets redacted, effective_rules_yaml populated.
	code, body = apiCall(http.MethodGet, "/api/v1/gateways/gw-main/config", nil)
	if code != http.StatusOK {
		t.Fatalf("GET gw-main config failed: HTTP %d: %s", code, string(body))
	}
	var cfgResp struct {
		NodeID             string         `json:"node_id"`
		PersistSupported   bool           `json:"persist_supported"`
		EffectiveRulesYAML string         `json:"effective_rules_yaml"`
		Config             *config.Config `json:"config"`
	}
	if err := json.Unmarshal(body, &cfgResp); err != nil {
		t.Fatalf("unmarshal gw-main config: %v", err)
	}
	if cfgResp.NodeID != "gw-main" || !cfgResp.PersistSupported || cfgResp.Config == nil {
		t.Fatalf("unexpected gw-main config response: %+v", cfgResp)
	}
	if cfgResp.Config.Peers[0].PSK != config.RedactedPlaceholder || cfgResp.Config.Relays[0].Identity.PSK != config.RedactedPlaceholder {
		t.Fatalf("expected PSKs redacted in remote config response")
	}
	if !strings.Contains(cfgResp.EffectiveRulesYAML, "cn.example") {
		t.Fatalf("expected effective_rules_yaml loaded from rules_file, got %q", cfgResp.EffectiveRulesYAML)
	}

	// 3. Self-lockout protection: turning off requesting Edge's allow_remote_mgmt returns 409 Conflict.
	lockoutCand := cfgResp.Config.RedactedCopy()
	lockoutCand.Peers[0].AllowRemoteMgmt = false
	code, body = apiCall(http.MethodPost, "/api/v1/gateways/gw-main/config/apply", map[string]any{
		"config": lockoutCand,
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on self-lockout attempt, got HTTP %d: %s", code, string(body))
	}

	// 4. Remotely update Main Gateway's Mihomo rules, Peer allowed_tags, and Server DNS live + persist to disk.
	updatedMain := cfgResp.Config.RedactedCopy()
	updatedMain.Mihomo.RulesFile = ""
	updatedMain.Mihomo.RulesYAML = "rules:\n  - MATCH,DIRECT\nsub-rules:\n  cn-direct-hk:\n    - DOMAIN-SUFFIX,local-cn.test,DIRECT\n    - MATCH,HK-NEXT\n  hk-only:\n    - MATCH,HK-NEXT\n"
	updatedMain.Mihomo.TagBindings = append(updatedMain.Mihomo.TagBindings, config.MihomoConfig{}.TagBindings...)
	updatedMain.Peers[0].AllowedTags = []string{"smart-route", "hk-only"}
	updatedMain.DNS = config.DNSConfig{
		Enabled:    true,
		ListenAddr: freeTCPAddr(t),
		Protocol:   "both",
		Upstreams:  []string{"udp://1.1.1.1:53", "tcp://8.8.8.8:53"},
	}

	code, body = apiCall(http.MethodPost, "/api/v1/gateways/gw-main/config/validate", map[string]any{
		"config": updatedMain,
	})
	if code != http.StatusOK || !strings.Contains(string(body), `"valid":true`) {
		t.Fatalf("validate gw-main failed: HTTP %d: %s", code, string(body))
	}

	code, body = apiCall(http.MethodPost, "/api/v1/gateways/gw-main/config/apply", map[string]any{
		"config":  updatedMain,
		"persist": true,
	})
	if code != http.StatusOK || !strings.Contains(string(body), `"persisted":true`) {
		t.Fatalf("apply gw-main failed: HTTP %d: %s", code, string(body))
	}

	// Verify Gateway persisted full unredacted config to disk cleanly!
	persistedMain, err := config.LoadFile(mainCfgPath)
	if err != nil {
		t.Fatalf("LoadFile persisted main gateway config: %v", err)
	}
	if persistedMain.Peers[0].PSK != "44444444444444444444444444444444" || persistedMain.Relays[0].Identity.PSK != "dddddddddddddddddddddddddddddddd" {
		t.Fatalf("expected persisted Gateway config to preserve real PSKs")
	}
	if !strings.Contains(persistedMain.Mihomo.RulesYAML, "local-cn.test") || !persistedMain.DNS.Enabled {
		t.Fatalf("expected persisted Mihomo YAML & DNS settings on disk, got mihomo=%q dns=%+v", persistedMain.Mihomo.RulesYAML, persistedMain.DNS)
	}

	// Verify session stayed alive after live peer_policy + mihomo + DNS reload by querying rules immediately.
	code, body = apiCall(http.MethodGet, "/api/v1/gateways/gw-main/rules", nil)
	if code != http.StatusOK || !strings.Contains(string(body), "local-cn.test") {
		t.Fatalf("expected updated Mihomo rule active on gw-main without disconnect, got HTTP %d: %s", code, string(body))
	}

	// 5. 2nd-hop remote management: fetch & update HK Gateway THROUGH Main Gateway (?relay=HK-NEXT)!
	code, body = apiCall(http.MethodGet, "/api/v1/gateways/gw-main/config?relay=HK-NEXT", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"node_id":"gw-hk"`) {
		t.Fatalf("GET 2nd-hop HK-NEXT config failed: HTTP %d: %s", code, string(body))
	}
	var hkResp struct {
		Config *config.Config `json:"config"`
	}
	_ = json.Unmarshal(body, &hkResp)
	hkPatch := map[string]any{
		"patch": map[string]any{
			"mihomo": map[string]any{
				"enabled":              true,
				"default_direct_label": "香港专线出口",
				"unmatched_action":     "direct",
				"rules_yaml":           "rules:\n  - DOMAIN-SUFFIX,blocked.hk.test,REJECT\n  - MATCH,DIRECT\n",
			},
		},
		"persist": true,
	}
	code, body = apiCall(http.MethodPost, "/api/v1/gateways/gw-main/config/apply?relay=HK-NEXT", hkPatch)
	if code != http.StatusOK || !strings.Contains(string(body), `"persisted":true`) {
		t.Fatalf("apply 2nd-hop HK-NEXT patch failed: HTTP %d: %s", code, string(body))
	}
	persistedHK, err := config.LoadFile(hkCfgPath)
	if err != nil {
		t.Fatalf("LoadFile persisted HK gateway config: %v", err)
	}
	if persistedHK.Mihomo.DefaultDirectLabel != "香港专线出口" || !strings.Contains(persistedHK.Mihomo.RulesYAML, "blocked.hk.test") {
		t.Fatalf("expected 2nd-hop HK config persisted cleanly, got %+v", persistedHK.Mihomo)
	}
}
