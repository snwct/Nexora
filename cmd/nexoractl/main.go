// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/platform/linux"
	"github.com/nexora-net/nexora/internal/security"
	"github.com/nexora-net/nexora/internal/version"
)

func main() {
	api := flag.String("api", "http://127.0.0.1:9480", "management API base URL")
	token := flag.String("token", os.Getenv("NEXORA_API_TOKEN"), "optional bearer token (prefer NEXORA_API_TOKEN env)")
	rawJSON := flag.Bool("json", false, "output raw JSON")
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	switch args[0] {
	case "version":
		fmt.Println(version.String())
	case "keygen":
		runKeygen(args[1:])
	case "netplan":
		if len(args) < 2 {
			fatalf("usage: nexoractl netplan <config.json>")
		}
		cfg, err := config.LoadFile(args[1])
		if err != nil {
			fatalf("%v", err)
		}
		out, _ := json.MarshalIndent(linux.BuildNetPlan(cfg), "", "  ")
		fmt.Println(string(out))
	case "netplan-live":
		mustGet(*api, *token, "/api/v1/netplan", *rawJSON)
	case "status":
		mustGet(*api, *token, "/api/v1/status", *rawJSON)
	case "paths":
		mustGet(*api, *token, "/api/v1/paths", *rawJSON)
	case "flows":
		limit := 128
		if len(args) >= 2 {
			n, err := strconv.Atoi(args[1])
			if err != nil || n <= 0 || n > 2048 {
				fatalf("invalid flows limit %q (must be 1..2048)", args[1])
			}
			limit = n
		}
		mustGet(*api, *token, "/api/v1/flows?limit="+url.QueryEscape(strconv.Itoa(limit)), *rawJSON)
	case "rules":
		mustGet(*api, *token, "/api/v1/rules", *rawJSON)
	case "devices":
		mustGet(*api, *token, "/api/v1/devices", *rawJSON)
	case "relays":
		mustGet(*api, *token, "/api/v1/relays", *rawJSON)
	case "flow-close":
		fs := flag.NewFlagSet("flow-close", flag.ExitOnError)
		fid := fs.Uint64("flow", 0, "specific FlowID to close")
		edge := fs.String("edge", "", "origin_edge_id filter")
		dev := fs.String("device", "", "device_id filter")
		_ = fs.Parse(args[1:])
		if *fid == 0 && strings.TrimSpace(*edge) == "" && strings.TrimSpace(*dev) == "" {
			fatalf("usage: nexoractl flow-close [-flow <id>] [-edge <origin_edge_id>] [-device <device_id>]")
		}
		payload, _ := json.Marshal(map[string]any{
			"flow_id":        *fid,
			"origin_edge_id": strings.TrimSpace(*edge),
			"device_id":      strings.TrimSpace(*dev),
		})
		mustPost(*api, *token, "/api/v1/flows/close", payload)
	case "history":
		mustGet(*api, *token, "/api/v1/history", *rawJSON)
	case "events":
		mustGet(*api, *token, "/api/v1/events", *rawJSON)
	case "diag":
		mustGet(*api, *token, "/api/v1/diagnostics", true)
	case "reload":
		if len(args) < 2 {
			fatalf("usage: nexoractl reload <config.json>")
		}
		b, err := os.ReadFile(args[1])
		if err != nil {
			fatalf("%v", err)
		}
		mustPost(*api, *token, "/api/v1/config/reload", b)
	case "drain":
		if len(args) < 2 {
			fatalf("usage: nexoractl drain <path_id> [session_tag]")
		}
		pid, err := strconv.ParseUint(args[1], 10, 32)
		if err != nil || pid == 0 {
			fatalf("invalid path_id: %q", args[1])
		}
		req := map[string]any{"path_id": uint32(pid)}
		if len(args) >= 3 {
			req["session_tag"] = args[2]
		}
		payload, _ := json.Marshal(req)
		mustPost(*api, *token, "/api/v1/path/drain", payload)
	case "rekey":
		mustPost(*api, *token, "/api/v1/session/rekey", []byte("{}"))
	case "dns-inject":
		if len(args) < 3 {
			fatalf("usage: nexoractl dns-inject <domain> <ip> [ttl_sec]")
		}
		ttl := uint64(300)
		if len(args) >= 4 {
			v, err := strconv.ParseUint(args[3], 10, 32)
			if err != nil {
				fatalf("invalid ttl_sec %q", args[3])
			}
			ttl = v
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(args[2]))
		if err != nil || ip.Zone() != "" {
			fatalf("invalid zoneless ip %q", args[2])
		}
		payload, _ := json.Marshal(map[string]any{
			"domain":  args[1],
			"ip":      ip.Unmap().String(),
			"ttl_sec": uint32(ttl),
		})
		mustPost(*api, *token, "/api/v1/dns/inject", payload)
	case "gateways":
		mustGet(*api, *token, "/api/v1/gateways", *rawJSON)
	case "gw-status":
		runGatewayGet(*api, *token, "status", args[1:], *rawJSON)
	case "gw-config":
		runGatewayGet(*api, *token, "config", args[1:], *rawJSON)
	case "gw-rules":
		runGatewayGet(*api, *token, "rules", args[1:], *rawJSON)
	case "gw-devices":
		runGatewayGet(*api, *token, "devices", args[1:], *rawJSON)
	case "gw-relays":
		runGatewayGet(*api, *token, "relays", args[1:], *rawJSON)
	case "gw-events":
		runGatewayGet(*api, *token, "events", args[1:], *rawJSON)
	case "gw-flows":
		fs := flag.NewFlagSet("gw-flows", flag.ExitOnError)
		relay := fs.String("relay", "", "optional 2nd-hop relay target name")
		limit := fs.Int("limit", 128, "max active flows")
		_ = fs.Parse(args[1:])
		if fs.NArg() < 1 {
			fatalf("usage: nexoractl gw-flows [-relay <name>] [-limit N] <gateway_id>")
		}
		if *limit <= 0 || *limit > 2048 {
			*limit = 128
		}
		mustGet(*api, *token, gatewayEndpoint(fs.Arg(0), "flows", *relay, "limit="+strconv.Itoa(*limit)), *rawJSON)
	case "gw-validate":
		runGatewayConfigPost(*api, *token, "config/validate", args[1:])
	case "gw-apply":
		runGatewayConfigPost(*api, *token, "config/apply", args[1:])
	case "gw-flow-close":
		fs := flag.NewFlagSet("gw-flow-close", flag.ExitOnError)
		relay := fs.String("relay", "", "optional 2nd-hop relay target name")
		fid := fs.Uint64("flow", 0, "specific FlowID to close")
		edge := fs.String("edge", "", "origin_edge_id filter")
		dev := fs.String("device", "", "device_id filter")
		_ = fs.Parse(args[1:])
		if fs.NArg() < 1 {
			fatalf("usage: nexoractl gw-flow-close [-relay <name>] [-flow N] [-edge E] [-device D] <gateway_id>")
		}
		if *fid == 0 && strings.TrimSpace(*edge) == "" && strings.TrimSpace(*dev) == "" {
			fatalf("specify -flow, -edge, or -device")
		}
		payload, _ := json.Marshal(map[string]any{
			"flow_id":        *fid,
			"origin_edge_id": strings.TrimSpace(*edge),
			"device_id":      strings.TrimSpace(*dev),
		})
		mustPost(*api, *token, gatewayEndpoint(fs.Arg(0), "flows/close", *relay, ""), payload)
	case "gw-rekey":
		fs := flag.NewFlagSet("gw-rekey", flag.ExitOnError)
		relay := fs.String("relay", "", "optional 2nd-hop relay target name")
		_ = fs.Parse(args[1:])
		if fs.NArg() < 1 {
			fatalf("usage: nexoractl gw-rekey [-relay <name>] <gateway_id>")
		}
		mustPost(*api, *token, gatewayEndpoint(fs.Arg(0), "rekey", *relay, ""), []byte("{}"))
	case "gw-rpc":
		if len(args) < 2 {
			fatalf("usage: nexoractl gw-rpc <op>")
		}
		runGatewayRPCD(*api, *token, args[1])
	default:
		usage()
		os.Exit(2)
	}
}

func runKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	ref := fs.String("ref", "edge-1", "credential key_ref label")
	domain := fs.Uint("domain", 1, "network_domain id")
	prefixes := fs.String("prefixes", "192.168.1.0/24", "comma-separated allowed LAN prefixes")
	_ = fs.Parse(args)

	var pfxs []netip.Prefix
	var cleanStrs []string
	for _, s := range strings.Split(*prefixes, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			fatalf("invalid prefix %q: %v", s, err)
		}
		pfxs = append(pfxs, p)
		cleanStrs = append(cleanStrs, p.String())
	}
	cred, err := security.GenerateCredential(*ref, uint32(*domain), []uint32{1}, pfxs)
	if err != nil {
		fatalf("keygen: %v", err)
	}
	out := map[string]any{
		"key_ref":          cred.KeyRef,
		"network_domain":   cred.NetworkDomain,
		"edge_id":          hex.EncodeToString(cred.EdgeID[:]),
		"gateway_id":       hex.EncodeToString(cred.GatewayID[:]),
		"handle":           hex.EncodeToString(cred.Handle[:]),
		"psk":              hex.EncodeToString(cred.PSK[:]),
		"allowed_egresses": cred.AllowedEgresses,
		"allowed_prefixes": cleanStrs,
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Println(string(b))
}

var apiClient = &http.Client{Timeout: 15 * time.Second}

func mustGet(base, token, path string, raw bool) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(base, "/")+path, nil)
	if err != nil {
		fatalf("%v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := apiClient.Do(req)
	if err != nil {
		fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		fatalf("read response: %v", err)
	}
	if resp.StatusCode >= 400 {
		fatalf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if raw {
		fmt.Println(string(body))
		return
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(body))
	}
}

func mustPost(base, token, path string, payload []byte) {
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(base, "/")+path, bytes.NewReader(payload))
	if err != nil {
		fatalf("%v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := apiClient.Do(req)
	if err != nil {
		fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		fatalf("read response: %v", err)
	}
	if resp.StatusCode >= 400 {
		fatalf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
}

func gatewayEndpoint(gwID, sub, relay, extraQuery string) string {
	path := "/api/v1/gateways/" + url.PathEscape(strings.TrimSpace(gwID)) + "/" + sub
	var q []string
	if strings.TrimSpace(relay) != "" {
		q = append(q, "relay="+url.QueryEscape(strings.TrimSpace(relay)))
	}
	if extraQuery != "" {
		q = append(q, extraQuery)
	}
	if len(q) > 0 {
		path += "?" + strings.Join(q, "&")
	}
	return path
}

func runGatewayGet(api, token, sub string, args []string, rawJSON bool) {
	fs := flag.NewFlagSet("gw-"+sub, flag.ExitOnError)
	relay := fs.String("relay", "", "optional 2nd-hop relay target name")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fatalf("usage: nexoractl gw-%s [-relay <name>] <gateway_id>", sub)
	}
	mustGet(api, token, gatewayEndpoint(fs.Arg(0), sub, *relay, ""), rawJSON)
}

func runGatewayConfigPost(api, token, sub string, args []string) {
	fs := flag.NewFlagSet("gw-config-post", flag.ExitOnError)
	relay := fs.String("relay", "", "optional 2nd-hop relay target name")
	_ = fs.Parse(args)
	if fs.NArg() < 2 {
		fatalf("usage: nexoractl gw-apply|gw-validate [-relay <name>] <gateway_id> <file.json|->")
	}
	var raw []byte
	var err error
	if fs.Arg(1) == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
	} else {
		raw, err = os.ReadFile(fs.Arg(1))
	}
	if err != nil {
		fatalf("read input: %v", err)
	}
	mustPost(api, token, gatewayEndpoint(fs.Arg(0), sub, *relay, ""), raw)
}

// runGatewayRPCD bridges OpenWrt LuCI rpcd stdin JSON payloads cleanly to the
// local Edge remote-gateway HTTP API without shell quoting or argv size limits.
func runGatewayRPCD(api, token, op string) {
	emitErr := func(msg string) {
		b, _ := json.Marshal(map[string]string{"error": msg})
		fmt.Println(string(b))
	}
	inBytes, err := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
	if err != nil {
		emitErr("read stdin failed: " + err.Error())
		return
	}
	var in struct {
		Gateway            string          `json:"gateway"`
		Relay              string          `json:"relay"`
		Limit              int             `json:"limit"`
		FlowID             uint64          `json:"flow_id"`
		OriginEdgeID       string          `json:"origin_edge_id"`
		DeviceID           string          `json:"device_id"`
		Config             json.RawMessage `json:"config"`
		Patch              json.RawMessage `json:"patch"`
		Persist            *bool           `json:"persist"`
		ConfirmSelfLockout bool            `json:"confirm_self_lockout"`
	}
	if len(bytes.TrimSpace(inBytes)) > 0 {
		if err := json.Unmarshal(inBytes, &in); err != nil {
			emitErr("invalid rpcd json: " + err.Error())
			return
		}
	}

	var method, path string
	var body []byte
	switch op {
	case "gateways":
		method = http.MethodGet
		path = "/api/v1/gateways"
	case "status", "config", "rules", "devices", "relays", "events", "netplan":
		if strings.TrimSpace(in.Gateway) == "" {
			emitErr("gateway parameter required")
			return
		}
		method = http.MethodGet
		path = gatewayEndpoint(in.Gateway, op, in.Relay, "")
	case "flows":
		if strings.TrimSpace(in.Gateway) == "" {
			emitErr("gateway parameter required")
			return
		}
		lim := in.Limit
		if lim <= 0 || lim > 2048 {
			lim = 128
		}
		method = http.MethodGet
		path = gatewayEndpoint(in.Gateway, "flows", in.Relay, "limit="+strconv.Itoa(lim))
	case "validate", "apply":
		if strings.TrimSpace(in.Gateway) == "" {
			emitErr("gateway parameter required")
			return
		}
		env := map[string]any{}
		if len(bytes.TrimSpace(in.Config)) > 0 {
			env["config"] = in.Config
		}
		if len(bytes.TrimSpace(in.Patch)) > 0 {
			env["patch"] = in.Patch
		}
		if in.Persist != nil {
			env["persist"] = *in.Persist
		}
		if in.ConfirmSelfLockout {
			env["confirm_self_lockout"] = true
		}
		body, _ = json.Marshal(env)
		method = http.MethodPost
		if op == "validate" {
			path = gatewayEndpoint(in.Gateway, "config/validate", in.Relay, "")
		} else {
			path = gatewayEndpoint(in.Gateway, "config/apply", in.Relay, "")
		}
	case "flow_close":
		if strings.TrimSpace(in.Gateway) == "" {
			emitErr("gateway parameter required")
			return
		}
		body, _ = json.Marshal(map[string]any{
			"flow_id":        in.FlowID,
			"origin_edge_id": strings.TrimSpace(in.OriginEdgeID),
			"device_id":      strings.TrimSpace(in.DeviceID),
		})
		method = http.MethodPost
		path = gatewayEndpoint(in.Gateway, "flows/close", in.Relay, "")
	case "rekey":
		if strings.TrimSpace(in.Gateway) == "" {
			emitErr("gateway parameter required")
			return
		}
		body = []byte("{}")
		method = http.MethodPost
		path = gatewayEndpoint(in.Gateway, "rekey", in.Relay, "")
	default:
		emitErr("unknown gw-rpc op: " + op)
		return
	}

	var reqReader io.Reader
	if body != nil {
		reqReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, strings.TrimRight(api, "/")+path, reqReader)
	if err != nil {
		emitErr(err.Error())
		return
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := apiClient.Do(req)
	if err != nil {
		emitErr("daemon unreachable: " + err.Error())
		return
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		emitErr("read response failed: " + err.Error())
		return
	}
	trimmed := bytes.TrimSpace(respBody)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		if resp.StatusCode >= 400 {
			emitErr(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, string(trimmed)))
			return
		}
		fmt.Println("{}")
		return
	}
	fmt.Println(string(trimmed))
}

func usage() {
	fmt.Fprintf(os.Stderr, `nexoractl - Nexora operational CLI

Usage:
  nexoractl [flags] <command>

Commands:
  status                      Query daemon status, sessions, counters, budgets
  paths                       List active paths with RTT, loss, cwnd, MTU, weight
  flows [limit]               Inspect active flows and RouteBinding reasons
  rules                       Show policy rules and hit counters
  devices                     List registered devices, tags, and live LAN observations
  relays                      List outbound next-hop relay targets and active flows
  flow-close [flags]          Close active flows (-flow, -edge, -device) for immediate cutover
  history                     Fetch 1s time-series samples
  events                      Show operational timeline events
  reload <config.json>        Validate and hot-reload configuration
  drain <path_id> [sess_tag]  Place a path into DRAINING state
  rekey                       Initiate UDP KEY_UPDATE rotation
  dns-inject <dom> <ip> [ttl] Inject domain->IP into DNSCache & nftables dynamic set
  diag                        Export redacted diagnostic JSON bundle
  keygen                      Generate a new Edge/Gateway credential set
  netplan <config.json>       Print nftables + iproute2 plan from file
  netplan-live                Query active netplan from running daemon
  gateways                    List connected remote Gateways (and 2nd-hop relays)
  gw-status [-relay R] <gw>   Query remote Gateway status over encrypted tunnel
  gw-config [-relay R] <gw>   Fetch redacted remote Gateway config & active Mihomo YAML
  gw-validate [-relay R] <gw> <file|->  Validate candidate config on remote Gateway
  gw-apply [-relay R] <gw> <file|->     Apply & persist config on remote Gateway
  gw-rules [-relay R] <gw>    Show remote Gateway Mihomo rules & hit counters
  gw-flows [-relay R] <gw>    Inspect remote Gateway active flows & exit decisions
  gw-devices [-relay R] <gw>  Show remote Gateway observed devices & tags
  gw-relays [-relay R] <gw>   Show remote Gateway outbound next-hop relays
  gw-flow-close [flags] <gw>  Close active flows on remote Gateway
  gw-rekey [-relay R] <gw>    Trigger key rotation on remote Gateway
  version                     Print build version
`)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
