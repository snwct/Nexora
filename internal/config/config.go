// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nexora-net/nexora/internal/budget"
	"github.com/nexora-net/nexora/internal/device"
	"github.com/nexora-net/nexora/internal/mihomo"
	"github.com/nexora-net/nexora/internal/policy"
	"github.com/nexora-net/nexora/internal/protocol"
	"github.com/nexora-net/nexora/internal/recovery"
	"github.com/nexora-net/nexora/internal/scheduler"
	"github.com/nexora-net/nexora/internal/security"
)

const RedactedPlaceholder = "***redacted***"

// flexUint64 accepts JSON numbers or decimal/hex string encodings (avoids 32-bit
// jshn.sh overflow on 32-bit OpenWrt targets such as mipsel_24kc). Decimal
// strings with leading zeros are parsed strictly as base-10 (never octal).
func parseFlexUint64(raw json.RawMessage) (uint64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return 0, err
		}
		str = strings.TrimSpace(str)
		if str == "" {
			return 0, nil
		}
		if strings.HasPrefix(str, "0x") || strings.HasPrefix(str, "0X") {
			return strconv.ParseUint(str[2:], 16, 64)
		}
		return strconv.ParseUint(str, 10, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

func parseFlexUint32(raw json.RawMessage) (uint32, error) {
	v, err := parseFlexUint64(raw)
	if err != nil {
		return 0, err
	}
	if v > 0xffffffff {
		return 0, fmt.Errorf("value %d exceeds uint32", v)
	}
	return uint32(v), nil
}

// Config is the top-level Nexora configuration organized by the 9 explicit
// configuration domains (§19.1). Bandwidth uses *_bps, memory uses *_bytes,
// and durations use *_ms or *_sec to prevent unit ambiguity.
type Config struct {
	Version        uint32               `json:"version"`
	Role           string               `json:"role"` // "edge" or "gateway"
	Identity       IdentityConfig       `json:"identity"`
	Peers          []PeerAuthConfig     `json:"peers,omitempty"` // Gateway authorized Edges
	WANs           []WANConfig          `json:"wans,omitempty"`
	Gateways       []GatewayConfig      `json:"gateways,omitempty"`
	Egresses       []EgressConfig       `json:"egresses"`
	EgressGroups   []EgressGroupConfig  `json:"egress_groups,omitempty"`
	Devices        []DeviceConfig       `json:"devices,omitempty"`
	DeviceObserver DeviceObserverConfig `json:"device_observer,omitempty"`
	Policies       PoliciesConfig       `json:"policies"`
	Mihomo         MihomoConfig         `json:"mihomo,omitempty"`
	Relays         []RelayTargetConfig  `json:"relays,omitempty"`
	DNS            DNSConfig            `json:"dns,omitempty"`
	SNI            SNIConfig            `json:"sni,omitempty"`
	Scheduler      SchedulerConfig      `json:"scheduler"`
	Recovery       RecoveryConfig       `json:"recovery"`
	Limits         LimitsConfig         `json:"limits"`
	GatewayBudget  GatewayBudgetConfig  `json:"gateway_budget,omitempty"`
	Platform       PlatformConfig       `json:"platform"`
	Observability  ObservabilityConfig  `json:"observability"`

	// Cached compiled artifacts produced during Validate() so startup/reload
	// avoids compiling PolicySnapshot / MihomoEngine (and reading GeoIP/GeoSite) twice.
	compiledPolicy *policy.Snapshot
	compiledMihomo *mihomo.Engine
}

type IdentityConfig struct {
	KeyRef          string   `json:"key_ref"`
	EdgeID          string   `json:"edge_id"`
	GatewayID       string   `json:"gateway_id"`
	Handle          string   `json:"handle"`
	PSK             string   `json:"psk"`
	NetworkDomain   uint32   `json:"network_domain"`
	AllowedEgresses []uint32 `json:"allowed_egresses,omitempty"`
	AllowedPrefixes []string `json:"allowed_prefixes,omitempty"`
	ListenTCP       string   `json:"listen_tcp,omitempty"` // Gateway bootstrap TCP
	ListenUDP       string   `json:"listen_udp,omitempty"` // Gateway UDP aggregation
}

type PeerAuthConfig struct {
	KeyRef              string   `json:"key_ref"`
	EdgeID              string   `json:"edge_id"`
	Handle              string   `json:"handle"`
	PSK                 string   `json:"psk"`
	NetworkDomain       uint32   `json:"network_domain"`
	AllowedEgresses     []uint32 `json:"allowed_egresses"`
	AllowedPrefixes     []string `json:"allowed_prefixes"`
	AllowedTags         []string `json:"allowed_tags,omitempty"`
	DefaultTags         []string `json:"default_tags,omitempty"`
	RequireFlowContext  bool     `json:"require_flow_context,omitempty"`
	AllowedRelayTargets []string `json:"allowed_relay_targets,omitempty"`
	AllowRemoteMgmt     bool     `json:"allow_remote_mgmt,omitempty"`
}

// DeviceConfig registers one stable LAN device identity and its tags on Edge.
type DeviceConfig struct {
	ID                string   `json:"id"`
	Name              string   `json:"name,omitempty"`
	MACs              []string `json:"macs,omitempty"`
	IPs               []string `json:"ips,omitempty"`
	Prefixes          []string `json:"prefixes,omitempty"`
	Hostnames         []string `json:"hostnames,omitempty"`
	Tags              []string `json:"tags,omitempty"`
	RequireTagRouting bool     `json:"require_tag_routing,omitempty"`
}

// DeviceObserverConfig tunes Edge-side ARP/neighbor/DHCP device discovery.
type DeviceObserverConfig struct {
	OriginEdgeID string   `json:"origin_edge_id,omitempty"`
	TagRevision  uint32   `json:"tag_revision,omitempty"`
	LeaseFiles   []string `json:"lease_files,omitempty"`
}

// MihomoConfig enables tag-selected Mihomo sub-rules & rule-providers on a node.
type MihomoConfig struct {
	Enabled            bool                               `json:"enabled"`
	RulesFile          string                             `json:"rules_file,omitempty"`
	RulesYAML          string                             `json:"rules_yaml,omitempty"`
	GeoIPMMDB          string                             `json:"geoip_mmdb,omitempty"`
	GeoIPDat           string                             `json:"geoip_dat,omitempty"`
	GeoSiteDat         string                             `json:"geosite_dat,omitempty"`
	GeoIPData          map[string][]string                `json:"geoip_data,omitempty"`
	GeoSiteData        map[string][]string                `json:"geosite_data,omitempty"`
	TagBindings        []mihomo.TagBinding                `json:"tag_bindings,omitempty"`
	RuleProviders      map[string]mihomo.RuleProviderSpec `json:"rule_providers,omitempty"`
	Rules              []string                           `json:"rules,omitempty"`
	SubRules           map[string][]string                `json:"sub_rules,omitempty"`
	DefaultDirectLabel string                             `json:"default_direct_label,omitempty"`
	UnmatchedAction    string                             `json:"unmatched_action,omitempty"` // "reject" (default) or "direct"
}

// RelayTargetConfig configures an outbound Nexora protocol next-hop on a Gateway/relay node.
type RelayTargetConfig struct {
	Name           string         `json:"name"`
	DisplayName    string         `json:"display_name,omitempty"`
	Enabled        bool           `json:"enabled"`
	Gateway        GatewayConfig  `json:"gateway"`
	Identity       IdentityConfig `json:"identity"`
	EgressID       uint32         `json:"egress_id"`
	EgressEpoch    uint32         `json:"egress_epoch"`
	WANs           []WANConfig    `json:"wans,omitempty"`
	OnFailure      string         `json:"on_failure,omitempty"`      // "reject" (default), "fallback", "direct"
	FallbackTarget string         `json:"fallback_target,omitempty"` // used when on_failure == "fallback"
}

type WANConfig struct {
	ID              uint32 `json:"id"`
	Name            string `json:"name"`
	Interface       string `json:"interface"`
	LocalAddr       string `json:"local_addr,omitempty"`
	GatewayVia      string `json:"gateway_via,omitempty"`    // IPv4 (or single-stack IPv6) next-hop gateway IP
	GatewayViaV6    string `json:"gateway_via_v6,omitempty"` // optional IPv6 next-hop gateway IP for dual-stack WAN
	Mark            uint32 `json:"mark"`
	RouteTable      int    `json:"route_table"`
	UplinkBps       uint64 `json:"uplink_bps"`
	DownlinkBps     uint64 `json:"downlink_bps"`
	BottleneckGroup string `json:"bottleneck_group,omitempty"`
	Independent     bool   `json:"independent"`
	Priority        uint32 `json:"priority,omitempty"` // WAN priority tier: smaller = higher priority (0 -> 1, max 255)
	Weight          uint32 `json:"weight,omitempty"`   // fixed-ratio scheduling weight (0 -> auto from bandwidth or 1)
	Cost            int    `json:"cost"`
	Enabled         bool   `json:"enabled"`
}

// EffectivePriority returns the normalized WAN priority tier in [1, 255] (smaller = higher priority).
func (w WANConfig) EffectivePriority() uint32 {
	if w.Priority == 0 {
		return 1
	}
	if w.Priority > 255 {
		return 255
	}
	return w.Priority
}

// DownlinkCapKbps returns DownlinkBps converted to kbps (capped to uint32) for Gateway overflow hints.
func (w WANConfig) DownlinkCapKbps() uint32 {
	if w.DownlinkBps < 1000 {
		return 0
	}
	kbps := w.DownlinkBps / 1000
	if kbps > 0xffffffff {
		return 0xffffffff
	}
	return uint32(kbps)
}

// EffectiveUplinkWeight returns the positive weight used by fixed-ratio scheduling
// on Edge uplink: explicit Weight when set, else proportional to UplinkBps (in Mbps), else 1.
func (w WANConfig) EffectiveUplinkWeight() uint32 {
	if w.Weight > 0 {
		return w.Weight
	}
	if w.UplinkBps > 0 {
		mbps := w.UplinkBps / 1_000_000
		if mbps < 1 {
			return 1
		}
		if mbps > 100000 {
			return 100000
		}
		return uint32(mbps)
	}
	return 1
}

// EffectiveDownlinkWeight returns the positive weight advertised to Gateway for
// fixed-ratio downlink scheduling: explicit Weight when set, else proportional to DownlinkBps (in Mbps), else 1.
func (w WANConfig) EffectiveDownlinkWeight() uint32 {
	if w.Weight > 0 {
		return w.Weight
	}
	if w.DownlinkBps > 0 {
		mbps := w.DownlinkBps / 1_000_000
		if mbps < 1 {
			return 1
		}
		if mbps > 100000 {
			return 100000
		}
		return uint32(mbps)
	}
	return 1
}

// NormalizedLocalBindAddr returns LocalAddr formatted as host:port (with :0 if port omitted).
func (w WANConfig) NormalizedLocalBindAddr() string {
	raw := strings.TrimSpace(w.LocalAddr)
	if raw == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw
	}
	clean := strings.Trim(raw, "[]")
	if ip, err := netip.ParseAddr(clean); err == nil && ip.Zone() == "" {
		return net.JoinHostPort(ip.Unmap().String(), "0")
	}
	return raw
}

// PrefersAddrFamilies reports whether WANConfig hints IPv4 and/or IPv6 connectivity.
func (w WANConfig) PrefersAddrFamilies() (hasV4, hasV6 bool) {
	if w.GatewayVia != "" {
		if a, err := netip.ParseAddr(w.GatewayVia); err == nil && a.Zone() == "" {
			if a.Is6() {
				hasV6 = true
			} else {
				hasV4 = true
			}
		}
	}
	if w.GatewayViaV6 != "" {
		if a, err := netip.ParseAddr(w.GatewayViaV6); err == nil && a.Zone() == "" && a.Is6() {
			hasV6 = true
		}
	}
	if w.LocalAddr != "" {
		h := strings.Trim(w.LocalAddr, "[]")
		if host, _, err := net.SplitHostPort(w.LocalAddr); err == nil {
			h = strings.Trim(host, "[]")
		}
		if a, err := netip.ParseAddr(h); err == nil && a.Zone() == "" {
			if a.Is6() {
				hasV6 = true
			} else {
				hasV4 = true
			}
		}
	}
	return hasV4, hasV6
}

func (w *WANConfig) UnmarshalJSON(data []byte) error {
	type rawWAN struct {
		ID              uint32          `json:"id"`
		Name            string          `json:"name"`
		Interface       string          `json:"interface"`
		LocalAddr       string          `json:"local_addr,omitempty"`
		GatewayVia      string          `json:"gateway_via,omitempty"`
		GatewayViaV6    string          `json:"gateway_via_v6,omitempty"`
		Mark            json.RawMessage `json:"mark"`
		RouteTable      int             `json:"route_table"`
		UplinkBps       json.RawMessage `json:"uplink_bps"`
		DownlinkBps     json.RawMessage `json:"downlink_bps"`
		BottleneckGroup string          `json:"bottleneck_group,omitempty"`
		Independent     bool            `json:"independent"`
		Priority        uint32          `json:"priority,omitempty"`
		Weight          uint32          `json:"weight,omitempty"`
		Cost            int             `json:"cost"`
		Enabled         bool            `json:"enabled"`
	}
	var rw rawWAN
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rw); err != nil {
		return err
	}
	mark, err := parseFlexUint32(rw.Mark)
	if err != nil {
		return fmt.Errorf("wan.mark: %w", err)
	}
	up, err := parseFlexUint64(rw.UplinkBps)
	if err != nil {
		return fmt.Errorf("wan.uplink_bps: %w", err)
	}
	down, err := parseFlexUint64(rw.DownlinkBps)
	if err != nil {
		return fmt.Errorf("wan.downlink_bps: %w", err)
	}
	*w = WANConfig{
		ID:              rw.ID,
		Name:            rw.Name,
		Interface:       rw.Interface,
		LocalAddr:       rw.LocalAddr,
		GatewayVia:      rw.GatewayVia,
		GatewayViaV6:    rw.GatewayViaV6,
		Mark:            mark,
		RouteTable:      rw.RouteTable,
		UplinkBps:       up,
		DownlinkBps:     down,
		BottleneckGroup: rw.BottleneckGroup,
		Independent:     rw.Independent,
		Priority:        rw.Priority,
		Weight:          rw.Weight,
		Cost:            rw.Cost,
		Enabled:         rw.Enabled,
	}
	return nil
}

type GatewayConfig struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	BootstrapAddr    string   `json:"bootstrap_addr"`
	UDPEndpoints     []string `json:"udp_endpoints"`
	AddrFamily       uint8    `json:"addr_family"` // 4 or 6
	TransportMode    string   `json:"transport_mode,omitempty"` // "udp" (default) or "tcp"
	AllowTCPFallback bool     `json:"allow_tcp_fallback"`
	Enabled          bool     `json:"enabled"`
}

type EgressConfig struct {
	ID            uint32   `json:"id"`
	Name          string   `json:"name"`
	Epoch         uint32   `json:"epoch"`
	GatewayID     string   `json:"gateway_id,omitempty"`
	TUNName       string   `json:"tun_name"`
	TUNMTU        uint16   `json:"tun_mtu"`
	TUNAddrV4     string   `json:"tun_addr_v4,omitempty"`
	TUNAddrV6     string   `json:"tun_addr_v6,omitempty"`
	SNATInterface string   `json:"snat_interface,omitempty"`
	IPv6Mode      string   `json:"ipv6_mode"` // disabled, routed_prefix, nat66
	IPv6Prefixes  []string `json:"ipv6_prefixes,omitempty"`
	UplinkBps     uint64   `json:"uplink_bps"`
	DownlinkBps   uint64   `json:"downlink_bps"`
	Cost          int      `json:"cost"`
	AllowedPaths  []uint32 `json:"allowed_paths,omitempty"`
}

func (e *EgressConfig) UnmarshalJSON(data []byte) error {
	type rawEgress struct {
		ID            uint32          `json:"id"`
		Name          string          `json:"name"`
		Epoch         uint32          `json:"epoch"`
		GatewayID     string          `json:"gateway_id,omitempty"`
		TUNName       string          `json:"tun_name"`
		TUNMTU        uint16          `json:"tun_mtu"`
		TUNAddrV4     string          `json:"tun_addr_v4,omitempty"`
		TUNAddrV6     string          `json:"tun_addr_v6,omitempty"`
		SNATInterface string          `json:"snat_interface,omitempty"`
		IPv6Mode      string          `json:"ipv6_mode"`
		IPv6Prefixes  []string        `json:"ipv6_prefixes,omitempty"`
		UplinkBps     json.RawMessage `json:"uplink_bps"`
		DownlinkBps   json.RawMessage `json:"downlink_bps"`
		Cost          int             `json:"cost"`
		AllowedPaths  []uint32        `json:"allowed_paths,omitempty"`
	}
	var re rawEgress
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&re); err != nil {
		return err
	}
	up, err := parseFlexUint64(re.UplinkBps)
	if err != nil {
		return fmt.Errorf("egress.uplink_bps: %w", err)
	}
	down, err := parseFlexUint64(re.DownlinkBps)
	if err != nil {
		return fmt.Errorf("egress.downlink_bps: %w", err)
	}
	*e = EgressConfig{
		ID:            re.ID,
		Name:          re.Name,
		Epoch:         re.Epoch,
		GatewayID:     re.GatewayID,
		TUNName:       re.TUNName,
		TUNMTU:        re.TUNMTU,
		TUNAddrV4:     re.TUNAddrV4,
		TUNAddrV6:     re.TUNAddrV6,
		SNATInterface: re.SNATInterface,
		IPv6Mode:      re.IPv6Mode,
		IPv6Prefixes:  re.IPv6Prefixes,
		UplinkBps:     up,
		DownlinkBps:   down,
		Cost:          re.Cost,
		AllowedPaths:  re.AllowedPaths,
	}
	return nil
}

type EgressGroupConfig struct {
	Name      string   `json:"name"`
	Strategy  string   `json:"strategy"` // priority, least_flows, lowest_cost
	EgressIDs []uint32 `json:"egress_ids"`
}

type PoliciesConfig struct {
	LocalPrefixes     []string     `json:"local_prefixes"`
	Rules             []RuleConfig `json:"rules"`
	DefaultAction     string       `json:"default_action"` // egress, direct, block
	DefaultEgress     uint32       `json:"default_egress,omitempty"`
	DefaultGroup      string       `json:"default_group,omitempty"`
	DefaultFailClosed bool         `json:"default_fail_closed"`
}

type RuleConfig struct {
	ID              string   `json:"id"`
	Tier            int      `json:"tier"`
	Priority        int      `json:"priority"`
	SrcPrefixes     []string `json:"src_prefixes,omitempty"`
	DstPrefixes     []string `json:"dst_prefixes,omitempty"`
	Domains         []string `json:"domains,omitempty"`
	SNIs            []string `json:"snis,omitempty"`
	Proto           uint8    `json:"proto,omitempty"`
	DstPortMin      uint16   `json:"dst_port_min,omitempty"`
	DstPortMax      uint16   `json:"dst_port_max,omitempty"`
	Action          string   `json:"action"` // egress, direct, block
	EgressID        uint32   `json:"egress_id,omitempty"`
	EgressGroup     string   `json:"egress_group,omitempty"`
	DirectWANID     uint32   `json:"direct_wan_id,omitempty"`
	Class           string   `json:"class,omitempty"`
	FailClosed      bool     `json:"fail_closed"`
	ReorderBudgetMs uint16   `json:"reorder_budget_ms,omitempty"`
}

// DNSConfig configures plain UDP/TCP DNS forwarding on both Edge (split-horizon
// + bootstrap isolation + AAAA hygiene) and Gateway (tunnel-side UDP/TCP resolver).
// Encrypted DNS (DoT/DoH) is intentionally excluded to keep the dataplane simple
// and lightweight; traffic between Edge and Gateway is already tunnel-encrypted.
type DNSConfig struct {
	Enabled                bool                `json:"enabled"`
	ListenAddr             string              `json:"listen_addr,omitempty"`
	Protocol               string              `json:"protocol,omitempty"`      // "both" (default), "udp", or "tcp"
	Upstreams              []string            `json:"upstreams,omitempty"`     // Gateway default upstreams (udp:// or tcp://)
	AllowSources           []string            `json:"allow_sources,omitempty"` // Optional extra allowed client CIDRs (Gateway auto-allows peers + TUN + loopback)
	DirectUpstreams        []string            `json:"direct_upstreams,omitempty"`
	RemoteUpstreams        []string            `json:"remote_upstreams,omitempty"`
	EgressUpstreams        map[uint32][]string `json:"egress_upstreams,omitempty"`
	BootstrapUpstreams     []string            `json:"bootstrap_upstreams,omitempty"`
	FilterAAAAOnV6Disabled bool                `json:"filter_aaaa_on_v6_disabled"`
	MinTTLSec              uint32              `json:"min_ttl_sec,omitempty"`
	MaxTTLSec              uint32              `json:"max_ttl_sec,omitempty"`
	DnsmasqCompat          bool                `json:"dnsmasq_compat,omitempty"`
}

// SNIConfig configures TLS ClientHello and QUIC Initial SNI routing without TLS decryption.
type SNIConfig struct {
	Enabled       bool     `json:"enabled"`
	Mode          string   `json:"mode,omitempty"`        // "observe" (passive TUN) or "redirect" (transparent TCP REDIRECT + passive QUIC)
	ListenAddr    string   `json:"listen_addr,omitempty"` // default "127.0.0.1:9443" when Mode == "redirect"
	Ports         []uint16 `json:"ports,omitempty"`       // default [443]
	CacheIPTTLSec uint32   `json:"cache_ip_ttl_sec,omitempty"`
}

type SchedulerConfig struct {
	Mode                  string            `json:"mode,omitempty"`            // "eat" (default), "equal", or "weighted"
	PriorityPolicy        string            `json:"priority_policy,omitempty"` // "overflow" (default) or "strict"
	OverflowUtilPct       float64           `json:"overflow_util_pct,omitempty"`
	WANWeights            map[uint32]uint32 `json:"wan_weights,omitempty"`    // optional per-WAN-ID weight overrides
	WANPriorities         map[uint32]uint32 `json:"wan_priorities,omitempty"` // optional per-WAN-ID priority overrides
	MaxTxQueueBytes       int               `json:"max_tx_queue_bytes"`
	ReorderGlobalMaxBytes int64             `json:"reorder_global_max_bytes"`
	BulkReorderBudgetMs   uint16            `json:"bulk_reorder_budget_ms"`
}

func (c *Config) ScheduleMode() scheduler.ScheduleMode {
	if c == nil {
		return scheduler.ScheduleModeEAT
	}
	if m, ok := scheduler.ParseScheduleMode(c.Scheduler.Mode); ok {
		return m
	}
	return scheduler.ScheduleModeEAT
}

func (c *Config) PriorityPolicy() scheduler.PriorityPolicy {
	if c == nil {
		return scheduler.PriorityPolicyOverflow
	}
	if p, ok := scheduler.ParsePriorityPolicy(c.Scheduler.PriorityPolicy); ok {
		return p
	}
	return scheduler.PriorityPolicyOverflow
}

type RecoveryConfig struct {
	MaxAttempts      int     `json:"max_attempts"`
	DeadlineMs       int     `json:"deadline_ms"`
	AllowRealtimeDup bool    `json:"allow_realtime_dup"`
	MaxRepairRatio   float64 `json:"max_repair_ratio"`
	FECEnabled       bool    `json:"fec_enabled"` // reserved false in v1
}

type LimitsConfig struct {
	MaxFlows        uint32 `json:"max_flows"`
	MaxPaths        uint16 `json:"max_paths"`
	TotalCacheBytes int    `json:"total_cache_bytes"`
	SuspendTTLSec   uint16 `json:"suspend_ttl_sec"`
	MemoryWarnBytes uint64 `json:"memory_warn_bytes"`
}

func (l *LimitsConfig) UnmarshalJSON(data []byte) error {
	type rawLimits struct {
		MaxFlows        uint32          `json:"max_flows"`
		MaxPaths        uint16          `json:"max_paths"`
		TotalCacheBytes json.RawMessage `json:"total_cache_bytes"`
		SuspendTTLSec   uint16          `json:"suspend_ttl_sec"`
		MemoryWarnBytes json.RawMessage `json:"memory_warn_bytes"`
	}
	var rl rawLimits
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rl); err != nil {
		return err
	}
	tot, err := parseFlexUint64(rl.TotalCacheBytes)
	if err != nil || tot > uint64(1<<30) {
		return fmt.Errorf("limits.total_cache_bytes: invalid or exceeds 1 GiB")
	}
	mem, err := parseFlexUint64(rl.MemoryWarnBytes)
	if err != nil {
		return fmt.Errorf("limits.memory_warn_bytes: %w", err)
	}
	*l = LimitsConfig{
		MaxFlows:        rl.MaxFlows,
		MaxPaths:        rl.MaxPaths,
		TotalCacheBytes: int(tot),
		SuspendTTLSec:   rl.SuspendTTLSec,
		MemoryWarnBytes: mem,
	}
	return nil
}

type GatewayBudgetConfig struct {
	MeteringMode  string  `json:"metering_mode"` // per_direction, combined_rx_tx, tx_only
	RxCapBps      uint64  `json:"rx_cap_bps"`
	TxCapBps      uint64  `json:"tx_cap_bps"`
	CombinedBps   uint64  `json:"combined_bps"`
	ReservedBps   uint64  `json:"reserved_bps"`
	AlphaUplink   float64 `json:"alpha_uplink"`
	AlphaDownlink float64 `json:"alpha_downlink"`
}

type PlatformConfig struct {
	EnableLinuxNet    bool   `json:"enable_linux_net"`
	NFTTable          string `json:"nft_table"`
	MarkMask          uint32 `json:"mark_mask"`
	MarkShift         uint32 `json:"mark_shift"`
	RouteRuleBasePrio int    `json:"route_rule_base_prio"`
	SwanixCompat      bool   `json:"swanix_compat"`
}

func (p *PlatformConfig) UnmarshalJSON(data []byte) error {
	type rawPlat struct {
		EnableLinuxNet    bool            `json:"enable_linux_net"`
		NFTTable          string          `json:"nft_table"`
		MarkMask          json.RawMessage `json:"mark_mask"`
		MarkShift         uint32          `json:"mark_shift"`
		RouteRuleBasePrio int             `json:"route_rule_base_prio"`
		SwanixCompat      bool            `json:"swanix_compat"`
	}
	var rp rawPlat
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rp); err != nil {
		return err
	}
	mask, err := parseFlexUint32(rp.MarkMask)
	if err != nil {
		return fmt.Errorf("platform.mark_mask: %w", err)
	}
	*p = PlatformConfig{
		EnableLinuxNet:    rp.EnableLinuxNet,
		NFTTable:          rp.NFTTable,
		MarkMask:          mask,
		MarkShift:         rp.MarkShift,
		RouteRuleBasePrio: rp.RouteRuleBasePrio,
		SwanixCompat:      rp.SwanixCompat,
	}
	return nil
}

type ObservabilityConfig struct {
	ListenAddr        string `json:"listen_addr"`
	APIToken          string `json:"api_token,omitempty"`
	MetricsIntervalMs int    `json:"metrics_interval_ms"`
	LogLevel          string `json:"log_level"`
}

// ReloadDiff classifies a hot configuration change into zero-disruption vs
// session/daemon-restarting domains (§19.2).
type ReloadDiff struct {
	Valid                  bool     `json:"valid"`
	RequiresSessionRestart bool     `json:"requires_session_restart"`
	RequiresDaemonRestart  bool     `json:"requires_daemon_restart"`
	ChangedDomains         []string `json:"changed_domains"`
	Warnings               []string `json:"warnings,omitempty"`
}

func LoadFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

// SaveFileAtomic writes the full configuration JSON atomically to path (mode 0600)
// via a sibling temporary file + fsync + rename so crashes never leave a partial file.
func SaveFileAtomic(path string, cfg *Config) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("config: empty save path")
	}
	if cfg == nil {
		return errors.New("config: nil config")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".nexora-cfg-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func Parse(raw []byte) (*Config, error) {
	return ParseWithBaseline(raw, nil)
}

// ParseWithBaseline decodes JSON strictly (DisallowUnknownFields) and preserves
// redacted secret placeholders ("***redacted***") from baseline when supplied.
func ParseWithBaseline(raw []byte, baseline *Config) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config parse: %w", err)
	}
	if baseline != nil {
		restoreRedactedSecrets(&cfg, baseline)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func restoreRedactedSecrets(cfg, base *Config) {
	if cfg.Identity.PSK == RedactedPlaceholder {
		cfg.Identity.PSK = base.Identity.PSK
	}
	if cfg.Observability.APIToken == RedactedPlaceholder {
		cfg.Observability.APIToken = base.Observability.APIToken
	}
	for i := range cfg.Peers {
		if cfg.Peers[i].PSK != RedactedPlaceholder {
			continue
		}
		for _, bp := range base.Peers {
			if (cfg.Peers[i].EdgeID != "" && bp.EdgeID == cfg.Peers[i].EdgeID) ||
				(cfg.Peers[i].KeyRef != "" && bp.KeyRef == cfg.Peers[i].KeyRef) {
				cfg.Peers[i].PSK = bp.PSK
				break
			}
		}
	}
	for i := range cfg.Relays {
		if cfg.Relays[i].Identity.PSK != RedactedPlaceholder {
			continue
		}
		for _, br := range base.Relays {
			if cfg.Relays[i].Name != "" && br.Name == cfg.Relays[i].Name {
				cfg.Relays[i].Identity.PSK = br.Identity.PSK
				break
			}
		}
	}
}

func (c *Config) ApplyDefaults() {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Identity.NetworkDomain == 0 {
		c.Identity.NetworkDomain = 1
	}
	if c.Scheduler.MaxTxQueueBytes <= 0 {
		c.Scheduler.MaxTxQueueBytes = 8 * 1024 * 1024
	}
	if c.Scheduler.ReorderGlobalMaxBytes <= 0 {
		c.Scheduler.ReorderGlobalMaxBytes = 8 * 1024 * 1024
	}
	if c.Scheduler.BulkReorderBudgetMs == 0 {
		c.Scheduler.BulkReorderBudgetMs = 120
	}
	if c.Scheduler.Mode == "" {
		c.Scheduler.Mode = "eat"
	}
	if c.Recovery.DeadlineMs <= 0 {
		c.Recovery.DeadlineMs = 150
	}
	if c.Recovery.MaxAttempts == 0 {
		c.Recovery.MaxAttempts = 1
	}
	if c.Recovery.MaxRepairRatio <= 0 {
		c.Recovery.MaxRepairRatio = 0.15
	}
	if c.Limits.MaxFlows == 0 {
		c.Limits.MaxFlows = 16384
	}
	if c.Limits.MaxPaths == 0 {
		c.Limits.MaxPaths = 16
	}
	if c.Limits.TotalCacheBytes <= 0 {
		c.Limits.TotalCacheBytes = 24 * 1024 * 1024
	}
	if c.Limits.SuspendTTLSec == 0 {
		c.Limits.SuspendTTLSec = 60
	}
	if c.Limits.MemoryWarnBytes == 0 {
		c.Limits.MemoryWarnBytes = 128 * 1024 * 1024
	}
	if c.Platform.NFTTable == "" {
		c.Platform.NFTTable = "nexora"
	}
	if c.Platform.MarkMask == 0 {
		c.Platform.MarkMask = 0x00ff0000 // isolated byte to avoid Swanix/OpenWrt conflicts
		if c.Platform.MarkShift == 0 {
			c.Platform.MarkShift = 16
		}
	}
	if c.Platform.RouteRuleBasePrio == 0 {
		c.Platform.RouteRuleBasePrio = 12000
	}
	if c.Observability.ListenAddr == "" {
		c.Observability.ListenAddr = "127.0.0.1:9480"
	}
	if c.Observability.MetricsIntervalMs <= 0 {
		c.Observability.MetricsIntervalMs = 1000
	}
	if c.GatewayBudget.AlphaUplink < 1.0 {
		c.GatewayBudget.AlphaUplink = 1.06
	}
	if c.GatewayBudget.AlphaDownlink < 1.0 {
		c.GatewayBudget.AlphaDownlink = 1.06
	}
	if c.GatewayBudget.MeteringMode == "" {
		c.GatewayBudget.MeteringMode = string(budget.MeterPerDirection)
	}
	for i := range c.Egresses {
		if c.Egresses[i].Epoch == 0 {
			c.Egresses[i].Epoch = 1
		}
		if c.Egresses[i].TUNMTU == 0 {
			c.Egresses[i].TUNMTU = protocol.DefaultTUNMTU
		}
		if c.Egresses[i].IPv6Mode == "" {
			c.Egresses[i].IPv6Mode = string(policy.IPv6Disabled)
		}
	}
	if c.DNS.Enabled {
		if c.DNS.ListenAddr == "" {
			if c.Role == "gateway" {
				c.DNS.ListenAddr = ":5353"
			} else {
				c.DNS.ListenAddr = "127.0.0.1:5353"
			}
		}
		if c.DNS.Protocol == "" {
			c.DNS.Protocol = "both"
		}
		if c.DNS.MinTTLSec == 0 {
			c.DNS.MinTTLSec = 30
		}
		if c.DNS.MaxTTLSec == 0 {
			c.DNS.MaxTTLSec = 3600
		}
	}
	if c.SNI.Enabled {
		if c.SNI.Mode == "" {
			c.SNI.Mode = "observe"
		}
		if c.SNI.Mode == "redirect" && c.SNI.ListenAddr == "" {
			// Linux prerouting redirect targets the ingress interface IP (IPv4 & IPv6),
			// never 127.0.0.1 for LAN-forwarded flows; default to dual-stack wildcard.
			c.SNI.ListenAddr = ":9443"
		}
		if len(c.SNI.Ports) == 0 {
			c.SNI.Ports = []uint16{443}
		}
		if c.SNI.CacheIPTTLSec == 0 {
			c.SNI.CacheIPTTLSec = 300
		}
	}
	if c.Policies.DefaultAction == "" {
		c.Policies.DefaultAction = string(policy.ActionEgress)
	}
	if c.Policies.DefaultAction == string(policy.ActionEgress) && c.Policies.DefaultEgress == 0 && c.Policies.DefaultGroup == "" && len(c.Egresses) > 0 {
		c.Policies.DefaultEgress = c.Egresses[0].ID
	}
	if c.DeviceObserver.TagRevision == 0 {
		c.DeviceObserver.TagRevision = c.Version
	}
	if c.DeviceObserver.OriginEdgeID == "" {
		c.DeviceObserver.OriginEdgeID = c.Identity.KeyRef
	}
	for i := range c.Relays {
		if c.Relays[i].DisplayName == "" {
			c.Relays[i].DisplayName = c.Relays[i].Name
		}
		if c.Relays[i].EgressID == 0 {
			c.Relays[i].EgressID = 1
		}
		if c.Relays[i].EgressEpoch == 0 {
			c.Relays[i].EgressEpoch = 1
		}
		if c.Relays[i].OnFailure == "" {
			c.Relays[i].OnFailure = "reject"
		}
		if c.Relays[i].Gateway.AddrFamily == 0 {
			c.Relays[i].Gateway.AddrFamily = 4
		}
		if c.Relays[i].Identity.NetworkDomain == 0 {
			c.Relays[i].Identity.NetworkDomain = c.Identity.NetworkDomain
		}
	}
	if c.Mihomo.Enabled && c.Mihomo.UnmatchedAction == "" {
		c.Mihomo.UnmatchedAction = "reject"
	}
	if c.Mihomo.Enabled && c.Mihomo.DefaultDirectLabel == "" {
		if c.Role == "gateway" {
			c.Mihomo.DefaultDirectLabel = "主节点直出"
		} else {
			c.Mihomo.DefaultDirectLabel = "本地 WAN 直出"
		}
	}
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]")
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.Zone() == "" && a.IsLoopback()
}

func parseZonelessAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, err
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("zone identifier not allowed in %q", s)
	}
	return a, nil
}

func parseZonelessAddrPort(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return netip.AddrPort{}, err
	}
	if ap.Addr().Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("zone identifier not allowed in %q", s)
	}
	return ap, nil
}

func validateHostPort(raw string) (host string, port int, err error) {
	h, pStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return "", 0, err
	}
	if strings.Contains(h, "%") {
		return "", 0, fmt.Errorf("zone identifier not allowed in %q", raw)
	}
	pNum, err := strconv.Atoi(pStr)
	if err != nil || pNum < 1 || pNum > 65535 {
		return "", 0, fmt.Errorf("port %q out of range 1..65535", pStr)
	}
	return h, pNum, nil
}

func validateDNSUpstreamSpec(raw string) (host string, port int, err error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return "", 0, errors.New("empty upstream")
	}
	scheme := "udp"
	if idx := strings.Index(spec, "://"); idx > 0 {
		scheme = strings.ToLower(spec[:idx])
		spec = spec[idx+3:]
	}
	switch scheme {
	case "udp", "tcp":
	default:
		return "", 0, fmt.Errorf("unsupported scheme %q (only plain udp:// and tcp:// are supported)", scheme)
	}
	if strings.ContainsAny(spec, "#/?") {
		return "", 0, fmt.Errorf("upstream %q must be plain udp:// or tcp:// IP[:port] without fragments or paths", raw)
	}
	if strings.Contains(spec, "%") {
		return "", 0, fmt.Errorf("zone identifier not allowed in %q", raw)
	}
	h, pStr, splitErr := net.SplitHostPort(spec)
	if splitErr != nil {
		// Bare IP or bracketed IPv6 without port.
		bare := strings.Trim(spec, "[]")
		if _, parseErr := parseZonelessAddr(bare); parseErr != nil {
			return "", 0, fmt.Errorf("upstream %q must be an IP[:port] literal (avoid hostname deadlock)", raw)
		}
		return bare, 53, nil
	}
	if _, parseErr := parseZonelessAddr(h); parseErr != nil {
		return "", 0, fmt.Errorf("upstream %q must use an IP literal (avoid hostname bootstrap deadlock)", raw)
	}
	pNum, pErr := strconv.Atoi(pStr)
	if pErr != nil || pNum < 1 || pNum > 65535 {
		return "", 0, fmt.Errorf("upstream %q invalid port %q", raw, pStr)
	}
	return h, pNum, nil
}

func ValidIfaceName(s string) bool {
	if len(s) == 0 || len(s) > 15 || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

func ValidNFTTable(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isAllZeroBytes(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func (c *Config) Validate() error {
	if c.Role != "edge" && c.Role != "gateway" {
		return errors.New("config: role must be 'edge' or 'gateway'")
	}
	if !ValidNFTTable(c.Platform.NFTTable) {
		return fmt.Errorf("config: invalid platform.nft_table %q", c.Platform.NFTTable)
	}
	if c.Platform.MarkShift >= 32 {
		return errors.New("config: platform.mark_shift must be < 32")
	}
	if c.Recovery.MaxAttempts < 0 || c.Recovery.MaxAttempts > 4 {
		return errors.New("config: recovery.max_attempts must be in [0, 4]")
	}
	if c.Recovery.MaxRepairRatio < 0 || c.Recovery.MaxRepairRatio > 1.0 {
		return errors.New("config: recovery.max_repair_ratio must be in [0, 1]")
	}
	if c.Limits.MaxPaths > 64 {
		return errors.New("config: limits.max_paths exceeds safe ceiling (64)")
	}
	if len(c.Egresses) == 0 {
		return errors.New("config: at least one egress must be configured")
	}

	if c.Observability.ListenAddr != "" {
		h, _, err := validateHostPort(c.Observability.ListenAddr)
		if err != nil {
			return fmt.Errorf("config: invalid observability.listen_addr %q: %w", c.Observability.ListenAddr, err)
		}
		if !isLoopbackHost(h) && strings.TrimSpace(c.Observability.APIToken) == "" {
			return errors.New("config: non-loopback observability.listen_addr requires observability.api_token")
		}
	}

	gwSet := make(map[string]bool)
	for _, gw := range c.Gateways {
		if gw.ID == "" {
			return errors.New("config: gateway.id must be non-empty")
		}
		if gwSet[gw.ID] {
			return fmt.Errorf("config: duplicate gateway.id %q", gw.ID)
		}
		gwSet[gw.ID] = true
		if gw.BootstrapAddr == "" {
			return fmt.Errorf("config: gateway %q requires bootstrap_addr", gw.ID)
		}
		if h, _, err := validateHostPort(gw.BootstrapAddr); err != nil || strings.TrimSpace(h) == "" {
			return fmt.Errorf("config: gateway %q invalid bootstrap_addr %q", gw.ID, gw.BootstrapAddr)
		}
		switch strings.ToLower(strings.TrimSpace(gw.TransportMode)) {
		case "", "udp", "tcp":
		default:
			return fmt.Errorf("config: gateway %q invalid transport_mode %q (want udp or tcp)", gw.ID, gw.TransportMode)
		}
		for _, ep := range gw.UDPEndpoints {
			if _, err := parseZonelessAddrPort(ep); err != nil {
				h, _, hErr := validateHostPort(ep)
				if hErr != nil || strings.TrimSpace(h) == "" {
					return fmt.Errorf("config: gateway %q invalid udp_endpoint %q", gw.ID, ep)
				}
			}
		}
	}

	seenEg := make(map[uint32]bool)
	seenEgMark := make(map[uint32]bool)
	seenEgTable := make(map[int]bool)
	seenTUN := make(map[string]bool)
	if _, ok := scheduler.ParseScheduleMode(c.Scheduler.Mode); !ok {
		return fmt.Errorf("config: invalid scheduler.mode %q (want eat, equal, or weighted)", c.Scheduler.Mode)
	}
	if _, ok := scheduler.ParsePriorityPolicy(c.Scheduler.PriorityPolicy); !ok {
		return fmt.Errorf("config: invalid scheduler.priority_policy %q (want overflow or strict)", c.Scheduler.PriorityPolicy)
	}
	if c.Scheduler.OverflowUtilPct < 0 || c.Scheduler.OverflowUtilPct > 100 {
		return fmt.Errorf("config: scheduler.overflow_util_pct %.2f out of range [0, 100]", c.Scheduler.OverflowUtilPct)
	}
	for _, w := range c.WANs {
		if w.Priority > 255 {
			return fmt.Errorf("config: wan %d priority %d exceeds max 255", w.ID, w.Priority)
		}
	}
	for _, eg := range c.Egresses {
		if eg.ID == 0 {
			return errors.New("config: egress id must be > 0")
		}
		if seenEg[eg.ID] {
			return fmt.Errorf("config: duplicate egress id %d", eg.ID)
		}
		seenEg[eg.ID] = true
		if c.Role == "edge" && eg.GatewayID != "" && !gwSet[eg.GatewayID] {
			return fmt.Errorf("config: egress %d references unknown gateway_id %q", eg.ID, eg.GatewayID)
		}
		if eg.TUNName != "" {
			if !ValidIfaceName(eg.TUNName) {
				return fmt.Errorf("config: egress %d invalid tun_name %q", eg.ID, eg.TUNName)
			}
			if seenTUN[eg.TUNName] {
				return fmt.Errorf("config: duplicate tun_name %q", eg.TUNName)
			}
			seenTUN[eg.TUNName] = true
		} else if c.Platform.EnableLinuxNet {
			return fmt.Errorf("config: egress %d requires tun_name when enable_linux_net=true", eg.ID)
		}
		if eg.SNATInterface != "" && !ValidIfaceName(eg.SNATInterface) {
			return fmt.Errorf("config: egress %d invalid snat_interface %q", eg.ID, eg.SNATInterface)
		}
		if eg.TUNAddrV4 != "" {
			p, err := netip.ParsePrefix(eg.TUNAddrV4)
			if err != nil || !p.Addr().Is4() {
				return fmt.Errorf("config: egress %d invalid tun_addr_v4 %q", eg.ID, eg.TUNAddrV4)
			}
		}
		if eg.TUNAddrV6 != "" {
			p, err := netip.ParsePrefix(eg.TUNAddrV6)
			if err != nil || !p.Addr().Is6() {
				return fmt.Errorf("config: egress %d invalid tun_addr_v6 %q", eg.ID, eg.TUNAddrV6)
			}
		}
		if eg.TUNMTU < protocol.DefaultTUNMTU || eg.TUNMTU > protocol.MaxInnerIPPacket {
			return fmt.Errorf("config: egress %d tun_mtu (%d) must be in [1280, 9000]", eg.ID, eg.TUNMTU)
		}
		switch policy.IPv6Mode(eg.IPv6Mode) {
		case policy.IPv6Disabled, policy.IPv6NAT66:
		case policy.IPv6RoutedPrefix:
			if len(eg.IPv6Prefixes) == 0 {
				return fmt.Errorf("config: egress %d ipv6_mode=routed_prefix requires at least one ipv6_prefix", eg.ID)
			}
		default:
			return fmt.Errorf("config: egress %d invalid ipv6_mode %q", eg.ID, eg.IPv6Mode)
		}
		for _, pfx := range eg.IPv6Prefixes {
			p, err := netip.ParsePrefix(pfx)
			if err != nil || !p.Addr().Is6() {
				return fmt.Errorf("config: egress %d invalid ipv6_prefix %q", eg.ID, pfx)
			}
		}
		if c.Role == "edge" && c.Platform.EnableLinuxNet {
			egMark := (eg.ID << c.Platform.MarkShift) & c.Platform.MarkMask
			if egMark == 0 || seenEgMark[egMark] {
				return fmt.Errorf("config: egress %d mark (0x%x) is zero or collides under mark_mask 0x%x shift %d",
					eg.ID, egMark, c.Platform.MarkMask, c.Platform.MarkShift)
			}
			seenEgMark[egMark] = true
			egTable := 200 + int(eg.ID)
			if egTable == 253 || egTable == 254 || egTable == 255 {
				return fmt.Errorf("config: egress %d route table %d collides with reserved Linux table", eg.ID, egTable)
			}
			seenEgTable[egTable] = true
		}
	}
	// Reserve at least one non-zero slot inside MarkMask for DirectMark pinning.
	if c.Role == "edge" && c.Platform.EnableLinuxNet {
		maxSlots := c.Platform.MarkMask >> c.Platform.MarkShift
		if maxSlots < 2 || uint32(len(seenEgMark)) >= maxSlots {
			return fmt.Errorf("config: platform.mark_mask 0x%x (shift %d) has no spare slot for direct-pin mark alongside %d egresses",
				c.Platform.MarkMask, c.Platform.MarkShift, len(seenEgMark))
		}
	}

	grpSet := make(map[string]bool, len(c.EgressGroups))
	for _, grp := range c.EgressGroups {
		if strings.TrimSpace(grp.Name) == "" || grpSet[grp.Name] {
			return fmt.Errorf("config: invalid or duplicate egress_group %q", grp.Name)
		}
		switch grp.Strategy {
		case "", "priority", "least_flows", "lowest_cost":
		default:
			return fmt.Errorf("config: egress_group %q invalid strategy %q", grp.Name, grp.Strategy)
		}
		if len(grp.EgressIDs) == 0 {
			return fmt.Errorf("config: egress_group %q requires at least one egress_id", grp.Name)
		}
		for _, id := range grp.EgressIDs {
			if !seenEg[id] {
				return fmt.Errorf("config: egress_group %q references unknown egress_id %d", grp.Name, id)
			}
		}
		grpSet[grp.Name] = true
	}

	if c.Role == "edge" {
		cred, err := c.EdgeCredential()
		if err != nil {
			return err
		}
		if isAllZeroBytes(cred.PSK[:]) {
			return errors.New("config: identity.psk must not be all-zero; generate with nexoractl keygen")
		}
		if len(c.WANs) == 0 {
			return errors.New("config: edge requires at least one WAN")
		}
		seenWAN := make(map[uint32]bool)
		seenWANMark := make(map[uint32]bool)
		seenRT := make(map[int]bool)
		for _, w := range c.WANs {
			if w.ID == 0 || seenWAN[w.ID] {
				return fmt.Errorf("config: invalid or duplicate wan.id %d", w.ID)
			}
			seenWAN[w.ID] = true
			if !ValidIfaceName(w.Interface) {
				return fmt.Errorf("config: wan %d invalid interface %q", w.ID, w.Interface)
			}
			if w.LocalAddr != "" {
				if _, err := parseZonelessAddrPort(w.LocalAddr); err != nil {
					if _, err2 := parseZonelessAddr(w.LocalAddr); err2 != nil {
						return fmt.Errorf("config: wan %d invalid local_addr %q", w.ID, w.LocalAddr)
					}
				}
			}
			if w.GatewayVia != "" {
				if _, err := parseZonelessAddr(w.GatewayVia); err != nil {
					return fmt.Errorf("config: wan %d invalid gateway_via %q", w.ID, w.GatewayVia)
				}
			}
			if w.GatewayViaV6 != "" {
				a6, err := parseZonelessAddr(w.GatewayViaV6)
				if err != nil || !a6.Is6() {
					return fmt.Errorf("config: wan %d invalid gateway_via_v6 %q (must be IPv6)", w.ID, w.GatewayViaV6)
				}
			}
			if w.RouteTable != 0 {
				if w.RouteTable < 1 || w.RouteTable == 253 || w.RouteTable == 254 || w.RouteTable == 255 || seenRT[w.RouteTable] || seenEgTable[w.RouteTable] {
					return fmt.Errorf("config: wan %d invalid or duplicate route_table %d", w.ID, w.RouteTable)
				}
				if w.Enabled && w.Mark == 0 && c.Platform.EnableLinuxNet {
					return fmt.Errorf("config: wan %d requires non-zero mark when route_table=%d (prevents fwmark 0x0 hijacking)", w.ID, w.RouteTable)
				}
				seenRT[w.RouteTable] = true
			}
			if w.Enabled && w.Mark != 0 && c.Platform.EnableLinuxNet {
				if (w.Mark & c.Platform.MarkMask) != 0 {
					return fmt.Errorf("config: wan %d mark 0x%x overlaps platform.mark_mask 0x%x", w.ID, w.Mark, c.Platform.MarkMask)
				}
				if seenWANMark[w.Mark] {
					return fmt.Errorf("config: wan %d duplicate mark 0x%x", w.ID, w.Mark)
				}
				seenWANMark[w.Mark] = true
			}
		}
		if len(c.Gateways) == 0 {
			return errors.New("config: edge requires at least one gateway")
		}
	} else {
		if c.Identity.ListenTCP == "" || c.Identity.ListenUDP == "" {
			return errors.New("config: gateway requires identity.listen_tcp and identity.listen_udp")
		}
		switch budget.MeteringMode(c.GatewayBudget.MeteringMode) {
		case budget.MeterPerDirection, budget.MeterCombinedRXTX, budget.MeterTXOnly:
		default:
			return fmt.Errorf("config: invalid gateway_budget.metering_mode %q", c.GatewayBudget.MeteringMode)
		}
		creds, err := c.GatewayCredentials()
		if err != nil {
			return err
		}
		if len(creds) == 0 {
			return errors.New("config: gateway requires at least one peer credential")
		}
		byDomain := make(map[uint32][]netip.Prefix)
		for _, cr := range creds {
			if isAllZeroBytes(cr.PSK[:]) {
				return fmt.Errorf("config: peer %q psk must not be all-zero", cr.KeyRef)
			}
			if len(cr.AllowedPrefixes) == 0 {
				return fmt.Errorf("config: peer %q requires at least one allowed_prefix", cr.KeyRef)
			}
			for _, pfx := range cr.AllowedPrefixes {
				for _, prev := range byDomain[cr.NetworkDomain] {
					if prev.Overlaps(pfx) {
						return fmt.Errorf("config: overlapping source prefix %s and %s in domain %d", prev, pfx, cr.NetworkDomain)
					}
				}
				byDomain[cr.NetworkDomain] = append(byDomain[cr.NetworkDomain], pfx)
			}
		}
	}

	// Validate DNS (both Edge and Gateway, plain UDP/TCP only) and SNI routing configuration.
	if c.DNS.Enabled {
		dnsHost, dnsPort, err := validateHostPort(c.DNS.ListenAddr)
		if err != nil {
			return fmt.Errorf("config: invalid dns.listen_addr %q: %w", c.DNS.ListenAddr, err)
		}
		switch strings.ToLower(strings.TrimSpace(c.DNS.Protocol)) {
		case "", "both", "udp", "tcp":
		default:
			return fmt.Errorf("config: invalid dns.protocol %q (must be 'both', 'udp', or 'tcp')", c.DNS.Protocol)
		}
		if c.DNS.MaxTTLSec < c.DNS.MinTTLSec {
			return errors.New("config: dns.max_ttl_sec must be >= dns.min_ttl_sec")
		}
		if c.Role == "gateway" {
			if len(c.DNS.Upstreams) == 0 && len(c.DNS.DirectUpstreams) == 0 && len(c.DNS.RemoteUpstreams) == 0 {
				return errors.New("config: gateway dns.enabled requires at least one entry in dns.upstreams")
			}
		} else {
			if len(c.DNS.Upstreams) == 0 && len(c.DNS.DirectUpstreams) == 0 && len(c.DNS.RemoteUpstreams) == 0 {
				return errors.New("config: dns.enabled requires at least one direct_upstreams, remote_upstreams, or upstreams entry")
			}
		}
		for _, src := range c.DNS.AllowSources {
			p, err := netip.ParsePrefix(strings.TrimSpace(src))
			if err != nil || p.Addr().Zone() != "" {
				return fmt.Errorf("config: invalid dns.allow_sources prefix %q", src)
			}
		}
		checkUpstreamList := func(field string, list []string) error {
			for _, up := range list {
				uh, upPort, err := validateDNSUpstreamSpec(up)
				if err != nil {
					return fmt.Errorf("config: %s: %w", field, err)
				}
				if upPort == dnsPort && (uh == dnsHost || (isLoopbackHost(uh) && (dnsHost == "" || dnsHost == "0.0.0.0" || dnsHost == "::" || isLoopbackHost(dnsHost)))) {
					return fmt.Errorf("config: %s upstream %q self-loops to dns.listen_addr %q", field, up, c.DNS.ListenAddr)
				}
				if c.Role == "edge" && c.DNS.DnsmasqCompat && isLoopbackHost(uh) && upPort == 53 {
					return fmt.Errorf("config: %s upstream %q loops with local dnsmasq when dnsmasq_compat=true", field, up)
				}
			}
			return nil
		}
		if err := checkUpstreamList("dns.upstreams", c.DNS.Upstreams); err != nil {
			return err
		}
		if err := checkUpstreamList("dns.direct_upstreams", c.DNS.DirectUpstreams); err != nil {
			return err
		}
		if err := checkUpstreamList("dns.remote_upstreams", c.DNS.RemoteUpstreams); err != nil {
			return err
		}
		if err := checkUpstreamList("dns.bootstrap_upstreams", c.DNS.BootstrapUpstreams); err != nil {
			return err
		}
		for egID, list := range c.DNS.EgressUpstreams {
			if !seenEg[egID] {
				return fmt.Errorf("config: dns.egress_upstreams references unknown egress_id %d", egID)
			}
			if err := checkUpstreamList(fmt.Sprintf("dns.egress_upstreams[%d]", egID), list); err != nil {
				return err
			}
		}
	}
	if c.SNI.Enabled {
		if c.SNI.Mode != "observe" && c.SNI.Mode != "redirect" {
			return fmt.Errorf("config: invalid sni.mode %q (must be 'observe' or 'redirect')", c.SNI.Mode)
		}
		if c.SNI.Mode == "redirect" {
			sniHost, _, err := validateHostPort(c.SNI.ListenAddr)
			if err != nil {
				return fmt.Errorf("config: invalid sni.listen_addr %q: %w", c.SNI.ListenAddr, err)
			}
			if c.Platform.EnableLinuxNet && isLoopbackHost(sniHost) {
				return fmt.Errorf("config: sni.listen_addr %q must not be loopback-only when sni.mode=redirect (use ':9443' or LAN IP)", c.SNI.ListenAddr)
			}
		}
		seenPort := make(map[uint16]bool, len(c.SNI.Ports))
		for _, pt := range c.SNI.Ports {
			if pt == 0 {
				return errors.New("config: sni.ports entries must be 1..65535")
			}
			if seenPort[pt] {
				return fmt.Errorf("config: duplicate port %d in sni.ports", pt)
			}
			seenPort[pt] = true
		}
	}

	// Validate default policy action and target references.
	switch policy.Action(c.Policies.DefaultAction) {
	case "", policy.ActionDirect, policy.ActionBlock:
	case policy.ActionEgress:
		if c.Policies.DefaultGroup != "" {
			if !grpSet[c.Policies.DefaultGroup] {
				return fmt.Errorf("config: policies.default_group %q does not exist", c.Policies.DefaultGroup)
			}
		} else if c.Policies.DefaultEgress != 0 && !seenEg[c.Policies.DefaultEgress] {
			return fmt.Errorf("config: policies.default_egress %d does not exist", c.Policies.DefaultEgress)
		}
	default:
		return fmt.Errorf("config: invalid policies.default_action %q", c.Policies.DefaultAction)
	}

	wanIDSet := make(map[uint32]bool, len(c.WANs))
	for _, w := range c.WANs {
		wanIDSet[w.ID] = true
	}

	// Validate rules, actions, references, port ranges, and prefixes.
	for _, r := range c.Policies.Rules {
		switch policy.Action(r.Action) {
		case policy.ActionDirect, policy.ActionEgress, policy.ActionBlock:
		default:
			return fmt.Errorf("config: rule %q invalid action %q", r.ID, r.Action)
		}
		if policy.Action(r.Action) == policy.ActionEgress {
			if r.EgressGroup != "" {
				if !grpSet[r.EgressGroup] {
					return fmt.Errorf("config: rule %q unknown egress_group %q", r.ID, r.EgressGroup)
				}
			} else if r.EgressID == 0 || !seenEg[r.EgressID] {
				return fmt.Errorf("config: rule %q invalid or unknown egress_id %d", r.ID, r.EgressID)
			}
		}
		if r.DirectWANID != 0 {
			if policy.Action(r.Action) != policy.ActionDirect {
				return fmt.Errorf("config: rule %q direct_wan_id only valid when action=direct", r.ID)
			}
			if c.Role == "edge" && !wanIDSet[r.DirectWANID] {
				return fmt.Errorf("config: rule %q direct_wan_id %d does not match any configured WAN", r.ID, r.DirectWANID)
			}
		}
		if r.DstPortMin == 0 && r.DstPortMax > 0 {
			return fmt.Errorf("config: rule %q dst_port_max (%d) requires dst_port_min > 0", r.ID, r.DstPortMax)
		}
		if r.DstPortMax != 0 && r.DstPortMin > r.DstPortMax {
			return fmt.Errorf("config: rule %q dst_port_min (%d) > dst_port_max (%d)", r.ID, r.DstPortMin, r.DstPortMax)
		}
		if (r.Proto == 1 || r.Proto == 58) && (r.DstPortMin > 0 || r.DstPortMax > 0) {
			return fmt.Errorf("config: rule %q ICMP proto %d cannot specify dst_port range", r.ID, r.Proto)
		}
		if r.Class != "" {
			switch strings.ToLower(r.Class) {
			case "control", "realtime", "interactive", "streaming", "bulk", "background":
			default:
				return fmt.Errorf("config: rule %q invalid traffic class %q", r.ID, r.Class)
			}
		}
	}
	snap, err := c.CompilePolicySnapshot()
	if err != nil {
		return fmt.Errorf("config: policy compile failed: %w", err)
	}
	c.compiledPolicy = snap

	// Validate Device Directory entries.
	seenDev := make(map[string]bool, len(c.Devices))
	for i, dev := range c.Devices {
		id := strings.TrimSpace(dev.ID)
		if id == "" || len(id) > protocol.MaxFlowContextIDLen {
			return fmt.Errorf("config: devices[%d].id must be 1..%d chars", i, protocol.MaxFlowContextIDLen)
		}
		if seenDev[id] {
			return fmt.Errorf("config: duplicate device id %q", id)
		}
		seenDev[id] = true
		for _, m := range dev.MACs {
			if _, ok := device.NormalizeMAC(m); !ok {
				return fmt.Errorf("config: device %q invalid MAC %q", id, m)
			}
		}
		for _, ip := range dev.IPs {
			if _, err := parseZonelessAddr(ip); err != nil {
				return fmt.Errorf("config: device %q invalid ip %q: %w", id, ip, err)
			}
		}
		for _, pfx := range dev.Prefixes {
			p, err := netip.ParsePrefix(strings.TrimSpace(pfx))
			if err != nil || p.Addr().Zone() != "" {
				return fmt.Errorf("config: device %q invalid prefix %q", id, pfx)
			}
		}
		if len(dev.Tags) > protocol.MaxFlowContextTags {
			return fmt.Errorf("config: device %q has %d tags (max %d)", id, len(dev.Tags), protocol.MaxFlowContextTags)
		}
		for _, tag := range dev.Tags {
			t := strings.TrimSpace(tag)
			if t == "" || len(t) > protocol.MaxFlowContextTagLen {
				return fmt.Errorf("config: device %q invalid tag %q", id, tag)
			}
		}
	}

	// Validate outbound protocol Relay targets (next-hops on Gateway/relay nodes).
	relayNames := make(map[string]RelayTargetConfig, len(c.Relays))
	for i, rl := range c.Relays {
		name := strings.TrimSpace(rl.Name)
		if name == "" || name == mihomo.TargetDirect || name == mihomo.TargetReject || name == mihomo.TargetRejectDrop {
			return fmt.Errorf("config: relays[%d] invalid reserved or empty name %q", i, rl.Name)
		}
		if _, dup := relayNames[name]; dup {
			return fmt.Errorf("config: duplicate relay name %q", name)
		}
		relayNames[name] = rl
		cred, err := c.RelayCredential(rl)
		if err != nil {
			return fmt.Errorf("config: relay %q credential: %w", name, err)
		}
		if isAllZeroBytes(cred.PSK[:]) {
			return fmt.Errorf("config: relay %q identity.psk must not be all-zero", name)
		}
		if _, _, err := validateHostPort(rl.Gateway.BootstrapAddr); err != nil {
			return fmt.Errorf("config: relay %q invalid gateway.bootstrap_addr %q: %w", name, rl.Gateway.BootstrapAddr, err)
		}
		if len(rl.Gateway.UDPEndpoints) == 0 {
			return fmt.Errorf("config: relay %q requires at least one gateway.udp_endpoints entry", name)
		}
		for _, ep := range rl.Gateway.UDPEndpoints {
			if _, _, err := validateHostPort(ep); err != nil {
				return fmt.Errorf("config: relay %q invalid udp_endpoint %q: %w", name, ep, err)
			}
		}
		if rl.Gateway.AddrFamily != 4 && rl.Gateway.AddrFamily != 6 {
			return fmt.Errorf("config: relay %q gateway.addr_family must be 4 or 6", name)
		}
		if rl.EgressID == 0 || rl.EgressEpoch == 0 {
			return fmt.Errorf("config: relay %q egress_id and egress_epoch must be > 0", name)
		}
		switch rl.OnFailure {
		case "reject", "direct":
		case "fallback":
			if strings.TrimSpace(rl.FallbackTarget) == "" {
				return fmt.Errorf("config: relay %q on_failure=fallback requires fallback_target", name)
			}
		default:
			return fmt.Errorf("config: relay %q invalid on_failure %q (must be reject, fallback, or direct)", name, rl.OnFailure)
		}
	}
	// Verify fallback_target references exist and do not form a cycle.
	for name, rl := range relayNames {
		if rl.OnFailure != "fallback" {
			continue
		}
		cur := rl.FallbackTarget
		seen := map[string]bool{name: true}
		for cur != "" {
			if seen[cur] {
				return fmt.Errorf("config: relay fallback cycle detected involving %q", cur)
			}
			seen[cur] = true
			next, ok := relayNames[cur]
			if !ok {
				return fmt.Errorf("config: relay %q fallback_target %q does not exist", name, cur)
			}
			if next.OnFailure != "fallback" {
				break
			}
			cur = next.FallbackTarget
		}
	}
	for i, peer := range c.Peers {
		for _, rt := range peer.AllowedRelayTargets {
			if rt == "*" {
				continue
			}
			if _, ok := relayNames[rt]; !ok {
				return fmt.Errorf("config: peers[%d].allowed_relay_targets references unknown relay %q", i, rt)
			}
		}
	}

	// Validate Mihomo sub-rule policy adapter when enabled.
	if c.Mihomo.Enabled {
		if c.Mihomo.UnmatchedAction != "reject" && c.Mihomo.UnmatchedAction != "direct" {
			return fmt.Errorf("config: mihomo.unmatched_action %q must be 'reject' or 'direct'", c.Mihomo.UnmatchedAction)
		}
		eng, err := c.CompileMihomoEngine()
		if err != nil {
			return fmt.Errorf("config: %w", err)
		}
		c.compiledMihomo = eng
	} else {
		c.compiledMihomo = nil
	}
	return nil
}

func (c *Config) EdgeCredential() (security.Credential, error) {
	var cred security.Credential
	cred.KeyRef = c.Identity.KeyRef
	cred.NetworkDomain = c.Identity.NetworkDomain
	cred.AllowedEgresses = slices.Clone(c.Identity.AllowedEgresses)
	if err := security.ParseHexFixed(c.Identity.EdgeID, cred.EdgeID[:]); err != nil {
		return cred, fmt.Errorf("identity.edge_id: %w", err)
	}
	if err := security.ParseHexFixed(c.Identity.GatewayID, cred.GatewayID[:]); err != nil {
		return cred, fmt.Errorf("identity.gateway_id: %w", err)
	}
	if err := security.ParseHexFixed(c.Identity.Handle, cred.Handle[:]); err != nil {
		return cred, fmt.Errorf("identity.handle: %w", err)
	}
	if err := security.ParseHexFixed(c.Identity.PSK, cred.PSK[:]); err != nil {
		return cred, fmt.Errorf("identity.psk: %w", err)
	}
	for _, s := range c.Identity.AllowedPrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return cred, fmt.Errorf("identity.allowed_prefixes %q: %w", s, err)
		}
		cred.AllowedPrefixes = append(cred.AllowedPrefixes, p)
	}
	return cred, nil
}

func (c *Config) GatewayCredentials() ([]security.Credential, error) {
	var gwID [16]byte
	if err := security.ParseHexFixed(c.Identity.GatewayID, gwID[:]); err != nil {
		return nil, fmt.Errorf("identity.gateway_id: %w", err)
	}
	out := make([]security.Credential, 0, len(c.Peers))
	for i, peer := range c.Peers {
		var cr security.Credential
		cr.KeyRef = peer.KeyRef
		cr.GatewayID = gwID
		cr.NetworkDomain = peer.NetworkDomain
		if cr.NetworkDomain == 0 {
			cr.NetworkDomain = 1
		}
		cr.AllowedEgresses = slices.Clone(peer.AllowedEgresses)
		cr.AllowedTags = slices.Clone(peer.AllowedTags)
		cr.DefaultTags = slices.Clone(peer.DefaultTags)
		cr.RequireFlowContext = peer.RequireFlowContext
		cr.AllowedRelayTargets = slices.Clone(peer.AllowedRelayTargets)
		cr.AllowRemoteMgmt = peer.AllowRemoteMgmt
		if err := security.ParseHexFixed(peer.EdgeID, cr.EdgeID[:]); err != nil {
			return nil, fmt.Errorf("peers[%d].edge_id: %w", i, err)
		}
		if err := security.ParseHexFixed(peer.Handle, cr.Handle[:]); err != nil {
			return nil, fmt.Errorf("peers[%d].handle: %w", i, err)
		}
		if err := security.ParseHexFixed(peer.PSK, cr.PSK[:]); err != nil {
			return nil, fmt.Errorf("peers[%d].psk: %w", i, err)
		}
		for _, s := range peer.AllowedPrefixes {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("peers[%d].allowed_prefixes %q: %w", i, s, err)
			}
			cr.AllowedPrefixes = append(cr.AllowedPrefixes, p)
		}
		out = append(out, cr)
	}
	return out, nil
}

// RelayCredential builds the outbound Nexora Credential for one RelayTargetConfig.
func (c *Config) RelayCredential(r RelayTargetConfig) (security.Credential, error) {
	var cred security.Credential
	cred.KeyRef = r.Identity.KeyRef
	if cred.KeyRef == "" {
		cred.KeyRef = r.Name
	}
	cred.NetworkDomain = r.Identity.NetworkDomain
	if cred.NetworkDomain == 0 {
		cred.NetworkDomain = c.Identity.NetworkDomain
	}
	cred.AllowedEgresses = slices.Clone(r.Identity.AllowedEgresses)
	if len(cred.AllowedEgresses) == 0 && r.EgressID > 0 {
		cred.AllowedEgresses = []uint32{r.EgressID}
	}
	if err := security.ParseHexFixed(r.Identity.EdgeID, cred.EdgeID[:]); err != nil {
		return cred, fmt.Errorf("identity.edge_id: %w", err)
	}
	if err := security.ParseHexFixed(r.Identity.GatewayID, cred.GatewayID[:]); err != nil {
		return cred, fmt.Errorf("identity.gateway_id: %w", err)
	}
	if err := security.ParseHexFixed(r.Identity.Handle, cred.Handle[:]); err != nil {
		return cred, fmt.Errorf("identity.handle: %w", err)
	}
	if err := security.ParseHexFixed(r.Identity.PSK, cred.PSK[:]); err != nil {
		return cred, fmt.Errorf("identity.psk: %w", err)
	}
	for _, s := range r.Identity.AllowedPrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return cred, fmt.Errorf("identity.allowed_prefixes %q: %w", s, err)
		}
		cred.AllowedPrefixes = append(cred.AllowedPrefixes, p)
	}
	return cred, nil
}

// CompileDeviceSnapshot builds an immutable versioned device.Snapshot from config.
func (c *Config) CompileDeviceSnapshot() *device.Snapshot {
	entries := make([]device.Entry, 0, len(c.Devices))
	for _, d := range c.Devices {
		e := device.Entry{
			ID:                d.ID,
			Name:              d.Name,
			MACs:              slices.Clone(d.MACs),
			Hostnames:         slices.Clone(d.Hostnames),
			Tags:              slices.Clone(d.Tags),
			RequireTagRouting: d.RequireTagRouting,
		}
		for _, ipStr := range d.IPs {
			if a, err := parseZonelessAddr(ipStr); err == nil {
				e.IPs = append(e.IPs, a)
			}
		}
		for _, pfxStr := range d.Prefixes {
			if p, err := netip.ParsePrefix(strings.TrimSpace(pfxStr)); err == nil && p.Addr().Zone() == "" {
				e.Prefixes = append(e.Prefixes, p)
			}
		}
		entries = append(entries, e)
	}
	origin := c.DeviceObserver.OriginEdgeID
	if origin == "" {
		origin = c.Identity.KeyRef
	}
	rev := c.DeviceObserver.TagRevision
	if rev == 0 {
		rev = c.Version
	}
	return device.CompileSnapshot(origin, rev, entries)
}

// CompileMihomoEngine compiles the node's Mihomo tag-to-sub-rule engine with
// strict validation against configured relay/egress targets.
func (c *Config) CompileMihomoEngine() (*mihomo.Engine, error) {
	if !c.Mihomo.Enabled {
		return nil, nil
	}
	known := make(map[string]struct{}, len(c.Relays)+len(c.Egresses))
	for _, rl := range c.Relays {
		if rl.Name != "" {
			known[rl.Name] = struct{}{}
		}
	}
	if c.Role == "edge" {
		for _, eg := range c.Egresses {
			if eg.Name != "" {
				known[eg.Name] = struct{}{}
			}
		}
	}
	return mihomo.Compile(mihomo.Spec{
		Enabled:       c.Mihomo.Enabled,
		RulesFile:     c.Mihomo.RulesFile,
		RulesYAML:     c.Mihomo.RulesYAML,
		GeoIPMMDB:     c.Mihomo.GeoIPMMDB,
		GeoIPDat:      c.Mihomo.GeoIPDat,
		GeoSiteDat:    c.Mihomo.GeoSiteDat,
		GeoIPData:     c.Mihomo.GeoIPData,
		GeoSiteData:   c.Mihomo.GeoSiteData,
		TagBindings:   c.Mihomo.TagBindings,
		RuleProviders: c.Mihomo.RuleProviders,
		Rules:         c.Mihomo.Rules,
		SubRules:      c.Mihomo.SubRules,
	}, known)
}

// TakeCompiledMihomo returns the Mihomo engine already compiled during Validate()
// (consuming the cached pointer so startup/reload compiles GeoIP/GeoSite once),
// or compiles it fresh if Validate() was not called.
func (c *Config) TakeCompiledMihomo() (*mihomo.Engine, error) {
	if !c.Mihomo.Enabled {
		c.compiledMihomo = nil
		return nil, nil
	}
	if c.compiledMihomo != nil {
		eng := c.compiledMihomo
		c.compiledMihomo = nil
		return eng, nil
	}
	return c.CompileMihomoEngine()
}

// TakeCompiledPolicy returns the PolicySnapshot already compiled during Validate()
// (consuming the cached pointer so startup/reload compiles policies once),
// or compiles it fresh if Validate() was not called.
func (c *Config) TakeCompiledPolicy() (*policy.Snapshot, error) {
	if c.compiledPolicy != nil {
		snap := c.compiledPolicy
		c.compiledPolicy = nil
		return snap, nil
	}
	return c.CompilePolicySnapshot()
}

// CompilePolicySnapshot builds an immutable policy.Snapshot for atomic swap.
func (c *Config) CompilePolicySnapshot() (*policy.Snapshot, error) {
	snap := &policy.Snapshot{
		Version:        c.Version,
		Egresses:       make(map[uint32]*policy.EgressSpec, len(c.Egresses)),
		Groups:         make(map[string]policy.EgressGroup, len(c.EgressGroups)),
		DefaultAction:  policy.Action(c.Policies.DefaultAction),
		DefaultEgress:  c.Policies.DefaultEgress,
		DefaultGroup:   c.Policies.DefaultGroup,
		DefaultFailCls: c.Policies.DefaultFailClosed,
	}
	if snap.DefaultAction == "" {
		snap.DefaultAction = policy.ActionEgress
	}
	if snap.DefaultAction == policy.ActionEgress && snap.DefaultEgress == 0 && snap.DefaultGroup == "" && len(c.Egresses) > 0 {
		snap.DefaultEgress = c.Egresses[0].ID
	}
	for _, s := range c.Policies.LocalPrefixes {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		snap.LocalPrefixes = append(snap.LocalPrefixes, p)
	}
	for _, eg := range c.Egresses {
		spec := &policy.EgressSpec{
			ID:           eg.ID,
			Name:         eg.Name,
			Epoch:        eg.Epoch,
			GatewayID:    eg.GatewayID,
			Healthy:      true,
			Cost:         eg.Cost,
			IPv6Mode:     policy.IPv6Mode(eg.IPv6Mode),
			AllowedPaths: slices.Clone(eg.AllowedPaths),
		}
		for _, s := range eg.IPv6Prefixes {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			spec.IPv6Prefixes = append(spec.IPv6Prefixes, p)
		}
		snap.Egresses[eg.ID] = spec
	}
	for _, g := range c.EgressGroups {
		snap.Groups[g.Name] = policy.EgressGroup{
			Name:      g.Name,
			Strategy:  g.Strategy,
			EgressIDs: slices.Clone(g.EgressIDs),
		}
	}
	for _, rc := range c.Policies.Rules {
		r := &policy.Rule{
			ID:              rc.ID,
			Tier:            rc.Tier,
			Priority:        rc.Priority,
			Domains:         slices.Clone(rc.Domains),
			SNIs:            slices.Clone(rc.SNIs),
			Proto:           rc.Proto,
			DstPortMin:      rc.DstPortMin,
			DstPortMax:      rc.DstPortMax,
			Action:          policy.Action(rc.Action),
			EgressID:        rc.EgressID,
			EgressGroup:     rc.EgressGroup,
			DirectWANID:     rc.DirectWANID,
			FailClosed:      rc.FailClosed,
			ReorderBudgetMs: rc.ReorderBudgetMs,
		}
		if rc.Class != "" {
			r.Class = protocol.ParseTrafficClass(rc.Class)
			r.HasClass = true
		}
		for _, s := range rc.SrcPrefixes {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			r.SrcPrefixes = append(r.SrcPrefixes, p)
		}
		for _, s := range rc.DstPrefixes {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, err
			}
			r.DstPrefixes = append(r.DstPrefixes, p)
		}
		snap.Rules = append(snap.Rules, r)
	}
	sort.SliceStable(snap.Rules, func(i, j int) bool {
		if snap.Rules[i].Tier != snap.Rules[j].Tier {
			return snap.Rules[i].Tier < snap.Rules[j].Tier
		}
		return snap.Rules[i].Priority < snap.Rules[j].Priority
	})
	return snap, nil
}

func (c *Config) RecoveryPolicy() recovery.Policy {
	return recovery.Policy{
		DefaultMaxAttempts: c.Recovery.MaxAttempts,
		DefaultDeadline:    timeMs(c.Recovery.DeadlineMs),
		AllowRealtimeDup:   c.Recovery.AllowRealtimeDup,
		MaxRepairByteRatio: c.Recovery.MaxRepairRatio,
	}
}

func (c *Config) RedactedCopy() *Config {
	cp := *c
	cp.compiledPolicy = nil
	cp.compiledMihomo = nil
	cp.Identity.AllowedEgresses = slices.Clone(c.Identity.AllowedEgresses)
	cp.Identity.AllowedPrefixes = slices.Clone(c.Identity.AllowedPrefixes)
	if cp.Identity.PSK != "" {
		cp.Identity.PSK = RedactedPlaceholder
	}
	if cp.Observability.APIToken != "" {
		cp.Observability.APIToken = RedactedPlaceholder
	}
	cp.Peers = make([]PeerAuthConfig, len(c.Peers))
	for i, p := range c.Peers {
		p.AllowedEgresses = slices.Clone(p.AllowedEgresses)
		p.AllowedPrefixes = slices.Clone(p.AllowedPrefixes)
		p.AllowedTags = slices.Clone(p.AllowedTags)
		p.DefaultTags = slices.Clone(p.DefaultTags)
		p.AllowedRelayTargets = slices.Clone(p.AllowedRelayTargets)
		if p.PSK != "" {
			p.PSK = RedactedPlaceholder
		}
		cp.Peers[i] = p
	}
	cp.Devices = make([]DeviceConfig, len(c.Devices))
	for i, d := range c.Devices {
		d.MACs = slices.Clone(d.MACs)
		d.IPs = slices.Clone(d.IPs)
		d.Prefixes = slices.Clone(d.Prefixes)
		d.Hostnames = slices.Clone(d.Hostnames)
		d.Tags = slices.Clone(d.Tags)
		cp.Devices[i] = d
	}
	cp.DeviceObserver.LeaseFiles = slices.Clone(c.DeviceObserver.LeaseFiles)
	cp.Relays = make([]RelayTargetConfig, len(c.Relays))
	for i, rl := range c.Relays {
		rl.Gateway.UDPEndpoints = slices.Clone(rl.Gateway.UDPEndpoints)
		rl.Identity.AllowedEgresses = slices.Clone(rl.Identity.AllowedEgresses)
		rl.Identity.AllowedPrefixes = slices.Clone(rl.Identity.AllowedPrefixes)
		if rl.Identity.PSK != "" {
			rl.Identity.PSK = RedactedPlaceholder
		}
		rl.WANs = slices.Clone(rl.WANs)
		cp.Relays[i] = rl
	}
	cp.Mihomo.TagBindings = slices.Clone(c.Mihomo.TagBindings)
	cp.Mihomo.Rules = slices.Clone(c.Mihomo.Rules)
	if len(c.Mihomo.SubRules) > 0 {
		cp.Mihomo.SubRules = make(map[string][]string, len(c.Mihomo.SubRules))
		for k, v := range c.Mihomo.SubRules {
			cp.Mihomo.SubRules[k] = slices.Clone(v)
		}
	}
	if len(c.Mihomo.RuleProviders) > 0 {
		cp.Mihomo.RuleProviders = make(map[string]mihomo.RuleProviderSpec, len(c.Mihomo.RuleProviders))
		for k, v := range c.Mihomo.RuleProviders {
			cp.Mihomo.RuleProviders[k] = v
		}
	}
	if len(c.Mihomo.GeoIPData) > 0 {
		cp.Mihomo.GeoIPData = make(map[string][]string, len(c.Mihomo.GeoIPData))
		for k, v := range c.Mihomo.GeoIPData {
			cp.Mihomo.GeoIPData[k] = slices.Clone(v)
		}
	}
	if len(c.Mihomo.GeoSiteData) > 0 {
		cp.Mihomo.GeoSiteData = make(map[string][]string, len(c.Mihomo.GeoSiteData))
		for k, v := range c.Mihomo.GeoSiteData {
			cp.Mihomo.GeoSiteData[k] = slices.Clone(v)
		}
	}
	cp.WANs = slices.Clone(c.WANs)
	cp.Gateways = make([]GatewayConfig, len(c.Gateways))
	for i, g := range c.Gateways {
		g.UDPEndpoints = slices.Clone(g.UDPEndpoints)
		cp.Gateways[i] = g
	}
	cp.Egresses = make([]EgressConfig, len(c.Egresses))
	for i, e := range c.Egresses {
		e.IPv6Prefixes = slices.Clone(e.IPv6Prefixes)
		e.AllowedPaths = slices.Clone(e.AllowedPaths)
		cp.Egresses[i] = e
	}
	cp.EgressGroups = make([]EgressGroupConfig, len(c.EgressGroups))
	for i, g := range c.EgressGroups {
		g.EgressIDs = slices.Clone(g.EgressIDs)
		cp.EgressGroups[i] = g
	}
	cp.Policies.LocalPrefixes = slices.Clone(c.Policies.LocalPrefixes)
	cp.Policies.Rules = make([]RuleConfig, len(c.Policies.Rules))
	for i, r := range c.Policies.Rules {
		r.SrcPrefixes = slices.Clone(r.SrcPrefixes)
		r.DstPrefixes = slices.Clone(r.DstPrefixes)
		r.Domains = slices.Clone(r.Domains)
		r.SNIs = slices.Clone(r.SNIs)
		cp.Policies.Rules[i] = r
	}
	cp.DNS.Upstreams = slices.Clone(c.DNS.Upstreams)
	cp.DNS.AllowSources = slices.Clone(c.DNS.AllowSources)
	cp.DNS.DirectUpstreams = slices.Clone(c.DNS.DirectUpstreams)
	cp.DNS.RemoteUpstreams = slices.Clone(c.DNS.RemoteUpstreams)
	cp.DNS.BootstrapUpstreams = slices.Clone(c.DNS.BootstrapUpstreams)
	if len(c.DNS.EgressUpstreams) > 0 {
		cp.DNS.EgressUpstreams = make(map[uint32][]string, len(c.DNS.EgressUpstreams))
		for k, v := range c.DNS.EgressUpstreams {
			cp.DNS.EgressUpstreams[k] = slices.Clone(v)
		}
	}
	cp.SNI.Ports = slices.Clone(c.SNI.Ports)
	return &cp
}

// Diff compares oldCfg and newCfg to identify hot-reloadable vs restarting domains (§19.2).
func Diff(oldCfg, newCfg *Config) ReloadDiff {
	diff := ReloadDiff{Valid: true}
	if oldCfg == nil {
		return diff
	}
	eq := reflect.DeepEqual
	if !eq(oldCfg.Identity, newCfg.Identity) || peersCryptoChanged(oldCfg.Peers, newCfg.Peers) {
		diff.ChangedDomains = append(diff.ChangedDomains, "identity")
		diff.RequiresSessionRestart = true
		diff.Warnings = append(diff.Warnings, "identity/credential changes require session re-authentication")
	} else if !eq(oldCfg.Peers, newCfg.Peers) {
		diff.ChangedDomains = append(diff.ChangedDomains, "peer_policy")
	}
	if !eq(oldCfg.Gateways, newCfg.Gateways) {
		diff.ChangedDomains = append(diff.ChangedDomains, "gateways")
		diff.RequiresSessionRestart = true
		diff.Warnings = append(diff.Warnings, "gateway endpoint changes require session reconnection")
	}
	if !eq(oldCfg.WANs, newCfg.WANs) {
		diff.ChangedDomains = append(diff.ChangedDomains, "wans")
		if wanStructureChanged(oldCfg.WANs, newCfg.WANs) {
			diff.RequiresDaemonRestart = true
			diff.Warnings = append(diff.Warnings, "WAN interface/mark/route_table/gateway changes require daemon restart")
		}
	}
	if !eq(oldCfg.Egresses, newCfg.Egresses) || !eq(oldCfg.EgressGroups, newCfg.EgressGroups) {
		diff.ChangedDomains = append(diff.ChangedDomains, "egresses")
		if egressStructureChanged(oldCfg.Egresses, newCfg.Egresses) {
			diff.RequiresDaemonRestart = true
			diff.Warnings = append(diff.Warnings, "egress TUN/IPv6/gateway structural changes require daemon restart")
		}
	}
	if !eq(oldCfg.Policies, newCfg.Policies) {
		diff.ChangedDomains = append(diff.ChangedDomains, "policies")
	}
	if !eq(oldCfg.Devices, newCfg.Devices) || !eq(oldCfg.DeviceObserver, newCfg.DeviceObserver) {
		diff.ChangedDomains = append(diff.ChangedDomains, "devices")
	}
	if !eq(oldCfg.Mihomo, newCfg.Mihomo) {
		diff.ChangedDomains = append(diff.ChangedDomains, "mihomo")
	}
	if !eq(oldCfg.Relays, newCfg.Relays) {
		diff.ChangedDomains = append(diff.ChangedDomains, "relays")
		if relayStructureChanged(oldCfg.Relays, newCfg.Relays) {
			diff.RequiresSessionRestart = true
			diff.Warnings = append(diff.Warnings, "relay endpoint or credential changes will reconnect outbound relay sessions")
		}
	}
	if !eq(oldCfg.DNS, newCfg.DNS) {
		diff.ChangedDomains = append(diff.ChangedDomains, "dns")
	}
	if !eq(oldCfg.SNI, newCfg.SNI) {
		diff.ChangedDomains = append(diff.ChangedDomains, "sni")
		if oldCfg.SNI.Enabled != newCfg.SNI.Enabled || oldCfg.SNI.Mode != newCfg.SNI.Mode || oldCfg.SNI.ListenAddr != newCfg.SNI.ListenAddr {
			diff.RequiresDaemonRestart = true
			diff.Warnings = append(diff.Warnings, "sni enabled/mode/listen_addr change requires daemon restart")
		}
	}
	if !eq(oldCfg.Scheduler, newCfg.Scheduler) {
		diff.ChangedDomains = append(diff.ChangedDomains, "scheduler")
	}
	if !eq(oldCfg.Recovery, newCfg.Recovery) {
		diff.ChangedDomains = append(diff.ChangedDomains, "recovery")
	}
	if !eq(oldCfg.Limits, newCfg.Limits) {
		diff.ChangedDomains = append(diff.ChangedDomains, "limits")
		diff.RequiresDaemonRestart = true
		diff.Warnings = append(diff.Warnings, "limits changes require daemon restart to take full effect")
	}
	if !eq(oldCfg.Platform, newCfg.Platform) {
		diff.ChangedDomains = append(diff.ChangedDomains, "platform")
		diff.RequiresDaemonRestart = true
		diff.Warnings = append(diff.Warnings, "platform/TUN/nftables changes require daemon restart")
	}
	if !eq(oldCfg.Observability, newCfg.Observability) {
		diff.ChangedDomains = append(diff.ChangedDomains, "observability")
		if oldCfg.Observability.ListenAddr != newCfg.Observability.ListenAddr {
			diff.RequiresDaemonRestart = true
			diff.Warnings = append(diff.Warnings, "listen_addr change requires daemon restart")
		}
	}
	if !eq(oldCfg.GatewayBudget, newCfg.GatewayBudget) {
		diff.ChangedDomains = append(diff.ChangedDomains, "gateway_budget")
	}
	if strings.TrimSpace(oldCfg.Role) != strings.TrimSpace(newCfg.Role) {
		diff.Valid = false
		diff.Warnings = append(diff.Warnings, "cannot change node role during hot reload")
	}
	return diff
}

func wanStructureChanged(a, b []WANConfig) bool {
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].Interface != b[i].Interface || a[i].LocalAddr != b[i].LocalAddr ||
			a[i].GatewayVia != b[i].GatewayVia || a[i].GatewayViaV6 != b[i].GatewayViaV6 ||
			a[i].Mark != b[i].Mark || a[i].RouteTable != b[i].RouteTable || a[i].Enabled != b[i].Enabled {
			return true
		}
	}
	return false
}

func egressStructureChanged(a, b []EgressConfig) bool {
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].GatewayID != b[i].GatewayID || a[i].TUNName != b[i].TUNName ||
			a[i].TUNMTU != b[i].TUNMTU || a[i].TUNAddrV4 != b[i].TUNAddrV4 || a[i].TUNAddrV6 != b[i].TUNAddrV6 ||
			a[i].SNATInterface != b[i].SNATInterface || a[i].IPv6Mode != b[i].IPv6Mode ||
			!slices.Equal(a[i].IPv6Prefixes, b[i].IPv6Prefixes) {
			return true
		}
	}
	return false
}

func peersCryptoChanged(a, b []PeerAuthConfig) bool {
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		if a[i].KeyRef != b[i].KeyRef || a[i].EdgeID != b[i].EdgeID || a[i].Handle != b[i].Handle ||
			a[i].PSK != b[i].PSK || a[i].NetworkDomain != b[i].NetworkDomain ||
			!slices.Equal(a[i].AllowedEgresses, b[i].AllowedEgresses) ||
			!slices.Equal(a[i].AllowedPrefixes, b[i].AllowedPrefixes) {
			return true
		}
	}
	return false
}

func relayStructureChanged(a, b []RelayTargetConfig) bool {
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Enabled != b[i].Enabled ||
			a[i].EgressID != b[i].EgressID || a[i].EgressEpoch != b[i].EgressEpoch ||
			a[i].Gateway.BootstrapAddr != b[i].Gateway.BootstrapAddr ||
			!slices.Equal(a[i].Gateway.UDPEndpoints, b[i].Gateway.UDPEndpoints) ||
			a[i].Identity.EdgeID != b[i].Identity.EdgeID ||
			a[i].Identity.GatewayID != b[i].Identity.GatewayID ||
			a[i].Identity.Handle != b[i].Identity.Handle ||
			a[i].Identity.PSK != b[i].Identity.PSK {
			return true
		}
	}
	return false
}
