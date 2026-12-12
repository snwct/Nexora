# Nexora

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Linux](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20arm%20%7C%20mips%20%7C%20riscv64-FCC624?style=flat-square&logo=linux&logoColor=black)](.github/workflows/release.yml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-24.10+-00B5E2?style=flat-square&logo=openwrt&logoColor=white)](openwrt/)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue?style=flat-square)](LICENSE)

English | [简体中文](README.zh-CN.md)

Layer-3 multi-WAN aggregation and policy routing for OpenWrt and Linux.

Nexora bonds 2–8 physical WAN links over an encrypted multipath tunnel. LAN clients keep using standard IPv4/IPv6 with no client software; `nexora-edge` captures matched traffic via TUN and schedules packets across multiple WANs toward `nexora-gateway`, while `nexora-gateway` schedules return traffic independently back over available WANs.

## Features

- Packet-level multi-WAN bonding (2–8 WANs) in both uplink and downlink directions, supporting single-TCP throughput aggregation and failover without breaking active connections.
- Separate egress selection and path scheduling: each flow binds to a local direct WAN or a fixed Gateway egress via a 7-tier policy engine, while packets stripe across WAN paths underneath.
- Device-tag routing with Mihomo rules: identify LAN devices by MAC/IP/DHCP (`origin_edge_id + device_id`), map tags to Mihomo YAML `rules` / `sub-rules` / `rule-providers` / `GEOSITE` / `GEOIP`, and relay flows to a next-hop Gateway with original device context preserved.
- Manage both Edge and remote Gateways from Edge: once connected, configure local settings, remote Gateway rules, DNS, peers, and downstream relay nodes through Edge Web UI, OpenWrt LuCI, or `nexoractl` over in-tunnel encrypted RPC, without exposing management ports on servers.
- Decoupled L3 transport: 1-RTT PSK + ephemeral X25519 bootstrap, AEAD framing with 4096-bit anti-replay window, proactive `KEY_UPDATE`, TCP fallback, per-path NewReno + LIA congestion control, per-flow bounded reordering, finite ARQ, and DPLPMTUD.
- Built-in plain UDP/TCP DNS forwarders on both Edge (split-horizon, ambiguity-safe domain hints, AAAA filtering, `nftables` dynamic sets) and Gateway (peer/TUN source ACL + `input_dns` guard), plus TLS/QUIC SNI routing and IPv6 (`disabled` / `routed_prefix` / `nat66`).
- Single static Go binary (`CGO_ENABLED=0`), embedded offline Web UI, `nexoractl` CLI, OpenWrt `procd`/`netifd` package, and `luci-app-nexora`.

## Use Cases

- Bonding multiple broadband or 5G/LTE links at home or branch offices for higher single-connection bandwidth and seamless failover.
- Keeping fixed exit IPs per device, subnet, domain, or SNI while aggregating all WAN links underneath.
- Per-device split routing across multi-hop nodes (for example, default devices exit from the main server, tagged devices route domestic traffic via the main server and other traffic via a next-hop exit).
- Operating remote Gateways and relays from an OpenWrt router's LuCI interface without opening public admin endpoints.

## Architecture

```mermaid
flowchart LR
    LAN["LAN Devices (IPv4 / IPv6)"] --> EDGE["nexora-edge\nTUN + Device Dir + Policy + DRR/EAT"]
    EDGE -. "Local Direct" .-> ISP["Local WAN"]
    EDGE --> W1["WAN 1"]
    EDGE --> W2["WAN 2"]
    W1 --> GW["Main nexora-gateway\nReorder + Tag -> Mihomo Rules"]
    W2 --> GW
    GW -- "DIRECT" --> OUT1["Main Server Exit"]
    GW -- "Next-Hop Relay" --> HK["Next-Hop nexora-gateway"]
    HK --> OUT2["Next-Hop Exit"]
```

## Components

| Binary / Package | Purpose |
| --- | --- |
| `nexora-edge` | Edge router / client daemon with TUN capture, multipath scheduler, device directory, split DNS, SNI router, Web UI, and remote Gateway proxy. |
| `nexora-gateway` | Server and relay daemon with multipath reassembly/reorder, Mihomo rule engine, next-hop relays, tunnel DNS, and in-tunnel management RPC. |
| `nexoractl` | CLI for credential generation, `netplan` preview, local inspection, and remote Gateway management (`gateways`, `gw-config`, `gw-apply`, `gw-flows`). |
| `luci-app-nexora` | OpenWrt LuCI plugin covering Edge settings, rules, devices, diagnostics, and remote Gateway configuration. |

## Quick Start

### Build

Requires Go 1.26+:

```sh
make vet
make test-race
make build
```

By default binaries are written to `../tmp/build/Nexora/`. Override with `OUT_DIR=./bin`.

### Configure and Run

1. Generate peer credentials:

```sh
nexoractl keygen -ref edge-home -domain 1 -prefixes 192.168.1.0/24
```

2. Validate configs and preview the Linux `nftables` / `iproute2` plan without modifying the host:

```sh
nexora-gateway -dry-run -config deploy/examples/gateway.json
nexora-edge    -dry-run -config deploy/examples/edge.json
nexora-edge    -print-netplan -config deploy/examples/edge.json
```

3. Start Gateway and Edge:

```sh
nexora-gateway -config /etc/nexora/gateway.json
nexora-edge    -config /etc/nexora/edge.json
```

4. Manage local and remote nodes from Edge:
   - Web UI: `http://127.0.0.1:9480`
   - OpenWrt LuCI: **Services → Nexora** (install `nexora` and `luci-app-nexora`)
   - CLI: `nexoractl status`, `nexoractl gateways`, `nexoractl gw-status -gw gw-main`

## Platforms

- **Linux static binaries**: `amd64`, `arm64`, `armv7`, `386`, `mipsle` (softfloat), `mips` (softfloat), `riscv64`
- **OpenWrt 24.10+ IPK**: `x86_64`, `aarch64_generic`, `aarch64_cortex-a53`, `mipsel_24kc`

## Documentation

- Protocol specification: [docs/PROTOCOL.md](docs/PROTOCOL.md)
- Single-hop examples: [deploy/examples/edge.json](deploy/examples/edge.json), [deploy/examples/gateway.json](deploy/examples/gateway.json)
- Multi-hop + Mihomo examples: [multihop-edge.json](deploy/examples/multihop-edge.json), [multihop-main-gateway.json](deploy/examples/multihop-main-gateway.json), [multihop-hk-gateway.json](deploy/examples/multihop-hk-gateway.json), [mihomo-rules.yaml](deploy/examples/mihomo-rules.yaml)
- Systemd units: [deploy/systemd/](deploy/systemd/)
- OpenWrt packaging: [openwrt/package/nexora](openwrt/package/nexora), [openwrt/luci-app-nexora](openwrt/luci-app-nexora)

## License

Licensed under **GPL-3.0-or-later** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

Sub-rule configuration syntax follows [Mihomo](https://github.com/MetaCubeX/mihomo) YAML conventions.
