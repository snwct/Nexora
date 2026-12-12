# Nexora

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Linux](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64%20%7C%20arm%20%7C%20mips%20%7C%20riscv64-FCC624?style=flat-square&logo=linux&logoColor=black)](.github/workflows/release.yml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-24.10+-00B5E2?style=flat-square&logo=openwrt&logoColor=white)](openwrt/)
[![License](https://img.shields.io/badge/License-GPL--3.0--or--later-blue?style=flat-square)](LICENSE)

[English](README.md) | 简体中文

面向 OpenWrt 与 Linux 的三层多 WAN 聚合与策略路由工具。

Nexora 在 L3 通过加密多路径隧道聚合 2–8 条物理 WAN 线路。局域网设备保持原生 IPv4/IPv6 上网、无需安装客户端；`nexora-edge` 通过 TUN 接管命中规则的流量并将数据包调度至多条 WAN 发往 `nexora-gateway`，下载方向由 `nexora-gateway` 独立执行多路径回传。

## 主要功能

- 上下行包粒度多 WAN 聚合（2–8 条 WAN），支持单条 TCP 连接提速以及单线故障时的无缝切换。
- 出口绑定与路径调度分离：新连接通过 7 级规则表固定绑定到本地直连或单一 Gateway 出口，底层数据包在同一出口内跨多条 WAN 动态调度。
- 设备标签与 Mihomo 规则分流：Edge 侧通过 MAC/IP/DHCP 识别设备（`origin_edge_id + device_id`）并附加标签，按标签选择原生 Mihomo YAML `rules` / `sub-rules` / `rule-providers` / `GEOSITE` / `GEOIP`，支持由同一服务端中继转发至下一跳 Gateway 并保留原始设备上下文。
- 从 Edge 侧统一管理全部节点：隧道连通后，可通过 Edge Web 界面、OpenWrt LuCI 或 `nexoractl` 经隧道内加密 RPC 直接配置本机及远程服务端（含下游中继节点的 Mihomo 规则、DNS、Peer 权限与活跃流），服务端无需开放额外公网管理端口。
- 解耦式 L3 协议：1-RTT PSK + 临时 X25519 引导认证，AEAD 封装与每路径 4096 位反重放窗口，主动 `KEY_UPDATE` 轮换，自动 TCP 回退，每路径 NewReno + LIA 拥塞控制，按流有界重排，有限次 ARQ 与 DPLPMTUD。
- 双端内置明文 UDP/TCP DNS 转发器（Edge 侧分流、无歧义域名关联、AAAA 过滤、`nftables` 动态集；Gateway 侧 Peer/TUN 来源 ACL 与 `input_dns` 防护），支持 TLS/QUIC SNI 路由及 `disabled` / `routed_prefix` / `nat66` IPv6 模式。
- 零 CGO 单文件静态编译，内嵌离线 Web 控制台、`nexoractl` 命令行工具、OpenWrt `procd`/`netifd` 软件包与 `luci-app-nexora` 插件。

## 适用场景

- 家庭或分支机构叠加多条宽带 / 5G 线路，提升单流带宽并避免单线断网导致 SSH、通话或长连接中断。
- 按设备、网段、域名或 SNI 固定出口 IP，同时底层保留多 WAN 聚合。
- 多跳分流场景，例如普通设备从主服务端直出，指定标签设备国内流量走主服务端直出、其他流量经香港节点中继出网。
- 在路由器 LuCI 页面直接调整远程服务端路由规则与配置，无需公网暴露服务端管理口。

## 架构

```mermaid
flowchart LR
    LAN["局域网设备 (IPv4 / IPv6)"] --> EDGE["nexora-edge\nTUN + 设备目录 + 策略 + DRR/EAT"]
    EDGE -. "本地直出" .-> ISP["本地宽带"]
    EDGE --> W1["WAN 1"]
    EDGE --> W2["WAN 2"]
    W1 --> GW["主服务端 nexora-gateway\n重排 + Tag -> Mihomo 规则"]
    W2 --> GW
    GW -- "DIRECT" --> OUT1["主服务端出口"]
    GW -- "下一跳中继" --> HK["下一跳 nexora-gateway"]
    HK --> OUT2["下一跳出口"]
```

## 组件说明

| 程序 / 软件包 | 说明 |
| --- | --- |
| `nexora-edge` | 边缘路由 / 客户端守护进程，负责 TUN 接管、多 WAN 调度、设备识别、分流 DNS、SNI 路由、内嵌 Web 界面及远程服务端代理。 |
| `nexora-gateway` | 聚合服务端与多跳中继守护进程，负责多路径重组重排、Mihomo 规则匹配、下一跳中继、隧道 DNS 与隧道内管理 RPC。 |
| `nexoractl` | 运维命令行工具，支持 `keygen`、`netplan` 预览、状态查询以及远程服务端管理（`gateways`、`gw-config`、`gw-apply`、`gw-flows`）。 |
| `luci-app-nexora` | OpenWrt LuCI 插件，支持本机设置、规则与设备、诊断以及远程服务端配置。 |

## 快速开始

### 编译

需要 Go 1.26+：

```sh
make vet
make test-race
make build
```

默认输出至 `../tmp/build/Nexora/`，可通过 `OUT_DIR=./bin` 指定输出路径。

### 配置与运行

1. 生成通信凭据：

```sh
nexoractl keygen -ref edge-home -domain 1 -prefixes 192.168.1.0/24
```

2. 校验配置并预览即将生成的 Linux `nftables` / `iproute2` 规则（不会改动系统网络）：

```sh
nexora-gateway -dry-run -config deploy/examples/gateway.json
nexora-edge    -dry-run -config deploy/examples/edge.json
nexora-edge    -print-netplan -config deploy/examples/edge.json
```

3. 启动服务端与客户端：

```sh
nexora-gateway -config /etc/nexora/gateway.json
nexora-edge    -config /etc/nexora/edge.json
```

4. 从 Edge 侧查看状态与管理远程节点：
   - Web 控制台：`http://127.0.0.1:9480`
   - OpenWrt LuCI：**服务 → Nexora**（安装 `nexora` 与 `luci-app-nexora`）
   - CLI：`nexoractl status`、`nexoractl gateways`、`nexoractl gw-status -gw gw-main`

## 支持平台

- **Linux 静态二进制**：`amd64`、`arm64`、`armv7`、`386`、`mipsle`（softfloat）、`mips`（softfloat）、`riscv64`
- **OpenWrt 24.10+ IPK**：`x86_64`、`aarch64_generic`、`aarch64_cortex-a53`、`mipsel_24kc`

## 相关文档

- 协议规范：[docs/PROTOCOL.md](docs/PROTOCOL.md)
- 单跳配置示例：[deploy/examples/edge.json](deploy/examples/edge.json)、[deploy/examples/gateway.json](deploy/examples/gateway.json)
- 多跳 + Mihomo 示例：[multihop-edge.json](deploy/examples/multihop-edge.json)、[multihop-main-gateway.json](deploy/examples/multihop-main-gateway.json)、[multihop-hk-gateway.json](deploy/examples/multihop-hk-gateway.json)、[mihomo-rules.yaml](deploy/examples/mihomo-rules.yaml)
- systemd 服务单元：[deploy/systemd/](deploy/systemd/)
- OpenWrt 打包目录：[openwrt/package/nexora](openwrt/package/nexora)、[openwrt/luci-app-nexora](openwrt/luci-app-nexora)

## 许可证

遵循 **GPL-3.0-or-later**（见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)）。

策略子规则语法兼容 [Mihomo](https://github.com/MetaCubeX/mihomo) YAML 规则规范。
