# Nexora Protocol v1 Wire Specification

**Protocol Identifier:** `nexora/1` (`ProtocolVersion = 0x0100`)  
**Status:** v1.0 Baseline  
**License:** GPL-3.0-or-later

---

## 1. Scope and Layering

Nexora is a Layer-3 multi-egress, multi-path IP tunneling protocol operating between an **Edge** node (LAN router / host) and one or more **Gateway** nodes (remote exit hosts).

- **Payload unit:** Complete IPv4 or IPv6 packets read from and written to TUN devices.
- **Primary carrier:** Native UDP datagrams, one or more independent `Path` instances per `Session`.
- **Bootstrap carrier:** Short-lived authenticated TCP connection used to establish a `Session` root secret, negotiate capabilities, and issue path-join authorization. Once established, the `Session` is independent of the bootstrap TCP socket.
- **Degraded carrier:** Explicit TCP fallback (`carrier=tcp_degraded`), used only when policy allows and all native UDP paths fail. Data-layer ARQ is disabled on this carrier.

```mermaid
flowchart LR
    subgraph Edge
        TUN_E["Egress TUN (IPv4/IPv6)"]
        POL["Policy + RouteBinding"]
        SCH["DRR Fair Queue + EAT Scheduler"]
        SES_E["Session + Path Manager"]
    end
    subgraph Network
        W1["WAN 1 (UDP Path 1)"]
        W2["WAN 2 (UDP Path 2)"]
        WT["TCP Bootstrap / Degraded"]
    end
    subgraph Gateway
        SES_G["Session + Path Manager"]
        REO["Reassembly + Per-Flow Reorder"]
        TUN_G["Egress TUN + Linux NAT/Routing"]
    end
    TUN_E --> POL --> SCH --> SES_E
    SES_E <--> W1 <--> SES_G
    SES_E <--> W2 <--> SES_G
    SES_E <-.-> WT <-.-> SES_G
    SES_G --> REO --> TUN_G
```

---

## 2. Identifiers and Scopes

All multi-byte integers are encoded in **big-endian** network byte order unless marked as QUIC-style variable-length integers (varint: 2-bit length prefix `00`=1B, `01`=2B, `10`=4B, `11`=8B; max value `2^62 - 1`).

| Identifier | Type | Scope & Invariants |
| --- | --- | --- |
| `ProtocolVersion` | `uint16` | `0x0100` for Nexora v1.0. Rejects unknown major versions. |
| `SessionID` | `[16]byte` | Random 128-bit session identifier bound into all key derivations. |
| `SessionEpoch` | `uint32` | Strictly monotonic per `(EdgeID, GatewayID, NetworkDomain)`. Starts at `1`. |
| `NetworkDomain` | `uint32` | Source-prefix and routing isolation domain ID (`0` reserved). |
| `EgressID` | `uint32` | Stable exit domain owned by a Gateway or local WAN. |
| `EgressEpoch` | `uint32` | Incremented when an Egress changes public exit identity or NAT domain. |
| `PathID` | `uint32` | Unique path identifier within a `SessionEpoch` (`0` invalid for UDP data). |
| `PathEpoch` | `uint32` | Monotonic transport incarnation for a `PathID` (incremented on rebind/rebuild). |
| `Direction` | `uint8` | `0x00` = Edge → Gateway (uplink), `0x01` = Gateway → Edge (downlink). |
| `KeyEpoch` | `uint32` | Symmetric traffic key generation within a `SessionEpoch`. Starts at `0`. |
| `PacketNumber` | `uint64` | Strictly monotonic per `(PathID, PathEpoch, Direction)`. Never resets on `KeyEpoch` update; starts at `1`. |
| `FlowID` | `uint64` | Unique within `SessionEpoch`. Odd IDs allocated by Edge, even IDs allocated by Gateway (`0` invalid). Not reused within an epoch. |
| `FlowPacketNumber` | `uint64` | Strictly monotonic logical IP packet sequence per `(FlowID, Direction)`. Preserved across cross-path retransmission. |
| `ControlMessageID` | `uint64` | Strictly monotonic per `(SessionEpoch, Direction)`. Used for idempotent reliable control delivery. |

**Separation invariant:** `PacketNumber` identifies a physical transmission on one path and forms the AEAD nonce. `FlowPacketNumber` identifies a logical inner IP packet and governs deduplication and bounded per-flow reordering. Retransmitting a logical packet over another path keeps `(FlowID, FlowPacketNumber)` identical while assigning a fresh `PacketNumber` under the target path's key.

---

## 3. Cryptographic Primitives and Key Hierarchy

Nexora v1 fixes a single cipher suite (`CipherSuite = 0x01`):

- **KDF / Hash:** BLAKE3 (`blake3.DeriveKey(context, material)` -> 32 bytes; `blake3.Sum256`).
- **Key exchange:** Ephemeral X25519 (`crypto/ecdh`).
- **AEAD:** AES-128-GCM (16-byte key = first 16 bytes of 32-byte derived secret; 12-byte nonce; 16-byte tag).
- **Pre-shared authentication:** 16-byte `PSK`, 8-byte `Handle`, 16-byte `EdgeID`, 16-byte `GatewayID`.

Every derivation uses a Nexora-specific context string for strict domain separation:

| Context String | Input Material | Output |
| --- | --- | --- |
| `"Nexora v1 peer tag"` | `PSK(16) \|\| Handle(8) \|\| ClientSalt(16)` | 8-byte stealth `PeerTag` |
| `"Nexora v1 client hello key"` | `HelloMaterial` | AES-128-GCM key for `ClientHello` |
| `"Nexora v1 server hello key"` | `HelloMaterial \|\| ServerSalt(16) \|\| BLAKE3(ClientHello)` | AES-128-GCM key for `ServerHello` |
| `"Nexora v1 session root"` | `HelloMaterial \|\| SessionID(16) \|\| SessionEpoch(4) \|\| X25519Shared(32) \|\| ServerSalt(16) \|\| BLAKE3(Transcript)` | 32-byte `SessionRoot` |
| `"Nexora v1 tcp record length"` | `SessionRoot \|\| Direction(1) \|\| KeyEpoch(4) \|\| Salt(16)` | TCP record length AEAD key |
| `"Nexora v1 tcp record payload"` | `SessionRoot \|\| Direction(1) \|\| KeyEpoch(4) \|\| Salt(16)` | TCP record payload AEAD key |
| `"Nexora v1 path key"` | `KeyEpochSecret \|\| SessionID(16) \|\| SessionEpoch(4) \|\| PathID(4) \|\| PathEpoch(4) \|\| Direction(1) \|\| KeyEpoch(4)` | AES-128-GCM key for UDP datagrams (`KeyEpochSecret` equals `SessionRoot` at epoch 0) |
| `"Nexora v1 path token"` | `SessionRoot \|\| SessionID(16) \|\| SessionEpoch(4) \|\| PathID(4) \|\| PathEpoch(4)` | 16-byte `PathJoinToken` |
| `"Nexora v1 key epoch next"` | `KeyEpochSecret(prev) \|\| KeyEpoch(4) \|\| Salt(16)` | Next `KeyEpochSecret` |

Where `HelloMaterial = PSK(16) || EdgeID(16) || GatewayID(16) || Handle(8) || ClientSalt(16) || ProtocolVersion(2)`.

### 3.1 Nonce Construction and Usage Limits

For UDP datagrams on `(PathID, PathEpoch, Direction, KeyEpoch)`:
- Nonce (12 bytes): `KeyEpoch(4 bytes big-endian) || PacketNumber(8 bytes big-endian)`.
- Because `PacketNumber` is strictly monotonic per `(PathID, PathEpoch, Direction)` and never resets on `KeyEpoch` change, `(Key, Nonce)` is guaranteed unique even across overlapping key epochs.
- Per-key hard limits before forced key rotation or send halt:
  - `MaxKeyPackets = 1 << 24` (16,777,216 packets)
  - `MaxKeyBytes   = 1 << 34` (16 GiB)
  - `MaxKeyAge     = 30 minutes`
- Key rotation overlap window: receiver accepts both `KeyEpoch` and `KeyEpoch - 1` for up to `30s` (or until `KEY_CONFIRM` retires the old epoch). Exceeding hard limits without completing `KEY_UPDATE` stops transmission on that key.

### 3.2 Anti-Replay Window

- Maintained independently per `(PathID, PathEpoch, Direction)` — never shared across paths.
- Sliding bitmap width: `4096` packets (`[64]uint64` ring).
- Packets with `PacketNumber == 0`, duplicate bit set, or `PacketNumber + 4096 <= HighestSeen` are dropped prior to decrypting/updating state.
- Authenticated frames with invalid inner framing still mark `PacketNumber` as seen to prevent replay of malformed packets.

---

## 4. Bootstrap Handshake (TCP)

v1 uses a 1-RTT authenticated TCP bootstrap with no 0-RTT application data (preventing replayable early data).

```mermaid
sequenceDiagram
    participant E as Edge
    participant G as Gateway
    Note over E,G: TCP connection on any reachable WAN
    E->>G: ClientHello (136 B): Salt(16) + PeerTag(8) + AEAD(Ver, Ts, EdgeBootGen, SessionID, SessionEpoch, Domain, Caps, X25519Pub)
    Note over G: Constant-time PeerTag lookup.<br/>On mismatch: silent bounded drain & close.
    G->>E: ServerHello (128 B): ServerSalt(16) + AEAD(Ver, Status, Ts, GwBootGen, NegotiatedCaps, X25519Pub)
    Note over E,G: Derive SessionRoot + TCP record keys (PFS via X25519)
    G->>E: Encrypted Record: SESSION_PARAMETERS (authorized egresses, source prefixes, limits, UDP endpoints)
    E->>G: Encrypted Record: CONTROL_ACK (confirming SESSION_PARAMETERS ControlMsgID)
    Note over E,G: Session enters ACTIVE. Bootstrap TCP may close without affecting UDP paths.
```

### 4.1 Wire Layout

- **`ClientHello` (136 bytes total):**
  - `0..16`: `ClientSalt` (16B random)
  - `16..24`: `PeerTag` (8B stealth tag)
  - `24..120`: AES-128-GCM ciphertext of 96B plaintext (AAD = bytes `0..24`, Nonce = 12 zero bytes):
    - `0..2`: `ProtocolVersion` (`0x0100`)
    - `2`: `CipherSuite` (`0x01`)
    - `3`: `Flags` (`0x00` for v1; non-zero unknown critical flags rejected)
    - `4..12`: `UnixTimestamp` (`int64`, accepted within `±30s`)
    - `12..28`: `SessionID` (16B)
    - `28..32`: `SessionEpoch` (`uint32`)
    - `32..36`: `NetworkDomain` (`uint32`)
    - `36..44`: `RequiredCaps` (`uint64` bitmask)
    - `44..52`: `OptionalCaps` (`uint64` bitmask)
    - `52..60`: `EdgeBootEpoch` (`uint64`)
    - `60..64`: Reserved (`0`)
    - `64..96`: `ClientX25519Pub` (32B)
  - `120..136`: GCM Tag (16B)

- **`ServerHello` (128 bytes total):**
  - `0..16`: `ServerSalt` (16B random)
  - `16..112`: AES-128-GCM ciphertext of 96B plaintext (AAD = `ClientHello || ServerSalt`, Nonce = 12 zero bytes):
    - `0..2`: `ProtocolVersion` (`0x0100`)
    - `2`: `Status` (`0x00`=Accept, `0x01`=VersionMismatch, `0x02`=UnsupportedCap, `0x03`=Unauthorized, `0x04`=SessionLimit)
    - `3`: `Flags` (`0x00`)
    - `4..12`: `UnixTimestamp` (`int64`)
    - `12..28`: Echoed `SessionID` (16B)
    - `28..32`: Echoed `SessionEpoch` (`uint32`)
    - `32..40`: `NegotiatedCaps` (`uint64`)
    - `40..48`: `GatewayBootEpoch` (`uint64`)
    - `48..64`: Reserved (`0`)
    - `64..96`: `ServerX25519Pub` (32B)
  - `112..128`: GCM Tag (16B)

**Capability negotiation rule:** Every bit set in peer's `RequiredCaps` MUST be supported by the receiver; otherwise handshake fails with `UnsupportedCap`. Unknown bits in `OptionalCaps` are cleared in `NegotiatedCaps` and ignored.

---

## 5. UDP Datagram Outer Header and Frame Format

Every native UDP packet has a **36-byte authenticated cleartext outer header** followed by encrypted frame payload and a 16-byte GCM authentication tag (total fixed AEAD overhead = **52 bytes**).

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Version (2B)         |  Flags (1B)   | Direction(1B) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          SessionTag                           |
|                         (bytes 0..7)                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       SessionEpoch (4B)                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          PathID (4B)                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         PathEpoch (4B)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          KeyEpoch (4B)                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       PacketNumber (8B)                       |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Encrypted Frames (1..N frames)                |
|                             ...                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      AES-128-GCM Tag (16B)                    |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Field byte offsets:

| Offset | Length | Field | Notes |
| --- | --- | --- | --- |
| `0` | 2 | `ProtocolVersion` | `0x0100` |
| `2` | 1 | `Flags` | Bit 0: `ACK_ELICITING`; Bit 1: `CONTROL_PRIORITY`; Bit 2: `PROBE`; Bits 3..7: `0` |
| `3` | 1 | `Direction` | `0x00` uplink, `0x01` downlink |
| `4` | 8 | `SessionTag` | First 8 bytes of `SessionID` (routing lookup key; full 16B bound into AEAD key) |
| `12` | 4 | `SessionEpoch` | Active session epoch |
| `16` | 4 | `PathID` | Path identifier |
| `20` | 4 | `PathEpoch` | Path transport incarnation |
| `24` | 4 | `KeyEpoch` | Symmetric key epoch |
| `28` | 8 | `PacketNumber` | Per-path, per-direction monotonic sequence (`>= 1`) |
| `36` | `L` | `Ciphertext` | AES-128-GCM ciphertext of concatenated frames (AAD = bytes `0..36`) |
| `36+L` | 16 | `AuthTag` | AES-128-GCM 16-byte tag |

**Exact UDP wire overhead:** `36 (header) + 16 (GCM tag) = 52 bytes` (excluding outer IPv4 20B / IPv6 40B + UDP 8B headers).
- Over standard 1500B IPv4 Ethernet: `1500 - 20 - 8 - 52 = 1420 bytes` available for encrypted frames.
- Over 1280B minimum IPv6 path: `1280 - 40 - 8 - 52 = 1180 bytes` available; inner 1280B IPv6 packets use bounded encapsulation fragmentation (2 fragments) so IPv6 link MTU 1280 is always satisfied without violating RFC 8200.

### 5.1 Inner Frame Format

Multiple frames may be coalesced inside a single encrypted payload. Each frame uses a 4-byte framing prefix:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| FrameType(1B) | FrameFlags(1B)|         BodyLength (2B)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Frame Body (BodyLength B)                  |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- Unknown frame types with `FrameType < 0x80` (critical range) cause datagram rejection.
- Unknown frame types with `FrameType >= 0x80` (optional extension range) are skipped using `BodyLength`.
- Coalescing rules:
  - `FLOW_OPEN` and the first `IP_DATA` / `IP_FRAGMENT` MAY be coalesced in the same datagram (zero extra RTT per flow).
  - Real-time frames (`CLASS_REALTIME`) MUST NOT be delayed waiting to coalesce with `BULK` frames.
  - Coalescing wait delay is bounded to `<= 250µs` (or flushed immediately on scheduler batch boundary).

### 5.2 Frame Type Registry

| Code | Name | Family | Delivery | Body Summary |
| --- | --- | --- | --- | --- |
| `0x01` | `SESSION_OPEN` | Session | Reliable, idempotent | `ControlMsgID(8)`, `SessionEpoch(4)`, `EdgeBootEpoch(8)`, `Capabilities(8)` |
| `0x02` | `SESSION_PARAMETERS` | Session | Reliable, idempotent | `ControlMsgID(8)`, `ConfigVersion(4)`, `MaxFlows(4)`, `MaxPaths(2)`, `IdleTimeoutSec(2)`, `EgressList` |
| `0x03` | `SESSION_CLOSE` | Session | Reliable, idempotent | `ControlMsgID(8)`, `ErrorCode(2)`, `ReasonLen(2)`, `Reason` |
| `0x04` | `CONTROL_ACK` | Session | Best-effort (Piggybacked) | `Count(2)`, repeated `ControlMsgID(8)` |
| `0x10` | `PATH_JOIN` | Path | Bounded retry | `ControlMsgID(8)`, `PathID(4)`, `PathEpoch(4)`, `WANID(4)`, `AddrFamily(1)`, `MTUHint(2)`, `CarrierType(1)`, `PathJoinToken(16)` |
| `0x11` | `PATH_CHALLENGE` | Path | Bounded retry | `PathID(4)`, `PathEpoch(4)`, `Nonce(16)` |
| `0x12` | `PATH_RESPONSE` | Path | Immediate | `PathID(4)`, `PathEpoch(4)`, `Nonce(16)`, `RxTimestampUs(8)` |
| `0x13` | `PATH_RETIRE` | Path | Reliable | `ControlMsgID(8)`, `PathID(4)`, `PathEpoch(4)`, `ReasonCode(2)` |
| `0x20` | `FLOW_OPEN` | Flow | Reliable / Repeatable | `ControlMsgID(8)`, `FlowID(8)`, `EgressID(4)`, `EgressEpoch(4)`, `TrafficClass(1)`, `DeliveryMode(1)`, `ReorderBudgetMs(2)`, `Flags(1)` (`bit0=HAS_CONTEXT, bit1=REQUIRE_TAG_ROUTING`), optional `FlowContext(...)` |
| `0x21` | `FLOW_ACCEPT` | Flow | Reliable | `ControlMsgID(8)`, `FlowID(8)`, `Status(1)` (`0=ok, 1=unauth_egress, 2=epoch_mismatch, 3=limit, 4=missing_context, 5=hop_loop_or_budget`), `EgressEpoch(4)` |
| `0x22` | `FLOW_CLOSE` | Flow | Reliable | `ControlMsgID(8)`, `FlowID(8)`, `ReasonCode(2)` |
| `0x23` | `FLOW_SYNC` | Flow | Immediate | `FlowID(8)`, `Reason(1)` (requests sender to re-emit `FLOW_OPEN`) |
| `0x30` | `IP_DATA` | Data | Class-governed | `FlowID(8)`, `FlowPacketNumber(8)`, `TrafficClass(1)`, `Flags(1)` (`bit0=DUP, bit1=REPAIR`), `IPPacket(...)` |
| `0x31` | `IP_FRAGMENT` | Data | Class-governed | `FlowID(8)`, `FlowPacketNumber(8)`, `TotalLength(2)`, `FragOffset(2)`, `TrafficClass(1)`, `Flags(1)`, `FragPayload(...)` |
| `0x40` | `PACKET_ACK` | Feedback | Non-ACK-eliciting | `AckPathID(4)`, `AckPathEpoch(4)`, `AckDir(1)`, `Flags(1)` (`bit0=CROSS_PATH`), `LargestAcked(8)`, `AckDelayUs(4)`, `RangeCount(2)`, repeated `(Gap(4), Len(4))` |
| `0x41` | `PATH_REPORT` | Feedback | Periodic | `PathID(4)`, `PathEpoch(4)`, `Dir(1)`, `DeliveredBytes(8)`, `LossRatePpm(4)`, `RxQueueBytes(4)`, `ReassemblyDrops(4)`, `QueueDrops(4)` |
| `0x50` | `RX_BUDGET` | Budget | Versioned lease | `Version(8)`, `ValidForMs(4)`, `AvailableBytes(4)`, `OverloadFlags(1)` |
| `0x51` | `OVERLOAD` | Budget | Immediate | `Version(8)`, `Reason(1)`, `BackoffMs(4)`, `DroppedCount(4)` |
| `0x52` | `GATEWAY_BUDGET` | Budget | Versioned lease | `Version(8)`, `ValidForMs(4)`, `EgressID(4)`, `UplinkRateBps(8)`, `DownlinkRateBps(8)`, `BurstBytes(4)` |
| `0x60` | `KEY_UPDATE` | Security | Reliable | `ControlMsgID(8)`, `NewKeyEpoch(4)`, `PrevKeyEpoch(4)`, `Salt(16)` |
| `0x61` | `KEY_CONFIRM` | Security | Reliable | `ControlMsgID(8)`, `ConfirmedKeyEpoch(4)` |
| `0x70` | `PING` | Probe | Rate-limited | `Seq(8)`, `SendTimestampUs(8)`, `Flags(1)` |
| `0x71` | `MTU_PROBE` | Probe | Rate-limited | `PathID(4)`, `PathEpoch(4)`, `ProbeSize(2)`, `Token(8)`, `ZeroPad(...)` |
| `0x72` | `MTU_PROBE_ACK` | Probe | Immediate | `PathID(4)`, `PathEpoch(4)`, `ProbeSize(2)`, `Token(8)` |
| `0x73` | `DATA_STATUS` | Recovery | Best-effort | `FlowID(8)`, `NextExpectedFPN(8)`, `MissingCount(2)`, repeated `MissingFPN(8)` |
| `0x74` | `DATA_ABANDON` | Recovery | Best-effort | `FlowID(8)`, `AbandonUpToFPN(8)` |
| `0x80` | `PADDING` | Optional | Ignored | Zero-filled padding bytes |
| `0x81` | `MGMT_REQ` | Management (Optional) | Reliable (`ControlQueue`) | `ControlMsgID(8)`, `RequestID(8)`, `ChunkIndex(2)`, `ChunkCount(2)`, `Flags(1)` (`bit0=GZIP`), `StatusCode(2)`, `OpLen(1)`, `Op`, `PayloadLen(2)`, `Payload(<=900B)` |
| `0x82` | `MGMT_RESP` | Management (Optional) | Reliable (`ControlQueue`) | Same chunk header as `MGMT_REQ` carrying HTTP-like `StatusCode` and response JSON |

### 5.3 Hard Length and Count Limits

- `MaxDatagramSize`: `65507` bytes (default negotiated outer wire max: `1472` bytes IPv4 / `1452` bytes IPv6; minimum IPv6-safe datagram: `1232` bytes).
- `MaxInnerIPPacket`: `9000` bytes (default TUN MTU: `1280` bytes; optional `1400` / `1500`).
- `MaxFragmentsPerPacket`: `8` fragments. Any `IP_FRAGMENT` with `TotalLength == 0`, `TotalLength > MaxInnerIPPacket`, `FragOffset + len > TotalLength`, overlapping conflicting range, or fragment count exceeding `8` is immediately rejected.
- `MaxAckRangesPerFrame`: `64` ranges.
- `MaxUnverifiedAmplificationFactor`: `3` (before a path completes `PATH_CHALLENGE`/`PATH_RESPONSE`, responder bytes sent to that unverified source address MUST NOT exceed `3 × bytes_received` from that address).

### 5.4 Inline `FlowContext` Extension (`CapFlowContext = 1 << 8`)

When both peers negotiate `CapFlowContext` (optional capability bit `8`), `FLOW_OPEN` may set `Flags.bit0` (`HAS_CONTEXT`) and append a canonical bounded `FlowContext` payload immediately after the 29-byte fixed body (legacy 29-byte `FLOW_OPEN` with `Flags.bit0 == 0` remains wire-compatible):

- `OriginEdgeID` (`uint16 len <= 64`, UTF-8): stable identifier of the originating Edge node.
- `DeviceID` (`uint16 len <= 64`, UTF-8) and `DeviceName` (`uint16 len <= 64`, UTF-8): stable origin device identity and display label.
- `TagRevision` (`uint32`): device tag snapshot version at flow creation.
- `HopBudget` (`uint8`): remaining relay hops (default `4`; decremented at each relay node; `0` rejected with `Status=5`).
- `OriginSrcIP` (`uint8 len` in `{0, 4, 16}` + raw IPv4/IPv6 bytes): original LAN source address.
- `DomainHint` (`uint16 len <= 253`), `DomainSource` (`uint8`: `0=none, 1=dns_client, 2=dns_shared, 3=sni, 4=manual`), `DomainTTLSec` (`uint32`): unambiguous domain association observed on Edge.
- `Tags` (`uint8 count <= 16`, each `uint8 len <= 48`): immutable tag snapshot for this Flow (filtered on the receiver against the authenticated peer's `AllowedTags`).
- `VisitedNodes` (`uint8 count <= 8`, each `uint8 len <= 48`): node IDs traversed so far for multi-hop loop detection.

If a Flow sets `Flags.bit1` (`REQUIRE_TAG_ROUTING`) or the receiving peer mandates `RequireFlowContext`, a `FLOW_OPEN` missing `FlowContext` MUST be rejected with `FLOW_ACCEPT.Status = 4` (`missing_context`) and MUST NOT fall through to untagged default forwarding.

### 5.5 In-Tunnel Remote Management Extension (`CapRemoteMgmt = 1 << 9`)

When both peers negotiate `CapRemoteMgmt` (optional capability bit `9`), an authenticated Edge (or upstream relay client) may issue bounded management RPCs to its connected Gateway using optional frame types `0x81` (`MGMT_REQ`) and `0x82` (`MGMT_RESP`) carried inside the existing encrypted session's reliable `ControlQueue`:

- **MTU safety & compression:** Payloads above `512` bytes MAY be gzip-compressed (`Flags.bit0 = MGMT_FLAG_GZIP`) and split into chunks of at most `900` bytes (`ChunkCount <= 512`), ensuring every control datagram fits within `MinIPv6SafeDatagram` (`1232` bytes) without IP fragmentation.
- **Anti-DoS bounds:** Receivers enforce `<= 512 KiB` decompressed payload size (zip-bomb protection), `<= 8` concurrent in-flight reassemblies per session with a `15s` TTL, and bounded server RPC concurrency.
- **Authorization:** Except for non-sensitive `ping` capability discovery, every operation (`status`, `config.get`, `config.validate`, `config.apply`, `rules`, `flows`, `devices`, `relays`, `events`, `netplan`, `flows.close`, `rekey`, `diag`, and 1-hop `relay:<target>/<op>`) MUST be denied (`403 Forbidden`) unless the authenticated peer's server-side credential explicitly sets `allow_remote_mgmt = true`.
- **Secret redaction & self-lockout guard:** `config.get` always masks PSKs and API tokens with `***redacted***`; `config.apply` restores preserved placeholders server-side, blocks accidental removal/disabling of the requesting Edge's own remote-management authorization (`409 Conflict` unless explicitly confirmed), hot-reloads live, and atomically persists to the Gateway config file when configured.

---

## 6. State Machines

### 6.1 Session State Machine

```mermaid
stateDiagram-v2
    [*] --> NEW
    NEW --> AUTHENTICATING : Bootstrap TCP Dial / Accept
    AUTHENTICATING --> ACTIVE : Handshake + SESSION_PARAMETERS OK
    AUTHENTICATING --> CLOSED : Auth Fail / Timeout / Cap Mismatch
    ACTIVE --> SUSPENDED : All Paths Failed or Degraded Disabled
    SUSPENDED --> ACTIVE : Path Validated or Degraded Carrier Active
    SUSPENDED --> CLOSED : Suspend TTL Expired (default 60s)
    ACTIVE --> DRAINING : Config Drain / Graceful Shutdown
    DRAINING --> CLOSED : Drain Complete / Timeout
    ACTIVE --> CLOSED : SESSION_CLOSE / Fatal Error
```

Illegal transitions (e.g. `CLOSED -> ACTIVE`) are rejected; re-establishing after `CLOSED` requires a fresh authentication handshake with a new `SessionEpoch`.

### 6.2 Path State Machine

```mermaid
stateDiagram-v2
    [*] --> DISCOVERED
    DISCOVERED --> VALIDATING : PATH_JOIN + PATH_CHALLENGE Sent
    VALIDATING --> WARMUP : PATH_RESPONSE Verified + Initial MTU OK
    VALIDATING --> FAILED : Challenge Timeout / Auth Error
    WARMUP --> ACTIVE : Warmup Window / Samples Met
    ACTIVE --> DEGRADED : High Loss / Latency Spike / MTU Blackhole
    DEGRADED --> ACTIVE : Hysteresis Recovery Threshold Met
    ACTIVE --> DRAINING : NAT Rebind / Maintenance / Path Retire
    DEGRADED --> DRAINING : Maintenance / Retire
    WARMUP --> FAILED : Consecutive PTO / Unreachable
    ACTIVE --> FAILED : Dead Timeout / Interface Down
    DEGRADED --> FAILED : Dead Timeout / Interface Down
    DRAINING --> FAILED : Drain Finished
```

- **NAT Rebinding:** An authenticated packet arriving from a new remote IP:port on an existing `PathID` MUST NOT immediately overwrite the active path address. The receiver creates a candidate validation challenge (`PATH_CHALLENGE`) to the new address under the 3x anti-amplification budget. Only after `PATH_RESPONSE` succeeds does the path transition to a new `PathEpoch` (or new `PathID`), draining the old transport incarnation.
- **Direction Independence:** Uplink (`0x00`) and downlink (`0x01`) maintain separate `PacketNumber` counters, anti-replay windows, SRTT, loss rates, cwnd, pacing rates, and health states.

---

## 7. Interaction of ACK, Loss, Recovery, Reassembly, and Reorder

1. **Receive Pipeline (Strict Order):**
   1. Parse 36B outer header -> lookup `(SessionTag, SessionEpoch, PathID, PathEpoch, Direction)`.
   2. Anti-replay check on `PacketNumber` (per-path, per-direction 4096-bit window).
   3. Select AEAD key for `KeyEpoch` (current or active overlap previous epoch).
   4. AES-128-GCM decrypt & authenticate (AAD = 36B header). Failure -> drop silently without modifying replay or path state.
   5. Mark `PacketNumber` in replay bitmap and record packet arrival in per-path ACK generator.
   6. Decode inner frames:
      - Control frames: deduplicate by `ControlMessageID`, apply idempotently, schedule `CONTROL_ACK`.
      - `PACKET_ACK`: validate `(AckPathID, AckPathEpoch, AckDir)` and that all acknowledged PNs were actually sent; update RTT **only** if `CROSS_PATH == 0` and largest acked is newly acknowledged; run per-path loss detection and congestion controller update.
      - `IP_FRAGMENT`: verify Flow authorization -> insert into authenticated bounded reassembly buffer; drop entire incomplete packet on timeout (`default 150ms`) or conflict. Never write partial fragments to TUN.
      - Complete IP packet (`IP_DATA` or reassembled `IP_FRAGMENT`): pass to per-flow reorder & deduplication engine keyed by `(SessionEpoch, FlowID, Direction, FlowPacketNumber)`.
2. **Per-Flow Reorder & Deduplication:**
   - `UNORDERED` (e.g. `REALTIME`, raw UDP): deduplicate by `FlowPacketNumber` sliding window; deliver immediately to TUN.
   - `BOUNDED_ORDERED` (e.g. `BULK`, `INTERACTIVE`, `STREAMING`): hold out-of-order packets up to `min(ReorderBudgetMs, flow_mem_limit)`. When deadline expires, advance `NextExpectedFPN` past the gap and deliver contiguous packets. Late packets arriving after a gap skip are delivered non-blockingly if not previously delivered and within data lifetime (`REALTIME` expired packets are dropped).
   - Inner TCP retransmissions carry a **new** `FlowPacketNumber` and are never mistaken for protocol duplicates.
3. **Bounded Recovery (ARQ):**
   - Triggered when a sent packet is declared lost by per-path loss detection AND the logical packet has not been acknowledged/delivered AND `attempts < max_attempts` (default `1` for `BULK`/`INTERACTIVE`, `0` for `REALTIME`) AND within deadline and global recovery byte budget.
   - Retransmission selects an eligible healthy path, assigns a **new** `PacketNumber` on that path, keeps `(FlowID, FlowPacketNumber)` unchanged, and sets `Flags.REPAIR`. Original path `in_flight` is released only through that path's own ACK or loss accounting.

---

## 8. Concurrency Ownership and Memory Lifecycle

- **Session / Path Ownership:** Each `Path` has a single monotonic `PacketNumber` allocator and congestion-control state owner. Encryption of batched datagrams may execute across workers, but PN assignment and send-history registration are serialized per path.
- **Flow Sharding:** Active flows are partitioned into fixed hash shards (`64` shards by default). Each shard owns the mutable metadata, `FlowPacketNumber` counter, reorder buffer, and dedup window for its flows—no global per-packet lock.
- **Control vs Data Plane:** Control-plane updates compile an immutable `PolicySnapshot` / `BudgetSnapshot` swapped atomically via `atomic.Pointer`. Data-plane workers read lock-free snapshots.
- **Memory Caps (512 MiB Router Default Profile):**
  - Total packet buffer hard cap: `24 MiB` (`8 MiB` TX, `8 MiB` recovery, `8 MiB` RX/reassembly/reorder shared pool with hard cap).
  - Single active `BULK` flow dynamic reorder cap: up to `4 MiB` (allocated dynamically, never pre-allocated).
  - Max active flows: `16,384`; max active paths: `16`.
  - Under memory pressure: shrink `BACKGROUND` -> pause recovery -> tighten reorder window -> shed excess with explicit telemetry reason (`queue_drop` / `reassembly_drop`).

---

## 9. Conformance Test Vectors

Deterministic protocol conformance vectors are verified in `internal/protocol/vectors_test.go` and `internal/security/vectors_test.go`, covering:
1. Stealth `PeerTag` derivation and constant-time rejection of mismatched domain context strings.
2. Outer 36B header + AES-128-GCM seal/open round-trip, tamper rejection (header AAD bit flip, ciphertext bit flip, wrong `Direction`, wrong `KeyEpoch`).
3. Anti-replay window boundary conditions (`PN=0`, duplicate `PN`, `PN` behind 4096 window, out-of-order within window, wrap-free jump > 4096).
4. Multi-frame coalescing, critical vs optional unknown frame handling, and malformed fragment rejection (overlap, out-of-bounds, >8 fragments).
5. Capability negotiation matrix (unknown required bit rejected; unknown optional bit masked off).
6. Key rotation (`KEY_UPDATE` / `KEY_CONFIRM`) with old/new overlap window and post-retirement rejection.
