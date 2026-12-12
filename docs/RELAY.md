# Relay Protocol Specification

**Version:** 1.0-rc.3

**Date:** 2026-12-12  
**Status:** Release Candidate

## 1. Purpose

Relay is a Proof-of-Work (PoW) priced public-utility internet infrastructure providing permissionless, identity-agnostic, content-blind ephemeral byte storage. Operators voluntarily contribute finite compute, storage, and network resources. When resources are abundant, normal requests require minimal work; when resources are congested, prices rise uniformly to regulate aggregate demand.

Public utility is the goal; PoW is the mechanism protecting shared resources. The protocol defines no currency, accounts, identity quotas, credits, reputation, or resource trading. Identical resource declarations receive identical prices at the same instant. Relays operate independently without replication, federation, consensus, or cross-server state synchronization.

In this document, **MUST** denotes an interoperability or security requirement; **RECOMMENDED** denotes an implementation policy that operators may tune. All protocol fields are binary; all payloads are opaque bytes. `plica` and `capsa` are applications built on Relay; Relay does not depend on either.

## 2. Data Model

### 2.1 Locator

`Locator` is a 32-byte identifier. It may be random, a public-key hash, or an application-derived value. Relay does not interpret its meaning, verify its origin, or maintain Locator objects or registration flows.

Any client knowing a Locator and submitting sufficient PoW can append or read. A Locator is not an authentication credential. The protocol provides no Locator enumeration.

### 2.2 Record

Logical persistent layout:

```text
Key   = locator[32] || sequence:u64
Value = expires_at:u64 || payload[remaining]
```

`sequence` and `expires_at` are big-endian unsigned 64-bit integers. The logical primary record fixed fields total 48 bytes. Payload length is obtained from the storage engine's value length and need not be stored separately. Secondary indexes are implementation details, not separate protocol objects.

Once appended, `payload`, `sequence`, and `expires_at` are immutable. Reading does not modify a record or extend its lifetime. There is no `UPDATE`, `DELETE`, `ACK`, `REVOKE`, `RENEW`, consumer cursor state, or content deduplication.

### 2.3 Sequence

During normal operation, Relay maintains a single persistent global unsigned 64-bit counter initialized to `0`; each successful append allocates a strictly larger non-zero `sequence`. Counter allocation and record commit MUST be atomic. A lower sequence MUST NOT become visible to readers after a higher sequence has already been exposed. Gaps are permitted; contiguity is not required.

Expiration reclamation, emptying a Locator, and normal process restarts MUST NOT reset the counter. Database loss, snapshot restoration, or re-initialization may reset or regress `sequence`; Relay provides no Generation ID and does not guarantee that old cursors remain valid. Clients may rescan from `cursor = 0`. A database retaining existing records MUST NOT wrap around; appends MUST be rejected if the sequence space is exhausted.

### 2.4 TTL and ExpiresAt

The client declares a relative retention duration `ttl` in integer seconds with `ttl > 0`. Inside the write transaction commit path (after acquiring the write lock and validating the clock), Relay computes its effective time constrained by its durable high-water mark:

$$\operatorname{eff\_now} = \max(\lfloor \text{ServerUnixTime} \rfloor,\ \text{durable\_clock\_hwm})$$

$$E = \operatorname{eff\_now} + T.$$

`expires_at = E` is a Unix timestamp in seconds (minor wall-clock rollback within tolerance does not cause newly stored `expires_at` values to regress). Client clocks never participate in pricing or lifecycle calculations. Time spent solving PoW, waiting for `READY`, or uploading payload bytes is not deducted from `ttl`. Integer addition overflow MUST be rejected, never truncated.

Relay defines no universal protocol TTL ceiling (such as 7 or 30 days). Field width, server clock range, and physical resource boundaries limit retention. Operators may reject durations they cannot represent or commit to.

On reads, records with `expires_at <= durable_clock_hwm` are treated as nonexistent. In the reference implementation, write transactions and a 1-second background task durably advance `clock_hwm`, while `READ` and `WAIT` evaluate expiration purely read-only against the persisted `clock_hwm` in the same snapshot: this avoids write-lock contention on read paths and guarantees that any record already observed as expired can NEVER resurface after a hard crash plus clock rollback (normal visibility lag is `<= 1 s`, briefly longer only if maintenance/writes stall). Physical reclamation may be asynchronous, but logically expired records MUST NOT be returned. Validity is evaluated at the snapshot high-water mark when selecting records for the response; transmission time does not extend TTL.

Implementations MUST prevent clock rollbacks from resurrecting expired data, and SHOULD detect abnormal forward wall-clock jumps before advancing the durable high-water mark or running GC so records still within TTL are not prematurely hidden or deleted. During runtime, a monotonic clock constrains wall-clock drift; on anomaly, affected storage operations pause rather than making invalid commitments. **Restart clock boundary**: on startup, if the system wall clock lags severely behind the persisted high-water mark, startup MUST fail (preventing rollback resurrection); however, restart establishes a new monotonic baseline from the current wall clock, so operators MUST ensure OS time is reliably synchronized and not spuriously jumped forward before starting `plica-relay`.

Relay TTL represents a best-effort ephemeral retention commitment during normal operation, not a permanent availability guarantee. Operator shutdown, data corruption, or database recovery may cause early data loss.

## 3. Basic Encoding

`u8`, `u32`, and `u64` denote 1-, 4-, and 8-byte unsigned integers in big-endian byte order. `bytes[n]` denotes exactly `n` bytes. `||` denotes raw byte concatenation; ASCII constants exclude any trailing NUL byte.

Request and response type tags occupy 1 byte. Fixed headers are defined per operation; payloads and batched responses are delimited by their own length fields without an outer generic frame length. TLS is a byte stream; implementations MUST NOT treat TLS records, TCP segments, or single `read` calls as message boundaries.

Parsers MUST read the fixed header and validate fields and local capacity limits before allocating or reading variable-length data. **Encoding vs. field error boundary**: unknown opcodes/response types, non-canonical encoding, truncation, stream-boundary violations, unexpected payload bytes, or observable state-machine errors (see §7.3 for the byte-stream limits on detecting early payloads) are transport/encoding violations and MUST immediately close the connection; syntactically valid fixed headers with invalid application parameters (e.g., `APPEND` `ttl = 0`, invalid `READ` `direction`, `budget = 0`, `WAIT` `duration = 0`) return `ERROR(INVALID, consumed=0)`, while values exceeding server limits (`max_record_len`, `max_read_budget`, `max_wait_duration`, `max_ttl`) return `ERROR(LIMIT, consumed=0)`. All arithmetic MUST check for overflow.

## 4. Transport

Relay runs over a reliable, ordered byte stream (TCP) secured by TLS 1.3. ALPN is fixed to ASCII `relay/1` to select this wire version. After the handshake completes, BOTH client and server MUST verify that the negotiated ALPN equals `relay/1` and immediately close the connection otherwise.

V1 fixes the TLS 1.3 security profile to hybrid post-quantum key exchange **`X25519MLKEM768`** ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)) and the single mandatory cipher suite **`TLS_AES_256_GCM_SHA384`**, guaranteeing a common suite across all compliant implementations and prohibiting silent downgrade to classical-only key exchange.

Server authentication uses standard TLS 1.3 certificates (ECDSA, RSA, or ML-DSA): clients may verify via standard WebPKI / operator-configured CA trust anchors (strictly checking trust chain, validity period, and hostname/SAN), OR via an explicit leaf certificate DER SHA-256 fingerprint pin (e.g., self-signed certificate + pin; in pin mode, exact leaf DER SHA-256 match plus TLS 1.3 handshake signature serves as the sole authentication anchor without requiring public CA chains or SAN hostname matching). Publicly trusted pure-PQ certificates are not required: Relay is content-blind infrastructure where server authentication defends against active MITM while hybrid PQ key exchange protects transport metadata against harvest-now-decrypt-later (HNDL). There are no client certificates, application accounts, or Relay-specific long-term identities.

TLS 0-RTT MUST be disabled; V1 RECOMMENDS disabling PSK session resumption so every connection executes a full key exchange and authenticated handshake. TLS MUST terminate inside the Relay process that verifies PoW (or an equivalent trusted verification boundary); servers MUST NOT accept client-supplied Exporter headers from a generic reverse proxy.

Connections may be persistent. At most one request may be in flight per connection at a time (including an active `WAIT`); pipelining or injecting requests after `READY` is forbidden. Clients requiring concurrent read/wait and append operations open separate connections.

### 4.1 Connection Context

Immediately after handshake completion, both peers derive:

```text
context = TLS-Exporter("EXPORTER-Relay-PoW-v1", "", 32)
next_request_sequence = 0
```

This uses the regular TLS 1.3 Exporter (never the early exporter). `context` is never transmitted on the wire, never used as a general-purpose key, and never reused across connections. `next_request_sequence` tracks one-time PoW consumption within the connection and is completely independent of record `sequence`.

Per-connection state needs only `context`, `next_request_sequence`, the active request, temporary upload reservation, an optional active `WAIT` registration, and normal TLS/I/O state. There are no per-request challenges or persistent PoW histories.

## 5. Resource Pricing

### 5.1 Unified Resource Model

Operators independently configure five base prices: operation, ingress, egress, storage, and wait. Dynamic pricing depends solely on global Relay load—never on Locator, user identity, per-Locator history, content, or application type.

Let base prices be $c_o, c_i, c_e, c_s, c_w$ and the global load multiplier be $d(t)$. Advertised effective prices are:

$$p_o = d c_o,\quad p_i = d c_i,\quad p_e = d c_e,\quad p_s = d c_s,\quad p_w = d c_w.$$

| Field | Unit |
| --- | --- |
| `operation_cost` | HashWX attempts / request |
| `ingress_cost` | HashWX attempts / byte |
| `egress_cost` | HashWX attempts / byte |
| `storage_cost` | HashWX attempts / (byte · second) |
| `wait_cost` | HashWX attempts / second |

Operation cost covers fixed index lookup, bounded scanning, PoW verification, and request dispatch; ingress/egress prices cover bandwidth and marginal I/O; storage cost prices byte-seconds including fixed metadata accounting; wait cost prices long-poll hold seconds for connection and waiter-table slots. Operators may set marginal prices to `0`, but `operation_cost` MUST be positive.

### 5.2 Fixed-Point Representation

All advertised prices are unsigned `u64` Q32.32 fixed-point integers with denominator $Q = 2^{32}$. Denoting wire integers as $P_o, P_i, P_e, P_s, P_w$, actual prices are $p_j = P_j / Q$. Minimum non-zero resolution is $\approx 2.33 \times 10^{-10}$; maximum is $\approx 4.29 \times 10^9$.

When publishing effective prices, exact products multiplied by $Q$ are rounded up (`ceil`). Quantization and multiplier math MUST NOT produce `NaN` or undefined behavior. Overflow saturates at `UINT64_MAX`, with physical resource controls rejecting unserviceable requests. Prices MUST NOT wrap around.

### 5.3 APPEND Workload

Let $B$ be payload length in bytes and $T$ be `ttl` in seconds. V1 fixes `M = 96` bytes as the uniform metadata accounting constant covering primary record and expiration index fixed fields. It is a pricing constant, not a physical storage measure. Additional storage-engine overhead is absorbed via operator pricing and resource metrics.

$$S_{\mathrm{append}} = P_o + P_i B + P_s (B + M) T$$

$$W_{\mathrm{append}} = \max(1,\ \lceil S_{\mathrm{append}} / Q \rceil).$$

### 5.4 READ Workload

Let $B$ be the client-declared maximum returned record bytes (`budget`, including each returned Record's 20-byte header).

$$S_{\mathrm{read}} = P_o + P_e B$$

$$W_{\mathrm{read}} = \max(1,\ \lceil S_{\mathrm{read}} / Q \rceil).$$

Pricing is based on declared budget with no refund for empty or partial responses. Fixed response headers are covered by `operation_cost`. Clients may use `budget = 1` as a minimal-cost probe: empty ranges return `BOUNDARY`; live records return `NEED_BUDGET` with exact required bytes; scanning past large numbers of un-reclaimed expired records up to the internal scan limit may return `MORE` with an advanced cursor. `READ` does not include client-declared scan rows or wait durations.

### 5.5 WAIT Workload

Let $D$ be the client-declared maximum wait duration in seconds (`duration: u32`, $D > 0$).

$$S_{\mathrm{wait}} = P_o + P_w D$$

$$W_{\mathrm{wait}} = \max(1,\ \lceil S_{\mathrm{wait}} / Q \rceil).$$

`WAIT` is billed upfront for its declared duration; early wakeups or client disconnects are not refunded.

All integer formulas above MUST use exact wide-integer arithmetic (256-bit intermediate integers suffice for V1 field widths) or proven-equivalent saturating math. Ceiling division occurs only once at the end: `ceil(S / Q) = (S + Q - 1) // Q`. If $W > 2^{64}$, Relay MUST return `LIMIT` and never emit a threshold. Implementations may reject requests at lower operational ceilings but MUST NOT treat overflow as a low price.

### 5.6 Load Control

Operators are RECOMMENDED to normalize compute, memory, storage, I/O, network, connection count, and pending upload reservations against safe capacity ceilings:

$$\rho(t) = \max(\rho_{\mathrm{storage}}, \rho_{\mathrm{memory}}, \rho_{\mathrm{cpu}}, \rho_{\mathrm{io}}, \rho_{\mathrm{network}}, \rho_{\mathrm{connections}}).$$

EMA smoothing is RECOMMENDED:

$$\bar\rho_t = \alpha \rho_t + (1 - \alpha)\bar\rho_{t-1},\qquad \alpha = 1 - e^{-\Delta t / \tau}.$$

The multiplier function $F$ is monotonically non-decreasing, near `1` when idle, rising steeply near capacity, and recovering as load subsides. A starting form is:

$$d(t) = \exp(k \max(0,\ \bar\rho_t - \rho_0)).$$

Recommended defaults are a 1-second sampling interval and 30-second EMA time constant, with $k$ and $\rho_0$ tuned empirically. Load control is internal to the server and not part of the wire protocol.

### 5.7 Price Stability and Grace Window

The acceptance multiplier is RECOMMENDED to be the minimum smoothed multiplier over the trailing 60 seconds:

$$d_{\mathrm{accept}}(t) = \min_{s \in [t-60,\ t]} d(s).$$

The server advertises five prices derived from current $d(t)$ and verifies PoW against five prices derived from $d_{\mathrm{accept}}(t)$ using identical base prices and Q32.32 quantization. Neither EMA nor history is exposed on the wire. Thus a quote fetched at time $t$ remains valid for 60 seconds against rising load while price drops take effect immediately.

Operators MAY tune the grace window and SHOULD keep connection idle header timeouts strictly greater than the grace window (e.g., 60 s grace, 90 s idle timeout) so slower devices solving within the grace window are not disconnected prematurely. Base coefficients remain fixed within a pricing epoch; changing them SHOULD close existing connections and reinitialize the controller. Advertised and acceptance price snapshots MUST each update atomically.

Hard global resource ceilings ALWAYS take precedence over price grace. When capacity is exhausted, Relay rejects immediately without waiting for EMA or grace windows.

### 5.8 Reference Pricing

Suggested idle storage baseline: 1 KiB × 30 days of pure payload storage costing ~0.01–0.1 s of PoW on a typical PC. Calibrating with measured reference HashWX throughput $H$ (attempts/s):

$$c_s = \frac{H \cdot t_{\mathrm{ref}}}{1024 \cdot 30 \cdot 86400}.$$

For example, at $H = 500{,}000\text{ attempts/s}$, $c_s \approx 1.88 \times 10^{-6}$ to $1.88 \times 10^{-5}\text{ attempts/(byte}\cdot\text{s)}$, corresponding to Q32.32 integers ~8,091 to ~80,909 (rounded up). Actual `APPEND` cost also adds metadata $M$, operation, and ingress terms. PC seconds are calibration guidance only, not a protocol unit.

## 6. HashWX Proof of Work

### 6.1 Solving and Verification

V1 uses HashWX's native puzzle profile with 463 consecutive nonces per generated program, based on the upstream `tevador/hashwx` specification and reference implementation (pinned commit in Section 13). HashWX is used exclusively for PoW—never for message IDs, signatures, KDFs, or general cryptographic hashing.

Let `operation` be the wire type byte of `APPEND`, `READ`, or `WAIT`, and `parameters` be the canonical encoded bytes of the request header excluding `operation` and the trailing `nonce`. Both peers compute:

```text
C    = SHA256(context || U64BE(next_request_sequence) || operation || parameters)
q    = nonce // 463
seed = SHA256(C || U64BE(q))
h    = HashWX(seed, nonce)
```

HashWX takes a 32-byte `seed` and an unsigned 64-bit integer `nonce`, returning an unsigned 64-bit integer `h` (never interpreted as a host-endian byte string). Clients may search sequentially by `q` or parallelize across disjoint ranges; each `q` covers strictly 463 consecutive nonces (the final group at `u64::MAX` may be shorter). The browser 65,536-nonce profile MUST NOT be substituted.

Given workload $W$ from Section 5:

$$T_{\mathrm{pow}} = \left\lfloor \frac{2^{64}}{W} \right\rfloor,\qquad 0 \le h < T_{\mathrm{pow}}.$$

The threshold requires >64-bit integer representation; at $W = 1$, $T_{\mathrm{pow}} = 2^{64}$ and any valid `nonce` passes. $W$ represents nominal expected attempts; actual solve time is stochastic with no deterministic latency bound.

Verifiers build only the single HashWX program for the submitted `nonce` and evaluate `h` once. When $W = 1$, the verifier may accept any `nonce` without evaluating HashWX. If upstream program generation fails for a particular `seed`, that `nonce` is invalid and clients search other groups. Verification MUST be bounded in memory, execution time, and concurrency without unbounded caches or compile queues. In the reference implementation, server verification always runs in pure interpreter mode (no JIT page-permission transitions); client solvers perform a one-time `RW -> RX -> RW` probe before enabling JIT and automatically fall back to the interpreter in restricted environments (because upstream `vendor/hashwx` is kept verbatim, dynamic mid-process OS revocation of previously permitted page-permission toggles may abort client JIT solving without producing invalid proofs or corrupting state).

### 6.2 Proof Binding

A proof binds the active TLS connection, `next_request_sequence`, operation, all resource declarations, and target Locator. `APPEND` does not bind `PayloadHash`: it purchases an append slot of declared length and TTL on a Locator while TLS guarantees transport integrity. Actual uploaded payload length MUST match declared `length`.

Prices, publish timestamps, and price epochs are excluded from `C`. Clients can reuse search progress across price changes, but altering Locator, TTL, Length, Cursor, Direction, Budget, or Duration requires recomputing `C`.

### 6.3 Consumption and Retries

The server parses the fixed header and runs O(1) bounds checks first, then fetches one consistent acceptance-price snapshot and verifies PoW. Before PoW passes, the server MUST NOT query the Locator, scan the database, read payloads, or reserve storage.

If PoW does not meet the current threshold, Relay returns `INSUFFICIENT_WORK` with fresh advertised prices without advancing `next_request_sequence`; clients may continue searching the same `C`. `PARAMS` likewise does not advance `next_request_sequence`. Clients are RECOMMENDED to track their best `h`, refresh prices before sending, or target 1.05–1.1× advertised workload.

Once PoW passes, Relay increments `next_request_sequence` before performing any resource operation, consuming the proof. Subsequent price changes do not affect the accepted request; resource rejections, transport errors, or storage failures do not refund work or roll back `next_request_sequence`. Every post-PoW response explicitly reflects consumption. The counter MUST NOT wrap; close the connection before reaching `u64::MAX`.

Reconnecting over a new TLS session creates a new `C`; old proofs cannot be reused. On ambiguous disconnects after sending an `APPEND`, clients MUST NOT assume the record was uncommitted.

## 7. Wire Protocol

### 7.1 Type Tags

Fixed V1 assignments:

| Value | Name | Direction | Body |
| --- | --- | --- | --- |
| `0x01` | `PARAMS` | C→S | Empty |
| `0x02` | `APPEND` | C→S | 52 bytes |
| `0x03` | `READ` | C→S | 53 bytes |
| `0x04` | `WAIT` | C→S | 52 bytes |
| `0x81` | `PRICES` | S→C | 60 bytes (40 B prices + 20 B limits) |
| `0x82` | `READY` | S→C | Empty |
| `0x83` | `STORED` | S→C | 16 bytes |
| `0x84` | `READ_RESULT` | S→C | 17 B fixed header + conditional field + `records_bytes` |
| `0x85` | `INSUFFICIENT_WORK` | S→C | 40 bytes |
| `0x86` | `ERROR` | S→C | 2 bytes |
| `0x87` | `WAIT_RESULT` | S→C | 9 bytes |

Unknown tags MUST NOT be skipped as extensions. `APPEND` payload bytes follow `READY` directly as raw bytes without a type tag or second length prefix.

### 7.2 PARAMS

```text
Client -> Server
    type = 0x01:u8

Server -> Client
    type = 0x81:u8
    operation_cost:u64
    ingress_cost:u64
    egress_cost:u64
    storage_cost:u64
    wait_cost:u64
    max_record_len:u32
    max_read_budget:u32
    max_wait_duration:u32
    max_ttl:u64
```

Servers do not push unsolicited `PRICES`; clients request `PARAMS` as needed. `PRICES` returns current advertised prices (Section 5.7) and hard server limits (`max_record_len`, `max_read_budget`, `max_wait_duration`, `max_ttl`, requiring positive `max_ttl` and `max_wait_duration` and `max_read_budget >= max_record_len + 20`; Relay imposes no universal business floor on `max_record_len`, while applications validate Relay compatibility—for example, full `plica` V1 support requires `max_record_len >= 22,760` and `max_read_budget >= 22,780`, while smaller Relays may carry only envelopes within their advertised limits). Encoded responses SHOULD be atomically swapped and cached in memory. **Lowering limits on restart**: if an operator lowers `max_record_len` or `max_read_budget`, startup MUST verify that no stored record exceeds the new ceiling so compliant clients are never stranded by contradictory `PRICES`. `PARAMS` requires no PoW, performs no database queries or storage allocation, and does not advance `next_request_sequence`. Free requests MUST be protected by per-connection and global rate limits, header timeouts, and connection caps.

### 7.3 APPEND

```text
APPEND {
    type = 0x02:u8
    locator:bytes[32]
    length:u32
    ttl:u64
    nonce:u64
}
```

`length` is the opaque payload size. Zero-length payloads are allowed and billed for `operation_cost` plus metadata `M`. `ttl > 0`. Total header length is 53 bytes.

```text
Client                       Relay
  | --- APPEND header -------> |
  |                            | validate + consume proof
  |                            | check/reserve resources
  | <------ READY ------------ |
  | --- length raw bytes ----> |
  |                            | atomic commit
  | <------ STORED ----------- |
```

Relay MUST NOT reserve storage or read payload bytes before validating and consuming PoW; after PoW passes, it checks global capacity and acquires a bounded reservation before sending `READY`. `READY` signifies that PoW is consumed and capacity is reserved for exactly `length` bytes. Clients MUST NOT send payload bytes before receiving `READY` (half-duplex obligation); because TLS is a byte stream, the server cannot reliably distinguish prematurely buffered client bytes on the wire, but Relay MUST NOT consume payload before sending `READY` and MUST close the connection upon reading any invalid tag, truncation, or malformed stream at the next request boundary. Servers SHOULD enforce upload deadlines (e.g., 10 s idle timeout plus an overall deadline) and cap concurrent uploads and aggregate reservations. Timeouts, short reads, and disconnects MUST release reservations without exposing partial records.

Record insertion, indexes, global sequence allocation, and commit visibility MUST be atomic. `STORED` is sent only after durable commit succeeds:

```text
STORED {
    type = 0x83:u8
    sequence:u64
    expires_at:u64
}
```

`STORED` promises crash-durable persistence (e.g., disk-backed SQLite WAL `synchronous=FULL` with `PRAGMA fullfsync=ON` on macOS, or equivalent fsync guarantees; in-memory storage is restricted to unit tests and non-durable experiments). It does not prove long-term availability or recipient delivery. If the client does not receive `STORED` after `READY`, the commit outcome MUST be reported as **unknown** unless Relay returned an explicitly permitted post-`READY` `ERROR` with `consumed = 1` (`LIMIT`, `BUSY`, or `INTERNAL`, proving non-commit—even then the client MUST close and discard the connection before retrying). For zero-length `APPEND` (`length == 0`), any non-matrix disconnect/timeout/protocol error after sending the header is also **unknown**, because the server may commit immediately after writing `READY`. Retries may create duplicate payloads with distinct sequences.

### 7.4 READ

```text
READ {
    type = 0x03:u8
    locator:bytes[32]
    cursor:u64
    direction:u8
    budget:u32
    nonce:u64
}
```

Total header length is 54 bytes. `direction = 0` is forward; `direction = 1` is backward; any other value is invalid. `cursor = 0` means no cursor (real record sequences are never `0`). `budget > 0` caps total returned `records_bytes`.

| Direction | `cursor = 0` | `cursor != 0` |
| --- | --- | --- |
| `0` / Forward | From earliest live record | Strictly `sequence > cursor` |
| `1` / Backward | From latest live record | Strictly `sequence < cursor` |

Records are returned ordered in the requested direction. `cursor` is a boundary and need not refer to an existing record. Clients MUST NOT guess `cursor ± 1` due to sparse global sequences.

### 7.5 READ_RESULT

```text
READ_RESULT {
    type = 0x84:u8
    status:u8
    next_cursor:u64
    required_bytes:u32
    records_bytes:u32
    blocked_sequence:u64     // present ONLY when status = 2
    records:bytes[records_bytes]
}

Record {
    sequence:u64
    expires_at:u64
    length:u32
    payload:bytes[length]
}
```

Fixed header length is 18 bytes; only `NEED_BUDGET` appends an 8-byte `blocked_sequence` (with `records_bytes = 0`). `records` concatenates zero or more complete encoded `Record`s whose total length equals `records_bytes <= budget`. Each record consumes `20 + length` budget bytes. Because `budget` is `u32`, Relay MUST reject `APPEND` with `length > UINT32_MAX - 20`, and `max_record_len + 20 <= max_read_budget`. Truncated records MUST NEVER be returned.

| Status | Name | Meaning |
| --- | --- | --- |
| `0` | `BOUNDARY` | Reached the end of this query snapshot |
| `1` | `MORE` | Reached `budget` or internal scan cap; more records may exist |
| `2` | `NEED_BUDGET` | First live record exceeds the entire declared `budget` |

`required_bytes` equals the complete encoded record size (`20 + length`) on `NEED_BUDGET` and MUST be `0` otherwise. `blocked_sequence` carries that record's non-zero sequence so applications unwilling to pay for oversized foreign records may explicitly skip past it on the next query. Relay never auto-skips live records. If some records already fit and a subsequent record exceeds the remaining budget, Relay returns `MORE`.

`next_cursor` is the sequence of the last record fully returned or safely skipped (expired) in the query direction, or the input `cursor` if unchanged. Live unreturned records MUST NOT be skipped. `MORE` MUST advance `next_cursor` to prevent livelock. `NEED_BUDGET` MUST NOT skip past `blocked_sequence` (though it may advance past earlier expired records).

Empty results are normal; nonexistent Locators are indistinguishable from empty Locators. `BOUNDARY` does not imply no future appends. Relay MUST execute `READ` against a consistent, bounded snapshot so concurrent commits cannot leave visible records stranded behind an advanced forward cursor.

Internal scan limits, query deadlines, read buffers, and response memory caps are server-local and not declared by clients. Scans MUST make forward progress. `READ` never blocks waiting for future appends; real-time wakeup is handled by `WAIT` (Section 7.6).

### 7.6 WAIT and WAIT_RESULT

`WAIT` provides a one-shot, duration-priced long-poll wakeup mechanism that avoids idle polling while preserving half-duplex single-connection semantics and pushing zero payload bytes.

```text
WAIT {
    type = 0x04:u8
    locator:bytes[32]
    cursor:u64
    duration:u32
    nonce:u64
}
```

Total header length is 53 bytes. `duration > 0` is the maximum wait in seconds (operators set a local ceiling, recommended 3,600 s; exceeding it returns `ERROR(LIMIT, consumed=0)` before PoW verification). `cursor` matches forward `READ` semantics (`cursor = 0` matches any live record; `cursor != 0` matches live records with `sequence > cursor`).

```text
WAIT_RESULT {
    type = 0x87:u8
    status:u8
    latest_sequence:u64
}
```

Total response length is 10 bytes.

| Status | Name | Meaning |
| --- | --- | --- |
| `0` | `TIMEOUT` | No qualifying live record observed within `duration` seconds (`latest_sequence = 0`) |
| `1` | `WAKE` | Qualifying live record exists/arrived, or bounded reverse scan filled with expired records (`latest_sequence > cursor`) |

Server execution MUST prevent check-then-sleep missed wakeups while keeping queries bounded:
1. Validate fixed header bounds, verify and consume PoW (advancing `next_request_sequence`), and **start the absolute `duration` deadline immediately** so queue or DB latency never extends total wait time; check global waiter slots, returning `ERROR(BUSY, consumed=1)` if full.
2. Register a one-shot `(locator, cursor)` waiter in the in-memory waiter table BEFORE performing a **bounded reverse scan** from the latest sequence of `locator` checking for any unexpired record with `sequence > cursor`.
3. If a qualifying live record is found, remove the waiter and return `WAIT_RESULT(WAKE, latest_sequence)`. If the bounded reverse scan fills entirely with un-reclaimed expired records, remove the waiter and return `WAIT_RESULT(WAKE, highest_scanned_sequence)` so the client advances past the gap via `READ`. If the initial check cannot complete before the `duration` deadline due to storage contention (with no wakeup), return `ERROR(BUSY, consumed=1)` rather than falsely reporting `TIMEOUT`.
4. Otherwise suspend until one of:
   - An atomic `APPEND` commits on `locator` with `S > cursor`: remove waiter and return `WAIT_RESULT(WAKE, S)`.
   - `duration` seconds elapse: remove waiter and return `WAIT_RESULT(TIMEOUT, 0)`.
   - Client disconnects early: remove waiter and release resources immediately (no refund).

Both peers are RECOMMENDED to enable OS **TCP Keepalive** (e.g., 60 s idle probe) on `WAIT` connections and use moderate wait durations (e.g., 300–600 s). Like `READ`, `WAIT` cannot automatically detect sequence resets after database rebuilds.

`WAKE` is an advisory read trigger and does not guarantee records remain unexpired when the client subsequently sends `READ`. No other requests may be sent on a connection while `WAIT` is pending.

### 7.7 Errors and Synchronization

```text
INSUFFICIENT_WORK {
    type = 0x85:u8
    prices:bytes[40]  // 5 latest Q32.32 prices
}

ERROR {
    type = 0x86:u8
    code:u8
    consumed:u8      // 0 or 1
}
```

| Code | Name | Meaning |
| --- | --- | --- |
| `1` | `INVALID` | Invalid application field in an otherwise canonical request |
| `2` | `LIMIT` | Exceeds encoding, arithmetic, or server resource limits |
| `3` | `BUSY` | Transient global resource exhaustion; retry later |
| `4` | `INTERNAL` | Storage, compute, or internal processing failure |

| Phase | Allowed `ERROR.code` | Allowed `consumed` | Client Handling |
| --- | --- | --- | --- |
| `PARAMS` | `BUSY` / `INTERNAL` / `INVALID` | MUST be `0` | `consumed = 1`, disallowed `LIMIT`, or unknown `code` -> close immediately |
| `APPEND` (pre-`READY`) / `READ` / `WAIT` | `INVALID` / `LIMIT` | MUST be `0` | `consumed = 1` -> close immediately; do not auto-retry `INVALID` |
| `APPEND` (pre-`READY`) / `READ` / `WAIT` | `BUSY` / `INTERNAL` | `0` (pre-PoW) or `1` (post-PoW) | Advance sequence per `consumed`; retry with backoff |
| `APPEND` (post-`READY`) | `LIMIT` / `BUSY` / `INTERNAL` | MUST be `1` (do not double-increment) | Legal `LIMIT`/`BUSY`/`INTERNAL` (`consumed = 1`) guarantees non-commit, but client MUST still close connection before retrying; `consumed = 0`, disallowed `INVALID`, or unknown `code` -> protocol violation, report **commit outcome unknown**, close immediately |
| Any phase unknown `code` (not `1..=4`) | Unknown | `0` or `1` (else close immediately) | Non-retryable protocol error, close connection (report unknown if post-`READY`) |

`consumed = 1` indicates PoW was consumed and `next_request_sequence` advances; `0` means unconsumed. `PRICES` and `INSUFFICIENT_WORK` never advance; `READY`, `STORED`, `READ_RESULT`, and `WAIT_RESULT` denote consumption. For `APPEND`, both peers advance once at `READY`—never a second time on `STORED` or post-`READY` `ERROR`. Any phase mismatch, invalid `consumed` flag, or uncertain counter state requires closing the connection and re-handshaking.

Errors never modify existing records. Servers may disconnect immediately for global protection. There is no persistent consumer state, price refund, or application error payload.

## 8. Server Implementation

The SQLite instance lock covers the lifetime of the storage connections. After closing them, the reference implementation explicitly unlocks the file so that a duplicate descriptor cannot delay an immediate restart.

Relay defaults to embedded SQLite (zero-config single file with dedicated idle-first `READ` and `WAIT` read-only pools, row-short-circuit streaming reads, pure read-only `clock_hwm` expiration checks, `InterruptHandle` cancellation, bounded incremental vacuum, background-refreshed filesystem headroom cache, bounded 50 ms `TRUNCATE` checkpoints, `fullfsync=ON` on macOS, and an exclusive single-instance file lock `<canonical_db>.relay.lock` resolving symlinks and rejecting hard-linked files with `nlink > 1`).

The reference implementation also includes an **experimental PostgreSQL backend** (`PLICA_RELAY_POSTGRES_URL` / `--postgres-url-file` / `--postgres-url`) for large-scale public deployments: non-loopback connections enforce authenticated TLS (`sslmode=require` checked against actual dial target `host`/`hostaddr`); the writer session holds a session-scoped `pg_try_advisory_lock` enforcing single active instance; writer health is driven by a session-epoch state machine (`OwnershipTracker` + `watch::send_replace`) so stale driver exits never overwrite newer sessions, driver termination or `invalidate()` cancels in-flight `READ` and active `WAIT`, and startup actively probes writer liveness after pool initialization before publishing healthy; permanent advisory-lock loss sets the lost flag, rejects all operations, and triggers graceful process shutdown; every new/reconnected session verifies `fsync = on`, `synchronous_commit != off`, and permanent `meta`/`records` tables, while every write transaction enforces `SET LOCAL synchronous_commit = on`; all operations carry client-side end-to-end deadlines, `COMMIT` transport/timeout errors disconnect to preserve unknown-outcome semantics, and `READ` fetches bounded pages and discards timed-out/cancelled connections. Size memory for driver rows as well as the response buffers. Validate against a real PostgreSQL cluster before production use.

Both SQLite and PostgreSQL transactionally maintain a `meta.max_record_len_seen` upper bound so cold-start limit validation completes in O(1) without full-table scans unless upgrading a legacy DB or lowering limits below the historical bound (in which case an exact scan runs and refreshes the bound).

**Single-instance, TLS init, and physical capacity premises**: Because the `WAIT` wakeup registry resides in process memory, at most one active Relay instance may attach to a given database at a time. CLI startup acquires the exclusive storage lock BEFORE initializing default self-signed TLS certificates and rejects incomplete cert/key pairs (preventing silent pin rotation), handling both `SIGINT` and Unix `SIGTERM` for graceful shutdown. Write-lock wait load samples decay each second so isolated spikes never pin prices permanently high. For disk caps, SQLite relies on reserved WAL/maintenance headroom plus bounded concurrent read transaction lifetimes (long readers may briefly defer `WAL TRUNCATE`), while remote PostgreSQL lacks a host filesystem free-space view (tracking `pg_database_size` + `pg_ls_waldir()` where permitted) and MUST be paired with database-side disk quotas and monitoring. The library entry point `start_relay` accepts only typed `RelayServerTlsConfig` built via `build_server_config`, enforces `max_scan_rows >= 1`, and rejects non-durable in-memory SQLite unless explicitly enabled via `allow_non_durable_memory_storage`.

Recommended indexes: primary `(locator, sequence)` and expiration `(expires_at, locator, sequence)`. Locators exist implicitly via the primary index prefix.

| Operation | Target Complexity |
| --- | --- |
| `PARAMS` | O(1) |
| PoW verification | 1 HashWX program build + evaluation |
| Range lookup | O(log N) |
| `APPEND` | Index insert + O(B) + waiter wakeup |
| `READ` | O(log N + R + B), bounded R and B |
| `WAIT` | O(log N) initial check + O(1) register/remove |
| Expiration GC | Proportional to reclaimed records |

Global resource protection MUST cover: TLS handshakes and connection counts; per-connection and global pre-dispatch per-operation request rate limits (covering `W = 1`, invalid, and rejected requests while reserving independent entry quotas for `READ`/`WAIT`); free `PARAMS` rate limits; global-first saturation checks plus bounded-capacity (4,096 entries split 2,048/1,024/1,024 among APPEND/READ/WAIT, cleared once per fixed 10 s window) `(IP, op)`-isolated verification & failed-PoW tables; header read and response write deadlines; per-operation size limits; upload deadlines and reservation caps; scan caps; response memory accounting (wire bytes + per-record metadata overhead); disk admission; and adaptive background GC. All admission quotas, failed-PoW penalties, verification rate limits, verification concurrency slots, and execution concurrency slots MUST be isolated per operation (`APPEND` / `READ` / `WAIT`) so heavy or abusive writes cannot starve reads or long-polls (reference defaults: 400 verifications / 10 s per IP, 600 / s global, allowing a single client to download a maximum 16 GiB `capsa` drop well within default timeouts). `WAIT` initial storage check and suspension share a single absolute deadline (`timeout_at`). Public Relays SHOULD NOT set `storage_cost = 0` and SHOULD configure reasonable `max_ttl` and physical disk caps.

## 9. Client Implementation

Clients may fetch `PARAMS` before solving and auto-clamp local requests to `max_record_len`, `max_read_budget`, `max_wait_duration`, and `max_ttl`; cached quotes on persistent connections SHOULD expire periodically (e.g., 30 s). On `INSUFFICIENT_WORK`, clients keep identical parameters and `next_request_sequence` while advancing past the entire nonce range already searched by parallel workers, sharing one cumulative attempt cap per operation and imposing a per-solve wall-clock timeout strictly below the server's idle header timeout. Once a proof is consumed, any retry recomputes `C`. Clients MUST validate `READ_RESULT` sequence monotonicity, `MORE` progress, and `NEED_BUDGET` bounds, disconnecting on violations; when streaming-discarding payloads exceeding an application ceiling, implementations MUST preserve original wire length and an explicit discarded flag rather than conflating them with 0-byte records. Retries on `BUSY`/disconnect SHOULD use exponential backoff with random jitter. Clients SHOULD enforce application timeouts on connect, handshake, I/O, and `WAIT` (declared duration plus grace) and support cancellation.

Forward continuous consumers persist the last safely processed cursor, catching up via `READ` to `BOUNDARY` and then suspending with paid `WAIT` (falling back to `READ(budget=1)` probing if `wait_cost` is prohibitive or `WAIT` is rejected). Backward reads inspect latest records or paginate backward. Clients may rescan from `cursor = 0` at any time; full rescan plus application-level deduplication is the recovery path for database resets.

## 10. Security Model

Relay assumes requests may come from arbitrary untrusted clients. Anyone can generate Locators, pay PoW, read known Locators, or publish invalid records. PoW raises resource abuse cost; it does not identify humans, guarantee fairness, or guarantee service under severe load. HashWX's CPU-friendly design does not preclude hardware acceleration.

Content blindness means Relay cannot interpret application payloads, but Relay still observes Locators, source IPs, record lengths, timestamps, and traffic patterns. It does not provide anonymity, traffic-analysis resistance, censorship resistance, or complete history proofs. Applications own signing, encryption, deduplication, and access semantics.

TLS Exporter and `next_request_sequence` prevent replay of consumed proofs across operations or connections; invalid proofs and connection overhead are bounded by global resource limits. Omitting `PayloadHash` from PoW matches Relay's content-blind resource model.

## 11. Independence and Evolution

Each Relay independently sets prices, sequences, and retention commitments. The same Locator on different Relays represents independent record sets. Clients choose Relays freely; the protocol defines no cross-Relay replication or migration.

V1 supports no negotiation of optional operations, PoW algorithms, or extensions. Wire or PoW changes require a new protocol version and ALPN.

## 12. Conformance Tests

Implementations SHOULD verify at minimum:

- Canonical integer encoding, fixed headers, all opcodes, and malformed/truncated inputs.
- Q32.32 pricing: fractional costs, ceiling rounding, zero marginal prices, max field bounds, wide-integer overflow handling; $W = 1$, $W = 2^{64}$, $W > 2^{64}$.
- HashWX cross-platform interpreter/JIT equivalence and nonce 462/463 & `u64::MAX` group boundaries.
- `INSUFFICIENT_WORK` preserves counter; accepted proofs consume before resource ops; parameter/connection changes invalidate proofs.
- `PARAMS` updates during solving without touching storage; price drops/increases/grace windows and capacity rejections.
- Half-duplex client obligation (no payload before `READY`); server never reserves before PoW, reserves before sending `READY`, disconnects on framing errors, releases reservations on short read/timeout/disconnect, and commits atomically.
- Concurrent append visibility, bidirectional exclusive cursors, empty ranges, expired gaps, `MORE` progress, and `NEED_BUDGET`.
- `WAIT`: immediate `WAKE` when `sequence > cursor` exists, race-free concurrent `APPEND` wakeup without pushing payload, `TIMEOUT`, pre-PoW rejection of `duration = 0` / over-limit (`consumed = 0`), and waiter cleanup on disconnect.
- Server commit-time TTL, addition overflow rejection, read-time expiration filtering, clock rollback/forward-jump protection.
- GC never resets global sequence; full rescan works after DB rebuild.
- Invalid proofs never touch storage; global connection, concurrent `WAIT`, verification, disk, scan, and upload caps hold.

## 13. Normative Dependencies and Release Gates

- TLS 1.3: [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html), Section 7.5 Exporter, `TLS_AES_256_GCM_SHA384`, and standard server authentication (WebPKI or explicit leaf DER SHA-256 pin).
- Hybrid PQ TLS key exchange: `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)).
- HashWX: [tevador/hashwx](https://github.com/tevador/hashwx) `v1.0.0` (commit `74b567a31276a4c5d7cb232a5b7639467f49f961`, LGPL-3.0-only), native puzzle profile (463 nonces/seed).
- SHA-256: [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final).

This specification pins `tevador/hashwx` `v1.0.0` (`74b567a31276a4c5d7cb232a5b7639467f49f961`). Before GA release, complete cross-platform x86-64/ARM64 testing, solve-latency and invalid-proof verification throughput calibration, concurrent `WAIT` memory profiling, and load-control stability testing.

## Appendix A. Encoding and Arithmetic Fixtures

Deterministic test values calculated from the wire rules above (`context` is synthetic, not an actual TLS Exporter output):

```text
context       = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
locator       = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
request_seq   = 7
operation     = 02 (APPEND)
length        = 1024
TTL           = 2592000
parameters    = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000004000000000000278d00
C             = 89f634227667831c60317c801547ff30a7724e25b62bc5d494da22aafb73fe40
```

| Nonce | `q` | `seed` (SHA-256 hex) |
| ---: | ---: | --- |
| `0` | `0` | `4bd3edfc1ab24c5e4bfc43e0ee432c709ead8a2bae6c199e1ebec2337e6c6f73` |
| `462` | `0` | `4bd3edfc1ab24c5e4bfc43e0ee432c709ead8a2bae6c199e1ebec2337e6c6f73` |
| `463` | `1` | `42c568219b0496926fb76e3f3f04015538e356a1e71459b377cd02d4997a2572` |
| `18446744073709551615` | `39841779856824085` | `b87a443e5f5e5cf4c4237fafd54339575e324cba7ca983e3ca3426c3f457192c` |

`WAIT` fixture (same `context` and `locator`, `request_seq = 8`, `operation = 0x04`, `cursor = 42`, `duration = 1800`):

```text
parameters    = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000000000002a00000708
C             = a4a15193d77d20794c02f96b07653ac1ec7fac51a74653ba82eb7559f6bc4361
seed (q=0)    = 79b71c63171b86f3c2d621267b341626b48050eb3aea69ff91d165536922d5d6
```

With Q32.32 wire integers `(P_o, P_i, P_e, P_s, P_w) = (429496729600, 2147483648, 1073741824, 8091, 2147483648)`:

- `APPEND` of 1,024 bytes, `TTL = 2592000`, `M = 96`: `S = 26117016625152`, `W = 6081`, `T_pow = 3033505027743718`.
- `READ` of 32,768 bytes: `W = 8292`, `T_pow = 2224643520707857`.
- `READ` probe of 1 byte: `S = 430570471424`, `W = 101`, `T_pow = 182641030432767837`.
- `WAIT` of 1,800 seconds (30 minutes): `S = 4294967296000`, `W = 1000`, `T_pow = 18446744073709551`.
- At `W = 1`: `T_pow = 18446744073709551616`; at `W = 2^64`: `T_pow = 1`; at `W = 2^64 + 1`: rejected (`LIMIT`).
