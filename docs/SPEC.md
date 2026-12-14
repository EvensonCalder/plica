# plica / Relay / capsa — Complete V1 Specification

**Version:** 1.0-rc.3

**Date:** 2026-12-12  
**Status:** Release Candidate

This combined document merges the three independently versioned V1 specifications: [Relay Protocol](#relay-protocol-specification), [plica Protocol](#plica-protocol-specification), and [capsa Protocol & CLI](#capsa-protocol--cli-specification).

---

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

---

# plica Protocol Specification

**Version:** 1.0-rc.3

**Date:** 2026-12-12  
**Status:** Release Candidate

`plica` is a minimal, post-quantum encrypted correspondence protocol built on permissionless, proof-of-work-priced ephemeral storage.

Signed by identities. Sealed for rooms. Carried by relays.

## 1. Design Philosophy

`plica` is a minimal post-quantum encrypted messaging protocol layered on Relay ephemeral byte storage. It does exactly two things: seal and send UTF-8 text to a user-specified cryptographic address, and read, decrypt, and verify UTF-8 text from that address.

Network state consists strictly of independent messages. Correspondence does not require participants to be online and needs no accounts, user directories, group servers, global member lists, or shared mutable cryptographic state.

A **Room** is a destination address defined by an asymmetric key pair: the public key grants encryption/sending capability; the private key grants decryption/reading capability. Self-notes, 1:1 chats, group rooms, and public dropboxes are identical at the protocol layer. A Room does not know who its participants are, how many exist, or whether anyone is online.

An **Identity** consists of two independently generated post-quantum key pairs: a signing key pair for authenticating messages, and a personal inbox (**Identity Inbox**) encryption key pair bound to the signing key via a self-signature inside the Identity public card. An Identity Inbox behaves identically to a regular Room at the encryption and Relay layers, except its private key is held solely by the owner for receiving unilateral bootstrap messages (such as room invitations or shared Room keys); day-to-day conversations use independent shared Rooms. Identities never participate in Relay authentication, access control, or pricing.

All credentials are generated, stored, imported, exported, and exchanged by users out of band. The protocol defines no key-sharing workflow.

In this document, **MUST** denotes an interoperability or security requirement; **RECOMMENDED** denotes an implementation policy. This specification is versioned independently of the [Relay Protocol Specification](RELAY.md).

## 2. Scope

`plica` V1 defines a single message payload type: UTF-8 text. Emoji, URLs, source code, and other Unicode content are ordinary text with no protocol-level interpretation.

`plica` defines no network nicknames, avatars, profiles, online contact lists, friend graphs, presence, member discovery, read receipts, replies, edits, deletions, reactions, rich text, file transfers, administrators, invitations, approvals, kicks, or identity revocation.

Nor does it define `ROOM_SHARE`, automatic key distribution, room-creation handshakes, prekeys, ratchets, MLS, sessions, epochs, commits, heartbeats, automatic key rotation, or background state daemons.

Local management of Identity and Room credentials, local contact labels, and software preferences (`config.toml`) are purely client-local features—never network directories or synchronized state. Users may exchange ASCII-armored keys over any external channel, including pasting them as ordinary text to another user's Identity Inbox; `plica` never auto-detects or auto-imports keys embedded in message text.

## 3. Cryptographic Suite

V1 fixes the following cryptographic suite without algorithm negotiation:

| Purpose | Algorithm |
| --- | --- |
| Identity signature | ML-DSA-65 (FIPS 204, pure signing mode) |
| Room KEM | ML-KEM-768 (FIPS 203) |
| Public-key encryption | HPKE Base Mode (`mode = 0x00`) |
| HPKE KEM ID | `0x0041` / ML-KEM-768 |
| HPKE KDF ID | `0x0011` / SHAKE256 |
| HPKE AEAD ID | `0x0002` / AES-256-GCM |
| `IdentityID` / `RoomID` / `MessageID` | SHA-256 |
| Randomness | OS CSPRNG |

HPKE follows [draft-ietf-hpke-pq-05](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05) for ML-KEM and one-stage KDF, pinned to its referenced [draft-ietf-hpke-hpke-03](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-hpke-03) base specification. Implementations MUST NOT confuse one-stage SHAKE256 with RFC 9180 HKDF-SHA256 or substitute ad-hoc KEM/KDF/AEAD compositions.

No ECC, RSA, or other classical public-key algorithms are used. HPKE Base Mode provides recipient encryption; sender authentication is provided by an independent ML-DSA-65 signature.

Both PQ HPKE specifications are pinned Internet-Drafts; any future draft or RFC changing wire semantics would be introduced under a new `plica` protocol version.

## 4. Basic Encoding

`u8`, `u16`, `u32`, and `u64` denote 1-, 2-, 4-, and 8-byte unsigned big-endian integers. `bytes[n]` denotes exactly `n` bytes. ASCII constants exclude trailing NUL bytes. `||` denotes raw byte concatenation.

All wire messages are binary. Message text MUST be strictly valid UTF-8 (rejecting overlong sequences, invalid bytes, and lone surrogates). Signatures and `MessageID` operate over raw UTF-8 bytes without Unicode normalization, whitespace trimming, or re-encoding.

V1 caps message text at **16,384 bytes (16 KiB)** measured in UTF-8 bytes (empty text is permitted). Clients MUST validate lengths before encrypting and after decrypting. Longer content may be split into multiple independent messages by the user; no reassembly protocol is defined.

## 5. Identity

### 5.1 KeyPair

An Identity holds two independently generated post-quantum key pairs—an ML-DSA-65 signing key pair and a personal ML-KEM-768 Identity Inbox key pair:

```text
Identity {
    sign_public_key:bytes[1952]    // ML-DSA-65 public key
    sign_private_seed:bytes[32]    // ML-DSA-65 seed ξ
    inbox_public_key:bytes[1184]   // ML-KEM-768 personal inbox public key
    inbox_private_seed:bytes[64]   // ML-KEM-768 personal inbox seed d || z
}
```

When generating an Identity, draw an independent 32-byte signing seed $\xi$ and an independent 64-byte inbox seed `d || z` from the OS CSPRNG (never deriving one from the other), deriving key pairs via FIPS 204 `ML-DSA.KeyGen_internal(ξ)` and FIPS 203 `ML-KEM.KeyGen_internal(d, z)`. Standard import/export uses raw seeds for library independence.

`IdentityID` and `InboxRoomID` are defined as:

$$\text{IdentityID} = \operatorname{SHA256}(\text{sign\_public\_key}),\qquad \text{InboxRoomID} = \operatorname{SHA256}(\text{inbox\_public\_key}).$$

`IdentityID` is a 32-byte cryptographic fingerprint displayed by default as 64 lowercase hex characters. Clients MUST compute it from `sign_public_key` and never trust unverified external ID claims. Short fingerprints are purely a UI convenience.

To bind the personal inbox public key to the signing identity inside a public card (preventing MITM inbox substitution), the Identity public card carries a pure ML-DSA-65 self-signature:

```text
inbox_binding_ctx   = ASCII("Plica/1/identity-inbox")
inbox_binding_bytes = U8(0x01) || sign_public_key[1952] || inbox_public_key[1184]
inbox_binding_sig   = ML-DSA-65.Sign(sign_sk, inbox_binding_bytes, inbox_binding_ctx)
```

`inbox_binding_sig` is fixed at 3,309 bytes. Clients importing an Identity public card MUST verify this signature first and reject the entire card on failure.

**V1 immutable inbox semantics (local TOFU commitment)**: `IdentityID` commits solely to `sign_public_key`, not `inbox_public_key`. Although V1 treats an `IdentityID -> inbox_public_key` binding as immutable (defining no inbox rotation, sequence numbers, directory, or revocation), the holder of `sign_sk` can cryptographically sign multiple valid cards with different inbox keys. Therefore this immutability is a **client-local persistent binding commitment (TOFU)**: on initial import, device migration, or re-import after deletion, users who wish to guard against multiple signed inbox bindings SHOULD verify BOTH `IdentityID` and `InboxRoomID` (or the full public card) out of band; once persisted locally, the client MUST reject any conflicting card carrying a different `inbox_public_key`. To change an inbox key, generate a brand-new Identity.

### 5.2 Semantics

`sign_private_seed` signs outgoing messages and `sign_public_key` verifies them; `inbox_public_key` / `inbox_private_seed` operate identically to a Room using `InboxRoomID` as the Relay Locator, except the private key is retained solely by the owner. Use the personal inbox for unilateral bootstrap messages; use dedicated shared Rooms for actual 1:1 or group conversations.

Users may generate arbitrarily many Identities. Public keys need not be registered on any Relay. Each wire `Plaintext` embeds **only `sign_public_key` (1,952 bytes)—never `inbox_public_key` or `InboxRoomID`**, keeping per-message overhead down and preventing strangers in a shared Room from learning or spamming a participant's personal inbox unless they received the full public card.

Identities can be backed up, imported, exported, and replaced manually. Creating a new Identity establishes no automatic trust link from an old Identity.

## 6. Room

### 6.1 KeyPair

A Room is an ML-KEM-768 key pair:

```text
Room {
    public_key:bytes[1184]
    private_seed:bytes[64]   // d || z, 32 bytes each
}
```

Draw independent random `d` and `z` from the OS CSPRNG and derive keys via FIPS 203 `ML-KEM.KeyGen_internal(d, z)`. Standard private export uses the 64-byte `d || z` seed, from which `public_key` is deterministically reconstructed.

`RoomID` is defined as:

$$\text{RoomID} = \operatorname{SHA256}(\text{RoomPublicKey}).$$

`RoomID` is 32 bytes (64 lowercase hex characters for display). The Relay Locator is the raw 32 bytes of `RoomID`, never its hex string.

### 6.2 Capabilities

| Credential | Capability |
| --- | --- |
| Room public key (incl. Identity inbox public key) | Seal and send messages to that Room / inbox |
| Room private key (incl. Identity inbox private key) | Derive public key; decrypt messages in that Room / inbox |
| Identity signing private key | Sign messages and inbox bindings as that Identity |
| Identity signing public key | Verify message signatures and inbox bindings for that Identity |

A user holding only a Room public key (or another user's Identity public card) can send but cannot decrypt records on that address. A user holding only a Room private key can read without possessing any Identity.

Anyone knowing a Locator can append or read bytes on a Relay; valid `plica` messages MUST pass both HPKE decryption for the target Room and ML-DSA-65 signature verification. Knowing a Locator alone does not enable encrypting valid messages. If a Room public key is public, anyone possessing it can produce valid messages; signatures do not constitute a sender allowlist.

Shared Room private keys are held by everyone who should read the Room. The protocol distinguishes no creators, admins, or members, and maintains no member list or count.

### 6.3 Relay Endpoint

The Relay endpoint is a local storage choice—never part of the Room key, `RoomID`, or key armor. The same Room may be used on different Relays with independent record histories and sequences; `plica` defines no cross-Relay replication or discovery. Clients may store a preferred local Relay per Room/contact or pass one explicitly.

### 6.4 Manual Rotation

Room keys never rotate automatically. Generating a new Room produces a new independent `RoomID` and Locator with no network-level rotation, inheritance, redirect, or migration. If a Room private key is compromised, generating and distributing a new independent Room protects subsequent messages.

## 7. Message Identity and Signature

### 7.1 Timestamp

When creating a message, the sender records its local Unix time in microseconds as `u64`. This timestamp is sender-declared, not a trusted clock proof, and is not used for Relay TTL, access control, or validity. Clock synchronization with Relays is unnecessary.

Network retries SHOULD reuse the exact previously created message (including its original `timestamp`). Re-typing the same text is a new send operation with a new `timestamp`.

### 7.2 MessageID

`MessageID` is a 128-bit content-derived identifier:

```text
message_digest = SHA256(
    ASCII("Plica/1/message-id") ||
    room_id[32] ||
    identity_id[32] ||
    U64BE(timestamp) ||
    text_utf8
)
message_id = message_digest[0:16]
```

Fixed-length fields precede the single trailing variable-length `text_utf8`, making the encoding unambiguous. `MessageID` is independent of signatures, HPKE randomness, Relay, `sequence`, and `ttl`.

`MessageID` is **not** redundantly transmitted inside wire `Plaintext`; recipients deterministically recompute `(message_digest, message_id)` from decrypted `(room_id, identity_id, timestamp, text_utf8)` and feed `message_id` directly into Section 7.3 signature verification.

Clients are RECOMMENDED to persist and deduplicate on the full 32-byte `message_digest`; the 128-bit `message_id` is the canonical short identifier (UIs may display shorter prefixes, but MUST NOT deduplicate on prefixes). Two sends by the same Identity in the same Room at the exact same microsecond with identical UTF-8 bytes are defined as the same logical message.

### 7.3 Signature

Messages use pure ML-DSA-65 signing with FIPS 204 context `ctx = ASCII("Plica/1/signature")`:

```text
signed_bytes =
    version:u8 ||
    room_id[32] ||
    identity_public_key[1952] ||
    timestamp:u64 ||
    message_id[16] ||
    text_utf8

signature = ML-DSA-65.Sign(identity_sk, signed_bytes, ctx)
```

`version = 0x01`. Signatures are fixed at 3,309 bytes. Use FIPS 204 pure ML-DSA signing (hedged/randomized signing RECOMMENDED in production); do not use HashML-DSA or custom pre-hashing.

Binding `room_id` prevents cross-Room message transplantation. Relay metadata (`sequence`, `expires_at`, `ttl`) is excluded from the signature.

## 8. Wire Message

### 8.1 Plaintext

```text
Plaintext {
    identity_public_key:bytes[1952]
    timestamp:u64
    text_length:u16
    text_utf8:bytes[text_length]
    padding:bytes[bucket_len - text_length]   // all 0x00 bytes
    signature:bytes[3309]
}
```

To hide exact UTF-8 byte lengths of short messages, V1 applies deterministic power-of-two bucket padding:

$$\text{bucket\_len} = \max\left(256,\ \operatorname{next\_power\_of\_two}(\text{text\_length})\right) \in \{256, 512, 1024, 2048, 4096, 8192, 16384\}.$$

`text_length` MUST be in `0..=16384`; `padding` MUST have exact length `bucket_len - text_length` with every byte equal to `0x00`. Recipients MUST verify `text_length <= 16384`, exact bucket length, and all-zero padding, rejecting invalid records. ML-DSA-65 signs the unpadded `text_utf8` and derived `message_id`; the outer HPKE AEAD authenticates the entire `Plaintext` (including `text_length` and `padding`).

Fixed `Plaintext` overhead is **5,271 bytes**, giving total lengths of `5271 + bucket_len` (range **5,527–21,655 bytes**). Sender public key, timestamp, length, text, padding, and signature all live inside the HPKE ciphertext.

### 8.2 Envelope

```text
Envelope {
    version: u8 = 0x01
    kem_ciphertext:bytes[1088]
    encrypted_plaintext:bytes[remaining]
}
```

Sealed with a single-shot HPKE Base Mode context:

```text
info = ASCII("Plica/1/hpke") || room_id[32]
aad  = version:u8 || room_id[32]

(enc, ctxS) = HPKE.SetupBaseS(room_public_key, info)
ct          = ctxS.Seal(aad, plaintext)

envelope    = U8(1) || enc || ct
```

Recipient decryption:

```text
ctxR      = HPKE.SetupBaseR(enc, room_private_key, info)
plaintext = ctxR.Open(aad, ct)
```

Every message MUST construct a fresh HPKE context with independent OS CSPRNG KEM encapsulation randomness, execute `Seal`/`Open` once, and zeroize ephemeral secrets. Never reuse HPKE contexts, keys, nonces, or encapsulation randomness across messages.

| Field | Bytes |
| --- | ---: |
| Version | 1 |
| ML-KEM-768 ciphertext | 1,088 |
| Identity public key | 1,952 |
| Timestamp | 8 |
| Text length (`u16`) | 2 |
| ML-DSA-65 signature | 3,309 |
| AES-256-GCM tag | 16 |
| **Total fixed overhead** | **6,376** |

`Envelope` length is `6376 + bucket_len`, yielding **6,632–22,760 bytes** (all 0–256 byte messages have identical 6,632-byte envelopes). Adding Relay's 20-byte Record header yields a minimum required `READ` budget of **22,780 bytes** for a maximum-size V1 message. V1 defines no compression or optional envelope variants.

## 9. Sending

Clients execute a send in the following order:

1. Obtain target Room public key and selected Identity signing private key; validate UTF-8 text and `<= 16,384` byte limit.
2. Derive `RoomID` and `IdentityID`; sample local microsecond `timestamp`.
3. Compute `message_digest`, `message_id`, and ML-DSA-65 `signature`.
4. Encode bucket-padded `Plaintext` and seal a single-shot HPKE `Envelope` to `room_public_key`.
5. Obtain current Relay prices; solve `APPEND` PoW for `envelope.len()` and configured `ttl`.
6. Execute Relay `APPEND`, uploading `Envelope` only after receiving `READY`.
7. On `STORED`, report success. In Persistent mode, persist the pre-encryption self-signed `Plaintext` (with local confirmation `received_at`) keyed by `(RoomID, MessageDigest)`—supporting send-only Rooms (such as another user's Identity Inbox where the sender lacks the recipient's private key). When a read-write Room later reads back the same message from Relay, `MessageDigest` deduplicates it automatically.

Sending requires no recipients online. On ambiguous network retries, reuse the original `Envelope` (or preserve exact `timestamp`, `text_utf8`, `Identity`, and `Room` so `MessageID` stays unchanged) while recomputing PoW on the new TLS connection. `STORED` confirms Relay storage only, not recipient delivery.

## 10. Receiving

Clients derive `RoomPublic` and `RoomID` from the Room private key and issue `READ` against the raw 32-byte Locator. For each returned record:

1. Validate Relay Record bounds and cursor progression per Relay V1.
2. Check `Envelope` version (`0x01`) and valid bucketed length; ignore non-matching records.
3. Execute HPKE `Open` with the Room private key; ignore records failing AEAD authentication.
4. Parse fixed `Plaintext` fields, bucket padding (`0x00`), and strict UTF-8 validity.
5. Derive `IdentityID` from embedded `identity_public_key` and recompute `message_digest` + `message_id`.
6. Verify the ML-DSA-65 signature over `(version, room_id, identity_public_key, timestamp, message_id, text_utf8)`.
7. Deduplicate on `message_digest`, persist according to run mode, and emit valid messages.

Invalid payloads MUST NOT enter history, trigger automatic replies, or mutate key state, nor affect decryption of other records. Clients MUST advance cursors past inspected invalid and duplicate records, while never skipping past transport truncations or malformed Relay frames. Diagnostics on STDERR MUST be bounded and never leak private key material.

### 10.1 Ordering, Waiting, and Polling

Relay `sequence` defines per-Relay storage order; `timestamp` is sender-declared local time. Forward `READ` processes from earliest available record; backward `READ` inspects recent records.

Continuous reception RECOMMENDS a two-phase **`READ` catch-up + `WAIT` long-poll** loop clamped to `PARAMS` limits:
1. Catch up via forward `READ` (budget `min(32 KiB, max_read_budget)`) until `BOUNDARY`.
2. At `BOUNDARY`, issue paid `WAIT(locator, cursor, min(default_wait_secs, max_wait_duration))` (default `45 s` with `25 s` TCP Keepalive so NAT/proxy idle timeouts stay refreshed). On `WAKE`, run `READ`; on `TIMEOUT`, immediately start the next `WAIT` without an extra empty `READ`. On routine transient idle EOF/reset disconnects, the interactive receive loop reconnects transparently without corrupting the TTY prompt.
3. If `wait_cost` exceeds local PoW budget or Relay returns `BUSY`/`LIMIT`, degrade to low-cost **`READ(budget=1)` probing**: sleep with backoff on `BOUNDARY` (periodically retrying `WAIT` after consecutive idle probes), and expand budget only upon receiving `NEED_BUDGET`.

Use separate TLS connections for concurrent sending and receiving.

When encountering `NEED_BUDGET`, clients MUST first verify `required_bytes <= max_read_budget` and `required_bytes <= max_record_len + 20` (disconnecting without advancing cursor if Relay contradicts its own `PRICES`). On a valid response, if `required_bytes > 22,780` (above the largest legal `plica` V1 record), clients may skip directly to `blocked_sequence`; otherwise, expand budget to read and verify.

### 10.2 Cursor Recovery

Persistent mode stores cursors per `(RoomID, RelayEndpoint)`; memory-only mode keeps cursors in RAM. Because Relay DB rebuilds may reset sequences, clients SHOULD provide `/rescan` to reset the cursor to `0` while retaining `MessageDigest` deduplication.

## 11. Duplicate Handling

Clients deduplicate verified messages strictly by the full 32-byte `MessageDigest` (Section 7.2)—never by `sequence`, raw ciphertext, or truncated IDs. Persistent mode deduplicates against the local message archive; memory-only mode uses a bounded in-memory FIFO dedup window (default 65,536 digests). Every message's signature MUST still be verified prior to acceptance. Deduplication is not a permanent cryptographic replay database; re-submitted old ciphertexts retain their original signed `timestamp` and are not treated as fresh signatures.

## 12. Credentials and ASCII Armor

### 12.1 Formats

| Armor Label | Decoded Bytes | Content |
| --- | ---: | --- |
| `PLICA V1 IDENTITY PUBLIC KEY` | 6,445 | `sign_public_key[1952] \|\| inbox_public_key[1184] \|\| inbox_binding_sig[3309]` |
| `PLICA V1 IDENTITY PRIVATE KEY` | 96 | `sign_private_seed[32] \|\| inbox_private_seed[64]` |
| `PLICA V1 ROOM PUBLIC KEY` | 1,184 | ML-KEM-768 public key |
| `PLICA V1 ROOM PRIVATE KEY` | 64 | ML-KEM-768 `d \|\| z` |

```text
-----BEGIN PLICA V1 ROOM PUBLIC KEY-----
<Base64 of exactly 1184 bytes>
-----END PLICA V1 ROOM PUBLIC KEY-----
```

Uses RFC 4648 standard Base64 with canonical `=` padding, wrapped at 64 characters per line on export with ASCII LF endings (including trailing LF) and no extra headers, comments, endpoints, or metadata. Importers accept CRLF, leading/trailing blank lines, and varying Base64 line widths while rejecting bare `\r`, internal blank lines, invalid characters, non-canonical padding, wrong lengths, type mismatches, trailing garbage, and malformed public keys. One credential per import.

Importing `PLICA V1 IDENTITY PUBLIC KEY` MUST verify `inbox_binding_sig` before saving `IdentityID` and `inbox_public_key`. Upgrading an existing public record to a private record with matching keys is allowed; conflicting key material MUST be rejected without overwriting existing seeds.

### 12.2 Key Management

Clients MUST support creating, listing, importing, exporting, and removing local Identities and Rooms. Private export MUST be explicitly requested (`--private`) and MUST NEVER be printed to diagnostic logs or draft previews.

Armor provides encoding only—not passphrase encryption. Users may wrap exported files with external tools such as `gpg` or `age`. Private inputs SHOULD be read from protected files or OS keystores, never passed as CLI arguments. Ephemeral secrets SHOULD be zeroized after use.

## 13. Local State, Configuration, and Archive

### 13.1 Local Storage Architecture

```text
Identities:
    IdentityID -> SignPublicKey, InboxPublicKey, InboxRoomID,
                  optional PrivateKeyReference (Keystore + Namespace)

Rooms:
    RoomID -> PublicKey, optional PrivateKeyReference (Keystore + Namespace)

Cursors:
    (RoomID, RelayEndpoint) -> Sequence

MessageArchives:
    (RoomID, MessageDigest) -> (VerifiedPlaintext, timestamp, received_at)
```

- **Private keys**: Stored by default in the OS keystore (macOS Keychain, Linux Secret Service, Windows Credential Manager) namespaced by a hash of canonical `PLICA_HOME` and tracked in SQLite via `keystore_backend` + `keystore_namespace`. For headless servers or automated tests, set `keystore = "file"` in `~/.plica/config.toml` or `PLICA_KEYSTORE=file` (env overrides config) to write hex seeds under `keys/` (`0700` dir, atomic `0600` files on Unix; Windows relies on parent directory ACLs—use OS Credential Manager in production). Access, deletion and recovery must reject mismatched OS credential namespaces.
- **State database (`~/.plica/state.db`, SQLite WAL)**: Single source of truth for public key metadata, per-target local metadata (alias, optional preferred Relay and TTL), cursors, and verified messages (`timestamp`, `received_at`, raw `Plaintext`).
- **Software configuration (`~/.plica/config.toml`)**: Global software preferences only (`default_relay`, `default_ttl`, `default_identity`, `keystore`, `allowed_relays`, `[relays."<endpoint>"].pin`, `default_wait_secs`, `max_pow_attempts`, polling backoff bounds, `open_history_lines` defaulting to `5`, `editor`). Never mixes target/room entries.
- **TSV pipe interface**: `plica open`, `plica log`, and `plica ls` emit stable tab-separated columns when piped (or with `--tsv`) for UNIX pipelines (`grep`, `awk`, `cut`, `capsa`). Local aliases and per-target metadata are purely client-local views and are never shared with Relays or peers.

### 13.2 Persistent Mode

Message archive insertion and cursor advancement MUST commit atomically inside a single SQLite transaction, advancing the in-memory cursor ONLY after commit succeeds. State directories use `0700` and DB/WAL/SHM/key files use `0600` on Unix.

All file modes in this specification apply to Unix. On Windows, local state, file-based keys, archive staging files and editor drafts rely on directory ACLs. Private export to a regular file checks group and other permission bits on Unix only. Archive publication on Windows relies on hard links for no-overwrite and rename for replacement. The Windows implementation syncs file contents but omits parent directory sync. See the [platform notes](MANUAL.md#windows-behavior-and-limits).

Self-sent messages persist upon `STORED` (`received_at` = local confirmation time); persistence errors MUST be reported explicitly. If STDOUT hits `BrokenPipe` or any I/O error after commit, the receive loop halts immediately and exits non-zero; committed messages remain retrievable via `plica log`.

### 13.3 Memory-only Mode (`--memory`)

Cursors, bounded FIFO dedup state (default 65,536 digests), plaintext messages, and transient send state remain strictly in RAM and disappear on exit. Persistent archives and cursors are not modified, and `/editor` (which writes temp files) is disabled to avoid writing a plaintext draft. This is a session-local property. The credential store and state directory can still undergo maintenance. A subsequent persistent session may receive, store and archive retained messages again.

### 13.4 Locking

At most one active receiving/cursor-writing `plica open` process (holding the Room private key) may open a given `RoomID` per `PLICA_HOME`, enforced via an exclusive OS file lock released automatically on exit or crash. One-shot `plica send`, send-only `plica open`, and read-only `plica log` do not acquire this lock and run concurrently via SQLite WAL. Different devices using the same Room key need no shared lock.

### 13.5 Portable Archive

`plica` supports portable export and import of verified message history in a binary format with an integrity trailer detecting both mid-entry corruption and whole-record tail truncation:

```text
Archive {
    magic = ASCII("PLICA-ARCHIVE\n")
    entries[]                 // zero or more entries, each starting with tag = 0x01
    trailer = ArchiveTrailer  // starts with tag = 0x00, no trailing bytes permitted
}

ArchiveEntry {
    tag = 0x01:u8
    room_id:bytes[32]
    plaintext_length:u32
    plaintext:bytes[plaintext_length]  // full Section 8.1 Plaintext
}

ArchiveTrailer {
    tag = 0x00:u8
    entry_count:u64
    sha256:bytes[32]          // SHA-256 of all preceding bytes from magic through entry_count
}
```

Export streams and **cryptographically re-verifies every stored row** (ML-DSA-65 signature, digest, ID, timestamp, and UTF-8 text) into a `0600` temp file before `fsync` + atomic commit (no-overwrite by default unless `--force`; guards against overwriting active `state.db`, WAL/SHM, locks, or `keys/`).

Import streams and re-verifies every entry into a **private `0600` temporary SQLite staging database** (constant O(1) RAM, supporting archives of arbitrary size) without holding the `state.db` write lock; only after every signature, `entry_count`, trailer SHA-256, and strict EOF check pass does it merge all rows atomically via `ATTACH DATABASE` + single `IMMEDIATE` transaction (`received_at` populated as `min(msg.timestamp, import_now)`).

**Security boundary**: The unkeyed `ArchiveTrailer` SHA-256 detects accidental corruption and truncation, while per-entry ML-DSA-65 signatures authenticate each message's author and content. The format does not globally authenticate archive completeness or ordering (an attacker deleting/reordering valid entries and recomputing SHA-256 yields a valid subset). Archives contain **plaintext** (including any credentials previously sent as message text); wrap with `gpg`/`age` for encrypted off-device backups.

## 14. STDIO Client

The reference client is pure STDIO—no GUI, TUI, or background daemon. Manage multiple Rooms with your shell, `tmux`, or `zellij`.

### 14.1 STDIN

`plica open` reads line-by-line UTF-8 text (stripping LF or CRLF line endings while preserving trailing bare CR at EOF). On piped STDIN, blank lines send empty messages; on interactive TTYs, blank/whitespace-only lines are ignored outside `/begin` multiline mode, and submitted prompt rows are cleanly erased to prevent echo duplication.

Minimal local commands:

| Command | Behavior |
| --- | --- |
| `/ttl <duration>` | Change TTL for subsequent messages (alias `/t`) |
| `/identity <id\|name\|fp\|none>` | Switch or clear active signing identity (alias `/id`) |
| `/begin [marker]` | Enter multiline mode (alias `/b`) until `/end` (default) or exact `<marker>` (e.g., `/begin EOF`); default mode supports `/cancel` (`/c`) and `/editor` (`/e`), while any explicit custom marker—even `/begin /end`—preserves all intermediate lines verbatim until exact match |
| `/stdout <cmd>` | Execute local command (alias `/o`; enabled by default on interactive TTY only, disabled on piped STDIN unless `--allow-stdout-cmd`; requires active signing identity; `stdin=null`, `stderr` inherited), capture `<= 16 KiB` UTF-8 STDOUT, preview safely on STDERR (redacting `capsa://` keys and `BEGIN PLICA ... PRIVATE KEY` blocks; length/lines only on non-TTY), and load into multiline buffer; `/stdout! <cmd>` (`/o!`) sends immediately |
| `/editor` | Edit current draft in configured `editor` (`config.toml` → `$VISUAL` → `$EDITOR` → `vi`; aliases `/edit`, `/e`; disabled in `--memory` mode) using a `0600` temp file |
| `/info [N\|id]` | Print full metadata of the `N`-th most recent message (default `1`) or `message_id` prefix to STDERR (alias `/i`) |
| `/quote [N\|id]` | Load expanded `> <12-hex-fp>:\n> ...` quote block into multiline buffer (alias `/qt`; always uses public 12-char short fingerprint, NEVER leaking local contact aliases into signed messages) |
| `/history [N]` | Redisplay recent `N` messages (alias `/h`; default `history_lines`, `5`) |
| `/clear [N]` | Clear terminal screen and optionally redisplay recent `N` messages (alias `/cls`; default `0`) |
| `/help` | Print width-adapted command help to STDERR (alias `/?`) |
| `/status` | Print RoomID, `access=read-write\|read-only\|send-only\|no-access`, Relay, IdentityID, TTL, `conn=...`, and cursor to STDERR (alias `/s`) |
| `/rescan` | Reset read cursor to `0` while keeping deduplication (alias `/r`) |
| `/quit` | Close Room and exit (alias `/q`) |

`duration` uses positive integers with suffixes `s`, `m`, `h`, `d` (`d = 86,400 s`; bare integer = seconds; overflow-checked). `default_wait_secs = 0` disables `WAIT` and polls via `READ(budget=1)`.

In normal mode, unknown single-`/` commands report an error on STDERR. Lines starting with `//` strip the first `/` and send the remainder literally (`//ttl 30d` -> `/ttl 30d`).

Access labels:
- Room private key + signing identity -> `access=read-write`
- Room private key only -> `access=read-only` (default observer mode when no identity is specified and target is not own inbox)
- Room public key + signing identity -> `access=send-only`
- Room public key only (no signing identity) -> `access=no-access`

### 14.2 STDOUT

When STDOUT is piped/redirected or `--tsv` is passed, `plica open` and `plica log` output fixed 5-column UTF-8 TSV:

```text
<timestamp-us>\t<received-at-us>\t<identity-id-hex>\t<message-id-hex>\t<escaped-text>\n
```

When STDOUT is an interactive TTY (or `--pretty` is passed), messages render in human-friendly multiline blocks (`sender (HH:MM):` or `sender (YYYY-MM-DD HH:MM):` with 2-space indented lines). Both formats default to the full IdentityID. `--alias` uses a unique local name, falling back to the full ID on ambiguity or a 12-char fingerprint for unknown senders. Only use the full ID for automated sender selection.

**Ordering semantics**. By default `plica log` orders and filters by sender timestamp. `--by-received` uses local `(received_at_us, rowid)`, as do history, quotes and message lookup by recency. `--last` is capped at 100,000. Live arrival order is independent of sender time. V1 archives lack original receive times. Import estimates them as `min(msg.timestamp, import_now)`, so restored history may have a different latest attachment.

`log` and list commands open existing databases with `SQLITE_OPEN_READ_ONLY` and leave permissions unchanged. SQLite may create or require WAL/SHM sidecars. History reads trust the local cache. Archive export independently verifies stored messages.

Reversible safe escaping on output: `\` -> `\\`, TAB/LF/CR -> `\t`/`\n`/`\r`; remaining C0, C1, DEL, and Unicode bidi control characters (`U+061C`, `U+200E–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`) escape as `\u{HEX}`. Escaping affects display/TSV only, never signed bytes or archives.

### 14.3 STDERR and Failure Propagation

STDERR carries status, PoW progress, errors, and command feedback—never private keys, redacted secrets, or unverified plaintexts.

In non-interactive piped mode (`!stdin.is_terminal()`), any input error (invalid UTF-8, oversized line, unclosed `/begin` at EOF, STDIN read error) or state-mutating command failure (`/identity`, `/ttl`, `/begin`, `/quote`, `/stdout`, `/editor`, unknown `/` command) **immediately halts processing of subsequent lines** and exits non-zero. A failed send or `UploadUncertain` also stops subsequent sends and exits non-zero. An unresolved receive persistence error (cleared only once a real persistence commit advances at/past the failed cursor), abnormal receive task termination, fatal Relay/TLS error (including WebPKI, Pin, or ALPN failure), or STDOUT `BrokenPipe`/I/O error exits non-zero. Both `plica` and `capsa` share `~/.plica/config.toml` parsing, `allowed_relays` outbound policy, and RFC 4343/5952 normalized certificate pin resolution.

### 14.4 Commands

```text
plica identity|id new [name] [-R|--relay <host:port>] [-t|--ttl <duration>]
plica identity|id remove|rm <id> [--yes]

plica room new [name] [-R|--relay <host:port>] [-t|--ttl <duration>]
plica room remove|rm <id> [--yes]

plica ls|list [-i|--identities | -r|--rooms] [--tsv | --pretty]
plica import <file|-> [name] [-R|--relay <host:port>] [-t|--ttl <duration>]
plica export <target> [--private] [-i|--identity | -r|--room]
plica set <target> [name] [-R|--relay <host:port>] [-t|--ttl <duration>]
          [--clear-name] [--clear-relay] [--clear-ttl] [-i|--identity | -r|--room]
plica rename <target> <new-name> [-i|--identity | -r|--room]

plica send [target] [identity] [-r|--room <id>] [--to <id>]
           [-i|--identity <id>] [-R|--relay <host:port>] [-t|--ttl <duration>] [-m|--memory]

plica [open] [target] [identity] [-r|--room <id>] [--inbox <id>]
             [-i|--identity <id>] [-R|--relay <host:port>]
             [-p|--persistent | -m|--memory] [-a|--alias] [--history <n>]

plica log [target] [-r|--room <id>] [--inbox <id>]
          [--since <ts>] [--until <ts>] [--by-received]
          [-n|--last <n>] [-a|--alias] [--tsv | --pretty]

plica archive export <file> [--room <room-id>] [--since <ts>] [--until <ts>] [--force]
plica archive import <file>

plica-relay serve
```

When piped (or passed `--tsv`), `plica ls` emits canonical 6-column TSV: `<kind>\t<id>\t<role>\t<alias>\t<relay>\t<ttl>` (`kind` is `identity` or `room`, `role` is `private`/`public` or `read-write`/`send-only`, unset fields are `-`). Target and identity selectors accept full 64-char hex IDs, unique short hex prefixes (`>= 4` chars), or local aliases; the union of alias matches and hex-prefix matches MUST resolve unambiguously to a single entity. Normal private key removal requires confirmation, checks persisted `keystore_backend` and `keystore_namespace`, and verifies the stored seed matches the DB public key before deleting.

## 15. Performance and Resource Cost

Each message uploads one encrypted record regardless of participant count. For UTF-8 length $L$ and bucket size $B = \max(256, \operatorname{next\_power\_of\_two}(L))$, envelope size is `6376 + B`.

| Operation | Cost |
| --- | --- |
| Send once | 1 ML-DSA-65 sign, 1 HPKE Seal, 1 `APPEND` |
| Receive once | 1 HPKE Open, 1 ML-DSA-65 verify |
| Relay storage | 1 Envelope + metadata |
| $n$ recipients reading | O($n(6376 + B)$) egress |
| Shared mutable client crypto state | 0 |

For a 100-byte message (padded to 256 bytes, 6,632-byte envelope), at the reference idle storage baseline (1 KiB × 30 d ≈ 0.01–0.1 PC s), 30-day nominal storage PoW is ~0.065–0.65 PC s plus operation, ingress, and dynamic load terms.

## 16. Security Properties

### 16.1 Confidentiality and Authenticity

Message text, sender public key, signature, and timestamp are encrypted inside HPKE (with `MessageID` derived deterministically after decryption). Parties holding only the Room public key cannot decrypt messages. Valid signatures authenticate the holder of the corresponding Identity signing key—not a real-world identity. `plica` provides no user-level ACLs or allowlists.

Room private keys cannot forge Identity signatures; Identity signing keys cannot decrypt Room or inbox messages. `inbox_binding_sig` prevents MITM inbox replacement on public cards.

### 16.2 Key Compromise and Rotation

This static asymmetric model carries explicit semantics:
- Compromising a Room private key exposes all past and future ciphertexts encrypted to that Room that an attacker obtains (including copies captured before Relay expiry).
- New holders of a Room private key can decrypt previously retained Room ciphertexts; V1 provides no automatic forward secrecy (FS) or post-compromise security (PCS).
- Compromising an Identity private key enables forging signatures as that Identity and decrypting its personal inbox (and any Room keys previously sent to that inbox), but does not directly expose other shared Room private keys.
- Manually creating and distributing a fresh Room key protects future messages without retroactively protecting leaked old ciphertexts.
- Security of local plaintext archives depends on endpoint and filesystem protection.

### 16.3 Replay, Availability, and Metadata

Signatures bind `RoomID` to detect cross-Room transplantation; old valid ciphertexts within the same Room may be re-appended (deduplicated locally via `MessageDigest`). Relays may drop, delay, omit, or censor records; independent per-message encryption ensures missing records never break decryption of other messages.

Relays observe `RoomID`/Locator, source IPs, bucketed ciphertext sizes, timestamps, and TTLs. Short-message exact byte lengths are hidden within power-of-two buckets, but coarse bucket classes and cross-Relay Locator reuse remain observable. `plica` does not provide anonymity networks or constant-rate traffic padding.

## 17. Protocol Evolution and Implementation

The official reference implementation is written in **Rust** (`rustls + aws-lc-rs` for `X25519MLKEM768` TLS 1.3, SQLite WAL for local state, OS Keychain for private keys, and lightweight C FFI for `HashWX`). Relay compiles and runs independently of `plica`. Unknown envelope versions MUST be rejected rather than guessed.

## 18. Conformance Tests

Implementations SHOULD verify:

- FIPS 203 / 204 test vectors; 96-byte Identity and 64-byte Room seed round-trips; 6,445-byte public card `inbox_binding_sig` verification and tamper rejection; all four ASCII armor formats.
- Independence of signing, inbox, and Room keys; absence of `inbox_public_key`/`InboxRoomID` from wire `Plaintext`.
- Canonical `IdentityID`, `RoomID`, `MessageID` hashes; big-endian timestamps; raw UTF-8 preservation; short-ID collision handling.
- Pinned PQ HPKE draft vectors and full-chain `plica` Sign-then-Encrypt interop vectors.
- Signature scope, cross-Room transplant rejection, field/padding/AEAD tamper detection, wrong Room key rejection.
- Empty text, 16 KiB limit, invalid UTF-8, emoji, newlines, terminal/bidi control escaping, strict length/version checks.
- Deduplication across duplicate/re-encrypted messages, send-only persistence + read-write dedup, Persistent vs. Memory-only behavior, `plica log` timestamp vs. `--by-received`, contacts CRUD and `--alias`.
- `WAIT` wakeup, `READ(budget=1)` degradation, expired/missing/out-of-order/reset resilience, OS room lock concurrency, piped STDIO error abort and TSV/STDERR separation.

## 19. References and Release Gates

- [FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204 — Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [draft-ietf-hpke-pq-05 — Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05)
- [draft-ietf-hpke-hpke-03 — Hybrid Public Key Encryption](https://datatracker.ietf.org/doc/html/draft-ietf-hpke-hpke-03)
- [RFC 9180 — Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180.html) (background; V1 one-stage KDF follows the pinned drafts above)
- [RFC 4648 — Base-N Encodings](https://www.rfc-editor.org/rfc/rfc4648.html)
- [RFC 3629 — UTF-8](https://www.rfc-editor.org/rfc/rfc3629.html)
- [Relay Protocol Specification](RELAY.md)

## Appendix A. Interoperability Test Vectors

Synthetic `RoomID` and `IdentityID` fixture verifying `MessageID` encoding and SHA-256 hashing:

```text
room_id        = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
identity_id    = 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
timestamp      = 1700000000123456
U64BE          = 00060a2418202240
text           = Hello, Plica!
text_hex       = 48656c6c6f2c20506c69636121
message_digest = 7db6419880d7aeeaa8d8ee1939b3867dfc0d23be03f8bd2996437f6f4333346b
message_id     = 7db6419880d7aeeaa8d8ee1939b3867d
```

Boundary wire lengths and derived `message_id` values for `'a'` repeated `0`, `256`, `257`, and `16,384` bytes (using the same `room_id`, `identity_id`, and `timestamp`):

| `text_length` | `bucket_len` | `signed_bytes` | `Plaintext` | `Envelope` | Relay `Record` | Derived `message_id` (16 B hex) |
| ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 0 | 256 | 2,009 | 5,527 | 6,632 | 6,652 | `e13092610e400c9870fd598a46fa394d` |
| 256 | 256 | 2,265 | 5,527 | 6,632 | 6,652 | `59b11a7f19096e61adba68f095b37641` |
| 257 | 512 | 2,266 | 5,783 | 6,888 | 6,908 | `2f386db9bead5b7440bb6cf06e69383a` |
| 16,384 | 16,384 | 18,393 | 21,655 | 22,760 | 22,780 | `8e6f9378b1490430e6e7e42514f90a21` |

### A.1 Full-Chain Deterministic End-to-End Cryptographic Vector

Deterministic end-to-end vector covering FIPS 204 ML-DSA-65 (deterministic mode `rnd = 0^32`), FIPS 203 ML-KEM-768, Identity public card signing (`ctx = "Plica/1/identity-inbox"`), message signing (`ctx = "Plica/1/signature"`), 256-byte bucket padding, and `draft-ietf-hpke-pq-05` one-stage PQ HPKE (`KEM=0x0041, KDF=0x0011, AEAD=0x0002`). Verified directly by `cargo test -p plica-protocol full_chain_deterministic_e2e_interop_vector --locked`:

```text
identity_seed (96B) = 000102...5f   (ML-DSA-65 xi = 00..1f, ML-KEM-768 d||z = 20..5f)
room_seed     (64B) = 606162...9f   (ML-KEM-768 d||z = 60..9f)
hpke_encap_m  (32B) = a0a1a2...bf
timestamp_us        = 1700000000123456
text                = "Hello, Plica!" (13 bytes -> bucket_len = 256)

identity_id            = d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9
inbox_room_id          = 2b84ca051e50f7bc2608a028204c278df7bd8e395e6266985df5f22e3a64bd1a
sha256(public_card)    = 27fd068134cf32b9a1d85d5ddac1eb4b1dd57b0feb140516db2950b515037d34 (6,445 bytes)
room_id                = 2d8e7b15778d1ebafe8679ca00b6830fce21c17fdbab62f7399a1dc279e8d239
message_digest         = 74130564f7de06656ee46e2b85819fa3e58436a2ad0c9e24582bc1d3159ae544
message_id             = 74130564f7de06656ee46e2b85819fa3
sha256(signed_bytes)   = 6fe296a3c665648e3665d52bc1f0ac090cfec71d054d8e1520aed9cc02e737ef (2,022 bytes)
sha256(signature)      = eabec8216efbcf905a552fb8df2304023cb078d3791c2f30ae31af6ea412b269 (3,309 bytes)
sha256(raw_plaintext)  = 80ee96c264452144451df8845621191bdc61fb5ae91cff61b6dcb41eafdbfca3 (5,527 bytes)
sha256(hpke_enc)       = f2e80d80ad7dd5d28b03e9686b245fe5462d059b095e7781fc448cf14cae8ebf (1,088 bytes)
sha256(envelope)       = 4196e7e3828161f620eff74e3e42946f81266531802f12ad941e2e59fb1f46fd (6,632 bytes)
```

Cross-implementation release sign-off should pair this vector with independent external implementations and official FIPS 203 / 204 / PQ HPKE vectors.

---

# capsa Protocol & CLI Specification

**Version:** 1.0-rc.3

**Date:** 2026-12-12  
**Status:** Release Candidate

`capsa` is a minimal, end-to-end encrypted ephemeral file-drop protocol and standalone CLI built on [Relay V1](RELAY.md) (*capsa*: Latin for a sealed scroll box, complementing the folded correspondence protocol [plica](PLICA.md)).

`capsa` and `plica` are completely decoupled: Relay sees only opaque byte chunks on a random Locator; `capsa` encrypts and chunks any file or STDIN byte stream onto a Relay and prints a self-contained URI; integration with `plica` works purely through standard UNIX pipes and `plica open`'s `/stdout` command.

---

## 1. Design Goals & Principles

- **Single strong random encryption + per-chunk URI content commitment (no weak passphrases)**: Each upload generates a fresh 256-bit random `master_key` from the OS CSPRNG via `ChunkSealer::create_drop`, hashes each chunk's plaintext with SHA-256 in a single pass, stores all `chunk_hashes` inside the encrypted trailing Manifest, and encodes `manifest_hash = SHA256(encoded_manifest)` directly into the `capsa://` URI (library APIs prevent constructing multiple sealers from the same key). No user-chosen passphrases are offered, eliminating weak passwords and shell-history leaks. **Strong content binding across both STDOUT streaming and file writes**: when a URI is shared over `plica`, the `plica` signature authenticates *who shared the URI*, while the URI's 256-bit `manifest_hash` cryptographically pins the unique valid Manifest and every chunk's SHA-256. Downloaders fetch and verify the trailing Manifest first and check `SHA256(chunk_plaintext) == manifest.chunk_hashes[i]` before emitting a single byte—so even when multiple group members hold the same URI, another holder cannot inject a forged Manifest or forged data chunks into `capsa info`, atomic file writes, or piped STDOUT streams. When extracting URIs automatically in a group Room, match the verified full IdentityID without `-a`. Local aliases are only for display. For additional asymmetric protection, compose externally via pipes (`gpg` / `age`).
- **Single-pass streaming and bounded buffers**. Uploads queue up to two chunks in addition to the reader, producer and active transfer buffers. Downloads use response pages up to 4 MiB. The chunk-hash table is bounded by 512 KiB. These are buffer sizes, not process RSS limits.
- **Zero-trust Relay & strict integrity**: Relay learns neither content, filename, nor `master_key`. Any missing chunk, reordering, truncation, cross-file splice, or foreign junk injected onto the Locator is detected and rejected.
- **Zero copy-paste composition**: `capsa get` and `capsa info` extract the latest `capsa://` URI directly from STDIN (such as 5-column TSV from `plica log --by-received`).

---

## 2. URI Specification & Stream Extraction

### 2.1 Canonical Syntax

```text
capsa://<host:port>/<key_b64url>.<manifest_hash_b64url>[#<cert_pin_hex>]
```

| Component | Constraint |
| --- | --- |
| Scheme | Lowercase ASCII `capsa://` |
| `<host:port>` | Relay endpoint (DNS hostname, IPv4, or `[IPv6]:port`, chars `[A-Za-z0-9.\-:\[\]]`) |
| `<key_b64url>` | RFC 4648 base64url (no `=` padding) of 32-byte `master_key`, **exact length 43 chars** (`[A-Za-z0-9_-]`) |
| `.<manifest_hash_b64url>` | Dot-separated RFC 4648 base64url (no `=` padding) of 32-byte `SHA256(encoded_manifest)`, **exact length 43 chars**, where `encoded_manifest` is the exact Section 4.2 binary `CapsaManifest` **prior to AEAD encryption** |
| `#<cert_pin_hex>` | Optional 64-char lowercase hex SHA-256 fingerprint of the Relay leaf certificate DER |

### 2.2 Stream Extraction from Text / TSV

When `capsa get` or `capsa info` receives no positional URI (or `-`), it reads UTF-8 text from STDIN line-by-line (capped at 1 MiB per line to prevent OOM) and scans all `capsa://` tokens matching Section 2.1:

- Host and port MUST be a valid `SocketAddr` (with balanced `[IPv6]:port`) or valid DNS hostname + port `1..=65535`, normalized per RFC 4343 / RFC 5952; path MUST be exact `<43-char key>.<43-char manifest_hash>`; any trailing `#` MUST be followed by a complete 64-char lowercase hex pin. Candidate tokens are delimited by whitespace, control chars, `\`, quotes, brackets, `,`, `;` and validated through the exact same `CapsaUri::parse` parser.
- By default, the **last** matching URI is selected (pipe from `plica log --by-received` for stable receive order); `--all` deduplicates in O(N) order of appearance (capped at 10,000 unique URIs).

### 2.3 Local Certificate Pin Precedence

`capsa` shares `~/.plica/config.toml` (`[relays."<endpoint>"].pin`) with `plica` (unreadable files, TOML parse errors, or case-normalized conflicting pins fail explicitly):

- Endpoints are normalized per RFC 4343 / RFC 5952 before lookup so DNS case variants cannot bypass local pins.
- If a local pin exists and the URI carries a **different** `#pin`, the client MUST reject the connection (`PinConflict`).
- If a local pin exists and the URI carries no pin or the same pin, the local pin is enforced.
- Only when no local pin exists for that normalized endpoint is a URI `#pin` adopted (zero-config self-signed Relay support).

---

## 3. Key Derivation & Chunk AEAD Format

### 3.1 Domain-Separated Key Derivation

Each `put` draws a fresh 32-byte `master_key` from the OS CSPRNG (256 random bits, with idealized generic quantum search on the order of 2^128 queries) and derives:

```text
locator      = SHA256("capsa/1/locator"      || master_key)          // 32 bytes (Relay Locator)
aead_key     = SHA256("capsa/1/aead-key"     || master_key)          // 32 bytes (AES-256-GCM key)
nonce_prefix = SHA256("capsa/1/nonce-prefix" || master_key)[0..4]    // 4 bytes
```

Relay receives only `locator`, never `master_key`, `aead_key`, or `nonce_prefix`.

### 3.2 Chunk Record Wire Format

Each Relay Record payload uses big-endian integers:

```text
CapsaRecord {
    version:u8                  // fixed 0x01
    kind:u8                     // 0x01 = DataChunk, 0x02 = FinalManifest
    chunk_index:u64             // DataChunk: 0, 1, ..., N-1; FinalManifest: N
    ciphertext_and_tag:bytes[]  // AES-256-GCM ciphertext + 16-byte authentication tag
}
```

- **96-bit Nonce**: `nonce = nonce_prefix[0..4] || U64BE(chunk_index)`. Monotonic `ChunkSealer` guarantees strictly increasing unique `chunk_index` per `master_key`, capping data chunks at **16,384** per single-key drop (`<= ~16 GiB` at 1 MiB/chunk, keeping maximum Manifest size `<= 524,593` bytes so it fits comfortably inside Relay's default 1 MiB record limit).
- **Associated Data (AAD, fixed 53 bytes)**:
  ```text
  AAD = "capsa/1/aad" || locator[32] || version:u8 || kind:u8 || U64BE(chunk_index)
  ```
- **Per-chunk framing overhead**: `10-byte header + 16-byte GCM tag = 26 bytes`.

---

## 4. Adaptive Chunking & Encrypted Manifest

### 4.1 Adaptive Chunking

Before uploading, the client queries Relay `PARAMS` for `max_record_len` and `max_ttl`:

1. Reject if `ttl == 0`, `ttl > max_ttl`, or `max_record_len < 1024` (never silently shorten TTL). Pre-check maximum chunks whose trailing Manifest fits in `max_record_len`: Manifest wire size is `26 + 50 + name_utf8.len() + 32 * N`, requiring `N <= min(16,384, floor((max_record_len - 76 - name_utf8.len()) / 32))`. Known-size files exceeding this limit fail before chunk 0 (zero wasted PoW/bandwidth); unknown-length STDIN streams abort before uploading any over-limit chunk.
2. Maximum plaintext per data chunk:
   ```text
   chunk_plain_max = min(max_record_len, 1 MiB) - 26
   ```
   Under default Relay limits (`max_record_len = 1 MiB`, `max_read_budget = 4 MiB`), files `<= 1,048,550` bytes need just **1 data chunk + 1 trailing Manifest**.
3. **Non-empty chunks & canonical empty-file encoding**: Every data chunk (`kind = 0x01`) MUST contain `>= 1` plaintext byte. Empty files (0 bytes) MUST be encoded as 0 data chunks + 1 Manifest at `chunk_index = 0` (`total_bytes = 0, total_chunks = 0, sha256 = SHA256("")`). Decoders enforce `total_bytes >= total_chunks` and reject 0-byte data chunks.

### 4.2 Trailing Encrypted Manifest

Only after all data chunks upload **and the input source reports an explicit clean EOF (plus exact byte-count match when input size is known)** does the client encode `encoded_manifest`, compute `manifest_hash = SHA256(encoded_manifest)` for the URI, and upload `kind = 0x02, chunk_index = total_chunks`:

```text
encoded_manifest = CapsaManifest {
    total_bytes:u64                  // total plaintext bytes
    total_chunks:u64                 // data chunk count N (0..=16,384; must equal Manifest chunk_index)
    sha256:bytes[32]                 // whole-file SHA-256
    name_len:u16                     // 0..=255
    name_utf8:bytes[name_len]        // optional strictly sanitized single-segment filename
    chunk_hashes:bytes[32 * N]       // ordered per-chunk plaintext SHA-256 digests (32 B each)
}
```

**Filename safety rules**: Encoders, decoders, and disk writers enforce a single cross-platform safe filename component—rejecting `/`, `\`, `:` (Windows drive letters & ADS), `<`, `>`, `"`, `|`, `?`, `*`, NUL, control characters, Unicode bidi control characters (`U+061C`, `U+200E–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`), trailing dots/spaces, empty names, `.`, `..`, Windows reserved device names (`CON`/`PRN`/`AUX`/`NUL`/`COM1`–`COM9`/`LPT1`–`LPT9`, with or without extensions), and names `> 255` UTF-8 bytes.

---

## 5. Verification, Info Probing, and Atomic File Output

### 5.1 Streaming Download (`get`)

1. **Manifest-first verification**: Execute bounded reverse `READ` (shared with `info`) to locate and verify `SHA256(encoded_manifest) == uri.manifest_hash`, `chunk_index == manifest.total_chunks <= 16,384`, structural consistency (`total_bytes >= total_chunks`, `total_bytes <= total_chunks * (1 MiB - 26)`, `total_bytes <= MAX_DROP_TOTAL_BYTES`, empty file empty digest), and `manifest.total_bytes <= byte_cap` (`--max-bytes`). Empty files (`total_chunks == 0`) return immediately after digest verification.
2. **Forward streaming, unified floor-reaching shrink & budgets**:
   - Start at 64 KiB pages, adaptively doubling up to `min(max_read_budget, 4 MiB, affordable_read_budget(max_pow_attempts / 4))`.
   - Forward and reverse `READ` share the same floor-reaching shrink policy: on PoW `BudgetExceeded`, halve from the actual transmitted page budget and drop explicitly to `min_required_budget` / `1` on the final step; at the floor or on transient `ERR_BUSY`/disconnect, retry with jittered exponential backoff and fresh TLS reconnect as needed. Uploads retry pre-`READY` disconnects and `ERR_BUSY` (never `UploadUncertain`) within the single per-chunk `--max-pow` budget. Whenever `cursor` advances, reset `min_required_budget = 1`. Foreign records `> 1 MiB` on larger-limit Relays are zero-allocation discarded in the wire decoder with `payload_discarded = true`.
   - **Split page & cumulative resource budgets**: Progress pages are naturally bounded by `manifest.total_chunks <= 16,384`; non-progress pages (`MORE`, `NEED_BUDGET`, skips/duplicates) are capped separately at `16,384`; total scanned records at `131,072`; authentication / non-data-chunk / hash-mismatch failures at `10,000`. The `--max-bytes` limit applies per file. `--max-total-bytes` limits combined plaintext across a command. In addition, `capsa get` enforces one cross-reconnect cumulative budget ledger (shared across all URIs under `--all`) checked **before** (including after `PARAMS` refresh and `INSUFFICIENT_WORK`, prior to PoW) and **during** every operation:
     - **Cumulative wire response bytes (`--max-wire-bytes`)**: accounts decrypted TLS application response bytes (excluding TCP/TLS handshakes and client request headers), clamping and pre-checking each `READ` against the exact mutually-exclusive `READ_RESULT` ceiling `max(26, 18 + B)` so PoW is never wasted on truncated frames.
     - **Cumulative PoW attempts (`--max-total-pow`)**: clamps each solve and settles actual attempts via an RAII guard even on cancel/timeout/dropped futures.
     - **Overall wall-clock deadline (`--timeout`, default `2h`)**: single overflow-checked absolute deadline spanning stdin URI scanning, connect, reconnect, `PARAMS`, PoW, all `READ`s, and post-write/post-sync pre-publish checks.
   - Blocked Unix stdout pipes use 50 ms `poll(POLLOUT)` + descriptor-specific `<= PIPE_BUF` (capped at 4096 B) writes returning a non-retrying application cancel error distinct from transient OS `EINTR` (preventing `Write::write_all` spin loops) so `SIGINT` and `--timeout` terminate promptly without printing `verified`.
3. **Verify-before-write per chunk**: Before decrypting, verify record length `<= 1 MiB` and `chunk_index < 16,384`. After AEAD + AAD verification:
   - Decryption errors, non-data chunks, or out-of-range indexes increment `auth_failures` and are ignored.
   - `chunk_index < expected_index`: idempotent duplicate ignore (still counted in total scanned records).
   - **Per-chunk content check**: verify `SHA256(chunk_plaintext) == manifest.chunk_hashes[chunk_index]` BEFORE gap checks or emitting any byte; forged chunks increment `auth_failures` and are skipped.
   - `chunk_index > expected_index`: abort immediately (`MissingChunk`).
   - `chunk_index == expected_index`: check cumulative byte bounds, update incremental SHA-256, write verified plaintext, and increment `expected_index`.
   - Once `expected_index == manifest.total_chunks`, verify `written_bytes == manifest.total_bytes` and whole-file SHA-256, flush, re-check cancel/timeout, and return (`expires_at` = earliest expiry across all chunks and Manifest).
4. Reaching `BOUNDARY` before receiving all chunks fails with an error.

### 5.2 Lightweight Metadata Probe (`info`)

`capsa info` may receive encrypted data records on the same page as the Manifest. It shares bounded reverse `READ` (`DIR_BACKWARD`, starting at affordable budget capped at 4 KiB, shrinking down to `1` on PoW cap, up to 64 pages; temporarily expanding up to `MAX_MANIFEST_WIRE_BYTES = 524,639` on `NEED_BUDGET` or skipping larger records via `blocked_sequence`). Column 4 reports the **Manifest record's own expiry** (earlier data chunks may expire sooner). To avoid leaking secret keys into logs, column 6 outputs the normalized Relay endpoint:

```text
<filename>\t<total_bytes>\t<total_chunks>\t<manifest_expires_at>\t<sha256_hex>\t<relay_endpoint>
```

### 5.3 Atomic File Output & No-Clobber

On Windows, a synchronous stdout write may block beyond the deadline. The client checks cancellation and time limits before and after the write. Use file output for unattended binary downloads. Windows file output uses path-based parent validation, hard links for no-overwrite, and rename for replacement. It requires a trusted directory and compatible filesystem. The client syncs the file before publication. Parent directory sync and directory-fd protection are Unix-specific.

When writing with `-o <path>` or `-O <dir>`:
- **Unix directory-fd race-free commit**: Pin the target parent directory fd (`O_DIRECTORY | O_CLOEXEC`) and `(st_dev, st_ino)`, create a hidden private temp file `.capsa.tmp.<pid>.<seq>` via `openat(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)`, pre-check target existence right after fetching Manifest, write/verify/fsync, then publish via `linkat` + `unlinkat` (default atomic no-clobber) or `renameat` (`-f / --force`) and `fsync(dir_fd)` (reporting a distinct `PostCommitSyncFailed` if directory fsync fails after publication).
- **Cross-platform cleanup & trust assumptions**: An RAII guard removes the temp file on any error, cancel, or panic (leftover `.capsa.tmp.*` files after `SIGKILL`/power loss require manual cleanup). Unix locks temp files to `0o600`; Windows inherits target directory ACLs (place downloads inside a user-private directory). With `-O <dir> --force`, sanitized remote filenames may overwrite existing files inside `<dir>`; avoid `--force` or use a dedicated empty directory for untrusted senders.
- If the Manifest omits a filename under `-O <dir>`, fallback name is `capsa-<first-12-hex-sha256>.bin`.

---

## 6. CLI Usage & Composition with `plica`

`capsa` reads defaults (`default_relay`, `default_ttl`, `allowed_relays`, `[relays."<endpoint>"].pin`, `max_pow_attempts`) from `~/.plica/config.toml` (honoring `PLICA_HOME`), falling back to built-in defaults only on `NotFound`. Outbound Relay destinations may be restricted via `allowed_relays`, `--pinned-only`, or `--allow-relay <host:port>`.

```sh
# 1. Upload a file or pipe stream (clean capsa:// URI on STDOUT, summary on STDERR)
capsa put ./archive.tar.gz -R relay.example:7443 -t 2h
tar czf - ./project | capsa put -t 1h -n project.tar.gz

# 2. Share directly inside an interactive `plica open` session
/stdout capsa put ./photo.png -t 24h
Taken today
/end

# 3. Inspect, download, or stream-filter directly from `plica log --by-received`
plica log family --by-received -n 10 | capsa info
plica log family --by-received -n 10 | capsa get -O ./downloads
plica log family --by-received -n 10 | capsa get --max-bytes 104857600 --max-wire-bytes 134217728 --max-total-pow 20000000 --timeout 5m | grep ERROR
# Set EXPECTED_ID to a verified full sender ID and configure the Relay pin locally.
plica log family --by-received -n 20 --tsv | awk -F'\t' -v id="$EXPECTED_ID" '$3==id {print $5}' | capsa get --pinned-only -O .
plica log family --by-received -n 20 | capsa get --all -O ./downloads

# 4. Compose with external encryption (capsa hides outer GPG headers too)
gpg -er Bob < secret.pdf | capsa put -t 1d
plica log family --by-received -n 5 | capsa get | gpg -d > secret.pdf
```

---

## 7. Security Properties & Boundaries

- **Observable metadata & Relay privacy**: Relay sees source IPs, random `locator`, record headers (`version`, `kind`, `chunk_index`), chunk count, approximate ciphertext lengths (including unpadded Manifest filename length), and access timestamps—never content, filename characters, or participants. Because the URI's `<host:port>` chooses which Relay the downloader contacts, an untrusted URI pointing to an attacker-controlled Relay can expose the downloader's IP; use `allowed_relays` / `--pinned-only` for automated downloads.
- **Bearer URI & argv visibility**: Anyone possessing a `capsa://` URI can decrypt and download the drop until expiry; transmit URIs only over end-to-end encrypted channels such as `plica`. Prefer piping URIs via STDIN over passing them in `argv` on shared machines.
- **No bucket padding**: To avoid bandwidth bloat on large files, `capsa` does not pad chunks; ciphertext lengths reflect plaintext lengths (+26 bytes).
- **STDOUT streaming & TTY protection**: Writing to an interactive STDOUT TTY without `-o`/`-O` requires explicit `--raw` to prevent terminal escape-sequence injection. Every streamed chunk is AEAD-authenticated AND verified against `manifest.chunk_hashes[i]` prior to emission; if later chunks are missing/expired, `capsa` exits non-zero. Use `-o`/`-O` for all-or-nothing atomic visibility.
- **Ephemeral semantics**: Relays provide no permanent availability guarantee; choose TTLs with adequate margin and keep local backups of important files.

---

## Appendix A. Deterministic Test Vector

Cross-verified between Rust `capsa` and independent OpenSSL 3:

- `relay` = `relay.example.com:7443`
- `master_key` = `01` × 32 bytes (`0101010101010101010101010101010101010101010101010101010101010101`)
- Single chunk plaintext = ASCII `hello capsa` (11 bytes), `filename` = `hello.txt`

```text
locator          = b530e4ef3015ea975cb32111df5c4076cd51cc07f1906a94a8c68cb7e2cae307
aead_key         = 20ef86d7640c70ff4061e45f04bcb5f09394ded85eedd9a468aa37757af78dbe
nonce_prefix     = bdff2b59
chunk_0_sha256   = afd8482d0dacf1fa3fbed0fc84691bc05200a82668891ce6359024b4f8e0d909
encoded_manifest = 000000000000000b0000000000000001afd8482d0dacf1fa3fbed0fc84691bc05200a82668891ce6359024b4f8e0d909000968656c6c6f2e747874afd8482d0dacf1fa3fbed0fc84691bc05200a82668891ce6359024b4f8e0d909
manifest_hash    = 0644ce8fa964df9fcc8ac936146a4ec9bde76a6c3867eeb711af86fa1446ee3b
uri              = capsa://relay.example.com:7443/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE.BkTOj6lk35_Misk2FGpOyb3namw4Z-63Ea-G-hRG7js
data_0_aad       = 63617073612f312f616164b530e4ef3015ea975cb32111df5c4076cd51cc07f1906a94a8c68cb7e2cae30701010000000000000000
data_0_record    = 01010000000000000000f04c303c30a2c0f34db2b8d8d45e92ce9a79117993c5693dcc5616
manifest_aad     = 63617073612f312f616164b530e4ef3015ea975cb32111df5c4076cd51cc07f1906a94a8c68cb7e2cae30701020000000000000001
manifest_record  = 0102000000000000000146d1aad0f09ae1930367e9780941031aca509577a714982bf3ac6b48e82af59ce464464743f5b98df4d224b95e009a4492b0785f78ac0c9ed3967d372b619666ddfacd389193a09b6918d31b20ea9c49f10f63662f647acdf97c004309c6412332f4952574d37cd961b64b
```
