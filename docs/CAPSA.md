# capsa Protocol & CLI Specification

**Version:** 1.0-rc.2  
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
