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
