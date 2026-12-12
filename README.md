# plica

**Signed by identities. Sealed for rooms. Carried by relays.**

`plica` is a minimal, post-quantum encrypted correspondence suite built on permissionless, proof-of-work-priced ephemeral storage—designed for the UNIX terminal and standard STDIO pipes.

No accounts. No phone numbers. No user directories. No ratchets, sessions, or group servers.

## Components

This workspace builds three standalone binaries:

| Binary | Role |
| --- | --- |
| `plica` | Post-quantum encrypted correspondence CLI (**ML-DSA-65** signatures + **ML-KEM-768 / SHAKE256 / AES-256-GCM** PQ HPKE + bucket padding), local SQLite WAL history, OS keystore integration, and interactive / piped STDIO sessions |
| `plica-relay` | Stateless-client, content-blind ephemeral byte storage server over **TLS 1.3 (`X25519MLKEM768` + `TLS_AES_256_GCM_SHA384`, ALPN `relay/1`)** protected by dynamic **HashWX** Proof of Work, `WAIT` long-polling, and SQLite (plus experimental PostgreSQL) storage |
| `capsa` | Decoupled end-to-end encrypted ephemeral file-drop CLI on Relay V1 (fresh 256-bit random key + per-chunk SHA-256 manifest commitment in `capsa://` URIs) designed to compose with `plica` via standard pipes |

## Highlights

- **Post-quantum end to end**: FIPS 204 ML-DSA-65 message & inbox-binding signatures, FIPS 203 ML-KEM-768 + `draft-ietf-hpke-pq-05` one-stage HPKE envelopes, and RFC 10024 `X25519MLKEM768` hybrid post-quantum TLS 1.3 transport.
- **UNIX-first STDIO**: Interactive terminal sessions with history, external editor (`/editor`), safe command capture (`/stdout`), and short commands—or clean 5-column TSV streams (`plica open`, `plica log`) that plug straight into `grep`, `awk`, and `capsa`.
- **Content-blind Relays**: Relays see only opaque records on 32-byte Locators and dynamic HashWX PoW—never identities, room membership, plaintext, or filenames.
- **Portable & auditable local state**: Private seeds default to the OS keychain. SQLite WAL stores verified messages. Portable archive export and import both recheck signatures.

## Platform support

macOS, Linux and Windows x64 share the same V1 wire formats and cryptographic checks. The command examples below use a Unix shell. On Windows, keep state and downloads in directories protected by your account's ACLs. Use `capsa get -o` for binary output, especially when a downstream program might stop reading. See [Windows behavior and limits](docs/MANUAL.md#windows-behavior-and-limits).

## Quick Start

### Install or Build

Download a prebuilt archive from [Releases](https://github.com/EvensonCalder/plica/releases) (macOS, Linux, Windows), or build from source with Rust 1.97+:

```sh
cargo build --release --bins --locked
# Binaries are placed in target/release/{plica,plica-relay,capsa}
```

### 2-Minute Local Demo

```sh
# 1. Start a local Relay (generates a self-signed cert and prints its SHA-256 pin)
plica-relay serve --listen 127.0.0.1:7443 --db ./relay.db

# 2. Generate your identity and a shared room
plica identity new
plica room new

# 3. Label them with local contact aliases and bind the Relay endpoint + pin
plica contact set <your-identity-id> me
plica contact set <room-id> notes --relay '127.0.0.1:7443#<pin-from-relay-stderr>'

# 4. Open the room interactively (shorthand for `plica open notes me`)
plica notes me

# 5. Share an encrypted file from inside the session
#    /stdout capsa put ./report.pdf -R '127.0.0.1:7443#<pin-from-relay-stderr>' -t 24h
#    /end
# After /quit, retrieve the latest attachment from this private demo room.
# For a shared room, filter by verified full IdentityID first (see the manual).
plica log notes --by-received -n 10 | capsa get -O ./downloads
```

## Documentation

- [**User Manual (`docs/MANUAL.md`)**](docs/MANUAL.md) — installation, daily workflows, interactive commands, scripting, `capsa` file sharing, backups, configuration, and self-hosting `plica-relay`
- [**Relay V1 Specification (`docs/RELAY.md`)**](docs/RELAY.md) — wire protocol, dynamic Q32.32 PoW pricing, HashWX binding, `APPEND`/`READ`/`WAIT`, server & client requirements
- [**plica V1 Specification (`docs/PLICA.md`)**](docs/PLICA.md) — cryptography, wire envelopes, ASCII armor, local storage, portable archives, STDIO contract, and deterministic test vectors
- [**capsa V1 Specification (`docs/CAPSA.md`)**](docs/CAPSA.md) — `capsa://` URI format, per-chunk AEAD & manifest commitment, streaming budgets, and atomic file writes
- [**Combined V1 Specification (`docs/SPEC.md`)**](docs/SPEC.md) — single-file generated combination of all three specs (`python3 scripts/gen-spec.py --check`)

## Status & Security Notes

- Current release candidate: **`0.1.0-rc.2`**.
- `plica` uses static asymmetric Room keys (no automatic forward secrecy or ratchets—manual key rotation creates a fresh Room) and does not hide network-level metadata (source IPs, bucketed envelope sizes, or Locator access timing). See [docs/PLICA.md §16](docs/PLICA.md#16-security-properties) and [docs/CAPSA.md §7](docs/CAPSA.md#7-security-properties--boundaries).
- The PostgreSQL backend for `plica-relay` (`--postgres-url` / `PLICA_RELAY_POSTGRES_URL`) is **experimental**; default SQLite is the primary V1 backend.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

`plica-pow` statically compiles and links vendored `tevador/hashwx` v1.0.0 under **LGPL-3.0-only**; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for license notices and relinking instructions.
