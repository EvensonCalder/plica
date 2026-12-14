# plica User Manual

This manual covers day-to-day usage of `plica`, `capsa`, and `plica-relay`. For normative wire formats and cryptographic details, see [`docs/PLICA.md`](PLICA.md), [`docs/RELAY.md`](RELAY.md), and [`docs/CAPSA.md`](CAPSA.md).

---

## 1. Installation

### Prebuilt Binaries

Download the archive for your platform from the GitHub Releases page, verify `SHA256SUMS.txt`, extract, and place `plica`, `plica-relay`, and `capsa` on your `PATH`.

### Building from Source

Requirements:
- Rust toolchain **1.97+** (edition 2024)
- A C compiler (`cc` / `clang` / `gcc` / MSVC) for vendored `hashwx` and `aws-lc-rs`

```sh
cargo build --release --bins --locked
```

This builds:
- `target/release/plica`
- `target/release/plica-relay`
- `target/release/capsa`

Verify versions:

```sh
plica --version
plica-relay --version
capsa --version
```

### Windows behavior and limits

The Windows x64 build includes all three programs. It uses the same V1 encryption, signature and attachment checks as the Unix builds. Platform-specific behavior matters in four places.

| Area | Windows behavior |
| --- | --- |
| Credentials and plaintext | Keep `PLICA_HOME`, Relay TLS keys, archives, editor drafts and downloads in private directories. Files inherit access control lists (ACLs). Windows Credential Manager protects private seeds by default. Unix mode checks such as `0600` and the private-export check on redirected files apply only on Unix. |
| Pipelines | `/stdout` invokes `cmd /C`. Shell quoting and tools such as `awk` depend on the shell. For binary files use `capsa get -o report.pdf`. A synchronous write to a stalled Windows pipe can delay Ctrl+C and timeout handling until the write returns. |
| File publication | Use a trusted local directory. Default no-overwrite publication uses a hard link and can fail on filesystems without hard-link support. Forced replacement uses rename. Windows lacks the Unix directory-handle checks used here against concurrent path changes. |
| Shutdown and recovery | Use Ctrl+C to stop the Relay gracefully. SIGTERM handling is Unix-specific. Files are flushed before publication. The Windows build does not flush the parent directory after publishing a file, so a sudden power loss can affect the final directory entry. Relay `STORED` follows its own database commit rules. |

---

## 2. Core Concepts

| Concept | What It Is | How You Use It |
| --- | --- | --- |
| **Identity** | Your ML-DSA-65 signing key pair + personal ML-KEM-768 **Inbox** key pair | Signs outgoing messages; its public card lets others verify your messages and send direct messages to your personal inbox (`plica send bob me` / `plica me`) |
| **Room** | An ML-KEM-768 key pair (`RoomID` = SHA-256 of public key) | Anyone with the **public key** can send; anyone with the **private key** can decrypt and read (`plica family me`) |
| **Relay** | Content-blind PoW-priced temporary storage server (`plica-relay`) | Holds encrypted envelopes for a requested TTL; switch Relays freely without changing keys |
| **`capsa`** | Companion encrypted ephemeral file-drop CLI | Encrypts files/streams with a random 256-bit key, uploads to a Relay, and emits a `capsa://` URI |

---

## 3. Getting Started: First Conversation

### Step 1: Create Your Identity

```sh
plica id new me
# Creates your Identity, labels it `me`, and prints its 64-char hex IdentityID
```

Export your public card (safe to share publicly):

```sh
plica export me > me.pub.key
```

### Step 2: Import a Friend's Public Card

After receiving `bob.pub.key` out of band (and verifying the `IdentityID` fingerprint):

```sh
plica import bob.pub.key bob
```

`plica import` automatically detects whether the armor file is an Identity or Room (public or private) and optionally assigns a local alias, default Relay (`-R`), and default TTL (`-t`).

### Step 3: Create a Shared Room and Share Its Key

```sh
plica room new family -R 'relay.example.com:7443'
```

Inspect all local Identities and Rooms at any time with `plica ls` (pretty overview on a TTY, 6-column TSV `<kind>\t<id>\t<role>\t<alias>\t<relay>\t<ttl>` when piped):

```sh
plica ls
# Update an alias or per-target Relay/TTL later:
plica rename family home
plica set home -R 'relay.example.com:7443' -t 7d
```

The Room private key gives its holder access to all retained messages in this Room. Verify Bob's encryption key independently. In Bash, use GnuPG with Bob's verified full OpenPGP fingerprint in `BOB_GPG_FINGERPRINT`. The following pipeline writes only encrypted output. Check that it succeeded before sharing the file.

```bash
set -o pipefail
umask 077
plica export family --private |
  gpg --encrypt --recipient "$BOB_GPG_FINGERPRINT" --output family.plica.gpg
```

Deliver `family.plica.gpg` over an authenticated channel. Bob can import directly from stdin and label/bind the Relay in one command. Compare the resulting RoomID with the sender over an independent trusted channel before use.

```bash
set -o pipefail
gpg --decrypt family.plica.gpg | plica import - family -R 'relay.example.com:7443'
```

`plica import -` accepts one bounded armored credential. Avoid redirecting `plica export --private` into an ordinary file. The shell creates that file with its own permissions. On Unix, private export refuses a regular stdout file with group or other permissions.

**History and replay.** Sending a raw key as an inbox message can put it in plaintext history and archives on either side. `--memory` keeps this session's messages and cursor in RAM. A later persistent session or rescan can fetch and store the same message while the Relay retains it. Terminal recordings and downstream programs can also retain it.

### Step 4: Chat

```sh
# Shorthand (equivalent to: plica open family me --alias)
plica family me -a
```

When opened on an interactive terminal:
- The last 5 messages (configurable via `open_history_lines` or `--history N`) are displayed automatically.
- Type a line and press Enter to send. Blank lines are ignored in normal TTY mode so you don't send accidental empty messages.
- Use Up/Down arrows for input history and standard line editing.

---

## 4. Daily `plica open` Reference

### Invocation & Shorthands

```sh
# Full form
plica open --room family --identity me --relay relay.example.com:7443 --alias

# Shorthand forms
plica family me                  # Open room `family` as `me`
plica family me -a               # Same, rendering contact aliases locally
plica family                     # Open `family` using `default_identity` (or observer mode if unset)
plica me                         # Open your own personal inbox (defaults to your own identity)
plica open --inbox bob -i me     # Open Bob's inbox in send-only mode
plica family me --memory         # Session messages and cursor stay in RAM, /editor disabled
plica family me --history 20     # Replay last 20 local messages on startup
```

All target and identity arguments accept a full 64-char hex ID, an unambiguous hex prefix (`>= 4` chars), or a local contact name.

### Access Modes

At startup and in `/status`, `plica` prints your exact access level to STDERR:

| Label | Meaning |
| --- | --- |
| `access=read-write` | You have the Room private key AND an active signing identity |
| `access=read-only` | You have the Room private key, no active signing identity (observer mode; switch with `/id <name>`) |
| `access=send-only` | You have only the Room/inbox public key AND an active signing identity |
| `access=no-access` | You have only the Room public key and no active signing identity (use `/id <name>` to enable sending) |

### Interactive Commands

| Command | Shortcut | Description |
| --- | --- | --- |
| `/help` | `/?` | Print width-adapted command help |
| `/status` | `/s` | Show RoomID, `access=...`, Relay, IdentityID, TTL, `conn=...`, and cursor |
| `/begin [marker]` | `/b` | Start multiline draft; finish with `/end` (or exact custom `marker`, e.g. `/b EOF`) |
| `/cancel` | `/c` | Discard current default multiline draft |
| `/editor` | `/edit`, `/e` | Edit current draft in your configured editor (`config.toml` → `$VISUAL` → `$EDITOR` → `vi`; disabled in `--memory`) |
| `/stdout <cmd>` | `/o` | Run local command (TTY default; requires `--allow-stdout-cmd` on pipes), preview redacted output, load into multiline draft (empty stdout on exit 0 prints a neutral notice instead of an error) |
| `/stdout! <cmd>` | `/o!` | Run local command and send STDOUT immediately (skips preview) |
| `/quote [N\|id]` | `/qt` | Load the `N`-th recent message (default `1`) or `message_id` prefix as `> <12-hex-fp>:` quote block into multiline buffer |
| `/info [N\|id]` | `/i` | Inspect full metadata (message ID, full sender ID, timestamps, byte length) |
| `/history [N]` | `/h` | Redisplay last `N` messages (default `open_history_lines`) |
| `/clear [N]` | `/cls` | Clear terminal screen and optionally redisplay last `N` messages (default `0`) |
| `/identity <id\|none>` | `/id` | Switch signing identity or pass `none` to return to observer mode |
| `/ttl <duration>` | `/t` | Change message TTL (e.g., `30m`, `24h`, `7d`, `30d`) |
| `/rescan` | `/r` | Reset read cursor to `0` and rescan Relay (keeps deduplication) |
| `/quit` | `/q` | Close session cleanly |

**Tab completion (TTY)**: Press `Tab` to complete `/` commands, `/id` local identity aliases, `/ttl` duration presets, and after `/o` / `/stdout` both `$PATH` executables (including after `|` pipes) and local file/directory paths.

**Escaping leading slashes**: In normal mode, `//foo` sends `/foo` literally. To paste raw logs or code that may contain `/end`, `/cancel`, or `/editor`, start a verbatim block with a custom marker such as `/b EOF` (even `/b /end` treats `/end` as a pure literal terminator without enabling `/cancel` or `/editor`).

**Privacy guarantee on `/quote`**: Outgoing quote headers always use the sender's public 12-char short fingerprint (`> a1b2c3d4e5f6:`), never your local contact alias or note.

---

## 5. Scripting & UNIX Pipes

### One-Shot Sending (`plica send`)

Reads all of STDIN until EOF (up to 16 KiB UTF-8) and sends it as a single message:

```sh
echo "deploy complete" | plica send family me
pbpaste | plica send family me -t 24h
```

### Querying Local History (`plica log`)

When piped (or given `--tsv`), `plica log` emits stable 5-column UTF-8 TSV:

```text
<timestamp-us>\t<received-at-us>\t<identity-id-hex>\t<message-id-hex>\t<escaped-text>
```

When writing to a terminal (or given `--pretty`), it renders human-readable indented blocks.

```sh
# Last 20 messages by sender timestamp
plica log family -n 20

# Last 10 messages in stable local receive order (recommended for pipes!)
plica log family --by-received -n 10

# Time window filtering (relative duration, RFC 3339, or Unix microseconds)
plica log family --since 24h
plica log family --since 2026-12-01T00:00:00Z --until 2026-12-12T00:00:00Z

# EXPECTED_ID is a verified full 64-hex IdentityID. Configure a local pin first.
plica log family --by-received --tsv |
  awk -F '\t' -v id="$EXPECTED_ID" '$3 == id {print $5}' |
  capsa get --pinned-only -O ./downloads
```

Use `-a` for display only. Duplicate aliases display full IDs. A signed message can also contain a quoted URI. Check the sender and context before automating downloads. `log` reads cached local history, so protect the database's integrity. Archive export rechecks all signatures. After import, receive times are estimates from the signed timestamps and the original arrival order can change.

`plica log` opens `state.db` read-only and runs alongside `plica open`. SQLite may need to create `state.db-wal` and `state.db-shm`. For read-only media, prepare a consistent snapshot with its required WAL sidecars.

### Piped `plica open` Semantics

When STDIN is piped (non-TTY):
- Blank lines send valid 0-byte messages.
- `/stdout` and `/editor` are disabled by default (pass `--allow-stdout-cmd` to opt in).
- Any input error (invalid UTF-8, oversized line, unclosed `/begin`) or state-command failure (`/identity`, `/ttl`, unknown `/...`) **aborts immediately** so subsequent lines are never sent under unintended state, and exits non-zero.
- Sending stops at the first failed send or unknown commit outcome. Earlier messages may already be stored. Avoid replaying the whole input. Unresolved receive persistence errors and STDOUT `BrokenPipe` also produce a non-zero exit.

---

## 6. Ephemeral File Sharing with `capsa`

`capsa` encrypts files or streams with a fresh 256-bit random key, uploads chunks to any Relay V1 server, and prints a self-contained `capsa://` URI to STDOUT.

### Upload (`capsa put`)

Set `default_relay` and its pin in config.toml first, or pass `-R` explicitly. A `capsa` subprocess cannot infer the active Room's contact settings.

```sh
# Upload a file (TTL 2h)
capsa put ./archive.tar.gz -t 2h

# Stream from a pipe with an explicit encrypted filename
tar czf - ./project | capsa put -t 6h -n project.tar.gz
```

Share directly from inside `plica open`:

```text
/o capsa put ./screenshot.png -t 24h
Here is the screenshot
/end
```

### Inspect (`capsa info`)

Verifies the encrypted trailing Manifest and prints the normalized Relay endpoint. A reverse read page may include adjacent encrypted chunks. File data is never emitted by `info`.

```sh
plica log family --by-received -n 10 | capsa info
# Output TSV: <filename> <total_bytes> <total_chunks> <manifest_expires_at> <sha256> <relay>
```

### Download (`capsa get`)

Use these examples with trusted input. For a shared Room use the full-ID filter above. `--max-bytes` caps each file. `--max-total-bytes` caps combined plaintext across the command. Wire bytes, PoW and timeout are also shared. The timeout includes waiting for stdin EOF. Files already published remain in place if a later download fails. Check the final exit status before acting on streamed output.

```sh
# Extract the latest capsa:// URI from logs and save atomically into ./downloads
plica log family --by-received -n 10 | capsa get -O ./downloads

# Save to an exact path (atomic no-clobber unless -f / --force)
echo "$URI" | capsa get -o ./report.pdf

# Download all unique URIs from the last 20 messages
plica log family --by-received -n 20 | capsa get --all --max-total-bytes 104857600 -O ./downloads

# Stream directly into a pipeline (each chunk verified against URI manifest before output)
plica log family --by-received -n 5 | capsa get | grep ERROR

# Tighten resource caps for untrusted/automated pipelines
plica log family --by-received -n 10 | capsa get \
  --pinned-only \
  --max-bytes 104857600 \
  --max-wire-bytes 134217728 \
  --max-total-pow 20000000 \
  --timeout 5m \
  -O ./downloads
```

> **Note:** Writing raw bytes directly to an interactive STDOUT terminal requires `--raw` (protecting against terminal escape-sequence injection). Passing `-o`/`-O` or piping STDOUT works normally.

---

## 7. Configuration & Environment Variables

### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PLICA_HOME` | `~/.plica` | Directory storing `config.toml`, `state.db`, `locks/`, and (for file keystore) `keys/` |
| `PLICA_KEYSTORE` | `config.toml` `keystore`, else OS Keychain | Overrides `config.toml`. Set to `file` for headless servers/containers or tests, or `keychain` for the OS keystore. Hex seeds under `$PLICA_HOME/keys/` use mode `0600` on Unix and inherited ACLs on Windows. |

### `~/.plica/config.toml`

Both `plica` and `capsa` share `~/.plica/config.toml`:

```toml
default_relay = "relay.example.com:7443"
default_ttl = "30d"
default_identity = "me"              # Optional default identity (name, short fp, or 64-hex)
keystore = "keychain"                # "keychain" (default) or "file" (for headless Linux/servers); overridden by PLICA_KEYSTORE
default_wait_secs = 45               # 0 disables WAIT long-polling and uses READ(budget=1)
max_pow_attempts = 50000000          # Per-request PoW attempt ceiling
poll_min_secs = 2
poll_max_secs = 60
open_history_lines = 5               # Messages replayed when opening a room (0 = disable)
editor = "vim"                       # Optional; falls back to $VISUAL -> $EDITOR -> vi

# Put all global settings above the first [relays."..."] table. Unknown keys are errors.
allowed_relays = [
    "relay.example.com:7443",
    "127.0.0.1:7443",
]

# Explicit leaf certificate DER SHA-256 pins (conflicting inline pins are rejected)
[relays."relay.example.com:7443"]
pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

---

## 8. Backups, Key Management & Portable Archives

### Backing Up Private Keys

Exported keys are **unencrypted** ASCII armor—encrypt them with `gpg` or `age` before storing off-device:

```sh
plica export me --private | gpg -c > me.priv.key.gpg
plica export family --private | gpg -c > family.priv.key.gpg
```

Deleting local keys:

```sh
plica id rm <id> --yes
plica room rm <id> --yes
```

Copying a profile does not transfer OS credentials. Export encrypted backups from the original `PLICA_HOME`, then import into a fresh profile at the destination. A different OS credential namespace blocks loading, deleting and recovering the original profile's secrets.

Normal private deletion verifies that the matching seed actually exists in the recorded keystore backend/namespace before removing it (refusing if missing or mismatched so keys are never silently orphaned).

### Portable Message Archives

```sh
# Re-verify all signatures and export into a private directory
plica archive export ./backup.plica

# Export a single room or time slice
plica archive export ./family-2026.plica --room family --since 2026-01-01T00:00:00Z

# Overwrite an existing backup safely (temp file + verify + fsync + atomic rename)
plica archive export ./backup.plica --force

# Restore into a new or existing PLICA_HOME (streaming O(1)-RAM staging DB + atomic merge)
plica archive import ./backup.plica
```

Because archives contain plaintext messages (including any credentials sent as text), encrypt them before cloud or off-device storage:

```sh
plica archive export ./backup.plica && gpg -c ./backup.plica && rm ./backup.plica
```

---

## 9. Self-Hosting `plica-relay`

### Basic SQLite Deployment (Default)

```sh
plica-relay serve \
  --listen 0.0.0.0:7443 \
  --db /var/lib/plica-relay/relay.db \
  --max-storage-mb 4096 \
  --max-record-len 1048576 \
  --max-read-budget 4194304 \
  --max-ttl-days 30
```

- If `--cert` and `--key` are omitted, `plica-relay` generates a persistent self-signed TLS certificate (`relay.db.cert.pem` / `relay.db.key.pem`) after acquiring the exclusive single-instance lock and logs its 64-char hex SHA-256 pin for clients. The default names append `.cert.pem` and `.key.pem` to the complete `--db` path. Use distinct directories or explicit pairs for different PostgreSQL instances.
- **Upgrading from RC.1** If legacy `relay.cert.pem` and `relay.key.pem` are found, automatic startup stops. Verify the saved pin and ownership. Keep using those files with `--cert relay.cert.pem --key relay.key.pem` or move the verified pair to the new names while stopped. Never delete a trusted pair just to make startup succeed.
- For public domains with CA-issued certificates (e.g., Let's Encrypt), pass `--cert /path/to/fullchain.pem --key /path/to/privkey.pem` so clients connect via standard WebPKI without pins.
- Supports graceful shutdown on `SIGINT` and Unix `SIGTERM`.

### Key Tuning Flags

```sh
plica-relay serve --help
```

Important options:
- `--max-storage-mb <MB>`: Physical storage budget (SQLite maintains WAL/maintenance headroom automatically).
- `--max-record-len <bytes>` / `--max-read-budget <bytes>`: Defaults are 1 MiB / 4 MiB (well above the 22,760 / 22,780 B `plica` V1 baseline and ideal for 1 MiB `capsa` chunks). Never lower below existing stored records; startup verifies this in O(1) via `meta.max_record_len_seen`.
- `--op-cost`, `--ingress-cost`, `--egress-cost`, `--storage-cost`, `--wait-cost`: Base Q32.32 PoW prices (public relays should keep `--storage-cost > 0`).
- `--max-connections`, `--max-waiters`: Connection and concurrent `WAIT` caps (per-operation admission quotas protect `READ` and `WAIT` from write floods).

### Experimental PostgreSQL Backend

For high-concurrency or multi-TB experiments:

```sh
export PLICA_RELAY_POSTGRES_URL="postgres://relay@db.internal:5432/relay?sslmode=require"
# Or pass --postgres-url-file /run/secrets/pg_url (avoid inline passwords in argv)
plica-relay serve --listen 0.0.0.0:7443 --max-storage-mb 102400
```

Remote hosts require authenticated TLS (`sslmode=require`); loopback hosts may use `sslmode=disable` or `--postgres-insecure-no-tls` in prefer mode for local testing. Explicit `sslmode=require` is always honored. Ensure PostgreSQL runs with `fsync = on` and `synchronous_commit != off`, and configure database-side disk monitoring/quotas.

---

## 10. Troubleshooting

- **`certificate pin conflict` / `PinMismatch`**: Your `config.toml` has a different `[relays."<endpoint>"].pin` than the Relay certificate or URI `#pin`. Verify with the Relay operator before updating your pin.
- **`relay endpoint is not in allowed_relays`**: Add the endpoint to `allowed_relays` in `config.toml` or pass `--allow-relay <host:port>` for `capsa`.
- **`room <id> is already open in another process`**: Only one receiving `plica open` process per Room is allowed in a given `PLICA_HOME`. Use `plica send` or `plica log` concurrently, or close the existing session.
- **`PoW budget exceeded` / `blocked-on-price`**: The Relay is under heavy load or priced above your `max_pow_attempts`. Raise `max_pow_attempts` in `config.toml` (or `--max-pow` in `capsa`), shorten TTL, or wait for load to subside.
- **`clock anomaly` on `plica-relay`**: Verify host NTP synchronization; `plica-relay` refuses to serve if the wall clock jumped backward past tolerance or abnormally forward.
- **`refusing to delete private identity/room: seed not found`**: If you moved `PLICA_HOME` or switched `PLICA_KEYSTORE`, restore the original `PLICA_HOME` / `PLICA_KEYSTORE` so the actual private seed is verified and deleted cleanly.
