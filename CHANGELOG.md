# Changelog

All notable changes to `plica`, `plica-relay`, and `capsa` are documented in this file.

## [0.1.0-rc.8] - 2026-12-14

### Fixed
- Fixed Windows path separator in the `plica open` Tab-completion unit test (`tmp.join("hel")` instead of `{}/hel`) so `rustyline`'s native `FilenameCompleter` passes on Windows x86_64.

## [0.1.0-rc.7] - 2026-12-14

### Added
- **Interactive Tab completion in `plica open` (TTY)**: press `Tab` to complete `/` slash commands, `/id` local private identity aliases (`+ none`), `/ttl` duration presets, and after `/o` / `/o!` / `/stdout` / `/stdout!` both `$PATH` executables (including after `|`, `;`, `&`) and local file/directory paths.

### Changed
- **`/stdout` (`/o`) empty output handling**: commands exiting with status `0` and empty STDOUT now print a neutral notice (`command exited cleanly with no output`) instead of an error, matching `/editor` behavior.
- **Stage-specific timeout diagnostics**: `RelayClientError::Timeout` now reports the exact operation phase (`tcp connect`, `tls handshake`, `request write`, `PARAMS response`, `WAIT response`, `READ response`, `APPEND response`, `PoW solve`, etc.).

### Fixed
- **Idle blackhole timeout reconnect & faster dead-socket detection**: added `RelayClientError::Timeout(_)` to transparent single-occurrence idle reconnects in `plica open` (suppressing noisy `receive error: operation timed out` spam on silent NAT/sleep drops while keeping `--verbose` and repeated-failure diagnostics), and configured `TcpKeepalive::with_retries(3)` (`25s + 3×10s = 55s` detection under `WAIT(45s) + 15s`).

## [0.1.0-rc.6] - 2026-12-14

### Fixed
- Eliminated the `libc::time_t` deprecation warning on musl targets in `crates/plica-client/src/stdio.rs` by inferring the platform `localtime_r` time argument via `try_into()`.
- Fixed the static-binary verification regex in `.github/workflows/release.yml` (`static(ally|-pie) linked`) so `aarch64-unknown-linux-musl` (`statically linked`) passes packaging cleanly alongside `x86_64-unknown-linux-musl` (`static-pie linked`).

## [0.1.0-rc.5] - 2026-12-14

### Fixed
- **Armor import UX**: `parse_armor` now tolerates leading and trailing blank/whitespace-only lines (common when copy-pasting keys from terminals or chat UIs) while still strictly rejecting internal blank lines, bare `\r`, and non-blank trailing data.
- **Linux `aarch64-unknown-linux-musl` static linking**: `crates/plica-pow/build.rs` now links the compiler's static `libgcc` on `aarch64` + `musl` so `hashwx`'s `__builtin___clear_cache` (`__clear_cache`) resolves cleanly under `+crt-static` (`-nodefaultlibs`).

## [0.1.0-rc.4] - 2026-12-14

### Changed (CLI UX)
- **Simplified `plica` CLI around two core concepts: Identity and Room** (existing `~/.plica/state.db` files remain fully compatible; V1 wire formats and armor are unchanged):
  - Removed the separate top-level `contact` subcommand.
  - Added top-level `plica ls` (alias `list`): renders a compact grouped overview on a TTY (`--pretty`) and canonical 6-column TSV (`<kind>\t<id>\t<role>\t<alias>\t<relay>\t<ttl>`) when piped (`--tsv`), with `-i`/`--identities` and `-r`/`--rooms` filters.
  - Added top-level `plica import <file|-> [name] [-R <relay>] [-t <ttl>]` (auto-detects public/private Identity and Room armor, validating metadata flags before mutating state).
  - Added top-level `plica export <target> [--private] [-i | -r]`.
  - Added top-level `plica set <target> [name] [-R <relay>] [-t <ttl>] [--clear-name] [--clear-relay] [--clear-ttl]` and `plica rename <target> <new-name>`.
  - `plica id new [name] [-R <relay>] [-t <ttl>]` and `plica room new [name] [-R <relay>] [-t <ttl>]` now accept inline alias and default Relay/TTL options directly.
- Expanded `-h` and `--help` output across `plica`, `capsa`, and `plica-relay` (including subcommands) with full flag descriptions, interactive slash commands, config/env references, and practical examples.

### Added
- `keystore = "keychain" | "file"` option in `~/.plica/config.toml` (precedence: `PLICA_KEYSTORE` env > `config.toml` > default OS keychain; invalid values are rejected explicitly).
- Actionable headless-Linux keystore diagnostics: surfaces the underlying `keyring::Entry::store_status()` error on `NoDefaultStore` and points users to `keystore = "file"` or `PLICA_KEYSTORE=file`.

### Fixed
- **Idle disconnect spam in `plica open`**:
  - Reduced default `default_wait_secs` from `300s` to `45s` and tightened TCP Keepalive (`25s` idle / `10s` interval) to stay within common 60s NAT and reverse-proxy timeouts.
  - Transparently reconnect routine idle transport drops (`WireError::Eof`, `ConnectionReset`, `BrokenPipe`, `UnexpectedEof`, `TimedOut`) without spamming `receive error:` lines (still logged under `--verbose` or repeated consecutive drops).
  - Route background receive diagnostics through `rustyline`'s `ExternalPrinter` when running on an interactive TTY so the active input prompt is preserved intact.
- **Ubuntu 22.04 / older glibc build fix**: defined `_DEFAULT_SOURCE` / `_BSD_SOURCE` / `_DARWIN_C_SOURCE` in `crates/plica-pow/src/jit_probe.c` so `MAP_ANONYMOUS` compiles cleanly under strict `-std=c11`.
- Isolated `PLICA_HOME` in `capsa_cli_put_and_get_piped_from_plica_tsv_log` so tests do not inherit a developer's local `~/.plica/config.toml`.

### Packaging
- Switched Linux release binaries in `.github/workflows/release.yml` to fully static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (`+crt-static` built in `rust:alpine`), removing `GLIBC_2.38`/`GLIBC_2.39` runtime dependencies so release binaries run on Ubuntu 22.04 and other older/musl Linux distributions.

## [0.1.0-rc.3] - 2026-12-12

### Fixed
- Explicitly released the SQLite single-instance lock on storage close.
- Enforced strict OS keystore namespace isolation across copied `PLICA_HOME` profiles.
- Hardened Relay default TLS keypair migration and private armor export file permission checks on Unix.

## [0.1.0-rc.2] - 2026-12-12

### Added
- Initial public release candidate of `plica`, `plica-relay`, and `capsa` implementing Relay V1, Plica V1, and Capsa V1 specifications (`docs/RELAY.md`, `docs/PLICA.md`, `docs/CAPSA.md`, `docs/SPEC.md`, and `docs/MANUAL.md`).
- Cross-platform GitHub Actions CI and release workflows for macOS, Linux, and Windows, bundling MIT/Apache-2.0 notices and HashWX LGPL-3.0/GPL-3.0 license texts.
- Windows 8 MiB CLI stack reservation and deterministic expiry/platform test coverage.
