use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::{ConnectionCommon, SideData};
use sha2::{Digest, Sha256};
use socket2::{SockRef, TcpKeepalive};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpStream;

pub const RELAY_ALPN: &[u8] = b"relay/1";
pub const RELAY_EXPORTER_LABEL: &[u8] = b"EXPORTER-Relay-PoW-v1";

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate error: {0}")]
    Cert(String),
    #[error("ALPN mismatch: expected relay/1")]
    AlpnMismatch,
}

/// Build the strict Relay V1 `CryptoProvider`:
/// TLS 1.3 with hybrid PQ `X25519MLKEM768` key exchange only and `TLS_AES_256_GCM_SHA384`.
pub fn relay_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    Arc::new(provider)
}

/// Explicitly verify negotiated ALPN is strictly `relay/1` per RELAY.md Section 4 / RFC 7301.
pub fn verify_alpn<T: SideData>(conn: &ConnectionCommon<T>) -> Result<(), TransportError> {
    if conn.alpn_protocol() != Some(RELAY_ALPN) {
        return Err(TransportError::AlpnMismatch);
    }
    Ok(())
}

/// Atomically create/write a sensitive secret file with `0o600` permissions on Unix via temp file + rename.
/// Never truncates an existing key file in place so mid-write failures cannot destroy existing secrets.
/// Only unlinks the temporary path if THIS call actually succeeded in `create_new(true)`.
pub fn write_secret_file_0600(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct CreatedTempGuard {
        path: std::path::PathBuf,
        armed: bool,
    }
    impl Drop for CreatedTempGuard {
        fn drop(&mut self) {
            if self.armed {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("secret");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    // Create the temp file FIRST; if `create_new(true)` fails (e.g. `AlreadyExists`), return
    // immediately WITHOUT unlinking `tmp_path` so we can never remove a file we did not create.
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?
    };
    #[cfg(not(unix))]
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;

    let mut guard = CreatedTempGuard {
        path: tmp_path,
        armed: true,
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(content)?;
    f.sync_all()?;
    drop(f);

    fs::rename(&guard.path, path)?;
    guard.armed = false;
    sync_parent_dir(path)?;
    Ok(())
}

/// Fsync the parent directory of `path` on Unix so rename/unlink directory entries are crash-durable.
/// Propagates directory open and sync errors rather than silently ignoring them.
pub fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = fs::File::open(parent)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Compute `context = TLS-Exporter("EXPORTER-Relay-PoW-v1", "", 32)` per RELAY.md Section 4.1.
pub fn export_connection_context<T: SideData>(
    conn: &ConnectionCommon<T>,
) -> Result<[u8; 32], TransportError> {
    let mut ctx = [0u8; 32];
    conn.export_keying_material(&mut ctx, RELAY_EXPORTER_LABEL, Some(b""))?;
    Ok(ctx)
}

/// Compute the 32-byte SHA-256 fingerprint (pin) of a leaf X.509 certificate DER.
pub fn cert_sha256_pin(cert_der: &[u8]) -> [u8; 32] {
    Sha256::digest(cert_der).into()
}

/// Configure OS TCP Keepalive on a socket to prevent NAT/firewall silent drops during `WAIT`.
pub fn configure_tcp_keepalive(stream: &TcpStream) {
    let sock = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(25))
        .with_interval(Duration::from_secs(10));
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "windows"
    ))]
    let keepalive = keepalive.with_retries(3);
    let _ = sock.set_tcp_keepalive(&keepalive);
    let _ = stream.set_nodelay(true);
}

/// Order-preserving bijection mapping unsigned `u64` (`0..=u64::MAX`) to signed SQLite `INTEGER` (`i64`).
#[inline]
pub fn encode_u64_sortable(v: u64) -> i64 {
    (v ^ (1u64 << 63)) as i64
}

/// Inverse of [`encode_u64_sortable`].
#[inline]
pub fn decode_u64_sortable(v: i64) -> u64 {
    (v as u64) ^ (1u64 << 63)
}

/// Parse a 64-character lowercase hex SHA-256 certificate pin into 32 bytes.
pub fn parse_pin_hex(s: &str) -> Result<[u8; 32], String> {
    let trimmed = s.trim();
    if trimmed.len() != 64
        || !trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "certificate pin must be 64 lowercase hex chars, got '{trimmed}'"
        ));
    }
    let raw = hex::decode(trimmed).map_err(|e| format!("invalid hex pin: {e}"))?;
    raw.try_into()
        .map_err(|_| "certificate pin must decode to 32 bytes".to_string())
}

/// Normalize a `<host:port>` or `[ipv6]:port` relay authority into canonical lowercase form per RFC 4343 / RFC 5952.
/// Rejects empty strings, whitespace/control chars, missing/zero/out-of-range ports, or invalid IPv6 brackets.
pub fn normalize_relay_endpoint(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty()
        || s.contains('/')
        || s.contains('#')
        || s.contains('?')
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("invalid relay endpoint '{raw}'"));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((addr_str, port_part)) = rest.split_once("]:") else {
            return Err(format!(
                "invalid IPv6 relay endpoint '{raw}': expected [ipv6]:port"
            ));
        };
        let ip: std::net::Ipv6Addr = addr_str
            .parse()
            .map_err(|_| format!("invalid IPv6 address in relay endpoint '{raw}'"))?;
        if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid port in relay endpoint '{raw}'"));
        }
        let port: u16 = port_part
            .parse()
            .map_err(|_| format!("invalid port in relay endpoint '{raw}'"))?;
        if port == 0 {
            return Err(format!("invalid port 0 in relay endpoint '{raw}'"));
        }
        return Ok(format!("[{ip}]:{port}"));
    }
    let Some((host, port_str)) = s.rsplit_once(':') else {
        return Err(format!("invalid relay endpoint '{raw}': missing :port"));
    };
    if host.is_empty()
        || host.len() > 253
        || host.contains(':')
        || host.contains('[')
        || host.contains(']')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(format!("invalid host in relay endpoint '{raw}'"));
    }
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port in relay endpoint '{raw}'"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in relay endpoint '{raw}'"))?;
    if port == 0 {
        return Err(format!("invalid port 0 in relay endpoint '{raw}'"));
    }
    if let Ok(ip4) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(format!("{ip4}:{port}"));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "invalid hostname label '{label}' in relay endpoint '{raw}'"
            ));
        }
    }
    Ok(format!("{}:{port}", host.to_ascii_lowercase()))
}

/// Split `<host:port>[#<64-hex-pin>]` into `(canonical_endpoint, Option<[u8; 32]>)`.
pub fn split_relay_and_pin(raw: &str) -> Result<(String, Option<[u8; 32]>), String> {
    let trimmed = raw.trim();
    if let Some((ep, pin_hex)) = trimmed.split_once('#') {
        let norm = normalize_relay_endpoint(ep)?;
        Ok((norm, Some(parse_pin_hex(pin_hex)?)))
    } else {
        let norm = normalize_relay_endpoint(trimmed)?;
        Ok((norm, None))
    }
}

/// Resolve effective certificate Pin under strict local-config authority:
/// - If both `local_pin` and `uri_pin` exist and differ -> Err (refuse connection).
/// - If `local_pin` exists -> always enforce `local_pin`.
/// - Otherwise use `uri_pin` (if any).
pub fn resolve_effective_pin(
    endpoint: &str,
    local_pin: Option<[u8; 32]>,
    uri_pin: Option<[u8; 32]>,
) -> Result<Option<[u8; 32]>, String> {
    match (local_pin, uri_pin) {
        (Some(lp), Some(up)) if lp != up => Err(format!(
            "certificate pin conflict for '{endpoint}': local config expects {}, URI specifies {} — refusing to connect",
            hex::encode(lp),
            hex::encode(up)
        )),
        (Some(lp), _) => Ok(Some(lp)),
        (None, up) => Ok(up),
    }
}

/// Normalize and validate a `[relays.<endpoint>]` pin map from `config.toml`, rejecting
/// duplicate keys that collide after RFC 4343 / RFC 5952 canonicalization (e.g. `Relay.Example:7443`
/// vs `relay.example:7443`) with conflicting pins or malformed endpoints.
pub fn normalize_relay_pin_map<'a, I>(
    entries: I,
) -> Result<std::collections::BTreeMap<String, Option<[u8; 32]>>, String>
where
    I: IntoIterator<Item = (&'a str, Option<&'a str>)>,
{
    let mut out: std::collections::BTreeMap<String, Option<[u8; 32]>> =
        std::collections::BTreeMap::new();
    for (raw_ep, raw_pin) in entries {
        let norm = normalize_relay_endpoint(raw_ep)?;
        let parsed_pin = match raw_pin {
            Some(p) => Some(parse_pin_hex(p)?),
            None => None,
        };
        if let Some(prev) = out.get(&norm) {
            if *prev != parsed_pin {
                return Err(format!(
                    "conflicting relay pin configuration for canonical endpoint '{norm}' (duplicate entry '{raw_ep}')"
                ));
            }
        } else {
            out.insert(norm, parsed_pin);
        }
    }
    Ok(out)
}

/// Parse positive duration strings (`30`, `10s`, `5m`, `2h`, `30d`) into seconds (checked `u64`, > 0).
pub fn parse_duration_secs(input: &str) -> Result<u64, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let (num_str, mult) = match s.as_bytes().last().copied() {
        Some(b's') => (&s[..s.len() - 1], 1u64),
        Some(b'm') => (&s[..s.len() - 1], 60u64),
        Some(b'h') => (&s[..s.len() - 1], 3600u64),
        Some(b'd') => (&s[..s.len() - 1], 86_400u64),
        _ => (s, 1u64),
    };
    let n: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid duration '{input}'"))?;
    let total = n
        .checked_mul(mult)
        .ok_or_else(|| format!("duration overflow '{input}'"))?;
    if total == 0 {
        return Err("duration must be > 0".into());
    }
    Ok(total)
}
