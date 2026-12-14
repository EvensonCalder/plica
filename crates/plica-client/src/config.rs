use plica_protocol::{IdentityId, validate_alias};
use plica_relay_client::shared_config::ConfigFile;
pub use plica_relay_client::{RelayEndpointConfig, SharedRelayDefaults, plica_home_dir};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid config.toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid duration: {0}")]
    InvalidDuration(String),
    #[error("invalid relay configuration: {0}")]
    InvalidRelay(String),
    #[error("invalid keystore configuration: {0}")]
    InvalidKeystore(String),
    #[error("invalid timestamp filter: {0}")]
    InvalidTimestamp(String),
    #[error("invalid alias: {0}")]
    InvalidAlias(String),
    #[error("unknown target or alias: {0}")]
    UnknownTarget(String),
    #[error("ambiguous alias '{alias}' matches multiple IDs: {matches}")]
    AmbiguousAlias { alias: String, matches: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "ConfigFile")]
pub struct PlicaConfig {
    pub default_ttl: String,
    pub default_relay: Option<String>,
    pub default_identity: Option<String>,
    pub default_wait_secs: u32,
    pub max_pow_attempts: u64,
    pub poll_min_secs: u64,
    pub poll_max_secs: u64,
    pub open_history_lines: usize,
    /// Optional external editor command for `/editor` in `plica open` (e.g. `"vim"`, `"nvim"`, `"code --wait"`).
    /// Falls back to `$VISUAL`, `$EDITOR`, or `vi` (`notepad` on Windows).
    pub editor: Option<String>,
    /// Optional keystore backend (`"keychain"` / `"os-keychain"` or `"file"`).
    /// Overridden by `PLICA_KEYSTORE` env var if set; defaults to OS keychain.
    pub keystore: Option<String>,
    /// Optional outbound Relay allowlist shared with `capsa` (normalized `host:port` entries).
    pub allowed_relays: Vec<String>,
    pub relays: HashMap<String, RelayEndpointConfig>,
    /// Shared validated Relay policy + pin cache populated eagerly by `PlicaConfig::load`.
    #[serde(skip)]
    #[doc(hidden)]
    pub shared_relay_policy: Option<SharedRelayDefaults>,
}

impl Default for PlicaConfig {
    fn default() -> Self {
        ConfigFile::default().into()
    }
}

impl From<ConfigFile> for PlicaConfig {
    fn from(file: ConfigFile) -> Self {
        Self {
            default_ttl: file.default_ttl.unwrap_or_else(|| "30d".into()),
            default_relay: file.default_relay,
            default_identity: file.default_identity,
            default_wait_secs: file.default_wait_secs.unwrap_or(45),
            max_pow_attempts: file.max_pow_attempts.unwrap_or(50_000_000),
            poll_min_secs: file.poll_min_secs.unwrap_or(2),
            poll_max_secs: file.poll_max_secs.unwrap_or(30),
            open_history_lines: file.open_history_lines.unwrap_or(5),
            editor: file.editor,
            keystore: file.keystore,
            allowed_relays: file.allowed_relays,
            relays: file.relays,
            shared_relay_policy: None,
        }
    }
}

impl PlicaConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(ConfigError::Io(e)),
        };
        let mut cfg: Self = toml::from_str(&raw)?;
        if let Some(ref raw_ks) = cfg.keystore {
            let norm = raw_ks.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "keychain" | "os-keychain" | "file") {
                return Err(ConfigError::InvalidKeystore(format!(
                    "unsupported keystore '{raw_ks}' in config.toml: expected 'keychain' (default) or 'file'"
                )));
            }
        }
        // Delegate pin & outbound allowlist validation to `SharedRelayDefaults` so `plica` and
        // `capsa` share ONE single implementation with zero behavioral drift.
        let shared = SharedRelayDefaults::from_parts(
            cfg.default_relay.clone(),
            Some(cfg.default_ttl.clone()),
            Some(cfg.max_pow_attempts),
            &cfg.allowed_relays,
            &cfg.relays,
        )
        .map_err(|e| ConfigError::InvalidRelay(e.to_string()))?;
        cfg.shared_relay_policy = Some(shared);
        Ok(cfg)
    }

    pub fn default_ttl_secs(&self) -> Result<u64, ConfigError> {
        parse_duration_secs(&self.default_ttl)
    }

    /// Resolve external editor command: `config.editor` -> `$VISUAL` -> `$EDITOR` -> `vi` (`notepad`).
    pub fn resolved_editor(&self) -> String {
        if let Some(ref e) = self.editor {
            let t = e.trim();
            if !t.is_empty() {
                return t.to_string();
            }
        }
        for var in ["VISUAL", "EDITOR"] {
            if let Ok(val) = std::env::var(var) {
                let t = val.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        #[cfg(unix)]
        {
            "vi".to_string()
        }
        #[cfg(not(unix))]
        {
            "notepad".to_string()
        }
    }

    fn resolved_shared_policy(
        &self,
    ) -> Result<std::borrow::Cow<'_, SharedRelayDefaults>, ConfigError> {
        if let Some(ref cached) = self.shared_relay_policy {
            return Ok(std::borrow::Cow::Borrowed(cached));
        }
        let built = SharedRelayDefaults::from_parts(
            self.default_relay.clone(),
            Some(self.default_ttl.clone()),
            Some(self.max_pow_attempts),
            &self.allowed_relays,
            &self.relays,
        )
        .map_err(|e| ConfigError::InvalidRelay(e.to_string()))?;
        Ok(std::borrow::Cow::Owned(built))
    }

    pub fn pin_for_relay(&self, endpoint: &str) -> Result<Option<[u8; 32]>, ConfigError> {
        let policy = self.resolved_shared_policy()?;
        policy
            .pin_for_relay(endpoint)
            .map_err(|e| ConfigError::InvalidRelay(e.to_string()))
    }

    /// Enforce `allowed_relays` outbound Relay allowlist using the exact same shared policy as `capsa`.
    pub fn check_outbound_relay_policy(&self, endpoint: &str) -> Result<(), ConfigError> {
        let policy = self.resolved_shared_policy()?;
        policy
            .check_outbound_relay_policy(endpoint, &[], false)
            .map_err(|e| ConfigError::InvalidRelay(e.to_string()))
    }
}

/// Parse `<endpoint>[#<64-hex-pin>]` shorthand (delegates to shared `plica-relay-client` parser).
pub fn split_relay_and_pin(spec: &str) -> Result<(String, Option<[u8; 32]>), ConfigError> {
    plica_relay_client::split_relay_and_pin(spec).map_err(ConfigError::InvalidRelay)
}

pub fn parse_pin_hex(s: &str) -> Result<[u8; 32], ConfigError> {
    plica_relay_client::parse_pin_hex(s).map_err(ConfigError::InvalidRelay)
}

/// Parse positive duration string (`<u64>[s|m|h|d]`) with overflow check per PLICA.md Section 14.1.
pub fn parse_duration_secs(input: &str) -> Result<u64, ConfigError> {
    plica_relay_client::parse_duration_secs(input).map_err(ConfigError::InvalidDuration)
}

/// Parse `--since` / `--until` filter: Unix microseconds, RFC 3339, or relative duration (`24h`, `7d`).
pub fn parse_time_filter_us(input: &str) -> Result<u64, ConfigError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(ConfigError::InvalidTimestamp("empty timestamp".into()));
    }
    // Pure digits -> Unix microseconds
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidTimestamp(input.to_string()));
    }
    // Relative duration suffix (`s`, `m`, `h`, `d`) -> `now - duration`
    if matches!(s.as_bytes().last(), Some(b's' | b'm' | b'h' | b'd'))
        && s[..s.len() - 1].bytes().all(|b| b.is_ascii_digit())
    {
        let secs =
            parse_duration_secs(s).map_err(|_| ConfigError::InvalidTimestamp(input.to_string()))?;
        let now_us = current_unix_us();
        return Ok(now_us.saturating_sub(secs.saturating_mul(1_000_000)));
    }
    // Strict RFC 3339 parser (zero external crate dependency)
    parse_rfc3339_us(s).ok_or_else(|| ConfigError::InvalidTimestamp(input.to_string()))
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact civil-to-days-since-1970-01-01 formula.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_rfc3339_us(s: &str) -> Option<u64> {
    if !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    // Minimum: YYYY-MM-DDTHH:MM:SSZ (20 bytes)
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let is_digits = |slice: &str| slice.bytes().all(|ch| ch.is_ascii_digit());
    if !is_digits(&s[0..4])
        || !is_digits(&s[5..7])
        || !is_digits(&s[8..10])
        || !is_digits(&s[11..13])
        || !is_digits(&s[14..16])
        || !is_digits(&s[17..19])
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut pos = 19usize;
    let mut micros: u64 = 0;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac = &s[frac_start..pos];
        if frac.is_empty() {
            return None;
        }
        let mut scale = 100_000u64;
        for ch in frac.bytes().take(6) {
            micros += u64::from(ch - b'0') * scale;
            scale /= 10;
        }
    }

    let tz = &s[pos..];
    if !tz.is_ascii() {
        return None;
    }
    let offset_secs: i64 = if tz == "Z" || tz == "z" {
        0
    } else if tz.len() == 6
        && matches!(tz.as_bytes()[0], b'+' | b'-')
        && tz.as_bytes()[3] == b':'
        && is_digits(&tz[1..3])
        && is_digits(&tz[4..6])
    {
        let sign: i64 = if tz.as_bytes()[0] == b'+' { 1 } else { -1 };
        let oh: u32 = tz[1..3].parse().ok()?;
        let om: u32 = tz[4..6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * ((oh as i64) * 3600 + (om as i64) * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add((hour as i64) * 3600 + (minute as i64) * 60 + (second as i64))?
        .checked_sub(offset_secs)?;
    if secs < 0 {
        return None;
    }
    (secs as u64).checked_mul(1_000_000)?.checked_add(micros)
}

pub fn current_unix_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

/// Single contact/target entry stored in SQLite `state.db` (exported as 4-column TSV).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasEntry {
    pub alias: String,
    pub relay: Option<String>,
    pub ttl: Option<String>,
}

/// In-memory contact/target book loaded from SQLite `state.db`.
#[derive(Debug, Clone, Default)]
pub struct AliasBook {
    entries: HashMap<String, AliasEntry>,
    by_alias: HashMap<String, BTreeSet<String>>,
}

impl AliasBook {
    pub fn set(&mut self, id_hex: &str, alias: &str) -> Result<(), ConfigError> {
        self.set_full(id_hex, alias, None, None)
    }

    pub fn set_full(
        &mut self,
        id_hex: &str,
        alias: &str,
        relay: Option<String>,
        ttl: Option<String>,
    ) -> Result<(), ConfigError> {
        validate_alias(alias).map_err(|e| ConfigError::InvalidAlias(e.to_string()))?;
        self.set_metadata(id_hex, Some(alias), relay, ttl)
    }

    /// Insert or update an entry in the local target metadata book.
    /// `alias` may be `None` or `Some("")` when a target only stores default `relay`/`ttl` without a name.
    pub fn set_metadata(
        &mut self,
        id_hex: &str,
        alias: Option<&str>,
        relay: Option<String>,
        ttl: Option<String>,
    ) -> Result<(), ConfigError> {
        if id_hex.len() != 64
            || !id_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ConfigError::InvalidAlias(
                "ID must be 64-char lowercase hex".into(),
            ));
        }
        let alias_str = alias.unwrap_or("");
        if !alias_str.is_empty() {
            validate_alias(alias_str).map_err(|e| ConfigError::InvalidAlias(e.to_string()))?;
        }
        if let Some(ref r) = relay {
            validate_alias(r)
                .map_err(|_| ConfigError::InvalidAlias("invalid relay field".into()))?;
        }
        if let Some(ref t) = ttl {
            parse_duration_secs(t)?;
        }
        let prev = self.take_entry(id_hex);
        if !alias_str.is_empty() {
            self.by_alias
                .entry(alias_str.to_owned())
                .or_default()
                .insert(id_hex.to_owned());
        }
        self.entries.insert(
            id_hex.to_string(),
            AliasEntry {
                alias: alias_str.to_string(),
                relay: relay.or_else(|| prev.as_ref().and_then(|p| p.relay.clone())),
                ttl: ttl
                    .map(|t| t.trim().to_owned())
                    .or_else(|| prev.and_then(|p| p.ttl)),
            },
        );
        Ok(())
    }

    fn take_entry(&mut self, id_hex: &str) -> Option<AliasEntry> {
        let entry = self.entries.remove(id_hex)?;
        if !entry.alias.is_empty()
            && let Some(ids) = self.by_alias.get_mut(&entry.alias)
        {
            ids.remove(id_hex);
            if ids.is_empty() {
                self.by_alias.remove(&entry.alias);
            }
        }
        Some(entry)
    }

    pub fn remove(&mut self, id_hex: &str) -> bool {
        self.take_entry(id_hex).is_some()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &AliasEntry)> {
        self.entries.iter()
    }

    pub fn get(&self, id_hex: &str) -> Option<&str> {
        self.entries
            .get(id_hex)
            .filter(|e| !e.alias.is_empty())
            .map(|e| e.alias.as_str())
    }

    pub fn get_entry(&self, id_hex: &str) -> Option<&AliasEntry> {
        self.entries.get(id_hex)
    }

    pub fn relay_for(&self, id_hex: &str) -> Option<String> {
        self.entries.get(id_hex).and_then(|e| e.relay.clone())
    }

    pub fn ttl_secs_for(&self, id_hex: &str) -> Result<Option<u64>, ConfigError> {
        self.entries
            .get(id_hex)
            .and_then(|e| e.ttl.as_deref())
            .map(parse_duration_secs)
            .transpose()
    }

    /// Format column 3 of TSV output: full 64-char hex unless `--alias` is set
    /// (use a unique alias, full ID on ambiguity, or short fingerprint for unknown senders).
    pub fn display_identity(&self, id: &IdentityId, use_alias: bool) -> String {
        let full = id.to_hex();
        if !use_alias {
            return full;
        }
        match self.entries.get(&full) {
            Some(entry) if self.by_alias[&entry.alias].len() == 1 => entry.alias.clone(),
            Some(_) => full,
            None => {
                let short = id.short_hex();
                if self.by_alias.contains_key(&short) {
                    full
                } else {
                    short
                }
            }
        }
    }

    /// Return all 64-hex IDs matching `alias` (sorted deterministically).
    pub fn matching_ids(&self, alias: &str) -> Vec<String> {
        self.by_alias
            .get(alias)
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// Resolve a CLI target argument (`--room` / `--to` / `--inbox`):
    /// accepts a 64-char lowercase hex ID directly, or a unique contact name from `state.db`.
    pub fn resolve_id(&self, input: &str) -> Result<String, ConfigError> {
        if input.len() == 64
            && input
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(input.to_string());
        }
        let matches = self.matching_ids(input);
        match matches.len() {
            0 => Err(ConfigError::UnknownTarget(input.to_string())),
            1 => Ok(matches[0].clone()),
            _ => Err(ConfigError::AmbiguousAlias {
                alias: input.to_string(),
                matches: matches
                    .iter()
                    .map(|s| &s[..12])
                    .collect::<Vec<_>>()
                    .join(", "),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_shared_config_and_ambiguous_display() {
        for invalid in [
            "allowed_relay = []",
            "[relays.local]\nallowed_relays = []",
            "[relays.local]\npni = 'x'",
        ] {
            assert!(toml::from_str::<PlicaConfig>(invalid).is_err());
            assert!(toml::from_str::<ConfigFile>(invalid).is_err());
        }
        let valid = "editor = 'vi'\ndefault_wait_secs = 0\nallowed_relays = ['localhost:7443']";
        let cfg: PlicaConfig = toml::from_str(valid).unwrap();
        assert_eq!(cfg.default_wait_secs, 0);
        assert!(cfg.check_outbound_relay_policy("localhost:7444").is_err());
        let (a, b) = (IdentityId([1; 32]), IdentityId([2; 32]));
        let mut book = AliasBook::default();
        book.set_full(&a.to_hex(), "Bob", None, Some(" 10m\t".into()))
            .unwrap();
        book.set(&b.to_hex(), "Bob").unwrap();
        assert_eq!(
            book.get_entry(&a.to_hex()).unwrap().ttl.as_deref(),
            Some("10m")
        );
        assert_eq!(book.display_identity(&a, true), a.to_hex());
        assert_eq!(book.display_identity(&b, true), b.to_hex());
        book.set(&b.to_hex(), "Alice").unwrap();
        assert_eq!(book.display_identity(&a, true), "Bob");
        assert!(book.remove(&a.to_hex()));
        assert!(book.matching_ids("Bob").is_empty());

        // `keystore` config validation: accepts 'file', 'keychain', 'os-keychain', rejects unknown.
        let tmp = std::env::temp_dir().join(format!("plica-cfg-ks-{}", current_unix_us()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg_path = tmp.join("config.toml");
        std::fs::write(&cfg_path, "keystore = 'file'\n").unwrap();
        let loaded = PlicaConfig::load(&cfg_path).unwrap();
        assert_eq!(loaded.keystore.as_deref(), Some("file"));
        assert_eq!(loaded.default_wait_secs, 45);
        std::fs::write(&cfg_path, "keystore = 'bogus'\n").unwrap();
        assert!(matches!(
            PlicaConfig::load(&cfg_path),
            Err(ConfigError::InvalidKeystore(_))
        ));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn duration_and_alias_resolution() {
        assert_eq!(parse_duration_secs("30").unwrap(), 30);
        assert_eq!(parse_duration_secs("5m").unwrap(), 300);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("30d").unwrap(), 2_592_000);
        assert!(parse_duration_secs("0s").is_err());

        let mut book = AliasBook::default();
        let id1 = "a".repeat(64);
        let id2 = "b".repeat(64);
        book.set(&id1, "Bob").unwrap();
        assert_eq!(book.resolve_id("Bob").unwrap(), id1);
        assert_eq!(book.resolve_id(&id1).unwrap(), id1);

        // Ambiguous alias rejected
        book.set(&id2, "Bob").unwrap();
        assert!(matches!(
            book.resolve_id("Bob"),
            Err(ConfigError::AmbiguousAlias { .. })
        ));
    }
}
