use crate::transport::{normalize_relay_endpoint, normalize_relay_pin_map};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SharedConfigError {
    #[error("failed to read config '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse config '{path}': {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid relay/pin config: {0}")]
    InvalidRelayConfig(String),
}

/// Shared `[relays."<endpoint>"]` entry in `~/.plica/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RelayEndpointConfig {
    /// Optional 64-char hex SHA-256 leaf certificate pin.
    pub pin: Option<String>,
}

/// Resolve the shared Plica/Capsa home directory (`$PLICA_HOME`, `$HOME/.plica`, or `%USERPROFILE%\.plica`).
pub fn plica_home_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("PLICA_HOME")
        && !custom.is_empty()
    {
        return PathBuf::from(custom);
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(home).join(".plica");
    }
    PathBuf::from(".plica")
}

/// Both CLIs parse this schema before applying their own defaults.
/// Unknown security settings must never silently turn into an unrestricted policy.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigFile {
    pub default_relay: Option<String>,
    pub default_ttl: Option<String>,
    pub max_pow_attempts: Option<u64>,
    pub default_identity: Option<String>,
    pub default_wait_secs: Option<u32>,
    pub poll_min_secs: Option<u64>,
    pub poll_max_secs: Option<u64>,
    pub open_history_lines: Option<usize>,
    pub editor: Option<String>,
    pub keystore: Option<String>,
    pub allowed_relays: Vec<String>,
    pub relays: HashMap<String, RelayEndpointConfig>,
}

/// Shared Relay defaults + eagerly validated & normalized TLS certificate Pin table + optional
/// outbound Relay allowlist loaded from `~/.plica/config.toml` by both `plica` and `capsa` with
/// identical error semantics (only `ErrorKind::NotFound` falls back to defaults).
#[derive(Debug, Default, Clone)]
pub struct SharedRelayDefaults {
    pub default_relay: Option<String>,
    pub default_ttl: Option<String>,
    pub max_pow_attempts: Option<u64>,
    allowed_relays: BTreeSet<String>,
    normalized_pins: BTreeMap<String, Option<[u8; 32]>>,
}

impl SharedRelayDefaults {
    pub fn load() -> Result<Self, SharedConfigError> {
        Self::load_from_path(&plica_home_dir().join("config.toml"))
    }

    pub fn from_parts(
        default_relay: Option<String>,
        default_ttl: Option<String>,
        max_pow_attempts: Option<u64>,
        allowed_relays_raw: &[String],
        relays: &HashMap<String, RelayEndpointConfig>,
    ) -> Result<Self, SharedConfigError> {
        let normalized_pins = normalize_relay_pin_map(
            relays
                .iter()
                .map(|(ep, entry)| (ep.as_str(), entry.pin.as_deref())),
        )
        .map_err(SharedConfigError::InvalidRelayConfig)?;
        let mut allowed_relays = BTreeSet::new();
        for raw_ep in allowed_relays_raw {
            let norm =
                normalize_relay_endpoint(raw_ep).map_err(SharedConfigError::InvalidRelayConfig)?;
            allowed_relays.insert(norm);
        }
        Ok(Self {
            default_relay,
            default_ttl,
            max_pow_attempts,
            allowed_relays,
            normalized_pins,
        })
    }

    pub fn load_from_path(cfg_path: &Path) -> Result<Self, SharedConfigError> {
        match std::fs::read_to_string(cfg_path) {
            Ok(raw) => {
                let parsed: ConfigFile =
                    toml::from_str(&raw).map_err(|source| SharedConfigError::Toml {
                        path: cfg_path.to_path_buf(),
                        source,
                    })?;
                Self::from_parts(
                    parsed.default_relay,
                    parsed.default_ttl,
                    parsed.max_pow_attempts,
                    &parsed.allowed_relays,
                    &parsed.relays,
                )
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(SharedConfigError::Io {
                path: cfg_path.to_path_buf(),
                source,
            }),
        }
    }

    pub fn pin_for_relay(&self, endpoint: &str) -> Result<Option<[u8; 32]>, SharedConfigError> {
        let canonical =
            normalize_relay_endpoint(endpoint).map_err(SharedConfigError::InvalidRelayConfig)?;
        Ok(self.normalized_pins.get(&canonical).copied().flatten())
    }

    /// Enforce optional outbound Relay allowlist / `--pinned-only` policy.
    ///
    /// - When `pinned_only == true`: `endpoint` MUST have a locally configured pin in `[relays]`.
    /// - When `allowed_relays` (from `config.toml`) OR `cli_allowed` is non-empty: `endpoint` MUST
    ///   match one of the normalized entries in `allowed_relays ∪ cli_allowed`.
    /// - Otherwise (neither configured), all valid endpoints are permitted.
    pub fn check_outbound_relay_policy(
        &self,
        endpoint: &str,
        cli_allowed: &[String],
        pinned_only: bool,
    ) -> Result<(), SharedConfigError> {
        let canonical =
            normalize_relay_endpoint(endpoint).map_err(SharedConfigError::InvalidRelayConfig)?;
        if pinned_only
            && self
                .normalized_pins
                .get(&canonical)
                .copied()
                .flatten()
                .is_none()
        {
            return Err(SharedConfigError::InvalidRelayConfig(format!(
                "relay '{canonical}' is blocked by --pinned-only (no local pin configured in ~/.plica/config.toml)"
            )));
        }
        if !self.allowed_relays.is_empty() || !cli_allowed.is_empty() {
            let mut permitted = self.allowed_relays.clone();
            for raw_ep in cli_allowed {
                let norm = normalize_relay_endpoint(raw_ep)
                    .map_err(SharedConfigError::InvalidRelayConfig)?;
                permitted.insert(norm);
            }
            if !permitted.contains(&canonical) {
                return Err(SharedConfigError::InvalidRelayConfig(format!(
                    "relay '{canonical}' is not in allowed_relays / --allow-relay policy"
                )));
            }
        }
        Ok(())
    }
}
