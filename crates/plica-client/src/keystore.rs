use plica_relay_client::transport::{sync_parent_dir, write_secret_file_0600};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum KeyStoreError {
    #[error("OS keychain error: {0}")]
    Keychain(String),
    #[error("keystore I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupted secret encoding in keystore")]
    Corrupted,
    #[error(
        "keystore namespace mismatch: credential stored in namespace '{expected}', active namespace is '{actual}'"
    )]
    NamespaceMismatch { expected: String, actual: String },
    #[error("invalid keystore setting '{0}': expected 'keychain' (default) or 'file'")]
    InvalidConfig(String),
}

/// Abstract secret storage backend for private seeds (OS Keychain by default, or file backend for headless/tests).
pub trait KeyStore: Send + Sync {
    fn backend_id(&self) -> &'static str;
    /// Stable namespace identifier for this keystore instance (derived from `PLICA_HOME` for OS
    /// Keychain, or `"file"` for the directory-local file backend).
    fn namespace(&self) -> String;
    fn put_secret(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError>;
    fn get_secret(&self, account: &str) -> Result<Option<Vec<u8>>, KeyStoreError>;
    fn get_secret_in_namespace(
        &self,
        account: &str,
        namespace: &str,
    ) -> Result<Option<Vec<u8>>, KeyStoreError> {
        if namespace == self.namespace() {
            self.get_secret(account)
        } else {
            Err(KeyStoreError::NamespaceMismatch {
                expected: namespace.to_string(),
                actual: self.namespace(),
            })
        }
    }
    /// Delete a secret and report whether an entry actually existed (`Ok(true)`) or was absent (`Ok(false)`).
    fn delete_secret_checked(&self, account: &str) -> Result<bool, KeyStoreError>;
    fn delete_secret_in_namespace_checked(
        &self,
        account: &str,
        namespace: &str,
    ) -> Result<bool, KeyStoreError> {
        if namespace == self.namespace() {
            self.delete_secret_checked(account)
        } else {
            Err(KeyStoreError::NamespaceMismatch {
                expected: namespace.to_string(),
                actual: self.namespace(),
            })
        }
    }
    /// Idempotent delete used for crash-recovery reconciliation.
    fn delete_secret(&self, account: &str) -> Result<(), KeyStoreError> {
        let _ = self.delete_secret_checked(account)?;
        Ok(())
    }
}

/// Create a private directory with `0o700` permissions on Unix (enforcing permissions on existing dirs too).
pub fn ensure_private_dir_0700(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Derive a stable 16-char hex namespace from `home_dir` so separate `PLICA_HOME` profiles
/// never collide or delete each other's OS Keychain entries.
pub fn home_dir_namespace(home_dir: &Path) -> String {
    let canonical = fs::canonicalize(home_dir).unwrap_or_else(|_| home_dir.to_path_buf());
    let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
    hex::encode(&digest[..8])
}

/// OS Keychain backend (macOS Keychain / Linux Secret Service / Windows Credential Manager),
/// namespaced per `PLICA_HOME`.
pub struct OsKeychainStore {
    service: String,
    namespace: String,
}

impl OsKeychainStore {
    pub fn new(service: impl Into<String>, home_dir: &Path) -> Self {
        Self {
            service: service.into(),
            namespace: home_dir_namespace(home_dir),
        }
    }

    fn scoped_account(&self, account: &str) -> String {
        format!("{}:{account}", self.namespace)
    }
}

fn map_keyring_error(err: keyring::Error) -> KeyStoreError {
    if matches!(err, keyring::Error::NoDefaultStore) {
        let detail = match keyring::Entry::store_status() {
            Err(cause) => cause.to_string(),
            Ok(()) => err.to_string(),
        };
        return KeyStoreError::Keychain(format!(
            "OS keychain unavailable ({detail}); on headless Linux without a Secret Service daemon (e.g. gnome-keyring), set `keystore = \"file\"` in ~/.plica/config.toml or `PLICA_KEYSTORE=file`"
        ));
    }
    KeyStoreError::Keychain(err.to_string())
}

impl KeyStore for OsKeychainStore {
    fn backend_id(&self) -> &'static str {
        "os-keychain"
    }

    fn namespace(&self) -> String {
        self.namespace.clone()
    }

    fn put_secret(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        let scoped = self.scoped_account(account);
        let entry = keyring::Entry::new(&self.service, &scoped).map_err(map_keyring_error)?;
        let mut encoded = hex::encode(secret);
        let res = entry.set_password(&encoded).map_err(map_keyring_error);
        encoded.zeroize();
        res
    }

    fn get_secret(&self, account: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
        let scoped = self.scoped_account(account);
        let entry = keyring::Entry::new(&self.service, &scoped).map_err(map_keyring_error)?;
        match entry.get_password() {
            Ok(mut encoded) => {
                let decoded = hex::decode(encoded.trim()).map_err(|_| KeyStoreError::Corrupted);
                encoded.zeroize();
                Ok(Some(decoded?))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(map_keyring_error(e)),
        }
    }

    fn delete_secret_checked(&self, account: &str) -> Result<bool, KeyStoreError> {
        let scoped = self.scoped_account(account);
        let entry = keyring::Entry::new(&self.service, &scoped).map_err(map_keyring_error)?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring::Error::NoEntry) => Ok(false),
            Err(e) => Err(map_keyring_error(e)),
        }
    }
}

/// File-based keystore (`0o700` dir, atomic temp-file `0o600` per-secret files)
/// for headless servers or automated tests (`PLICA_KEYSTORE=file`).
pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        let dir = dir.into();
        ensure_private_dir_0700(&dir)?;
        Ok(Self { dir })
    }

    fn secret_path(&self, account: &str) -> PathBuf {
        let safe = account.replace(['/', '\\', ':'], "_");
        self.dir.join(format!("{safe}.seed"))
    }
}

impl KeyStore for FileKeyStore {
    fn backend_id(&self) -> &'static str {
        "file"
    }

    fn namespace(&self) -> String {
        "file".to_string()
    }

    fn put_secret(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
        let path = self.secret_path(account);
        let mut encoded = hex::encode(secret);
        let res = write_secret_file_0600(&path, encoded.as_bytes());
        encoded.zeroize();
        res?;
        Ok(())
    }

    fn get_secret(&self, account: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
        let path = self.secret_path(account);
        if !path.exists() {
            return Ok(None);
        }
        let mut raw = fs::read_to_string(&path)?;
        let decoded = hex::decode(raw.trim()).map_err(|_| KeyStoreError::Corrupted);
        raw.zeroize();
        Ok(Some(decoded?))
    }

    fn delete_secret_checked(&self, account: &str) -> Result<bool, KeyStoreError> {
        let path = self.secret_path(account);
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_parent_dir(&path)?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// Open the configured keystore using clear precedence:
/// 1. `PLICA_KEYSTORE` environment variable (if set and non-empty),
/// 2. `keystore` in `~/.plica/config.toml` (`"keychain"` / `"os-keychain"` or `"file"`),
/// 3. OS Keychain (`"keychain"`) by default.
///
/// Rejects unknown values explicitly instead of silently falling back to another backend.
pub fn open_configured_keystore(
    home_dir: &Path,
    config_keystore: Option<&str>,
) -> Result<Box<dyn KeyStore>, KeyStoreError> {
    let env_val = std::env::var("PLICA_KEYSTORE").ok();
    let env_trimmed = env_val.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let cfg_trimmed = config_keystore.map(str::trim).filter(|s| !s.is_empty());
    let selected = env_trimmed.or(cfg_trimmed).unwrap_or("keychain");
    match selected.to_ascii_lowercase().as_str() {
        "file" => Ok(Box::new(FileKeyStore::new(home_dir.join("keys"))?)),
        "keychain" | "os-keychain" => Ok(Box::new(OsKeychainStore::new("plica", home_dir))),
        _ => Err(KeyStoreError::InvalidConfig(selected.to_string())),
    }
}

/// Open the default keystore (respects `PLICA_KEYSTORE`, otherwise OS Keychain).
pub fn open_default_keystore(home_dir: &Path) -> Result<Box<dyn KeyStore>, KeyStoreError> {
    open_configured_keystore(home_dir, None)
}

pub fn identity_secret_account(identity_id_hex: &str) -> String {
    format!("identity:{identity_id_hex}")
}

pub fn room_secret_account(room_id_hex: &str) -> String {
    format!("room:{room_id_hex}")
}

#[cfg(test)]
mod namespace_tests {
    use super::*;
    #[test]
    fn copied_profile_cannot_access_original_os_credentials() {
        // All checks must stop at the namespace boundary before contacting the OS.
        let store = OsKeychainStore::new("plica-test", Path::new("copied-home"));
        assert!(matches!(
            store.get_secret_in_namespace("test", "original"),
            Err(KeyStoreError::NamespaceMismatch { .. })
        ));
        assert!(matches!(
            store.delete_secret_in_namespace_checked("test", "original"),
            Err(KeyStoreError::NamespaceMismatch { .. })
        ));
    }
}
