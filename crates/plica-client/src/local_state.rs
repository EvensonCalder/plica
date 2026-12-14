use plica_protocol::{
    ArchiveError, ArchiveWriter, IDENTITY_PRIVATE_SEED_LEN, Identity, IdentityId, IdentityPublic,
    ML_DSA_65_PK_LEN, ML_KEM_768_PK_LEN, ML_KEM_768_SEED_LEN, Room, RoomId, RoomPublic,
    VerifiedMessage, read_archive_stream, verify_plaintext,
};
use plica_relay_client::transport::{decode_u64_sortable, encode_u64_sortable};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{AliasBook, AliasEntry, ConfigError, parse_duration_secs};
use crate::keystore::{
    KeyStore, KeyStoreError, ensure_private_dir_0700, identity_secret_account, room_secret_account,
};

const INSERT_MESSAGE_SQL: &str = "INSERT OR IGNORE INTO messages
    (room_id, message_digest, message_id, identity_id, timestamp_us, received_at_us, text_utf8, raw_plaintext)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)";

pub type ValidatedTargetMetadata = (Option<String>, Option<String>, Option<String>);

#[derive(Debug, Error)]
pub enum StateError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("keystore error: {0}")]
    KeyStore(#[from] KeyStoreError),
    #[error("archive error: {0}")]
    Archive(#[from] ArchiveError),
    #[error("config/contact error: {0}")]
    Config(#[from] ConfigError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("room {0} is already open in another process")]
    RoomLocked(String),
    #[error("conflicting key material for existing ID {0}")]
    ConflictingKey(String),
    #[error("credential not found: {0}")]
    NotFound(String),
    #[error("stored credential is corrupted: {0}")]
    Corrupted(String),
    #[error("refusing to delete private credential {0} without explicit confirmation")]
    PrivateDeleteConfirmationRequired(String),
    #[error(
        "keystore backend mismatch: credential stored in '{expected}', active backend is '{actual}'"
    )]
    KeystoreBackendMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone)]
pub struct IdentityRecord {
    pub id: IdentityId,
    pub sign_pk: [u8; ML_DSA_65_PK_LEN],
    pub inbox_pk: [u8; ML_KEM_768_PK_LEN],
    pub inbox_room_id: RoomId,
    pub has_private: bool,
    pub has_verified_card: bool,
    pub keystore_backend: Option<String>,
    pub keystore_namespace: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RoomRecord {
    pub id: RoomId,
    pub public_key: [u8; ML_KEM_768_PK_LEN],
    pub has_private: bool,
    pub keystore_backend: Option<String>,
    pub keystore_namespace: Option<String>,
}

/// Lightweight message summary used by `/info` and `/quote` (both in-memory ring buffer and SQLite lookup).
#[derive(Debug, Clone)]
pub struct StoredMessageSummary {
    pub timestamp_us: u64,
    pub received_at_us: u64,
    pub identity_id: IdentityId,
    pub message_id: String,
    pub text: String,
}

/// Exclusive OS lock held only by `plica open` for a given `RoomID`.
/// Automatically released on process exit or crash.
pub struct RoomLock {
    _file: File,
}

impl RoomLock {
    pub fn acquire(locks_dir: &Path, room_id: &RoomId) -> Result<Self, StateError> {
        ensure_private_dir_0700(locks_dir)?;
        let path = locks_dir.join(format!("{}.lock", room_id.to_hex()));
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)?
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;

        file.try_lock()
            .map_err(|_| StateError::RoomLocked(room_id.to_hex()))?;
        Ok(Self { _file: file })
    }
}

fn tighten_state_db_files(db_path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for candidate in [
            db_path.to_path_buf(),
            PathBuf::from(format!("{}-wal", db_path.display())),
            PathBuf::from(format!("{}-shm", db_path.display())),
        ] {
            if candidate.exists() {
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = db_path;
    }
    Ok(())
}

pub struct LocalState {
    conn: Connection,
    db_path: PathBuf,
    locks_dir: PathBuf,
    keys_dir: PathBuf,
    has_ks_backend_col: bool,
    has_ks_namespace_col: bool,
}

fn sqlite_table_has_column(conn: &Connection, table: &str, col: &str) -> bool {
    let sql = format!("PRAGMA table_info({table})");
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    for name in rows.flatten() {
        if name == col {
            return true;
        }
    }
    false
}

impl LocalState {
    /// Open an existing `state.db` in strict SQLite read-only mode (`SQLITE_OPEN_READ_ONLY`):
    /// creates no directories/files, executes no schema migrations, and modifies no permissions.
    /// Compatible with pre-migration legacy `state.db` schemas lacking `keystore_backend`.
    /// Returns `Ok(None)` if `state.db` does not exist yet.
    pub fn open_readonly(home_dir: &Path) -> Result<Option<Self>, StateError> {
        let db_path = home_dir.join("state.db");
        if !db_path.exists() {
            return Ok(None);
        }
        let conn = Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        let has_ks_backend_col = sqlite_table_has_column(&conn, "identities", "keystore_backend")
            && sqlite_table_has_column(&conn, "rooms", "keystore_backend");
        let has_ks_namespace_col =
            sqlite_table_has_column(&conn, "identities", "keystore_namespace")
                && sqlite_table_has_column(&conn, "rooms", "keystore_namespace");
        Ok(Some(Self {
            conn,
            db_path,
            locks_dir: home_dir.join("locks"),
            keys_dir: home_dir.join("keys"),
            has_ks_backend_col,
            has_ks_namespace_col,
        }))
    }

    pub fn home_dir(&self) -> Option<&Path> {
        self.db_path.parent()
    }

    pub fn open(home_dir: &Path) -> Result<Self, StateError> {
        ensure_private_dir_0700(home_dir)?;
        let db_path = home_dir.join("state.db");
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if !db_path.exists() {
                let _ = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&db_path)?;
            }
        }

        let conn = Connection::open(&db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS identities (
                identity_id TEXT PRIMARY KEY,
                sign_pk BLOB NOT NULL,
                inbox_pk BLOB NOT NULL,
                inbox_room_id TEXT NOT NULL,
                public_card BLOB,
                has_private INTEGER NOT NULL DEFAULT 0,
                keystore_backend TEXT,
                keystore_namespace TEXT
            );

            CREATE TABLE IF NOT EXISTS rooms (
                room_id TEXT PRIMARY KEY,
                public_key BLOB NOT NULL,
                has_private INTEGER NOT NULL DEFAULT 0,
                keystore_backend TEXT,
                keystore_namespace TEXT
            );

            CREATE TABLE IF NOT EXISTS contacts (
                target_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                relay TEXT,
                ttl TEXT
            );

            CREATE TABLE IF NOT EXISTS cursors (
                room_id TEXT NOT NULL,
                relay TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                PRIMARY KEY (room_id, relay)
            );

            CREATE TABLE IF NOT EXISTS messages (
                room_id TEXT NOT NULL,
                message_digest BLOB NOT NULL,
                message_id TEXT NOT NULL,
                identity_id TEXT NOT NULL,
                timestamp_us INTEGER NOT NULL,
                received_at_us INTEGER NOT NULL,
                text_utf8 TEXT NOT NULL,
                raw_plaintext BLOB NOT NULL,
                PRIMARY KEY (room_id, message_digest)
            );

            CREATE TABLE IF NOT EXISTS pending_cred_ops (
                account TEXT PRIMARY KEY,
                op_kind TEXT NOT NULL,
                entity_kind TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                existed_before INTEGER NOT NULL,
                keystore_backend TEXT,
                keystore_namespace TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_messages_room_ts
                ON messages (room_id, timestamp_us, received_at_us);
            CREATE INDEX IF NOT EXISTS idx_messages_room_recv
                ON messages (room_id, received_at_us);
            CREATE INDEX IF NOT EXISTS idx_messages_room_mid
                ON messages (room_id, message_id);
            ",
        )?;

        // Idempotent schema migrations for pre-existing state.db files lacking `keystore_backend` / `keystore_namespace`
        for alter in [
            "ALTER TABLE identities ADD COLUMN keystore_backend TEXT",
            "ALTER TABLE rooms ADD COLUMN keystore_backend TEXT",
            "ALTER TABLE pending_cred_ops ADD COLUMN keystore_backend TEXT",
            "ALTER TABLE identities ADD COLUMN keystore_namespace TEXT",
            "ALTER TABLE rooms ADD COLUMN keystore_namespace TEXT",
            "ALTER TABLE pending_cred_ops ADD COLUMN keystore_namespace TEXT",
        ] {
            if let Err(e) = conn.execute(alter, []) {
                let msg = e.to_string();
                if !msg.contains("duplicate column name") {
                    return Err(StateError::Sqlite(e));
                }
            }
        }

        tighten_state_db_files(&db_path)?;

        Ok(Self {
            conn,
            db_path,
            locks_dir: home_dir.join("locks"),
            keys_dir: home_dir.join("keys"),
            has_ks_backend_col: true,
            has_ks_namespace_col: true,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn acquire_room_lock(&self, room_id: &RoomId) -> Result<RoomLock, StateError> {
        RoomLock::acquire(&self.locks_dir, room_id)
    }

    /// Blocking exclusive OS lock serializing all credential mutations (Keychain + SQLite)
    /// across concurrent processes within the same `PLICA_HOME`.
    fn acquire_credential_lock(&self) -> Result<File, StateError> {
        ensure_private_dir_0700(&self.locks_dir)?;
        let path = self.locks_dir.join("credentials.lock");
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        file.lock()?;
        Ok(file)
    }

    /// Reconcile any interrupted cross-store (Keychain <-> SQLite) credential operations recorded in
    /// `pending_cred_ops` from a prior crash or failed commit. Only reconciles entries matching the
    /// active `keystore.backend_id()` so switching `PLICA_KEYSTORE` never mutates the wrong backend.
    pub fn reconcile_pending_credentials(
        &self,
        keystore: &dyn KeyStore,
    ) -> Result<usize, StateError> {
        let _cred_lock = self.acquire_credential_lock()?;
        self.reconcile_pending_credentials_locked(keystore)
    }

    /// Reconcile pending cross-store credential ops while the caller ALREADY holds `credentials.lock`.
    fn reconcile_pending_credentials_locked(
        &self,
        keystore: &dyn KeyStore,
    ) -> Result<usize, StateError> {
        let active_backend = keystore.backend_id();
        let active_ns = keystore.namespace();
        struct PendingCredOp {
            account: String,
            op_kind: String,
            entity_kind: String,
            entity_id: String,
            existed_before: bool,
            row_backend: Option<String>,
            row_ns: Option<String>,
        }
        let pending: Vec<PendingCredOp> = {
            let mut stmt = self.conn.prepare(
                "SELECT account, op_kind, entity_kind, entity_id, existed_before, keystore_backend, keystore_namespace FROM pending_cred_ops",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(PendingCredOp {
                    account: r.get::<_, String>(0)?,
                    op_kind: r.get::<_, String>(1)?,
                    entity_kind: r.get::<_, String>(2)?,
                    entity_id: r.get::<_, String>(3)?,
                    existed_before: r.get::<_, i64>(4)? != 0,
                    row_backend: r.get::<_, Option<String>>(5)?,
                    row_ns: r.get::<_, Option<String>>(6)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut reconciled = 0usize;
        for PendingCredOp {
            account,
            op_kind,
            entity_kind,
            entity_id,
            existed_before,
            row_backend,
            row_ns,
        } in pending
        {
            match row_backend.as_deref() {
                Some(b) if b == active_backend => {}
                Some(b) => {
                    eprintln!(
                        "warning: skipping pending credential {op_kind} for {entity_kind} {entity_id} (belongs to backend '{b}', active backend is '{active_backend}')"
                    );
                    continue;
                }
                None => {
                    eprintln!(
                        "warning: skipping legacy pending credential {op_kind} for {entity_kind} {entity_id} with unknown keystore backend (active backend is '{active_backend}')"
                    );
                    continue;
                }
            }
            let target_ns = row_ns.as_deref().unwrap_or(&active_ns);
            match op_kind.as_str() {
                "delete" => {
                    // Only crash-recovery journal replay permits idempotent NotFound (`Ok(false)`),
                    // since the crash may have occurred right after deleting the keystore secret!
                    let _ = keystore.delete_secret_in_namespace_checked(&account, target_ns)?;
                    let tx = ImmediateTx::begin(&self.conn)?;
                    match entity_kind.as_str() {
                        "identity" => {
                            self.conn.execute(
                                "DELETE FROM identities WHERE identity_id = ?1",
                                params![entity_id],
                            )?;
                        }
                        "room" => {
                            self.conn.execute(
                                "DELETE FROM rooms WHERE room_id = ?1",
                                params![entity_id],
                            )?;
                        }
                        _ => {}
                    }
                    self.conn.execute(
                        "DELETE FROM pending_cred_ops WHERE account = ?1",
                        params![account],
                    )?;
                    tx.commit()?;
                    reconciled += 1;
                }
                "save" => {
                    let has_priv: bool = match entity_kind.as_str() {
                        "identity" => self
                            .conn
                            .query_row(
                                "SELECT has_private FROM identities WHERE identity_id = ?1",
                                params![entity_id],
                                |r| Ok(r.get::<_, i64>(0)? != 0),
                            )
                            .optional()?
                            .unwrap_or(false),
                        "room" => self
                            .conn
                            .query_row(
                                "SELECT has_private FROM rooms WHERE room_id = ?1",
                                params![entity_id],
                                |r| Ok(r.get::<_, i64>(0)? != 0),
                            )
                            .optional()?
                            .unwrap_or(false),
                        _ => false,
                    };
                    if !has_priv && !existed_before {
                        // Crash occurred between Keychain put and SQLite commit -> clean orphaned secret!
                        let _ = keystore.delete_secret_in_namespace_checked(&account, target_ns)?;
                    }
                    self.conn.execute(
                        "DELETE FROM pending_cred_ops WHERE account = ?1",
                        params![account],
                    )?;
                    reconciled += 1;
                }
                _ => {
                    self.conn.execute(
                        "DELETE FROM pending_cred_ops WHERE account = ?1",
                        params![account],
                    )?;
                }
            }
        }
        Ok(reconciled)
    }

    /// Refuse overwriting an un-reconciled `pending_cred_ops` entry that belongs to a DIFFERENT
    /// (or unknown legacy) keystore backend so switching `PLICA_KEYSTORE` can never orphan an
    /// unmanaged private key copy in the original backend!
    fn ensure_no_other_backend_pending(
        &self,
        account: &str,
        active_backend: &str,
    ) -> Result<(), StateError> {
        let existing: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT keystore_backend FROM pending_cred_ops WHERE account = ?1",
                params![account],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(row_backend) = existing {
            match row_backend.as_deref() {
                Some(b) if b == active_backend => {}
                Some(other) => {
                    return Err(StateError::KeystoreBackendMismatch {
                        expected: other.to_string(),
                        actual: active_backend.to_string(),
                    });
                }
                None => {
                    return Err(StateError::KeystoreBackendMismatch {
                        expected: "unknown-legacy-backend".to_string(),
                        actual: active_backend.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    // ---- Identities ----

    pub fn save_identity_private(
        &self,
        id: &Identity,
        keystore: &dyn KeyStore,
    ) -> Result<(), StateError> {
        let _cred_lock = self.acquire_credential_lock()?;
        self.reconcile_pending_credentials_locked(keystore)?;
        let id_hex = id.id().to_hex();
        let inbox_hex = id.inbox_room_id().to_hex();
        let backend = keystore.backend_id();
        let namespace = keystore.namespace();
        let mut target_ns = namespace.clone();
        if let Some(existing) = self.get_identity_record(&id.id())? {
            if existing.sign_pk != *id.sign_public_key()
                || existing.inbox_pk != *id.inbox_public_key()
            {
                return Err(StateError::ConflictingKey(id_hex));
            }
            if existing.has_private
                && let Some(ref exp) = existing.keystore_backend
                && exp != backend
            {
                return Err(StateError::KeystoreBackendMismatch {
                    expected: exp.clone(),
                    actual: backend.to_string(),
                });
            }
            if existing.has_private
                && let Some(ref exp_ns) = existing.keystore_namespace
            {
                target_ns = exp_ns.clone();
            }
        }
        let account = identity_secret_account(&id_hex);
        self.ensure_no_other_backend_pending(&account, backend)?;
        let seed = Zeroizing::new(id.to_combined_seed());
        let existing_secret = keystore
            .get_secret_in_namespace(&account, &target_ns)?
            .map(Zeroizing::new);
        let existed_in_ks = existing_secret.is_some();
        if let Some(ref cur) = existing_secret
            && cur.as_slice() != seed.as_slice()
        {
            // Never silently overwrite an existing private seed (e.g. altered ML-KEM tail byte
            // or missing DB row while keystore still holds a different inbox seed!).
            return Err(StateError::ConflictingKey(id_hex));
        }

        // Only write to keystore when the secret does not already match verbatim.
        let stored_ns = if existed_in_ks {
            target_ns
        } else {
            // 1. Persist intent before mutating Keychain so a crash leaves a recoverable journal entry.
            self.conn.execute(
                "INSERT OR REPLACE INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend, keystore_namespace)
                 VALUES (?1, 'save', 'identity', ?2, 0, ?3, ?4)",
                params![account, id_hex, backend, namespace],
            )?;

            if let Err(e) = keystore.put_secret(&account, seed.as_slice()) {
                // Keep `pending_cred_ops` intact on keystore error (e.g., rename succeeded before
                // `sync_parent_dir` failed) so the next reconciliation cleans up any orphaned key!
                return Err(e.into());
            }
            namespace
        };

        let card_bytes = id
            .to_public_card()
            .map_err(|e| StateError::Corrupted(e.to_string()))?
            .to_bytes();

        // 2. Commit DB upsert + clear intent atomically.
        let db_res: Result<(), rusqlite::Error> = (|| {
            let tx = ImmediateTx::begin(&self.conn)?;
            self.conn.execute(
                "INSERT INTO identities (identity_id, sign_pk, inbox_pk, inbox_room_id, public_card, has_private, keystore_backend, keystore_namespace)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)
                 ON CONFLICT(identity_id) DO UPDATE SET
                   public_card = excluded.public_card,
                   has_private = 1,
                   keystore_backend = excluded.keystore_backend,
                   keystore_namespace = excluded.keystore_namespace",
                params![
                    id_hex,
                    id.sign_public_key().as_slice(),
                    id.inbox_public_key().as_slice(),
                    inbox_hex,
                    card_bytes,
                    backend,
                    stored_ns,
                ],
            )?;
            self.conn.execute(
                "DELETE FROM pending_cred_ops WHERE account = ?1",
                params![account],
            )?;
            tx.commit()
        })();
        if let Err(e) = db_res {
            // Only clear the recovery intent journal if rollback cleanup of the newly written
            // Keychain secret succeeds (or if the secret already existed before this save);
            // otherwise leave `pending_cred_ops` intact so next startup cleans the orphan!
            let cleaned = if !existed_in_ks {
                keystore.delete_secret(&account).is_ok()
            } else {
                true
            };
            if cleaned {
                let _ = self.conn.execute(
                    "DELETE FROM pending_cred_ops WHERE account = ?1",
                    params![account],
                );
            }
            return Err(StateError::Sqlite(e));
        }
        Ok(())
    }

    pub fn save_identity_public(&self, card: &IdentityPublic) -> Result<(), StateError> {
        let _cred_lock = self.acquire_credential_lock()?;
        let id_hex = card.id().to_hex();
        let inbox_hex = card.inbox_room_id().to_hex();
        if let Some(existing) = self.get_identity_record(&card.id())? {
            if existing.sign_pk != *card.sign_public_key()
                || existing.inbox_pk != *card.inbox_public_key()
            {
                return Err(StateError::ConflictingKey(id_hex));
            }
            if !existing.has_verified_card {
                // Backfill missing `public_card` using the matching verified card!
                self.conn.execute(
                    "UPDATE identities SET public_card = ?1 WHERE identity_id = ?2",
                    params![card.to_bytes(), id_hex],
                )?;
            }
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO identities (identity_id, sign_pk, inbox_pk, inbox_room_id, public_card, has_private)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                id_hex,
                card.sign_public_key().as_slice(),
                card.inbox_public_key().as_slice(),
                inbox_hex,
                card.to_bytes(),
            ],
        )?;
        Ok(())
    }

    pub fn get_identity_record(
        &self,
        id: &IdentityId,
    ) -> Result<Option<IdentityRecord>, StateError> {
        let sql = match (self.has_ks_backend_col, self.has_ks_namespace_col) {
            (true, true) => {
                "SELECT sign_pk, inbox_pk, inbox_room_id, public_card, has_private, keystore_backend, keystore_namespace FROM identities WHERE identity_id = ?1"
            }
            (true, false) => {
                "SELECT sign_pk, inbox_pk, inbox_room_id, public_card, has_private, keystore_backend, NULL FROM identities WHERE identity_id = ?1"
            }
            _ => {
                "SELECT sign_pk, inbox_pk, inbox_room_id, public_card, has_private, NULL, NULL FROM identities WHERE identity_id = ?1"
            }
        };
        let row = self
            .conn
            .query_row(sql, params![id.to_hex()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<Vec<u8>>>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .optional()?;
        match row {
            None => Ok(None),
            Some((spk, ipk, irid, card_opt, has_priv, ks_backend, ks_namespace)) => {
                let sign_pk: [u8; ML_DSA_65_PK_LEN] = spk
                    .try_into()
                    .map_err(|_| StateError::Corrupted("sign_pk length".into()))?;
                let inbox_pk: [u8; ML_KEM_768_PK_LEN] = ipk
                    .try_into()
                    .map_err(|_| StateError::Corrupted("inbox_pk length".into()))?;
                let inbox_room_id = RoomId::from_hex(&irid)
                    .ok_or_else(|| StateError::Corrupted("inbox_room_id".into()))?;
                // Cryptographically re-verify cached identity/inbox bindings before trusting them!
                if IdentityId::from_sign_pk(&sign_pk) != *id {
                    return Err(StateError::Corrupted(
                        "cached identity sign_pk does not match identity_id".into(),
                    ));
                }
                let inbox_pub = RoomPublic::from_bytes(&inbox_pk).map_err(|e| {
                    StateError::Corrupted(format!("cached identity inbox_pk invalid: {e}"))
                })?;
                if inbox_pub.id() != inbox_room_id {
                    return Err(StateError::Corrupted(
                        "cached identity inbox_pk does not match inbox_room_id".into(),
                    ));
                }
                let has_verified_card = if let Some(card_bytes) = card_opt {
                    let card = IdentityPublic::from_bytes(&card_bytes).map_err(|e| {
                        StateError::Corrupted(format!("cached public_card invalid: {e}"))
                    })?;
                    if card.id() != *id
                        || card.sign_public_key() != &sign_pk
                        || card.inbox_public_key() != &inbox_pk
                        || card.inbox_room_id() != inbox_room_id
                    {
                        return Err(StateError::Corrupted(
                            "cached public_card binding mismatches identities row".into(),
                        ));
                    }
                    true
                } else {
                    false
                };
                Ok(Some(IdentityRecord {
                    id: *id,
                    sign_pk,
                    inbox_pk,
                    inbox_room_id,
                    has_private: has_priv,
                    has_verified_card,
                    keystore_backend: ks_backend,
                    keystore_namespace: ks_namespace,
                }))
            }
        }
    }

    pub fn load_identity_public_card(&self, id: &IdentityId) -> Result<IdentityPublic, StateError> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT public_card FROM identities WHERE identity_id = ?1",
                params![id.to_hex()],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let bytes = bytes.ok_or_else(|| StateError::NotFound(id.to_hex()))?;
        let card =
            IdentityPublic::from_bytes(&bytes).map_err(|e| StateError::Corrupted(e.to_string()))?;
        if card.id() != *id {
            return Err(StateError::Corrupted(
                "cached public_card IdentityID mismatches requested id".into(),
            ));
        }
        Ok(card)
    }

    pub fn load_identity_private(
        &self,
        id: &IdentityId,
        keystore: &dyn KeyStore,
    ) -> Result<Identity, StateError> {
        let id_hex = id.to_hex();
        let rec = self.get_identity_record(id)?;
        if let Some(ref r) = rec
            && let Some(ref expected) = r.keystore_backend
            && expected != keystore.backend_id()
        {
            return Err(StateError::KeystoreBackendMismatch {
                expected: expected.clone(),
                actual: keystore.backend_id().to_string(),
            });
        }
        let active_ns = keystore.namespace();
        let target_ns = rec
            .as_ref()
            .and_then(|r| r.keystore_namespace.as_deref())
            .unwrap_or(&active_ns);
        let secret = Zeroizing::new(
            keystore
                .get_secret_in_namespace(&identity_secret_account(&id_hex), target_ns)?
                .ok_or_else(|| StateError::NotFound(id_hex.clone()))?,
        );
        if secret.len() != IDENTITY_PRIVATE_SEED_LEN {
            return Err(StateError::Corrupted("identity seed length".into()));
        }
        let mut arr = [0u8; IDENTITY_PRIVATE_SEED_LEN];
        arr.copy_from_slice(&secret);
        let identity = Identity::from_combined_seed(&arr);
        arr.zeroize();
        if identity.id() != *id {
            return Err(StateError::Corrupted("identity seed ID mismatch".into()));
        }
        // Cross-check derived signing AND inbox public keys against persisted SQLite metadata
        // to detect any split state between Keychain and state.db.
        if let Some(rec) = rec
            && (rec.sign_pk != *identity.sign_public_key()
                || rec.inbox_pk != *identity.inbox_public_key())
        {
            return Err(StateError::Corrupted(
                "identity Keychain seed inbox/sign public key mismatches state.db".into(),
            ));
        }
        Ok(identity)
    }

    pub fn list_identities(&self) -> Result<Vec<IdentityRecord>, StateError> {
        let sql = match (self.has_ks_backend_col, self.has_ks_namespace_col) {
            (true, true) => {
                "SELECT identity_id, sign_pk, inbox_pk, inbox_room_id, public_card, has_private, keystore_backend, keystore_namespace
                 FROM identities ORDER BY identity_id ASC"
            }
            (true, false) => {
                "SELECT identity_id, sign_pk, inbox_pk, inbox_room_id, public_card, has_private, keystore_backend, NULL
                 FROM identities ORDER BY identity_id ASC"
            }
            _ => {
                "SELECT identity_id, sign_pk, inbox_pk, inbox_room_id, public_card, has_private, NULL, NULL
                 FROM identities ORDER BY identity_id ASC"
            }
        };
        let mut stmt = self.conn.prepare(sql)?;
        let mut out = Vec::new();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
                r.get::<_, i64>(5)? != 0,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })?;
        for row in rows {
            let (id_hex, spk, ipk, irid, card_opt, has_priv, ks_backend, ks_namespace) = row?;
            let id = IdentityId::from_hex(&id_hex)
                .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
            let sign_pk: [u8; ML_DSA_65_PK_LEN] = spk
                .try_into()
                .map_err(|_| StateError::Corrupted("sign_pk".into()))?;
            let inbox_pk: [u8; ML_KEM_768_PK_LEN] = ipk
                .try_into()
                .map_err(|_| StateError::Corrupted("inbox_pk".into()))?;
            let inbox_room_id = RoomId::from_hex(&irid)
                .ok_or_else(|| StateError::Corrupted("inbox_room_id".into()))?;
            // Match single-record cryptographic validation strength on list paths too!
            if IdentityId::from_sign_pk(&sign_pk) != id {
                return Err(StateError::Corrupted(format!(
                    "cached identity {id_hex} sign_pk does not match identity_id"
                )));
            }
            let inbox_pub = RoomPublic::from_bytes(&inbox_pk).map_err(|e| {
                StateError::Corrupted(format!("cached identity {id_hex} inbox_pk invalid: {e}"))
            })?;
            if inbox_pub.id() != inbox_room_id {
                return Err(StateError::Corrupted(format!(
                    "cached identity {id_hex} inbox_pk does not match inbox_room_id"
                )));
            }
            let has_verified_card = if let Some(card_bytes) = card_opt {
                let card = IdentityPublic::from_bytes(&card_bytes).map_err(|e| {
                    StateError::Corrupted(format!(
                        "cached identity {id_hex} public_card invalid: {e}"
                    ))
                })?;
                if card.id() != id
                    || card.sign_public_key() != &sign_pk
                    || card.inbox_public_key() != &inbox_pk
                    || card.inbox_room_id() != inbox_room_id
                {
                    return Err(StateError::Corrupted(format!(
                        "cached identity {id_hex} public_card binding mismatches row"
                    )));
                }
                true
            } else {
                false
            };
            out.push(IdentityRecord {
                id,
                sign_pk,
                inbox_pk,
                inbox_room_id,
                has_private: has_priv,
                has_verified_card,
                keystore_backend: ks_backend,
                keystore_namespace: ks_namespace,
            });
        }
        Ok(out)
    }

    /// Remove a local Identity record (and its private seed if `has_private` is true).
    /// Re-verifies `has_private` and `keystore_backend` INSIDE `acquire_credential_lock()`
    /// so a concurrent upgrade from public -> private cannot bypass user confirmation, and
    /// switching `PLICA_KEYSTORE` cannot delete from the wrong backend.
    pub fn remove_identity(
        &mut self,
        id: &IdentityId,
        keystore: &dyn KeyStore,
        allow_private: bool,
    ) -> Result<bool, StateError> {
        let _cred_lock = self.acquire_credential_lock()?;
        self.reconcile_pending_credentials_locked(keystore)?;
        let Some(rec) = self.get_identity_record(id)? else {
            return Ok(false);
        };
        let id_hex = id.to_hex();
        if rec.has_private {
            if !allow_private {
                return Err(StateError::PrivateDeleteConfirmationRequired(id_hex));
            }
            if let Some(ref exp) = rec.keystore_backend
                && exp != keystore.backend_id()
            {
                return Err(StateError::KeystoreBackendMismatch {
                    expected: exp.clone(),
                    actual: keystore.backend_id().to_string(),
                });
            }
            let account = identity_secret_account(&id_hex);
            let backend = keystore.backend_id();
            let active_ns = keystore.namespace();
            let target_ns = rec.keystore_namespace.as_deref().unwrap_or(&active_ns);
            self.ensure_no_other_backend_pending(&account, backend)?;

            // On normal deletion (unlike crash-recovery journal replay), verify that the private
            // seed actually exists in the target keystore backend+namespace AND cryptographically
            // matches this Identity before deleting! This guarantees legacy rows or moved
            // `PLICA_HOME` profiles NEVER report "deleted" while leaving the real seed behind!
            let secret = Zeroizing::new(
                keystore
                    .get_secret_in_namespace(&account, target_ns)?
                    .ok_or_else(|| {
                        StateError::Corrupted(format!(
                            "refusing to delete private identity {id_hex}: seed not found in active keystore backend '{backend}' (namespace '{target_ns}'); switch to the original keystore/PLICA_HOME so the private seed is not left orphaned"
                        ))
                    })?,
            );
            if secret.len() != IDENTITY_PRIVATE_SEED_LEN {
                return Err(StateError::Corrupted(format!(
                    "refusing to delete private identity {id_hex}: stored seed length mismatch"
                )));
            }
            let mut arr = [0u8; IDENTITY_PRIVATE_SEED_LEN];
            arr.copy_from_slice(&secret);
            let derived = Identity::from_combined_seed(&arr);
            arr.zeroize();
            if derived.id() != *id
                || *derived.sign_public_key() != rec.sign_pk
                || *derived.inbox_public_key() != rec.inbox_pk
            {
                return Err(StateError::Corrupted(format!(
                    "refusing to delete private identity {id_hex}: keystore seed does not match database public keys"
                )));
            }

            // 1. Persist delete intent before removing Keychain secret so any crash/commit failure
            //    after Keychain delete is cleanly finished on next startup via `reconcile_pending_credentials`.
            self.conn.execute(
                "INSERT OR REPLACE INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend, keystore_namespace)
                 VALUES (?1, 'delete', 'identity', ?2, 1, ?3, ?4)",
                params![account, id_hex, backend, target_ns],
            )?;

            match keystore.delete_secret_in_namespace_checked(&account, target_ns) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(StateError::Corrupted(format!(
                        "private identity {id_hex} seed disappeared from keystore during deletion"
                    )));
                }
                Err(e) => {
                    // Keep `pending_cred_ops` intact on keystore delete error (e.g., unlink succeeded
                    // before `sync_parent_dir` failed) so the next reconciliation finishes deletion!
                    return Err(e.into());
                }
            }

            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let n = tx.execute(
                "DELETE FROM identities WHERE identity_id = ?1",
                params![id_hex],
            )?;
            tx.execute(
                "DELETE FROM pending_cred_ops WHERE account = ?1",
                params![account],
            )?;
            tx.commit()?;
            Ok(n > 0)
        } else {
            let n = self.conn.execute(
                "DELETE FROM identities WHERE identity_id = ?1",
                params![id_hex],
            )?;
            Ok(n > 0)
        }
    }

    // ---- Rooms ----

    pub fn save_room_private(
        &self,
        room: &Room,
        keystore: &dyn KeyStore,
    ) -> Result<(), StateError> {
        let _cred_lock = self.acquire_credential_lock()?;
        self.reconcile_pending_credentials_locked(keystore)?;
        let id_hex = room.id().to_hex();
        let backend = keystore.backend_id();
        let namespace = keystore.namespace();
        let mut target_ns = namespace.clone();
        if let Some(existing) = self.get_room_record(&room.id())? {
            if existing.public_key != *room.public_key() {
                return Err(StateError::ConflictingKey(id_hex));
            }
            if existing.has_private
                && let Some(ref exp) = existing.keystore_backend
                && exp != backend
            {
                return Err(StateError::KeystoreBackendMismatch {
                    expected: exp.clone(),
                    actual: backend.to_string(),
                });
            }
            if existing.has_private
                && let Some(ref exp_ns) = existing.keystore_namespace
            {
                target_ns = exp_ns.clone();
            }
        }
        let account = room_secret_account(&id_hex);
        self.ensure_no_other_backend_pending(&account, backend)?;
        let existing_secret = keystore
            .get_secret_in_namespace(&account, &target_ns)?
            .map(Zeroizing::new);
        let existed_in_ks = existing_secret.is_some();
        if let Some(ref cur) = existing_secret
            && cur.as_slice() != room.private_seed().as_slice()
        {
            // Never silently overwrite an existing Room private seed (even if ML-KEM public key
            // matches because only the implicit-rejection seed `z` changed!).
            return Err(StateError::ConflictingKey(id_hex));
        }

        let stored_ns = if existed_in_ks {
            target_ns
        } else {
            self.conn.execute(
                "INSERT OR REPLACE INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend, keystore_namespace)
                 VALUES (?1, 'save', 'room', ?2, 0, ?3, ?4)",
                params![account, id_hex, backend, namespace],
            )?;

            if let Err(e) = keystore.put_secret(&account, room.private_seed()) {
                // Keep `pending_cred_ops` intact on keystore error so the next reconciliation cleans
                // up any partially published secret file safely.
                return Err(e.into());
            }
            namespace
        };

        let db_res: Result<(), rusqlite::Error> = (|| {
            let tx = ImmediateTx::begin(&self.conn)?;
            self.conn.execute(
                "INSERT INTO rooms (room_id, public_key, has_private, keystore_backend, keystore_namespace)
                 VALUES (?1, ?2, 1, ?3, ?4)
                 ON CONFLICT(room_id) DO UPDATE SET
                   has_private = 1,
                   keystore_backend = excluded.keystore_backend,
                   keystore_namespace = excluded.keystore_namespace",
                params![id_hex, room.public_key().as_slice(), backend, stored_ns],
            )?;
            self.conn.execute(
                "DELETE FROM pending_cred_ops WHERE account = ?1",
                params![account],
            )?;
            tx.commit()
        })();
        if let Err(e) = db_res {
            // Only clear the recovery intent journal if rollback cleanup of the newly written
            // Keychain secret succeeds (or if the secret already existed before this save);
            // otherwise leave `pending_cred_ops` intact so next startup cleans the orphan!
            let cleaned = if !existed_in_ks {
                keystore.delete_secret(&account).is_ok()
            } else {
                true
            };
            if cleaned {
                let _ = self.conn.execute(
                    "DELETE FROM pending_cred_ops WHERE account = ?1",
                    params![account],
                );
            }
            return Err(StateError::Sqlite(e));
        }
        Ok(())
    }

    pub fn save_room_public(&self, room: &RoomPublic) -> Result<(), StateError> {
        let _cred_lock = self.acquire_credential_lock()?;
        let id_hex = room.id().to_hex();
        if let Some(existing) = self.get_room_record(&room.id())? {
            if existing.public_key != *room.public_key() {
                return Err(StateError::ConflictingKey(id_hex));
            }
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO rooms (room_id, public_key, has_private) VALUES (?1, ?2, 0)",
            params![id_hex, room.public_key().as_slice()],
        )?;
        Ok(())
    }

    pub fn get_room_record(&self, id: &RoomId) -> Result<Option<RoomRecord>, StateError> {
        let sql = match (self.has_ks_backend_col, self.has_ks_namespace_col) {
            (true, true) => {
                "SELECT public_key, has_private, keystore_backend, keystore_namespace FROM rooms WHERE room_id = ?1"
            }
            (true, false) => {
                "SELECT public_key, has_private, keystore_backend, NULL FROM rooms WHERE room_id = ?1"
            }
            _ => "SELECT public_key, has_private, NULL, NULL FROM rooms WHERE room_id = ?1",
        };
        let row = self
            .conn
            .query_row(sql, params![id.to_hex()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            })
            .optional()?;
        match row {
            None => Ok(None),
            Some((pk, has_priv, ks_backend, ks_namespace)) => {
                let public_key: [u8; ML_KEM_768_PK_LEN] = pk
                    .try_into()
                    .map_err(|_| StateError::Corrupted("room public_key".into()))?;
                let room_pub = RoomPublic::from_bytes(&public_key).map_err(|e| {
                    StateError::Corrupted(format!("cached room public_key invalid: {e}"))
                })?;
                if room_pub.id() != *id {
                    return Err(StateError::Corrupted(
                        "cached room public_key does not match room_id".into(),
                    ));
                }
                Ok(Some(RoomRecord {
                    id: *id,
                    public_key,
                    has_private: has_priv,
                    keystore_backend: ks_backend,
                    keystore_namespace: ks_namespace,
                }))
            }
        }
    }

    pub fn load_room_private(
        &self,
        id: &RoomId,
        keystore: &dyn KeyStore,
    ) -> Result<Room, StateError> {
        let id_hex = id.to_hex();
        let rec = self.get_room_record(id)?;
        if let Some(ref r) = rec
            && let Some(ref expected) = r.keystore_backend
            && expected != keystore.backend_id()
        {
            return Err(StateError::KeystoreBackendMismatch {
                expected: expected.clone(),
                actual: keystore.backend_id().to_string(),
            });
        }
        let active_ns = keystore.namespace();
        let target_ns = rec
            .as_ref()
            .and_then(|r| r.keystore_namespace.as_deref())
            .unwrap_or(&active_ns);
        let secret = Zeroizing::new(
            keystore
                .get_secret_in_namespace(&room_secret_account(&id_hex), target_ns)?
                .ok_or_else(|| StateError::NotFound(id_hex.clone()))?,
        );
        if secret.len() != ML_KEM_768_SEED_LEN {
            return Err(StateError::Corrupted("room seed length".into()));
        }
        let mut arr = [0u8; ML_KEM_768_SEED_LEN];
        arr.copy_from_slice(&secret);
        let room = Room::from_seed(arr);
        arr.zeroize();
        if room.id() != *id {
            return Err(StateError::Corrupted("room seed ID mismatch".into()));
        }
        if let Some(rec) = rec
            && rec.public_key != *room.public_key()
        {
            return Err(StateError::Corrupted(
                "room Keychain seed public key mismatches state.db".into(),
            ));
        }
        Ok(room)
    }

    pub fn list_rooms(&self) -> Result<Vec<RoomRecord>, StateError> {
        let sql = match (self.has_ks_backend_col, self.has_ks_namespace_col) {
            (true, true) => {
                "SELECT room_id, public_key, has_private, keystore_backend, keystore_namespace FROM rooms ORDER BY room_id ASC"
            }
            (true, false) => {
                "SELECT room_id, public_key, has_private, keystore_backend, NULL FROM rooms ORDER BY room_id ASC"
            }
            _ => {
                "SELECT room_id, public_key, has_private, NULL, NULL FROM rooms ORDER BY room_id ASC"
            }
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)? != 0,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_hex, pk, has_priv, ks_backend, ks_namespace) = row?;
            let id =
                RoomId::from_hex(&id_hex).ok_or_else(|| StateError::Corrupted("room_id".into()))?;
            let public_key: [u8; ML_KEM_768_PK_LEN] = pk
                .try_into()
                .map_err(|_| StateError::Corrupted("room public_key".into()))?;
            let room_pub = RoomPublic::from_bytes(&public_key).map_err(|e| {
                StateError::Corrupted(format!("cached room {id_hex} public_key invalid: {e}"))
            })?;
            if room_pub.id() != id {
                return Err(StateError::Corrupted(format!(
                    "cached room {id_hex} public_key does not match room_id"
                )));
            }
            out.push(RoomRecord {
                id,
                public_key,
                has_private: has_priv,
                keystore_backend: ks_backend,
                keystore_namespace: ks_namespace,
            });
        }
        Ok(out)
    }

    /// Remove a local Room record (and its private seed if `has_private` is true).
    /// Re-verifies `has_private` and `keystore_backend` INSIDE `acquire_credential_lock()`.
    pub fn remove_room(
        &mut self,
        id: &RoomId,
        keystore: &dyn KeyStore,
        allow_private: bool,
    ) -> Result<bool, StateError> {
        let _cred_lock = self.acquire_credential_lock()?;
        self.reconcile_pending_credentials_locked(keystore)?;
        let Some(rec) = self.get_room_record(id)? else {
            return Ok(false);
        };
        let id_hex = id.to_hex();
        if rec.has_private {
            if !allow_private {
                return Err(StateError::PrivateDeleteConfirmationRequired(id_hex));
            }
            if let Some(ref exp) = rec.keystore_backend
                && exp != keystore.backend_id()
            {
                return Err(StateError::KeystoreBackendMismatch {
                    expected: exp.clone(),
                    actual: keystore.backend_id().to_string(),
                });
            }
            let account = room_secret_account(&id_hex);
            let backend = keystore.backend_id();
            let active_ns = keystore.namespace();
            let target_ns = rec.keystore_namespace.as_deref().unwrap_or(&active_ns);
            self.ensure_no_other_backend_pending(&account, backend)?;

            // On normal deletion (unlike crash-recovery journal replay), verify that the Room seed
            // exists in the target backend+namespace AND derives this exact Room before deleting!
            let secret = Zeroizing::new(
                keystore
                    .get_secret_in_namespace(&account, target_ns)?
                    .ok_or_else(|| {
                        StateError::Corrupted(format!(
                            "refusing to delete private room {id_hex}: seed not found in active keystore backend '{backend}' (namespace '{target_ns}'); switch to the original keystore/PLICA_HOME so the private seed is not left orphaned"
                        ))
                    })?,
            );
            if secret.len() != ML_KEM_768_SEED_LEN {
                return Err(StateError::Corrupted(format!(
                    "refusing to delete private room {id_hex}: stored seed length mismatch"
                )));
            }
            let mut arr = [0u8; ML_KEM_768_SEED_LEN];
            arr.copy_from_slice(&secret);
            let derived = Room::from_seed(arr);
            arr.zeroize();
            if derived.id() != *id || *derived.public_key() != rec.public_key {
                return Err(StateError::Corrupted(format!(
                    "refusing to delete private room {id_hex}: keystore seed does not match database public key"
                )));
            }

            self.conn.execute(
                "INSERT OR REPLACE INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend, keystore_namespace)
                 VALUES (?1, 'delete', 'room', ?2, 1, ?3, ?4)",
                params![account, id_hex, backend, target_ns],
            )?;

            match keystore.delete_secret_in_namespace_checked(&account, target_ns) {
                Ok(true) => {}
                Ok(false) => {
                    return Err(StateError::Corrupted(format!(
                        "private room {id_hex} seed disappeared from keystore during deletion"
                    )));
                }
                Err(e) => {
                    // Keep `pending_cred_ops` intact on keystore delete error (e.g., unlink succeeded
                    // before `sync_parent_dir` failed) so the next reconciliation finishes deletion!
                    return Err(e.into());
                }
            }

            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let n = tx.execute("DELETE FROM rooms WHERE room_id = ?1", params![id_hex])?;
            tx.execute(
                "DELETE FROM pending_cred_ops WHERE account = ?1",
                params![account],
            )?;
            tx.commit()?;
            Ok(n > 0)
        } else {
            let n = self
                .conn
                .execute("DELETE FROM rooms WHERE room_id = ?1", params![id_hex])?;
            Ok(n > 0)
        }
    }

    // ---- Contacts (stored in SQLite, exported as TSV) ----

    pub fn load_contacts(&self) -> Result<AliasBook, StateError> {
        let mut stmt = self
            .conn
            .prepare("SELECT target_id, name, relay, ttl FROM contacts ORDER BY target_id ASC")?;
        let mut book = AliasBook::default();
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (id, name, relay, ttl) = row?;
            let alias = if name.is_empty() {
                None
            } else {
                Some(name.as_str())
            };
            book.set_metadata(&id, alias, relay, ttl)?;
        }
        Ok(book)
    }

    /// Validate optional alias / relay / TTL values before mutating local state.
    pub fn validate_target_metadata_inputs(
        name: Option<&str>,
        relay: Option<&str>,
        ttl: Option<&str>,
    ) -> Result<ValidatedTargetMetadata, StateError> {
        let valid_name = match name {
            Some(n) => {
                plica_protocol::validate_alias(n)
                    .map_err(|e| StateError::Config(ConfigError::InvalidAlias(e.to_string())))?;
                if n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(StateError::Config(ConfigError::InvalidAlias(
                        "alias cannot be a 64-character hex string (reserved for full IDs)".into(),
                    )));
                }
                Some(n.to_owned())
            }
            None => None,
        };
        let normalized_relay = match relay {
            Some(r) => {
                let (ep, pin_opt) = plica_relay_client::split_relay_and_pin(r)
                    .map_err(|e| StateError::Config(ConfigError::InvalidRelay(e)))?;
                Some(match pin_opt {
                    Some(p) => format!("{ep}#{}", hex::encode(p)),
                    None => ep,
                })
            }
            None => None,
        };
        let valid_ttl = match ttl {
            Some(t) => {
                parse_duration_secs(t)?;
                Some(t.trim().to_owned())
            }
            None => None,
        };
        Ok((valid_name, normalized_relay, valid_ttl))
    }

    /// Update any subset of `(name, relay, ttl)` metadata on a local Identity or Room.
    ///
    /// - `None`: preserve existing value
    /// - `Some(None)`: clear value
    /// - `Some(Some(v))`: validate and set value
    ///
    /// Deletes the metadata row automatically if all three fields become empty/unset.
    pub fn update_target_metadata(
        &self,
        id_hex: &str,
        name: Option<Option<&str>>,
        relay: Option<Option<&str>>,
        ttl: Option<Option<&str>>,
    ) -> Result<(), StateError> {
        if id_hex.len() != 64
            || !id_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StateError::Config(ConfigError::InvalidAlias(
                "ID must be 64-char lowercase hex".into(),
            )));
        }
        let (valid_name, normalized_relay, valid_ttl) =
            Self::validate_target_metadata_inputs(name.flatten(), relay.flatten(), ttl.flatten())?;

        let existing: Option<(String, Option<String>, Option<String>)> = self
            .conn
            .query_row(
                "SELECT name, relay, ttl FROM contacts WHERE target_id = ?1",
                params![id_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let final_name = match name {
            Some(Some(_)) => valid_name.unwrap_or_default(),
            Some(None) => String::new(),
            None => existing.as_ref().map(|e| e.0.clone()).unwrap_or_default(),
        };
        let final_relay = match relay {
            Some(Some(_)) => normalized_relay,
            Some(None) => None,
            None => existing.as_ref().and_then(|e| e.1.clone()),
        };
        let final_ttl = match ttl {
            Some(Some(_)) => valid_ttl,
            Some(None) => None,
            None => existing.and_then(|e| e.2),
        };

        if final_name.is_empty() && final_relay.is_none() && final_ttl.is_none() {
            self.conn
                .execute("DELETE FROM contacts WHERE target_id = ?1", params![id_hex])?;
            return Ok(());
        }

        self.conn.execute(
            "INSERT INTO contacts (target_id, name, relay, ttl) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(target_id) DO UPDATE SET
               name = excluded.name,
               relay = excluded.relay,
               ttl = excluded.ttl",
            params![id_hex, final_name, final_relay, final_ttl],
        )?;
        Ok(())
    }

    pub fn set_contact(
        &self,
        id_hex: &str,
        name: &str,
        relay: Option<String>,
        ttl: Option<String>,
    ) -> Result<(), StateError> {
        // Validate via AliasBook rules
        if id_hex.len() != 64
            || !id_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StateError::Config(ConfigError::InvalidAlias(
                "ID must be 64-char lowercase hex".into(),
            )));
        }
        plica_protocol::validate_alias(name)
            .map_err(|e| StateError::Config(ConfigError::InvalidAlias(e.to_string())))?;
        if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StateError::Config(ConfigError::InvalidAlias(
                "contact alias cannot be a 64-character hex string (reserved for full IDs)".into(),
            )));
        }
        let normalized_relay = match relay {
            Some(ref r) => {
                let (ep, pin_opt) = plica_relay_client::split_relay_and_pin(r)
                    .map_err(|e| StateError::Config(ConfigError::InvalidRelay(e)))?;
                Some(match pin_opt {
                    Some(p) => format!("{ep}#{}", hex::encode(p)),
                    None => ep,
                })
            }
            None => None,
        };
        if let Some(ref t) = ttl {
            parse_duration_secs(t)?;
        }

        // Preserve existing relay/ttl if caller omitted them
        let existing: Option<(Option<String>, Option<String>)> = self
            .conn
            .query_row(
                "SELECT relay, ttl FROM contacts WHERE target_id = ?1",
                params![id_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let final_relay = normalized_relay.or_else(|| existing.as_ref().and_then(|e| e.0.clone()));
        let final_ttl = ttl
            .or_else(|| existing.and_then(|e| e.1))
            .map(|t| t.trim().to_owned());

        self.conn.execute(
            "INSERT INTO contacts (target_id, name, relay, ttl) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(target_id) DO UPDATE SET
               name = excluded.name,
               relay = excluded.relay,
               ttl = excluded.ttl",
            params![id_hex, name, final_relay, final_ttl],
        )?;
        Ok(())
    }

    pub fn remove_contact(&self, id_hex: &str) -> Result<bool, StateError> {
        let n = self
            .conn
            .execute("DELETE FROM contacts WHERE target_id = ?1", params![id_hex])?;
        Ok(n > 0)
    }

    pub fn list_contacts(&self) -> Result<Vec<(String, AliasEntry)>, StateError> {
        let book = self.load_contacts()?;
        let mut items: Vec<(String, AliasEntry)> =
            book.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(items)
    }

    /// Resolve a user-supplied identifier (exact 64-hex, unique contact name, or unique >=4-char hex prefix)
    /// against known local `rooms` and/or `identities`.
    fn has_room_id(&self, id_hex: &str) -> Result<bool, StateError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM rooms WHERE room_id = ?1 LIMIT 1",
                params![id_hex],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    fn has_identity_id(&self, id_hex: &str) -> Result<bool, StateError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM identities WHERE identity_id = ?1 LIMIT 1",
                params![id_hex],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Indexed PK range lookup for lowercase hex fingerprint prefixes without scanning or
    /// verifying unrelated cards in the table (`'g' > 'f'` gives an exact ASCII upper bound).
    fn find_ids_by_prefix(
        &self,
        table: &str,
        col: &str,
        prefix: &str,
    ) -> Result<Vec<String>, StateError> {
        let upper = format!("{prefix}g");
        let sql = format!(
            "SELECT {col} FROM {table} WHERE {col} >= ?1 AND {col} < ?2 ORDER BY {col} ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![prefix, upper], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let id = row?;
            if id.len() == 64 && id.starts_with(prefix) {
                out.push(id);
            }
        }
        Ok(out)
    }

    pub fn resolve_known_id(
        &self,
        input: &str,
        aliases: &AliasBook,
        search_rooms: bool,
        search_identities: bool,
    ) -> Result<String, StateError> {
        let trimmed = input.trim();
        // 1. Exact 64-char lowercase hex
        if trimmed.len() == 64
            && trimmed
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(trimmed.to_string());
        }
        // 2+3. Collect BOTH exact contact-name matches AND hex fingerprint prefix matches into a
        // single candidate set so a pure-hex alias NEVER silently shadows another entity's short
        // fingerprint (forbids implicit cross-namespace disambiguation!).
        // Uses indexed ID-only SQL queries instead of full-table card verification; callers verify
        // cryptographic bindings on the single resolved target via `get_room_record`/`get_identity_record`.
        let mut candidates: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

        // 2. Contact name matches (filtered by entity type when Room & Identity share a name)
        let raw_matches = aliases.matching_ids(trimmed);
        if !raw_matches.is_empty() {
            let filtered: Vec<String> = if search_rooms != search_identities {
                let mut typed = Vec::new();
                let mut fallback = Vec::new();
                for id in raw_matches {
                    if search_rooms {
                        if self.has_room_id(&id)? {
                            typed.push(id);
                        } else if !self.has_identity_id(&id)? {
                            fallback.push(id);
                        }
                    } else if self.has_identity_id(&id)? {
                        typed.push(id);
                    } else if !self.has_room_id(&id)? {
                        fallback.push(id);
                    }
                }
                if !typed.is_empty() { typed } else { fallback }
            } else {
                raw_matches
            };
            for id in filtered {
                candidates.insert(id);
            }
        }

        // 3. Hex fingerprint prefix matches (>= 4 lowercase hex chars) via indexed PK range scan
        let lower = trimmed.to_ascii_lowercase();
        if lower.len() >= 4
            && lower.len() < 64
            && lower
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            if search_rooms {
                for h in self.find_ids_by_prefix("rooms", "room_id", &lower)? {
                    candidates.insert(h);
                }
            }
            if search_identities {
                for h in self.find_ids_by_prefix("identities", "identity_id", &lower)? {
                    candidates.insert(h);
                }
            }
        }

        match candidates.len() {
            1 => return Ok(candidates.into_iter().next().unwrap()),
            n if n > 1 => {
                return Err(StateError::Config(ConfigError::AmbiguousAlias {
                    alias: trimmed.to_string(),
                    matches: candidates
                        .iter()
                        .map(|s| &s[..12])
                        .collect::<Vec<_>>()
                        .join(", "),
                }));
            }
            _ => {}
        }
        Err(StateError::Config(ConfigError::UnknownTarget(
            trimmed.to_string(),
        )))
    }

    // ---- Cursors & Messages ----

    pub fn get_cursor(&self, room_id: &RoomId, relay: &str) -> Result<u64, StateError> {
        let seq: Option<i64> = self
            .conn
            .query_row(
                "SELECT sequence FROM cursors WHERE room_id = ?1 AND relay = ?2",
                params![room_id.to_hex(), relay],
                |r| r.get(0),
            )
            .optional()?;
        Ok(seq.map(decode_u64_sortable).unwrap_or(0))
    }

    pub fn reset_cursor(&self, room_id: &RoomId, relay: &str) -> Result<(), StateError> {
        self.conn.execute(
            "DELETE FROM cursors WHERE room_id = ?1 AND relay = ?2",
            params![room_id.to_hex(), relay],
        )?;
        Ok(())
    }

    pub fn insert_message_if_new(
        &self,
        msg: &VerifiedMessage,
        received_at_us: u64,
    ) -> Result<bool, StateError> {
        let n = self.conn.execute(
            INSERT_MESSAGE_SQL,
            params![
                msg.room_id.to_hex(),
                msg.message_digest.as_slice(),
                hex::encode(msg.message_id),
                msg.identity_id.to_hex(),
                encode_u64_sortable(msg.timestamp_us),
                encode_u64_sortable(received_at_us),
                &msg.text,
                msg.raw_plaintext.as_slice(),
            ],
        )?;
        Ok(n > 0)
    }

    /// Atomically persist a batch of verified messages and advance the `(room_id, relay)` cursor.
    /// Returns the indices into `batch` of only the newly inserted messages (zero `VerifiedMessage` clones!).
    pub fn commit_batch_and_cursor(
        &mut self,
        room_id: &RoomId,
        relay: &str,
        new_cursor: u64,
        batch: &[(VerifiedMessage, u64)],
    ) -> Result<Vec<usize>, StateError> {
        for (msg, _) in batch {
            if msg.room_id != *room_id {
                return Err(StateError::Corrupted(format!(
                    "batch message room_id {} does not match cursor room_id {}",
                    msg.room_id.to_hex(),
                    room_id.to_hex()
                )));
            }
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut newly_added_indices = Vec::new();
        {
            let mut stmt = tx.prepare_cached(INSERT_MESSAGE_SQL)?;
            for (idx, (msg, received_at_us)) in batch.iter().enumerate() {
                let n = stmt.execute(params![
                    msg.room_id.to_hex(),
                    msg.message_digest.as_slice(),
                    hex::encode(msg.message_id),
                    msg.identity_id.to_hex(),
                    encode_u64_sortable(msg.timestamp_us),
                    encode_u64_sortable(*received_at_us),
                    &msg.text,
                    msg.raw_plaintext.as_slice(),
                ])?;
                if n > 0 {
                    newly_added_indices.push(idx);
                }
            }
        }
        tx.execute(
            "INSERT INTO cursors (room_id, relay, sequence) VALUES (?1, ?2, ?3)
             ON CONFLICT(room_id, relay) DO UPDATE SET sequence = excluded.sequence",
            params![room_id.to_hex(), relay, encode_u64_sortable(new_cursor)],
        )?;
        tx.commit()?;
        Ok(newly_added_indices)
    }

    /// Stream indexed log rows for `plica log` with full unsigned `u64` timestamp ordering (`0..=u64::MAX`).
    /// For `last_n`, runs inside a single WAL read snapshot to find the exact Nth boundary key via
    /// lightweight index-only `LIMIT 1 OFFSET (N-1)`, then streams full `text_utf8` strictly in
    /// ascending index order with ZERO `USE TEMP B-TREE FOR ORDER BY` over message bodies!
    pub fn for_each_log_row<F>(
        &self,
        room_id: &RoomId,
        since_us: Option<u64>,
        until_us: Option<u64>,
        by_received: bool,
        last_n: Option<usize>,
        mut on_row: F,
    ) -> Result<(), StateError>
    where
        F: FnMut(u64, u64, &IdentityId, &str, &str) -> std::io::Result<()>,
    {
        let min_v = encode_u64_sortable(since_us.unwrap_or(0));
        let max_v = encode_u64_sortable(until_us.unwrap_or(u64::MAX));
        let room_hex = room_id.to_hex();

        const MAX_LOG_LAST_ROWS: usize = 100_000;
        if let Some(limit) = last_n {
            if limit > MAX_LOG_LAST_ROWS {
                return Err(StateError::Corrupted(format!(
                    "--last {limit} exceeds maximum {MAX_LOG_LAST_ROWS} rows; omit --last or narrow with --since/--until"
                )));
            }
            if limit == 0 {
                return Ok(());
            }
            // Hold one consistent WAL read snapshot across the lightweight boundary lookup and
            // the ascending index stream so concurrent writers cannot skew the window!
            self.conn.execute_batch("BEGIN DEFERRED;")?;
            struct ReadTxGuard<'a>(&'a Connection);
            impl Drop for ReadTxGuard<'_> {
                fn drop(&mut self) {
                    let _ = self.0.execute_batch("ROLLBACK;");
                }
            }
            let _snap = ReadTxGuard(&self.conn);
            let offset = (limit - 1) as i64;
            if by_received {
                let boundary: Option<(i64, i64)> = self
                    .conn
                    .query_row(
                        "SELECT received_at_us, rowid FROM messages
                         WHERE room_id = ?1 AND received_at_us >= ?2 AND received_at_us <= ?3
                         ORDER BY received_at_us DESC, rowid DESC
                         LIMIT 1 OFFSET ?4",
                        params![&room_hex, min_v, max_v, offset],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((b_recv, b_rowid)) = boundary {
                    let mut stmt = self.conn.prepare(
                        "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                         FROM messages
                         WHERE room_id = ?1
                           AND received_at_us >= ?2 AND received_at_us <= ?3
                           AND (received_at_us > ?2 OR rowid >= ?4)
                         ORDER BY received_at_us ASC, rowid ASC
                         LIMIT ?5",
                    )?;
                    let mut rows =
                        stmt.query(params![&room_hex, b_recv, max_v, b_rowid, limit as i64])?;
                    while let Some(r) = rows.next()? {
                        let iid_s: String = r.get(0)?;
                        let mid: String = r.get(1)?;
                        let ts = decode_u64_sortable(r.get::<_, i64>(2)?);
                        let recv = decode_u64_sortable(r.get::<_, i64>(3)?);
                        let text: String = r.get(4)?;
                        let iid = IdentityId::from_hex(&iid_s)
                            .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
                        on_row(ts, recv, &iid, &mid, &text)?;
                    }
                    return Ok(());
                }
            } else {
                let boundary: Option<(i64, i64, i64)> = self
                    .conn
                    .query_row(
                        "SELECT timestamp_us, received_at_us, rowid FROM messages
                         WHERE room_id = ?1 AND timestamp_us >= ?2 AND timestamp_us <= ?3
                         ORDER BY timestamp_us DESC, received_at_us DESC, rowid DESC
                         LIMIT 1 OFFSET ?4",
                        params![&room_hex, min_v, max_v, offset],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                if let Some((b_ts, b_recv, b_rowid)) = boundary {
                    let mut stmt = self.conn.prepare(
                        "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                         FROM messages
                         WHERE room_id = ?1
                           AND timestamp_us >= ?2 AND timestamp_us <= ?3
                           AND (timestamp_us > ?2 OR received_at_us > ?4 OR (received_at_us = ?4 AND rowid >= ?5))
                         ORDER BY timestamp_us ASC, received_at_us ASC, rowid ASC
                         LIMIT ?6",
                    )?;
                    let mut rows = stmt.query(params![
                        &room_hex,
                        b_ts,
                        max_v,
                        b_recv,
                        b_rowid,
                        limit as i64
                    ])?;
                    while let Some(r) = rows.next()? {
                        let iid_s: String = r.get(0)?;
                        let mid: String = r.get(1)?;
                        let ts = decode_u64_sortable(r.get::<_, i64>(2)?);
                        let recv = decode_u64_sortable(r.get::<_, i64>(3)?);
                        let text: String = r.get(4)?;
                        let iid = IdentityId::from_hex(&iid_s)
                            .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
                        on_row(ts, recv, &iid, &mid, &text)?;
                    }
                    return Ok(());
                }
            }
            // Fewer than `limit` rows exist in range: stream all matching rows in ascending index order!
            let sql = if by_received {
                "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                 FROM messages
                 WHERE room_id = ?1 AND received_at_us >= ?2 AND received_at_us <= ?3
                 ORDER BY received_at_us ASC, rowid ASC"
            } else {
                "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                 FROM messages
                 WHERE room_id = ?1 AND timestamp_us >= ?2 AND timestamp_us <= ?3
                 ORDER BY timestamp_us ASC, received_at_us ASC, rowid ASC"
            };
            let mut stmt = self.conn.prepare(sql)?;
            let mut rows = stmt.query(params![&room_hex, min_v, max_v])?;
            while let Some(r) = rows.next()? {
                let iid_s: String = r.get(0)?;
                let mid: String = r.get(1)?;
                let ts = decode_u64_sortable(r.get::<_, i64>(2)?);
                let recv = decode_u64_sortable(r.get::<_, i64>(3)?);
                let text: String = r.get(4)?;
                let iid = IdentityId::from_hex(&iid_s)
                    .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
                on_row(ts, recv, &iid, &mid, &text)?;
            }
            return Ok(());
        }

        let sql = if by_received {
            "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
             FROM messages
             WHERE room_id = ?1 AND received_at_us >= ?2 AND received_at_us <= ?3
             ORDER BY received_at_us ASC, rowid ASC"
        } else {
            "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
             FROM messages
             WHERE room_id = ?1 AND timestamp_us >= ?2 AND timestamp_us <= ?3
             ORDER BY timestamp_us ASC, received_at_us ASC, rowid ASC"
        };

        let mut stmt = self.conn.prepare(sql)?;
        let mut rows = stmt.query(params![&room_hex, min_v, max_v])?;
        while let Some(r) = rows.next()? {
            let iid_s: String = r.get(0)?;
            let mid: String = r.get(1)?;
            let ts = decode_u64_sortable(r.get::<_, i64>(2)?);
            let recv = decode_u64_sortable(r.get::<_, i64>(3)?);
            let text: String = r.get(4)?;
            let iid = IdentityId::from_hex(&iid_s)
                .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
            on_row(ts, recv, &iid, &mid, &text)?;
        }
        Ok(())
    }

    /// Look up the Nth most recent message (1-indexed: `n == 1` is latest) in `room_id`
    /// ordered strictly by stable local receive order (`received_at_us DESC, rowid DESC`),
    /// matching the in-memory `RecentMessageBuffer` so forged sender timestamps cannot hijack `/info` or `/quote`.
    pub fn find_message_by_nth_latest(
        &self,
        room_id: &RoomId,
        n: usize,
    ) -> Result<Option<StoredMessageSummary>, StateError> {
        if n == 0 {
            return Ok(None);
        }
        let offset = (n - 1) as i64;
        let row = self
            .conn
            .query_row(
                "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                 FROM messages
                 WHERE room_id = ?1
                 ORDER BY received_at_us DESC, rowid DESC
                 LIMIT 1 OFFSET ?2",
                params![room_id.to_hex(), offset],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((iid_s, mid, ts, recv, text)) => {
                let iid = IdentityId::from_hex(&iid_s)
                    .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
                Ok(Some(StoredMessageSummary {
                    timestamp_us: decode_u64_sortable(ts),
                    received_at_us: decode_u64_sortable(recv),
                    identity_id: iid,
                    message_id: mid,
                    text,
                }))
            }
        }
    }

    /// Look up messages matching a lowercase hex `message_id` prefix inside `room_id`
    /// using an index-friendly range scan on `idx_messages_room_mid (room_id, message_id)`
    /// (returns up to 2 matches to detect ambiguity without scanning the entire room).
    pub fn find_messages_by_id_prefix(
        &self,
        room_id: &RoomId,
        prefix_lower: &str,
    ) -> Result<Vec<StoredMessageSummary>, StateError> {
        if prefix_lower.is_empty()
            || !prefix_lower
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(Vec::new());
        }
        // Tight exclusive upper bound in ASCII/BINARY order: `'9' -> ':'`, `'f' -> 'g'`.
        let mut upper_bytes = prefix_lower.as_bytes().to_vec();
        *upper_bytes.last_mut().unwrap() += 1;
        let upper = String::from_utf8(upper_bytes).expect("ASCII hex + 1 is valid ASCII");

        let mut stmt = self.conn.prepare(
            "SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
             FROM messages
             WHERE room_id = ?1 AND message_id >= ?2 AND message_id < ?3
             LIMIT 2",
        )?;
        let rows = stmt.query_map(params![room_id.to_hex(), prefix_lower, upper], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (iid_s, mid, ts, recv, text) = row?;
            let iid = IdentityId::from_hex(&iid_s)
                .ok_or_else(|| StateError::Corrupted("identity_id".into()))?;
            out.push(StoredMessageSummary {
                timestamp_us: decode_u64_sortable(ts),
                received_at_us: decode_u64_sortable(recv),
                identity_id: iid,
                message_id: mid,
                text,
            });
        }
        Ok(out)
    }

    /// Stream raw archive entries directly from SQLite without loading all Plaintexts into memory.
    pub fn for_each_archive_entry<F>(
        &self,
        room_filter: Option<&RoomId>,
        on_entry: F,
    ) -> Result<(), StateError>
    where
        F: FnMut(&RoomId, &[u8]) -> Result<(), ArchiveError>,
    {
        self.for_each_archive_entry_filtered(room_filter, None, None, on_entry)
    }

    /// Stream archive entries filtered by optional RoomID and `timestamp_us` window (`--since` / `--until`),
    /// cryptographically re-verifying EVERY stored row's ML-DSA-65 signature, digest, ID, timestamp,
    /// and UTF-8 text before yielding it so corrupted local DB rows are caught before publishing an archive!
    pub fn for_each_archive_entry_filtered<F>(
        &self,
        room_filter: Option<&RoomId>,
        since_us: Option<u64>,
        until_us: Option<u64>,
        mut on_entry: F,
    ) -> Result<(), StateError>
    where
        F: FnMut(&RoomId, &[u8]) -> Result<(), ArchiveError>,
    {
        let min_v = encode_u64_sortable(since_us.unwrap_or(0));
        let max_v = encode_u64_sortable(until_us.unwrap_or(u64::MAX));
        let verify_row = |r: &rusqlite::Row<'_>| -> Result<(RoomId, Vec<u8>), StateError> {
            let rh: String = r.get(0)?;
            let digest_blob: Vec<u8> = r.get(1)?;
            let mid_hex: String = r.get(2)?;
            let iid_hex: String = r.get(3)?;
            let ts_enc: i64 = r.get(4)?;
            let text_utf8: String = r.get(5)?;
            let pt: Vec<u8> = r.get(6)?;
            let id =
                RoomId::from_hex(&rh).ok_or_else(|| StateError::Corrupted("room_id".into()))?;
            let verified = verify_plaintext(id, &pt).map_err(|e| {
                StateError::Corrupted(format!(
                    "stored message in room {rh} failed signature/format re-verification during export: {e}"
                ))
            })?;
            if verified.message_digest.as_slice() != digest_blob.as_slice()
                || hex::encode(verified.message_id) != mid_hex
                || verified.identity_id.to_hex() != iid_hex
                || verified.timestamp_us != decode_u64_sortable(ts_enc)
                || verified.text != text_utf8
            {
                return Err(StateError::Corrupted(format!(
                    "stored message metadata mismatch in room {rh} (message_id={mid_hex})"
                )));
            }
            Ok((id, pt))
        };
        if let Some(rid) = room_filter {
            let mut stmt = self.conn.prepare(
                "SELECT room_id, message_digest, message_id, identity_id, timestamp_us, text_utf8, raw_plaintext FROM messages
                 WHERE room_id = ?1 AND timestamp_us >= ?2 AND timestamp_us <= ?3
                 ORDER BY timestamp_us ASC, received_at_us ASC, rowid ASC",
            )?;
            let mut rows = stmt.query(params![rid.to_hex(), min_v, max_v])?;
            while let Some(r) = rows.next()? {
                let (id, pt) = verify_row(r)?;
                on_entry(&id, &pt)?;
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT room_id, message_digest, message_id, identity_id, timestamp_us, text_utf8, raw_plaintext FROM messages
                 WHERE timestamp_us >= ?1 AND timestamp_us <= ?2
                 ORDER BY room_id ASC, timestamp_us ASC, received_at_us ASC, rowid ASC",
            )?;
            let mut rows = stmt.query(params![min_v, max_v])?;
            while let Some(r) = rows.next()? {
                let (id, pt) = verify_row(r)?;
                on_entry(&id, &pt)?;
            }
        }
        Ok(())
    }

    /// Stream-verify a `PLICA-ARCHIVE` of ANY size (all ML-DSA-65 signatures + `ArchiveTrailer`
    /// SHA-256) into a private `0600` temporary SQLite staging database BEFORE acquiring the write
    /// lock on `state.db`, then atomically merge all verified rows in one `IMMEDIATE` transaction
    /// via `ATTACH DATABASE`. Guarantees O(1) RAM so every exported archive is always restorable!
    /// Newly inserted archived messages set `received_at_us = min(msg.timestamp_us, import_now_us)`
    /// so importing historical backups never jumps ahead of newly received real-time messages.
    pub fn import_archive_atomic<R: Read>(
        &mut self,
        reader: R,
        import_now_us: u64,
    ) -> Result<(u64, u64), StateError> {
        static STAGE_COUNTER: AtomicU64 = AtomicU64::new(0);
        struct StagingDbGuard {
            path: PathBuf,
        }
        impl Drop for StagingDbGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.path);
                let _ = fs::remove_file(format!("{}-wal", self.path.display()));
                let _ = fs::remove_file(format!("{}-shm", self.path.display()));
                let _ = fs::remove_file(format!("{}-journal", self.path.display()));
            }
        }

        let parent = self
            .db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let stage_path = parent.join(format!(
            ".archive-import.tmp.{}.{seq}.db",
            std::process::id()
        ));
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let _ = opts.open(&stage_path)?;
        }
        let stage_guard = StagingDbGuard {
            path: stage_path.clone(),
        };

        // Phase 1 (off main DB write lock, O(1) RAM): stream-verify every entry and stage to private scratch DB.
        let total = {
            let stage_conn = Connection::open(&stage_path)?;
            stage_conn.pragma_update(None, "journal_mode", "MEMORY")?;
            stage_conn.pragma_update(None, "synchronous", "OFF")?;
            stage_conn.execute_batch(
                "CREATE TABLE staged_messages (
                    room_id TEXT NOT NULL,
                    message_digest BLOB NOT NULL,
                    message_id TEXT NOT NULL,
                    identity_id TEXT NOT NULL,
                    timestamp_us INTEGER NOT NULL,
                    received_at_us INTEGER NOT NULL,
                    text_utf8 TEXT NOT NULL,
                    raw_plaintext BLOB NOT NULL
                );",
            )?;

            const STAGE_BATCH_SIZE: usize = 500;
            stage_conn.execute_batch("BEGIN")?;
            let mut in_batch = 0usize;
            let stream_res = read_archive_stream(reader, |msg| {
                let effective_recv_us = msg.timestamp_us.min(import_now_us);
                stage_conn
                    .prepare_cached(
                        "INSERT INTO staged_messages
                            (room_id, message_digest, message_id, identity_id, timestamp_us, received_at_us, text_utf8, raw_plaintext)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    )
                    .and_then(|mut stmt| {
                        stmt.execute(params![
                            msg.room_id.to_hex(),
                            msg.message_digest.as_slice(),
                            hex::encode(msg.message_id),
                            msg.identity_id.to_hex(),
                            encode_u64_sortable(msg.timestamp_us),
                            encode_u64_sortable(effective_recv_us),
                            msg.text,
                            msg.raw_plaintext,
                        ])
                    })
                    .map_err(|e| ArchiveError::Io(std::io::Error::other(e.to_string())))?;
                in_batch += 1;
                if in_batch >= STAGE_BATCH_SIZE {
                    stage_conn
                        .execute_batch("COMMIT; BEGIN")
                        .map_err(|e| ArchiveError::Io(std::io::Error::other(e.to_string())))?;
                    in_batch = 0;
                }
                Ok(())
            });
            match stream_res {
                Ok(n) => {
                    stage_conn.execute_batch("COMMIT")?;
                    n
                }
                Err(e) => {
                    let _ = stage_conn.execute_batch("ROLLBACK");
                    return Err(e.into());
                }
            }
        };

        if total == 0 {
            drop(stage_guard);
            return Ok((0, 0));
        }

        // Phase 2 (short atomic write lock): ATTACH verified staging DB and merge all rows in one transaction.
        let stage_path_str = stage_path.to_str().ok_or_else(|| {
            StateError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "staging database path is not valid UTF-8",
            ))
        })?;
        self.conn.execute(
            "ATTACH DATABASE ?1 AS archive_stage",
            params![stage_path_str],
        )?;
        let merge_res: Result<u64, rusqlite::Error> = (|| {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let added = tx.execute(
                "INSERT OR IGNORE INTO main.messages
                    (room_id, message_digest, message_id, identity_id, timestamp_us, received_at_us, text_utf8, raw_plaintext)
                 SELECT room_id, message_digest, message_id, identity_id, timestamp_us, received_at_us, text_utf8, raw_plaintext
                 FROM archive_stage.staged_messages",
                [],
            )? as u64;
            tx.commit()?;
            Ok(added)
        })();
        let detach_res = self.conn.execute("DETACH DATABASE archive_stage", []);
        drop(stage_guard);
        let added = merge_res?;
        detach_res?;
        Ok((total, added))
    }

    /// Atomically export a `PLICA-ARCHIVE` to `dest` with `0o600` permissions (no-overwrite by default).
    pub fn export_archive_atomic(
        &self,
        dest: &Path,
        room_filter: Option<&RoomId>,
    ) -> Result<u64, StateError> {
        self.export_archive_atomic_filtered(dest, room_filter, None, None, false)
    }

    /// Atomically export a `PLICA-ARCHIVE` to `dest` with `0o600` permissions (temp file + fsync +
    /// atomic no-overwrite link or `--force` rename + parent directory fsync).
    pub fn export_archive_atomic_with_force(
        &self,
        dest: &Path,
        room_filter: Option<&RoomId>,
        force: bool,
    ) -> Result<u64, StateError> {
        self.export_archive_atomic_filtered(dest, room_filter, None, None, force)
    }

    /// Atomically export a `PLICA-ARCHIVE` filtered by optional RoomID and `timestamp_us` window
    /// (`--since` / `--until`), refusing to overwrite active `state.db`, WAL/SHM, locks, or `keys/`.
    pub fn export_archive_atomic_filtered(
        &self,
        dest: &Path,
        room_filter: Option<&RoomId>,
        since_us: Option<u64>,
        until_us: Option<u64>,
        force: bool,
    ) -> Result<u64, StateError> {
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let base = dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("archive.plica");

        // Guard active internal state files (`state.db`, `-wal`, `-shm`, `locks/*`, `keys/*`) against overwrite
        // using BOTH OS file identity `(dev, ino)` AND case-insensitive canonical path matching (macOS/Windows).
        let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let dest_norm = canon_parent.join(base);
        let db_canon = fs::canonicalize(&self.db_path).unwrap_or_else(|_| self.db_path.clone());
        let db_parent_canon = db_canon
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let db_base_lower = db_canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("state.db")
            .to_ascii_lowercase();
        let protected_files = [
            db_canon.clone(),
            PathBuf::from(format!("{}-wal", db_canon.display())),
            PathBuf::from(format!("{}-shm", db_canon.display())),
        ];
        let protected_names_lower = [
            db_base_lower.clone(),
            format!("{db_base_lower}-wal"),
            format!("{db_base_lower}-shm"),
        ];
        let locks_canon =
            fs::canonicalize(&self.locks_dir).unwrap_or_else(|_| self.locks_dir.clone());
        let keys_canon = fs::canonicalize(&self.keys_dir).unwrap_or_else(|_| self.keys_dir.clone());

        let dest_lower_str = dest_norm.to_string_lossy().to_ascii_lowercase();
        let locks_lower_str = locks_canon.to_string_lossy().to_ascii_lowercase();
        let keys_lower_str = keys_canon.to_string_lossy().to_ascii_lowercase();
        let base_lower = base.to_ascii_lowercase();

        let same_inode_as_protected = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                fs::metadata(dest).ok().is_some_and(|dm| {
                    protected_files.iter().any(|pf| {
                        fs::metadata(pf)
                            .ok()
                            .is_some_and(|pm| pm.dev() == dm.dev() && pm.ino() == dm.ino())
                    })
                })
            }
            #[cfg(not(unix))]
            {
                false
            }
        };
        let same_dir_case_variant = canon_parent
            .to_string_lossy()
            .eq_ignore_ascii_case(&db_parent_canon.to_string_lossy())
            && protected_names_lower.contains(&base_lower);

        let inside_protected_dir = |target_lower: &str, dir_lower: &str| {
            target_lower == dir_lower
                || target_lower.starts_with(&format!("{dir_lower}/"))
                || target_lower.starts_with(&format!("{dir_lower}\\"))
        };

        if same_inode_as_protected
            || same_dir_case_variant
            || protected_files.contains(&dest_norm)
            || dest_norm.starts_with(&locks_canon)
            || dest_norm == keys_canon
            || dest_norm.starts_with(&keys_canon)
            || inside_protected_dir(&dest_lower_str, &locks_lower_str)
            || inside_protected_dir(&dest_lower_str, &keys_lower_str)
        {
            return Err(StateError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to overwrite active plica state database, lock file, or keys directory",
            )));
        }

        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{base}.tmp.{}.{n}", std::process::id()));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let tmp_file = opts.open(&tmp_path)?;

        let write_res: Result<u64, StateError> = (|| {
            let mut buf_writer = BufWriter::new(tmp_file);
            let count = {
                let mut writer = ArchiveWriter::new(&mut buf_writer)?;
                self.for_each_archive_entry_filtered(
                    room_filter,
                    since_us,
                    until_us,
                    |rid, pt| writer.write_entry(rid, pt),
                )?;
                writer.finish()?
            };
            let inner = buf_writer.into_inner().map_err(|e| e.into_error())?;
            inner.sync_all()?;
            drop(inner);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
            }
            if force {
                fs::rename(&tmp_path, dest)?;
            } else {
                match fs::hard_link(&tmp_path, dest) {
                    Ok(()) => {
                        let _ = fs::remove_file(&tmp_path);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        return Err(StateError::Io(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            format!(
                                "archive target '{}' already exists (pass --force to overwrite)",
                                dest.display()
                            ),
                        )));
                    }
                    Err(e) => return Err(StateError::Io(e)),
                }
            }
            plica_relay_client::sync_parent_dir(dest)?;
            Ok(count)
        })();

        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_res
    }
}

/// Tiny RAII wrapper for `BEGIN IMMEDIATE ... COMMIT / ROLLBACK` on `&Connection`.
struct ImmediateTx<'a> {
    conn: &'a Connection,
    committed: bool,
}

impl<'a> ImmediateTx<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, rusqlite::Error> {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        Ok(Self {
            conn,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<(), rusqlite::Error> {
        self.conn.execute_batch("COMMIT;")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for ImmediateTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}
