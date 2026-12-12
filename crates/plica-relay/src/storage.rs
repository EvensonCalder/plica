use crate::wire::{
    DIR_BACKWARD, DIR_FORWARD, READ_STATUS_BOUNDARY, READ_STATUS_MORE, READ_STATUS_NEED_BUDGET,
    RECORD_HEADER_BYTES, ReadResultResp, WireRecord,
};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, params, params_from_iter,
};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub use plica_relay_client::transport::{decode_u64_sortable, encode_u64_sortable};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("PostgreSQL error: {0}")]
    Postgres(String),
    #[error("commit outcome uncertain after transport failure: {0}")]
    CommitUncertain(String),
    #[error("query cancelled")]
    Cancelled,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TTL must be >= 1 second")]
    InvalidTtl,
    #[error("TTL timestamp addition overflow")]
    TtlOverflow,
    #[error("global sequence space exhausted")]
    SequenceExhausted,
    #[error("corrupted Relay metadata: {0}")]
    CorruptedMetadata(String),
    #[error("server clock jumped abnormally (rollback or forward step)")]
    ClockAnomaly,
    #[error("storage capacity limit reached")]
    CapacityExceeded,
    #[error("database is already locked by another active Relay instance: {0}")]
    InstanceLocked(String),
}

/// Unified cooperative query-cancellation handle supporting BOTH SQLite `InterruptHandle`
/// and PostgreSQL `CancelToken` so `READ` timeouts, `WAIT` early wakeups, and client disconnects
/// immediately terminate underlying DB queries and free connection/concurrency permits.
#[derive(Default)]
pub struct QueryCancelHandle {
    cancelled: AtomicBool,
    cancel_notify: tokio::sync::Notify,
    sqlite: Mutex<Option<rusqlite::InterruptHandle>>,
    pg: Mutex<
        Option<(
            tokio_postgres::CancelToken,
            Option<tokio_postgres_rustls::MakeRustlsConnect>,
        )>,
    >,
}

impl QueryCancelHandle {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Asynchronously wait until `cancel()` is invoked (zero missed-wakeup race via `enable()`).
    pub async fn notified(&self) {
        let fut = self.cancel_notify.notified();
        tokio::pin!(fut);
        fut.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        fut.await;
    }

    pub fn register_sqlite(&self, handle: rusqlite::InterruptHandle) {
        let mut slot = self.sqlite.lock().unwrap();
        if self.cancelled.load(Ordering::Acquire) {
            handle.interrupt();
        } else {
            *slot = Some(handle);
        }
    }

    pub fn clear_sqlite(&self) {
        *self.sqlite.lock().unwrap() = None;
    }

    pub fn register_pg(
        &self,
        token: tokio_postgres::CancelToken,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) {
        let mut slot = self.pg.lock().unwrap();
        if self.cancelled.load(Ordering::Acquire) {
            Self::spawn_pg_cancel(token, tls);
        } else {
            *slot = Some((token, tls));
        }
    }

    pub fn clear_pg(&self) {
        *self.pg.lock().unwrap() = None;
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
        if let Some(ih) = self.sqlite.lock().unwrap().take() {
            ih.interrupt();
        }
        if let Some((token, tls)) = self.pg.lock().unwrap().take() {
            Self::spawn_pg_cancel(token, tls);
        }
    }

    fn spawn_pg_cancel(
        token: tokio_postgres::CancelToken,
        tls: Option<tokio_postgres_rustls::MakeRustlsConnect>,
    ) {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async move {
                    let _ = match tls {
                        Some(t) => token.cancel_query(t).await,
                        None => token.cancel_query(tokio_postgres::NoTls).await,
                    };
                })
                .await;
            });
        }
    }
}

/// Shared metadata row representation for backend-agnostic `READ` pagination & expiration rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaRow {
    pub sequence: u64,
    pub expires_at: u64,
    pub payload_len: usize,
}

/// Pure backend-agnostic `READ` pass-1 decision shared between SQLite and PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadScanDecision {
    NeedBudget {
        next_cursor: u64,
        required_bytes: u32,
        blocked_sequence: u64,
    },
    Selected {
        selected: Vec<(u64, u64)>,
        next_cursor: u64,
        has_more: bool,
    },
}

/// Incremental streaming accumulator for `READ` pass-1 evaluation so SQLite can stop scanning
/// immediately upon hitting `NEED_BUDGET`, filling `budget`, or reaching `max_scan` (O(1) 1-row
/// short-circuit for `READ(budget=1)`), while sharing the exact same decision logic with PostgreSQL!
pub struct ReadScanAccumulator {
    budget_usize: usize,
    max_scan: usize,
    durable_hwm: u64,
    scanned: usize,
    next_cursor: u64,
    selected: Vec<(u64, u64)>,
    used_bytes: usize,
    has_more: bool,
    need_budget: Option<(u64, u32, u64)>,
}

impl ReadScanAccumulator {
    pub fn new(cursor: u64, budget: u32, max_scan: usize, durable_hwm: u64) -> Self {
        Self {
            budget_usize: budget as usize,
            max_scan,
            durable_hwm,
            scanned: 0,
            next_cursor: cursor,
            selected: Vec::new(),
            used_bytes: 0,
            has_more: false,
            need_budget: None,
        }
    }

    /// Feed one ordered metadata row. Returns `true` to keep scanning, `false` to stop immediately!
    pub fn push(&mut self, row: MetaRow) -> bool {
        if self.scanned >= self.max_scan {
            self.has_more = true;
            return false;
        }
        self.scanned += 1;
        if row.expires_at <= self.durable_hwm {
            self.next_cursor = row.sequence;
            return true;
        }
        let rec_size = RECORD_HEADER_BYTES + row.payload_len;
        if self.selected.is_empty() && rec_size > self.budget_usize {
            self.need_budget = Some((self.next_cursor, rec_size as u32, row.sequence));
            return false;
        }
        if self.used_bytes + rec_size > self.budget_usize {
            self.has_more = true;
            return false;
        }
        self.used_bytes += rec_size;
        self.next_cursor = row.sequence;
        self.selected.push((row.sequence, row.expires_at));
        true
    }

    pub fn scanned(&self) -> usize {
        self.scanned
    }

    pub fn finish(self) -> ReadScanDecision {
        if let Some((next_cursor, required_bytes, blocked_sequence)) = self.need_budget {
            ReadScanDecision::NeedBudget {
                next_cursor,
                required_bytes,
                blocked_sequence,
            }
        } else {
            ReadScanDecision::Selected {
                selected: self.selected,
                next_cursor: self.next_cursor,
                has_more: self.has_more,
            }
        }
    }
}

/// Evaluate ordered metadata rows for `READ` using the already-durable `durable_hwm` expiry floor.
/// Shared verbatim by both SQLite and PostgreSQL backends to guarantee identical pagination & TTL semantics.
pub fn evaluate_read_metadata(
    cursor: u64,
    budget: u32,
    max_scan: usize,
    durable_hwm: u64,
    rows: &[MetaRow],
) -> ReadScanDecision {
    let mut acc = ReadScanAccumulator::new(cursor, budget, max_scan, durable_hwm);
    for &row in rows {
        if !acc.push(row) {
            break;
        }
    }
    acc.finish()
}

/// Evaluate descending `(sequence, expires_at)` rows for `WAIT` initial check using `durable_hwm`.
/// Shared verbatim by both SQLite and PostgreSQL backends.
pub fn evaluate_wait_metadata(
    max_scan: usize,
    durable_hwm: u64,
    rows: &[(u64, u64)],
) -> Option<u64> {
    let mut highest_seq: Option<u64> = None;
    let mut scanned = 0usize;
    for &(seq, expires_at) in rows {
        scanned += 1;
        if highest_seq.is_none() {
            highest_seq = Some(seq);
        }
        if expires_at > durable_hwm {
            return Some(seq);
        }
    }
    if scanned >= max_scan {
        highest_seq
    } else {
        None
    }
}

const READ_POOL_SIZE: usize = 4;
const WAIT_POOL_SIZE: usize = 2;
const PAYLOAD_IN_CHUNK_SIZE: usize = 200;

/// Async-checkout SQLite read-only connection pool.
/// Callers acquire a genuinely idle slot asynchronously via `Semaphore` BEFORE entering
/// `tokio::task::spawn_blocking`, so blocking pool threads are never pinned waiting behind a busy
/// slot while another slot is free and waits are immediately cancellable.
pub(crate) struct SqliteConnPool {
    conns: Vec<Mutex<Connection>>,
    sem: Arc<tokio::sync::Semaphore>,
    free: Mutex<Vec<usize>>,
    rr: AtomicUsize,
}

pub(crate) struct OwnedSqliteSlot {
    pool: Arc<SqliteConnPool>,
    idx: usize,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl OwnedSqliteSlot {
    pub(crate) fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.pool.conns[self.idx].lock().unwrap()
    }
}

impl Drop for OwnedSqliteSlot {
    fn drop(&mut self) {
        // Push slot back into free-list BEFORE `_permit` drops right after `Drop::drop`!
        self.pool.free.lock().unwrap().push(self.idx);
    }
}

impl SqliteConnPool {
    fn new(conns: Vec<Mutex<Connection>>) -> Arc<Self> {
        let len = conns.len();
        Arc::new(Self {
            conns,
            sem: Arc::new(tokio::sync::Semaphore::new(len)),
            free: Mutex::new((0..len).rev().collect()),
            rr: AtomicUsize::new(0),
        })
    }

    pub(crate) async fn acquire_owned(
        self: &Arc<Self>,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<OwnedSqliteSlot, StorageError> {
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        let permit = if let Some(c) = cancel {
            tokio::select! {
                biased;
                _ = c.notified() => return Err(StorageError::Cancelled),
                p = Arc::clone(&self.sem).acquire_owned() => {
                    p.map_err(|_| StorageError::Cancelled)?
                }
            }
        } else {
            Arc::clone(&self.sem)
                .acquire_owned()
                .await
                .map_err(|_| StorageError::Cancelled)?
        };
        let idx = self
            .free
            .lock()
            .unwrap()
            .pop()
            .expect("sqlite pool free-list invariant: semaphore permits <= pool size");
        Ok(OwnedSqliteSlot {
            pool: Arc::clone(self),
            idx,
            _permit: permit,
        })
    }

    /// Synchronous fallback for direct unit tests / startup queries outside async handlers.
    fn lock_sync(&self) -> std::sync::MutexGuard<'_, Connection> {
        let len = self.conns.len();
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if let Ok(guard) = self.conns[idx].try_lock() {
                return guard;
            }
        }
        self.conns[start].lock().unwrap()
    }
}

/// Embedded SQLite WAL store implementing Relay V1:
/// - `PRAGMA synchronous = FULL` for power-loss durability of `STORED`
/// - `PRAGMA auto_vacuum = INCREMENTAL` + `wal_checkpoint(TRUNCATE)`
/// - Dedicated single writer + separate bounded WAL read-only pools for `READ` and `WAIT`
/// - Exact unsigned `u64` ordering across `0..=u64::MAX` via offset-binary encoding
/// - Monotonic clock guard detecting BOTH backward rollback AND abnormal forward wall-clock jumps
/// - Pure read-only `READ`/`WAIT` judging expiry strictly against already-durably-committed `clock_hwm`
///   (zero write-lock contention AND zero crash/rollback resurrection window!)
/// - Real SQLite query cancellation via `InterruptHandle` + async cancellable pool checkout
/// - Metadata-first `READ` + exact-sequence chunked `IN` payload fetch (zero expired payload amplification)
/// - Unified physical disk budget with explicit WAL/GC maintenance headroom
pub struct RelayStorage {
    write_conn: Mutex<Connection>,
    read_pool: Option<Arc<SqliteConnPool>>,
    wait_pool: Option<Arc<SqliteConnPool>>,
    db_path: Option<PathBuf>,
    /// Exclusive OS file lock (`<db>.relay.lock`) ensuring at most one active Relay process
    /// owns a SQLite database at a time (preventing cross-instance missed `WAIT` wakeups).
    _instance_lock: Option<InstanceLock>,
    max_storage_bytes: u64,
    max_clock_rollback_secs: u64,
    max_clock_forward_jump_secs: u64,
    boot_wall_secs: u64,
    boot_mono: Instant,
    persisted_hwm: AtomicU64,
    last_lock_wait_us: AtomicU64,
    cached_disk_bytes: AtomicU64,
    /// Cached host filesystem free bytes refreshed off the async hot path (`u64::MAX` for in-memory DBs).
    cached_fs_avail_bytes: AtomicU64,
    /// Shared `WaiterRegistry` bound to this storage instance so multiple `RelayState` / listeners
    /// attached to the same handle never split `APPEND -> WAIT` wakeups.
    waiters: Mutex<Option<Arc<crate::waiters::WaiterRegistry>>>,
}

struct InstanceLock(fs::File);

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(windows)]
unsafe extern "C" {
    fn plica_fs_available_bytes_w(path_utf16: *const u16, out_bytes: *mut u64) -> std::ffi::c_int;
}

#[cfg(not(windows))]
unsafe extern "C" {
    fn plica_fs_available_bytes(
        path: *const std::ffi::c_char,
        out_bytes: *mut u64,
    ) -> std::ffi::c_int;
}

/// Query OS filesystem free bytes available to the Relay process for the parent directory of `path`.
/// Uses wide-character `GetDiskFreeSpaceExW` on Windows and `statvfs` on Unix; always passes an
/// actual directory path (falling back to `.` for relative filenames like `relay.db`).
pub fn fs_available_bytes(path: &Path) -> Option<u64> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut avail: u64 = 0;
    #[cfg(windows)]
    let ok = {
        use std::os::windows::ffi::OsStrExt;
        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        unsafe { plica_fs_available_bytes_w(wide.as_ptr(), &mut avail) }
    };
    #[cfg(not(windows))]
    let ok = {
        let c_path = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).ok()?;
        unsafe { plica_fs_available_bytes(c_path.as_ptr(), &mut avail) }
    };
    if ok != 0 { Some(avail) } else { None }
}

fn measure_db_files(path: &Path) -> u64 {
    let mut total = 0u64;
    for candidate in [
        path.to_path_buf(),
        PathBuf::from(format!("{}-wal", path.display())),
        PathBuf::from(format!("{}-shm", path.display())),
    ] {
        if let Ok(meta) = fs::metadata(&candidate) {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

/// Step `PRAGMA incremental_vacuum(pages)` to completion so SQLite actually frees up to `pages`
/// freelist pages (using `execute_batch` stops at the first result row and frees at most 1 page!).
fn run_incremental_vacuum(conn: &Connection, pages: u32) {
    let sql = format!("PRAGMA incremental_vacuum({pages})");
    if let Ok(mut stmt) = conn.prepare(&sql)
        && let Ok(mut rows) = stmt.query([])
    {
        while matches!(rows.next(), Ok(Some(_))) {}
    }
}

/// Execute `PRAGMA wal_checkpoint(TRUNCATE)` under a short bounded `busy_timeout` (50 ms) so
/// active concurrent readers cannot stall queued `APPEND`s or `clock_hwm` updates for 5 seconds!
fn run_wal_checkpoint_truncate(conn: &Connection) -> bool {
    let _ = conn.pragma_update(None, "busy_timeout", 50);
    let ok = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            let busy: i64 = r.get(0)?;
            Ok(busy == 0)
        })
        .unwrap_or(false);
    let _ = conn.pragma_update(None, "busy_timeout", 5000);
    ok
}

fn query_freelist_count(conn: &Connection) -> u64 {
    conn.query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as u64
}

fn tighten_db_permissions(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for candidate in [
            path.to_path_buf(),
            PathBuf::from(format!("{}-wal", path.display())),
            PathBuf::from(format!("{}-shm", path.display())),
        ] {
            if candidate.exists() {
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Canonicalize a SQLite database path so opening the same DB file through different symlinks
/// or relative spellings always resolves to the exact same `.relay.lock` file!
fn canonical_db_path(path: &Path) -> std::io::Result<PathBuf> {
    if path.exists() {
        return fs::canonicalize(path);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = fs::canonicalize(parent)?;
    let file_name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid database path '{}'", path.display()),
        )
    })?;
    Ok(canon_parent.join(file_name))
}

impl RelayStorage {
    pub fn open(path: &Path, max_storage_bytes: u64) -> Result<Self, StorageError> {
        let canon_path = canonical_db_path(path)?;
        let lock_path = PathBuf::from(format!("{}.relay.lock", canon_path.display()));
        #[cfg(unix)]
        let lock_file = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&lock_path)?
        };
        #[cfg(not(unix))]
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        lock_file.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => StorageError::InstanceLocked(format!(
                "another plica-relay instance already holds {}",
                lock_path.display()
            )),
            fs::TryLockError::Error(io_err) => StorageError::Io(io_err),
        })?;
        let instance_lock = InstanceLock(lock_file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            // Refuse databases (or existing WAL/SHM companions) with multiple hard links (nlink > 1),
            // since two hard-linked paths share one SQLite inode yet map to different `.relay.lock`
            // and WAL/SHM paths!
            for candidate in [
                canon_path.clone(),
                PathBuf::from(format!("{}-wal", canon_path.display())),
                PathBuf::from(format!("{}-shm", canon_path.display())),
            ] {
                if let Ok(meta) = fs::metadata(&candidate)
                    && meta.nlink() > 1
                {
                    return Err(StorageError::InstanceLocked(format!(
                        "refusing to open SQLite file '{}' with multiple hard links (nlink={})",
                        candidate.display(),
                        meta.nlink()
                    )));
                }
            }
            if !canon_path.exists() {
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&canon_path)?;
            }
        }
        let conn = Connection::open(&canon_path)?;
        let st = Self::init(
            conn,
            Some(canon_path.clone()),
            Some(instance_lock),
            max_storage_bytes,
        )?;
        tighten_db_permissions(&canon_path)?;
        Ok(st)
    }

    pub fn open_in_memory(max_storage_bytes: u64) -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, None, None, max_storage_bytes)
    }

    fn init(
        conn: Connection,
        db_path: Option<PathBuf>,
        instance_lock: Option<InstanceLock>,
        max_storage_bytes: u64,
    ) -> Result<Self, StorageError> {
        let _ = conn.pragma_update(None, "auto_vacuum", "INCREMENTAL");
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        #[cfg(target_os = "macos")]
        conn.pragma_update(None, "fullfsync", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        let zero_u64 = encode_u64_sortable(0);
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                val INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS records (
                locator BLOB NOT NULL,
                sequence INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                payload BLOB NOT NULL,
                PRIMARY KEY (locator, sequence)
            ) WITHOUT ROWID;

            CREATE INDEX IF NOT EXISTS idx_records_expires
                ON records (expires_at, locator, sequence);
            ",
        )?;

        // Distinguish brand-new empty DB from an existing DB missing critical metadata!
        // Never silently recreate `global_sequence = 0` when records or partial metadata exist.
        let meta_count: i64 = conn.query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))?;
        let has_records: bool = conn
            .query_row("SELECT 1 FROM records LIMIT 1", [], |_| Ok(true))
            .optional()?
            .unwrap_or(false);
        if meta_count == 0 && !has_records {
            conn.execute(
                "INSERT INTO meta (key, val) VALUES ('global_sequence', ?1), ('clock_hwm', ?1), ('stored_bytes', 0), ('max_record_len_seen', 0)",
                params![zero_u64],
            )?;
        }

        let _initial_seq: i64 = conn
            .query_row(
                "SELECT val FROM meta WHERE key = 'global_sequence'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                StorageError::CorruptedMetadata(
                    "existing SQLite Relay database is missing 'global_sequence' metadata row; refusing to reset sequence to 0"
                        .into(),
                )
            })?;
        let initial_stored_i64: i64 = conn
            .query_row("SELECT val FROM meta WHERE key = 'stored_bytes'", [], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| {
                StorageError::CorruptedMetadata(
                    "existing SQLite Relay database is missing 'stored_bytes' metadata row".into(),
                )
            })?;
        let initial_hwm_i64: i64 = conn
            .query_row("SELECT val FROM meta WHERE key = 'clock_hwm'", [], |r| {
                r.get(0)
            })
            .optional()?
            .ok_or_else(|| {
                StorageError::CorruptedMetadata(
                    "existing SQLite Relay database is missing 'clock_hwm' metadata row".into(),
                )
            })?;

        let initial_disk = db_path.as_deref().map(measure_db_files).unwrap_or(0);
        let initial_stored: u64 = initial_stored_i64.max(0) as u64;
        let initial_hwm: u64 = decode_u64_sortable(initial_hwm_i64);

        let boot_wall_secs = current_unix_secs();
        let max_clock_rollback_secs = 60u64;
        if boot_wall_secs.saturating_add(max_clock_rollback_secs) < initial_hwm {
            return Err(StorageError::ClockAnomaly);
        }
        let startup_hwm = initial_hwm.max(boot_wall_secs);
        if startup_hwm > initial_hwm {
            conn.execute(
                "UPDATE meta SET val = ?1 WHERE key = 'clock_hwm'",
                params![encode_u64_sortable(startup_hwm)],
            )?;
        }

        // Open separate bounded pools of WAL read-only connections for file-backed DBs:
        // `read_pool` serves `READ` queries and `wait_pool` serves `WAIT` initial checks so
        // heavy `READ` traffic never starves `WAIT` and neither blocks behind `APPEND`/`GC`.
        let mut read_conns = Vec::new();
        let mut wait_conns = Vec::new();
        if let Some(ref path) = db_path {
            for _ in 0..READ_POOL_SIZE {
                let rconn = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                rconn.pragma_update(None, "busy_timeout", 5000)?;
                rconn.pragma_update(None, "query_only", "ON")?;
                read_conns.push(Mutex::new(rconn));
            }
            for _ in 0..WAIT_POOL_SIZE {
                let wconn = Connection::open_with_flags(
                    path,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                wconn.pragma_update(None, "busy_timeout", 5000)?;
                wconn.pragma_update(None, "query_only", "ON")?;
                wait_conns.push(Mutex::new(wconn));
            }
        }
        let read_pool = (!read_conns.is_empty()).then(|| SqliteConnPool::new(read_conns));
        let wait_pool = (!wait_conns.is_empty()).then(|| SqliteConnPool::new(wait_conns));

        let initial_fs_avail = match db_path.as_deref() {
            Some(p) => fs_available_bytes(p).unwrap_or(0),
            None => u64::MAX,
        };
        Ok(Self {
            write_conn: Mutex::new(conn),
            read_pool,
            wait_pool,
            db_path,
            _instance_lock: instance_lock,
            max_storage_bytes,
            max_clock_rollback_secs,
            max_clock_forward_jump_secs: 300,
            boot_wall_secs,
            boot_mono: Instant::now(),
            persisted_hwm: AtomicU64::new(startup_hwm),
            last_lock_wait_us: AtomicU64::new(0),
            cached_disk_bytes: AtomicU64::new(initial_disk.max(initial_stored)),
            cached_fs_avail_bytes: AtomicU64::new(initial_fs_avail),
            waiters: Mutex::new(None),
        })
    }

    /// Return the single `WaiterRegistry` bound to this storage instance (initializing on first use).
    pub fn shared_waiters(&self, max_waiters: usize) -> Arc<crate::waiters::WaiterRegistry> {
        let mut guard = self.waiters.lock().unwrap();
        if let Some(ref w) = *guard {
            Arc::clone(w)
        } else {
            let w = crate::waiters::WaiterRegistry::new(max_waiters);
            *guard = Some(Arc::clone(&w));
            w
        }
    }

    fn lock_write(&self) -> std::sync::MutexGuard<'_, Connection> {
        let t0 = Instant::now();
        let guard = self.write_conn.lock().unwrap();
        let wait_us = t0.elapsed().as_micros() as u64;
        self.last_lock_wait_us.fetch_max(wait_us, Ordering::Relaxed);
        guard
    }

    fn lock_reader(&self) -> std::sync::MutexGuard<'_, Connection> {
        match self.read_pool.as_ref() {
            Some(pool) => pool.lock_sync(),
            None => self.lock_write(),
        }
    }

    fn lock_wait_reader(&self) -> std::sync::MutexGuard<'_, Connection> {
        match self.wait_pool.as_ref() {
            Some(pool) => pool.lock_sync(),
            None => self.lock_write(),
        }
    }

    pub(crate) async fn acquire_read_slot(
        &self,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<Option<OwnedSqliteSlot>, StorageError> {
        match self.read_pool.as_ref() {
            Some(pool) => pool.acquire_owned(cancel).await.map(Some),
            None => Ok(None),
        }
    }

    pub(crate) async fn acquire_wait_slot(
        &self,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<Option<OwnedSqliteSlot>, StorageError> {
        match self.wait_pool.as_ref() {
            Some(pool) => pool.acquire_owned(cancel).await.map(Some),
            None => Ok(None),
        }
    }

    pub fn is_in_memory(&self) -> bool {
        self.db_path.is_none()
    }

    pub fn last_lock_wait_us(&self) -> u64 {
        self.last_lock_wait_us.load(Ordering::Relaxed)
    }

    /// Consume peak write-lock wait latency since the last 1-second load-control tick and reset
    /// to 0 so a single historical spike decays immediately once load subsides.
    pub fn consume_recent_lock_wait_us(&self) -> u64 {
        self.last_lock_wait_us.swap(0, Ordering::AcqRel)
    }

    /// Lock-free cached physical/logical disk usage for async Tokio load control & upload admission.
    pub fn cached_disk_bytes(&self) -> u64 {
        self.cached_disk_bytes.load(Ordering::Acquire)
    }

    fn refresh_cached_disk_bytes(&self, logical_stored: u64) -> u64 {
        let physical = self.db_path.as_deref().map(measure_db_files).unwrap_or(0);
        let effective = physical.max(logical_stored);
        self.cached_disk_bytes.store(effective, Ordering::Release);
        effective
    }

    /// Reserved physical headroom kept below `max_storage_bytes` for WAL frames, GC deletes,
    /// and SQLite checkpoints so normal writes + GC stay strictly within `max_storage_bytes`.
    pub fn maintenance_headroom_bytes(&self) -> u64 {
        if self.db_path.is_none() {
            return 0;
        }
        (self.max_storage_bytes / 8)
            .clamp(16 * 1024, 4 * 1024 * 1024)
            .min(self.max_storage_bytes / 2)
    }

    /// Effective physical write ceiling after reserving WAL/GC headroom.
    pub fn effective_write_cap(&self) -> u64 {
        self.max_storage_bytes
            .saturating_sub(self.maintenance_headroom_bytes())
    }

    /// Validate wall clock against both persisted `clock_hwm` (backward jump)
    /// and runtime monotonic clock (abnormal forward jump).
    /// NOTE: When `update_hwm == true`, this writes `clock_hwm` inside the caller's transaction
    /// and does NOT publish to in-memory `self.persisted_hwm` until the caller commits!
    fn validate_clock_locked(
        &self,
        conn: &Connection,
        wall: u64,
        update_hwm: bool,
    ) -> Result<(u64, u64), StorageError> {
        let mono_expected = self
            .boot_wall_secs
            .saturating_add(self.boot_mono.elapsed().as_secs());
        if wall > mono_expected.saturating_add(self.max_clock_forward_jump_secs) {
            return Err(StorageError::ClockAnomaly);
        }

        let hwm_raw: i64 =
            conn.query_row("SELECT val FROM meta WHERE key = 'clock_hwm'", [], |r| {
                r.get(0)
            })?;
        let db_hwm = decode_u64_sortable(hwm_raw);
        let mem_hwm = self.persisted_hwm.load(Ordering::Acquire);
        let hwm = db_hwm.max(mem_hwm);
        if wall.saturating_add(self.max_clock_rollback_secs) < hwm {
            return Err(StorageError::ClockAnomaly);
        }

        let eff = wall.max(hwm);
        if update_hwm && eff > db_hwm {
            conn.execute(
                "UPDATE meta SET val = ?1 WHERE key = 'clock_hwm'",
                params![encode_u64_sortable(eff)],
            )?;
        }
        Ok((eff, db_hwm))
    }

    /// Publish an already-committed `clock_hwm` into memory ONLY after the SQLite transaction commits.
    #[inline]
    fn publish_persisted_hwm(&self, committed_hwm: u64) {
        self.persisted_hwm
            .fetch_max(committed_hwm, Ordering::Release);
    }

    /// Return the largest payload length currently stored in `records` (0 if empty).
    pub fn max_stored_record_len(&self) -> Result<u32, StorageError> {
        self.max_stored_record_len_for_cap(0)
    }

    /// O(1) cold-start check using the transactionally maintained `max_record_len_seen` upper bound:
    /// if `max_record_len_seen <= configured_cap`, returns immediately without scanning `records`!
    /// Only performs an exact `MAX(LENGTH(payload))` scan when upgrading a legacy DB or when
    /// `configured_cap` was lowered below the historical upper bound (refreshing the bound afterward).
    pub fn max_stored_record_len_for_cap(&self, configured_cap: u32) -> Result<u32, StorageError> {
        if configured_cap > 0 {
            let bound: Option<i64> = {
                let conn = self.lock_reader();
                conn.query_row(
                    "SELECT val FROM meta WHERE key = 'max_record_len_seen'",
                    [],
                    |r| r.get(0),
                )
                .optional()?
            };
            if let Some(b) = bound
                && b >= 0
                && (b as u64) <= u64::from(configured_cap)
            {
                return Ok(b as u32);
            }
        }
        let max_len: i64 = {
            let conn = self.lock_reader();
            conn.query_row(
                "SELECT COALESCE(MAX(LENGTH(payload)), 0) FROM records",
                [],
                |r| r.get(0),
            )?
        };
        let exact = u32::try_from(max_len.max(0)).unwrap_or(u32::MAX);
        // Backfill / tighten the transactional upper bound so subsequent restarts are O(1).
        if let Ok(conn) = self.write_conn.lock() {
            let _ = conn.execute(
                "INSERT INTO meta (key, val) VALUES ('max_record_len_seen', ?1)
                 ON CONFLICT(key) DO UPDATE SET val = excluded.val",
                params![i64::from(exact)],
            );
        }
        Ok(exact)
    }

    /// Refresh cached host filesystem free space (called off Tokio worker threads in 1s maintenance
    /// and after disk mutations). Fails closed to `0` if the OS query fails on a file-backed DB.
    pub fn refresh_fs_avail_bytes(&self) {
        if let Some(ref path) = self.db_path {
            let avail = fs_available_bytes(path).unwrap_or(0);
            self.cached_fs_avail_bytes.store(avail, Ordering::Release);
        }
    }

    /// Lock-free, non-blocking filesystem headroom check for async `READY` admission using
    /// `cached_fs_avail_bytes` (refreshed off the async hot path). Fails closed on query failure.
    pub fn has_filesystem_headroom(&self, additional_bytes: u64) -> bool {
        if self.db_path.is_none() {
            return true;
        }
        let fs_avail = self.cached_fs_avail_bytes.load(Ordering::Acquire);
        fs_avail >= additional_bytes.saturating_add(self.maintenance_headroom_bytes())
    }

    /// Durably advance `clock_hwm` to the validated wall clock inside an immediate SQLite transaction.
    /// Called once per second by the background maintenance task so pure read-only `READ`/`WAIT`
    /// paths can judge expiration strictly against already-durable `clock_hwm` without ever acquiring
    /// the write lock or risking crash/rollback resurrection!
    pub fn advance_hwm_to_wall(&self) -> Result<u64, StorageError> {
        self.advance_hwm_to_wall_at(current_unix_secs())
    }

    pub fn advance_hwm_to_wall_at(&self, wall: u64) -> Result<u64, StorageError> {
        let cur = self.persisted_hwm.load(Ordering::Acquire);
        if wall <= cur {
            let mono_expected = self
                .boot_wall_secs
                .saturating_add(self.boot_mono.elapsed().as_secs());
            if wall > mono_expected.saturating_add(self.max_clock_forward_jump_secs)
                || wall.saturating_add(self.max_clock_rollback_secs) < cur
            {
                return Err(StorageError::ClockAnomaly);
            }
            return Ok(cur);
        }
        let mut conn = self.lock_write();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (eff, _) = self.validate_clock_locked(&tx, wall, true)?;
        tx.commit()?;
        self.publish_persisted_hwm(eff);
        if let Some(ref path) = self.db_path {
            let wal_path = PathBuf::from(format!("{}-wal", path.display()));
            if let Ok(meta) = fs::metadata(&wal_path)
                && meta.len() > self.maintenance_headroom_bytes() / 2
            {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
        }
        Ok(eff)
    }

    pub fn max_storage_bytes(&self) -> u64 {
        self.max_storage_bytes
    }

    /// Unified conservative estimate of additional SQLite + WAL file bytes for a single record commit.
    /// Shared by both pre-`READY` upload reservation and transactional `append` admission.
    pub fn estimated_physical_growth(payload_len: usize) -> u64 {
        // Account for B-tree overflow pages + secondary expiry index + WAL frame duplication before checkpoint.
        let data_pages = ((payload_len as u64).saturating_add(4096)).next_multiple_of(4096);
        data_pages.saturating_mul(2).saturating_add(24_576)
    }

    /// Atomically allocate the next strictly-increasing global sequence and store the record,
    /// enforcing BOTH logical AND physical disk limits (including WAL/GC headroom) inside the write lock.
    /// Takes the wall-clock timestamp INSIDE the write transaction so DB queueing/checkpointing
    /// never eats into the record's TTL.
    pub fn append(
        &self,
        locator: &[u8; 32],
        payload: &[u8],
        ttl: u64,
    ) -> Result<(u64, u64), StorageError> {
        self.append_at_wall(locator, payload, ttl, None)
    }

    fn append_at_wall(
        &self,
        locator: &[u8; 32],
        payload: &[u8],
        ttl: u64,
        wall_override: Option<u64>,
    ) -> Result<(u64, u64), StorageError> {
        if ttl == 0 {
            return Err(StorageError::InvalidTtl);
        }
        let record_cost = (payload.len() as u64).saturating_add(96);
        let growth = Self::estimated_physical_growth(payload.len());
        let write_cap = self.effective_write_cap();

        let mut conn = self.lock_write();
        // Keep physical DB + WAL + SHM within `effective_write_cap()`.
        // Use non-blocking PASSIVE checkpoint on the regular hot path; only fall back to
        // incremental_vacuum + TRUNCATE when actually approaching `write_cap`.
        if let Some(ref path) = self.db_path {
            let wal_path = PathBuf::from(format!("{}-wal", path.display()));
            if let Ok(meta) = fs::metadata(&wal_path)
                && meta.len() > self.maintenance_headroom_bytes()
            {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
            let disk_now = measure_db_files(path);
            if disk_now.saturating_add(growth) > write_cap {
                run_incremental_vacuum(&conn, 500);
                run_wal_checkpoint_truncate(&conn);
                let disk_after = measure_db_files(path);
                self.cached_disk_bytes.store(disk_after, Ordering::Release);
                if disk_after.saturating_add(growth) > write_cap {
                    return Err(StorageError::CapacityExceeded);
                }
            }
            // Refresh OS free space inside blocking write path and verify headroom.
            self.refresh_fs_avail_bytes();
            if !self.has_filesystem_headroom(growth) {
                return Err(StorageError::CapacityExceeded);
            }
        }

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Sample wall clock inside the write transaction per RELAY.md §2.4 (commit time, not pre-queue time).
        let wall = wall_override.unwrap_or_else(current_unix_secs);
        let (eff_now, _) = self.validate_clock_locked(&tx, wall, true)?;
        let expires_at = eff_now.checked_add(ttl).ok_or(StorageError::TtlOverflow)?;

        let stored_i64: i64 =
            tx.query_row("SELECT val FROM meta WHERE key = 'stored_bytes'", [], |r| {
                r.get(0)
            })?;
        let next_stored = (stored_i64.max(0) as u64).saturating_add(record_cost);
        if next_stored > write_cap {
            return Err(StorageError::CapacityExceeded);
        }

        let seq_raw: i64 = tx.query_row(
            "SELECT val FROM meta WHERE key = 'global_sequence'",
            [],
            |r| r.get(0),
        )?;
        let next_seq = decode_u64_sortable(seq_raw)
            .checked_add(1)
            .ok_or(StorageError::SequenceExhausted)?;

        tx.execute(
            "UPDATE meta SET val = ?1 WHERE key = 'global_sequence'",
            params![encode_u64_sortable(next_seq)],
        )?;
        tx.execute(
            "INSERT INTO records (locator, sequence, expires_at, payload) VALUES (?1, ?2, ?3, ?4)",
            params![
                locator.as_slice(),
                encode_u64_sortable(next_seq),
                encode_u64_sortable(expires_at),
                payload
            ],
        )?;
        tx.execute(
            "UPDATE meta SET val = ?1 WHERE key = 'stored_bytes'",
            params![next_stored as i64],
        )?;
        tx.execute(
            "INSERT INTO meta (key, val) VALUES ('max_record_len_seen', ?1)
             ON CONFLICT(key) DO UPDATE SET val = MAX(val, excluded.val)",
            params![payload.len() as i64],
        )?;
        tx.commit()?;
        // Publish `clock_hwm` in memory ONLY after durable SQLite commit succeeds!
        self.publish_persisted_hwm(eff_now);

        // If physical footprint after commit exceeds `write_cap`, immediately truncate WAL back into main DB
        // so WAL growth never accumulates past `max_storage_bytes`. Reuse the single post-commit measurement
        // to update `cached_disk_bytes` without a redundant stat pass.
        if let Some(ref path) = self.db_path {
            let mut post_disk = measure_db_files(path);
            if post_disk > write_cap {
                if !run_wal_checkpoint_truncate(&conn) {
                    tracing::warn!(
                        "WAL TRUNCATE checkpoint blocked by active readers after append; disk footprint may stay elevated until readers complete"
                    );
                } else {
                    post_disk = measure_db_files(path);
                }
            }
            self.cached_disk_bytes
                .store(post_disk.max(next_stored), Ordering::Release);
        } else {
            self.cached_disk_bytes.store(next_stored, Ordering::Release);
        }
        Ok((next_seq, expires_at))
    }

    /// Metadata-first lazy bounded bidirectional `READ` inside a single SQLite WAL read transaction
    /// (`BEGIN DEFERRED`). Pure read-only: judges expiration strictly against the already-durably-persisted
    /// `db_hwm` from the exact same snapshot so `READ` never blocks behind `APPEND`/`GC` and no expired
    /// record can ever resurrect after an abrupt crash + clock rollback!
    pub fn read(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        max_scan: usize,
    ) -> Result<ReadResultResp, StorageError> {
        self.read_at_wall(locator, cursor, direction, budget, max_scan, None, None)
    }

    pub fn read_cancellable(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        max_scan: usize,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<ReadResultResp, StorageError> {
        self.read_at_wall(locator, cursor, direction, budget, max_scan, None, cancel)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_on_slot(
        &self,
        slot: Option<&OwnedSqliteSlot>,
        locator: &[u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        max_scan: usize,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<ReadResultResp, StorageError> {
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        let mut conn = match slot {
            Some(s) => s.lock_conn(),
            None => self.lock_reader(),
        };
        self.read_with_conn(
            &mut conn, locator, cursor, direction, budget, max_scan, None, cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_at_wall(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        max_scan: usize,
        wall_override: Option<u64>,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<ReadResultResp, StorageError> {
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        let mut conn = self.lock_reader();
        self.read_with_conn(
            &mut conn,
            locator,
            cursor,
            direction,
            budget,
            max_scan,
            wall_override,
            cancel,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read_with_conn(
        &self,
        conn: &mut Connection,
        locator: &[u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        max_scan: usize,
        wall_override: Option<u64>,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<ReadResultResp, StorageError> {
        if let Some(c) = cancel {
            if c.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            c.register_sqlite(conn.get_interrupt_handle());
        }
        struct ClearGuard<'a>(Option<&'a QueryCancelHandle>);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                if let Some(c) = self.0 {
                    c.clear_sqlite();
                }
            }
        }
        let _clear = ClearGuard(cancel);

        let res: Result<ReadResultResp, StorageError> = (|| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let wall = wall_override.unwrap_or_else(current_unix_secs);
            let (_eff_now, db_hwm) = self.validate_clock_locked(&tx, wall, false)?;
            let fetch_limit = (max_scan + 1) as i64;

            let decision = {
                let (sql, use_cursor) = match (direction, cursor) {
                    (DIR_FORWARD, 0) => (
                        "SELECT sequence, expires_at, LENGTH(payload) FROM records
                         WHERE locator = ?1 ORDER BY sequence ASC LIMIT ?2",
                        false,
                    ),
                    (DIR_FORWARD, _) => (
                        "SELECT sequence, expires_at, LENGTH(payload) FROM records
                         WHERE locator = ?1 AND sequence > ?2 ORDER BY sequence ASC LIMIT ?3",
                        true,
                    ),
                    (DIR_BACKWARD, 0) => (
                        "SELECT sequence, expires_at, LENGTH(payload) FROM records
                         WHERE locator = ?1 ORDER BY sequence DESC LIMIT ?2",
                        false,
                    ),
                    (DIR_BACKWARD, _) => (
                        "SELECT sequence, expires_at, LENGTH(payload) FROM records
                         WHERE locator = ?1 AND sequence < ?2 ORDER BY sequence DESC LIMIT ?3",
                        true,
                    ),
                    _ => unreachable!("direction validated before storage read"),
                };

                let mut stmt = tx.prepare_cached(sql)?;
                let mut rows = if use_cursor {
                    stmt.query(params![
                        locator.as_slice(),
                        encode_u64_sortable(cursor),
                        fetch_limit
                    ])?
                } else {
                    stmt.query(params![locator.as_slice(), fetch_limit])?
                };
                // Stream rows directly into `ReadScanAccumulator` and short-circuit immediately on
                // `NEED_BUDGET` or budget exhaustion (O(1) 1-row scan for `READ(budget=1)`!).
                let mut acc = ReadScanAccumulator::new(cursor, budget, max_scan, db_hwm);
                while let Some(row) = rows.next()? {
                    let keep_going = acc.push(MetaRow {
                        sequence: decode_u64_sortable(row.get::<_, i64>(0)?),
                        expires_at: decode_u64_sortable(row.get::<_, i64>(1)?),
                        payload_len: row.get::<_, i64>(2)?.max(0) as usize,
                    });
                    if !keep_going {
                        break;
                    }
                }
                acc.finish()
            };

            match decision {
                ReadScanDecision::NeedBudget {
                    next_cursor,
                    required_bytes,
                    blocked_sequence,
                } => Ok(ReadResultResp {
                    status: READ_STATUS_NEED_BUDGET,
                    next_cursor,
                    required_bytes,
                    blocked_sequence: Some(blocked_sequence),
                    records: Vec::new(),
                }),
                ReadScanDecision::Selected {
                    selected,
                    next_cursor,
                    has_more,
                } => {
                    let mut records = Vec::with_capacity(selected.len());
                    if selected.len() == 1 {
                        let (seq, expires_at) = selected[0];
                        let mut stmt = tx.prepare_cached(
                            "SELECT payload FROM records WHERE locator = ?1 AND sequence = ?2",
                        )?;
                        let payload: Vec<u8> = stmt.query_row(
                            params![locator.as_slice(), encode_u64_sortable(seq)],
                            |r| r.get(0),
                        )?;
                        records.push(WireRecord::new(seq, expires_at, payload));
                    } else if selected.len() > 1 {
                        let mut payloads_by_seq: HashMap<u64, Vec<u8>> =
                            HashMap::with_capacity(selected.len());
                        for chunk in selected.chunks(PAYLOAD_IN_CHUNK_SIZE) {
                            let placeholders = (0..chunk.len())
                                .map(|i| format!("?{}", i + 2))
                                .collect::<Vec<_>>()
                                .join(",");
                            let sql = format!(
                                "SELECT sequence, payload FROM records
                                 WHERE locator = ?1 AND sequence IN ({placeholders})"
                            );
                            let mut sql_params: Vec<rusqlite::types::Value> =
                                Vec::with_capacity(chunk.len() + 1);
                            sql_params.push(rusqlite::types::Value::Blob(locator.to_vec()));
                            for &(seq, _) in chunk {
                                sql_params.push(rusqlite::types::Value::Integer(
                                    encode_u64_sortable(seq),
                                ));
                            }
                            let mut stmt = tx.prepare(&sql)?;
                            let mut rows = stmt.query(params_from_iter(sql_params))?;
                            while let Some(row) = rows.next()? {
                                let s = decode_u64_sortable(row.get::<_, i64>(0)?);
                                payloads_by_seq.insert(s, row.get::<_, Vec<u8>>(1)?);
                            }
                        }
                        for (seq, expires_at) in selected {
                            if let Some(payload) = payloads_by_seq.remove(&seq) {
                                records.push(WireRecord::new(seq, expires_at, payload));
                            }
                        }
                    }

                    let status = if has_more && next_cursor != cursor {
                        READ_STATUS_MORE
                    } else {
                        READ_STATUS_BOUNDARY
                    };

                    Ok(ReadResultResp {
                        status,
                        next_cursor,
                        required_bytes: 0,
                        blocked_sequence: None,
                        records,
                    })
                }
            }
        })();

        match res {
            Err(StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, _)))
                if err.code == rusqlite::ErrorCode::OperationInterrupted =>
            {
                Err(StorageError::Cancelled)
            }
            other => other,
        }
    }

    /// Bounded backward initial check for `WAIT` per RELAY.md Section 7.6.
    /// Uses dedicated `wait_pool` (isolated from `READ`) and judges expiration strictly against
    /// already-durable `db_hwm` (pure read-only, zero write-lock contention).
    pub fn check_wait_initial(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        max_scan: usize,
    ) -> Result<Option<u64>, StorageError> {
        self.check_wait_initial_at_wall(locator, cursor, max_scan, None, None)
    }

    pub fn check_wait_initial_cancellable(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        max_scan: usize,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<Option<u64>, StorageError> {
        self.check_wait_initial_at_wall(locator, cursor, max_scan, None, cancel)
    }

    pub(crate) fn check_wait_initial_on_slot(
        &self,
        slot: Option<&OwnedSqliteSlot>,
        locator: &[u8; 32],
        cursor: u64,
        max_scan: usize,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<Option<u64>, StorageError> {
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        let mut conn = match slot {
            Some(s) => s.lock_conn(),
            None => self.lock_wait_reader(),
        };
        self.check_wait_initial_with_conn(&mut conn, locator, cursor, max_scan, None, cancel)
    }

    fn check_wait_initial_at_wall(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        max_scan: usize,
        wall_override: Option<u64>,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<Option<u64>, StorageError> {
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        let mut conn = self.lock_wait_reader();
        self.check_wait_initial_with_conn(
            &mut conn,
            locator,
            cursor,
            max_scan,
            wall_override,
            cancel,
        )
    }

    fn check_wait_initial_with_conn(
        &self,
        conn: &mut Connection,
        locator: &[u8; 32],
        cursor: u64,
        max_scan: usize,
        wall_override: Option<u64>,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<Option<u64>, StorageError> {
        if let Some(c) = cancel {
            if c.is_cancelled() {
                return Err(StorageError::Cancelled);
            }
            c.register_sqlite(conn.get_interrupt_handle());
        }
        struct ClearGuard<'a>(Option<&'a QueryCancelHandle>);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                if let Some(c) = self.0 {
                    c.clear_sqlite();
                }
            }
        }
        let _clear = ClearGuard(cancel);

        let res: Result<Option<u64>, StorageError> = (|| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
            let wall = wall_override.unwrap_or_else(current_unix_secs);
            let (_eff_now, db_hwm) = self.validate_clock_locked(&tx, wall, false)?;

            let mut stmt = tx.prepare_cached(
                "SELECT sequence, expires_at FROM records
                 WHERE locator = ?1 AND sequence > ?2
                 ORDER BY sequence DESC LIMIT ?3",
            )?;
            let mut rows = stmt.query(params![
                locator.as_slice(),
                encode_u64_sortable(cursor),
                max_scan as i64
            ])?;
            // Short-circuit immediately on the first unexpired row (O(1) 1-row scan in common case!).
            let mut highest_seq: Option<u64> = None;
            let mut scanned = 0usize;
            while let Some(row) = rows.next()? {
                scanned += 1;
                let seq = decode_u64_sortable(row.get::<_, i64>(0)?);
                let expires_at = decode_u64_sortable(row.get::<_, i64>(1)?);
                if highest_seq.is_none() {
                    highest_seq = Some(seq);
                }
                if expires_at > db_hwm {
                    return Ok(Some(seq));
                }
            }
            Ok(if scanned >= max_scan {
                highest_seq
            } else {
                None
            })
        })();

        match res {
            Err(StorageError::Sqlite(rusqlite::Error::SqliteFailure(err, _)))
                if err.code == rusqlite::ErrorCode::OperationInterrupted =>
            {
                Err(StorageError::Cancelled)
            }
            other => other,
        }
    }

    /// Incrementally reclaim up to `limit` expired records via `idx_records_expires`.
    /// Aborts immediately if wall clock jumped abnormally (prevents premature deletion!).
    pub fn reclaim_expired(&self, limit: usize) -> Result<usize, StorageError> {
        self.reclaim_expired_at_wall(limit, current_unix_secs())
            .map(|(n, _)| n)
    }

    /// Reclaim expired records up to `limit` rows AND bounded by a per-transaction physical WAL
    /// byte budget (`75% of maintenance_headroom_bytes()`, minimum 256 KiB, at least 1 row) so
    /// bulk deletion of large records achieves high sustained throughput while staying within headroom.
    fn reclaim_expired_at_wall(
        &self,
        limit: usize,
        wall: u64,
    ) -> Result<(usize, bool), StorageError> {
        let wal_byte_budget = ((self.maintenance_headroom_bytes() * 3) / 4).max(256 * 1024);
        let mut conn = self.lock_write();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (eff_now, _) = self.validate_clock_locked(&tx, wall, true)?;

        let candidates: Vec<(Vec<u8>, i64, i64)> = {
            let mut stmt = tx.prepare_cached(
                "SELECT locator, sequence, LENGTH(payload) FROM records
                 WHERE expires_at <= ?1
                 ORDER BY expires_at ASC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![encode_u64_sortable(eff_now), limit as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut selected_count = 0usize;
        let mut batch_wal_est = 0u64;
        let mut reclaimed_bytes: i64 = 0;
        let mut hit_byte_budget = false;
        {
            let mut del =
                tx.prepare_cached("DELETE FROM records WHERE locator = ?1 AND sequence = ?2")?;
            for (loc, seq_encoded, plen) in &candidates {
                let row_wal_est = ((*plen).max(0) as u64)
                    .saturating_add(8192)
                    .next_multiple_of(4096);
                if selected_count > 0 && batch_wal_est.saturating_add(row_wal_est) > wal_byte_budget
                {
                    hit_byte_budget = true;
                    break;
                }
                del.execute(params![loc.as_slice(), *seq_encoded])?;
                selected_count += 1;
                batch_wal_est = batch_wal_est.saturating_add(row_wal_est);
                reclaimed_bytes += *plen + 96;
            }
        }
        let mut new_stored: i64 =
            tx.query_row("SELECT val FROM meta WHERE key = 'stored_bytes'", [], |r| {
                r.get(0)
            })?;
        if reclaimed_bytes > 0 {
            new_stored = (new_stored - reclaimed_bytes).max(0);
            tx.execute(
                "UPDATE meta SET val = ?1 WHERE key = 'stored_bytes'",
                params![new_stored],
            )?;
        }
        tx.commit()?;
        // Publish `clock_hwm` in memory ONLY after durable SQLite commit succeeds!
        self.publish_persisted_hwm(eff_now);
        self.refresh_cached_disk_bytes(new_stored as u64);
        let more_likely = hit_byte_budget || candidates.len() >= limit;
        Ok((selected_count, more_likely))
    }

    /// Adaptive expiration GC + bounded per-batch incremental page reclamation + WAL checkpoint.
    /// Checkpoints after EACH byte-budgeted deletion batch so WAL growth during bulk expiry of
    /// large records stays strictly bounded within maintenance headroom.
    pub fn reclaim_adaptive(
        &self,
        batch_size: usize,
        max_batches: usize,
    ) -> Result<usize, StorageError> {
        self.reclaim_adaptive_at_wall(batch_size, max_batches, current_unix_secs())
    }

    fn reclaim_adaptive_at_wall(
        &self,
        batch_size: usize,
        max_batches: usize,
        wall: u64,
    ) -> Result<usize, StorageError> {
        let mut total = 0usize;
        let vacuum_pages_per_batch =
            ((self.maintenance_headroom_bytes() * 3 / 4) / 4096).clamp(32, 1024) as u32;
        for _ in 0..max_batches {
            let (n, more_likely) = self.reclaim_expired_at_wall(batch_size, wall)?;
            total += n;
            if n > 0 {
                let conn = self.lock_write();
                if query_freelist_count(&conn) > 0 {
                    run_incremental_vacuum(&conn, vacuum_pages_per_batch);
                }
                // Run non-blocking PASSIVE checkpoint first; only escalate to bounded TRUNCATE
                // when WAL still exceeds half of maintenance headroom.
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
                let wal_over = self
                    .db_path
                    .as_ref()
                    .and_then(|p| fs::metadata(format!("{}-wal", p.display())).ok())
                    .map(|m| m.len() > self.maintenance_headroom_bytes() / 2)
                    .unwrap_or(false);
                if wal_over {
                    let _ = run_wal_checkpoint_truncate(&conn);
                }
                let logical: u64 = conn
                    .query_row("SELECT val FROM meta WHERE key = 'stored_bytes'", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .unwrap_or(0)
                    .max(0) as u64;
                drop(conn);
                self.refresh_cached_disk_bytes(logical);
            }
            if !more_likely || n == 0 {
                break;
            }
        }
        // Even when no new rows expired this tick, continue reclaiming leftover freelist/WAL.
        let conn = self.lock_write();
        let freelist = query_freelist_count(&conn);
        let wal_large = self
            .db_path
            .as_ref()
            .and_then(|p| fs::metadata(format!("{}-wal", p.display())).ok())
            .map(|m| m.len() > self.maintenance_headroom_bytes() / 2)
            .unwrap_or(false);
        if freelist > 0 || wal_large || total > 0 {
            if freelist > 0 {
                run_incremental_vacuum(&conn, vacuum_pages_per_batch);
            }
            if !run_wal_checkpoint_truncate(&conn) {
                tracing::warn!(
                    "GC WAL TRUNCATE checkpoint blocked by active readers; will retry on next cycle"
                );
            }
            let logical: u64 = conn
                .query_row("SELECT val FROM meta WHERE key = 'stored_bytes'", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap_or(0)
                .max(0) as u64;
            drop(conn);
            self.refresh_cached_disk_bytes(logical);
        }
        Ok(total)
    }

    pub fn current_sequence(&self) -> u64 {
        let conn = self.lock_reader();
        conn.query_row(
            "SELECT val FROM meta WHERE key = 'global_sequence'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
        .map(decode_u64_sortable)
        .unwrap_or(0)
    }

    /// Test-only helper for simulating clock jumps without changing OS clock.
    #[cfg(test)]
    fn test_validate_clock(&self, fake_wall: u64, update_hwm: bool) -> Result<u64, StorageError> {
        let conn = self.lock_write();
        let (eff, _) = self.validate_clock_locked(&conn, fake_wall, update_hwm)?;
        if update_hwm {
            self.publish_persisted_hwm(eff);
        }
        Ok(eff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::validate_read_result;

    fn storage_dir(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("plica-relay-{name}-{}-{nonce}", std::process::id()));
        // Never delete an existing directory owned by a simultaneous test run.
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn u64_sortable_preserves_full_unsigned_order() {
        let samples = [
            0u64,
            1,
            42,
            (i64::MAX as u64) - 1,
            i64::MAX as u64,
            (i64::MAX as u64) + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        for w in samples.windows(2) {
            assert!(encode_u64_sortable(w[0]) < encode_u64_sortable(w[1]));
            assert_eq!(decode_u64_sortable(encode_u64_sortable(w[0])), w[0]);
        }
        assert_eq!(decode_u64_sortable(encode_u64_sortable(u64::MAX)), u64::MAX);
    }

    #[test]
    fn clock_forward_jump_and_rollback_both_rejected() {
        let store = RelayStorage::open_in_memory(10 * 1024 * 1024).unwrap();
        let now = store.boot_wall_secs;
        assert!(store.test_validate_clock(now, true).is_ok());
        // Sudden 1-hour forward jump rejected (does not prematurely expire TTLs!)
        assert!(matches!(
            store.test_validate_clock(now + 3600, true),
            Err(StorageError::ClockAnomaly)
        ));
        // Sudden 5-minute backward rollback rejected
        assert!(matches!(
            store.test_validate_clock(now.saturating_sub(300), true),
            Err(StorageError::ClockAnomaly)
        ));
    }

    #[test]
    fn disk_hard_limit_enforced_with_real_sqlite_files() {
        let tmp = storage_dir("diskcap");
        let db_path = tmp.join("relay.db");
        let limit = 256 * 1024;
        let store = RelayStorage::open(&db_path, limit).unwrap();
        let loc = [0x22u8; 32];
        let payload = vec![0x5Au8; 64 * 1024];

        let mut accepted = 0;
        for _ in 0..10 {
            match store.append(&loc, &payload, 3600) {
                Ok(_) => accepted += 1,
                Err(StorageError::CapacityExceeded) => break,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert!(accepted >= 1);
        let actual = measure_db_files(&db_path);
        assert!(
            actual <= limit,
            "SQLite+WAL+SHM files ({actual} B) exceeded hard limit ({limit} B)"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn append_read_lazy_need_budget_and_wait_check() {
        let store = RelayStorage::open_in_memory(10 * 1024 * 1024).unwrap();
        let loc = [0x11u8; 32];

        let (s1, _) = store.append(&loc, b"hello", 3600).unwrap();
        let (s2, _) = store.append(&loc, &vec![0xAB; 500], 3600).unwrap();
        assert!(s2 > s1 && s1 == 1);

        // High u64 cursor (> i64::MAX) works cleanly in Forward & Backward!
        let high_cursor = (i64::MAX as u64) + 100;
        let fwd_high = store
            .read(&loc, high_cursor, DIR_FORWARD, 1024, 100)
            .unwrap();
        assert_eq!(fwd_high.status, READ_STATUS_BOUNDARY);
        assert!(fwd_high.records.is_empty());

        let back_high = store
            .read(&loc, high_cursor, DIR_BACKWARD, 1024, 100)
            .unwrap();
        assert_eq!(back_high.records.len(), 2);

        let probe = store.read(&loc, 0, DIR_FORWARD, 1, 100).unwrap();
        validate_read_result(0, DIR_FORWARD, 1, &probe).unwrap();
        assert_eq!(probe.status, READ_STATUS_NEED_BUDGET);
        assert_eq!(probe.required_bytes, (RECORD_HEADER_BYTES + 5) as u32);
        assert_eq!(probe.blocked_sequence, Some(s1));
        assert_eq!(probe.next_cursor, 0);

        let r1 = store.read(&loc, 0, DIR_FORWARD, 100, 100).unwrap();
        validate_read_result(0, DIR_FORWARD, 100, &r1).unwrap();
        assert_eq!(r1.status, READ_STATUS_MORE);
        assert_eq!(r1.records.len(), 1);
        assert_eq!(r1.records[0].payload, b"hello");
        assert_eq!(r1.next_cursor, s1);

        assert_eq!(store.check_wait_initial(&loc, s1, 100).unwrap(), Some(s2));
        assert_eq!(store.check_wait_initial(&loc, s2, 100).unwrap(), None);

        let back = store.read(&loc, 0, DIR_BACKWARD, 600, 100).unwrap();
        validate_read_result(0, DIR_BACKWARD, 600, &back).unwrap();
        assert_eq!(back.status, READ_STATUS_BOUNDARY);
        assert_eq!(back.records.len(), 2);
        assert_eq!(back.records[0].sequence, s2);
        assert_eq!(back.records[1].sequence, s1);
    }

    #[test]
    fn read_observed_expiry_persists_hwm_against_rollback_and_restart() {
        let tmp = storage_dir("ttl-hwm");
        let db_path = tmp.join("relay.db");
        let loc = [0x33u8; 32];

        let store = RelayStorage::open(&db_path, 10 * 1024 * 1024).unwrap();
        let t0 = store.boot_wall_secs;
        let (s1, exp1) = store
            .append_at_wall(&loc, b"short-lived", 5, Some(t0))
            .unwrap();
        assert_eq!(exp1, t0 + 5);

        // BEFORE durable HWM advances, pure read-only READ MUST NOT prematurely hide s1
        // (guarantees no crash/rollback resurrection window!).
        let r_before_hwm = store
            .read_at_wall(&loc, 0, DIR_FORWARD, 1024, 100, Some(t0 + 10), None)
            .unwrap();
        assert_eq!(r_before_hwm.records.len(), 1);

        // Background ticker durably advances clock_hwm to t0 + 10s!
        store.advance_hwm_to_wall_at(t0 + 10).unwrap();

        // Now pure read-only READ sees s1 as durably expired without touching write_conn!
        let r_exp = store
            .read_at_wall(&loc, 0, DIR_FORWARD, 1024, 100, Some(t0 + 10), None)
            .unwrap();
        assert!(r_exp.records.is_empty());
        assert_eq!(r_exp.next_cursor, s1);

        // Wall clock rolls back to t0 + 2s (within 60s rollback tolerance, BEFORE exp1 = t0 + 5s!):
        // s1 MUST NOT resurrect!
        let r_rolled = store
            .read_at_wall(&loc, 0, DIR_FORWARD, 1024, 100, Some(t0 + 2), None)
            .unwrap();
        assert!(
            r_rolled.records.is_empty(),
            "expired record resurrected after clock rollback!"
        );

        // First verify a second live Relay instance is rejected by the single-instance lock:
        assert!(matches!(
            RelayStorage::open(&db_path, 10 * 1024 * 1024),
            Err(StorageError::InstanceLocked(_))
        ));

        // Simulate abrupt SIGKILL: release ONLY the OS instance lock (as the kernel does on crash)
        // WITHOUT running SQLite's graceful Connection drop/checkpoint, then reopen with rolled-back clock!
        let mut store = store;
        store._instance_lock.take();
        let reopened = RelayStorage::open(&db_path, 10 * 1024 * 1024).unwrap();
        let r_reopen = reopened
            .read_at_wall(&loc, 0, DIR_FORWARD, 1024, 100, Some(t0 + 2), None)
            .unwrap();
        assert!(
            r_reopen.records.is_empty(),
            "expired record resurrected after abrupt crash + restart with rolled-back clock!"
        );
        drop(reopened);
        drop(store);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn read_second_pass_only_fetches_selected_sequences_skipping_expired() {
        let store = RelayStorage::open_in_memory(64 * 1024 * 1024).unwrap();
        let loc = [0x44u8; 32];
        let t0 = store.boot_wall_secs;

        let (s1, _) = store
            .append_at_wall(&loc, b"first", 3600, Some(t0))
            .unwrap();
        let junk = vec![0xEEu8; 16 * 1024];
        for _ in 0..30 {
            store.append_at_wall(&loc, &junk, 2, Some(t0)).unwrap();
        }
        let (s_last, _) = store.append_at_wall(&loc, b"last", 3600, Some(t0)).unwrap();

        store.advance_hwm_to_wall_at(t0 + 10).unwrap();
        let res = store
            .read_at_wall(&loc, 0, DIR_FORWARD, 128, 100, Some(t0 + 10), None)
            .unwrap();
        assert_eq!(res.status, READ_STATUS_BOUNDARY);
        assert_eq!(res.records.len(), 2);
        assert_eq!(res.records[0].sequence, s1);
        assert_eq!(res.records[0].payload, b"first");
        assert_eq!(res.records[1].sequence, s_last);
        assert_eq!(res.records[1].payload, b"last");
    }

    #[test]
    fn gc_reclaims_physical_disk_space_via_incremental_vacuum_and_checkpoint() {
        let tmp = storage_dir("vacuum");
        let db_path = tmp.join("relay.db");
        let store = RelayStorage::open(&db_path, 32 * 1024 * 1024).unwrap();
        let loc = [0x66u8; 32];
        let t0 = store.boot_wall_secs;
        let payload = vec![0xABu8; 64 * 1024];

        for _ in 0..80 {
            store.append_at_wall(&loc, &payload, 5, Some(t0)).unwrap();
        }
        let peak_disk = measure_db_files(&db_path);
        assert!(
            peak_disk > 4 * 1024 * 1024,
            "expected >4 MiB peak DB size, got {peak_disk}"
        );

        // Expire and reclaim in adaptive batches (even subsequent 0-delete ticks must keep shrinking freelist!)
        let deleted = store.reclaim_adaptive_at_wall(500, 10, t0 + 10).unwrap();
        assert_eq!(deleted, 80);
        // Second tick with 0 newly expired records drains remaining freelist pages if > 1024
        let _ = store.reclaim_adaptive_at_wall(500, 10, t0 + 11).unwrap();

        let after_disk = measure_db_files(&db_path);
        assert!(
            after_disk < 512 * 1024,
            "expected physical DB files to shrink below 512 KiB after vacuum+checkpoint, got {after_disk} B (peak {peak_disk} B)"
        );
        assert!(store.cached_disk_bytes() < 512 * 1024);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn closing_storage_releases_lock_even_with_inherited_descriptor() {
        let directory = storage_dir("inherited-lock");
        let database = directory.join("relay.db");
        let store = RelayStorage::open(&database, 8 << 20).unwrap();
        let inherited = store
            ._instance_lock
            .as_ref()
            .unwrap()
            .0
            .try_clone()
            .unwrap();
        assert!(matches!(
            RelayStorage::open(&database, 8 << 20),
            Err(StorageError::InstanceLocked(_))
        ));
        drop(store);
        let reopened = RelayStorage::open(&database, 8 << 20);
        drop(inherited);
        drop(reopened.unwrap());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rolled_back_tx_does_not_poison_persisted_hwm_and_startup_limit_compat() {
        let tmp = storage_dir("hwm-rb");
        let db_path = tmp.join("relay.db");

        // 1. Insert a 100 KiB record at t0 with ttl=10 (expires at t0 + 10)
        let store = RelayStorage::open(&db_path, 32 * 1024 * 1024).unwrap();
        let loc = [0x99u8; 32];
        let t0 = store.boot_wall_secs;
        let big = vec![0x5Au8; 100 * 1024];
        store.append_at_wall(&loc, &big, 10, Some(t0)).unwrap();

        // 2. Simulate an aborted/rolled-back write transaction at t0 + 20:
        //    validate_clock_locked updates meta inside the tx, then the tx drops (rolls back)!
        {
            let mut conn = store.lock_write();
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            let (eff, _) = store.validate_clock_locked(&tx, t0 + 20, true).unwrap();
            assert_eq!(eff, t0 + 20);
            // Drop `tx` without committing -> rolls back!
        }
        assert!(
            store.persisted_hwm.load(Ordering::Acquire) < t0 + 20,
            "rolled-back transaction MUST NOT advance in-memory persisted_hwm"
        );

        // 3. Before durable HWM advances, record stays visible; after `advance_hwm_to_wall_at(t0 + 20)`,
        //    it is durably expired (because rolled-back tx did NOT poison persisted_hwm!).
        let r_still_vis = store
            .read_at_wall(&loc, 0, DIR_FORWARD, 256 * 1024, 100, Some(t0 + 20), None)
            .unwrap();
        assert_eq!(r_still_vis.records.len(), 1);
        store.advance_hwm_to_wall_at(t0 + 20).unwrap();
        let r = store
            .read_at_wall(&loc, 0, DIR_FORWARD, 256 * 1024, 100, Some(t0 + 20), None)
            .unwrap();
        assert!(r.records.is_empty());
        drop(store);

        // 4. Reopen DB after restart + wall-clock rollback to t0 + 5 -> expired record stays hidden!
        let reopened = RelayStorage::open(&db_path, 32 * 1024 * 1024).unwrap();
        let r_after = reopened
            .read_at_wall(&loc, 0, DIR_FORWARD, 256 * 1024, 100, Some(t0 + 5), None)
            .unwrap();
        assert!(
            r_after.records.is_empty(),
            "expired record must remain invisible after restart + rollback"
        );

        // 5. Shared backend-agnostic read/wait scan rules parity check
        let sample = vec![
            MetaRow {
                sequence: 1,
                expires_at: 50,
                payload_len: 10,
            },
            MetaRow {
                sequence: 2,
                expires_at: 100,
                payload_len: 500,
            },
            MetaRow {
                sequence: 3,
                expires_at: 200,
                payload_len: 5,
            },
        ];
        assert_eq!(
            evaluate_read_metadata(0, 1, 10, 60, &sample),
            ReadScanDecision::NeedBudget {
                next_cursor: 1,
                required_bytes: (RECORD_HEADER_BYTES + 500) as u32,
                blocked_sequence: 2,
            }
        );
        assert_eq!(
            evaluate_wait_metadata(10, 60, &[(3, 200), (2, 100), (1, 50)]),
            Some(3)
        );
        assert_eq!(
            evaluate_wait_metadata(2, 250, &[(3, 200), (2, 100)]),
            Some(3)
        );
        assert_eq!(evaluate_wait_metadata(10, 250, &[(3, 200), (2, 100)]), None);

        // 5. Startup compatibility check rejects lowered max_record_len or impossible quotas!
        assert_eq!(reopened.max_stored_record_len().unwrap(), 100 * 1024);
        let too_small = crate::server::RelayConfig {
            max_record_len: 64 * 1024,
            max_read_budget: 256 * 1024,
            ..Default::default()
        };
        assert!(too_small.validate_with_storage(&reopened).is_err());

        let impossible_budget = crate::server::RelayConfig {
            max_record_len: 1024 * 1024,
            max_read_budget: 8 * 1024 * 1024,
            max_inflight_response_bytes: 4 * 1024 * 1024,
            ..Default::default()
        };
        assert!(impossible_budget.validate_with_storage(&reopened).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn sqlite_async_pool_checkout_and_cancel_while_waiting() {
        let tmp = storage_dir("async-pool");
        let db_path = tmp.join("relay.db");
        let store = Arc::new(RelayStorage::open(&db_path, 16 * 1024 * 1024).unwrap());

        // Check out all 4 read slots concurrently
        let mut held = Vec::new();
        for _ in 0..READ_POOL_SIZE {
            held.push(store.acquire_read_slot(None).await.unwrap().unwrap());
        }

        // A 5th waiter MUST abort immediately with `Cancelled` when its handle is cancelled
        let cancel = QueryCancelHandle::new();
        let store_waiter = Arc::clone(&store);
        let cancel_waiter = Arc::clone(&cancel);
        let waiter =
            tokio::spawn(async move { store_waiter.acquire_read_slot(Some(&cancel_waiter)).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        cancel.cancel();
        let res = waiter.await.unwrap();
        assert!(
            matches!(res, Err(StorageError::Cancelled)),
            "expected Cancelled while waiting for SQLite read slot"
        );

        // Releasing one slot allows the next acquisition immediately
        held.pop();
        let reacquired = store.acquire_read_slot(None).await.unwrap();
        assert!(reacquired.is_some());

        drop(reacquired);
        drop(held);
        drop(store);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn round17_missing_meta_refused_zero_ttl_rejected_shared_waiters_and_tiny_quota_caps() {
        use crate::server::{RelayConfig, RelayState};
        use crate::wire::{OP_APPEND, OP_PARAMS, OP_READ, OP_WAIT};
        use std::net::{IpAddr, Ipv4Addr};

        let tmp = storage_dir("r17");
        let db_path = tmp.join("relay.db");

        // 1. Direct `append` rejects `ttl == 0`
        let store = Arc::new(RelayStorage::open(&db_path, 16 * 1024 * 1024).unwrap());
        let loc = [0xAAu8; 32];
        assert!(matches!(
            store.append(&loc, b"hi", 0),
            Err(StorageError::InvalidTtl)
        ));
        let (s1, _) = store.append(&loc, b"one", 600).unwrap();
        assert_eq!(s1, 1);

        // 2. #11: Two `RelayState` instances on the same `Arc<RelayStorage>` share ONE `WaiterRegistry`!
        let st1 = RelayState::new(RelayConfig::default(), Arc::clone(&store));
        let st2 = RelayState::new(RelayConfig::default(), Arc::clone(&store));
        let mut guard = st2.waiters.register(loc, 1).unwrap();
        let mut rx = guard.take_receiver().unwrap();
        st1.waiters.notify(&loc, 2);
        assert_eq!(
            rx.try_recv().unwrap(),
            2,
            "APPEND notify on state 1 must wake WAIT registered on state 2 sharing same storage!"
        );
        drop(guard);
        drop(st1);
        drop(st2);

        // 3. #10: Tiny quota caps (`1`) are NEVER inflated to 3 or 4 across ops, and u64::MAX never overflows!
        let tiny_cfg = RelayConfig {
            max_requests_per_sec_global: 1,
            max_pow_verify_per_sec_global: 1,
            max_pow_verify_per_ip_10s: 1,
            ..Default::default()
        };
        let st_tiny = RelayState::new(tiny_cfg, Arc::clone(&store));
        let mut req_admitted = 0u32;
        for op in [OP_PARAMS, OP_APPEND, OP_READ, OP_WAIT] {
            if st_tiny.allow_global_request(op) {
                req_admitted += 1;
            }
        }
        assert_eq!(
            req_admitted, 1,
            "max_requests_per_sec_global=1 must admit at most 1 request total across all opcodes"
        );
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut pow_admitted = 0u32;
        for op in [OP_APPEND, OP_READ, OP_WAIT] {
            if st_tiny.try_admit_pow_verify(ip, op) {
                pow_admitted += 1;
            }
        }
        assert_eq!(
            pow_admitted, 1,
            "max_pow_verify_per_sec_global=1 must admit at most 1 verify total across all opcodes"
        );
        let huge_cfg = RelayConfig {
            max_requests_per_sec_global: u64::MAX,
            ..Default::default()
        };
        let st_huge = RelayState::new(huge_cfg, Arc::clone(&store));
        assert!(st_huge.allow_global_request(OP_APPEND));
        drop(st_tiny);
        drop(st_huge);
        drop(store);

        // 4. #09: Deleting `global_sequence` from an existing DB with records MUST fail startup
        //         with `CorruptedMetadata` instead of silently resetting sequence to 0!
        {
            let raw = Connection::open(&db_path).unwrap();
            raw.execute("DELETE FROM meta WHERE key = 'global_sequence'", [])
                .unwrap();
        }
        let reopened = RelayStorage::open(&db_path, 16 * 1024 * 1024);
        assert!(
            matches!(reopened, Err(StorageError::CorruptedMetadata(_))),
            "reopening DB with missing global_sequence must fail with CorruptedMetadata"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn round18_max_record_len_seen_o1_cold_start_and_refresh() {
        let tmp = storage_dir("r18-maxlen");
        let db_path = tmp.join("relay.db");

        let store = RelayStorage::open(&db_path, 16 * 1024 * 1024).unwrap();
        let loc = [0x42u8; 32];
        store.append(&loc, &vec![0x11u8; 4096], 60).unwrap();
        store.append(&loc, &vec![0x22u8; 16_384], 1).unwrap();
        drop(store);

        let reopened = RelayStorage::open(&db_path, 16 * 1024 * 1024).unwrap();
        // O(1) upper bound path (`max_record_len_seen == 16_384 <= 65_536`)
        assert_eq!(
            reopened.max_stored_record_len_for_cap(65_536).unwrap(),
            16_384
        );
        // Lowering cap below upper bound triggers exact live scan & rejects stranding
        assert_eq!(
            reopened.max_stored_record_len_for_cap(8_192).unwrap(),
            16_384
        );

        // Expire the 16 KiB record via GC, then lowered cap rescans and tightens `max_record_len_seen` to 4096!
        let _ = reopened.reclaim_expired_at_wall(100, current_unix_secs() + 10);
        assert_eq!(reopened.max_stored_record_len_for_cap(8_192).unwrap(), 4096);
        assert_eq!(
            reopened.max_stored_record_len_for_cap(65_536).unwrap(),
            4096
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
