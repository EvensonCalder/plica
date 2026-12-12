use crate::storage::{
    MetaRow, QueryCancelHandle, ReadScanAccumulator, ReadScanDecision, RelayStorage, StorageError,
    decode_u64_sortable, encode_u64_sortable, evaluate_wait_metadata,
};
use crate::wire::{
    DIR_BACKWARD, DIR_FORWARD, READ_STATUS_BOUNDARY, READ_STATUS_MORE, READ_STATUS_NEED_BUDGET,
    ReadResultResp, WireRecord,
};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::time::timeout;
use tokio_postgres::config::Host;
use tokio_postgres::{Client, IsolationLevel, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

const PG_READ_POOL_SIZE: usize = 4;
const PG_WAIT_POOL_SIZE: usize = 2;
const PG_STATEMENT_TIMEOUT_MS: u32 = 10_000;
const PG_PROBE_CHUNK_ROWS: usize = 64;
const PG_READ_CHUNK_ROWS: usize = 256;
const PG_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PG_WRITE_LOCK_TIMEOUT: Duration = Duration::from_secs(8);
const PG_COMMIT_TIMEOUT: Duration = Duration::from_secs(12);
const PG_MAINT_TIMEOUT: Duration = Duration::from_secs(12);
const PG_READ_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const PG_WAIT_INIT_TIMEOUT: Duration = Duration::from_secs(8);
/// Session-level PostgreSQL advisory lock key (`"PLICARLY"`) enforcing at most one active
/// Relay instance per database so in-memory `WAIT` wakeups are never silently missed.
const PG_SINGLE_INSTANCE_LOCK_KEY: i64 = 0x504C_4943_4152_4C59;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn pg_err(e: tokio_postgres::Error) -> StorageError {
    if let Some(db) = e.as_db_error()
        && db.code().code() == "57014"
    {
        return StorageError::Cancelled;
    }
    StorageError::Postgres(e.to_string())
}

/// Detect whether a PostgreSQL URI contains an inline password (`postgres://user:pass@host/...`).
pub fn pg_url_has_inline_password(url: &str) -> bool {
    tokio_postgres::Config::from_str(url).is_ok_and(|cfg| cfg.get_password().is_some())
}

/// Determine whether EVERY configured host and `hostaddr` in `tokio_postgres::Config` is local
/// loopback or a Unix domain socket (matches libpq's `hostaddr` dial precedence!).
pub fn pg_config_is_loopback(cfg: &tokio_postgres::Config) -> bool {
    let hostaddrs = cfg.get_hostaddrs();
    if !hostaddrs.is_empty() && !hostaddrs.iter().all(|ip| ip.is_loopback()) {
        return false;
    }
    let hosts = cfg.get_hosts();
    if hosts.is_empty() && hostaddrs.is_empty() {
        return true;
    }
    if !hostaddrs.is_empty() {
        // libpq dials `hostaddr` in preference to `host`, and we already verified all `hostaddr`s are loopback.
        return true;
    }
    hosts.iter().all(|h| match h {
        Host::Tcp(s) => {
            let lower = s.to_ascii_lowercase();
            lower == "localhost" || lower == "127.0.0.1" || lower == "::1" || lower == "[::1]"
        }
        #[cfg(unix)]
        Host::Unix(_) => true,
    })
}

fn build_pg_tls_connector() -> Result<MakeRustlsConnect, StorageError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| StorageError::Postgres(format!("failed to build PG TLS config: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(tls_cfg))
}

#[derive(Clone)]
struct PgConnectSpec {
    config: tokio_postgres::Config,
    use_tls: bool,
    tls_connector: Option<MakeRustlsConnect>,
}

/// Single authoritative writer-session ownership state machine synchronized with a Tokio `watch`.
/// Each writer connection receives a monotonic `session_id`; stale driver exits are ignored, and
/// `publish_healthy(session_id)` refuses to mark healthy if the writer driver already died during
/// slow read/wait pool initialization!
#[derive(Debug)]
pub(crate) struct OwnershipTracker {
    inner: std::sync::Mutex<OwnershipInner>,
    tx: watch::Sender<(bool, u64)>,
}

#[derive(Debug)]
struct OwnershipInner {
    active_session_id: u64,
    next_session_id: u64,
    epoch: u64,
    healthy: bool,
    session_dead: bool,
}

impl OwnershipTracker {
    pub(crate) fn new() -> Arc<Self> {
        let (tx, _rx) = watch::channel((false, 0u64));
        Arc::new(Self {
            inner: std::sync::Mutex::new(OwnershipInner {
                active_session_id: 0,
                next_session_id: 1,
                epoch: 0,
                healthy: false,
                session_dead: true,
            }),
            tx,
        })
    }

    pub(crate) fn begin_session(&self) -> u64 {
        let mut st = self.inner.lock().unwrap();
        let sid = st.next_session_id;
        st.next_session_id = st.next_session_id.wrapping_add(1).max(1);
        st.active_session_id = sid;
        st.healthy = false;
        st.session_dead = false;
        st.epoch = st.epoch.wrapping_add(1);
        self.tx.send_replace((false, st.epoch));
        sid
    }

    pub(crate) fn on_driver_exit(&self, session_id: u64) {
        let mut st = self.inner.lock().unwrap();
        if st.active_session_id != session_id {
            return;
        }
        st.session_dead = true;
        st.healthy = false;
        st.epoch = st.epoch.wrapping_add(1);
        self.tx.send_replace((false, st.epoch));
    }

    pub(crate) fn invalidate_session(&self, session_id: Option<u64>) {
        let mut st = self.inner.lock().unwrap();
        if let Some(sid) = session_id
            && st.active_session_id != sid
        {
            return;
        }
        st.session_dead = true;
        st.healthy = false;
        st.epoch = st.epoch.wrapping_add(1);
        self.tx.send_replace((false, st.epoch));
    }

    pub(crate) fn publish_healthy(&self, session_id: u64) -> Result<u64, StorageError> {
        let mut st = self.inner.lock().unwrap();
        if st.active_session_id != session_id || st.session_dead {
            return Err(StorageError::Postgres(
                "PostgreSQL writer session terminated before ownership could be published healthy"
                    .into(),
            ));
        }
        st.healthy = true;
        st.epoch = st.epoch.wrapping_add(1);
        let ep = st.epoch;
        self.tx.send_replace((true, ep));
        Ok(ep)
    }

    pub(crate) fn current(&self) -> (bool, u64) {
        *self.tx.borrow()
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<(bool, u64)> {
        self.tx.subscribe()
    }
}

impl PgConnectSpec {
    fn from_url(url: &str, allow_insecure_no_tls: bool) -> Result<Self, StorageError> {
        let mut parsed = tokio_postgres::Config::from_str(url)
            .map_err(|e| StorageError::Postgres(format!("invalid PostgreSQL URL: {e}")))?;
        let is_local = pg_config_is_loopback(&parsed);
        let ssl_mode = parsed.get_ssl_mode();
        let disable_requested = matches!(ssl_mode, tokio_postgres::config::SslMode::Disable);

        if disable_requested && !is_local {
            return Err(StorageError::Postgres(
                "refusing unencrypted PostgreSQL connection to non-loopback host/hostaddr".into(),
            ));
        }
        let allow_local_plaintext = is_local
            && allow_insecure_no_tls
            && matches!(ssl_mode, tokio_postgres::config::SslMode::Prefer);
        let use_tls = !(disable_requested || allow_local_plaintext);
        if use_tls {
            // Upgrade driver default `SslMode::Prefer` to strict `SslMode::Require` so the driver
            // can NEVER silently downgrade to plaintext when the server refuses TLS!
            parsed.ssl_mode(tokio_postgres::config::SslMode::Require);
        }

        let tls_connector = if use_tls {
            Some(build_pg_tls_connector()?)
        } else {
            None
        };
        Ok(Self {
            config: parsed,
            use_tls,
            tls_connector,
        })
    }
}

async fn verify_pg_permanent_tables(client: &Client) -> Result<(), StorageError> {
    let rows = client
        .query(
            "SELECT c.relname, c.relpersistence::TEXT
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = current_schema()
               AND c.relname IN ('meta', 'records')",
            &[],
        )
        .await
        .map_err(pg_err)?;
    let mut meta_ok = false;
    let mut records_ok = false;
    for row in rows {
        let name: &str = row.get(0);
        let persist: &str = row.get(1);
        if persist != "p" {
            return Err(StorageError::Postgres(format!(
                "PostgreSQL table '{name}' is not permanent logged (relpersistence='{persist}'); permanent logged tables are required for Relay V1 STORED durability"
            )));
        }
        match name {
            "meta" => meta_ok = true,
            "records" => records_ok = true,
            _ => {}
        }
    }
    if !meta_ok || !records_ok {
        return Err(StorageError::Postgres(
            "required PostgreSQL Relay tables ('meta', 'records') are missing from current_schema()"
                .into(),
        ));
    }
    Ok(())
}

impl PgConnectSpec {
    async fn open_client(
        &self,
        acquire_writer_lock: bool,
        verify_tables: bool,
        ownership: Option<(Arc<OwnershipTracker>, u64)>,
    ) -> Result<(Client, tokio::task::JoinHandle<()>), StorageError> {
        timeout(PG_CONNECT_TIMEOUT, async {
            let (client, driver_handle) = if self.use_tls {
                let tls = self
                    .tls_connector
                    .clone()
                    .ok_or_else(|| StorageError::Postgres("missing PG TLS connector".into()))?;
                let (client, connection) = self.config.connect(tls).await.map_err(pg_err)?;
                let own = ownership.clone();
                let handle = tokio::spawn(async move {
                    if let Err(e) = connection.await {
                        tracing::error!(error = %e, "PostgreSQL TLS connection terminated");
                    }
                    if let Some((tracker, sid)) = own {
                        tracker.on_driver_exit(sid);
                    }
                });
                (client, handle)
            } else {
                let (client, connection) = self.config.connect(NoTls).await.map_err(pg_err)?;
                let own = ownership.clone();
                let handle = tokio::spawn(async move {
                    if let Err(e) = connection.await {
                        tracing::error!(error = %e, "PostgreSQL NoTls connection terminated");
                    }
                    if let Some((tracker, sid)) = own {
                        tracker.on_driver_exit(sid);
                    }
                });
                (client, handle)
            };
            let setup_res: Result<(), StorageError> = async {
                client
                    .batch_execute(&format!(
                        "SET statement_timeout = {PG_STATEMENT_TIMEOUT_MS};"
                    ))
                    .await
                    .map_err(pg_err)?;
                // Enforce durability preconditions on EVERY newly established or reconnected PG session.
                let fsync_val: String = client
                    .query_one("SHOW fsync", &[])
                    .await
                    .map_err(pg_err)?
                    .get(0);
                if !fsync_val.eq_ignore_ascii_case("on") {
                    return Err(StorageError::Postgres(
                        "PostgreSQL fsync is not 'on'; refusing to run Relay V1 STORED without crash durability".into(),
                    ));
                }
                let sync_commit: String = client
                    .query_one("SHOW synchronous_commit", &[])
                    .await
                    .map_err(pg_err)?
                    .get(0);
                if sync_commit.eq_ignore_ascii_case("off") {
                    return Err(StorageError::Postgres(
                        "PostgreSQL synchronous_commit=off violates Relay V1 STORED durability; enable synchronous_commit (on/local/remote_write/remote_apply)".into(),
                    ));
                }
                if acquire_writer_lock {
                    let acquired: bool = client
                        .query_one(
                            "SELECT pg_try_advisory_lock($1)",
                            &[&PG_SINGLE_INSTANCE_LOCK_KEY],
                        )
                        .await
                        .map_err(pg_err)?
                        .get(0);
                    if !acquired {
                        return Err(StorageError::InstanceLocked(
                            "another plica-relay instance already holds the PostgreSQL single-instance advisory lock".into(),
                        ));
                    }
                }
                if verify_tables {
                    // Only the bootstrap writer connects before tables have been created.
                    verify_pg_permanent_tables(&client).await?;
                    if client.is_closed() {
                        return Err(StorageError::Postgres("PostgreSQL connection closed during table validation".into()));
                    }
                    if let Some((ref tracker, sid)) = ownership {
                        tracker.publish_healthy(sid)?;
                    }
                }
                Ok(())
            }
            .await;
            if let Err(e) = setup_res {
                driver_handle.abort();
                return Err(e);
            }
            Ok((client, driver_handle))
        })
        .await
        .map_err(|_| StorageError::Postgres("PostgreSQL connect/handshake timed out".into()))?
    }
}

/// Auto-recovering pooled PostgreSQL client slot: owns the connection driver task handle so
/// `invalidate()` / `Drop` immediately terminates the underlying PG session and releases any
/// session-scoped advisory locks cleanly.
struct PgConnSlot {
    client: Option<Client>,
    driver_handle: Option<tokio::task::JoinHandle<()>>,
    is_writer: bool,
    ownership: Option<Arc<OwnershipTracker>>,
    writer_session_id: Option<u64>,
}

impl Drop for PgConnSlot {
    fn drop(&mut self) {
        if let Some(h) = self.driver_handle.take() {
            h.abort();
        }
        if let Some(ref tracker) = self.ownership {
            tracker.invalidate_session(self.writer_session_id.take());
        }
    }
}

impl PgConnSlot {
    fn new(
        client: Client,
        driver_handle: tokio::task::JoinHandle<()>,
        is_writer: bool,
        ownership: Option<Arc<OwnershipTracker>>,
        writer_session_id: Option<u64>,
    ) -> Self {
        Self {
            client: Some(client),
            driver_handle: Some(driver_handle),
            is_writer,
            ownership,
            writer_session_id,
        }
    }

    async fn get_or_reconnect(
        &mut self,
        spec: &PgConnectSpec,
    ) -> Result<&mut Client, StorageError> {
        let need_reconnect = self.client.as_ref().map(|c| c.is_closed()).unwrap_or(true);
        if need_reconnect {
            self.invalidate();
            let own_arg = self.ownership.as_ref().map(|tracker| {
                let sid = tracker.begin_session();
                self.writer_session_id = Some(sid);
                (Arc::clone(tracker), sid)
            });
            let (client, handle) = spec.open_client(self.is_writer, true, own_arg).await?;
            self.client = Some(client);
            self.driver_handle = Some(handle);
        }
        Ok(self.client.as_mut().unwrap())
    }

    fn invalidate(&mut self) {
        self.client = None;
        if let Some(h) = self.driver_handle.take() {
            h.abort();
        }
        if let Some(ref tracker) = self.ownership {
            tracker.invalidate_session(self.writer_session_id.take());
        }
    }

    fn invalidate_if_closed(&mut self) {
        if self.client.as_ref().is_some_and(|c| c.is_closed()) {
            self.invalidate();
        }
    }
}

/// Optional PostgreSQL MVCC storage backend for TB-scale / high-concurrency public Relays
/// (`PLICA_RELAY_POSTGRES_URL` / `--postgres-url-file` / `--postgres-url`, experimental).
///
/// Design highlights:
/// - Authenticated TLS via `rustls` (`tokio-postgres-rustls`) enforced for remote hosts by default.
/// - Startup verification that `synchronous_commit` is not `off` (preserving `STORED` durability).
/// - Uncertain transport failures during `COMMIT` return `StorageError::CommitUncertain` so the
///   Relay closes the client TLS stream instead of reporting a misleading definite `ERR_INTERNAL`.
/// - Auto-reconnecting write, `READ`, and `WAIT` pools + server-side `statement_timeout` + real
///   PostgreSQL `CancelToken` cancellation.
/// - Pure read-only `READ`/`WAIT` evaluating expiry strictly against already-durable `clock_hwm`
///   via the shared `evaluate_read_metadata` / `evaluate_wait_metadata` rules.
pub struct PgStorage {
    spec: PgConnectSpec,
    write_conn: AsyncMutex<PgConnSlot>,
    read_pool: Vec<AsyncMutex<PgConnSlot>>,
    read_rr: AtomicUsize,
    wait_pool: Vec<AsyncMutex<PgConnSlot>>,
    wait_rr: AtomicUsize,
    max_storage_bytes: u64,
    max_clock_rollback_secs: u64,
    max_clock_forward_jump_secs: u64,
    boot_wall_secs: u64,
    boot_mono: Instant,
    persisted_hwm: AtomicU64,
    last_lock_wait_us: AtomicU64,
    cached_disk_bytes: AtomicU64,
    gc_size_sample_tick: AtomicU64,
    /// Single authoritative session-scoped ownership state machine + watch channel.
    ownership: Arc<OwnershipTracker>,
    /// Single authoritative watch channel flipped permanently to `true` via `send_replace(true)`
    /// if this instance ever loses its PostgreSQL single-instance advisory lock.
    ownership_lost_tx: watch::Sender<bool>,
    /// Shared `WaiterRegistry` bound to this storage handle so multiple `RelayState` instances
    /// never create isolated waiting tables.
    waiters: std::sync::Mutex<Option<Arc<crate::waiters::WaiterRegistry>>>,
}

async fn wait_ownership_unhealthy(rx: &mut watch::Receiver<(bool, u64)>, expected_epoch: u64) {
    let cur = *rx.borrow();
    if !cur.0 || cur.1 != expected_epoch {
        return;
    }
    loop {
        match rx.changed().await {
            Ok(()) => {
                let v = *rx.borrow();
                if !v.0 || v.1 != expected_epoch {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

async fn lock_pg_pool_idle_first<'a>(
    pool: &'a [AsyncMutex<PgConnSlot>],
    rr: &AtomicUsize,
) -> tokio::sync::MutexGuard<'a, PgConnSlot> {
    let len = pool.len();
    let start = rr.fetch_add(1, Ordering::Relaxed) % len;
    for offset in 0..len {
        let idx = (start + offset) % len;
        if let Ok(guard) = pool[idx].try_lock() {
            return guard;
        }
    }
    pool[start].lock().await
}

impl PgStorage {
    /// Connect to PostgreSQL, enforce TLS & `synchronous_commit` durability, initialize Relay V1
    /// schema if needed, verify clock HWM, and open dedicated write, `READ`, and `WAIT` pools.
    pub async fn connect(
        url: &str,
        max_storage_bytes: u64,
        allow_insecure_no_tls: bool,
    ) -> Result<Self, StorageError> {
        let spec = PgConnectSpec::from_url(url, allow_insecure_no_tls)?;
        let ownership = OwnershipTracker::new();
        let initial_writer_sid = ownership.begin_session();
        let (ownership_lost_tx, _lost_rx) = watch::channel(false);
        let (write_client, write_driver) = spec
            .open_client(
                true,
                false,
                Some((Arc::clone(&ownership), initial_writer_sid)),
            )
            .await?;

        let zero_u64 = encode_u64_sortable(0);
        write_client
            .batch_execute(
                "
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    val BIGINT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS records (
                    locator BYTEA NOT NULL,
                    sequence BIGINT NOT NULL,
                    expires_at BIGINT NOT NULL,
                    payload BYTEA NOT NULL,
                    PRIMARY KEY (locator, sequence)
                );
                CREATE INDEX IF NOT EXISTS idx_records_expires
                    ON records (expires_at, locator, sequence);
                ",
            )
            .await
            .map_err(pg_err)?;

        // Verify both `meta` and `records` exist and are permanent logged tables BEFORE publishing health!
        verify_pg_permanent_tables(&write_client).await?;

        // Distinguish brand-new empty DB from an existing DB missing critical metadata!
        let meta_count: i64 = write_client
            .query_one("SELECT COUNT(*)::BIGINT FROM meta", &[])
            .await
            .map_err(pg_err)?
            .get(0);
        let has_records: bool = write_client
            .query_opt("SELECT 1 FROM records LIMIT 1", &[])
            .await
            .map_err(pg_err)?
            .is_some();
        if meta_count == 0 && !has_records {
            write_client
                .execute(
                    "INSERT INTO meta (key, val) VALUES ('global_sequence', $1), ('clock_hwm', $1), ('stored_bytes', 0), ('max_record_len_seen', 0)",
                    &[&zero_u64],
                )
                .await
                .map_err(pg_err)?;
        }

        let _initial_seq: i64 = write_client
            .query_opt("SELECT val FROM meta WHERE key = 'global_sequence'", &[])
            .await
            .map_err(pg_err)?
            .ok_or_else(|| {
                StorageError::CorruptedMetadata(
                    "existing PostgreSQL Relay database is missing 'global_sequence' metadata row; refusing to reset sequence to 0"
                        .into(),
                )
            })?
            .get(0);
        let initial_stored: u64 = write_client
            .query_opt("SELECT val FROM meta WHERE key = 'stored_bytes'", &[])
            .await
            .map_err(pg_err)?
            .ok_or_else(|| {
                StorageError::CorruptedMetadata(
                    "existing PostgreSQL Relay database is missing 'stored_bytes' metadata row"
                        .into(),
                )
            })?
            .get::<_, i64>(0)
            .max(0) as u64;

        let initial_hwm: u64 = decode_u64_sortable(
            write_client
                .query_opt("SELECT val FROM meta WHERE key = 'clock_hwm'", &[])
                .await
                .map_err(pg_err)?
                .ok_or_else(|| {
                    StorageError::CorruptedMetadata(
                        "existing PostgreSQL Relay database is missing 'clock_hwm' metadata row"
                            .into(),
                    )
                })?
                .get::<_, i64>(0),
        );

        let initial_db_bytes: u64 = write_client
            .query_one(
                "SELECT GREATEST(COALESCE(pg_database_size(current_database()), 0), COALESCE(pg_total_relation_size('records'), 0))::BIGINT",
                &[],
            )
            .await
            .map(|r| r.get::<_, i64>(0).max(0) as u64)
            .unwrap_or(0);

        let boot_wall_secs = current_unix_secs();
        let max_clock_rollback_secs = 60u64;
        if boot_wall_secs.saturating_add(max_clock_rollback_secs) < initial_hwm {
            return Err(StorageError::ClockAnomaly);
        }
        let startup_hwm = initial_hwm.max(boot_wall_secs);
        if startup_hwm > initial_hwm {
            let startup_enc = encode_u64_sortable(startup_hwm);
            write_client
                .execute(
                    "UPDATE meta SET val = GREATEST(val, $1) WHERE key = 'clock_hwm'",
                    &[&startup_enc],
                )
                .await
                .map_err(pg_err)?;
        }

        let mut read_pool = Vec::with_capacity(PG_READ_POOL_SIZE);
        for _ in 0..PG_READ_POOL_SIZE {
            let (c, h) = spec.open_client(false, true, None).await?;
            read_pool.push(AsyncMutex::new(PgConnSlot::new(c, h, false, None, None)));
        }
        let mut wait_pool = Vec::with_capacity(PG_WAIT_POOL_SIZE);
        for _ in 0..PG_WAIT_POOL_SIZE {
            let (c, h) = spec.open_client(false, true, None).await?;
            wait_pool.push(AsyncMutex::new(PgConnSlot::new(c, h, false, None, None)));
        }

        // Actively probe writer liveness AFTER read/wait pool init AND publish healthy ONLY if
        // `initial_writer_sid` is still the live active session (prevents slow pool init from
        // overwriting an earlier writer driver exit with healthy!).
        if write_client.is_closed() {
            write_driver.abort();
            return Err(StorageError::Postgres(
                "PostgreSQL writer connection closed during pool initialization".into(),
            ));
        }
        timeout(PG_CONNECT_TIMEOUT, write_client.query_one("SELECT 1", &[]))
            .await
            .map_err(|_| {
                StorageError::Postgres("PostgreSQL startup writer liveness probe timed out".into())
            })?
            .map_err(pg_err)?;
        ownership.publish_healthy(initial_writer_sid)?;

        Ok(Self {
            spec,
            write_conn: AsyncMutex::new(PgConnSlot::new(
                write_client,
                write_driver,
                true,
                Some(Arc::clone(&ownership)),
                Some(initial_writer_sid),
            )),
            read_pool,
            read_rr: AtomicUsize::new(0),
            wait_pool,
            wait_rr: AtomicUsize::new(0),
            max_storage_bytes,
            max_clock_rollback_secs,
            max_clock_forward_jump_secs: 300,
            boot_wall_secs,
            boot_mono: Instant::now(),
            persisted_hwm: AtomicU64::new(startup_hwm),
            last_lock_wait_us: AtomicU64::new(0),
            cached_disk_bytes: AtomicU64::new(initial_db_bytes.max(initial_stored)),
            gc_size_sample_tick: AtomicU64::new(0),
            ownership,
            ownership_lost_tx,
            waiters: std::sync::Mutex::new(None),
        })
    }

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

    pub fn is_ownership_lost(&self) -> bool {
        *self.ownership_lost_tx.borrow()
    }

    pub fn is_ownership_healthy(&self) -> bool {
        !*self.ownership_lost_tx.borrow() && self.ownership.current().0
    }

    pub fn subscribe_ownership_healthy(&self) -> watch::Receiver<(bool, u64)> {
        self.ownership.subscribe()
    }

    pub fn subscribe_ownership_lost(&self) -> watch::Receiver<bool> {
        self.ownership_lost_tx.subscribe()
    }

    /// Gate `READ` and `WAIT` on confirmed active writer-session ownership so a partitioned or
    /// disconnected instance NEVER continues serving orphaned reads/waits while another instance
    /// could acquire the advisory lock! Returns the confirmed ownership epoch.
    fn ensure_read_ownership(&self) -> Result<u64, StorageError> {
        if *self.ownership_lost_tx.borrow() {
            return Err(StorageError::InstanceLocked(
                "Relay instance lost PostgreSQL single-instance advisory lock; shutting down"
                    .into(),
            ));
        }
        let (healthy, epoch) = self.ownership.current();
        if !healthy {
            return Err(StorageError::Postgres(
                "PostgreSQL writer session ownership is not currently confirmed; refusing read/wait"
                    .into(),
            ));
        }
        Ok(epoch)
    }

    /// Gate writer operations (`append` / `advance_hwm` / `reclaim`) on permanent ownership loss
    /// (allowing the writer path itself to reconnect and re-acquire the advisory lock if transient).
    fn ensure_ownership(&self) -> Result<(), StorageError> {
        if *self.ownership_lost_tx.borrow() {
            Err(StorageError::InstanceLocked(
                "Relay instance lost PostgreSQL single-instance advisory lock; shutting down"
                    .into(),
            ))
        } else {
            Ok(())
        }
    }

    fn note_writer_err(&self, err: &StorageError) {
        if matches!(err, StorageError::InstanceLocked(_)) {
            self.ownership.invalidate_session(None);
            self.ownership_lost_tx.send_replace(true);
        }
    }

    pub fn max_storage_bytes(&self) -> u64 {
        self.max_storage_bytes
    }

    pub fn effective_write_cap(&self) -> u64 {
        // Reserve 10% (clamped to [64 KiB, 128 MiB], capped at 25%) for PG WAL, MVCC bloat & indexes.
        let headroom = (self.max_storage_bytes / 10)
            .clamp(64 * 1024, 128 * 1024 * 1024)
            .min(self.max_storage_bytes / 4);
        self.max_storage_bytes.saturating_sub(headroom)
    }

    pub fn cached_disk_bytes(&self) -> u64 {
        self.cached_disk_bytes.load(Ordering::Acquire)
    }

    pub fn last_lock_wait_us(&self) -> u64 {
        self.last_lock_wait_us.load(Ordering::Relaxed)
    }

    /// Consume peak write-lock wait latency since the last 1-second load-control tick and reset
    /// to 0 so a single historical spike decays immediately once load subsides.
    pub fn consume_recent_lock_wait_us(&self) -> u64 {
        self.last_lock_wait_us.swap(0, Ordering::AcqRel)
    }

    pub fn estimated_physical_growth(payload_len: usize) -> u64 {
        (payload_len as u64).saturating_add(512)
    }

    /// Check cached PG database footprint against `effective_write_cap()` for upload admission.
    pub fn has_capacity_headroom(&self, additional_bytes: u64) -> bool {
        self.cached_disk_bytes().saturating_add(additional_bytes) <= self.effective_write_cap()
    }

    fn validate_clock_values(&self, wall: u64, db_hwm: u64) -> Result<u64, StorageError> {
        let mono_expected = self
            .boot_wall_secs
            .saturating_add(self.boot_mono.elapsed().as_secs());
        if wall > mono_expected.saturating_add(self.max_clock_forward_jump_secs) {
            return Err(StorageError::ClockAnomaly);
        }
        let hwm = db_hwm.max(self.persisted_hwm.load(Ordering::Acquire));
        if wall.saturating_add(self.max_clock_rollback_secs) < hwm {
            return Err(StorageError::ClockAnomaly);
        }
        Ok(wall.max(hwm))
    }

    fn publish_persisted_hwm(&self, committed_hwm: u64) {
        self.persisted_hwm
            .fetch_max(committed_hwm, Ordering::Release);
    }

    pub async fn max_stored_record_len(&self) -> Result<u32, StorageError> {
        self.max_stored_record_len_for_cap(0).await
    }

    /// O(1) cold-start check using `meta.max_record_len_seen`: avoids scanning `records` (and
    /// hitting `PG_READ_QUERY_TIMEOUT` on huge tables) whenever config did not shrink below the
    /// transactional upper bound!
    pub async fn max_stored_record_len_for_cap(
        &self,
        configured_cap: u32,
    ) -> Result<u32, StorageError> {
        let idx = self.read_rr.fetch_add(1, Ordering::Relaxed) % self.read_pool.len();
        let mut slot = timeout(PG_READ_QUERY_TIMEOUT, self.read_pool[idx].lock())
            .await
            .map_err(|_| {
                StorageError::Postgres("timed out acquiring PG read pool lock at startup".into())
            })?;
        let res = timeout(PG_READ_QUERY_TIMEOUT, async {
            let client = slot.get_or_reconnect(&self.spec).await?;
            if configured_cap > 0
                && let Some(row) = client
                    .query_opt(
                        "SELECT val FROM meta WHERE key = 'max_record_len_seen'",
                        &[],
                    )
                    .await
                    .map_err(pg_err)?
            {
                let bound = row.get::<_, i64>(0);
                if bound >= 0 && (bound as u64) <= u64::from(configured_cap) {
                    return Ok((bound as u32, false));
                }
            }
            let row = client
                .query_one(
                    "SELECT COALESCE(MAX(octet_length(payload))::BIGINT, 0) FROM records",
                    &[],
                )
                .await
                .map_err(pg_err)?;
            Ok((
                u32::try_from(row.get::<_, i64>(0).max(0)).unwrap_or(u32::MAX),
                true,
            ))
        })
        .await;
        match res {
            Ok(Ok((exact, scanned))) => {
                drop(slot);
                if scanned
                    && let Ok(mut wslot) =
                        timeout(PG_WRITE_LOCK_TIMEOUT, self.write_conn.lock()).await
                    && let Ok(wclient) = wslot.get_or_reconnect(&self.spec).await
                {
                    let exact_i64 = i64::from(exact);
                    let _ = timeout(
                        PG_COMMIT_TIMEOUT,
                        wclient.execute(
                            "INSERT INTO meta (key, val) VALUES ('max_record_len_seen', $1)
                             ON CONFLICT (key) DO UPDATE SET val = EXCLUDED.val",
                            &[&exact_i64],
                        ),
                    )
                    .await;
                }
                Ok(exact)
            }
            Ok(Err(e)) => {
                slot.invalidate_if_closed();
                Err(e)
            }
            Err(_) => {
                slot.invalidate();
                Err(StorageError::Postgres(
                    "PostgreSQL max_stored_record_len timed out".into(),
                ))
            }
        }
    }

    /// Sample physical database + WAL footprint on a READ pool connection (NEVER blocking `write_conn`!)
    /// so `APPEND` throughput is completely decoupled from `pg_database_size` / `pg_ls_waldir()` latency.
    pub async fn sample_disk_footprint(&self) {
        if !self.is_ownership_healthy() {
            return;
        }
        let Ok(mut slot) = timeout(
            Duration::from_secs(1),
            lock_pg_pool_idle_first(&self.read_pool, &self.read_rr),
        )
        .await
        else {
            return;
        };
        let sample_res = timeout(Duration::from_secs(3), async {
            let client = slot.get_or_reconnect(&self.spec).await?;
            let row = client
                .query_one(
                    "SELECT GREATEST(COALESCE(pg_database_size(current_database()), 0), COALESCE(pg_total_relation_size('records'), 0))::BIGINT",
                    &[],
                )
                .await
                .map_err(pg_err)?;
            let mut db_bytes = row.get::<_, i64>(0).max(0) as u64;
            if let Ok(Ok(wal_row)) = timeout(
                Duration::from_secs(1),
                client.query_one(
                    "SELECT COALESCE(SUM(size), 0)::BIGINT FROM pg_ls_waldir()",
                    &[],
                ),
            )
            .await
            {
                db_bytes = db_bytes.saturating_add(wal_row.get::<_, i64>(0).max(0) as u64);
            }
            let stored_i64: i64 = client
                .query_one("SELECT val FROM meta WHERE key = 'stored_bytes'", &[])
                .await
                .map(|r| r.get::<_, i64>(0).max(0))
                .unwrap_or(0);
            Ok::<u64, StorageError>(db_bytes.max(stored_i64 as u64))
        })
        .await;
        match sample_res {
            Ok(Ok(bytes)) => {
                self.cached_disk_bytes.store(bytes, Ordering::Release);
            }
            Ok(Err(e)) => {
                slot.invalidate_if_closed();
                tracing::warn!(error = %e, "failed to sample pg_database_size; keeping previous cached footprint");
            }
            Err(_) => {
                slot.invalidate();
                tracing::warn!(
                    "timed out sampling pg_database_size; keeping previous cached footprint"
                );
            }
        }
    }

    pub async fn append(
        &self,
        locator: &[u8; 32],
        payload: &[u8],
        ttl: u64,
    ) -> Result<(u64, u64), StorageError> {
        if ttl == 0 {
            return Err(StorageError::InvalidTtl);
        }
        self.ensure_ownership()?;
        let record_cost = (payload.len() as u64).saturating_add(96);
        let growth = Self::estimated_physical_growth(payload.len());
        let write_cap = self.effective_write_cap();

        let t0 = Instant::now();
        let mut slot = timeout(PG_WRITE_LOCK_TIMEOUT, self.write_conn.lock())
            .await
            .map_err(|_| {
                StorageError::Postgres(
                    "timed out waiting for PostgreSQL write connection lock".into(),
                )
            })?;
        self.last_lock_wait_us
            .fetch_max(t0.elapsed().as_micros() as u64, Ordering::Relaxed);

        if self.cached_disk_bytes().saturating_add(growth) > write_cap {
            return Err(StorageError::CapacityExceeded);
        }

        let client = match slot.get_or_reconnect(&self.spec).await {
            Ok(c) => c,
            Err(e) => {
                self.note_writer_err(&e);
                return Err(e);
            }
        };
        let mut commit_entered = false;
        let append_res: Result<(u64, u64, u64, u64), StorageError> = match timeout(
            PG_COMMIT_TIMEOUT,
            async {
                let tx = client.transaction().await.map_err(pg_err)?;
                // Enforce synchronous durability per write transaction even if server config changed at runtime.
                tx.batch_execute("SET LOCAL synchronous_commit = on;")
                    .await
                    .map_err(pg_err)?;
                let rows = tx
                    .query(
                        "SELECT key, val FROM meta
                         WHERE key IN ('global_sequence', 'clock_hwm', 'stored_bytes')
                         ORDER BY key FOR UPDATE",
                        &[],
                    )
                    .await
                    .map_err(pg_err)?;

                let mut seq_raw: Option<i64> = None;
                let mut hwm_raw: Option<i64> = None;
                let mut stored_i64: Option<i64> = None;
                for row in rows {
                    let k: &str = row.get(0);
                    let v: i64 = row.get(1);
                    match k {
                        "global_sequence" => seq_raw = Some(v),
                        "clock_hwm" => hwm_raw = Some(v),
                        "stored_bytes" => stored_i64 = Some(v),
                        _ => {}
                    }
                }
                let seq_raw = seq_raw.ok_or_else(|| {
                    StorageError::CorruptedMetadata(
                        "PostgreSQL 'meta' table missing 'global_sequence' row".into(),
                    )
                })?;
                let hwm_raw = hwm_raw.ok_or_else(|| {
                    StorageError::CorruptedMetadata(
                        "PostgreSQL 'meta' table missing 'clock_hwm' row".into(),
                    )
                })?;
                let stored_i64 = stored_i64.ok_or_else(|| {
                    StorageError::CorruptedMetadata(
                        "PostgreSQL 'meta' table missing 'stored_bytes' row".into(),
                    )
                })?;

                let db_hwm = decode_u64_sortable(hwm_raw);
                let wall = current_unix_secs();
                let eff_now = self.validate_clock_values(wall, db_hwm)?;
                let expires_at = eff_now.checked_add(ttl).ok_or(StorageError::TtlOverflow)?;

                let next_stored = (stored_i64.max(0) as u64).saturating_add(record_cost);
                if next_stored > write_cap {
                    return Err(StorageError::CapacityExceeded);
                }

                let next_seq = decode_u64_sortable(seq_raw)
                    .checked_add(1)
                    .ok_or(StorageError::SequenceExhausted)?;

                let next_seq_enc = encode_u64_sortable(next_seq);
                let expires_enc = encode_u64_sortable(expires_at);
                let loc_slice: &[u8] = locator.as_slice();

                tx.execute(
                    "INSERT INTO records (locator, sequence, expires_at, payload) VALUES ($1, $2, $3, $4)",
                    &[&loc_slice, &next_seq_enc, &expires_enc, &payload],
                )
                .await
                .map_err(pg_err)?;

                let next_stored_i64 = next_stored as i64;
                if eff_now > db_hwm {
                    let eff_enc = encode_u64_sortable(eff_now);
                    tx.execute(
                        "UPDATE meta
                         SET val = CASE key
                             WHEN 'global_sequence' THEN $1
                             WHEN 'stored_bytes' THEN $2
                             WHEN 'clock_hwm' THEN $3
                             ELSE val
                         END
                         WHERE key IN ('global_sequence', 'stored_bytes', 'clock_hwm')",
                        &[&next_seq_enc, &next_stored_i64, &eff_enc],
                    )
                    .await
                    .map_err(pg_err)?;
                } else {
                    tx.execute(
                        "UPDATE meta
                         SET val = CASE key
                             WHEN 'global_sequence' THEN $1
                             WHEN 'stored_bytes' THEN $2
                             ELSE val
                         END
                         WHERE key IN ('global_sequence', 'stored_bytes')",
                        &[&next_seq_enc, &next_stored_i64],
                    )
                    .await
                    .map_err(pg_err)?;
                }

                tx.execute(
                    "INSERT INTO meta (key, val) VALUES ('max_record_len_seen', $1)
                     ON CONFLICT (key) DO UPDATE SET val = GREATEST(meta.val, EXCLUDED.val)",
                    &[&(payload.len() as i64)],
                )
                .await
                .map_err(pg_err)?;

                // Distinguish definite SQL rollback (SQLSTATE present) vs uncertain transport/close
                // or timeout during COMMIT (server may have committed before confirmation reached Relay!).
                commit_entered = true;
                if let Err(e) = tx.commit().await {
                    if e.code().is_none() || e.is_closed() {
                        return Err(StorageError::CommitUncertain(e.to_string()));
                    }
                    return Err(pg_err(e));
                }

                Ok((next_seq, expires_at, eff_now, next_stored))
            },
        )
        .await
        {
            Ok(r) => r,
            Err(_) => {
                // End-to-end client-side deadline fired: drop the stalled socket immediately!
                slot.invalidate();
                if commit_entered {
                    Err(StorageError::CommitUncertain(
                        "PostgreSQL COMMIT timed out".into(),
                    ))
                } else {
                    Err(StorageError::Postgres(
                        "PostgreSQL APPEND transaction timed out before COMMIT".into(),
                    ))
                }
            }
        };

        if matches!(append_res, Err(StorageError::CommitUncertain(_))) {
            slot.invalidate();
        } else if append_res.is_err() {
            slot.invalidate_if_closed();
        }
        let (next_seq, expires_at, eff_now, next_stored) = append_res?;
        self.publish_persisted_hwm(eff_now);
        self.cached_disk_bytes
            .fetch_max(next_stored, Ordering::Release);
        Ok((next_seq, expires_at))
    }

    pub async fn read_cancellable(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        max_scan: usize,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<ReadResultResp, StorageError> {
        let start_epoch = self.ensure_read_ownership()?;
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        let deadline = tokio::time::Instant::now() + PG_READ_QUERY_TIMEOUT;
        let mut own_rx = self.subscribe_ownership_healthy();
        let mut slot = tokio::select! {
            biased;
            _ = async {
                match cancel {
                    Some(c) => c.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                return Err(StorageError::Cancelled);
            }
            _ = wait_ownership_unhealthy(&mut own_rx, start_epoch) => {
                return Err(self.ensure_read_ownership().err().unwrap_or(StorageError::Cancelled));
            }
            res = tokio::time::timeout_at(deadline, lock_pg_pool_idle_first(&self.read_pool, &self.read_rr)) => {
                res.map_err(|_| StorageError::Cancelled)?
            }
        };
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        if self.ensure_read_ownership()? != start_epoch {
            return Err(StorageError::Cancelled);
        }
        let client = tokio::select! {
            biased;
            _ = async {
                match cancel {
                    Some(c) => c.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                slot.invalidate();
                return Err(StorageError::Cancelled);
            }
            _ = wait_ownership_unhealthy(&mut own_rx, start_epoch) => {
                slot.invalidate();
                return Err(self.ensure_read_ownership().err().unwrap_or(StorageError::Cancelled));
            }
            res = tokio::time::timeout_at(deadline, slot.get_or_reconnect(&self.spec)) => {
                match res {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        slot.invalidate();
                        return Err(StorageError::Cancelled);
                    }
                }
            }
        };
        if let Some(c) = cancel {
            c.register_pg(client.cancel_token(), self.spec.tls_connector.clone());
        }
        struct PgClear<'a>(Option<&'a QueryCancelHandle>);
        impl Drop for PgClear<'_> {
            fn drop(&mut self) {
                if let Some(c) = self.0 {
                    c.clear_pg();
                }
            }
        }
        let _clear = PgClear(cancel);

        let mut must_invalidate = false;
        let query_fut = async {
            let tx = client
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .await
                .map_err(pg_err)?;

            let db_hwm = decode_u64_sortable(
                tx.query_one("SELECT val FROM meta WHERE key = 'clock_hwm'", &[])
                    .await
                    .map_err(pg_err)?
                    .get::<_, i64>(0),
            );
            // Validate wall clock for anomaly detection, while judging expiration strictly against
            // already-durable `db_hwm` (matching SQLite's zero-resurrection invariant!).
            let _eff_now = self.validate_clock_values(current_unix_secs(), db_hwm)?;

            let loc_slice: &[u8] = locator.as_slice();
            // Stream metadata in bounded index chunks for BOTH `budget == 1` probes AND normal
            // `READ` queries, stopping the instant `ReadScanAccumulator` fills budget or hits `NEED_BUDGET`!
            let chunk_rows = if budget == 1 {
                PG_PROBE_CHUNK_ROWS
            } else {
                PG_READ_CHUNK_ROWS
            };
            let mut acc = ReadScanAccumulator::new(cursor, budget, max_scan, db_hwm);
            let mut chunk_cursor = cursor;
            let mut first_chunk = true;
            loop {
                let remaining = (max_scan + 1).saturating_sub(acc.scanned()).min(chunk_rows) as i64;
                if remaining <= 0 {
                    break;
                }
                let cur_enc = encode_u64_sortable(chunk_cursor);
                let batch = match (direction, first_chunk && chunk_cursor == 0) {
                    (DIR_FORWARD, true) => {
                        tx.query(
                            "SELECT sequence, expires_at, octet_length(payload)::BIGINT FROM records
                             WHERE locator = $1 ORDER BY sequence ASC LIMIT $2",
                            &[&loc_slice, &remaining],
                        )
                        .await
                        .map_err(pg_err)?
                    }
                    (DIR_FORWARD, false) => {
                        tx.query(
                            "SELECT sequence, expires_at, octet_length(payload)::BIGINT FROM records
                             WHERE locator = $1 AND sequence > $2 ORDER BY sequence ASC LIMIT $3",
                            &[&loc_slice, &cur_enc, &remaining],
                        )
                        .await
                        .map_err(pg_err)?
                    }
                    (DIR_BACKWARD, true) => {
                        tx.query(
                            "SELECT sequence, expires_at, octet_length(payload)::BIGINT FROM records
                             WHERE locator = $1 ORDER BY sequence DESC LIMIT $2",
                            &[&loc_slice, &remaining],
                        )
                        .await
                        .map_err(pg_err)?
                    }
                    (DIR_BACKWARD, false) => {
                        tx.query(
                            "SELECT sequence, expires_at, octet_length(payload)::BIGINT FROM records
                             WHERE locator = $1 AND sequence < $2 ORDER BY sequence DESC LIMIT $3",
                            &[&loc_slice, &cur_enc, &remaining],
                        )
                        .await
                        .map_err(pg_err)?
                    }
                    _ => unreachable!("direction validated before storage read"),
                };
                first_chunk = false;
                let batch_len = batch.len();
                let mut keep_going = true;
                for row in batch {
                    let seq = decode_u64_sortable(row.get::<_, i64>(0));
                    let expires_at = decode_u64_sortable(row.get::<_, i64>(1));
                    let payload_len = row.get::<_, i64>(2).max(0) as usize;
                    chunk_cursor = seq;
                    if !acc.push(MetaRow {
                        sequence: seq,
                        expires_at,
                        payload_len,
                    }) {
                        keep_going = false;
                        break;
                    }
                }
                if !keep_going || (batch_len as i64) < remaining {
                    break;
                }
            }

            let resp = match acc.finish() {
                ReadScanDecision::NeedBudget {
                    next_cursor,
                    required_bytes,
                    blocked_sequence,
                } => ReadResultResp {
                    status: READ_STATUS_NEED_BUDGET,
                    next_cursor,
                    required_bytes,
                    blocked_sequence: Some(blocked_sequence),
                    records: Vec::new(),
                },
                ReadScanDecision::Selected {
                    selected,
                    next_cursor,
                    has_more,
                } => {
                    let mut records = Vec::with_capacity(selected.len());
                    if !selected.is_empty() {
                        let encoded_seqs: Vec<i64> = selected
                            .iter()
                            .map(|&(s, _)| encode_u64_sortable(s))
                            .collect();
                        let payload_rows = tx
                            .query(
                                "SELECT sequence, payload FROM records
                                 WHERE locator = $1 AND sequence = ANY($2)",
                                &[&loc_slice, &encoded_seqs],
                            )
                            .await
                            .map_err(pg_err)?;
                        let mut by_seq: HashMap<u64, Vec<u8>> =
                            HashMap::with_capacity(payload_rows.len());
                        for prow in payload_rows {
                            by_seq.insert(decode_u64_sortable(prow.get::<_, i64>(0)), prow.get(1));
                        }
                        for (seq, expires_at) in selected {
                            if let Some(payload) = by_seq.remove(&seq) {
                                records.push(WireRecord::new(seq, expires_at, payload));
                            }
                        }
                    }
                    let status = if has_more && next_cursor != cursor {
                        READ_STATUS_MORE
                    } else {
                        READ_STATUS_BOUNDARY
                    };
                    ReadResultResp {
                        status,
                        next_cursor,
                        required_bytes: 0,
                        blocked_sequence: None,
                        records,
                    }
                }
            };

            tx.commit().await.map_err(pg_err)?;
            Ok(resp)
        };

        let read_res = tokio::select! {
            biased;
            _ = async {
                match cancel {
                    Some(c) => c.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                // Direct cancellation during active query execution: immediately abort and
                // discard the connection even if out-of-band PG CancelToken delivery fails!
                must_invalidate = true;
                Err(StorageError::Cancelled)
            }
            _ = wait_ownership_unhealthy(&mut own_rx, start_epoch) => {
                must_invalidate = true;
                if let Some(c) = cancel {
                    c.cancel();
                }
                Err(self.ensure_read_ownership().err().unwrap_or(StorageError::Cancelled))
            }
            res = tokio::time::timeout_at(deadline, query_fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => {
                        must_invalidate = true;
                        if let Some(c) = cancel {
                            c.cancel();
                        }
                        Err(StorageError::Cancelled)
                    }
                }
            }
        };

        // Explicitly clear the registered PG CancelToken WHILE still holding `slot`, BEFORE
        // checking `is_cancelled()`. Any concurrent `cancel()` either already fired (so
        // `is_cancelled()` is guaranteed `true` and we invalidate the slot) or will see `None`
        // and never send a late cancel packet to a reused connection!
        drop(_clear);
        if must_invalidate
            || cancel.is_some_and(QueryCancelHandle::is_cancelled)
            || matches!(read_res, Err(StorageError::Cancelled))
        {
            slot.invalidate();
        } else if read_res.is_err() {
            slot.invalidate_if_closed();
        }
        let resp = read_res?;
        if self.ensure_read_ownership()? != start_epoch {
            return Err(StorageError::Cancelled);
        }
        Ok(resp)
    }

    pub async fn check_wait_initial_cancellable(
        &self,
        locator: &[u8; 32],
        cursor: u64,
        max_scan: usize,
        cancel: Option<&QueryCancelHandle>,
    ) -> Result<Option<u64>, StorageError> {
        let start_epoch = self.ensure_read_ownership()?;
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        let deadline = tokio::time::Instant::now() + PG_WAIT_INIT_TIMEOUT;
        let mut own_rx = self.subscribe_ownership_healthy();
        let mut slot = tokio::select! {
            biased;
            _ = async {
                match cancel {
                    Some(c) => c.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                return Err(StorageError::Cancelled);
            }
            _ = wait_ownership_unhealthy(&mut own_rx, start_epoch) => {
                return Err(self.ensure_read_ownership().err().unwrap_or(StorageError::Cancelled));
            }
            res = tokio::time::timeout_at(deadline, lock_pg_pool_idle_first(&self.wait_pool, &self.wait_rr)) => {
                res.map_err(|_| StorageError::Cancelled)?
            }
        };
        if cancel.is_some_and(QueryCancelHandle::is_cancelled) {
            return Err(StorageError::Cancelled);
        }
        if self.ensure_read_ownership()? != start_epoch {
            return Err(StorageError::Cancelled);
        }
        let client = tokio::select! {
            biased;
            _ = async {
                match cancel {
                    Some(c) => c.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                slot.invalidate();
                return Err(StorageError::Cancelled);
            }
            _ = wait_ownership_unhealthy(&mut own_rx, start_epoch) => {
                slot.invalidate();
                return Err(self.ensure_read_ownership().err().unwrap_or(StorageError::Cancelled));
            }
            res = tokio::time::timeout_at(deadline, slot.get_or_reconnect(&self.spec)) => {
                match res {
                    Ok(Ok(c)) => c,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        slot.invalidate();
                        return Err(StorageError::Cancelled);
                    }
                }
            }
        };
        if let Some(c) = cancel {
            c.register_pg(client.cancel_token(), self.spec.tls_connector.clone());
        }
        struct PgClear<'a>(Option<&'a QueryCancelHandle>);
        impl Drop for PgClear<'_> {
            fn drop(&mut self) {
                if let Some(c) = self.0 {
                    c.clear_pg();
                }
            }
        }
        let _clear = PgClear(cancel);

        let mut must_invalidate = false;
        let wait_fut = async {
            let tx = client
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .await
                .map_err(pg_err)?;

            let db_hwm = decode_u64_sortable(
                tx.query_one("SELECT val FROM meta WHERE key = 'clock_hwm'", &[])
                    .await
                    .map_err(pg_err)?
                    .get::<_, i64>(0),
            );
            let _eff_now = self.validate_clock_values(current_unix_secs(), db_hwm)?;

            let loc_slice: &[u8] = locator.as_slice();
            let cursor_enc = encode_u64_sortable(cursor);
            let limit = max_scan as i64;
            let rows = tx
                .query(
                    "SELECT sequence, expires_at FROM records
                     WHERE locator = $1 AND sequence > $2
                     ORDER BY sequence DESC LIMIT $3",
                    &[&loc_slice, &cursor_enc, &limit],
                )
                .await
                .map_err(pg_err)?;

            let candidates: Vec<(u64, u64)> = rows
                .into_iter()
                .map(|r| {
                    (
                        decode_u64_sortable(r.get::<_, i64>(0)),
                        decode_u64_sortable(r.get::<_, i64>(1)),
                    )
                })
                .collect();
            tx.commit().await.map_err(pg_err)?;
            Ok(evaluate_wait_metadata(max_scan, db_hwm, &candidates))
        };

        let wait_res = tokio::select! {
            biased;
            _ = async {
                match cancel {
                    Some(c) => c.notified().await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                must_invalidate = true;
                Err(StorageError::Cancelled)
            }
            _ = wait_ownership_unhealthy(&mut own_rx, start_epoch) => {
                must_invalidate = true;
                if let Some(c) = cancel {
                    c.cancel();
                }
                Err(self.ensure_read_ownership().err().unwrap_or(StorageError::Cancelled))
            }
            res = tokio::time::timeout_at(deadline, wait_fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => {
                        must_invalidate = true;
                        if let Some(c) = cancel {
                            c.cancel();
                        }
                        Err(StorageError::Cancelled)
                    }
                }
            }
        };

        // Clear PG CancelToken before checking `is_cancelled()` while still holding `slot`!
        drop(_clear);
        if must_invalidate
            || cancel.is_some_and(QueryCancelHandle::is_cancelled)
            || matches!(wait_res, Err(StorageError::Cancelled))
        {
            slot.invalidate();
        } else if wait_res.is_err() {
            slot.invalidate_if_closed();
        }
        let out = wait_res?;
        if self.ensure_read_ownership()? != start_epoch {
            return Err(StorageError::Cancelled);
        }
        Ok(out)
    }

    pub async fn advance_hwm_to_wall(&self) -> Result<u64, StorageError> {
        self.ensure_ownership()?;
        let wall = current_unix_secs();
        let mut slot = timeout(PG_WRITE_LOCK_TIMEOUT, self.write_conn.lock())
            .await
            .map_err(|_| {
                StorageError::Postgres(
                    "timed out waiting for PostgreSQL write lock (advance_hwm)".into(),
                )
            })?;
        // Always verify writer session (and its advisory lock!) on every 1s tick, even when
        // wall <= cur, so a dropped writer session detects ownership loss promptly!
        let client = match slot.get_or_reconnect(&self.spec).await {
            Ok(c) => c,
            Err(e) => {
                self.note_writer_err(&e);
                return Err(e);
            }
        };
        let cur = self.persisted_hwm.load(Ordering::Acquire);
        if wall <= cur {
            let _ = self.validate_clock_values(wall, cur)?;
            return Ok(cur);
        }
        let res: Result<u64, StorageError> = match timeout(PG_MAINT_TIMEOUT, async {
            let tx = client.transaction().await.map_err(pg_err)?;
            // Enforce synchronous durability for clock_hwm updates too so observed expirations can
            // never resurrect after a crash + clock rollback even if server defaults changed!
            tx.batch_execute("SET LOCAL synchronous_commit = on;")
                .await
                .map_err(pg_err)?;
            let db_hwm = decode_u64_sortable(
                tx.query_one(
                    "SELECT val FROM meta WHERE key = 'clock_hwm' FOR UPDATE",
                    &[],
                )
                .await
                .map_err(pg_err)?
                .get::<_, i64>(0),
            );
            let eff = self.validate_clock_values(wall, db_hwm)?;
            if eff > db_hwm {
                let eff_enc = encode_u64_sortable(eff);
                tx.execute(
                    "UPDATE meta SET val = $1 WHERE key = 'clock_hwm'",
                    &[&eff_enc],
                )
                .await
                .map_err(pg_err)?;
            }
            tx.commit().await.map_err(pg_err)?;
            Ok(eff)
        })
        .await
        {
            Ok(r) => r,
            Err(_) => {
                slot.invalidate();
                Err(StorageError::Postgres(
                    "PostgreSQL advance_hwm_to_wall timed out".into(),
                ))
            }
        };
        if res.is_err() {
            slot.invalidate_if_closed();
        }
        let eff = res?;
        self.publish_persisted_hwm(eff);
        Ok(eff)
    }

    pub async fn reclaim_adaptive(
        &self,
        batch_size: usize,
        max_batches: usize,
    ) -> Result<usize, StorageError> {
        self.ensure_ownership()?;
        let mut total = 0usize;
        for _ in 0..max_batches {
            let mut slot = timeout(PG_WRITE_LOCK_TIMEOUT, self.write_conn.lock())
                .await
                .map_err(|_| {
                    StorageError::Postgres(
                        "timed out waiting for PostgreSQL write lock (reclaim)".into(),
                    )
                })?;
            let client = match slot.get_or_reconnect(&self.spec).await {
                Ok(c) => c,
                Err(e) => {
                    self.note_writer_err(&e);
                    return Err(e);
                }
            };
            let batch_res: Result<(usize, u64, i64), StorageError> = match timeout(
                PG_MAINT_TIMEOUT,
                async {
                    let tx = client.transaction().await.map_err(pg_err)?;
                    tx.batch_execute("SET LOCAL synchronous_commit = on;")
                        .await
                        .map_err(pg_err)?;
                    let db_hwm = decode_u64_sortable(
                        tx.query_one(
                            "SELECT val FROM meta WHERE key = 'clock_hwm' FOR UPDATE",
                            &[],
                        )
                        .await
                        .map_err(pg_err)?
                        .get::<_, i64>(0),
                    );
                    let eff_now = self.validate_clock_values(current_unix_secs(), db_hwm)?;
                    let eff_enc = encode_u64_sortable(eff_now);
                    let limit = batch_size as i64;

                    let deleted_rows = tx
                        .query(
                            "DELETE FROM records
                             WHERE ctid IN (
                                 SELECT ctid FROM records
                                 WHERE expires_at <= $1
                                 ORDER BY expires_at ASC
                                 LIMIT $2
                             )
                             RETURNING octet_length(payload)::BIGINT",
                            &[&eff_enc, &limit],
                        )
                        .await
                        .map_err(pg_err)?;

                    let count = deleted_rows.len();
                    let reclaimed: i64 = deleted_rows
                        .iter()
                        .map(|r| r.get::<_, i64>(0).max(0) + 96)
                        .sum();

                    if eff_now > db_hwm {
                        tx.execute(
                            "UPDATE meta SET val = $1 WHERE key = 'clock_hwm'",
                            &[&eff_enc],
                        )
                        .await
                        .map_err(pg_err)?;
                    }

                    let new_stored: i64 = if reclaimed > 0 {
                        tx.query_one(
                            "UPDATE meta SET val = GREATEST(0, val - $1) WHERE key = 'stored_bytes' RETURNING val",
                            &[&reclaimed],
                        )
                        .await
                        .map_err(pg_err)?
                        .get(0)
                    } else {
                        tx.query_one("SELECT val FROM meta WHERE key = 'stored_bytes'", &[])
                            .await
                            .map_err(pg_err)?
                            .get(0)
                    };

                    tx.commit().await.map_err(pg_err)?;
                    Ok((count, eff_now, new_stored))
                },
            )
            .await
            {
                Ok(r) => r,
                Err(_) => {
                    slot.invalidate();
                    Err(StorageError::Postgres(
                        "PostgreSQL reclaim_adaptive batch timed out".into(),
                    ))
                }
            };
            if batch_res.is_err() {
                slot.invalidate_if_closed();
            }
            let (count, eff_now, new_stored) = batch_res?;
            self.publish_persisted_hwm(eff_now);
            self.cached_disk_bytes
                .fetch_max(new_stored.max(0) as u64, Ordering::Release);

            total += count;
            if count < batch_size {
                break;
            }
        }
        // Release `write_conn` BEFORE sampling physical DB + WAL footprint on a read connection!
        if total > 0
            || self
                .gc_size_sample_tick
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(10)
        {
            self.sample_disk_footprint().await;
        }
        Ok(total)
    }
}

/// Unified Relay V1 storage abstraction supporting both zero-config embedded SQLite (default)
/// and optional high-concurrency PostgreSQL (`PLICA_RELAY_POSTGRES_URL` / `--postgres-url`, experimental).
#[derive(Clone)]
pub enum RelayStore {
    Sqlite(Arc<RelayStorage>),
    Postgres(Arc<PgStorage>),
}

impl From<Arc<RelayStorage>> for RelayStore {
    fn from(s: Arc<RelayStorage>) -> Self {
        Self::Sqlite(s)
    }
}

impl From<Arc<PgStorage>> for RelayStore {
    fn from(p: Arc<PgStorage>) -> Self {
        Self::Postgres(p)
    }
}

impl RelayStore {
    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        }
    }

    pub fn is_in_memory(&self) -> bool {
        match self {
            Self::Sqlite(s) => s.is_in_memory(),
            Self::Postgres(_) => false,
        }
    }

    pub fn cached_disk_bytes(&self) -> u64 {
        match self {
            Self::Sqlite(s) => s.cached_disk_bytes(),
            Self::Postgres(p) => p.cached_disk_bytes(),
        }
    }

    pub fn effective_write_cap(&self) -> u64 {
        match self {
            Self::Sqlite(s) => s.effective_write_cap(),
            Self::Postgres(p) => p.effective_write_cap(),
        }
    }

    pub fn max_storage_bytes(&self) -> u64 {
        match self {
            Self::Sqlite(s) => s.max_storage_bytes(),
            Self::Postgres(p) => p.max_storage_bytes(),
        }
    }

    pub fn last_lock_wait_us(&self) -> u64 {
        match self {
            Self::Sqlite(s) => s.last_lock_wait_us(),
            Self::Postgres(p) => p.last_lock_wait_us(),
        }
    }

    pub fn consume_recent_lock_wait_us(&self) -> u64 {
        match self {
            Self::Sqlite(s) => s.consume_recent_lock_wait_us(),
            Self::Postgres(p) => p.consume_recent_lock_wait_us(),
        }
    }

    pub fn is_ownership_lost(&self) -> bool {
        match self {
            Self::Sqlite(_) => false,
            Self::Postgres(p) => p.is_ownership_lost(),
        }
    }

    pub fn is_ownership_healthy(&self) -> bool {
        match self {
            Self::Sqlite(_) => true,
            Self::Postgres(p) => p.is_ownership_healthy(),
        }
    }

    pub fn shared_waiters(&self, max_waiters: usize) -> Arc<crate::waiters::WaiterRegistry> {
        match self {
            Self::Sqlite(s) => s.shared_waiters(max_waiters),
            Self::Postgres(p) => p.shared_waiters(max_waiters),
        }
    }

    pub fn subscribe_ownership_healthy(&self) -> Option<watch::Receiver<(bool, u64)>> {
        match self {
            Self::Sqlite(_) => None,
            Self::Postgres(p) => Some(p.subscribe_ownership_healthy()),
        }
    }

    pub fn subscribe_ownership_lost(&self) -> Option<watch::Receiver<bool>> {
        match self {
            Self::Sqlite(_) => None,
            Self::Postgres(p) => Some(p.subscribe_ownership_lost()),
        }
    }

    pub fn estimated_physical_growth(&self, payload_len: usize) -> u64 {
        match self {
            Self::Sqlite(_) => RelayStorage::estimated_physical_growth(payload_len),
            Self::Postgres(_) => PgStorage::estimated_physical_growth(payload_len),
        }
    }

    pub fn has_filesystem_headroom(&self, additional_bytes: u64) -> bool {
        match self {
            Self::Sqlite(s) => s.has_filesystem_headroom(additional_bytes),
            Self::Postgres(p) => p.has_capacity_headroom(additional_bytes),
        }
    }

    /// Refresh cached host filesystem available bytes off the async hot path (1s maintenance task).
    pub async fn refresh_fs_avail_bytes(&self) {
        if let Self::Sqlite(s) = self {
            let s = Arc::clone(s);
            let _ = tokio::task::spawn_blocking(move || s.refresh_fs_avail_bytes()).await;
        }
    }

    pub async fn max_stored_record_len(&self) -> Result<u32, StorageError> {
        self.max_stored_record_len_for_cap(0).await
    }

    pub async fn max_stored_record_len_for_cap(
        &self,
        configured_cap: u32,
    ) -> Result<u32, StorageError> {
        match self {
            Self::Sqlite(s) => {
                let s = Arc::clone(s);
                tokio::task::spawn_blocking(move || s.max_stored_record_len_for_cap(configured_cap))
                    .await
                    .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
            }
            Self::Postgres(p) => p.max_stored_record_len_for_cap(configured_cap).await,
        }
    }

    pub async fn append(
        &self,
        locator: [u8; 32],
        payload: Vec<u8>,
        ttl: u64,
    ) -> Result<(u64, u64), StorageError> {
        match self {
            Self::Sqlite(s) => {
                let s = Arc::clone(s);
                tokio::task::spawn_blocking(move || s.append(&locator, &payload, ttl))
                    .await
                    .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
            }
            Self::Postgres(p) => p.append(&locator, &payload, ttl).await,
        }
    }

    pub async fn read_cancellable(
        &self,
        locator: [u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        max_scan: usize,
        cancel: Option<Arc<QueryCancelHandle>>,
    ) -> Result<ReadResultResp, StorageError> {
        match self {
            Self::Sqlite(s) => {
                // Check out an idle SQLite reader slot asynchronously BEFORE entering
                // `spawn_blocking` so waiting is cancellable and never pins blocking threads!
                let slot = s.acquire_read_slot(cancel.as_deref()).await?;
                let s = Arc::clone(s);
                tokio::task::spawn_blocking(move || {
                    s.read_on_slot(
                        slot.as_ref(),
                        &locator,
                        cursor,
                        direction,
                        budget,
                        max_scan,
                        cancel.as_deref(),
                    )
                })
                .await
                .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
            }
            Self::Postgres(p) => {
                p.read_cancellable(
                    &locator,
                    cursor,
                    direction,
                    budget,
                    max_scan,
                    cancel.as_deref(),
                )
                .await
            }
        }
    }

    pub async fn check_wait_initial_cancellable(
        &self,
        locator: [u8; 32],
        cursor: u64,
        max_scan: usize,
        cancel: Option<Arc<QueryCancelHandle>>,
    ) -> Result<Option<u64>, StorageError> {
        match self {
            Self::Sqlite(s) => {
                // Check out an idle SQLite wait slot asynchronously BEFORE entering
                // `spawn_blocking` so waiting is cancellable and never pins blocking threads!
                let slot = s.acquire_wait_slot(cancel.as_deref()).await?;
                let s = Arc::clone(s);
                tokio::task::spawn_blocking(move || {
                    s.check_wait_initial_on_slot(
                        slot.as_ref(),
                        &locator,
                        cursor,
                        max_scan,
                        cancel.as_deref(),
                    )
                })
                .await
                .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
            }
            Self::Postgres(p) => {
                p.check_wait_initial_cancellable(&locator, cursor, max_scan, cancel.as_deref())
                    .await
            }
        }
    }

    pub async fn advance_hwm_to_wall(&self) -> Result<u64, StorageError> {
        match self {
            Self::Sqlite(s) => {
                let s = Arc::clone(s);
                tokio::task::spawn_blocking(move || s.advance_hwm_to_wall())
                    .await
                    .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
            }
            Self::Postgres(p) => p.advance_hwm_to_wall().await,
        }
    }

    pub async fn reclaim_adaptive(
        &self,
        batch_size: usize,
        max_batches: usize,
    ) -> Result<usize, StorageError> {
        match self {
            Self::Sqlite(s) => {
                let s = Arc::clone(s);
                tokio::task::spawn_blocking(move || s.reclaim_adaptive(batch_size, max_batches))
                    .await
                    .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
            }
            Self::Postgres(p) => p.reclaim_adaptive(batch_size, max_batches).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_tls_policy_and_inline_password_detection() {
        assert!(pg_url_has_inline_password(
            "postgres://relay:secret@db.example.com:5432/relay"
        ));
        assert!(!pg_url_has_inline_password(
            "postgres://relay@db.example.com:5432/relay"
        ));
        assert!(pg_url_has_inline_password("host=127.0.0.1 password=xyz"));

        assert!(pg_url_has_inline_password(
            "postgres://relay@localhost/db?password=example"
        ));
        assert!(
            PgConnectSpec::from_url(
                "postgres://relay@db.example.com/relay?sslmode=disable",
                true
            )
            .is_err()
        );
        assert!(
            PgConnectSpec::from_url("postgres://relay@localhost/relay?sslmode=require", true)
                .unwrap()
                .use_tls
        );
        // Remote connections always require authenticated TLS.
        assert!(
            PgConnectSpec::from_url(
                "postgres://relay@db.example.com:5432/relay?sslmode=disable",
                false
            )
            .is_err()
        );
        // Remote host defaults to strict SslMode::Require (never silent Prefer downgrade!)
        let remote_tls =
            PgConnectSpec::from_url("postgres://relay@db.example.com:5432/relay", false).unwrap();
        assert!(remote_tls.use_tls);
        assert!(matches!(
            remote_tls.config.get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        ));
        // Remote hostaddr with localhost hostname MUST NOT bypass TLS check!
        assert!(
            PgConnectSpec::from_url(
                "postgres://relay@localhost:5432/relay?hostaddr=203.0.113.10&sslmode=disable",
                false
            )
            .is_err()
        );
        // Loopback allows explicit sslmode=disable
        let local_plain = PgConnectSpec::from_url(
            "postgres://relay@127.0.0.1:5432/relay?sslmode=disable",
            false,
        )
        .unwrap();
        assert!(!local_plain.use_tls);
    }

    #[test]
    fn round18_ownership_tracker_prevents_startup_health_race_and_stale_driver_clobber() {
        let tracker = OwnershipTracker::new();
        assert!(!tracker.current().0);

        // 1. Startup race: writer driver exits BEFORE `publish_healthy(sid1)` (e.g. during slow read pool init)
        let sid1 = tracker.begin_session();
        tracker.on_driver_exit(sid1);
        assert!(
            tracker.publish_healthy(sid1).is_err(),
            "publish_healthy MUST fail if writer driver already exited during startup!"
        );
        assert!(!tracker.current().0);

        // 2. Reconnect starts `sid2`, publishes healthy; delayed exit from stale `sid1` MUST NOT clobber `sid2`!
        let sid2 = tracker.begin_session();
        let ep2 = tracker.publish_healthy(sid2).unwrap();
        assert_eq!(tracker.current(), (true, ep2));

        tracker.on_driver_exit(sid1); // stale!
        assert_eq!(
            tracker.current(),
            (true, ep2),
            "stale driver exit from old session MUST NOT overwrite active session health"
        );

        // 3. Active session exit marks unhealthy and bumps epoch
        tracker.on_driver_exit(sid2);
        let (healthy, ep3) = tracker.current();
        assert!(!healthy);
        assert!(ep3 > ep2);
    }
}
