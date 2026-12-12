use crate::load_control::{LoadControlConfig, LoadController};
use crate::pg_storage::RelayStore;
use crate::storage::{QueryCancelHandle, RelayStorage, StorageError};
use crate::transport::{
    RelayServerTlsConfig, configure_tcp_keepalive, export_connection_context, verify_alpn,
};
use crate::waiters::WaiterRegistry;
use crate::wire::{
    ClientRequest, DIR_BACKWARD, DIR_FORWARD, ERR_BUSY, ERR_INTERNAL, ERR_INVALID, ERR_LIMIT,
    OP_APPEND, OP_READ, OP_WAIT, RECORD_HEADER_BYTES, ServerLimits, ServerResponse,
    WAIT_STATUS_TIMEOUT, WAIT_STATUS_WAKE, WireError, read_client_request, write_server_response,
};
use plica_pow::{HashWx, PowError, compute_challenge, verify_pow};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::time::{interval, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub max_record_len: u32,
    pub max_read_budget: u32,
    pub max_wait_duration: u32,
    pub max_ttl: u64,
    pub max_scan_rows: usize,
    pub max_connections: usize,
    /// Per-source-IP concurrent connection cap for fair public Relay admission.
    pub max_conns_per_ip: usize,
    pub max_handshakes: usize,
    pub max_append_concurrency: usize,
    pub max_read_concurrency: usize,
    /// Dedicated concurrency bound for `WAIT` initial storage checks (isolated from `READ`).
    pub max_wait_init_concurrency: usize,
    /// Strictly less than `max_connections` so long-lived `WAIT` connections cannot starve `APPEND`/`READ`/`PARAMS`.
    pub max_waiters: usize,
    pub max_verify_concurrency: usize,
    /// Global pre-verification PoW admission cap per second (charged BEFORE acquiring `verify_sem`).
    pub max_pow_verify_per_sec_global: u64,
    /// Per-IP pre-verification PoW admission cap per 10s fixed window (charged BEFORE `verify_sem`).
    pub max_pow_verify_per_ip_10s: u32,
    /// Maximum failed PoW verifications allowed per IP per 10-second rolling window before closing.
    pub max_failed_pow_per_ip_10s: u32,
    pub max_upload_reservations: u64,
    /// Global cap on total in-flight `READ` response bytes held across slow clients (default 32 MiB).
    pub max_inflight_response_bytes: u64,
    pub max_params_per_sec_per_conn: u32,
    pub max_params_per_sec_global: u64,
    /// Unified per-connection request rate cap across ALL opcodes (including `W = 1`, `INVALID`, `LIMIT`).
    pub max_requests_per_sec_per_conn: u32,
    /// Unified global request rate cap across ALL opcodes before operation dispatch.
    pub max_requests_per_sec_global: u64,
    /// Shorter idle deadline before a newly established connection sends its first request.
    pub first_request_timeout: Duration,
    pub header_read_timeout: Duration,
    pub response_write_timeout: Duration,
    pub upload_idle_timeout: Duration,
    pub upload_base_timeout: Duration,
    pub min_upload_bytes_per_sec: u64,
    pub load_control: LoadControlConfig,
    /// Explicitly allow starting the Relay over a non-durable in-memory SQLite database
    /// (for automated testing / ephemeral experiments ONLY; violates RELAY.md §7.3 crash durability).
    pub allow_non_durable_memory_storage: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_record_len: 1024 * 1024, // 1 MiB (fits single-chunk <=1 MiB drops & all Plica envelopes)
            max_read_budget: 4 * 1024 * 1024, // 4 MiB (>= max_record_len + 20)
            max_wait_duration: 3600,
            max_ttl: 90 * 86_400,
            max_scan_rows: 1000,
            max_connections: 1024,
            max_conns_per_ip: 32,
            max_handshakes: 128,
            max_append_concurrency: 64,
            max_read_concurrency: 128,
            max_wait_init_concurrency: 64,
            max_waiters: 768, // Reserves 256 connections for non-WAIT traffic
            max_verify_concurrency: 16,
            // Sized so a single client downloading a max legal 16 GiB Capsa drop (5,462 READ pages)
            // completes comfortably (~9 min at 100 READs / 10s) well inside the default download timeout!
            max_pow_verify_per_sec_global: 600,
            max_pow_verify_per_ip_10s: 400,
            max_failed_pow_per_ip_10s: 20,
            max_upload_reservations: 64 * 1024 * 1024,
            max_inflight_response_bytes: 64 * 1024 * 1024,
            max_params_per_sec_per_conn: 10,
            max_params_per_sec_global: 500,
            max_requests_per_sec_per_conn: 200,
            max_requests_per_sec_global: 10_000,
            first_request_timeout: Duration::from_secs(20),
            // Strictly > 60s quote grace window so clients solving within grace are not disconnected
            header_read_timeout: Duration::from_secs(90),
            response_write_timeout: Duration::from_secs(15),
            upload_idle_timeout: Duration::from_secs(10),
            upload_base_timeout: Duration::from_secs(15),
            min_upload_bytes_per_sec: 4096,
            load_control: LoadControlConfig::default(),
            allow_non_durable_memory_storage: false,
        }
    }
}

/// Estimated in-memory Rust heap/struct overhead per `WireRecord` (beyond its 20-byte wire header).
const RESPONSE_PER_RECORD_MEM_OVERHEAD: u64 = 48;

/// Worst-case in-memory byte reservation for a `READ(budget)` response, accounting for BOTH
/// wire payload/header bytes AND per-`WireRecord` allocation overhead (preventing zero-byte
/// record floods from multiplying resident memory far beyond wire budget).
pub fn response_memory_reservation(budget: u32, max_scan_rows: usize) -> u64 {
    let max_records = ((budget as usize) / RECORD_HEADER_BYTES).min(max_scan_rows) as u64;
    (budget as u64).saturating_add(max_records.saturating_mul(RESPONSE_PER_RECORD_MEM_OVERHEAD))
}

impl RelayConfig {
    pub fn server_limits(&self) -> ServerLimits {
        ServerLimits {
            max_record_len: self.max_record_len,
            max_read_budget: self.max_read_budget,
            max_wait_duration: self.max_wait_duration,
            max_ttl: self.max_ttl,
        }
    }

    /// Validate cross-field limits AND compatibility with any existing records already stored in SQLite.
    /// Prevents publishing `PARAMS` limits that cannot be executed (always BUSY) or that contradict
    /// larger pre-existing stored records on restart.
    pub fn validate_with_storage(&self, storage: &RelayStorage) -> Result<(), String> {
        if storage.is_in_memory() && !self.allow_non_durable_memory_storage {
            return Err(
                "in-memory SQLite storage does not satisfy Relay V1 STORED crash-durability guarantees; pass a persistent file path or explicitly opt in via allow_non_durable_memory_storage = true for tests"
                    .into(),
            );
        }
        let existing_max = storage
            .max_stored_record_len_for_cap(
                self.max_record_len
                    .min(self.max_read_budget.saturating_sub(20)),
            )
            .map_err(|e| format!("failed to inspect existing stored records: {e}"))?;
        self.validate_limits_against(
            RelayStorage::estimated_physical_growth(self.max_record_len as usize),
            storage.effective_write_cap(),
            existing_max,
        )
    }

    /// Async validation against any `RelayStore` backend (SQLite or PostgreSQL).
    pub async fn validate_with_store(&self, store: &RelayStore) -> Result<(), String> {
        if store.is_in_memory() && !self.allow_non_durable_memory_storage {
            return Err(
                "in-memory SQLite storage does not satisfy Relay V1 STORED crash-durability guarantees; pass a persistent file path or explicitly opt in via allow_non_durable_memory_storage = true for tests"
                    .into(),
            );
        }
        let existing_max = store
            .max_stored_record_len_for_cap(
                self.max_record_len
                    .min(self.max_read_budget.saturating_sub(20)),
            )
            .await
            .map_err(|e| format!("failed to inspect existing stored records: {e}"))?;
        self.validate_limits_against(
            store.estimated_physical_growth(self.max_record_len as usize),
            store.effective_write_cap(),
            existing_max,
        )
    }

    fn validate_limits_against(
        &self,
        max_rec_growth: u64,
        effective_write_cap: u64,
        existing_max: u32,
    ) -> Result<(), String> {
        if self.max_scan_rows == 0 {
            return Err("max_scan_rows must be >= 1".into());
        }
        self.server_limits()
            .validate()
            .map_err(|e| format!("invalid server limits: {e}"))?;
        let max_read_mem = response_memory_reservation(self.max_read_budget, self.max_scan_rows);
        if max_read_mem > self.max_inflight_response_bytes {
            return Err(format!(
                "max_read_budget ({}, worst-case in-memory reservation {max_read_mem} bytes with max_scan_rows={}) exceeds max_inflight_response_bytes ({})",
                self.max_read_budget, self.max_scan_rows, self.max_inflight_response_bytes
            ));
        }
        if max_rec_growth > self.max_upload_reservations {
            return Err(format!(
                "max_record_len ({}) requires {}B upload reservation exceeding max_upload_reservations ({})",
                self.max_record_len, max_rec_growth, self.max_upload_reservations
            ));
        }
        if max_rec_growth > effective_write_cap {
            return Err(format!(
                "max_record_len ({}) requires {}B exceeding effective storage write cap ({})",
                self.max_record_len, max_rec_growth, effective_write_cap
            ));
        }
        if existing_max > self.max_record_len {
            return Err(format!(
                "configured max_record_len ({}) is smaller than existing stored record ({existing_max} bytes); refusing to strand readable data",
                self.max_record_len
            ));
        }
        if existing_max.saturating_add(20) > self.max_read_budget {
            return Err(format!(
                "configured max_read_budget ({}) cannot fit existing stored record ({existing_max} + 20 bytes)",
                self.max_read_budget
            ));
        }
        Ok(())
    }

    fn upload_total_deadline(&self, length: u32) -> Duration {
        let rate = self.min_upload_bytes_per_sec.max(1);
        let extra_secs = (length as u64).div_ceil(rate);
        self.upload_base_timeout + Duration::from_secs(extra_secs)
    }
}

/// RAII guard that guarantees upload reservation bytes are released under the EXACT same
/// `upload_reserve_lock` mutex used by `try_reserve_upload`, eliminating lost concurrent releases.
pub struct UploadReservationGuard {
    state: Arc<RelayState>,
    bytes: u64,
}

impl Drop for UploadReservationGuard {
    fn drop(&mut self) {
        let mut locked = self.state.upload_reserve_lock.lock().unwrap();
        *locked = locked.saturating_sub(self.bytes);
        self.state
            .reserved_upload_bytes
            .store(*locked, Ordering::Release);
    }
}

/// RAII guard bounding total in-flight `READ` response bytes across slow clients and blocking DB tasks.
struct ResponseBytesGuard {
    state: Arc<RelayState>,
    bytes: u64,
}

impl ResponseBytesGuard {
    fn shrink_to(&mut self, actual: u64) {
        if actual < self.bytes {
            let diff = self.bytes - actual;
            self.state
                .inflight_response_bytes
                .fetch_sub(diff, Ordering::AcqRel);
            self.bytes = actual;
        }
    }
}

impl Drop for ResponseBytesGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.state
                .inflight_response_bytes
                .fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

/// RAII guard decrementing the per-IP active connection counter on drop.
struct IpConnGuard {
    state: Arc<RelayState>,
    ip: IpAddr,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut map = self.state.per_ip_conns.lock().unwrap();
        if let Some(count) = map.get_mut(&self.ip) {
            if *count <= 1 {
                map.remove(&self.ip);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Hold independent key space for each operation even when one map fills up.
#[derive(Default)]
struct PerIpOpWindowTable {
    window: u64,
    counts: [HashMap<IpAddr, u32>; 3],
}

fn pow_op_index(op: u8) -> usize {
    match op {
        OP_READ => 1,
        OP_WAIT => 2,
        _ => 0,
    }
}

impl PerIpOpWindowTable {
    fn charge(&mut self, window: u64, ip: IpAddr, op: usize, limit: u32) -> Option<u32> {
        if window > self.window {
            self.counts.iter_mut().for_each(HashMap::clear);
            self.window = window;
        }
        let bucket = &mut self.counts[op];
        let capacity = [2048, 1024, 1024][op];
        if bucket.len() >= capacity && !bucket.contains_key(&ip) {
            return None;
        }
        let used = bucket.entry(ip).or_default();
        if *used >= limit {
            return None;
        }
        *used += 1;
        Some(*used)
    }
}

type OpRateWindows<const N: usize> = ([(u64, u64); N], (u64, u64));

pub struct RelayState {
    pub cfg: RelayConfig,
    pub storage: RelayStore,
    pub load: Arc<LoadController>,
    pub waiters: Arc<WaiterRegistry>,
    start_instant: Instant,
    append_sem: Arc<Semaphore>,
    read_sem: Arc<Semaphore>,
    wait_init_sem: Arc<Semaphore>,
    /// Per-operation PoW verification pools so APPEND bursts cannot starve READ/WAIT verification!
    verify_append_sem: Arc<Semaphore>,
    verify_read_sem: Arc<Semaphore>,
    verify_wait_sem: Arc<Semaphore>,
    verify_total_cap: usize,
    handshake_sem: Arc<Semaphore>,
    conn_sem: Arc<Semaphore>,
    active_conns: AtomicUsize,
    conns_drained: Notify,
    reserved_upload_bytes: AtomicU64,
    inflight_response_bytes: AtomicU64,
    dropped_conns: AtomicU64,
    dropped_handshakes: AtomicU64,
    rejected_params: AtomicU64,
    rejected_pow_budget: AtomicU64,
    per_ip_conns: Mutex<HashMap<IpAddr, usize>>,
    /// At most 4,096 keys, cleared once per fixed 10-second window.
    per_ip_pow_attempts: Mutex<PerIpOpWindowTable>,
    /// Per-op + aggregate global pre-admission PoW verification counters `([append, read, wait], aggregate)` `(window_sec, count)`.
    pow_verify_global_windows: Mutex<OpRateWindows<3>>,
    /// Separate failed PoW counters per operation so
    /// failed `APPEND` proofs from a shared NAT IP never ban `READ`/`WAIT`.
    per_ip_pow_fails: Mutex<PerIpOpWindowTable>,
    /// Unified monotonic window `(window_sec, count)` for global `PARAMS` rate limiting.
    params_global_window: Mutex<(u64, u64)>,
    /// Per-op + aggregate global pre-dispatch request rate windows `([PARAMS, APPEND, READ, WAIT], aggregate)` `(window_sec, count)`
    /// so `APPEND`/`PARAMS` bursts never starve `READ` or `WAIT` AND aggregate total NEVER exceeds `max_requests_per_sec_global`.
    requests_global_windows: Mutex<OpRateWindows<4>>,
    /// Authoritative locked upload reservation total (mirrored to `reserved_upload_bytes` for
    /// lock-free `current_rho()` reads; both allocate and `Drop` mutate strictly under this mutex).
    upload_reserve_lock: Mutex<u64>,
}

impl RelayState {
    pub fn new(cfg: RelayConfig, storage: Arc<RelayStorage>) -> Arc<Self> {
        Self::with_store(cfg, RelayStore::Sqlite(storage))
    }

    pub fn with_store(mut cfg: RelayConfig, storage: RelayStore) -> Arc<Self> {
        // Guarantee non-WAIT connection headroom whenever max_connections > 1
        if cfg.max_connections > 1 && cfg.max_waiters >= cfg.max_connections {
            cfg.max_waiters = cfg.max_connections.saturating_sub(1);
        }
        let load = Arc::new(LoadController::new(cfg.load_control));
        // Bind `WaiterRegistry` directly to the underlying storage handle so multiple `RelayState`
        // or listeners sharing one DB handle always wake each other's `WAIT` requests!
        let waiters = storage.shared_waiters(cfg.max_waiters);
        let append_sem = Arc::new(Semaphore::new(cfg.max_append_concurrency));
        let read_sem = Arc::new(Semaphore::new(cfg.max_read_concurrency));
        let wait_init_sem = Arc::new(Semaphore::new(cfg.max_wait_init_concurrency.max(1)));
        let total_v = cfg.max_verify_concurrency.max(3);
        let v_append = (total_v / 2).max(1);
        let v_read = (total_v / 4).max(1);
        let v_wait = total_v.saturating_sub(v_append + v_read).max(1);
        let verify_total_cap = v_append + v_read + v_wait;
        let verify_append_sem = Arc::new(Semaphore::new(v_append));
        let verify_read_sem = Arc::new(Semaphore::new(v_read));
        let verify_wait_sem = Arc::new(Semaphore::new(v_wait));
        let handshake_sem = Arc::new(Semaphore::new(cfg.max_handshakes.max(1)));
        let conn_sem = Arc::new(Semaphore::new(cfg.max_connections));
        Arc::new(Self {
            cfg,
            storage,
            load,
            waiters,
            start_instant: Instant::now(),
            append_sem,
            read_sem,
            wait_init_sem,
            verify_append_sem,
            verify_read_sem,
            verify_wait_sem,
            verify_total_cap,
            handshake_sem,
            conn_sem,
            active_conns: AtomicUsize::new(0),
            conns_drained: Notify::new(),
            reserved_upload_bytes: AtomicU64::new(0),
            inflight_response_bytes: AtomicU64::new(0),
            dropped_conns: AtomicU64::new(0),
            dropped_handshakes: AtomicU64::new(0),
            rejected_params: AtomicU64::new(0),
            rejected_pow_budget: AtomicU64::new(0),
            per_ip_conns: Mutex::new(HashMap::new()),
            per_ip_pow_attempts: Mutex::new(PerIpOpWindowTable::default()),
            pow_verify_global_windows: Mutex::new(([(u64::MAX, 0); 3], (u64::MAX, 0))),
            per_ip_pow_fails: Mutex::new(PerIpOpWindowTable::default()),
            params_global_window: Mutex::new((u64::MAX, 0)),
            requests_global_windows: Mutex::new(([(u64::MAX, 0); 4], (u64::MAX, 0))),
            upload_reserve_lock: Mutex::new(0),
        })
    }

    fn try_admit_ip(self: &Arc<Self>, ip: IpAddr) -> Option<IpConnGuard> {
        let mut map = self.per_ip_conns.lock().unwrap();
        let cur = map.get(&ip).copied().unwrap_or(0);
        if cur >= self.cfg.max_conns_per_ip.max(1) {
            return None;
        }
        map.insert(ip, cur + 1);
        Some(IpConnGuard {
            state: Arc::clone(self),
            ip,
        })
    }

    /// Pre-verification PoW admission gate charged BEFORE entering `verify_sem` / HashWX:
    /// checks global per-op rate first (fast O(1) short-circuit before touching per-IP tables),
    /// then per-(IP, op) failed-PoW ban, then bounded per-(IP, op) attempt rate (pruned at most
    /// once per 10s window with a hard 4,096-entry cap), then charges the global per-op counter.
    pub fn try_admit_pow_verify(&self, ip: IpAddr, op: u8) -> bool {
        if self.cfg.max_pow_verify_per_sec_global == 0 {
            return false;
        }
        let elapsed_secs = self.start_instant.elapsed().as_secs();
        let win10 = elapsed_secs / 10;
        let op_idx = pow_op_index(op);
        let g_total_hard = self.cfg.max_pow_verify_per_sec_global;
        let g_op_cap = match op_idx {
            0 => (g_total_hard / 2).max(1),
            1 => (g_total_hard / 4).max(1),
            _ => g_total_hard
                .saturating_sub((g_total_hard / 2).max(1) + (g_total_hard / 4).max(1))
                .max(1),
        }
        .min(g_total_hard);

        // 1. Fast O(1) global aggregate + per-op saturation check BEFORE touching any per-IP map!
        {
            let (windows, agg) = &*self.pow_verify_global_windows.lock().unwrap();
            if agg.0 == elapsed_secs && agg.1 >= g_total_hard {
                return false;
            }
            let g = windows[op_idx];
            if g.0 == elapsed_secs && g.1 >= g_op_cap {
                return false;
            }
        }

        // 2. Reject (IP, op) pairs that already exhausted failed-PoW budget in this 10s window.
        {
            let guard = self.per_ip_pow_fails.lock().unwrap();
            if guard.window == win10
                && guard.counts[op_idx].get(&ip).copied().unwrap_or(0)
                    >= self.cfg.max_failed_pow_per_ip_10s.max(1)
            {
                return false;
            }
        }

        let ip_total_hard = self.cfg.max_pow_verify_per_ip_10s;
        if ip_total_hard == 0 {
            return false;
        }
        let ip_op_cap = match op_idx {
            0 => (ip_total_hard / 2).max(1),
            1 => (ip_total_hard / 4).max(1),
            _ => ip_total_hard
                .saturating_sub((ip_total_hard / 2).max(1) + (ip_total_hard / 4).max(1))
                .max(1),
        }
        .min(ip_total_hard);

        // 3. Bounded per-(IP, op) attempt rate + per-IP aggregate across all 3 ops!
        {
            let mut guard = self.per_ip_pow_attempts.lock().unwrap();
            if guard.window >= win10 {
                let total = guard
                    .counts
                    .iter()
                    .filter_map(|map| map.get(&ip).copied())
                    .fold(0u32, u32::saturating_add);
                if total >= ip_total_hard {
                    return false;
                }
            }
            if guard.charge(win10, ip, op_idx, ip_op_cap).is_none() {
                return false;
            }
        }

        // 4. Charge BOTH global aggregate AND per-op pre-admission PoW verification throughput cap.
        {
            let mut guard = self.pow_verify_global_windows.lock().unwrap();
            let (ref mut windows, ref mut agg) = *guard;
            if agg.0 != elapsed_secs {
                agg.0 = elapsed_secs;
                agg.1 = 0;
            }
            let g = &mut windows[op_idx];
            if g.0 != elapsed_secs {
                g.0 = elapsed_secs;
                g.1 = 0;
            }
            if agg.1 >= g_total_hard || g.1 >= g_op_cap {
                return false;
            }
            agg.1 = agg.1.saturating_add(1);
            g.1 = g.1.saturating_add(1);
        }
        true
    }

    /// Record a failed PoW attempt for `(ip, op)`; returns `true` if `(ip, op)` has now exhausted its 10s budget.
    pub fn record_failed_pow(&self, ip: IpAddr, op: u8) -> bool {
        let win = self.start_instant.elapsed().as_secs() / 10;
        let limit = self.cfg.max_failed_pow_per_ip_10s.max(1);
        self.per_ip_pow_fails
            .lock()
            .unwrap()
            .charge(win, ip, pow_op_index(op), limit)
            .is_none_or(|count| count >= limit)
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }

    pub fn reserved_upload_bytes(&self) -> u64 {
        self.reserved_upload_bytes.load(Ordering::Acquire)
    }

    pub fn inflight_response_bytes(&self) -> u64 {
        self.inflight_response_bytes.load(Ordering::Acquire)
    }

    fn try_reserve_response_bytes(self: &Arc<Self>, bytes: u64) -> Option<ResponseBytesGuard> {
        let mut cur = self.inflight_response_bytes.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(bytes);
            if next > self.cfg.max_inflight_response_bytes {
                return None;
            }
            match self.inflight_response_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(ResponseBytesGuard {
                        state: Arc::clone(self),
                        bytes,
                    });
                }
                Err(v) => cur = v,
            }
        }
    }

    /// Lock-free load ratio calculation (never performs sync disk I/O or acquires DB Mutex on Tokio threads).
    fn current_rho(&self) -> f64 {
        let disk_used = self
            .storage
            .cached_disk_bytes()
            .saturating_add(self.reserved_upload_bytes.load(Ordering::Relaxed));
        let rho_storage = disk_used as f64 / (self.storage.effective_write_cap().max(1) as f64);
        let rho_conns = self.active_conns.load(Ordering::Relaxed) as f64
            / (self.cfg.max_connections.max(1) as f64);
        let rho_waiters = if self.waiters.max_waiters() == 0 {
            0.0
        } else {
            self.waiters.active_count() as f64 / (self.waiters.max_waiters() as f64)
        };
        let verify_avail = self.verify_append_sem.available_permits()
            + self.verify_read_sem.available_permits()
            + self.verify_wait_sem.available_permits();
        let verify_in_use = self.verify_total_cap.saturating_sub(verify_avail);
        let rho_verify = verify_in_use as f64 / (self.verify_total_cap.max(1) as f64);
        // Consume & decay write-lock wait peak on every 1s tick so a single transient spike
        // cannot keep pricing permanently elevated when writes stop arriving!
        let rho_db_lock = (self.storage.consume_recent_lock_wait_us() as f64) / 100_000.0;
        let rho_inflight_resp = self.inflight_response_bytes.load(Ordering::Relaxed) as f64
            / (self.cfg.max_inflight_response_bytes.max(1) as f64);

        rho_storage
            .max(rho_conns)
            .max(rho_waiters)
            .max(rho_verify)
            .max(rho_db_lock)
            .max(rho_inflight_resp)
    }

    /// Atomically reserve conservative physical growth bytes against `effective_write_cap()` AND
    /// real host filesystem headroom (accounting for ALL concurrent in-flight reservations) before
    /// sending `READY`. Synchronized under `upload_reserve_lock` with `UploadReservationGuard::drop`.
    pub fn try_reserve_upload(
        self: &Arc<Self>,
        physical_bytes: u64,
    ) -> Option<UploadReservationGuard> {
        let mut locked = self.upload_reserve_lock.lock().unwrap();
        let next = locked.saturating_add(physical_bytes);
        if next > self.cfg.max_upload_reservations {
            return None;
        }
        let disk_now = self.storage.cached_disk_bytes();
        let write_cap = self.storage.effective_write_cap();
        if disk_now.saturating_add(next) > write_cap {
            return None;
        }
        if !self.storage.has_filesystem_headroom(next) {
            return None;
        }
        *locked = next;
        self.reserved_upload_bytes.store(next, Ordering::Release);
        Some(UploadReservationGuard {
            state: Arc::clone(self),
            bytes: physical_bytes,
        })
    }

    /// Global `PARAMS` rate limiter sharing a single server-wide monotonic timebase.
    fn allow_global_params(&self) -> bool {
        let now_sec = self.start_instant.elapsed().as_secs();
        let mut guard = self.params_global_window.lock().unwrap();
        if guard.0 != now_sec {
            guard.0 = now_sec;
            guard.1 = 1;
            return self.cfg.max_params_per_sec_global > 0;
        }
        guard.1 = guard.1.saturating_add(1);
        guard.1 <= self.cfg.max_params_per_sec_global
    }

    pub fn active_waiters(&self) -> usize {
        self.waiters.active_count()
    }

    /// Per-op global pre-dispatch request rate limiter applied BEFORE dispatching any operation
    /// (protects `W = 1`, `INVALID`, `LIMIT`, and rejected requests while guaranteeing reserved
    /// entry capacity for `READ` and `WAIT` even under heavy `APPEND` or `PARAMS` bursts).
    pub fn allow_global_request(&self, op: u8) -> bool {
        let hard_total = self.cfg.max_requests_per_sec_global;
        if hard_total == 0 {
            return false;
        }
        let op_idx = match op {
            OP_APPEND => 1usize,
            OP_READ => 2usize,
            OP_WAIT => 3usize,
            _ => 0usize, // PARAMS / other
        };
        // Use u128 arithmetic so huge configured limits never overflow multiplication, AND enforce
        // BOTH per-op isolation buckets AND the strict `hard_total` aggregate ceiling!
        let total128 = u128::from(hard_total);
        let cap_append = ((total128 * 35 / 100) as u64).max(1).min(hard_total);
        let cap_read = ((total128 * 30 / 100) as u64).max(1).min(hard_total);
        let cap_wait = ((total128 * 20 / 100) as u64).max(1).min(hard_total);
        let cap_params = hard_total
            .saturating_sub(cap_append.saturating_add(cap_read).saturating_add(cap_wait))
            .max(1)
            .min(hard_total);
        let op_cap = match op_idx {
            0 => cap_params,
            1 => cap_append,
            2 => cap_read,
            _ => cap_wait,
        };
        let now_sec = self.start_instant.elapsed().as_secs();
        let mut guard = self.requests_global_windows.lock().unwrap();
        let (ref mut windows, ref mut agg) = *guard;
        if agg.0 != now_sec {
            agg.0 = now_sec;
            agg.1 = 0;
        }
        let w = &mut windows[op_idx];
        if w.0 != now_sec {
            w.0 = now_sec;
            w.1 = 0;
        }
        if agg.1 >= hard_total || w.1 >= op_cap {
            return false;
        }
        agg.1 = agg.1.saturating_add(1);
        w.1 = w.1.saturating_add(1);
        true
    }
}

pub struct RunningRelay {
    pub local_addr: SocketAddr,
    pub state: Arc<RelayState>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    fatal_reason_rx: tokio::sync::watch::Receiver<Option<String>>,
    accept_handle: Option<tokio::task::JoinHandle<()>>,
    load_handle: Option<tokio::task::JoinHandle<()>>,
    gc_handle: Option<tokio::task::JoinHandle<()>>,
}

impl RunningRelay {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Wait until the Relay initiates an unexpected self-shutdown (e.g., PostgreSQL single-instance
    /// advisory lock ownership lost) and return the reason string. Never resolves during normal operation.
    pub async fn wait_fatal_exit(&mut self) -> String {
        if let Some(reason) = self.fatal_reason_rx.borrow().clone() {
            return reason;
        }
        loop {
            match self.fatal_reason_rx.changed().await {
                Ok(()) => {
                    if let Some(reason) = self.fatal_reason_rx.borrow().clone() {
                        return reason;
                    }
                }
                Err(_) => return "Relay background task terminated unexpectedly".to_string(),
            }
        }
    }

    /// Signal shutdown to the listener, background loops, and all active connections,
    /// then wait with bounded deadlines until tasks and active connections drain.
    pub async fn shutdown_and_wait(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.accept_handle.take() {
            let _ = timeout(Duration::from_secs(3), h).await;
        }
        if let Some(h) = self.load_handle.take() {
            let _ = timeout(Duration::from_secs(3), h).await;
        }
        if let Some(h) = self.gc_handle.take() {
            let _ = timeout(Duration::from_secs(5), h).await;
        }
        while self.state.active_connections() > 0 {
            let notified = self.state.conns_drained.notified();
            if self.state.active_connections() == 0 {
                break;
            }
            let _ = timeout(Duration::from_secs(2), notified).await;
            if self.state.active_connections() > 0 {
                break;
            }
        }
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        match rx.changed().await {
            Ok(()) => {
                if *rx.borrow() {
                    return;
                }
            }
            Err(_) => {
                // Sender dropped -> treat as shutdown!
                return;
            }
        }
    }
}

async fn wait_for_ownership_unhealthy(
    rx: &mut Option<tokio::sync::watch::Receiver<(bool, u64)>>,
    expected_epoch: u64,
) {
    let Some(rx) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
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

async fn wait_for_ownership_lost_signal(rx: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    let Some(rx) = rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    if *rx.borrow() {
        return;
    }
    loop {
        match rx.changed().await {
            Ok(()) => {
                if *rx.borrow() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

fn request_opcode(req: &ClientRequest) -> u8 {
    match req {
        ClientRequest::Params => 0x00,
        ClientRequest::Append(_) => OP_APPEND,
        ClientRequest::Read(_) => OP_READ,
        ClientRequest::Wait(_) => OP_WAIT,
    }
}

/// Bind and run a Relay V1 server on `addr`.
/// Always enforces `RelayConfig::validate_with_storage` so library callers cannot bypass
/// cross-field quota or existing-record compatibility validation.
pub async fn start_relay(
    addr: SocketAddr,
    tls_config: RelayServerTlsConfig,
    state: Arc<RelayState>,
) -> std::io::Result<RunningRelay> {
    if let Err(msg) = state.cfg.validate_with_store(&state.storage).await {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg));
    }
    let listener = TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config.into_inner());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (fatal_reason_tx, fatal_reason_rx) = tokio::sync::watch::channel::<Option<String>>(None);

    // 1. Dedicated 1-second lock-free load-control, ownership watchdog & rejection-summary task (never blocked by GC!)
    let load_handle = {
        let bg_state = Arc::clone(&state);
        let bg_sd_tx = shutdown_tx.clone();
        let bg_fatal_tx = fatal_reason_tx.clone();
        let mut bg_rx = shutdown_rx.clone();
        let mut own_lost_rx = bg_state.storage.subscribe_ownership_lost();
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(1));
            let mut ticks: u64 = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_ownership_lost_signal(&mut own_lost_rx) => {
                        let reason = "Relay lost single-instance database ownership".to_string();
                        warn!("{reason}; initiating immediate shutdown");
                        let _ = bg_fatal_tx.send(Some(reason));
                        let _ = bg_sd_tx.send(true);
                        break;
                    }
                    _ = ticker.tick() => {
                        if bg_state.storage.is_ownership_lost() {
                            let reason = "Relay lost single-instance database ownership".to_string();
                            warn!("{reason}; initiating shutdown");
                            let _ = bg_fatal_tx.send(Some(reason));
                            let _ = bg_sd_tx.send(true);
                            break;
                        }
                        bg_state.load.tick(bg_state.current_rho());
                        ticks += 1;
                        if ticks.is_multiple_of(10) {
                            let dc = bg_state.dropped_conns.swap(0, Ordering::Relaxed);
                            let dh = bg_state.dropped_handshakes.swap(0, Ordering::Relaxed);
                            let rp = bg_state.rejected_params.swap(0, Ordering::Relaxed);
                            let rf = bg_state.rejected_pow_budget.swap(0, Ordering::Relaxed);
                            if dc > 0 || dh > 0 || rp > 0 || rf > 0 {
                                warn!(
                                    dropped_conns = dc,
                                    dropped_handshakes = dh,
                                    rejected_params = rp,
                                    rejected_pow_budget = rf,
                                    "Relay admission summary (last 10s)"
                                );
                            }
                        }
                    }
                    _ = wait_for_shutdown(&mut bg_rx) => break,
                }
            }
        })
    };

    // 2. Dedicated 1-second durable HWM advance + adaptive expiration GC task (decoupled from pricing updates)
    let gc_handle = {
        let bg_state = Arc::clone(&state);
        let mut bg_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + Duration::from_secs(1),
                Duration::from_secs(1),
            );
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        bg_state.storage.refresh_fs_avail_bytes().await;
                        if let Err(e) = bg_state.storage.advance_hwm_to_wall().await {
                            warn!(error = %e, "background clock HWM advance failed");
                        }
                        if let Err(e) = bg_state.storage.reclaim_adaptive(500, 16).await {
                            warn!(error = %e, "background GC cycle failed");
                        }
                    }
                    _ = wait_for_shutdown(&mut bg_rx) => break,
                }
            }
        })
    };

    // 3. Accept loop (propagates shutdown to every spawned connection task)
    let accept_handle = {
        let accept_state = Arc::clone(&state);
        let mut accept_sd_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            info!(%local_addr, "Relay V1 listening");
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = accept_state.conn_sem.clone().try_acquire_owned() else {
                                    accept_state.dropped_conns.fetch_add(1, Ordering::Relaxed);
                                    drop(stream);
                                    continue;
                                };
                                let Some(ip_guard) = accept_state.try_admit_ip(peer.ip()) else {
                                    accept_state.dropped_conns.fetch_add(1, Ordering::Relaxed);
                                    drop(stream);
                                    continue;
                                };
                                let acceptor = acceptor.clone();
                                let st = Arc::clone(&accept_state);
                                let conn_sd_rx = accept_sd_rx.clone();
                                st.active_conns.fetch_add(1, Ordering::AcqRel);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ip_guard = ip_guard;
                                    if let Err(e) = handle_connection(stream, peer.ip(), acceptor, Arc::clone(&st), conn_sd_rx).await {
                                        debug!(%peer, error = %e, "connection closed");
                                    }
                                    if st.active_conns.fetch_sub(1, Ordering::AcqRel) == 1 {
                                        st.conns_drained.notify_waiters();
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "accept error");
                            }
                        }
                    }
                    _ = wait_for_shutdown(&mut accept_sd_rx) => break,
                }
            }
        })
    };

    Ok(RunningRelay {
        local_addr,
        state,
        shutdown_tx,
        fatal_reason_rx,
        accept_handle: Some(accept_handle),
        load_handle: Some(load_handle),
        gc_handle: Some(gc_handle),
    })
}

async fn write_resp_deadline<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &ServerResponse,
    deadline: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    timeout(deadline, write_server_response(writer, resp))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "response write timeout")
        })??;
    Ok(())
}

async fn verify_pow_bounded(
    state: &RelayState,
    op: u8,
    challenge: [u8; 32],
    nonce: u64,
    workload: u128,
) -> Result<bool, u8> {
    // Fast path per RELAY.md §6.1: when W == 1, T_pow == 2^64, so any nonce is valid
    // without acquiring verify_sem, spawning a blocking task, or allocating HashWx.
    if workload == 1 {
        return Ok(true);
    }
    let sem = match op {
        OP_APPEND => state.verify_append_sem.clone(),
        OP_READ => state.verify_read_sem.clone(),
        OP_WAIT => state.verify_wait_sem.clone(),
        _ => state.verify_append_sem.clone(),
    };
    let permit = sem.try_acquire_owned().map_err(|_| ERR_BUSY)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut verifier = HashWx::new_verifier().map_err(|_| ERR_INTERNAL)?;
        verify_pow(&mut verifier, &challenge, nonce, workload).map_err(|e| match e {
            PowError::WorkloadOverflow => ERR_LIMIT,
            _ => ERR_INTERNAL,
        })
    })
    .await
    .map_err(|_| ERR_INTERNAL)?
}

enum PowGate {
    Consumed,
    Rejected,
    CloseConn,
}

/// Unified PoW verification + sequence consumption gate shared across APPEND, READ, and WAIT.
/// Enforces per-IP failed-PoW budgets to defend against unauthenticated proof-verification flooding.
#[allow(clippy::too_many_arguments)]
async fn verify_and_consume_pow<W: tokio::io::AsyncWrite + Unpin>(
    tls: &mut W,
    state: &RelayState,
    peer_ip: IpAddr,
    context: &[u8; 32],
    next_request_sequence: &mut u64,
    op: u8,
    params: &[u8],
    nonce: u64,
    workload_res: Result<u128, PowError>,
) -> Result<PowGate, Box<dyn std::error::Error + Send + Sync>> {
    let write_dl = state.cfg.response_write_timeout;
    let workload = match workload_res {
        Ok(w) => w,
        Err(_) => {
            write_resp_deadline(
                tls,
                &ServerResponse::Error {
                    code: ERR_LIMIT,
                    consumed: false,
                },
                write_dl,
            )
            .await?;
            return Ok(PowGate::Rejected);
        }
    };

    if workload > 1 && !state.try_admit_pow_verify(peer_ip, op) {
        state.rejected_pow_budget.fetch_add(1, Ordering::Relaxed);
        write_resp_deadline(
            tls,
            &ServerResponse::Error {
                code: ERR_BUSY,
                consumed: false,
            },
            write_dl,
        )
        .await?;
        return Ok(PowGate::Rejected);
    }

    let challenge = compute_challenge(context, *next_request_sequence, op, params);
    match verify_pow_bounded(state, op, challenge, nonce, workload).await {
        Ok(true) => {}
        Ok(false) => {
            let exhausted = state.record_failed_pow(peer_ip, op);
            let latest = state.load.snapshot().quoted;
            write_resp_deadline(tls, &ServerResponse::InsufficientWork(latest), write_dl).await?;
            if exhausted {
                state.rejected_pow_budget.fetch_add(1, Ordering::Relaxed);
                return Ok(PowGate::CloseConn);
            }
            return Ok(PowGate::Rejected);
        }
        Err(code) => {
            write_resp_deadline(
                tls,
                &ServerResponse::Error {
                    code,
                    consumed: false,
                },
                write_dl,
            )
            .await?;
            return Ok(PowGate::Rejected);
        }
    }

    match next_request_sequence.checked_add(1) {
        Some(n) => {
            *next_request_sequence = n;
            Ok(PowGate::Consumed)
        }
        None => Ok(PowGate::CloseConn),
    }
}

async fn handle_connection(
    tcp: TcpStream,
    peer_ip: IpAddr,
    acceptor: TlsAcceptor,
    state: Arc<RelayState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    configure_tcp_keepalive(&tcp);

    // Bound pre-PoW TLS handshake concurrency independently of established connections.
    let mut tls = {
        let Ok(_hs_permit) = state.handshake_sem.clone().try_acquire_owned() else {
            state.dropped_handshakes.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        tokio::select! {
            res = timeout(Duration::from_secs(10), acceptor.accept(tcp)) => res??,
            _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        }
    };
    verify_alpn(tls.get_ref().1)?;
    let context = export_connection_context(tls.get_ref().1)?;
    let mut next_request_sequence: u64 = 0;

    // Per-connection PARAMS and per-op + aggregate request rate limiters using server monotonic clock
    let mut conn_params_sec: u64 = u64::MAX;
    let mut conn_params_count: u32 = 0;
    let mut consecutive_params_rejects: u32 = 0;
    let mut conn_req_sec: u64 = u64::MAX;
    let mut conn_req_op_counts: [u32; 4] = [0; 4];
    let mut conn_req_total: u32 = 0;
    let mut consecutive_req_rejects: [u32; 4] = [0; 4];
    let mut seen_any_request = false;
    let write_dl = state.cfg.response_write_timeout;

    loop {
        let idle_dl = if seen_any_request {
            state.cfg.header_read_timeout
        } else {
            state.cfg.first_request_timeout
        };
        let req = tokio::select! {
            res = timeout(idle_dl, read_client_request(&mut tls)) => {
                match res {
                    Ok(Ok(r)) => r,
                    Ok(Err(WireError::Eof)) => return Ok(()),
                    Ok(Err(e)) => return Err(Box::new(e)),
                    Err(_) => return Ok(()),
                }
            }
            _ = wait_for_shutdown(&mut shutdown_rx) => return Ok(()),
        };
        seen_any_request = true;

        // Per-op + aggregate pre-dispatch request rate gate (covers W=1, INVALID, LIMIT, and all
        // opcodes while keeping per-connection APPEND/PARAMS isolated from READ/WAIT!).
        {
            let op = request_opcode(&req);
            let op_idx = match op {
                OP_APPEND => 1usize,
                OP_READ => 2usize,
                OP_WAIT => 3usize,
                _ => 0usize,
            };
            let now_sec = state.start_instant.elapsed().as_secs();
            if now_sec != conn_req_sec {
                conn_req_sec = now_sec;
                conn_req_op_counts = [0; 4];
                conn_req_total = 0;
            }
            let conn_hard = state.cfg.max_requests_per_sec_per_conn;
            let conn_op_cap = if conn_hard == 0 {
                0
            } else {
                let c = u64::from(conn_hard);
                match op_idx {
                    1 => ((c * 45 / 100) as u32).max(1).min(conn_hard),
                    2 => ((c * 45 / 100) as u32).max(1).min(conn_hard),
                    3 => ((c * 30 / 100) as u32).max(1).min(conn_hard),
                    _ => ((c * 30 / 100) as u32).max(1).min(conn_hard),
                }
            };
            let conn_allowed = conn_hard > 0
                && conn_req_total < conn_hard
                && conn_req_op_counts[op_idx] < conn_op_cap;
            if !conn_allowed || !state.allow_global_request(op) {
                consecutive_req_rejects[op_idx] = consecutive_req_rejects[op_idx].saturating_add(1);
                if consecutive_req_rejects[op_idx] > 3 {
                    return Ok(());
                }
                write_resp_deadline(
                    &mut tls,
                    &ServerResponse::Error {
                        code: ERR_BUSY,
                        consumed: false,
                    },
                    write_dl,
                )
                .await?;
                continue;
            }
            conn_req_total = conn_req_total.saturating_add(1);
            conn_req_op_counts[op_idx] = conn_req_op_counts[op_idx].saturating_add(1);
            consecutive_req_rejects[op_idx] = 0;
        }

        match req {
            ClientRequest::Params => {
                let now_sec = state.start_instant.elapsed().as_secs();
                if now_sec != conn_params_sec {
                    conn_params_sec = now_sec;
                    conn_params_count = 0;
                }
                conn_params_count = conn_params_count.saturating_add(1);
                if conn_params_count > state.cfg.max_params_per_sec_per_conn
                    || !state.allow_global_params()
                {
                    state.rejected_params.fetch_add(1, Ordering::Relaxed);
                    consecutive_params_rejects = consecutive_params_rejects.saturating_add(1);
                    // Close abusive free-PARAMS loops after 3 consecutive rejections instead of spinning BUSY.
                    if consecutive_params_rejects > 3 {
                        return Ok(());
                    }
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_BUSY,
                            consumed: false,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }
                consecutive_params_rejects = 0;
                let snap = state.load.snapshot();
                write_resp_deadline(
                    &mut tls,
                    &ServerResponse::Prices {
                        prices: snap.quoted,
                        limits: state.cfg.server_limits(),
                    },
                    write_dl,
                )
                .await?;
            }

            ClientRequest::Append(r) => {
                if r.ttl == 0 {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_INVALID,
                            consumed: false,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }
                if r.ttl > state.cfg.max_ttl
                    || r.length > state.cfg.max_record_len
                    || r.length > u32::MAX - 20
                    || r.length > state.cfg.max_read_budget.saturating_sub(20)
                {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_LIMIT,
                            consumed: false,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }

                let snap = state.load.snapshot();
                let params = r.parameters_bytes();
                match verify_and_consume_pow(
                    &mut tls,
                    &state,
                    peer_ip,
                    &context,
                    &mut next_request_sequence,
                    OP_APPEND,
                    &params,
                    r.nonce,
                    snap.accept.workload_append(r.length, r.ttl),
                )
                .await?
                {
                    PowGate::Consumed => {}
                    PowGate::Rejected => continue,
                    PowGate::CloseConn => return Ok(()),
                }

                let Ok(_append_permit) = state.append_sem.clone().try_acquire_owned() else {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_BUSY,
                            consumed: true,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                };

                let reserve_bytes = state.storage.estimated_physical_growth(r.length as usize);
                let Some(_upload_guard) = state.try_reserve_upload(reserve_bytes) else {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_BUSY,
                            consumed: true,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                };

                write_resp_deadline(&mut tls, &ServerResponse::Ready, write_dl).await?;

                let mut payload = vec![0u8; r.length as usize];
                let total_dl = state.cfg.upload_total_deadline(r.length);
                let read_res = timeout(
                    total_dl,
                    read_exact_with_idle_timeout(
                        &mut tls,
                        &mut payload,
                        state.cfg.upload_idle_timeout,
                    ),
                )
                .await;
                if !matches!(read_res, Ok(Ok(()))) {
                    return Ok(());
                }

                let locator = r.locator;
                let ttl = r.ttl;
                let commit_res = state.storage.append(locator, payload, ttl).await;
                drop(_upload_guard);

                match commit_res {
                    Ok((sequence, expires_at)) => {
                        state.waiters.notify(&locator, sequence);
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::Stored {
                                sequence,
                                expires_at,
                            },
                            write_dl,
                        )
                        .await?;
                    }
                    Err(StorageError::TtlOverflow | StorageError::SequenceExhausted) => {
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::Error {
                                code: ERR_LIMIT,
                                consumed: true,
                            },
                            write_dl,
                        )
                        .await?;
                    }
                    Err(StorageError::CapacityExceeded | StorageError::ClockAnomaly) => {
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::Error {
                                code: ERR_BUSY,
                                consumed: true,
                            },
                            write_dl,
                        )
                        .await?;
                    }
                    Err(StorageError::CommitUncertain(reason)) => {
                        // Do NOT send a definite failure ERROR when backend COMMIT confirmation
                        // was lost in transit — close the client TLS connection immediately so the
                        // client preserves Relay V1's "commit outcome unknown" semantics!
                        warn!(error = %reason, "closing client connection after uncertain backend COMMIT");
                        return Ok(());
                    }
                    _ => {
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::Error {
                                code: ERR_INTERNAL,
                                consumed: true,
                            },
                            write_dl,
                        )
                        .await?;
                    }
                }
            }

            ClientRequest::Read(r) => {
                if (r.direction != DIR_FORWARD && r.direction != DIR_BACKWARD) || r.budget == 0 {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_INVALID,
                            consumed: false,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }
                if r.budget > state.cfg.max_read_budget {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_LIMIT,
                            consumed: false,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }

                let snap = state.load.snapshot();
                let params = r.parameters_bytes();
                match verify_and_consume_pow(
                    &mut tls,
                    &state,
                    peer_ip,
                    &context,
                    &mut next_request_sequence,
                    OP_READ,
                    &params,
                    r.nonce,
                    snap.accept.workload_read(r.budget),
                )
                .await?
                {
                    PowGate::Consumed => {}
                    PowGate::Rejected => continue,
                    PowGate::CloseConn => return Ok(()),
                }

                let Ok(read_permit) = state.read_sem.clone().try_acquire_owned() else {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_BUSY,
                            consumed: true,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                };

                let max_scan = state.cfg.max_scan_rows;
                let mem_reserve = response_memory_reservation(r.budget, max_scan);
                let Some(resp_guard) = state.try_reserve_response_bytes(mem_reserve) else {
                    drop(read_permit);
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_BUSY,
                            consumed: true,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                };

                let storage = state.storage.clone();
                let cancel_handle = QueryCancelHandle::new();
                let cancel_bg = Arc::clone(&cancel_handle);
                let mut read_own_rx = state.storage.subscribe_ownership_healthy();
                let read_start_epoch = read_own_rx.as_ref().map(|rx| rx.borrow().1).unwrap_or(0);
                let query_task = tokio::spawn(async move {
                    // Release `read_permit` as soon as the DB query finishes, BEFORE network write,
                    // while retaining `resp_guard` until the query genuinely finishes (even on timeout!).
                    let _read_permit = read_permit;
                    let out = storage
                        .read_cancellable(
                            r.locator,
                            r.cursor,
                            r.direction,
                            r.budget,
                            max_scan,
                            Some(cancel_bg),
                        )
                        .await;
                    (resp_guard, out)
                });
                let res = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        cancel_handle.cancel();
                        return Ok(());
                    }
                    _ = wait_for_ownership_unhealthy(&mut read_own_rx, read_start_epoch) => {
                        cancel_handle.cancel();
                        Err(())
                    }
                    r = timeout(Duration::from_secs(10), query_task) => {
                        match r {
                            Ok(v) => Ok(v),
                            Err(_) => {
                                cancel_handle.cancel();
                                Err(())
                            }
                        }
                    }
                };

                match res {
                    Ok(Ok((mut resp_guard, Ok(read_res)))) => {
                        if !state.storage.is_ownership_healthy() {
                            write_resp_deadline(
                                &mut tls,
                                &ServerResponse::Error {
                                    code: ERR_BUSY,
                                    consumed: true,
                                },
                                write_dl,
                            )
                            .await?;
                            continue;
                        }
                        let actual_wire_bytes: u64 = read_res
                            .records
                            .iter()
                            .map(|rec| rec.encoded_len() as u64)
                            .sum();
                        let actual_mem_bytes = actual_wire_bytes.saturating_add(
                            (read_res.records.len() as u64)
                                .saturating_mul(RESPONSE_PER_RECORD_MEM_OVERHEAD),
                        );
                        resp_guard.shrink_to(actual_mem_bytes);
                        let scaled_write_dl =
                            write_dl + Duration::from_secs(actual_wire_bytes.div_ceil(65_536));
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::ReadResult(read_res),
                            scaled_write_dl,
                        )
                        .await?;
                    }
                    Err(())
                    | Ok(Ok((_, Err(StorageError::ClockAnomaly | StorageError::Cancelled)))) => {
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::Error {
                                code: ERR_BUSY,
                                consumed: true,
                            },
                            write_dl,
                        )
                        .await?;
                    }
                    _ => {
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::Error {
                                code: ERR_INTERNAL,
                                consumed: true,
                            },
                            write_dl,
                        )
                        .await?;
                    }
                }
            }

            ClientRequest::Wait(r) => {
                if r.duration == 0 {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_INVALID,
                            consumed: false,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }
                if r.duration > state.cfg.max_wait_duration {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_LIMIT,
                            consumed: false,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }

                let snap = state.load.snapshot();
                let params = r.parameters_bytes();
                match verify_and_consume_pow(
                    &mut tls,
                    &state,
                    peer_ip,
                    &context,
                    &mut next_request_sequence,
                    OP_WAIT,
                    &params,
                    r.nonce,
                    snap.accept.workload_wait(r.duration),
                )
                .await?
                {
                    PowGate::Consumed => {}
                    PowGate::Rejected => continue,
                    PowGate::CloseConn => return Ok(()),
                }

                // Unified absolute WAIT deadline (`tokio::time::Instant`) shared via `timeout_at`
                // across BOTH initial storage check AND suspended wait (zero relative-drift gap!).
                let wait_deadline =
                    tokio::time::Instant::now() + Duration::from_secs(r.duration as u64);
                let mut wait_own_rx = state.storage.subscribe_ownership_healthy();
                let wait_start_epoch = wait_own_rx.as_ref().map(|rx| rx.borrow().1).unwrap_or(0);

                let Some(mut guard) = state.waiters.register(r.locator, r.cursor) else {
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_BUSY,
                            consumed: true,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                };

                // Dedicated `wait_init_sem` isolates WAIT initial checks from READ queries & slow readers.
                let Ok(wait_init_permit) = state.wait_init_sem.clone().try_acquire_owned() else {
                    drop(guard);
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code: ERR_BUSY,
                            consumed: true,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                };

                let mut rx = guard.take_receiver().unwrap();
                let mut probe_buf = [0u8; 1];

                let storage = state.storage.clone();
                let max_scan = state.cfg.max_scan_rows;
                let wait_cancel = QueryCancelHandle::new();
                let wait_cancel_bg = Arc::clone(&wait_cancel);
                let init_task = tokio::spawn(async move {
                    let _permit = wait_init_permit;
                    storage
                        .check_wait_initial_cancellable(
                            r.locator,
                            r.cursor,
                            max_scan,
                            Some(wait_cancel_bg),
                        )
                        .await
                });

                // Listen concurrently to initial DB check, live APPEND wakeup (`&mut rx`),
                // ownership health loss, client disconnect (`tls.read`), and shutdown — cancelling
                // the underlying SQLite/PG query immediately whenever we exit early!
                let mut early_wake: Option<u64> = None;
                let mut init_err: Option<u8> = None;

                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        wait_cancel.cancel();
                        drop(guard);
                        return Ok(());
                    }
                    _ = wait_for_ownership_unhealthy(&mut wait_own_rx, wait_start_epoch) => {
                        wait_cancel.cancel();
                        init_err = Some(ERR_BUSY);
                    }
                    wake = &mut rx => {
                        wait_cancel.cancel();
                        if let Ok(latest_seq) = wake {
                            early_wake = Some(latest_seq);
                        }
                    }
                    init_res = timeout_at(wait_deadline, init_task) => {
                        match init_res {
                            Err(_) => {
                                wait_cancel.cancel();
                                // Check if an APPEND notification arrived right before deadline;
                                // otherwise initial DB check NEVER finished, so return ERR_BUSY (never false TIMEOUT!).
                                if let Ok(latest_seq) = rx.try_recv() {
                                    early_wake = Some(latest_seq);
                                } else {
                                    init_err = Some(ERR_BUSY);
                                }
                            }
                            Ok(Ok(Ok(Some(latest_seq)))) => {
                                early_wake = Some(latest_seq);
                            }
                            Ok(Ok(Ok(None))) => {}
                            Ok(Ok(Err(StorageError::ClockAnomaly | StorageError::Cancelled))) => {
                                init_err = Some(ERR_BUSY);
                            }
                            _ => {
                                init_err = Some(ERR_INTERNAL);
                            }
                        }
                    }
                    read_res = tls.read(&mut probe_buf) => {
                        wait_cancel.cancel();
                        drop(guard);
                        let _ = read_res;
                        return Ok(());
                    }
                }

                if let Some(latest_seq) = early_wake {
                    drop(guard);
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::WaitResult {
                            status: WAIT_STATUS_WAKE,
                            latest_sequence: latest_seq,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }
                if let Some(code) = init_err {
                    drop(guard);
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::Error {
                            code,
                            consumed: true,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }

                if tokio::time::Instant::now() >= wait_deadline {
                    drop(guard);
                    let (status, latest_sequence) = match rx.try_recv() {
                        Ok(seq) => (WAIT_STATUS_WAKE, seq),
                        Err(_) => (WAIT_STATUS_TIMEOUT, 0),
                    };
                    write_resp_deadline(
                        &mut tls,
                        &ServerResponse::WaitResult {
                            status,
                            latest_sequence,
                        },
                        write_dl,
                    )
                    .await?;
                    continue;
                }

                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        drop(guard);
                        return Ok(());
                    }
                    _ = wait_for_ownership_unhealthy(&mut wait_own_rx, wait_start_epoch) => {
                        drop(guard);
                        write_resp_deadline(
                            &mut tls,
                            &ServerResponse::Error {
                                code: ERR_BUSY,
                                consumed: true,
                            },
                            write_dl,
                        )
                        .await?;
                    }
                    res = timeout_at(wait_deadline, rx) => {
                        drop(guard);
                        match res {
                            Ok(Ok(latest_sequence)) => {
                                write_resp_deadline(
                                    &mut tls,
                                    &ServerResponse::WaitResult {
                                        status: WAIT_STATUS_WAKE,
                                        latest_sequence,
                                    },
                                    write_dl,
                                ).await?;
                            }
                            _ => {
                                write_resp_deadline(
                                    &mut tls,
                                    &ServerResponse::WaitResult {
                                        status: WAIT_STATUS_TIMEOUT,
                                        latest_sequence: 0,
                                    },
                                    write_dl,
                                ).await?;
                            }
                        }
                    }
                    read_res = tls.read(&mut probe_buf) => {
                        drop(guard);
                        let _ = read_res;
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn read_exact_with_idle_timeout<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    idle: Duration,
) -> std::io::Result<()> {
    let mut offset = 0;
    while offset < buf.len() {
        let n = timeout(idle, reader.read(&mut buf[offset..]))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "upload idle timeout")
            })??;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short upload",
            ));
        }
        offset += n;
    }
    Ok(())
}

#[cfg(test)]
mod quota_tests {
    use super::*;

    #[test]
    fn saturated_append_table_preserves_read_and_wait_slots() {
        let mut table = PerIpOpWindowTable::default();
        for n in 0..2048u32 {
            assert_eq!(
                table.charge(0, std::net::Ipv4Addr::from(n).into(), 0, 2),
                Some(1)
            );
        }
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        assert_eq!(table.charge(0, ip, 0, 2), None);
        assert_eq!(table.charge(0, ip, 1, 2), Some(1));
        assert_eq!(table.charge(0, ip, 2, 2), Some(1));
        assert_eq!(table.charge(1, ip, 0, 2), Some(1));
    }
}
