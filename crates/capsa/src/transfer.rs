use crate::format::{
    CapsaError, CapsaManifest, CapsaUri, ChunkSealer, KIND_DATA, KIND_MANIFEST,
    MAX_CHUNK_RECORD_BYTES, MAX_CHUNKS_PER_DROP, MAX_DROP_TOTAL_BYTES, MAX_MANIFEST_WIRE_BYTES,
    RECORD_OVERHEAD, resolve_effective_pin, sanitize_filename,
};
#[cfg(not(unix))]
use plica_relay_client::sync_parent_dir;
use plica_relay_client::wire::{
    DIR_BACKWARD, DIR_FORWARD, ERR_BUSY, READ_NEED_BUDGET_HEADER_BYTES, READ_STATUS_BOUNDARY,
    READ_STATUS_MORE, READ_STATUS_NEED_BUDGET,
};
use plica_relay_client::{RelayClientError, RelayConnection, TransferBudget};
use sha2::{Digest, Sha256};
use std::fs;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

/// Start downloads with a small 64 KiB page budget so small files pay ~60x less PoW than a 4 MiB page,
/// growing adaptively up to `min(max_read_budget, MAX_READ_PAGE_BYTES, safe_affordable_pow_budget)`.
const INITIAL_READ_PAGE_BYTES: u32 = 64 * 1024;
const MAX_READ_PAGE_BYTES: u32 = 4 * 1024 * 1024;
/// Maximum failed AEAD/non-matching/forged records tolerated per download before aborting CPU burn.
const MAX_AUTH_FAILURES_PER_DOWNLOAD: usize = 10_000;
/// Maximum total records inspected or skipped (including duplicates & `NEED_BUDGET` skips) per download.
const MAX_RECORDS_PER_DOWNLOAD: usize = 131_072;
/// Maximum non-progress forward `READ` pages (empty `MORE` pages, `NEED_BUDGET` probes/skips,
/// duplicate/invalid-only pages) per download. Valid data-progress pages are separately bounded by
/// `manifest.total_chunks <= MAX_CHUNKS_PER_DROP` (16,384), so a maximal 16,384-chunk drop on a
/// single-record-per-page Relay ALWAYS completes cleanly without tripping the page limit!
const MAX_NON_PROGRESS_PAGES: usize = 16_384;
/// Maximum consecutive adaptive page-shrink retries on stochastic PoW `BudgetExceeded`.
const MAX_SHRINK_RETRIES: u32 = 6;
/// Maximum consecutive transient backoff retries (`ERR_BUSY`, pre-`READY` disconnect, or
/// floor-budget stochastic PoW exhaustion) on the same chunk/cursor before aborting.
/// Schedule totals ~10.85s (`[50, 100, 200, 500, 1000, 3000, 6000]` ms), covering Relay's 10s
/// rate-limit window while keeping initial retries responsive.
const MAX_TRANSIENT_RETRIES: u32 = 7;
const TRANSIENT_BACKOFF_SCHEDULE_MS: [u64; 7] = [50, 100, 200, 500, 1_000, 3_000, 6_000];
/// Maximum legal Relay record encoding size Capsa will ever request (`1 MiB + 20-byte Record header`).
const MAX_CAPSA_WIRE_RECORD_BYTES: u32 = (MAX_CHUNK_RECORD_BYTES as u32) + 20;
const INFO_BACKWARD_BUDGET: u32 = 4096;
const INFO_MAX_PAGES: usize = 64;

/// Separate forward download page tracker that distinguishes valid data-progress pages
/// (naturally bounded by `manifest.total_chunks <= 16,384`) from non-progress pages
/// (empty `MORE`, `NEED_BUDGET` probes/skips, or pages with zero valid chunks).
#[derive(Debug, Clone, Default)]
pub struct DownloadPageBudget {
    progress_pages: usize,
    non_progress_pages: usize,
    max_progress_pages: usize,
    max_non_progress_pages: usize,
}

impl DownloadPageBudget {
    pub fn new(expected_chunks: u64) -> Self {
        Self {
            progress_pages: 0,
            non_progress_pages: 0,
            max_progress_pages: (expected_chunks.min(MAX_CHUNKS_PER_DROP) as usize).max(1),
            max_non_progress_pages: MAX_NON_PROGRESS_PAGES,
        }
    }

    pub fn record_progress_page(&mut self) -> Result<(), CapsaError> {
        self.progress_pages += 1;
        if self.progress_pages > self.max_progress_pages {
            return Err(CapsaError::LimitExceeded(format!(
                "exceeded maximum {} data-progress READ pages in single download",
                self.max_progress_pages
            )));
        }
        Ok(())
    }

    pub fn record_non_progress_page(&mut self) -> Result<(), CapsaError> {
        self.non_progress_pages += 1;
        if self.non_progress_pages > self.max_non_progress_pages {
            return Err(CapsaError::LimitExceeded(format!(
                "exceeded maximum {} non-progress READ pages (empty MORE / NEED_BUDGET) in single download",
                self.max_non_progress_pages
            )));
        }
        Ok(())
    }
}

/// Default overall wall-clock timeout for a single `capsa get` download (2 hours, comfortably
/// accommodating a maximal legal 16 GiB / 16,384-chunk drop with Relay rate limits & retries).
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(7200);

/// Cumulative resource budgets bounding a `capsa get` download (or shared across ALL URIs
/// in a single `capsa get --all` command via `shared_budget`).
#[derive(Debug, Clone, Default)]
pub struct DownloadBudgets {
    /// Maximum decrypted plaintext bytes written per file (clamped to V1 `MAX_DROP_TOTAL_BYTES`).
    pub max_bytes: Option<u64>,
    /// Maximum cumulative wire bytes received across all responses (including headers, duplicates,
    /// auth failures, truncated frames, and stream-discarded oversized records).
    pub max_wire_bytes: Option<u64>,
    /// Maximum cumulative HashWX PoW attempts across the download / command.
    pub max_total_pow: Option<u64>,
    /// Overall wall-clock deadline for the download / command.
    pub timeout: Option<Duration>,
    /// Optional pre-constructed shared `TransferBudget` (used by `capsa get --all` so all URIs
    /// in one command debit the EXACT same cumulative wire, PoW, and timeout ledger!).
    pub shared_budget: Option<Arc<TransferBudget>>,
}

fn map_relay_err(e: RelayClientError) -> CapsaError {
    match e {
        RelayClientError::TransferBudgetExceeded(msg) => CapsaError::LimitExceeded(msg),
        other => CapsaError::Relay(other),
    }
}

/// Construct a command-level `Arc<TransferBudget>` from [`DownloadBudgets`] (shared across
/// multiple URIs in `capsa get --all` or used directly for a single URI).
pub fn build_transfer_budget(
    budgets: &DownloadBudgets,
    byte_cap: u64,
    max_pow_attempts: u64,
) -> Result<(Arc<TransferBudget>, std::time::Instant), CapsaError> {
    if let Some(ref existing) = budgets.shared_budget {
        let dl = existing
            .deadline()
            .unwrap_or_else(|| std::time::Instant::now() + DEFAULT_DOWNLOAD_TIMEOUT);
        existing.check().map_err(map_relay_err)?;
        return Ok((Arc::clone(existing), dl));
    }
    let default_wire_cap = byte_cap
        .saturating_mul(2)
        .saturating_add(16 * 1024 * 1024)
        .max(64 * 1024 * 1024)
        .min(MAX_DROP_TOTAL_BYTES.saturating_mul(2));
    let wire_cap = budgets.max_wire_bytes.unwrap_or(default_wire_cap);
    let default_pow_cap = max_pow_attempts.saturating_mul(64).max(50_000_000);
    let pow_cap = budgets.max_total_pow.unwrap_or(default_pow_cap);
    let timeout_dur = budgets.timeout.unwrap_or(DEFAULT_DOWNLOAD_TIMEOUT);
    let deadline = std::time::Instant::now()
        .checked_add(timeout_dur)
        .ok_or_else(|| {
            CapsaError::LimitExceeded(format!(
                "invalid --timeout duration ({}s): exceeds monotonic clock range",
                timeout_dur.as_secs()
            ))
        })?;
    Ok((
        TransferBudget::new(wire_cap, pow_cap, Some(deadline)),
        deadline,
    ))
}

async fn connect_budgeted(
    relay: &str,
    pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    budget: Option<&Arc<TransferBudget>>,
) -> Result<RelayConnection, CapsaError> {
    if let Some(b) = budget {
        b.check().map_err(map_relay_err)?;
    }
    let deadline = budget.and_then(|b| b.deadline());
    let mut conn = RelayConnection::connect_with_deadline(relay, pin, max_pow_attempts, deadline)
        .await
        .map_err(map_relay_err)?;
    if let Some(b) = budget {
        conn.set_transfer_budget(Arc::clone(b));
    }
    Ok(conn)
}

/// Clamp the next `READ` wire budget to remaining cumulative `TransferBudget` BEFORE issuing the
/// request so a single oversized `READ` can never exceed `--max-wire-bytes`.
///
/// A Relay `READ_RESULT` frame is mutually exclusively either:
/// - `NEED_BUDGET` (`READ_NEED_BUDGET_HEADER_BYTES = 26` B, 0 records), OR
/// - `MORE`/`BOUNDARY` (`READ_RESULT_HEADER_BYTES = 18` B + up to `budget` B of record payloads).
///
/// Therefore the exact worst-case wire footprint for `READ(budget = B)` is `max(26, 18 + B)`.
fn clamp_read_budget_to_remaining(
    requested: u32,
    min_required: u32,
    budget: Option<&Arc<TransferBudget>>,
) -> Result<u32, CapsaError> {
    let Some(b) = budget else {
        return Ok(requested);
    };
    b.check().map_err(map_relay_err)?;
    if b.remaining_pow() == 0 {
        return Err(CapsaError::LimitExceeded(
            "cumulative PoW attempt budget exhausted".into(),
        ));
    }
    let need_budget_frame = READ_NEED_BUDGET_HEADER_BYTES as u64;
    let ok_header = plica_relay_client::wire::READ_RESULT_HEADER_BYTES as u64;
    let rem = b.remaining_wire();
    if rem < need_budget_frame {
        return Err(CapsaError::LimitExceeded(format!(
            "download exceeded cumulative wire byte budget (remaining {rem} B < {need_budget_frame} B minimum READ_RESULT frame)"
        )));
    }
    let avail_for_records = rem - ok_header;
    if (min_required as u64) > avail_for_records {
        return Err(CapsaError::LimitExceeded(format!(
            "download exceeded cumulative wire byte budget (need {} B for {min_required} B records, remaining {rem} B)",
            ok_header
                .saturating_add(min_required as u64)
                .max(need_budget_frame)
        )));
    }
    Ok((requested as u64).min(avail_for_records).max(1) as u32)
}

/// A PARAMS refresh or a price retry may have spent part of either balance.
/// Recompute the affordable page from the current quote. Never walk one byte at a time.
fn replan_read(
    conn: &RelayConnection,
    previous: u32,
    minimum: u32,
    budget: Option<&Arc<TransferBudget>>,
    error: RelayClientError,
) -> Result<u32, CapsaError> {
    let Some(b) = budget else {
        return Err(map_relay_err(error));
    };
    let wire = clamp_read_budget_to_remaining(previous, minimum, budget)?;
    let next = conn.max_affordable_read_budget_for_cap(wire, wire, b.remaining_pow());
    if next < minimum || next >= previous {
        return Err(map_relay_err(error));
    }
    Ok(next)
}

/// Shared floor-reaching shrink decision for BOTH forward and reverse `READ`:
/// halves from the ACTUAL transmitted `eff_budget` for up to `MAX_SHRINK_RETRIES` steps,
/// and if still above `min_required`, drops directly to `min_required` so every path reaches
/// the specification floor (`min_required` or `1`) per CAPSA.md §5.2!
fn next_shrunk_read_budget(
    eff_budget: u32,
    min_required: u32,
    shrink_retries: &mut u32,
) -> Option<u32> {
    let floor = min_required.max(1);
    if eff_budget <= floor {
        return None;
    }
    if *shrink_retries < MAX_SHRINK_RETRIES
        && let Some(smaller) = shrink_page_budget(eff_budget, floor)
    {
        *shrink_retries += 1;
        return Some(smaller);
    }
    *shrink_retries = MAX_SHRINK_RETRIES;
    Some(floor)
}

/// Shared bounded backoff + optional reconnect helper used across upload, Manifest probe,
/// and forward download (respecting both caller `cancel` AND any cumulative `TransferBudget`).
#[allow(clippy::too_many_arguments)]
async fn backoff_and_maybe_reconnect(
    conn: &mut RelayConnection,
    relay: &str,
    pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    attempt: u32,
    do_sleep: bool,
    need_reconnect: bool,
    cancel: Option<&Arc<AtomicBool>>,
    budget: Option<&Arc<TransferBudget>>,
) -> Result<(), CapsaError> {
    if let Some(b) = budget {
        b.check().map_err(map_relay_err)?;
    }
    if do_sleep {
        sleep_backoff_cancellable(attempt, cancel).await?;
        if let Some(b) = budget {
            b.check().map_err(map_relay_err)?;
        }
    }
    if need_reconnect {
        *conn = connect_budgeted(relay, pin, max_pow_attempts, budget).await?;
    }
    Ok(())
}

fn is_transient_busy(err: &RelayClientError) -> bool {
    matches!(err, RelayClientError::RelayError { code: ERR_BUSY, .. })
}

/// True when actual random PoW searching exhausted attempts (`Pow(BudgetExceeded)`), while
/// nominal workload WAS affordable (distinct from `PowBudgetExceeded` where the quoted workload
/// itself exceeds `max_pow_attempts`).
fn is_stochastic_pow_miss(err: &RelayClientError) -> bool {
    RelayConnection::is_pow_exhausted(err)
        && !matches!(err, RelayClientError::PowBudgetExceeded { .. })
}

async fn sleep_backoff_cancellable(
    attempt: u32,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(), CapsaError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(CapsaError::Io(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "cancelled",
        )));
    }
    let base_delay_ms = TRANSIENT_BACKOFF_SCHEDULE_MS
        [(attempt as usize).min(TRANSIENT_BACKOFF_SCHEDULE_MS.len() - 1)];
    // Add up to +25% randomized jitter so synchronized clients do not stampede Relay windows.
    let jitter_span = (base_delay_ms / 4).max(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let delay_ms = base_delay_ms.saturating_add(nanos % jitter_span);
    let step = Duration::from_millis(25);
    let mut waited = Duration::ZERO;
    let total = Duration::from_millis(delay_ms);
    while waited < total {
        let slice = (total - waited).min(step);
        tokio::time::sleep(slice).await;
        waited += slice;
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CapsaError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }
    }
    Ok(())
}

/// Compute the maximum number of data chunks whose resulting per-chunk-hashed Manifest still fits
/// within the Relay's `max_record_len` (and Capsa V1's `MAX_CHUNKS_PER_DROP`).
pub fn max_chunks_for_relay_limit(
    max_record_len: u32,
    filename_utf8_len: usize,
) -> Result<u64, CapsaError> {
    let fixed_wire = RECORD_OVERHEAD + 50 + filename_utf8_len;
    let cap = (max_record_len as usize).min(MAX_CHUNK_RECORD_BYTES);
    if cap < fixed_wire {
        return Err(CapsaError::RelayLimit(format!(
            "relay max_record_len ({max_record_len}) cannot fit a manifest ({fixed_wire} bytes minimum)"
        )));
    }
    Ok((((cap - fixed_wire) / 32) as u64).min(MAX_CHUNKS_PER_DROP))
}

/// Deterministic adaptive page-budget step: doubles `current_page` up to `safe_affordable.min(max_page_cap)`,
/// never exceeding the caller's PoW safety ceiling.
pub fn compute_adaptive_page_budget(
    current_page: u32,
    safe_affordable: u32,
    max_page_cap: u32,
) -> u32 {
    let ceiling = safe_affordable.min(max_page_cap).max(1);
    if current_page < ceiling {
        current_page.saturating_mul(2).min(ceiling)
    } else {
        ceiling
    }
}

/// Deterministic page-budget shrink on stochastic PoW `BudgetExceeded`:
/// halves `current_budget` down toward `min_required`, returning `None` once already at `min_required`.
pub fn shrink_page_budget(current_budget: u32, min_required: u32) -> Option<u32> {
    let floor = min_required.max(1);
    if current_budget <= floor {
        return None;
    }
    Some((current_budget / 2).max(floor))
}

#[derive(Debug, Clone)]
pub struct PutResult {
    pub uri: CapsaUri,
    pub total_bytes: u64,
    pub data_chunks: u64,
    pub sha256: [u8; 32],
    /// Earliest `expires_at` across all uploaded chunks + manifest (conservative effective drop expiry).
    pub expires_at: u64,
    pub filename: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InfoResult {
    pub manifest: CapsaManifest,
    pub expires_at: u64,
}

/// RAII temporary file guard that unconditionally removes the temp file on drop unless disarmed,
/// ensuring errors (including `sync_all()`), panics, or async cancellation never leave plaintext files behind.
///
/// On Unix, all directory operations (`openat`, `linkat`/`renameat`, `unlinkat`, `fsync`) operate
/// strictly through a single pinned directory fd opened once at download start, eliminating path
/// TOCTOU races between verification and publication!
#[cfg(unix)]
struct TempFileGuard {
    dir_fd: std::os::fd::OwnedFd,
    dir_id: (libc::dev_t, libc::ino_t),
    tmp_name: Option<std::ffi::CString>,
}

#[cfg(unix)]
impl TempFileGuard {
    fn create_private(dir: &Path) -> std::io::Result<(Self, fs::File)> {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let dir_c = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "NUL byte in directory path",
            )
        })?;
        let raw_dir_fd = unsafe {
            libc::open(
                dir_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw_dir_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let dir_fd = unsafe { OwnedFd::from_raw_fd(raw_dir_fd) };

        let mut dir_stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_fd.as_raw_fd(), &mut dir_stat) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let dir_id = (dir_stat.st_dev, dir_stat.st_ino);

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name_str = format!(".capsa.tmp.{}.{seq}", std::process::id());
        let tmp_c = CString::new(tmp_name_str.as_bytes()).expect("ASCII temp name has no NUL");

        let raw_file_fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                tmp_c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_file_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let file = unsafe { fs::File::from_raw_fd(raw_file_fd) };
        Ok((
            Self {
                dir_fd,
                dir_id,
                tmp_name: Some(tmp_c),
            },
            file,
        ))
    }

    /// Verify directly against the pinned `dir_fd`'s `(st_dev, st_ino)` identity (without relying
    /// on two separate path `canonicalize()` calls) that `dest_parent` refers to the EXACT same
    /// open directory object before publishing.
    fn verify_parent_matches(&self, dest_parent: &Path, dest: &Path) -> Result<(), CapsaError> {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(dest_parent)?;
        if (meta.dev() as libc::dev_t, meta.ino() as libc::ino_t) != self.dir_id {
            return Err(CapsaError::InvalidFilename(format!(
                "resolved destination '{}' parent does not match pinned target directory fd",
                dest.display()
            )));
        }
        Ok(())
    }

    fn commit_basename(
        mut self,
        file_name: &std::ffi::OsStr,
        display_dest: &Path,
        force: bool,
    ) -> Result<(), CapsaError> {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;

        let tmp_c = self
            .tmp_name
            .as_ref()
            .expect("temp guard name present")
            .clone();
        let dest_c = CString::new(file_name.as_bytes())
            .map_err(|_| CapsaError::InvalidFilename(display_dest.display().to_string()))?;

        if force {
            let rc = unsafe {
                libc::renameat(
                    self.dir_fd.as_raw_fd(),
                    tmp_c.as_ptr(),
                    self.dir_fd.as_raw_fd(),
                    dest_c.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(CapsaError::Io(std::io::Error::last_os_error()));
            }
            self.tmp_name = None;
        } else {
            let rc = unsafe {
                libc::linkat(
                    self.dir_fd.as_raw_fd(),
                    tmp_c.as_ptr(),
                    self.dir_fd.as_raw_fd(),
                    dest_c.as_ptr(),
                    0,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    return Err(CapsaError::FileExists(display_dest.display().to_string()));
                }
                return Err(CapsaError::Io(err));
            }
            // Destination is now published; disarm guard before removing temp link.
            self.tmp_name = None;
            let unlink_rc = unsafe { libc::unlinkat(self.dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
            if unlink_rc != 0 {
                let err = std::io::Error::last_os_error();
                eprintln!(
                    "warning: published '{}' but failed to unlink temporary hard link: {err}",
                    display_dest.display()
                );
            }
        }

        let rc = unsafe { libc::fsync(self.dir_fd.as_raw_fd()) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(CapsaError::PostCommitSyncFailed {
                path: display_dest.display().to_string(),
                source: err,
            });
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        if let Some(ref tmp_c) = self.tmp_name {
            let _ = unsafe { libc::unlinkat(self.dir_fd.as_raw_fd(), tmp_c.as_ptr(), 0) };
        }
    }
}

#[cfg(not(unix))]
struct TempFileGuard {
    path: Option<PathBuf>,
}

#[cfg(not(unix))]
impl TempFileGuard {
    fn create_private(dir: &Path) -> std::io::Result<(Self, fs::File)> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".capsa.tmp.{}.{seq}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        let file = opts.open(&tmp_path)?;
        Ok((
            Self {
                path: Some(tmp_path),
            },
            file,
        ))
    }

    fn commit(mut self, dest: &Path, force: bool) -> Result<(), CapsaError> {
        let tmp_path = self.path.as_ref().expect("temp guard path present").clone();
        if force {
            fs::rename(&tmp_path, dest).map_err(CapsaError::Io)?;
            self.path = None;
        } else {
            match fs::hard_link(&tmp_path, dest) {
                Ok(()) => {
                    self.path = None;
                    let _ = fs::remove_file(&tmp_path);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(CapsaError::FileExists(dest.display().to_string()));
                }
                Err(e) => return Err(CapsaError::Io(e)),
            }
        }
        sync_parent_dir(dest).map_err(|source| CapsaError::PostCommitSyncFailed {
            path: dest.display().to_string(),
            source,
        })?;
        Ok(())
    }
}

#[cfg(not(unix))]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Read up to `buf.len()` bytes until EOF or full buffer (handles partial reads from pipes/STDIN).
fn read_full_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Helper: append a sealed chunk with bounded exponential backoff retry ONLY on safe transient
/// failures (`is_pre_ready_transport_failure`, `ERR_BUSY`, or stochastic PoW `BudgetExceeded` miss).
/// NEVER retries `UploadUncertain` (post-`READY` transport drop / timeout), preserving uncertain commit semantics!
#[allow(clippy::too_many_arguments)]
async fn append_with_retry(
    conn: &mut RelayConnection,
    relay: &str,
    pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    locator: [u8; 32],
    sealed: &[u8],
    ttl_secs: u64,
    cancel: Option<&Arc<AtomicBool>>,
) -> Result<(u64, u64), CapsaError> {
    let mut attempt = 0u32;
    // Share ONE per-chunk PoW attempt budget across all retries and reconnects so retrying
    // a stochastic miss can NEVER silently multiply `--max-pow` by `MAX_TRANSIENT_RETRIES + 1`!
    let mut chunk_pow_remaining = max_pow_attempts;
    loop {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CapsaError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }
        if chunk_pow_remaining == 0 {
            return Err(CapsaError::Relay(RelayClientError::PowBudgetExceeded {
                needed: 1,
                max: max_pow_attempts,
            }));
        }
        conn.set_max_pow_attempts(chunk_pow_remaining);
        let pow_before = conn.total_pow_attempts();
        let res = conn
            .append_with_cancel(locator, sealed, ttl_secs, cancel.cloned())
            .await;
        let used = conn.total_pow_attempts().saturating_sub(pow_before);
        chunk_pow_remaining = chunk_pow_remaining.saturating_sub(used);
        match res {
            Ok(res) => {
                conn.set_max_pow_attempts(max_pow_attempts);
                return Ok(res);
            }
            Err(e)
                if attempt < MAX_TRANSIENT_RETRIES
                    && chunk_pow_remaining > 0
                    && (e.is_pre_ready_transport_failure() || is_transient_busy(&e)) =>
            {
                let need_reconnect = conn.is_invalidated() || e.is_pre_ready_transport_failure();
                let do_sleep = is_transient_busy(&e) || attempt > 0;
                backoff_and_maybe_reconnect(
                    conn,
                    relay,
                    pin,
                    chunk_pow_remaining,
                    attempt,
                    do_sleep,
                    need_reconnect,
                    cancel,
                    None,
                )
                .await?;
                attempt += 1;
            }
            Err(e) => {
                conn.set_max_pow_attempts(max_pow_attempts);
                return Err(map_relay_err(e));
            }
        }
    }
}

/// Stream-encrypt and upload any `Read` source (file or STDIN pipe) to a Relay V1 server
/// using a freshly generated 256-bit random URI key.
/// Returns the earliest `expires_at` across all uploaded chunks + manifest.
pub async fn put_stream<R: Read>(
    reader: R,
    relay: &str,
    pin: Option<[u8; 32]>,
    ttl_secs: u64,
    filename: Option<String>,
    max_pow_attempts: u64,
) -> Result<PutResult, CapsaError> {
    put_stream_with_options(
        reader,
        None,
        relay,
        pin,
        ttl_secs,
        filename,
        max_pow_attempts,
        None,
    )
    .await
}

/// Stream-encrypt and upload with an optional known byte length (`known_size`) so oversized files
/// fail immediately BEFORE paying PoW/bandwidth for chunk 0! For unknown-length streams, stops
/// immediately before sealing/uploading the first chunk whose Manifest would exceed `max_record_len`.
pub async fn put_stream_with_size<R: Read>(
    reader: R,
    known_size: Option<u64>,
    relay: &str,
    pin: Option<[u8; 32]>,
    ttl_secs: u64,
    filename: Option<String>,
    max_pow_attempts: u64,
) -> Result<PutResult, CapsaError> {
    put_stream_with_options(
        reader,
        known_size,
        relay,
        pin,
        ttl_secs,
        filename,
        max_pow_attempts,
        None,
    )
    .await
}

async fn poll_cancel_flag(cancel: Option<&Arc<AtomicBool>>) {
    let Some(flag) = cancel else {
        std::future::pending::<()>().await;
        return;
    };
    while !flag.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Explicit event protocol for background upload reader threads so unexpected channel closure
/// (thread panic/abort) is NEVER mistaken for a clean EOF and can never commit a truncated file!
enum UploadStreamEvent {
    Chunk(Vec<u8>),
    Done,
    Err(std::io::Error),
}

enum UploadChunkSource<'a, R: Read> {
    Sync {
        reader: &'a mut R,
        buf: Vec<u8>,
    },
    Async {
        rx: tokio::sync::mpsc::Receiver<UploadStreamEvent>,
    },
}

/// Shared upload core used by BOTH `put_stream_with_options` (borrowing `&mut R`) and
/// `put_stream_cancellable` (decoupled background OS reader thread for instant Ctrl-C on pipes).
#[allow(clippy::too_many_arguments)]
async fn put_with_source<'a, R: Read + 'a, F>(
    known_size: Option<u64>,
    relay: &str,
    pin: Option<[u8; 32]>,
    ttl_secs: u64,
    filename: Option<String>,
    max_pow_attempts: u64,
    cancel: Option<Arc<AtomicBool>>,
    build_source: F,
) -> Result<PutResult, CapsaError>
where
    F: FnOnce(usize) -> Result<UploadChunkSource<'a, R>, CapsaError>,
{
    if ttl_secs == 0 {
        return Err(CapsaError::RelayLimit("TTL must be >= 1s".into()));
    }
    let clean_name = match filename {
        Some(ref raw) => Some(
            crate::format::sanitize_filename(raw)
                .ok_or_else(|| CapsaError::InvalidFilename(raw.clone()))?,
        ),
        None => None,
    };

    let mut sealer = ChunkSealer::create_drop(relay.to_string(), pin)?;
    let locator = sealer.locator();

    let mut conn = RelayConnection::connect(relay, pin, max_pow_attempts).await?;
    let limits = conn.server_limits().await?;
    if ttl_secs > limits.max_ttl {
        return Err(CapsaError::RelayLimit(format!(
            "requested TTL {ttl_secs}s exceeds relay max_ttl {}s",
            limits.max_ttl
        )));
    }
    if (limits.max_record_len as usize) < 1024 {
        return Err(CapsaError::RelayLimit(format!(
            "relay max_record_len {} is too small for capsa",
            limits.max_record_len
        )));
    }

    let chunk_record_cap = (limits.max_record_len as usize).min(MAX_CHUNK_RECORD_BYTES);
    let chunk_plain_max = chunk_record_cap - RECORD_OVERHEAD;
    let name_len = clean_name.as_deref().map_or(0, str::len);
    let max_chunks_for_relay = max_chunks_for_relay_limit(limits.max_record_len, name_len)?;
    if let Some(total_len) = known_size {
        let needed_chunks = total_len.div_ceil(chunk_plain_max as u64);
        if needed_chunks > max_chunks_for_relay {
            return Err(CapsaError::RelayLimit(format!(
                "file size ({total_len} bytes -> {needed_chunks} chunks) exceeds relay manifest chunk capacity ({max_chunks_for_relay} chunks at max_record_len={})",
                limits.max_record_len
            )));
        }
    }

    let mut source = build_source(chunk_plain_max)?;
    let mut hasher = Sha256::new();
    let mut chunk_hashes: Vec<[u8; 32]> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut earliest_expires_at: Option<u64> = None;

    loop {
        let maybe_chunk: Option<Vec<u8>> = match &mut source {
            UploadChunkSource::Sync { reader, buf } => {
                if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(CapsaError::Io(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "cancelled",
                    )));
                }
                let n = read_full_chunk(reader, buf)?;
                if n == 0 {
                    None
                } else {
                    Some(buf[..n].to_vec())
                }
            }
            UploadChunkSource::Async { rx } => {
                let item = tokio::select! {
                    item = rx.recv() => item,
                    _ = poll_cancel_flag(cancel.as_ref()) => {
                        return Err(CapsaError::Io(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "cancelled",
                        )));
                    }
                };
                match item {
                    Some(UploadStreamEvent::Chunk(c)) => Some(c),
                    Some(UploadStreamEvent::Done) => None,
                    Some(UploadStreamEvent::Err(e)) => return Err(CapsaError::Io(e)),
                    None => {
                        return Err(CapsaError::Incomplete(
                            "upload input reader terminated unexpectedly before EOF; refusing to publish incomplete manifest"
                                .into(),
                        ));
                    }
                }
            }
        };
        let Some(chunk) = maybe_chunk else {
            break;
        };
        if sealer.data_chunks_sealed() >= max_chunks_for_relay {
            return Err(CapsaError::RelayLimit(format!(
                "input stream exceeds relay manifest chunk capacity ({max_chunks_for_relay} chunks at max_record_len={}); aborting before uploading over-limit chunk",
                limits.max_record_len
            )));
        }
        hasher.update(&chunk);
        chunk_hashes.push(Sha256::digest(&chunk).into());
        let sealed = sealer.seal_next_data(&chunk)?;
        let (_seq, exp) = append_with_retry(
            &mut conn,
            relay,
            pin,
            max_pow_attempts,
            locator,
            &sealed,
            ttl_secs,
            cancel.as_ref(),
        )
        .await?;
        earliest_expires_at = Some(earliest_expires_at.map_or(exp, |cur| cur.min(exp)));
        total_bytes = total_bytes.saturating_add(chunk.len() as u64);
    }

    if let Some(expected_len) = known_size
        && total_bytes != expected_len
    {
        return Err(CapsaError::Incomplete(format!(
            "input file size changed during upload (expected {expected_len} bytes, read {total_bytes} bytes); refusing to publish inconsistent manifest"
        )));
    }

    let data_chunks = sealer.data_chunks_sealed();
    let sha256: [u8; 32] = hasher.finalize().into();
    let manifest = CapsaManifest {
        total_bytes,
        total_chunks: data_chunks,
        sha256,
        filename: clean_name.clone(),
        chunk_hashes,
    };
    let (sealed_manifest, uri) = sealer.seal_final_manifest(&manifest)?;
    if sealed_manifest.len() > limits.max_record_len as usize {
        return Err(CapsaError::RelayLimit(format!(
            "encoded manifest ({} bytes) exceeds relay max_record_len ({})",
            sealed_manifest.len(),
            limits.max_record_len
        )));
    }
    let (_seq, manifest_exp) = append_with_retry(
        &mut conn,
        relay,
        pin,
        max_pow_attempts,
        locator,
        &sealed_manifest,
        ttl_secs,
        cancel.as_ref(),
    )
    .await?;
    let effective_expires_at = earliest_expires_at.map_or(manifest_exp, |e| e.min(manifest_exp));
    // Compare against the Relay's own commit clock (`manifest_exp - ttl_secs`) rather than client
    // local wall clock so a fast client clock never falsely rejects a still-valid upload!
    let relay_commit_now = manifest_exp.saturating_sub(ttl_secs);
    if effective_expires_at <= relay_commit_now {
        return Err(CapsaError::Incomplete(format!(
            "earliest uploaded chunk already expired on relay (earliest_expires_at={effective_expires_at} <= relay_now={relay_commit_now}); refusing to publish unusable URI"
        )));
    }

    Ok(PutResult {
        uri,
        total_bytes,
        data_chunks,
        sha256,
        expires_at: effective_expires_at,
        filename: clean_name,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn put_stream_with_options<R: Read>(
    mut reader: R,
    known_size: Option<u64>,
    relay: &str,
    pin: Option<[u8; 32]>,
    ttl_secs: u64,
    filename: Option<String>,
    max_pow_attempts: u64,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<PutResult, CapsaError> {
    put_with_source(
        known_size,
        relay,
        pin,
        ttl_secs,
        filename,
        max_pow_attempts,
        cancel,
        |chunk_plain_max| {
            Ok(UploadChunkSource::Sync {
                reader: &mut reader,
                buf: vec![0u8; chunk_plain_max],
            })
        },
    )
    .await
}

/// Async-cancellable upload variant for CLI/piped STDIN streams: reads blocking chunks on a
/// detached OS thread (NOT `tokio::task::spawn_blocking`, so Tokio runtime shutdown never hangs
/// waiting on a blocked pipe!) feeding a bounded 2-chunk channel with explicit `Done`/`Err` events
/// so thread spawn failures or abnormal termination can NEVER commit a truncated manifest!
#[allow(clippy::too_many_arguments)]
pub async fn put_stream_cancellable<R: Read + Send + 'static>(
    mut reader: R,
    known_size: Option<u64>,
    relay: &str,
    pin: Option<[u8; 32]>,
    ttl_secs: u64,
    filename: Option<String>,
    max_pow_attempts: u64,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<PutResult, CapsaError> {
    let reader_cancel = cancel.clone();
    put_with_source::<std::io::Empty, _>(
        known_size,
        relay,
        pin,
        ttl_secs,
        filename,
        max_pow_attempts,
        cancel,
        move |chunk_plain_max| {
            let (tx, rx) = tokio::sync::mpsc::channel::<UploadStreamEvent>(2);
            std::thread::Builder::new()
                .name("capsa-stdin-reader".into())
                .spawn(move || {
                    let mut buf = vec![0u8; chunk_plain_max];
                    loop {
                        if reader_cancel
                            .as_ref()
                            .is_some_and(|c| c.load(Ordering::Relaxed))
                        {
                            break;
                        }
                        match read_full_chunk(&mut reader, &mut buf) {
                            Ok(0) => {
                                let _ = tx.blocking_send(UploadStreamEvent::Done);
                                break;
                            }
                            Ok(n) => {
                                if tx
                                    .blocking_send(UploadStreamEvent::Chunk(buf[..n].to_vec()))
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Err(e) => {
                                let _ = tx.blocking_send(UploadStreamEvent::Err(e));
                                break;
                            }
                        }
                    }
                })
                .map_err(CapsaError::Io)?;
            Ok(UploadChunkSource::Async { rx })
        },
    )
    .await
}

/// Shared bounded backward Manifest lookup used by BOTH `fetch_info` AND Manifest-first `get_stream`.
/// Verifies `SHA256(encoded_manifest) == uri.manifest_hash` and `chunk_index == manifest.total_chunks`.
/// Starts at an affordable PoW budget (instead of hardcoded 4 KiB) and shrinks down to `budget=1`
/// (`READ(budget=1)` -> `NEED_BUDGET` exact size) if PoW limits are tight!
#[allow(clippy::too_many_arguments)]
async fn fetch_manifest_on_conn(
    conn: &mut RelayConnection,
    keys: &crate::format::CapsaKeys,
    uri: &CapsaUri,
    effective_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    max_read_budget: u32,
    cancel: Option<&Arc<AtomicBool>>,
    transfer_budget: Option<&Arc<TransferBudget>>,
) -> Result<InfoResult, CapsaError> {
    let safe_pow_cap = (max_pow_attempts / 4).max(1);
    let cap_4k = max_read_budget.clamp(1, INFO_BACKWARD_BUDGET);
    let mut base_budget = conn
        .affordable_read_budget_for_cap(cap_4k, safe_pow_cap)
        .await
        .unwrap_or(1)
        .clamp(1, cap_4k);
    let mut budget = base_budget;
    let mut min_required_budget = 1u32;
    let mut cursor = 0u64;
    let mut hit_boundary = false;

    for _ in 0..INFO_MAX_PAGES {
        let mut transient_retries = 0u32;
        let mut shrink_retries = 0u32;
        let resp_and_budget = loop {
            // Refresh any expired cached PARAMS (consuming its 61 B wire response) BEFORE clamping
            // `eff_budget` so a stale cache never shrinks remaining wire budget mid-READ after PoW!
            if let Err(e) = conn.prices_and_limits().await {
                if transient_retries < MAX_TRANSIENT_RETRIES
                    && (is_transient_busy(&e) || e.is_pre_ready_transport_failure())
                {
                    let need_reconnect =
                        conn.is_invalidated() || e.is_pre_ready_transport_failure();
                    backoff_and_maybe_reconnect(
                        conn,
                        &uri.relay,
                        effective_pin,
                        max_pow_attempts,
                        transient_retries,
                        true,
                        need_reconnect,
                        cancel,
                        transfer_budget,
                    )
                    .await?;
                    transient_retries += 1;
                    continue;
                }
                if let Some(b) = transfer_budget {
                    b.check().map_err(map_relay_err)?;
                }
                return Err(map_relay_err(e));
            }
            let eff_budget =
                clamp_read_budget_to_remaining(budget, min_required_budget, transfer_budget)?;
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(CapsaError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "cancelled",
                )));
            }
            match conn
                .read_with_options(
                    keys.locator,
                    cursor,
                    DIR_BACKWARD,
                    eff_budget,
                    Some(MAX_CHUNK_RECORD_BYTES as u32),
                    cancel.cloned(),
                )
                .await
            {
                Ok(r) => {
                    if let Some(b) = transfer_budget {
                        b.check().map_err(map_relay_err)?;
                    }
                    break (r, eff_budget);
                }
                Err(e) if RelayConnection::is_pow_exhausted(&e) => {
                    if let Some(b) = transfer_budget {
                        b.check().map_err(map_relay_err)?;
                    }
                    if let Some(smaller) = next_shrunk_read_budget(
                        eff_budget,
                        min_required_budget,
                        &mut shrink_retries,
                    ) {
                        budget = smaller;
                        base_budget = base_budget.min(smaller);
                        continue;
                    }
                    if is_stochastic_pow_miss(&e) && transient_retries < MAX_TRANSIENT_RETRIES {
                        backoff_and_maybe_reconnect(
                            conn,
                            &uri.relay,
                            effective_pin,
                            max_pow_attempts,
                            transient_retries,
                            true,
                            true,
                            cancel,
                            transfer_budget,
                        )
                        .await?;
                        transient_retries += 1;
                        continue;
                    }
                    return Err(map_relay_err(e));
                }
                Err(e)
                    if transient_retries < MAX_TRANSIENT_RETRIES
                        && (is_transient_busy(&e) || e.is_pre_ready_transport_failure()) =>
                {
                    let need_reconnect =
                        conn.is_invalidated() || e.is_pre_ready_transport_failure();
                    backoff_and_maybe_reconnect(
                        conn,
                        &uri.relay,
                        effective_pin,
                        max_pow_attempts,
                        transient_retries,
                        true,
                        need_reconnect,
                        cancel,
                        transfer_budget,
                    )
                    .await?;
                    transient_retries += 1;
                }
                Err(e @ RelayClientError::TransferBudgetExceeded(_)) => {
                    budget =
                        replan_read(conn, eff_budget, min_required_budget, transfer_budget, e)?;
                    base_budget = base_budget.min(budget);
                    continue;
                }
                Err(e) => {
                    if let Some(b) = transfer_budget {
                        b.check().map_err(map_relay_err)?;
                    }
                    return Err(map_relay_err(e));
                }
            }
        };
        let (resp, eff_budget) = resp_and_budget;
        match resp.status {
            READ_STATUS_NEED_BUDGET => {
                // Only enlarge temporarily if the blocked record COULD be a large multi-chunk
                // Capsa V1 Manifest (<= MAX_MANIFEST_WIRE_BYTES); larger records (e.g. 1 MiB data
                // chunks or foreign blobs) are skipped immediately via `blocked_sequence`.
                // Compare against the actual transmitted `eff_budget` (NOT unclamped `budget`) so
                // a wire-cap-clamped probe returns `LimitExceeded("wire byte")` instead of skipping!
                if resp.required_bytes <= MAX_MANIFEST_WIRE_BYTES
                    && resp.required_bytes <= max_read_budget
                    && resp.required_bytes > eff_budget
                {
                    if let Some(b) = transfer_budget {
                        let needed_wire = (u64::from(resp.required_bytes)
                            + (plica_relay_client::wire::READ_RESULT_HEADER_BYTES as u64))
                            .max(READ_NEED_BUDGET_HEADER_BYTES as u64);
                        if b.remaining_wire() < needed_wire {
                            return Err(CapsaError::LimitExceeded(format!(
                                "remaining cumulative wire byte budget ({} bytes) cannot fit manifest record ({needed_wire} bytes)",
                                b.remaining_wire()
                            )));
                        }
                    }
                    budget = resp.required_bytes;
                    min_required_budget = resp.required_bytes;
                    cursor = resp.next_cursor;
                    continue;
                }
                if let Some(blocked) = resp.blocked_sequence {
                    cursor = blocked;
                    budget = base_budget;
                    min_required_budget = 1;
                    continue;
                }
                return Err(CapsaError::Incomplete("manifest not found".into()));
            }
            READ_STATUS_BOUNDARY | READ_STATUS_MORE => {
                budget = base_budget;
                min_required_budget = 1;
                for rec in resp.records {
                    if rec.payload_discarded || rec.payload.len() > MAX_CHUNK_RECORD_BYTES {
                        continue;
                    }
                    if let Ok((KIND_MANIFEST, chunk_index, pt)) = keys.open_chunk(&rec.payload) {
                        let actual_mh: [u8; 32] = Sha256::digest(&pt).into();
                        if actual_mh != uri.manifest_hash {
                            continue;
                        }
                        let manifest = CapsaManifest::decode(&pt)?;
                        if chunk_index != manifest.total_chunks {
                            continue;
                        }
                        return Ok(InfoResult {
                            manifest,
                            expires_at: rec.expires_at,
                        });
                    }
                }
                cursor = resp.next_cursor;
                if resp.status == READ_STATUS_BOUNDARY {
                    hit_boundary = true;
                    break;
                }
            }
            _ => break,
        }
    }
    if hit_boundary {
        Err(CapsaError::Incomplete(
            "no valid manifest found on relay (missing or expired)".into(),
        ))
    } else {
        Err(CapsaError::Incomplete(format!(
            "manifest not found within {INFO_MAX_PAGES}-page backward probe limit"
        )))
    }
}

/// Stream-download, decrypt, and verify a `capsa://` drop into `writer`.
/// Fetches & verifies the URI-committed tail Manifest FIRST, then validates EVERY chunk's
/// `SHA-256` against `manifest.chunk_hashes[i]` BEFORE writing a single byte to `writer`
/// (ensuring even direct STDOUT piping can NEVER emit forged bytes from another URI holder).
pub async fn get_stream<W: Write>(
    uri: &CapsaUri,
    writer: &mut W,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
) -> Result<InfoResult, CapsaError> {
    get_stream_with_limit(uri, writer, local_pin, max_pow_attempts, None).await
}

/// Stream-download with an optional local plaintext byte ceiling `max_bytes` (clamped to V1
/// protocol ceiling `MAX_DROP_TOTAL_BYTES`).
pub async fn get_stream_with_limit<W: Write>(
    uri: &CapsaUri,
    writer: &mut W,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    max_bytes: Option<u64>,
) -> Result<InfoResult, CapsaError> {
    get_stream_with_options(uri, writer, local_pin, max_pow_attempts, max_bytes, None).await
}

pub async fn get_stream_with_options<W: Write>(
    uri: &CapsaUri,
    writer: &mut W,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    max_bytes: Option<u64>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<InfoResult, CapsaError> {
    get_stream_with_budgets(
        uri,
        writer,
        local_pin,
        max_pow_attempts,
        DownloadBudgets {
            max_bytes,
            ..Default::default()
        },
        cancel,
    )
    .await
}

pub async fn get_stream_with_budgets<W: Write>(
    uri: &CapsaUri,
    writer: &mut W,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    budgets: DownloadBudgets,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<InfoResult, CapsaError> {
    get_stream_internal(
        uri,
        writer,
        local_pin,
        max_pow_attempts,
        budgets,
        cancel,
        |_| Ok(()),
    )
    .await
}

struct WatchdogGuard(Option<tokio::task::JoinHandle<()>>);
impl Drop for WatchdogGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn get_stream_internal<W: Write, F>(
    uri: &CapsaUri,
    writer: &mut W,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    budgets: DownloadBudgets,
    cancel: Option<Arc<AtomicBool>>,
    on_manifest: F,
) -> Result<InfoResult, CapsaError>
where
    F: FnOnce(&InfoResult) -> Result<(), CapsaError>,
{
    let byte_cap = budgets
        .max_bytes
        .unwrap_or(MAX_DROP_TOTAL_BYTES)
        .min(MAX_DROP_TOTAL_BYTES);
    let (transfer_budget, deadline) = build_transfer_budget(&budgets, byte_cap, max_pow_attempts)?;

    // Merge caller `cancel` with the overall download wall-clock deadline so an active PoW solve
    // or slow Relay read aborts promptly when `--timeout` expires.
    let eff_cancel = Arc::new(AtomicBool::new(
        cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)),
    ));
    let _watchdog = WatchdogGuard(Some({
        let ext = cancel.clone();
        let eff = Arc::clone(&eff_cancel);
        tokio::spawn(async move {
            loop {
                if ext.as_ref().is_some_and(|c| c.load(Ordering::Relaxed))
                    || std::time::Instant::now() >= deadline
                {
                    eff.store(true, Ordering::Relaxed);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
    }));

    let keys = uri.derive_keys();
    let effective_pin = resolve_effective_pin(&uri.relay, local_pin, uri.pin)?;

    let mut conn = connect_budgeted(
        &uri.relay,
        effective_pin,
        max_pow_attempts,
        Some(&transfer_budget),
    )
    .await?;
    let limits = conn.server_limits().await.map_err(map_relay_err)?;

    // Step 1: Fetch & verify the URI-committed tail Manifest BEFORE streaming any data bytes!
    let manifest_info = fetch_manifest_on_conn(
        &mut conn,
        &keys,
        uri,
        effective_pin,
        max_pow_attempts,
        limits.max_read_budget,
        Some(&eff_cancel),
        Some(&transfer_budget),
    )
    .await?;
    // Allow file download callers (`-O <dir>`) to reject existing destinations BEFORE paying
    // PoW/bandwidth for data chunks!
    on_manifest(&manifest_info)?;
    let manifest = manifest_info.manifest;
    let manifest_exp = manifest_info.expires_at;

    if manifest.total_chunks > MAX_CHUNKS_PER_DROP || manifest.total_bytes > byte_cap {
        return Err(CapsaError::LimitExceeded(format!(
            "manifest exceeds allowed limits (chunks={}, bytes={}, cap={byte_cap})",
            manifest.total_chunks, manifest.total_bytes
        )));
    }
    if manifest.total_chunks == 0 {
        if manifest.total_bytes != 0 {
            return Err(CapsaError::Integrity(format!(
                "zero-chunk manifest claims {} bytes",
                manifest.total_bytes
            )));
        }
        let empty_sha: [u8; 32] = Sha256::digest([]).into();
        if manifest.sha256 != empty_sha {
            return Err(CapsaError::Integrity(
                "zero-chunk manifest SHA-256 mismatch".into(),
            ));
        }
        writer.flush()?;
        return Ok(InfoResult {
            manifest,
            expires_at: manifest_exp,
        });
    }

    // Step 2: Forward stream download with per-chunk SHA-256 verification BEFORE writing to `writer`.
    // Reserve a 4x stochastic safety margin for adaptive page doubling; single-chunk `NEED_BUDGET`
    // requests may still use full `max_pow_attempts`, and stochastic `BudgetExceeded` shrinks the page.
    let safe_pow_cap = (max_pow_attempts / 4).max(1);
    let max_page_cap = limits.max_read_budget.clamp(1, MAX_READ_PAGE_BYTES);
    let safe_affordable = conn
        .affordable_read_budget_for_cap(max_page_cap, safe_pow_cap)
        .await
        .unwrap_or(max_page_cap);
    let mut page_budget = safe_affordable.clamp(1, INITIAL_READ_PAGE_BYTES);
    let mut min_required_budget = 1u32;

    let mut cursor = 0u64;
    let mut budget = page_budget;
    let mut expected_index = 0u64;
    let mut written_bytes = 0u64;
    let mut auth_failures = 0usize;
    let mut total_records_scanned = 0usize;
    let mut page_tracker = DownloadPageBudget::new(manifest.total_chunks);
    let mut shrink_retries = 0u32;
    let mut transient_retries = 0u32;
    let mut earliest_expires_at = manifest_exp;
    let mut hasher = Sha256::new();

    loop {
        // Refresh any expired cached PARAMS BEFORE computing `eff_budget` so wire budget clamping
        // accounts for the 61 B PARAMS frame before solving PoW!
        if let Err(e) = conn.prices_and_limits().await {
            if transient_retries < MAX_TRANSIENT_RETRIES
                && (is_transient_busy(&e) || e.is_pre_ready_transport_failure())
            {
                let need_reconnect = conn.is_invalidated() || e.is_pre_ready_transport_failure();
                backoff_and_maybe_reconnect(
                    &mut conn,
                    &uri.relay,
                    effective_pin,
                    max_pow_attempts,
                    transient_retries,
                    true,
                    need_reconnect,
                    Some(&eff_cancel),
                    Some(&transfer_budget),
                )
                .await?;
                transient_retries += 1;
                continue;
            }
            transfer_budget.check().map_err(map_relay_err)?;
            return Err(map_relay_err(e));
        }
        let eff_budget =
            clamp_read_budget_to_remaining(budget, min_required_budget, Some(&transfer_budget))?;
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CapsaError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }
        let resp = match conn
            .read_with_options(
                keys.locator,
                cursor,
                DIR_FORWARD,
                eff_budget,
                Some(MAX_CHUNK_RECORD_BYTES as u32),
                Some(Arc::clone(&eff_cancel)),
            )
            .await
        {
            Ok(r) => {
                transfer_budget.check().map_err(map_relay_err)?;
                shrink_retries = 0;
                transient_retries = 0;
                r
            }
            Err(e) if RelayConnection::is_pow_exhausted(&e) => {
                transfer_budget.check().map_err(map_relay_err)?;
                if let Some(smaller) =
                    next_shrunk_read_budget(eff_budget, min_required_budget, &mut shrink_retries)
                {
                    page_budget = smaller;
                    budget = smaller;
                    continue;
                }
                // Already at single-chunk floor budget: retry stochastic PoW miss with bounded
                // backoff and a fresh TLS Exporter context instead of aborting a long download!
                if is_stochastic_pow_miss(&e) && transient_retries < MAX_TRANSIENT_RETRIES {
                    backoff_and_maybe_reconnect(
                        &mut conn,
                        &uri.relay,
                        effective_pin,
                        max_pow_attempts,
                        transient_retries,
                        true,
                        true,
                        Some(&eff_cancel),
                        Some(&transfer_budget),
                    )
                    .await?;
                    transient_retries += 1;
                    continue;
                }
                return Err(map_relay_err(e));
            }
            Err(e)
                if transient_retries < MAX_TRANSIENT_RETRIES
                    && (is_transient_busy(&e) || e.is_pre_ready_transport_failure()) =>
            {
                let need_reconnect = conn.is_invalidated() || e.is_pre_ready_transport_failure();
                backoff_and_maybe_reconnect(
                    &mut conn,
                    &uri.relay,
                    effective_pin,
                    max_pow_attempts,
                    transient_retries,
                    true,
                    need_reconnect,
                    Some(&eff_cancel),
                    Some(&transfer_budget),
                )
                .await?;
                transient_retries += 1;
                continue;
            }
            Err(e @ RelayClientError::TransferBudgetExceeded(_)) => {
                budget = replan_read(
                    &conn,
                    eff_budget,
                    min_required_budget,
                    Some(&transfer_budget),
                    e,
                )?;
                page_budget = page_budget.min(budget);
                continue;
            }
            Err(e) => {
                transfer_budget.check().map_err(map_relay_err)?;
                return Err(map_relay_err(e));
            }
        };

        match resp.status {
            READ_STATUS_NEED_BUDGET => {
                page_tracker.record_non_progress_page()?;
                total_records_scanned += 1;
                if total_records_scanned > MAX_RECORDS_PER_DOWNLOAD {
                    return Err(CapsaError::LimitExceeded(format!(
                        "exceeded maximum {MAX_RECORDS_PER_DOWNLOAD} records scanned in single download"
                    )));
                }
                // Enforce local Capsa chunk size ceiling (<= 1 MiB + 20 B) so an untrusted Relay
                // cannot force arbitrarily large allocations or skip genuine data silently.
                if resp.required_bytes > MAX_CAPSA_WIRE_RECORD_BYTES {
                    if let Some(blocked) = resp.blocked_sequence {
                        cursor = blocked;
                        budget = page_budget;
                        continue;
                    }
                    return Err(CapsaError::RelayLimit(format!(
                        "record requires {} bytes exceeding capsa max chunk size {}",
                        resp.required_bytes, MAX_CAPSA_WIRE_RECORD_BYTES
                    )));
                }
                if resp.required_bytes > limits.max_read_budget {
                    return Err(CapsaError::RelayLimit(format!(
                        "record requires {} bytes exceeding relay max_read_budget {}",
                        resp.required_bytes, limits.max_read_budget
                    )));
                }
                min_required_budget = min_required_budget.max(resp.required_bytes);
                let safe_aff = conn
                    .affordable_read_budget_for_cap(max_page_cap, safe_pow_cap)
                    .await
                    .unwrap_or(max_page_cap);
                page_budget = page_budget
                    .max(resp.required_bytes)
                    .min(safe_aff.max(resp.required_bytes))
                    .min(max_page_cap);
                budget = resp.required_bytes;
                cursor = resp.next_cursor;
                continue;
            }
            READ_STATUS_BOUNDARY | READ_STATUS_MORE => {
                // Once we advance past the previously blocked record, reset `min_required_budget`
                // so an earlier large chunk does not permanently prevent shrinking for smaller chunks!
                if resp.next_cursor != cursor {
                    min_required_budget = 1;
                }
                if resp.status == READ_STATUS_MORE {
                    let safe_aff = conn
                        .affordable_read_budget_for_cap(max_page_cap, safe_pow_cap)
                        .await
                        .unwrap_or(max_page_cap);
                    page_budget = compute_adaptive_page_budget(
                        page_budget,
                        safe_aff.max(min_required_budget),
                        max_page_cap,
                    );
                }
                budget = page_budget;
                let prev_expected = expected_index;
                for rec in resp.records {
                    total_records_scanned += 1;
                    if total_records_scanned > MAX_RECORDS_PER_DOWNLOAD {
                        return Err(CapsaError::LimitExceeded(format!(
                            "exceeded maximum {MAX_RECORDS_PER_DOWNLOAD} records scanned in single download"
                        )));
                    }
                    if rec.payload_discarded || rec.payload.len() > MAX_CHUNK_RECORD_BYTES {
                        continue;
                    }
                    let Ok((kind, chunk_index, pt)) = keys.open_chunk(&rec.payload) else {
                        auth_failures += 1;
                        if auth_failures > MAX_AUTH_FAILURES_PER_DOWNLOAD {
                            return Err(CapsaError::LimitExceeded(format!(
                                "exceeded maximum {MAX_AUTH_FAILURES_PER_DOWNLOAD} unauthenticated records on locator"
                            )));
                        }
                        continue;
                    };
                    if kind != KIND_DATA {
                        auth_failures += 1;
                        if auth_failures > MAX_AUTH_FAILURES_PER_DOWNLOAD {
                            return Err(CapsaError::LimitExceeded(format!(
                                "exceeded maximum {MAX_AUTH_FAILURES_PER_DOWNLOAD} non-data records during forward download"
                            )));
                        }
                        continue;
                    }
                    if chunk_index < expected_index {
                        continue;
                    }
                    if chunk_index >= manifest.total_chunks {
                        // Extra chunk beyond manifest.total_chunks (e.g. injected by another URI holder)
                        auth_failures += 1;
                        if auth_failures > MAX_AUTH_FAILURES_PER_DOWNLOAD {
                            return Err(CapsaError::LimitExceeded(format!(
                                "exceeded maximum {MAX_AUTH_FAILURES_PER_DOWNLOAD} non-matching records on locator"
                            )));
                        }
                        continue;
                    }
                    // Verify per-chunk SHA-256 against the URI-committed Manifest BEFORE checking
                    // missing-chunk gaps or writing a single byte to `writer`!
                    let actual_chunk_sha: [u8; 32] = Sha256::digest(&pt).into();
                    if actual_chunk_sha != manifest.chunk_hashes[chunk_index as usize] {
                        auth_failures += 1;
                        if auth_failures > MAX_AUTH_FAILURES_PER_DOWNLOAD {
                            return Err(CapsaError::LimitExceeded(format!(
                                "exceeded maximum {MAX_AUTH_FAILURES_PER_DOWNLOAD} forged/non-matching chunks on locator"
                            )));
                        }
                        continue;
                    }
                    if chunk_index > expected_index {
                        return Err(CapsaError::MissingChunk {
                            expected: expected_index,
                            got: chunk_index,
                        });
                    }
                    let next_total =
                        written_bytes.checked_add(pt.len() as u64).ok_or_else(|| {
                            CapsaError::LimitExceeded("cumulative download byte overflow".into())
                        })?;
                    if next_total > manifest.total_bytes || next_total > byte_cap {
                        return Err(CapsaError::Integrity(format!(
                            "download exceeds manifest byte length ({next_total} > {})",
                            manifest.total_bytes
                        )));
                    }
                    hasher.update(&pt);
                    writer.write_all(&pt)?;
                    // Re-check cancellation and `--timeout` immediately after synchronous output
                    // writes so an interrupted/timed-out blocked pipe never completes as `verified`!
                    if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                        return Err(CapsaError::Io(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "cancelled",
                        )));
                    }
                    transfer_budget.check().map_err(map_relay_err)?;
                    written_bytes = next_total;
                    earliest_expires_at = earliest_expires_at.min(rec.expires_at);
                    expected_index += 1;

                    if expected_index == manifest.total_chunks {
                        page_tracker.record_progress_page()?;
                        if written_bytes != manifest.total_bytes {
                            return Err(CapsaError::Integrity(format!(
                                "byte length mismatch: received {written_bytes}, manifest expects {}",
                                manifest.total_bytes
                            )));
                        }
                        let actual_sha256: [u8; 32] = hasher.finalize().into();
                        if actual_sha256 != manifest.sha256 {
                            return Err(CapsaError::Integrity("SHA-256 checksum mismatch".into()));
                        }
                        writer.flush()?;
                        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                            return Err(CapsaError::Io(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "cancelled",
                            )));
                        }
                        transfer_budget.check().map_err(map_relay_err)?;
                        return Ok(InfoResult {
                            manifest,
                            expires_at: earliest_expires_at,
                        });
                    }
                }
                if expected_index > prev_expected {
                    page_tracker.record_progress_page()?;
                } else {
                    page_tracker.record_non_progress_page()?;
                }
                cursor = resp.next_cursor;
                if resp.status == READ_STATUS_BOUNDARY {
                    return Err(CapsaError::Incomplete(format!(
                        "reached end of relay locator at chunk {expected_index}/{} (missing or expired data chunks)",
                        manifest.total_chunks
                    )));
                }
            }
            other => {
                return Err(CapsaError::Incomplete(format!(
                    "unexpected READ status {other}"
                )));
            }
        }
    }
}

/// Bounded backward probe (`DIR_BACKWARD`, at most 64 pages) fetching the encrypted
/// final Manifest without downloading large data chunks. Validates `SHA256(encoded_manifest) == uri.manifest_hash`
/// and `chunk_index == manifest.total_chunks`.
pub async fn fetch_info(
    uri: &CapsaUri,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
) -> Result<InfoResult, CapsaError> {
    fetch_info_with_cancel(uri, local_pin, max_pow_attempts, None).await
}

pub async fn fetch_info_with_cancel(
    uri: &CapsaUri,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<InfoResult, CapsaError> {
    let keys = uri.derive_keys();
    let effective_pin = resolve_effective_pin(&uri.relay, local_pin, uri.pin)?;

    let mut conn = RelayConnection::connect(&uri.relay, effective_pin, max_pow_attempts).await?;
    let limits = conn.server_limits().await?;
    fetch_manifest_on_conn(
        &mut conn,
        &keys,
        uri,
        effective_pin,
        max_pow_attempts,
        limits.max_read_budget,
        cancel.as_ref(),
        None,
    )
    .await
}

/// Resolved destination metadata for unified atomic download (`-o <file>` & `-O <dir>`).
struct ResolvedDest {
    display_path: PathBuf,
    #[cfg(unix)]
    direct_basename: bool,
}

/// Unified verified atomic file download helper shared by BOTH `-o <file>` and `-O <dir>`.
/// Pre-checks `!force && target.exists()` right after Manifest verification (before streaming
/// data chunks!) while still enforcing atomic `linkat` no-clobber at final publication time.
#[allow(clippy::too_many_arguments)]
async fn download_verified_to_dir<F>(
    uri: &CapsaUri,
    parent_dir: &Path,
    resolve_dest: F,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    budgets: DownloadBudgets,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<(PathBuf, InfoResult), CapsaError>
where
    F: Fn(&InfoResult) -> Result<ResolvedDest, CapsaError>,
{
    fs::create_dir_all(parent_dir)?;
    #[cfg(not(unix))]
    let canon_parent = fs::canonicalize(parent_dir)?;
    let byte_cap = budgets
        .max_bytes
        .unwrap_or(MAX_DROP_TOTAL_BYTES)
        .min(MAX_DROP_TOTAL_BYTES);
    let (pre_budget, _) = build_transfer_budget(&budgets, byte_cap, max_pow_attempts)?;
    let effective_budgets = DownloadBudgets {
        shared_budget: Some(Arc::clone(&pre_budget)),
        ..budgets
    };
    let (guard, file) = TempFileGuard::create_private(parent_dir)?;
    let info = {
        let mut writer = BufWriter::new(file);
        let info = get_stream_internal(
            uri,
            &mut writer,
            local_pin,
            max_pow_attempts,
            effective_budgets,
            cancel.clone(),
            |manifest_info| {
                let candidate = resolve_dest(manifest_info)?;
                if !force && candidate.display_path.exists() {
                    return Err(CapsaError::FileExists(
                        candidate.display_path.display().to_string(),
                    ));
                }
                Ok(())
            },
        )
        .await?;
        let inner = writer.into_inner().map_err(|e| e.into_error())?;
        inner.sync_all()?;
        // Re-check cancellation and `--timeout` AFTER `sync_all()` and BEFORE atomic publish!
        if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CapsaError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }
        pre_budget.check().map_err(map_relay_err)?;
        info
    };
    let resolved = resolve_dest(&info)?;
    #[cfg(unix)]
    {
        if !resolved.direct_basename {
            let dest_parent = resolved
                .display_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            guard.verify_parent_matches(dest_parent, &resolved.display_path)?;
        }
        let file_name = resolved.display_path.file_name().ok_or_else(|| {
            CapsaError::InvalidFilename(resolved.display_path.display().to_string())
        })?;
        guard.commit_basename(file_name, &resolved.display_path, force)?;
    }
    #[cfg(not(unix))]
    {
        let dest_parent = resolved
            .display_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_dest_parent = fs::canonicalize(dest_parent)?;
        if canon_dest_parent != canon_parent {
            return Err(CapsaError::InvalidFilename(format!(
                "resolved destination '{}' escapes target directory '{}'",
                resolved.display_path.display(),
                parent_dir.display()
            )));
        }
        guard.commit(&resolved.display_path, force)?;
    }
    Ok((resolved.display_path, info))
}

/// Download a `capsa://` drop into an exact target file atomically:
/// writes to a `0o600` temp file with RAII cleanup, verifies full SHA-256 + manifest, then commits
/// atomically without clobbering existing files unless `force == true`.
pub async fn download_to_file_atomic(
    uri: &CapsaUri,
    dest: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
) -> Result<InfoResult, CapsaError> {
    download_to_file_atomic_with_options(uri, dest, force, local_pin, max_pow_attempts, None, None)
        .await
}

pub async fn download_to_file_atomic_with_limit(
    uri: &CapsaUri,
    dest: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    max_bytes: Option<u64>,
) -> Result<InfoResult, CapsaError> {
    download_to_file_atomic_with_options(
        uri,
        dest,
        force,
        local_pin,
        max_pow_attempts,
        max_bytes,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn download_to_file_atomic_with_options(
    uri: &CapsaUri,
    dest: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    max_bytes: Option<u64>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<InfoResult, CapsaError> {
    download_to_file_atomic_with_budgets(
        uri,
        dest,
        force,
        local_pin,
        max_pow_attempts,
        DownloadBudgets {
            max_bytes,
            ..Default::default()
        },
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn download_to_file_atomic_with_budgets(
    uri: &CapsaUri,
    dest: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    budgets: DownloadBudgets,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<InfoResult, CapsaError> {
    if !force && dest.exists() {
        return Err(CapsaError::FileExists(dest.display().to_string()));
    }
    if dest.file_name().is_none() {
        return Err(CapsaError::InvalidFilename(dest.display().to_string()));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (_, info) = download_verified_to_dir(
        uri,
        parent,
        |_| {
            Ok(ResolvedDest {
                display_path: dest.to_path_buf(),
                #[cfg(unix)]
                direct_basename: false,
            })
        },
        force,
        local_pin,
        max_pow_attempts,
        budgets,
        cancel,
    )
    .await?;
    Ok(info)
}

/// Download a `capsa://` drop into `dir`, naming the file using the sanitized basename from
/// the encrypted Manifest (falling back to `capsa-<sha256_prefix12>.bin` if unnamed).
pub async fn download_into_dir_atomic(
    uri: &CapsaUri,
    dir: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
) -> Result<(PathBuf, InfoResult), CapsaError> {
    download_into_dir_atomic_with_options(uri, dir, force, local_pin, max_pow_attempts, None, None)
        .await
}

pub async fn download_into_dir_atomic_with_limit(
    uri: &CapsaUri,
    dir: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    max_bytes: Option<u64>,
) -> Result<(PathBuf, InfoResult), CapsaError> {
    download_into_dir_atomic_with_options(
        uri,
        dir,
        force,
        local_pin,
        max_pow_attempts,
        max_bytes,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn download_into_dir_atomic_with_options(
    uri: &CapsaUri,
    dir: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    max_bytes: Option<u64>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<(PathBuf, InfoResult), CapsaError> {
    download_into_dir_atomic_with_budgets(
        uri,
        dir,
        force,
        local_pin,
        max_pow_attempts,
        DownloadBudgets {
            max_bytes,
            ..Default::default()
        },
        cancel,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn download_into_dir_atomic_with_budgets(
    uri: &CapsaUri,
    dir: &Path,
    force: bool,
    local_pin: Option<[u8; 32]>,
    max_pow_attempts: u64,
    budgets: DownloadBudgets,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<(PathBuf, InfoResult), CapsaError> {
    download_verified_to_dir(
        uri,
        dir,
        |info| {
            let file_name = match info.manifest.filename {
                Some(ref raw) => sanitize_filename(raw)
                    .ok_or_else(|| CapsaError::InvalidFilename(raw.clone()))?,
                None => format!("capsa-{}.bin", hex::encode(&info.manifest.sha256[..6])),
            };
            let display_path = dir.join(&file_name);
            Ok(ResolvedDest {
                display_path,
                #[cfg(unix)]
                direct_basename: true,
            })
        },
        force,
        local_pin,
        max_pow_attempts,
        budgets,
        cancel,
    )
    .await
}

#[cfg(test)]
mod budget_tests {
    use super::*;

    #[test]
    fn no_next_page_when_pow_is_exhausted() {
        let ledger = TransferBudget::new(u64::MAX, 1, None);
        assert_eq!(
            clamp_read_budget_to_remaining(4096, 1, Some(&ledger)).unwrap(),
            4096
        );
        ledger.pow_counter().fetch_add(1, Ordering::Relaxed);
        // The completed page can still be published, but even the smallest new READ must stop.
        ledger.check().unwrap();
        for size in [1, 4096, 4 << 20] {
            assert!(
                matches!(clamp_read_budget_to_remaining(size, 1, Some(&ledger)),Err(CapsaError::LimitExceeded(m)) if m.contains("PoW"))
            );
        }
    }
}
