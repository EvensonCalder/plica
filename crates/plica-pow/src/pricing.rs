use crate::hashwx::{HASHWX_GROUP_SIZE, HashWx, HashWxError};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;
use thiserror::Error;

/// Fixed metadata billing constant `M = 96` bytes per Relay V1 Section 5.3.
pub const METADATA_BYTES: u64 = 96;
/// Fixed-point denominator Q = 2^32.
pub const Q32_ONE: u64 = 1u64 << 32;
/// Maximum valid workload W = 2^64 (T_pow = 1).
pub const MAX_WORKLOAD: u128 = 1u128 << 64;
/// Workload threshold above which `solve_pow` automatically fans out across CPU cores.
pub const PARALLEL_POW_THRESHOLD: u128 = 20_000;
/// Nonces claimed per parallel worker batch (4 full HashWX groups = 1,852 nonces).
const PARALLEL_BATCH_NONCES: u64 = HASHWX_GROUP_SIZE * 4;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PowError {
    #[error("calculated workload exceeds 2^64 limit")]
    WorkloadOverflow,
    #[error("operation_cost must be positive")]
    ZeroOperationCost,
    #[error("PoW solving cancelled")]
    Cancelled,
    #[error("PoW solving exceeded max attempts budget")]
    BudgetExceeded,
    #[error("HashWX error: {0}")]
    HashWx(String),
}

impl From<HashWxError> for PowError {
    fn from(e: HashWxError) -> Self {
        PowError::HashWx(e.to_string())
    }
}

/// Relay V1 five Q32.32 fixed-point resource prices (40 bytes on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prices {
    pub operation_cost: u64,
    pub ingress_cost: u64,
    pub egress_cost: u64,
    pub storage_cost: u64,
    pub wait_cost: u64,
}

impl Prices {
    pub const WIRE_LEN: usize = 40;

    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut buf = [0u8; Self::WIRE_LEN];
        buf[0..8].copy_from_slice(&self.operation_cost.to_be_bytes());
        buf[8..16].copy_from_slice(&self.ingress_cost.to_be_bytes());
        buf[16..24].copy_from_slice(&self.egress_cost.to_be_bytes());
        buf[24..32].copy_from_slice(&self.storage_cost.to_be_bytes());
        buf[32..40].copy_from_slice(&self.wait_cost.to_be_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; Self::WIRE_LEN]) -> Self {
        Self {
            operation_cost: u64::from_be_bytes(buf[0..8].try_into().unwrap()),
            ingress_cost: u64::from_be_bytes(buf[8..16].try_into().unwrap()),
            egress_cost: u64::from_be_bytes(buf[16..24].try_into().unwrap()),
            storage_cost: u64::from_be_bytes(buf[24..32].try_into().unwrap()),
            wait_cost: u64::from_be_bytes(buf[32..40].try_into().unwrap()),
        }
    }

    /// Validate wire prices per RELAY.md §5.1: fixed `operation_cost` MUST be positive.
    pub fn validate(&self) -> Result<(), PowError> {
        if self.operation_cost == 0 {
            return Err(PowError::ZeroOperationCost);
        }
        Ok(())
    }

    /// Compute APPEND workload `W_append = max(1, ceil((P_o + P_i * B + P_s * (B + 96) * T) / 2^32))`.
    /// Because all terms are non-negative and valid `W <= 2^64` implies `S <= 2^96 < u128::MAX`,
    /// checked `u128` arithmetic is exact with zero overflow ambiguity.
    pub fn workload_append(&self, length: u32, ttl: u64) -> Result<u128, PowError> {
        self.validate()?;
        let s_op = self.operation_cost as u128;
        let s_in = (self.ingress_cost as u128)
            .checked_mul(length as u128)
            .ok_or(PowError::WorkloadOverflow)?;
        let billed_bytes = (length as u128) + (METADATA_BYTES as u128);
        let s_store = billed_bytes
            .checked_mul(ttl as u128)
            .and_then(|v| v.checked_mul(self.storage_cost as u128))
            .ok_or(PowError::WorkloadOverflow)?;
        let total = s_op
            .checked_add(s_in)
            .and_then(|v| v.checked_add(s_store))
            .ok_or(PowError::WorkloadOverflow)?;
        ceil_div_q32(total)
    }

    /// Compute READ workload `W_read = max(1, ceil((P_o + P_e * B) / 2^32))`.
    pub fn workload_read(&self, budget: u32) -> Result<u128, PowError> {
        self.validate()?;
        let s_op = self.operation_cost as u128;
        let s_eg = (self.egress_cost as u128)
            .checked_mul(budget as u128)
            .ok_or(PowError::WorkloadOverflow)?;
        let total = s_op.checked_add(s_eg).ok_or(PowError::WorkloadOverflow)?;
        ceil_div_q32(total)
    }

    /// Compute WAIT workload `W_wait = max(1, ceil((P_o + P_w * D) / 2^32))`.
    pub fn workload_wait(&self, duration: u32) -> Result<u128, PowError> {
        self.validate()?;
        let s_op = self.operation_cost as u128;
        let s_wait = (self.wait_cost as u128)
            .checked_mul(duration as u128)
            .ok_or(PowError::WorkloadOverflow)?;
        let total = s_op.checked_add(s_wait).ok_or(PowError::WorkloadOverflow)?;
        ceil_div_q32(total)
    }
}

/// Convert workload `W` (`1 <= W <= 2^64`) into `T_pow = floor(2^64 / W)`.
pub fn pow_threshold(workload: u128) -> Result<u128, PowError> {
    if workload == 0 || workload > MAX_WORKLOAD {
        return Err(PowError::WorkloadOverflow);
    }
    Ok(MAX_WORKLOAD / workload)
}

/// Check if HashWX output `h` satisfies `0 <= h < T_pow`.
#[inline]
pub fn hash_meets_threshold(h: u64, threshold: u128) -> bool {
    (h as u128) < threshold
}

/// Compute `C = SHA256(context || U64BE(request_seq) || operation || parameters)`.
pub fn compute_challenge(
    context: &[u8; 32],
    request_seq: u64,
    operation: u8,
    parameters: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(context);
    hasher.update(request_seq.to_be_bytes());
    hasher.update([operation]);
    hasher.update(parameters);
    hasher.finalize().into()
}

/// Compute `seed = SHA256(C || U64BE(q))` where `q = nonce / 463`.
pub fn compute_seed(challenge: &[u8; 32], q: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(challenge);
    hasher.update(q.to_be_bytes());
    hasher.finalize().into()
}

/// Verify a single PoW nonce for `(challenge, workload)` using the provided HashWX verifier.
/// When `workload == 1`, `T_pow == 2^64`, so any nonce is accepted without running HashWX.
pub fn verify_pow(
    verifier: &mut HashWx,
    challenge: &[u8; 32],
    nonce: u64,
    workload: u128,
) -> Result<bool, PowError> {
    let threshold = pow_threshold(workload)?;
    if threshold == MAX_WORKLOAD {
        return Ok(true);
    }
    let q = nonce / HASHWX_GROUP_SIZE;
    let seed = compute_seed(challenge, q);
    let prog = verifier.make(&seed);
    let h = prog.exec(nonce);
    Ok(hash_meets_threshold(h, threshold))
}

/// Result of solving a PoW challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowSolution {
    pub nonce: u64,
    pub hash: u64,
    pub attempts: u64,
    /// Strict exclusive upper bound of the nonce interval explored during this solve
    /// (`winner + 1` for single-threaded search, or `start_nonce + max_claimed_offset`
    /// for parallel search) so subsequent retries never re-test already-explored nonces.
    pub next_nonce: u64,
}

/// Solve a PoW challenge starting from `start_nonce`, optionally cancellable and bounded by `max_attempts`.
/// Automatically uses multi-threaded parallel search when `workload > PARALLEL_POW_THRESHOLD` (`20,000`).
pub fn solve_pow(
    solver: &mut HashWx,
    challenge: &[u8; 32],
    workload: u128,
    start_nonce: u64,
    max_attempts: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> Result<PowSolution, PowError> {
    solve_pow_tracked(
        solver,
        challenge,
        workload,
        start_nonce,
        max_attempts,
        cancel,
        None,
    )
}

/// Like [`solve_pow`], but also atomically accumulates exact completed HashWX attempts into
/// `attempts_counter` on EVERY exit path (success, `BudgetExceeded`, `Cancelled`, or error) so
/// callers enforcing cumulative PoW budgets never under-count aborted or timed-out solves.
pub fn solve_pow_tracked(
    solver: &mut HashWx,
    challenge: &[u8; 32],
    workload: u128,
    start_nonce: u64,
    max_attempts: Option<u64>,
    cancel: Option<&AtomicBool>,
    attempts_counter: Option<&AtomicU64>,
) -> Result<PowSolution, PowError> {
    let threshold = pow_threshold(workload)?;
    if threshold == MAX_WORKLOAD {
        if let Some(c) = attempts_counter {
            c.fetch_add(1, Ordering::Relaxed);
        }
        return Ok(PowSolution {
            nonce: start_nonce,
            hash: 0,
            attempts: 1,
            next_nonce: start_nonce.wrapping_add(1),
        });
    }

    if workload > PARALLEL_POW_THRESHOLD
        && max_attempts
            .map(|m| m >= HASHWX_GROUP_SIZE * 2)
            .unwrap_or(true)
    {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 16);
        if threads > 1 {
            return HashWxWorkerPool::global().execute(
                challenge,
                threshold,
                start_nonce,
                max_attempts,
                cancel,
                threads,
                attempts_counter,
            );
        }
    }

    let mut local_attempts = 0u64;
    let res = solve_pow_single(
        solver,
        challenge,
        threshold,
        start_nonce,
        max_attempts,
        cancel,
        None,
        &mut local_attempts,
    );
    if let Some(c) = attempts_counter {
        c.fetch_add(local_attempts, Ordering::Relaxed);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn solve_pow_single(
    solver: &mut HashWx,
    challenge: &[u8; 32],
    threshold: u128,
    start_nonce: u64,
    max_attempts: Option<u64>,
    cancel: Option<&AtomicBool>,
    stop_flag: Option<&AtomicBool>,
    attempts_out: &mut u64,
) -> Result<PowSolution, PowError> {
    let mut nonce = start_nonce;
    let mut attempts: u64 = 0;

    loop {
        let q = nonce / HASHWX_GROUP_SIZE;
        let seed = compute_seed(challenge, q);
        let prog = solver.make(&seed);
        // Execute consecutive nonces belonging to group `q` before regenerating program.
        let group_end = q
            .saturating_mul(HASHWX_GROUP_SIZE)
            .saturating_add(HASHWX_GROUP_SIZE - 1);

        loop {
            if attempts & 0x3F == 0 {
                if let Some(flag) = stop_flag
                    && flag.load(Ordering::Relaxed)
                {
                    *attempts_out = attempts;
                    return Err(PowError::Cancelled);
                }
                if let Some(flag) = cancel
                    && flag.load(Ordering::Relaxed)
                {
                    *attempts_out = attempts;
                    return Err(PowError::Cancelled);
                }
            }
            if let Some(limit) = max_attempts
                && attempts >= limit
            {
                *attempts_out = attempts;
                return Err(PowError::BudgetExceeded);
            }

            let h = prog.exec(nonce);
            attempts += 1;
            if hash_meets_threshold(h, threshold) {
                *attempts_out = attempts;
                return Ok(PowSolution {
                    nonce,
                    hash: h,
                    attempts,
                    next_nonce: nonce.wrapping_add(1),
                });
            }

            let at_end = nonce == group_end || nonce == u64::MAX;
            nonce = nonce.wrapping_add(1);
            if at_end {
                break;
            }
        }
    }
}

struct ParallelJob {
    challenge: [u8; 32],
    threshold: u128,
    start_nonce: u64,
    max_attempts: Option<u64>,
    next_offset: AtomicU64,
    total_attempts: AtomicU64,
    found: AtomicBool,
    cancelled: AtomicBool,
    winner: Mutex<Option<(u64, u64)>>,
    worker_err: Mutex<Option<PowError>>,
    remaining_workers: AtomicUsize,
}

struct PoolSharedState {
    generation: u64,
    active_workers: usize,
    job: Option<Arc<ParallelJob>>,
}

/// Process-wide bounded resident HashWX worker pool: each worker thread initializes ONE reusable
/// `HashWx` solver context and keeps it warm across parallel PoW requests (avoiding per-chunk
/// thread spawning and JIT allocation overhead during multi-chunk Capsa transfers).
struct HashWxWorkerPool {
    max_workers: usize,
    dispatch_gate: (Mutex<bool>, Condvar),
    state: Arc<(Mutex<PoolSharedState>, Condvar, Condvar)>,
}

impl HashWxWorkerPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<HashWxWorkerPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let max_workers = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .clamp(1, 16);
            let state = Arc::new((
                Mutex::new(PoolSharedState {
                    generation: 0,
                    active_workers: 0,
                    job: None,
                }),
                Condvar::new(), // work_cv
                Condvar::new(), // done_cv
            ));
            let mut spawned_workers = 0usize;
            for _ in 0..max_workers {
                let worker_idx = spawned_workers;
                let st = Arc::clone(&state);
                let spawn_res = std::thread::Builder::new()
                    .name(format!("plica-pow-{worker_idx}"))
                    .spawn(move || {
                        let mut cached_solver: Option<HashWx> = None;
                        let mut last_gen = 0u64;
                        loop {
                            let job = {
                                let (lock, work_cv, _) = &*st;
                                let mut guard = lock.lock().unwrap();
                                while guard.generation == last_gen
                                    || worker_idx >= guard.active_workers
                                    || guard.job.is_none()
                                {
                                    guard = work_cv.wait(guard).unwrap();
                                }
                                last_gen = guard.generation;
                                Arc::clone(guard.job.as_ref().unwrap())
                            };

                            run_parallel_worker(&mut cached_solver, &job);

                            if job.remaining_workers.fetch_sub(1, Ordering::AcqRel) == 1 {
                                let (lock, _, done_cv) = &*st;
                                let _guard = lock.lock().unwrap();
                                done_cv.notify_all();
                            }
                        }
                    });
                if spawn_res.is_ok() {
                    spawned_workers += 1;
                } else {
                    break;
                }
            }
            Self {
                max_workers: spawned_workers,
                dispatch_gate: (Mutex::new(false), Condvar::new()),
                state,
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        challenge: &[u8; 32],
        threshold: u128,
        start_nonce: u64,
        max_attempts: Option<u64>,
        cancel: Option<&AtomicBool>,
        threads: usize,
        attempts_counter: Option<&AtomicU64>,
    ) -> Result<PowSolution, PowError> {
        if self.max_workers == 0 {
            // Safe fallback when OS thread creation failed during pool init: solve inline without hanging!
            let mut solver = HashWx::new_solver()?;
            let mut attempts = 0u64;
            let res = solve_pow_single(
                &mut solver,
                challenge,
                threshold,
                start_nonce,
                max_attempts,
                cancel,
                None,
                &mut attempts,
            );
            if let Some(c) = attempts_counter {
                c.fetch_add(attempts, Ordering::Relaxed);
            }
            return res;
        }
        // Cancellable dispatch gate: if another parallel solve holds the pool, check `cancel`
        // every 2ms so cancelled/timed-out callers abort immediately instead of blocking!
        {
            let (gate_lock, gate_cv) = &self.dispatch_gate;
            let mut busy = gate_lock.lock().unwrap();
            while *busy {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    return Err(PowError::Cancelled);
                }
                let (next_busy, _) = gate_cv
                    .wait_timeout(busy, Duration::from_millis(2))
                    .unwrap();
                busy = next_busy;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(PowError::Cancelled);
            }
            *busy = true;
        }
        struct DispatchGateGuard<'a>(&'a (Mutex<bool>, Condvar));
        impl Drop for DispatchGateGuard<'_> {
            fn drop(&mut self) {
                let (lock, cv) = self.0;
                *lock.lock().unwrap() = false;
                cv.notify_one();
            }
        }
        let _serial = DispatchGateGuard(&self.dispatch_gate);
        let workers = threads.clamp(1, self.max_workers);
        let job = Arc::new(ParallelJob {
            challenge: *challenge,
            threshold,
            start_nonce,
            max_attempts,
            next_offset: AtomicU64::new(0),
            total_attempts: AtomicU64::new(0),
            found: AtomicBool::new(false),
            cancelled: AtomicBool::new(cancel.is_some_and(|c| c.load(Ordering::Relaxed))),
            winner: Mutex::new(None),
            worker_err: Mutex::new(None),
            remaining_workers: AtomicUsize::new(workers),
        });

        {
            let (lock, work_cv, _) = &*self.state;
            let mut guard = lock.lock().unwrap();
            guard.active_workers = workers;
            guard.job = Some(Arc::clone(&job));
            guard.generation = guard.generation.wrapping_add(1);
            work_cv.notify_all();
        }

        // Wait until all participating workers finish, polling external `cancel` every 2ms.
        {
            let (lock, _, done_cv) = &*self.state;
            let mut guard = lock.lock().unwrap();
            while job.remaining_workers.load(Ordering::Acquire) > 0 {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    job.cancelled.store(true, Ordering::Relaxed);
                }
                let (next_guard, _) = done_cv
                    .wait_timeout(guard, Duration::from_millis(2))
                    .unwrap();
                guard = next_guard;
            }
            guard.job = None;
            guard.active_workers = 0;
        }

        let total_done = job.total_attempts.load(Ordering::Acquire);
        if let Some(c) = attempts_counter {
            c.fetch_add(total_done, Ordering::Relaxed);
        }

        if let Some((nonce, hash)) = *job.winner.lock().unwrap() {
            let claimed = job.next_offset.load(Ordering::Acquire);
            let explored = match max_attempts {
                Some(limit) => claimed.min(limit),
                None => claimed,
            }
            .max(1);
            let winner_advance = nonce.wrapping_sub(start_nonce).saturating_add(1);
            let next_nonce = start_nonce.wrapping_add(explored.max(winner_advance));
            return Ok(PowSolution {
                nonce,
                hash,
                attempts: total_done.max(1),
                next_nonce,
            });
        }
        if let Some(e) = job.worker_err.lock().unwrap().take() {
            return Err(e);
        }
        if job.cancelled.load(Ordering::Relaxed)
            || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
        {
            return Err(PowError::Cancelled);
        }
        Err(PowError::BudgetExceeded)
    }
}

fn run_parallel_worker(cached_solver: &mut Option<HashWx>, job: &ParallelJob) {
    if cached_solver.is_none() {
        match HashWx::new_solver() {
            Ok(s) => *cached_solver = Some(s),
            Err(e) => {
                let mut guard = job.worker_err.lock().unwrap();
                if guard.is_none() {
                    *guard = Some(PowError::from(e));
                }
                job.found.store(true, Ordering::Release);
                return;
            }
        }
    }
    let solver = cached_solver.as_mut().unwrap();

    loop {
        if job.found.load(Ordering::Acquire) || job.cancelled.load(Ordering::Relaxed) {
            break;
        }
        let offset = job
            .next_offset
            .fetch_add(PARALLEL_BATCH_NONCES, Ordering::Relaxed);
        let slice_len = match job.max_attempts {
            Some(limit) => {
                if offset >= limit {
                    break;
                }
                PARALLEL_BATCH_NONCES.min(limit - offset)
            }
            None => PARALLEL_BATCH_NONCES,
        };
        if slice_len == 0 {
            break;
        }

        let slice_start = job.start_nonce.wrapping_add(offset);
        let mut local_attempts = 0u64;
        match solve_pow_single(
            solver,
            &job.challenge,
            job.threshold,
            slice_start,
            Some(slice_len),
            Some(&job.cancelled),
            Some(&job.found),
            &mut local_attempts,
        ) {
            Ok(sol) => {
                job.total_attempts
                    .fetch_add(local_attempts, Ordering::Relaxed);
                if !job.found.swap(true, Ordering::AcqRel) {
                    *job.winner.lock().unwrap() = Some((sol.nonce, sol.hash));
                }
                break;
            }
            Err(PowError::BudgetExceeded) => {
                job.total_attempts
                    .fetch_add(local_attempts, Ordering::Relaxed);
            }
            Err(PowError::Cancelled) => {
                // Accurately account for work performed by sibling workers before stop_flag!
                job.total_attempts
                    .fetch_add(local_attempts, Ordering::Relaxed);
                break;
            }
            Err(e) => {
                job.total_attempts
                    .fetch_add(local_attempts, Ordering::Relaxed);
                let mut guard = job.worker_err.lock().unwrap();
                if guard.is_none() {
                    *guard = Some(e);
                }
                job.found.store(true, Ordering::Release);
                break;
            }
        }
    }
}

/// Multi-threaded parallel PoW search partitioning disjoint contiguous nonce slices
/// `[start_nonce + offset, start_nonce + offset + slice_len)` across a bounded resident
/// worker pool reusing per-thread `HashWx` solver contexts.
/// Total searched attempts across all threads never exceed `max_attempts`.
pub fn solve_pow_parallel(
    challenge: &[u8; 32],
    threshold: u128,
    start_nonce: u64,
    max_attempts: Option<u64>,
    cancel: Option<&AtomicBool>,
    threads: usize,
) -> Result<PowSolution, PowError> {
    HashWxWorkerPool::global().execute(
        challenge,
        threshold,
        start_nonce,
        max_attempts,
        cancel,
        threads,
        None,
    )
}

/// Exact `max(1, ceil(S / 2^32))` checking `<= 2^64`.
fn ceil_div_q32(s: u128) -> Result<u128, PowError> {
    let rounded = s
        .checked_add((Q32_ONE - 1) as u128)
        .ok_or(PowError::WorkloadOverflow)?;
    let w = rounded >> 32;
    if w > MAX_WORKLOAD {
        return Err(PowError::WorkloadOverflow);
    }
    Ok(w.max(1))
}

/// Quantize a floating-point `base_price * multiplier` to Q32.32 `u64` with ceiling & saturation.
/// Positive infinity saturates to `u64::MAX` per RELAY.md §5.2 (never silently becomes 0).
pub fn quantize_q32_ceil(value: f64) -> u64 {
    if value.is_nan() || value <= 0.0 {
        return 0;
    }
    if value.is_infinite() {
        return u64::MAX;
    }
    let scaled = (value * (Q32_ONE as f64)).ceil();
    if !scaled.is_finite() || scaled >= (u64::MAX as f64) {
        u64::MAX
    } else {
        scaled as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_appendix_a_fixtures() {
        let context: [u8; 32] =
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap()
                .try_into()
                .unwrap();
        let locator: [u8; 32] =
            hex::decode("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
                .unwrap()
                .try_into()
                .unwrap();

        // APPEND C and seeds
        let mut params = Vec::with_capacity(44);
        params.extend_from_slice(&locator);
        params.extend_from_slice(&1024u32.to_be_bytes());
        params.extend_from_slice(&2592000u64.to_be_bytes());
        let c = compute_challenge(&context, 7, 0x02, &params);
        assert_eq!(
            hex::encode(c),
            "89f634227667831c60317c801547ff30a7724e25b62bc5d494da22aafb73fe40"
        );
        let nonce_zero: u64 = 0;
        assert_eq!(
            hex::encode(compute_seed(&c, nonce_zero / HASHWX_GROUP_SIZE)),
            "4bd3edfc1ab24c5e4bfc43e0ee432c709ead8a2bae6c199e1ebec2337e6c6f73"
        );
        assert_eq!(
            hex::encode(compute_seed(&c, 462 / 463)),
            "4bd3edfc1ab24c5e4bfc43e0ee432c709ead8a2bae6c199e1ebec2337e6c6f73"
        );
        assert_eq!(
            hex::encode(compute_seed(&c, 463 / 463)),
            "42c568219b0496926fb76e3f3f04015538e356a1e71459b377cd02d4997a2572"
        );
        assert_eq!(
            hex::encode(compute_seed(&c, u64::MAX / 463)),
            "b87a443e5f5e5cf4c4237fafd54339575e324cba7ca983e3ca3426c3f457192c"
        );

        // WAIT C and seed
        let mut wait_params = Vec::with_capacity(44);
        wait_params.extend_from_slice(&locator);
        wait_params.extend_from_slice(&42u64.to_be_bytes());
        wait_params.extend_from_slice(&1800u32.to_be_bytes());
        let c_wait = compute_challenge(&context, 8, 0x04, &wait_params);
        assert_eq!(
            hex::encode(c_wait),
            "a4a15193d77d20794c02f96b07653ac1ec7fac51a74653ba82eb7559f6bc4361"
        );
        assert_eq!(
            hex::encode(compute_seed(&c_wait, 0)),
            "79b71c63171b86f3c2d621267b341626b48050eb3aea69ff91d165536922d5d6"
        );

        // Q32.32 arithmetic fixtures
        let prices = Prices {
            operation_cost: 429496729600,
            ingress_cost: 2147483648,
            egress_cost: 1073741824,
            storage_cost: 8091,
            wait_cost: 2147483648,
        };
        let w_append = prices.workload_append(1024, 2592000).unwrap();
        assert_eq!(w_append, 6081);
        assert_eq!(pow_threshold(w_append).unwrap(), 3033505027743718);

        let w_read = prices.workload_read(32768).unwrap();
        assert_eq!(w_read, 8292);
        assert_eq!(pow_threshold(w_read).unwrap(), 2224643520707857);

        let w_probe = prices.workload_read(1).unwrap();
        assert_eq!(w_probe, 101);
        assert_eq!(pow_threshold(w_probe).unwrap(), 182641030432767837);

        let w_wait = prices.workload_wait(1800).unwrap();
        assert_eq!(w_wait, 1000);
        assert_eq!(pow_threshold(w_wait).unwrap(), 18446744073709551);

        // Boundary thresholds
        assert_eq!(pow_threshold(1).unwrap(), 1u128 << 64);
        assert_eq!(pow_threshold(1u128 << 64).unwrap(), 1);
        assert_eq!(
            pow_threshold((1u128 << 64) + 1),
            Err(PowError::WorkloadOverflow)
        );

        // Overflow protection for huge APPEND
        let max_prices = Prices {
            operation_cost: u64::MAX,
            ingress_cost: u64::MAX,
            egress_cost: u64::MAX,
            storage_cost: u64::MAX,
            wait_cost: u64::MAX,
        };
        assert_eq!(
            max_prices.workload_append(u32::MAX - 20, u64::MAX),
            Err(PowError::WorkloadOverflow)
        );
    }

    #[test]
    fn solve_and_verify_roundtrip() {
        let mut solver = HashWx::new_solver().unwrap();
        let mut verifier = HashWx::new_verifier().unwrap();
        let challenge = [0xABu8; 32];

        // W = 1 accepts any nonce immediately
        assert!(verify_pow(&mut verifier, &challenge, 12345, 1).unwrap());

        // W = 64 solves quickly and verifies on interpreter
        let sol = solve_pow(&mut solver, &challenge, 64, 0, Some(100_000), None).unwrap();
        assert!(verify_pow(&mut verifier, &challenge, sol.nonce, 64).unwrap());
        // Cross-group boundary check (starting at 460 so it crosses 462 -> 463)
        let sol2 = solve_pow(&mut solver, &challenge, 128, 460, Some(100_000), None).unwrap();
        assert!(verify_pow(&mut verifier, &challenge, sol2.nonce, 128).unwrap());

        // Parallel solve (W > 20,000 triggers multi-threaded search automatically)
        let sol_par =
            solve_pow(&mut solver, &challenge, 25_000, 1000, Some(500_000), None).unwrap();
        assert!(verify_pow(&mut verifier, &challenge, sol_par.nonce, 25_000).unwrap());
        assert!(sol_par.nonce >= 1000);

        // Parallel cancel respected immediately
        let cancel_flag = AtomicBool::new(true);
        assert_eq!(
            solve_pow(
                &mut solver,
                &challenge,
                50_000,
                0,
                Some(500_000),
                Some(&cancel_flag)
            ),
            Err(PowError::Cancelled)
        );
    }
}
