use crate::transport::{
    RELAY_ALPN, cert_sha256_pin, configure_tcp_keepalive, export_connection_context,
    relay_crypto_provider, verify_alpn,
};
use crate::wire::{
    AppendReq, ClientRequest, ERR_BUSY, ERR_INTERNAL, ERR_INVALID, ERR_LIMIT, OP_APPEND, OP_READ,
    OP_WAIT, READ_NEED_BUDGET_HEADER_BYTES, READ_RESULT_HEADER_BYTES, ReadReq, ReadResultResp,
    ServerLimits, ServerResponse, WAIT_STATUS_WAKE, WaitReq, WireError, read_server_response,
    read_server_response_with_limits, validate_read_result_with_limits, validate_wait_result,
    write_client_request,
};
use plica_pow::{HashWx, PowError, Prices, compute_challenge, solve_pow_tracked};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls13_signature;
use rustls::version::TLS13;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper wall-clock bound for a single client-side PoW solve, aligned comfortably below Relay's
/// default 90s idle `header_read_timeout` so slow devices abort early rather than submitting into
/// an already-closed TLS stream.
const MAX_POW_SOLVE_DURATION: Duration = Duration::from_secs(60);
/// Assumed Relay idle header window used to trim solve time on reused connections.
const RELAY_IDLE_HEADROOM: Duration = Duration::from_secs(75);
/// Terminal `STORED` read deadline after uploading payload bytes: exceeds server-side DB commit
/// deadlines (e.g. PG write-lock + synchronous COMMIT budget) to avoid false `UploadUncertain`.
const STORED_READ_TIMEOUT: Duration = Duration::from_secs(30);
const WAIT_GRACE_TIMEOUT: Duration = Duration::from_secs(15);
const PRICE_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_POW_RETRIES: u32 = 16;

async fn wait_for_cancel(cancel: Option<&Arc<AtomicBool>>) {
    let Some(flag) = cancel else {
        std::future::pending::<()>().await;
        return;
    };
    while !flag.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[derive(Debug, Error)]
pub enum RelayClientError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("TLS certificate pin mismatch: expected {expected}, got {actual}")]
    PinMismatch { expected: String, actual: String },
    #[error("ALPN mismatch: expected relay/1")]
    AlpnMismatch,
    #[error("operation timed out ({0})")]
    Timeout(&'static str),
    #[error("invalid server name '{0}'")]
    InvalidServerName(String),
    #[error("wire error: {0}")]
    Wire(#[from] WireError),
    #[error("PoW error: {0}")]
    Pow(#[from] PowError),
    #[error("relay returned ERROR code={code} consumed={consumed}")]
    RelayError { code: u8, consumed: bool },
    #[error("unexpected relay response phase")]
    UnexpectedResponse,
    #[error("relay PoW exceeded client max budget ({needed} > {max})")]
    PowBudgetExceeded { needed: u128, max: u64 },
    #[error("connection invalidated after prior transport or protocol error; reconnect required")]
    ConnectionInvalidated,
    #[error("exceeded maximum INSUFFICIENT_WORK retries ({0})")]
    TooManyPowRetries(u32),
    #[error("upload interrupted after READY (relay commit outcome unknown): {0}")]
    UploadUncertain(String),
    #[error("cumulative transfer budget exceeded: {0}")]
    TransferBudgetExceeded(String),
}

/// Shared cross-reconnect resource budget ledger enforced **before** and **during** every
/// `PARAMS`, `READ`, PoW solve, and reconnect so a single oversized request, truncated frame,
/// or timed-out solve can never exceed or bypass the caller's cumulative limits.
#[derive(Debug)]
pub struct TransferBudget {
    wire_cap: u64,
    wire_used: AtomicU64,
    pow_cap: u64,
    pow_used: Arc<AtomicU64>,
    deadline: Option<Instant>,
}

impl TransferBudget {
    pub fn new(wire_cap: u64, pow_cap: u64, deadline: Option<Instant>) -> Arc<Self> {
        Arc::new(Self {
            wire_cap,
            wire_used: AtomicU64::new(0),
            pow_cap,
            pow_used: Arc::new(AtomicU64::new(0)),
            deadline,
        })
    }

    pub fn wire_used(&self) -> u64 {
        self.wire_used.load(Ordering::Acquire)
    }

    pub fn pow_used(&self) -> u64 {
        self.pow_used.load(Ordering::Acquire)
    }

    pub fn remaining_wire(&self) -> u64 {
        self.wire_cap.saturating_sub(self.wire_used())
    }

    pub fn remaining_pow(&self) -> u64 {
        self.pow_cap.saturating_sub(self.pow_used())
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub fn remaining_time(&self) -> Option<Duration> {
        self.deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
    }

    pub fn pow_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.pow_used)
    }

    pub fn record_wire_bytes(&self, n: u64) -> Result<(), RelayClientError> {
        let prev = self.wire_used.fetch_add(n, Ordering::AcqRel);
        let total = prev.saturating_add(n);
        if total > self.wire_cap {
            return Err(RelayClientError::TransferBudgetExceeded(format!(
                "cumulative wire byte budget exceeded ({total} > {})",
                self.wire_cap
            )));
        }
        Ok(())
    }

    pub fn check(&self) -> Result<(), RelayClientError> {
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            return Err(RelayClientError::TransferBudgetExceeded(
                "overall --timeout budget exceeded".into(),
            ));
        }
        let w = self.wire_used();
        if w > self.wire_cap {
            return Err(RelayClientError::TransferBudgetExceeded(format!(
                "cumulative wire byte budget exceeded ({w} > {})",
                self.wire_cap
            )));
        }
        let p = self.pow_used();
        if p > self.pow_cap {
            return Err(RelayClientError::TransferBudgetExceeded(format!(
                "cumulative PoW attempt budget exceeded ({p} > {})",
                self.pow_cap
            )));
        }
        Ok(())
    }

    fn trim_duration(&self, cap: Duration) -> Result<Duration, RelayClientError> {
        self.check()?;
        match self.remaining_time() {
            Some(rem) if rem.is_zero() => Err(RelayClientError::TransferBudgetExceeded(
                "overall --timeout budget exceeded".into(),
            )),
            Some(rem) => Ok(cap.min(rem)),
            None => Ok(cap),
        }
    }
}

/// AsyncRead wrapper that debits every received TLS plaintext byte into `TransferBudget` in
/// real time and immediately aborts mid-frame if `wire_cap` is exceeded (including truncated frames).
struct BudgetedReader<'a, R> {
    inner: &'a mut R,
    budget: Option<&'a TransferBudget>,
}

impl<R: AsyncRead + Unpin> AsyncRead for BudgetedReader<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(b) = self.budget {
            let rem = b.remaining_wire();
            if rem == 0 {
                return Poll::Ready(Err(std::io::Error::other(
                    RelayClientError::TransferBudgetExceeded(format!(
                        "cumulative wire byte budget exhausted ({} bytes used)",
                        b.wire_used()
                    ))
                    .to_string(),
                )));
            }
            let max_take = (rem as usize).min(buf.remaining());
            let mut sub = buf.take(max_take);
            match Pin::new(&mut *self.inner).poll_read(cx, &mut sub) {
                Poll::Ready(Ok(())) => {
                    let delta = sub.filled().len();
                    if delta > 0 {
                        // SAFETY: `sub` wrote `delta` initialized bytes into `buf`'s unfilled prefix.
                        unsafe {
                            buf.assume_init(delta);
                        }
                        buf.advance(delta);
                        if let Err(e) = b.record_wire_bytes(delta as u64) {
                            return Poll::Ready(Err(std::io::Error::other(e.to_string())));
                        }
                    }
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        } else {
            Pin::new(&mut *self.inner).poll_read(cx, buf)
        }
    }
}

impl RelayClientError {
    /// True when the error occurred strictly BEFORE `READY` (transport closed/reset/timeout
    /// on an idle reused connection), meaning the Relay definitely did NOT commit the payload
    /// and reconnecting to resend the exact same sealed Envelope is safe.
    pub fn is_pre_ready_transport_failure(&self) -> bool {
        matches!(
            self,
            RelayClientError::Io(_)
                | RelayClientError::Timeout(_)
                | RelayClientError::ConnectionInvalidated
                | RelayClientError::Wire(WireError::Eof | WireError::Io(_))
        )
    }
}

type ObservedPinMismatch = Arc<Mutex<Option<[u8; 32]>>>;

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_pin: [u8; 32],
    observed_mismatch: ObservedPinMismatch,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = cert_sha256_pin(end_entity.as_ref());
        if actual == self.expected_pin {
            Ok(ServerCertVerified::assertion())
        } else {
            *self.observed_mismatch.lock().unwrap() = Some(actual);
            Err(rustls::Error::General(format!(
                "TLS cert pin mismatch: expected {}, got {}",
                hex::encode(self.expected_pin),
                hex::encode(actual)
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_client_tls_config(
    pin: Option<[u8; 32]>,
) -> Result<Arc<ClientConfig>, RelayClientError> {
    build_client_tls_config_tracked(pin).map(|(cfg, _)| cfg)
}

fn build_client_tls_config_tracked(
    pin: Option<[u8; 32]>,
) -> Result<(Arc<ClientConfig>, Option<ObservedPinMismatch>), RelayClientError> {
    if pin.is_none() {
        static DEFAULT_TLS_CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
        if let Some(cached) = DEFAULT_TLS_CFG.get() {
            return Ok((Arc::clone(cached), None));
        }
        let provider = relay_crypto_provider();
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![RELAY_ALPN.to_vec()];
        cfg.enable_early_data = false;
        cfg.resumption = rustls::client::Resumption::disabled();
        let arc = Arc::new(cfg);
        let _ = DEFAULT_TLS_CFG.set(Arc::clone(&arc));
        return Ok((arc, None));
    }

    let expected_pin = pin.unwrap();
    let observed_mismatch = Arc::new(Mutex::new(None));
    let provider = relay_crypto_provider();
    let verifier = Arc::new(PinnedCertVerifier {
        expected_pin,
        observed_mismatch: Arc::clone(&observed_mismatch),
        provider: Arc::clone(&provider),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(cfg), Some(observed_mismatch)))
}

fn server_name_from_endpoint(endpoint: &str) -> Result<ServerName<'static>, RelayClientError> {
    let host = if endpoint.starts_with('[') {
        endpoint
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        endpoint
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(endpoint)
    };
    ServerName::try_from(host.to_string())
        .map_err(|_| RelayClientError::InvalidServerName(host.to_string()))
}

pub struct RelayConnection {
    stream: Option<TlsStream<TcpStream>>,
    context: [u8; 32],
    next_request_sequence: u64,
    /// Persistent nonce cursor for the current `next_request_sequence` so retrying after a
    /// stochastic `PowError::BudgetExceeded` or `INSUFFICIENT_WORK` searches fresh nonces
    /// without overlapping intervals already tested by parallel workers.
    nonce_cursor: u64,
    /// Reusable HashWX solver context across requests on this connection (avoids reallocating JIT).
    solver: Option<HashWx>,
    cached_prices: Option<(Prices, ServerLimits, Instant)>,
    max_pow_attempts: u64,
    /// Optional tighter wall-clock cap for a single PoW solve (always bounded by `MAX_POW_SOLVE_DURATION`
    /// and remaining Relay idle headroom).
    pow_solve_timeout: Duration,
    last_io_at: Instant,
    total_pow_attempts: u64,
    total_wire_bytes_received: u64,
    transfer_budget: Option<Arc<TransferBudget>>,
    invalidated: bool,
}

impl RelayConnection {
    pub async fn connect(
        endpoint: &str,
        pin: Option<[u8; 32]>,
        max_pow_attempts: u64,
    ) -> Result<Self, RelayClientError> {
        Self::connect_with_deadline(endpoint, pin, max_pow_attempts, None).await
    }

    /// Connect to a Relay V1 endpoint bounded by an optional absolute `deadline` (clamped by `CONNECT_TIMEOUT`).
    pub async fn connect_with_deadline(
        endpoint: &str,
        pin: Option<[u8; 32]>,
        max_pow_attempts: u64,
        deadline: Option<Instant>,
    ) -> Result<Self, RelayClientError> {
        let (tls_cfg, observed_mismatch) = build_client_tls_config_tracked(pin)?;
        let server_name = server_name_from_endpoint(endpoint)?;
        let tcp_budget = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(RelayClientError::TransferBudgetExceeded(
                        "overall --timeout budget exceeded".into(),
                    ));
                }
                CONNECT_TIMEOUT.min(rem)
            }
            None => CONNECT_TIMEOUT,
        };
        let tcp = timeout(tcp_budget, TcpStream::connect(endpoint))
            .await
            .map_err(|_| {
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    RelayClientError::TransferBudgetExceeded(
                        "overall --timeout budget exceeded".into(),
                    )
                } else {
                    RelayClientError::Timeout("tcp connect")
                }
            })??;
        configure_tcp_keepalive(&tcp);
        let connector = TlsConnector::from(tls_cfg);
        let tls_budget = match deadline {
            Some(dl) => {
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(RelayClientError::TransferBudgetExceeded(
                        "overall --timeout budget exceeded".into(),
                    ));
                }
                CONNECT_TIMEOUT.min(rem)
            }
            None => CONNECT_TIMEOUT,
        };
        let stream = match timeout(tls_budget, connector.connect(server_name, tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                if let (Some(expected), Some(slot)) = (pin, observed_mismatch)
                    && let Some(actual) = *slot.lock().unwrap()
                {
                    return Err(RelayClientError::PinMismatch {
                        expected: hex::encode(expected),
                        actual: hex::encode(actual),
                    });
                }
                // Preserve wrapped `rustls::Error` (e.g. WebPKI `InvalidCertificate` /
                // `NoApplicationProtocol`) so permanent handshake failures are NOT misclassified
                // as transient network I/O errors!
                let io_kind = e.kind();
                if let Some(inner) = e.into_inner() {
                    match inner.downcast::<rustls::Error>() {
                        Ok(tls_err) => return Err(RelayClientError::Tls(*tls_err)),
                        Err(other) => {
                            return Err(RelayClientError::Io(std::io::Error::new(io_kind, other)));
                        }
                    }
                }
                return Err(RelayClientError::Io(std::io::Error::from(io_kind)));
            }
            Err(_) => {
                if deadline.is_some_and(|dl| Instant::now() >= dl) {
                    return Err(RelayClientError::TransferBudgetExceeded(
                        "overall --timeout budget exceeded".into(),
                    ));
                }
                return Err(RelayClientError::Timeout("tls handshake"));
            }
        };
        verify_alpn(stream.get_ref().1).map_err(|_| RelayClientError::AlpnMismatch)?;
        let context = export_connection_context(stream.get_ref().1)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        Ok(Self {
            stream: Some(stream),
            context,
            next_request_sequence: 0,
            nonce_cursor: 0,
            solver: None,
            cached_prices: None,
            max_pow_attempts,
            pow_solve_timeout: MAX_POW_SOLVE_DURATION,
            last_io_at: Instant::now(),
            total_pow_attempts: 0,
            total_wire_bytes_received: 0,
            transfer_budget: None,
            invalidated: false,
        })
    }

    /// Attach a shared cross-reconnect [`TransferBudget`] enforced live across `PARAMS`, `READ`,
    /// PoW solving, and wire reads.
    pub fn set_transfer_budget(&mut self, budget: Arc<TransferBudget>) {
        self.transfer_budget = Some(budget);
    }

    fn advance_request_sequence(&mut self) {
        self.next_request_sequence += 1;
        self.nonce_cursor = 0;
    }

    pub fn nonce_cursor(&self) -> u64 {
        self.nonce_cursor
    }

    pub fn is_invalidated(&self) -> bool {
        self.invalidated
    }

    pub fn max_pow_attempts(&self) -> u64 {
        self.max_pow_attempts
    }

    /// Update the per-operation PoW search ceiling on this connection (used when retries
    /// across requests/reconnects share a single per-chunk PoW budget).
    pub fn set_max_pow_attempts(&mut self, max_pow_attempts: u64) {
        self.max_pow_attempts = max_pow_attempts;
    }

    /// Override the per-solve wall-clock deadline (capped at `MAX_POW_SOLVE_DURATION`).
    pub fn set_pow_solve_timeout(&mut self, dur: Duration) {
        self.pow_solve_timeout = dur
            .min(MAX_POW_SOLVE_DURATION)
            .max(Duration::from_millis(50));
    }

    /// Cumulative HashWX attempts executed on this connection (across all ops & retries).
    pub fn total_pow_attempts(&self) -> u64 {
        self.total_pow_attempts
    }

    /// Cumulative `READ_RESULT` wire record bytes received on this connection (including discarded records).
    pub fn total_wire_bytes_received(&self) -> u64 {
        self.total_wire_bytes_received
    }

    /// Compute the largest `READ` budget in `1..=desired.min(max_read_budget)` whose nominal
    /// PoW workload fits within `self.max_pow_attempts` under the latest cached prices.
    pub fn max_affordable_read_budget(&self, desired: u32, max_read_budget: u32) -> u32 {
        self.max_affordable_read_budget_for_cap(desired, max_read_budget, self.max_pow_attempts)
    }

    /// Compute the largest `READ` budget in `1..=desired.min(max_read_budget)` whose nominal
    /// PoW workload fits within `pow_cap` under the latest cached prices.
    pub fn max_affordable_read_budget_for_cap(
        &self,
        desired: u32,
        max_read_budget: u32,
        pow_cap: u64,
    ) -> u32 {
        let hi_cap = desired.min(max_read_budget).max(1);
        let cap = pow_cap.max(1) as u128;
        let Some((prices, _, _)) = self.cached_prices else {
            return hi_cap;
        };
        if let Ok(w) = prices.workload_read(hi_cap)
            && w <= cap
        {
            return hi_cap;
        }
        let mut lo = 1u32;
        let mut hi = hi_cap;
        let mut best = 1u32;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            match prices.workload_read(mid) {
                Ok(w) if w <= cap => {
                    best = mid;
                    if mid == hi_cap {
                        break;
                    }
                    lo = mid + 1;
                }
                _ => {
                    if mid <= 1 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
        }
        best
    }

    fn ensure_valid(&self) -> Result<(), RelayClientError> {
        if self.invalidated || self.stream.is_none() {
            Err(RelayClientError::ConnectionInvalidated)
        } else {
            Ok(())
        }
    }

    fn poison<T>(&mut self, err: RelayClientError) -> Result<T, RelayClientError> {
        self.invalidated = true;
        // Immediately drop and close the underlying TLS/TCP socket instead of leaving it open.
        self.stream = None;
        Err(err)
    }

    /// Cancel-safe request/response exchange: takes ownership of `self.stream` into a local variable
    /// and pre-poisons `self.invalidated = true` BEFORE awaiting, restoring `self.stream` and
    /// `self.invalidated = false` ONLY after the full response frame has been cleanly read.
    /// Dropping/cancelling the future at any `.await` point immediately drops & closes the underlying
    /// TLS/TCP socket (freeing server `WAIT` slots promptly) and permanently invalidates the handle.
    ///
    /// When `uncertain_after_header_write` is `true` (used for 0-byte `APPEND` where the server may
    /// commit immediately upon sending `READY` without awaiting any body bytes), any post-write
    /// transport/timeout/wire failure is mapped to `UploadUncertain` rather than a pre-`READY`
    /// safe-to-retry transport failure.
    #[allow(clippy::too_many_arguments)]
    async fn send_and_recv(
        &mut self,
        req: &ClientRequest,
        resp_deadline: Duration,
        max_budget: u32,
        server_max_record_len: Option<u32>,
        discard_payload_over: Option<u32>,
        uncertain_after_header_write: bool,
        post_ready_flag: Option<&Arc<AtomicBool>>,
        cancel: Option<&Arc<AtomicBool>>,
    ) -> Result<ServerResponse, RelayClientError> {
        self.ensure_valid()?;
        if let Some(ref b) = self.transfer_budget {
            b.check()?;
            // Enforce worst-case response frame wire budget BEFORE transmitting the request so a tight
            // `--max-wire-bytes` never receives a truncated frame (e.g. 61 B `PRICES`, `max(26, 18+B)`
            // for `READ`, 10 B for `WAIT`, 1 B minimum for `APPEND`).
            let min_resp_wire: u64 = match req {
                ClientRequest::Params => 61,
                ClientRequest::Read(r) => (READ_RESULT_HEADER_BYTES as u64)
                    .saturating_add(u64::from(r.budget))
                    .max(READ_NEED_BUDGET_HEADER_BYTES as u64),
                ClientRequest::Wait(_) => 10,
                ClientRequest::Append(_) => 1,
            };
            if b.remaining_wire() < min_resp_wire {
                return Err(RelayClientError::TransferBudgetExceeded(format!(
                    "remaining cumulative wire byte budget ({} bytes) is smaller than required response frame ({min_resp_wire} bytes)",
                    b.remaining_wire()
                )));
            }
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(PowError::Cancelled.into());
        }
        let eff_write_dl = match self.transfer_budget {
            Some(ref b) => b.trim_duration(IO_TIMEOUT)?,
            None => IO_TIMEOUT,
        };
        let eff_read_dl = match self.transfer_budget {
            Some(ref b) => b.trim_duration(resp_deadline)?,
            None => resp_deadline,
        };
        self.invalidated = true;
        let mut stream = self
            .stream
            .take()
            .ok_or(RelayClientError::ConnectionInvalidated)?;
        if uncertain_after_header_write && let Some(flag) = post_ready_flag {
            flag.store(true, Ordering::Release);
        }
        let write_res = tokio::select! {
            r = timeout(eff_write_dl, write_client_request(&mut stream, req)) => Some(r),
            _ = wait_for_cancel(cancel) => None,
        };
        match write_res {
            Some(Ok(Ok(()))) => {}
            None => {
                drop(stream);
                if uncertain_after_header_write {
                    return self.poison(RelayClientError::UploadUncertain(
                        "empty APPEND cancelled while writing request header".into(),
                    ));
                }
                if let Some(ref b) = self.transfer_budget
                    && let Err(be) = b.check()
                {
                    return self.poison(be);
                }
                return self.poison(PowError::Cancelled.into());
            }
            Some(Ok(Err(e))) => {
                drop(stream);
                if uncertain_after_header_write {
                    return self.poison(RelayClientError::UploadUncertain(format!(
                        "empty APPEND interrupted while writing request header: {e}"
                    )));
                }
                return self.poison(e.into());
            }
            Some(Err(_)) => {
                drop(stream);
                if uncertain_after_header_write {
                    return self.poison(RelayClientError::UploadUncertain(
                        "empty APPEND timed out while writing request header".into(),
                    ));
                }
                if let Some(ref b) = self.transfer_budget
                    && let Err(be) = b.check()
                {
                    return self.poison(be);
                }
                return self.poison(RelayClientError::Timeout("request write"));
            }
        }
        let budget_ref = self.transfer_budget.as_deref();
        let read_res = {
            let mut counted = BudgetedReader {
                inner: &mut stream,
                budget: budget_ref,
            };
            tokio::select! {
                r = timeout(
                    eff_read_dl,
                    read_server_response_with_limits(
                        &mut counted,
                        max_budget,
                        server_max_record_len,
                        discard_payload_over,
                    ),
                ) => Some(r),
                _ = wait_for_cancel(cancel) => None,
            }
        };
        match read_res {
            Some(Ok(Ok(resp))) => {
                self.stream = Some(stream);
                self.invalidated = false;
                self.last_io_at = Instant::now();
                Ok(resp)
            }
            None => {
                drop(stream);
                if uncertain_after_header_write {
                    return self.poison(RelayClientError::UploadUncertain(
                        "empty APPEND cancelled while awaiting READY/response".into(),
                    ));
                }
                if let Some(ref b) = self.transfer_budget
                    && let Err(be) = b.check()
                {
                    return self.poison(be);
                }
                self.poison(PowError::Cancelled.into())
            }
            Some(Ok(Err(e))) => {
                drop(stream);
                // Commit outcome uncertainty ALWAYS takes precedence over post-hoc budget diagnostics
                // so a 0-byte APPEND is never misreported as a safe-to-retry budget failure!
                if uncertain_after_header_write {
                    return self.poison(RelayClientError::UploadUncertain(format!(
                        "empty APPEND interrupted while awaiting READY/response: {e}"
                    )));
                }
                if let Some(ref b) = self.transfer_budget
                    && let Err(be) = b.check()
                {
                    return self.poison(be);
                }
                self.poison(e.into())
            }
            Some(Err(_)) => {
                drop(stream);
                if uncertain_after_header_write {
                    return self.poison(RelayClientError::UploadUncertain(
                        "empty APPEND timed out while awaiting READY/response".into(),
                    ));
                }
                if let Some(ref b) = self.transfer_budget
                    && let Err(be) = b.check()
                {
                    return self.poison(be);
                }
                let stage = match req {
                    ClientRequest::Params => "PARAMS response",
                    ClientRequest::Append(_) => "APPEND response",
                    ClientRequest::Read(_) => "READ response",
                    ClientRequest::Wait(_) => "WAIT response",
                };
                self.poison(RelayClientError::Timeout(stage))
            }
        }
    }

    pub async fn fetch_params(&mut self) -> Result<(Prices, ServerLimits), RelayClientError> {
        match self
            .send_and_recv(
                &ClientRequest::Params,
                IO_TIMEOUT,
                0,
                None,
                None,
                false,
                None,
                None,
            )
            .await?
        {
            ServerResponse::Prices { prices, limits } => {
                if prices.validate().is_err() {
                    return self.poison(
                        WireError::InvalidEncoding("PARAMS operation_cost must be positive").into(),
                    );
                }
                if let Err(e) = limits.validate() {
                    return self.poison(e.into());
                }
                self.cached_prices = Some((prices, limits, Instant::now()));
                Ok((prices, limits))
            }
            ServerResponse::Error { code, consumed } => {
                // PARAMS never consumes PoW (consumed=1 is a protocol violation) and only
                // INVALID / BUSY / INTERNAL are permitted in the PARAMS phase per RELAY.md §7.7.
                if consumed || !matches!(code, ERR_INVALID | ERR_BUSY | ERR_INTERNAL) {
                    return self.poison(
                        WireError::InvalidEncoding("invalid PARAMS ERROR code or consumed flag")
                            .into(),
                    );
                }
                Err(RelayClientError::RelayError { code, consumed })
            }
            _ => self.poison(RelayClientError::UnexpectedResponse),
        }
    }

    pub async fn prices_and_limits(&mut self) -> Result<(Prices, ServerLimits), RelayClientError> {
        self.ensure_valid()?;
        if let Some((p, l, fetched_at)) = self.cached_prices
            && fetched_at.elapsed() < PRICE_CACHE_TTL
        {
            return Ok((p, l));
        }
        self.fetch_params().await
    }

    pub async fn server_limits(&mut self) -> Result<ServerLimits, RelayClientError> {
        Ok(self.prices_and_limits().await?.1)
    }

    async fn solve_for_workload(
        &mut self,
        challenge: [u8; 32],
        workload: u128,
        start_nonce: u64,
        remaining_attempts: u64,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(u64, u64, u64), RelayClientError> {
        if let Some(ref b) = self.transfer_budget {
            b.check()?;
            let rem_pow = b.remaining_pow();
            if rem_pow == 0 || workload > rem_pow as u128 {
                return Err(RelayClientError::TransferBudgetExceeded(format!(
                    "cumulative PoW attempt budget insufficient for workload {workload} (remaining {rem_pow})"
                )));
            }
        }
        let effective_attempts = match self.transfer_budget {
            Some(ref b) => remaining_attempts.min(b.remaining_pow()),
            None => remaining_attempts,
        };
        if workload > effective_attempts as u128 {
            return Err(RelayClientError::PowBudgetExceeded {
                needed: workload,
                max: effective_attempts,
            });
        }
        // Fast path for W == 1 (threshold == u64::MAX): any nonce succeeds without
        // dispatching to `spawn_blocking` or allocating/initializing a HashWX solver.
        if workload <= 1 {
            if cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(PowError::Cancelled.into());
            }
            self.total_pow_attempts = self.total_pow_attempts.saturating_add(1);
            if let Some(ref b) = self.transfer_budget {
                b.pow_counter().fetch_add(1, Ordering::Relaxed);
            }
            return Ok((start_nonce, 1, start_nonce.wrapping_add(1)));
        }
        // Align solve wall-clock budget with remaining Relay idle window AND any overall transfer deadline.
        let idle_remaining = RELAY_IDLE_HEADROOM.saturating_sub(self.last_io_at.elapsed());
        let mut solve_budget = self.pow_solve_timeout.min(idle_remaining);
        if let Some(ref b) = self.transfer_budget {
            solve_budget = b.trim_duration(solve_budget)?;
        }
        if solve_budget.is_zero() {
            return self.poison(RelayClientError::Timeout("PoW idle headroom"));
        }
        let target_w = if workload > 10 {
            workload.saturating_add(workload / 20)
        } else {
            workload
        };
        let merged_cancel = Arc::new(AtomicBool::new(
            cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)),
        ));
        let timed_out = Arc::new(AtomicBool::new(false));
        let watchdog = {
            let ext_cancel = cancel.clone();
            let mc = Arc::clone(&merged_cancel);
            let to = Arc::clone(&timed_out);
            tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + solve_budget;
                loop {
                    if ext_cancel
                        .as_ref()
                        .is_some_and(|c| c.load(Ordering::Relaxed))
                    {
                        mc.store(true, Ordering::Relaxed);
                        break;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        to.store(true, Ordering::Release);
                        mc.store(true, Ordering::Relaxed);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
        };
        struct SolveCancelGuard {
            merged_cancel: Arc<AtomicBool>,
            watchdog: tokio::task::JoinHandle<()>,
        }
        impl Drop for SolveCancelGuard {
            fn drop(&mut self) {
                self.merged_cancel.store(true, Ordering::Release);
                self.watchdog.abort();
            }
        }
        let _solve_guard = SolveCancelGuard {
            merged_cancel: Arc::clone(&merged_cancel),
            watchdog,
        };
        let reused_solver = self.solver.take();
        let solve_cancel = Arc::clone(&merged_cancel);
        let shared_pow_counter = self.transfer_budget.as_ref().map(|b| b.pow_counter());
        let local_pow_counter = Arc::new(AtomicU64::new(0));
        let local_pow_bg = Arc::clone(&local_pow_counter);
        let (returned_solver, res) = tokio::task::spawn_blocking(move || {
            // Settle consumed attempts directly into `shared_pow_counter` inside the blocking
            // task via RAII guard so even if the outer Future is dropped mid-solve, every
            // attempt actually performed is accounted for in `TransferBudget`!
            struct PowSettleGuard {
                local: Arc<AtomicU64>,
                shared: Option<Arc<AtomicU64>>,
            }
            impl Drop for PowSettleGuard {
                fn drop(&mut self) {
                    if let Some(ref shared) = self.shared {
                        let done = self.local.load(Ordering::Acquire);
                        if done > 0 {
                            shared.fetch_add(done, Ordering::AcqRel);
                        }
                    }
                }
            }
            let _settle = PowSettleGuard {
                local: Arc::clone(&local_pow_bg),
                shared: shared_pow_counter,
            };
            let mut solver = match reused_solver {
                Some(s) => s,
                None => match HashWx::new_solver() {
                    Ok(s) => s,
                    Err(e) => return (None, Err(PowError::from(e))),
                },
            };
            let res = solve_pow_tracked(
                &mut solver,
                &challenge,
                target_w,
                start_nonce,
                Some(effective_attempts),
                Some(solve_cancel.as_ref()),
                Some(local_pow_bg.as_ref()),
            );
            (Some(solver), res)
        })
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        drop(_solve_guard);
        self.solver = returned_solver;
        let done = local_pow_counter.load(Ordering::Acquire);
        self.total_pow_attempts = self.total_pow_attempts.saturating_add(done);
        match res {
            Ok(sol) => Ok((sol.nonce, done.max(sol.attempts), sol.next_nonce)),
            Err(PowError::Cancelled)
                if timed_out.load(Ordering::Acquire)
                    && !cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) =>
            {
                if let Some(ref b) = self.transfer_budget
                    && let Err(be) = b.check()
                {
                    return self.poison(be);
                }
                self.poison(RelayClientError::Timeout("PoW solve"))
            }
            Err(PowError::BudgetExceeded) => {
                if let Some(ref b) = self.transfer_budget
                    && b.remaining_pow() == 0
                {
                    return Err(RelayClientError::TransferBudgetExceeded(format!(
                        "cumulative PoW attempt budget exhausted ({} used)",
                        b.pow_used()
                    )));
                }
                Err(PowError::BudgetExceeded.into())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Unified PoW solve + request + `INSUFFICIENT_WORK` retry driver for `APPEND`, `READ`, and `WAIT`.
    #[allow(clippy::too_many_arguments)]
    async fn execute_paid_request<FW, FR>(
        &mut self,
        opcode: u8,
        params: &[u8],
        resp_deadline: Duration,
        resp_max_budget: u32,
        discard_payload_over: Option<u32>,
        uncertain_after_header_write: bool,
        post_ready_flag: Option<&Arc<AtomicBool>>,
        cancel: Option<Arc<AtomicBool>>,
        mut calc_workload: FW,
        mut build_request: FR,
    ) -> Result<(ServerResponse, ServerLimits), RelayClientError>
    where
        FW: FnMut(&Prices) -> Result<u128, PowError>,
        FR: FnMut(u64) -> ClientRequest,
    {
        if self.next_request_sequence >= u64::MAX - 1 {
            return self.poison(RelayClientError::ConnectionInvalidated);
        }
        let (mut prices, limits) = self.prices_and_limits().await?;
        let server_max_record_len = (resp_max_budget > 0).then_some(limits.max_record_len);
        let challenge =
            compute_challenge(&self.context, self.next_request_sequence, opcode, params);
        let mut remaining_attempts = self.max_pow_attempts;
        let mut retries: u32 = 0;

        loop {
            // Re-check cumulative wire budget BEFORE solving PoW on EVERY attempt (including after
            // a `PARAMS` refresh or `INSUFFICIENT_WORK` response consumed wire bytes!) so we never
            // spend PoW only to truncate or reject the response frame!
            if let Some(ref b) = self.transfer_budget {
                b.check()?;
                let needed_wire: u64 = match opcode {
                    OP_READ => (READ_RESULT_HEADER_BYTES as u64)
                        .saturating_add(u64::from(resp_max_budget))
                        .max(READ_NEED_BUDGET_HEADER_BYTES as u64),
                    OP_WAIT => 10,
                    _ => 1,
                };
                if b.remaining_wire() < needed_wire {
                    return Err(RelayClientError::TransferBudgetExceeded(format!(
                        "remaining cumulative wire byte budget ({} bytes) cannot fit required response frame ({needed_wire} bytes) before PoW",
                        b.remaining_wire()
                    )));
                }
            }
            let workload = calc_workload(&prices)?;
            let start_nonce = self.nonce_cursor;
            let (nonce, used, next_nonce) = match self
                .solve_for_workload(
                    challenge,
                    workload,
                    start_nonce,
                    remaining_attempts,
                    cancel.clone(),
                )
                .await
            {
                Ok(v) => v,
                Err(RelayClientError::Pow(PowError::BudgetExceeded)) => {
                    // Advance nonce_cursor past the exhausted interval so retries search fresh nonces!
                    // Note: exact attempts were already recorded inside `solve_for_workload`.
                    self.nonce_cursor = start_nonce.wrapping_add(remaining_attempts);
                    return Err(RelayClientError::Pow(PowError::BudgetExceeded));
                }
                Err(e) => return Err(e),
            };
            self.nonce_cursor = next_nonce;
            remaining_attempts = remaining_attempts.saturating_sub(used);

            let req = build_request(nonce);
            match self
                .send_and_recv(
                    &req,
                    resp_deadline,
                    resp_max_budget,
                    server_max_record_len,
                    discard_payload_over,
                    uncertain_after_header_write,
                    post_ready_flag,
                    cancel.as_ref(),
                )
                .await?
            {
                ServerResponse::InsufficientWork(latest) => {
                    if latest.validate().is_err() {
                        if uncertain_after_header_write {
                            return self.poison(RelayClientError::UploadUncertain(
                                "empty APPEND received malformed INSUFFICIENT_WORK".into(),
                            ));
                        }
                        return self.poison(
                            WireError::InvalidEncoding(
                                "INSUFFICIENT_WORK operation_cost must be positive",
                            )
                            .into(),
                        );
                    }
                    if uncertain_after_header_write && let Some(flag) = post_ready_flag {
                        flag.store(false, Ordering::Release);
                    }
                    self.cached_prices = Some((latest, limits, Instant::now()));
                    prices = latest;
                    retries += 1;
                    if retries >= MAX_POW_RETRIES {
                        return Err(RelayClientError::TooManyPowRetries(retries));
                    }
                }
                ServerResponse::Error { code, consumed } => {
                    // Enforce RELAY.md §7.7 phase/consumed ERROR validation matrix:
                    // - ERR_INVALID (0x01) / ERR_LIMIT (0x02) on pre-READY header: consumed MUST be 0.
                    // - ERR_BUSY (0x03) / ERR_INTERNAL (0x04): consumed may be 0 or 1.
                    // - Unknown error codes or illegal consumed flags: poison & disconnect!
                    //   For 0-byte APPEND (`uncertain_after_header_write`), ONLY a legal pre-READY
                    //   rejection clears the uncertain flag; illegal/unknown errors preserve UploadUncertain!
                    let legal_pre_exec = match code {
                        ERR_INVALID | ERR_LIMIT => !consumed,
                        ERR_BUSY | ERR_INTERNAL => true,
                        _ => false,
                    };
                    if !legal_pre_exec {
                        if uncertain_after_header_write {
                            return self.poison(RelayClientError::UploadUncertain(format!(
                                "empty APPEND received illegal ERROR code={code} consumed={consumed}"
                            )));
                        }
                        return self.poison(match code {
                            ERR_INVALID | ERR_LIMIT => WireError::InvalidEncoding(
                                "pre-execution ERR_INVALID/ERR_LIMIT must have consumed=0",
                            )
                            .into(),
                            _ => RelayClientError::RelayError { code, consumed },
                        });
                    }
                    if uncertain_after_header_write && let Some(flag) = post_ready_flag {
                        flag.store(false, Ordering::Release);
                    }
                    if consumed {
                        self.advance_request_sequence();
                    }
                    return Err(RelayClientError::RelayError { code, consumed });
                }
                other => return Ok((other, limits)),
            }
        }
    }

    pub async fn append(
        &mut self,
        locator: [u8; 32],
        payload: &[u8],
        ttl: u64,
    ) -> Result<(u64, u64), RelayClientError> {
        self.append_tracked(locator, payload, ttl, None, None).await
    }

    pub async fn append_with_cancel(
        &mut self,
        locator: [u8; 32],
        payload: &[u8],
        ttl: u64,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<(u64, u64), RelayClientError> {
        self.append_tracked(locator, payload, ttl, cancel, None)
            .await
    }

    /// Execute `APPEND` with optional `cancel` flag and `post_ready_flag` (set `true` the instant
    /// `READY` is received so callers cancelling the future externally know commit outcome is unknown).
    pub async fn append_tracked(
        &mut self,
        locator: [u8; 32],
        payload: &[u8],
        ttl: u64,
        cancel: Option<Arc<AtomicBool>>,
        post_ready_flag: Option<Arc<AtomicBool>>,
    ) -> Result<(u64, u64), RelayClientError> {
        let length: u32 = payload
            .len()
            .try_into()
            .map_err(|_| RelayClientError::RelayError {
                code: ERR_LIMIT,
                consumed: false,
            })?;
        let req_base = AppendReq {
            locator,
            length,
            ttl,
            nonce: 0,
        };
        let params = req_base.parameters_bytes();

        let is_empty_append = length == 0;
        let (resp, _limits) = self
            .execute_paid_request(
                OP_APPEND,
                &params,
                IO_TIMEOUT,
                0,
                None,
                is_empty_append,
                post_ready_flag.as_ref(),
                cancel.clone(),
                |prices| prices.workload_append(length, ttl),
                |nonce| ClientRequest::Append(AppendReq { nonce, ..req_base }),
            )
            .await?;

        match resp {
            ServerResponse::Ready => {
                self.advance_request_sequence();
                if let Some(ref flag) = post_ready_flag {
                    flag.store(true, Ordering::Release);
                }
                // Take ownership of `stream` and keep connection pre-poisoned across payload
                // upload + terminal STORED/ERROR read so external future cancellation OR setting
                // `cancel` immediately drops/closes the underlying socket!
                self.invalidated = true;
                let mut stream = self
                    .stream
                    .take()
                    .ok_or(RelayClientError::ConnectionInvalidated)?;
                let upload_timeout =
                    IO_TIMEOUT + Duration::from_secs((payload.len() as u64).div_ceil(4096));
                let upload_res = tokio::select! {
                    r = timeout(upload_timeout, async {
                        stream.write_all(payload).await?;
                        stream.flush().await
                    }) => Some(r),
                    _ = wait_for_cancel(cancel.as_ref()) => None,
                };
                match upload_res {
                    Some(Ok(Ok(()))) => {}
                    None => {
                        drop(stream);
                        return self.poison(RelayClientError::UploadUncertain(
                            "payload upload cancelled after READY".into(),
                        ));
                    }
                    Some(Ok(Err(e))) => {
                        drop(stream);
                        return self.poison(RelayClientError::UploadUncertain(e.to_string()));
                    }
                    Some(Err(_)) => {
                        drop(stream);
                        return self.poison(RelayClientError::UploadUncertain(
                            "payload upload timed out".into(),
                        ));
                    }
                }

                let term_res = tokio::select! {
                    r = timeout(STORED_READ_TIMEOUT, read_server_response(&mut stream, 0)) => Some(r),
                    _ = wait_for_cancel(cancel.as_ref()) => None,
                };
                let terminal = match term_res {
                    Some(Ok(Ok(r))) => r,
                    None => {
                        drop(stream);
                        return self.poison(RelayClientError::UploadUncertain(
                            "cancelled while waiting for STORED after READY".into(),
                        ));
                    }
                    Some(Ok(Err(e))) => {
                        drop(stream);
                        return self.poison(RelayClientError::UploadUncertain(e.to_string()));
                    }
                    Some(Err(_)) => {
                        drop(stream);
                        return self.poison(RelayClientError::UploadUncertain(
                            "timed out waiting for STORED".into(),
                        ));
                    }
                };

                match terminal {
                    ServerResponse::Stored {
                        sequence,
                        expires_at,
                    } => {
                        if sequence == 0 || expires_at < ttl {
                            drop(stream);
                            return self.poison(RelayClientError::UploadUncertain(
                                "protocol violation after READY: STORED sequence must be non-zero and expiry must cover TTL"
                                    .into(),
                            ));
                        }
                        self.stream = Some(stream);
                        self.invalidated = false;
                        Ok((sequence, expires_at))
                    }
                    ServerResponse::Error { code, consumed } => {
                        // After READY, PoW was already consumed (`consumed` MUST be 1) and only
                        // `LIMIT` / `BUSY` / `INTERNAL` are legal post-READY errors per RELAY.md §7.7!
                        // `INVALID`, `consumed=0`, or unknown codes indicate a desynchronized peer
                        // whose commit outcome is UNKNOWN.
                        // Even for legal post-READY rejections, ALWAYS close and invalidate the
                        // connection (stream framing boundary may be uncertain per RELAY.md §7.7)
                        // while preserving the definite non-committed `RelayError` outcome.
                        drop(stream);
                        if !consumed || !matches!(code, ERR_LIMIT | ERR_BUSY | ERR_INTERNAL) {
                            return self.poison(RelayClientError::UploadUncertain(format!(
                                "protocol violation after READY: ERROR code={code} consumed={consumed}"
                            )));
                        }
                        self.poison(RelayClientError::RelayError { code, consumed })
                    }
                    _ => {
                        drop(stream);
                        self.poison(RelayClientError::UploadUncertain(
                            "unexpected response frame after READY".into(),
                        ))
                    }
                }
            }
            _ => {
                if is_empty_append {
                    self.poison(RelayClientError::UploadUncertain(
                        "unexpected response frame for empty APPEND".into(),
                    ))
                } else {
                    self.poison(RelayClientError::UnexpectedResponse)
                }
            }
        }
    }

    pub async fn read(
        &mut self,
        locator: [u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
    ) -> Result<ReadResultResp, RelayClientError> {
        self.read_with_cancel(locator, cursor, direction, budget, None)
            .await
    }

    pub async fn read_with_cancel(
        &mut self,
        locator: [u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<ReadResultResp, RelayClientError> {
        self.read_with_options(locator, cursor, direction, budget, None, cancel)
            .await
    }

    /// Execute `READ` with an optional application payload skip ceiling `discard_payload_over`:
    /// any record <= Relay `max_record_len` whose payload exceeds `discard_payload_over` is
    /// stream-discarded with zero heap allocation while preserving its sequence so the caller can
    /// advance its cursor past foreign oversized records cleanly.
    pub async fn read_with_options(
        &mut self,
        locator: [u8; 32],
        cursor: u64,
        direction: u8,
        budget: u32,
        discard_payload_over: Option<u32>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<ReadResultResp, RelayClientError> {
        let req_base = ReadReq {
            locator,
            cursor,
            direction,
            budget,
            nonce: 0,
        };
        let params = req_base.parameters_bytes();
        let read_timeout = IO_TIMEOUT + Duration::from_secs((budget as u64).div_ceil(4096));

        let (resp, limits) = self
            .execute_paid_request(
                OP_READ,
                &params,
                read_timeout,
                budget,
                discard_payload_over,
                false,
                None,
                cancel,
                |prices| prices.workload_read(budget),
                |nonce| ClientRequest::Read(ReadReq { nonce, ..req_base }),
            )
            .await?;

        match resp {
            ServerResponse::ReadResult(res) => {
                self.advance_request_sequence();
                let wire_bytes: u64 = res.records.iter().map(|r| r.encoded_len() as u64).sum();
                self.total_wire_bytes_received =
                    self.total_wire_bytes_received.saturating_add(wire_bytes);
                if let Err(e) =
                    validate_read_result_with_limits(cursor, direction, budget, Some(&limits), &res)
                {
                    return self.poison(e.into());
                }
                Ok(res)
            }
            _ => self.poison(RelayClientError::UnexpectedResponse),
        }
    }

    /// Execute one-shot paid `WAIT(locator, cursor, duration)` with strict upper deadline (`duration + 15s`).
    /// Returns `Ok(Some(latest_seq))` on `WAKE`, or `Ok(None)` on `TIMEOUT`.
    pub async fn wait(
        &mut self,
        locator: [u8; 32],
        cursor: u64,
        duration: u32,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<Option<u64>, RelayClientError> {
        let req_base = WaitReq {
            locator,
            cursor,
            duration,
            nonce: 0,
        };
        let params = req_base.parameters_bytes();
        let wait_deadline = Duration::from_secs(duration as u64) + WAIT_GRACE_TIMEOUT;

        let (resp, _limits) = self
            .execute_paid_request(
                OP_WAIT,
                &params,
                wait_deadline,
                0,
                None,
                false,
                None,
                cancel,
                |prices| prices.workload_wait(duration),
                |nonce| ClientRequest::Wait(WaitReq { nonce, ..req_base }),
            )
            .await?;

        match resp {
            ServerResponse::WaitResult {
                status,
                latest_sequence,
            } => {
                self.advance_request_sequence();
                if let Err(e) = validate_wait_result(cursor, status, latest_sequence) {
                    return self.poison(e.into());
                }
                Ok((status == WAIT_STATUS_WAKE).then_some(latest_sequence))
            }
            _ => self.poison(RelayClientError::UnexpectedResponse),
        }
    }

    /// True when either the predicted PoW workload or actual solve attempts exceeded the client's budget.
    pub fn is_pow_exhausted(err: &RelayClientError) -> bool {
        matches!(
            err,
            RelayClientError::PowBudgetExceeded { .. }
                | RelayClientError::Pow(PowError::BudgetExceeded)
        )
    }

    /// Return the largest `READ` budget in `1..=desired_max` whose nominal PoW workload fits
    /// within this connection's `max_pow_attempts` (using cached/refreshed Relay prices).
    pub async fn affordable_read_budget(
        &mut self,
        desired_max: u32,
    ) -> Result<u32, RelayClientError> {
        self.affordable_read_budget_for_cap(desired_max, self.max_pow_attempts)
            .await
    }

    /// Return the largest `READ` budget in `1..=desired_max` whose nominal PoW workload fits
    /// within an explicit `pow_cap` (e.g., `max_pow_attempts / 4` for stochastic paging headroom).
    pub async fn affordable_read_budget_for_cap(
        &mut self,
        desired_max: u32,
        pow_cap: u64,
    ) -> Result<u32, RelayClientError> {
        let (_prices, limits) = self.prices_and_limits().await?;
        Ok(self
            .max_affordable_read_budget_for_cap(desired_max, limits.max_read_budget, pow_cap)
            .max(1))
    }

    pub fn is_busy_or_limit(err: &RelayClientError) -> bool {
        matches!(
            err,
            RelayClientError::RelayError {
                code: ERR_BUSY | ERR_LIMIT,
                ..
            }
        ) || Self::is_pow_exhausted(err)
    }

    /// True when the error represents a permanent client/protocol rejection (`ERR_INVALID`,
    /// unknown server error code, wire/framing/semantic violation, unexpected response phase,
    /// ALPN mismatch, or invalid server name) that should NOT be blindly retried in a loop.
    pub fn is_permanent_error(err: &RelayClientError) -> bool {
        match err {
            RelayClientError::RelayError { code, .. } => {
                *code == ERR_INVALID
                    || !matches!(*code, ERR_INVALID | ERR_LIMIT | ERR_BUSY | ERR_INTERNAL)
            }
            RelayClientError::Wire(w) => !matches!(w, WireError::Eof | WireError::Io(_)),
            RelayClientError::Tls(tls_err) => matches!(
                tls_err,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoApplicationProtocol
                    | rustls::Error::InvalidMessage(_)
                    | rustls::Error::InappropriateHandshakeMessage { .. }
                    | rustls::Error::InappropriateMessage { .. }
                    | rustls::Error::PeerIncompatible(_)
                    | rustls::Error::PeerMisbehaved(_)
                    | rustls::Error::UnsupportedNameType
            ),
            RelayClientError::UnexpectedResponse
            | RelayClientError::PinMismatch { .. }
            | RelayClientError::AlpnMismatch
            | RelayClientError::InvalidServerName(_) => true,
            _ => false,
        }
    }
}
