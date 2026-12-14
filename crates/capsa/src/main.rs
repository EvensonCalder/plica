use capsa::{
    CapsaUri, DownloadBudgets, MAX_DROP_TOTAL_BYTES, build_transfer_budget,
    download_into_dir_atomic_with_budgets, download_to_file_atomic_with_budgets,
    extract_capsa_uris, fetch_info_with_cancel, get_stream_with_budgets, put_stream_cancellable,
};
use clap::{Parser, Subcommand};
use plica_relay_client::{SharedRelayDefaults, parse_duration_secs, split_relay_and_pin};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

/// Per-line cap when scanning piped STDIN for `capsa://` URIs (prevents OOM on malicious/binary streams).
const MAX_STDIN_SCAN_LINE_BYTES: usize = 1024 * 1024;

const CAPSA_AFTER_HELP: &str = "\
Examples:
  capsa put ./archive.tar.gz -t 2h                    Upload a file and print its capsa:// URI
  cat report.log | capsa put -n report.log            Stream STDIN into an encrypted drop
  echo \"$URI\" | capsa info                            Inspect filename/size/SHA-256 without downloading
  echo \"$URI\" | capsa get -O ./downloads              Download into ./downloads/<manifest-name>
  echo \"$URI\" | capsa get -o ./out.bin                Download to an exact path (atomic verify)
  plica log family | capsa get --all -O ./downloads   Extract & download all capsa:// URIs from chat log
  capsa put sample.txt | capsa get | grep ERROR       End-to-end encrypted pipe

Config & security:
  Reads default_relay, default_ttl, max_pow_attempts, allowed_relays, and [relays.<ep>].pin
  from ~/.plica/config.toml (or $PLICA_HOME/config.toml). Pass URIs via STDIN to keep the
  256-bit secret key out of shell history and process argv.";

#[derive(Parser)]
#[command(
    name = "capsa",
    version,
    about = "Encrypted ephemeral file-drop CLI on Relay V1 (256-bit random URI key, streaming AEAD)",
    after_help = CAPSA_AFTER_HELP
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt and upload a file (or STDIN) to a Relay; prints the `capsa://` URI to STDOUT
    #[command(
        after_help = "Examples:\n  capsa put ./photo.png -R relay.example:7443 -t 24h\n  tar czf - ./dir | capsa put -n backup.tar.gz -t 1h"
    )]
    Put {
        /// File to upload (omit or pass '-' to read from STDIN)
        file: Option<PathBuf>,
        /// Relay endpoint (`host:port` or `host:port#<64-hex-pin>`); defaults to ~/.plica/config.toml
        #[arg(short = 'R', long)]
        relay: Option<String>,
        /// Retention duration (e.g. 1h, 24h, 7d; default 24h or ~/.plica/config.toml)
        #[arg(short = 't', long)]
        ttl: Option<String>,
        /// Optional filename stored inside the encrypted manifest (hidden from Relay)
        #[arg(short = 'n', long)]
        name: Option<String>,
        /// Maximum PoW search attempts per chunk (default 50,000,000)
        #[arg(long)]
        max_pow: Option<u64>,
        /// Refuse to connect unless the target Relay has a local certificate pin in ~/.plica/config.toml
        #[arg(long)]
        pinned_only: bool,
        /// Additional allowed Relay endpoint (`host:port`); repeatable, combines with config.toml `allowed_relays`
        #[arg(long = "allow-relay")]
        allow_relay: Vec<String>,
    },
    /// Download, decrypt, and verify a `capsa://` URI (or extract URI(s) from piped STDIN such as `plica log`)
    #[command(
        after_help = "Examples:\n  echo \"$URI\" | capsa get -O ./downloads\n  echo \"$URI\" | capsa get -o ./exact.bin --force\n  plica log family | capsa get --all -O ./downloads --pinned-only\n  echo \"$URI\" | capsa get | tar xzf -"
    )]
    Get {
        /// `capsa://` URI (omit or pass '-' to read from STDIN, avoiding shell history/argv exposure)
        uri: Option<String>,
        /// Write decrypted output to an exact file path (atomic verify-before-commit)
        #[arg(short = 'o', long, conflicts_with = "into")]
        output: Option<PathBuf>,
        /// Write decrypted output into a directory using the encrypted manifest's filename
        #[arg(short = 'O', long, conflicts_with = "output")]
        into: Option<PathBuf>,
        /// Download all unique URIs found in STDIN (requires `-O <dir>`)
        #[arg(long)]
        all: bool,
        /// Overwrite existing files when using `-o` or `-O`
        #[arg(short = 'f', long)]
        force: bool,
        /// Maximum plaintext bytes per file (clamped to V1 16 GiB ceiling)
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Maximum combined plaintext bytes across all files in this command
        #[arg(long)]
        max_total_bytes: Option<u64>,
        /// Maximum cumulative decrypted Relay response bytes received across the command (shared across all URIs under --all; excludes TLS/TCP handshake & outbound request headers)
        #[arg(long)]
        max_wire_bytes: Option<u64>,
        /// Maximum cumulative HashWX PoW attempts across the entire download
        #[arg(long)]
        max_total_pow: Option<u64>,
        /// Overall wall-clock timeout for the entire download (e.g. 30s, 5m, 2h; default 2h)
        #[arg(long)]
        timeout: Option<String>,
        /// Maximum PoW search attempts per read
        #[arg(long)]
        max_pow: Option<u64>,
        /// Refuse to connect unless the URI's Relay has a local certificate pin in ~/.plica/config.toml
        #[arg(long)]
        pinned_only: bool,
        /// Restrict outbound Relay connections to allowed endpoint(s) (`host:port`); repeatable, combines with config.toml `allowed_relays`
        #[arg(long = "allow-relay")]
        allow_relay: Vec<String>,
        /// Explicitly allow writing raw file bytes directly to an interactive terminal (TTY) STDOUT
        #[arg(long)]
        raw: bool,
    },
    /// Fetch encrypted manifest metadata (`DIR_BACKWARD` bounded probe, never prints secret key URI)
    #[command(
        after_help = "Examples:\n  echo \"$URI\" | capsa info\n  plica log family | capsa info --all"
    )]
    Info {
        /// `capsa://` URI (omit or pass '-' to extract from STDIN)
        uri: Option<String>,
        /// Inspect all unique URIs found in STDIN
        #[arg(long)]
        all: bool,
        /// Maximum PoW search attempts per probe
        #[arg(long)]
        max_pow: Option<u64>,
        /// Refuse to connect unless the URI's Relay has a local certificate pin in ~/.plica/config.toml
        #[arg(long)]
        pinned_only: bool,
        /// Restrict outbound Relay connections to allowed endpoint(s) (`host:port`); repeatable, combines with config.toml `allowed_relays`
        #[arg(long = "allow-relay")]
        allow_relay: Vec<String>,
    },
}

/// Read one bounded line (up to `MAX_STDIN_SCAN_LINE_BYTES`) without unbounded heap growth.
fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<Option<bool>> {
    buf.clear();
    let mut read_any = false;
    let mut truncated = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(if read_any { Some(truncated) } else { None });
        }
        read_any = true;
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = &avail[..pos];
            if buf.len().saturating_add(take.len()) <= MAX_STDIN_SCAN_LINE_BYTES {
                buf.extend_from_slice(take);
            } else {
                truncated = true;
            }
            reader.consume(pos + 1);
            return Ok(Some(truncated));
        }
        let n = avail.len();
        if buf.len().saturating_add(n) <= MAX_STDIN_SCAN_LINE_BYTES {
            buf.extend_from_slice(avail);
        } else {
            truncated = true;
        }
        reader.consume(n);
    }
}

/// Async-cancellable URI extraction from positional arg or piped STDIN: runs blocking STDIN scan
/// on a detached OS thread so `SIGINT` / `Ctrl-C` interrupts an open upstream pipe immediately!
async fn resolve_input_uris_cancellable(
    arg: Option<String>,
    all: bool,
    cancel_notify: &Notify,
) -> Result<Vec<CapsaUri>, Box<dyn std::error::Error>> {
    if let Some(raw) = arg
        && raw != "-"
    {
        return Ok(vec![CapsaUri::parse(&raw)?]);
    }
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<Vec<CapsaUri>, String>>();
    std::thread::Builder::new()
        .name("capsa-uri-scan".into())
        .spawn(move || {
            let res = resolve_stdin_uris(all).map_err(|e| e.to_string());
            let _ = tx.send(res);
        })?;
    tokio::select! {
        r = rx => match r {
            Ok(Ok(uris)) => Ok(uris),
            Ok(Err(msg)) => Err(msg.into()),
            Err(_) => Err("STDIN URI scanner terminated unexpectedly".into()),
        },
        _ = cancel_notify.notified() => {
            eprintln!("interrupted by signal");
            std::process::exit(130);
        }
    }
}

/// Incrementally stream STDIN with a bounded per-line buffer (O(1) memory for default latest-URI
/// mode, O(N) HashSet dedup for `--all` mode) to extract valid `capsa://` URIs.
fn resolve_stdin_uris(all: bool) -> Result<Vec<CapsaUri>, Box<dyn std::error::Error>> {
    let stdin = io::stdin();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut raw_line = Vec::new();

    if all {
        const MAX_ALL_URIS: usize = 10_000;
        let mut unique = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(truncated) = read_bounded_line(&mut reader, &mut raw_line)? {
            if truncated {
                return Err(format!(
                    "STDIN line exceeds {MAX_STDIN_SCAN_LINE_BYTES}-byte URI scan limit"
                )
                .into());
            }
            let line = String::from_utf8_lossy(&raw_line);
            for u in extract_capsa_uris(&line) {
                let canonical = u.to_uri_string();
                if seen.insert(canonical) {
                    if unique.len() >= MAX_ALL_URIS {
                        return Err(format!(
                            "STDIN contains more than {MAX_ALL_URIS} distinct capsa:// URIs"
                        )
                        .into());
                    }
                    unique.push(u);
                }
            }
        }
        if unique.is_empty() {
            return Err("no valid capsa:// URI found on STDIN".into());
        }
        Ok(unique)
    } else {
        let mut latest: Option<CapsaUri> = None;
        while let Some(truncated) = read_bounded_line(&mut reader, &mut raw_line)? {
            if truncated {
                return Err(format!(
                    "STDIN line exceeds {MAX_STDIN_SCAN_LINE_BYTES}-byte URI scan limit"
                )
                .into());
            }
            let line = String::from_utf8_lossy(&raw_line);
            if let Some(u) = extract_capsa_uris(&line).into_iter().last() {
                latest = Some(u);
            }
        }
        match latest {
            Some(u) => Ok(vec![u]),
            None => Err("no valid capsa:// URI found on STDIN".into()),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let defaults = SharedRelayDefaults::load().map_err(|e| e.to_string())?;
    let default_max_pow = defaults.max_pow_attempts.unwrap_or(50_000_000);

    // Unified Ctrl-C cancellation handle: immediately aborts in-flight blocking PoW solving
    // AND drops active network/file futures (triggering RAII temp-file & socket cleanup).
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());
    {
        let flag = Arc::clone(&cancel_flag);
        let notify = Arc::clone(&cancel_notify);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                flag.store(true, Ordering::Relaxed);
                notify.notify_waiters();
            }
        });
    }

    match cli.command {
        Commands::Put {
            file,
            relay,
            ttl,
            name,
            max_pow,
            pinned_only,
            allow_relay,
        } => {
            let raw_relay = relay.or(defaults.default_relay.clone()).ok_or(
                "--relay is required (or configure default_relay in ~/.plica/config.toml)",
            )?;
            let (endpoint, inline_pin) = split_relay_and_pin(&raw_relay)?;
            defaults
                .check_outbound_relay_policy(&endpoint, &allow_relay, pinned_only)
                .map_err(|e| e.to_string())?;
            let local_pin = defaults.pin_for_relay(&endpoint)?;
            let pin = capsa::resolve_effective_pin(&endpoint, local_pin, inline_pin)?;

            let ttl_str = ttl
                .or(defaults.default_ttl.clone())
                .unwrap_or_else(|| "24h".to_string());
            let ttl_secs = parse_duration_secs(&ttl_str)?;
            let max_pow_attempts = max_pow.unwrap_or(default_max_pow);

            let res = match file {
                Some(path) if path.as_os_str() != "-" => {
                    let inferred_name = name.or_else(|| {
                        path.file_name()
                            .and_then(|s| s.to_str())
                            .map(|s| s.to_string())
                    });
                    let f = File::open(&path)?;
                    let known_size = f.metadata().ok().map(|m| m.len());
                    tokio::select! {
                        r = put_stream_cancellable(
                            BufReader::new(f),
                            known_size,
                            &endpoint,
                            pin,
                            ttl_secs,
                            inferred_name,
                            max_pow_attempts,
                            Some(Arc::clone(&cancel_flag)),
                        ) => r?,
                        _ = cancel_notify.notified() => {
                            eprintln!("interrupted by signal");
                            std::process::exit(130);
                        }
                    }
                }
                _ => {
                    tokio::select! {
                        r = put_stream_cancellable(
                            io::stdin(),
                            None,
                            &endpoint,
                            pin,
                            ttl_secs,
                            name,
                            max_pow_attempts,
                            Some(Arc::clone(&cancel_flag)),
                        ) => r?,
                        _ = cancel_notify.notified() => {
                            eprintln!("interrupted by signal");
                            std::process::exit(130);
                        }
                    }
                }
            };

            let uri_str = res.uri.to_uri_string();
            eprintln!(
                "uploaded {} bytes ({} chunks) name={} ttl={}s earliest_expires_at={} sha256={}",
                res.total_bytes,
                res.data_chunks,
                res.filename.as_deref().unwrap_or("-"),
                ttl_secs,
                res.expires_at,
                hex::encode(res.sha256)
            );
            println!("{uri_str}");
        }

        Commands::Get {
            uri,
            output,
            into,
            all,
            force,
            max_bytes,
            max_total_bytes,
            max_wire_bytes,
            max_total_pow,
            timeout,
            max_pow,
            pinned_only,
            allow_relay,
            raw,
        } => {
            if all && into.is_none() {
                return Err(
                    "--all requires `-O <dir>` so multiple files can be saved cleanly".into(),
                );
            }
            if output.is_none() && into.is_none() && io::stdout().is_terminal() && !raw {
                return Err(
                    "refusing to write raw file bytes to an interactive terminal (use -o <file>, -O <dir>, pipe/redirect STDOUT, or pass --raw)"
                        .into(),
                );
            }
            let timeout_dur = match timeout {
                Some(ref raw_t) => Some(std::time::Duration::from_secs(
                    parse_duration_secs(raw_t)
                        .map_err(|e| format!("invalid --timeout '{raw_t}': {e}"))?,
                )),
                None => None,
            };
            let max_pow_attempts = max_pow.unwrap_or(default_max_pow);
            let byte_cap = max_bytes
                .unwrap_or(MAX_DROP_TOTAL_BYTES)
                .min(MAX_DROP_TOTAL_BYTES);
            // Share ONE command-level cumulative budget across ALL URIs in `capsa get --all`!
            let base_budgets = DownloadBudgets {
                max_bytes,
                max_wire_bytes,
                max_total_pow,
                timeout: timeout_dur,
                shared_budget: None,
            };
            let (shared_cmd_budget, deadline) =
                build_transfer_budget(&base_budgets, byte_cap, max_pow_attempts)?;
            let uris = tokio::time::timeout_at(
                deadline.into(),
                resolve_input_uris_cancellable(uri, all, &cancel_notify),
            )
            .await
            .map_err(|_| "overall --timeout budget exceeded while reading URIs")??;
            let mut remaining = max_total_bytes.unwrap_or(u64::MAX);
            for u in uris {
                let budgets = DownloadBudgets {
                    max_bytes: Some(byte_cap.min(remaining)),
                    shared_budget: Some(Arc::clone(&shared_cmd_budget)),
                    ..base_budgets
                };
                defaults
                    .check_outbound_relay_policy(&u.relay, &allow_relay, pinned_only)
                    .map_err(|e| e.to_string())?;
                let local_pin = defaults.pin_for_relay(&u.relay)?;
                if let Some(ref out_path) = output {
                    let dl = async {
                        tokio::select! {
                            res = download_to_file_atomic_with_budgets(
                                &u, out_path, force, local_pin, max_pow_attempts, budgets.clone(), Some(Arc::clone(&cancel_flag))
                            ) => Some(res),
                            _ = cancel_notify.notified() => None,
                        }
                    }
                    .await;
                    let info = match dl {
                        Some(res) => res?,
                        None => {
                            eprintln!("interrupted by signal (temporary file cleaned up)");
                            std::process::exit(130);
                        }
                    };
                    eprintln!(
                        "saved {} ({} bytes, sha256={})",
                        out_path.display(),
                        info.manifest.total_bytes,
                        hex::encode(info.manifest.sha256)
                    );
                } else if let Some(ref dir) = into {
                    let dl = async {
                        tokio::select! {
                            res = download_into_dir_atomic_with_budgets(
                                &u, dir, force, local_pin, max_pow_attempts, budgets.clone(), Some(Arc::clone(&cancel_flag))
                            ) => Some(res),
                            _ = cancel_notify.notified() => None,
                        }
                    }
                    .await;
                    let (saved_path, info) = match dl {
                        Some(res) => res?,
                        None => {
                            eprintln!("interrupted by signal (temporary file cleaned up)");
                            std::process::exit(130);
                        }
                    };
                    // Only -O accepts multiple URIs. The next manifest must fit the remaining total.
                    remaining -= info.manifest.total_bytes;
                    eprintln!(
                        "saved {} ({} bytes, sha256={})",
                        saved_path.display(),
                        info.manifest.total_bytes,
                        hex::encode(info.manifest.sha256)
                    );
                } else {
                    let stdout = io::stdout();
                    let mut lock = stdout.lock();
                    let deadline = shared_cmd_budget.deadline();
                    let mut out_writer =
                        CancellableStdoutWriter::new(&mut lock, Arc::clone(&cancel_flag), deadline);
                    let dl = async {
                        tokio::select! {
                            res = get_stream_with_budgets(
                                &u,
                                &mut out_writer,
                                local_pin,
                                max_pow_attempts,
                                budgets.clone(),
                                Some(Arc::clone(&cancel_flag)),
                            ) => Some(res),
                            _ = cancel_notify.notified() => None,
                        }
                    }
                    .await;
                    let info = match dl {
                        Some(Ok(info)) => info,
                        Some(Err(_)) if cancel_flag.load(Ordering::Relaxed) => {
                            eprintln!("interrupted by signal");
                            std::process::exit(130);
                        }
                        Some(Err(e)) => return Err(e.into()),
                        None => {
                            eprintln!("interrupted by signal");
                            std::process::exit(130);
                        }
                    };
                    out_writer.flush()?;
                    if cancel_flag.load(Ordering::Relaxed) {
                        eprintln!("interrupted by signal");
                        std::process::exit(130);
                    }
                    shared_cmd_budget.check()?;
                    eprintln!(
                        "verified {} bytes name={} sha256={}",
                        info.manifest.total_bytes,
                        info.manifest.filename.as_deref().unwrap_or("-"),
                        hex::encode(info.manifest.sha256)
                    );
                }
            }
        }

        Commands::Info {
            uri,
            all,
            max_pow,
            pinned_only,
            allow_relay,
        } => {
            let uris = resolve_input_uris_cancellable(uri, all, &cancel_notify).await?;
            let max_pow_attempts = max_pow.unwrap_or(default_max_pow);
            for u in uris {
                defaults
                    .check_outbound_relay_policy(&u.relay, &allow_relay, pinned_only)
                    .map_err(|e| e.to_string())?;
                let local_pin = defaults.pin_for_relay(&u.relay)?;
                let info = tokio::select! {
                    res = fetch_info_with_cancel(&u, local_pin, max_pow_attempts, Some(Arc::clone(&cancel_flag))) => res?,
                    _ = cancel_notify.notified() => {
                        eprintln!("interrupted by signal");
                        std::process::exit(130);
                    }
                };
                // Never echo the raw secret key URI into STDOUT logs/pipes — output relay authority instead!
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    info.manifest.filename.as_deref().unwrap_or("-"),
                    info.manifest.total_bytes,
                    info.manifest.total_chunks,
                    info.expires_at,
                    hex::encode(info.manifest.sha256),
                    u.relay
                );
            }
        }
    }

    Ok(())
}

/// Non-retrying sentinel error returned by [`CancellableStdoutWriter`] on application cancellation
/// (`SIGINT`/`Ctrl-C`). Using `ErrorKind::Other` (NEVER `ErrorKind::Interrupted`) guarantees that
/// Rust's `std::io::Write::write_all` exits immediately instead of spinning in an infinite retry loop!
#[derive(Debug)]
struct StdoutCancelled;

impl std::fmt::Display for StdoutCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("interrupted by signal")
    }
}

impl std::error::Error for StdoutCancelled {}

/// STDOUT wrapper that polls pipe/socket readiness in 50ms slices on Unix (without mutating
/// `O_NONBLOCK` on fd 1) and writes at most the descriptor-specific pipe limit per ready wakeup so a stalled
/// downstream pipe interrupts promptly on `SIGINT` or `--timeout`!
struct CancellableStdoutWriter<'a> {
    inner: &'a mut io::StdoutLock<'static>,
    cancel: Arc<AtomicBool>,
    deadline: Option<std::time::Instant>,
    #[cfg(unix)]
    pipe_write_size: Option<usize>,
}

impl<'a> CancellableStdoutWriter<'a> {
    fn new(
        inner: &'a mut io::StdoutLock<'static>,
        cancel: Arc<AtomicBool>,
        deadline: Option<std::time::Instant>,
    ) -> Self {
        #[cfg(unix)]
        let pipe_write_size = {
            use std::os::unix::io::AsRawFd;
            let fd = inner.as_raw_fd();
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } == 0 {
                let ftype = st.st_mode & libc::S_IFMT;
                (ftype == libc::S_IFIFO || ftype == libc::S_IFSOCK).then(|| {
                    let limit = unsafe { libc::fpathconf(fd, libc::_PC_PIPE_BUF) };
                    if limit > 0 {
                        (limit as usize).min(4096)
                    } else {
                        512
                    }
                })
            } else {
                None
            }
        };
        Self {
            inner,
            cancel,
            deadline,
            #[cfg(unix)]
            pipe_write_size,
        }
    }

    fn check_abort(&self) -> io::Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other(StdoutCancelled));
        }
        if self
            .deadline
            .is_some_and(|dl| std::time::Instant::now() >= dl)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "overall --timeout budget exceeded",
            ));
        }
        Ok(())
    }

    fn write_handling_os_eintr(&mut self, slice: &[u8]) -> io::Result<usize> {
        loop {
            self.check_abort()?;
            match self.inner.write(slice) {
                Ok(n) => {
                    self.check_abort()?;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    // Genuine transient OS EINTR: re-check application cancel/timeout before retrying.
                    self.check_abort()?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl io::Write for CancellableStdoutWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check_abort()?;
        if buf.is_empty() {
            return Ok(0);
        }
        #[cfg(unix)]
        if let Some(write_size) = self.pipe_write_size {
            use std::os::unix::io::AsRawFd;
            let fd = self.inner.as_raw_fd();
            loop {
                self.check_abort()?;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                if rc == 0 {
                    continue;
                }
                if (pfd.revents & libc::POLLNVAL) != 0 {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "stdout closed"));
                }
                // Respect this descriptor's atomic pipe write limit, including on macOS.
                let slice = &buf[..buf.len().min(write_size)];
                return self.write_handling_os_eintr(slice);
            }
        }
        self.write_handling_os_eintr(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        loop {
            self.check_abort()?;
            match self.inner.flush() {
                Ok(()) => {
                    self.check_abort()?;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    self.check_abort()?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}
