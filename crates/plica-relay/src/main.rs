use clap::{Parser, Subcommand};
use plica_relay::load_control::{BasePrices, LoadControlConfig};
use plica_relay::pg_storage::{PgStorage, RelayStore, pg_url_has_inline_password};
use plica_relay::server::{RelayConfig, RelayState, start_relay};
use plica_relay::storage::RelayStorage;
use plica_relay::transport::{
    build_server_config, generate_self_signed_cert, load_cert_and_key, write_secret_file_0600,
};
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

fn sidecar(db: &Path, suffix: &str) -> PathBuf {
    let mut path = db.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

// Older versions replaced the database extension. A legacy pair could belong
// to a different database, so require the operator to choose it explicitly.
fn default_tls_paths(db: &Path) -> Result<(PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let cert = sidecar(db, ".cert.pem");
    let key = sidecar(db, ".key.pem");
    if !cert.try_exists()? && !key.try_exists()? {
        let old_cert = db.with_extension("cert.pem");
        let old_key = db.with_extension("key.pem");
        match (old_cert.try_exists()?, old_key.try_exists()?) {
            (false, false) => {}
            (true, true) => return Err(format!(
                "legacy TLS files found. Verify ownership, then pass --cert '{}' --key '{}' to keep the existing pin, or select a separate directory for a new instance",
                old_cert.display(), old_key.display()
            ).into()),
            _ => return Err(format!("incomplete default TLS key pair at '{}' and '{}'. Restore the missing legacy file before migration", old_cert.display(), old_key.display()).into()),
        }
    }
    Ok((cert, key))
}

fn write_exclusive_cert_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn sync_dir_best_effort(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        if let Ok(d) = fs::File::open(dir) {
            d.sync_all()?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[derive(Parser)]
#[command(
    name = "plica-relay",
    version,
    about = "Relay V1 PoW-priced ephemeral byte storage server",
    after_help = "Examples:\n  plica-relay serve --listen 0.0.0.0:7443 --db /var/lib/plica-relay/relay.db --max-disk-mb 4096\n  plica-relay serve --listen 127.0.0.1:7443 --cert fullchain.pem --key privkey.pem\n\nRun `plica-relay serve -h` for all storage, TLS, pricing, and quota flags."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Relay V1 server
    Serve {
        /// Listen address (host:port)
        #[arg(long, default_value = "127.0.0.1:7443")]
        listen: SocketAddr,

        /// SQLite storage path (default V1 backend unless PostgreSQL is configured)
        #[arg(long, default_value = "relay.db")]
        db: PathBuf,

        /// Optional PostgreSQL connection URL (experimental; prefer env PLICA_RELAY_POSTGRES_URL
        /// or --postgres-url-file to avoid exposing credentials in process argv)
        #[arg(long)]
        postgres_url: Option<String>,

        /// Read PostgreSQL connection URL from a private file instead of CLI argv (experimental)
        #[arg(long, conflicts_with = "postgres_url")]
        postgres_url_file: Option<PathBuf>,

        /// Allow plaintext for local PostgreSQL in prefer mode. Remote hosts always require TLS.
        #[arg(long, default_value_t = false)]
        postgres_insecure_no_tls: bool,

        /// TLS certificate PEM path (auto-generates self-signed cert if omitted)
        #[arg(long)]
        cert: Option<PathBuf>,

        /// TLS private key PEM path
        #[arg(long)]
        key: Option<PathBuf>,

        /// SAN hostnames/IPs when auto-generating a self-signed certificate
        #[arg(long, default_value = "localhost,127.0.0.1")]
        san: String,

        /// Maximum stored bytes in MiB
        #[arg(long, default_value_t = 1024)]
        max_storage_mb: u64,

        /// Maximum WAIT duration in seconds
        #[arg(long, default_value_t = 3600)]
        max_wait_secs: u32,

        /// Maximum record TTL in days
        #[arg(long, default_value_t = 90)]
        max_ttl_days: u64,

        /// Maximum single record payload size in bytes (default 1 MiB)
        #[arg(long, default_value_t = 1024 * 1024)]
        max_record_len: u32,

        /// Maximum READ budget in bytes (default 4 MiB, must be >= max_record_len + 20)
        #[arg(long, default_value_t = 4 * 1024 * 1024)]
        max_read_budget: u32,

        /// Base PoW operation_cost (default 100.0, must be > 0)
        #[arg(long)]
        op_cost: Option<f64>,

        /// Base PoW ingress_cost per byte (default 0.10, >= 0)
        #[arg(long)]
        ingress_cost: Option<f64>,

        /// Base PoW egress_cost per byte (default 0.05, >= 0)
        #[arg(long)]
        egress_cost: Option<f64>,

        /// Base PoW storage_cost per byte-second (default 5.0e-7, >= 0)
        #[arg(long)]
        storage_cost: Option<f64>,

        /// Base PoW wait_cost per second (default 0.5, >= 0)
        #[arg(long)]
        wait_cost: Option<f64>,
    },
}

fn resolve_base_prices(
    op_cost: Option<f64>,
    ingress_cost: Option<f64>,
    egress_cost: Option<f64>,
    storage_cost: Option<f64>,
    wait_cost: Option<f64>,
) -> Result<BasePrices, String> {
    let mut bp = BasePrices::default();
    if let Some(v) = op_cost {
        if !v.is_finite() || v <= 0.0 {
            return Err("--op-cost must be finite and > 0".into());
        }
        bp.operation_cost = v;
    }
    for (name, opt, field) in [
        ("--ingress-cost", ingress_cost, &mut bp.ingress_cost),
        ("--egress-cost", egress_cost, &mut bp.egress_cost),
        ("--storage-cost", storage_cost, &mut bp.storage_cost),
        ("--wait-cost", wait_cost, &mut bp.wait_cost),
    ] {
        if let Some(v) = opt {
            if !v.is_finite() || v < 0.0 {
                return Err(format!("{name} must be finite and >= 0"));
            }
            *field = v;
        }
    }
    Ok(bp)
}

async fn wait_for_stop_or_fatal(
    running: &mut plica_relay::server::RunningRelay,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        let fatal_exit = tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
                info!("shutting down Relay (SIGINT)");
                None
            }
            _ = sigterm.recv() => {
                info!("shutting down Relay (SIGTERM)");
                None
            }
            reason = running.wait_fatal_exit() => {
                tracing::error!(%reason, "Relay terminating due to fatal runtime condition");
                eprintln!("fatal: {reason}");
                Some(reason)
            }
        };
        Ok(fatal_exit)
    }
    #[cfg(not(unix))]
    {
        let fatal_exit = tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res?;
                info!("shutting down Relay (SIGINT)");
                None
            }
            reason = running.wait_fatal_exit() => {
                tracing::error!(%reason, "Relay terminating due to fatal runtime condition");
                eprintln!("fatal: {reason}");
                Some(reason)
            }
        };
        Ok(fatal_exit)
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve {
            listen,
            db,
            postgres_url,
            postgres_url_file,
            postgres_insecure_no_tls,
            cert,
            key,
            san,
            max_storage_mb,
            max_wait_secs,
            max_ttl_days,
            max_record_len,
            max_read_budget,
            op_cost,
            ingress_cost,
            egress_cost,
            storage_cost,
            wait_cost,
        } => {
            let effective_pg_url = if let Some(ref path) = postgres_url_file {
                let raw = fs::read_to_string(path)?;
                let trimmed = raw.trim().to_string();
                if trimmed.is_empty() {
                    return Err("--postgres-url-file is empty".into());
                }
                Some(trimmed)
            } else if let Some(url) = postgres_url {
                if pg_url_has_inline_password(&url) {
                    eprintln!(
                        "warning: PostgreSQL password passed via CLI --postgres-url is visible in process listings; prefer PLICA_RELAY_POSTGRES_URL or --postgres-url-file"
                    );
                }
                Some(url)
            } else {
                std::env::var("PLICA_RELAY_POSTGRES_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };

            if effective_pg_url.is_none()
                && let Some(parent) = db.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }

            if max_storage_mb == 0 {
                return Err("--max-storage-mb must be >= 1".into());
            }
            if max_wait_secs == 0 {
                return Err("--max-wait-secs must be >= 1".into());
            }
            if max_ttl_days == 0 {
                return Err("--max-ttl-days must be >= 1".into());
            }
            let max_storage_bytes = max_storage_mb
                .checked_mul(1024 * 1024)
                .ok_or("--max-storage-mb overflows u64 bytes")?;
            let base_prices =
                resolve_base_prices(op_cost, ingress_cost, egress_cost, storage_cost, wait_cost)?;
            let max_ttl = max_ttl_days
                .checked_mul(86_400)
                .ok_or("--max-ttl-days overflows u64 seconds")?;
            let relay_cfg = RelayConfig {
                max_record_len,
                max_read_budget,
                max_wait_duration: max_wait_secs,
                max_ttl,
                load_control: LoadControlConfig {
                    base_prices,
                    ..Default::default()
                },
                ..Default::default()
            };

            // Acquire single-instance storage lock BEFORE generating/writing default TLS files
            // so concurrent startups are serialized and cannot produce mismatched cert/key pairs!
            let store = if let Some(ref pg_url) = effective_pg_url {
                info!("connecting Relay V1 PostgreSQL storage backend (experimental)");
                RelayStore::Postgres(Arc::new(
                    PgStorage::connect(pg_url, max_storage_bytes, postgres_insecure_no_tls).await?,
                ))
            } else {
                RelayStore::Sqlite(Arc::new(RelayStorage::open(&db, max_storage_bytes)?))
            };

            let (certs, priv_key, pin) = match (cert, key) {
                (Some(c), Some(k)) => load_cert_and_key(&c, &k)?,
                (None, None) => {
                    if let Some(parent) = db.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        fs::create_dir_all(parent)?;
                    }
                    // PostgreSQL installations may have distinct storage locks but share a TLS directory.
                    let tls_lock = fs::OpenOptions::new()
                        .create(true)
                        .truncate(false)
                        .write(true)
                        .open(sidecar(&db, ".tls.lock"))?;
                    tls_lock.try_lock()?;
                    let (default_cert, default_key) = default_tls_paths(&db)?;
                    let cert_exists = default_cert.try_exists()?;
                    let key_exists = default_key.try_exists()?;
                    if cert_exists && key_exists {
                        load_cert_and_key(&default_cert, &default_key)?
                    } else if cert_exists || key_exists {
                        return Err(format!(
                            "incomplete default TLS key pair: '{}' exists={} while '{}' exists={}; refusing to silently regenerate and rotate trusted TLS pin (restore the missing file or remove both explicitly)",
                            default_cert.display(),
                            cert_exists,
                            default_key.display(),
                            key_exists
                        )
                        .into());
                    } else {
                        let sans: Vec<String> = san
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        let (c, k, pin, c_pem, k_pem) = generate_self_signed_cert(sans)?;
                        let nanos = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos();
                        let suffix = format!("{}.{nanos:x}", std::process::id());
                        let tmp_cert =
                            default_cert.with_extension(format!("cert.pem.tmp.{suffix}"));
                        let tmp_key = default_key.with_extension(format!("key.pem.tmp.{suffix}"));
                        write_secret_file_0600(&tmp_key, k_pem.as_bytes())?;
                        if let Err(e) = write_exclusive_cert_file(&tmp_cert, c_pem.as_bytes()) {
                            let _ = fs::remove_file(&tmp_key);
                            return Err(e.into());
                        }
                        if let Err(e) = fs::rename(&tmp_key, &default_key) {
                            let _ = fs::remove_file(&tmp_key);
                            let _ = fs::remove_file(&tmp_cert);
                            return Err(e.into());
                        }
                        if let Err(e) = fs::rename(&tmp_cert, &default_cert) {
                            let _ = fs::remove_file(&default_key);
                            let _ = fs::remove_file(&tmp_cert);
                            return Err(e.into());
                        }
                        if let Some(parent) = default_key.parent() {
                            let dir = if parent.as_os_str().is_empty() {
                                Path::new(".")
                            } else {
                                parent
                            };
                            sync_dir_best_effort(dir)?;
                        }
                        info!(
                            cert = %default_cert.display(),
                            key = %default_key.display(),
                            "generated self-signed TLS certificate"
                        );
                        (c, k, pin)
                    }
                }
                _ => {
                    return Err("both --cert and --key must be provided together".into());
                }
            };

            let tls_cfg = build_server_config(certs, priv_key)?;
            let backend = store.backend_name();
            let state = RelayState::with_store(relay_cfg, store);

            let mut running = start_relay(listen, tls_cfg, state).await?;
            eprintln!(
                "Relay V1 listening on {} (backend={})",
                running.local_addr, backend
            );
            eprintln!("TLS cert SHA-256 pin: {}", hex::encode(pin));

            let fatal_exit = wait_for_stop_or_fatal(&mut running).await?;
            running.shutdown_and_wait().await;
            if let Some(reason) = fatal_exit {
                return Err(reason.into());
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_paths_isolate_extensions_and_require_explicit_legacy_choice() {
        let dir = std::env::temp_dir().join(format!("plica-tls-paths-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let db = dir.join("relay.db");
        let first = default_tls_paths(&db).unwrap();
        assert_eq!(first.0, dir.join("relay.db.cert.pem"));
        assert_eq!(first.1, dir.join("relay.db.key.pem"));
        assert_ne!(first, default_tls_paths(&dir.join("relay.sqlite")).unwrap());
        fs::write(dir.join("relay.cert.pem"), b"old").unwrap();
        fs::write(dir.join("relay.key.pem"), b"old").unwrap();
        assert!(
            default_tls_paths(&db)
                .unwrap_err()
                .to_string()
                .contains("--cert")
        );
        assert!(!first.1.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cli_parses_postgres_url_and_five_base_prices() {
        let cli = Cli::try_parse_from([
            "plica-relay",
            "serve",
            "--postgres-url",
            "postgres://relay:secret@127.0.0.1:5432/relay",
            "--op-cost",
            "250.5",
            "--ingress-cost",
            "0.25",
            "--egress-cost",
            "0.1",
            "--storage-cost",
            "1e-6",
            "--wait-cost",
            "1.5",
        ])
        .unwrap();
        match cli.command {
            Commands::Serve {
                postgres_url,
                op_cost,
                ingress_cost,
                egress_cost,
                storage_cost,
                wait_cost,
                ..
            } => {
                assert_eq!(
                    postgres_url.as_deref(),
                    Some("postgres://relay:secret@127.0.0.1:5432/relay")
                );
                let bp = resolve_base_prices(
                    op_cost,
                    ingress_cost,
                    egress_cost,
                    storage_cost,
                    wait_cost,
                )
                .unwrap();
                assert_eq!(bp.operation_cost, 250.5);
                assert_eq!(bp.ingress_cost, 0.25);
                assert_eq!(bp.egress_cost, 0.1);
                assert_eq!(bp.storage_cost, 1e-6);
                assert_eq!(bp.wait_cost, 1.5);
            }
        }
        assert!(resolve_base_prices(Some(0.0), None, None, None, None).is_err());
        assert!(resolve_base_prices(None, Some(-0.1), None, None, None).is_err());
        assert!(resolve_base_prices(None, None, Some(f64::NAN), None, None).is_err());
    }
}
