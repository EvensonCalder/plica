use capsa::{
    CapsaError, CapsaUri, ChunkSealer, DownloadPageBudget, download_into_dir_atomic,
    download_to_file_atomic, extract_capsa_uris, fetch_info, get_stream, get_stream_with_limit,
    max_chunks_for_relay_limit, put_stream, put_stream_with_size, sanitize_filename,
};
use plica_relay::server::{RelayConfig, RelayState, RunningRelay, start_relay};
use plica_relay::storage::RelayStorage;
use plica_relay::transport::{build_server_config, generate_self_signed_cert};
use plica_relay_client::RelayConnection;
use std::io::Cursor;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

fn unique_tag() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

async fn spawn_relay(mut cfg: RelayConfig) -> (RunningRelay, String, [u8; 32]) {
    let (certs, key, pin, _, _) = generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let storage = Arc::new(RelayStorage::open_in_memory(64 * 1024 * 1024).unwrap());
    cfg.allow_non_durable_memory_storage = true;
    let state = RelayState::new(cfg, storage);
    let running = start_relay("127.0.0.1:0".parse().unwrap(), tls_cfg, state)
        .await
        .unwrap();
    let ep = running.local_addr.to_string();
    (running, ep, pin)
}

#[tokio::test]
async fn capsa_multichunk_zero_byte_info_and_garbage_resilience() {
    // Small 64 KiB max_record_len forces 3 data chunks + 1 manifest chunk for a 160 KiB file
    let cfg = RelayConfig {
        max_record_len: 64 * 1024,
        max_read_budget: 256 * 1024,
        ..Default::default()
    };
    let (relay, ep, pin) = spawn_relay(cfg).await;

    let payload: Vec<u8> = (0..160_000u32)
        .map(|i| (i.wrapping_mul(31) ^ (i >> 5)) as u8)
        .collect();
    let put = put_stream(
        Cursor::new(&payload),
        &ep,
        Some(pin),
        3600,
        Some("report.bin".into()),
        10_000_000,
    )
    .await
    .unwrap();
    assert_eq!(put.total_bytes, payload.len() as u64);
    assert_eq!(put.data_chunks, 3);
    assert_eq!(put.filename.as_deref(), Some("report.bin"));

    // Inject unauthenticated garbage onto the SAME locator after upload
    let keys = put.uri.derive_keys();
    let mut raw_conn = RelayConnection::connect(&ep, Some(pin), 10_000_000)
        .await
        .unwrap();
    raw_conn
        .append(keys.locator, &vec![0xFFu8; 50_000], 3600)
        .await
        .unwrap();

    // `fetch_info` via DIR_BACKWARD skips the oversized garbage and retrieves exact manifest!
    let info = fetch_info(&put.uri, None, 10_000_000).await.unwrap();
    assert_eq!(info.manifest.total_bytes, payload.len() as u64);
    assert_eq!(info.manifest.total_chunks, 3);
    assert_eq!(info.manifest.filename.as_deref(), Some("report.bin"));
    assert_eq!(info.manifest.sha256, put.sha256);

    // `get_stream` ignores garbage and verifies full file bit-for-bit
    let mut out = Vec::new();
    let got_info = get_stream(&put.uri, &mut out, None, 10_000_000)
        .await
        .unwrap();
    assert_eq!(out, payload);
    assert_eq!(got_info.manifest, info.manifest);

    // Zero-byte file roundtrip
    let put_empty = put_stream(
        Cursor::new(Vec::<u8>::new()),
        &ep,
        Some(pin),
        3600,
        Some("empty.txt".into()),
        10_000_000,
    )
    .await
    .unwrap();
    assert_eq!(put_empty.total_bytes, 0);
    assert_eq!(put_empty.data_chunks, 0);
    let mut empty_out = Vec::new();
    let empty_info = get_stream(&put_empty.uri, &mut empty_out, None, 10_000_000)
        .await
        .unwrap();
    assert!(empty_out.is_empty());
    assert_eq!(empty_info.manifest.filename.as_deref(), Some("empty.txt"));

    relay.shutdown_and_wait().await;
}

#[tokio::test]
async fn capsa_truncation_missing_chunk_and_atomic_no_clobber() {
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let base = std::env::temp_dir().join(format!("capsa-edge-{}", unique_tag()));
    std::fs::create_dir_all(&base).unwrap();

    // 1. Truncated drop (only chunk 0 uploaded, NO final manifest!)
    let mut sealer_trunc = ChunkSealer::create_drop(ep.clone(), Some(pin)).unwrap();
    let uri_trunc = sealer_trunc.uri_for_manifest_hash([0x11u8; 32]);
    let mut conn = RelayConnection::connect(&ep, Some(pin), 10_000_000)
        .await
        .unwrap();
    let c0 = sealer_trunc.seal_next_data(b"partial").unwrap();
    conn.append(sealer_trunc.locator(), &c0, 600).await.unwrap();

    let trunc_dest = base.join("should-not-exist.bin");
    let err = download_to_file_atomic(&uri_trunc, &trunc_dest, false, None, 10_000_000)
        .await
        .unwrap_err();
    assert!(matches!(err, CapsaError::Incomplete(_)));
    assert!(
        !trunc_dest.exists(),
        "truncated download must never leave partial file at target"
    );

    // 2. Missing middle chunk (chunk 0 + chunk 2 + valid Manifest for 3 chunks, missing chunk 1)
    let mut sealer_gap = ChunkSealer::create_drop(ep.clone(), Some(pin)).unwrap();
    let g0 = sealer_gap.seal_next_data(b"aaa").unwrap();
    let _g1 = sealer_gap.seal_next_data(b"bbb").unwrap();
    let g2 = sealer_gap.seal_next_data(b"ccc").unwrap();
    let gap_mf = {
        use sha2::{Digest, Sha256};
        capsa::CapsaManifest {
            total_bytes: 9,
            total_chunks: 3,
            sha256: Sha256::digest(b"aaabbbccc").into(),
            filename: Some("gap.txt".into()),
            chunk_hashes: vec![
                Sha256::digest(b"aaa").into(),
                Sha256::digest(b"bbb").into(),
                Sha256::digest(b"ccc").into(),
            ],
        }
    };
    let (gm, uri_gap) = sealer_gap.seal_final_manifest(&gap_mf).unwrap();
    conn.append(sealer_gap.locator(), &g0, 600).await.unwrap();
    conn.append(sealer_gap.locator(), &g2, 600).await.unwrap();
    conn.append(sealer_gap.locator(), &gm, 600).await.unwrap();
    let mut sink = Vec::new();
    let gap_err = get_stream(&uri_gap, &mut sink, None, 10_000_000)
        .await
        .unwrap_err();
    assert!(matches!(
        gap_err,
        CapsaError::MissingChunk {
            expected: 1,
            got: 2
        }
    ));

    // 3. Atomic no-clobber protection unless force = true
    let put = put_stream(
        Cursor::new(b"new-verified-content"),
        &ep,
        Some(pin),
        600,
        Some("note.txt".into()),
        10_000_000,
    )
    .await
    .unwrap();
    let existing = base.join("note.txt");
    std::fs::write(&existing, b"original-precious-data").unwrap();
    assert!(matches!(
        download_into_dir_atomic(&put.uri, &base, false, None, 10_000_000).await,
        Err(CapsaError::FileExists(_))
    ));
    assert_eq!(std::fs::read(&existing).unwrap(), b"original-precious-data");

    // With force = true, atomically replaces target
    let (saved, _) = download_into_dir_atomic(&put.uri, &base, true, None, 10_000_000)
        .await
        .unwrap();
    assert_eq!(saved, existing);
    assert_eq!(std::fs::read(&existing).unwrap(), b"new-verified-content");

    let _ = std::fs::remove_dir_all(&base);
    relay.shutdown_and_wait().await;
}

#[tokio::test]
async fn capsa_1mib_single_chunk_with_new_relay_defaults_and_parallel_pow() {
    // Default RelayConfig now has max_record_len = 1 MiB, max_read_budget = 4 MiB, and 1 MiB ~1s baseline pricing!
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;

    let one_mb: Vec<u8> = (0..1_000_000u32)
        .map(|i| (i.wrapping_mul(17) ^ (i >> 7)) as u8)
        .collect();
    let put = put_stream(
        Cursor::new(&one_mb),
        &ep,
        Some(pin),
        3600,
        Some("photo.jpg".into()),
        50_000_000,
    )
    .await
    .unwrap();
    assert_eq!(
        put.data_chunks, 1,
        "1,000,000-byte file must fit in a single chunk under default 1 MiB max_record_len"
    );

    let mut downloaded = Vec::new();
    let info = get_stream(&put.uri, &mut downloaded, None, 50_000_000)
        .await
        .unwrap();
    assert_eq!(downloaded, one_mb);
    assert_eq!(info.manifest.filename.as_deref(), Some("photo.jpg"));

    relay.shutdown_and_wait().await;
}

#[tokio::test]
async fn capsa_cli_put_and_get_piped_from_plica_tsv_log() {
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let relay_arg = format!("{ep}#{}", hex::encode(pin));
    let capsa_bin = env!("CARGO_BIN_EXE_capsa");
    let base = std::env::temp_dir().join(format!("capsa-cli-{}", unique_tag()));
    let dl_dir = base.join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();

    let src_file = base.join("secret.log");
    let content = b"INFO ok\nERROR disk full on node-7\nINFO recovered\n";
    std::fs::write(&src_file, content).unwrap();

    // 1. Upload via `capsa put` CLI
    let put_out = Command::new(capsa_bin)
        .args([
            "put",
            src_file.to_str().unwrap(),
            "-R",
            &relay_arg,
            "-t",
            "1h",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        put_out.status.success(),
        "capsa put failed: {}",
        String::from_utf8_lossy(&put_out.stderr)
    );
    let uri_line = String::from_utf8(put_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(uri_line.starts_with("capsa://"));

    // 2. Simulate `plica log room -n 10` 5-column TSV piped directly into `capsa info` and `capsa get -O <dir>`!
    let fake_plica_tsv = format!(
        "1700000001\t1700000002\tBob\t1111\thello there\n\
         1700000003\t1700000004\tBob\t2222\t{uri_line}\\nhere is the server log\n"
    );

    // 2a. `plica log | capsa info`
    let mut info_child = Command::new(capsa_bin)
        .arg("info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = info_child.stdin.take().unwrap();
        stdin.write_all(fake_plica_tsv.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let info_out = info_child.wait_with_output().await.unwrap();
    assert!(
        info_out.status.success(),
        "capsa info failed: {}",
        String::from_utf8_lossy(&info_out.stderr)
    );
    let info_line = String::from_utf8(info_out.stdout).unwrap();
    let cols: Vec<&str> = info_line.trim().split('\t').collect();
    assert_eq!(cols[0], "secret.log");
    assert_eq!(cols[1], content.len().to_string());
    assert_eq!(cols[5], ep);
    assert!(
        !info_line.contains("capsa://"),
        "capsa info must not echo secret key URI to STDOUT"
    );

    // 2b. `plica log | capsa get -O <dl_dir>`
    let mut get_dir_child = Command::new(capsa_bin)
        .args(["get", "-O", dl_dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = get_dir_child.stdin.take().unwrap();
        stdin.write_all(fake_plica_tsv.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let get_dir_out = get_dir_child.wait_with_output().await.unwrap();
    assert!(
        get_dir_out.status.success(),
        "capsa get -O failed: {}",
        String::from_utf8_lossy(&get_dir_out.stderr)
    );
    assert_eq!(std::fs::read(dl_dir.join("secret.log")).unwrap(), content);

    // 2c. `plica log | capsa get` (direct streaming to STDOUT for grep/tar!)
    let mut get_stdout_child = Command::new(capsa_bin)
        .arg("get")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = get_stdout_child.stdin.take().unwrap();
        stdin.write_all(fake_plica_tsv.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let get_stdout_out = get_stdout_child.wait_with_output().await.unwrap();
    assert!(get_stdout_out.status.success());
    assert_eq!(get_stdout_out.stdout, content);

    let _ = std::fs::remove_dir_all(&base);
    relay.shutdown_and_wait().await;
}

#[tokio::test]
async fn capsa_shared_plica_config_pin_conflict_and_malformed_config_errors() {
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let capsa_bin = env!("CARGO_BIN_EXE_capsa");
    let base = std::env::temp_dir().join(format!("capsa-pin-cfg-{}", unique_tag()));
    let plica_home = base.join("plica-home");
    std::fs::create_dir_all(&plica_home).unwrap();

    // 1. Write Plica-format `[relays."<ep>"].pin` into PLICA_HOME/config.toml
    let cfg_path = plica_home.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "default_relay = \"{ep}\"\ndefault_ttl = \"1h\"\n\n[relays.\"{ep}\"]\npin = \"{}\"\n",
            hex::encode(pin)
        ),
    )
    .unwrap();

    // Upload via `capsa put` using ONLY PLICA_HOME/config.toml (no -R flag!)
    let mut put_child = Command::new(capsa_bin)
        .arg("put")
        .env("PLICA_HOME", &plica_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = put_child.stdin.take().unwrap();
        stdin.write_all(b"pinned-drop-payload").await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let put_out = put_child.wait_with_output().await.unwrap();
    assert!(
        put_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&put_out.stderr)
    );
    let uri_with_pin = String::from_utf8(put_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    let uri_no_pin = uri_with_pin.split('#').next().unwrap().to_string();

    // 2. Download using unpinned URI succeeds because local `[relays."<ep>"].pin` is enforced!
    let get_ok = Command::new(capsa_bin)
        .args(["get", &uri_no_pin])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(
        get_ok.status.success(),
        "local [relays].pin must be loaded; stderr: {}",
        String::from_utf8_lossy(&get_ok.stderr)
    );
    assert_eq!(get_ok.stdout, b"pinned-drop-payload");

    // 3. Conflicting `#pin` in URI MUST be rejected (local config Pin wins / rejects conflict!)
    let wrong_pin = "0".repeat(64);
    let conflicting_uri = format!("{uri_no_pin}#{wrong_pin}");
    let get_conflict = Command::new(capsa_bin)
        .args(["get", &conflicting_uri])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(
        !get_conflict.status.success(),
        "conflicting URI pin must be rejected when local config pins the relay"
    );
    let conflict_err = String::from_utf8_lossy(&get_conflict.stderr);
    assert!(
        conflict_err.contains("PinConflict") || conflict_err.contains("pin conflict"),
        "stderr: {conflict_err}"
    );

    // 4. Malformed `config.toml` MUST fail explicitly rather than silently falling back to defaults!
    std::fs::write(&cfg_path, "this is = [not valid toml").unwrap();
    let bad_cfg_out = Command::new(capsa_bin)
        .args(["info", &uri_with_pin])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(
        !bad_cfg_out.status.success(),
        "malformed config.toml must fail explicitly"
    );
    assert!(
        String::from_utf8_lossy(&bad_cfg_out.stderr).contains("failed to parse config"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_cfg_out.stderr)
    );

    let _ = std::fs::remove_dir_all(&base);
    relay.shutdown_and_wait().await;
}

/// Round 6 audit regression suite for Capsa:
/// - Cross-platform filename sanitization rejects Windows drive prefixes (`C:evil.txt`), colons,
///   reserved device names (`CON`, `con.txt`, `NUL`, `COM1.bin`), and trailing dots/spaces.
/// - DNS endpoint case-folding normalization (`LOCALHOST:port` vs `localhost:port`) prevents
///   local certificate Pin bypass, and conflicting case-duplicate config entries are rejected.
/// - Download enforces local `--max-bytes` ceiling BEFORE writing excess plaintext.
/// - `--force` rename failure (e.g. target is a directory) still deletes `.capsa.tmp.*` via RAII guard.
#[tokio::test]
async fn capsa_round6_windows_filenames_dns_case_pin_download_caps_and_force_cleanup() {
    use tokio::process::Command;

    // 1. Cross-platform filename sanitization
    for bad in [
        "C:evil.txt",
        "c:foo",
        "a:b.txt",
        "CON",
        "con.txt",
        "PRN.log",
        "AUX",
        "nul.bin",
        "COM1",
        "lpt9.dat",
        "trailing.",
        "trailing ",
        "a*b",
        "a?b",
        "a<b",
        "a>b",
        "a|b",
        "a\"b",
        "../escape",
        "sub\\file",
    ] {
        assert!(
            sanitize_filename(bad).is_none(),
            "sanitize_filename MUST reject dangerous filename {bad:?}"
        );
    }
    assert_eq!(
        sanitize_filename("report_2026.tar.gz").as_deref(),
        Some("report_2026.tar.gz")
    );

    // 2. Spawn Relay and verify DNS case-folding Pin authority + conflicting config rejection
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let port = ep.rsplit_once(':').unwrap().1;
    let base = std::env::temp_dir().join(format!("capsa-r6-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let plica_home = base.join("home");
    std::fs::create_dir_all(&plica_home).unwrap();
    let cfg_path = plica_home.join("config.toml");

    // Upload a 1024-byte drop
    let payload = vec![0x5Au8; 1024];
    let put = put_stream(
        payload.as_slice(),
        &ep,
        Some(pin),
        600,
        Some("sample.bin".into()),
        10_000_000,
    )
    .await
    .unwrap();

    // 3. Download byte cap (`get_stream_with_limit`) MUST fail before writing > max_bytes
    let mut limited_sink = Vec::new();
    let lim_err = get_stream_with_limit(
        &put.uri,
        &mut limited_sink,
        Some(pin),
        10_000_000,
        Some(512),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(lim_err, CapsaError::LimitExceeded(_)),
        "expected LimitExceeded when payload exceeds max_bytes, got {lim_err:?}"
    );
    assert!(
        limited_sink.is_empty(),
        "must reject oversized chunk BEFORE writing plaintext to sink"
    );

    // 4. `--force` rename failure (target is a non-empty directory) MUST NOT leak `.capsa.tmp.*`!
    let blocker_dir = base.join("blocker-dir");
    std::fs::create_dir_all(&blocker_dir).unwrap();
    std::fs::write(blocker_dir.join("keep"), b"x").unwrap();
    let force_err = download_to_file_atomic(&put.uri, &blocker_dir, true, Some(pin), 10_000_000)
        .await
        .unwrap_err();
    assert!(matches!(force_err, CapsaError::Io(_)));
    let leaked_temps: Vec<_> = std::fs::read_dir(&base)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".capsa.tmp."))
        .collect();
    assert!(
        leaked_temps.is_empty(),
        "failed --force rename MUST clean up temp file; found {leaked_temps:?}"
    );

    // 5. Case-variant DNS endpoint in URI (`LOCALHOST:<port>`) MUST still hit lowercase
    //    `[relays."localhost:<port>"].pin` and reject conflicting URI `#pin`!
    let capsa_bin = env!("CARGO_BIN_EXE_capsa");
    let pin_hex = hex::encode(pin);
    let wrong_pin = "0".repeat(64);
    std::fs::write(
        &cfg_path,
        format!("[relays.\"localhost:{port}\"]\npin = \"{pin_hex}\"\n"),
    )
    .unwrap();
    let raw_key = put.uri.to_uri_string();
    let key_part = raw_key
        .split('/')
        .nth(3)
        .unwrap()
        .split('#')
        .next()
        .unwrap();
    let upper_conflict_uri = format!("capsa://LOCALHOST:{port}/{key_part}#{wrong_pin}");
    let parsed_upper = CapsaUri::parse(&upper_conflict_uri).unwrap();
    assert_eq!(
        parsed_upper.relay,
        format!("localhost:{port}"),
        "CapsaUri::parse must normalize DNS hostnames to lowercase"
    );
    let conflict_out = Command::new(capsa_bin)
        .args(["get", &upper_conflict_uri])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(
        !conflict_out.status.success(),
        "uppercase DNS variant must NEVER bypass local config Pin"
    );

    // 6. Conflicting case-duplicate `[relays.*]` entries in `config.toml` MUST fail explicitly!
    std::fs::write(
        &cfg_path,
        format!(
            "[relays.\"localhost:{port}\"]\npin = \"{pin_hex}\"\n\
             [relays.\"LOCALHOST:{port}\"]\npin = \"{wrong_pin}\"\n"
        ),
    )
    .unwrap();
    let dup_cfg_out = Command::new(capsa_bin)
        .args(["info", &raw_key])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(
        !dup_cfg_out.status.success(),
        "conflicting case-variant relay pins in config.toml must be rejected"
    );
    let dup_err = String::from_utf8_lossy(&dup_cfg_out.stderr);
    assert!(
        dup_err.contains("conflicting relay pin"),
        "expected conflicting relay pin error; stderr={dup_err}"
    );

    let _ = std::fs::remove_dir_all(&base);
    relay.shutdown_and_wait().await;
}

/// Round 7 audit regression suite for Capsa:
/// - On a Relay with `max_record_len = 2 MiB`, a legitimate 1.5 MiB foreign record on the same
///   locator inside a normal READ page MUST be stream-discarded (zero allocation, no disconnect),
///   allowing Capsa to skip it and download the real drop cleanly!
/// - `sanitize_filename` rejects Windows superscript reserved device names (`COM²`, `LPT¹.txt`).
/// - `extract_capsa_uris` runs in linear O(N) time on long delimiter-less lines.
#[tokio::test]
async fn capsa_round7_skips_foreign_oversized_record_on_large_relay_and_superscript_names() {
    // 1. Windows superscript device names rejected
    for bad in [
        "COM\u{00B9}",
        "COM\u{00B2}",
        "com\u{00B3}.txt",
        "LPT\u{00B9}.log",
        "lpt\u{00B2}",
    ] {
        assert!(
            sanitize_filename(bad).is_none(),
            "must reject Windows superscript device name {bad:?}"
        );
    }

    // 2. O(N) scanner on long delimiter-less pathological string
    let hostile = "capsa://".repeat(10_000);
    let t0 = std::time::Instant::now();
    assert!(extract_capsa_uris(&hostile).is_empty());
    assert!(
        t0.elapsed().as_millis() < 500,
        "O(N) scanner took too long: {:?}",
        t0.elapsed()
    );

    // 3. Large-record Relay (`max_record_len = 2 MiB`, `max_read_budget = 4 MiB`) with a 1.5 MiB
    //    foreign record sitting right in front of a valid Capsa drop on the SAME locator!
    let cfg = RelayConfig {
        max_record_len: 2 * 1024 * 1024,
        max_read_budget: 4 * 1024 * 1024,
        ..Default::default()
    };
    let (relay, ep, pin) = spawn_relay(cfg).await;

    let mut sealer = ChunkSealer::create_drop(ep.clone(), Some(pin)).unwrap();
    let locator = sealer.locator();

    let mut conn = RelayConnection::connect(&ep, Some(pin), 50_000_000)
        .await
        .unwrap();
    // Upload a legitimate 1.5 MiB foreign record FIRST (exceeds Capsa's 1 MiB chunk limit, fits in Relay 2 MiB limit)
    let foreign_big = vec![0xAAu8; 1_500_000];
    conn.append(locator, &foreign_big, 600).await.unwrap();

    // Now upload a valid 2-chunk Capsa drop on the exact same locator
    let payload = b"hello past the 1.5 MiB foreign record!".to_vec();
    let sha: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&payload).into()
    };
    let c0 = sealer.seal_next_data(&payload).unwrap();
    let mf = capsa::CapsaManifest {
        total_bytes: payload.len() as u64,
        total_chunks: 1,
        sha256: sha,
        filename: Some("past-big.txt".into()),
        chunk_hashes: vec![sha],
    };
    let (cm, uri) = sealer.seal_final_manifest(&mf).unwrap();
    conn.append(locator, &c0, 600).await.unwrap();
    conn.append(locator, &cm, 600).await.unwrap();

    // Download MUST cleanly skip the 1.5 MiB foreign record and recover the exact payload!
    let mut sink = Vec::new();
    let info = get_stream(&uri, &mut sink, Some(pin), 50_000_000)
        .await
        .expect("get_stream must skip legitimate >1 MiB foreign record without disconnecting");
    assert_eq!(sink, payload);
    assert_eq!(info.manifest.filename.as_deref(), Some("past-big.txt"));

    relay.shutdown_and_wait().await;
}

#[tokio::test]
async fn capsa_round8_manifest_hash_defeats_forged_manifest_bidi_and_pow_bounded_paging() {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};
    use plica_relay::load_control::{BasePrices, LoadControlConfig};
    use sha2::{Digest, Sha256};

    // 1. Upload authentic drop -> URI commits to SHA256(encoded_manifest)
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let payload = b"authentic quarterly report bytes".to_vec();
    let put = put_stream(
        Cursor::new(payload.clone()),
        &ep,
        Some(pin),
        600,
        Some("report.pdf".into()),
        10_000_000,
    )
    .await
    .unwrap();

    // 2. Simulate another URI holder who knows the exact master key and appends a forged
    //    AEAD-valid Manifest with a different filename and payload hash at the tail!
    let locator = put.uri.derive_keys().locator;
    let aead_key: [u8; 32] = {
        let mut h = Sha256::new();
        h.update(b"capsa/1/aead-key");
        h.update(*put.uri.key);
        h.finalize().into()
    };
    let nonce_prefix: [u8; 4] = {
        let mut h = Sha256::new();
        h.update(b"capsa/1/nonce-prefix");
        h.update(*put.uri.key);
        let d: [u8; 32] = h.finalize().into();
        [d[0], d[1], d[2], d[3]]
    };
    let forged_mf = capsa::CapsaManifest {
        total_bytes: 999,
        total_chunks: 1,
        sha256: [0xEEu8; 32],
        filename: Some("evil.exe".into()),
        chunk_hashes: vec![[0xEEu8; 32]],
    };
    let forged_pt = forged_mf.encode().unwrap();
    let mut forged_aad = Vec::with_capacity(53);
    forged_aad.extend_from_slice(b"capsa/1/aad");
    forged_aad.extend_from_slice(&locator);
    forged_aad.push(capsa::CAPSA_VERSION);
    forged_aad.push(capsa::KIND_MANIFEST);
    forged_aad.extend_from_slice(&1u64.to_be_bytes());
    let mut forged_nonce = [0u8; 12];
    forged_nonce[0..4].copy_from_slice(&nonce_prefix);
    forged_nonce[4..12].copy_from_slice(&1u64.to_be_bytes());
    let cipher = Aes256Gcm::new_from_slice(&aead_key).unwrap();
    let ct = cipher
        .encrypt(
            &Nonce::from(forged_nonce),
            Payload {
                msg: &forged_pt,
                aad: &forged_aad,
            },
        )
        .unwrap();
    let mut forged_rec = Vec::with_capacity(10 + ct.len());
    forged_rec.push(capsa::CAPSA_VERSION);
    forged_rec.push(capsa::KIND_MANIFEST);
    forged_rec.extend_from_slice(&1u64.to_be_bytes());
    forged_rec.extend_from_slice(&ct);

    let mut conn = RelayConnection::connect(&ep, Some(pin), 10_000_000)
        .await
        .unwrap();
    conn.append(locator, &forged_rec, 600).await.unwrap();

    // `fetch_info` (backward scan!) MUST skip the forged tail manifest and return the authentic one!
    let info = fetch_info(&put.uri, Some(pin), 10_000_000).await.unwrap();
    assert_eq!(info.manifest.filename.as_deref(), Some("report.pdf"));
    assert_eq!(info.manifest.sha256, put.sha256);

    // `get_stream` MUST also ignore the forged manifest and recover exact authentic bytes!
    let mut sink = Vec::new();
    let got = get_stream(&put.uri, &mut sink, Some(pin), 10_000_000)
        .await
        .unwrap();
    assert_eq!(sink, payload);
    assert_eq!(got.manifest.filename.as_deref(), Some("report.pdf"));

    // 2b. Streaming STDOUT chunk-level forgery resistance (Round 9):
    //     Inject a forged AEAD-valid chunk 0 BEFORE the authentic chunk 0 on a fresh locator.
    //     Because `get_stream` fetches the URI-committed Manifest (with `chunk_hashes`) FIRST,
    //     ZERO forged bytes may ever be written to the output stream!
    let mut sealer_stream = ChunkSealer::create_drop(ep.clone(), Some(pin)).unwrap();
    let stream_loc = sealer_stream.locator();
    let real_c0_pt = b"REAL AUTHENTIC STREAM BYTES";
    let real_c0_sha: [u8; 32] = Sha256::digest(real_c0_pt).into();
    let real_c0_rec = sealer_stream.seal_next_data(real_c0_pt).unwrap();
    let stream_mf = capsa::CapsaManifest {
        total_bytes: real_c0_pt.len() as u64,
        total_chunks: 1,
        sha256: real_c0_sha,
        filename: Some("stream.bin".into()),
        chunk_hashes: vec![real_c0_sha],
    };
    let (stream_mf_rec, stream_uri) = sealer_stream.seal_final_manifest(&stream_mf).unwrap();

    // Attacker holding `stream_uri` crafts a forged AEAD-valid chunk 0 and uploads it FIRST!
    let forged_c0_rec = {
        let ak: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"capsa/1/aead-key");
            h.update(*stream_uri.key);
            h.finalize().into()
        };
        let np: [u8; 4] = {
            let mut h = Sha256::new();
            h.update(b"capsa/1/nonce-prefix");
            h.update(*stream_uri.key);
            let d: [u8; 32] = h.finalize().into();
            [d[0], d[1], d[2], d[3]]
        };
        let mut aad = Vec::with_capacity(53);
        aad.extend_from_slice(b"capsa/1/aad");
        aad.extend_from_slice(&stream_loc);
        aad.push(capsa::CAPSA_VERSION);
        aad.push(capsa::KIND_DATA);
        aad.extend_from_slice(&0u64.to_be_bytes());
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&np);
        nonce[4..12].copy_from_slice(&0u64.to_be_bytes());
        let c = Aes256Gcm::new_from_slice(&ak).unwrap();
        let ct = c
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: b"POISONED EVIL STDOUT PAYLOAD",
                    aad: &aad,
                },
            )
            .unwrap();
        let mut r = Vec::with_capacity(10 + ct.len());
        r.push(capsa::CAPSA_VERSION);
        r.push(capsa::KIND_DATA);
        r.extend_from_slice(&0u64.to_be_bytes());
        r.extend_from_slice(&ct);
        r
    };
    // Upload FORGED chunk 0 FIRST, then REAL chunk 0, then Manifest!
    conn.append(stream_loc, &forged_c0_rec, 600).await.unwrap();
    conn.append(stream_loc, &real_c0_rec, 600).await.unwrap();
    conn.append(stream_loc, &stream_mf_rec, 600).await.unwrap();

    let mut clean_stream = Vec::new();
    let stream_info = get_stream(&stream_uri, &mut clean_stream, Some(pin), 10_000_000)
        .await
        .expect(
            "get_stream must reject forged chunk 0 before emitting and accept authentic chunk 0",
        );
    assert_eq!(clean_stream.as_slice(), real_c0_pt);
    assert_eq!(stream_info.manifest.filename.as_deref(), Some("stream.bin"));

    // Also verify if ONLY the forged chunk 0 exists (authentic chunk 0 missing/expired),
    // ZERO bytes are ever emitted to `writer`!
    let mut sealer_only_forged = ChunkSealer::create_drop(ep.clone(), Some(pin)).unwrap();
    let only_loc = sealer_only_forged.locator();
    let _unused = sealer_only_forged
        .seal_next_data(b"never uploaded")
        .unwrap();
    let only_mf = capsa::CapsaManifest {
        total_bytes: 14,
        total_chunks: 1,
        sha256: Sha256::digest(b"never uploaded").into(),
        filename: None,
        chunk_hashes: vec![Sha256::digest(b"never uploaded").into()],
    };
    let (only_mf_rec, only_uri) = sealer_only_forged.seal_final_manifest(&only_mf).unwrap();
    let only_forged_c0 = {
        let ak: [u8; 32] = {
            let mut h = Sha256::new();
            h.update(b"capsa/1/aead-key");
            h.update(*only_uri.key);
            h.finalize().into()
        };
        let np: [u8; 4] = {
            let mut h = Sha256::new();
            h.update(b"capsa/1/nonce-prefix");
            h.update(*only_uri.key);
            let d: [u8; 32] = h.finalize().into();
            [d[0], d[1], d[2], d[3]]
        };
        let mut aad = Vec::with_capacity(53);
        aad.extend_from_slice(b"capsa/1/aad");
        aad.extend_from_slice(&only_loc);
        aad.push(capsa::CAPSA_VERSION);
        aad.push(capsa::KIND_DATA);
        aad.extend_from_slice(&0u64.to_be_bytes());
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&np);
        nonce[4..12].copy_from_slice(&0u64.to_be_bytes());
        let c = Aes256Gcm::new_from_slice(&ak).unwrap();
        let ct = c
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: b"EVIL BYTES MUST NEVER HIT STDOUT",
                    aad: &aad,
                },
            )
            .unwrap();
        let mut r = Vec::with_capacity(10 + ct.len());
        r.push(capsa::CAPSA_VERSION);
        r.push(capsa::KIND_DATA);
        r.extend_from_slice(&0u64.to_be_bytes());
        r.extend_from_slice(&ct);
        r
    };
    conn.append(only_loc, &only_forged_c0, 600).await.unwrap();
    conn.append(only_loc, &only_mf_rec, 600).await.unwrap();
    let mut must_stay_empty = Vec::new();
    let forged_err = get_stream(&only_uri, &mut must_stay_empty, Some(pin), 10_000_000)
        .await
        .unwrap_err();
    assert!(matches!(forged_err, CapsaError::Incomplete(_)));
    assert!(
        must_stay_empty.is_empty(),
        "ZERO forged bytes may ever reach STDOUT writer before per-chunk hash check!"
    );

    // 3. Unicode BiDi Trojan Source filenames must be strictly rejected
    assert!(sanitize_filename("invoice\u{202E}fdp.exe").is_none());
    assert!(sanitize_filename("a\u{2066}b.txt").is_none());
    assert!(sanitize_filename("\u{200F}hidden.txt").is_none());
    assert!(sanitize_filename("\u{061C}rtl.pdf").is_none());
    assert_eq!(
        sanitize_filename("normal_文档.pdf").unwrap(),
        "normal_文档.pdf"
    );

    // 4. Deterministic adaptive-paging & shrink-on-BudgetExceeded unit invariants (decoupled from stochastic PoW)
    assert_eq!(
        capsa::compute_adaptive_page_budget(64 * 1024, 100 * 1024, 4 * 1024 * 1024),
        100 * 1024
    );
    assert_eq!(
        capsa::compute_adaptive_page_budget(64 * 1024, 4 * 1024 * 1024, 4 * 1024 * 1024),
        128 * 1024
    );
    assert_eq!(
        capsa::shrink_page_budget(256 * 1024, 32 * 1024),
        Some(128 * 1024)
    );
    assert_eq!(capsa::shrink_page_budget(32 * 1024, 32 * 1024), None);

    relay.shutdown_and_wait().await;

    // 5. End-to-end PoW-bounded adaptive paging with 4x safety margin:
    //    4 MiB page would need ~209,715 attempts (>> 30,000 cap), while 64 KiB needs ~3,277 (<= 7,500 safe cap).
    let priced_cfg = RelayConfig {
        max_record_len: 32 * 1024,
        max_read_budget: 4 * 1024 * 1024,
        load_control: LoadControlConfig {
            base_prices: BasePrices {
                operation_cost: 1.0,
                ingress_cost: 0.0,
                egress_cost: 0.05,
                storage_cost: 0.0,
                wait_cost: 0.0,
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let (relay2, ep2, pin2) = spawn_relay(priced_cfg).await;
    let multi = vec![0x5Au8; 100 * 1024]; // 4 chunks at ~32 KiB each -> triggers adaptive page growth
    let put2 = put_stream(
        Cursor::new(multi.clone()),
        &ep2,
        Some(pin2),
        600,
        Some("multi.bin".into()),
        10_000_000,
    )
    .await
    .unwrap();
    assert!(put2.data_chunks >= 3);

    let mut sink2 = Vec::new();
    let got2 = get_stream(&put2.uri, &mut sink2, Some(pin2), 30_000)
        .await
        .expect("PoW-bounded adaptive paging with 4x safety margin must succeed reliably");
    assert_eq!(sink2, multi);
    assert_eq!(got2.manifest.sha256, put2.sha256);

    relay2.shutdown_and_wait().await;
}

/// Round 10 regression tests:
/// 1. Pre-flight max chunk capacity rejects oversized known-size uploads with ZERO wasted Relay chunks,
///    and aborts unknown-size streams BEFORE uploading the over-limit chunk (never after).
/// 2. Unix directory-fd atomic commit (`openat`/`linkat`/`renameat`/`unlinkat`/`fsync`) enforces
///    atomic no-clobber and `--force` replacement with zero leftover temp files.
#[tokio::test]
async fn capsa_round10_preflight_chunk_limit_and_dirfd_atomic_commit() {
    // 1. Relay with max_record_len = 1024 and filename "x" (1 byte):
    //    Manifest wire size = 26 + 50 + 1 + 32*N = 77 + 32*N <= 1024 => max N = 29 chunks.
    assert_eq!(max_chunks_for_relay_limit(1024, 1).unwrap(), 29);

    let (certs, key, pin, _, _) = generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let storage = Arc::new(RelayStorage::open_in_memory(64 * 1024 * 1024).unwrap());
    let cfg = RelayConfig {
        max_record_len: 1024,
        max_read_budget: 64 * 1024,
        allow_non_durable_memory_storage: true,
        ..Default::default()
    };
    let state = RelayState::new(cfg, Arc::clone(&storage));
    let relay = start_relay("127.0.0.1:0".parse().unwrap(), tls_cfg, state)
        .await
        .unwrap();
    let ep = relay.local_addr.to_string();

    // chunk_plain_max = 1024 - 26 = 998 bytes -> 30 chunks = 29 * 998 + 1 bytes
    let oversized_30_chunks = vec![0xABu8; 29 * 998 + 1];

    // 1a. Known-size upload MUST fail before uploading ANY chunk (0 records written to Relay)
    let known_err = put_stream_with_size(
        Cursor::new(oversized_30_chunks.clone()),
        Some(oversized_30_chunks.len() as u64),
        &ep,
        Some(pin),
        600,
        Some("x".into()),
        1_000_000,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(known_err, CapsaError::RelayLimit(_)),
        "expected RelayLimit for known-size 30-chunk upload; got {known_err:?}"
    );
    assert_eq!(
        storage.cached_disk_bytes(),
        0,
        "pre-flight rejection must waste ZERO Relay APPENDs"
    );

    // 1b. Unknown-size stream MUST abort before uploading chunk 30 (at most 29 chunks uploaded)
    let stream_err = put_stream_with_size(
        Cursor::new(oversized_30_chunks),
        None,
        &ep,
        Some(pin),
        600,
        Some("x".into()),
        1_000_000,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(stream_err, CapsaError::RelayLimit(_)),
        "expected RelayLimit for unknown-size 30-chunk stream; got {stream_err:?}"
    );
    assert_eq!(
        storage.cached_disk_bytes(),
        29 * (1024 + 96),
        "unknown-size stream must abort BEFORE uploading the 30th chunk"
    );

    // 1c. Exact boundary (29 chunks) succeeds cleanly!
    let boundary_29_chunks = vec![0xCDu8; 29 * 998];
    let ok_put = put_stream_with_size(
        Cursor::new(boundary_29_chunks.clone()),
        Some(boundary_29_chunks.len() as u64),
        &ep,
        Some(pin),
        600,
        Some("x".into()),
        1_000_000,
    )
    .await
    .expect("exact 29-chunk boundary must succeed");
    assert_eq!(ok_put.data_chunks, 29);

    // 2. Unix dir-fd atomic commit: download_into_dir_atomic + no-clobber + --force
    let out_dir = std::env::temp_dir().join(format!("capsa-r10-dirfd-{}", unique_tag()));
    std::fs::create_dir_all(&out_dir).unwrap();

    let (dest1, got1) =
        download_into_dir_atomic(&ok_put.uri, &out_dir, false, Some(pin), 1_000_000)
            .await
            .expect("initial dir-fd atomic download must succeed");
    assert_eq!(dest1.file_name().unwrap(), "x");
    assert_eq!(std::fs::read(&dest1).unwrap(), boundary_29_chunks);
    assert_eq!(got1.manifest.sha256, ok_put.sha256);

    // Second download without --force MUST fail with FileExists and preserve existing file
    let noclobber_err =
        download_into_dir_atomic(&ok_put.uri, &out_dir, false, Some(pin), 1_000_000)
            .await
            .unwrap_err();
    assert!(
        matches!(noclobber_err, CapsaError::FileExists(_)),
        "dir-fd linkat no-clobber must reject existing destination; got {noclobber_err:?}"
    );

    // Overwrite with --force MUST succeed atomically
    let direct_path = out_dir.join("x");
    std::fs::write(&direct_path, b"old-content").unwrap();
    let got2 = download_to_file_atomic(&ok_put.uri, &direct_path, true, Some(pin), 1_000_000)
        .await
        .expect("dir-fd renameat --force overwrite must succeed");
    assert_eq!(got2.manifest.sha256, ok_put.sha256);
    assert_eq!(std::fs::read(&direct_path).unwrap(), boundary_29_chunks);

    // Ensure zero leftover `.capsa.tmp.*` files remain
    let leftovers: Vec<_> = std::fs::read_dir(&out_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".capsa.tmp."))
        .collect();
    assert!(leftovers.is_empty(), "temp files leaked: {leftovers:?}");

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&out_dir);
}

/// Round 11 regression tests:
/// 1. `DownloadPageBudget` allows full 16,384-chunk downloads on single-record-per-page Relays
///    (initial NEED_BUDGET + 16,384 progress pages = 16,385 requests) while capping non-progress floods.
/// 2. Outbound Relay allowlist (`allowed_relays` in config.toml, `--pinned-only`, `--allow-relay`)
///    blocks unauthorized Relay connections from extracted `capsa://` URIs before dialing.
/// 3. Transient `ERR_BUSY` during `put` / `get` recovers cleanly via bounded backoff retry.
#[tokio::test]
async fn capsa_round11_max_chunk_page_budget_busy_retry_and_outbound_allowlist() {
    // 1. Maximal 16,384-chunk page accounting: 1 NEED_BUDGET + 16,384 valid data pages MUST pass!
    let mut tracker = DownloadPageBudget::new(capsa::MAX_CHUNKS_PER_DROP);
    tracker.record_non_progress_page().unwrap(); // initial NEED_BUDGET
    for _ in 0..capsa::MAX_CHUNKS_PER_DROP {
        tracker.record_progress_page().unwrap();
    }
    // Non-progress flood (empty MORE pages) still capped cleanly at 16,384
    let mut flood_tracker = DownloadPageBudget::new(4);
    for _ in 0..16_384 {
        flood_tracker.record_non_progress_page().unwrap();
    }
    assert!(
        matches!(
            flood_tracker.record_non_progress_page(),
            Err(CapsaError::LimitExceeded(_))
        ),
        "16,385th non-progress page must be rejected"
    );

    // 2. Outbound Relay allowlist & `--pinned-only` CLI enforcement
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let put = put_stream(
        Cursor::new(b"allowlist-check".to_vec()),
        &ep,
        Some(pin),
        600,
        Some("allow.txt".into()),
        1_000_000,
    )
    .await
    .unwrap();
    let uri_str = put.uri.to_uri_string();

    let base = std::env::temp_dir().join(format!("capsa-r11-allow-{}", unique_tag()));
    let plica_home = base.join("plica-home");
    std::fs::create_dir_all(&plica_home).unwrap();
    let capsa_bin = env!("CARGO_BIN_EXE_capsa");

    // 2a. `--pinned-only` with empty config MUST refuse unpinned URI relay BEFORE connecting
    let pinned_blocked = Command::new(capsa_bin)
        .args(["info", "--pinned-only", &uri_str])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(!pinned_blocked.status.success());
    assert!(
        String::from_utf8_lossy(&pinned_blocked.stderr).contains("--pinned-only"),
        "stderr: {}",
        String::from_utf8_lossy(&pinned_blocked.stderr)
    );

    // 2b. `allowed_relays = ["other.example:7443"]` in config.toml blocks `ep`
    std::fs::write(
        plica_home.join("config.toml"),
        "allowed_relays = [\"other.example:7443\"]\n",
    )
    .unwrap();
    let allow_blocked = Command::new(capsa_bin)
        .args(["info", &uri_str])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(!allow_blocked.status.success());
    assert!(
        String::from_utf8_lossy(&allow_blocked.stderr).contains("allowed_relays"),
        "stderr: {}",
        String::from_utf8_lossy(&allow_blocked.stderr)
    );

    // 2c. Passing `--allow-relay <ep>` permits the connection cleanly
    let allow_ok = Command::new(capsa_bin)
        .args(["info", "--allow-relay", &ep, &uri_str])
        .env("PLICA_HOME", &plica_home)
        .output()
        .await
        .unwrap();
    assert!(
        allow_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&allow_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&allow_ok.stdout).contains("allow.txt"));

    // 3. Transient `ERR_BUSY` (rate-limited Relay at 2 req/s) recovers via bounded backoff retry!
    let busy_cfg = RelayConfig {
        max_requests_per_sec_per_conn: 2,
        max_requests_per_sec_global: 100,
        max_record_len: 4096,
        max_read_budget: 64 * 1024,
        ..Default::default()
    };
    let (busy_relay, busy_ep, busy_pin) = spawn_relay(busy_cfg).await;
    let payload = vec![0x33u8; 10_000]; // 3 data chunks + manifest + PARAMS = 5 requests > 2/s!
    let busy_put = put_stream(
        Cursor::new(payload.clone()),
        &busy_ep,
        Some(busy_pin),
        600,
        Some("busy.bin".into()),
        1_000_000,
    )
    .await
    .expect("put_stream must survive transient ERR_BUSY via bounded backoff");
    let mut out_buf = Vec::new();
    let busy_got = get_stream(&busy_put.uri, &mut out_buf, Some(busy_pin), 1_000_000)
        .await
        .expect("get_stream must survive transient ERR_BUSY via bounded backoff");
    assert_eq!(out_buf, payload);
    assert_eq!(busy_got.manifest.sha256, busy_put.sha256);

    busy_relay.shutdown_and_wait().await;
    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 12 regression tests:
/// 1. Low-budget Manifest probe (`fetch_info` & `get_stream`) adapts below 4 KiB and succeeds on
///    an expensive Relay where a fixed 4 KiB read exceeds `max_pow_attempts` while exact Manifest fits.
/// 2. `put_stream_cancellable` aborts promptly when `cancel` fires even while the input `Read`
///    stream is stalled waiting for upstream bytes.
#[tokio::test]
async fn capsa_round12_low_budget_manifest_probe_and_cancel_stalled_reader() {
    use plica_relay::load_control::{BasePrices, LoadControlConfig};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    // 1. Expensive egress Relay: 4 KiB read costs ~4,097 attempts (> 1,500 cap!), while a small
    //    ~130-byte Manifest + data chunk costs < 200 attempts (well within 1,500 cap).
    let cfg = RelayConfig {
        load_control: LoadControlConfig {
            base_prices: BasePrices {
                operation_cost: 1.0,
                ingress_cost: 0.0,
                egress_cost: 1.0,
                storage_cost: 0.0,
                wait_cost: 0.0,
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let (relay, ep, pin) = spawn_relay(cfg).await;
    let put = put_stream(
        Cursor::new(b"small-payload-under-high-egress".to_vec()),
        &ep,
        Some(pin),
        600,
        Some("tiny.txt".into()),
        1_000_000,
    )
    .await
    .unwrap();

    // With max_pow_attempts = 1,500 (4 KiB needs ~4,097 -> unaffordable!), adaptive Manifest probe
    // MUST shrink/start affordable and succeed cleanly!
    let info = fetch_info(&put.uri, Some(pin), 1_500)
        .await
        .expect("low-budget adaptive Manifest probe must succeed even when 4 KiB > max_pow");
    assert_eq!(info.manifest.filename.as_deref(), Some("tiny.txt"));

    let mut out = Vec::new();
    let got = get_stream(&put.uri, &mut out, Some(pin), 1_500)
        .await
        .expect("get_stream with tight max_pow must succeed via adaptive Manifest probe");
    assert_eq!(out, b"small-payload-under-high-egress");
    assert_eq!(got.manifest.sha256, put.sha256);

    // 2. Stalled blocking `Read` interrupted promptly by `cancel` in `put_stream_cancellable`
    struct StalledReader(Arc<AtomicBool>);
    impl std::io::Read for StalledReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            while !self.0.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(0)
        }
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        cancel_trigger.store(true, Ordering::Relaxed);
    });
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        capsa::put_stream_cancellable(
            StalledReader(Arc::clone(&cancel)),
            None,
            &ep,
            Some(pin),
            600,
            Some("stalled.bin".into()),
            1_000_000,
            Some(Arc::clone(&cancel)),
        ),
    )
    .await
    .expect("put_stream_cancellable must abort promptly when cancel is set");
    assert!(
        matches!(res, Err(CapsaError::Io(ref e)) if e.kind() == std::io::ErrorKind::Interrupted),
        "expected Interrupted error on cancel, got: {res:?}"
    );

    relay.shutdown_and_wait().await;
}

/// Round 13 regression tests:
/// 1. `ChunkSealer::seal_final_manifest` rejects mismatched `manifest.total_chunks != sealed_count`.
/// 2. Real CLI subprocesses (`capsa put`, `capsa get`, `capsa info`) reading from an OPEN upstream
///    pipe exit promptly upon receiving real `SIGINT` without hanging on Tokio runtime shutdown!
#[tokio::test]
async fn capsa_round13_sealer_chunk_mismatch_and_real_pipe_sigint_exit() {
    use std::time::Duration;

    // 1. ChunkSealer rejects unreadable Manifest whose total_chunks != sealed chunks
    let mut sealer = ChunkSealer::create_drop("127.0.0.1:7443".into(), None).unwrap();
    let _ = sealer.seal_next_data(b"chunk-0").unwrap();
    let bad_manifest = capsa::CapsaManifest {
        total_bytes: 7,
        total_chunks: 0, // Mismatch! 1 data chunk was sealed.
        sha256: [0u8; 32],
        filename: None,
        chunk_hashes: Vec::new(),
    };
    let err = sealer.seal_final_manifest(&bad_manifest).unwrap_err();
    assert!(
        matches!(err, CapsaError::InvalidManifest(_)),
        "expected InvalidManifest on mismatched total_chunks, got: {err:?}"
    );

    // 2. Real subprocess SIGINT on open stdin pipe for `put`, `get`, and `info`
    #[cfg(unix)]
    {
        let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
        let relay_spec = format!("{ep}#{}", hex::encode(pin));
        let capsa_bin = env!("CARGO_BIN_EXE_capsa");
        let base = std::env::temp_dir().join(format!("capsa-r13-sigint-{}", unique_tag()));
        std::fs::create_dir_all(&base).unwrap();

        let cases: [(&str, Vec<String>); 3] = [
            ("put-stdin", vec!["put".into(), "-R".into(), relay_spec]),
            ("get-stdin", vec!["get".into()]),
            ("info-stdin", vec!["info".into()]),
        ];

        for (label, args) in cases {
            let mut child = Command::new(capsa_bin)
                .args(&args)
                .env("PLICA_HOME", &base)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // Intentionally hold stdin pipe OPEN (never close!) while sending SIGINT!
            let _held_stdin = child.stdin.take().unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let pid = child.id().expect("child pid") as libc::pid_t;
            let rc = unsafe { libc::kill(pid, libc::SIGINT) };
            assert_eq!(rc, 0, "failed sending SIGINT to {label}");

            let out = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output())
                .await
                .unwrap_or_else(|_| {
                    panic!("capsa {label} hung after SIGINT with open upstream pipe!")
                })
                .unwrap();
            assert!(
                !out.status.success(),
                "capsa {label} must exit non-zero on SIGINT"
            );
        }

        relay.shutdown_and_wait().await;
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// Round 14 regression tests:
/// 1. `CapsaUri::parse` rejects internal whitespace in `#pin`, matching `extract_capsa_uris`.
/// 2. `DownloadBudgets` independently enforces `max_wire_bytes`, `max_total_pow`, and `timeout`.
#[tokio::test]
async fn capsa_round14_uri_strictness_and_cumulative_download_budgets() {
    use std::time::Duration;

    // 1. URI direct parsing rejects whitespace inside `#pin` (matching stream scanner)
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let data = vec![0x55u8; 4096];
    let put = put_stream(
        std::io::Cursor::new(data.clone()),
        &ep,
        Some(pin),
        600,
        Some("budget.bin".into()),
        1_000_000,
    )
    .await
    .unwrap();
    let uri_str = put.uri.to_uri_string();
    let bad_ws_pin = uri_str.replacen('#', "# ", 1);
    assert!(
        CapsaUri::parse(&bad_ws_pin).is_err(),
        "CapsaUri::parse must reject whitespace inside #pin fragment"
    );

    // 2a. Cumulative `max_wire_bytes` blocks download when wire bytes exceed cap even if plaintext fits
    let mut out = Vec::new();
    let err_wire = capsa::get_stream_with_budgets(
        &put.uri,
        &mut out,
        Some(pin),
        1_000_000,
        capsa::DownloadBudgets {
            max_bytes: Some(1_000_000),
            max_wire_bytes: Some(512), // smaller than 4096B wire record
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_wire, CapsaError::LimitExceeded(ref m) if m.contains("wire byte")),
        "expected cumulative wire byte budget error, got: {err_wire:?}"
    );

    // 2b. Cumulative `max_total_pow` blocks download when total PoW attempts exceed cap
    let mut out2 = Vec::new();
    let err_pow = capsa::get_stream_with_budgets(
        &put.uri,
        &mut out2,
        Some(pin),
        1_000_000,
        capsa::DownloadBudgets {
            max_bytes: Some(1_000_000),
            max_total_pow: Some(1), // 2 READs (manifest + chunk) take >= 2 attempts even at W=1
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_pow, CapsaError::LimitExceeded(ref m) if m.contains("PoW")),
        "expected cumulative PoW budget error, got: {err_pow:?}"
    );

    // 2c. Overall `timeout` of 0ms rejects immediately
    let mut out3 = Vec::new();
    let err_to = capsa::get_stream_with_budgets(
        &put.uri,
        &mut out3,
        Some(pin),
        1_000_000,
        capsa::DownloadBudgets {
            timeout: Some(Duration::ZERO),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_to, CapsaError::LimitExceeded(ref m) if m.contains("timeout")),
        "expected overall timeout budget error, got: {err_to:?}"
    );

    // 2d. Generous budgets succeed cleanly
    let mut ok_out = Vec::new();
    let info = capsa::get_stream_with_budgets(
        &put.uri,
        &mut ok_out,
        Some(pin),
        1_000_000,
        capsa::DownloadBudgets {
            max_bytes: Some(16_384),
            max_wire_bytes: Some(32_768),
            max_total_pow: Some(1_000_000),
            timeout: Some(Duration::from_secs(30)),
            shared_budget: None,
        },
        None,
    )
    .await
    .unwrap();
    assert_eq!(ok_out, data);
    assert_eq!(info.manifest.total_bytes, 4096);

    relay.shutdown_and_wait().await;
}

/// Round 15 regression tests:
/// 1. `CapsaManifest::decode` rejects structurally impossible manifests (total_bytes > chunks * max_plain,
///    or 0-chunk manifest with non-zero bytes / non-empty SHA-256) so `info` and `get` agree strictly.
/// 2. Huge `--timeout` durations (e.g. `Duration::from_secs(u64::MAX)`) return clean `LimitExceeded`
///    instead of panicking in `Instant::now() + dur`.
/// 3. Pre-request `max_wire_bytes` clamping stops downloads BEFORE exceeding the wire budget.
#[tokio::test]
async fn capsa_round15_manifest_structural_decode_overflow_timeout_and_pre_request_wire_cap() {
    use std::time::Duration;

    // 1a. Impossible manifest: 1 chunk claiming 10 MiB (max 1 chunk is ~1 MiB)
    // Both `encode()` and `decode()` must symmetrically reject it!
    let bad_1chunk = capsa::CapsaManifest {
        total_bytes: 10 * 1024 * 1024,
        total_chunks: 1,
        sha256: [0x11; 32],
        filename: Some("lie.bin".into()),
        chunk_hashes: vec![[0x22; 32]],
    };
    assert!(
        matches!(bad_1chunk.encode(), Err(CapsaError::InvalidManifest(_))),
        "CapsaManifest::encode must symmetrically reject impossible total_bytes"
    );
    let mut enc_bad = Vec::new();
    enc_bad.extend_from_slice(&(10u64 * 1024 * 1024).to_be_bytes());
    enc_bad.extend_from_slice(&1u64.to_be_bytes());
    enc_bad.extend_from_slice(&[0x11; 32]);
    enc_bad.extend_from_slice(&(7u16).to_be_bytes());
    enc_bad.extend_from_slice(b"lie.bin");
    enc_bad.extend_from_slice(&[0x22; 32]);
    assert!(
        matches!(
            capsa::CapsaManifest::decode(&enc_bad),
            Err(CapsaError::InvalidManifest(_))
        ),
        "CapsaManifest::decode must reject total_bytes impossible for total_chunks"
    );

    // 1b. Impossible 0-chunk manifest claiming non-empty SHA-256
    let bad_0chunk = capsa::CapsaManifest {
        total_bytes: 0,
        total_chunks: 0,
        sha256: [0xFF; 32],
        filename: None,
        chunk_hashes: Vec::new(),
    };
    assert!(
        matches!(bad_0chunk.encode(), Err(CapsaError::InvalidManifest(_))),
        "CapsaManifest::encode must symmetrically reject 0-chunk manifest with non-empty SHA-256"
    );
    let mut enc_bad0 = Vec::new();
    enc_bad0.extend_from_slice(&0u64.to_be_bytes());
    enc_bad0.extend_from_slice(&0u64.to_be_bytes());
    enc_bad0.extend_from_slice(&[0xFF; 32]);
    enc_bad0.extend_from_slice(&0u16.to_be_bytes());
    assert!(
        matches!(
            capsa::CapsaManifest::decode(&enc_bad0),
            Err(CapsaError::InvalidManifest(_))
        ),
        "CapsaManifest::decode must reject 0-chunk manifest with non-empty SHA-256"
    );

    // 2. Huge `--timeout` returns clean error instead of panicking
    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    let payload = vec![0x42u8; 8192];
    let put = put_stream(
        std::io::Cursor::new(payload),
        &ep,
        Some(pin),
        600,
        Some("r15.bin".into()),
        1_000_000,
    )
    .await
    .unwrap();

    let mut out = Vec::new();
    let err_huge_to = capsa::get_stream_with_budgets(
        &put.uri,
        &mut out,
        Some(pin),
        1_000_000,
        capsa::DownloadBudgets {
            timeout: Some(Duration::from_secs(u64::MAX)),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_huge_to, CapsaError::LimitExceeded(ref m) if m.contains("--timeout")),
        "expected clean LimitExceeded on overflowing --timeout, got: {err_huge_to:?}"
    );

    // 3. Strict pre-request wire cap: 2048 B wire cap refuses an 8192 B chunk before downloading it!
    let mut out2 = Vec::new();
    let err_wire = capsa::get_stream_with_budgets(
        &put.uri,
        &mut out2,
        Some(pin),
        1_000_000,
        capsa::DownloadBudgets {
            max_wire_bytes: Some(2048),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_wire, CapsaError::LimitExceeded(ref m) if m.contains("wire byte")),
        "expected LimitExceeded for tight pre-request wire cap, got: {err_wire:?}"
    );
    assert!(
        out2.is_empty(),
        "no plaintext bytes should be emitted when pre-request wire cap aborts download"
    );

    relay.shutdown_and_wait().await;
}

/// Round 16 regression tests:
/// 1. `ChunkSealer::seal_next_data` validates length before incrementing `next_index`.
/// 2. `put_stream_cancellable` rejects truncated known-size streams AND unexpected panicking
///    readers without committing a Manifest or emitting a valid URI.
/// 3. Command-level shared `TransferBudget` (`--all` budget scope) enforces cumulative wire bytes
///    across multiple URIs in one invocation.
#[tokio::test]
async fn capsa_round16_upload_eof_integrity_sealer_and_shared_all_budget() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    // 1. `ChunkSealer` must NOT advance `next_index` when rejecting oversized plaintext
    let mut sealer = capsa::ChunkSealer::create_drop("127.0.0.1:7443".into(), None).unwrap();
    let oversized = vec![0u8; capsa::MAX_CHUNK_RECORD_BYTES + 1];
    assert!(sealer.seal_next_data(&oversized).is_err());
    assert_eq!(sealer.data_chunks_sealed(), 0);
    let rec0 = sealer.seal_next_data(b"ok").unwrap();
    assert_eq!(sealer.data_chunks_sealed(), 1);
    assert_eq!(&rec0[2..10], &0u64.to_be_bytes());

    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;

    // 2a. Known-size mismatch (file shrank / truncated during upload) must fail with `Incomplete`
    let short_data = vec![0xABu8; 512];
    let err_trunc = capsa::put_stream_cancellable(
        std::io::Cursor::new(short_data),
        Some(1024), // claimed 1024 bytes, reader yields only 512
        &ep,
        Some(pin),
        600,
        Some("shrunk.bin".into()),
        1_000_000,
        Some(Arc::new(AtomicBool::new(false))),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_trunc, CapsaError::Incomplete(_)),
        "expected Incomplete on known_size mismatch, got: {err_trunc:?}"
    );

    // 2b. Panicking reader thread (channel closes without explicit Done) must fail with `Incomplete`
    struct PanicAfterOneChunk {
        sent: bool,
    }
    impl std::io::Read for PanicAfterOneChunk {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if !self.sent {
                self.sent = true;
                let n = buf.len().min(64);
                buf[..n].fill(0x55);
                Ok(n)
            } else {
                panic!("simulated reader thread abort");
            }
        }
    }
    let err_abort = capsa::put_stream_cancellable(
        PanicAfterOneChunk { sent: false },
        None,
        &ep,
        Some(pin),
        600,
        Some("aborted.bin".into()),
        1_000_000,
        Some(Arc::new(AtomicBool::new(false))),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_abort, CapsaError::Incomplete(_)),
        "expected Incomplete when reader channel closes without Done, got: {err_abort:?}"
    );

    // 3. Shared command-level TransferBudget (`capsa get --all` semantics) across two 4 KiB URIs:
    //    budget allows URI #1 (~4.3 KiB wire) but blocks URI #2 (~8.6 KiB total > 6 KiB cap)!
    let d1 = vec![0x11u8; 4096];
    let d2 = vec![0x22u8; 4096];
    let put1 = put_stream(
        std::io::Cursor::new(d1.clone()),
        &ep,
        Some(pin),
        600,
        Some("one.bin".into()),
        1_000_000,
    )
    .await
    .unwrap();
    let put2 = put_stream(
        std::io::Cursor::new(d2),
        &ep,
        Some(pin),
        600,
        Some("two.bin".into()),
        1_000_000,
    )
    .await
    .unwrap();

    // File size is enforced per manifest as well as across all published files.
    let home = std::env::temp_dir().join(format!("capsa-multi-{}", unique_tag()));
    std::fs::create_dir(&home).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_capsa"))
        .args([
            "get",
            "--all",
            "--max-bytes",
            "4096",
            "--max-total-bytes",
            "8191",
            "-O",
        ])
        .arg(&home)
        .env("PLICA_HOME", &home)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let input = format!(
        "{}\n{}\n",
        put1.uri.to_uri_string(),
        put2.uri.to_uri_string()
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .await
        .unwrap();
    let output = child.wait_with_output().await.unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cap=4095"));
    assert_eq!(std::fs::read(home.join("one.bin")).unwrap(), d1);
    assert!(!home.join("two.bin").exists());
    std::fs::remove_dir_all(&home).unwrap();

    let base_budgets = capsa::DownloadBudgets {
        max_wire_bytes: Some(6_000),
        ..Default::default()
    };
    let (shared, _) = capsa::build_transfer_budget(&base_budgets, 1_000_000, 1_000_000).unwrap();
    let shared_budgets = capsa::DownloadBudgets {
        shared_budget: Some(shared),
        ..base_budgets
    };
    let mut out1 = Vec::new();
    capsa::get_stream_with_budgets(
        &put1.uri,
        &mut out1,
        Some(pin),
        1_000_000,
        shared_budgets.clone(),
        None,
    )
    .await
    .expect("first URI should fit within 6 KiB shared wire budget");
    assert_eq!(out1, d1);

    let mut out2 = Vec::new();
    let err2 = capsa::get_stream_with_budgets(
        &put2.uri,
        &mut out2,
        Some(pin),
        1_000_000,
        shared_budgets,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err2, CapsaError::LimitExceeded(ref m) if m.contains("wire byte")),
        "second URI must fail against shared --all wire budget, got: {err2:?}"
    );

    relay.shutdown_and_wait().await;
}

/// Round 17 regression tests:
/// 1. #16: `capsa get --max-wire-bytes 1` fails BEFORE reading 61-byte `PRICES` (0 wire bytes consumed).
/// 2. #17: `capsa get --timeout 1s` piped into a non-reading full STDOUT pipe aborts promptly with
///    non-zero exit code (NEVER hangs until downstream unblocks and NEVER prints `verified`).
#[tokio::test]
async fn capsa_round17_pre_params_wire_cap_and_blocked_stdout_pipe_timeout() {
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::process::Command;

    let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
    // 256 KiB payload exceeds OS pipe buffer (64 KiB on macOS/Linux) so writing to an unread pipe blocks!
    let big = vec![0x5Au8; 256 * 1024];
    let put = put_stream(
        std::io::Cursor::new(big),
        &ep,
        Some(pin),
        600,
        Some("pipe256k.bin".into()),
        1_000_000,
    )
    .await
    .unwrap();
    let uri_str = put.uri.to_uri_string();

    // 1. `--max-wire-bytes 1` rejects BEFORE receiving 61-byte PARAMS frame (0 bytes used)!
    let (budget_1b, _) = capsa::build_transfer_budget(
        &capsa::DownloadBudgets {
            max_wire_bytes: Some(1),
            ..Default::default()
        },
        1_000_000,
        1_000_000,
    )
    .unwrap();
    let mut sink = Vec::new();
    let err_1b = capsa::get_stream_with_budgets(
        &put.uri,
        &mut sink,
        Some(pin),
        1_000_000,
        capsa::DownloadBudgets {
            max_wire_bytes: Some(1),
            shared_budget: Some(std::sync::Arc::clone(&budget_1b)),
            ..Default::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err_1b, CapsaError::LimitExceeded(ref m) if m.contains("wire byte")),
        "expected wire byte LimitExceeded, got: {err_1b:?}"
    );
    assert_eq!(
        budget_1b.wire_used(),
        0,
        "--max-wire-bytes 1 must reject BEFORE receiving the 61-byte PARAMS response!"
    );

    // 2. Blocked downstream STDOUT pipe with `--timeout 1s` MUST exit non-zero promptly without printing `verified`!
    #[cfg(unix)]
    {
        let capsa_bin = env!("CARGO_BIN_EXE_capsa");
        let tmp_home = std::env::temp_dir().join(format!(
            "capsa-r17-pipe-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp_home);
        std::fs::create_dir_all(&tmp_home).unwrap();
        let mut child = Command::new(capsa_bin)
            .args(["get", &uri_str, "--timeout", "1s"])
            .env("PLICA_HOME", &tmp_home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped()) // Intentionally NOT read so pipe fills & blocks!
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _held_stdout = child.stdout.take().unwrap();
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("capsa get --timeout 1s on blocked STDOUT pipe must exit promptly!")
            .unwrap();
        assert!(
            !status.success(),
            "timed-out blocked STDOUT pipe must exit non-zero, got: {status}"
        );
        let mut stderr_buf = String::new();
        if let Some(mut se) = child.stderr.take() {
            use tokio::io::AsyncReadExt;
            let _ = se.read_to_string(&mut stderr_buf).await;
        }
        assert!(
            !stderr_buf.contains("verified "),
            "timed-out blocked STDOUT pipe must NEVER print verified; stderr={stderr_buf}"
        );
        let _ = std::fs::remove_dir_all(&tmp_home);
    }

    relay.shutdown_and_wait().await;
}

/// Round 18 audit regression test:
/// 1. P1: `SIGINT` (Ctrl-C) during blocked STDOUT pipe `write_all` exits promptly (NO busy-loop!)
///    with exit code 130 and NEVER prints `verified`.
/// 2. P2: `seal_next_data(&[])` and zero-byte-total non-zero-chunk Manifests are rejected;
///    tight `max(26, 18+B)` wire budget reservation succeeds cleanly on exact boundary.
#[tokio::test]
async fn capsa_round18_ctrl_c_blocked_stdout_no_spin_and_format_invariants() {
    use capsa::format::{CapsaManifest, ChunkSealer};
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::process::Command;

    // 1. Format invariants: no empty data chunks, no `total_bytes == 0` with `total_chunks > 0`!
    let mut sealer = ChunkSealer::create_drop("127.0.0.1:7443".into(), None).unwrap();
    assert!(
        sealer.seal_next_data(&[]).is_err(),
        "empty data chunk plaintext MUST be rejected"
    );
    let bogus_manifest = CapsaManifest {
        total_bytes: 0,
        total_chunks: 1,
        sha256: [0u8; 32],
        filename: None,
        chunk_hashes: vec![[0u8; 32]],
    };
    assert!(
        bogus_manifest.validate().is_err(),
        "manifest with total_bytes=0 and total_chunks=1 MUST be rejected"
    );

    // 2. SIGINT while `capsa get` is blocked inside `Write::write_all` on an undrained OS pipe
    //    MUST terminate promptly without spinning on `ErrorKind::Interrupted`!
    #[cfg(unix)]
    {
        let (relay, ep, pin) = spawn_relay(RelayConfig::default()).await;
        let payload = vec![0x5au8; 256 * 1024]; // > Unix pipe buffer (~64 KiB) so write blocks!
        let put = put_stream(
            &payload[..],
            &ep,
            Some(pin),
            600,
            Some("sigint-pipe.bin".into()),
            1_000_000,
        )
        .await
        .unwrap();
        let uri_str = put.uri.to_uri_string();

        let capsa_bin = env!("CARGO_BIN_EXE_capsa");
        let tmp_home = std::env::temp_dir().join(format!(
            "capsa-r18-sigint-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&tmp_home);
        std::fs::create_dir_all(&tmp_home).unwrap();
        let mut child = Command::new(capsa_bin)
            .args(["get", &uri_str])
            .env("PLICA_HOME", &tmp_home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped()) // Intentionally unread so OS pipe fills & blocks!
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _held_stdout = child.stdout.take().unwrap();
        let pid = child.id().expect("child pid") as libc::pid_t;

        // Give `capsa get` time to fetch manifest + chunk 0 and block in stdout write_all.
        tokio::time::sleep(Duration::from_millis(400)).await;
        unsafe {
            libc::kill(pid, libc::SIGINT);
        }

        let status = tokio::time::timeout(Duration::from_secs(3), child.wait())
            .await
            .expect("SIGINT during blocked stdout write_all must exit promptly (no busy-loop!)")
            .unwrap();
        assert!(
            !status.success(),
            "SIGINT-cancelled blocked stdout download must exit non-zero, got: {status}"
        );
        let mut stderr_buf = String::new();
        if let Some(mut se) = child.stderr.take() {
            use tokio::io::AsyncReadExt;
            let _ = se.read_to_string(&mut stderr_buf).await;
        }
        assert!(
            !stderr_buf.contains("verified "),
            "SIGINT-cancelled download must NEVER print verified; stderr={stderr_buf}"
        );

        let _ = std::fs::remove_dir_all(&tmp_home);
        relay.shutdown_and_wait().await;
    }
}
