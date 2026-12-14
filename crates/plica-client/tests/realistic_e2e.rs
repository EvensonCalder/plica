use plica_client::config::{AliasBook, PlicaConfig, current_unix_us};
use plica_client::keystore::{FileKeyStore, KeyStore, KeyStoreError, identity_secret_account};
use plica_client::local_state::{LocalState, StateError};
use plica_client::relay_client::{RelayClientError, RelayConnection};
use plica_client::stdio::{
    BoundedDedup, RecvPhase, SharedOpenState, run_receive_step, run_send_from_bytes,
};
use plica_pow::Prices;
use plica_protocol::{Identity, Room, create_and_seal_message};
use plica_relay::load_control::LoadControlConfig;
use plica_relay::server::{RelayConfig, RelayState, RunningRelay, start_relay};
use plica_relay::storage::{RelayStorage, StorageError, encode_u64_sortable};
use plica_relay::transport::{build_server_config, generate_self_signed_cert};
use plica_relay::wire::{
    READ_STATUS_BOUNDARY, READ_STATUS_NEED_BUDGET, ReadResultResp, ServerLimits, ServerResponse,
    WireRecord, write_server_response,
};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn spawn_file_relay(
    db_path: &Path,
    max_storage_bytes: u64,
    cfg: RelayConfig,
) -> (RunningRelay, String, [u8; 32]) {
    let (certs, key, pin, _, _) = generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let storage = Arc::new(RelayStorage::open(db_path, max_storage_bytes).unwrap());
    let state = RelayState::new(cfg, storage);
    let running = start_relay("127.0.0.1:0".parse().unwrap(), tls_cfg, state)
        .await
        .unwrap();
    let ep = running.local_addr.to_string();
    (running, ep, pin)
}

async fn spawn_mock_tls_server<F, Fut>(handler: F) -> (String, [u8; 32])
where
    F: FnOnce(tokio_rustls::server::TlsStream<TcpStream>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (certs, key, pin, _, _) = generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg.into_inner());
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
        {
            handler(tls).await;
        }
    });
    (addr.to_string(), pin)
}

/// Scenario 1: Realistic multi-client concurrency on a file-backed SQLite WAL Relay
/// with active background GC, mixed expiring noise + durable Plica messages, and live
/// `WAIT` + `READ` receivers running simultaneously.
#[tokio::test]
async fn realistic_multi_client_concurrent_stress_gc_and_disk_cap() {
    let base = std::env::temp_dir().join(format!("plica-real-stress-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("relay.db");

    let max_storage_bytes = 4 * 1024 * 1024; // 4 MiB physical disk cap
    let cfg = RelayConfig {
        max_conns_per_ip: 32,
        max_connections: 64,
        max_waiters: 32,
        ..Default::default()
    };
    let (relay, endpoint, pin) = spawn_file_relay(&db_path, max_storage_bytes, cfg).await;

    let room_a = Arc::new(Room::generate().unwrap());
    let room_b = Arc::new(Room::generate().unwrap());
    let alice = Arc::new(Identity::generate().unwrap());
    let bob = Arc::new(Identity::generate().unwrap());

    // Spawn 2 concurrent live receivers (one per room) using real `run_receive_step` (READ + WAIT!)
    let spawn_receiver = |room: Arc<Room>, ep: String, pin: [u8; 32], expected_count: usize| {
        tokio::spawn(async move {
            let mut conn = RelayConnection::connect(&ep, Some(pin), 10_000_000)
                .await
                .unwrap();
            let shared = Arc::new(Mutex::new(SharedOpenState {
                cursor: 0,
                ttl_secs: 600,
                mem_dedup: BoundedDedup::default(),
                db: None,
            }));
            let aliases = AliasBook::default();
            let client_cfg = PlicaConfig {
                default_wait_secs: 2,
                ..Default::default()
            };
            let mut phase = RecvPhase::initial_catchup();
            let mut out = Vec::new();
            let mut received_texts = HashSet::new();

            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            while received_texts.len() < expected_count && tokio::time::Instant::now() < deadline {
                let start_len = out.len();
                let step = run_receive_step(
                    &mut conn,
                    &room,
                    &ep,
                    &shared,
                    &aliases,
                    false,
                    &client_cfg,
                    &mut phase,
                    &mut out,
                    None,
                )
                .await
                .unwrap();
                if step.emitted > 0 {
                    let chunk = std::str::from_utf8(&out[start_len..]).unwrap();
                    for line in chunk.lines() {
                        if let Some(txt) = line.split('\t').nth(4) {
                            received_texts.insert(txt.to_string());
                        }
                    }
                }
            }
            received_texts
        })
    };

    let rx_a = spawn_receiver(Arc::clone(&room_a), endpoint.clone(), pin, 8);
    let rx_b = spawn_receiver(Arc::clone(&room_b), endpoint.clone(), pin, 8);

    // Let receivers settle into WAIT before writers blast concurrent traffic
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 3 concurrent writer tasks:
    // - Writer 1: 8 durable messages to Room A
    // - Writer 2: 8 durable messages to Room B
    // - Writer 3: 10 short-TTL (ttl=1s) raw noise records interleaved on both locators
    let w1 = {
        let ep = endpoint.clone();
        let sender = Arc::clone(&alice);
        let room_pub = room_a.to_public();
        tokio::spawn(async move {
            let mut conn = RelayConnection::connect(&ep, Some(pin), 10_000_000)
                .await
                .unwrap();
            for i in 0..8 {
                let text = format!("roomA-msg-{i}");
                let (_, env) =
                    create_and_seal_message(&sender, &room_pub, current_unix_us(), &text).unwrap();
                conn.append(room_pub.id().0, &env, 600).await.unwrap();
            }
        })
    };
    let w2 = {
        let ep = endpoint.clone();
        let sender = Arc::clone(&bob);
        let room_pub = room_b.to_public();
        tokio::spawn(async move {
            let mut conn = RelayConnection::connect(&ep, Some(pin), 10_000_000)
                .await
                .unwrap();
            for i in 0..8 {
                let text = format!("roomB-msg-{i}");
                let (_, env) =
                    create_and_seal_message(&sender, &room_pub, current_unix_us(), &text).unwrap();
                conn.append(room_pub.id().0, &env, 600).await.unwrap();
            }
        })
    };
    let w3 = {
        let ep = endpoint.clone();
        let loc_a = room_a.id().0;
        let loc_b = room_b.id().0;
        tokio::spawn(async move {
            let mut conn = RelayConnection::connect(&ep, Some(pin), 10_000_000)
                .await
                .unwrap();
            let noise = vec![0xDEu8; 4096];
            for i in 0..10u32 {
                let loc = if i % 2 == 0 { loc_a } else { loc_b };
                conn.append(loc, &noise, 1).await.unwrap();
            }
        })
    };

    w1.await.unwrap();
    w2.await.unwrap();
    w3.await.unwrap();

    let got_a = rx_a.await.unwrap();
    let got_b = rx_b.await.unwrap();
    assert_eq!(got_a.len(), 8, "Room A missed messages: {got_a:?}");
    assert_eq!(got_b.len(), 8, "Room B missed messages: {got_b:?}");
    for i in 0..8 {
        assert!(got_a.contains(&format!("roomA-msg-{i}")));
        assert!(got_b.contains(&format!("roomB-msg-{i}")));
    }

    // Wait for short-TTL noise to expire and trigger adaptive GC + checkpoint cleanly
    tokio::time::sleep(Duration::from_millis(1600)).await;
    let _ = relay.state.storage.reclaim_adaptive(500, 4).await.unwrap();
    // Verify via SQLite that all 10 short-TTL noise rows were physically reclaimed while all 16 durable messages remain!
    let remaining_rows: i64 = {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        remaining_rows, 16,
        "expected exactly the 16 durable Plica messages to remain after expiring noise GC"
    );
    assert_eq!(relay.state.inflight_response_bytes(), 0);
    assert_eq!(relay.state.reserved_upload_bytes(), 0);
    assert!(
        relay.state.storage.cached_disk_bytes() <= max_storage_bytes,
        "physical SQLite+WAL+SHM size must stay within configured cap"
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Scenario 2: A large expensive record blocks a tight-budget receiver in `BlockedOnPrice`;
/// once that large record expires, periodic `READ(budget=1)` probing automatically unblocks
/// the receiver and delivers the smaller affordable message behind it!
#[tokio::test]
async fn expired_large_blocking_record_unblocks_blocked_on_price_via_periodic_probe() {
    let base = std::env::temp_dir().join(format!("plica-unblock-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("relay.db");

    let (relay, endpoint, pin) =
        spawn_file_relay(&db_path, 8 * 1024 * 1024, RelayConfig::default()).await;

    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();

    let big_text = "X".repeat(15_000);
    let (_, _, large_expiry) = run_send_from_bytes(
        &alice,
        &room.to_public(),
        &endpoint,
        Some(pin),
        30,
        10_000_000,
        &big_text,
        None,
    )
    .await
    .unwrap();

    // Message 2: small message -> 256 B bucket -> record ~6,668 bytes, ttl = 600s
    run_send_from_bytes(
        &alice,
        &room.to_public(),
        &endpoint,
        Some(pin),
        600,
        10_000_000,
        "small-after-expired-giant",
        None,
    )
    .await
    .unwrap();

    // Receiver budget = 800 attempts:
    // - READ(1)     costs ~101   <= 800 (affordable)
    // - READ(6668)  costs ~434   <= 800 (affordable!)
    // - READ(22796) costs ~1,240 >  800 (TOO EXPENSIVE -> BlockedOnPrice!)
    let mut conn = RelayConnection::connect(&endpoint, Some(pin), 800)
        .await
        .unwrap();
    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::default(),
        db: None,
    }));
    let aliases = AliasBook::default();
    let client_cfg = PlicaConfig {
        max_pow_attempts: 800,
        default_wait_secs: 0,
        ..Default::default()
    };
    let mut phase = RecvPhase::initial_catchup();
    let mut out = Vec::new();

    // Drive until BlockedOnPrice is reached for the large record
    for _ in 0..5 {
        run_receive_step(
            &mut conn,
            &room,
            &endpoint,
            &shared,
            &aliases,
            false,
            &client_cfg,
            &mut phase,
            &mut out,
            None,
        )
        .await
        .unwrap();
        if matches!(phase, RecvPhase::BlockedOnPrice { .. }) {
            break;
        }
    }
    assert!(
        matches!(
            phase,
            RecvPhase::BlockedOnPrice { required_bytes, .. } if required_bytes > 20_000
        ),
        "expected BlockedOnPrice on large record, got {phase:?}"
    );
    assert!(out.is_empty());

    let plica_relay::pg_storage::RelayStore::Sqlite(storage) = &relay.state.storage else {
        unreachable!()
    };
    storage.advance_hwm_to_wall_at(large_expiry).unwrap();

    // Periodic ticks in BlockedOnPrice will run a READ(budget=1) probe on tick 3,
    // skip the expired giant record, discover the small ~6,668 B record, and deliver it!
    let mut delivered = false;
    for _ in 0..10 {
        let outcome = run_receive_step(
            &mut conn,
            &room,
            &endpoint,
            &shared,
            &aliases,
            false,
            &client_cfg,
            &mut phase,
            &mut out,
            None,
        )
        .await
        .unwrap();
        if outcome.emitted > 0 {
            delivered = true;
            break;
        }
    }
    assert!(
        delivered,
        "periodic READ(1) probe must unblock once giant record expires; final phase={phase:?}"
    );
    let tsv = String::from_utf8(out).unwrap();
    assert!(tsv.contains("small-after-expired-giant"));
    assert!(!tsv.contains(&big_text));

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Scenario 3: Stochastic `PowError::BudgetExceeded` (where nominal `W <= max_attempts`
/// but the random nonce window happens not to hit a solution) MUST advance `nonce_cursor`
/// (never re-searching `0..max` forever) and return `should_backoff = true`.
#[tokio::test]
async fn stochastic_pow_exhaustion_advances_nonce_cursor_and_requests_backoff() {
    let base = std::env::temp_dir().join(format!("plica-stoch-pow-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("relay.db");

    // Configure operation_cost = 150, egress_cost = 0 so W_read == 150 <= max_pow_attempts(150).
    // With 5% safety margin target_w = 157 -> P(miss in 150 tries) ~= 38.3% per attempt.
    let mut lc = LoadControlConfig::default();
    lc.base_prices.operation_cost = 150.0;
    lc.base_prices.egress_cost = 0.0;
    let cfg = RelayConfig {
        load_control: lc,
        ..Default::default()
    };
    let (relay, endpoint, pin) = spawn_file_relay(&db_path, 4 * 1024 * 1024, cfg).await;
    let room = Room::generate().unwrap();

    let mut conn = RelayConnection::connect(&endpoint, Some(pin), 150)
        .await
        .unwrap();
    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::default(),
        db: None,
    }));
    let aliases = AliasBook::default();
    let client_cfg = PlicaConfig {
        max_pow_attempts: 150,
        ..Default::default()
    };

    let mut saw_backoff_with_advanced_cursor = false;
    let mut saw_success = false;
    let mut out = Vec::new();

    for _ in 0..30 {
        let mut phase = RecvPhase::initial_catchup();
        let prev_cursor = conn.nonce_cursor();
        let outcome = run_receive_step(
            &mut conn,
            &room,
            &endpoint,
            &shared,
            &aliases,
            false,
            &client_cfg,
            &mut phase,
            &mut out,
            None,
        )
        .await
        .unwrap();
        if outcome.should_backoff {
            assert!(
                conn.nonce_cursor() > prev_cursor,
                "stochastic PoW exhaustion MUST advance nonce_cursor past searched interval (prev={prev_cursor}, cur={})",
                conn.nonce_cursor()
            );
            saw_backoff_with_advanced_cursor = true;
        } else if phase == RecvPhase::WaitIdle {
            // Successful READ reset nonce_cursor to 0 for the next request_sequence
            assert_eq!(conn.nonce_cursor(), 0);
            saw_success = true;
        }
        if saw_backoff_with_advanced_cursor && saw_success {
            break;
        }
    }
    assert!(
        saw_backoff_with_advanced_cursor,
        "expected at least one stochastic BudgetExceeded with should_backoff=true and advanced nonce_cursor"
    );
    assert!(
        saw_success,
        "expected subsequent attempt on advanced nonce range to succeed cleanly"
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Scenario 4: A misbehaving/protocol-contradictory Relay that returns
/// (a) `NEED_BUDGET` exceeding its own advertised `max_read_budget`, or
/// (b) a record larger than its own advertised `max_record_len`
/// MUST be rejected, poison the connection, and NEVER advance/persist the client's Cursor!
#[tokio::test]
async fn contradictory_relay_limits_rejected_and_cursor_never_advances() {
    let base = std::env::temp_dir().join(format!("plica-contra-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();
    let room = Room::generate().unwrap();
    let state = LocalState::open(&base).unwrap();

    // Case A: Relay advertises max_read_budget = 25_000, then returns NEED_BUDGET(required=99_999)
    let (ep_a, pin_a) = spawn_mock_tls_server(|mut tls| async move {
        let mut b = [0u8; 1];
        let _ = tls.read_exact(&mut b).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::Prices {
                prices: Prices {
                    operation_cost: 1,
                    ingress_cost: 0,
                    egress_cost: 0,
                    storage_cost: 0,
                    wait_cost: 0,
                },
                limits: ServerLimits {
                    max_record_len: 24_980,
                    max_read_budget: 25_000,
                    max_wait_duration: 60,
                    max_ttl: 3600,
                },
            },
        )
        .await;
        let mut read_hdr = [0u8; 54];
        let _ = tls.read_exact(&mut read_hdr).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::ReadResult(ReadResultResp {
                status: READ_STATUS_NEED_BUDGET,
                next_cursor: 0,
                required_bytes: 99_999,
                blocked_sequence: Some(42),
                records: vec![],
            }),
        )
        .await;
    })
    .await;

    let mut conn_a = RelayConnection::connect(&ep_a, Some(pin_a), 10_000)
        .await
        .unwrap();
    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::default(),
        db: Some(state),
    }));
    let aliases = AliasBook::default();
    let cfg = PlicaConfig::default();
    let mut phase = RecvPhase::initial_catchup();
    let mut out = Vec::new();

    let err = run_receive_step(
        &mut conn_a,
        &room,
        &ep_a,
        &shared,
        &aliases,
        false,
        &cfg,
        &mut phase,
        &mut out,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<RelayClientError>(),
        Some(RelayClientError::Wire(_))
    ));
    assert!(conn_a.is_invalidated());
    {
        let st = shared.lock().unwrap();
        assert_eq!(
            st.cursor, 0,
            "in-memory cursor must NOT advance on wire contradiction"
        );
        assert_eq!(
            st.db
                .as_ref()
                .unwrap()
                .get_cursor(&room.id(), &ep_a)
                .unwrap(),
            0,
            "persisted SQLite cursor must NOT advance on wire contradiction"
        );
    }

    // Case B: Relay advertises max_record_len = 100, max_read_budget = 25_000, then returns a 200-byte payload!
    let (ep_b, pin_b) = spawn_mock_tls_server(|mut tls| async move {
        let mut b = [0u8; 1];
        let _ = tls.read_exact(&mut b).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::Prices {
                prices: Prices {
                    operation_cost: 1,
                    ingress_cost: 0,
                    egress_cost: 0,
                    storage_cost: 0,
                    wait_cost: 0,
                },
                limits: ServerLimits {
                    max_record_len: 100,
                    max_read_budget: 25_000,
                    max_wait_duration: 60,
                    max_ttl: 3600,
                },
            },
        )
        .await;
        let mut read_hdr = [0u8; 54];
        let _ = tls.read_exact(&mut read_hdr).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::ReadResult(ReadResultResp {
                status: READ_STATUS_BOUNDARY,
                next_cursor: 7,
                required_bytes: 0,
                blocked_sequence: None,
                records: vec![WireRecord::new(7, 9_999_999_999, vec![0xAA; 200])],
            }),
        )
        .await;
    })
    .await;

    let mut conn_b = RelayConnection::connect(&ep_b, Some(pin_b), 10_000)
        .await
        .unwrap();
    let err_b = conn_b.read(room.id().0, 0, 0, 25_000).await.unwrap_err();
    assert!(matches!(err_b, RelayClientError::Wire(_)));
    assert!(conn_b.is_invalidated());

    let _ = std::fs::remove_dir_all(&base);
}

/// Scenario 5: Edge-case local safety & CLI boundaries:
/// - `/begin` with invalid UTF-8 rejects the ENTIRE multiline message (never signs partial text!)
/// - Read-only `plica log` does NOT replay `pending_cred_ops` or mutate keystore
/// - `remove_identity(..., allow_private=false)` blocks concurrent public->private TOCTOU deletion
/// - Switching keystore backend detects `KeystoreBackendMismatch` and preserves other backend's pending ops
/// - `export_archive_atomic` refuses to overwrite files inside `keys/`
/// - Relay startup rejects severe wall-clock rollback below persisted high-water mark
#[tokio::test]
async fn edge_case_cli_utf8_readonly_log_backend_binding_keys_guard_and_boot_rollback() {
    use std::process::Stdio;
    use tokio::process::Command;

    let base = std::env::temp_dir().join(format!("plica-edge-suite-{}", current_unix_us()));
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let db_path = base.join("relay.db");
    let (relay, endpoint, pin) =
        spawn_file_relay(&db_path, 4 * 1024 * 1024, RelayConfig::default()).await;
    let relay_arg = format!("{endpoint}#{}", hex::encode(pin));
    let bin = env!("CARGO_BIN_EXE_plica");

    // 1. Setup identity + room via LocalState & FileKeyStore
    let mut state = LocalState::open(&home).unwrap();
    let file_ks = FileKeyStore::new(home.join("keys")).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    state.save_identity_private(&alice, &file_ks).unwrap();
    state.save_room_private(&room, &file_ks).unwrap();

    // 2. TOCTOU deletion guard: allow_private=false MUST reject private deletion inside lock!
    assert!(matches!(
        state.remove_identity(&alice.id(), &file_ks, false),
        Err(StateError::PrivateDeleteConfirmationRequired(_))
    ));
    assert!(matches!(
        state.remove_room(&room.id(), &file_ks, false),
        Err(StateError::PrivateDeleteConfirmationRequired(_))
    ));
    assert!(state.get_identity_record(&alice.id()).unwrap().is_some());

    // 3. Keystore backend mismatch guard
    struct MockOtherBackend;
    impl KeyStore for MockOtherBackend {
        fn backend_id(&self) -> &'static str {
            "os-keychain"
        }
        fn namespace(&self) -> String {
            "mock-ns".to_string()
        }
        fn put_secret(&self, _account: &str, _secret: &[u8]) -> Result<(), KeyStoreError> {
            Ok(())
        }
        fn get_secret(&self, _account: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
            Ok(None)
        }
        fn delete_secret_checked(&self, _account: &str) -> Result<bool, KeyStoreError> {
            Ok(true)
        }
    }
    let other_ks = MockOtherBackend;
    assert!(matches!(
        state.load_identity_private(&alice.id(), &other_ks),
        Err(StateError::KeystoreBackendMismatch { .. })
    ));
    assert!(matches!(
        state.remove_identity(&alice.id(), &other_ks, true),
        Err(StateError::KeystoreBackendMismatch { .. })
    ));

    // 4. export_archive_atomic MUST refuse to write inside `keys/`
    let inside_keys = home.join("keys").join("evil.plica");
    assert!(state.export_archive_atomic(&inside_keys, None).is_err());

    // 5. Read-only `plica log` MUST NOT replay pending_cred_ops!
    let dummy_id = Identity::generate().unwrap();
    state.save_identity_private(&dummy_id, &file_ks).unwrap();
    let dummy_acc = identity_secret_account(&dummy_id.id().to_hex());
    {
        let raw = rusqlite::Connection::open(state.db_path()).unwrap();
        raw.execute(
            "INSERT INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend)
             VALUES (?1, 'delete', 'identity', ?2, 1, 'file')",
            rusqlite::params![dummy_acc, dummy_id.id().to_hex()],
        )
        .unwrap();
    }
    // Reconciling with a DIFFERENT backend skips it cleanly
    assert_eq!(state.reconcile_pending_credentials(&other_ks).unwrap(), 0);
    assert!(state.get_identity_record(&dummy_id.id()).unwrap().is_some());

    // Running read-only `plica log` with PLICA_KEYSTORE=file MUST NOT replay pending delete!
    let log_out = Command::new(bin)
        .args(["log", &room.id().to_hex()])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(log_out.status.success());
    assert!(
        state.get_identity_record(&dummy_id.id()).unwrap().is_some(),
        "read-only `plica log` must NOT replay pending credential deletions"
    );
    // Clean up pending row before running interactive open
    assert_eq!(state.reconcile_pending_credentials(&file_ks).unwrap(), 1);
    assert!(state.get_identity_record(&dummy_id.id()).unwrap().is_none());

    // 6. Real `plica open` CLI: `/begin` containing invalid UTF-8 MUST reject entire multiline block!
    let mut child = Command::new(bin)
        .args([
            "open",
            &room.id().to_hex(),
            &alice.id().to_hex(),
            "-R",
            &relay_arg,
        ])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let mut bad_block = Vec::new();
        bad_block.extend_from_slice(b"/begin\n");
        bad_block.extend_from_slice(b"good-first-line\n");
        bad_block.extend_from_slice(&[0xFF, 0xFE, b'\n']); // invalid UTF-8 line!
        bad_block.extend_from_slice(b"good-third-line\n");
        bad_block.extend_from_slice(b"/end\n");
        bad_block.extend_from_slice(b"valid-single-line\n");
        bad_block.extend_from_slice(b"/quit\n");
        stdin.write_all(&bad_block).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .expect("plica open must exit cleanly")
        .unwrap();
    assert!(
        !out.status.success(),
        "piped `plica open` MUST exit non-zero when multiline input contains invalid UTF-8; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_str.contains("not valid UTF-8"),
        "expected invalid UTF-8 rejection notice; stderr={stderr_str}"
    );

    let log_after = Command::new(bin)
        .args(["log", &room.id().to_hex()])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    let log_text = String::from_utf8(log_after.stdout).unwrap();
    let texts: Vec<&str> = log_text
        .lines()
        .map(|l| l.split('\t').nth(4).unwrap())
        .collect();
    assert!(
        texts.is_empty(),
        "piped invalid UTF-8 inside multiline block must immediately abort (neither draft nor trailing line sent): {texts:?}"
    );

    // 7. Startup clock rollback guard on RelayStorage: persisted HWM far ahead of system wall clock MUST fail open!
    relay.shutdown_and_wait().await;
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let far_future = (current_unix_us() / 1_000_000) + 100_000;
        raw.execute(
            "UPDATE meta SET val = ?1 WHERE key = 'clock_hwm'",
            rusqlite::params![encode_u64_sortable(far_future)],
        )
        .unwrap();
    }
    let boot_res = RelayStorage::open(&db_path, 4 * 1024 * 1024);
    assert!(
        matches!(boot_res, Err(StorageError::ClockAnomaly)),
        "RelayStorage::open must reject severe wall-clock rollback below persisted clock_hwm"
    );

    let _ = std::fs::remove_dir_all(&base);
}

/// Scenario 6: Concurrent `WAIT` vs `APPEND` race, mid-WAIT client disconnect cleanup,
/// and Relay in-flight response byte cap accounting.
#[tokio::test]
async fn realistic_wait_concurrent_wakeup_disconnect_and_inflight_cap() {
    let base = std::env::temp_dir().join(format!("plica-wait-race-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("relay.db");

    let cfg = RelayConfig {
        max_record_len: 32 * 1024,
        max_read_budget: 64 * 1024,
        max_inflight_response_bytes: 128 * 1024,
        max_conns_per_ip: 16,
        ..Default::default()
    };
    let (relay, endpoint, pin) = spawn_file_relay(&db_path, 4 * 1024 * 1024, cfg).await;
    let loc = [0x9Au8; 32];

    // 1. Fire 10 rounds of concurrent WAIT + APPEND on the same locator: ZERO wakeups may be lost!
    let mut waiter = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    let mut writer = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    let mut cursor = 0u64;
    for round in 0..10u64 {
        let ep_w = endpoint.clone();
        let w_fut = waiter.wait(loc, cursor, 5, None);
        let a_fut = async {
            // Slight stagger across rounds to hit both before/during/after initial check!
            tokio::time::sleep(Duration::from_millis((round % 4) * 5)).await;
            writer.append(loc, b"wake-ping", 60).await.unwrap().0
        };
        let (wait_res, appended_seq) = tokio::join!(w_fut, a_fut);
        let latest_seq = wait_res
            .unwrap()
            .unwrap_or_else(|| panic!("round {round} lost WAIT wakeup on {ep_w}"));
        assert!(latest_seq >= appended_seq && latest_seq > cursor);
        cursor = latest_seq;
    }

    // 2. Client disconnecting abruptly mid-WAIT must release connection cleanly without leaking!
    {
        let mut doomed = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
            .await
            .unwrap();
        let _ = tokio::time::timeout(
            Duration::from_millis(80),
            doomed.wait([0xBC; 32], 0, 30, None),
        )
        .await;
        // `doomed` dropped here -> closes TCP/TLS socket while WAIT is suspended on server
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        relay.state.active_connections(),
        2,
        "dropped mid-WAIT connection must be cleaned up promptly"
    );

    // 3. Normal READ under bounded max_inflight_response_bytes returns inflight counter to 0
    let read_res = waiter.read(loc, 0, 0, 32_768).await.unwrap();
    assert_eq!(read_res.records.len(), 10);
    assert_eq!(relay.state.inflight_response_bytes(), 0);

    drop(waiter);
    drop(writer);
    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Scenario 7: Real `plica open` CLI `/stdout <cmd>`, `/cancel`, and `/stdout! <cmd>`
/// workflow (including adding a note before `/end`, discarding on `/cancel`, and rejecting
/// non-zero command exit codes).
#[tokio::test]
async fn plica_open_stdout_preview_cancel_and_immediate_send() {
    use std::process::Stdio;
    use tokio::process::Command;

    let base = std::env::temp_dir().join(format!("plica-stdout-cmd-{}", current_unix_us()));
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let db_path = base.join("relay.db");
    let (relay, endpoint, pin) =
        spawn_file_relay(&db_path, 4 * 1024 * 1024, RelayConfig::default()).await;
    let relay_arg = format!("{endpoint}#{}", hex::encode(pin));
    let bin = env!("CARGO_BIN_EXE_plica");

    let state = LocalState::open(&home).unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();

    // A. Without `--allow-stdout-cmd`, piped `/stdout` MUST be blocked (no shell execution!)
    let sentinel = base.join("should-not-be-created");
    let mut blocked_child = Command::new(bin)
        .args([
            "open",
            &room.id().to_hex(),
            &alice.id().to_hex(),
            "-R",
            &relay_arg,
        ])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = blocked_child.stdin.take().unwrap();
        let line = format!("/stdout echo pwned > \"{}\"\n/quit\n", sentinel.display());
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let blocked_out =
        tokio::time::timeout(Duration::from_secs(10), blocked_child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
    assert!(
        !blocked_out.status.success(),
        "piped /stdout rejection must exit non-zero"
    );
    assert!(
        !sentinel.exists(),
        "piped /stdout MUST NOT execute shell commands without --allow-stdout-cmd"
    );
    assert!(
        String::from_utf8_lossy(&blocked_out.stderr).contains("--allow-stdout-cmd"),
        "stderr must explain --allow-stdout-cmd opt-in"
    );

    // B. With `--allow-stdout-cmd` in read-only observer mode (no identity), `/stdout` MUST NOT run!
    let mut obs_child = Command::new(bin)
        .args([
            "open",
            "--allow-stdout-cmd",
            &room.id().to_hex(),
            "-R",
            &relay_arg,
        ])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = obs_child.stdin.take().unwrap();
        let line = format!("/stdout echo obs > \"{}\"\n/quit\n", sentinel.display());
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let obs_out = tokio::time::timeout(Duration::from_secs(10), obs_child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !obs_out.status.success(),
        "piped /stdout in observer mode must exit non-zero"
    );
    assert!(
        !sentinel.exists(),
        "read-only observer mode must refuse to execute /stdout before signing identity is set"
    );

    // C. With `--allow-stdout-cmd` AND active identity: preview escapes control chars, /cancel discards, /stdout! sends
    let mut child = Command::new(bin)
        .args([
            "open",
            "--allow-stdout-cmd",
            &room.id().to_hex(),
            &alice.id().to_hex(),
            "-R",
            &relay_arg,
        ])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        let script = concat!(
            // 1. /stdout loads into multiline buffer, append note, then /end sends!
            "/stdout echo capsa://127.0.0.1:7443/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
            "here is the archive\n",
            "/end\n",
            // 2. /stdout with ANSI escape preview hides content in non-interactive mode, then /cancel discards!
            "/stdout echo \x1b[31mred-alert\x1b[0m\n",
            "/cancel\n",
            // 3. /stdout! sends immediately without needing /end!
            "/stdout! echo immediate-dispatch\n",
            // 4. Failing command (exit 1) is rejected, discarded, and halts further piped input!
            "/stdout echo partial && exit 1\n",
            "must-not-send-after-failed-stdout\n",
            "/quit\n"
        );
        stdin.write_all(script.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }

    let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .expect("plica open /stdout test must finish promptly")
        .unwrap();
    assert!(
        !out.status.success(),
        "piped session with failing `/stdout ... exit 1` must exit non-zero; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--- buffer ("));
    assert!(stderr.contains("content hidden in non-interactive mode"));
    assert!(stderr.contains("multiline message cancelled"));
    assert!(stderr.contains("output discarded"));
    assert!(
        !stderr.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        "non-interactive STDERR preview must never leak capsa secret key; stderr={stderr}"
    );
    assert!(
        !stderr.contains('\x1b') && !stderr.contains("red-alert"),
        "non-interactive STDERR preview must hide draft content & raw ESC; stderr={stderr}"
    );

    let log_out = Command::new(bin)
        .args(["log", &room.id().to_hex()])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    let log_text = String::from_utf8(log_out.stdout).unwrap();
    let texts: Vec<&str> = log_text
        .lines()
        .map(|l| l.split('\t').nth(4).unwrap())
        .collect();
    assert_eq!(
        texts,
        vec![
            r"capsa://127.0.0.1:7443/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nhere is the archive",
            "immediate-dispatch",
        ]
    );

    // D. `/editor` uses `config.toml` `editor` to edit existing multiline buffer (from `/stdout`) and cleans up temp file!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_editor = base.join("fake-editor.sh");
        std::fs::write(
            &fake_editor,
            "#!/bin/sh\nprintf 'edited-in-vim\\n' >> \"$1\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_editor, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            home.join("config.toml"),
            format!("editor = \"{}\"\n", fake_editor.display()),
        )
        .unwrap();

        let mut ed_child = Command::new(bin)
            .args([
                "open",
                "--allow-stdout-cmd",
                &room.id().to_hex(),
                &alice.id().to_hex(),
                "-R",
                &relay_arg,
            ])
            .env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = ed_child.stdin.take().unwrap();
            stdin
                .write_all(b"/stdout echo initial-line\n/editor\n/end\n/quit\n")
                .await
                .unwrap();
            stdin.shutdown().await.unwrap();
        }
        let ed_out = tokio::time::timeout(Duration::from_secs(15), ed_child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            ed_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&ed_out.stderr)
        );
        // Verify temp file was deleted cleanly
        let leftover_temps: Vec<_> = std::fs::read_dir(&home)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".plica-edit."))
            .collect();
        assert!(leftover_temps.is_empty(), "editor temp file leaked");

        let log_ed = Command::new(bin)
            .args(["log", &room.id().to_hex(), "-n", "1"])
            .env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .output()
            .await
            .unwrap();
        let last_text = String::from_utf8(log_ed.stdout)
            .unwrap()
            .trim()
            .split('\t')
            .nth(4)
            .unwrap()
            .to_string();
        assert_eq!(last_text, r"initial-line\nedited-in-vim");

        // E. `plica log --pretty` expands real newlines cleanly; `/info` and `/quote` work in `plica open`!
        let pretty_log = Command::new(bin)
            .args(["log", &room.id().to_hex(), "-n", "1", "--pretty"])
            .env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .output()
            .await
            .unwrap();
        assert!(pretty_log.status.success());
        let pretty_str = String::from_utf8(pretty_log.stdout).unwrap();
        assert!(
            pretty_str.contains("):\n  initial-line\n  edited-in-vim\n"),
            "pretty log must include timestamp and 2-space indented expanded lines; got:\n{pretty_str}"
        );

        let mut q_child = Command::new(bin)
            .args([
                "open",
                &room.id().to_hex(),
                &alice.id().to_hex(),
                "-R",
                &relay_arg,
            ])
            .env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = q_child.stdin.take().unwrap();
            stdin
                .write_all(b"/?\n/cls 1\n/s\n/h 2\n/i 1\n/qt 1\nmy reply\n/end\n/q\n")
                .await
                .unwrap();
            stdin.shutdown().await.unwrap();
        }
        let q_out = tokio::time::timeout(Duration::from_secs(15), q_child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            q_out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&q_out.stderr)
        );
        let q_err = String::from_utf8_lossy(&q_out.stderr);
        let q_stdout = String::from_utf8_lossy(&q_out.stdout);
        assert!(
            q_err.contains("commands:")
                && q_err.contains("/history, /h [N]")
                && q_err.contains("/clear, /cls [N]")
                && q_err.contains("access="),
            "/? and /s must output adaptive help and status; stderr={q_err}"
        );
        assert!(
            q_err.contains("message_id:") && q_err.contains("timestamp:"),
            "/info must print full message metadata; stderr={q_err}"
        );
        assert!(
            q_stdout.contains("initial-line\\nedited-in-vim"),
            "/history 2 must redisplay recent history on stdout; stdout={q_stdout}"
        );

        let log_q = Command::new(bin)
            .args(["log", &room.id().to_hex(), "-n", "1"])
            .env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .output()
            .await
            .unwrap();
        let quoted_sent = String::from_utf8(log_q.stdout)
            .unwrap()
            .trim()
            .split('\t')
            .nth(4)
            .unwrap()
            .to_string();
        assert!(
            quoted_sent.contains(r"> initial-line\n> edited-in-vim\nmy reply"),
            "expected expanded quote block + reply; got: {quoted_sent}"
        );
    }

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 6 audit regression suite for Plica & Relay:
/// - `parse_time_filter_us` handles non-ASCII UTF-8 timezone strings without panicking.
/// - Read-only commands (`plica log`, `plica room list`) do NOT create `state.db` or directories.
/// - `export_archive_atomic` defaults to atomic no-overwrite unless `force == true`.
/// - `/begin EOF` preserves `/cancel`, `/c`, `/editor`, `/e` verbatim until exact `EOF`.
/// - Empty `APPEND` (`len == 0`) interrupted after header write returns `UploadUncertain`.
/// - `start_relay` enforces `validate_with_storage` directly at library entry.
#[tokio::test]
async fn round6_audit_regressions_rfc3339_readonly_archive_verbatim_eof_empty_append_and_start_validation()
 {
    use plica_client::config::parse_time_filter_us;
    use std::process::Stdio;
    use tokio::process::Command;

    // 1. Non-ASCII multi-byte UTF-8 timezone MUST return Err, never panic!
    assert!(parse_time_filter_us("2026-01-01T00:00:00+é:0").is_err());
    assert!(parse_time_filter_us("2026-01-01T00:00:00-中:00").is_err());

    // 2. Read-only CLI commands on nonexistent PLICA_HOME MUST NOT create directories or `state.db`!
    let base = std::env::temp_dir().join(format!("plica-r6-{}", current_unix_us()));
    let empty_home = base.join("never-created");
    let bin = env!("CARGO_BIN_EXE_plica");
    let list_out = Command::new(bin)
        .args(["ls"])
        .env("PLICA_HOME", &empty_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(list_out.status.success());
    assert!(
        !empty_home.exists(),
        "read-only `plica ls` must not create PLICA_HOME or state.db"
    );

    // 3. `start_relay` library entry MUST reject impossible quota config directly
    let bad_storage = Arc::new(RelayStorage::open_in_memory(1024 * 1024).unwrap());
    let bad_cfg = RelayConfig {
        max_read_budget: 256 * 1024,
        max_inflight_response_bytes: 64 * 1024,
        ..Default::default()
    };
    let bad_state = RelayState::new(bad_cfg, bad_storage);
    let (certs, key, _, _, _) = generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let start_err = start_relay("127.0.0.1:0".parse().unwrap(), tls_cfg, bad_state)
        .await
        .err()
        .expect("start_relay must reject max_read_budget > max_inflight_response_bytes");
    assert_eq!(start_err.kind(), std::io::ErrorKind::InvalidInput);

    // 4. Empty APPEND (`len == 0`) closed right after header write MUST return `UploadUncertain`!
    {
        let (mock_certs, mock_key, mock_pin, _, _) =
            generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
        let mock_tls = build_server_config(mock_certs, mock_key).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(mock_tls.into_inner());
        let mock_srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let req = plica_relay_client::wire::read_client_request(&mut tls)
                .await
                .unwrap();
            assert!(matches!(
                req,
                plica_relay_client::wire::ClientRequest::Params
            ));
            plica_relay_client::wire::write_server_response(
                &mut tls,
                &plica_relay_client::wire::ServerResponse::Prices {
                    prices: Prices {
                        operation_cost: 1,
                        ingress_cost: 0,
                        egress_cost: 0,
                        storage_cost: 0,
                        wait_cost: 0,
                    },
                    limits: plica_relay_client::wire::ServerLimits {
                        max_record_len: 65536,
                        max_read_budget: 65536 + 20,
                        max_wait_duration: 60,
                        max_ttl: 3600,
                    },
                },
            )
            .await
            .unwrap();
            // Read the 0-byte APPEND header and immediately drop TCP without replying!
            let _ = plica_relay_client::wire::read_client_request(&mut tls).await;
            drop(tls);
        });

        let mut conn = RelayConnection::connect(&mock_addr.to_string(), Some(mock_pin), 10_000_000)
            .await
            .unwrap();
        let err = conn.append([0x11u8; 32], b"", 60).await.unwrap_err();
        assert!(
            matches!(err, RelayClientError::UploadUncertain(_)),
            "0-byte APPEND dropped after header write MUST be UploadUncertain, got {err:?}"
        );
        assert!(
            !err.is_pre_ready_transport_failure(),
            "0-byte APPEND UploadUncertain must NEVER be misclassified as pre-READY safe retry"
        );
        let _ = mock_srv.await;
    }

    // 5. `/begin EOF` preserves `/cancel`, `/c`, `/editor`, `/e` verbatim; archive export no-overwrite
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("relay.db");
    let home = base.join("alice-home");
    std::fs::create_dir_all(&home).unwrap();
    let (relay, endpoint, pin) =
        spawn_file_relay(&db_path, 4 * 1024 * 1024, RelayConfig::default()).await;
    let relay_arg = format!("{endpoint}#{}", hex::encode(pin));

    let state = LocalState::open(&home).unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();
    drop(state);

    let mut child = Command::new(bin)
        .args([
            "open",
            &room.id().to_hex(),
            &alice.id().to_hex(),
            "-R",
            &relay_arg,
        ])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(b"/begin EOF\n/cancel\n/c\n/editor\n/e\n/end\nEOF\n/q\n")
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let log_out = Command::new(bin)
        .args(["log", &room.id().to_hex(), "--by-received", "-n", "1"])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    let text_col = String::from_utf8(log_out.stdout)
        .unwrap()
        .trim()
        .split('\t')
        .nth(4)
        .unwrap()
        .to_string();
    assert_eq!(
        text_col, r"/cancel\n/c\n/editor\n/e\n/end",
        "custom `/begin EOF` MUST preserve all slash lines verbatim until exact EOF"
    );

    // Archive export refuses overwrite without `--force`, succeeds with `--force`
    let arch = base.join("backup.plica");
    let state2 = LocalState::open(&home).unwrap();
    assert_eq!(state2.export_archive_atomic(&arch, None).unwrap(), 1);
    assert!(
        state2.export_archive_atomic(&arch, None).is_err(),
        "archive export must refuse overwrite by default"
    );
    assert_eq!(
        state2
            .export_archive_atomic_with_force(&arch, None, true)
            .unwrap(),
        1
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 7 audit regression suite:
/// - Concurrent `RelayState::try_reserve_upload` + `Drop` across many threads NEVER loses a release
///   (`reserved_upload_bytes() == 0` strictly after all guards drop).
/// - `export_archive_atomic_with_force(..., true)` refuses macOS/Windows case-variant `STATE.DB` / `state.db-WAL`.
/// - `redact_capsa_uris_for_preview` strips secret keys from STDERR previews.
/// - `--memory` mode strictly disables `/editor` (`/e`) with zero temp files written to disk.
/// - Relay GC byte-bounded deletion reclaims multiple large expired records while staying within cap.
#[tokio::test]
async fn round7_audit_regressions_reservation_concurrency_case_archive_guard_memory_editor_and_redaction()
 {
    use plica_client::stdio::redact_capsa_uris_for_preview;
    use std::process::Stdio;
    use tokio::process::Command;

    // 1. Concurrent upload reservation allocate/drop MUST strictly return to 0 (no lost release!)
    {
        let storage = Arc::new(RelayStorage::open_in_memory(64 * 1024 * 1024).unwrap());
        let state = RelayState::new(RelayConfig::default(), storage);
        let mut handles = Vec::new();
        for _ in 0..16 {
            let st = Arc::clone(&state);
            handles.push(std::thread::spawn(move || {
                for _ in 0..250 {
                    if let Some(g) = st.try_reserve_upload(4096) {
                        std::thread::yield_now();
                        drop(g);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            state.reserved_upload_bytes(),
            0,
            "concurrent upload reservation allocate/drop MUST strictly converge to 0"
        );
    }

    // 2. Preview redaction hides capsa:// secret key while preserving relay & optional pin
    let sample_uri = "capsa://relay.example:7443/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA#1111111111111111111111111111111111111111111111111111111111111111";
    let redacted = redact_capsa_uris_for_preview(&format!("file: {sample_uri}\nsecond"));
    assert!(
        !redacted.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        "secret key MUST be redacted from STDERR preview: {redacted}"
    );
    assert!(redacted.contains("capsa://relay.example:7443/<redacted>#1111"));

    // 3. `archive export --force` rejects case-variant `STATE.DB` and `state.db-WAL`
    let base = std::env::temp_dir().join(format!("plica-r7-{}", current_unix_us()));
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let state = LocalState::open(&home).unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();

    for dangerous in [
        home.join("STATE.DB"),
        home.join("State.Db-WAL"),
        home.join("state.db-SHM"),
        home.join("KEYS").join("stolen.key"),
    ] {
        assert!(
            state
                .export_archive_atomic_with_force(&dangerous, None, true)
                .is_err(),
            "archive export --force MUST reject case-variant internal path {}",
            dangerous.display()
        );
    }
    drop(state);

    // 4. `--memory` mode strictly disables `/editor` (`/e`) and leaves zero `.plica-edit.*` files
    let db_path = base.join("relay.db");
    let (relay, endpoint, pin) =
        spawn_file_relay(&db_path, 4 * 1024 * 1024, RelayConfig::default()).await;
    let relay_arg = format!("{endpoint}#{}", hex::encode(pin));
    let bin = env!("CARGO_BIN_EXE_plica");
    let mut mem_child = Command::new(bin)
        .args([
            "open",
            &room.id().to_hex(),
            &alice.id().to_hex(),
            "-R",
            &relay_arg,
            "--memory",
            "--allow-stdout-cmd",
        ])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mem_child.stdin.take().unwrap();
        stdin
            .write_all(b"/e\n/begin\nhello\n/editor\n/c\n/q\n")
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let mem_out = tokio::time::timeout(Duration::from_secs(15), mem_child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !mem_out.status.success(),
        "piped /editor rejection in --memory mode must exit non-zero"
    );
    let mem_err = String::from_utf8_lossy(&mem_out.stderr);
    assert!(
        mem_err.contains("disabled in --memory mode"),
        "--memory mode MUST reject /editor; stderr={mem_err}"
    );
    let edit_files: Vec<_> = std::fs::read_dir(&home)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".plica-edit."))
        .collect();
    assert!(edit_files.is_empty());

    // 5. Byte-budgeted GC cleans up large expired records across batches without breaching disk cap
    let gc_db = base.join("gc-wal.db");
    let gc_cap = 2 * 1024 * 1024;
    let gc_store = RelayStorage::open(&gc_db, gc_cap).unwrap();
    let big_payload = vec![0x77u8; 200 * 1024];
    for i in 0..4u8 {
        gc_store.append(&[i; 32], &big_payload, 1).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let reclaimed = gc_store.reclaim_adaptive(500, 10).unwrap();
    assert_eq!(reclaimed, 4);
    assert!(
        gc_store.cached_disk_bytes() <= gc_cap,
        "byte-budgeted GC must keep physical DB+WAL within cap"
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn round8_audit_regressions_piped_exit_archive_recv_time_index_plan_armor_rfc3339_and_error_matrix()
 {
    use plica_client::config::parse_time_filter_us;
    use plica_protocol::{ArchiveWriter, export_room_public, parse_armor};
    use plica_relay_client::wire::{ERR_INVALID, ERR_LIMIT, read_client_request};
    use std::process::Stdio;
    use tokio::process::Command;

    let base = std::env::temp_dir().join(format!("plica-r8-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();

    // 1. `parse_rfc3339_us` safely rejects non-ASCII multi-byte UTF-8 without panicking
    for bad in [
        "2026-中-01T00:00:00Z",
        "🎉2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00中",
        "2026-01-01T00:00:00+08:中",
    ] {
        assert!(
            parse_time_filter_us(bad).is_err(),
            "non-ASCII timestamp '{bad}' must return Err cleanly without panic"
        );
    }

    // 2. Armor tolerates leading/trailing blank lines (terminal copy-paste) while rejecting
    //    internal blank lines and non-blank trailing garbage after END
    let room = Room::generate().unwrap();
    let valid_armor = export_room_public(&room.to_public());
    assert!(parse_armor(&valid_armor).is_ok());
    let extra_blank = format!("\n{valid_armor}\n\n");
    assert!(
        parse_armor(&extra_blank).is_ok(),
        "leading/trailing blank lines around Armor must be accepted"
    );
    let internal_blank = valid_armor.replacen('\n', "\n\n", 1);
    assert!(
        parse_armor(&internal_blank).is_err(),
        "blank line inside Armor Base64 body must be rejected"
    );
    let trailing_garbage = format!("{valid_armor}\nextra\n");
    assert!(
        parse_armor(&trailing_garbage).is_err(),
        "non-blank trailing garbage after Armor END must be rejected"
    );

    // 3. Archive import uses `min(msg.timestamp_us, import_now_us)` for `received_at_us`,
    //    AND SQLite `EXPLAIN QUERY PLAN` confirms index scans on `idx_messages_room_mid` & `idx_messages_room_ts`!
    let home = base.join("home");
    let mut state = LocalState::open(&home).unwrap();
    let alice = Identity::generate().unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();

    let now_us = current_unix_us();
    let old_ts_us = now_us.saturating_sub(86_400 * 1_000_000);
    let future_ts_us = now_us.saturating_add(86_400 * 1_000_000);
    let (live_msg, _) =
        create_and_seal_message(&alice, &room.to_public(), now_us, "recent live msg").unwrap();
    let (old_msg, _) =
        create_and_seal_message(&alice, &room.to_public(), old_ts_us, "old archived msg").unwrap();
    let (future_msg, _) =
        create_and_seal_message(&alice, &room.to_public(), future_ts_us, "forged future msg")
            .unwrap();

    // Save recent live message first
    state
        .commit_batch_and_cursor(
            &room.id(),
            "127.0.0.1:7443",
            1,
            &[(live_msg.clone(), now_us)],
        )
        .unwrap();

    // Build archive with old + future messages and import at `now_us + 5_000_000`
    let import_now = now_us + 5_000_000;
    let mut arch_bytes = Vec::new();
    {
        let mut w = ArchiveWriter::new(&mut arch_bytes).unwrap();
        w.write_entry(&room.id(), &old_msg.raw_plaintext).unwrap();
        w.write_entry(&room.id(), &future_msg.raw_plaintext)
            .unwrap();
        w.finish().unwrap();
    }
    let (total, added) = state
        .import_archive_atomic(arch_bytes.as_slice(), import_now)
        .unwrap();
    assert_eq!((total, added), (2, 2));

    let old_prefix = &hex::encode(old_msg.message_id)[..8];
    let old_found = state
        .find_messages_by_id_prefix(&room.id(), old_prefix)
        .unwrap();
    assert_eq!(old_found.len(), 1);
    assert_eq!(
        old_found[0].received_at_us, old_ts_us,
        "imported old archive message must get received_at_us = min(timestamp_us, import_now)"
    );

    let future_prefix = &hex::encode(future_msg.message_id)[..8];
    let future_found = state
        .find_messages_by_id_prefix(&room.id(), future_prefix)
        .unwrap();
    assert_eq!(future_found.len(), 1);
    assert_eq!(
        future_found[0].received_at_us, import_now,
        "forged future archived message must be capped at import_now_us"
    );

    // Check EXPLAIN QUERY PLAN directly on state.db
    {
        let raw = rusqlite::Connection::open(state.db_path()).unwrap();
        let mid_plan: String = raw
            .query_row(
                "EXPLAIN QUERY PLAN SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                 FROM messages WHERE room_id = ?1 AND message_id >= ?2 AND message_id < ?3 LIMIT 2",
                rusqlite::params![room.id().to_hex(), "00", "01"],
                |r| r.get::<_, String>(3),
            )
            .unwrap();
        assert!(
            mid_plan.contains("idx_messages_room_mid"),
            "expected idx_messages_room_mid range scan, got plan: {mid_plan}"
        );

        let mut stmt = raw
            .prepare(
                "EXPLAIN QUERY PLAN SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                 FROM messages WHERE room_id = ?1 AND timestamp_us >= ?2 AND timestamp_us <= ?3
                 ORDER BY timestamp_us ASC, received_at_us ASC, rowid ASC",
            )
            .unwrap();
        let ts_plans: Vec<String> = stmt
            .query_map(rusqlite::params![room.id().to_hex(), 0i64, 100i64], |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let joined = ts_plans.join(" | ");
        assert!(
            joined.contains("idx_messages_room_ts") && !joined.contains("TEMP B-TREE"),
            "expected idx_messages_room_ts ordered scan without temp B-tree, got: {joined}"
        );
    }

    // 4. Piped `plica open` MUST exit non-zero when sending fails (unreachable Relay)
    let plica_bin = env!("CARGO_BIN_EXE_plica");
    let mut bad_pipe = Command::new(plica_bin);
    bad_pipe
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args([
            "open",
            "--room",
            &room.id().to_hex(),
            "--identity",
            &alice.id().to_hex(),
            "--relay",
            "127.0.0.1:1",
            "--memory",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = bad_pipe.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(b"this piped message must fail\n")
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !out.status.success(),
        "piped `plica open` MUST return non-zero exit status on send failure"
    );

    // 5. Relay client strict ERROR matrix:
    //    (a) PARAMS receiving ERR_LIMIT(consumed=0) MUST fail & poison connection
    //    (b) APPEND after READY receiving ERR_INVALID(consumed=1) MUST return UploadUncertain & poison
    let (ep_a, pin_a) = spawn_mock_tls_server(|mut tls| async move {
        let _req = read_client_request(&mut tls).await.unwrap();
        write_server_response(
            &mut tls,
            &ServerResponse::Error {
                code: ERR_LIMIT,
                consumed: false,
            },
        )
        .await
        .unwrap();
    })
    .await;
    let mut c_a = RelayConnection::connect(&ep_a, Some(pin_a), 100_000)
        .await
        .unwrap();
    let err_a = c_a.fetch_params().await.unwrap_err();
    assert!(
        matches!(err_a, RelayClientError::Wire(_)),
        "PARAMS ERR_LIMIT must be rejected as Wire protocol error, got: {err_a:?}"
    );
    assert!(c_a.is_invalidated());

    let (ep_b, pin_b) = spawn_mock_tls_server(|mut tls| async move {
        let _req1 = read_client_request(&mut tls).await.unwrap();
        write_server_response(
            &mut tls,
            &ServerResponse::Prices {
                prices: Prices {
                    operation_cost: 1,
                    ingress_cost: 0,
                    egress_cost: 0,
                    storage_cost: 0,
                    wait_cost: 0,
                },
                limits: ServerLimits {
                    max_record_len: 1024 * 1024,
                    max_read_budget: 4 * 1024 * 1024,
                    max_wait_duration: 3600,
                    max_ttl: 86_400,
                },
            },
        )
        .await
        .unwrap();
        let _req2 = read_client_request(&mut tls).await.unwrap();
        write_server_response(&mut tls, &ServerResponse::Ready)
            .await
            .unwrap();
        let mut body = [0u8; 4];
        tls.read_exact(&mut body).await.unwrap();
        write_server_response(
            &mut tls,
            &ServerResponse::Error {
                code: ERR_INVALID,
                consumed: true,
            },
        )
        .await
        .unwrap();
    })
    .await;
    let mut c_b = RelayConnection::connect(&ep_b, Some(pin_b), 100_000)
        .await
        .unwrap();
    let err_b = c_b.append([0x42u8; 32], b"test", 60).await.unwrap_err();
    assert!(
        matches!(err_b, RelayClientError::UploadUncertain(_)),
        "post-READY ERR_INVALID must be reported as UploadUncertain, got: {err_b:?}"
    );
    assert!(c_b.is_invalidated());

    // 6. `ProbeIdle` periodically recovers back to `WaitIdle` after 6 consecutive idle probes
    let (relay, ep, rpin) = spawn_file_relay(
        &base.join("probe-recover.db"),
        16 * 1024 * 1024,
        RelayConfig::default(),
    )
    .await;
    let mut rc = RelayConnection::connect(&ep, Some(rpin), 1_000_000)
        .await
        .unwrap();
    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::new(1024),
        db: None,
    }));
    let aliases = AliasBook::default();
    let cfg = PlicaConfig {
        default_wait_secs: 5,
        ..Default::default()
    };
    let mut phase = RecvPhase::ProbeIdle { idle_probes: 0 };
    let mut out_buf = Vec::new();
    for _ in 0..5 {
        run_receive_step(
            &mut rc,
            &room,
            &ep,
            &shared,
            &aliases,
            false,
            &cfg,
            &mut phase,
            &mut out_buf,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(phase, RecvPhase::ProbeIdle { .. }));
    }
    run_receive_step(
        &mut rc,
        &room,
        &ep,
        &shared,
        &aliases,
        false,
        &cfg,
        &mut phase,
        &mut out_buf,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        phase,
        RecvPhase::WaitIdle,
        "ProbeIdle must periodically recover back to WaitIdle after 6 idle BOUNDARY probes"
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn round9_audit_regressions_piped_input_exit_codes_permanent_wire_error_and_sqlite_cancel() {
    use plica_relay::storage::QueryCancelHandle;
    use plica_relay_client::wire::{DIR_FORWARD, ERR_BUSY, ERR_INVALID, WireError};
    use std::process::Stdio;
    use tokio::process::Command;

    let base = std::env::temp_dir().join(format!("plica-r9-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();
    let (relay, ep, pin) = spawn_file_relay(
        &base.join("relay.db"),
        16 * 1024 * 1024,
        RelayConfig::default(),
    )
    .await;

    let home = base.join("home");
    let state = LocalState::open(&home).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    // Send-only room (public key only) matching the Round 9 audit repro!
    state.save_room_public(&room.to_public()).unwrap();
    drop(state);

    let plica_bin = env!("CARGO_BIN_EXE_plica");
    let relay_spec = format!("{ep}#{}", hex::encode(pin));

    // 1. All three piped input failures on send-only room MUST exit non-zero:
    //    (a) invalid UTF-8, (b) oversized line (>16 KiB), (c) unclosed `/begin` reaching EOF!
    let huge_line = format!("{}\n", "A".repeat(20_000)).into_bytes();
    let cases: [(&str, Vec<u8>); 3] = [
        ("invalid-utf8", vec![0xFF, 0xFE, b'\n']),
        ("oversized-line", huge_line),
        ("unclosed-begin", b"/begin\nhello without end\n".to_vec()),
    ];
    for (label, input_bytes) in cases {
        let mut cmd = Command::new(plica_bin);
        cmd.env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .args([
                "open",
                "--room",
                &room.id().to_hex(),
                "--identity",
                &alice.id().to_hex(),
                "--relay",
                &relay_spec,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(&input_bytes).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            !out.status.success(),
            "piped `plica open` case '{label}' MUST exit non-zero; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Consistent permanent vs transient error classification in shared Relay SDK
    assert!(RelayConnection::is_permanent_error(
        &RelayClientError::UnexpectedResponse
    ));
    assert!(RelayConnection::is_permanent_error(
        &RelayClientError::AlpnMismatch
    ));
    assert!(RelayConnection::is_permanent_error(
        &RelayClientError::InvalidServerName("bad".into())
    ));
    assert!(RelayConnection::is_permanent_error(
        &RelayClientError::Wire(WireError::InvalidEncoding("corrupt"))
    ));
    assert!(RelayConnection::is_permanent_error(
        &RelayClientError::RelayError {
            code: ERR_INVALID,
            consumed: false,
        }
    ));
    assert!(!RelayConnection::is_permanent_error(
        &RelayClientError::Wire(WireError::Eof)
    ));
    assert!(!RelayConnection::is_permanent_error(
        &RelayClientError::Timeout("tcp connect")
    ));
    assert!(!RelayConnection::is_permanent_error(
        &RelayClientError::RelayError {
            code: ERR_BUSY,
            consumed: false,
        }
    ));

    // 3. Pre-cancelled `QueryCancelHandle` aborts SQLite read & wait_initial with `StorageError::Cancelled`
    let sql_store = RelayStorage::open_in_memory(4 * 1024 * 1024).unwrap();
    let cancel = QueryCancelHandle::new();
    cancel.cancel();
    assert!(matches!(
        sql_store.read_cancellable(&[0x11u8; 32], 0, DIR_FORWARD, 1024, 10, Some(&cancel)),
        Err(StorageError::Cancelled)
    ));
    assert!(matches!(
        sql_store.check_wait_initial_cancellable(&[0x11u8; 32], 0, 10, Some(&cancel)),
        Err(StorageError::Cancelled)
    ));

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 10 regression tests:
/// 1. Empty (0-byte) APPEND receiving illegal `ERROR(ERR_INVALID, consumed=1)` MUST preserve
///    `UploadUncertain` (never clear `post_ready` and return a definitive failure).
/// 2. Unified pre-dispatch request rate limit rejects request bursts even when W=1.
/// 3. Shared `~/.plica/config.toml` parser & `PlicaConfig::load` both eagerly reject conflicting
///    case-variant pins.
/// 4. Piped `plica open` exits non-zero on invalid local commands (`/ttl invalid`, `/unknowncmd`),
///    and immediately exits non-zero when initial `PARAMS` returns a permanent protocol rejection.
#[tokio::test]
async fn round10_audit_regressions_empty_append_rate_limit_config_and_piped_errors() {
    use plica_relay::wire::{ERR_BUSY, ERR_INVALID, read_client_request};
    use plica_relay_client::SharedRelayDefaults;
    use std::process::Stdio;
    use tokio::process::Command;

    // 1. Empty (0-byte) APPEND receiving illegal ERROR(ERR_INVALID, consumed=1) -> UploadUncertain
    let (mock_ep, mock_pin) = spawn_mock_tls_server(|mut tls| async move {
        // First request: PARAMS
        let _ = read_client_request(&mut tls).await.unwrap();
        write_server_response(
            &mut tls,
            &ServerResponse::Prices {
                prices: Prices {
                    operation_cost: 1 << 32,
                    ingress_cost: 0,
                    egress_cost: 0,
                    storage_cost: 0,
                    wait_cost: 0,
                },
                limits: ServerLimits {
                    max_record_len: 1024 * 1024,
                    max_read_budget: 4 * 1024 * 1024,
                    max_wait_duration: 1800,
                    max_ttl: 30 * 86400,
                },
            },
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();

        // Second request: 0-byte APPEND -> reply with illegal consumed=1 ERR_INVALID
        let _ = read_client_request(&mut tls).await.unwrap();
        write_server_response(
            &mut tls,
            &ServerResponse::Error {
                code: ERR_INVALID,
                consumed: true,
            },
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
    })
    .await;

    let mut conn = RelayConnection::connect(&mock_ep, Some(mock_pin), 1_000_000)
        .await
        .unwrap();
    let post_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let append_err = conn
        .append_tracked([0x22u8; 32], b"", 60, None, Some(Arc::clone(&post_ready)))
        .await
        .unwrap_err();
    assert!(
        matches!(append_err, RelayClientError::UploadUncertain(_)),
        "0-byte APPEND receiving illegal ERROR(consumed=1) must return UploadUncertain; got {append_err:?}"
    );
    assert!(
        post_ready.load(std::sync::atomic::Ordering::Acquire),
        "post_ready flag must remain true for uncertain 0-byte APPEND"
    );
    assert!(conn.is_invalidated());

    // 2. Unified pre-dispatch request rate limiter covers W=1 / all operations before dispatch
    let base = std::env::temp_dir().join(format!("plica-r10-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();

    let rl_cfg = RelayConfig {
        max_requests_per_sec_per_conn: 2,
        max_requests_per_sec_global: 100,
        max_params_per_sec_per_conn: 100,
        max_params_per_sec_global: 100,
        ..Default::default()
    };
    let (rl_relay, rl_ep, rl_pin) =
        spawn_file_relay(&base.join("rl.db"), 8 * 1024 * 1024, rl_cfg).await;
    let mut rl_conn = RelayConnection::connect(&rl_ep, Some(rl_pin), 1_000_000)
        .await
        .unwrap();
    // With per-connection per-op isolation (`max_requests_per_sec_per_conn = 2`), PARAMS gets
    // 1 slot (preserving the 2nd slot for READ/WAIT/APPEND), so 1st PARAMS succeeds, 2nd PARAMS
    // hits per-op cap -> ERR_BUSY, while a READ on the SAME connection still succeeds!
    let _ = rl_conn.fetch_params().await.unwrap();
    let second_params = rl_conn.fetch_params().await.unwrap_err();
    assert!(
        matches!(
            second_params,
            RelayClientError::RelayError {
                code: ERR_BUSY,
                consumed: false
            }
        ),
        "2nd PARAMS in 1s must hit per-connection PARAMS bucket (ERR_BUSY); got {second_params:?}"
    );
    // READ still has its isolated per-connection slot even after PARAMS bucket saturated!
    let _ = rl_conn
        .read([0x11u8; 32], 0, plica_relay::wire::DIR_FORWARD, 64)
        .await
        .unwrap();
    // 3rd total request (exceeding aggregate `max_requests_per_sec_per_conn = 2`) hits ERR_BUSY!
    let third = rl_conn
        .read([0x11u8; 32], 0, plica_relay::wire::DIR_FORWARD, 64)
        .await
        .unwrap_err();
    assert!(
        matches!(
            third,
            RelayClientError::RelayError {
                code: ERR_BUSY,
                consumed: false
            }
        ),
        "3rd request in 1s must hit aggregate pre-dispatch rate limit (ERR_BUSY); got {third:?}"
    );
    rl_relay.shutdown_and_wait().await;

    // 3. Shared config.toml validation parity: conflicting case-variant pins rejected eagerly by BOTH
    let cfg_dir = base.join("cfg_conflict");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let pin_a = "a".repeat(64);
    let pin_b = "b".repeat(64);
    let cfg_path = cfg_dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[relays.\"Relay.Example:7443\"]\npin = \"{pin_a}\"\n\n[relays.\"relay.example:7443\"]\npin = \"{pin_b}\"\n"
        ),
    )
    .unwrap();
    assert!(
        SharedRelayDefaults::load_from_path(&cfg_path).is_err(),
        "SharedRelayDefaults must reject conflicting normalized relay pins"
    );
    let plica_cfg_err = PlicaConfig::load(&cfg_path)
        .expect_err("PlicaConfig::load must eagerly reject conflicting normalized relay pins");
    assert!(
        plica_cfg_err.to_string().contains("conflicting relay pin"),
        "expected pin conflict error from PlicaConfig::load, got: {plica_cfg_err}"
    );

    // 4a. Piped `plica open` exits non-zero on invalid local commands (`/ttl invalid`, `/unknowncmd`)
    let home = base.join("home");
    let state = LocalState::open(&home).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();
    drop(state);

    let (relay, ep, pin) = spawn_file_relay(
        &base.join("relay.db"),
        8 * 1024 * 1024,
        RelayConfig::default(),
    )
    .await;
    let relay_spec = format!("{ep}#{}", hex::encode(pin));
    let plica_bin = env!("CARGO_BIN_EXE_plica");

    for (label, input_bytes) in [
        ("invalid /ttl", b"/ttl not-a-duration\n/quit\n".as_slice()),
        ("unknown /cmd", b"/definitelyunknown\n/quit\n".as_slice()),
        (
            "invalid /identity",
            b"/identity no-such-user\n/quit\n".as_slice(),
        ),
    ] {
        let mut child = Command::new(plica_bin)
            .env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .args([
                "open",
                "--room",
                &room.id().to_hex(),
                "--identity",
                &alice.id().to_hex(),
                "--relay",
                &relay_spec,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input_bytes).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            !out.status.success(),
            "piped `plica open` case '{label}' MUST exit non-zero; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4b. Initial PARAMS permanent protocol rejection terminates receive loop + session cleanly
    let (bad_params_ep, bad_params_pin) = spawn_mock_tls_server(|mut tls| async move {
        let _ = read_client_request(&mut tls).await.unwrap();
        write_server_response(
            &mut tls,
            &ServerResponse::Error {
                code: ERR_INVALID,
                consumed: false,
            },
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();
    })
    .await;
    let bad_relay_spec = format!("{bad_params_ep}#{}", hex::encode(bad_params_pin));
    let mut bad_child = Command::new(plica_bin)
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args([
            "open",
            "--room",
            &room.id().to_hex(),
            "--relay",
            &bad_relay_spec,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Hold stdin open so the ONLY way `plica open` exits promptly is initial PARAMS permanent error!
    let _held_stdin = bad_child.stdin.take().unwrap();
    let bad_out = tokio::time::timeout(Duration::from_secs(10), bad_child.wait_with_output())
        .await
        .expect("plica open must exit immediately on permanent initial PARAMS rejection")
        .unwrap();
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        !bad_out.status.success(),
        "plica open must exit non-zero on permanent initial PARAMS error; stderr={bad_stderr}"
    );
    assert!(
        bad_stderr.contains("initial PARAMS"),
        "stderr must preserve initial PARAMS diagnostic instead of ConnectionInvalidated; got:\n{bad_stderr}"
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 11 regression tests:
/// 1. Piped STDIN final line without LF preserves trailing `\r` verbatim, while `\r\n` strips `\r`.
/// 2. `plica open` receive loop exits IMMEDIATELY and non-zero on `PinMismatch` instead of looping.
/// 3. SQLite `RelayStorage::open` enforces single-instance OS lock (rejecting a second opener).
/// 4. Dropping an in-flight `RelayConnection::wait` future immediately drops/closes the TCP socket
///    and frees the server's active `WAIT` slot while `conn` is still alive.
/// 5. `PlicaConfig::load` propagates non-`NotFound` I/O errors instead of silently defaulting.
#[tokio::test]
async fn round11_audit_regressions_piped_cr_pin_mismatch_exit_single_instance_lock_and_cancel_drop()
{
    use std::process::Stdio;
    use tokio::process::Command;

    let base = std::env::temp_dir().join(format!("plica-r11-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();

    // 1. SQLite single-instance exclusive lock rejects concurrent second `RelayStorage::open`
    let locked_db = base.join("single.db");
    let first_store = RelayStorage::open(&locked_db, 8 * 1024 * 1024).unwrap();
    let second_err = RelayStorage::open(&locked_db, 8 * 1024 * 1024)
        .err()
        .expect("second concurrent RelayStorage::open on same DB MUST fail with InstanceLocked");
    assert!(
        matches!(second_err, StorageError::InstanceLocked(_)),
        "expected StorageError::InstanceLocked, got: {second_err:?}"
    );
    drop(first_store);
    // After dropping the first instance, re-opening succeeds cleanly
    let reopened = RelayStorage::open(&locked_db, 8 * 1024 * 1024).unwrap();
    drop(reopened);

    // 2. `PlicaConfig::load` returns explicit I/O error on directory (non-NotFound), never default
    let dir_cfg_err = PlicaConfig::load(&base)
        .expect_err("PlicaConfig::load on a directory must return I/O error, not default config");
    assert!(
        matches!(dir_cfg_err, plica_client::config::ConfigError::Io(_)),
        "expected ConfigError::Io, got: {dir_cfg_err:?}"
    );

    // 3. Dropping an in-flight `RelayConnection::wait` future immediately closes the underlying
    //    socket so the server releases the active WAIT slot even while `conn` stays in scope!
    let (relay, ep, pin) = spawn_file_relay(
        &base.join("relay.db"),
        8 * 1024 * 1024,
        RelayConfig::default(),
    )
    .await;
    {
        let mut wait_conn = RelayConnection::connect(&ep, Some(pin), 1_000_000)
            .await
            .unwrap();
        let cancelled = tokio::time::timeout(
            Duration::from_millis(200),
            wait_conn.wait([0x55u8; 32], 0, 30, None),
        )
        .await;
        assert!(
            cancelled.is_err(),
            "WAIT should have been cancelled by timeout"
        );
        assert!(wait_conn.is_invalidated());
        // Wait briefly while STILL holding `wait_conn` in scope; server active_waiters MUST drop to 0!
        let mut drained = false;
        for _ in 0..40 {
            if relay.state.active_waiters() == 0 {
                drained = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            drained,
            "dropping in-flight WAIT future must close socket immediately even while handle stays alive (active_waiters={})",
            relay.state.active_waiters()
        );
        drop(wait_conn);
    }

    // 4. Piped STDIN: EOF-terminated final line ending in `\r` preserves `\r` verbatim,
    //    whereas `\r\n` strips `\r` as CRLF terminator.
    let home = base.join("home");
    let state = LocalState::open(&home).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();
    drop(state);

    let relay_spec = format!("{ep}#{}", hex::encode(pin));
    let plica_bin = env!("CARGO_BIN_EXE_plica");
    let mut cr_child = Command::new(plica_bin)
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args([
            "open",
            "--room",
            &room.id().to_hex(),
            "--identity",
            &alice.id().to_hex(),
            "--relay",
            &relay_spec,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = cr_child.stdin.take().unwrap();
        stdin
            .write_all(b"line with crlf\r\ninput with final CR\r")
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let cr_out = tokio::time::timeout(Duration::from_secs(15), cr_child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        cr_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&cr_out.stderr)
    );
    let log_out = Command::new(plica_bin)
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args(["log", &room.id().to_hex(), "--by-received"])
        .output()
        .await
        .unwrap();
    assert!(log_out.status.success());
    let log_str = String::from_utf8(log_out.stdout).unwrap();
    let texts: Vec<&str> = log_str
        .lines()
        .filter_map(|l| l.split('\t').nth(4))
        .collect();
    assert_eq!(
        texts,
        vec!["line with crlf", r"input with final CR\r"],
        "CRLF must strip CR while EOF-terminated trailing CR must be preserved verbatim"
    );

    // 5. `plica open` receive loop exits IMMEDIATELY & non-zero on `PinMismatch` (no infinite retry)
    let wrong_pin = "0".repeat(64);
    let wrong_relay_spec = format!("{ep}#{wrong_pin}");
    let mut pin_child = Command::new(plica_bin)
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args([
            "open",
            "--room",
            &room.id().to_hex(),
            "--relay",
            &wrong_relay_spec,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Hold stdin open so the ONLY way `plica open` exits promptly is permanent PinMismatch!
    let _held_stdin = pin_child.stdin.take().unwrap();
    let pin_out = tokio::time::timeout(Duration::from_secs(10), pin_child.wait_with_output())
        .await
        .expect("plica open must exit immediately on permanent PinMismatch")
        .unwrap();
    let pin_stderr = String::from_utf8_lossy(&pin_out.stderr);
    assert!(
        !pin_out.status.success(),
        "plica open must exit non-zero on PinMismatch; stderr={pin_stderr}"
    );
    assert!(
        pin_stderr.contains("pin mismatch"),
        "stderr must clearly report pin mismatch; got:\n{pin_stderr}"
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 12 regression tests:
/// 1. Plica enforces `allowed_relays` from `config.toml` in BOTH `plica send` and `plica open`.
/// 2. SQLite single-instance lock resolves symlinks so opening via symlink is rejected with `InstanceLocked`.
/// 3. Write-lock wait metric decays to 0 on next 1s sample (`consume_recent_lock_wait_us`).
/// 4. Unpinned self-signed TLS cert surfaces as permanent `RelayClientError::Tls(InvalidCertificate)`.
/// 5. Setting `cancel` flag immediately interrupts an in-flight `RelayConnection::wait` and frees server slot.
/// 6. Synchronous `/identity` switching eliminates race with immediately following `/stdout!` in piped mode.
/// 7. Resident `HashWx` parallel worker pool handles consecutive multi-threaded solves cleanly.
#[tokio::test]
async fn round12_audit_regressions_allowlist_symlink_lock_decay_tls_cancel_identity_and_pow_pool() {
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::process::Command;

    let base = std::env::temp_dir().join(format!("plica-r12-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();

    // 1. SQLite symlink single-instance lock + lock-wait decay
    let real_db = base.join("real.db");
    let store = RelayStorage::open(&real_db, 8 * 1024 * 1024).unwrap();
    #[cfg(unix)]
    {
        let link_db = base.join("alias-link.db");
        std::os::unix::fs::symlink(&real_db, &link_db).unwrap();
        let sym_err = RelayStorage::open(&link_db, 8 * 1024 * 1024).err().expect(
            "opening SQLite DB via symlink while original is open MUST fail with InstanceLocked",
        );
        assert!(
            matches!(sym_err, StorageError::InstanceLocked(_)),
            "expected InstanceLocked via symlink, got: {sym_err:?}"
        );
    }
    let _ = store.append(&[0x11u8; 32], b"probe", 60).unwrap();
    let _first_sample = store.consume_recent_lock_wait_us();
    assert_eq!(
        store.consume_recent_lock_wait_us(),
        0,
        "consume_recent_lock_wait_us must decay to 0 once no new writes occurred"
    );
    drop(store);

    // 2. Spawn local self-signed Relay for TLS, cancel, allowlist, and `/identity` ordering checks
    let (relay, ep, pin) = spawn_file_relay(
        &base.join("relay.db"),
        8 * 1024 * 1024,
        RelayConfig::default(),
    )
    .await;

    // 2a. Unpinned self-signed cert -> `RelayClientError::Tls` AND `is_permanent_error == true`!
    let tls_err = RelayConnection::connect(&ep, None, 1_000_000)
        .await
        .err()
        .expect("self-signed cert without pin must fail WebPKI verification");
    assert!(
        matches!(tls_err, RelayClientError::Tls(_)),
        "WebPKI handshake failure must unwrap to RelayClientError::Tls, got: {tls_err:?}"
    );
    assert!(
        RelayConnection::is_permanent_error(&tls_err),
        "WebPKI InvalidCertificate must be classified as a permanent handshake error: {tls_err:?}"
    );

    // 2b. Setting `cancel` flag interrupts an active 30s `WAIT` promptly & frees server slot!
    {
        let mut wconn = RelayConnection::connect(&ep, Some(pin), 1_000_000)
            .await
            .unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let trigger = Arc::clone(&cancel);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            trigger.store(true, Ordering::Relaxed);
        });
        let wres = tokio::time::timeout(
            Duration::from_secs(5),
            wconn.wait([0x77u8; 32], 0, 30, Some(Arc::clone(&cancel))),
        )
        .await
        .expect("WAIT must abort promptly when cancel flag flips true");
        assert!(
            matches!(
                wres,
                Err(RelayClientError::Pow(plica_pow::PowError::Cancelled))
            ),
            "expected PowError::Cancelled on cancel flag, got: {wres:?}"
        );
        let mut drained = false;
        for _ in 0..40 {
            if relay.state.active_waiters() == 0 {
                drained = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(drained, "server WAIT slot must drain promptly after cancel");
    }

    // 3. Plica `allowed_relays` enforcement in `plica send` and `plica open`
    let home = base.join("home");
    let state = LocalState::open(&home).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();
    drop(state);

    std::fs::write(
        home.join("config.toml"),
        "allowed_relays = [\"other.example:7443\"]\n",
    )
    .unwrap();
    let relay_spec = format!("{ep}#{}", hex::encode(pin));
    let plica_bin = env!("CARGO_BIN_EXE_plica");

    let mut blocked_send = Command::new(plica_bin)
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args([
            "send",
            "--room",
            &room.id().to_hex(),
            "--identity",
            &alice.id().to_hex(),
            "--relay",
            &relay_spec,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = blocked_send.stdin.take().unwrap();
        stdin.write_all(b"should be blocked").await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let blocked_out = blocked_send.wait_with_output().await.unwrap();
    assert!(!blocked_out.status.success());
    assert!(
        String::from_utf8_lossy(&blocked_out.stderr).contains("allowed_relays"),
        "plica send must enforce allowed_relays; stderr={}",
        String::from_utf8_lossy(&blocked_out.stderr)
    );

    // Allow `ep` in config.toml and verify `/identity` -> `/stdout!` synchronous ordering!
    std::fs::write(
        home.join("config.toml"),
        format!("allowed_relays = [\"{ep}\"]\n"),
    )
    .unwrap();
    let mut id_child = Command::new(plica_bin)
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args([
            "open",
            "--allow-stdout-cmd",
            "--room",
            &room.id().to_hex(),
            "--relay",
            &relay_spec,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = id_child.stdin.take().unwrap();
        // Start in observer mode (no --identity), switch to alice, IMMEDIATELY run /stdout!
        let script = format!(
            "/identity {}\n/stdout! echo identity-synced-ok\n/quit\n",
            alice.id().to_hex()
        );
        stdin.write_all(script.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let id_out = tokio::time::timeout(Duration::from_secs(15), id_child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        id_out.status.success(),
        "synchronous /identity + immediate /stdout! must succeed without race; stderr={}",
        String::from_utf8_lossy(&id_out.stderr)
    );
    let log_out = Command::new(plica_bin)
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .args(["log", &room.id().to_hex(), "--by-received", "-n", "1"])
        .output()
        .await
        .unwrap();
    assert!(
        String::from_utf8_lossy(&log_out.stdout).contains("identity-synced-ok"),
        "expected message sent after immediate /identity switch; log={}",
        String::from_utf8_lossy(&log_out.stdout)
    );

    // 4. Resident HashWX parallel worker pool handles consecutive multi-threaded jobs cleanly
    let mut verifier = plica_pow::HashWx::new_verifier().unwrap();
    for round in 0..3u8 {
        let challenge = [round + 1; 32];
        let workload = 256u128;
        let threshold = plica_pow::pow_threshold(workload).unwrap();
        let sol = plica_pow::solve_pow_parallel(&challenge, threshold, 0, Some(100_000), None, 4)
            .expect("resident parallel pool must solve cleanly");
        assert!(
            plica_pow::verify_pow(&mut verifier, &challenge, sol.nonce, workload).unwrap(),
            "parallel pool solution must verify"
        );
    }

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 13 regression tests:
/// 1. SQLite rejects databases with multiple Unix hard links (`nlink > 1`) before opening.
/// 2. Relay pre-verification PoW rate quotas isolate `APPEND`, `READ`, and `WAIT` per operation.
/// 3. Plica `default_wait_secs = 0` cleanly disables `WAIT` long-polling and transitions `CatchUp`
///    directly to `RecvPhase::ProbeIdle` at `BOUNDARY` (never clamping 0 -> 1s `WAIT`).
#[tokio::test]
async fn round13_audit_regressions_sqlite_hardlink_per_op_pow_quota_and_zero_wait_mode() {
    use plica_relay::wire::{OP_APPEND, OP_READ, OP_WAIT};
    use std::net::{IpAddr, Ipv4Addr};

    let base = std::env::temp_dir().join(format!("plica-r13-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();

    // 1. SQLite hard-link rejection (Unix)
    #[cfg(unix)]
    {
        let db_a = base.join("hardlink-a.db");
        let db_b = base.join("hardlink-b.db");
        let st = RelayStorage::open(&db_a, 8 * 1024 * 1024).unwrap();
        drop(st);
        std::fs::hard_link(&db_a, &db_b).unwrap();
        let hl_err = RelayStorage::open(&db_b, 8 * 1024 * 1024)
            .err()
            .expect("SQLite DB with multiple hard links (nlink > 1) MUST be rejected");
        assert!(
            matches!(hl_err, StorageError::InstanceLocked(_)),
            "expected InstanceLocked on hard-linked SQLite DB, got: {hl_err:?}"
        );
    }

    // 2. Per-operation pre-verification PoW rate quota isolation
    let quota_cfg = RelayConfig {
        max_pow_verify_per_ip_10s: 6, // split: APPEND=3, READ=1, WAIT=2
        max_pow_verify_per_sec_global: 12,
        ..Default::default()
    };
    let mem_store = Arc::new(RelayStorage::open_in_memory(8 * 1024 * 1024).unwrap());
    let state = RelayState::new(quota_cfg, mem_store);
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    // Exhaust APPEND's entire 10s IP quota
    assert!(state.try_admit_pow_verify(ip, OP_APPEND));
    assert!(state.try_admit_pow_verify(ip, OP_APPEND));
    assert!(state.try_admit_pow_verify(ip, OP_APPEND));
    assert!(
        !state.try_admit_pow_verify(ip, OP_APPEND),
        "4th APPEND in 10s should hit APPEND quota"
    );
    // READ and WAIT MUST still be admitted despite APPEND quota exhaustion!
    assert!(
        state.try_admit_pow_verify(ip, OP_READ),
        "READ pre-verify quota must remain isolated from APPEND exhaustion"
    );
    assert!(
        state.try_admit_pow_verify(ip, OP_WAIT),
        "WAIT pre-verify quota must remain isolated from APPEND exhaustion"
    );

    // 3. Plica `default_wait_secs = 0` disables WAIT and transitions CatchUp -> ProbeIdle directly
    let (relay, ep, pin) = spawn_file_relay(
        &base.join("relay.db"),
        8 * 1024 * 1024,
        RelayConfig::default(),
    )
    .await;
    let room = Room::generate().unwrap();
    let mut conn = RelayConnection::connect(&ep, Some(pin), 1_000_000)
        .await
        .unwrap();
    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 60,
        db: None,
        mem_dedup: BoundedDedup::new(100),
    }));
    let aliases = AliasBook::default();
    let cfg = PlicaConfig {
        default_wait_secs: 0,
        ..Default::default()
    };
    let mut phase = RecvPhase::initial_catchup();
    let mut out = Vec::new();
    let _ = run_receive_step(
        &mut conn, &room, &ep, &shared, &aliases, false, &cfg, &mut phase, &mut out, None,
    )
    .await
    .unwrap();
    assert_eq!(
        phase,
        RecvPhase::ProbeIdle { idle_probes: 0 },
        "default_wait_secs=0 must skip WaitIdle and enter ProbeIdle directly at BOUNDARY"
    );
    // Even if manually placed in WaitIdle, default_wait_secs=0 must immediately transition to ProbeIdle
    let mut forced_wait = RecvPhase::WaitIdle;
    let _ = run_receive_step(
        &mut conn,
        &room,
        &ep,
        &shared,
        &aliases,
        false,
        &cfg,
        &mut forced_wait,
        &mut out,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        forced_wait,
        RecvPhase::ProbeIdle { idle_probes: 0 },
        "WaitIdle with default_wait_secs=0 must immediately switch to ProbeIdle without issuing WAIT"
    );

    relay.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 14 regression tests:
/// 1. Relay per-op pre-dispatch request quota (`allow_global_request`) AND per-(IP, op) failed-PoW
///    ban (`record_failed_pow`) keep `READ` and `WAIT` isolated from `APPEND` floods/failures.
/// 2. `WireRecord::discarded` preserves `payload_discarded = true` and true wire `payload_len`,
///    distinguishing discarded oversized records from valid 0-byte records.
/// 3. `LocalState::resolve_known_id` filters aliases by entity type when a Room and an Identity
///    share the exact same alias (`--room <name>` resolves cleanly without false ambiguity!).
/// 4. `plica` CLI shorthand `plica --room <id>` works without typing `open`, and `BlockedOnPrice`
///    probe persists confirmed `next_cursor` even when the next blocking record has the same size.
#[tokio::test]
async fn round14_audit_regressions_op_isolation_discarded_flag_alias_filter_and_cursor_progress() {
    use plica_relay::wire::{OP_APPEND, OP_READ, OP_WAIT, WireRecord};
    use std::net::{IpAddr, Ipv4Addr};

    let base = std::env::temp_dir().join(format!("plica-r14-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();

    // 1. Relay per-op pre-dispatch global request quota + per-(IP, op) failed-PoW isolation
    let cfg = RelayConfig {
        max_requests_per_sec_global: 20, // APPEND gets 7, READ gets 6, WAIT gets 4, PARAMS gets 3
        max_failed_pow_per_ip_10s: 2,
        ..Default::default()
    };
    let store = Arc::new(RelayStorage::open_in_memory(8 * 1024 * 1024).unwrap());
    let state = RelayState::new(cfg, store);
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

    // Exhaust APPEND pre-dispatch global quota completely
    let mut append_admitted = 0;
    for _ in 0..20 {
        if state.allow_global_request(OP_APPEND) {
            append_admitted += 1;
        }
    }
    assert!(append_admitted > 0 && append_admitted < 20);
    assert!(
        !state.allow_global_request(OP_APPEND),
        "APPEND pre-dispatch quota should be exhausted"
    );
    // READ and WAIT MUST still have reserved pre-dispatch capacity!
    assert!(
        state.allow_global_request(OP_READ),
        "READ pre-dispatch quota must stay isolated from APPEND burst"
    );
    assert!(
        state.allow_global_request(OP_WAIT),
        "WAIT pre-dispatch quota must stay isolated from APPEND burst"
    );

    // Exhaust failed-PoW ban on APPEND for this NAT IP -> READ & WAIT from same IP still admitted!
    assert!(!state.record_failed_pow(ip, OP_APPEND));
    assert!(state.record_failed_pow(ip, OP_APPEND));
    assert!(
        !state.try_admit_pow_verify(ip, OP_APPEND),
        "APPEND from IP exceeding failed-PoW cap must be rejected"
    );
    assert!(
        state.try_admit_pow_verify(ip, OP_READ),
        "READ from same NAT IP must NOT be banned by failed APPEND proofs"
    );
    assert!(
        state.try_admit_pow_verify(ip, OP_WAIT),
        "WAIT from same NAT IP must NOT be banned by failed APPEND proofs"
    );

    // 2. WireRecord::discarded explicitly differs from valid 0-byte WireRecord::new
    let empty_rec = WireRecord::new(1, 9_999_999_999, Vec::new());
    let discarded_rec = WireRecord::discarded(2, 9_999_999_999, 2_000_000);
    assert!(!empty_rec.payload_discarded);
    assert_eq!(empty_rec.wire_payload_len(), 0);
    assert_eq!(empty_rec.encoded_len(), 20);
    assert!(discarded_rec.payload_discarded);
    assert!(discarded_rec.payload.is_empty());
    assert_eq!(discarded_rec.wire_payload_len(), 2_000_000);
    assert_eq!(discarded_rec.encoded_len(), 2_000_020);

    // 3. Same alias on BOTH a Room and an Identity -> type-filtered `resolve_known_id` resolves uniquely!
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let db = LocalState::open(&home).unwrap();
    let ks = plica_client::keystore::FileKeyStore::new(&home).unwrap();
    let room = Room::generate().unwrap();
    let ident = Identity::generate().unwrap();
    db.save_room_private(&room, &ks).unwrap();
    db.save_identity_private(&ident, &ks).unwrap();
    db.set_contact(&room.id().to_hex(), "shared", None, None)
        .unwrap();
    db.set_contact(&ident.id().to_hex(), "shared", None, None)
        .unwrap();
    let book = db.load_contacts().unwrap();

    let resolved_room = db.resolve_known_id("shared", &book, true, false).unwrap();
    assert_eq!(resolved_room, room.id().to_hex());
    let resolved_ident = db.resolve_known_id("shared", &book, false, true).unwrap();
    assert_eq!(resolved_ident, ident.id().to_hex());
    assert!(
        db.resolve_known_id("shared", &book, true, true).is_err(),
        "unfiltered lookup across both rooms and identities must still report ambiguity"
    );

    // 4. CLI shorthand `plica --room <id> --help` works without explicit `open` subcommand
    let plica_bin = env!("CARGO_BIN_EXE_plica");
    let out = tokio::process::Command::new(plica_bin)
        .args(["--room", &room.id().to_hex(), "--help"])
        .env("PLICA_HOME", &home)
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "shorthand `plica --room <id> --help` should rewrite to `open`: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. BlockedOnPrice probe persists `probe.next_cursor` even when next record has SAME required_bytes
    let mut high_cfg = RelayConfig::default();
    high_cfg.load_control.base_prices = plica_relay::load_control::BasePrices {
        operation_cost: 10.0,
        ingress_cost: 0.0,
        egress_cost: 500.0,
        storage_cost: 0.0,
        wait_cost: 100.0,
    };
    let storage = Arc::new(RelayStorage::open(&base.join("r14.db"), 8 * 1024 * 1024).unwrap());
    let rec_payload = vec![0x77u8; 500]; // 520B wire record -> egress PoW = 520 * 500 = 260_000 > client cap 50_000
    let (seq1, exp1) = storage.append(&room.id().0, &rec_payload, 5).unwrap();
    let (_seq2, _) = storage.append(&room.id().0, &rec_payload, 3600).unwrap();

    let (certs, key, pin, _, _) =
        plica_relay::transport::generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = plica_relay::transport::build_server_config(certs, key).unwrap();
    let relay_state = RelayState::new(high_cfg, Arc::clone(&storage));
    let running =
        plica_relay::server::start_relay("127.0.0.1:0".parse().unwrap(), tls_cfg, relay_state)
            .await
            .unwrap();
    let ep = running.local_addr.to_string();

    let mut conn = RelayConnection::connect(&ep, Some(pin), 50_000)
        .await
        .unwrap();
    // Advance HWM past `exp1` before the first background GC tick (at t + 1s) so `seq1` is
    // durably expired yet still present in `records` for READ(budget=1) to skip!
    storage.advance_hwm_to_wall_at(exp1 + 2).unwrap();
    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 60,
        db: None,
        mem_dedup: BoundedDedup::new(100),
    }));
    let pcfg = PlicaConfig::default();
    let mut phase = RecvPhase::BlockedOnPrice {
        required_bytes: 520,
        probe_ticks: 5, // triggers READ(budget=1) probe immediately!
    };
    let mut buf = Vec::new();
    let _ = run_receive_step(
        &mut conn, &room, &ep, &shared, &book, false, &pcfg, &mut phase, &mut buf, None,
    )
    .await
    .unwrap();
    assert_eq!(
        shared.lock().unwrap().cursor,
        seq1,
        "BlockedOnPrice probe MUST persist next_cursor past expired seq1 even when seq2 has identical required_bytes!"
    );

    running.shutdown_and_wait().await;
    let _ = std::fs::remove_dir_all(&base);
}

/// Round 15 regression tests:
/// 1. `RelayConfig::validate_with_storage` rejects `max_scan_rows == 0` AND rejects in-memory
///    SQLite unless `allow_non_durable_memory_storage = true` is explicitly set.
/// 2. Default Relay per-IP `READ` PoW quota (>= 100 per 10s) fits a max legal 16 GiB Capsa drop
///    (5,462 pages) well inside `DEFAULT_DOWNLOAD_TIMEOUT` (7,200s).
/// 3. `tokio::sync::watch::Sender::send_replace` updates state even with 0 active subscribers.
#[tokio::test]
async fn round15_audit_regressions_relay_validation_per_ip_quota_and_watch_replace() {
    use plica_relay::wire::OP_READ;
    use std::net::{IpAddr, Ipv4Addr};

    let base = std::env::temp_dir().join(format!("plica-r15-{}", current_unix_us()));
    std::fs::create_dir_all(&base).unwrap();

    // 1a. Reject max_scan_rows == 0
    let file_store = Arc::new(RelayStorage::open(&base.join("val.db"), 8 * 1024 * 1024).unwrap());
    let zero_scan_cfg = RelayConfig {
        max_scan_rows: 0,
        ..Default::default()
    };
    assert!(
        zero_scan_cfg.validate_with_storage(&file_store).is_err(),
        "max_scan_rows == 0 must be rejected at startup"
    );

    // 1b. Reject in-memory SQLite by default unless explicitly opted in
    let mem_store = Arc::new(RelayStorage::open_in_memory(8 * 1024 * 1024).unwrap());
    assert!(
        RelayConfig::default()
            .validate_with_storage(&mem_store)
            .is_err(),
        "in-memory SQLite must be rejected unless allow_non_durable_memory_storage = true"
    );
    let opt_in = RelayConfig {
        allow_non_durable_memory_storage: true,
        ..Default::default()
    };
    assert!(opt_in.validate_with_storage(&mem_store).is_ok());

    // 2. Default Relay per-IP READ PoW quota admits >= 100 READs per 10s (covers 5,462 pages < 10 min)
    let state = RelayState::new(opt_in, mem_store);
    let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 15));
    let mut read_ok = 0u32;
    for _ in 0..120 {
        if state.try_admit_pow_verify(ip, OP_READ) {
            read_ok += 1;
        }
    }
    assert!(
        read_ok >= 100,
        "default per-IP READ PoW quota should admit >= 100/10s for 16 GiB Capsa drops, got {read_ok}"
    );

    // 3. Verify watch::send_replace updates state cleanly even with 0 subscribers
    let (tx, rx) = tokio::sync::watch::channel(false);
    drop(rx);
    tx.send_replace(true);
    let sub = tx.subscribe();
    assert!(
        *sub.borrow(),
        "send_replace must update watch value even when 0 receivers exist"
    );

    let _ = std::fs::remove_dir_all(&base);
}
