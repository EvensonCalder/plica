use plica_client::config::{AliasBook, PlicaConfig, current_unix_us, parse_time_filter_us};
use plica_client::keystore::{
    FileKeyStore, KeyStore, KeyStoreError, home_dir_namespace, identity_secret_account,
};
use plica_client::local_state::{LocalState, StateError};
use plica_client::relay_client::{RelayClientError, RelayConnection, build_client_tls_config};
use plica_client::stdio::{
    BoundedDedup, RecvPhase, SharedOpenState, emit_and_persist_batch, format_tsv_line,
    run_receive_step, run_send_from_bytes,
};
use plica_pow::{HashWx, Prices, compute_challenge, quantize_q32_ceil, solve_pow};
use plica_protocol::{
    ArmorError, Credential, Identity, MAX_ARMOR_INPUT_BYTES, MAX_RELAY_RECORD_BYTES, Room,
    create_and_seal_message, export_identity_public, export_room_private, is_valid_envelope_len,
    open_envelope, parse_armor, read_archive,
};
use plica_relay::server::{RelayConfig, RelayState, start_relay};
use plica_relay::storage::RelayStorage;
use plica_relay::transport::{
    build_server_config, export_connection_context, generate_self_signed_cert,
};
use plica_relay::wire::{
    AppendReq, ClientRequest, DIR_FORWARD, ERR_INVALID, ERR_LIMIT, OP_APPEND, READ_STATUS_BOUNDARY,
    READ_STATUS_MORE, READ_STATUS_NEED_BUDGET, ReadResultResp, ServerLimits, ServerResponse,
    WAIT_STATUS_TIMEOUT, WAIT_STATUS_WAKE, WireRecord, read_server_response, validate_read_result,
    validate_wait_result, write_client_request,
};
use rustls_pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

async fn spawn_test_relay_with_cfg(
    mut cfg: RelayConfig,
) -> (plica_relay::server::RunningRelay, String, [u8; 32]) {
    let (certs, key, pin, _, _) =
        generate_self_signed_cert(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let storage = Arc::new(RelayStorage::open_in_memory(32 * 1024 * 1024).unwrap());
    cfg.allow_non_durable_memory_storage = true;
    if cfg.max_wait_duration > 60 {
        cfg.max_wait_duration = 60;
    }
    let state = RelayState::new(cfg, storage);
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let running = start_relay(addr, tls_cfg, state).await.unwrap();
    let endpoint = running.local_addr.to_string();
    (running, endpoint, pin)
}

async fn spawn_test_relay() -> (plica_relay::server::RunningRelay, String, [u8; 32]) {
    spawn_test_relay_with_cfg(RelayConfig::default()).await
}

#[tokio::test]
async fn e2e_tls_pin_mismatch_rejected() {
    let (relay, endpoint, pin) = spawn_test_relay().await;
    let mut wrong_pin = pin;
    wrong_pin[0] ^= 0xFF;

    let err = RelayConnection::connect(&endpoint, Some(wrong_pin), 10_000_000).await;
    assert!(err.is_err(), "wrong TLS pin must be rejected");

    let mut ok = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .expect("correct TLS pin with X25519MLKEM768 + relay/1 ALPN must succeed");
    let (_, limits) = ok.fetch_params().await.unwrap();
    assert!(limits.max_read_budget >= MAX_RELAY_RECORD_BYTES as u32);
    assert!(limits.max_ttl > 0);
    relay.shutdown();
}

#[tokio::test]
async fn e2e_upload_reservation_released_on_disconnect_after_ready() {
    let (relay, endpoint, pin) = spawn_test_relay().await;
    assert_eq!(relay.state.reserved_upload_bytes(), 0);

    let tls_cfg = build_client_tls_config(Some(pin)).unwrap();
    let tcp = TcpStream::connect(&endpoint).await.unwrap();
    let mut tls = TlsConnector::from(tls_cfg)
        .connect(ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    let ctx = export_connection_context(tls.get_ref().1).unwrap();

    // Fetch prices
    write_client_request(&mut tls, &ClientRequest::Params)
        .await
        .unwrap();
    let prices = match read_server_response(&mut tls, 0).await.unwrap() {
        ServerResponse::Prices { prices, .. } => prices,
        other => panic!("expected Prices, got {other:?}"),
    };

    // Solve PoW for a 32 KiB APPEND and read READY, then DROP connection without sending body!
    let mut req = AppendReq {
        locator: [0x99u8; 32],
        length: 32 * 1024,
        ttl: 600,
        nonce: 0,
    };
    let challenge = compute_challenge(&ctx, 0, OP_APPEND, &req.parameters_bytes());
    let w = prices.workload_append(req.length, req.ttl).unwrap();
    let mut solver = HashWx::new_solver().unwrap();
    req.nonce = solve_pow(&mut solver, &challenge, w, 0, Some(5_000_000), None)
        .unwrap()
        .nonce;

    write_client_request(&mut tls, &ClientRequest::Append(req))
        .await
        .unwrap();
    let resp = read_server_response(&mut tls, 0).await.unwrap();
    assert_eq!(resp, ServerResponse::Ready);

    // Abruptly drop socket without sending payload
    drop(tls);

    // Wait briefly for server task to detect EOF and drop UploadReservationGuard
    for _ in 0..50 {
        if relay.state.reserved_upload_bytes() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        relay.state.reserved_upload_bytes(),
        0,
        "upload reservation must be released when client disconnects after READY"
    );
    relay.shutdown();
}

#[tokio::test]
async fn e2e_real_open_receive_loop_small_budget_interop_and_wait_degradation() {
    // Configure a strict compliant Relay with max_read_budget = exact MAX_RELAY_RECORD_BYTES (22796 < 32 KiB)
    // and max_waiters = 0 so WAIT immediately returns ERR_BUSY, exercising ProbeIdle!
    let cfg = RelayConfig {
        max_record_len: (MAX_RELAY_RECORD_BYTES - 20) as u32,
        max_read_budget: MAX_RELAY_RECORD_BYTES as u32,
        max_waiters: 0,
        ..Default::default()
    };

    let (relay, endpoint, pin) = spawn_test_relay_with_cfg(cfg).await;
    let tmp_dir = std::env::temp_dir().join(format!("plica-open-reg-{}", current_unix_us()));
    let state = LocalState::open(&tmp_dir).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let aliases = AliasBook::default();
    let client_cfg = PlicaConfig::default();

    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::default(),
        db: Some(state),
    }));

    let mut conn = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    let mut phase = RecvPhase::initial_catchup();
    let mut out = Vec::new();

    // Step 1: CatchUp discovers max_read_budget=22796 (clamping 32 KiB down automatically!), hits BOUNDARY -> WaitIdle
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
    assert_eq!(phase, RecvPhase::WaitIdle);

    // Step 2: WaitIdle gets ERR_BUSY (max_waiters=0) -> degrades cleanly to ProbeIdle!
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
    assert_eq!(phase, RecvPhase::ProbeIdle { idle_probes: 0 });

    // Step 3: ProbeIdle with no messages runs READ(budget=1) -> BOUNDARY -> STAYS in ProbeIdle (no 32 KiB read!)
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
    assert_eq!(phase, RecvPhase::ProbeIdle { idle_probes: 1 });
    assert!(out.is_empty());

    // Step 4: Alice sends a message to the Room
    let (sent, _, _) = run_send_from_bytes(
        &alice,
        &room.to_public(),
        &endpoint,
        Some(pin),
        600,
        10_000_000,
        "woken via budget=1 probe",
        None,
    )
    .await
    .unwrap();

    // Step 5: ProbeIdle runs READ(budget=1) -> NEED_BUDGET -> transitions to CatchUp { exact_budget: Some(req) }!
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
    assert!(matches!(
        phase,
        RecvPhase::CatchUp {
            blocked_record: Some(req),
            ..
        } if req > plica_protocol::MIN_ENVELOPE_LEN as u32
    ));

    // Step 6: CatchUp fetches the message using exact_budget (NOT jumping back to 32 KiB!), persists & emits TSV!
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
    assert!(outcome.emitted > 0);
    assert_eq!(phase, RecvPhase::WaitIdle);
    let line = String::from_utf8(out).unwrap();
    assert!(line.contains("woken via budget=1 probe"));
    assert!(line.contains(&hex::encode(sent.message_id)));

    let _ = std::fs::remove_dir_all(&tmp_dir);
    relay.shutdown();
}

#[test]
fn cursor_does_not_advance_when_db_commit_fails() {
    let tmp_dir = std::env::temp_dir().join(format!("plica-db-fail-{}", current_unix_us()));
    let state = LocalState::open(&tmp_dir).unwrap();
    let db_path = state.db_path().to_path_buf();

    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let (msg, _) = create_and_seal_message(&alice, &room.to_public(), 1000, "critical").unwrap();

    // Hold an exclusive SQLite write lock from another connection so commit_batch_and_cursor fails!
    let blocker = rusqlite::Connection::open(&db_path).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE;").unwrap();

    // Set busy_timeout=10ms on state DB by opening a read-only blocker? Better: open a fresh state?
    // Wait: state has busy_timeout=5000ms; let's force immediate failure by dropping a trigger or making table read-only via another connection:
    // Actually we can drop `cursors` table via `blocker` inside a committed DDL so `commit_batch_and_cursor` fails immediately!
    blocker
        .execute_batch("ROLLBACK; DROP TABLE cursors;")
        .unwrap();
    drop(blocker);

    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 10,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::default(),
        db: Some(state),
    }));
    let aliases = AliasBook::default();
    let mut out = Vec::new();

    let res = emit_and_persist_batch(
        &shared,
        &room.id(),
        "127.0.0.1:7443",
        42,
        &[(msg, 2000)],
        &aliases,
        false,
        &mut out,
    );
    assert!(res.is_err(), "commit must return error when DB fails");
    assert_eq!(
        shared.lock().unwrap().cursor,
        10,
        "in-memory cursor MUST NOT advance when DB commit fails"
    );
    assert!(out.is_empty(), "nothing emitted on failed commit");

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn read_result_semantic_validation_rejects_corrupt_responses() {
    // 1. MORE with no cursor progress must be rejected
    let bad_more = ReadResultResp {
        status: READ_STATUS_MORE,
        next_cursor: 5,
        required_bytes: 0,
        blocked_sequence: None,
        records: vec![],
    };
    assert!(validate_read_result(5, DIR_FORWARD, 1024, &bad_more).is_err());

    // 2. Forward record sequence <= cursor must be rejected
    let bad_seq = ReadResultResp {
        status: READ_STATUS_BOUNDARY,
        next_cursor: 5,
        required_bytes: 0,
        blocked_sequence: None,
        records: vec![WireRecord::new(5, 9999999999, b"x".to_vec())],
    };
    assert!(validate_read_result(5, DIR_FORWARD, 1024, &bad_seq).is_err());

    // 3. NEED_BUDGET with required_bytes <= budget must be rejected
    let bad_need = ReadResultResp {
        status: READ_STATUS_NEED_BUDGET,
        next_cursor: 5,
        required_bytes: 500,
        blocked_sequence: Some(6),
        records: vec![],
    };
    assert!(validate_read_result(5, DIR_FORWARD, 1024, &bad_need).is_err());

    // 4. NEED_BUDGET with blocked_sequence <= next_cursor must be rejected
    let bad_blocked = ReadResultResp {
        status: READ_STATUS_NEED_BUDGET,
        next_cursor: 10,
        required_bytes: 2048,
        blocked_sequence: Some(10),
        records: vec![],
    };
    assert!(validate_read_result(5, DIR_FORWARD, 1024, &bad_blocked).is_err());
}

#[cfg(unix)]
#[test]
fn strict_unix_permissions_for_state_and_secrets() {
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = std::env::temp_dir().join(format!("plica-perms-{}", current_unix_us()));
    let state = LocalState::open(&tmp_dir).unwrap();
    let ks = FileKeyStore::new(tmp_dir.join("keys")).unwrap();
    let id = Identity::generate().unwrap();
    state.save_identity_private(&id, &ks).unwrap();

    let dir_mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
    let db_mode = std::fs::metadata(state.db_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let keys_dir_mode = std::fs::metadata(tmp_dir.join("keys"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "home dir must be 0700");
    assert_eq!(db_mode, 0o600, "state.db must be 0600");
    assert_eq!(keys_dir_mode, 0o700, "keys dir must be 0700");

    let secret_path = tmp_dir.join("relay.key.pem");
    plica_relay::transport::write_secret_file_0600(&secret_path, b"secret-key").unwrap();
    let sec_mode = std::fs::metadata(&secret_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sec_mode, 0o600, "secret key file must be 0600");

    // Verify SQLite contacts roundtrip (id, name, relay, ttl)
    state
        .set_contact(
            &id.id().to_hex(),
            "Bob",
            Some("relay.bob.example:7443".into()),
            Some("7d".into()),
        )
        .unwrap();
    let loaded = state.load_contacts().unwrap();
    assert_eq!(loaded.resolve_id("Bob").unwrap(), id.id().to_hex());
    assert_eq!(
        loaded.relay_for(&id.id().to_hex()).as_deref(),
        Some("relay.bob.example:7443")
    );
    assert_eq!(
        loaded.ttl_secs_for(&id.id().to_hex()).unwrap(),
        Some(7 * 86_400)
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn e2e_wait_realtime_wakeup_and_timeout_and_bounds() {
    let (relay, endpoint, pin) = spawn_test_relay().await;
    let locator = [0x42u8; 32];

    let mut conn_wait = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();

    // Invalid duration=0 rejected before PoW (consumed=false)
    let err0 = conn_wait.wait(locator, 0, 0, None).await.unwrap_err();
    assert!(matches!(
        err0,
        RelayClientError::RelayError {
            code: ERR_INVALID,
            consumed: false
        }
    ));
    // Exceeding max_wait_duration=60 rejected before PoW (consumed=false)
    let err_lim = conn_wait.wait(locator, 0, 61, None).await.unwrap_err();
    assert!(matches!(
        err_lim,
        RelayClientError::RelayError {
            code: ERR_LIMIT,
            consumed: false
        }
    ));

    // 1-second WAIT with no writes returns TIMEOUT (None)
    let t0 = Instant::now();
    let res_timeout = conn_wait.wait(locator, 0, 1, None).await.unwrap();
    assert_eq!(res_timeout, None);
    assert!(t0.elapsed() >= Duration::from_millis(900));

    // Spawn concurrent APPEND 120ms later while WAIT(10s) is pending -> immediate WAKE!
    let ep_clone = endpoint.clone();
    let writer_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let mut conn_send = RelayConnection::connect(&ep_clone, Some(pin), 10_000_000)
            .await
            .unwrap();
        conn_send
            .append(locator, b"wake-payload", 600)
            .await
            .unwrap()
    });

    let t1 = Instant::now();
    let woken_seq = conn_wait.wait(locator, 0, 10, None).await.unwrap();
    let elapsed = t1.elapsed();
    let (appended_seq, _) = writer_task.await.unwrap();

    assert_eq!(woken_seq, Some(appended_seq));
    assert!(
        elapsed < Duration::from_secs(3),
        "WAIT should wake promptly upon APPEND, took {elapsed:?}"
    );

    // Calling WAIT with cursor < appended_seq wakes immediately from initial storage check
    let t2 = Instant::now();
    let immediate = conn_wait.wait(locator, 0, 10, None).await.unwrap();
    assert_eq!(immediate, Some(appended_seq));
    assert!(t2.elapsed() < Duration::from_secs(1));

    // READ(budget=1) probe sees NEED_BUDGET with exact required_bytes
    let probe = conn_wait.read(locator, 0, DIR_FORWARD, 1).await.unwrap();
    assert_eq!(probe.status, READ_STATUS_NEED_BUDGET);
    assert_eq!(probe.required_bytes, 20 + 12);
    assert_eq!(probe.blocked_sequence, Some(appended_seq));

    relay.shutdown();
}

#[tokio::test]
async fn e2e_identity_inbox_bootstrap_shared_room_and_archive() {
    let (relay, endpoint, pin) = spawn_test_relay().await;
    let tmp_base = std::env::temp_dir().join(format!("plica-e2e-{}", current_unix_us()));
    let alice_home = tmp_base.join("alice");
    let bob_home = tmp_base.join("bob");

    let alice_ks = FileKeyStore::new(alice_home.join("keys")).unwrap();
    let bob_ks = FileKeyStore::new(bob_home.join("keys")).unwrap();
    let alice_state = LocalState::open(&alice_home).unwrap();
    let bob_state = LocalState::open(&bob_home).unwrap();

    // 1. Alice and Bob generate Identities (ML-DSA-65 + ML-KEM-768 Inbox)
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    alice_state
        .save_identity_private(&alice, &alice_ks)
        .unwrap();
    bob_state.save_identity_private(&bob, &bob_ks).unwrap();

    // 2. Bob exports his single public Identity Card; Alice imports it (verifies inbox_binding_sig)
    let bob_card_armor = export_identity_public(&bob.to_public_card().unwrap());
    let bob_card = match parse_armor(&bob_card_armor).unwrap() {
        Credential::IdentityPublic(c) => c,
        _ => panic!("expected IdentityPublic"),
    };
    alice_state.save_identity_public(&bob_card).unwrap();

    let mut alice_aliases = AliasBook::default();
    alice_aliases.set(&bob.id().to_hex(), "Bob").unwrap();

    // 3. Alice creates a shared Room and sends its private key Armor to Bob's Identity Inbox!
    let shared_room = Room::generate().unwrap();
    alice_state
        .save_room_private(&shared_room, &alice_ks)
        .unwrap();
    let room_priv_armor = export_room_private(&shared_room);

    let (sent_invite, seq1, _) = run_send_from_bytes(
        &alice,
        &bob_card.inbox_room_public(),
        &endpoint,
        Some(pin),
        3600,
        10_000_000,
        &room_priv_armor,
        Some(&alice_state),
    )
    .await
    .unwrap();
    assert!(seq1 >= 1);

    let mut alice_sent_texts = Vec::new();
    alice_state
        .for_each_log_row(
            &bob.inbox_room_id(),
            None,
            None,
            false,
            None,
            |_, _, _, _, text| {
                alice_sent_texts.push(text.to_string());
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(alice_sent_texts, vec![room_priv_armor.clone()]);

    // 4. Bob reads his own Identity Inbox via real `run_receive_step`!
    let mut bob_conn = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    let inbox_res = bob_conn
        .read(bob.inbox_room_id().0, 0, DIR_FORWARD, 32 * 1024)
        .await
        .unwrap();
    assert_eq!(inbox_res.status, READ_STATUS_BOUNDARY);
    assert_eq!(inbox_res.records.len(), 1);
    let bob_recv_invite = open_envelope(&bob.inbox_room(), &inbox_res.records[0].payload).unwrap();
    assert_eq!(bob_recv_invite.identity_id, alice.id());
    assert_eq!(bob_recv_invite.message_digest, sent_invite.message_digest);

    let bob_shared_room = match parse_armor(&bob_recv_invite.text).unwrap() {
        Credential::RoomPrivate(r) => r,
        _ => panic!("expected RoomPrivate"),
    };
    assert_eq!(bob_shared_room.id(), shared_room.id());
    bob_state
        .save_room_private(&bob_shared_room, &bob_ks)
        .unwrap();

    // 5. Inject garbage + oversized (>22796B) non-Plica records into shared_room Locator!
    let mut spam_conn = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    spam_conn
        .append(shared_room.id().0, b"random-garbage-bytes", 600)
        .await
        .unwrap();
    spam_conn
        .append(
            shared_room.id().0,
            &vec![0xFFu8; MAX_RELAY_RECORD_BYTES + 100],
            600,
        )
        .await
        .unwrap();

    // 6. Test RoomLock + concurrent `plica send` + `plica log`!
    let _alice_open_lock = alice_state.acquire_room_lock(&shared_room.id()).unwrap();
    assert!(matches!(
        alice_state.acquire_room_lock(&shared_room.id()),
        Err(StateError::RoomLocked(_))
    ));
    let (bob_msg, _, _) = run_send_from_bytes(
        &bob,
        &bob_shared_room.to_public(),
        &endpoint,
        Some(pin),
        3600,
        10_000_000,
        "Hello Alice!\nLine 2\twith tab",
        Some(&bob_state),
    )
    .await
    .unwrap();

    // 7. Alice runs the REAL `run_receive_step` loop to skip garbage & oversized record and receive Bob's message!
    let shared_alice = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::default(),
        db: Some(alice_state),
    }));
    let mut alice_conn = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    let mut phase = RecvPhase::initial_catchup();
    let mut tsv_out = Vec::new();
    let cfg = PlicaConfig::default();
    for _ in 0..10 {
        run_receive_step(
            &mut alice_conn,
            &shared_room,
            &endpoint,
            &shared_alice,
            &alice_aliases,
            true,
            &cfg,
            &mut phase,
            &mut tsv_out,
            None,
        )
        .await
        .unwrap();
        if phase == RecvPhase::WaitIdle {
            break;
        }
    }
    assert_eq!(phase, RecvPhase::WaitIdle);
    let tsv_str = String::from_utf8(tsv_out).unwrap();
    let cols: Vec<&str> = tsv_str.trim_end_matches('\n').split('\t').collect();
    assert_eq!(cols.len(), 5);
    assert_eq!(cols[2], "Bob");
    assert_eq!(cols[3], hex::encode(bob_msg.message_id));
    assert_eq!(cols[4], r"Hello Alice!\nLine 2\twith tab");

    // Unaliased sender falls back to 12-char short hex under --alias
    let stranger = Identity::generate().unwrap();
    let (stranger_msg, _) =
        create_and_seal_message(&stranger, &shared_room.to_public(), 500, "hi").unwrap();
    let tsv_stranger = format_tsv_line(
        stranger_msg.timestamp_us,
        600,
        &stranger_msg.identity_id,
        &hex::encode(stranger_msg.message_id),
        &stranger_msg.text,
        &alice_aliases,
        true,
    );
    let cols_s: Vec<&str> = tsv_stranger.trim_end_matches('\n').split('\t').collect();
    assert_eq!(cols_s[2], stranger.id().short_hex());
    assert_eq!(cols_s[2].len(), 12);

    // 8. Portable Archive atomic export with trailer -> verify import!
    let arch_file = tmp_base.join("alice-export.plica");
    let db_guard = shared_alice.lock().unwrap();
    let exported = db_guard
        .db
        .as_ref()
        .unwrap()
        .export_archive_atomic(&arch_file, Some(&shared_room.id()))
        .unwrap();
    assert_eq!(exported, 1);
    let re_verified = read_archive(std::fs::File::open(&arch_file).unwrap()).unwrap();
    assert_eq!(re_verified.len(), 1);
    assert_eq!(re_verified[0].text, "Hello Alice!\nLine 2\twith tab");

    let _ = std::fs::remove_dir_all(&tmp_base);
    relay.shutdown();
}

#[test]
fn u64_max_timestamp_and_high_cursor_roundtrip() {
    let tmp_dir = std::env::temp_dir().join(format!("plica-u64-{}", current_unix_us()));
    let mut state = LocalState::open(&tmp_dir).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();

    // Valid signed message with timestamp = u64::MAX must be queryable by BOTH default log and --by-received!
    let (msg_max, _) =
        create_and_seal_message(&alice, &room.to_public(), u64::MAX, "far future").unwrap();
    let (msg_mid, _) =
        create_and_seal_message(&alice, &room.to_public(), 1_700_000_000_000_000, "now").unwrap();

    let high_cursor = u64::MAX - 42;
    state
        .commit_batch_and_cursor(
            &room.id(),
            "127.0.0.1:7443",
            high_cursor,
            &[(msg_max.clone(), 500), (msg_mid.clone(), 600)],
        )
        .unwrap();

    // Reopen fresh handle to verify persisted unsigned cursor > i64::MAX does not reload as 0!
    drop(state);
    let reopened = LocalState::open(&tmp_dir).unwrap();
    assert_eq!(
        reopened.get_cursor(&room.id(), "127.0.0.1:7443").unwrap(),
        high_cursor
    );

    let mut streamed = Vec::new();
    reopened
        .for_each_log_row(&room.id(), None, None, false, None, |ts, _, _, _, text| {
            streamed.push((ts, text.to_string()));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        streamed,
        vec![
            (1_700_000_000_000_000, "now".to_string()),
            (u64::MAX, "far future".to_string()),
        ]
    );

    // Also test `--last 1` streaming subquery returns the newest message in ascending order
    let mut last_one = Vec::new();
    reopened
        .for_each_log_row(
            &room.id(),
            None,
            None,
            false,
            Some(1),
            |ts, _, _, _, text| {
                last_one.push((ts, text.to_string()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(last_one, vec![(u64::MAX, "far future".to_string())]);

    let mut by_recv = Vec::new();
    reopened
        .for_each_log_row(&room.id(), None, None, true, None, |_, recv, _, _, _| {
            by_recv.push(recv);
            Ok(())
        })
        .unwrap();
    assert_eq!(by_recv, vec![500, 600]);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(unix)]
#[test]
fn archive_export_atomic_0600_and_preserves_existing_on_failure() {
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = std::env::temp_dir().join(format!("plica-arch-atomic-{}", current_unix_us()));
    let state = LocalState::open(&tmp_dir).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let (msg, _) =
        create_and_seal_message(&alice, &room.to_public(), 1000, "secret room key").unwrap();
    state.insert_message_if_new(&msg, 2000).unwrap();

    let dest = tmp_dir.join("backup.plica");
    let count = state.export_archive_atomic(&dest, None).unwrap();
    assert_eq!(count, 1);

    let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "exported plaintext archive must be 0600");
    let original_bytes = std::fs::read(&dest).unwrap();

    // Corrupt DB so a second export fails partway through -> existing backup MUST remain intact!
    let raw_conn = rusqlite::Connection::open(state.db_path()).unwrap();
    raw_conn.execute_batch("DROP TABLE messages;").unwrap();
    drop(raw_conn);

    assert!(state.export_archive_atomic(&dest, None).is_err());
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        original_bytes,
        "failed export must not truncate or destroy existing backup"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn ttl_exceeding_relay_max_ttl_rejected_never_shortened() {
    let cfg = RelayConfig {
        max_ttl: 3600, // 1 hour
        ..Default::default()
    };
    let (relay, endpoint, pin) = spawn_test_relay_with_cfg(cfg).await;

    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();

    let err = run_send_from_bytes(
        &alice,
        &room.to_public(),
        &endpoint,
        Some(pin),
        7 * 86_400, // 7 days > 1 hour max_ttl
        10_000_000,
        "must not silently clamp TTL",
        None,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("max_ttl"),
        "expected explicit max_ttl error, got: {err}"
    );

    // Confirm nothing was stored on Relay
    let mut conn = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    let read_res = conn
        .read(room.id().0, 0, DIR_FORWARD, 32 * 1024)
        .await
        .unwrap();
    assert!(read_res.records.is_empty());

    relay.shutdown();
}

#[test]
fn wire_limits_wait_result_and_keystore_namespace_validation() {
    // ServerLimits validation
    let bad_budget = ServerLimits {
        max_record_len: 30_000,
        max_read_budget: 30_010, // < max_record_len + 20
        max_wait_duration: 60,
        max_ttl: 3600,
    };
    assert!(bad_budget.validate().is_err());

    let bad_ttl = ServerLimits {
        max_record_len: 30_000,
        max_read_budget: 30_020,
        max_wait_duration: 60,
        max_ttl: 0,
    };
    assert!(bad_ttl.validate().is_err());

    let good = ServerLimits {
        max_record_len: 30_000,
        max_read_budget: 30_020,
        max_wait_duration: 60,
        max_ttl: 3600,
    };
    assert!(good.validate().is_ok());

    // WAIT_RESULT validation
    assert!(validate_wait_result(10, WAIT_STATUS_TIMEOUT, 0).is_ok());
    assert!(validate_wait_result(10, WAIT_STATUS_TIMEOUT, 11).is_err());
    assert!(validate_wait_result(10, WAIT_STATUS_WAKE, 11).is_ok());
    assert!(validate_wait_result(10, WAIT_STATUS_WAKE, 10).is_err());
    assert!(validate_wait_result(10, WAIT_STATUS_WAKE, 9).is_err());
    assert!(validate_wait_result(10, 0xFF, 11).is_err());

    // Keychain home dir namespace isolation
    let ns_a = home_dir_namespace(std::path::Path::new("/tmp/plica-home-alpha"));
    let ns_b = home_dir_namespace(std::path::Path::new("/tmp/plica-home-beta"));
    assert_ne!(ns_a, ns_b);
    assert_eq!(ns_a.len(), 16);
}

#[tokio::test]
async fn poisoned_connection_rejects_reuse_after_transport_error() {
    let (relay, endpoint, pin) = spawn_test_relay().await;
    let conn = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();
    assert!(!conn.is_invalidated());

    // Shut down the relay server and attempt a request so transport fails & poisons connection
    relay.shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Trigger write/read failure (or if server still had open task, drop/close)
    // Better: test with an isolated listener that immediately closes after TLS handshake!
    let (certs, key, pin2, _, _) = generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg.into_inner());
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(tcp).await
        {
            // Send invalid response opcode 0xFE on PARAMS -> triggers WireError and poisons connection!
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut b = [0u8; 1];
            let _ = tls.read_exact(&mut b).await;
            let _ = tls.write_all(&[0xFE]).await;
            let _ = tls.flush().await;
        }
    });

    let mut conn2 = RelayConnection::connect(&addr.to_string(), Some(pin2), 10_000_000)
        .await
        .unwrap();
    let first_err = conn2.fetch_params().await.unwrap_err();
    assert!(matches!(first_err, RelayClientError::Wire(_)));
    assert!(conn2.is_invalidated());

    let reuse_err = conn2.fetch_params().await.unwrap_err();
    assert!(matches!(reuse_err, RelayClientError::ConnectionInvalidated));
}

#[tokio::test]
async fn cli_process_regression_empty_lines_multiline_rescan_memory_identity() {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let (relay, endpoint, pin) = spawn_test_relay().await;
    let relay_arg = format!("{endpoint}#{}", hex::encode(pin));
    let bin = env!("CARGO_BIN_EXE_plica");

    let base = std::env::temp_dir().join(format!("plica-cli-proc-{}", current_unix_us()));
    let alice_home = base.join("alice");
    let sender_home = base.join("sender");
    std::fs::create_dir_all(&alice_home).unwrap();
    std::fs::create_dir_all(&sender_home).unwrap();

    // 1. Alice creates an identity and a room
    let out_id = Command::new(bin)
        .args(["identity", "new"])
        .env("PLICA_HOME", &alice_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(
        out_id.status.success(),
        "{:?}",
        String::from_utf8_lossy(&out_id.stderr)
    );
    let alice_id = String::from_utf8(out_id.stdout)
        .unwrap()
        .split('\t')
        .next()
        .unwrap()
        .trim()
        .to_string();

    let out_room = Command::new(bin)
        .args(["room", "new"])
        .env("PLICA_HOME", &alice_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(out_room.status.success());
    let room_id = String::from_utf8(out_room.stdout)
        .unwrap()
        .trim()
        .to_string();

    // Alias alice's identity as "me"
    let set_alias = Command::new(bin)
        .args(["set", &alice_id, "me"])
        .env("PLICA_HOME", &alice_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(set_alias.status.success());

    // Export public room card and import into sender_home (send-only!)
    let pub_room = Command::new(bin)
        .args(["export", &room_id])
        .env("PLICA_HOME", &alice_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(pub_room.status.success());
    let pub_room_file = base.join("room.pub");
    std::fs::write(&pub_room_file, &pub_room.stdout).unwrap();

    let imp = Command::new(bin)
        .args(["import", pub_room_file.to_str().unwrap()])
        .env("PLICA_HOME", &sender_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(imp.status.success());

    let out_sender_id = Command::new(bin)
        .args(["identity", "new"])
        .env("PLICA_HOME", &sender_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(out_sender_id.status.success());
    let sender_id = String::from_utf8(out_sender_id.stdout)
        .unwrap()
        .split('\t')
        .next()
        .unwrap()
        .trim()
        .to_string();

    // 2. Send-only session: 10x /rescan + /quit MUST NOT hang!
    let mut child = Command::new(bin)
        .args(["open", &room_id, &sender_id, "-R", &relay_arg])
        .env("PLICA_HOME", &sender_home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let input = format!("{}/quit\n", "/rescan\n".repeat(10));
        stdin.write_all(input.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let rescan_out = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("send-only 10x /rescan + /quit must not hang")
        .unwrap();
    assert!(rescan_out.status.success());
    let rescan_err = String::from_utf8_lossy(&rescan_out.stderr);
    assert!(rescan_err.contains("access=send-only"));
    assert!(rescan_err.contains("rescan ignored"));

    // 3. Empty lines (\n\n), CRLF, and /begin with leading blank line MUST all be preserved!
    let mut child2 = Command::new(bin)
        .args(["open", &room_id, "me", "-R", &relay_arg])
        .env("PLICA_HOME", &alice_home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child2.stdin.take().unwrap();
        let payload = "\n\nhello\r\n/begin\n\nsecond line\n/end\n/quit\n";
        stdin.write_all(payload.as_bytes()).await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let open_out = tokio::time::timeout(Duration::from_secs(20), child2.wait_with_output())
        .await
        .expect("interactive send + /quit must finish promptly")
        .unwrap();
    assert!(
        open_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );

    // Inspect local SQLite log to verify all 4 distinct messages were stored verbatim!
    let log_out = Command::new(bin)
        .args(["log", &room_id])
        .env("PLICA_HOME", &alice_home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    assert!(log_out.status.success());
    let log_str = String::from_utf8(log_out.stdout).unwrap();
    let texts: Vec<&str> = log_str
        .lines()
        .map(|l| l.split('\t').nth(4).unwrap())
        .collect();
    assert_eq!(
        texts,
        vec!["", "", "hello", r"\nsecond line"],
        "two empty lines, CRLF, and /begin leading blank line must all be preserved"
    );

    // 4. --memory mode: /identity switching works without writing to state.db!
    let mut child3 = Command::new(bin)
        .args(["open", "--memory", &room_id, "-R", &relay_arg])
        .env("PLICA_HOME", &alice_home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child3.stdin.take().unwrap();
        stdin
            .write_all(b"/identity me\n/status\n/quit\n")
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let mem_out = tokio::time::timeout(Duration::from_secs(10), child3.wait_with_output())
        .await
        .expect("--memory /identity must finish promptly")
        .unwrap();
    assert!(mem_out.status.success());
    let mem_err = String::from_utf8_lossy(&mem_out.stderr);
    assert!(
        mem_err.contains("access=read-write") && mem_err.contains("mode=memory"),
        "expected /identity to switch to read-write in memory mode; stderr: {mem_err}"
    );

    // 5. CLI archive export creates 0600 file on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let arch_path = base.join("cli-export.plica");
        let exp_out = Command::new(bin)
            .args(["archive", "export", arch_path.to_str().unwrap()])
            .env("PLICA_HOME", &alice_home)
            .env("PLICA_KEYSTORE", "file")
            .output()
            .await
            .unwrap();
        assert!(exp_out.status.success());
        let mode = std::fs::metadata(&arch_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = std::fs::remove_dir_all(&base);
    relay.shutdown();
}

#[tokio::test]
async fn receive_livelock_prevented_with_blocked_on_price_and_cursor_preserved() {
    let (relay, endpoint, pin) = spawn_test_relay().await;
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();

    // Send one valid Plica message (~6,668 bytes record) using a normal sender budget
    run_send_from_bytes(
        &alice,
        &room.to_public(),
        &endpoint,
        Some(pin),
        600,
        10_000_000,
        "expensive to read under tight client budget",
        None,
    )
    .await
    .unwrap();

    // Receiver with tight max_pow_attempts = 300:
    // READ(1) costs ~101 <= 300 (succeeds reliably), while READ(6668) costs ~434 > 300 (exceeds budget!)
    let mut conn = RelayConnection::connect(&endpoint, Some(pin), 300)
        .await
        .unwrap();
    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::default(),
        db: None,
    }));
    let aliases = AliasBook::default();
    let cfg = PlicaConfig {
        max_pow_attempts: 300,
        ..Default::default()
    };
    let mut phase = RecvPhase::initial_catchup();
    let mut out = Vec::new();

    // Step 1: full 32 KiB CatchUp exceeds 300 -> degrades to ProbeIdle
    run_receive_step(
        &mut conn, &room, &endpoint, &shared, &aliases, false, &cfg, &mut phase, &mut out, None,
    )
    .await
    .unwrap();
    assert_eq!(phase, RecvPhase::ProbeIdle { idle_probes: 0 });
    assert_eq!(shared.lock().unwrap().cursor, 0);

    // Step 2: ProbeIdle runs READ(1) -> NEED_BUDGET(6668) -> CatchUp { blocked_record: Some(6668) }
    for _ in 0..10 {
        run_receive_step(
            &mut conn, &room, &endpoint, &shared, &aliases, false, &cfg, &mut phase, &mut out, None,
        )
        .await
        .unwrap();
        if matches!(
            phase,
            RecvPhase::CatchUp {
                blocked_record: Some(_),
                ..
            }
        ) {
            break;
        }
    }
    let req_bytes = match phase {
        RecvPhase::CatchUp {
            blocked_record: Some(b),
            ..
        } => b,
        other => panic!("expected CatchUp(blocked_record: Some), got {other:?}"),
    };

    // Step 3: exact CatchUp STILL exceeds 200 -> MUST enter BlockedOnPrice (NO ProbeIdle livelock!)
    let step3 = run_receive_step(
        &mut conn, &room, &endpoint, &shared, &aliases, false, &cfg, &mut phase, &mut out, None,
    )
    .await
    .unwrap();
    assert!(step3.should_backoff);
    assert_eq!(
        phase,
        RecvPhase::BlockedOnPrice {
            required_bytes: req_bytes,
            probe_ticks: 0,
        }
    );
    assert_eq!(
        shared.lock().unwrap().cursor,
        0,
        "cursor must be preserved while blocked on price"
    );

    // Step 4: BlockedOnPrice refreshes PARAMS (no READ(1) ping-pong) and stays BlockedOnPrice
    let step4 = run_receive_step(
        &mut conn, &room, &endpoint, &shared, &aliases, false, &cfg, &mut phase, &mut out, None,
    )
    .await
    .unwrap();
    assert!(step4.should_backoff);
    assert_eq!(
        phase,
        RecvPhase::BlockedOnPrice {
            required_bytes: req_bytes,
            probe_ticks: 1,
        }
    );

    relay.shutdown_and_wait().await;
}

#[tokio::test]
async fn client_response_state_machine_and_cancel_safety() {
    use plica_relay::wire::{ERR_BUSY, write_server_response};
    use tokio::io::AsyncReadExt;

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

    // 1. PARAMS receiving ERROR with consumed=1 MUST fail and poison connection
    let (ep1, pin1) = spawn_mock_tls_server(|mut tls| async move {
        let mut b = [0u8; 1];
        let _ = tls.read_exact(&mut b).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::Error {
                code: ERR_BUSY,
                consumed: true,
            },
        )
        .await;
    })
    .await;
    let mut c1 = RelayConnection::connect(&ep1, Some(pin1), 10_000)
        .await
        .unwrap();
    assert!(matches!(
        c1.fetch_params().await,
        Err(RelayClientError::Wire(_))
    ));
    assert!(c1.is_invalidated());

    // 2. PARAMS receiving operation_cost == 0 MUST fail and poison connection
    let (ep2, pin2) = spawn_mock_tls_server(|mut tls| async move {
        let mut b = [0u8; 1];
        let _ = tls.read_exact(&mut b).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::Prices {
                prices: Prices {
                    operation_cost: 0,
                    ingress_cost: 1,
                    egress_cost: 1,
                    storage_cost: 1,
                    wait_cost: 1,
                },
                limits: ServerLimits {
                    max_record_len: 30_000,
                    max_read_budget: 30_020,
                    max_wait_duration: 60,
                    max_ttl: 3600,
                },
            },
        )
        .await;
    })
    .await;
    let mut c2 = RelayConnection::connect(&ep2, Some(pin2), 10_000)
        .await
        .unwrap();
    assert!(matches!(
        c2.fetch_params().await,
        Err(RelayClientError::Wire(_))
    ));
    assert!(c2.is_invalidated());

    // 3. APPEND post-READY receiving STORED(sequence=0) MUST return UploadUncertain and poison connection
    let (ep3, pin3) = spawn_mock_tls_server(|mut tls| async move {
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
                    max_record_len: 30_000,
                    max_read_budget: 30_020,
                    max_wait_duration: 60,
                    max_ttl: 3600,
                },
            },
        )
        .await;
        let mut append_hdr = [0u8; 53];
        let _ = tls.read_exact(&mut append_hdr).await;
        let _ = write_server_response(&mut tls, &ServerResponse::Ready).await;
        let mut body = [0u8; 4];
        let _ = tls.read_exact(&mut body).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::Stored {
                sequence: 0,
                expires_at: 99999,
            },
        )
        .await;
    })
    .await;
    let mut c3 = RelayConnection::connect(&ep3, Some(pin3), 10_000)
        .await
        .unwrap();
    assert!(matches!(
        c3.append([0x11; 32], b"test", 60).await,
        Err(RelayClientError::UploadUncertain(_))
    ));
    assert!(c3.is_invalidated());

    // 4. APPEND post-READY receiving ERROR(consumed=0) MUST return UploadUncertain and poison connection
    let (ep4, pin4) = spawn_mock_tls_server(|mut tls| async move {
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
                    max_record_len: 30_000,
                    max_read_budget: 30_020,
                    max_wait_duration: 60,
                    max_ttl: 3600,
                },
            },
        )
        .await;
        let mut append_hdr = [0u8; 53];
        let _ = tls.read_exact(&mut append_hdr).await;
        let _ = write_server_response(&mut tls, &ServerResponse::Ready).await;
        let mut body = [0u8; 4];
        let _ = tls.read_exact(&mut body).await;
        let _ = write_server_response(
            &mut tls,
            &ServerResponse::Error {
                code: ERR_BUSY,
                consumed: false,
            },
        )
        .await;
    })
    .await;
    let mut c4 = RelayConnection::connect(&ep4, Some(pin4), 10_000)
        .await
        .unwrap();
    assert!(matches!(
        c4.append([0x11; 32], b"test", 60).await,
        Err(RelayClientError::UploadUncertain(_))
    ));
    assert!(c4.is_invalidated());

    // 5. Dropping an in-flight request mid-await MUST permanently poison the connection (cancel-safety!)
    let (ep5, pin5) = spawn_mock_tls_server(|mut tls| async move {
        let mut b = [0u8; 1];
        let _ = tls.read_exact(&mut b).await;
        // Stall without replying while client cancels future
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;
    let mut c5 = RelayConnection::connect(&ep5, Some(pin5), 10_000)
        .await
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(50), c5.fetch_params()).await;
    assert!(
        c5.is_invalidated(),
        "cancelling an in-flight wire future must permanently poison RelayConnection"
    );
    assert!(matches!(
        c5.fetch_params().await,
        Err(RelayClientError::ConnectionInvalidated)
    ));
}

#[test]
fn credential_inbox_mismatch_and_delete_rollback_on_keystore_failure() {
    struct FailDeleteKeyStore {
        inner: FileKeyStore,
    }
    impl KeyStore for FailDeleteKeyStore {
        fn backend_id(&self) -> &'static str {
            self.inner.backend_id()
        }
        fn namespace(&self) -> String {
            self.inner.namespace()
        }
        fn put_secret(&self, account: &str, secret: &[u8]) -> Result<(), KeyStoreError> {
            self.inner.put_secret(account, secret)
        }
        fn get_secret(&self, account: &str) -> Result<Option<Vec<u8>>, KeyStoreError> {
            self.inner.get_secret(account)
        }
        fn delete_secret_checked(&self, _account: &str) -> Result<bool, KeyStoreError> {
            Err(KeyStoreError::Keychain(
                "simulated keychain delete failure".into(),
            ))
        }
    }

    let tmp_dir = std::env::temp_dir().join(format!("plica-cred-cons-{}", current_unix_us()));
    let mut state = LocalState::open(&tmp_dir).unwrap();
    let ks = FailDeleteKeyStore {
        inner: FileKeyStore::new(tmp_dir.join("keys")).unwrap(),
    };

    let id = Identity::generate().unwrap();
    state.save_identity_private(&id, &ks).unwrap();

    // If Keychain delete fails, SQLite transaction MUST roll back so identity record does not vanish!
    assert!(state.remove_identity(&id.id(), &ks, true).is_err());
    assert!(
        state.get_identity_record(&id.id()).unwrap().is_some(),
        "identity row must remain in state.db when keystore deletion fails"
    );

    // Tamper inbox_pk in SQLite -> load_identity_private MUST detect mismatch against Keychain seed!
    let raw = rusqlite::Connection::open(state.db_path()).unwrap();
    let mut bogus_inbox = *id.inbox_public_key();
    bogus_inbox[0] ^= 0xFF;
    raw.execute(
        "UPDATE identities SET inbox_pk = ?1 WHERE identity_id = ?2",
        rusqlite::params![bogus_inbox.as_slice(), id.id().to_hex()],
    )
    .unwrap();
    drop(raw);

    assert!(matches!(
        state.load_identity_private(&id.id(), &ks),
        Err(StateError::Corrupted(_))
    ));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn broken_pipe_propagated_bounded_dedup_quantize_inf_and_envelope_len() {
    struct BrokenPipeWriter;
    impl std::io::Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken pipe",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let (msg, env) = create_and_seal_message(&alice, &room.to_public(), 1000, "pipe test").unwrap();
    assert!(is_valid_envelope_len(env.len()));
    assert!(!is_valid_envelope_len(env.len() + 1));

    let shared = Arc::new(Mutex::new(SharedOpenState {
        cursor: 0,
        ttl_secs: 600,
        mem_dedup: BoundedDedup::new(3),
        db: None,
    }));
    let aliases = AliasBook::default();
    let mut writer = BrokenPipeWriter;
    let err = emit_and_persist_batch(
        &shared,
        &room.id(),
        "127.0.0.1:7443",
        1,
        &[(msg, 2000)],
        &aliases,
        false,
        &mut writer,
    )
    .unwrap_err();
    assert!(matches!(err, StateError::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe));

    // BoundedDedup enforces cap
    let mut dedup = BoundedDedup::new(3);
    for i in 0..10u8 {
        assert!(dedup.insert([i; 32]));
    }
    assert_eq!(dedup.len(), 3);

    // Pricing float overflow saturation & zero operation_cost rejection
    assert_eq!(quantize_q32_ceil(f64::INFINITY), u64::MAX);
    assert_eq!(quantize_q32_ceil(f64::NAN), 0);
    assert!(
        Prices {
            operation_cost: 0,
            ingress_cost: 1,
            egress_cost: 1,
            storage_cost: 1,
            wait_cost: 1,
        }
        .validate()
        .is_err()
    );
}

#[tokio::test]
async fn relay_shutdown_and_wait_drains_active_wait_connections() {
    let (relay, endpoint, pin) = spawn_test_relay().await;
    let mut conn = RelayConnection::connect(&endpoint, Some(pin), 10_000_000)
        .await
        .unwrap();

    // Start a 30s WAIT on the live Relay
    let wait_task = tokio::spawn(async move { conn.wait([0x55; 32], 0, 30, None).await });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(relay.state.active_connections(), 1);

    // shutdown_and_wait MUST cancel the active WAIT connection and drain cleanly in << 30s!
    let t0 = Instant::now();
    let state_ref = Arc::clone(&relay.state);
    relay.shutdown_and_wait().await;
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert_eq!(state_ref.active_connections(), 0);
    assert!(wait_task.await.unwrap().is_err());
}

#[test]
fn credential_intent_journal_recovers_interrupted_delete_and_save() {
    let tmp_dir = std::env::temp_dir().join(format!("plica-intent-rec-{}", current_unix_us()));
    let state = LocalState::open(&tmp_dir).unwrap();
    let ks = FileKeyStore::new(tmp_dir.join("keys")).unwrap();

    // Case 1: simulate crash AFTER Keychain delete and BEFORE SQLite delete
    let id1 = Identity::generate().unwrap();
    state.save_identity_private(&id1, &ks).unwrap();
    let acc1 = identity_secret_account(&id1.id().to_hex());
    ks.delete_secret(&acc1).unwrap();
    let raw = rusqlite::Connection::open(state.db_path()).unwrap();
    raw.execute(
        "INSERT INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend)
         VALUES (?1, 'delete', 'identity', ?2, 1, 'file')",
        rusqlite::params![acc1, id1.id().to_hex()],
    )
    .unwrap();

    // Case 2: simulate crash AFTER Keychain put and BEFORE SQLite insert (orphaned seed!)
    let id2 = Identity::generate().unwrap();
    let acc2 = identity_secret_account(&id2.id().to_hex());
    ks.put_secret(&acc2, &id2.to_combined_seed()).unwrap();
    raw.execute(
        "INSERT INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend)
         VALUES (?1, 'save', 'identity', ?2, 0, 'file')",
        rusqlite::params![acc2, id2.id().to_hex()],
    )
    .unwrap();

    // Case 3: legacy unknown-backend (NULL) pending op must NOT be guessed or deleted!
    let id3 = Identity::generate().unwrap();
    let acc3 = identity_secret_account(&id3.id().to_hex());
    raw.execute(
        "INSERT INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend)
         VALUES (?1, 'save', 'identity', ?2, 0, NULL)",
        rusqlite::params![acc3, id3.id().to_hex()],
    )
    .unwrap();
    drop(raw);

    let reconciled = state.reconcile_pending_credentials(&ks).unwrap();
    assert_eq!(reconciled, 2);
    assert!(
        state.get_identity_record(&id1.id()).unwrap().is_none(),
        "interrupted delete must finish deleting DB row on startup"
    );
    assert!(
        ks.get_secret(&acc2).unwrap().is_none(),
        "interrupted save must clean orphaned Keychain secret on startup"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn archive_export_protects_state_db_oversized_armor_and_rfc3339_parser() {
    let tmp_dir = std::env::temp_dir().join(format!("plica-guard-{}", current_unix_us()));
    let state = LocalState::open(&tmp_dir).unwrap();

    // Refuses to overwrite active state.db or its WAL/SHM files
    assert!(state.export_archive_atomic(state.db_path(), None).is_err());
    let wal_path = std::path::PathBuf::from(format!("{}-wal", state.db_path().display()));
    assert!(state.export_archive_atomic(&wal_path, None).is_err());

    // Oversized armor rejected before Base64 decode/allocation
    let huge = "A".repeat(MAX_ARMOR_INPUT_BYTES + 1);
    assert!(matches!(
        parse_armor(&huge),
        Err(ArmorError::InputTooLarge(_))
    ));

    // Zero-dependency RFC 3339 parser accuracy (UTC, leap year, +08:00, -05:00, micros, invalid)
    assert_eq!(parse_time_filter_us("1970-01-01T00:00:00Z").unwrap(), 0);
    assert_eq!(
        parse_time_filter_us("2024-02-29T12:34:56.123456Z").unwrap(),
        1_709_210_096_123_456
    );
    assert_eq!(
        parse_time_filter_us("2024-02-29T20:34:56.123456+08:00").unwrap(),
        1_709_210_096_123_456
    );
    assert!(parse_time_filter_us("2023-02-29T00:00:00Z").is_err()); // non-leap year

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn idle_send_connection_auto_reconnects_and_fair_per_ip_admission() {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    // 1. Relay with short 1.0s idle header timeout to trigger idle send disconnect
    //    (large enough to avoid flakiness during parallel debug-mode PoW solving).
    let cfg = RelayConfig {
        header_read_timeout: Duration::from_secs(2),
        max_conns_per_ip: 4,
        ..Default::default()
    };
    let (relay, endpoint, pin) = spawn_test_relay_with_cfg(cfg).await;
    let relay_arg = format!("{endpoint}#{}", hex::encode(pin));
    let bin = env!("CARGO_BIN_EXE_plica");
    let home = std::env::temp_dir().join(format!("plica-idle-send-{}", current_unix_us()));
    std::fs::create_dir_all(&home).unwrap();

    let id_out = Command::new(bin)
        .args(["identity", "new"])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    let my_id = String::from_utf8(id_out.stdout)
        .unwrap()
        .split('\t')
        .next()
        .unwrap()
        .trim()
        .to_string();
    let rm_out = Command::new(bin)
        .args(["room", "new"])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .output()
        .await
        .unwrap();
    let room_id = String::from_utf8(rm_out.stdout).unwrap().trim().to_string();

    // Open interactive session, send msg 1, wait 600ms (> 300ms server idle close!), send msg 2!
    let mut child = Command::new(bin)
        .args(["open", &room_id, &my_id, "-R", &relay_arg])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"before-idle\n").await.unwrap();
        stdin.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(2350)).await;
        stdin.write_all(b"after-idle\n/quit\n").await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let out = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .expect("idle send test must finish")
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let log_out = Command::new(bin)
        .args(["log", &room_id])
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
        vec!["before-idle", "after-idle"],
        "first message after server idle disconnect must auto-reconnect and succeed"
    );

    // 2. Per-IP fair connection admission cap (max_conns_per_ip = 2)
    let cfg_ip = RelayConfig {
        max_conns_per_ip: 2,
        ..Default::default()
    };
    let (relay2, ep2, pin2) = spawn_test_relay_with_cfg(cfg_ip).await;
    let c1 = RelayConnection::connect(&ep2, Some(pin2), 10_000)
        .await
        .unwrap();
    let c2 = RelayConnection::connect(&ep2, Some(pin2), 10_000)
        .await
        .unwrap();
    // 3rd simultaneous connection from same IP must fail handshake/EOF cleanly
    let c3 = RelayConnection::connect(&ep2, Some(pin2), 10_000).await;
    assert!(
        c3.is_err(),
        "3rd concurrent connection from same IP must be rejected"
    );
    drop(c1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let _c4 = RelayConnection::connect(&ep2, Some(pin2), 10_000)
        .await
        .expect("slot must reopen after prior IP connection closes");
    drop(c2);

    // 3. Post-READY disconnect returns explicit UploadUncertain
    let (certs, key, pin3, _, _) = generate_self_signed_cert(vec!["127.0.0.1".into()]).unwrap();
    let tls_cfg = build_server_config(certs, key).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg.into_inner());
    tokio::spawn(async move {
        use plica_relay::wire::write_server_response;
        use tokio::io::AsyncReadExt;
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(tcp).await
        {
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
                        max_record_len: 30_000,
                        max_read_budget: 30_020,
                        max_wait_duration: 60,
                        max_ttl: 3600,
                    },
                },
            )
            .await;
            let mut hdr = [0u8; 53];
            let _ = tls.read_exact(&mut hdr).await;
            let _ = write_server_response(&mut tls, &ServerResponse::Ready).await;
            let mut body = [0u8; 4];
            let _ = tls.read_exact(&mut body).await;
            // Drop socket right after receiving body without sending STORED!
        }
    });
    let mut c_unc = RelayConnection::connect(&addr3.to_string(), Some(pin3), 10_000)
        .await
        .unwrap();
    assert!(matches!(
        c_unc.append([0x77; 32], b"body", 60).await,
        Err(RelayClientError::UploadUncertain(_))
    ));

    let _ = std::fs::remove_dir_all(&home);
    relay.shutdown_and_wait().await;
    relay2.shutdown_and_wait().await;
}

/// Round 16 regression tests:
/// 1. V1 wire sizes after removing redundant 16-byte `message_id` from `Plaintext`.
/// 2. `redact_sensitive_for_preview` masks full, incomplete, and `> `-quoted private key blocks.
/// 3. Piped `plica open` immediately aborts processing subsequent lines when `/identity` fails
///    (so no subsequent message is ever sent under the old identity).
/// 4. `resolve_known_id` treats pure-hex alias colliding with another entity's short fingerprint as ambiguous.
/// 5. `get_room_record` / `get_identity_record` reject tampered cached public keys.
/// 6. `for_each_log_row` rejects `last_n > 100_000` explicitly instead of silently clamping.
/// 7. `LocalState::open_readonly` works on pre-migration legacy schemas missing `keystore_backend`.
/// 8. Cross-backend pending credential guard blocks overwriting another backend's pending op.
#[tokio::test]
async fn round16_piped_state_abort_preview_redaction_binding_disambiguation_and_legacy_ro() {
    use plica_client::stdio::redact_sensitive_for_preview;
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    // 1. Wire size invariants without redundant 16-byte message_id
    assert_eq!(plica_protocol::PLAINTEXT_OVERHEAD, 5271);
    assert_eq!(plica_protocol::MIN_ENVELOPE_LEN, 6632);
    assert_eq!(plica_protocol::MAX_ENVELOPE_LEN, 22760);
    assert_eq!(plica_protocol::MAX_RELAY_RECORD_BYTES, 22780);

    // 2. Preview redaction hides full, incomplete, and quoted private key armor + capsa URIs
    let full_priv = "header\n-----BEGIN PLICA V1 ROOM PRIVATE KEY-----\nAAAAsecretkey\n-----END PLICA V1 ROOM PRIVATE KEY-----\nfooter";
    let r_full = redact_sensitive_for_preview(full_priv);
    assert!(
        !r_full.contains("AAAAsecretkey"),
        "full private key leaked: {r_full}"
    );
    assert!(r_full.contains("[PRIVATE KEY REDACTED]"));
    assert!(r_full.contains("footer"));

    let incomplete_priv = "-----BEGIN PLICA V1 IDENTITY PRIVATE KEY-----\nBBBBtruncatedsecret";
    let r_inc = redact_sensitive_for_preview(incomplete_priv);
    assert!(
        !r_inc.contains("BBBBtruncatedsecret"),
        "incomplete private key leaked: {r_inc}"
    );

    let quoted_priv = "> alice:\n> -----BEGIN PLICA V1 ROOM PRIVATE KEY-----\n> CCCCquotedsecret\n> -----END PLICA V1 ROOM PRIVATE KEY-----\nok line";
    let r_quoted = redact_sensitive_for_preview(quoted_priv);
    assert!(
        !r_quoted.contains("CCCCquotedsecret"),
        "quoted private key leaked: {r_quoted}"
    );
    assert!(r_quoted.contains("ok line"));

    // 3. Piped `plica open`: failed `/identity` must halt STDIN so next line is NOT sent!
    let (relay, ep, pin) = spawn_test_relay().await;
    let home = std::env::temp_dir().join(format!(
        "plica-r16-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    let state = LocalState::open(&home).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();
    state
        .set_contact(&alice.id().to_hex(), "alice", None, None)
        .unwrap();
    state
        .set_contact(&room.id().to_hex(), "r16room", None, None)
        .unwrap();
    let cfg = format!(
        "default_relay = \"{ep}\"\ndefault_ttl = \"1h\"\n[relays.\"{ep}\"]\npin = \"{}\"\n",
        hex::encode(pin)
    );
    std::fs::write(home.join("config.toml"), cfg).unwrap();

    // 4. Pure-hex alias colliding with another entity's short hex fingerprint is rejected as ambiguous!
    let room2 = Room::generate().unwrap();
    state.save_room_private(&room2, &ks).unwrap();
    let fp_prefix = &room2.id().to_hex()[..6];
    state
        .set_contact(&room.id().to_hex(), fp_prefix, None, None)
        .unwrap();
    let aliases = state.load_contacts().unwrap();
    let amb = state.resolve_known_id(fp_prefix, &aliases, true, false);
    assert!(
        amb.is_err(),
        "pure-hex alias colliding with another room's fingerprint prefix must be rejected as ambiguous, got: {amb:?}"
    );
    state
        .set_contact(&room.id().to_hex(), "r16room", None, None)
        .unwrap();

    // 5. Tampered cached public keys are rejected on read!
    {
        let conn = rusqlite::Connection::open(home.join("state.db")).unwrap();
        let bad_pk = vec![0xEEu8; plica_protocol::ML_KEM_768_PK_LEN];
        conn.execute(
            "UPDATE rooms SET public_key = ?1 WHERE room_id = ?2",
            rusqlite::params![bad_pk, room2.id().to_hex()],
        )
        .unwrap();
    }
    assert!(
        state.get_room_record(&room2.id()).is_err(),
        "get_room_record must reject tampered cached public_key"
    );
    assert!(
        state.list_rooms().is_err(),
        "list_rooms must match single-record validation and reject tampered cached public_key"
    );
    // Clean up intentionally corrupted `room2` so subsequent CLI `open` resolves valid rooms cleanly!
    {
        let conn = rusqlite::Connection::open(home.join("state.db")).unwrap();
        conn.execute(
            "DELETE FROM rooms WHERE room_id = ?1",
            rusqlite::params![room2.id().to_hex()],
        )
        .unwrap();
    }

    // 6. `for_each_log_row` rejects `last_n > 100_000` explicitly
    let err_last = state.for_each_log_row(
        &room.id(),
        None,
        None,
        false,
        Some(100_001),
        |_, _, _, _, _| Ok(()),
    );
    assert!(
        err_last.is_err(),
        "for_each_log_row must reject --last > 100_000 explicitly"
    );

    // 7. Cross-backend pending op blocks overwrite from another backend
    {
        let conn = rusqlite::Connection::open(home.join("state.db")).unwrap();
        let acct = plica_client::keystore::room_secret_account(&room.id().to_hex());
        conn.execute(
            "INSERT OR REPLACE INTO pending_cred_ops (account, op_kind, entity_kind, entity_id, existed_before, keystore_backend)
             VALUES (?1, 'delete', 'room', ?2, 1, 'keychain')",
            rusqlite::params![acct, room.id().to_hex()],
        )
        .unwrap();
    }
    let cross_err = state.save_room_private(&room, &ks);
    assert!(
        cross_err.is_err(),
        "saving room under file backend while keychain backend has a pending op must fail"
    );
    // Clean up pending op so CLI test can open the room cleanly
    {
        let conn = rusqlite::Connection::open(home.join("state.db")).unwrap();
        conn.execute("DELETE FROM pending_cred_ops", []).unwrap();
    }
    drop(state);

    // Run piped `plica open`: send one valid line, then failing `/identity`, then a line that MUST NOT be sent!
    let plica_bin = env!("CARGO_BIN_EXE_plica");
    let mut child = Command::new(plica_bin)
        .args(["open", "r16room", "alice"])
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
            .write_all(
                b"sent-before-bad-id\n/identity nonexistent_id_12345\nmust-not-send-after-bad-id\n",
            )
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .expect("piped open must exit promptly")
        .unwrap();
    assert!(
        !output.status.success(),
        "piped open with failed /identity must exit non-zero; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let ro = LocalState::open_readonly(&home).unwrap().unwrap();
    let mut archived_texts = Vec::new();
    ro.for_each_log_row(&room.id(), None, None, true, None, |_, _, _, _, text| {
        archived_texts.push(text.to_string());
        Ok(())
    })
    .unwrap();
    assert!(
        archived_texts.iter().any(|t| t == "sent-before-bad-id"),
        "message before failed /identity should have been sent: {archived_texts:?}"
    );
    assert!(
        !archived_texts
            .iter()
            .any(|t| t == "must-not-send-after-bad-id"),
        "message AFTER failed /identity must NEVER be sent under old identity: {archived_texts:?}"
    );

    // 8. Legacy pre-migration schema without `keystore_backend` works in `open_readonly`
    let legacy_home = home.join("legacy");
    std::fs::create_dir_all(&legacy_home).unwrap();
    {
        let conn = rusqlite::Connection::open(legacy_home.join("state.db")).unwrap();
        conn.execute_batch(
            "CREATE TABLE identities (
                identity_id TEXT PRIMARY KEY,
                sign_pk BLOB NOT NULL,
                inbox_pk BLOB NOT NULL,
                inbox_room_id TEXT NOT NULL,
                public_card BLOB,
                has_private INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE rooms (
                room_id TEXT PRIMARY KEY,
                public_key BLOB NOT NULL,
                has_private INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE contacts (
                target_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                preferred_relay TEXT,
                default_ttl TEXT
             );
             CREATE TABLE messages (
                room_id TEXT NOT NULL,
                message_digest BLOB NOT NULL,
                message_id TEXT NOT NULL,
                identity_id TEXT NOT NULL,
                timestamp_us INTEGER NOT NULL,
                received_at_us INTEGER NOT NULL,
                plaintext BLOB NOT NULL,
                text TEXT NOT NULL,
                PRIMARY KEY (room_id, message_digest)
             );",
        )
        .unwrap();
    }
    let legacy_ro = LocalState::open_readonly(&legacy_home)
        .expect("open_readonly must tolerate legacy schema without keystore_backend")
        .unwrap();
    assert!(legacy_ro.list_rooms().unwrap().is_empty());
    assert!(legacy_ro.list_identities().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&home);
    relay.shutdown_and_wait().await;
}

/// Round 17 regression tests covering audit findings #01, #02, #03, #07, #08, #14, #15, #19, #20:
/// - #01: Piped `plica open` immediately halts on invalid UTF-8, 16,385B line, multiline overflow,
///        disabled `/editor` inside `/begin`, and `/quote` miss — NEVER sending trailing sentinel text!
/// - #02: Send-only room with piped `hello\n/clear 1\n/quit\n` exits promptly (zero ABBA deadlock).
/// - #03: Altered ML-KEM tail byte (`z`) or missing-DB-row conflicting seed import is rejected
///        without overwriting existing keystore secret; identical seed repairs DB row safely.
/// - #07: `write_server_response` and `WireRecord::encode_into` reject `payload_discarded` records.
/// - #08: Strict ASCII digits for port (`+7443`), RFC 3339 (`+1`), and bare trailing CR in Armor.
/// - #14: Missing `public_card` backfilled on re-import; corrupted Room key rejected in `list_rooms`.
/// - #15: 64-hex alias, whitespace-padded alias, invalid contact relay, and duplicate identity flags rejected.
/// - #19/#20: `for_each_log_row` with `last_n` uses zero `TEMP B-TREE` sort & matches exact order;
///            `export_archive_atomic_filtered` slices by `--since` / `--until`.
#[tokio::test]
async fn round17_piped_abort_clear_deadlock_seed_guard_parsers_log_plan_and_archive_slice() {
    use plica_relay::wire::write_server_response;
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    // #07: Discarded record cannot be encoded into a corrupt wire frame!
    let disc = WireRecord::discarded(1, 1000, 128);
    let mut enc_buf = Vec::new();
    assert!(
        disc.encode_into(&mut enc_buf).is_err(),
        "WireRecord::encode_into must reject payload_discarded records"
    );
    let mut wire_sink = Vec::new();
    let bad_resp = ServerResponse::ReadResult(ReadResultResp {
        status: READ_STATUS_BOUNDARY,
        next_cursor: 1,
        required_bytes: 0,
        blocked_sequence: None,
        records: vec![disc],
    });
    assert!(
        write_server_response(&mut wire_sink, &bad_resp)
            .await
            .is_err(),
        "write_server_response must reject ReadResult containing payload_discarded"
    );
    assert!(
        wire_sink.is_empty(),
        "write_server_response must write 0 bytes when rejecting payload_discarded"
    );

    // #08: Strict numeric & framing parsers
    assert!(plica_relay_client::normalize_relay_endpoint("127.0.0.1:+7443").is_err());
    assert!(plica_relay_client::normalize_relay_endpoint("[::1]:+7443").is_err());
    assert!(parse_time_filter_us("2026-+1-02T10:12:00Z").is_err());
    let sample_room = Room::generate().unwrap();
    let mut bare_cr_armor = export_room_private(&sample_room);
    bare_cr_armor.pop(); // remove final '\n'
    bare_cr_armor.push('\r'); // bare trailing CR without LF
    assert!(
        parse_armor(&bare_cr_armor).is_err(),
        "parse_armor must reject bare trailing CR without LF"
    );

    let (relay, ep, pin) = spawn_test_relay().await;
    let home = std::env::temp_dir().join(format!(
        "plica-r17-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    let mut state = LocalState::open(&home).unwrap();
    let alice = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let send_only_room = Room::generate().unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state.save_room_private(&room, &ks).unwrap();
    state.save_room_public(&send_only_room.to_public()).unwrap();
    state
        .set_contact(&alice.id().to_hex(), "alice", None, None)
        .unwrap();
    state
        .set_contact(&room.id().to_hex(), "r17room", None, None)
        .unwrap();
    state
        .set_contact(&send_only_room.id().to_hex(), "r17sendonly", None, None)
        .unwrap();
    let cfg = format!(
        "default_relay = \"{ep}\"\ndefault_ttl = \"1h\"\n[relays.\"{ep}\"]\npin = \"{}\"\n",
        hex::encode(pin)
    );
    std::fs::write(home.join("config.toml"), cfg).unwrap();

    // #03a: Room seed with altered last byte (ML-KEM implicit-rejection `z`, same public key!) MUST be rejected!
    let mut altered_room_seed = *room.private_seed();
    altered_room_seed[63] ^= 0x01;
    let altered_room = Room::from_seed(altered_room_seed);
    assert_eq!(altered_room.public_key(), room.public_key());
    assert!(
        state.save_room_private(&altered_room, &ks).is_err(),
        "importing Room with altered seed tail byte must be rejected instead of overwriting keystore"
    );
    assert_eq!(
        state
            .load_room_private(&room.id(), &ks)
            .unwrap()
            .private_seed(),
        room.private_seed(),
        "original Room private seed must remain intact"
    );

    // #03b: Identity with missing DB row while keystore still holds original seed:
    //       conflicting inbox seed MUST be rejected; identical seed MUST succeed & repair DB row!
    let orig_seed = alice.to_combined_seed();
    let mut conflicting_id_seed = orig_seed;
    conflicting_id_seed[95] ^= 0xFF;
    let conflicting_id = Identity::from_combined_seed(&conflicting_id_seed);
    {
        let raw = rusqlite::Connection::open(home.join("state.db")).unwrap();
        raw.execute(
            "DELETE FROM identities WHERE identity_id = ?1",
            rusqlite::params![alice.id().to_hex()],
        )
        .unwrap();
    }
    assert!(
        state.save_identity_private(&conflicting_id, &ks).is_err(),
        "importing conflicting inbox seed when DB row is missing must NOT overwrite existing keystore seed"
    );
    // Identical seed repairs missing DB row cleanly without overwriting keystore!
    state.save_identity_private(&alice, &ks).unwrap();
    assert_eq!(
        state
            .load_identity_private(&alice.id(), &ks)
            .unwrap()
            .to_combined_seed(),
        orig_seed
    );

    // #14: Missing `public_card` backfilled by matching `save_identity_public`; corrupted Room fails `list_rooms`
    let bob = Identity::generate().unwrap();
    let bob_card = bob.to_public_card().unwrap();
    state.save_identity_public(&bob_card).unwrap();
    {
        let raw = rusqlite::Connection::open(home.join("state.db")).unwrap();
        raw.execute(
            "UPDATE identities SET public_card = NULL WHERE identity_id = ?1",
            rusqlite::params![bob.id().to_hex()],
        )
        .unwrap();
    }
    assert!(
        !state
            .get_identity_record(&bob.id())
            .unwrap()
            .unwrap()
            .has_verified_card
    );
    state.save_identity_public(&bob_card).unwrap();
    assert!(
        state
            .get_identity_record(&bob.id())
            .unwrap()
            .unwrap()
            .has_verified_card,
        "re-importing matching verified public_card must backfill missing public_card column"
    );

    // #15: Contact alias validation (no 64-hex spoofing, no leading/trailing whitespace, valid relay)
    assert!(
        state
            .set_contact(&room.id().to_hex(), &bob.id().to_hex(), None, None)
            .is_err()
    );
    assert!(
        state
            .set_contact(&room.id().to_hex(), " padded ", None, None)
            .is_err()
    );
    assert!(
        state
            .set_contact(
                &room.id().to_hex(),
                "okname",
                Some("not-a-relay".into()),
                None
            )
            .is_err()
    );

    // #19 + #20: `for_each_log_row` with `last_n` has exact ordering on duplicate timestamps + archive `--since/--until`
    let mut ts_msgs = Vec::new();
    for (idx, ts) in [1000u64, 2000, 2000, 3000, 4000].into_iter().enumerate() {
        let (v, _) =
            create_and_seal_message(&alice, &room.to_public(), ts, &format!("m{idx}")).unwrap();
        ts_msgs.push((v, 5000 + idx as u64));
    }
    state
        .commit_batch_and_cursor(&room.id(), &ep, 5, &ts_msgs)
        .unwrap();
    let mut last3_ts = Vec::new();
    state
        .for_each_log_row(&room.id(), None, None, false, Some(3), |_, _, _, _, t| {
            last3_ts.push(t.to_string());
            Ok(())
        })
        .unwrap();
    assert_eq!(last3_ts, vec!["m2", "m3", "m4"]);
    let mut last3_recv = Vec::new();
    state
        .for_each_log_row(&room.id(), None, None, true, Some(3), |_, _, _, _, t| {
            last3_recv.push(t.to_string());
            Ok(())
        })
        .unwrap();
    assert_eq!(last3_recv, vec!["m2", "m3", "m4"]);
    // Export filtered time slice `[2000, 3000]` -> should contain ONLY m1, m2, m3 (3 entries)!
    let slice_path = home.join("slice.archive");
    let exported = state
        .export_archive_atomic_filtered(
            &slice_path,
            Some(&room.id()),
            Some(2000),
            Some(3000),
            false,
        )
        .unwrap();
    assert_eq!(exported, 3);
    let parsed_slice = read_archive(std::fs::File::open(&slice_path).unwrap()).unwrap();
    let slice_texts: Vec<String> = parsed_slice.into_iter().map(|m| m.text).collect();
    assert_eq!(slice_texts, vec!["m1", "m2", "m3"]);

    // Verify `EXPLAIN QUERY PLAN` for our boundary-key log query has NO `TEMP B-TREE FOR ORDER BY`!
    {
        let raw = rusqlite::Connection::open(home.join("state.db")).unwrap();
        let mut plan = String::new();
        let mut stmt = raw
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT identity_id, message_id, timestamp_us, received_at_us, text_utf8
                 FROM messages
                 WHERE room_id = ?1 AND received_at_us >= ?2 AND received_at_us <= ?3
                   AND (received_at_us > ?2 OR rowid >= ?4)
                 ORDER BY received_at_us ASC, rowid ASC LIMIT 100",
            )
            .unwrap();
        let mut rows = stmt
            .query(rusqlite::params![room.id().to_hex(), 0i64, i64::MAX, 0i64])
            .unwrap();
        while let Some(r) = rows.next().unwrap() {
            plan.push_str(&r.get::<_, String>(3).unwrap());
            plan.push('\n');
        }
        assert!(
            !plan.contains("USE TEMP B-TREE FOR ORDER BY"),
            "boundary-key log query must NOT use TEMP B-TREE FOR ORDER BY; plan:\n{plan}"
        );
    }

    drop(state);

    let plica_bin = env!("CARGO_BIN_EXE_plica");

    // #02: Send-only room with piped `hello\n/clear 1\n/quit\n` MUST NOT deadlock!
    let mut clear_child = Command::new(plica_bin)
        .args(["open", "r17sendonly", "alice"])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = clear_child.stdin.take().unwrap();
        stdin
            .write_all(b"hello-clear-test\n/clear 1\n/quit\n")
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let clear_out = tokio::time::timeout(Duration::from_secs(5), clear_child.wait_with_output())
        .await
        .expect("send + `/clear 1` must exit promptly without ABBA deadlock!")
        .unwrap();
    assert!(
        clear_out.status.success(),
        "send + `/clear 1` must succeed; stderr={}",
        String::from_utf8_lossy(&clear_out.stderr)
    );
    let clear_stdout = String::from_utf8_lossy(&clear_out.stdout);
    let matches_count = clear_stdout
        .lines()
        .filter(|l| l.ends_with("\thello-clear-test"))
        .count();
    assert_eq!(
        matches_count, 2,
        "expected 1 send echo + 1 `/clear 1` history line; stdout={clear_stdout}"
    );

    // #01: Every piped error MUST immediately halt so trailing sentinel is NEVER sent!
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("invalid_utf8", b"\xff\xfe\nsentinel-utf8\n".to_vec()),
        ("line_16385", {
            let mut v = vec![b'x'; 16_385];
            v.extend_from_slice(b"\nsentinel-16385\n");
            v
        }),
        ("multiline_overflow", {
            let mut v = b"/begin\n".to_vec();
            v.extend_from_slice(&vec![b'a'; 10_000]);
            v.push(b'\n');
            v.extend_from_slice(&vec![b'b'; 10_000]);
            v.extend_from_slice(b"\n/end\nsentinel-ml-overflow\n");
            v
        }),
        (
            "multiline_disabled_editor",
            b"/begin\ndraft-must-not-send\n/editor\n/end\nsentinel-editor\n".to_vec(),
        ),
        (
            "quote_miss",
            b"/quote ffffffffffff\nsentinel-quote\n".to_vec(),
        ),
    ];
    for (label, input_bytes) in cases {
        let mut child = Command::new(plica_bin)
            .args(["open", "r17sendonly", "alice"])
            .env("PLICA_HOME", &home)
            .env("PLICA_KEYSTORE", "file")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(&input_bytes).await.unwrap();
            stdin.shutdown().await.unwrap();
        }
        let out = tokio::time::timeout(Duration::from_secs(10), child.wait_with_output())
            .await
            .expect("piped error case must exit promptly")
            .unwrap();
        assert!(!out.status.success(), "case '{label}' must exit non-zero");
    }

    // Assert NONE of the sentinels or aborted drafts were ever archived locally OR uploaded to Relay!
    let ro = LocalState::open_readonly(&home).unwrap().unwrap();
    let mut sendonly_texts = Vec::new();
    ro.for_each_log_row(
        &send_only_room.id(),
        None,
        None,
        true,
        None,
        |_, _, _, _, t| {
            sendonly_texts.push(t.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        sendonly_texts,
        vec!["hello-clear-test"],
        "no trailing sentinel or aborted draft may be committed after piped errors: {sendonly_texts:?}"
    );
    let mut conn = RelayConnection::connect(&ep, Some(pin), 100_000)
        .await
        .unwrap();
    let relay_recs = conn
        .read(send_only_room.id().0, 0, DIR_FORWARD, 256 * 1024)
        .await
        .unwrap();
    assert_eq!(
        relay_recs.records.len(),
        1,
        "Relay must contain ONLY the 1 valid message from `/clear 1` test, zero leaked sentinels"
    );

    // #15 CLI check: passing BOTH positional identity and `-i` is rejected!
    let dup_id_out = Command::new(plica_bin)
        .args(["send", "r17sendonly", "alice", "-i", "alice"])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap();
    assert!(
        !dup_id_out.status.success(),
        "passing both positional identity and --identity must fail"
    );

    let _ = std::fs::remove_dir_all(&home);
    relay.shutdown_and_wait().await;
}

/// Round 18 audit regression suite:
/// - P1 #2: `/quote` emits public 12-char short fingerprint, NEVER leaking local contact aliases.
/// - P1 #3: Streaming private SQLite staging DB archive import restores multi-batch archives with
///          O(1) RAM, atomically rejects tampered trailers, and leaves zero `.archive-import.tmp.*` files.
/// - P2 #7: `export_archive_atomic` cryptographically re-verifies every stored message and refuses
///          to overwrite an existing backup (even with `--force`) when DB corruption is detected.
/// - P1 #4: `remove_identity` / `remove_room` records `keystore_backend` + `keystore_namespace`
///          and refuses deletion when the active keystore lacks the matching seed.
/// - P2/Polish: public-key room without identity reports `access=no-access`; `/begin /end` preserves
///          `/cancel` literally; `resolve_known_id` does not verify unrelated corrupted rows.
#[tokio::test]
async fn round18_quote_privacy_streaming_archive_strict_delete_and_access_label() {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let (relay, ep, pin) = spawn_test_relay().await;
    let relay_arg = format!("{ep}#{}", hex::encode(pin));
    let home = std::env::temp_dir().join(format!("plica-r18-{}", current_unix_us()));
    let _ = std::fs::remove_dir_all(&home);

    let mut state = LocalState::open(&home).unwrap();
    let ks = FileKeyStore::new(home.join("keys")).unwrap();
    let alice = Identity::generate().unwrap();
    let bob = Identity::generate().unwrap();
    let room = Room::generate().unwrap();
    let pub_only_room = Room::generate().unwrap();
    state.save_identity_private(&alice, &ks).unwrap();
    state
        .save_identity_public(&bob.to_public_card().unwrap())
        .unwrap();
    state.save_room_private(&room, &ks).unwrap();
    state.save_room_public(&pub_only_room.to_public()).unwrap();

    // Give Bob a sensitive local contact alias/note and verify `/quote` NEVER leaks it!
    state
        .set_contact(&bob.id().to_hex(), "SecretLocalBossNote", None, None)
        .unwrap();
    state
        .set_contact(
            &room.id().to_hex(),
            "r18room",
            Some(relay_arg.clone()),
            None,
        )
        .unwrap();
    state
        .set_contact(
            &pub_only_room.id().to_hex(),
            "r18pubonly",
            Some(relay_arg.clone()),
            None,
        )
        .unwrap();
    state
        .set_contact(&alice.id().to_hex(), "alice", None, None)
        .unwrap();

    let (bob_msg, _) = create_and_seal_message(
        &bob,
        &room.to_public(),
        1_700_000_100_000_000,
        "hello from bob",
    )
    .unwrap();
    state
        .insert_message_if_new(&bob_msg, 1_700_000_100_000_000)
        .unwrap();

    let plica_bin = env!("CARGO_BIN_EXE_plica");

    // 1. P1 #2: `/quote` with `--alias` MUST use Bob's public 12-char short fingerprint, NOT local alias!
    //    AND `/begin /end` MUST preserve `/cancel` literally until exact `/end`!
    let mut child = Command::new(plica_bin)
        .args(["open", "r18room", "alice", "--alias", "-R", &relay_arg])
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
            .write_all(b"/quote 1\nnoted\n/end\n/begin /end\n/cancel\nkeep-me\n/end\n/quit\n")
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
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut sent_texts = Vec::new();
    state
        .for_each_log_row(&room.id(), None, None, true, None, |_, _, _, _, t| {
            sent_texts.push(t.to_string());
            Ok(())
        })
        .unwrap();
    let bob_short = &bob.id().to_hex()[..12];
    assert!(
        sent_texts
            .iter()
            .any(|t| t.starts_with(&format!("> {bob_short}:\n> hello from bob\nnoted"))),
        "quoted text must use public short fingerprint; got {sent_texts:?}"
    );
    assert!(
        !sent_texts.iter().any(|t| t.contains("SecretLocalBossNote")),
        "local contact alias MUST NEVER leak into outgoing quoted message! got {sent_texts:?}"
    );
    assert!(
        sent_texts.iter().any(|t| t == "/cancel\nkeep-me"),
        "`/begin /end` custom verbatim marker must preserve `/cancel` literally! got {sent_texts:?}"
    );

    // 2. Public-key room opened WITHOUT identity MUST report `access=no-access` (NOT `send-only`)!
    let mut na_child = Command::new(plica_bin)
        .args(["open", "r18pubonly", "-R", &relay_arg])
        .env("PLICA_HOME", &home)
        .env("PLICA_KEYSTORE", "file")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = na_child.stdin.take().unwrap();
        stdin.write_all(b"/status\n/quit\n").await.unwrap();
        stdin.shutdown().await.unwrap();
    }
    let na_out = tokio::time::timeout(Duration::from_secs(10), na_child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(na_out.status.success());
    let na_err = String::from_utf8_lossy(&na_out.stderr);
    assert!(
        na_err.contains("access=no-access"),
        "public-key room without signing identity must report access=no-access; stderr={na_err}"
    );

    // 3. P1 #3 & P2 #7: Streaming staging DB archive import + export re-verification!
    let export_path = home.join("r18-backup.plica");
    let exported = state
        .export_archive_atomic(&export_path, Some(&room.id()))
        .unwrap();
    assert_eq!(exported, 3);

    // Import into a brand-new home via streaming SQLite staging DB
    let home2 = std::env::temp_dir().join(format!("plica-r18-restore-{}", current_unix_us()));
    let _ = std::fs::remove_dir_all(&home2);
    let mut state2 = LocalState::open(&home2).unwrap();
    let raw_archive = std::fs::read(&export_path).unwrap();
    // Tampered trailer MUST import 0 rows and leave no `.archive-import.tmp.*` files behind!
    let mut bad_archive = raw_archive.clone();
    let last_idx = bad_archive.len() - 1;
    bad_archive[last_idx] ^= 0xff;
    assert!(
        state2
            .import_archive_atomic(&bad_archive[..], 1_700_000_200_000_000)
            .is_err()
    );
    let mut c0 = 0usize;
    state2
        .for_each_log_row(&room.id(), None, None, true, None, |_, _, _, _, _| {
            c0 += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(c0, 0);
    let leftover_tmp: Vec<_> = std::fs::read_dir(&home2)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .contains(".archive-import.tmp.")
        })
        .collect();
    assert!(
        leftover_tmp.is_empty(),
        "staging temp DB must be cleaned up on error"
    );

    let (total, added) = state2
        .import_archive_atomic(&raw_archive[..], 1_700_000_200_000_000)
        .unwrap();
    assert_eq!((total, added), (3, 3));
    let mut c3 = 0usize;
    state2
        .for_each_log_row(&room.id(), None, None, true, None, |_, _, _, _, _| {
            c3 += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(c3, 3);

    // Corrupt a stored message's `text_utf8` in `state2` -> export with `--force` MUST fail AND
    // preserve the existing good `export_path` untouched!
    {
        let raw_conn = rusqlite::Connection::open(home2.join("state.db")).unwrap();
        raw_conn
            .execute("UPDATE messages SET text_utf8 = 'tampered-row'", [])
            .unwrap();
    }
    let before_bytes = std::fs::read(&export_path).unwrap();
    assert!(
        state2
            .export_archive_atomic_with_force(&export_path, Some(&room.id()), true)
            .is_err(),
        "export MUST fail cryptographic re-verification on corrupted DB row"
    );
    assert_eq!(
        std::fs::read(&export_path).unwrap(),
        before_bytes,
        "failed export --force MUST NOT overwrite existing backup file"
    );

    // 4. P1 #4: Strict private deletion refuses when seed is absent from active keystore!
    let victim = Identity::generate().unwrap();
    state.save_identity_private(&victim, &ks).unwrap();
    let victim_rec = state.get_identity_record(&victim.id()).unwrap().unwrap();
    assert_eq!(victim_rec.keystore_backend.as_deref(), Some("file"));
    assert_eq!(victim_rec.keystore_namespace.as_deref(), Some("file"));
    // Simulate legacy/moved keystore where the seed file is not in the active keystore
    let seed_file = home
        .join("keys")
        .join(format!("identity_{}.seed", victim.id().to_hex()));
    let saved_seed = std::fs::read(&seed_file).unwrap();
    std::fs::remove_file(&seed_file).unwrap();
    assert!(
        state.remove_identity(&victim.id(), &ks, true).is_err(),
        "normal private delete MUST refuse when seed is absent from active keystore"
    );
    assert!(
        state.get_identity_record(&victim.id()).unwrap().is_some(),
        "identity DB row must remain intact when private seed is not found during delete"
    );
    // Restore seed -> normal delete verifies match and succeeds cleanly!
    std::fs::write(&seed_file, &saved_seed).unwrap();
    assert!(state.remove_identity(&victim.id(), &ks, true).unwrap());
    assert!(state.get_identity_record(&victim.id()).unwrap().is_none());
    assert!(!seed_file.exists());

    // 5. Indexed `resolve_known_id` resolves valid target WITHOUT choking on an unrelated corrupted row!
    let corrupted_other = Room::generate().unwrap();
    state
        .save_room_public(&corrupted_other.to_public())
        .unwrap();
    {
        let raw_conn = rusqlite::Connection::open(home.join("state.db")).unwrap();
        raw_conn
            .execute(
                "UPDATE rooms SET public_key = X'deadbeef' WHERE room_id = ?1",
                rusqlite::params![corrupted_other.id().to_hex()],
            )
            .unwrap();
    }
    let aliases = state.load_contacts().unwrap();
    assert_eq!(
        state
            .resolve_known_id("r18room", &aliases, true, false)
            .unwrap(),
        room.id().to_hex()
    );
    let room_prefix = &room.id().to_hex()[..8];
    assert_eq!(
        state
            .resolve_known_id(room_prefix, &aliases, true, false)
            .unwrap(),
        room.id().to_hex()
    );

    let _ = std::fs::remove_dir_all(&home);
    let _ = std::fs::remove_dir_all(&home2);
    relay.shutdown_and_wait().await;
}

#[cfg(unix)]
#[test]
fn private_export_checks_permissions_and_import_accepts_a_pipe() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let home = std::env::temp_dir().join(format!("plica-key-pipe-{}", std::process::id()));
    std::fs::create_dir(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cli = |profile: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_plica"));
        cmd.env("PLICA_HOME", home.join(profile))
            .env("PLICA_KEYSTORE", "file");
        cmd
    };
    for kind in ["room", "identity"] {
        let created = cli("src").args([kind, "new"]).output().unwrap();
        assert!(created.status.success());
        let text = String::from_utf8(created.stdout).unwrap();
        let id = text.split_whitespace().next().unwrap();
        let args = ["export", id, "--private"];
        let path = home.join("unsafe");
        let f = std::fs::File::create(&path).unwrap();
        f.set_permissions(std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let rejected = cli("src").args(args).stdout(f).output().unwrap();
        assert!(!rejected.status.success());
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
        let exported = cli("src").args(args).output().unwrap();
        assert!(exported.status.success());
        let mut child = cli("dst")
            .args(["import", "-"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&exported.stdout)
            .unwrap();
        assert!(child.wait().unwrap().success());
        let imported = cli("dst").args(args).output().unwrap();
        assert!(imported.status.success());
        assert!(imported.stdout == exported.stdout);
    }
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn cli_option_b_unified_commands_and_config_keystore() {
    use std::process::Command;

    let base = std::env::temp_dir().join(format!("plica-optb-cli-{}", current_unix_us()));
    let home_a = base.join("a");
    let home_b = base.join("b");
    std::fs::create_dir_all(&home_a).unwrap();
    std::fs::create_dir_all(&home_b).unwrap();

    // Configure keystore = "file" purely via config.toml (NO PLICA_KEYSTORE env var!)
    std::fs::write(home_a.join("config.toml"), "keystore = \"file\"\n").unwrap();
    std::fs::write(home_b.join("config.toml"), "keystore = \"file\"\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_plica");
    let run_cli = |home: &std::path::Path, args: &[&str]| {
        Command::new(bin)
            .args(args)
            .env("PLICA_HOME", home)
            .env_remove("PLICA_KEYSTORE")
            .output()
            .unwrap()
    };

    // 1. Create identity & room with inline alias + relay + ttl
    let id_out = run_cli(&home_a, &["id", "new", "me", "-R", "127.0.0.1:7443"]);
    assert!(
        id_out.status.success(),
        "{}",
        String::from_utf8_lossy(&id_out.stderr)
    );
    let me_id = String::from_utf8(id_out.stdout).unwrap().trim().to_string();
    assert_eq!(me_id.len(), 64);

    let room_out = run_cli(
        &home_a,
        &["room", "new", "family", "-R", "127.0.0.1:7443", "-t", "7d"],
    );
    assert!(
        room_out.status.success(),
        "{}",
        String::from_utf8_lossy(&room_out.stderr)
    );
    let room_id = String::from_utf8(room_out.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(room_id.len(), 64);

    // 2. Piped `plica ls` outputs canonical 6-column TSV
    let ls_out = run_cli(&home_a, &["ls"]);
    assert!(ls_out.status.success());
    let ls_txt = String::from_utf8(ls_out.stdout).unwrap();
    let lines: Vec<&str> = ls_txt.lines().collect();
    assert_eq!(lines.len(), 2, "got: {ls_txt}");
    assert_eq!(
        lines[0],
        format!("identity\t{me_id}\tprivate\tme\t127.0.0.1:7443\t-")
    );
    assert_eq!(
        lines[1],
        format!("room\t{room_id}\tread-write\tfamily\t127.0.0.1:7443\t7d")
    );

    // 3. `plica ls -r` filters rooms only; `--pretty` renders human grouped view
    let ls_r = run_cli(&home_a, &["ls", "-r"]);
    assert!(ls_r.status.success());
    assert_eq!(String::from_utf8(ls_r.stdout).unwrap().lines().count(), 1);
    let ls_pretty = run_cli(&home_a, &["ls", "--pretty"]);
    assert!(ls_pretty.status.success());
    let pretty_txt = String::from_utf8(ls_pretty.stdout).unwrap();
    assert!(pretty_txt.contains("Identities:") && pretty_txt.contains("Rooms:"));

    // 4. `plica rename` preserves relay & ttl; `plica set` updates & clears cleanly
    assert!(
        run_cli(&home_a, &["rename", "family", "home"])
            .status
            .success()
    );
    let ls_after_rename = String::from_utf8(run_cli(&home_a, &["ls", "-r"]).stdout).unwrap();
    assert_eq!(
        ls_after_rename.trim(),
        format!("room\t{room_id}\tread-write\thome\t127.0.0.1:7443\t7d")
    );
    assert!(
        run_cli(&home_a, &["set", "home", "--clear-ttl"])
            .status
            .success()
    );
    let ls_after_clear = String::from_utf8(run_cli(&home_a, &["ls", "-r"]).stdout).unwrap();
    assert_eq!(
        ls_after_clear.trim(),
        format!("room\t{room_id}\tread-write\thome\t127.0.0.1:7443\t-")
    );

    // 5. Unified `plica export` & `plica import` auto-detect identity vs room
    let exp_id = run_cli(&home_a, &["export", "me"]);
    assert!(exp_id.status.success());
    let id_pub_file = base.join("me.pub");
    std::fs::write(&id_pub_file, &exp_id.stdout).unwrap();

    let exp_room = run_cli(&home_a, &["export", "home"]);
    assert!(exp_room.status.success());
    let room_pub_file = base.join("home.pub");
    std::fs::write(&room_pub_file, &exp_room.stdout).unwrap();

    // Invalid relay on import must fail cleanly WITHOUT importing the credential
    let bad_imp = run_cli(
        &home_b,
        &[
            "import",
            id_pub_file.to_str().unwrap(),
            "alice",
            "-R",
            "bad-relay",
        ],
    );
    assert!(!bad_imp.status.success());
    assert!(run_cli(&home_b, &["ls"]).stdout.is_empty());

    assert!(
        run_cli(&home_b, &["import", id_pub_file.to_str().unwrap(), "alice"])
            .status
            .success()
    );
    assert!(
        run_cli(
            &home_b,
            &[
                "import",
                room_pub_file.to_str().unwrap(),
                "shared",
                "-R",
                "127.0.0.1:7443"
            ]
        )
        .status
        .success()
    );
    let b_ls = String::from_utf8(run_cli(&home_b, &["ls"]).stdout).unwrap();
    assert!(b_ls.contains(&format!("identity\t{me_id}\tpublic\talice\t-\t-")));
    assert!(b_ls.contains(&format!(
        "room\t{room_id}\tsend-only\tshared\t127.0.0.1:7443\t-"
    )));

    // 6. Invalid PLICA_KEYSTORE env overrides config.toml and fails explicitly
    let bad_ks = Command::new(bin)
        .args(["id", "new"])
        .env("PLICA_HOME", &home_b)
        .env("PLICA_KEYSTORE", "nope")
        .output()
        .unwrap();
    assert!(!bad_ks.status.success());

    let _ = std::fs::remove_dir_all(&base);
}
