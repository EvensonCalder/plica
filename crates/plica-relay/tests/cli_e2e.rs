use std::time::{SystemTime, UNIX_EPOCH};
use tokio::process::Command;

fn unique_tag() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

/// Round 15 CLI regression test for `plica-relay`:
/// 1. Refuses to start when only one half of the default TLS cert/key pair exists
///    (never silently regenerates and rotates the client-trusted TLS pin).
/// 2. Handles Unix `SIGTERM` cleanly via graceful `shutdown_and_wait()` (exit code 0).
#[tokio::test]
async fn relay_cli_rejects_incomplete_tls_pair_and_handles_sigterm_gracefully() {
    let base = std::env::temp_dir().join(format!("plica-relay-cli-r15-{}", unique_tag()));
    std::fs::create_dir_all(&base).unwrap();

    let relay_bin = env!("CARGO_BIN_EXE_plica-relay");

    // 1. Orphan cert.pem without key.pem -> refuse startup with explicit error
    let broken_db = base.join("broken-tls.db");
    let orphan_cert = broken_db.with_extension("cert.pem");
    std::fs::write(&orphan_cert, b"-----BEGIN CERTIFICATE-----\norphan\n").unwrap();
    let out = Command::new(relay_bin)
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--db",
            broken_db.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !out.status.success(),
        "relay must refuse to start with incomplete cert/key pair"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("incomplete default TLS key pair"),
        "expected incomplete TLS key pair error, got: {stderr}"
    );
    assert!(
        !broken_db.with_extension("key.pem").exists(),
        "relay must not silently generate a new key.pem over an incomplete pair"
    );

    // 2. Unix SIGTERM triggers graceful shutdown (exit code 0)
    #[cfg(unix)]
    {
        use std::process::Stdio;
        use std::time::Duration;

        let term_db = base.join("sigterm.db");
        let child = Command::new(relay_bin)
            .args([
                "serve",
                "--listen",
                "127.0.0.1:0",
                "--db",
                term_db.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(350)).await;
        let pid = child.id().expect("relay pid");
        let kill_status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("invoke kill -TERM");
        assert!(kill_status.success(), "kill -TERM failed");

        let term_out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .expect("plica-relay must shut down gracefully on SIGTERM")
            .unwrap();
        assert!(
            term_out.status.success(),
            "plica-relay should exit 0 on graceful SIGTERM shutdown, stderr={}",
            String::from_utf8_lossy(&term_out.stderr)
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}
