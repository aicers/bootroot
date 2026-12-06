#![cfg(unix)]

mod support;

use std::process::Command;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;

#[tokio::test]
#[allow(clippy::too_many_lines)] // Exercises both commands through the same isolated fixture.
async fn status_and_rotate_apply_recorded_and_flag_profiles_without_rewriting_state() {
    bootroot::tls::install_crypto_provider();
    let library_groups = rustls::crypto::CryptoProvider::get_default()
        .unwrap()
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect::<Vec<_>>();
    for command in ["status", "rotate"] {
        for recorded in [false, true] {
            for flag in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let bin = directory.path().join("bin");
                std::fs::create_dir(&bin).unwrap();
                support::write_fake_docker(&bin).unwrap();
                std::fs::create_dir(directory.path().join("secrets")).unwrap();
                std::fs::write(
                    directory.path().join("docker-compose.yml"),
                    "services: {}\n",
                )
                .unwrap();
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("https://{}", listener.local_addr().unwrap());
                let mut task = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut acceptor = rustls::server::Acceptor::default();
                    loop {
                        let mut bytes = [0; 8192];
                        let size = stream.read(&mut bytes).await.unwrap();
                        assert_ne!(size, 0);
                        acceptor.read_tls(&mut &bytes[..size]).unwrap();
                        if let Some(accepted) = acceptor.accept().unwrap() {
                            return accepted.client_hello().named_groups().unwrap().to_vec();
                        }
                    }
                });
                let state = serde_json::json!({
                    "openbao_url": url,
                    "openbao_allow_classical_key_exchange": recorded,
                    "kv_mount": "secret",
                    "secrets_dir": directory.path().join("secrets"),
                });
                let state_bytes = serde_json::to_vec_pretty(&state).unwrap();
                let state_path = directory.path().join("state.json");
                std::fs::write(&state_path, &state_bytes).unwrap();
                let mut cli = Command::new(env!("CARGO_BIN_EXE_bootroot"));
                cli.current_dir(directory.path())
                    .args(["--lang", "ko", command]);
                if command == "status" {
                    cli.args(["--openbao-url", &url]);
                } else {
                    cli.args([
                        "--auth-mode",
                        "approle",
                        "--approle-role-id",
                        "fixture-role",
                        "--approle-secret-id",
                        "fixture-secret",
                    ]);
                }
                if flag {
                    cli.arg("--openbao-allow-classical-key-exchange");
                }
                if command == "rotate" {
                    cli.args(["force-reissue", "--registration-id", "fixture"]);
                }
                let task_path = std::env::join_paths(std::iter::once(bin).chain(
                    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
                ))
                .unwrap();
                cli.env("PATH", task_path).env("NO_PROXY", "*");
                let output = tokio::task::spawn_blocking(move || cli.output().unwrap())
                    .await
                    .unwrap();
                let hello = if let Ok(hello) =
                    tokio::time::timeout(Duration::from_secs(5), &mut task).await
                {
                    hello.unwrap()
                } else {
                    task.abort();
                    let _ = task.await;
                    panic!("{command} did not connect: {output:?}");
                };
                assert_eq!(
                    hello,
                    if recorded || flag {
                        library_groups.clone()
                    } else {
                        vec![rustls::NamedGroup::X25519MLKEM768]
                    },
                    "{command} recorded={recorded} flag={flag}"
                );
                assert_eq!(output.status.code(), Some(1));
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    stderr.contains("TLS 핸드셰이크 실패"),
                    "{command}: {stderr}"
                );
                assert_eq!(
                    stderr.contains("--openbao-allow-classical-key-exchange"),
                    !(recorded || flag),
                    "{stderr}"
                );
                assert_eq!(std::fs::read(&state_path).unwrap(), state_bytes);
            }
        }
    }
}

/// Both streams share one file offset, preserving their write order for the assertion.
async fn run_with_ordered_output(mut cli: Command) -> (std::process::ExitStatus, String) {
    let transcript = tempfile::NamedTempFile::new().unwrap();
    cli.stdout(transcript.as_file().try_clone().unwrap())
        .stderr(transcript.as_file().try_clone().unwrap())
        .env("NO_PROXY", "*");
    let status = tokio::task::spawn_blocking(move || cli.status().unwrap())
        .await
        .unwrap();
    let text = std::fs::read_to_string(transcript.path()).unwrap();
    (status, text)
}

fn fixture_command(root: &std::path::Path, locale: &str) -> Command {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_bootroot"));
    cli.current_dir(root).args(["--lang", locale]);
    let task_path = std::env::join_paths(std::iter::once(root.join("bin")).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();
    cli.env("PATH", task_path);
    cli
}

fn fixture_directory() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("bin")).unwrap();
    support::write_fake_docker(&directory.path().join("bin")).unwrap();
    std::fs::create_dir(directory.path().join("secrets")).unwrap();
    std::fs::write(
        directory.path().join("docker-compose.yml"),
        "services: {}\n",
    )
    .unwrap();
    directory
}

fn fixture_service(root: &std::path::Path, id: &str) -> serde_json::Value {
    let service_dir = root.join("secrets/services").join(id);
    std::fs::create_dir_all(&service_dir).unwrap();
    std::fs::write(service_dir.join("role_id"), "fixture-role").unwrap();
    std::fs::write(service_dir.join("agent.toml"), "# retained profile\n").unwrap();
    std::fs::write(service_dir.join("cert.pem"), "retained cert").unwrap();
    serde_json::json!({
        "registration_id": id,
        "service_name": id,
        "hostname": "fixture",
        "domain": "example.test",
        "agent_config_path": service_dir.join("agent.toml"),
        "cert_path": service_dir.join("cert.pem"),
        "key_path": service_dir.join("key.pem"),
        "approle": {
            "role_name": format!("bootroot-service-{id}-role"),
            "role_id": "fixture-role",
            "secret_id_path": service_dir.join("secret_id"),
            "policy_name": format!("bootroot-service-{id}-policy"),
            "secret_id_wrap_ttl": "0",
        }
    })
}

fn write_fixture_state(root: &std::path::Path, url: &str, services: &serde_json::Value) -> Vec<u8> {
    let state = serde_json::to_vec_pretty(&serde_json::json!({
        "openbao_url": url,
        "kv_mount": "secret",
        "secrets_dir": root.join("secrets"),
        "services": services,
    }))
    .unwrap();
    std::fs::write(root.join("state.json"), &state).unwrap();
    state
}

async fn handshake_refusal_fixture() -> (
    String,
    tokio::task::JoinHandle<()>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", listener.local_addr().unwrap());
    let connections = std::sync::Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(stream.read(&mut [0; 8192]).await.unwrap() > 0);
            count.fetch_add(1, Ordering::SeqCst);
            // Closing on the ClientHello is an identified handshake refusal.
        }
    });
    (url, task, connections)
}

fn assert_report_precedes_failure(text: &str, report: &str, diagnostic: &str) {
    let report_position = text
        .find(report)
        .unwrap_or_else(|| panic!("missing {report}: {text}"));
    let error_position = text
        .rfind(diagnostic)
        .unwrap_or_else(|| panic!("missing {diagnostic}: {text}"));
    assert!(report_position < error_position, "{text}");
}

#[tokio::test]
async fn status_prints_combined_summary_before_classified_failure() {
    for locale in ["en", "ko"] {
        for handshake in [false, true] {
            let directory = fixture_directory();
            let (url, mut task, connections) = handshake_refusal_fixture().await;
            if !handshake {
                task.abort();
                assert!((&mut task).await.unwrap_err().is_cancelled());
            }
            let services = serde_json::json!({"alpha": fixture_service(directory.path(), "alpha")});
            let state = write_fixture_state(directory.path(), &url, &services);
            let mut cli = fixture_command(directory.path(), locale);
            cli.args(["status", "--openbao-url", &url]);
            let (status, text) = run_with_ordered_output(cli).await;
            if handshake {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
                assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
            }
            assert_eq!(status.code(), Some(1), "{text}");
            let diagnostic = match (locale, handshake) {
                ("en", true) => "TLS handshake with 127.0.0.1 failed",
                ("en", false) => "Could not connect to 127.0.0.1",
                (_, true) => "127.0.0.1와(과)의 TLS 핸드셰이크 실패",
                (_, false) => "127.0.0.1에 연결할 수 없습니다",
            };
            let audit = if locale == "en" {
                "registrar audit"
            } else {
                "레지스트라 감사"
            };
            for report in ["bootroot status:", "alpha", "step-ca", audit] {
                assert_report_precedes_failure(&text, report, diagnostic);
            }
            assert_eq!(
                std::fs::read(directory.path().join("state.json")).unwrap(),
                state
            );
        }
    }
}

#[tokio::test]
async fn service_remove_prints_attempted_resources_before_classified_failure() {
    for locale in ["en", "ko"] {
        let directory = fixture_directory();
        let (url, task, connections) = handshake_refusal_fixture().await;
        let state = write_fixture_state(
            directory.path(),
            &url,
            &serde_json::json!({
                "alpha": fixture_service(directory.path(), "alpha")
            }),
        );
        let mut cli = fixture_command(directory.path(), locale);
        cli.args([
            "service",
            "remove",
            "--registration-id",
            "alpha",
            "--root-token",
            "fixture-token",
            "--yes",
            "--delete-artifacts",
            "--strip-config",
        ]);
        let (status, text) = run_with_ordered_output(cli).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(status.code(), Some(1), "{text}");
        let (resource, diagnostic) = if locale == "en" {
            (
                "FAILED to remove KV bootroot/services/alpha/eab",
                "TLS handshake with 127.0.0.1 failed",
            )
        } else {
            (
                "KV bootroot/services/alpha/eab 제거 실패",
                "127.0.0.1와(과)의 TLS 핸드셰이크 실패",
            )
        };
        assert_report_precedes_failure(&text, resource, diagnostic);
        // Later resources appear in the plan, but have no per-resource outcomes.
        assert!(
            !text.contains("FAILED to remove KV bootroot/services/alpha/trust"),
            "{text}"
        );
        assert_eq!(
            std::fs::read(directory.path().join("state.json")).unwrap(),
            state
        );
        assert_eq!(
            std::fs::read_to_string(directory.path().join("secrets/services/alpha/cert.pem"))
                .unwrap(),
            "retained cert"
        );
        assert_eq!(
            std::fs::read_to_string(directory.path().join("secrets/services/alpha/agent.toml"))
                .unwrap(),
            "# retained profile\n"
        );
    }
}
