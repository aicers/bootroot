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
