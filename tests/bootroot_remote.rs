#![cfg(unix)]

#[cfg(test)]
#[path = "support/ca_bundle.rs"]
mod ca_bundle_fixture;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use serde_json::json;
use tempfile::tempdir;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn bootstrap_rejects_invalid_trust_without_replacing_existing_files() {
    let (bundle, pins, _) = ca_bundle_fixture::fixture();
    let damaged = bundle.replacen(
        "-----BEGIN CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\n!!!\n",
        1,
    );
    for trust in [
        json!({ "trusted_ca_sha256": pins, "ca_bundle_pem": "not PEM" }),
        json!({ "trusted_ca_sha256": ["0".repeat(64)], "ca_bundle_pem": bundle }),
        json!({ "trusted_ca_sha256": pins, "ca_bundle_pem": damaged }),
    ] {
        let paths = BootstrapPaths::new();
        fs::create_dir_all(paths.ca_bundle.parent().unwrap()).unwrap();
        fs::write(&paths.ca_bundle, &bundle).unwrap();
        fs::write(&paths.agent_config, "email = \"operator@example.test\"\n").unwrap();
        let before: Vec<_> = [&paths.ca_bundle, &paths.agent_config, &paths.secret_id]
            .into_iter()
            .map(|path| (path, fs::read(path).unwrap()))
            .collect();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "client_token": "remote-token" }
            })))
            .mount(&server)
            .await;
        stub_shared_service_payloads(&server, trust).await;

        let output = paths.run_json(&server.uri());
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("trust payload"),
            "{output:?}"
        );
        for (path, contents) in before {
            assert_eq!(fs::read(path).unwrap(), contents, "{}", path.display());
        }
    }
}

#[tokio::test]
async fn bootstrap_rejects_invalid_artifact_without_replacing_existing_files() {
    let (bundle, pins, _) = ca_bundle_fixture::fixture();
    let damaged = bundle.replacen(
        "-----BEGIN CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\n!!!\n",
        1,
    );
    for (input, trusted) in [
        (bundle.as_str(), vec!["0".repeat(64)]),
        ("not PEM", pins.clone()),
        (damaged.as_str(), pins),
        (damaged.as_str(), Vec::new()),
    ] {
        let paths = BootstrapPaths::new();
        fs::create_dir_all(paths.ca_bundle.parent().unwrap()).unwrap();
        fs::write(&paths.ca_bundle, &bundle).unwrap();
        fs::write(&paths.agent_config, "email = \"operator@example.test\"\n").unwrap();
        let before: Vec<_> = [&paths.ca_bundle, &paths.agent_config, &paths.secret_id]
            .into_iter()
            .map(|path| (path, fs::read(path).unwrap()))
            .collect();
        let artifact = paths.agent_config.parent().unwrap().join("bootstrap.json");
        fs::write(
            &artifact,
            serde_json::to_vec(&json!({
                "schema_version": 5,
                "openbao_url": "http://127.0.0.1:0",
                "kv_mount": "secret",
                "registration_id": "edge-proxy",
                "service_name": "edge-proxy",
                "profile_instance_id": "001",
                "role_id_path": paths.role_id,
                "secret_id_path": paths.secret_id,
                "eab_file_path": paths.eab_file,
                "agent_config_path": paths.agent_config,
                "ca_bundle_path": paths.ca_bundle,
                "ca_bundle_pem": input,
                "trusted_ca_sha256": trusted,
            }))
            .unwrap(),
        )
        .unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
            .arg("bootstrap")
            .arg("--artifact")
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("bootstrap artifact"), "{output:?}");
        for (path, contents) in before {
            assert_eq!(fs::read(path).unwrap(), contents, "{}", path.display());
        }
    }
}

#[tokio::test]
async fn bootstrap_bundle_writers_match_issuance_for_equivalent_payloads() {
    let (expected, pins, variants) = ca_bundle_fixture::fixture();
    for input in variants {
        let paths = BootstrapPaths::new();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "client_token": "remote-token" }
            })))
            .mount(&server)
            .await;
        stub_shared_service_payloads(
            &server,
            json!({
                "trusted_ca_sha256": pins,
                "ca_bundle_pem": input,
            }),
        )
        .await;

        // An empty role_id passes path validation but stops before any KV read.
        // This checks that the later KV write cannot conceal different bytes.
        let empty_role_id = paths.agent_config.parent().unwrap().join("empty-role-id");
        fs::write(&empty_role_id, " \n").unwrap();
        let artifact = paths.agent_config.parent().unwrap().join("bootstrap.json");
        fs::write(
            &artifact,
            serde_json::to_vec(&json!({
                "schema_version": 5,
                "openbao_url": server.uri(),
                "kv_mount": "secret",
                "registration_id": "edge-proxy",
                "service_name": "edge-proxy",
                "profile_instance_id": "001",
                "role_id_path": empty_role_id,
                "secret_id_path": paths.secret_id,
                "eab_file_path": paths.eab_file,
                "agent_config_path": paths.agent_config,
                "ca_bundle_path": paths.ca_bundle,
                "ca_bundle_pem": input,
                "trusted_ca_sha256": pins,
            }))
            .unwrap(),
        )
        .unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
            .arg("bootstrap")
            .arg("--artifact")
            .arg(&artifact)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("Secret file is empty"),
            "{output:?}"
        );
        assert_eq!(fs::read(&paths.ca_bundle).unwrap(), expected.as_bytes());

        if input == expected {
            let mut legacy: serde_json::Value =
                serde_json::from_slice(&fs::read(&artifact).unwrap()).unwrap();
            legacy.as_object_mut().unwrap().remove("trusted_ca_sha256");
            legacy["ca_bundle_pem"] =
                json!(format!("header\n{expected}{expected}").replace('\n', "\r\n"));
            fs::write(&artifact, serde_json::to_vec(&legacy).unwrap()).unwrap();
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
                .arg("bootstrap")
                .arg("--artifact")
                .arg(&artifact)
                .output()
                .unwrap();
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("Secret file is empty"));
            assert_eq!(fs::read(&paths.ca_bundle).unwrap(), expected.as_bytes());
        }

        fs::remove_file(&paths.ca_bundle).unwrap();
        let output = paths.run_json(&server.uri());
        assert!(output.status.success(), "{output:?}");
        assert_eq!(fs::read(&paths.ca_bundle).unwrap(), expected.as_bytes());
    }
}

#[tokio::test]
async fn bootstrap_service_artifact_keeps_embedded_certificates_until_kv_trust_is_applied() {
    let (expected, pins, _) = ca_bundle_fixture::fixture();
    let extra = rcgen::generate_simple_self_signed(vec!["extra.example".to_string()])
        .unwrap()
        .cert;
    let embedded = format!("{expected}{}", extra.pem());
    // Service provisioning advertises all embedded certificates, even when
    // the KV payload pins only a subset of them.
    let artifact_pins = bootroot::remote_bootstrap::fingerprints_from_bundle(&embedded);
    let paths = BootstrapPaths::new();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(&server)
        .await;
    stub_shared_service_payloads(
        &server,
        json!({ "trusted_ca_sha256": pins, "ca_bundle_pem": embedded }),
    )
    .await;
    let empty_role_id = paths.agent_config.parent().unwrap().join("empty-role-id");
    fs::write(&empty_role_id, " \n").unwrap();
    let artifact = paths.agent_config.parent().unwrap().join("bootstrap.json");
    let mut payload = json!({
        "schema_version": 5,
        "openbao_url": server.uri(),
        "kv_mount": "secret",
        "registration_id": "edge-proxy",
        "service_name": "edge-proxy",
        "profile_instance_id": "001",
        "role_id_path": empty_role_id,
        "secret_id_path": paths.secret_id,
        "eab_file_path": paths.eab_file,
        "agent_config_path": paths.agent_config,
        "ca_bundle_path": paths.ca_bundle,
        "ca_bundle_pem": embedded,
        "trusted_ca_sha256": artifact_pins,
    });
    fs::write(&artifact, serde_json::to_vec(&payload).unwrap()).unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
            .arg("bootstrap")
            .arg("--artifact")
            .arg(&artifact)
            .output()
            .unwrap()
    };
    let output = run();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("Secret file is empty"));
    assert_eq!(fs::read(&paths.ca_bundle).unwrap(), embedded.as_bytes());

    payload["role_id_path"] = json!(paths.role_id);
    fs::write(&artifact, serde_json::to_vec(&payload).unwrap()).unwrap();
    let output = run();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(&paths.ca_bundle).unwrap(), expected.as_bytes());
}

#[tokio::test]
async fn test_bootroot_remote_applies_service_secrets() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");
    let agent_config_path = temp_dir.path().join("agent.toml");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n[trust]\nca_bundle_path = \"old.pem\"\ntrusted_ca_sha256 = [\"0\" ]\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--kv-mount",
            "secret",
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
        ])
        .output()
        .expect("run bootroot-remote");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(stdout.contains("bootroot-remote bootstrap summary"));
    assert!(stdout.contains("- secret_id: applied"));
    assert!(stdout.contains("- eab: applied"));
    assert!(stdout.contains("- responder_hmac: applied"));
    assert!(stdout.contains("- trust_sync: applied"));

    let secret_contents = fs::read_to_string(&secret_id_path).expect("read secret_id");
    assert_eq!(secret_contents, "new-secret-id\n");
    let eab_contents = fs::read_to_string(&eab_file_path).expect("read eab file");
    assert!(eab_contents.contains("\"kid\": \"kid-1\""));
    assert!(eab_contents.contains("\"hmac\": \"hmac-1\""));
    let agent_contents = fs::read_to_string(&agent_config_path).expect("read agent config");
    assert!(agent_contents.contains("http_responder_hmac = \"responder-hmac-1\""));
    assert!(!agent_contents.contains("verify_certificates"));
    assert!(agent_contents.contains("ca_bundle_path = \""));
    assert!(agent_contents.contains("trusted_ca_sha256 = ["));
    let bundle_contents = fs::read_to_string(&ca_bundle_path).expect("read ca bundle");
    let (expected_bundle, _) = valid_remote_trust();
    assert_eq!(bundle_contents, expected_bundle);

    assert_mode(&secret_id_path, 0o600);
    assert_mode(&eab_file_path, 0o600);
    assert_mode(&agent_config_path, 0o600);
    assert_mode(&ca_bundle_path, 0o600);
    assert_mode(role_id_path.parent().expect("role_id parent"), 0o700);
    assert_mode(ca_bundle_path.parent().expect("ca bundle parent"), 0o700);
}

#[tokio::test]
async fn test_bootroot_remote_is_idempotent_on_second_run() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");
    let agent_config_path = temp_dir.path().join("agent.toml");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync(&server).await;

    let command = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
            .args([
                "bootstrap",
                "--openbao-url",
                &server.uri(),
                "--kv-mount",
                "secret",
                "--registration-id",
                "edge-proxy",
                "--service-name",
                "edge-proxy",
                "--role-id-path",
                role_id_path.to_string_lossy().as_ref(),
                "--secret-id-path",
                secret_id_path.to_string_lossy().as_ref(),
                "--eab-file-path",
                eab_file_path.to_string_lossy().as_ref(),
                "--agent-config-path",
                agent_config_path.to_string_lossy().as_ref(),
                "--ca-bundle-path",
                ca_bundle_path.to_string_lossy().as_ref(),
                "--profile-instance-id",
                "001",
            ])
            .output()
            .expect("run bootroot-remote")
    };

    let first = command();
    assert!(first.status.success());
    let second = command();
    let stdout = String::from_utf8_lossy(&second.stdout);
    assert!(second.status.success());
    assert!(stdout.contains("- secret_id: unchanged"));
    assert!(stdout.contains("- eab: unchanged"));
    assert!(stdout.contains("- responder_hmac: unchanged"));
    assert!(stdout.contains("- trust_sync: unchanged"));
}

#[tokio::test]
async fn test_bootroot_remote_skips_eab_when_kv_entry_missing() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");
    let agent_config_path = temp_dir.path().join("agent.toml");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n[trust]\nca_bundle_path = \"old.pem\"\ntrusted_ca_sha256 = [\"0\" ]\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync_without_eab_kv(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--kv-mount",
            "secret",
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
            "--output",
            "json",
        ])
        .output()
        .expect("run bootroot-remote");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr:\n{stderr}");
    let summary: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse json summary");
    assert_eq!(summary["secret_id"]["status"], "applied");
    assert_eq!(summary["eab"]["status"], "skipped");
    assert_eq!(summary["responder_hmac"]["status"], "applied");
    assert_eq!(summary["trust_sync"]["status"], "applied");
    assert!(
        !eab_file_path.exists(),
        "eab file should not be written when no credentials are provisioned",
    );
}

#[tokio::test]
async fn test_bootroot_remote_skips_eab_when_kv_entry_has_empty_values() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");
    let agent_config_path = temp_dir.path().join("agent.toml");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n[trust]\nca_bundle_path = \"old.pem\"\ntrusted_ca_sha256 = [\"0\" ]\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync_with_empty_eab_kv(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--kv-mount",
            "secret",
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
            "--output",
            "json",
        ])
        .output()
        .expect("run bootroot-remote");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr:\n{stderr}");
    let summary: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse json summary");
    assert_eq!(summary["eab"]["status"], "skipped");
    assert!(
        !eab_file_path.exists(),
        "eab file should not be written when kid/hmac are empty",
    );
}

#[tokio::test]
async fn test_bootroot_remote_removes_stale_eab_file_when_kv_entry_missing() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");
    let agent_config_path = temp_dir.path().join("agent.toml");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &eab_file_path,
        "{\n  \"kid\": \"stale-kid\",\n  \"hmac\": \"stale-hmac\"\n}\n",
    )
    .expect("write stale eab file");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n[trust]\nca_bundle_path = \"old.pem\"\ntrusted_ca_sha256 = [\"0\" ]\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync_without_eab_kv(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--kv-mount",
            "secret",
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
            "--output",
            "json",
        ])
        .output()
        .expect("run bootroot-remote");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr:\n{stderr}");
    let summary: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse json summary");
    assert_eq!(summary["eab"]["status"], "applied");
    assert!(
        !eab_file_path.exists(),
        "stale eab file should be removed when KV entry is missing",
    );
}

#[tokio::test]
async fn test_bootroot_remote_fails_when_eab_kv_entry_has_non_string_values() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");
    let agent_config_path = temp_dir.path().join("agent.toml");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n[trust]\nca_bundle_path = \"old.pem\"\ntrusted_ca_sha256 = [\"0\" ]\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync_with_malformed_eab_kv(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--kv-mount",
            "secret",
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
        ])
        .output()
        .expect("run bootroot-remote");

    assert!(
        !output.status.success(),
        "bootstrap must fail when EAB payload has non-string values",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("kid"),
        "stderr must name the offending key; got:\n{stderr}",
    );
    assert!(
        !eab_file_path.exists(),
        "no eab file should be written when EAB payload is malformed",
    );
}

#[tokio::test]
async fn test_bootroot_remote_fails_when_trust_fingerprints_missing() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let agent_config_path = temp_dir.path().join("agent.toml");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync_without_trust_list(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
        ])
        .output()
        .expect("run bootroot-remote");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("bootroot-remote failed"));
    assert!(stderr.contains("trusted_ca_sha256"));
}

#[tokio::test]
async fn test_bootroot_remote_fails_when_trust_bundle_missing() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let agent_config_path = temp_dir.path().join("agent.toml");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::write(
        &agent_config_path,
        "[acme]\nhttp_responder_hmac = \"old\"\n",
    )
    .expect("write agent config");

    let server = MockServer::start().await;
    stub_openbao_remote_sync_without_bundle(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
        ])
        .output()
        .expect("run bootroot-remote");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("bootroot-remote failed"));
    assert!(stderr.contains("ca_bundle_pem"));
}

#[tokio::test]
async fn test_bootroot_remote_rejects_invalid_bootstrap_identifiers() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("role_id");
    let secret_id_path = temp_dir.path().join("secret_id");
    let eab_file_path = temp_dir.path().join("eab.json");
    let agent_config_path = temp_dir.path().join("agent.toml");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");

    let cases = [
        (
            "Edge-Proxy",
            "edge-proxy",
            "edge-node-01",
            "trusted.domain",
            "001",
            "--registration-id",
        ),
        (
            "edge-proxy",
            "edge.proxy",
            "edge-node-01",
            "trusted.domain",
            "001",
            "DNS label",
        ),
        (
            "edge-proxy",
            "edge-proxy",
            "edge_node_01",
            "trusted.domain",
            "001",
            "--profile-hostname",
        ),
        (
            "edge-proxy",
            "edge-proxy",
            "edge-node-01",
            "trusted_domain",
            "001",
            "--agent-domain",
        ),
        (
            "edge-proxy",
            "edge-proxy",
            "edge-node-01",
            "trusted.domain",
            "instance-01",
            "--profile-instance-id",
        ),
    ];

    for (
        registration_id,
        service_name,
        profile_hostname,
        agent_domain,
        profile_instance_id,
        needle,
    ) in cases
    {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
            .args([
                "bootstrap",
                "--openbao-url",
                "http://127.0.0.1:8200",
                "--registration-id",
                registration_id,
                "--service-name",
                service_name,
                "--role-id-path",
                role_id_path.to_string_lossy().as_ref(),
                "--secret-id-path",
                secret_id_path.to_string_lossy().as_ref(),
                "--eab-file-path",
                eab_file_path.to_string_lossy().as_ref(),
                "--agent-config-path",
                agent_config_path.to_string_lossy().as_ref(),
                "--ca-bundle-path",
                ca_bundle_path.to_string_lossy().as_ref(),
                "--agent-domain",
                agent_domain,
                "--profile-hostname",
                profile_hostname,
                "--profile-instance-id",
                profile_instance_id,
            ])
            .output()
            .expect("run bootroot-remote");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "stderr: {stderr}");
        assert!(stderr.contains("bootroot-remote failed"));
        assert!(stderr.contains(needle), "stderr:\n{stderr}");
    }
}

#[test]
fn test_bootroot_remote_requires_ca_bundle_path() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("role_id");
    let secret_id_path = temp_dir.path().join("secret_id");
    let eab_file_path = temp_dir.path().join("eab.json");
    let agent_config_path = temp_dir.path().join("agent.toml");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            "http://127.0.0.1:8200",
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
        ])
        .output()
        .expect("run bootroot-remote");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "stderr: {stderr}");
    assert!(stderr.contains("--ca-bundle-path"), "stderr:\n{stderr}");
}

#[tokio::test]
async fn test_bootroot_remote_reports_partial_failure_with_json_output() {
    let temp_dir = tempdir().expect("create temp dir");
    let role_id_path = temp_dir.path().join("secrets").join("role_id");
    let secret_id_path = temp_dir.path().join("secrets").join("secret_id");
    let eab_file_path = temp_dir.path().join("secrets").join("eab.json");
    let agent_config_path = temp_dir.path().join("agent.toml");
    let ca_bundle_path = temp_dir.path().join("certs").join("ca-bundle.pem");

    fs::create_dir_all(role_id_path.parent().expect("role_id parent")).expect("create secrets dir");
    fs::write(&role_id_path, "role-edge-proxy\n").expect("write role_id");
    fs::write(&secret_id_path, "old-secret\n").expect("write secret_id");
    fs::create_dir_all(&agent_config_path)
        .expect("create agent config directory to force read failure");

    let server = MockServer::start().await;
    stub_openbao_remote_sync(&server).await;

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
        .args([
            "bootstrap",
            "--openbao-url",
            &server.uri(),
            "--registration-id",
            "edge-proxy",
            "--service-name",
            "edge-proxy",
            "--role-id-path",
            role_id_path.to_string_lossy().as_ref(),
            "--secret-id-path",
            secret_id_path.to_string_lossy().as_ref(),
            "--eab-file-path",
            eab_file_path.to_string_lossy().as_ref(),
            "--agent-config-path",
            agent_config_path.to_string_lossy().as_ref(),
            "--ca-bundle-path",
            ca_bundle_path.to_string_lossy().as_ref(),
            "--profile-instance-id",
            "001",
            "--output",
            "json",
        ])
        .output()
        .expect("run bootroot-remote");

    assert!(!output.status.success());
    let summary: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse json summary");

    assert_eq!(summary["secret_id"]["status"], "applied");
    assert_eq!(summary["eab"]["status"], "applied");
    assert_eq!(summary["responder_hmac"]["status"], "failed");
    assert_eq!(summary["trust_sync"]["status"], "failed");
    assert!(summary["responder_hmac"]["error"].is_string());
}

/// Paths one `bootstrap` run works over, laid out the way the other
/// tests here lay them out, with a `secret_id` file holding `old-secret`.
struct BootstrapPaths {
    _dir: tempfile::TempDir,
    role_id: std::path::PathBuf,
    secret_id: std::path::PathBuf,
    eab_file: std::path::PathBuf,
    agent_config: std::path::PathBuf,
    ca_bundle: std::path::PathBuf,
}

impl BootstrapPaths {
    fn new() -> Self {
        let dir = tempdir().expect("create temp dir");
        let role_id = dir.path().join("secrets").join("role_id");
        let secret_id = dir.path().join("secrets").join("secret_id");
        let eab_file = dir.path().join("secrets").join("eab.json");
        let agent_config = dir.path().join("agent.toml");
        let ca_bundle = dir.path().join("certs").join("ca-bundle.pem");
        fs::create_dir_all(role_id.parent().expect("role_id parent")).expect("create secrets dir");
        fs::write(&role_id, "role-edge-proxy\n").expect("write role_id");
        fs::write(&secret_id, "old-secret\n").expect("write secret_id");
        Self {
            _dir: dir,
            role_id,
            secret_id,
            eab_file,
            agent_config,
            ca_bundle,
        }
    }

    fn run_json(&self, openbao_url: &str) -> std::process::Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_bootroot-remote"))
            .args([
                "bootstrap",
                "--openbao-url",
                openbao_url,
                "--registration-id",
                "edge-proxy",
                "--service-name",
                "edge-proxy",
                "--role-id-path",
                self.role_id.to_string_lossy().as_ref(),
                "--secret-id-path",
                self.secret_id.to_string_lossy().as_ref(),
                "--eab-file-path",
                self.eab_file.to_string_lossy().as_ref(),
                "--agent-config-path",
                self.agent_config.to_string_lossy().as_ref(),
                "--ca-bundle-path",
                self.ca_bundle.to_string_lossy().as_ref(),
                "--profile-instance-id",
                "001",
                "--output",
                "json",
            ])
            .output()
            .expect("run bootroot-remote")
    }
}

/// Stubs a service KV subtree the way a registrar mint seeds it: `eab`
/// is the explicit empty shape, `http_responder_hmac` and `trust` are
/// present except for the one named by `absent`, and the `secret_id`
/// record answers `secret_id`.
async fn stub_seeded_subtree(
    server: &MockServer,
    secret_id: ResponseTemplate,
    absent: Option<&str>,
) {
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/secret/data/bootroot/services/edge-proxy/secret_id",
        ))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(secret_id)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/bootroot/services/edge-proxy/eab"))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "kid": "", "hmac": "" } }
        })))
        .mount(server)
        .await;
    if absent != Some("http_responder_hmac") {
        Mock::given(method("GET"))
            .and(path(
                "/v1/secret/data/bootroot/services/edge-proxy/http_responder_hmac",
            ))
            .and(header("X-Vault-Token", "remote-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "data": { "hmac": "responder-hmac-1" } }
            })))
            .mount(server)
            .await;
    }
    if absent != Some("trust") {
        Mock::given(method("GET"))
            .and(path("/v1/secret/data/bootroot/services/edge-proxy/trust"))
            .and(header("X-Vault-Token", "remote-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "data": valid_trust_payload() }
            })))
            .mount(server)
            .await;
    }
}

/// A subtree with no `secret_id` — always the case for a registrar-minted
/// identity — keeps the credential that just logged in and reports the
/// item skipped, while the rest of the material still applies.
#[tokio::test]
async fn test_bootroot_remote_keeps_its_secret_id_when_kv_holds_none() {
    let paths = BootstrapPaths::new();
    let server = MockServer::start().await;
    stub_seeded_subtree(&server, ResponseTemplate::new(404), None).await;

    let output = paths.run_json(&server.uri());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr: {stderr}");
    let summary: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse json summary");
    assert_eq!(summary["secret_id"]["status"], "skipped");
    assert!(summary["secret_id"].get("error").is_none());
    assert_eq!(summary["responder_hmac"]["status"], "applied");
    assert_eq!(summary["trust_sync"]["status"], "applied");
    assert_eq!(summary["eab"]["status"], "skipped");
    assert_eq!(
        fs::read_to_string(&paths.secret_id).expect("read secret_id"),
        "old-secret\n"
    );
    let (expected_bundle, _) = valid_remote_trust();
    assert_eq!(
        fs::read_to_string(&paths.ca_bundle).expect("read ca bundle"),
        expected_bundle
    );
}

/// Only a clean not-found makes the `secret_id` optional: a server error
/// reading it still fails the bootstrap.
#[tokio::test]
async fn test_bootroot_remote_fails_when_secret_id_read_errors() {
    for status in [500, 403] {
        let paths = BootstrapPaths::new();
        let server = MockServer::start().await;
        stub_seeded_subtree(&server, ResponseTemplate::new(status), None).await;

        let output = paths.run_json(&server.uri());

        assert!(
            !output.status.success(),
            "a {status} reading secret_id must fail the bootstrap"
        );
        assert_eq!(
            fs::read_to_string(&paths.secret_id).expect("read secret_id"),
            "old-secret\n"
        );
    }
}

/// A present but malformed `secret_id` payload still fails the pull.
#[tokio::test]
async fn test_bootroot_remote_fails_when_secret_id_payload_is_malformed() {
    let paths = BootstrapPaths::new();
    let server = MockServer::start().await;
    stub_seeded_subtree(
        &server,
        ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "unexpected": "value" } }
        })),
        None,
    )
    .await;

    let output = paths.run_json(&server.uri());

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Invalid service secret_id payload"),
        "stderr: {stderr}"
    );
}

/// `http_responder_hmac` and `trust` stay required: with no `secret_id`
/// either, a missing responder or trust record still fails closed.
#[tokio::test]
async fn test_bootroot_remote_fails_when_a_required_record_is_missing() {
    for (absent, message) in [
        (
            "http_responder_hmac",
            "Failed to read service responder hmac from OpenBao",
        ),
        ("trust", "Failed to read service trust data from OpenBao"),
    ] {
        let paths = BootstrapPaths::new();
        let server = MockServer::start().await;
        stub_seeded_subtree(&server, ResponseTemplate::new(404), Some(absent)).await;

        let output = paths.run_json(&server.uri());

        assert!(!output.status.success(), "a missing {absent} must fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{absent}: stderr: {stderr}");
        assert_eq!(
            fs::read_to_string(&paths.secret_id).expect("read secret_id"),
            "old-secret\n"
        );
    }
}

/// Returns a valid trust bundle (a real self-signed CA PEM and the matching
/// SHA-256 fingerprint), cached so the stub payload and the on-disk-bundle
/// assertion agree. Post-#695 `parse_trust_payload` rejects a bundle whose
/// fingerprints do not match its certificates, so the stubs must serve a
/// consistent, parseable bundle.
fn valid_remote_trust() -> (String, String) {
    use std::sync::OnceLock;

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

    static TRUST: OnceLock<(String, String)> = OnceLock::new();
    TRUST
        .get_or_init(|| {
            let key = KeyPair::generate().expect("generate CA key");
            let mut params = CertificateParams::new(Vec::new()).expect("certificate params");
            params
                .distinguished_name
                .push(DnType::CommonName, "Remote Test CA");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).expect("self-signed CA");
            let pem = cert.pem();
            let fingerprint = bootroot::tls::ca_bundle_fingerprints(&pem)
                .expect("fingerprints")
                .into_iter()
                .next()
                .expect("one fingerprint");
            (pem, fingerprint)
        })
        .clone()
}

fn valid_trust_payload() -> serde_json::Value {
    let (pem, fingerprint) = valid_remote_trust();
    json!({ "trusted_ca_sha256": [fingerprint], "ca_bundle_pem": pem })
}

async fn stub_openbao_remote_sync(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(server)
        .await;
    stub_shared_service_payloads(server, valid_trust_payload()).await;
}

async fn stub_openbao_remote_sync_without_trust_list(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(server)
        .await;
    stub_shared_service_payloads(
        server,
        json!({
            "ca_bundle_pem": "-----BEGIN CERTIFICATE-----\nREMOTE\n-----END CERTIFICATE-----"
        }),
    )
    .await;
}

async fn stub_openbao_remote_sync_without_bundle(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(server)
        .await;
    stub_shared_service_payloads(
        server,
        json!({
            "trusted_ca_sha256": ["aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"]
        }),
    )
    .await;
}

async fn stub_openbao_remote_sync_without_eab_kv(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(server)
        .await;
    stub_shared_service_payloads_without_eab(server, valid_trust_payload()).await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/bootroot/services/edge-proxy/eab"))
        .respond_with(ResponseTemplate::new(404))
        .mount(server)
        .await;
}

async fn stub_openbao_remote_sync_with_empty_eab_kv(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(server)
        .await;
    stub_shared_service_payloads_without_eab(server, valid_trust_payload()).await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/bootroot/services/edge-proxy/eab"))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "kid": "", "hmac": "" } }
        })))
        .mount(server)
        .await;
}

async fn stub_openbao_remote_sync_with_malformed_eab_kv(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/v1/auth/approle/login"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "auth": { "client_token": "remote-token" }
        })))
        .mount(server)
        .await;
    stub_shared_service_payloads_without_eab(server, valid_trust_payload()).await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/bootroot/services/edge-proxy/eab"))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "kid": 42, "hmac": "abc" } }
        })))
        .mount(server)
        .await;
}

async fn stub_shared_service_payloads_without_eab(
    server: &MockServer,
    trust_payload: serde_json::Value,
) {
    Mock::given(method("GET"))
        .and(path(
            "/v1/secret/data/bootroot/services/edge-proxy/secret_id",
        ))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "secret_id": "new-secret-id" } }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/secret/data/bootroot/services/edge-proxy/http_responder_hmac",
        ))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "hmac": "responder-hmac-1" } }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/bootroot/services/edge-proxy/trust"))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": trust_payload }
        })))
        .mount(server)
        .await;
}

async fn stub_shared_service_payloads(server: &MockServer, trust_payload: serde_json::Value) {
    Mock::given(method("GET"))
        .and(path(
            "/v1/secret/data/bootroot/services/edge-proxy/secret_id",
        ))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "secret_id": "new-secret-id" } }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/bootroot/services/edge-proxy/eab"))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "kid": "kid-1", "hmac": "hmac-1" } }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/v1/secret/data/bootroot/services/edge-proxy/http_responder_hmac",
        ))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": { "hmac": "responder-hmac-1" } }
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/secret/data/bootroot/services/edge-proxy/trust"))
        .and(header("X-Vault-Token", "remote-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "data": trust_payload }
        })))
        .mount(server)
        .await;
}

fn assert_mode(path: &std::path::Path, expected: u32) {
    let mode = fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, expected, "path {}", path.display());
}
