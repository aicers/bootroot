//! `bootroot-agent --log-file`: the log goes to the named file, appended
//! to and never to standard output or error, whatever `JOURNAL_STREAM`
//! says; a file that cannot be opened stops the agent before it starts.

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const JOURNAL_STREAM_VAR: &str = "JOURNAL_STREAM";
const RUST_LOG_VAR: &str = "RUST_LOG";
const MALFORMED_CONFIG: &str = "[[profiles";
/// How long the daemon test waits for any one thing it expects.
const DAEMON_DEADLINE: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

struct AgentRun {
    status: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Runs the agent with `args`, standard output redirected to a file that
/// `JOURNAL_STREAM` names when `journal` is set, as systemd would.
fn run_agent(dir: &Path, args: &[&str], journal: bool) -> AgentRun {
    let stdout_path = dir.join("stdout");
    let stdout = File::create(&stdout_path).expect("create stdout file");
    let metadata = stdout.metadata().expect("stat stdout file");
    let mut command = Command::new(env!("CARGO_BIN_EXE_bootroot-agent"));
    command
        .args(args)
        .env_remove(RUST_LOG_VAR)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::piped());
    if journal {
        command.env(
            JOURNAL_STREAM_VAR,
            format!("{}:{}", metadata.dev(), metadata.ino()),
        );
    } else {
        command.env_remove(JOURNAL_STREAM_VAR);
    }
    let Output { status, stderr, .. } = command.output().expect("run bootroot-agent");
    AgentRun {
        status: status.code(),
        stdout: fs::read_to_string(&stdout_path).expect("read stdout file"),
        stderr: String::from_utf8(stderr).expect("utf-8 stderr"),
    }
}

fn write_malformed_config(dir: &Path) -> String {
    let config = dir.join("agent.toml");
    fs::write(&config, MALFORMED_CONFIG).expect("write agent.toml");
    config.display().to_string()
}

fn assert_plain_timestamped(log: &str) {
    assert!(
        !log.contains('\u{1b}'),
        "ANSI codes in the log file: {log:?}"
    );
    assert!(!log.is_empty(), "nothing was logged");
    // An event's message may span lines (a TOML parse error does); the
    // lines that open an event carry its level.
    for line in log
        .lines()
        .filter(|line| line.contains(" INFO ") || line.contains(" ERROR "))
    {
        assert!(!line.starts_with('<'), "journal prefix: {line:?}");
        assert!(
            line.starts_with(|c: char| c.is_ascii_digit()),
            "each event leads with a timestamp: {line:?}"
        );
    }
}

#[test]
fn the_log_file_takes_precedence_over_the_journal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_malformed_config(dir.path());
    let log = dir.path().join("agent.log");
    let log_arg = log.display().to_string();
    let run = run_agent(
        dir.path(),
        &["--config", &config, "--log-file", &log_arg],
        true,
    );

    assert_eq!(run.status, Some(1));
    assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
    assert!(run.stderr.is_empty(), "stderr: {}", run.stderr);
    let text = fs::read_to_string(&log).expect("read log file");
    assert_plain_timestamped(&text);
    assert!(
        text.lines()
            .any(|line| line.contains(" INFO ") && line.contains("Starting Bootroot Agent")),
        "INFO is the default level: {text}"
    );
    let error = text
        .find(" ERROR ")
        .and_then(|at| text.get(at..))
        .unwrap_or_else(|| panic!("no ERROR event in the file: {text}"));
    assert!(
        error.contains(&config),
        "the start-up error names the config: {text}"
    );
}

#[test]
fn the_log_file_is_appended_to_across_restarts_and_created_0640() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_malformed_config(dir.path());
    let log = dir.path().join("agent.log");
    let log_arg = log.display().to_string();
    for _ in 0..2 {
        let run = run_agent(
            dir.path(),
            &["--config", &config, "--log-file", &log_arg],
            false,
        );
        assert_eq!(run.status, Some(1));
        assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
        assert!(run.stderr.is_empty(), "stderr: {}", run.stderr);
    }
    let text = fs::read_to_string(&log).expect("read log file");
    assert_plain_timestamped(&text);
    assert_eq!(
        text.matches("Starting Bootroot Agent").count(),
        2,
        "the second run appended: {text}"
    );
    let mode = fs::metadata(&log)
        .expect("stat log file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o640);
}

#[test]
fn an_existing_log_file_keeps_its_mode_and_content() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_malformed_config(dir.path());
    let log = dir.path().join("agent.log");
    fs::write(&log, "an earlier line\n").expect("write log file");
    fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).expect("chmod log file");
    let log_arg = log.display().to_string();
    let run = run_agent(
        dir.path(),
        &["--config", &config, "--log-file", &log_arg],
        false,
    );

    assert_eq!(run.status, Some(1));
    let text = fs::read_to_string(&log).expect("read log file");
    assert!(text.starts_with("an earlier line\n"), "{text}");
    assert!(text.contains("Starting Bootroot Agent"), "{text}");
    let mode = fs::metadata(&log)
        .expect("stat log file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o600);
}

#[test]
fn an_unopenable_log_file_stops_the_agent_with_a_message() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_malformed_config(dir.path());
    let log = dir.path().join("missing").join("agent.log");
    let log_arg = log.display().to_string();
    for journal in [false, true] {
        let run = run_agent(
            dir.path(),
            &["--config", &config, "--log-file", &log_arg],
            journal,
        );

        assert_eq!(run.status, Some(1), "journal={journal}");
        assert!(
            run.stderr.starts_with("Error: opening log file "),
            "journal={journal}: stderr: {}",
            run.stderr
        );
        assert!(run.stderr.contains(&log_arg), "stderr: {}", run.stderr);
        // Nothing else ran: not even the start-up line was logged.
        assert!(run.stdout.is_empty(), "stdout: {}", run.stdout);
        assert!(!run.stderr.contains("Starting"), "stderr: {}", run.stderr);
        assert!(!log.exists());
    }
}

/// A daemon configuration whose one profile fails at once and retries:
/// the agent refuses an `http://` ACME URL before connecting anywhere.
fn write_daemon_config(dir: &Path) -> String {
    let config = dir.join("agent.toml");
    let certs = dir.join("certs");
    fs::create_dir_all(&certs).expect("create cert dir");
    fs::write(
        &config,
        format!(
            r#"
email = "admin@example.com"
server = "http://acme.invalid/acme/directory"
domain = "trusted.domain"

[acme]
http_responder_url = "http://responder.invalid"
http_responder_hmac = "dev-hmac"
directory_fetch_attempts = 1
directory_fetch_base_delay_secs = 1
directory_fetch_max_delay_secs = 1

[retry]
backoff_secs = [1]

[[profiles]]
registration_id = "edge"
service_name = "edge"
instance_id = "001"
hostname = "node-01"

[profiles.paths]
cert = "{cert}"
key = "{key}"
"#,
            cert = certs.join("edge.crt").display(),
            key = certs.join("edge.key").display(),
        ),
    )
    .expect("write agent.toml");
    config.display().to_string()
}

/// Waits until the log file holds `needle` `count` times.
fn wait_for_log(child: &mut Child, log: &Path, needle: &str, count: usize) {
    let deadline = Instant::now() + DAEMON_DEADLINE;
    loop {
        let text = fs::read_to_string(log).unwrap_or_default();
        if text.matches(needle).count() >= count {
            return;
        }
        if let Some(status) = child.try_wait().expect("try_wait bootroot-agent") {
            panic!("bootroot-agent exited ({status}) before logging {needle:?}:\n{text}");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("bootroot-agent never logged {needle:?}:\n{text}");
        }
        thread::sleep(POLL_INTERVAL);
    }
}

fn send_signal(child: &Child, signal: &str) {
    let status = Command::new("kill")
        .args([&format!("-{signal}"), &child.id().to_string()])
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -{signal} failed: {status}");
}

/// What launchd relies on: the daemon runs with no journal and no
/// notify socket, `SIGHUP` reloads it and `SIGTERM` (what `launchctl
/// bootout` sends) stops it cleanly, and all of it is logged to the file.
#[test]
fn the_daemon_logs_to_the_file_and_handles_hangup_and_terminate() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_daemon_config(dir.path());
    let log = dir.path().join("agent.log");
    let log_arg = log.display().to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_bootroot-agent"))
        .args(["--config", &config, "--log-file", &log_arg])
        .env_remove(RUST_LOG_VAR)
        .env_remove(JOURNAL_STREAM_VAR)
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bootroot-agent");

    wait_for_log(&mut child, &log, "renewal failed after retries", 1);
    send_signal(&child, "HUP");
    wait_for_log(&mut child, &log, "Reload signal received", 1);
    wait_for_log(&mut child, &log, "Loaded 1 profile(s)", 2);
    send_signal(&child, "TERM");

    let deadline = Instant::now() + DAEMON_DEADLINE;
    while child.try_wait().expect("try_wait bootroot-agent").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("bootroot-agent did not stop on SIGTERM");
        }
        thread::sleep(POLL_INTERVAL);
    }
    let output = child.wait_with_output().expect("collect bootroot-agent");
    assert!(output.status.success(), "{:?}", output.status);
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(output.stderr.is_empty(), "{:?}", output.stderr);
    let text = fs::read_to_string(&log).expect("read log file");
    assert_plain_timestamped(&text);
    assert_eq!(
        text.matches("Shutdown signal received").count(),
        2,
        "one stop for the reload, one for SIGTERM: {text}"
    );
}
