use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bootroot::fs_util;
use bootroot::fs_util::SecretsTree;
use bootroot::openbao::OpenBaoClient;
use bootroot::service_material::{
    ResourceOutcome, ServiceResource, service_kv_path, teardown_service_material_checked,
};
use bootroot::trust_bootstrap::{
    SERVICE_EAB_KV_SUFFIX, SERVICE_RESPONDER_HMAC_KV_SUFFIX, SERVICE_SECRET_ID_KV_SUFFIX,
    SERVICE_TRUST_KV_SUFFIX, remove_managed_service_profile,
};

use super::{
    REMOTE_BOOTSTRAP_DIR, SERVICE_ROLE_ID_FILENAME, SERVICE_SECRET_DIR, service_eab_file_path,
};
use crate::cli::args::ServiceRemoveArgs;
use crate::cli::prompt::Prompt;
use crate::commands::compose_project::ComposeIdentity;
use crate::commands::dns_alias::reconcile_dns_aliases;
use crate::commands::openbao_auth::{authenticate_openbao_client, resolve_runtime_auth};
use crate::i18n::Messages;
use crate::state::{DeliveryMode, ServiceEntry, StateFile};
use crate::state_lock::StateLock;

/// On-disk artifacts eligible for deletion under `--delete-artifacts`.
struct ArtifactPlan {
    /// The service's directories below the secrets directory, removed
    /// through the tree handle.
    secrets_dirs: Vec<PathBuf>,
    /// Directories elsewhere, at paths the operator chose.
    dirs: Vec<PathBuf>,
    /// Directories removed only if deleting `dirs` left them empty.
    dirs_if_empty: Vec<PathBuf>,
    files: Vec<PathBuf>,
    agent_config: PathBuf,
}

/// Tracks whether any resource in the teardown failed so the entry is
/// kept for a safe re-run.
#[derive(Default)]
struct TeardownReport {
    any_failed: bool,
}

impl TeardownReport {
    /// Prints and records the outcome of a single resource deletion.
    ///
    /// `Ok(true)` means the resource was removed, `Ok(false)` that it was
    /// already absent (idempotent re-run), and `Err` that the deletion
    /// failed — in which case the entry is retained.
    fn record(&mut self, label: &str, result: Result<bool>, messages: &Messages) {
        match result {
            Ok(true) => println!("{}", messages.service_remove_resource_removed(label)),
            Ok(false) => println!("{}", messages.service_remove_resource_absent(label)),
            Err(err) => {
                eprintln!(
                    "{}",
                    messages.service_remove_resource_failed(label, &err.to_string())
                );
                self.any_failed = true;
            }
        }
    }

    /// Prints and records one attempt made by the shared `OpenBao`
    /// teardown, preserving the labels and the retention rule this
    /// command reported before that sequence was shared.
    fn record_resource(
        &mut self,
        resource: &ServiceResource,
        outcome: &ResourceOutcome,
        messages: &Messages,
    ) {
        let label = match resource {
            ServiceResource::Kv(path) => format!("KV {path}"),
            ServiceResource::AppRole(name) => format!("AppRole {name}"),
            ServiceResource::Policy(name) => format!("policy {name}"),
        };
        match outcome {
            ResourceOutcome::Removed => {
                println!("{}", messages.service_remove_resource_removed(&label));
            }
            ResourceOutcome::AlreadyAbsent => {
                println!("{}", messages.service_remove_resource_absent(&label));
            }
            ResourceOutcome::Failed(err) => {
                eprintln!("{}", messages.service_remove_resource_failed(&label, err));
                self.any_failed = true;
            }
        }
    }
}

/// Deregisters a service: tears down its `OpenBao` `AppRole`, policy, and
/// per-service KV paths, refreshes the responder's HTTP-01 alias set, and
/// finally removes the `state.json` entry.
pub(crate) async fn run_service_remove(
    args: &ServiceRemoveArgs,
    messages: &Messages,
) -> Result<()> {
    let state_path = StateFile::default_path();
    ensure_state_exists(&state_path, messages)?;
    let state_lock = StateLock::acquire(&state_path, messages).await?;
    let mut state =
        StateFile::load(&state_path).with_context(|| messages.error_parse_state_failed())?;
    let entry = require_service_entry(&state, &args.registration_id, messages)?;

    let kv_suffixes = service_kv_suffixes(&entry);
    let kv_paths: Vec<String> = kv_suffixes
        .iter()
        .map(|suffix| service_kv_path(&entry.registration_id, suffix))
        .collect();
    let artifacts = if args.delete_artifacts {
        Some((
            build_artifact_plan(&state, &entry),
            SecretsTree::open(state.secrets_dir())?,
        ))
    } else {
        None
    };

    print_remove_plan(
        &entry,
        &kv_paths,
        artifacts.as_ref().map(|(plan, _)| plan),
        args.strip_config,
        messages,
    );

    if args.dry_run {
        println!("{}", messages.service_remove_dry_run());
        return Ok(());
    }

    if !args.yes {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!(messages.service_remove_requires_yes(&args.registration_id));
        }
        if !confirm_removal(&args.registration_id, messages)? {
            println!("{}", messages.service_remove_aborted(&args.registration_id));
            return Ok(());
        }
    }

    let auth = resolve_runtime_auth(&args.runtime_auth, true, messages)?;
    let mut client = OpenBaoClient::with_local_trust(
        &state.openbao_url,
        state.secrets_dir(),
        state.openbao_allow_classical_key_exchange,
    )
    .with_context(|| messages.error_openbao_client_create_failed())?;
    authenticate_openbao_client(&mut client, &auth, messages).await?;

    let mut report = TeardownReport::default();

    // Remote cleanup FIRST — the AppRole, policy, and KV deletions must
    // all complete before the state.json entry is dropped, so a partial
    // failure leaves the entry available for a re-run.
    //
    // The shared teardown derives the role and policy names from the
    // registration id, which is exactly what `service add` persisted into
    // `entry.approle`, so the plan printed above names the same two
    // resources this deletes. An identified external handshake failure
    // stops immediately; other failures retain the per-resource attempts.
    // This adapter renders their outcomes as the operator-facing lines.
    let (shared, external_error) = teardown_service_material_checked(
        &client,
        &state.kv_mount,
        &entry.registration_id,
        &kv_suffixes,
    )
    .await;
    for attempt in shared.attempts() {
        report.record_resource(&attempt.resource, &attempt.outcome, messages);
    }

    if let Some(error) = external_error {
        return Err(error).context(messages.service_remove_partial_failure(&args.registration_id));
    }

    // On-disk artifacts (opt-in). These are local, but a failure here
    // also keeps the entry so a re-run can retry.
    if let Some((plan, tree)) = artifacts.as_ref() {
        delete_artifacts(tree, plan, &mut report, messages);
    }

    // Strip the managed profile block whenever the operator asked for it,
    // either via `--delete-artifacts` (which also deleted the cert/key
    // above) or `--strip-config` (which leaves them intact for a live
    // delivery-mode transition). The agent config file itself is never
    // deleted — only bootroot's managed block is removed.
    if args.delete_artifacts || args.strip_config {
        let strip_result = strip_managed_profile(&entry.agent_config_path, &entry.registration_id);
        report.record(
            &format!(
                "managed profile block in {}",
                entry.agent_config_path.display()
            ),
            strip_result,
            messages,
        );
    }

    if report.any_failed {
        anyhow::bail!(messages.service_remove_partial_failure(&args.registration_id));
    }

    // Everything torn down cleanly. Drop the entry from the in-memory
    // state, refresh the responder's alias set from that post-removal
    // state, and persist the removal LAST. Reconciling before persisting
    // means a hard failure while reconnecting the responder (disconnect
    // succeeded but both reconnect and rollback failed) leaves the
    // on-disk entry in place, so a re-run of `service remove` still finds
    // the service and can retry the alias refresh instead of failing with
    // `error_service_not_found`. The alias refresh is part of
    // deregistration, not a post-persist afterthought.
    // As in `service add`: no compose file argument, so the project comes
    // from the `.env` in the process working directory.
    let identity = ComposeIdentity::resolve_for_dir(Path::new("."), None, messages)?;
    finalize_removal(
        &mut state,
        &state_path,
        &state_lock,
        &args.registration_id,
        // `service remove` reports the alias refresh nowhere, so the
        // outcome is dropped here rather than widening this command's
        // output.
        |post_removal| reconcile_dns_aliases(post_removal, &identity, messages).map(|_| ()),
        messages,
    )
    .await?;

    println!("{}", messages.service_remove_success(&args.registration_id));
    Ok(())
}

/// Bails with `error_state_missing` when `state.json` is absent
/// (mirrors `run_service_update`).
///
/// Its own step, ahead of the state lock: a command run in the wrong
/// directory must not leave a lock file there.
fn ensure_state_exists(state_path: &Path, messages: &Messages) -> Result<()> {
    if !state_path.exists() {
        anyhow::bail!(messages.error_state_missing());
    }
    Ok(())
}

/// Returns a clone of the registered entry with this `registration_id`,
/// bailing with `error_service_not_found` when it is not registered.
fn require_service_entry(
    state: &StateFile,
    registration_id: &str,
    messages: &Messages,
) -> Result<ServiceEntry> {
    state
        .services
        .get(registration_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!(messages.error_service_not_found(registration_id)))
}

/// Finalizes the removal: drops the service entry from the in-memory
/// state, runs `reconcile` against that post-removal state, and only then
/// persists `state.json`.
///
/// The persist is deliberately the last step. If `reconcile` (the DNS
/// alias refresh) returns a hard error, the on-disk entry — and its
/// stored role/policy names — is left untouched, so a re-run of
/// `service remove` still finds the service and can retry rather than
/// failing with `error_service_not_found`.
///
/// Async because the persist is: publishing `state.json` costs three
/// disk round trips, which `StateFile::save_async` keeps off the
/// runtime thread `run_service_remove` runs on.
async fn finalize_removal(
    state: &mut StateFile,
    state_path: &Path,
    _state_lock: &StateLock,
    registration_id: &str,
    reconcile: impl FnOnce(&StateFile) -> Result<()>,
    messages: &Messages,
) -> Result<()> {
    state.services.remove(registration_id);
    reconcile(state)?;
    state
        .save_async(state_path)
        .await
        .with_context(|| messages.error_serialize_state_failed())
}

/// Returns the exact per-registration KV suffixes `service add` wrote,
/// as this command's `state.json` entry records them.
///
/// This set is deliberately narrower than the registrar's: it is derived
/// from what the CLI wrote, and it intentionally omits `reissue`, which
/// this command has never deleted. Widening it here would change what
/// `service remove` does to an operator's installation; the registrar's
/// deregister verb, which owns the identities it minted end to end,
/// sweeps the full set instead.
fn service_kv_suffixes(entry: &ServiceEntry) -> Vec<&'static str> {
    let mut suffixes = vec![
        SERVICE_EAB_KV_SUFFIX,
        SERVICE_RESPONDER_HMAC_KV_SUFFIX,
        SERVICE_TRUST_KV_SUFFIX,
    ];
    if matches!(entry.delivery_mode, DeliveryMode::RemoteBootstrap) {
        suffixes.push(SERVICE_SECRET_ID_KV_SUFFIX);
    }
    suffixes
}

fn build_artifact_plan(state: &StateFile, entry: &ServiceEntry) -> ArtifactPlan {
    let secrets_dir = state.secrets_dir();
    let secrets_dirs = vec![
        secrets_dir
            .join(SERVICE_SECRET_DIR)
            .join(&entry.registration_id),
        secrets_dir
            .join(REMOTE_BOOTSTRAP_DIR)
            .join(&entry.registration_id),
    ];
    let dirs = vec![
        // Every generation the agent published for this profile holds a
        // copy of the private key, so deleting the key without them
        // would leave it on disk.
        bootroot::fs_util::generation::generation_root(&entry.key_path, &entry.registration_id),
    ];
    // Shared with every other profile whose key lives in the same
    // directory, so it goes only once the last of their trees has.
    let dirs_if_empty = vec![bootroot::fs_util::generation::generations_dir(
        &entry.key_path,
    )];
    let mut files = vec![entry.cert_path.clone(), entry.key_path.clone()];
    // A `--secret-id-path` override relocates `secret_id`, its sibling
    // `role_id`, and `eab.json` outside the default `<secrets_dir>/
    // services/<registration_id>` directory removed above, so clean those
    // files up too — otherwise a remove-then-re-add to the same override
    // location hits the no-clobber guard. The operator-owned parent
    // directory (which bootroot did not create) is left in place.
    let secret_id_path = &entry.approle.secret_id_path;
    let relocated = !bootroot::fs_util::path_is_within(secret_id_path, secrets_dir).unwrap_or(true);
    if relocated {
        let role_id_path = secret_id_path
            .parent()
            .unwrap_or(Path::new("."))
            .join(SERVICE_ROLE_ID_FILENAME);
        files.push(secret_id_path.clone());
        files.push(role_id_path);
        files.push(service_eab_file_path(secret_id_path));
    }
    ArtifactPlan {
        secrets_dirs,
        dirs,
        dirs_if_empty,
        files,
        agent_config: entry.agent_config_path.clone(),
    }
}

fn print_remove_plan(
    entry: &ServiceEntry,
    kv_paths: &[String],
    artifacts: Option<&ArtifactPlan>,
    strip_config: bool,
    messages: &Messages,
) {
    println!(
        "{}",
        messages.service_remove_plan_header(&entry.registration_id)
    );
    println!(
        "{}",
        messages.service_remove_plan_approle(&entry.approle.role_name)
    );
    println!(
        "{}",
        messages.service_remove_plan_policy(&entry.approle.policy_name)
    );
    for path in kv_paths {
        println!("{}", messages.service_remove_plan_kv(path));
    }
    if let Some(plan) = artifacts {
        for dir in plan.secrets_dirs.iter().chain(&plan.dirs) {
            println!(
                "{}",
                messages.service_remove_plan_artifact(&dir.display().to_string())
            );
        }
        for file in &plan.files {
            println!(
                "{}",
                messages.service_remove_plan_artifact(&file.display().to_string())
            );
        }
        println!(
            "{}",
            messages.service_remove_plan_agent_config(&plan.agent_config.display().to_string())
        );
    } else {
        println!("{}", messages.service_remove_plan_artifacts_preserved());
        if strip_config {
            println!(
                "{}",
                messages.service_remove_plan_agent_config(
                    &entry.agent_config_path.display().to_string()
                )
            );
        }
    }
}

fn confirm_removal(registration_id: &str, messages: &Messages) -> Result<bool> {
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout();
    let mut prompt = Prompt::new(&mut input, &mut output, messages);
    let label = messages.service_remove_confirm_prompt(registration_id);
    let answer = prompt.prompt_text(&format!("{label} [y/N]"), Some("N"))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Deletes every on-disk artifact in `plan`, recording each outcome.
///
/// Every resource is attempted; a failure keeps the entry so a re-run
/// can retry.
fn delete_artifacts(
    tree: &SecretsTree,
    plan: &ArtifactPlan,
    report: &mut TeardownReport,
    messages: &Messages,
) {
    for dir in &plan.secrets_dirs {
        let result = delete_secrets_dir_if_present(tree, dir);
        report.record(&format!("directory {}", dir.display()), result, messages);
    }
    for dir in &plan.dirs {
        let result = delete_dir_if_present(dir);
        report.record(&format!("directory {}", dir.display()), result, messages);
    }
    for dir in &plan.dirs_if_empty {
        match delete_dir_if_empty(dir) {
            Ok(Some(true)) => {
                report.record(&format!("directory {}", dir.display()), Ok(true), messages);
            }
            // Absent, or still holding another profile's tree: neither
            // is this service's to report, and neither is a failure.
            Ok(Some(false) | None) => {}
            Err(err) => {
                report.record(&format!("directory {}", dir.display()), Err(err), messages);
            }
        }
    }
    for file in &plan.files {
        let result = delete_file_if_present(file);
        report.record(&format!("file {}", file.display()), result, messages);
    }
}

/// [`delete_dir_if_present`] for a directory below the secrets
/// directory: through a rooted `tree` without following a name, so a
/// link at the directory is removed itself and a link above it is
/// refused; by path otherwise.
fn delete_secrets_dir_if_present(tree: &SecretsTree, path: &Path) -> Result<bool> {
    if !tree.is_rooted() {
        return delete_dir_if_present(path);
    }
    match tree.remove_dir_all(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => {
            Err(err).with_context(|| format!("Failed to remove directory {}", path.display()))
        }
    }
}

fn delete_dir_if_present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            std::fs::remove_dir_all(path)
                .with_context(|| format!("Failed to remove directory {}", path.display()))?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("Failed to inspect {}", path.display())),
    }
}

/// Removes `path` if it is an empty directory.
///
/// `Ok(Some(true))` means it was removed, `Ok(Some(false))` that it was
/// already absent, and `Ok(None)` that it still holds something and was
/// left in place.
fn delete_dir_if_empty(path: &Path) -> Result<Option<bool>> {
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(Some(true)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Some(false)),
        Err(err) if err.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("Failed to remove directory {}", path.display()))
        }
    }
}

fn delete_file_if_present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            std::fs::remove_file(path)
                .with_context(|| format!("Failed to remove file {}", path.display()))?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("Failed to inspect {}", path.display())),
    }
}

/// Strips bootroot's managed profile block from `agent.toml` in place.
///
/// Removes the managed `[[profiles]]` entry for the service — written
/// under *either* code path's markers (local-file `service add` or
/// `bootroot-remote bootstrap`) — plus its marker comment lines, so a
/// stale block left by the opposite delivery mode (or by an older binary)
/// is cleared regardless of which path wrote it. Crucially it preserves
/// the global `[trust]`/`[openbao]`/`[acme]` tables, which `toml_edit`
/// floats *inside* the marker span: `service remove --strip-config` leaves
/// the cert/key in place for a still-serving host, so it must not drop the
/// config that host's agent depends on. Returns `Ok(true)` when a block
/// was present and removed, `Ok(false)` when the file is absent or carries
/// no managed block (idempotent re-run). The operator-owned file itself is
/// never deleted.
fn strip_managed_profile(path: &Path, registration_id: &str) -> Result<bool> {
    let current = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err).with_context(|| format!("Failed to read {}", path.display()));
        }
    };
    let next = remove_managed_service_profile(&current, registration_id)
        .with_context(|| format!("Failed to update {}", path.display()))?;
    if next == current {
        return Ok(false);
    }
    // Published by rename at the destination's own mode, for the same
    // reason as `service::rerender_local_managed_profile`: the file is
    // `agent.toml`, the early return above has established it exists,
    // and the agent may be re-reading it as this runs. It takes the
    // directory flush — losing the strip leaves the agent renewing a
    // profile the operator removed, and nothing rewrites the file again
    // on its own. The destination is bootroot-owned for the reason
    // recorded there: `agent.toml`'s creating writer has renamed over
    // the name since #613.
    fs_util::atomic_write_blocking(
        fs_util::Destination::bootroot_owned(path),
        next.as_bytes(),
        fs_util::StagedMode::PreserveOrCreate(fs_util::KEY_FILE_MODE),
    )
    .with_context(|| format!("Failed to write {}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use bootroot::trust_bootstrap::{LOCAL_FILE_PROFILE_MARKERS, REMOTE_BOOTSTRAP_PROFILE_MARKERS};
    use tempfile::tempdir;

    use super::*;
    use crate::i18n::test_messages;
    use crate::state::{ServiceEntry, ServiceRoleEntry};

    fn sample_state() -> StateFile {
        StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: BTreeMap::default(),
            approles: BTreeMap::default(),
            services: BTreeMap::default(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: BTreeMap::default(),
            ..Default::default()
        }
    }

    fn sample_entry(name: &str, delivery_mode: DeliveryMode) -> ServiceEntry {
        ServiceEntry {
            registration_id: name.to_string(),
            service_name: name.to_string(),
            delivery_mode,
            hostname: "host1".to_string(),
            domain: "example.com".to_string(),
            agent_config_path: PathBuf::from("/etc/agent.toml"),
            cert_path: PathBuf::from("/certs/cert.pem"),
            key_path: PathBuf::from("/certs/key.pem"),
            instance_id: Some("001".to_string()),
            notes: None,
            post_renew_hooks: Vec::new(),
            approle: ServiceRoleEntry {
                role_name: "bootroot-service-svc".to_string(),
                role_id: "rid".to_string(),
                secret_id_path: PathBuf::from("/s"),
                policy_name: "bootroot-service-svc".to_string(),
                secret_id_ttl: None,
                secret_id_wrap_ttl: None,
                token_bound_cidrs: None,
            },
            agent_email: None,
            agent_server: None,
            agent_responder_url: None,
            cert_group_gid: None,
            cert_owner_uid: None,
            remote_secret_id_path: None,
        }
    }

    #[test]
    fn ensure_state_exists_bails_when_absent() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();
        let state_path = dir.path().join("state.json");
        let err = ensure_state_exists(&state_path, &messages).expect_err("must bail");
        assert_eq!(err.to_string(), messages.error_state_missing());
    }

    #[test]
    fn require_service_entry_not_found_bails() {
        let messages = test_messages();
        let state = sample_state();
        let err = require_service_entry(&state, "missing", &messages).expect_err("must bail");
        assert_eq!(err.to_string(), messages.error_service_not_found("missing"));
    }

    #[test]
    fn require_service_entry_returns_registered_entry() {
        let messages = test_messages();
        let mut state = sample_state();
        state.services.insert(
            "svc".to_string(),
            sample_entry("svc", DeliveryMode::LocalFile),
        );
        let entry = require_service_entry(&state, "svc", &messages).expect("found");
        assert_eq!(entry.registration_id, "svc");
    }

    #[tokio::test]
    async fn finalize_removal_persists_entry_removal_after_reconcile_succeeds() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();
        let state_path = dir.path().join("state.json");
        let mut state = sample_state();
        state.services.insert(
            "svc".to_string(),
            sample_entry("svc", DeliveryMode::LocalFile),
        );
        state.services.insert(
            "keep".to_string(),
            sample_entry("keep", DeliveryMode::LocalFile),
        );
        state.save(&state_path).expect("save");
        let state_lock = crate::state_lock::hold_for_test(&state_path);

        finalize_removal(
            &mut state,
            &state_path,
            &state_lock,
            "svc",
            |post_removal| {
                assert!(
                    !post_removal.services.contains_key("svc"),
                    "reconcile must run against the post-removal state"
                );
                Ok(())
            },
            &messages,
        )
        .await
        .expect("remove");
        assert!(!state.services.contains_key("svc"));

        let reloaded = StateFile::load(&state_path).expect("reload");
        assert!(
            !reloaded.services.contains_key("svc"),
            "removed entry must not survive on disk"
        );
        assert!(
            reloaded.services.contains_key("keep"),
            "other services must be preserved"
        );
    }

    #[tokio::test]
    async fn finalize_removal_keeps_on_disk_entry_when_reconcile_fails() {
        let dir = tempdir().expect("tempdir");
        let messages = test_messages();
        let state_path = dir.path().join("state.json");
        let mut state = sample_state();
        state.services.insert(
            "svc".to_string(),
            sample_entry("svc", DeliveryMode::LocalFile),
        );
        state.save(&state_path).expect("save");
        let state_lock = crate::state_lock::hold_for_test(&state_path);

        let err = finalize_removal(
            &mut state,
            &state_path,
            &state_lock,
            "svc",
            |_| anyhow::bail!("responder detached"),
            &messages,
        )
        .await
        .expect_err("reconcile failure must propagate");
        assert_eq!(err.to_string(), "responder detached");

        // The persist is the last step, so a reconcile failure must leave
        // the on-disk entry intact for a safe, idempotent re-run — a
        // second `service remove` must still find the service rather than
        // failing with `error_service_not_found`.
        let reloaded = StateFile::load(&state_path).expect("reload");
        assert!(
            reloaded.services.contains_key("svc"),
            "entry must survive on disk when the alias reconcile fails"
        );
    }

    #[test]
    fn build_artifact_plan_default_omits_relocated_credential_files() {
        let state = sample_state();
        // Default secret_id under the secrets tree (sample_entry uses "/s",
        // but override detection compares against secrets_dir "secrets").
        let mut entry = sample_entry("svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = state
            .secrets_dir()
            .join("services")
            .join("svc")
            .join("secret_id");
        let plan = build_artifact_plan(&state, &entry);
        // Only the cert and key files, plus the two service dirs.
        assert_eq!(
            plan.files,
            vec![entry.cert_path.clone(), entry.key_path.clone()]
        );
    }

    /// The agent's generation tree for the profile holds copies of the
    /// private key, so `--delete-artifacts` removes it with the key; the
    /// directory above it is shared and goes only when left empty.
    #[test]
    fn build_artifact_plan_removes_the_profiles_generation_tree() {
        let state = sample_state();
        let mut entry = sample_entry("svc", DeliveryMode::LocalFile);
        entry.key_path = PathBuf::from("/etc/agent/svc/key.pem");
        let plan = build_artifact_plan(&state, &entry);

        let generations = PathBuf::from("/etc/agent/svc/.bootroot-generations");
        assert!(
            plan.dirs.contains(&generations.join("svc")),
            "{:?}",
            plan.dirs
        );
        assert!(
            !plan.dirs.contains(&generations),
            "the shared directory is never removed with its contents"
        );
        assert_eq!(plan.dirs_if_empty, vec![generations]);
    }

    /// With the profile's tree deleted, the shared directory goes when
    /// nothing else is in it and stays when another profile's tree is.
    #[test]
    fn the_shared_generations_directory_goes_only_when_left_empty() {
        let dir = tempdir().expect("tempdir");
        let state = sample_state();
        let mut entry = sample_entry("svc", DeliveryMode::LocalFile);
        entry.key_path = dir.path().join("key.pem");
        let plan = build_artifact_plan(&state, &entry);
        let generations = dir.path().join(".bootroot-generations");
        let mine = generations.join("svc");
        let theirs = generations.join("other");
        std::fs::create_dir_all(mine.join("gen-1")).expect("create this profile's tree");
        std::fs::write(mine.join("gen-1").join("key.pem"), b"key").expect("write a key copy");
        std::fs::create_dir_all(&theirs).expect("create another profile's tree");

        assert!(delete_dir_if_present(&mine).expect("remove this profile's tree"));
        assert_eq!(
            delete_dir_if_empty(&plan.dirs_if_empty[0]).expect("not a failure"),
            None,
            "another profile's tree keeps the shared directory"
        );
        assert!(theirs.is_dir());

        std::fs::remove_dir(&theirs).expect("remove the other tree");
        assert_eq!(
            delete_dir_if_empty(&plan.dirs_if_empty[0]).expect("removed"),
            Some(true)
        );
        assert_eq!(
            delete_dir_if_empty(&plan.dirs_if_empty[0]).expect("idempotent"),
            Some(false)
        );
    }

    #[test]
    fn build_artifact_plan_override_deletes_relocated_credential_files() {
        let state = sample_state();
        let mut entry = sample_entry("svc", DeliveryMode::LocalFile);
        let agent_dir = PathBuf::from("/etc/agent/svc");
        entry.approle.secret_id_path = agent_dir.join("secret_id");
        let plan = build_artifact_plan(&state, &entry);

        assert!(plan.files.contains(&agent_dir.join("secret_id")));
        assert!(plan.files.contains(&agent_dir.join("role_id")));
        assert!(plan.files.contains(&agent_dir.join("eab.json")));
        // The operator-owned parent directory is not scheduled for removal.
        assert!(!plan.dirs.contains(&agent_dir));
    }

    fn kv_paths_for(entry: &ServiceEntry) -> Vec<String> {
        service_kv_suffixes(entry)
            .iter()
            .map(|suffix| service_kv_path(&entry.registration_id, suffix))
            .collect()
    }

    #[test]
    fn service_kv_paths_local_file_omits_secret_id() {
        let entry = sample_entry("svc", DeliveryMode::LocalFile);
        assert_eq!(
            kv_paths_for(&entry),
            vec![
                "bootroot/services/svc/eab".to_string(),
                "bootroot/services/svc/http_responder_hmac".to_string(),
                "bootroot/services/svc/trust".to_string(),
            ]
        );
    }

    #[test]
    fn service_kv_paths_remote_bootstrap_includes_secret_id() {
        let entry = sample_entry("svc", DeliveryMode::RemoteBootstrap);
        let paths = kv_paths_for(&entry);
        assert!(paths.contains(&"bootroot/services/svc/secret_id".to_string()));
        assert_eq!(paths.len(), 4);
    }

    /// The CLI's set intentionally continues not to delete `reissue`:
    /// widening it here would change what `service remove` does to an
    /// operator's installation.
    #[test]
    fn service_kv_suffixes_intentionally_exclude_reissue_and_the_binding() {
        for mode in [DeliveryMode::LocalFile, DeliveryMode::RemoteBootstrap] {
            let entry = sample_entry("svc", mode);
            let suffixes = service_kv_suffixes(&entry);
            assert!(!suffixes.contains(&bootroot::trust_bootstrap::SERVICE_REISSUE_KV_SUFFIX));
            assert!(!suffixes.contains(&"registrar_binding"));
        }
    }

    #[test]
    fn delete_dir_if_present_reports_absent_then_removed() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("svc");
        assert!(!delete_dir_if_present(&target).expect("absent ok"));
        std::fs::create_dir(&target).expect("create");
        std::fs::write(target.join("f"), b"x").expect("write");
        assert!(delete_dir_if_present(&target).expect("removed ok"));
        assert!(!target.exists());
        // Idempotent re-run.
        assert!(!delete_dir_if_present(&target).expect("absent again"));
    }

    #[test]
    fn delete_file_if_present_reports_absent_then_removed() {
        let dir = tempdir().expect("tempdir");
        let target = dir.path().join("cert.pem");
        assert!(!delete_file_if_present(&target).expect("absent ok"));
        std::fs::write(&target, b"x").expect("write");
        assert!(delete_file_if_present(&target).expect("removed ok"));
        assert!(!delete_file_if_present(&target).expect("absent again"));
    }

    #[test]
    fn strip_managed_profile_removes_block_and_is_idempotent() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        let block = bootroot::trust_bootstrap::render_managed_profile_block(
            LOCAL_FILE_PROFILE_MARKERS.begin_prefix,
            LOCAL_FILE_PROFILE_MARKERS.end_prefix,
            "svc",
            "svc",
            "001",
            "host1",
            Path::new("/certs/cert.pem"),
            Path::new("/certs/key.pem"),
            None,
            None,
        );
        let contents = bootroot::trust_bootstrap::upsert_managed_profile_block(
            "email = \"a@b.c\"\n",
            LOCAL_FILE_PROFILE_MARKERS.begin_prefix,
            LOCAL_FILE_PROFILE_MARKERS.end_prefix,
            "svc",
            &block,
        );
        std::fs::write(&path, &contents).expect("write");

        assert!(strip_managed_profile(&path, "svc").expect("strip ok"));
        let after = std::fs::read_to_string(&path).expect("read");
        assert!(!after.contains("[[profiles]]"));
        assert!(after.contains("email = \"a@b.c\""));

        // Idempotent: the file still exists, no block, returns false.
        assert!(!strip_managed_profile(&path, "svc").expect("strip idempotent"));
        assert!(path.exists());
    }

    /// A stale block may sit under the *opposite* path's markers after a
    /// delivery-mode transition. `--strip-config` must clear it regardless
    /// of which path wrote it, so strip recognises the remote markers too.
    #[test]
    fn strip_managed_profile_removes_remote_marker_block() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        let block = bootroot::trust_bootstrap::render_managed_profile_block(
            REMOTE_BOOTSTRAP_PROFILE_MARKERS.begin_prefix,
            REMOTE_BOOTSTRAP_PROFILE_MARKERS.end_prefix,
            "svc",
            "svc",
            "001",
            "host1",
            Path::new("/certs/cert.pem"),
            Path::new("/certs/key.pem"),
            None,
            None,
        );
        let contents = format!("email = \"a@b.c\"\n\n{block}\n");
        std::fs::write(&path, &contents).expect("write");

        assert!(strip_managed_profile(&path, "svc").expect("strip ok"));
        let after = std::fs::read_to_string(&path).expect("read");
        assert!(!after.contains("[[profiles]]"));
        assert!(!after.contains(REMOTE_BOOTSTRAP_PROFILE_MARKERS.begin_prefix));
        assert!(after.contains("email = \"a@b.c\""));
    }

    /// On a real host `agent.toml` the profile is written first, then the
    /// `[acme]`/`[trust]`/`[openbao]` tables are upserted; `toml_edit`
    /// floats the end-marker comment past them, so those global tables end
    /// up *inside* the marker span. `--strip-config` keeps the cert/key for
    /// a still-serving host and does not re-sync, so it must clear only the
    /// profile and leave every global table intact.
    #[test]
    fn strip_managed_profile_preserves_floated_global_tables() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        let block = bootroot::trust_bootstrap::render_managed_profile_block(
            LOCAL_FILE_PROFILE_MARKERS.begin_prefix,
            LOCAL_FILE_PROFILE_MARKERS.end_prefix,
            "svc",
            "svc",
            "001",
            "host1",
            Path::new("/certs/cert.pem"),
            Path::new("/certs/key.pem"),
            None,
            None,
        );
        // Build the file the way the real pipeline does: profile first,
        // then the global sections upserted on top so their tables float
        // inside the marker span.
        let contents = bootroot::trust_bootstrap::upsert_managed_profile_block(
            "email = \"a@b.c\"\n",
            LOCAL_FILE_PROFILE_MARKERS.begin_prefix,
            LOCAL_FILE_PROFILE_MARKERS.end_prefix,
            "svc",
            &block,
        );
        let contents = bootroot::toml_util::upsert_section_keys(
            &contents,
            "acme",
            &[("http_responder_hmac", "hmac".into())],
        )
        .expect("acme");
        let contents = bootroot::toml_util::upsert_section_keys(
            &contents,
            "trust",
            &[
                ("ca_bundle_path", "certs/ca.pem".into()),
                ("trusted_ca_sha256", "[\"abc\"]".into()),
            ],
        )
        .expect("trust");
        let contents = bootroot::toml_util::upsert_section_keys(
            &contents,
            "openbao",
            &[("addr", "http://localhost:8200".into())],
        )
        .expect("openbao");
        // Sanity: the end marker floated past the global tables.
        let end = format!("{} svc", LOCAL_FILE_PROFILE_MARKERS.end_prefix);
        let end_pos = contents.find(&end).expect("end marker present");
        assert!(
            contents[..end_pos].contains("[openbao]"),
            "test premise: global tables must float inside the span:\n{contents}"
        );
        std::fs::write(&path, &contents).expect("write");

        assert!(strip_managed_profile(&path, "svc").expect("strip ok"));
        let after = std::fs::read_to_string(&path).expect("read");
        assert!(
            !after.contains("[[profiles]]"),
            "profile left behind: {after}"
        );
        assert!(
            !after.contains(LOCAL_FILE_PROFILE_MARKERS.begin_prefix),
            "begin marker left behind: {after}"
        );
        assert!(
            !after.contains(LOCAL_FILE_PROFILE_MARKERS.end_prefix),
            "end marker left behind: {after}"
        );
        // The global tables the running agent depends on survive.
        assert!(after.contains("[trust]"), "trust dropped: {after}");
        assert!(
            after.contains("ca_bundle_path = \"certs/ca.pem\""),
            "{after}"
        );
        assert!(after.contains("trusted_ca_sha256 = [\"abc\"]"), "{after}");
        assert!(after.contains("[openbao]"), "openbao dropped: {after}");
        assert!(
            after.contains("addr = \"http://localhost:8200\""),
            "{after}"
        );
        assert!(after.contains("[acme]"), "acme dropped: {after}");
        assert!(after.contains("http_responder_hmac = \"hmac\""), "{after}");
        assert!(after.contains("email = \"a@b.c\""), "{after}");

        // The stripped file must still parse as valid TOML.
        after
            .parse::<toml_edit::DocumentMut>()
            .expect("valid TOML after strip");

        // Idempotent re-run: no profile remains, returns false.
        assert!(!strip_managed_profile(&path, "svc").expect("idempotent"));
    }

    /// The exact #662 duplicate — a local-file block and a remote-bootstrap
    /// block for the same service — is what an already-affected host carries.
    /// `--strip-config` must clear *both* profile entries and all markers so
    /// no orphaned, marker-less profile is left behind.
    #[test]
    fn strip_managed_profile_clears_both_transition_blocks() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        let render = |markers: bootroot::trust_bootstrap::ManagedProfileMarkers| {
            bootroot::trust_bootstrap::render_managed_profile_block(
                markers.begin_prefix,
                markers.end_prefix,
                "svc",
                "svc",
                "001",
                "host1",
                Path::new("/certs/cert.pem"),
                Path::new("/certs/key.pem"),
                None,
                None,
            )
        };
        let local = render(LOCAL_FILE_PROFILE_MARKERS);
        let remote = render(REMOTE_BOOTSTRAP_PROFILE_MARKERS);
        let contents = format!(
            "email = \"a@b.c\"\n\n{local}\n\n{remote}\n\n[trust]\nca_bundle_path = \"c\"\n"
        );
        std::fs::write(&path, &contents).expect("write");

        assert!(strip_managed_profile(&path, "svc").expect("strip ok"));
        let after = std::fs::read_to_string(&path).expect("read");
        assert!(
            !after.contains("[[profiles]]"),
            "profile left behind: {after}"
        );
        assert!(
            !after.contains("registration_id = \"svc\""),
            "orphaned profile left behind: {after}"
        );
        assert!(
            !after.contains(LOCAL_FILE_PROFILE_MARKERS.begin_prefix)
                && !after.contains(REMOTE_BOOTSTRAP_PROFILE_MARKERS.begin_prefix),
            "markers left behind: {after}"
        );
        assert!(after.contains("[trust]"), "trust dropped: {after}");
        after
            .parse::<toml_edit::DocumentMut>()
            .expect("valid TOML after strip");
        assert!(!strip_managed_profile(&path, "svc").expect("idempotent"));
    }

    #[test]
    fn strip_managed_profile_absent_file_is_noop() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("missing.toml");
        assert!(!strip_managed_profile(&path, "svc").expect("absent ok"));
    }

    /// An operator-owned `[[profiles]]` entry sharing the `registration_id`
    /// but carrying no bootroot managed marker must survive `--strip-config`
    /// untouched. Stripping is scoped to bootroot's managed profile, so with
    /// no managed marker present the file is left byte-for-byte unchanged and
    /// the strip reports no change.
    #[test]
    fn strip_managed_profile_preserves_unmarked_operator_profile() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("agent.toml");
        let contents = "email = \"a@b.c\"\n\n\
[[profiles]]\n\
registration_id = \"svc\"\n\
service_name = \"svc\"\n\
instance_id = \"001\"\n\n\
[trust]\nca_bundle_path = \"c\"\n";
        std::fs::write(&path, contents).expect("write");

        assert!(!strip_managed_profile(&path, "svc").expect("strip noop"));
        let after = std::fs::read_to_string(&path).expect("read");
        assert_eq!(
            after, contents,
            "unmarked operator profile must be left intact: {after}"
        );
    }

    /// Through a rooted handle a link at the service's directory is
    /// removed itself, and the directory it points at is kept.
    #[test]
    fn rooted_delete_artifacts_removes_a_link_and_keeps_its_target() {
        let root = crate::test_support::SwapRoot::new();
        let state = StateFile {
            secrets_dir: Some(root.secrets.clone()),
            ..sample_state()
        };
        let mut entry = sample_entry("svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = root.secrets.join("services").join("svc").join("secret_id");
        entry.key_path = root.root().join("svc").join("key.pem");
        entry.cert_path = root.root().join("svc").join("cert.pem");
        root.write("remote-bootstrap/services/svc/bootstrap.json", "{}");
        let plan = build_artifact_plan(&state, &entry);
        let tree = root.rooted();
        let before = root.outside_snapshot();
        std::fs::create_dir_all(root.secrets.join("services")).unwrap();
        let link = root.swap("services/svc", &root.outside);

        let mut report = TeardownReport::default();
        delete_artifacts(&tree, &plan, &mut report, &test_messages());
        assert!(
            std::fs::symlink_metadata(&link).is_err(),
            "the link is removed"
        );
        assert!(!root.secrets.join("remote-bootstrap/services/svc").exists());
        assert_eq!(root.outside_snapshot(), before, "its target is kept");
    }

    /// A link above the service's directory is refused, and nothing it
    /// points at is removed.
    #[test]
    fn rooted_delete_artifacts_refuses_a_swapped_services_dir() {
        let root = crate::test_support::SwapRoot::new();
        let tree = root.rooted();
        std::fs::create_dir_all(root.outside.join("svc")).unwrap();
        std::fs::write(root.outside.join("svc").join("secret_id"), "OUTSIDE").unwrap();
        let before = root.outside_snapshot();
        let link = root.swap("services", &root.outside);
        let err = delete_secrets_dir_if_present(&tree, &link.join("svc")).unwrap_err();
        crate::test_support::assert_error_names(&err, &link);
        assert_eq!(root.outside_snapshot(), before);

        // Absent is not a failure, through either handle.
        let path_based = SecretsTree::open(&root.secrets).unwrap();
        for tree in [&tree, &path_based] {
            assert!(!delete_secrets_dir_if_present(tree, &root.secrets.join("absent")).unwrap());
        }
    }

    /// Over equivalent populated trees, the rooted removal removes what
    /// the path-based one removes, reports it the same way, and keeps the
    /// same parents.
    #[test]
    fn rooted_secrets_dir_removal_matches_the_path_based_removal() {
        for rooted in [false, true] {
            let root = crate::test_support::SwapRoot::new();
            root.write("services/svc/secret_id", "SECRET-ID");
            root.write("services/svc/nested/file", "NESTED");
            root.write("remote-bootstrap/services/svc/bootstrap.json", "{}");
            let tree = if rooted {
                root.rooted()
            } else {
                SecretsTree::open(&root.secrets).unwrap()
            };
            assert_eq!(tree.is_rooted(), rooted);
            let service_dir = root.secrets.join("services").join("svc");
            let bootstrap_dir = root
                .secrets
                .join("remote-bootstrap")
                .join("services")
                .join("svc");
            for dir in [&service_dir, &bootstrap_dir] {
                assert!(
                    delete_secrets_dir_if_present(&tree, dir).unwrap(),
                    "rooted={rooted}: {}",
                    dir.display()
                );
                assert!(
                    !delete_secrets_dir_if_present(&tree, dir).unwrap(),
                    "rooted={rooted}: {}",
                    dir.display()
                );
            }
            for dir in [&service_dir, &bootstrap_dir] {
                assert!(
                    std::fs::symlink_metadata(dir).is_err(),
                    "rooted={rooted}: {} is removed",
                    dir.display()
                );
            }
            for parent in [
                root.secrets.join("services"),
                root.secrets.join("remote-bootstrap").join("services"),
            ] {
                assert!(
                    std::fs::symlink_metadata(&parent)
                        .unwrap()
                        .file_type()
                        .is_dir(),
                    "rooted={rooted}: {} is kept",
                    parent.display()
                );
            }
        }
    }
}
