mod approle;
mod local_config;
mod remote_bootstrap;
mod remove;
pub(crate) mod resolve;
mod secrets;

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use bootroot::fs_util;
use bootroot::fs_util::SecretsTree;
use bootroot::openbao::{OpenBaoClient, SecretIdOptions};

use crate::cli::args::{ServiceAddArgs, ServiceInfoArgs, ServiceUpdateArgs};
use crate::cli::output::{
    ServiceAddAppliedPaths, ServiceAddPlan, ServiceAddRemoteBootstrap, ServiceAddSummaryOptions,
    print_service_add_plan, print_service_add_summary, print_service_info_summary,
};
use crate::commands::compose_project::ComposeIdentity;
use crate::commands::constants::DEFAULT_SECRET_ID_WRAP_TTL;
use crate::commands::dns_alias::{DnsAliasOutcome, register_dns_alias};
use crate::commands::init::validate_secret_id_ttl;
use crate::commands::openbao_auth::authenticate_openbao_client;
use crate::i18n::Messages;
use crate::state::{DeliveryMode, PendingServiceAdd, ServiceEntry, ServiceRoleEntry, StateFile};
use crate::state_lock::StateLock;

pub(super) const SERVICE_SECRET_DIR: &str = "services";
pub(super) const SERVICE_ROLE_ID_FILENAME: &str = "role_id";
pub(super) const SERVICE_SECRET_ID_FILENAME: &str = "secret_id";
pub(crate) const SERVICE_EAB_FILENAME: &str = "eab.json";
pub(super) const REMOTE_BOOTSTRAP_DIR: &str = "remote-bootstrap/services";
pub(super) const REMOTE_BOOTSTRAP_FILENAME: &str = "bootstrap.json";
pub(super) const MANAGED_PROFILE_BEGIN_PREFIX: &str =
    bootroot::trust_bootstrap::LOCAL_FILE_PROFILE_MARKERS.begin_prefix;
pub(super) const MANAGED_PROFILE_END_PREFIX: &str =
    bootroot::trust_bootstrap::LOCAL_FILE_PROFILE_MARKERS.end_prefix;
pub(super) const DEFAULT_AGENT_EMAIL: &str = "admin@example.com";
pub(super) const DEFAULT_AGENT_SERVER: &str = "https://localhost:9000/acme/acme/directory";
pub(super) const DEFAULT_AGENT_RESPONDER_URL: &str = "http://127.0.0.1:8080";

/// Derives a service's `eab.json` path (adjacent to its `secret_id`),
/// matching what `apply_local_service_configs` provisions.  Every
/// local `bootroot-agent` invocation (the documented daemon run
/// command and the `verify` oneshot) must pass this path via
/// `--eab-file`; the file lives outside `agent.toml`, so an
/// invocation that omits the flag silently attempts open enrollment.
pub(crate) fn service_eab_file_path(secret_id_path: &Path) -> std::path::PathBuf {
    secret_id_path
        .parent()
        .unwrap_or(Path::new("."))
        .join(SERVICE_EAB_FILENAME)
}

/// Returns the default secrets-tree `secret_id` location for a
/// registration, used when the operator did not pass
/// `--secret-id-path`. Keyed on `registration_id` so two registrations
/// of one component on one host do not share a credential directory.
fn default_service_secret_id_path(secrets_dir: &Path, registration_id: &str) -> std::path::PathBuf {
    secrets_dir
        .join(SERVICE_SECRET_DIR)
        .join(registration_id)
        .join(SERVICE_SECRET_ID_FILENAME)
}

/// Resolves the effective `secret_id` path for a service: the operator's
/// absolute `--secret-id-path` override when supplied, otherwise the
/// default under `<secrets_dir>/services/<registration_id>/`. This single value is
/// the source of truth persisted to `entry.approle.secret_id_path`.
fn resolved_secret_id_path(
    resolved: &ResolvedServiceAdd,
    secrets_dir: &Path,
) -> std::path::PathBuf {
    resolved
        .secret_id_path_override
        .clone()
        .unwrap_or_else(|| default_service_secret_id_path(secrets_dir, &resolved.registration_id))
}

/// Derives the sibling `role_id` path for a resolved `secret_id` path.
fn role_id_sibling_path(secret_id_path: &Path) -> std::path::PathBuf {
    secret_id_path
        .parent()
        .unwrap_or(Path::new("."))
        .join(SERVICE_ROLE_ID_FILENAME)
}

/// Writes the origin `role_id` and `secret_id` credential files, rolling
/// back a freshly-created override `role_id` if the `secret_id` write
/// fails.
///
/// For an override both files are created no-clobber, so a stale
/// pre-existing `secret_id` fails after a fresh `role_id` was already
/// written. At that point no state entry exists yet and
/// `service remove --delete-artifacts` has nothing to clean, so a retry
/// would trip the no-clobber guard on our own leftover `role_id`.
/// Removing it on failure lets the operator re-add once the stale
/// `secret_id` is cleared. The default (no-override) path overwrites, so
/// it never fails here; the rollback is gated on `is_override`.
async fn write_origin_credential_files(
    tree: &Arc<SecretsTree>,
    role_id_path: &Path,
    secret_id_path: &Path,
    role_id: &str,
    secret_id: &str,
    is_override: bool,
    messages: &Messages,
) -> Result<()> {
    approle::write_role_id_file(tree, role_id_path, role_id, is_override, messages).await?;
    if let Err(err) =
        approle::write_secret_id_file(tree, secret_id_path, secret_id, is_override, messages).await
    {
        if is_override {
            let _ = tokio::fs::remove_file(role_id_path).await;
        }
        return Err(err);
    }
    Ok(())
}

/// Rolls back the freshly-created override `role_id`/`secret_id` files if
/// `service add` aborts before the state entry is persisted.
///
/// The two override credentials are created no-clobber. Once written,
/// several later `service add` steps can still fail (KV sync, local
/// config/EAB/CA-bundle rendering, the state save). If any does, no
/// state entry exists yet, so `service remove --delete-artifacts` cannot
/// reach the relocated files and a retry would trip the no-clobber guard
/// on bootroot's own leftover. This guard removes them on any such early
/// return; a successful save calls [`Self::disarm`] so they persist. Only
/// the no-clobber credentials need rollback — `eab.json`/`agent.toml`/CA
/// bundle are overwrite-able and never block a re-add. The default
/// (no-override) path stores its files under the secrets tree, which
/// service removal reclaims, so the guard is only armed for an override.
struct OverrideCredentialRollback<'a> {
    role_id_path: &'a Path,
    secret_id_path: &'a Path,
    armed: bool,
}

impl<'a> OverrideCredentialRollback<'a> {
    fn armed(role_id_path: &'a Path, secret_id_path: &'a Path) -> Self {
        Self {
            role_id_path,
            secret_id_path,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OverrideCredentialRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            // Best-effort synchronous cleanup on the error path; `Drop`
            // cannot be async, and a single unlink is negligible.
            let _ = remove_override_credentials(self.role_id_path, self.secret_id_path);
        }
    }
}

/// Unlinks an override `secret_id` and its sibling `role_id`, treating
/// an absent file as already removed. Both unlinks are attempted; the
/// first other failure is returned, naming its path.
fn remove_override_credentials(role_id_path: &Path, secret_id_path: &Path) -> std::io::Result<()> {
    let unlink = |path: &Path| match std::fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(std::io::Error::new(
            err.kind(),
            format!("{}: {err}", path.display()),
        )),
        _ => Ok(()),
    };
    let secret_id = unlink(secret_id_path);
    let role_id = unlink(role_id_path);
    secret_id.and(role_id)
}

/// Clears the way for this run's no-clobber `--secret-id-path`
/// credentials before anything is recorded or issued, and returns the
/// override as the pending record stores it (parent canonicalized), or
/// `None` without an override.
///
/// A pending record for this id naming the same path means an earlier,
/// interrupted run of this add may have left the two files, which the
/// no-clobber writer would refuse; they are removed unless a committed
/// registration or another pending add also claims the `secret_id` or
/// the shared `role_id`. Any other run refuses either file existing —
/// the writer's own no-clobber refusal, moved ahead of the record and
/// of provisioning and issuance (it runs after `OpenBao`
/// authentication, which in `AppRole` mode has already sent a login
/// request) — so a recorded path never holds a file bootroot did not
/// create.
fn prepare_override_credentials(
    state: &StateFile,
    resolved: &ResolvedServiceAdd,
    messages: &Messages,
) -> Result<Option<std::path::PathBuf>> {
    let Some(secret_id_path) = resolved.secret_id_path_override.as_deref() else {
        return Ok(None);
    };
    let (Some(parent), Some(file_name)) = (secret_id_path.parent(), secret_id_path.file_name())
    else {
        anyhow::bail!(
            messages
                .error_service_secret_id_path_parent_missing(&secret_id_path.display().to_string())
        );
    };
    let recorded = parent
        .canonicalize()
        .with_context(|| {
            format!(
                "failed to canonicalize override parent {}",
                parent.display()
            )
        })?
        .join(file_name);
    let role_id_path = role_id_sibling_path(secret_id_path);

    let resumes_own_attempt = state
        .pending_service_adds
        .get(&resolved.registration_id)
        .and_then(|pending| pending.secret_id_path_override.as_deref())
        == Some(recorded.as_path());
    if !resumes_own_attempt {
        for path in [secret_id_path, role_id_path.as_path()] {
            // Only a definite absence lets the add proceed: an unreadable
            // path would otherwise reach the no-clobber writer, and its
            // refusal, after a `secret_id` was already minted.
            match std::fs::symlink_metadata(path) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to inspect override credential {}", path.display())
                    });
                }
                Ok(_) => anyhow::bail!(
                    messages.error_service_secret_id_path_exists(&path.display().to_string())
                ),
            }
        }
        return Ok(Some(recorded));
    }

    let committed = state.services.values().map(|entry| {
        (
            &entry.registration_id,
            entry.approle.secret_id_path.as_path(),
        )
    });
    let pending = state
        .pending_service_adds
        .iter()
        .filter(|(id, _)| **id != resolved.registration_id)
        .filter_map(|(id, pending)| Some((id, pending.secret_id_path_override.as_deref()?)));
    let claim = committed.chain(pending).find_map(|(claimant, claimed)| {
        if same_local_file(claimed, secret_id_path) {
            Some((claimant, secret_id_path))
        } else if same_local_file(&role_id_sibling_path(claimed), &role_id_path) {
            Some((claimant, role_id_path.as_path()))
        } else {
            None
        }
    });
    if let Some((claimant, claimed_path)) = claim {
        anyhow::bail!(
            messages.error_service_secret_id_path_claimed(
                &claimed_path.display().to_string(),
                claimant,
            )
        );
    }
    remove_override_credentials(&role_id_path, secret_id_path)
        .context("failed to remove credentials left by an interrupted service add")?;
    Ok(Some(recorded))
}

/// Reports whether two local paths name the same file.
/// Paths resolved by this binary are stored absolute and lexically
/// normalized, so a literal comparison covers equivalent spellings;
/// the canonicalizing fallback additionally resolves symlinks for
/// files that exist, so a symlinked spelling of a registered file
/// cannot bypass a one-file-per-service guard.
fn same_local_file(registered: &Path, candidate: &Path) -> bool {
    if registered == candidate {
        return true;
    }
    match (
        std::fs::canonicalize(registered),
        std::fs::canonicalize(candidate),
    ) {
        (Ok(registered), Ok(candidate)) => registered == candidate,
        _ => false,
    }
}

/// Resolves an operator-supplied ACME account email to the concrete
/// value embedded in the `agent.toml` baseline / the remote-bootstrap
/// artifact.  Falls back to [`DEFAULT_AGENT_EMAIL`] when the operator
/// did not pass `--agent-email` on `service add`.
pub(super) fn effective_agent_email(value: Option<&str>) -> &str {
    value.unwrap_or(DEFAULT_AGENT_EMAIL)
}

/// Resolves an operator-supplied ACME directory URL to the concrete
/// value embedded in the baseline.  Falls back to
/// [`DEFAULT_AGENT_SERVER`].
pub(super) fn effective_agent_server(value: Option<&str>) -> &str {
    value.unwrap_or(DEFAULT_AGENT_SERVER)
}

/// Resolves an operator-supplied HTTP-01 responder admin URL to the
/// concrete value embedded in the baseline.  Falls back to
/// [`DEFAULT_AGENT_RESPONDER_URL`].
pub(super) fn effective_agent_responder_url(value: Option<&str>) -> &str {
    value.unwrap_or(DEFAULT_AGENT_RESPONDER_URL)
}
pub(super) use bootroot::trust_bootstrap::CA_BUNDLE_PEM_KEY as SERVICE_CA_BUNDLE_PEM_KEY;

pub(super) struct ServiceAppRoleMaterialized {
    pub(super) role_name: String,
    pub(super) role_id: String,
    pub(super) secret_id: String,
    pub(super) policy_name: String,
}

pub(super) struct LocalApplyResult {
    agent_config: String,
    eab_file: String,
}

pub(super) struct RemoteBootstrapResult {
    bootstrap_file: String,
    remote_run_command: String,
    wrapped: bool,
}

pub(super) struct ServiceSyncMaterial {
    pub(super) eab_kid: Option<String>,
    pub(super) eab_hmac: Option<String>,
    pub(super) responder_hmac: String,
    pub(super) trusted_ca_sha256: Vec<String>,
    pub(super) ca_bundle_pem: String,
}

pub(super) struct CaTrustMaterial {
    pub(super) trusted_ca_sha256: Vec<String>,
}

pub(crate) use remove::run_service_remove;
pub(crate) use resolve::ResolvedServiceAdd;

pub(crate) async fn run_service_add(args: &ServiceAddArgs, messages: &Messages) -> Result<()> {
    let state_path = StateFile::default_path();
    if !state_path.exists() {
        anyhow::bail!(messages.error_state_missing());
    }
    let preview = args.dry_run || args.print_only;
    // A preview writes nothing, so it neither waits for a writer nor
    // leaves a lock file. An apply holds the lock from before the load
    // to after the commit's save.
    let state_lock = if preview {
        None
    } else {
        Some(StateLock::acquire(&state_path, messages).await?)
    };
    let mut state =
        StateFile::load(&state_path).with_context(|| messages.error_parse_state_failed())?;

    let resolved = resolve::resolve_service_add_args(args, messages, preview)?;

    resolve::validate_service_add(&resolved, messages)?;
    resolve::validate_secret_id_path_override(
        resolved.secret_id_path_override.as_deref(),
        state.secrets_dir(),
        messages,
    )?;

    if let Some(ref ttl) = resolved.secret_id_ttl {
        if let Some(warning) = validate_secret_id_ttl(ttl, messages)? {
            eprintln!("{warning}");
        }
        eprintln!("{}", messages.hint_secret_id_ttl_rotation_cadence());
    }

    let agent_config = resolved.agent_config.display().to_string();
    let cert_path = resolved.cert_path.display().to_string();
    let key_path = resolved.key_path.display().to_string();
    let plan = ServiceAddPlan {
        registration_id: &resolved.registration_id,
        service_name: &resolved.service_name,
        delivery_mode: resolved.delivery_mode,
        hostname: &resolved.hostname,
        domain: &resolved.domain,
        agent_config: &agent_config,
        cert_path: &cert_path,
        key_path: &key_path,
        instance_id: resolved.instance_id.as_deref(),
        notes: resolved.notes.as_deref(),
        post_renew_hooks: &resolved.post_renew_hooks,
    };
    print_service_add_plan(&plan, messages);

    if let Some(existing) = state.services.get(&resolved.registration_id).cloned() {
        if is_idempotent_remote_rerun(&existing, &resolved) {
            return run_service_add_remote_idempotent(&state, &existing, &resolved, messages).await;
        }
        if is_policy_only_mismatch(&existing, &resolved) {
            anyhow::bail!(messages.error_service_policy_mismatch());
        }
        anyhow::bail!(messages.error_service_duplicate(&resolved.registration_id));
    }

    // One `agent.toml` serves exactly one local-file registration: the
    // top-level `[openbao]` section holds a single AppRole identity, so a
    // second registration writing the same file would overwrite the
    // first's `role_id`/`secret_id`/`state_path` and break its KV reads
    // under per-registration policies. Multiple `[[profiles]]` are
    // reserved for instances sharing one `registration_id` — two
    // registrations of one component, which share a `service_name`, own
    // separate AppRoles and so need separate configs.
    if matches!(resolved.delivery_mode, DeliveryMode::LocalFile) {
        if let Some(conflict) = state.services.values().find(|entry| {
            matches!(entry.delivery_mode, DeliveryMode::LocalFile)
                && same_local_file(&entry.agent_config_path, &resolved.agent_config)
        }) {
            anyhow::bail!(messages.error_service_agent_config_conflict(
                &resolved.agent_config.display().to_string(),
                &conflict.registration_id,
            ));
        }
        // The state check alone misses a service removed without
        // `--strip-config` / `--delete-artifacts`: its entry is gone but
        // its managed profile block survives in the file, and the agent
        // groups and fast-polls every profile in the config — the stale
        // service would run under the new service's AppRole identity.
        // Inspect the target file itself for another service's block.
        if resolved.agent_config.exists() {
            let contents = std::fs::read_to_string(&resolved.agent_config).with_context(|| {
                messages.error_read_file_failed(&resolved.agent_config.display().to_string())
            })?;
            if let Some(stale) =
                bootroot::trust_bootstrap::find_foreign_managed_profile_registration(
                    &contents,
                    &resolved.registration_id,
                )
            {
                anyhow::bail!(messages.error_service_agent_config_stale_profile(
                    &resolved.agent_config.display().to_string(),
                    &stale,
                ));
            }
        }
    }

    let Some(state_lock) = state_lock.as_ref() else {
        run_service_add_preview(&state, &resolved, messages).await?;
        return Ok(());
    };

    run_service_add_apply(&mut state, &state_path, state_lock, &resolved, messages).await
}

#[allow(clippy::too_many_lines)] // Keeps preview output and optional trust lookup together.
async fn run_service_add_preview(
    state: &StateFile,
    resolved: &ResolvedServiceAdd,
    messages: &Messages,
) -> Result<()> {
    let preview_entry = build_preview_service_entry(resolved, state);
    let preview_secret_id_path = resolved_secret_id_path(resolved, state.secrets_dir());
    let mut note = messages.service_summary_preview_mode().to_string();
    let mut trusted_ca_sha256: Option<Vec<String>> = None;
    let Some(auth) = resolved.runtime_auth.as_ref() else {
        note.push('\n');
        note.push_str(messages.service_summary_preview_trust_skipped_no_token());
        print_service_add_summary(
            &preview_entry,
            &preview_secret_id_path,
            ServiceAddSummaryOptions {
                applied: None,
                remote: None,
                trusted_ca_sha256: None,
                show_snippets: true,
                note: Some(note),
                dns_alias: None,
            },
            messages,
        );
        return Ok(());
    };
    {
        let mut client = match OpenBaoClient::with_local_trust(
            &state.openbao_url,
            state.secrets_dir(),
            state.openbao_allow_classical_key_exchange,
        )
        .with_context(|| messages.error_openbao_client_create_failed())
        {
            Ok(client) => client,
            Err(err) => {
                if bootroot::tls::external::external_tls_failure(&err).is_some() {
                    return Err(err);
                }
                note.push('\n');
                note.push_str(
                    &messages.service_summary_preview_trust_lookup_failed(err.to_string().as_str()),
                );
                print_service_add_summary(
                    &preview_entry,
                    &preview_secret_id_path,
                    ServiceAddSummaryOptions {
                        applied: None,
                        remote: None,
                        trusted_ca_sha256: None,
                        show_snippets: true,
                        note: Some(note),
                        dns_alias: None,
                    },
                    messages,
                );
                return Ok(());
            }
        };
        match authenticate_openbao_client(&mut client, auth, messages).await {
            Ok(()) => {
                match secrets::read_ca_trust_material(&client, &state.kv_mount, messages).await {
                    Ok(Some(material)) => trusted_ca_sha256 = Some(material.trusted_ca_sha256),
                    Ok(None) => {
                        note.push('\n');
                        note.push_str(messages.service_summary_preview_trust_not_found());
                    }
                    Err(err) => {
                        if bootroot::tls::external::external_tls_failure(&err).is_some() {
                            return Err(err);
                        }
                        note.push('\n');
                        note.push_str(
                            &messages.service_summary_preview_trust_lookup_failed(
                                err.to_string().as_str(),
                            ),
                        );
                    }
                }
            }
            Err(err) => {
                if bootroot::tls::external::external_tls_failure(&err).is_some() {
                    return Err(err);
                }
                note.push('\n');
                note.push_str(
                    &messages.service_summary_preview_trust_lookup_failed(err.to_string().as_str()),
                );
            }
        }
    }
    print_service_add_summary(
        &preview_entry,
        &preview_secret_id_path,
        ServiceAddSummaryOptions {
            applied: None,
            remote: None,
            trusted_ca_sha256: trusted_ca_sha256.as_deref(),
            show_snippets: true,
            note: Some(note),
            dns_alias: None,
        },
        messages,
    );
    Ok(())
}

// Over the limit since the pending record and the state persist joined
// it: the body is a linear apply sequence whose steps depend on each
// other — the record has to be durable before the first issuance and
// dropped in the commit's save — so splitting it would only move the
// ordering somewhere less visible.
#[allow(clippy::too_many_lines)]
async fn run_service_add_apply(
    state: &mut StateFile,
    state_path: &Path,
    _state_lock: &StateLock,
    resolved: &ResolvedServiceAdd,
    messages: &Messages,
) -> Result<()> {
    let auth = resolved
        .runtime_auth
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("OpenBao auth is required"))?;

    let mut client = OpenBaoClient::with_local_trust(
        &state.openbao_url,
        state.secrets_dir(),
        state.openbao_allow_classical_key_exchange,
    )
    .with_context(|| messages.error_openbao_client_create_failed())?;
    authenticate_openbao_client(&mut client, auth, messages).await?;

    // Record the add before anything is provisioned, minted or written,
    // so an interruption from here on leaves a trace in `state.json`
    // that a same-argument rerun completes. The record is replaced
    // wholesale: a rerun with different arguments supersedes it.
    let secret_id_path_override = prepare_override_credentials(state, resolved, messages)?;
    state.pending_service_adds.insert(
        resolved.registration_id.clone(),
        PendingServiceAdd {
            secret_id_path_override,
        },
    );
    state
        .save_async(state_path)
        .await
        .with_context(|| messages.error_serialize_state_failed())?;

    let secret_id_options = build_secret_id_options(resolved);
    let wrap_ttl = resolve::effective_wrap_ttl(resolved.secret_id_wrap_ttl.as_deref());
    let approle_result = approle::ensure_service_approle(
        &client,
        state,
        &resolved.registration_id,
        &secret_id_options,
        wrap_ttl,
        messages,
    )
    .await?;
    let secrets_dir = state.secrets_dir();
    // Every write `service add` makes below the secrets directory goes
    // through this one handle.
    let secrets_tree = SecretsTree::open_shared(secrets_dir).await?;
    // The resolved `secret_id` path is the single source of truth for
    // this add: the origin writes, the local config renderer, and the
    // persisted state entry all use this same in-memory value (the state
    // entry does not exist yet, so nothing reads it "from state"). For an
    // operator `--secret-id-path` override it is the absolute path,
    // agent-owned outside the secrets tree; otherwise the default under
    // `<secrets_dir>/services/<registration_id>/`.
    let is_override = resolved.secret_id_path_override.is_some();
    let secret_id_path = resolved_secret_id_path(resolved, secrets_dir);
    let role_id_path = role_id_sibling_path(&secret_id_path);
    write_origin_credential_files(
        &secrets_tree,
        &role_id_path,
        &secret_id_path,
        &approle_result.role_id,
        &approle_result.secret_id,
        is_override,
        messages,
    )
    .await?;
    // From here through `state.save`, any failure leaves the no-clobber
    // override credentials orphaned with no state entry to clean them up,
    // so a retry would trip the no-clobber guard. Arm a rollback that
    // removes them on an early return; it is disarmed once the entry is
    // persisted.
    let mut credential_rollback =
        is_override.then(|| OverrideCredentialRollback::armed(&role_id_path, &secret_id_path));
    let service_sync_material = secrets::sync_service_kv_bundle(
        &client,
        state,
        resolved,
        &approle_result.secret_id,
        messages,
    )
    .await?;
    let trusted_ca_sha256 = Some(service_sync_material.trusted_ca_sha256.as_slice());

    let applied = if matches!(resolved.delivery_mode, DeliveryMode::LocalFile) {
        Some(
            local_config::apply_local_service_configs(
                &secrets_tree,
                resolved,
                &secret_id_path,
                &service_sync_material,
                &state.kv_mount,
                &state.openbao_url,
                messages,
            )
            .await?,
        )
    } else {
        None
    };
    let remote_bootstrap_result = if matches!(resolved.delivery_mode, DeliveryMode::RemoteBootstrap)
    {
        let artifact_wrap_info = create_artifact_wrap_info(&client, resolved, messages).await?;
        Some(
            remote_bootstrap::write_remote_bootstrap_artifact(
                &secrets_tree,
                state,
                resolved,
                &secret_id_path,
                artifact_wrap_info.as_ref(),
                &service_sync_material.ca_bundle_pem,
                messages,
            )
            .await?,
        )
    } else {
        None
    };

    let entry = build_service_entry(resolved, approle_result, &secret_id_path);

    // One save commits the entry and drops the pending record, so no
    // published `state.json` holds the id in both maps.
    state
        .services
        .insert(resolved.registration_id.clone(), entry.clone());
    state.pending_service_adds.remove(&resolved.registration_id);
    state
        .save_async(state_path)
        .await
        .with_context(|| messages.error_serialize_state_failed())?;
    // The entry is persisted, so `service remove --delete-artifacts` can
    // now reach the relocated files; keep them.
    if let Some(rollback) = credential_rollback.as_mut() {
        rollback.disarm();
    }

    // `service add` takes no compose file, so the project comes from the
    // `.env` in the process working directory — the same place these
    // commands already resolve `state.json` from.
    let identity = ComposeIdentity::resolve_for_dir(Path::new("."), None, messages)?;
    let dns_alias = register_dns_alias(state, &identity, messages)?;

    print_service_add_apply_summary(
        &entry,
        &secret_id_path,
        applied.as_ref(),
        remote_bootstrap_result.as_ref(),
        trusted_ca_sha256,
        dns_alias,
        messages,
    );
    print_consumer_reload_hint(std::iter::once(&entry), messages);
    Ok(())
}

fn build_service_entry_from_role(
    resolved: &ResolvedServiceAdd,
    approle: ServiceRoleEntry,
) -> ServiceEntry {
    ServiceEntry {
        registration_id: resolved.registration_id.clone(),
        service_name: resolved.service_name.clone(),
        delivery_mode: resolved.delivery_mode,
        hostname: resolved.hostname.clone(),
        domain: resolved.domain.clone(),
        agent_config_path: resolved.agent_config.clone(),
        cert_path: resolved.cert_path.clone(),
        key_path: resolved.key_path.clone(),
        instance_id: resolved.instance_id.clone(),
        notes: resolved.notes.clone(),
        post_renew_hooks: resolved.post_renew_hooks.clone(),
        approle,
        agent_email: resolved.agent_email.clone(),
        agent_server: resolved.agent_server.clone(),
        agent_responder_url: resolved.agent_responder_url.clone(),
        cert_group_gid: resolved.cert_group_gid,
        cert_owner_uid: resolved.cert_owner_uid,
        remote_secret_id_path: resolved.remote_secret_id_path.clone(),
    }
}

fn build_service_entry(
    resolved: &ResolvedServiceAdd,
    approle: ServiceAppRoleMaterialized,
    secret_id_path: &Path,
) -> ServiceEntry {
    build_service_entry_from_role(
        resolved,
        ServiceRoleEntry {
            role_name: approle.role_name,
            role_id: approle.role_id,
            secret_id_path: secret_id_path.to_path_buf(),
            policy_name: approle.policy_name,
            secret_id_ttl: resolved.secret_id_ttl.clone(),
            secret_id_wrap_ttl: resolved.secret_id_wrap_ttl.clone(),
            token_bound_cidrs: resolved.token_bound_cidrs.clone(),
        },
    )
}

/// Creates a wrap-only `secret_id` for the bootstrap artifact when
/// wrapping is enabled. Returns `None` when wrapping is disabled.
async fn create_artifact_wrap_info(
    client: &OpenBaoClient,
    resolved: &ResolvedServiceAdd,
    messages: &Messages,
) -> Result<Option<remote_bootstrap::ArtifactWrapInfo>> {
    let wrap_ttl = resolve::effective_wrap_ttl(resolved.secret_id_wrap_ttl.as_deref());
    let Some(ttl) = wrap_ttl else {
        return Ok(None);
    };
    let role_name = bootroot::service_material::service_role_name(&resolved.registration_id);
    let secret_id_options = build_secret_id_options(resolved);
    let wrap_info = client
        .create_secret_id_wrap_only(&role_name, &secret_id_options, ttl)
        .await
        .with_context(|| messages.error_openbao_secret_id_failed())?;
    Ok(Some(remote_bootstrap::ArtifactWrapInfo::from_wrap_info(
        &wrap_info,
    )))
}

fn build_secret_id_options(resolved: &ResolvedServiceAdd) -> SecretIdOptions {
    SecretIdOptions {
        ttl: resolved.secret_id_ttl.clone(),
        num_uses: Some(0),
        metadata: None,
        token_bound_cidrs: resolved.token_bound_cidrs.clone(),
    }
}

fn print_service_add_apply_summary(
    entry: &ServiceEntry,
    secret_id_path: &Path,
    applied: Option<&LocalApplyResult>,
    remote_bootstrap: Option<&RemoteBootstrapResult>,
    trusted_ca_sha256: Option<&[String]>,
    dns_alias: DnsAliasOutcome,
    messages: &Messages,
) {
    print_service_add_summary(
        entry,
        secret_id_path,
        ServiceAddSummaryOptions {
            applied: applied.map(|result| ServiceAddAppliedPaths {
                agent_config: &result.agent_config,
                eab_file: &result.eab_file,
            }),
            remote: remote_bootstrap.map(|result| ServiceAddRemoteBootstrap {
                bootstrap_file: &result.bootstrap_file,
                remote_run_command: &result.remote_run_command,
                wrapped: result.wrapped,
            }),
            trusted_ca_sha256,
            show_snippets: true,
            note: None,
            dns_alias: Some(dns_alias),
        },
        messages,
    );
}

async fn run_service_add_remote_idempotent(
    state: &StateFile,
    entry: &ServiceEntry,
    resolved: &ResolvedServiceAdd,
    messages: &Messages,
) -> Result<()> {
    let secrets_dir = state.secrets_dir();
    let mut client = OpenBaoClient::with_local_trust(
        &state.openbao_url,
        secrets_dir,
        state.openbao_allow_classical_key_exchange,
    )
    .with_context(|| messages.error_openbao_client_create_failed())?;
    let auth = resolved
        .runtime_auth
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("OpenBao auth is required"))?;
    crate::commands::openbao_auth::authenticate_openbao_client(&mut client, auth, messages).await?;
    // Re-apply the service policy so pre-existing services pick up the reissue
    // path write grant needed for `rotate force-reissue --wait` completion.
    approle::reapply_service_policy(&client, state, &entry.registration_id, messages).await?;
    let ca_bundle_pem = secrets::read_ca_bundle_pem(&client, &state.kv_mount, messages).await?;
    let wrap_ttl = resolve::effective_wrap_ttl(entry.approle.secret_id_wrap_ttl.as_deref());
    let artifact_wrap_info = if let Some(ttl) = wrap_ttl {
        let secret_id_options = build_secret_id_options(resolved);
        let wrap_info = client
            .create_secret_id_wrap_only(&entry.approle.role_name, &secret_id_options, ttl)
            .await
            .with_context(|| messages.error_openbao_secret_id_failed())?;
        Some(remote_bootstrap::ArtifactWrapInfo::from_wrap_info(
            &wrap_info,
        ))
    } else {
        None
    };
    let secrets_tree = SecretsTree::open_shared(secrets_dir).await?;
    let remote_bootstrap = remote_bootstrap::write_remote_bootstrap_artifact_from_entry(
        &secrets_tree,
        state,
        entry,
        artifact_wrap_info.as_ref(),
        &ca_bundle_pem,
        messages,
    )
    .await?;
    print_service_add_summary(
        entry,
        &entry.approle.secret_id_path,
        ServiceAddSummaryOptions {
            applied: None,
            remote: Some(ServiceAddRemoteBootstrap {
                bootstrap_file: &remote_bootstrap.bootstrap_file,
                remote_run_command: &remote_bootstrap.remote_run_command,
                wrapped: remote_bootstrap.wrapped,
            }),
            trusted_ca_sha256: None,
            show_snippets: true,
            note: Some(
                messages
                    .service_summary_remote_idempotent_hint()
                    .to_string(),
            ),
            dns_alias: None,
        },
        messages,
    );
    Ok(())
}

pub(crate) fn run_service_info(args: &ServiceInfoArgs, messages: &Messages) -> Result<()> {
    let state_path = StateFile::default_path();
    if !state_path.exists() {
        anyhow::bail!(messages.error_state_missing());
    }
    let state =
        StateFile::load(&state_path).with_context(|| messages.error_parse_state_failed())?;
    let entry = state
        .services
        .get(&args.registration_id)
        .ok_or_else(|| anyhow::anyhow!(messages.error_service_not_found(&args.registration_id)))?;
    print_service_info_summary(entry, messages);
    Ok(())
}

const INHERIT_SENTINEL: &str = "inherit";

#[allow(clippy::too_many_lines)]
pub(crate) fn run_service_update(args: &ServiceUpdateArgs, messages: &Messages) -> Result<()> {
    let hook_inputs = resolve::PostRenewHookInputs {
        reload_style: args.reload_style,
        reload_target: args.reload_target.as_deref(),
        post_renew_command: args.post_renew_command.as_deref(),
        post_renew_arg: &args.post_renew_arg,
        post_renew_timeout_secs: args.post_renew_timeout_secs,
        post_renew_on_failure: args.post_renew_on_failure,
    };
    let hooks_supplied = hook_inputs.any_flag_set();

    if args.secret_id_ttl.is_none()
        && args.secret_id_wrap_ttl.is_none()
        && !args.no_wrap
        && args.rn_cidrs.is_empty()
        && args.cert_group.is_none()
        && args.cert_owner.is_none()
        && !hooks_supplied
    {
        anyhow::bail!(messages.error_service_update_no_flags());
    }

    let new_hooks = if hooks_supplied {
        Some(resolve::resolve_post_renew_hooks_from_parts(&hook_inputs)?)
    } else {
        None
    };

    let state_path = StateFile::default_path();
    if !state_path.exists() {
        anyhow::bail!(messages.error_state_missing());
    }
    // Held to the end of the function: the save is its last step.
    let _state_lock = StateLock::acquire_blocking(&state_path, messages)?;
    let mut state =
        StateFile::load(&state_path).with_context(|| messages.error_parse_state_failed())?;

    let entry = state
        .services
        .get_mut(&args.registration_id)
        .ok_or_else(|| anyhow::anyhow!(messages.error_service_not_found(&args.registration_id)))?;

    let mut changes: Vec<String> = Vec::new();

    let mut explicit_ttl_set = false;
    if let Some(ref new_ttl) = args.secret_id_ttl {
        let old_value = entry.approle.secret_id_ttl.clone();
        if new_ttl.eq_ignore_ascii_case(INHERIT_SENTINEL) {
            entry.approle.secret_id_ttl = None;
        } else {
            if let Some(warning) = validate_secret_id_ttl(new_ttl, messages)? {
                eprintln!("{warning}");
            }
            explicit_ttl_set = true;
            entry.approle.secret_id_ttl = Some(new_ttl.clone());
        }
        if old_value != entry.approle.secret_id_ttl {
            changes.push(messages.service_update_field_changed(
                "secret_id_ttl",
                &display_policy_value(old_value.as_deref(), messages),
                &display_policy_value(entry.approle.secret_id_ttl.as_deref(), messages),
            ));
        }
    }

    if args.no_wrap {
        let old_value = entry.approle.secret_id_wrap_ttl.clone();
        entry.approle.secret_id_wrap_ttl = Some("0".to_string());
        if old_value != entry.approle.secret_id_wrap_ttl {
            changes.push(messages.service_update_field_changed(
                "secret_id_wrap_ttl",
                &display_wrap_ttl(old_value.as_deref(), messages),
                &display_wrap_ttl(entry.approle.secret_id_wrap_ttl.as_deref(), messages),
            ));
        }
    } else if let Some(ref new_wrap_ttl) = args.secret_id_wrap_ttl {
        let old_value = entry.approle.secret_id_wrap_ttl.clone();
        if new_wrap_ttl.eq_ignore_ascii_case(INHERIT_SENTINEL) {
            entry.approle.secret_id_wrap_ttl = None;
        } else {
            entry.approle.secret_id_wrap_ttl = Some(new_wrap_ttl.clone());
        }
        if old_value != entry.approle.secret_id_wrap_ttl {
            changes.push(messages.service_update_field_changed(
                "secret_id_wrap_ttl",
                &display_wrap_ttl(old_value.as_deref(), messages),
                &display_wrap_ttl(entry.approle.secret_id_wrap_ttl.as_deref(), messages),
            ));
        }
    }

    if !args.rn_cidrs.is_empty() {
        resolve::validate_rn_cidrs(&args.rn_cidrs, messages)?;
        let old_value = entry.approle.token_bound_cidrs.clone();
        if args.rn_cidrs.len() == 1 && args.rn_cidrs.first().map(String::as_str) == Some("clear") {
            entry.approle.token_bound_cidrs = None;
        } else {
            entry.approle.token_bound_cidrs = Some(args.rn_cidrs.clone());
        }
        if old_value != entry.approle.token_bound_cidrs {
            let old_display = old_value.as_deref().map_or_else(
                || messages.policy_label_inherit().to_string(),
                |v| v.join(", "),
            );
            let new_display = entry.approle.token_bound_cidrs.as_deref().map_or_else(
                || messages.policy_label_inherit().to_string(),
                |v| v.join(", "),
            );
            changes.push(messages.service_update_field_changed(
                "token_bound_cidrs",
                &old_display,
                &new_display,
            ));
        }
    }

    // `cert_group_supplied` triggers a re-render of the managed
    // agent.toml profile block (local-file) or the operator warning
    // (remote-bootstrap) on every invocation that passes `--cert-group`,
    // even when the requested gid matches what is already in state. This
    // is the repair path for the split-brain class of bug called out in
    // the issue #593 review: a previous attempt may have saved state but
    // failed to re-render the managed profile, and a re-run with the
    // same flag must be able to drive the on-disk profile back into sync
    // rather than being short-circuited by the no-change early return.
    //
    // `--cert-owner` follows the same path, and the two are applied
    // together before either is checked against the other, so
    // `--cert-group clear --cert-owner <uid>` switches a service from a
    // group to an owner in one call.
    let mut redeploy_hint: Option<CertGroupRedeployHint> = None;
    let cert_group_supplied = args.cert_group.is_some() || args.cert_owner.is_some();
    apply_cert_policy_update(
        entry,
        args.cert_group.as_deref(),
        args.cert_owner.as_deref(),
        &mut changes,
        messages,
    )?;
    if cert_group_supplied {
        redeploy_hint = Some(CertGroupRedeployHint {
            delivery_mode: entry.delivery_mode,
            registration_id: args.registration_id.clone(),
            flags: supplied_policy_flags(args),
        });
    }

    let mut hooks_changed = false;
    if let Some(new_hooks) = new_hooks {
        let old_hooks = entry.post_renew_hooks.clone();
        if old_hooks != new_hooks {
            entry.post_renew_hooks = new_hooks;
            changes.push(messages.service_update_field_changed(
                "post_renew_hooks",
                &display_post_renew_hooks(&old_hooks, messages),
                &display_post_renew_hooks(&entry.post_renew_hooks, messages),
            ));
            hooks_changed = true;
        }
    }

    if explicit_ttl_set {
        eprintln!("{}", messages.hint_secret_id_ttl_rotation_cadence());
    }

    if changes.is_empty() && !cert_group_supplied {
        println!("{}", messages.service_update_no_changes());
        return Ok(());
    }

    // Snapshot the entry without holding the borrow on `state` past the
    // re-render / save.
    let entry_snapshot = state.services.get(&args.registration_id).cloned();

    // Re-render the managed agent.toml block BEFORE persisting state.
    // If the re-render fails, state.json stays unchanged so a re-run of
    // the same `service update --cert-group ...` will still see the old
    // value as the source of truth and re-trigger the re-render rather
    // than short-circuiting on `changes.is_empty()`. This is the
    // atomicity half of the issue #593 review's split-brain fix; the
    // `cert_group_supplied`-driven re-render-on-every-invocation above
    // is the retry half.
    //
    // Hook-only updates (issue #614) follow the same path: a
    // local-file profile must be rewritten so the new
    // `[[profiles.hooks.post_renew.success]]` entries take effect on
    // the next agent reload / renewal.
    let needs_local_rerender = matches!(
        entry_snapshot.as_ref().map(|e| e.delivery_mode),
        Some(DeliveryMode::LocalFile)
    ) && (matches!(
        redeploy_hint.as_ref().map(|h| h.delivery_mode),
        Some(DeliveryMode::LocalFile)
    ) || hooks_changed);
    if needs_local_rerender && let Some(entry) = entry_snapshot.as_ref() {
        rerender_local_managed_profile(entry)?;
    }

    state
        .save(&state_path)
        .with_context(|| messages.error_serialize_state_failed())?;

    if let (Some(hint), Some(_)) = (redeploy_hint.as_ref(), entry_snapshot.as_ref())
        && matches!(hint.delivery_mode, DeliveryMode::RemoteBootstrap)
    {
        // Persisting the gid in state.json alone is not enough for
        // remote-bootstrap services — the remote agent reads from
        // the bootstrap-rendered `agent.toml` on disk, and `service
        // add` is the path that re-emits the artifact. Print a
        // loud follow-up so the next rotation actually picks up
        // the new policy.
        let flags = hint
            .flags
            .iter()
            .map(|(flag, _)| *flag)
            .collect::<Vec<_>>()
            .join(" and ");
        let fields = hint
            .flags
            .iter()
            .map(|(_, field)| *field)
            .collect::<Vec<_>>()
            .join(" and ");
        eprintln!(
            "warning: {flags} changed for remote-bootstrap service {}.\n\
             Re-emit the bootstrap artifact with `bootroot service add` \
             and re-run `bootroot-remote bootstrap --artifact <path>` on \
             the remote agent host so the new {fields} lands in the \
             remote agent.toml.",
            hint.registration_id,
        );
    }

    if hooks_changed
        && let Some(entry) = entry_snapshot.as_ref()
        && matches!(entry.delivery_mode, DeliveryMode::RemoteBootstrap)
    {
        eprintln!(
            "warning: post-renew hooks changed for remote-bootstrap service {}.\n\
             Re-emit the bootstrap artifact with `bootroot service add` \
             and re-run `bootroot-remote bootstrap --artifact <path>` on \
             the remote agent host so the new hooks land in the remote \
             agent.toml.",
            args.registration_id,
        );
    }

    if changes.is_empty() {
        // `--cert-group` was supplied with the value already in state;
        // we re-rendered the managed profile defensively but had no
        // policy mutation to report.
        println!("{}", messages.service_update_no_changes());
        return Ok(());
    }

    println!("{}", messages.service_update_summary());
    println!(
        "{}",
        messages.service_summary_registration_id(&args.registration_id)
    );
    for change in &changes {
        println!("{change}");
    }
    println!("{}", messages.service_update_rotate_hint());

    Ok(())
}

/// Applies `service update --cert-group` and `--cert-owner` to `entry`,
/// recording each change in `changes`.
///
/// Both flags are applied before the result is checked, so `--cert-group
/// clear --cert-owner <uid>` switches a service from a group to an owner
/// in one call; an entry that would end up with both is refused. Only
/// the in-memory entry is touched: the caller has written nothing yet,
/// so a refusal leaves `state.json` and `agent.toml` as they were.
fn apply_cert_policy_update(
    entry: &mut ServiceEntry,
    cert_group: Option<&str>,
    cert_owner: Option<&str>,
    changes: &mut Vec<String>,
    messages: &Messages,
) -> Result<()> {
    let group = cert_group
        .map(|raw| parse_cert_group_for_update(raw, entry.delivery_mode))
        .transpose()?;
    let owner = cert_owner.map(parse_cert_owner_for_update).transpose()?;
    let gid_after = group.unwrap_or(entry.cert_group_gid);
    let uid_after = owner.unwrap_or(entry.cert_owner_uid);
    if let (Some(gid), Some(uid)) = (gid_after, uid_after) {
        anyhow::bail!(
            "--cert-owner and --cert-group are exclusive; service {} would have cert_group_gid \
             {gid} and cert_owner_uid {uid}; clear one with \"--cert-group clear\" or \
             \"--cert-owner clear\"",
            entry.registration_id
        );
    }
    if group.is_some() && entry.cert_group_gid != gid_after {
        changes.push(messages.service_update_field_changed(
            "cert_group_gid",
            &display_policy_id(entry.cert_group_gid),
            &display_policy_id(gid_after),
        ));
    }
    if owner.is_some() && entry.cert_owner_uid != uid_after {
        changes.push(messages.service_update_field_changed(
            "cert_owner_uid",
            &display_policy_id(entry.cert_owner_uid),
            &display_policy_id(uid_after),
        ));
    }
    entry.cert_group_gid = gid_after;
    entry.cert_owner_uid = uid_after;
    Ok(())
}

struct CertGroupRedeployHint {
    delivery_mode: DeliveryMode,
    registration_id: String,
    /// Each supplied policy flag and the field it sets.
    flags: Vec<(&'static str, &'static str)>,
}

/// The policy flags `args` supplies, each with the field it sets.
fn supplied_policy_flags(args: &ServiceUpdateArgs) -> Vec<(&'static str, &'static str)> {
    let mut flags = Vec::new();
    if args.cert_group.is_some() {
        flags.push(("--cert-group", "cert_group_gid"));
    }
    if args.cert_owner.is_some() {
        flags.push(("--cert-owner", "cert_owner_uid"));
    }
    flags
}

/// Parses `service update --cert-owner`: `clear` (any case) removes the
/// owner, anything else is a uid as `service add` parses it.
fn parse_cert_owner_for_update(raw: &str) -> Result<Option<u32>> {
    if raw.trim().eq_ignore_ascii_case("clear") {
        return Ok(None);
    }
    bootroot::cert_group::parse_cert_owner(raw)
        .map(Some)
        .map_err(|err| anyhow::anyhow!("{err}"))
}

fn parse_cert_group_for_update(raw: &str, delivery_mode: DeliveryMode) -> Result<Option<u32>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("clear") {
        return Ok(None);
    }
    let gid = match delivery_mode {
        DeliveryMode::LocalFile => bootroot::cert_group::parse_cert_group_local(trimmed)
            .map_err(|err| anyhow::anyhow!("{err}"))?,
        DeliveryMode::RemoteBootstrap => bootroot::cert_group::parse_cert_group_remote(trimmed)
            .map_err(|err| anyhow::anyhow!("{err}"))?,
    };
    if matches!(delivery_mode, DeliveryMode::LocalFile) {
        bootroot::cert_group::validate_local_gid_membership(gid)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
    }
    Ok(Some(gid))
}

fn display_policy_id(value: Option<u32>) -> String {
    match value {
        Some(gid) => gid.to_string(),
        None => "unset".to_string(),
    }
}

pub(crate) fn display_post_renew_hooks(
    hooks: &[crate::state::PostRenewHookEntry],
    messages: &Messages,
) -> String {
    if hooks.is_empty() {
        return messages.service_update_hook_value_none().to_string();
    }
    hooks
        .iter()
        .map(crate::cli::output::format_hook)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Prints the per-service "post-renew hook status" hint used by
/// `service add`, `rotate ca-key` (phase 5), and `rotate force-reissue`
/// to make the in-FD pitfall (issue #614) visible. For each affected
/// service that lacks a hook, the operator gets a single-line
/// remediation pointer to `service update --reload-style ...`.
pub(crate) fn print_consumer_reload_hint<'a, I>(services: I, messages: &Messages)
where
    I: IntoIterator<Item = &'a ServiceEntry>,
{
    let entries: Vec<&ServiceEntry> = services.into_iter().collect();
    if entries.is_empty() {
        return;
    }
    println!("{}", messages.hint_consumer_reload_required());
    let mut any_without_hook = false;
    for entry in &entries {
        if entry.post_renew_hooks.is_empty() {
            println!(
                "{}",
                messages.hint_consumer_reload_service_without_hook(&entry.registration_id)
            );
            any_without_hook = true;
        } else {
            let summary = display_post_renew_hooks(&entry.post_renew_hooks, messages);
            println!(
                "{}",
                messages.hint_consumer_reload_service_with_hook(&entry.registration_id, &summary)
            );
        }
    }
    if any_without_hook {
        println!("{}", messages.hint_consumer_reload_remediation());
    }
}

/// Re-renders just the managed profile block of the local
/// `agent.toml` for the given entry. Used by `service update --cert-
/// group ...` and `--cert-owner ...` so the next agent restart and the
/// next rotation pick up the new `cert_group_gid` or `cert_owner_uid`
/// line without requiring a full `service add` re-run.
fn rerender_local_managed_profile(entry: &ServiceEntry) -> Result<()> {
    let agent_config_path = &entry.agent_config_path;
    if !agent_config_path.exists() {
        anyhow::bail!(
            "agent config {} not found — re-run `bootroot service add` to generate it",
            agent_config_path.display()
        );
    }
    let current = std::fs::read_to_string(agent_config_path)
        .with_context(|| format!("Failed to read {}", agent_config_path.display()))?;
    let block = bootroot::trust_bootstrap::render_managed_profile_block(
        MANAGED_PROFILE_BEGIN_PREFIX,
        MANAGED_PROFILE_END_PREFIX,
        &entry.registration_id,
        &entry.service_name,
        entry.instance_id.as_deref().unwrap_or_default(),
        &entry.hostname,
        &entry.cert_path,
        &entry.key_path,
        entry.cert_group_gid,
        entry.cert_owner_uid,
    );
    let block = inject_hooks_into_managed_profile_block(&block, &entry.post_renew_hooks);
    // `service add` writes `[trust]` inside the managed-block markers, so
    // the whole-span replacement below would drop it and leave the agent
    // unable to verify a private CA. Snapshot it from the pre-replacement
    // file and re-apply it afterwards. This path is deliberately offline
    // (no KV handle), so we carry the existing table over verbatim rather
    // than re-deriving fingerprints. A keyed upsert updates the table in
    // place wherever it sits, so a `[trust]` already outside the markers
    // is not duplicated; a file with no `[trust]` keeps none.
    let trust_pairs = bootroot::toml_util::section_pairs(&current, "trust")?;
    let next = bootroot::trust_bootstrap::upsert_managed_profile_block(
        &current,
        MANAGED_PROFILE_BEGIN_PREFIX,
        MANAGED_PROFILE_END_PREFIX,
        &entry.registration_id,
        &block,
    );
    let next = if let Some(pairs) = trust_pairs {
        let updates: Vec<(&str, String)> =
            pairs.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        bootroot::toml_util::upsert_section_keys(&next, "trust", &updates)?
    } else {
        next
    };
    // Published by rename, like the `service add` writer this edits
    // behind (`service::local_config`). `agent.toml` is the file
    // `bootroot-agent`'s daemon loop re-reads on every ACME retry, and a
    // truncating rewrite here reopened exactly the #613 window that
    // writer was moved off: a reload landing in the gap sees no profile
    // and burns a retry.
    //
    // The mode comes off the destination, which this function has
    // already established exists. A rename installs a fresh inode, so
    // stating a constant would re-widen or re-narrow a file the operator
    // may have adjusted; `service add` remains the one place that sets
    // the `0600` policy mode, and this edit carries whatever is there.
    //
    // It takes the directory flush. `agent.toml` is not regenerated on a
    // timer by anything — losing the entry costs a `service add` re-run
    // by an operator who has no signal that it is needed, because the
    // agent goes on reading the previous file and renewing against the
    // old `cert_group_gid`.
    //
    // `service::local_config` has published `agent.toml` by rename since
    // #613, so a link an operator puts here is already replaced by the
    // `service add` that creates the file; resolving it in the writer
    // that only *edits* the file would make the two disagree about the
    // same path rather than preserve anything that survives a
    // `service add`.
    fs_util::atomic_write_blocking(
        fs_util::Destination::bootroot_owned(agent_config_path),
        next.as_bytes(),
        fs_util::StagedMode::PreserveOrCreate(fs_util::KEY_FILE_MODE),
    )
    .with_context(|| format!("Failed to write {}", agent_config_path.display()))?;
    Ok(())
}

fn inject_hooks_into_managed_profile_block(
    block: &str,
    hooks: &[crate::state::PostRenewHookEntry],
) -> String {
    use std::fmt::Write as _;
    if hooks.is_empty() {
        return block.to_string();
    }
    let mut hooks_toml = String::new();
    for hook in hooks {
        hooks_toml.push_str("\n[[profiles.hooks.post_renew.success]]\n");
        let _ = writeln!(
            hooks_toml,
            "command = {}",
            bootroot::toml_util::toml_encode_string(&hook.command)
        );
        if !hook.args.is_empty() {
            let formatted = hook
                .args
                .iter()
                .map(|a| bootroot::toml_util::toml_encode_string(a))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(hooks_toml, "args = [{formatted}]");
        }
        let _ = writeln!(hooks_toml, "timeout_secs = {}", hook.timeout_secs);
        let _ = writeln!(hooks_toml, "on_failure = \"{}\"", hook.on_failure);
    }
    if let Some(end_pos) = block.rfind(MANAGED_PROFILE_END_PREFIX) {
        let mut result = block[..end_pos].to_string();
        result.push_str(&hooks_toml);
        result.push_str(&block[end_pos..]);
        result
    } else {
        let mut result = block.to_string();
        result.push_str(&hooks_toml);
        result
    }
}

pub(crate) fn display_policy_value(value: Option<&str>, messages: &Messages) -> String {
    match value {
        Some(v) => v.to_string(),
        None => messages.policy_label_inherit().to_string(),
    }
}

pub(crate) fn display_wrap_ttl(value: Option<&str>, messages: &Messages) -> String {
    match value {
        Some("0") => messages.policy_label_disabled().to_string(),
        Some(v) => v.to_string(),
        None => messages.policy_label_default_wrap_ttl(DEFAULT_SECRET_ID_WRAP_TTL),
    }
}

fn build_preview_service_entry(resolved: &ResolvedServiceAdd, state: &StateFile) -> ServiceEntry {
    let preview_secret_id_path = resolved_secret_id_path(resolved, state.secrets_dir());
    build_service_entry_from_role(
        resolved,
        ServiceRoleEntry {
            role_name: bootroot::service_material::service_role_name(&resolved.registration_id),
            role_id: "dry-run".to_string(),
            secret_id_path: preview_secret_id_path,
            policy_name: bootroot::service_material::service_policy_name(&resolved.registration_id),
            secret_id_ttl: resolved.secret_id_ttl.clone(),
            secret_id_wrap_ttl: resolved.secret_id_wrap_ttl.clone(),
            token_bound_cidrs: resolved.token_bound_cidrs.clone(),
        },
    )
}

fn non_policy_fields_match(entry: &ServiceEntry, resolved: &ResolvedServiceAdd) -> bool {
    matches!(entry.delivery_mode, DeliveryMode::RemoteBootstrap)
        && matches!(resolved.delivery_mode, DeliveryMode::RemoteBootstrap)
        && entry.service_name == resolved.service_name
        && entry.hostname == resolved.hostname
        && entry.domain == resolved.domain
        && entry.agent_config_path == resolved.agent_config
        && entry.cert_path == resolved.cert_path
        && entry.key_path == resolved.key_path
        && entry.instance_id == resolved.instance_id
        && entry.notes == resolved.notes
        && entry.post_renew_hooks == resolved.post_renew_hooks
        && entry.agent_email == resolved.agent_email
        && entry.agent_server == resolved.agent_server
        && entry.agent_responder_url == resolved.agent_responder_url
        && entry.cert_group_gid == resolved.cert_group_gid
        && entry.cert_owner_uid == resolved.cert_owner_uid
        && entry.remote_secret_id_path == resolved.remote_secret_id_path
}

fn policy_fields_match(entry: &ServiceEntry, resolved: &ResolvedServiceAdd) -> bool {
    entry.approle.secret_id_ttl == resolved.secret_id_ttl
        && entry.approle.secret_id_wrap_ttl == resolved.secret_id_wrap_ttl
        && entry.approle.token_bound_cidrs == resolved.token_bound_cidrs
}

fn is_idempotent_remote_rerun(entry: &ServiceEntry, resolved: &ResolvedServiceAdd) -> bool {
    non_policy_fields_match(entry, resolved) && policy_fields_match(entry, resolved)
}

fn is_policy_only_mismatch(entry: &ServiceEntry, resolved: &ResolvedServiceAdd) -> bool {
    non_policy_fields_match(entry, resolved) && !policy_fields_match(entry, resolved)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::resolve::ResolvedServiceAdd;
    use super::{
        OverrideCredentialRollback, ServiceAppRoleMaterialized, apply_cert_policy_update,
        build_secret_id_options, build_service_entry, build_service_entry_from_role,
        display_policy_value, display_wrap_ttl, is_idempotent_remote_rerun,
        is_policy_only_mismatch, non_policy_fields_match, policy_fields_match,
        prepare_override_credentials, rerender_local_managed_profile,
        write_origin_credential_files,
    };
    use crate::i18n::{Messages, test_messages};
    use crate::state::{
        DeliveryMode, PendingServiceAdd, ServiceEntry, ServiceRoleEntry, StateFile,
    };

    /// An override `service add` writes `role_id` then `secret_id`, both
    /// no-clobber. A stale pre-existing `secret_id` must fail the add
    /// *and* roll back the fresh `role_id` — otherwise, with no state
    /// entry yet and no `--delete-artifacts` path, a retry would trip the
    /// no-clobber guard on our own leftover `role_id`.
    #[tokio::test]
    async fn write_origin_credential_files_override_rolls_back_role_id_on_stale_secret_id() {
        let dir = tempdir().unwrap();
        let agent_dir = dir.path().join("agent").join("svc");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let role_id_path = agent_dir.join("role_id");
        let secret_id_path = agent_dir.join("secret_id");
        // A stale secret_id from a prior, uncleaned registration.
        std::fs::write(&secret_id_path, "stale").unwrap();
        let messages = test_messages();

        let err = write_origin_credential_files(
            &std::sync::Arc::new(bootroot::fs_util::SecretsTree::open(dir.path()).unwrap()),
            &role_id_path,
            &secret_id_path,
            "rid",
            "sid",
            true,
            &messages,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("Refusing to overwrite"),
            "a stale override secret_id must be a no-clobber error, got: {err:#}"
        );
        assert!(
            !role_id_path.exists(),
            "the fresh role_id must be rolled back so a retry is not blocked by our own leftover"
        );
        assert_eq!(
            std::fs::read_to_string(&secret_id_path).unwrap(),
            "stale",
            "the stale secret_id must be left untouched"
        );
    }

    /// The happy override path writes both credential files with no
    /// rollback.
    #[tokio::test]
    async fn write_origin_credential_files_override_writes_both() {
        let dir = tempdir().unwrap();
        let agent_dir = dir.path().join("agent").join("svc");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let role_id_path = agent_dir.join("role_id");
        let secret_id_path = agent_dir.join("secret_id");
        let messages = test_messages();

        write_origin_credential_files(
            &std::sync::Arc::new(bootroot::fs_util::SecretsTree::open(dir.path()).unwrap()),
            &role_id_path,
            &secret_id_path,
            "rid",
            "sid",
            true,
            &messages,
        )
        .await
        .unwrap();

        assert_eq!(std::fs::read_to_string(&role_id_path).unwrap(), "rid");
        assert_eq!(std::fs::read_to_string(&secret_id_path).unwrap(), "sid");
    }

    /// An armed rollback that is dropped without being disarmed (an early
    /// `service add` failure after the credential writes) removes both
    /// override credential files, so a retry is not blocked by the
    /// no-clobber guard on bootroot's own orphaned leftovers.
    #[test]
    fn override_credential_rollback_removes_files_when_armed() {
        let dir = tempdir().unwrap();
        let role_id_path = dir.path().join("role_id");
        let secret_id_path = dir.path().join("secret_id");
        std::fs::write(&role_id_path, "rid").unwrap();
        std::fs::write(&secret_id_path, "sid").unwrap();

        drop(OverrideCredentialRollback::armed(
            &role_id_path,
            &secret_id_path,
        ));

        assert!(!role_id_path.exists(), "armed rollback must remove role_id");
        assert!(
            !secret_id_path.exists(),
            "armed rollback must remove secret_id"
        );
    }

    /// A disarmed rollback (a successful state save) leaves both files in
    /// place.
    #[test]
    fn override_credential_rollback_keeps_files_when_disarmed() {
        let dir = tempdir().unwrap();
        let role_id_path = dir.path().join("role_id");
        let secret_id_path = dir.path().join("secret_id");
        std::fs::write(&role_id_path, "rid").unwrap();
        std::fs::write(&secret_id_path, "sid").unwrap();

        let mut rollback = OverrideCredentialRollback::armed(&role_id_path, &secret_id_path);
        rollback.disarm();
        drop(rollback);

        assert!(role_id_path.exists(), "disarmed rollback must keep role_id");
        assert!(
            secret_id_path.exists(),
            "disarmed rollback must keep secret_id"
        );
    }

    fn sample_resolved() -> ResolvedServiceAdd {
        ResolvedServiceAdd {
            registration_id: "host1-test-svc-001".to_string(),
            service_name: "test-svc".to_string(),
            delivery_mode: DeliveryMode::LocalFile,
            hostname: "host1".to_string(),
            domain: "example.com".to_string(),
            agent_config: PathBuf::from("/etc/agent.toml"),
            cert_path: PathBuf::from("/certs/cert.pem"),
            key_path: PathBuf::from("/certs/key.pem"),
            instance_id: Some("inst-1".to_string()),
            runtime_auth: None,
            notes: Some("test note".to_string()),
            post_renew_hooks: Vec::new(),
            secret_id_ttl: None,
            secret_id_wrap_ttl: None,
            token_bound_cidrs: None,
            agent_email: None,
            agent_server: None,
            agent_responder_url: None,
            cert_group_gid: None,
            cert_owner_uid: None,
            secret_id_path_override: None,
            remote_secret_id_path: None,
        }
    }

    /// `agent.toml` is published at its own name by every writer that
    /// touches it — `service add` has renamed over it since #613 — so
    /// this edit does the same rather than resolving a link an operator
    /// planted. Pinned because the opposite is a defensible-looking
    /// change: it would leave two writers of one file disagreeing about
    /// whether a link at that path survives.
    #[test]
    fn rerender_publishes_agent_toml_at_its_own_name() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real-agent.toml");
        let link = dir.path().join("agent.toml");
        std::fs::write(&target, "# seed\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let mut entry = sample_entry_from_resolved(&sample_resolved());
        entry.agent_config_path = link.clone();
        rerender_local_managed_profile(&entry).unwrap();

        assert!(
            !std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the rename publishes at the name, as `service add` does"
        );
        let rendered = std::fs::read_to_string(&link).unwrap();
        assert!(rendered.contains("registration_id = \"host1-test-svc-001\""));
        assert!(rendered.contains("service_name = \"test-svc\""));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "# seed\n",
            "and leaves what the link pointed at untouched"
        );
    }

    fn assert_common_fields(entry: &ServiceEntry, resolved: &ResolvedServiceAdd) {
        assert_eq!(entry.registration_id, resolved.registration_id);
        assert_eq!(entry.service_name, resolved.service_name);
        assert_eq!(entry.delivery_mode, resolved.delivery_mode);
        assert_eq!(entry.hostname, resolved.hostname);
        assert_eq!(entry.domain, resolved.domain);
        assert_eq!(entry.agent_config_path, resolved.agent_config);
        assert_eq!(entry.cert_path, resolved.cert_path);
        assert_eq!(entry.key_path, resolved.key_path);
        assert_eq!(entry.instance_id, resolved.instance_id);
        assert_eq!(entry.notes, resolved.notes);
        assert_eq!(entry.post_renew_hooks, resolved.post_renew_hooks);
        assert_eq!(entry.agent_email, resolved.agent_email);
        assert_eq!(entry.agent_server, resolved.agent_server);
        assert_eq!(entry.agent_responder_url, resolved.agent_responder_url);
        assert_eq!(entry.cert_group_gid, resolved.cert_group_gid);
    }

    #[test]
    fn build_service_entry_from_role_sets_all_fields() {
        let resolved = sample_resolved();
        let role = ServiceRoleEntry {
            role_name: "role-a".to_string(),
            role_id: "rid-a".to_string(),
            secret_id_path: PathBuf::from("/secrets/a"),
            policy_name: "policy-a".to_string(),
            secret_id_ttl: None,
            secret_id_wrap_ttl: None,
            token_bound_cidrs: None,
        };
        let entry = build_service_entry_from_role(&resolved, role);

        assert_common_fields(&entry, &resolved);
        assert_eq!(entry.approle.role_name, "role-a");
        assert_eq!(entry.approle.role_id, "rid-a");
        assert_eq!(entry.approle.secret_id_path, PathBuf::from("/secrets/a"));
        assert_eq!(entry.approle.policy_name, "policy-a");
    }

    #[test]
    fn build_service_entry_delegates_to_common_helper() {
        let resolved = sample_resolved();
        let materialized = ServiceAppRoleMaterialized {
            role_name: "mat-role".to_string(),
            role_id: "mat-rid".to_string(),
            secret_id: "unused-in-entry".to_string(),
            policy_name: "mat-policy".to_string(),
        };
        let secret_id_path = PathBuf::from("/secrets/mat");
        let entry = build_service_entry(&resolved, materialized, &secret_id_path);

        assert_common_fields(&entry, &resolved);
        assert_eq!(entry.approle.role_name, "mat-role");
        assert_eq!(entry.approle.role_id, "mat-rid");
        assert_eq!(entry.approle.secret_id_path, secret_id_path);
        assert_eq!(entry.approle.policy_name, "mat-policy");
    }

    #[test]
    fn build_service_entry_from_role_with_none_optional_fields() {
        let mut resolved = sample_resolved();
        resolved.instance_id = None;
        resolved.notes = None;

        let role = ServiceRoleEntry {
            role_name: "r".to_string(),
            role_id: "id".to_string(),
            secret_id_path: PathBuf::from("/s"),
            policy_name: "p".to_string(),
            secret_id_ttl: None,
            secret_id_wrap_ttl: None,
            token_bound_cidrs: None,
        };
        let entry = build_service_entry_from_role(&resolved, role);

        assert_common_fields(&entry, &resolved);
        assert!(entry.instance_id.is_none());
        assert!(entry.notes.is_none());
    }

    /// A temp directory holding an operator-provisioned override
    /// directory `agent/`, and a resolved add whose `--secret-id-path`
    /// names `agent/secret_id` in it.
    fn override_fixture() -> (tempfile::TempDir, PathBuf, ResolvedServiceAdd) {
        let dir = tempdir().unwrap();
        let agent_dir = dir.path().join("agent");
        std::fs::create_dir_all(&agent_dir).unwrap();
        let secret_id_path = agent_dir.join("secret_id");
        let mut resolved = sample_resolved();
        resolved.secret_id_path_override = Some(secret_id_path.clone());
        (dir, secret_id_path, resolved)
    }

    fn record_pending(state: &mut StateFile, id: &str, path: Option<&std::path::Path>) {
        state.pending_service_adds.insert(
            id.to_string(),
            PendingServiceAdd {
                secret_id_path_override: path.map(|p| {
                    let parent = p.parent().unwrap().canonicalize().unwrap();
                    parent.join(p.file_name().unwrap())
                }),
            },
        );
    }

    fn write_override_files(secret_id_path: &std::path::Path) -> PathBuf {
        let role_id_path = super::role_id_sibling_path(secret_id_path);
        std::fs::write(secret_id_path, "old-sid").unwrap();
        std::fs::write(&role_id_path, "old-rid").unwrap();
        role_id_path
    }

    /// Without an override there is nothing to clear and nothing to
    /// record beyond the id.
    #[test]
    fn prepare_override_credentials_without_override_records_none() {
        let state = StateFile::default();
        let recorded =
            prepare_override_credentials(&state, &sample_resolved(), &test_messages()).unwrap();
        assert!(recorded.is_none());
    }

    /// A fresh add records the override with its parent canonicalized,
    /// so a symlinked spelling of the directory resumes the same record.
    #[test]
    fn prepare_override_credentials_records_canonical_parent() {
        let (dir, secret_id_path, mut resolved) = override_fixture();
        let link = dir.path().join("agent-link");
        std::os::unix::fs::symlink(secret_id_path.parent().unwrap(), &link).unwrap();
        resolved.secret_id_path_override = Some(link.join("secret_id"));
        let recorded =
            prepare_override_credentials(&StateFile::default(), &resolved, &test_messages())
                .unwrap()
                .expect("an override is recorded");
        assert_eq!(
            recorded,
            secret_id_path
                .parent()
                .unwrap()
                .canonicalize()
                .unwrap()
                .join("secret_id")
        );

        // The symlinked spelling resumes a record written for the
        // canonical one, and clears the earlier attempt's files.
        let mut state = StateFile::default();
        record_pending(&mut state, &resolved.registration_id, Some(&recorded));
        let role_id_path = write_override_files(&secret_id_path);
        prepare_override_credentials(&state, &resolved, &test_messages()).unwrap();
        assert!(!secret_id_path.exists() && !role_id_path.exists());
    }

    /// A fresh add refuses an existing `secret_id` or `role_id`, and
    /// removes neither.
    #[test]
    fn prepare_override_credentials_fresh_add_refuses_existing_files() {
        for stale in ["secret_id", "role_id"] {
            let (_dir, secret_id_path, resolved) = override_fixture();
            let stale_path = secret_id_path.parent().unwrap().join(stale);
            std::fs::write(&stale_path, "stale").unwrap();
            let err =
                prepare_override_credentials(&StateFile::default(), &resolved, &test_messages())
                    .unwrap_err();
            assert!(
                err.to_string().contains("Refusing to overwrite"),
                "{stale}: {err:#}"
            );
            assert_eq!(std::fs::read_to_string(&stale_path).unwrap(), "stale");
        }
    }

    /// A planted symlink counts as an existing file, dangling or not.
    #[test]
    fn prepare_override_credentials_fresh_add_refuses_a_dangling_symlink() {
        let (dir, secret_id_path, resolved) = override_fixture();
        std::os::unix::fs::symlink(dir.path().join("missing"), &secret_id_path).unwrap();
        prepare_override_credentials(&StateFile::default(), &resolved, &test_messages())
            .unwrap_err();
        assert!(std::fs::symlink_metadata(&secret_id_path).is_ok());
    }

    /// A path whose existence cannot be determined refuses rather than
    /// being read as absent; an over-long file name is one such path.
    #[test]
    fn prepare_override_credentials_fresh_add_refuses_an_uninspectable_path() {
        let (_dir, secret_id_path, mut resolved) = override_fixture();
        let long_name = "s".repeat(300);
        resolved.secret_id_path_override = Some(secret_id_path.with_file_name(&long_name));
        let err = prepare_override_credentials(&StateFile::default(), &resolved, &test_messages())
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("failed to inspect override credential"),
            "{err:#}"
        );
    }

    /// A record for this id naming another path, or naming none, is not
    /// this attempt's: the files are refused, not removed.
    #[test]
    fn prepare_override_credentials_other_recorded_path_refuses() {
        let (dir, secret_id_path, resolved) = override_fixture();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        let role_id_path = write_override_files(&secret_id_path);
        for recorded in [Some(elsewhere.join("secret_id")), None] {
            let mut state = StateFile::default();
            state.pending_service_adds.insert(
                resolved.registration_id.clone(),
                PendingServiceAdd {
                    secret_id_path_override: recorded,
                },
            );
            prepare_override_credentials(&state, &resolved, &test_messages()).unwrap_err();
            assert!(secret_id_path.exists() && role_id_path.exists());
        }
    }

    /// Resuming this id's own record removes both files, and tolerates
    /// either being absent already.
    #[test]
    fn prepare_override_credentials_resume_removes_own_files() {
        let (_dir, secret_id_path, resolved) = override_fixture();
        let mut state = StateFile::default();
        record_pending(&mut state, &resolved.registration_id, Some(&secret_id_path));
        let role_id_path = super::role_id_sibling_path(&secret_id_path);
        std::fs::write(&role_id_path, "old-rid").unwrap();
        let recorded = prepare_override_credentials(&state, &resolved, &test_messages())
            .unwrap()
            .expect("an override is recorded");
        assert_eq!(
            state
                .pending_service_adds
                .get(&resolved.registration_id)
                .and_then(|pending| pending.secret_id_path_override.as_deref()),
            Some(recorded.as_path())
        );
        assert!(!secret_id_path.exists() && !role_id_path.exists());
    }

    /// A recorded path another pending add also claims — its
    /// `secret_id`, or the `role_id` a shared directory gives both — is
    /// refused, and nothing is removed.
    #[test]
    fn prepare_override_credentials_resume_refuses_a_path_another_pending_add_claims() {
        let (_dir, secret_id_path, resolved) = override_fixture();
        let sibling = secret_id_path.parent().unwrap().join("other_secret_id");
        let role_id_path = super::role_id_sibling_path(&secret_id_path);
        // The refusal names the file actually claimed.
        for (claimed, named) in [
            (&secret_id_path, &secret_id_path),
            (&sibling, &role_id_path),
        ] {
            let mut state = StateFile::default();
            record_pending(&mut state, &resolved.registration_id, Some(&secret_id_path));
            write_override_files(&secret_id_path);
            std::fs::write(&sibling, "other").unwrap();
            record_pending(&mut state, "other-id", Some(claimed));
            let err =
                prepare_override_credentials(&state, &resolved, &test_messages()).unwrap_err();
            let message = err.to_string();
            assert!(message.contains("other-id"), "{err:#}");
            assert!(message.contains(&named.display().to_string()), "{err:#}");
            assert!(secret_id_path.exists() && role_id_path.exists());
        }
    }

    /// The same refusal holds against a committed entry, here reached
    /// through a symlinked spelling of the shared directory.
    #[test]
    fn prepare_override_credentials_resume_refuses_a_path_a_committed_entry_claims() {
        let (dir, secret_id_path, resolved) = override_fixture();
        let link = dir.path().join("agent-link");
        std::os::unix::fs::symlink(secret_id_path.parent().unwrap(), &link).unwrap();
        let mut state = StateFile::default();
        record_pending(&mut state, &resolved.registration_id, Some(&secret_id_path));
        let role_id_path = write_override_files(&secret_id_path);
        let mut committed = sample_entry_from_resolved(&sample_resolved());
        committed.registration_id = "committed-id".to_string();
        committed.approle.secret_id_path = link.join("committed_secret_id");
        state
            .services
            .insert(committed.registration_id.clone(), committed);
        let err = prepare_override_credentials(&state, &resolved, &test_messages()).unwrap_err();
        assert!(err.to_string().contains("committed-id"), "{err:#}");
        assert!(secret_id_path.exists() && role_id_path.exists());
    }

    fn sample_entry_from_resolved(resolved: &ResolvedServiceAdd) -> ServiceEntry {
        build_service_entry_from_role(
            resolved,
            ServiceRoleEntry {
                role_name: "role".to_string(),
                role_id: "rid".to_string(),
                secret_id_path: PathBuf::from("/s"),
                policy_name: "policy".to_string(),
                secret_id_ttl: resolved.secret_id_ttl.clone(),
                secret_id_wrap_ttl: resolved.secret_id_wrap_ttl.clone(),
                token_bound_cidrs: resolved.token_bound_cidrs.clone(),
            },
        )
    }

    /// A remote-bootstrap re-run whose `--cert-owner` differs from the
    /// recorded one is not idempotent: the artifact must be re-emitted.
    #[test]
    fn non_policy_fields_match_differs_on_cert_owner_uid() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        let entry = sample_entry_from_resolved(&resolved);
        assert!(non_policy_fields_match(&entry, &resolved));
        resolved.cert_owner_uid = Some(999);
        assert!(!non_policy_fields_match(&entry, &resolved));
    }

    #[test]
    fn build_service_entry_persists_cert_owner_uid() {
        let mut resolved = sample_resolved();
        resolved.cert_owner_uid = Some(999);
        let entry = sample_entry_from_resolved(&resolved);
        assert_eq!(entry.cert_owner_uid, Some(999));
        assert_eq!(entry.cert_group_gid, None);
    }

    /// `--cert-owner` alone on a service with a group is refused and
    /// leaves the entry exactly as it was; clearing the group in the
    /// same call switches it to the owner.
    #[test]
    fn apply_cert_policy_update_refuses_both_and_switches_in_one_call() {
        let messages = test_messages();
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        resolved.cert_group_gid = Some(5001);
        let mut entry = sample_entry_from_resolved(&resolved);

        let mut changes = Vec::new();
        let err = apply_cert_policy_update(&mut entry, None, Some("999"), &mut changes, &messages)
            .expect_err("a gid and an owner together are refused");
        assert_eq!(
            err.to_string(),
            "--cert-owner and --cert-group are exclusive; service host1-test-svc-001 would \
             have cert_group_gid 5001 and cert_owner_uid 999; clear one with \"--cert-group \
             clear\" or \"--cert-owner clear\""
        );
        assert_eq!(entry.cert_group_gid, Some(5001));
        assert_eq!(entry.cert_owner_uid, None);
        assert_eq!(changes, Vec::<String>::new());

        apply_cert_policy_update(
            &mut entry,
            Some("clear"),
            Some("999"),
            &mut changes,
            &messages,
        )
        .expect("clearing the group in the same call switches to the owner");
        assert_eq!(entry.cert_group_gid, None);
        assert_eq!(entry.cert_owner_uid, Some(999));
        assert_eq!(
            changes,
            vec![
                "- cert_group_gid: 5001 -> unset".to_string(),
                "- cert_owner_uid: unset -> 999".to_string(),
            ]
        );

        let mut changes = Vec::new();
        apply_cert_policy_update(&mut entry, None, Some("CLEAR"), &mut changes, &messages)
            .expect("clear removes the owner");
        assert_eq!(entry.cert_owner_uid, None);
        assert_eq!(changes, vec!["- cert_owner_uid: 999 -> unset".to_string()]);

        for bad in ["", "postgres", "0", "4294967295", "4294967296"] {
            apply_cert_policy_update(&mut entry, None, Some(bad), &mut Vec::new(), &messages)
                .expect_err("an invalid uid is refused");
            assert_eq!(entry.cert_owner_uid, None);
        }
    }

    #[test]
    fn build_service_entry_persists_secret_id_policy_fields() {
        let mut resolved = sample_resolved();
        resolved.secret_id_ttl = Some("1h".to_string());
        resolved.secret_id_wrap_ttl = Some("10m".to_string());

        let materialized = ServiceAppRoleMaterialized {
            role_name: "r".to_string(),
            role_id: "id".to_string(),
            secret_id: "sid".to_string(),
            policy_name: "p".to_string(),
        };
        let entry = build_service_entry(&resolved, materialized, &PathBuf::from("/s"));

        assert_eq!(entry.approle.secret_id_ttl.as_deref(), Some("1h"));
        assert_eq!(entry.approle.secret_id_wrap_ttl.as_deref(), Some("10m"));
    }

    #[test]
    fn build_secret_id_options_maps_resolved_fields() {
        let mut resolved = sample_resolved();
        resolved.secret_id_ttl = Some("2h".to_string());

        let opts = build_secret_id_options(&resolved);
        assert_eq!(opts.ttl.as_deref(), Some("2h"));
        assert_eq!(opts.num_uses, Some(0));
        assert!(opts.metadata.is_none());
    }

    #[test]
    fn build_secret_id_options_always_unlimited() {
        let resolved = sample_resolved();
        let opts = build_secret_id_options(&resolved);
        assert!(opts.ttl.is_none());
        assert_eq!(opts.num_uses, Some(0));
    }

    #[test]
    fn policy_fields_match_identical() {
        let resolved = sample_resolved();
        let entry = sample_entry_from_resolved(&resolved);
        assert!(policy_fields_match(&entry, &resolved));
    }

    #[test]
    fn policy_fields_match_differs_on_ttl() {
        let resolved = sample_resolved();
        let mut entry = sample_entry_from_resolved(&resolved);
        entry.approle.secret_id_ttl = Some("999h".to_string());
        assert!(!policy_fields_match(&entry, &resolved));
    }

    #[test]
    fn policy_fields_match_differs_on_wrap_ttl() {
        let resolved = sample_resolved();
        let mut entry = sample_entry_from_resolved(&resolved);
        entry.approle.secret_id_wrap_ttl = Some("0".to_string());
        assert!(!policy_fields_match(&entry, &resolved));
    }

    #[test]
    fn non_policy_fields_match_requires_remote_bootstrap() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        let mut entry = sample_entry_from_resolved(&resolved);
        // Both are remote-bootstrap → match
        assert!(non_policy_fields_match(&entry, &resolved));
        // Entry is local-file → no match
        entry.delivery_mode = DeliveryMode::LocalFile;
        assert!(!non_policy_fields_match(&entry, &resolved));
    }

    /// A remote re-run naming a different target `--secret-id-path`, or
    /// dropping or adding one, would reissue an artifact that puts the
    /// credentials somewhere else, so it is a duplicate, not idempotent.
    #[test]
    fn non_policy_fields_match_differs_on_remote_secret_id_path() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        resolved.remote_secret_id_path = Some(PathBuf::from("/srv/agent/svc/secret_id"));
        let entry = sample_entry_from_resolved(&resolved);
        assert_eq!(entry.remote_secret_id_path, resolved.remote_secret_id_path);
        assert!(non_policy_fields_match(&entry, &resolved));

        let mut different = sample_entry_from_resolved(&resolved);
        different.remote_secret_id_path = Some(PathBuf::from("/srv/other/secret_id"));
        assert!(!non_policy_fields_match(&different, &resolved));

        let mut missing = sample_resolved();
        missing.delivery_mode = DeliveryMode::RemoteBootstrap;
        assert!(!non_policy_fields_match(&entry, &missing));
        assert!(!non_policy_fields_match(
            &sample_entry_from_resolved(&missing),
            &resolved
        ));
    }

    #[test]
    fn is_idempotent_remote_rerun_true_when_all_match() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        let entry = sample_entry_from_resolved(&resolved);
        assert!(is_idempotent_remote_rerun(&entry, &resolved));
    }

    #[test]
    fn is_idempotent_remote_rerun_false_when_policy_differs() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        let mut entry = sample_entry_from_resolved(&resolved);
        entry.approle.secret_id_wrap_ttl = Some("0".to_string());
        assert!(!is_idempotent_remote_rerun(&entry, &resolved));
    }

    /// Guards the Round 3 regression from issue #549: the stored
    /// `agent_*` values on `ServiceEntry` are the source of truth for
    /// `remote-bootstrap` reruns.  A rerun that would silently flip the
    /// persisted topology — either dropping an operator's previous
    /// override (stored `Some(X)` vs. new `None`) or introducing a new
    /// one (stored `None` vs. new `Some(Y)`), or simply disagreeing
    /// (stored `Some(X)` vs. new `Some(Y)`) — must not be treated as
    /// idempotent.  `run_service_add` then falls through to the
    /// `error_service_duplicate` bail, so the operator has to remove
    /// the service with `bootroot service remove` and re-add it rather
    /// than silently re-rendering the agent config over an
    /// inconsistent definition.
    #[test]
    fn is_idempotent_remote_rerun_false_when_agent_overrides_differ() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        // Baseline: both sides have `None` (operator never supplied
        // `--agent-*`).  This is the idempotent case.
        let baseline_entry = sample_entry_from_resolved(&resolved);
        assert!(is_idempotent_remote_rerun(&baseline_entry, &resolved));

        // Entry stored an explicit override; rerun omits the flag
        // (resolved.agent_server == None).  Must NOT be idempotent.
        let mut entry_with_override = sample_entry_from_resolved(&resolved);
        entry_with_override.agent_server =
            Some("https://step-ca.example.org:9443/acme/acme/directory".to_string());
        assert!(!is_idempotent_remote_rerun(&entry_with_override, &resolved));

        // Entry stored no override; rerun introduces one.  Must NOT be
        // idempotent — would silently change the generated artifact.
        let mut resolved_with_override = sample_resolved();
        resolved_with_override.delivery_mode = DeliveryMode::RemoteBootstrap;
        resolved_with_override.agent_responder_url =
            Some("http://responder.internal:18080".to_string());
        assert!(!is_idempotent_remote_rerun(
            &baseline_entry,
            &resolved_with_override
        ));

        // Entry and rerun both have overrides, but they disagree.
        let mut entry_a = sample_entry_from_resolved(&resolved);
        entry_a.agent_email = Some("ops@example.org".to_string());
        let mut resolved_b = sample_resolved();
        resolved_b.delivery_mode = DeliveryMode::RemoteBootstrap;
        resolved_b.agent_email = Some("other@example.org".to_string());
        assert!(!is_idempotent_remote_rerun(&entry_a, &resolved_b));
    }

    #[test]
    fn is_policy_only_mismatch_true_when_only_policy_differs() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        let mut entry = sample_entry_from_resolved(&resolved);
        entry.approle.secret_id_wrap_ttl = Some("0".to_string());
        assert!(is_policy_only_mismatch(&entry, &resolved));
    }

    #[test]
    fn is_policy_only_mismatch_false_when_non_policy_also_differs() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        let mut entry = sample_entry_from_resolved(&resolved);
        entry.approle.secret_id_wrap_ttl = Some("0".to_string());
        entry.hostname = "different".to_string();
        assert!(!is_policy_only_mismatch(&entry, &resolved));
    }

    #[test]
    fn is_policy_only_mismatch_false_when_all_match() {
        let mut resolved = sample_resolved();
        resolved.delivery_mode = DeliveryMode::RemoteBootstrap;
        let entry = sample_entry_from_resolved(&resolved);
        assert!(!is_policy_only_mismatch(&entry, &resolved));
    }

    #[test]
    fn display_policy_value_none_shows_inherit() {
        let messages = Messages::new("en").unwrap();
        assert_eq!(display_policy_value(None, &messages), "inherit");
    }

    #[test]
    fn display_policy_value_some_shows_value() {
        let messages = Messages::new("en").unwrap();
        assert_eq!(display_policy_value(Some("1h"), &messages), "1h");
    }

    #[test]
    fn display_wrap_ttl_none_shows_default() {
        let messages = Messages::new("en").unwrap();
        assert_eq!(display_wrap_ttl(None, &messages), "30m (default)");
    }

    #[test]
    fn display_wrap_ttl_zero_shows_disabled() {
        let messages = Messages::new("en").unwrap();
        assert_eq!(display_wrap_ttl(Some("0"), &messages), "disabled");
    }

    #[test]
    fn display_wrap_ttl_explicit_shows_value() {
        let messages = Messages::new("en").unwrap();
        assert_eq!(display_wrap_ttl(Some("10m"), &messages), "10m");
    }

    #[test]
    fn build_secret_id_options_includes_token_bound_cidrs() {
        let mut resolved = sample_resolved();
        resolved.token_bound_cidrs = Some(vec!["10.0.0.0/24".to_string()]);

        let opts = build_secret_id_options(&resolved);
        assert_eq!(
            opts.token_bound_cidrs.as_deref(),
            Some(["10.0.0.0/24".to_string()].as_slice())
        );
    }

    #[test]
    fn build_secret_id_options_omits_cidrs_when_none() {
        let resolved = sample_resolved();
        let opts = build_secret_id_options(&resolved);
        assert!(opts.token_bound_cidrs.is_none());
    }

    #[test]
    fn policy_fields_match_differs_on_token_bound_cidrs() {
        let resolved = sample_resolved();
        let mut entry = sample_entry_from_resolved(&resolved);
        entry.approle.token_bound_cidrs = Some(vec!["10.0.0.0/8".to_string()]);
        assert!(!policy_fields_match(&entry, &resolved));
    }

    #[test]
    fn policy_fields_match_with_matching_cidrs() {
        let mut resolved = sample_resolved();
        resolved.token_bound_cidrs = Some(vec!["10.0.0.0/24".to_string()]);
        let entry = sample_entry_from_resolved(&resolved);
        assert!(policy_fields_match(&entry, &resolved));
    }
}
