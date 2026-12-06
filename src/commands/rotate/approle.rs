use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use bootroot::fs_util;
use bootroot::fs_util::{EntryKind, RootedOwner, SecretsTree};
use bootroot::input_validation::validate_registration_id;
use bootroot::openbao::{OpenBaoClient, SecretIdOptions};
use bootroot::registrar::RegistrarBindingState;
use bootroot::service_material::service_role_name;
use bootroot::tls::external::{external_tls_failure, is_identified_handshake_failure};

use super::helpers::{
    confirm_action, rebase_onto_anchor, restart_container, write_secret_id_atomic,
    write_secret_id_atomic_by_path,
};
use super::registrar_targets::{read_registrar_binding_state, registrar_only_targets};
use super::{ROLE_ID_FILENAME, RotateContext, if_due};
use crate::cli::args::{InfraRoleTarget, RotateAppRoleSecretIdArgs};
use crate::cli::output::display_secret;
use crate::commands::audit_store::{AgentConfigReadError, load_registrar_settings};
use crate::commands::constants::{SERVICE_KV_BASE, SERVICE_SECRET_ID_KEY};
use crate::commands::container_name::{BootrootContainer, resolve_container_name};
use crate::commands::init::{
    APPROLE_BOOTROOT_INFRA_ROTATE, APPROLE_BOOTROOT_RESPONDER, APPROLE_BOOTROOT_STEPCA,
    AppRoleLabel, OPENBAO_AGENT_DIR, OPENBAO_AGENT_RESPONDER_DIR, OPENBAO_AGENT_ROLE_ID_NAME,
    OPENBAO_AGENT_SECRET_ID_NAME, OPENBAO_AGENT_STEPCA_DIR, POLICY_BOOTROOT_INFRA_ROTATE,
    ROTATE_SELF_MINT_NUM_USES, SECRET_ID_TTL, TOKEN_TTL, infra_rotate_policy,
    validate_rotate_bound_cidrs,
};
use crate::commands::openbao_auth::RuntimeAuthResolved;
use crate::commands::service::resolve::effective_wrap_ttl;
use crate::i18n::Messages;
use crate::state::{DeliveryMode, ServiceEntry};
use crate::state_lock::StateLock;

/// How the invocation authenticated, as far as the self-mint step needs
/// to know: root-token runs perform no self-mint (a root run has no
/// "own credential" to extend), and `secret_id_file` is `Some` only
/// when the `AppRole` `secret_id` was resolved from
/// `--approle-secret-id-file` — the file the self-mint step replaces.
pub(super) struct RotateAuthContext<'a> {
    pub(super) runtime_auth: &'a RuntimeAuthResolved,
    pub(super) secret_id_file: Option<&'a Path>,
}

/// What the root-token provisioning run does with the recorded CIDR
/// binding for the infra-rotate credential.
#[derive(Clone, Copy)]
enum CidrBindingAction<'a> {
    /// No flag given: re-apply the state-recorded binding (if any), so
    /// a recovery run does not silently drop a hardening the operator
    /// opted into.
    Keep,
    /// `--rotate-bound-cidrs`: record the new binding and apply it.
    Set(&'a [String]),
    /// `--clear-rotate-bound-cidrs`: remove the recorded binding and
    /// mint unbound — the recovery path for a bad recorded CIDR.
    Clear,
}

// Two arguments past clippy's limit: the state lock is passed on its own
// so that every function that saves `state.json` names it, and the
// run's start instant is read by the caller before it logs in.
#[allow(clippy::too_many_arguments)]
pub(super) async fn rotate_approle_secret_id(
    ctx: &mut RotateContext,
    state_lock: &StateLock,
    client: &OpenBaoClient,
    args: &RotateAppRoleSecretIdArgs,
    auto_confirm: bool,
    auth: &RotateAuthContext<'_>,
    started_at: time::OffsetDateTime,
    show_secrets: bool,
    messages: &Messages,
) -> Result<()> {
    let is_root_auth = matches!(auth.runtime_auth, RuntimeAuthResolved::RootToken(_));
    if !args.rotate_bound_cidrs.is_empty() {
        // clap already couples the flag to --infra; the auth mode is
        // only known at runtime. Rejecting (instead of ignoring) keeps a
        // mistyped provisioning run from silently minting an unbound
        // credential.
        if !is_root_auth {
            anyhow::bail!(messages.error_rotate_bound_cidrs_requires_provisioning());
        }
        validate_rotate_bound_cidrs(&args.rotate_bound_cidrs, messages)?;
    }
    if args.clear_rotate_bound_cidrs && !is_root_auth {
        anyhow::bail!(messages.error_clear_rotate_bound_cidrs_requires_provisioning());
    }

    let own_label = if let Some(target) = args.infra {
        let root_provision = is_root_auth.then(|| {
            if args.clear_rotate_bound_cidrs {
                CidrBindingAction::Clear
            } else if args.rotate_bound_cidrs.is_empty() {
                CidrBindingAction::Keep
            } else {
                CidrBindingAction::Set(&args.rotate_bound_cidrs)
            }
        });
        rotate_infra_approle_secret_id(
            ctx,
            state_lock,
            client,
            target,
            auto_confirm,
            root_provision,
            show_secrets,
            messages,
        )
        .await?;
        AppRoleLabel::InfraRotate
    } else if args.all_services {
        rotate_all_service_approle_secret_ids(
            ctx,
            client,
            args.agent_config.as_deref(),
            auto_confirm,
            messages,
        )
        .await?;
        AppRoleLabel::RuntimeRotate
    } else {
        let registration_id = args.registration_id.as_deref().ok_or_else(|| {
            // clap's ArgGroup guarantees one selector is present; guard for
            // callers that construct the args directly.
            anyhow::anyhow!(messages.error_value_required())
        })?;
        rotate_service_approle_secret_id(
            ctx,
            client,
            registration_id,
            args.agent_config.as_deref(),
            auto_confirm,
            messages,
        )
        .await?;
        AppRoleLabel::RuntimeRotate
    };

    // Mint-own-last (#672): only after every target of this invocation
    // succeeded, and only for runs authenticated as the rotate AppRole
    // itself. Re-minting the rotate credentials under root auth is the
    // break-glass recovery procedure, not this step.
    let renewed = if let RuntimeAuthResolved::AppRole { role_id, .. } = auth.runtime_auth {
        self_mint_own_secret_id(
            ctx,
            client,
            own_label,
            role_id,
            auth.secret_id_file,
            messages,
        )
        .await?
    } else {
        false
    };

    // Dead-man record point (#672): written on every successful
    // invocation — batch, single-service, and infra alike — and only
    // after the self-mint above, so a failed self-mint cannot suppress
    // the stale-rotation warning in `bootroot status`.
    let renewal = renewed.then(|| CredentialRenewal {
        label: own_label,
        target: if_due::target_of(args),
        started_at,
    });
    record_rotation_success(ctx, state_lock, renewal, messages).await?;
    Ok(())
}

/// A successful run's self-mint replaced its rotate credential file.
struct CredentialRenewal {
    /// The rotate role whose credential was renewed.
    label: AppRoleLabel,
    /// The scheduled target the run rotated; `None` for
    /// `--registration-id`.
    target: Option<crate::state::AppRoleRotationTarget>,
    started_at: time::OffsetDateTime,
}

/// Records the RFC 3339 timestamp of a fully successful
/// `approle-secret-id` invocation in `state.json`. A scheduler that
/// silently stops firing produces no failure log of its own, so this
/// timestamp is the only signal `bootroot status` can watch.
///
/// When the run renewed its rotate credential file, the same save
/// records that in the `--if-due` record. A run that did not leaves
/// that record untouched: its credential was not renewed, and the next
/// scheduled run must still happen on time.
///
/// Async because the state write is: publishing `state.json` costs
/// three disk round trips, which `StateFile::save_async` keeps off the
/// runtime thread this rotation runs on.
async fn record_rotation_success(
    ctx: &mut RotateContext,
    _state_lock: &StateLock,
    renewal: Option<CredentialRenewal>,
    messages: &Messages,
) -> Result<()> {
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .context("Failed to format the rotation-success timestamp")?;
    ctx.state.last_secret_id_rotation = Some(now);
    if let Some(renewal) = renewal {
        if_due::record_renewal(
            &mut ctx.state.approle_rotation,
            renewal.label,
            renewal.target,
            renewal.started_at,
        )?;
    }
    ctx.state
        .save_async(&ctx.state_file)
        .await
        .with_context(|| messages.error_serialize_state_failed())?;
    Ok(())
}

/// Re-mints the credential this invocation authenticated with and
/// atomically replaces the scheduler's credential file (mint-own-last,
/// issue #672).
///
/// The fresh `secret_id` is minted with the recorded CIDR binding and
/// the [`ROTATE_SELF_MINT_NUM_USES`] cap, then verified with a login
/// *before* the file is replaced. Multiple `secret_id`s are
/// concurrently valid and the old one is never eagerly revoked, so any
/// failure — mint, verification, or a crash before the file write —
/// self-heals: the next run logs in with the old, still-valid
/// credential and retries, and the orphaned mint expires by TTL.
///
/// Returns whether the credential file was replaced: `false` when the
/// `secret_id` was not read from a file, so there was none to replace.
async fn self_mint_own_secret_id(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    label: AppRoleLabel,
    role_id: &str,
    secret_id_file: Option<&Path>,
    messages: &Messages,
) -> Result<bool> {
    let role_name = label.role_name();
    let Some(secret_id_path) = secret_id_file else {
        // Inline/env-supplied credentials leave no file to replace. A
        // prominent warning — never a silent no-op — keeps the operator
        // aware that the credential they authenticated with still
        // expires at its TTL.
        eprintln!("{}", messages.warning_self_mint_skipped_non_file(role_name));
        return Ok(false);
    };
    let token_bound_cidrs = ctx
        .state
        .rotate_bound_cidrs
        .get(&label.to_string())
        .cloned();
    let options = SecretIdOptions {
        ttl: None,
        num_uses: Some(ROTATE_SELF_MINT_NUM_USES),
        metadata: None,
        token_bound_cidrs,
    };
    let new_secret_id = client
        .create_secret_id(role_name, &options)
        .await
        .with_context(|| messages.error_self_mint_failed(role_name))?;
    // Unlike the service flow, verification is unconditional even under
    // a CIDR binding: the binding names this very host, so a failed
    // login means the binding (or the credential) is wrong and the
    // working file must not be replaced.
    client
        .login_approle(role_id, &new_secret_id)
        .await
        .with_context(|| messages.error_self_mint_verify_failed(role_name))?;
    write_rotate_credential_file(&ctx.secrets, secret_id_path, &new_secret_id, messages).await?;
    // The path argument of the summary line is the credential file
    // path, not the secret value.
    println!(
        "{}",
        messages.rotate_summary_self_mint(
            role_name,
            ROTATE_SELF_MINT_NUM_USES,
            &secret_id_path.display().to_string()
        )
    );
    println!("{}", messages.rotate_summary_self_mint_login_ok(role_name));
    Ok(true)
}

/// Replaces the rotate command's own credential file, the operator's
/// `--approle-secret-id-file`.
///
/// The documented locations are outside the secrets directory, and a
/// file there keeps the path-based write. On a rooted handle a file the
/// operator put below the secrets directory is rebased onto the anchor
/// and written through the handle, as every other write there is.
async fn write_rotate_credential_file(
    tree: &Arc<SecretsTree>,
    path: &Path,
    value: &str,
    messages: &Messages,
) -> Result<()> {
    if tree.is_rooted()
        && fs_util::path_is_within(path, tree.anchor())
            .with_context(|| format!("Failed to resolve {}", path.display()))?
    {
        let rebased = rebase_onto_anchor(tree, path, messages)?;
        return write_secret_id_atomic(tree, &rebased, value, messages).await;
    }
    write_secret_id_atomic_by_path(path, value, messages).await
}

/// Per-service facts the caller needs to print an accurate summary:
/// CIDR-bound targets skip the login verification.
struct ServiceRotationReport {
    secret_id_path: String,
    login_verified: bool,
}

/// How `--all-services` treats one registrar-managed identity, decided
/// from its binding before anything is issued.
enum RegistrarTarget {
    /// The binding is `active`: rotate it.
    Rotate,
    /// Nothing to rotate, and not a failure: the reason is reported.
    Skip(&'static str),
    /// The binding could not be read or decoded, or the enumeration
    /// itself failed.
    Fail(anyhow::Error),
}

/// One target's line in the batch summary.
enum TargetOutcome {
    Rotated(ServiceRotationReport),
    Skipped(&'static str),
    Failed(anyhow::Error),
}

impl TargetOutcome {
    fn from_result(result: Result<ServiceRotationReport>) -> Self {
        match result {
            Ok(report) => Self::Rotated(report),
            Err(error) => Self::Failed(error),
        }
    }

    fn stops_batch(&self) -> bool {
        matches!(self, Self::Failed(error) if is_identified_handshake_failure(error))
    }
}

async fn rotate_service_approle_secret_id(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    registration_id: &str,
    agent_config: Option<&Path>,
    auto_confirm: bool,
    messages: &Messages,
) -> Result<()> {
    // A registrar-minted identity is never in `state.json`; its binding
    // is read directly, so rotating one identity needs no `list` grant.
    // An id the registrar could never have derived is not looked up: it
    // would only name a KV path the operator typed.
    let registrar_options = if !ctx.state.services.contains_key(registration_id)
        && ctx.state.registrar_endpoint.is_some()
        && validate_registration_id(registration_id).is_ok()
    {
        match read_registrar_binding_state(ctx, client, registration_id, messages).await? {
            Some(RegistrarBindingState::Active) => Some(
                load_registrar_secret_id_options(agent_config, &[registration_id], messages)
                    .await?,
            ),
            Some(RegistrarBindingState::Creating) => {
                anyhow::bail!(messages.error_rotate_registrar_identity_not_minted(registration_id))
            }
            None => anyhow::bail!(messages.error_service_not_found(registration_id)),
        }
    } else {
        None
    };

    confirm_action(
        &messages.prompt_rotate_approle_secret_id(registration_id),
        auto_confirm,
        messages,
    )?;

    let report = match &registrar_options {
        Some(options) => {
            rotate_registrar_secret_id_once(ctx, client, registration_id, options, messages).await?
        }
        None => rotate_service_secret_id_once(ctx, client, registration_id, messages).await?,
    };

    println!("{}", messages.rotate_summary_title());
    // CodeQL flags this as cleartext-logging, but the second argument is
    // `secret_id_path` (a file path), not the secret_id value. Dismiss as false positive.
    println!(
        "{}",
        messages.rotate_summary_approle_secret_id(registration_id, &report.secret_id_path)
    );
    if report.login_verified {
        println!(
            "{}",
            messages.rotate_summary_approle_login_ok(registration_id)
        );
    }
    Ok(())
}

/// Rotates every registered service `secret_id` in one invocation so a
/// single scheduled job stays in sync with the registry: the
/// `state.json` services, then the registrar-managed identities whose
/// binding is `active`. One failing target must not leave the remaining
/// targets unrotated: failures are collected, reported per target, and
/// turned into a single non-zero exit at the end. An identified external
/// handshake failure stops the batch immediately, since later requests
/// cannot fix the incompatible connection settings.
///
/// A registrar identity still `creating`, or deregistered since it was
/// listed, is skipped rather than failed: it has no credential a host is
/// waiting on, and failing it on every run would withhold the rotate
/// credential's own self-mint until that lapsed too.
async fn rotate_all_service_approle_secret_ids(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    agent_config: Option<&Path>,
    auto_confirm: bool,
    messages: &Messages,
) -> Result<()> {
    let registration_ids: Vec<String> = ctx.state.services.keys().cloned().collect();
    let registrar_targets = classify_registrar_targets(ctx, client, messages).await;
    if registrar_targets.iter().any(|(_, target)| {
        matches!(target, RegistrarTarget::Fail(error) if is_identified_handshake_failure(error))
    }) {
        let outcomes = registrar_targets
            .into_iter()
            .filter_map(|(id, target)| match target {
                RegistrarTarget::Rotate => None, // No credential was issued yet.
                RegistrarTarget::Skip(reason) => Some((id, TargetOutcome::Skipped(reason))),
                RegistrarTarget::Fail(error) => Some((id, TargetOutcome::Failed(error))),
            })
            .collect();
        return report_service_rotation_outcomes(outcomes, messages);
    }
    if registration_ids.is_empty() && registrar_targets.is_empty() {
        println!("{}", messages.rotate_all_no_services());
        return Ok(());
    }

    // Loaded before the prompt and before any mint, so a misconfigured
    // schedule fails with nothing issued for any target.
    let active_ids: Vec<&str> = registrar_targets
        .iter()
        .filter(|(_, target)| matches!(target, RegistrarTarget::Rotate))
        .map(|(id, _)| id.as_str())
        .collect();
    let registrar_options = if active_ids.is_empty() {
        None
    } else {
        Some(load_registrar_secret_id_options(agent_config, &active_ids, messages).await?)
    };

    let rotate_count = registration_ids.len() + active_ids.len();
    if rotate_count > 0 {
        confirm_action(
            &messages.prompt_rotate_all_approle_secret_ids(rotate_count),
            auto_confirm,
            messages,
        )?;
    }

    let mut outcomes: Vec<(String, TargetOutcome)> =
        Vec::with_capacity(registration_ids.len() + registrar_targets.len());
    for registration_id in registration_ids {
        let outcome = TargetOutcome::from_result(
            rotate_service_secret_id_once(ctx, client, &registration_id, messages).await,
        );
        let stop = outcome.stops_batch();
        outcomes.push((registration_id, outcome));
        if stop {
            return report_service_rotation_outcomes(outcomes, messages);
        }
    }
    for (registration_id, target) in registrar_targets {
        let outcome = match target {
            RegistrarTarget::Rotate => {
                let options = registrar_options
                    .as_ref()
                    .expect("the options are loaded above whenever a registrar id is active");
                TargetOutcome::from_result(
                    rotate_registrar_secret_id_once(
                        ctx,
                        client,
                        &registration_id,
                        options,
                        messages,
                    )
                    .await,
                )
            }
            RegistrarTarget::Skip(reason) => TargetOutcome::Skipped(reason),
            RegistrarTarget::Fail(error) => TargetOutcome::Failed(error),
        };
        let stop = outcome.stops_batch();
        outcomes.push((registration_id, outcome));
        if stop {
            return report_service_rotation_outcomes(outcomes, messages);
        }
    }

    report_service_rotation_outcomes(outcomes, messages)
}

fn report_service_rotation_outcomes(
    outcomes: Vec<(String, TargetOutcome)>,
    messages: &Messages,
) -> Result<()> {
    println!("{}", messages.rotate_summary_title());
    let mut rotated = 0;
    let mut skipped = 0;
    let mut failed_ids = Vec::new();
    for (registration_id, outcome) in &outcomes {
        match outcome {
            // The second argument is the secret_id file or KV path, not the secret value.
            TargetOutcome::Rotated(report) => {
                rotated += 1;
                println!(
                    "{}",
                    messages
                        .rotate_summary_approle_secret_id(registration_id, &report.secret_id_path)
                );
            }
            TargetOutcome::Skipped(reason) => {
                skipped += 1;
                println!(
                    "{}",
                    messages.rotate_all_target_skipped(registration_id, reason)
                );
            }
            TargetOutcome::Failed(error) => {
                let diagnostic = external_tls_failure(error).map_or_else(
                    || format!("{error:#}"),
                    |failure| format!("{error}: {}", failure.render(messages.locale())),
                );
                println!(
                    "{}",
                    messages.rotate_all_target_failed(registration_id, &diagnostic)
                );
                failed_ids.push(registration_id.as_str());
            }
        }
    }
    let failed = failed_ids.len();
    let total = rotated + failed;
    println!("{}", messages.rotate_all_result(rotated, failed, total));
    if skipped > 0 {
        println!("{}", messages.rotate_all_skipped_result(skipped));
    }
    if !failed_ids.is_empty() {
        let summary =
            messages.error_rotate_all_partial_failure(failed, total, &failed_ids.join(", "));
        let external = outcomes.iter().position(|(_, outcome)| outcome.stops_batch())
            .or_else(|| outcomes.iter().position(|(_, outcome)| {
                matches!(outcome, TargetOutcome::Failed(error) if external_tls_failure(error).is_some())
            }));
        if let Some((_, TargetOutcome::Failed(error))) =
            external.and_then(|index| outcomes.into_iter().nth(index))
        {
            return Err(error).context(summary);
        }
        anyhow::bail!(summary);
    }
    Ok(())
}

/// Decides, from each binding, what `--all-services` does with every
/// registrar-managed identity `state.json` does not already name.
///
/// An identified external handshake failure aborts the batch. Other
/// failed enumerations become one failure entry, so the `state.json`
/// services are still rotated and the exit code and self-mint still
/// see it. A binding that cannot be read or decoded becomes a failure
/// for that id alone.
async fn classify_registrar_targets(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    messages: &Messages,
) -> Vec<(String, RegistrarTarget)> {
    let registration_ids = match registrar_only_targets(ctx, client, messages).await {
        Ok(ids) => ids,
        Err(error) => {
            return vec![(
                messages.rotate_registrar_listing_target().to_string(),
                RegistrarTarget::Fail(error),
            )];
        }
    };
    let mut targets = Vec::with_capacity(registration_ids.len());
    for registration_id in registration_ids {
        let target =
            match read_registrar_binding_state(ctx, client, &registration_id, messages).await {
                Ok(Some(RegistrarBindingState::Active)) => RegistrarTarget::Rotate,
                Ok(Some(RegistrarBindingState::Creating)) => {
                    RegistrarTarget::Skip(messages.rotate_skip_reason_binding_creating())
                }
                Ok(None) => RegistrarTarget::Skip(messages.rotate_skip_reason_binding_gone()),
                Err(error) => RegistrarTarget::Fail(error),
            };
        let stop = matches!(&target, RegistrarTarget::Fail(error) if is_identified_handshake_failure(error));
        targets.push((registration_id, target));
        if stop {
            break;
        }
    }
    targets
}

/// Reads the `[registrar]` table of `--agent-config` and returns the
/// options the registrar mint issues with, which a rotation of a
/// registrar-minted identity must issue with too.
///
/// # Errors
///
/// Returns the localized refusal when `--agent-config` is absent — the
/// caller only asks when `active_ids` would be rotated — or when the file
/// cannot be read, parsed, deserialized or validated. Those report the
/// underlying error without any value taken from the file, which also
/// holds the daemon's responder and EAB HMACs and whose refusal lands in
/// a scheduled job's logs.
async fn load_registrar_secret_id_options(
    agent_config: Option<&Path>,
    active_ids: &[&str],
    messages: &Messages,
) -> Result<SecretIdOptions> {
    let Some(path) = agent_config else {
        anyhow::bail!(messages.error_rotate_agent_config_required(&active_ids.join(", ")));
    };
    let display = path.display().to_string();
    let owned = path.to_path_buf();
    let loaded = tokio::task::spawn_blocking(move || load_registrar_settings(&owned))
        .await
        .context("joining the --agent-config read")?;
    let settings = loaded.map_err(|err| {
        anyhow::anyhow!(match err {
            AgentConfigReadError::Unreadable(reason) => {
                messages.error_rotate_agent_config_unreadable(&display, &reason)
            }
            AgentConfigReadError::Malformed(reason) => {
                messages.error_rotate_agent_config_malformed(&display, &reason.without_values)
            }
            AgentConfigReadError::Undeserializable(reason) => {
                messages
                    .error_rotate_agent_config_undeserializable(&display, &reason.without_values)
            }
            AgentConfigReadError::Rejected(reason) => {
                messages.error_rotate_agent_config_rejected(&display, &reason.without_values)
            }
        })
    })?;
    Ok(settings.secret_id_options())
}

/// Issues a fresh `secret_id` for a registrar-minted identity and pushes
/// it to `bootroot/services/<id>/secret_id`, where the host's fast-poll
/// picks pushed credentials up — the renewal model every
/// `remote-bootstrap` service already runs on.
///
/// There is no response wrapping: a registrar identity records no wrap
/// policy, and the value goes straight to KV. The new value is
/// login-verified before the write only when that costs nothing: a login
/// spends one use, so under a finite `num_uses` it would spend one the
/// host needs, and a CIDR binding may not name this host at all.
async fn rotate_registrar_secret_id_once(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    registration_id: &str,
    options: &SecretIdOptions,
    messages: &Messages,
) -> Result<ServiceRotationReport> {
    let role_name = service_role_name(registration_id);
    let new_secret_id = client
        .create_secret_id(&role_name, options)
        .await
        .with_context(|| messages.error_service_secret_id_mint_failed(registration_id))?;
    let login_verified = options.token_bound_cidrs.is_none() && options.num_uses == Some(0);
    if login_verified {
        let role_id = client
            .read_role_id(&role_name)
            .await
            .with_context(|| messages.error_openbao_role_id_failed())?;
        client
            .login_approle(&role_id, &new_secret_id)
            .await
            .with_context(|| messages.error_openbao_approle_login_failed())?;
    }
    write_remote_service_secret_id(
        client,
        &ctx.kv_mount,
        registration_id,
        &new_secret_id,
        messages,
    )
    .await?;
    Ok(ServiceRotationReport {
        secret_id_path: format!(
            "{}/{}",
            ctx.kv_mount,
            remote_service_secret_id_kv_path(registration_id)
        ),
        login_verified,
    })
}

async fn rotate_service_secret_id_once(
    ctx: &RotateContext,
    client: &OpenBaoClient,
    registration_id: &str,
    messages: &Messages,
) -> Result<ServiceRotationReport> {
    let entry = ctx
        .state
        .services
        .get(registration_id)
        .ok_or_else(|| anyhow::anyhow!(messages.error_service_not_found(registration_id)))?
        .clone();
    let is_remote = matches!(entry.delivery_mode, DeliveryMode::RemoteBootstrap);
    if !is_remote {
        ensure_role_id_file(
            &entry,
            ctx.state.secrets_dir(),
            &ctx.secrets,
            client,
            messages,
        )
        .await?;
    }
    let secret_id_options = SecretIdOptions {
        ttl: entry.approle.secret_id_ttl.clone(),
        num_uses: Some(0),
        metadata: None,
        token_bound_cidrs: entry.approle.token_bound_cidrs.clone(),
    };
    let wrap_ttl = effective_wrap_ttl(entry.approle.secret_id_wrap_ttl.as_deref());
    let new_secret_id = match wrap_ttl {
        Some(ttl) => {
            client
                .create_secret_id_wrapped(&entry.approle.role_name, &secret_id_options, ttl)
                .await
        }
        None => {
            client
                .create_secret_id(&entry.approle.role_name, &secret_id_options)
                .await
        }
    }
    .with_context(|| messages.error_service_secret_id_mint_failed(registration_id))?;
    // The direct local `secret_id` file write is all that is needed: the
    // agent's fast-poll loop re-reads the `secret_id` file on every
    // AppRole re-login, so no process signal or sidecar reload follows.
    if !is_remote {
        write_service_secret_id_file(
            &entry.approle.secret_id_path,
            &new_secret_id,
            ctx.state.secrets_dir(),
            &ctx.secrets,
            messages,
        )
        .await?;
    }
    let has_cidr_binding = entry.approle.token_bound_cidrs.is_some();
    if !has_cidr_binding {
        client
            .login_approle(&entry.approle.role_id, &new_secret_id)
            .await
            .with_context(|| messages.error_openbao_approle_login_failed())?;
    }
    if is_remote {
        write_remote_service_secret_id(
            client,
            &ctx.kv_mount,
            registration_id,
            &new_secret_id,
            messages,
        )
        .await?;
    }
    Ok(ServiceRotationReport {
        secret_id_path: entry.approle.secret_id_path.display().to_string(),
        login_verified: !has_cidr_binding,
    })
}

fn infra_role_name(target: InfraRoleTarget) -> &'static str {
    match target {
        InfraRoleTarget::Stepca => APPROLE_BOOTROOT_STEPCA,
        InfraRoleTarget::Responder => APPROLE_BOOTROOT_RESPONDER,
    }
}

fn infra_agent_dir(ctx: &RotateContext, target: InfraRoleTarget) -> PathBuf {
    let agent_dir = match target {
        InfraRoleTarget::Stepca => OPENBAO_AGENT_STEPCA_DIR,
        InfraRoleTarget::Responder => OPENBAO_AGENT_RESPONDER_DIR,
    };
    ctx.paths
        .secrets_dir()
        .join(OPENBAO_AGENT_DIR)
        .join(agent_dir)
}

/// Maps an infra role to the `OpenBao` Agent sidecar that consumes its
/// credential.
fn infra_agent_container_kind(target: InfraRoleTarget) -> BootrootContainer {
    match target {
        InfraRoleTarget::Stepca => BootrootContainer::OpenBaoAgentStepCa,
        InfraRoleTarget::Responder => BootrootContainer::OpenBaoAgentResponder,
    }
}

/// Rotates one infra role's `secret_id`. `root_provision` is `Some`
/// exactly when the run is root-authenticated: the provisioning step
/// below runs with the given CIDR-binding action.
// One argument past clippy's limit, for the same reason as
// `rotate_approle_secret_id`.
#[allow(clippy::too_many_arguments)]
async fn rotate_infra_approle_secret_id(
    ctx: &mut RotateContext,
    state_lock: &StateLock,
    client: &OpenBaoClient,
    target: InfraRoleTarget,
    auto_confirm: bool,
    root_provision: Option<CidrBindingAction<'_>>,
    show_secrets: bool,
    messages: &Messages,
) -> Result<()> {
    let role_name = infra_role_name(target);
    confirm_action(
        &messages.prompt_rotate_infra_approle_secret_id(role_name),
        auto_confirm,
        messages,
    )?;

    // Upgrade path: deployments initialized before the dedicated
    // infra-rotate credential existed can provision it by running this
    // command with the root token. The provisioning is idempotent, so
    // re-running recovers a partial earlier attempt and reissues the
    // operator credential. AppRole-authenticated runs skip this entirely
    // (single-auth model: the resolved credential is the only one the
    // command ever uses).
    if let Some(binding) = root_provision {
        provision_infra_rotate_role(ctx, state_lock, client, binding, show_secrets, messages)
            .await?;
    }

    let agent_dir = infra_agent_dir(ctx, target);
    let secret_id_path = agent_dir.join(OPENBAO_AGENT_SECRET_ID_NAME);
    let role_id =
        ensure_infra_role_id_file(&ctx.secrets, &agent_dir, role_name, client, messages).await?;

    let secret_id_options = SecretIdOptions {
        ttl: None,
        num_uses: Some(0),
        metadata: None,
        token_bound_cidrs: None,
    };
    let new_secret_id = client
        .create_secret_id(role_name, &secret_id_options)
        .await
        .with_context(|| messages.error_infra_secret_id_mint_failed(role_name))?;
    write_secret_id_atomic(&ctx.secrets, &secret_id_path, &new_secret_id, messages).await?;
    let container = resolve_container_name(
        &ctx.compose_file,
        infra_agent_container_kind(target),
        messages,
    )?;
    restart_container(&container, &ctx.docker, messages)?;
    // The infra roles carry no CIDR binding, so the post-rotation login
    // verification is unconditional (unlike the service flow).
    client
        .login_approle(&role_id, &new_secret_id)
        .await
        .with_context(|| messages.error_openbao_approle_login_failed())?;

    println!("{}", messages.rotate_summary_title());
    // The second argument is the secret_id file path, not the secret value.
    println!(
        "{}",
        messages.rotate_summary_infra_approle_secret_id(
            role_name,
            &secret_id_path.display().to_string()
        )
    );
    println!(
        "{}",
        messages.rotate_summary_infra_agent_restarted(&container)
    );
    println!(
        "{}",
        messages.rotate_summary_infra_approle_login_ok(role_name)
    );
    Ok(())
}

/// Reads the infra agent's on-disk `role_id`, backfilling the file from
/// `OpenBao` when it is missing (mirrors the service flow's
/// `ensure_role_id_file`).
async fn ensure_infra_role_id_file(
    tree: &Arc<SecretsTree>,
    agent_dir: &Path,
    role_name: &str,
    client: &OpenBaoClient,
    messages: &Messages,
) -> Result<String> {
    let role_id_path = agent_dir.join(OPENBAO_AGENT_ROLE_ID_NAME);
    if tree.is_rooted() {
        return ensure_infra_role_id_file_rooted(tree, agent_dir, role_name, client, messages)
            .await;
    }
    if let Ok(existing) = tokio::fs::read_to_string(&role_id_path).await {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let role_id = client
        .read_role_id(role_name)
        .await
        .with_context(|| messages.error_openbao_role_id_failed())?;
    fs_util::ensure_shared_secrets_dir(agent_dir).await?;
    // Published by rename at the policy's `0600`, under the owner of
    // the directory it lands in. The `OpenBao` Agent sidecar re-reads
    // this file on every `AppRole` re-login, so a backfill racing one
    // handed it a truncated `role_id` and a failed login; the rename
    // leaves the previous file or the whole new one. That sidecar runs
    // as the uid owning the secrets tree, and this branch only ever
    // *creates* — a `rotate` run as root would otherwise backfill a
    // `role_id` the agent it is repairing cannot read.
    //
    // It takes the directory flush, like the `secret_id` written beside
    // it. `role_id` is not a secret and is re-readable from `OpenBao` —
    // this function is what re-reads it — but only on the next `rotate`
    // run, and until then a lost directory entry is a sidecar that
    // cannot log in. The early return above means this writes only on a
    // backfill, so the round trip is not on any repeated path.
    fs_util::atomic_write_dir_owner(
        fs_util::Destination::bootroot_owned(&role_id_path),
        role_id.as_bytes(),
        fs_util::StagedMode::Policy(fs_util::KEY_FILE_MODE),
    )
    .await
    .with_context(|| messages.error_write_file_failed(&role_id_path.display().to_string()))?;
    Ok(role_id)
}

/// [`ensure_infra_role_id_file`] through a rooted handle: the existing
/// `role_id` is read without following a link, and a backfill creates
/// the directory under the owner of the nearest existing level and
/// publishes the file under the owner of its directory, as the
/// path-based branch does by name.
async fn ensure_infra_role_id_file_rooted(
    tree: &Arc<SecretsTree>,
    agent_dir: &Path,
    role_name: &str,
    client: &OpenBaoClient,
    messages: &Messages,
) -> Result<String> {
    let role_id_path = agent_dir.join(OPENBAO_AGENT_ROLE_ID_NAME);
    let read_path = role_id_path.clone();
    // Any failure, a refused link included, falls through to the
    // backfill, as the path-based `if let Ok` does: the publish replaces
    // a link at the leaf, and a refused level fails the `ensure_dir`.
    let existing = tree.run(move |tree| Ok(tree.read(&read_path).ok())).await?;
    if let Some(existing) = existing.and_then(|bytes| String::from_utf8(bytes).ok()) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let role_id = client
        .read_role_id(role_name)
        .await
        .with_context(|| messages.error_openbao_role_id_failed())?;
    let dir = agent_dir.to_path_buf();
    let target = role_id_path.clone();
    let payload = role_id.clone().into_bytes();
    let failed = messages.error_write_file_failed(&role_id_path.display().to_string());
    tree.run(move |tree| {
        tree.ensure_dir(&dir)?;
        tree.publish(
            fs_util::Destination::bootroot_owned(&target),
            &payload,
            fs_util::StagedMode::Policy(fs_util::KEY_FILE_MODE),
            RootedOwner::ContainingDir,
            fs_util::StagedDurability::FlushDirectory,
        )
        .context(failed)
    })
    .await?;
    Ok(role_id)
}

/// Ensures the `bootroot-infra-rotate` policy and `AppRole` are present
/// and current, backfills missing `state.json` entries, and prints a
/// freshly minted operator credential (masked unless `--show-secrets`).
///
/// Every step is idempotent (`write_policy` and `create_approle` are
/// create-or-update), so a partial earlier provisioning — role created
/// but policy/state/credential lost before the run completed — is
/// recovered by simply re-running the root-token path. A fresh
/// `secret_id` is minted on every run, which also serves as the recovery
/// path for a lost operator credential.
///
/// [`CidrBindingAction::Set`] replaces the state-recorded CIDR binding
/// for the infra-rotate credential, [`CidrBindingAction::Keep`] keeps
/// the recorded binding (printed, so a recovery run is never surprised
/// by it), and [`CidrBindingAction::Clear`] removes it. The minted
/// operator credential carries the effective binding.
async fn provision_infra_rotate_role(
    ctx: &mut RotateContext,
    _state_lock: &StateLock,
    client: &OpenBaoClient,
    binding: CidrBindingAction<'_>,
    show_secrets: bool,
    messages: &Messages,
) -> Result<()> {
    client
        .write_policy(POLICY_BOOTROOT_INFRA_ROTATE, &infra_rotate_policy())
        .await
        .with_context(|| messages.error_openbao_policy_write_failed())?;
    // Preserve the secret_id TTL chosen at `init --secret-id-ttl`:
    // recreating the role with the default would silently shorten the
    // live credential's lifetime while `bootroot status` keeps deriving
    // its stale threshold from the recorded value.
    let secret_id_ttl = ctx
        .state
        .rotate_secret_id_ttl
        .as_deref()
        .unwrap_or(SECRET_ID_TTL);
    client
        .create_approle(
            APPROLE_BOOTROOT_INFRA_ROTATE,
            &[POLICY_BOOTROOT_INFRA_ROTATE],
            TOKEN_TTL,
            secret_id_ttl,
            true,
        )
        .await
        .with_context(|| messages.error_openbao_approle_create_failed())?;
    let role_id = client
        .read_role_id(APPROLE_BOOTROOT_INFRA_ROTATE)
        .await
        .with_context(|| messages.error_openbao_role_id_failed())?;

    let label = AppRoleLabel::InfraRotate.to_string();
    let effective_cidrs = match binding {
        CidrBindingAction::Set(cidrs) => Some(cidrs.to_vec()),
        CidrBindingAction::Keep => ctx.state.rotate_bound_cidrs.get(&label).cloned(),
        CidrBindingAction::Clear => None,
    };
    let secret_id_options = SecretIdOptions {
        token_bound_cidrs: effective_cidrs.clone(),
        ..SecretIdOptions::default()
    };
    let secret_id = client
        .create_secret_id(APPROLE_BOOTROOT_INFRA_ROTATE, &secret_id_options)
        .await
        .with_context(|| messages.error_openbao_secret_id_failed())?;

    let prev_approle = ctx
        .state
        .approles
        .insert(label.clone(), APPROLE_BOOTROOT_INFRA_ROTATE.to_string());
    let prev_policy = ctx
        .state
        .policies
        .insert(label.clone(), POLICY_BOOTROOT_INFRA_ROTATE.to_string());
    let mut state_changed = prev_approle.as_deref() != Some(APPROLE_BOOTROOT_INFRA_ROTATE)
        || prev_policy.as_deref() != Some(POLICY_BOOTROOT_INFRA_ROTATE);
    match binding {
        CidrBindingAction::Set(cidrs) => {
            let prev_cidrs = ctx.state.rotate_bound_cidrs.insert(label, cidrs.to_vec());
            state_changed |= prev_cidrs.as_deref() != Some(cidrs);
        }
        CidrBindingAction::Clear => {
            state_changed |= ctx.state.rotate_bound_cidrs.remove(&label).is_some();
        }
        CidrBindingAction::Keep => {}
    }
    if state_changed {
        ctx.state
            .save_async(&ctx.state_file)
            .await
            .with_context(|| messages.error_serialize_state_failed())?;
    }

    println!(
        "{}",
        messages.rotate_infra_provisioned_role(
            APPROLE_BOOTROOT_INFRA_ROTATE,
            POLICY_BOOTROOT_INFRA_ROTATE
        )
    );
    print_cidr_binding_decision(binding, effective_cidrs.as_deref(), messages);
    println!(
        "{}",
        messages.rotate_infra_provisioned_role_id(APPROLE_BOOTROOT_INFRA_ROTATE, &role_id)
    );
    println!(
        "{}",
        messages.rotate_infra_provisioned_secret_id(
            APPROLE_BOOTROOT_INFRA_ROTATE,
            &display_secret(&secret_id, show_secrets)
        )
    );
    Ok(())
}

/// Surfaces the provisioning run's CIDR-binding decision so a recovery
/// run without the flag is never surprised by a silently re-applied
/// (or bad) binding.
fn print_cidr_binding_decision(
    binding: CidrBindingAction<'_>,
    effective_cidrs: Option<&[String]>,
    messages: &Messages,
) {
    match binding {
        CidrBindingAction::Keep => {
            if let Some(cidrs) = effective_cidrs {
                println!(
                    "{}",
                    messages.rotate_infra_cidr_binding_kept(
                        APPROLE_BOOTROOT_INFRA_ROTATE,
                        &cidrs.join(", ")
                    )
                );
            }
        }
        CidrBindingAction::Clear => {
            println!(
                "{}",
                messages.rotate_infra_cidr_binding_cleared(APPROLE_BOOTROOT_INFRA_ROTATE)
            );
        }
        CidrBindingAction::Set(_) => {}
    }
}

/// Recreates a service's `role_id` file from `OpenBao` when it is
/// missing (a no-op when it is already present).
///
/// The file location follows the configured `secret_id_path`: for the
/// default secrets-tree layout bootroot owns the directory, so it is
/// created via `ensure_secrets_dir` and the recreated `role_id` is
/// root-owned `0600`, unchanged. For a relocated (`--secret-id-path`
/// override) path the directory is operator-provisioned and agent-owned
/// outside the secrets tree: the recovery must **not** create, chmod, or
/// chown that directory (`ensure_secrets_dir` would re-mode it), so it
/// requires the parent to already exist and writes an agent-owned
/// `0600` file chowned to the parent owner — otherwise a later recovery
/// would re-break the non-root agent with a root-owned `role_id`.
async fn ensure_role_id_file(
    entry: &ServiceEntry,
    secrets_dir: &Path,
    tree: &Arc<SecretsTree>,
    client: &OpenBaoClient,
    messages: &Messages,
) -> Result<()> {
    if tree.is_rooted()
        && fs_util::path_is_within(&entry.approle.secret_id_path, secrets_dir).unwrap_or(true)
    {
        return ensure_role_id_file_rooted(entry, tree, client, messages).await;
    }
    let service_dir = entry
        .approle
        .secret_id_path
        .parent()
        .unwrap_or(Path::new("."));
    let role_id_path = service_dir.join(ROLE_ID_FILENAME);
    if role_id_path.exists() {
        return Ok(());
    }
    let role_id = client
        .read_role_id(&entry.approle.role_name)
        .await
        .with_context(|| messages.error_openbao_role_id_failed())?;
    // Classify by whether the credential path resolves inside the
    // root-owned secrets tree; an override always resolves outside it.
    let is_override =
        !fs_util::path_is_within(&entry.approle.secret_id_path, secrets_dir).unwrap_or(true);
    if is_override {
        fs_util::create_owned_credential_noclobber(&role_id_path, role_id.as_bytes())
            .await
            .with_context(|| {
                messages.error_write_file_failed(&role_id_path.display().to_string())
            })?;
    } else {
        // Inside the secrets tree, published by rename at the policy's
        // `0600` and flushed — the same two decisions, for the same
        // reasons, as `ensure_infra_role_id_file` above, and the same
        // pair the override branch beside it makes. The early return on
        // `role_id_path.exists()` means this only ever creates.
        fs_util::ensure_secrets_dir(service_dir).await?;
        fs_util::atomic_write(
            fs_util::Destination::bootroot_owned(&role_id_path),
            role_id.as_bytes(),
            fs_util::StagedMode::Policy(fs_util::KEY_FILE_MODE),
        )
        .await
        .with_context(|| messages.error_write_file_failed(&role_id_path.display().to_string()))?;
    }
    Ok(())
}

/// [`ensure_role_id_file`] for a `secret_id_path` classified inside the
/// secrets tree, through a rooted handle.
///
/// The recorded path is rebased onto the anchor, and the leaf is read
/// without following it: any existing entry but a symbolic link returns
/// early, as `exists()` does, while an absent leaf or a link is written
/// (the publish replaces a link). Each missing directory level is created
/// under the owner of the level it is created in, and the file is
/// published under the owner of the directory it lands in (or of a
/// regular file at the name, which this writer never replaces).
async fn ensure_role_id_file_rooted(
    entry: &ServiceEntry,
    tree: &Arc<SecretsTree>,
    client: &OpenBaoClient,
    messages: &Messages,
) -> Result<()> {
    let secret_id_path = rebase_onto_anchor(tree, &entry.approle.secret_id_path, messages)?;
    let service_dir = secret_id_path
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let role_id_path = service_dir.join(ROLE_ID_FILENAME);
    let probe = role_id_path.clone();
    let found = tree.run(move |tree| Ok(tree.entry_kind(&probe)?)).await?;
    if !matches!(found, None | Some(EntryKind::Symlink)) {
        return Ok(());
    }
    let role_id = client
        .read_role_id(&entry.approle.role_name)
        .await
        .with_context(|| messages.error_openbao_role_id_failed())?;
    let target = role_id_path.clone();
    let failed = messages.error_write_file_failed(&role_id_path.display().to_string());
    tree.run(move |tree| {
        tree.ensure_dir(&service_dir)?;
        tree.publish(
            fs_util::Destination::bootroot_owned(&target),
            role_id.as_bytes(),
            fs_util::StagedMode::Policy(fs_util::KEY_FILE_MODE),
            RootedOwner::DestinationOrContainingDir,
            fs_util::StagedDurability::FlushDirectory,
        )
        .context(failed)
    })
    .await
}

/// Rewrites a local-file service's `secret_id` in place during rotation.
///
/// For the default secrets-tree location `write_secret_id_atomic`
/// re-asserts the directory via `ensure_secrets_dir` before the atomic
/// write. For a relocated (`--secret-id-path` override) path the
/// directory is operator-provisioned and agent-owned, so it must **not**
/// be re-moded. When the relocated `secret_id` still exists the write
/// goes through `atomic_rewrite_owned_no_symlink`, which preserves the
/// existing (agent) uid/gid and re-applies mode `0600` while refusing to
/// follow a symlink planted at the final path component (so a redirected
/// root write cannot re-own it). When it has been removed,
/// `atomic_write` would create it owned by the rotate process — root for
/// the control CLI — re-breaking the non-root agent, so a missing
/// override `secret_id` is recreated through the parent-owner credential
/// writer instead, mirroring how [`ensure_role_id_file`] recovers a
/// missing `role_id` agent-owned rather than root-owned.
async fn write_service_secret_id_file(
    secret_id_path: &Path,
    secret_id: &str,
    secrets_dir: &Path,
    tree: &Arc<SecretsTree>,
    messages: &Messages,
) -> Result<()> {
    let is_override = !fs_util::path_is_within(secret_id_path, secrets_dir).unwrap_or(true);
    if is_override {
        if secret_id_path.exists() {
            // `atomic_write` reads the destination owner through
            // `metadata`, which follows a final-component symlink: a
            // symlink planted by the lower-privileged agent account and
            // pointing at a root-owned file would make the replacement
            // root-owned `0600` in the agent directory, re-breaking the
            // non-root agent. Rewrite through the symlink-rejecting,
            // owner-preserving writer instead.
            fs_util::atomic_rewrite_owned_no_symlink(
                secret_id_path,
                secret_id.as_bytes(),
                fs_util::KEY_FILE_MODE,
            )
            .await
            .with_context(|| {
                messages.error_write_file_failed(&secret_id_path.display().to_string())
            })?;
        } else {
            fs_util::create_owned_credential_noclobber(secret_id_path, secret_id.as_bytes())
                .await
                .with_context(|| {
                    messages.error_write_file_failed(&secret_id_path.display().to_string())
                })?;
        }
    } else if tree.is_rooted() {
        // `state.json`'s spelling of the path need not be the anchor's,
        // so the handle is given the path rebased onto it.
        let rebased = rebase_onto_anchor(tree, secret_id_path, messages)?;
        write_secret_id_atomic(tree, &rebased, secret_id, messages).await?;
    } else {
        write_secret_id_atomic(tree, secret_id_path, secret_id, messages).await?;
    }
    Ok(())
}

/// The KV path, under the mount, a pushed service `secret_id` lives at.
fn remote_service_secret_id_kv_path(registration_id: &str) -> String {
    format!("{SERVICE_KV_BASE}/{registration_id}/secret_id")
}

async fn write_remote_service_secret_id(
    client: &OpenBaoClient,
    kv_mount: &str,
    registration_id: &str,
    secret_id: &str,
    messages: &Messages,
) -> Result<()> {
    client
        .write_kv(
            kv_mount,
            &remote_service_secret_id_kv_path(registration_id),
            serde_json::json!({ SERVICE_SECRET_ID_KEY: secret_id }),
        )
        .await
        .with_context(|| messages.error_openbao_kv_write_failed())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use tempfile::tempdir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::test_support::{
        decode_fake_docker_log, path_tree, test_messages, write_self_contained_fake_docker,
    };
    use super::*;
    use crate::commands::compose_project::DOCKER_BIN;
    use crate::state::{
        AppRoleRotationEntry, AppRoleRotationRecord, AppRoleRotationTarget, ServiceRoleEntry,
        StateFile,
    };

    const RUNTIME_ROTATE_ROLE: &str = "bootroot-runtime-rotate-role";
    /// The start instant every run below is handed, and its record form.
    const STARTED_AT_TEXT: &str = "2026-10-10T00:00:02Z";

    /// A record in which every target has counted logins standing, as
    /// failed `--if-due` runs leave it.
    fn counted_record() -> AppRoleRotationRecord {
        let mut record = AppRoleRotationRecord::default();
        for target in [
            AppRoleRotationTarget::AllServices,
            AppRoleRotationTarget::InfraStepca,
            AppRoleRotationTarget::InfraResponder,
        ] {
            *record.entry_mut(target) = counted_entry();
        }
        record
    }

    fn counted_entry() -> AppRoleRotationEntry {
        AppRoleRotationEntry {
            last_success: Some("2026-10-09T00:00:00Z".to_string()),
            logins_since_renewal: 2,
            last_login: Some("2026-10-09T12:00:00Z".to_string()),
        }
    }

    /// [`counted_entry`] after its credential was renewed.
    fn renewed_entry(last_success: &str) -> AppRoleRotationEntry {
        AppRoleRotationEntry {
            last_success: Some(last_success.to_string()),
            logins_since_renewal: 0,
            last_login: None,
        }
    }

    fn started_at() -> time::OffsetDateTime {
        time::OffsetDateTime::parse(
            STARTED_AT_TEXT,
            &time::format_description::well_known::Rfc3339,
        )
        .expect("STARTED_AT_TEXT is RFC 3339")
    }

    /// Builds a rotate context whose compose directory records a
    /// non-default identity, so every by-name docker call these tests
    /// observe has to be `insight-*` rather than `bootroot-*`.
    ///
    /// `docker` is the executable every spawn in the rotation runs, so a
    /// test that wants the argv — or wants the real `docker` kept out of
    /// the run — points this at a fake instead of touching `PATH`.
    fn make_ctx(dir: &std::path::Path, docker: &Path) -> RotateContext {
        fs::write(dir.join(".env"), "BOOTROOT_INSTANCE=insight\n").expect("write .env");
        RotateContext {
            openbao_allow_classical_key_exchange: false,
            openbao_url: String::new(),
            kv_mount: "secret".to_string(),
            compose_file: dir.join("docker-compose.yml"),
            state: StateFile {
                openbao_url: String::new(),
                kv_mount: "secret".to_string(),
                secrets_dir: None,
                policies: BTreeMap::new(),
                approles: BTreeMap::new(),
                services: BTreeMap::new(),
                openbao_bind_addr: None,
                openbao_advertise_addr: None,
                http01_admin_bind_addr: None,
                http01_admin_advertise_addr: None,
                stepca_bind_addr: None,
                stepca_advertise_addr: None,
                infra_certs: BTreeMap::new(),
                ..Default::default()
            },
            paths: super::super::StatePaths::new(dir.join("secrets")),
            state_dir: dir.to_path_buf(),
            state_file: dir.join("state.json"),
            docker: docker.to_path_buf(),
            secrets: path_tree(&dir.join("secrets")),
        }
    }

    fn service_role_name(name: &str) -> String {
        format!("bootroot-service-{name}-role")
    }

    fn make_service_entry(
        base: &std::path::Path,
        name: &str,
        delivery_mode: DeliveryMode,
    ) -> ServiceEntry {
        ServiceEntry {
            registration_id: name.to_string(),
            service_name: name.to_string(),
            delivery_mode,
            hostname: "h".to_string(),
            domain: "d.com".to_string(),
            agent_config_path: base.join(name).join("agent.hcl"),
            cert_path: base.join(name).join("cert.pem"),
            key_path: base.join(name).join("key.pem"),
            instance_id: None,
            notes: None,
            post_renew_hooks: vec![],
            approle: ServiceRoleEntry {
                role_name: service_role_name(name),
                role_id: format!("{name}-role-id"),
                secret_id_path: base.join(name).join("secret_id"),
                policy_name: "p".to_string(),
                secret_id_ttl: None,
                // Disable response wrapping so the plain secret-id
                // endpoint mocks match.
                secret_id_wrap_ttl: Some("0".to_string()),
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

    /// Registers a local-file service in the context, pre-creating the
    /// service dir and `role_id` file so rotation skips the `OpenBao`
    /// role-id backfill.
    fn insert_local_service(ctx: &mut RotateContext, base: &std::path::Path, name: &str) {
        let entry = make_service_entry(base, name, DeliveryMode::LocalFile);
        let service_dir = entry
            .approle
            .secret_id_path
            .parent()
            .expect("service secret_id path has a parent")
            .to_path_buf();
        fs::create_dir_all(&service_dir).expect("create service dir");
        fs::write(
            service_dir.join(ROLE_ID_FILENAME),
            format!("{name}-role-id"),
        )
        .expect("write role_id");
        ctx.state.services.insert(name.to_string(), entry);
    }

    fn mount_secret_id_mock(role: &str) -> Mock {
        Mock::given(method("POST"))
            .and(path(format!("/v1/auth/approle/role/{role}/secret-id")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "secret_id": "fresh-secret-id" }
            })))
    }

    fn mount_login_mock() -> Mock {
        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "auth": { "client_token": "verified-token" }
            })))
    }

    #[tokio::test]
    async fn rotate_infra_writes_secret_id_restarts_agent_and_verifies_login() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(APPROLE_BOOTROOT_STEPCA)
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock().expect(1).mount(&server).await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        let stepca_dir = ctx
            .paths
            .secrets_dir()
            .join(OPENBAO_AGENT_DIR)
            .join(OPENBAO_AGENT_STEPCA_DIR);
        fs::create_dir_all(&stepca_dir).expect("create agent dir");
        fs::write(
            stepca_dir.join(OPENBAO_AGENT_ROLE_ID_NAME),
            "stepca-role-id\n",
        )
        .expect("write role_id");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_infra_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            InfraRoleTarget::Stepca,
            true,
            None,
            false,
            &messages,
        )
        .await
        .expect("infra rotation should succeed");

        let secret_id_path = stepca_dir.join(OPENBAO_AGENT_SECRET_ID_NAME);
        let contents = fs::read_to_string(&secret_id_path).expect("read secret_id");
        assert_eq!(contents, "fresh-secret-id");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&secret_id_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(
            decode_fake_docker_log(&args_log),
            [["restart", "insight-openbao-agent-stepca"]]
        );
    }

    #[tokio::test]
    async fn rotate_infra_backfills_missing_role_id_file() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_RESPONDER}/role-id"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "role_id": "responder-role-id" }
            })))
            .expect(1)
            .mount(&server)
            .await;
        mount_secret_id_mock(APPROLE_BOOTROOT_RESPONDER)
            .mount(&server)
            .await;
        mount_login_mock().mount(&server).await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_infra_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            InfraRoleTarget::Responder,
            true,
            None,
            false,
            &messages,
        )
        .await
        .expect("infra rotation should succeed");

        let responder_dir = ctx
            .paths
            .secrets_dir()
            .join(OPENBAO_AGENT_DIR)
            .join(OPENBAO_AGENT_RESPONDER_DIR);
        let role_id = fs::read_to_string(responder_dir.join(OPENBAO_AGENT_ROLE_ID_NAME))
            .expect("role_id backfilled");
        assert_eq!(role_id, "responder-role-id");
        assert_eq!(
            decode_fake_docker_log(&args_log),
            [["restart", "insight-openbao-agent-responder"]]
        );
    }

    #[tokio::test]
    async fn rotate_infra_permission_denied_hints_at_infra_credential() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_STEPCA}/secret-id"
            )))
            .respond_with(
                ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#),
            )
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        let stepca_dir = ctx
            .paths
            .secrets_dir()
            .join(OPENBAO_AGENT_DIR)
            .join(OPENBAO_AGENT_STEPCA_DIR);
        fs::create_dir_all(&stepca_dir).expect("create agent dir");
        fs::write(
            stepca_dir.join(OPENBAO_AGENT_ROLE_ID_NAME),
            "stepca-role-id",
        )
        .expect("write role_id");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("runtime-rotate-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        let err = rotate_infra_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            InfraRoleTarget::Stepca,
            true,
            None,
            false,
            &messages,
        )
        .await
        .expect_err("permission denied must fail the rotation");

        let msg = format!("{err:#}");
        assert!(
            msg.contains(APPROLE_BOOTROOT_INFRA_ROTATE),
            "error must name the expected credential, got: {msg}"
        );
        assert!(
            !stepca_dir.join(OPENBAO_AGENT_SECRET_ID_NAME).exists(),
            "secret_id file must not be touched on mint failure"
        );
        assert!(
            !args_log.exists(),
            "the infra OpenBao Agent must not be restarted on mint failure"
        );
    }

    // Because every provisioning step is an unconditional
    // create-or-update (no exists gate), this same path also recovers a
    // partial earlier attempt: role created in OpenBao but state entries
    // or the operator credential lost before the run completed.
    #[tokio::test]
    async fn provision_infra_rotate_role_creates_policy_role_and_saves_state() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        mount_provisioning_mocks(&server).await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        provision_infra_rotate_role(
            &mut ctx,
            &state_lock,
            &client,
            CidrBindingAction::Keep,
            false,
            &messages,
        )
        .await
        .expect("provisioning should succeed");

        assert_eq!(
            ctx.state.approles.get("infra_rotate").map(String::as_str),
            Some(APPROLE_BOOTROOT_INFRA_ROTATE)
        );
        assert_eq!(
            ctx.state.policies.get("infra_rotate").map(String::as_str),
            Some(POLICY_BOOTROOT_INFRA_ROTATE)
        );
        let saved = fs::read_to_string(&ctx.state_file).expect("state.json saved");
        assert!(saved.contains(APPROLE_BOOTROOT_INFRA_ROTATE));
    }

    /// Mounts the full set of provisioning mocks: policy write, role
    /// create-or-update, `role_id` read, and `secret_id` mint — each
    /// expected exactly once.
    async fn mount_provisioning_mocks(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/sys/policies/acl/{POLICY_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/role-id"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "role_id": "infra-rotate-role-id" }
            })))
            .expect(1)
            .mount(server)
            .await;
        mount_secret_id_mock(APPROLE_BOOTROOT_INFRA_ROTATE)
            .expect(1)
            .mount(server)
            .await;
    }

    // A fully provisioned deployment still gets the policy/role
    // refreshed and a fresh operator credential, but state.json is not
    // rewritten when its entries are already current.
    #[tokio::test]
    async fn provision_infra_rotate_role_skips_state_save_when_entries_current() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        mount_provisioning_mocks(&server).await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        let label = AppRoleLabel::InfraRotate.to_string();
        ctx.state
            .approles
            .insert(label.clone(), APPROLE_BOOTROOT_INFRA_ROTATE.to_string());
        ctx.state
            .policies
            .insert(label, POLICY_BOOTROOT_INFRA_ROTATE.to_string());
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        provision_infra_rotate_role(
            &mut ctx,
            &state_lock,
            &client,
            CidrBindingAction::Keep,
            false,
            &messages,
        )
        .await
        .expect("re-provisioning must succeed on a current deployment");

        assert!(
            !ctx.state_file.exists(),
            "state.json must not be rewritten when its entries are already current"
        );
    }

    /// Mounts a role-id read for the given role name.
    fn mount_role_id_mock(role: &str, role_id: &str) -> Mock {
        Mock::given(method("GET"))
            .and(path(format!("/v1/auth/approle/role/{role}/role-id")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "role_id": role_id }
            })))
    }

    /// A relocated (`--secret-id-path` override) service that is missing
    /// its `role_id` must have it recreated **agent-owned** in the
    /// operator-provisioned directory, without re-moding that directory
    /// (no `ensure_secrets_dir`), or a later recovery re-breaks the agent.
    #[tokio::test]
    async fn ensure_role_id_file_override_recreates_without_remoding_parent() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("tempdir");
        let secrets_dir = dir.path().join("secrets");
        let agent_dir = dir.path().join("agent").join("svc");
        fs::create_dir_all(&agent_dir).expect("create agent dir");
        // Operator-provisioned dir mode; the override recovery must not
        // touch it (ensure_secrets_dir would force it to 0700).
        fs::set_permissions(&agent_dir, std::fs::Permissions::from_mode(0o755))
            .expect("set agent dir mode");

        let server = MockServer::start().await;
        mount_role_id_mock(&service_role_name("svc"), "svc-role-id")
            .expect(1)
            .mount(&server)
            .await;

        let mut entry = make_service_entry(dir.path(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = agent_dir.join("secret_id");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        ensure_role_id_file(
            &entry,
            &secrets_dir,
            &path_tree(&secrets_dir),
            &client,
            &messages,
        )
        .await
        .expect("override role_id recovery should succeed");

        let role_id_path = agent_dir.join(ROLE_ID_FILENAME);
        assert_eq!(
            fs::read_to_string(&role_id_path).expect("role_id written"),
            "svc-role-id"
        );
        assert_eq!(
            fs::metadata(&role_id_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "recreated role_id must be 0600"
        );
        assert_eq!(
            fs::metadata(&agent_dir).unwrap().permissions().mode() & 0o777,
            0o755,
            "override recovery must not re-mode the operator directory"
        );
    }

    /// The default (secrets-tree) recovery keeps creating the directory
    /// via `ensure_secrets_dir` and writing a root-owned `0600` file.
    #[tokio::test]
    async fn ensure_role_id_file_default_creates_secrets_tree() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("tempdir");
        let secrets_dir = dir.path().join("secrets");
        let service_dir = secrets_dir.join("services").join("svc");

        let server = MockServer::start().await;
        mount_role_id_mock(&service_role_name("svc"), "svc-role-id")
            .expect(1)
            .mount(&server)
            .await;

        let mut entry = make_service_entry(dir.path(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = service_dir.join("secret_id");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        ensure_role_id_file(
            &entry,
            &secrets_dir,
            &path_tree(&secrets_dir),
            &client,
            &messages,
        )
        .await
        .expect("default role_id recovery should succeed");

        let role_id_path = service_dir.join(ROLE_ID_FILENAME);
        assert_eq!(
            fs::read_to_string(&role_id_path).expect("role_id written"),
            "svc-role-id"
        );
        assert_eq!(
            fs::metadata(&service_dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "default recovery creates the secrets tree 0700"
        );
    }

    /// Rotating a relocated `secret_id` writes it to the configured
    /// location, preserves the existing (agent) uid/gid at `0600`, and
    /// must not re-mode the operator-owned directory. Gated on a
    /// supplementary gid, like the other ownership tests.
    #[tokio::test]
    async fn write_service_secret_id_file_override_preserves_owner_and_parent_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let Some(gid) = bootroot::cert_group::one_supplementary_test_gid() else {
            return;
        };
        let dir = tempdir().expect("tempdir");
        let secrets_dir = dir.path().join("secrets");
        let agent_dir = dir.path().join("agent").join("svc");
        fs::create_dir_all(&agent_dir).expect("create agent dir");
        fs::set_permissions(&agent_dir, std::fs::Permissions::from_mode(0o750))
            .expect("set agent dir mode");
        let secret_id_path = agent_dir.join("secret_id");
        fs::write(&secret_id_path, "old").expect("seed secret_id");
        std::os::unix::fs::chown(&secret_id_path, None, Some(gid))
            .expect("test process must be able to chgrp the seeded secret_id");
        let messages = test_messages();

        write_service_secret_id_file(
            &secret_id_path,
            "new",
            &secrets_dir,
            &path_tree(&secrets_dir),
            &messages,
        )
        .await
        .expect("override secret_id rotation should succeed");

        assert_eq!(fs::read_to_string(&secret_id_path).unwrap(), "new");
        let meta = fs::metadata(&secret_id_path).unwrap();
        assert_eq!(meta.gid(), gid, "rotation must preserve the agent gid");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(&agent_dir).unwrap().permissions().mode() & 0o777,
            0o750,
            "rotation must not re-mode the operator directory"
        );
    }

    /// A relocated `secret_id` that has been removed must be recreated
    /// through the parent-owner credential writer, not `atomic_write`:
    /// the fresh file must be chowned to the agent-owning parent, not
    /// left owned by the (root) rotate process, or a later recovery
    /// re-breaks the non-root agent. Gated on a supplementary gid.
    #[tokio::test]
    async fn write_service_secret_id_file_override_missing_recreates_agent_owned() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let Some(gid) = bootroot::cert_group::one_supplementary_test_gid() else {
            return;
        };
        let dir = tempdir().expect("tempdir");
        let secrets_dir = dir.path().join("secrets");
        let agent_dir = dir.path().join("agent").join("svc");
        fs::create_dir_all(&agent_dir).expect("create agent dir");
        std::os::unix::fs::chown(&agent_dir, None, Some(gid))
            .expect("test process must be able to chgrp the agent dir");
        // The relocated secret_id does not exist (it was removed).
        let secret_id_path = agent_dir.join("secret_id");
        let messages = test_messages();

        write_service_secret_id_file(
            &secret_id_path,
            "fresh",
            &secrets_dir,
            &path_tree(&secrets_dir),
            &messages,
        )
        .await
        .expect("missing override secret_id must be recreated");

        assert_eq!(fs::read_to_string(&secret_id_path).unwrap(), "fresh");
        let meta = fs::metadata(&secret_id_path).unwrap();
        assert_eq!(
            meta.gid(),
            gid,
            "a recreated override secret_id must be chowned to the agent-owning parent, not root"
        );
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    /// A relocated `secret_id` that is a symlink (planted by the
    /// lower-privileged agent account, e.g. pointing at a root-owned
    /// file) must be rejected on rotation rather than followed — a
    /// followed rewrite would re-own the replacement to the symlink
    /// target's owner and re-break the non-root agent.
    #[tokio::test]
    async fn write_service_secret_id_file_override_rejects_symlink() {
        let dir = tempdir().expect("tempdir");
        let secrets_dir = dir.path().join("secrets");
        let agent_dir = dir.path().join("agent").join("svc");
        fs::create_dir_all(&agent_dir).expect("create agent dir");
        let victim = dir.path().join("victim");
        fs::write(&victim, "victim").expect("seed victim");
        let secret_id_path = agent_dir.join("secret_id");
        std::os::unix::fs::symlink(&victim, &secret_id_path).expect("plant symlink");
        let messages = test_messages();

        let err = write_service_secret_id_file(
            &secret_id_path,
            "new",
            &secrets_dir,
            &path_tree(&secrets_dir),
            &messages,
        )
        .await
        .expect_err("a symlinked relocated secret_id must be rejected");
        assert!(
            format!("{err:#}").contains("Refusing to rewrite a symlink"),
            "expected a symlink rejection, got: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "victim",
            "the symlink target must be untouched"
        );
    }

    /// The default (secrets-tree) rotation still (re)creates the service
    /// directory `0700` via `ensure_secrets_dir`.
    #[tokio::test]
    async fn write_service_secret_id_file_default_creates_secrets_tree() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("tempdir");
        let secrets_dir = dir.path().join("secrets");
        let service_dir = secrets_dir.join("services").join("svc");
        let secret_id_path = service_dir.join("secret_id");
        let messages = test_messages();

        write_service_secret_id_file(
            &secret_id_path,
            "sid",
            &secrets_dir,
            &path_tree(&secrets_dir),
            &messages,
        )
        .await
        .expect("default secret_id rotation should succeed");

        assert_eq!(fs::read_to_string(&secret_id_path).unwrap(), "sid");
        assert_eq!(
            fs::metadata(&service_dir).unwrap().permissions().mode() & 0o777,
            0o700,
        );
    }

    #[tokio::test]
    async fn rotate_all_services_empty_registry_is_noop_success() {
        let dir = tempdir().expect("tempdir");
        let ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        // No OpenBao requests may happen; an unroutable URL makes any
        // accidental call fail loudly.
        let mut client = OpenBaoClient::new("http://127.0.0.1:1").expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        rotate_all_service_approle_secret_ids(&ctx, &client, None, true, &messages)
            .await
            .expect("an empty service registry must be a no-op success");
    }

    /// A pending `service add` record is not a registration: with no
    /// committed entry, `--all` mints and writes nothing for its id.
    #[tokio::test]
    async fn rotate_all_services_ignores_a_pending_service_add() {
        let dir = tempdir().expect("tempdir");
        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        let pending_secret_id = dir.path().join("agent").join("secret_id");
        ctx.state.pending_service_adds.insert(
            "pending-proxy".to_string(),
            crate::state::PendingServiceAdd {
                secret_id_path_override: Some(pending_secret_id.clone()),
            },
        );
        // An unroutable URL makes any accidental mint fail loudly.
        let mut client = OpenBaoClient::new("http://127.0.0.1:1").expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        rotate_all_service_approle_secret_ids(&ctx, &client, None, true, &messages)
            .await
            .expect("a pending-only id must leave --all a no-op success");
        assert!(!pending_secret_id.exists());
        assert!(!dir.path().join("secrets").join("services").exists());
    }

    #[tokio::test]
    async fn rotate_all_services_rotates_local_and_remote_targets() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(&service_role_name("alpha"))
            .expect(1)
            .mount(&server)
            .await;
        mount_secret_id_mock(&service_role_name("beta"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock().expect(2).mount(&server).await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/secret/data/{SERVICE_KV_BASE}/beta/secret_id"
            )))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        insert_local_service(&mut ctx, dir.path(), "alpha");
        ctx.state.services.insert(
            "beta".to_string(),
            make_service_entry(dir.path(), "beta", DeliveryMode::RemoteBootstrap),
        );

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        rotate_all_service_approle_secret_ids(&ctx, &client, None, true, &messages)
            .await
            .expect("batch rotation should succeed");

        let local_secret = fs::read_to_string(dir.path().join("alpha").join("secret_id"))
            .expect("local secret_id written");
        assert_eq!(local_secret, "fresh-secret-id");
        assert!(
            !dir.path().join("beta").join("secret_id").exists(),
            "remote-bootstrap targets must not get a local secret_id file"
        );
        assert!(
            !args_log.exists(),
            "service secret_id rotation must not invoke docker: the local \
             agent's fast-poll loop re-reads the secret_id file on re-login"
        );
    }

    #[tokio::test]
    async fn all_services_stops_on_an_external_handshake_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::AsyncReadExt as _;

        const CHILD: &str = "BOOTROOT_TEST_BATCH_HANDSHAKE_REPORT";
        const TEST_NAME: &str =
            "commands::rotate::approle::tests::all_services_stops_on_an_external_handshake_failure";
        if std::env::var_os(CHILD).is_none() {
            let transcript = tempfile::NamedTempFile::new().unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(CHILD, "1")
                .env("NO_PROXY", "*")
                .stdout(transcript.as_file().try_clone().unwrap())
                .stderr(transcript.as_file().try_clone().unwrap());
            let output = tokio::task::spawn_blocking(move || command.output().unwrap())
                .await
                .unwrap();
            let text = fs::read_to_string(transcript.path()).unwrap();
            assert!(
                output.status.success() && text.contains("1 passed"),
                "{text}"
            );
            assert_eq!(text.matches("bootroot rotate: 요약").count(), 2, "{text}");
            let mut remaining = text.as_str();
            for _ in 0..2 {
                let summary = remaining.find("bootroot rotate: 요약").unwrap();
                let failure = remaining.find("stopped batch:").unwrap();
                assert!(summary < failure, "{remaining}");
                remaining = &remaining[failure + "stopped batch:".len()..];
            }
            return;
        }
        for registrar in [false, true] {
            let dir = tempdir().unwrap();
            let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
            insert_local_service(&mut ctx, dir.path(), "alpha");
            insert_local_service(&mut ctx, dir.path(), "beta");
            ctx.state.registrar_endpoint =
                registrar.then(|| crate::state::RegistrarEndpointState {
                    enabled: true,
                    domain: "example.test".to_owned(),
                    host: "fixture".to_owned(),
                });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("https://{}", listener.local_addr().unwrap());
            let connections = Arc::new(AtomicUsize::new(0));
            let count = connections.clone();
            let task = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    assert!(stream.read(&mut [0; 8192]).await.unwrap() > 0);
                    count.fetch_add(1, Ordering::SeqCst);
                }
            });
            let mut client = OpenBaoClient::new(&url).unwrap();
            client.set_token("fixture-token");
            let error = rotate_all_service_approle_secret_ids(
                &ctx,
                &client,
                None,
                true,
                &Messages::new("ko").unwrap(),
            )
            .await
            .unwrap_err();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(
                connections.load(Ordering::SeqCst),
                1,
                "registrar={registrar}"
            );
            assert!(
                bootroot::tls::external::is_identified_handshake_failure(&error),
                "{error:?}"
            );
            assert!(!dir.path().join("alpha/secret_id").exists());
            assert!(!dir.path().join("beta/secret_id").exists());
            eprintln!(
                "stopped batch: {}",
                external_tls_failure(&error)
                    .unwrap()
                    .render(bootroot::locale::Locale::Ko)
            );
        }
    }

    #[tokio::test]
    async fn batch_report_prints_completed_targets_before_the_classified_error() {
        const CHILD_LOCALE: &str = "BOOTROOT_TEST_ROTATION_REPORT_LOCALE";
        const TEST_NAME: &str = "commands::rotate::approle::tests::batch_report_prints_completed_targets_before_the_classified_error";
        if let Ok(locale) = std::env::var(CHILD_LOCALE) {
            use tokio::io::AsyncReadExt as _;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client =
                OpenBaoClient::new(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
            let task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert!(stream.read(&mut [0; 8192]).await.unwrap() > 0);
            });
            let failure = client.health_check().await.unwrap_err();
            task.await.unwrap();
            let outcome = TargetOutcome::from_result(Err(failure));
            assert!(outcome.stops_batch());
            let messages = Messages::new(&locale).unwrap();
            let error = report_service_rotation_outcomes(
                vec![
                    (
                        "alpha".to_owned(),
                        TargetOutcome::Rotated(ServiceRotationReport {
                            secret_id_path: "alpha-secret-id-path".to_owned(),
                            login_verified: true,
                        }),
                    ),
                    ("beta".to_owned(), outcome),
                ],
                &messages,
            )
            .unwrap_err();
            assert!(is_identified_handshake_failure(&error));
            // The same cause rendering main uses, after the collected summary.
            for cause in error.chain() {
                eprintln!("CLI error: {}", crate::render_cause(cause, &messages));
            }
            return;
        }
        for locale in ["en", "ko"] {
            let transcript = tempfile::NamedTempFile::new().unwrap();
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", TEST_NAME, "--nocapture"])
                .env(CHILD_LOCALE, locale)
                .env("NO_PROXY", "*")
                .stdout(transcript.as_file().try_clone().unwrap())
                .stderr(transcript.as_file().try_clone().unwrap());
            let output = tokio::task::spawn_blocking(move || command.output().unwrap())
                .await
                .unwrap();
            let text = fs::read_to_string(transcript.path()).unwrap();
            assert!(output.status.success(), "{text}");
            assert!(text.contains("1 passed"), "{text}");
            let summary = text.find("bootroot rotate:").unwrap();
            let completed = text.find("alpha-secret-id-path").unwrap();
            let failed = text.find("beta").unwrap();
            let error = text.find("CLI error:").unwrap();
            assert!(
                summary < completed && completed < failed && failed < error,
                "{text}"
            );
            assert!(
                text.contains(if locale == "en" {
                    "TLS handshake with 127.0.0.1 failed"
                } else {
                    "127.0.0.1와(과)의 TLS 핸드셰이크 실패"
                }),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn all_services_preserves_external_connect_failures_in_the_summary_chain() {
        let dir = tempdir().unwrap();
        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        insert_local_service(&mut ctx, dir.path(), "alpha");
        insert_local_service(&mut ctx, dir.path(), "beta");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        drop(listener);
        let mut client = OpenBaoClient::new(&url).unwrap();
        client.set_token("fixture-token");
        let error =
            rotate_all_service_approle_secret_ids(&ctx, &client, None, true, &test_messages())
                .await
                .unwrap_err();
        assert!(error.to_string().contains("alpha, beta"), "{error:?}");
        let failure = bootroot::tls::external::external_tls_failure(&error)
            .expect("the summary retains the external failure for localized CLI rendering");
        assert_eq!(
            failure.cause(),
            bootroot::tls::external::ExternalTlsCause::Connect
        );
    }

    #[tokio::test]
    async fn rotate_all_services_continues_after_per_target_failure() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{}/secret-id",
                service_role_name("alpha")
            )))
            .respond_with(
                ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#),
            )
            .expect(1)
            .mount(&server)
            .await;
        mount_secret_id_mock(&service_role_name("beta"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock().expect(1).mount(&server).await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        insert_local_service(&mut ctx, dir.path(), "alpha");
        insert_local_service(&mut ctx, dir.path(), "beta");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("scoped-token".to_string());
        let messages = test_messages();
        let err = rotate_all_service_approle_secret_ids(&ctx, &client, None, true, &messages)
            .await
            .expect_err("a partial failure must produce a non-zero exit");

        let msg = format!("{err:#}");
        assert!(
            msg.contains("alpha"),
            "the error must name the failed service, got: {msg}"
        );
        assert!(
            !msg.contains("beta"),
            "the error must not list services that rotated successfully, got: {msg}"
        );
        assert!(
            !dir.path().join("alpha").join("secret_id").exists(),
            "the failed target's secret_id file must not be touched"
        );
        let beta_secret = fs::read_to_string(dir.path().join("beta").join("secret_id"))
            .expect("the remaining target must still be rotated");
        assert_eq!(beta_secret, "fresh-secret-id");
        assert!(
            !args_log.exists(),
            "service secret_id rotation must not invoke docker: the local \
             agent's fast-poll loop re-reads the secret_id file on re-login"
        );
    }

    fn approle_args(
        registration_id: Option<&str>,
        all_services: bool,
        infra: Option<InfraRoleTarget>,
    ) -> RotateAppRoleSecretIdArgs {
        RotateAppRoleSecretIdArgs {
            registration_id: registration_id.map(str::to_string),
            all_services,
            infra,
            rotate_bound_cidrs: Vec::new(),
            clear_rotate_bound_cidrs: false,
            agent_config: None,
            if_due: None,
        }
    }

    fn approle_auth<'a>(
        role_id: &str,
        secret_id: &str,
        secret_id_file: Option<&'a Path>,
    ) -> (RuntimeAuthResolved, Option<&'a Path>) {
        (
            RuntimeAuthResolved::AppRole {
                role_id: role_id.to_string(),
                secret_id: secret_id.to_string(),
            },
            secret_id_file,
        )
    }

    /// Mounts a self-mint mock for the given rotate role that requires
    /// the `num_uses` cap in the request body — the sizing-rule
    /// assertion lives in the request matcher itself.
    fn mount_self_mint_mock(role: &str, secret_id: &str) -> Mock {
        Mock::given(method("POST"))
            .and(path(format!("/v1/auth/approle/role/{role}/secret-id")))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "num_uses": ROTATE_SELF_MINT_NUM_USES,
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "secret_id": secret_id }
            })))
    }

    fn mount_login_mock_for(role_id: &str, secret_id: &str, status: u16) -> Mock {
        let response = if status == 200 {
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "auth": { "client_token": "verified-token" }
            }))
        } else {
            ResponseTemplate::new(status).set_body_string(r#"{"errors":["permission denied"]}"#)
        };
        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/login"))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "role_id": role_id,
                "secret_id": secret_id,
            })))
            .respond_with(response)
    }

    #[tokio::test]
    async fn self_mint_replaces_credential_file_after_successful_run() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(&service_role_name("alpha"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("alpha-role-id", "fresh-secret-id", 200)
            .expect(1)
            .mount(&server)
            .await;
        mount_self_mint_mock(RUNTIME_ROTATE_ROLE, "self-minted-secret")
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("rr-role-id", "self-minted-secret", 200)
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        insert_local_service(&mut ctx, dir.path(), "alpha");
        ctx.state.approle_rotation = counted_record();
        let credential_path = dir.path().join("rotate-cred").join("secret_id");
        fs::create_dir_all(credential_path.parent().expect("parent")).expect("create cred dir");
        fs::write(&credential_path, "old-rotate-secret").expect("seed credential file");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("runtime-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) =
            approle_auth("rr-role-id", "old-rotate-secret", Some(&credential_path));
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(Some("alpha"), false, None),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect("rotation with self-mint should succeed");

        // The runtime credential was renewed, so the batch's count is
        // gone; a single-service run is no scheduled target, so the
        // batch's last success stays where it was.
        let record = &ctx.state.approle_rotation;
        assert_eq!(
            record.entry(AppRoleRotationTarget::AllServices),
            &renewed_entry("2026-10-09T00:00:00Z")
        );
        for target in AppRoleRotationTarget::INFRA {
            assert_eq!(record.entry(target), &counted_entry(), "{target}");
        }

        let replaced = fs::read_to_string(&credential_path).expect("read credential file");
        assert_eq!(
            replaced, "self-minted-secret",
            "the scheduler's credential file must hold the fresh self-minted secret_id"
        );
        assert_eq!(
            ctx.state
                .last_secret_id_rotation
                .as_deref()
                .map(str::is_empty),
            Some(false),
            "the dead-man timestamp must be recorded on success"
        );
        let saved = fs::read_to_string(&ctx.state_file).expect("state.json saved");
        assert!(
            saved.contains("last_secret_id_rotation"),
            "state.json must persist the dead-man timestamp"
        );
    }

    #[tokio::test]
    async fn all_services_self_mint_records_the_batch_success() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        mount_secret_id_mock(&service_role_name("alpha"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("alpha-role-id", "fresh-secret-id", 200)
            .expect(1)
            .mount(&server)
            .await;
        mount_self_mint_mock(RUNTIME_ROTATE_ROLE, "self-minted-secret")
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("rr-role-id", "self-minted-secret", 200)
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        insert_local_service(&mut ctx, dir.path(), "alpha");
        ctx.state.approle_rotation = counted_record();
        let credential_path = dir.path().join("rotate-cred").join("secret_id");
        fs::create_dir_all(credential_path.parent().expect("parent")).expect("create cred dir");
        fs::write(&credential_path, "old-rotate-secret").expect("seed credential file");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("runtime-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) =
            approle_auth("rr-role-id", "old-rotate-secret", Some(&credential_path));
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(None, true, None),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect("the batch with self-mint should succeed");

        let record = &ctx.state.approle_rotation;
        assert_eq!(
            record.entry(AppRoleRotationTarget::AllServices),
            &renewed_entry(STARTED_AT_TEXT)
        );
        for target in AppRoleRotationTarget::INFRA {
            assert_eq!(record.entry(target), &counted_entry(), "{target}");
        }
        let saved = StateFile::load(&ctx.state_file).expect("state.json saved");
        assert_eq!(&saved.approle_rotation, record);
    }

    #[tokio::test]
    async fn self_mint_skipped_with_warning_when_auth_not_file_based() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(&service_role_name("alpha"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock().expect(1).mount(&server).await;
        // The self-mint endpoint must never be hit without a file to
        // replace (defined non-file-auth behavior: warn and skip).
        mount_self_mint_mock(RUNTIME_ROTATE_ROLE, "self-minted-secret")
            .expect(0)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        insert_local_service(&mut ctx, dir.path(), "alpha");
        ctx.state.approle_rotation = counted_record();
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("runtime-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) = approle_auth("rr-role-id", "inline-secret", None);
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(Some("alpha"), false, None),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect("non-file auth must warn and skip the self-mint, not fail");
        assert!(
            ctx.state.last_secret_id_rotation.is_some(),
            "the dead-man timestamp is still recorded"
        );
        assert_eq!(
            ctx.state.approle_rotation,
            counted_record(),
            "no credential file was renewed, so the --if-due record stands"
        );
    }

    #[tokio::test]
    async fn no_self_mint_under_root_auth() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(&service_role_name("alpha"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock().expect(1).mount(&server).await;
        mount_self_mint_mock(RUNTIME_ROTATE_ROLE, "self-minted-secret")
            .expect(0)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        insert_local_service(&mut ctx, dir.path(), "alpha");
        ctx.state.approle_rotation = counted_record();
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        let messages = test_messages();
        let runtime_auth = RuntimeAuthResolved::RootToken("root-token".to_string());
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file: None,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(Some("alpha"), false, None),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect("root-auth rotation succeeds without a self-mint");
        assert!(
            ctx.state.last_secret_id_rotation.is_some(),
            "the dead-man timestamp is recorded for root-auth runs too"
        );
        assert_eq!(
            ctx.state.approle_rotation,
            counted_record(),
            "a root-token run renews no rotate credential"
        );
    }

    // Mint-own-last ordering: a failed target must abort the invocation
    // before the self-mint and before the dead-man record point.
    #[tokio::test]
    async fn self_mint_and_record_skipped_when_target_fails() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{}/secret-id",
                service_role_name("alpha")
            )))
            .respond_with(
                ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#),
            )
            .mount(&server)
            .await;
        mount_self_mint_mock(RUNTIME_ROTATE_ROLE, "self-minted-secret")
            .expect(0)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        insert_local_service(&mut ctx, dir.path(), "alpha");
        ctx.state.approle_rotation = counted_record();
        let credential_path = dir.path().join("rotate-cred").join("secret_id");
        fs::create_dir_all(credential_path.parent().expect("parent")).expect("create cred dir");
        fs::write(&credential_path, "old-rotate-secret").expect("seed credential file");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("runtime-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) =
            approle_auth("rr-role-id", "old-rotate-secret", Some(&credential_path));
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(Some("alpha"), false, None),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect_err("a failed target must fail the invocation");

        assert_eq!(
            fs::read_to_string(&credential_path).expect("read credential file"),
            "old-rotate-secret",
            "the credential file must be untouched when a target fails"
        );
        assert!(
            ctx.state.last_secret_id_rotation.is_none(),
            "the dead-man timestamp must not be recorded on failure"
        );
        assert_eq!(ctx.state.approle_rotation, counted_record());
        assert!(
            !ctx.state_file.exists(),
            "state.json must not be written on failure"
        );
    }

    // Crash-safety (no eager revocation): a self-minted credential that
    // fails its login verification must not replace the working file —
    // the old secret_id stays valid until TTL, so the next run
    // self-heals.
    #[tokio::test]
    async fn self_mint_verify_failure_keeps_old_credential_file() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(&service_role_name("alpha"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("alpha-role-id", "fresh-secret-id", 200)
            .expect(1)
            .mount(&server)
            .await;
        mount_self_mint_mock(RUNTIME_ROTATE_ROLE, "self-minted-secret")
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("rr-role-id", "self-minted-secret", 403)
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        insert_local_service(&mut ctx, dir.path(), "alpha");
        let credential_path = dir.path().join("rotate-cred").join("secret_id");
        fs::create_dir_all(credential_path.parent().expect("parent")).expect("create cred dir");
        fs::write(&credential_path, "old-rotate-secret").expect("seed credential file");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("runtime-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) =
            approle_auth("rr-role-id", "old-rotate-secret", Some(&credential_path));
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        let err = rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(Some("alpha"), false, None),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect_err("a failed self-mint verification must fail the invocation");

        let msg = format!("{err:#}");
        assert!(
            msg.contains(RUNTIME_ROTATE_ROLE),
            "error must name the rotate credential, got: {msg}"
        );
        assert_eq!(
            fs::read_to_string(&credential_path).expect("read credential file"),
            "old-rotate-secret",
            "the working credential file must not be replaced by an unverified secret_id"
        );
        assert!(
            ctx.state.last_secret_id_rotation.is_none(),
            "the dead-man timestamp must not be recorded when the self-mint fails"
        );
        assert!(
            !ctx.state_file.exists(),
            "state.json must not be written when the self-mint fails"
        );
    }

    #[tokio::test]
    async fn self_mint_applies_recorded_cidr_binding() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(&service_role_name("alpha"))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("alpha-role-id", "fresh-secret-id", 200)
            .expect(1)
            .mount(&server)
            .await;
        // The self-mint request must carry the state-recorded binding.
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{RUNTIME_ROTATE_ROLE}/secret-id"
            )))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "num_uses": ROTATE_SELF_MINT_NUM_USES,
                "token_bound_cidrs": ["10.0.0.5/32"],
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "secret_id": "self-minted-secret" }
            })))
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("rr-role-id", "self-minted-secret", 200)
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        insert_local_service(&mut ctx, dir.path(), "alpha");
        ctx.state.rotate_bound_cidrs.insert(
            AppRoleLabel::RuntimeRotate.to_string(),
            vec!["10.0.0.5/32".to_string()],
        );
        let credential_path = dir.path().join("rotate-cred").join("secret_id");
        fs::create_dir_all(credential_path.parent().expect("parent")).expect("create cred dir");
        fs::write(&credential_path, "old-rotate-secret").expect("seed credential file");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("runtime-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) =
            approle_auth("rr-role-id", "old-rotate-secret", Some(&credential_path));
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(Some("alpha"), false, None),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect("CIDR-bound self-mint should succeed");
        assert_eq!(
            fs::read_to_string(&credential_path).expect("read credential file"),
            "self-minted-secret"
        );
    }

    #[tokio::test]
    async fn infra_invocation_self_mints_the_infra_rotate_credential() {
        let dir = tempdir().expect("tempdir");
        let fake_docker = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake_docker, &args_log);

        let server = MockServer::start().await;
        mount_secret_id_mock(APPROLE_BOOTROOT_STEPCA)
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("stepca-role-id", "fresh-secret-id", 200)
            .expect(1)
            .mount(&server)
            .await;
        mount_self_mint_mock(APPROLE_BOOTROOT_INFRA_ROTATE, "self-minted-infra")
            .expect(1)
            .mount(&server)
            .await;
        mount_login_mock_for("ir-role-id", "self-minted-infra", 200)
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), &fake_docker);
        let stepca_dir = ctx
            .paths
            .secrets_dir()
            .join(OPENBAO_AGENT_DIR)
            .join(OPENBAO_AGENT_STEPCA_DIR);
        fs::create_dir_all(&stepca_dir).expect("create agent dir");
        fs::write(
            stepca_dir.join(OPENBAO_AGENT_ROLE_ID_NAME),
            "stepca-role-id",
        )
        .expect("write role_id");
        ctx.state.approle_rotation = counted_record();
        let credential_path = dir.path().join("infra-rotate-cred").join("secret_id");
        fs::create_dir_all(credential_path.parent().expect("parent")).expect("create cred dir");
        fs::write(&credential_path, "old-infra-rotate-secret").expect("seed credential file");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("infra-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) = approle_auth(
            "ir-role-id",
            "old-infra-rotate-secret",
            Some(&credential_path),
        );
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &approle_args(None, false, Some(InfraRoleTarget::Stepca)),
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect("infra rotation with self-mint should succeed");

        // The shared infra credential was renewed: both infra targets
        // have their logins again, and only the rotated one moved its
        // last success.
        let record = &ctx.state.approle_rotation;
        assert_eq!(
            record.entry(AppRoleRotationTarget::InfraStepca),
            &renewed_entry(STARTED_AT_TEXT)
        );
        assert_eq!(
            record.entry(AppRoleRotationTarget::InfraResponder),
            &renewed_entry("2026-10-09T00:00:00Z")
        );
        assert_eq!(
            record.entry(AppRoleRotationTarget::AllServices),
            &counted_entry()
        );

        // The next `--infra responder` invocation reads this file at
        // startup and authenticates with the fresh credential.
        assert_eq!(
            fs::read_to_string(&credential_path).expect("read credential file"),
            "self-minted-infra"
        );
    }

    #[tokio::test]
    async fn rotate_bound_cidrs_rejected_without_root_auth() {
        let dir = tempdir().expect("tempdir");
        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        // No OpenBao requests may happen; an unroutable URL makes any
        // accidental call fail loudly.
        let mut client = OpenBaoClient::new("http://127.0.0.1:1").expect("client");
        client.set_token("infra-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) = approle_auth("ir-role-id", "secret", None);
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let mut args = approle_args(None, false, Some(InfraRoleTarget::Stepca));
        args.rotate_bound_cidrs = vec!["10.0.0.5/32".to_string()];
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        let err = rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &args,
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect_err("--rotate-bound-cidrs without root auth must be rejected");
        assert!(
            format!("{err:#}").contains("--rotate-bound-cidrs"),
            "error must name the flag: {err:#}"
        );
    }

    #[tokio::test]
    async fn provision_records_cidr_binding_and_mints_bound_credential() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/sys/policies/acl/{POLICY_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/role-id"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "role_id": "infra-rotate-role-id" }
            })))
            .mount(&server)
            .await;
        // The provision mint must carry the operator-supplied binding
        // (and no num_uses cap: root-mint fallback deployments consume
        // many logins per credential).
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/secret-id"
            )))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "token_bound_cidrs": ["10.0.0.5/32"],
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "secret_id": "operator-secret" }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        let messages = test_messages();
        let cidrs = vec!["10.0.0.5/32".to_string()];
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        provision_infra_rotate_role(
            &mut ctx,
            &state_lock,
            &client,
            CidrBindingAction::Set(&cidrs),
            false,
            &messages,
        )
        .await
        .expect("provisioning with CIDR binding should succeed");

        assert_eq!(
            ctx.state
                .rotate_bound_cidrs
                .get("infra_rotate")
                .map(Vec::as_slice),
            Some(cidrs.as_slice()),
            "the binding must be recorded for subsequent self-mints"
        );
        let saved = fs::read_to_string(&ctx.state_file).expect("state.json saved");
        assert!(saved.contains("10.0.0.5/32"));
    }

    #[tokio::test]
    async fn provision_without_flag_keeps_recorded_cidr_binding() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/sys/policies/acl/{POLICY_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/role-id"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "role_id": "infra-rotate-role-id" }
            })))
            .mount(&server)
            .await;
        // Recovery run without the flag: the recorded binding still
        // applies to the freshly minted operator credential.
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/secret-id"
            )))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "token_bound_cidrs": ["10.0.0.5/32"],
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "secret_id": "operator-secret" }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        let label = AppRoleLabel::InfraRotate.to_string();
        ctx.state
            .approles
            .insert(label.clone(), APPROLE_BOOTROOT_INFRA_ROTATE.to_string());
        ctx.state
            .policies
            .insert(label.clone(), POLICY_BOOTROOT_INFRA_ROTATE.to_string());
        ctx.state
            .rotate_bound_cidrs
            .insert(label, vec!["10.0.0.5/32".to_string()]);
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        provision_infra_rotate_role(
            &mut ctx,
            &state_lock,
            &client,
            CidrBindingAction::Keep,
            false,
            &messages,
        )
        .await
        .expect("recovery provisioning without the flag should succeed");
        assert!(
            !ctx.state_file.exists(),
            "state.json must not be rewritten when nothing changed"
        );
    }

    // Recovery from a bad recorded CIDR: --clear-rotate-bound-cidrs
    // removes the recorded binding and mints the operator credential
    // unbound, so subsequent self-mints are unbound too.
    #[tokio::test]
    async fn provision_clear_flag_removes_recorded_binding_and_mints_unbound() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/sys/policies/acl/{POLICY_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/role-id"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "role_id": "infra-rotate-role-id" }
            })))
            .mount(&server)
            .await;
        // The mint must carry no token_bound_cidrs despite the recorded
        // binding: the empty JSON body is the unbound assertion.
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/secret-id"
            )))
            .and(wiremock::matchers::body_json(serde_json::json!({})))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "secret_id": "operator-secret" }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        let label = AppRoleLabel::InfraRotate.to_string();
        ctx.state
            .approles
            .insert(label.clone(), APPROLE_BOOTROOT_INFRA_ROTATE.to_string());
        ctx.state
            .policies
            .insert(label.clone(), POLICY_BOOTROOT_INFRA_ROTATE.to_string());
        ctx.state
            .rotate_bound_cidrs
            .insert(label, vec!["192.0.2.9/32".to_string()]);
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        provision_infra_rotate_role(
            &mut ctx,
            &state_lock,
            &client,
            CidrBindingAction::Clear,
            false,
            &messages,
        )
        .await
        .expect("clearing the recorded binding should succeed");

        assert!(
            !ctx.state.rotate_bound_cidrs.contains_key("infra_rotate"),
            "the recorded binding must be removed from state"
        );
        let saved = fs::read_to_string(&ctx.state_file).expect("state.json saved");
        assert!(
            !saved.contains("192.0.2.9/32"),
            "the cleared binding must not survive in state.json"
        );
    }

    // The provisioning path must not reset the infra-rotate role's
    // secret_id TTL to the default: a deployment initialized with
    // `--secret-id-ttl 48h` keeps that TTL across a root-token
    // provisioning or recovery run, matching the threshold `bootroot
    // status` derives from state.rotate_secret_id_ttl.
    #[tokio::test]
    async fn provision_preserves_recorded_secret_id_ttl() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/sys/policies/acl/{POLICY_BOOTROOT_INFRA_ROTATE}"
            )))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}"
            )))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "token_policies": [POLICY_BOOTROOT_INFRA_ROTATE],
                "token_ttl": TOKEN_TTL,
                "token_max_ttl": TOKEN_TTL,
                "token_renewable": true,
                "secret_id_ttl": "48h",
            })))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/v1/auth/approle/role/{APPROLE_BOOTROOT_INFRA_ROTATE}/role-id"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "role_id": "infra-rotate-role-id" }
            })))
            .mount(&server)
            .await;
        mount_secret_id_mock(APPROLE_BOOTROOT_INFRA_ROTATE)
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        ctx.state.rotate_secret_id_ttl = Some("48h".to_string());
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        let messages = test_messages();
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        provision_infra_rotate_role(
            &mut ctx,
            &state_lock,
            &client,
            CidrBindingAction::Keep,
            false,
            &messages,
        )
        .await
        .expect("provisioning must keep the recorded secret_id TTL");
    }

    #[tokio::test]
    async fn clear_rotate_bound_cidrs_rejected_without_root_auth() {
        let dir = tempdir().expect("tempdir");
        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        // No OpenBao requests may happen; an unroutable URL makes any
        // accidental call fail loudly.
        let mut client = OpenBaoClient::new("http://127.0.0.1:1").expect("client");
        client.set_token("infra-rotate-token".to_string());
        let messages = test_messages();
        let (runtime_auth, secret_id_file) = approle_auth("ir-role-id", "secret", None);
        let auth = RotateAuthContext {
            runtime_auth: &runtime_auth,
            secret_id_file,
        };
        let mut args = approle_args(None, false, Some(InfraRoleTarget::Stepca));
        args.clear_rotate_bound_cidrs = true;
        let state_lock = crate::state_lock::hold_for_test(&ctx.state_file);
        let err = rotate_approle_secret_id(
            &mut ctx,
            &state_lock,
            &client,
            &args,
            true,
            &auth,
            started_at(),
            false,
            &messages,
        )
        .await
        .expect_err("--clear-rotate-bound-cidrs without root auth must be rejected");
        assert!(
            format!("{err:#}").contains("--clear-rotate-bound-cidrs"),
            "error must name the flag: {err:#}"
        );
    }

    #[tokio::test]
    async fn rotate_service_permission_denied_names_runtime_rotate_credential() {
        let dir = tempdir().expect("tempdir");
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/v1/auth/approle/role/{}/secret-id",
                service_role_name("alpha")
            )))
            .respond_with(
                ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#),
            )
            .mount(&server)
            .await;

        let mut ctx = make_ctx(dir.path(), Path::new(DOCKER_BIN));
        insert_local_service(&mut ctx, dir.path(), "alpha");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("infra-rotate-token".to_string());
        let messages = test_messages();
        let err = rotate_service_approle_secret_id(&ctx, &client, "alpha", None, true, &messages)
            .await
            .expect_err("permission denied must fail the rotation");

        let msg = format!("{err:#}");
        assert!(
            msg.contains(RUNTIME_ROTATE_ROLE),
            "error must name the expected credential, got: {msg}"
        );
    }

    async fn role_id_server(role: &str) -> MockServer {
        let server = MockServer::start().await;
        mount_role_id_mock(role, "svc-role-id").mount(&server).await;
        server
    }

    fn scoped_client(server: &MockServer) -> OpenBaoClient {
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("scoped-token".to_string());
        client
    }

    fn rooted_arc(root: &crate::test_support::SwapRoot) -> Arc<SecretsTree> {
        Arc::new(root.rooted())
    }

    #[tokio::test]
    async fn rooted_infra_role_id_backfill_refuses_a_swapped_openbao_dir() {
        let root = crate::test_support::SwapRoot::new();
        root.write("openbao/stepca/role_id", "");
        let tree = rooted_arc(&root);
        let server = role_id_server(APPROLE_BOOTROOT_STEPCA).await;
        let before = root.outside_snapshot();
        let link = root.swap("openbao", &root.outside);
        let agent_dir = root.secrets.join("openbao").join("stepca");

        let err = ensure_infra_role_id_file(
            &tree,
            &agent_dir,
            APPROLE_BOOTROOT_STEPCA,
            &scoped_client(&server),
            &test_messages(),
        )
        .await
        .expect_err("a link at openbao/ is refused");
        crate::test_support::assert_error_names(&err, &link);
        assert_eq!(root.outside_snapshot(), before);
    }

    #[tokio::test]
    async fn rooted_infra_role_id_backfill_matches_the_path_based_backfill() {
        let mut results = Vec::new();
        for rooted in [false, true] {
            let root = crate::test_support::SwapRoot::new();
            let tree = if rooted {
                rooted_arc(&root)
            } else {
                path_tree(&root.secrets)
            };
            let server = role_id_server(APPROLE_BOOTROOT_STEPCA).await;
            let agent_dir = root.secrets.join("openbao").join("stepca");
            let role_id = ensure_infra_role_id_file(
                &tree,
                &agent_dir,
                APPROLE_BOOTROOT_STEPCA,
                &scoped_client(&server),
                &test_messages(),
            )
            .await
            .expect("backfill");
            let path = agent_dir.join(OPENBAO_AGENT_ROLE_ID_NAME);
            results.push((
                role_id,
                fs::read(&path).expect("read"),
                mode_of(&path),
                owner_of(&path),
                mode_of(&agent_dir),
            ));
            // The second call reads the file back rather than backfilling.
            assert_eq!(
                ensure_infra_role_id_file(
                    &tree,
                    &agent_dir,
                    APPROLE_BOOTROOT_STEPCA,
                    &scoped_client(&server),
                    &test_messages(),
                )
                .await
                .expect("read back"),
                "svc-role-id"
            );
        }
        assert_eq!(results[0], results[1]);
    }

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::symlink_metadata(path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o7777
    }

    fn owner_of(path: &Path) -> (u32, u32) {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path).expect("stat");
        (meta.uid(), meta.gid())
    }

    #[tokio::test]
    async fn rooted_role_id_recovery_refuses_a_swapped_services_dir() {
        let root = crate::test_support::SwapRoot::new();
        root.write("services/svc/secret_id", "sid");
        let tree = rooted_arc(&root);
        let server = role_id_server(&service_role_name("svc")).await;
        let mut entry = make_service_entry(root.root(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = root.secrets.join("services").join("svc").join("secret_id");
        let before = root.outside_snapshot();
        let link = root.swap("services", &root.outside);

        let err = ensure_role_id_file(
            &entry,
            &root.secrets,
            &tree,
            &scoped_client(&server),
            &test_messages(),
        )
        .await
        .expect_err("a link at services/ is refused");
        crate::test_support::assert_error_names(&err, &link);
        let err = write_service_secret_id_file(
            &entry.approle.secret_id_path,
            "new",
            &root.secrets,
            &tree,
            &test_messages(),
        )
        .await
        .expect_err("a link at services/ is refused");
        crate::test_support::assert_error_names(&err, &link);
        assert_eq!(root.outside_snapshot(), before);
    }

    /// On a rooted handle the levels `ensure_role_id_file` creates for a
    /// local-file service take the owner of the level they are created
    /// in, and the fresh `role_id` its directory's. `secrets/` takes a
    /// supplementary gid so the directory's group and the writer's
    /// differ on Linux, where a fresh entry takes the writer's primary
    /// gid; on macOS a fresh entry inherits its directory's group anyway.
    /// Single-gid runners skip.
    #[tokio::test]
    async fn rooted_role_id_recovery_gives_created_entries_the_directory_group() {
        let Some(gid) = bootroot::cert_group::one_supplementary_test_gid() else {
            return;
        };
        let root = crate::test_support::SwapRoot::new();
        std::os::unix::fs::chown(&root.secrets, None, Some(gid))
            .expect("test process must be able to chgrp to a supplementary gid");
        let owner = (bootroot::fs_util::current_process_euid(), gid);
        let tree = rooted_arc(&root);
        let server = role_id_server(&service_role_name("svc")).await;
        let services = root.secrets.join("services");
        let service_dir = services.join("svc");
        let mut entry = make_service_entry(root.root(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = service_dir.join("secret_id");

        ensure_role_id_file(
            &entry,
            &root.secrets,
            &tree,
            &scoped_client(&server),
            &test_messages(),
        )
        .await
        .expect("role_id recovery");

        let role_id = service_dir.join(ROLE_ID_FILENAME);
        crate::test_support::assert_owner_and_mode(&services, owner, 0o700, "services/");
        crate::test_support::assert_owner_and_mode(&service_dir, owner, 0o700, "services/svc/");
        crate::test_support::assert_owner_and_mode(&role_id, owner, 0o600, "role_id");
        assert_eq!(fs::read_to_string(&role_id).expect("read"), "svc-role-id");
    }

    /// As root over a `secrets/` another account owns, the `role_id` a
    /// rooted recovery backfills for a local-file service, and the
    /// `services/` and `services/<registration>/` levels it creates, are
    /// owned by the uid and gid of `secrets/`: directories `0700`, the
    /// file `0600`.
    #[tokio::test]
    async fn ensure_role_id_file_gives_created_entries_the_secrets_owner_as_root_only() {
        use crate::test_support::{FOREIGN_OWNER, assert_owner_and_mode};

        if !crate::test_support::running_as_root_or_required() {
            return;
        }
        let foreign = (FOREIGN_OWNER, FOREIGN_OWNER);
        let dir = tempdir().expect("tempdir");
        let secrets = crate::test_support::foreign_owned_secrets(dir.path());
        let tree = Arc::new(SecretsTree::open(&secrets).expect("open handle"));
        assert!(tree.is_rooted(), "root over a foreign-owned tree is rooted");
        let server = role_id_server(&service_role_name("svc")).await;
        let services = secrets.join("services");
        let service_dir = services.join("svc");
        let mut entry = make_service_entry(dir.path(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = service_dir.join("secret_id");

        ensure_role_id_file_rooted(&entry, &tree, &scoped_client(&server), &test_messages())
            .await
            .expect("role_id recovery");

        let role_id = service_dir.join(ROLE_ID_FILENAME);
        assert_owner_and_mode(&services, foreign, 0o700, "services/");
        assert_owner_and_mode(&service_dir, foreign, 0o700, "services/svc/");
        assert_owner_and_mode(&role_id, foreign, 0o600, "role_id");
        assert_eq!(fs::read_to_string(&role_id).expect("read"), "svc-role-id");
    }

    /// A rooted handle leaves an override exactly as the path-based run
    /// leaves it: written in the operator's directory, no-clobber.
    #[tokio::test]
    async fn rooted_role_id_and_secret_id_keep_an_override_path_based() {
        let root = crate::test_support::SwapRoot::new();
        let tree = rooted_arc(&root);
        let agent_dir = root.root().join("agent").join("svc");
        fs::create_dir_all(&agent_dir).expect("agent dir");
        let server = role_id_server(&service_role_name("svc")).await;
        let mut entry = make_service_entry(root.root(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = agent_dir.join("secret_id");

        ensure_role_id_file(
            &entry,
            &root.secrets,
            &tree,
            &scoped_client(&server),
            &test_messages(),
        )
        .await
        .expect("override role_id");
        assert_eq!(
            fs::read_to_string(agent_dir.join(ROLE_ID_FILENAME)).expect("read"),
            "svc-role-id"
        );
        write_service_secret_id_file(
            &entry.approle.secret_id_path,
            "sid",
            &root.secrets,
            &tree,
            &test_messages(),
        )
        .await
        .expect("override secret_id");
        assert_eq!(
            fs::read_to_string(agent_dir.join("secret_id")).expect("read"),
            "sid"
        );
        assert_eq!(mode_of(&agent_dir.join("secret_id")), 0o600);
    }

    /// A recorded path spelled differently from the anchor, but lexically
    /// below it, is rebased and written through the handle.
    #[tokio::test]
    async fn rooted_role_id_and_secret_id_rebase_a_differently_spelled_path() {
        let root = crate::test_support::SwapRoot::new();
        let tree = rooted_arc(&root);
        let server = role_id_server(&service_role_name("svc")).await;
        let mut entry = make_service_entry(root.root(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = root
            .root()
            .join("x")
            .join("..")
            .join("secrets")
            .join("services")
            .join("svc")
            .join("secret_id");

        ensure_role_id_file(
            &entry,
            &root.secrets,
            &tree,
            &scoped_client(&server),
            &test_messages(),
        )
        .await
        .expect("rebased role_id");
        write_service_secret_id_file(
            &entry.approle.secret_id_path,
            "sid",
            &root.secrets,
            &tree,
            &test_messages(),
        )
        .await
        .expect("rebased secret_id");
        let service_dir = root.secrets.join("services").join("svc");
        assert_eq!(
            fs::read_to_string(service_dir.join(ROLE_ID_FILENAME)).expect("read"),
            "svc-role-id"
        );
        assert_eq!(
            fs::read_to_string(service_dir.join("secret_id")).expect("read"),
            "sid"
        );
        assert_eq!(mode_of(&service_dir), 0o700);
        assert_eq!(mode_of(&root.secrets.join("services")), 0o700);
        assert!(!root.root().join("x").exists());
    }

    /// A path below the secrets directory `state.json` records but not
    /// below the anchor this run opened is refused, naming both, and
    /// nothing is written.
    #[tokio::test]
    async fn rooted_role_id_and_secret_id_refuse_a_path_outside_the_anchor() {
        let root = crate::test_support::SwapRoot::new();
        let tree = rooted_arc(&root);
        let recorded = root.root().join("recorded-secrets");
        let server = role_id_server(&service_role_name("svc")).await;
        let mut entry = make_service_entry(root.root(), "svc", DeliveryMode::LocalFile);
        entry.approle.secret_id_path = recorded.join("services").join("svc").join("secret_id");

        let err = ensure_role_id_file(
            &entry,
            &recorded,
            &tree,
            &scoped_client(&server),
            &test_messages(),
        )
        .await
        .expect_err("not below the anchor");
        crate::test_support::assert_error_names(&err, &entry.approle.secret_id_path);
        crate::test_support::assert_error_names(&err, &root.secrets);
        let err = write_service_secret_id_file(
            &entry.approle.secret_id_path,
            "sid",
            &recorded,
            &tree,
            &test_messages(),
        )
        .await
        .expect_err("not below the anchor");
        crate::test_support::assert_error_names(&err, &entry.approle.secret_id_path);
        crate::test_support::assert_error_names(&err, &root.secrets);
        assert!(!recorded.exists(), "nothing was written path-based");
    }

    /// The rotate credential file below the anchor goes through the
    /// handle; one outside it keeps the path-based write.
    #[tokio::test]
    async fn rooted_rotate_credential_file_is_written_through_the_handle_below_the_anchor() {
        let root = crate::test_support::SwapRoot::new();
        root.write("rotate/secret_id", "old");
        let tree = rooted_arc(&root);
        let before = root.outside_snapshot();
        let link = root.swap("rotate", &root.outside);
        let err = write_rotate_credential_file(
            &tree,
            &root.secrets.join("rotate").join("secret_id"),
            "new",
            &test_messages(),
        )
        .await
        .expect_err("a link at rotate/ is refused");
        crate::test_support::assert_error_names(&err, &link);
        assert_eq!(root.outside_snapshot(), before);

        let elsewhere = root.root().join("etc").join("rotate").join("secret_id");
        write_rotate_credential_file(&tree, &elsewhere, "new", &test_messages())
            .await
            .expect("outside the anchor");
        assert_eq!(fs::read_to_string(&elsewhere).expect("read"), "new");
        assert_eq!(mode_of(&elsewhere), 0o600);
    }
}
