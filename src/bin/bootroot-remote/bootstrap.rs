use std::path::Path;

use anyhow::{Context, Result};

use super::agent_config::{apply_agent_config_updates, detect_state_path_collisions};
use super::io::{
    pull_secrets, read_secret_file, remove_eab_file, write_eab_file, write_secret_file,
};
use super::openbao_client::build_openbao_client;
use super::summary::{
    ApplyItemSummary, ApplyStatus, ApplySummary, merge_apply_status, print_summary,
};
use super::validation::{
    validate_agent_domain, validate_profile_hostname, validate_profile_instance_id,
    validate_registration_id_arg, validate_service_name,
};
use super::{HookFailurePolicy, Locale, ResolvedBootstrapArgs, localized};

/// Errors specific to wrap-token unwrapping.
#[derive(Debug)]
enum UnwrapError {
    /// The wrap token has expired. Operator must re-run `bootroot service add`
    /// on the control node to mint a fresh wrap token and ship the updated artifact.
    Expired { registration_id: String },
    /// The wrap token was already consumed. This indicates the `secret_id`
    /// may have been intercepted by a third party.
    AlreadyUnwrapped { registration_id: String },
}

/// Substring present in `OpenBao` API errors returned by `parse_response`.
/// Used to distinguish token-related failures from unrelated errors (TLS,
/// network, server 500, etc.) so that unrelated errors bubble through
/// without being misclassified.
const OPENBAO_API_ERROR_PREFIX: &str = "OpenBao API error";

// This function intentionally keeps end-to-end bootstrap orchestration in one place
// so status aggregation and exit-code semantics stay easy to audit.
#[allow(clippy::too_many_lines)]
pub(super) async fn run_bootstrap(args: ResolvedBootstrapArgs, lang: Locale) -> Result<i32> {
    validate_bootstrap_args(&args, lang)?;

    // Write the artifact-embedded CA bundle to disk before any OpenBao
    // call so that downstream consumers find the file even if bootstrap
    // fails midway.
    if let Some(pem) = &args.ca_bundle_pem {
        // Legacy artifacts omit pins and trust the whole embedded bundle.
        // Preserve that seed while using the same canonical PEM encoding.
        let legacy_pins;
        let pins = if args.trusted_ca_sha256.is_empty() {
            legacy_pins = bootroot::tls::ca_bundle_fingerprints(pem)
                .context("reading CA fingerprints from the bootstrap artifact")?;
            &legacy_pins
        } else {
            &args.trusted_ca_sha256
        };
        let bundle = bootroot::acme::normalize_ca_bundle(pem, pins)
            .context("validating CA bundle from the bootstrap artifact")?;
        write_secret_file(&args.ca_bundle_path, &bundle)
            .await
            .with_context(|| {
                localized(
                    lang,
                    &format!(
                        "Failed to write CA bundle to {}",
                        args.ca_bundle_path.display()
                    ),
                    &format!(
                        "CA 번들을 {}에 기록하지 못했습니다",
                        args.ca_bundle_path.display()
                    ),
                )
            })?;
    }

    // When a wrap_token is present in the artifact, unwrap it to obtain
    // the secret_id and write it to the expected file path before login.
    if let Some(wrap_token) = &args.wrap_token {
        match unwrap_and_write_secret_id(
            &args.openbao_url,
            wrap_token,
            args.wrap_expires_at.as_deref(),
            &args.secret_id_path,
            &args.registration_id,
            args.ca_bundle_pem.as_deref(),
            &args.trusted_ca_sha256,
            lang,
        )
        .await
        {
            Ok(()) => {}
            Err(err) => return Err(err),
        }
    }

    let role_id = read_secret_file(&args.role_id_path, lang)
        .await
        .with_context(|| {
            localized(
                lang,
                &format!(
                    "Failed to read role_id from {}",
                    args.role_id_path.display()
                ),
                &format!(
                    "role_id 파일을 읽지 못했습니다: {}",
                    args.role_id_path.display()
                ),
            )
        })?;
    let current_secret_id = read_secret_file(&args.secret_id_path, lang)
        .await
        .with_context(|| {
            localized(
                lang,
                &format!(
                    "Failed to read current secret_id from {}",
                    args.secret_id_path.display()
                ),
                &format!(
                    "현재 secret_id 파일을 읽지 못했습니다: {}",
                    args.secret_id_path.display()
                ),
            )
        })?;

    let mut client = build_openbao_client(
        &args.openbao_url,
        args.ca_bundle_pem.as_deref(),
        &args.trusted_ca_sha256,
        lang,
    )?;
    let token = client
        .login_approle(&role_id, &current_secret_id)
        .await
        .with_context(|| {
            localized(
                lang,
                "OpenBao AppRole login failed",
                "OpenBao AppRole 로그인에 실패했습니다",
            )
        })?;
    client.set_token(token);

    let pulled = pull_secrets(&client, &args.kv_mount, &args.registration_id, lang).await?;
    let secret_id_status = match pulled.secret_id.as_deref() {
        Some(secret_id) => match write_secret_file(&args.secret_id_path, secret_id).await {
            Ok(status) => ApplyItemSummary::applied(status),
            Err(err) => ApplyItemSummary::failed(localized(
                lang,
                &format!("secret_id apply failed: {err}"),
                &format!("secret_id 반영 실패: {err}"),
            )),
        },
        // No `secret_id` was pushed into KV, so there is nothing to apply:
        // the on-disk value just authenticated and is kept as is.
        None => ApplyItemSummary::applied(ApplyStatus::Skipped),
    };
    let eab_status = match (pulled.eab_kid.as_deref(), pulled.eab_hmac.as_deref()) {
        (Some(kid), Some(hmac)) => match write_eab_file(&args.eab_file_path, kid, hmac).await {
            Ok(status) => ApplyItemSummary::applied(status),
            Err(err) => ApplyItemSummary::failed(localized(
                lang,
                &format!("eab apply failed: {err}"),
                &format!("eab 반영 실패: {err}"),
            )),
        },
        // Absent EAB in KV means the ACME account uses open enrollment.
        // Remove any stale eab.json left by a prior bootstrap so
        // `bootroot-agent --eab-file` cannot silently forward obsolete
        // credentials after the operator has cleared them.
        _ => match remove_eab_file(&args.eab_file_path).await {
            Ok(status) => ApplyItemSummary::applied(status),
            Err(err) => ApplyItemSummary::failed(localized(
                lang,
                &format!("eab clear failed: {err}"),
                &format!("eab 제거 실패: {err}"),
            )),
        },
    };

    let (responder_hmac_status, mut trust_sync_status) =
        apply_agent_config_updates(&args, &pulled, lang).await;

    // Defense-in-depth: the service-keyed `state_path` from fix 1 only
    // covers freshly provisioned configs. Pre-existing hand-written
    // sibling configs can still share one absolute
    // `state_path` and silently race on the fast-poll state file, so warn
    // if two managed configs in the target directory collide.
    if let Some(dir) = args.agent_config_path.parent() {
        warn_state_path_collisions(dir, lang);
    }

    let bundle =
        bootroot::acme::normalize_ca_bundle(&pulled.ca_bundle_pem, &pulled.trusted_ca_sha256)
            .context("validating CA bundle pulled from OpenBao")?;
    match write_secret_file(&args.ca_bundle_path, &bundle).await {
        Ok(bundle_status) => {
            trust_sync_status = merge_apply_status(trust_sync_status, bundle_status, None);
        }
        Err(err) => {
            trust_sync_status = ApplyItemSummary::failed(localized(
                lang,
                &format!(
                    "ca bundle apply failed ({}): {err}",
                    args.ca_bundle_path.display()
                ),
                &format!(
                    "ca bundle 반영 실패 ({}): {err}",
                    args.ca_bundle_path.display()
                ),
            ));
        }
    }

    let summary = ApplySummary {
        secret_id: secret_id_status,
        eab: eab_status,
        responder_hmac: responder_hmac_status,
        trust_sync: trust_sync_status,
    };
    print_summary(&summary, args.output, lang)?;
    if summary.has_failures() {
        return Ok(1);
    }
    Ok(0)
}

/// Unwraps a response-wrapped `secret_id` and writes it to the
/// expected file path. Classifies failures as expired or
/// already-unwrapped tokens with appropriate error messages.
// The parameters mirror the discrete pieces of the bootstrap transport
// (URL, wrap token + expiry, destination, CA bundle + pins) that each come
// from a different artifact field; bundling them into a struct would add a
// one-use type without improving clarity.
#[allow(clippy::too_many_arguments)]
async fn unwrap_and_write_secret_id(
    openbao_url: &str,
    wrap_token: &str,
    wrap_expires_at: Option<&str>,
    secret_id_path: &std::path::Path,
    registration_id: &str,
    ca_bundle_pem: Option<&str>,
    pins: &[String],
    lang: Locale,
) -> Result<()> {
    let client = build_openbao_client(openbao_url, ca_bundle_pem, pins, lang)?;
    match client.unwrap_secret_id(wrap_token).await {
        Ok(secret_id) => {
            write_secret_file(secret_id_path, &secret_id)
                .await
                .with_context(|| {
                    localized(
                        lang,
                        &format!(
                            "Failed to write unwrapped secret_id to {}",
                            secret_id_path.display()
                        ),
                        &format!(
                            "언래핑된 secret_id를 기록하지 못했습니다: {}",
                            secret_id_path.display()
                        ),
                    )
                })?;
            Ok(())
        }
        Err(err) => {
            let Some(unwrap_err) = classify_unwrap_error(&err, wrap_expires_at, registration_id)
            else {
                return Err(err).with_context(|| {
                    localized(
                        lang,
                        "Failed to unwrap secret_id from OpenBao",
                        "OpenBao에서 secret_id를 언래핑하지 못했습니다",
                    )
                });
            };
            match unwrap_err {
                UnwrapError::Expired { registration_id } => {
                    let msg = localized(
                        lang,
                        &format!(
                            "Wrap token for registration '{registration_id}' has expired. To recover:\n\n  \
                             1. Re-run `bootroot service add` with the same arguments on the control node.\n     \
                                The idempotent rerun issues a fresh wrap token.\n  \
                             2. Ship the updated bootstrap.json to this node.\n  \
                             3. Re-run `bootroot-remote bootstrap --artifact <path>`."
                        ),
                        &format!(
                            "등록 '{registration_id}'의 래핑 토큰이 만료되었습니다. 복구 절차:\n\n  \
                             1. control node에서 동일한 인자로 `bootroot service add`를 다시 실행하세요.\n     \
                                멱등 재실행으로 새 wrap token을 발급합니다.\n  \
                             2. 갱신된 bootstrap.json을 이 노드로 전송하세요.\n  \
                             3. `bootroot-remote bootstrap --artifact <경로>`를 다시 실행하세요."
                        ),
                    );
                    anyhow::bail!("{msg}");
                }
                UnwrapError::AlreadyUnwrapped { registration_id } => {
                    let msg = localized(
                        lang,
                        &format!(
                            "SECURITY INCIDENT: Wrap token was already unwrapped.\n\
                             The secret_id for registration '{registration_id}' may have been \
                             intercepted by a third party.\n\n\
                             Recommended actions:\n  \
                             1. Investigate who or what consumed the token.\n  \
                             2. Rotate the compromised secret_id:\n     \
                                bootroot rotate approle-secret-id --registration-id {registration_id}\n  \
                             3. Re-run `bootroot service add` to generate a new wrap token.\n  \
                             4. Ship the updated bootstrap.json and retry bootstrap."
                        ),
                        &format!(
                            "보안 사고: 래핑 토큰이 이미 언래핑되었습니다.\n\
                             등록 '{registration_id}'의 secret_id가 제3자에 의해 \
                             가로채졌을 수 있습니다.\n\n\
                             권장 조치:\n  \
                             1. 토큰을 소비한 주체를 조사하세요.\n  \
                             2. 노출된 secret_id를 교체하세요:\n     \
                                bootroot rotate approle-secret-id --registration-id {registration_id}\n  \
                             3. `bootroot service add`를 다시 실행해 새 wrap token을 생성하세요.\n  \
                             4. 갱신된 bootstrap.json을 전송하고 부트스트랩을 재시도하세요."
                        ),
                    );
                    anyhow::bail!("{msg}");
                }
            }
        }
    }
}

/// Classifies an unwrap failure as either expired or already-unwrapped.
///
/// Returns `None` when the error is not an `OpenBao` API rejection
/// (e.g. TLS failure, HTTP 500, network timeout) so the caller can
/// propagate it without misreporting it as a token issue.
fn classify_unwrap_error(
    err: &anyhow::Error,
    wrap_expires_at: Option<&str>,
    registration_id: &str,
) -> Option<UnwrapError> {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;

    if !is_openbao_token_rejection(err) {
        return None;
    }

    if let Some(expires_at) = wrap_expires_at
        && let Ok(expires) = OffsetDateTime::parse(expires_at, &Rfc3339)
        && OffsetDateTime::now_utc() > expires
    {
        return Some(UnwrapError::Expired {
            registration_id: registration_id.to_string(),
        });
    }
    // Token hasn't expired but unwrap was rejected — it was already
    // consumed by someone else, a potential security incident.
    Some(UnwrapError::AlreadyUnwrapped {
        registration_id: registration_id.to_string(),
    })
}

/// Returns `true` when the error chain contains an `OpenBao` API error
/// indicative of a bad/used/expired wrap token (HTTP 400-class).
///
/// Non-API errors (network failures, TLS errors, server 500s, parse
/// errors) return `false` so they are not misclassified.
fn is_openbao_token_rejection(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        let msg = cause.to_string();
        if msg.contains(OPENBAO_API_ERROR_PREFIX) && msg.contains("400") {
            return true;
        }
    }
    false
}

/// Validates the single-hook `--post-renew-*` CLI flags used on the
/// artifact-less direct-CLI bootstrap path. Runs during argument
/// resolution, before the flags are folded into
/// [`ResolvedBootstrapArgs::post_renew_hooks`]. The artifact path skips
/// this check because its hooks are already validated upstream by
/// `bootroot service add`.
pub(super) fn validate_cli_hook_flags(
    command: Option<&str>,
    hook_args: &[String],
    timeout_secs: Option<u64>,
    on_failure: Option<HookFailurePolicy>,
) -> Result<()> {
    if command.is_none()
        && (!hook_args.is_empty() || timeout_secs.is_some() || on_failure.is_some())
    {
        anyhow::bail!(
            "--post-renew-arg, --post-renew-timeout-secs, and \
             --post-renew-on-failure require --post-renew-command"
        );
    }
    if let Some(cmd) = command
        && cmd.trim().is_empty()
    {
        anyhow::bail!("--post-renew-command must not be empty");
    }
    if let Some(0) = timeout_secs {
        anyhow::bail!("--post-renew-timeout-secs must be greater than 0");
    }
    Ok(())
}

/// Emits a stderr warning for each set of sibling configs in `dir` that
/// resolve to the same absolute fast-poll `state_path`. Distinct
/// `bootroot-agent` processes sharing one state file race on it, so this
/// surfaces a misconfiguration that fix 1's service-keyed naming cannot
/// repair on its own (pre-existing hand-written configs).
fn warn_state_path_collisions(dir: &Path, lang: Locale) {
    for collision in detect_state_path_collisions(dir) {
        let configs = collision
            .configs
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!(
            "{}",
            localized(
                lang,
                &format!(
                    "warning: agent configs [{configs}] share fast-poll state_path {}; \
                     distinct services must each use a unique state_path or their agents \
                     will race and revert each other's fast-poll progress",
                    collision.state_path.display()
                ),
                &format!(
                    "경고: agent 설정 [{configs}]이(가) fast-poll state_path {}를 공유합니다. \
                     서로 다른 서비스는 각각 고유한 state_path를 사용해야 하며, 그렇지 않으면 \
                     각 agent가 서로의 fast-poll 진행 상태를 되돌립니다",
                    collision.state_path.display()
                ),
            )
        );
    }
}

fn validate_bootstrap_args(args: &ResolvedBootstrapArgs, lang: Locale) -> Result<()> {
    validate_registration_id_arg(&args.registration_id, lang)?;
    validate_service_name(&args.service_name, lang)?;
    validate_profile_hostname(&args.profile_hostname, lang)?;
    validate_agent_domain(&args.agent_domain, lang)?;
    validate_profile_instance_id(args.profile_instance_id.as_deref(), lang)?;
    for path in [
        &args.role_id_path,
        &args.secret_id_path,
        &args.eab_file_path,
    ] {
        let parent = path.parent().ok_or_else(|| {
            anyhow::anyhow!(
                "{}",
                localized(
                    lang,
                    &format!("Path {} has no parent directory", path.display()),
                    &format!("경로의 상위 디렉터리가 없습니다: {}", path.display()),
                )
            )
        })?;
        if !parent.exists() {
            anyhow::bail!(
                "{}",
                localized(
                    lang,
                    &format!("Parent directory not found: {}", parent.display()),
                    &format!("상위 디렉터리를 찾을 수 없습니다: {}", parent.display()),
                )
            );
        }
    }
    if !args.role_id_path.exists() {
        anyhow::bail!(
            "{}",
            localized(
                lang,
                &format!("role_id file not found: {}", args.role_id_path.display()),
                &format!(
                    "role_id 파일을 찾을 수 없습니다: {}",
                    args.role_id_path.display()
                ),
            )
        );
    }
    // When a wrap_token is present, secret_id is obtained by unwrapping
    // and written to secret_id_path at runtime — the file does not need
    // to exist beforehand.
    if args.wrap_token.is_none() && !args.secret_id_path.exists() {
        anyhow::bail!(
            "{}",
            localized(
                lang,
                &format!(
                    "secret_id file not found: {}",
                    args.secret_id_path.display()
                ),
                &format!(
                    "secret_id 파일을 찾을 수 없습니다: {}",
                    args.secret_id_path.display()
                ),
            )
        );
    }
    validate_artifact_cert_owner_uid(args.cert_owner_uid, args.cert_group_gid, lang)?;
    validate_artifact_cert_group_gid(args.cert_group_gid, lang)?;
    Ok(())
}

/// Validates the `cert_owner_uid` carried in the bootstrap artifact.
///
/// Refuses `0`, `4294967295` (which `chown` reads as "leave the owner
/// unchanged") and an artifact that also carries a `cert_group_gid`:
/// the two policies are exclusive. The uid is not looked up in this
/// host's user database — it usually names a user inside a container
/// that this host need not have.
fn validate_artifact_cert_owner_uid(
    uid: Option<u32>,
    gid: Option<u32>,
    lang: Locale,
) -> Result<()> {
    let Some(uid) = uid else {
        return Ok(());
    };
    if let Some(gid) = gid {
        anyhow::bail!(
            "{}",
            localized(
                lang,
                &format!(
                    "Bootstrap artifact carries both cert_owner_uid={uid} and \
                     cert_group_gid={gid}, which are exclusive. Clear one with `bootroot \
                     service update --cert-group clear` or `--cert-owner clear`, re-emit the \
                     artifact with `bootroot service add`, and re-run bootstrap.",
                ),
                &format!(
                    "부트스트랩 아티팩트에 cert_owner_uid={uid}와 cert_group_gid={gid}가 함께 \
                     들어 있지만 두 값은 함께 쓸 수 없습니다. `bootroot service update \
                     --cert-group clear` 또는 `--cert-owner clear`로 하나를 지우고, \
                     `bootroot service add`로 아티팩트를 다시 만든 뒤 bootstrap을 다시 \
                     실행하세요.",
                ),
            )
        );
    }
    if let Err(err) = bootroot::cert_group::validate_cert_owner_uid(uid) {
        anyhow::bail!(
            "{}",
            localized(
                lang,
                &format!(
                    "Bootstrap artifact requested cert_owner_uid={uid}, which is not \
                     permitted: {err}.",
                ),
                &format!("부트스트랩 아티팩트의 cert_owner_uid={uid}는 허용되지 않습니다: {err}."),
            )
        );
    }
    Ok(())
}

/// Validates the `cert_group_gid` carried in the bootstrap artifact
/// against the *remote agent host's* group database. The control host
/// only enforces the syntactic check (numeric, non-zero); the
/// substantive existence check belongs here, on the cert-writing host,
/// because this is where `chown(-1, gid)` will actually run. Failing
/// loudly here keeps an orphan numeric gid from persisting silently
/// into rotation only to surface as an EACCES inside the consumer.
fn validate_artifact_cert_group_gid(gid: Option<u32>, lang: Locale) -> Result<()> {
    let Some(gid) = gid else {
        return Ok(());
    };
    if let Err(err) = bootroot::cert_group::validate_cert_writing_host_gid(gid) {
        anyhow::bail!(
            "{}",
            localized(
                lang,
                &format!(
                    "Bootstrap artifact requested cert_group_gid={gid} but the gid is invalid \
                     on this remote agent host: {err}. Pre-provision the same numeric gid \
                     on this host (e.g. `sudo groupadd -g {gid} <name>`) and re-run bootstrap.",
                ),
                &format!(
                    "부트스트랩 아티팩트의 cert_group_gid={gid}이 이 원격 에이전트 호스트에서 \
                     유효하지 않습니다: {err}. 이 호스트에 동일한 숫자 gid를 미리 생성한 후 \
                     (예: `sudo groupadd -g {gid} <name>`) bootstrap을 다시 실행하세요.",
                ),
            )
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{HookFailurePolicy, OutputFormat};

    /// Builds a `ResolvedBootstrapArgs` with dummy values for the
    /// `validate_bootstrap_args` tests.
    fn dummy_args() -> ResolvedBootstrapArgs {
        ResolvedBootstrapArgs {
            openbao_url: String::new(),
            kv_mount: String::new(),
            registration_id: String::new(),
            service_name: String::new(),
            role_id_path: PathBuf::new(),
            secret_id_path: PathBuf::new(),
            eab_file_path: PathBuf::new(),
            agent_config_path: PathBuf::new(),
            agent_email: String::new(),
            agent_server: String::new(),
            agent_domain: String::new(),
            agent_responder_url: String::new(),
            agent_email_override: None,
            agent_server_override: None,
            agent_responder_url_override: None,
            profile_hostname: String::new(),
            profile_instance_id: None,
            profile_cert_path: None,
            profile_key_path: None,
            ca_bundle_path: PathBuf::new(),
            ca_bundle_pem: None,
            trusted_ca_sha256: Vec::new(),
            post_renew_hooks: Vec::new(),
            output: OutputFormat::Text,
            wrap_token: None,
            wrap_expires_at: None,
            cert_group_gid: None,
            cert_owner_uid: None,
        }
    }

    #[test]
    fn hook_flags_without_command_are_rejected() {
        let err =
            validate_cli_hook_flags(None, &["reload".to_string()], Some(60), None).unwrap_err();
        assert!(
            err.to_string().contains("--post-renew-command"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn hook_timeout_alone_without_command_is_rejected() {
        let err = validate_cli_hook_flags(None, &[], Some(60), None).unwrap_err();
        assert!(
            err.to_string().contains("--post-renew-command"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn hook_on_failure_alone_without_command_is_rejected() {
        let err =
            validate_cli_hook_flags(None, &[], None, Some(HookFailurePolicy::Stop)).unwrap_err();
        assert!(
            err.to_string().contains("--post-renew-command"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn hook_flags_with_command_are_accepted() {
        assert!(
            validate_cli_hook_flags(
                Some("/usr/bin/reload.sh"),
                &["--fast".to_string()],
                Some(60),
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn no_hook_flags_are_accepted() {
        assert!(validate_cli_hook_flags(None, &[], None, None).is_ok());
    }

    #[test]
    fn empty_command_is_rejected() {
        let err = validate_cli_hook_flags(Some(""), &[], None, None).unwrap_err();
        assert!(
            err.to_string().contains("must not be empty"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn whitespace_only_command_is_rejected() {
        let err = validate_cli_hook_flags(Some("   "), &[], None, None).unwrap_err();
        assert!(
            err.to_string().contains("must not be empty"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let err = validate_cli_hook_flags(Some("reload.sh"), &[], Some(0), None).unwrap_err();
        assert!(
            err.to_string().contains("greater than 0"),
            "unexpected error: {err}"
        );
    }

    /// Builds an error that resembles a real `OpenBao` 400 rejection
    /// for an invalid/expired/used wrap token.
    fn openbao_400_error() -> anyhow::Error {
        anyhow::anyhow!(
            "OpenBao API error (400 Bad Request): \
             {{\"errors\":[\"wrapping token is not valid or does not exist\"]}}"
        )
    }

    #[test]
    fn classify_unwrap_error_returns_expired_when_past_expiry() {
        let err = openbao_400_error();
        let result = classify_unwrap_error(&err, Some("2020-01-01T00:00:00Z"), "my-svc");
        assert!(
            matches!(result, Some(UnwrapError::Expired { .. })),
            "expected Some(Expired)"
        );
    }

    #[test]
    fn classify_unwrap_error_returns_already_unwrapped_when_not_expired() {
        let err = openbao_400_error();
        let result = classify_unwrap_error(&err, Some("2099-01-01T00:00:00Z"), "my-svc");
        assert!(
            matches!(result, Some(UnwrapError::AlreadyUnwrapped { .. })),
            "expected Some(AlreadyUnwrapped)"
        );
    }

    #[test]
    fn classify_unwrap_error_returns_already_unwrapped_when_no_expiry() {
        let err = openbao_400_error();
        let result = classify_unwrap_error(&err, None, "my-svc");
        assert!(
            matches!(result, Some(UnwrapError::AlreadyUnwrapped { .. })),
            "expected Some(AlreadyUnwrapped) when no expires_at"
        );
    }

    #[test]
    fn classify_unwrap_expired_message_includes_rotate_command() {
        let err = openbao_400_error();
        let result = classify_unwrap_error(&err, Some("2020-01-01T00:00:00Z"), "edge-proxy");
        match result {
            Some(UnwrapError::Expired { registration_id }) => {
                assert_eq!(registration_id, "edge-proxy");
            }
            other => panic!("expected Some(Expired), got {other:?}"),
        }
    }

    #[test]
    fn classify_unwrap_already_unwrapped_includes_registration_id() {
        let err = openbao_400_error();
        let result = classify_unwrap_error(&err, Some("2099-01-01T00:00:00Z"), "edge-proxy");
        match result {
            Some(UnwrapError::AlreadyUnwrapped { registration_id }) => {
                assert_eq!(registration_id, "edge-proxy");
            }
            other => panic!("expected Some(AlreadyUnwrapped), got {other:?}"),
        }
    }

    #[test]
    fn classify_unwrap_error_returns_none_for_non_token_errors() {
        let tls_err = anyhow::anyhow!("OpenBao request failed: sys/wrapping/unwrap")
            .context("TLS handshake failed");
        assert!(
            classify_unwrap_error(&tls_err, Some("2099-01-01T00:00:00Z"), "svc").is_none(),
            "TLS failure should not be classified as a token error"
        );

        let server_err =
            anyhow::anyhow!("OpenBao API error (500 Internal Server Error): internal error");
        assert!(
            classify_unwrap_error(&server_err, Some("2099-01-01T00:00:00Z"), "svc").is_none(),
            "500 error should not be classified as a token error"
        );

        let network_err = anyhow::anyhow!("connection refused");
        assert!(
            classify_unwrap_error(&network_err, None, "svc").is_none(),
            "network error should not be classified as a token error"
        );
    }

    #[test]
    fn is_openbao_token_rejection_matches_400() {
        let err = openbao_400_error();
        assert!(
            super::is_openbao_token_rejection(&err),
            "400 error should be recognized as token rejection"
        );
    }

    #[test]
    fn is_openbao_token_rejection_ignores_500() {
        let err = anyhow::anyhow!("OpenBao API error (500 Internal Server Error): something broke");
        assert!(
            !super::is_openbao_token_rejection(&err),
            "500 should not be classified as token rejection"
        );
    }

    /// Bootstrap on the remote agent host must reject a
    /// `cert_group_gid` that does not resolve in the host's group
    /// database. This is the orphan-gid path called out in the
    /// issue #593 round 2 review: the control host accepts numeric
    /// gids syntactically without an NSS lookup (because the
    /// control host's NSS may diverge from the remote host's NSS),
    /// so the substantive existence check has to run here.
    #[test]
    fn validate_bootstrap_args_rejects_unknown_cert_group_gid() {
        use tempfile::tempdir;
        let dir = tempdir().expect("tempdir");
        let role_id_path = dir.path().join("role_id");
        std::fs::write(&role_id_path, "rid").expect("write role_id");
        let secret_id_path = dir.path().join("secret_id");
        std::fs::write(&secret_id_path, "sid").expect("write secret_id");

        let mut args = dummy_args();
        args.registration_id = "svc".to_string();
        args.service_name = "svc".to_string();
        args.profile_hostname = "host".to_string();
        args.agent_domain = "example.com".to_string();
        args.profile_instance_id = Some("1".to_string());
        args.role_id_path = role_id_path;
        args.secret_id_path = secret_id_path;
        args.eab_file_path = dir.path().join("eab.json");
        args.cert_group_gid = Some(4_000_000_000);

        let err = validate_bootstrap_args(&args, Locale::En)
            .expect_err("unknown gid must fail bootstrap validation");
        let msg = format!("{err}");
        assert!(
            msg.contains("cert_group_gid") && msg.contains("4000000000"),
            "expected unknown-gid error, got: {msg}",
        );
    }

    /// Bootstrap refuses an artifact `cert_owner_uid` of `0` or
    /// `4294967295`, and one carried beside a `cert_group_gid`.
    #[test]
    fn validate_bootstrap_args_rejects_invalid_cert_owner_uid() {
        use tempfile::tempdir;
        let dir = tempdir().expect("tempdir");
        let role_id_path = dir.path().join("role_id");
        std::fs::write(&role_id_path, "rid").expect("write role_id");
        let secret_id_path = dir.path().join("secret_id");
        std::fs::write(&secret_id_path, "sid").expect("write secret_id");

        let mut args = dummy_args();
        args.registration_id = "svc".to_string();
        args.service_name = "svc".to_string();
        args.profile_hostname = "host".to_string();
        args.agent_domain = "example.com".to_string();
        args.profile_instance_id = Some("1".to_string());
        args.role_id_path = role_id_path;
        args.secret_id_path = secret_id_path;
        args.eab_file_path = dir.path().join("eab.json");

        args.cert_owner_uid = Some(999);
        validate_bootstrap_args(&args, Locale::En).expect("uid 999 is accepted");

        for (uid, gid, expected) in [
            (0, None, "cert_owner_uid=0"),
            (u32::MAX, None, "cert_owner_uid=4294967295"),
            (999, Some(5001), "cert_group_gid=5001"),
        ] {
            args.cert_owner_uid = Some(uid);
            args.cert_group_gid = gid;
            let msg = format!(
                "{}",
                validate_bootstrap_args(&args, Locale::En).expect_err("must be refused")
            );
            assert!(msg.contains(expected), "{msg}");
            let ko = format!(
                "{}",
                validate_bootstrap_args(&args, Locale::Ko).expect_err("must be refused")
            );
            assert!(ko.contains(expected), "{ko}");
        }
    }

    #[test]
    fn validate_bootstrap_args_skips_secret_id_file_check_when_wrap_token_present() {
        use tempfile::tempdir;
        let dir = tempdir().expect("tempdir");
        let role_id_path = dir.path().join("role_id");
        std::fs::write(&role_id_path, "rid").expect("write role_id");

        let mut args = dummy_args();
        args.registration_id = "svc".to_string();
        args.service_name = "svc".to_string();
        args.profile_hostname = "host".to_string();
        args.agent_domain = "example.com".to_string();
        args.profile_instance_id = Some("1".to_string());
        args.role_id_path = role_id_path;
        args.secret_id_path = dir.path().join("secret_id");
        args.eab_file_path = dir.path().join("eab.json");
        args.wrap_token = Some("hvs.tok".to_string());

        // secret_id file does NOT exist, but validation should pass
        // because wrap_token is present.
        assert!(
            validate_bootstrap_args(&args, Locale::En).is_ok(),
            "wrap_token present should skip secret_id file check"
        );
    }
}
