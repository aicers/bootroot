use std::ffi::{OsStr, OsString};
use std::io::IsTerminal;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::Duration;

use anyhow::{Context, Result};
use bootroot::db::POSTGRES_HOST_PORT_ENV;
use bootroot::fs_util::SecretsTree;
use bootroot::host_port::{
    HTTP01_ADMIN_HOST_PORT_ENV, OPENBAO_HOST_PORT_ENV, STEPCA_HOST_PORT_ENV,
    resolve_http01_admin_host_port_with_env, resolve_openbao_host_port_with_env,
    resolve_stepca_host_port_with_env,
};
use bootroot::input_validation::{validate_dns_label, validate_domain_name};
use bootroot::openbao::OpenBaoClient;
use bootroot::registrar::internal::INTERNAL_DIR;

use crate::cli::args::{InfraInstallArgs, InfraUpArgs};
use crate::commands::compose_overrides::{self, ComposeOverride};
use crate::commands::compose_project::{
    ComposeIdentity, ComposeInvocation, DOCKER_BIN, INSTANCE_NAME_ENV_KEY,
    resolve_recorded_instance_name, validate_instance_name,
};
use crate::commands::constants::RESPONDER_SERVICE_NAME;
use crate::commands::container_user::{
    OPENBAO_USER_ENV_KEY, POSTGRES_USER_ENV_KEY, UserServer, exported_user, install_user_with_env,
    recorded_user,
};
use crate::commands::dns_alias::replay_dns_aliases;
use crate::commands::dotenv::write_dotenv;
use crate::commands::guardrails::{
    client_url_from_bind_addr, ensure_all_services_localhost_binding, is_loopback_bind,
    is_wildcard_bind, reject_advertise_addr_for_specific_bind,
    reject_http01_admin_advertise_addr_for_specific_bind,
    reject_stepca_advertise_addr_for_specific_bind, validate_http01_admin_advertise_addr,
    validate_http01_admin_bind, validate_http01_admin_tls, validate_http01_override_binding,
    validate_http01_override_scope, validate_openbao_advertise_addr, validate_openbao_bind,
    validate_openbao_override_binding, validate_openbao_override_scope, validate_openbao_tls,
    validate_postgres_tls_override_scope, validate_stepca_advertise_addr, validate_stepca_bind,
    validate_stepca_override_binding, validate_stepca_override_scope,
    write_http01_exposed_override, write_openbao_exposed_override, write_stepca_exposed_override,
};
use crate::commands::init::{
    ComposeServices, DEFAULT_KV_MOUNT, HTTP01_ADMIN_INFRA_CERT_KEY, OPENBAO_INFRA_CERT_KEY,
    OpenBaoAuditDevice, compose_has_postgres, compose_has_responder, compose_has_stepca,
    compose_up_reaches_service, hand_over_openbao_tls_key, hand_over_postgres_tls_key,
    sync_openbao_audit_device,
};
use crate::commands::openbao_unseal::{
    prompt_unseal_keys_interactive, read_unseal_keys_from_file, read_unseal_keys_in,
};
use crate::commands::openbao_url::effective_openbao_url;
use crate::i18n::Messages;
use crate::state::{RegistrarEndpointState, StateFile};
use crate::state_lock::StateLock;

const DEFAULT_GRAFANA_ADMIN_PASSWORD: &str = "admin";
/// The compose service whose audit device follows the audit override.
const OPENBAO_SERVICE: &str = "openbao";
// Keep in sync with docker-compose.yml POSTGRES_USER / POSTGRES_DB.
const DEFAULT_POSTGRES_USER: &str = "step";
const DEFAULT_POSTGRES_DB: &str = "stepca";
const UNSEAL_KEYS_PATH: &str = "secrets/openbao/unseal-keys.txt";
/// `.env` key that pins the uid/gid the step-ca container runs as. Both
/// compose files interpolate it as `${BOOTROOT_STEPCA_USER:-1000:1000}`,
/// so an unset value falls back to the image's built-in non-root `step`
/// user. `infra install` / `infra up` keep it equal to the `secrets/`
/// owner so the container can read its own key material.
const STEPCA_USER_ENV_KEY: &str = "BOOTROOT_STEPCA_USER";
/// Container-side ports the shipped compose files publish each core
/// service's host port to.  `docker compose port` is asked about these
/// to learn whether the instance's own container already holds the
/// resolved host port.  `PostgreSQL`'s is [`bootroot::db::DB_COMPOSE_PORT`].
const OPENBAO_CONTAINER_PORT: u16 = 8200;
const STEPCA_CONTAINER_PORT: u16 = 9000;
const HTTP01_ADMIN_CONTAINER_PORT: u16 = 8080;
/// The only host address the base compose file publishes a core service
/// on, and so the only one `infra install`'s preflight binds.
const PREFLIGHT_HOST: &str = "127.0.0.1";

/// Total budget for the post-`docker compose up -d` wait that gives the
/// `OpenBao` listener time to bind before the unseal helpers issue their
/// first API call.  Docker reports the container `Started` as soon as
/// the entrypoint runs — for a TLS-enabled non-loopback bind (the
/// reinit-recovery path), several seconds typically elapse before the
/// kernel accepts a TCP connection on the published port.  Mirrors the
/// `OPENBAO_READY_ATTEMPTS * OPENBAO_READY_DELAY_SECS` budget used by
/// `scripts/impl/run-reinit-recovery.sh`'s `wait_for_openbao_listening`.
pub(crate) const OPENBAO_API_WAIT_ATTEMPTS: u32 = 60;
pub(crate) const OPENBAO_API_WAIT_DELAY: Duration = Duration::from_millis(500);
// Raft's election timeout is 15 seconds, so a node that has to wait one out
// after an unseal still fits in this budget.
const OPENBAO_ACTIVE_WAIT_BUDGET: Duration = Duration::from_secs(60);
const OPENBAO_ACTIVE_WAIT_DELAY: Duration = Duration::from_millis(250);

/// Assembles the `docker compose up` argv for `infra install`.
///
/// When `no_build` is `false` (the default), the command builds the
/// local images that define a build context (`--build`), preserving the
/// fresh-clone developer experience; prebuilt images such as step-ca are
/// pulled rather than built.
/// When `no_build` is `true`, it passes `--no-build --pull never` so a
/// pre-loaded image is used exactly as-is and the command fails loudly
/// when a tagged image is absent — the semantics an air-gapped install
/// needs. `--no-build` alone only suppresses building; for an image-only
/// service (as in the deploy compose) Compose's default `missing` pull
/// policy would still fetch an absent image from a registry, which both
/// reaches the network under an air-gapped install and would silently
/// substitute a registry image for the preloaded/release payload. Plain
/// `up` (no `--no-build`) would instead silently build a missing image.
fn build_compose_up_invocation(
    identity: &ComposeIdentity,
    compose_str: &str,
    no_build: bool,
    svc_refs: &[&str],
) -> ComposeInvocation {
    let mut tail: Vec<&str> = vec!["up"];
    if no_build {
        tail.extend(["--no-build", "--pull", "never"]);
    } else {
        tail.push("--build");
    }
    tail.push("-d");
    tail.extend(svc_refs);
    identity.compose(&[compose_str], None, &tail)
}

/// The compose files one `infra up` puts on the command line, before
/// they are ordered.
struct UpComposeOverrides<'a> {
    compose_file: &'a str,
    /// The `OpenBao` exposed-port override, rewriting `ports:`.
    openbao: Option<&'a str>,
    /// The `OpenBao` audit override, rewriting `volumes:`.
    audit: Option<&'a str>,
    responder_config: Option<&'a str>,
    http01: Option<&'a str>,
    stepca: Option<&'a str>,
    /// The `PostgreSQL` TLS override `init` wrote, rewriting `command:`
    /// and adding mounts.
    postgres_tls: Option<&'a str>,
}

/// Orders the `-f` arguments of an `infra up`.
///
/// The first three are pinned and shared with the `init` recreate: base
/// compose file, then the `OpenBao` exposed-port override when there is
/// one, then the audit override. Those two rewrite different attributes
/// of the same service — `ports:` and `volumes:` — so they compose
/// without interacting, and the merged service keeps both the intended
/// host port publication and the audit bind mount.
///
/// The responder's rendered config is mounted before its exposed-port
/// override, so a recreated container starts on the deployment's HMAC
/// and, when HTTP-01 admin TLS is on, with TLS active.
///
/// The `PostgreSQL` TLS override comes last; it touches no other
/// service, so a recreated `PostgreSQL` keeps serving TLS only.
fn up_compose_files<'a>(overrides: &UpComposeOverrides<'a>) -> Vec<&'a str> {
    let mut files: Vec<&str> = vec![overrides.compose_file];
    files.extend(
        [
            overrides.openbao,
            overrides.audit,
            overrides.responder_config,
            overrides.http01,
            overrides.stepca,
            overrides.postgres_tls,
        ]
        .into_iter()
        .flatten(),
    );
    files
}

/// The compose files `infra up` would pass for a recreate of step-ca
/// alone: the base compose file and, when one is given, the step-ca
/// exposed-port override, in the place [`up_compose_files`] gives it.
///
/// A full rotation recreating step-ca uses this, so a `--stepca-bind`
/// publication survives the recreate rather than falling back to the
/// base file's loopback one.
pub(crate) fn stepca_up_compose_files<'a>(
    compose_file: &'a str,
    stepca_override: Option<&'a str>,
) -> Vec<&'a str> {
    up_compose_files(&UpComposeOverrides {
        compose_file,
        openbao: None,
        audit: None,
        responder_config: None,
        http01: None,
        stepca: stepca_override,
        postgres_tls: None,
    })
}

/// Returns the project a compose file defines, as `docker compose config
/// --format json` prints it; see [`read_compose_config`].
pub(crate) type ReadComposeConfig<'a> = dyn Fn(&Path) -> Result<String> + 'a;

/// Sets `openbao.hcl`'s audit device for a `docker compose up` of
/// `services` against `compose_file`, before that invocation runs.
///
/// The store-backed `file` device when the invocation includes the audit
/// override, passed as `audit_override`, and the `stdout` device
/// otherwise. Does nothing when the invocation does not bring up
/// `openbao`, neither by name nor as a dependency of a listed service:
/// that `up` leaves the running container, and the configuration it
/// loaded, alone.
///
/// Unless `services` names `openbao`, whether the invocation reaches it
/// is read from the project as Compose itself resolves it, which
/// `read_config` returns: [`read_compose_config`] in production, a
/// fixture in tests.
///
/// # Errors
///
/// Returns an error when `read_config` fails or returns no readable
/// project, when a service on the way depends on a name that leaves
/// unknown whether the invocation reaches `openbao`, or when
/// [`sync_openbao_audit_device`] refuses or fails to write `openbao.hcl`.
pub(crate) fn sync_openbao_audit_device_for_up(
    compose_file: &Path,
    services: &[String],
    audit_override: Option<&Path>,
    read_config: &ReadComposeConfig<'_>,
    messages: &Messages,
) -> Result<()> {
    let reaches_openbao = services.iter().any(|service| service == OPENBAO_SERVICE) || {
        let compose_path = compose_file.display().to_string();
        let config = ComposeServices::from_config_json(&read_config(compose_file)?)
            .with_context(|| messages.error_compose_config_unreadable(&compose_path))?;
        compose_up_reaches_service(&config, services, OPENBAO_SERVICE).map_err(|unresolved| {
            anyhow::anyhow!(
                messages.error_compose_dependencies_unresolved(&compose_path, &unresolved.service)
            )
        })?
    };
    if !reaches_openbao {
        return Ok(());
    }
    sync_openbao_audit_device(
        &crate::commands::compose_file::compose_file_dir(compose_file),
        OpenBaoAuditDevice::for_audit_override(audit_override.is_some()),
        messages,
    )
}

/// Returns `docker compose config --no-interpolate --format json` of
/// `compose_file`: its services with every dependency Compose derives,
/// implicit ones included, normalized into `depends_on`.
///
/// The command reads the compose file and starts nothing. It runs
/// without interpolation, so the variables the `up` itself is handed —
/// `GRAFANA_ADMIN_PASSWORD` and the like — need not be supplied here,
/// and the dependency graph it prints does not depend on the identity it
/// is scoped to.
///
/// # Errors
///
/// Returns an error when the compose identity cannot be resolved or
/// `docker compose config` cannot be run or exits unsuccessfully, for
/// example on an invalid compose file.
pub(crate) fn read_compose_config(compose_file: &Path, messages: &Messages) -> Result<String> {
    let identity = ComposeIdentity::resolve(compose_file, None, messages)?;
    docker_compose_output(
        compose_file,
        &identity,
        None,
        &["config", "--no-interpolate", "--format", "json"],
        messages,
    )
}

/// What `infra up` finds at the auto-detected unseal-key location when no
/// `--openbao-unseal-from-file` is given.
enum DefaultUnsealKeys {
    /// The file exists and is read by name later (path-based mode).
    File(PathBuf),
    /// The keys, already read through the rooted handle.
    Keys(Vec<String>),
    /// No file there, so `infra up` falls through to the interactive unseal.
    Absent,
}

/// Looks for the saved unseal keys at `compose_dir/secrets/openbao/unseal-keys.txt`.
///
/// Over a rooted handle the file is read through it, so a link at any
/// level is refused rather than followed and its target never reaches the
/// unseal endpoint; otherwise the file is probed by name as before.
fn detect_default_unseal_keys(
    compose_dir: &Path,
    tree: Option<&SecretsTree>,
    messages: &Messages,
) -> Result<DefaultUnsealKeys> {
    let default_path = compose_dir.join(UNSEAL_KEYS_PATH);
    if let Some(tree) = tree.filter(|tree| tree.is_rooted()) {
        return Ok(read_unseal_keys_in(tree, &default_path, messages)?
            .map_or(DefaultUnsealKeys::Absent, DefaultUnsealKeys::Keys));
    }
    Ok(if default_path.exists() {
        DefaultUnsealKeys::File(default_path)
    } else {
        DefaultUnsealKeys::Absent
    })
}

/// Opens the handle on `compose_dir/secrets` and runs
/// [`detect_default_unseal_keys`] through it, on a blocking thread, since
/// both block.
///
/// As root over a `secrets/` another account owns, the auto-detected file
/// is read through the handle instead of probed and read by name: absent
/// falls through to the interactive unseal, and any other failure, a link
/// included, stops `infra up`.
async fn detect_default_unseal_keys_blocking(
    compose_dir: &Path,
    messages: &Messages,
) -> Result<DefaultUnsealKeys> {
    let compose_dir = compose_dir.to_path_buf();
    let messages = messages.clone();
    tokio::task::spawn_blocking(move || {
        let tree = match SecretsTree::open(&compose_dir.join("secrets")) {
            Ok(tree) => Some(tree),
            // Only root reads through the handle, and root opens any
            // directory; a non-root run that cannot open `secrets/` keeps
            // the probe, which answers "absent" for it as before.
            Err(_) if bootroot::fs_util::current_process_euid() != 0 => None,
            Err(err) => return Err(err),
        };
        detect_default_unseal_keys(&compose_dir, tree.as_ref(), &messages)
    })
    .await
    .context("unseal-key detection task panicked")?
}

/// Determines whether `infra install` runs the preliminary `docker compose
/// pull --ignore-pull-failures` before `up`.
///
/// The pull refreshes floating image tags from a registry, so it is skipped
/// when local archives were loaded (`loaded_archives > 0`). It is also
/// skipped whenever `--no-build` is set: that mode implements the air-gapped
/// contract and must never contact a registry, so an absent image fails the
/// install loudly at `up --pull never` rather than being silently fetched or
/// substituted for the preloaded release payload.
fn should_pull_before_up(loaded_archives: usize, no_build: bool) -> bool {
    loaded_archives == 0 && !no_build
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn run_infra_up(args: &InfraUpArgs, messages: &Messages) -> Result<()> {
    ensure_all_services_localhost_binding(&args.compose_file.compose_file, messages)?;

    // Check for stored OpenBao non-loopback bind intent.
    let compose_dir = args
        .compose_file
        .compose_file
        .parent()
        .unwrap_or(Path::new("."));
    // Every stack, not only one whose OpenBao TLS is validated below: the
    // entrypoint re-owns the raft volume to whatever uid Compose hands
    // it, so a malformed record, or an export Compose would prefer to it,
    // is refused before the first Docker call.  PostgreSQL's entrypoint
    // re-owns its data volume the same way.
    recorded_user(UserServer::OpenBao, compose_dir, messages)?;
    recorded_user(UserServer::Postgres, compose_dir, messages)?;
    let state_path = StateFile::default_path();
    let openbao_override = resolve_openbao_exposed_override(&state_path, compose_dir, messages)?;
    // This runs before even a Compose pull. Filesystem mode renders and
    // verifies the reserve phases here and refuses every result short of
    // enforced, so Docker cannot start OpenBao against an unmounted store.
    // The audit device in `openbao.hcl` is set to match whether the
    // override below is applied, before any Docker call too.
    // Blocking throughout (the override is read and republished through
    // the secrets tree handle, the store checked, `openbao.hcl` rewritten
    // and the Compose configuration read), so it runs on a blocking
    // thread.
    let audit_override = {
        let state_path = state_path.clone();
        let compose_file = args.compose_file.compose_file.clone();
        let agent_config = args.agent_config.clone();
        let services = args.services.clone();
        let messages = messages.clone();
        tokio::task::spawn_blocking(move || {
            crate::commands::audit_store::prepare_openbao_audit_for_infra_up(
                &state_path,
                &compose_file,
                agent_config.as_deref(),
                crate::commands::audit_store::production_uid(),
                &services,
                &|compose_file| read_compose_config(compose_file, &messages),
                &messages,
            )
        })
        .await
        .context("audit store preparation task panicked")??
    };
    // Skip responder overrides when the compose file does not declare
    // the responder service — a stored intent from a previous install
    // must not cause a hard failure against a custom compose file.
    let has_responder =
        compose_has_responder(&args.compose_file.compose_file, messages).unwrap_or(false);
    let responder_config_override = if has_responder {
        resolve_responder_compose_override(&state_path, compose_dir, messages)?
    } else {
        None
    };
    let http01_override = if has_responder {
        resolve_http01_exposed_override(&state_path, compose_dir, messages)?
    } else {
        None
    };
    // Skip the step-ca override when the compose file does not declare
    // the step-ca service — a stored intent from a previous install
    // must not cause a hard failure against a custom compose file.
    let stepca_override =
        if compose_has_stepca(&args.compose_file.compose_file, messages).unwrap_or(false) {
            resolve_stepca_exposed_override(&state_path, compose_dir, messages)?
        } else {
            None
        };
    // Without it Compose would see `PostgreSQL`'s configuration change
    // and recreate it without TLS, which step-ca's `verify-full`
    // connection then cannot reach.
    let postgres_tls_override = resolve_postgres_tls_override(
        &state_path,
        compose_dir,
        &args.compose_file.compose_file,
        messages,
    )?;
    if let Some(path) = postgres_tls_override.as_deref() {
        validate_postgres_tls_override_scope(path, messages)?;
    }

    // Derive the effective OpenBao URL.  When the non-loopback override
    // is active, OpenBao listens on the bind address with TLS, so the
    // default http://localhost:8200 no longer reaches it.  Otherwise
    // OpenBao is on loopback, where a configured host port moves it —
    // the unseal helpers below would talk to nothing without this.
    let effective_openbao_url = if openbao_override.is_some() {
        effective_openbao_url_from_state(&state_path).unwrap_or_else(|| args.openbao_url.clone())
    } else {
        crate::commands::openbao_url::effective_openbao_url(&args.openbao_url, compose_dir, None)
    };

    let loaded_archives = if let Some(dir) = args.image_archive_dir.as_deref() {
        load_local_images(dir, messages)?
    } else {
        0
    };

    // Keep the step-ca uid/gid variable in `.env` current before `up` reads
    // it, so an upgraded deployment whose `.env` predates this variable runs
    // step-ca as the `secrets/` owner rather than the 1000:1000
    // interpolation default. An operator who only ever runs `infra up` after
    // an upgrade converges without being told to edit `.env` by hand.
    if should_sweep_secrets_ownership(&args.services, &args.compose_file.compose_file, messages)? {
        let up_secrets_dir = resolve_effective_secrets_dir(&state_path, compose_dir)
            .unwrap_or_else(|| compose_dir.join("secrets"));
        upsert_stepca_user_env(&compose_dir.join(".env"), &up_secrets_dir, messages)?;
    }

    let compose_str = args.compose_file.compose_file.to_string_lossy();
    let svc_refs: Vec<&str> = args.services.iter().map(String::as_str).collect();
    // `infra up` has no identity flag of its own: the project and the
    // recorded instance both come from the `.env` beside the compose
    // file it was handed (the project additionally honours an exported
    // `COMPOSE_PROJECT_NAME`).
    let identity = ComposeIdentity::resolve(&args.compose_file.compose_file, None, messages)?;

    if loaded_archives == 0 {
        let mut pull_tail: Vec<&str> = vec!["pull", "--ignore-pull-failures"];
        pull_tail.extend(&svc_refs);
        let pull = identity.compose(&[&compose_str], None, &pull_tail);
        run_compose(&pull, "docker compose pull", messages)?;
    }

    let openbao_override_str = openbao_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let responder_config_override_str = responder_config_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let http01_override_str = http01_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let stepca_override_str = stepca_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let audit_override_str = audit_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let postgres_tls_override_str = postgres_tls_override
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let up_files = up_compose_files(&UpComposeOverrides {
        compose_file: &compose_str,
        openbao: openbao_override_str.as_deref(),
        audit: audit_override_str.as_deref(),
        responder_config: responder_config_override_str.as_deref(),
        http01: http01_override_str.as_deref(),
        stepca: stepca_override_str.as_deref(),
        postgres_tls: postgres_tls_override_str.as_deref(),
    });
    let mut up_tail: Vec<&str> = vec!["up", "-d"];
    up_tail.extend(&svc_refs);
    let up = identity.compose(&up_files, None, &up_tail);
    run_compose(&up, "docker compose up", messages)?;

    // Converge secrets ownership so an operator who upgrades and then only
    // ever runs `infra up` also repairs any root-owned CA material left by
    // an earlier rotation or manual init. Runs after `up` so the step-ca
    // server image it reuses already exists. step-ca now runs as the
    // secrets-directory owner, so a root-owned key it cannot read makes it
    // restart until this sweep re-owns the tree; `restart: always` then
    // brings it back before the readiness check below. On a tree whose
    // ownership is already correct the server stays up throughout.
    if should_sweep_secrets_ownership(&args.services, &args.compose_file.compose_file, messages)? {
        let sweep_secrets_dir = resolve_effective_secrets_dir(&state_path, compose_dir)
            .unwrap_or_else(|| compose_dir.join("secrets"));
        let image = resolve_stepca_image(&args.compose_file.compose_file, &identity, messages)?;
        sweep_secrets_ownership(&sweep_secrets_dir, &image, messages)?;
    }

    // Auto-detect unseal key file if not explicitly specified.
    // Resolve relative to the compose file directory so custom
    // --compose-file layouts work correctly.
    let compose_dir = args
        .compose_file
        .compose_file
        .parent()
        .unwrap_or(Path::new("."));
    let mut detected_keys = None;
    let unseal_file = match args.openbao_unseal_from_file.clone() {
        Some(path) => Some(path),
        None => match detect_default_unseal_keys_blocking(compose_dir, messages).await? {
            DefaultUnsealKeys::File(path) => Some(path),
            DefaultUnsealKeys::Keys(keys) => {
                detected_keys = Some(keys);
                None
            }
            DefaultUnsealKeys::Absent => None,
        },
    };
    // Resolve the secrets_dir from state when present so the unseal
    // helpers can anchor TLS trust on the step-ca root/intermediate
    // bundle.  Without this, the rustls client built by
    // `OpenBaoClient::new` rejects the step-ca-signed OpenBao server
    // cert with `UnknownIssuer` on the reinit-recovery path where
    // OpenBao listens on `https://<non-loopback>:8200`.
    let effective_secrets_dir = resolve_effective_secrets_dir(&state_path, compose_dir);
    let allowed = args.openbao_allow_classical_key_exchange
        || if state_path.exists() {
            StateFile::load(&state_path)?.openbao_allow_classical_key_exchange
        } else {
            false
        };
    if let Some(path) = unseal_file.as_deref() {
        println!("{}", messages.warning_openbao_unseal_from_file());
        let keys = read_unseal_keys_from_file(path, messages)?;
        auto_unseal_openbao(
            &keys,
            &effective_openbao_url,
            effective_secrets_dir.as_deref(),
            allowed,
            messages,
        )
        .await?;
    } else if let Some(keys) = detected_keys {
        println!("{}", messages.warning_openbao_unseal_from_file());
        auto_unseal_openbao(
            &keys,
            &effective_openbao_url,
            effective_secrets_dir.as_deref(),
            allowed,
            messages,
        )
        .await?;
    } else {
        // No key file found — check if OpenBao is sealed and prompt
        // interactively so `infra up` works without --openbao-unseal-from-file.
        maybe_interactive_unseal(
            &effective_openbao_url,
            effective_secrets_dir.as_deref(),
            allowed,
            messages,
        )
        .await?;
    }

    let readiness = collect_readiness(
        &args.compose_file.compose_file,
        &identity,
        None,
        &args.services,
        messages,
    )?;

    for entry in &readiness {
        let update_args = [
            "update",
            "--restart",
            &*args.restart_policy,
            &*entry.container_id,
        ];
        run_docker(&update_args, "docker update", messages)?;
    }

    print_readiness_summary(&readiness, messages);
    ensure_all_healthy(&readiness, messages)?;

    let state_path = StateFile::default_path();
    if state_path.exists()
        && let Ok(state) = StateFile::load(&state_path)
    {
        // The replay already prints its own per-alias lines; `infra up`
        // adds nothing to them, so the outcome is dropped.
        replay_dns_aliases(&state, &identity, messages)?;
    }

    println!("{}", messages.infra_up_completed());
    Ok(())
}

pub(crate) fn run_infra_install(args: &InfraInstallArgs, messages: &Messages) -> Result<()> {
    // Taken before the first read of `state.json` — the registrar
    // endpoint check below judges a request against what is recorded —
    // and held past the last of the intent writes. On a fresh directory
    // the state file does not exist yet and the lock file is created
    // beside where it will be.
    let state_lock = StateLock::acquire_blocking(&StateFile::default_path(), messages)?;
    run_infra_install_locked(args, &state_lock, messages)
}

/// [`run_infra_install`] under the state lock its caller holds.
#[allow(clippy::too_many_lines)]
fn run_infra_install_locked(
    args: &InfraInstallArgs,
    state_lock: &StateLock,
    messages: &Messages,
) -> Result<()> {
    // Validate the declared identity before anything is written: a
    // rejected name must leave no `.env` behind.
    if let Some(ref instance_name) = args.instance_name {
        validate_instance_name(instance_name, messages)?;
    }

    // The OpenBao user too: a malformed `--openbao-user`, a malformed
    // value an earlier install recorded, or an exported
    // `BOOTROOT_OPENBAO_USER` Docker Compose would prefer to either, is
    // refused before anything is written.
    let install_compose_dir = args
        .compose_file
        .compose_file
        .parent()
        .unwrap_or(Path::new("."));
    let openbao_user = install_user_with_env(
        UserServer::OpenBao,
        install_compose_dir,
        args.openbao_user.as_deref(),
        exported_user(UserServer::OpenBao).as_deref(),
        messages,
    )?;
    // Only a value given now is written and passed on, as for the
    // host-port flags: without the option a recorded value is kept.
    let openbao_user_flag = args
        .openbao_user
        .as_ref()
        .and(openbao_user)
        .map(|user| user.to_string());
    // And PostgreSQL's, the same way, under its own key.
    let postgres_user = install_user_with_env(
        UserServer::Postgres,
        install_compose_dir,
        args.postgres_user.as_deref(),
        exported_user(UserServer::Postgres).as_deref(),
        messages,
    )?;
    let postgres_user_flag = args
        .postgres_user
        .as_ref()
        .and(postgres_user)
        .map(|user| user.to_string());

    // The registrar endpoint predicate is checked before any work too:
    // a malformed value, or one that would re-target an endpoint already
    // recorded as enabled, must leave the host as it found it.  Clap has
    // already refused one flag without the other.
    let registrar_endpoint = match (
        args.registrar_endpoint_host.as_deref(),
        args.registrar_endpoint_domain.as_deref(),
    ) {
        (Some(host), Some(domain)) => {
            check_registrar_endpoint_request_to(
                &StateFile::default_path(),
                host,
                domain,
                messages,
            )?;
            Some((host, domain))
        }
        _ => None,
    };

    ensure_all_services_localhost_binding(&args.compose_file.compose_file, messages)?;

    // Validate and resolve OpenBao non-loopback bind intent.
    let openbao_bind = if let Some(ref bind_addr) = args.openbao_bind {
        validate_openbao_bind(bind_addr, args.openbao_bind_wildcard, messages)?;
        if is_loopback_bind(bind_addr) {
            reject_advertise_addr_for_specific_bind(
                bind_addr,
                args.openbao_advertise_addr.as_deref(),
                messages,
            )?;
            None
        } else {
            if !args.openbao_tls_required {
                anyhow::bail!(messages.error_openbao_bind_tls_flag_required());
            }
            if is_wildcard_bind(bind_addr) {
                match args.openbao_advertise_addr {
                    Some(ref addr) => validate_openbao_advertise_addr(addr, messages)?,
                    None => anyhow::bail!(messages.error_openbao_advertise_addr_required()),
                }
            } else {
                reject_advertise_addr_for_specific_bind(
                    bind_addr,
                    args.openbao_advertise_addr.as_deref(),
                    messages,
                )?;
            }
            Some(bind_addr.clone())
        }
    } else {
        None
    };

    // Reject --http01-admin-bind when the compose file lacks the
    // responder service — there is nothing to bind TLS to.
    if args.http01_admin_bind.is_some()
        && !compose_has_responder(&args.compose_file.compose_file, messages)?
    {
        anyhow::bail!(messages.error_http01_admin_bind_requires_responder());
    }

    // Validate and resolve HTTP-01 admin non-loopback bind intent.
    // Runs before any state writes so that a validation failure does not
    // leave behind partial OpenBao or HTTP-01 state.
    let http01_admin_bind = if let Some(ref bind_addr) = args.http01_admin_bind {
        validate_http01_admin_bind(bind_addr, args.http01_admin_bind_wildcard, messages)?;
        if is_loopback_bind(bind_addr) {
            reject_http01_admin_advertise_addr_for_specific_bind(
                bind_addr,
                args.http01_admin_advertise_addr.as_deref(),
                messages,
            )?;
            None
        } else {
            if !args.http01_admin_tls_required {
                anyhow::bail!(messages.error_http01_admin_bind_tls_flag_required());
            }
            if is_wildcard_bind(bind_addr) {
                match args.http01_admin_advertise_addr {
                    Some(ref addr) => validate_http01_admin_advertise_addr(addr, messages)?,
                    None => anyhow::bail!(messages.error_http01_admin_advertise_addr_required()),
                }
            } else {
                reject_http01_admin_advertise_addr_for_specific_bind(
                    bind_addr,
                    args.http01_admin_advertise_addr.as_deref(),
                    messages,
                )?;
            }
            Some(bind_addr.clone())
        }
    } else {
        None
    };

    // Reject --stepca-bind when the compose file lacks the step-ca
    // service — the generated override defines only
    // `services.step-ca.ports`, which cannot merge into a compose file
    // that never declares the service.
    if args.stepca_bind.is_some() && !compose_has_stepca(&args.compose_file.compose_file, messages)?
    {
        anyhow::bail!(messages.error_stepca_bind_requires_stepca());
    }

    // Validate and resolve step-ca non-loopback bind intent.  step-ca's
    // ACME directory already terminates TLS with the step-ca certificate,
    // so no TLS acknowledgement flag is required.
    let stepca_bind = if let Some(ref bind_addr) = args.stepca_bind {
        validate_stepca_bind(bind_addr, args.stepca_bind_wildcard, messages)?;
        if is_loopback_bind(bind_addr) {
            reject_stepca_advertise_addr_for_specific_bind(
                bind_addr,
                args.stepca_advertise_addr.as_deref(),
                messages,
            )?;
            None
        } else {
            if is_wildcard_bind(bind_addr) {
                match args.stepca_advertise_addr {
                    Some(ref addr) => validate_stepca_advertise_addr(addr, messages)?,
                    None => anyhow::bail!(messages.error_stepca_advertise_addr_required()),
                }
            } else {
                reject_stepca_advertise_addr_for_specific_bind(
                    bind_addr,
                    args.stepca_advertise_addr.as_deref(),
                    messages,
                )?;
            }
            Some(bind_addr.clone())
        }
    } else {
        None
    };

    // --- All input validation is complete; begin side-effects. ---

    // Docker Compose resolves relative bind-mount paths (e.g. ./secrets)
    // from the compose file's parent directory, not the process cwd.
    // Create directories there so Docker does not auto-create them as root.
    let compose_dir = args
        .compose_file
        .compose_file
        .parent()
        .unwrap_or(Path::new("."));
    let secrets_dir = compose_dir.join("secrets");
    let certs_dir = compose_dir.join("certs");
    for dir in [&secrets_dir, &certs_dir] {
        if !dir.exists() {
            std::fs::create_dir_all(dir)
                .with_context(|| messages.error_write_file_failed(&dir.display().to_string()))?;
        }
    }
    println!("{}", messages.infra_install_dirs_created());
    // Refused before the exposure overrides below are written: a
    // `secrets/` that resolves to the compose directory or above it would
    // put them inside the tree step-ca mounts read-write.
    compose_overrides::refuse_inside_secrets(compose_dir, &secrets_dir, messages)?;

    // Resolve the host-side published ports once: the preflight binds
    // them, the `.env` upsert and the compose subprocess environment
    // below propagate the flag-supplied ones, and the OpenBao port
    // decides the endpoint recorded in `state.json`.
    let host_ports = HostPorts::resolve(args, compose_dir);
    let host_port_entries = host_port_flag_entries(args);
    // The install-time OpenBao endpoint.  `infra install` always brings
    // OpenBao up on loopback (any `--openbao-bind` override is deferred
    // to `infra up` / `init`), so only the host port moves here.
    let openbao_url = effective_openbao_url(&args.openbao_url, compose_dir, args.openbao_host_port);

    // Generate compose override and persist bind intent when the operator
    // opts into a non-loopback OpenBao address.  The override is NOT
    // applied yet — OpenBao starts on 127.0.0.1:8200 as usual.  The
    // override is first applied by `bootroot init` / `infra up` after
    // TLS is validated.
    if let Some(ref bind_addr) = openbao_bind {
        write_openbao_exposed_override(compose_dir, bind_addr, messages)?;
        save_openbao_bind_intent(
            state_lock,
            compose_dir,
            bind_addr,
            args.openbao_advertise_addr.as_deref(),
            &openbao_url,
            messages,
        )?;
        println!("{}", messages.info_openbao_bind_intent_recorded(bind_addr));
    } else {
        clear_openbao_bind_intent(state_lock, compose_dir, &openbao_url, messages)?;
    }

    if let Some(ref bind_addr) = http01_admin_bind {
        write_http01_exposed_override(compose_dir, bind_addr, messages)?;
        save_http01_admin_bind_intent(
            state_lock,
            compose_dir,
            bind_addr,
            args.http01_admin_advertise_addr.as_deref(),
            &openbao_url,
            messages,
        )?;
        println!(
            "{}",
            messages.info_http01_admin_bind_intent_recorded(bind_addr)
        );
    } else {
        clear_http01_admin_bind_intent(state_lock, compose_dir, messages)?;
    }

    if let Some(ref bind_addr) = stepca_bind {
        write_stepca_exposed_override(compose_dir, bind_addr, messages)?;
        save_stepca_bind_intent(
            state_lock,
            bind_addr,
            args.stepca_advertise_addr.as_deref(),
            &openbao_url,
            messages,
        )?;
        println!("{}", messages.info_stepca_bind_intent_recorded(bind_addr));
    } else {
        clear_stepca_bind_intent(state_lock, compose_dir, messages)?;
    }

    // Recorded, never cleared: without the flags the predicate `init`
    // and `reinit` carry through is left as it is, unlike the bind
    // intents above.
    if let Some((host, domain)) = registrar_endpoint {
        save_registrar_endpoint_predicate_to(
            &StateFile::default_path(),
            host,
            domain,
            &openbao_url,
            messages,
        )?;
        println!(
            "{}",
            messages.info_registrar_endpoint_recorded(host, domain)
        );
    }

    // A host-port-derived endpoint has to reach a pre-existing
    // `state.json` even when none of the intent writers above rewrote
    // it.  Gated on the derivation actually having fired so an
    // operator-supplied `--openbao-url` is never persisted where it
    // would not have been before.
    if openbao_url != args.openbao_url {
        sync_state_openbao_url_to(&StateFile::default_path(), &openbao_url, messages)?;
    }

    // Docker Compose reads .env from the compose file's directory.
    let env_path = compose_dir.join(".env");
    // step-ca runs as the `secrets/` owner; pin that uid/gid so a mount
    // owned by a non-default uid is readable. `secrets_dir` was just
    // created (or already existed) above, so its owner is the intended one.
    let stepca_user = stepca_user_from_secrets_dir(&secrets_dir, messages)?;
    // The identity this install records.  Deliberately resolved before
    // the `.env` write and independently of `COMPOSE_PROJECT_NAME`: that
    // override selects the project for one invocation and is never an
    // identity, so an install run under one still records what it would
    // have recorded without it.
    let instance_name =
        resolve_recorded_instance_name(compose_dir, args.instance_name.as_deref(), messages)?;
    write_install_dotenv(
        &env_path,
        &stepca_user,
        &instance_name,
        &host_port_entries,
        openbao_user_flag.as_deref(),
        postgres_user_flag.as_deref(),
        messages,
    )?;

    // The identity this install acts on.  For the project an exported
    // `COMPOSE_PROJECT_NAME` wins, then the declared identity, then the
    // identity just recorded in `.env` — so a harness that exports the
    // variable gets its own throwaway project while `.env` keeps the
    // durable identity every container is named after, and the two are
    // free to be different strings.  That is what lets a run declare a
    // length-bounded `--instance-name` and still scope itself to a
    // project derived separately, past the instance-name limit.
    //
    // Resolved before the port preflight so the preflight asks Compose
    // about the very project `docker compose up` brings up.
    let identity = ComposeIdentity::resolve(
        &args.compose_file.compose_file,
        args.instance_name.as_deref(),
        messages,
    )?;

    // Pre-bind the host-side ports the active compose stack will publish
    // so that a collision aborts before `docker compose up` half-creates
    // containers (the §4a half-up state). The flag wins over .env and
    // the process env for postgres.
    //
    // `infra install` always invokes `docker compose up` with the base
    // compose file only — the openbao / http01 / step-ca override files
    // written above are NOT applied here (`infra up` / `init` are the
    // first commands to layer them in).  So even when `--openbao-bind` /
    // `--http01-admin-bind` / `--stepca-bind` is set, the install-time
    // bind is still on 127.0.0.1; the preflight must check those
    // localhost ports regardless of whether an override intent was
    // recorded.
    //
    // A port the instance's own running container already publishes for
    // that service is left to `docker compose up`, which reuses or
    // recreates the container and so frees and re-takes the port itself:
    // that is what lets `infra install` run again over its own stack.
    // The query goes to the same project the `up` below acts on.
    let published_address = |service: &str, container_port: u16| {
        docker_compose_output(
            &args.compose_file.compose_file,
            &identity,
            None,
            &["port", service, &container_port.to_string()],
            messages,
        )
    };
    // Each recognised port is announced as it is recognised, so a later
    // port that is refused does not swallow the lines for earlier ones.
    preflight_compose_published_ports(
        &args.services,
        host_ports,
        &published_address,
        &mut |service, port| {
            println!(
                "{}",
                messages.infra_install_port_held_by_own_container(port, service)
            );
        },
    )?;

    // The base-only `up` below never carries the audit override, so
    // OpenBao audits through the `stdout` device. On an initialised
    // registrar endpoint host this drops the store bind, and the
    // store-backed `file` device would start with no directory and leave
    // OpenBao sealed.
    sync_openbao_audit_device_for_up(
        &args.compose_file.compose_file,
        &args.services,
        None,
        &|compose_file| read_compose_config(compose_file, messages),
        messages,
    )?;

    // Load local images or pull + build.
    let loaded_archives = if let Some(dir) = args.image_archive_dir.as_deref() {
        load_local_images(dir, messages)?
    } else {
        0
    };

    // An installed stack already has an OpenBao TLS key. When `.env` now
    // names an OpenBao user — given this time or recorded by an earlier
    // install — hand that key to it before `up` recreates OpenBao as that
    // uid, so adopting or changing the value does not leave the server in
    // front of a key it cannot read. No value or no key: nothing runs.
    hand_over_openbao_tls_key(compose_dir, &secrets_dir, Path::new(DOCKER_BIN), messages)?;
    // PostgreSQL's key likewise, for the user `BOOTROOT_POSTGRES_USER`
    // names, before `up` recreates PostgreSQL as that uid.
    hand_over_postgres_tls_key(compose_dir, &secrets_dir, Path::new(DOCKER_BIN), messages)?;

    let compose_str = args.compose_file.compose_file.to_string_lossy();
    let svc_refs: Vec<&str> = args.services.iter().map(String::as_str).collect();

    // Build the compose process environment.  When the operator passed a
    // `--*-host-port` flag, `--openbao-user` or `--postgres-user`, override
    // any inherited value of the matching variable for the compose
    // subprocess so the flag wins regardless of shell env (Docker Compose
    // otherwise prefers shell env over `.env`).
    let host_port_env_refs: Vec<(&str, &str)> = host_port_entries
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .chain(
            openbao_user_flag
                .as_deref()
                .map(|value| (OPENBAO_USER_ENV_KEY, value)),
        )
        .chain(
            postgres_user_flag
                .as_deref()
                .map(|value| (POSTGRES_USER_ENV_KEY, value)),
        )
        .collect();

    if should_pull_before_up(loaded_archives, args.no_build) {
        let mut pull_tail: Vec<&str> = vec!["pull", "--ignore-pull-failures"];
        pull_tail.extend(&svc_refs);
        let pull = identity.compose(&[&compose_str], None, &pull_tail);
        run_compose_with_env(&pull, &host_port_env_refs, "docker compose pull", messages)?;
    }

    // Default builds the only local image (bootroot-http01); step-ca is the
    // official prebuilt image and is pulled, not built. `--no-build` with
    // `--pull never` uses the pre-loaded images exactly as-is for an
    // air-gapped install, never reaching a registry.
    let up = build_compose_up_invocation(&identity, &compose_str, args.no_build, &svc_refs);
    let up_label = if args.no_build {
        "docker compose up --no-build --pull never"
    } else {
        "docker compose up --build"
    };
    run_compose_with_env(&up, &host_port_env_refs, up_label, messages)?;

    // Converge secrets ownership before returning so the stack this
    // command brings up has no root-owned CA material left by an earlier
    // rotation or manual init. Runs after `up` so the step-ca server
    // image it reuses exists (pulled by `up`, or loaded from the archive
    // on the air-gapped path).
    if should_sweep_secrets_ownership(&args.services, &args.compose_file.compose_file, messages)? {
        let image = resolve_stepca_image(&args.compose_file.compose_file, &identity, messages)?;
        sweep_secrets_ownership(&secrets_dir, &image, messages)?;
    }

    // Collect readiness but skip step-ca (it has no config yet).
    let prereq_services: Vec<String> = args
        .services
        .iter()
        .filter(|s| s.as_str() != "step-ca")
        .cloned()
        .collect();
    let readiness = collect_readiness(
        &args.compose_file.compose_file,
        &identity,
        None,
        &prereq_services,
        messages,
    )?;

    for entry in &readiness {
        let update_args = [
            "update",
            "--restart",
            &*args.restart_policy,
            &*entry.container_id,
        ];
        run_docker(&update_args, "docker update", messages)?;
    }

    // Also set restart policy for step-ca if it's in the service list.
    if args.services.iter().any(|s| s == "step-ca") {
        let stepca_services = vec!["step-ca".to_string()];
        if let Ok(stepca_readiness) = collect_readiness(
            &args.compose_file.compose_file,
            &identity,
            None,
            &stepca_services,
            messages,
        ) {
            for entry in &stepca_readiness {
                let update_args = [
                    "update",
                    "--restart",
                    &*args.restart_policy,
                    &*entry.container_id,
                ];
                let _ = run_docker(&update_args, "docker update", messages);
            }
        }
    }

    print_readiness_summary(&readiness, messages);
    ensure_all_healthy(&readiness, messages)?;
    println!("{}", messages.infra_install_stepca_not_checked());

    println!("{}", messages.infra_install_completed());
    Ok(())
}

/// Mount point for the secrets directory inside the ownership-sweep
/// container. Only the host secrets directory is mounted here — nothing
/// else in the tree is reachable from inside the sweep.
const OWNERSHIP_SWEEP_MOUNT: &str = "/secrets";

/// Builds the list of paths, inside the sweep container, the `chown`
/// recurses over: every immediate entry below `secrets/` except the
/// bootroot-internal directory and a rotation's retired registrar client
/// pair.
///
/// The sweep exists to repair CA material a `--user root` step helper
/// left root-owned, so that step-ca and the `OpenBao` Agent sidecars —
/// all of which run as the owner of `secrets/` — can read it again. The
/// bootroot-internal directory is the one subtree where root ownership
/// is the intended end state rather than the damage: its five protected
/// files are published `root:root` `0600` on purpose, no container
/// mounts or reads them, and a recursive sweep over the whole tree would
/// hand the leaf's private key, the ACME account key and the agent
/// config carrying the trust pins straight back to the invoking user on
/// the next `infra up` — without any protected publication having run.
///
/// Excluded as a whole directory rather than by naming the five files:
/// everything beside them under that directory is either a copy of them
/// (the `.prior` snapshot a publication holds) or material only a
/// root-run bootroot writes and reads (the staging leaf, the private CA
/// bundle). None of it is what the sweep repairs, and a seventh name
/// added there later inherits the exclusion instead of silently falling
/// out of it.
///
/// The retired registrar client pair a full CA rotation preserves on a
/// registrar endpoint host, and its staging directory, are held back for
/// the same reason: root-owned by policy, holding the private key of the
/// identity the endpoint trusts, and read by nothing but a root-run
/// rotation.
///
/// Enumerating host-side and passing explicit operands, rather than
/// masking the directory inside the container, is deliberate: a mistake
/// here sweeps *less* than intended, never more.
fn ownership_sweep_targets(secrets_dir: &Path, messages: &Messages) -> Result<Vec<PathBuf>> {
    let mount = Path::new(OWNERSHIP_SWEEP_MOUNT);
    let entries = std::fs::read_dir(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    let mut targets = Vec::new();
    for entry in entries {
        let name = entry
            .with_context(|| {
                messages.error_resolve_path_failed(&secrets_dir.display().to_string())
            })?
            .file_name();
        if [
            INTERNAL_DIR,
            crate::commands::rotate::REGISTRAR_CLIENT_RETIRED_DIR,
            crate::commands::rotate::REGISTRAR_CLIENT_RETIRED_STAGING_DIR,
        ]
        .iter()
        .any(|held_back| name == OsStr::new(held_back))
        {
            continue;
        }
        targets.push(mount.join(name));
    }
    // Sorted so the argv is a function of the directory's contents
    // alone, not of the order the filesystem happened to return them in.
    targets.sort_unstable();
    Ok(targets)
}

/// Returns whether the secrets-ownership sweep should run for an `infra`
/// flow.
///
/// Gated on step-ca being genuinely in play: both requested via
/// `--services` and declared by the compose file. On a topology without
/// step-ca there is no CA material under `secrets/` to repair, and the
/// step-ca server image the sweep reuses does not exist there either, so
/// an ungated sweep would fail rather than merely no-op.
fn should_sweep_secrets_ownership(
    services: &[String],
    compose_file: &Path,
    messages: &Messages,
) -> Result<bool> {
    if !services.iter().any(|s| s == "step-ca") {
        return Ok(false);
    }
    compose_has_stepca(compose_file, messages)
}

/// Builds the `docker run` argv for the ownership sweep.
///
/// Kept pure so tests can assert it mounts ONLY the secrets directory,
/// uses `--no-dereference` so `chown -R` never follows a symlink out of
/// that mount, and recurses over the operands
/// [`ownership_sweep_targets`] chose rather than over the mount point
/// itself.
fn build_ownership_sweep_args(
    mount: &str,
    user_arg: &str,
    image: &str,
    targets: &[PathBuf],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "run",
        "--rm",
        // Intentional root: this container runs `chown`, NOT a `step`
        // subcommand. The `step` helpers must run as the secrets-directory
        // owner; this one needs root to repair files that a prior
        // `--user root` run (an old rotation or the pre-fix manual-init
        // example) left root-owned. A running bootroot process cannot
        // chown files it does not own, which is why the repair needs a
        // container at all. Do not "fix" this to a non-root user.
        "--user",
        "root",
        // Run `chown` directly instead of through the image's default
        // entrypoint. The `rotate` flows reuse the `STEP_CA_HELPER_IMAGE`
        // helper image here, whose entrypoint would otherwise print a
        // spurious "there is no ca.json config file" warning — the sweep
        // deliberately mounts only the secrets subtree, not `/home/step`.
        // Overriding the entrypoint keeps the sweep visibly just a scoped
        // `chown` container and off the step-ca init path.
        "--entrypoint",
        "chown",
        "-v",
        mount,
        image,
        "-R",
        // Change the symlink itself rather than its referent, so the
        // sweep never follows a link out of the mounted secrets tree.
        "--no-dereference",
        user_arg,
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    // The chown targets are the enumerated entries below the mount, not
    // the mount point itself: the bootroot-internal directory is
    // deliberately absent from them.
    args.extend(targets.iter().map(|t| t.clone().into_os_string()));
    args
}

/// Resolves the image the compose stack uses for its `step-ca` service by
/// inspecting the container Compose created for it.
///
/// Reusing exactly that image is what keeps the sweep from introducing
/// any image a flow did not already bring up: it is pulled by `up` on
/// the networked path and loaded from the archive on the air-gapped
/// path, and in both the sweep runs only after `up`, so the image
/// already exists.
///
/// `identity` is the one the caller just brought the stack up under, not
/// a freshly resolved one.  An install resolves its project and its
/// instance once and then rewrites `<compose dir>/.env` with the
/// instance it recorded, so a second resolution here would read inputs
/// the run has since changed and could probe a project `up` never
/// created — reporting step-ca as having no container.  Threading the
/// resolved identity through is what keeps every call in one invocation
/// addressing the same project and the same instance.
fn resolve_stepca_image(
    compose_file: &Path,
    identity: &ComposeIdentity,
    messages: &Messages,
) -> Result<String> {
    let container_id = docker_compose_output(
        compose_file,
        identity,
        None,
        &["ps", "-a", "-q", "step-ca"],
        messages,
    )?;
    let container_id = container_id.trim();
    if container_id.is_empty() {
        anyhow::bail!(messages.error_service_no_container("step-ca"));
    }
    let image = docker_output(
        &["inspect", "--format", "{{.Config.Image}}", container_id],
        messages,
    )?;
    Ok(image.trim().to_string())
}

/// Re-owns every entry under `secrets/` to the directory's own uid/gid
/// via a one-shot root container, repairing files a prior `--user root`
/// step helper (rotation or the documented manual init) left root-owned.
///
/// Every entry except the bootroot-internal directory, which
/// [`ownership_sweep_targets`] holds back: those files are root-owned by
/// policy rather than by accident, and sweeping them would undo the
/// invariant an endpoint-enabled `init` established. A tree that holds
/// nothing else runs no container at all.
///
/// This is the single intentional root container in the CA tooling: it
/// runs `chown`, so it needs root, whereas every `step` helper runs as
/// the secrets-directory owner. See [`build_ownership_sweep_args`] for
/// the scoping guarantees — it mounts only the secrets directory and does
/// not follow symlinks out of it. The sweep is a no-op on a tree whose
/// ownership is already correct.
///
/// `image` names the container image to run `chown` in. Callers pass an
/// image the flow already has on hand so the sweep introduces no new
/// dependency: the `infra` flows resolve the compose step-ca server image
/// (see [`resolve_stepca_image`]) after `up` has made it available, while
/// the `rotate` flows pass the same `STEP_CA_HELPER_IMAGE` their
/// `step` helpers already run.
pub(crate) fn sweep_secrets_ownership(
    secrets_dir: &Path,
    image: &str,
    messages: &Messages,
) -> Result<()> {
    let targets = ownership_sweep_targets(secrets_dir, messages)?;
    if targets.is_empty() {
        return Ok(());
    }
    let mount_root = std::fs::canonicalize(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    let mount = format!("{}:{OWNERSHIP_SWEEP_MOUNT}", mount_root.display());
    // Ownership follows the directory's own owner, never a fixed uid: the
    // host user and the OpenBao Agents share this directory.
    let meta = std::fs::metadata(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    let user_arg = format!("{}:{}", meta.uid(), meta.gid());
    let args = build_ownership_sweep_args(&mount, &user_arg, image, &targets);
    run_docker(&args, "docker secrets ownership sweep", messages)?;
    Ok(())
}

/// Resolves the `uid:gid` string step-ca must run as: the owner of the
/// `secrets/` directory. This matches the value the `OpenBao` Agent sidecars
/// and every `step` helper container already use, so all writers under
/// `secrets/` share one owner and the server can read what they render.
fn stepca_user_from_secrets_dir(secrets_dir: &Path, messages: &Messages) -> Result<String> {
    let meta = std::fs::metadata(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    Ok(format!("{}:{}", meta.uid(), meta.gid()))
}

/// Upserts `BOOTROOT_STEPCA_USER` into an existing compose `.env` so
/// step-ca runs as the `secrets/` owner on upgraded deployments.
///
/// A host that installed before this variable existed keeps an `.env` with
/// no uid entry; without the upsert compose falls back to the `1000:1000`
/// interpolation default and step-ca cannot read a `secrets/` owned by a
/// different uid. [`update_dotenv_key`](crate::commands::dotenv::update_dotenv_key)
/// rewrites the key in place and appends it when absent. A missing `.env`
/// is a no-op: `infra install` writes the value on first creation, and
/// `infra up` requires an `.env` for its other required variables anyway.
fn upsert_stepca_user_env(env_path: &Path, secrets_dir: &Path, messages: &Messages) -> Result<()> {
    if !env_path.exists() {
        return Ok(());
    }
    let user = stepca_user_from_secrets_dir(secrets_dir, messages)?;
    crate::commands::dotenv::update_dotenv_key(env_path, STEPCA_USER_ENV_KEY, &user, messages)
}

/// Aborts when `host:port` is already bound on the local machine. The
/// preflight closes the half-up state where `bootroot-openbao` is
/// running while postgres failed to bind, recovered today only by
/// `docker compose down` + `.env` edit + retry.
///
/// Implementation note: a successful TCP bind means the port was free
/// at this instant; a subsequent `docker compose up` could still race a
/// just-started peer. Acceptable: the diagnostic catches >99% of the
/// recurring symptom and offers an actionable recovery instead.
fn preflight_host_port(host: &str, port: u16, remediation: &str) -> Result<()> {
    let addr = format!("{host}:{port}");
    match std::net::TcpListener::bind(&addr) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(err) => {
            let pid_hint = best_effort_listening_pid(port)
                .map_or_else(Default::default, |hint| format!(" (listener: {hint})"));
            anyhow::bail!("host port {addr} is already in use ({err}){pid_hint}; {remediation}");
        }
    }
}

/// Carries the host-side published ports of the four core services, each
/// resolved with the precedence Docker Compose itself applies to the matching
/// `${*_HOST_PORT:-<default>}` interpolation in the compose file: the
/// `infra install` flag, else the process environment, else
/// `<compose_dir>/.env`, else the compile-time default.
#[derive(Debug, Clone, Copy)]
struct HostPorts {
    postgres: u16,
    openbao: u16,
    stepca: u16,
    http01_admin: u16,
}

/// The `*_HOST_PORT` variables [`HostPorts::resolve`] consults, read
/// from the invoking environment.
///
/// Read once at the composition root and passed down, so the resolution
/// below is steered by a value rather than by process-global state.
#[derive(Debug, Clone, Default)]
struct HostPortEnv {
    postgres: Option<String>,
    openbao: Option<String>,
    stepca: Option<String>,
    http01_admin: Option<String>,
}

impl HostPortEnv {
    fn from_process_env() -> Self {
        Self {
            postgres: std::env::var(POSTGRES_HOST_PORT_ENV).ok(),
            openbao: std::env::var(OPENBAO_HOST_PORT_ENV).ok(),
            stepca: std::env::var(STEPCA_HOST_PORT_ENV).ok(),
            http01_admin: std::env::var(HTTP01_ADMIN_HOST_PORT_ENV).ok(),
        }
    }
}

impl HostPorts {
    /// Resolves every core service's host-side published port for an
    /// `infra install` run.
    fn resolve(args: &InfraInstallArgs, compose_dir: &Path) -> Self {
        Self::resolve_with_env(args, compose_dir, &HostPortEnv::from_process_env())
    }

    /// [`HostPorts::resolve`] with the `*_HOST_PORT` variables supplied
    /// by the caller instead of read from the process environment.
    fn resolve_with_env(args: &InfraInstallArgs, compose_dir: &Path, env: &HostPortEnv) -> Self {
        Self {
            postgres: args.postgres_host_port.unwrap_or_else(|| {
                bootroot::db::resolve_postgres_host_port_with_env(
                    env.postgres.as_deref(),
                    compose_dir,
                )
            }),
            openbao: args.openbao_host_port.unwrap_or_else(|| {
                resolve_openbao_host_port_with_env(env.openbao.as_deref(), compose_dir)
            }),
            stepca: args.stepca_host_port.unwrap_or_else(|| {
                resolve_stepca_host_port_with_env(env.stepca.as_deref(), compose_dir)
            }),
            http01_admin: args.http01_admin_host_port.unwrap_or_else(|| {
                resolve_http01_admin_host_port_with_env(env.http01_admin.as_deref(), compose_dir)
            }),
        }
    }
}

/// Creates or updates the compose `.env` that `infra install` leaves
/// behind.
///
/// On an existing `.env` only the keys this command owns are upserted,
/// so operator-authored entries (and the `PostgreSQL` credentials a
/// previous install generated) survive untouched.  A fresh `.env` gets
/// the full set, including a newly generated `PostgreSQL` password.
///
/// `host_port_entries` carries only the host-port flags the operator
/// supplied — see [`host_port_flag_entries`]; an unset flag leaves the
/// variable absent so the compose interpolation default applies.
///
/// `instance_name` is the install's identity.  Both paths carry it, so
/// every later compose-driving command can read the project back from
/// the `.env` beside the compose file without a flag of its own.
///
/// `openbao_user` and `postgres_user` are the canonical `--openbao-user`
/// and `--postgres-user` values when each option was given. Like the
/// host-port flags each is upserted only then, so an install without the
/// option keeps a recorded `BOOTROOT_OPENBAO_USER` or
/// `BOOTROOT_POSTGRES_USER`.
fn write_install_dotenv(
    env_path: &Path,
    stepca_user: &str,
    instance_name: &str,
    host_port_entries: &[(&'static str, String)],
    openbao_user: Option<&str>,
    postgres_user: Option<&str>,
    messages: &Messages,
) -> Result<()> {
    let container_users = [
        (OPENBAO_USER_ENV_KEY, openbao_user),
        (POSTGRES_USER_ENV_KEY, postgres_user),
    ];
    if env_path.exists() {
        // Existing deployment: upsert the step-ca uid/gid so a host whose
        // `.env` predates this variable still runs step-ca as the `secrets/`
        // owner rather than the 1000:1000 interpolation default.
        crate::commands::dotenv::update_dotenv_key(
            env_path,
            STEPCA_USER_ENV_KEY,
            stepca_user,
            messages,
        )?;
        // Upsert rather than append so a re-run with `--instance-name`
        // rewrites the recorded identity instead of duplicating the key.
        crate::commands::dotenv::update_dotenv_key(
            env_path,
            INSTANCE_NAME_ENV_KEY,
            instance_name,
            messages,
        )?;
        for (key, value) in host_port_entries {
            crate::commands::dotenv::update_dotenv_key(env_path, key, value, messages)?;
        }
        for (key, value) in container_users {
            if let Some(value) = value {
                crate::commands::dotenv::update_dotenv_key(env_path, key, value, messages)?;
            }
        }
        return Ok(());
    }
    let postgres_password = bootroot::utils::generate_secret(32)
        .with_context(|| messages.error_generate_secret_failed())?;
    let mut entries: Vec<(&str, &str)> = vec![
        ("POSTGRES_USER", DEFAULT_POSTGRES_USER),
        ("POSTGRES_PASSWORD", &postgres_password),
        ("POSTGRES_DB", DEFAULT_POSTGRES_DB),
        ("GRAFANA_ADMIN_PASSWORD", DEFAULT_GRAFANA_ADMIN_PASSWORD),
        (STEPCA_USER_ENV_KEY, stepca_user),
        (INSTANCE_NAME_ENV_KEY, instance_name),
    ];
    entries.extend(
        host_port_entries
            .iter()
            .map(|(key, value)| (*key, value.as_str())),
    );
    entries.extend(
        container_users
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key, value))),
    );
    write_dotenv(env_path, &entries, messages)?;
    println!("{}", messages.infra_install_env_written());
    Ok(())
}

/// Returns the `(variable, value)` pairs for the host-port flags the
/// operator actually supplied.
///
/// The same list feeds both durable records of the choice: the `.env`
/// upsert Docker Compose reads on every later invocation, and the
/// environment of the `docker compose` subprocesses this install spawns
/// (where it must win over an inherited shell variable, which Compose
/// would otherwise prefer over `.env`).
fn host_port_flag_entries(args: &InfraInstallArgs) -> Vec<(&'static str, String)> {
    [
        (POSTGRES_HOST_PORT_ENV, args.postgres_host_port),
        (OPENBAO_HOST_PORT_ENV, args.openbao_host_port),
        (STEPCA_HOST_PORT_ENV, args.stepca_host_port),
        (HTTP01_ADMIN_HOST_PORT_ENV, args.http01_admin_host_port),
    ]
    .into_iter()
    .filter_map(|(key, port)| port.map(|port| (key, port.to_string())))
    .collect()
}

/// Builds the remediation sentence appended to a failed port pre-bind.
///
/// Names the concrete port plus both ways of moving it — the `.env`
/// variable and the `infra install` flag — so the operator does not have
/// to look either up.
fn host_port_remediation(port: u16, env_key: &str, flag: &str) -> String {
    format!("free port {port}, set {env_key}=<unused-port> in .env, or pass {flag} <unused-port>")
}

/// Pre-binds every host-side port the active compose stack will publish,
/// except those the instance's own running container already publishes,
/// which it leaves to `docker compose up` and reports to
/// `left_to_compose` as `(service, port)` the moment it recognises each.
/// Reporting as it goes, rather than returning the list, keeps the ports
/// already recognised visible when a later port is refused.
/// The bound services list is derived from `services` so a partial install
/// (e.g. `--services openbao`) only checks the ports it will actually
/// expose.
///
/// This is called only from `run_infra_install`, which always runs
/// `docker compose up` against the base `docker-compose.yml` only — the
/// openbao / http01 non-loopback override files are deliberately not
/// layered in until `infra up` / `init`.  So the install-time bind is
/// always on 127.0.0.1, and the preflight always checks the localhost
/// ports regardless of any recorded override intent.
///
/// `published_address` answers `docker compose port <service> <container
/// port>` for the install's own Compose project.  Only an answer of
/// exactly `127.0.0.1:<resolved port>` skips the bind — see
/// [`published_by_own_container`]; any other answer, or a failed query,
/// leaves the bind check in place, so a broken Docker never weakens the
/// preflight.
fn preflight_compose_published_ports(
    services: &[String],
    ports: HostPorts,
    published_address: &dyn Fn(&str, u16) -> Result<String>,
    left_to_compose: &mut dyn FnMut(&str, u16),
) -> Result<()> {
    // Every core service publishes its host port through a
    // `${*_HOST_PORT:-<default>}` interpolation, so the preflight binds
    // the *resolved* port rather than a constant. Adding a published
    // port to a core service requires a matching arm here.
    for service in services {
        let (port, container_port, env_key, flag) = match service.as_str() {
            "postgres" => (
                ports.postgres,
                bootroot::db::DB_COMPOSE_PORT,
                POSTGRES_HOST_PORT_ENV,
                "--postgres-host-port",
            ),
            "openbao" => (
                ports.openbao,
                OPENBAO_CONTAINER_PORT,
                OPENBAO_HOST_PORT_ENV,
                "--openbao-host-port",
            ),
            "step-ca" => (
                ports.stepca,
                STEPCA_CONTAINER_PORT,
                STEPCA_HOST_PORT_ENV,
                "--stepca-host-port",
            ),
            RESPONDER_SERVICE_NAME => (
                ports.http01_admin,
                HTTP01_ADMIN_CONTAINER_PORT,
                HTTP01_ADMIN_HOST_PORT_ENV,
                "--http01-admin-host-port",
            ),
            _ => continue,
        };
        if published_by_own_container(published_address(service, container_port), port) {
            left_to_compose(service, port);
            continue;
        }
        preflight_host_port(
            PREFLIGHT_HOST,
            port,
            &host_port_remediation(port, env_key, flag),
        )?;
    }
    Ok(())
}

/// Reports whether a `docker compose port` answer shows the instance's
/// own container publishing its service on exactly `127.0.0.1:<port>`.
///
/// A failed query (no running container, Docker unreachable), empty or
/// unparsable output, and any other address or port all report `false`,
/// so a port published on a wildcard bind (`0.0.0.0`) stays refused.
fn published_by_own_container(answer: Result<String>, port: u16) -> bool {
    answer.is_ok_and(|output| output.trim() == format!("{PREFLIGHT_HOST}:{port}"))
}

/// Best-effort lookup of the PID/command listening on `port`. Uses
/// `lsof` when available and silently returns `None` when not — the
/// hint is purely additive on top of the failed-bind diagnostic.
fn best_effort_listening_pid(port: u16) -> Option<String> {
    let output = ProcessCommand::new("lsof")
        .args([
            "-nP",
            "-iTCP",
            &format!("-i:{port}"),
            "-sTCP:LISTEN",
            "-Fpcn",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut pid: Option<String> = None;
    let mut command: Option<String> = None;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            pid = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix('c') {
            command = Some(rest.trim().to_string());
        }
    }
    match (pid, command) {
        (Some(p), Some(c)) => Some(format!("pid {p} ({c})")),
        (Some(p), None) => Some(format!("pid {p}")),
        _ => None,
    }
}

/// Checks that `OpenBao` and `PostgreSQL` are running and healthy.
///
/// Unlike `ensure_infra_ready`, this does not check step-ca because
/// it may not be bootstrapped yet during the `init` flow.
pub(crate) fn ensure_init_prereqs_ready(compose_file: &Path, messages: &Messages) -> Result<()> {
    let services = vec!["openbao".to_string(), "postgres".to_string()];
    let identity = ComposeIdentity::resolve(compose_file, None, messages)?;
    let readiness = collect_readiness(compose_file, &identity, None, &services, messages)?;
    ensure_all_healthy(&readiness, messages)?;
    Ok(())
}

/// Returns the absolute path of the `secrets_dir` recorded in
/// `state.json` when present.  Used so the unseal helpers can build an
/// `OpenBao` client anchored on the step-ca root/intermediate bundle
/// for the non-loopback TLS path.  Returns `None` when the state file
/// is absent or fails to parse — the caller then falls back to the
/// default `OpenBaoClient::new`, which is the right choice for the
/// fresh-install plaintext-loopback flow that has no bundle on disk
/// yet.
fn resolve_effective_secrets_dir(state_path: &Path, compose_dir: &Path) -> Option<PathBuf> {
    if !state_path.exists() {
        return None;
    }
    let state = StateFile::load(state_path).ok()?;
    let secrets_dir = state.secrets_dir();
    if secrets_dir.is_absolute() {
        Some(secrets_dir.to_path_buf())
    } else {
        Some(compose_dir.join(secrets_dir))
    }
}

/// Builds an [`OpenBaoClient`] for the unseal helpers.  When a
/// `secrets_dir` is supplied, prefers [`OpenBaoClient::with_local_trust`]
/// so the rustls trust store includes the step-ca root and intermediate
/// bundles — required to verify the `OpenBao` server cert issued by
/// step-ca on the non-loopback TLS path.  Falls back to
/// [`OpenBaoClient::new`] for the plaintext-loopback / fresh-install
/// path where no bundle exists yet.
pub(crate) fn build_openbao_client(
    openbao_url: &str,
    secrets_dir: Option<&Path>,
    allow_classical_key_exchange: bool,
    messages: &Messages,
) -> Result<OpenBaoClient> {
    if let Some(dir) = secrets_dir {
        OpenBaoClient::with_local_trust(openbao_url, dir, allow_classical_key_exchange)
            .with_context(|| messages.error_openbao_client_create_failed())
    } else {
        (if allow_classical_key_exchange {
            OpenBaoClient::new_allowing_classical_key_exchange(openbao_url)
        } else {
            OpenBaoClient::new(openbao_url)
        })
        .with_context(|| messages.error_openbao_client_create_failed())
    }
}

/// Polls `sys/seal-status` until the `OpenBao` listener responds or the
/// budget is exhausted.  Any successful HTTP response (sealed or
/// unsealed, initialized or not) proves the listener is up, so the
/// caller can proceed with `is_initialized()` / `seal_status()` /
/// `unseal()` without racing the post-recreate startup.
///
/// On the final attempt, propagates the underlying transport error so
/// the operator sees the real cause (e.g. TLS handshake failure with
/// `UnknownIssuer` when the trust bundle is wrong) rather than a
/// generic "API never became reachable" message.
async fn wait_for_openbao_api_reachable(client: &OpenBaoClient, messages: &Messages) -> Result<()> {
    wait_for_openbao_api_reachable_within(
        client,
        OPENBAO_API_WAIT_ATTEMPTS,
        OPENBAO_API_WAIT_DELAY,
        messages,
    )
    .await
}

/// [`wait_for_openbao_api_reachable`] with an explicit budget.
///
/// The `OpenBao` TLS transition in `init` polls the same endpoint but
/// needs its own bound so the probe stays diagnosable in tests.
pub(crate) async fn wait_for_openbao_api_reachable_within(
    client: &OpenBaoClient,
    attempts: u32,
    delay: Duration,
    messages: &Messages,
) -> Result<()> {
    let attempts = attempts.max(1);
    for attempt in 0..attempts {
        match client.seal_status().await {
            Ok(_) => return Ok(()),
            Err(err) => {
                if bootroot::tls::external::is_identified_handshake_failure(&err)
                    || attempt + 1 == attempts
                {
                    return Err(err).with_context(|| messages.error_openbao_seal_status_failed());
                }
            }
        }
        tokio::time::sleep(delay).await;
    }
    unreachable!("loop above returns on every iteration")
}

/// Polls `sys/health` until an unsealed `OpenBao` is the active node.
///
/// Integrated storage comes up as a standby and becomes active once it wins
/// its election: right after an unseal `sys/health` was measured answering
/// 429, then 200 about 250 ms later.  Every unseal waits here so the next call
/// does not land in that window, where a request that has to write may fail
/// with a 500 (`cannot write to readonly storage`, from persisting the audit
/// salt).  That failure has not been reproduced; a plain KV write sent during
/// a 429 succeeded.
pub(crate) async fn wait_for_openbao_active(
    client: &OpenBaoClient,
    messages: &Messages,
) -> Result<()> {
    wait_for_openbao_active_within(
        client,
        OPENBAO_ACTIVE_WAIT_BUDGET,
        OPENBAO_ACTIVE_WAIT_DELAY,
        messages,
    )
    .await
}

/// [`wait_for_openbao_active`] with an explicit budget.
async fn wait_for_openbao_active_within(
    client: &OpenBaoClient,
    budget: Duration,
    delay: Duration,
    messages: &Messages,
) -> Result<()> {
    // The budget bounds the whole wait, in-flight requests included: one
    // request to a listener that accepts and stalls lasts as long as the
    // client's request timeout, which is longer than the delay by far.
    let mut last_external_error = None;
    let poll = async {
        loop {
            match client.is_active().await {
                Ok(true) => return Ok(()),
                Ok(false) => last_external_error = None,
                Err(error) if bootroot::tls::external::is_identified_handshake_failure(&error) => {
                    return Err(error);
                }
                Err(error) => {
                    if bootroot::tls::external::external_tls_failure(&error).is_some() {
                        last_external_error = Some(error);
                    }
                }
            }
            tokio::time::sleep(delay).await;
        }
    };
    match tokio::time::timeout(budget, poll).await {
        Ok(result) => result,
        Err(_) => match last_external_error {
            Some(error) => Err(error).with_context(|| messages.error_openbao_not_active()),
            None => Err(anyhow::anyhow!(messages.error_openbao_not_active())),
        },
    }
}

/// Unseals `OpenBao` with `keys`, read from a key file by the caller.
async fn auto_unseal_openbao(
    keys: &[String],
    openbao_url: &str,
    secrets_dir: Option<&Path>,
    allow_classical_key_exchange: bool,
    messages: &Messages,
) -> Result<()> {
    let client = build_openbao_client(
        openbao_url,
        secrets_dir,
        allow_classical_key_exchange,
        messages,
    )?;

    // `docker compose up -d` returns once the container is Started, not
    // when the OpenBao listener is bound.  Poll a public endpoint until
    // the API answers so the immediately-following `is_initialized()`
    // does not race the listener and fail with `Connection refused`.
    wait_for_openbao_api_reachable(&client, messages).await?;

    // An uninitialized instance always reports sealed=true but has
    // no unseal keys yet.  A stale key file from a previous run
    // would cause an unseal error, so skip gracefully.
    if !client
        .is_initialized()
        .await
        .with_context(|| messages.error_openbao_init_status_failed())?
    {
        return Ok(());
    }

    for key in keys {
        client
            .unseal(key)
            .await
            .with_context(|| messages.error_openbao_unseal_failed())?;
    }
    let status = client
        .seal_status()
        .await
        .with_context(|| messages.error_openbao_seal_status_failed())?;
    if status.sealed {
        anyhow::bail!(messages.error_openbao_sealed());
    }
    wait_for_openbao_active(&client, messages).await
}

/// Checks whether `OpenBao` is sealed and, if so, prompts the user
/// for unseal keys interactively.
///
/// Skips the prompt when `OpenBao` has not been initialized yet (fresh
/// `infra install`) or when stdin is not a terminal (CI / scripted
/// usage).
async fn maybe_interactive_unseal(
    openbao_url: &str,
    secrets_dir: Option<&Path>,
    allow_classical_key_exchange: bool,
    messages: &Messages,
) -> Result<()> {
    let client = build_openbao_client(
        openbao_url,
        secrets_dir,
        allow_classical_key_exchange,
        messages,
    )?;

    // See `auto_unseal_openbao` — the OpenBao listener can be slower
    // than `docker compose up -d` returning, so wait for the API to
    // answer before the first `is_initialized()` call.
    wait_for_openbao_api_reachable(&client, messages).await?;

    // An uninitialized instance always reports sealed=true but has
    // no unseal keys, so prompting is nonsensical.
    if !client
        .is_initialized()
        .await
        .with_context(|| messages.error_openbao_init_status_failed())?
    {
        return Ok(());
    }

    let status = client
        .seal_status()
        .await
        .with_context(|| messages.error_openbao_seal_status_failed())?;
    if !status.sealed {
        return Ok(());
    }

    if !std::io::stdin().is_terminal() {
        eprintln!("{}", messages.warning_openbao_sealed_non_interactive());
        return Ok(());
    }

    let keys = prompt_unseal_keys_interactive(status.t, messages)?;
    for key in &keys {
        client
            .unseal(key)
            .await
            .with_context(|| messages.error_openbao_unseal_failed())?;
    }
    let final_status = client
        .seal_status()
        .await
        .with_context(|| messages.error_openbao_seal_status_failed())?;
    if final_status.sealed {
        anyhow::bail!(messages.error_openbao_sealed());
    }
    wait_for_openbao_active(&client, messages).await
}

/// Returns the `OpenBao` exposed compose override path when a
/// non-loopback bind intent is stored in `StateFile`.
///
/// Does **not** validate TLS — call [`validate_openbao_tls`] separately
/// before applying the override.  Returns `None` when no non-loopback
/// intent is stored or the override file does not exist.
#[cfg(test)]
fn find_openbao_exposed_override(
    state_path: &Path,
    compose_dir: &Path,
) -> Option<std::path::PathBuf> {
    if !state_path.exists() {
        return None;
    }
    let state = StateFile::load(state_path).ok()?;
    state.openbao_bind_addr.as_ref()?;
    compose_overrides::read(
        compose_dir,
        &compose_overrides::recorded_secrets_dir(&state, compose_dir),
        ComposeOverride::OpenBaoExposed,
        None,
        &crate::i18n::test_messages(),
    )
    .ok()
    .flatten()
}

/// Resolves the `OpenBao` exposed compose override path if a
/// non-loopback bind intent is stored in `StateFile`.
///
/// Validates TLS before returning the override path.  Returns `None`
/// when no non-loopback intent is stored.  Returns a hard error when
/// the stored intent exists but the override file is missing or TLS
/// prerequisites are not met.
///
/// # Errors
///
/// Returns a hard error when:
/// - The stored intent exists but the override file is missing, exists
///   only at its `0.7.0` location, or fails the
///   [`compose_overrides::read`] checks.
/// - The override file contains non-`OpenBao` non-loopback bindings.
/// - TLS prerequisites are not met.
pub(crate) fn resolve_openbao_exposed_override(
    state_path: &Path,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<Option<std::path::PathBuf>> {
    if !state_path.exists() {
        return Ok(None);
    }
    let state = StateFile::load(state_path)?;
    let Some(bind_addr) = state.openbao_bind_addr.as_deref() else {
        return Ok(None);
    };
    let override_path = compose_overrides::read_required(
        compose_dir,
        &compose_overrides::recorded_secrets_dir(&state, compose_dir),
        ComposeOverride::OpenBaoExposed,
        messages.error_openbao_override_file_missing(),
        messages,
    )?;
    validate_openbao_override_scope(&override_path, messages)?;
    validate_openbao_override_binding(&override_path, bind_addr, messages)?;
    validate_openbao_tls(compose_dir, state.secrets_dir(), messages)?;
    Ok(Some(override_path))
}

/// Resolves the HTTP-01 admin exposed compose override path if a
/// non-loopback bind intent is stored in `StateFile`.
///
/// Validates TLS before returning the override path.  Returns `None`
/// when no non-loopback intent is stored.  Returns a hard error when
/// the stored intent exists but the override file is missing, exists
/// only at its `0.7.0` location, fails the [`compose_overrides::read`]
/// checks, or TLS prerequisites are not met.
pub(crate) fn resolve_http01_exposed_override(
    state_path: &Path,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<Option<std::path::PathBuf>> {
    if !state_path.exists() {
        return Ok(None);
    }
    let state = StateFile::load(state_path)?;
    let Some(bind_addr) = state.http01_admin_bind_addr.as_deref() else {
        return Ok(None);
    };
    let override_path = compose_overrides::read_required(
        compose_dir,
        &compose_overrides::recorded_secrets_dir(&state, compose_dir),
        ComposeOverride::Http01Exposed,
        messages.error_http01_admin_override_file_missing(),
        messages,
    )?;
    validate_http01_override_scope(&override_path, messages)?;
    validate_http01_override_binding(&override_path, bind_addr, messages)?;
    validate_http01_admin_tls(
        &compose_overrides::recorded_secrets_dir(&state, compose_dir),
        messages,
    )?;
    Ok(Some(override_path))
}

/// Resolves the step-ca exposed compose override path if a
/// non-loopback bind intent is stored in `StateFile`.
///
/// Returns `None` when no non-loopback intent is stored.  Returns a
/// hard error when the stored intent exists but the override file is
/// missing, exists only at its `0.7.0` location, fails the
/// [`compose_overrides::read`] checks, or its content does not match
/// the stored intent.  Unlike the `OpenBao` / HTTP-01 admin overrides
/// there is no TLS gate — step-ca's ACME directory always terminates
/// TLS with the step-ca certificate.
pub(crate) fn resolve_stepca_exposed_override(
    state_path: &Path,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<Option<std::path::PathBuf>> {
    if !state_path.exists() {
        return Ok(None);
    }
    let state = StateFile::load(state_path)?;
    let Some(bind_addr) = state.stepca_bind_addr.as_deref() else {
        return Ok(None);
    };
    let override_path = compose_overrides::read_required(
        compose_dir,
        &compose_overrides::recorded_secrets_dir(&state, compose_dir),
        ComposeOverride::StepCaExposed,
        messages.error_stepca_override_file_missing(),
        messages,
    )?;
    validate_stepca_override_scope(&override_path, messages)?;
    validate_stepca_override_binding(&override_path, bind_addr, messages)?;
    Ok(Some(override_path))
}

/// Resolves the responder compose config override `bootroot init` wrote.
///
/// Returns the path whenever the override is present in
/// `compose-overrides/` and passes the [`compose_overrides::read`]
/// checks, whatever the HTTP-01 admin bind is, so that an `infra up`
/// that recreates the responder keeps the rendered config — the one
/// carrying the deployment's HMAC — mounted, along with the certificate
/// directory when HTTP-01 admin TLS is on. Without it the container
/// falls back to the bundle's placeholder config. The caller has
/// established that the compose file declares the responder.
///
/// Returns `None` when there is no state file or the override file does
/// not exist, which is the case before `bootroot init` has run. An
/// override that exists only at its `0.7.0` location stops `infra up`.
fn resolve_responder_compose_override(
    state_path: &Path,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<Option<std::path::PathBuf>> {
    if !state_path.exists() {
        return Ok(None);
    }
    let state = StateFile::load(state_path)?;
    let secrets_dir = compose_overrides::recorded_secrets_dir(&state, compose_dir);
    let legacy = ComposeOverride::Responder.legacy_path(compose_dir, &secrets_dir);
    compose_overrides::read(
        compose_dir,
        &secrets_dir,
        ComposeOverride::Responder,
        Some(&legacy),
        messages,
    )
}

/// Resolves the `PostgreSQL` TLS compose override `bootroot init` wrote.
///
/// Returns the path whenever the override is present in
/// `compose-overrides/`, passes the [`compose_overrides::read`] checks
/// and the compose file declares `postgres`, so that an `infra up` that
/// recreates `PostgreSQL` keeps its TLS settings.
///
/// Returns `None` when there is no state file, the compose file does not
/// declare `postgres`, or the override does not exist, which is the case
/// before `bootroot init` has run. An override that exists only at its
/// `0.7.0` location stops `infra up`.
fn resolve_postgres_tls_override(
    state_path: &Path,
    compose_dir: &Path,
    compose_file: &Path,
    messages: &Messages,
) -> Result<Option<PathBuf>> {
    if !state_path.exists() || !compose_has_postgres(compose_file, messages)? {
        return Ok(None);
    }
    let state = StateFile::load(state_path)?;
    let secrets_dir = compose_overrides::recorded_secrets_dir(&state, compose_dir);
    let legacy = ComposeOverride::PostgresTls.legacy_path(compose_dir, &secrets_dir);
    compose_overrides::read(
        compose_dir,
        &secrets_dir,
        ComposeOverride::PostgresTls,
        Some(&legacy),
        messages,
    )
}

/// Derives the effective `OpenBao` URL from a stored non-loopback bind
/// address.
///
/// Derives the CN-side `OpenBao` URL from the stored bind address.
///
/// Uses `openbao_bind_addr` (not `openbao_advertise_addr`) so that
/// local commands (auto-unseal, service, rotate) reach `OpenBao` via
/// the bind address — mapping wildcards to loopback via
/// `client_url_from_bind_addr`.  The advertise address is consumed
/// separately by remote bootstrap artifact generation.
///
/// Returns `https://<addr>` when state contains a non-loopback bind
/// address, or `None` when no intent is recorded or the state file is
/// missing/unreadable.
fn effective_openbao_url_from_state(state_path: &Path) -> Option<String> {
    if !state_path.exists() {
        return None;
    }
    let state = StateFile::load(state_path).ok()?;
    let addr = state.openbao_bind_addr.as_deref()?;
    Some(client_url_from_bind_addr(addr))
}

/// Returns whether `StateFile` contains a non-loopback `OpenBao` bind
/// intent.
///
/// # Errors
///
/// Returns an error when the state file exists but cannot be read or
/// parsed.  A corrupted state file must not be silently treated as
/// "no intent" because stored intent is the authoritative TLS safety
/// gate.
pub(crate) fn has_openbao_bind_intent(state_path: &Path) -> Result<bool> {
    if !state_path.exists() {
        return Ok(false);
    }
    let state = StateFile::load(state_path)?;
    Ok(state.openbao_bind_addr.is_some())
}

/// Persists the `OpenBao` non-loopback bind address to `StateFile`.
///
/// Creates or updates the state file so that subsequent commands
/// (`bootroot init`, `infra up`) can discover the stored intent.
///
/// # Errors
///
/// Returns a hard error when an existing state file cannot be read or
/// parsed.  A corrupted state file must not be silently replaced,
/// because stored intent is the authoritative TLS safety gate.
fn save_openbao_bind_intent(
    _state_lock: &StateLock,
    compose_dir: &Path,
    bind_addr: &str,
    advertise_addr: Option<&str>,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    save_openbao_bind_intent_to(
        &StateFile::default_path(),
        compose_dir,
        bind_addr,
        advertise_addr,
        openbao_url,
        messages,
    )
}

/// Inner implementation that accepts explicit paths for testability.
fn save_openbao_bind_intent_to(
    state_path: &Path,
    compose_dir: &Path,
    bind_addr: &str,
    advertise_addr: Option<&str>,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    use std::collections::BTreeMap;

    let mut state = if state_path.exists() {
        StateFile::load(state_path)?
    } else {
        StateFile {
            openbao_url: openbao_url.to_string(),
            kv_mount: DEFAULT_KV_MOUNT.to_string(),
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
        }
    };
    // Always reset openbao_url to the install-time loopback URL so that a
    // reinstall over an already-initialized exposed setup does not leave the
    // old `https://…` endpoint in state before the next `bootroot init`.
    state.openbao_url = openbao_url.to_string();
    state.openbao_bind_addr = Some(bind_addr.to_string());
    state.openbao_advertise_addr = advertise_addr.map(str::to_string);
    // Clear stale infra-cert entry — the previous cert has the wrong SANs
    // for this (possibly different) bind address.  A fresh cert will be
    // issued by the next `bootroot init`.
    state.infra_certs.remove(OPENBAO_INFRA_CERT_KEY);
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())?;
    // Restore openbao.hcl to plaintext so that OpenBao does not start with
    // TLS enabled while state says `http://…`.  The next `bootroot init`
    // will re-enable TLS after issuing a fresh certificate.
    crate::commands::init::write_openbao_hcl_plaintext(compose_dir, messages)?;
    Ok(())
}

/// Clears a previously stored non-loopback `OpenBao` bind intent and
/// removes the compose override file so that a subsequent `infra up`
/// does not re-expose `OpenBao` on a non-loopback address.
///
/// This is called when `infra install` runs without `--openbao-bind`,
/// ensuring the latest install always reflects the operator's current
/// intent.
fn clear_openbao_bind_intent(
    _state_lock: &StateLock,
    compose_dir: &Path,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    clear_openbao_bind_intent_to(
        &StateFile::default_path(),
        compose_dir,
        openbao_url,
        messages,
    )
}

/// Inner implementation that accepts explicit paths for testability.
fn clear_openbao_bind_intent_to(
    state_path: &Path,
    compose_dir: &Path,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    if !state_path.exists() {
        return Ok(());
    }
    let mut state = StateFile::load(state_path)?;
    if state.openbao_bind_addr.is_none() {
        // Nothing to clear.  A moved OpenBao host port still has to
        // reach the recorded endpoint; `sync_state_openbao_url_to`
        // handles that after every intent writer has run, so that this
        // early return keeps `state.json` untouched on a plain install.
        return Ok(());
    }
    state.openbao_bind_addr = None;
    state.openbao_advertise_addr = None;
    state.infra_certs.remove(OPENBAO_INFRA_CERT_KEY);
    // Reset the stored URL back to the loopback endpoint so that
    // commands consuming `state.openbao_url` (service, rotate,
    // remote-bootstrap) do not keep talking to the retired external
    // address after a plain reinstall.
    state.openbao_url = openbao_url.to_string();
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())?;
    compose_overrides::remove(compose_dir, ComposeOverride::OpenBaoExposed, messages)?;
    // Restore openbao.hcl to plaintext so OpenBao does not try to
    // load TLS certificates that are no longer issued or renewed.
    crate::commands::init::write_openbao_hcl_plaintext(compose_dir, messages)?;
    println!("{}", messages.info_openbao_bind_intent_cleared());
    Ok(())
}

/// Persists the HTTP-01 admin non-loopback bind address to `StateFile`.
fn save_http01_admin_bind_intent(
    _state_lock: &StateLock,
    compose_dir: &Path,
    bind_addr: &str,
    advertise_addr: Option<&str>,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    save_http01_admin_bind_intent_to(
        &StateFile::default_path(),
        compose_dir,
        bind_addr,
        advertise_addr,
        openbao_url,
        messages,
    )
}

fn save_http01_admin_bind_intent_to(
    state_path: &Path,
    compose_dir: &Path,
    bind_addr: &str,
    advertise_addr: Option<&str>,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    use std::collections::BTreeMap;

    let mut state = if state_path.exists() {
        StateFile::load(state_path)?
    } else {
        StateFile {
            openbao_url: openbao_url.to_string(),
            kv_mount: DEFAULT_KV_MOUNT.to_string(),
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
        }
    };
    // Record the install-time OpenBao endpoint on the pre-existing-state
    // path too: it carries the resolved OpenBao host port, and the
    // openbao arm of `run_infra_install` has already reset the URL for
    // any bind intent by the time this runs.
    state.openbao_url = openbao_url.to_string();
    state.http01_admin_bind_addr = Some(bind_addr.to_string());
    state.http01_admin_advertise_addr = advertise_addr.map(str::to_string);
    // Clear stale infra-cert entry — the previous cert has the wrong
    // SANs for this (possibly different) bind address.  A fresh cert
    // will be issued by the next `bootroot init`.
    state.infra_certs.remove(HTTP01_ADMIN_INFRA_CERT_KEY);
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())?;
    // Strip TLS from responder config so that `infra up` cannot
    // re-expose the admin API with a stale certificate before the
    // next `bootroot init` issues a fresh one.
    let secrets_dir = state.secrets_dir();
    let secrets_base = if secrets_dir.is_relative() {
        compose_dir.join(secrets_dir)
    } else {
        secrets_dir.to_path_buf()
    };
    let secrets_tree = SecretsTree::open(&secrets_base)?;
    crate::commands::init::strip_responder_tls_config(&secrets_tree, messages)?;
    Ok(())
}

/// Clears a previously stored HTTP-01 admin non-loopback bind intent.
fn clear_http01_admin_bind_intent(
    _state_lock: &StateLock,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<()> {
    clear_http01_admin_bind_intent_to(&StateFile::default_path(), compose_dir, messages)
}

fn clear_http01_admin_bind_intent_to(
    state_path: &Path,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<()> {
    if !state_path.exists() {
        return Ok(());
    }
    let mut state = StateFile::load(state_path)?;
    if state.http01_admin_bind_addr.is_none() {
        return Ok(());
    }
    state.http01_admin_bind_addr = None;
    state.http01_admin_advertise_addr = None;
    state.infra_certs.remove(HTTP01_ADMIN_INFRA_CERT_KEY);
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())?;
    compose_overrides::remove(compose_dir, ComposeOverride::Http01Exposed, messages)?;
    println!("{}", messages.info_http01_admin_bind_intent_cleared());
    Ok(())
}

/// Returns whether `StateFile` contains a non-loopback HTTP-01 admin bind
/// intent.
pub(crate) fn has_http01_admin_bind_intent(state_path: &Path) -> Result<bool> {
    if !state_path.exists() {
        return Ok(false);
    }
    let state = StateFile::load(state_path)?;
    Ok(state.http01_admin_bind_addr.is_some())
}

/// Persists the step-ca non-loopback bind address to `StateFile`.
fn save_stepca_bind_intent(
    _state_lock: &StateLock,
    bind_addr: &str,
    advertise_addr: Option<&str>,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    save_stepca_bind_intent_to(
        &StateFile::default_path(),
        bind_addr,
        advertise_addr,
        openbao_url,
        messages,
    )
}

fn save_stepca_bind_intent_to(
    state_path: &Path,
    bind_addr: &str,
    advertise_addr: Option<&str>,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    use std::collections::BTreeMap;

    let mut state = if state_path.exists() {
        StateFile::load(state_path)?
    } else {
        StateFile {
            openbao_url: openbao_url.to_string(),
            kv_mount: DEFAULT_KV_MOUNT.to_string(),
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
        }
    };
    // Record the install-time OpenBao endpoint on the pre-existing-state
    // path too: it carries the resolved OpenBao host port, and the
    // openbao arm of `run_infra_install` has already reset the URL for
    // any bind intent by the time this runs.
    state.openbao_url = openbao_url.to_string();
    state.stepca_bind_addr = Some(bind_addr.to_string());
    state.stepca_advertise_addr = advertise_addr.map(str::to_string);
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())
}

/// Points an existing `state.json` at the `OpenBao` endpoint this
/// install publishes.
///
/// Runs after the bind-intent writers, which already record the endpoint
/// on every path except one: `clear_openbao_bind_intent_to` returns early
/// when there is no intent to clear, so a `state.json` written by an
/// earlier `init` would keep the old port after the operator moved
/// `OPENBAO_HOST_PORT`.
///
/// Deliberately a no-op when no state file exists.  `.env` is the durable
/// record of the host port, and creating a state file here would make the
/// next `bootroot init` prompt to overwrite existing state after what is
/// otherwise a fresh install.
fn sync_state_openbao_url_to(
    state_path: &Path,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    if !state_path.exists() {
        return Ok(());
    }
    let mut state = StateFile::load(state_path)?;
    if state.openbao_url == openbao_url {
        return Ok(());
    }
    state.openbao_url = openbao_url.to_string();
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())
}

/// Clears a previously stored step-ca non-loopback bind intent and
/// removes the compose override file so that a subsequent `infra up`
/// reverts step-ca's ACME directory to the default loopback publish.
fn clear_stepca_bind_intent(
    _state_lock: &StateLock,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<()> {
    clear_stepca_bind_intent_to(&StateFile::default_path(), compose_dir, messages)
}

fn clear_stepca_bind_intent_to(
    state_path: &Path,
    compose_dir: &Path,
    messages: &Messages,
) -> Result<()> {
    if !state_path.exists() {
        return Ok(());
    }
    let mut state = StateFile::load(state_path)?;
    if state.stepca_bind_addr.is_none() {
        return Ok(());
    }
    state.stepca_bind_addr = None;
    state.stepca_advertise_addr = None;
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())?;
    compose_overrides::remove(compose_dir, ComposeOverride::StepCaExposed, messages)?;
    println!("{}", messages.info_stepca_bind_intent_cleared());
    Ok(())
}

/// Validates a requested registrar endpoint predicate and refuses one
/// that would re-target an endpoint already recorded as enabled.
///
/// Runs before `infra install` does any work.  Both parts pass the
/// validators `bootroot registrar issue` applies to `--host` and
/// `--domain`, so a value recorded here is one that verb accepts.
///
/// # Errors
///
/// Returns an error when `host` is not a single DNS label, `domain` is
/// not a DNS name, the state file exists but cannot be read or parsed,
/// or it records an enabled endpoint under a different `host` or
/// `domain`.
fn check_registrar_endpoint_request_to(
    state_path: &Path,
    host: &str,
    domain: &str,
    messages: &Messages,
) -> Result<()> {
    validate_dns_label(host)
        .map_err(|_| anyhow::anyhow!(messages.error_registrar_endpoint_host_invalid(host)))?;
    validate_domain_name(domain)
        .map_err(|_| anyhow::anyhow!(messages.error_registrar_endpoint_domain_invalid(domain)))?;
    if !state_path.exists() {
        return Ok(());
    }
    let state = StateFile::load(state_path)?;
    registrar_endpoint_needs_write(state.registrar_endpoint.as_ref(), host, domain, messages)
        .map(|_| ())
}

/// Decides whether recording `host`/`domain` changes the recorded
/// predicate.
///
/// Returns `false` for an enabled entry with the same parts, and `true`
/// for an absent or disabled one.
///
/// # Errors
///
/// Returns an error naming both pairs when an enabled entry records a
/// different `host` or `domain`: the bootroot-internal credential's SAN
/// is composed from the recorded pair, so changing it would strand the
/// credential already issued for it.
fn registrar_endpoint_needs_write(
    recorded: Option<&RegistrarEndpointState>,
    host: &str,
    domain: &str,
    messages: &Messages,
) -> Result<bool> {
    match recorded {
        Some(recorded) if recorded.enabled => {
            if recorded.host == host && recorded.domain == domain {
                Ok(false)
            } else {
                anyhow::bail!(messages.error_registrar_endpoint_conflict(
                    &recorded.host,
                    &recorded.domain,
                    host,
                    domain,
                ))
            }
        }
        _ => Ok(true),
    }
}

/// Records the registrar endpoint predicate as enabled for `host` and
/// `domain`.
///
/// Creates the state file when there is none, the way
/// [`save_openbao_bind_intent_to`] does, and otherwise changes nothing
/// but `registrar_endpoint`.  An enabled entry already recording the
/// same pair is left alone without a write.
///
/// # Errors
///
/// Returns an error when an existing state file cannot be read or
/// parsed, when it records an enabled endpoint under a different pair,
/// or when the state file cannot be written.
fn save_registrar_endpoint_predicate_to(
    state_path: &Path,
    host: &str,
    domain: &str,
    openbao_url: &str,
    messages: &Messages,
) -> Result<()> {
    let mut state = if state_path.exists() {
        StateFile::load(state_path)?
    } else {
        StateFile {
            openbao_url: openbao_url.to_string(),
            kv_mount: DEFAULT_KV_MOUNT.to_string(),
            ..Default::default()
        }
    };
    if !registrar_endpoint_needs_write(state.registrar_endpoint.as_ref(), host, domain, messages)? {
        return Ok(());
    }
    state.registrar_endpoint = Some(RegistrarEndpointState {
        enabled: true,
        domain: domain.to_string(),
        host: host.to_string(),
    });
    state
        .save(state_path)
        .with_context(|| messages.error_serialize_state_failed())
}

pub(crate) fn default_infra_services() -> Vec<String> {
    vec![
        "openbao".to_string(),
        "postgres".to_string(),
        "step-ca".to_string(),
        RESPONDER_SERVICE_NAME.to_string(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContainerReadiness {
    pub(crate) service: String,
    pub(crate) container_id: String,
    pub(crate) status: String,
    pub(crate) health: Option<String>,
}

pub(crate) fn collect_readiness(
    compose_file: &Path,
    identity: &ComposeIdentity,
    profile: Option<&str>,
    services: &[String],
    messages: &Messages,
) -> Result<Vec<ContainerReadiness>> {
    let mut readiness = Vec::with_capacity(services.len());
    for service in services {
        let container_id = docker_compose_output(
            compose_file,
            identity,
            profile,
            &["ps", "-q", service],
            messages,
        )?;
        let container_id = container_id.trim().to_string();
        if container_id.is_empty() {
            anyhow::bail!(messages.error_service_no_container(service));
        }
        let inspect_output = docker_output(
            &[
                "inspect",
                "--format",
                "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}",
                &container_id,
            ],
            messages,
        )?;
        let (status, health) = parse_container_state(&inspect_output);
        readiness.push(ContainerReadiness {
            service: service.clone(),
            container_id,
            status,
            health,
        });
    }
    Ok(readiness)
}

pub(crate) fn parse_container_state(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    let mut parts = trimmed.splitn(2, '|');
    let status = parts.next().unwrap_or_default().to_string();
    let health = parts.next().and_then(|value| {
        let value = value.trim();
        if value.is_empty() {
            None
        } else {
            Some(value.to_string())
        }
    });
    (status, health)
}

fn print_readiness_summary(readiness: &[ContainerReadiness], messages: &Messages) {
    println!("{}", messages.infra_readiness_summary());
    for entry in readiness {
        match entry.health.as_deref() {
            Some(health) => println!(
                "{}",
                messages.readiness_entry_with_health(&entry.service, &entry.status, health)
            ),
            None => println!(
                "{}",
                messages.readiness_entry_without_health(&entry.service, &entry.status)
            ),
        }
    }
}

pub(crate) fn collect_container_failures(readiness: &[ContainerReadiness]) -> Vec<String> {
    let mut failures = Vec::new();
    for entry in readiness {
        if entry.status != "running" {
            failures.push(format!("{} status={}", entry.service, entry.status));
            continue;
        }
        if let Some(health) = entry.health.as_deref()
            && health != "healthy"
        {
            failures.push(format!("{} health={}", entry.service, health));
        }
    }
    failures
}

fn ensure_all_healthy(readiness: &[ContainerReadiness], messages: &Messages) -> Result<()> {
    let failures = collect_container_failures(readiness);
    if failures.is_empty() {
        Ok(())
    } else {
        anyhow::bail!(messages.infra_unhealthy(&failures.join(", ")))
    }
}

fn load_local_images(dir: &Path, messages: &Messages) -> Result<usize> {
    let entries = std::fs::read_dir(dir)
        .with_context(|| messages.error_read_dir_failed(&dir.display().to_string()))?;
    let mut loaded = 0;
    for entry in entries {
        let entry = entry.with_context(|| messages.error_read_dir_entry_failed())?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if !is_image_archive(&path) {
            continue;
        }
        println!("Loading image archive: {}", path.display());
        let path_str = path.to_string_lossy();
        let args = ["load", "-i", path_str.as_ref()];
        run_docker(&args, "docker load", messages)?;
        loaded += 1;
    }
    Ok(loaded)
}

fn is_image_archive(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let ext = Path::new(name).extension().and_then(|ext| ext.to_str());
    if let Some(ext) = ext
        && (ext.eq_ignore_ascii_case("tar") || ext.eq_ignore_ascii_case("tgz"))
    {
        return true;
    }
    name.to_ascii_lowercase().ends_with(".tar.gz")
}

/// Runs `docker` with a plain (non-Compose) argument vector.
///
/// Generic over the argument type so an owned vector and a borrowed
/// array both pass without an intermediate collect.  Compose vectors do
/// not come through here: they carry an environment and go through
/// [`run_compose`] / [`run_compose_with_env`].
pub(crate) fn run_docker<S: AsRef<OsStr>>(
    args: &[S],
    context: &str,
    messages: &Messages,
) -> Result<()> {
    run_docker_with_exec(args, context, Path::new(DOCKER_BIN), messages)
}

/// Runs the executable `docker` names with a plain (non-Compose)
/// argument vector.
///
/// [`run_docker`] is this function with the default executable
/// supplied; a caller that has to name the program — a test pointing at
/// a fake, above all — reaches it through here instead.  A bare program
/// name carrying no path separator is still resolved against `PATH` by
/// `Command` itself, so the default loses nothing.
pub(crate) fn run_docker_with_exec<S: AsRef<OsStr>>(
    args: &[S],
    context: &str,
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    let mut cmd = ProcessCommand::new(docker);
    cmd.args(args.iter().map(AsRef::as_ref));
    run_to_completion(&mut cmd, context, messages)
}

/// Runs a `docker compose` invocation.
pub(crate) fn run_compose(
    invocation: &ComposeInvocation,
    context: &str,
    messages: &Messages,
) -> Result<()> {
    run_compose_with_exec(invocation, context, Path::new(DOCKER_BIN), messages)
}

/// Runs a `docker compose` invocation with `docker` as the executable.
///
/// [`run_compose`] is this function with the default supplied.
pub(crate) fn run_compose_with_exec(
    invocation: &ComposeInvocation,
    context: &str,
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    run_compose_with_env_and_exec(invocation, &[], context, docker, messages)
}

/// Runs a `docker compose` invocation with additional child-environment
/// entries.
///
/// The instance identity is not among them: it is pinned by
/// [`ComposeInvocation::command`] itself, after `env` is applied, so no
/// caller can forget it and none can displace it — not the host-port
/// overrides, not `GRAFANA_ADMIN_PASSWORD`, and not a stray
/// `BOOTROOT_INSTANCE` entry.
pub(crate) fn run_compose_with_env(
    invocation: &ComposeInvocation,
    env: &[(&str, &str)],
    context: &str,
    messages: &Messages,
) -> Result<()> {
    run_compose_with_env_and_exec(invocation, env, context, Path::new(DOCKER_BIN), messages)
}

/// Runs a `docker compose` invocation with additional child-environment
/// entries and `docker` as the executable.
///
/// [`run_compose_with_env`] is this function with the default supplied.
/// The instance pin is applied by [`ComposeInvocation::command_with_exec`]
/// after `env`, exactly as it is on the default path.
pub(crate) fn run_compose_with_env_and_exec(
    invocation: &ComposeInvocation,
    env: &[(&str, &str)],
    context: &str,
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    run_to_completion(
        &mut invocation.command_with_exec(env, docker),
        context,
        messages,
    )
}

/// Spawns `command`, waits for it, and turns a non-zero exit into an
/// error naming `context`.
fn run_to_completion(
    command: &mut ProcessCommand,
    context: &str,
    messages: &Messages,
) -> Result<()> {
    let status = command
        .status()
        .with_context(|| messages.error_command_run_failed(context))?;
    if !status.success() {
        anyhow::bail!(messages.error_command_failed_status(context, &status.to_string()));
    }
    Ok(())
}

/// Runs a read-only `docker compose` invocation and returns its stdout.
///
/// This is how the readiness probe reaches Docker (`collect_readiness`
/// runs `ps -q <service>` per service), so routing it through the shared
/// constructor is what scopes `status`, `ca restart`, `infra up`,
/// `infra install` and `monitoring status` to the resolved project and
/// pins the instance the compose file renders its container names from.
/// Without it they would report on whichever project Compose defaults to
/// rather than the one they were pointed at.
///
/// `identity` is passed in rather than resolved here so a caller that
/// already resolved one — `infra install`, which resolves its project
/// and instance once and then records that instance in `.env` — probes
/// the same project it just brought the stack up under, under the same
/// instance, rather than whatever a second resolution would now return.
pub(crate) fn docker_compose_output(
    compose_file: &Path,
    identity: &ComposeIdentity,
    profile: Option<&str>,
    args: &[&str],
    messages: &Messages,
) -> Result<String> {
    let compose_str = compose_file.to_string_lossy();
    let invocation = identity.compose(&[compose_str.as_ref()], profile, args);
    let output = invocation
        .command(&[])
        .output()
        .with_context(|| messages.error_command_run_failed("docker compose"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(messages.error_docker_compose_failed(&stderr));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub(crate) fn docker_output(args: &[&str], messages: &Messages) -> Result<String> {
    let output = ProcessCommand::new("docker")
        .args(args)
        .output()
        .with_context(|| messages.error_command_run_failed("docker"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(messages.error_docker_command_failed(&stderr));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::commands::compose_project::DOCKER_COMPOSE_SUBCOMMAND;
    use crate::commands::init::{
        HTTP01_EXPOSED_COMPOSE_OVERRIDE_NAME, OPENBAO_EXPOSED_COMPOSE_OVERRIDE_NAME,
        RESPONDER_COMPOSE_OVERRIDE_NAME, RESPONDER_CONFIG_DIR,
        STEPCA_EXPOSED_COMPOSE_OVERRIDE_NAME,
    };
    use crate::i18n::test_messages;

    /// `ROOT_BY_POLICY_DIRS`, which a rooted walk requires to be owned by
    /// the writing process, names exactly what the ownership sweep holds
    /// back, so neither list can grow without the other.
    #[test]
    fn root_by_policy_dirs_are_exactly_what_the_sweep_holds_back() {
        let dir = tempdir().unwrap();
        let mut names: Vec<&str> = bootroot::fs_util::ROOT_BY_POLICY_DIRS.to_vec();
        names.extend(["openbao", "services", "password.txt"]);
        for name in &names {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        let targets = ownership_sweep_targets(dir.path(), &test_messages()).unwrap();
        let swept: Vec<String> = targets
            .iter()
            .filter_map(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        let mut skipped: Vec<&str> = names
            .iter()
            .copied()
            .filter(|name| !swept.iter().any(|s| s == name))
            .collect();
        skipped.sort_unstable();
        let mut expected = bootroot::fs_util::ROOT_BY_POLICY_DIRS.to_vec();
        expected.sort_unstable();
        assert_eq!(skipped, expected);
    }

    /// Each bind-intent clear removes its override from
    /// `compose-overrides/` and leaves anything at its `0.7.0` place
    /// below `secrets/`; a `compose-overrides` that is a link is refused
    /// rather than followed into the directory it points at.
    #[test]
    fn clear_bind_intents_remove_from_compose_overrides() {
        type Clear = fn(&Path, &Path, &Messages) -> Result<()>;
        type Case = (ComposeOverride, Clear, fn(&mut StateFile));
        let cases: [Case; 3] = [
            (
                ComposeOverride::OpenBaoExposed,
                |state, dir, messages| {
                    clear_openbao_bind_intent_to(state, dir, "http://127.0.0.1:8200", messages)
                },
                |state| state.openbao_bind_addr = Some("192.168.1.10:8200".to_string()),
            ),
            (
                ComposeOverride::Http01Exposed,
                clear_http01_admin_bind_intent_to,
                |state| state.http01_admin_bind_addr = Some("192.168.1.10:8080".to_string()),
            ),
            (
                ComposeOverride::StepCaExposed,
                clear_stepca_bind_intent_to,
                |state| state.stepca_bind_addr = Some("192.168.1.10:9000".to_string()),
            ),
        ];
        let messages = test_messages();
        for (which, clear, record) in cases {
            for linked in [false, true] {
                let dir = tempdir().unwrap();
                let compose_dir = dir.path();
                let state_path = compose_dir.join("state.json");
                let mut state = StateFile::default();
                record(&mut state);
                state.save(&state_path).unwrap();
                let legacy = which.legacy_path(compose_dir, &compose_dir.join("secrets"));
                std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
                std::fs::write(&legacy, "old").unwrap();
                let elsewhere = compose_dir.join("elsewhere");
                std::fs::create_dir(&elsewhere).unwrap();
                let victim = elsewhere.join(which.file_name());
                std::fs::write(&victim, "kept").unwrap();
                let current = compose_overrides::path(compose_dir, which);
                if linked {
                    std::os::unix::fs::symlink(
                        &elsewhere,
                        compose_overrides::overrides_dir(compose_dir),
                    )
                    .unwrap();
                    let err = clear(&state_path, compose_dir, &messages)
                        .expect_err("a linked compose-overrides is refused");
                    crate::test_support::assert_error_names(
                        &err,
                        &compose_overrides::overrides_dir(compose_dir),
                    );
                    assert!(victim.exists(), "{which:?}");
                } else {
                    compose_overrides::write(compose_dir, which, "services: {}\n", &messages)
                        .unwrap();
                    // The openbao clear goes on to rewrite openbao.hcl,
                    // which needs a compose layout this test does not
                    // build; the override removal precedes it.
                    let _ = clear(&state_path, compose_dir, &messages);
                    assert!(!current.exists(), "{which:?}");
                }
                assert_eq!(std::fs::read_to_string(&legacy).unwrap(), "old");
            }
        }
    }

    /// `infra install` with all three bind options writes its overrides
    /// in `compose-overrides/` and nothing below `secrets/`.
    #[test]
    fn exposure_writers_leave_nothing_below_secrets() {
        let dir = tempdir().unwrap();
        let messages = test_messages();
        std::fs::create_dir(dir.path().join("secrets")).unwrap();
        let written = [
            write_openbao_exposed_override(dir.path(), "192.168.1.10:8200", &messages).unwrap(),
            write_http01_exposed_override(dir.path(), "192.168.1.10:8080", &messages).unwrap(),
            write_stepca_exposed_override(dir.path(), "192.168.1.10:9000", &messages).unwrap(),
        ];
        for path in &written {
            assert_eq!(
                path.parent(),
                Some(compose_overrides::overrides_dir(dir.path()).as_path())
            );
        }
        assert_eq!(
            std::fs::read_dir(dir.path().join("secrets"))
                .unwrap()
                .count(),
            0
        );
    }

    /// `infra up`'s auto-detected unseal-key file, over a rooted handle:
    /// read through it, absent falls through, and a link at the leaf or
    /// at `openbao/` is refused naming the path with nothing read from
    /// it.
    #[test]
    fn rooted_default_unseal_keys_are_read_through_the_handle() {
        let root = crate::test_support::SwapRoot::new();
        let compose_dir = root.root();
        let path = compose_dir.join(UNSEAL_KEYS_PATH);
        let tree = root.rooted();
        let messages = test_messages();
        assert!(matches!(
            detect_default_unseal_keys(compose_dir, Some(&tree), &messages).expect("absent"),
            DefaultUnsealKeys::Absent
        ));
        root.write("openbao/unseal-keys.txt", "key-1\nkey-2\n");
        let DefaultUnsealKeys::Keys(keys) =
            detect_default_unseal_keys(compose_dir, Some(&tree), &messages).expect("keys")
        else {
            panic!("the keys are read through the handle");
        };
        assert_eq!(keys, vec!["key-1".to_string(), "key-2".to_string()]);

        let before = root.outside_snapshot();
        root.swap("openbao/unseal-keys.txt", &root.outside.join("secret"));
        let Err(err) = detect_default_unseal_keys(compose_dir, Some(&tree), &messages) else {
            panic!("a linked leaf is refused");
        };
        crate::test_support::assert_error_names(&err, &path);
        assert!(!format!("{err:#}").contains("OUTSIDE-SECRET"));

        let link = root.swap("openbao", &root.outside);
        let Err(err) = detect_default_unseal_keys(compose_dir, Some(&tree), &messages) else {
            panic!("a linked openbao/ is refused");
        };
        crate::test_support::assert_error_names(&err, &link);
        assert_eq!(root.outside_snapshot(), before);
    }

    /// Outside rooted mode the default file is probed by name, and a link
    /// below `secrets/` is followed as before.
    #[test]
    fn path_based_default_unseal_keys_are_probed_by_name() {
        let root = crate::test_support::SwapRoot::new();
        let compose_dir = root.root();
        let tree = SecretsTree::open(&root.secrets).expect("path-based handle");
        assert!(!tree.is_rooted());
        let messages = test_messages();
        for handle in [Some(&tree), None] {
            assert!(matches!(
                detect_default_unseal_keys(compose_dir, handle, &messages).expect("absent"),
                DefaultUnsealKeys::Absent
            ));
        }
        std::fs::write(root.outside.join("unseal-keys.txt"), "key-1\n").expect("outside keys");
        root.swap("openbao", &root.outside);
        let DefaultUnsealKeys::File(found) =
            detect_default_unseal_keys(compose_dir, Some(&tree), &messages).expect("file")
        else {
            panic!("the path-based probe follows the link");
        };
        assert_eq!(found, compose_dir.join(UNSEAL_KEYS_PATH));
    }

    /// A standby answers 429 until it wins its election; the wait keeps
    /// polling through that and returns on the first 200.
    #[tokio::test]
    async fn the_active_wait_polls_through_a_standby() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/sys/health"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/sys/health"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;

        let client = OpenBaoClient::new(&server.uri()).expect("client");
        wait_for_openbao_active_within(
            &client,
            Duration::from_secs(60),
            Duration::ZERO,
            &test_messages(),
        )
        .await
        .expect("the node becomes active");
        server.verify().await;
    }

    #[tokio::test]
    async fn the_active_wait_fails_when_the_budget_runs_out() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/sys/health"))
            .respond_with(ResponseTemplate::new(429))
            .expect(1..)
            .mount(&server)
            .await;

        let client = OpenBaoClient::new(&server.uri()).expect("client");
        let messages = test_messages();
        let err = wait_for_openbao_active_within(
            &client,
            Duration::from_millis(200),
            Duration::from_millis(10),
            &messages,
        )
        .await
        .expect_err("a standby is not active");
        assert_eq!(err.to_string(), messages.error_openbao_not_active());
        server.verify().await;
    }

    /// A listener that accepts and then stalls costs a full request timeout
    /// per poll, so only a deadline over the whole wait keeps it to its
    /// budget. Runs under paused time so the virtual clock auto-advances
    /// through the budget without a real 60s wait.
    #[tokio::test(start_paused = true)]
    async fn the_active_wait_keeps_to_its_budget_when_the_server_stalls() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/sys/health"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(3600)))
            .mount(&server)
            .await;

        let client = OpenBaoClient::new(&server.uri()).expect("client");
        let messages = test_messages();
        let start = tokio::time::Instant::now();
        let err = wait_for_openbao_active(&client, &messages)
            .await
            .expect_err("a stalled node never reports active");
        let elapsed = start.elapsed();

        assert_eq!(err.to_string(), messages.error_openbao_not_active());
        assert!(
            elapsed <= OPENBAO_ACTIVE_WAIT_BUDGET + Duration::from_secs(1),
            "the wait should end at its budget, took {elapsed:?}"
        );
    }

    const COMPOSE_WITH_STEPCA: &str = "services:\n  openbao:\n    image: openbao/openbao\n  \
        step-ca:\n    image: smallstep/step-ca:0.30.2\n";
    const COMPOSE_WITHOUT_STEPCA: &str =
        "services:\n  openbao:\n    image: openbao/openbao\n  postgres:\n    image: postgres\n";

    fn write_compose(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("docker-compose.yml");
        std::fs::write(&path, contents).expect("write compose");
        (dir, path)
    }

    /// The sweep must run only when step-ca is both requested via
    /// `--services` and declared by the compose file — otherwise there is
    /// no CA material to repair and the reused image does not exist.
    #[test]
    fn should_sweep_secrets_ownership_requires_service_and_compose() {
        let messages = test_messages();
        let (_dir, with_stepca) = write_compose(COMPOSE_WITH_STEPCA);
        let (_dir2, without_stepca) = write_compose(COMPOSE_WITHOUT_STEPCA);
        let with_service = vec!["openbao".to_string(), "step-ca".to_string()];
        let without_service = vec!["openbao".to_string(), "postgres".to_string()];

        assert!(
            should_sweep_secrets_ownership(&with_service, &with_stepca, &messages).unwrap(),
            "runs when step-ca is requested and declared"
        );
        assert!(
            !should_sweep_secrets_ownership(&without_service, &with_stepca, &messages).unwrap(),
            "skipped when step-ca absent from --services"
        );
        assert!(
            !should_sweep_secrets_ownership(&with_service, &without_stepca, &messages).unwrap(),
            "skipped when compose declares no step-ca service"
        );
    }

    /// `upsert_stepca_user_env` records the `secrets/` owner uid/gid in an
    /// existing `.env` that predates the variable, and is a no-op when no
    /// `.env` exists yet.
    #[test]
    fn upsert_stepca_user_env_appends_to_existing_and_skips_missing() {
        let messages = test_messages();
        let dir = tempdir().expect("tempdir");
        let secrets_dir = dir.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir).expect("create secrets dir");
        let meta = std::fs::metadata(&secrets_dir).expect("stat secrets");
        let expected = format!("{}:{}", meta.uid(), meta.gid());

        let env_path = dir.path().join(".env");
        // Missing file: no-op, nothing created.
        upsert_stepca_user_env(&env_path, &secrets_dir, &messages).expect("no-op on missing");
        assert!(!env_path.exists(), "missing .env stays absent");

        // Existing file without the key: the key is appended, others kept.
        std::fs::write(&env_path, "POSTGRES_PASSWORD=secret\n").expect("write env");
        upsert_stepca_user_env(&env_path, &secrets_dir, &messages).expect("upsert");
        let contents = std::fs::read_to_string(&env_path).expect("read env");
        assert!(
            contents.contains(&format!("{STEPCA_USER_ENV_KEY}={expected}")),
            "uid/gid upserted: {contents}"
        );
        assert!(
            contents.contains("POSTGRES_PASSWORD=secret"),
            "existing entries preserved: {contents}"
        );
    }

    /// Renders a sweep argv as `String`s so the assertions below read as
    /// the command line they are.
    fn sweep_argv(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    /// The sweep container must mount ONLY the secrets directory and chown
    /// with `--no-dereference` so it never follows a symlink out of the
    /// mount. It is also the one deliberately-root container.
    #[test]
    fn build_ownership_sweep_args_scoped_and_no_symlink_following() {
        let mount = "/host/secrets:/secrets";
        let image = "smallstep/step-ca:0.30.2";
        let targets = [
            PathBuf::from("/secrets/certs"),
            PathBuf::from("/secrets/ca"),
        ];
        let args = sweep_argv(&build_ownership_sweep_args(
            mount,
            "1000:1000",
            image,
            &targets,
        ));
        let image_pos = args.iter().position(|a| a == image).expect("image");

        // Exactly one bind mount, and it is the secrets directory.
        let mounts: Vec<&String> = args
            .iter()
            .zip(args.iter().skip(1))
            .filter_map(|(a, b)| (a == "-v").then_some(b))
            .collect();
        assert_eq!(mounts, vec![mount]);
        assert!(
            !args.iter().any(|a| a.contains(":/host") || a == "/"),
            "no host-root or extra mounts"
        );

        // The sweep overrides the image entrypoint so it runs `chown`
        // directly, never the step-ca init path that would warn about a
        // missing ca.json under the (deliberately unmounted) /home/step.
        let ep_pos = args
            .iter()
            .position(|a| a == "--entrypoint")
            .expect("--entrypoint");
        assert_eq!(args.get(ep_pos + 1).map(String::as_str), Some("chown"));
        assert!(ep_pos < image_pos, "--entrypoint precedes the image");

        // chown recurses but does not dereference symlinks.
        assert!(args.iter().any(|a| a == "-R"));
        assert!(args.iter().any(|a| a == "--no-dereference"));
        assert!(args.iter().any(|a| a == "1000:1000"));

        // The sweep is the intentional root container.
        let user_pos = args.iter().position(|a| a == "--user").expect("--user");
        assert_eq!(args.get(user_pos + 1).map(String::as_str), Some("root"));

        // The chown operands are the enumerated entries, in order, and
        // the mount point itself is no longer one of them: passing
        // `/secrets` would recurse into every exclusion.
        assert_eq!(
            args[args.len() - targets.len()..],
            ["/secrets/certs", "/secrets/ca"]
        );
        assert!(
            !args.iter().any(|a| a == OWNERSHIP_SWEEP_MOUNT),
            "the mount point is not a chown operand: {args:?}"
        );
    }

    /// The bootroot-internal directory is root-owned by policy, so the
    /// sweep must never be handed it: an `infra up` (or a CA/password
    /// rotation) after an endpoint-enabled `init` would otherwise chown
    /// the five protected files back to the invoking user.
    #[test]
    fn ownership_sweep_targets_exclude_the_internal_directory() {
        let messages = test_messages();
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["certs", "openbao", INTERNAL_DIR] {
            std::fs::create_dir(dir.path().join(name)).expect("subdirectory");
        }
        std::fs::write(dir.path().join("ca-password.txt"), b"pw").expect("file");

        let targets = ownership_sweep_targets(dir.path(), &messages).expect("targets");

        assert_eq!(
            targets,
            [
                PathBuf::from("/secrets/ca-password.txt"),
                PathBuf::from("/secrets/certs"),
                PathBuf::from("/secrets/openbao"),
            ],
            "every entry but the bootroot-internal directory, sorted"
        );
        assert!(
            !targets
                .iter()
                .any(|t| t.to_string_lossy().contains(INTERNAL_DIR)),
            "the bootroot-internal directory is not a chown operand"
        );
    }

    /// The retired registrar client pair a full rotation preserves is
    /// root-owned by policy, so neither it nor its staging directory is a
    /// sweep operand: a resumed rotation sweeps before it reads the pair.
    #[test]
    fn ownership_sweep_targets_exclude_the_retired_registrar_client_pair() {
        let messages = test_messages();
        let dir = tempfile::tempdir().expect("tempdir");
        for name in [
            "certs",
            crate::commands::rotate::REGISTRAR_CLIENT_RETIRED_DIR,
            crate::commands::rotate::REGISTRAR_CLIENT_RETIRED_STAGING_DIR,
        ] {
            std::fs::create_dir(dir.path().join(name)).expect("subdirectory");
        }

        let targets = ownership_sweep_targets(dir.path(), &messages).expect("targets");

        assert_eq!(targets, [PathBuf::from("/secrets/certs")]);
    }

    /// No operands means no container: `chown` with none is a usage
    /// error, and there is nothing left to repair anyway.
    #[test]
    fn ownership_sweep_targets_are_empty_when_only_the_internal_directory_exists() {
        let messages = test_messages();
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(INTERNAL_DIR)).expect("subdirectory");

        assert_eq!(
            ownership_sweep_targets(dir.path(), &messages).expect("targets"),
            Vec::<PathBuf>::new()
        );
    }

    /// Builds the identity a compose test acts under without touching
    /// the process environment: an explicit name outranks everything the
    /// resolver would otherwise consult.
    fn test_identity(instance: &str) -> ComposeIdentity {
        ComposeIdentity::for_instance(instance)
    }

    /// Reads an invocation's argument vector back out of the command it
    /// builds.  `ComposeInvocation` hands out no argument accessor, so
    /// this is also how production code reaches the vector — through the
    /// same builder that pins the instance environment.
    fn invocation_args(invocation: &ComposeInvocation) -> Vec<String> {
        invocation
            .command(&[])
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn build_compose_up_args_defaults_to_build() {
        let svc_refs = ["openbao", "postgres"];
        let args = invocation_args(&build_compose_up_invocation(
            &test_identity("insight"),
            "docker-compose.yml",
            false,
            &svc_refs,
        ));
        assert_eq!(
            args,
            vec![
                DOCKER_COMPOSE_SUBCOMMAND,
                "-f",
                "docker-compose.yml",
                "-p",
                "insight",
                "up",
                "--build",
                "-d",
                "openbao",
                "postgres",
            ]
        );
    }

    /// `infra install` is the one flow that already passed a child
    /// environment.  The host-port overrides and the instance identity
    /// have to reach Compose together: the overrides move the published
    /// ports, the identity names the containers.
    #[test]
    fn install_up_carries_both_the_host_ports_and_the_instance() {
        let host_port_env = [
            (OPENBAO_HOST_PORT_ENV, "18200"),
            (POSTGRES_HOST_PORT_ENV, "15432"),
        ];
        let up = build_compose_up_invocation(
            &test_identity("insight"),
            "docker-compose.yml",
            false,
            &["openbao"],
        );
        let command = up.command(&host_port_env);
        let envs: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&(
            INSTANCE_NAME_ENV_KEY.to_string(),
            Some("insight".to_string())
        )));
        assert!(envs.contains(&(OPENBAO_HOST_PORT_ENV.to_string(), Some("18200".to_string()))));
        assert!(envs.contains(&(
            POSTGRES_HOST_PORT_ENV.to_string(),
            Some("15432".to_string())
        )));
    }

    /// The readiness probe reaches Docker through its own builder, so it
    /// needs the identity just as much as `up` does — Compose renders
    /// `container_name:` for `ps` too.
    #[test]
    fn the_readiness_probe_vector_carries_the_instance() {
        let identity = test_identity("insight");
        let command = identity
            .compose(&["docker-compose.yml"], None, &["ps", "-q", "openbao"])
            .command(&[]);
        let envs: Vec<String> = command
            .get_envs()
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect();
        assert_eq!(envs, vec![INSTANCE_NAME_ENV_KEY]);
    }

    #[test]
    fn build_compose_up_args_no_build_selects_no_build_flag() {
        let svc_refs = ["openbao", "postgres"];
        let args = invocation_args(&build_compose_up_invocation(
            &test_identity("insight"),
            "docker-compose.deploy.yml",
            true,
            &svc_refs,
        ));
        assert_eq!(
            args,
            vec![
                DOCKER_COMPOSE_SUBCOMMAND,
                "-f",
                "docker-compose.deploy.yml",
                "-p",
                "insight",
                "up",
                "--no-build",
                "--pull",
                "never",
                "-d",
                "openbao",
                "postgres",
            ]
        );
        assert!(!args.iter().any(|arg| arg == "--build"));
    }

    #[test]
    fn should_pull_before_up_pulls_only_without_archives_or_no_build() {
        // Default build path with no local archives: refresh floating tags.
        assert!(should_pull_before_up(0, false));
        // Local archives loaded: images are already present, skip the pull.
        assert!(!should_pull_before_up(3, false));
        // `--no-build` is the air-gapped contract: never reach a registry,
        // even when no archives were loaded (e.g. images preloaded
        // externally, or an empty/wrong --image-archive-dir).
        assert!(!should_pull_before_up(0, true));
        assert!(!should_pull_before_up(2, true));
    }

    #[test]
    fn resolve_effective_secrets_dir_returns_none_without_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(resolve_effective_secrets_dir(&state_path, dir.path()).is_none());
    }

    #[test]
    fn resolve_effective_secrets_dir_returns_absolute_when_state_uses_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let abs_secrets = dir.path().join("custom-secrets");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: Some(abs_secrets.clone()),
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        assert_eq!(
            resolve_effective_secrets_dir(&state_path, dir.path()),
            Some(abs_secrets)
        );
    }

    #[test]
    fn resolve_effective_secrets_dir_joins_relative_path_with_compose_dir() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: Some(PathBuf::from("secrets")),
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        assert_eq!(
            resolve_effective_secrets_dir(&state_path, dir.path()),
            Some(dir.path().join("secrets"))
        );
    }

    #[test]
    fn test_is_image_archive_extensions() {
        assert!(is_image_archive(Path::new("image.tar")));
        assert!(is_image_archive(Path::new("image.TAR")));
        assert!(is_image_archive(Path::new("image.tgz")));
        assert!(is_image_archive(Path::new("image.TGZ")));
        assert!(is_image_archive(Path::new("image.tar.gz")));
        assert!(is_image_archive(Path::new("image.TAR.GZ")));
        assert!(!is_image_archive(Path::new("image.zip")));
        assert!(!is_image_archive(Path::new("image")));
    }

    #[test]
    fn test_parse_container_state_with_health() {
        let (status, health) = parse_container_state("running|healthy\n");
        assert_eq!(status, "running");
        assert_eq!(health.as_deref(), Some("healthy"));
    }

    #[test]
    fn test_parse_container_state_without_health() {
        let (status, health) = parse_container_state("exited|\n");
        assert_eq!(status, "exited");
        assert!(health.is_none());
    }

    #[test]
    fn test_parse_container_state_missing_delimiter() {
        let (status, health) = parse_container_state("running");
        assert_eq!(status, "running");
        assert!(health.is_none());
    }

    /// Closes #588 §4a: a port collision on the host-side `PostgreSQL`
    /// publish must abort with an actionable message before
    /// `docker compose up` half-creates containers.
    #[test]
    fn preflight_host_port_aborts_when_already_bound() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
        let port = listener.local_addr().expect("addr").port();
        let remediation = "set POSTGRES_HOST_PORT=<unused-port> in .env, \
             or pass --postgres-host-port <unused-port>";
        let err = preflight_host_port("127.0.0.1", port, remediation).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&port.to_string()),
            "diagnostic must name the busy port, got: {msg}"
        );
        assert!(
            msg.contains("POSTGRES_HOST_PORT"),
            "diagnostic must name the env var to override, got: {msg}"
        );
        assert!(
            msg.contains("--postgres-host-port"),
            "diagnostic must name the CLI flag, got: {msg}"
        );
    }

    #[test]
    fn preflight_host_port_succeeds_when_free() {
        // Pick a free port by binding+dropping the listener. The OS may
        // reassign that ephemeral port to another process before
        // `preflight_host_port` re-binds it (CI runners with high port
        // churn hit this), so retry a handful of times before failing —
        // the goal is to assert the success path, not the kernel's
        // ephemeral-port allocator.
        let mut last_err: Option<anyhow::Error> = None;
        for _ in 0..16 {
            let port = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
                l.local_addr().expect("addr").port()
            };
            match preflight_host_port("127.0.0.1", port, "free the listener and retry") {
                Ok(()) => return,
                Err(err) => last_err = Some(err),
            }
        }
        panic!(
            "free port must pass preflight after retries: {}",
            last_err.expect("at least one attempt failed")
        );
    }

    /// Closes #588 §4a: `infra install` only invokes `docker compose
    /// up` against the base compose file (the override files written
    /// when `--openbao-bind` / `--http01-admin-bind` is set are not
    /// layered in until `infra up` / `init`), so the install-time bind
    /// is always on 127.0.0.1.  The preflight must therefore check the
    /// localhost openbao / http01 ports unconditionally — skipping them
    /// based on a recorded override intent reintroduces the half-up
    /// state where openbao starts but http01 fails to bind 127.0.0.1:8080.
    ///
    /// The test holds 8200 itself while the preflight runs, rather than
    /// expecting a free 8200 to pass: other tests in this binary hold
    /// the default port as a sentinel, so a port seen free can be taken
    /// before the preflight binds it.  Where another holder already has
    /// it, that holder may release it mid-check, so a pass only retries.
    #[test]
    fn preflight_compose_published_ports_checks_openbao_localhost_during_install() {
        for _ in 0..16 {
            let _sentinel = std::net::TcpListener::bind((
                "127.0.0.1",
                bootroot::host_port::DEFAULT_OPENBAO_HOST_PORT,
            ))
            .ok();
            if let Err(err) = preflight_compose_published_ports(
                &["openbao".to_string()],
                default_host_ports(),
                &no_running_container,
                &mut never_left_to_compose,
            ) {
                assert!(err.to_string().contains("8200"), "{err}");
                return;
            }
        }
        panic!("preflight must abort while 8200 is held");
    }

    /// A `docker compose port` query that never answers, as when the
    /// instance has no running container for the service.
    fn no_running_container(_service: &str, _container_port: u16) -> Result<String> {
        anyhow::bail!("docker compose failed: no container found")
    }

    /// A report sink for tests whose query never recognises a port.
    fn never_left_to_compose(service: &str, port: u16) {
        panic!("{service} port {port} must not be left to compose");
    }

    /// Every core service with the container port the preflight must ask
    /// Compose about and the `.env` variable and flag its remediation
    /// names.
    fn core_services() -> [(&'static str, u16, &'static str, &'static str); 4] {
        [
            (
                "postgres",
                5432,
                POSTGRES_HOST_PORT_ENV,
                "--postgres-host-port",
            ),
            (
                "openbao",
                8200,
                OPENBAO_HOST_PORT_ENV,
                "--openbao-host-port",
            ),
            ("step-ca", 9000, STEPCA_HOST_PORT_ENV, "--stepca-host-port"),
            (
                RESPONDER_SERVICE_NAME,
                8080,
                HTTP01_ADMIN_HOST_PORT_ENV,
                "--http01-admin-host-port",
            ),
        ]
    }

    /// A port the instance's own running container already publishes on
    /// `127.0.0.1` for that service is left to `docker compose up`: the
    /// preflight neither binds nor refuses it, and reports it back so
    /// `infra install` can say so.  A sentinel holds the port, so a bind
    /// would have failed.  The query is asked about the service and its
    /// container port, and its answer carries Compose's trailing newline.
    #[test]
    fn preflight_leaves_a_port_published_by_the_own_container_to_compose() {
        for (service, container_port, _, _) in core_services() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
            let port = listener.local_addr().expect("addr").port();
            let asked = std::cell::RefCell::new(Vec::new());
            let query = |queried: &str, queried_port: u16| -> Result<String> {
                asked.borrow_mut().push((queried.to_string(), queried_port));
                Ok(format!("127.0.0.1:{port}\n"))
            };
            let services = [service.to_string()];
            let mut skipped = Vec::new();
            preflight_compose_published_ports(
                &services,
                host_ports_with(service, port),
                &query,
                &mut |left: &str, left_port| skipped.push((left.to_string(), left_port)),
            )
            .expect("a port held by the own container must pass");
            assert_eq!(skipped, vec![(service.to_string(), port)], "{service}");
            assert_eq!(
                asked.into_inner(),
                vec![(service.to_string(), container_port)],
                "{service} must be queried on its container port"
            );
            drop(listener);
        }
    }

    /// A port recognised as the own container's is reported the moment it
    /// is recognised, so a later service's foreign collision, which aborts
    /// the preflight, does not discard it: the operator still sees that
    /// the `openbao` port was recognised alongside the `postgres` refusal.
    #[test]
    fn preflight_reports_a_recognised_port_before_a_later_port_is_refused() {
        let own = std::net::TcpListener::bind("127.0.0.1:0").expect("bind own sentinel");
        let own_port = own.local_addr().expect("addr").port();
        let foreign = std::net::TcpListener::bind("127.0.0.1:0").expect("bind foreign sentinel");
        let foreign_port = foreign.local_addr().expect("addr").port();
        let query = |service: &str, _: u16| -> Result<String> {
            match service {
                "openbao" => Ok(format!("127.0.0.1:{own_port}\n")),
                _ => anyhow::bail!("docker compose failed: no container found"),
            }
        };
        let mut ports = host_ports_with("openbao", own_port);
        ports.postgres = foreign_port;
        let services = ["openbao".to_string(), "postgres".to_string()];
        let mut reported = Vec::new();
        let err =
            preflight_compose_published_ports(&services, ports, &query, &mut |service, port| {
                reported.push((service.to_string(), port));
            })
            .expect_err("a foreign listener on the PostgreSQL port must be refused");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!(
                "host port 127.0.0.1:{foreign_port} is already in use"
            )),
            "{msg}"
        );
        assert!(msg.contains(POSTGRES_HOST_PORT_ENV), "{msg}");
        assert!(msg.contains("--postgres-host-port"), "{msg}");
        assert_eq!(reported, vec![("openbao".to_string(), own_port)]);
        drop(own);
        drop(foreign);
    }

    /// Every answer other than exactly `127.0.0.1:<resolved port>` leaves
    /// today's bind check in place: another port (this project's
    /// container for a different service, say), another address
    /// (including IPv6 loopback and the wildcard an override publishes
    /// on), empty or unparsable output, and a failed query.  Each is
    /// refused with today's message and remediation.
    #[test]
    fn preflight_refuses_a_held_port_on_any_other_answer() {
        for (service, _, env_key, flag) in core_services() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
            let port = listener.local_addr().expect("addr").port();
            let other_port = port.checked_add(1).unwrap_or(port - 1);
            let answers: Vec<Option<String>> = vec![
                Some(format!("127.0.0.1:{other_port}\n")),
                Some(format!("[::1]:{port}\n")),
                Some(format!("0.0.0.0:{port}\n")),
                Some(format!("[::]:{port}\n")),
                Some(format!("127.0.0.2:{port}\n")),
                Some(String::new()),
                Some("\n".to_string()),
                Some(format!("127.0.0.1:{port} extra\n")),
                Some("not an address\n".to_string()),
                None,
            ];
            for answer in answers {
                let query = |_: &str, _: u16| -> Result<String> {
                    answer
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("docker compose failed: daemon unreachable"))
                };
                let services = [service.to_string()];
                let err = preflight_compose_published_ports(
                    &services,
                    host_ports_with(service, port),
                    &query,
                    &mut never_left_to_compose,
                )
                .expect_err("a held port must be refused unless the own container holds it");
                let msg = err.to_string();
                assert!(
                    msg.contains(&format!("host port 127.0.0.1:{port} is already in use")),
                    "{service} answer {answer:?}: {msg}"
                );
                assert!(msg.contains(env_key), "{service} answer {answer:?}: {msg}");
                assert!(msg.contains(flag), "{service} answer {answer:?}: {msg}");
            }
            drop(listener);
        }
    }

    /// The compose-declared defaults, for tests that only exercise one
    /// service and want the rest left alone.
    fn default_host_ports() -> HostPorts {
        HostPorts {
            postgres: bootroot::db::DEFAULT_POSTGRES_HOST_PORT,
            openbao: bootroot::host_port::DEFAULT_OPENBAO_HOST_PORT,
            stepca: bootroot::host_port::DEFAULT_STEPCA_HOST_PORT,
            http01_admin: bootroot::host_port::DEFAULT_HTTP01_ADMIN_HOST_PORT,
        }
    }

    /// `infra install` args with every optional field unset, so a test
    /// can set just the ones it exercises.
    fn install_args(compose_file: PathBuf) -> InfraInstallArgs {
        InfraInstallArgs {
            openbao_allow_classical_key_exchange: false,
            compose_file: crate::cli::args::ComposeFileArgs { compose_file },
            instance_name: None,
            services: default_infra_services(),
            image_archive_dir: None,
            restart_policy: "always".to_string(),
            openbao_url: "http://localhost:8200".to_string(),
            openbao_bind: None,
            openbao_tls_required: false,
            openbao_bind_wildcard: false,
            openbao_advertise_addr: None,
            http01_admin_bind: None,
            http01_admin_tls_required: false,
            http01_admin_bind_wildcard: false,
            http01_admin_advertise_addr: None,
            stepca_bind: None,
            stepca_bind_wildcard: false,
            stepca_advertise_addr: None,
            postgres_host_port: None,
            openbao_host_port: None,
            stepca_host_port: None,
            http01_admin_host_port: None,
            openbao_user: None,
            postgres_user: None,
            registrar_endpoint_host: None,
            registrar_endpoint_domain: None,
            no_build: false,
        }
    }

    /// The audit stanza lines of the two devices, as the canonical
    /// `openbao.hcl` and the sync spell them.
    const STDOUT_DEVICE_LINES: [&str; 2] =
        ["  path = \"stdout\"\n", "    file_path = \"stdout\"\n"];
    const STORE_DEVICE_LINES: [&str; 2] = [
        "  path = \"file\"\n",
        "    file_path = \"/openbao/audit/audit.log\"\n",
    ];

    /// A compose directory holding the shipped compose file and an
    /// `openbao.hcl` that declares the store-backed device.
    fn audit_device_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempdir().unwrap();
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        let compose_file = dir.path().join("docker-compose.yml");
        std::fs::copy(repo.join("docker-compose.yml"), &compose_file).unwrap();
        std::fs::create_dir_all(dir.path().join("openbao")).unwrap();
        let hcl = dir.path().join("openbao/openbao.hcl");
        let canonical = std::fs::read_to_string(repo.join("openbao/openbao.hcl")).unwrap();
        std::fs::write(
            &hcl,
            canonical
                .replace(STDOUT_DEVICE_LINES[0], STORE_DEVICE_LINES[0])
                .replace(STDOUT_DEVICE_LINES[1], STORE_DEVICE_LINES[1]),
        )
        .unwrap();
        (dir, compose_file, hcl)
    }

    fn declares(hcl: &Path, lines: [&str; 2]) -> bool {
        let content = std::fs::read_to_string(hcl).unwrap();
        lines.iter().all(|line| content.contains(line))
    }

    /// Stands in for `docker compose config` of the shipped compose file.
    fn shipped_config() -> impl Fn(&Path) -> Result<String> {
        |_| Ok(crate::commands::init::SHIPPED_COMPOSE_CONFIG.to_string())
    }

    /// A bring-up that names `openbao` needs no project to know it is
    /// reached, so it must not run `docker compose config` at all.
    fn no_config(compose_file: &Path) -> Result<String> {
        panic!("read the project of {}", compose_file.display())
    }

    /// `infra install` passes no audit override, so its base-only `up`
    /// lands on the `stdout` device even over an `openbao.hcl` an
    /// endpoint host's `init` left on the store-backed one.
    #[test]
    fn install_bring_up_sets_the_stdout_device() {
        let messages = test_messages();
        for services in [default_infra_services(), vec!["openbao".to_string()]] {
            let (_dir, compose_file, hcl) = audit_device_fixture();
            sync_openbao_audit_device_for_up(
                &compose_file,
                &services,
                None,
                &shipped_config(),
                &messages,
            )
            .unwrap();
            assert!(declares(&hcl, STDOUT_DEVICE_LINES), "{services:?}");
        }
    }

    #[test]
    fn a_bring_up_with_the_audit_override_sets_the_store_device() {
        let messages = test_messages();
        let (dir, compose_file, hcl) = audit_device_fixture();
        let override_path = dir
            .path()
            .join("compose-overrides/docker-compose.openbao-audit.yml");
        sync_openbao_audit_device_for_up(
            &compose_file,
            &["openbao".to_string()],
            None,
            &no_config,
            &messages,
        )
        .unwrap();
        assert!(declares(&hcl, STDOUT_DEVICE_LINES));
        sync_openbao_audit_device_for_up(
            &compose_file,
            &["openbao".to_string()],
            Some(&override_path),
            &no_config,
            &messages,
        )
        .unwrap();
        assert!(declares(&hcl, STORE_DEVICE_LINES));
    }

    /// A service that depends on `openbao` brings it up too, so the
    /// device follows that invocation as well.
    #[test]
    fn a_bring_up_reaching_openbao_through_a_dependency_sets_the_device() {
        let messages = test_messages();
        let (_dir, compose_file, hcl) = audit_device_fixture();
        sync_openbao_audit_device_for_up(
            &compose_file,
            &["prometheus".to_string()],
            None,
            &shipped_config(),
            &messages,
        )
        .unwrap();
        assert!(declares(&hcl, STDOUT_DEVICE_LINES));
    }

    /// The project Compose resolves decides, not the compose file's
    /// spelling: a dependency only `network_mode: service:openbao`
    /// declares, under a quoted `"services":` key, still syncs. A
    /// dependency left as a variable reference, a project that cannot be
    /// read and a failing `docker compose config` all refuse the
    /// bring-up in both locales before `openbao.hcl` is touched — on an
    /// endpoint host switched off, a miss would recreate `OpenBao`
    /// without the bind while the file device stays.
    #[test]
    fn a_bring_up_follows_the_project_compose_resolves_or_refuses() {
        let implicit = |_: &Path| -> Result<String> {
            Ok(r#"{"services": {
                "openbao": {},
                "app": {"depends_on": {"openbao": {"condition": "service_started"}}, "network_mode": "service:openbao"}
            }}"#
            .to_string())
        };
        let (_dir, compose_file, hcl) = audit_device_fixture();
        sync_openbao_audit_device_for_up(
            &compose_file,
            &["app".to_string()],
            None,
            &implicit,
            &test_messages(),
        )
        .unwrap();
        assert!(declares(&hcl, STDOUT_DEVICE_LINES));

        let uninterpolated = |_: &Path| -> Result<String> {
            Ok(r#"{"services": {
                "openbao": {},
                "app": {"depends_on": {"${TARGET}": {"condition": "service_started"}}}
            }}"#
            .to_string())
        };
        let unreadable = |_: &Path| -> Result<String> { Ok("{}".to_string()) };
        let failing = |_: &Path| -> Result<String> { anyhow::bail!("docker compose failed: boom") };
        let readers: [(&str, &ReadComposeConfig<'_>, [&str; 2]); 3] = [
            (
                "uninterpolated",
                &uninterpolated,
                ["refusing to bring it up", "기동을 거부합니다"],
            ),
            (
                "unreadable",
                &unreadable,
                ["did not return a project", "프로젝트를 반환하지 않았습니다"],
            ),
            ("failing", &failing, ["boom", "boom"]),
        ];
        let (_dir, compose_file, hcl) = audit_device_fixture();
        let before = std::fs::read_to_string(&hcl).unwrap();
        for (case, reader, markers) in readers {
            for (locale, marker) in ["en", "ko"].into_iter().zip(markers) {
                let messages = crate::i18n::Messages::new(locale).unwrap();
                let err = sync_openbao_audit_device_for_up(
                    &compose_file,
                    &["app".to_string()],
                    None,
                    reader,
                    &messages,
                )
                .expect_err(case);
                let err = format!("{err:#}");
                assert!(err.contains(marker), "{case} {locale}: {err}");
                if case != "failing" {
                    assert!(
                        err.contains(&compose_file.display().to_string()),
                        "{case} {locale}: {err}"
                    );
                }
                if case == "uninterpolated" {
                    assert!(err.contains("app"), "{case} {locale}: {err}");
                }
                assert_eq!(
                    std::fs::read_to_string(&hcl).unwrap(),
                    before,
                    "{case} {locale}"
                );
            }
        }
    }

    /// An `up` that does not bring up `openbao` leaves `openbao.hcl`
    /// alone — even when it is not what an `up` of `openbao` would
    /// write, and even when it is not a recognised stanza at all.
    #[test]
    fn a_bring_up_without_openbao_leaves_the_hcl_untouched() {
        let messages = test_messages();
        let services: Vec<String> = ["postgres", "step-ca", "bootroot-http01"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let (_dir, compose_file, hcl) = audit_device_fixture();
        let before = std::fs::read_to_string(&hcl).unwrap();
        sync_openbao_audit_device_for_up(
            &compose_file,
            &services,
            None,
            &shipped_config(),
            &messages,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&hcl).unwrap(), before);

        std::fs::write(&hcl, "hand edited\n").unwrap();
        sync_openbao_audit_device_for_up(
            &compose_file,
            &services,
            None,
            &shipped_config(),
            &messages,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&hcl).unwrap(), "hand edited\n");
        sync_openbao_audit_device_for_up(
            &compose_file,
            &["openbao".to_string()],
            None,
            &no_config,
            &messages,
        )
        .expect_err("a bring-up of openbao refuses the hand edit");
        assert_eq!(std::fs::read_to_string(&hcl).unwrap(), "hand edited\n");
    }

    /// An invalid identity must be rejected before any side effect, so
    /// a mistyped `--instance-name` leaves no `.env` behind for the next
    /// run to pick up.
    #[test]
    fn install_rejects_an_invalid_instance_name_before_writing_anything() {
        let messages = crate::i18n::test_messages();
        let dir = tempdir().unwrap();
        let compose_path = dir.path().join("docker-compose.yml");
        std::fs::write(&compose_path, COMPOSE_WITHOUT_STEPCA).unwrap();

        for invalid in ["Insight", "in sight", "-insight", "", &"a".repeat(40)] {
            let mut args = install_args(compose_path.clone());
            args.instance_name = Some(invalid.to_string());
            let err = run_infra_install_locked(
                &args,
                &crate::state_lock::hold_for_test(&dir.path().join("state.json")),
                &messages,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("39"),
                "{invalid:?} error must name the limit: {err}"
            );
            assert!(
                !dir.path().join(".env").exists(),
                "{invalid:?} must not leave an .env behind"
            );
            assert!(
                !dir.path().join("secrets").exists(),
                "{invalid:?} must not create the install directories"
            );
        }
    }

    /// Replaces one service's port in an otherwise-default `HostPorts`.
    fn host_ports_with(service: &str, port: u16) -> HostPorts {
        let mut ports = default_host_ports();
        match service {
            "postgres" => ports.postgres = port,
            "openbao" => ports.openbao = port,
            "step-ca" => ports.stepca = port,
            RESPONDER_SERVICE_NAME => ports.http01_admin = port,
            other => panic!("unexpected service {other}"),
        }
        ports
    }

    /// Returns a port that was free a moment ago.  Callers must tolerate
    /// the ephemeral-port allocator handing it to somebody else, exactly
    /// as `preflight_host_port_succeeds_when_free` does.
    fn free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr").port()
    }

    /// The three services this issue parameterised, with the `.env`
    /// variable and flag their remediation must name.
    fn parameterised_services() -> [(&'static str, &'static str, &'static str); 3] {
        [
            ("openbao", OPENBAO_HOST_PORT_ENV, "--openbao-host-port"),
            ("step-ca", STEPCA_HOST_PORT_ENV, "--stepca-host-port"),
            (
                RESPONDER_SERVICE_NAME,
                HTTP01_ADMIN_HOST_PORT_ENV,
                "--http01-admin-host-port",
            ),
        ]
    }

    /// Closes #731: the preflight binds the *resolved* host port, not
    /// the compose default, so an install onto a moved port aborts on a
    /// collision with that port.  The diagnostic names the port and both
    /// ways of moving it.
    #[test]
    fn preflight_aborts_on_a_listener_on_the_resolved_port() {
        for (service, env_key, flag) in parameterised_services() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind sentinel");
            let port = listener.local_addr().expect("addr").port();
            let err = preflight_compose_published_ports(
                &[service.to_string()],
                host_ports_with(service, port),
                &no_running_container,
                &mut never_left_to_compose,
            )
            .expect_err("a listener on the resolved port must abort the install");
            let msg = err.to_string();
            assert!(
                msg.contains(&port.to_string()),
                "{service} diagnostic must name the resolved port, got: {msg}"
            );
            assert!(
                msg.contains(env_key),
                "{service} diagnostic must name {env_key}, got: {msg}"
            );
            assert!(
                msg.contains(flag),
                "{service} diagnostic must name {flag}, got: {msg}"
            );
            drop(listener);
        }
    }

    /// Closes #731: with the host port moved, a listener on the *default*
    /// port is no longer the install's business.  Holding the default
    /// port here (or finding it already held, which is the same
    /// observation) must not make the preflight abort.
    #[test]
    fn preflight_ignores_the_default_port_once_the_resolved_port_differs() {
        for (service, _, _) in parameterised_services() {
            let default_port = match service {
                "openbao" => bootroot::host_port::DEFAULT_OPENBAO_HOST_PORT,
                "step-ca" => bootroot::host_port::DEFAULT_STEPCA_HOST_PORT,
                _ => bootroot::host_port::DEFAULT_HTTP01_ADMIN_HOST_PORT,
            };
            // Either we hold the default port for the duration of the
            // check, or somebody else already does.
            let _sentinel = std::net::TcpListener::bind(("127.0.0.1", default_port)).ok();
            // Retry to absorb the ephemeral-port allocator handing our
            // just-released port to another process.
            let mut last_err: Option<anyhow::Error> = None;
            let mut passed = false;
            for _ in 0..16 {
                let resolved = free_port();
                assert_ne!(resolved, default_port, "ephemeral port must differ");
                match preflight_compose_published_ports(
                    &[service.to_string()],
                    host_ports_with(service, resolved),
                    &no_running_container,
                    &mut never_left_to_compose,
                ) {
                    Ok(()) => {
                        passed = true;
                        break;
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            assert!(
                passed,
                "{service} preflight must ignore the default port: {}",
                last_err.expect("at least one attempt failed")
            );
        }
    }

    /// Closes #731: `HostPorts::resolve` follows flag → process env →
    /// `.env` → compile-time default, per service.
    #[test]
    fn host_ports_resolve_prefers_the_flag_then_the_env_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".env"),
            "OPENBAO_HOST_PORT=18200\nSTEPCA_HOST_PORT=19000\n",
        )
        .unwrap();
        let mut args = install_args(dir.path().join("docker-compose.yml"));
        args.openbao_host_port = Some(28200);
        let env = HostPortEnv {
            postgres: Some("15432".to_string()),
            ..HostPortEnv::default()
        };
        let ports = HostPorts::resolve_with_env(&args, dir.path(), &env);
        assert_eq!(ports.openbao, 28200, "the flag wins");
        assert_eq!(
            ports.postgres, 15432,
            "the process environment outranks `.env`"
        );
        assert_eq!(ports.stepca, 19000, "`.env` is consulted");
        assert_eq!(
            ports.http01_admin,
            bootroot::host_port::DEFAULT_HTTP01_ADMIN_HOST_PORT,
            "an unconfigured service keeps the compose default"
        );
    }

    /// Each field of [`HostPortEnv`] has to reach its own service.  The
    /// four resolvers differ only in the `(key, default)` pair they
    /// carry, so a field wired to the wrong one would still produce a
    /// plausible port and no other assertion here would notice.
    #[test]
    fn host_ports_resolve_routes_each_env_field_to_its_own_service() {
        let dir = tempfile::tempdir().unwrap();
        // Every service also has a `.env` value, so a field that failed
        // to reach its resolver would fall through to a different number
        // rather than silently matching.
        std::fs::write(
            dir.path().join(".env"),
            "POSTGRES_HOST_PORT=15400\nOPENBAO_HOST_PORT=18400\n\
             STEPCA_HOST_PORT=19400\nHTTP01_ADMIN_HOST_PORT=18500\n",
        )
        .unwrap();
        let args = install_args(dir.path().join("docker-compose.yml"));
        let env = HostPortEnv {
            postgres: Some("15432".to_string()),
            openbao: Some("18200".to_string()),
            stepca: Some("19000".to_string()),
            http01_admin: Some("18080".to_string()),
        };
        let ports = HostPorts::resolve_with_env(&args, dir.path(), &env);
        assert_eq!(
            (
                ports.postgres,
                ports.openbao,
                ports.stepca,
                ports.http01_admin
            ),
            (15432, 18200, 19000, 18080)
        );
    }

    /// Closes #731: only the flags the operator actually supplied are
    /// propagated to `.env` and to the compose subprocess environment.
    #[test]
    fn host_port_flag_entries_lists_only_supplied_flags() {
        let mut args = install_args(PathBuf::from("docker-compose.yml"));
        assert!(
            host_port_flag_entries(&args).is_empty(),
            "no flags supplied means no entries"
        );
        args.postgres_host_port = Some(15433);
        args.openbao_host_port = Some(18200);
        args.stepca_host_port = Some(19000);
        args.http01_admin_host_port = Some(18080);
        let entries = host_port_flag_entries(&args);
        assert_eq!(
            entries,
            vec![
                (POSTGRES_HOST_PORT_ENV, "15433".to_string()),
                (OPENBAO_HOST_PORT_ENV, "18200".to_string()),
                (STEPCA_HOST_PORT_ENV, "19000".to_string()),
                (HTTP01_ADMIN_HOST_PORT_ENV, "18080".to_string()),
            ]
        );
    }

    /// Closes #731: the host-port flags are upserted into an existing
    /// `.env` without disturbing the other keys in it.
    #[test]
    fn install_dotenv_upserts_host_ports_into_an_existing_env() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        std::fs::write(
            &env_path,
            "POSTGRES_PASSWORD=keepme\nOPENBAO_HOST_PORT=8200\nOPERATOR_KEY=untouched\n",
        )
        .unwrap();
        let entries = vec![
            (OPENBAO_HOST_PORT_ENV, "18200".to_string()),
            (STEPCA_HOST_PORT_ENV, "19000".to_string()),
            (HTTP01_ADMIN_HOST_PORT_ENV, "18080".to_string()),
        ];
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &entries,
            None,
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            contents.contains("OPENBAO_HOST_PORT=18200"),
            "existing key must be rewritten, got: {contents}"
        );
        assert!(
            contents.contains("STEPCA_HOST_PORT=19000")
                && contents.contains("HTTP01_ADMIN_HOST_PORT=18080"),
            "absent keys must be appended, got: {contents}"
        );
        assert!(
            contents.contains("POSTGRES_PASSWORD=keepme")
                && contents.contains("OPERATOR_KEY=untouched"),
            "unrelated keys must survive, got: {contents}"
        );
        assert!(
            contents.contains("BOOTROOT_STEPCA_USER=1000:1000"),
            "the step-ca uid/gid upsert must still happen, got: {contents}"
        );
    }

    /// Closes #731: the same flags land in a freshly written `.env`,
    /// alongside the generated `PostgreSQL` credentials.
    #[test]
    fn install_dotenv_writes_host_ports_into_a_fresh_env() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        let entries = vec![
            (POSTGRES_HOST_PORT_ENV, "15433".to_string()),
            (OPENBAO_HOST_PORT_ENV, "18200".to_string()),
            (STEPCA_HOST_PORT_ENV, "19000".to_string()),
            (HTTP01_ADMIN_HOST_PORT_ENV, "18080".to_string()),
        ];
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &entries,
            None,
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        for expected in [
            "POSTGRES_HOST_PORT=15433",
            "OPENBAO_HOST_PORT=18200",
            "STEPCA_HOST_PORT=19000",
            "HTTP01_ADMIN_HOST_PORT=18080",
            "POSTGRES_USER=step",
        ] {
            assert!(
                contents.contains(expected),
                "fresh .env must contain {expected}, got: {contents}"
            );
        }
    }

    /// Closes #731: an unset flag leaves its variable out of `.env`
    /// entirely, so the compose interpolation default applies.
    #[test]
    fn install_dotenv_omits_unsupplied_host_ports() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            !contents.contains("OPENBAO_HOST_PORT"),
            "unset flags must not be written, got: {contents}"
        );
    }

    /// The identity has to land on the fresh-file path of
    /// `write_install_dotenv`, next to the generated `PostgreSQL`
    /// credentials — that is the `.env` every later command reads the
    /// project back from.
    #[test]
    fn install_dotenv_records_the_instance_on_a_fresh_env() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "insight",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            contents.contains("BOOTROOT_INSTANCE=insight"),
            "fresh .env must record the identity, got: {contents}"
        );
    }

    /// The existing-file path upserts instead of appending, so repeated
    /// installs cannot accumulate duplicate `BOOTROOT_INSTANCE` lines —
    /// and the operator-authored keys plus the previously generated
    /// `PostgreSQL` password survive.
    #[test]
    fn install_dotenv_upserts_the_instance_into_an_existing_env() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        std::fs::write(
            &env_path,
            "POSTGRES_PASSWORD=keepme\nBOOTROOT_INSTANCE=insight\nOPERATOR_KEY=untouched\n",
        )
        .unwrap();
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "security",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert_eq!(
            contents
                .lines()
                .filter(|line| line.starts_with("BOOTROOT_INSTANCE="))
                .count(),
            1,
            "the identity must be upserted, not duplicated, got: {contents}"
        );
        assert!(contents.contains("BOOTROOT_INSTANCE=security"));
        assert!(
            contents.contains("POSTGRES_PASSWORD=keepme")
                && contents.contains("OPERATOR_KEY=untouched"),
            "unrelated keys must survive, got: {contents}"
        );
    }

    /// `--openbao-user` lands in a fresh `.env` and is upserted into an
    /// existing one; an install without it writes no key and keeps one an
    /// earlier install recorded.
    #[test]
    fn install_dotenv_records_the_openbao_user_only_when_given() {
        let messages = crate::i18n::test_messages();

        let fresh_without = tempfile::tempdir().unwrap();
        let env_path = fresh_without.path().join(".env");
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            !contents.contains(OPENBAO_USER_ENV_KEY),
            "no option, no key: {contents}"
        );

        let fresh_with = tempfile::tempdir().unwrap();
        let env_path = fresh_with.path().join(".env");
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            Some("1:2"),
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            contents.contains("BOOTROOT_OPENBAO_USER=1:2\n"),
            "{contents}"
        );
        assert!(contents.contains("POSTGRES_PASSWORD="), "{contents}");

        // A later install without the option keeps the recorded value.
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let kept = std::fs::read_to_string(&env_path).unwrap();
        assert_eq!(kept.matches("BOOTROOT_OPENBAO_USER=").count(), 1, "{kept}");
        assert!(kept.contains("BOOTROOT_OPENBAO_USER=1:2\n"), "{kept}");

        // A later install with another value rewrites it in place.
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            Some("3:4"),
            None,
            &messages,
        )
        .unwrap();
        let changed = std::fs::read_to_string(&env_path).unwrap();
        assert_eq!(
            changed.matches("BOOTROOT_OPENBAO_USER=").count(),
            1,
            "{changed}"
        );
        assert!(changed.contains("BOOTROOT_OPENBAO_USER=3:4\n"), "{changed}");

        // An existing `.env` without the key gets it appended, and an
        // install without the option leaves such a file without it.
        let existing = tempfile::tempdir().unwrap();
        let env_path = existing.path().join(".env");
        std::fs::write(&env_path, "POSTGRES_PASSWORD=keepme\n").unwrap();
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        assert!(
            !std::fs::read_to_string(&env_path)
                .unwrap()
                .contains(OPENBAO_USER_ENV_KEY)
        );
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            Some("5:6"),
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            contents.contains("BOOTROOT_OPENBAO_USER=5:6\n")
                && contents.contains("POSTGRES_PASSWORD=keepme"),
            "{contents}"
        );
    }

    /// `--postgres-user` lands under its own key, beside and apart from
    /// `--openbao-user`: written only when given, kept by a later install
    /// without it, rewritten in place by one with another value.
    #[test]
    fn install_dotenv_records_the_postgres_user_only_when_given() {
        let messages = crate::i18n::test_messages();

        let fresh_without = tempfile::tempdir().unwrap();
        let env_path = fresh_without.path().join(".env");
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            !contents.contains(POSTGRES_USER_ENV_KEY),
            "no option, no key: {contents}"
        );

        let fresh_with = tempfile::tempdir().unwrap();
        let env_path = fresh_with.path().join(".env");
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            Some("1:2"),
            Some("3:4"),
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            contents.contains("BOOTROOT_OPENBAO_USER=1:2\n")
                && contents.contains("BOOTROOT_POSTGRES_USER=3:4\n"),
            "{contents}"
        );

        // A later install without either option keeps both values.
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let kept = std::fs::read_to_string(&env_path).unwrap();
        assert_eq!(kept, contents);

        // A later install with only `--postgres-user` rewrites that key in
        // place and leaves the OpenBao one alone.
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            Some("5:6"),
            &messages,
        )
        .unwrap();
        let changed = std::fs::read_to_string(&env_path).unwrap();
        assert_eq!(
            changed.matches("BOOTROOT_POSTGRES_USER=").count(),
            1,
            "{changed}"
        );
        assert!(
            changed.contains("BOOTROOT_POSTGRES_USER=5:6\n")
                && changed.contains("BOOTROOT_OPENBAO_USER=1:2\n"),
            "{changed}"
        );

        // An existing `.env` without the key gets it appended.
        let existing = tempfile::tempdir().unwrap();
        let env_path = existing.path().join(".env");
        std::fs::write(&env_path, "POSTGRES_PASSWORD=keepme\n").unwrap();
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "bootroot",
            &[],
            None,
            Some("7:8"),
            &messages,
        )
        .unwrap();
        let contents = std::fs::read_to_string(&env_path).unwrap();
        assert!(
            contents.contains("BOOTROOT_POSTGRES_USER=7:8\n")
                && contents.contains("POSTGRES_PASSWORD=keepme")
                && !contents.contains(OPENBAO_USER_ENV_KEY),
            "{contents}"
        );
    }

    /// Repeated installs must converge, not accumulate.
    #[test]
    fn install_dotenv_instance_write_is_idempotent() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let env_path = dir.path().join(".env");
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "insight",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let first = std::fs::read_to_string(&env_path).unwrap();
        write_install_dotenv(
            &env_path,
            "1000:1000",
            "insight",
            &[],
            None,
            None,
            &messages,
        )
        .unwrap();
        let second = std::fs::read_to_string(&env_path).unwrap();
        assert_eq!(first, second);
    }

    /// Closes #731: a resolved `OpenBao` host port reaches a pre-existing
    /// `state.json` even when no bind intent was touched.
    #[test]
    fn sync_state_openbao_url_updates_an_existing_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_allow_classical_key_exchange: true,
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        sync_state_openbao_url_to(&state_path, "http://localhost:18200", &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(reloaded.openbao_allow_classical_key_exchange);
        assert_eq!(reloaded.openbao_url, "http://localhost:18200");
    }

    /// Closes #731: a host-port-only install must not start writing a
    /// `state.json` where it writes none today — that would make the
    /// next `bootroot init` prompt to overwrite existing state.
    #[test]
    fn sync_state_openbao_url_creates_no_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        sync_state_openbao_url_to(&state_path, "http://localhost:18200", &messages).unwrap();

        assert!(
            !state_path.exists(),
            "no state file may be created by the host-port sync"
        );
    }

    /// Closes #731: the http01 and step-ca savers record the
    /// install-time `OpenBao` endpoint on the pre-existing-state path too,
    /// not just when they create the file.
    #[test]
    fn bind_intent_savers_record_the_resolved_openbao_url() {
        let messages = crate::i18n::test_messages();
        let moved_url = "http://localhost:18200";

        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            ..Default::default()
        }
        .save(&state_path)
        .unwrap();
        save_http01_admin_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8080",
            None,
            moved_url,
            &messages,
        )
        .unwrap();
        assert_eq!(
            StateFile::load(&state_path).unwrap().openbao_url,
            moved_url,
            "http01 saver must record the resolved URL on an existing state file"
        );

        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            ..Default::default()
        }
        .save(&state_path)
        .unwrap();
        save_stepca_bind_intent_to(&state_path, "192.168.1.10:9000", None, moved_url, &messages)
            .unwrap();
        assert_eq!(
            StateFile::load(&state_path).unwrap().openbao_url,
            moved_url,
            "step-ca saver must record the resolved URL on an existing state file"
        );

        // Fresh-state path, for both savers.
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_openbao_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8200",
            None,
            moved_url,
            &messages,
        )
        .unwrap();
        assert_eq!(
            StateFile::load(&state_path).unwrap().openbao_url,
            moved_url,
            "a newly created state file must carry the resolved URL"
        );
    }

    #[test]
    fn resolve_override_returns_none_when_no_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let result = resolve_openbao_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn resolve_override_returns_none_when_no_bind_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let result = resolve_openbao_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn find_override_returns_none_when_no_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(find_openbao_exposed_override(&state_path, dir.path()).is_none());
    }

    #[test]
    fn find_override_returns_none_when_no_bind_addr() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        assert!(find_openbao_exposed_override(&state_path, dir.path()).is_none());
    }

    #[test]
    fn find_override_returns_path_when_bind_addr_and_override_present() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        write_openbao_exposed_override(dir.path(), "192.168.1.10:8200", &messages).unwrap();
        assert!(find_openbao_exposed_override(&state_path, dir.path()).is_some());
    }

    /// A deployment carrying both an `OpenBao` non-loopback bind intent
    /// and an enabled registrar predicate reaches Compose with the base
    /// file and both overrides, in the pinned order.
    #[test]
    fn both_openbao_overrides_reach_the_bring_up_in_the_pinned_order() {
        let messages = crate::i18n::test_messages();
        // A physical, world-traversable base: the ancestor rule refuses
        // the platform temporary directory on macOS, where `$TMPDIR` is
        // `0700` and `/tmp` is a symbolic link.
        let physical_tmp = Path::new("/tmp").canonicalize().expect("physical /tmp");
        let dir = tempfile::Builder::new()
            .prefix("bootroot-infra-up")
            .tempdir_in(physical_tmp)
            .unwrap();
        std::fs::set_permissions(
            dir.path(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
        )
        .unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            registrar_endpoint: Some(crate::state::RegistrarEndpointState {
                enabled: true,
                domain: "example.com".to_string(),
                host: "host".to_string(),
            }),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        write_openbao_exposed_override(dir.path(), "192.168.1.10:8200", &messages).unwrap();
        let store_dir = dir.path().join("audit-store");
        bootroot::registrar::audit_store::create_layout(
            &store_dir,
            bootroot::fs_util::current_process_euid(),
        )
        .unwrap();
        crate::commands::audit_store::write_audit_override(dir.path(), &store_dir, &messages)
            .unwrap();

        let exposed = find_openbao_exposed_override(&state_path, dir.path())
            .expect("the port override is selected");
        let audit = crate::commands::audit_store::resolve_audit_override(
            &state_path,
            dir.path(),
            bootroot::fs_util::current_process_euid(),
            &messages,
        )
        .expect("the audit override resolves")
        .expect("the audit override is selected");

        let compose = "docker-compose.yml";
        let exposed_str = exposed.to_string_lossy().into_owned();
        let audit_str = audit.to_string_lossy().into_owned();
        assert_eq!(
            up_compose_files(&UpComposeOverrides {
                compose_file: compose,
                openbao: Some(&exposed_str),
                audit: Some(&audit_str),
                responder_config: None,
                http01: None,
                stepca: None,
                postgres_tls: None,
            }),
            vec![compose, exposed_str.as_str(), audit_str.as_str()]
        );
    }

    /// The port override alone, the audit override alone, and neither.
    #[test]
    fn the_bring_up_file_order_covers_every_combination() {
        let compose = "docker-compose.yml";
        let exposed = "compose-overrides/docker-compose.openbao-exposed.yml";
        let audit = "compose-overrides/docker-compose.openbao-audit.yml";
        let files = |openbao, audit| {
            up_compose_files(&UpComposeOverrides {
                compose_file: compose,
                openbao,
                audit,
                responder_config: None,
                http01: None,
                stepca: None,
                postgres_tls: None,
            })
        };
        assert_eq!(files(Some(exposed), None), vec![compose, exposed]);
        assert_eq!(files(None, Some(audit)), vec![compose, audit]);
        assert_eq!(files(None, None), vec![compose]);
    }

    /// The `PostgreSQL` TLS override goes last, after every other file.
    #[test]
    fn the_bring_up_file_order_ends_with_the_postgres_tls_override() {
        let compose = "docker-compose.yml";
        let stepca = "compose-overrides/docker-compose.stepca-exposed.yml";
        let postgres_tls = "compose-overrides/docker-compose.postgres-tls.yml";
        let files = |stepca, postgres_tls| {
            up_compose_files(&UpComposeOverrides {
                compose_file: compose,
                openbao: None,
                audit: None,
                responder_config: None,
                http01: None,
                stepca,
                postgres_tls,
            })
        };
        assert_eq!(
            files(Some(stepca), Some(postgres_tls)),
            vec![compose, stepca, postgres_tls]
        );
        assert_eq!(files(None, Some(postgres_tls)), vec![compose, postgres_tls]);
    }

    /// Writes a compose file that declares `postgres` and a state file
    /// recording the default secrets directory, as an initialized
    /// install has them.
    fn postgres_compose_and_state(dir: &Path) -> (PathBuf, PathBuf) {
        let compose_file = dir.join("docker-compose.yml");
        std::fs::write(
            &compose_file,
            "services:\n  postgres:\n    image: postgres:18.4\n",
        )
        .unwrap();
        let state_path = dir.join("state.json");
        StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            ..Default::default()
        }
        .save(&state_path)
        .unwrap();
        (compose_file, state_path)
    }

    #[test]
    fn resolve_postgres_tls_override_is_none_before_init() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let (compose_file, state_path) = postgres_compose_and_state(dir.path());
        assert!(
            resolve_postgres_tls_override(&state_path, dir.path(), &compose_file, &messages)
                .unwrap()
                .is_none()
        );
        std::fs::remove_file(&state_path).unwrap();
        assert!(
            resolve_postgres_tls_override(&state_path, dir.path(), &compose_file, &messages)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn resolve_postgres_tls_override_returns_the_path_init_wrote() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let (compose_file, state_path) = postgres_compose_and_state(dir.path());
        let override_path = compose_overrides::write(
            dir.path(),
            ComposeOverride::PostgresTls,
            "services: {}",
            &messages,
        )
        .unwrap();
        assert!(override_path.ends_with("compose-overrides/docker-compose.postgres-tls.yml"));

        assert_eq!(
            resolve_postgres_tls_override(&state_path, dir.path(), &compose_file, &messages)
                .unwrap(),
            Some(override_path)
        );
    }

    /// The `infra up` probe of decision 6: after `init` (state.json
    /// present, the service declared), an override that exists only at
    /// its `0.7.0` place stops the run naming both paths; before
    /// `init`, or for a compose file without the service, nothing is
    /// probed; and with both files present the old one is ignored.
    #[test]
    fn infra_up_probes_the_legacy_postgres_and_responder_overrides() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let (compose_file, state_path) = postgres_compose_and_state(dir.path());
        let secrets = dir.path().join("secrets");
        for which in [ComposeOverride::PostgresTls, ComposeOverride::Responder] {
            let legacy = which.legacy_path(dir.path(), &secrets);
            std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
            std::fs::write(&legacy, "services: {}").unwrap();
        }
        let postgres =
            || resolve_postgres_tls_override(&state_path, dir.path(), &compose_file, &messages);
        let responder = || resolve_responder_compose_override(&state_path, dir.path(), &messages);
        for (result, which) in [
            (postgres(), ComposeOverride::PostgresTls),
            (responder(), ComposeOverride::Responder),
        ] {
            let err = result.expect_err("legacy-only");
            assert_eq!(
                err.to_string(),
                messages.error_compose_override_legacy_init(
                    &compose_overrides::path(dir.path(), which)
                        .display()
                        .to_string(),
                    &which
                        .legacy_path(dir.path(), &secrets)
                        .display()
                        .to_string()
                )
            );
        }

        // A compose file without `postgres` does not probe.
        let bare = dir.path().join("bare.yml");
        std::fs::write(&bare, "services: {}\n").unwrap();
        assert!(
            resolve_postgres_tls_override(&state_path, dir.path(), &bare, &messages)
                .unwrap()
                .is_none()
        );

        // Both present: the new one is used.
        for which in [ComposeOverride::PostgresTls, ComposeOverride::Responder] {
            compose_overrides::write(dir.path(), which, "services: {}", &messages).unwrap();
        }
        assert_eq!(
            postgres().unwrap(),
            Some(compose_overrides::path(
                dir.path(),
                ComposeOverride::PostgresTls
            ))
        );
        assert_eq!(
            responder().unwrap(),
            Some(compose_overrides::path(
                dir.path(),
                ComposeOverride::Responder
            ))
        );

        // Before `init`, nothing is probed.
        std::fs::remove_file(&state_path).unwrap();
        std::fs::remove_dir_all(compose_overrides::overrides_dir(dir.path())).unwrap();
        assert!(postgres().unwrap().is_none());
        assert!(responder().unwrap().is_none());
    }

    /// An exposure override whose bind intent is recorded is probed at
    /// its `0.7.0` place; without the intent nothing is read at all.
    #[test]
    fn infra_up_probes_a_recorded_exposure_override_only() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let legacy =
            ComposeOverride::StepCaExposed.legacy_path(dir.path(), &dir.path().join("secrets"));
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, "services: {}").unwrap();

        state_with_stepca_bind(None, None)
            .save(&state_path)
            .unwrap();
        assert!(
            resolve_stepca_exposed_override(&state_path, dir.path(), &messages)
                .unwrap()
                .is_none()
        );

        state_with_stepca_bind(Some("192.168.1.10:9000"), None)
            .save(&state_path)
            .unwrap();
        let err = resolve_stepca_exposed_override(&state_path, dir.path(), &messages)
            .expect_err("legacy-only");
        assert_eq!(
            err.to_string(),
            messages.error_compose_override_legacy_exposure(
                &compose_overrides::path(dir.path(), ComposeOverride::StepCaExposed)
                    .display()
                    .to_string(),
                &legacy.display().to_string()
            )
        );
    }

    /// A compose file that does not declare `postgres` gets no override,
    /// even when one is left on disk.
    #[test]
    fn resolve_postgres_tls_override_skips_a_compose_file_without_postgres() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let (compose_file, state_path) = postgres_compose_and_state(dir.path());
        std::fs::write(&compose_file, "services: {}\n").unwrap();
        let override_path = dir
            .path()
            .join("compose-overrides/docker-compose.postgres-tls.yml");
        std::fs::create_dir_all(override_path.parent().unwrap()).unwrap();
        std::fs::write(&override_path, "services: {}").unwrap();

        assert!(
            resolve_postgres_tls_override(&state_path, dir.path(), &compose_file, &messages)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn resolve_override_errors_when_bind_addr_set_but_override_missing() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        // No override file generated — resolve must error, not silently skip.
        let result = resolve_openbao_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("override") && err.contains("missing"),
            "error: {err}"
        );
    }

    #[test]
    fn has_openbao_bind_intent_errors_on_invalid_json() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        std::fs::write(&state_path, "NOT VALID JSON").unwrap();
        let result = has_openbao_bind_intent(&state_path);
        assert!(result.is_err(), "corrupted state must be a hard error");
    }

    #[test]
    fn has_openbao_bind_intent_errors_on_unreadable_state() {
        // Point at a path inside a non-existent directory so the file
        // "exists" check passes but reading fails.  We simulate this by
        // creating a file then removing read permissions.
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        std::fs::write(&state_path, r#"{"openbao_url":"x","kv_mount":"y"}"#).unwrap();
        // Remove read permissions.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let result = has_openbao_bind_intent(&state_path);
            // Restore permissions for cleanup.
            std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(result.is_err(), "unreadable state must be a hard error");
        }
    }

    #[test]
    fn resolve_override_errors_on_corrupted_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        std::fs::write(&state_path, "{{CORRUPT}}").unwrap();
        let result = resolve_openbao_exposed_override(&state_path, dir.path(), &messages);
        assert!(
            result.is_err(),
            "corrupted state must not be treated as no intent"
        );
    }

    #[test]
    fn resolve_override_errors_when_bind_addr_set_but_tls_missing() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        // Override file must exist for resolve to reach TLS validation.
        write_openbao_exposed_override(dir.path(), "192.168.1.10:8200", &messages).unwrap();
        let result = resolve_openbao_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_err());
    }

    #[test]
    fn resolve_override_returns_path_when_tls_and_override_present() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

        use crate::commands::guardrails::write_openbao_exposed_override;
        use crate::commands::init::{
            CA_CERTS_DIR, CA_ROOT_CERT_FILENAME, OPENBAO_HCL_PATH, OPENBAO_TLS_CERT_PATH,
            OPENBAO_TLS_KEY_PATH,
        };

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: Some(dir.path().join("secrets")),
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        // Generate a proper CA-signed server certificate.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["root.test".to_string()]).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Bootroot Root CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let server_key = KeyPair::generate().unwrap();
        let mut server_params = CertificateParams::new(vec!["server.test".to_string()]).unwrap();
        server_params
            .distinguished_name
            .push(DnType::CommonName, "server.test");
        let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();

        // Create TLS prerequisites with real certs.
        let cert_path = dir.path().join(OPENBAO_TLS_CERT_PATH);
        let key_path = dir.path().join(OPENBAO_TLS_KEY_PATH);
        let hcl = dir.path().join(OPENBAO_HCL_PATH);
        std::fs::create_dir_all(cert_path.parent().unwrap()).unwrap();
        std::fs::write(&cert_path, server_cert.pem()).unwrap();
        std::fs::write(&key_path, server_key.serialize_pem()).unwrap();
        std::fs::create_dir_all(hcl.parent().unwrap()).unwrap();
        std::fs::write(
            &hcl,
            r#"listener "tcp" { tls_cert_file = "/openbao/config/tls/server.crt" tls_key_file = "/openbao/config/tls/server.key" }"#,
        )
        .unwrap();

        // Write step-ca root CA cert.
        let certs_dir = dir.path().join("secrets").join(CA_CERTS_DIR);
        std::fs::create_dir_all(&certs_dir).unwrap();
        std::fs::write(certs_dir.join(CA_ROOT_CERT_FILENAME), ca_cert.pem()).unwrap();

        // Create the override file.
        write_openbao_exposed_override(dir.path(), "192.168.1.10:8200", &messages).unwrap();

        let result = resolve_openbao_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_ok());
        assert!(result.unwrap().is_some());
    }

    /// Regression: `save_openbao_bind_intent_to` must fail when an existing
    /// state file is malformed, not silently replace it with a fresh state.
    #[test]
    fn save_bind_intent_errors_on_malformed_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        std::fs::write(&state_path, "NOT VALID JSON").unwrap();
        let result = save_openbao_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8200",
            None,
            "http://localhost:8200",
            &messages,
        );
        assert!(
            result.is_err(),
            "malformed state file must be a hard error during install"
        );
    }

    /// Regression: `save_openbao_bind_intent_to` must fail when the state
    /// file exists but is not readable, not silently replace it.
    #[test]
    fn save_bind_intent_errors_on_unreadable_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let messages = crate::i18n::test_messages();
        std::fs::write(&state_path, r#"{"openbao_url":"x","kv_mount":"y"}"#).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o000)).unwrap();
            let result = save_openbao_bind_intent_to(
                &state_path,
                dir.path(),
                "192.168.1.10:8200",
                None,
                "http://localhost:8200",
                &messages,
            );
            std::fs::set_permissions(&state_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                result.is_err(),
                "unreadable state file must be a hard error during install"
            );
        }
    }

    #[test]
    fn save_bind_intent_succeeds_without_existing_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let result = save_openbao_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8200",
            None,
            "http://localhost:8200",
            &messages,
        );
        assert!(result.is_ok());
        let state = StateFile::load(&state_path).unwrap();
        assert_eq!(
            state.openbao_bind_addr.as_deref(),
            Some("192.168.1.10:8200")
        );
    }

    #[test]
    fn save_bind_intent_preserves_existing_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::from([("svc".to_string(), "pol".to_string())]),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        save_openbao_bind_intent_to(
            &state_path,
            dir.path(),
            "10.0.0.5:8200",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let reloaded = StateFile::load(&state_path).unwrap();
        assert_eq!(reloaded.openbao_bind_addr.as_deref(), Some("10.0.0.5:8200"));
        assert!(
            reloaded.policies.contains_key("svc"),
            "existing state fields must be preserved"
        );
    }

    /// Regression: re-running `infra install --openbao-bind` over an
    /// already-initialized exposed setup must reset `openbao_url` to
    /// the install-time loopback URL, not leave the old `https://…`
    /// endpoint from a previous `bootroot init`.
    #[test]
    fn save_bind_intent_resets_openbao_url_on_reinstall() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "https://192.168.1.10:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        save_openbao_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8200",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let reloaded = StateFile::load(&state_path).unwrap();
        assert_eq!(
            reloaded.openbao_url, "http://localhost:8200",
            "reinstall must reset openbao_url to the install-time loopback URL"
        );
    }

    /// Regression: re-running `infra install --openbao-bind` over an
    /// already-TLS-enabled setup must restore `openbao.hcl` to plaintext
    /// and clear the stale infra-cert entry, so the next `bootroot init`
    /// starts from HTTP as intended.
    #[test]
    fn save_bind_intent_restores_plaintext_hcl_on_reinstall() {
        use crate::commands::init::OPENBAO_HCL_PATH;
        use crate::state::{InfraCertEntry, ReloadStrategy};

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        // Simulate a previous `bootroot init` that enabled TLS.
        let hcl_path = dir.path().join(OPENBAO_HCL_PATH);
        std::fs::create_dir_all(hcl_path.parent().unwrap()).unwrap();
        std::fs::write(
            &hcl_path,
            r#"listener "tcp" { tls_cert_file = "/openbao/config/tls/server.crt" }"#,
        )
        .unwrap();

        let mut infra_certs = std::collections::BTreeMap::new();
        infra_certs.insert(
            OPENBAO_INFRA_CERT_KEY.to_string(),
            InfraCertEntry {
                cert_path: "openbao/tls/server.crt".into(),
                key_path: "openbao/tls/server.key".into(),
                sans: vec!["openbao.internal".to_string()],
                renew_before: "720h".to_string(),
                reload_strategy: ReloadStrategy::ContainerRestart {
                    container_name: "openbao".to_string(),
                },
                issued_at: None,
                expires_at: None,
            },
        );
        let state = StateFile {
            openbao_url: "https://192.168.1.10:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs,
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        // Re-run save_openbao_bind_intent_to (simulates `infra install
        // --openbao-bind` over the already-TLS-enabled setup).
        save_openbao_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8200",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();

        // HCL must be restored to plaintext.
        let content = std::fs::read_to_string(&hcl_path).unwrap();
        assert!(
            content.contains("tls_disable = 1"),
            "HCL must be restored to plaintext after reinstall with --openbao-bind"
        );
        assert!(
            !content.contains("tls_cert_file"),
            "TLS config must be removed from HCL after reinstall with --openbao-bind"
        );

        // Stale infra-cert entry must be cleared.
        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            !reloaded.infra_certs.contains_key(OPENBAO_INFRA_CERT_KEY),
            "stale infra-cert entry must be cleared on reinstall"
        );
    }

    /// Regression: re-running `infra install` without `--openbao-bind`
    /// must clear a previously stored bind intent and remove the compose
    /// override so that `infra up` does not re-expose `OpenBao`.
    #[test]
    fn clear_bind_intent_removes_state_and_override() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let loopback_url = "http://127.0.0.1:8200";
        let state = StateFile {
            openbao_url: loopback_url.to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        let override_path = override_dir.join(OPENBAO_EXPOSED_COMPOSE_OVERRIDE_NAME);
        std::fs::write(&override_path, "placeholder").unwrap();

        clear_openbao_bind_intent_to(&state_path, dir.path(), loopback_url, &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            reloaded.openbao_bind_addr.is_none(),
            "bind intent must be cleared from state"
        );
        assert!(
            !override_path.exists(),
            "compose override file must be removed"
        );
    }

    /// `clear_openbao_bind_intent_to` is a no-op when no bind intent
    /// exists.
    #[test]
    fn clear_bind_intent_noop_without_existing_intent() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        clear_openbao_bind_intent_to(&state_path, dir.path(), "http://127.0.0.1:8200", &messages)
            .unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(reloaded.openbao_bind_addr.is_none());
    }

    /// `clear_openbao_bind_intent_to` is a no-op when no state file
    /// exists.
    #[test]
    fn clear_bind_intent_noop_without_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        clear_openbao_bind_intent_to(&state_path, dir.path(), "http://127.0.0.1:8200", &messages)
            .unwrap();

        assert!(!state_path.exists());
    }

    /// Regression: a plain `infra install` after a previous
    /// `--openbao-bind` + `bootroot init` cycle must reset
    /// `openbao_url` back to the loopback endpoint.  Without this,
    /// commands that consume `state.openbao_url` (service, rotate,
    /// remote-bootstrap) keep talking to the retired external address.
    #[test]
    fn clear_bind_intent_resets_openbao_url() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        // Simulate state left behind by `bootroot init` after a
        // non-loopback install: `openbao_url` points to the external
        // HTTPS endpoint and `openbao_bind_addr` records the intent.
        let state = StateFile {
            openbao_url: "https://192.168.1.10:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(OPENBAO_EXPOSED_COMPOSE_OVERRIDE_NAME),
            "placeholder",
        )
        .unwrap();

        let loopback_url = "http://127.0.0.1:8200";
        clear_openbao_bind_intent_to(&state_path, dir.path(), loopback_url, &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            reloaded.openbao_bind_addr.is_none(),
            "bind intent must be cleared"
        );
        assert_eq!(
            reloaded.openbao_url, loopback_url,
            "openbao_url must be reset to the loopback endpoint"
        );
    }

    /// Regression: `resolve_openbao_exposed_override` must reject an
    /// override whose port mapping has been edited to differ from the
    /// bind address stored in state, preventing wildcard-confirmation
    /// bypass and host-port drift.
    #[test]
    fn resolve_override_rejects_mismatched_binding() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        // Write an override with a widened wildcard binding.
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(OPENBAO_EXPOSED_COMPOSE_OVERRIDE_NAME),
            "\
services:
  openbao:
    ports: !override
      - \"0.0.0.0:8200:8200\"
",
        )
        .unwrap();
        let result = resolve_openbao_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_err(), "widened override must be rejected");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("does not match"),
            "error should mention mismatch: {err}"
        );
    }

    /// Regression: `effective_openbao_url_from_state` must derive the
    /// HTTPS URL from the stored bind address so `infra up` unseals
    /// against the correct endpoint after the non-loopback override is
    /// applied.
    #[test]
    fn effective_url_derived_from_bind_intent() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let url = effective_openbao_url_from_state(&state_path);
        assert_eq!(url.as_deref(), Some("https://192.168.1.10:8200"));
    }

    #[test]
    fn effective_url_none_without_bind_intent() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        assert!(effective_openbao_url_from_state(&state_path).is_none());
    }

    #[test]
    fn effective_url_none_without_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(effective_openbao_url_from_state(&state_path).is_none());
    }

    /// Regression: `effective_openbao_url_from_state` must handle
    /// bracketed IPv6 bind addresses correctly.
    #[test]
    fn effective_url_ipv6_bind_address() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("[fd12::1]:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let url = effective_openbao_url_from_state(&state_path);
        assert_eq!(url.as_deref(), Some("https://[fd12::1]:8200"));
    }

    /// Regression: wildcard bind (`0.0.0.0`) must produce a loopback
    /// client URL (`https://127.0.0.1:8200`), not `https://0.0.0.0:8200`
    /// which is not a usable endpoint.
    #[test]
    fn effective_url_wildcard_bind_maps_to_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("0.0.0.0:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let url = effective_openbao_url_from_state(&state_path);
        assert_eq!(url.as_deref(), Some("https://127.0.0.1:8200"));
    }

    /// Regression: IPv6 wildcard bind (`[::]`) must produce an IPv6
    /// loopback client URL.
    #[test]
    fn effective_url_ipv6_wildcard_bind_maps_to_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("[::]:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let url = effective_openbao_url_from_state(&state_path);
        assert_eq!(url.as_deref(), Some("https://[::1]:8200"));
    }

    /// `effective_openbao_url_from_state` returns the CN-side URL
    /// derived from the bind address — even when an advertise address
    /// is stored.  The advertise address is consumed separately by
    /// remote bootstrap artifact generation, not by local commands.
    #[test]
    fn effective_url_uses_bind_addr_ignoring_advertise() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("0.0.0.0:8200".to_string()),
            openbao_advertise_addr: Some("192.168.1.10:8200".to_string()),
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let url = effective_openbao_url_from_state(&state_path);
        assert_eq!(
            url.as_deref(),
            Some("https://127.0.0.1:8200"),
            "CN-side URL must use bind addr (wildcard mapped to loopback), \
             not the advertise addr which is for remote artifacts only"
        );
    }

    /// Regression (#508): `save_openbao_bind_intent_to` must persist
    /// the advertise address so that subsequent `init` and `infra up`
    /// derive a reachable URL for remote bootstrap artifacts.
    #[test]
    fn save_bind_intent_persists_advertise_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_openbao_bind_intent_to(
            &state_path,
            dir.path(),
            "0.0.0.0:8200",
            Some("10.0.0.5:8200"),
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let state = StateFile::load(&state_path).unwrap();
        assert_eq!(state.openbao_bind_addr.as_deref(), Some("0.0.0.0:8200"));
        assert_eq!(
            state.openbao_advertise_addr.as_deref(),
            Some("10.0.0.5:8200")
        );
    }

    /// Regression: `clear_openbao_bind_intent_to` must remove the
    /// `OpenBao` infra-cert entry so that `rotate infra-cert` does not
    /// keep renewing a certificate for a now-loopback-only install.
    #[test]
    fn clear_bind_intent_removes_openbao_infra_cert() {
        use crate::state::{InfraCertEntry, ReloadStrategy};

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut infra_certs = std::collections::BTreeMap::new();
        infra_certs.insert(
            OPENBAO_INFRA_CERT_KEY.to_string(),
            InfraCertEntry {
                cert_path: dir.path().join("openbao/tls/server.crt"),
                key_path: dir.path().join("openbao/tls/server.key"),
                sans: vec!["openbao.internal".to_string()],
                renew_before: "720h".to_string(),
                reload_strategy: ReloadStrategy::ContainerRestart {
                    container_name: "bootroot-openbao".to_string(),
                },
                issued_at: None,
                expires_at: None,
            },
        );
        let state = StateFile {
            openbao_url: "https://192.168.1.10:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs,
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(OPENBAO_EXPOSED_COMPOSE_OVERRIDE_NAME),
            "placeholder",
        )
        .unwrap();

        clear_openbao_bind_intent_to(&state_path, dir.path(), "http://127.0.0.1:8200", &messages)
            .unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            !reloaded.infra_certs.contains_key(OPENBAO_INFRA_CERT_KEY),
            "openbao infra cert entry must be removed on loopback reinstall"
        );
    }

    /// Regression: `clear_openbao_bind_intent_to` must restore
    /// `openbao.hcl` to the plaintext form so that a loopback
    /// reinstall does not leave `OpenBao` configured for TLS.
    #[test]
    fn clear_bind_intent_restores_plaintext_hcl() {
        use crate::commands::init::OPENBAO_HCL_PATH;

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "https://192.168.1.10:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        // Write a TLS-enabled HCL to simulate a previous init.
        let hcl_path = dir.path().join(OPENBAO_HCL_PATH);
        std::fs::create_dir_all(hcl_path.parent().unwrap()).unwrap();
        std::fs::write(
            &hcl_path,
            r#"listener "tcp" { tls_cert_file = "/openbao/config/tls/server.crt" }"#,
        )
        .unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(OPENBAO_EXPOSED_COMPOSE_OVERRIDE_NAME),
            "placeholder",
        )
        .unwrap();

        clear_openbao_bind_intent_to(&state_path, dir.path(), "http://127.0.0.1:8200", &messages)
            .unwrap();

        let content = std::fs::read_to_string(&hcl_path).unwrap();
        assert!(
            content.contains("tls_disable = 1"),
            "HCL must be restored to plaintext after loopback reinstall"
        );
        assert!(
            !content.contains("tls_cert_file"),
            "TLS config must be removed from HCL after loopback reinstall"
        );
    }

    /// Regression: `clear_openbao_bind_intent_to` must also clear
    /// the advertise address alongside the bind address.
    #[test]
    fn clear_bind_intent_clears_advertise_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "https://192.168.1.10:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: Some("0.0.0.0:8200".to_string()),
            openbao_advertise_addr: Some("192.168.1.10:8200".to_string()),
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(OPENBAO_EXPOSED_COMPOSE_OVERRIDE_NAME),
            "placeholder",
        )
        .unwrap();

        clear_openbao_bind_intent_to(&state_path, dir.path(), "http://127.0.0.1:8200", &messages)
            .unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(reloaded.openbao_bind_addr.is_none());
        assert!(
            reloaded.openbao_advertise_addr.is_none(),
            "advertise addr must be cleared alongside bind addr"
        );
    }

    // --- HTTP-01 admin bind intent tests ---

    #[test]
    fn save_http01_bind_intent_succeeds_without_existing_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_http01_admin_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8080",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let state = StateFile::load(&state_path).unwrap();
        assert_eq!(
            state.http01_admin_bind_addr.as_deref(),
            Some("192.168.1.10:8080")
        );
    }

    #[test]
    fn save_http01_bind_intent_preserves_existing_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::from([("svc".to_string(), "pol".to_string())]),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        save_http01_admin_bind_intent_to(
            &state_path,
            dir.path(),
            "10.0.0.5:8080",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let reloaded = StateFile::load(&state_path).unwrap();
        assert_eq!(
            reloaded.http01_admin_bind_addr.as_deref(),
            Some("10.0.0.5:8080")
        );
        assert!(
            reloaded.policies.contains_key("svc"),
            "existing state fields must be preserved"
        );
    }

    #[test]
    fn save_http01_bind_intent_errors_on_malformed_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        std::fs::write(&state_path, "NOT VALID JSON").unwrap();
        let result = save_http01_admin_bind_intent_to(
            &state_path,
            dir.path(),
            "192.168.1.10:8080",
            None,
            "http://localhost:8200",
            &messages,
        );
        assert!(result.is_err(), "malformed state file must be a hard error");
    }

    #[test]
    fn clear_http01_bind_intent_removes_state_and_override() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        let override_path = override_dir.join(HTTP01_EXPOSED_COMPOSE_OVERRIDE_NAME);
        std::fs::write(&override_path, "placeholder").unwrap();

        clear_http01_admin_bind_intent_to(&state_path, dir.path(), &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            reloaded.http01_admin_bind_addr.is_none(),
            "bind intent must be cleared from state"
        );
        assert!(
            !override_path.exists(),
            "compose override file must be removed"
        );
    }

    /// Regression: clearing the HTTP-01 admin bind intent must remove
    /// the `bootroot-http01` infra-cert entry so that `rotate infra-cert`
    /// does not keep renewing a certificate for a now-loopback-only install.
    #[test]
    fn clear_http01_bind_intent_removes_infra_cert() {
        use crate::state::{InfraCertEntry, ReloadStrategy};

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut infra_certs = std::collections::BTreeMap::new();
        infra_certs.insert(
            HTTP01_ADMIN_INFRA_CERT_KEY.to_string(),
            InfraCertEntry {
                cert_path: dir.path().join("bootroot-http01/tls/server.crt"),
                key_path: dir.path().join("bootroot-http01/tls/server.key"),
                sans: vec!["responder.internal".to_string()],
                renew_before: "720h".to_string(),
                reload_strategy: ReloadStrategy::ContainerSignal {
                    container_name: "bootroot-http01".to_string(),
                    signal: "SIGHUP".to_string(),
                },
                issued_at: None,
                expires_at: None,
            },
        );
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs,
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(HTTP01_EXPOSED_COMPOSE_OVERRIDE_NAME),
            "placeholder",
        )
        .unwrap();

        clear_http01_admin_bind_intent_to(&state_path, dir.path(), &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            !reloaded
                .infra_certs
                .contains_key(HTTP01_ADMIN_INFRA_CERT_KEY),
            "http01 infra cert entry must be removed on loopback reinstall"
        );
    }

    /// Regression: re-running `infra install --http01-admin-bind` must
    /// clear a stale `bootroot-http01` infra-cert entry so that the old
    /// SAN set does not survive until the next `bootroot init`.
    #[test]
    fn save_http01_bind_intent_clears_stale_infra_cert() {
        use crate::state::{InfraCertEntry, ReloadStrategy};

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut infra_certs = std::collections::BTreeMap::new();
        infra_certs.insert(
            HTTP01_ADMIN_INFRA_CERT_KEY.to_string(),
            InfraCertEntry {
                cert_path: dir.path().join("bootroot-http01/tls/server.crt"),
                key_path: dir.path().join("bootroot-http01/tls/server.key"),
                sans: vec!["responder.internal".to_string(), "192.168.1.10".to_string()],
                renew_before: "720h".to_string(),
                reload_strategy: ReloadStrategy::ContainerSignal {
                    container_name: "bootroot-http01".to_string(),
                    signal: "SIGHUP".to_string(),
                },
                issued_at: None,
                expires_at: None,
            },
        );
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs,
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        save_http01_admin_bind_intent_to(
            &state_path,
            dir.path(),
            "10.0.0.5:8080",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            !reloaded
                .infra_certs
                .contains_key(HTTP01_ADMIN_INFRA_CERT_KEY),
            "stale infra-cert entry must be cleared on reinstall"
        );
    }

    /// Regression: re-running `infra install --http01-admin-bind B` over
    /// an already-initialized install at bind A must strip TLS from the
    /// responder config so that `infra up` before the next `init` cannot
    /// re-expose the admin API with the stale certificate from A.
    #[test]
    fn save_http01_bind_intent_strips_tls_from_responder_config() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let secrets_dir = dir.path().join("secrets");

        // Simulate an already-initialized install: state + TLS-enabled
        // responder config.
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        let config_dir = secrets_dir.join("responder");
        let template_dir = secrets_dir.join("templates");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&template_dir).unwrap();

        let tls_config = "\
listen_addr = \"0.0.0.0:80\"\n\
admin_addr = \"0.0.0.0:8080\"\n\
hmac_secret = \"test-hmac\"\n\
tls_cert_path = \"/app/bootroot-http01/tls/server.crt\"\n\
tls_key_path = \"/app/bootroot-http01/tls/server.key\"\n";
        std::fs::write(config_dir.join("responder.toml"), tls_config).unwrap();
        std::fs::write(template_dir.join("responder.toml.ctmpl"), tls_config).unwrap();

        // Re-install with a different bind address.
        save_http01_admin_bind_intent_to(
            &state_path,
            dir.path(),
            "10.0.0.5:8080",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();

        // Responder config must no longer contain TLS paths.
        let config = std::fs::read_to_string(config_dir.join("responder.toml")).unwrap();
        assert!(
            !config.contains("tls_cert_path"),
            "TLS must be stripped from responder config after reinstall: {config}"
        );
        assert!(
            !config.contains("tls_key_path"),
            "TLS must be stripped from responder config after reinstall: {config}"
        );
        assert!(
            config.contains("hmac_secret"),
            "non-TLS fields must be preserved: {config}"
        );

        let template = std::fs::read_to_string(template_dir.join("responder.toml.ctmpl")).unwrap();
        assert!(
            !template.contains("tls_cert_path"),
            "TLS must be stripped from responder template after reinstall: {template}"
        );
    }

    #[test]
    fn clear_http01_bind_intent_noop_without_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        clear_http01_admin_bind_intent_to(&state_path, dir.path(), &messages).unwrap();
        assert!(!state_path.exists());
    }

    #[test]
    fn save_http01_bind_intent_persists_advertise_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_http01_admin_bind_intent_to(
            &state_path,
            dir.path(),
            "0.0.0.0:8080",
            Some("10.0.0.5:8080"),
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let state = StateFile::load(&state_path).unwrap();
        assert_eq!(
            state.http01_admin_bind_addr.as_deref(),
            Some("0.0.0.0:8080")
        );
        assert_eq!(
            state.http01_admin_advertise_addr.as_deref(),
            Some("10.0.0.5:8080")
        );
    }

    #[test]
    fn clear_http01_bind_intent_clears_advertise_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("0.0.0.0:8080".to_string()),
            http01_admin_advertise_addr: Some("192.168.1.10:8080".to_string()),
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        let override_path = override_dir.join(HTTP01_EXPOSED_COMPOSE_OVERRIDE_NAME);
        std::fs::write(&override_path, "placeholder").unwrap();

        clear_http01_admin_bind_intent_to(&state_path, dir.path(), &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(reloaded.http01_admin_bind_addr.is_none());
        assert!(
            reloaded.http01_admin_advertise_addr.is_none(),
            "advertise addr must be cleared alongside bind addr"
        );
    }

    #[test]
    fn has_http01_admin_bind_intent_returns_false_without_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(!has_http01_admin_bind_intent(&state_path).unwrap());
    }

    #[test]
    fn has_http01_admin_bind_intent_returns_true_when_set() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        assert!(has_http01_admin_bind_intent(&state_path).unwrap());
    }

    #[test]
    fn has_http01_admin_bind_intent_errors_on_corrupted_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        std::fs::write(&state_path, "NOT VALID JSON").unwrap();
        assert!(
            has_http01_admin_bind_intent(&state_path).is_err(),
            "corrupted state must be a hard error"
        );
    }

    #[test]
    fn resolve_http01_override_returns_none_when_no_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let result = resolve_http01_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn resolve_http01_override_returns_none_when_no_bind_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let result = resolve_http01_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_ok());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn resolve_http01_override_errors_when_bind_addr_set_but_override_missing() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let result = resolve_http01_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("override") && err.contains("missing"),
            "error: {err}"
        );
    }

    #[test]
    fn resolve_http01_override_returns_path_when_tls_and_override_present() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

        use crate::commands::guardrails::write_http01_exposed_override;
        use crate::commands::init::{
            CA_CERTS_DIR, CA_ROOT_CERT_FILENAME, RESPONDER_CONFIG_DIR, RESPONDER_CONFIG_NAME,
        };

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: Some(dir.path().join("secrets")),
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        // Generate a proper CA-signed server certificate.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["root.test".to_string()]).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Bootroot Root CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.clone().self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::new(ca_params, ca_key);

        let server_key = KeyPair::generate().unwrap();
        let mut server_params = CertificateParams::new(vec!["server.test".to_string()]).unwrap();
        server_params
            .distinguished_name
            .push(DnType::CommonName, "server.test");
        let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();

        // Create TLS prerequisites with real certs.
        let responder_dir = dir.path().join("secrets").join(RESPONDER_CONFIG_DIR);
        std::fs::create_dir_all(&responder_dir).unwrap();
        let tls_dir = dir
            .path()
            .join("secrets")
            .join("bootroot-http01")
            .join("tls");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::write(tls_dir.join("server.crt"), server_cert.pem()).unwrap();
        std::fs::write(tls_dir.join("server.key"), server_key.serialize_pem()).unwrap();

        // Write responder.toml with TLS paths.
        std::fs::write(
            responder_dir.join(RESPONDER_CONFIG_NAME),
            "\
hmac_secret = \"test\"
tls_cert_path = \"/app/bootroot-http01/tls/server.crt\"
tls_key_path = \"/app/bootroot-http01/tls/server.key\"
",
        )
        .unwrap();

        // Write step-ca root CA cert.
        let certs_dir = dir.path().join("secrets").join(CA_CERTS_DIR);
        std::fs::create_dir_all(&certs_dir).unwrap();
        std::fs::write(certs_dir.join(CA_ROOT_CERT_FILENAME), ca_cert.pem()).unwrap();

        // Create the override file.
        write_http01_exposed_override(dir.path(), "192.168.1.10:8080", &messages).unwrap();

        let result = resolve_http01_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_ok());
        assert!(result.unwrap().is_some());
    }

    #[test]
    fn resolve_http01_override_errors_when_tls_missing() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        // Override file must exist for resolve to reach TLS validation.
        write_http01_exposed_override(dir.path(), "192.168.1.10:8080", &messages).unwrap();
        let result = resolve_http01_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_err());
    }

    // --- step-ca bind intent tests ---

    /// Builds a `StateFile` with only the step-ca bind fields set.
    fn state_with_stepca_bind(bind_addr: Option<&str>, advertise_addr: Option<&str>) -> StateFile {
        StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: bind_addr.map(str::to_string),
            stepca_advertise_addr: advertise_addr.map(str::to_string),
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        }
    }

    #[test]
    fn save_stepca_bind_intent_succeeds_without_existing_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_stepca_bind_intent_to(
            &state_path,
            "192.168.1.10:9000",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let state = StateFile::load(&state_path).unwrap();
        assert_eq!(state.stepca_bind_addr.as_deref(), Some("192.168.1.10:9000"));
        assert!(state.stepca_advertise_addr.is_none());
    }

    #[test]
    fn save_stepca_bind_intent_preserves_existing_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut state = state_with_stepca_bind(None, None);
        state.policies.insert("svc".to_string(), "pol".to_string());
        state.save(&state_path).unwrap();
        save_stepca_bind_intent_to(
            &state_path,
            "10.0.0.5:9000",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let reloaded = StateFile::load(&state_path).unwrap();
        assert_eq!(reloaded.stepca_bind_addr.as_deref(), Some("10.0.0.5:9000"));
        assert!(
            reloaded.policies.contains_key("svc"),
            "existing state fields must be preserved"
        );
    }

    #[test]
    fn save_stepca_bind_intent_persists_advertise_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_stepca_bind_intent_to(
            &state_path,
            "0.0.0.0:9000",
            Some("192.168.1.10:9000"),
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        let state = StateFile::load(&state_path).unwrap();
        assert_eq!(state.stepca_bind_addr.as_deref(), Some("0.0.0.0:9000"));
        assert_eq!(
            state.stepca_advertise_addr.as_deref(),
            Some("192.168.1.10:9000")
        );
    }

    #[test]
    fn save_stepca_bind_intent_errors_on_malformed_state() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        std::fs::write(&state_path, "NOT VALID JSON").unwrap();
        let result = save_stepca_bind_intent_to(
            &state_path,
            "192.168.1.10:9000",
            None,
            "http://localhost:8200",
            &messages,
        );
        assert!(result.is_err(), "malformed state file must be a hard error");
    }

    #[test]
    fn clear_stepca_bind_intent_removes_state_and_override() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        state_with_stepca_bind(Some("192.168.1.10:9000"), None)
            .save(&state_path)
            .unwrap();
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        let override_path = override_dir.join(STEPCA_EXPOSED_COMPOSE_OVERRIDE_NAME);
        std::fs::write(&override_path, "placeholder").unwrap();

        clear_stepca_bind_intent_to(&state_path, dir.path(), &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(
            reloaded.stepca_bind_addr.is_none(),
            "bind intent must be cleared from state"
        );
        assert!(
            !override_path.exists(),
            "compose override file must be removed"
        );
    }

    #[test]
    fn clear_stepca_bind_intent_clears_advertise_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        state_with_stepca_bind(Some("0.0.0.0:9000"), Some("192.168.1.10:9000"))
            .save(&state_path)
            .unwrap();

        clear_stepca_bind_intent_to(&state_path, dir.path(), &messages).unwrap();

        let reloaded = StateFile::load(&state_path).unwrap();
        assert!(reloaded.stepca_bind_addr.is_none());
        assert!(
            reloaded.stepca_advertise_addr.is_none(),
            "advertise addr must be cleared together with bind intent"
        );
    }

    #[test]
    fn clear_stepca_bind_intent_noop_without_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        assert!(clear_stepca_bind_intent_to(&state_path, dir.path(), &messages).is_ok());
    }

    #[test]
    fn resolve_stepca_override_returns_none_when_no_state_file() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let result = resolve_stepca_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn resolve_stepca_override_returns_none_when_no_bind_addr() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        state_with_stepca_bind(None, None)
            .save(&state_path)
            .unwrap();
        let result = resolve_stepca_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn resolve_stepca_override_errors_when_bind_addr_set_but_override_missing() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        state_with_stepca_bind(Some("192.168.1.10:9000"), None)
            .save(&state_path)
            .unwrap();
        let result = resolve_stepca_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("override") && err.contains("missing"),
            "error: {err}"
        );
    }

    /// Unlike the `OpenBao` / HTTP-01 admin overrides, step-ca needs no
    /// TLS prerequisites — a stored intent plus a matching override file
    /// is sufficient for `infra up` to replay the exposure.
    #[test]
    fn resolve_stepca_override_returns_path_when_override_present() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        state_with_stepca_bind(Some("192.168.1.10:9000"), None)
            .save(&state_path)
            .unwrap();
        write_stepca_exposed_override(dir.path(), "192.168.1.10:9000", &messages).unwrap();
        let result = resolve_stepca_exposed_override(&state_path, dir.path(), &messages);
        let path = result.unwrap().expect("override path must be resolved");
        assert!(path.ends_with("compose-overrides/docker-compose.stepca-exposed.yml"));
    }

    /// Regression: the documented fresh path `infra install
    /// --stepca-bind` -> `bootroot init` must expose `:9000` without a
    /// separate `infra up`.  This pins the handoff seam: the state and
    /// override exactly as the install side writes them
    /// (`save_stepca_bind_intent_to` + `write_stepca_exposed_override`)
    /// must resolve through `resolve_stepca_exposed_override`, which
    /// init layers into its `docker compose up -d --no-deps step-ca`
    /// invocation.
    #[test]
    fn stepca_install_intent_resolves_for_init_application() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_stepca_bind_intent_to(
            &state_path,
            "192.168.1.10:9000",
            None,
            "http://localhost:8200",
            &messages,
        )
        .unwrap();
        write_stepca_exposed_override(dir.path(), "192.168.1.10:9000", &messages).unwrap();
        let result = resolve_stepca_exposed_override(&state_path, dir.path(), &messages);
        let path = result
            .unwrap()
            .expect("install-recorded intent must resolve for init");
        assert!(path.ends_with("compose-overrides/docker-compose.stepca-exposed.yml"));
    }

    #[test]
    fn resolve_stepca_override_errors_on_binding_mismatch() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        state_with_stepca_bind(Some("192.168.1.10:9000"), None)
            .save(&state_path)
            .unwrap();
        // Override binds a different address than the stored intent.
        write_stepca_exposed_override(dir.path(), "10.0.0.5:9000", &messages).unwrap();
        let result = resolve_stepca_exposed_override(&state_path, dir.path(), &messages);
        assert!(result.is_err());
    }

    #[test]
    fn resolve_responder_config_override_returns_none_without_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let result = resolve_responder_compose_override(&state_path, dir.path(), &test_messages());
        assert!(result.unwrap().is_none());
    }

    #[test]
    fn resolve_responder_config_override_returns_none_on_loopback_when_file_missing() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        let result = resolve_responder_compose_override(&state_path, dir.path(), &test_messages());
        assert!(result.unwrap().is_none());
    }

    /// Regression: on a loopback HTTP-01 admin bind — no bind intent is
    /// recorded — `infra up` must still pass the override `init` wrote.
    /// It is the only thing that mounts the rendered responder config,
    /// so without it a recreated responder runs on the bundle's
    /// placeholder `hmac_secret`.
    #[test]
    fn resolve_responder_config_override_returns_path_on_loopback() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            http01_admin_bind_addr: None,
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        // Simulate init having written the override file.
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(RESPONDER_COMPOSE_OVERRIDE_NAME),
            "services: {}",
        )
        .unwrap();

        let path = resolve_responder_compose_override(&state_path, dir.path(), &test_messages())
            .unwrap()
            .expect("must return the override path without a recorded bind intent");
        assert!(
            path.ends_with("compose-overrides/docker-compose.responder.override.yml"),
            "unexpected override path: {}",
            path.display()
        );
    }

    #[test]
    fn resolve_responder_config_override_returns_none_when_file_missing() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();
        // Bind intent present but init has not run yet — override
        // file does not exist.
        let result = resolve_responder_compose_override(&state_path, dir.path(), &test_messages());
        assert!(result.unwrap().is_none());
    }

    /// Regression: `infra up` must include the responder config compose
    /// override when HTTP-01 admin TLS is active so the container
    /// restarts with the TLS-enabled config and cert mounts.
    #[test]
    fn resolve_responder_config_override_returns_path_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        // Simulate init having written the override file.
        let override_dir = compose_overrides::overrides_dir(dir.path());
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(RESPONDER_COMPOSE_OVERRIDE_NAME),
            "services: {}",
        )
        .unwrap();

        let result = resolve_responder_compose_override(&state_path, dir.path(), &test_messages());
        assert!(
            result.unwrap().is_some(),
            "must return the override path when bind intent and file both exist"
        );
    }

    /// Regression: when `bootroot init` used a non-default `--secrets-dir`,
    /// `resolve_responder_compose_override` reads the override from
    /// `compose-overrides/` whatever the persisted `secrets_dir`, and
    /// probes that `secrets_dir` only for the `0.7.0` file.
    #[test]
    fn resolve_responder_config_override_uses_nondefault_secrets_dir() {
        let dir = tempfile::tempdir().unwrap();
        let compose_dir = dir.path().join("compose");
        std::fs::create_dir_all(&compose_dir).unwrap();
        let custom_secrets = dir.path().join("custom-secrets");
        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: Some(custom_secrets.clone()),
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        // Where `0.7.0`'s init placed it, under the custom secrets dir:
        // not read, and `infra up` stops naming both paths.
        let legacy_dir = custom_secrets.join(RESPONDER_CONFIG_DIR);
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let legacy = legacy_dir.join(RESPONDER_COMPOSE_OVERRIDE_NAME);
        std::fs::write(&legacy, "services: {}").unwrap();
        let current = compose_overrides::path(&compose_dir, ComposeOverride::Responder);
        let err = resolve_responder_compose_override(&state_path, &compose_dir, &test_messages())
            .expect_err("legacy-only");
        assert_eq!(
            err.to_string(),
            test_messages().error_compose_override_legacy_init(
                &current.display().to_string(),
                &legacy.display().to_string()
            )
        );

        // The override is beside the compose file whatever the secrets
        // dir is, and with it there the old file is ignored.
        compose_overrides::write(
            &compose_dir,
            ComposeOverride::Responder,
            "services: {}",
            &test_messages(),
        )
        .unwrap();
        let result =
            resolve_responder_compose_override(&state_path, &compose_dir, &test_messages());
        assert_eq!(result.unwrap(), Some(current));
    }

    /// Regression: `infra install --http01-admin-bind` must reject
    /// early when the compose file lacks `bootroot-http01`, and must
    /// not leave behind any `OpenBao` state from other flags.
    #[test]
    fn infra_install_rejects_http01_admin_bind_without_responder() {
        use crate::cli::args::ComposeFileArgs;

        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        // Compose file without the responder service.
        let compose_path = dir.path().join("docker-compose.yml");
        std::fs::write(&compose_path, "services:\n  openbao:\n    image: openbao\n").unwrap();

        let args = InfraInstallArgs {
            openbao_allow_classical_key_exchange: false,
            compose_file: ComposeFileArgs {
                compose_file: compose_path,
            },
            instance_name: None,
            services: vec!["openbao".to_string()],
            image_archive_dir: None,
            restart_policy: "always".to_string(),
            openbao_url: "http://localhost:8200".to_string(),
            openbao_bind: None,
            openbao_tls_required: false,
            openbao_bind_wildcard: false,
            openbao_advertise_addr: None,
            http01_admin_bind: Some("192.168.1.10:8080".to_string()),
            http01_admin_tls_required: true,
            http01_admin_bind_wildcard: false,
            http01_admin_advertise_addr: None,
            stepca_bind: None,
            stepca_bind_wildcard: false,
            stepca_advertise_addr: None,
            postgres_host_port: None,
            openbao_host_port: None,
            stepca_host_port: None,
            http01_admin_host_port: None,
            openbao_user: None,
            postgres_user: None,
            registrar_endpoint_host: None,
            registrar_endpoint_domain: None,
            no_build: false,
        };
        let err = run_infra_install_locked(
            &args,
            &crate::state_lock::hold_for_test(&dir.path().join("state.json")),
            &messages,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("bootroot-http01"),
            "expected responder-missing error, got: {msg}"
        );
    }

    /// Regression: `resolve_http01_exposed_override` must resolve a
    /// relative `secrets_dir` against `compose_dir`, not the process
    /// cwd, so that `infra up` from a different directory validates
    /// TLS against the correct path.
    #[test]
    fn resolve_http01_exposed_override_resolves_relative_secrets_dir() {
        let dir = tempfile::tempdir().unwrap();
        let compose_dir = dir.path().join("compose");
        std::fs::create_dir_all(&compose_dir).unwrap();

        let state_path = dir.path().join("state.json");
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            // Default relative secrets_dir — should resolve against
            // compose_dir, not cwd.
            secrets_dir: None,
            policies: std::collections::BTreeMap::new(),
            approles: std::collections::BTreeMap::new(),
            services: std::collections::BTreeMap::new(),
            openbao_bind_addr: None,
            openbao_advertise_addr: None,
            http01_admin_bind_addr: Some("192.168.1.10:8080".to_string()),
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: std::collections::BTreeMap::new(),
            ..Default::default()
        };
        state.save(&state_path).unwrap();

        // Write the exposed override file (required by the function).
        let override_dir = compose_overrides::overrides_dir(&compose_dir);
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join(HTTP01_EXPOSED_COMPOSE_OVERRIDE_NAME),
            "services:\n  bootroot-http01:\n    ports: !override\n      - \"192.168.1.10:8080:8080\"\n",
        )
        .unwrap();

        // The function should look for TLS artefacts under
        // compose_dir/secrets, not ./secrets.  Without the relative-
        // path fix it would resolve against cwd.
        let messages = crate::i18n::test_messages();
        let result = resolve_http01_exposed_override(&state_path, &compose_dir, &messages);
        // We expect a TLS validation error (cert files missing under the
        // correct path), NOT a "config not found" error pointing at cwd.
        let err = result.unwrap_err().to_string();
        let secrets_path = compose_dir.join("secrets");
        assert!(
            err.contains(&secrets_path.display().to_string())
                || err.contains("tls_cert_path")
                || err.contains("responder.toml")
                || err.contains("responder config"),
            "error must reference compose_dir-relative path, got: {err}"
        );
    }

    const REGISTRAR_HOST: &str = "bootroot-01";
    const REGISTRAR_DOMAIN: &str = "trusted.domain";
    const INSTALL_OPENBAO_URL: &str = "http://localhost:18200";

    fn enabled_registrar_endpoint(host: &str, domain: &str) -> RegistrarEndpointState {
        RegistrarEndpointState {
            enabled: true,
            domain: domain.to_string(),
            host: host.to_string(),
        }
    }

    /// A state file populated well beyond the predicate, so a test can
    /// tell that recording the predicate changed nothing else.
    fn populated_state(registrar_endpoint: Option<RegistrarEndpointState>) -> StateFile {
        StateFile {
            openbao_url: "https://192.168.1.10:8200".to_string(),
            kv_mount: "kv-custom".to_string(),
            secrets_dir: Some(PathBuf::from("/srv/bootroot/secrets")),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            stepca_bind_addr: Some("192.168.1.10:9000".to_string()),
            rotate_secret_id_ttl: Some("24h".to_string()),
            last_secret_id_rotation: Some("2026-09-01T00:00:00Z".to_string()),
            registrar_endpoint,
            ..Default::default()
        }
    }

    /// Writes `state` in a layout `StateFile::save` never produces, so a
    /// byte-identical file afterwards proves no save happened, not merely
    /// that one rewrote the same bytes.
    fn write_state_unsaved_layout(path: &Path, state: &StateFile) -> Vec<u8> {
        let mut bytes = serde_json::to_vec(state).unwrap();
        bytes.extend_from_slice(b"\n\n");
        std::fs::write(path, &bytes).unwrap();
        bytes
    }

    #[test]
    fn registrar_endpoint_writer_creates_state_when_absent() {
        let messages = test_messages();
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        save_registrar_endpoint_predicate_to(
            &state_path,
            REGISTRAR_HOST,
            REGISTRAR_DOMAIN,
            INSTALL_OPENBAO_URL,
            &messages,
        )
        .unwrap();

        let state = StateFile::load(&state_path).unwrap();
        assert_eq!(state.openbao_url, INSTALL_OPENBAO_URL);
        assert_eq!(state.kv_mount, DEFAULT_KV_MOUNT);
        assert_eq!(
            state.registrar_endpoint,
            Some(enabled_registrar_endpoint(REGISTRAR_HOST, REGISTRAR_DOMAIN))
        );
    }

    /// Recording the predicate into an existing file with no entry, or
    /// with a disabled one, changes `registrar_endpoint` and nothing
    /// else — not even the `OpenBao` URL the bind writers reset.
    #[test]
    fn registrar_endpoint_writer_changes_only_the_predicate() {
        let messages = test_messages();
        for recorded in [
            None,
            Some(RegistrarEndpointState {
                enabled: false,
                domain: "old.domain".to_string(),
                host: "old-host".to_string(),
            }),
        ] {
            let dir = tempdir().unwrap();
            let state_path = dir.path().join("state.json");
            let before = populated_state(recorded.clone());
            before.save(&state_path).unwrap();

            save_registrar_endpoint_predicate_to(
                &state_path,
                REGISTRAR_HOST,
                REGISTRAR_DOMAIN,
                INSTALL_OPENBAO_URL,
                &messages,
            )
            .unwrap();

            let after: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
            let mut expected = serde_json::to_value(&before).unwrap();
            expected["registrar_endpoint"] =
                serde_json::to_value(enabled_registrar_endpoint(REGISTRAR_HOST, REGISTRAR_DOMAIN))
                    .unwrap();
            assert_eq!(after, expected, "recorded {recorded:?}");
        }
    }

    #[test]
    fn registrar_endpoint_writer_does_not_save_an_identical_entry() {
        let messages = test_messages();
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let before = write_state_unsaved_layout(
            &state_path,
            &populated_state(Some(enabled_registrar_endpoint(
                REGISTRAR_HOST,
                REGISTRAR_DOMAIN,
            ))),
        );

        check_registrar_endpoint_request_to(
            &state_path,
            REGISTRAR_HOST,
            REGISTRAR_DOMAIN,
            &messages,
        )
        .unwrap();
        save_registrar_endpoint_predicate_to(
            &state_path,
            REGISTRAR_HOST,
            REGISTRAR_DOMAIN,
            INSTALL_OPENBAO_URL,
            &messages,
        )
        .unwrap();

        assert_eq!(std::fs::read(&state_path).unwrap(), before);
    }

    /// A different `host` or `domain` on an enabled entry is refused by
    /// the pre-work check and by the writer alike, naming both pairs, and
    /// the file is left as it was.
    #[test]
    fn registrar_endpoint_conflict_is_refused_and_leaves_state_unchanged() {
        let messages = test_messages();
        for (host, domain) in [
            ("bootroot-02", REGISTRAR_DOMAIN),
            (REGISTRAR_HOST, "other.domain"),
        ] {
            let dir = tempdir().unwrap();
            let state_path = dir.path().join("state.json");
            let before = write_state_unsaved_layout(
                &state_path,
                &populated_state(Some(enabled_registrar_endpoint(
                    REGISTRAR_HOST,
                    REGISTRAR_DOMAIN,
                ))),
            );

            let check = check_registrar_endpoint_request_to(&state_path, host, domain, &messages)
                .unwrap_err()
                .to_string();
            let write = save_registrar_endpoint_predicate_to(
                &state_path,
                host,
                domain,
                INSTALL_OPENBAO_URL,
                &messages,
            )
            .unwrap_err()
            .to_string();
            for err in [&check, &write] {
                for value in [REGISTRAR_HOST, REGISTRAR_DOMAIN, host, domain] {
                    assert!(err.contains(value), "{err} must name `{value}`");
                }
            }
            assert_eq!(std::fs::read(&state_path).unwrap(), before);
        }
    }

    /// The pre-work check accepts a request over no file, no entry, or
    /// a disabled entry — the three cases the writer records.
    #[test]
    fn registrar_endpoint_check_accepts_the_recordable_cases() {
        let messages = test_messages();
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        check_registrar_endpoint_request_to(
            &state_path,
            REGISTRAR_HOST,
            REGISTRAR_DOMAIN,
            &messages,
        )
        .unwrap();
        assert!(!state_path.exists(), "the check must not create a file");

        for recorded in [
            None,
            Some(RegistrarEndpointState {
                enabled: false,
                domain: "old.domain".to_string(),
                host: "old-host".to_string(),
            }),
        ] {
            populated_state(recorded).save(&state_path).unwrap();
            check_registrar_endpoint_request_to(
                &state_path,
                REGISTRAR_HOST,
                REGISTRAR_DOMAIN,
                &messages,
            )
            .unwrap();
        }
    }

    #[test]
    fn registrar_endpoint_check_refuses_invalid_values() {
        let messages = test_messages();
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        for host in ["bootroot-01.trusted.domain", "", "Bootroot_01", "-bootroot"] {
            let err =
                check_registrar_endpoint_request_to(&state_path, host, REGISTRAR_DOMAIN, &messages)
                    .unwrap_err()
                    .to_string();
            assert!(
                err.contains("--registrar-endpoint-host"),
                "{host:?} must be refused as a host: {err}"
            );
        }
        for domain in ["", "trusted..domain", "trusted_domain", ".trusted.domain"] {
            let err =
                check_registrar_endpoint_request_to(&state_path, REGISTRAR_HOST, domain, &messages)
                    .unwrap_err()
                    .to_string();
            assert!(
                err.contains("--registrar-endpoint-domain"),
                "{domain:?} must be refused as a domain: {err}"
            );
        }
    }

    /// A rejected value stops `infra install` before it creates the
    /// install directories or any file.
    #[test]
    fn install_rejects_an_invalid_registrar_endpoint_before_any_work() {
        let messages = test_messages();
        let dir = tempdir().unwrap();
        let compose_path = dir.path().join("docker-compose.yml");
        std::fs::write(&compose_path, COMPOSE_WITHOUT_STEPCA).unwrap();

        for (host, domain) in [
            ("bootroot-01.trusted.domain", REGISTRAR_DOMAIN),
            ("", REGISTRAR_DOMAIN),
            (REGISTRAR_HOST, "trusted..domain"),
        ] {
            let mut args = install_args(compose_path.clone());
            args.registrar_endpoint_host = Some(host.to_string());
            args.registrar_endpoint_domain = Some(domain.to_string());
            let err = run_infra_install_locked(
                &args,
                &crate::state_lock::hold_for_test(&dir.path().join("state.json")),
                &messages,
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("--registrar-endpoint-"),
                "({host:?}, {domain:?}) must be refused by the predicate check: {err}"
            );
            assert!(!dir.path().join(".env").exists());
            assert!(!dir.path().join("secrets").exists());
            assert!(!dir.path().join("certs").exists());
        }
    }

    /// Without the flags, the writers a plain `infra install` runs carry
    /// the recorded predicate through unchanged, enabled or not — unlike
    /// the bind intents they clear.
    #[test]
    fn install_writers_without_the_flags_preserve_the_predicate() {
        let messages = test_messages();
        for recorded in [
            Some(enabled_registrar_endpoint(REGISTRAR_HOST, REGISTRAR_DOMAIN)),
            Some(RegistrarEndpointState {
                enabled: false,
                domain: REGISTRAR_DOMAIN.to_string(),
                host: REGISTRAR_HOST.to_string(),
            }),
            None,
        ] {
            let dir = tempdir().unwrap();
            let state_path = dir.path().join("state.json");
            let mut state = populated_state(recorded.clone());
            state.http01_admin_bind_addr = Some("192.168.1.10:8080".to_string());
            state.save(&state_path).unwrap();

            clear_openbao_bind_intent_to(&state_path, dir.path(), INSTALL_OPENBAO_URL, &messages)
                .unwrap();
            clear_http01_admin_bind_intent_to(&state_path, dir.path(), &messages).unwrap();
            clear_stepca_bind_intent_to(&state_path, dir.path(), &messages).unwrap();
            sync_state_openbao_url_to(&state_path, "http://localhost:28200", &messages).unwrap();

            let after = StateFile::load(&state_path).unwrap();
            assert!(after.openbao_bind_addr.is_none(), "the bind intents clear");
            assert!(after.stepca_bind_addr.is_none(), "the bind intents clear");
            assert_eq!(after.registrar_endpoint, recorded);
        }
    }

    /// A predicate recorded by `infra install` is the one `init` reads,
    /// and composes the SAN the internal credential is issued for.
    #[test]
    fn recorded_registrar_endpoint_round_trips_through_init() {
        let messages = test_messages();
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        save_registrar_endpoint_predicate_to(
            &state_path,
            REGISTRAR_HOST,
            REGISTRAR_DOMAIN,
            INSTALL_OPENBAO_URL,
            &messages,
        )
        .unwrap();

        let intent =
            crate::commands::init::registrar_internal::registrar_endpoint_intent(&state_path)
                .unwrap()
                .expect("the recorded predicate is enabled");
        assert_eq!(intent.host, REGISTRAR_HOST);
        assert_eq!(intent.domain, REGISTRAR_DOMAIN);
        assert_eq!(
            intent.san(),
            bootroot::registrar::registrar_internal_identity(REGISTRAR_HOST, REGISTRAR_DOMAIN)
        );
    }
}

#[cfg(test)]
mod external_retry_tests {
    use super::*;

    // Use real time: a paused Tokio clock can fire the connect timeout before
    // the OS delivers ECONNREFUSED, changing the classified cause under test.
    #[tokio::test]
    async fn tcp_failure_keeps_the_listener_wait_retry_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        drop(listener);
        let client = OpenBaoClient::new(&url).unwrap();
        let start = tokio::time::Instant::now();
        let error = wait_for_openbao_api_reachable_within(
            &client,
            4,
            Duration::from_secs(1),
            &crate::i18n::test_messages(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            bootroot::tls::external::external_tls_failure(&error)
                .unwrap()
                .cause(),
            bootroot::tls::external::ExternalTlsCause::Connect
        );
        assert!(start.elapsed() >= Duration::from_secs(3));
    }

    #[tokio::test]
    async fn identified_handshake_failure_ends_listener_and_active_waits() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::AsyncReadExt as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut hello = [0; 8192];
                assert!(stream.read(&mut hello).await.unwrap() > 0);
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let client = OpenBaoClient::new(&url).unwrap();
        let messages = crate::i18n::test_messages();
        let error =
            wait_for_openbao_api_reachable_within(&client, 4, Duration::from_secs(1), &messages)
                .await
                .unwrap_err();
        assert!(
            bootroot::tls::external::is_identified_handshake_failure(&error),
            "{error:?}"
        );
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        let error = wait_for_openbao_active_within(
            &client,
            Duration::from_secs(10),
            Duration::from_secs(1),
            &messages,
        )
        .await
        .unwrap_err();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            bootroot::tls::external::is_identified_handshake_failure(&error),
            "{error:?}"
        );
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }
}

#[cfg(test)]
mod external_active_failure_tests {
    use super::*;

    #[tokio::test]
    async fn active_wait_keeps_a_tcp_failure_classified_when_its_budget_expires() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        drop(listener);
        let client = OpenBaoClient::new(&url).unwrap();
        let start = tokio::time::Instant::now();
        let error = wait_for_openbao_active_within(
            &client,
            Duration::from_secs(1),
            Duration::from_secs(1),
            &crate::i18n::test_messages(),
        )
        .await
        .unwrap_err();
        assert!(start.elapsed() >= Duration::from_secs(1));
        assert_eq!(
            bootroot::tls::external::external_tls_failure(&error)
                .unwrap()
                .cause(),
            bootroot::tls::external::ExternalTlsCause::Connect
        );
    }
}
