use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bootroot::fs_util;
// The hook entry is shared with the registrar mint, which builds the same
// artifact from the library; its serialized form in `state.json` is the
// library type's.
pub(crate) use bootroot::remote_bootstrap::{
    DEFAULT_HOOK_TIMEOUT_SECS, HookFailurePolicyEntry, PostRenewHookEntry,
};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

const DEFAULT_SECRETS_DIR: &str = "secrets";
const DEFAULT_STATE_FILE: &str = "state.json";

/// Describes how to reload a service after its infrastructure certificate
/// is renewed.  Keyed by a stable discriminator so the rotation loop can
/// dispatch without hard-coding service names.
///
/// New variants can be added without a schema revision — `serde`'s
/// internally-tagged representation handles forward compatibility.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "type")]
pub(crate) enum ReloadStrategy {
    /// Restarts the named Docker container via `docker restart`.
    ContainerRestart { container_name: String },
    /// Sends a signal to the named Docker container via `docker kill -s`.
    ContainerSignal {
        container_name: String,
        signal: String,
    },
}

impl fmt::Display for ReloadStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ContainerRestart { container_name } => {
                write!(f, "container_restart({container_name})")
            }
            Self::ContainerSignal {
                container_name,
                signal,
            } => {
                write!(f, "container_signal({container_name}, {signal})")
            }
        }
    }
}

/// Tracks a bootroot-managed infrastructure certificate (e.g. `OpenBao`
/// server TLS, http01 admin TLS).  Stored in `StateFile::infra_certs`.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct InfraCertEntry {
    pub(crate) cert_path: PathBuf,
    pub(crate) key_path: PathBuf,
    pub(crate) sans: Vec<String>,
    /// Duration before expiry at which renewal should trigger (e.g. "720h").
    pub(crate) renew_before: String,
    pub(crate) reload_strategy: ReloadStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) issued_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct StateFile {
    pub(crate) openbao_url: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) openbao_allow_classical_key_exchange: bool,
    pub(crate) kv_mount: String,
    #[serde(default)]
    pub(crate) secrets_dir: Option<PathBuf>,
    #[serde(default)]
    pub(crate) policies: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) approles: BTreeMap<String, String>,
    /// Registered services, keyed by [`ServiceEntry::registration_id`].
    #[serde(default)]
    pub(crate) services: BTreeMap<String, ServiceEntry>,
    /// `service add` runs that started and may have issued credentials
    /// but have not committed their [`StateFile::services`] entry, keyed
    /// by `registration_id`.
    ///
    /// The record is saved after `OpenBao` authentication and before any
    /// provisioning or minting, and the save that inserts the
    /// `services` entry removes it, so the two maps never hold the same
    /// id. An id in neither map therefore had nothing issued for it by
    /// an uncommitted add; an id here is completed by rerunning
    /// `service add` with the same arguments. Only `service add` reads
    /// this map — every other reader of `services` must keep ignoring
    /// it, since a pending id has no committed registration to rotate,
    /// alias or remove.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) pending_service_adds: BTreeMap<String, PendingServiceAdd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) openbao_bind_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) openbao_advertise_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) http01_admin_bind_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) http01_admin_advertise_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stepca_bind_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stepca_advertise_addr: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) infra_certs: BTreeMap<String, InfraCertEntry>,
    /// Operator-supplied CIDR bindings for the rotate `AppRole`
    /// credentials, keyed by role label (`runtime_rotate` /
    /// `infra_rotate`). Recorded on the provisioning paths (`bootroot
    /// init --rotate-bound-cidrs`, root-token infra provisioning run)
    /// and applied to every subsequently self-minted `secret_id`.
    /// Never auto-derived from the current connection — the source IP
    /// `OpenBao` sees varies by deployment mode. See issue #672.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) rotate_bound_cidrs: BTreeMap<String, Vec<String>>,
    /// Role-level `secret_id` TTL applied to the rotate `AppRole`s at
    /// init (`--secret-id-ttl`), and to every service `AppRole` that
    /// `bootroot service add` creates afterwards (a zero or unreadable
    /// value gives those the 24h default instead). `bootroot status`
    /// derives the dead-man warning threshold (half this TTL) from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) rotate_secret_id_ttl: Option<String>,
    /// RFC 3339 timestamp of the last successful `bootroot rotate
    /// approle-secret-id` invocation (batch, single-service, and infra
    /// alike). Dead-man record point for the scheduled rotation job: a
    /// timer that silently stops firing produces no failure log, so
    /// `bootroot status` warns when this timestamp goes stale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_secret_id_rotation: Option<String>,
    /// Per-target record `bootroot rotate approle-secret-id --if-due`
    /// decides from: when each scheduled target last rotated and renewed
    /// its rotate credential file, and how many logins its `--if-due`
    /// runs have spent on that file since. Omitted while empty.
    #[serde(default, skip_serializing_if = "AppRoleRotationRecord::is_empty")]
    pub(crate) approle_rotation: AppRoleRotationRecord,
    /// The registrar endpoint's enablement, as recorded on this host.
    ///
    /// **`bootroot infra install` is the one command that sets it**,
    /// from `--registrar-endpoint-host` and `--registrar-endpoint-domain`.
    /// `init`, `reinit` and `rotate` never set or change it: they carry
    /// the recorded value through verbatim whenever they rewrite this
    /// file, and `init`'s internal-credential provisioning only
    /// *consumes* it. Switching it off stays a documented manual edit.
    /// An absent entry means the endpoint is disabled, which is
    /// what every host but a bootroot registrar host wants: `init`
    /// then leaves the plaintext loopback listener and the `http://`
    /// URL exactly as they were and creates none of the internal
    /// material, config or private bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) registrar_endpoint: Option<RegistrarEndpointState>,
}

/// A target `bootroot rotate approle-secret-id --if-due` schedules: the
/// `--all-services` batch, or one `--infra` role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppRoleRotationTarget {
    AllServices,
    InfraStepca,
    InfraResponder,
}

impl AppRoleRotationTarget {
    /// The targets that share the infra-rotate credential.
    pub(crate) const INFRA: [Self; 2] = [Self::InfraStepca, Self::InfraResponder];

    /// Returns the target's key in [`AppRoleRotationRecord`], which is
    /// also the name the `if-due:` lines print.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::AllServices => "all_services",
            Self::InfraStepca => "infra_stepca",
            Self::InfraResponder => "infra_responder",
        }
    }
}

impl fmt::Display for AppRoleRotationTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// [`StateFile::approle_rotation`]: one entry per
/// [`AppRoleRotationTarget`], each omitted while empty.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AppRoleRotationRecord {
    #[serde(default, skip_serializing_if = "AppRoleRotationEntry::is_empty")]
    all_services: AppRoleRotationEntry,
    #[serde(default, skip_serializing_if = "AppRoleRotationEntry::is_empty")]
    infra_stepca: AppRoleRotationEntry,
    #[serde(default, skip_serializing_if = "AppRoleRotationEntry::is_empty")]
    infra_responder: AppRoleRotationEntry,
}

impl AppRoleRotationRecord {
    pub(crate) fn is_empty(&self) -> bool {
        self.all_services.is_empty()
            && self.infra_stepca.is_empty()
            && self.infra_responder.is_empty()
    }

    pub(crate) fn entry(&self, target: AppRoleRotationTarget) -> &AppRoleRotationEntry {
        match target {
            AppRoleRotationTarget::AllServices => &self.all_services,
            AppRoleRotationTarget::InfraStepca => &self.infra_stepca,
            AppRoleRotationTarget::InfraResponder => &self.infra_responder,
        }
    }

    pub(crate) fn entry_mut(&mut self, target: AppRoleRotationTarget) -> &mut AppRoleRotationEntry {
        match target {
            AppRoleRotationTarget::AllServices => &mut self.all_services,
            AppRoleRotationTarget::InfraStepca => &mut self.infra_stepca,
            AppRoleRotationTarget::InfraResponder => &mut self.infra_responder,
        }
    }
}

/// One target's entry in [`AppRoleRotationRecord`].
///
/// Instants are UTC RFC 3339 at whole seconds, kept as the text that was
/// written so a value that no longer parses survives a save unchanged;
/// the reader treats it as absent.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct AppRoleRotationEntry {
    /// Start instant of the last run that rotated this target and
    /// replaced its rotate credential file by self-mint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_success: Option<String>,
    /// `--if-due` runs for this target that made a counted login with
    /// the credential file as it now is.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) logins_since_renewal: u32,
    /// Start instant of the latest of those runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_login: Option<String>,
}

impl AppRoleRotationEntry {
    pub(crate) fn is_empty(&self) -> bool {
        self.last_success.is_none() && self.logins_since_renewal == 0 && self.last_login.is_none()
    }
}

// `skip_serializing_if` hands the predicate a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// An in-progress `service add`, recorded in
/// [`StateFile::pending_service_adds`] before anything is issued.
///
/// It holds no credential, `role_id` or token — only what a rerun needs
/// to recognise the files its own interrupted attempt may have left.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PendingServiceAdd {
    /// The local-file `--secret-id-path` the attempt writes its
    /// no-clobber `secret_id` (and sibling `role_id`) to, with its
    /// parent canonicalized; `None` when the attempt writes to the
    /// default secrets-tree location, which it overwrites anyway.
    pub(crate) secret_id_path_override: Option<PathBuf>,
}

/// The recorded registrar-endpoint predicate, and the two identity
/// parts the bootroot-internal credential is composed from.
///
/// The SAN is `001.bootroot-registrar-internal.<host>.<domain>`, so an
/// enabled endpoint has to say which host label and which deployment
/// domain that is. Neither is derived: a name guessed from the machine's
/// hostname would be a name the deployment's CA never issues.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RegistrarEndpointState {
    /// Whether this host serves the registrar endpoint.
    pub(crate) enabled: bool,
    /// The deployment domain the internal SAN is composed under.
    pub(crate) domain: String,
    /// The host label the internal SAN is composed with.
    pub(crate) host: String,
}

impl StateFile {
    pub(crate) fn default_path() -> PathBuf {
        PathBuf::from(DEFAULT_STATE_FILE)
    }

    pub(crate) fn load(path: &Path) -> Result<Self> {
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let state: StateFile =
            serde_json::from_str(&contents).context("Failed to parse state.json")?;
        Ok(state)
    }

    /// Publishes `state.json` by renaming a temporary staged in the same
    /// directory.
    ///
    /// `state.json` is what `bootroot` reads back to know what it
    /// already did, so a torn write is not a stale record but no record
    /// at all: the next run fails to parse it and falls back to nothing.
    /// Renaming over the destination means a reader — another `bootroot`
    /// invocation, or the next run after a crash — sees either the whole
    /// previous version or the whole new one, and two concurrent writers
    /// see one version or the other rather than each other's bytes.
    ///
    /// That makes one write atomic and nothing more. A command loads
    /// the whole file, works, and writes the whole struct back, and the
    /// rename does not serialize that interval: of two commands that
    /// overlap, the one that saves last writes back what it loaded
    /// before the other saved, and the other's update is gone without
    /// an error from either. What serializes a load-to-save interval is
    /// the state lock, [`crate::state_lock::StateLock`], which every
    /// command that calls this holds from before its load until after
    /// its last save.
    ///
    /// The containing directory is flushed after the rename, inside
    /// [`fs_util::atomic_write_blocking`]. This file is read back to
    /// resume, so the published name has to survive a power loss and not
    /// merely a clean replacement — the same decision `rotation-state.json`
    /// takes, and for the same reason.
    ///
    /// Blocking, deliberately: the staged write, its flush and the
    /// directory flush are three disk round trips. Callers in an async
    /// context use [`StateFile::save_async`] instead, which runs this
    /// same core on a blocking thread — the pattern the rotation-state
    /// writers in `commands::trust` establish. This entry point stays
    /// for the synchronous callers (`infra install`, `service update`,
    /// which run outside any runtime) and for the tests, which must not
    /// need a runtime to write a state file.
    ///
    /// The mode the file is published at is the destination's own where
    /// there is one, and the process umask's answer where there is not
    /// — see [`StateFile::publish`].
    ///
    /// A symlinked destination is resolved first, for the same reason
    /// the two `init` outputs resolve theirs: the `fs::write` this
    /// replaced followed the link and rewrote its target, while a
    /// rename replaces the link itself. Nothing bootroot does creates
    /// `state.json` as a link, so this is a no-op on every path it
    /// takes itself; it is here so an operator who put one there keeps
    /// it.
    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        Self::publish(path, &self.serialize()?)
    }

    /// Async entry point for [`StateFile::save`].
    ///
    /// The JSON is serialized here, on the async side, so only the
    /// owned payload and path cross into the `'static` closure; the
    /// staged write, the file flush and the directory flush then run on
    /// a blocking thread rather than a runtime worker. Every async
    /// caller uses this — a Tokio worker parked on three disk round
    /// trips is a worker polling nothing else, and on a current-thread
    /// runtime it is the only worker there is.
    ///
    /// # Errors
    /// Returns an error under the same conditions as
    /// [`StateFile::save`], or if the blocking task panics.
    pub(crate) async fn save_async(&self, path: &Path) -> Result<()> {
        let contents = self.serialize()?;
        let dest = path.to_path_buf();
        tokio::task::spawn_blocking(move || Self::publish(&dest, &contents))
            .await
            .context("State file write task panicked")?
    }

    fn serialize(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("Failed to serialize state.json")
    }

    /// The blocking core both entry points share: publish the bytes by
    /// rename at an [`fs_util::Destination::operator_named`]
    /// destination, at whichever mode the environment would have given
    /// the write this replaced.
    ///
    /// `state.json` has no mode policy — it is an inventory of
    /// services, paths and role ids, carrying no secret, since the
    /// `secret_id` behind `secret_id_path` lives in its own `0600` file
    /// — so [`fs_util::StagedMode::PreserveOrUmask`] reproduces exactly
    /// what the `fs::write` this replaced produced: an existing
    /// destination keeps its own mode, and a fresh create takes `0666`
    /// under the process umask. A host that had been getting a `0600`
    /// state file from a restrictive umask goes on getting one.
    fn publish(path: &Path, contents: &str) -> Result<()> {
        fs_util::atomic_write_blocking(
            fs_util::Destination::operator_named(path),
            contents.as_bytes(),
            fs_util::StagedMode::PreserveOrUmask,
        )
        .with_context(|| format!("Failed to write {}", path.display()))
    }

    pub(crate) fn secrets_dir(&self) -> &Path {
        self.secrets_dir
            .as_deref()
            .unwrap_or(Path::new(DEFAULT_SECRETS_DIR))
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct ServiceEntry {
    /// Deployment-wide unique key this registration owns every namespace
    /// under: the [`StateFile::services`] map key, the `AppRole` and
    /// policy names, the `bootroot/services/<key>` KV subtree, the
    /// managed `agent.toml` block markers, the per-service fast-poll
    /// state filename, and the remote-bootstrap artifact directory.
    ///
    /// Required, and deliberately not derived from `service_name`:
    /// several registrations of one component may share a
    /// `service_name` on one host, so the SAN label cannot key the
    /// registry. Validated by
    /// [`bootroot::input_validation::validate_registration_id`].
    pub(crate) registration_id: String,
    /// Second label of the issued certificate's SAN
    /// (`<instance_id>.<service_name>.<hostname>.<domain>`), and so the
    /// component's plain keyword — `piglet`, `roxyd`. Never a namespace
    /// key; see [`ServiceEntry::registration_id`].
    pub(crate) service_name: String,
    #[serde(default)]
    pub(crate) delivery_mode: DeliveryMode,
    pub(crate) hostname: String,
    pub(crate) domain: String,
    pub(crate) agent_config_path: PathBuf,
    pub(crate) cert_path: PathBuf,
    pub(crate) key_path: PathBuf,
    #[serde(default)]
    pub(crate) instance_id: Option<String>,
    #[serde(default)]
    pub(crate) notes: Option<String>,
    #[serde(default)]
    pub(crate) post_renew_hooks: Vec<PostRenewHookEntry>,
    pub(crate) approle: ServiceRoleEntry,
    /// Operator-supplied ACME account email passed via
    /// `--agent-email` on `service add`.  `None` means the flag was
    /// omitted and renderers use the compose-topology default.
    /// Persisted so that idempotent `remote-bootstrap` reruns
    /// re-emit the operator's original topology instead of silently
    /// reverting to the localhost default when the flag is not
    /// repeated on the rerun.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent_email: Option<String>,
    /// Operator-supplied ACME directory URL passed via
    /// `--agent-server` on `service add`.  Same persistence rationale
    /// as [`ServiceEntry::agent_email`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent_server: Option<String>,
    /// Operator-supplied HTTP-01 responder admin URL passed via
    /// `--agent-responder-url` on `service add`.  Same persistence
    /// rationale as [`ServiceEntry::agent_email`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) agent_responder_url: Option<String>,
    /// Numeric gid that owns the issued cert/key parent directories
    /// and the key file under the `--cert-group` policy. `None` means
    /// the operator did not opt into the policy and the agent
    /// preserves the host-local default (`0700`/`0600`/`0644`,
    /// operator-only ownership). Persisted so rotation always re-
    /// applies the same policy without operator-side `chmod`
    /// workarounds — see issue #593.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cert_group_gid: Option<u32>,
    /// Numeric uid that owns the issued private key (group 0, mode
    /// `0600`) under the `--cert-owner` policy. Exclusive with
    /// [`ServiceEntry::cert_group_gid`]. `None` means the operator did
    /// not opt into the policy. Persisted for the same reason the gid
    /// is: so rotation always re-applies it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cert_owner_uid: Option<u32>,
    /// Target-host `secret_id` path a `remote-bootstrap` registration
    /// named with `--secret-id-path`. It goes into the bootstrap
    /// artifact only, with `role_id` and `eab.json` as its siblings;
    /// the control node's own copies stay at
    /// [`ServiceRoleEntry::secret_id_path`]. `None` for local-file
    /// registrations and for remote ones added without the flag, whose
    /// artifact carries the control-side path. Persisted so an
    /// idempotent re-run reissues the artifact with the same target
    /// paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) remote_secret_id_path: Option<PathBuf>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DeliveryMode {
    #[default]
    LocalFile,
    RemoteBootstrap,
}

impl fmt::Display for DeliveryMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_serde_string_value(self, formatter)
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub(crate) struct ServiceRoleEntry {
    pub(crate) role_name: String,
    pub(crate) role_id: String,
    pub(crate) secret_id_path: PathBuf,
    pub(crate) policy_name: String,
    #[serde(default)]
    pub(crate) secret_id_ttl: Option<String>,
    #[serde(default)]
    pub(crate) secret_id_wrap_ttl: Option<String>,
    #[serde(default)]
    pub(crate) token_bound_cidrs: Option<Vec<String>>,
}

fn write_serde_string_value<T: Serialize>(
    value: &T,
    formatter: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    match serde_json::to_value(value).map_err(|_| fmt::Error)? {
        serde_json::Value::String(name) => formatter.write_str(&name),
        _ => Err(fmt::Error),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    fn state_with_url(url: &str) -> StateFile {
        StateFile {
            openbao_url: url.to_string(),
            ..StateFile::default()
        }
    }

    /// A `state.json` without the `--if-due` record loads and saves back
    /// byte for byte: the empty record is omitted rather than written.
    #[test]
    fn state_without_approle_rotation_round_trips_byte_identically() {
        let state = StateFile {
            openbao_url: "https://openbao.example:8200".to_string(),
            kv_mount: "secret".to_string(),
            last_secret_id_rotation: Some("2026-10-10T00:00:00Z".to_string()),
            ..StateFile::default()
        };
        let original = state.serialize().expect("serialize");
        assert!(!original.contains("approle_rotation"));
        let parsed: StateFile = serde_json::from_str(&original).expect("parse");
        assert!(parsed.approle_rotation.is_empty());
        assert_eq!(parsed.serialize().expect("serialize"), original);
    }

    /// An entry holding only a last success writes neither a zero count
    /// nor an absent last login, and the other targets not at all.
    #[test]
    fn an_entry_with_only_a_last_success_omits_the_count_and_last_login() {
        let mut state = state_with_url("https://openbao.example:8200");
        state
            .approle_rotation
            .entry_mut(AppRoleRotationTarget::InfraStepca)
            .last_success = Some("2026-10-10T00:00:02Z".to_string());
        let value: serde_json::Value =
            serde_json::from_str(&state.serialize().expect("serialize")).expect("parse");
        assert_eq!(
            value["approle_rotation"],
            serde_json::json!({
                "infra_stepca": { "last_success": "2026-10-10T00:00:02Z" }
            })
        );
    }

    #[test]
    fn every_approle_rotation_target_round_trips() {
        let mut state = state_with_url("https://openbao.example:8200");
        for (index, target) in [
            AppRoleRotationTarget::AllServices,
            AppRoleRotationTarget::InfraStepca,
            AppRoleRotationTarget::InfraResponder,
        ]
        .into_iter()
        .enumerate()
        {
            let count = u32::try_from(index).expect("small") + 1;
            *state.approle_rotation.entry_mut(target) = AppRoleRotationEntry {
                last_success: Some("2026-10-09T00:00:00Z".to_string()),
                logins_since_renewal: count,
                last_login: Some(format!("2026-10-10T0{count}:00:00Z")),
            };
        }
        let text = state.serialize().expect("serialize");
        for key in ["all_services", "infra_stepca", "infra_responder"] {
            assert!(
                text.contains(&format!("\"{key}\"")),
                "{key} missing:\n{text}"
            );
        }
        let parsed: StateFile = serde_json::from_str(&text).expect("parse");
        assert_eq!(parsed.approle_rotation, state.approle_rotation);
        assert_eq!(parsed.serialize().expect("serialize"), text);
    }

    /// A `state.json` written before `pending_service_adds` existed
    /// parses, and a state holding no pending record serializes back to
    /// exactly the bytes it was read from: the field is absent rather
    /// than an empty map.
    #[test]
    fn state_without_pending_service_adds_round_trips_byte_identically() {
        let state = StateFile {
            openbao_url: "https://openbao.example:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: Some(PathBuf::from("secrets")),
            ..StateFile::default()
        };
        let original = state.serialize().expect("serialize");
        assert!(!original.contains("pending_service_adds"));
        let parsed: StateFile = serde_json::from_str(&original).expect("parse");
        assert!(parsed.pending_service_adds.is_empty());
        assert_eq!(parsed.serialize().expect("serialize"), original);
    }

    /// A pending record carries `secret_id_path_override` and nothing
    /// else — no credential, `role_id` or token — and round-trips.
    #[test]
    fn pending_service_add_serializes_to_its_override_only() {
        let mut state = state_with_url("https://openbao.example:8200");
        state.pending_service_adds.insert(
            "edge-proxy".to_string(),
            PendingServiceAdd {
                secret_id_path_override: Some(PathBuf::from("/srv/agent/edge-proxy/secret_id")),
            },
        );
        state
            .pending_service_adds
            .insert("plain".to_string(), PendingServiceAdd::default());
        let value = serde_json::to_value(&state).expect("serialize");
        assert_eq!(
            value["pending_service_adds"],
            serde_json::json!({
                "edge-proxy": { "secret_id_path_override": "/srv/agent/edge-proxy/secret_id" },
                "plain": { "secret_id_path_override": null },
            })
        );
        let parsed: StateFile = serde_json::from_value(value).expect("parse");
        assert_eq!(parsed.pending_service_adds, state.pending_service_adds);
    }

    /// `openbao_advertise_addr` is the fourth member the daemon's
    /// `RegistrarStateProjection` reads, to pick the `OpenBao` URL a
    /// registrar-minted remote-bootstrap artifact carries, so its name is
    /// part of the same contract.
    #[test]
    fn the_advertise_address_the_daemon_reads_keeps_its_name() {
        let state = StateFile {
            openbao_advertise_addr: Some("192.168.1.10:8200".to_string()),
            ..StateFile::default()
        };
        let value = serde_json::to_value(&state).expect("serialize");
        assert_eq!(
            value
                .get("openbao_advertise_addr")
                .and_then(serde_json::Value::as_str),
            Some("192.168.1.10:8200")
        );
    }

    /// `openbao_url`, `kv_mount` and `secrets_dir` are a contract
    /// between this binary and `bootroot-agent`, whose
    /// `RegistrarStateProjection` reads these member names, and
    /// `openbao_advertise_addr` above, out of the file this type writes
    /// and knows nothing else about it.
    /// Renaming one here without renaming it there would leave the
    /// daemon reading an absent member and refusing to serve the
    /// registrar endpoint, and nothing else in either crate would say
    /// so.
    #[test]
    fn the_members_the_daemon_reads_keep_their_names() {
        let state = StateFile {
            openbao_url: "https://openbao.example:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: Some(PathBuf::from("/srv/secrets")),
            ..StateFile::default()
        };
        let value = serde_json::to_value(&state).expect("serialize");
        assert_eq!(
            value.get("openbao_url").and_then(serde_json::Value::as_str),
            Some("https://openbao.example:8200")
        );
        assert_eq!(
            value.get("kv_mount").and_then(serde_json::Value::as_str),
            Some("secret")
        );
        assert_eq!(
            value.get("secrets_dir").and_then(serde_json::Value::as_str),
            Some("/srv/secrets")
        );
    }

    /// The save replaces the destination name rather than truncating
    /// the file behind it, so a reader holding the old path sees the
    /// whole previous version. A changed inode is what distinguishes
    /// the two: `fs::write` would have kept it.
    #[test]
    fn save_publishes_a_new_inode_over_an_existing_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        state_with_url("http://first:8200").save(&path).unwrap();
        let first_inode = std::fs::metadata(&path).unwrap().ino();

        state_with_url("http://second:8200").save(&path).unwrap();

        let reloaded = StateFile::load(&path).unwrap();
        assert_eq!(reloaded.openbao_url, "http://second:8200");
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), first_inode);
    }

    /// The staged temporary lives in the destination's own directory,
    /// so a failure to clean it up would leave a stray file next to
    /// `state.json` for the operator to find.
    #[test]
    fn save_leaves_no_temporary_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        state_with_url("http://localhost:8200").save(&path).unwrap();

        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("state.json")]);
    }

    /// A file that did not exist gets the mode the umask would have
    /// given the `fs::write` this replaced, not a stated constant. The
    /// caller-level pin for [`fs_util::StagedMode::PreserveOrUmask`]:
    /// a host running `077` — common on a hardened install — got a
    /// `0600` `state.json` before the conversion to a staged publish
    /// and must go on getting one.
    ///
    /// Runs in a process of its own (see
    /// [`fs_util::umask_test_ran_in_child`]), because `umask` is a
    /// property of the *process*, not of a thread: left in the test
    /// binary's own process, the window below would cover every file
    /// created by every `commands` test the harness scheduled beside
    /// it. Both umasks are exercised here in sequence so this
    /// writer-level assertion needs only one isolated child process.
    #[test]
    fn save_creates_a_new_state_file_under_the_process_umask() {
        if fs_util::umask_test_ran_in_child(
            "state::tests::save_creates_a_new_state_file_under_the_process_umask",
        ) {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let restrictive = dir.path().join("restrictive.json");
        let permissive = dir.path().join("permissive.json");

        // SAFETY: `umask` is a libc call with no memory effects, and
        // the previous value is restored before the assertions below.
        // The process it changes is the child spawned just above for
        // this one test, so no other test is running beside it to
        // observe the change.
        let prev = unsafe { libc::umask(0o077) };
        let restrictive_result = state_with_url("http://localhost:8200").save(&restrictive);
        unsafe { libc::umask(0o022) };
        let permissive_result = state_with_url("http://localhost:8200").save(&permissive);
        unsafe { libc::umask(prev) };
        restrictive_result.unwrap();
        permissive_result.unwrap();

        assert_eq!(
            std::fs::metadata(&restrictive)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "umask 077 must still produce a 0600 state.json"
        );
        assert_eq!(
            std::fs::metadata(&permissive).unwrap().permissions().mode() & 0o777,
            0o644,
            "umask 022 must still produce a 0644 state.json"
        );
    }

    /// A `state.json` an operator pointed elsewhere with a symlink is
    /// still written through the link, as the `fs::write` this replaced
    /// did. Renaming over the link would leave them without it and the
    /// target holding the previous state.
    #[test]
    fn save_writes_through_a_symlinked_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("shared");
        std::fs::create_dir(&target_dir).unwrap();
        let target = target_dir.join("state.json");
        let link = dir.path().join("state.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        state_with_url("http://linked:8200").save(&link).unwrap();

        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the operator's link must survive the save"
        );
        assert_eq!(
            StateFile::load(&target).unwrap().openbao_url,
            "http://linked:8200"
        );
    }

    /// The rename must not change a mode the operator set. A
    /// `state.json` narrowed to `0600` — by hand, or by a restrictive
    /// umask when it was created — stayed `0600` across the truncating
    /// write this replaced, and still does.
    #[test]
    fn save_keeps_an_existing_state_files_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        state_with_url("http://first:8200").save(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        state_with_url("http://second:8200").save(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the save widened a narrowed state.json");
        assert_eq!(
            StateFile::load(&path).unwrap().openbao_url,
            "http://second:8200"
        );
    }

    /// The async entry point publishes what the blocking one does, and
    /// does it from a runtime whose only worker is the caller's. A
    /// current-thread runtime is the check that matters: `save_async`
    /// hands the three disk round trips to `spawn_blocking`, so the
    /// write completes while that single worker stays free — a direct
    /// `save` here would park it for the duration.
    #[tokio::test(flavor = "current_thread")]
    async fn save_async_publishes_the_same_file_as_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        state_with_url("http://first:8200").save(&path).unwrap();
        let first_inode = std::fs::metadata(&path).unwrap().ino();

        state_with_url("http://second:8200")
            .save_async(&path)
            .await
            .unwrap();

        assert_eq!(
            StateFile::load(&path).unwrap().openbao_url,
            "http://second:8200"
        );
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), first_inode);
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("state.json")]);
    }

    /// Both entry points share one blocking core, so the async one
    /// inherits every decision made there — including keeping the mode
    /// an existing `state.json` carries and resolving a symlinked
    /// destination to its target.
    #[tokio::test]
    async fn save_async_keeps_an_existing_mode_and_follows_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("shared");
        std::fs::create_dir(&target_dir).unwrap();
        let target = target_dir.join("state.json");
        let link = dir.path().join("state.json");
        state_with_url("http://first:8200").save(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        state_with_url("http://second:8200")
            .save_async(&link)
            .await
            .unwrap();

        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the operator's link must survive the save"
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600,
            "the async save widened a narrowed state.json"
        );
        assert_eq!(
            StateFile::load(&target).unwrap().openbao_url,
            "http://second:8200"
        );
    }

    #[test]
    fn delivery_mode_defaults_to_local_file() {
        let mode = DeliveryMode::default();
        assert_eq!(mode, DeliveryMode::LocalFile);
        assert_eq!(mode.to_string(), "local-file");
    }

    #[test]
    fn delivery_mode_display_matches_serde() {
        for variant in [DeliveryMode::LocalFile, DeliveryMode::RemoteBootstrap] {
            let serialized = serde_json::to_value(variant)
                .expect("serialize DeliveryMode")
                .as_str()
                .expect("serde value is a string")
                .to_string();
            assert_eq!(
                variant.to_string(),
                serialized,
                "Display and serde disagree for {variant:?}"
            );
        }
    }

    #[test]
    fn hook_failure_policy_display_matches_serde() {
        for variant in [
            HookFailurePolicyEntry::Continue,
            HookFailurePolicyEntry::Stop,
        ] {
            let serialized = serde_json::to_value(variant)
                .expect("serialize HookFailurePolicyEntry")
                .as_str()
                .expect("serde value is a string")
                .to_string();
            assert_eq!(
                variant.to_string(),
                serialized,
                "Display and serde disagree for {variant:?}"
            );
        }
    }

    #[test]
    fn post_renew_hook_entry_round_trips_json() {
        let hook = PostRenewHookEntry {
            command: "systemctl".to_string(),
            args: vec!["reload".to_string(), "nginx".to_string()],
            timeout_secs: 30,
            on_failure: HookFailurePolicyEntry::Continue,
        };
        let json = serde_json::to_string(&hook).expect("serialize");
        let parsed: PostRenewHookEntry = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(hook, parsed);
    }

    #[test]
    fn service_entry_with_hooks_round_trips_json() {
        let entry = ServiceEntry {
            registration_id: "h-svc-001".to_string(),
            service_name: "svc".to_string(),
            delivery_mode: DeliveryMode::LocalFile,
            hostname: "h".to_string(),
            domain: "d.com".to_string(),
            agent_config_path: PathBuf::from("agent.toml"),
            cert_path: PathBuf::from("cert.pem"),
            key_path: PathBuf::from("key.pem"),
            instance_id: Some("001".to_string()),
            notes: None,
            post_renew_hooks: vec![PostRenewHookEntry {
                command: "pkill".to_string(),
                args: vec!["-HUP".to_string(), "nginx".to_string()],
                timeout_secs: 15,
                on_failure: HookFailurePolicyEntry::Stop,
            }],
            approle: ServiceRoleEntry {
                role_name: "r".to_string(),
                role_id: "id".to_string(),
                secret_id_path: PathBuf::from("s"),
                policy_name: "p".to_string(),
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
        };
        let json = serde_json::to_string_pretty(&entry).expect("serialize");
        let parsed: ServiceEntry = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.post_renew_hooks.len(), 1);
        assert_eq!(parsed.post_renew_hooks[0].command, "pkill");
        assert_eq!(
            parsed.post_renew_hooks[0].on_failure,
            HookFailurePolicyEntry::Stop
        );
    }

    /// A `state.json` written before `remote_secret_id_path` existed
    /// loads with the field `None`, and saving it again does not add the
    /// key, so the file stays byte-identical for registrations without
    /// a target `--secret-id-path`.
    #[test]
    fn service_entry_without_remote_secret_id_path_round_trips_unchanged() {
        let json = r#"{
            "registration_id": "edge-svc-001",
            "service_name": "svc",
            "delivery_mode": "remote-bootstrap",
            "hostname": "h",
            "domain": "d.com",
            "agent_config_path": "agent.toml",
            "cert_path": "cert.pem",
            "key_path": "key.pem",
            "approle": {
                "role_name": "r",
                "role_id": "id",
                "secret_id_path": "secrets/services/edge-svc-001/secret_id",
                "policy_name": "p"
            }
        }"#;
        let parsed: ServiceEntry = serde_json::from_str(json).expect("deserialize");
        assert!(parsed.remote_secret_id_path.is_none());
        let saved = serde_json::to_string(&parsed).expect("serialize");
        assert!(
            !saved.contains("remote_secret_id_path"),
            "an unset target path must not be written: {saved}"
        );

        let mut with_target = parsed;
        with_target.remote_secret_id_path = Some(PathBuf::from("/srv/agent/svc/secret_id"));
        let saved = serde_json::to_string(&with_target).expect("serialize");
        let reparsed: ServiceEntry = serde_json::from_str(&saved).expect("deserialize");
        assert_eq!(
            reparsed.remote_secret_id_path.as_deref(),
            Some(std::path::Path::new("/srv/agent/svc/secret_id"))
        );
    }

    #[test]
    fn service_role_entry_without_policy_fields_deserializes_as_none() {
        let json = r#"{
            "role_name": "r",
            "role_id": "id",
            "secret_id_path": "s",
            "policy_name": "p"
        }"#;
        let parsed: ServiceRoleEntry = serde_json::from_str(json).expect("deserialize");
        assert!(parsed.secret_id_ttl.is_none());
        assert!(parsed.secret_id_wrap_ttl.is_none());
    }

    #[test]
    fn old_state_with_secret_id_num_uses_still_deserializes() {
        let json = r#"{
            "role_name": "r",
            "role_id": "id",
            "secret_id_path": "s",
            "policy_name": "p",
            "secret_id_ttl": "1h",
            "secret_id_num_uses": 5,
            "secret_id_wrap_ttl": "30m"
        }"#;
        let parsed: ServiceRoleEntry = serde_json::from_str(json).expect("deserialize");
        assert_eq!(parsed.secret_id_ttl.as_deref(), Some("1h"));
        assert_eq!(parsed.secret_id_wrap_ttl.as_deref(), Some("30m"));
    }

    #[test]
    fn service_role_entry_with_policy_fields_round_trips() {
        let entry = ServiceRoleEntry {
            role_name: "r".to_string(),
            role_id: "id".to_string(),
            secret_id_path: PathBuf::from("s"),
            policy_name: "p".to_string(),
            secret_id_ttl: Some("1h".to_string()),
            secret_id_wrap_ttl: Some("0".to_string()),
            token_bound_cidrs: Some(vec!["10.0.0.0/24".to_string()]),
        };
        let json = serde_json::to_string(&entry).expect("serialize");
        let parsed: ServiceRoleEntry = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.secret_id_ttl.as_deref(), Some("1h"));
        assert_eq!(parsed.secret_id_wrap_ttl.as_deref(), Some("0"));
        assert_eq!(
            parsed.token_bound_cidrs.as_deref(),
            Some(["10.0.0.0/24".to_string()].as_slice())
        );
    }

    /// `registration_id` is required: there is no `#[serde(default)]`,
    /// no `Option`, and no fall-back to `service_name`. A state file
    /// written before the split does not load — registrations are
    /// re-created by re-installing, not migrated.
    #[test]
    fn service_entry_without_registration_id_fails_to_deserialize() {
        let json = r#"{
            "service_name": "svc",
            "hostname": "h",
            "domain": "d.com",
            "agent_config_path": "agent.toml",
            "cert_path": "cert.pem",
            "key_path": "key.pem",
            "approle": {
                "role_name": "r",
                "role_id": "id",
                "secret_id_path": "s",
                "policy_name": "p"
            }
        }"#;
        let err = serde_json::from_str::<ServiceEntry>(json).expect_err("must not deserialize");
        assert!(
            err.to_string().contains("registration_id"),
            "error must name the missing field, got: {err}"
        );
    }

    /// The on-disk format samples, one directory per version that added
    /// a shape worth covering. See `ARCHITECTURE.md` §11.
    const FORMAT_FIXTURES_DIR: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/formats");

    /// The `v1` sample, which every later version directory adds to.
    fn first_state_format_sample() -> PathBuf {
        Path::new(FORMAT_FIXTURES_DIR)
            .join("v1")
            .join(DEFAULT_STATE_FILE)
    }

    /// Returns `formats/*/state.json` for every version directory
    /// holding one, after asserting `v1` does.
    fn state_format_samples() -> Vec<PathBuf> {
        let first = first_state_format_sample();
        assert!(first.is_file(), "missing sample {}", first.display());
        let mut paths: Vec<PathBuf> = std::fs::read_dir(FORMAT_FIXTURES_DIR)
            .expect("read the formats directory")
            .map(|entry| {
                entry
                    .expect("a formats entry")
                    .path()
                    .join(DEFAULT_STATE_FILE)
            })
            .filter(|path| path.is_file())
            .collect();
        paths.sort_unstable();
        paths
    }

    /// Every `state.json` an earlier release wrote still loads. A
    /// change that breaks this has to modify or delete a sample to
    /// pass, and that is what makes it visible as breaking.
    #[test]
    fn every_state_format_sample_loads() {
        for path in state_format_samples() {
            StateFile::load(&path)
                .unwrap_or_else(|err| panic!("{} does not load: {err:#}", path.display()));
        }
    }

    /// The `v1` sample covers the parts of the file an installed
    /// registrar host holds: a service entry and an enabled endpoint.
    #[test]
    fn the_first_state_format_sample_covers_a_registrar_host() {
        let state = StateFile::load(&first_state_format_sample()).expect("the sample loads");
        assert!(!state.services.is_empty(), "a service entry");
        assert!(
            state
                .registrar_endpoint
                .as_ref()
                .is_some_and(|endpoint| endpoint.enabled),
            "an enabled registrar endpoint"
        );
    }

    /// The sample test can fail: the `v1` sample with `registration_id`
    /// removed from one service entry — what every file written before
    /// that field existed looks like — does not load.
    #[test]
    fn the_state_sample_without_a_registration_id_does_not_load() {
        let text = std::fs::read_to_string(first_state_format_sample()).expect("read the sample");
        let mut value: serde_json::Value = serde_json::from_str(&text).expect("the sample is JSON");
        let entry = value
            .get_mut("services")
            .and_then(serde_json::Value::as_object_mut)
            .and_then(|services| services.values_mut().next())
            .and_then(serde_json::Value::as_object_mut)
            .expect("the sample carries a service entry");
        assert!(entry.remove("registration_id").is_some());

        let dir = tempfile::tempdir().expect("tempdir");
        let mutated = dir.path().join(DEFAULT_STATE_FILE);
        std::fs::write(
            &mutated,
            serde_json::to_string_pretty(&value).expect("serialize"),
        )
        .expect("write the mutated sample");
        let err = StateFile::load(&mutated).expect_err("must not load");
        assert!(
            format!("{err:#}").contains("registration_id"),
            "error must name the missing field, got: {err:#}"
        );
    }

    #[test]
    fn service_entry_without_hooks_deserializes_empty_vec() {
        let json = r#"{
            "registration_id": "h-svc-001",
            "service_name": "svc",
            "hostname": "h",
            "domain": "d.com",
            "agent_config_path": "agent.toml",
            "cert_path": "cert.pem",
            "key_path": "key.pem",
            "approle": {
                "role_name": "r",
                "role_id": "id",
                "secret_id_path": "s",
                "policy_name": "p"
            }
        }"#;
        let parsed: ServiceEntry = serde_json::from_str(json).expect("deserialize");
        assert_eq!(parsed.post_renew_hooks, Vec::<PostRenewHookEntry>::new());
    }

    #[test]
    fn state_file_without_openbao_bind_addr_deserializes_as_none() {
        let json = r#"{
            "openbao_url": "http://localhost:8200",
            "kv_mount": "secret"
        }"#;
        let parsed: StateFile = serde_json::from_str(json).expect("deserialize");
        assert!(parsed.openbao_bind_addr.is_none());
    }

    #[test]
    fn state_file_with_openbao_bind_addr_round_trips() {
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            secrets_dir: None,
            policies: BTreeMap::new(),
            approles: BTreeMap::new(),
            services: BTreeMap::new(),
            openbao_bind_addr: Some("192.168.1.10:8200".to_string()),
            openbao_advertise_addr: None,
            http01_admin_bind_addr: None,
            http01_admin_advertise_addr: None,
            stepca_bind_addr: None,
            stepca_advertise_addr: None,
            infra_certs: BTreeMap::new(),
            ..Default::default()
        };
        let json = serde_json::to_string(&state).expect("serialize");
        let parsed: StateFile = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(
            parsed.openbao_bind_addr.as_deref(),
            Some("192.168.1.10:8200")
        );
    }

    #[test]
    fn state_file_without_openbao_bind_addr_skips_field_in_json() {
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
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
        };
        let json = serde_json::to_string(&state).expect("serialize");
        assert!(
            !json.contains("openbao_bind_addr"),
            "None should be skipped"
        );
    }

    #[test]
    fn state_file_without_rotation_fields_deserializes_as_defaults() {
        let json = r#"{
            "openbao_url": "http://localhost:8200",
            "kv_mount": "secret"
        }"#;
        let parsed: StateFile = serde_json::from_str(json).expect("deserialize");
        assert!(parsed.rotate_bound_cidrs.is_empty());
        assert!(parsed.rotate_secret_id_ttl.is_none());
        assert!(parsed.last_secret_id_rotation.is_none());
    }

    #[test]
    fn state_file_rotation_fields_round_trip() {
        let mut rotate_bound_cidrs = BTreeMap::new();
        rotate_bound_cidrs.insert(
            "runtime_rotate".to_string(),
            vec!["10.0.0.5/32".to_string()],
        );
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            rotate_bound_cidrs,
            rotate_secret_id_ttl: Some("48h".to_string()),
            last_secret_id_rotation: Some("2026-07-05T00:00:00Z".to_string()),
            ..Default::default()
        };
        let json = serde_json::to_string(&state).expect("serialize");
        let parsed: StateFile = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(
            parsed
                .rotate_bound_cidrs
                .get("runtime_rotate")
                .map(Vec::as_slice),
            Some(["10.0.0.5/32".to_string()].as_slice())
        );
        assert_eq!(parsed.rotate_secret_id_ttl.as_deref(), Some("48h"));
        assert_eq!(
            parsed.last_secret_id_rotation.as_deref(),
            Some("2026-07-05T00:00:00Z")
        );
    }

    #[test]
    fn state_file_empty_rotation_fields_skipped_in_json() {
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
            kv_mount: "secret".to_string(),
            ..Default::default()
        };
        let json = serde_json::to_string(&state).expect("serialize");
        assert!(!json.contains("rotate_bound_cidrs"));
        assert!(!json.contains("rotate_secret_id_ttl"));
        assert!(!json.contains("last_secret_id_rotation"));
    }

    #[test]
    fn state_file_without_infra_certs_deserializes_as_empty() {
        let json = r#"{
            "openbao_url": "http://localhost:8200",
            "kv_mount": "secret"
        }"#;
        let parsed: StateFile = serde_json::from_str(json).expect("deserialize");
        assert!(parsed.infra_certs.is_empty());
    }

    #[test]
    fn state_file_empty_infra_certs_skips_field_in_json() {
        let state = StateFile {
            openbao_url: "http://localhost:8200".to_string(),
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
        };
        let json = serde_json::to_string(&state).expect("serialize");
        assert!(
            !json.contains("infra_certs"),
            "empty infra_certs should be skipped"
        );
    }

    #[test]
    fn infra_cert_entry_round_trips_json() {
        let entry = InfraCertEntry {
            cert_path: PathBuf::from("openbao/tls/server.crt"),
            key_path: PathBuf::from("openbao/tls/server.key"),
            sans: vec!["openbao.internal".to_string(), "localhost".to_string()],
            renew_before: "720h".to_string(),
            reload_strategy: ReloadStrategy::ContainerRestart {
                container_name: "bootroot-openbao".to_string(),
            },
            issued_at: Some("2026-01-01T00:00:00Z".to_string()),
            expires_at: None,
        };
        let json = serde_json::to_string(&entry).expect("serialize");
        let parsed: InfraCertEntry = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.renew_before, "720h");
        assert_eq!(
            parsed.reload_strategy,
            ReloadStrategy::ContainerRestart {
                container_name: "bootroot-openbao".to_string(),
            }
        );
        assert_eq!(parsed.sans.len(), 2);
    }

    #[test]
    fn state_file_with_infra_certs_round_trips() {
        let mut infra_certs = BTreeMap::new();
        infra_certs.insert(
            "openbao".to_string(),
            InfraCertEntry {
                cert_path: PathBuf::from("openbao/tls/server.crt"),
                key_path: PathBuf::from("openbao/tls/server.key"),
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
            openbao_url: "http://localhost:8200".to_string(),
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
            infra_certs,
            ..Default::default()
        };
        let json = serde_json::to_string_pretty(&state).expect("serialize");
        let parsed: StateFile = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.infra_certs.len(), 1);
        assert!(parsed.infra_certs.contains_key("openbao"));
    }

    #[test]
    fn reload_strategy_display_container_restart() {
        let strategy = ReloadStrategy::ContainerRestart {
            container_name: "bootroot-openbao".to_string(),
        };
        assert_eq!(strategy.to_string(), "container_restart(bootroot-openbao)");
    }

    #[test]
    fn reload_strategy_display_container_signal() {
        let strategy = ReloadStrategy::ContainerSignal {
            container_name: "bootroot-http01".to_string(),
            signal: "SIGHUP".to_string(),
        };
        assert_eq!(
            strategy.to_string(),
            "container_signal(bootroot-http01, SIGHUP)"
        );
    }

    #[test]
    fn reload_strategy_container_signal_round_trips_json() {
        let strategy = ReloadStrategy::ContainerSignal {
            container_name: "bootroot-http01".to_string(),
            signal: "SIGHUP".to_string(),
        };
        let json = serde_json::to_string(&strategy).expect("serialize");
        let parsed: ReloadStrategy = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, strategy);
    }
}

#[cfg(test)]
mod external_profile_tests {
    use super::StateFile;

    #[test]
    fn old_state_defaults_to_false_and_only_true_serializes() {
        let mut state: StateFile = serde_json::from_str(
            r#"{"openbao_url":"https://example.invalid","kv_mount":"secret"}"#,
        )
        .unwrap();
        assert!(!state.openbao_allow_classical_key_exchange);
        let old = serde_json::to_value(&state).unwrap();
        assert!(old.get("openbao_allow_classical_key_exchange").is_none());
        state.openbao_allow_classical_key_exchange = true;
        let json = serde_json::to_string(&state).unwrap();
        assert!(
            serde_json::from_str::<StateFile>(&json)
                .unwrap()
                .openbao_allow_classical_key_exchange
        );
        assert_eq!(
            serde_json::to_value(&state)
                .unwrap()
                .get("openbao_allow_classical_key_exchange"),
            Some(&serde_json::Value::Bool(true))
        );
    }
}
