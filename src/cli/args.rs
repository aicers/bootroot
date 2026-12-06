use std::path::PathBuf;

use clap::{ArgGroup, ValueEnum};
use clap::{Args, Parser, Subcommand};

use crate::commands::init::{
    DEFAULT_CERT_DURATION, DEFAULT_COMPOSE_FILE, DEFAULT_KV_MOUNT, DEFAULT_OPENBAO_URL,
    DEFAULT_SECRETS_DIR, DEFAULT_STEPCA_PROVISIONER, SECRET_ID_TTL,
};
use crate::state::{DeliveryMode, HookFailurePolicyEntry};

const INFRA_AFTER_HELP: &str = "\
Teardown:
  This command brings the stack up or installs it; it does not tear it
  down. Use `bootroot clean` (top-level) to stop the compose stack and
  wipe `secrets/`, `postgres/`, `state.json`, `.env`, and (optionally)
  `certs/`.
  Run `bootroot clean --help` for details.";

const CLEAN_LONG_ABOUT: &str = "\
Tears down the bootroot stack and wipes its filesystem state.

Without flags, `bootroot clean`:
  - runs `docker compose down -v --remove-orphans` against the main
    compose file plus any auto-discovered infra openbao-agent and
    `openbao-exposed` overrides under `secrets/openbao/`;
  - removes `secrets/`, `postgres/`, `state.json`, and `.env`;
  - prompts before removing `certs/` (or removes it without prompting
    when `--yes` is given).

Pass `--openbao-only` to wipe just the `bootroot-openbao` container and
its `openbao-data` volume (recovery from a partial-init OpenBao state); every
other compose service, `secrets/`, `postgres/`, `state.json`, and `.env`
stay intact.";

#[derive(Parser, Debug)]
#[command(
    author,
    version,
    about = "Operator CLI for the bootroot certificate and secret control plane",
    long_about = None,
)]
pub(crate) struct Cli {
    /// Language for CLI output (en or ko)
    #[arg(long, env = "BOOTROOT_LANG", default_value = "en", global = true)]
    pub(crate) lang: String,

    #[command(subcommand)]
    pub(crate) command: CliCommand,
}

#[derive(Subcommand, Debug)]
pub(crate) enum CliCommand {
    /// Manages the infrastructure compose stack (`OpenBao`, `PostgreSQL`,
    /// step-ca, HTTP-01 responder).
    #[command(subcommand, after_help = INFRA_AFTER_HELP)]
    Infra(InfraCommand),
    /// Manages the optional Prometheus/Grafana monitoring stack.
    #[command(subcommand)]
    Monitoring(MonitoringCommand),
    /// Initializes a fresh bootroot stack: provisions `OpenBao`, step-ca,
    /// `PostgreSQL`, and the HTTP-01 responder.
    ///
    /// Runs end-to-end on an empty host: starts the compose stack,
    /// initializes and unseals `OpenBao`, provisions the step-ca PKI,
    /// renders operator-facing secrets and config under `secrets/`, and
    /// records the resulting deployment intent in `state.json`. When only
    /// `OpenBao`-owned state needs to be re-initialized, use `bootroot
    /// reinit` instead.
    Init(Box<InitArgs>),
    /// Recovers from a partial-init `OpenBao` state by wiping
    /// `OpenBao`-owned state and re-running init while preserving step-ca
    /// material, the operator's compose overrides, and recorded
    /// deployment intent (non-loopback binds).
    Reinit(Box<ReinitArgs>),
    /// Reports the runtime health of the bootroot infrastructure stack
    /// and its registered services.
    ///
    /// Inspects compose-stack container state, `OpenBao` seal/unseal
    /// status, step-ca reachability, and the registered service inventory
    /// in `state.json`. Read-only; safe to run at any time.
    Status(Box<StatusArgs>),
    /// Registers and manages bootroot-agent-driven service consumers.
    #[command(subcommand)]
    Service(ServiceCommand),
    /// Verifies that a registered service's bootroot-agent configuration
    /// is internally consistent and reaches the control plane.
    ///
    /// Cross-checks the rendered `agent.toml`, the corresponding
    /// `state.json` entry, and the bootroot-agent binary itself. With
    /// `--db-check`, also confirms that the runtime DSN in `ca.json`
    /// authenticates against `PostgreSQL`.
    ///
    /// Not read-only: under the hood this invokes `bootroot-agent
    /// --oneshot`, which performs a full ACME issuance/renewal pass for
    /// every configured profile (writing the leaf cert and key back to
    /// disk and running any configured post-renew hooks) before the
    /// rendered-file and bundle checks run. Treat each invocation as a
    /// real issuance against step-ca.
    Verify(VerifyArgs),
    /// Rotates infrastructure secrets, keys, and certificates managed by
    /// bootroot.
    ///
    /// Subcommands cover distinct rotation surfaces (step-ca password,
    /// `PostgreSQL` password, HTTP-01 responder HMAC, `AppRole`
    /// `secret_id`, `OpenBao` recovery credentials, CA key,
    /// infrastructure TLS certs, EAB credentials, trust-bundle sync).
    /// Side effects vary per subcommand — most write to `OpenBao` KV
    /// and/or rendered config and restart the relevant container, while
    /// only `infra-cert` persists changes back to `state.json`. See each
    /// subcommand's `--help` for its exact contract.
    Rotate(RotateArgs),
    /// Tears down the bootroot stack and wipes its filesystem state
    /// (`secrets/`, `postgres/`, `state.json`, `.env`, and — with
    /// confirmation or `--yes` — `certs/`).
    #[command(long_about = CLEAN_LONG_ABOUT)]
    Clean(CleanArgs),
    /// Manages `OpenBao` operator material outside the regular init and
    /// rotate flows.
    ///
    /// Currently covers persisting and deleting the on-disk
    /// `unseal-keys.txt` file under `secrets/openbao/`. Intended for
    /// post-init operator workflows; routine bootstrap is handled by
    /// `bootroot init`'s `--save-unseal-keys` / `--no-save-unseal-keys`
    /// flags.
    #[command(subcommand)]
    Openbao(OpenbaoCommand),
    /// Manages step-ca configuration that bootroot controls.
    ///
    /// Currently scoped to the ACME provisioner's
    /// `defaultTLSCertDuration` and to restarting the step-ca container
    /// so a configuration change takes effect.
    #[command(subcommand)]
    Ca(CaCommand),
    /// Provisions the registrar surface a deployment tool drives before
    /// the host-local endpoint can be used.
    ///
    /// `capabilities` reports what this build carries; `issue` mints the
    /// registrar's own client credential. Neither is a way into the
    /// endpoint's mint and deregister verbs, which are served over the
    /// host-local socket and never over this CLI.
    #[command(subcommand)]
    Registrar(RegistrarCommand),
}

#[derive(Subcommand, Debug)]
pub(crate) enum RegistrarCommand {
    /// Reports the registrar surface: its wire version, the pathname the
    /// host-local endpoint is served on, and the verbs it carries.
    ///
    /// Read-only, with no side effects. It describes the surface rather
    /// than the runtime, so it answers whether or not
    /// `registrar_endpoint.enabled` is set on this host and whether or
    /// not the daemon is running. The socket pathname is read from the
    /// installed socket unit — no configuration key names one, and the
    /// daemon learns its own path from the descriptor systemd hands it.
    Capabilities(RegistrarCapabilitiesArgs),
    /// Issues the registrar's client leaf into the caller's paths, with
    /// the CA bundle as the certificate path's sibling.
    ///
    /// The identity is composed here from the parts below — the caller
    /// never supplies a composed name — and the composed name is
    /// reported back so the caller learns what was issued rather than
    /// asserting it. This is the initial credential only: renewal stays
    /// the daemon's, under its own internal credential.
    Issue(RegistrarIssueArgs),
}

#[derive(Args, Debug)]
pub(crate) struct RegistrarCapabilitiesArgs {
    /// Socket unit to read `ListenStream=` from, instead of searching
    /// the systemd unit directories for `bootroot-registrar.socket`.
    ///
    /// For a host whose unit is installed somewhere the search does not
    /// cover. With no unit installed anywhere and none named here, the
    /// answer is the `ListenStream=` of the unit this build ships.
    #[arg(long)]
    pub(crate) socket_unit: Option<PathBuf>,

    /// Print the machine-readable JSON body instead of a human summary.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Debug)]
pub(crate) struct RegistrarIssueArgs {
    /// Host label the identity is composed on: the bootroot host's
    /// single DNS label, never a composed name and never an FQDN.
    #[arg(long)]
    pub(crate) host: String,

    /// Deployment domain the identity is composed under, as a suffix of
    /// whatever label count it carries (`internal`, `example.internal`).
    #[arg(long)]
    pub(crate) domain: String,

    /// Certificate output path. The CA bundle is written as this path's
    /// sibling `ca-bundle.pem`, exactly as `service add` places it.
    #[arg(long)]
    pub(crate) cert_path: PathBuf,

    /// Private key output path.
    #[arg(long)]
    pub(crate) key_path: PathBuf,

    #[command(flatten)]
    pub(crate) secrets_dir: SecretsDirArgs,

    /// Print the machine-readable JSON body instead of a human summary.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Subcommand, Debug)]
pub(crate) enum CaCommand {
    /// Updates step-ca `defaultTLSCertDuration`.
    ///
    /// `cert-duration` must be strictly greater than the daemon's
    /// default `renew_before` (16h) — the same conservative guardrail
    /// `bootroot init` applies. The control plane does not read
    /// `agent.toml`; ensuring per-agent `renew_before` consistency
    /// remains the operator's responsibility.
    Update(CaUpdateArgs),
    /// Restarts the step-ca container so it picks up a configuration
    /// change such as a new `defaultTLSCertDuration`.
    Restart(CaRestartArgs),
}

#[derive(Args, Debug)]
pub(crate) struct CaUpdateArgs {
    #[command(flatten)]
    pub(crate) secrets_dir: SecretsDirArgs,

    /// step-ca ACME provisioner name whose `claims.defaultTLSCertDuration`
    /// is updated
    #[arg(long, default_value = DEFAULT_STEPCA_PROVISIONER)]
    pub(crate) stepca_provisioner: String,

    /// New `defaultTLSCertDuration` value (e.g. `24h`, `48h`).
    ///
    /// Must be strictly greater than the daemon's default
    /// `renew_before` (16h) — otherwise every newly issued certificate
    /// is flagged for immediate renewal. Per-agent `renew_before`
    /// consistency is the operator's responsibility.
    #[arg(long)]
    pub(crate) cert_duration: String,
}

#[derive(Args, Debug)]
pub(crate) struct CaRestartArgs {
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,
}

#[derive(Subcommand, Debug)]
pub(crate) enum InfraCommand {
    /// Starts the bootroot compose stack from the existing `secrets/`
    /// and `state.json`.
    ///
    /// Use this on a host that has already been initialized (`bootroot
    /// init` has been run and `secrets/`, `state.json`, and `.env` are
    /// present). For first-time setup use `bootroot init`; for recovering
    /// from a partial init use `bootroot reinit`.
    Up(InfraUpArgs),
    /// Installs the bootroot compose stack: writes restart-policy
    /// overrides, optionally re-binds `OpenBao` and the HTTP-01 admin
    /// API to non-loopback addresses, and brings the stack up.
    ///
    /// `--openbao-bind` and `--http01-admin-bind` require explicit TLS
    /// acknowledgement (`--openbao-tls-required`,
    /// `--http01-admin-tls-required`) and, for wildcard binds, separate
    /// `--*-bind-wildcard` and `--*-advertise-addr` flags. These are
    /// deliberate guardrails — see issue #588 for the rationale.
    // Boxed: the install arguments are several times the size of every
    // other variant's.
    Install(Box<InfraInstallArgs>),
}

#[derive(Subcommand, Debug)]
pub(crate) enum OpenbaoCommand {
    /// Persists `OpenBao` unseal keys to
    /// `<secrets_dir>/openbao/unseal-keys.txt` (mode `0600`).
    ///
    /// Useful when an operator initially declined to save the keys at
    /// init time and later decides to keep them on disk. The command
    /// interactively prompts for the unseal key threshold and the
    /// matching number of key shares — the operator must paste each
    /// share at the prompt — then writes the file atomically.
    SaveUnsealKeys(OpenbaoSaveUnsealKeysArgs),
    /// Deletes the on-disk `OpenBao` unseal-keys file under
    /// `<secrets_dir>/openbao/`.
    ///
    /// Intended for operators who initially saved the keys for
    /// convenience and now want to remove them from the host. Does not
    /// rotate the keys themselves; combine with `bootroot rotate
    /// openbao-recovery --rotate-unseal-keys` for that.
    DeleteUnsealKeys(OpenbaoDeleteUnsealKeysArgs),
}

#[derive(Subcommand, Debug)]
pub(crate) enum MonitoringCommand {
    /// Starts the Prometheus/Grafana monitoring stack with the chosen
    /// exposure profile.
    ///
    /// `lan` binds to `GRAFANA_LAN_BIND_ADDR` (default `127.0.0.1`);
    /// `public` binds to all interfaces (`0.0.0.0:3000`). The Grafana
    /// admin password defaults to `admin` on first boot and is only
    /// applied then; pass `--grafana-admin-password` before the first
    /// `monitoring up`, or run `monitoring down
    /// --reset-grafana-admin-password` to clear the Grafana volume
    /// before reseeding it. If monitoring is already running, this
    /// command is a no-op (no password change is applied).
    Up(MonitoringUpArgs),
    /// Reports the running state of the monitoring stack containers.
    Status(MonitoringStatusArgs),
    /// Stops the monitoring stack.
    ///
    /// `--reset-grafana-admin-password` clears the persisted Grafana
    /// admin password so that the next `monitoring up` reseeds it from
    /// the default or from a freshly supplied
    /// `--grafana-admin-password`.
    Down(MonitoringDownArgs),
}

#[derive(Subcommand, Debug)]
pub(crate) enum ServiceCommand {
    /// Registers a new bootroot-agent-managed service.
    ///
    /// Generates the service's `OpenBao` `AppRole` and `secret_id`,
    /// renders the agent's `agent.toml` baseline (including the
    /// `[openbao]` fast-poll section the host-daemon `bootroot-agent`
    /// self-authenticates with), and records the deployment intent in
    /// `state.json`. Use `--dry-run` to preview the diff or
    /// `--print-only` to emit the manual snippets without writing files.
    Add(Box<ServiceAddArgs>),
    /// Prints the registered configuration and `OpenBao` `AppRole`
    /// metadata for a service.
    ///
    /// Read-only; safe to run at any time. The output covers hostname,
    /// domain, delivery mode, post-renew hooks, the `AppRole` role name
    /// and `role_id`, `secret_id` TTL / wrap TTL / token-bound CIDRs,
    /// the rendered agent config / cert / key / `secret_id` paths, the
    /// service's `OpenBao` KV path, and the next-step daemon snippet.
    /// The `AppRole` `secret_id` itself is never printed.
    Info(ServiceInfoArgs),
    /// Edits a registered service's `secret_id` policy, post-renew hook,
    /// or cert ownership in place.
    ///
    /// Lets the operator adjust `secret_id` TTL, wrap TTL, or CIDR
    /// binding; swap the reload-style preset; or change `--cert-group`
    /// without having to remove and re-add the service. See issue #614
    /// for the in-FD reload pitfall this guards against.
    Update(ServiceUpdateArgs),
    /// Deregisters a service and tears down its `OpenBao` material.
    ///
    /// Removes the service's `AppRole`, policy, and per-service KV paths
    /// (by the names stored in `state.json`), refreshes the
    /// `bootroot-http01` responder's HTTP-01 alias set to drop the
    /// service, and finally removes the `state.json` entry. Remote
    /// cleanup runs first and the entry is dropped last, so a partial
    /// failure leaves the entry (and its stored role/policy names) for a
    /// safe re-run. On-disk cert/key/agent config are preserved unless
    /// `--delete-artifacts` is passed. This makes the "remove and re-add"
    /// flow — the supported way to change a service's `--delivery-mode` —
    /// an actual command. Use `--dry-run` to preview the teardown plan.
    Remove(ServiceRemoveArgs),
}

#[derive(Args, Debug, Clone)]
pub(crate) struct OpenBaoArgs {
    /// `OpenBao` API URL
    #[arg(long, default_value = DEFAULT_OPENBAO_URL)]
    pub(crate) openbao_url: String,

    /// Allows classical key exchange (library defaults: X25519MLKEM768 first,
    /// then classical groups, TLS 1.2 or later) for HTTPS `OpenBao` verified
    /// against the OS trust store, only while no local CA bundle exists under
    /// `<secrets_dir>/certs/`. Once the bundle exists the connection always uses
    /// X25519MLKEM768 over TLS 1.3. Has no effect on HTTP. `bootroot init`
    /// records this setting in state.json for later commands.
    #[arg(long)]
    pub(crate) openbao_allow_classical_key_exchange: bool,

    /// `OpenBao` KV mount path (KV v2)
    #[arg(long, default_value = DEFAULT_KV_MOUNT)]
    pub(crate) kv_mount: String,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct OpenBaoOverrideArgs {
    /// `OpenBao` API URL override
    #[arg(long)]
    pub(crate) openbao_url: Option<String>,

    /// Allows classical key exchange (library defaults: X25519MLKEM768 first,
    /// then classical groups, TLS 1.2 or later) for HTTPS `OpenBao` verified
    /// against the OS trust store, only while no local CA bundle exists under
    /// `<secrets_dir>/certs/`. Once the bundle exists the connection always uses
    /// X25519MLKEM768 over TLS 1.3. Has no effect on HTTP. `bootroot init`
    /// records this setting in state.json for later commands.
    #[arg(long)]
    pub(crate) openbao_allow_classical_key_exchange: bool,

    /// `OpenBao` KV mount path override (KV v2)
    #[arg(long)]
    pub(crate) kv_mount: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct ComposeFileArgs {
    /// Path to docker-compose.yml
    #[arg(long, default_value = DEFAULT_COMPOSE_FILE)]
    pub(crate) compose_file: PathBuf,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct SecretsDirArgs {
    /// Secrets directory to render files into
    #[arg(long, default_value = DEFAULT_SECRETS_DIR)]
    pub(crate) secrets_dir: PathBuf,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct SecretsDirOverrideArgs {
    /// Secrets directory override
    #[arg(long)]
    pub(crate) secrets_dir: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct RootTokenArgs {
    /// `OpenBao` root token
    #[arg(long, env = "OPENBAO_ROOT_TOKEN")]
    pub(crate) root_token: Option<String>,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthMode {
    Auto,
    Root,
    Approle,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReloadStyle {
    /// Send SIGHUP to a process by name
    Sighup,
    /// Reload a systemd unit
    Systemd,
    /// Restart a Docker container
    DockerRestart,
    /// No post-renew hook
    None,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HookFailurePolicyArg {
    Continue,
    Stop,
}

impl HookFailurePolicyArg {
    pub(crate) fn into_entry(self) -> HookFailurePolicyEntry {
        match self {
            Self::Continue => HookFailurePolicyEntry::Continue,
            Self::Stop => HookFailurePolicyEntry::Stop,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub(crate) struct RuntimeAuthArgs {
    /// Runtime authentication mode (`auto`, `root`, `approle`)
    #[arg(long, value_enum, default_value = "auto")]
    pub(crate) auth_mode: AuthMode,

    /// `OpenBao` root token (CLI flag only).
    ///
    /// Resolution order: `--root-token-file` (if set, must not be combined
    /// with `--root-token`) > `--root-token` (CLI) > `OPENBAO_ROOT_TOKEN`
    /// env > interactive prompt.
    #[arg(long)]
    pub(crate) root_token: Option<String>,

    /// Path to file containing `OpenBao` root token.
    ///
    /// File takes precedence over `OPENBAO_ROOT_TOKEN` env, but errors when
    /// combined with an explicit `--root-token` CLI flag. The file must not
    /// be other-readable (mode `0o644` is rejected; use `chmod 0600 <path>`).
    #[arg(long, conflicts_with = "root_token")]
    pub(crate) root_token_file: Option<PathBuf>,

    /// `OpenBao` `AppRole` `role_id`
    #[arg(long, env = "OPENBAO_APPROLE_ROLE_ID")]
    pub(crate) approle_role_id: Option<String>,

    /// `OpenBao` `AppRole` `secret_id`
    #[arg(long, env = "OPENBAO_APPROLE_SECRET_ID")]
    pub(crate) approle_secret_id: Option<String>,

    /// Path to file containing `OpenBao` `AppRole` `role_id`
    #[arg(long, env = "OPENBAO_APPROLE_ROLE_ID_FILE")]
    pub(crate) approle_role_id_file: Option<PathBuf>,

    /// Path to file containing `OpenBao` `AppRole` `secret_id`
    #[arg(long, env = "OPENBAO_APPROLE_SECRET_ID_FILE")]
    pub(crate) approle_secret_id_file: Option<PathBuf>,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct DbAdminDsnArgs {
    /// `PostgreSQL` admin DSN for provisioning
    #[arg(long = "db-admin-dsn", env = "BOOTROOT_DB_ADMIN_DSN")]
    pub(crate) admin_dsn: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub(crate) struct DbTimeoutArgs {
    /// DB connectivity timeout in seconds
    #[arg(long = "db-timeout-secs", default_value_t = 2)]
    pub(crate) timeout_secs: u64,
}

#[derive(Args, Debug)]
pub(crate) struct RotateArgs {
    #[command(subcommand)]
    pub(crate) command: RotateCommand,

    /// Path to state.json
    #[arg(long)]
    pub(crate) state_file: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) compose: ComposeFileArgs,

    #[command(flatten)]
    pub(crate) openbao: OpenBaoOverrideArgs,

    #[command(flatten)]
    pub(crate) secrets_dir: SecretsDirOverrideArgs,

    #[command(flatten)]
    pub(crate) runtime_auth: RuntimeAuthArgs,

    /// Skip confirmation prompts
    #[arg(long, short = 'y', global = true)]
    pub(crate) yes: bool,

    /// Show secrets in plaintext instead of masking them
    #[arg(long)]
    pub(crate) show_secrets: bool,
}

#[derive(Subcommand, Debug)]
pub(crate) enum RotateCommand {
    /// Rotates step-ca's encryption-key password and re-renders
    /// `password.txt`.
    ///
    /// The new password is staged as `<secrets_dir>/password.txt.new`,
    /// recorded in `OpenBao` KV, and the `OpenBao` Agent re-renders the
    /// final `<secrets_dir>/password.txt` (mode `0600`) before step-ca
    /// is restarted so the new password takes effect.
    StepcaPassword(RotateStepcaPasswordArgs),
    /// Rotates the `PostgreSQL` password used by step-ca and rewrites
    /// the runtime DSN.
    ///
    /// Alters the role's password in `PostgreSQL`, rewrites the runtime
    /// DSN in `ca.json` and `OpenBao` KV, and restarts step-ca so the
    /// new DSN takes effect. Requires an admin DSN capable of altering
    /// the step-ca role; resolved from `--db-admin-dsn` first and
    /// otherwise from `bootroot/stepca/db_admin` in `OpenBao` KV.
    /// Supply the flag to override the KV value, or when running with
    /// an `AppRole` token whose policy excludes `db_admin`.
    Db(RotateDbArgs),
    /// Rotates the HTTP-01 responder HMAC secret.
    ///
    /// Replaces the shared HMAC used by the HTTP-01 admin API on both
    /// the responder and on every client. Writes the new value to the
    /// infra `OpenBao` KV path and to each registered service's
    /// per-service KV payload; service `bootroot-agent` daemons (local
    /// and remote alike) pick it up via their fast-poll loop, so no
    /// per-service restart happens. Restarts the infra responder
    /// `OpenBao` Agent so the responder config is re-rendered, then
    /// signals the responder with SIGHUP via `docker compose kill -s
    /// HUP` when the compose file includes the responder service so it
    /// reloads the new value without dropping in-flight challenges.
    /// On a host with the bootroot-internal registrar credential it
    /// also rewrites `http_responder_hmac` in
    /// `registrar-internal/agent.toml` and reloads the registrar
    /// endpoint daemon, which polls nothing; run it as root there.
    ResponderHmac(RotateResponderHmacArgs),
    /// Rotates `OpenBao` recovery credentials manually.
    ///
    /// `--rotate-unseal-keys` requires existing unseal keys. The operator must
    /// provide at least the configured unseal threshold number of key shares
    /// (for example, 3 of 5). If existing unseal keys are lost, unseal key
    /// rotation is impossible and the operator must re-initialize `OpenBao`
    /// (which implies re-running `bootroot init` and re-bootstrapping
    /// services).
    ///
    /// `--rotate-root-token` can run without unseal key input.
    #[command(name = "openbao-recovery")]
    OpenBaoRecovery(RotateOpenBaoRecoveryArgs),
    /// Repairs the bootroot-internal registrar credential.
    ///
    /// The credential bootroot's own daemon authenticates to `OpenBao`
    /// with at `auth/cert` in order to run the registrar's mint and
    /// deregister verbs. Signs a new leaf offline against the
    /// intermediate key and pins the `auth/cert` entry to it, so no
    /// other certificate of the deployment's CA can log in; replaces
    /// the leaf's private key and the stored root fingerprint with it,
    /// keeps the persistent ACME account key, and brings the dedicated
    /// config's trust pins and private CA bundle back onto the trust
    /// state the recorded rotation says is current — the additive set
    /// while a full rotation is unfinished, the finalized set
    /// otherwise. Then signals the internal agent to reload.
    ///
    /// Requires an `OpenBao` token carrying the `root` policy; an
    /// `AppRole` token is refused. Needs Docker, the intermediate key
    /// and `password.txt`, like `rotate infra-cert`. Never re-runs
    /// install and never touches a service credential. Nothing renews
    /// this credential unattended: use it to migrate an installation
    /// whose entry still trusts the root CA, when the leaf is within 30
    /// days of expiry or has expired, after an interrupted rotation, or
    /// for a credential that was lost or partially written.
    #[command(name = "registrar-internal-credential")]
    RegistrarInternalCredential(RotateRegistrarInternalArgs),
    /// Rotates the `OpenBao` `AppRole` `secret_id` for one registered
    /// service or one infra role (`--infra stepca|responder`).
    ///
    /// Generates a fresh `secret_id` on the configured `AppRole`. For
    /// local-file services, writes it atomically to the on-disk
    /// `secret_id` file; the local bootroot-agent host daemon re-reads
    /// that file on its next `AppRole` re-login, so no process signal
    /// or reload is needed. For remote-bootstrap services, publishes
    /// it to the service's KV bootstrap path so the next bootroot-agent
    /// cycle picks it up. For infra targets, writes the `secret_id` file
    /// under `<secrets_dir>/openbao/<name>/` and restarts the matching
    /// `openbao-agent-stepca` / `openbao-agent-responder` sidecar. The
    /// previous `secret_id` is not explicitly revoked; it remains valid
    /// until it expires under the `AppRole`'s configured TTL.
    ///
    /// Service targets expect `bootroot-runtime-rotate-role` credentials;
    /// infra targets expect `bootroot-infra-rotate-role` credentials.
    /// Running an infra rotation with the root token additionally
    /// provisions `bootroot-infra-rotate-role` when it does not exist yet
    /// (upgrade path for deployments initialized before that role).
    #[command(name = "approle-secret-id")]
    AppRoleSecretId(RotateAppRoleSecretIdArgs),
    /// Republishes the current step-ca trust material to every
    /// registered service via `OpenBao` KV.
    ///
    /// Reads the mounted root/intermediate certificates from disk,
    /// computes their fingerprints and the combined CA bundle, and
    /// writes them unconditionally to each registered service's
    /// `OpenBao` KV trust path. Does not restart step-ca, does not
    /// compare against `state.json`, and does not detect drift — every
    /// run rewrites the KV entries.
    #[command(name = "trust-sync")]
    TrustSync(RotateTrustSyncArgs),
    /// Forces a registered service to re-issue its certificate on the
    /// next bootroot-agent cycle.
    ///
    /// For local-file services, removes the existing cert and key files
    /// on disk and signals the local bootroot-agent so it issues a fresh
    /// pair on its next cycle. For remote-bootstrap services, writes a
    /// versioned reissue request to the service's `OpenBao` KV path so
    /// the remote agent picks it up. With `--wait`, blocks until the
    /// agent has applied the reissue (bounded by `--wait-timeout`). Use
    /// when a certificate must be re-keyed out of band — for example
    /// after a private-key compromise scare.
    #[command(name = "force-reissue")]
    ForceReissue(RotateForceReissueArgs),
    /// Rotates step-ca's intermediate signing key (and, with `--full`,
    /// the root signing key).
    ///
    /// Issues a new intermediate (and optionally root) key, then drives
    /// reissuance for **local-file** services directly: the control
    /// plane removes their existing cert and key files and signals the
    /// local bootroot-agent to reissue on its next cycle. For
    /// **remote-bootstrap** services the control plane publishes a
    /// versioned reissue request to the service's `OpenBao` KV path,
    /// which the remote agent picks up on its fast-poll interval (as
    /// `rotate force-reissue` does). The same request is published to
    /// every registrar-managed identity, which `state.json` does not
    /// record. It does not wait for the remote agents, and the finalize
    /// phase does not verify their reissuance (remote-bootstrap services
    /// and registrar-managed identities are skipped when checking for
    /// unmigrated certs). Skipped phases (`--skip reissue,finalize`)
    /// are not deferred: the cleanup phase still removes the rotation
    /// state, so a later run starts a new rotation rather than resuming
    /// the skipped phase. Use `--cleanup` to delete backup files after a
    /// successful full rotation.
    #[command(name = "ca-key")]
    CaKey(RotateCaKeyArgs),
    /// Renews infrastructure TLS certificates (e.g. `OpenBao` server cert)
    /// registered in `state.json` `infra_certs`.
    #[command(name = "infra-cert")]
    InfraCert(RotateInfraCertArgs),
    /// Clears EAB credentials from every known KV path. Each service
    /// bootroot-agent observes the cleared value on its next fast-poll
    /// cycle and removes its `eab.json`, so stale or invalid EAB
    /// material stops being used without any restart or reload. On a
    /// host with the bootroot-internal registrar credential it also
    /// removes `[eab]` from `registrar-internal/agent.toml` and reloads
    /// the registrar endpoint daemon, which polls nothing; run it as
    /// root there.
    #[command(name = "eab-clear")]
    EabClear(RotateEabClearArgs),
}

#[derive(Args, Debug)]
pub(crate) struct RotateEabClearArgs {}

#[derive(Args, Debug)]
pub(crate) struct RotateInfraCertArgs {}

#[derive(Args, Debug)]
pub(crate) struct RotateStepcaPasswordArgs {
    /// New step-ca key password
    #[arg(long)]
    pub(crate) new_password: Option<String>,
}

#[derive(Args, Debug)]
pub(crate) struct RotateDbArgs {
    #[command(flatten)]
    pub(crate) admin_dsn: DbAdminDsnArgs,

    /// New database password
    #[arg(long = "db-password", env = "BOOTROOT_DB_PASSWORD")]
    pub(crate) password: Option<String>,

    #[command(flatten)]
    pub(crate) timeout: DbTimeoutArgs,
}

#[derive(Args, Debug)]
pub(crate) struct RotateResponderHmacArgs {
    /// New responder HMAC
    #[arg(long)]
    pub(crate) hmac: Option<String>,
}

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct RotateRegistrarInternalArgs {
    /// Replaces the credential even when nothing about it needs
    /// repair.
    ///
    /// Without it, the command leaves the credential alone and reports
    /// so when all of these hold: the material is complete and was
    /// issued under the active root, the `auth/cert` entry is pinned to
    /// exactly the published leaf, and that leaf is more than 30 days
    /// from expiry. That is what makes the command safe to run from a
    /// script on every host.
    #[arg(long)]
    pub(crate) force: bool,
}

#[derive(Args, Debug)]
#[command(
    group(
        ArgGroup::new("recovery_targets")
            .required(true)
            .multiple(true)
            .args(["rotate_unseal_keys", "rotate_root_token"])
    )
)]
pub(crate) struct RotateOpenBaoRecoveryArgs {
    /// Rotates unseal keys via the authenticated root-key rotation API.
    ///
    /// Requires existing unseal keys. Provide at least the configured unseal
    /// threshold number of key shares. If those keys are lost, this rotation
    /// cannot proceed.
    #[arg(long)]
    pub(crate) rotate_unseal_keys: bool,

    /// Rotates `OpenBao` root token.
    ///
    /// Does not require unseal key input.
    #[arg(long)]
    pub(crate) rotate_root_token: bool,

    /// Supplies existing unseal key(s), repeat for multiple keys.
    ///
    /// Used only with `--rotate-unseal-keys`.
    #[arg(long)]
    pub(crate) unseal_key: Vec<String>,

    /// Supplies a file with existing unseal keys (one key per line).
    ///
    /// Used only with `--rotate-unseal-keys`.
    #[arg(long)]
    pub(crate) unseal_key_file: Option<PathBuf>,

    /// Output path for newly generated recovery credentials
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
}

#[derive(Args, Debug)]
#[command(
    group(
        ArgGroup::new("approle_target")
            .required(true)
            .args(["registration_id", "all_services", "infra"])
    )
)]
pub(crate) struct RotateAppRoleSecretIdArgs {
    /// Registration key to rotate the `AppRole` `secret_id` for.
    ///
    /// Authenticate with `bootroot-runtime-rotate-role` credentials.
    #[arg(long)]
    pub(crate) registration_id: Option<String>,

    /// Rotates the `AppRole` `secret_id` of every registered service in
    /// one invocation.
    ///
    /// Authenticate with `bootroot-runtime-rotate-role` credentials.
    /// Covers every `state.json` service and, when `state.json` records a
    /// registrar endpoint, every registrar-managed identity whose binding
    /// is `active` (a `creating` one is reported as skipped). Infra roles
    /// are deliberately excluded (they use the separate
    /// `bootroot-infra-rotate-role` credential); schedule `--infra`
    /// invocations alongside this one. Continues past per-service
    /// failures and exits non-zero if any target failed. The run is a
    /// no-op success only when there is nothing to rotate, skip or fail:
    /// no `state.json` service and no registrar-managed identity listed.
    /// An empty `state.json` alone is not enough — registrar identities
    /// are still rotated, and a failed enumeration still fails the run.
    #[arg(long)]
    pub(crate) all_services: bool,

    /// Infra role to rotate the `AppRole` `secret_id` for.
    ///
    /// Targets the `AppRole`s consumed by the long-running `OpenBao`
    /// Agent sidecars. Authenticate with `bootroot-infra-rotate-role`
    /// credentials (or the root token, which also provisions that role
    /// when missing).
    #[arg(long, value_enum)]
    pub(crate) infra: Option<InfraRoleTarget>,

    /// CIDR ranges to bind the `bootroot-infra-rotate-role` credential to
    /// (repeatable, e.g. `--rotate-bound-cidrs 10.0.0.5/32`).
    ///
    /// Only honored on the root-token provisioning run (`--infra` with
    /// root auth); the binding is recorded in `state.json` and applied to
    /// the freshly minted operator credential and to every subsequent
    /// self-minted `secret_id`. Supply the source IP `OpenBao` sees for
    /// the control-plane host — it varies by deployment mode, so bootroot
    /// never auto-derives it. Omitted = the recorded binding (if any) is
    /// kept; pass `--clear-rotate-bound-cidrs` to remove it.
    /// Host-boundary control, not process isolation.
    ///
    /// `conflicts_with_all` (rather than `requires = "infra"`) pins the
    /// flag to the infra target: clap treats a `requires` on a member of
    /// a required `ArgGroup` as satisfied by any group member.
    #[arg(
        long = "rotate-bound-cidrs",
        conflicts_with_all = ["registration_id", "all_services"]
    )]
    pub(crate) rotate_bound_cidrs: Vec<String>,

    /// Removes the recorded `--rotate-bound-cidrs` binding and mints the
    /// operator credential unbound.
    ///
    /// Only honored on the root-token provisioning run (`--infra` with
    /// root auth). This is the recovery path for a recorded CIDR that
    /// locks the rotation job out: subsequent self-mints are unbound
    /// until a provisioning run records a new binding.
    #[arg(
        long = "clear-rotate-bound-cidrs",
        conflicts_with_all = ["registration_id", "all_services", "rotate_bound_cidrs"]
    )]
    pub(crate) clear_rotate_bound_cidrs: bool,

    /// Path to the operator's `bootroot-agent` configuration file the
    /// registrar daemon runs with — the same file `bootroot init
    /// --agent-config` takes, not the generated
    /// `registrar-internal/agent.toml`.
    ///
    /// Read only when a registrar-managed identity whose binding is
    /// `active` is about to be rotated: its fresh `secret_id` is issued
    /// with the `[registrar]` table's `secret_id_num_uses`,
    /// `secret_id_ttl` and `secret_id_token_bound_cidrs`, exactly as the
    /// registrar mint issues it. Required in that case; the run refuses
    /// before issuing any `secret_id` without it.
    #[arg(long, conflicts_with = "infra")]
    pub(crate) agent_config: Option<PathBuf>,

    /// Rotates only when due: skips (exit 0, no `OpenBao` login, no file
    /// written, no sidecar restarted) while the target's last fully
    /// successful rotation is younger than DURATION (e.g. `11h30m`).
    ///
    /// For a scheduler that runs `--all-services` or `--infra` often,
    /// such as hourly. Due runs whose login gets no answer or a 5xx
    /// answer are retried freely; due runs that logged in, or whose
    /// login was refused, are spaced DURATION divided by the target's
    /// login budget apart and capped (4 for `--all-services`, 2 for each
    /// `--infra` target), so one login of the rotate credential stays
    /// for an operator. Prints one `if-due:` line: `skipped` or
    /// `rotated` (exit 0), `backing_off` or `budget_spent` (exit 1, no
    /// login). Requires `--approle-secret-id-file`; DURATION must be
    /// above zero and at most half the rotate roles' `secret_id` TTL.
    ///
    /// The provisioning flags are excluded because they need the root
    /// token, which this flag refuses.
    #[arg(
        long,
        value_name = "DURATION",
        conflicts_with_all = ["registration_id", "rotate_bound_cidrs", "clear_rotate_bound_cidrs"]
    )]
    pub(crate) if_due: Option<String>,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InfraRoleTarget {
    /// `bootroot-stepca-role`, consumed by the `openbao-agent-stepca` sidecar
    Stepca,
    /// `bootroot-responder-role`, consumed by the `openbao-agent-responder` sidecar
    Responder,
}

#[derive(Args, Debug)]
pub(crate) struct RotateTrustSyncArgs {}

#[derive(Args, Debug)]
pub(crate) struct RotateForceReissueArgs {
    /// Registration key to force-reissue certificates for
    #[arg(long)]
    pub(crate) registration_id: String,

    /// Optional label describing the operator that requested the reissue.
    ///
    /// Written to the remote-bootstrap KV payload under `requester` for
    /// observability. When omitted, the control-plane user name (or a
    /// conservative fallback) is used.
    #[arg(long)]
    pub(crate) requester: Option<String>,

    /// Wait for the agent to apply the reissue before returning.
    ///
    /// For `--delivery-mode remote-bootstrap` services, polls the
    /// `completed_at` field on the KV reissue path. For local-file
    /// services, polls the on-disk cert (serial + mtime) until the local
    /// bootroot-agent rewrites it. Use `--wait-timeout` to bound the wait.
    #[arg(long)]
    pub(crate) wait: bool,

    /// Maximum time to wait when `--wait` is set (e.g. "2m", "90s").
    #[arg(long, default_value = "2m")]
    pub(crate) wait_timeout: String,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RotateSkipPhase {
    /// Skip service certificate re-issuance (Phase 5)
    Reissue,
    /// Skip trust finalization (Phase 6)
    Finalize,
}

// Each boolean is an independent command-line switch an operator gives
// or omits; clap's flags are bools, and folding them into an enum would
// only rebuild the argument list by hand.
#[allow(clippy::struct_excessive_bools)]
#[derive(Args, Debug)]
pub(crate) struct RotateCaKeyArgs {
    /// Rotate both root and intermediate CA keys (full rotation)
    #[arg(long)]
    pub(crate) full: bool,
    /// Skip specific rotation phases
    #[arg(long, value_enum, value_delimiter = ',')]
    pub(crate) skip: Vec<RotateSkipPhase>,
    /// Force finalization even with un-migrated services
    #[arg(long)]
    pub(crate) force: bool,
    /// Delete backup files on completion
    #[arg(long)]
    pub(crate) cleanup: bool,
    /// Build the new root and intermediate at staging paths and stop
    /// after Phase 3, before step-ca is switched to the new root.
    ///
    /// Until the rotation is continued with `bootroot rotate ca-key
    /// --full` (without this flag), step-ca keeps issuing under the
    /// current root, even across a restart. Requires `--full`; cannot be
    /// combined with `--skip`, `--force` or `--cleanup`.
    #[arg(
        long,
        requires = "full",
        conflicts_with_all = ["skip", "force", "cleanup"]
    )]
    pub(crate) pause_before_step_ca: bool,
    /// Socket unit to read the registrar endpoint's `ListenStream=` from,
    /// exactly as `bootroot registrar capabilities --socket-unit` does.
    ///
    /// Used only by a full rotation on a registrar endpoint host, which
    /// dials the endpoint to prove it moved to the new CA. Without it the
    /// socket path is the one `registrar capabilities` reports.
    #[arg(long)]
    pub(crate) registrar_socket_unit: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub(crate) struct InfraUpArgs {
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,

    /// Agent configuration for an endpoint-enabled audit store.
    #[arg(long)]
    pub(crate) agent_config: Option<PathBuf>,

    /// Comma-separated list of services to start
    // Keep "bootroot-http01" in sync with RESPONDER_SERVICE_NAME.
    #[arg(
        long,
        default_value = "openbao,postgres,step-ca,bootroot-http01",
        value_delimiter = ','
    )]
    pub(crate) services: Vec<String>,

    /// Directory containing local image archives (optional)
    #[arg(long)]
    pub(crate) image_archive_dir: Option<PathBuf>,

    /// Docker restart policy to apply after containers start
    #[arg(long, default_value = "always")]
    pub(crate) restart_policy: String,

    /// `OpenBao` API URL for auto-unseal (dev/test only)
    #[arg(long, default_value = DEFAULT_OPENBAO_URL)]
    pub(crate) openbao_url: String,

    /// Allows classical key exchange (library defaults: X25519MLKEM768 first,
    /// then classical groups, TLS 1.2 or later) for HTTPS `OpenBao` verified
    /// against the OS trust store, only while no local CA bundle exists under
    /// `<secrets_dir>/certs/`. Once the bundle exists the connection always uses
    /// X25519MLKEM768 over TLS 1.3. Has no effect on HTTP. `bootroot init`
    /// records this setting in state.json for later commands.
    #[arg(long)]
    pub(crate) openbao_allow_classical_key_exchange: bool,

    /// Auto-unseal `OpenBao` from file (dev/test only)
    #[arg(long, env = "OPENBAO_UNSEAL_FILE")]
    pub(crate) openbao_unseal_from_file: Option<PathBuf>,
}

// Each boolean flag is a deliberate, independent opt-in confirmation
// required by the guardrail checks (OpenBao bind + HTTP-01 admin bind).
#[allow(clippy::struct_excessive_bools)]
#[derive(Args, Debug)]
pub(crate) struct InfraInstallArgs {
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,

    /// Identity of this install. Names the Docker Compose project, so two
    /// installs on one host stop sharing containers and volumes. Lowercase
    /// ASCII letters, digits and `-`, starting with a letter or digit, at
    /// most 39 characters. Recorded as `BOOTROOT_INSTANCE` in the compose
    /// directory's `.env`; every later command reads it back from there.
    /// When unset, a previously recorded identity is kept, otherwise
    /// `bootroot` applies
    // `allow_hyphen_values` so a leading `-` reaches the validator and is
    // rejected with the error naming the allowed character set and the
    // length limit, rather than clap's generic "unexpected argument" for
    // what it would otherwise read as a flag.
    #[arg(long = "instance-name", allow_hyphen_values = true)]
    pub(crate) instance_name: Option<String>,

    /// Comma-separated list of services to start
    #[arg(
        long,
        default_value = "openbao,postgres,step-ca,bootroot-http01",
        value_delimiter = ','
    )]
    pub(crate) services: Vec<String>,

    /// Directory containing local image archives (optional)
    #[arg(long)]
    pub(crate) image_archive_dir: Option<PathBuf>,

    /// Docker restart policy to apply after containers start
    #[arg(long, default_value = "always")]
    pub(crate) restart_policy: String,

    /// `OpenBao` API URL
    #[arg(long, default_value = DEFAULT_OPENBAO_URL)]
    pub(crate) openbao_url: String,

    /// Allows classical key exchange (library defaults: X25519MLKEM768 first,
    /// then classical groups, TLS 1.2 or later) for HTTPS `OpenBao` verified
    /// against the OS trust store, only while no local CA bundle exists under
    /// `<secrets_dir>/certs/`. Once the bundle exists the connection always uses
    /// X25519MLKEM768 over TLS 1.3. Has no effect on HTTP. `bootroot init`
    /// records this setting in state.json for later commands.
    #[arg(long)]
    pub(crate) openbao_allow_classical_key_exchange: bool,

    /// Bind `OpenBao` to a non-loopback address (requires TLS).
    /// Format: `<IP>:<port>`, e.g. `192.168.1.10:8200`
    #[arg(long)]
    pub(crate) openbao_bind: Option<String>,

    /// Acknowledge that TLS is mandatory for non-loopback `OpenBao` binding.
    /// Required when `--openbao-bind` specifies a non-loopback address
    #[arg(long)]
    pub(crate) openbao_tls_required: bool,

    /// Confirm intent to bind `OpenBao` to `0.0.0.0` (wildcard).
    /// Required when `--openbao-bind` uses `0.0.0.0`
    #[arg(long)]
    pub(crate) openbao_bind_wildcard: bool,

    /// Advertised `OpenBao` address for remote bootstrap artifacts.
    /// Required when `--openbao-bind` uses a wildcard address (`0.0.0.0`
    /// or `[::]`), because remote nodes cannot connect to a wildcard.
    /// Must be a specific reachable IP:port (not wildcard or loopback).
    #[arg(long)]
    pub(crate) openbao_advertise_addr: Option<String>,

    /// Bind the HTTP-01 admin API to a non-loopback address (requires TLS).
    /// Format: `<IP>:<port>`, e.g. `192.168.1.10:8080`
    #[arg(long)]
    pub(crate) http01_admin_bind: Option<String>,

    /// Acknowledge that TLS is mandatory for non-loopback HTTP-01 admin binding.
    /// Required when `--http01-admin-bind` specifies a non-loopback address
    #[arg(long)]
    pub(crate) http01_admin_tls_required: bool,

    /// Confirm intent to bind the HTTP-01 admin API to `0.0.0.0` (wildcard).
    /// Required when `--http01-admin-bind` uses `0.0.0.0`
    #[arg(long)]
    pub(crate) http01_admin_bind_wildcard: bool,

    /// Advertised HTTP-01 admin API address for TLS certificate SANs.
    /// Required when `--http01-admin-bind` uses a wildcard address (`0.0.0.0`
    /// or `[::]`), because clients cannot connect to a wildcard.
    /// Must be a specific reachable IP:port (not wildcard or loopback).
    #[arg(long)]
    pub(crate) http01_admin_advertise_addr: Option<String>,

    /// Bind step-ca's ACME directory to a non-loopback address.
    /// Format: `<IP>:<port>`, e.g. `192.168.1.10:9000`. step-ca already
    /// terminates TLS with its own certificate, so no TLS acknowledgement
    /// flag is required
    #[arg(long)]
    pub(crate) stepca_bind: Option<String>,

    /// Confirm intent to bind step-ca's ACME directory to `0.0.0.0`
    /// (wildcard). Required when `--stepca-bind` uses `0.0.0.0`
    #[arg(long)]
    pub(crate) stepca_bind_wildcard: bool,

    /// Advertised step-ca ACME directory address for remote nodes.
    /// Required when `--stepca-bind` uses a wildcard address (`0.0.0.0`
    /// or `[::]`), because remote nodes cannot connect to a wildcard.
    /// Must be a specific reachable IP:port (not wildcard or loopback).
    #[arg(long)]
    pub(crate) stepca_advertise_addr: Option<String>,

    /// Host-side `PostgreSQL` published port. Overrides
    /// `POSTGRES_HOST_PORT` from `.env` and the process environment.
    /// When unset, the value already in `.env` (or the compose default)
    /// applies.
    #[arg(long = "postgres-host-port")]
    pub(crate) postgres_host_port: Option<u16>,

    /// Host-side `OpenBao` published port. Overrides `OPENBAO_HOST_PORT`
    /// from `.env` and the process environment. The publication stays
    /// loopback-only; only the host-side port number changes.
    /// When unset, the published default is 8200.
    #[arg(long = "openbao-host-port")]
    pub(crate) openbao_host_port: Option<u16>,

    /// Host-side step-ca published port. Overrides `STEPCA_HOST_PORT`
    /// from `.env` and the process environment. The publication stays
    /// loopback-only; only the host-side port number changes.
    /// When unset, the published default is 9000.
    #[arg(long = "stepca-host-port")]
    pub(crate) stepca_host_port: Option<u16>,

    /// Host-side HTTP-01 responder admin API published port. Overrides
    /// `HTTP01_ADMIN_HOST_PORT` from `.env` and the process environment.
    /// The publication stays loopback-only; only the host-side port
    /// number changes. When unset, the published default is 8080.
    #[arg(long = "http01-admin-host-port")]
    pub(crate) http01_admin_host_port: Option<u16>,

    /// The host `<uid>:<gid>` the `OpenBao` server runs as instead of the
    /// image's `openbao` user: two decimal numbers from 1 to 4294967294,
    /// never resolved against a user database. Its raft volume and audit
    /// directory are re-owned to it at every start, and its TLS key is
    /// handed to `<uid>:0` at mode `0600`. Recorded as
    /// `BOOTROOT_OPENBAO_USER` in the compose directory's `.env`; a later
    /// install without the option keeps the recorded value.
    // `allow_hyphen_values` so a leading `-` reaches the validator and is
    // refused with the option's own rule.
    #[arg(long = "openbao-user", allow_hyphen_values = true)]
    pub(crate) openbao_user: Option<String>,

    /// The host `<uid>:<gid>` the step-ca `PostgreSQL` container runs as
    /// instead of the image's `postgres` user (uid 999): two decimal
    /// numbers from 1 to 4294967294, never resolved against a user
    /// database. This is the container's host identity, not the database
    /// role step-ca connects as (`POSTGRES_USER`, `init --db-user`). Its
    /// data volume is re-owned to it where needed at every start, and its
    /// TLS key is handed to `<uid>:0` at mode `0600`. Recorded as
    /// `BOOTROOT_POSTGRES_USER` in the compose directory's `.env`; a later
    /// install without the option keeps the recorded value.
    // `allow_hyphen_values` so a leading `-` reaches the validator and is
    // refused with the option's own rule.
    #[arg(long = "postgres-user", allow_hyphen_values = true)]
    pub(crate) postgres_user: Option<String>,

    /// Enable the registrar endpoint on this host: records
    /// `registrar_endpoint = { enabled = true, host, domain }` in
    /// `state.json` for `bootroot init` to act on. The bootroot host's
    /// single DNS label, never an FQDN. Requires
    /// `--registrar-endpoint-domain`. When both are absent, the recorded
    /// predicate is left exactly as it is
    #[arg(
        long = "registrar-endpoint-host",
        requires = "registrar_endpoint_domain"
    )]
    pub(crate) registrar_endpoint_host: Option<String>,

    /// The deployment domain the bootroot-internal SAN is composed
    /// under. Requires `--registrar-endpoint-host`
    #[arg(
        long = "registrar-endpoint-domain",
        requires = "registrar_endpoint_host"
    )]
    pub(crate) registrar_endpoint_domain: Option<String>,

    /// Skip building images: run `docker compose up --no-build` so the
    /// already-loaded image is used as-is and the command fails loudly
    /// when a tagged image is absent. The default builds the local
    /// images that define a build context (`docker compose up --build`);
    /// prebuilt images such as step-ca are pulled, not built. This
    /// preserves the fresh-clone developer experience. Pair with
    /// `--image-archive-dir` to bring an air-gapped stack up without a
    /// source tree or network.
    #[arg(long = "no-build")]
    pub(crate) no_build: bool,
}

#[derive(Args, Debug)]
pub(crate) struct CleanArgs {
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,

    /// Skip confirmation prompts
    #[arg(long, short)]
    pub(crate) yes: bool,

    /// Removes only the `bootroot-openbao` container and its volume,
    /// leaving `bootroot-postgres`, `bootroot-http01`, `bootroot-ca`,
    /// `secrets/`, `postgres/`, `state.json`, and `.env` intact. Useful when
    /// only the `OpenBao` state is fouled (e.g. after a partial-init
    /// failure — see issue #588 §5).
    #[arg(long = "openbao-only")]
    pub(crate) openbao_only: bool,
}

#[derive(Args, Debug)]
pub(crate) struct OpenbaoSaveUnsealKeysArgs {
    /// Secrets directory
    #[arg(long, default_value = DEFAULT_SECRETS_DIR)]
    pub(crate) secrets_dir: PathBuf,
}

#[derive(Args, Debug)]
pub(crate) struct OpenbaoDeleteUnsealKeysArgs {
    /// Secrets directory
    #[arg(long, default_value = DEFAULT_SECRETS_DIR)]
    pub(crate) secrets_dir: PathBuf,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MonitoringProfile {
    Lan,
    Public,
}

impl std::fmt::Display for MonitoringProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MonitoringProfile::Lan => write!(f, "lan"),
            MonitoringProfile::Public => write!(f, "public"),
        }
    }
}

#[derive(Args, Debug)]
pub(crate) struct MonitoringUpArgs {
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,

    /// Monitoring profile to start (lan or public)
    #[arg(long, value_enum, default_value_t = MonitoringProfile::Lan)]
    pub(crate) profile: MonitoringProfile,

    /// Grafana admin password override (default: admin)
    #[arg(long, env = "GRAFANA_ADMIN_PASSWORD")]
    pub(crate) grafana_admin_password: Option<String>,
}

#[derive(Args, Debug)]
pub(crate) struct MonitoringStatusArgs {
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,
}

#[derive(Args, Debug)]
pub(crate) struct MonitoringDownArgs {
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,

    /// Reset Grafana admin password on next up
    #[arg(long)]
    pub(crate) reset_grafana_admin_password: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitFeature {
    /// Auto-generate secrets where possible
    AutoGenerate,
    /// Show secrets in output summaries
    ShowSecrets,
    /// Provision `PostgreSQL` role/database for step-ca
    DbProvision,
    /// Validate DB DSN connectivity and auth
    DbCheck,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitSkipPhase {
    /// Skip HTTP-01 responder check during init
    ResponderCheck,
}

// Each boolean flag corresponds to an explicit, per-prompt
// non-interactive opt-out on the `init` surface (`--no-eab`,
// `--save-unseal-keys`, `--no-save-unseal-keys`,
// `--overwrite-password`, `--overwrite-ca-json`, `--overwrite-state`,
// `--confirm-db-provision`, plus the internal `reinit_mode`).  Per the
// project pattern (#588 §3b), `init` uses
// per-prompt explicit flags rather than a global `--yes`, so refactoring
// them into a single state enum would obscure the clap-level mutual
// exclusivity (`conflicts_with`) and `requires = "summary_json"`
// constraints that this surface relies on.
#[allow(clippy::struct_excessive_bools)]
#[derive(Args, Debug, Clone)]
pub(crate) struct InitArgs {
    #[command(flatten)]
    pub(crate) openbao: OpenBaoArgs,

    #[command(flatten)]
    pub(crate) secrets_dir: SecretsDirArgs,

    #[command(flatten)]
    pub(crate) compose: ComposeFileArgs,

    /// Enable optional features
    #[arg(long, value_enum, value_delimiter = ',')]
    pub(crate) enable: Vec<InitFeature>,

    /// Skip optional checks
    #[arg(long, value_enum, value_delimiter = ',')]
    pub(crate) skip: Vec<InitSkipPhase>,

    /// Path to init summary JSON file
    #[arg(long = "summary-json")]
    pub(crate) summary_json: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) root_token: RootTokenArgs,

    /// `OpenBao` unseal key (repeatable)
    #[arg(long, env = "OPENBAO_UNSEAL_KEYS", value_delimiter = ',')]
    pub(crate) unseal_key: Vec<String>,

    /// Auto-unseal `OpenBao` from file (dev/test only)
    #[arg(long, env = "OPENBAO_UNSEAL_FILE")]
    pub(crate) openbao_unseal_from_file: Option<PathBuf>,

    /// Role-level `secret_id` TTL for `AppRole` roles created during init.
    /// Set this to at least 2× your planned rotation interval so that a
    /// missed or delayed run does not expire credentials
    #[arg(long, default_value = SECRET_ID_TTL)]
    pub(crate) secret_id_ttl: String,

    /// CIDR ranges to bind the rotate `AppRole` credentials
    /// (`bootroot-runtime-rotate-role`, `bootroot-infra-rotate-role`) to
    /// (repeatable, e.g. `--rotate-bound-cidrs 10.0.0.5/32`).
    ///
    /// Restricts where the scheduled rotation job's credentials can log
    /// in from. Supply the source IP `OpenBao` sees for the control-plane
    /// host — it varies by deployment mode (loopback vs. container
    /// bridge), so bootroot never auto-derives it. Omitted = no binding
    /// (opt-in). This is a host-boundary control, not process isolation:
    /// co-located processes share the same source IP.
    #[arg(long = "rotate-bound-cidrs")]
    pub(crate) rotate_bound_cidrs: Vec<String>,

    /// step-ca password (password.txt)
    #[arg(long, env = "STEPCA_PASSWORD")]
    pub(crate) stepca_password: Option<String>,

    /// `PostgreSQL` DSN for step-ca
    #[arg(long)]
    pub(crate) db_dsn: Option<String>,

    #[command(flatten)]
    pub(crate) db_admin: DbAdminDsnArgs,

    /// `PostgreSQL` user for step-ca
    #[arg(long, env = "BOOTROOT_DB_USER")]
    pub(crate) db_user: Option<String>,

    /// `PostgreSQL` password for step-ca
    #[arg(long, env = "BOOTROOT_DB_PASSWORD")]
    pub(crate) db_password: Option<String>,

    /// `PostgreSQL` database name for step-ca
    #[arg(long, env = "BOOTROOT_DB_NAME")]
    pub(crate) db_name: Option<String>,

    #[command(flatten)]
    pub(crate) db_timeout: DbTimeoutArgs,

    /// HTTP-01 responder HMAC secret
    #[arg(long, env = "HTTP01_HMAC")]
    pub(crate) http_hmac: Option<String>,

    /// HTTP-01 responder admin URL (optional)
    #[arg(long, env = "HTTP01_RESPONDER_URL")]
    pub(crate) responder_url: Option<String>,

    /// HTTP-01 responder request timeout (seconds)
    #[arg(long, default_value_t = 5)]
    pub(crate) responder_timeout_secs: u64,

    /// How long to wait for the HTTP-01 responder to start serving (seconds)
    #[arg(long, default_value_t = 60)]
    pub(crate) responder_ready_timeout_secs: u64,

    /// step-ca ACME provisioner name
    #[arg(long, default_value = DEFAULT_STEPCA_PROVISIONER)]
    pub(crate) stepca_provisioner: String,

    /// `defaultTLSCertDuration` embedded in the ACME provisioner of
    /// `ca.json` / `ca.json.ctmpl` (e.g. `24h`, `48h`).
    ///
    /// Must be greater than the daemon's `renew_before` value — otherwise
    /// every newly issued certificate is flagged for immediate renewal
    #[arg(long, default_value = DEFAULT_CERT_DURATION)]
    pub(crate) cert_duration: String,

    /// ACME EAB key ID (optional)
    #[arg(long, env = "EAB_KID")]
    pub(crate) eab_kid: Option<String>,

    /// ACME EAB HMAC (optional)
    #[arg(long, env = "EAB_HMAC")]
    pub(crate) eab_hmac: Option<String>,

    /// Skip the ACME EAB prompt and persist no EAB credentials.
    /// Recommended for OSS step-ca (which does not implement EAB)
    /// and for CI flows that never use EAB.
    #[arg(long = "no-eab", conflicts_with_all = ["eab_kid", "eab_hmac"])]
    pub(crate) no_eab: bool,

    /// Skip the save-unseal-keys prompt and persist the freshly
    /// generated unseal keys to `<secrets_dir>/openbao/unseal-keys.txt`
    /// (mode `0600`).  Equivalent to answering `y` at the prompt.
    #[arg(long = "save-unseal-keys", conflicts_with = "no_save_unseal_keys")]
    pub(crate) save_unseal_keys: bool,

    /// Skip the save-unseal-keys prompt and do NOT persist the keys to
    /// the on-disk path.  Requires `--summary-json <path>` so the freshly
    /// generated keys are captured in the 0600 summary file; without it
    /// the keys would be lost and would brick the next `OpenBao` restart.
    #[arg(
        long = "no-save-unseal-keys",
        requires = "summary_json",
        conflicts_with = "save_unseal_keys"
    )]
    pub(crate) no_save_unseal_keys: bool,

    /// Skip the "Overwrite password.txt?" prompt and overwrite the file.
    /// Equivalent to answering `y` at that prompt.  No-op when
    /// `<secrets_dir>/password.txt` does not exist.
    #[arg(long = "overwrite-password")]
    pub(crate) overwrite_password: bool,

    /// Skip the "Overwrite ca.json?" prompt and overwrite the file.
    /// Equivalent to answering `y` at that prompt.  No-op when
    /// `<secrets_dir>/config/ca.json` does not exist.
    #[arg(long = "overwrite-ca-json")]
    pub(crate) overwrite_ca_json: bool,

    /// Skip the "Overwrite state.json?" prompt and overwrite the file.
    /// Equivalent to answering `y` at that prompt.  No-op when
    /// `state.json` does not exist.  Needed by automated installs, where
    /// the `state.json` in place is the bind intent that `infra install
    /// --stepca-bind` / `--openbao-bind` recorded moments earlier.
    #[arg(long = "overwrite-state")]
    pub(crate) overwrite_state: bool,

    /// Skip the "Provision `PostgreSQL` role/database?" prompt and
    /// provision.  Equivalent to answering `y` at that prompt.  Does not
    /// enable the feature: no-op unless `--enable db-provision` is also
    /// passed.
    #[arg(long = "confirm-db-provision")]
    pub(crate) confirm_db_provision: bool,

    /// bootroot-agent config path, read for `[registrar]
    /// audit_store_dir` and `[registrar_endpoint] enabled`.
    ///
    /// The operator's own configuration file — not the
    /// bootroot-internal `agent.toml` `init` generates under the
    /// internal credential directory. `[registrar] audit_store_dir` is
    /// the only definition of where the shared audit store lives, so
    /// this is required on a run whose `state.json` records an enabled
    /// registrar endpoint, and on one that finds a rendered `OpenBao`
    /// audit compose override on disk. The daemon's configuration file
    /// must therefore exist before such a run.
    #[arg(long)]
    pub(crate) agent_config: Option<PathBuf>,

    /// Internal: invoked from `bootroot reinit`.  Suppresses overwrite
    /// prompts for files that the reinit caller has already decided to
    /// preserve (`ca.json`, `password.txt`, `state.json`) so a
    /// non-interactive `reinit --yes` does not stall on prompts and
    /// preserved files are not regenerated.
    #[arg(long, hide = true, default_value_t = false)]
    pub(crate) reinit_mode: bool,

    /// Internal: invoked from `bootroot reinit --root-token-output`.
    /// When set, the freshly issued `OpenBao` root token is written to
    /// this path with mode `0600` after init succeeds.  Hidden from
    /// `init`'s own surface; only the `reinit` wrapper sets it.
    #[arg(long, hide = true)]
    pub(crate) root_token_output: Option<PathBuf>,
}

impl InitArgs {
    pub(crate) fn has_feature(&self, feature: InitFeature) -> bool {
        self.enable.contains(&feature)
    }

    pub(crate) fn has_skip(&self, phase: InitSkipPhase) -> bool {
        self.skip.contains(&phase)
    }
}

/// Arguments accepted by `bootroot reinit`.
///
/// Most fields mirror `InitArgs` because reinit re-runs init under
/// reinit-mode semantics after wiping `OpenBao`-owned state.  Operator
/// secrets (step-ca password, DB DSN, EAB, HMAC) are NOT re-prompted —
/// reinit preserves the existing step-ca password and re-uses the
/// existing DSN/HMAC when present.
#[derive(Args, Debug)]
pub(crate) struct ReinitArgs {
    #[command(flatten)]
    pub(crate) openbao: OpenBaoArgs,

    #[command(flatten)]
    pub(crate) secrets_dir: SecretsDirArgs,

    #[command(flatten)]
    pub(crate) compose: ComposeFileArgs,

    /// Skip confirmation prompts.  With `--yes` the entire flow is
    /// non-interactive: destructive actions proceed without prompting
    /// and newly-generated `OpenBao` unseal keys are written
    /// automatically to `secrets/openbao/unseal-keys.txt` (mode `0600`).
    #[arg(long, short = 'y')]
    pub(crate) yes: bool,

    /// Optional path to persist the freshly generated `OpenBao` root
    /// token.  Off by default because persistent root token files are
    /// not recommended for production.  When set, the file is written
    /// with restricted permissions (`0600`) and an existing file with
    /// other-readable permissions is rejected.  Intended for dev/test
    /// or ephemeral automation only.
    #[arg(long)]
    pub(crate) root_token_output: Option<PathBuf>,

    /// bootroot-agent config path, passed through to the underlying
    /// init flow.
    ///
    /// Reinit re-runs `init`, which reads `[registrar]
    /// audit_store_dir` and `[registrar_endpoint] enabled` from this
    /// file and requires it on a host whose `state.json` records an
    /// enabled registrar endpoint, or which carries a rendered `OpenBao`
    /// audit compose override.
    #[arg(long)]
    pub(crate) agent_config: Option<PathBuf>,

    /// Enable optional features passed through to the underlying init
    /// flow (e.g. `show-secrets`).
    ///
    /// `db-provision` is accepted but becomes a no-op when reinit finds
    /// a preserved `secrets/config/ca.json` runtime DSN: that DSN is
    /// authoritative (the `PostgreSQL` role's password was rotated to it
    /// on the previous init), so re-running provisioning would rotate
    /// the already-good credential and break the next rotate cycle.
    /// The preserved DSN is threaded into the second init pass and
    /// flows back into the freshly reinitialised `OpenBao` KV verbatim.
    /// When `ca.json` is absent (rsync-clone path), `db-provision`
    /// behaves as in `init`.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub(crate) enable: Vec<InitFeature>,

    /// Skip optional checks (e.g. `responder-check`).
    #[arg(long, value_enum, value_delimiter = ',')]
    pub(crate) skip: Vec<InitSkipPhase>,

    /// Path to init summary JSON file
    #[arg(long = "summary-json")]
    pub(crate) summary_json: Option<PathBuf>,

    /// Skip the ACME EAB prompt and persist no EAB credentials.
    #[arg(long = "no-eab")]
    pub(crate) no_eab: bool,
}

#[derive(Args, Debug)]
pub(crate) struct StatusArgs {
    /// Optional bootroot-agent configuration used to locate the registrar audit store.
    #[arg(long)]
    pub(crate) agent_config: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) compose: ComposeFileArgs,

    #[command(flatten)]
    pub(crate) openbao: OpenBaoArgs,

    #[command(flatten)]
    pub(crate) root_token: RootTokenArgs,
}

#[derive(Args, Debug)]
pub(crate) struct ServiceAddArgs {
    /// Deployment-wide unique registration key.
    ///
    /// Names every namespace this registration owns: the `state.json`
    /// entry, the `AppRole` and policy, the `bootroot/services/<key>`
    /// KV subtree, the managed `agent.toml` block, the fast-poll state
    /// file. Lowercase alphanumeric and hyphens, starting and ending
    /// alphanumeric, at most 131 octets. Prompted for when omitted.
    ///
    /// Not derived from the SAN inputs: several registrations of one
    /// component may share a `--service-name` on one host.
    #[arg(long)]
    pub(crate) registration_id: Option<String>,

    /// Service name identifier used as the SAN's second label
    #[arg(long)]
    pub(crate) service_name: Option<String>,

    /// Secret delivery mode (local-file or remote-bootstrap)
    #[arg(long, value_enum)]
    pub(crate) delivery_mode: Option<DeliveryMode>,

    /// Preview changes without writing files or state
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Print manual snippets only without writing files or state
    #[arg(long)]
    pub(crate) print_only: bool,

    /// Hostname used for DNS SAN
    #[arg(long)]
    pub(crate) hostname: Option<String>,

    /// DNS domain for SAN construction
    #[arg(long)]
    pub(crate) domain: Option<String>,

    /// bootroot-agent config path
    #[arg(long)]
    pub(crate) agent_config: Option<PathBuf>,

    /// Certificate output path
    #[arg(long)]
    pub(crate) cert_path: Option<PathBuf>,

    /// Private key output path
    #[arg(long)]
    pub(crate) key_path: Option<PathBuf>,

    /// Absolute path of the service `secret_id`, with `role_id` and
    /// `eab.json` beside it. With local-file delivery it relocates the
    /// three files outside the root-owned secrets tree, owned by the
    /// agent account, so a co-located non-root `bootroot-agent` can read
    /// `role_id`/`eab.json` and rewrite `secret_id`; the parent directory
    /// must already exist, be agent-owned, and resolve outside the
    /// secrets tree. With remote-bootstrap delivery it names the path on
    /// the target host, written into the bootstrap artifact; the control
    /// node keeps its own copies under
    /// `<secrets_dir>/services/<registration_id>/`. The final component
    /// must be neither `role_id` nor `eab.json`. Omit to keep the default
    /// under `<secrets_dir>/services/<registration_id>/`.
    #[arg(long)]
    pub(crate) secret_id_path: Option<PathBuf>,

    /// Instance ID (required)
    #[arg(long)]
    pub(crate) instance_id: Option<String>,

    /// ACME account email persisted into the rendered `agent.toml`
    /// baseline.  Defaults to the compose-topology placeholder when
    /// omitted; override on non-default deployments so KV-driven
    /// re-renders do not revert operator edits.
    #[arg(long)]
    pub(crate) agent_email: Option<String>,

    /// ACME directory URL persisted into the rendered `agent.toml`
    /// baseline (`server` field).  Defaults to the compose-topology
    /// step-ca URL when omitted; override on non-default deployments
    /// so KV-driven re-renders do not revert operator edits.
    #[arg(long)]
    pub(crate) agent_server: Option<String>,

    /// HTTP-01 responder admin URL persisted into the rendered
    /// `agent.toml` baseline (`[acme].http_responder_url`).  Defaults
    /// to the compose-topology loopback URL when omitted; override on
    /// non-default deployments so KV-driven re-renders do not revert
    /// operator edits.
    #[arg(long)]
    pub(crate) agent_responder_url: Option<String>,

    #[command(flatten)]
    pub(crate) runtime_auth: RuntimeAuthArgs,

    /// Freeform notes (optional)
    #[arg(long)]
    pub(crate) notes: Option<String>,

    /// Reload style preset for post-renew hook
    #[arg(long, value_enum)]
    pub(crate) reload_style: Option<ReloadStyle>,

    /// Target for reload-style preset (unit name, process name, or container)
    #[arg(long)]
    pub(crate) reload_target: Option<String>,

    /// Post-renew success hook command (low-level)
    #[arg(long)]
    pub(crate) post_renew_command: Option<String>,

    /// Post-renew success hook argument (repeatable, low-level).
    ///
    /// Accepts hyphen-prefixed values like `-HUP` or `-f` directly so
    /// operators can spell `--post-renew-arg -HUP` without the `=` form.
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) post_renew_arg: Vec<String>,

    /// Post-renew success hook timeout in seconds (low-level)
    #[arg(long)]
    pub(crate) post_renew_timeout_secs: Option<u64>,

    /// Post-renew success hook failure policy (low-level)
    #[arg(long, value_enum)]
    pub(crate) post_renew_on_failure: Option<HookFailurePolicyArg>,

    /// TTL for the generated `secret_id` (inherits role default when omitted).
    /// Should be at least 2× the rotation interval
    #[arg(long)]
    pub(crate) secret_id_ttl: Option<String>,

    /// Response-wrapping TTL for the `secret_id` [default: 30m]
    #[arg(long)]
    pub(crate) secret_id_wrap_ttl: Option<String>,

    /// Disable response wrapping for the `secret_id`
    #[arg(long, conflicts_with = "secret_id_wrap_ttl")]
    pub(crate) no_wrap: bool,

    /// CIDR ranges to bind the `secret_id` token to (repeatable, e.g. `--rn-cidrs 10.0.0.0/24`)
    #[arg(long)]
    pub(crate) rn_cidrs: Vec<String>,

    /// Numeric gid or group name that should own the issued cert/key
    /// files and their parent directories.
    ///
    /// When set, the agent applies a group-readable policy
    /// (`0750`/`0640`/`0644` with group ownership) on every issuance
    /// and rotation, so non-root containerized clients can read the
    /// bind-mounted cert and key. When unset, the historical
    /// operator-only default (`0700`/`0600`/`0644`) is preserved.
    ///
    /// `local-file` deployments accept a name or numeric gid;
    /// `remote-bootstrap` deployments accept numeric form only — see
    /// issue #593 for the cross-host NSS rationale.
    #[arg(long, value_name = "GID-OR-NAME", conflicts_with = "cert_owner")]
    pub(crate) cert_group: Option<String>,

    /// Numeric uid that should own the issued private key.
    ///
    /// When set, the agent writes the key owned by this uid with group
    /// 0 and mode `0600` on every issuance and rotation, and makes the
    /// key and cert directories `0755` so that uid can reach it; the
    /// certificate and the CA bundle stay `0644`. Meant for a server in
    /// a container that runs as a fixed uid. The uid is never resolved
    /// against a user database and need not exist on the host; `0` and
    /// user names are refused. `bootroot-agent` must run as root to
    /// apply it. Exclusive with `--cert-group`.
    #[arg(long, value_name = "UID")]
    pub(crate) cert_owner: Option<String>,
}

#[derive(Args, Debug)]
pub(crate) struct ServiceInfoArgs {
    /// Registration key of the registered service
    #[arg(long, required = true)]
    pub(crate) registration_id: String,
}

#[derive(Args, Debug)]
pub(crate) struct ServiceUpdateArgs {
    /// Registration key of the registered service
    #[arg(long, required = true)]
    pub(crate) registration_id: String,

    /// TTL for the generated `secret_id` (use "inherit" to clear override).
    /// Should be at least 2× the rotation interval
    #[arg(long)]
    pub(crate) secret_id_ttl: Option<String>,

    /// Response-wrapping TTL for the `secret_id` (use "inherit" to restore
    /// the default wrapping behavior)
    #[arg(long, conflicts_with = "no_wrap")]
    pub(crate) secret_id_wrap_ttl: Option<String>,

    /// Disable response wrapping for the `secret_id`
    #[arg(long, conflicts_with = "secret_id_wrap_ttl")]
    pub(crate) no_wrap: bool,

    /// CIDR ranges to bind the `secret_id` token to (repeatable, e.g. `--rn-cidrs 10.0.0.0/24`).
    /// Use "clear" to remove an existing binding
    #[arg(long)]
    pub(crate) rn_cidrs: Vec<String>,

    /// Numeric gid or group name that owns the issued cert/key files
    /// and their parent directories.
    ///
    /// Use a numeric gid or group name to enable the group-readable
    /// policy (`0750`/`0640` with group ownership) on the next
    /// issuance and rotation. Use the literal string `clear` to
    /// remove an existing policy and revert to the operator-only
    /// default (`0700`/`0600`).
    ///
    /// `local-file` deployments accept names; `remote-bootstrap`
    /// deployments accept numeric form only — see issue #593.
    #[arg(long, value_name = "GID-OR-NAME-OR-CLEAR")]
    pub(crate) cert_group: Option<String>,

    /// Numeric uid that owns the issued private key.
    ///
    /// Use a numeric uid to have the agent write the key owned by it,
    /// group 0, mode `0600`, with `0755` key and cert directories, from
    /// its next issuance or rotation. Use the literal string `clear` to
    /// remove an existing owner and revert to the default. The service
    /// may not end up with both a group and an owner: switch from one to
    /// the other in one call with `--cert-group clear --cert-owner <uid>`.
    #[arg(long, value_name = "UID-OR-CLEAR")]
    pub(crate) cert_owner: Option<String>,

    /// Reload style preset for post-renew hook.
    ///
    /// Use `none` to clear any previously configured hook. Use
    /// `systemd`/`sighup`/`docker-restart` together with
    /// `--reload-target` to install a hook on an already-registered
    /// service without having to remove and re-add it. See issue
    /// #614 for the in-FD pitfall this guards against.
    #[arg(long, value_enum)]
    pub(crate) reload_style: Option<ReloadStyle>,

    /// Target for reload-style preset (unit name, process name, or container)
    #[arg(long)]
    pub(crate) reload_target: Option<String>,

    /// Post-renew success hook command (low-level)
    #[arg(long)]
    pub(crate) post_renew_command: Option<String>,

    /// Post-renew success hook argument (repeatable, low-level).
    ///
    /// Accepts hyphen-prefixed values like `-HUP` or `-f` directly so
    /// operators can spell `--post-renew-arg -HUP` without the `=` form.
    #[arg(long, allow_hyphen_values = true)]
    pub(crate) post_renew_arg: Vec<String>,

    /// Post-renew success hook timeout in seconds (low-level)
    #[arg(long)]
    pub(crate) post_renew_timeout_secs: Option<u64>,

    /// Post-renew success hook failure policy (low-level)
    #[arg(long, value_enum)]
    pub(crate) post_renew_on_failure: Option<HookFailurePolicyArg>,
}

// Each boolean flag is a deliberate, independent CLI opt-in (skip
// confirmation, preview, delete artifacts, strip only the config block);
// they are not mutually exclusive state and do not model a state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Args, Debug)]
pub(crate) struct ServiceRemoveArgs {
    /// Registration key of the registered service
    #[arg(long, required = true)]
    pub(crate) registration_id: String,

    /// Skips the interactive confirmation prompt.
    ///
    /// Required for non-interactive use (CI / scripts): without it, and
    /// when stdin is not a terminal, `service remove` refuses to proceed
    /// rather than tearing down a live registration unattended.
    #[arg(long, visible_alias = "force")]
    pub(crate) yes: bool,

    /// Previews the teardown plan without mutating `state.json` or
    /// `OpenBao`.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Also deletes bootroot-owned on-disk artifacts (cert/key files,
    /// the per-service secret directory, and the remote-bootstrap
    /// artifact directory) and strips the managed profile block
    /// from `agent.toml`.
    ///
    /// Off by default: `service add` only records cert/key paths (the
    /// files are produced later by rotation / the agent), so on-disk
    /// material is preserved unless this flag is given. Even with the
    /// flag, `agent.toml` is edited in place — only bootroot's managed
    /// block is removed — so an operator-owned config file is never
    /// deleted.
    #[arg(long)]
    pub(crate) delete_artifacts: bool,

    /// Strips the managed profile block from `agent.toml` without deleting
    /// the cert/key files or the per-service secret directory.
    ///
    /// Intended for live delivery-mode transitions: when moving a service
    /// between `local-file` and `remote-bootstrap` the operator must keep
    /// the cert/key (the service is still serving) yet wants the stale
    /// managed block gone so the subsequent bootstrap does not leave a
    /// duplicate `[[profiles]]`. `--delete-artifacts` already strips the
    /// block but also deletes the cert/key, so it cannot be used here.
    /// Implied by `--delete-artifacts`; combining the two is redundant but
    /// harmless.
    #[arg(long)]
    pub(crate) strip_config: bool,

    #[command(flatten)]
    pub(crate) runtime_auth: RuntimeAuthArgs,
}

#[derive(Args, Debug)]
pub(crate) struct VerifyArgs {
    /// Registration key of the registered service
    #[arg(long)]
    pub(crate) registration_id: Option<String>,

    /// bootroot-agent config path override
    #[arg(long)]
    pub(crate) agent_config: Option<PathBuf>,

    /// Path to the bootroot-agent binary (overrides auto-discovery)
    #[arg(long)]
    pub(crate) agent_binary: Option<PathBuf>,

    /// Verify DB connectivity and auth using ca.json DSN
    #[arg(long)]
    pub(crate) db_check: bool,

    #[command(flatten)]
    pub(crate) db_timeout: DbTimeoutArgs,

    /// Compose file whose sibling `.env` provides `POSTGRES_HOST_PORT` for
    /// host-side DSN translation when `--db-check` is set.
    #[command(flatten)]
    pub(crate) compose_file: ComposeFileArgs,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parses_services_list() {
        let cli = Cli::parse_from(["bootroot", "infra", "up", "--services", "openbao,postgres"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Up(args)) => {
                assert_eq!(args.services, vec!["openbao", "postgres"]);
            }
            _ => panic!("expected infra up"),
        }
    }

    /// A leading `-` is one of the values the identity rules reject, so
    /// the parser has to hand it to the validator rather than reading it
    /// as a flag: clap's "unexpected argument" names neither the allowed
    /// character set nor the length limit, and the operator would be left
    /// guessing which rule they broke.
    #[test]
    fn instance_name_accepts_a_leading_hyphen_for_the_validator_to_reject() {
        for argv in [
            vec![
                "bootroot",
                "infra",
                "install",
                "--instance-name",
                "-insight",
            ],
            vec!["bootroot", "infra", "install", "--instance-name=-insight"],
        ] {
            let cli = Cli::try_parse_from(&argv).unwrap_or_else(|err| {
                panic!("{argv:?} must reach the validator, not clap's parse error: {err}")
            });
            match cli.command {
                CliCommand::Infra(InfraCommand::Install(args)) => {
                    assert_eq!(args.instance_name.as_deref(), Some("-insight"));
                }
                _ => panic!("expected infra install"),
            }
        }
    }

    #[test]
    fn test_cli_parses_rotate_stepca() {
        let cli = Cli::parse_from(["bootroot", "rotate", "stepca-password"]);
        assert!(matches!(cli.command, CliCommand::Rotate(_)));
    }

    #[test]
    fn test_cli_parses_rotate_ca_key_flags() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "ca-key",
            "--skip",
            "reissue",
            "--force",
            "--cleanup",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::CaKey(ca) => {
                    assert!(!ca.full);
                    assert!(ca.skip.contains(&RotateSkipPhase::Reissue));
                    assert!(!ca.skip.contains(&RotateSkipPhase::Finalize));
                    assert!(ca.force);
                    assert!(ca.cleanup);
                }
                _ => panic!("expected CaKey subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_parses_rotate_ca_key_pause_before_step_ca_with_full() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "ca-key",
            "--full",
            "--pause-before-step-ca",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::CaKey(ca) => {
                    assert!(ca.full);
                    assert!(ca.pause_before_step_ca);
                }
                _ => panic!("expected CaKey subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rotate_ca_key_defaults_to_no_pause() {
        let cli = Cli::parse_from(["bootroot", "rotate", "ca-key", "--full"]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::CaKey(ca) => assert!(!ca.pause_before_step_ca),
                _ => panic!("expected CaKey subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rejects_pause_before_step_ca_without_full() {
        let err = Cli::try_parse_from(["bootroot", "rotate", "ca-key", "--pause-before-step-ca"])
            .expect_err("the pause flag requires --full");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::MissingRequiredArgument,
            "{err}"
        );
        assert!(err.to_string().contains("--full"), "{err}");
    }

    #[test]
    fn test_cli_rejects_pause_before_step_ca_with_conflicting_flags() {
        for (flag, extra) in [
            ("--skip", Some("reissue")),
            ("--force", None),
            ("--cleanup", None),
        ] {
            let mut argv = vec![
                "bootroot",
                "rotate",
                "ca-key",
                "--full",
                "--pause-before-step-ca",
                flag,
            ];
            argv.extend(extra);
            let err =
                Cli::try_parse_from(&argv).expect_err("the pause flag must refuse the combination");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{flag}: {err}"
            );
            let rendered = err.to_string();
            assert!(
                rendered.contains("--pause-before-step-ca") && rendered.contains(flag),
                "the error must name both flags: {rendered}"
            );
        }
    }

    #[test]
    fn test_cli_parses_rotate_approle_secret_id() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "approle-secret-id",
            "--registration-id",
            "api",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::AppRoleSecretId(approle) => {
                    assert_eq!(approle.registration_id.as_deref(), Some("api"));
                    assert!(approle.infra.is_none());
                }
                _ => panic!("expected AppRoleSecretId subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_parses_rotate_approle_secret_id_infra() {
        for (value, expected) in [
            ("stepca", InfraRoleTarget::Stepca),
            ("responder", InfraRoleTarget::Responder),
        ] {
            let cli =
                Cli::parse_from(["bootroot", "rotate", "approle-secret-id", "--infra", value]);
            match cli.command {
                CliCommand::Rotate(args) => match args.command {
                    RotateCommand::AppRoleSecretId(approle) => {
                        assert!(approle.registration_id.is_none());
                        assert_eq!(approle.infra, Some(expected));
                    }
                    _ => panic!("expected AppRoleSecretId subcommand"),
                },
                _ => panic!("expected Rotate command"),
            }
        }
    }

    #[test]
    fn test_cli_parses_rotate_approle_secret_id_all_services() {
        let cli = Cli::parse_from(["bootroot", "rotate", "approle-secret-id", "--all-services"]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::AppRoleSecretId(approle) => {
                    assert!(approle.all_services);
                    assert!(approle.registration_id.is_none());
                    assert!(approle.infra.is_none());
                }
                _ => panic!("expected AppRoleSecretId subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rotate_approle_secret_id_requires_exactly_one_target() {
        assert!(
            Cli::try_parse_from(["bootroot", "rotate", "approle-secret-id"]).is_err(),
            "a target selector must be required"
        );
        assert!(
            Cli::try_parse_from([
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--registration-id",
                "api",
                "--infra",
                "stepca",
            ])
            .is_err(),
            "--service-name and --infra must be mutually exclusive"
        );
        assert!(
            Cli::try_parse_from([
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--all-services",
                "--registration-id",
                "api",
            ])
            .is_err(),
            "--all-services and --service-name must be mutually exclusive"
        );
        assert!(
            Cli::try_parse_from([
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--all-services",
                "--infra",
                "stepca",
            ])
            .is_err(),
            "--all-services and --infra must be mutually exclusive"
        );
        assert!(
            Cli::try_parse_from([
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--infra",
                "not-a-role",
            ])
            .is_err(),
            "--infra must reject values outside the fixed enum"
        );
    }

    #[test]
    fn test_cli_parses_rotate_approle_secret_id_rotate_bound_cidrs() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "approle-secret-id",
            "--infra",
            "stepca",
            "--rotate-bound-cidrs",
            "10.0.0.5/32",
            "--rotate-bound-cidrs",
            "fd00::/64",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::AppRoleSecretId(approle) => {
                    assert_eq!(approle.rotate_bound_cidrs, vec!["10.0.0.5/32", "fd00::/64"]);
                }
                _ => panic!("expected AppRoleSecretId subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rotate_bound_cidrs_requires_infra_target() {
        // The binding is provisioned on the infra provisioning run; a
        // service-target invocation must reject the flag at parse time.
        assert!(
            Cli::try_parse_from([
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--all-services",
                "--rotate-bound-cidrs",
                "10.0.0.5/32",
            ])
            .is_err(),
            "--rotate-bound-cidrs must require --infra"
        );
    }

    #[test]
    fn test_cli_parses_clear_rotate_bound_cidrs() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "approle-secret-id",
            "--infra",
            "stepca",
            "--clear-rotate-bound-cidrs",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::AppRoleSecretId(approle) => {
                    assert!(approle.clear_rotate_bound_cidrs);
                    assert_eq!(approle.rotate_bound_cidrs, Vec::<String>::new());
                }
                _ => panic!("expected AppRoleSecretId subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_clear_rotate_bound_cidrs_conflicts_with_set() {
        // Setting and clearing the binding in one run is contradictory;
        // reject it at parse time.
        assert!(
            Cli::try_parse_from([
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--infra",
                "stepca",
                "--rotate-bound-cidrs",
                "10.0.0.5/32",
                "--clear-rotate-bound-cidrs",
            ])
            .is_err(),
            "--clear-rotate-bound-cidrs must conflict with --rotate-bound-cidrs"
        );
    }

    #[test]
    fn test_cli_clear_rotate_bound_cidrs_requires_infra_target() {
        assert!(
            Cli::try_parse_from([
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--all-services",
                "--clear-rotate-bound-cidrs",
            ])
            .is_err(),
            "--clear-rotate-bound-cidrs must require --infra"
        );
    }

    #[test]
    fn test_cli_parses_rotate_approle_secret_id_if_due() {
        for selector in [&["--all-services"][..], &["--infra", "responder"][..]] {
            let mut command_line = vec!["bootroot", "rotate", "approle-secret-id"];
            command_line.extend_from_slice(selector);
            command_line.extend_from_slice(&["--if-due", "11h30m"]);
            let cli = Cli::parse_from(command_line);
            match cli.command {
                CliCommand::Rotate(args) => match args.command {
                    RotateCommand::AppRoleSecretId(approle) => {
                        assert_eq!(approle.if_due.as_deref(), Some("11h30m"));
                    }
                    _ => panic!("expected AppRoleSecretId subcommand"),
                },
                _ => panic!("expected Rotate command"),
            }
        }
        let cli = Cli::parse_from(["bootroot", "rotate", "approle-secret-id", "--all-services"]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::AppRoleSecretId(approle) => assert!(approle.if_due.is_none()),
                _ => panic!("expected AppRoleSecretId subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_if_due_rejects_registration_id_and_provisioning_flags() {
        let rejected: [&[&str]; 3] = [
            &["--registration-id", "api"],
            &["--infra", "stepca", "--rotate-bound-cidrs", "10.0.0.5/32"],
            &["--infra", "stepca", "--clear-rotate-bound-cidrs"],
        ];
        for extra in rejected {
            let mut argv = vec!["bootroot", "rotate", "approle-secret-id"];
            argv.extend_from_slice(extra);
            argv.extend_from_slice(&["--if-due", "1h"]);
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "--if-due must be a usage error with {extra:?}"
            );
        }
    }

    #[test]
    fn test_cli_parses_init_rotate_bound_cidrs() {
        let cli = Cli::parse_from([
            "bootroot",
            "init",
            "--rotate-bound-cidrs",
            "10.0.0.5/32",
            "--rotate-bound-cidrs",
            "192.168.1.0/24",
        ]);
        match cli.command {
            CliCommand::Init(args) => {
                assert_eq!(
                    args.rotate_bound_cidrs,
                    vec!["10.0.0.5/32", "192.168.1.0/24"]
                );
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn test_cli_init_rotate_bound_cidrs_empty_by_default() {
        let cli = Cli::parse_from(["bootroot", "init"]);
        match cli.command {
            CliCommand::Init(args) => assert_eq!(args.rotate_bound_cidrs, Vec::<String>::new()),
            _ => panic!("expected Init command"),
        }
    }

    /// The two responder timeouts answer different questions — how long one
    /// request may take, versus how long the responder may take to exist at
    /// all — so their defaults are pinned together to keep a future edit
    /// from quietly collapsing them into one value.
    #[test]
    fn test_cli_init_responder_timeout_defaults() {
        let cli = Cli::parse_from(["bootroot", "init"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert_eq!(args.responder_timeout_secs, 5);
                assert_eq!(args.responder_ready_timeout_secs, 60);
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn test_cli_init_accepts_responder_ready_timeout_override() {
        let cli = Cli::parse_from(["bootroot", "init", "--responder-ready-timeout-secs", "180"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert_eq!(args.responder_ready_timeout_secs, 180);
                assert_eq!(args.responder_timeout_secs, 5);
            }
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn test_cli_parses_rotate_openbao_recovery() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "openbao-recovery",
            "--rotate-unseal-keys",
            "--rotate-root-token",
            "--unseal-key",
            "key-1",
            "--unseal-key",
            "key-2",
            "--output",
            "secrets/openbao-recovery.json",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::OpenBaoRecovery(openbao_recovery) => {
                    assert!(openbao_recovery.rotate_unseal_keys);
                    assert!(openbao_recovery.rotate_root_token);
                    assert_eq!(openbao_recovery.unseal_key, vec!["key-1", "key-2"]);
                    assert_eq!(
                        openbao_recovery.output,
                        Some(PathBuf::from("secrets/openbao-recovery.json"))
                    );
                }
                _ => panic!("expected OpenBaoRecovery subcommand"),
            },
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rejects_rotate_openbao_recovery_without_target() {
        let result = Cli::try_parse_from(["bootroot", "rotate", "openbao-recovery"]);
        assert!(result.is_err(), "expected clap validation error");
    }

    #[test]
    fn test_cli_parses_monitoring_profile() {
        let cli = Cli::parse_from(["bootroot", "monitoring", "up", "--profile", "public"]);
        match cli.command {
            CliCommand::Monitoring(MonitoringCommand::Up(args)) => {
                assert!(matches!(args.profile, MonitoringProfile::Public));
            }
            _ => panic!("expected monitoring up"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_delivery_mode() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--delivery-mode",
            "remote-bootstrap",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(matches!(
                    args.delivery_mode,
                    Some(DeliveryMode::RemoteBootstrap)
                ));
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_print_only_flags() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--print-only",
            "--dry-run",
            "--service-name",
            "edge-proxy",
            "--hostname",
            "edge-node-01",
            "--domain",
            "trusted.domain",
            "--agent-config",
            "agent.toml",
            "--cert-path",
            "certs/edge-proxy.crt",
            "--key-path",
            "certs/edge-proxy.key",
            "--instance-id",
            "001",
            "--root-token",
            "root-token",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(args.print_only);
                assert!(args.dry_run);
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_init_cert_duration_default() {
        let cli = Cli::parse_from(["bootroot", "init"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert_eq!(args.cert_duration, "24h");
            }
            _ => panic!("expected init"),
        }
    }

    #[test]
    fn test_cli_parses_init_cert_duration_override() {
        let cli = Cli::parse_from(["bootroot", "init", "--cert-duration", "48h"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert_eq!(args.cert_duration, "48h");
            }
            _ => panic!("expected init"),
        }
    }

    #[test]
    fn test_cli_parses_ca_update() {
        let cli = Cli::parse_from(["bootroot", "ca", "update", "--cert-duration", "48h"]);
        match cli.command {
            CliCommand::Ca(CaCommand::Update(args)) => {
                assert_eq!(args.cert_duration, "48h");
                assert_eq!(args.stepca_provisioner, "acme");
            }
            _ => panic!("expected ca update"),
        }
    }

    #[test]
    fn test_cli_parses_ca_restart() {
        let cli = Cli::parse_from(["bootroot", "ca", "restart"]);
        match cli.command {
            CliCommand::Ca(CaCommand::Restart(args)) => {
                assert_eq!(
                    args.compose_file.compose_file,
                    PathBuf::from("docker-compose.yml")
                );
            }
            _ => panic!("expected ca restart"),
        }
    }

    #[test]
    fn test_cli_ca_update_requires_cert_duration() {
        let result = Cli::try_parse_from(["bootroot", "ca", "update"]);
        assert!(result.is_err(), "cert-duration should be required");
    }

    #[test]
    fn test_cli_parses_init_summary_json() {
        let cli = Cli::parse_from(["bootroot", "init", "--summary-json", "init-summary.json"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert_eq!(args.summary_json, Some(PathBuf::from("init-summary.json")));
            }
            _ => panic!("expected init"),
        }
    }

    /// `--save-unseal-keys` parses to the matching flag and leaves
    /// `--no-save-unseal-keys` unset.
    #[test]
    fn test_cli_parses_init_save_unseal_keys() {
        let cli = Cli::parse_from(["bootroot", "init", "--save-unseal-keys"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert!(args.save_unseal_keys);
                assert!(!args.no_save_unseal_keys);
            }
            _ => panic!("expected init"),
        }
    }

    /// `--no-save-unseal-keys` requires `--summary-json`; with both set
    /// the parse succeeds.
    #[test]
    fn test_cli_parses_init_no_save_unseal_keys_with_summary_json() {
        let cli = Cli::parse_from([
            "bootroot",
            "init",
            "--no-save-unseal-keys",
            "--summary-json",
            "init-summary.json",
        ]);
        match cli.command {
            CliCommand::Init(args) => {
                assert!(args.no_save_unseal_keys);
                assert!(!args.save_unseal_keys);
                assert_eq!(args.summary_json, Some(PathBuf::from("init-summary.json")));
            }
            _ => panic!("expected init"),
        }
    }

    /// Clap must reject `--no-save-unseal-keys` without `--summary-json`
    /// at parse time so the operator does not waste a full init cycle
    /// before discovering the bad combination.
    #[test]
    fn test_cli_rejects_no_save_unseal_keys_without_summary_json() {
        let result = Cli::try_parse_from(["bootroot", "init", "--no-save-unseal-keys"]);
        assert!(
            result.is_err(),
            "--no-save-unseal-keys without --summary-json must be rejected at parse time"
        );
    }

    /// Clap must reject the mutually exclusive `--save-unseal-keys` and
    /// `--no-save-unseal-keys` combination at parse time.
    #[test]
    fn test_cli_rejects_save_and_no_save_unseal_keys_together() {
        let result = Cli::try_parse_from([
            "bootroot",
            "init",
            "--save-unseal-keys",
            "--no-save-unseal-keys",
            "--summary-json",
            "init-summary.json",
        ]);
        assert!(
            result.is_err(),
            "--save-unseal-keys and --no-save-unseal-keys must be mutually exclusive"
        );
    }

    /// Closes #735: each pre-flight confirmation flag parses on its own
    /// and leaves the other three unset — none implies another.
    #[test]
    fn test_cli_parses_init_preflight_confirmation_flags_individually() {
        for (flag, pick) in [
            ("--overwrite-password", 0),
            ("--overwrite-ca-json", 1),
            ("--overwrite-state", 2),
            ("--confirm-db-provision", 3),
        ] {
            let cli = Cli::parse_from(["bootroot", "init", flag]);
            match cli.command {
                CliCommand::Init(args) => {
                    let set = [
                        args.overwrite_password,
                        args.overwrite_ca_json,
                        args.overwrite_state,
                        args.confirm_db_provision,
                    ];
                    for (index, value) in set.iter().enumerate() {
                        assert_eq!(
                            *value,
                            index == pick,
                            "{flag} must set only its own field (index {index})"
                        );
                    }
                }
                _ => panic!("expected init"),
            }
        }
    }

    /// All four pre-flight confirmation flags are mutually independent,
    /// so clap must accept them together with no conflict.
    #[test]
    fn test_cli_parses_init_all_preflight_confirmation_flags_together() {
        let cli = Cli::parse_from([
            "bootroot",
            "init",
            "--overwrite-password",
            "--overwrite-ca-json",
            "--overwrite-state",
            "--confirm-db-provision",
            "--enable",
            "db-provision",
        ]);
        match cli.command {
            CliCommand::Init(args) => {
                assert!(args.overwrite_password);
                assert!(args.overwrite_ca_json);
                assert!(args.overwrite_state);
                assert!(args.confirm_db_provision);
                assert!(args.has_feature(InitFeature::DbProvision));
            }
            _ => panic!("expected init"),
        }
    }

    /// Default `init` leaves all four pre-flight confirmation flags
    /// false — the interactive prompt path stays unchanged.
    #[test]
    fn test_cli_init_default_preflight_confirmation_flags_unset() {
        let cli = Cli::parse_from(["bootroot", "init"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert!(!args.overwrite_password);
                assert!(!args.overwrite_ca_json);
                assert!(!args.overwrite_state);
                assert!(!args.confirm_db_provision);
            }
            _ => panic!("expected init"),
        }
    }

    /// Default `init` (no save-unseal-keys flag) leaves both fields
    /// false — the prompt path stays unchanged for interactive operators.
    #[test]
    fn test_cli_init_default_save_unseal_keys_flags_unset() {
        let cli = Cli::parse_from(["bootroot", "init"]);
        match cli.command {
            CliCommand::Init(args) => {
                assert!(!args.save_unseal_keys);
                assert!(!args.no_save_unseal_keys);
            }
            _ => panic!("expected init"),
        }
    }

    #[test]
    fn test_cli_parses_infra_install() {
        let cli = Cli::parse_from([
            "bootroot",
            "infra",
            "install",
            "--services",
            "openbao,postgres",
        ]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert_eq!(args.services, vec!["openbao", "postgres"]);
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_infra_install_no_build_flag() {
        let cli = Cli::parse_from(["bootroot", "infra", "install", "--no-build"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert!(args.no_build);
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_infra_install_default_builds() {
        let cli = Cli::parse_from(["bootroot", "infra", "install"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert!(!args.no_build);
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_parses_infra_install_openbao_bind() {
        let cli = Cli::parse_from([
            "bootroot",
            "infra",
            "install",
            "--openbao-bind",
            "192.168.1.10:8200",
        ]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert_eq!(args.openbao_bind.as_deref(), Some("192.168.1.10:8200"));
                assert!(!args.openbao_bind_wildcard);
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_parses_infra_install_openbao_bind_wildcard() {
        let cli = Cli::parse_from([
            "bootroot",
            "infra",
            "install",
            "--openbao-bind",
            "0.0.0.0:8200",
            "--openbao-bind-wildcard",
        ]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert_eq!(args.openbao_bind.as_deref(), Some("0.0.0.0:8200"));
                assert!(args.openbao_bind_wildcard);
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_infra_install_default_no_openbao_bind() {
        let cli = Cli::parse_from(["bootroot", "infra", "install"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert!(args.openbao_bind.is_none());
                assert!(!args.openbao_bind_wildcard);
                assert!(args.openbao_advertise_addr.is_none());
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_parses_infra_install_openbao_advertise_addr() {
        let cli = Cli::parse_from([
            "bootroot",
            "infra",
            "install",
            "--openbao-bind",
            "0.0.0.0:8200",
            "--openbao-bind-wildcard",
            "--openbao-advertise-addr",
            "192.168.1.10:8200",
        ]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert_eq!(args.openbao_bind.as_deref(), Some("0.0.0.0:8200"));
                assert!(args.openbao_bind_wildcard);
                assert_eq!(
                    args.openbao_advertise_addr.as_deref(),
                    Some("192.168.1.10:8200")
                );
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_parses_infra_install_stepca_bind() {
        let cli = Cli::parse_from([
            "bootroot",
            "infra",
            "install",
            "--stepca-bind",
            "192.168.1.10:9000",
        ]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert_eq!(args.stepca_bind.as_deref(), Some("192.168.1.10:9000"));
                assert!(!args.stepca_bind_wildcard);
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_parses_infra_install_registrar_endpoint() {
        let cli = Cli::parse_from([
            "bootroot",
            "infra",
            "install",
            "--registrar-endpoint-host",
            "bootroot-01",
            "--registrar-endpoint-domain",
            "trusted.domain",
        ]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert_eq!(args.registrar_endpoint_host.as_deref(), Some("bootroot-01"));
                assert_eq!(
                    args.registrar_endpoint_domain.as_deref(),
                    Some("trusted.domain")
                );
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_infra_install_default_no_registrar_endpoint() {
        let cli = Cli::parse_from(["bootroot", "infra", "install"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert!(args.registrar_endpoint_host.is_none());
                assert!(args.registrar_endpoint_domain.is_none());
            }
            _ => panic!("expected infra install"),
        }
    }

    /// Either registrar endpoint flag alone is a usage error, exiting
    /// with clap's usage code rather than recording half a predicate.
    #[test]
    fn test_cli_rejects_one_registrar_endpoint_flag_alone() {
        for (flag, value) in [
            ("--registrar-endpoint-host", "bootroot-01"),
            ("--registrar-endpoint-domain", "trusted.domain"),
        ] {
            let err = Cli::try_parse_from(["bootroot", "infra", "install", flag, value])
                .expect_err("one flag alone must be refused");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "{flag} alone: {err}"
            );
            assert_eq!(err.exit_code(), 2, "{flag} alone must exit with 2");
        }
    }

    #[test]
    fn test_cli_infra_install_default_no_stepca_bind() {
        let cli = Cli::parse_from(["bootroot", "infra", "install"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert!(args.stepca_bind.is_none());
                assert!(!args.stepca_bind_wildcard);
                assert!(args.stepca_advertise_addr.is_none());
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_parses_infra_install_stepca_advertise_addr() {
        let cli = Cli::parse_from([
            "bootroot",
            "infra",
            "install",
            "--stepca-bind",
            "0.0.0.0:9000",
            "--stepca-bind-wildcard",
            "--stepca-advertise-addr",
            "192.168.1.10:9000",
        ]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Install(args)) => {
                assert_eq!(args.stepca_bind.as_deref(), Some("0.0.0.0:9000"));
                assert!(args.stepca_bind_wildcard);
                assert_eq!(
                    args.stepca_advertise_addr.as_deref(),
                    Some("192.168.1.10:9000")
                );
            }
            _ => panic!("expected infra install"),
        }
    }

    #[test]
    fn test_cli_parses_clean() {
        let cli = Cli::parse_from(["bootroot", "clean", "--yes"]);
        match cli.command {
            CliCommand::Clean(args) => {
                assert!(args.yes);
            }
            _ => panic!("expected clean"),
        }
    }

    #[test]
    fn test_cli_parses_clean_short_yes() {
        let cli = Cli::parse_from(["bootroot", "clean", "-y"]);
        match cli.command {
            CliCommand::Clean(args) => {
                assert!(args.yes);
            }
            _ => panic!("expected clean"),
        }
    }

    #[test]
    fn test_cli_parses_openbao_save_unseal_keys() {
        let cli = Cli::parse_from(["bootroot", "openbao", "save-unseal-keys"]);
        assert!(matches!(
            cli.command,
            CliCommand::Openbao(OpenbaoCommand::SaveUnsealKeys(_))
        ));
    }

    #[test]
    fn test_cli_parses_openbao_delete_unseal_keys() {
        let cli = Cli::parse_from(["bootroot", "openbao", "delete-unseal-keys"]);
        assert!(matches!(
            cli.command,
            CliCommand::Openbao(OpenbaoCommand::DeleteUnsealKeys(_))
        ));
    }

    #[test]
    fn test_infra_up_compose_file_default() {
        let cli = Cli::parse_from(["bootroot", "infra", "up"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Up(args)) => {
                assert_eq!(
                    args.compose_file.compose_file,
                    PathBuf::from("docker-compose.yml")
                );
            }
            _ => panic!("expected infra up"),
        }
    }

    #[test]
    fn test_infra_up_compose_file_custom() {
        let cli = Cli::parse_from(["bootroot", "infra", "up", "--compose-file", "custom.yml"]);
        match cli.command {
            CliCommand::Infra(InfraCommand::Up(args)) => {
                assert_eq!(args.compose_file.compose_file, PathBuf::from("custom.yml"));
            }
            _ => panic!("expected infra up"),
        }
    }

    #[test]
    fn test_monitoring_up_compose_file_default() {
        let cli = Cli::parse_from(["bootroot", "monitoring", "up"]);
        match cli.command {
            CliCommand::Monitoring(MonitoringCommand::Up(args)) => {
                assert_eq!(
                    args.compose_file.compose_file,
                    PathBuf::from("docker-compose.yml")
                );
            }
            _ => panic!("expected monitoring up"),
        }
    }

    #[test]
    fn test_monitoring_up_compose_file_custom() {
        let cli = Cli::parse_from([
            "bootroot",
            "monitoring",
            "up",
            "--compose-file",
            "custom.yml",
        ]);
        match cli.command {
            CliCommand::Monitoring(MonitoringCommand::Up(args)) => {
                assert_eq!(args.compose_file.compose_file, PathBuf::from("custom.yml"));
            }
            _ => panic!("expected monitoring up"),
        }
    }

    #[test]
    fn test_monitoring_status_compose_file_default() {
        let cli = Cli::parse_from(["bootroot", "monitoring", "status"]);
        match cli.command {
            CliCommand::Monitoring(MonitoringCommand::Status(args)) => {
                assert_eq!(
                    args.compose_file.compose_file,
                    PathBuf::from("docker-compose.yml")
                );
            }
            _ => panic!("expected monitoring status"),
        }
    }

    #[test]
    fn test_monitoring_status_compose_file_custom() {
        let cli = Cli::parse_from([
            "bootroot",
            "monitoring",
            "status",
            "--compose-file",
            "custom.yml",
        ]);
        match cli.command {
            CliCommand::Monitoring(MonitoringCommand::Status(args)) => {
                assert_eq!(args.compose_file.compose_file, PathBuf::from("custom.yml"));
            }
            _ => panic!("expected monitoring status"),
        }
    }

    #[test]
    fn test_monitoring_down_compose_file_default() {
        let cli = Cli::parse_from(["bootroot", "monitoring", "down"]);
        match cli.command {
            CliCommand::Monitoring(MonitoringCommand::Down(args)) => {
                assert_eq!(
                    args.compose_file.compose_file,
                    PathBuf::from("docker-compose.yml")
                );
            }
            _ => panic!("expected monitoring down"),
        }
    }

    #[test]
    fn test_monitoring_down_compose_file_custom() {
        let cli = Cli::parse_from([
            "bootroot",
            "monitoring",
            "down",
            "--compose-file",
            "custom.yml",
        ]);
        match cli.command {
            CliCommand::Monitoring(MonitoringCommand::Down(args)) => {
                assert_eq!(args.compose_file.compose_file, PathBuf::from("custom.yml"));
            }
            _ => panic!("expected monitoring down"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_reload_style() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--reload-style",
            "systemd",
            "--reload-target",
            "nginx",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(matches!(args.reload_style, Some(ReloadStyle::Systemd)));
                assert_eq!(args.reload_target.as_deref(), Some("nginx"));
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_post_renew_low_level() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--post-renew-command",
            "systemctl",
            "--post-renew-arg",
            "reload",
            "--post-renew-arg",
            "nginx",
            "--post-renew-timeout-secs",
            "60",
            "--post-renew-on-failure",
            "stop",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.post_renew_command.as_deref(), Some("systemctl"));
                assert_eq!(args.post_renew_arg, vec!["reload", "nginx"]);
                assert_eq!(args.post_renew_timeout_secs, Some(60));
                assert!(matches!(
                    args.post_renew_on_failure,
                    Some(HookFailurePolicyArg::Stop)
                ));
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_reload_style_docker_restart() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--reload-style",
            "docker-restart",
            "--reload-target",
            "my-container",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(matches!(
                    args.reload_style,
                    Some(ReloadStyle::DockerRestart)
                ));
                assert_eq!(args.reload_target.as_deref(), Some("my-container"));
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_reload_style_none() {
        let cli = Cli::parse_from(["bootroot", "service", "add", "--reload-style", "none"]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(matches!(args.reload_style, Some(ReloadStyle::None)));
                assert!(args.reload_target.is_none());
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_secret_id_defaults() {
        let cli = Cli::parse_from(["bootroot", "service", "add"]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(args.secret_id_ttl.is_none());
                assert!(args.secret_id_wrap_ttl.is_none());
                assert!(!args.no_wrap);
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_secret_id_overrides() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--secret-id-ttl",
            "1h",
            "--secret-id-wrap-ttl",
            "10m",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.secret_id_ttl.as_deref(), Some("1h"));
                assert_eq!(args.secret_id_wrap_ttl.as_deref(), Some("10m"));
                assert!(!args.no_wrap);
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_no_wrap() {
        let cli = Cli::parse_from(["bootroot", "service", "add", "--no-wrap"]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(args.no_wrap);
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_rejects_no_wrap_with_secret_id_wrap_ttl() {
        let result = Cli::try_parse_from([
            "bootroot",
            "service",
            "add",
            "--no-wrap",
            "--secret-id-wrap-ttl",
            "10m",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn test_cli_parses_service_add_cert_group() {
        let cli = Cli::parse_from(["bootroot", "service", "add", "--cert-group", "5001"]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.cert_group.as_deref(), Some("5001"));
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_update_cert_group_clear() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "edge-proxy",
            "--cert-group",
            "clear",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert_eq!(args.cert_group.as_deref(), Some("clear"));
            }
            _ => panic!("expected service update"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_cert_owner() {
        let cli = Cli::parse_from(["bootroot", "service", "add", "--cert-owner", "999"]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.cert_owner.as_deref(), Some("999"));
                assert!(args.cert_group.is_none());
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_rejects_service_add_cert_group_with_cert_owner() {
        let err = Cli::try_parse_from([
            "bootroot",
            "service",
            "add",
            "--cert-group",
            "5001",
            "--cert-owner",
            "999",
        ])
        .expect_err("the two policies conflict");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        let message = err.to_string();
        assert!(
            message.contains("--cert-group") && message.contains("--cert-owner"),
            "{message}"
        );
    }

    #[test]
    fn test_cli_parses_service_update_cert_owner_clear() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "edge-proxy",
            "--cert-owner",
            "clear",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert_eq!(args.cert_owner.as_deref(), Some("clear"));
            }
            _ => panic!("expected service update"),
        }
    }

    /// `service update` applies both flags in one call, which is how a
    /// service switches from a group to an owner.
    #[test]
    fn test_cli_parses_service_update_cert_group_clear_with_cert_owner() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "edge-proxy",
            "--cert-group",
            "clear",
            "--cert-owner",
            "999",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert_eq!(args.cert_group.as_deref(), Some("clear"));
                assert_eq!(args.cert_owner.as_deref(), Some("999"));
            }
            _ => panic!("expected service update"),
        }
    }

    /// `service add` takes the registration key as its own flag,
    /// alongside — never instead of — the SAN's `--service-name`.
    #[test]
    fn test_cli_parses_service_add_registration_id() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--registration-id",
            "h1-piglet-001",
            "--service-name",
            "piglet",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.registration_id.as_deref(), Some("h1-piglet-001"));
                assert_eq!(args.service_name.as_deref(), Some("piglet"));
            }
            _ => panic!("expected service add"),
        }
    }

    /// Omitting `--registration-id` still parses: `service add` prompts
    /// for it, exactly as it does for the other required inputs.
    #[test]
    fn test_cli_service_add_registration_id_is_optional_at_parse_time() {
        let cli = Cli::parse_from(["bootroot", "service", "add", "--service-name", "piglet"]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert!(args.registration_id.is_none());
            }
            _ => panic!("expected service add"),
        }
    }

    /// Every lookup command names a `registration_id`. Each accepts the
    /// new flag.
    #[test]
    fn test_cli_lookup_commands_accept_registration_id() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "info",
            "--registration-id",
            "h1-piglet-001",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Info(args)) => {
                assert_eq!(args.registration_id, "h1-piglet-001");
            }
            _ => panic!("expected service info"),
        }

        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "h1-piglet-001",
            "--no-wrap",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert_eq!(args.registration_id, "h1-piglet-001");
            }
            _ => panic!("expected service update"),
        }

        let cli = Cli::parse_from(["bootroot", "verify", "--registration-id", "h1-piglet-001"]);
        match cli.command {
            CliCommand::Verify(args) => {
                assert_eq!(args.registration_id.as_deref(), Some("h1-piglet-001"));
            }
            _ => panic!("expected verify"),
        }

        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "force-reissue",
            "--registration-id",
            "h1-piglet-001",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => match args.command {
                RotateCommand::ForceReissue(reissue) => {
                    assert_eq!(reissue.registration_id, "h1-piglet-001");
                }
                _ => panic!("expected ForceReissue subcommand"),
            },
            _ => panic!("expected rotate"),
        }
    }

    /// `--service-name` is gone from every lookup command: leaving that
    /// spelling in place to mean "the registry key" would re-create the
    /// conflation the split removes, so there is deliberately no alias.
    #[test]
    fn test_cli_lookup_commands_reject_service_name() {
        for argv in [
            vec!["bootroot", "service", "info", "--service-name", "svc"],
            vec!["bootroot", "service", "update", "--service-name", "svc"],
            vec!["bootroot", "service", "remove", "--service-name", "svc"],
            vec!["bootroot", "verify", "--service-name", "svc"],
            vec![
                "bootroot",
                "rotate",
                "approle-secret-id",
                "--service-name",
                "svc",
            ],
            vec![
                "bootroot",
                "rotate",
                "force-reissue",
                "--service-name",
                "svc",
            ],
        ] {
            assert!(
                Cli::try_parse_from(argv.clone()).is_err(),
                "--service-name must be rejected as a lookup key: {argv:?}"
            );
        }
    }

    #[test]
    fn test_cli_parses_service_remove_defaults() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "remove",
            "--registration-id",
            "edge-proxy",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Remove(args)) => {
                assert_eq!(args.registration_id, "edge-proxy");
                assert!(!args.yes);
                assert!(!args.dry_run);
                assert!(!args.delete_artifacts);
                assert!(!args.strip_config);
            }
            _ => panic!("expected service remove"),
        }
    }

    #[test]
    fn test_cli_parses_service_remove_flags() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "remove",
            "--registration-id",
            "edge-proxy",
            "--yes",
            "--dry-run",
            "--delete-artifacts",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Remove(args)) => {
                assert!(args.yes);
                assert!(args.dry_run);
                assert!(args.delete_artifacts);
                assert!(!args.strip_config);
            }
            _ => panic!("expected service remove"),
        }
    }

    #[test]
    fn test_cli_parses_service_remove_force_alias() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "remove",
            "--registration-id",
            "edge-proxy",
            "--force",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Remove(args)) => {
                assert!(args.yes);
            }
            _ => panic!("expected service remove"),
        }
    }

    #[test]
    fn test_cli_parses_service_remove_strip_config() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "remove",
            "--registration-id",
            "edge-proxy",
            "--strip-config",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Remove(args)) => {
                assert!(args.strip_config);
                assert!(!args.delete_artifacts);
            }
            _ => panic!("expected service remove"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_rn_cidrs() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--rn-cidrs",
            "10.0.0.0/24",
            "--rn-cidrs",
            "192.168.1.0/24",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.rn_cidrs, vec!["10.0.0.0/24", "192.168.1.0/24"]);
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_add_rn_cidrs_empty_by_default() {
        let cli = Cli::parse_from(["bootroot", "service", "add"]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.rn_cidrs, Vec::<String>::new());
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_service_update_rn_cidrs() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "edge-proxy",
            "--rn-cidrs",
            "10.0.0.0/8",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert_eq!(args.rn_cidrs, vec!["10.0.0.0/8"]);
            }
            _ => panic!("expected service update"),
        }
    }

    #[test]
    fn test_cli_parses_service_update_reload_style() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "edge-proxy",
            "--reload-style",
            "sighup",
            "--reload-target",
            "review",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert!(matches!(args.reload_style, Some(ReloadStyle::Sighup)));
                assert_eq!(args.reload_target.as_deref(), Some("review"));
            }
            _ => panic!("expected service update"),
        }
    }

    #[test]
    fn test_cli_parses_service_update_post_renew_low_level() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "edge-proxy",
            "--post-renew-command",
            "systemctl",
            "--post-renew-arg",
            "reload",
            "--post-renew-arg",
            "nginx",
            "--post-renew-timeout-secs",
            "60",
            "--post-renew-on-failure",
            "stop",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert_eq!(args.post_renew_command.as_deref(), Some("systemctl"));
                assert_eq!(args.post_renew_arg, vec!["reload", "nginx"]);
                assert_eq!(args.post_renew_timeout_secs, Some(60));
                assert!(matches!(
                    args.post_renew_on_failure,
                    Some(HookFailurePolicyArg::Stop)
                ));
            }
            _ => panic!("expected service update"),
        }
    }

    #[test]
    fn test_cli_parses_service_update_rn_cidrs_clear() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "update",
            "--registration-id",
            "edge-proxy",
            "--rn-cidrs",
            "clear",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Update(args)) => {
                assert_eq!(args.rn_cidrs, vec!["clear"]);
            }
            _ => panic!("expected service update"),
        }
    }

    /// `--yes` must work both before and after the rotate subcommand
    /// (issue #587 §1).  Operators and CI scripts expect the flag to
    /// follow the subcommand naturally.
    #[test]
    fn test_cli_rotate_yes_after_subcommand() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "force-reissue",
            "--registration-id",
            "edge-proxy",
            "--yes",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => {
                assert!(args.yes);
                assert!(matches!(args.command, RotateCommand::ForceReissue(_)));
            }
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rotate_yes_before_subcommand_still_works() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "--yes",
            "force-reissue",
            "--registration-id",
            "edge-proxy",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => {
                assert!(args.yes);
                assert!(matches!(args.command, RotateCommand::ForceReissue(_)));
            }
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rotate_short_y_alias_works() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "force-reissue",
            "--registration-id",
            "edge-proxy",
            "-y",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => {
                assert!(args.yes);
            }
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rotate_yes_global_on_db_subcommand() {
        let cli = Cli::parse_from(["bootroot", "rotate", "db", "-y"]);
        match cli.command {
            CliCommand::Rotate(args) => {
                assert!(args.yes);
                assert!(matches!(args.command, RotateCommand::Db(_)));
            }
            _ => panic!("expected Rotate command"),
        }
    }

    /// `--root-token-file` introduced in issue #587 §2.  It must parse
    /// successfully on rotate subcommands and be mutually exclusive with
    /// an explicit `--root-token` CLI flag.
    #[test]
    fn test_cli_rotate_parses_root_token_file() {
        let cli = Cli::parse_from([
            "bootroot",
            "rotate",
            "--root-token-file",
            "/secrets/root.token",
            "trust-sync",
        ]);
        match cli.command {
            CliCommand::Rotate(args) => {
                assert_eq!(
                    args.runtime_auth.root_token_file,
                    Some(PathBuf::from("/secrets/root.token"))
                );
                assert!(args.runtime_auth.root_token.is_none());
            }
            _ => panic!("expected Rotate command"),
        }
    }

    #[test]
    fn test_cli_rotate_rejects_root_token_with_root_token_file() {
        let result = Cli::try_parse_from([
            "bootroot",
            "rotate",
            "--root-token-file",
            "/secrets/root.token",
            "--root-token",
            "explicit-token",
            "trust-sync",
        ]);
        assert!(
            result.is_err(),
            "--root-token-file must conflict with --root-token at parse time"
        );
    }

    /// `--post-renew-arg` accepts hyphen-prefixed values (issue #587 §4):
    /// `-HUP`, `-f`, etc., which previously required `=` to bypass clap's
    /// short-flag parsing.
    #[test]
    fn test_cli_service_add_post_renew_arg_hyphen_value_space_form() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--post-renew-command",
            "pkill",
            "--post-renew-arg",
            "-HUP",
            "--post-renew-arg",
            "-f",
            "--post-renew-arg",
            "review",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.post_renew_arg, vec!["-HUP", "-f", "review"]);
            }
            _ => panic!("expected service add"),
        }
    }

    #[test]
    fn test_cli_parses_reinit_defaults() {
        let cli = Cli::parse_from(["bootroot", "reinit"]);
        match cli.command {
            CliCommand::Reinit(args) => {
                assert!(!args.yes);
                assert!(args.root_token_output.is_none());
                assert!(!args.no_eab);
                assert_eq!(args.enable, Vec::<InitFeature>::new());
            }
            _ => panic!("expected reinit"),
        }
    }

    #[test]
    fn test_cli_parses_reinit_yes_short() {
        let cli = Cli::parse_from(["bootroot", "reinit", "-y"]);
        match cli.command {
            CliCommand::Reinit(args) => assert!(args.yes),
            _ => panic!("expected reinit"),
        }
    }

    #[test]
    fn test_cli_parses_reinit_full_flags() {
        let cli = Cli::parse_from([
            "bootroot",
            "reinit",
            "--yes",
            "--no-eab",
            "--enable",
            "show-secrets",
            "--root-token-output",
            "/tmp/root.token",
            "--summary-json",
            "out.json",
        ]);
        match cli.command {
            CliCommand::Reinit(args) => {
                assert!(args.yes);
                assert!(args.no_eab);
                assert!(args.enable.contains(&InitFeature::ShowSecrets));
                assert_eq!(
                    args.root_token_output,
                    Some(PathBuf::from("/tmp/root.token"))
                );
                assert_eq!(args.summary_json, Some(PathBuf::from("out.json")));
            }
            _ => panic!("expected reinit"),
        }
    }

    #[test]
    fn test_cli_service_add_post_renew_arg_hyphen_value_eq_form() {
        let cli = Cli::parse_from([
            "bootroot",
            "service",
            "add",
            "--post-renew-command",
            "pkill",
            "--post-renew-arg=-HUP",
            "--post-renew-arg=-f",
            "--post-renew-arg=review",
        ]);
        match cli.command {
            CliCommand::Service(ServiceCommand::Add(args)) => {
                assert_eq!(args.post_renew_arg, vec!["-HUP", "-f", "review"]);
            }
            _ => panic!("expected service add"),
        }
    }
}

#[cfg(test)]
mod external_profile_tests {
    use super::*;

    #[test]
    fn every_openbao_url_command_accepts_the_classical_opt_in() {
        for command in [
            vec!["init"],
            vec!["reinit"],
            vec!["status"],
            vec!["infra", "up"],
            vec!["infra", "install"],
            vec!["rotate", "force-reissue", "--registration-id", "fixture"],
        ] {
            let mut args = vec!["bootroot"];
            args.extend(command);
            if args.get(1) == Some(&"rotate") {
                args.insert(2, "--openbao-allow-classical-key-exchange");
            } else {
                args.push("--openbao-allow-classical-key-exchange");
            }
            let cli = Cli::try_parse_from(args).unwrap();
            let allowed = match cli.command {
                CliCommand::Init(args) => args.openbao.openbao_allow_classical_key_exchange,
                CliCommand::Reinit(args) => args.openbao.openbao_allow_classical_key_exchange,
                CliCommand::Status(args) => args.openbao.openbao_allow_classical_key_exchange,
                CliCommand::Infra(InfraCommand::Up(args)) => {
                    args.openbao_allow_classical_key_exchange
                }
                CliCommand::Infra(InfraCommand::Install(args)) => {
                    args.openbao_allow_classical_key_exchange
                }
                CliCommand::Rotate(args) => args.openbao.openbao_allow_classical_key_exchange,
                _ => unreachable!(),
            };
            assert!(allowed);
        }
    }
}
