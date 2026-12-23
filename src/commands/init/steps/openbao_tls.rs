use std::io::Read as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use bootroot::fs_util;

use crate::commands::container_user::{ContainerUser, UserServer, recorded_user};
use crate::commands::infra::run_docker_with_exec;
use crate::commands::init::{
    CA_CERTS_DIR, CA_INTERMEDIATE_CERT_FILENAME, OPENBAO_HCL_PATH, OPENBAO_INFRA_CERT_KEY,
    OPENBAO_TLS_CERT_PATH, OPENBAO_TLS_CONTAINER_CERT_PATH, OPENBAO_TLS_CONTAINER_KEY_PATH,
    OPENBAO_TLS_DEFAULT_NOT_AFTER, OPENBAO_TLS_DEFAULT_RENEW_BEFORE, OPENBAO_TLS_KEY_PATH,
};
use crate::commands::rotate::STEP_CA_HELPER_IMAGE;
use crate::i18n::Messages;
use crate::state::{InfraCertEntry, ReloadStrategy, StateFile};

/// Container-side mount point of a TLS output directory — `openbao/tls`
/// here, `bootroot-http01/tls` for the HTTP-01 admin API.
///
/// `step certificate create` writes `server.{crt,key}` under it, and the
/// chown that precedes it re-owns exactly this path.
pub(super) const TLS_OUTPUT_MOUNT: &str = "/output";

/// Mode of a TLS directory whose key is handed to a recorded server user
/// (`BOOTROOT_OPENBAO_USER`, `BOOTROOT_POSTGRES_USER`), so the server's
/// uid, which owns neither the directory nor the certificate, can
/// traverse it.
const HANDED_OVER_TLS_DIR_MODE: u32 = 0o755;
/// Mode of the certificate, which is public.
const HANDED_OVER_TLS_CERT_MODE: u32 = 0o644;
/// Mode of the key once it is handed to the recorded user: only its
/// owner, the server's uid, reads it.
const HANDED_OVER_TLS_KEY_MODE: u32 = 0o600;

/// `OpenBao`'s side of [`hand_over_tls_key`].
const OPENBAO_TLS_HANDOVER: TlsKeyHandover = TlsKeyHandover {
    server: UserServer::OpenBao,
    tls_dir: OPENBAO_TLS_DIR,
    cert_path: OPENBAO_TLS_CERT_PATH,
    key_path: OPENBAO_TLS_KEY_PATH,
    dir_chown_label: "docker openbao tls output chown",
    key_chown_label: "docker openbao tls key chown",
    symlink_refusal: Messages::error_openbao_tls_output_dir_symlink,
    not_regular_file: Messages::error_openbao_tls_key_not_regular_file,
    failure: Messages::error_openbao_tls_key_handover_failed,
};

/// `openbao/tls`, relative to the compose directory.
const OPENBAO_TLS_DIR: &str = "openbao/tls";

/// The name prefix of the scratch directory a rooted issuance gives the
/// `step` helper for its output, beside `secrets/`.
pub(super) const STEP_SCRATCH_PREFIX: &str = ".bootroot-step-";

/// The subdirectory of a [`StepScratch`] mounted at [`TLS_OUTPUT_MOUNT`].
const STEP_SCRATCH_OUT: &str = "out";

/// Returns the directory a rooted issuance creates its scratch directory
/// in: the canonical form of the directory containing `anchor`.
///
/// The anchor may be relative (`secrets` by default), whose
/// `Path::parent` is empty, so it is made absolute first. That directory
/// and every level above it are outside what the owner of `secrets/` can
/// rename, so resolving it by name is resolving a path root trusts, and
/// the result is absolute, as a `docker run -v` source must be.
///
/// # Errors
/// Returns an error if the current directory cannot be read or the
/// containing directory cannot be resolved.
pub(crate) fn step_scratch_parent(anchor: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(anchor)?;
    let parent = absolute.parent().unwrap_or(Path::new("/"));
    std::fs::canonicalize(parent)
}

/// A private scratch directory outside `secrets/` that a `step` helper
/// running as the owner of `secrets/` writes its output into, in place
/// of a directory under `secrets/` a root container would have to
/// re-own.
///
/// Docker takes a mount source as a path and its daemon resolves it as
/// root, so a source below `secrets/` is one the owner of `secrets/` can
/// swap at any level between the resolution and the mount. The scratch
/// directory is root-owned `0700` in the directory containing the
/// anchor, which that owner cannot rename anything in; only its `out/`
/// subdirectory is handed to that owner, and only the helper container
/// reaches it. Dropping the handle removes the whole directory, on
/// success and on every error path alike.
pub(super) struct StepScratch {
    dir: tempfile::TempDir,
    out: PathBuf,
}

impl StepScratch {
    /// Creates the scratch directory beside `anchor`, with `out/` inside
    /// it owned by `owner` (the uid and gid of `secrets/`).
    ///
    /// # Errors
    /// Returns an error naming the containing directory if the scratch
    /// directory or `out/` cannot be created or re-owned.
    pub(super) fn create(anchor: &Path, owner: (u32, u32), messages: &Messages) -> Result<Self> {
        let parent = step_scratch_parent(anchor)
            .with_context(|| messages.error_resolve_path_failed(&anchor.display().to_string()))?;
        let failed = || messages.error_step_scratch_dir_failed(&parent.display().to_string());
        let dir = tempfile::Builder::new()
            .prefix(STEP_SCRATCH_PREFIX)
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&parent)
            .with_context(failed)?;
        let out = dir.path().join(STEP_SCRATCH_OUT);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&out)
            .with_context(failed)?;
        let opened = std::fs::File::open(&out).with_context(failed)?;
        let current = opened.metadata().with_context(failed)?;
        if (current.uid(), current.gid()) != owner {
            std::os::unix::fs::fchown(&opened, Some(owner.0), Some(owner.1))
                .with_context(failed)?;
        }
        Ok(Self { dir, out })
    }

    /// Returns the `-v` argument that mounts `out/` at
    /// [`TLS_OUTPUT_MOUNT`]; its source is absolute.
    pub(super) fn output_mount(&self) -> String {
        format!("{}:{TLS_OUTPUT_MOUNT}", self.out.display())
    }

    /// Reads the helper's output `name` back from `out/`.
    ///
    /// The path down to `out/` is root's and trusted; the leaf is opened
    /// with `O_NOFOLLOW | O_NONBLOCK` and must be a regular file, so a
    /// link, a FIFO or anything else the container left there is refused.
    ///
    /// # Errors
    /// Returns an error naming the expected output if it is missing, is
    /// not a regular file, or cannot be read.
    pub(super) fn read_output(&self, name: &str, messages: &Messages) -> Result<Vec<u8>> {
        let path = self.out.join(name);
        let refused = || messages.error_step_output_invalid(&path.display().to_string());
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .with_context(refused)?;
        if !file.metadata().with_context(refused)?.is_file() {
            anyhow::bail!(refused());
        }
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).with_context(refused)?;
        Ok(contents)
    }

    /// Removes the scratch directory, reporting a failure at `warn`
    /// rather than failing an issuance whose result is already published.
    pub(super) fn finish(self) {
        let path = self.dir.path().to_path_buf();
        if let Err(err) = self.dir.close() {
            tracing::warn!(
                "Failed to remove the step helper's scratch directory {}: {err}",
                path.display()
            );
        }
    }
}

/// The address `OpenBao`'s metrics listener takes by default, which is
/// what lets the monitoring profiles scrape `openbao:9101`.
const OPENBAO_METRICS_ADDRESS: &str = "0.0.0.0:9101";

/// The address that listener takes when `OpenBao` is bound off loopback:
/// it is unauthenticated, so it answers inside its own container alone.
const OPENBAO_METRICS_LOOPBACK_ADDRESS: &str = "127.0.0.1:9101";

/// The value `OpenBao`'s file audit device takes for both `path` and
/// `file_path` to write to standard output.
const OPENBAO_AUDIT_STDOUT: &str = "stdout";

/// Mount path of the store-backed file audit device. Unchanged from the
/// device every endpoint host has carried, so its audit table entry
/// survives.
const OPENBAO_AUDIT_STORE_MOUNT_PATH: &str = "file";

/// The file the store-backed device writes: `audit.log` under the
/// directory the audit override binds the store at.
const OPENBAO_AUDIT_STORE_FILE_PATH: &str = "/openbao/audit/audit.log";

/// Issues an `OpenBao` TLS server certificate signed by the local
/// step-ca intermediate CA.
///
/// Writes the certificate to `compose_dir/openbao/tls/server.{crt,key}`.
/// `step certificate create` runs via Docker (no step CLI required on
/// the host).  What happens next depends on `BOOTROOT_OPENBAO_USER` in
/// the `.env` beside the compose file, read here so every caller —
/// `init`, `reinit`, `rotate infra-cert` — follows it:
///
/// - unset, both files are set to `0644` so the `OpenBao` container's
///   `openbao` user can read them (see `set_openbao_readable_permissions`
///   for the rationale);
/// - set, the directory is set to `0755`, the certificate to `0644` and
///   the key to `0600`, and the key is handed to `<uid>:0` (see
///   [`hand_key_to_user`]).
///
/// A malformed recorded value is refused before any docker command.
pub(in crate::commands::init) fn issue_openbao_tls_cert(
    compose_dir: &Path,
    secrets_dir: &Path,
    sans: &[&str],
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    let openbao_user = recorded_user(UserServer::OpenBao, compose_dir, messages)?;
    let cert_path = compose_dir.join(OPENBAO_TLS_CERT_PATH);
    let key_path = compose_dir.join(OPENBAO_TLS_KEY_PATH);

    let mount_root = std::fs::canonicalize(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    let secrets_mount = format!("{}:/home/step", mount_root.display());

    let tls_dir = compose_dir.join("openbao").join("tls");
    reject_symlinked_tls_output_dir(
        &tls_dir,
        |path| messages.error_openbao_tls_output_dir_symlink(path),
        messages,
    )?;
    std::fs::create_dir_all(&tls_dir)
        .with_context(|| messages.error_write_file_failed(&tls_dir.display().to_string()))?;
    let tls_mount_root = std::fs::canonicalize(&tls_dir)
        .with_context(|| messages.error_resolve_path_failed(&tls_dir.display().to_string()))?;
    let tls_mount = format!("{}:{TLS_OUTPUT_MOUNT}", tls_mount_root.display());

    let meta = std::fs::metadata(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    let user_arg = format!("{}:{}", meta.uid(), meta.gid());

    chown_tls_output_dir(
        &tls_mount,
        &user_arg,
        docker,
        "docker openbao tls output chown",
        messages.error_openbao_tls_provision_failed(),
        messages,
    )?;

    let intermediate_cert = format!("/home/step/{CA_CERTS_DIR}/{CA_INTERMEDIATE_CERT_FILENAME}");
    let output_cert = format!("{TLS_OUTPUT_MOUNT}/server.crt");
    let output_key = format!("{TLS_OUTPUT_MOUNT}/server.key");
    let mut args: Vec<&str> = vec![
        "run",
        "--user",
        &user_arg,
        "--rm",
        "-v",
        &secrets_mount,
        "-v",
        &tls_mount,
        STEP_CA_HELPER_IMAGE,
        "step",
        "certificate",
        "create",
        "openbao.internal",
        &output_cert,
        &output_key,
        "--ca",
        &intermediate_cert,
        "--ca-key",
        "/home/step/secrets/intermediate_ca_key",
        "--ca-password-file",
        "/home/step/password.txt",
        "--no-password",
        "--insecure",
    ];
    // `step certificate create --san` accepts a single value and must
    // be repeated per SAN; comma-joining yields one literal SAN whose
    // DnsName is the joined string (e.g. "openbao.internal,localhost,
    // bootroot-openbao,172.17.0.1"), which fails hostname verification
    // for every individual name.  step also infers DNS vs IP from the
    // value shape, so passing IP literals via --san produces IP SANs.
    for san in sans {
        args.push("--san");
        args.push(san);
    }
    args.extend(["--not-after", OPENBAO_TLS_DEFAULT_NOT_AFTER, "--force"]);

    run_docker_with_exec(
        &args,
        "docker step certificate create (openbao tls)",
        docker,
        messages,
    )
    .with_context(|| messages.error_openbao_tls_provision_failed())?;

    match openbao_user {
        Some(user) => hand_key_to_user(
            &tls_dir,
            &tls_mount,
            &cert_path,
            &key_path,
            user,
            docker,
            OPENBAO_TLS_HANDOVER.key_chown_label,
            messages.error_openbao_tls_provision_failed(),
            messages,
        )?,
        None => set_openbao_readable_permissions(&cert_path, &key_path)?,
    }

    println!(
        "{}",
        messages.info_openbao_tls_provisioned(&cert_path.display().to_string())
    );
    Ok(())
}

/// Refuses to proceed when a TLS output directory (`openbao/tls`,
/// `bootroot-http01/tls`, `postgres/tls`) is itself a symlink, with the
/// refusal `refusal` renders for its path.
///
/// The bind-mount source is produced with `std::fs::canonicalize`, which
/// resolves the final component too, so a symlink planted at the output
/// directory would make both containers act on the link target instead:
/// the root helper would `chown -R` that target, and `step certificate
/// create` would write `server.{crt,key}` into it. `--no-dereference`
/// guards links found *inside* the mounted tree; it cannot guard a mount
/// root that was already resolved elsewhere. bootroot only ever creates
/// these paths as directories, so a symlink here is never a shape it
/// produces, and refusing it keeps the mount pinned to the directory
/// itself while still allowing legitimate symlinks anywhere above it (a
/// symlinked state directory, `/var` on macOS) to resolve as before.
pub(super) fn reject_symlinked_tls_output_dir(
    tls_dir: &Path,
    refusal: impl FnOnce(&str) -> String,
    messages: &Messages,
) -> Result<()> {
    // `symlink_metadata` does not follow the final component; a missing
    // path is the normal first-issuance case and is left to
    // `create_dir_all`.
    match std::fs::symlink_metadata(tls_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!(refusal(&tls_dir.display().to_string()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err)
            .with_context(|| messages.error_resolve_path_failed(&tls_dir.display().to_string())),
    }
}

/// Builds the `docker run` argv for the TLS output-directory chown.
///
/// Kept pure so tests can assert it mounts ONLY the TLS output
/// directory and uses `--no-dereference`, so `chown -R` never follows a
/// symlink out of that mount.  Mirrors `build_ownership_sweep_args` in
/// `crate::commands::infra`.
///
/// Serves the path-based mode, and the two output directories outside
/// `secrets/` (`openbao/tls`, `postgres/tls`) in every mode. A root run
/// over a `secrets/` another account owns starts no such container for
/// an output directory under `secrets/`: it gives the helper a
/// [`StepScratch`] instead.
fn build_tls_output_chown_args<'a>(
    mount: &'a str,
    user_arg: &'a str,
    image: &'a str,
) -> Vec<&'a str> {
    vec![
        "run",
        "--rm",
        // Intentional root: this container runs `chown`, NOT a `step`
        // subcommand.  Only root can re-own a directory a previous
        // root-running bootroot created, and only root can chown to an
        // arbitrary uid at all, so an in-process chown cannot do this job
        // when bootroot runs as the (non-root) secrets owner.
        "--user",
        "root",
        // Run `chown` directly instead of through the image's default
        // entrypoint, which would otherwise print a spurious "there is no
        // ca.json config file" warning: this container deliberately
        // mounts only the TLS output directory, not `/home/step`.
        "--entrypoint",
        "chown",
        "-v",
        mount,
        image,
        "-R",
        // Change the symlink itself rather than its referent, so the
        // chown never follows a link out of the mounted directory.
        "--no-dereference",
        user_arg,
        TLS_OUTPUT_MOUNT,
    ]
}

/// Builds the `docker run` argv that hands a TLS private key to the uid
/// of the server that reads it: `PostgreSQL`'s `<uid>:0` from
/// `BOOTROOT_POSTGRES_USER` or, unset, the image's `999:0`, and
/// `OpenBao`'s `<uid>:0` from `BOOTROOT_OPENBAO_USER`.
///
/// Kept pure so tests can assert it mounts ONLY the output directory and
/// uses `--no-dereference`, like the output-directory chown it mirrors.
/// `chown` keeps the `0600` mode. `key` is the container-side path under
/// [`TLS_OUTPUT_MOUNT`].
pub(super) fn build_tls_key_chown_args<'a>(
    mount: &'a str,
    owner: &'a str,
    key: &'a str,
    image: &'a str,
) -> Vec<&'a str> {
    vec![
        "run",
        "--rm",
        // Intentional root: only root can chown to an arbitrary uid.
        "--user",
        "root",
        // Run `chown` directly: the image's default entrypoint warns
        // about a `ca.json` this container deliberately does not mount.
        "--entrypoint",
        "chown",
        "-v",
        mount,
        image,
        "--no-dereference",
        owner,
        key,
    ]
}

/// Re-owns a TLS output directory and everything in it to `user_arg`
/// via a one-shot root container, so the `step` helper that runs next as
/// that same uid can write `server.{crt,key}` into it.
///
/// The directory is created by the host bootroot process and its files
/// are written inside the step container, so both freeze the owner of
/// the process that first created them, and nothing re-owns them before
/// the next issuance:
///
/// - `openbao/tls` is a sibling of `secrets/`, not a child, so the
///   secrets-ownership sweep never reaches it: once `secrets/` is
///   re-owned to a different uid, a re-issuance runs as the new uid
///   against a directory and files still owned by the old one and fails
///   with `permission denied` (issue #739).
/// - `bootroot-http01/tls` is inside `secrets/`, but an endpoint-enabled
///   `init` runs as root, creates it root-owned while writing the
///   responder override, and issues into it in the same run, before any
///   sweep; with `secrets/` owned by another user the write is refused
///   the same way (issue #1054).
/// - `postgres/tls` is a sibling of `secrets/` too, and a previous
///   issuance handed its key to the server's uid (the image's 999, or
///   the one `BOOTROOT_POSTGRES_USER` records), so `step` could not
///   overwrite it.
///
/// Reuses the image the `step certificate create` container runs in the
/// very next statement, so no extra image or pull is introduced.  The
/// chown is a no-op when ownership is already correct.
///
/// Serves the path-based mode, and `openbao/tls` and `postgres/tls`,
/// which are outside `secrets/`, in every mode. In rooted mode the
/// output directories under `secrets/` are not mounted at all: the
/// daemon resolves a mount source as root, so a source the owner of
/// `secrets/` can swap would turn this `chown -R` into a recursive
/// re-own of any host tree. [`StepScratch`] takes their place. `label` names the
/// docker command, and `failure` is the issuance error the chown's
/// failure is reported under: the chown is part of the issuance, so a
/// failure here has to name the step that failed and not just the docker
/// command.
pub(super) fn chown_tls_output_dir(
    tls_mount: &str,
    user_arg: &str,
    docker: &Path,
    label: &str,
    failure: &'static str,
    messages: &Messages,
) -> Result<()> {
    let args = build_tls_output_chown_args(tls_mount, user_arg, STEP_CA_HELPER_IMAGE);
    run_docker_with_exec(&args, label, docker, messages).context(failure)
}

/// Sets the modes of a TLS directory, its certificate and its key for a
/// server running as `user`, then hands the key to `<uid>:0`.
///
/// Called while the secrets-directory owner owns all three — after the
/// certificate write, or after the output-directory chown that precedes a
/// hand-over — so a non-root bootroot that owns `secrets/` may change the
/// modes; only the key chown needs the root helper, which mounts the TLS
/// directory alone. The directory is `0755` so the server's uid can
/// traverse it, the certificate `0644`, the key `0600`; group `0` grants
/// nothing at that mode and keeps the key out of any host group. A
/// certificate that is missing or not a regular file is left alone, since
/// `set_permissions` would follow a link out of the directory. `label`
/// names the key chown's docker command.
#[allow(clippy::too_many_arguments)] // Each is one concrete path or the failure to report.
fn hand_key_to_user(
    tls_dir: &Path,
    tls_mount: &str,
    cert_path: &Path,
    key_path: &Path,
    user: ContainerUser,
    docker: &Path,
    label: &str,
    failure: &'static str,
    messages: &Messages,
) -> Result<()> {
    set_mode(tls_dir, HANDED_OVER_TLS_DIR_MODE)?;
    if std::fs::symlink_metadata(cert_path).is_ok_and(|meta| meta.file_type().is_file()) {
        set_mode(cert_path, HANDED_OVER_TLS_CERT_MODE)?;
    }
    set_mode(key_path, HANDED_OVER_TLS_KEY_MODE)?;
    let owner = user.key_owner();
    let key = format!("{TLS_OUTPUT_MOUNT}/server.key");
    run_docker_with_exec(
        &build_tls_key_chown_args(tls_mount, &owner, &key, STEP_CA_HELPER_IMAGE),
        label,
        docker,
        messages,
    )
    .context(failure)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("Failed to set permissions on {}", path.display()))
}

/// What one server's TLS key hand-over acts on: the server whose recorded
/// user it reads, its TLS directory, certificate and key relative to the
/// compose directory, the docker command labels, and its own refusals.
pub(super) struct TlsKeyHandover {
    pub(super) server: UserServer,
    pub(super) tls_dir: &'static str,
    pub(super) cert_path: &'static str,
    pub(super) key_path: &'static str,
    pub(super) dir_chown_label: &'static str,
    pub(super) key_chown_label: &'static str,
    /// The refusal of a symlinked TLS directory.
    pub(super) symlink_refusal: fn(&Messages, &str) -> String,
    /// The refusal of a key that is not a regular file.
    pub(super) not_regular_file: fn(&Messages, &str) -> String,
    /// The error a failed helper container is reported under.
    pub(super) failure: fn(&Messages) -> &'static str,
}

/// Hands an existing TLS key to the uid the server's recorded user
/// (`BOOTROOT_OPENBAO_USER`, `BOOTROOT_POSTGRES_USER`) names, without
/// issuing a new certificate.
///
/// `infra install` runs this after its `.env` upsert, so adopting the
/// option on an installed stack, or changing the recorded value, does not
/// leave the server in front of a key its new uid cannot read. It runs
/// the steps an issuance runs after its certificate write, preceded by
/// the same output-directory chown to the secrets-directory owner, which
/// takes back a key a previous hand-over gave away. With no recorded
/// value, or no key on disk, it runs nothing.
///
/// # Errors
///
/// Returns an error when the recorded value is malformed (before any
/// docker command), when the TLS directory is a symlink, when the key is
/// not a regular file, when a helper container fails, or when a mode
/// cannot be set.
pub(super) fn hand_over_tls_key(
    spec: &TlsKeyHandover,
    compose_dir: &Path,
    secrets_dir: &Path,
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    let Some(user) = recorded_user(spec.server, compose_dir, messages)? else {
        return Ok(());
    };
    let tls_dir = compose_dir.join(spec.tls_dir);
    reject_symlinked_tls_output_dir(
        &tls_dir,
        |path| (spec.symlink_refusal)(messages, path),
        messages,
    )?;
    let cert_path = compose_dir.join(spec.cert_path);
    let key_path = compose_dir.join(spec.key_path);
    match std::fs::symlink_metadata(&key_path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => anyhow::bail!((spec.not_regular_file)(
            messages,
            &key_path.display().to_string()
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| {
                messages.error_resolve_path_failed(&key_path.display().to_string())
            });
        }
    }

    let tls_mount_root = std::fs::canonicalize(&tls_dir)
        .with_context(|| messages.error_resolve_path_failed(&tls_dir.display().to_string()))?;
    let tls_mount = format!("{}:{TLS_OUTPUT_MOUNT}", tls_mount_root.display());
    let meta = std::fs::metadata(secrets_dir)
        .with_context(|| messages.error_resolve_path_failed(&secrets_dir.display().to_string()))?;
    let user_arg = format!("{}:{}", meta.uid(), meta.gid());

    chown_tls_output_dir(
        &tls_mount,
        &user_arg,
        docker,
        spec.dir_chown_label,
        (spec.failure)(messages),
        messages,
    )?;
    hand_key_to_user(
        &tls_dir,
        &tls_mount,
        &cert_path,
        &key_path,
        user,
        docker,
        spec.key_chown_label,
        (spec.failure)(messages),
        messages,
    )
}

/// Hands an existing `OpenBao` TLS key to the uid `BOOTROOT_OPENBAO_USER`
/// records, without issuing a new certificate: [`hand_over_tls_key`] over
/// `openbao/tls`.
///
/// # Errors
///
/// As [`hand_over_tls_key`].
pub(crate) fn hand_over_openbao_tls_key(
    compose_dir: &Path,
    secrets_dir: &Path,
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    hand_over_tls_key(
        &OPENBAO_TLS_HANDOVER,
        compose_dir,
        secrets_dir,
        docker,
        messages,
    )
}

/// Sets cert + key to modes the `OpenBao` container can read, when
/// `BOOTROOT_OPENBAO_USER` is unset and the server runs as the image's
/// `openbao` user.  With the value set the key is handed to the server's
/// uid instead ([`hand_key_to_user`]).
///
/// `docker-compose.yml` mounts `./openbao` as `:ro`, so the `OpenBao`
/// image's standard entrypoint cannot chown its config dir to the
/// `openbao` user — the chown silently fails and the container then
/// fails to load the TLS material with `permission denied`.  The
/// `step` CLI writes the cert and key as the runner UID with mode
/// `0600`, which the `openbao` user inside the container can not
/// read.
///
/// Loosen the modes so the `openbao` user can read the files via the
/// "other" permission bits.  The cert is public (`0644`).  The key
/// is set to `0644` too because the openbao user is in neither the
/// runner's primary group nor any shared group, so `0640` would not
/// help.  The host is a single-tenant operator host (the only other
/// reader is root, who can read anything anyway); the key never
/// leaves this directory and is renewed on a 30-day cadence, so the
/// expanded read scope is acceptable in this deployment model.
fn set_openbao_readable_permissions(cert_path: &Path, key_path: &Path) -> Result<()> {
    std::fs::set_permissions(cert_path, std::fs::Permissions::from_mode(0o644))
        .with_context(|| format!("Failed to set permissions on {}", cert_path.display()))?;
    std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o644))
        .with_context(|| format!("Failed to set permissions on {}", key_path.display()))?;
    Ok(())
}

/// Publishes `openbao.hcl` by rename.
///
/// `OpenBao` reads this file at start and on `SIGHUP`, from inside a
/// container that may already be running when the enable/revert pair
/// below rewrites it. A truncating write let that read land on a
/// half-written HCL document, which `OpenBao` answers by refusing to
/// come up — the failure the operator sees is a container restart loop
/// with a parse error, not a write error from bootroot.
///
/// The directory is not flushed. Both callers regenerate the whole file
/// from a constant template plus the mount paths, so a crash that loses
/// the entry leaves the previous configuration in place and costs a
/// re-run of the `init` step that produced it.
///
/// The file has no mode of its own to assert: it is bind-mounted into
/// the `OpenBao` container and read by a process that is not the writing
/// operator, so it is neither narrowed nor widened here.
/// [`fs_util::StagedMode::PreserveOrUmask`] leaves an existing
/// `openbao.hcl` at whatever mode it carries and gives a fresh one what
/// the process umask would have given the truncating write this
/// replaced.
fn publish_openbao_hcl(path: &Path, content: &str, messages: &Messages) -> Result<()> {
    fs_util::atomic_replace_blocking(
        fs_util::Destination::operator_named(path),
        content.as_bytes(),
        fs_util::StagedMode::PreserveOrUmask,
    )
    .with_context(|| messages.error_openbao_hcl_write_failed())
}

/// Rewrites `openbao.hcl` to enable TLS on the API listener.
///
/// Replaces `tls_disable = 1` on the `:8200` listener with
/// `tls_cert_file` and `tls_key_file` pointing to the container
/// mount paths, and holds that listener to TLS 1.3 with the hybrid
/// post-quantum key exchange alone.  The telemetry listener on `:9101`
/// keeps plaintext; it is unauthenticated, so `metrics_on_loopback`, set
/// when `OpenBao` is bound off loopback, confines it to the container.
fn write_openbao_hcl_with_tls(
    compose_dir: &Path,
    metrics_on_loopback: bool,
    messages: &Messages,
) -> Result<()> {
    let hcl_path = compose_dir.join(OPENBAO_HCL_PATH);
    let metrics_address = if metrics_on_loopback {
        OPENBAO_METRICS_LOOPBACK_ADDRESS
    } else {
        OPENBAO_METRICS_ADDRESS
    };
    // The `audit` stanza must match the canonical openbao/openbao.hcl shipped
    // with the repo: the `stdout` device, which audits to the container log.
    // OpenBao >= 2.5 requires audit devices to be declared in the server
    // configuration rather than enabled via the API, and `init` verifies
    // that a file audit backend is present (see
    // `OpenBaoClient::verify_audit_file`). Where the audit override applies,
    // `sync_openbao_audit_device` switches the stanza to the store-backed
    // `file` device afterwards.
    let content = format!(
        r#"storage "raft" {{
  path    = "/openbao/raft"
  node_id = "openbao"
}}

cluster_addr = "https://127.0.0.1:8201"
api_addr     = "https://127.0.0.1:8200"

listener "tcp" {{
  address = "0.0.0.0:8200"
  # Keep this line, and keep it on loopback. The cluster listener accepts
  # classical key exchange and TLS 1.2, and OpenBao has no setting for either.
  # Without this line it listens on this listener's own host, next port up.
  cluster_address = "127.0.0.1:8201"
  tls_cert_file = "{OPENBAO_TLS_CONTAINER_CERT_PATH}"
  tls_key_file  = "{OPENBAO_TLS_CONTAINER_KEY_PATH}"
  tls_min_version              = "tls13"
  tls_key_exchange_preferences = ["X25519MLKEM768"]
  telemetry {{
    disallow_metrics = true
  }}
}}

listener "tcp" {{
  address = "{metrics_address}"
  # Keep this line, and keep it on loopback. The cluster listener accepts
  # classical key exchange and TLS 1.2, and OpenBao has no setting for either.
  # Without this line it listens on this listener's own host, next port up.
  cluster_address = "127.0.0.1:9102"
  tls_disable = 1
  telemetry {{
    metrics_only = true
    unauthenticated_metrics_access = true
  }}
}}

telemetry {{
  prometheus_retention_time = "30s"
  disable_hostname = true
}}

audit {{
  type = "file"
  path = "stdout"
  options {{
    file_path = "stdout"
  }}
}}

ui = true
"#,
    );

    publish_openbao_hcl(&hcl_path, &content, messages)?;

    println!("{}", messages.info_openbao_hcl_tls_written());
    Ok(())
}

/// Rewrites `openbao.hcl` for the TLS recreate `init` runs, with the
/// audit device that recreate's mounts need.
///
/// [`write_openbao_hcl_with_tls`] renders the canonical `stdout` device;
/// when the recreate carries the audit override, passed as
/// `audit_override`, [`sync_openbao_audit_device`] then switches it to
/// the store-backed `file` device.  `metrics_on_loopback` is the recorded
/// bind intent; see [`write_openbao_hcl_with_tls`].
pub(in crate::commands::init) fn write_openbao_hcl_for_tls_recreate(
    compose_dir: &Path,
    metrics_on_loopback: bool,
    audit_override: Option<&Path>,
    messages: &Messages,
) -> Result<()> {
    write_openbao_hcl_with_tls(compose_dir, metrics_on_loopback, messages)?;
    sync_openbao_audit_device(
        compose_dir,
        OpenBaoAuditDevice::for_audit_override(audit_override.is_some()),
        messages,
    )
}

/// Builds the SANs list for the `OpenBao` TLS certificate.
///
/// Always includes `openbao.internal`, `localhost` and
/// `openbao_container` — the install's own container name, which is the
/// server's in-network DNS name and therefore has to validate.  When a
/// bind address is configured, its IP component is added as well.  When
/// an advertise address is provided (wildcard bind), its IP is included
/// so that remote nodes connecting via the advertised endpoint pass
/// hostname verification.
pub(in crate::commands::init) fn build_openbao_tls_sans(
    bind_addr: &str,
    advertise_addr: Option<&str>,
    openbao_container: &str,
) -> Vec<String> {
    let mut sans = vec![
        "openbao.internal".to_string(),
        "localhost".to_string(),
        openbao_container.to_string(),
    ];

    if let Some((ip_raw, _port)) = bind_addr.rsplit_once(':') {
        let ip = ip_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(ip_raw);
        if !ip.is_empty() && ip != "0.0.0.0" && ip != "::" && ip != "::0" {
            sans.push(ip.to_string());
        }
        if ip == "0.0.0.0" {
            sans.push("127.0.0.1".to_string());
        } else if ip == "::" || ip == "::0" {
            sans.push("::1".to_string());
            sans.push("127.0.0.1".to_string());
        }
    }

    if let Some(addr) = advertise_addr
        && let Some((ip_raw, _port)) = addr.rsplit_once(':')
    {
        let ip = ip_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(ip_raw);
        if !ip.is_empty() && !sans.contains(&ip.to_string()) {
            sans.push(ip.to_string());
        }
    }

    sans
}

/// Records the `OpenBao` TLS certificate in `StateFile::infra_certs`.
///
/// Stores the computed `sans` so that `reissue_openbao_tls_cert` can
/// reproduce the same SANs (including the bind-address IP) on renewal.
pub(in crate::commands::init) fn record_openbao_infra_cert(
    state: &mut StateFile,
    compose_dir: &Path,
    sans: Vec<String>,
    openbao_container: &str,
) {
    let cert_path = compose_dir.join(OPENBAO_TLS_CERT_PATH);
    let key_path = compose_dir.join(OPENBAO_TLS_KEY_PATH);

    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();

    let entry = InfraCertEntry {
        cert_path,
        key_path,
        sans,
        renew_before: OPENBAO_TLS_DEFAULT_RENEW_BEFORE.to_string(),
        // SIGHUP reloads the listener cert in place; a restart would bring
        // the container back sealed (Shamir seal, in-memory master key)
        // and the rotate path never unseals. See issue #727.
        reload_strategy: ReloadStrategy::ContainerSignal {
            container_name: openbao_container.to_string(),
            signal: "SIGHUP".to_string(),
        },
        issued_at: Some(now),
        expires_at: None,
    };

    state
        .infra_certs
        .insert(OPENBAO_INFRA_CERT_KEY.to_string(), entry);
}

/// Restores `openbao.hcl` to the default plaintext form with
/// `tls_disable = 1` on the API listener.
///
/// Called when a loopback reinstall clears a previous non-loopback
/// bind intent, ensuring `OpenBao` no longer expects TLS certificates
/// that are no longer being issued or renewed.
pub(crate) fn write_openbao_hcl_plaintext(compose_dir: &Path, messages: &Messages) -> Result<()> {
    let hcl_path = compose_dir.join(OPENBAO_HCL_PATH);
    if !hcl_path.exists() {
        return Ok(());
    }
    // The `audit` stanza must match the canonical openbao/openbao.hcl shipped
    // with the repo: the `stdout` device, which audits to the container log.
    // OpenBao >= 2.5 requires audit devices to be declared in the server
    // configuration rather than enabled via the API, and `init` verifies
    // that a file audit backend is present (see
    // `OpenBaoClient::verify_audit_file`). Where the audit override applies,
    // `sync_openbao_audit_device` switches the stanza to the store-backed
    // `file` device afterwards.
    let content = r#"storage "raft" {
  path    = "/openbao/raft"
  node_id = "openbao"
}

cluster_addr = "https://127.0.0.1:8201"
api_addr     = "http://127.0.0.1:8200"

listener "tcp" {
  address = "0.0.0.0:8200"
  # Keep this line, and keep it on loopback. The cluster listener accepts
  # classical key exchange and TLS 1.2, and OpenBao has no setting for either.
  # Without this line it listens on this listener's own host, next port up.
  cluster_address = "127.0.0.1:8201"
  tls_disable = 1
  telemetry {
    disallow_metrics = true
  }
}

listener "tcp" {
  address = "0.0.0.0:9101"
  # Keep this line, and keep it on loopback. The cluster listener accepts
  # classical key exchange and TLS 1.2, and OpenBao has no setting for either.
  # Without this line it listens on this listener's own host, next port up.
  cluster_address = "127.0.0.1:9102"
  tls_disable = 1
  telemetry {
    metrics_only = true
    unauthenticated_metrics_access = true
  }
}

telemetry {
  prometheus_retention_time = "30s"
  disable_hostname = true
}

audit {
  type = "file"
  path = "stdout"
  options {
    file_path = "stdout"
  }
}

ui = true
"#;

    publish_openbao_hcl(&hcl_path, content, messages)?;

    println!("{}", messages.info_openbao_hcl_tls_reverted());
    Ok(())
}

/// An audit device the `audit` stanza of `openbao.hcl` can declare.
///
/// `OpenBao` keeps each declared device's options in its audit table and
/// refuses to unseal when the configuration changes an existing device's
/// options, so the two destinations are two devices at two paths rather
/// than one device whose `file_path` moves. A switch disables one and
/// enables the other at the next unseal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenBaoAuditDevice {
    /// `path = "stdout"`, `file_path = "stdout"`: audits to the
    /// container's standard output, retained by the Docker logging
    /// driver. Used whenever `OpenBao` runs without the audit override.
    Stdout,
    /// `path = "file"`, `file_path = "/openbao/audit/audit.log"`: audits
    /// to the registrar endpoint's audit store, which the audit override
    /// bind-mounts at `/openbao/audit`. Used exactly when the Compose
    /// invocation that creates the container includes that override.
    StoreFile,
}

impl OpenBaoAuditDevice {
    /// Returns the device a Compose invocation needs: the store-backed
    /// file device when it includes the audit override, the `stdout`
    /// device otherwise.
    #[must_use]
    pub(crate) fn for_audit_override(override_applied: bool) -> Self {
        if override_applied {
            Self::StoreFile
        } else {
            Self::Stdout
        }
    }

    /// The device's mount path, its `path` attribute.
    fn mount_path(self) -> &'static str {
        match self {
            Self::Stdout => OPENBAO_AUDIT_STDOUT,
            Self::StoreFile => OPENBAO_AUDIT_STORE_MOUNT_PATH,
        }
    }

    /// The device's `file_path` option.
    fn file_path(self) -> &'static str {
        match self {
            Self::Stdout => OPENBAO_AUDIT_STDOUT,
            Self::StoreFile => OPENBAO_AUDIT_STORE_FILE_PATH,
        }
    }

    /// Returns the device a `path` / `file_path` pair declares, if it is
    /// one of the two.
    fn from_pair(mount_path: &str, file_path: &str) -> Option<Self> {
        [Self::Stdout, Self::StoreFile]
            .into_iter()
            .find(|device| device.mount_path() == mount_path && device.file_path() == file_path)
    }
}

/// Where the attributes [`sync_openbao_audit_device`] rewrites sit in
/// `openbao.hcl`.
struct AuditStanzaLines {
    path_line: usize,
    file_path_line: usize,
    device: OpenBaoAuditDevice,
}

/// Splits `key = "value"` into its key and unquoted value.
///
/// Returns `None` for a line that is not a single attribute with a
/// plain quoted string value.
fn hcl_string_attribute(active: &str) -> Option<(&str, &str)> {
    let (key, value) = active.split_once('=')?;
    let inner = value.trim().strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') {
        return None;
    }
    Some((key.trim(), inner))
}

/// The active text of one HCL line, with its comments removed.
struct ActiveHclLine {
    text: String,
    /// Whether any part of the line sat inside a `/* ... */` comment.
    touches_block_comment: bool,
}

/// Removes the comments from `line`, continuing a `/* ... */` comment
/// that an earlier line opened when `in_block_comment` is set.
///
/// HCL treats a block comment as whitespace, so each one becomes a
/// single space; `#` and `//` end the line's active text. Comment
/// markers inside a quoted string are part of the string.
fn strip_hcl_comments(line: &str, in_block_comment: &mut bool) -> ActiveHclLine {
    let mut text = String::with_capacity(line.len());
    let mut touches_block_comment = *in_block_comment;
    let mut in_quote = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if *in_block_comment {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                *in_block_comment = false;
                text.push(' ');
            }
            continue;
        }
        if in_quote {
            text.push(c);
            match c {
                '\\' => {
                    if let Some(escaped) = chars.next() {
                        text.push(escaped);
                    }
                }
                '"' => in_quote = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => {
                in_quote = true;
                text.push(c);
            }
            '#' => break,
            '/' if chars.peek() == Some(&'/') => break,
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                *in_block_comment = true;
                touches_block_comment = true;
            }
            _ => text.push(c),
        }
    }
    ActiveHclLine {
        text,
        touches_block_comment,
    }
}

/// Locates the single `audit` stanza of `lines` and its `path` and
/// `file_path` lines.
///
/// Returns `None` unless the content holds exactly one top-level
/// `audit` stanza with exactly one `path` attribute directly inside it
/// and exactly one `file_path` attribute anywhere inside it, each on a
/// line of its own with no `/* ... */` comment on it, and the two
/// values form one of the two devices. Commented-out text, line or
/// block, is not part of the stanza.
fn locate_audit_stanza(lines: &[&str]) -> Option<AuditStanzaLines> {
    let mut depth: usize = 0;
    let mut stanzas = 0usize;
    let mut in_audit = false;
    let mut in_block_comment = false;
    let mut path_lines: Vec<(usize, String)> = Vec::new();
    let mut file_path_lines: Vec<(usize, String)> = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let stripped = strip_hcl_comments(line, &mut in_block_comment);
        let active = stripped.text.trim();
        // A rewritten line's value is located on the raw line, which a
        // block comment on it would confuse; such a line declares no
        // value the sync can rewrite.
        let value_of = |attribute: Option<(&str, &str)>| {
            if stripped.touches_block_comment {
                String::new()
            } else {
                attribute.map_or_else(String::new, |(_, value)| value.to_string())
            }
        };
        if depth == 0 {
            let rest = active.strip_prefix("audit");
            if rest.is_some_and(|rest| {
                let rest = rest.trim_start();
                rest.starts_with('{') || rest.starts_with('"')
            }) {
                stanzas += 1;
                in_audit = true;
            }
        } else if in_audit {
            let attribute = hcl_string_attribute(active);
            let key = active.split_once('=').map(|(key, _)| key.trim());
            if key == Some("path") {
                // Directly inside the stanza only; a nested block's own
                // `path` would not be the device's mount path.
                if depth == 1 {
                    path_lines.push((index, value_of(attribute)));
                }
            } else if key == Some("file_path") {
                file_path_lines.push((index, value_of(attribute)));
            }
        }
        for byte in active.bytes() {
            match byte {
                b'{' => depth += 1,
                b'}' => depth = depth.checked_sub(1)?,
                _ => {}
            }
        }
        if depth == 0 {
            in_audit = false;
        }
    }
    if stanzas != 1 || depth != 0 || in_block_comment {
        return None;
    }
    let [(path_line, mount_path)] = path_lines.as_slice() else {
        return None;
    };
    let [(file_path_line, file_path)] = file_path_lines.as_slice() else {
        return None;
    };
    Some(AuditStanzaLines {
        path_line: *path_line,
        file_path_line: *file_path_line,
        device: OpenBaoAuditDevice::from_pair(mount_path, file_path)?,
    })
}

/// Replaces the quoted value of the attribute on `line`, keeping its
/// indentation, spacing and any trailing comment.
fn replace_attribute_value(line: &str, value: &str) -> Option<String> {
    let equals = line.find('=')?;
    let open = equals + 1 + line.get(equals + 1..)?.find('"')?;
    let close = open + 1 + line.get(open + 1..)?.find('"')?;
    Some(format!(
        "{}\"{value}\"{}",
        line.get(..open)?,
        line.get(close + 1..)?
    ))
}

/// Sets the audit stanza of `<compose_dir>/openbao/openbao.hcl` to
/// `device`.
///
/// Every bootroot path that brings up or recreates the `openbao` service
/// calls this first, so the device always matches the mounts that
/// invocation creates the container with: the store-backed file device
/// would otherwise start with no `/openbao/audit`, fail post-unseal
/// setup and leave `OpenBao` sealed.
///
/// Only the values of the stanza's `path` line and its `file_path` line
/// are rewritten. A stanza that already declares `device` is left
/// unwritten, so the file's inode and mtime do not change. An absent
/// `openbao.hcl` is not an error, the same as
/// [`write_openbao_hcl_plaintext`].
///
/// # Errors
///
/// Returns an error, before writing anything, when the file does not
/// hold exactly one audit stanza whose `path` and `file_path` lines
/// declare one of the two devices — for example after a hand edit — or
/// when reading or publishing the file fails.
pub(crate) fn sync_openbao_audit_device(
    compose_dir: &Path,
    device: OpenBaoAuditDevice,
    messages: &Messages,
) -> Result<()> {
    let hcl_path = compose_dir.join(OPENBAO_HCL_PATH);
    if !hcl_path.exists() {
        return Ok(());
    }
    let display = hcl_path.display().to_string();
    let content = std::fs::read_to_string(&hcl_path)
        .with_context(|| messages.error_read_file_failed(&display))?;
    let unrecognized =
        || anyhow::anyhow!(messages.error_openbao_hcl_audit_stanza_unrecognized(&display));
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let stanza = locate_audit_stanza(&lines).ok_or_else(unrecognized)?;
    if stanza.device == device {
        return Ok(());
    }
    let mut rewritten = String::with_capacity(content.len());
    for (index, line) in lines.iter().enumerate() {
        let value = if index == stanza.path_line {
            Some(device.mount_path())
        } else if index == stanza.file_path_line {
            Some(device.file_path())
        } else {
            None
        };
        match value {
            Some(value) => {
                let replaced = replace_attribute_value(line, value).ok_or_else(unrecognized)?;
                rewritten.push_str(&replaced);
            }
            None => rewritten.push_str(line),
        }
    }
    publish_openbao_hcl(&hcl_path, &rewritten, messages)?;
    println!(
        "{}",
        messages.info_openbao_audit_device_set(device.mount_path(), &display)
    );
    Ok(())
}

/// Re-issues an existing `OpenBao` infrastructure certificate.
///
/// Used by the rotation pipeline to renew the cert before expiry.
pub(crate) fn reissue_openbao_tls_cert(
    compose_dir: &Path,
    secrets_dir: &Path,
    entry: &InfraCertEntry,
    openbao_container: &str,
    docker: &Path,
    messages: &Messages,
) -> Result<()> {
    let san_refs: Vec<&str> = entry.sans.iter().map(String::as_str).collect();
    let sans = if san_refs.is_empty() {
        vec!["openbao.internal", "localhost", openbao_container]
    } else {
        san_refs
    };
    issue_openbao_tls_cert(compose_dir, secrets_dir, &sans, docker, messages)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    use super::super::test_support::{
        write_self_contained_fake_docker, write_self_contained_fake_docker_exiting,
    };
    use super::*;

    /// The `OpenBao` container name a default install renders.
    const DEFAULT_OPENBAO_CONTAINER: &str = "bootroot-openbao";

    #[test]
    fn build_sans_includes_specific_ip() {
        let sans = build_openbao_tls_sans("192.168.1.10:8200", None, DEFAULT_OPENBAO_CONTAINER);
        assert!(sans.contains(&"openbao.internal".to_string()));
        assert!(sans.contains(&"localhost".to_string()));
        assert!(sans.contains(&DEFAULT_OPENBAO_CONTAINER.to_string()));
        assert!(sans.contains(&"192.168.1.10".to_string()));
    }

    /// The `OpenBao` server certificate has to validate for the DNS name
    /// its own container answers to inside the compose network.
    #[test]
    fn build_sans_carry_the_instance_container_name() {
        let sans = build_openbao_tls_sans("192.168.1.10:8200", None, "insight-openbao");
        assert!(sans.contains(&"insight-openbao".to_string()));
        assert!(
            !sans.contains(&DEFAULT_OPENBAO_CONTAINER.to_string()),
            "a non-default instance must not carry the default container name: {sans:?}"
        );
        // The names that are not container names are untouched.
        assert!(sans.contains(&"openbao.internal".to_string()));
        assert!(sans.contains(&"localhost".to_string()));
    }

    /// The renewal path has its own SAN fallback, reached when the
    /// recorded entry carries none; it must scope the container name too.
    #[test]
    fn reissue_falls_back_to_instance_scoped_sans() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);

        let compose_dir = dir.path().join("compose");
        let secrets_dir = dir.path().join("secrets");
        fs::create_dir_all(&secrets_dir).unwrap();
        let tls_dir = compose_dir.join("openbao").join("tls");
        fs::create_dir_all(&tls_dir).unwrap();
        fs::write(tls_dir.join("server.crt"), "cert").unwrap();
        fs::write(tls_dir.join("server.key"), "key").unwrap();

        let entry = InfraCertEntry {
            cert_path: tls_dir.join("server.crt"),
            key_path: tls_dir.join("server.key"),
            sans: Vec::new(),
            renew_before: OPENBAO_TLS_DEFAULT_RENEW_BEFORE.to_string(),
            reload_strategy: ReloadStrategy::ContainerSignal {
                container_name: "insight-openbao".to_string(),
                signal: "SIGHUP".to_string(),
            },
            issued_at: None,
            expires_at: None,
        };

        let messages = crate::i18n::test_messages();

        reissue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &entry,
            "insight-openbao",
            &fake,
            &messages,
        )
        .expect("re-issuance must succeed against the fake docker");

        let log = fs::read_to_string(&args_log).unwrap_or_default();
        assert!(
            log.contains("--san insight-openbao"),
            "the fallback SAN list must name the instance's container, got: {log}"
        );
        assert!(
            !log.contains(&format!("--san {DEFAULT_OPENBAO_CONTAINER}")),
            "the fallback must not carry the default container name, got: {log}"
        );
    }

    #[test]
    fn build_sans_wildcard_adds_loopback() {
        let sans = build_openbao_tls_sans("0.0.0.0:8200", None, DEFAULT_OPENBAO_CONTAINER);
        assert!(sans.contains(&"127.0.0.1".to_string()));
        assert!(!sans.contains(&"0.0.0.0".to_string()));
    }

    #[test]
    fn build_sans_ipv6_specific() {
        let sans = build_openbao_tls_sans("[fd12::1]:8200", None, DEFAULT_OPENBAO_CONTAINER);
        assert!(sans.contains(&"fd12::1".to_string()));
    }

    #[test]
    fn build_sans_ipv6_wildcard() {
        let sans = build_openbao_tls_sans("[::]:8200", None, DEFAULT_OPENBAO_CONTAINER);
        assert!(
            sans.contains(&"::1".to_string()),
            "IPv6 wildcard must include IPv6 loopback"
        );
        assert!(
            sans.contains(&"127.0.0.1".to_string()),
            "IPv6 wildcard must also include IPv4 loopback for dual-stack"
        );
        assert!(!sans.contains(&"::".to_string()));
    }

    #[test]
    fn build_sans_ipv6_zero_wildcard() {
        let sans = build_openbao_tls_sans("[::0]:8200", None, DEFAULT_OPENBAO_CONTAINER);
        assert!(
            sans.contains(&"::1".to_string()),
            "[::0] wildcard must include IPv6 loopback"
        );
        assert!(
            sans.contains(&"127.0.0.1".to_string()),
            "[::0] wildcard must also include IPv4 loopback for dual-stack"
        );
        assert!(!sans.contains(&"::0".to_string()));
    }

    #[test]
    fn build_sans_wildcard_with_advertise_addr() {
        let sans = build_openbao_tls_sans(
            "0.0.0.0:8200",
            Some("192.168.1.10:8200"),
            DEFAULT_OPENBAO_CONTAINER,
        );
        assert!(
            sans.contains(&"127.0.0.1".to_string()),
            "wildcard must include loopback"
        );
        assert!(
            sans.contains(&"192.168.1.10".to_string()),
            "advertise IP must be in SANs for remote hostname verification"
        );
        assert!(!sans.contains(&"0.0.0.0".to_string()));
    }

    #[test]
    fn build_sans_wildcard_with_ipv6_advertise_addr() {
        let sans = build_openbao_tls_sans(
            "[::]:8200",
            Some("[fd12::1]:8200"),
            DEFAULT_OPENBAO_CONTAINER,
        );
        assert!(sans.contains(&"::1".to_string()));
        assert!(sans.contains(&"127.0.0.1".to_string()));
        assert!(
            sans.contains(&"fd12::1".to_string()),
            "IPv6 advertise IP must be in SANs"
        );
    }

    #[test]
    fn build_sans_advertise_addr_not_duplicated() {
        let sans = build_openbao_tls_sans(
            "192.168.1.10:8200",
            Some("192.168.1.10:8200"),
            DEFAULT_OPENBAO_CONTAINER,
        );
        let count = sans.iter().filter(|s| *s == "192.168.1.10").count();
        assert_eq!(count, 1, "advertise IP must not be duplicated");
    }

    #[test]
    fn record_openbao_infra_cert_inserts_entry() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = StateFile {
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
        let sans = vec!["openbao.internal".to_string(), "localhost".to_string()];
        record_openbao_infra_cert(&mut state, dir.path(), sans, "insight-openbao");
        assert!(state.infra_certs.contains_key(OPENBAO_INFRA_CERT_KEY));
        let entry = &state.infra_certs[OPENBAO_INFRA_CERT_KEY];
        assert_eq!(
            entry.reload_strategy,
            ReloadStrategy::ContainerSignal {
                container_name: "insight-openbao".to_string(),
                signal: "SIGHUP".to_string(),
            }
        );
        assert!(entry.issued_at.is_some());
    }

    #[test]
    fn write_openbao_hcl_with_tls_creates_valid_hcl() {
        let dir = tempfile::tempdir().unwrap();
        let openbao_dir = dir.path().join("openbao");
        std::fs::create_dir_all(&openbao_dir).unwrap();
        let messages = crate::i18n::test_messages();
        write_openbao_hcl_with_tls(dir.path(), false, &messages).unwrap();
        let content = std::fs::read_to_string(dir.path().join(OPENBAO_HCL_PATH)).unwrap();
        assert!(content.contains("tls_cert_file"));
        assert!(content.contains("tls_key_file"));
        // API listener on :8200 must not have tls_disable.
        assert!(content.contains("address = \"0.0.0.0:8200\""));
        let api_block_start = content.find("address = \"0.0.0.0:8200\"").unwrap();
        let api_block = &content[..api_block_start + 200];
        assert!(!api_block.contains("tls_disable"));
        // Telemetry listener should still have tls_disable.
        assert!(content.contains("tls_disable = 1"));
        // File audit backend must be declared so init's
        // `verify_audit_file` succeeds after the TLS rewrite.
        assert!(content.contains("audit {"));
        assert!(content.contains("type = \"file\""));
        assert!(content.contains("file_path = \"stdout\""));
        assert_raft_config(&content, "https://127.0.0.1:8200");
    }

    /// The listener block of `content` whose `address` is `address`.
    fn listener_block<'a>(content: &'a str, address: &str) -> &'a str {
        content
            .split("listener \"tcp\"")
            .find(|block| block.contains(&format!("address = \"{address}\"\n")))
            .unwrap_or_else(|| panic!("no listener on {address}: {content}"))
    }

    const TLS_MIN_VERSION_LINE: &str = "tls_min_version              = \"tls13\"";
    const TLS_KX_PREFERENCES_LINE: &str = "tls_key_exchange_preferences = [\"X25519MLKEM768\"]";

    /// The API listener alone is held to TLS 1.3 with the hybrid group, and
    /// the metrics listener's address follows the bind. Its `cluster_address`
    /// does not move.
    #[test]
    fn write_openbao_hcl_with_tls_restricts_the_api_listener_only() {
        for (bind, metrics_address) in [(false, "0.0.0.0:9101"), (true, "127.0.0.1:9101")] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("openbao")).unwrap();
            let messages = crate::i18n::test_messages();
            write_openbao_hcl_with_tls(dir.path(), bind, &messages).unwrap();
            let content = std::fs::read_to_string(dir.path().join(OPENBAO_HCL_PATH)).unwrap();

            let api = listener_block(&content, "0.0.0.0:8200");
            assert!(api.contains(TLS_MIN_VERSION_LINE), "{content}");
            assert!(api.contains(TLS_KX_PREFERENCES_LINE), "{content}");
            assert_eq!(content.matches("tls_min_version").count(), 1, "{content}");
            assert_eq!(
                content.matches("tls_key_exchange_preferences").count(),
                1,
                "{content}"
            );

            let metrics = listener_block(&content, metrics_address);
            assert!(
                metrics.contains("cluster_address = \"127.0.0.1:9102\"\n"),
                "{content}"
            );
            assert!(metrics.contains("metrics_only = true"), "{content}");
        }
    }

    /// `metrics_on_loopback` reaches the writer through the recreate path.
    #[test]
    fn write_openbao_hcl_for_tls_recreate_carries_the_metrics_address() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("openbao")).unwrap();
        let messages = crate::i18n::test_messages();
        write_openbao_hcl_for_tls_recreate(dir.path(), true, None, &messages).unwrap();
        let content = std::fs::read_to_string(dir.path().join(OPENBAO_HCL_PATH)).unwrap();
        listener_block(&content, "127.0.0.1:9101");
        assert!(!content.contains("0.0.0.0:9101"), "{content}");
    }

    /// The plaintext writer and the shipped config have no TLS to restrict,
    /// and keep their metrics listener on every interface.
    #[test]
    fn plaintext_configs_carry_no_tls_restriction() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("openbao")).unwrap();
        std::fs::write(dir.path().join(OPENBAO_HCL_PATH), "").unwrap();
        let messages = crate::i18n::test_messages();
        write_openbao_hcl_plaintext(dir.path(), &messages).unwrap();
        let written = std::fs::read_to_string(dir.path().join(OPENBAO_HCL_PATH)).unwrap();
        for content in [
            written.as_str(),
            include_str!("../../../../openbao/openbao.hcl"),
        ] {
            assert!(!content.contains("tls_min_version"), "{content}");
            assert!(
                !content.contains("tls_key_exchange_preferences"),
                "{content}"
            );
            listener_block(content, "0.0.0.0:9101");
        }
    }

    /// The bootroot-internal registrar credential authenticates at
    /// `auth/cert`, which validates the presented chain against its own
    /// trusted entry. The *listener* therefore stays as it is: a TLS
    /// listener already requests client certificates by default, and
    /// requiring or forbidding them here would break the
    /// certificate-less `AppRole` agents and every token-authenticated
    /// command against the same port.
    #[test]
    fn the_tls_listener_introduces_no_client_certificate_option() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("openbao")).unwrap();
        let messages = crate::i18n::test_messages();
        write_openbao_hcl_with_tls(dir.path(), false, &messages).unwrap();
        let content = std::fs::read_to_string(dir.path().join(OPENBAO_HCL_PATH)).unwrap();
        for option in [
            "tls_client_ca_file",
            "tls_require_and_verify_client_cert",
            "tls_disable_client_certs",
        ] {
            assert!(!content.contains(option), "{option} must not be set");
        }
    }

    #[test]
    fn write_openbao_hcl_plaintext_restores_tls_disable() {
        let dir = tempfile::tempdir().unwrap();
        let openbao_dir = dir.path().join("openbao");
        std::fs::create_dir_all(&openbao_dir).unwrap();
        let messages = crate::i18n::test_messages();
        // Start with TLS-enabled HCL.
        write_openbao_hcl_with_tls(dir.path(), false, &messages).unwrap();
        // Restore plaintext.
        write_openbao_hcl_plaintext(dir.path(), &messages).unwrap();
        let content = std::fs::read_to_string(dir.path().join(OPENBAO_HCL_PATH)).unwrap();
        assert!(
            !content.contains("tls_cert_file"),
            "plaintext HCL must not contain tls_cert_file"
        );
        // Both listeners must have tls_disable = 1.
        let tls_disable_count = content.matches("tls_disable = 1").count();
        assert_eq!(
            tls_disable_count, 2,
            "both listeners must have tls_disable = 1"
        );
        // Plaintext rewrite must preserve the file audit backend so init
        // can run after a subsequent `--openbao-bind` reinstall cycle.
        assert!(content.contains("audit {"));
        assert!(content.contains("type = \"file\""));
        assert!(content.contains("file_path = \"stdout\""));
        assert_raft_config(&content, "http://127.0.0.1:8200");
    }

    /// `init` bootstraps Raft on the shipped file, then may rewrite it with
    /// either writer and recreate the container. A node whose configured id
    /// differs from the one recorded at bootstrap cannot become leader, so
    /// all three configs must carry the same storage block.
    #[test]
    fn the_shipped_file_and_both_writers_carry_the_same_storage_block() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("openbao")).unwrap();
        let messages = crate::i18n::test_messages();
        let hcl_path = dir.path().join(OPENBAO_HCL_PATH);

        write_openbao_hcl_with_tls(dir.path(), false, &messages).unwrap();
        let tls = std::fs::read_to_string(&hcl_path).unwrap();
        write_openbao_hcl_plaintext(dir.path(), &messages).unwrap();
        let plaintext = std::fs::read_to_string(&hcl_path).unwrap();
        let shipped = canonical_hcl();

        assert_raft_config(&shipped, "http://127.0.0.1:8200");
        assert_eq!(storage_block(&tls), storage_block(&shipped));
        assert_eq!(storage_block(&plaintext), storage_block(&shipped));
    }

    /// The chown container must mount ONLY the `openbao/tls` directory and
    /// chown with `--no-dereference` so it never follows a symlink out of
    /// the mount.  It is deliberately the one root container on this path.
    #[test]
    fn build_tls_output_chown_args_scoped_and_no_symlink_following() {
        let mount = "/host/bootroot/openbao/tls:/output";
        let args = build_tls_output_chown_args(mount, "100:1000", STEP_CA_HELPER_IMAGE);
        let image_pos = args
            .iter()
            .position(|a| *a == STEP_CA_HELPER_IMAGE)
            .expect("image");

        // Exactly one bind mount, and it is the TLS output directory.
        let mounts: Vec<&&str> = args
            .iter()
            .zip(args.iter().skip(1))
            .filter_map(|(a, b)| (*a == "-v").then_some(b))
            .collect();
        assert_eq!(mounts, vec![&mount]);
        assert!(
            !args
                .iter()
                .any(|a| a.contains(":/home/step") || a.contains(":/secrets") || *a == "/"),
            "nothing above openbao/tls is reachable from inside the container"
        );

        // The chown overrides the image entrypoint so it runs `chown`
        // directly, never the step-ca init path that would warn about a
        // missing ca.json under the (deliberately unmounted) /home/step.
        let ep_pos = args
            .iter()
            .position(|a| *a == "--entrypoint")
            .expect("--entrypoint");
        assert_eq!(args.get(ep_pos + 1), Some(&"chown"));
        assert!(ep_pos < image_pos, "--entrypoint precedes the image");

        // chown recurses but does not dereference symlinks.
        assert!(args.contains(&"-R"));
        assert!(args.contains(&"--no-dereference"));

        // The ownership is the resolved secrets owner, never a fixed uid.
        assert!(args.contains(&"100:1000"));

        // Only root can chown to an arbitrary uid.
        let user_pos = args.iter().position(|a| *a == "--user").expect("--user");
        assert_eq!(args.get(user_pos + 1), Some(&"root"));

        // The chown target is the container-side mount point, nothing
        // outside it.
        assert_eq!(args.last(), Some(&TLS_OUTPUT_MOUNT));
    }

    /// The same wiring, reached through the executable seam instead of
    /// `PATH`: `issue_openbao_tls_cert` runs whichever program its
    /// caller named, all the way down through `run_docker`.
    ///
    /// This test mutates nothing process-global — no `PATH` edit, no
    /// variable set, no lock — because the fake it writes carries its
    /// own argv-log path in its script text.  It is therefore also proof
    /// that the seam needs no environment mechanism to be usable.
    #[test]
    fn issue_openbao_tls_cert_runs_the_supplied_executable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);

        let compose_dir = dir.path().join("compose");
        let secrets_dir = dir.path().join("secrets");
        fs::create_dir_all(&secrets_dir).expect("create secrets dir");
        // The fake no-ops `step certificate create`, so the files the
        // host-side chmod expects have to exist up front.
        let tls_dir = compose_dir.join("openbao").join("tls");
        fs::create_dir_all(&tls_dir).expect("create tls dir");
        fs::write(tls_dir.join("server.crt"), "cert").expect("write cert");
        fs::write(tls_dir.join("server.key"), "key").expect("write key");

        issue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &["openbao.internal"],
            &fake,
            &crate::i18n::test_messages(),
        )
        .expect("issuing the certificate must succeed against the supplied executable");

        let log = fs::read_to_string(&args_log).expect("read docker args");
        let invocations: Vec<&str> = log.lines().collect();
        assert_eq!(
            invocations.len(),
            2,
            "the supplied executable must have run the chown and the certificate write, got: {log}"
        );
        assert!(
            invocations
                .get(1)
                .is_some_and(|create| create.contains("certificate create")),
            "the second invocation must be the certificate write, got: {log}"
        );
    }

    /// The argv builder is only worth anything if the certificate write
    /// actually runs it, and runs it *first*: a chown that landed after
    /// `step certificate create` would repair the ownership of files the
    /// container was never able to write. See issue #739.
    #[test]
    fn issue_openbao_tls_cert_chowns_output_dir_before_creating_the_cert() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);

        let compose_dir = dir.path().join("compose");
        let secrets_dir = dir.path().join("secrets");
        fs::create_dir_all(&secrets_dir).unwrap();
        // The fake docker no-ops `step certificate create`, so the files
        // the host-side chmod expects have to exist up front.
        let tls_dir = compose_dir.join("openbao").join("tls");
        fs::create_dir_all(&tls_dir).unwrap();
        fs::write(tls_dir.join("server.crt"), "cert").unwrap();
        fs::write(tls_dir.join("server.key"), "key").unwrap();

        let messages = crate::i18n::test_messages();

        issue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &["openbao.internal"],
            &fake,
            &messages,
        )
        .expect("issuing the certificate must succeed against the fake docker");

        let log = fs::read_to_string(&args_log).unwrap_or_default();
        let invocations: Vec<&str> = log.lines().collect();
        assert_eq!(
            invocations.len(),
            2,
            "expected the chown and the certificate write, got: {log}"
        );
        let chown = invocations.first().expect("chown invocation");
        let create = invocations.get(1).expect("certificate create invocation");
        assert!(
            chown.contains("--entrypoint chown ") && chown.contains("--no-dereference"),
            "the first container must be the scoped chown, got: {chown}"
        );
        let expected_mount = format!(
            "{}:{TLS_OUTPUT_MOUNT}",
            std::fs::canonicalize(&tls_dir).unwrap().display()
        );
        assert!(
            chown.contains(&expected_mount),
            "the chown must mount the TLS output directory, got: {chown}"
        );
        assert!(
            create.contains("certificate create"),
            "the second container must be the certificate write, got: {create}"
        );

        // The 0644 outcome the OpenBao container's `:ro` mount depends on
        // must survive the added chown.
        for file in ["server.crt", "server.key"] {
            let mode = fs::metadata(tls_dir.join(file))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644, "{file} must stay world-readable");
        }
    }

    /// A chown that failed must abort the issuance rather than let the
    /// `step` container run into the very `permission denied` the chown
    /// exists to prevent, and the error has to name the failing step —
    /// a bare docker-command failure would leave an operator guessing.
    /// See issue #739.
    #[test]
    fn issue_openbao_tls_cert_aborts_when_the_chown_fails() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker_exiting(&fake, &args_log, 1);

        let compose_dir = dir.path().join("compose");
        let secrets_dir = dir.path().join("secrets");
        fs::create_dir_all(&secrets_dir).unwrap();

        let messages = crate::i18n::test_messages();

        let error = issue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &["openbao.internal"],
            &fake,
            &messages,
        )
        .expect_err("a failing chown must fail the issuance");
        let chain = format!("{error:#}");
        assert!(
            chain.contains(messages.error_openbao_tls_provision_failed()),
            "the chown failure must be reported as a failed issuance, got: {chain}"
        );

        // Exactly one container ran: the certificate write never started.
        let log = fs::read_to_string(&args_log).unwrap_or_default();
        assert_eq!(
            log.lines().count(),
            1,
            "the certificate write must not run after a failed chown, got: {log}"
        );
        assert!(
            !log.contains("certificate create"),
            "the certificate write must not run after a failed chown, got: {log}"
        );
    }

    /// `canonicalize` resolves the final component, so a symlink at
    /// `openbao/tls` would silently relocate the bind-mount source: the
    /// root helper would `chown -R` the link target and `step certificate
    /// create` would write the key into it, both outside the directory
    /// the mount is supposed to be pinned to.  `--no-dereference` only
    /// covers links *inside* the mount, so the path itself has to be
    /// refused before anything is mounted.
    #[test]
    fn issue_openbao_tls_cert_refuses_a_symlinked_output_dir() {
        let dir = tempfile::tempdir().unwrap();
        // The fake would log any invocation it received, so the empty
        // log below is evidence that nothing ran rather than evidence
        // that nothing could.
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);

        let compose_dir = dir.path().join("compose");
        let secrets_dir = dir.path().join("secrets");
        fs::create_dir_all(&secrets_dir).unwrap();

        // Somewhere a chown -R must never reach.
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        let tls_dir = compose_dir.join("openbao").join("tls");
        fs::create_dir_all(tls_dir.parent().expect("openbao dir")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &tls_dir).unwrap();

        let messages = crate::i18n::test_messages();

        let error = issue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &["openbao.internal"],
            &fake,
            &messages,
        )
        .expect_err("a symlinked output directory must fail the issuance");
        let chain = format!("{error:#}");
        assert!(
            chain.contains(&tls_dir.display().to_string()),
            "the error must name the refused path, got: {chain}"
        );

        // No container ran at all: neither the chown nor the write.
        let log = fs::read_to_string(&args_log).unwrap_or_default();
        assert!(
            log.trim().is_empty(),
            "nothing may be mounted for a symlinked output directory, got: {log}"
        );
        // The symlink target is untouched.
        assert!(elsewhere.read_dir().unwrap().next().is_none());
    }

    /// A compose directory with `secrets/`, `openbao/tls/server.{crt,key}`
    /// (which the fake docker's no-op `step` would otherwise never write)
    /// and, when given, an `.env` holding `env`.
    fn tls_fixture(env: Option<&str>) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake-docker");
        let args_log = dir.path().join("docker_args.log");
        write_self_contained_fake_docker(&fake, &args_log);
        let compose_dir = dir.path().join("compose");
        let secrets_dir = dir.path().join("secrets");
        fs::create_dir_all(&secrets_dir).unwrap();
        let tls_dir = compose_dir.join("openbao").join("tls");
        fs::create_dir_all(&tls_dir).unwrap();
        fs::write(tls_dir.join("server.crt"), "cert").unwrap();
        fs::write(tls_dir.join("server.key"), "key").unwrap();
        if let Some(env) = env {
            fs::write(compose_dir.join(".env"), env).unwrap();
        }
        (dir, fake, args_log, compose_dir, secrets_dir)
    }

    fn mode_of(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn mounts_of(invocation: &str) -> Vec<&str> {
        let words: Vec<&str> = invocation.split_whitespace().collect();
        words
            .iter()
            .zip(words.iter().skip(1))
            .filter_map(|(flag, value)| (*flag == "-v").then_some(*value))
            .collect()
    }

    /// With `BOOTROOT_OPENBAO_USER` recorded, the issuance ends by handing
    /// the key to `<uid>:0` through a root helper that mounts the TLS
    /// directory alone, leaving the directory `0755`, the certificate
    /// `0644` and the key `0600` instead of both files `0644`.
    #[test]
    fn issue_openbao_tls_cert_hands_the_key_to_the_recorded_user() {
        let (_dir, fake, args_log, compose_dir, secrets_dir) =
            tls_fixture(Some("BOOTROOT_OPENBAO_USER=4242:4343\n"));
        let tls_dir = compose_dir.join("openbao").join("tls");
        fs::set_permissions(&tls_dir, fs::Permissions::from_mode(0o700)).unwrap();

        issue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &["openbao.internal"],
            &fake,
            &crate::i18n::test_messages(),
        )
        .expect("issuing the certificate must succeed against the fake docker");

        let log = fs::read_to_string(&args_log).unwrap();
        let invocations: Vec<&str> = log.lines().collect();
        assert_eq!(invocations.len(), 3, "{log}");
        assert!(invocations.first().unwrap().contains("-R --no-dereference"));
        assert!(invocations.get(1).unwrap().contains("certificate create"));
        let key_chown = invocations.last().unwrap();
        assert!(
            key_chown.contains("--user root ")
                && key_chown.contains("--entrypoint chown ")
                && key_chown.ends_with(&format!(
                    "--no-dereference 4242:0 {TLS_OUTPUT_MOUNT}/server.key "
                )),
            "the last invocation must hand the key to <uid>:0, got: {key_chown}"
        );
        let expected_mount = format!(
            "{}:{TLS_OUTPUT_MOUNT}",
            fs::canonicalize(&tls_dir).unwrap().display()
        );
        assert_eq!(mounts_of(key_chown), vec![expected_mount.as_str()]);

        assert_eq!(mode_of(&tls_dir), 0o755);
        assert_eq!(mode_of(&tls_dir.join("server.crt")), 0o644);
        assert_eq!(mode_of(&tls_dir.join("server.key")), 0o600);
    }

    /// Without a recorded value the issuance is today's: the chown and the
    /// certificate write, then both files `0644`.
    #[test]
    fn issue_openbao_tls_cert_without_a_recorded_user_is_unchanged() {
        let (_dir, fake, args_log, compose_dir, secrets_dir) =
            tls_fixture(Some("POSTGRES_PASSWORD=x\nBOOTROOT_OPENBAO_USER=\n"));
        issue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &["openbao.internal"],
            &fake,
            &crate::i18n::test_messages(),
        )
        .unwrap();
        let log = fs::read_to_string(&args_log).unwrap();
        assert_eq!(log.lines().count(), 2, "{log}");
        let tls_dir = compose_dir.join("openbao").join("tls");
        assert_eq!(mode_of(&tls_dir.join("server.crt")), 0o644);
        assert_eq!(mode_of(&tls_dir.join("server.key")), 0o644);
    }

    /// A malformed recorded value fails closed, before any docker call.
    #[test]
    fn issue_openbao_tls_cert_refuses_a_malformed_recorded_user() {
        let (_dir, fake, args_log, compose_dir, secrets_dir) =
            tls_fixture(Some("BOOTROOT_OPENBAO_USER=4242\n"));
        let error = issue_openbao_tls_cert(
            &compose_dir,
            &secrets_dir,
            &["openbao.internal"],
            &fake,
            &crate::i18n::test_messages(),
        )
        .expect_err("a malformed value must fail the issuance");
        let chain = format!("{error:#}");
        assert!(
            chain.contains("BOOTROOT_OPENBAO_USER") && chain.contains(".env"),
            "{chain}"
        );
        assert_eq!(fs::read_to_string(&args_log).unwrap_or_default(), "");
    }

    /// `infra install`'s hand-over: the TLS directory goes back to the
    /// secrets-directory owner first, then the key goes to `<uid>:0`, each
    /// through a root helper mounting the TLS directory alone.
    #[test]
    fn hand_over_rechowns_the_directory_then_hands_the_key() {
        let (_dir, fake, args_log, compose_dir, secrets_dir) =
            tls_fixture(Some("BOOTROOT_OPENBAO_USER=4242:4343\n"));
        let tls_dir = compose_dir.join("openbao").join("tls");
        fs::set_permissions(
            tls_dir.join("server.key"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        hand_over_openbao_tls_key(
            &compose_dir,
            &secrets_dir,
            &fake,
            &crate::i18n::test_messages(),
        )
        .unwrap();

        let log = fs::read_to_string(&args_log).unwrap();
        let invocations: Vec<&str> = log.lines().collect();
        assert_eq!(invocations.len(), 2, "no certificate write: {log}");
        let meta = fs::metadata(&secrets_dir).unwrap();
        let dir_chown = invocations.first().unwrap();
        assert!(
            dir_chown.ends_with(&format!(
                "-R --no-dereference {}:{} {TLS_OUTPUT_MOUNT} ",
                meta.uid(),
                meta.gid()
            )),
            "the directory must go back to the secrets owner first, got: {dir_chown}"
        );
        let key_chown = invocations.get(1).unwrap();
        assert!(
            key_chown.ends_with(&format!(
                "--no-dereference 4242:0 {TLS_OUTPUT_MOUNT}/server.key "
            )),
            "then the key must go to <uid>:0, got: {key_chown}"
        );
        let expected_mount = format!(
            "{}:{TLS_OUTPUT_MOUNT}",
            fs::canonicalize(&tls_dir).unwrap().display()
        );
        for invocation in [dir_chown, key_chown] {
            assert_eq!(mounts_of(invocation), vec![expected_mount.as_str()]);
        }
        assert_eq!(mode_of(&tls_dir), 0o755);
        assert_eq!(mode_of(&tls_dir.join("server.crt")), 0o644);
        assert_eq!(mode_of(&tls_dir.join("server.key")), 0o600);
    }

    /// No recorded value, or no key on disk: the hand-over runs nothing.
    #[test]
    fn hand_over_runs_nothing_without_a_value_or_a_key() {
        let messages = crate::i18n::test_messages();
        for env in [None, Some("BOOTROOT_OPENBAO_USER=\n")] {
            let (_dir, fake, args_log, compose_dir, secrets_dir) = tls_fixture(env);
            hand_over_openbao_tls_key(&compose_dir, &secrets_dir, &fake, &messages).unwrap();
            assert_eq!(fs::read_to_string(&args_log).unwrap_or_default(), "");
            assert_eq!(
                mode_of(&compose_dir.join("openbao").join("tls").join("server.key")),
                0o644,
                "the key is left as it was"
            );
        }

        let (_dir, fake, args_log, compose_dir, secrets_dir) =
            tls_fixture(Some("BOOTROOT_OPENBAO_USER=4242:4343\n"));
        fs::remove_file(compose_dir.join("openbao").join("tls").join("server.key")).unwrap();
        hand_over_openbao_tls_key(&compose_dir, &secrets_dir, &fake, &messages).unwrap();
        assert_eq!(fs::read_to_string(&args_log).unwrap_or_default(), "");
    }

    /// A malformed recorded value, or a key that is not a regular file, is
    /// refused before any docker command.
    #[test]
    fn hand_over_refuses_a_malformed_value_or_a_symlinked_key() {
        let messages = crate::i18n::test_messages();
        let (_dir, fake, args_log, compose_dir, secrets_dir) =
            tls_fixture(Some("BOOTROOT_OPENBAO_USER=4242:4343:1\n"));
        let error = hand_over_openbao_tls_key(&compose_dir, &secrets_dir, &fake, &messages)
            .expect_err("a malformed value must be refused");
        assert!(format!("{error:#}").contains("BOOTROOT_OPENBAO_USER"));
        assert_eq!(fs::read_to_string(&args_log).unwrap_or_default(), "");

        let (dir, fake, args_log, compose_dir, secrets_dir) =
            tls_fixture(Some("BOOTROOT_OPENBAO_USER=4242:4343\n"));
        let key = compose_dir.join("openbao").join("tls").join("server.key");
        fs::remove_file(&key).unwrap();
        let elsewhere = dir.path().join("elsewhere.key");
        fs::write(&elsewhere, "key").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &key).unwrap();
        let error = hand_over_openbao_tls_key(&compose_dir, &secrets_dir, &fake, &messages)
            .expect_err("a symlinked key must be refused");
        assert!(format!("{error:#}").contains(&key.display().to_string()));
        assert_eq!(fs::read_to_string(&args_log).unwrap_or_default(), "");
    }

    /// The key chown builder `PostgreSQL` and `OpenBao` share: root, the
    /// `chown` entrypoint, one mount, `--no-dereference`, the given owner.
    #[test]
    fn build_tls_key_chown_args_is_scoped_and_takes_the_owner() {
        let mount = "/host/bootroot/openbao/tls:/output";
        let args =
            build_tls_key_chown_args(mount, "4242:0", "/output/server.key", STEP_CA_HELPER_IMAGE);
        assert_eq!(
            args,
            vec![
                "run",
                "--rm",
                "--user",
                "root",
                "--entrypoint",
                "chown",
                "-v",
                mount,
                STEP_CA_HELPER_IMAGE,
                "--no-dereference",
                "4242:0",
                "/output/server.key",
            ]
        );
    }

    /// The audit stanza every renderer emits, and the canonical file
    /// ships: the `stdout` device, with no option beyond `file_path` —
    /// in particular nothing that weakens the default HMAC.
    const STDOUT_AUDIT_STANZA: &str = "audit {
  type = \"file\"
  path = \"stdout\"
  options {
    file_path = \"stdout\"
  }
}
";

    /// Returns the text of the single top-level `audit` stanza.
    fn audit_stanza(content: &str) -> String {
        let start = content.find("\naudit {").expect("audit stanza") + 1;
        let rest = &content[start..];
        let end = rest.find("\n}\n").expect("stanza end") + 3;
        rest[..end].to_string()
    }

    fn storage_block(content: &str) -> &str {
        let start = content.find("storage \"").expect("storage block");
        let rest = &content[start..];
        let end = rest.find("\n}\n").expect("storage block end") + 3;
        &rest[..end]
    }

    /// Asserts the integrated-storage settings every server config carries.
    fn assert_raft_config(content: &str, api_addr: &str) {
        assert_eq!(
            storage_block(content),
            "storage \"raft\" {\n  path    = \"/openbao/raft\"\n  node_id = \"openbao\"\n}\n"
        );
        assert!(
            content.contains("cluster_addr = \"https://127.0.0.1:8201\"\n"),
            "{content}"
        );
        assert!(
            content.contains(&format!("api_addr     = \"{api_addr}\"\n")),
            "{content}"
        );
        assert_eq!(
            loopback_cluster_addresses(content),
            Ok(cluster_addresses_with_metrics_on("0.0.0.0:9101")),
            "{content}"
        );
        assert!(!content.contains("storage \"file\""), "{content}");
        // Spelled in two parts so that the setting's name appears nowhere in
        // the tree and a plain `git grep` for it stays empty.
        assert!(!content.contains(concat!("disable_", "mlock")), "{content}");
    }

    /// The `(address, cluster_address)` pair of every listener in `content`,
    /// or why one of them breaks the conditions `OpenBao`'s cluster listeners
    /// are accepted under: each `listener` stanza sets exactly one
    /// `cluster_address`, on `127.0.0.1`. Commented-out text sets nothing.
    fn loopback_cluster_addresses(content: &str) -> Result<Vec<(String, String)>, String> {
        let mut pairs = Vec::new();
        let mut depth = 0usize;
        let mut in_block_comment = false;
        let mut listener: Option<(Vec<String>, Vec<String>)> = None;
        for line in content.lines() {
            let stripped = strip_hcl_comments(line, &mut in_block_comment);
            let active = stripped.text.trim();
            if depth == 0 && active.starts_with("listener") {
                listener = Some((Vec::new(), Vec::new()));
            } else if depth == 1
                && let Some((addresses, cluster_addresses)) = &mut listener
            {
                match hcl_string_attribute(active) {
                    Some(("address", value)) => addresses.push(value.to_string()),
                    Some(("cluster_address", value)) => cluster_addresses.push(value.to_string()),
                    _ => {}
                }
            }
            depth = (depth + active.matches('{').count())
                .checked_sub(active.matches('}').count())
                .ok_or("unbalanced braces")?;
            if depth == 0
                && let Some((addresses, cluster_addresses)) = listener.take()
            {
                let ([address], [cluster_address]) =
                    (addresses.as_slice(), cluster_addresses.as_slice())
                else {
                    return Err(format!(
                        "listener {addresses:?} must set one cluster_address: {cluster_addresses:?}"
                    ));
                };
                let on_loopback = cluster_address
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|socket| socket.ip() == std::net::Ipv4Addr::LOCALHOST);
                if !on_loopback {
                    return Err(format!(
                        "listener {address} has cluster_address {cluster_address} off 127.0.0.1"
                    ));
                }
                pairs.push((address.clone(), cluster_address.clone()));
            }
        }
        Ok(pairs)
    }

    /// The listeners every server config declares, with the metrics listener
    /// on `metrics_address`.
    fn cluster_addresses_with_metrics_on(metrics_address: &str) -> Vec<(String, String)> {
        [
            ("0.0.0.0:8200", "127.0.0.1:8201"),
            (metrics_address, "127.0.0.1:9102"),
        ]
        .map(|(address, cluster)| (address.to_string(), cluster.to_string()))
        .to_vec()
    }

    /// The three server configurations, named, with the TLS one in both of
    /// its forms, and the metrics address each is expected to carry.
    fn server_configs() -> Vec<(&'static str, String, &'static str)> {
        let messages = crate::i18n::test_messages();
        let mut configs = vec![("canonical", canonical_hcl(), "0.0.0.0:9101")];
        let (dir, hcl) = compose_dir_with_hcl("placeholder");
        write_openbao_hcl_plaintext(dir.path(), &messages).unwrap();
        configs.push((
            "plaintext",
            fs::read_to_string(&hcl).unwrap(),
            "0.0.0.0:9101",
        ));
        for (name, metrics_on_loopback, metrics_address) in [
            ("tls, metrics on all addresses", false, "0.0.0.0:9101"),
            ("tls, metrics on loopback", true, "127.0.0.1:9101"),
        ] {
            write_openbao_hcl_with_tls(dir.path(), metrics_on_loopback, &messages).unwrap();
            configs.push((name, fs::read_to_string(&hcl).unwrap(), metrics_address));
        }
        configs
    }

    /// `OpenBao`'s cluster listeners accept classical key exchange and TLS
    /// 1.2 and cannot be configured or turned off, which is acceptable only
    /// while each stays on the container's loopback (`AGENTS.md`, "TLS key
    /// exchange settings"). A listener without a `cluster_address` would put
    /// its cluster listener on its own host at the next port.
    #[test]
    fn every_listener_keeps_its_cluster_address_on_loopback() {
        for (name, content, metrics_address) in server_configs() {
            assert_eq!(
                loopback_cluster_addresses(&content),
                Ok(cluster_addresses_with_metrics_on(metrics_address)),
                "{name}: {content}"
            );
        }
    }

    /// The reader above refuses each way either `cluster_address` can stop
    /// protecting its listener, in every configuration.
    #[test]
    fn a_missing_or_exposed_cluster_address_is_refused() {
        for (name, content, _) in server_configs() {
            for port in ["8201", "9102"] {
                let line = format!("  cluster_address = \"127.0.0.1:{port}\"\n");
                assert_eq!(content.matches(&line).count(), 1, "{name}: {content}");
                for (replacement, reason) in [
                    (String::new(), "must set one cluster_address"),
                    (format!("  #{line}"), "must set one cluster_address"),
                    (format!("  /*{line}  */\n"), "must set one cluster_address"),
                    (line.replace("127.0.0.1", "0.0.0.0"), "off 127.0.0.1"),
                    (line.replace("127.0.0.1", "[::]"), "off 127.0.0.1"),
                    (line.replace("127.0.0.1", ""), "off 127.0.0.1"),
                ] {
                    let error = loopback_cluster_addresses(&content.replace(&line, &replacement))
                        .expect_err(&replacement);
                    assert!(error.contains(reason), "{name}, {replacement:?}: {error}");
                }
            }
        }
    }

    fn canonical_hcl() -> String {
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("openbao/openbao.hcl"))
            .expect("read canonical openbao.hcl")
    }

    /// A compose directory holding `openbao/openbao.hcl` with `content`.
    fn compose_dir_with_hcl(content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("openbao")).unwrap();
        let hcl = dir.path().join(OPENBAO_HCL_PATH);
        fs::write(&hcl, content).unwrap();
        (dir, hcl)
    }

    fn store_file_hcl() -> String {
        canonical_hcl()
            .replace("\n  path = \"stdout\"", "\n  path = \"file\"")
            .replace(
                "file_path = \"stdout\"",
                "file_path = \"/openbao/audit/audit.log\"",
            )
    }

    #[test]
    fn canonical_and_rendered_hcl_declare_the_stdout_device() {
        let messages = crate::i18n::test_messages();
        let tls = tempfile::tempdir().unwrap();
        fs::create_dir_all(tls.path().join("openbao")).unwrap();
        write_openbao_hcl_with_tls(tls.path(), false, &messages).unwrap();
        let (plaintext, hcl) = compose_dir_with_hcl("placeholder");
        write_openbao_hcl_plaintext(plaintext.path(), &messages).unwrap();

        for (name, content) in [
            ("canonical", canonical_hcl()),
            (
                "tls",
                fs::read_to_string(tls.path().join(OPENBAO_HCL_PATH)).unwrap(),
            ),
            ("plaintext", fs::read_to_string(&hcl).unwrap()),
        ] {
            assert_eq!(audit_stanza(&content), STDOUT_AUDIT_STANZA, "{name}");
            assert_eq!(content.matches("audit {").count(), 1, "{name}");
            for weakening in ["log_raw", "hmac_accessor", "elide_list_responses"] {
                assert!(!content.contains(weakening), "{name} sets {weakening}");
            }
            let lines: Vec<&str> = content.split_inclusive('\n').collect();
            assert_eq!(
                locate_audit_stanza(&lines).map(|stanza| stanza.device),
                Some(OpenBaoAuditDevice::Stdout),
                "{name}"
            );
        }
    }

    /// The store-backed device's `file_path` is the active file the
    /// daemon's rotator renames, under the directory the audit override
    /// binds the store at.
    #[test]
    fn the_store_file_path_is_the_rotated_file_under_the_bind_target() {
        assert_eq!(
            OPENBAO_AUDIT_STORE_FILE_PATH,
            format!(
                "{}/{}",
                bootroot::registrar::audit_store::OPENBAO_CONTAINER_AUDIT_DIR,
                bootroot::registrar::openbao_audit::ACTIVE_FILE_NAME
            )
        );
    }

    #[test]
    fn sync_switches_between_the_two_devices_in_both_directions() {
        let messages = crate::i18n::test_messages();
        let canonical = canonical_hcl();
        let (dir, hcl) = compose_dir_with_hcl(&canonical);

        sync_openbao_audit_device(dir.path(), OpenBaoAuditDevice::StoreFile, &messages).unwrap();
        let store = fs::read_to_string(&hcl).unwrap();
        assert_eq!(store, store_file_hcl());
        assert!(store.contains("  type = \"file\"\n  path = \"file\"\n"));
        assert!(store.contains("    file_path = \"/openbao/audit/audit.log\"\n"));

        sync_openbao_audit_device(dir.path(), OpenBaoAuditDevice::Stdout, &messages).unwrap();
        assert_eq!(fs::read_to_string(&hcl).unwrap(), canonical);
    }

    /// Only the two values change: the TLS listener, a trailing comment
    /// and the line layout around them survive the rewrite.
    #[test]
    fn sync_rewrites_only_the_two_values() {
        let messages = crate::i18n::test_messages();
        let tls = tempfile::tempdir().unwrap();
        fs::create_dir_all(tls.path().join("openbao")).unwrap();
        write_openbao_hcl_with_tls(tls.path(), false, &messages).unwrap();
        let hcl = tls.path().join(OPENBAO_HCL_PATH);
        let original = fs::read_to_string(&hcl)
            .unwrap()
            .replace("\n  path = \"stdout\"", "\n  path   =   \"stdout\" # mount");
        fs::write(&hcl, &original).unwrap();

        sync_openbao_audit_device(tls.path(), OpenBaoAuditDevice::StoreFile, &messages).unwrap();
        let rewritten = fs::read_to_string(&hcl).unwrap();
        assert_eq!(
            rewritten,
            original
                .replace(
                    "path   =   \"stdout\" # mount",
                    "path   =   \"file\" # mount"
                )
                .replace(
                    "file_path = \"stdout\"",
                    "file_path = \"/openbao/audit/audit.log\""
                )
        );
        assert!(rewritten.contains("tls_cert_file"));
    }

    #[test]
    fn sync_does_not_write_when_the_device_already_matches() {
        let messages = crate::i18n::test_messages();
        for (content, device) in [
            (canonical_hcl(), OpenBaoAuditDevice::Stdout),
            (store_file_hcl(), OpenBaoAuditDevice::StoreFile),
        ] {
            let (dir, hcl) = compose_dir_with_hcl(&content);
            let past =
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
            fs::File::options()
                .write(true)
                .open(&hcl)
                .unwrap()
                .set_modified(past)
                .unwrap();
            let before = fs::metadata(&hcl).unwrap();

            sync_openbao_audit_device(dir.path(), device, &messages).unwrap();

            let after = fs::metadata(&hcl).unwrap();
            assert_eq!(
                after.ino(),
                before.ino(),
                "{device:?}: the file was replaced"
            );
            assert_eq!(
                after.modified().unwrap(),
                past,
                "{device:?}: the file was written"
            );
            assert_eq!(fs::read_to_string(&hcl).unwrap(), content);
        }
    }

    #[test]
    fn sync_is_ok_without_an_hcl() {
        let messages = crate::i18n::test_messages();
        let dir = tempfile::tempdir().unwrap();
        for device in [OpenBaoAuditDevice::Stdout, OpenBaoAuditDevice::StoreFile] {
            sync_openbao_audit_device(dir.path(), device, &messages).unwrap();
        }
        assert!(!dir.path().join(OPENBAO_HCL_PATH).exists());
        assert!(!dir.path().join("openbao").exists());
    }

    #[test]
    fn sync_refuses_an_unrecognised_audit_stanza_in_both_locales() {
        let canonical = canonical_hcl();
        let stanza = audit_stanza(&canonical);
        let refused = [
            ("no audit stanza", canonical.replace(&stanza, "")),
            (
                "two audit stanzas",
                canonical.replace(&stanza, &format!("{stanza}\n{stanza}")),
            ),
            (
                "no file_path line",
                canonical.replace("    file_path = \"stdout\"\n", ""),
            ),
            (
                "two file_path lines",
                canonical.replace(
                    "    file_path = \"stdout\"\n",
                    "    file_path = \"stdout\"\n    file_path = \"stdout\"\n",
                ),
            ),
            ("no path line", canonical.replace("  path = \"stdout\"\n", "")),
            (
                "stdout path with the store file",
                canonical.replace(
                    "file_path = \"stdout\"",
                    "file_path = \"/openbao/audit/audit.log\"",
                ),
            ),
            (
                "file path writing to stdout",
                canonical.replace("\n  path = \"stdout\"", "\n  path = \"file\""),
            ),
            (
                "another file",
                canonical.replace("file_path = \"stdout\"", "file_path = \"/var/log/x.log\""),
            ),
            (
                "single-line stanza",
                canonical.replace(
                    &stanza,
                    "audit { type = \"file\" path = \"stdout\" options { file_path = \"stdout\" } }\n",
                ),
            ),
            // HCL reads a block comment as whitespace, so each of these
            // has no active stanza or attribute where the text shows one.
            (
                "block-commented stanza",
                canonical.replace(&stanza, &format!("/*\n{stanza}*/\n")),
            ),
            (
                "stanza commented from a line of its own",
                canonical.replace(&stanza, &format!("/* disabled\n{stanza}   */\n")),
            ),
            (
                "block-commented file_path line",
                canonical.replace(
                    "    file_path = \"stdout\"\n",
                    "    /* file_path = \"stdout\" */\n",
                ),
            ),
            (
                "file_path inside a multi-line block comment",
                canonical.replace(
                    "    file_path = \"stdout\"\n",
                    "    /*\n    file_path = \"stdout\"\n    */\n",
                ),
            ),
            (
                "block-commented path line",
                canonical.replace("  path = \"stdout\"\n", "  /* path = \"stdout\" */\n"),
            ),
            (
                "path inside a multi-line block comment",
                canonical.replace(
                    "  path = \"stdout\"\n",
                    "  /*\n  path = \"stdout\"\n  */\n",
                ),
            ),
            (
                "block comment on a rewritten line",
                canonical.replace("  path = \"stdout\"\n", "  path = /* mount */ \"stdout\"\n"),
            ),
            (
                "unterminated block comment",
                format!("{canonical}/*\n"),
            ),
        ];
        for (case, content) in refused {
            for (locale, marker) in [
                ("en", "refusing to rewrite"),
                ("ko", "다시 쓰기를 거부합니다"),
            ] {
                let messages = crate::i18n::Messages::new(locale).unwrap();
                let (dir, hcl) = compose_dir_with_hcl(&content);
                for device in [OpenBaoAuditDevice::Stdout, OpenBaoAuditDevice::StoreFile] {
                    let err = sync_openbao_audit_device(dir.path(), device, &messages)
                        .expect_err(case)
                        .to_string();
                    assert!(
                        err.contains(&hcl.display().to_string()),
                        "{case} {locale}: {err}"
                    );
                    assert!(err.contains(marker), "{case} {locale}: {err}");
                    assert_eq!(fs::read_to_string(&hcl).unwrap(), content, "{case}");
                }
            }
        }
    }

    /// Comments around the stanza, line or block, and comment markers
    /// inside a quoted string, leave the one active stanza recognised —
    /// and only the active lines are rewritten.
    #[test]
    fn sync_reads_past_comments_to_the_active_stanza() {
        let messages = crate::i18n::test_messages();
        let canonical = canonical_hcl();
        let stanza = audit_stanza(&canonical);
        let store_stanza = audit_stanza(&store_file_hcl());
        let commented = canonical.replace(
            &stanza,
            &format!(
                "/* an older device:\n{store_stanza}*/\n\
                 # audit {{ path = \"file\" }}\n\
                 // audit {{\n\
                 api_addr = \"http://x/*y*/\" /* note */\n\
                 {stanza}"
            ),
        );
        let (dir, hcl) = compose_dir_with_hcl(&commented);
        sync_openbao_audit_device(dir.path(), OpenBaoAuditDevice::StoreFile, &messages).unwrap();
        let content = fs::read_to_string(&hcl).unwrap();
        assert_eq!(
            content,
            commented.replacen(&stanza, &store_stanza, 1),
            "only the active stanza is rewritten"
        );
        let lines: Vec<&str> = content.split_inclusive('\n').collect();
        assert_eq!(
            locate_audit_stanza(&lines).map(|stanza| stanza.device),
            Some(OpenBaoAuditDevice::StoreFile)
        );
    }

    /// `init`'s TLS rewrite lands on the device its recreate's mounts
    /// need: the store-backed file device with the audit override, the
    /// `stdout` device without it.
    #[test]
    fn init_tls_rewrite_follows_the_audit_override() {
        let messages = crate::i18n::test_messages();
        let override_path = Path::new("compose-overrides/docker-compose.openbao-audit.yml");
        for (audit_override, start, expected) in [
            (
                Some(override_path),
                canonical_hcl(),
                OpenBaoAuditDevice::StoreFile,
            ),
            (
                Some(override_path),
                store_file_hcl(),
                OpenBaoAuditDevice::StoreFile,
            ),
            (None, store_file_hcl(), OpenBaoAuditDevice::Stdout),
            (None, canonical_hcl(), OpenBaoAuditDevice::Stdout),
        ] {
            let (dir, hcl) = compose_dir_with_hcl(&start);
            write_openbao_hcl_for_tls_recreate(dir.path(), false, audit_override, &messages)
                .unwrap();
            let content = fs::read_to_string(&hcl).unwrap();
            assert!(content.contains("tls_cert_file"));
            let lines: Vec<&str> = content.split_inclusive('\n').collect();
            assert_eq!(
                locate_audit_stanza(&lines).map(|stanza| stanza.device),
                Some(expected),
                "{audit_override:?}"
            );
        }
    }

    #[test]
    fn write_openbao_hcl_plaintext_noop_when_no_hcl() {
        let dir = tempfile::tempdir().unwrap();
        let messages = crate::i18n::test_messages();
        // No openbao.hcl exists — must be a no-op, not an error.
        write_openbao_hcl_plaintext(dir.path(), &messages).unwrap();
        assert!(!dir.path().join(OPENBAO_HCL_PATH).exists());
    }
}
