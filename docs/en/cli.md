# CLI

This document covers the Bootroot automation CLIs (`bootroot` and
`bootroot-remote`).

## Overview

The CLI provides infra bootstrapping, initialization, status checks, service
onboarding, issuance verification, and secret rotation.
It also manages local monitoring with Prometheus and Grafana.
Roles:

- `bootroot`: automates infra/init/service/rotate/monitoring on the
  machine hosting step-ca
- `bootroot-remote`: performs one-shot bootstrap on machines hosting remote
  services (its `apply-secret-id` subcommand works only while the host's
  `secret_id` is still valid; see
  [Recovering a remote host whose `secret_id` expired](operations.md#recovering-a-remote-host-whose-secret_id-expired))

Primary commands:

- `bootroot infra install`
- `bootroot infra up`
- `bootroot init`
- `bootroot status`
- `bootroot service add`
- `bootroot service update`
- `bootroot service remove`
- `bootroot service info`
- `bootroot verify`
- `bootroot rotate`
- `bootroot clean`
- `bootroot openbao save-unseal-keys`
- `bootroot openbao delete-unseal-keys`
- `bootroot registrar capabilities`
- `bootroot registrar issue`
- `bootroot monitoring`
- `bootroot-remote bootstrap`
- `bootroot-remote apply-secret-id`

## Global Options

- `--lang`: output language (`en` or `ko`, default `en`)
  - Environment variable: `BOOTROOT_LANG`

Notation rule: when an option includes `(environment variable: ...)`, that
option supports environment-variable input. When an option includes
`(default ...)`, a code-level default value is defined. If those markers are
absent, the item either has no default (required/optional input) or does not
support environment-variable input.

## bootroot CLI automation scope vs operator responsibilities

What bootroot CLI installs/starts automatically (Docker workflow):

- for `bootroot infra up`: image pull plus container create/start for
  OpenBao/PostgreSQL/step-ca/HTTP-01 responder, plus replay of HTTP-01
  DNS aliases from `state.json`
  (if service images require build, run `docker compose build` separately)
- for `bootroot service add`: automatic registration of the service's
  HTTP-01 validation FQDN as a Docker network alias on `bootroot-http01`
- in the default topology (OpenBao/PostgreSQL/step-ca/HTTP-01 responder
  deployed on one machine),
  `bootroot init` generates step-ca/responder OpenBao Agent configs and enables
  dedicated OpenBao Agent containers
  (`openbao-agent-stepca`, `openbao-agent-responder`) via compose override

What bootroot CLI prepares automatically:

- service/secret config and state artifacts (`state.json`, per-service
  AppRole/secret files, etc.)
- local config file updates produced by `service add`/`init`/`rotate` flows

What operators must install and manage directly:

- `bootroot` CLI
- `bootroot-agent`
- `bootroot-remote` (CLI that runs on the service machine when an added
  service runs on a different machine from the step-ca host)

Runtime supervision is also operator-owned: `bootroot-agent` runs as a host
daemon (e.g., a systemd unit with `Restart=always` or `on-failure`). For
consumer applications that run in containers, ensure container restart
policy and Docker daemon startup on reboot.

In both delivery modes, the running `bootroot-agent` keeps itself current
via its fast-poll loop: it pulls trust, `secret_id`, responder-HMAC, and
EAB rotations from OpenBao and re-renders `agent.toml` without operator
action, so no second daemon (per-service OpenBao Agent) runs on any
service host. When an added service runs on a different machine from the
step-ca host, run `bootroot-remote bootstrap` once on that service machine
to apply the initial configuration bundle and start `bootroot-agent`.
`bootroot-remote apply-secret-id` works only while the host's `secret_id`
is still valid; for one that has expired, see
[Recovering a remote host whose `secret_id` expired](operations.md#recovering-a-remote-host-whose-secret_id-expired).

## Name resolution responsibilities

Key points:

- In the compose stack, step-ca does not have to resolve a service
  validation FQDN for HTTP-01 validation: it fetches every validation
  through the responder. `bootroot service add` still registers the FQDN as
  an alias on `bootroot-http01`. See
  [Validation through the responder](installation.md#validation-through-the-responder).
- If step-ca/responder are accessed by hostname (not direct IP), keep DNS/hosts
  mappings consistent across participating hosts.

For detailed rules and condition-specific behavior, see the Overview section
[/etc/hosts Mapping](index.md#etchosts-mapping).

## How bootroot writes files

Every file bootroot produces is published by stage-then-rename: the bytes
go to a temporary file in the destination's own directory, that file is given its
final mode and ownership and then flushed while it is still at its temporary
name, and only then is it renamed over the destination. Seven consequences are worth
knowing when you operate around a running stack.

- **A reader never sees a partial file.** A container mounting the file, a
  sidecar re-rendering it, `docker compose` interpolating `.env`, or a
  `bootroot-agent` reloading `agent.toml` sees either the previous file or the
  complete new one. A write that fails partway leaves the previous file
  untouched and removes the temporary.
- **The final mode holds from the moment the file appears.** There is no window
  in which a freshly written CA password, recovery key, OpenBao unseal key,
  `secret_id` or responder HMAC is readable more widely than intended.
- **A rename installs a new inode.** The file at the destination path is a
  different inode after every write, so anything holding an open file
  descriptor — a `tail -f`, a container that opened the file at start — keeps
  reading the old contents until it reopens the path. Bind mounts of a
  *directory* follow the rename; a bind mount of a single *file* does not, and
  needs the container restarted to pick up a new version.
- **Hard links detach.** A truncating write reached every hard link of the
  inode, because they all name the same one. A rename installs a fresh inode at
  the single name it is given, so every other link keeps the old contents and
  stops tracking the file from that write on. Hard links are not supported at a
  path bootroot writes. Where you need a bootroot-written file to appear
  somewhere else, use a symlink at one of the paths bootroot writes through
  (see below), or copy it yourself after the command that produces it.
- **ACLs, extended attributes and SELinux labels do not survive a write.** They
  lived on the inode the rename replaces, and the staged temporary is created
  clean: only the permission bits cross over, by the rules described below. A
  POSIX ACL you attached to `state.json` or `.env` is gone after the next write,
  with nothing said about it, and on an SELinux host the new inode takes the
  containing directory's default labeling rather than a file label you set by
  hand. Re-apply either after any command that rewrites the file, or arrange it
  on the containing directory so a fresh file inherits it.
- **What gates a write moved from the file to its directory.** A truncating
  write needed write permission on the *file*; a rename needs write permission
  on the *directory* holding it and none at all on the file. Two arrangements
  change because of it. A writable file in a read-only directory could be
  updated before and now fails while the temporary is being created. And a
  `chmod 444` applied to a bootroot-written path as a write lock no longer
  blocks anything: the write succeeds by replacing the file rather than by
  opening it. To hold a path against bootroot, take write permission on the
  containing directory away, or make the file immutable with `chattr +i`; those
  are the boundaries a rename still respects.
- **A crash leaves a `.tmpXXXXXX` sibling, not a torn destination.** If the
  machine dies between the temporary being created and the rename, the
  destination still holds the previous file — that is the point — and an
  unfamiliar `.tmpXXXXXX` file is left beside it in the same directory. It
  carries whatever mode the write had reached: the `0600` a staged file starts
  at, the finished file's own mode, or — for the files whose mode the umask
  decides — what the umask gave it. Nothing reads it and nothing cleans it up,
  so delete it. A write that merely fails removes its own temporary. The
  root-run writes under a `secrets/` owned by another account, described below,
  name it `.tmp-bootroot-<pid>-<n>` instead.

Whether the containing directory is flushed after the rename is decided per
file, because that flush costs a disk round trip on every write:

Flushed, so the published file survives a power loss:

- `state.json`, `.env`, `agent.toml`
- the `init` `--summary-json` and `--root-token-output` files
- the step-ca CA password and the OpenBao recovery keys
- every `AppRole` `role_id`/`secret_id`, `eab.json`, the OpenBao unseal keys,
  and the remote bootstrap artifact

Not flushed, because a crash that loses one costs a rewrite rather than an
outage:

- issued certificates, keys, and the CA bundle
- `ca.json` and its OpenBao Agent template
- `openbao.hcl`, and the HTTP-01 responder config and template
- the OpenBao Agent configs, and the generated compose overrides

The second list is regenerated on its own: by the next renewal, by the OpenBao
Agent sidecar's next render, or by re-running the command that produced it. The
first is not — bootroot reads it back to resume, or it holds a credential the
stack logs in with, and losing one of those takes an operator or another
rotation to put back rather than the next write. A `role_id` is on the flushed
list with the `secret_id` beside it for that reason: bootroot can read it from
OpenBao again, but only on the next `rotate` run, and until then the agent or
sidecar it belongs to cannot log in.
Exception: `service add` deliberately does not flush its initial write of a
relocated `eab.json`. When the agent later republishes that path after an EAB
update, it flushes the directory.

Modes fall into two groups. Files whose mode is a property of what they hold get
that mode restated on every write, create or rewrite alike: `0600` inside the
secrets tree and for the two `init` outputs, `0644` for the issued certificates
and the CA bundle. For the files whose mode nobody decided the mode is taken
from the file already at the destination, so a file you narrow by hand stays
narrowed across every later write, and a fresh create takes what the process
umask allows — the same `0666`-under-your-umask an ordinary `open(2)` would give
it. Those files are `state.json`, `ca.json`, `openbao.hcl` and the ones
`init` restores when it rolls back: on a host running `umask 077` they are
created at `0600`, on the default `umask 022` at `0644`.

The compose overrides are in neither group. They live in
`<compose-dir>/compose-overrides/`, outside `secrets/`, and are always written
at `0644` in a `0755` directory, owned by the account that writes them,
whatever the umask; a mode narrowed by hand is not kept. A symbolic link at one
of their names is replaced by the file, not followed. Before passing one to
`docker compose`, every command checks that the compose directory is not
group- or world-writable, and that `compose-overrides/` and the file are not
links, are owned by root, the account running bootroot or the owner of the
compose directory, and are not group- or world-writable. It stops with an
error naming the path otherwise. See [Operations][compose-overrides].

[compose-overrides]: operations.md#compose-overrides-beside-the-compose-file

Ownership under `secrets/` follows the tree: when you run `infra install`,
`init` or `openbao save-unseal-keys` as root over a `secrets/` owned by another
account, every directory they create there is `0700` and owned by the owner of
the directory it is created in, and the HTTP-01 admin TLS directory, the
OpenBao Agent CA bundle and the saved OpenBao unseal keys they write there take
the owner of the directory they land in, so the account
`secrets/` belongs to can read them without waiting for the next `infra up`.
`service add` and `rotate approle-secret-id`, run as root over such a
`secrets/`, follow the same rule: every directory they create there is `0700`
and owned by the owner of the directory it is created in, a file they create
takes the owner of the directory it lands in, and a file they replace keeps its
owner.

`.env` is the exception in that second group. It preserves an existing mode like
the rest, but a fresh one is created `0600` rather than left to your umask,
because `infra install` writes `POSTGRES_PASSWORD` into it and it sits in the
compose directory rather than in the `0700` secrets tree. Everything that reads
it — `docker compose` and bootroot itself — is invoked as root. If you need it
readable more widely, `chmod` it once: every later write keeps what you set, and
a reader that has lost access fails at the next compose invocation rather than
silently. The same preservation means an install made before this behaviour
existed keeps the mode its `.env` was created with, so `chmod 0600` it by hand
to narrow a password already on disk.

If you point one of these paths at a file elsewhere with a symlink, what happens
depends on which file it is, because a rename replaces the name it is given
rather than following a link at it:

- **Configuration you may have relocated is written through the link.** For
  `.env`, `ca.json` and its template, `openbao.hcl`, the HTTP-01 responder
  config and template, the OpenBao Agent configs, `state.json` and the two
  `init` output files, bootroot resolves the
  link first and publishes to its target, so the link keeps naming the file it
  named before. A chain of links that loops back on itself names no target and
  is refused. The `agent.toml` that `bootroot-remote bootstrap` writes on a
  target host is in this group: that command is what creates the file there, so
  a link you put at its `--agent-config-path` is one you arranged yourself. Its
  adjacent `--eab-file-path` remains a credential path, so a link there is
  replaced instead. A root-run `infra install`, `init`, `reinit`, `infra up`
  (for the saved unseal keys),
  `openbao save-unseal-keys` or `rotate infra-cert` (for the HTTP-01 admin
  certificate) over a `secrets/` owned by another account is the exception: it
  refuses a symbolic link at any directory it walks there and at a generated
  file it would publish there, and stops with an error naming the path instead
  of following it. Its removals of generated files, its restores after a failed
  `init`, and its reads of the files whose contents it passes on (the CA
  certificates, `ca.json`, the step-ca password and the saved unseal keys) there
  refuse a symbolic link the same way, so relocating a generated file by symlink
  does not apply in that case. The same applies, run as root over such a
  `secrets/`, to every `rotate` subcommand, `ca update`,
  `openbao delete-unseal-keys`, `service add`, `service remove` and
  `registrar issue`, wherever they write, copy, remove or re-read files below
  `secrets/` (paths you name yourself, such as a `--secret-id-path` outside
  `secrets/` or the destinations of `registrar issue`, are left as you chose
  them). In that case `registrar issue` stages the certificate it issues in a
  private directory beside `secrets/` rather than below it. The two processes
  that stay running over such a `secrets/` as root do the same: the registrar
  endpoint daemon, started with
  `--config <secrets-dir>/registrar-internal/agent.toml`, when it reads that
  configuration, merges `registrar-internal/ca-bundle.pem`, creates or reads
  `registrar-internal/acme-account.json`, takes its publication lock there and
  rolls a failed renewal back; and a local-file service's `bootroot-agent` run
  as root (a profile using `--cert-owner`), when it writes `secret_id` and
  `eab.json` below `secrets/services/<service>/` and reads `role_id`,
  `secret_id` and its `--eab-file` there. In that case the daemon also refuses
  a configuration whose internal profile, account key or CA bundle is not at
  the fixed layout below the directory its `--config` names, after any
  `BOOTROOT_*` environment overrides, or that carries an `[openbao]` table. A
  refused configuration stops the daemon at start, and a refused `SIGHUP`
  reload is logged as `Reload failed` while the daemon keeps running on the
  configuration it has. A local-file agent whose `secret_id_path` was moved
  off that default layout keeps reading and writing those files by path.
- **The control node's own `agent.toml`, the issued certificate and key, the CA
  bundle, and every credential are published at the path itself**, replacing a
  link found there with a regular file. The OpenBao unseal-keys and secrets-tree
  EAB files joined this group in the current release; the other files have been
  published by rename for several releases. A link at one of these paths does
  not survive the command that creates the file; for a credential, following a
  link would also mean redirecting its bytes away from the bootroot-managed path.
  The replacement is not silent: bootroot emits one `WARN` naming the path and the
  file the link had pointed at. Whether that warning reaches you depends on which
  program performed the write, because of the programs that write these files
  only `bootroot-agent` installs a log subscriber: a link it replaces while
  renewing on a service host is reported with its other logs. Neither the
  `bootroot` CLI nor `bootroot-remote` installs one, so every replacement they
  make — which is every path in this group written by an operator command
  rather than by the running daemon — happens with nothing displayed anywhere.
  After a command that writes one of these files, check the path with `ls -l`
  if you had a link there.

## bootroot infra up

Starts OpenBao/PostgreSQL/step-ca/HTTP-01 responder via Docker Compose and
checks readiness.
This command assumes OpenBao/PostgreSQL/HTTP-01 responder run on the **same
machine as step-ca**. If you deploy them on separate machines, use manual
setup instead of the CLI.

### Inputs

- `--compose-file`: compose file path (default `docker-compose.yml`)
- `--services`: services to start (default `openbao,postgres,step-ca,bootroot-http01`)
- `--image-archive-dir`: local image archive directory (optional)
- `--restart-policy`: container restart policy (default `always`)
- `--openbao-url`: OpenBao API URL (default `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: allow library-default key exchange
  (X25519MLKEM768 first, then classical groups) and TLS 1.2 or later for HTTPS
  OpenBao verified against the OS trust store, only while no local CA bundle
  exists under `<secrets_dir>/certs/`. No effect with a local bundle (always
  X25519MLKEM768 over TLS 1.3) or on HTTP. Default `false`; otherwise follows
  `state.json`. `bootroot init` records the flag for later commands.
- `--openbao-unseal-from-file`: read OpenBao unseal keys from file
  (dev/test only, environment variable: `OPENBAO_UNSEAL_FILE`)

### Outputs

- Container status/health summary
- Completion message

When a non-loopback OpenBao bind intent is stored in `state.json` (set by
`infra install --openbao-bind`), `infra up` validates that TLS prerequisites
are in place and automatically applies the compose override so OpenBao
listens on the stored address.

Once `bootroot init` has run, `infra up` also applies the responder config
override `init` generated in `compose-overrides/`, whatever the HTTP-01
admin bind is. That override is what mounts the rendered responder config,
so a responder that `infra up` recreates keeps the config carrying the
deployment's HMAC. Before `init` has run there is no override, and the
responder runs on the bundle's `responder.toml.compose`, on which it serves
challenges but refuses registrations with `503`.

Once `bootroot init` has run, `infra up` also applies the PostgreSQL TLS
override `init` wrote at `compose-overrides/docker-compose.postgres-tls.yml`,
when the compose file declares `postgres`. It starts PostgreSQL with TLS 1.3
and X25519MLKEM768 only and mounts its certificate and `pg_hba.conf`; without
it, Compose would recreate PostgreSQL without TLS and step-ca's
`verify-full` connection would be refused. An override that publishes any
guarded service on a non-loopback address is refused.

`infra up` takes no `--openbao-user` and leaves `BOOTROOT_OPENBAO_USER` as
`.env` records it. When it is recorded, the TLS check above does not read
OpenBao's key, which belongs to that uid: it requires the key to be a
regular file owned by `<uid>:0` at mode `0600`.

`infra up` takes no `--postgres-user` either, and leaves
`BOOTROOT_POSTGRES_USER` as `.env` records it.

After upgrading to this version, the first `infra up` recreates the
`openbao` and `postgres` containers because their service definitions
changed; OpenBao comes back sealed and is unsealed as after any restart.

### Failure conditions

The command is considered failed when:

- docker compose/pull failures
- Missing or unhealthy containers
- `BOOTROOT_OPENBAO_USER` is recorded and OpenBao's TLS key is not a
  regular file owned by `<uid>:0` at mode `0600`
- A non-loopback OpenBao bind intent is stored but TLS certificate/key or
  `openbao.hcl` TLS configuration is missing
- A non-loopback OpenBao bind intent is stored but the compose override
  file is missing
- An override `infra up` needs exists only at its place below `secrets/`
  from releases up to `0.7.0`; the error names both paths (see
  [Operations](operations.md#compose-overrides-beside-the-compose-file))
- The compose directory is not a directory, or is group- or world-writable
- `compose-overrides/` or an override in it is a link, owned by an account
  other than root, the account running bootroot or the owner of the compose
  directory, or group- or world-writable

### Examples

```bash
bootroot infra up
```

## bootroot infra install

Performs zero-config first-time setup. Generates `.env` with a random
PostgreSQL password, creates `secrets/` and `certs/` directories, and brings
up Docker Compose services (building local images by default). This is the
recommended entry point on a fresh clone. Use `bootroot infra up` to restart
an already-configured environment.

For a prebuilt or air-gapped install — no source tree and no network at
install time — combine `--compose-file docker-compose.deploy.yml`,
`--image-archive-dir <dir>`, and `--no-build`. The deploy compose carries
no `build:` contexts (every service references a prebuilt, interpolatable
`image:` tag), the archive directory supplies the images via `docker load`,
and `--no-build` uses them as-is instead of rebuilding from source. See
[Air-gapped install](#air-gapped-install) below.

### Inputs

- `--compose-file`: compose file path (default `docker-compose.yml`)
- `--instance-name <name>`: this install's identity (default `bootroot`).
  It names the Docker Compose project, so the created containers carry
  `com.docker.compose.project=<name>` and the created volumes are
  `<name>_openbao-data`, `<name>_postgres-data`, and so on. The value is
  recorded as `BOOTROOT_INSTANCE` in the compose directory's `.env`;
  every later command — `status`, `infra up`, `init`, `reinit`, `clean`,
  `rotate`, `monitoring …` — reads it back from there and has no flag of
  its own. Allowed: lowercase ASCII letters, digits and `-`, starting
  with a letter or digit, at most 39 characters (the limit leaves room
  for the longest container-name suffix inside a 63-octet DNS label).
  Re-running `infra install` without the flag keeps the recorded value
  instead of resetting it to `bootroot`.
- `--services`: services to start (default `openbao,postgres,step-ca,bootroot-http01`)
- `--image-archive-dir`: local image archive directory (optional).
  When set, every `.tar`/`.tgz`/`.tar.gz` archive in the directory is
  `docker load`ed and `docker compose pull` is skipped, so the images can
  be made present locally without network access.
- `--no-build`: run `docker compose up --no-build --pull never` instead of
  the default `--build`. Uses an already-loaded image exactly as-is and
  fails loudly when a tagged image is absent, never reaching a registry
  (unlike a plain `up`, which would silently build a missing image, or a
  bare `--no-build`, which would still pull an absent image-only service
  under Compose's default `missing` pull policy). The default stays
  `--build` so the fresh-clone developer experience is unchanged. Pair with
  `--image-archive-dir` for an air-gapped install.
- `--restart-policy`: container restart policy (default `always`)
- `--openbao-url`: OpenBao API URL (default `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: accepted for CLI symmetry only.
  `infra install` makes no OpenBao API connection and does not read or apply
  this flag or the recorded setting. It preserves the recorded value when
  rewriting `state.json`; use `bootroot init` to change it.
- `--openbao-bind <IP>:<port>`: bind OpenBao to a
  non-loopback address for multi-host deployments (optional).
  Records the bind intent in state and generates a compose
  override file. The override is **not** applied during
  `infra install`; it is first applied by `bootroot init` or
  `infra up` after TLS is validated. Default remains
  `127.0.0.1:8200`.
- `--openbao-tls-required`: required acknowledgment flag when
  `--openbao-bind` specifies a non-loopback address.
  Confirms that TLS will be enforced before the non-loopback
  port is published.
- `--openbao-bind-wildcard`: required confirmation flag when
  `--openbao-bind` uses a wildcard address (`0.0.0.0` or
  `[::]`). Without this flag, wildcard binding is rejected.
- `--openbao-advertise-addr <IP>:<port>`: required when
  `--openbao-bind` uses a wildcard address. Specifies the
  routable address that remote bootstrap artifacts will use
  to reach OpenBao. Must be a specific IP (not wildcard or
  loopback). Persisted in `state.json` as
  `openbao_advertise_addr` at install time; the CN-side
  `openbao_url` remains at the install-time loopback URL
  until `bootroot init` rewrites it to the bind-derived
  HTTPS URL after TLS validation.
- `--stepca-bind <IP>:<port>`: publish step-ca's ACME directory on a
  non-loopback address for multi-host deployments (optional). Records
  `stepca_bind_addr` in state and generates a compose override at
  `compose-overrides/docker-compose.stepca-exposed.yml`. The override is
  **not** applied during `infra install`; `bootroot init` and `infra up`
  apply it. Default remains `127.0.0.1:9000`. There is no
  `--stepca-tls-required` companion — step-ca's ACME directory always
  terminates TLS. The address also becomes a SAN on step-ca's own
  certificate; see below.
- `--stepca-bind-wildcard`: required confirmation flag when
  `--stepca-bind` uses a wildcard address (`0.0.0.0` or `[::]`).
- `--stepca-advertise-addr <IP>:<port>`: required when `--stepca-bind`
  uses a wildcard address. Records the routable ACME directory address
  in `state.json` as `stepca_advertise_addr`. Must be a specific IP,
  and is rejected alongside a specific (non-wildcard) bind.
- `--postgres-host-port <N>`: host-side `PostgreSQL` published port.
  Overrides `POSTGRES_HOST_PORT` from `.env` and the process
  environment. When unset, the published default is **5433** so
  bootroot does not claim the conventional 5432 out of the box.
- `--openbao-host-port <N>`: host-side OpenBao published port.
  Overrides `OPENBAO_HOST_PORT` from `.env` and the process
  environment. Default **8200**.
- `--stepca-host-port <N>`: host-side step-ca published port.
  Overrides `STEPCA_HOST_PORT` from `.env` and the process
  environment. Default **9000**.
- `--http01-admin-host-port <N>`: host-side HTTP-01 responder admin API
  published port. Overrides `HTTP01_ADMIN_HOST_PORT` from `.env` and the
  process environment. Default **8080**.
- `--openbao-user <uid>:<gid>`: run the OpenBao server as this host uid
  and gid instead of the image's `openbao` user (optional). The value is
  two decimal numbers of ASCII digits, each from `1` to `4294967294`,
  separated by one `:`; surrounding whitespace is trimmed, and `0`,
  `4294967295`, names, signs, a missing half or a third field are refused
  before anything is written. It is never looked up in a user database
  and need not exist on the host. It is recorded in canonical decimal
  (`01:02` as `1:2`) as `BOOTROOT_OPENBAO_USER` in the compose
  directory's `.env`, and both base compose files read it from there by
  interpolation, so every `docker compose` run in that directory —
  including one that names only the base file — starts OpenBao as that
  uid. At every start OpenBao's entrypoint re-owns the raft volume, and
  the audit directory and its active `audit.log` (never the registrar's
  `rotation-intent.json` or the rotated audit generations), to it. The
  TLS key `init` and `rotate infra-cert` issue is then owned by `<uid>:0`
  at mode `0600` instead of being `0644`, and when an OpenBao TLS key is
  already on disk, `infra install` hands it to the uid before it starts
  the stack, so adopting the option, or changing the value, on an
  installed stack leaves OpenBao able to read its key. A later
  `infra install` without the option keeps the recorded value, and no
  command clears it. Removing it from `.env` on an installed stack is not
  supported: OpenBao, back on the image's `openbao` user, could then open
  neither the raft volume nor the TLS key that were handed to the given
  uid. A malformed value in `.env` is refused by every bootroot command
  that reads it, and OpenBao's entrypoint also refuses to start, before it
  re-owns anything, on a value that is not two non-zero decimal numbers
  joined by one `:`. Docker Compose prefers an exported
  `BOOTROOT_OPENBAO_USER` to `.env`, even an empty one, so bootroot
  refuses to run while the shell exports a value that differs from the
  one `.env` records, or exports it empty while `.env` records one.
- `--postgres-user <uid>:<gid>`: run step-ca's PostgreSQL as this host uid
  and gid instead of the image's `postgres` user, uid 999 (optional). This
  is the host identity of the PostgreSQL container, not a database role:
  the role step-ca connects as stays `POSTGRES_USER`, set by `init
  --db-user`. The value is validated exactly as `--openbao-user` is, and
  refused before anything is written. It is recorded in canonical decimal
  as `BOOTROOT_POSTGRES_USER` in the compose directory's `.env`, and both
  base compose files read it from there by interpolation, so every
  `docker compose` run in that directory — including one that names only
  the base file — starts PostgreSQL as that uid. At every start
  PostgreSQL's entrypoint, still running as root, re-owns every entry of
  its data volume whose owner differs (never a link's target) to the uid
  and gid, then drops to them; an existing cluster is started as the uid,
  and a fresh volume is initialised as it. The TLS key `init`, `rotate
  infra-cert` and `rotate ca-key` issue is then owned by `<uid>:0` instead
  of `999:0`, still at mode `0600`, while `postgres/tls/` and `server.crt`
  stay with the owner of `secrets/`; when a PostgreSQL TLS key is already
  on disk, `infra install` hands it to the uid before it starts the stack,
  so adopting the option, or changing the value, on an installed stack
  leaves PostgreSQL able to read its key. A later `infra install` without
  the option keeps the recorded value, and no command clears it. Removing
  it from `.env` on an installed stack is not supported: PostgreSQL, back
  on uid 999, cannot read a key handed to the given uid until `rotate
  infra-cert` re-issues it. A malformed value in `.env` is refused by
  every bootroot command that reads it, and PostgreSQL's entrypoint also
  refuses to start, before it re-owns anything, on a value that is not two
  non-zero decimal numbers joined by one `:`. Docker Compose prefers an
  exported `BOOTROOT_POSTGRES_USER` to `.env`, even an empty one, so
  bootroot refuses to run while the shell exports a value that differs
  from the one `.env` records, or exports it empty while `.env` records
  one.
- `--registrar-endpoint-host <label>`: enable the registrar endpoint on
  this host (optional). The bootroot host's single DNS label — never an
  FQDN or a composed name — validated as `bootroot registrar issue
  --host` validates it. Requires `--registrar-endpoint-domain`.
- `--registrar-endpoint-domain <domain>`: the deployment domain the
  bootroot-internal SAN is composed under, validated as `bootroot
  registrar issue --domain` validates it. Requires
  `--registrar-endpoint-host`.

#### Registrar endpoint predicate

`--registrar-endpoint-host` and `--registrar-endpoint-domain` record the
predicate `bootroot init` reads to provision a registrar endpoint host:
`registrar_endpoint = { enabled: true, domain, host }` in the
`state.json` of the working directory, the same file the bind flags
record their intent in. Each flag requires the other; passing only one
is a usage error with exit code `2`. The values come from the flags only
and are never derived from the machine's hostname.

The values are validated, and the recorded predicate checked, before
anything is created, started or written, so a refused run leaves the
host as it found it. With both flags given, what `infra install` does
depends on what `state.json` already records:

1. **No `state.json` yet**: creates it with the install-time
   `openbao_url`, the default `kv_mount`, and the enabled predicate.
2. **No `registrar_endpoint`, or one with `enabled = false`**: records
   the enabled predicate with the given values. Every other member is
   left as it was.
3. **An enabled entry with the same `host` and `domain`**: writes
   nothing for the predicate, and prints the same "recorded" line so a
   re-run reads the same. The bind flags on the same run still rewrite
   `state.json` as they always do.
4. **An enabled entry with a different `host` or `domain`**: refuses,
   naming both the recorded and the requested values.

A different `host` or `domain` is refused because the bootroot-internal
credential's SAN, `001.bootroot-registrar-internal.<host>.<domain>`, is
composed from them, and changing them would strand the credential
already on disk. `infra install` offers no way to change them.

**Without either flag, `infra install` leaves the recorded
`registrar_endpoint` exactly as it is**, enabled or not. This
deliberately differs from the bind flags, which clear their intent when
absent: `init` and `reinit` preserve the predicate as deployment intent,
and clearing it on a flagless re-run would leave an endpoint host that
`init --agent-config` refuses. Switching an endpoint off stays the
two-edit procedure under
[Sizing the reserve](operations.md#sizing-the-reserve).

A `state.json` created here is one `bootroot init` then asks to
overwrite, as it does after a bind flag created one; pass
`--overwrite-state` to answer that prompt non-interactively. `init`
carries the predicate through that rewrite.

#### Instance identity and the Compose project

`--instance-name` is the whole identity of an install. bootroot passes it
to every `docker compose` invocation as `-p <name>`, so an install that
declares one stops sharing another install's project — and therefore its
volumes.

The project a command acts on is resolved in this order:

1. `COMPOSE_PROJECT_NAME` from the invoking environment, when non-empty;
2. `--instance-name`, on `infra install` only;
3. `BOOTROOT_INSTANCE` from the `.env` beside the compose file the
   command was handed;
4. the literal `bootroot`.

An exported `COMPOSE_PROJECT_NAME` overrides the Compose project name for
a single invocation and nothing else. It is Docker Compose's own feature:
it is used verbatim, is **not** validated against the `--instance-name`
rules, and is **never** recorded in `.env`. A fresh install run under one
creates the stack in the exported project but still records the identity
it would have had without it, so every later command against that stack
needs the same variable exported. Use it for throwaway stacks (this
repository's E2E harness does); use `--instance-name` for anything
durable.

It outranks `--instance-name` because every other command resolves the
project from it too: an install that ignored it would create the stack in
one project while the shell that ran it addressed another, leaving a
`clean` that removes nothing and a `status` that reports on nothing. The
two together are therefore a legitimate combination rather than a
conflict — the exported variable decides the project, the flag decides
the recorded identity every container is named after, and the two may be
different strings. That is what lets the E2E harness give each run a
39-character instance name and a longer project derived separately from
the same run identifier.

Co-locating two bootroot instances on one host requires giving each a
distinct `--instance-name`. Two installs that both take the default
identity share one project and one set of volumes, and the second adopts
the first's containers.

Container names follow the identity too: an install with
`--instance-name insight` creates `insight-openbao`, `insight-postgres`,
`insight-ca`, `insight-http01`, `insight-prometheus`,
`insight-grafana`, `insight-grafana-public`,
`insight-openbao-agent-stepca` and `insight-openbao-agent-responder`.
The same value is the in-network DNS name and the certificate SAN, so
the OpenBao Agents target `https://insight-openbao:8200`, the responder
admin API defaults to `http://insight-http01:8080`, and step-ca's
`dnsNames` carry `insight-ca` alongside the unchanged `localhost` and
`stepca.internal`. With no identity declared everything renders
`bootroot-*` exactly as before.

#### Host-side published ports

All four core services publish through a compose interpolation
(`${OPENBAO_HOST_PORT:-8200}`, `${STEPCA_HOST_PORT:-9000}`,
`${HTTP01_ADMIN_HOST_PORT:-8080}`, `${POSTGRES_HOST_PORT:-5433}`), so
two bootroot instances can share a host. Each value is resolved with the
same precedence Docker Compose applies: the flag, else the process
environment, else `<compose-dir>/.env`, else the compile-time default.
An unparseable value falls through to the next source. A flag that is
supplied is upserted into `<compose-dir>/.env` and injected into the
`docker compose` subprocesses, so it wins over an inherited shell
variable.

Only the host-side port number is configurable. The publication stays
loopback-only (`127.0.0.1:`); non-loopback publication remains the job
of `--openbao-bind` / `--stepca-bind` / `--http01-admin-bind`, which
carry their own port for the override files they write. The two are
independent and may both be supplied. The shipped compose files derive
their container names from the recorded identity, so a second instance
on the same host needs no compose file of its own.

A non-default OpenBao host port is picked up automatically: `bootroot
init`, `bootroot status`, `bootroot reinit`, and `infra install`'s own
`state.json` writes derive the OpenBao URL from it whenever
`--openbao-url` is left at its default `http://localhost:8200`. An
explicitly supplied `--openbao-url` is always used verbatim, and a
recorded non-loopback OpenBao bind intent still wins over the host port
during `reinit`. `rotate` and `service` read `state.openbao_url` and
`state.openbao_allow_classical_key_exchange`, so they follow the URL and
profile setting once `init` has recorded them.

step-ca and HTTP-01 client URLs are **not** derived from their host
ports. A deployment running step-ca or the responder on a non-default
host port must pass `--responder-url`, `--agent-server` and
`--agent-responder-url` explicitly.

Before invoking `docker compose up`, `infra install` runs a TCP bind
preflight on every host-side port the active compose stack publishes
(`PostgreSQL`, `OpenBao`, `step-ca`, `bootroot-http01`), using the
resolved port for each — not the compose default. On collision
it aborts with the busy port, a best-effort PID/command hint via
`lsof`, and the recommended remediation naming both the `.env`
variable and the flag, instead of leaving earlier
services running while a later one fails to bind (#588 §4). The
preflight always checks the localhost ports because `infra install`
runs `docker compose up` against the base compose file only —
`--openbao-bind` / `--http01-admin-bind` / `--stepca-bind` write
override files for `infra up` / `init` but are not layered into the
install-time `up`. A port that the instance's own running container
already publishes on `127.0.0.1` for that service (as
`docker compose port <service> <container port>` reports it) is not
bound but left to `docker compose up`, which reuses or recreates the
container, and `infra install` prints a line naming the port and the
service. So `infra install` can be run again over its own running
stack, for example after an `init` that failed. A port held by
anything else — a host process, another Compose project or instance,
this instance's container for a different service, or a wildcard
(`0.0.0.0`) publish — is still refused as above, and when Docker
cannot answer the query every port is bind-checked as before.

#### step-ca certificate SANs

`--stepca-bind` and `--stepca-advertise-addr` do more than move the
publish: `bootroot init` derives step-ca's own serving-certificate name
set from them. The set is always the three defaults (`localhost`,
`bootroot-ca`, `stepca.internal`) plus the bind address's IP, plus the
advertise address's IP when one is recorded. A wildcard bind
contributes `127.0.0.1` (and `::1` for `[::]` / `[::0]`) rather than
the wildcard itself, and no name is ever emitted twice. IP entries land
in the certificate as `IP Address` SANs, so an off-host consumer can
verify `https://<IP>:9000/acme/acme/directory` against the distributed
CA bundle without a hostname override.

Changing the bind on an installed system requires re-running `bootroot
init` to take effect. `infra install` only records the intent; the
following `init` reconciles `secrets/config/ca.json`'s top-level
`dnsNames` to the derived set — in both directions, so clearing the
intent restores exactly the three default names — and restarts step-ca
so it re-issues its serving certificate from the updated configuration.
`step ca init` is not re-run and `secrets/secrets/root_ca_key` /
`secrets/secrets/intermediate_ca_key` are untouched, so previously
issued certificates and distributed CA bundles stay valid.

The same `init` also regenerates `templates/ca.json.ctmpl` with the
derived names and restarts the `bootroot-openbao-agent-stepca` sidecar
onto it. The sidecar re-renders `ca.json` from that template on a fixed
interval, so without the restart it would put the pre-repair name set
back within seconds and step-ca would drop the address SAN on its next
restart.

If a later step of the same `init` fails, the rollback restores
`ca.json` and `templates/ca.json.ctmpl` together and restarts the
sidecar back onto the restored template, so the pre-`init` name set is
what survives — the template and the sidecar are covered by the same
rollback as `ca.json` rather than left one step ahead of it.

### Outputs

- Generated `.env` file with random PostgreSQL credentials
- Created `secrets/` and `certs/` directories
- Container status/health summary
- Completion message
- When `--openbao-bind` is used: compose override file at
  `compose-overrides/docker-compose.openbao-exposed.yml` and
  bind intent recorded in `state.json`

`infra install` applies none of the overrides `bootroot init` writes, since
it runs before `init`. Run again over an initialised stack, it recreates
PostgreSQL without its TLS override, as it does the responder without its
config override; `bootroot infra up` restores both.

### Failure conditions

The command is considered failed when:

- docker compose build/pull failures
- Missing or unhealthy containers
- `--openbao-bind` format is invalid (must be `<IP>:<port>` with a
  valid IP address)
- `--openbao-bind` with a non-loopback address without
  `--openbao-tls-required`
- `--openbao-bind` with a wildcard address (`0.0.0.0` or `[::]`)
  without `--openbao-bind-wildcard`
- `--openbao-bind` with a wildcard address without
  `--openbao-advertise-addr`

### Examples

```bash
bootroot infra install
```

Multi-host deployment with a specific bind address:

```bash
bootroot infra install --openbao-bind 192.168.1.10:8200 --openbao-tls-required
```

Wildcard binding (requires explicit confirmation and an advertise address):

```bash
bootroot infra install \
  --openbao-bind 0.0.0.0:8200 \
  --openbao-tls-required \
  --openbao-bind-wildcard \
  --openbao-advertise-addr 192.168.1.10:8200
```

### Air-gapped install

A prebuilt / air-gapped installer stages a small set of files next to the
deploy compose — no source checkout — pre-loads the release-built images
from local tarballs, and brings the stack up without rebuilding or pulling:

```bash
bootroot infra install \
  --compose-file docker-compose.deploy.yml \
  --image-archive-dir ./images \
  --no-build
```

The default install services (`openbao`, `postgres`, `step-ca`,
`bootroot-http01`) need only two source-tree config files staged alongside
`docker-compose.deploy.yml`: `openbao/openbao.hcl` and
`responder.toml.compose`. `infra install` itself generates `.env` (with the
random PostgreSQL password) and creates the `secrets/` and `certs/`
directories.

Every image reference in the deploy compose is interpolated from an
environment variable — `OPENBAO_IMAGE`, `POSTGRES_IMAGE`,
`BOOTROOT_STEP_CA_IMAGE`, and `BOOTROOT_HTTP01_IMAGE` — so an installer can
name the images its archives restore. Set them in `.env` or the process
environment; unset variables fall back to the release defaults.
`BOOTROOT_HTTP01_IMAGE` is read by the default `docker-compose.yml` too,
where it names the tag the responder build is written to — that is how two
installs on one host avoid building over each other's image; unset, it is
`bootroot-http01-responder:latest` as before.

`--no-build` implies `--pull never`, so `infra install` never contacts a
registry in this mode: an absent image fails the install loudly rather than
being silently fetched from the network (defeating the air gap) or
substituted for the preloaded release payload.

#### Runtime image pins

The registry images the default stack runs are pinned in
`deploy/runtime-images.json`, one entry per runtime role:

- `openbao` — `docker.io/openbao/openbao`, tag `2.7.2`: the OpenBao server
  and the `openbao-agent-stepca` / `openbao-agent-responder` sidecars
  `init` generates.
- `postgres` — `docker.io/library/postgres`, tag `18.6`: step-ca's
  database.
- `step-ca` — `docker.io/smallstep/step-ca`, tag `0.30.2`: the CA server,
  and the init, TLS, rotation and ownership helper containers.

Each entry also records a SemVer comparison version (`18.6.0` for
PostgreSQL's `18.6` tag), the approved registry index digest, and the
supported platforms. The pins live there, not in the Compose values:

- Release preparation pulls each image by its digest for the release
  platform (`docker pull --platform linux/amd64 <repository>@<digest>`),
  tags it with the lookup tag the Compose defaults and the helper
  containers name (`openbao/openbao:2.7.2`, `postgres:18.6`,
  `smallstep/step-ca:0.30.2`), and saves the archive from that tag.
- An offline install runs exactly the tags the archives restore. Leave the
  image variables unset or set them to those tags. Do not put a `@sha256:`
  reference in `BOOTROOT_STEP_CA_IMAGE` or any other image variable for an
  offline install: `docker save` / `docker load` does not guarantee that the
  registry digest survives as a RepoDigest, so the reference may not
  resolve against the loaded image. Digest references remain fine for
  online Docker use outside this flow.
- These lookup tags are today's names. bootler's release tooling will
  later normalize offline image references to per-product aliases
  (`runtime.invalid/<namespace>/<component>/<dependency>:cfg-<full-config-hash>`);
  bootroot does not implement that migration yet, and the OpenBao Agent and
  step-ca helper images are still the fixed lookup tags above.

The declaration covers the default production stack only. The monitoring
services (`prometheus`, `grafana`, `grafana-public`, behind the `lan` and
`public` profiles) are outside it and their images are not declared;
shipping monitoring would need its own product decision and declaration.
The HTTP-01 responder image is built by bootroot rather than pulled, and the
responder Dockerfile's `rust` and `debian` bases are build inputs, so none
of them is declared. The initial pins support `linux/amd64` only: an
`aarch64` release is blocked until arm64 is selected, evidenced and tested
explicitly.

Two commands check the source against the declaration; neither check reads
a registry.

`scripts/validate-runtime-images.sh` checks the declaration and the Compose
sources:

- The declaration's schema-1 format: its fields, digests, SemVer versions
  and platforms.
- Coverage and consistency across both `docker-compose.yml` and
  `docker-compose.deploy.yml`: every default service running a declared
  role names the declared repository and tag, no role runs undeclared, and
  no declared role goes unrun. A service running a declared role must pull
  its image, not build it, and must not request a platform other than
  `linux/amd64`.
- Environment isolation: each Compose file is rendered with an explicit
  env file and a scrubbed environment, so neither a checkout's `.env` nor
  an image or profile variable in the caller's environment stands in for
  the source default.
- Profile and service classification: the monitoring services stay behind
  the `lan` and `public` profiles, the HTTP-01 responder keeps its
  product-built repository, and a service that is none of these nor a
  declared role, or that uses an unknown profile, fails the check.
- The OpenBao image the CI workflow pre-pulls for the real-daemon TLS test
  must be the declared one.

The image references in Rust source are not checked by that script.
Rust tests run by `cargo test` read the same declaration and check them:
`OPENBAO_AGENT_IMAGE` and the `image:` of each OpenBao Agent sidecar in
the Compose override `init` generates; `STEP_CA_HELPER_IMAGE` and the image
in the argv the production step-ca helper calls pass to Docker (CA
initialization, HTTP-01 admin TLS issuance, CA key regeneration and
step-ca password rotation); and the PostgreSQL and OpenBao image constants
the integration tests run, along with the image the `bootroot rotate`
binary's step-ca password helper calls pass. These tests compare the
repository and tag only.

Changing a pin — a new tag, or a new digest for the same tag — is a source
change: edit `deploy/runtime-images.json` in a new commit, together with the
Compose defaults and code references for a tag change. Approving pins for a
product release is a separate gate. The product owners approve the exact
bootroot revision and pins after exact-image compatibility tests (PostgreSQL
provisioning; step-ca issuance, renewal and database rotation; OpenBao
server, Agent template rendering and credential rotation). A successful
pull, a matching version or a passing schema check is not that approval.

## bootroot init

Initializes OpenBao, configures policies/AppRole, initializes step-ca, and
registers required secrets.

### Inputs

Input priority is **CLI flags > environment variables > prompts/defaults**.

- `--openbao-url`: OpenBao API URL (default `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: allow library-default key exchange
  (X25519MLKEM768 first, then classical groups) and TLS 1.2 or later for HTTPS
  OpenBao verified against the OS trust store, only while no local CA bundle
  exists under `<secrets_dir>/certs/`. No effect with a local bundle (always
  X25519MLKEM768 over TLS 1.3) or on HTTP. Default `false`, including when
  re-running `init`; records the flag value in `state.json` for later commands.
- `--kv-mount`: OpenBao KV v2 mount path (default `secret`)
- `--secrets-dir`: secrets directory (default `secrets`)
- `--compose-file`: compose file used for infra checks (default `docker-compose.yml`)
- `--enable <feature,...>`: enable optional features (comma-separated).
  Values: `auto-generate`, `show-secrets`, `db-provision`, `db-check`
- `--skip <phase,...>`: skip optional phases (comma-separated).
  Values: `responder-check`
- `--summary-json`: write init summary as machine-readable JSON
  (it may include sensitive fields such as `root_token`). The path is
  preflight-checked before any OpenBao work begins: init refuses to
  start if the path is a directory, an unwritable existing file, a
  world-/group-readable existing file, or sits under an uncreatable or
  read-only parent. This avoids the partial-init trap in which init
  completes against OpenBao and only then fails to write the summary,
  leaving the freshly issued root token and unseal keys captured
  nowhere.
- `--root-token`: OpenBao root token (environment variable:
  `OPENBAO_ROOT_TOKEN`). Required for normal apply mode. Optional in preview
  mode (`--print-only`/`--dry-run`), but required if you want trust preview
  output.
  When OpenBao is newly initialized in the current run, init can use the
  generated token in its internal flow without manual token entry. For an
  already-initialized OpenBao, you must provide a token via
  `--root-token`/env/prompt. `bootroot` does not maintain a built-in
  persistent root-token store.
- `--unseal-key`: OpenBao unseal key (repeatable, environment variable: `OPENBAO_UNSEAL_KEYS`)
  You can pass the same option multiple times
  (for example: `--unseal-key k1 --unseal-key k2 --unseal-key k3`).
  For env input, pass a comma-separated list
  (for example: `OPENBAO_UNSEAL_KEYS="k1,k2,k3"`).
- `--openbao-unseal-from-file`: read OpenBao unseal keys from file
  (dev/test only, environment variable: `OPENBAO_UNSEAL_FILE`)
- `--stepca-password`: step-ca password value (stored at `secrets/password.txt`,
  environment variable: `STEPCA_PASSWORD`)
- `--db-dsn`: PostgreSQL DSN for step-ca. `init` stores it with host
  `postgres`, port `5432`,
  `sslmode=verify-full&sslrootcert=/home/step/certs/root_ca.crt`, replacing
  whatever `sslmode` and `sslrootcert` it carried
- `--db-admin-dsn`: PostgreSQL admin DSN (environment variable: `BOOTROOT_DB_ADMIN_DSN`)
- `--db-user`: PostgreSQL user for step-ca (environment variable: `BOOTROOT_DB_USER`)
- `--db-password`: PostgreSQL password for step-ca (environment variable: `BOOTROOT_DB_PASSWORD`)
- `--db-name`: PostgreSQL database name for step-ca (environment variable: `BOOTROOT_DB_NAME`)
- `--db-timeout-secs`: DB connectivity timeout (seconds, default `2`)
- `--http-hmac`: HTTP-01 responder HMAC (environment variable: `HTTP01_HMAC`)
- `--responder-url`: HTTP-01 responder admin URL (optional, environment
  variable: `HTTP01_RESPONDER_URL`)
- `--responder-timeout-secs`: how long a *single* request to the responder
  may take before it is aborted (seconds, default `5`)
- `--responder-ready-timeout-secs`: how long `init` waits for the responder
  to start serving at all (seconds, default `60`). The responder check
  retries its registration every 500 ms for up to this long while the
  connection is refused — a container that has not finished binding its
  admin port. Raising `--responder-timeout-secs` does not help there,
  because a refused connection fails instantly instead of waiting out the
  request timeout. A responder that *answers* with a non-success status
  fails the check immediately, without consuming this budget: that is a
  wrong responder URL or a wrong HMAC, not a slow start. This budget bounds
  the whole wait, not just the gaps between retries: a request still in
  flight when it expires is aborted, so setting `--responder-timeout-secs`
  higher than this value cannot make `init` wait longer than it.
- `--stepca-provisioner`: step-ca ACME provisioner name (default `acme`)
- `--cert-duration`: `defaultTLSCertDuration` embedded in the ACME
  provisioner named by `--stepca-provisioner` in `ca.json` /
  `ca.json.ctmpl` (default `24h`, matches step-ca's own default). The
  value is written as a literal in `ca.json.ctmpl` so it survives
  OpenBao Agent render cycles. Must be strictly greater than the
  daemon's `renew_before` (default `16h`); otherwise every newly
  issued certificate is flagged for immediate renewal and init fails
  validation. To change this value after init, use
  `bootroot ca update --cert-duration <value>` followed by
  `bootroot ca restart`.
- `--secret-id-ttl`: role-level `secret_id` TTL for AppRole roles
  created during init (default `24h`). The value is recorded in
  `state.json` and also governs the service AppRoles that
  `bootroot service add` creates later (registrar-minted roles use
  `[registrar] role_secret_id_ttl` instead). Set this to at least 2× your
  planned rotation interval so that a missed run does not expire
  credentials. `24h` is the security-conservative default; use `48h` or
  longer when operational slack is more important than minimising
  exposure. Values above `48h` emit a warning; values above `168h` are
  rejected. A rotation-cadence reminder is always printed to stderr.
  Per-service overrides can be set later with
  `bootroot service add --secret-id-ttl` or
  `bootroot service update --secret-id-ttl`.
  See [Operations > SecretID TTL and rotation cadence](operations.md#secretid-ttl-and-rotation-cadence).
- `--rotate-bound-cidrs`: CIDR ranges to bind the two rotate AppRole
  credentials (`bootroot-runtime-rotate-role`,
  `bootroot-infra-rotate-role`) to (repeatable, e.g.
  `--rotate-bound-cidrs 10.0.0.5/32`). Recorded in `state.json` and
  re-applied to every self-minted rotate `secret_id`. Supply the source
  IP OpenBao sees for the control-plane host — it varies by deployment
  mode, so bootroot never auto-derives it; omitted means no binding
  (opt-in). Host-boundary control, not process isolation. See
  [Operations > The rotate credentials' own secret_ids (self-mint)](operations.md#the-rotate-credentials-own-secret_ids-self-mint).
- `--eab-kid`, `--eab-hmac`: manual EAB input
  (environment variables: `EAB_KID`, `EAB_HMAC`). When both are
  provided, init validates them (non-empty `kid`; `hmac` must
  base64url-decode to at least 16 bytes) and forwards them to the
  ACME `newAccount` request. The bundled OSS step-ca does not support
  EAB, so these flags apply only when targeting an EAB-capable CA
  (for example, a commercial Smallstep Certificate Manager
  deployment). The interactive EAB prompt re-prompts on validation
  failure rather than silently accepting garbage (#588 §3a).
- `--no-eab`: skip the EAB prompt and persist no EAB credentials.
  Conflicts with `--eab-kid`/`--eab-hmac`. Recommended for OSS
  step-ca and CI flows that never use EAB (#588 §3b).
- `--save-unseal-keys`: skip the "Save unseal keys to file?" prompt and
  persist the freshly generated unseal keys to
  `<secrets_dir>/openbao/unseal-keys.txt` (mode `0600`). Equivalent to
  answering `y` at the prompt. Conflicts with `--no-save-unseal-keys`
  (#603).
- `--no-save-unseal-keys`: skip the "Save unseal keys to file?" prompt
  and do NOT persist the keys to that on-disk path. Requires
  `--summary-json <path>` so the freshly generated keys are captured in
  the 0600 summary file; without it the keys would be lost and would
  brick the next OpenBao restart. Under this flag the cleartext-echo
  fallback is also suppressed (the keys are already in the summary
  JSON, and echoing would leak them into CI logs). Conflicts with
  `--save-unseal-keys` (#603).
- `--overwrite-password`: skip the "Overwrite password.txt?" prompt and
  overwrite the file. Equivalent to answering `y` at the prompt. Silent
  no-op when `<secrets_dir>/password.txt` does not exist (#735).
- `--overwrite-ca-json`: skip the "Overwrite ca.json?" prompt and
  overwrite the file. Equivalent to answering `y` at the prompt. Silent
  no-op when `<secrets_dir>/config/ca.json` does not exist (#735).
- `--overwrite-state`: skip the "Overwrite state.json?" prompt and
  overwrite the file. Equivalent to answering `y` at the prompt. Silent
  no-op when `state.json` does not exist. Needed by automated installs:
  `infra install --stepca-bind`/`--openbao-bind` writes `state.json`
  itself to record the bind intent, so the file `init` asks about is
  the intent the same run recorded seconds earlier — and deleting it
  instead would drop the intent that `init` derives step-ca's
  certificate SANs from (#735).
- `--confirm-db-provision`: skip the "Provision PostgreSQL
  role/database?" prompt and provision. Equivalent to answering `y` at
  the prompt. Does not enable the feature — a silent no-op unless
  `--enable db-provision` is also passed (#735).
- `--agent-config <path>`: the operator's `bootroot-agent` configuration
  file — not the bootroot-internal `agent.toml` that `init` generates
  under the internal credential directory. `init` reads exactly two
  tables from it: `[registrar]`, whose `audit_store_dir` is the single
  definition of where the shared audit store lives, and
  `[registrar_endpoint]`, whose `enabled` value is cross-checked against
  `state.json`'s `registrar_endpoint.enabled`. A disagreement is a hard
  error and nothing is created, rendered or deleted. On a run whose
  `state.json` records an enabled registrar endpoint, the two tables are
  also the endpoint daemon's configuration: `init` first holds them to
  every requirement an enabled endpoint has — `[registrar] state_file`,
  `agent_server` and `agent_responder_url`, the four
  `[registrar_endpoint]` material paths, and each value's own rules —
  refusing a missing or invalid key by name before it creates, renders
  or deletes anything, and then renders both tables, with the same keys
  and values, into `registrar-internal/agent.toml`, the configuration
  the endpoint daemon runs on. Nothing else in the file is copied, and a
  disabled or absent predicate renders nothing. Each run takes the
  tables from its own `--agent-config`; re-running `init` is not a way
  to change them on an initialized host. **Required** on a
  run whose `state.json` records an enabled registrar endpoint, and on a
  run that finds a rendered audit compose override on disk, so the
  daemon's configuration file must exist first. A run that would
  provision the store must also be running as root: an unprivileged one
  is refused before anything is created or rendered, because the store
  would otherwise be created owned by the caller and refused as
  foreign-owned by the next root run. See
  [The shared audit store](operations.md#the-shared-audit-store).

The four flags above are mutually independent: each suppresses exactly
its own prompt, none implies another, and without them the prompts fire
as before (an empty or non-`y` answer still cancels the run).
`--reinit-mode` continues to suppress all four on its own, so
`reinit --yes` stays non-interactive. Set the flags that apply and
`init` clears its pre-flight confirmations with stdin closed; the other
prompts on the run still need their own flags (`--no-eab` or
`--eab-kid`/`--eab-hmac`, `--save-unseal-keys` or
`--no-save-unseal-keys`, and `--root-token`/`--unseal-key` where the
OpenBao state requires them).

A prompt that is reached with nothing left to read — stdin closed, or a
piped answer sequence that ran out — aborts the run with `no input
available (stdin reached EOF / not a terminal)` instead of being
answered. Pressing Enter is unaffected: a blank line is still the empty
answer, the offered default, or `n`. So a script driving `init` over a
pipe must supply one answer per prompt the run reaches, or set the flag
that suppresses it. The one exception is the "Save unseal keys to file
for automatic unseal?" prompt: running out of input there still echoes
the freshly generated keys in cleartext before the run fails, so a
partial init cannot leave them recorded nowhere.

If a previous `init` failed mid-flight and rolled back, OpenBao may
remain initialised in its volume while bootroot has no usable root
token. `init` detects this state on startup and emits an actionable
diagnostic naming three recovery paths (re-supply
`--root-token`/`OPENBAO_ROOT_TOKEN`, run `bootroot clean
--openbao-only`, or perform manual operator action) instead of
bubbling up an opaque `403 permission denied` (#588 §5a).

When `init` provisions the runtime database role/database (i.e. the
`db-provision` feature is enabled), it grants `CREATE, USAGE` on the
target database's `public` schema to the runtime role and persists
the admin DSN it used to a high-privilege OpenBao KV path
(`bootroot/stepca/db_admin`). `bootroot rotate db` reads from that
path so the operator no longer has to pass `--db-admin-dsn` on every
rotation. This KV path is intentionally readable only by
operator/root tokens, not by the runtime AppRole policy. After
`init`'s post-bootstrap `.env` password rotation runs, the persisted
admin DSN is rewritten with the new password whenever the admin user
matches the runtime user being rotated (the bundled same-role
topology); the rotation also resolves the host-side Postgres port
from the compose dir's `.env` / process env (same precedence Docker
Compose uses for `${POSTGRES_HOST_PORT:-5433}`) so the new 5433
default does not silently skip the rotation. The auto-derived
admin DSN built when `--db-admin-dsn` is not supplied (from
`POSTGRES_USER` / `POSTGRES_PASSWORD` in the compose `.env`)
follows the same `${POSTGRES_HOST_PORT:-5433}` precedence for its
port and defaults its host to `127.0.0.1` rather than the
compose-internal `postgres` so the host-side `provision_db_sync`
can reach it on the published port (#588 §1, §2).

The database steps run after `step ca init`, since PostgreSQL serves the
certificate it makes possible. Once PostgreSQL is recreated, `init` waits up
to 60 seconds for it to accept a TLS connection — with the provisioning
admin DSN under `db-provision`, and otherwise with the stored DSN on the
published port — retrying only while the server is not serving yet (the
connection is refused, reset or closed before the TLS handshake completes,
or PostgreSQL is starting up). A certificate verification error, a refused
handshake or an authentication error ends the wait at once and fails `init`
naming PostgreSQL. Then `db-provision` provisions and `db-check` connects
with the stored DSN on the published port. Only after all of them succeed
does `init` write `bootroot/stepca/db` and, with `db-provision`,
`bootroot/stepca/db_admin`, so a DSN that fails them never reaches OpenBao.
A failed `init` does not undo the PostgreSQL change; run `init` again to
complete it.

DB DSN host handling:

- `localhost`, `127.0.0.1`, and `::1` are normalized to `postgres` during
  init.
- Remote hosts like `db.internal` fail during init because they are not
  reachable from the step-ca container runtime.

### Interactive behavior

- Prompts for missing required inputs.
- Checks that inputs are non-empty, match allowed enum values, and have
  valid paths/parent directories.
- Confirms before overwriting `password.txt`, `ca.json`, or `state.json`.
- Prints a plan summary before execution and the final summary after.

### Outputs

- Records `openbao_allow_classical_key_exchange` in `state.json`: `true`
  with the flag, otherwise `false` (omitted from JSON). Re-run `init` to
  change the recorded value.

- OpenBao init/unseal summary and AppRole outputs
- `password.txt` and `secrets/config/ca.json` updates
- step-ca init result and responder check status
- PostgreSQL server certificate in `<compose-dir>/postgres/tls/`, issued on
  every run when the compose file declares a `postgres` service, and recorded
  in `state.json` → `infra_certs` as `postgres`: `server.crt` (mode `0644`) is
  a one-year leaf whose only name is `postgres`, followed by the intermediate
  CA that signed it, and `server.key` is owned by `999:0`, the `postgres` user
  of the PostgreSQL image, at mode `0600` — or by `<uid>:0` when
  `infra install --postgres-user` recorded `BOOTROOT_POSTGRES_USER`
- With that certificate, `<compose-dir>/postgres/pg_hba.conf` (mode `0644`)
  and the compose override
  `compose-overrides/docker-compose.postgres-tls.yml`, written on every run;
  PostgreSQL is recreated with them (`up -d --no-deps --force-recreate
  postgres`) and from then on accepts TCP connections only over TLS 1.3
  with X25519MLKEM768, authenticated with `scram-sha-256`
- When the compose file does not declare `postgres`, nothing
  PostgreSQL-related is issued or written, and a `postgres` entry an earlier
  run recorded is removed from `state.json` → `infra_certs`, so
  `rotate infra-cert` and `rotate ca-key` no longer renew it or signal its
  container. The files already under `<compose-dir>/postgres/` and the
  override in `compose-overrides/` stay on disk until `bootroot clean`
  removes them
- DB connectivity check status (when enabled)
- DB host resolution summary (`from -> to`)
- EAB registration summary
- OpenBao Agent compose override for step-ca/responder (applied automatically)
- Next-steps guidance
- Optional summary JSON file (`--summary-json`) for automation

### Initial OpenBao Agent auth setup for step-ca/responder

Under the current default topology, OpenBao, step-ca, and responder run on
the machine hosting step-ca and share the local `secrets` directory.

In this default topology, `bootroot init` automatically prepares the initial
OpenBao Agent auth setup for step-ca/responder. The core steps are:

- `bootroot-stepca` and `bootroot-responder` are OpenBao AppRole names, and
  `role_id` is a separate identifier issued by OpenBao for each AppRole
- OpenBao issues `role_id`/`secret_id` for each AppRole
- The issued `role_id`/`secret_id` are written to files read by OpenBao Agent
- OpenBao Agent config (`agent.hcl`) is wired to those files via
  `role_id_file_path`/`secret_id_file_path`
- Applies an additional compose settings file as a compose override on top of
  the base `docker-compose.yml` to enable step-ca/responder OpenBao Agent
  services/config, then starts those agents

This model runs dedicated OpenBao Agent instances instead of running OpenBao
Agent directly inside step-ca/responder processes, and in the default compose
topology those dedicated instances are implemented as separate containers
(`openbao-agent-stepca`, `openbao-agent-responder`). In other words, they are
dedicated agent containers with sidecar-like behavior that run alongside
step-ca/responder in the same compose stack.

Generated auth credential file paths (`role_id`/`secret_id`):

- step-ca:
  `secrets/openbao/stepca/role_id`,
  `secrets/openbao/stepca/secret_id`
- responder:
  `secrets/openbao/responder/role_id`,
  `secrets/openbao/responder/secret_id`

Security expectations:

- secrets directories: `0700`
- secret files (`role_id`/`secret_id` and rendered secrets): `0600`
- local trust boundary on the machine hosting step-ca for this bootstrap model

If OpenBao and step-ca/responder are placed on different machines, the local
`secrets` directory sharing model assumed in this section (file-based secret
delivery) no longer applies. In that case, a separate remote auth-setup process
is required for AppRole credential delivery and agent startup, and this
topology is outside the `bootroot` CLI automation scope.

### OpenBao TLS transition for a non-loopback bind

When `state.json` records a non-loopback OpenBao bind intent (written by
`infra install --openbao-bind`), `init` switches the OpenBao listener
from plaintext to TLS at the end of the run: it issues the listener
certificate, rewrites `openbao/openbao.hcl`, and then

1. recreates the OpenBao container unconditionally, because
   `openbao.hcl` is a bind-mounted file whose contents Compose does not
   hash — without a forced recreate the process would keep serving
   plaintext from its old configuration whenever the
   `openbao-exposed` override had already been applied,
2. confirms the live listener answers an OpenBao API request over TLS at
   exactly the URL about to be recorded, verifying against the local
   step-ca trust bundle,
3. unseals the vault, which the recreate left sealed, and only then
4. records the `https://` URL in `state.json` and starts the two infra
   OpenBao Agent containers.

Because the container is recreated, `init` needs unseal keys. It takes
them from exactly one source, in this order, and skips a source only
when it is absent:

1. the keys the run already holds (a fresh install, `--unseal-key`, or
   the keys entered at the bootstrap unseal prompt),
2. `--openbao-unseal-from-file <path>`,
3. `secrets/openbao/unseal-keys.txt` (written by `init
   --save-unseal-keys` or `bootroot openbao save-unseal-keys`),
4. an interactive prompt, when stdin is a terminal.

A source that is present but unusable — unreadable, empty, or holding
keys that leave the vault sealed — fails the run and is named in the
error rather than falling through to the next source. When no source is
available at all, `init` fails **before** recreating the container, so
the running OpenBao is left untouched.

The listener's certificate and key are written to
`<compose-dir>/openbao/tls/server.{crt,key}`. Without
`infra install --openbao-user`, both are `0644`, so the image's `openbao`
user can read them. With it, `openbao/tls` is `0755`, `server.crt` is
`0644`, and `server.key` is handed to `<uid>:0` at mode `0600` by a
one-shot root container that mounts only that directory and runs
`chown --no-dereference`; `init` then checks the key's owner and mode
rather than reading it.

### Failure conditions

The command is considered failed when:

- Unhealthy infra containers
- OpenBao init/unseal/auth failures
- responder check failures (when enabled)
- step-ca init failures
- OpenBao TLS transition failures for a non-loopback bind: no unseal key
  source available, an unusable key source, a listener that does not
  answer over TLS at the recorded URL, or a vault that stays sealed

### Examples

```bash
bootroot init --enable auto-generate --responder-url http://localhost:8080
```

## bootroot status

Checks infra status (including containers) and OpenBao KV/AppRole status.

### Inputs

- `--compose-file`: compose file path (default `docker-compose.yml`)
- `--openbao-url`: OpenBao URL (default `http://localhost:8200`)
- `--openbao-allow-classical-key-exchange`: allow library-default key exchange
  (X25519MLKEM768 first, then classical groups) and TLS 1.2 or later for HTTPS
  OpenBao verified against the OS trust store, only while no local CA bundle
  exists under `<secrets_dir>/certs/`. No effect with a local bundle (always
  X25519MLKEM768 over TLS 1.3) or on HTTP. Default `false`; otherwise follows
  `state.json`. `bootroot init` records the flag for later commands.
- `--kv-mount`: OpenBao KV v2 mount path (default `secret`)
- `--root-token`: token for KV/AppRole checks
  (optional, environment variable: `OPENBAO_ROOT_TOKEN`)
  Without a token, checks are limited to infra/container-level status and do
  not include full KV/AppRole verification.
- `--agent-config`: optional `bootroot-agent` configuration that selects the
  settings used to locate and scan the registrar audit store. When omitted,
  `status` uses `agent.toml` when present and otherwise scans the documented
  default store location.

### Outputs

- Container status summary
- OpenBao/KV summary
- Last successful AppRole `secret_id` rotation (when recorded in
  `state.json`), plus a dead-man **warning** when that timestamp is
  older than half the rotate roles' `secret_id` TTL (default `24h` →
  warns past `12h`) — the scheduled rotation job may have silently
  stopped. See
  [Operations > Dead-man monitoring and break-glass recovery](operations.md#dead-man-monitoring-and-break-glass-recovery).
- Registrar audit-store status: unpaired intents, malformed records, and a
  retention-shortfall indication. This section is always shown; a missing store
  is reported as not configured, and a failed scan is a warning.

### Failure conditions

The command is considered failed when:

- Missing/unhealthy containers
- OpenBao API unavailable
- A supplied `--agent-config` path that does not exist

The dead-man warning does not fail the command; it is informational
output to act on.

### Examples

```bash
bootroot status
```

## bootroot service add

Onboards a new service so it can obtain certificates from
step-ca by registering its metadata and creating an OpenBao AppRole.
When you run this command, **the `bootroot` CLI** performs onboarding
automation in the following structure.

### 1) Base automation

- Register service metadata in `state.json`
- Create service-scoped OpenBao policy/AppRole and issue `role_id`/`secret_id`
- Write `secrets/services/<registration_id>/role_id` and `secret_id`
- Print execution summary and operator snippets

### 2) Automation by `--delivery-mode`

#### 2-1) `local-file`

- When to use: when the service is added on the same machine where
  OpenBao/PostgreSQL/step-ca/HTTP-01 responder are installed
- Auto-applied: managed profile block update (or create) in `agent.toml`,
  top-level `domain` from `--domain`, `[acme].http_responder_hmac` from
  the responder HMAC stored in OpenBao, an `[openbao]` section that
  activates the agent's fast-poll self-auth loop (`url`, `kv_mount`,
  `role_id_path`, `secret_id_path`, `ca_bundle_path`, and an absolute
  service-keyed `state_path` adjacent to `agent.toml`, e.g.
  `/etc/bootroot/bootroot-agent-state-<service>.json`), provisioning of
  `eab.json` next to the service's `secret_id` (removed when KV holds no
  EAB), and HTTP-01 DNS alias registration on the `bootroot-http01`
  container

#### 2-2) `remote-bootstrap`

- When to use: when the service is added on a different machine from where
  OpenBao/PostgreSQL/step-ca/HTTP-01 responder are installed
- Auto-applied: write remote OpenBao KV sync bundle
  (`secret_id`/`eab`/`responder_hmac`/`trust`), generate remote bootstrap
  artifact
- Behavior meaning: `bootroot` on the step-ca machine writes the config/secret
  bundle, and `bootroot-remote` on the service machine pulls and applies it
- Artifact meaning: generated output that contains initial inputs/run
  information required to start remote synchronization

### 3) Command scope and operator actions

- This is the required step to prepare certificate issuance/renewal paths for
  a newly added service.
- `bootroot service add` itself does not issue certificates.

You still need to perform:

- For `local-file`, start and keep `bootroot-agent` running as a host
  daemon using the run command printed by `service add`
  (`bootroot-agent --config <agent.toml> --eab-file <eab.json>` — see
  the note below); `bootroot service add` already prepares trust files
  and the `[openbao]` fast-poll section on the same host so the first
  managed `bootroot-agent` run can start in verify mode
- For `remote-bootstrap`, edit the generated `remote run command template`,
  run `bootroot-remote bootstrap` once on the service machine, then keep
  `bootroot-agent` running
- Validate issuance path via `bootroot verify` or real service startup

In both modes, no per-service OpenBao Agent runs on the service host:
the agent self-authenticates and pulls trust, `secret_id`,
responder-HMAC, and EAB rotations via fast-poll, so rotations propagate
without a manual re-bootstrap or `apply-secret-id` (`apply-secret-id`
works only while the host's `secret_id` is still valid; see
[Recovering a remote host whose `secret_id` expired](operations.md#recovering-a-remote-host-whose-secret_id-expired)).

**`--eab-file` is required for EAB rotation to apply.** The documented
run command passes the provisioned `eab.json` path via `--eab-file`.
Without it, EAB updates in KV and `rotate eab-clear` are silent no-ops
for that agent.

### 4) Trust automation and preview

In the default flow, a successful `bootroot init` automatically prepares
`secret/bootroot/ca` in OpenBao. Then, in default apply mode (without
`--print-only`/`--dry-run`), `bootroot service add` also handles trust values
automatically as part of onboarding.

#### 4-1) Trust automation by delivery mode

- `remote-bootstrap` mode: it writes service trust state into the per-service
  remote bootstrap bundle (`secret/.../services/<registration_id>/trust`), and
  `bootroot-remote bootstrap` applies the trust settings and CA bundle on the
  service machine before the first `bootroot-agent` run.
- `local-file` mode: trust settings are auto-merged into `agent.toml`
  (`trusted_ca_sha256` and `ca_bundle_path`), the CA bundle PEM is written to
  the local `ca_bundle_path`, and the running agent's fast-poll loop keeps
  them synchronized.

#### 4-2) Managed trust bootstrap (summary)

- In the normal managed onboarding flow, both delivery modes prepare trust
  before the first `bootroot-agent` run.
- `local-file`: `bootroot service add` writes trust settings and
  `ca-bundle.pem` locally.
- `remote-bootstrap`: `bootroot service add` prepares the service trust
  payload in OpenBao, and `bootroot-remote bootstrap` applies it on the
  remote host.
- There is no override that skips verifying the ACME server. Trust must be in
  place before the first run. For full rules and operating flow, see
  [Configuration > Trust](configuration.md#trust).

#### 4-3) Preview mode (`--print-only`/`--dry-run`)

- If runtime auth is provided (root token or AppRole), preview also queries
  OpenBao trust data and prints trust snippets.
- Without runtime auth, preview prints why trust snippets are unavailable.
- `--print-only`/`--dry-run` is preview mode: it does not write files/state.

#### 4-4) Common manual setup cases

- You want to pin trust fields directly in `agent.toml` for `local-file`.
- You apply configuration only from preview output.

### Runtime deployment policy

`bootroot-agent` runs as a **host daemon** (e.g., a systemd unit). It is
not run as a Docker sidecar, and no per-service OpenBao Agent runs: the
daemon's own fast-poll loop delivers secrets in both delivery modes. A
host runs one `bootroot-agent` process plus one agent config per
**distinct service** — the `[openbao]` section holds a single AppRole
credential, so distinct services cannot share one `agent.toml`; multiple
`[[profiles]]` in one config are only for instances of the same service
(see
[Operations > systemd operations procedure](operations.md#systemd-operations-procedure-recommended-for-bootroot-agent)).

Consumer applications that run in containers are still supported: the
host daemon writes certs to a host directory that the app container
bind-mounts, and the post-renew hook reloads the container (see
[Operations > Containerized consumer applications](operations.md#containerized-consumer-applications)).

### Inputs

Input priority is **CLI flags > environment variables > prompts/defaults**.

- `--registration-id`: deployment-wide unique registration key. Names
  every namespace this registration owns — the `state.json` entry, the
  `AppRole` and policy, the `bootroot/services/<key>` KV subtree, the
  managed `agent.toml` block, the fast-poll state file, the
  remote-bootstrap artifact directory.
  - Lowercase letters, digits, and hyphens only; must start and end with a
    letter or digit; max 131 characters
  - Not part of the certificate SAN, and not derived from the SAN inputs:
    several registrations of one component may share a `--service-name`
    on one host. Prompted for when omitted.
- `--service-name`: service name identifier, used as the SAN's second label
  - Must be a single DNS label: letters, digits, and hyphens only, max 63
    characters, no dots or underscores
  - Must not start with `bootroot-` (compared case-insensitively). That
    prefix is reserved for bootroot's own certificate identities, so that
    a name a bootroot component recognizes as one of its own cannot be
    minted through `service add`. Ordinary component keywords such as
    `roxyd`, `piglet` and `edge-proxy` are unaffected, as is the bare name
    `bootroot`.
- `--delivery-mode`: delivery mode (`local-file` or `remote-bootstrap`).
  Note: `remote-bootstrap` is a mode value, not an executable binary, and the
  executable used for this mode is `bootroot-remote`.
- `--hostname`: hostname used for DNS SAN
  - Must follow the same single-label DNS rule as `--service-name`
- `--domain`: root domain for DNS SAN
  - Must be a DNS name made of dot-separated labels; each label uses only
    letters, digits, and hyphens
- `--agent-config`: bootroot-agent config path
- `--cert-path`: certificate output path
- `--key-path`: private key output path
- `--secret-id-path`: absolute path of the service `secret_id`, with
  `role_id` and `eab.json` always derived as its siblings. Omit to keep
  the default under `<secrets_dir>/services/<svc>/`. Either delivery mode
  rejects a relative path and a final path component of `role_id` or
  `eab.json`, since either would name the same file as the derived
  sibling and overwrite the credential. What the path means depends on
  the delivery mode:
  - `local-file`: where the control node writes the credentials.
    Relocates `secret_id`, `role_id`, and `eab.json` out of the
    root-owned `<secrets_dir>/services/<svc>/` tree and into an
    operator-provisioned directory owned by the agent account, so a
    co-located non-root `bootroot-agent` can read `role_id`/`eab.json`
    and rewrite `secret_id`. The parent directory must already exist,
    be agent-owned, and resolve outside `<secrets_dir>`; a path inside
    `<secrets_dir>` is rejected. `secret_id` and `role_id` are never
    overwritten: if either already exists there, the add is refused
    before anything is provisioned or issued. The one exception is a
    rerun that completes an interrupted add of the same registration
    to the same path (see [Interrupted adds](#interrupted-adds)), which
    replaces the two files that run left.
  - `remote-bootstrap`: where the **target host** keeps them. The path
    is written into the bootstrap artifact as `secret_id_path`, with
    `role_id_path` and `eab_file_path` beside it, just as
    `--agent-config`, `--cert-path`, and `--key-path` name target paths.
    It is not checked against the control node's filesystem: the
    target's owner provisions the parent directory before running
    `bootroot-remote bootstrap`. The control node keeps its own
    `role_id`/`secret_id` under `<secrets_dir>/services/<svc>/` as
    without the flag, and rotation and `service remove
    --delete-artifacts` act on those copies only. A re-run of
    `service add` must repeat the same `--secret-id-path` to be
    idempotent; a different or missing one is refused as a duplicate.
- `--instance-id`: service instance_id
  - Must be numeric (`001`, `42`, ...)
- `--auth-mode`: runtime auth mode (`auto`, `root`, `approle`, default `auto`)
- `--root-token`: OpenBao root token (environment variable: `OPENBAO_ROOT_TOKEN`,
  transition/break-glass path)
- `--approle-role-id`: OpenBao AppRole role_id
  (environment variable: `OPENBAO_APPROLE_ROLE_ID`)
- `--approle-secret-id`: OpenBao AppRole secret_id
  (environment variable: `OPENBAO_APPROLE_SECRET_ID`)
- `--approle-role-id-file`: file path containing AppRole role_id
  (environment variable: `OPENBAO_APPROLE_ROLE_ID_FILE`)
- `--approle-secret-id-file`: file path containing AppRole secret_id
  (environment variable: `OPENBAO_APPROLE_SECRET_ID_FILE`)
- `--notes`: freeform notes (optional)
- `--print-only`: print snippets/next steps without writing state/files
- `--dry-run`: alias of preview mode (same effect as `--print-only`)

Post-renew hook flags (preset):

- `--reload-style`: reload style preset
  (`sighup`, `systemd`, `docker-restart`, or `none`)
- `--reload-target`: target for the preset
  (process name, systemd unit, or container name)

Presets expand into the following `post_renew` hook
entries in the generated `agent.toml` profile:

- `systemd` + target `nginx` — `systemctl reload nginx`
- `sighup` + target `nginx` — `pkill -HUP nginx`
- `docker-restart` + target `my-container` — `docker restart my-container`
- `none` — no hook

For the `sighup` preset, `--reload-target` must be a plain process
name (matched against `comm`, i.e. the basename of `argv[0]`;
Linux truncates `comm` to 15 characters). Path-like targets
containing `/` are rejected at `service add` time because the
preset invokes `pkill -HUP <name>` without `-f` and would
otherwise silently fail to match. For path-based matching, use
the low-level flags to opt into `pkill -f` explicitly:

```text
--post-renew-command pkill \
--post-renew-arg -HUP --post-renew-arg -f \
--post-renew-arg <your-path>
```

Post-renew hook flags (low-level):

- `--post-renew-command`: hook command to run after successful renewal
- `--post-renew-arg`: hook argument (repeatable)
- `--post-renew-timeout-secs`: hook timeout in seconds (default `30`)
- `--post-renew-on-failure`: failure policy (`continue` or `stop`, default `continue`)

A preset (`--reload-style`/`--reload-target`) and a
low-level custom command (`--post-renew-*`) may be
supplied together in one invocation, registering **two**
post-renew hooks — for example, restart a container
consumer *and* reload another consumer in the same
renewal. When both are given, the emission order is fixed
by rule (not by CLI position, which clap cannot recover):
the **preset entry is written first, then the
custom-command entry**. When only a preset is given, it
expands into the equivalent single low-level hook. These
flags are also forwarded to `bootroot-remote bootstrap`
for the `remote-bootstrap` delivery mode, where every hook
is preserved in order.

Registering more than one *custom* command (or more than
one preset) in a single invocation is not supported; the
flags remain single-valued apart from the one-preset +
one-custom combination above.

Per-issuance `secret_id` policy flags:

- `--secret-id-ttl`: TTL for the generated `secret_id` (inherits the
  role-level default when omitted). Should be at least 2× the rotation
  interval
- `--secret-id-wrap-ttl`: response-wrapping TTL for the `secret_id`
  (default `30m`)
- `--no-wrap`: disable response wrapping for the `secret_id`
- `--rn-cidrs`: CIDR ranges to bind the `secret_id` token to
  (repeatable, e.g. `--rn-cidrs 10.0.0.0/24 --rn-cidrs 192.168.1.0/24`).
  When set, OpenBao rejects authentication from source IPs outside the
  specified ranges. Omitting the flag preserves the default (no CIDR
  binding)

These values are persisted in `state.json` and applied on
`rotate approle-secret-id`. `--no-wrap` and `--secret-id-wrap-ttl` control
the same field: `--no-wrap` sets the stored wrap TTL to `0`, disabling
wrapping entirely.

Cert/key group-access policy:

- `--cert-group <gid-or-name>`: numeric gid (or, for `local-file` only,
  group name) that should own the issued cert/key files and their
  parent directories.
  - Unset (default): the agent preserves the host-local default —
    `0700` parent directories, `0600` `<svc>-key.pem`, `0644`
    `<svc>-cert.pem`, owned by the operator's uid/primary gid.
  - Set: on every issuance and rotation the agent applies a
    group-readable policy — key parent `0750`, cert parent `0755`
    (or `0750` when the cert and key share a parent), key file
    `0640`, cert file `0644`, with both parent directories and both
    files group-owned by the configured gid. This is what makes the
    bind-mounted cert/key readable to a non-root containerized
    client without recurring operator `chmod` workarounds — the
    policy is reapplied on every renew, so it survives rotation.
  - The agent also writes `ca-bundle.pem` (when
    `[trust].ca_bundle_path` is configured) at `0644` on every
    issuance and rotation, and `chgrp`s it to the configured gid
    when the policy is active. `0644` is used regardless of policy
    because the bundle is public trust material (issuer/CA chain
    PEM only, never private keys); re-asserting the mode also
    overrides any stricter mode left behind by an earlier writer
    (e.g. `bootroot-remote bootstrap`'s `0600` secret-file write).
  - Mode-by-mode acceptance:
    - `local-file`: name or numeric gid. Names are resolved against
      the control host's group DB. `service add` and `service
      update` validate that the calling process can `chown` to the
      target gid (POSIX requires the caller to be a supplementary
      member of the group, or root); if not, the command fails at
      configure time rather than at the next rotation.
    - `remote-bootstrap`: numeric gid only. Names are rejected at
      parse time because the control host's NSS may diverge from
      the remote agent host's NSS. Operators must line up the same
      numeric gid on the control host, the cert-writing remote
      host, and the consuming container's supplementary group.
  - `--cert-group 0` (root) is rejected. The operator-only default
    already works for root; granting "the root group" would be a
    no-op against an obvious misconfiguration.
  - The numeric gid must also resolve in the **cert-writing host's**
    group database (`getgrgid_r`). An orphan gid — one that exists
    on a different host (e.g. the container image's runtime user)
    but not on the host that will actually `chown` the cert/key
    files — is rejected loudly. For `local-file` this check runs at
    `service add` / `service update` time on the control host
    (which is also the cert-writing host); for `remote-bootstrap`
    the same check runs on the remote agent host at
    `bootroot-remote bootstrap` time, and again at `bootroot-agent`
    config validation. Without this check the kernel would silently
    accept `chown(-1, gid)` and the consumer would still hit
    `EACCES` because the gid resolves to no real group.
  - When the policy is active, the cert parent directory is
    treated as a bootroot-owned cert output directory: mixing
    unrelated files into it is unsupported, since `0755` broadens
    traversal for whatever else lives there.

Cert/key owner policy:

- `--cert-owner <uid>`: numeric uid that should own the issued private
  key. Meant for a server in a container that runs as a fixed uid and
  reads its certificate and key from a bind-mounted directory, where the
  container's gid is usually also a group of the host's own database
  (gid 999 or 1000, for example) and a group-readable key would be
  readable by every member of that host group too. Under this policy
  only the uid (and root) can read the key.
  - The value is a decimal uid, ASCII digits only after trimming
    whitespace, from 1 to 4294967294. It is the same for both delivery
    modes and is never resolved against any user database: the uid
    usually names a user inside a container, which neither the control
    host nor the remote agent host need have. Each of these is refused
    before anything is written:
    - an empty value: `--cert-owner must not be empty`;
    - a value that is not all digits (a user name, a sign, a space
      inside it): `--cert-owner must be a numeric uid (got "<value>");
      user names are not resolved`;
    - a value out of range of a 32-bit uid: `--cert-owner "<value>" is
      not a valid numeric uid`;
    - `0`: `--cert-owner 0 (root) is not permitted; without the flag
      the key is owned by the account bootroot-agent runs as`;
    - `4294967295`: `--cert-owner 4294967295 is not permitted; chown
      reads it as "leave the owner unchanged"`.
  - Set: on every issuance and rotation the agent writes:

    | | `--cert-owner U` |
    | --- | --- |
    | key file | owner `U`, group `0`, `0600` |
    | certificate file | writer, `0644` |
    | CA bundle | writer, `0644` |
    | key parent directory | `0755`, owner and group unchanged |
    | certificate parent directory | `0755`, owner and group unchanged |
    | generation tree directories | `0755` |
    | generation members | key `U:0` `0600`, the others writer `0644` |

    The key is given to `U:0` on its staged file, through the file's
    open descriptor, before its mode is set and before it is renamed
    into place, on every write. A renewal therefore re-asserts the owner
    and the mode even if someone changed them in between, and the
    consumer always gets a fresh file, never one rewritten in place.
  - Directories: the uid must be able to traverse the directory holding
    the key, and it is neither that directory's owner nor in its group,
    so both the key and the certificate directories become `0755`.
    Listing them reveals only file names, and every file in them other
    than the key is public trust material; the key's own `0600` and
    owner keep every other non-root account out of it. Under this
    policy both directories are bootroot-owned output directories:
    mixing unrelated files into them is unsupported, since `0755`
    broadens traversal for whatever else lives there. Their owner is
    not changed. Make them owned by root: an account that can write
    either directory can replace the files in it, which no policy
    changes. Under a root agent a directory it creates is root's, so
    the uid can read the key but cannot rename, replace or remove
    anything in the directory. Use one directory per `--cert-owner`
    service: a directory shared with another profile takes the mode of
    whichever profile wrote last (each key keeps its own owner and
    mode).
  - Mount the **directory** into the container, not single files: every
    file is replaced by rename, and a file bind mount keeps showing the
    old file. Mount it read-only, so the container cannot change the
    key's mode either; the next write publishes a fresh `0600` key.
  - If the uid also names an account on the host (uid 999 or 100, for
    example), that one account can read the key, as the container can.
    No group can.
  - Exclusive with `--cert-group`: `service add` refuses the two flags
    together, and `bootroot-agent` and `bootroot-remote bootstrap`
    refuse a profile or artifact carrying both `cert_group_gid` and
    `cert_owner_uid`.
  - `bootroot-agent` must run as root (effective uid 0) to apply it:
    giving a file to another uid needs `CAP_CHOWN`, and the check is on
    the effective uid, so a non-root agent holding `CAP_CHOWN` is
    refused too. A non-root agent fails the issuance before any ACME
    request, and before the bundle, the generation or the pair is
    touched, with `profile '<label>' sets cert_owner_uid = <uid>, which
    needs bootroot-agent to run as root (it runs as uid <euid>); nothing
    was written`. `service add` does not check its own caller's uid: the
    agent writes the key, and it may run under another account.
    `bootroot verify` runs the agent once as its own caller, so it must
    run as root for such a service.
  - The remote agent host must run a `bootroot-remote` release that
    knows `cert_owner_uid`: an older one ignores the member and writes a
    key owned by the account the agent runs as.

Persistence: `cert_group_gid` and `cert_owner_uid` are stored on
`ServiceEntry`, rendered into the managed `agent.toml` profile block,
threaded through the remote-bootstrap artifact, and surfaced on
`DaemonProfileSettings`, so rotation always reapplies the same policy.

Atomicity: the key file, the certificate and the CA bundle are all
written via stage-then-rename, through the same publish routine that
writes `state.json` and the `init` outputs — the bytes are first
written to a sibling temp file created with `O_CREAT|O_EXCL` at
`mode=0600`, the staged file is `chown`d (when the policy is active)
and set to its final mode — `0640` for the key under `--cert-group`,
`0600` under `--cert-owner` or with neither policy, `0644` for the
certificate and the bundle — and only
then renamed over the destination. Two properties follow. The
destination path is never
observable at a mode wider than the final policy: there is no
umask-derived `0644` window before the clamp, and no group-readable
window under the operator's primary gid before the chown lands. And a
consumer reading the destination during a rotation — a server being
reloaded, or the agent rebuilding its trust store — sees either the
previous file or the complete new one, never a truncated PEM.

The containing directory is deliberately not flushed after these
renames. A crash that loses one leaves the previous cert, key or
bundle in place and the next renewal reissues, which costs a reissue
rather than an outage; `state.json` and the `init` output files, which
bootroot reads back to resume, do take that flush.

### Interactive behavior

- Prompts for missing required inputs.
- Checks that identifiers are non-empty and match the DNS/numeric rules above,
  that enum values are allowed, and that paths/parent directories are valid.
- Rejects a `local-file` add whose `--agent-config` path is already used by
  another service: the `[openbao]` section holds a single AppRole identity,
  so each distinct service needs its own `agent.toml` (multiple
  `[[profiles]]` are reserved for instances of the same service). The
  guard also inspects the target file itself: an `agent.toml` that still
  contains another service's bootroot-managed profile block — typically
  left by `service remove` without `--strip-config` /
  `--delete-artifacts` — is rejected too, because the agent would
  fast-poll the stale profile under the new service's AppRole identity.
  Delete the stale `# BEGIN/END bootroot managed profile: <service>`
  block (or use a separate `agent.toml`) before reusing the file.
- Prints a plan summary before execution and the final summary after.

### Outputs

- App metadata summary
- AppRole/policy/secret_id path summary
- Delivery mode summary (`local-file` provides the auto-applied
  `agent.toml` path and the auto-provisioned `eab.json` path, and
  `remote-bootstrap` provides a generated bootstrap artifact + ordered remote
  handoff command template)
- Explicit ownership/scope labels in output:
  `Bootroot-managed`, `Operator-managed (required)`,
  `Operator-managed (recommended)`, and
  `Operator-managed (optional)`
- Copy-paste snippets: daemon profile block, trust settings, and the
  daemon run command
  (`bootroot-agent --config <agent.toml> --eab-file <eab.json>`;
  `--eab-file` is required for EAB rotation to apply) — printed in both
  default and preview modes

### Interrupted adds

Once OpenBao authentication succeeds, and before anything is provisioned
or issued, `service add` records the registration in `state.json` under
`pending_service_adds.<registration_id>`. The save that writes
`services.<registration_id>` removes that record, so a registration is
never in both. If the add fails or is interrupted in between — after a
`secret_id` was minted, or credentials, KV, `agent.toml` or the bootstrap
artifact were written — the record stays, and rerunning `service add`
with the same arguments completes the registration with no manual
cleanup. With a local-file `--secret-id-path`, the rerun removes the
`secret_id` and `role_id` the interrupted run left there, unless another
registration also claims either file, in which case it refuses and
removes nothing. A pending record is not a registration: `service info`,
`status`, rotation, DNS aliases and `service remove` ignore it.

### Failure conditions

The command is considered failed when:

- Missing `state.json`
- Duplicate `service-name`
- A local-file `--secret-id-path` whose `secret_id` or `role_id` already
  exists (other than one left by an interrupted add being completed)
- Missing `instance-id`
- OpenBao AppRole creation failure

## bootroot service update

Modifies per-service `secret_id` policy fields, cert-group and
cert-owner policy, and post-renew hook configuration without re-running
the full `service add` flow. At least one update flag is required.

### Inputs

- `--registration-id`: registration key of the registered service
- `--secret-id-ttl`: TTL for the generated `secret_id` (use `"inherit"`
  to clear the per-service override and fall back to the role-level
  default). Should be at least 2× the rotation interval
- `--secret-id-wrap-ttl`: response-wrapping TTL for the `secret_id`
  (use `"inherit"` to restore default wrapping behavior)
- `--no-wrap`: disable response wrapping for the `secret_id`
  (conflicts with `--secret-id-wrap-ttl`)
- `--rn-cidrs`: CIDR ranges to bind the `secret_id` token to
  (repeatable). Use `--rn-cidrs clear` to remove an existing binding
- `--cert-group <gid-or-name-or-clear>`: change the cert/key
  group-access policy on a previously added service. Accepts the
  same forms as `service add` (`local-file` accepts name or
  numeric; `remote-bootstrap` accepts numeric only), plus the
  literal string `clear` to remove an existing policy and revert
  to the operator-only default. For `local-file` services the
  command re-renders the managed `agent.toml` profile block in
  place so the next agent restart and the next rotation pick up
  the new policy. For `remote-bootstrap` services the command
  prints a warning instructing the operator to re-emit the
  bootstrap artifact (`bootroot service add`) and re-run
  `bootroot-remote bootstrap --artifact <path>` on the remote
  agent host so the new `cert_group_gid` lands in the remote
  `agent.toml`. See `service add` for the rationale and per-mode
  acceptance rules. The local-file re-render runs before
  `state.json` is saved, and re-runs of the same `--cert-group`
  value (even when it matches what is already in state) re-trigger
  the re-render — so a previously-failed re-render can be repaired
  by simply re-running the command, with no risk of state.json
  drifting ahead of the on-disk managed profile.
- `--cert-owner <uid-or-clear>`: change the cert/key owner policy on a
  previously added service. Accepts the same numeric uid as
  `service add`, with the same refusals, plus the literal string
  `clear` (any case) to remove an existing owner and revert to the
  default. It behaves exactly like `--cert-group`: a change is
  reported as `cert_owner_uid: <old> -> <new>` (`unset` for none); for
  `local-file` services the managed `agent.toml` profile block is
  re-rendered before `state.json` is saved, on every invocation, even
  with the value already in state; for `remote-bootstrap` services the
  command prints the re-emit warning naming `cert_owner_uid`. The new
  modes apply from the agent's next write. Both flags are applied
  before the result is checked, and a service may not end up with both
  a gid and an owner: `--cert-owner 999` alone on a service with a
  group is refused without changing anything, with `--cert-owner and
  --cert-group are exclusive; service <registration-id> would have
  cert_group_gid <gid> and cert_owner_uid <uid>; clear one with
  "--cert-group clear" or "--cert-owner clear"`. To switch a service
  from a group to an owner in one call, pass
  `--cert-group clear --cert-owner <uid>`.
- `--reload-style`: reload style preset for the post-renew hook
  (`sighup`, `systemd`, `docker-restart`, or `none`). Same
  semantics as `service add`. Use `none` to clear a previously
  configured hook. Combine with `--reload-target` (process
  name, systemd unit, or container name) for the non-`none`
  presets. May be combined with the low-level `--post-renew-*`
  flags to register a preset hook **and** a custom-command hook
  in one update; the rewritten hook list is emitted preset-first,
  then the custom entry, matching `service add`.
- `--reload-target`: target for the reload-style preset.
- `--post-renew-command`, `--post-renew-arg`,
  `--post-renew-timeout-secs`, `--post-renew-on-failure`:
  low-level hook configuration; same semantics as on
  `service add`.

When any hook flag is present, `service update` rewrites the
full hook list for the service (the existing "rewrite vs
leave-as-is" rule); omitting all hook flags leaves the current
hooks untouched.

For `local-file` services, a hook change re-renders the managed
`agent.toml` profile block in place. For `remote-bootstrap`
services, the command prints a warning instructing the operator
to re-emit the bootstrap artifact and re-run `bootroot-remote
bootstrap --artifact <path>` on the remote host so the updated
hooks land in the remote `agent.toml`. See [Operations →
Retrofitting a hook on an existing
service](operations.md#retrofitting-a-hook-on-an-existing-service)
for the rationale and the in-FD pitfall this guards against
(issue #614).

### Behavior

- Reads the service entry from `state.json` and updates only the
  specified policy fields.
- If no fields change, the command exits without writing.
- Prints a summary of before/after values.
- Hints to run `rotate approle-secret-id` to apply the updated policy
  on the next issuance.

### Outputs

- Policy change summary (before → after)
- Next-step guidance

### Failure conditions

The command is considered failed when:

- Missing `state.json`
- Service not found
- No update flag provided
- `--cert-group` and `--cert-owner` would leave the service with both a
  gid and an owner

### Examples

```bash
bootroot service update --registration-id edge-proxy --secret-id-ttl 12h
bootroot service update --registration-id edge-proxy --no-wrap
bootroot service update --registration-id edge-proxy --secret-id-wrap-ttl inherit

# Switch a group-readable service to a key owned by the container's uid.
bootroot service update --registration-id edge-proxy \
  --cert-group clear --cert-owner 999

# Retrofit a post-renew hook on an existing service (issue #614).
bootroot service update --registration-id review \
  --reload-style sighup --reload-target review
bootroot service update --registration-id aice-web-next \
  --reload-style docker-restart --reload-target aice-web-next
bootroot service update --registration-id edge-proxy --reload-style none

# Arm two hooks in one update (issue #702): restart the next-app
# container AND reload nginx inside another container. Emitted
# preset-first, then the custom command.
bootroot service update --registration-id aimer-web \
  --reload-style docker-restart --reload-target aimer-web-next-app-1 \
  --post-renew-command docker --post-renew-arg exec \
    --post-renew-arg aimer-web-nginx-prod-1 \
    --post-renew-arg nginx --post-renew-arg -s --post-renew-arg reload
```

## bootroot service remove

Deregisters a service and tears down its `OpenBao` material. This is the
supported way to change a registered service's `--delivery-mode` (e.g.
`local-file` → `remote-bootstrap`): remove the service, then re-add it
with the new mode. `service add` refuses to flip the delivery mode of an
existing entry (it bails with a duplicate-service error), so a
remove-then-re-add is the intended flow. Because changing delivery mode
regenerates the `secret_id` delivery material regardless, the fresh
`AppRole` `role_id` produced by re-adding is expected.

### Inputs

- `--registration-id`: registration key of the registered service (required)
- `--yes` (alias `--force`): skip the interactive confirmation prompt.
  Required for non-interactive use (CI / scripts); without it, and when
  stdin is not a terminal, the command refuses to proceed.
- `--dry-run`: print the teardown plan without mutating `state.json` or
  `OpenBao`.
- `--delete-artifacts`: also delete bootroot-owned on-disk artifacts —
  the cert/key files, the profile's
  [generation tree](configuration.md#consistent-snapshots) beside the key
  (which holds copies of it), the per-service secret directory, and the
  remote-bootstrap artifact directory — and strip bootroot's
  managed profile block from `agent.toml`. **Off by default:**
  `service add` only records cert/key paths (the files are produced later
  by rotation / the agent), so on-disk material is preserved unless this
  flag is given. Even with the flag, `agent.toml` is edited in place —
  only the managed block is removed — so an operator-owned config file is
  never deleted. Note that removing without `--strip-config` /
  `--delete-artifacts` leaves the managed profile block in `agent.toml`;
  a later `service add` for a *different* service reusing that config is
  rejected until the stale block is stripped.
- `--strip-config`: strip bootroot's managed profile block from
  `agent.toml` **without** deleting the cert/key files or the per-service
  secret directory. Intended for a live
  delivery-mode transition, where the service is still serving so the
  cert/key must be kept, yet the stale managed block must go. Only the
  service's `[[profiles]]` entry and its marker comments are removed; the
  global `[trust]`, `[openbao]`, and `[acme]` tables the running agent
  depends on are preserved, even though they physically sit inside the
  marker comments. Implied by `--delete-artifacts` (combining the two is
  redundant but harmless). As with `--delete-artifacts`, the strip removes
  a block written under *either* delivery mode's markers, so a block left
  by the opposite mode (or by an older binary) is cleared regardless of
  which path wrote it.
- Runtime authentication flags (`--root-token`, `--root-token-file`,
  `--approle-role-id`/`--approle-secret-id`, `--auth-mode`, …): same as
  `service add`, used to authenticate to `OpenBao` for the teardown.

### Behavior

- Reads the service entry from `state.json` and prints the teardown
  plan: the `AppRole` and policy (by the names stored in state), the
  per-service KV paths, and — with `--delete-artifacts` — the on-disk
  files to delete.
- Performs remote cleanup first: deletes the per-service KV paths
  (`eab`, `http_responder_hmac`, the trust entry, and — for
  `remote-bootstrap` services — `secret_id`), the `AppRole`, and the
  policy. Each deletion tolerates an already-absent resource, so the
  command is safely re-runnable after a partial failure.
- Removes the `state.json` entry **last**, only after all remote (and,
  with `--delete-artifacts`, on-disk) teardown succeeds. A partial
  failure keeps the entry — and its stored role/policy names — so a
  re-run can finish the remaining deletions.
- Refreshes the `bootroot-http01` responder's HTTP-01 alias set so the
  removed service's alias is dropped, **including when the resulting
  alias set becomes empty** (removing the last alias-bearing service
  still reconnects the responder with only its base alias).

### Outputs

- Teardown plan
- Per-resource removed / already-absent lines
- Success confirmation, or — on partial failure — a report of which
  resources remain plus guidance to re-run

### Failure conditions

The command is considered failed when:

- Missing `state.json`
- Service not found
- A remote or on-disk deletion fails (the `state.json` entry is kept for
  a re-run)

### Examples

```bash
# Preview the teardown plan.
bootroot service remove --registration-id edge-proxy --dry-run

# Deregister a service (OpenBao AppRole/policy/KV torn down; cert/key
# and agent.toml preserved).
bootroot service remove --registration-id edge-proxy --yes

# Change delivery-mode from local-file to remote-bootstrap. The re-add and
# subsequent bootstrap replace the stale managed block in place, so no
# manual agent.toml edit is needed; add --strip-config to the remove step
# to clear the block up front (keeping the cert/key) as a belt-and-braces
# step for a live transition.
bootroot service remove --registration-id edge-proxy --yes --strip-config
bootroot service add --registration-id edge-proxy --service-name edge-proxy \
  --delivery-mode remote-bootstrap ...

# Full teardown including on-disk artifacts and the managed agent.toml
# block.
bootroot service remove --registration-id edge-proxy --yes --delete-artifacts
```

## bootroot service info

Shows onboarding information for a registered service.

### Inputs

- `--registration-id`: registration key of the registered service

### Outputs

- App type/paths/AppRole/secret paths summary
- Daemon profile and run command snippets (the run command includes
  `--eab-file`, which is required for EAB rotation to apply)

### Failure conditions

The command is considered failed when:

- Missing `state.json`
- App not found

## bootroot verify

Runs a one-shot issuance via bootroot-agent and verifies cert/key output.
Use it after service onboarding or config changes to confirm issuance works.
For `local-file` services the one-shot run mirrors the documented daemon
invocation, including `--eab-file` pointing at the service's `eab.json`
(next to its `secret_id`), so a CA that requires EAB verifies the same
issuance path the daemon uses.
If you want **continuous renewal**, run bootroot-agent in daemon mode
(without `--oneshot`) after verification. Any CLI overrides you pass
(e.g. `--http-responder-hmac`, `--ca-url`) are preserved across
daemon retry cycles, so the daemon behaves the same as `--oneshot`
for those flags.

### Inputs

- `--registration-id`: registration key of the registered service
- `--agent-config`: bootroot-agent config path override (optional)
- `--agent-binary`: path to the `bootroot-agent` binary (optional; when
  omitted, bootroot first tries the directory containing the running
  `bootroot` binary, then falls back to `$PATH`)
- `--db-check`: verify DB connectivity and auth using ca.json DSN
- `--db-timeout-secs`: DB connectivity timeout (seconds, default `2`)

### Interactive behavior

- Prompts for missing required inputs.
- Checks that inputs are not empty.
- Prints a plan summary before execution and the final summary after.

### Outputs

- cert/key presence
- CA bundle composition check (every fingerprint in
  `[trust].trusted_ca_sha256` is present in `[trust].ca_bundle_path`)
- verification summary
- DB connectivity check status (when enabled)

### Failure conditions

The command is considered failed when:

- bootroot-agent execution failure
- missing cert/key files
- `ca_bundle_path` is missing any fingerprint from
  `trusted_ca_sha256` (e.g. an intermediate-only post-issuance
  bundle that would break default TLS clients)

## bootroot rotate

Runs secret rotation workflows. It uses `state.json` to locate paths and
updates values through OpenBao.

Supported subcommands:

- `rotate stepca-password`
- `rotate db`
- `rotate responder-hmac`
- `rotate approle-secret-id`
- `rotate trust-sync`
- `rotate force-reissue`
- `rotate ca-key`
- `rotate openbao-recovery`
- `rotate registrar-internal-credential`
- `rotate eab-clear`
- `rotate infra-cert`

### Inputs

Common:

- `--state-file`: path to `state.json` (optional)
- `--compose-file`: compose file path (default `docker-compose.yml`)
- `--openbao-url`: OpenBao API URL (optional)
- `--openbao-allow-classical-key-exchange`: allow library-default key exchange
  (X25519MLKEM768 first, then classical groups) and TLS 1.2 or later for HTTPS
  OpenBao verified against the OS trust store, only while no local CA bundle
  exists under `<secrets_dir>/certs/`. No effect with a local bundle (always
  X25519MLKEM768 over TLS 1.3) or on HTTP. Default `false`; otherwise follows
  `state.json`. `bootroot init` records the flag for later commands.
- `--kv-mount`: OpenBao KV mount path (optional)
- `--secrets-dir`: secrets directory (optional)
- `--auth-mode`: runtime auth mode (`auto`, `root`, `approle`, default `auto`)
- `--root-token`: OpenBao root token (CLI flag, transition/break-glass
  path). Mutually exclusive with `--root-token-file`.
- `--root-token-file`: path to a file containing the OpenBao root token.
  Resolution order is `--root-token-file` > `--root-token` >
  `OPENBAO_ROOT_TOKEN` env > interactive prompt. The file must not be
  world-readable; mode `0o644` is rejected with a `chmod 0600` hint.
  Group-readable (`0o640`) is permitted for shared CI/operator groups.
- `--approle-role-id`: OpenBao AppRole role_id
  (env `OPENBAO_APPROLE_ROLE_ID`)
- `--approle-secret-id`: OpenBao AppRole secret_id
  (env `OPENBAO_APPROLE_SECRET_ID`)
- `--approle-role-id-file`: file path containing AppRole role_id
  (env `OPENBAO_APPROLE_ROLE_ID_FILE`)
- `--approle-secret-id-file`: file path containing AppRole secret_id
  (env `OPENBAO_APPROLE_SECRET_ID_FILE`)
- `--show-secrets`: print secret-bearing stdout fields in plaintext instead of
  masking them
- `--yes` / `-y`: skip confirmation prompts. Accepted at any position
  under `rotate` (e.g. `rotate force-reissue --yes` or
  `rotate --yes force-reissue`).

Output behavior:

- By default, rotate subcommands mask secret-bearing stdout fields.
- Use `--show-secrets` only when plaintext stdout is intentionally required.
- This affects secret-bearing summary output such as root tokens and unseal
  keys.
- For `rotate openbao-recovery`, `--output` is separate from stdout masking:
  it writes plaintext credentials to the destination file while stdout prints
  only the summary and output path.

Per subcommand:

#### `rotate stepca-password`

- `--new-password`: new step-ca key password (optional, auto-generated if omitted)
- implementation note: bootroot runs `step crypto change-pass` with `-f`
  (`--force`) to avoid interactive overwrite prompts in non-interactive Docker
  environments.

#### `rotate db`

- `--db-admin-dsn`: DB admin DSN (env `BOOTROOT_DB_ADMIN_DSN`).
  Resolution order: this flag → `bootroot/stepca/db_admin` in
  OpenBao KV (written by `init --enable db-provision`, readable
  only by operator/root tokens). When neither is available the
  command fails with a message naming both sources. Pass the
  flag explicitly to override, or when running with an AppRole
  token whose policy excludes `db_admin`. `ca.json.db.dataSource`
  is **not** consulted: that field stores the runtime (`stepca`)
  DSN, and using it as an admin DSN was the original §2 self-ALTER
  bug. When the KV-backed path is used and the admin DSN's user
  matches the runtime user being rotated (the bundled same-role
  topology), `rotate db` also rewrites `bootroot/stepca/db_admin`
  with the new password after `provision_db_sync` completes, so
  subsequent rotations continue to authenticate. (#588 §2)
- `--db-password`: new DB password
  (optional, auto-generated if omitted, env `BOOTROOT_DB_PASSWORD`)
- `--db-timeout-secs`: DB timeout in seconds (default `2`)

#### `rotate responder-hmac`

Writes the new HMAC to `bootroot/responder/hmac` and to the
`http_responder_hmac` record of every `state.json` service and every
registrar-managed identity (see
[Rotation propagation to running agents](operations.md#rotation-propagation-to-running-agents)).

On a host that carries the bootroot-internal registrar credential, it
also rewrites `[acme] http_responder_hmac` in
`secrets/registrar-internal/agent.toml` — leaving every other line of
that file as it was — and sends the registrar endpoint daemon `SIGHUP`.
That daemon polls nothing, so this is how it gets the new HMAC. The file
is root-owned at `0600`, so on such a host the command must run as root;
run unprivileged, it is refused with nothing written, naming the file.

- `--hmac`: new responder HMAC (optional, auto-generated if omitted)

#### `rotate approle-secret-id`

Rotates AppRole `secret_id`s — a single registered service, every
registered service at once, or one of the infra roles consumed by the
long-running infra OpenBao Agents (`openbao-agent-stepca` /
`openbao-agent-responder`). Exactly one of the three selectors
is required:

- `--registration-id`: target registration key. Authenticate with
  `bootroot-runtime-rotate-role` credentials. Also accepts a
  registrar-managed identity whose `registrar_binding` is `active`
  (read directly, so it needs no `list` grant); a `creating` one is
  refused because the identity has not finished minting.
- `--all-services`: rotates every service registered in `state.json`
  (both `local-file` and `remote-bootstrap` delivery modes) in one
  invocation, then — when `state.json` records a registrar endpoint —
  every registrar-managed identity whose `registrar_binding` is
  `active`. Authenticate with `bootroot-runtime-rotate-role`
  credentials. Designed for scheduled jobs (`--yes`): it continues past
  per-service failures, prints a per-target summary, and exits non-zero
  if any target failed. A registrar identity whose binding is still
  `creating` (or that was deregistered since it was listed) is reported
  as skipped, and a skip is not a failure. A binding that does not
  decode is a per-target failure, and so is a failed enumeration of
  registrar identities — the `state.json` services are rotated either
  way. The run is a no-op success only when it finds nothing to rotate,
  skip or fail: no service in `state.json`, and no registrar-managed
  identity listed (or no registrar endpoint recorded). An empty
  `state.json` alone is not enough — registrar identities are still
  rotated, and a failed enumeration still fails the run.
  Infra roles are deliberately excluded (separate credential — see
  below); schedule the two `--infra` invocations alongside it.
- `--agent-config <path>`: the operator's `bootroot-agent`
  configuration file the registrar daemon runs with — the same file
  `bootroot init --agent-config` takes, not the generated
  `registrar-internal/agent.toml`. Required whenever the run would
  rotate a registrar-managed identity whose binding is `active`; the
  command then refuses before issuing any `secret_id` for any target if
  the flag is missing or the file is unreadable or invalid. That refusal
  names the key and what is wrong with it, but never a value from the
  file, which also holds the responder and EAB HMACs. Otherwise the
  file is neither required nor read. Conflicts with `--infra`.
- `--infra <stepca|responder>`: target infra role
  (`bootroot-stepca-role` / `bootroot-responder-role`). Authenticate
  with `bootroot-infra-rotate-role` credentials via the usual
  `--auth-mode approle` flags.
- `--rotate-bound-cidrs`: CIDR ranges to bind the
  `bootroot-infra-rotate-role` credential to (repeatable). Only valid
  with `--infra` and only honored on the root-token provisioning run;
  the binding is recorded in `state.json` and applied to the minted
  operator credential and every subsequent self-mint. Omitted keeps
  the recorded binding (the run prints the binding it re-applied).
- `--clear-rotate-bound-cidrs`: removes the recorded
  `--rotate-bound-cidrs` binding and mints the operator credential
  unbound. Only valid with `--infra` and only honored on the
  root-token provisioning run; conflicts with `--rotate-bound-cidrs`.
  This is the recovery path for a recorded CIDR that locks the
  rotation job out — subsequent self-mints are unbound until a
  provisioning run records a new binding.
- `--if-due <duration>`: rotates only when due, so a scheduler can run
  the command often (for example hourly). Accepted with
  `--all-services` and `--infra`; conflicts with `--registration-id`
  (and with the two provisioning flags above). While the target's last
  fully successful rotation, recorded in `state.json`, is younger than
  `<duration>` (e.g. `11h30m`), the run exits 0 without logging in,
  writing a file or restarting a sidecar. It prints exactly one line:
  `if-due: skipped target=<target> last-success=<instant>
  due-at=<instant>` (exit 0), `if-due: rotated target=<target>` (exit
  0, after the summary), `if-due: backing_off target=<target>
  logins=<n>/<budget> retry-at=<instant>` (exit 1, no login) or
  `if-due: budget_spent target=<target> logins=<n>/<budget>` (exit 1,
  no login); a due run that attempts and fails prints none and exits 1.
  Targets are `all_services`, `infra_stepca` and `infra_responder`, and
  the budget is 4 for `all_services` and 2 for each infra target. The
  flag refuses, exit 1 and before any OpenBao request, unless the run
  authenticates as an AppRole whose `secret_id` comes from
  `--approle-secret-id-file`, and unless `<duration>` is above zero and
  at most half the rotate roles' `secret_id` TTL. See
  [Operations > Scheduling AppRole secret_id rotation](operations.md#scheduling-approle-secret_id-rotation).

The two credentials are deliberately asymmetric: the runtime-rotate
credential can touch service AppRoles but not the infra roles (the
infra roles read CA core secrets, so minting their `secret_id`s would
be a privilege-escalation path), and the infra-rotate credential can
mint infra `secret_id`s but read nothing from KV. Each may re-mint
only its **own** `secret_id` — the self-mint that keeps the scheduled
rotation job from expiring itself.

Self-mint (mint-own-last): when the run authenticated as a rotate
AppRole and every target of the invocation succeeded, the command
re-mints the credential it authenticated with (`num_uses = 6`, the
recorded `--rotate-bound-cidrs` binding re-applied), verifies the new
`secret_id` with a login, and atomically replaces the file passed via
`--approle-secret-id-file`. Inline/env-supplied secret_ids have no
file to replace — the run warns and skips the self-mint. Root-token
runs never self-mint. Every successful invocation also records
`last_secret_id_rotation` in `state.json`, which `bootroot status`
watches as a dead-man signal. See
[Operations > The rotate credentials' own secret_ids (self-mint)](operations.md#the-rotate-credentials-own-secret_ids-self-mint).

For a registrar-managed identity the command issues a fresh
`secret_id` on `bootroot-service-<registration_id>` with the
`[registrar]` table's `secret_id_num_uses`, `secret_id_ttl` and
`secret_id_token_bound_cidrs` — the options the registrar mint issues
with — and writes it to `bootroot/services/<registration_id>/secret_id`,
where the host's fast-poll loop picks it up, exactly as for a
`remote-bootstrap` service. It is never response-wrapped. The new value
is login-verified before the write only when it is neither CIDR-bound
nor use-limited (`secret_id_num_uses = 0`): a login spends one use,
which a use-limited credential's host needs. Otherwise it is pushed
unverified and no login-OK line is printed. The previous `secret_id` is
not revoked; it expires at its TTL.

For infra targets the command writes the new `secret_id` atomically
(mode `0600`) to `<secrets_dir>/openbao/<stepca|responder>/secret_id`,
backfills the sibling `role_id` file when missing, restarts the
matching `bootroot-openbao-agent-stepca` /
`bootroot-openbao-agent-responder` container so the infra agent
re-authenticates, and verifies the new credential with an AppRole
login (infra roles carry no CIDR binding, so the check always runs).

Upgrade path: deployments initialized before `bootroot-infra-rotate-role`
existed do not have the role or its policy. Running an `--infra`
rotation once with the root token (`--auth-mode root` or
`--root-token(-file)`) provisions both, records them in `state.json`,
and prints the new role's `role_id` and `secret_id` (masked unless
`--show-secrets`) so day-2 rotations can switch to the scoped
credential. The provisioning run preserves the `secret_id` TTL
recorded at `init --secret-id-ttl` instead of resetting the role to
the default, so the live credential's lifetime keeps matching the
threshold `bootroot status` derives from `state.json`. With AppRole
credentials the command never attempts provisioning; a missing role
surfaces as a permission error with a hint.

#### `rotate trust-sync`

Syncs CA certificate fingerprints and bundle PEM to OpenBao and updates
each service's trust data by writing the trust payload to every
registered service's per-service KV path, and to that of every
registrar-managed identity (a registration id carrying a
`registrar_binding` record). The summary names each id written. Local
and remote services converge the same way: each service's
`bootroot-agent` fast-poll loop reads the updated payload, rewrites the
`[trust]` section in its agent config, and rewrites the CA bundle PEM
on disk. The command itself touches no service files.

No additional arguments.

#### `rotate force-reissue`

Triggers an immediate certificate reissue for a service.

For `local-file` services, deletes the recorded cert/key files and sends
SIGHUP to the bootroot-agent host daemon (`pkill -HUP` against the
daemon's config path) so it reissues on the next loop tick.

For `--delivery-mode remote-bootstrap` services, the control plane has no
push channel into the remote host, so cert files cannot be deleted
remotely. Instead the command writes a versioned reissue request to
`{kv_mount}/data/bootroot/services/<registration_id>/reissue` in OpenBao with
`requested_at` and `requester` fields. The remote bootroot-agent requires
the `[openbao]` section in its `agent.toml` — `bootroot-remote bootstrap`
auto-provisions it on every run — and polls this path on its
`fast_poll_interval` (default 30s). When it observes a KV v2 version
newer than the one it last applied it triggers an immediate ACME
renewal, and after success writes back `completed_at` and
`completed_version` so the control plane can observe end-to-end latency.

Inputs:

- `--registration-id`: registration key to force-reissue for
- `--requester`: optional operator label written to the reissue KV
  payload for observability. Defaults to `$USER` / `$LOGNAME`, or
  `unknown` when neither is set.
- `--wait`: blocks until bootroot-agent reports completion (or the
  timeout expires). For `--delivery-mode remote-bootstrap` services it
  polls `completed_at` on the KV reissue path; for local-file services
  it polls the on-disk cert at `paths.cert` until the serial changes
  (mtime is used only as a tiebreaker for the rare same-serial reissue
  case). On success the summary line also reports the end-to-end
  latency (for remote, `completed_at - requested_at` from the KV
  payload; for local, the wall clock between the signal and the cert
  rewrite) in a human-readable form so the operator does not need to
  subtract timestamps manually.
- `--wait-timeout`: maximum time to wait when `--wait` is set. Accepts
  humantime durations (e.g. `90s`, `2m`). Default `2m`.

Without `--wait` the command returns immediately after the KV write
(remote) or the SIGHUP signal (local); bootroot-agent will apply
the reissue within ~one poll interval of its next tick. A `--wait`
timeout is not an error: the request stays queued and the agent still
picks it up on its next poll.

#### `rotate ca-key`

Rotates the CA key pair used by step-ca. By default, only the intermediate
CA key pair is replaced. With `--full`, both root and intermediate CA key
pairs are replaced.

Both modes use an 8-phase idempotent workflow. A `rotation-state.json`
file tracks progress, so re-running after any failure automatically resumes
from the last completed phase. The file also prevents concurrent
modifications.

Phases:

- Phase 0 — Pre-flight: verify required files exist and read current
  fingerprints
- Phase 1 — Backup: back up current cert/key files
- Phase 2 — Generate: create new CA key pair(s) and certificate(s)
- Phase 3 — Additive trust: first, when `state.json` → `infra_certs` has a
  `postgres` entry, re-issue the PostgreSQL server certificate under the new
  intermediate and reload PostgreSQL with `SIGHUP` (`--skip reissue` does not
  skip this); then write transitional trust (old + new
  fingerprints, with a `ca-bundle.pem` carrying both CA generations) to
  OpenBao — `bootroot/ca`, every `state.json` service and every
  registrar-managed identity — so services accept both old and new
  certificates and `bootroot verify` passes while the rotation is in
  flight
  (a rotation started with `--pause-before-step-ca` re-issues the
  PostgreSQL certificate in Phase 4 instead; see
  [Pausing before step-ca switches](#pausing-before-step-ca-switches))
- Phase 4 — Restart step-ca: restart the step-ca container so it uses the
  new key pair (a rotation started with `--pause-before-step-ca` moves the
  staged generation into place and recreates step-ca instead)
- Phase 5 — Re-issue: delete service cert/key files and signal the
  bootroot-agent host daemon (SIGHUP) to trigger re-issuance with the
  new CA. Remote-bootstrap services publish
  a versioned reissue request to OpenBao KV instead; remote agents pick
  it up on their fast-poll interval (see `rotate force-reissue`).
  Every registrar-managed identity gets the same KV reissue request.
  The rotation does not wait for any of these requests to complete.
  A service counts as already migrated, and is skipped, only when its
  certificate names the new intermediate as its issuer *and* is signed
  by that intermediate's key. The name alone does not decide: every
  rotation creates its intermediate under the same name, so a
  certificate from the previous generation names it too. Every other
  service is re-issued here, and the `local-file` ones among them block
  Phase 6 until their new certificate is in place
- Phase 6 — Finalize trust: write final trust (new fingerprints only) to
  OpenBao — `bootroot/ca`, every `state.json` service and every
  registrar-managed identity — removing old fingerprints, then restart
  the infra OpenBao Agents (`openbao-agent-stepca` /
  `openbao-agent-responder`) so they stop serving the transitional pin
  list immediately. Service agents converge on their own: each
  bootroot-agent's fast-poll loop applies the finalized `agent.toml`
  trust pins and `ca-bundle.pem` within `fast_poll_interval`
- Phase 7 — Cleanup: delete `rotation-state.json` and optionally remove
  backup files

Intermediate-only mode uses 3-fingerprint transitional trust (old root,
old intermediate, new intermediate). Full mode uses 4-fingerprint
transitional trust (old root, old intermediate, new root, new
intermediate).

On a host that serves the [registrar
endpoint](operations.md#the-bootroot-internal-credential), a **full**
rotation additionally runs one unnumbered, mandatory step between Phase 4
and the point Phase 4 is recorded: it replaces the bootroot-internal
credential's `auth/cert` entry, leaf material and stored root
fingerprint. The step signs the new leaf offline with the new
intermediate key — it needs Docker, the intermediate key and
`password.txt`, like `rotate infra-cert` — and pins the entry to that one
certificate. `--skip reissue` skips Phase 5, not this step, and the step
requires an OpenBao token carrying the `root` policy — so a full rotation
on such a host cannot be driven with `--auth-mode approle`. Phases 3 and
6 also publish and then narrow that credential's private trust bundle and
pins. An intermediate-only rotation touches none of it — the entry is
pinned to the leaf itself, which does not depend on its issuer remaining
valid — and a host without the endpoint has none of it. See
[the bootroot-internal registrar credential](https://github.com/aicers/bootroot/blob/main/docs/reference/registrar-internal-credential.md).

On the same host a full rotation also carries the registrar endpoint
itself across, so the endpoint keeps answering pinned callers
throughout:

- Phase 0 reads `[registrar_endpoint] client_cert_path` from
  `registrar-internal/agent.toml` and finds the endpoint pin file
  `registrar-endpoint-anchors.sha256` beside it. It refuses the
  rotation, before any backup or generation, when that key (or any of
  the other three `[registrar_endpoint]` material paths) is unset, when
  the pin file is absent or does not parse, or when the pin file names
  none of the CA fingerprints the run can work from: the current root
  or intermediate on a fresh rotation, the old ones on a rotation
  resumed before Phase 3 is recorded, and the new ones from Phase 3 on.
  A rotation never creates the pin file. On a fresh rotation Phase 0
  also checks the current registrar client pair — the key matches the
  leaf, the leaf is inside its validity window, and it verifies by
  signature under the current intermediate and root — and preserves it
  as `registrar-client-retired/` in the secrets directory, root-owned
  `0700`, for Phase 6's proof. A pair that fails a check refuses the
  rotation, naming the check.
- Phase 3 adds the new root to the pin file when the old root is
  pinned, and the new intermediate when the old intermediate is.
  Existing lines, comments included, are kept in order.
- Phase 5 removes the endpoint's server leaf and the registrar client
  leaf — each one that does not already verify under the new CA — under
  the publication lock, then signals the endpoint daemon once. The
  daemon re-issues both on the reload and swaps its TLS configuration.
  If that issuance fails, the daemon keeps serving its previous
  configuration and its renewal loop retries the missing leaf, so a
  re-run of `rotate ca-key --full` resumes at Phase 5 and signals it
  again.
  Phase 5 is recorded only once both leaves on disk and the chain a live
  connection to the endpoint socket presents verify under the new
  intermediate and root, and that connection, made with the re-issued
  client pair, is accepted. Otherwise it fails within five minutes,
  naming whether the material was not re-issued, the endpoint still
  presents the old chain, the endpoint refuses the re-issued client
  pair, or no endpoint answered. The rotation dials the socket
  `registrar capabilities` reports, and must run as the endpoint
  daemon's uid (root), because the endpoint refuses any other peer.
- Phase 6 blocks without `--force` while either surface leaf is absent
  or does not verify under the new intermediate and root by signature,
  naming it by its `[registrar_endpoint]` key. Before narrowing the
  trust it dials the endpoint with the retired client pair, which must
  be accepted. After narrowing, it waits until the current client pair
  is accepted and the retired pair is refused, and only then removes
  the old root and intermediate from the pin file — never an old entry
  whose new counterpart is missing. When the retired pair cannot be
  used (absent on a resumed rotation, expired, or failing its checks),
  Phase 6 fails unless `--force` is given; `--force` waives only that
  refusal proof, with a warning, and the current-pair dial is still
  required.
- `--skip finalize` stops once Phase 5 is recorded instead of running
  Phase 7: `rotation-state.json` and `registrar-client-retired/` are
  kept and the pin file stays widened, and re-running
  `rotate ca-key --full` resumes at Phase 6. With `--skip reissue` as
  well, Phase 5 is never recorded: the run stops once Phase 4 is, and the
  re-run resumes at Phase 5. A resumed run trusts only
  the CA certificates now on disk — the new generation — for its own
  OpenBao connection, so when the OpenBao listener's TLS certificate was
  issued by this CA, re-issue it under the new CA with
  `bootroot rotate infra-cert` before resuming. Phase 7 deletes
  `registrar-client-retired/` whether or not `--cleanup` is given.

##### Pausing before step-ca switches

`--pause-before-step-ca` stages a full rotation's new generation and
stops after Phase 3, before step-ca starts issuing under the new root, so
the new root can first be handed to systems that adopt it on their own
schedule. It is valid only with `--full`, and cannot be combined with
`--skip`, `--force` or `--cleanup`; any other combination is an argument
error and changes nothing.

- Phase 2 builds the new generation at staging paths, each in the same
  directory as its live counterpart:
  `secrets/certs/root_ca.crt.staged`, `secrets/secrets/root_ca_key.staged`,
  `secrets/certs/intermediate_ca.crt.staged` and
  `secrets/secrets/intermediate_ca_key.staged`. The new intermediate is
  signed by the staged new root. The live files — the only ones step-ca's
  `ca.json` names — keep the old generation, so a step-ca restarted while
  the rotation is paused (a reboot, a container restart) still issues
  under the old root.
- Phase 3 publishes the same transitional trust as any full rotation,
  reading the new generation from the staging paths and the old one from
  the live paths, so services trust both generations while the rotation
  is paused. It does not re-issue the PostgreSQL certificate; Phase 4 does.
- The run then stops and exits successfully. It prints the path of the
  staged new root certificate, its SHA-256 fingerprint (of the DER
  encoding, lowercase hex), the certificate itself as PEM, and the
  command that continues the rotation: `bootroot rotate ca-key --full`.
- Running `rotate ca-key --full --pause-before-step-ca` again while the
  rotation is paused changes nothing and prints the same output. With
  the flag, the command refuses, before it changes anything: a rotation
  whose Phase 4 has started (continue it with `bootroot rotate ca-key
  --full`, without the flag), a rotation at Phase 4 or later (step-ca has
  already been switched), and a rotation in progress that was started
  without the flag.
- `bootroot rotate ca-key --full`, without the flag, continues the
  rotation. Phase 4 of a staged rotation:
  1. records in `rotation-state.json` that Phase 4 has started, together
     with the step-ca container's restart policy. When `docker inspect`
     fails for any reason other than the container being absent (an
     unreachable Docker daemon, for example), the command exits with an
     error before recording or removing anything, so the policy is never
     lost to a failed read;
  2. stops and removes the step-ca container
     (`docker compose rm -sf step-ca`). A merely stopped container would
     come back on a host or Docker daemon restart through
     `restart: always`; a removed one cannot;
  3. moves each staged file onto its live path by a rename, in this
     order: root certificate, root key, intermediate key, intermediate
     certificate. The `.bak` backups are left as they are;
  4. issues the PostgreSQL server certificate under the new intermediate,
     when `state.json` → `infra_certs` has a `postgres` entry, and reloads
     PostgreSQL with `SIGHUP`. step-ca connects to PostgreSQL with
     `sslmode=verify-full` against the single live root, so PostgreSQL
     has to present a new-generation certificate before step-ca starts.
     This runs `step` offline and does not need step-ca. A re-run issues
     it again even when the certificate on disk is already the new one,
     so a key handover or reload an interruption left undone is finished
     before step-ca starts;
  5. verifies that the live root and intermediate certificates are the
     new ones `rotation-state.json` records, that each live key belongs
     to its certificate, and that the PostgreSQL certificate is issued by
     the new intermediate. Only then does it recreate step-ca with
     `docker compose up -d --no-deps step-ca`, passing the compose files
     `bootroot infra up` passes for step-ca — the base compose file and,
     when `state.json` records `stepca_bind_addr`, the step-ca
     exposed-port override — and put back the recorded restart policy
     with `docker update --restart`, as `infra up --restart-policy` does.
     When verification fails, step-ca is not started and the command
     exits with an error.

  The rest — the registrar-internal step after Phase 4 on an endpoint
  host, and Phases 5 to 7 — runs as in any full rotation. Each step of
  Phase 4 is safe to repeat, so re-running `bootroot rotate ca-key --full`
  after an interruption anywhere in it finishes Phase 4 and the rotation.
  While a staged rotation is in progress, `rotate ca-key` trusts the live,
  staged and backed-up (`.bak`) CA certificates for its own OpenBao
  connection, so a re-run after the last move still reaches an OpenBao
  listener whose TLS certificate the old generation issued.
- If Phase 4 is interrupted between removing the step-ca container and
  starting it again, step-ca stays absent, and no certificates are
  issued, until `bootroot rotate ca-key --full` is run again to finish.
- In that window, `docker compose up` or `bootroot infra up` on the
  bootroot stack recreates step-ca: it is a default service of the stack,
  and `prometheus`, under the `lan` and `public` profiles, has
  `depends_on: step-ca`. The order of the moves bounds what such a step-ca
  can do. Before the last move it finds either the old intermediate with
  its old key, and issues under the old generation, or the new
  intermediate key with the old intermediate certificate, and fails to
  start or cannot produce verifiable certificates. Issuance under the new
  generation is possible only once the last move is done. Re-running
  `bootroot rotate ca-key --full` removes that container again and
  finishes.
- Continuing a paused rotation with a bootroot older than the release
  that added `--pause-before-step-ca` is not supported.

With Clumit Endpoint endpoints, a root rotation runs in this order:

1. Run `bootroot rotate ca-key --full --pause-before-step-ca`.
2. Paste the printed new root PEM into aice-web-next's root rotation
   screen, and confirm the fingerprint there matches the one bootroot
   printed.
3. Let aice-web-next distribute address documents carrying both roots,
   and watch the adoption ratio there.
4. Run `bootroot rotate ca-key --full` to continue. Endpoints that have
   not adopted the new root by then must be reinstalled.
5. After the rotation completes, remove the old root in aice-web-next.

[Pausing a full CA rotation for Clumit Endpoint](operations.md#pausing-a-full-ca-rotation-for-clumit-endpoint)
describes this procedure in the operations guide.

Inputs:

- `--full`: rotate both root and intermediate CA keys (default:
  intermediate only)
- `--skip <phase,...>`: skip optional phases (comma-separated).
  Values: `reissue` (Phase 5 — service certificate re-issuance),
  `finalize` (Phase 6 — trust finalization)
- `--force`: force Phase 6 even when un-migrated services remain — services
  whose certificate does not both name the new intermediate as its issuer
  and carry that intermediate's signature
- `--cleanup`: delete backup files on completion (Phase 7)
- `--pause-before-step-ca`: build the new generation at staging paths
  and stop after Phase 3, before step-ca is switched to the new root.
  Requires `--full`; cannot be combined with `--skip`, `--force` or
  `--cleanup`. See
  [Pausing before step-ca switches](#pausing-before-step-ca-switches)
- `--registrar-socket-unit <path>`: socket unit to read the registrar
  endpoint's `ListenStream=` from, exactly as
  `registrar capabilities --socket-unit` does. Used only by a full
  rotation on a registrar endpoint host.

#### `rotate openbao-recovery`

Manually rotates OpenBao recovery credentials. This operation is explicit
operator action only and does not run automatically.

- `--rotate-unseal-keys`: rotate unseal keys via the authenticated
  root-key rotation API (`sys/rotate/root`)
- `--rotate-root-token`: create a new root token
- `--unseal-key`: existing unseal key (repeatable)
- `--unseal-key-file`: file containing existing unseal keys (one per line)
- `--output`: write new credentials to a file (`0600`)
- stdout summary masks the new root token / unseal keys unless
  `--show-secrets` is set

At least one target flag (`--rotate-unseal-keys` / `--rotate-root-token`)
is required. `rotate openbao-recovery` does not modify AppRole roles,
role_id, or secret_id.

Important behavior:

- `--rotate-unseal-keys` requires existing unseal keys. Provide at least the
  minimum number of key shares configured as the OpenBao unseal threshold,
  using `--unseal-key`, `--unseal-key-file`, or interactive input.
- If existing unseal keys are lost, unseal-key rotation cannot be performed.
  In that case, the practical recovery path is re-initializing OpenBao, which
  implies re-running `bootroot init` and re-bootstrapping services.
- `--rotate-root-token` can be executed without unseal-key input.

#### `rotate registrar-internal-credential`

Replaces the bootroot-internal registrar credential — the client
certificate bootroot's own daemon authenticates to OpenBao with, at
`auth/cert`, in order to run the registrar's `mint` and `deregister`
verbs. Only a host that serves the registrar endpoint has one. Nothing
renews this credential unattended: this command, `bootroot init` and the
tail of a full `rotate ca-key` are the only things that replace it.

Signs a new leaf and private key offline from the intermediate key,
replaces the `auth/cert` entry so that its `certificate` is that one
leaf, replaces the stored root fingerprint, and brings the dedicated
`registrar-internal/agent.toml` trust pins and private CA bundle back
onto the trust state the recorded rotation says is current — the additive
set while a full CA rotation is unfinished, the finalized set otherwise.
The persistent ACME account key, which the endpoint's two certificates
are ordered under, is carried over. Then signals the endpoint daemon to
reload. The previous leaf is refused from the moment the entry is
rewritten.

Without `--force`, the host is reported as up to date and nothing is
changed only when **all** of the following hold:

1. the material is present and the stored root fingerprint matches the
   active root;
2. the `auth/cert` entry exists and its `certificate` is exactly the
   published leaf — one certificate, the same DER as the first
   certificate in `registrar-internal/chain.pem`;
3. the published leaf's `notAfter` is more than 30 days away.

Otherwise the command acts exactly as it does with `--force`. So by
itself it migrates an installation whose entry still trusts the root CA,
repairs the credential after a root change, and replaces a leaf within
30 days of its expiry. A failed read of the entry is an error, not "up
to date". That is what makes the command safe to run from a script on
every host.

- `--force`: replace the credential even when all three conditions
  hold.

Requires an OpenBao token carrying the `root` policy, confirmed by token
self-lookup **before** anything is mutated; an AppRole token is refused
with a typed error. It signs offline — `step certificate create` in the
step-ca helper image — so, like `rotate infra-cert`, it needs Docker and
the intermediate certificate, the intermediate key and `password.txt`
under the secrets directory. No ACME order is placed. It never re-runs
install and never changes a service credential.

Use it after an interrupted CA rotation, for an expired or soon-expiring
internal leaf, for a credential that was lost or partially written, and
to migrate an installation initialised before the entry was pinned to
the leaf (see
[The bootroot-internal credential](operations.md#the-bootroot-internal-credential)).
A daemon whose internal leaf has expired, or whose stored root
fingerprint disagrees with the active root, fails closed — it makes no
login and no write — and names this command.

#### `rotate eab-clear`

Clears EAB credentials from every known KV path. Each bootroot-agent
observes the cleared value on its next fast-poll cycle and removes its
`eab.json`, so stale or invalid EAB material stops being used without
any restart or reload. Companion to the now-removed `rotate eab` and the
recovery path for the symptom closed by `--no-eab` and the EAB
input validator (#588 §3c).

Behavior:

- Writes empty `{kid: "", hmac: ""}` to `bootroot/agent/eab` and to
  every per-service path `bootroot/services/<svc>/eab` enumerated
  from `state.json` plus the registration ids that carry a
  `registrar_binding` record — still not from a blind KV listing. A
  KV subtree with neither is never cleared.
- Propagation is fast-poll's job: each `bootroot-agent` (local host
  daemon and remote alike) observes the cleared KV value on its next
  fast-poll cycle and removes its `eab.json` — no per-service process
  restart or reload is required.
- The cleared value only reaches an agent that was started with
  `--eab-file` (the run command printed by `service add` /
  `bootroot-remote bootstrap` includes it). Without `--eab-file`, EAB
  KV updates and `rotate eab-clear` are silent no-ops for that agent.
- On a host that carries the bootroot-internal registrar credential, it
  also removes the `[eab]` table from
  `secrets/registrar-internal/agent.toml` — leaving every other line of
  that file as it was — and sends the registrar endpoint daemon
  `SIGHUP`, since that daemon polls nothing. A file with no `[eab]`
  table is left untouched. The file is root-owned at `0600`, so on such
  a host the command must run as root; run unprivileged, it is refused
  with nothing written, naming the file.

No additional arguments. Honors the global `--yes` to skip the
confirmation prompt.

#### `rotate infra-cert`

Renews infrastructure TLS certificates registered in `state.json` →
`infra_certs`. Today this covers the **OpenBao server TLS** cert
(`openbao` entry) and, when the HTTP-01 responder admin API was
provisioned with TLS, the **HTTP-01 admin TLS** cert
(`bootroot-http01` entry), and, when `bootroot init` found a `postgres`
service in the compose file, the **PostgreSQL server TLS** cert (`postgres`
entry), reloaded with `SIGHUP`. The set is data-driven from
`infra_certs`; the loop body does not change when a new entry type
is added — only the per-key dispatch arm.

No subcommand-specific arguments. Honors the global `--yes` to skip
the confirmation prompt. The command accepts the common `bootroot
rotate` flag surface, but short-circuits before any **authenticated**
OpenBao interaction, so only `--state-file`, `--compose-file`,
`--secrets-dir`, and `--yes` actually influence behavior. The
OpenBao auth flags (`--auth-mode`, `--root-token` /
`--root-token-file`, `--approle-*`), the OpenBao connection flags
(`--openbao-url`, `--kv-mount`), and `--show-secrets` are accepted
but unused. The only OpenBao contact is an unauthenticated TLS
handshake used to verify the `openbao` certificate reload (see the
Behavior section); it involves no token, auth mode, or authenticated
API call. `--openbao-url` still does not influence behavior: the
probe target is read from `state.json` → `openbao_url` (the
bind-derived local listener URL written by `bootroot init`), never
from the flag.

Behavior:

- Iterates every entry in `state.json` → `infra_certs`. From each
  entry the reissue path consumes `sans` (to reproduce the SANs of
  the original cert) and `reload_strategy` (to refresh the affected
  container after the write). The `cert_path` / `key_path` /
  `renew_before` / `expires_at` fields recorded in the entry are
  informational only — they are not consulted to decide where the
  renewed material is written.
- Per-entry reissue dispatch — the output paths are fixed by the
  dispatched function, not by the entry's `cert_path` / `key_path`:
  - `openbao` → re-issues the OpenBao server cert and writes it to
    `<compose-dir>/openbao/tls/server.crt` and
    `<compose-dir>/openbao/tls/server.key`. Before the write, a
    one-shot root container chowns `<compose-dir>/openbao/tls` and
    everything in it to the same `uid:gid` the `step` container runs
    as — the owner of `<secrets-dir>`. That directory is a *sibling*
    of `<secrets-dir>`, so it does not move with the secrets tree when
    an operator re-owns it; without the chown a re-issuance after such
    a change fails with `open /output/server.key: permission denied`.
    The container mounts only that directory, runs `chown -R
    --no-dereference`, and reuses the same `smallstep/step-ca` image as
    the certificate write, so it introduces no new image and is a no-op
    when ownership is already correct. If `<compose-dir>/openbao/tls`
    is itself a symlink, the issuance is refused before anything is
    mounted (`Refusing to use a symlink as the OpenBao TLS output
    directory`): the mount source is resolved, so a link there would
    move both the chown and the certificate write onto its target.
    bootroot only ever creates that path as a real directory; symlinks
    anywhere above it resolve as before. Without
    `infra install --openbao-user`, both files are then
    `chmod 0644`'d so the in-container `openbao` user (which is in
    neither the runner's primary group nor any shared group) can
    read them via the "other" permission bits. With it, the directory
    is set to `0755`, `server.crt` to `0644` and `server.key` to
    `0600`, and the key is handed to `<uid>:0` by a second one-shot
    root container that mounts only that directory and runs `chown
    --no-dereference`.
  - `bootroot-http01` → re-issues the HTTP-01 responder admin API
    cert and writes it to
    `<secrets-dir>/bootroot-http01/tls/server.crt` and
    `<secrets-dir>/bootroot-http01/tls/server.key`. Both files are
    `chmod 0600`'d after write.
  - `postgres` → re-issues the PostgreSQL server cert, with `postgres` as its
    only SAN whatever the entry records and the intermediate CA bundled after
    the leaf, and writes it to `<compose-dir>/postgres/tls/server.crt` and
    `<compose-dir>/postgres/tls/server.key`. Before the write, a one-shot root
    container chowns `<compose-dir>/postgres/tls` and everything in it to the
    owner of `<secrets-dir>`, as for `openbao`: the previous issuance left the
    key owned by the server's uid, and `step` has to overwrite it. A symlink
    at that path is refused the same way (`Refusing to use a symlink as the
    PostgreSQL TLS output directory`). The directory is then `0755`,
    `server.crt` `0644` and `server.key` `0600`, and a last one-shot root
    container, mounting only that directory, runs `chown --no-dereference
    999:0` on the key, which hands it to the `postgres` user of the
    PostgreSQL image — or `chown --no-dereference <uid>:0` when `.env`
    records `BOOTROOT_POSTGRES_USER` (`infra install --postgres-user`),
    which hands it to that uid.
- After each successful reissue the entry's `issued_at` is
  refreshed and the reload strategy runs so the affected container
  picks up the new material. For known infra-cert keys the effective
  strategy is resolved in code, not trusted from the recorded entry,
  and the resolved value is written back to the entry so a stale
  record converges after one run:
  - `openbao` → `ContainerSignal` → `docker kill -s SIGHUP
    <container>`. A restart is never issued for this entry: under the
    default Shamir seal a restart brings OpenBao back **sealed** and
    the rotate path never unseals, so the listener certificate is
    reloaded in place via `SIGHUP` instead. Any `ContainerRestart`
    still recorded in an existing `state.json` is overridden and
    normalized to the signal.
  - `bootroot-http01` (HTTP-01 admin) → `ContainerSignal` → `docker
    kill -s SIGHUP <container>`.
  - `postgres` → `ContainerSignal` → `docker kill -s SIGHUP
    <instance>-postgres`. PostgreSQL reloads its certificate files and keeps
    open sessions.
- After signalling the `openbao` container, the command verifies the
  swap took effect: it opens an unauthenticated TLS connection to the
  state-resident OpenBao listener, reads the leaf certificate the
  listener presents, and compares its SHA-256 fingerprint against the
  certificate file just written. It retries within a bounded deadline
  to absorb reload latency. If the served leaf still differs when the
  deadline expires, or the listener cannot be reached, the command
  fails with a message that names the entry and distinguishes the two
  cases. This check applies only to the `openbao` entry; the
  `bootroot-http01` and `postgres` entries get no post-reload
  verification.
- Once every entry has been processed, the updated `infra_certs`
  map is persisted back to `state.json`.

No-op condition:

- When `infra_certs` is empty, the command prints a "no entries"
  message and exits 0 without prompting.

Failure conditions:

- Missing `state.json` — the common rotate path bails before
  subcommand dispatch.
- Local CA signing failure during a per-entry reissue. Both
  dispatch arms run `docker ... step certificate create` against
  the local step-ca intermediate (`--ca`, `--ca-key`,
  `--ca-password-file`); this is **not** ACME. Surfaces as a
  failure of the `step certificate create` docker invocation
  (e.g. step-ca image missing, intermediate cert/key path
  unreadable, password file mismatch).
- File-write or permission failure on the fixed output paths
  listed above (write of the renewed cert/key, or the subsequent
  `chmod` step).
- Reload-step failure (target container not running, signal
  delivery failure, etc.). The reissue dispatch is wrapped with
  the affected entry name, so a failure during the issue/write
  phase identifies the entry; the subsequent reload step is not
  wrapped with the entry name, so a reload failure identifies
  only the affected container and signal/restart operation. In
  either case the operator can re-run after fixing the
  underlying cause.
- OpenBao reload-verification failure (`openbao` entry only). After
  the signal, the served leaf still differs from the freshly written
  certificate when the bounded deadline expires, or the listener
  cannot be reached at all. The two cases surface as distinct,
  actionable messages that name the entry. This bails before the
  end-of-loop state save, so a probe failure leaves `state.json`
  unwritten for that run.
- Internally inconsistent state: an `openbao` entry is present but
  `state.json` → `openbao_url` is not a usable `https` URL. The
  command fails rather than silently skipping verification.

Examples:

```bash
bootroot rotate infra-cert
bootroot rotate infra-cert --yes
```

### Rotated secret write targets

For the following three subcommands, bootroot updates OpenBao **and** local
runtime files:

#### `rotate stepca-password`

OpenBao KV: `bootroot/stepca/password`  
Local file: `secrets/password.txt`

#### `rotate db`

OpenBao KV: `bootroot/stepca/db`  
Local file: `secrets/config/ca.json` (`db.dataSource`)

#### `rotate responder-hmac`

OpenBao KV: `bootroot/responder/hmac`  
Local file: `secrets/responder/responder.toml` (`hmac_secret`)  
Local file: `secrets/registrar-internal/agent.toml`
(`[acme] http_responder_hmac`, bootroot-internal credential hosts only)

When explicit values are omitted (`--new-password`, `--db-password`, `--hmac`),
bootroot generates new random values.

### Why local file writes are still required

- `step-ca` key password is consumed via `--password-file` in non-interactive
  operation, so `password.txt` must be updated.
- `step crypto change-pass` normally asks overwrite confirmation through
  `/dev/tty`; bootroot passes `-f` to avoid TTY allocation failures in
  containerized, non-interactive runs.
- `step-ca` DB connection is read from `ca.json` (`db.dataSource`), so DSN
  changes must be reflected in that file for runtime use.
- Responder reads `hmac_secret` from its config file.

OpenBao remains the source of truth for rotated values, but these services
still consume local files at runtime.

### Security requirements for local secret files

File-based secrets are acceptable in this model when minimum controls are
enforced:

- secret files: `0600`
- secret directories: `0700`
- least-privilege file ownership
- prevent secret leakage in logs, output, and backups

Risk is not zero: host compromise can still expose local secret files.

### Outputs

- Rotation summary (updated files/configs)
- Restart/reload guidance (step-ca restart, responder reload, etc.)
- AppRole secret_id rotation includes an AppRole login check (and, for
  `--infra` targets, a restart of the matching infra OpenBao Agent)

### Failure conditions

The command is considered failed when:

- `state.json` is missing or cannot be parsed
- OpenBao is unreachable or unhealthy
- runtime auth is missing or invalid (root token or AppRole)
- step-ca password rotation cannot find required key/password files
- DB rotation is missing admin DSN or provisioning fails
- responder config write fails or reload fails
- OpenBao recovery unseal-key/root-token rotation fails
- AppRole target is missing or secret_id update fails

## bootroot monitoring

Manages the local monitoring stack (Prometheus + Grafana) that is defined in
`docker-compose.yml`. Monitoring uses compose profiles to separate LAN and
public access modes.

Supported subcommands:

- `monitoring up`
- `monitoring status`
- `monitoring down`

### Profiles

- `lan`: Grafana binds to `GRAFANA_LAN_BIND_ADDR` (default `127.0.0.1`)  
  The default is **localhost-only**, so access is limited to the same machine.  
  Here, “LAN IP” means the **private-network interface IP** on the same host  
  (for example, `192.168.x.x` or `10.x.x.x`).  
  Binding to a LAN IP allows access **only within that private network**  
  segment and prevents access from the public internet  
  (assuming no routing or port forwarding).
- `public`: Grafana binds to `0.0.0.0`  
  **All interfaces are reachable**, so access is possible from the same LAN  
  and from outside networks.
  - Access URL: `http://<public-ip>:3000`

### `monitoring up`

Starts Prometheus and Grafana for the selected profile.

Inputs:

- `--compose-file`: compose file path (default `docker-compose.yml`)
- `--profile`: `lan` or `public` (default `lan`)
- `--grafana-admin-password`: sets Grafana admin password for **first boot**
  (environment variable: `GRAFANA_ADMIN_PASSWORD`)

Behavior:

- If monitoring is already running, it prints a message and exits.
- Password override is only applied on first boot (Grafana stores it in its DB).

Access URLs:

- `lan`: `http://<lan-ip>:3000` (or `http://127.0.0.1:3000` if using default)
- `public`: `http://<public-ip>:3000`

### `monitoring status`

Prints monitoring service health plus Grafana access details.

Outputs:

- Service status/health for Prometheus and Grafana
- Grafana URL (based on profile + `GRAFANA_LAN_BIND_ADDR`)
- Admin password status:
  - `default (admin)`, `set`, or `unknown`

Notes:

- This command auto-detects the running profile(s). It does not accept
  `--profile`.
- You can pass `--compose-file` to target another compose file
  (default `docker-compose.yml`).

### `monitoring down`

Stops and removes monitoring containers without affecting infra.

Inputs:

- `--compose-file`: compose file path (default `docker-compose.yml`)
- `--reset-grafana-admin-password`: deletes Grafana data volume so the next
  `monitoring up` can reapply a new admin password

Notes:

- This command auto-detects the running profile(s). It does not accept
  `--profile`.

## bootroot ca update

Updates `defaultTLSCertDuration` on the step-ca ACME provisioner after
initial setup. Patches both `ca.json.ctmpl` (so the new value survives
future OpenBao Agent render cycles) and `ca.json` (so the new value is
in place before the next render cycle).

### Inputs

- `--secrets-dir`: secrets directory (default `secrets`)
- `--stepca-provisioner`: ACME provisioner name whose
  `claims.defaultTLSCertDuration` is updated (default `acme`)
- `--cert-duration`: new `defaultTLSCertDuration` value
  (e.g., `24h`, `48h`). Required.

  `cert-duration` must be strictly greater than the daemon's default
  `renew_before` (16h); otherwise every newly issued certificate is
  flagged for immediate renewal and the command fails validation. This
  is the same conservative guardrail `bootroot init` applies. The
  control plane does not read `agent.toml`, so per-agent
  `renew_before` consistency remains the operator's responsibility.

### Behavior

- Parses and validates the new duration value.
- Writes `claims.defaultTLSCertDuration` onto the ACME provisioner
  named by `--stepca-provisioner` in both `ca.json.ctmpl` and
  `ca.json`. Fails if no ACME provisioner with that name exists.
- Prints a notice that `bootroot ca restart` must be run for step-ca
  to pick up the change.

### Examples

```bash
bootroot ca update --cert-duration 48h
bootroot ca restart
```

## bootroot ca restart

Restarts the step-ca container via Docker Compose so it picks up the
updated `ca.json`. Only the `step-ca` service is restarted; the rest
of the stack is left untouched. After triggering the restart, polls
the container status and returns an error if `step-ca` does not reach
`running` state within 30 seconds.

### Inputs

- `--compose-file`: compose file path (default `docker-compose.yml`)

### Examples

```bash
bootroot ca restart
```

## bootroot clean

Tears down the local environment for a fresh start. Stops containers, removes
volumes, and deletes generated secrets, `postgres/` (the PostgreSQL server
certificate, its key and `pg_hba.conf`), state, and `.env`. After cleaning,
re-run `bootroot infra install` and `bootroot init` to start over.

### Inputs

- `--compose-file`: compose file path (default `docker-compose.yml`)
- `--yes` / `-y`: skip confirmation prompts
- `--openbao-only`: remove only the `bootroot-openbao` container and
  its volume; leave `bootroot-postgres`, `bootroot-http01`,
  `bootroot-ca`, `secrets/`, `postgres/`, `state.json`, and `.env`
  intact. Useful when only the OpenBao state is fouled (e.g. after a partial-init
  failure — see #588 §5).

### Behavior

- Runs `docker compose down -v --remove-orphans`
- Removes `secrets/`, `postgres/`, `state.json`, `.env`, and optionally
  `certs/`
- Prompts for confirmation before destructive actions (unless `--yes`)
- With `--openbao-only`: only the `openbao` compose service is
  stopped, removed, and its volume dropped. Other services keep
  running and on-disk state is preserved.

### Examples

```bash
bootroot clean
```

Recover from a partial-init OpenBao state without losing application
DB or step-ca state:

```bash
bootroot clean --openbao-only --yes
```

## bootroot reinit

Atomically recovers from a partial-init OpenBao state by wiping
OpenBao-owned state, re-bringing OpenBao up via the existing
`infra up` path, and re-running the standard init flow in
**reinit mode** (step-ca CA material and `password.txt` are
preserved, recorded non-loopback bind intent is preserved, and
already-preserved files do not trigger overwrite prompts).

Use `reinit` instead of `init` whenever:

- A previous `bootroot init` failed after OpenBao was initialised but
  before a usable root token was saved (the “partial-init” trap).
- A work directory was copied to another host via `rsync` and the
  destination's stale `state.json` is fighting with the new host's
  fresh OpenBao volume.
- An operator already ran `bootroot clean --openbao-only` and is now
  stuck because subsequent `bootroot init` cannot reach a running
  OpenBao.

`reinit` only operates on **compose-managed local OpenBao**.
External or shared OpenBao instances are rejected; use an
operator-managed runbook for those.

### Inputs

- `--openbao-allow-classical-key-exchange`: refused like an explicit
  `--openbao-url`; reinit operates only on compose-managed local OpenBao.
- `--openbao-url`: must be left at the CLI default
  (`http://localhost:8200`). Any other value is rejected before any
  destructive operation begins because `reinit` only operates on
  compose-managed local OpenBao; honouring an arbitrary URL would
  let `reinit` wipe local state and then operate on an external
  endpoint. Legitimate non-loopback recovery does not need this
  flag — the init pass URL is derived automatically from the
  snapshotted `openbao_bind_addr`.
- `--kv-mount`: KV mount path (default `secret`)
- `--secrets-dir`: secrets directory (default `secrets`)
- `--compose-file`: docker-compose.yml path (default
  `docker-compose.yml`)
- `--yes` / `-y`: skip confirmation prompts; non-interactive,
  newly generated unseal keys are written automatically to
  `secrets/openbao/unseal-keys.txt` (mode `0600`)
- `--root-token-output <path>` *(opt-in)*: write the freshly issued
  root token to `<path>` with restricted permissions (`0600`). This
  is intended for dev/test or ephemeral automation only — persistent
  root token files are **not recommended for production**. When the
  destination already exists with world-/group-readable permissions,
  reinit refuses to overwrite it. The path is preflight-checked
  before any destructive operation: reinit refuses to start if the
  path is a directory, if the existing file is not writable by the
  current process (e.g. mode `0400`), or if the parent directory
  cannot accept a new file, so a bad path cannot leave the operator
  with a wiped-and-reinitialised OpenBao plus a failed token write.
  The token file is written via stage-then-rename: the token goes to
  a temporary file in the destination's own directory, born `0600`,
  which is flushed and then renamed over the destination, and the
  containing directory is flushed after the rename. So the freshly
  minted root token is never observable on disk with the process
  umask's default permissions, the destination name never holds a
  partially written token, and a published token survives a power
  loss — it is the only copy of a credential reinit will not mint
  again. An existing destination is narrowed to `0600` first, for the
  older token that may still be sitting in it. A destination that is a
  symlink to a regular file stays supported: the link is resolved and
  the token is written to its target, so the rename replaces the file
  the preflight judged rather than the link naming it. A chain of links
  that loops back on itself names no such file, and the preflight
  refuses the path — before the wipe, where the truncating write this
  replaced reported `ELOOP` after it. Should the
  post-init write still fail
  (e.g. disk full), the freshly issued token is surfaced on stderr in
  cleartext (prefixed with `ROOT_TOKEN=`) so it is not lost.
- `--enable <features>`: passed through to `init` (e.g.
  `show-secrets`). `db-provision` is accepted but becomes a no-op
  when reinit finds a preserved `secrets/config/ca.json` runtime DSN:
  that DSN is authoritative (the PostgreSQL role's password was
  rotated to it on the previous init), so re-running provisioning
  would `ALTER ROLE` the already-good credential to whatever
  `db-provision` synthesised and break the next rotate cycle. The
  preserved DSN is threaded into the second init pass and flows back
  into the freshly reinitialised OpenBao KV verbatim. When `ca.json`
  is absent (rsync-clone path or a partial-init that crashed before
  `update_ca_json_with_backup` ran), `db-provision` behaves as in
  `init`.
- `--skip <phases>`: passed through to `init` (e.g.
  `responder-check`)
- `--summary-json <path>`: passed through to `init`. The path is
  preflight-checked before any destructive operation: reinit refuses
  to start if the path is a directory, an unwritable existing file,
  an existing file with world-/group-readable permissions (mode
  `0o644` etc. is rejected with a `chmod 0600` hint), or has an
  unwritable / uncreatable parent. The summary JSON carries the
  freshly issued root token and unseal keys, so an unwritable
  destination would recreate the partial-init trap through a
  different output channel, and a wider-than-`0600` destination is
  an earlier run's summary — with its own credentials in it — left
  readable to every user on the host. The summary file itself is
  written the same way as the root token file: staged in a `0600`
  temporary in the destination's directory, flushed, renamed into
  place, and the containing directory flushed after the rename. The
  JSON therefore never lands on disk with wider permissions and the
  destination name never holds a partial summary. Any existing
  destination is still tightened to `0600` before the replacement is
  produced, since the rename publishes a fresh file and leaves the
  old one readable until it does.
- `--no-eab`: passed through to `init`
- `--agent-config <path>`: passed through to `init`, which reads
  `[registrar] audit_store_dir` and `[registrar_endpoint] enabled` from
  it and, on an endpoint-enabled host, validates and renders both tables
  into `registrar-internal/agent.toml`. It carries the same requirement
  `init` has — mandatory on a host whose `state.json` records an enabled
  registrar endpoint, and on one that carries a rendered audit compose
  override — and reinit checks that requirement, the endpoint tables'
  requirements, and the enablement cross-check, **before any destructive
  operation**: raising it only in the second init pass would
  land it after OpenBao has been wiped, recreating the partial-init trap
  reinit exists to recover from. Nothing is created, rendered or deleted
  by that preflight. It also refuses, for the same reason, an
  endpoint-enabled host that has no rendered audit override yet: reinit
  brings the stack back up before it re-runs `init`, and that bring-up
  requires the override the init pass has not written. Run `bootroot
  init` as root once on such a host before reinitialising it. See
  [The shared audit store](operations.md#the-shared-audit-store).
  The same preflight reads each exposure override whose bind intent
  `state.json` records, as the bring-up will: one that is missing, exists
  only at its place below `secrets/` from releases up to `0.7.0`, or fails
  the ownership and mode checks stops reinit before anything is removed.

### Behavior

- Refuses to run when the compose file does not declare an
  `openbao` service, or when an existing `bootroot-openbao`
  container's compose labels do not match the project the shared
  resolver returns for the compose directory (the recorded
  `BOOTROOT_INSTANCE`, an exported `COMPOSE_PROJECT_NAME`, or the
  `bootroot` default — see
  [Instance identity and the Compose project](#instance-identity-and-the-compose-project)).
  The resolver deliberately never consults the container's own project
  label, so the comparison stays a real one. A container that exists but
  is missing either compose label (`com.docker.compose.project`,
  `com.docker.compose.service`) is also rejected — it cannot be proven
  to belong to this install's compose project, and must not be collapsed
  into the stuck-after-`clean --openbao-only` recovery path.
- Snapshots deployment-intent fields from `state.json` (OpenBao /
  HTTP-01 admin bind/advertise addresses, `infra_certs`, `secrets_dir`)
  before any destructive operation.
- When the snapshot records a non-default `secrets_dir` (e.g. the
  previous init ran with `--secrets-dir secrets-custom`), the
  snapshot wins over the CLI default and drives **all** secrets-tree
  operations: artifact cleanup, the preserved `ca.json` DSN read, the
  preserved `password.txt` lookup, the second init pass's
  `--secrets-dir`, and the rewritten `state.json.secrets_dir`.
  Operators do not need to re-pass `--secrets-dir` on the reinit
  invocation when recovering a previously initialised deployment.
- Prints a plan listing every destructive action, every preserved
  artifact, and the snapshotted intent fields (effective
  `secrets_dir`, OpenBao bind/advertise, HTTP-01 admin
  bind/advertise, `infra_certs` count) so the operator can verify the
  recovery target before confirming. Without `--yes`, prompts for
  confirmation.
- Stops and removes the `bootroot-openbao` container, together with
  its container log, and the `openbao-data` volume (the project's other
  named volumes — `postgres-data`, `prometheus-data`, `grafana-data` —
  are not touched).
- Removes only OpenBao runtime/bootstrap artifacts:
  `secrets/openbao/unseal-keys.txt`, the generated infra OpenBao Agent
  config trees under `secrets/openbao/{stepca,responder}`,
  `compose-overrides/docker-compose.openbao-agent.override.yml`, and
  stale per-service AppRole credential files
  (`secrets/services/<svc>/{role_id,secret_id,secret_id.wrapped}`).
- Preserves step-ca material (`secrets/config/ca.json`,
  `secrets/secrets/root_ca_key`, `secrets/secrets/intermediate_ca_key`),
  `secrets/password.txt`, the PostgreSQL container/volume, and
  the `infra install` exposure overrides in `compose-overrides/`.
- Rewrites `state.json` with deployment intent only — service
  registry, AppRoles, and policies are intentionally empty.
- Brings OpenBao back up via `infra up --services openbao` so any
  recorded non-loopback bind override is layered correctly.
- When the snapshotted `openbao_bind_addr` is non-loopback, the
  second `init` pass targets the restored bind address
  (`https://<bind>`) instead of `http://localhost:8200` so the
  post-up health check reaches the TLS-enabled OpenBao without
  requiring the operator to re-pass `--openbao-url` manually. The
  CLI rejects any explicit `--openbao-url` value to prevent reinit
  from operating on an external endpoint, so this snapshot-driven
  rewrite is the only sanctioned channel for non-loopback init-pass
  URLs.
- Re-runs `init` in reinit mode (preserves the existing step-ca
  password when `secrets/password.txt` is present, suppresses
  overwrite prompts for preserved files, auto-generates the new
  HTTP-01 responder HMAC because the previous one lived in the wiped
  OpenBao KV mount, and skips the EAB registration prompt —
  operators who need EAB credentials register them out of band after
  reinit). When `secrets/password.txt` is absent (rsync-clone path
  or operator-removed) **and** every file `step ca init` writes is
  also absent — `secrets/config/ca.json`,
  `secrets/config/defaults.json`, `secrets/certs/root_ca.crt`,
  `secrets/certs/intermediate_ca.crt`,
  `secrets/secrets/root_ca_key`,
  `secrets/secrets/intermediate_ca_key` — the step-ca password is
  auto-generated non-interactively so `reinit --yes` never stalls on
  a password prompt; the new password is written to
  `secrets/password.txt` and encrypts the freshly initialised CA
  material that the second init pass creates from scratch. When
  `secrets/password.txt` is absent **but any preserved step-ca
  artifact is still on disk** — any of the six paths listed above —
  reinit refuses to start before any destructive operation runs.
  Encrypted CA keys (`root_ca_key` / `intermediate_ca_key`) are
  blocking because they were encrypted with the original password,
  so generating a fresh one would render a deployment whose
  `password.txt` cannot unlock the preserved CA keys, and any later
  `step certificate create --ca-password-file /home/step/password.txt`
  path (OpenBao / HTTP-01 TLS issuance) would fail. Any other
  preserved file `step ca init` writes (`config/ca.json`,
  `config/defaults.json`, `certs/root_ca.crt`,
  `certs/intermediate_ca.crt`) is equally blocking even without
  encrypted key material, because the second init pass's
  `step ca init` cannot complete cleanly when one of its targets
  already exists (it generates fresh cert/key files and then exits
  non-zero on TTY-bound overwrite confirmation), recreating the
  partial-init trap after OpenBao has already been wiped. Restore
  `password.txt` from a backup, or remove every preserved step-ca
  artifact to opt into a clean CA rebuild, then retry.
- Reads the preserved step-ca runtime DSN from
  `secrets/config/ca.json` and seeds the second init pass with it so
  the freshly reinitialised OpenBao KV receives credentials that
  still match the preserved PostgreSQL state. After a previous
  `init --enable db-provision` run, `.env`'s `POSTGRES_PASSWORD` has
  been rotated to a dummy `rotated-use-openbao` sentinel and only
  `ca.json` carries the real runtime password; without this seeding,
  the env-derived dummy DSN would land in OpenBao KV and step-ca
  agents would be pointed at credentials that no longer authenticate.
  When `ca.json` is absent (rsync-clone path or a partial-init that
  crashed before `update_ca_json_with_backup` ran), reinit falls
  through to the env-derived resolver — `.env` carries the real
  password in those scenarios.
- Also derives the ACME provisioner name and `defaultTLSCertDuration`
  from the preserved `ca.json`. Deployments initialised with
  `bootroot init --stepca-provisioner <custom>` keep that name on the
  second init pass (otherwise `update_ca_json_with_backup`'s
  lookup-by-name path would bail with
  `ca.json does not contain an ACME provisioner named "acme"` after
  OpenBao has already been wiped), and deployments initialised with a
  non-default `--cert-duration` keep that value (otherwise the value
  would be silently snapped back to the default on every reinit).
  When `ca.json` is absent or has no ACME provisioner, the CLI
  defaults apply as a fallback.
- After reinit, the service registry is empty — re-run
  `bootroot service add ...` for each service that was previously
  registered.

### Examples

Recover from a partial-init OpenBao state non-interactively:

```bash
bootroot reinit --yes
```

Recover and capture the freshly issued root token for ephemeral
automation (dev/test only — not recommended for production):

```bash
bootroot reinit --yes --root-token-output ./.root.token
```

## bootroot openbao save-unseal-keys

Interactively saves OpenBao unseal keys to a file so that `bootroot infra up`
can auto-unseal on restart (dev/test convenience).

### Inputs

- `--secrets-dir`: secrets directory (default `secrets`)

### Behavior

- Prompts for unseal keys and writes them to the secrets directory
- The saved file is used by `bootroot infra up --openbao-unseal-from-file`

### Examples

```bash
bootroot openbao save-unseal-keys
```

## bootroot openbao delete-unseal-keys

Deletes the previously saved unseal keys file.

### Inputs

- `--secrets-dir`: secrets directory (default `secrets`)

### Examples

```bash
bootroot openbao delete-unseal-keys
```

## bootroot registrar capabilities

Reports the registrar surface this build carries, for a provisioning tool that
has to decide whether bootroot can issue the registrar's credential yet.

Read-only, with no side effects. It describes the *surface*, not the runtime, so
it answers whether or not `[registrar_endpoint] enabled` is set on this host and
whether or not `bootroot-agent` is running.

### Inputs

- `--socket-unit`: socket unit to read `ListenStream=` from, instead of
  searching the systemd unit directories for `bootroot-registrar.socket`
- `--json`: print the machine-readable body instead of a human summary

### Outputs

With `--json`, one JSON object on stdout:

```json
{
  "api_version": "bootroot.registrar.v1",
  "socket_path": "/run/bootroot/registrar.sock",
  "verbs": ["registrar.issue", "registrar.mint", "registrar.deregister"]
}
```

- `api_version` is a wire identifier and is never translated
- `socket_path` is the effective `ListenStream=` of the installed socket unit,
  resolved the way systemd resolves it. The unit directories are searched in
  systemd's own precedence order (`/etc/systemd/system`, `/run/systemd/system`,
  `/usr/local/lib/systemd/system`, `/lib/systemd/system`,
  `/usr/lib/systemd/system`); the first unit file found masks the ones below it,
  and every drop-in systemd would apply to it is merged on top, from every unit
  directory — the unit's own `bootroot-registrar.socket.d/*.conf`, where
  `systemctl edit bootroot-registrar.socket` writes its override, the
  dash-truncated `bootroot-.socket.d/*.conf`, and the type-wide `socket.d/*.conf`
  that alters every socket unit on the host. Drop-ins of the same filename are
  one drop-in, the more specific directory winning, and a drop-in symlinked to
  `/dev/null` masks the ones below it without contributing a setting. With no
  unit installed anywhere,
  the answer is the `ListenStream=` of the unit this build ships. No
  configuration key names the endpoint's path, and the daemon learns its own
  from the descriptor systemd hands it.
- `verbs` lists every verb the surface carries, in this fixed order

### Failure conditions

- `--socket-unit` names a file that cannot be read, or one carrying no `[Socket]
  ListenStream=`
- The installed unit, or one of its drop-ins, cannot be read
- The installed unit binds nothing once its drop-ins are merged

### Examples

```bash
bootroot registrar capabilities --json
```

## bootroot registrar issue

Issues the registrar's client credential —
`001.bootroot-registrar.<host>.<domain>` — into the paths a provisioning tool
chose, with the CA bundle as the certificate path's sibling `ca-bundle.pem`,
exactly where `bootroot service add --cert-path` places it.

This is the **initial** credential only. Renewal is the daemon's, under its own
bootroot-internal credential; this command installs no timer, no AppRole and no
agent profile.

The identity is composed by bootroot from the parts below. There is no flag that
takes a composed name, so the certificate's identity and the one the endpoint's
verifier recognizes cannot disagree.

### Inputs

- `--host`: the bootroot host's single DNS label (required) — never a composed
  name and never an FQDN
- `--domain`: the deployment domain, as a suffix of whatever label count it
  carries (required)
- `--cert-path`: certificate output path (required)
- `--key-path`: private key output path (required)
- `--secrets-dir`: secrets directory (default `secrets`)
- `--json`: print the machine-readable body instead of a human summary

The ACME inputs — the step-ca directory URL, the contact email, the HTTP-01
responder endpoint and its HMAC, and the account EAB — are read from the
rendered bootroot-internal registrar configuration under `<secrets-dir>`, and
the trust anchors from the deployment's own CA certificates beside it. No
OpenBao token is needed.

### Outputs

Three files, at the modes `service add` establishes:

| file | mode |
| --- | --- |
| `--cert-path` (leaf followed by its issuer chain) | `0644` |
| `--key-path` | `0600` |
| `ca-bundle.pem`, beside `--cert-path` | `0644` |

With `--json`, one JSON object on stdout:

```json
{
  "api_version": "bootroot.registrar.v1",
  "identity": "001.bootroot-registrar.h1.example.internal",
  "not_after": "2026-10-08T12:00:00.000Z"
}
```

Without it, one localized sentence carrying the same three values — the surface
version `bootroot.registrar.v1` in its wire spelling, the composed identity, and
the leaf's expiry as an RFC 3339 instant — so an operator who did not ask for a
body still learns which surface version minted the credential.

### Behavior

- The three destinations are held to being distinct before anything is issued.
  `--cert-path` and `--key-path` naming one file, or either of them landing on
  the `ca-bundle.pem` derived beside the certificate, is a refusal — otherwise
  the last write would replace what the previous one published and the run would
  report success. Two spellings of one file (`certs/leaf.pem` and
  `certs/../certs/leaf.pem`) are one destination. A directory that does not
  exist yet is resolved as well, because the publication creates it: with
  `/srv/link` a symlink to `/srv/real` and neither carrying a `new/` yet,
  `--cert-path /srv/link/new/registrar.pem` and `--key-path
  /srv/real/new/registrar.pem` name the one file they would become, and are
  refused
- The material is issued into a staging directory below `--secrets-dir` and
  published only once every byte of it is in hand, so a run that fails part-way
  leaves no half-written pair at the caller's paths
- Publication is reversible. The three destinations are read back before the
  first is replaced — their bytes, their permission bits and their ownership —
  and a failure part-way through puts every one that was already replaced back
  as it was: the contents it held, at the permission bits it carried (setuid,
  setgid and the sticky bit included, re-applied after the ownership because
  `chown` clears them) and under the uid and gid that owned it, and removing, on
  a first provisioning, the files the failed run created. A certificate
  tightened by hand does not come back at this verb's own `0644`, and a key
  another account owned does not come back owned by the run that failed. A
  rollback that cannot complete names the files to check by hand in the error
- Publications into the same paths are serialised against each other, including
  the daemon's. A run holds an exclusive `flock` on
  `.bootroot-registrar-publish.lock` in each directory it writes into, from
  before it reads the destinations back until after its last write, so another
  writer waits and then publishes the whole set rather than into the middle of
  the first. The daemon takes the same lock at the same destinations when it
  issues this pair at start-up and when it renews it, so a run of this command
  on a host whose daemon is running cannot land between the daemon's certificate
  and its key, or the daemon between this run's. The lock file is empty, created
  `0600`, and left in place; the kernel releases the lock when the process
  exits. The issuance ahead of the publication is not serialised — it writes
  only into a staging directory named for the process
- Re-invocation re-issues into the same paths, with a fresh key every time

### Failure conditions

- `--host` is not a single DNS label, or `--domain` is not a DNS name
- Two of the three output destinations are the same file
- An output destination is named `.bootroot-registrar-publish.lock`, the
  publication lock this command takes in every directory it writes into
- This host carries no bootroot-internal registrar configuration to take the
  ACME inputs from
- The deployment's CA certificates cannot be read
- The issuance fails, or the returned chain carries an unpinned fingerprint

### Examples

```bash
bootroot registrar issue \
  --host h1 --domain example.internal \
  --cert-path /opt/roxyd/registrar/registrar-cert.pem \
  --key-path /opt/roxyd/registrar/registrar-key.pem \
  --json
```

## bootroot-remote (remote bootstrap binary)

`bootroot-remote` is a separate binary used for services registered with
`bootroot service add --delivery-mode remote-bootstrap`. It performs a one-shot
bootstrap of service state (`secret_id`/`eab`/`responder_hmac`/`trust`) stored
in OpenBao on the step-ca machine to files on remote service machines, and
updates local files such as `agent.toml`. After the initial bootstrap, the
running `bootroot-agent` keeps trust and `secret_id` current via its
fast-poll loop; `bootroot-remote apply-secret-id` works only while the
host's `secret_id` is still valid (see
[Recovering a remote host whose `secret_id` expired](operations.md#recovering-a-remote-host-whose-secret_id-expired)).
`bootroot-remote` also supports the global `--lang` option
(environment variable: `BOOTROOT_LANG`).

For an end-to-end walkthrough including transport options (SSH, Ansible,
cloud-init, systemd-credentials), `secret_id` hygiene, and the
`RemoteBootstrapArtifact` schema reference, see the
[Remote Bootstrap Operator Guide](remote-bootstrap.md).

### `bootroot-remote bootstrap`

Performs a one-shot pull and apply of service secrets/config to remote file
paths.

Key inputs:

- `--artifact <path>`: Path to the bootstrap artifact JSON file. When
  provided, artifact values take precedence over per-field CLI flags.
  CLI flags serve as fallbacks for fields absent from the artifact.
  This avoids exposing sensitive `wrap_token` values in shell command
  lines and `ps` output.
  When wrapping is enabled (the default), `bootroot service add` emits
  a command template using `--artifact`.
  If the artifact contains `wrap_token` and `wrap_expires_at` fields,
  `bootroot-remote` unwraps the token via `sys/wrapping/unwrap` to
  obtain `secret_id` before proceeding with the login flow.
- `--openbao-url`: OpenBao API URL (environment variable: `OPENBAO_URL`).
  Required unless `--artifact` is provided.
- `--kv-mount`: OpenBao KV v2 mount path
  (environment variable: `OPENBAO_KV_MOUNT`)
  (default `secret`)
- `--registration-id`: required unless `--artifact` is provided.
  - Same path-safe rule as `bootroot service add --registration-id`:
    lowercase letters, digits and hyphens, starting and ending with a
    letter or digit, max 131 characters
- `--service-name`: required unless `--artifact` is provided.
  - Must follow the same single-label DNS rule as `bootroot service add`
  - Must not start with `bootroot-` either (compared case-insensitively),
    for the same reason and with its own error. This flag becomes
    `[[profiles]].service_name`, hence the second label of the SAN the
    agent orders, and a run without `--artifact` takes it straight from
    the command line rather than from an artifact `service add` already
    vetted.
- `--role-id-path`, `--secret-id-path`, `--eab-file-path`: required
  unless `--artifact` is provided.
- `--agent-config-path`: required unless `--artifact` is provided.
- baseline/profile inputs:
  `--agent-email`, `--agent-server`, `--agent-domain`,
  `--agent-responder-url`, `--profile-hostname`,
  `--profile-instance-id`, `--profile-cert-path`, `--profile-key-path`
  - `--agent-domain` must be a DNS name made of dot-separated labels.
  - `--profile-hostname` must be a single DNS label (same rule as
    `--service-name`).
  - `--profile-instance-id` must be numeric. Generated remote handoff command
    templates from `bootroot service add` already set this value.
  - `--profile-cert-path` and `--profile-key-path` are optional.
    If omitted, defaults are derived from `--agent-config-path` as
    `certs/<registration-id>.crt` and `certs/<registration-id>.key`.
  - defaults:
    - `--agent-email`: `admin@example.com`
    - `--agent-server`: `https://localhost:9000/acme/acme/directory`
    - `--agent-domain`: `trusted.domain`
    - `--agent-responder-url`: `http://127.0.0.1:8080`
    - `--profile-hostname`: `localhost`
  - `bootroot service add` prints a `remote run command template` that uses
    the `--artifact` flag. The `--agent-server` and `--agent-responder-url`
    values are baked into the artifact, not passed on the command line. Pass
    `--agent-email`, `--agent-server`, and `--agent-responder-url` to
    `bootroot service add` (under both `--delivery-mode local-file` and
    `--delivery-mode remote-bootstrap`) to bake non-default topology values
    into the artifact at service-add time. If those flags are omitted the
    localhost compose defaults are used, which are only correct for same-host
    setups; on a separate service machine, either supply the overrides at
    service-add time or edit `bootstrap.json` to replace them with
    remote-reachable endpoints (e.g., `stepca.internal`, `responder.internal`)
    before transferring the artifact.
  - Under `--delivery-mode remote-bootstrap`, the resolved
    `--agent-email` / `--agent-server` / `--agent-responder-url` values
    are persisted on the service entry in `state.json`. An idempotent
    rerun of `bootroot service add` (same service name, same other
    flags) regenerates `bootstrap.json` from the stored values — you do
    not have to restate the flags each time. If you rerun with a
    different value in any of those three flags, the rerun is rejected
    as a duplicate rather than silently flipping the generated artifact
    away from the stored definition; remove and re-add the service to
    change topology.
- `--ca-bundle-path`: required output path for the managed step-ca trust
  bundle. Required unless `--artifact` is provided.
- post-renew hook flags: `--post-renew-command`,
  `--post-renew-arg`, `--post-renew-timeout-secs`,
  `--post-renew-on-failure`. These per-field flags are
  **single-hook** and used only when no `--artifact` is
  given. When an `--artifact` is provided, its
  `post_renew_hooks` array is authoritative and **every**
  hook it carries is rendered into the remote `agent.toml`
  in order — so a service registered with a preset plus a
  custom command (see `bootroot service add`) keeps both
  hooks on the remote host. (This asymmetry mirrors the
  `service add` CLI: the artifact path is multi-hook, the
  bare per-field flags are not.)
- `--summary-json` (optional) and `--output text|json` (default `text`)

If `agent.toml` does not exist yet, bootstrap creates a baseline config and
then updates (or creates) a managed profile block for the service.

If `agent.toml` already exists on the remote target but is missing
baseline keys (for example `email`, `server`, or
`[acme].http_responder_url`), bootstrap backfills those keys without
clobbering operator-customised values. When the artifact carries
explicit `--agent-email` / `--agent-server` / `--agent-responder-url`
overrides (propagated from the upstream `bootroot service add`), those
values are then upserted over any pre-existing values in the file so
the KV re-render loop stops reverting the operator's intended ACME
topology to bootroot-agent's compiled-in defaults.

### `bootroot-remote apply-secret-id`

Applies a rotated secret_id to the remote service machine. This is a
manual pull of what a running `bootroot-agent`'s fast-poll loop already
does on its own, useful when the agent is not running. It logs in with the
`secret_id` currently on the host, so it works only while that `secret_id`
is still valid; it cannot recover a host whose `secret_id` has expired —
see [Recovering a remote host whose `secret_id` expired](operations.md#recovering-a-remote-host-whose-secret_id-expired).

Key inputs:

- `--openbao-url`: OpenBao API URL (environment variable: `OPENBAO_URL`)
- `--kv-mount`: OpenBao KV v2 mount path
  (environment variable: `OPENBAO_KV_MOUNT`)
  (default `secret`)
- `--registration-id`: registration key naming the KV subtree to read the
  rotated `secret_id` from
  - Same path-safe rule as `bootroot service add --registration-id`
- `--role-id-path`, `--secret-id-path`
- `--ca-bundle-path`: PEM CA bundle that anchors TLS when `--openbao-url` is
  `https://`. Point it at the same CA file `bootroot-remote bootstrap` wrote
  (the agent's `[openbao].ca_bundle_path`). Required for HTTPS — without it the
  AppRole login fails fast with a clear error; ignored for `http://`.
- `--output text|json` (default `text`)

Output safety semantics:

- text output redacts per-item error details
- JSON output is machine-readable and should be treated as sensitive artifact

## bootroot-agent (renewal daemon)

`bootroot-agent` issues and renews the certificates of the services in its
`agent.toml`, runs their post-renew hooks, and keeps its own `secret_id`,
EAB and trust current through its fast-poll loop. It runs as a host daemon:
a systemd unit on Linux, a launchd daemon on macOS (see
[Operations](operations.md#launchd-operations-macos)). `SIGHUP` reloads the
configuration; `SIGTERM` stops it.

Key inputs:

- `--config <path>` (`-c`): the agent configuration (default `agent.toml`)
- `--eab-file <path>`: the provisioned `eab.json`; required for EAB rotation
  to apply
- `--eab-kid`, `--eab-hmac`: EAB pinned on the command line, overriding
  `--eab-file` and `agent.toml`
- `--email`, `--ca-url`, `--http-responder-url`, `--http-responder-hmac`:
  overrides of the matching `agent.toml` values (the last two also read
  `BOOTROOT_HTTP_RESPONDER_URL` and `BOOTROOT_HTTP_RESPONDER_HMAC`)
- `--oneshot`: issue once and exit instead of running the daemon loop
- `--log-file <path>`: write the log to `<path>` instead of standard
  output/error (see below)

### Log output

The level is INFO unless `RUST_LOG` says otherwise. Without `--log-file`,
the log goes to standard output: under systemd, as one journal entry per
event at the event's own priority; elsewhere, as plain lines with a
timestamp, coloured only on a terminal.

With `--log-file <path>`, every log event goes to `<path>` instead, on every
platform and even under systemd:

- Each event is written as plain text with a timestamp and without colour
  codes, at the same level as without the option.
- The file is opened for append and never truncated, so a restart continues
  it. A file the agent creates gets mode `0640`; an existing file keeps its
  mode and owner.
- When the file cannot be opened at start (a missing parent directory, a
  permission), the agent exits with a non-zero status before doing anything
  else, and says why on standard error.
- Rotation: once the file is larger than 10 MiB (10,485,760 bytes), the
  agent rotates it before writing the next event. It deletes `<path>.5`,
  renames `<path>.4` to `<path>.5`, and so on down to `<path>.1` to
  `<path>.2`, renames `<path>` to `<path>.1`, and opens a new `<path>` (mode
  `0640`). Missing files are skipped. A file already larger than 10 MiB at
  start is rotated before the first event. An event is never split across
  two files, and at most six files exist: `<path>` and `<path>.1` to
  `<path>.5`, `<path>.5` being the oldest.
- If a rotation step fails, the agent keeps writing to the file it has open,
  reports the failure once on standard error, and tries again at the next
  event past the limit. It does not exit. The retry resumes at the step that
  failed, so no step that succeeded is repeated and no further file is
  deleted: if `<path>` was already renamed to `<path>.1` but the new `<path>`
  cannot be opened, events keep going to `<path>.1` until it can.
- Standard error still receives a panic report, and anything written before
  logging is set up, such as a refused command line.

The option is meant for a supervisor that holds the daemon's standard output
and error open for its whole lifetime, as launchd does: a log rotated from
outside would keep being written to the renamed file.
