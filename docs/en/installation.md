# Installation

This section explains installation and placement principles for step-ca,
PostgreSQL, OpenBao Agent, bootroot-agent, and the HTTP-01 responder.
In real operations you will typically use `bootroot` CLI automation, but this
page is intentionally written from a **manual (non-CLI) perspective** to improve
understanding.
In other words, it helps you understand what the CLI automation is doing under
the hood.

For automated command flow, also see [CLI](cli.md) and
[CLI Examples](cli-examples.md).

Operations policy summary:

- recommended runtime differs by deployment target:
  step-ca/OpenBao/HTTP-01 responder run as independent services
  (Compose or systemd). They are the only components the compose stack
  brings up.
  `bootroot-agent` ships no container image at all: for services added via
  `bootroot service add` it runs as a host daemon (systemd) — including
  when the consuming application itself runs in a container.
- in all paths, always-on/restart/dependency guarantees are operator
  responsibilities.
- bootroot automates config/material generation, but binary installation and
  process lifecycle management remain operator-owned.

## step-ca

### Docker

The repo includes a compose setup that runs the official prebuilt step-ca
image (`smallstep/step-ca:0.30.2`), which ships with PostgreSQL support. The
compose setup builds nothing for step-ca — it pulls the pinned official
image. This is the easiest path for local or lab usage.

The recommended way to bring step-ca up is `bootroot infra install` (see
below), which handles the full stack. To start just this one service
directly:

```bash
docker compose up -d step-ca
```

#### Initialize step-ca (first run)

The recommended way to perform first-time setup is:

```bash
bootroot infra install
```

This command generates `.env` with a random PostgreSQL password, creates
`secrets/` and `certs/` directories, and brings up Docker Compose services
(building the local responder image and pulling the rest). No manual file
creation or editing is required.

To restart an already-configured environment later, use:

```bash
bootroot infra up
```

After `bootroot infra install`, `bootroot init` handles step-ca bootstrap
automatically (no need to manually run `step ca init`).

**Manual alternative** (for advanced users who need full control):

If you are not using `bootroot infra install`, you can initialize manually:

```bash
mkdir -p secrets
printf "%s" "<your-password>" > secrets/password.txt

# Run init inside a container as the owner of ./secrets (example)
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v $(pwd)/secrets:/home/step smallstep/step-ca:0.30.2 \
  step ca init \
  --name "Bootroot CA" \
  --provisioner "admin" \
  --dns "localhost,bootroot-ca" \
  --address ":9000" \
  --password-file /home/step/password.txt \
  --provisioner-password-file /home/step/password.txt \
  --acme
```

Run the container as the owner of `secrets/`, not as `root`.
`--user $(id -u):$(id -g)` uses your own uid/gid, which is correct when you
own `secrets/` (as you do after the `mkdir` above). Everything Bootroot runs
against `secrets/` runs as that directory's owner — the OpenBao Agent
sidecars that render `password.txt` and `config/ca.json` into it, and every
`step` helper container — so material created as `root` would diverge from
the rest of the tree. Bootroot now repairs such divergence on its next run,
but the manual path should not create the problem in the first place.

`<your-password>` protects (encrypts) the CA keys. In production use a strong
password and keep this file out of logs and repositories. In production we
recommend injecting this value via a Secret Manager (for example, OpenBao).

After initialization, these files are created (examples):

- `secrets/config/ca.json`
- `secrets/certs/root_ca.crt`
- `secrets/certs/intermediate_ca.crt`
- `secrets/secrets/root_ca_key`
- `secrets/secrets/intermediate_ca_key`

`bootroot init` stores CA fingerprints in OpenBao, so
`secrets/certs/root_ca.crt` and `secrets/certs/intermediate_ca.crt` must
exist. If they are missing, `bootroot init` will fail.
Because the example mounts `-v $(pwd)/secrets:/home/step`, the files are
created under `/home/step` in the container and appear under `./secrets/` on
the host. Keep them in `./secrets/` so `secrets/config/ca.json` stays valid.

In Bootroot's default deployment, step-ca may present its CA certificate
directly on the HTTPS endpoint. During `bootroot init`, Bootroot stores the CA
bundle and matching SHA-256 fingerprints in OpenBao so bootroot-agent can
later verify that endpoint using this managed trust material.

If using the manual path, update `secrets/config/ca.json` for your
environment:

1. Set `db.type` to `postgresql`
2. Replace `db.dataSource` with the real DSN
3. Restart step-ca

Restart commands:

- Docker Compose:

  ```bash
  docker compose restart step-ca
  ```

- systemd (bare metal):

  ```bash
  sudo systemctl restart step-ca
  ```

`db.dataSource` is the PostgreSQL DSN (Data Source Name). Format:

```text
postgresql://<user>:<password>@<host>:<port>/<db>?sslmode=<mode>&sslrootcert=<path>
```

Example (Docker Compose, as `bootroot init` stores it):

```text
postgresql://step:step-pass@postgres:5432/stepca?sslmode=verify-full&sslrootcert=/home/step/certs/root_ca.crt
```

The PostgreSQL bootroot runs accepts TCP connections only over TLS 1.3 with
the hybrid post-quantum key exchange X25519MLKEM768, authenticated with
`scram-sha-256`, and serves the certificate `bootroot init` issues for the
name `postgres`. A plaintext TCP connection is refused; only the Unix socket
inside the container still serves `docker compose exec postgres psql`.
step-ca therefore connects with `sslmode=verify-full`, verifying that
certificate for `postgres` against the CA root, which step-ca's container
sees at `/home/step/certs/root_ca.crt` (`secrets/certs/root_ca.crt` on the
host). `verify-ca` is not used: it would accept any other certificate the
same CA issued.

`bootroot init` sets `sslmode=verify-full` and that `sslrootcert` on
whatever DSN it stores for step-ca, in `ca.json` and in OpenBao: one given
with `--db-dsn`, one built from `POSTGRES_*`, and the one
`--enable db-provision` provisions. A `sslmode` the DSN carried, `disable`
or `require` included, is replaced, as is its `sslrootcert`.

**Important**: When step-ca runs in a container, the `db.dataSource` host is
**inside the container network**. The effective host must be the Compose
service name (for example, `postgres`).

In `bootroot init`, `--db-dsn`/`--db-admin-dsn` inputs can use
`localhost`/`127.0.0.1`/`::1`; init normalizes them to `postgres`.
Remote hosts like `db.internal` fail during init.

`step-pass` is the development default for this repo. It must match
`POSTGRES_PASSWORD` in `.env`, which is why the local/Compose examples use the
same value. In production, replace it with a strong password. In production
we recommend injecting this DB password via a Secret Manager.

Note: automatic DB password generation applies only when `bootroot init` runs
with both `--enable db-provision` and `--enable auto-generate` (or combined as
`--enable db-provision,auto-generate`). In the `--db-dsn` path, the password
embedded in the DSN is used as-is.

Example `.env` (generated automatically by `bootroot infra install`;
manual creation is needed only for the manual alternative path):

```text
POSTGRES_USER=step
POSTGRES_PASSWORD=<random-32-byte-hex>
POSTGRES_DB=stepca
GRAFANA_ADMIN_PASSWORD=admin
BOOTROOT_INSTANCE=bootroot
```

`BOOTROOT_INSTANCE` is the install's identity — the Docker Compose
project every later command operates on. `bootroot infra install
--instance-name <name>` sets it; every other command reads it back from
here. See
[Instance identity and the Compose project](cli.md#instance-identity-and-the-compose-project).

bootroot's own connections to PostgreSQL — those of `bootroot init` (the
wait for PostgreSQL, provisioning, the database check and the rotation of
the temporary `POSTGRES_PASSWORD`), `bootroot rotate db` and
`bootroot verify --db-check` — use TLS 1.3 and verify the server in full
whatever `sslmode` a DSN names, and default to `verify-full`: the server's
certificate must chain to the CA root in `secrets/certs/root_ca.crt` and be
valid for the name `postgres`. They offer the hybrid post-quantum key
exchange X25519MLKEM768 only, and never fall back to plaintext or to
TLS 1.2. The one exception is an admin DSN that asks for `sslmode=disable`,
in `POSTGRES_SSLMODE` or `--db-admin-dsn`: it connects without TLS, and
PostgreSQL refuses it. They dial the DSN's host, which must then be an IP
address or `localhost` (dialled as `127.0.0.1`); any other host name, the
compose service name `postgres` included, is refused, so pass `127.0.0.1`
and the published port to `--db-admin-dsn`. They verify against
`secrets/certs/root_ca.crt` whatever `sslrootcert` the DSN names.

When using `bootroot infra install` followed by `bootroot init
--enable db-provision`, the DB DSN is written to `secrets/config/ca.json`
automatically.

### Single-Host Guardrails

bootroot enforces single-host guardrails:

- PostgreSQL host in DSN must be local-only (`postgres`, `localhost`,
  `127.0.0.1`, or `::1`).
- init summary prints DB host resolution (for example,
  `localhost -> postgres`).
- PostgreSQL port publishing in Compose must stay localhost-bound (for example,
  `127.0.0.1:5433:5432` — the published default; override with
  `POSTGRES_HOST_PORT`), not `0.0.0.0` or bare `5433:5432`.

The same applies to the other core services: `docker-compose.yml` and
`docker-compose.deploy.yml` publish `127.0.0.1:${OPENBAO_HOST_PORT:-8200}:8200`,
`127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000` and
`127.0.0.1:${HTTP01_ADMIN_HOST_PORT:-8080}:8080`. Only the host-side port
number is configurable — set the variable in `<compose-dir>/.env` or in the
process environment, or pass `--openbao-host-port` / `--stepca-host-port` /
`--http01-admin-host-port` to `bootroot infra install`, which upserts it into
`.env` for you. So the "ports that must be free" list (8200, 9000, 8080, 5433)
is a set of defaults, not a requirement, and two bootroot instances can share a
host: the shipped compose files derive their container names from the recorded
`--instance-name`, so the second instance needs no compose file of its own.

### Co-Locating a Second Instance

"No compose file of its own" means no *hand-modified* compose file — not that
two installs can share one directory. Each instance needs its own compose
directory holding a copy of the shipped compose file, because everything that
makes an install distinct lives beside it:

- `.env`, and with it the recorded `BOOTROOT_INSTANCE` that names the Compose
  project and every container, plus that instance's `POSTGRES_PASSWORD` and its
  `*_HOST_PORT` entries;
- `secrets/`, the CA material, rendered config and AppRole credentials that
  step-ca and the OpenBao Agent sidecars bind-mount;
- the generated overrides in `compose-overrides/` that `bootroot infra install`
  and `bootroot init` write.

The compose file also resolves `./openbao`, `./secrets` and
`./responder.toml.compose` relative to its own directory, so a second directory
needs `openbao/openbao.hcl` and `responder.toml.compose` alongside the compose
file. Two installs pointed at one directory would share all of the above and
land in the same Compose project — the failure this identity exists to prevent.

What the second directory does *not* get is a build context. `bootroot-http01`
in `docker-compose.yml` declares `build.context: .` with
`docker/http01-responder/Dockerfile`, which copies the whole source tree, and
`bootroot infra install` defaults to `docker compose up --build`. Outside a
checkout that build has nothing to read, so install the second instance with
`--no-build` and let it reuse the images the first install already produced:
`--no-build` implies `--pull never`, and the first install both built
`bootroot-http01-responder:latest` and pulled the third-party images.

That tag is `docker-compose.yml`'s default rather than a fixed name: the
responder's `image:` reads `BOOTROOT_HTTP01_IMAGE`, so an install that sets
the variable builds under whatever it names — which is how two installs that
must not share a build (the E2E lifecycle harnesses, one tag per run) keep
apart. The second install has to resolve the same value as the first, or
`--no-build` finds no image.

A minimal second instance therefore looks like:

```bash
mkdir -p /srv/insight/openbao
cp docker-compose.yml /srv/insight/
cp openbao/openbao.hcl /srv/insight/openbao/
cp responder.toml.compose /srv/insight/
cd /srv/insight
bootroot infra install --instance-name insight --no-build \
  --postgres-host-port 5434 --openbao-host-port 8201 \
  --stepca-host-port 9001 --http01-admin-host-port 8081
bootroot init --secrets-dir secrets --responder-url http://127.0.0.1:8081
```

Run every command for an instance from that instance's own directory.
`bootroot` resolves `state.json` against the process working directory — the
bare relative path `state.json`, with no `--state-file` override on
`bootroot service add` — so the working directory decides which state file is
written, which Compose project is rewired, and which OpenBao is contacted: the
URL comes from that directory's `state.json`. Running `bootroot service add`
from the wrong directory registers the service against the wrong instance.

Finally, an exported `COMPOSE_PROJECT_NAME` outranks both the recorded
`BOOTROOT_INSTANCE` and an `--instance-name` given on the command line (see
[Instance identity and the Compose project](cli.md#instance-identity-and-the-compose-project)
for the full order). Leaving one set in a shell silently targets that project
instead of the instance whose directory you are standing in; unset it before
working with co-located instances.

`bootroot init`, `bootroot status` and `bootroot reinit` pick up a non-default
OpenBao host port automatically whenever `--openbao-url` is left at its default.
step-ca and HTTP-01 client URLs are not derived from their host ports: pass
`--responder-url`, `--agent-server` and `--agent-responder-url` explicitly when
those services run on non-default ports. See `docs/en/cli.md` for the full
resolution order.

If these conditions are violated, `bootroot init`, `bootroot infra up`, and
`bootroot rotate db` fail fast.

These guardrails keep step-ca and PostgreSQL on one host, where `init`
pins step-ca's DSN to the compose service `postgres` over verified TLS. A
split step-ca/PostgreSQL deployment is outside what `init` configures.

### Bare Metal

Bare metal means installing directly on the host OS (no containers).

1. Install step-ca and step-cli (per your OS packaging).
2. Create a working directory, for example `/etc/step-ca`.
3. Run `step ca init` with your desired parameters.
4. Run the service via systemd or a supervisor.

The important outputs are the CA config and keys. The CA config must use
`db.type = "postgresql"` when PostgreSQL is enabled.

## PostgreSQL for step-ca

A durable CA should use PostgreSQL. See the step-ca sections above for DSN
examples and how to update `secrets/config/ca.json`.

## OpenBao Agent

OpenBao Agent renders secrets from OpenBao to files. It serves only the
infrastructure components: step-ca and the HTTP-01 responder use the
`agent.hcl` files produced by `bootroot init`. Services do **not** run a
per-service OpenBao Agent — each service's `bootroot-agent` authenticates
to OpenBao itself and keeps its secrets current via its fast-poll loop
(see [Concepts > Secret delivery flows](concepts.md#secret-delivery-flows)).

### Docker

In the default topology, `bootroot init` enables the two infra agents
(`openbao-agent-stepca`, `openbao-agent-responder`) via compose override —
no manual step is needed.

The raw `docker run` invocations below are kept for reference (e.g.
debugging or environments where the compose-managed agents cannot be
used). Substitute `<network>` with the actual docker network — by
default `<project>_default`, where `<project>` is the
`com.docker.compose.project` label on `bootroot-openbao`. You can
inspect it with:

```bash
docker inspect bootroot-openbao \
  --format '{{index .Config.Labels "com.docker.compose.project"}}'
```

OpenBao Agent for step-ca (example):

```bash
docker run --rm \
  --name openbao-agent-stepca \
  --network <network> \
  -v $(pwd)/secrets:/openbao/secrets \
  -e VAULT_ADDR=http://bootroot-openbao:8200 \
  openbao/openbao:2.7.2 \
  agent -config /openbao/secrets/openbao/stepca/agent.hcl
```

OpenBao Agent for responder (example):

```bash
docker run --rm \
  --name openbao-agent-responder \
  --network <network> \
  -v $(pwd)/secrets:/openbao/secrets \
  -e VAULT_ADDR=http://bootroot-openbao:8200 \
  openbao/openbao:2.7.2 \
  agent -config /openbao/secrets/openbao/responder/agent.hcl
```

Why not `VAULT_ADDR=http://localhost:8200` here:
inside a container, `localhost` points to the agent container itself, not the
OpenBao container. On Docker networks, use the OpenBao container name
(`bootroot-openbao`).

Note: in the bootroot default topology where
OpenBao/PostgreSQL/step-ca/HTTP-01 responder are deployed on one machine,
`bootroot init` generates step-ca/responder OpenBao Agent configs and enables
dedicated OpenBao Agent containers (`openbao-agent-stepca`,
`openbao-agent-responder`) via compose override.

### Host run

```bash
openbao agent -config /etc/bootroot/openbao/stepca/agent.hcl
```

Recommended deployment policy:

- step-ca/responder: in the bootroot default topology where
  OpenBao/PostgreSQL/step-ca/HTTP-01 responder run on one machine, run a
  dedicated OpenBao Agent container per component. Attach
  `openbao-agent-stepca` to step-ca and
  `openbao-agent-responder` to responder so each component renders only its
  own required secrets.
- services: no OpenBao Agent. The `bootroot-agent` host daemon's
  fast-poll loop is the secret-delivery mechanism.

For the service `bootroot-agent` flow, `role_id`/`secret_id` (and, when
EAB is configured, `eab.json`) live under `secrets/services/<registration_id>/`.
Keep the directory `0700` and the files `0600`.

## Full reset (dev/test)

If your local environment is in a bad state or you want to regenerate all
secrets from scratch, use `bootroot clean` for a full teardown. **All existing
keys/tokens/certs will be discarded.**

```bash
bootroot clean
```

This stops containers, removes volumes, and clears generated secrets and
outputs. After cleaning, re-run the first-time install flow:

```bash
bootroot infra install
bootroot init
```

Then start services, re-add a service, and verify issuance:

```bash
docker compose up -d
bootroot service add \
  --registration-id edge-proxy \
  --service-name edge-proxy --hostname edge-node-01 \
  --domain trusted.domain --instance-id 001 \
  --agent-config "$(pwd)/tmp/agent-edge-proxy.toml" \
  --cert-path "$(pwd)/certs/edge-proxy.crt" \
  --key-path "$(pwd)/certs/edge-proxy.key"
bootroot verify --registration-id edge-proxy \
  --agent-config "$(pwd)/tmp/agent-edge-proxy.toml"
```

`bootroot verify` runs a one-shot issuance with the bootroot-agent binary. If
it reports `result: ok` and `certs/edge-proxy.crt` is created, issuance is
working.

If the responder HMAC mismatches, ensure the OpenBao HMAC secret matches the
responder config and restart the responder.

**Manual reset alternative** (without `bootroot clean`):

1. Stop containers and remove volumes:

   ```bash
   docker compose down -v --remove-orphans
   ```

2. Remove secrets and outputs (keep templates):

   ```bash
   rm -rf certs tmp state.json \
     secrets/certs secrets/config secrets/db secrets/openbao \
     secrets/responder secrets/secrets
   rm -f secrets/password.txt
   ```

   If you removed `secrets/templates`, restore it with
   `git checkout -- secrets/templates`.

## Moving an existing installation to this release

OpenBao now runs 2.7.2 on integrated (Raft) storage. OpenBao 2.7 cannot read
the `file` storage earlier releases used, and bootroot does not migrate it, so
an installation made with an earlier release is re-initialized. First put this
release's compose file and `openbao/openbao.hcl` in place: `bootroot clean`
leaves `openbao/openbao.hcl` as it is, and OpenBao 2.7 refuses to start on a
copy that still declares `storage "file"`. Then run:

```bash
bootroot clean
bootroot infra install
bootroot init
```

`bootroot clean` discards every key, token and certificate, the CA included.
After `bootroot init`, add every service again with `bootroot service add` and
give every consumer the new CA bundle. Where OpenBao or the HTTP-01 admin API
serves TLS, they refuse `bootroot-agent` and `bootroot-remote` of an earlier
release, which do not offer X25519MLKEM768, so every host runs this release's
binaries before its services are added again.

## bootroot-agent

Recommended deployment policy:

- bootroot-agent runs as a **host daemon** (systemd). This is the only
  supported run model for onboarded services — bootroot-agent is not run
  as a Docker sidecar.
- one `bootroot-agent` process plus one agent config per **distinct
  service**: the `[openbao]` section holds a single AppRole credential,
  so distinct services cannot share one `agent.toml`. Multiple
  `[[profiles]]` in one config are only for instances of the same
  service (see
  [Operations > systemd operations procedure](operations.md#systemd-operations-procedure-recommended-for-bootroot-agent)).
- applications that consume the certificates may still run in containers:
  the host daemon writes certs to a host directory the app container
  bind-mounts, and a `--reload-style docker-restart --reload-target
  <container>` hook reloads it (see
  [Operations > Containerized consumer applications](operations.md#containerized-consumer-applications)).

### The bootroot-internal registrar agent

A **bootroot-host** deployment that serves the
[registrar endpoint](operations.md#registrar-endpoint-linux-only) runs the
endpoint daemon as its own `bootroot-agent` process, alongside any service agent
on that host. That one process does two jobs: it serves the endpoint, and it
renews the endpoint's two certificates. To run the registrar's `mint` and
`deregister` verbs it authenticates to `OpenBao` with the bootroot-internal
credential, a client certificate it **uses and does not renew**: `bootroot
init` signs that leaf offline from the intermediate key, valid for ten years,
and only `init`, `bootroot rotate registrar-internal-credential` and a full CA
rotation replace it, each under the `OpenBao` root token. There is no second
process for the credential.

**Run `bootroot init` as root on this host.** The five files that make up the
credential — `registrar-internal/key.pem`, `chain.pem`, `acme-account.json`,
`root-fingerprint` and `agent.toml` — are published `0600` and owned by `root`,
and `init` refuses to publish any of them if it cannot establish that ownership.
An endpoint-enabled `init` run as an ordinary user fails without writing them
rather than leaving the key readable to that user; nothing about the run is
best-effort, and no flag or configuration key relaxes it.

That makes the whole installation root-operated. The files `init` creates on this
host are root's, so every later `bootroot` command that modifies this
installation — `rotate`, `service add`, `reinit`, `clean` — must run as root too.
Reading commands that only report state need no privilege beyond access to what
they read. This applies to the host serving the registrar endpoint; a host
without it is unchanged and needs no root.

The deployment itself is unaffected. step-ca, the HTTP-01 responder and the two
`OpenBao` Agent sidecars keep running as the owner of the install tree, and a
root-run `init` keeps publishing everything they read — their configuration,
their `AppRole` credentials, the templates they render from and the directories
holding those — under that owner rather than under `root`. Only the five files
listed above change hands, and no existing installation has to be re-owned to
enable the endpoint.

`bootroot init` writes its config and its private CA bundle and neither starts it
nor installs a supervisor for it, exactly as it does not for the service agents.
The config carries the internal profile and the `[registrar]` and
`[registrar_endpoint]` tables `init` copied from the `--agent-config` file it
was given, so it is the endpoint daemon's whole configuration.
`bootroot-registrar.service` runs it, through a drop-in that points the unit's
`ExecStart` at this path (see
[Installing the units](operations.md#installing-the-units)):

```sh
bootroot-agent --config <secrets-directory>/registrar-internal/agent.toml
```

`<secrets-directory>` is the `secrets_dir` recorded in `state.json`. The path is
fixed — it is not configurable, and it is also the pattern rotation and recovery
signal the process by.

**Run this process as root as well.** Unlike a service agent, it reads the config
above, the leaf key and the ACME account key — all `0600` and owned by `root` in
a `0700` root-owned directory. Started under the unprivileged user your service
agents run as, it cannot even open its own config.

**Nothing about the credential waits on this process.** It is whatever `init`
signed whether or not the daemon is running, and a rotation that signals the
process finds nothing to signal until you start it — which it treats as
success, so a missing process is silent rather than an error. What does begin
only once you start it is the endpoint itself and the renewal of its two
certificates.

Two things about this config that differ from a service agent's:

- its `[trust]` points at a **private** `registrar-internal/ca-bundle.pem`, not
  the shared `secrets/certs/ca-bundle.pem`, so a CA rotation can narrow this
  identity's trust without touching what a service reads;
- its `[acme].account_key_path` points at `registrar-internal/acme-account.json`,
  the ACME account the endpoint's two certificates — and
  `bootroot registrar issue` — are ordered under, so they keep one stable
  account across renewals. The file is present after a first `init` and is
  preserved when the credential is replaced. The internal credential itself is
  never ordered through ACME. Configurations that do not set that key keep the
  existing behaviour of a fresh account key per issuance.

A host without the registrar endpoint has none of these files and needs none of
this.

Everything about the credential — the authority boundary, the exact `OpenBao`
policy it carries, the provisioning order, the rotation phases and the recovery
command — is in
[`docs/reference/registrar-internal-credential.md`](https://github.com/aicers/bootroot/blob/main/docs/reference/registrar-internal-credential.md).

### Binary

Build from source:

```bash
cargo build --release
./target/release/bootroot-agent --config agent.toml --oneshot
```

`--oneshot` issues once and exits. For daemon mode, omit it and pass the
provisioned EAB file path, as printed by `bootroot service add`:

```bash
bootroot-agent --config /etc/bootroot/agent.toml \
  --eab-file /path/to/secrets/services/<svc>/eab.json
```

`--eab-file` is required for EAB rotation to apply — without it, EAB KV
updates and `rotate eab-clear` are silent no-ops for that agent. See
**Configuration** for details and
[Operations > systemd operations procedure](operations.md#systemd-operations-procedure-recommended-for-bootroot-agent)
for a hardened unit example.

TLS verification:

For detailed behavior and the recommended operating flow, see
[Configuration > Trust](configuration.md#trust).

- bootroot-agent always verifies the ACME server's certificate, and there is
  no flag that turns that off. In the normal managed onboarding flow, trust is
  prepared before the first `bootroot-agent` run, so the first run verifies
  against material that is already in place.

#### CA bundle consumer permissions

Services using mTLS must be able to read the CA bundle written to
`trust.ca_bundle_path`. The simplest setup is running bootroot-agent and the
service under the same user or group.

### macOS (Apple Silicon)

`bootroot-agent` and `bootroot-remote` also build for Apple Silicon Macs,
target `aarch64-apple-darwin`, so that a Mac can be a remote service machine:
it runs `bootroot-remote bootstrap`, then keeps `bootroot-agent` running as a
launchd daemon (see
[Operations > launchd operations (macOS)](operations.md#launchd-operations-macos)).

```bash
cargo build --release --target aarch64-apple-darwin \
  --bin bootroot-agent --bin bootroot-remote
```

- Only these two binaries are built and tested for macOS, and only for
  `aarch64-apple-darwin`; Intel Macs (`x86_64-apple-darwin`) are not a
  target. The `bootroot` CLI, the HTTP-01 responder and the step-ca/OpenBao
  stack stay on Linux.
- The registrar endpoint is Linux only: on macOS it is not compiled in,
  and `bootroot-agent` refuses a configuration that enables it.
- The linker gives each binary an ad-hoc code signature;
  `codesign --verify --strict <binary>` checks it. CI builds both binaries
  on `macos-15` and runs that check.

### Smoke-testing against the compose stack

bootroot-agent has no container image: it always runs as a host process, so
there is nothing to `docker compose up`. To exercise a **one-shot** issuance
against the compose stack, build the binary and point it at the ports the
stack publishes to the host.

The compose stack's CA is self-signed and nothing skips verifying it, so
prepare the trust material first from the deployment's own certificates:

```bash
mkdir -p certs
cat secrets/certs/root_ca.crt secrets/certs/intermediate_ca.crt \
  > certs/compose-ca-bundle.pem
for cert in secrets/certs/root_ca.crt secrets/certs/intermediate_ca.crt; do
  openssl x509 -in "$cert" -noout -fingerprint -sha256 \
    | cut -d= -f2 | tr -d ':' | tr 'A-Z' 'a-z'
done
```

Put those two fingerprints in `agent.toml.compose` under
`trust.trusted_ca_sha256`, and set `http_responder_hmac` there to the
deployment's HMAC — the `hmac_secret` in `secrets/responder/responder.toml`.
The `CHANGE-ME` the file ships with is a placeholder, and a registration
signed with it is refused. Then run:

```bash
cargo build --bin bootroot-agent
./target/debug/bootroot-agent --oneshot --config agent.toml.compose
```

`agent.toml.compose` is the config for exactly this run model — a native
binary talking to the compose stack over `localhost`, verifying step-ca
against the bundle and pins prepared above. This is a demo/smoke path, not an
onboarding path: production services run the bootroot-agent host daemon
described above with the config `bootroot service add` writes, and
`bootroot service add` prepares the same two trust keys for them.

`scripts/preflight/extra/agent-scenarios.sh` drives the same binary the same
way across its scenarios.

## bootroot-remote (for remote service machines)

When a service is added on a machine different from where step-ca/OpenBao run,
install `bootroot-remote` on that service machine.

- Build/install: `cargo build --release --bin bootroot-remote` (for an
  Apple Silicon Mac, see [macOS (Apple Silicon)](#macos-apple-silicon))
- Runtime: `bootroot-remote bootstrap ...` (one-shot initial trust/bootstrap
  apply before the first agent run). The running `bootroot-agent` then pulls
  trust and secret_id rotations via its fast-poll loop.
  `bootroot-remote apply-secret-id ...` works only while the host's
  `secret_id` is still valid; for one that has expired, see
  [Recovering a remote host whose `secret_id` expired](operations.md#recovering-a-remote-host-whose-secret_id-expired)

For detailed arguments/examples in `remote-bootstrap` mode, see
`bootroot-remote bootstrap`/`apply-secret-id` in [CLI](cli.md) and the
[Remote Bootstrap Operator Guide](remote-bootstrap.md).

## HTTP-01 responder

### Docker (default)

HTTP-01 challenges are served by a separate responder image built from
`docker/http01-responder/Dockerfile`.

```bash
docker compose up --build -d bootroot-http01
```

The default `docker-compose.yml` in this project sets `restart: always` for
the HTTP-01 responder.

The responder reads `responder.toml.compose` and listens on port 80 for
`/.well-known/acme-challenge/` requests. bootroot-agent registers tokens via
an admin API on port 8080 using the shared HMAC secret.

`responder.toml.compose` is a placeholder config: its `hmac_secret` is the
published value `CHANGE-ME`, which the responder treats as no secret at all.
On it the responder starts and serves challenges, but answers every
registration with `503 Service Unavailable`. `bootroot init` renders the
real config under `secrets/responder/` and remounts the container onto it.
Recreating the container from the base compose file alone on an initialised
deployment — the `docker compose up` above, for example — returns it to the
refusing state until `bootroot infra up` is run from the deployment's
directory.

#### Validation through the responder

Both compose files bootroot ships, `docker-compose.yml` and
`docker-compose.deploy.yml`, set `HTTP_PROXY=http://bootroot-http01:80` on
the `step-ca` service. step-ca therefore sends every HTTP-01 fetch to the
responder, whatever name the challenge is for, and the responder answers by
path alone. A challenge validates for any name whose token is registered
with the responder, whether or not that name resolves from the step-ca
container.

- **Trade-off.** An ACME client that answers HTTP-01 on its own port 80,
  instead of registering its token with the bootroot responder, cannot be
  validated by the bundled step-ca: step-ca never connects to that client.
- **Who may be issued what.** step-ca will validate any DNS name other
  than the control node's own, and no IP address, for a client that can
  reach the ACME directory, satisfies EAB where it is required, and holds
  the responder HMAC secret. Those credentials, not name resolution, are
  what bound issuance. The responder HMAC and the EAB credential are
  deployment-wide, and every registered service host holds them. Treat each
  of those hosts as able to obtain a certificate from this CA for any name
  outside the control node's own, including the names of other services,
  and rotate the HMAC (`bootroot rotate responder-hmac`) when such a host
  is decommissioned or compromised.

  The bundled step-ca refuses to issue for any IP address and for the
  control node's own names: `localhost`, `stepca.internal`,
  `openbao.internal`, `responder.internal`, `postgres`, `<instance>-ca`,
  `<instance>-openbao` and `<instance>-http01` (`bootroot-ca`,
  `bootroot-openbao` and `bootroot-http01` on the default instance). These
  are the names and addresses the step-ca, OpenBao, responder admin API and
  PostgreSQL server certificates carry, so no service host can obtain a
  certificate that impersonates those endpoints. The refusal is
  `authority.policy.x509.deny` in `ca.json`. bootroot owns that key and
  rewrites it on every `bootroot init`, so a policy written there by hand
  is replaced. An existing installation receives it on its next
  `bootroot init` re-run, which restarts step-ca; `bootroot infra up` does
  not apply it.
- **Other outbound requests are unaffected.** PostgreSQL is not HTTP, and
  the variable does not apply to anything step-ca fetches over `https://`.
  If you hand-edit `ca.json` to add something step-ca fetches over plain
  `http://` (a webhook URL, for example), the responder answers it `404`;
  use `https://` for it.
- **Existing installations.** The variable takes effect when the step-ca
  container is recreated from the updated compose file, which
  `bootroot infra up` does. A container restart alone does not, and until
  the container is recreated validation still depends on the aliases
  described below.
- **Checking.** `docker exec <instance>-ca env` lists
  `HTTP_PROXY=http://bootroot-http01:80`.
- **Hosts whose Docker client sets proxy values.** When
  `~/.docker/config.json` carries a `proxies` section, Compose copies its
  values into every service container as `HTTP_PROXY`, `http_proxy`,
  `HTTPS_PROXY`, `https_proxy`, `NO_PROXY` and `no_proxy`. The compose
  file's `HTTP_PROXY` replaces the injected upper-case one and step-ca
  prefers it over the lower-case one, so validation still goes to the
  responder. An injected `NO_PROXY` that matches a certificate name (the
  deployment's domain suffix, for example, or `*`) is different: step-ca
  then connects to that name directly, and validation of that name depends
  on the alias again. Exclude the bootroot stack from the client proxy
  configuration on such a host.
- **Your own compose file.** bootroot does not change a compose file of
  your own that defines `step-ca` without the bundled responder. There,
  step-ca connects to the validation target directly as before, and name
  resolution remains your responsibility.

#### DNS alias (automatic)

`bootroot service add` still registers the validation FQDN
(`<instance_id>.<service_name>.<hostname>.<domain>`) as a Docker network
alias on the `bootroot-http01` container, but validation no longer depends
on it: step-ca reaches the responder through the proxy variable described
in [Validation through the responder](#validation-through-the-responder),
not by resolving the name.  No manual `docker-compose.override.yml` is
required.

Registration is best-effort and never fails the add, so the summary
reports what it did on its `- HTTP-01 DNS aliases registered:` line.
A count is how many aliases were attached; a zero followed by
`(registration skipped; see the warning above)` means no aliases were
registered — consult the warning printed above it for the specific
cause.  A skipped registration no longer blocks issuance once step-ca
runs with the proxy variable; it matters only for a step-ca container
that predates the variable and has not been recreated.

If the responder container is restarted (e.g. `docker compose down` / `up`),
run `bootroot infra up` to replay all aliases from `state.json`.

### Binary (optional)

If you must run it outside Docker, use the binary and manage it with systemd.

!!! note
    The shipped compose files point step-ca at the compose service
    `bootroot-http01`. Running the responder as a host binary alongside the
    compose step-ca is not supported with the shipped files: step-ca would
    have no proxy to reach.

#### Step 1. Build the responder binary

```bash
cargo build --release --bin bootroot-http01-responder
sudo install -m 0755 ./target/release/bootroot-http01-responder /usr/local/bin/
```

#### Step 2. Create the configuration

Create `/etc/bootroot/responder.toml` and set the HMAC secret.

#### Step 3. Create a systemd unit

```ini
[Unit]
Description=Bootroot HTTP-01 Responder
After=network.target

[Service]
ExecStart=/usr/local/bin/bootroot-http01-responder --config /etc/bootroot/responder.toml
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

#### Step 4. Start the service

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now bootroot-http01-responder
```

Port 80 requires root or `cap_net_bind_service`.
