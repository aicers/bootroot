# Troubleshooting

This page lists high-frequency failures.
Use [CLI](cli.md) for command/option definitions, [CLI Examples](cli-examples.md)
for concrete runs, and [CI & E2E](e2e-ci.md) for validation scenarios.

## Common first checks

- Verify which binary you are running (`bootroot`, `bootroot-agent`, `bootroot-remote`)
- Use `--help` on the exact binary/version you are invoking
- Verify OpenBao/step-ca/PostgreSQL/responder processes are actually running
- Verify name-to-IP mapping (`/etc/hosts` or DNS) matches your topology

## "error: unexpected argument"

The most common cause is mixing flags across binaries.

- `bootroot` flags are different from `bootroot-agent` flags.
- `bootroot-remote` has its own flag set.
- Check `--help` on the specific binary before retrying.

## `bootroot infra up` / `bootroot init` failures

### A second install reports "orphan containers for this project"

Symptoms:

- `bootroot infra install` on a host that already runs bootroot prints
  Compose's "Found orphan containers ... for this project" warning, naming
  the *first* install's containers (typically its OpenBao Agent sidecars)
- an existing `bootroot-*` container is recreated by the second install, and
  the first instance's OpenBao comes back sealed, empty, or complaining about
  its storage

Cause: both installs resolved to the **same Compose project**, so Compose
treats the first instance's containers and volumes as belonging to the second.
There are two ways to get there:

- both installs share one compose directory, so both read the same `.env` and
  the same recorded `BOOTROOT_INSTANCE`;
- a `COMPOSE_PROJECT_NAME` is exported in the shell. It outranks both the
  recorded `BOOTROOT_INSTANCE` and `--instance-name`, so both installs land in
  that one project no matter what each `.env` says and no matter what identity
  each declared. Distinct `--instance-name` values do not rescue you here: the
  containers get distinct names, and the project they share is still one.

Fix:

- give each install a distinct `bootroot infra install --instance-name <name>`
  and its own compose directory (its own `.env`, `secrets/`, and generated
  overrides). See
  [Co-Locating a Second Instance](installation.md#co-locating-a-second-instance).
- `unset COMPOSE_PROJECT_NAME` before running anything against either install.
- Confirm the result: `docker inspect --format
  '{{index .Config.Labels "com.docker.compose.project"}}' <name>-openbao`
  must print that instance's own name, and the two installs' container names,
  volume names and project labels must not overlap.

Do not try to recover by running `docker compose down` without `-p`: it would
target whatever project Compose infers from the directory name, which is the
same mistake in the other direction.

### OpenBao failures

For public-root connections, see
[External TLS failures](#external-acme-or-openbao-tls-handshake-failures).

- Check whether OpenBao is still `sealed` and unseal if needed
- Verify root token/AppRole credentials
- Confirm KV v2 mount exists (default `secret`)
- Unseal keys and root token have different roles:
  - unseal keys: clear `sealed` state
  - root token: bootstrap/break-glass administration

### Runtime auth missing/invalid (`service add` / `rotate`)

Symptoms:

- auth input missing/invalid (`root token missing`, `permission denied`,
  AppRole login failure)

Checks:

- Confirm which auth path you are using:
  - root path: `--auth-mode root` + `--root-token`/`OPENBAO_ROOT_TOKEN`
  - AppRole path: `--auth-mode approle` + role_id/secret_id (value or file)
- For AppRole, verify role_id/secret_id match and secret_id is not expired/revoked.
- For permission errors, compare required path capabilities vs current policy scope.
- In preview/trust checks, verify runtime auth is supplied when the command needs
  OpenBao reads.

Actions:

- Re-inject valid runtime auth from a protected source (env file, runtime secret
  injection, or AppRole credential files).
- If AppRole secret_id expired, rotate/re-issue it and update the runtime input.
- Reserve root token for bootstrap/break-glass flows only.

### step-ca init / CA file failures

Missing files below can fail init:

- `secrets/certs/root_ca.crt`
- `secrets/certs/intermediate_ca.crt`

### PostgreSQL DSN failures

If you see `dial tcp 127.0.0.1:5432: connect: connection refused`, DSN host in
`secrets/config/ca.json` is often wrong for container runtime.

- `localhost`/`127.0.0.1`/`::1` input should be normalized to `postgres`
- Remote hosts like `db.internal` fail by design under single-host guardrails
- Check init summary DB host conversion line (`from -> to`)
- The stored DSN must end with
  `?sslmode=verify-full&sslrootcert=/home/step/certs/root_ca.crt`; PostgreSQL
  refuses plaintext TCP connections. `bootroot init` sets both on whatever
  DSN it stores, so re-run `init` rather than editing `sslmode` by hand.
- An admin DSN with `sslmode=disable` (`POSTGRES_SSLMODE` in `.env`, or
  `--db-admin-dsn`) is refused by PostgreSQL with a `pg_hba.conf` error. Drop
  the `sslmode` or set `verify-full`.

### step-ca cannot reach PostgreSQL after `docker compose up`

If step-ca fails with a TLS error (for example, the server does not support
SSL) or a `pg_hba.conf` error after a `docker compose up` run with your own
`-f` list, that run left out the PostgreSQL TLS override and Compose
recreated PostgreSQL without TLS. Nothing falls back to plaintext.

- Run `bootroot infra up`, which applies
  `compose-overrides/docker-compose.postgres-tls.yml`, or add that file to
  your `-f` list.
- The same happens after `bootroot infra install` is run again over an
  initialised stack; `bootroot infra up` restores it.

### `init` fails waiting for PostgreSQL

`init` recreates PostgreSQL with its TLS settings and waits up to 60 seconds
for a TLS connection. If the wait expires, the error names PostgreSQL and
the last connection error; check `docker logs <instance>-postgres`. A key
whose owner or mode was changed by hand stops PostgreSQL from starting:
`bootroot rotate infra-cert` or a re-run of `init` re-applies them. A
certificate verification or authentication error ends the wait at once.

### A compose override is refused

`infra up`, `init`, `reinit` and `clean` check every compose override before
passing it to `docker compose`; see
[Operations](operations.md#compose-overrides-beside-the-compose-file).

- `Refusing <path>: its mode … lets the group or others write it`: run
  `chmod g-w,o-w` on the path the error names. For the compose directory
  itself this is usually a checkout made under umask `002`.
- `Refusing <path>: it is owned by uid …`: the file or `compose-overrides/`
  belongs to an account other than root, the one running bootroot, or the
  owner of the compose directory. Review its contents, then remove it and
  re-run the command that writes it (`infra install` with the host's bind
  options, or `init`).
- `Refusing <path>: it is a symbolic link`: replace the link with the file.
- `… does not exist, but … from an earlier bootroot release does`: the
  override is only at its place below `secrets/` from releases up to
  `0.7.0`. Recreate it as the error says.
- `bootroot clean` does not stop on a refused override: it leaves it off
  `docker compose down`, warns, and removes `compose-overrides/` anyway.

### responder check failures

- step-ca must reach responder `:80`
- responder admin API (`:8080`) path must be correct

The `init` responder check reports its failures distinctly, and they point at
different things:

- *"never accepted a connection within Ns"* — the responder never answered.
  It is still starting, is not running, or its admin port is not published.
  The message carries the last transport error; on an `https://` responder a
  TLS trust or pin failure looks the same to the connection attempt, so read
  that cause before assuming a slow start. If the responder simply needs
  longer than the default 60 s to come up, raise
  `--responder-ready-timeout-secs`. Raising `--responder-timeout-secs`
  instead does nothing here: a refused connection fails instantly rather
  than waiting out the per-request timeout.
- *"answered `<status>`"* — the responder is reachable and refused the
  request, so waiting longer cannot help. Check `--responder-url` and the
  HMAC secret; a `401` is a signature mismatch. A `503` with
  `HMAC secret is not configured` means the responder at that URL is still
  on the placeholder secret.
- *"Failed to build the HTTP-01 registration request"* — the request was
  never sent, so nothing was waited on. The endpoint in the message is what
  `--responder-url` produced; a missing `http://` prefix is the usual cause.
  Raising either timeout has no effect on this one.

## `bootroot service add` result differs from expectation

### Distinguish preview and apply modes

- `--print-only` / `--dry-run` is preview mode
- Preview mode does not write files/state
- Trust preview may require runtime auth even in preview mode

### Verify delivery mode (`--delivery-mode`)

- `local-file`: service is added on the same machine as step-ca/OpenBao/responder
- `remote-bootstrap`: service is added on another machine and applied through
  `bootroot-remote`

If mode and placement do not match, file/state updates go to the wrong path.

To change the delivery mode of an already-registered service, remove it
and re-add it with the new mode — `service add` refuses to flip the
delivery mode of an existing entry:

```bash
bootroot service remove --registration-id <name> --yes
bootroot service add \
  --registration-id <name> \
  --service-name <name> --delivery-mode remote-bootstrap ...
```

See [CLI → bootroot service remove](cli.md#bootroot-service-remove) for
the full teardown semantics and the `--delete-artifacts` flag.

## `remote-bootstrap` failures

- Ensure `bootroot-remote bootstrap` completed successfully on the service host
- A running `bootroot-agent` self-heals trust and secret_id rotations via its
  fast-poll loop, so no per-rotation operator action is normally required
- `bootroot-remote apply-secret-id` works only while the host's `secret_id`
  is still valid; for one that has expired, see
  [Operations → Recovering a remote host whose `secret_id` expired](operations.md#recovering-a-remote-host-whose-secret_id-expired)
- Verify the bootstrap summary JSON shows all items as `applied`

### Wrap token expired

If `bootroot-remote bootstrap --artifact` fails with a wrap-token-expired
error, the `wrap_token` TTL (default 30 minutes) elapsed before the
operator ran the command.

Recovery:

1. Re-run `bootroot service add` with the same arguments on the control
   node. The idempotent rerun issues a fresh `wrap_token`.
2. Ship the updated `bootstrap.json` to the remote host.
3. Re-run `bootroot-remote bootstrap --artifact <path>`.

### Wrap token already unwrapped

If `bootroot-remote bootstrap --artifact` reports the token was already
unwrapped, a third party consumed the `wrap_token` before the legitimate
call. This is flagged as a potential security incident.

Recovery:

1. Investigate who or what consumed the token.
2. Rotate the `secret_id`:
   `bootroot rotate approle-secret-id --registration-id <service>`.
3. Re-run `bootroot service add` to generate a new `wrap_token`.
4. Ship and run `bootroot-remote bootstrap` on the remote host.

### Policy-only mismatch on service add rerun

If re-running `bootroot service add` on an existing service fails with
a policy mismatch error, the non-policy arguments match but the policy
flags (`--secret-id-ttl`, `--secret-id-wrap-ttl`, `--no-wrap`) differ
from the stored values. Use `bootroot service update` to change policy
fields independently.

## Issuance and renewal failures

### HTTP-01 failures

- `urn:ietf:params:acme:error:connection` ("The server could not connect to
  validation target") now means that step-ca could not reach the
  responder, or that the step-ca container predates the proxy variable
  described in
  [Validation through the responder](installation.md#validation-through-the-responder).
  Check `docker exec <instance>-ca env` for any variable containing
  `proxy` in either case (expect exactly
  `HTTP_PROXY=http://bootroot-http01:80`), check that the responder is
  running, and run `bootroot infra up`.
- `bootroot service add` registers the service FQDN as a Docker network
  alias on `bootroot-http01` automatically. If the alias was lost (e.g.
  after a container restart without running `bootroot infra up`), re-run
  `bootroot infra up` to replay aliases from `state.json`.
- Start from that add's summary: its
  `- HTTP-01 DNS aliases registered:` line states how many aliases were
  attached, and a zero with `(registration skipped; see the warning
  above)` means none were registered — consult the warning above it for
  the specific cause. The add still succeeded, so `bootroot infra up` is
  what registers them once that cause is addressed.
- a step-ca that does not run from the shipped compose files (a compose
  file of your own without the bundled responder, or a host install) must
  map service FQDN to responder IP
- service hosts (remote mode) must also map step-ca/responder names correctly

### Every issuance fails with `Invalid signature` after `infra up` (older builds)

If every issuance and renewal on a single-machine deployment fails with
`Responder returned 401 Unauthorized: Invalid signature` from the moment
`bootroot infra up` was run, the responder was recreated without its
rendered config. bootroot `0.3.0` and earlier did this on any deployment
whose HTTP-01 admin bind is loopback, which is the default: the first
`infra up` after `init` put the responder back on the bundle's
`responder.toml.compose` and its placeholder `hmac_secret`, while every
agent kept signing with the deployment's real one.

To confirm, run `docker inspect <instance>-http01`: a responder in this
state shows the command `--config=/app/responder.toml`, where a healthy
one shows `--config=/app/responder/responder.toml` and a mount at
`/app/responder`.

While in this state the responder also accepted registrations signed with
the bundle's placeholder secret, from anything that could reach its admin
port.

Run `bootroot infra up` once with a version that includes the fix. It
recreates the responder with the rendered config mounted; nothing else
needs repair, and agents succeed on their next attempt
(`bootroot rotate force-reissue` forces one).

### Every issuance fails with `503` and `HMAC secret is not configured`

`Responder returned 503 Service Unavailable: HMAC secret is not configured`
means the responder is running on the placeholder `hmac_secret`.
`docker logs <instance>-http01` shows the matching error line, beginning
`hmac_secret is the bundled placeholder`.

This is the same container state the preceding subsection describes —
`docker inspect <instance>-http01` shows the command
`--config=/app/responder.toml` — which a responder of this version answers
with `503`, where an older one answered `401 Unauthorized: Invalid signature`
and accepted the placeholder. No registration is accepted in that state,
with any secret, and tokens registered before the container was recreated
are gone with it.

- On an initialised deployment, run `bootroot infra up` from the directory
  that holds `state.json`.
- Run `bootroot init` instead if the deployment was never initialised, if
  `infra install` was re-run to record a changed bind, or if
  `compose-overrides/docker-compose.responder.override.yml` is missing.
- A manually deployed responder needs a real `hmac_secret` in its
  `responder.toml`.

Agents succeed on their next attempt.

### `Finalize failed: badCSR`

- Requested SANs do not match step-ca provisioner policy
- Validate both SAN generation and CA policy together

### CLI HMAC works once then fails on retry (older builds)

If the first issuance attempt succeeds but retries fail with
`401 Unauthorized: Invalid signature`, and you are passing
`--http-responder-hmac` (or other CLI overrides) without putting the value
in `agent.toml`, upgrade to a build that includes the fix for #475.
Older builds dropped CLI overrides on retry because the daemon reloaded the
config file without re-applying command-line values. As a workaround on
older builds, add `http_responder_hmac` to the `[acme]` section of
`agent.toml` directly.

### Repeated ACME directory retries

See [External TLS failures](#external-acme-or-openbao-tls-handshake-failures)
for the classified handshake, certificate and TCP messages.

- Ensure `server` URL is `https://` (`http://` is rejected)
- Validate system trust or `trust.ca_bundle_path`
- Verification cannot be turned off: fix the trust anchors, the certificate's
  SANs, or the clock. Confirm the anchor the agent is configured with matches
  the one that signed the ACME server's certificate:
  `openssl s_client -connect <host>:<port> -showcerts </dev/null`

### `rotate infra-cert` fails with `permission denied` (older builds)

If `bootroot rotate infra-cert` renews `bootroot-http01` and then fails
on `openbao` with `open /output/server.key: permission denied`, the
deployment's `secrets/` directory changed owner after `init` ran. The
OpenBao TLS certificate is written by a `step` container that runs as
the owner of `secrets/`, but its output directory
`<compose-dir>/openbao/tls` is a *sibling* of `secrets/`, so it does not
move with the secrets tree and still belongs to the uid `init` ran as.

Upgrade to a build that includes the fix for #739: every issuance now
chowns `<compose-dir>/openbao/tls` to the resolved `secrets/` owner
before the certificate is written. On an older build, re-own the
directory by hand and rerun the rotation:

```bash
sudo chown -R -h "$(stat -c '%u:%g' /path/to/secrets)" \
  /path/to/compose-dir/openbao/tls
bootroot rotate infra-cert --yes
```

On a fixed build the issuance can instead stop with `Refusing to use a
symlink as the OpenBao TLS output directory`. That means
`<compose-dir>/openbao/tls` is a symlink rather than a real directory.
bootroot never creates it that way, and it refuses to act on one because
the bind-mount source is resolved to its final component, which would
put both the root chown and the certificate write inside the link's
target. Replace the link with a real directory (moving its contents if
the target holds the live `server.{crt,key}`) and rerun. Symlinks
anywhere *above* `openbao/tls` are fine and resolve as before.

### The bootroot-internal credential's certificate expired

On a host that serves the registrar endpoint, the endpoint daemon — or a
`mint` or `deregister` it answers — fails with (one line, wrapped here):

```text
the bootroot-internal credential's certificate expired at <RFC 3339 time>;
run `bootroot rotate registrar-internal-credential`
```

The client certificate the daemon authenticates to OpenBao with has
passed its `notAfter`. Nothing renews that certificate unattended, so
bootroot refuses it before making any request:

- a running daemon answers every `mint` and `deregister` with this error
  and can no longer renew the endpoint's two certificates;
- a restarted daemon does not start;
- services that are already enrolled keep working, because their agents
  authenticate with their own AppRoles and renew through ACME without
  the registrar.

Replace the credential on the control node, as root, with the OpenBao
root token:

```bash
bootroot rotate registrar-internal-credential
```

The command signs a new ten-year leaf offline — it needs Docker, the
intermediate key and `password.txt`, like `rotate infra-cert` — pins the
OpenBao `auth/cert` entry to it and reloads the daemon; start the daemon
again if it had stopped. On a stack upgraded from a build that issued
this credential through ACME, the leaf on disk expires within one
certificate lifetime (24 hours by default) of the upgrade and the same
command migrates it. See
[The bootroot-internal credential](operations.md#the-bootroot-internal-credential).

## External ACME or OpenBao TLS handshake failures

Public-root ACME and OpenBao connections now default to X25519MLKEM768
alone over TLS 1.3. Existing external endpoints or TLS-inspecting relays
that refuse this profile fail until the operator allows classical key exchange.
There is no automatic fallback, and certificate verification stays enabled.

The error output distinguishes three causes (the detail in parentheses
comes from the transport):

- `TLS handshake with <host> failed`: the server may not accept TLS 1.3 with
  the post-quantum key exchange X25519MLKEM768. For ACME without
  `trust.ca_bundle_path`, set `allow_classical_key_exchange = true` under
  `[trust]` in `agent.toml` and reload it. For OpenBao without a local CA
  bundle, pass `--openbao-allow-classical-key-exchange`; `bootroot init`
  records it as `openbao_allow_classical_key_exchange` in `state.json` for
  later commands. Re-run `init` without the flag to clear the recorded value.
  With classical key exchange already allowed the error has no opt-in hint.
- `Certificate verification failed for <host>`: fix trust anchors, SANs or
  the clock. Neither setting relaxes verification.
- `Could not connect to <host>`: check DNS, the listener and network path.

An identified handshake failure is returned at once without a directory,
issuance or OpenBao startup retry. Certificate and TCP failures, and
unclassified connect failures, keep their existing retry policy. The daemon's
next scheduled renewal check still runs. The agent logs the classified
message on issuance failure; `--oneshot` also writes it to stderr and exits 1
(with `--log-file`, as its own ERROR event in the log file instead of stderr).
CLI commands show it in their selected language and exit 1.

`status` prints its combined summary before returning a classified OpenBao
health-check failure. `service remove` prints the outcomes of attempted
resources first; on a classified failure it keeps the state entry and skips
local artifact deletion and profile stripping so the command can be rerun.
Batch AppRole rotation prints the collected target outcomes before returning
an identified handshake failure, including targets already rotated, and
makes no requests for the remaining targets.

A deployment bundle or pins always requires the default profile; the opt-in
has no effect there, including when OpenBao trusts local and public roots
together. HTTP remains plaintext.

## A client is refused by OpenBao, the HTTP-01 admin API or the registrar endpoint

OpenBao's TLS listener, the HTTP-01 responder's admin API when it serves
TLS, and the registrar endpoint accept only TLS 1.3 with the hybrid
post-quantum key exchange X25519MLKEM768. A client that does not offer that
group, or offers only TLS 1.2, is refused at the handshake.

The responder logs each refusal at WARN in its container log, with the client's
address in `peer`:

<!-- markdownlint-disable MD013 -->
```text
HTTP-01 admin API refused a TLS handshake: peer is incompatible: NoKxGroupsInCommon peer=<client address>
```
<!-- markdownlint-enable MD013 -->

OpenBao logs the refusal in its own container log, at INFO, as Go's line rather
than in bootroot's wording:

```text
http: TLS handshake error from <client address>: ...
```

The registrar endpoint logs each handshake refusal at WARN in the agent's
log. The same line carries the connection id, peer uid and peer pid:

<!-- markdownlint-disable MD013 -->
```text
Registrar endpoint could not complete a TLS handshake: peer is incompatible: NoKxGroupsInCommon connection=<id> peer_uid=<uid> peer_pid=<pid> reason=handshake-failed
```
<!-- markdownlint-enable MD013 -->

step-ca also accepts only TLS 1.3: an ACME client offering only TLS 1.2 is
refused. step-ca has no key-exchange group setting, so it still accepts
classical X25519 over TLS 1.3. bootroot's own clients offer step-ca only
X25519MLKEM768, so their connections negotiate that group.

All bootroot clients trusting a deployment CA bundle or pins offer only
X25519MLKEM768 over TLS 1.3. This includes a publicly trusted OpenBao when
`with_local_trust` finds a local bundle: that server, or a TLS proxy trusted
through a custom bundle, must support this profile too. External clients
trusting only public roots also default to this profile.
An operator can allow library defaults per connection: `[trust]`
`allow_classical_key_exchange = true` for public-root ACME, or
`--openbao-allow-classical-key-exchange` / the recorded
`openbao_allow_classical_key_exchange` for OpenBao without a local bundle.
Plain HTTP is unchanged. See
[External TLS failures](#external-acme-or-openbao-tls-handshake-failures).

The remedy is a client that offers the group: bootroot's binaries of this
release, or a tool built on OpenSSL 3.5 or later or Go 1.24 or later. To check
what a host's OpenSSL can do against OpenBao or the HTTP-01 admin API, run:

```bash
openssl s_client -connect <host>:<port> -tls1_3 -groups X25519MLKEM768
```

## Silent rotation FD desync (issue #614)

After `bootroot rotate ca-key` or `bootroot rotate force-reissue`,
mTLS handshakes start failing with `UNABLE_TO_GET_ISSUER_CERT` even
though every status check, log line, and `openssl x509 -subject
-issuer -noout` comparison looks correct. This means the consumer
process is still serving the **previous** leaf certificate from an
open file descriptor while the trust bundle has been updated to the
**new** PKI generation — and the two intermediate certificates share
an identical `Subject DN` / `Issuer DN`, so DN inspection alone
cannot tell them apart.

Background: see [Operations → Rotation and the in-FD pitfall](operations.md#rotation-and-the-in-fd-pitfall).

### Diagnostic: compare AKI on the leaf to SKI on the trusted intermediate

The discriminator is the Authority Key Identifier (AKI) on the leaf
versus the Subject Key Identifier (SKI) on the intermediate in the
trust bundle. If they do not match, the chain is broken.

```bash
# Inspect the leaf the consumer is actually serving (live FD):
openssl s_client -connect <consumer-host>:<port> -showcerts \
    </dev/null 2>/dev/null \
  | openssl x509 -text -noout \
  | grep -E "Subject:|Issuer:|Authority Key Identifier" -A1

# Inspect the intermediate in the consumer's current trust bundle:
openssl x509 -in <ca-bundle-or-intermediate>.pem -text -noout \
  | grep -E "Subject:|Subject Key Identifier" -A1
```

The leaf's `Authority Key Identifier` must equal the intermediate's
`Subject Key Identifier`. If only the DNs match but the key IDs
differ, the consumer is wedged on an old FD.

### Recovery

1. Reload or restart the consumer process so it re-reads the cert /
   key from disk. The exact action depends on the deployment style:
   - systemd unit: `systemctl reload <unit>` (or `restart` if the
     process does not re-read on `SIGHUP`).
   - native daemon: `pkill -HUP <process-name>`.
   - container: `docker restart <container-name>`.
2. Re-verify with the diagnostic above. The leaf's AKI should now
   equal the new intermediate's SKI.
3. Wire up a post-renew hook so the next rotation is not silent. If
   the service was registered without `--reload-style`, use
   `bootroot service update` to retrofit one in place — there is no
   need to remove and re-add the service:

   ```bash
   bootroot service update --registration-id <name> \
     --reload-style sighup --reload-target <process-name>
   ```

   See
   [Operations → Configure a post-renew hook at registration time](operations.md#configure-a-post-renew-hook-at-registration-time)
   for the systemd / sighup / docker-restart recipes.

## File and hook errors

- Check parent directory existence and write permission for `profiles.paths`
- Verify runtime user permissions
- For hook failures, verify `command` path/permissions and `working_dir`
- Check logs for truncation warnings on process output

## Local E2E-only failures

- `hosts` mode needs host `/etc/hosts` mutation, so `sudo -n` is required
- If `sudo -n` is unavailable locally, use `--skip-hosts`
- This is a local workaround; CI still validates `hosts` mode
