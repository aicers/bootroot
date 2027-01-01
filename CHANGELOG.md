# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.10.3](https://github.com/aicers/bootroot/compare/0.10.2...0.10.3) - 2027-01-01

### Fixed

- fix: keep service CA bundles identical across writers ([#1277](https://github.com/aicers/bootroot/pull/1277))

### Other

- chore(deps): update Cargo.lock ([#1279](https://github.com/aicers/bootroot/pull/1279))
- chore: update shared instruction blocks to 0.7.4 ([#1274](https://github.com/aicers/bootroot/pull/1274))
- test: guard OpenBao's cluster listeners and record its TLS exceptions ([#1272](https://github.com/aicers/bootroot/pull/1272))

## [0.10.2](https://github.com/aicers/bootroot/compare/0.10.1...0.10.2) - 2026-12-18

### Added

- feat: accept ML-DSA-87 certificate chains and keys ([#1266](https://github.com/aicers/bootroot/pull/1266))

### Other

- chore(deps): update Cargo.lock ([#1269](https://github.com/aicers/bootroot/pull/1269))

## [0.10.1](https://github.com/aicers/bootroot/compare/0.10.0...0.10.1) - 2026-12-11

### Fixed

- fix: default the deploy HTTP-01 responder image to 0.10.1 ([#1255](https://github.com/aicers/bootroot/pull/1255))

### Other

- chore(deps): update Cargo.lock and adapt to rustls 0.23.49 ([#1258](https://github.com/aicers/bootroot/pull/1258))

## [0.10.0](https://github.com/aicers/bootroot/compare/0.9.0...0.10.0) - 2026-12-11

### Added

- feat: build bootroot-agent and bootroot-remote for macOS and add --log-file with self-rotation ([#1251](https://github.com/aicers/bootroot/pull/1251))

### Fixed

- fix(deps): update serde_json for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 ([#1249](https://github.com/aicers/bootroot/pull/1249))
- fix: report classified TLS failures from every oneshot profile ([#1245](https://github.com/aicers/bootroot/pull/1245))

### Other

- chore(deps): update Cargo.lock ([#1253](https://github.com/aicers/bootroot/pull/1253))
- chore: update shared instruction blocks to 0.7.0 ([#1247](https://github.com/aicers/bootroot/pull/1247))

## [0.9.0](https://github.com/aicers/bootroot/compare/0.8.4...0.9.0) - 2026-12-06

### Added

- feat!: require X25519MLKEM768 over TLS 1.3 for public-root ACME and OpenBao by default ([#1241](https://github.com/aicers/bootroot/pull/1241))
- feat!: require X25519MLKEM768 over TLS 1.3 for internal clients ([#1237](https://github.com/aicers/bootroot/pull/1237))
- feat!: require X25519MLKEM768 for the registrar and TLS 1.3 for step-ca ([#1236](https://github.com/aicers/bootroot/pull/1236))
- feat: pause a full CA rotation before step-ca switches to the new root ([#1225](https://github.com/aicers/bootroot/pull/1225))

### Fixed

- fix: give staged CA keys the live keys' mode and owner ([#1227](https://github.com/aicers/bootroot/pull/1227))
- fix(deps): update url to 2.5.9 for RUSTSEC-2026-0592 ([#1218](https://github.com/aicers/bootroot/pull/1218))

### Other

- chore(deps): update Cargo.lock ([#1244](https://github.com/aicers/bootroot/pull/1244))
- chore(deps): bump anyhow, clap and webpki-root-certs ([#1230](https://github.com/aicers/bootroot/pull/1230))
- chore(deps): bump rust to 1.100.0 in http01-responder image ([#1212](https://github.com/aicers/bootroot/pull/1212))
- test: isolate resumed CA rotation tests from Docker ([#1200](https://github.com/aicers/bootroot/pull/1200))
- chore: update shared instruction blocks to 0.6.6 ([#1231](https://github.com/aicers/bootroot/pull/1231))
- chore(deps): move the monitoring stack to Prometheus v3.13.5 and Grafana 13.2.5 ([#1232](https://github.com/aicers/bootroot/pull/1232))
- refactor!: refuse a rotation-state.json without the staging fields ([#1229](https://github.com/aicers/bootroot/pull/1229))
- test: remove anonymous volumes when tests remove containers ([#1224](https://github.com/aicers/bootroot/pull/1224))
- ci: publish squash-merged release PRs ([#1220](https://github.com/aicers/bootroot/pull/1220))
- chore: update shared instruction blocks to 0.6.4 ([#1216](https://github.com/aicers/bootroot/pull/1216))
- chore: update shared instruction blocks to 0.6.3 ([#1215](https://github.com/aicers/bootroot/pull/1215))
- ci: automate releases with release-plz ([#1211](https://github.com/aicers/bootroot/pull/1211))
- Keep the release notes scratch file out of /tmp

## [0.8.4] - 2026-11-13

### Fixed

- `bootroot init` now waits about 30 seconds for OpenBao to start answering
  before it checks OpenBao's health, instead of failing at once when the
  OpenBao container is running but its listener is not up yet.
- `bootroot infra install` can be run again over its own running stack, for
  example after an `init` that failed. A port held by the same instance's
  container is no longer reported as in use, while a port held by anything
  else is still refused.

## [0.8.3] - 2026-11-07

### Changed

- step-ca's PostgreSQL now runs `postgres:18.6` instead of `postgres:18.4`.
  The first `bootroot infra up` with the new compose file recreates the
  `postgres` container on its existing data; no dump and restore is needed
  between these minor releases. On an air-gapped host, load the
  `postgres:18.6` image from its image archive before that `infra up`, since
  `docker compose up -d` otherwise tries to pull it. A host that sets
  `POSTGRES_IMAGE` keeps running the image it names.

## [0.8.2] - 2026-11-05

### Fixed

- A root-run `bootroot service add` or `bootroot rotate approle-secret-id`,
  over a `secrets/` directory owned by another account, now creates the
  directories and files it adds there owned by the owner of the directory they
  are created in, instead of by root until the next `infra up`. A file it
  replaces keeps its owner.

## [0.8.1] - 2026-11-05

### Fixed

- On a host whose filesystem gives back the blocks `mkfs.ext4` zeroes, a new
  audit-store reserve image is now fully allocated when it is created, instead
  of being reported as deviating on the next run. The documented
  reserve-replacement procedure allocates the new image again after formatting
  too.

## [0.8.0] - 2026-11-05

### Changed

- The compose overrides that `infra install` and `init` write now live in
  `compose-overrides/` beside the compose file instead of below `secrets/`.
  They are always `0644` and owned by the account that writes them. A mode
  narrowed by hand, or a symbolic link at one of their names, is no longer
  kept.
- Every bootroot command that uses the compose overrides stops with an error
  naming the path when the directory or a file in it is owned by anyone other
  than root, you, or the owner of the compose directory; when the directory or
  a file is group- or world-writable; or when the compose directory itself is
  group- or world-writable.
- `infra up`, `init` and `reinit` stop with an error naming both paths when an
  override they need exists only at its former place below `secrets/`. It is
  recreated by re-running `infra install` with the host's bind options, or
  `init`, or by copying a reviewed old file to the new path.
- Anyone who passes the PostgreSQL TLS override to their own `docker compose`
  uses the new path, `compose-overrides/docker-compose.postgres-tls.yml`.

### Security

- The compose overrides were kept below `secrets/`. step-ca and both OpenBao
  Agent containers mount that tree read-write, and when it was given to another
  account it was that account's. `infra up`, `init` and `clean` passed the
  overrides to `docker compose` by name after checking only their published
  ports, so whoever could write `secrets/` could change what bootroot started
  next, as root when bootroot ran as root. They now sit outside every container
  mount, writable only by root, the account that runs bootroot, or the owner of
  the compose directory, and they are checked for owner, mode and links before
  each use.

## [0.7.0] - 2026-11-05

### Added

- `bootroot infra install --openbao-user <uid>:<gid>` runs OpenBao as that host
  uid and gid instead of the image's `openbao` user: the raft volume and the
  audit directory are re-owned to it at every start, its TLS key is owned by
  that uid with group 0 and mode `0600` instead of being readable by everyone,
  on issuance and on every renewal, and the value is recorded in `.env`, where
  `infra up`, `init` and the rotations read it and a later `infra install`
  without the option keeps it. Without the option OpenBao runs exactly as
  before.
- `bootroot infra install --postgres-user <uid>:<gid>` runs step-ca's
  PostgreSQL as that host uid and gid instead of the image's `postgres` user
  (uid 999): its data volume is re-owned to it where needed at every start, and
  its TLS key is owned by that uid with group 0 and mode `0600`, on issuance and
  on every renewal. It is the container's host identity, not the database role
  step-ca connects as. The value is recorded in `.env`, where `infra up`, `init`
  and the rotations read it, and a later `infra install` without the option
  keeps it. Without the option PostgreSQL runs exactly as before.

### Changed

- A root-run `infra install`, `init`, `reinit`, `infra up` or
  `openbao save-unseal-keys` over a `secrets/` directory owned by another
  account now stops with an error naming the path when a directory it walks
  there, at any level, or a generated file it would publish there under a name
  you may have relocated by symlink, is a symbolic link, instead of following
  the link. The same holds when such a run removes generated files there,
  restores files there after a failed `init`, or reads the CA certificates,
  `ca.json`, the step-ca password or the saved unseal keys there to pass their
  contents on. The HTTP-01 admin certificate's issuance in `init` and its
  re-issue in `rotate infra-cert` likewise stop, instead of following a
  symbolic link, at the certificate's directory or files there. Every
  `bootroot rotate` subcommand, `bootroot ca update`,
  `bootroot openbao delete-unseal-keys`, `bootroot service add`,
  `bootroot service remove` and `bootroot registrar issue`, run as root over
  such a `secrets/`, likewise stop with an error naming the path at a symbolic
  link wherever they write, copy, remove or re-read files there; paths you name
  yourself outside `secrets/` are unaffected. `rotate ca-key` in that case also
  refuses an existing CA key backup that is a symbolic link rather than keeping
  it, and `registrar issue` stages the certificate it issues in a private
  directory beside `secrets/` rather than below it. The registrar endpoint
  daemon and a local-file service's `bootroot-agent`, run as root over such a
  `secrets/`, likewise stop with an error naming the path at a symbolic link
  below `secrets/` where they read their configuration or a service's
  credential files or write there; at start the daemon does not start, and on
  `SIGHUP` it logs `Reload failed` and keeps running. In that case the
  registrar endpoint daemon also refuses a configuration whose internal
  profile, ACME account key or CA bundle is not at the fixed layout below the
  directory its `--config` names, or that carries an `[openbao]` table.

### Fixed

- A root-run `infra install`, `init` or `openbao save-unseal-keys` over a
  `secrets/` directory owned by another account now gives every directory it
  creates there mode `0700`, intermediate levels included, and the owner of the
  directory it is created in, and gives the compose overrides, the HTTP-01 admin
  TLS directory, the OpenBao Agent CA bundle and the saved OpenBao unseal keys it
  writes there the owner of their directory, instead of leaving directories at
  the umask's mode and files owned by root until the next `infra up`. In that
  case the mode normalisation `init` runs after a fresh `step ca init` also no
  longer follows a symbolic link it finds there, which could change the modes of
  files outside `secrets/`. Any run, root or not, now also creates every missing
  directory level under `secrets/` at mode `0700` instead of the umask's. The
  same holds for the directories the `bootroot rotate` subcommands and
  `bootroot service add` create under such a `secrets/` when run as root: an
  intermediate level they create, such as `services/` on a first `service add`,
  is now `0700` instead of the umask's mode.
- A root-run `bootroot rotate stepca-password` over a `secrets/` directory
  owned by another account no longer fails on its first attempt because the
  `step` helper could not read the new password file. That file is now created
  owned by the owner of `secrets/` at mode `0600`, instead of by root.

### Security

- A root-run `bootroot reinit`, `infra up`, `infra install` and `init` over a
  `secrets/` directory owned by another account no longer follow a symbolic
  link that account could have placed below `secrets/`, or a directory it put
  in place of the root-owned bootroot-internal directory, when they remove
  generated files, restore files after a failed `init`, provision the
  bootroot-internal registrar credential, issue the HTTP-01 admin TLS
  certificate, or read the CA certificates, `ca.json`, the step-ca password and
  the saved unseal keys whose contents they pass on; the same applies to the
  steps `rotate infra-cert`, `rotate ca-key`, `rotate trust-sync`,
  `rotate registrar-internal-credential` and `registrar issue` share with
  `init`. Issuing the HTTP-01 admin TLS certificate in that case, in `init` and
  in `rotate infra-cert`, no longer runs a root container that re-owns its
  output directory. Every `bootroot rotate` subcommand, `bootroot ca update`,
  `bootroot openbao delete-unseal-keys`, `bootroot service add`,
  `bootroot service remove` and `bootroot registrar issue`, run as root over
  such a `secrets/`, likewise no longer follow a symbolic link that account
  could have placed below `secrets/` when they write, copy, remove or re-read
  files there, so such a link can no longer make them overwrite, delete or read
  a file elsewhere on the host, take their lock file elsewhere, or publish to
  every service host a CA bundle it points at. The registrar endpoint daemon
  and a local-file service's `bootroot-agent`, run as root over such a
  `secrets/`, likewise no longer follow such a link when they read their
  configuration, write the registrar's CA bundle and ACME account key, or
  write and read a service's `secret_id`, `role_id` and `eab.json`, so a link
  can no longer choose the configuration the daemon runs under or the identity
  of the certificates it issues, make either process write a file elsewhere,
  or have a file it points at sent as a login credential or to the ACME
  server.

## [0.6.0] - 2026-10-31

### Added

- `bootroot service add` and `bootroot service update` take
  `--cert-owner <uid>`: `bootroot-agent` then writes the service's private key
  owned by that numeric uid, with group 0 and mode `0600`, on every issuance and
  renewal, and makes the key's directory `0755` so that user can reach it, while
  the certificate and the CA bundle stay readable by everyone. It is meant for a
  server in a container that runs as a fixed uid and reads its key from a
  bind-mounted directory, without making the key readable by a host group. The
  uid need not exist on the host; `0` and user names are refused, the flag
  cannot be combined with `--cert-group`, and `bootroot-agent` must run as root
  to apply it. `service update --cert-owner clear` removes it.
- `bootroot init` now issues a TLS server certificate for step-ca's PostgreSQL
  into `postgres/tls/` beside the compose file: one name, `postgres`, signed by
  the intermediate CA for one year and bundled with it, with its key owned by
  uid 999, the PostgreSQL image's `postgres` user, at mode `0600`. `state.json`
  records it, `bootroot rotate infra-cert` renews it and reloads PostgreSQL with
  `SIGHUP`, and `bootroot rotate ca-key` and every `init`, `reinit` included,
  re-issue it. step-ca's issuance policy now also denies `postgres`, so no ACME
  order can obtain a certificate for that name. `bootroot clean` removes the
  directory with the rest.

### Changed

- bootroot's binaries now do all their TLS and other cryptography with
  aws-lc-rs, and *ring* is no longer built in. Their TLS connections now offer
  the hybrid post-quantum key exchange X25519MLKEM768 first, so a server that
  supports it, such as the bundled OpenBao and step-ca, now negotiates it
  without an extra round trip, where most connections negotiated X25519 before;
  a server that does not support it still negotiates the group it negotiated
  before. The registrar endpoint now supports it as well, so bootroot's
  connections to it negotiate it, as does any other client that offers it first.
  The binaries also now accept peer certificates and handshake signatures that
  use ECDSA P-521, ECDSA with SHA-512 or ML-DSA, and load RSA private keys for
  their own TLS certificates at any size from 2048 to 8192 bits, where only
  2048-, 3072- and 4096-bit keys loaded before; RSA certificates from peers
  still verify at 2048 to 8192 bits, as before. Existing ACME account keys,
  certificates, private keys and HTTP-01 responder secrets keep working
  unchanged.
- bootroot's own connections to PostgreSQL, made by `bootroot init` for its
  database check, provisioning and rotation of the temporary
  `POSTGRES_PASSWORD`, by `bootroot rotate db` and by `bootroot verify
  --db-check`, now use TLS 1.3 whenever the DSN's `sslmode` is anything other
  than `disable`; before, they never did, so `require` failed and `prefer`
  connected in plaintext. They verify the server's certificate against the CA
  root in `secrets/certs/root_ca.crt`, always for the name `postgres`, offer the
  hybrid post-quantum key exchange X25519MLKEM768 first, and dial the DSN's
  host, which must then be an IP address or `localhost` (dialled as
  `127.0.0.1`); any other host name is refused. A DSN's `sslrootcert` parameter
  is now kept when bootroot rewrites the DSN, where it was dropped before.
- OpenBao, the server and the two OpenBao Agent containers `bootroot init` adds,
  now runs 2.7.2 instead of 2.5.5, and the server stores its data with
  integrated (Raft) storage instead of the `file` backend, on the same
  `openbao-data` volume, now mounted at `/openbao/raft`. OpenBao 2.7 cannot read
  the `file` storage earlier releases wrote, and bootroot does not migrate it:
  an installation made with an earlier release must be re-initialized, by
  `bootroot clean` and a fresh `bootroot infra install` and `bootroot init`,
  after which every service is added again and every consumer is given the new
  CA bundle (see "Moving an existing installation to this release" in the
  installation guide). The `openbao` container now starts as root, hands its
  storage and audit directories to the `openbao` user, and runs the server as
  that user.
- The HTTP-01 responder's admin API, when it serves TLS, and OpenBao's API
  listener, when `bootroot init` configures it for TLS, now accept only TLS 1.3
  with the hybrid post-quantum key exchange X25519MLKEM768, so a client that
  does not offer that group, or offers only TLS 1.2, is refused at the
  handshake. bootroot's binaries of this release offer it, as do OpenSSL 3.5 and
  later and Go 1.24 and later; `bootroot-agent` and `bootroot-remote` of an
  earlier release do not, so every host must run this release's binaries, and
  `curl` or `openssl` linked against an older OpenSSL can no longer reach them.
  The responder logs each refused handshake at WARN with the client's address
  and the TLS error, and now logs at WARN by default instead of errors only;
  `RUST_LOG` still overrides.
- The registrar endpoint now accepts only TLS 1.3, where it accepted TLS 1.2 as
  well, and logs a WARN line naming the key exchange group for each connection
  that did not negotiate X25519MLKEM768.
- When OpenBao is bound off loopback with `bootroot infra install
  --openbao-bind`, `bootroot init` now binds OpenBao's metrics listener to
  `127.0.0.1:9101` inside its container and step-ca's to `127.0.0.1:9102`, so
  neither is reachable on the compose network and the `lan` and `public`
  monitoring profiles cannot scrape that installation; read the metrics with
  `docker compose exec`. Without `--openbao-bind` nothing changes.
- step-ca's PostgreSQL now accepts TCP connections only over TLS 1.3 with the
  hybrid post-quantum key exchange X25519MLKEM768, authenticated with
  `scram-sha-256`, serving the certificate `bootroot init` issues for
  `postgres`; a plaintext TCP connection is refused, and the Unix socket inside
  the container still serves `docker compose exec postgres psql`. `init` writes
  the settings as `secrets/postgres/docker-compose.postgres-tls.yml` and
  `postgres/pg_hba.conf` and recreates PostgreSQL with them, and
  `bootroot infra up` applies the override too; anyone who runs
  `docker compose up` on this stack with their own list of files must add it.
  The DSN bootroot stores for step-ca, in `ca.json` and in OpenBao, is now
  `sslmode=verify-full&sslrootcert=/home/step/certs/root_ca.crt`: `init` sets
  both on a DSN given with `--db-dsn` or built from `POSTGRES_*`, and bootroot's
  own admin connections default to `verify-full`; an admin DSN that asks for
  `sslmode=disable`, in `POSTGRES_SSLMODE` or `--db-admin-dsn`, is now refused
  by PostgreSQL. `init` now runs its database check and provisioning after
  `step ca init`, over TLS, and waits for PostgreSQL to accept a TLS connection
  before it starts step-ca.

## [0.5.0] - 2026-10-26

### Changed

- `docker-compose.deploy.yml` runs OpenBao, PostgreSQL, step-ca and the
  HTTP-01 responder under Docker's journald logging driver, and `bootroot
  init` gives the two OpenBao Agent containers it adds to that stack the same
  driver, so their output, OpenBao's audit records on hosts without the
  registrar endpoint included, goes to the host journal and is kept by its
  retention; read it with `journalctl CONTAINER_NAME=<container>` or
  `docker logs`. OpenBao there no longer uses the `local` driver, and
  `OPENBAO_LOG_MAX_SIZE` and `OPENBAO_LOG_MAX_FILES` no longer apply to that
  file. The deploy compose now needs a host running systemd-journald.
  `docker-compose.yml` is unchanged. Bringing the stack up with the new file
  recreates all four containers, so OpenBao restarts sealed and must be
  unsealed, as after a reboot.
- `bootroot-agent` logs at INFO by default instead of errors only, so
  `bootroot verify`, which runs it once, now shows its INFO lines too;
  `RUST_LOG` still overrides. When its standard output or standard error is
  connected to the systemd journal, it writes each log event as one line that
  starts with the event's syslog priority, without a timestamp or colour codes
  and with line breaks inside an event written as `\n`, and a panic is logged
  as one error entry. Elsewhere the output is unchanged, except that colour
  codes are written only to a terminal.

### Fixed

- The `bootroot-registrar.service` systemd unit, which runs the registrar
  endpoint daemon, now keeps retrying every five seconds when its start needs
  OpenBao and OpenBao is not reachable yet — for example while it is still
  sealed after a reboot and the registrar surface certificates have expired.
  Before, the daemon failed five times in under a second, and the service and
  its socket then stayed failed until someone restarted them by hand, even
  after OpenBao came back. Reinstall the unit file to pick up the fix.

### Security

- Bumped `rustls-webpki` from 0.103.15 to 0.103.16 and `webpki-root-certs`
  from 1.0.9 to 1.0.10 to address RUSTSEC-2026-0382 (certificate
  verification accepting distrusted intermediates) and RUSTSEC-2026-0383
  (bundled root certificates trusting distrusted emSign intermediates).
- Bumped `ctutils` from 0.4.2 to 0.4.6 to address RUSTSEC-2026-0385
  (non-constant-time mask generation and `u128` comparisons).

## [0.4.0] - 2026-10-15

### Added

- `bootroot-agent` publishes every `[[profiles]]` issuance and renewal as a
  consistent snapshot as well as at the configured paths. Beside the profile's
  key, `.bootroot-generations/<registration_id>/gen-<n>/` holds the
  certificate, the key and the CA bundle under their configured file names,
  and a `current` symlink is swapped onto the new generation atomically. A
  consumer that reads the pair on a file event rather than on the post-renew
  hook can now read one that always matches: resolve `current` once, read all
  three files from that one generation, and watch `current` — for example
  with systemd `PathChanged=` — to be told when a complete snapshot exists.
  The previous generation is kept, so a read in progress across a swap
  finishes. The generation is published after the CA bundle and before
  `paths.cert` and `paths.key`, which are written exactly as before and
  followed by the post-renew hooks; if it cannot be published the renewal
  fails and is retried with the configured pair untouched. A CA-trust update
  from the fast-poll loop publishes a new generation too, carrying the
  current pair beside the new bundle; a profile whose `current` no longer
  names a generation holding that pair under its configured file names fails
  the update, which leaves the tree as it was and is applied again on the
  next poll. `bootroot service remove --delete-artifacts` removes the
  profile's tree. A profile whose certificate, key and CA bundle paths do not
  have three distinct file names gets no generation and a warning, and is
  issued as before.
- `bootroot registrar` provisions the registrar surface a deployment tool
  drives before the host-local endpoint can be used.
  `bootroot registrar capabilities --json` reports the wire version, the
  pathname the endpoint is served on and the verbs the surface carries
  (`registrar.issue`, `registrar.mint`, `registrar.deregister`, in that
  order). It is read-only and describes the surface rather than the runtime,
  so it answers with the endpoint disabled and with no daemon running; the
  pathname is the installed socket unit's effective `ListenStream=`, resolved
  as systemd resolves it — the unit directories in systemd's own precedence
  order, with every drop-in systemd would apply merged on top (the unit's own
  `.d`, its dash-truncated prefix, and the type-wide `socket.d`), so a
  `systemctl edit` override is reflected — falling back to the unit bootroot
  ships when no unit is installed.
  `bootroot registrar issue --host <label> --domain <domain> --cert-path <p>
  --key-path <p> --json` issues the registrar's client credential into those
  paths with the CA bundle as the certificate path's sibling, at the modes
  `service add` establishes, and reports the wire version, the identity it
  composed and the leaf's expiry — as that JSON body, or as a localized prose
  summary carrying the same three values without `--json`. The identity is
  composed by bootroot from the host label and the domain — no flag accepts a
  composed name — so the certificate and the endpoint's own recognition rule
  cannot disagree. The three output destinations must be distinct files,
  checked before anything is issued. The material is staged and published only
  once all of it exists, and a publication that fails part-way puts back every
  destination it had already replaced — its contents, at the permission bits
  and under the ownership it carried — so a run that fails leaves no
  half-written pair. Publications into the same paths are serialised against
  each other across processes — the daemon takes the same lock when it issues
  this pair at start-up and when it renews it — so no two writers can leave
  one's certificate beside the other's key while both report success. Only the
  initial credential is issued; renewal remains the daemon's, under its own
  internal credential.
- An enabled registrar endpoint now remains responsive when its
  filesystem-backed audit store is not mounted. It refuses mint and
  deregister requests permanently with `registrar_unavailable` /
  `audit_unwritable`, while certificate renewal continues. Each refusal
  receives a new `request_id` that identifies its daemon log entry rather
  than an audit record.
- The registrar endpoint now coalesces rate-limited invocations into bounded
  audit records and reports separate process-lifetime counters for permanent
  refusal and admission limits in every response's `registrar_health.limiter`
  member.
- The registrar endpoint now reports the reserved audit store's remaining
  capacity in every response's `registrar_health.audit_capacity` member,
  on refusals as well as successes. An endpoint-enabled daemon measures
  the store once a minute on the cadence it already runs, and reports the
  store's usage, its headroom — the smaller of the configured budget's
  remainder and the backing filesystem's available bytes — and a
  four-valued alarm state that reads `low_water` at exactly
  `audit_store_low_water_bytes` of headroom and clears again only above a
  hysteresis margin. The configured enforcement mode rides beside it, so
  a `directory`-mode deployment cannot be read as an enforced reserve.
  The same tick relays the unpaired-intent, malformed-record and
  retention-shortfall signals `bootroot status` prints host-locally, each
  half carrying its own measurement timestamp. `audit_store_low_water_bytes
  = 0` is now refused at configuration load, because at zero the alarm
  band is empty and the alarm could never fire.
- The registrar endpoint now reports both of its own certificates in every
  response's `registrar_health.certificates` member, on refusals as well as
  successes. The two entries — `registrar_client` first, then
  `endpoint_server` — each carry the leaf's `not_after`, the signed whole
  seconds left before it, the last renewal's outcome
  (`never_attempted`, `succeeded` or `failed`) and, once something has been
  attempted, when that attempt ran. The seconds left are floored, so a leaf
  that expired a moment ago reads as `-1` rather than as the `0` that means
  "expiring exactly now". Both entries are present from the first response an
  endpoint serves, seeded from the certificates already on disk without
  contacting `OpenBao` or the CA, and are refreshed on the maintenance
  cadence the daemon already runs — serving a request reads no certificate
  file. A `failed` outcome beside a still-positive remaining lifetime is the
  signal the member exists for: the leaf is valid, callers are unaffected,
  and the interval before `not_after` is the window in which the renewal can
  be repaired quietly. A caller that finds either leaf already expired now
  gets a typed lapse error naming which side lapsed, rather than an
  undifferentiated material or handshake failure: an expired registrar client
  leaf is reported before a socket is opened, and a TLS expiry verdict on the
  endpoint's leaf is reported as the lapse it is. Neither is retryable, and
  the diagnostic points at restoring the daemon's certificate maintenance
  rather than at re-provisioning the host.
- `bootroot-agent` can now serve the registrar endpoint. Setting
  `[registrar_endpoint] enabled = true` on a bootroot host makes the
  daemon build the registrar verb layer from its `[registrar]` settings
  and answer requests on the systemd-activated
  `/run/bootroot/registrar.sock`. Ten new `[registrar]` keys provision
  it: `state_file`, which names the deployment `state.json` the recorded
  `OpenBao` URL, KV mount and secrets directory are read from and which
  is required when the endpoint is enabled;
  `provisioning_config_path`; `max_wrap_ttl`, `role_token_ttl` and
  `role_secret_id_ttl`; `secret_id_num_uses`, `secret_id_ttl` and
  `secret_id_token_bound_cidrs`; and `agent_server` and
  `agent_responder_url`, the ACME directory and HTTP-01 responder admin
  URLs a remote-bootstrap target's agent is given, which have no default
  and are required when the endpoint is enabled. Everything the endpoint
  needs is resolved before anything is spawned, so a missing provisioning
  config, state file, internal credential or audit store fails startup
  with a diagnostic that names it rather than leaving a socket nothing is
  accepting on. Both deregistration and minting are served end to end;
  mint requests use the canonical `spec.reload` and optional
  `spec.cert_group` spellings defined by the provisioning contract. A
  `RemoteBootstrap` mint carries the seven target-host paths the
  enrolling host chose, and its response returns the `bootstrap.json`
  that `bootroot-remote bootstrap --artifact` reads — the same document
  `bootroot service add --delivery-mode remote-bootstrap` writes, built
  around those paths and the one wrapped `secret_id` the mint issued.
  On the bootroot host the endpoint daemon is the one `bootroot-agent`
  process that runs on `<secrets-dir>/registrar-internal/agent.toml`,
  serving the endpoint and renewing its two certificates. It
  authenticates to `OpenBao` with the bootroot-internal credential, a
  client certificate `bootroot init` signs offline from the intermediate
  key, valid for ten years. The `auth/cert` entry is pinned to that one
  certificate, so no other certificate of the deployment's CA can log
  in. The daemon uses the credential and does not renew it; `bootroot
  init`, `bootroot rotate registrar-internal-credential` and a full CA
  rotation replace it, each under the `OpenBao` root token, and an
  expired one is refused with an error naming that command. The
  operator writes `[registrar]` and `[registrar_endpoint]` in the
  file passed to `bootroot init --agent-config`, and `init` validates
  both tables — refusing a missing or invalid required key by name
  before it creates anything — and renders them into that configuration,
  where every rotation keeps them. The shipped
  `bootroot-registrar.service` is pointed at it with an `ExecStart`
  drop-in. On a deployment initialized with `--no-eab`, `init` records
  the cleared agent EAB so the daemon's first issuance can start. A
  deregistration whose idempotency key differs from the key the
  identity's latest registration carried removes nothing and is answered
  as already absent, so a late deregistration for an earlier generation
  cannot remove a newer identity registered under the same name; the
  audit trail records it under its own `stale_generation` outcome class.
  The endpoint also answers a read-only `observe` operation returning
  the provisioning fingerprint and the registrar health.
- `bootroot infra install --registrar-endpoint-host <label>
  --registrar-endpoint-domain <domain>` enables the registrar endpoint on
  a bootroot host, recording in `state.json` the predicate `bootroot init`
  provisions the host from. Each flag requires the other, and both values
  are validated as `bootroot registrar issue --host` and `--domain`
  validate them. Re-running with the same values changes nothing, a
  different host or domain for an already-enabled endpoint is refused
  before anything is created or started, and a run without the flags
  leaves the recorded predicate as it is.
- An endpoint-enabled `bootroot-agent` now issues the registrar
  surface's own two certificates at start, so neither has to be supplied
  out of band. Four `[registrar_endpoint]` keys name the material —
  `server_cert_path` and `server_key_path` for the leaf the endpoint
  presents, and `client_cert_path` and `client_key_path` for the leaf the
  co-located registrar authenticates back with — and all four are
  required whenever the endpoint is enabled, with no defaults. The daemon
  mints whichever pair is missing, unreadable, unparseable,
  key-mismatched, SAN-mismatched, outside its validity window or no
  longer chained to `[trust] ca_bundle_path`, over the same outbound ACME
  path to step-ca every other certificate goes through, under the
  root-owned bootroot-internal credential rather than any `AppRole`. The
  external account binding and the HTTP-01 responder HMAC it issues with
  are read from `OpenBao` at issuance time and never written to disk, and
  they are read only when a leaf actually needs issuing — a host whose
  material is in date starts having asked nothing of `OpenBao` or of the
  CA, and its certificates and keys survive the restart byte-identically.
  An already-expired leaf is repaired at start, before the endpoint's TLS
  material loads, rather than at the first renewal tick. The same
  start-time issuance also runs on every `SIGHUP` reload, after which the
  daemon rebuilds and swaps its active TLS configuration from the files
  on disk, so re-issued material and narrowed trust take effect without a
  restart. A leaf that reload leaves absent because its issuance failed
  does not stop the daemon: it keeps serving its previous configuration
  and the renewal loop re-issues the leaf. Both leaves are
  then kept valid on the daemon's own loop, under the cadence, lead time
  and retry settings of the bootroot-internal profile: a leaf is replaced
  when it falls inside lead time or stops chaining to `[trust]
  ca_bundle_path`, and the replacement is issued off to one side and
  fully validated — its key, its name, and for the endpoint leaf an
  anchor the endpoint pin file already names — before anything live is
  written. A publication that fails restores every file it reached, and
  the endpoint keeps serving what it was serving. A successful one
  exchanges the whole active TLS configuration at once, so the next
  handshake presents the renewed leaf and accepts callers under the
  renewed trust anchors with no restart, no signal, no socket rebind and
  no dropped connection. Renewal never rewrites the endpoint pin file; a
  full `rotate ca-key` adds the new CA anchors to it and later removes the
  old ones, re-issuing both surface leaves under the new CA in between,
  and the file never gains a leaf fingerprint. A caller reloads per dial:
  it rereads the pair every time and, because the two files are published
  by separate renames, retries a momentarily mismatched pair up to five
  reads before failing rather than presenting it. A host that enables the
  endpoint but cannot arm that loop — no usable internal agent
  configuration, or a leaf on disk that no longer parses — now fails to
  start and says so, instead of serving certificates nothing would renew.
- `bootroot-agent` now rotates `OpenBao`'s file audit device on a host
  whose registrar endpoint is enabled, so the deployment no longer needs
  an external rotator against it. Every 60 seconds the daemon renames the
  active log aside as `audit-<YYYYMMDDTHHMMSSZ>-<NNNNNN>.log` beside it
  and sends `SIGHUP` to the `OpenBao` container, which creates a fresh
  `audit.log` — nothing is copied and nothing is truncated, so a rotation
  loses no record, and `OpenBao` is never restarted, resealed or
  unsealed. The container is found from the device's own bind mount and
  signalled by id, so a host running two installs signals the right one.
  Where the reopen cannot be confirmed the daemon restores the active log
  and completes the same rotation by copying its stable prefix aside and
  truncating it, announcing that once at `info`; that fallback loses the
  records written while the copy runs, so it is a degraded state rather
  than the normal one. Three new `[registrar]` keys bound the result:
  `openbao_audit_max_file_bytes` (default 64 MiB, floor 1 MiB),
  `openbao_audit_max_retained_files` (default 7) and
  `openbao_audit_min_retain_days` (default 90). The product of the first
  two is a hard ceiling on the retained generations that every completed
  check re-establishes; the device itself has no absolute footprint
  ceiling, because bootroot is not the process writing it, so a run of
  five consecutive checks that leave an obligation unmet is logged at
  `error` with the active log's size and the retained set's total. A
  rotation failure never fails an `OpenBao` request, stops the daemon or
  takes the endpoint down. Hosts without the registrar endpoint run no
  rotation and the three keys have no effect there: those hosts audit
  through a device that writes to the container's standard output.
- `bootroot status --agent-config` now scans the registrar audit store and
  reports unpaired intents, malformed records, and retention shortfalls. It
  distinguishes a store that is not configured from a provisioned empty store
  and from a scan that failed, so an unreadable audit trail cannot appear
  healthy.
- The registrar's shared audit store now has a ceiling the kernel
  enforces. `[registrar] audit_store_enforcement` selects it: under the
  default `filesystem`, an endpoint-enabled `bootroot init` derives a
  loopback image of exactly `audit_store_reserve_bytes` beside the store,
  a systemd `.mount` unit that puts it at `audit_store_dir` and is
  restored on boot, and two ordering drop-ins that keep both writers from
  starting ahead of it — so an audit artifact fills the reserve with
  `ENOSPC` instead of filling the host's root filesystem. bootroot
  renders every host-changing step as an exact command and runs none of
  them: the first run reports `provisioned, not activated` and stops, the
  operator runs the printed commands, and the next run verifies the whole
  chain and reports `enforced`. It reformats, resizes, moves and deletes
  nothing to get there — an image of the wrong size and a store that
  already holds records are each refused, and the second refusal reaches
  `bootroot reinit` before it wipes. A store that already holds records
  is relocated onto the reserve rather than left at that refusal: the
  operator renames it aside to `<audit_store_dir>.pre-mount`, and while
  that holding directory exists every run reports `migration incomplete`
  ahead of every other outcome and renders what is outstanding — the
  activation, then a copy gated on the mounted filesystem's own
  available bytes, then a verification of type, mode, ownership,
  hard-link count, size and content that has to pass before the closing
  rename to `<audit_store_dir>.migrated`. bootroot renders and verifies
  those steps and performs none of them; it deletes nothing anywhere,
  and the retained copy is reported as reclaimable rather than removed.
  Setting the key to `directory` is
  the explicit opt-out and keeps the earlier behaviour, leaving the
  reserve a budget with a project quota as the route to a real ceiling.
- `bootroot-agent` takes a new optional `[acme].account_key_path`. When
  it is set, the ACME **account** signing key is loaded from that path,
  or created there once with `0600` permissions, so the profile keeps one
  stable ACME account across renewals instead of registering a fresh one
  per issuance. Leaving it unset — which every existing configuration
  does — keeps the ephemeral-key behaviour unchanged.
- `bootroot rotate approle-secret-id` gained `--if-due <duration>` for
  `--all-services` and `--infra`, so a scheduler can run the command often
  and have it rotate only when due. A run does nothing and exits 0 (no
  OpenBao login, no file write, no sidecar restart) while the target's
  last fully successful rotation is younger than `<duration>`. Once due, a
  run whose login never reaches OpenBao's AppRole backend (OpenBao
  unreachable or sealed) spends none of the rotate credential's six logins
  and can be retried at every tick; runs that logged in, or whose login
  was refused, are spaced out and capped (four for `--all-services`, two
  for each `--infra` target) so that one login is left for an operator,
  after which the command refuses without logging in and names the
  recovery. Each run under the flag prints one `if-due:` line saying
  whether it skipped, rotated, is backing off or has spent its budget. The
  state is kept in a new `approle_rotation` record in `state.json`.
  Without the flag the command behaves as before.

### Changed

- On hosts without the registrar endpoint, OpenBao's audit records now go
  to the container log instead of a file on the `openbao-audit` volume,
  which grew without bound until a full disk stopped OpenBao serving.
  Both compose files run OpenBao under Docker's `local` logging driver,
  keeping at most 10 segments of at most 20 MiB each, gzip-compressed
  once rotated; set `OPENBAO_LOG_MAX_SIZE` and `OPENBAO_LOG_MAX_FILES` in
  the `.env` beside the compose file to change those bounds. Read the
  records with `docker compose logs openbao`, and expect
  `bao audit list` to show the device at `stdout/` rather than `file/`;
  its HMAC values are not comparable with those of the old device. The
  `openbao-audit` volume is no longer created, mounted, or removed by
  `clean --openbao-only` and `reinit`; one left by an earlier install
  stays until removed by hand. That retention is bounded but not
  fail-closed: Docker drops the oldest segment silently once the limit
  is reached, removing or recreating the container discards its log
  (`docker compose down`, `bootroot clean`, `clean --openbao-only`,
  `reinit`, and an image or compose change all do), and a line the
  driver cannot persist — on a full disk, for example — is dropped while
  OpenBao keeps serving. Export the log first if you need the history;
  hosts that need fail-closed audit storage use the registrar endpoint's
  audit store, where OpenBao still writes `audit.log` as before.
- On endpoint-enabled deployments, `bootroot infra up` now requires the
  daemon's `--agent-config` and refuses to start the Compose stack until a
  `filesystem` audit-store reserve is enforced. The generated OpenBao audit
  bind also refuses to create a missing host directory at boot, making a
  failed mount visible as an OpenBao outage instead of silently writing audit
  output to the root filesystem. The guard governs creation only, so it does
  not cover a pre-existing underlying `openbao/` directory; completing the
  documented relocation of that store onto the reserve is what retires the
  residual exposure. `audit_store_enforcement = "directory"` remains the
  explicit opt-out.
- `bootroot-agent` now publishes an issued certificate and its key only
  after the returned chain has been verified against `[trust]
  trusted_ca_sha256` and merged into `[trust] ca_bundle_path`. The leaf
  used to be written first, so an issuance whose chain carried an
  unpinned fingerprint, or whose CA bundle could not be read, left a
  certificate and key on disk that no consumer could use. Every profile's
  renewal inherits the new order: on either failure nothing is written,
  the previous material is left exactly as it was, and the error names
  what went wrong.
- A `SIGHUP` reload of `bootroot-agent` now stops the running daemon
  gracefully instead of aborting it. A reload used to cancel the daemon
  task outright, dropping whatever each renewal, hook or fast-poll step
  was in the middle of; it now asks every loop to stop, waits for them,
  and only then starts the daemon again under the reloaded
  configuration. A reload that arrives during an issuance therefore
  takes as long as that issuance has left to run, where it used to
  abandon it part-way, and the outcome of the invocation the reload
  ended is logged rather than discarded.
- `bootroot service add` and `bootroot-remote bootstrap` refuse a
  `--service-name` whose lowercased form starts with `bootroot-`, with
  its own message rather than the DNS-label one. The prefix is reserved
  for bootroot's own certificate identities, so a name a bootroot
  component treats as one of its own cannot be obtained by registering
  an ordinary service — including through a bootstrap run that supplies
  the name on the command line instead of through an artifact. Ordinary
  component keywords are unaffected, and so is the bare name `bootroot` —
  the reserved prefix includes the hyphen. The `agent.toml.compose` smoke
  profile that shipped with `service_name = "bootroot-agent"` now uses
  `agent-selftest`; its `registration_id`, `hostname` and certificate
  paths are unchanged, since only the SAN's second label is reserved.
- A registration is now keyed by a new required `registration_id`,
  separate from `service_name`. `service_name` used to do two
  incompatible jobs: it was the certificate SAN's second label, so it
  wanted to be the component's plain keyword (`piglet`, `roxyd`), and it
  was also the sole key of every namespace bootroot owns, which demands
  deployment-wide uniqueness. Those demands are compatible only while a
  component is installed exactly once across the deployment, which is why
  each host's `roxyd` had to register under a host-qualified name and
  ended up with the host in its SAN twice. `registration_id` takes the
  second job: it names the `state.json` entry, the `AppRole` and policy,
  the `bootroot/services/<key>` KV subtree and the paths inside the
  generated policy, the managed `agent.toml` block markers, the
  per-registration fast-poll state filename, the per-registration
  credential directory, the default remote cert/key filenames and the
  remote-bootstrap artifact directory. `service_name` is now the SAN
  label and nothing else, so two registrations of one component can sit
  on one host with SANs that differ only in the instance label. A
  `registration_id` is lowercase letters, digits and hyphens, starts and
  ends alphanumeric, and is at most 131 octets; it is deliberately not
  held to the 63-octet DNS-label limit that still binds `service_name`,
  `hostname` and every `domain` label. For a component installed once per
  deployment the key is still the bare component name, so its derived
  `OpenBao` paths, `AppRole` name and filenames are byte-identical to
  what they were.
- `bootroot service add` takes a new `--registration-id`, alongside — not
  instead of — `--service-name`; omitting it prompts, as the other
  required inputs do. The commands that look a registration up now name
  what they take: `service info`, `service update`, `service remove`,
  `verify`, `rotate approle-secret-id` and `rotate force-reissue` accept
  `--registration-id` and no longer accept `--service-name`.
  `bootroot-remote bootstrap` takes both flags, and
  `bootroot-remote apply-secret-id` takes `--registration-id`.
- Each `[[profiles]]` block in `agent.toml` requires a `registration_id`
  key. `bootroot-agent` derives its fast-poll KV paths and its
  per-profile state filename from it, and groups profiles by it when a
  force-reissue request fans out. Config validation also holds
  `profiles.service_name` and `profiles.hostname` to the DNS-label rule
  now, so an over-long or non-label SAN component is rejected at config
  load rather than at CSR time.
- The remote bootstrap artifact is at `schema_version` 5 and carries
  `registration_id`. `bootroot-remote` accepts version 5 only.

There is no migration and no compatibility fallback: a `state.json`
entry, an `agent.toml` profile or a bootstrap artifact without a
`registration_id` fails to load rather than defaulting to
`service_name`. That applies to `bootroot` itself: every command reads
the whole `state.json`, so a file written before the split does not load
and neither `service remove` nor `reinit` can be used to tear the old
registrations down. Start from a clean control node instead — take the
existing `state.json` out of the way, run `bootroot init`, then
`bootroot service add --registration-id <key> --service-name <label> …`
per registration and re-run `bootroot-remote bootstrap` on each remote
service host. For a component installed once per deployment, reusing its
old `service_name` as the key reproduces every previous path and name
byte for byte.

- Air-gapped installation guidance now uses archive-restored image tags
  instead of recommending a `@sha256:` value for `BOOTROOT_STEP_CA_IMAGE`,
  because registry digest references are not guaranteed to survive
  `docker save`/`load`.
- `bootroot service add --secret-id-path` is now accepted with
  `--delivery-mode remote-bootstrap`, where it names the absolute path of
  the `secret_id` on the target host. The bootstrap artifact carries that
  path as `secret_id_path`, with `role_id_path` and `eab_file_path` as its
  `role_id` and `eab.json` siblings, so the target's owner chooses where
  `bootroot-remote bootstrap` puts the credentials and where the agent
  reads them — an absolute location beside the agent instead of the
  control node's layout, which is relative when the secrets directory is.
  The control node keeps its own copies under
  `<secrets_dir>/services/<registration_id>/`, and rotation and
  `service remove --delete-artifacts` act on those only. The path is
  recorded with the service, so a re-run of `service add` must repeat it
  to be treated as idempotent; a different or missing one is refused as a
  duplicate. Without the flag the artifact is unchanged.
- `bootroot service add` now records the registration in `state.json`,
  under `pending_service_adds`, before it provisions or issues anything,
  and the save that commits the service entry removes that record. An add
  interrupted part-way — after a `secret_id` was minted, or files, KV or
  the bootstrap artifact were written, but before the entry was saved —
  used to leave no trace in `state.json`; it now leaves the pending
  record, and rerunning `service add` with the same arguments completes
  it with no manual cleanup, including the `--secret-id-path` credential
  files the interrupted run had already created. No other command treats
  a pending record as a registration. Otherwise, a local-file
  `--secret-id-path` whose `secret_id` or sibling `role_id` file already
  exists is now refused before anything is provisioned or minted; the
  refusal used to come only when the file was written, after a
  `secret_id` had already been issued.
- step-ca now fetches every HTTP-01 validation through the bundled
  responder: both compose files set `HTTP_PROXY=http://bootroot-http01:80`
  on `step-ca`. A challenge therefore validates for any name whose token
  is registered with the responder, whether or not the name resolves from
  the step-ca container. The aliases `service add` registers are still
  attached, but issuance no longer depends on them. An ACME client that
  answers HTTP-01 on its own port 80, instead of registering its token
  with the responder, can no longer be validated by the bundled step-ca.
  An existing installation picks the change up when step-ca is recreated
  from the new compose file with `bootroot infra up`; a restart is not
  enough.

### Removed

- `bootroot-agent --insecure` is gone. The flag disabled TLS certificate
  verification for the ACME server, so a run that carried it accepted any
  certificate at all, and the daemon offered no narrower way to get past a
  handshake failure. Certificate verification now has no off switch: the
  agent verifies against `[trust]` when it is configured and against the
  system CA store otherwise, and a run that passes `--insecure` is refused
  at argument parsing rather than starting with verification off. A
  deployment that relied on the flag needs its trust material in place
  before the first run — `bootroot service add` and `bootroot-remote
  bootstrap` already write `trust.ca_bundle_path` and
  `trust.trusted_ca_sha256` for the managed onboarding flow. The compose
  smoke path is the one place that ran without them, and
  `agent.toml.compose` now carries a `[trust]` section to fill in from
  `secrets/certs/`.

### Fixed

- Two `bootroot` commands that change `state.json` at the same time no
  longer lose one of the two updates. Each command loads the whole file,
  works, and writes the whole file back, and nothing serialized that
  interval: a `service add` that finished while a scheduled
  `rotate approle-secret-id --infra` was restarting its agent was
  overwritten when the rotation saved, so the new service vanished from
  the registry without an error from either command — and with it from
  `rotate approle-secret-id --all-services`, leaving its `secret_id` to
  expire at its TTL. `rotate approle-secret-id`, `rotate infra-cert`,
  `service add`, `service update`, `service remove`, `infra install`,
  `init` and `reinit` now hold an exclusive lock on `state.json.lock`,
  beside the state file, from before they read it until after they last
  write it. A command started while another holds the lock waits for it
  and prints one line to stderr saying so. The lock file is created with
  mode `0600` and is never removed, so state-changing commands for one
  state file must run as the user that owns it or as root; a command that
  cannot open it fails, naming it, before changing anything. Read-only
  commands, `service add --dry-run`/`--print-only` and the other `rotate`
  subcommands take no lock.
- `bootroot rotate ca-key` now treats a service certificate as already on
  the new CA only when the new intermediate's key signed it, not merely
  when it names an intermediate with the same name. Every rotation creates
  its intermediate under the same name, so from a deployment's second
  rotation onward the previous name comparison matched every existing
  certificate: Phase 5 re-issued no `local-file` service, and Phase 6
  narrowed trust to the new CA while those services still presented
  certificates from the old one.
- `bootroot rotate ca-key` Phase 5 now publishes a versioned reissue
  request to OpenBao KV for each `remote-bootstrap` service that is not
  already on the new intermediate, as documented, so its agent picks the
  request up on its next fast-poll tick. It used to print a hint to
  re-run `bootroot-remote bootstrap`, which does not force a renewal and
  fails with the default wrapped `secret_id` artifact, so nothing asked
  remote agents to reissue during the rotation. A failed publish now
  stops the rotation before Phase 5 is recorded, and a re-run publishes
  again for every remote service.
- `bootroot service add --secret-id-path` now refuses a path whose final
  component is `eab.json`, in either delivery mode, as it already refused
  `role_id`. `eab.json` is derived as the `secret_id` sibling, so such a
  path named one file for both and the EAB write overwrote the
  credential — or, when no EAB was provisioned, the stale-file cleanup
  removed it.
- `bootroot service add` now creates the service AppRole with the
  role-level `secret_id` TTL given to `bootroot init --secret-id-ttl`,
  as the manual stated, instead of always `24h`. A deployment initialised
  with a longer lifetime no longer has its service credentials expire
  after 24 hours while its rotate and infra credentials survive the
  outage. Deployments initialised without the flag, and service roles
  that already exist, are unchanged. The manual also no longer presents
  `bootroot-remote apply-secret-id` as a recovery for an already expired
  `secret_id` — it logs in with that `secret_id` — and describes the
  `bootroot service add` rerun and `bootroot-remote bootstrap` that are.

### Security

- The bundled step-ca now refuses to issue certificates for any IP address
  and for the control node's own names (`localhost`, `stepca.internal`,
  `openbao.internal`, `responder.internal` and the instance's step-ca,
  OpenBao and responder container names), so a service host holding the
  responder HMAC can no longer obtain a certificate that impersonates
  OpenBao, step-ca or the responder admin API. `bootroot init` writes this
  as `authority.policy` in `ca.json`, replacing any hand-written policy,
  and restarts step-ca; an existing installation receives it on its next
  `bootroot init` re-run.
- Updated `rustls` to 0.23.46 so TLS 1.3 handshakes reject messages that
  cross encryption-level boundaries within the same record, and to address
  RUSTSEC-2026-0346 (`Debug` output of client session values exposing TLS
  secrets), RUSTSEC-2026-0347 (buffered application data sent to the outer
  server after an ECH rejection), RUSTSEC-2026-0348 (Brotli certificate
  decompression allocating up to 1 GiB before authentication) and
  RUSTSEC-2026-0349 (an unauthenticated ServerHello downgrading later
  connections to classical key exchange).
- Bumped `h2` from 0.4.15 to 0.4.16 to address RUSTSEC-2026-0258
  (unbounded buffering of empty HTTP/2 DATA frames, which lets a peer
  drive a connection's memory use without bound).
- `bootroot infra up` no longer recreates the HTTP-01 responder without
  its rendered configuration on a deployment whose HTTP-01 admin bind is
  loopback — the default, and every single-machine install. `init`
  switches the responder from the bundle's `responder.toml.compose` to
  the rendered config through a compose override, and `infra up` applied
  that override only when a non-loopback admin bind was recorded. On
  every other deployment the first `infra up` after `init` therefore put
  the responder back on the bundle's placeholder `hmac_secret`: every
  issuance and renewal failed with `401 Unauthorized: Invalid signature`,
  and the responder accepted registrations signed with the placeholder
  from anything that could reach its admin port — local processes on the
  control node and containers on the compose network. `infra up` now
  applies the override whenever `init` has written it. A deployment
  already in that state is repaired by running `bootroot infra up` once
  with this version; nothing else needs to be done, and agents succeed
  on their next attempt.
- The HTTP-01 responder no longer accepts registrations while its
  `hmac_secret` is the bundled placeholder `CHANGE-ME` (or `change-me`).
  It still starts and serves challenges, but answers every registration
  with `503 Service Unavailable` and logs why. A responder that was
  started or recreated without its rendered configuration — by any
  route, not only the `infra up` one described above — therefore fails
  closed instead of accepting a publicly known secret. A manually
  deployed responder that was actually using the placeholder as its
  secret must be given a real one, and its agents the same value.

## [0.3.0] - 2026-08-17

### Security

- Every file bootroot writes now reaches its final mode before its name
  exists. The mode used to be applied after the bytes had already landed
  at the destination, which left a moment in which a freshly created file
  was readable more widely than intended — the step-ca CA password, the
  OpenBao recovery and unseal keys, the responder HMAC config and each
  `AppRole` `secret_id` among them. The mode is now applied while the
  file is still at the temporary name it is written under, so it holds
  from the first moment the file is visible at all. The modes themselves
  are unchanged: `0644` for the certificates and CA bundle, `0600` for
  the two `init` outputs and for everything inside the secrets tree, and
  for a file that already exists whatever mode it already carries — one
  narrowed by hand, or by a restrictive umask when it was created, stays
  narrowed. A file with no mode of its own — `state.json`, `ca.json`,
  `openbao.hcl`, the compose overrides, `init`'s rollback restore — is
  still created at whatever the process umask gives it, as before.
- A `.env` bootroot creates is now `0600`. `bootroot infra install`
  generates `POSTGRES_PASSWORD` into this file, and it sits in the
  compose directory rather than in the `0700` secrets tree, so on a host
  with a default umask the database password was world-readable. Only
  the create is narrowed: a `.env` that already exists keeps whatever
  mode it carries, so an operator who has widened one deliberately keeps
  that choice across every later write. An install that predates this
  release therefore keeps the mode it was created with, so `chmod 0600`
  its `.env` by hand to narrow a password already on disk. Everything
  that reads the file — `docker compose` and bootroot itself — is
  invoked as root; a reader that does lose access fails loudly at the
  next compose invocation rather than silently, and can be given access
  back with a `chmod`.
- Hardened the `bootroot-agent` fast-poll OpenBao channel (#695):
  - Config validation now rejects a non-loopback plaintext `http://`
    `[openbao].url` unless the operator sets the new
    `[openbao] allow_plaintext_http = true` opt-in; loopback plaintext
    (`localhost`, `127.0.0.0/8`, `[::1]`) and `https://` validate
    unchanged. Both `[openbao]` config writers (`bootroot-remote
    bootstrap` and local `bootroot service add`) upsert the opt-in when
    they write such a URL, and the fast-poll loop logs a startup warning
    that AppRole credentials and delivered secrets cross the network
    unencrypted.
  - The KV `trust` payload is validated for internal consistency before
    anything reaches disk: `ca_bundle_pem` must parse into at least one
    certificate and every `trusted_ca_sha256` fingerprint must match a
    certificate in the bundle. A malformed payload is rejected without
    writing the CA bundle file or `agent.toml` and without advancing the
    seen version, so a corrected control-plane write retries naturally.
  - The fast-poll and `bootroot-remote bootstrap` OpenBao TLS clients now
    pin to `trusted_ca_sha256`; the post-trust-apply client rebuild reads
    the freshly applied pins from `agent.toml` so a CA rotation swaps both
    the anchor and the pins. If those pins cannot be recovered, the rebuild
    fails and rolls the trust version back rather than silently dropping to
    unpinned bundle-anchored trust.
  - OpenBao URL scheme detection (plaintext gate, `https://` CA-bundle
    requirement, and TLS client selection) is now case-insensitive, so a
    mixed-case `HTTP://` / `HTTPS://` URL is classified like its lowercase
    form instead of bypassing the plaintext gate or the pinned TLS path.
  - `OpenBaoClient` HTTP clients now carry a 10s connect and 30s request
    timeout so a stalled endpoint cannot wedge the shared fast-poll loop.
- Bumped `rustls-webpki` from 0.103.10 to 0.103.12 to address
  RUSTSEC-2026-0098 and RUSTSEC-2026-0099 (incorrect name-constraint
  validation for URI and wildcard names).

### Removed

- Removed `scripts/build-docs-pdf.sh`. It was a local fork of the shared
  PDF builder; `docs-theme` 0.3.0 ships that script and the installer
  places it at `docs/theme/build-docs-pdf.sh`, so the manual is now built
  with `./docs/theme/build-docs-pdf.sh en|ko`. The output filenames,
  `site/pdf/bootroot-manual.<locale>.pdf`, are unchanged. (Part of #794)
- Removed the demo `bootroot-agent` container: the root `Dockerfile`, the
  `bootroot-agent` service in `docker-compose.yml`, and its break-glass
  overlay in `docker-compose.test.yml` are gone. The image was the only
  consumer of that Dockerfile and shipped nowhere — `bootroot-agent` runs
  as a host daemon in every supported path, so the preflight suite now
  exercises the shape that ships:
  `scripts/preflight/extra/agent-scenarios.sh` drives the natively built
  binary against the compose stack's published host ports in all 14
  scenarios, and `agent.toml.compose` is retained as that run's config.
  (Closes #708)
- Retired the per-service local OpenBao Agent sidecar and the local
  Docker-sidecar run model for `bootroot-agent`. `bootroot service add
  --delivery-mode local-file` no longer generates per-service OpenBao
  Agent artifacts (`agent.hcl` / `.ctmpl` templates / token sink) or
  relies on `bootroot-openbao-agent-<service>` containers, and the
  `bootroot service openbao-sidecar start|refresh` subcommands (plus
  the deprecated `service agent` alias) are gone. The `service add
  --deploy-type` and `--container-name` flags are removed together with
  the `deploy_type` / `container_name` fields in `state.json` — there
  is no per-service Docker deployment variant left to select. The infra
  OpenBao Agents provisioned by `bootroot init` (`openbao-agent-stepca`,
  `openbao-agent-responder`) are unchanged. (Closes #691)
- Dropped the now-dead OpenBao Agent sidecar artifacts that
  `bootroot-remote bootstrap` generated for `remote-bootstrap` services
  (`agent.hcl`, `agent.toml.ctmpl`, `ca-bundle.pem.ctmpl`, and the token
  sink), together with the `openbao_agent_config_path` /
  `openbao_agent_template_path` / `openbao_agent_token_path` fields on the
  bootstrap artifact. Because the remote agent now self-authenticates and
  renders trust via its fast-poll loop, these artifacts are superseded.
  Per the artifact `schema_version` contract, removing fields is breaking:
  `schema_version` is bumped from `3` to `4` and `bootroot-remote` now
  accepts the `1..=4` range. The local-file `.ctmpl` rendering was
  subsequently removed as well (see the #691 entry above).
- Removed ACME EAB auto-issuance and bootroot-side enforcement because
  the bundled OSS step-ca does not support EAB (EAB is a commercial
  Smallstep-only feature). The `bootroot rotate eab` subcommand, the
  `--enable eab-auto` flag on `bootroot init`, the auto-created empty
  EAB KV entries written during `service add`, and the mandatory EAB
  check in `bootroot-remote bootstrap` are gone. The operator-provided
  pass-through is kept: `--eab-kid` / `--eab-hmac` on `bootroot init`,
  `--eab-file-path` on `bootroot-remote bootstrap`, and `--eab-kid` /
  `--eab-hmac` / `--eab-file` on `bootroot-agent`. When credentials are
  present they are forwarded to the ACME `newAccount` request (RFC
  8555); when absent the `eab` apply step reports `applied` if a stale
  `eab.json` from a prior bootstrap had to be removed and `skipped`
  when no file existed to begin with. A present-but-malformed EAB KV
  entry (e.g., a non-string `kid` or `hmac`) fails the bootstrap
  loudly rather than being silently demoted to "absent".
  Missing-entry detection is narrow: only a `404 Not Found`
  from OpenBao is treated as "no EAB configured" via the new
  `OpenBaoClient::try_read_kv`. Transport errors, 5xx responses, and
  other unexpected failures still surface as bootstrap failures so a
  transient OpenBao outage cannot silently demote EAB to `skipped`.
  The narrow semantics also apply to `bootroot service add` when it
  reads the control-node EAB entry, so a transient OpenBao outage
  cannot silently strip EAB from a newly added service. When the KV
  entry is absent, `bootroot-remote bootstrap` also removes any
  stale `eab.json` left on the target host, preventing
  `bootroot-agent --eab-file` from forwarding credentials the
  operator has since cleared. The `--stepca-url` flag on `bootroot
  init` is also gone: it only fed the deleted auto-issuance code
  path and had no other consumer. (Closes #550)
- Removed `--secret-id-num-uses` from `bootroot service add` and from
  `rotate approle-secret-id` policy state. Service SecretIDs are now
  always issued with unlimited uses (`num_uses = 0`). The lower-level
  OpenBao client still supports bounded-use SecretIDs for non-service
  workflows.

### Fixed

- Two of the daemon's own loops writing the CA bundle at the same moment
  can no longer lose one of them. Up to three profiles issue
  concurrently by default, and each publication reads
  `[trust] ca_bundle_path`, merges its issued chain into it and writes
  the result back; the fast-poll loop replaces the same file wholesale
  when a trust update arrives. Nothing serialised them, so a merge
  computed from bytes another writer had already replaced overwrote that
  writer's anchor, leaving the host serving and validating against a
  bundle missing a CA it had been told to trust, with nothing recording
  that it went missing. Every in-process writer now holds one lock per
  bundle path across its whole read-merge-write span. Hosts are
  otherwise unaffected: the file's contents, mode and owner are what
  they were, and a writer waits only for another writer of the same
  bundle.
- Prometheus can now scrape step-ca. The bundled monitoring stack has
  always declared a `step-ca` scrape target, but step-ca serves metrics
  only when its `ca.json` carries a top-level `metricsAddress`, nothing
  wrote that key, and the pinned image accepts the address through no
  command-line flag and no environment variable — so the declared target
  was permanently down. `bootroot init` now writes the address the
  existing scrape job already points at, `:9102`, into both
  `secrets/config/ca.json` and the OpenBao Agent template that file is
  re-rendered from, so the listener survives the sidecar's next render.
  An existing installation gains the working target by running
  `bootroot init` again: the setting is added in place, without
  re-running `step ca init` and without replacing the root or
  intermediate CA material. The metrics port remains exposed to the
  Compose network only and is still not published to the host, so the
  endpoint — which carries no authentication, step-ca offering none for
  it — stays reachable to the services on that network and to nothing
  else.
- Fixed the files bootroot writes being published by truncating the
  destination and writing over it, so a crash or a concurrent reader
  could see a half-written file at a name that is supposed to hold a
  complete one. Each is now written to a temporary file in the same
  directory and renamed into place, so a reader sees either the previous
  file or the whole new one: `state.json`, the issued certificate files
  and the CA bundle, the `--summary-json` and `--root-token-output`
  destinations, `agent.toml`, `.env`, `ca.json` and its OpenBao Agent
  template, `openbao.hcl`, the HTTP-01 responder config and template,
  the OpenBao Agent configs and their `AppRole` credentials, the
  generated compose overrides, the OpenBao unseal-keys file, the ACME
  EAB credentials file, and the remote bootstrap artifact. Files the
  run must read back to resume flush the directory too, so the published
  name survives a power loss and not merely a clean replacement —
  `state.json`, `.env`, `agent.toml`, the two `init` outputs, and every
  credential file the stack logs in with, which takes an operator or
  another rotation to put back rather than the next write. Files that
  are regenerated on their own — a certificate, a rendered `ca.json`, a
  compose override — do not pay for that flush, because a crash that
  loses one costs a rewrite rather than an outage.
- Fixed a `--summary-json` or `--root-token-output` destination whose
  symlink chain loops back on itself being accepted by the preflight and
  failing at the write, once `reinit` had already wiped OpenBao. It is
  refused before the wipe now.
- Fixed `bootroot init` treating a closed stdin as an answer. Every
  `init` prompt read the terminating EOF as an empty line, so a run
  whose piped answer sequence ran out answered the rest of its prompts
  itself: the EAB credential prompt re-prompted forever (over five
  gigabytes of output in one observed run, ending only when the process
  was killed), and the remaining prompts took an empty string —
  silently skipping EAB registration, declining to save freshly
  generated unseal keys, or accepting a default nobody chose. A prompt
  with no input left now fails the run with "no input available (stdin
  reached EOF / not a terminal)". Pressing Enter is unchanged: a blank
  line still means the empty answer, the offered default, or "no".
  Where the unseal-key save prompt is the one that runs out, the keys
  are still echoed in cleartext before the run fails, so a partial init
  cannot leave them recorded nowhere. The confirmations in
  `bootroot clean` and `bootroot reinit` now report the same error
  instead of quietly declining; both still decline to act.
- Fixed the published manual having no styling at all. The theme was
  installed into a dot-prefixed directory under `docs/`, and MkDocs
  excludes every dot-prefixed path inside `docs_dir` from the build, so
  nothing under it ever reached
  `site/` and both `extra_css` entries returned 404 from
  <https://aicers.github.io/bootroot/>. `mkdocs build --strict` does not
  validate that `extra_css` resolves, so CI stayed green throughout. The
  theme now installs to `docs/theme/`, and `./scripts/check-docs.sh`
  asserts that every stylesheet under `docs/theme/styles/` is present in
  the built `site/` tree, which is the check `--strict` does not perform.
  (Part of #794)
- Fixed four Korean in-page links that pointed at anchors the previous
  ASCII-stripping slugify produced (`#_3`, `#_4`, `#etchosts`,
  `#secretid-ttl`). The inherited `toc` slugify keeps Unicode, so Korean
  headings now yield anchors that keep their characters; the four links
  were repointed and twelve links that were already written against
  Korean anchors — and had been broken all along — now resolve.
  (Part of #794)
- Fixed the two OpenBao Agent sidecars never authenticating on an
  install that moved its published OpenBao port. The agents reach
  OpenBao by container name on the compose network, and the address they
  were given carried over the port from the URL bootroot was handed —
  which is the *host's* view. `--openbao-host-port` moves that publish
  while the container side stays 8200, so the sidecars dialled
  `<instance>-openbao:<host port>`, where nothing listens, and looped on
  `connection refused` without ever rendering a template. The in-network
  address now always uses the container port. Every co-located install
  hit this, since a second instance on one host cannot keep the default
  publish. An external (non-compose) OpenBao URL is still passed through
  verbatim, port included.
- Fixed `bootroot rotate infra-cert` failing with `open
  /output/server.key: permission denied` on a deployment whose
  `secrets/` directory changed owner after `init` (#739). The OpenBao
  TLS certificate is written by a `step` container that runs as the
  owner of `secrets/`, but its output directory `openbao/tls` is a
  *sibling* of `secrets/`, not a child: it keeps the uid the host
  bootroot process created it with, and its files keep the uid the
  container wrote them as. The secrets-ownership sweep mounts only
  `secrets/`, so nothing moved `openbao/tls` when an operator or an
  external installer re-owned the secrets tree — the supported shape
  that lets the OpenBao Agent sidecars run under a different uid. The
  next re-issuance then ran as the new uid against a directory and files
  still owned by the old one and could neither replace `server.key` nor
  write into the directory. `issue_openbao_tls_cert` now chowns
  `openbao/tls` recursively to the same `uid:gid` it resolves from
  `secrets/` for `--user`, in a one-shot root container that mounts only
  that directory and passes `--no-dereference` so the chown can never
  follow a symlink out of it. The container reuses the
  `smallstep/step-ca:0.30.2` image the certificate write already runs, so
  no new image or pull is introduced, and the chown is a no-op when
  ownership is already correct. Both `init` and `rotate infra-cert`
  reach the same code path, so a first issuance on a root-owned tree
  behaves exactly as before. A symlink planted at
  `<compose-dir>/openbao/tls` itself is refused before anything is
  mounted: the bind-mount source is resolved to its final component, so
  a link there would relocate both the root chown and the certificate
  write onto its target, which `--no-dereference` (which only covers
  links found *inside* the mount) cannot prevent.
- Fixed `bootroot init` recording an `https://` OpenBao URL against a
  listener that was still serving plaintext (#737). The OpenBao TLS
  transition rewrote `openbao/openbao.hcl` and then brought the
  container up with a plain `docker compose up -d openbao`. That file is
  bind-mounted, so Compose does not hash its contents and only recreates
  the container when the *compose configuration* changed — which on this
  path meant only when `init` itself was the one adding the
  `openbao-exposed` override. Any caller that applied the override
  first (for example to verify control-plane reachability from another
  host before a destructive one-shot) silently disarmed the reload:
  `up -d` became a no-op, the process kept serving plaintext, and
  `state.json` advanced to `https://` regardless, so the next command
  died on AppRole login with `received corrupt message of type
  InvalidContentType`. The static `validate_openbao_tls` check could not
  catch it — the HCL and the certificate on disk were both correct; the
  running process was what was stale.
  - The bring-up now passes `--force-recreate`, so the freshly written
    `openbao.hcl` and the freshly issued certificate are always what the
    process loads. Both the base compose file and the `openbao-exposed`
    override stay applied, so the published bind address is unchanged.
    The same no-op also meant that re-running `init` to re-issue the
    listener certificate with new SANs left the old certificate being
    served; that is fixed by the same change.
  - `state.openbao_url` advances to the HTTPS URL only after the live
    listener has answered an OpenBao API request over TLS at exactly
    that URL, using a client anchored on the local step-ca root and
    intermediate bundles (verification is never disabled). A listener
    still answering plaintext fails `init` and triggers the existing
    rollback on the pre-TLS plaintext URL.
  - `init` now unseals OpenBao after the recreate instead of returning
    success against a vault no following command can use. `SIGHUP` is
    not an option here: it reloads the certificate of a listener that
    already terminates TLS, it does not turn a plaintext listener into a
    TLS one, so the initial enable needs the process restarted and
    `init` has to own the unseal that follows. Keys come from exactly
    one source — the keys the run already holds, then
    `--openbao-unseal-from-file`, then
    `secrets/openbao/unseal-keys.txt`, then an interactive prompt when
    stdin is a terminal — and a source is skipped only when it is
    absent. A source that is present but unusable is named in the error
    instead of falling through. The availability check runs *before* the
    recreate, so a run that cannot unseal fails without knocking a live
    deployment into a sealed state, and rollback then leaves the running
    container alone. Nothing submits keys when the vault already reports
    itself unsealed.
  - The deferred infra OpenBao Agent compose override is applied only
    after both new gates pass, so the two sidecars never start against a
    plaintext or sealed OpenBao.
  - `scripts/impl/run-reinit-recovery.sh` no longer replays the
    summary's unseal keys by hand after the bootstrap `init`; it asserts
    that the vault is unsealed when `init` returns. A new
    `openbao-tls-no-delta` Docker E2E scenario reproduces the
    already-applied-override precondition and is registered in both the
    `test-docker-e2e-matrix` CI job and
    `scripts/preflight/ci/e2e-matrix.sh`.

- Fixed off-host certificate issuance failing against a step-ca that
  `infra install --stepca-bind` published on a non-loopback address
  (#733). `step ca init` was invoked with a compile-time `--dns`
  constant, so step-ca's own serving certificate carried only
  `localhost`, `bootroot-ca` and `stepca.internal` — never the address
  it was published on. Any consumer that is not on the bootroot host had
  to reach the ACME directory by that address and TLS verification
  failed there (`no alternative certificate subject name matches target
  host name`), a hard stop for every off-host consumer installed through
  the remote-bootstrap path even when the bind, the trust anchor, the
  routing and the HTTP-01 responder were all correct.
  - `bootroot init` now derives step-ca's name set from the recorded
    `stepca_bind_addr` / `stepca_advertise_addr` with the same semantics
    `build_openbao_tls_sans` already applies to the OpenBao listener
    certificate: always the three default names, plus the bind address's
    IP, plus the advertise address's IP when one is recorded. An IPv4
    wildcard bind contributes `127.0.0.1` and an IPv6 wildcard
    contributes `::1` plus `127.0.0.1`; `0.0.0.0`, `::` and `::0` are
    never emitted, and no name appears twice. IP entries land in the
    certificate as `iPAddress` SANs, so `curl --cacert <ca-bundle>
    https://<ip>:9000/acme/acme/directory` verifies without a hostname
    override.
  - On a fresh install the derived set becomes the `step ca init --dns`
    value. On an already-initialized CA — where `step ca init` must not
    re-run — `init` reconciles the top-level `dnsNames` in
    `secrets/config/ca.json` and restarts the step-ca service so it
    re-issues its serving leaf from the updated configuration. The
    rewrite parses and re-serialises the document, so `db`, every
    provisioner entry and any unmodelled key survive untouched, and the
    root and intermediate keys are never rewritten: previously issued
    certificates and distributed CA bundles stay valid.
  - The repair also covers the step-ca OpenBao Agent sidecar, which
    re-renders `ca.json` from `templates/ca.json.ctmpl` every render
    interval and would otherwise put the pre-repair name set straight
    back. `init` stamps the derived names into the regenerated template
    (rather than inheriting whatever `ca.json` holds at that moment,
    which a render may already have clobbered), restarts the sidecar so
    it loads that template, and only then re-asserts the on-disk
    `dnsNames`. Without this the SAN set looked correct for a few
    seconds and step-ca dropped the address SAN again on its next
    restart. The regenerated template and the sidecar restart are
    covered by the same `init` rollback as `ca.json`: a failure in a
    later step restores both files and puts the sidecar back on the
    restored template, so a rolled-back `ca.json` cannot be re-rendered
    into the new name set moments later.
  - Reconciliation works in both directions: with no bind intent
    recorded — including after a loopback reinstall clears a previous
    one — `dnsNames` comes back to exactly `localhost`, `bootroot-ca`
    and `stepca.internal`. A repeat `init` with the same recorded intent
    leaves `ca.json` unchanged and skips the restart.
  - Changing the bind on an installed system therefore requires
    re-running `bootroot init` to take effect; `infra install` only
    records the intent. Documented in the `--stepca-bind` /
    `--stepca-advertise-addr` sections of `docs/{en,ko}/cli.md` and
    `docs/{en,ko}/remote-bootstrap.md`.
- Fixed `bootroot init` failing an otherwise working install when the
  HTTP-01 responder had not finished binding its admin port (#729). The
  responder check fired a single registration request as soon as the
  container reported started and treated any transport failure as
  terminal, so a host slow enough to delay the first bind past that one
  attempt rolled the install back. `--responder-timeout-secs` could not
  absorb the gap: a refused connection fails instantly instead of
  waiting out the per-request timeout, so raising it changed nothing.
  - The check now retries while the responder is unreachable, bounded by
    the new `--responder-ready-timeout-secs` (default `60`, polled every
    500 ms). It answers a different question from
    `--responder-timeout-secs`, which keeps its meaning (how long one
    request may take) and its default of `5`. A value of `0` is
    rejected. The budget bounds the whole wait rather than only the gaps
    between retries: an attempt still in flight when it expires is cut
    off, so a per-request timeout larger than the readiness budget
    cannot stretch the wait past it, and an answer that arrives after
    the deadline is not accepted.
  - A responder that *answers* with a non-success status still fails on
    the first reply, without consuming the readiness budget: that is a
    wrong responder URL or a wrong HMAC, and retrying it would turn an
    instant configuration error into a long hang.
  - Every attempt is signed inside the request, so a readiness budget
    longer than the responder's `max_skew_secs` cannot degrade into a
    spurious skew rejection of a replayed pre-signed request.
  - The two failures are now distinct errors rather than one opaque
    transport string. Budget exhaustion names the endpoint, the elapsed
    wait, and the last transport error — the cause an operator needs to
    tell a slow start from a TLS trust or pin failure on an `https://`
    responder — while a rejection points at the responder URL and the
    HMAC instead. Only `init`'s check waits; `register_http01_token` on
    the ACME issuance path keeps single-shot semantics.
  - A `--responder-url` that cannot be turned into a request at all — no
    scheme, or a scheme the HTTP client does not speak — fails
    immediately as a request-build error. Such a request is reported the
    same way as a refused connection, but it can never be sent, so it
    stays out of the readiness budget instead of being polled for a
    minute.
- Fixed `rotate infra-cert` leaving `OpenBao` sealed by reloading its TLS
  certificate via `SIGHUP` instead of restarting the container (#727).
  The `openbao` infra-cert entry previously reloaded with
  `ContainerRestart` → `docker restart bootroot-openbao`, but under the
  default Shamir seal (in-memory master key, no `seal` stanza) a restart
  always brings the container back **sealed**, and the rotate path never
  unseals — so a `rotate infra-cert --yes` from a cron entry or systemd
  timer silently sealed the vault while exiting 0, stalling AppRole
  logins and certificate issuance until a manual unseal.
  - `bootroot init` now records the `openbao` entry with
    `ContainerSignal { container_name: "bootroot-openbao", signal:
    "SIGHUP" }`, and the rotate path resolves the effective reload
    strategy for known infra-cert keys **in code** rather than trusting
    the stored value, so a host whose `state.json` still records
    `ContainerRestart` is signalled — never restarted — and the entry is
    normalized to the signal strategy on the first run.
  - After signalling, the command verifies the swap took effect: it opens
    an unauthenticated TLS handshake to the state-resident `OpenBao`
    listener (`state.json` → `openbao_url`, never the `--openbao-url`
    override), reads the leaf the listener presents, and compares its
    SHA-256 fingerprint against the certificate file just written. The
    handshake is used solely for this byte comparison — no token, auth
    mode, chain building, or hostname validation. It retries within a
    bounded deadline and fails with distinct, actionable messages when
    the served leaf still differs or the listener cannot be reached, so a
    delivered-but-ignored signal can no longer serve a stale certificate
    silently for up to a year. A present `openbao` entry with a non-`https`
    state URL fails as an internally inconsistent state rather than
    skipping verification. The `bootroot-http01` entry's `SIGHUP` reload
    is unchanged and gains no verification.
- Fixed the two infra `OpenBao` Agents
  (`bootroot-openbao-agent-stepca` / `-responder`) being unable to
  authenticate to a native-TLS `OpenBao` provisioned via
  `infra install --openbao-bind <non-loopback>:8200
  --openbao-tls-required` (#698). The agents were minted before the
  `OpenBao` TLS transition, so their compose override pinned
  `VAULT_ADDR=http://bootroot-openbao:8200` (whose env value overrides the
  agent HCL `vault.address`) and no CA trust was wired — the HCL was built
  with `ca_cert: None` and the override emitted no `VAULT_CACERT`. The
  breakage was latent because both agents render once at init and coast on
  the init-time token; the first forced re-render (`rotate
  responder-hmac`, `rotate stepca-password`, a host reboot, or an agent
  restart after the token TTL) failed AppRole login with `400 Client sent
  an HTTP request to an HTTPS server`, silently stalling certificate
  reissuance/renewal fleet-wide. `init` now generates the infra agents in
  their final TLS form — `https://` `VAULT_ADDR`, HCL `vault { ca_cert }`
  pointing at a provisioned `secrets/certs/ca-bundle.pem` (root +
  intermediate, `0644` so the separate agent container can read the
  bind-mounted leaf-chain) — and defers their `docker compose up` to a
  second phase after the `OpenBao` TLS transition, so the agents never
  start against a still-plaintext listener. That deferred apply runs
  inside the init rollback envelope: if it (or a later step) fails,
  rollback stops and removes the two agent containers and restores
  `state.json`, so a failed TLS init never leaves the agents running with
  a TLS `VAULT_ADDR`/`ca_cert` (or `state.json` pointing at HTTPS) against
  a rolled-back plaintext `OpenBao`. The loopback / no-TLS path is
  unchanged: `http://`, no `VAULT_CACERT`, HCL `ca_cert` absent, single
  phase.
- Fixed `bootroot rotate approle-secret-id` re-owning the service
  `secret_id` file to the rotating CLI user. The rewrite staged a fresh
  `0600` temp file and renamed it over the destination without
  preserving the existing uid/gid, so a root-run scheduled rotation
  replaced an operator-chowned, daemon-readable credential with a
  root-owned file — the non-root `bootroot-agent` host daemon then
  failed its next AppRole re-login and the fast-poll loop stopped
  carrying trust/HMAC/EAB updates. The rewrite now goes through the
  ownership-preserving atomic writer, so operator-applied owner/group
  on `secret_id` survives rotation.
- Fixed `bootroot-remote bootstrap` provisioning a non-unique fast-poll
  `state_path` for distinct services on one host. The auto-provisioned
  basename was a fixed `bootroot-agent-state.json`, so two per-service
  agent configs sharing a directory resolved to the same state file and
  their fast-poll loops raced on one `FastPollState`, each periodically
  reverting the other's progress (version-gating thrash, lost
  reissue-completion tracking). The provisioned basename is now keyed by
  the service name (`bootroot-agent-state-<service_name>.json`), so
  per-service configs in one directory resolve to distinct state files.
  Existing deployments already carry an absolute `state_path`, so a
  bootstrap rerun preserves the old name unchanged — no migration.
  Bootstrap also now warns when two sibling managed configs in the target
  directory resolve to the same absolute `state_path`, covering
  hand-written or legacy configs that the naming change cannot repair on
  its own. Docs describe the supported one-agent-per-service layout and
  note that distinct services cannot share one `[openbao]` config,
  because it holds a single AppRole credential and cross-service KV reads
  return `403` under per-service AppRole policies.
- Fixed the interactive OpenBao root-token prompt spinning in a tight
  infinite loop, printing `OpenBao root token: Value is required`
  without bound, when a command resolved auth through the prompt and
  stdin was not a TTY (closed, piped, or a backgrounded/scheduled
  process with no controlling terminal). `Prompt::prompt_text` now
  treats a `read_line` return of `0` (EOF) as a distinct error instead
  of an empty string, so `prompt_with_validation` unwinds on the first
  EOF rather than re-prompting forever; a blank-but-non-EOF line still
  resolves to the offered default. `resolve_runtime_auth` additionally
  guards the root-token prompt with `stdin().is_terminal()` in the
  `auto` and `root` auth modes, returning a single actionable error
  that names `--root-token` / `--root-token-file` /
  `OPENBAO_ROOT_TOKEN` (and AppRole credentials for `auto`) instead of
  hanging. The `root` mode's "OpenBao root token is required" message
  was upgraded to name those same inputs.
- Fixed `bootroot rotate force-reissue --wait` timing out against
  `remote-bootstrap` services even though the certificate was reissued.
  The remote agent's fast-poll loop applied the reissue correctly but
  its write-back of the `completed_at` / `completed_version` completion
  markers to `{kv_mount}/data/bootroot/services/<service>/reissue` was
  denied, because the service AppRole policy (`build_service_policy`)
  was read-only over the entire service subtree. The control plane
  therefore never observed `completed_version` and blocked until
  `--wait-timeout`, while the agent accumulated `pending_completion_writes`
  retries forever. The policy now grants `create`/`update` (in addition
  to `read`) on exactly the reissue path and keeps the rest of the
  subtree read-only. Because there was previously no code path that
  re-applied a service policy, already-provisioned services would keep
  the old read-only policy indefinitely; the idempotent remote
  `service add` re-run now re-applies `build_service_policy` via
  `write_policy` so pre-existing services pick up the reissue-path write
  grant. The remote lifecycle E2E now exercises the genuine KV
  force-reissue round-trip (a real `rotate force-reissue --wait` against
  a running agent) instead of faking reissue by deleting cert files, so
  the missing permission would now be caught in CI.
- Fixed `bootroot-remote apply-secret-id` failing to connect to an
  OpenBao served over HTTPS with a private CA. The command built its
  client unconditionally with `OpenBaoClient::new` (Mozilla webpki roots
  only) and exposed no CA-bundle flag, so the AppRole login failed at the
  TLS layer on the required non-loopback `--openbao-bind` posture — the
  documented rotated-`secret_id` delivery step was unusable on a TLS
  deployment. It now takes a `--ca-bundle-path` flag and constructs the
  client with the same scheme-aware helper as `bootroot-remote bootstrap`
  and fast-poll: for `https://` it anchors TLS to the supplied private CA
  (erroring fast with a clear, localized message when the flag is absent),
  and `http://` behaviour is unchanged. Point `--ca-bundle-path` at the
  same CA file `bootroot-remote bootstrap` wrote (the agent's
  `[openbao].ca_bundle_path`).
- Fixed the pinned http-01 admin TLS client rejecting a valid
  leaf-only responder certificate. `PinnedCertVerifier` matched the
  `trusted_ca_sha256` pins against the certificates the server
  presented on the wire, but the pins are the root/intermediate CA
  fingerprints while the production responder (`step certificate
  create` without `--bundle`) presents a leaf-only certificate — so
  nothing in the presented chain matched a pin and the handshake was
  rejected, surfacing as "error sending request" on the first agent
  issuance (`POST /admin/http01`). The verifier now restricts its
  webpki trust anchors to the pinned subset of the CA bundle, so a
  successful chain build already proves the leaf chains to a pinned CA
  and the post-verification presented-chain scan is dropped; leaf-only
  servers are accepted while subset-pinning still narrows trust to the
  pinned CAs (a leaf chaining to a non-pinned bundle CA is rejected).
  When no bundle certificate matches a pin the verifier falls back to
  direct-pin-only mode (accepting a directly presented pinned CA
  certificate) instead of building a client that rejects every
  handshake. The same fix covers the ACME (step-ca) and responder-admin
  clients for both local-file and remote-bootstrap agents.
- Fixed `bootroot rotate ca-key` Phase 3 publishing an internally
  inconsistent transitional trust payload. The fingerprint list
  correctly carried both CA generations, but the accompanying
  `ca_bundle_pem` was computed from the live certs — which Phase 2 had
  already replaced with the new generation — so the OpenBao Agent
  sidecars rendered a `ca-bundle.pem` missing the old intermediate that
  the pins still trusted. Any `bootroot verify` run while the rotation
  was in flight (e.g. after a manual `rotate force-reissue` before
  finalization) failed with "CA bundle ... is missing trusted
  fingerprints". Phase 3 now builds the transitional bundle from the
  live certs plus the Phase-1 backups, deduplicated by fingerprint, so
  the bundle covers every pinned fingerprint until Phase 6 finalizes.
  Surfaced by the extended Docker E2E `ca-key-recovery`
  `scenario-3-partial` case, which verifies mid-rotation.
- Fixed `bootroot rotate ca-key` leaving local-file services with stale
  trust pins after finalization. Phase 6 (subtractive trust) wrote the
  final fingerprint list to OpenBao KV but — unlike Phase 3 — never
  restarted the per-service OpenBao Agent sidecars, so a local
  `agent.toml` kept the Phase-3 transitional pins (including the
  retired intermediate) for up to the sidecar's 30-second static-secret
  render interval while `ca-bundle.pem` already held only the new
  generation. `bootroot verify` runs inside that window failed with
  "CA bundle ... is missing trusted fingerprints". Phase 6 now restarts
  the sidecars right after the KV write, exactly as Phase 3 does, so
  pins and bundle converge immediately. Surfaced by the extended Docker
  E2E `infra-lifecycle` and `ca-key-recovery` cases once the #622
  fingerprint check landed.
- Fixed the extended Docker E2E `scale-contention` (baseline harness)
  and `runner-timer` / `runner-cron` (smoke harness) cases failing the
  `bootroot verify` leaf-chain check introduced by #627. Both harnesses
  seed a self-signed workspace leaf and drive a stub `bootroot-agent`,
  so nothing ever re-signed the leaf against the mock OpenBao CA that
  `trust_sync` pins in the bundle. They now persist the mock's
  synthetic CA material under the artifact dir and re-issue each leaf
  from `<service>/current/` before verification, mirroring the
  `refresh_leaves` step the rotation-recovery harness already had.
- Fixed a delivery-mode transition (`local-file` → `remote-bootstrap`
  or the reverse) leaving a duplicate `[[profiles]]` block in
  `agent.toml`. The two code paths wrote their managed profile under
  different marker strings, so an upsert on one path never matched the
  block the other path had written and appended a second one for the
  same service. Each path now strips any block written under the
  opposite path's markers before upserting its own, via the shared
  `strip_foreign_managed_profiles` helper in `trust_bootstrap` (both
  marker pairs now live there as `LOCAL_FILE_PROFILE_MARKERS` /
  `REMOTE_BOOTSTRAP_PROFILE_MARKERS`), making both transition
  directions idempotent on already-deployed hosts. `bootroot service
  remove` also gains a `--strip-config` flag that removes the managed
  profile block from `agent.toml` without deleting the cert/key or the
  per-service secret/config directories, giving operators a
  non-destructive way to clear a stale block during a live transition;
  its strip recognises either path's markers, and `--delete-artifacts`
  implies it. Because that strip has no follow-up re-sync, it removes
  only the service's `[[profiles]]` entry and its marker comments and
  preserves the global `[trust]`/`[openbao]`/`[acme]` tables that
  `toml_edit` floats inside the marker span, so a still-serving host
  keeps the trust and OpenBao config its agent depends on. (Closes #662)
- Fixed `bootroot service openbao-sidecar start` recreating the
  `bootroot-openbao` container as a side effect of starting a sidecar.
  The generated per-service override's `depends_on: openbao` made
  `docker compose ... up -d openbao-agent-<svc>` reconcile the `openbao`
  dependency, and because the command resolves only the base
  `docker-compose.yml`, a stack that published OpenBao through an
  additional operator override (extra ports, networks, etc.) drifted
  from the running container and got recreated — re-sealing a
  shamir-sealed OpenBao and dropping the override-only port bindings.
  `build_compose_up_args` now passes `--no-deps` on the sidecar `up`, so
  only the sidecar starts and the `openbao` container is left untouched
  regardless of which operator overrides published it. `start` already
  presupposes `bootroot-openbao` exists (it `docker inspect`s it for the
  compose project label), so skipping dependency startup is safe.
  `refresh` is unchanged. (Closes #657)
- Fixed the `OpenBao` agent rendering `ca-bundle.pem` at `0600`, which
  broke non-root containerized consumers reading the bind-mounted CA
  bundle (e.g. Node with `NODE_EXTRA_CA_CERTS`) with `EACCES`. The
  bundle is public trust material and is now rendered `0644`, while
  secret-bearing templates (`agent.toml` and its responder HMAC, role/
  secret IDs, tokens) stay `0600`. `build_agent_config` now carries the
  mode per template via a `TemplateSpec { source, destination, perms }`
  struct instead of a hard-coded `perms = "0600"` on every block. The
  same fix applies to the copies `service add` pre-seeds before the
  first template render: both the operator-facing `ca-bundle.pem` next
  to the cert and the Docker sidecar copy now land at `0644` and pick up
  the `--cert-group` gid when a policy is set, by routing through
  `fs_util::write_ca_bundle` instead of the `0600` key-permission
  helper.
- Fixed `bootroot service update --reload-style`/`--cert-group` dropping
  the `[trust]` section of a local-file service's `agent.toml`. Because
  `service add` writes `[trust]` *inside* the `# BEGIN … # END bootroot
  managed profile` markers, the update path's whole-span re-render
  silently deleted it, leaving the agent's ACME client with no
  `trust.ca_bundle_path`. The next renewal then fell back to the system
  trust store and failed against a private (step-ca) CA with
  `UnknownIssuer`. `rerender_local_managed_profile` now snapshots the
  existing `[trust]` table before the block replacement and re-applies it
  with a keyed upsert afterwards. The carry-over is verbatim — the
  rerender path is deliberately offline (no KV handle) — and idempotent:
  a `[trust]` already outside the markers is updated in place rather than
  duplicated, and a config with no `[trust]` keeps none.

- Fixed `bootroot-agent` not detecting a post-`init` trust-anchor
  rotation. Its renewal predicate (`should_renew`) only checked leaf
  expiry, so after `bootroot clean` + `init` regenerated the step-ca
  root + intermediate, a still-time-valid leaf signed by the previous
  intermediate was treated as a no-op. `service add` re-seeded
  `ca-bundle.pem` with the new generation, the pinned fingerprints in
  `agent.toml` also reflected the new generation, but `cert.pem`
  remained signed by the previous intermediate — so every mTLS
  consumer hit `UNABLE_TO_VERIFY_LEAF_SIGNATURE` for the full
  remaining 24h of leaf validity. The two PKI generations share
  Subject/Issuer DN (`O=Bootroot CA, CN=Bootroot CA Root CA` /
  `Intermediate CA`), so name-based comparison cannot tell them apart;
  the new `cert_chain::leaf_chains_to_bundle` discriminates by
  public-key signature instead, walking leaf → issuer → self-signed
  trust anchor inside the bundle. The walk only terminates on a
  self-signed certificate that is actually present in the bundle (a
  self-signature on the leaf alone is not enough), and intermediate
  hops must carry the X.509 cA basic constraint with a matching
  issuer/subject DN — closing the smaller silent-failure surface
  where a self-signed `cert.pem`, or a non-CA bundle entry, could
  have masqueraded as a healthy chain. `should_renew` now invokes
  that walk when
  `[trust].ca_bundle_path` is configured and forces a reissue when the
  walk fails (or when the bundle is missing/unreadable), so the next
  agent tick reissues the leaf and `write_cert_and_key`'s existing
  `ensure_*_parent_dir` calls re-assert the `--cert-group` parent-dir
  policy as a side effect. `bootroot verify` also gained the same
  chain check so the silent-failure surface is closed a second time
  for operators auditing post-rotation state. (Closes #627)
- Fixed `bootroot-agent` overwriting `ca-bundle.pem` with the ACME
  response chain alone, silently dropping the root that `service add`
  had seeded. For a stock step-ca deployment the ACME chain contains
  only the intermediate, so the post-issuance bundle no longer
  terminated at a self-signed anchor and default-config TLS clients
  (Node `tls.connect`, `openssl verify` without `-partial_chain`) failed
  with `unable to get issuer certificate` even though `service add`,
  `bootroot verify`, and `bootroot status` all reported green. The
  agent now reads the existing bundle, keeps every block whose DER
  SHA-256 is listed in `[trust].trusted_ca_sha256` (filtering out junk
  from prior misconfigurations), unions it with the new ACME chain
  deduped by fingerprint, and writes the merged result. The test
  helper goes through the same `write_merged_ca_bundle` path as the
  production code, so the chain-only write cannot be reintroduced in
  only one of them. The merge step also fails closed when the existing
  bundle cannot be read (permissions, ACL drift, or any I/O error other
  than `NotFound`), so a bundle the agent could not inspect is never
  silently overwritten with only the ACME chain. `bootroot verify` now
  also fails when any fingerprint in `trusted_ca_sha256` is absent from
  `ca_bundle_path`, closing the silent-failure surface so the
  truncation cannot recur unobserved. (Closes #622)
- Fixed `bootroot rotate ca-key` phase 5 listing every `local-file`
  service in its "Consumer reload/restart required" hint regardless of
  whether the rotation actually wiped and signaled the service. On a
  resumed or retried rotation, or after a partial manual migration,
  services whose cert was already issued by the new intermediate take
  the skip-migrated branch and are never re-signaled — but they still
  appeared in the printed hint, so an operator following it would
  restart consumers that did not need restarting, churning live
  traffic and eroding trust in the hint. The hint is now built from
  the services actually processed in the reissue loop, so the
  skip-migrated branch no longer contributes. (Closes #619)
- Fixed `bootroot-agent` burning its renewal retry budget against a
  transient `agent.toml` race. The retry loop introduced by #303
  re-reads `agent.toml` on every ACME attempt; if a concurrent
  `bootroot service add` or `OpenBao` Agent sidecar render was mid-write
  on that file, the reader could observe a truncated file or one that
  did not yet contain the named profile, and the daemon would fail the
  attempt with `Profile '<name>' not found in reloaded config` —
  exhausting the retry budget against a microsecond-scale file race
  rather than real ACME work. Two changes close the window:
  `apply_local_service_configs` now writes `agent.toml` via a
  same-directory temp file + atomic `rename(2)` through the new
  `fs_util::atomic_write` helper, so a concurrent reader sees either
  the previous file or the fully written new one; and on the consumer
  side, `bootroot-agent`'s retry path falls back to the previously
  loaded in-memory profile (logging at WARN) when the reload itself
  fails or the named profile is absent from the reloaded file, instead
  of failing the attempt. When the reload lands on a coherent file
  the original #303 intent is preserved — freshly-rendered KV values
  still win. Note that the separate "agent stops logging after retry
  exhaustion" diagnostic flagged in the issue is unrelated to this
  retry path and is tracked separately. (Closes #613)
- Fixed `bootroot reinit` failing immediately with
  `could not derive compose project name from` followed by a trailing
  empty string whenever `--compose-file` was left at its default relative
  `docker-compose.yml`. `Path::parent` returns `Some("")` — not `None` —
  for a relative path without a directory component, so the
  `compose_file.parent().unwrap_or(Path::new("."))` shape used by
  `reinit`, `clean --openbao-only`, the init orchestrator's `.env`
  loader and DB-password rotation, and `rotate infra-cert` all fed an
  empty path into downstream `canonicalize` / `file_name` / `.join`
  consumers. That broke the curated recovery path documented for
  partial-init failures and forced operators into the destructive
  `clean --openbao-only` + `infra install` + `init` escape hatch. The
  derivation is now funnelled through a single
  `commands::compose_file::compose_file_dir` helper that normalises the
  empty-parent case to `"."`. (Closes #611)
- Fixed `bootroot-agent` writing `ca-bundle.pem` without honoring the
  `--cert-group` policy and without re-asserting a readable mode on
  rotation. The agent now always writes the CA bundle at `0o644` and,
  when `--cert-group <gid>` is configured, `chgrp`s the bundle to the
  policy's gid on every issuance and rotation — the same treatment
  already applied to `<svc>-cert.pem` and `<svc>-key.pem`. Re-asserting
  the mode on every write also undoes any stricter mode left behind by
  an earlier writer, notably `bootroot-remote bootstrap`'s
  `write_secret_file` path which creates the bundle at `0o600`; without
  this fix, rotation overwrote the bytes but never widened the mode, so
  containerized mTLS clients hit `EACCES` on `ca-bundle.pem` at request
  time even though bring-up reported success. `0o644` is safe because
  the bundle is public trust material (issuer/CA chain PEM only, never
  private keys) — the new `CA_BUNDLE_FILE_MODE` constant documents this
  invariant. (Closes #608)
- Fixed `bootroot service add` bailing with `Parent directory not found`
  when the parent of `--agent-config`, `--cert-path`, or `--key-path`
  did not already exist. `service add` is the authoritative writer for
  those files, so requiring an out-of-band `mkdir -p` chain in sync
  with the flag values was gratuitous and was the typical first-time
  failure mode on a cold rebuild. The resolve-side gate now only
  applies to read-only inputs (`must_exist=true`); the agent-config
  parent is created at the write boundary in `local_config.rs` via
  `create_dir_all`, while cert/key parents continue to be created by
  `fs_util::write_cert_and_key` under the existing `cert_group`
  permission policy (so a `--cert-group` 0750 key parent is not
  flattened to 0755). `create_dir_all` leaves pre-existing components
  untouched, so an operator-tightened directory mode is preserved.
  `--dry-run` / `--print-only` remain side-effect-free because
  resolution does not touch the filesystem. (Closes #607)
- Fixed `bootroot init`'s second pass (the one `reinit` runs after wiping
  OpenBao) recreating the OpenBao container without its
  `openbao-exposed` compose override and dropping the non-loopback
  host-port publish mid-flow. `apply_openbao_agent_compose_override`,
  `apply_responder_compose_override`, and the inline
  responder TLS compose-up all invoked `docker compose up -d` without
  `--no-deps`, so compose re-evaluated the openbao dependency against
  a merged config that lacked the exposed override and recreated the
  container to the loopback bind. The next KV call (e.g.
  `write_ca_trust_fingerprints_with_retry`) against
  `https://<bind>:8200` then failed with `Connection refused`, blowing
  up reinit-recovery's scenario A. All three call sites now pass
  `--no-deps`; openbao is left alone, retaining the bind it was
  brought up with by `reinit`'s `infra up` step. (Part of #600)
- Fixed `bootroot reinit`'s `infra up` pass racing the OpenBao listener
  after the volume wipe and bailing with
  `OpenBao init status check failed: Connection refused`. Docker
  reports `bootroot-openbao` as Started before the OpenBao process has
  bound its listener — on the TLS-enabled non-loopback bind exercised
  by reinit-recovery, the listener typically takes several seconds to
  accept connections. `run_infra_up`'s unseal helpers
  (`auto_unseal_openbao` and `maybe_interactive_unseal`) now poll
  `/v1/sys/seal-status` until the API answers before issuing the first
  `is_initialized()` call. The same helpers also resolve the
  `secrets_dir` from `state.json` and build their `OpenBaoClient` via
  `with_local_trust`, so the post-recreate readiness probe runs over
  the same step-ca-anchored trust store as the rest of the reinit
  flow. (Part of #600)
- Fixed `bootroot service add` and `bootroot init`'s second pass (the
  one reinit runs after wiping OpenBao) failing the TLS handshake with
  `UnknownIssuer` against a TLS-enabled OpenBao bind. The CLI's
  `OpenBaoClient` constructor used webpki-roots only, so the step-ca
  private root that signs the OpenBao server cert was not trusted.
  Added `OpenBaoClient::with_local_trust(url, secrets_dir)`, which
  augments the default Mozilla webpki trust store with
  `<secrets_dir>/certs/root_ca.crt` (and
  `<secrets_dir>/certs/intermediate_ca.crt` when present) when the
  URL is `https://...` and the bundle exists, and falls back to the
  default client for HTTP (the pre-TLS loopback path) and for HTTPS
  endpoints with no local bundle (externally-trusted CAs). The local
  PEM is appended to the webpki root store rather than replacing it,
  so an externally-managed (publicly-trusted) HTTPS `OpenBao` URL
  reachable through the same state-backed code path keeps verifying
  against the public CA even after `init` has populated
  `<secrets_dir>/certs/`. The intermediate must be added as a trust
  anchor because the OpenBao TLS server cert is issued by `step
  certificate create` as a single leaf (no chain), so without the
  intermediate in the trust store rustls cannot bridge
  leaf → intermediate → root and the handshake still fails with
  `UnknownIssuer`. Wired into `service add`'s apply, preview, and
  remote-idempotent paths and into the init orchestrator so the
  post-TLS operator surface stops blackholing on the new
  `--openbao-bind` + `--openbao-tls-required` topology the
  reinit-recovery E2E exercises. `bootroot rotate` (every non-
  `infra-cert` subcommand) and `bootroot status` now go through the
  same constructor — they used `OpenBaoClient::new` and would have
  failed with `UnknownIssuer` against the same post-reinit topology.
  The reinit-recovery E2E asserts the regression by running
  `bootroot status --openbao-url https://<bind>` after each scenario.
  (Part of #600)
- Fixed `bootroot service add` leaving the per-service OpenBao Agent
  sidecar unable to render its `agent.toml` when no EAB is configured
  (e.g., `bootroot init --no-eab`, bundled OSS step-ca). The sidecar
  template references `secret/data/bootroot/services/<svc>/eab`, and
  consul-template treats a missing secret as a transient error and
  retries indefinitely (~64s with backoff), preventing the first
  render. `service add` now always writes the per-service EAB path,
  with empty `kid` / `hmac` when no global EAB is configured; the
  template's `{{ if .Data.data.kid }}` guard skips the `[eab]` block
  on empty kid so no garbage propagates to ACME. This mirrors the
  recovery path provided by `bootroot rotate eab-clear`. (Part of
  #588)
- Fixed `bootroot service agent start` failing with
  `network bootroot_default declared as external, but could not be
  found` from any working directory whose name is not `bootroot` (or
  any deployment with a non-default `COMPOSE_PROJECT_NAME`). The
  command no longer hardcodes `-p bootroot` and `bootroot_default`;
  instead it discovers the docker compose project at runtime from the
  `bootroot-openbao` container's `com.docker.compose.project` label
  and derives the default network name as `<project>_default`. A new
  `--openbao-network` flag overrides the network discovery; supplying
  it is mandatory when OpenBao runs outside bootroot's compose file
  (separate host, kubernetes, managed service, etc.). Discovered and
  operator-supplied network names are validated against the docker
  network naming rules to prevent override-file injection. The check
  for whether a compose file declares an `openbao:` service now
  inspects the actual top-level service key rather than substring-
  matching the file, so external-OpenBao deployments that mention the
  word `openbao` in container names, hostnames, secret names, image
  tags, or volume paths are routed through the external branch.
  (Closes #577)
- Fixed `bootroot rotate` (responder-hmac, approle-secret-id, db,
  stepca-password) timing out for services registered with
  `--deploy-type daemon --delivery-mode local-file`. `service add` now
  emits sidecar template destinations that point at the host-side
  `agent_config_path` and CA bundle the daemon actually reads, and
  `bootroot service agent start --service-name <name>` now supports
  daemon services by bind-mounting those host directories into the
  sidecar container (`bootroot-openbao-agent-<service>`) that rotate
  signals. The `service add` summary now points daemon + local-file
  operators at `bootroot service agent start`; the host-run
  `bao agent -config=<openbao_agent_hcl_path>` remains available as
  an alternative. (Closes #541)
- Fixed `bootroot rotate ca-key` Phase 5 failing against services
  registered with `--deploy-type docker` and a custom
  `--container-name`. The restart target now reads
  `entry.container_name` from `state.json` rather than assuming a
  hardcoded `bootroot-agent-<service>` prefix, and the `service add`
  docker snippet recommends a long-running daemon container
  (`docker run -d --restart unless-stopped`, without `--oneshot`) so
  `docker restart` is a meaningful signal-renewal action. Services
  that were registered before this fix and created a one-shot sidecar
  (the old `docker run --rm ... --oneshot` snippet) will see a
  dedicated error at rotate time naming the missing container and
  pointing operators at the new long-running snippet; see
  `docs/en/operations.md` for migration steps. The pre-flight
  `docker container inspect` captures stderr and only maps the
  specific "No such container/object" response to the migration
  hint; other inspect failures (e.g. daemon unreachable, permission
  denied) surface verbatim as `docker command failed: …` so the
  real problem is not masked. If the actual `docker restart` itself
  fails after the inspect succeeds, the error now names the real
  container (e.g. `docker restart my-nginx failed with status: …`)
  instead of the removed hardcoded `bootroot-agent` label, so
  operators can identify the signaled container from the failure
  output. (Closes #552)
- Fixed `bootroot init` storing the host-side PostgreSQL port in the
  step-ca DSN written to OpenBao KV / `ca.json` when
  `POSTGRES_HOST_PORT` differed from `5432`, and fixed `bootroot rotate
  db` and `bootroot verify --db-check` reading that compose-internal
  DSN back verbatim so the host-side command could not resolve
  `postgres:5432`. A single DSN translation layer
  (`bootroot::db::for_compose_runtime` /
  `bootroot::db::for_host_runtime`) now owns the host/port rewrite at
  every step-ca DSN read/write site, and `rotate db` self-heals a
  previously-corrupted stored DSN on the next rotation. `verify
  --db-check` accepts a `--compose-file` flag (defaulting to
  `docker-compose.yml`) so its sibling `.env` can supply
  `POSTGRES_HOST_PORT` for the host-side translation. Only `sslmode`
  is preserved across translation; other query parameters are
  dropped. (Closes #542)
- Fixed `bootroot verify` failing with "No such file or directory" when
  `bootroot-agent` was not on `$PATH`. Verify now resolves the agent
  binary by checking `--agent-binary <path>` first, then the directory
  containing the running `bootroot` executable, and finally `$PATH`.
  When none resolve, the error message names every candidate that was
  tried. (Closes #553)
- Fixed `bootroot rotate openbao-recovery --rotate-unseal-keys` failing
  against OpenBao 2.5.x with `405 Method Not Allowed` /
  `unsupported operation`. The legacy unauthenticated `sys/rekey/*`
  endpoints were deprecated in OpenBao 2.4 and disabled by default in
  2.5 (`disable_unauthed_rekey_endpoints = true`). The unseal-key
  rotation flow now uses the authenticated `POST /sys/rotate/root/init`
  and `POST /sys/rotate/root/update` endpoints (with the `data`-wrapped
  response envelope) and is no longer vulnerable to the
  unauthenticated-cancel attack documented in the upstream deprecation
  notice. (Closes #556)
- Fixed daemon-mode retries silently dropping CLI overrides (`--email`,
  `--ca-url`, `--http-responder-url`, `--http-responder-hmac`). The retry
  path reloaded the config file from disk without re-applying CLI-provided
  values, causing the first attempt to succeed but subsequent attempts to
  revert to file-only defaults.
- Fixed `bootroot service add` (`local-file` mode) generating an agent config
  missing top-level `domain` and `[acme].http_responder_hmac`. The generated
  `agent.toml` is now ready to use without manual editing.
- Fixed `bootroot service add` (`local-file` mode) emitting an `agent.toml.ctmpl`
  that omitted `server` (ACME directory URL), `email`, `[acme].http_responder_url`,
  and the `[acme]` retry/timeout tunables. Operators on non-default topologies
  had to hand-edit the rendered `agent.toml` to add those fields, only to have
  the next KV-driven re-render (e.g. `rotate responder-hmac`) silently overwrite
  the edits. The local-file renderer now delegates to a new shared
  `render_agent_config_baseline` helper in `bootroot::trust_bootstrap`, so the
  fresh template carries every field the remote-bootstrap variant emits and
  re-renders preserve initial configuration instead of falling back to
  `bootroot-agent`'s compiled-in defaults. `bootroot service add` also accepts
  `--agent-email`, `--agent-server`, and `--agent-responder-url` — mirroring the
  escape hatch `bootroot-remote bootstrap` has long provided — so operators on
  step-ca or responder endpoints other than the bundled-compose defaults can
  bake their real topology into the template at service-add time, instead of
  hand-editing the rendered `agent.toml` and watching the next rotation clobber
  those edits. The same flags now also flow into `--delivery-mode
  remote-bootstrap` artifacts (the `agent_email` / `agent_server` /
  `agent_responder_url` fields of `bootstrap.json`), so the remote-bootstrap CLI
  surface no longer silently ignores them and the downstream
  `bootroot-remote bootstrap` run receives the operator's real values instead of
  the localhost compose defaults. The resolved `--agent-email` /
  `--agent-server` / `--agent-responder-url` values are now persisted on the
  `ServiceEntry` in `state.json` and are included in the
  `remote-bootstrap` idempotence comparison, so an idempotent rerun of
  `bootroot service add --delivery-mode remote-bootstrap ...` regenerates
  `bootstrap.json` from the persisted values — a rerun that omits the flag
  no longer silently reverts the artifact to the compose-topology localhost
  default, and a rerun that passes a different value is rejected as a
  duplicate instead of silently drifting the artifact away from the
  stored definition. On the local-file path, the baseline fields and
  `--agent-*` override flags also now apply when `--agent-config`
  points at a pre-existing `agent.toml` that is missing the topology
  fields — previously the existing-file branch read the file verbatim,
  so operators who started from a hand-edited file still got a
  `.ctmpl` that omitted `server` / `http_responder_url` and silently
  ignored the override flags. A new
  `trust_bootstrap::apply_agent_config_baseline_defaults` helper
  backfills only missing baseline keys (via new
  `toml_util::insert_missing_top_level_keys` /
  `insert_missing_section_keys` helpers) so operator-customised values
  in a pre-existing file survive untouched, while explicit
  `--agent-email` / `--agent-server` / `--agent-responder-url` values
  take precedence via a subsequent upsert. `bootroot-remote bootstrap`
  now applies the same baseline backfill and artifact-carried override
  treatment when the remote target already has an `agent.toml`:
  previously its existing-file branch read the file verbatim and only
  upserted `[trust]` / `acme.http_responder_hmac` / the managed
  profile, silently dropping the artifact's `agent_email` /
  `agent_server` / `agent_responder_url` values whenever the remote
  file was missing those keys. The updated renderer inserts any missing
  baseline keys and then upserts the artifact overrides (propagated from
  the upstream `bootroot service add --agent-*` flags), so the re-render
  loop stops reverting to bootroot-agent's compiled-in defaults on
  remote targets too. The `RemoteBootstrapArtifact` fields
  `agent_email` / `agent_server` / `agent_responder_url` are now
  serialized as optional keys (omitted when `bootroot service add` saw
  no `--agent-*` flags), so a downstream `bootroot-remote bootstrap`
  can distinguish "no explicit override" (preserve pre-existing remote
  values, backfill only) from "explicit override" (clobber). Without
  this signal the override path silently clobbered operator-customised
  remote `agent.toml` entries back to the localhost defaults whenever
  the artifact was produced without `--agent-*` flags. (Closes #549)
- Fixed `bootroot init` failing with "Failed to set key file permissions /
  Operation not permitted" when the step-ca compose service (running as
  root) restarted into a freshly created `ca.json` and wrote DB state
  files as root before `fix_secrets_permissions` could run. Init now
  stops the compose step-ca service before bootstrapping and restarts it
  after permissions are fixed and `ca.json` is patched.
- Fixed `bootroot-remote bootstrap` emitting an `agent.hcl` that had
  drifted from the `bootroot service add` (`local-file` mode) variant.
  The remote renderer now delegates to the shared
  `bootroot::openbao::build_agent_config` primitive, so the HCL always
  sets `remove_secret_id_file_after_reading = false` (preventing the
  OpenBao agent from deleting the `secret_id` file on first read and
  breaking subsequent restarts) and always emits both `template` blocks
  — one for `agent.toml.ctmpl` and one for `ca-bundle.pem.ctmpl` — so a
  control-plane CA rotation is picked up on remote hosts instead of
  leaving them pinned to the bootstrap-time bundle. A regression test
  pins the remote renderer output to the shared primitive so future
  option additions on one side cannot silently drop from the other.
  (Closes #547)

### Added

- `scripts/check-docs.sh`, the documentation build gate both workflows and
  `scripts/preflight/ci/check.sh` now run. It verifies the vendored theme
  by re-running the installer — a tree that agrees with `docs/theme.toml`
  and still matches the digest in `docs/theme/.meta` exits without
  touching anything, so a hand-edit or a stale vendored tree fails the
  check instead of producing a silently divergent site — then builds with
  `mkdocs build --strict` and asserts the theme stylesheets reached
  `site/`. It also resolves every `theme/` asset the built HTML and
  stylesheets actually reference, so a dropped wordmark, tab icon or web
  font fails the check rather than 404ing on the deployed site, and it
  requires the built pages to link the full set of installed stylesheets
  — being copied into `site/` is not the same as being loaded, and
  re-declaring `extra_css` in `mkdocs.yml` replaces the inherited list
  rather than extending it, which would otherwise unstyle the site
  without failing anything. `CLAUDE.md` and `AGENTS.md` record the rule
  that a change under `docs/` must pass this. (Part of #794)
- PDF cover text is now configuration rather than code. `mkdocs.yml`
  carries an `extra.pdf` block with `cover_title`, `cover_subtitle`,
  `cover_tagline`, `toc_title`, and `output_basename`, each locale-mapped
  where it differs between English and Korean, and a top-level
  `copyright: Copyright 2026 ClumL Inc.` that serves both the site footer
  and the PDF cover. Each cover also names the theme that rendered it.
  (Part of #794)
- `scripts/impl/run-two-instance-isolation.sh` (driven by
  `tests/docker_e2e_two_instance_isolation.rs`), a real-daemon Docker
  E2E scenario that installs, initialises and verifies two bootroot
  instances on one host and proves they stay independent. The existing
  instance-identity coverage drives a fake `docker` on `PATH` and
  asserts on its argv, which is the wrong level of abstraction for a
  defect that only manifests with two live Compose projects on one
  daemon. The script installs into two compose directories that share a
  basename under different parents — the layout Compose would otherwise
  derive one default project name from — and asserts, individually, that
  A's container IDs and volumes survive B's install and teardown
  (`docker volume inspect` metadata plus a per-run sentinel written into
  each volume, because a recreated volume reappears under the same
  name), that the two instances' container names, volume names and
  `com.docker.compose.project` labels are disjoint, that each instance's
  published OpenBao port belongs to its own `<instance>-openbao`, and
  that `service add` on one instance rewires only that instance's
  HTTP-01 responder aliases — the one cross-instance path that would not
  announce itself as a Docker name conflict, since both responders carry
  the same compose service label by design. It sanitises inherited
  `COMPOSE_PROJECT_NAME` / `BOOTROOT_INSTANCE` and then asserts each
  resolved project, so an ambient value can neither break the run nor
  silently reduce it to a single-instance test. Instance names are
  run-scoped and every teardown and leftover check is driven off those
  exact names, so the script is safe on a host that already has a
  default `bootroot` install. Wired into
  `scripts/preflight/ci/e2e-matrix.sh` and the `test-docker-e2e-matrix`
  CI job. (Closes #747)
- `bootroot infra install --instance-name <name>` gives an install an
  explicit identity and threads it through every `docker compose`
  invocation as `-p <name>`, so two installs on one host stop sharing a
  Compose project — and therefore volumes. Previously neither compose
  file set a top-level `name:` and no invocation passed `-p`, so both
  installs landed in the project Compose derives from the compose
  directory's basename and the second one adopted the first's containers
  and volumes silently. The value is validated (lowercase ASCII letters,
  digits and `-`, starting with a letter or digit, at most 39 characters
  — derived so `<name>-openbao-agent-responder` fits a 63-octet DNS
  label) and recorded as `BOOTROOT_INSTANCE` in the compose directory's
  `.env`. Every other compose-driving command — `status`, `infra up`,
  `init`, `reinit`, `clean`, `ca restart`, `rotate infra-cert`,
  `monitoring up`/`status`/`down` — reads the project back from the
  `.env` beside the compose file it was handed, with no flag of its own
  and regardless of the process working directory. (Closes #745)
- `bootroot init` accepts `--overwrite-password`, `--overwrite-ca-json`,
  `--overwrite-state` and `--confirm-db-provision`, one per confirmation
  in the pre-flight block that previously could only be answered from a
  TTY (#735). Each flag answers exactly its own prompt as if the
  operator had typed `y`; the four are mutually independent, none
  implies another, and passing one whose condition does not hold (an
  overwrite flag for a file that is not there, or
  `--confirm-db-provision` without `--enable db-provision`) is a silent
  no-op rather than an error. Without them nothing changes: the prompts
  still fire and an empty or non-`y` answer still cancels the run, and
  `--reinit-mode` keeps suppressing all four on its own so
  `reinit --yes` stays non-interactive. This unblocks automated
  installs, which previously had to either let `init` cancel — after
  `bootstrap_openbao` had already initialised OpenBao and minted a root
  token — or delete the `state.json` that `infra install --stepca-bind`
  / `--openbao-bind` had written seconds earlier to record the bind
  intent. That intent is what `init` derives step-ca's certificate SANs
  from (#733), so dropping it left the CA serving a certificate without
  the address it is published on and every off-host consumer failing TLS
  hostname verification. Documented in the `init` section of
  `docs/{en,ko}/cli.md`.

- `bootroot infra install` accepts `--openbao-host-port`,
  `--stepca-host-port` and `--http01-admin-host-port`, so the OpenBao,
  step-ca and HTTP-01 responder host-side ports are configurable the way
  `--postgres-host-port` already was (#731). Both compose files now
  publish `127.0.0.1:${OPENBAO_HOST_PORT:-8200}:8200`,
  `127.0.0.1:${STEPCA_HOST_PORT:-9000}:9000` and
  `127.0.0.1:${HTTP01_ADMIN_HOST_PORT:-8080}:8080`, and each value
  resolves with the precedence Docker Compose itself applies: the flag,
  else the process environment, else `<compose-dir>/.env`, else today's
  default. A supplied flag is upserted into `.env` and injected into the
  `docker compose` subprocesses so it wins over an inherited shell
  variable. The `infra install` port preflight now pre-binds the
  *resolved* ports instead of the literals 8200 / 9000 / 8080, which
  previously refused a second bootroot instance on the host even when
  the caller staged its own compose file, and each remediation message
  names the busy port, the `.env` variable and the flag. Defaults are
  unchanged, publication stays loopback-only, and the `--*-bind` flags
  keep their existing semantics. When the OpenBao host port moves and
  `--openbao-url` is left at its default, `infra install`, `init`,
  `status` and `reinit` follow it automatically (a recorded non-loopback
  OpenBao bind intent still wins during `reinit`); step-ca and HTTP-01
  client URLs are not derived and still need `--responder-url` /
  `--agent-server` / `--agent-responder-url`. Container names in the
  shipped compose files remain fixed.

- `bootroot service add` gained a `--secret-id-path <ABSOLUTE_PATH>`
  override for `local-file` delivery (#722). It relocates the service's
  `secret_id`, its sibling `role_id`, and (when EAB is configured)
  `eab.json` out of the root-owned `<secrets_dir>/services/<svc>/` tree
  and into an operator-provisioned directory owned by the agent account,
  so a co-located non-root `bootroot-agent` can read `role_id`/`eab.json`
  and rewrite `secret_id`. The resolved path is the single source of
  truth persisted to the state entry, and it is threaded through every
  writer and renderer — the origin `secret_id`/`role_id` writes, the
  local `[openbao]` agent config, the `eab.json` provisioner, rotation
  (`rotate approle-secret-id`, including its missing-`role_id` and
  missing-`secret_id` recovery), the preview/print-only/apply summary,
  and `service remove --delete-artifacts` cleanup.
  - The relocated files are chowned to the agent-owning parent directory
    and written mode `0600`. `secret_id`/`role_id` are created
    no-clobber and never follow a final-component symlink; `eab.json`,
    refreshed on every sync, is symlink-safe but legitimately
    overwritten. The operator provisions the (agent-owned) target
    directory beforehand; bootroot never creates, chmods, or chowns it.
  - Rotation recreates a *removed* relocated `secret_id` through the same
    parent-owner writer as its missing-`role_id` recovery, so the fresh
    file lands agent-owned rather than owned by the (root) rotate
    process; an existing relocated `secret_id` is rewritten in place with
    its uid/gid preserved through a symlink-rejecting writer, so a symlink
    planted at the credential path cannot redirect the root write or
    re-own the replacement to a root-owned symlink target.
  - When any `service add` step after the no-clobber override credential
    writes fails before the state entry is saved (a stale pre-existing
    file tripping the no-clobber guard, KV sync, local config/EAB/CA-
    bundle rendering, or the state save itself), the freshly created
    `role_id`/`secret_id` are rolled back, so a retry is never blocked by
    bootroot's own orphaned leftovers left with no `--delete-artifacts`
    path to clean them.
  - The override is rejected with `remote-bootstrap` delivery, when its
    final path component is `role_id` (it would collide with the derived
    sibling), or when it resolves inside `<secrets_dir>` (the non-root
    agent cannot traverse the root-owned tree). The secrets-tree
    containment check is both lexical and symlink-aware: the override's
    already-existing parent directory is canonicalized before comparison,
    so a parent spelled outside the tree but symlinked into it (e.g.
    `/tmp/link -> <secrets_dir>/services/foo`) is rejected rather than
    silently landing the credentials in the root-owned tree. Without the
    flag, behaviour is unchanged: the files land under
    `<secrets_dir>/services/<svc>/`, root-owned `0600`.
- `bootroot infra install` now supports a prebuilt / air-gapped install
  with no source tree and no network at install time (#704):
  - A new `--no-build` flag runs `docker compose up --no-build --pull never`
    instead of the default `--build`, so an already-loaded image is used
    exactly as-is and the command fails loudly when a tagged image is absent,
    never reaching a registry (unlike a plain `up`, which would silently
    build a missing image, or a bare `--no-build`, which would still pull an
    absent image-only service under Compose's default `missing` pull policy).
    The default stays `--build` so the fresh-clone developer experience is
    unchanged. Pair it with the existing `--image-archive-dir` to bring the
    stack up without a source tree or network.
  - A new `docker-compose.deploy.yml` carries no `build:` contexts: every
    service references a prebuilt `image:` tag interpolated from an
    environment variable (`OPENBAO_IMAGE`, `POSTGRES_IMAGE`,
    `BOOTROOT_STEP_CA_IMAGE`, `BOOTROOT_HTTP01_IMAGE`, ...) so an installer
    can pin an exact release tag or a `@sha256:` digest; the bootroot-built
    http01 default is release-pinned instead of `:latest`. The default
    install services need only `openbao/openbao.hcl` and
    `responder.toml.compose` staged alongside it, since `infra install`
    generates `.env` and creates `secrets/` and `certs/` itself.
  - `scripts/validate-deploy-compose.sh` (wired into the CI check job and
    the preflight run) asserts the deploy compose renders with no `build:`
    keys and resolves from a directory staging only those files with no
    source tree present.
  - `scripts/preflight/extra/deploy-no-build-smoke.sh` exercises the real
    `bootroot infra install --compose-file docker-compose.deploy.yml` path
    with `--image-archive-dir <dir> --no-build` from a source-tree-free staging
    directory, loads image archives, and asserts the install never runs
    `docker compose pull` or `up --build`. (Closes #706)
- `bootroot service add` and `bootroot service update` can now register a
  `--reload-style` preset hook **and** a `--post-renew-command` custom hook
  in one invocation, instead of rejecting the combination as mutually
  exclusive. A single mTLS leaf consumed by two processes that each need a
  different refresh action (e.g. a container `docker restart` for an
  in-memory client-cert cache **and** an in-container `nginx -s reload` for
  a TLS server cert) can now refresh both from the same renewal, coupling
  both reloads to the renewal event instead of an out-of-band timer.
  Because clap collapses each flag into its own field, the relative CLI
  position of the two forms is unrecoverable, so the emission order is
  fixed by rule: the **preset entry is written first, then the
  custom-command entry**, both persisted to state and rendered as ordered
  `[[profiles.hooks.post_renew.success]]` blocks in `agent.toml`. Repeating
  a custom command (or a preset) more than once in a single invocation
  remains unsupported. The `bootroot-remote` artifact-ingest path now
  preserves **every** hook from the bootstrap artifact's `post_renew_hooks`
  array in order — previously only the first survived onto the remote
  host's `agent.toml`, silently dropping the second consumer's refresh.
  (Closes #702)
- `bootroot service add` now rejects a `local-file` add whose
  `--agent-config` path is already registered to a different service.
  One `agent.toml` serves exactly one distinct service: the top-level
  `[openbao]` section holds a single AppRole identity, so a second
  service writing the same file would overwrite the first service's
  `role_id`/`secret_id`/`state_path` and break its KV reads under
  per-service AppRole policies. Multiple `[[profiles]]` remain reserved
  for instances of the same service. The guard also inspects the target
  file itself: an `agent.toml` still carrying another service's
  bootroot-managed profile block — typically left by `service remove`
  without `--strip-config` / `--delete-artifacts`, whose entry is no
  longer in `state.json` — is rejected too, since the agent would
  fast-poll the stale profile under the new service's AppRole identity.
  (Part of #691)
- Made the remote `bootroot-agent` fast-poll loop self-sufficient
  (approach C): it now pulls two more things from OpenBao KV on the same
  self-authenticated client that already drives force-reissue. A
  version-gated **trust poll** reads
  `bootroot/services/<service>/trust` and, on a new version, writes the
  new `ca-bundle.pem` (via `write_ca_bundle`, world-readable + cert-group
  policy) and upserts the `agent.toml` `[trust]` pins atomically at
  `0o600`, so a CA/trust rotation propagates without a manual
  re-bootstrap. For an `https://` OpenBao endpoint the loop rebuilds its
  own client from the refreshed bundle and only marks the trust KV version
  applied once that rebuild succeeds — a malformed or unreadable bundle is
  retried on the next tick rather than being recorded as applied and
  stranding the loop on stale roots. A version-gated **`secret_id` poll** reads
  `bootroot/services/<service>/secret_id` and writes the rotated
  credential atomically at `0o600`, so the loop re-authenticates past
  `secret_id_ttl` (default 24h) without a manual `apply-secret-id`. Both
  polls are idempotent in steady state and reuse the KV payload
  validators now shared between `bootroot-remote` and `bootroot-agent`.
  `apply-secret-id` and re-running `bootroot-remote bootstrap` remain the
  recovery paths for an agent that went offline past its
  `secret_id_ttl`.
- Extended the remote `bootroot-agent` fast-poll loop to refresh the
  per-service ACME **EAB** (`bootroot/services/<service>/eab`) from
  OpenBao KV, completing the set of per-service dynamic secrets the loop
  self-heals alongside trust, `secret_id`, and the HTTP responder HMAC.
  Unlike the others, remote EAB does not live in `agent.toml`; its
  canonical representation is the standalone `eab.json` (`--eab-file`)
  plus the in-memory `default_eab`. A version-gated **EAB poll** applies a
  new KV version at most once: a populated `{ "kid", "hmac" }` payload
  rewrites `eab.json` at `0o600` and publishes the value into a shared
  `watch`-backed `default_eab`, while the explicit clear shape
  `{ "kid": "", "hmac": "" }` removes `eab.json` and clears `default_eab`.
  Both the periodic-check and force-reissue renewal paths now read this
  live value, so a running agent's next renewal binds with the new EAB
  (or without one) without a restart or re-bootstrap; the on-disk write
  precedes the in-memory update so a restart reloads a consistent value.
  So that the cleared state is equally durable, `--eab-file` loading now
  treats a configured-but-missing file as open enrollment (no EAB) instead
  of a hard error, matching the absent-file representation both the
  fast-poll clear and `bootroot-remote bootstrap` write; a restart or
  SIGHUP after `rotate eab-clear` therefore loads the same `None` the
  running process already used rather than failing to start.
  Partial or ambiguous payloads (one of `kid`/`hmac` empty) are rejected
  and retried on the next tick rather than recorded as applied. The
  refresh is scoped to the `--eab-file` artifact only: when EAB was pinned
  via explicit `--eab-kid`/`--eab-hmac` CLI values the poll is a no-op and
  never overrides the operator's out-of-band value. `rotate eab-clear` on
  a `remote-bootstrap` service no longer requires a manual re-bootstrap to
  reach the running agent.
- Self-rotation for the rotate AppRole credentials
  (`bootroot-runtime-rotate-role`, `bootroot-infra-rotate-role`). Each
  rotate policy now grants `update` on its own
  `auth/approle/role/<self>/secret-id` path (self only — cross-mint
  stays denied, preserving the #667 separation boundary), and every
  successful `rotate approle-secret-id` invocation re-mints the
  credential it authenticated with as its final step (mint-own-last,
  per invocation), verifies the fresh `secret_id` with a login, and
  atomically replaces the `--approle-secret-id-file` file the
  scheduler reads. The previous `secret_id` is never eagerly revoked,
  so any mid-flight failure self-heals on the next run. Self-minted
  credentials carry `num_uses = 6` (3× the logins enumerated per
  re-mint cycle) and re-apply the operator-supplied CIDR binding
  recorded by the new `--rotate-bound-cidrs` flag on `bootroot init`
  and on the root-token infra provisioning run; a provisioning run
  without the flag keeps the recorded binding and prints it, and the
  new `--clear-rotate-bound-cidrs` flag removes it — the recovery
  path for a recorded CIDR that locks the rotation job out. The
  provisioning run also preserves the `secret_id` TTL recorded at
  `init --secret-id-ttl` instead of resetting the role to the
  default. Inline/env-supplied credentials produce a prominent skip
  warning (no file to replace); root-token runs never self-mint —
  re-minting under root auth is the break-glass recovery path, which
  the operations guide now documents as such (downgraded from the
  interim routine procedure), together with the audit events to alert
  on (`secret_id` mints against the two rotate role paths). Dead-man
  monitoring closes the remaining lockout path: every successful
  invocation records `last_secret_id_rotation` in `state.json` — only
  after the self-mint step, so a failed self-mint cannot suppress the
  warning — and `bootroot status` warns when it is older than half
  the rotate roles' `secret_id` TTL. (Closes #672)
- `bootroot rotate approle-secret-id` gained an `--all-services`
  selector (mutually exclusive with `--service-name` and `--infra`)
  that rotates the `secret_id` of every service registered in
  `state.json` — both `local-file` and `remote-bootstrap` delivery
  modes — in one invocation under the existing
  `bootroot-runtime-rotate-role` credential, so a single scheduled job
  stays in sync with the registry instead of needing one scheduler
  unit per service. The batch continues past per-service failures,
  prints a per-target summary, and exits non-zero if any target
  failed; an empty registry is a no-op success. Infra roles are
  deliberately excluded because they use the separate
  `bootroot-infra-rotate-role` credential (the #667
  privilege-separation boundary); their two `--infra` invocations are
  scheduled alongside the batch. The operations guide now carries
  worked systemd-timer and cron examples that drive the service batch
  plus the two infra invocations from one scheduled job with
  least-privilege file-based credentials, recommends an 8–12h
  interval for the default `24h` TTL (with the smallest-TTL rule when
  per-service overrides are in play), and documents that neither
  rotate credential can mint its own `secret_id`, including the
  interim root-token re-mint procedure until the self-rotation design
  (#672) lands. (Closes #669)
- `bootroot rotate approle-secret-id` gained an `--infra
  <stepca|responder>` selector (mutually exclusive with
  `--service-name`) that rotates the `secret_id` of the infra AppRoles
  consumed by the long-running OpenBao Agent sidecars
  (`bootroot-stepca-role` / `bootroot-responder-role`). The command
  writes the new `secret_id` atomically (mode `0600`) under
  `<secrets_dir>/openbao/<name>/`, backfills a missing `role_id` file,
  restarts the matching `bootroot-openbao-agent-*` container so it
  re-authenticates, and unconditionally verifies the fresh credential
  with an AppRole login. Infra targets authenticate with a new
  dedicated `bootroot-infra-rotate-role` AppRole (policy
  `bootroot-infra-rotate`) created at `bootroot init` alongside the
  existing roles and reported by `bootroot status`; the general
  `bootroot-runtime-rotate` policy deliberately keeps no access to the
  infra role paths because minting an infra `secret_id` would allow
  logging in as the higher-privilege stepca/responder roles.
  Deployments initialized before the new role existed provision it by
  running an `--infra` rotation with the root token, which creates the
  policy and role, records them in `state.json`, and prints the
  operator credential (masked unless `--show-secrets`); the
  provisioning is idempotent (create-or-update on every step, fresh
  operator `secret_id` per run), so a partially failed attempt or a
  lost credential is recovered by re-running with the root token.
  (Closes #667)
- Added `--stepca-bind <IP>:<port>`, `--stepca-bind-wildcard`, and
  `--stepca-advertise-addr <IP>:<port>` to `bootroot infra install`,
  giving step-ca's ACME directory (`:9000`) the same managed,
  state-recorded exposure path that OpenBao (`--openbao-bind`) and the
  HTTP-01 admin API (`--http01-admin-bind`) already have for multi-host
  remote bootstrap. The flag writes a managed compose override to
  `secrets/step-ca/docker-compose.stepca-exposed.yml` and records
  `stepca_bind_addr` (plus `stepca_advertise_addr` for wildcard binds)
  in `state.json`. `bootroot init` applies the stored override while it
  configures step-ca, so the fresh `infra install --stepca-bind` →
  `init` path exposes `:9000` without a separate `infra up`;
  `bootroot infra up` validates and re-applies the override so the
  exposure survives container recreates. Re-running `infra install`
  without the flag clears the intent and removes the override,
  reverting to the default `127.0.0.1:9000` publish. Both
  state-rewrite paths (`init` and `reinit`) preserve the new fields.
  Unlike the other two endpoints there is no TLS acknowledgement flag:
  step-ca's ACME directory always terminates TLS with the step-ca
  certificate, and `GUARDED_SERVICES` is unchanged. The advertise
  address is recorded for operator reference only — `--agent-server` on
  `service add` remains the source of the per-service ACME directory
  URL. The flag manages the bundled step-ca service only: when the
  compose file declares no `step-ca` service, `infra install` rejects
  `--stepca-bind` (mirroring the `--http01-admin-bind` guard) and
  `infra up` skips a stored step-ca override instead of failing.
  (Closes #668)
- `bootroot service add` now validates that
  `--deploy-type=docker --container-name=X` actually points at a
  bootroot-agent before persisting state. The shipped docker-compose
  snippet carries a new identifying label (`bootroot.role=agent`) and
  the service-add check reads that label first via
  `docker inspect --type container`, falling back to a
  `bootroot-agent` substring search in the container's image,
  entrypoint, and cmd. The `--type container` scope prevents an image
  (or other docker object) of the same name from satisfying the check
  — only a real container can, matching what `docker restart` will
  later require at rotation time. Missing label /
  unidentified container / inaccessible `docker inspect` all surface
  as a non-fatal warning telling the operator that the first
  `rotate --wait` will exit 124 if no agent picks up the request, and
  point at the new `--no-validate-agent` flag for legitimate "agent
  container not up yet" / cross-host / pre-existing-deployment cases.
  Independent of the docker check, the same command now rejects
  `--deploy-type=daemon` paired with `--container-name`: that
  combination has no legitimate meaning and previously slipped through
  because `resolve_service_add_args` drops `container_name` to `None`
  for daemon, hiding the operator's typo from the post-resolve
  validator. `--no-validate-agent` scopes only to the docker identity
  check and does not bypass the daemon+container-name reject.
  (Closes #631)
- `bootroot service update` now accepts the same post-renew hook flags
  as `bootroot service add` (`--reload-style`, `--reload-target`, and
  the low-level `--post-renew-command` / `--post-renew-arg` /
  `--post-renew-timeout-secs` / `--post-renew-on-failure`) so a hook
  can be retrofitted on an already-registered service without removing
  and re-adding it. Use `--reload-style none` to clear a previously
  configured hook. For `local-file` services, the managed `agent.toml`
  profile block is re-rendered in place so the new hook takes effect on
  the next agent reload / renewal. For `remote-bootstrap` services,
  `service update` updates `state.json` and prints a warning telling
  the operator to re-emit the bootstrap artifact via
  `bootroot service add` and re-run
  `bootroot-remote bootstrap --artifact <path>` on the remote host so
  the new hook lands in the remote `agent.toml`. `bootroot service add`,
  `bootroot rotate ca-key` (phase 5), and `bootroot rotate force-reissue`
  now print a per-service "Consumer reload/restart required" hint that
  lists each affected service and its post-renew hook status, and points
  services that lack a hook at the new
  `bootroot service update --reload-style ...` one-liner. `bootroot
  reinit` prints a parallel hint reminding the operator to re-register
  each consumer with `--reload-style ...` before the next renewal
  cycle. New `docs/en/operations.md` and
  `docs/en/troubleshooting.md` sections (with Korean parity) document
  the rotation in-FD pitfall — `rotate ca-key` and
  `rotate force-reissue` delete each `local-file` service's cert/key
  pair on disk and signal only the local `bootroot-agent`, so a
  consumer still serving from an open file descriptor silently keeps
  the previous leaf certificate — and provide the canonical
  AKI / SKI diagnostic and the systemd / sighup / docker-restart
  recipes. (Closes #614)
- Docker-backed E2E recovery harness for `bootroot reinit`
  (`scripts/impl/run-reinit-recovery.sh`, driven by
  `tests/docker_e2e_reinit_recovery.rs` and wired into the CI matrix
  and the extended suite). Drives a real partial-init OpenBao stack
  through all three #598 failure modes — stuck after
  `clean --openbao-only`, initialized-OpenBao-without-root-token, and
  rsync-clone stale local state — and asserts the recovery contracts
  after each scenario: step-ca root/intermediate fingerprint unchanged,
  `secrets/password.txt` not overwritten, non-loopback OpenBao bind
  preserved (compose override survives, intent persists in the
  rewritten `state.json`, post-reinit OpenBao listens on the same
  bind), and the rewritten state's service registry is empty. (Closes
  #600, Closes #598)
- `bootroot init` now accepts `--save-unseal-keys` and
  `--no-save-unseal-keys` to non-interactively answer the
  "Save unseal keys to file for automatic unseal? [y/N]" prompt,
  which was the last remaining interactive prompt on the public `init`
  surface. `--save-unseal-keys` writes the freshly generated keys to
  `<secrets_dir>/openbao/unseal-keys.txt` (mode `0600`) without
  prompting; `--no-save-unseal-keys` skips both the on-disk save and
  the cleartext-echo fallback, and requires `--summary-json <path>`
  (enforced at clap parse time) so the keys are captured in the 0600
  summary JSON instead of being lost. The two flags are mutually
  exclusive. When neither flag is set the interactive prompt (default
  `N`) is preserved, so operators see no behavior change. Reinit's
  internal auto-save path (`args.reinit_mode`) is unaffected.
  `bootroot init` also now runs the same `--summary-json` and
  `--root-token-output` preflight that `bootroot reinit` does, before
  any OpenBao work starts, so a bad output destination fails fast
  instead of being discovered post-init with the freshly issued root
  token and unseal keys already minted (recreating the partial-init
  trap `--no-save-unseal-keys` is designed to avoid through the
  summary-json recovery channel). (Closes #603)
- New `bootroot reinit` recovery command that atomically wipes
  OpenBao-owned state and re-runs init while preserving step-ca CA
  material, `password.txt`, PostgreSQL state, operator-authored compose
  overrides, and any recorded non-loopback bind intent. Covers the
  partial-init trap (init failed after OpenBao was initialised), the
  rsync-clone-to-new-host scenario, and the stuck-after-
  `clean --openbao-only` recovery path described in issue #598. With
  `--yes` the entire flow is non-interactive end-to-end: overwrite
  prompts for preserved files are suppressed, the new HTTP-01
  responder HMAC is auto-generated (the previous one lived in the
  wiped OpenBao KV mount), an absent `secrets/password.txt` (rsync-
  clone path or operator-removed) triggers non-interactive step-ca
  password generation under `reinit_mode` so `reinit --yes` never
  stalls on the step-ca password prompt (an existing `password.txt`
  is still preserved verbatim so the encrypted CA material remains
  decryptable; when `password.txt` is absent **but** any file
  `step ca init` writes — `secrets/config/ca.json`,
  `secrets/config/defaults.json`, `secrets/certs/root_ca.crt`,
  `secrets/certs/intermediate_ca.crt`,
  `secrets/secrets/root_ca_key`, or
  `secrets/secrets/intermediate_ca_key` — is still on disk, reinit
  refuses to start before any destructive operation runs. Encrypted
  CA keys are blocking because a freshly generated password cannot
  be silently written into a deployment whose `password.txt` would
  then fail to unlock the preserved CA keys; any other preserved
  `step ca init` write (the `config/` and `certs/` files above) is
  equally blocking even without encrypted key material because the
  second init pass's `step ca init` cannot complete cleanly when
  one of its targets already exists (it generates fresh cert/key
  files and then exits non-zero on TTY-bound overwrite
  confirmation), recreating the partial-init trap after OpenBao
  has already been wiped. The safe fresh-CA rebuild path remains
  open whenever every file `step ca init` writes is absent;
  otherwise the operator restores `password.txt` from a backup or
  removes every preserved step-ca artifact to opt into a clean
  rebuild),
  the EAB registration prompt is skipped, and newly
  generated unseal keys are written automatically to
  `secrets/openbao/unseal-keys.txt` (mode `0600`). The optional
  `--root-token-output <path>` is preflight-validated before any
  destructive operation begins (rejects directories, unwritable
  parents, existing world/group-readable files, and existing files
  that are not writable by the current process such as mode `0400`)
  so a bad path cannot leave the operator with a freshly reinitialised
  OpenBao plus a failed token write; if the post-init write still
  fails for any reason, the summary is printed first and the warning
  surfaces the freshly issued token on stderr in cleartext
  (prefixed with `ROOT_TOKEN=`) so it is not lost. When the
  snapshotted `openbao_bind_addr` is non-loopback and the caller left
  `--openbao-url` at its default, reinit rewrites the second `init`
  pass's client URL to the restored bind (`https://<bind>`) so the
  post-up health check reaches the TLS-enabled OpenBao without
  requiring `--openbao-url` to be re-passed. Reads the preserved
  step-ca runtime DSN from `secrets/config/ca.json` and threads it
  into the second init pass so the freshly reinitialised OpenBao KV
  receives the credentials that still match the preserved PostgreSQL
  state, instead of the dummy `rotated-use-openbao` password sitting
  in `.env` after a previous `init --enable db-provision` run. When
  the preserved `ca.json` runtime DSN is present, `reinit --enable
  db-provision` no longer trips `error_db_provision_conflict`: under
  `reinit_mode` the DSN resolver treats the snapshot-derived DSN as
  authoritative (the PostgreSQL role's password was rotated to it on
  the previous init) and skips the provisioning path so the already-
  good credential is not rotated and broken for the next rotate
  cycle. When `ca.json` is absent (rsync-clone path or a partial-
  init that crashed before `update_ca_json_with_backup` ran),
  `db-provision` behaves as in `init`. When
  the snapshot records a non-default `secrets_dir`, the snapshot
  drives all secrets-tree operations (cleanup, preserved-DSN /
  `password.txt` reads, the second init pass's `--secrets-dir`, and
  the rewritten `state.json.secrets_dir`) so a recovery does not
  silently target the wrong tree when the operator omits
  `--secrets-dir` from the reinit invocation. The pre-confirmation
  plan now echoes the snapshotted intent values themselves (effective
  `secrets_dir`, OpenBao bind/advertise, HTTP-01 admin
  bind/advertise, `infra_certs` count) so the operator can verify the
  recovery target before any destructive op runs.
  Reinit also derives the ACME provisioner name and
  `defaultTLSCertDuration` from the preserved `ca.json` so a deployment
  initialised with `bootroot init --stepca-provisioner <custom>` or a
  custom `--cert-duration` keeps those settings on the second init pass
  instead of either failing
  (`ca.json does not contain an ACME provisioner named "acme"`) or
  being silently snapped back to the default. The
  `--root-token-output` write now creates the destination atomically
  with mode `0600` via `OpenOptionsExt::mode` so a freshly minted root
  token is never observable on disk with the process umask's default
  permissions between create and chmod.
  Rejects any explicit `--openbao-url` value: only the CLI default is
  accepted, so reinit cannot wipe local state and then operate on an
  external endpoint. Legitimate non-loopback recovery is driven by the
  snapshotted `openbao_bind_addr` rewrite above. The `--summary-json`
  destination is also preflight-checked before any destructive
  operation (rejects directories, unwritable existing files, and
  uncreatable/read-only parents), so an unwritable summary path
  cannot recreate the partial-init trap by short-circuiting
  `print_init_summary`, `--root-token-output`, and the automatic
  unseal-key save when the post-init JSON write fails.
  Refuses to run against external/shared OpenBao instances
  (compose-managed local only). A container that exists but is
  missing either compose label
  (`com.docker.compose.project`,
  `com.docker.compose.service`) is rejected explicitly: the scope
  check now distinguishes "container missing" (the stuck-after-
  `clean --openbao-only` recovery path) from "container exists but
  cannot be proven to belong to this work directory's compose
  project" via a separate `docker container inspect` existence
  probe.
  When the `bootroot-openbao` container is absent (typically the
  stuck-after-`clean --openbao-only` recovery path), volume removal
  now honours `COMPOSE_PROJECT_NAME` so the `<env>_openbao-data`
  volume that the follow-up `docker compose up` will recreate is the
  same one reinit wipes. Previously the basename-fallback would have
  removed `<compose-dir-basename>_openbao-data` while `infra up`
  recreated `<env>_openbao-data`, leaving the real env-selected
  volume intact and recreating the initialized-without-root-token
  failure mode this command is meant to recover from. The container
  label (when present) still wins over the env var because it is
  authoritative for what was physically created on disk.
- Added `--cert-group <gid-or-name>` to `bootroot service add` and
  `bootroot service update` so issued service certificates can be
  delivered to non-root containerized clients without operator-side
  `chmod` workarounds. When set, the agent applies a group-readable
  policy on every issuance and rotation: parent directories become
  `0750` (or `0755` for a distinct cert parent), `<svc>-key.pem`
  becomes `0640`, `<svc>-cert.pem` stays at `0644`, and group
  ownership of all four is set to the configured gid. When unset
  (the default), the historical operator-only modes
  (`0700`/`0600`/`0644`) are preserved so existing deployments are
  unchanged. `cert_group_gid` is persisted on `ServiceEntry`,
  rendered into the managed `agent.toml` profile block, threaded
  through the remote-bootstrap artifact as a new optional field
  (no `schema_version` bump — additive change with
  `skip_serializing_if`), and surfaced on `DaemonProfileSettings`,
  so rotation re-asserts the policy instead of silently reverting
  to operator-only.
  `local-file` deployments accept either a numeric gid or a group
  name resolved on the control host; `remote-bootstrap` deployments
  accept numeric form only because the control host's NSS may differ
  from the remote agent host's. `service add` validates that the
  caller can `chown` to the target gid for `local-file` mode so the
  failure surfaces at add-time rather than at the next rotation.
  `service update --cert-group ...` re-renders the local managed
  profile block immediately for `local-file` services, and warns the
  operator to re-emit the bootstrap artifact for `remote-bootstrap`
  services. The local-file re-render runs before `state.json` is
  persisted, and re-runs of the same `--cert-group` value re-trigger
  the re-render — so a previously-failed re-render can be repaired
  by simply re-running the command, without `state.json` ever
  drifting ahead of the on-disk managed profile.
  `--cert-group 0` (root) is rejected at parse time and during
  config validation. `cert_group_gid` is also rejected when it does
  not resolve in the cert-writing host's group database
  (`getgrgid_r`): this orphan-gid case (a numeric gid that exists on
  a different host — e.g. the container's runtime user — but not on
  the host that will actually `chown` the cert/key files) is checked
  at `service add` / `service update` time on the control host for
  `local-file`, at `bootroot-remote bootstrap` time on the remote
  agent host for `remote-bootstrap`, and again at `bootroot-agent`
  config validation, so it surfaces as a loud failure instead of
  passing the kernel `chown` and reappearing as EACCES inside the
  consumer. The key file is written via stage-then-rename
  (sibling temp file created with `O_CREAT|O_EXCL` and `mode=0600`,
  `chown`d, promoted to `0640`, then renamed over the destination)
  so the destination path is never observable at a mode wider than
  the final policy — no umask-derived `0644` window before the
  clamp, and no group-readable window under the operator's primary
  gid before the chown lands. The shared cert/key parent detection
  uses kernel `(dev, ino)` identity rather than textual path
  equality, so spellings like `certs` vs `certs/.` cannot trick
  `ensure_cert_parent_dir` into widening a shared key parent from
  `0750` to `0755`. (Closes #593)
- Added a non-interactive operation surface for CI/scripted rotations
  (Closes #587):
  - `bootroot rotate --yes`/`-y` is now a global flag accepted at any
    position under `rotate` (e.g. `rotate force-reissue --yes` works in
    addition to the original `rotate --yes force-reissue`).
  - `--root-token-file <path>` on every `rotate` subcommand reads the
    OpenBao root token from a file. Resolution order is
    `--root-token-file` > `--root-token` > `OPENBAO_ROOT_TOKEN` env >
    interactive prompt. Combining `--root-token-file` with an explicit
    `--root-token` CLI flag is a parse-time error; the env-vs-flag
    distinction is enforced via clap so an env-injected token does not
    falsely trip the conflict check. The file must not be world-readable
    (`0o644` is rejected with a `chmod 0600` hint); group-readable
    (`0o640`) is permitted for shared CI/operator groups.
  - `bootroot rotate force-reissue --wait` now also covers
    `daemon + local-file` services. It captures the cert serial before
    `delete + signal`, then polls `paths.cert` (serial as the primary
    success signal, mtime as a tiebreaker for the rare same-serial
    reissue case) until the change is observed or `--wait-timeout`
    expires. The polling cadence is shared with the existing
    `remote-bootstrap` path so `--wait-timeout` semantics are identical
    across delivery modes.
  - `--post-renew-arg` on both `bootroot service add` and
    `bootroot-remote bootstrap` now sets `allow_hyphen_values = true`,
    so `--post-renew-arg -HUP` parses without forcing the `=` form.
- `bootroot init --enable db-provision` now grants `CREATE, USAGE` on
  the `public` schema to the role it provisions, closing the PG15+
  step-ca crashloop described in #588 §1 (`permission denied for
  schema public` on first `CREATE TABLE`). Ownership stays with
  `postgres`. The grant runs on every db-provision call (idempotent),
  so re-running `init --enable db-provision` on a stale install where
  the role and DB already exist is now a recovery path. When
  `admin_user == db_user` (the bundled compose topology where
  `POSTGRES_USER` and `--db-user` are both `step`), the post-ALTER
  reconnect uses the freshly-set `db_password` rather than the
  admin DSN's now-stale password — the ALTER changed the admin's own
  password, so the second connection has to follow. (#588)
- `bootroot init` persists the admin DSN it used to provision the
  runtime role/database to a new high-privilege OpenBao KV path
  (`bootroot/stepca/db_admin`). `bootroot rotate db` now reads from
  that path so the operator no longer has to pass `--db-admin-dsn`
  on every rotation; the existing `--db-admin-dsn` flag remains as
  an override for externally-managed admin credentials. `rotate db`
  no longer falls back to `ca.json.db.dataSource`, which holds the
  *runtime* (`stepca`) DSN — using it as an admin DSN was the
  original §2 self-ALTER bug. When neither the flag nor KV is
  available, the command fails fast with a message naming both
  recovery paths. When `admin_user == db_user` (the bundled compose
  topology where `POSTGRES_USER` and `--db-user` are both `step`),
  the persisted admin DSN is rebuilt with the freshly-set
  `db_password` so a later `rotate db` reading from KV does not
  authenticate with the pre-ALTER password. The same rebuild now
  also runs at the end of `rotate db` itself (KV-backed path only):
  after `provision_db_sync` ALTERs the role's password, the
  persisted admin DSN at `bootroot/stepca/db_admin` is rewritten
  with the new credential, preventing a stale-after-first-rotation
  failure on the *next* `rotate db`. The same rebuild also runs at
  the end of `init`'s post-bootstrap `.env` password rotation so
  that the persisted admin DSN reflects the post-rotation password
  before any `rotate db` ever runs; in addition, that rotation now
  resolves the host-side Postgres port from the compose dir's
  `.env`/process env (same precedence Docker Compose uses for the
  `${POSTGRES_HOST_PORT:-5433}` mapping) instead of reusing the
  compose-internal port from `ca.json`, which would otherwise
  silently skip the rotation on the new 5433 default. The
  auto-derived admin DSN built by `init --enable db-provision`
  from compose `.env` (`POSTGRES_USER`/`POSTGRES_PASSWORD`) now
  also follows the same `${POSTGRES_HOST_PORT:-5433}` precedence
  for its port and defaults its host to `127.0.0.1` (the binary
  runs from the host, not inside the compose network). The prior
  `postgres:5432` defaults caused `provision_db_sync` to fail
  before reaching the §1 PG15 schema grant whenever the operator
  did not pass `--db-admin-dsn` on the new 5433-default install
  or set a non-default `--postgres-host-port`. `POSTGRES_HOST` /
  `POSTGRES_PORT` remain explicit overrides for operator-supplied
  topologies. (#588)
- `bootroot init --no-eab` skips the EAB prompt and persists no EAB
  credentials. Recommended for OSS step-ca and CI flows. The
  interactive EAB prompt now validates inputs (non-empty `kid`,
  base64url-decodable `hmac` of at least 16 bytes) and re-prompts
  on failure instead of silently accepting `y` of length 1. (#588)
- `bootroot rotate eab-clear` writes empty `{kid: "", hmac: ""}` to
  every known EAB KV path and refreshes each affected sidecar so the
  templated `agent.toml` drops its `[eab]` block on the next cycle.
  Companion to the now-removed `rotate eab`. Local-file sidecar
  refresh failures are now fatal: the command attempts every
  service's KV write and refresh, then exits non-zero with the list
  of services whose sidecars are still rendering the old EAB so the
  operator does not silently leave §6's stale-render symptom in
  place. (#588)
- `bootroot infra install` runs a TCP bind preflight on every
  host-side port the active compose stack publishes (`postgres`,
  `openbao`, `step-ca`, `bootroot-http01`) before invoking `docker
  compose up`. On collision it aborts with the busy port, a
  best-effort PID/command hint via `lsof`, and the recommended
  remediation, instead of leaving partial containers running after
  one published port fails to bind. The preflight always checks
  the localhost ports because `infra install` invokes `docker
  compose up` against the base compose file only — the
  `--openbao-bind` / `--http01-admin-bind` override files are
  recorded for `infra up` / `init` but are not layered into the
  install-time `up`, so the install-time bind is on `127.0.0.1`
  regardless of any recorded override intent. (#588)
- `bootroot infra install --postgres-host-port <N>` overrides
  `POSTGRES_HOST_PORT` in `.env` *and* in the docker compose
  subprocess environment so scripted bootstraps no longer need an
  out-of-band file edit between commands; without the env override
  Docker Compose's "shell env wins over `.env`" precedence would
  silently publish the inherited port instead of the flag value.
  (#588)
- `bootroot init` detects a partial-init OpenBao state (initialised
  but no usable root token) and emits an actionable diagnostic
  naming the three recovery paths instead of bubbling up the opaque
  `403 permission denied`. (#588)
- `bootroot clean --openbao-only` removes only the `bootroot-openbao`
  container and its volume, leaving every other compose service,
  `secrets/`, `state.json`, and `.env` intact. (#588)
- `bootroot service openbao-sidecar refresh --service-name <name>`
  restarts the per-service `OpenBao` Agent sidecar so consul-template
  re-reads its KV sources after operator-side KV maintenance. (#588)
- `bootroot rotate force-reissue` for `--delivery-mode remote-bootstrap`
  services now publishes a versioned reissue request to OpenBao KV at
  `{kv_mount}/data/bootroot/services/<service>/reissue` with
  `requested_at` and `requester` fields, instead of just printing a hint
  to run `bootroot-remote bootstrap` on the service host. The new
  `--wait` / `--wait-timeout` flags poll `completed_at` on the same KV
  path so the operator can observe end-to-end latency, and `--requester`
  overrides the operator label written into the payload. The `--wait`
  success line also reports the computed end-to-end latency
  (`completed_at - requested_at`, pulled from the KV payload so it
  reflects what was actually committed) in a human-readable form so
  the operator does not have to subtract timestamps manually. Closes
  #548.
- `bootroot-agent` learns a required `[openbao]` section in
  `agent.toml` that drives the fast-poll loop. `bootroot-remote
  bootstrap` now auto-populates the connection fields (`url`,
  `kv_mount`, `role_id_path`, `secret_id_path`, `ca_bundle_path`) on
  every run so the control-plane KV request has a guaranteed consumer
  on every remote-bootstrap host; operator-tuned `fast_poll_interval`
  or `state_path` keys in an existing section are preserved.
  `state_path` is additionally provisioned as an absolute path
  adjacent to `agent.toml` whenever the current value is missing or
  relative, so the fast-poll restart-persistence state does not end up
  at a cwd-relative location under systemd-style supervisors where
  the working directory may change between runs or be unwritable.
  Rerunning `bootroot-remote bootstrap` therefore repairs a legacy
  config whose `state_path` was the in-tree relative default, matching
  the remediation hint that config validation prints. Config validation
  also rejects a cwd-relative `openbao.state_path` (and the now-
  cosmetic in-tree default when no value is set), so the hazard is
  caught whether `state_path` came from an operator-written config or
  from a bootstrap run where `--agent-config-path` was itself relative
  and bootstrap therefore declined to provision a same-cwd state path.
  When
  configured, the agent
  authenticates via AppRole and polls each registered service's reissue
  KV path on `fast_poll_interval` (default `30s`), triggering an
  immediate ACME renewal whenever it observes a KV v2 version newer than
  the one it last applied. After a successful renewal the agent writes
  back `completed_at` / `completed_version` and persists
  `last_reissue_seen_version` per service in `state_path` so requests
  are not re-fired across restarts. When a single host runs multiple
  `[[profiles]]` for the same `service_name`, the fast-poll tick now
  fans the renewal trigger out to every matching profile before
  marking the version consumed, so a service-scoped force-reissue
  rotates every instance instead of only the first profile observed.
  When the fan-out does not finish in one tick (a sibling profile's
  renewal fails), the profiles that already succeeded are recorded as
  per-service `in_flight_renewals` progress in `state_path`; the next
  tick retries only the failed sibling(s) against the same KV version
  and does not force a second renewal on the profiles that already
  ran. When a renewal succeeds but the completion write back to KV
  fails, the agent persists a `pending_completion_writes` entry in
  `state_path` and retries just the write on the next tick — so a
  transient OpenBao outage will not leave `bootroot rotate
  force-reissue --wait` stuck without an acknowledgement after the
  certificate has actually been rotated. `rotate force-reissue` now
  pins its `--wait` comparison on the version returned by the publish
  POST (via the new `OpenBaoClient::write_kv_with_version` helper)
  instead of a follow-up GET, so the agent's own completion write
  cannot advance the metadata version between the two reads and
  strand the waiter. On the agent side, `evaluate_observation` now
  treats any payload carrying `completed_version` as an already-
  serviced request rather than a new one, so the agent's own
  completion ack (which bumps KV metadata from `N` to `N+1` but
  carries `completed_version = N`) cannot be mistaken for an
  operator request and re-trigger a forced renewal on every
  subsequent fast-poll tick. The relogin heuristic that rearms
  `AppRole` login after an auth-related `ReadError` also matches the
  "`OpenBao token is not set`" error the client emits when no login has
  succeeded yet, so a transient startup login failure is retried on the
  next tick instead of leaving fast-poll permanently dead until the
  process restarts. The fast-poll force-reissue and the ordinary
  `check_interval` renewal paths now serialise per profile behind a
  single-flight lock held across both the `should_renew` decision and
  the ACME issuance, so a periodic tick that lands while a forced
  reissue is already in flight re-reads the rotated cert once the lock
  releases and skips the redundant second issuance instead of driving a
  parallel ACME handshake through a spare semaphore permit. Shrinks the
  worst-case force-reissue latency for remote-bootstrap services from
  one `check_interval` (default 1h) to roughly one fast-poll interval.
- Added `--cert-duration` to `bootroot init` (default `24h`) and a new
  `bootroot ca` subcommand group (`ca update`, `ca restart`) for
  configuring step-ca's `defaultTLSCertDuration`. `init` embeds the
  value as a literal into the ACME provisioner's `claims` block in
  `ca.json.ctmpl` so it survives OpenBao Agent render cycles, and
  validates that the value exceeds the daemon's default
  `renew_before` (16h) to avoid flagging every newly issued
  certificate for immediate renewal. `ca update` patches both
  `ca.json.ctmpl` and `ca.json` after initial setup; `ca restart`
  restarts only the `step-ca` compose service so the new value takes
  effect. (Closes #516)
- Added `tests/e2e_multi_host_tls_real_daemon.rs`, a real-daemon-backed
  multi-host TLS E2E suite covering the three scenarios from #521 (happy
  path, system-trust rejection, pin-enforced rejection) against a
  fully-provisioned, TLS-enabled `openbao` daemon in Docker. The RN side
  consumes a production-style `bootstrap.json` artifact that carries a
  response-wrapped `secret_id`, exercising the full unwrap/login/KV/trust
  pull over TLS plus an HTTP-01 admin registration and public challenge
  fetch. Tests skip gracefully on hosts without Docker. CI pre-pulls
  `openbao/openbao:latest` in `test-core`. (Closes #534, part of #507)
- Added automatic HTTP-01 admin API TLS certificate provisioning during
  `bootroot init`. When `--http01-admin-bind` intent is recorded,
  `bootroot init` issues a server certificate via the local step-ca,
  writes `responder.toml` with TLS enabled, and applies the compose
  override in a single restart — the admin API transitions from
  loopback-only/plain-HTTP to non-loopback/TLS atomically. The
  certificate is registered in `StateFile::infra_certs` for automated
  renewal through the rotation pipeline via SIGHUP-based reload.
  (Part of #515)
- Added `agent-docker.hcl` generation to `bootroot service add`
  (local-file mode). The Docker variant uses the Docker-internal
  OpenBao address (`bootroot-openbao:8200`) and container-side paths under
  `/openbao/secrets/`. When TLS is enabled (`https`), the config
  includes a `ca_cert` field pointing to a pre-seeded bootstrap CA
  bundle so the sidecar agent can verify the OpenBao server on first
  startup. The existing `agent.hcl` output is unchanged. (Part of
  #518)
- Added `--openbao-bind <IP>:<port>`, `--openbao-tls-required`,
  `--openbao-bind-wildcard`, and `--openbao-advertise-addr <IP>:<port>`
  flags to `bootroot infra install`. Operators can opt into non-loopback
  OpenBao binding for multi-host deployments.
  `--openbao-tls-required` acknowledges mandatory TLS enforcement;
  `--openbao-bind-wildcard` is required for both IPv4 (`0.0.0.0`) and
  IPv6 (`[::]`) wildcard addresses; `--openbao-advertise-addr` is
  required for wildcard binds to specify a routable address for remote
  bootstrap artifacts. The compose override is first applied by
  `bootroot init` or `infra up` after TLS validation passes. The TLS
  validator parses `tls_cert_file` and `tls_key_file` paths from
  `openbao.hcl` and validates the files OpenBao is actually configured
  to serve (not hardcoded defaults). The compose override is
  scope-checked to reject tampered overrides that expose non-OpenBao
  guarded services. Stored-intent revalidation on `infra up` and
  `bootroot init` is keyed off `StateFile`, not override file
  existence — a missing override with recorded intent is a hard error.
  PostgreSQL stays loopback-only. (Part of #508)
- Added `--artifact <path>` flag to `bootroot-remote bootstrap`. When
  provided, all required fields are loaded from the artifact JSON file,
  avoiding sensitive `wrap_token` exposure in shell command lines and
  `ps` output. Per-field CLI flags still work for backward compatibility.
- Added `wrap_token` and `wrap_expires_at` optional fields to
  `RemoteBootstrapArtifact`. When wrapping is enabled (default),
  `bootroot-remote` unwraps the token via `sys/wrapping/unwrap` to
  obtain `secret_id` before login. Unwrap failures are classified as
  expired (with recovery instructions) or already-unwrapped (flagged as
  a potential security incident).
- Added `schema_version` field (`u32`, currently `2`) to the
  `RemoteBootstrapArtifact` JSON written by
  `bootroot service add --delivery-mode remote-bootstrap`. Downstream
  parsers should check this field before accessing artifact fields.
- Added `ca_bundle_pem` field to `RemoteBootstrapArtifact`, embedding
  the control-plane CA PEM inline. During `bootroot-remote bootstrap`,
  the PEM is written to `ca_bundle_path` before any OpenBao call and
  used as the TLS trust anchor for HTTPS `openbao_url` endpoints.
- Added `OpenBaoClient::with_pem_trust` constructor that anchors TLS
  verification to an in-memory CA bundle with optional SHA-256 pinning,
  integrating the same `PinnedCertVerifier` path used by
  `build_http_client`. `tls::build_http_client_from_pem` now accepts
  an optional `pins` parameter. `OpenBaoClient::with_client` remains
  as an escape hatch for callers needing full `reqwest::Client` control.
- Added remote-bootstrap operator guide (`docs/en/remote-bootstrap.md`,
  `docs/ko/remote-bootstrap.md`) covering transport options (SSH,
  Ansible, cloud-init, systemd-credentials), `secret_id` hygiene,
  network requirements, and the full `RemoteBootstrapArtifact` schema
  reference.
- Added post-renew hook flags to `bootroot service add`. Services can now
  configure a hook to run after successful certificate renewal at
  registration time, removing the need to hand-edit `agent.toml`.
  Two flag styles are supported: presets (`--reload-style systemd
  --reload-target nginx`) and low-level (`--post-renew-command`,
  `--post-renew-arg`, `--post-renew-timeout-secs`,
  `--post-renew-on-failure`). Hook settings are persisted in
  `state.json` and forwarded to `bootroot-remote bootstrap` for
  remote-bootstrap delivery mode.
- Added per-issuance `secret_id` policy flags to `bootroot service add`
  (`--secret-id-ttl`, `--secret-id-wrap-ttl`, `--no-wrap`). Policy
  values are persisted in `state.json` and applied automatically during
  `rotate approle-secret-id`. Re-running `service add` with different
  policy values on an existing service produces an error directing the
  operator to use `bootroot service update`.
- Added `bootroot service update` subcommand for modifying per-service
  `secret_id` policy (`--secret-id-ttl`, `--secret-id-wrap-ttl`,
  `--no-wrap`) without re-running the full `service add` flow. Use
  `"inherit"` to restore role-level defaults. Changes take effect on
  the next `rotate approle-secret-id`.
- Added `--secret-id-ttl` flag to `bootroot init` for setting the
  role-level `secret_id` TTL on AppRole roles created during
  initialization (default `24h`, maximum `168h`). Values above the
  recommended `48h` threshold emit a warning.
- Added automatic HTTP-01 DNS alias registration on `service add`. The
  validation FQDN is registered as a Docker network alias on
  `bootroot-http01` at runtime, removing the need for a hand-written
  `docker-compose.override.yml`. Aliases are replayed automatically by
  `infra up` after container restarts. `service add`'s summary reports
  the outcome: the number of aliases registered, or zero when
  registration was skipped, pointing at the warning that names the
  cause — registration stays best-effort, so a skipped run still
  succeeds.
- Added `bootroot infra install` for zero-config first-time setup:
  generates `.env` with a random PostgreSQL password, creates `secrets/`
  and `certs/` directories, and brings up Docker Compose services.
- Added `bootroot clean` for full teardown (containers, volumes, secrets,
  `.env`).
- Added `--rn-cidrs` flag to `bootroot service add` and
  `bootroot service update` for binding `secret_id` tokens to specific
  client CIDR ranges via `token_bound_cidrs`. When provided, the CIDRs
  are sent to OpenBao during `secret_id` creation and persisted in
  `state.json` for use by `rotate approle-secret-id`. Use
  `--rn-cidrs clear` in `service update` to remove an existing binding.
  Omitting the flag preserves current behavior (no CIDR binding).
- Added automatic OpenBao file audit backend during `bootroot init`.
  The audit device writes to `/openbao/audit/audit.log` inside the
  container (persisted via the `openbao-audit` Docker volume). The
  backend is enabled idempotently via the OpenBao API; re-running
  `init` on an already-audited instance is a no-op.
- Added `bootroot openbao save-unseal-keys` and
  `bootroot openbao delete-unseal-keys` for managing unseal key files
  used by automatic unseal on `infra up`.
- Added "Save unseal keys to file?" interactive prompt at the end of
  `bootroot init`.

### Changed

- Publishing a file by rename installs a fresh inode at the destination,
  so the file at one of those paths is a different inode after every
  write. Anything holding an open file descriptor — a `tail -f`, a
  container that opened the file at start — keeps reading the old
  contents until it reopens the path. A bind mount of a *directory*
  follows the rename; a bind mount of a single *file* does not, and
  needs the container restarted to pick up a new version. Hard links no
  longer track the file: a truncating write reached every link of the
  inode, and a rename installs the new inode at the one name it is
  given, leaving every other link on the old contents. Hard links are
  not supported at a path bootroot writes. Nor do ACLs, extended
  attributes and SELinux contexts survive: they lived on the replaced
  inode, and the staged file is created clean and carries over only the
  permission bits, so a POSIX ACL attached to `state.json` or `.env`
  disappears at the next write and a customized SELinux file label gives
  way to the containing directory's default labeling.
- What gates a write to one of those files moved from the file to its
  directory. A truncating write needed write permission on the *file*; a
  rename needs write permission on the *directory* holding it and none
  on the file. A writable file inside a read-only directory could be
  updated before and now fails while the temporary is being created, and
  a `chmod 444` applied to a bootroot-written path as a write lock no
  longer blocks anything, because the write succeeds by replacing the
  file rather than by opening it. Withdrawing write permission on the
  containing directory, or `chattr +i` on the file, are the boundaries a
  rename still respects.
- A destination pointed elsewhere by a symlink keeps being written
  through that link wherever it names configuration an operator may have
  relocated — `.env`, `ca.json` and its template, `openbao.hcl`, the
  responder and OpenBao Agent configs, the compose overrides,
  `state.json`, and the two `init` outputs — so the link survives the
  write and goes on naming the same file. The `agent.toml` that
  `bootroot-remote bootstrap` writes on a target host is written
  through a link there for the same reason. A link at an issued
  certificate, key or CA bundle path is replaced by the published file
  instead. The OpenBao unseal-keys and ACME EAB files now join the
  credential paths bootroot publishes by rename, as does the control
  node's own `agent.toml`. Relocated `AppRole` `role_id` and `secret_id`
  paths instead reject a final link. Where a link is replaced bootroot
  now emits a `WARN` naming the destination and the file the link
  pointed at, so a replacement is at least recorded rather than silent.
  Of the programs that write these files only `bootroot-agent` installs
  a log subscriber, so only the replacements it makes are displayed; the
  `bootroot` CLI and `bootroot-remote` install none, and a replacement
  either of them makes reaches no recorder at all.
- Adopted `aicers/docs-theme` 0.3.0. The theme is vendored under
  `docs/theme/` and committed rather than git-ignored, so a fresh clone
  builds the manual with no network access and no `gh`;
  `scripts/fetch-theme.sh` is the upstream installer and is now an updater
  run when `docs/theme.toml` changes its pin, not a build prerequisite.
  Both workflows dropped their `Fetch Docs Theme` step accordingly.
  `mkdocs.yml` inherits `docs/theme/mkdocs-base.yml` and keeps only
  site-specific keys — the `theme:` block and the `extra_css:` list are
  gone, since MkDocs replaces lists and scalars wholesale when merging an
  inherited config and redeclaring either would discard what the base
  defines. (Part of #794)
- The manual now renders with the markdown extensions the inherited base
  config enables; bootroot previously declared none. Admonitions,
  footnotes, task lists, content tabs, a `mermaid` fence, and a
  Unicode-aware `toc` slugify are active. Two `!!! note` / `!!! warning`
  blocks in `remote-bootstrap.md` (EN and KO) that had been rendering as
  literal text now render as admonitions, and Korean headings produce
  anchors that keep their characters. (Part of #794)
- Container names, in-network DNS names and certificate SANs now follow
  the recorded install identity instead of being literal `bootroot-*`
  strings, so two installs can actually coexist on one host. Container
  names are global to the Docker daemon, so the `-p` project scoping
  added for #745 did not reach them: a second install with a distinct
  identity still collided on `bootroot-openbao` and the rest. Each
  `container_name:` in `docker-compose.yml` and
  `docker-compose.deploy.yml` is now
  `${BOOTROOT_INSTANCE:-bootroot}-<suffix>`, the generated OpenBao Agent
  override names its two sidecars the same way, and every place bootroot
  addresses one of its own containers by name — `reinit`'s scope check,
  the `rotate` sidecar restarts, the persisted `container_signal` reload
  strategies, `init`'s step-ca sidecar restart — derives the name from
  the same identity. So do the in-network references: the OpenBao Agents'
  `VAULT_ADDR` host, the responder admin URL default, the OpenBao server
  and HTTP-01 admin certificate SANs, and step-ca's `dnsNames` (whose
  `localhost` and `stepca.internal` entries are not container names and
  are unchanged). With `BOOTROOT_INSTANCE` unset or `bootroot`
  everything renders exactly as before, so the `bootroot-*` literals
  across `scripts/`, `tests/`, `docs/` and `monitoring/` still match. An
  install with `--instance-name insight` instead creates
  `insight-openbao`, `insight-postgres`, `insight-ca`, `insight-http01`,
  `insight-prometheus`, `insight-grafana`, `insight-grafana-public`,
  `insight-openbao-agent-stepca` and `insight-openbao-agent-responder`.
  Compose service names, the `bootroot-http01-responder` image tag, the
  `secrets/bootroot-http01/tls` path, the `bootroot-http01` infra-cert
  state key and operator-configured reload hooks are all unchanged.
  (Closes #746)
- Every `docker compose` subprocess bootroot spawns now carries
  `BOOTROOT_INSTANCE=<recorded instance name>` in its child environment.
  Compose reads the invoking process's environment ahead of the project
  directory's `.env`, so without the pin an inherited value would
  silently rename the containers of the install being acted on. The
  argument vector and that environment now travel as one value that
  cannot be spawned without it — including the `docker compose ps`
  readiness probe, `infra install`'s `pull` and `up` alongside their
  host-port overrides, and `monitoring up` alongside
  `GRAFANA_ADMIN_PASSWORD`. The pinned value is always the recorded
  instance, never the Compose project: an exported
  `COMPOSE_PROJECT_NAME` still scopes the project for one invocation
  while the containers keep following the recorded identity.
- `rotate ca` no longer discards the result of its post-phase OpenBao
  Agent restarts. A failed restart now prints a warning naming the
  container and the failure, and the phase still completes and persists.
  Both call sites run after their phase's destructive KV write, and the
  restart only accelerates a convergence the agents reach unaided at the
  next 30-second static-secret render, so a hard error there would
  strand the operator mid-rotation over a self-healing condition.
- Nine operator-facing messages that named a container now render the
  resolved instance's container name. The one that mattered most is the
  `dns_alias` rollback failure, which handed the operator a `docker
  network connect ... bootroot-http01` recovery command naming a
  container that does not exist on a non-default instance.
  `--http01-admin-bind`'s "requires the bootroot-http01 service" error
  names the compose service, not a container, and is unchanged.
- All 25 `docker compose` invocation sites now build their argument
  vector through one shared constructor, which is what emits `-p`; a
  test fails when a compose vector is built anywhere else. `clean` and
  `reinit` no longer derive the project from the `bootroot-openbao`
  container's `com.docker.compose.project` label or from the compose
  directory's basename — both fold onto the shared resolver, whose order
  is `COMPOSE_PROJECT_NAME` from the environment, then
  `--instance-name`, then `BOOTROOT_INSTANCE` from `.env`, then the
  literal `bootroot`. `reinit` still reads the live container's project
  label as the "what is" side of its mismatch check, so that check stays
  a real comparison. An exported `COMPOSE_PROJECT_NAME` still overrides
  the project for a single invocation, is used verbatim without
  instance-name validation, and is never recorded — the E2E harness
  keeps isolating scenarios exactly as before. Only an *exported*
  variable counts: `init` loads the compose directory's `.env` into its
  process environment part-way through, and that load now skips
  `COMPOSE_PROJECT_NAME` so a `.env`-authored value cannot become an
  override for the second half of the run and split one `init` across two
  compose projects. One consequence: a fresh install in a directory not
  named `bootroot` now lands in project `bootroot` rather than the
  normalised basename.
- `dns_alias` now filters the HTTP-01 responder lookup on
  `com.docker.compose.project` as well as the service label, and errors
  instead of taking the first match when more than one container still
  matches. (Closes #745)
- Pinned the `bootroot-http01-responder` builder to
  `rust:1.97.1-slim-bookworm` and dropped the nightly toolchain install.
  The builder previously floated on `rust:slim-bookworm` and then made
  `nightly` the default, so the only Rust binary that ships as a container
  was built by a compiler that changed daily and differed from the stable
  toolchain CI validates. Nothing in the workspace requires nightly. A
  `docker` ecosystem entry covering `/docker/*` was added to
  `.github/dependabot.yml` so the pin is tracked from now on. (Closes #708)
- Unified local and remote secret delivery on the `bootroot-agent`
  fast-poll self-auth loop. `bootroot service add --delivery-mode
  local-file` now writes the same `[openbao]` section into `agent.toml`
  that `bootroot-remote bootstrap` provisions (`url`, `kv_mount`,
  `role_id_path`, `secret_id_path`, `ca_bundle_path`, and an absolute
  service-keyed `state_path` adjacent to `agent.toml`, e.g.
  `bootroot-agent-state-<service>.json`), provisions `eab.json` next to
  the service's `secret_id` (and removes it when KV holds no EAB), and
  prints the daemon run command
  `bootroot-agent --config <agent.toml> --eab-file <eab.json>`. The
  local agent runs only as a hardened non-root systemd host daemon;
  rotation flows (`approle-secret-id`, `responder-hmac`, `eab-clear`,
  CA/trust) propagate to local services through the running agent's
  fast-poll loop with no per-service process restarts, and local
  `rotate force-reissue` keeps its cert-delete + `pkill -HUP` path.
  Containerized consumer applications remain supported: the host daemon
  writes certs to a host directory the app container bind-mounts, and a
  `--reload-style docker-restart --reload-target <container>`
  post-renew hook reloads the container (a hardened non-root unit needs
  `SupplementaryGroups=docker` for that hook — Docker-socket access is
  root-equivalent — or should prefer sighup/systemd/custom-command
  reloads). (#691)
- `bootroot rotate force-reissue --wait` now exits with status `124`
  (the GNU `timeout(1)` convention) when the wait window elapses
  without the agent reporting completion. The previous behaviour was
  to print the timeout message and exit `0`, which made a deferred
  reissue indistinguishable from a successful one for scripted
  callers. The timeout message itself is unchanged. Callers that
  prefer the old "ignore timeout" semantics can re-establish them
  with `|| true`. (Closes #629)
- Added a teardown footer to `bootroot infra --help` pointing operators
  at `bootroot clean` (top-level), plus a `long_about` on `bootroot
  clean --help` describing the full teardown path (compose down with
  auto-discovered openbao-agent/openbao-exposed overrides, removal of
  `secrets/`, `state.json`, `.env`, and prompted `certs/`) so the next
  help page after the footer is no longer a flag-only dead end.
  Bring-up lives under `infra` (`up`, `install`) while teardown is the
  top-level `clean`, so an operator who learned `bootroot infra up`
  would not naturally discover the teardown command by exploring
  `bootroot infra --help`. The footer closes the discoverability gap
  without aliasing `infra down` to `clean` — `docker compose down`
  semantics only touch containers, networks, and volumes, while
  `bootroot clean` additionally wipes `secrets/`, `state.json`, `.env`,
  and (optionally) `certs/`, so an alias would silently turn "stop and
  bring back up later" into "lose every root token, CA material, and
  service cert". (Closes #632)
- The published `PostgreSQL` host port now defaults to **5433**
  (`POSTGRES_HOST_PORT=5433`) so bootroot does not claim the
  conventional 5432 out of the box. The conventional port stays free
  for an application-managed `PostgreSQL` instance. Operators who
  explicitly set `POSTGRES_HOST_PORT=5432` are unaffected; ones who
  relied on the implicit 5432 default will see the published port
  move on the next `infra install`. The internal `postgres:5432`
  container address is unchanged, so step-ca's compose-internal DSN
  is not affected. (#588)
- Renamed `bootroot service agent start` to `bootroot service
  openbao-sidecar start`. The new name resolves two ambiguities in
  the previous spelling: which software ("agent" clashed with the
  unrelated `bootroot-agent` certificate daemon — `openbao` makes the
  identity explicit) and which deployment pattern (`agent` did not
  hint that the command manages only the sidecar variant of the
  OpenBao Agent — `sidecar` makes that explicit and leaves room for
  a future host-daemon subcommand). All docs, examples, and the
  next-steps text emitted by `bootroot service add` now use the new
  name. The previous `bootroot service agent start` form keeps
  working for one release as a hidden deprecated alias that prints a
  warning pointing at the new name; it will be removed in the
  following release. The Docker E2E matrix in
  `.github/workflows/ci.yml` gained a `local-no-hosts-host-daemon`
  arm that re-runs the no-hosts lifecycle with
  `OBA_DEPLOYMENT=host-daemon`, exercising the polling-fallback rotate
  path (`static_secret_render_interval = 30s`) the next-steps text in
  `service add` advertises as the alternative to the managed sidecar.
  `scripts/impl/run-local-lifecycle.sh` also brackets the
  `responder-hmac` rotate with a wall-clock assertion: in sidecar
  mode it must complete below `SIDECAR_ROTATE_LATENCY_LIMIT_SECS`
  (default 25s, well under the 30s polling window) so a regression
  in the active container-restart route would surface here instead
  of being masked by the polling fallback; in host-daemon mode it
  must complete within `HOST_DAEMON_RENDER_TIMEOUT_SECS` (default
  75s) since bootroot has no handle on the operator-managed daemon
  and propagation has to wait for the polling cycle. (Closes #578)
- Changed `bootroot service agent start` to take `--service-name <NAME>`
  instead of a positional `<SERVICE_NAME>` argument, matching the other
  per-service subcommands (`service add`, `service info`, `service update`).
  The positional form is no longer accepted. (Closes #553)
- `bootroot rotate db` now auto-reads the current PostgreSQL admin DSN
  from `ca.json`'s `db.dataSource` field when `--db-admin-dsn` is
  omitted. Previously operators had to copy the DSN out of `ca.json`
  manually because the password in `.env`'s `POSTGRES_PASSWORD` diverges
  from the live credential after `init --enable db-provision`. The flag
  still overrides the discovered value when explicitly provided, and the
  command falls through to the interactive prompt only when `ca.json` is
  absent. A present-but-broken `ca.json` now fails fast instead of
  prompting for a DSN that would likely be wrong. (Closes #517)
- Added rotation cadence guidance to `service add`, `service update`,
  and `init` CLI output. `init` always prints the rotation-cadence
  note; `service add` and `service update` print it when
  `--secret-id-ttl` is set explicitly. Documented the default vs
  recommended TTL model and the rotation cadence rule in the
  operations guide.
- Changed idempotent `bootroot service add` rerun behavior for
  `remote-bootstrap` mode: when wrapping is enabled (the default), a
  rerun now issues a fresh `secret_id` with wrapping and regenerates
  the bootstrap artifact with a new `wrap_token`. Previously the rerun
  only regenerated the artifact without calling OpenBao.
- Changed `bootroot init` to bootstrap step-ca automatically (no manual
  `step ca init` required). DB credentials are read from `.env` when
  available, so `--db-dsn` and `--db-password` are no longer required on
  the command line after `bootroot infra install`.
- Replaced local MkDocs theme assets with shared
  [aicers/docs-theme](https://github.com/aicers/docs-theme) `manual`
  template. Theme version and template are declared in `docs/theme.toml`.

## [0.2.0] - 2026-03-28

### Added

- Added `bootroot rotate ca-key` for intermediate-only CA key rotation
  and `bootroot rotate ca-key --full` for root + intermediate rotation.
  Both modes use an 8-phase idempotent workflow with crash-safe resume
  via `rotation-state.json`.
- Added `bootroot rotate openbao-recovery` for manual OpenBao recovery
  credential rotation (unseal keys and/or root token), including
  operator-confirmed execution and post-rotation continuity coverage.
- Added core Bootroot CLI lifecycle foundations, including infra readiness,
  init/status, service onboarding, verify/rotate flows, and related guardrails.
- Added remote-bootstrap operations via `bootroot-remote` with pull/ack/sync,
  summary JSON handling, retry controls, and schedule templates.
- Added extended E2E workflow separation for heavier scenarios.
- Added Python quality gates with Ruff (format/lint) in CI and docs workflows.

### Changed

- Consolidated duplicate i18n entry templates:
  `infra_entry_*`/`monitoring_entry_*` merged into
  `readiness_entry_*`, and `status_infra_entry_*`/
  `monitoring_status_entry_*` merged into `status_entry_*`.
  No user-visible output changes.

- Changed DB DSN runtime handling to normalize local hosts for compose runtime
  compatibility.
- Changed service onboarding output to clarify Bootroot-managed vs
  operator-managed boundaries and trust-related behavior.
- Changed managed trust bootstrap so `bootroot service add` and
  `bootroot-remote bootstrap` stage the OpenBao-backed CA bundle and
  fingerprints before the first `bootroot-agent` run, instead of relying on
  skipped CA verification during initial issuance.
- Expanded Docker E2E coverage (baseline, rotation recovery, main lifecycle,
  remote lifecycle) and aligned local preflight paths with CI expectations.

### Fixed

- Fixed `parse_db_dsn` silently ignoring `sslmode` when it is
  not the first query parameter in the DSN string.
- Log a warning when an EAB JSON file contains empty `kid` or
  `hmac` fields instead of returning `Ok(None)` silently.
- Preserve original error chains in filesystem helpers
  (`fs_util`) by using `with_context` instead of formatting the
  error into a new string.
- Fix `bootroot rotate stepca-password` failing with TTY allocation error
  when running in non-interactive environments by adding `-f` flag to `step
  crypto change-pass` command
- Bind PostgreSQL to localhost in `docker-compose.yml` so that
  `bootroot rotate db` can connect from the host without exposing the DB
  to external interfaces. Set `POSTGRES_HOST_PORT` if the default port 5432
  conflicts with a local PostgreSQL instance.
- Fixed `bootroot rotate db` failing with SQL syntax error. PostgreSQL's
  `ALTER ROLE ... WITH PASSWORD` and `CREATE ROLE ... WITH PASSWORD` statements
  do not support parameterized queries (`$1`). The password is now properly
  escaped as a string literal.
- Fixed `bootroot rotate db` panic with "Cannot start a runtime from within a
  runtime" error by running the synchronous postgres client on a blocking
  thread via `tokio::task::spawn_blocking`.
- Fixed hosts-mode lifecycle instability and related CI reproducibility issues.
- Fixed and strengthened trust sync and trust verification behavior with
  stronger E2E assertions.

## [0.1.0] - 2026-02-01

### Added

- Initial public release of the bootroot

[0.8.4]: https://github.com/aicers/bootroot/compare/0.8.3...0.8.4
[0.8.3]: https://github.com/aicers/bootroot/compare/0.8.2...0.8.3
[0.8.2]: https://github.com/aicers/bootroot/compare/0.8.1...0.8.2
[0.8.1]: https://github.com/aicers/bootroot/compare/0.8.0...0.8.1
[0.8.0]: https://github.com/aicers/bootroot/compare/0.7.0...0.8.0
[0.7.0]: https://github.com/aicers/bootroot/compare/0.6.0...0.7.0
[0.6.0]: https://github.com/aicers/bootroot/compare/0.5.0...0.6.0
[0.5.0]: https://github.com/aicers/bootroot/compare/0.4.0...0.5.0
[0.4.0]: https://github.com/aicers/bootroot/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/aicers/bootroot/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/aicers/bootroot/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/aicers/bootroot/tree/0.1.0
