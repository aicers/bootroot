#!/usr/bin/env bash
set -euo pipefail

# Docker-backed E2E recovery harness for `bootroot reinit` (#600).
#
# Builds a real partial-init OpenBao state on Docker, then drives
# `bootroot reinit --yes` against three #598-derived failure modes
# and asserts the recovery contracts every time:
#
#   - step-ca root/intermediate fingerprint unchanged before vs. after
#   - secrets/password.txt not overwritten
#   - the `metricsAddress` `init` chose for the OpenBao bind survives,
#     so step-ca's metrics stay on loopback inside its container after
#     a reinit
#   - non-loopback OpenBao bind survives (compose override survives,
#     intent persists in rewritten state.json, post-reinit OpenBao
#     listens on the bind, the second init pass reaches it)
#   - service registry intentionally empty after reinit
#
# The scenarios are chained against a single bootstrap so the full
# recovery sequence can be observed end-to-end:
#
#   scenario-a  stuck after `bootroot clean --openbao-only`
#   scenario-b  initialized-OpenBao-without-root-token (operator
#               lost summary-json; OpenBao volume still initialised)
#   scenario-c  stale-local-state-only rsync-clone (OpenBao volume
#               wiped manually; state.json + secrets/ survive)
#
# After each scenario reinit must recover and the four contracts
# above must hold against the snapshot taken at bootstrap time.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# shellcheck source=lib/leftovers.sh
. "$SCRIPT_DIR/lib/leftovers.sh"

ARTIFACT_DIR="${ARTIFACT_DIR:-$ROOT_DIR/tmp/e2e/docker-reinit-recovery-$(date +%s)}"
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"
COMPOSE_FILE="${COMPOSE_FILE:-$ROOT_DIR/docker-compose.yml}"
# Where `infra install` and `init` write every compose override.
COMPOSE_OVERRIDES_DIR="$(dirname "$COMPOSE_FILE")/compose-overrides"
COMPOSE_TEST_FILE="${COMPOSE_TEST_FILE:-$ROOT_DIR/docker-compose.test.yml}"
WORKSPACE_DIR="${WORKSPACE_DIR:-$ARTIFACT_DIR/workspace}"
SECRETS_DIR="${SECRETS_DIR:-$ROOT_DIR/secrets}"
AGENT_CONFIG_PATH="${AGENT_CONFIG_PATH:-$WORKSPACE_DIR/agent.toml}"
CERTS_DIR="${CERTS_DIR:-$WORKSPACE_DIR/certs}"
BOOTROOT_BIN="${BOOTROOT_BIN:-$ROOT_DIR/target/debug/bootroot}"
INFRA_READY_ATTEMPTS="${INFRA_READY_ATTEMPTS:-40}"
INFRA_READY_DELAY_SECS="${INFRA_READY_DELAY_SECS:-3}"
OPENBAO_READY_ATTEMPTS="${OPENBAO_READY_ATTEMPTS:-40}"
OPENBAO_READY_DELAY_SECS="${OPENBAO_READY_DELAY_SECS:-2}"

PHASE_LOG="$ARTIFACT_DIR/phases.log"
RUN_LOG="$ARTIFACT_DIR/run.log"
INIT_LOG="$ARTIFACT_DIR/init.log"
INIT_RAW_LOG="$ARTIFACT_DIR/init.raw.log"
INIT_SUMMARY_JSON="$ARTIFACT_DIR/init-summary.json"
SNAPSHOT_DIR="$ARTIFACT_DIR/snapshots"

OPENBAO_CONTAINER_NAME="bootroot-openbao"
# Non-loopback bind exercised by the harness.  Defaults to the docker
# bridge gateway because every host that can run this harness already
# has the `docker0` interface (created by docker the moment it starts)
# and the address is non-loopback for the purposes of
# `validate_openbao_bind` / `validate_openbao_advertise_addr`.  A
# specific (non-wildcard) bind sidesteps the
# `--openbao-advertise-addr` requirement that wildcard binds carry,
# and `client_url_from_bind_addr` returns the bind as-is so the
# second init pass reaches OpenBao through the same address the
# preserved compose override publishes on.
OPENBAO_BIND_HOST_DEFAULT="172.17.0.1"
OPENBAO_BIND_HOST="${OPENBAO_BIND_HOST:-$OPENBAO_BIND_HOST_DEFAULT}"
OPENBAO_BIND_ADDR="${OPENBAO_BIND_ADDR:-${OPENBAO_BIND_HOST}:8200}"
EXPOSED_OVERRIDE_PATH="$COMPOSE_OVERRIDES_DIR/docker-compose.openbao-exposed.yml"
OPENBAO_REPO_DIR="$ROOT_DIR/openbao"
OPENBAO_REPO_HCL="$OPENBAO_REPO_DIR/openbao.hcl"
OPENBAO_REPO_CONFIG_DIR="$OPENBAO_REPO_DIR/config"
OPENBAO_REPO_TLS_DIR="$OPENBAO_REPO_DIR/tls"
OPENBAO_HCL_SNAPSHOT="$ARTIFACT_DIR/openbao.hcl.pristine"
OPENBAO_CONFIG_SNAPSHOT="$ARTIFACT_DIR/openbao-config.pristine"
OPENBAO_TLS_SNAPSHOT="$ARTIFACT_DIR/openbao-tls.pristine"
EDGE_SERVICE="edge-proxy"
EDGE_HOSTNAME="edge-node-01"
DOMAIN="trusted.domain"
INSTANCE_ID="001"
DEFAULT_STEPCA_PASSWORD="reinit-recovery"
RUNTIME_SERVICE_ADD_ROLE_ID=""
RUNTIME_SERVICE_ADD_SECRET_ID=""
CURRENT_PHASE="bootstrap"
REPO_OPENBAO_SNAPSHOT_TAKEN=0

# Pin POSTGRES_HOST_PORT for the compose stack: docker-compose.yml's
# default moved from 5432 to 5433 in #588 §4c; the harness expects
# 5432 (CI runners free that port before the matrix) so pin it
# explicitly here to keep compose port mapping aligned with admin
# probes and the host-side admin DSN.
export POSTGRES_HOST_PORT="${POSTGRES_HOST_PORT:-5432}"
export POSTGRES_HOST="127.0.0.1"
export POSTGRES_PORT="$POSTGRES_HOST_PORT"

# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------

log_phase() {
  local phase="$1"
  CURRENT_PHASE="$phase"
  local now
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"ts":"%s","phase":"%s"}\n' "$now" "$phase" >>"$PHASE_LOG"
}

fail() {
  local message="$1"
  printf '[fatal][%s] %s\n' "$CURRENT_PHASE" "$message" >>"$RUN_LOG" 2>/dev/null || true
  echo "[reinit-recovery][${CURRENT_PHASE}] $message" >&2
  exit 1
}

on_error() {
  local line="$1"
  echo "[reinit-recovery] failed at phase=${CURRENT_PHASE} line=${line}" >&2
  echo "[reinit-recovery] artifact dir: ${ARTIFACT_DIR}" >&2
  if [ -f "$RUN_LOG" ]; then
    echo "--- run.log (tail) ---" >&2
    tail -n 120 "$RUN_LOG" >&2 || true
  fi
  if [ -f "$INIT_RAW_LOG" ]; then
    echo "--- init.raw.log (tail) ---" >&2
    tail -n 80 "$INIT_RAW_LOG" >&2 || true
  fi
}

# ---------------------------------------------------------------------------
# Docker / compose helpers
# ---------------------------------------------------------------------------

compose() {
  docker compose -p "${COMPOSE_PROJECT_NAME:-bootroot}" -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" "$@"
}

# Teardown output goes to the run log rather than to `/dev/null`: a
# teardown that removed nothing has to be distinguishable from one that
# removed everything.  The status is the caller's to decide — the
# start-of-run call tolerates a failure, `cleanup` does not.
compose_down() {
  compose down -v --remove-orphans >>"$RUN_LOG" 2>&1
}

run_bootroot() {
  ( cd "$WORKSPACE_DIR" && "$BOOTROOT_BIN" "$@" )
}

# Finding *an* `openssl` on PATH is not enough. macOS ships LibreSSL as
# /usr/bin/openssl, and LibreSSL 3.3.6 has no `x509 -ext` — an OpenSSL
# 1.1.1 addition, and how the harness reads a certificate's
# subjectAltName. Probe for that option rather than for the string
# `OpenSSL` in `openssl version`: the harness needs the capability, not
# a particular implementation, and a build that grows the option should
# pass. Every matrix script checks this even where it makes no `-ext`
# call, because the ten steps run against one host: a host that cannot
# serve the SAN step cannot serve the matrix, and learning that at that
# step costs every step before it.
ensure_openssl() {
  local openssl_bin x509_help
  openssl_bin="$(command -v openssl 2>/dev/null || true)"
  [ -n "$openssl_bin" ] || fail "openssl is required"
  # `x509 -help` exits non-zero on some builds (LibreSSL 3.3.6 does), so
  # capture the text and let the match alone decide.  A here-string, not
  # a pipe: `grep -q` exits on the first match, and under `pipefail` the
  # writer's SIGPIPE would then fail the very check that just passed.
  x509_help="$(openssl x509 -help 2>&1 || true)"
  grep -qE '^[[:space:]]*-ext([[:space:]]|$)' <<<"$x509_help" || fail \
    "openssl at ${openssl_bin} does not support 'x509 -ext', which this harness needs to read a certificate's subjectAltName; put a directory holding an openssl that supports it first on PATH"
  local signature_algorithms
  signature_algorithms="$(openssl list -signature-algorithms 2>&1 || true)"
  grep -q 'ML-DSA-87' <<<"$signature_algorithms" || fail \
    "openssl at ${openssl_bin} does not support ML-DSA-87 (OpenSSL 3.5 or later); put a directory holding an openssl that supports it first on PATH"
}

ensure_prerequisites() {
  command -v docker >/dev/null 2>&1 || fail "docker is required"
  docker compose version >/dev/null 2>&1 || fail "docker compose is required"
  command -v jq >/dev/null 2>&1 || fail "jq is required"
  ensure_openssl
  command -v curl >/dev/null 2>&1 || fail "curl is required"
  [ -x "$BOOTROOT_BIN" ] || fail "bootroot binary not executable: $BOOTROOT_BIN"
}

capture_artifacts() {
  compose ps >"$ARTIFACT_DIR/compose-ps.log" 2>&1 || true
  compose logs --no-color >"$ARTIFACT_DIR/compose-logs.log" 2>&1 || true
  # Container-level OpenBao state, captured straight from inside the
  # container so the diagnostic is unaffected by host networking flakes
  # that may have caused the failure in the first place.
  docker port "$OPENBAO_CONTAINER_NAME" >"$ARTIFACT_DIR/openbao-port.log" 2>&1 || true
  docker exec -e BAO_ADDR="https://127.0.0.1:8200" -e BAO_SKIP_VERIFY=true \
    "$OPENBAO_CONTAINER_NAME" bao status -format=json \
    >"$ARTIFACT_DIR/openbao-bao-status.log" 2>&1 || true
}

cleanup() {
  local status=$?
  local cleanup_status=0
  log_phase "cleanup"
  capture_artifacts
  # Nothing is torn down before the startup assertion passed: what is on
  # this host then belongs to whoever put it there, and removing it is
  # exactly what the assertion refused to do.
  if stack_owned; then
    if ! compose_down; then
      echo "run-reinit-recovery: teardown failed; see ${RUN_LOG}" >&2
      cleanup_status=1
    fi
    report_leftover_containers "$COMPOSE_FILE" "run-reinit-recovery cleanup" || cleanup_status=1
  fi
  restore_repo_openbao_config
  exit_with_cleanup_status "$status" "$cleanup_status"
}

# `bootroot init --openbao-bind --openbao-tls-required` rewrites the
# repo-level `openbao/openbao.hcl` (mounted into the container as
# `:ro`) to a TLS-enabled listener and drops the issued server cert
# under `openbao/tls/server.{crt,key}` (mode 0644 on the key — see
# `set_openbao_readable_permissions`).  `init` also leaves the
# auxiliary `openbao/config/` tree behind on some code paths.  Both
# locations persist after the script exits, so the next consumer of
# the same checkout (e.g. the extended suite's `infra-lifecycle`
# case, which runs after this one) inherits a TLS-bound config
# while its own `init` talks plaintext, and an untracked
# world-readable private key gets left in the workspace.  Restore
# `openbao.hcl` and either restore or scrub the `openbao/{tls,config}`
# trees so the checkout is left exactly in its pre-run state.
snapshot_repo_openbao_config() {
  if [ -f "$OPENBAO_REPO_HCL" ]; then
    cp "$OPENBAO_REPO_HCL" "$OPENBAO_HCL_SNAPSHOT"
  fi
  if [ -d "$OPENBAO_REPO_CONFIG_DIR" ]; then
    cp -a "$OPENBAO_REPO_CONFIG_DIR" "$OPENBAO_CONFIG_SNAPSHOT"
  fi
  if [ -d "$OPENBAO_REPO_TLS_DIR" ]; then
    cp -a "$OPENBAO_REPO_TLS_DIR" "$OPENBAO_TLS_SNAPSHOT"
  fi
  # Mark the snapshot as taken so the EXIT trap's restore step is a
  # no-op when the script fails before this point (e.g. prerequisite
  # checks or bind-host availability) — otherwise the unconditional
  # `rm -rf` below would delete any pre-existing operator-owned
  # `openbao/config` or `openbao/tls` tree in the checkout without
  # having a snapshot to replay.
  REPO_OPENBAO_SNAPSHOT_TAKEN=1
}

restore_repo_openbao_config() {
  if [ "$REPO_OPENBAO_SNAPSHOT_TAKEN" != "1" ]; then
    return 0
  fi
  if [ -f "$OPENBAO_HCL_SNAPSHOT" ]; then
    cp "$OPENBAO_HCL_SNAPSHOT" "$OPENBAO_REPO_HCL"
  fi
  rm -rf "$OPENBAO_REPO_CONFIG_DIR"
  if [ -d "$OPENBAO_CONFIG_SNAPSHOT" ]; then
    cp -a "$OPENBAO_CONFIG_SNAPSHOT" "$OPENBAO_REPO_CONFIG_DIR"
  fi
  rm -rf "$OPENBAO_REPO_TLS_DIR"
  if [ -d "$OPENBAO_TLS_SNAPSHOT" ]; then
    cp -a "$OPENBAO_TLS_SNAPSHOT" "$OPENBAO_REPO_TLS_DIR"
  fi
}

# Use the public sys/seal-status endpoint (always available, even
# when OpenBao is sealed) so the readiness probe does not require a
# valid root token.  Works over both http and https because the
# probe always uses the host-published HTTP port — TLS for
# non-loopback binds is layered on later by `init`'s certificate
# issuance, after this probe.
wait_for_openbao_listening() {
  local url="$1"
  local attempt
  for attempt in $(seq 1 "$OPENBAO_READY_ATTEMPTS"); do
    local code
    code="$(curl -kSs -o /dev/null -w '%{http_code}' -m 3 "$url/v1/sys/seal-status" || true)"
    if [ -n "$code" ] && [ "$code" != "000" ]; then
      return 0
    fi
    sleep "$OPENBAO_READY_DELAY_SECS"
  done
  fail "OpenBao did not become reachable at $url"
}

# Asserts that `bootroot init` left the vault unsealed (#737).
#
# `init`'s TLS post-processing recreates the OpenBao container, which
# brings the Shamir-sealed vault back sealed, so `init` owns the unseal
# that follows.  This harness used to replay the summary's unseal keys
# by hand here; it asserts instead, because a sealed vault at this point
# is exactly the bug — the next `bootroot` command would fail AppRole
# login with "Vault is sealed".
#
# Queried via `docker exec` against the in-container CLI so the
# assertion does not depend on the host-published non-loopback port
# being routable from the runner, and so a host networking blip cannot
# be mistaken for a sealed vault.  `bao status` exits 0 when unsealed
# and 2 when sealed-but-reachable.
assert_openbao_unsealed_after_init() {
  local status_rc=0
  docker exec -e BAO_ADDR="https://127.0.0.1:8200" \
    -e BAO_SKIP_VERIFY=true "$OPENBAO_CONTAINER_NAME" \
    bao status -format=json >"$ARTIFACT_DIR/openbao-status-post-init.json" 2>>"$RUN_LOG" \
    || status_rc=$?
  if [ "$status_rc" != "0" ]; then
    {
      echo "bao status after init (rc=${status_rc}):"
      cat "$ARTIFACT_DIR/openbao-status-post-init.json" || true
    } >>"$RUN_LOG"
    fail "OpenBao is not unsealed after init returned (bao status rc=${status_rc}); init must unseal after the TLS recreate"
  fi
}

wait_for_postgres_admin() {
  local host_port="${POSTGRES_HOST_PORT:-5432}"
  local admin_user="${POSTGRES_USER:-step}"
  local attempt
  for attempt in $(seq 1 "$INFRA_READY_ATTEMPTS"); do
    # Probe over TCP: the initdb bootstrap server listens only on the Unix
    # socket, so a socket-based pg_isready reports ready before the final
    # server (the one init connects to over TCP) is up.
    if docker exec bootroot-postgres pg_isready -h 127.0.0.1 -U "$admin_user" -d postgres >/dev/null 2>&1 &&
      bash -lc ": >/dev/tcp/127.0.0.1/${host_port}" >/dev/null 2>&1; then
      return 0
    fi
    sleep "$INFRA_READY_DELAY_SECS"
  done
  fail "postgres admin endpoint did not become reachable"
}

# ---------------------------------------------------------------------------
# Snapshot helpers
# ---------------------------------------------------------------------------

snapshot_pre_reinit() {
  local label="$1"
  local dir="$SNAPSHOT_DIR/$label"
  mkdir -p "$dir"
  cp "$SECRETS_DIR/password.txt" "$dir/password.txt"
  openssl x509 -in "$SECRETS_DIR/certs/root_ca.crt" -noout -fingerprint -sha256 \
    >"$dir/root_ca.fingerprint"
  openssl x509 -in "$SECRETS_DIR/certs/intermediate_ca.crt" -noout -fingerprint -sha256 \
    >"$dir/intermediate_ca.fingerprint"
  cp "$WORKSPACE_DIR/state.json" "$dir/state.json"
  [ -f "$EXPOSED_OVERRIDE_PATH" ] \
    || fail "[$label] expected infra install to write $EXPOSED_OVERRIDE_PATH"
  cp "$EXPOSED_OVERRIDE_PATH" "$dir/docker-compose.openbao-exposed.yml"
}

assert_post_reinit_contracts() {
  local label="$1"
  local dir="$SNAPSHOT_DIR/$label"

  # 1. step-ca CA fingerprints unchanged.
  local before_root after_root
  before_root="$(cat "$dir/root_ca.fingerprint")"
  after_root="$(openssl x509 -in "$SECRETS_DIR/certs/root_ca.crt" -noout -fingerprint -sha256)"
  if [ "$before_root" != "$after_root" ]; then
    fail "[$label] root_ca.crt fingerprint changed across reinit (before='$before_root' after='$after_root')"
  fi
  local before_int after_int
  before_int="$(cat "$dir/intermediate_ca.fingerprint")"
  after_int="$(openssl x509 -in "$SECRETS_DIR/certs/intermediate_ca.crt" -noout -fingerprint -sha256)"
  if [ "$before_int" != "$after_int" ]; then
    fail "[$label] intermediate_ca.crt fingerprint changed across reinit"
  fi

  # 2. password.txt unchanged (byte-for-byte).
  if ! cmp -s "$dir/password.txt" "$SECRETS_DIR/password.txt"; then
    fail "[$label] secrets/password.txt was overwritten across reinit"
  fi

  # 2b. The metrics address `init` chose for the bind survives.  `reinit`
  # keeps `config/ca.json` and re-runs the init flow over it with the
  # bind intent preserved, so step-ca's metrics stay on loopback inside
  # its container; a reinit that fell back to the wider address would put
  # them back on the compose network with no other assertion here
  # noticing.  Retried for the same reason `run-stepca-san.sh` retries:
  # `ca.json` is co-owned with the OpenBao Agent sidecar, whose render can
  # land between reinit returning and this read.
  local ca_json="$SECRETS_DIR/config/ca.json"
  local metrics_address="" attempt
  for attempt in $(seq 1 10); do
    if [ -f "$ca_json" ]; then
      metrics_address="$(jq -r '.metricsAddress // empty' "$ca_json" 2>/dev/null || true)"
      [ "$metrics_address" = "127.0.0.1:9102" ] && break
    fi
    sleep 2
  done
  if [ "$metrics_address" != "127.0.0.1:9102" ]; then
    fail "[$label] post-reinit ca.json metricsAddress='$metrics_address' expected '127.0.0.1:9102'"
  fi

  # 3. Non-loopback bind survives.
  [ -f "$EXPOSED_OVERRIDE_PATH" ] \
    || fail "[$label] expected compose override $EXPOSED_OVERRIDE_PATH to survive reinit"
  cmp -s "$dir/docker-compose.openbao-exposed.yml" "$EXPOSED_OVERRIDE_PATH" \
    || fail "[$label] compose override $EXPOSED_OVERRIDE_PATH changed across reinit"
  # The OpenBao Agent override is removed with the runtime state and
  # rewritten by the init pass, beside the exposure override.
  [ -f "$COMPOSE_OVERRIDES_DIR/docker-compose.openbao-agent.override.yml" ] \
    || fail "[$label] expected the init pass to rewrite the OpenBao Agent override"
  if find "$SECRETS_DIR" -name 'docker-compose.*.yml' -print -quit | grep -q .; then
    fail "[$label] a compose override was written below $SECRETS_DIR"
  fi
  local bind
  bind="$(jq -r '.openbao_bind_addr // empty' "$WORKSPACE_DIR/state.json")"
  if [ "$bind" != "$OPENBAO_BIND_ADDR" ]; then
    fail "[$label] post-reinit state.json openbao_bind_addr='$bind' expected '$OPENBAO_BIND_ADDR'"
  fi
  # No advertise_addr was set at install time (specific bind, not
  # wildcard) so the post-reinit state should also leave it empty.
  local advertise
  advertise="$(jq -r '.openbao_advertise_addr // empty' "$WORKSPACE_DIR/state.json")"
  if [ -n "$advertise" ]; then
    fail "[$label] post-reinit state.json openbao_advertise_addr should be empty, got '$advertise'"
  fi
  wait_for_openbao_listening "https://${OPENBAO_BIND_ADDR}"

  # 4. Service registry intentionally empty.  The system-level
  # `approles` and `policies` maps are repopulated by every `init`
  # with the bootroot infrastructure AppRoles/policies (bootroot_agent,
  # responder, stepca, runtime_service_add, runtime_rotate), so only
  # the user-facing `services` map is expected to be empty.
  local svc_count
  svc_count="$(jq -r '.services | length' "$WORKSPACE_DIR/state.json")"
  if [ "$svc_count" != "0" ]; then
    fail "[$label] post-reinit services registry is not empty (count=$svc_count)"
  fi

  # 5. State-backed operator commands talk TLS to the non-loopback
  # bind without UnknownIssuer.  `bootroot status` constructs its
  # `OpenBaoClient` against the supplied `--openbao-url` but anchors
  # the rustls trust store on the local step-ca bundle via
  # `with_local_trust`.  Regression guard for #600 review round 1:
  # before the fix, status (and rotate) used `OpenBaoClient::new`,
  # which ships only webpki-roots and therefore fails the handshake
  # against the step-ca-signed OpenBao server cert post-reinit.
  if ! run_bootroot status \
    --compose-file "$COMPOSE_FILE" \
    --openbao-url "https://${OPENBAO_BIND_ADDR}" \
    >"$ARTIFACT_DIR/status-${label}.log" 2>&1; then
    {
      echo "bootroot status failed after reinit (label=${label}, tail):"
      tail -n 80 "$ARTIFACT_DIR/status-${label}.log" || true
    } >>"$RUN_LOG"
    fail "[$label] bootroot status against https://${OPENBAO_BIND_ADDR} failed after reinit"
  fi

  # 6. PostgreSQL still serves TLS, and step-ca reaches it with
  # `verify-full`.  The service registry is empty, so `bootroot verify
  # --db-check` cannot run here; reinit's own `init` pass already waited
  # for a TLS connection with the preserved DSN before it got this far.
  local ssl
  ssl="$(compose exec -T postgres psql -U step -d stepca -Atc 'show ssl' 2>>"$RUN_LOG")" ||
    fail "[$label] could not read ssl from postgres after reinit"
  if [ "$ssl" != "on" ]; then
    fail "[$label] post-reinit postgres ssl='$ssl' expected 'on'"
  fi
  local dsn
  dsn="$(jq -r '.db.dataSource // empty' "$ca_json")"
  case "$dsn" in
    *"@postgres:5432/"*"?sslmode=verify-full&sslrootcert=/home/step/certs/root_ca.crt") ;;
    *) fail "[$label] post-reinit ca.json db.dataSource does not carry sslmode=verify-full against the CA root" ;;
  esac
}

# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------

write_agent_config() {
  mkdir -p "$(dirname "$AGENT_CONFIG_PATH")" "$CERTS_DIR"
  cat >"$AGENT_CONFIG_PATH" <<EOF
email = "admin@example.com"
server = "https://localhost:9000/acme/acme/directory"
domain = "${DOMAIN}"

[acme]
directory_fetch_attempts = 10
directory_fetch_base_delay_secs = 1
directory_fetch_max_delay_secs = 10
poll_attempts = 15
poll_interval_secs = 2
http_responder_url = "http://localhost:8080"
http_responder_hmac = "dev-hmac"
http_responder_timeout_secs = 5
http_responder_token_ttl_secs = 300
EOF
}

reset_workspace() {
  # Wipe the workspace's state file so the bootstrap init starts from
  # a clean slate; preserve $SECRETS_DIR which holds Postgres/step-ca
  # material refreshed below.
  rm -f "$WORKSPACE_DIR/state.json"
  rm -rf "$SECRETS_DIR/config" "$SECRETS_DIR/certs" "$SECRETS_DIR/db" \
    "$SECRETS_DIR/secrets" "$SECRETS_DIR/openbao" \
    "$SECRETS_DIR/password.txt" "$SECRETS_DIR/password.txt.new"
  rm -f "$ROOT_DIR/.env"
  rm -rf "$COMPOSE_OVERRIDES_DIR"
}

list_local_ipv4() {
  if command -v ip >/dev/null 2>&1; then
    ip -4 -o addr show | awk '{print $4}' | sed 's|/.*||'
  elif command -v ifconfig >/dev/null 2>&1; then
    ifconfig -a | awk '/inet /{print $2}' | sed 's/^addr://'
  else
    return 1
  fi
}

ensure_bind_host_available() {
  # Verify the configured non-loopback bind host actually exists on this
  # machine; otherwise compose refuses to publish the port and the run
  # fails for a reason that has nothing to do with what it exercises.
  #
  # Not being able to enumerate at all is a different condition from the
  # address being absent, and it has a different fix: no value of the bind
  # host variable helps a host that cannot list its own addresses, so that
  # case must not tell the operator to change the variable.  `pipefail`
  # also routes a present-but-failing `ip` here, whose own stderr now
  # reaches the operator, so the message covers both.
  local bind_host="$1" bind_var="$2" local_addrs
  if ! local_addrs="$(list_local_ipv4)"; then
    fail "cannot enumerate local IPv4 addresses: neither ip (iproute2) nor ifconfig is installed and working"
  fi
  # -F: the bind host is data, not a pattern, so a value carrying regex
  # metacharacters cannot match an address it is not.  `--` for the same
  # reason one argument earlier: the value arrives from the environment, and
  # one beginning with a dash is an option to grep rather than the pattern.
  # `-e127.0.0.1` would otherwise be read as a second pattern and match a
  # host holding 127.0.0.1, which is not the address that was configured.
  if ! printf '%s\n' "$local_addrs" | grep -qFx -- "$bind_host"; then
    fail "non-loopback bind host $bind_host is not assigned to any local interface (set $bind_var to an address that is)"
  fi
}

install_infra_with_bind() {
  reset_workspace
  run_bootroot infra install \
    --compose-file "$COMPOSE_FILE" \
    --openbao-bind "$OPENBAO_BIND_ADDR" \
    --openbao-tls-required >>"$RUN_LOG" 2>&1
}

run_bootstrap_init() {
  wait_for_postgres_admin
  # The very first init pass talks to the loopback URL because TLS has
  # not been issued for the bind yet.  `infra install --openbao-bind`
  # writes openbao.hcl as plaintext; `init` will switch it to TLS after
  # issuing the OpenBao server cert.
  wait_for_openbao_listening "http://127.0.0.1:8200"

  log_phase "bootstrap-init"
  # `infra install` writes state.json (to capture the openbao_bind_addr
  # intent) before init runs, so init's overwrite-state prompt fires;
  # ca.json and password.txt prompt too on a rerun, and `db-provision`
  # adds its own confirmation.  Answer all four with their per-prompt
  # flags and run with stdin closed, so the bootstrap pass stays
  # non-interactive whatever the workspace was left holding.
  if ! BOOTROOT_LANG=en run_bootroot init \
    --compose-file "$COMPOSE_FILE" \
    --secrets-dir "$SECRETS_DIR" \
    --summary-json "$INIT_SUMMARY_JSON" \
    --enable auto-generate,show-secrets,db-provision \
    --stepca-password "$DEFAULT_STEPCA_PASSWORD" \
    --http-hmac "dev-hmac" \
    --no-eab \
    --save-unseal-keys \
    --overwrite-password \
    --overwrite-ca-json \
    --overwrite-state \
    --confirm-db-provision \
    --db-user "step" \
    --db-name "stepca" \
    --responder-url "http://localhost:8080" \
    --skip responder-check </dev/null >"$INIT_RAW_LOG" 2>&1; then
    {
      echo "bootroot init failed (raw tail):"
      tail -n 200 "$INIT_RAW_LOG" || true
    } >>"$RUN_LOG"
    fail "bootroot init failed"
  fi
  sed 's/^\(root token: \).*/\1<redacted>/' "$INIT_RAW_LOG" >"$INIT_LOG"

  RUNTIME_SERVICE_ADD_ROLE_ID="$(jq -r '.approles[] | select(.label == "runtime_service_add") | .role_id // empty' "$INIT_SUMMARY_JSON")"
  RUNTIME_SERVICE_ADD_SECRET_ID="$(jq -r '.approles[] | select(.label == "runtime_service_add") | .secret_id // empty' "$INIT_SUMMARY_JSON")"
  [ -n "$RUNTIME_SERVICE_ADD_ROLE_ID" ] || fail "failed to parse runtime_service_add role_id"
  [ -n "$RUNTIME_SERVICE_ADD_SECRET_ID" ] || fail "failed to parse runtime_service_add secret_id"

  # `init` recreates the OpenBao container for the TLS transition and
  # unseals it again before returning (#737), so `service add` below
  # must work with no manual unseal step.  Assert that contract here
  # rather than papering over a sealed vault.
  assert_openbao_unsealed_after_init

  # `service add` connects to OpenBao via state.openbao_url, which
  # `bootroot init` set to `https://${OPENBAO_BIND_ADDR}`.  Make sure
  # the host-published port is actually reachable before invoking the
  # next bootroot command; otherwise the AppRole login fails with
  # `Connection refused` rather than a clear diagnostic.
  wait_for_openbao_listening "https://${OPENBAO_BIND_ADDR}"

  log_phase "bootstrap-service-add"
  run_bootroot service add \
    --registration-id "$EDGE_SERVICE" \
    --service-name "$EDGE_SERVICE" --delivery-mode local-file \
    --hostname "$EDGE_HOSTNAME" --domain "$DOMAIN" \
    --agent-config "$AGENT_CONFIG_PATH" \
    --cert-path "$CERTS_DIR/${EDGE_SERVICE}.crt" \
    --key-path "$CERTS_DIR/${EDGE_SERVICE}.key" \
    --instance-id "$INSTANCE_ID" \
    --auth-mode approle \
    --approle-role-id "$RUNTIME_SERVICE_ADD_ROLE_ID" \
    --approle-secret-id "$RUNTIME_SERVICE_ADD_SECRET_ID" >>"$RUN_LOG" 2>&1

  # Sanity: the bootstrap state.json must carry the service we just
  # added, so the empty-registry assertion after reinit proves the
  # registry actually shrank rather than starting empty.
  local pre_svc_count
  pre_svc_count="$(jq -r '.services | length' "$WORKSPACE_DIR/state.json")"
  if [ "$pre_svc_count" -lt 1 ]; then
    fail "bootstrap state.json should contain at least one registered service (got $pre_svc_count)"
  fi
}

run_reinit() {
  local tag="$1"
  log_phase "reinit-${tag}"
  # `--skip responder-check` mirrors the bootstrap `init` invocation
  # above: this harness drives `bootroot` from the host CLI and the
  # responder admin endpoint defaults to `http://bootroot-http01:8080`
  # — a Docker-network DNS name that is not resolvable from the host.
  # The bootstrap path overrides the URL to `http://localhost:8080`
  # (and also skips the check); `bootroot reinit` does not accept
  # `--responder-url`, so we propagate the skip instead.  Without it
  # reinit's second init pass dies with `error sending request for url
  # (http://bootroot-http01:8080/admin/http01)`.
  if ! BOOTROOT_LANG=en run_bootroot reinit \
    --yes \
    --no-eab \
    --compose-file "$COMPOSE_FILE" \
    --secrets-dir "$SECRETS_DIR" \
    --summary-json "$ARTIFACT_DIR/reinit-summary-${tag}.json" \
    --enable auto-generate,show-secrets \
    --skip responder-check \
    >"$ARTIFACT_DIR/reinit-${tag}.raw.log" 2>&1; then
    {
      echo "bootroot reinit failed (tag=${tag}, raw tail):"
      tail -n 200 "$ARTIFACT_DIR/reinit-${tag}.raw.log" || true
    } >>"$RUN_LOG"
    fail "bootroot reinit failed (tag=${tag})"
  fi
}

# ---------------------------------------------------------------------------
# Scenario A: stuck after `bootroot clean --openbao-only`
# ---------------------------------------------------------------------------

scenario_a_stuck_after_clean() {
  log_phase "scenario-a-clean-openbao-only"
  snapshot_pre_reinit "scenario-a"
  run_bootroot clean --openbao-only -y \
    --compose-file "$COMPOSE_FILE" >>"$RUN_LOG" 2>&1
  if docker inspect "$OPENBAO_CONTAINER_NAME" >/dev/null 2>&1; then
    fail "[scenario-a] expected $OPENBAO_CONTAINER_NAME to be removed by clean --openbao-only"
  fi
  run_reinit "scenario-a"
  assert_post_reinit_contracts "scenario-a"
}

# ---------------------------------------------------------------------------
# Scenario B: initialized-OpenBao-without-root-token
# ---------------------------------------------------------------------------
#
# After a previous init the OpenBao volume is initialised but the
# operator has lost the only on-disk channel to the root token (the
# summary-json the bootstrap wrote).  state.json never carries the
# root token, so dropping summary-json + unseal-keys.txt is sufficient
# to put the deployment into the partial-init trap reinit recovers
# from: `init` would refuse with "already initialised but no root
# token available", and the operator has no way forward except wiping
# OpenBao.  Reinit's atomic wipe + re-init is exactly that recovery.

scenario_b_initialized_without_root_token() {
  log_phase "scenario-b-no-root-token"
  snapshot_pre_reinit "scenario-b"
  # Confirm the starting state actually has an initialised OpenBao —
  # the previous scenario's reinit must have left it that way.
  local init_status
  init_status="$(curl -kSs -m 3 "https://${OPENBAO_BIND_ADDR}/v1/sys/init" \
    | jq -r '.initialized // empty' 2>/dev/null || true)"
  if [ "$init_status" != "true" ]; then
    fail "[scenario-b] expected OpenBao to be initialised before dropping the root-token channel"
  fi
  rm -f "$INIT_SUMMARY_JSON" "$SECRETS_DIR/openbao/unseal-keys.txt"
  run_reinit "scenario-b"
  assert_post_reinit_contracts "scenario-b"
}

# ---------------------------------------------------------------------------
# Scenario C: stale-local-state-only (rsync clone)
# ---------------------------------------------------------------------------
#
# Simulates the rsync-clone-to-new-host case: state.json + secrets/
# exist (rsynced from the original host) but the destination's
# OpenBao volume is fresh.  We model the "destination OpenBao is
# fresh" half by removing the container and its data volume
# manually, then bringing the container back up with `docker
# compose up openbao` so reinit sees an uninitialised OpenBao
# alongside the carried-over local state.

scenario_c_rsync_clone_stale_state() {
  log_phase "scenario-c-rsync-clone"
  snapshot_pre_reinit "scenario-c"
  # Remove the container + named volume out-of-band so the carried-over
  # state.json keeps pointing at a "previous-host" OpenBao that no
  # longer exists locally — the canonical rsync-clone trap.
  docker rm -fv "$OPENBAO_CONTAINER_NAME" >/dev/null 2>&1 || true
  # bootroot passes an explicit `-p` on every `docker compose`
  # invocation, resolved from `--instance-name`, then COMPOSE_PROJECT_NAME,
  # then BOOTROOT_INSTANCE in the compose directory's .env, then the
  # literal `bootroot`.  The volume is named <project>_openbao-data, so
  # mirror that order here: honour COMPOSE_PROJECT_NAME when the harness
  # sets one, otherwise fall back to the same fixed default bootroot
  # uses.  The work-dir basename is deliberately NOT consulted.
  local project="${COMPOSE_PROJECT_NAME:-bootroot}"
  docker volume rm "${project}_openbao-data" >/dev/null 2>&1 || true
  run_reinit "scenario-c"
  assert_post_reinit_contracts "scenario-c"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
  mkdir -p "$ARTIFACT_DIR" "$WORKSPACE_DIR" "$CERTS_DIR" "$SNAPSHOT_DIR"
  : >"$PHASE_LOG"
  : >"$RUN_LOG"
  trap cleanup EXIT
  trap 'on_error $LINENO' ERR

  ensure_prerequisites
  ensure_bind_host_available "$OPENBAO_BIND_HOST" OPENBAO_BIND_HOST
  # The assertion comes first, before the teardown and before anything
  # else that could remove a container.  A `down -v` at this project
  # would take a real install on this host with it, volumes and all, and
  # leave the check reading a daemon it had just cleaned — and a killed
  # run's leftovers, which the check exists to report, are
  # indistinguishable from that install to everything but an operator.
  assert_no_leftover_containers "$COMPOSE_FILE" "run-reinit-recovery startup"
  # Past the assertion nothing here is anyone else's, so the stack
  # becomes this run's to remove.  The teardown takes the volumes,
  # networks and orphans the assertion does not look at, and may
  # legitimately find nothing to do, so its status is not fatal.
  mark_stack_owned
  compose_down || true
  snapshot_repo_openbao_config

  log_phase "bootstrap-install"
  write_agent_config
  install_infra_with_bind
  run_bootstrap_init

  scenario_a_stuck_after_clean
  scenario_b_initialized_without_root_token
  scenario_c_rsync_clone_stale_state

  log_phase "done"
}

main "$@"
