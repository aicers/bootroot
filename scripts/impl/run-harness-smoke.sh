#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# shellcheck source=lib/leftovers.sh
. "$SCRIPT_DIR/lib/leftovers.sh"
# shellcheck source=lib/ports.sh
. "$SCRIPT_DIR/lib/ports.sh"

# docker-compose.yml interpolates the entire file regardless of which
# services are targeted or which profiles are active, so required vars
# referenced by gated services (e.g. grafana) must still be defined.
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-step-pass}"
export GRAFANA_ADMIN_PASSWORD="${GRAFANA_ADMIN_PASSWORD:-admin}"

# This harness installs at the default identity, and declares it rather
# than reading it out of `$ROOT_DIR/.env`.  Nothing here runs `infra
# install`, so that file is whatever the last harness that did left
# behind — since the lifecycle harnesses became run-scoped, a previous
# run's derived instance.  Inheriting it would name this run's
# containers after a run that is over, and point the leftover checks at
# names this run never creates.  Exporting is what makes the recorded
# value unreachable: Compose prefers a process-environment variable over
# `.env`, where unsetting one would let `.env` supply it.
RUN_INSTANCE="$BOOTROOT_DEFAULT_INSTANCE_NAME"
export BOOTROOT_INSTANCE="$RUN_INSTANCE"

SCENARIO_ID="${SCENARIO_ID:-docker-harness-smoke}"
PROJECT_NAME="${PROJECT_NAME:-bootroot-e2e-smoke-$$}"
ARTIFACT_DIR="${ARTIFACT_DIR:-$ROOT_DIR/tmp/e2e/docker-smoke-$PROJECT_NAME}"
MAX_CYCLES="${MAX_CYCLES:-3}"
TIMEOUT_SECS="${TIMEOUT_SECS:-30}"
SERVICE_NAME="${SERVICE_NAME:-edge-proxy}"
RUNNER_MODE="${RUNNER_MODE:-systemd-timer}"
WORK_DIR="$ARTIFACT_DIR/service-node"
RUNNER_LOG="$ARTIFACT_DIR/runner.log"
PHASE_LOG="$ARTIFACT_DIR/phases.log"
MANIFEST_FILE="$ARTIFACT_DIR/manifest.json"
MOCK_OPENBAO_PID_FILE="$ARTIFACT_DIR/mock-openbao.pid"
COMPOSE_FILE="$ROOT_DIR/docker-compose.yml"
COMPOSE_TEST_FILE="$ROOT_DIR/docker-compose.test.yml"
COMPOSE_SERVICES="openbao postgres step-ca bootroot-http01"
BOOTROOT_BIN="${BOOTROOT_BIN:-$ROOT_DIR/target/debug/bootroot}"
BOOTROOT_REMOTE_BIN="${BOOTROOT_REMOTE_BIN:-$ROOT_DIR/target/debug/bootroot-remote}"
MOCK_OPENBAO_PORT="${MOCK_OPENBAO_PORT:-18200}"

BOOTSTRAP_OUTPUT="$ARTIFACT_DIR/bootstrap-output.json"

log_phase() {
  local phase="$1"
  local node="$2"
  local service="$3"
  local cycle="${4:-0}"
  local now
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"ts":"%s","phase":"%s","scenario":"%s","node":"%s","service":"%s","cycle":%s}\n' \
    "$now" "$phase" "$SCENARIO_ID" "$node" "$service" "$cycle" >>"$PHASE_LOG"
}

# `lib/leftovers.sh` aborts through `fail`, which this script otherwise
# spells out at each site.
fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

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

ensure_compose() {
  ensure_openssl
  if docker compose version >/dev/null 2>&1; then
    return 0
  fi
  printf "docker compose is required\n" >&2
  exit 1
}

ensure_bins() {
  if [ ! -x "$BOOTROOT_BIN" ]; then
    printf "bootroot binary not executable: %s\n" "$BOOTROOT_BIN" >&2
    exit 1
  fi
  if [ ! -x "$BOOTROOT_REMOTE_BIN" ]; then
    printf "bootroot-remote binary not executable: %s\n" "$BOOTROOT_REMOTE_BIN" >&2
    exit 1
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    printf "python3 is required for mock OpenBao server\n" >&2
    exit 1
  fi
  if ! command -v curl >/dev/null 2>&1; then
    printf "curl is required for mock OpenBao health checks\n" >&2
    exit 1
  fi
}

# Picks this run's four published ports, for the same reason the
# instance name is declared above and with one addition: `.env` records
# the four ephemeral ports a previous lifecycle run chose, and one of
# them may well have been taken since — a bind failure on a port this
# harness never asked for.  Picking also leaves the compose file's
# defaults as the one place they are written down.
allocate_run_ports() {
  pick_free_port
  export POSTGRES_HOST_PORT="$PICKED_PORT"
  pick_free_port
  export OPENBAO_HOST_PORT="$PICKED_PORT"
  pick_free_port
  export STEPCA_HOST_PORT="$PICKED_PORT"
  pick_free_port
  export HTTP01_ADMIN_HOST_PORT="$PICKED_PORT"
}

compose_up() {
  # Pre-create the secrets directory so Docker does not create it as root when
  # bind-mounting ./secrets:/home/step for the step-ca service.
  mkdir -p "$ROOT_DIR/secrets"
  docker compose \
    -p "$PROJECT_NAME" \
    -f "$COMPOSE_FILE" \
    -f "$COMPOSE_TEST_FILE" \
    up -d $COMPOSE_SERVICES
}

# Teardown output goes to the run log rather than to `/dev/null`: a
# teardown that removed nothing has to be distinguishable from one that
# removed everything.  The status is the caller's to decide — the
# start-of-run call tolerates a failure, `cleanup` does not.
compose_down() {
  docker compose \
    -p "$PROJECT_NAME" \
    -f "$COMPOSE_FILE" \
    -f "$COMPOSE_TEST_FILE" \
    down -v --remove-orphans >>"$RUNNER_LOG" 2>&1
}

capture_artifacts() {
  docker compose \
    -p "$PROJECT_NAME" \
    -f "$COMPOSE_FILE" \
    -f "$COMPOSE_TEST_FILE" \
    ps >"$ARTIFACT_DIR/compose-ps.log" 2>&1 || true

  docker compose \
    -p "$PROJECT_NAME" \
    -f "$COMPOSE_FILE" \
    -f "$COMPOSE_TEST_FILE" \
    logs --no-color >"$ARTIFACT_DIR/compose-logs.log" 2>&1 || true

  cp -f "$WORK_DIR/state.json" "$ARTIFACT_DIR/state-final.json" 2>/dev/null || true
  cp -f "$BOOTSTRAP_OUTPUT" "$ARTIFACT_DIR/summary-final.json" 2>/dev/null || true
}

wait_for_mock_openbao() {
  local health_url
  health_url="http://127.0.0.1:$MOCK_OPENBAO_PORT/v1/sys/health"
  local start
  start="$(date +%s)"
  while true; do
    if curl -fsS "$health_url" >/dev/null 2>&1; then
      return 0
    fi
    if [ $(( $(date +%s) - start )) -ge "$TIMEOUT_SECS" ]; then
      return 1
    fi
    sleep 1
  done
}

cleanup() {
  local status=$?
  local cleanup_status=0
  log_phase "cleanup" "control-plane" "all"
  if [ -f "$MOCK_OPENBAO_PID_FILE" ]; then
    local mock_pid
    mock_pid="$(cat "$MOCK_OPENBAO_PID_FILE")"
    kill "$mock_pid" >/dev/null 2>&1 || true
    wait "$mock_pid" 2>/dev/null || true
  fi
  capture_artifacts
  # Nothing is torn down before the startup assertion passed: what is on
  # this host then belongs to whoever put it there, and removing it is
  # exactly what the assertion refused to do.
  if stack_owned; then
    if ! compose_down; then
      echo "run-harness-smoke: teardown failed; see ${RUNNER_LOG}" >&2
      cleanup_status=1
    fi
    report_leftover_containers "$COMPOSE_FILE" "run-harness-smoke cleanup" "$RUN_INSTANCE" || cleanup_status=1
  fi
  exit_with_cleanup_status "$status" "$cleanup_status"
}

run_bootstrap() {
  local cycle="$1"
  log_phase "bootstrap" "service-node-01" "$SERVICE_NAME" "$cycle"
  local role_id_path="$WORK_DIR/secrets/services/$SERVICE_NAME/role_id"
  local secret_id_path="$WORK_DIR/secrets/services/$SERVICE_NAME/secret_id"
  local eab_file_path="$WORK_DIR/secrets/services/$SERVICE_NAME/eab.json"
  local agent_config_path="$WORK_DIR/agent.toml"
  local ca_bundle_path="$WORK_DIR/certs/ca-bundle.pem"
  local profile_hostname agent_domain profile_instance_id profile_cert_path profile_key_path
  IFS=$'\t' read -r profile_hostname agent_domain profile_instance_id profile_cert_path profile_key_path < <(
    python3 - "$WORK_DIR/state.json" "$SERVICE_NAME" <<'PY'
import json
import sys
from pathlib import Path

state = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
entry = state["services"][sys.argv[2]]
print(
    "\t".join(
        [
            entry["hostname"],
            entry["domain"],
            entry["instance_id"],
            entry["cert_path"],
            entry["key_path"],
        ]
    )
)
PY
  )
  if ! (
    cd "$WORK_DIR"
    "$BOOTROOT_REMOTE_BIN" bootstrap \
      --openbao-url "http://127.0.0.1:$MOCK_OPENBAO_PORT" \
      --registration-id "$SERVICE_NAME" \
      --service-name "$SERVICE_NAME" \
      --role-id-path "$role_id_path" \
      --secret-id-path "$secret_id_path" \
      --eab-file-path "$eab_file_path" \
      --agent-config-path "$agent_config_path" \
      --agent-domain "$agent_domain" \
      --profile-hostname "$profile_hostname" \
      --profile-instance-id "$profile_instance_id" \
      --profile-cert-path "$profile_cert_path" \
      --profile-key-path "$profile_key_path" \
      --ca-bundle-path "$ca_bundle_path" \
      --output json
  ) >"$BOOTSTRAP_OUTPUT" 2>>"$RUNNER_LOG"; then
    printf "bootroot-remote bootstrap failed\n" >&2
    exit 1
  fi
}

assert_bootstrap_applied() {
  local output_file="$1"
  python3 - "$output_file" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
for key in ["secret_id", "eab", "responder_hmac", "trust_sync"]:
    status = data[key]["status"]
    if status not in ("applied", "unchanged"):
        raise SystemExit(f"bootstrap status mismatch for {key}: {status}")
PY
}

refresh_leaf() {
  # Re-issue the service leaf with the CA the mock most recently
  # served under `<service>/current/`. The smoke harness uses a stub
  # bootroot-agent (`exit 0`), so the production path that would
  # re-sign the leaf via the renewal predicate never fires; without
  # this step the `bootroot verify` chain check added in #627 would
  # correctly refuse the self-signed leaf `bootstrap-smoke-node.sh`
  # seeded against the mock CA bundle trust_sync wrote.
  local current_dir="$MOCK_OPENBAO_TRUST_DIR/$SERVICE_NAME/current"
  local ca_cert="$current_dir/ca.crt"
  local ca_key="$current_dir/ca.key"
  if [ ! -f "$ca_cert" ] || [ ! -f "$ca_key" ]; then
    return 0
  fi
  local hostname domain instance_id cert_path key_path
  IFS=$'\t' read -r hostname domain instance_id cert_path key_path < <(
    python3 - "$WORK_DIR/state.json" "$SERVICE_NAME" <<'PY'
import json
import sys
from pathlib import Path

state = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
entry = state["services"][sys.argv[2]]
print(
    "\t".join(
        [
            entry["hostname"],
            entry["domain"],
            entry["instance_id"],
            entry["cert_path"],
            entry["key_path"],
        ]
    )
)
PY
  )
  local dns_name="${instance_id}.${SERVICE_NAME}.${hostname}.${domain}"
  local sign_dir
  sign_dir="$(mktemp -d)"
  openssl genpkey -algorithm ML-DSA-87 -out "$sign_dir/leaf.key" >/dev/null 2>&1
  cat >"$sign_dir/openssl.cnf" <<CNF
[req]
distinguished_name=dn
req_extensions=ext
prompt=no
[dn]
CN=$dns_name
[ext]
subjectAltName=DNS:$dns_name
CNF
  openssl req -new \
    -key "$sign_dir/leaf.key" \
    -out "$sign_dir/leaf.csr" \
    -config "$sign_dir/openssl.cnf" >/dev/null 2>&1
  openssl x509 -req \
    -in "$sign_dir/leaf.csr" \
    -CA "$ca_cert" \
    -CAkey "$ca_key" \
    -CAcreateserial \
    -out "$sign_dir/leaf.crt" \
    -days 1 \
    -extfile "$sign_dir/openssl.cnf" \
    -extensions ext >/dev/null 2>&1
  cp "$sign_dir/leaf.crt" "$WORK_DIR/$cert_path"
  cp "$sign_dir/leaf.key" "$WORK_DIR/$key_path"
  chmod 0600 "$WORK_DIR/$cert_path" "$WORK_DIR/$key_path"
  rm -rf "$sign_dir"
}

run_verify() {
  (
    cd "$WORK_DIR"
    "$BOOTROOT_BIN" verify \
      --registration-id "$SERVICE_NAME" \
      --agent-config "agent.toml" \
      --agent-binary "$WORK_DIR/bin/bootroot-agent" \
      >/dev/null
  )
}

main() {
  ensure_compose
  ensure_bins
  allocate_run_ports
  mkdir -p "$ARTIFACT_DIR"
  : >"$RUNNER_LOG"
  : >"$PHASE_LOG"

  trap cleanup EXIT

  # The assertion comes first, before the teardown and before anything
  # else that could remove a container.  A `down -v` at this project
  # would take a real install on this host with it, volumes and all, and
  # leave the check reading a daemon it had just cleaned — and a killed
  # run's leftovers, which the check exists to report, are
  # indistinguishable from that install to everything but an operator.
  assert_no_leftover_containers "$COMPOSE_FILE" "run-harness-smoke startup" "$RUN_INSTANCE"
  # Past the assertion nothing here is anyone else's, so the stack
  # becomes this run's to remove.  Nothing used to tear it down at the
  # start of a run at all, so a previous run killed before its own
  # teardown was found only when `up` collided with the containers it
  # had left.  The teardown takes the volumes, networks and orphans the
  # assertion does not look at, and may legitimately find nothing to do,
  # so its status is not fatal.
  mark_stack_owned
  compose_down || true

  log_phase "bootstrap" "control-plane" "all"
  compose_up

  "$ROOT_DIR/scripts/impl/bootstrap-smoke-node.sh" "$WORK_DIR"

  # Persist the mock's synthetic CA material under the artifact dir so
  # `refresh_leaf` can re-sign the leaf with the CA the bundle trusts.
  export MOCK_OPENBAO_TRUST_DIR="$ARTIFACT_DIR/mock-trust"
  mkdir -p "$MOCK_OPENBAO_TRUST_DIR"
  SERVICE_NAME="$SERVICE_NAME" MOCK_OPENBAO_PORT="$MOCK_OPENBAO_PORT" \
    python3 "$ROOT_DIR/scripts/impl/mock-openbao-server.py" >/dev/null 2>&1 &
  printf "%s" "$!" >"$MOCK_OPENBAO_PID_FILE"
  if ! wait_for_mock_openbao; then
    printf "mock OpenBao did not become healthy\n" >&2
    exit 1
  fi

  local cycle
  for cycle in $(seq 1 "$MAX_CYCLES"); do
    run_bootstrap "$cycle"
  done

  assert_bootstrap_applied "$BOOTSTRAP_OUTPUT"

  refresh_leaf

  log_phase "verify" "service-node-01" "$SERVICE_NAME"
  run_verify

  cat >"$MANIFEST_FILE" <<JSON
{
  "scenario": "$SCENARIO_ID",
  "project": "$PROJECT_NAME",
  "artifact_dir": "$ARTIFACT_DIR",
  "runner_mode": "$RUNNER_MODE",
  "topology": {
    "control_plane": 1,
    "service_nodes": 1,
    "services": {
      "daemon": 1,
      "docker": 0
    }
  },
  "runner": {
    "max_cycles": $MAX_CYCLES
  }
}
JSON
}

main "$@"
