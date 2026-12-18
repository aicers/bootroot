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

DEFAULT_SCENARIO_FILE="$ROOT_DIR/tests/e2e/docker_harness/scenarios/scenario-a-single-node-mixed.json"
SCENARIO_FILE="${SCENARIO_FILE:-$DEFAULT_SCENARIO_FILE}"
ARTIFACT_DIR="${ARTIFACT_DIR:-$ROOT_DIR/tmp/e2e/docker-baseline-$(date +%s)}"
PROJECT_NAME="${PROJECT_NAME:-bootroot-e2e-baseline-$$}"
MAX_CYCLES="${MAX_CYCLES:-2}"
TIMEOUT_SECS="${TIMEOUT_SECS:-45}"
COMPOSE_FILE="$ROOT_DIR/docker-compose.yml"
COMPOSE_TEST_FILE="$ROOT_DIR/docker-compose.test.yml"
COMPOSE_SERVICES="openbao postgres step-ca bootroot-http01"
BOOTROOT_BIN="${BOOTROOT_BIN:-$ROOT_DIR/target/debug/bootroot}"
BOOTROOT_REMOTE_BIN="${BOOTROOT_REMOTE_BIN:-$ROOT_DIR/target/debug/bootroot-remote}"
MOCK_OPENBAO_PORT="${MOCK_OPENBAO_PORT:-18200}"

PHASE_LOG="$ARTIFACT_DIR/phases.log"
RUNNER_LOG="$ARTIFACT_DIR/runner.log"
SERVICES_TSV="$ARTIFACT_DIR/services.tsv"
SCENARIO_ID=""
LAST_PHASE="init"
LAST_NODE="n/a"
LAST_SERVICE="n/a"
LAST_PATHS=""
MOCK_OPENBAO_PID=""

set_context() {
  LAST_PHASE="$1"
  LAST_NODE="$2"
  LAST_SERVICE="$3"
  LAST_PATHS="${4:-}"
}

log_phase() {
  local phase="$1"
  local node="$2"
  local service="$3"
  local now
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"ts":"%s","phase":"%s","scenario":"%s","node":"%s","service":"%s"}\n' \
    "$now" "$phase" "$SCENARIO_ID" "$node" "$service" >>"$PHASE_LOG"
}

fail_with_context() {
  local message="$1"
  printf '%s\n' "$message" >&2
  printf 'failure_context: phase=%s node=%s service=%s paths=%s\n' \
    "$LAST_PHASE" "$LAST_NODE" "$LAST_SERVICE" "$LAST_PATHS" >&2
  exit 1
}

# `lib/leftovers.sh` aborts through `fail`; here that is the
# context-carrying report above.
fail() {
  fail_with_context "$1"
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

ensure_prerequisites() {
  ensure_openssl
  command -v docker >/dev/null 2>&1 || fail_with_context "docker is required"
  docker compose version >/dev/null 2>&1 || fail_with_context "docker compose is required"
  command -v python3 >/dev/null 2>&1 || fail_with_context "python3 is required"
  command -v curl >/dev/null 2>&1 || fail_with_context "curl is required"
  [ -x "$BOOTROOT_BIN" ] || fail_with_context "bootroot binary not executable: $BOOTROOT_BIN"
  [ -x "$BOOTROOT_REMOTE_BIN" ] || fail_with_context "bootroot-remote binary not executable: $BOOTROOT_REMOTE_BIN"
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
  docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" up -d $COMPOSE_SERVICES
}

# Teardown output goes to the run log rather than to `/dev/null`: a
# teardown that removed nothing has to be distinguishable from one that
# removed everything.  The status is the caller's to decide — the
# start-of-run call tolerates a failure, `cleanup` does not.
compose_down() {
  docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" down -v --remove-orphans >>"$RUNNER_LOG" 2>&1
}

capture_artifacts() {
  docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" ps >"$ARTIFACT_DIR/compose-ps.log" 2>&1 || true
  docker compose -p "$PROJECT_NAME" -f "$COMPOSE_FILE" -f "$COMPOSE_TEST_FILE" logs --no-color >"$ARTIFACT_DIR/compose-logs.log" 2>&1 || true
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

generate_workspace() {
  python3 "$ROOT_DIR/scripts/impl/generate-baseline-workspace.py" \
    --scenario-file "$SCENARIO_FILE" \
    --artifact-dir "$ARTIFACT_DIR"

  SCENARIO_ID="$(python3 - "$ARTIFACT_DIR/layout.json" <<'PY'
import json
import sys
with open(sys.argv[1], encoding='utf-8') as fh:
    layout = json.load(fh)
print(layout['scenario_id'])
PY
)"

  python3 - "$ARTIFACT_DIR/layout.json" >"$SERVICES_TSV" <<'PY'
import json
import sys
with open(sys.argv[1], encoding='utf-8') as fh:
    layout = json.load(fh)
for svc in layout['services']:
    fields = [
        svc['node_id'],
        svc['service_name'],
        svc['work_dir'],
        svc['role_id_path'],
        svc['secret_id_path'],
        svc['eab_file_path'],
        svc['agent_config_path'],
        svc['ca_bundle_path'],
        svc['summary_json_path'],
        svc['state_path'],
        svc['hostname'],
        svc['domain'],
        svc['instance_id'],
    ]
    print("\t".join(fields))
PY
}

start_mock_openbao() {
  # The mock persists its synthetic CA cert + key under this dir so
  # `refresh_leaves` can re-sign each service's leaf with the CA the
  # bundle actually trusts. Without that step the `bootroot verify`
  # chain check added in #627 rejects the self-signed workspace leaf
  # against the mock CA bundle.
  export MOCK_OPENBAO_TRUST_DIR="$ARTIFACT_DIR/mock-trust"
  mkdir -p "$MOCK_OPENBAO_TRUST_DIR"
  python3 "$ROOT_DIR/scripts/impl/mock-openbao-server.py" >/dev/null 2>&1 &
  MOCK_OPENBAO_PID="$!"
  if ! wait_for_mock_openbao; then
    fail_with_context "mock OpenBao did not become healthy"
  fi
}

refresh_leaves() {
  # Re-issue each service's leaf cert with the CA the mock most
  # recently served under `<service>/current/`. The baseline harness
  # uses a stub bootroot-agent (`exit 0`), so the production path that
  # would re-sign the leaf via the renewal predicate never fires;
  # without this step `bootroot verify` would correctly refuse a leaf
  # that does not chain to the bundle trust_sync wrote.
  while IFS=$'\t' read -r node service work_dir role_id_path secret_id_path eab_file_path agent_config_path ca_bundle_path summary_json_path state_path hostname domain instance_id; do
    local current_dir="$MOCK_OPENBAO_TRUST_DIR/$service/current"
    local ca_cert="$current_dir/ca.crt"
    local ca_key="$current_dir/ca.key"
    if [ ! -f "$ca_cert" ] || [ ! -f "$ca_key" ]; then
      continue
    fi
    local leaf_cert="$work_dir/certs/${service}.crt"
    local leaf_key="$work_dir/certs/${service}.key"
    local dns_name="${instance_id}.${service}.${hostname}.${domain}"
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
    cp "$sign_dir/leaf.crt" "$leaf_cert"
    cp "$sign_dir/leaf.key" "$leaf_key"
    chmod 0600 "$leaf_cert" "$leaf_key"
    rm -rf "$sign_dir"
  done <"$SERVICES_TSV"
}

bootstrap_all() {
  while IFS=$'\t' read -r node service work_dir role_id_path secret_id_path eab_file_path agent_config_path ca_bundle_path summary_json_path state_path hostname domain instance_id; do
    set_context "bootstrap" "$node" "$service" "$work_dir"
    log_phase "bootstrap" "$node" "$service"
    local output_file="$ARTIFACT_DIR/bootstrap-output-${node}-${service}.json"
    if ! (
      cd "$work_dir"
      "$BOOTROOT_REMOTE_BIN" bootstrap \
        --openbao-url "http://127.0.0.1:$MOCK_OPENBAO_PORT" \
        --registration-id "$service" \
        --service-name "$service" \
        --role-id-path "$role_id_path" \
        --secret-id-path "$secret_id_path" \
        --eab-file-path "$eab_file_path" \
        --agent-config-path "$agent_config_path" \
        --agent-domain "$domain" \
        --profile-hostname "$hostname" \
        --profile-instance-id "$instance_id" \
        --profile-cert-path "certs/${service}.crt" \
        --profile-key-path "certs/${service}.key" \
        --ca-bundle-path "$ca_bundle_path" \
        --output json
    ) >"$output_file" 2>>"$RUNNER_LOG"; then
      fail_with_context "bootroot-remote bootstrap failed"
    fi
  done <"$SERVICES_TSV"
}

assert_state_and_isolation() {
  python3 - "$SERVICES_TSV" "$ARTIFACT_DIR" <<'PY'
import base64
import hashlib
import json
import sys
from pathlib import Path

services = []
for line in Path(sys.argv[1]).read_text(encoding='utf-8').splitlines():
    if not line.strip():
        continue
    node, service, work_dir, role_id_path, secret_id_path, eab_file_path, agent_config_path, ca_bundle_path, summary_json_path, state_path, hostname, domain, instance_id = line.split('\t')
    services.append(
        {
            "node": node,
            "service": service,
            "work_dir": Path(work_dir),
            "secret_id_path": Path(secret_id_path),
            "eab_file_path": Path(eab_file_path),
            "agent_config_path": Path(agent_config_path),
            "ca_bundle_path": Path(ca_bundle_path),
            "state_path": Path(state_path),
        }
    )

artifact = Path(sys.argv[2])
secret_paths = set()
eab_paths = set()
config_paths = set()
for item in services:
    service = item["service"]
    node = item["node"]
    state = json.loads(item["state_path"].read_text(encoding='utf-8'))
    entry = state["services"][service]
    if entry["delivery_mode"] != "remote-bootstrap":
        raise SystemExit(f"delivery_mode mismatch for {service}: {entry['delivery_mode']}")

    secret_value = item["secret_id_path"].read_text(encoding='utf-8').strip()
    if secret_value != f"synced-secret-id-{service}-v1":
        raise SystemExit(f"secret_id mismatch for {service}: {secret_value}")

    eab = json.loads(item["eab_file_path"].read_text(encoding='utf-8'))
    if eab.get("kid") != f"synced-kid-{service}-v1" or eab.get("hmac") != f"synced-hmac-{service}-v1":
        raise SystemExit(f"eab mismatch for {service}")

    agent_config = item["agent_config_path"].read_text(encoding='utf-8')
    expected_hmac = f"synced-responder-hmac-{service}-v1"
    if expected_hmac not in agent_config:
        raise SystemExit(f"responder hmac missing in agent config for {service}")

    # The mock now returns a real self-signed CA per (service, version),
    # so derive the expected fingerprint from the bundle PEM rather than
    # the previous hardcoded `sha256("{service}-v1")` placeholder. Issue
    # #622 enforces that every fingerprint in `trust.trusted_ca_sha256`
    # is actually present in the bundle, so the two must agree.
    ca_bundle_contents = item["ca_bundle_path"].read_text(encoding='utf-8')
    pem_blocks = []
    in_block = False
    buffer = []
    for line in ca_bundle_contents.splitlines():
        if line.strip() == "-----BEGIN CERTIFICATE-----":
            in_block = True
            buffer = []
        elif line.strip() == "-----END CERTIFICATE-----":
            if in_block:
                pem_blocks.append("".join(buffer))
            in_block = False
        elif in_block:
            buffer.append(line.strip())
    if not pem_blocks:
        raise SystemExit(f"ca_bundle has no CERTIFICATE block for {service}")
    expected_fp = hashlib.sha256(base64.b64decode(pem_blocks[0])).hexdigest()
    if expected_fp not in agent_config:
        raise SystemExit(f"trusted_ca_sha256 missing in agent config for {service}")

    output_file = artifact / f"bootstrap-output-{node}-{service}.json"
    if not output_file.exists():
        raise SystemExit(f"bootstrap output missing for {service}")
    summary = json.loads(output_file.read_text(encoding='utf-8'))
    for key in ["secret_id", "eab", "responder_hmac", "trust_sync"]:
        status = summary[key]["status"]
        if status not in ("applied", "unchanged"):
            raise SystemExit(f"summary status mismatch for {service}:{key} => {status}")

    secret_paths.add(str(item["secret_id_path"]))
    eab_paths.add(str(item["eab_file_path"]))
    config_paths.add(str(item["agent_config_path"]))

if len(secret_paths) != len(services):
    raise SystemExit("secret_id path collision detected")
if len(eab_paths) != len(services):
    raise SystemExit("eab path collision detected")
if len(config_paths) != len(services):
    raise SystemExit("agent_config path collision detected")
PY
}

run_verify_all() {
  while IFS=$'\t' read -r node service work_dir role_id_path secret_id_path eab_file_path agent_config_path ca_bundle_path summary_json_path state_path hostname domain instance_id; do
    set_context "verify" "$node" "$service" "$agent_config_path"
    log_phase "verify" "$node" "$service"
    (
      cd "$work_dir"
      "$BOOTROOT_BIN" verify \
        --registration-id "$service" \
        --agent-config "$agent_config_path" \
        --agent-binary "$work_dir/bin/bootroot-agent" \
        >/dev/null
    )
  done <"$SERVICES_TSV"
}

cleanup() {
  local status=$?
  local cleanup_status=0
  if [ -n "$MOCK_OPENBAO_PID" ]; then
    kill "$MOCK_OPENBAO_PID" >/dev/null 2>&1 || true
    wait "$MOCK_OPENBAO_PID" 2>/dev/null || true
  fi

  while IFS=$'\t' read -r node service work_dir role_id_path secret_id_path eab_file_path agent_config_path ca_bundle_path summary_json_path state_path; do
    log_phase "cleanup" "$node" "$service"
  done <"$SERVICES_TSV" 2>/dev/null || true

  capture_artifacts
  # Nothing is torn down before the startup assertion passed: what is on
  # this host then belongs to whoever put it there, and removing it is
  # exactly what the assertion refused to do.
  if stack_owned; then
    if ! compose_down; then
      echo "run-baseline: teardown failed; see ${RUNNER_LOG}" >&2
      cleanup_status=1
    fi
    report_leftover_containers "$COMPOSE_FILE" "run-baseline cleanup" "$RUN_INSTANCE" || cleanup_status=1
  fi
  exit_with_cleanup_status "$status" "$cleanup_status"
}

main() {
  mkdir -p "$ARTIFACT_DIR"
  : >"$PHASE_LOG"
  : >"$RUNNER_LOG"

  trap cleanup EXIT

  ensure_prerequisites
  allocate_run_ports
  # The assertion comes first, before the teardown and before anything
  # else that could remove a container.  A `down -v` at this project
  # would take a real install on this host with it, volumes and all, and
  # leave the check reading a daemon it had just cleaned — and a killed
  # run's leftovers, which the check exists to report, are
  # indistinguishable from that install to everything but an operator.
  assert_no_leftover_containers "$COMPOSE_FILE" "run-baseline startup" "$RUN_INSTANCE"
  # Past the assertion nothing here is anyone else's, so the stack
  # becomes this run's to remove.  Nothing used to tear it down at the
  # start of a run at all, so a previous run killed before its own
  # teardown was found only when `up` collided with the containers it
  # had left.  The teardown takes the volumes, networks and orphans the
  # assertion does not look at, and may legitimately find nothing to do,
  # so its status is not fatal.
  mark_stack_owned
  compose_down || true

  generate_workspace

  compose_up
  start_mock_openbao

  local cycle
  for cycle in $(seq 1 "$MAX_CYCLES"); do
    bootstrap_all
  done

  assert_state_and_isolation
  refresh_leaves
  run_verify_all

  cp -f "$ARTIFACT_DIR/layout.json" "$ARTIFACT_DIR/layout-final.json"
}

main "$@"
