#!/usr/bin/env bash
set -euo pipefail

# Docker-backed E2E harness for step-ca's certificate SANs (#733) and,
# alongside them, its metrics listener (#864) — both are top-level keys
# in the `ca.json` bootroot co-owns with the step-ca OpenBao Agent
# sidecar, and both are read by step-ca at boot only, so both fail the
# same way if the template and the sidecar are not carried along.
#
# `step ca init` used to be invoked with a compile-time `--dns`
# constant, so step-ca's own serving certificate carried no SAN for the
# address `--stepca-bind` publishes it on.  Any consumer that is not on
# the bootroot host had to reach the ACME directory by that address and
# TLS verification failed there, which is a hard stop for every off-host
# consumer installed through the remote-bootstrap path.
#
# Scenarios A and B each use their own stack:
#
#   scenario-a  fresh path — `infra install --stepca-bind <ip>:9000`
#               then `bootroot init` on an empty workspace
#   scenario-b  already-initialized path — `init` on loopback first,
#               then `infra install --stepca-bind <ip>:9000` and a
#               second `init`
#   scenario-c  metrics-only upgrade — on the stack scenario B leaves,
#               `metricsAddress` is stripped and step-ca restarted
#               without it, then `init` runs with `dnsNames` already
#               settled, so nothing but the metrics address moves
#   scenario-d  TLS-only upgrade — on the same stack, restore a minimum
#               of 1.2, verify TLS 1.2 works, then re-init and verify
#               only TLS 1.3 works, including after a sidecar render
#
# Scenarios A and B assert the same three contracts against the running
# step-ca:
#
#   - the presented certificate carries `IP Address:<ip>` (an IP SAN,
#     not a `DNS:` entry, which would not satisfy verification of a
#     connection made to that address)
#   - `curl --cacert <ca-bundle> https://<ip>:9000/acme/acme/directory`
#     returns the ACME directory with no hostname-verification error
#   - `ca.json` and the template it is re-rendered from both carry
#     `metricsAddress: ":9102"`, and step-ca serves Prometheus
#     exposition data there to a client on the compose network
#
# Scenario A additionally brings Prometheus up and waits for the
# `step-ca` scrape job the bundled config has always declared to report
# `up`, which is the claim an operator reads and is not the same as the
# endpoint answering a direct fetch.
#
# Scenario B additionally asserts that the repair is non-destructive:
# the root and intermediate fingerprints are unchanged across the
# second `init`, and the CA bundle captured *before* it still validates
# the chain afterwards.
#
# Scenario C isolates the metrics gate.  A and B both move `dnsNames`,
# so neither can tell an `init` that carried the reload sequence for the
# name set from one that carried it for the metrics address; C removes
# the name change and asserts the listener still comes back — with the
# CA material, and the chain a consumer already trusts, untouched.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

# shellcheck source=lib/leftovers.sh
. "$SCRIPT_DIR/lib/leftovers.sh"

ARTIFACT_DIR="${ARTIFACT_DIR:-$ROOT_DIR/tmp/e2e/docker-stepca-san-$(date +%s)}"
mkdir -p "$ARTIFACT_DIR"
ARTIFACT_DIR="$(cd "$ARTIFACT_DIR" && pwd)"
COMPOSE_FILE="${COMPOSE_FILE:-$ROOT_DIR/docker-compose.yml}"
# Where `infra install` and `init` write every compose override.
COMPOSE_OVERRIDES_DIR="$(dirname "$COMPOSE_FILE")/compose-overrides"
COMPOSE_TEST_FILE="${COMPOSE_TEST_FILE:-$ROOT_DIR/docker-compose.test.yml}"
WORKSPACE_DIR="${WORKSPACE_DIR:-$ARTIFACT_DIR/workspace}"
SECRETS_DIR="${SECRETS_DIR:-$ROOT_DIR/secrets}"
BOOTROOT_BIN="${BOOTROOT_BIN:-$ROOT_DIR/target/debug/bootroot}"
INFRA_READY_ATTEMPTS="${INFRA_READY_ATTEMPTS:-40}"
INFRA_READY_DELAY_SECS="${INFRA_READY_DELAY_SECS:-3}"
OPENBAO_READY_ATTEMPTS="${OPENBAO_READY_ATTEMPTS:-40}"
OPENBAO_READY_DELAY_SECS="${OPENBAO_READY_DELAY_SECS:-2}"
STEPCA_READY_ATTEMPTS="${STEPCA_READY_ATTEMPTS:-40}"
STEPCA_READY_DELAY_SECS="${STEPCA_READY_DELAY_SECS:-3}"
CA_JSON_ATTEMPTS="${CA_JSON_ATTEMPTS:-10}"
CA_JSON_DELAY_SECS="${CA_JSON_DELAY_SECS:-2}"
# Prometheus scrapes on a 15s interval (`monitoring/prometheus.yml`), so
# a target that is going to come up does so well inside this window; the
# budget is generous because the first scrape has to wait for the
# container to finish starting as well.
PROMETHEUS_READY_ATTEMPTS="${PROMETHEUS_READY_ATTEMPTS:-40}"
PROMETHEUS_READY_DELAY_SECS="${PROMETHEUS_READY_DELAY_SECS:-3}"
# Profile the monitoring services are gated behind in both bundled
# compose files.  Named on the bring-up of `prometheus` and on every
# teardown: a `down` that does not name it leaves the container behind
# on the Compose versions that build their removal list from the model
# rather than from the project label, and the leftover check that closes
# the run reports `<instance>-prometheus` as residue.
MONITORING_PROFILE="${MONITORING_PROFILE:-lan}"
# Must exceed the OpenBao Agent render interval bootroot writes into the
# sidecar config (`STATIC_SECRET_RENDER_INTERVAL`, 30s), so at least one
# full render cycle is observed before the stability re-check.
STEPCA_RENDER_STABILITY_SECS="${STEPCA_RENDER_STABILITY_SECS:-40}"

PHASE_LOG="$ARTIFACT_DIR/phases.log"
RUN_LOG="$ARTIFACT_DIR/run.log"
INIT_RAW_LOG="$ARTIFACT_DIR/init.raw.log"
CERT_META_DIR="$ARTIFACT_DIR/cert-meta"
SNAPSHOT_DIR="$ARTIFACT_DIR/snapshots"

# Non-loopback bind exercised by the harness.  Defaults to the docker
# bridge gateway for the same reason `run-reinit-recovery.sh` does:
# every host that can run this harness already has the `docker0`
# interface, and the address is non-loopback for the purposes of
# `validate_stepca_bind`.  A specific (non-wildcard) bind sidesteps the
# `--stepca-advertise-addr` requirement that wildcard binds carry.
STEPCA_BIND_HOST_DEFAULT="172.17.0.1"
STEPCA_BIND_HOST="${STEPCA_BIND_HOST:-$STEPCA_BIND_HOST_DEFAULT}"
STEPCA_BIND_PORT="${STEPCA_BIND_PORT:-9000}"
STEPCA_BIND_ADDR="${STEPCA_BIND_ADDR:-${STEPCA_BIND_HOST}:${STEPCA_BIND_PORT}}"
STEPCA_OVERRIDE_PATH="$COMPOSE_OVERRIDES_DIR/docker-compose.stepca-exposed.yml"

DEFAULT_STEPCA_PASSWORD="stepca-san"
DEFAULT_HTTP_HMAC="dev-hmac"
CURRENT_PHASE="startup"

# Pin POSTGRES_HOST_PORT for the compose stack: docker-compose.yml's
# default moved from 5432 to 5433 in #588 §4c; the harness expects
# 5432 (CI runners free that port before the matrix) so pin it
# explicitly here to keep compose port mapping aligned with admin
# probes and the host-side admin DSN.
export OPENBAO_HOST_PORT="${OPENBAO_HOST_PORT:-8200}"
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
  echo "[stepca-san][${CURRENT_PHASE}] $message" >&2
  exit 1
}

on_error() {
  local line="$1"
  echo "[stepca-san] failed at phase=${CURRENT_PHASE} line=${line}" >&2
  echo "[stepca-san] artifact dir: ${ARTIFACT_DIR}" >&2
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
  compose --profile "$MONITORING_PROFILE" down -v --remove-orphans >>"$RUN_LOG" 2>&1
}

# Stops the stack without touching the named volumes.
#
# `infra install` pre-binds every core service's *localhost* published
# port (`preflight_compose_published_ports`) before running `docker
# compose up`, and that preflight fires even when a bind override intent
# is recorded — `infra install` always brings the stack up on the base
# compose file.  Scenario B's second install therefore has to run
# against a stopped stack, or the preflight aborts on the ports the
# first init's own containers still hold.  `down -v` is not an option
# there: it would destroy the OpenBao and PostgreSQL volumes the
# already-initialized CA path depends on.
compose_stop() {
  compose stop >/dev/null 2>&1 || true
}

run_bootroot() {
  ( cd "$WORKSPACE_DIR" && "$BOOTROOT_BIN" "$@" )
}

# Prints the step-ca OpenBao Agent sidecar's container name.
#
# Named directly rather than driven through `compose`: the sidecar is
# declared in the agent override file `init` writes under `secrets/`,
# which this harness's compose file set does not include, so compose
# does not know the service exists.
#
# The name is the recorded instance plus the suffix, resolved through
# the same helper the leftover check uses — not `COMPOSE_PROJECT_NAME`,
# which the Rust wrapper sets to a value that is not an instance name,
# and not a hard-coded `bootroot`, which would quietly name the wrong
# container the day this harness takes an `--instance-name`.  Resolved
# per call because `.env` is written by `init`, not by the bring-up.
stepca_agent_container() {
  local instance
  instance="$(resolve_recorded_instance_name "$(dirname "$COMPOSE_FILE")")" \
    || fail "could not resolve the recorded instance name from $(dirname "$COMPOSE_FILE")/.env"
  printf '%s-openbao-agent-stepca\n' "$instance"
}

# Finding *an* `openssl` on PATH is not enough. macOS ships LibreSSL as
# /usr/bin/openssl, and LibreSSL 3.3.6 has no `x509 -ext` — an OpenSSL
# 1.1.1 addition, and how `assert_stepca_ip_san` below reads step-ca's
# subjectAltName. Probe for that option rather than for the string
# `OpenSSL` in `openssl version`: the harness needs the capability, not
# a particular implementation, and a build that grows the option should
# pass.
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

capture_artifacts() {
  compose ps >"$ARTIFACT_DIR/compose-ps.log" 2>&1 || true
  compose logs --no-color >"$ARTIFACT_DIR/compose-logs.log" 2>&1 || true
  if [ -f "$SECRETS_DIR/config/ca.json" ]; then
    jq -c '{dnsNames, metricsAddress, tls}' "$SECRETS_DIR/config/ca.json" \
      >"$ARTIFACT_DIR/ca-json-dns-names.log" 2>&1 || true
  fi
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
      echo "run-stepca-san: teardown failed; see ${RUN_LOG}" >&2
      cleanup_status=1
    fi
    report_leftover_containers "$COMPOSE_FILE" "run-stepca-san cleanup" || cleanup_status=1
  fi
  exit_with_cleanup_status "$status" "$cleanup_status"
}

reset_workspace() {
  # Wipe every artefact a previous scenario left behind so each stack
  # starts from a genuinely fresh CA.
  rm -f "$WORKSPACE_DIR/state.json"
  rm -rf "$SECRETS_DIR/config" "$SECRETS_DIR/certs" "$SECRETS_DIR/db" \
    "$SECRETS_DIR/secrets" "$SECRETS_DIR/openbao" "$SECRETS_DIR/step-ca" \
    "$SECRETS_DIR/templates" "$SECRETS_DIR/responder" \
    "$SECRETS_DIR/password.txt" "$SECRETS_DIR/password.txt.new"
  rm -f "$ROOT_DIR/.env"
  rm -rf "$COMPOSE_OVERRIDES_DIR"
}

# ---------------------------------------------------------------------------
# Readiness probes
# ---------------------------------------------------------------------------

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

# Waits for step-ca to complete a TLS handshake on the published bind.
# The repair path restarts step-ca so it re-issues its serving leaf from
# the rewritten `dnsNames`; the container is Started before the ACME
# listener accepts connections.
wait_for_stepca_tls() {
  local addr="$1"
  local attempt
  for attempt in $(seq 1 "$STEPCA_READY_ATTEMPTS"); do
    if openssl s_client -connect "$addr" </dev/null >/dev/null 2>&1; then
      return 0
    fi
    sleep "$STEPCA_READY_DELAY_SECS"
  done
  fail "step-ca did not present a TLS certificate at $addr"
}

# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------

# Concatenates the root and intermediate into the same shape a consumer
# receives as its distributed CA bundle.
build_ca_bundle() {
  local out="$1"
  [ -f "$SECRETS_DIR/certs/root_ca.crt" ] || fail "missing $SECRETS_DIR/certs/root_ca.crt"
  [ -f "$SECRETS_DIR/certs/intermediate_ca.crt" ] \
    || fail "missing $SECRETS_DIR/certs/intermediate_ca.crt"
  cat "$SECRETS_DIR/certs/root_ca.crt" "$SECRETS_DIR/certs/intermediate_ca.crt" >"$out"
}

# Asserts the presented leaf carries the bind address as an `iPAddress`
# SAN.  A `DNS:<ip>` entry does NOT satisfy verification of a connection
# made to that IP, so the assertion is deliberately on `IP Address:`.
assert_stepca_ip_san() {
  local label="$1"
  mkdir -p "$CERT_META_DIR"
  local san_file="$CERT_META_DIR/${label}-stepca-san.txt"
  wait_for_stepca_tls "${STEPCA_BIND_HOST}:${STEPCA_BIND_PORT}"
  openssl s_client -connect "${STEPCA_BIND_HOST}:${STEPCA_BIND_PORT}" </dev/null 2>/dev/null \
    | openssl x509 -noout -ext subjectAltName >"$san_file" 2>&1 \
    || fail "[$label] failed to read step-ca's subjectAltName at ${STEPCA_BIND_ADDR}"
  if ! grep -q "IP Address:${STEPCA_BIND_HOST}" "$san_file"; then
    {
      echo "[$label] step-ca SAN dump:"
      cat "$san_file"
    } >>"$RUN_LOG"
    fail "[$label] step-ca certificate is missing 'IP Address:${STEPCA_BIND_HOST}' (see $san_file)"
  fi
}

# Asserts a plain hostname-verifying client reaches the ACME directory
# through the published address using only the CA bundle.
assert_acme_directory_reachable() {
  local label="$1"
  local bundle="$2"
  local out="$ARTIFACT_DIR/acme-directory-${label}.json"
  local attempt
  for attempt in $(seq 1 "$STEPCA_READY_ATTEMPTS"); do
    if curl --cacert "$bundle" --tlsv1.3 --tls-max 1.3 -fsS -m 10 \
        "https://${STEPCA_BIND_ADDR}/acme/acme/directory" >"$out" 2>>"$RUN_LOG"; then
      if jq -e '.newNonce' "$out" >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep "$STEPCA_READY_DELAY_SECS"
  done
  fail "[$label] curl --cacert could not fetch https://${STEPCA_BIND_ADDR}/acme/acme/directory (see $out)"
}

# The minimum is numeric in both co-owned files. Check the template by
# replacing its database directive before parsing it, just as the agent does.
assert_stepca_tls_profile() {
  local label="$1"
  local bundle="$2"
  python3 - "$SECRETS_DIR/config/ca.json" "$SECRETS_DIR/templates/ca.json.ctmpl" <<'PYTLS' \
    || fail "[$label] ca.json or ca.json.ctmpl has the wrong TLS minimum"
import json
import re
import sys
from pathlib import Path

for name in sys.argv[1:]:
    raw = Path(name).read_text()
    raw = re.sub(r'{{ with secret .*?{{ end }}', 'dsn', raw)
    value = json.loads(raw)["tls"]["minVersion"]
    assert type(value) is float and value == 1.3, (name, value)
PYTLS
  assert_acme_directory_reachable "$label" "$bundle"
  local out="$ARTIFACT_DIR/tls12-refused-${label}.log"
  if openssl s_client -connect "$STEPCA_BIND_ADDR" -tls1_2 \
      -CAfile "$bundle" -verify_return_error </dev/null >"$out" 2>&1; then
    fail "[$label] step-ca accepted TLS 1.2"
  fi
  grep -qi 'alert protocol version' "$out" \
    || fail "[$label] expected a TLS protocol-version refusal (see $out)"
}

# `ca.json` is co-owned: bootroot writes it during `init`, and the
# step-ca OpenBao Agent sidecar re-renders it from `ca.json.ctmpl` every
# render interval.  A short retry absorbs a render landing between
# `init` returning and this read; it does NOT absorb a stale render,
# because a sidecar still holding the previous template would never
# produce the expected set (which is what
# `assert_ca_json_dns_names_stable` pins down).
assert_ca_json_dns_names() {
  local label="$1"
  shift
  local ca_json="$SECRETS_DIR/config/ca.json"
  local expected
  expected="$(printf '%s\n' "$@" | jq -R . | jq -s -c .)"
  local actual=""
  local attempt
  for attempt in $(seq 1 "$CA_JSON_ATTEMPTS"); do
    if [ -f "$ca_json" ]; then
      actual="$(jq -c '.dnsNames' "$ca_json" 2>/dev/null || true)"
      [ "$expected" = "$actual" ] && break
    fi
    sleep "$CA_JSON_DELAY_SECS"
  done
  [ -f "$ca_json" ] || fail "[$label] missing $ca_json"
  if [ "$expected" != "$actual" ]; then
    fail "[$label] ca.json dnsNames mismatch: expected $expected got $actual"
  fi
  # The OpenBao-Agent template must carry the same set, otherwise the
  # next agent render inside the container regresses the SAN set.
  local ctmpl="$SECRETS_DIR/templates/ca.json.ctmpl"
  [ -f "$ctmpl" ] || fail "[$label] missing $ctmpl"
  local name
  for name in "$@"; do
    grep -q "\"$name\"" "$ctmpl" \
      || fail "[$label] ca.json.ctmpl does not carry dnsNames entry '$name'"
  done
}

# Asserts `ca.json` carries the fixed metrics address, and that the
# template it is re-rendered from carries it too.
#
# `metricsAddress` is what starts step-ca's Prometheus listener at all:
# the pinned binary takes the address through no flag and no environment
# variable, so the file is the only place it can come from, and a
# template missing it hands the next agent render a `ca.json` that
# silently turns the listener off again (issue #864).  Retries for the
# same reason `assert_ca_json_dns_names` does — a render can land
# between `init` returning and this read.
assert_ca_json_metrics_address() {
  local label="$1"
  local ca_json="$SECRETS_DIR/config/ca.json"
  local expected='":9102"'
  local actual=""
  local attempt
  for attempt in $(seq 1 "$CA_JSON_ATTEMPTS"); do
    if [ -f "$ca_json" ]; then
      actual="$(jq -c '.metricsAddress' "$ca_json" 2>/dev/null || true)"
      [ "$expected" = "$actual" ] && break
    fi
    sleep "$CA_JSON_DELAY_SECS"
  done
  [ -f "$ca_json" ] || fail "[$label] missing $ca_json"
  if [ "$expected" != "$actual" ]; then
    fail "[$label] ca.json metricsAddress mismatch: expected $expected got $actual"
  fi
  local ctmpl="$SECRETS_DIR/templates/ca.json.ctmpl"
  [ -f "$ctmpl" ] || fail "[$label] missing $ctmpl"
  grep -q '"metricsAddress": ":9102"' "$ctmpl" \
    || fail "[$label] ca.json.ctmpl does not carry metricsAddress \":9102\""
}

# Asserts step-ca actually serves Prometheus exposition data on 9102,
# fetched from *inside* the compose network.
#
# The fetch runs in the OpenBao container rather than on the host on
# purpose: 9102 is `expose`d and deliberately not published, so a probe
# that succeeded from the host would mean the network boundary this
# endpoint's only protection rests on had been widened.  OpenBao's image
# is the same busybox-carrying Alpine the monitoring integration test
# already fetches through, and `step-ca` is the compose service name
# Prometheus itself scrapes by.
assert_stepca_metrics_endpoint() {
  local label="$1"
  local out="$ARTIFACT_DIR/stepca-metrics-${label}.txt"
  local attempt
  for attempt in $(seq 1 "$STEPCA_READY_ATTEMPTS"); do
    if compose exec -T openbao wget -qO- "http://step-ca:9102/metrics" \
        >"$out" 2>>"$RUN_LOG"; then
      if grep -q '^# HELP ' "$out"; then
        return 0
      fi
    fi
    sleep "$STEPCA_READY_DELAY_SECS"
  done
  fail "[$label] step-ca served no Prometheus metrics at http://step-ca:9102/metrics from inside the compose network (see $out)"
}

# Asserts step-ca serves nothing on 9102 — the state an installation
# predating the setting is in, and the baseline scenario C's upgrade is
# measured against.
#
# step-ca is waited for first, on its ACME port.  Without that, a fetch
# failing because the container is still coming back up reads exactly
# like one failing because the listener is gone, and the baseline would
# pass on a step-ca that was simply not there yet — which would make the
# "it came back" assertion afterwards meaningless.  Past the wait the
# process is serving, and 9102 answering or not is a statement about the
# configuration alone.
#
# Then polls rather than probing once, because a container that has not
# finished stopping still answers on the old listener.  The listener
# exists or it does not, so the first empty fetch is conclusive and only
# one that never goes away runs the loop out.
assert_stepca_metrics_endpoint_absent() {
  local label="$1"
  local out="$ARTIFACT_DIR/stepca-metrics-${label}.txt"
  local attempt
  wait_for_stepca_tls "${STEPCA_BIND_HOST}:${STEPCA_BIND_PORT}"
  for attempt in $(seq 1 "$STEPCA_READY_ATTEMPTS"); do
    if ! compose exec -T openbao wget -qO- "http://step-ca:9102/metrics" \
        >"$out" 2>>"$RUN_LOG"; then
      return 0
    fi
    if ! grep -q '^# HELP ' "$out"; then
      return 0
    fi
    sleep "$STEPCA_READY_DELAY_SECS"
  done
  fail "[$label] step-ca still served Prometheus metrics on 9102 after ca.json was stripped of metricsAddress (see $out)"
}

# Asserts Prometheus itself reports the `step-ca` scrape job healthy.
#
# The endpoint check above proves step-ca answers; this proves the target
# `monitoring/prometheus.yml` has always declared actually resolves to
# it.  The two can disagree — a job name, a `metrics_path` or a target
# host that no longer matches the service would leave the endpoint
# serving and the target down — and it is the target the operator reads.
#
# Prometheus sits behind the `lan`/`public` profiles, so it is brought up
# by name here rather than by the harness's plain `up`; `grafana` is left
# alone, because it publishes a host port this harness has no reason to
# claim.  The API is queried from inside the container for the same
# reason the metrics fetch is: Prometheus publishes no host port either.
#
# `--no-deps` is load-bearing.  Prometheus `depends_on` step-ca and
# OpenBao, and `compose()` here names only the base and test files —
# `init` started step-ca with the `--stepca-bind` override on top, so
# without this flag Compose would find the running container diverging
# from the model it can see and recreate step-ca *without* the exposed
# bind, taking the SAN and ACME assertions that follow with it.  Both
# dependencies are already up: this is the last assertion of a scenario
# that has been talking to them throughout.
assert_prometheus_scrapes_stepca() {
  local label="$1"
  local out="$ARTIFACT_DIR/prometheus-targets-${label}.json"
  compose --profile "$MONITORING_PROFILE" up -d --no-deps prometheus \
    >>"$RUN_LOG" 2>&1 || fail "[$label] could not start prometheus"
  local attempt
  for attempt in $(seq 1 "$PROMETHEUS_READY_ATTEMPTS"); do
    if compose exec -T prometheus wget -qO- \
        "http://localhost:9090/api/v1/targets" >"$out" 2>>"$RUN_LOG"; then
      if jq -e '[.data.activeTargets[]
                 | select(.labels.job == "step-ca" and .health == "up")]
                | length > 0' "$out" >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep "$PROMETHEUS_READY_DELAY_SECS"
  done
  fail "[$label] Prometheus never reported the step-ca scrape target as up (see $out)"
}

# Re-checks the name set after a full agent render interval has elapsed.
#
# This is the assertion that actually proves the repair sticks: the
# step-ca sidecar keeps rendering `ca.json` from the template it loaded
# at start-up, so an `init` that rewrote `ca.json` without also
# regenerating the template and restarting the sidecar would look
# correct for a few seconds and then silently regress — and step-ca
# would drop the address SAN on its next restart.
assert_ca_json_dns_names_stable() {
  local label="$1"
  shift
  sleep "$STEPCA_RENDER_STABILITY_SECS"
  assert_ca_json_dns_names "$label" "$@"
  # The metrics address is co-owned with the same sidecar and has the
  # same failure mode: an `init` that wrote it without regenerating the
  # template and restarting the sidecar would look correct until the
  # next render took the listener away again (issue #864).
  assert_ca_json_metrics_address "$label"
  assert_stepca_tls_profile "$label" "$SECRETS_DIR/certs/root_ca.crt"
}

snapshot_ca_fingerprints() {
  local label="$1"
  local dir="$SNAPSHOT_DIR/$label"
  mkdir -p "$dir"
  openssl x509 -in "$SECRETS_DIR/certs/root_ca.crt" -noout -fingerprint -sha256 \
    >"$dir/root_ca.fingerprint"
  openssl x509 -in "$SECRETS_DIR/certs/intermediate_ca.crt" -noout -fingerprint -sha256 \
    >"$dir/intermediate_ca.fingerprint"
  build_ca_bundle "$dir/ca-bundle.pem"
}

assert_ca_fingerprints_unchanged() {
  local label="$1"
  local dir="$SNAPSHOT_DIR/$label"
  local before after
  before="$(cat "$dir/root_ca.fingerprint")"
  after="$(openssl x509 -in "$SECRETS_DIR/certs/root_ca.crt" -noout -fingerprint -sha256)"
  [ "$before" = "$after" ] \
    || fail "[$label] root_ca.crt fingerprint changed (before='$before' after='$after')"
  before="$(cat "$dir/intermediate_ca.fingerprint")"
  after="$(openssl x509 -in "$SECRETS_DIR/certs/intermediate_ca.crt" -noout -fingerprint -sha256)"
  [ "$before" = "$after" ] \
    || fail "[$label] intermediate_ca.crt fingerprint changed (before='$before' after='$after')"
}

# ---------------------------------------------------------------------------
# bootroot drivers
# ---------------------------------------------------------------------------

install_infra() {
  run_bootroot infra install --compose-file "$COMPOSE_FILE" "$@" >>"$RUN_LOG" 2>&1
}

# First `init` of a stack: OpenBao is uninitialised, so init generates
# the root token and unseal keys itself and provisions the database.
run_first_init() {
  local summary_json="$1"
  local raw_log="$2"
  wait_for_postgres_admin
  wait_for_openbao_listening "http://127.0.0.1:${OPENBAO_HOST_PORT}"
  # `infra install` writes state.json (to record the bind intent) before
  # init runs, so init's overwrite-state prompt fires; ca.json and
  # password.txt prompt too on a rerun, and `db-provision` adds its own
  # confirmation.  Answer all four with their per-prompt flags and run
  # with stdin closed, which proves the run needs no TTY (#735).
  if ! BOOTROOT_LANG=en run_bootroot init \
    --compose-file "$COMPOSE_FILE" \
    --secrets-dir "$SECRETS_DIR" \
    --summary-json "$summary_json" \
    --enable auto-generate,show-secrets,db-provision \
    --stepca-password "$DEFAULT_STEPCA_PASSWORD" \
    --http-hmac "$DEFAULT_HTTP_HMAC" \
    --no-eab \
    --save-unseal-keys \
    --overwrite-password \
    --overwrite-ca-json \
    --overwrite-state \
    --confirm-db-provision \
    --db-user "step" \
    --db-name "stepca" \
    --responder-url "http://localhost:${HTTP01_ADMIN_HOST_PORT:-8080}" \
    --skip responder-check </dev/null >"$raw_log" 2>&1; then
    {
      echo "bootroot init failed (raw tail):"
      tail -n 200 "$raw_log" || true
    } >>"$RUN_LOG"
    fail "bootroot init failed"
  fi
}

# Second `init` of the same stack (scenario B).  OpenBao is already
# initialised and comes back sealed after `infra install` recreates the
# container, so the root token and unseal keys captured by the first
# pass are replayed.  The runtime DSN is taken from `ca.json` — the
# first init rotated the temporary `.env` password out — and
# `db-provision` is left off so the existing role is not re-ALTERed.
run_second_init() {
  local first_summary="$1"
  local summary_json="$2"
  local raw_log="$3"
  local root_token unseal_keys db_dsn
  root_token="$(jq -r '.root_token // empty' "$first_summary")"
  [ -n "$root_token" ] || fail "failed to parse root_token from $first_summary"
  unseal_keys="$(jq -r '.unseal_keys | join(",")' "$first_summary")"
  [ -n "$unseal_keys" ] || fail "failed to parse unseal_keys from $first_summary"
  db_dsn="$(jq -r '.db.dataSource // empty' "$SECRETS_DIR/config/ca.json")"
  [ -n "$db_dsn" ] || fail "failed to parse db.dataSource from ca.json"

  wait_for_postgres_admin
  wait_for_openbao_listening "http://127.0.0.1:${OPENBAO_HOST_PORT}"
  # `db-provision` is off here, so `--confirm-db-provision` is
  # deliberately not passed: the three overwrite flags are enough to run
  # with stdin closed, which also shows the confirmation flag is
  # independent of the feature rather than implied by it (#735).
  if ! BOOTROOT_LANG=en run_bootroot init \
    --compose-file "$COMPOSE_FILE" \
    --secrets-dir "$SECRETS_DIR" \
    --summary-json "$summary_json" \
    --enable auto-generate,show-secrets \
    --root-token "$root_token" \
    --unseal-key "$unseal_keys" \
    --stepca-password "$DEFAULT_STEPCA_PASSWORD" \
    --http-hmac "$DEFAULT_HTTP_HMAC" \
    --db-dsn "$db_dsn" \
    --no-eab \
    --save-unseal-keys \
    --overwrite-password \
    --overwrite-ca-json \
    --overwrite-state \
    --responder-url "http://localhost:${HTTP01_ADMIN_HOST_PORT:-8080}" \
    --skip responder-check </dev/null >"$raw_log" 2>&1; then
    {
      echo "second bootroot init failed (raw tail):"
      tail -n 200 "$raw_log" || true
    } >>"$RUN_LOG"
    fail "second bootroot init failed"
  fi
}

# ---------------------------------------------------------------------------
# Scenario A: fresh install already carrying the bind intent
# ---------------------------------------------------------------------------

scenario_a_fresh_install_with_bind() {
  log_phase "scenario-a-install"
  compose_down
  reset_workspace
  install_infra --stepca-bind "$STEPCA_BIND_ADDR"

  local bind
  bind="$(jq -r '.stepca_bind_addr // empty' "$WORKSPACE_DIR/state.json")"
  [ "$bind" = "$STEPCA_BIND_ADDR" ] \
    || fail "[scenario-a] state.json stepca_bind_addr='$bind' expected '$STEPCA_BIND_ADDR'"
  [ -f "$STEPCA_OVERRIDE_PATH" ] \
    || fail "[scenario-a] expected compose override at $STEPCA_OVERRIDE_PATH"

  log_phase "scenario-a-init"
  run_first_init "$ARTIFACT_DIR/init-summary-a.json" "$ARTIFACT_DIR/init-a.raw.log"

  log_phase "scenario-a-assert"
  # `step ca init --dns` received the derived set, so the CA was created
  # with the bind IP in `dnsNames` — no reconciliation was needed.
  assert_ca_json_dns_names "scenario-a" \
    "localhost" "bootroot-ca" "stepca.internal" "$STEPCA_BIND_HOST"
  # A fresh `init` configures the metrics listener too: `step ca init`
  # emits no `metricsAddress`, so this is the reconciliation's work.
  assert_stepca_tls_profile "scenario-a" "$SECRETS_DIR/certs/root_ca.crt"
  assert_ca_json_metrics_address "scenario-a"
  assert_stepca_metrics_endpoint "scenario-a"
  assert_stepca_ip_san "scenario-a"
  build_ca_bundle "$ARTIFACT_DIR/ca-bundle-a.pem"
  assert_acme_directory_reachable "scenario-a" "$ARTIFACT_DIR/ca-bundle-a.pem"
  # Last, because it is the one assertion here that starts a container:
  # the scrape job the operator actually reads, on the clean install the
  # issue's test plan names.  The endpoint answering a direct fetch and
  # Prometheus resolving its declared target to it are two claims.
  assert_prometheus_scrapes_stepca "scenario-a"
}

# ---------------------------------------------------------------------------
# Scenario B: repair an already-initialized CA
# ---------------------------------------------------------------------------

scenario_b_repair_initialized_ca() {
  log_phase "scenario-b-install-loopback"
  compose_down
  reset_workspace
  install_infra

  log_phase "scenario-b-init-loopback"
  run_first_init "$ARTIFACT_DIR/init-summary-b1.json" "$ARTIFACT_DIR/init-b1.raw.log"

  # No bind intent recorded: the name set must be exactly the three
  # defaults, i.e. today's behaviour is unchanged.
  assert_ca_json_dns_names "scenario-b-loopback" \
    "localhost" "bootroot-ca" "stepca.internal"

  # Capture the CA bundle a consumer would already hold *before* the
  # repair, so the post-repair check proves the chain survived it.
  snapshot_ca_fingerprints "scenario-b"

  log_phase "scenario-b-install-bind"
  # Free the localhost ports the running stack holds so `infra install`'s
  # published-port preflight passes; the volumes (and therefore the
  # initialized OpenBao and the provisioned database) survive.  The
  # install's own `docker compose up` starts the services again.
  compose_stop
  install_infra --stepca-bind "$STEPCA_BIND_ADDR"
  local bind
  bind="$(jq -r '.stepca_bind_addr // empty' "$WORKSPACE_DIR/state.json")"
  [ "$bind" = "$STEPCA_BIND_ADDR" ] \
    || fail "[scenario-b] state.json stepca_bind_addr='$bind' expected '$STEPCA_BIND_ADDR'"

  log_phase "scenario-b-init-repair"
  run_second_init "$ARTIFACT_DIR/init-summary-b1.json" \
    "$ARTIFACT_DIR/init-summary-b2.json" "$ARTIFACT_DIR/init-b2.raw.log"

  log_phase "scenario-b-assert"
  # `step ca init` must NOT have been re-run: the CA identity is intact.
  assert_ca_fingerprints_unchanged "scenario-b"
  assert_ca_json_dns_names "scenario-b-repaired" \
    "localhost" "bootroot-ca" "stepca.internal" "$STEPCA_BIND_HOST"
  assert_stepca_tls_profile "scenario-b" "$SNAPSHOT_DIR/scenario-b/ca-bundle.pem"
  assert_ca_json_metrics_address "scenario-b-repaired"
  assert_stepca_metrics_endpoint "scenario-b"
  assert_stepca_ip_san "scenario-b"
  # The bundle captured before the repair — what an already-provisioned
  # consumer holds — still validates the chain step-ca presents.
  assert_acme_directory_reachable "scenario-b" "$SNAPSHOT_DIR/scenario-b/ca-bundle.pem"

  log_phase "scenario-b-assert-stable"
  # The repair must survive the step-ca sidecar's next render: the agent
  # was already running with the pre-repair template when `init` started.
  assert_ca_json_dns_names_stable "scenario-b-stable" \
    "localhost" "bootroot-ca" "stepca.internal" "$STEPCA_BIND_HOST"
}

# ---------------------------------------------------------------------------
# Scenario C: an installation that predates the metrics setting
# ---------------------------------------------------------------------------

# Runs against the stack scenario B leaves behind, so the CA is already
# initialized and the bind intent is already recorded: this `init` finds
# `dnsNames` settled and moves nothing but `metricsAddress`.
#
# That is the upgrade every existing installation takes, and it is the
# one case gating the template, the sidecar restart and the step-ca
# restart on `dnsNames` alone would silently skip — leaving the operator
# a rewritten `ca.json` and a scrape target still down (issue #864).
# Scenario B exercises the same sequence, but drives it from a changed
# name set, so it cannot tell the two gates apart.
scenario_c_metrics_only_upgrade() {
  log_phase "scenario-c-strip-metrics"
  snapshot_ca_fingerprints "scenario-c"

  # The sidecar re-renders `ca.json` from a template that still carries
  # the key, so it is stopped for the length of the setup: otherwise the
  # next render decides whether step-ca boots against the stripped
  # document, and the baseline below becomes a coin toss.  `init`
  # restarts it as part of the sequence under test.
  local agent_container
  agent_container="$(stepca_agent_container)"
  docker stop "$agent_container" >>"$RUN_LOG" 2>&1 \
    || fail "[scenario-c] could not stop $agent_container"

  local ca_json="$SECRETS_DIR/config/ca.json"
  local stripped="$ARTIFACT_DIR/ca-json-scenario-c-stripped.json"
  jq 'del(.metricsAddress)' "$ca_json" >"$stripped" \
    || fail "[scenario-c] could not strip metricsAddress from $ca_json"
  cp "$stripped" "$ca_json"
  [ "$(jq -c '.metricsAddress' "$ca_json")" = "null" ] \
    || fail "[scenario-c] metricsAddress survived the strip"

  # step-ca reads the key at boot only, so the listener scenario B left
  # running outlives the edit until the container is restarted onto it.
  compose restart step-ca >>"$RUN_LOG" 2>&1 \
    || fail "[scenario-c] could not restart step-ca onto the stripped ca.json"
  assert_stepca_metrics_endpoint_absent "scenario-c-baseline"

  log_phase "scenario-c-init-upgrade"
  run_second_init "$ARTIFACT_DIR/init-summary-b1.json" \
    "$ARTIFACT_DIR/init-summary-c.json" "$ARTIFACT_DIR/init-c.raw.log"

  log_phase "scenario-c-assert"
  # The upgrade must not re-run `step ca init`: the root and
  # intermediate keys an existing deployment is built on stay put.
  assert_ca_fingerprints_unchanged "scenario-c"
  # Unchanged, which is the whole point — the reload was driven by the
  # metrics address alone.
  assert_ca_json_dns_names "scenario-c" \
    "localhost" "bootroot-ca" "stepca.internal" "$STEPCA_BIND_HOST"
  assert_ca_json_metrics_address "scenario-c"
  assert_stepca_metrics_endpoint "scenario-c"
  # The bundle a consumer provisioned before the upgrade still validates
  # the chain, so the upgrade is invisible to everything already issued.
  assert_acme_directory_reachable "scenario-c" "$SNAPSHOT_DIR/scenario-c/ca-bundle.pem"

  log_phase "scenario-c-assert-stable"
  # And it survives the restarted sidecar's next render, which is what
  # separates an `init` that regenerated the template from one that only
  # rewrote the file the sidecar is about to overwrite.
  assert_ca_json_dns_names_stable "scenario-c-stable" \
    "localhost" "bootroot-ca" "stepca.internal" "$STEPCA_BIND_HOST"
}

# Isolates the TLS-only reload gate: no other managed key changes, and
# nothing outside init restarts step-ca after the upgrade.
scenario_d_tls_only_upgrade() {
  log_phase "scenario-d-restore-tls12"
  snapshot_ca_fingerprints "scenario-d"
  local agent_container
  agent_container="$(stepca_agent_container)"
  docker stop "$agent_container" >>"$RUN_LOG" 2>&1
  local ca_json="$SECRETS_DIR/config/ca.json"
  local restored="$ARTIFACT_DIR/ca-json-scenario-d-tls12.json"
  jq '.tls.minVersion = 1.2' "$ca_json" >"$restored"
  cp "$restored" "$ca_json"
  compose restart step-ca >>"$RUN_LOG" 2>&1
  wait_for_stepca_tls "$STEPCA_BIND_ADDR"
  curl --cacert "$SNAPSHOT_DIR/scenario-d/ca-bundle.pem" \
    --tlsv1.2 --tls-max 1.2 -fsS -m 10 \
    "https://${STEPCA_BIND_ADDR}/acme/acme/directory" \
    >"$ARTIFACT_DIR/acme-directory-scenario-d-tls12.json" 2>>"$RUN_LOG" \
    || fail "[scenario-d] TLS 1.2 baseline did not serve the ACME directory"
  jq -e '.newNonce' "$ARTIFACT_DIR/acme-directory-scenario-d-tls12.json" >/dev/null

  log_phase "scenario-d-init-upgrade"
  run_second_init "$ARTIFACT_DIR/init-summary-c.json" \
    "$ARTIFACT_DIR/init-summary-d.json" "$ARTIFACT_DIR/init-d.raw.log"
  log_phase "scenario-d-assert"
  assert_ca_fingerprints_unchanged "scenario-d"
  assert_stepca_tls_profile "scenario-d" "$SNAPSHOT_DIR/scenario-d/ca-bundle.pem"
  log_phase "scenario-d-assert-stable"
  assert_ca_json_dns_names_stable "scenario-d-stable" \
    "localhost" "bootroot-ca" "stepca.internal" "$STEPCA_BIND_HOST"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
  mkdir -p "$ARTIFACT_DIR" "$WORKSPACE_DIR" "$CERT_META_DIR" "$SNAPSHOT_DIR"
  : >"$PHASE_LOG"
  : >"$RUN_LOG"
  trap cleanup EXIT
  trap 'on_error $LINENO' ERR

  ensure_prerequisites
  ensure_bind_host_available "$STEPCA_BIND_HOST" STEPCA_BIND_HOST

  # The assertion comes first, before the teardown and before anything
  # else that could remove a container.  A `down -v` at this project
  # would take a real install on this host with it, volumes and all, and
  # leave the check reading a daemon it had just cleaned — and a killed
  # run's leftovers, which the check exists to report, are
  # indistinguishable from that install to everything but an operator.
  assert_no_leftover_containers "$COMPOSE_FILE" "run-stepca-san startup"
  # Past the assertion nothing here is anyone else's, so the stack
  # becomes this run's to remove.  The teardown takes the volumes,
  # networks and orphans the assertion does not look at, and may
  # legitimately find nothing to do, so its status is not fatal.
  mark_stack_owned
  compose_down || true

  scenario_a_fresh_install_with_bind
  scenario_b_repair_initialized_ca
  # Chained onto scenario B's stack rather than given its own: the case
  # it exercises only exists on a CA that is already initialized and
  # already carries the recorded bind, which is precisely what B leaves.
  scenario_c_metrics_only_upgrade
  scenario_d_tls_only_upgrade

  log_phase "done"
}

main "$@"
