#!/usr/bin/env bash
# run-4nodes.sh -- 4-node smoke test for the Avalanche L1 dVPN (mock-WireGuard mode).
#
# Starts 4 dvpn-node instances in the background (no root, no kernel WireGuard,
# no chain connection -- --settlement/--operator/--usdc are config-only in mock
# mode), waits until every /v1/info answers HTTP 200, then runs dvpn-client
# `discover` and `probe` against all 4 nodes and checks the results.
#
# USAGE:
#   Run from the REPO ROOT:  ./network/testnets-0/run-4nodes.sh
#   Manual cleanup:         ./network/testnets-0/run-4nodes.sh stop
#
# ENV OVERRIDES (optional):
#   BIN_DIR         Directory holding dvpn-node and dvpn-client
#                   (default: extracted v0.6.1 release dir)
#   DVPN_NODE_BIN   Full path to a custom dvpn-node binary
#   DVPN_CLIENT_BIN Full path to a custom dvpn-client binary
#
# SUCCESS CRITERIA:
#   - all 4 nodes reachable (HTTP 200 from each /v1/info)
#   - discover prints 4 NodeInfoResponse blocks with the correct operator addrs
#   - probe reports score=100 and ok=2/2 (or better) per node
# Exits 0 on success, non-zero otherwise. ALWAYS kills the nodes (EXIT trap).

set -euo pipefail

# --- paths ---------------------------------------------------------------
# Absolute paths derived from the script location, so the script also works
# when invoked from the repo root as documented (or from anywhere else).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${SCRIPT_DIR}/.data"

DEFAULT_BIN_DIR="/home/z/my-project/tools/release/extracted/avax-l1-dvpn-v0.6.1-linux-x86_64"
BIN_DIR="${BIN_DIR:-${DEFAULT_BIN_DIR}}"
DVPN_NODE_BIN="${DVPN_NODE_BIN:-${BIN_DIR}/dvpn-node}"
DVPN_CLIENT_BIN="${DVPN_CLIENT_BIN:-${BIN_DIR}/dvpn-client}"

# --- 4-node test matrix --------------------------------------------------
OPERATORS=(
  0xd51ddC2791199256A61245C033C4E19697C8c6a4
  0xf9f36d964edB88E5535e4E7C100eB2b6e4F2A244
  0xd3fF61474490782089792f5D989dEED00696bA69
  0x353a62b72f7c3fDffbee414047aEBCeCf431bb59
)
PORTS=(18443 18444 18445 18446)      # control-plane HTTP
WG_PORTS=(51821 51822 51823 51824)   # advertised WG UDP endpoints
ASNS=(13335 15133 64500 2914)        # unique per node (client diversity check)
COUNTRIES=(SG JP US DE)
ROLES=(EXIT EXIT EXIT EXIT)
CHAIN_ID=426610
# --settlement / --usdc use binary defaults; never dialed in mock mode.

NODES_URL="http://127.0.0.1:18443,http://127.0.0.1:18444,http://127.0.0.1:18445,http://127.0.0.1:18446"

# --- state ---------------------------------------------------------------
PIDS=()
PID_FILE="${DATA_DIR}/nodes.pids"

log() { printf '[run-4nodes] %s %s\n' "$(date '+%H:%M:%S')" "$*"; }

cleanup() {
  # Kill every PID we started / recorded. Never fails the script.
  if [[ -f "${PID_FILE}" ]]; then
    while read -r p; do
      [[ -n "${p}" ]] || continue
      if kill -0 "${p}" 2>/dev/null; then
        kill "${p}" 2>/dev/null || true
        echo "${p}" >> "${DATA_DIR}/killed.pids"
      fi
    done < "${PID_FILE}"
    : > "${PID_FILE}"   # truncate: recorded PIDs are handled
    wait 2>/dev/null || true
    rm -f "${PID_FILE}"  # remove stale file to keep .data tidy
  fi
  for p in "${PIDS[@]:-}"; do
    [[ -n "${p}" ]] || continue
    kill "${p}" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  return 0
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

stop_mode() {
  # `run-4nodes.sh stop`: kill whatever is in .data/nodes.pids and exit 0.
  log "stop mode: killing PIDs from ${PID_FILE}"
  if [[ -f "${PID_FILE}" ]]; then
    while read -r p; do
      [[ -n "${p}" ]] || continue
      if kill -0 "${p}" 2>/dev/null; then
        kill "${p}" 2>/dev/null || true
        echo "${p}" >> "${DATA_DIR}/killed.pids"
        log "killed PID ${p}"
      else
        log "PID ${p} already gone"
      fi
    done < "${PID_FILE}"
    wait 2>/dev/null || true
    : > "${PID_FILE}"
    rm -f "${PID_FILE}"
  else
    log "no ${PID_FILE} -- nothing to stop"
  fi
  return 0
}

if [[ "${1:-}" == "stop" ]]; then
  trap - EXIT   # stop_mode did the killing already
  stop_mode
  exit 0
fi

# --- pre-flight -----------------------------------------------------------
for b in "${DVPN_NODE_BIN}" "${DVPN_CLIENT_BIN}"; do
  if [[ ! -x "${b}" ]]; then
    echo "ERROR: binary not found/executable: ${b}" >&2
    exit 2
  fi
done

if ! command -v curl >/dev/null 2>&1; then
  echo "ERROR: curl is required" >&2
  exit 2
fi

mkdir -p "${DATA_DIR}"
KEYS_DIRS=()
for i in 0 1 2 3; do
  k="${DATA_DIR}/node-$((i+1))"
  mkdir -p "${k}"
  KEYS_DIRS+=("${k}")
done

log "BIN_DIR=${BIN_DIR}"
log "node=${DVPN_NODE_BIN}"
log "client=${DVPN_CLIENT_BIN}"
log "data dir=${DATA_DIR}"

# --- start nodes ----------------------------------------------------------
for i in 0 1 2 3; do
  n=$((i+1))
  port="${PORTS[$i]}"
  log "starting node-${n}: port=${port} wg=${WG_PORTS[$i]} asn=${ASNS[$i]} country=${COUNTRIES[$i]} operator=${OPERATORS[$i]}"
  nohup "${DVPN_NODE_BIN}" \
    --listen "127.0.0.1:${port}" \
    --keys-dir "${KEYS_DIRS[$i]}" \
    --operator "${OPERATORS[$i]}" \
    --role "${ROLES[$i]}" \
    --country "${COUNTRIES[$i]}" \
    --asn "${ASNS[$i]}" \
    --wg-endpoint "127.0.0.1:${WG_PORTS[$i]}" \
    --chain-id "${CHAIN_ID}" \
    --mock-wg=true \
    > "${DATA_DIR}/node-${n}.log" 2>&1 &
  pid=$!
  PIDS+=("${pid}")
  echo "${pid}" >> "${PID_FILE}"
  log "node-${n} started (PID ${pid}), log: ${DATA_DIR}/node-${n}.log"
done

# --- wait for readiness (HTTP 200 on /v1/info) ---------------------------
READY_TIMEOUT=30   # seconds per node
READY_INTERVAL=0.5

wait_for_node() {
  local port="${1}" name="${2}"
  local deadline=$(( $(date +%s) + READY_TIMEOUT ))
  local code
  while (( $(date +%s) < deadline )); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${port}/v1/info" || true)"
    if [[ "${code}" == "200" ]]; then
      log "${name} ready (HTTP 200 from /v1/info)"
      return 0
    fi
    sleep "${READY_INTERVAL}"
  done
  echo "ERROR: ${name} (port ${port}) did not answer HTTP 200 within ${READY_TIMEOUT}s (last code: ${code:-none})" >&2
  return 1
}

log "waiting for readiness of all 4 nodes (up to ${READY_TIMEOUT}s each)..."
ALL_READY=true
for i in 0 1 2 3; do
  if ! wait_for_node "${PORTS[$i]}" "node-$((i+1))"; then
    ALL_READY=false
  fi
done

if [[ "${ALL_READY}" != "true" ]]; then
  echo "ERROR: not all nodes became ready; see ${DATA_DIR}/node-N.log" >&2
  exit 1
fi
log "all 4 nodes ready"

# --- discover -------------------------------------------------------------
log "running dvpn-client discover against ${NODES_URL}"
DISCOVER_OUT="$("${DVPN_CLIENT_BIN}" discover --nodes "${NODES_URL}" 2>&1)" || true
printf '%s\n' "${DISCOVER_OUT}"

# --- probe ----------------------------------------------------------------
log "running dvpn-client probe (2 rounds) against ${NODES_URL}"
PROBE_OUT="$("${DVPN_CLIENT_BIN}" probe --nodes "${NODES_URL}" --rounds 2 2>&1)" || true
printf '%s\n' "${PROBE_OUT}"

# --- verdict --------------------------------------------------------------
fail() {
  echo "FAIL: $*" | tee -a "${DATA_DIR}/smoke-test-verdict.txt" >&2
  exit 1
}

# 1) discovery: 4 blocks, correct operators
for op in "${OPERATORS[@]}"; do
  lc_op="$(printf '%s' "${op}" | tr '[:upper:]' '[:lower:]')"
  if ! grep -qi "\"operator\": \"${lc_op}\"" <<<"${DISCOVER_OUT}"; then
    fail "discover output missing operator ${op}"
  fi
done
# (4 distinct NodeInfoResponse blocks)
for i in 0 1 2 3; do
  cnt="$(grep -c "^Node http://127.0.0.1:${PORTS[$i]}:" <<<"${DISCOVER_OUT}" || true)"
  if [[ "${cnt}" -lt 1 ]]; then
    fail "discover output missing block for node on port ${PORTS[$i]}"
  fi
done

# 2) probe: score=100 and ok=2/2 (or better) per node
while read -r line; do
  [[ -n "${line}" ]] || continue
  if [[ "${line}" =~ score=([0-9]+) ]]; then
    score="${BASH_REMATCH[1]}"
  else
    fail "probe line without score: ${line}"
  fi
  if [[ "${line}" =~ ok=([0-9]+)/([0-9]+) ]]; then
    okn="${BASH_REMATCH[1]}"; okd="${BASH_REMATCH[2]}"
  else
    fail "probe line without ok count: ${line}"
  fi
  if (( score != 100 )); then
    fail "probe score ${score} != 100 in: ${line}"
  fi
  if (( okn < okd )) || (( okn < 2 )); then
    fail "probe ok=${okn}/${okd} below 2/2 in: ${line}"
  fi
done <<<"$(grep -E 'score=' <<<"${PROBE_OUT}" || true)"

# exactly 4 probe lines (one per node)
probe_lines="$(grep -cE 'score=' <<<"${PROBE_OUT}" || true)"
if [[ "${probe_lines}" -ne 4 ]]; then
  fail "expected 4 probe result lines, got ${probe_lines}"
fi

# 3) reachable: implicit -- probe would fail otherwise; also re-verify:
for i in 0 1 2 3; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${PORTS[$i]}/v1/info" || true)"
  if [[ "${code}" != "200" ]]; then
    fail "node on port ${PORTS[$i]} not reachable (HTTP ${code})"
  fi
done

echo "SUCCESS: 4/4 nodes ready, discover showed all 4 operators, probe score=100 ok>=2/2 on every node"
echo "SUCCESS: 4/4 nodes ready, discover showed all 4 operators, probe score=100 ok>=2/2 on every node" > "${DATA_DIR}/smoke-test-verdict.txt"
exit 0
