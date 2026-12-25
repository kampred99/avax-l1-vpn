#!/usr/bin/env bash
# =============================================================================
# run-4node-chain.sh — launch a local 4-node Avalanche L1 (Subnet-EVM) network
# from network/testnets-0/genesis.json and verify it end-to-end.
#
# Usage (from repo root):
#   ./network/testnets-0/run-4node-chain.sh            # core verification
#   ./network/testnets-0/run-4node-chain.sh --full     # + dev chain, real signed
#                                                       # transfers, quorum test
#   ./network/testnets-0/run-4node-chain.sh stop       # teardown any running net
#
# Core mode boots 4 avalanchego validators, creates the testnets-0 chain from
# this folder's genesis.json, and verifies chainId + all genesis balances via
# RPC, an eth_call value-transfer simulation and its negative test.
# Full mode additionally creates the repo dev chain (chain/genesis.json, funded
# with the well-known Anvil dev key #0) and sends real transactions, then
# pauses one validator (3/4 stake) to prove liveness, and resumes it to prove
# catch-up. Requires `cast` (Foundry) for the checks.
#
# Binary resolution (first hit wins):
#   env overrides: AVALANCHEGO_BIN  PLUGIN_DIR  RUNNER_BIN  CAST_BIN  DATA_DIR
#   then PATH, then the sandbox layout /home/z/my-project/tools/...
# The Subnet-EVM plugin must be named by its VM ID inside PLUGIN_DIR:
#   srEXiWaHuhNyGwPUi444Tu47ZEDwxTWrbQiuD7FmgSAQ6X7Dy
# (if only a `subnet-evm` binary is present, it is copied under that name).
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
GENESIS="${GENESIS:-$SCRIPT_DIR/genesis.json}"
DEV_GENESIS="$REPO_ROOT/chain/genesis.json"
VM_ID="srEXiWaHuhNyGwPUi444Tu47ZEDwxTWrbQiuD7FmgSAQ6X7Dy"
DATA_DIR="${DATA_DIR:-$SCRIPT_DIR/.data/chain-run}"
NODES=4
ENDPOINT="${ENDPOINT:-localhost:8080}"
MODE="${1:-run}"

fail() { echo "FAIL: $*" >&2; exit 1; }
note() { echo "==> $*"; }

# --- resolve binaries -------------------------------------------------------
resolve_bin() { # $1=env var name, $2=bin name, $3=fallback abs path
    local envval bin
    envval="${!1:-}"
    if [[ -n "$envval" && -x "$envval" ]]; then echo "$envval"; return; fi
    if bin="$(command -v "$2" 2>/dev/null)"; then echo "$bin"; return; fi
    if [[ -x "$3" ]]; then echo "$3"; return; fi
    echo ""
}
AVALANCHEGO_BIN="$(resolve_bin AVALANCHEGO_BIN avalanchego /home/z/my-project/tools/avalanchego/avalanchego-v1.14.1/avalanchego)"
RUNNER_BIN="$(resolve_bin RUNNER_BIN avalanche-network-runner /home/z/my-project/tools/network-runner/avalanche-network-runner)"
CAST_BIN="$(resolve_bin CAST_BIN cast /home/z/my-project/tools/foundry/cast)"
[[ -x "$AVALANCHEGO_BIN" ]] || fail "avalanchego binary not found (set AVALANCHEGO_BIN)"
[[ -x "$RUNNER_BIN" ]]       || fail "avalanche-network-runner binary not found (set RUNNER_BIN)"
[[ -x "$CAST_BIN" ]]         || fail "cast (Foundry) not found (set CAST_BIN)"
[[ -f "$GENESIS" ]]           || fail "genesis not found: $GENESIS"
command -v jq >/dev/null     || fail "jq is required"

PLUGIN_DIR="${PLUGIN_DIR:-$(dirname "$AVALANCHEGO_BIN")/plugins}"
if [[ ! -x "$PLUGIN_DIR/$VM_ID" ]]; then
    if [[ -x "$PLUGIN_DIR/subnet-evm" ]]; then
        cp "$PLUGIN_DIR/subnet-evm" "$PLUGIN_DIR/$VM_ID"
    else
        fail "Subnet-EVM plugin not found in $PLUGIN_DIR (need $VM_ID or subnet-evm)"
    fi
fi

runner() { "$RUNNER_BIN" control "$@" --endpoint "$ENDPOINT"; }

stop_network() {
    note "stopping network + runner server"
    "$RUNNER_BIN" control stop --endpoint "$ENDPOINT" --request-timeout 3m >/dev/null 2>&1 || true
    if [[ "${OWN_SERVER:-0}" == "1" && -f "$DATA_DIR/server.pid" ]] \
        && kill -0 "$(cat "$DATA_DIR/server.pid")" 2>/dev/null; then
        kill "$(cat "$DATA_DIR/server.pid")" 2>/dev/null || true
    fi
    rm -f "$DATA_DIR/server.pid"
}

if [[ "$MODE" == "stop" ]]; then stop_network; echo "stopped."; exit 0; fi
FULL=0
[[ "$MODE" == "--full" ]] && FULL=1

EXPECTED_CHAINID="$(jq -r '.config.chainId' "$GENESIS")"
note "testnets-0 genesis: $GENESIS (chainId $EXPECTED_CHAINID)"
if [[ $FULL -eq 1 ]]; then
    [[ -f "$DEV_GENESIS" ]] || fail "dev genesis not found: $DEV_GENESIS"
    note "full mode: dev genesis $DEV_GENESIS (chainId $(jq -r .config.chainId "$DEV_GENESIS"))"
fi

# --- start runner server + 4-node network -----------------------------------
mkdir -p "$DATA_DIR"
OWN_SERVER=0
if "$RUNNER_BIN" control rpc_version --endpoint "$ENDPOINT" --request-timeout 5s >/dev/null 2>&1; then
    note "reusing runner server on $ENDPOINT (stopping any old network first)"
    "$RUNNER_BIN" control stop --endpoint "$ENDPOINT" --request-timeout 3m >/dev/null 2>&1 || true
else
    if [[ -f "$DATA_DIR/server.pid" ]] && kill -0 "$(cat "$DATA_DIR/server.pid")" 2>/dev/null; then
        kill "$(cat "$DATA_DIR/server.pid")" 2>/dev/null || true; sleep 1
    fi
    rm -f "$DATA_DIR/server.pid"
    note "starting runner server (logs: $DATA_DIR/server.log)"
    nohup "$RUNNER_BIN" server --log-level info --port ":8080" --grpc-gateway-port ":8081" \
        > "$DATA_DIR/server.log" 2>&1 &
    echo $! > "$DATA_DIR/server.pid"
    OWN_SERVER=1
    sleep 3
    "$RUNNER_BIN" control rpc_version --endpoint "$ENDPOINT" --request-timeout 5s >/dev/null \
        || fail "runner server failed to start (see $DATA_DIR/server.log)"
fi
trap stop_network EXIT

note "starting $NODES-node network (this can take a few minutes)"
rm -rf "$DATA_DIR/root-data"
runner start --request-timeout 10m \
    --number-of-nodes="$NODES" \
    --avalanchego-path "$AVALANCHEGO_BIN" \
    --plugin-dir "$PLUGIN_DIR" \
    --root-data-dir "$DATA_DIR/root-data" \
    --blockchain-specs "[{\"vm_name\":\"subnetevm\",\"genesis\":\"$GENESIS\"}]" \
    | tee "$DATA_DIR/start-output.log" | tail -1 | cut -c1-160

# --- discover chain RPC endpoints (URLs are /ext/bc/<chainID>/rpc) -----------
mapfile -t ALL_URLS < <("$RUNNER_BIN" control list-rpcs --endpoint "$ENDPOINT" --request-timeout 2m 2>/dev/null \
    | grep -o "http://127.0.0.1:[0-9]*/ext/bc/[^\"]*/rpc" | sort -u)
mapfile -t T_URLS < <(printf '%s\n' "${ALL_URLS[@]}" | while read -r u; do
    [[ -n "$u" && "$("$CAST_BIN" chain-id --rpc-url "$u" 2>/dev/null)" == "$EXPECTED_CHAINID" ]] && echo "$u"; done)
[[ ${#T_URLS[@]} -ge 1 ]] || fail "testnets-0 chain RPC not found"
RPC="${T_URLS[0]}"
note "testnets-0 chain RPC: $RPC (nodes serving: ${#T_URLS[@]})"

# --- core verification -------------------------------------------------------
ERRORS=0
check() { # $1=description, $2=expected, $3=actual
    if [[ "$2" == "$3" ]]; then echo "PASS: $1 ($3)"; else echo "FAIL: $1 — expected [$2] got [$3]"; ERRORS=$((ERRORS+1)); fi
}
check "chainId" "$EXPECTED_CHAINID" "$("$CAST_BIN" chain-id --rpc-url "$RPC")"

note "verifying every funded genesis balance"
while read -r addr bal; do
    want="$(echo "${bal#0x}" | tr 'A-F' 'a-f')"
    got_hex="$("$CAST_BIN" to-hex "$("$CAST_BIN" balance "$addr" --rpc-url "$RPC")" | sed 's/^0x//' | tr 'A-F' 'a-f')"
    check "balance $addr" "$want" "$got_hex"
done < <(jq -r '.alloc | to_entries[] | select(.value.balance != "0x0") | "\(.key) \(.value.balance)"' "$GENESIS")

FUNDED="$(jq -r '[.alloc | to_entries[] | select(.value.balance != "0x0") | .key][0]' "$GENESIS")"
note "eth_call value-transfer simulation from $FUNDED (no key available for funded addresses)"
"$CAST_BIN" call 0x000000000000000000000000000000000000dEaD --from "$FUNDED" --value 1ether --rpc-url "$RPC" >/dev/null \
    && echo "PASS: eth_call 1 DVPN transfer executes" || { echo "FAIL: eth_call transfer"; ERRORS=$((ERRORS+1)); }
if "$CAST_BIN" call "$FUNDED" --from 0x000000000000000000000000000000000000dEaD --value 1ether --rpc-url "$RPC" >/dev/null 2>&1; then
    echo "FAIL: empty-balance sender should be rejected"; ERRORS=$((ERRORS+1))
else
    echo "PASS: empty-balance sender correctly rejected (insufficient funds)"
fi

if [[ $FULL -eq 1 ]]; then
    # --- dev chain: real signed transfers + quorum ---------------------------
    note "creating dev chain from chain/genesis.json (Anvil dev key #0 is funded there)"
    "$RUNNER_BIN" control create-blockchains --endpoint "$ENDPOINT" --request-timeout 10m \
        "[{\"vm_name\":\"subnetevm\",\"genesis\":\"$DEV_GENESIS\"}]" \
        | tee "$DATA_DIR/devchain-output.log" | tail -1 | cut -c1-160
    sleep 3
    mapfile -t ALL_URLS < <("$RUNNER_BIN" control list-rpcs --endpoint "$ENDPOINT" --request-timeout 2m 2>/dev/null \
        | grep -o "http://127.0.0.1:[0-9]*/ext/bc/[^\"]*/rpc" | sort -u)
    DEV_CHAINID="$(jq -r .config.chainId "$DEV_GENESIS")"
    mapfile -t D_URLS < <(printf '%s\n' "${ALL_URLS[@]}" | while read -r u; do
        [[ "$("$CAST_BIN" chain-id --rpc-url "$u" 2>/dev/null)" == "$DEV_CHAINID" ]] && echo "$u"; done)
    [[ ${#D_URLS[@]} -eq "$NODES" ]] || fail "dev chain not served by all $NODES nodes (got ${#D_URLS[@]})"
    DRPC="${D_URLS[0]}"; NODE4_RPC="${D_URLS[$((NODES-1))]}"
    DEV_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80  # public Anvil key #0
    note "sending real signed transfers on dev chain ($DRPC)"
    mapfile -t TO_ADDRS < <(grep -o 'address=0x[0-9a-fA-F]*' "$SCRIPT_DIR/keys.txt" | cut -d= -f2 | head -4)
    for i in 1 2 3; do
        if tx="$("$CAST_BIN" send "${TO_ADDRS[$((i-1))]}" --private-key "$DEV_KEY" --value 1000ether --rpc-url "$DRPC" \
            | grep -E '^(transactionHash|blockNumber|status)' | tr '\n' ' ')"; [[ -n "$tx" ]]; then
            echo "PASS: tx$i $tx"
        else echo "FAIL: tx$i on dev chain"; ERRORS=$((ERRORS+1)); fi
    done
    BLK="$("$CAST_BIN" block-number --rpc-url "$DRPC")"
    [[ "$BLK" -ge 3 ]] && echo "PASS: block production advanced to $BLK" || { echo "FAIL: block $BLK < 3"; ERRORS=$((ERRORS+1)); }

    note "quorum test: pausing node4 (chain must finalize with 3/4 stake)"
    "$RUNNER_BIN" control pause-node node4 --endpoint "$ENDPOINT" --request-timeout 2m >/dev/null
    sleep 2
    if tx="$("$CAST_BIN" send "${TO_ADDRS[3]}" --private-key "$DEV_KEY" --value 500ether --rpc-url "$DRPC" \
        | grep -E '^(transactionHash|blockNumber|status)' | tr '\n' ' ')"; [[ -n "$tx" ]]; then
        echo "PASS: tx with node4 paused $tx"
    else echo "FAIL: no tx finalized with node4 paused"; ERRORS=$((ERRORS+1)); fi
    "$RUNNER_BIN" control resume-node node4 --endpoint "$ENDPOINT" --request-timeout 2m >/dev/null
    sleep 8
    CATCHUP="$("$CAST_BIN" block-number --rpc-url "$NODE4_RPC")"
    HEAD="$("$CAST_BIN" block-number --rpc-url "$DRPC")"
    if [[ "$CATCHUP" -ge "$HEAD" ]]; then echo "PASS: node4 caught up (block $CATCHUP)"; else
        echo "FAIL: node4 at $CATCHUP < head $HEAD"; ERRORS=$((ERRORS+1)); fi
fi

note "done. $ERRORS failure(s)."
exit "$ERRORS"
