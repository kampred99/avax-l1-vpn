#!/usr/bin/env bash
# Measure signed-probe handshake/liveness latency for one or more dVPN nodes.
# Usage: scripts/bench-handshake.sh <node-url>[,<node-url>] [rounds]
set -euo pipefail
NODES="${1:-http://127.0.0.1:8443}"
ROUNDS="${2:-5}"
command -v dvpn-client >/dev/null 2>&1 || { echo "dvpn-client not found (run setup.sh client)" >&2; exit 1; }
exec dvpn-client probe --nodes "$NODES" --rounds "$ROUNDS" --json
