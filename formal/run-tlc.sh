#!/usr/bin/env bash
# Runs the TLA+ bounded formal model with TLC.
set -euo pipefail
JAR="${TLA2TOOLS_JAR:-/tmp/opencode/tla/tla2tools.jar}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -f "$JAR" ]]; then
  mkdir -p "$(dirname "$JAR")"
  curl -fsSL -o "$JAR" https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar
fi
exec java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -deadlock \
  -config "${SCRIPT_DIR}/DvpnProtocol.cfg" "${SCRIPT_DIR}/DvpnProtocol.tla"
