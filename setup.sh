#!/usr/bin/env bash
# avax-l1-vpn one-shot installer / configurator
# Usage:
#   sudo ./setup.sh node [options]
#   sudo ./setup.sh client [options]
#   ./setup.sh validator
# Run with --help for all options.

set -euo pipefail

REPO="kampred99/avax-l1-vpn"
DEFAULT_VERSION="v0.6.1"
NODE_KEYS_DIR="/var/lib/dvpn-node"
NODE_ENV_DIR="/etc/dvpn-node"
NODE_ENV_FILE="${NODE_ENV_DIR}/node.env"
NFT_FILE="/etc/nftables.d/dvpn-egress.nft"
UNIT_FILE="/etc/systemd/system/dvpn-node.service"
EGRESS_UNIT_FILE="/etc/systemd/system/dvpn-egress.service"

MODE="node"
VERSION=""
FROM_SOURCE=0
DRY_RUN=0
ASSUME_YES=0

# node options
LISTEN=":8443"
CHAIN_ID="42661"
SETTLEMENT="0x0000000000000000000000000000000000000001"
OPERATOR="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
USDC="0x5FbDB2315678afecb367f032d93F642f64180aa3"
ROLE="EXIT"
COUNTRY="SG"
ASN="13335"
WG_IFACE="wg0"
WG_PORT="51820"
WG_ADDRESS="10.66.0.1/16"
WG_SUBNET="10.66.0.0/16"
WG_ENDPOINT=""
EGRESS_IFACE=""
EGRESS_ALLOW_CIDR=""
EGRESS_BLOCK_CIDR=""
CHAFF_PORT="0"
POLICY_DOMAINS_FILE=""
MAX_PSK_AGE="300"
BATCHES_TOKEN=""
RPC_URL=""
STAKING_ADDR=""
REGISTRY_ADDR=""
OPERATOR_KEY="${DVPN_OPERATOR_KEY:-}"
STAKE_AMOUNT="1ether"

log()  { printf '\033[1;34m[setup]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ ok ]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
avax-l1-vpn setup.sh — install & configure dvpn-node / dvpn-client end-to-end

Usage:
  sudo ./setup.sh node [options]       Install + configure + start node (default)
  sudo ./setup.sh client [options]     Install client binaries + WireGuard tools only
  sudo ./setup.sh validator            Install Avalanche CLI + print validator onboarding steps
  ./setup.sh --help

Common options:
  --version <tag>        Release tag to download (default: latest GitHub release)
  --from-source          Build from ./vpn-rs instead of downloading release (requires cargo)
  --dry-run              Print what would be done without changing the system
  -y, --yes              Non-interactive, accept defaults

Node options:
  --listen <addr>        Control-plane listen address (default :8443)
  --chain-id <id>        Avalanche L1 chain ID (default 42661)
  --settlement <addr>    Settlement.sol address
  --operator <addr>      Operator EVM address (default Anvil #1)
  --usdc <addr>          USDC ERC-20 address on L1
  --role <role>          ENTRY | MIDDLE | EXIT | ALL (default EXIT)
  --country <CC>         ISO-3166 alpha-2 (default SG)
  --asn <num>            ASN (default 13335)
  --wg-iface <if>        WireGuard interface (default wg0)
  --wg-port <port>       WireGuard UDP listen port (default 51820)
  --wg-address <cidr>    Gateway/prefix (default 10.66.0.1/16)
  --wg-subnet <cidr>     VPN client subnet for nftables (default 10.66.0.0/16)
  --wg-endpoint <hp>     Public WireGuard endpoint (default: detected public IP:wg-port)
  --egress-iface <if>    Public egress interface (default: default-route iface)
  --egress-allow-cidr <csv>  Restricted exit: only allow these destination CIDRs
  --egress-block-cidr <csv>  Extra destination CIDRs to block
  --chaff-port <port>    Enable node UDP chaff discard sink (default 0 = off)
  --policy-domains-file <path>  Signed Merkle domain allowlist (one domain/line)
  --max-psk-age <sec>    Fail-closed rekey requirement (default 300, 0=off)
  --batches-token <tok>  Token for GET /v1/batches (default: reuse/generate)

Optional automatic on-chain registration (needs `cast` from Foundry):
  --rpc-url <url> --staking <addr> --registry <addr>
  env DVPN_OPERATOR_KEY=0x...   (never passed on argv; stake() + registerProvider + pricing)
  --stake-amount <eth>          default 1ether

Batches endpoint token is stored in /etc/dvpn-node/node.env (mode 0600), never printed.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    node|client|validator) MODE="$1"; shift ;;
    --version) VERSION="${2:?}"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    --listen) LISTEN="${2:?}"; shift 2 ;;
    --chain-id) CHAIN_ID="${2:?}"; shift 2 ;;
    --settlement) SETTLEMENT="${2:?}"; shift 2 ;;
    --operator) OPERATOR="${2:?}"; shift 2 ;;
    --usdc) USDC="${2:?}"; shift 2 ;;
    --role) ROLE="${2:?}"; shift 2 ;;
    --country) COUNTRY="${2:?}"; shift 2 ;;
    --asn) ASN="${2:?}"; shift 2 ;;
    --wg-iface) WG_IFACE="${2:?}"; shift 2 ;;
    --wg-port) WG_PORT="${2:?}"; shift 2 ;;
    --wg-address) WG_ADDRESS="${2:?}"; shift 2 ;;
    --wg-subnet) WG_SUBNET="${2:?}"; shift 2 ;;
    --wg-endpoint) WG_ENDPOINT="${2:?}"; shift 2 ;;
    --egress-iface) EGRESS_IFACE="${2:?}"; shift 2 ;;
    --egress-allow-cidr) EGRESS_ALLOW_CIDR="${2:?}"; shift 2 ;;
    --egress-block-cidr) EGRESS_BLOCK_CIDR="${2:?}"; shift 2 ;;
    --chaff-port) CHAFF_PORT="${2:?}"; shift 2 ;;
    --policy-domains-file) POLICY_DOMAINS_FILE="${2:?}"; shift 2 ;;
    --max-psk-age) MAX_PSK_AGE="${2:?}"; shift 2 ;;
    --batches-token) BATCHES_TOKEN="${2:?}"; shift 2 ;;
    --rpc-url) RPC_URL="${2:?}"; shift 2 ;;
    --staking) STAKING_ADDR="${2:?}"; shift 2 ;;
    --registry) REGISTRY_ADDR="${2:?}"; shift 2 ;;
    --stake-amount) STAKE_AMOUNT="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done
ROLE="${ROLE^^}"

prompt_default() {
  local __var="$1" __prompt="$2" __default="$3" __val=""
  if [[ "$ASSUME_YES" == "1" || ! -t 0 ]]; then
    __val="$__default"
  else
    read -r -p "${__prompt} [${__default}]: " __val || true
    [[ -z "$__val" ]] && __val="$__default"
  fi
  printf -v "$__var" '%s' "$__val"
}

require_cmd() { command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"; }

run() {
  if [[ "$DRY_RUN" == "1" ]]; then
    printf '[dry-run] %s\n' "$*"
    return 0
  fi
  "$@"
}

install_packages() {
  local pkgs=("$@")
  if command -v apt-get >/dev/null 2>&1; then
    log "Installing packages: ${pkgs[*]}"
    run apt-get update -y
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
  elif command -v dnf >/dev/null 2>&1; then
    log "Installing packages (dnf): ${pkgs[*]}"
    run dnf install -y "${pkgs[@]}"
  elif command -v apk >/dev/null 2>&1; then
    log "Installing packages (apk): ${pkgs[*]}"
    run apk add --no-cache "${pkgs[@]}"
  else
    warn "No supported package manager found; verify these tools are installed: ${pkgs[*]}"
  fi
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "linux-x86_64" ;;
    aarch64|arm64) echo "linux-aarch64" ;;
    *) die "Unsupported architecture: $(uname -m) (supported: x86_64, aarch64)" ;;
  esac
}

resolve_version() {
  if [[ -n "$VERSION" ]]; then
    echo "$VERSION"
    return
  fi
  local latest=""
  if command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
    latest="$(curl -fsSL --max-time 10 "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | jq -r '.tag_name // empty' || true)"
  fi
  if [[ -z "$latest" || "$latest" == "null" ]]; then
    latest="$DEFAULT_VERSION"
  fi
  echo "$latest"
}

install_binaries() {
  local tag arch tmp tarball
  tag="$(resolve_version)"
  arch="$(detect_arch)"
  tmp="$(mktemp -d)"

  if [[ "$FROM_SOURCE" == "1" ]]; then
    [[ -f "vpn-rs/Cargo.toml" ]] || die "--from-source requires running from the repository root"
    require_cmd cargo
    log "Building dvpn-node + dvpn-client from source (v$("${CARGO:-cargo}" --version))"
    (cd vpn-rs && run cargo build --release --locked -p dvpn-node -p dvpn-client)
    run install -m 0755 vpn-rs/target/release/dvpn-node /usr/local/bin/dvpn-node
    run install -m 0755 vpn-rs/target/release/dvpn-client /usr/local/bin/dvpn-client
  else
    local asset="avax-l1-dvpn-${tag}-${arch}.tar.gz"
    log "Downloading release ${tag} (${arch})"
    run curl -fsSL -o "${tmp}/${asset}" "https://github.com/${REPO}/releases/download/${tag}/${asset}"
    run curl -fsSL -o "${tmp}/${asset}.sha256" "https://github.com/${REPO}/releases/download/${tag}/${asset}.sha256"
    if [[ "$DRY_RUN" != "1" ]]; then
      (cd "$tmp" && sha256sum -c "${asset}.sha256")
      tar -xzf "${tmp}/${asset}" -C "$tmp"
      local dir="${tmp}/avax-l1-dvpn-${tag}-${arch}"
      [[ -x "${dir}/dvpn-node" ]] || die "Release archive missing dvpn-node"
      install -m 0755 "${dir}/dvpn-node" /usr/local/bin/dvpn-node
      install -m 0755 "${dir}/dvpn-client" /usr/local/bin/dvpn-client
    fi
  fi

  if [[ -f "$0" && "$(basename "$0")" != "dvpn-setup" ]]; then
    run install -m 0755 "$0" /usr/local/bin/dvpn-setup
  fi
  rm -rf "$tmp"
  ok "Installed /usr/local/bin/dvpn-node and /usr/local/bin/dvpn-client (${tag})"
}

generate_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24
  else
    od -An -tx1 -N24 /dev/urandom | tr -d ' \n'
  fi
}

detect_default_iface() {
  ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++){if($i=="dev"){print $(i+1); exit}}}' || true
}

detect_public_ip() {
  local ip=""
  ip="$(curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
  if [[ ! "$ip" =~ ^[0-9a-fA-F:.]+$ ]]; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  fi
  echo "$ip"
}

setup_node() {
  [[ "$DRY_RUN" == "1" || "$(id -u)" == "0" ]] || die "Run as root (sudo ./setup.sh node ...)"
  [[ "$(uname -s)" == "Linux" ]] || die "Node setup targets Linux"

  install_packages curl ca-certificates jq wireguard-tools iproute2 nftables tar coreutils

  # Fill/interactively confirm key settings
  prompt_default SETTLEMENT "Settlement.sol address" "$SETTLEMENT"
  prompt_default OPERATOR "Operator EVM address" "$OPERATOR"
  prompt_default USDC "USDC ERC-20 address on L1" "$USDC"
  prompt_default ROLE "Node role (ENTRY/MIDDLE/EXIT/ALL)" "$ROLE"
  prompt_default COUNTRY "ISO-3166 alpha-2 country" "$COUNTRY"
  prompt_default ASN "ASN" "$ASN"

  if [[ -z "$EGRESS_IFACE" ]]; then
    EGRESS_IFACE="$(detect_default_iface)"
    EGRESS_IFACE="${EGRESS_IFACE:-eth0}"
  fi
  if [[ -z "$WG_ENDPOINT" ]]; then
    local pub_ip
    pub_ip="$(detect_public_ip)"
    if [[ -z "$pub_ip" ]]; then
      pub_ip="127.0.0.1"
      warn "Could not detect public IP; advertising ${pub_ip}:${WG_PORT}. Pass --wg-endpoint later if needed."
    fi
    if [[ "$pub_ip" == *:* ]]; then WG_ENDPOINT="[${pub_ip}]:${WG_PORT}"; else WG_ENDPOINT="${pub_ip}:${WG_PORT}"; fi
  fi

  if [[ -z "$BATCHES_TOKEN" && -f "$NODE_ENV_FILE" ]]; then
    BATCHES_TOKEN="$(grep -E '^DVPN_BATCHES_TOKEN=' "$NODE_ENV_FILE" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  fi
  if [[ -z "$BATCHES_TOKEN" ]]; then
    BATCHES_TOKEN="$(generate_token)"
  fi

  log "Node config: role=${ROLE} country=${COUNTRY} asn=${ASN} listen=${LISTEN} wg=${WG_IFACE}:${WG_PORT} endpoint=${WG_ENDPOINT} egress=${EGRESS_IFACE}"

  if [[ "$DRY_RUN" != "1" ]]; then
    install_binaries
    # Re-source installed binary resolution (already installed)
    require_cmd dvpn-node
  else
    log "[dry-run] would install binaries"
  fi

  # 1) Persistent ML-DSA + WireGuard identity
  run install -d -m 0700 "$NODE_KEYS_DIR"
  local identity_json
  if [[ "$DRY_RUN" == "1" ]]; then
    identity_json='{"pq_identity_hash":"0x0","wg_public_key":"<dry-run>"}'
  else
    identity_json="$(dvpn-node --keys-dir "$NODE_KEYS_DIR" --init-keys)"
    printf '%s\n' "$identity_json" > "${NODE_KEYS_DIR}/identity.json"
    chmod 0644 "${NODE_KEYS_DIR}/identity.json"
  fi
  local pq_hash wg_pub_b64 wg_hex country_hex role_mask
  if [[ "$DRY_RUN" == "1" ]]; then
    pq_hash="0x0000000000000000000000000000000000000000000000000000000000000000"
    wg_pub_b64="ZHJ5cnVu"
  else
    pq_hash="$(printf '%s' "$identity_json" | jq -r '.pq_identity_hash')"
    wg_pub_b64="$(printf '%s' "$identity_json" | jq -r '.wg_public_key')"
  fi
  wg_hex="0x$(printf '%s' "$wg_pub_b64" | base64 -d | od -An -tx1 | tr -d ' \n')"
  [[ "$COUNTRY" =~ ^[A-Za-z]{2}$ ]] || die "Invalid --country: $COUNTRY (expected ISO-3166 alpha-2)"
  COUNTRY="${COUNTRY^^}"
  country_hex="0x$(printf '%s' "$COUNTRY" | od -An -tx1 | tr -d ' \n' | cut -c1-4)"
  case "${ROLE^^}" in
    ENTRY) role_mask=1 ;; MIDDLE) role_mask=2 ;; EXIT) role_mask=4 ;; ALL) role_mask=7 ;;
    *) die "Invalid --role: $ROLE (ENTRY|MIDDLE|EXIT|ALL)" ;;
  esac

  if [[ -n "$POLICY_DOMAINS_FILE" ]]; then
    [[ -f "$POLICY_DOMAINS_FILE" ]] || die "policy domains file not found: $POLICY_DOMAINS_FILE"
    POLICY_DOMAINS_FILE="$(readlink -f "$POLICY_DOMAINS_FILE")"
  fi

  # 2) Secrets env file (batches token)
  run install -d -m 0700 "$NODE_ENV_DIR"
  if [[ "$DRY_RUN" != "1" ]]; then
    local old_umask
    old_umask="$(umask)"
    umask 077
    cat > "$NODE_ENV_FILE" <<EOF
DVPN_BATCHES_TOKEN=${BATCHES_TOKEN}
EOF
    chmod 0600 "$NODE_ENV_FILE"
    umask "$old_umask"
  fi

  # 3) Hardened nftables rules (RFC1918/CGNAT/control-plane/client-isolation)
  run install -d -m 0755 /etc/nftables.d
  if [[ "$DRY_RUN" == "1" ]]; then
    log "[dry-run] would generate ${NFT_FILE} (wg=${WG_IFACE}, egress=${EGRESS_IFACE}, subnet=${WG_SUBNET})"
  else
    local nft_args=(--wg-iface "$WG_IFACE" --egress-iface "$EGRESS_IFACE" --wg-subnet "$WG_SUBNET")
    [[ -n "$EGRESS_ALLOW_CIDR" ]] && nft_args+=(--egress-allow-cidr "$EGRESS_ALLOW_CIDR")
    [[ -n "$EGRESS_BLOCK_CIDR" ]] && nft_args+=(--egress-block-cidr "$EGRESS_BLOCK_CIDR")
    { printf 'destroy table inet dvpn_egress\n'; dvpn-node "${nft_args[@]}" --print-nftables; } > "$NFT_FILE"
    nft -c -f "$NFT_FILE"
  fi
  run tee "$EGRESS_UNIT_FILE" >/dev/null <<EOF
[Unit]
Description=Avalanche L1 dVPN egress firewall (nftables)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft || echo /usr/sbin/nft) -f ${NFT_FILE}

[Install]
WantedBy=multi-user.target
EOF

  # 4) sysctl forwarding + hardening
  if [[ "$DRY_RUN" == "1" ]]; then
    log "[dry-run] would write /etc/sysctl.d/99-dvpn-node.conf and apply"
  else
    cat > /etc/sysctl.d/99-dvpn-node.conf <<'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-dvpn-node.conf >/dev/null 2>&1 || true
  fi
  if [[ "$DRY_RUN" != "1" ]]; then
    cat > /etc/modprobe.d/dvpn-hardening.conf <<'EOF'
options nf_conntrack nf_conntrack_helper=0
EOF
  fi

  # 5) systemd unit
  local extra_args=""
  [[ "$CHAFF_PORT" != "0" ]] && extra_args+=" --chaff-port ${CHAFF_PORT}"
  [[ -n "$POLICY_DOMAINS_FILE" ]] && extra_args+=" --policy-domains-file ${POLICY_DOMAINS_FILE}"
  run tee "$UNIT_FILE" >/dev/null <<EOF
[Unit]
Description=Avalanche L1 dVPN Node Daemon (WireGuard + Hybrid ML-KEM-768 PSK)
After=network-online.target dvpn-egress.service
Wants=network-online.target

[Service]
Type=simple
User=root
StateDirectory=dvpn-node
EnvironmentFile=-${NODE_ENV_FILE}
ExecStart=/usr/local/bin/dvpn-node \\
  --listen ${LISTEN} \\
  --chain-id ${CHAIN_ID} \\
  --role ${ROLE} \\
  --country ${COUNTRY} \\
  --asn ${ASN} \\
  --wg-iface ${WG_IFACE} \\
  --keys-dir ${NODE_KEYS_DIR} \\
  --wg-listen-port ${WG_PORT} \\
  --wg-address ${WG_ADDRESS} \\
  --wg-endpoint ${WG_ENDPOINT} \\
  --max-psk-age ${MAX_PSK_AGE} \\
  --mock-wg=false \\
  --settlement ${SETTLEMENT} \\
  --operator ${OPERATOR} \\
  --usdc ${USDC}${extra_args}
Restart=on-failure
RestartSec=5
NoNewPrivileges=false
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

  # 6) Enable + start
  if [[ "$DRY_RUN" == "1" ]]; then
    log "[dry-run] would enable dvpn-egress.service + dvpn-node.service"
  elif command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    systemctl enable --now dvpn-egress.service
    systemctl enable --now dvpn-node.service
    sleep 1
    local port="${LISTEN##*:}"
    local info
    info="$(curl -fsS "http://127.0.0.1:${port}/v1/info")" || die "Node failed to start; check: journalctl -u dvpn-node -n 80 --no-pager"
    ok "Node is up: http://127.0.0.1:${port}/v1/info"
    printf '%s\n' "$info" | jq '{operator, role, country_code, asn, wg_public_key, wg_endpoint, pq_identity_hash}'
  else
    warn "systemd not available in this environment; applying nftables ruleset directly"
    nft -f "$NFT_FILE"
    warn "systemd not available in this environment; start dvpn-node manually. Unit written to ${UNIT_FILE}"
  fi

  # 7) Optional automatic on-chain registration
  if [[ -n "$RPC_URL" && -n "$STAKING_ADDR" && -n "$REGISTRY_ADDR" && -n "$OPERATOR_KEY" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      log "[dry-run] would auto-register provider on-chain (stake + registerProvider + pricing)"
    elif command -v cast >/dev/null 2>&1; then
      log "Registering provider on-chain (stake + registerProvider + pricing)…"
      local op_quote
      op_quote="$(cast call "$STAKING_ADDR" "isStaked(address)(bool)" "$OPERATOR" --rpc-url "$RPC_URL" 2>/dev/null | tr -d '[:space:]' || true)"
      if [[ "$op_quote" != "true" && "$op_quote" != "[true]" ]]; then
        cast send "$STAKING_ADDR" "stake()" --value "$STAKE_AMOUNT" --private-key "$OPERATOR_KEY" --rpc-url "$RPC_URL" >/dev/null
      fi
      op_quote="$(cast call "$REGISTRY_ADDR" "isRegisteredProvider(address)(bool)" "$OPERATOR" --rpc-url "$RPC_URL" 2>/dev/null | tr -d '[:space:]' || true)"
      if [[ "$op_quote" != "true" && "$op_quote" != "[true]" ]]; then
        cast send "$REGISTRY_ADDR" "registerProvider(bytes32,bytes32,string,bytes2,uint32,uint8,uint32)" \
          "$wg_hex" "$pq_hash" "$WG_ENDPOINT" "$country_hex" "$ASN" "$role_mask" 100 \
          --private-key "$OPERATOR_KEY" --rpc-url "$RPC_URL" >/dev/null
      fi
      cast send "$REGISTRY_ADDR" "setTokenPricing(address,uint256,uint256,bool)" \
        0x0000000000000000000000000000000000000000 50000000000000000 100000000000000000 true \
        --private-key "$OPERATOR_KEY" --rpc-url "$RPC_URL" >/dev/null
      cast send "$REGISTRY_ADDR" "setTokenPricing(address,uint256,uint256,bool)" \
        "$USDC" 100000 250000 true --private-key "$OPERATOR_KEY" --rpc-url "$RPC_URL" >/dev/null
      ok "Provider registered on-chain"
    else
      warn "cast (Foundry) not found; skipping automatic registration."
    fi
  fi

  cat <<EOF

==================== NODE SETUP COMPLETE ====================
Keys / identity : ${NODE_KEYS_DIR} (mode 0700; node-mldsa.seed & wireguard.key mode 0600)
Public identity : pq_identity_hash=${pq_hash}
                  wg_public_key=${wg_pub_b64}
Batches token   : stored in ${NODE_ENV_FILE} (mode 0600; export DVPN_BATCHES_TOKEN)
Batches curl    : curl -H "Authorization: Bearer \$(. ${NODE_ENV_FILE}; echo \$DVPN_BATCHES_TOKEN)" http://127.0.0.1:${LISTEN##*:}/v1/batches

On-chain provider registration (if not auto-registered above):
  WG_HEX=${wg_hex}
  cast send <STAKING> "stake()" --value 1ether --private-key \$OPERATOR_KEY --rpc-url <RPC>
  cast send <REGISTRY> "registerProvider(bytes32,bytes32,string,bytes2,uint32,uint8,uint32)" \\
    ${wg_hex} ${pq_hash} "${WG_ENDPOINT}" ${country_hex} ${ASN} ${role_mask} 100 \\
    --private-key \$OPERATOR_KEY --rpc-url <RPC>
  cast send <REGISTRY> "setTokenPricing(address,uint256,uint256,bool)" \\
    0x0000000000000000000000000000000000000000 50000000000000000 100000000000000000 true \\
    --private-key \$OPERATOR_KEY --rpc-url <RPC>

Useful commands:
  systemctl status dvpn-node dvpn-egress
  journalctl -u dvpn-node -f
  wg show ${WG_IFACE}
  dvpn-client discover --nodes http://127.0.0.1:${LISTEN##*:}
Docs: https://github.com/${REPO}/blob/main/docs/RUN-NODE.md
=============================================================
EOF
}

setup_client() {
  [[ "$DRY_RUN" == "1" || "$(id -u)" == "0" ]] || die "Run as root (sudo ./setup.sh client)"
  install_packages curl ca-certificates jq wireguard-tools iproute2 tar coreutils
  if [[ "$DRY_RUN" != "1" ]]; then
    install_binaries
    ok "Client ready: $(dvpn-client --help | head -1 || true)"
  else
    log "[dry-run] would install client binaries"
  fi
  cat <<EOF

Try:
  export DVPN_PAYER_KEY=0x...            # optional: enables on-chain lockEscrow
  dvpn-client discover --nodes http://<node>:8443
  dvpn-client connect --nodes http://<node>:8443 --currency usdc --hop-cap 500000 \\
    --escrow-vault <ESCROW_VAULT> --rpc <RPC_URL> --out-dir ./wg-profiles
  sudo install -m 600 wg-profiles/dvpn-hop-1.conf /etc/wireguard/dvpn-exit.conf
  sudo wg-quick up dvpn-exit
Docs: https://github.com/${REPO}/blob/main/docs/CLIENTS.md
EOF
}

setup_validator() {
  [[ "$DRY_RUN" == "1" || "$(id -u)" == "0" ]] || die "Run as root (sudo ./setup.sh validator)"
  install_packages curl ca-certificates jq tar coreutils
  local arch_cli asset ver tag tmp
  case "$(uname -m)" in
    x86_64|amd64) arch_cli="amd64" ;;
    aarch64|arm64) arch_cli="arm64" ;;
    *) die "Unsupported architecture for avalanche-cli: $(uname -m)" ;;
  esac
  tag="${VERSION:-}"
  if [[ "$DRY_RUN" == "1" ]]; then
    tag="${tag:-v1.9.7}"
  elif [[ -z "$tag" ]]; then
    tag="$(curl -fsSL --max-time 15 "https://api.github.com/repos/ava-labs/avalanche-cli/releases/latest" 2>/dev/null | jq -r '.tag_name // empty' || true)"
  fi
  [[ -n "$tag" && "$tag" != "null" ]] || die "Could not resolve avalanche-cli release"
  ver="${tag#v}"
  asset="avalanche-cli_${ver}_linux_${arch_cli}.tar.gz"
  tmp="$(mktemp -d)"
  if [[ "$DRY_RUN" == "1" ]]; then
    log "[dry-run] would download ${asset} and install avalanche-cli ${tag} to /usr/local/bin/avalanche"
  else
    log "Downloading avalanche-cli ${tag} (${arch_cli})"
    curl -fsSL -o "${tmp}/${asset}" "https://github.com/ava-labs/avalanche-cli/releases/download/${tag}/${asset}"
    curl -fsSL -o "${tmp}/checksums.txt" "https://github.com/ava-labs/avalanche-cli/releases/download/${tag}/avalanche-cli_${ver}_checksums.txt"
    local checksum_line
    checksum_line="$(grep -E "  ${asset}$|\*${asset}$" "${tmp}/checksums.txt" | head -1 || true)"
    [[ -n "$checksum_line" ]] || die "checksum entry for ${asset} not found"
    (cd "$tmp" && printf '%s\n' "$checksum_line" | sha256sum -c -) || die "checksum mismatch for ${asset}"
    tar -xzf "${tmp}/${asset}" -C "$tmp"
    local bin
    bin="$(find "$tmp" -type f -name avalanche -print -quit)"
    [[ -n "$bin" ]] || die "avalanche binary not found in ${asset}"
    install -m 0755 "$bin" /usr/local/bin/avalanche
    ok "Installed $(/usr/local/bin/avalanche --version 2>/dev/null | head -1 || true)"
    rm -rf "$tmp"
  fi
  cat <<EOF
Avalanche CLI ready. Next steps (see docs/JOIN-VALIDATOR.md):
  avalanche blockchain create avax-l1-dvpn --evm --genesis ./chain/genesis.json
  avalanche blockchain deploy avax-l1-dvpn --fuji      # or --local for devnet
  avalanche blockchain join avax-l1-dvpn --fuji --node-id <NodeID-...>
  avalanche blockchain addValidator avax-l1-dvpn --fuji --node-id <NodeID-...> --balance 1
Prerequisites: AVAX on P-Chain for ACP-77 continuous fees, public TCP 9651, separate validator keys.
EOF
}

case "$MODE" in
  node) setup_node ;;
  client) setup_client ;;
  validator) setup_validator ;;
  *) die "Unknown mode: $MODE" ;;
esac
