# Running a dVPN Operator Node (`dvpn-node`)

This guide covers running the Avalanche L1 dVPN operator daemon (`dvpn-node`) on a Linux VPS: installation, persistent keys, WireGuard, firewall policy, systemd, provider registration, settlement, reputation, verification, and troubleshooting.

> **Honest status:** written for `vpn-rs` v0.6.1. Contracts and daemon are verified locally (unit/E2E, live Anvil, kernel WireGuard tunnel in a network namespace) but **not yet deployed to Fuji/Mainnet and not audited**. Read [Current limitations](#8-current-limitations-pre-production) before carrying real traffic.

---

## 1. Role & Prerequisites

An operator node (`ENTRY`, `MIDDLE`, `EXIT`, or `ALL`) serves a control plane, manages kernel WireGuard peers, verifies EIP-712 vouchers, and queues claims for `Settlement`.

| Requirement | Recommendation |
|---|---|
| OS | Linux x86_64 or aarch64 (Ubuntu/Debian) |
| CPU/RAM | 1 vCPU / 1 GB minimum (2 vCPU / 2 GB for busy nodes) |
| Disk | 10 GB (session state is RAM-only; logs in journald) |
| Network | Static public IPv4; UDP `51820` (WireGuard); TCP `8443` (control plane — put behind TLS reverse proxy or restrict by firewall) |
| Software | `wg` (wireguard-tools), `iproute2`, kernel WireGuard module, `nftables`, `curl`, `jq`, `systemd` |
| Access | `root` (daemon creates/configures `wg0` via `ip` + `wg set`) |

> If the same VPS is also an L1 validator, open TCP `9651` for AvalancheGo — see [JOIN-VALIDATOR.md](JOIN-VALIDATOR.md). Keep the L1 validator key **separate** from the VPN operator key (`--operator`).

---

## 2. Install binaries

### Option A — One command with `setup.sh` (recommended)

From the repository root (or download `setup.sh` from a release):

```bash
sudo ./setup.sh node \
  --version v0.6.1 \
  --settlement 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853 \
  --operator 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 \
  --usdc 0x5FbDB2315678afecb367f032d93F642f64180aa3 \
  --wg-endpoint <PUBLIC_IP>:51820
```

What `setup.sh node` does end-to-end:
1. Installs dependencies (`curl`, `jq`, `wireguard-tools`, `iproute2`, `nftables`).
2. Downloads the release and verifies SHA256 (or `--from-source` to build locally), installing `/usr/local/bin/dvpn-node`, `dvpn-client`, and `dvpn-setup`.
3. Creates/loads persistent keys in `/var/lib/dvpn-node` (mode `0700`, files `0600`) and saves `identity.json`.
4. Generates the `/v1/batches` token into `/etc/dvpn-node/node.env` (mode `0600`, never printed).
5. Generates + validates + applies the hardened nftables egress ruleset and installs `dvpn-egress.service`.
6. Writes sysctl forwarding/hardening and disables `nf_conntrack_helper`.
7. Writes `dvpn-node.service` + `EnvironmentFile`, enables/starts, and verifies `/v1/info`.
8. Optional: if `--rpc-url --staking --registry` and env `DVPN_OPERATOR_KEY` are provided with `cast` available, runs `stake()`, `registerProvider`, and `setTokenPricing`.

Extra options: `--egress-allow-cidr`, `--egress-block-cidr`, `--chaff-port`, `--policy-domains-file`, `--max-psk-age`, `--batches-token`, `--role`, `--country`, `--asn`, `--wg-port`, `--wg-address`, `--wg-subnet`, `--egress-iface`.
```bash
sudo ./setup.sh node --from-source       # build from ./vpn-rs (needs cargo)
./setup.sh node --dry-run -y             # preview without modifying the system
sudo ./setup.sh node ... --rpc-url http://127.0.0.1:8545 --staking 0x... --registry 0x...
# with env DVPN_OPERATOR_KEY=0x... for automatic on-chain registration
```

### Option B — Download a release manually

```bash
# x86_64; use linux-aarch64 on ARM64
VER=v0.6.1
ARCH=linux-x86_64
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"
sha256sum -c "avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"

tar -xzf "avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
sudo install -m 0755 "avax-l1-dvpn-${VER}-${ARCH}/dvpn-node" /usr/local/bin/dvpn-node
sudo install -m 0755 "avax-l1-dvpn-${VER}-${ARCH}/dvpn-client" /usr/local/bin/dvpn-client
dvpn-node --help
```

`SHA256SUMS.txt` for all archives is on the release page.

### Option C — Build from source manually

```bash
git clone https://github.com/kampred99/avax-l1-vpn.git
cd avax-l1-vpn/vpn-rs
cargo build --release --locked -p dvpn-node -p dvpn-client
sudo install -m 0755 target/release/dvpn-node /usr/local/bin/dvpn-node
sudo install -m 0755 target/release/dvpn-client /usr/local/bin/dvpn-client
```

Requires Rust toolchain >= 1.89 (edition 2024).

---

## 3. WireGuard & Anti-Abuse Firewall

### 3.1 Kernel packages & interface

```bash
sudo apt update
sudo apt install -y wireguard wireguard-tools iproute2 nftables curl jq
```

With `--mock-wg=false` (production mode) the daemon **provisions the kernel interface itself** using keys persisted in `--keys-dir` (default `dvpn-node-data`; systemd uses `/var/lib/dvpn-node`):
1. Creates `wg0` (`ip link add dev wg0 type wireguard`) if missing.
2. Sets the private key + `listen-port` (`wg set wg0 private-key ... listen-port 51820`).
3. Assigns gateway `10.66.0.1/16` (`ip addr replace ...`) and brings the link up.

Keys in `--keys-dir`:
- `node-mldsa.seed` — ML-DSA-65 seed (hex, mode `0600`)
- `wireguard.key` — WireGuard private key base64 (mode `0600`)
- `identity.json` — public identity JSON (`pq_identity_hash`, `wg_public_key`)

Node identity (`pq_identity_hash`, `wg_public_key`) is **stable across restarts**. Back up this directory securely; do not share it, and do not run `wg-quick@wg0` alongside the daemon because the daemon manages `wg0`.

Verify after startup:

```bash
sudo wg show wg0
ip addr show dev wg0
```

### 3.2 Hardened egress ruleset (Exit Node)

The binary prints a hardened nftables ruleset that blocks outbound SMTP, RFC1918/CGNAT/link-local/loopback/multicast (IPv4+IPv6), access to control ports `22/8443/9650`, client-to-client traffic (`wg0 -> wg0`), invalid conntrack states, and SYN floods. Optional destination allowlist/blocklist CIDRs support restricted exit nodes:

```bash
dvpn-node --wg-iface wg0 --egress-iface eth0 --wg-subnet 10.66.0.0/16 \
  [--egress-allow-cidr 1.1.1.0/24,2606:4700::/32] \
  [--egress-block-cidr 203.0.113.0/24] \
  --print-nftables | sudo tee /etc/nftables.d/dvpn-egress.nft
sudo nft -c -f /etc/nftables.d/dvpn-egress.nft   # validate
sudo nft -f /etc/nftables.d/dvpn-egress.nft
```

Notes:
- `--egress-iface` defaults to `eth0`; `--wg-subnet` defaults to `10.66.0.0/16`.
- `setup.sh node` creates `dvpn-egress.service` (oneshot `nft -f`) so rules persist across reboot.
- Ensure IP forwarding is enabled (`net.ipv4.ip_forward=1`) — `setup.sh` writes `/etc/sysctl.d/99-dvpn-node.conf` and disables `nf_conntrack_helper`.
- CIDR values are strictly validated; an allowlist without IPv6 entries drops IPv6 automatically.
- Do not run the daemon with `--mock-wg=false` without root/CAP_NET_ADMIN.

### 3.3 Host firewall

Expose only required ports:

```bash
sudo ufw allow 22/tcp
sudo ufw allow 51820/udp
# Control plane: restrict to admin IPs, or reverse-proxy TLS on 443
# sudo ufw allow 8443/tcp
sudo ufw enable
```

Never expose `/v1/batches` (even token-protected) or the control plane without TLS/reverse-proxy on the public internet.

---

## 4. Configuration & systemd

Sample unit [`systemd/dvpn-node.service`](../systemd/dvpn-node.service):

```ini
[Unit]
Description=Avalanche L1 dVPN Node Daemon (WireGuard + Hybrid ML-KEM-768 PSK)
After=network-online.target dvpn-egress.service
Wants=network-online.target

[Service]
Type=simple
User=root
StateDirectory=dvpn-node
EnvironmentFile=-/etc/dvpn-node/node.env
ExecStart=/usr/local/bin/dvpn-node \
  --listen :8443 \
  --chain-id 42661 \
  --role EXIT \
  --country SG \
  --asn 13335 \
  --wg-iface wg0 \
  --keys-dir /var/lib/dvpn-node \
  --wg-listen-port 51820 \
  --wg-address 10.66.0.1/16 \
  --wg-endpoint REPLACE_WITH_PUBLIC_IP:51820 \
  --max-psk-age 300 \
  --mock-wg=false \
  --settlement REPLACE_WITH_SETTLEMENT_ADDR \
  --operator REPLACE_WITH_OPERATOR_ADDR \
  --usdc REPLACE_WITH_ICTT_USDC_ADDR
Restart=on-failure
RestartSec=5
NoNewPrivileges=false
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Install and edit placeholders:

```bash
sudo cp /path/to/repo/systemd/dvpn-node.service /etc/systemd/system/dvpn-node.service
sudo nano /etc/systemd/system/dvpn-node.service   # fill REPLACE_WITH_*
sudo systemctl daemon-reload
sudo systemctl enable --now dvpn-node
```

### `dvpn-node` flags

| Flag | Default | Description |
|---|---|---|
| `--listen` | `:8443` | Control-plane HTTP listen address |
| `--chain-id` | `42661` | L1 chain ID (must match `Settlement`/`Vouchers` EIP-712 domain) |
| `--settlement` | `0x0…0001` | Deployed `Settlement.sol` address |
| `--operator` | `0x7099…79C8` | Operator EVM address (voucher provider & `submitBatch` sender) |
| `--usdc` | `0x5FbD…0aa3` | USDC ERC-20 address on L1 (ICTT/`MockUSDC`) |
| `--role` | `EXIT` | `ENTRY`, `MIDDLE`, `EXIT`, or `ALL` |
| `--country` | `SG` | ISO-3166 alpha-2 country code |
| `--asn` | `13335` | Autonomous System Number |
| `--wg-iface` | `wg0` | Kernel WireGuard interface |
| `--wg-endpoint` | `127.0.0.1:51820` | Public UDP endpoint advertised to clients |
| `--egress-iface` | `eth0` | Egress interface used in generated nftables ruleset |
| `--wg-subnet` | `10.66.0.0/16` | Client subnet used in nftables masquerade |
| `--egress-allow-cidr` | — | (Optional, repeatable/comma) Restricted exit allowlist CIDRs; IPv6 dropped if no v6 entry |
| `--egress-block-cidr` | — | (Optional) Extra destination CIDRs to block |
| `--policy-domains-file` | — | File with allowed exit domains (one per line) for signed Merkle policy attestation |
| `--keys-dir` | `dvpn-node-data` | Persistent ML-DSA-65 + WireGuard key directory |
| `--wg-listen-port` | `51820` | Kernel WireGuard UDP listen port |
| `--wg-address` | `10.66.0.1/16` | WireGuard gateway/subnet (kernel mode) |
| `--mock-wg` | `true` | Set `false` for kernel `wg`; `true` for in-memory tests |
| `--max-psk-age` | `300` | Reject voucher usage if PSK has not been rekeyed within this many seconds (`0` = off) |
| `--batches-token` | env `DVPN_BATCHES_TOKEN` | Bearer token for `GET /v1/batches` (required; endpoint locked if unset) |
| `--chaff-port` | `0` | UDP chaff discard sink port (0 = off; bound to loopback in mock mode or gateway IP in kernel mode; still metered) |
| `--print-nftables` | `false` | Print egress ruleset and exit |
| `--init-keys` | `false` | Initialize/load keys, print identity JSON, and exit |

Booleans accept bare form (`--print-nftables`) and explicit values (`--mock-wg=false`).

### Default payment rates (hardcoded in binary)

| Rail | `price_per_gb` | `min_escrow` |
|---|---|---|
| Native `DVPN` (`0x0000000000000000000000000000000000000000`, 18 decimals) | `50000000000000000` (0.05 DVPN) | `100000000000000000` (0.1 DVPN) |
| `USDC` ERC-20 (6 decimals) | `100000` ($0.10) | `250000` ($0.25) |

These values must match `ProviderRegistry.setTokenPricing(...)` so vouchers pass both node and contract checks.

---

## 5. Verify the Node

```bash
systemctl status dvpn-node --no-pager
journalctl -u dvpn-node -f
```

In another shell:

```bash
curl -s http://127.0.0.1:8443/v1/info | jq .
dvpn-client discover --nodes http://127.0.0.1:8443
dvpn-client probe --nodes http://127.0.0.1:8443 --rounds 3
```

Check:
- `pq_suite` = `X25519+ML-KEM-768/ML-DSA-65/HKDF-SHA256`
- `operator`, `role`, `country_code`, `asn`, `wg_endpoint`, `rates` match configuration
- `pq_identity_hash` = SHA-256 of node ML-DSA-65 public key (0x + 64 hex)

Test the hybrid PQ handshake (no on-chain escrow in this step; see [CLIENTS.md](CLIENTS.md)):

```bash
dvpn-client connect --nodes http://127.0.0.1:8443 --currency usdc --hop-cap 500000 --pq-required=true
```

---

## 6. On-Chain Setup

Get contract addresses from the deploy script output (`contracts/script/Deploy.s.sol`):

```bash
export RPC_URL=http://127.0.0.1:8545          # or Fuji/Mainnet L1 RPC
export STAKING=0x...                          # ProviderStaking
export REGISTRY=0x...                         # ProviderRegistry
export REPUTATION=0x...                       # ProviderReputation
export SETTLEMENT=0x...                       # Settlement
export REWARDS=0x...                          # RewardsDistributor
export OPERATOR_KEY=0x...                     # operator private key (never commit!)
```

### 6.1 Stake DVPN

`Deploy.s.sol` defaults to `MIN_PROVIDER_STAKE=1 ether`; check the live value:

```bash
cast call $STAKING "minProviderStake()(uint256)" --rpc-url $RPC_URL
cast send $STAKING "stake()" --value 1ether --private-key $OPERATOR_KEY --rpc-url $RPC_URL
cast call $STAKING "isStaked(address)(bool)" <OPERATOR_ADDR> --rpc-url $RPC_URL
```

Stake is in the L1 native coin (`DVPN`), not AVAX.

### 6.2 Register the provider

From `/v1/info` read `wg_public_key` (base64 32 bytes) and `pq_identity_hash` (0x hex):

```bash
WG_B64='<wg_public_key from /v1/info>'
WG_HEX="0x$(echo "$WG_B64" | base64 -d | xxd -p -c 64)"
PQ_HEX='<pq_identity_hash from /v1/info>'

# roleMask: 1=ENTRY, 2=MIDDLE, 4=EXIT, 7=ALL
# countryCode bytes2: "SG" = 0x5347
cast send $REGISTRY \
  "registerProvider(bytes32,bytes32,string,bytes2,uint32,uint8,uint32)" \
  "$WG_HEX" "$PQ_HEX" "1.2.3.4:8443" 0x5347 13335 4 100 \
  --private-key $OPERATOR_KEY --rpc-url $RPC_URL

cast call $REGISTRY "isEligibleProvider(address)(bool)" <OPERATOR_ADDR> --rpc-url $RPC_URL
```

### 6.3 Set payment rail pricing

```bash
NATIVE=0x0000000000000000000000000000000000000000
cast send $REGISTRY "setTokenPricing(address,uint256,uint256,bool)" \
  $NATIVE 50000000000000000 100000000000000000 true \
  --private-key $OPERATOR_KEY --rpc-url $RPC_URL

cast send $REGISTRY "setTokenPricing(address,uint256,uint256,bool)" \
  <USDC_ADDR> 100000 250000 true \
  --private-key $OPERATOR_KEY --rpc-url $RPC_URL
```

### 6.4 Settlement & payout

- On disconnect (`POST /v1/session/disconnect` with `final_voucher`), the node queues claims per token in memory.
- `GET /v1/batches` returns queued claims per token (already chunked by `MAX_BATCH=64`) and **requires a bearer token** (`--batches-token` / env `DVPN_BATCHES_TOKEN`; unset = `403`). Example:
  ```bash
  sudo sh -c '. /etc/dvpn-node/node.env; curl -s -H "Authorization: Bearer $DVPN_BATCHES_TOKEN" http://127.0.0.1:8443/v1/batches'
  ```
- **Submit & finalize via CLI:** the daemon only queues claims in `/v1/batches`; the operator submits them via:
  ```bash
  export DVPN_PROVIDER_KEY=0x...   # private key for --operator
  dvpn-client settle --batches-url http://127.0.0.1:8443/v1/batches \
    --batches-token "$DVPN_BATCHES_TOKEN" --rpc <RPC_URL> --settlement <SETTLEMENT> \
    --provider-private-key "$DVPN_PROVIDER_KEY" --jitter-ms 200
  # after DISPUTE_WINDOW (dev deploy default 600s; must be <= UNBOND_DELAY 7 days):
  dvpn-client settle --rpc <RPC_URL> --settlement <SETTLEMENT> \
    --provider-private-key "$DVPN_PROVIDER_KEY" --finalize-batch 0x<batchId>
  ```
  `settle` converts `VoucherJSON` → `VoucherClaim[]` (max 64/chunk), verifies provider matches the key, and supports `--jitter-ms` to reduce timing correlation. Note: the node queue is not cleared automatically after submission.
- Payout: `90%` provider (credited to `claimable[provider][token]`), `3%` validator pool, `2%` security pool, remainder (~`5%`, including rounding) treasury. Provider pulls via `RewardsDistributor.claimRewards(token)` (library: `RpcClient::claim_rewards`).
- Unstake: `requestUnstake(amount)`, wait `UNBOND_DELAY` (7 days), then `withdrawUnstaked()`.

> Never use the dev genesis key/private key (`0xf39F…2266` is the public Anvil key) in production. Replace genesis allocations and keys before public deployment.

### 6.5 Provider reputation (quorum attestors)

The deploy script also deploys `ProviderReputation` (default quorum 2, env `REPUTATION_QUORUM`). The owner adds attestors:

```bash
cast send $REPUTATION "setAttestor(address,bool)" <ATTESTOR_ADDR> true --rpc-url $RPC_URL --private-key $OWNER_KEY
```

Each attestor probes the node and submits a report:
```bash
DVPN_ATTESTOR_KEY=0x... dvpn-client report --nodes https://node:8443 \
  --rpc $RPC_URL --reputation $REPUTATION --epoch 1 --rounds 3
```
Once quorum is reached, `dvpn-client reputation --rpc $RPC_URL --reputation $REPUTATION --provider <OPERATOR>` shows `scoreBps`/latency/success. This is a quorum-attestor MVP (not full VRF).

---

## 7. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Address already in use` on start | Port `8443` occupied | Change `--listen` or stop the other process |
| `wireguard add peer failed` | `--mock-wg=false` but `wg`/interface missing or not root | Ensure `wireguard-tools` installed, `wg0` active, unit `User=root` |
| `401 connect auth failed` | Wrong chain ID/Settlement address, mismatched `session_signer`, clock skew | Align EIP-712 config, sync NTP (`timedatectl`) |
| `400 unsupported payment token` | Token absent from node rates | Use native DVPN or USDC address matching `--usdc` |
| `409 session already active` | `session_id` already used | Disconnect old session or generate a new `session_id` |
| `401 voucher expired/nonce/amount` | Stale claim or exceeds `hop_max_amount`/minimum price | Ensure increasing nonce, non-decreasing `bytes_used`, future expiry, amount ≥ `bytes_used × price_per_gb / 2^30` |
| `503 tunnel IP pool exhausted` | `10.66.0.2..10.66.255.254` pool exhausted | Disconnect idle sessions or restart (RAM-only state) |
| `/v1/batches` 403 | No token configured | Set `--batches-token` or `DVPN_BATCHES_TOKEN` (setup.sh stores it in `/etc/dvpn-node/node.env`) |
| `/v1/batches` 401 | Wrong token | Use `Authorization: Bearer <token>` |
| HTTP `429` | Per-IP rate limit / too many concurrent handshakes | Slow down requests or front with a reverse proxy |
| `401 ... rekey required` | Session PSK older than `--max-psk-age` | Rekey periodically from client (`hops_needing_rekey` + `rekey_hop`); node fails closed |
| Client WireGuard handshake fails | Node uses `--mock-wg=true` or `wg0` not configured | Run node with `--mock-wg=false` (root) so `wg0` uses persisted keys; check `wg show wg0` |

---

## 8. Current Limitations (pre-production)

Working and verified locally: Hybrid PQ control plane, persistent node identity/keys, automatic kernel WireGuard provisioning (`--mock-wg=false`), **1-hop kernel WireGuard tunnel end-to-end** (handshake + ping gateway `10.66.0.1`), hardened nftables (RFC1918/CGNAT/client isolation/control-port block/allow-block policy), per-IP rate limit + concurrent handshake cap, token-protected `/v1/batches`, fail-closed PSK age (`--max-psk-age`), signed ML-DSA probe/liveness scoring, signed Merkle policy attestation, quorum-attestor reputation, chaff cover traffic, `settle` CLI, TLA+/TLC model.

Still limited:
1. **Daemon does not auto-submit settlements:** `/v1/batches` must be submitted via `dvpn-client settle` (cron/systemd timer) and finalized after the dispute window.
2. **Plain-HTTP control plane:** rate limits/tokens exist, but use a TLS reverse proxy (Caddy/Nginx) and keep port `8443` private.
3. **No on-chain escrow verification in daemon yet:** node verifies EIP-712 vouchers but does not check `EscrowVault.lockEscrow` before serving sessions (future phase).
4. **Multi-hop routing/exit NAT is manual:** `setup.sh` enables `ip_forward` + nftables; inter-hop 2/3-hop routing is not automated.
5. **No at-rest encryption/HSM for node keys:** keys are protected by `0600` in `--keys-dir`; use encrypted disk and secure backups.
6. **Research backlog:** `dvpn-client probe` provides ML-DSA liveness + latency score and `ProviderReputation` provides quorum-attestor reputation, but full on-chain VRF, constant-rate traffic shaping (chaff MVP only), ZK TLS attestation (signed Merkle policy only), and ProVerif/Tamarin proofs (bounded TLA+ model only) remain unimplemented — see `docs/RESEARCH-ARXIV.md` and `formal/README.md`.
7. **Avalanche Quill (on-chain ML-DSA)** remains an `UPSTREAM DEPENDENCY`; low-S ECDSA EOA is supported and tested.
