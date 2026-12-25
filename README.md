# Avalanche L1 dVPN (`avax-l1-vpn`)

[![CI](https://github.com/kampred99/avax-l1-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/kampred99/avax-l1-vpn/actions/workflows/ci.yml)
[![Release](https://github.com/kampred99/avax-l1-vpn/actions/workflows/release.yml/badge.svg)](https://github.com/kampred99/avax-l1-vpn/actions/workflows/release.yml)

Sovereign **Avalanche L1 (Subnet-EVM, ACP-77/99)** decentralized VPN with:
- **Dual-Rail Payments:** Native **`DVPN`** (`address(0)`, 18 decimals) + **`USDC`** (ERC-20 via ICTT, 6 decimals)
- **Hardened Foundry Contracts (`contracts/`):** `ProviderRegistry`, `ProviderStaking`, `EscrowVault` (*non-pausable permissionless refund* + per-token conservation invariants), `ERC1271Adapter` (EOA + Safe + future **Avalanche Quill** ML-DSA smart accounts), `Vouchers` (EIP-712), `Settlement` (idempotent batch max 64 + dispute window), and pull-based `RewardsDistributor`
- **Rust Node Daemon & Multi-Hop Client (`vpn-rs/`):** kernel **WireGuard** + **Hybrid X25519 + ML-KEM-768** (FIPS 203, RustCrypto `ml-kem`) rotating 256-bit PSK + **ML-DSA-65** (FIPS 204, RustCrypto `ml-dsa`) node authentication + **EIP-712** signing/recovery (`k256` + Keccak-256) + persisted node identity/WireGuard keys + auto-provisioned `wg0` + client on-chain `lockEscrow` (USDC approve/native DVPN) + 1/2/3-hop nested configs + hardened egress `nftables` (RFC1918/CGNAT/control-plane block, client isolation, optional allow/block CIDR policy) + control-plane per-IP rate limit, concurrency cap, token-protected `/v1/batches`, fail-closed PSK age + IPv6 leak-safe client profiles + signed ML-DSA liveness `probe` scoring + `settle` CLI (submitBatch/finalizeBatch with timing jitter) + chaff cover traffic (`cover`) + signed Merkle exit-policy attestation (`policy`) + quorum-attested on-chain `ProviderReputation` (`report`/`reputation`) + TLA+/TLC formal model (`formal/`)
  - Crates: `dvpn-pqc`, `dvpn-voucher`, `dvpn-wireguard`, `dvpn-chain`, `dvpn-firewall`, `dvpn-node` (lib + `dvpn-node` bin), `dvpn-client` (lib + `dvpn-client` bin)
  - Wire format, JSON DTOs, and EIP-712/RFC6979 signatures are byte-for-byte compatible with the original Go implementation (removed from HEAD, preserved in git history commit `262abd2`); cross-language interop (Go client ↔ Rust node and Rust client ↔ Go node) was verified during the port.

> **Honest Status:** Contracts, Rust daemon/client, and unit/invariant/E2E tests are implemented and verified locally, including a 1-hop kernel WireGuard tunnel handshake + ping over Hybrid PQ PSK and on-chain escrow locking on local Anvil. Not yet deployed to Fuji/Mainnet and not yet audited. Avalanche Quill ML-DSA smart-account verification remains an **upstream dependency** until official Subnet-EVM ships the ML-DSA precompile.

---

## Quickstart

### 0. One-command VPS setup (`setup.sh`)
```bash
# Node: installs deps + binaries, persists keys, configures WireGuard/nftables/systemd, starts & verifies
sudo ./setup.sh node \
  --settlement 0x... --operator 0x... --usdc 0x... --wg-endpoint <PUBLIC_IP>:51820

# Client-only install
sudo ./setup.sh client

# Restricted exit node example (only allow specific destination CIDRs + blocklist)
sudo ./setup.sh node --settlement 0x... --egress-allow-cidr 1.1.1.0/24,2606:4700::/32 --egress-block-cidr 203.0.113.0/24

# Validator helper (installs Avalanche CLI)
sudo ./setup.sh validator

# Preview without changing the system
./setup.sh node --dry-run -y
```
`setup.sh` also supports optional automatic on-chain provider registration (`--rpc-url`, `--staking`, `--registry` + env `DVPN_OPERATOR_KEY`). The `/v1/batches` token is generated and stored in `/etc/dvpn-node/node.env` (mode `0600`, never printed or committed).

### 1. Smart Contracts (Foundry)
```bash
cd contracts
forge test -vv
```
Deploy locally to Anvil (`chainId 42661`):
```bash
anvil --chain-id 42661 --block-time 2
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
```

### 2. Rust Node Daemon & Multi-Hop Client (`vpn-rs/`)
```bash
cd vpn-rs
cargo test --workspace
cargo build --release -p dvpn-node -p dvpn-client

# Print Exit Node anti-abuse nftables firewall rules
./target/release/dvpn-node --print-nftables

# Run local mock-WG node supporting DVPN + USDC
./target/release/dvpn-node --listen :8443 --mock-wg=true

# Discover node & establish a Hybrid PQ WireGuard session paid in USDC
./target/release/dvpn-client discover --nodes http://127.0.0.1:8443
./target/release/dvpn-client connect --nodes http://127.0.0.1:8443 --currency usdc --pq-required=true
```
Boolean flags accept both bare (`--print-nftables`) and explicit values (`--mock-wg=false`, `--pq-required=false`), matching the previous CLI.

### 3. Releases (GitHub Actions)
Push a `v*` tag (or run the **Release** workflow manually) to build and publish:
- `dvpn-node` + `dvpn-client` archives for Linux x86_64 and Linux aarch64
- `SHA256SUMS.txt` and per-archive `.sha256` files
- CI (`ci.yml`) runs Rust fmt/clippy/tests/build and Foundry tests; failed formatting/lint runs trigger the `auto-fix` job, which commits fixes back with the ephemeral `GITHUB_TOKEN` (no token stored in the repo).

### 4. Documentation
- Architecture Blueprint: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Run a node (operator VPS):** [docs/RUN-NODE.md](docs/RUN-NODE.md)
- **Join as an L1 validator:** [docs/JOIN-VALIDATOR.md](docs/JOIN-VALIDATOR.md)
- **Clients (CLI, 1/2/3-hop, vouchers, escrow):** [docs/CLIENTS.md](docs/CLIENTS.md)
- **arXiv research notes (privacy, PQC, traffic analysis, incentives, Avalanche):** [docs/RESEARCH-ARXIV.md](docs/RESEARCH-ARXIV.md)
- **Formal model (TLA+ / TLC):** [formal/README.md](formal/README.md)
- **Local end-to-end test report (2026-12-21):** [docs/TEST-REPORT-2026-12-21.md](docs/TEST-REPORT-2026-12-21.md)
- Subnet-EVM Genesis & ICTT Guide: [chain/README.md](chain/README.md)
- systemd unit for a VPS node: [systemd/dvpn-node.service](systemd/dvpn-node.service)

### 5. Testnet (network/testnets-0)
- Testnet genesis with **15,000,000 DVPN** total supply (chainId `426610`): 750,000 each to four community/ops addresses and 12,000,000 locked at genesis in the validator/node reward pool
- Four generated node test wallets in `keys.txt` (test-only — never reuse on mainnet)
- 4-node smoke-test runner `run-4nodes.sh` (verified: 4/4 nodes serve `/v1/info`, discover + ML-DSA probe score=100)
- Real 4-validator chain E2E `run-4node-chain.sh --full` (avalanchego + Subnet-EVM): genesis boots on 4/4 validators, balances verified over RPC, block production with signed txs, liveness at 3/4 stake — [evidence log](network/testnets-0/chain-e2e-2026-12-25.log)
- **Full testnet guide:** [network/testnets-0/README.md](network/testnets-0/README.md)
