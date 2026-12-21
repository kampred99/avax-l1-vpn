# Avalanche L1 dVPN (`avax-l1-vpn`)

[![CI](https://github.com/kampred99/avax-l1-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/kampred99/avax-l1-vpn/actions/workflows/ci.yml)
[![Release](https://github.com/kampred99/avax-l1-vpn/actions/workflows/release.yml/badge.svg)](https://github.com/kampred99/avax-l1-vpn/actions/workflows/release.yml)

Sovereign **Avalanche L1 (Subnet-EVM, ACP-77/99)** decentralized VPN with:
- **Dual-Rail Payments:** Native **`DVPN`** (`address(0)`, 18 decimals) + **`USDC`** (ERC-20 via ICTT, 6 decimals)
- **Hardened Foundry Contracts (`contracts/`):** `ProviderRegistry`, `ProviderStaking`, `EscrowVault` (*non-pausable permissionless refund* + per-token conservation invariants), `ERC1271Adapter` (EOA + Safe + future **Avalanche Quill** ML-DSA smart accounts), `Vouchers` (EIP-712), `Settlement` (idempotent batch max 64 + dispute window), and pull-based `RewardsDistributor`
- **Rust Node Daemon & Multi-Hop Client (`vpn-rs/`):** kernel **WireGuard** + **Hybrid X25519 + ML-KEM-768** (FIPS 203, RustCrypto `ml-kem`) rotating 256-bit PSK + **ML-DSA-65** (FIPS 204, RustCrypto `ml-dsa`) node authentication + **EIP-712** signing/recovery (`k256` + Keccak-256) + persisted node identity/WireGuard keys + auto-provisioned `wg0` + client on-chain `lockEscrow` (USDC approve/native DVPN) + 1/2/3-hop nested configs + egress anti-abuse `nftables` generator
  - Crates: `dvpn-pqc`, `dvpn-voucher`, `dvpn-wireguard`, `dvpn-chain`, `dvpn-firewall`, `dvpn-node` (lib + `dvpn-node` bin), `dvpn-client` (lib + `dvpn-client` bin)
  - Wire format, JSON DTOs, and EIP-712/RFC6979 signatures are byte-for-byte compatible with the original Go implementation (removed from HEAD, preserved in git history commit `262abd2`); cross-language interop (Go client ↔ Rust node and Rust client ↔ Go node) was verified during the port.

> **Honest Status:** Contracts, Rust daemon/client, and unit/invariant/E2E tests are implemented and verified locally, including a 1-hop kernel WireGuard tunnel handshake + ping over Hybrid PQ PSK and on-chain escrow locking on local Anvil. Not yet deployed to Fuji/Mainnet and not yet audited. Avalanche Quill ML-DSA smart-account verification remains an **upstream dependency** until official Subnet-EVM ships the ML-DSA precompile.

---

## Quickstart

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
- Subnet-EVM Genesis & ICTT Guide: [chain/README.md](chain/README.md)
- systemd unit for a VPS node: [systemd/dvpn-node.service](systemd/dvpn-node.service)
