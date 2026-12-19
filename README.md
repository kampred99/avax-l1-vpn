# Avalanche L1 dVPN (`avax-l1-vpn`)

Sovereign **Avalanche L1 (Subnet-EVM, ACP-77/99)** decentralized VPN with:
- **Dual-Rail Payments:** Native **`DVPN`** (`address(0)`, 18 decimals) + **`USDC`** (ERC-20 via ICTT, 6 decimals)
- **Hardened Foundry Contracts (`contracts/`):** `ProviderRegistry`, `ProviderStaking`, `EscrowVault` (*non-pausable permissionless refund* + per-token conservation invariants), `ERC1271Adapter` (EOA + Safe + future **Avalanche Quill** ML-DSA smart accounts), `Vouchers` (EIP-712), `Settlement` (idempotent batch max 64 + dispute window), and pull-based `RewardsDistributor`
- **Pure-Go Node Daemon & Multi-Hop Client (`vpn-go/`):** kernel **WireGuard** + **Hybrid X25519 + ML-KEM-768** (FIPS 203 stdlib `crypto/mlkem`) rotating 256-bit PSK + **ML-DSA-65** (FIPS 204 `cloudflare/circl`) node authentication + 1/2/3-hop nested configs + egress anti-abuse `nftables` generator

> **Honest Status:** Contracts, Go daemon/client, and unit/invariant/E2E tests are implemented and verified locally. Not yet deployed to Fuji/Mainnet and not yet audited. Avalanche Quill ML-DSA smart-account verification remains an **upstream dependency** until official Subnet-EVM ships the ML-DSA precompile.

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

### 2. Go Node Daemon & Multi-Hop Client (`vpn-go/`)
```bash
cd vpn-go
go test -v ./...
CGO_ENABLED=0 go build -o bin/dvpn-node ./cmd/dvpn-node
CGO_ENABLED=0 go build -o bin/dvpn-client ./cmd/dvpn-client

# Print Exit Node anti-abuse nftables firewall rules
./bin/dvpn-node --print-nftables

# Run local mock-WG node supporting DVPN + USDC
./bin/dvpn-node --listen :8443 --mock-wg=true

# Discover node & establish a Hybrid PQ WireGuard session paid in USDC
./bin/dvpn-client discover --nodes http://127.0.0.1:8443
./bin/dvpn-client connect --nodes http://127.0.0.1:8443 --currency usdc --pq-required=true
```

### 3. Architecture & L1 Configuration
- Architecture Blueprint: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Subnet-EVM Genesis & ICTT Guide: [chain/README.md](chain/README.md)
