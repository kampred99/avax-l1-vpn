# Architecture & Technical Specification — Avalanche L1 dVPN

**Version:** `v0.6.0-arch` · **Status:** `PROPOSED` (not yet deployed to Fuji/Mainnet, not audited)

This document is the technical blueprint for a **Decentralized VPN (dVPN)** built on **Avalanche L1 (Subnet-EVM, ACP-77/ACP-99)** using the Avalanche CLI/AvaCloud ecosystem, post-quantum-ready batch settlement contracts (ERC-1271 / Quill), and a **WireGuard + Hybrid Post-Quantum PSK** data plane evolving from **1-hop → 2-hop → 3-hop**.

> **Honest status labels:** every component carries an explicit status:
> `PHASE 1 MVP` · `PHASE 2` · `PHASE 3` · `PROPOSED` · `UPSTREAM DEPENDENCY` (blocked on Avalanche upstream release).

---

## 1. Goals & Design Principles

1. **Three Separate Planes (Data / Control / Settlement)**
   - **Data Plane (Off-Chain):** user internet traffic **never** touches the blockchain and never needs per-packet RPC.
   - **Control Plane (Off-Chain + Indexed On-Chain):** node discovery, node identity verification, quote negotiation & hybrid PQ handshake, health probing, and bandwidth receipt exchange.
   - **Settlement Plane (On-Chain Avalanche L1):** operator registration & staking, `EscrowVault` custody, idempotent batch settlement, dispute window, pull-based `RewardsDistributor`, and validator governance.
2. **Pragmatic Data Plane: Kernel WireGuard + Hybrid Post-Quantum PSK**
   - The data plane uses **WireGuard** (fast, kernel-tested) instead of a custom onion protocol.
   - Harvest-Now-Decrypt-Later (HNDL) protection uses **Hybrid X25519 + ML-KEM-768 (FIPS 203)** in the control plane to rotate the 256-bit WireGuard PresharedKey (PSK) periodically, plus **ML-DSA-65 (FIPS 204)** node identity signatures.
3. **Safe, Gas-Efficient Payment Contracts**
   - **Idempotent Batch Settlement:** operators submit up to `MAX_BATCH = 64` session claims in one transaction; replay reverts automatically.
   - **Non-Pausable Permissionless Refund:** `EscrowVault.refund()` is **never pausable** and callable by anyone after `LOCK_TIMEOUT`, returning funds to the payer wallet.
   - **Strict Conservation & Pull-Based Payout:** funds stay in `EscrowVault` during the dispute window, then move via `RewardsDistributor`.
4. **Quill-Ready from Day One (No Overclaiming)**
   - All voucher signature verification goes through **`ERC1271Adapter.sol`** (`ecrecover` low-S for EOAs, `ERC-1271` for Smart Accounts such as Safe / Avalanche **Quill**).
   - Because Avalanche Quill ML-DSA precompile (`ava-labs/libevm`) remains an **`UPSTREAM DEPENDENCY`**, clients must display three honest wallet tiers: `CLASSICAL` (EOA/ECDSA), `HYBRID`, and `POST-QUANTUM SMART ACCOUNT`.
5. **Identity Isolation & Honest Privacy Claims**
   - **L1 Validator** identity is fully separated from **VPN Node Operator** identity (separate processes, keys, stakes).
   - Honest limitation: multi-hop VPN protects against a single-node/local ISP observer, but **does not guarantee full anonymity against a global passive adversary** monitoring all internet traffic. Cover traffic is an opt-in MVP, not a guarantee of constant-rate resistance.

---

## 2. System Architecture (3-Plane)

```mermaid
flowchart LR
  subgraph Client["Client (CLI -> Desktop / Mobile)"]
    W["Wallet (EOA / Safe / Quill) + Ephemeral Signer"]
    PQ_C["Hybrid PQ Handshake (X25519 + ML-KEM-768)"]
    WG_C["WireGuard Tunnel (1-Hop -> Nested Multi-Hop)"]
    CLI_C["dvpn-client CLI / Rust core"]
  end

  subgraph DataPlane["VPN Data Plane (Off-Chain, Encrypted UDP)"]
    E["Entry Node (sees client IP only)"]
    M["Middle Node (Phase 3 - sees hop only)"]
    X["Exit Node (sees internet destinations only)"]
  end

  subgraph AvaxL1["Avalanche L1 (Subnet-EVM, ACP-77/99)"]
    REG["ProviderRegistry + ProviderStaking + ProviderReputation"]
    ESC["EscrowVault (Non-Pausable Refund)"]
    ADP["ERC1271Adapter (EOA + Safe/Quill)"]
    SET["Settlement (Batch Max 64 + Dispute Window)"]
    REW["RewardsDistributor (Pull-Based Payout)"]
    VM["ValidatorManager (PoA -> PoS via Warp)"]
  end

  CLI_C -->|lockEscrow / refund| ESC
  CLI_C -->|settle submitBatch / finalizeBatch| SET
  CLI_C -->|probe / policy| E
  PQ_C <-->|ML-DSA-65 Auth + Rotating PSK| E
  PQ_C <-->|ML-DSA-65 Auth + Rotating PSK| X
  WG_C <==>|WireGuard + PQ PSK| E
  E <==>|Phase 2/3 Hop| M
  M <==>|Phase 2/3 Hop| X
  E -->|submitBatch| SET
  X -->|submitBatch| SET
  SET -->|verify voucher sig| ADP
  SET -->|book & release| ESC
  ESC -->|finalized payout| REW
```

---

## 3. Avalanche L1 & Ecosystem SDK

| Parameter | Target Specification | Status |
|---|---|---|
| **Execution VM** | `Subnet-EVM` (one sovereign Avalanche L1, no custom VM) | `PHASE 1 MVP` |
| **Native Gas Coin** | `DVPN` (18 decimals, fixed max supply pre-minted at genesis; **no minting precompile**) | `PROPOSED` |
| **Block Time & Gas** | `1–2s`, low `minBaseFee` so `lockEscrow` & `submitBatch` cost < `$0.001` | `PHASE 1 MVP` |
| **Validator Set** | **ACP-99 `ValidatorManager`** (initial 3–5 PoA internal validators → gradual transition to PoS `NativeTokenStakingManager` via Warp P-Chain) | `PHASE 1 -> 3` |
| **Validator Operating Cost** | Continuous P-Chain AVAX fee (ACP-77) read dynamically from live parameters — never hardcoded | `PROPOSED` |
| **Post-Quantum Accounts** | **Avalanche Quill** (ML-DSA FIPS 204 precompile + ERC-1271 + Safe) via `ERC1271Adapter.sol` | `UPSTREAM DEPENDENCY` |
| **Interoperability** | **AWM + ICTT** (`@avalanche-sdk/interchain`) to bridge `USDC` / C-Chain assets ↔ L1 | `PHASE 2` |
| **Indexer & Data API** | `@avalanche-sdk/chainkit` for active provider directory, escrow status, metrics | `PHASE 2` |

---

## 4. Smart Contract Architecture (On-Chain, Foundry)

Contracts live in `contracts/` (Solidity `^0.8.24`, Foundry tests: invariant, unit, and quorum reputation tests).

### 4.1 `ProviderRegistry.sol`, `ProviderStaking.sol`, `ProviderReputation.sol`
Manage operator registration, collateral, capabilities, and reliability reputation.
- Role bitmask: `1 = ENTRY`, `2 = MIDDLE`, `4 = EXIT` (combined e.g. `7 = ALL`).
- Activation requires `stakedAmount >= MIN_PROVIDER_STAKE`; unbonding delay (`UNBOND_DELAY = 7 days`) must be `>= DISPUTE_WINDOW` so stake can still be slashed for disputes on the last batch before exit.
- Dual-rail pricing per token (`tokenPricing[operator][token]`).
- `ProviderReputation`: quorum-attested reliability reports per `(provider, epoch)` producing `scoreBps` (0..10000) from signed-probe success and latency buckets; owner-managed attestors (MVP, not full VRF).

### 4.2 `EscrowVault.sol` (Single Emitter & Non-Pausable Refund)
Sole custodian of session funds and sole escrow event emitter.
- `EscrowState`: `Locked -> Active -> Settled / Refunded / DisputeHold`.
- Conservation per escrow: `amountWei == claimedTotalWei + refundedWei + heldWei + remainingWei`.
- Global conservation per token: `address(this).balance / ERC20 balance == totalLocked - totalPaidOut - totalRefunded`.
- `refund(escrowId)` deliberately has **no `whenNotPaused`**; after `expiresAt`, anyone can trigger refund of remaining funds to `record.payer`.
- Multi-hop anti-bait-and-switch: per-hop caps (`hopCap[escrowId][provider]`) locked at session open; `lockEscrow` requires 1..3 providers with no duplicates and non-zero caps, duration 5 minutes..30 days.
- Supported payment tokens: native `DVPN` (`address(0)`) and ERC-20 `USDC`.

### 4.3 `ERC1271Adapter.sol` (Quill & Post-Quantum Ready)
Single signature-verification gate for voucher `sessionSigner`:
- EOA (`code.length == 0`): `ecrecover` with `s <= secp256k1n/2`, `v ∈ {27,28}` (malleability rejection).
- Smart Account (`code.length > 0`): `IERC1271(signer).isValidSignature(digest, signature)` must return `0x1626ba7e`.
- When Avalanche Quill ML-DSA precompile ships, PQ smart accounts work without migrating `EscrowVault`/`Settlement`.

### 4.4 `Vouchers.sol` & `Settlement.sol` (Idempotent Batch Settlement)
Cumulative EIP-712 vouchers per `(sessionId, provider)`:
```solidity
struct VoucherClaim {
    bytes32 sessionId;
    address provider;
    address token;
    uint64  nonce;
    uint64  bytesUsed;
    uint256 cumulativeAmount;
    uint64  expiry;
    uint16  pricingVersion;
    bytes   signature;
}
```
- `submitBatch(claims[], receiptsRoot)`: max 64 claims; atomic & idempotent; verifies EIP-712 digest via `ERC1271Adapter`, provider/token consistency, expiry, monotonic nonce, escrow cap, session signer; credits claims in escrow without immediate payout.
- `disputeBatch(batchId, disputeRef)`: payer or owner during `DISPUTE_WINDOW`; puts claims on hold.
- `finalizeBatch(batchId)`: after `DISPUTE_WINDOW`; pays escrow claims to `RewardsDistributor` with 90% provider, 3% validator pool, 2% security pool, remainder (~5%) treasury.
- Unused escrow remainder stays refundable to the payer after expiry.

### 4.5 `RewardsDistributor.sol` (Pull-Based Payout)
Tracks claimable balances per account and token; operators/pools pull with `claimRewards(token)`, isolating `Settlement` from reverting recipients.

---

## 5. Data Plane Cryptography & Multi-Hop Routing

### 5.1 Crypto Suite v1 (Hybrid Post-Quantum over WireGuard)

| Function | v1 Choice | Status | Notes |
|---|---|---|---|
| **Transport & AEAD** | **WireGuard** (Noise IKpsk2, ChaCha20-Poly1305, BLAKE2s) | `PHASE 1 MVP` | Runs in the OS kernel; proven performance & NAT traversal |
| **Post-Quantum Key Exchange** | **Hybrid X25519 + ML-KEM-768** (FIPS 203) → `HKDF-SHA-256` → 256-bit WireGuard PSK | `PHASE 1 MVP` (implemented) | Rosenpass-style PSK rotation; node enforces max PSK age (default 300s, fail-closed) |
| **Node Identity & Auth** | **ML-DSA-65** (FIPS 204) + signed liveness probes | `PHASE 1 MVP` (implemented) | Node signs handshake transcript and probe challenges with persistent identity |
| **Replay Protection** | WireGuard sliding window + monotonic voucher `nonce` + rekey epoch | `PHASE 1 MVP` | Prevents packet replay, voucher replay, stale-epoch rekey |
| **Post-Quantum Smart Account** | **Avalanche Quill** (ML-DSA on-chain via `ERC1271Adapter`) | `UPSTREAM DEPENDENCY` | Activates automatically when official precompile ships in Subnet-EVM |

> **Hard Crypto Rule:** never implement PQC (ML-KEM / ML-DSA) from scratch. Use audited/standard libraries (RustCrypto `ml-kem`/`ml-dsa`, etc.) and enforce downgrade protection (`PQ_REQUIRED` rejects classical fallback).

### 5.2 Multi-Hop Evolution

| Mode | Topology | What Each Node Learns | Target |
|---|---|---|---|
| **1-Hop (`LOW_LATENCY`)** | `Client ──▶ Exit` | Exit sees client IP & destinations (fastest, MVP) | `PHASE 1 MVP` |
| **2-Hop (`BALANCED_PRIVACY`)** | `Client ──▶ Entry ──▶ Exit` (nested WireGuard) | Entry sees client IP only; Exit sees destinations only | `PHASE 1/2` (renderer/tests implemented) |
| **3-Hop (`HIGH_ANONYMITY`)** | `Client ──▶ Entry ──▶ Middle ──▶ Exit` | Full separation + diversity rules (different country/ASN/operator/subnet) + optional cover traffic (default OFF) | `PHASE 3` |

---

## 6. End-to-End Session Flow

```mermaid
sequenceDiagram
  participant C as Client
  participant L1 as Avalanche L1 (Escrow & Settlement)
  participant N as Node Daemon (Entry / Exit)
  participant WG as WireGuard Engine

  C->>L1: 1. lockEscrow(circuitHash, quoteHash, token, sessionSigner, providers[], hopMaxAmounts[], duration)
  L1-->>C: EscrowLocked (escrowId, ~1-2s finality)
  C->>N: 2. POST /v1/session/connect (escrowId implicitly via circuitHash, clientWgPub, mlKemPub, auth sig)
  N->>N: 3. Verify control auth signature, client hello suite/keys
  N-->>C: 4. ML-KEM ciphertext + ML-DSA-65 sig + serverWgPub + assignedIP
  Note over C,N: Both derive 256-bit PQ PSK = HKDF(X25519 || ML-KEM-768, transcript)
  N->>WG: 5. wg set wg0 peer clientWgPub preshared-key PSK allowed-ips 10.66.x.y/32
  Note over C,WG: Tunnel active (PSK rotation; traffic 100% off-chain)
  loop Every +10 MB or 60s (per hop)
    WG-->>N: Read byte counters (wg show dump)
    N->>C: UsageChallenge(sessionId, nonce, bytesUsed)
    C->>N: Signed VoucherClaim (EIP-712 / ERC-1271)
    Note over N: Missing >2 cycles or stale PSK -> reject/remove peer
  end
  C->>N: 6. Disconnect + final VoucherClaim
  N->>WG: 7. Remove peer and PSK from RAM
  N->>L1: 8. submitBatch(claims[1..64], receiptsRoot) via dvpn-client settle
  L1->>L1: Verify via ERC1271Adapter + start DISPUTE_WINDOW
  N->>L1: 9. finalizeBatch(batchId) after dispute window
  L1-->>N: Credit 90% to RewardsDistributor (pull claimRewards)
  L1-->>C: Remaining escrow refundable to payer
```

Why this is economically balanced:
- **Max node risk:** up to ~10 MB unpaid if a client suddenly disappears before signing the last voucher.
- **Max client risk:** a node cannot charge more than the signed cumulative amount and `hopMaxAmounts[i]`.
- **Anti stuck funds:** if a node dies before `submitBatch`, anyone can call `refund(escrowId)` after `expiresAt` (non-pausable path).

---

## 7. Privacy, Security & Anti-Abuse

| Aspect | Risk | Technical Mitigation |
|---|---|---|
| **Wallet ↔ Session correlation** | Main wallet address links user to a specific path | Ephemeral `sessionSigner` per session + relayer/blind-voucher roadmap (Phase 3); `settle --jitter-ms` for timing correlation reduction |
| **Node traffic logs** | Malicious node stores client IP/history | Stateless/RAM-only daemon (only counters & last voucher; no traffic logs) + 2/3-hop with ASN/operator/subnet diversity |
| **Exit abuse / DMCA** | Spam, port scanning, DDoS on operator IP | Hardened egress nftables: SMTP block, RFC1918/CGNAT/link-local/multicast blocks, client isolation, control-port block, SYN rate limit, optional allow/block CIDR policies, auth-chaff sink |
| **Sybil / fake nodes** | Cheap nodes that don't forward | `MIN_PROVIDER_STAKE` + 7-day unbonding + health/liveness probes + quorum-attested `ProviderReputation` (VRF upgrade planned) |
| **DoS on VPN / control plane** | Flooding can deny handshakes or data transfer | Per-IP token-bucket rate limit, concurrent handshake cap, 1 MiB body cap, kernel WireGuard + firewall; reverse proxy/TLS recommended |
| **VPN client leaks** | IPv6/DNS/WebRTC bypass | Dual-stack `AllowedIPs (0.0.0.0/0, ::/0)`, DNS only on inner hop, no outer default route, env-based payer key, `0600` key/config files |
| **Session manipulation** | Connection-tracking abuse between clients | Client-to-client drop, invalid conntrack drop, per-client isolation rules, internal-range blocks |
| **Future quantum decryption** | HNDL on recorded traffic | Hybrid X25519+ML-KEM-768 PSK rotation (fail-closed PSK age) + ML-DSA-65 node auth + Quill-ready ERC-1271 |
| **Funds hostage / admin pause** | Contract bug or malicious admin pauses while user funds locked | `EscrowVault.refund()` non-pausable & permissionless; pull-based `RewardsDistributor`; `finalizeBatch` not blocked by pause |

---

## 8. Repository Layout

```text
avax-l1-vpn/
├── setup.sh                          # one-command installer (node/client/validator)
├── chain/
│   ├── genesis.json                  # Subnet-EVM genesis (chainId 42661, fixed 21M DVPN dev alloc)
│   ├── avalanche-l1.json             # ACP-77/99 & ICTT metadata
│   └── README.md
├── contracts/                        # Foundry project (Solidity 0.8.24)
│   ├── src/
│   │   ├── registry/                 # ProviderRegistry, ProviderStaking, ProviderReputation
│   │   ├── payments/                 # EscrowVault, Vouchers, Settlement, RewardsDistributor
│   │   ├── account/                  # ERC1271Adapter
│   │   ├── common/                   # Ownable2Step, Pausable, ReentrancyGuard, SafeTransferLib
│   │   └── mocks/                    # MockUSDC
│   ├── script/Deploy.s.sol
│   └── test/                         # unit/invariant/quorum reputation tests
├── vpn-rs/                           # Rust workspace (7 crates)
│   └── crates/
│       ├── dvpn-pqc/                 # Hybrid X25519+ML-KEM-768, ML-DSA-65 identity, signed probes
│       ├── dvpn-voucher/             # EIP-712 voucher digest, low-S sign/recover, control auth
│       ├── dvpn-wireguard/           # wg CLI backend, mock backend, dump parser, config renderer
│       ├── dvpn-chain/               # JSON-RPC, wallet tier, tx/ABI (lockEscrow, settle, reputation)
│       ├── dvpn-firewall/            # Hardened nftables generator (+ allow/block policy)
│       ├── dvpn-node/                # Axum control plane + policy/probe/voucher/batch APIs
│       └── dvpn-client/              # 1/2/3-hop client lib + CLI (probe/policy/connect/settle/etc.)
├── formal/                           # TLA+ bounded model + TLC runner
├── scripts/                          # bench-handshake.sh
├── systemd/dvpn-node.service
├── docs/
│   ├── ARCHITECTURE.md
│   ├── RUN-NODE.md
│   ├── JOIN-VALIDATOR.md
│   ├── CLIENTS.md
│   └── RESEARCH-ARXIV.md
└── .github/workflows/                # CI (Rust + Foundry + auto-fix) & Release
```

---

## 9. Infrastructure Cost Estimates

| Environment | Components | Estimated Cost |
|---|---|---|
| **Local / Devnet** | `avalanche-cli` + Foundry + 1 local Exit Node | **$0 / month** |
| **Fuji Testnet** | Avalanche L1 on Fuji + AvaCloud testnet tier + 2–3 VPS nodes | **$15–$30 / month** (VPS only) |
| **Initial Mainnet (Self-Hosted)** | 3 L1 validators (3 VPS 8 vCPU / 16 GB RAM) + RPC + dynamic P-Chain AVAX (ACP-77) | **~$150–$300 / month** + P-Chain AVAX |
| **Managed Mainnet (AvaCloud)** | Managed validators, RPC, Explorer, ChainKit, ICTT Bridge | AvaCloud plan |

---

## 10. Roadmap

### Phase 1 — 1-Hop End-to-End PoC
- [x] Foundry contracts: `ProviderRegistry`, `ProviderStaking`, `EscrowVault` (conservation invariants + non-pausable refund), `ERC1271Adapter`, `Vouchers`, `Settlement` (batch 64 + dispute window), `RewardsDistributor`, `ProviderReputation`.
- [x] Rust node daemon + client: persistent keys, kernel WireGuard provisioning, Hybrid PQ PSK handshake/rekey, voucher settlement, escrow locking, probe/policy/reputation, cover traffic MVP.
- [x] Local 1-hop kernel WireGuard tunnel end-to-end verified (ping gateway through hybrid PQ PSK).
- [ ] Deploy L1 locally via `avalanche-cli` and run real multi-hop tunnel with multiple operators.

### Phase 2 — Fuji Testnet, Hybrid PQC & 2-Hop
- [ ] Deploy L1 to **Avalanche Fuji Testnet**, connect **ChainKit** & **ICTT Bridge** (`@avalanche-sdk/interchain`).
- [ ] Productionize automatic PSK rekey scheduling in a long-running client/service (node fail-closed enforcement ready).
- [ ] Automate 2-hop forwarding/NAT across independent operators; automated settlement timer.
- [ ] Enable exit-node anti-abuse default profile and health prober automation.

### Phase 3 — 3-Hop, Quill PQ Smart Account & Mainnet Readiness
- [ ] 3-hop (`HIGH_ANONYMITY`) with ASN/country/operator/subnet diversity and opt-in cover traffic / constant-rate shaping.
- [ ] Full **Avalanche Quill** support in `ERC1271Adapter` when official Subnet-EVM/libevm ships the ML-DSA precompile.
- [ ] Security audit of contracts & handshake, PoA → PoS validator transition, Desktop GUI (Tauri) / Mobile clients, ZK TLS attestation, VRF reputation, ProVerif/Tamarin proofs.

---

## 11. Locked Design Decisions (`v0.6.0`)

1. **Dual-Rail Payment Currency:** support both native `DVPN` (`address(0)`, 18 decimals) and `USDC` (ERC-20 via ICTT, 6 decimals). `EscrowVault`, `Vouchers`, `Settlement`, and `RewardsDistributor` separate balances and conservation invariants per token.
2. **Node Daemon & Client Language:** **Rust** (`vpn-rs/`, workspace of 7 crates) using RustCrypto `ml-kem` (FIPS 203), RustCrypto `ml-dsa` (FIPS 204), `x25519-dalek` + `hkdf`, `k256` + `sha3` (low-S EIP-712), `num-bigint`, `axum`/`tokio` for the control plane, `reqwest` for JSON-RPC/HTTP, and direct Linux WireGuard (`wg`). The original Go implementation (`vpn-go/`, commit `262abd2`) was replaced after a port preserving wire/DTO/EIP-712 byte compatibility; cross-language interop was verified.
3. **Full Implementation Target:** all foundations built together — Avalanche L1 configuration (`chain/`), Foundry contracts with unit/invariant tests (`contracts/`), Rust node daemon + client CLI with unit/E2E tests (`vpn-rs/`), one-command installer (`setup.sh`), CI/CD release pipeline, formal TLA+ model, and research notes.
