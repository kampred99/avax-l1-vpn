# dVPN Client Guide (`dvpn-client`)

This guide covers the `dvpn-client` CLI (and the Rust `dvpn-client` library) for node discovery, signed liveness probes, exit-policy verification, wallet-tier inspection, Hybrid PQ handshake, WireGuard profiles 1/2/3-hop, on-chain escrow locking, settlement submission, cover traffic, and reputation reporting.

> **Honest status:** `dvpn-client` implements discovery, signed ML-DSA probe scoring, signed Merkle policy verification, Hybrid PQ handshake (X25519 + ML-KEM-768 + ML-DSA-65), WireGuard profile rendering, automatic on-chain escrow locking (USDC approve + `EscrowVault.lockEscrow` / native DVPN), `--out-dir` profile writing, EIP-712 voucher signing, `settle` (submitBatch/finalizeBatch), `cover` chaff traffic, and `report`/`reputation`. What is **not automatic in the CLI**: applying `wg-quick`, the rolling voucher loop, and automatic settlement scheduling. See [CLI limitations](#13-cli-limitations).

---

## 1. Installation

### Quick install with `setup.sh`

```bash
sudo ./setup.sh client            # installs client dependencies + dvpn-node/dvpn-client
sudo ./setup.sh client --dry-run -y
```

### Manual release download (Linux x86_64 / aarch64)

```bash
VER=v0.6.1
ARCH=linux-x86_64   # or linux-aarch64
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"
sha256sum -c "avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"
tar -xzf "avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
sudo install -m 0755 "avax-l1-dvpn-${VER}-${ARCH}/dvpn-client" /usr/local/bin/dvpn-client
dvpn-client --help
```

### Build from source

```bash
git clone https://github.com/kampred99/avax-l1-vpn.git
cd avax-l1-vpn/vpn-rs
cargo build --release --locked -p dvpn-client
sudo install -m 0755 target/release/dvpn-client /usr/local/bin/dvpn-client
```

Kernel WireGuard (`wireguard-tools`) is needed to bring up generated tunnel profiles.

---

## 2. `discover` — Inspect Nodes & Rates

```bash
dvpn-client discover --nodes http://node1.example:8443,http://node2.example:8443
```

Per-node JSON: `operator`, `role`, `country_code`, `asn`, `wg_public_key`, `wg_endpoint`, `pq_suite`, `pq_identity_hash`, `rates` (DVPN + USDC), and optional `policy` (signed Merkle exit-policy attestation).

Use it to pick hops:
- **2-hop/3-hop:** ensure distinct `asn` (non-zero), distinct `operator`, and distinct IPv4 `/24` endpoint subnet; the client rejects duplicates with `diversity check failed`.
- Store `pq_identity_hash` to compare against `ProviderRegistry.getProvider(operator).pqIdentityHash` on-chain.

---

## 3. `probe` — Signed Liveness + Latency Score

```bash
dvpn-client probe --nodes http://node1:8443,http://node2:8443 --rounds 3 --json
# or benchmark script:
scripts/bench-handshake.sh http://node1:8443 5
```

How it works: each round the client sends a random nonce to `GET /v1/probe?nonce=...`; the node replies with `ProbeResponse` containing `nonce`, `timestamp`, `node_mldsa65_pub`, and an ML-DSA-65 signature over `avax-l1-dvpn:probe:v1:<nonce>:<timestamp>`. The client verifies `SHA-256(pub) == pq_identity_hash` from `/v1/info` and the signature. Score 0–100 = `70 × success_rate + 30 × latency_bucket` (≤20 ms = 30, ≤50 ms = 20, ≤100 ms = 10, else 0). JSON output includes `latency_ms_min/avg/max`, `successes`, `score`, `errors`. This is a verified liveness probe (not on-chain VRF); scores are not stored on-chain unless submitted by an attestor (see `report`).

---

## 4. `policy` — Verify Signed Exit-Policy Attestation (Merkle Allowlist)

```bash
dvpn-client policy --nodes http://node:8443 --domains example.com,docs.example.com
```

If the node runs with `--policy-domains-file domains.txt`, it signs the Merkle root of its allowed-domain list with its ML-DSA-65 identity and advertises it at `/v1/info.policy`. The client verifies:
1. `SHA-256(node_mldsa65_pub) == pq_identity_hash`
2. ML-DSA-65 signature over `avax-l1-dvpn:policy:v1:<merkle_root>`
3. For each `--domains`, fetch a proof from `GET /v1/policy/proof?domain=...` and verify it against the root.

This is a VPN0-style MVP attestation (signed policy + Merkle membership), **not a ZK proof**; enforcement remains at the node firewall (CIDR/SMTP/isolation/allow-block policy).

---

## 5. `wallet-tier` — Honest Wallet Classification

```bash
dvpn-client wallet-tier \
  --rpc http://127.0.0.1:8545 \
  --address 0x70997970C51812dc3A010C7d01b50e0d17dc79C8
```

Output:

```text
Chain ID : 42661
Address  : 0x...
Tier     : CLASSICAL (EOA/ECDSA — quantum-vulnerable)
```

Possible tiers:
- `CLASSICAL (EOA/ECDSA — quantum-vulnerable)` — empty code (`eth_getCode` = `0x`).
- `SMART ACCOUNT (ERC-1271 — Quill-ready; PQ requires upstream ML-DSA precompile)` — contract bytecode present (Safe/Quill).
- `POST-QUANTUM SMART ACCOUNT (Quill ML-DSA verified)` — constant defined; activates once the official Avalanche ML-DSA precompile ships (`UPSTREAM DEPENDENCY`).

`wallet-tier` only reads `eth_chainId` + `eth_getCode`; it never overclaims unverified PQ status.

---

## 6. `connect` — Hybrid PQ Handshake & WireGuard Profiles

```bash
dvpn-client connect \
  --nodes http://entry.example:8443,http://exit.example:8443 \
  --chain-id 42661 \
  --settlement 0x... \
  --currency usdc \
  --usdc 0x5FbDB2315678afecb367f032d93F642f64180aa3 \
  --hop-cap 500000 \
  --pq-required=true
```

| Flag | Default | Purpose |
|---|---|---|
| `--nodes` | `http://127.0.0.1:8443` | Ordered comma-separated hop URLs (1, 2, or 3 hops) |
| `--chain-id` | `42661` | L1 chain ID for the EIP-712 domain |
| `--settlement` | `0x0…0001` | `Settlement.sol` address |
| `--currency` | `usdc` | `usdc` (ERC-20) or anything else for native `DVPN` |
| `--usdc` | `0x5FbD…0aa3` | USDC address on L1 (used with `--currency usdc`) |
| `--hop-cap` | `500000` | Per-hop escrow cap in base units (wei DVPN / 1e-6 USDC) |
| `--pq-required` | `true` | Reject classical fallback; require X25519+ML-KEM-768 |
| `--rpc` | `http://127.0.0.1:8545` | L1 RPC URL for `lockEscrow` |
| `--escrow-vault` | — | `EscrowVault.sol` address (required when escrow locking) |
| `--payer-private-key` | env `DVPN_PAYER_KEY` | Payer wallet private key; enables on-chain lock escrow |
| `--lock-duration` | `3600` | Escrow duration in seconds (contract range `300..2592000`) |
| `--out-dir` | — | Write WireGuard hop profiles (`dvpn-hop-N.conf`, mode `0600`) |

Booleans accept `--pq-required=false` or bare `--pq-required`. In production set `DVPN_PAYER_KEY` via environment instead of `--payer-private-key` to keep the key out of shell history/process list.

### Flow

1. Client generates a fresh ephemeral `sessionSigner` (secp256k1) in memory.
2. **If `--payer-private-key` / `DVPN_PAYER_KEY` is set:**
   - Preflight `GET /v1/info` for each node to collect `operator` addresses (`providers`) and build `quoteHash`.
   - `session_id` becomes the `circuitHash` passed to escrow.
   - USDC rail: send `approve(EscrowVault, total)` then `EscrowVault.lockEscrow(...)`; native DVPN rail: send `lockEscrow(...)` with `value = total`.
   - Wait for receipt and print `Escrow locked: escrowId=... tx=...`.
3. Per hop: `GET /v1/info` → ASN/operator/subnet diversity check → generate WireGuard X25519 keys → `POST /v1/session/connect` with `ClientHello` (X25519 + ML-KEM-768) + control signature `connect` (Keccak domain `avax-l1-dvpn:ctrl:v1`).
4. Node replies with `ServerHello`: ML-KEM-768 ciphertext, ML-DSA-65 public key, transcript signature. Client verifies `pq_identity_hash` (if expected), ML-DSA-65 signature, then derives the 256-bit WireGuard PSK via HKDF-SHA-256.
5. Client prints each hop's `wg-quick` profile; with `--out-dir`, writes `dvpn-hop-1.conf`, `dvpn-hop-2.conf`, ... with mode `0600`.
6. **Leak protection:** inner hop always uses `AllowedIPs = 0.0.0.0/0, ::/0` so IPv6 cannot leak around an IPv4-only tunnel (IPv6 packets are blackholed if the server does not support IPv6). Outer hops only route the next hop endpoint (`/32` IPv4 or `/128` IPv6) and install no DNS.
7. **Diversity:** client rejects duplicate non-zero ASN, duplicate operator, or duplicate IPv4 `/24` endpoint subnet.
8. **Required rekey:** node defaults to `--max-psk-age 300` and rejects vouchers if the PSK has not been rekeyed within the limit. Library provides `Session::hops_needing_rekey(max_age)` + `rekey_hop(i)`; long-running integrations must run a rekey loop (e.g. every 120–240s) and fail closed.

Example with escrow locking (USDC):

```bash
export DVPN_PAYER_KEY=0x...   # wallet with USDC/DVPN on L1 (never commit!)
dvpn-client connect \
  --nodes http://127.0.0.1:8443 \
  --chain-id 42661 \
  --settlement 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853 \
  --escrow-vault 0x5FC8d32690cc91D4c39d9d3abcBD16989F875707 \
  --rpc http://127.0.0.1:8545 \
  --currency usdc --usdc 0x5FbDB2315678afecb367f032d93F642f64180aa3 \
  --hop-cap 500000 --lock-duration 3600 --pq-required=true \
  --out-dir ./wg-profiles
```

For the native rail: `--currency dvpn --hop-cap 10000000000000000` (tx value = sum of all hop caps). If the payer lacks tokens, the transaction fails at `eth_estimateGas` (e.g. `SafeTransfer__ERC20FromFailed` for USDC); fund the wallet first.

### Bringing up the tunnel from output

Use `--out-dir ./wg-profiles` to write `dvpn-hop-N.conf` (mode `0600`), or paste blocks manually. Then (root required):

```bash
sudo install -m 600 wg-profiles/dvpn-hop-1.conf /etc/wireguard/dvpn-entry.conf
sudo install -m 600 wg-profiles/dvpn-hop-2.conf /etc/wireguard/dvpn-exit.conf
sudo wg-quick up dvpn-entry
sudo wg-quick up dvpn-exit
# tear down in reverse order
sudo wg-quick down dvpn-exit
sudo wg-quick down dvpn-entry
```

Notes:
- Use unique interface names (do not collide with `wg0`); `wg-quick` uses the file name as interface name.
- For 2/3-hop, the outer hop only routes the next hop endpoint; never install DNS/default route on outer hops.
- **Kernel mode node:** `dvpn-node --mock-wg=false` creates/configures `wg0` from persistent keys (`--keys-dir`) so the real WireGuard handshake uses the same key advertised at `/v1/info`. 1-hop tunnel verified locally (ping gateway `10.66.0.1` through kernel WireGuard + hybrid PQ PSK). See [RUN-NODE.md](RUN-NODE.md).

---

## 7. `gen-signer` — Ephemeral Session Signer

```bash
dvpn-client gen-signer
```

Output:

```text
Ephemeral sessionSigner address: 0x...
Private key (keep secret, RAM-only in prod): 0x...
```

- Use this address as `sessionSigner` when calling `EscrowVault.lockEscrow(...)`.
- Keep the private key in RAM only; never commit or log it. In production, the primary wallet (EOA/Safe/Quill) only funds escrow; vouchers are signed by the ephemeral signer.

---

## 8. `settle` — Submit & Finalize Batches On-Chain (operator)

```bash
# Fetch the node queue and submit to Settlement.submitBatch
export DVPN_PROVIDER_KEY=0x...        # operator/provider private key (never commit!)
dvpn-client settle \
  --batches-url http://127.0.0.1:8443/v1/batches \
  --batches-token "$DVPN_BATCHES_TOKEN" \
  --rpc http://127.0.0.1:8545 \
  --settlement 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853 \
  --jitter-ms 200

# After DISPUTE_WINDOW, finalize the batch (permissionless):
dvpn-client settle --rpc http://127.0.0.1:8545 \
  --settlement 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853 \
  --provider-private-key "$DVPN_PROVIDER_KEY" \
  --finalize-batch 0x<batchId>
```

- `settle` reads `/v1/batches` (Bearer token), splits claims into `MAX_BATCH=64` chunks, only submits chunks whose `provider` matches the key, extracts `batchId` from the `BatchSubmitted` event, and prints `batchId` + tx hash. `--jitter-ms N` delays randomly 0..N ms per batch to reduce on-chain timing correlation.
- After `finalizeBatch`, rewards accrue to `RewardsDistributor.claimable` (90% provider, 3% validator, 2% security, ~5% treasury) and can be claimed via `claimRewards(token)` (library: `RpcClient::claim_rewards`).
- The daemon does not run `settle` automatically; schedule it with cron/systemd timer. The node queue is not cleared automatically after submission.

---

## 9. `cover` — Cover Traffic (opt-in privacy mode)

```bash
# after the tunnel is up (node with --chaff-port 19009):
dvpn-client cover --target 10.66.0.1:19009 --pps 20 --size 1100 --duration-secs 0
```

Sends fixed-size UDP packets at a fixed rate through the tunnel to the node chaff sink (which discards them without response). Note: chaff is included in WireGuard byte metering and still needs vouchers; this mode adds cover traffic, not a guarantee of full constant-rate shaping against a global observer.

---

## 10. `report` & `reputation` — On-Chain Reputation (Quorum Attestors)

```bash
# Attestor authorized by the ProviderReputation owner probes node(s) and submits a report:
export DVPN_ATTESTOR_KEY=0x...
dvpn-client report --nodes http://node:8443 --rpc http://127.0.0.1:8545 \
  --reputation 0x... --epoch 1 --rounds 3

# Query aggregate reputation:
dvpn-client reputation --rpc http://127.0.0.1:8545 \
  --reputation 0x... --provider 0x<operator>
```

`ProviderReputation` aggregates reports per `(provider, epoch)`; once quorum is reached, `scoreBps` (0..10000) is computed as `70% × successBps + latency bonus` (≤20 ms 3000, ≤50 ms 2000, ≤100 ms 1000). Epochs must increase; duplicate/stale reports are rejected. This is a quorum-attestor MVP (not full VRF).

---

## 11. Payment Flow End-to-End (contracts)

1. **Select providers** from `ProviderRegistry` (`isEligibleProvider`, `getProvider`).
2. **Lock escrow** in `EscrowVault`:
   ```solidity
   lockEscrow(
     bytes32 circuitHash,        // = session_id used in the handshake
     bytes32 quoteHash,
     address token,              // address(0) = native DVPN, or USDC address
     address sessionSigner,      // address from `dvpn-client gen-signer`
     address[] providers,        // hop order: Entry [, Middle], Exit
     uint256[] hopMaxAmounts,    // per-hop caps (total = sum of caps)
     uint64 durationSec          // 5 minutes .. 30 days
   ) payable returns (uint256 escrowId)
   ```
   - Native DVPN: send `msg.value = sum(hopMaxAmounts)`.
   - ERC-20 USDC: `approve(EscrowVault, total)` then call without `msg.value`.
   - `circuitHash` must be unique; `hopMaxAmounts[i] > 0`; array length = provider count (1..3).
3. **Handshake & usage:** cumulative vouchers per `(session_id, provider)` are signed by `sessionSigner` using EIP-712 (`VoucherClaim`: `sessionId, provider, token, nonce, bytesUsed, cumulativeAmount, expiry, pricingVersion=1, signature`), with strictly increasing nonce, `expiry` ≥ now, `cumulativeAmount ≤ hopMaxAmounts[i]` and ≥ minimum price (`bytesUsed × pricePerGb / 2^30`).
4. **Provider submits batch:** `Settlement.submitBatch(claims[], receiptsRoot)` (max 64 claims; registered providers only; atomic, idempotent per session/provider).
5. **Dispute window:** payer or owner can call `disputeBatch(batchId, disputeRef)` during `DISPUTE_WINDOW`; disputes hold payouts until the owner resolves (`resolveDispute`).
6. **Finalize:** after `DISPUTE_WINDOW`, anyone can call `finalizeBatch(batchId)`; funds move to `RewardsDistributor` (90% provider, 3% validator pool, 2% security pool, ~5% treasury). Providers pull with `RewardsDistributor.claimRewards(token)`.
7. **Refund remainder:** after `expiresAt`, anyone can call `EscrowVault.refund(escrowId)` — **cannot be paused**; unused funds return to the payer.
8. **Unstake/provider exit:** `requestUnstake` → wait `UNBOND_DELAY` 7 days → `withdrawUnstaked`.

### Using as a Rust library

```rust
use dvpn_client::{HopTarget, connect_circuit};
use dvpn_voucher::{generate_signer_key, keccak256};

let (signer, signer_addr) = generate_signer_key()?;
let session_id = keccak256(&[b"my-circuit"]);
let targets = vec![
    HopTarget {
        control_url: "http://entry:8443".into(),
        expected_identity_hash: Some(entry_pq_hash), // from ProviderRegistry
        hop_max_amount: 200_000u32.into(),
    },
    HopTarget {
        control_url: "http://exit:8443".into(),
        expected_identity_hash: Some(exit_pq_hash),
        hop_max_amount: 500_000u32.into(),
    },
];
let mut sess = connect_circuit(42661, settlement_addr, session_id, token_addr, &signer, targets, true).await?;
// then: sess.rekey_hop(i), sess.send_signed_usage(i, bytes, &amount, expiry), sess.disconnect_hop(i, ...)
// periodic rekey: sess.hops_needing_rekey(max_age)
```

Crates: `dvpn-client`, `dvpn-node`, `dvpn-pqc`, `dvpn-voucher`, `dvpn-wireguard`, `dvpn-chain`, `dvpn-firewall` (see `vpn-rs/README.md`). All signatures/EIP-712 are byte-for-byte compatible with `contracts/src/payments/Vouchers.sol`.

---

## 12. Troubleshooting

| Error | Meaning / fix |
|---|---|
| `client: hop count must be 1, 2, or 3` | `--nodes` empty or >3 entries |
| `diversity check failed: hop ... shares ASN ...` | Two hops are in the same ASN; pick different ASNs |
| `diversity check failed: ... reuses operator / shares endpoint subnet` | Two hops use the same operator or IPv4 /24 subnet; pick distinct nodes |
| `hop N info: ...` | Node unreachable / wrong URL / not a control plane |
| `hop N connect: HTTP 401: connect auth failed...` | Chain ID/Settlement mismatch between client and node, or clock skew |
| `hop N connect: HTTP 400: hybrid PQ handshake failed...` | Unsupported `suite` or invalid ML-KEM-768 key |
| `pqc: classical-only fallback rejected under PQ_REQUIRED policy` | Server sent `ServerHello` without ML-KEM-768; do not lower `--pq-required` in production |
| `pqc: invalid ML-DSA-65 node signature` | Tampered ServerHello or `pq_identity_hash` mismatch with registry |
| `HTTP 409: session already active` | `session_id` already active on node; use a fresh circuit |
| `HTTP 400: invalid uint256 cumulative_amount` | Voucher amount outside `[0, 2^256-1]` |
| `HTTP 401: voucher expired/under-reports bytes/below priced minimum/signer mismatch` | Nonce/expiry/bytes/amount/signer mismatch; check node pricing and clock |
| `HTTP 429` | Node per-IP rate limit or too many concurrent handshakes | Retry after backoff; reduce request frequency |
| `HTTP 401 ... rekey required` | Session PSK older than `--max-psk-age` | Call `rekey_hop` before limit (`hops_needing_rekey`) |
| `lockEscrow failed: ... SafeTransfer__ERC20FromFailed` | Payer lacks USDC on L1 (approve already sent automatically) | Fund payer USDC or use the `dvpn` rail |
| `lockEscrow failed: ... insufficient funds` | Payer lacks native tokens for escrow value + gas | Fund payer DVPN/ETH on L1 |
| `--escrow-vault is required` | `--payer-private-key` set without escrow address | Add `--escrow-vault <EscrowVault>` |
| `settle` fails HTTP 401/403 | Missing/wrong batches token | Use `DVPN_BATCHES_TOKEN` from `/etc/dvpn-node/node.env` |
| `settle` skips chunk (provider mismatch) | Key does not match node operator | Use the private key for the node's `--operator` address |
| `probe` signature/nonce error | Node tampered or corrupted response | Do not trust the node; investigate |
| WireGuard profile fails to connect | Node uses `--mock-wg=true` or `wg0` not configured | Run node with `--mock-wg=false` (root) so `wg0` is created with persistent keys; check `wg show wg0` |
| `wallet-tier` RPC error | Wrong RPC/L1 or node down | `cast chain-id --rpc-url ...` must return `42661` |

---

## 13. CLI Limitations

1. **Escrow auto-lock exists**, but the node does not verify on-chain escrow before serving sessions; escrow stays locked on-chain and can be refunded after `expiresAt` (permissionless, non-pausable) if the session fails.
   - `connect` is one-shot; for long-running sessions use the library and a `rekey_hop` loop (node rejects vouchers when PSK exceeds `--max-psk-age`, default 300 seconds).
2. `connect` only prints/writes WireGuard profiles; it does not apply `wg-quick up` or run the voucher/settlement loop automatically (use the Rust library + `dvpn-client settle` + `dvpn-client cover`).
3. No direct wallet abstraction (EOA/Safe/Quill) beyond legacy EOA transactions; `gen-signer` only creates an ephemeral key. On-chain verification uses `cast`/library.
4. `--pq-required=true` is the default; never disable it for real use. On-chain post-quantum protection (Quill ML-DSA precompile) remains an `UPSTREAM DEPENDENCY`.
5. `--lock-duration` must be within 300..2,592,000 seconds; the contract rejects otherwise. Never use a primary payer private key on a VPS; use a dedicated wallet/env.
6. MVP features implemented: cover traffic (`cover`), signed Merkle policy (`policy`), quorum-attestor on-chain reputation (`report`/`reputation`), TLA+/TLC formal model (`formal/`), and validator installer (`setup.sh validator`). Still research-only: full constant-rate shaping, ZK TLS attestation, VRF without quorum, ProVerif/Tamarin, real mainnet validator network (see `docs/RESEARCH-ARXIV.md`).
7. No desktop/mobile package yet; the shared Rust core (`dvpn-pqc`, `dvpn-voucher`, etc.) is ready for FFI in a future phase.
