# vpn-rs — Rust workspace for Avalanche L1 dVPN node & client

```bash
cargo test --workspace
cargo build --release -p dvpn-node -p dvpn-client
```

| Crate | Purpose |
|---|---|
| `dvpn-pqc` | Hybrid X25519 + ML-KEM-768 PSK handshake, ML-DSA-65 node identity, transcript/ HKDF derivation |
| `dvpn-voucher` | EIP-712 `VoucherClaim` digest, low-S secp256k1 signing/recovery, control-action auth |
| `dvpn-wireguard` | Kernel `wg` CLI backend, in-memory mock backend, `wg show dump` parsing, wg-quick config rendering |
| `dvpn-chain` | Avalanche L1 JSON-RPC client, wallet tier inspection, legacy EIP-155 tx/ABI (lockEscrow, settleBatch, submitReport/finalizeBatch) |
| `dvpn-firewall` | Exit-node egress nftables generator (RFC1918/CGNAT/client isolation/allow-block policy) |
| `dvpn-node` | Axum control-plane daemon + library (Server, policy/probe/voucher/batch APIs) |
| `dvpn-client` | 1/2/3-hop circuit client library + CLI (probe/policy/connect/settle/cover/report) |

Tests: unit tests per crate + E2E tests in `crates/dvpn-client/tests/e2e.rs` (2-hop USDC hybrid PQ session, rekey, metering, batch queue, signed probe, policy Merkle proof, cover traffic, rate limit, batches auth, PSK-age fail-closed, security regressions, optional live-Anvil EIP-712 cross-check via `ANVIL_RPC_URL`, `SETTLEMENT_ADDR`, `ADAPTER_ADDR`, `USDC_ADDR`). Formal TLA+ model in `../formal/`, docs in `../docs/`.

Node keys are persisted in `--keys-dir` (`node-mldsa.seed`, `wireguard.key`, mode `0600`); with `--mock-wg=false` the daemon provisions `wg0` automatically. Client `connect` can lock escrow on-chain with `--payer-private-key` / `DVPN_PAYER_KEY` plus `--escrow-vault` and `--rpc`, and write WireGuard profiles with `--out-dir`.
