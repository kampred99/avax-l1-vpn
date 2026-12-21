# Local End-to-End Test Report — 2026-12-21

**Artifact under test:** release `v0.6.0` (`avax-l1-dvpn-v0.6.0-linux-x86_64.tar.gz`)  
**Commit:** `8c314ad` (`main`)  
**Environment:** Linux x86_64 WSL2 (WSL networking, no interactive sudo), Rust 1.100.1, Foundry 1.7.1 (Linux), OpenJDK 21, TLC 1.8.0  
**Installed binaries:** `~/.local/bin/dvpn-node`, `~/.local/bin/dvpn-client` (release archive, SHA256 verified OK)

---

## 1. Build / Static / Automated Test Results

| Check | Result |
|---|---|
| Release tarball SHA256 verification | **OK** |
| `cargo test --workspace` | **27/27 PASS** |
| `cargo clippy --workspace --all-targets -- -D warnings` | **clean** |
| `cargo fmt --all --check` | **clean** |
| `forge test` (contracts) | **14/14 PASS** (4 suites: EscrowInvariant, EscrowSettlement, ProviderStaking, ProviderReputation) |
| `formal/run-tlc.sh` (TLA+ bounded model) | **No error** — 5020 states generated, **1710 distinct states**, 0 states left, depth 16 |
| `setup.sh node --dry-run` / `setup.sh validator --dry-run` | **OK** |
| nftables policy ruleset (`--egress-allow-cidr` + `--egress-block-cidr`) | `nft -c -f` **OK** |

---

## 2. Control Plane — Local Anvil + Mock-WG Node

Contracts deployed via `forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast` on chainId `42661`:

| Contract | Address |
|---|---|
| MockUSDC | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| ProviderStaking | `0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9` |
| ProviderRegistry | `0xDc64a140Aa3E981100a9becA4E685f962f0cF6C9` |
| ProviderReputation | `0x5FC8d32690cc91D4c39d9d3abcBD16989F875707` |
| EscrowVault | `0x0165878A594ca255338adfa4d48449f69242Eb8F` |
| RewardsDistributor | `0xa513E6E4b8f2a923D98304ec87F64353C4D5C853` |
| Settlement | `0x2279B7A0a67DB372996a5FaB50D91eAA73d2eBe6` |

Node flags: `--mock-wg=true --listen 127.0.0.1:18443 --role EXIT --country SG --asn 13335 --settlement <SETTLEMENT> --usdc <USDC> --operator 0x7099…79C8 --batches-token run-token --policy-domains-file domains.txt --chaff-port 19009 --keys-dir /tmp/...`  
Provider registration done on-chain (`stake()`, `registerProvider`, `setTokenPricing` for DVPN + USDC). Attestors set on `ProviderReputation`: accounts #2 and #3.

| Test | Result |
|---|---|
| `dvpn-client discover` | OK — operator, role, country, ASN, `wg_public_key`, `wg_endpoint`, `pq_suite`, `pq_identity_hash`, rates returned |
| `dvpn-client probe --rounds 2` | OK — `score=100`, `ok=2/2`, `avg=0.65ms` |
| `dvpn-client policy --domains example.com,docs.example.com` | OK — attestation valid (`domains=2`, root `0xe1154c7b…c9f`), both Merkle proofs OK |
| `dvpn-client connect` + USDC escrow lock + `--out-dir` | OK — `Escrow locked: escrowId=1 tx=0x64601f31…6c2d`; `escrowByCircuit` returned `1`; profile `dvpn-hop-1.conf` written mode `0600` |
| `dvpn-client cover --target 127.0.0.1:19009 --pps 100 --size 128 --duration-secs 1` | OK — `Sent 100 cover packets` |
| `dvpn-client report` (attestor #2, then #3, epoch 1) | OK — both tx succeeded; quorum reached |
| `dvpn-client reputation --provider 0x7099…` | OK — `scoreBps=10000 avgLatencyMs=1 successBps=10000 epoch=1` |
| `GET /v1/batches` without token | **401** |
| `GET /v1/batches` with `Authorization: Bearer run-token` | **200** |

---

## 3. Real Kernel WireGuard Tunnel (Network Namespace)

Run inside `unshare -rn` (real kernel WireGuard, `--mock-wg=false`):

- Node `--wg-iface wg0 --wg-listen-port 51820 --wg-address 10.66.0.1/16 --chaff-port 19009 --keys-dir ...`
- Verified daemon provisioned `wg0` public key matching persistent identity; `wg show wg0` shows listening port `51820`.
- Client `probe --rounds 1`: `score=100`, `avg=2.02ms`.
- Client `connect` → generated profile applied manually (`wgclient`, PSK from hybrid handshake).
- `ping -c 2 10.66.0.1`: **2 transmitted, 2 received, 0% packet loss**, rtt avg `0.077 ms`.
- `dvpn-client cover --target 10.66.0.1:19009 --pps 100 --size 128 --duration-secs 1`: `Sent 100 cover packets` through the tunnel to gateway-bound chaff sink.

---

## 4. 2-Hop Nested Circuits & Diversity

Two mock-wg nodes:
- Entry: port `18445`, `ENTRY`, `SG`, ASN `13335`, operator `0x7099…`
- Exit: port `18446`, `EXIT`, `JP`, ASN `2516`, operator `0x3C44…`

| Check | Result |
|---|---|
| `connect --nodes entry,exit` | `Connected 2-hop circuit!` |
| Entry profile | `MTU = 1420`, `AllowedIPs = 198.51.100.20/32`, no DNS |
| Exit profile | `MTU = 1340`, `AllowedIPs = 0.0.0.0/0, ::/0`, `DNS = 1.1.1.1` |
| Profiles written to `--out-dir` | `dvpn-hop-1.conf`, `dvpn-hop-2.conf` |
| Duplicate ASN (Entry ASN 13335 + Middle ASN 13335) | Rejected: `diversity check failed: hop 1 (...) shares ASN 13335 with ...` |

---

## 5. Issues Found During This Run

- **No application bugs or protocol mismatches found** in `v0.6.0`.
- One failure occurred in the ad-hoc test harness script: address extraction from `Deploy.s.sol` logs used the wrong `awk` column after `ProviderReputation` was added; fixed in the test script (not a repo code change).
- Repo remained clean at commit `8c314ad` after the tests.

## 6. Notes / Limitations

- Full `sudo ./setup.sh node` (systemd services, apt install, nft apply) could not be executed in this WSL environment because sudo requires interactive authentication; `--dry-run` and the relevant component paths (`--init-keys`, nft rules `nft -c`, release download/checksum) were validated individually.
- The test covers local Anvil and a single-host WSL kernel WireGuard namespace; Fuji/mainnet deployment, cross-VPS NAT/forwarding, multi-hop kernel forwarding, and production TLS reverse proxy remain external/roadmap steps.


---

## 7. Follow-up Multi-Hop Lab (3 nodes + client + full settlement)

**Setup:** Anvil L1 + deployed contracts; 3 node processes (`ENTRY` SG/ASN 13335, `MIDDLE` JP/ASN 2516 with `--max-psk-age 5`, `EXIT` US/ASN 64500 with signed policy domains and chaff sink); operators staked/registered/priced on-chain; payer wallet funded with MockUSDC.

| Test | Result |
|---|---|
| `wallet-tier` | `CLASSICAL` for payer EOA; `SMART ACCOUNT (ERC-1271)` for Settlement contract |
| `policy` on Exit | attestation OK (3 domains), proofs for example.com/api.example.com OK |
| `cover` to Exit chaff sink | 100 packets sent |
| 3-hop connect (library, expected identity hashes) | 3 hops connected; nested profiles: Entry `/32` (MTU 1420), Middle `/32` (MTU 1340), Exit `0.0.0.0/0, ::/0` (MTU 1260) |
| Escrow lock (USDC, 3 providers, caps 200k/150k/300k) | `escrowId=1` |
| Middle PSK stale after 5.5s | First usage attempt rejected `HTTP 401 rekey required: PSK age 6s exceeds 5s` — **bug found:** node used `age > max` while client `hops_needing_rekey` used `>=`; fixed to `age >= max` |
| Rekey middle hop | `rekey_hop` OK; usage accepted on all 3 hops; disconnect queued 1 claim per node |
| `settle` per node (token auth) | no-token `401`; submit `1 claim` each, batchIds printed |
| Advance time 700s + `finalizeBatch` | all 3 finalized OK |
| `claimable` (USDC) | OP1 `90000`, OP2 `108000`, OP3 `216000` (90% of 100k/120k/240k) |
| `claimRewards` by OP1 | OP1 USDC balance = `90000` |
| Refund remaining after expiry | `EscrowVault.refund(1)` OK; remaining `0`; payer USDC balance `540000` (1,000,000 − 650,000 + 190,000 refund) — exact conservation |

**Bug fixed in v0.6.1:** `dvpn-node` PSK age guard changed from `age > max_psk_age_sec` to `age >= max_psk_age_sec`, matching client `Session::hops_needing_rekey` and docs semantics.
