# Joining as an L1 Validator (`avax-l1-dvpn`)

This guide explains how to prepare an AvalancheGo node and register it as an **Avalanche L1 validator** for `avax-l1-dvpn` (Chain ID `42661`, Subnet-EVM, ACP-77/ACP-99) on Fuji Testnet or Mainnet.

> **Honest status:** this L1 has **not been deployed to Fuji/Mainnet**, and `chain/genesis.json` still uses the dev allocation (`0xf39F…2266`, the public Anvil deployer key) for local testing. Do not use this genesis/keys as-is for mainnet. Commands below follow `avalanche-cli` conventions; verify flags with `avalanche <command> --help` for the installed CLI version.

---

## 1. L1 Validator ≠ VPN Operator

| Role | Keys | Stake | Contract |
|---|---|---|---|
| **L1 Validator** | P-Chain key + BLS + AvalancheGo NodeID | AVAX (ACP-77 continuous fee) for L1 validator; token stake only for PoS `ValidatorManager` | ACP-99 `ValidatorManager` (separate) |
| **VPN Operator** | EVM key `--operator` | L1 native coin `DVPN` (`minProviderStake`) | `ProviderStaking` + `ProviderRegistry` |

Separate machines/keys/processes where possible. Never reuse the VPN operator key as a validator/owner key.

---

## 2. Prerequisites

### 2.1 Hardware & Network

| Component | Recommendation |
|---|---|
| CPU/RAM | 4–8 vCPU, 8–16 GB RAM (AvalancheGo + Subnet-EVM) |
| Disk | 200 GB SSD (NVMe recommended) for AvalancheGo DB + L1 state |
| OS | Linux x86_64/arm64 (Ubuntu 22.04/24.04) |
| Ports | TCP `9651` (staking/P2P, must be public), TCP `9650` (local RPC, **not** public), UDP `51820` if also running `dvpn-node` |
| Time | NTP enabled (`timedatectl`), stable connectivity |

### 2.2 P-Chain Fees (ACP-77)

- Every L1 validator pays a **continuous fee** from its AVAX balance on the P-Chain (plus `RegisterL1ValidatorTx` transaction fees).
- When registering via CLI, `--balance <AVAX>` funds that balance; ensure enough for operational runway (weeks/months) and monitor regularly. If the balance runs out, the validator can be removed from the L1 validator set.
- Do not hardcode fee parameters; check live P-Chain/testnet fees at registration time.

### 2.3 Install Avalanche CLI

The easiest path on a Linux VPS (downloads the official release + installs to `/usr/local/bin/avalanche`):

```bash
sudo ./setup.sh validator          # or: sudo ./setup.sh validator --version v1.9.7
./setup.sh validator --dry-run
```

Or download manually from [ava-labs/avalanche-cli](https://github.com/ava-labs/avalanche-cli/releases), then:

```bash
avalanche --version
avalanche blockchain --help
avalanche node --help
```

For Fuji testnet, prepare a key funded with Fuji AVAX (faucet) and/or the owner key of the `ValidatorManager` for PoA L1s. For mainnet, use `--ledger` (hardware wallet).

### 2.4 Prepare the L1 configuration in CLI

If the L1 has not been deployed from this repository yet:

```bash
# From the avax-l1-vpn repository root
avalanche blockchain create avax-l1-dvpn \
  --evm \
  --genesis ./chain/genesis.json

# Deploy to Fuji Testnet (ACP-77 ValidatorManager)
avalanche blockchain deploy avax-l1-dvpn --fuji

# Or local devnet for testing (5 local validators)
avalanche blockchain deploy avax-l1-dvpn --local
```

See `chain/README.md` and `chain/avalanche-l1.json` for chain configuration. After deployment:

```bash
avalanche blockchain list --deployed
avalanche blockchain describe avax-l1-dvpn
```

Record the **BlockchainID**, **SubnetID**, **RPC URL**, and **ValidatorManager** address (if present). If the L1 is deployed using your own AvalancheGo nodes as bootstrap validators, initialize the `ValidatorManager` contract with:

```bash
avalanche contract initValidatorManager avax-l1-dvpn
```

> `avalanche blockchain join` and `addValidator` only work for L1s deployed on **Fuji Testnet or Mainnet** (not local).

---

## 3. Prepare the AvalancheGo Node

You can use a CLI-managed node (`avalanche node create`, alpha) or an existing self-hosted AvalancheGo node. The node must:

1. Be synced/bootstrapped to the **Primary Network** (AvalancheGo version compatible with the L1).
2. Have a `NodeID` and BLS keypair (proof-of-possession).
3. Run the Subnet-EVM plugin (`subnet-evm`) matching the L1 VM.
4. Accept public connections on TCP `9651`.

If using `avalanche node create`, check status:

```bash
avalanche node status <clusterName>
```

For a manual node, ensure `avalanchego` is running and local RPC is healthy:

```bash
curl -s http://127.0.0.1:9650/ext/info -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getNodeID"}'
```

---

## 4. Join the Node to the L1

Run from a machine with access to the node (or on the node itself):

```bash
avalanche blockchain join avax-l1-dvpn --fuji \
  --node-id <NodeID-...> \
  --avalanchego-config /path/to/avalanchego/config.json \
  --plugin-dir /path/to/avalanchego/plugins \
  --data-dir /path/to/avalanchego/data
```

Options:
- `--print` — print manual config instructions without modifying files; useful for remote nodes.
- `--cluster <name>` — apply to all nodes in a CLI cluster.
- `--avalanchego-config`, `--plugin-dir`, `--data-dir` — paths for your node.
- `--staking-period` / `--stake-amount` — as required by the L1 mode.

After applying configuration, **restart** AvalancheGo:

```bash
sudo systemctl restart avalanchego
```

Check logs to confirm the node tracks the L1 and loads the chain plugin:

```bash
journalctl -u avalanchego -f
```

---

## 5. Register the Validator (`addValidator`)

`join` configures the node to track the L1; the NodeID must be registered via `ValidatorManager`/P-Chain to be **recognized as a validator**:

```bash
avalanche blockchain addValidator avax-l1-dvpn --fuji \
  --node-id <NodeID-...> \
  --balance 1 \
  --weight 20 \
  --key <owner-key-name>
```

Explanation:
- **PoA (`ValidatorManager` PoA):** the owner of `ValidatorManager` must sign the transaction (use owner `--key`, or `--ledger` on mainnet).
- **PoS (`NativeTokenStakingManager`):** the node must stake the L1 staking token; use `--stake-amount`.
- Both modes issue a `RegisterL1ValidatorTx` on the P-Chain.
- `--balance` funds the P-Chain balance for the AVAX continuous fee.
- `--weight` is voting weight (PoA); `--delegation-fee` (PoS).
- Flags may change between CLI versions — always check `avalanche blockchain addValidator --help`.
- On mainnet, `--mainnet --ledger` (hardware wallet) is required; never place the owner private key on a VPS.

If the node is part of a CLI cluster, add `--cluster <clusterName>` so the CLI obtains NodeID/BLS from the node.

Verify:

```bash
avalanche blockchain validators avax-l1-dvpn --fuji
avalanche blockchain stats avax-l1-dvpn --fuji
# The L1 RPC should return chainId 42661:
cast chain-id --rpc-url <L1_RPC_URL>
```

To remove a validator:

```bash
avalanche blockchain removeValidator avax-l1-dvpn --fuji --node-id <NodeID-...>
```

---

## 6. PoA → PoS Transition & Governance

- Initial: PoA validator set of 3–5 validators through `ValidatorManager` (ACP-99), no new custodian contract required.
- Target: gradual migration to `NativeTokenStakingManager` (PoS) using Warp Messaging (`warpConfig` enabled in `chain/genesis.json` with `quorumNumerator: 67`).
- Validator set changes, ownership, and parameters go through `ValidatorManager`/P-Chain; **do not** mix with `ProviderStaking` (VPN operator stake).
- The VPN validator fee pool (`VALIDATOR_BPS = 300`, 3%) is managed by `RewardsDistributor` at the `validatorPool` address; it is separate from L1 validator staking rewards.

---

## 7. Operations & Monitoring

- **AVAX P-Chain runway:** monitor the validator address balance on P-Chain/explorer; top up before depletion. This is a condition for ACP-77 validator survival.
- **Upgrades:** follow compatible AvalancheGo/`subnet-evm` plugin releases; back up data/config first.
- **Security:** firewall opens only `9651/tcp` (plus `51820/udp` if needed); bind `9650` to localhost; use SSH keys, disable password login, isolate owner/validator/VPN operator keys.
- **Logs & disk:** monitor AvalancheGo DB size; set alerts at >80% disk.
- **Testnet first:** repeat the full procedure on Fuji before mainnet.

---

## 8. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `avalanche blockchain join` fails / cannot find node | Node not bootstrapped to Primary Network or wrong config path | Check `avalanche node status` / AvalancheGo logs; fix `--avalanchego-config` |
| Node does not track L1 after restart | `subnet-evm` plugin missing from plugin dir or wrong version | Install plugin matching L1 VMID; check plugin dir logs |
| `addValidator` reverts / tx fails | Not the `ValidatorManager` owner (PoA), insufficient AVAX, or wrong NodeID/BLS | Use owner key; fund P-Chain AVAX; re-fetch NodeID/BLS from node endpoint (`--node-endpoint`) |
| Validator registered but inactive | Node not synced/unreachable, bad BLS proof, or continuous-fee balance depleted | Check node logs, TCP 9651 connectivity, and P-Chain balance |
| RPC `chainId` not `42661` | Still pointing to C-Chain/Fuji RPC | Use the L1 RPC URL from `avalanche blockchain deploy`/`list --deployed` |
| `addValidator` doesn't work locally | Command is Fuji/Mainnet only | For devnet use `avalanche blockchain deploy avax-l1-dvpn --local` (local validators included) |

---

## 9. References

- Architecture: [docs/ARCHITECTURE.md](ARCHITECTURE.md)
- Chain config: [chain/README.md](../chain/README.md), [chain/genesis.json](../chain/genesis.json), [chain/avalanche-l1.json](../chain/avalanche-l1.json)
- Running a VPN operator node: [docs/RUN-NODE.md](RUN-NODE.md)
- Clients: [docs/CLIENTS.md](CLIENTS.md)
