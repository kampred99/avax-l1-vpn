# testnets-0 — dVPN Testnet (chainId 426610)

This folder is the genesis/network definition for the **testnets-0** testnet of the
`avax-l1-dvpn` Avalanche L1. It is a small-footprint testnet distribution of the
native `DVPN` token used to smoke-test 4 `dvpn-node` instances before wider Fuji
deployment. The main chain configuration (chainId `42661`, 21M supply) lives in
[`chain/`](../../chain/); this folder intentionally keeps a distinct chain ID and
its own allocation.

## Genesis allocation (15,000,000 DVPN total, 18 decimals)

| Address | Role | DVPN |
| --- | --- | --- |
| `0xf2b643AA23d8C90A1a1606230E0Cb5733FafE246` | community/ops | 750,000 |
| `0xEB2B84228A5Eb49c684F108a8b4E5209b42C236b` | community/ops | 750,000 |
| `0x5391241ef9E7d09B1e752583aD0C0b20D1CDAb8A` | community/ops | 750,000 |
| `0xb57480Eee3a42Aaaf04e933664194Eb5Af4D8b94` | community/ops | 750,000 |
| `0x52a82f860b7E53e8e1e1F16efB998F09bb2618f5` | validator/node reward pool | 12,000,000 |

- chainId: **426610** (`42661 + 9`, deliberately distinct from the local Anvil
  default `42661` used in the repo docs).
- The `0x…dEaD` zero-balance entry is kept from `chain/genesis.json` for
  Subnet-EVM compatibility.
- **Locked reward pool:** the 12,000,000 DVPN at `0x52a8…18f5` is *locked at
  genesis* (unspendable by the node operators) and is only released through the
  rewards contracts (`RewardsDistributor`) as validator & node rewards. It is not
  unlocked or spendable at genesis.

## Launching a local testnet chain with Anvil

```bash
anvil --chain-id 426610 --block-time 2
```

Optionally deploy contracts (MockUSDC + ProviderReputation, same flow as
[`chain/README.md`](../../chain/README.md)):

```bash
cd contracts
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
```

The L1-level descriptor (name, tokenSymbol, maxSupply, PoA validator mode) is in
`avalanche-l1.json`.

## 4-node smoke test

Four `dvpn-node` instances are smoke-tested via:

```bash
./network/testnets-0/run-4nodes.sh
```

The node operator test wallets used as `--operator` values / settle keys for the
smoke test are in `keys.txt` (one `address=` / `private_key=` block per node),
generated with `cast wallet new` (Foundry).

## ⚠️ Keys warning

`keys.txt` contains **test keys only**. They must not be reused on mainnet, and
real assets must never be funded to those addresses. Treat the file as a secret:
it is chmod `600`, and it must never be committed to the repo with production
keys (the `.gitignore` already excludes `*cred*.txt`-style patterns).
