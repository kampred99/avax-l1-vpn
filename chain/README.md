# Avalanche L1 Chain Configuration (`avax-l1-dvpn`)

**Subnet-EVM** configuration (Chain ID `42661`, native gas coin `DVPN`, Warp Messaging enabled for ACP-77/99 & ICTT `USDC`).

## 1. Quick Local Test (Anvil)

```bash
anvil --chain-id 42661 --block-time 2
```

Deploy contracts (deploys `MockUSDC` + `ProviderReputation` with env `REPUTATION_QUORUM`, default 2):

```bash
cd contracts
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast
```

## 2. Deploy an Avalanche L1 Local / Fuji with `avalanche-cli`

```bash
# Create the L1 configuration using this genesis.json
avalanche blockchain create avax-l1-dvpn \
  --evm \
  --genesis ./chain/genesis.json

# Run on a local devnet (5 local AvalancheGo validators)
avalanche blockchain deploy avax-l1-dvpn --local

# Or deploy to Fuji Testnet (ACP-77 ValidatorManager)
avalanche blockchain deploy avax-l1-dvpn --fuji
```

`avalanche` can be installed automatically with `sudo ./setup.sh validator`.

## 3. Bridging USDC via ICTT (`@avalanche-sdk/interchain`)

1. Deploy `ERC20TokenHome` on Fuji C-Chain wrapping Fuji USDC.
2. Deploy `ERC20TokenRemote` on `avax-l1-dvpn` with Warp Messaging enabled.
3. Register the `ERC20TokenRemote` address (USDC on L1) in `EscrowVault.setSupportedToken(usdc, true)` and `Settlement` via multisig/owner.
4. For local devnet / Anvil, `contracts/script/Deploy.s.sol` automatically deploys `MockUSDC` (6 decimals) and registers it as the second payment token alongside native `DVPN`.

## 4. Genesis Notes

`chain/genesis.json` allocates the full **21,000,000 DVPN** supply to the Anvil dev deployer (`0xf39F…2266`) for local testing only. Before Fuji/Mainnet deployment, replace the `alloc` section with real multisig/treasury/vesting/reward pool allocations, consider a unique chain ID, and keep `NativeMinter` disabled.
