# Avalanche L1 Chain Configuration (`avax-l1-dvpn`)

Konfigurasi **Subnet-EVM** (Chain ID `42661`, native gas coin `DVPN`, Warp Messaging aktif untuk ACP-77/99 & ICTT `USDC`).

## 1. Uji Lokal Cepat (Anvil)
```bash
anvil --chain-id 42661 --block-time 2
```

## 2. Deploy Avalanche L1 Lokal / Fuji dengan `avalanche-cli`
```bash
# Buat konfigurasi L1 menggunakan genesis.json ini
avalanche blockchain create avax-l1-dvpn \
  --evm \
  --genesis ./chain/genesis.json

# Jalankan di devnet lokal (5 validator AvalancheGo lokal)
avalanche blockchain deploy avax-l1-dvpn --local

# Atau deploy ke Fuji Testnet (ACP-77 ValidatorManager)
avalanche blockchain deploy avax-l1-dvpn --fuji
```

## 3. Menghubungkan USDC via ICTT (`@avalanche-sdk/interchain`)
1. Deploy `ERC20TokenHome` di Fuji C-Chain yang membungkus USDC Fuji.
2. Deploy `ERC20TokenRemote` di `avax-l1-dvpn` dengan Warp Messaging aktif.
3. Daftarkan alamat `ERC20TokenRemote` (USDC di L1) ke `EscrowVault.setSupportedToken(usdc, true)` dan `Settlement` melalui multisig/owner.
4. Untuk devnet lokal / Anvil, `contracts/script/Deploy.s.sol` otomatis men-deploy `MockUSDC` (6 desimal) dan mendaftarkannya sebagai token pembayaran kedua selain native `DVPN`.
