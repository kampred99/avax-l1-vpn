# Join sebagai Validator L1 (`avax-l1-dvpn`)

Dokumen ini menjelaskan cara menyiapkan node AvalancheGo dan mendaftarkannya sebagai **validator Avalanche L1** (`avax-l1-dvpn`, Chain ID `42661`, VM Subnet-EVM, ACP-77/ACP-99) untuk jaringan Fuji Testnet atau Mainnet.

> **Status jujur:** L1 ini **belum di-deploy ke Fuji/Mainnet** dan genesis di `chain/genesis.json` masih memakai alokasi dev (`0xf39F…2266` = deployer Anvil publik) untuk pengujian lokal. Jangan gunakan genesis/kunci contoh ini apa adanya untuk mainnet. Perintah di bawah adalah prosedur standar `avalanche-cli`; cocokkan flag dengan `avalanche <command> --help` versi CLI yang terpasang.

---

## 1. Validator L1 ≠ Operator VPN

| Peran | Kunci | Stake | Kontrak |
|---|---|---|---|
| **Validator L1** | Kunci P-Chain + BLS + NodeID AvalancheGo | AVAX (biaya kontinu ACP-77) untuk validator L1; token stake hanya jika PoS `ValidatorManager` | `ValidatorManager` ACP-99 (terpisah) |
| **Operator VPN** | Kunci EVM `--operator` | Native coin L1 `DVPN` (`minProviderStake`) | `ProviderStaking` + `ProviderRegistry` |

Pisahkan mesin/kunci proses bila memungkinkan. Jangan memakai kunci operator VPN sebagai kunci validator/owner L1.

---

## 2. Prasyarat

### 2.1 Hardware & Jaringan

| Komponen | Rekomendasi |
|---|---|
| CPU/RAM | 4–8 vCPU, 8–16 GB RAM (AvalancheGo + Subnet-EVM) |
| Disk | 200 GB SSD (NVMe disarankan) untuk DB AvalancheGo + state L1 |
| OS | Linux x86_64/arm64 (Ubuntu 22.04/24.04) |
| Port | TCP `9651` (staking/P2P, harus publik), TCP `9650` (RPC lokal, **jangan** publik), UDP `51820` jika juga menjalankan `dvpn-node` |
| Waktu | NTP aktif (`timedatectl`), koneksi stabil |

### 2.2 Biaya P-Chain (ACP-77)

- Setiap L1 validator membayar **biaya kontinu** dari saldo AVAX di P-Chain (plus fee transaksi `RegisterL1ValidatorTx`).
- Saat mendaftar via CLI tersedia flag `--balance <AVAX>` untuk mengisi saldo tersebut; pastikan saldo cukup untuk *runway* operasional (minggu/bulan) dan monitor secara berkala. Jika saldo habis, validator dapat dikeluarkan dari set L1.
- Jangan hardcode parameter biaya; cek biaya dinamis di P-Chain/testnet saat mendaftar.

### 2.3 Install Avalanche CLI

Cara termudah di VPS Linux (mengunduh release resmi + pasang ke `/usr/local/bin/avalanche`):

```bash
sudo ./setup.sh validator          # atau: sudo ./setup.sh validator --version v1.9.7
./setup.sh validator --dry-run
```

Atau unduh manual dari [ava-labs/avalanche-cli](https://github.com/ava-labs/avalanche-cli/releases), lalu:

```bash
avalanche --version
avalanche blockchain --help
avalanche node --help
```

Untuk testnet Fuji, siapkan kunci berisi AVAX Fuji (faucet Fuji) dan/atau kunci owner `ValidatorManager` bila L1 memakai mode PoA. Untuk mainnet, gunakan `--ledger` (hardware wallet).

### 2.4 Siapkan konfigurasi L1 di CLI

Jika L1 belum pernah di-deploy dari repo ini:

```bash
# Dari root repo avax-l1-vpn
avalanche blockchain create avax-l1-dvpn \
  --evm \
  --genesis ./chain/genesis.json

# Deploy ke Fuji Testnet (ACP-77 ValidatorManager)
avalanche blockchain deploy avax-l1-dvpn --fuji

# Atau devnet lokal untuk uji coba (5 validator lokal)
avalanche blockchain deploy avax-l1-dvpn --local
```

Lihat `chain/README.md` dan `chain/avalanche-l1.json` untuk konfigurasi chain. Setelah deploy:

```bash
avalanche blockchain list --deployed
avalanche blockchain describe avax-l1-dvpn
```

Catat **BlockchainID**, **SubnetID**, **RPC URL**, dan alamat **ValidatorManager** (jika ada). Jika L1 di-deploy memakai node AvalancheGo milik sendiri sebagai bootstrap validator, inisialisasi kontrak `ValidatorManager` dengan:

```bash
avalanche contract initValidatorManager avax-l1-dvpn
```

> `avalanche blockchain join` dan `addValidator` hanya bekerja untuk L1 yang ter-deploy di **Fuji Testnet atau Mainnet** (bukan lokal).

---

## 3. Menyiapkan Node AvalancheGo

Anda bisa memakai node yang dikelola CLI (`avalanche node create`, status alpha) atau node AvalancheGo yang sudah ada (self-hosted). Node harus:

1. Sinkron/bootstrapped ke **Primary Network** (AvalancheGo versi yang kompatibel dengan L1).
2. Memiliki `NodeID` dan pasangan kunci BLS (untuk proof-of-possession).
3. Menjalankan plugin Subnet-EVM (`subnet-evm`) yang sesuai dengan VM L1.
4. Menerima koneksi publik pada TCP `9651`.

Jika node dikelola `avalanche node create`, cek status:

```bash
avalanche node status <clusterName>
```

Untuk node manual, pastikan `avalanchego` berjalan dan RPC lokal sehat:

```bash
curl -s http://127.0.0.1:9650/ext/info -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"getNodeID"}'
```

---

## 4. Join Node ke L1

Jalankan dari mesin yang memiliki akses ke node (atau mesin yang sama):

```bash
avalanche blockchain join avax-l1-dvpn --fuji \
  --node-id <NodeID-...> \
  --avalanchego-config /path/ke/avalanchego/config.json \
  --plugin-dir /path/ke/avalanchego/plugins \
  --data-dir /path/ke/avalanchego/data
```

Opsi:
- `--print` — cetak instruksi konfigurasi manual tanpa mengubah file; cocok untuk node remote.
- `--cluster <name>` — terapkan ke semua node dalam cluster CLI.
- `--avalanchego-config`, `--plugin-dir`, `--data-dir` — path node Anda.
- `--staking-period` / `--stake-amount` — bila diperlukan sesuai mode L1.

Setelah konfigurasi diterapkan, **restart** layanan AvalancheGo:

```bash
sudo systemctl restart avalanchego
```

Cek log bahwa node sudah melacak L1 dan menerima plugin chain:

```bash
journalctl -u avalanchego -f
```

---

## 5. Daftarkan Validator (`addValidator`)

Join di atas baru mengonfigurasi node agar siap melacak L1; agar **diakui sebagai validator**, NodeID harus didaftarkan via kontrak `ValidatorManager`/P-Chain:

```bash
avalanche blockchain addValidator avax-l1-dvpn --fuji \
  --node-id <NodeID-...> \
  --balance 1 \
  --weight 20 \
  --key <owner-key-name>
```

Penjelasan:
- **PoA (`ValidatorManager` PoA):** pemilik kontrak `ValidatorManager` harus menandatangani transaksi (gunakan `--key` pemilik, atau `--ledger` di mainnet).
- **PoS (`NativeTokenStakingManager`):** node wajib men-stake token staking L1; gunakan `--stake-amount`.
- Kedua mode menerbitkan `RegisterL1ValidatorTx` di P-Chain.
- `--balance` mengisi saldo P-Chain untuk biaya kontinu AVAX.
- `--weight` bobot voting (PoA); `--delegation-fee` (PoS).
- Flag dapat berubah antar versi CLI — selalu cek `avalanche blockchain addValidator --help`.
- Di mainnet wajib `--mainnet --ledger` (hardware wallet), jangan menaruh private key owner di VPS.

Bila node berada dalam cluster CLI, tambahkan `--cluster <clusterName>` agar CLI mengambil NodeID/BLS dari node.

Verifikasi:

```bash
avalanche blockchain validators avax-l1-dvpn --fuji
avalanche blockchain stats avax-l1-dvpn --fuji
# RPC L1 seharusnya mengembalikan chainId 42661:
cast chain-id --rpc-url <RPC_URL_L1>
```

Untuk mengeluarkan validator:

```bash
avalanche blockchain removeValidator avax-l1-dvpn --fuji --node-id <NodeID-...>
```

---

## 6. Transisi PoA → PoS & Tata Kelola

- Awal: validator set PoA 3–5 validator melalui `ValidatorManager` (ACP-99), tanpa perlu kontrak custodian baru.
- Target: migrasi bertahap ke `NativeTokenStakingManager` (PoS) memakai Warp Messaging (`warpConfig` aktif di `chain/genesis.json` dengan `quorumNumerator: 67`).
- Perubahan validator set, owner, dan parameter dilakukan melalui `ValidatorManager`/P-Chain; **jangan** mencampur aduk dengan `ProviderStaking` (stake operator VPN).
- Pool validator pada pembagian fee VPN (`Validator_BPS = 300`, 3%) dikelola oleh `RewardsDistributor` di alamat `validatorPool`; ini terpisah dari hadiah/stake validator L1.

---

## 7. Operasional & Monitoring

- **Runway AVAX P-Chain:** pantau saldo alamat validator di P-Chain/explorer; isi ulang sebelum habis. Ini syarat hidup validator ACP-77.
- **Upgrade:** ikuti rilis AvalancheGo/plugin `subnet-evm` yang kompatibel; backup dulu data/config.
- **Keamanan:** firewall hanya buka `9651/tcp` (dan `51820/udp` bila perlu), `9650` bind ke localhost, gunakan SSH key, nonaktifkan login password, pisahkan kunci owner/validator/operator VPN.
- **Log & disk:** pantau ukuran DB AvalancheGo; siapkan alert disk > 80%.
- **Testnet dulu:** ulangi seluruh prosedur di Fuji sebelum mainnet.

---

## 8. Troubleshooting

| Gejala | Penyebab umum | Solusi |
|---|---|---|
| `avalanche blockchain join` gagal / tidak menemukan node | Node belum bootstrapped ke Primary Network atau path config salah | Cek `avalanche node status` / log AvalancheGo; perbaiki path `--avalanchego-config` |
| Node tidak mulai melacak L1 setelah restart | Plugin `subnet-evm` tidak ada di plugin dir atau versi beda | Pasang plugin sesuai VMID L1; cek log `plugin dir` |
| `addValidator` revert / tx gagal | Bukan pemilik `ValidatorManager` (PoA), saldo AVAX kurang, atau NodeID/BLS salah | Gunakan key owner; isi AVAX P-Chain; ambil ulang NodeID/BLS dari endpoint node (`--node-endpoint`) |
| Validator terdaftar tapi tidak aktif | Node belum sync/tidak reachable, BLS proof salah, atau saldo biaya kontinu habis | Cek log node, konektivitas TCP 9651, dan saldo P-Chain |
| `chainId` RPC bukan `42661` | Masih mengarah ke C-Chain/Fuji RPC | Gunakan RPC URL L1 dari `avalanche blockchain deploy`/`list --deployed` |
| `addValidator` tidak jalan di lokal | Perintah hanya untuk Fuji/Mainnet | Untuk devnet gunakan `avalanche blockchain deploy avax-l1-dvpn --local` (validator lokal otomatis) |

---

## 9. Referensi

- Arsitektur repo: [docs/ARCHITECTURE.md](ARCHITECTURE.md)
- Konfigurasi chain: [chain/README.md](../chain/README.md), [chain/genesis.json](../chain/genesis.json), [chain/avalanche-l1.json](../chain/avalanche-l1.json)
- Menjalankan operator VPN: [docs/RUN-NODE.md](RUN-NODE.md)
- Klien: [docs/CLIENTS.md](CLIENTS.md)
