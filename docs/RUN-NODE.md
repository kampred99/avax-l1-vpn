# Menjalankan Node Operator dVPN (`dvpn-node`)

Dokumen ini menjelaskan cara menjalankan daemon node Avalanche L1 dVPN (`dvpn-node`) di VPS Linux: instalasi binary, konfigurasi WireGuard, firewall anti-abuse, systemd, registrasi provider on-chain, verifikasi, dan troubleshooting.

> **Status jujur:** dokumen ini ditulis untuk kode `vpn-rs` versi `v0.1.0`. Kontrak dan daemon sudah diuji lokal (unit/E2E), tetapi **belum di-deploy ke Fuji/Mainnet dan belum diaudit**. Baca bagian [Batasan saat ini](#8-batasan-saat-ini-pra-produksi) sebelum memakai trafik nyata.

---

## 1. Peran & Prasyarat

Node operator (`ENTRY`, `MIDDLE`, `EXIT`, atau `ALL`) menyediakan kontrol plane HTTPS/HTTP, mengelola peer WireGuard, memverifikasi voucher EIP-712, dan mengantrekan klaim untuk `Settlement`.

| Kebutuhan | Rekomendasi |
|---|---|
| OS | Linux x86_64 atau aarch64 (Ubuntu/Debian) |
| CPU/RAM | minimal 1 vCPU / 1 GB (2 vCPU / 2 GB untuk trafik tinggi) |
| Disk | 10 GB (state sesi hanya di RAM; log systemd) |
| Jaringan | IPv4 publik statis; UDP `51820` (WireGuard); TCP `8443` (control plane, **wajib di belakang TLS/reverse proxy atau dibatasi firewall**) |
| Software | `wg` (wireguard-tools), `iproute2` (`ip`), modul kernel WireGuard, `nftables`, `curl`, `jq`, `systemd` |
| Akses | `root` (daemon membuat/mengatur interface `wg0` lewat `ip` + `wg set`) |

> Jika VPS yang sama juga menjadi validator L1, buka TCP `9651` untuk AvalancheGo — lihat [JOIN-VALIDATOR.md](JOIN-VALIDATOR.md). Kunci validator L1 **harus terpisah** dari kunci operator VPN (`--operator`).

---

## 2. Ambil Binary

### Opsi A — Unduh release GitHub (disarankan)

```bash
# x86_64; ganti ke linux-aarch64 pada mesin ARM64
VER=v0.5.0
ARCH=linux-x86_64
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"
sha256sum -c "avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"

tar -xzf "avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
sudo install -m 0755 "avax-l1-dvpn-${VER}-${ARCH}/dvpn-node" /usr/local/bin/dvpn-node
sudo install -m 0755 "avax-l1-dvpn-${VER}-${ARCH}/dvpn-client" /usr/local/bin/dvpn-client
dvpn-node --help
```

`SHA256SUMS.txt` untuk semua arsip tersedia di halaman release yang sama.

### Opsi B — Satu perintah dengan `setup.sh` (paling mudah)

Dari root repo (atau unduh `setup.sh` dari release):

```bash
sudo ./setup.sh node \
  --version v0.5.0 \
  --settlement 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853 \
  --operator 0x70997970C51812dc3A010C7d01b50e0d17dc79C8 \
  --usdc 0x5FbDB2315678afecb367f032d93F642f64180aa3 \
  --wg-endpoint <PUBLIC_IP>:51820
```

Yang dilakukan `setup.sh node` sampai selesai:
1. Install dependency (`curl`, `jq`, `wireguard-tools`, `iproute2`, `nftables`).
2. Unduh release + verifikasi SHA256 (atau `--from-source` untuk build lokal), install `/usr/local/bin/dvpn-node`, `dvpn-client`, `dvpn-setup`.
3. Buat/muat kunci persisten di `/var/lib/dvpn-node` (mode `0700`, file `0600`) dan simpan `identity.json`.
4. Generate token `/v1/batches` ke `/etc/dvpn-node/node.env` (mode `0600`).
5. Generate + validasi + apply nftables egress hardening, install `dvpn-egress.service`.
6. Set sysctl forwarding/hardening dan modprobe conntrack helper off.
7. Tulis `dvpn-node.service` + `EnvironmentFile`, enable + start, lalu verifikasi `/v1/info`.
8. Opsional: jika `--rpc-url --staking --registry` + env `DVPN_OPERATOR_KEY` diberikan dan `cast` tersedia, otomatis `stake()`, `registerProvider`, dan `setTokenPricing`.

Varian:
```bash
sudo ./setup.sh node --from-source            # build dari ./vpn-rs (butuh cargo)
./setup.sh node --dry-run -y                  # preview tanpa mengubah sistem
sudo ./setup.sh node ... --rpc-url http://127.0.0.1:8545 --staking 0x... --registry 0x...
# dengan env DVPN_OPERATOR_KEY=0x... untuk auto-register
```

### Opsi C — Build dari source manual

```bash
git clone https://github.com/kampred99/avax-l1-vpn.git
cd avax-l1-vpn/vpn-rs
cargo build --release --locked -p dvpn-node -p dvpn-client
sudo install -m 0755 target/release/dvpn-node /usr/local/bin/dvpn-node
sudo install -m 0755 target/release/dvpn-client /usr/local/bin/dvpn-client
```

Butuh Rust toolchain ≥ 1.89 (edition 2024).

---

## 3. Siapkan WireGuard & Firewall Anti-Abuse

### 3.1 Paket & interface kernel

```bash
sudo apt update
sudo apt install -y wireguard wireguard-tools iproute2 nftables curl jq
```

Saat dijalankan dengan `--mock-wg=false` (mode produksi), daemon **mengurus interface kernel sendiri** memakai kunci WireGuard persisten dari `--keys-dir`:
1. Membuat `wg0` (`ip link add dev wg0 type wireguard`) bila belum ada.
2. Memasang private key + `listen-port` (`wg set wg0 private-key ... listen-port 51820`).
3. Memasang gateway `10.66.0.1/16` (`ip addr replace ...`) dan mengaktifkan interface (`ip link set wg0 up`).

Kunci disimpan di `--keys-dir` (default `dvpn-node-data`; unit systemd memakai `/var/lib/dvpn-node`):
- `node-mldsa.seed` — seed ML-DSA-65 (hex, mode `0600`)
- `wireguard.key` — private key WireGuard base64 (mode `0600`)

Identitas node (`pq_identity_hash`, `wg_public_key`) **stabil setelah restart**. Backup direktori ini dengan aman; jangan bagikan isinya, dan jangan jalankan `wg-quick@wg0` bersamaan dengan daemon karena daemon yang mengatur interface `wg0`.

Verifikasi setelah start:

```bash
sudo wg show wg0
ip addr show dev wg0
```

### 3.2 Aturan egress anti-abuse (Exit Node)

Binary yang sama dapat mencetak ruleset `nftables` yang di-hardening (blokir SMTP keluar, RFC1918/CGNAT/link-local/loopback/multicast IPv4+IPv6, akses ke port kontrol `22/8443/9650`, isolasi antar-client `wg0→wg0`, `ct state invalid drop`, rate-limit SYN):

```bash
dvpn-node --wg-iface wg0 --egress-iface eth0 --wg-subnet 10.66.0.0/16 --print-nftables \
  | sudo tee /etc/nftables.d/dvpn-egress.nft
sudo nft -c -f /etc/nftables.d/dvpn-egress.nft   # validasi
sudo nft -f /etc/nftables.d/dvpn-egress.nft
```

Catatan:
- `--egress-iface` default `eth0`; `--wg-subnet` default `10.66.0.0/16`.
- `setup.sh node` sudah membuat `dvpn-egress.service` (oneshot `nft -f`) agar rules bertahan setelah reboot.
- Pastikan IP forwarding aktif (`net.ipv4.ip_forward=1`) — `setup.sh` menulis `/etc/sysctl.d/99-dvpn-node.conf` dan menonaktifkan `nf_conntrack_helper`.
- Jangan menjalankan daemon dengan `--mock-wg=false` tanpa root/CAP_NET_ADMIN.

### 3.3 Firewall host

Buka hanya port yang perlu:

```bash
sudo ufw allow 22/tcp
sudo ufw allow 51820/udp
# Control plane: batasi ke IP admin, atau reverse-proxy TLS di 443
# sudo ufw allow 8443/tcp
sudo ufw enable
```

Jangan mengekspos `/v1/batches` (tanpa autentikasi) ke internet terbuka — lindungi dengan firewall/reverse proxy.

---

## 4. Konfigurasi & systemd

Unit contoh ada di [`systemd/dvpn-node.service`](../systemd/dvpn-node.service):

```ini
[Unit]
Description=Avalanche L1 dVPN Node Daemon (WireGuard + Hybrid ML-KEM-768 PSK)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
StateDirectory=dvpn-node
EnvironmentFile=-/etc/dvpn-node/node.env
ExecStart=/usr/local/bin/dvpn-node \
  --listen :8443 \
  --chain-id 42661 \
  --role EXIT \
  --country SG \
  --asn 13335 \
  --wg-iface wg0 \
  --keys-dir /var/lib/dvpn-node \
  --wg-listen-port 51820 \
  --wg-address 10.66.0.1/16 \
  --wg-endpoint REPLACE_WITH_PUBLIC_IP:51820 \
  --max-psk-age 300 \
  --mock-wg=false \
  --settlement REPLACE_WITH_SETTLEMENT_ADDR \
  --operator REPLACE_WITH_OPERATOR_ADDR \
  --usdc REPLACE_WITH_ICTT_USDC_ADDR
Restart=on-failure
RestartSec=5
NoNewPrivileges=false
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

Install dan sesuaikan placeholder:

```bash
sudo install -d /etc/systemd/system
sudo cp /path/ke/repo/systemd/dvpn-node.service /etc/systemd/system/dvpn-node.service
sudo nano /etc/systemd/system/dvpn-node.service   # isi REPLACE_WITH_*
sudo systemctl daemon-reload
sudo systemctl enable --now dvpn-node
```

### Daftar flag `dvpn-node`

| Flag | Default | Keterangan |
|---|---|---|
| `--listen` | `:8443` | Alamat listen control plane HTTP |
| `--chain-id` | `42661` | Chain ID L1 (harus sama dengan `Settlement`/`Vouchers` EIP-712) |
| `--settlement` | `0x0…0001` | Alamat `Settlement.sol` ter-deploy |
| `--operator` | `0x7099…79C8` | Alamat EVM operator (penerima voucher & pengirim `submitBatch`) |
| `--usdc` | `0x5FbD…0aa3` | Alamat ERC-20 USDC (ITCT/`MockUSDC`) di L1 |
| `--role` | `EXIT` | `ENTRY`, `MIDDLE`, `EXIT`, atau `ALL` |
| `--country` | `SG` | Kode negara ISO-3166 alpha-2 |
| `--asn` | `13335` | Autonomous System Number |
| `--wg-iface` | `wg0` | Interface WireGuard kernel |
| `--keys-dir` | `dvpn-node-data` | Direktori kunci persisten ML-DSA-65 + WireGuard |
| `--wg-listen-port` | `51820` | Port UDP listen interface WireGuard (mode kernel) |
| `--wg-address` | `10.66.0.1/16` | Gateway/subnet interface WireGuard (mode kernel) |
| `--wg-endpoint` | `127.0.0.1:51820` | Endpoint UDP publik yang diiklankan ke klien |
| `--egress-iface` | `eth0` | Interface egress untuk ruleset nftables |
| `--wg-subnet` | `10.66.0.0/16` | Subnet klien untuk masquerade nftables |
| `--egress-allow-cidr` | — | (Opsional, bisa diulang/comma) Restricted exit: hanya izinkan CIDR tujuan ini; IPv6 drop bila tidak ada CIDR v6 |
| `--egress-block-cidr` | — | (Opsional) Blokir CIDR tujuan tambahan |
| `--chaff-port` | `0` | Port UDP chaff sink (0=off); paket chaff dibuang tanpa respons dan tetap terhitung metering |
| `--policy-domains-file` | — | File daftar domain (satu per baris) untuk signed Merkle exit-policy di `/v1/info.policy` |
| `--max-psk-age` | `300` | Tolak voucher jika PSK belum di-rekey melewati batas detik ini (`0` = off) |
| `--batches-token` | env `DVPN_BATCHES_TOKEN` | Bearer token untuk `GET /v1/batches` (wajib; endpoint terkunci bila kosong) |
| `--init-keys` | `false` | Inisialisasi/muat kunci, cetak JSON identitas, lalu keluar |
| `--mock-wg` | `true` | `false` untuk memakai `wg` kernel; `true` untuk in-memory (tes) |
| `--print-nftables` | `false` | Cetak ruleset egress lalu keluar |

Boolean menerima bentuk tanpa nilai (`--print-nftables`) maupun eksplisit (`--mock-wg=false`).

### Rate pembayaran bawaan (hardcoded di binary)

| Rail | `price_per_gb` | `min_escrow` |
|---|---|---|
| `DVPN` native (`0x0000000000000000000000000000000000000000`, 18 desimal) | `50000000000000000` (0.05 DVPN) | `100000000000000000` (0.1 DVPN) |
| `USDC` ERC-20 (6 desimal) | `100000` ($0.10) | `250000` ($0.25) |

Nilai ini harus sama dengan `ProviderRegistry.setTokenPricing(...)` agar voucher lolos verifikasi node dan kontrak.

---

## 5. Verifikasi Node

```bash
systemctl status dvpn-node --no-pager
journalctl -u dvpn-node -f
```

Di terminal lain:

```bash
curl -s http://127.0.0.1:8443/v1/info | jq .
dvpn-client discover --nodes http://127.0.0.1:8443
```

Periksa:
- `pq_suite` = `X25519+ML-KEM-768/ML-DSA-65/HKDF-SHA256`
- `operator`, `role`, `country_code`, `asn`, `wg_endpoint`, `rates` sesuai konfigurasi
- `pq_identity_hash` = SHA-256 dari public key ML-DSA-65 node (0x + 64 hex)

Uji handshake hybrid PQ (tanpa lock escrow on-chain; lihat [CLIENTS.md](CLIENTS.md)):

```bash
dvpn-client connect --nodes http://127.0.0.1:8443 --currency usdc --hop-cap 500000 --pq-required=true
```

---

## 6. Registrasi Provider On-Chain (untuk settlement)

Tanpa registrasi + stake, node tetap bisa melayani handshake, tetapi operator tidak bisa mengirim `Settlement.submitBatch`.

Ambil alamat kontrak dari output deploy (`contracts/script/Deploy.s.sol`):

```bash
export RPC_URL=http://127.0.0.1:8545          # atau RPC L1 Fuji/Mainnet
export STAKING=0x...                          # ProviderStaking
export REGISTRY=0x...                         # ProviderRegistry
export SETTLEMENT=0x...                       # Settlement
export REWARDS=0x...                          # RewardsDistributor
export OPERATOR_KEY=0x...                     # private key operator (jangan commit!)
```

### 6.1 Stake DVPN

`Deploy.s.sol` memakai `MIN_PROVIDER_STAKE=1 ether` secara default; cek nilai aktual:

```bash
cast call $STAKING "minProviderStake()(uint256)" --rpc-url $RPC_URL
cast send $STAKING "stake()" --value 1ether --private-key $OPERATOR_KEY --rpc-url $RPC_URL
cast call $STAKING "isStaked(address)(bool)" <OPERATOR_ADDR> --rpc-url $RPC_URL
```

> Stake dalam native coin L1 (`DVPN`), bukan AVAX.

### 6.2 Daftarkan provider

Dari `/v1/info` ambil `wg_public_key` (base64 32 byte) dan `pq_identity_hash` (0x hex):

```bash
WG_B64='<wg_public_key dari /v1/info>'
WG_HEX="0x$(echo "$WG_B64" | base64 -d | xxd -p -c 64)"
PQ_HEX='<pq_identity_hash dari /v1/info>'

# roleMask: 1=ENTRY, 2=MIDDLE, 4=EXIT, 7=ALL
# countryCode bytes2: "SG" = 0x5347
cast send $REGISTRY \
  "registerProvider(bytes32,bytes32,string,bytes2,uint32,uint8,uint32)" \
  "$WG_HEX" "$PQ_HEX" "1.2.3.4:8443" 0x5347 13335 4 100 \
  --private-key $OPERATOR_KEY --rpc-url $RPC_URL

cast call $REGISTRY "isEligibleProvider(address)(bool)" <OPERATOR_ADDR> --rpc-url $RPC_URL
```

### 6.3 Atur harga rail pembayaran

```bash
NATIVE=0x0000000000000000000000000000000000000000
cast send $REGISTRY "setTokenPricing(address,uint256,uint256,bool)" \
  $NATIVE 50000000000000000 100000000000000000 true \
  --private-key $OPERATOR_KEY --rpc-url $RPC_URL

cast send $REGISTRY "setTokenPricing(address,uint256,uint256,bool)" \
  <USDC_ADDR> 100000 250000 true \
  --private-key $OPERATOR_KEY --rpc-url $RPC_URL
```

### 6.4 Settlement & payout

- Saat sesi berakhir (`POST /v1/session/disconnect` dengan `final_voucher`), node mengantrikan klaim per token di memori.
- Daftar klaim per token (sudah dipecah per `MAX_BATCH=64`) tersedia di `GET /v1/batches` dan **wajib Bearer token** (`--batches-token` / env `DVPN_BATCHES_TOKEN`; kosong = `403`). Contoh:
  ```bash
  sudo sh -c '. /etc/dvpn-node/node.env; curl -s -H "Authorization: Bearer $DVPN_BATCHES_TOKEN" http://127.0.0.1:8443/v1/batches'
  ```
- **Submit & finalize via CLI:** daemon masih mengantrekan klaim di `/v1/batches` (belum auto-submit), tetapi operator kini bisa menjalankan otomatis:
  ```bash
  export DVPN_PROVIDER_KEY=0x...   # key alamat --operator
  dvpn-client settle --batches-url http://127.0.0.1:8443/v1/batches \
    --batches-token "$DVPN_BATCHES_TOKEN" --rpc <RPC_URL> --settlement <SETTLEMENT> \
    --provider-private-key "$DVPN_PROVIDER_KEY" --jitter-ms 200
  # setelah DISPUTE_WINDOW (default deploy dev 600s; <= UNBOND_DELAY 7 hari):
  dvpn-client settle --rpc <RPC_URL> --settlement <SETTLEMENT> \
    --provider-private-key "$DVPN_PROVIDER_KEY" --finalize-batch 0x<batchId>
  ```
  `settle` mengonversi `VoucherJSON` → `VoucherClaim[]` (maks 64/chunk), memverifikasi provider cocok dengan key, dan mendukung `--jitter-ms` untuk mengurangi korelasi timing.

### 6.5 Reputasi provider (quorum attestor)

Deploy script juga men-deploy `ProviderReputation` (quorum default 2, env `REPUTATION_QUORUM`). Owner menambahkan attestor:
```bash
cast send $REPUTATION "setAttestor(address,bool)" <ATTESTOR_ADDR> true --rpc-url $RPC_URL --private-key $OWNER_KEY
```
Attestor menjalankan `DVPN_ATTESTOR_KEY=0x... dvpn-client report --nodes https://node:8443 --rpc $RPC_URL --reputation $REPUTATION --epoch 1 --rounds 3`. Setelah quorum, `dvpn-client reputation --rpc $RPC_URL --reputation $REPUTATION --provider <OPERATOR>` menampilkan `scoreBps`/latensi/success. Ini MVP quorum-attestor (bukan VRF penuh).
- Payout: `90%` operator (ke `claimable[provider][token]`), `3%` validator pool, `2%` security pool, sisanya (`5%`, termasuk sisa pembulatan) treasury. Provider menarik via `RewardsDistributor.claimRewards(token)`.
- Unstake: `requestUnstake(amount)` lalu tunggu `UNBOND_DELAY` (7 hari) sebelum `withdrawUnstaked()`.

> Dalam produksi, jangan pakai genesis dev/private key contoh (`0xf39F…2266` adalah key Anvil publik). Ganti alokasi genesis dan kunci sebelum deploy publik.

---

## 7. Troubleshooting

| Gejala | Penyebab umum | Solusi |
|---|---|---|
| `Address already in use` saat start | Port `8443` bentrok | Ganti `--listen` atau hentikan proses lain |
| `wireguard add peer failed` | `--mock-wg=false` tapi `wg`/interface tidak ada atau bukan root | Pastikan `wireguard-tools` terpasang, `wg0` aktif, unit `User=root` |
| `401 connect auth failed` | Chain ID/alamat Settlement salah, `session_signer` beda, jam VPS meleset | Samakan konfigurasi EIP-712, sinkronkan NTP (`timedatectl`) |
| `400 unsupported payment token` | Token tidak ada di rates node | Pakai token DVPN native atau alamat USDC sesuai `--usdc` |
| `409 session already active` | `session_id` sudah dipakai | Putuskan sesi lama / generate `session_id` baru |
| `401 voucher expired/nonce/amount` | Klaim mundur atau melebihi `hop_max_amount`/harga minimum | Pastikan nonce naik, `bytes_used` tidak turun, expiry di masa depan, nominal ≥ `bytes_used × price_per_gb / 2^30` |
| `503 tunnel IP pool exhausted` | Pool `10.66.0.2..10.66.255.254` habis | Putuskan sesi idle atau restart (state di RAM) |
| Klien gagal handshake WireGuard | Node memakai kunci WG in-memory yang tidak terpasang di `wg0` | Lihat Batasan; gunakan mock-wg untuk uji control plane |
| `/v1/batches` 403 | Token belum dikonfigurasi | Set `--batches-token` atau `DVPN_BATCHES_TOKEN` (setup.sh menyimpannya di `/etc/dvpn-node/node.env`) |
| `/v1/batches` 401 | Token salah | Pakai `Authorization: Bearer <token>` yang sama |
| HTTP `429` | Rate limit per-IP / terlalu banyak handshake bersamaan | Perlambat request atau naikkan kapasitas lewat reverse proxy/konfigurasi |
| `401 ... rekey required` | PSK sesi lebih tua dari `--max-psk-age` | Panggil rekey berkala dari client (`hops_needing_rekey` + `rekey_hop`); node fail-closed |

---

## 8. Batasan Saat Ini (pra-produksi)

Sudah berfungsi dan terverifikasi lokal: kontrol plane Hybrid PQ, persistensi identitas/kunci node, provisioning interface WireGuard kernel otomatis (`--mock-wg=false`), **tunnel kernel WireGuard 1-hop end-to-end** (handshake + ping gateway `10.66.0.1`), nftables hardening (RFC1918/CGNAT/isolasi client/control-port block), rate limit per-IP + batas handshake bersamaan, proteksi token `/v1/batches`, dan fail-closed PSK age (`--max-psk-age`).

Yang masih terbatas:

1. **Daemon belum auto-submit settlement:** antrean `/v1/batches` harus di-submit via `dvpn-client settle` (cron/systemd timer) dan difinalisasi setelah dispute window.
2. **Control plane HTTP polos:** rate limit/token sudah ada, tetapi pasang reverse proxy TLS (Caddy/Nginx) untuk enkripsi transport dan sembunyikan port `8443` dari publik.
3. **Belum ada verifikasi escrow on-chain di daemon:** node memverifikasi voucher EIP-712, belum mengecek `EscrowVault.lockEscrow` sebelum melayani sesi (integrasi fase berikutnya).
4. **Forwarding multi-hop/exit NAT manual:** untuk Exit Node, `setup.sh` mengaktifkan `ip_forward` + nftables; routing antar-hop 2/3-hop belum diotomatisasi.
5. **Belum ada enkripsi at-rest/HSM untuk kunci node:** file kunci dilindungi `0600` di `--keys-dir`; gunakan disk terenkripsi/backup aman.
6. **Backlog riset yang tersisa:** MVP sudah ada untuk probe + reputasi quorum-attestor on-chain (`ProviderReputation`), chaff cover traffic (`dvpn-client cover`), signed Merkle policy (`--policy-domains-file`), model TLA+/TLC (`formal/`), dan installer validator (`setup.sh validator`). Yang belum penuh: constant-rate shaping, ZK TLS attestation, VRF tanpa quorum, ProVerif/Tamarin, dan desentralisasi validator mainnet nyata.
7. **Avalanche Quill (ML-DSA on-chain)** masih `UPSTREAM DEPENDENCY`; EOA ECDSA low-S sudah didukung dan diuji.

Kontribusi perbaikan dipersilakan lewat branch/PR di [github.com/kampred99/avax-l1-vpn](https://github.com/kampred99/avax-l1-vpn).
