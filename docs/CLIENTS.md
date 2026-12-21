# Panduan Klien dVPN (`dvpn-client`)

Dokumen ini menjelaskan penggunaan CLI `dvpn-client` (dan library Rust `dvpn-client`) untuk menemukan node, memeriksa tier wallet, melakukan handshake Hybrid PQ, dan menghasilkan profil WireGuard 1/2/3-hop.

> **Status jujur:** `dvpn-client` sudah mengimplementasikan discovery, handshake hybrid PQ (X25519 + ML-KEM-768 + ML-DSA-65), rendering config WireGuard, **lock escrow on-chain otomatis** (USDC approve + `EscrowVault.lockEscrow` / native DVPN), menulis profil WireGuard ke `--out-dir`, signing voucher EIP-712, dan API library untuk usage/rekey/disconnect. Yang **belum otomatis di CLI**: apply `wg-quick`, loop voucher, dan submit settlement. Detail ada di [Batasan CLI](#13-batasan-cli-saat-ini).

---

## 1. Instalasi

### Opsi cepat: `setup.sh client`

```bash
sudo ./setup.sh client            # install dependency client + dvpn-node/dvpn-client
sudo ./setup.sh client --dry-run -y
```

### Unduh release (Linux x86_64 / aarch64)

```bash
VER=v0.5.0
ARCH=linux-x86_64   # atau linux-aarch64
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
curl -LO "https://github.com/kampred99/avax-l1-vpn/releases/download/${VER}/avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"
sha256sum -c "avax-l1-dvpn-${VER}-${ARCH}.tar.gz.sha256"
tar -xzf "avax-l1-dvpn-${VER}-${ARCH}.tar.gz"
sudo install -m 0755 "avax-l1-dvpn-${VER}-${ARCH}/dvpn-client" /usr/local/bin/dvpn-client
dvpn-client --help
```

### Build dari source

```bash
git clone https://github.com/kampred99/avax-l1-vpn.git
cd avax-l1-vpn/vpn-rs
cargo build --release --locked -p dvpn-client
sudo install -m 0755 target/release/dvpn-client /usr/local/bin/dvpn-client
```

Butuh kernel WireGuard (`wireguard-tools`) jika ingin mengaktifkan tunnel dari config yang dihasilkan.

---

## 2. `discover` — Cek Node & Rate

```bash
dvpn-client discover --nodes http://node1.example:8443,http://node2.example:8443
```

Output JSON per node berisi: `operator`, `role`, `country_code`, `asn`, `wg_public_key`, `wg_endpoint`, `pq_suite`, `pq_identity_hash`, dan `rates` (DVPN + USDC).

Gunakan untuk memilih hop:
- **2-hop/3-hop:** pastikan `asn` antar-hop berbeda (client menolak ASN duplikat non-nol dengan `diversity check failed`).
- Simpan `pq_identity_hash` untuk verifikasi terhadap `ProviderRegistry.getProvider(operator).pqIdentityHash` on-chain.

---

## 3. `probe` — Liveness Bertanda Tangan + Skor Latensi

```bash
dvpn-client probe --nodes http://node1:8443,http://node2:8443 --rounds 3 --json
# atau via script benchmark:
scripts/bench-handshake.sh http://node1:8443 5
```

Cara kerja: untuk tiap round client mengirim nonce acak ke `GET /v1/probe?nonce=...`, node membalas `ProbeResponse` berisi `nonce`, `timestamp`, `node_mldsa65_pub`, dan `signature` ML-DSA-65 atas transcript `avax-l1-dvpn:probe:v1:<nonce>:<timestamp>`. Client memverifikasi `SHA-256(pub) == pq_identity_hash` dari `/v1/info` dan signature-nya. Skor 0–100 = `70 × success_rate + 30 × latency_bucket` (≤20 ms = 30, ≤50 ms = 20, ≤100 ms = 10, selebihnya 0). Output JSON berisi `latency_ms_min/avg/max`, `successes`, `score`, `errors`. Ini adalah probe liveness terverifikasi (bukan VRF on-chain); skor belum disimpan on-chain.

## 4. `wallet-tier` — Klasifikasi Jujur Wallet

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

Tier yang mungkin:
- `CLASSICAL (EOA/ECDSA — quantum-vulnerable)` — kode kosong (`eth_getCode` = `0x`).
- `SMART ACCOUNT (ERC-1271 — Quill-ready; PQ requires upstream ML-DSA precompile)` — ada bytecode kontrak (Safe/Quill).
- `POST-QUANTUM SMART ACCOUNT (Quill ML-DSA verified)` — konstanta tersedia; aktif otomatis setelah precompile ML-DSA resmi Avalanche dirilis (`UPSTREAM DEPENDENCY`).

`wallet-tier` hanya membaca `eth_chainId` + `eth_getCode`, tidak mengklaim status PQ yang belum terverifikasi.

---

## 5. `connect` — Handshake Hybrid PQ & Profil WireGuard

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

| Flag | Default | Fungsi |
|---|---|---|
| `--nodes` | `http://127.0.0.1:8443` | Daftar URL hop berurutan, dipisah koma (1, 2, atau 3 hop) |
| `--chain-id` | `42661` | Chain ID L1 untuk domain EIP-712 |
| `--settlement` | `0x0…0001` | Alamat `Settlement.sol` |
| `--currency` | `usdc` | `usdc` (ERC-20) atau lainnya untuk native `DVPN` |
| `--usdc` | `0x5FbD…0aa3` | Alamat USDC di L1 (dipakai jika `--currency usdc`) |
| `--hop-cap` | `500000` | Plafon escrow per hop dalam satuan dasar token (wei DVPN / 1e-6 USDC) |
| `--pq-required` | `true` | Tolak fallback klasik; wajibkan X25519+ML-KEM-768 |
| `--rpc` | `http://127.0.0.1:8545` | RPC L1 untuk `lockEscrow` |
| `--escrow-vault` | — | Alamat `EscrowVault.sol` (wajib saat lock escrow) |
| `--payer-private-key` | env `DVPN_PAYER_KEY` | Private key wallet pembayar; mengaktifkan lock escrow on-chain |
| `--lock-duration` | `3600` | Durasi escrow dalam detik (kontrak: 300..2592000) |
| `--out-dir` | — | Tulis profil WireGuard tiap hop (`dvpn-hop-N.conf`, mode 0600) |

Boolean menerima `--pq-required=false` maupun `--pq-required`. Untuk produksi, set `DVPN_PAYER_KEY` lewat environment (bukan argumen `--payer-private-key`) agar private key tidak terlihat di daftar proses/shell history.

### Alur yang terjadi

1. Client membuat ephemeral `sessionSigner` (secp256k1) baru di memori.
2. **Jika `--payer-private-key` / `DVPN_PAYER_KEY` diset:**
   - Preflight `GET /v1/info` tiap node untuk mengambil alamat `operator` (daftar `providers`) dan membuat `quoteHash`.
   - `session_id` = `circuitHash` yang dikirim ke escrow.
   - Rail USDC: kirim `approve(EscrowVault, total)` lalu `EscrowVault.lockEscrow(...)`; rail native DVPN: kirim `lockEscrow(...)` dengan `value = total`.
   - Tunggu receipt dan cetak `Escrow locked: escrowId=... tx=...`.
3. Per hop: `GET /v1/info` → cek diversity ASN → generate kunci WireGuard X25519 → `POST /v1/session/connect` dengan `ClientHello` (X25519 + ML-KEM-768) + tanda tangan kontrol `connect` (EIP-712/Keccak domain `avax-l1-dvpn:ctrl:v1`).
4. Node membalas `ServerHello` berisi ciphertext ML-KEM-768, public key ML-DSA-65, dan tanda tangan transcript; client memverifikasi `pq_identity_hash` (jika diharapkan), signature ML-DSA-65, lalu menurunkan PSK WireGuard 256-bit via HKDF-SHA-256.
5. Client mencetak profil `wg-quick` tiap hop; jika `--out-dir` diset, file `dvpn-hop-1.conf`, `dvpn-hop-2.conf`, ... ditulis dengan permission `0600`.
6. **Leak protection:** hop internal selalu memakai `AllowedIPs = 0.0.0.0/0, ::/0` sehingga IPv6 tidak bocor lewat tunnel IPv4-only (paket IPv6 di-blackhole bila server tidak mendukung IPv6). Outer hop hanya merutekan endpoint hop berikutnya (`/32` IPv4 atau `/128` IPv6) dan tanpa DNS.
7. **Diversity:** client menolak hop dengan ASN duplikat (non-nol), operator duplikat, atau subnet endpoint IPv4 `/24` yang sama.
8. **Rekey wajib:** node default `--max-psk-age 300` menolak voucher jika PSK belum di-rekey melewati batas. Library menyediakan `Session::hops_needing_rekey(max_age)` + `rekey_hop(i)`; integrasi long-running wajib menjalankan loop rekey (mis. tiap 120–240 detik) dan fail-closed.

Contoh dengan lock escrow (USDC):

```bash
export DVPN_PAYER_KEY=0x...   # wallet yang punya saldo USDC/DVPN di L1 (jangan commit!)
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

Untuk rail native: `--currency dvpn --hop-cap 10000000000000000` (value transaksi = jumlah cap semua hop). Jika payer belum punya saldo token, transaksi gagal saat `eth_estimateGas` (mis. `SafeTransfer__ERC20FromFailed` untuk USDC); fund wallet terlebih dahulu.

Contoh output:

```text
Connected 2-hop circuit!
  SessionID      : 0x...
  EphemeralSigner: 0x... (CLASSICAL (EOA/ECDSA — quantum-vulnerable))
  Currency       : USDC (0x5fbdb2315678afecb367f032d93f642f64180aa3)
  PQ Suite       : X25519+ML-KEM-768/ML-DSA-65/HKDF-SHA256 (downgrade protection=true)

=== Hop 1 (ENTRY · SG · ASN 13335) ===
# Avalanche L1 dVPN WireGuard Profile (ENTRY hop, Hybrid ML-KEM-768 PSK)
[Interface]
PrivateKey = ...
Address = 10.66.0.2/32
MTU = 1420

[Peer]
PublicKey = ...
PresharedKey = ...
Endpoint = ...
AllowedIPs = 198.51.100.20/32
PersistentKeepalive = 25

=== Hop 2 (EXIT · JP · ASN 2516) ===
...
AllowedIPs = 0.0.0.0/0
...
```

Aturan profil:
- **Outer hop** (non-terakhir): `AllowedIPs` hanya IP endpoint hop berikutnya (`/32`), tanpa `DNS`.
- **Innermost (EXIT)**: `AllowedIPs = 0.0.0.0/0` (atau `0.0.0.0/0, ::/0` untuk IPv6), memakai `DNS` node.
- **MTU**: `1420` (hop 1), `1340` (hop 2), `1260` (hop 3).

### Mengaktifkan tunnel dari output

Gunakan `--out-dir ./wg-profiles` agar CLI menulis file `dvpn-hop-N.conf` (mode `0600`), atau simpan manual tiap blok. Lalu (butuh root):

```bash
sudo mkdir -p /etc/wireguard
# misal 2-hop:
sudo install -m 600 wg-profiles/dvpn-hop-1.conf /etc/wireguard/dvpn-entry.conf
sudo install -m 600 wg-profiles/dvpn-hop-2.conf /etc/wireguard/dvpn-exit.conf
sudo chmod 600 /etc/wireguard/dvpn-*.conf
sudo wg-quick up dvpn-entry
sudo wg-quick up dvpn-exit
# matikan urutan terbalik
sudo wg-quick down dvpn-exit
sudo wg-quick down dvpn-entry
```

Catatan:
- Gunakan nama interface unik (bukan `wg0` bila bentrok); `wg-quick` memakai nama file sebagai nama interface.
- Untuk 2/3-hop, pastikan route outer hop hanya ke endpoint hop berikutnya; jangan pasang DNS/route default di outer hop.
- **Node mode kernel:** `dvpn-node --mock-wg=false` membuat/mengatur `wg0` dari kunci persisten (`--keys-dir`) sehingga handshake WireGuard nyata memakai kunci yang sama dengan `wg_public_key` di `/v1/info`. Tunnel 1-hop sudah diverifikasi lokal (ping gateway `10.66.0.1` lewat kernel WireGuard + hybrid PQ PSK). Lihat [RUN-NODE.md](RUN-NODE.md).

---

## 6. `gen-signer` — Ephemeral Session Signer

```bash
dvpn-client gen-signer
```

Output:

```text
Ephemeral sessionSigner address: 0x...
Private key (keep secret, RAM-only in prod): 0x...
```

- Gunakan alamat ini sebagai `sessionSigner` saat `EscrowVault.lockEscrow(...)`.
- Simpan private key hanya di RAM; jangan commit ke repo/log. Di produksi, wallet utama (EOA/Safe/Quill) hanya dipakai untuk mendanai escrow; voucher ditandatangani signer ephemeral.

---

## 7. Alur Pembayaran End-to-End (kontrak)

CLI saat ini berfokus pada handshake/PQ dan profil WireGuard. Untuk settlement penuh, kontrak menyediakan alur berikut (bisa dilakukan manual via `cast` atau lewat library Rust):

1. **Pilih provider** dari `ProviderRegistry` (`isEligibleProvider`, `getProvider`).
2. **Lock escrow** di `EscrowVault`:
   ```solidity
   lockEscrow(
     bytes32 circuitHash,        // = session_id yang dipakai handshake
     bytes32 quoteHash,
     address token,              // address(0) = DVPN native, atau alamat USDC
     address sessionSigner,      // alamat dari `dvpn-client gen-signer`
     address[] providers,        // urut hop: Entry [, Middle] , Exit
     uint256[] hopMaxAmounts,    // plafon per hop (total = jumlah cap)
     uint64 durationSec          // 5 menit .. 30 hari
   ) payable returns (uint256 escrowId)
   ```
   - Native DVPN: kirim `msg.value = sum(hopMaxAmounts)`.
   - ERC-20 USDC: `approve(EscrowVault, total)` lalu panggil tanpa `msg.value`.
   - `circuitHash` unik; `hopMaxAmounts[i] > 0`; panjang array = jumlah provider (1..3).
3. **Handshake & pemakaian:** voucher kumulatif per `(session_id, provider)` ditandatangani `sessionSigner` secara EIP-712 (`VoucherClaim`: `sessionId, provider, token, nonce, bytesUsed, cumulativeAmount, expiry, pricingVersion=1, signature`), nonce monoton naik, `expiry` ≥ waktu sekarang, `cumulativeAmount ≤ hopMaxAmounts[i]` dan ≥ harga minimum (`bytesUsed × pricePerGb / 2^30`).
4. **Provider submit batch:** `Settlement.submitBatch(claims[], receiptsRoot)` (maks 64 klaim; hanya provider terdaftar; atomik, idempoten per sesi/provider).
5. **Dispute window:** payer atau owner dapat memanggil `disputeBatch(batchId, disputeRef)` selama `DISPUTE_WINDOW`; dispute menahan pembayaran sampai diputuskan owner (`resolveDispute`).
6. **Finalisasi:** setelah `DISPUTE_WINDOW`, siapa pun dapat memanggil `finalizeBatch(batchId)`; dana pindah ke `RewardsDistributor` (90% provider, 3% validator pool, 2% security pool, ~5% treasury). Provider menarik dengan `RewardsDistributor.claimRewards(token)`.
7. **Refund sisa:** setelah `expiresAt`, siapa pun dapat memanggil `EscrowVault.refund(escrowId)` — **tidak bisa di-pause**; sisa dana kembali ke `payer`.
8. **Unstake/provider exit:** `requestUnstake` → tunggu `UNBOND_DELAY` 7 hari → `withdrawUnstaked`.

### Pakai sebagai library Rust

```rust
use dvpn_client::{HopTarget, connect_circuit};
use dvpn_voucher::{generate_signer_key, keccak256};

let (signer, signer_addr) = generate_signer_key()?;
let session_id = keccak256(&[b"my-circuit"]);
let targets = vec![
    HopTarget {
        control_url: "http://entry:8443".into(),
        expected_identity_hash: Some(entry_pq_hash), // dari ProviderRegistry
        hop_max_amount: 200_000u32.into(),
    },
    HopTarget {
        control_url: "http://exit:8443".into(),
        expected_identity_hash: Some(exit_pq_hash),
        hop_max_amount: 500_000u32.into(),
    },
];
let mut sess = connect_circuit(42661, settlement_addr, session_id, token_addr, &signer, targets, true).await?;
// lalu: sess.rekey_hop(i), sess.send_signed_usage(i, bytes, &amount, expiry), sess.disconnect_hop(i, ...)
```

Crate: `dvpn-client`, `dvpn-node`, `dvpn-pqc`, `dvpn-voucher`, `dvpn-wireguard`, `dvpn-chain`, `dvpn-firewall` (lihat `vpn-rs/README.md`). Semua signature/EIP-712 kompatibel byte-for-byte dengan `contracts/src/payments/Vouchers.sol`.

---

## 8. `settle` — Submit & Finalize Batch On-Chain (operator)

```bash
# Ambil antrean dari node, submit ke Settlement.submitBatch
export DVPN_PROVIDER_KEY=0x...        # private key operator/provider (jangan commit!)
dvpn-client settle \
  --batches-url http://127.0.0.1:8443/v1/batches \
  --batches-token "$DVPN_BATCHES_TOKEN" \
  --rpc http://127.0.0.1:8545 \
  --settlement 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853 \
  --jitter-ms 200

# Setelah DISPUTE_WINDOW lewat, finalize batch (bisa siapa saja):
dvpn-client settle --rpc http://127.0.0.1:8545 \
  --settlement 0xa513E6E4b8f2a923D98304ec87F64353C4D5C853 \
  --provider-private-key "$DVPN_PROVIDER_KEY" \
  --finalize-batch 0x<batchId>
```

- `settle` membaca `/v1/batches` (Bearer token), memecah klaim per chunk `MAX_BATCH=64`, hanya mengirim chunk yang `provider`-nya sama dengan alamat key, menghitung `batchId` dari event `BatchSubmitted`, dan mencetak `batchId` + tx hash. `--jitter-ms N` menunda acak 0..N ms per batch untuk mengurangi korelasi timing on-chain.
- Setelah `finalizeBatch`, reward masuk ke `RewardsDistributor.claimable` (90% provider, 3% validator, 2% security, ~5% treasury) dan bisa ditarik dengan `claimRewards(token)` (lihat library `RpcClient::claim_rewards`).
- Daemon belum menjalankan `settle` otomatis; jalankan via cron/systemd timer atau operator script.

## 9. `policy` — Verifikasi Attestation Exit Policy (Merkle Allowlist)

```bash
dvpn-client policy --nodes http://node:8443 --domains example.com,docs.example.com
```

Jika node dijalankan dengan `--policy-domains-file domains.txt`, node menandatangani Merkle root daftar domain yang diizinkan dengan kunci ML-DSA-65-nya dan mengiklankannya di `/v1/info.policy`. Client memverifikasi:
1. `SHA-256(node_mldsa65_pub) == pq_identity_hash`
2. Signature ML-DSA-65 atas `avax-l1-dvpn:policy:v1:<merkle_root>`
3. Untuk tiap `--domains`, ambil proof dari `GET /v1/policy/proof?domain=...` dan verifikasi terhadap root.

Ini MVP attestation ala VPN0 (signed policy + Merkle membership), **bukan ZK proof**; enforcement tetap di firewall CIDR/SMTP/isolasi node (lihat `--egress-allow-cidr`).

## 10. `cover` — Cover Traffic (opt-in privacy mode)

```bash
# setelah tunnel aktif (node dengan --chaff-port 9):
dvpn-client cover --target 10.66.0.1:9 --pps 20 --size 1100 --duration-secs 0
```

Mengirim paket UDP berukuran tetap dengan laju tetap melalui tunnel ke chaff sink node (dibuang tanpa respons). Catatan: chaff dihitung dalam metering byte WireGuard dan tetap perlu voucher; mode ini menambah trafik sampul, bukan menjamin constant-rate penuh terhadap pengamat global.

## 11. `report` & `reputation` — Reputasi On-Chain (quorum attestor)

```bash
# Attestor (diizinkan owner ProviderReputation) mengukur node lalu submit laporan:
export DVPN_ATTESTOR_KEY=0x...
dvpn-client report --nodes http://node:8443 --rpc http://127.0.0.1:8545 \
  --reputation 0x... --epoch 1 --rounds 3

# Query reputasi agregat:
dvpn-client reputation --rpc http://127.0.0.1:8545 \
  --reputation 0x... --provider 0x<operator>
```

Kontrak `ProviderReputation` mengumpulkan laporan per `(provider, epoch)`; setelah quorum tercapai dihitung `scoreBps` (0..10000) = `70% × successBps + bonus latensi` (≤20 ms 3000, ≤50 ms 2000, ≤100 ms 1000). Epoch harus naik; laporan duplikat/stale ditolak. Ini quorum-attestor MVP (bukan VRF penuh).

## 12. Troubleshooting

| Error | Arti / solusi |
|---|---|
| `client: hop count must be 1, 2, or 3` | Jumlah `--nodes` kosong atau >3 |
| `diversity check failed: hop ... shares ASN ...` | Dua hop berada di ASN sama; pilih node beda ASN |
| `hop N info: ...` | Node tidak reachable / URL salah / bukan control plane |
| `hop N connect: HTTP 401: connect auth failed...` | Chain ID/alamat Settlement di client beda dengan node, atau jam tidak sinkron |
| `hop N connect: HTTP 400: hybrid PQ handshake failed...` | `suite` tidak didukung atau kunci ML-KEM-768 tidak valid |
| `pqc: classical-only fallback rejected under PQ_REQUIRED policy` | Server mengirim `ServerHello` tanpa ML-KEM-768; jangan turunkan `--pq-required` di produksi |
| `pqc: invalid ML-DSA-65 node signature` | Transcript/server hello dimodifikasi atau `pq_identity_hash` tidak cocok dengan registry |
| `HTTP 409: session already active` | `session_id` sudah aktif di node; pakai circuit baru |
| `HTTP 400: invalid uint256 cumulative_amount` | Nominal voucher di luar `[0, 2^256-1]` |
| `HTTP 401: voucher expired/under-reports bytes/below priced minimum/signer mismatch` | Nonce/expiry/bytes/nominal/signer tidak sesuai; periksa harga node & jam |
| `lockEscrow failed: ... SafeTransfer__ERC20FromFailed` | Saldo USDC payer kurang di L1 (approve sudah otomatis) | Isi USDC payer atau pakai rail `dvpn` |
| `lockEscrow failed: ... insufficient funds` | Saldo native payer kurang untuk value escrow + gas | Isi DVPN/ETH native di L1 |
| `--escrow-vault is required` | Set `--payer-private-key` tanpa alamat escrow | Tambahkan `--escrow-vault <EscrowVault>` |
| Profil WireGuard tidak connect | Pakai node `--mock-wg=true` atau `wg0` belum terkonfigurasi | Jalankan node `--mock-wg=false` (root) agar `wg0` dibuat dengan kunci persisten; cek `wg show wg0` |
| `HTTP 429` | Rate limit node per-IP atau terlalu banyak handshake | Ulangi setelah jeda; turunkan frekuensi request |
| `HTTP 401 ... rekey required` | PSK sesi lebih tua dari `--max-psk-age` | Jalankan `rekey_hop` sebelum batas waktu (`hops_needing_rekey`) |
| `settle` gagal HTTP 401/403 | Token batches hilang/salah | Pakai `DVPN_BATCHES_TOKEN` dari `/etc/dvpn-node/node.env` |
| `settle` membuang chunk karena provider mismatch | Key yang dipakai bukan operator node tersebut | Gunakan private key alamat `--operator` node |
| `probe` error signature/nonce | Node di-tamper atau respons rusak | Jangan percaya node; periksa ulang |
| `diversity check failed: ... reuses operator / shares endpoint subnet` | Dua hop memakai operator atau subnet IP yang sama | Pilih node dengan operator/ASN/subnet berbeda |
| `wallet-tier` error RPC | RPC URL/L1 salah atau node belum jalan; `cast chain-id --rpc-url ...` harus `42661` |

---

## 13. Batasan CLI Saat Ini

1. **Auto lock escrow sudah ada**, tetapi node belum memverifikasi escrow on-chain sebelum melayani sesi; escrow tetap terkunci on-chain dan bisa di-refund setelah `expiresAt` (permissionless, non-pausable) bila sesi gagal.
   - CLI `connect` bersifat one-shot; untuk sesi panjang gunakan library dan loop `rekey_hop` (node menolak voucher saat PSK melewati `--max-psk-age`, default 300 detik).
2. `connect` hanya mencetak/menulis profil WireGuard; belum menerapkan `wg-quick up` dan belum menjalankan loop voucher/settlement otomatis (pakai library Rust + `dvpn-client settle` + `dvpn-client cover`).
3. Belum ada dukungan wallet on-chain langsung (EOA/Safe/Quill) selain private key EOA legacy tx; `gen-signer` hanya membuat kunci ephemeral. Verifikasi on-chain memakai `cast`/library.
4. `--pq-required=true` adalah default; jangan dimatikan untuk penggunaan nyata. Perlindungan post-quantum **on-chain** (Quill ML-DSA precompile) tetap `UPSTREAM DEPENDENCY`.
5. `--lock-duration` harus di rentang 300..2,592,000 detik; kontrak menolak di luar itu. Jangan gunakan private key payer utama di VPS; gunakan wallet terpisah/env.
6. Belum ada package desktop/mobile; shared core Rust (`dvpn-pqc`, `dvpn-voucher`, dll.) siap dipakai via FFI di fase berikutnya.
7. Sudah ada MVP cover traffic (`cover`), signed policy Merkle (`policy`), reputasi quorum-attestor on-chain (`report`/`reputation`), model formal TLA+/TLC (`formal/`), dan installer validator (`setup.sh validator`). Yang masih riset penuh: constant-rate shaping penuh, ZK TLS attestation, VRF tanpa quorum, ProVerif/Tamarin, dan jaringan validator mainnet nyata (lihat `docs/RESEARCH-ARXIV.md`).
