# Panduan Klien dVPN (`dvpn-client`)

Dokumen ini menjelaskan penggunaan CLI `dvpn-client` (dan library Rust `dvpn-client`) untuk menemukan node, memeriksa tier wallet, melakukan handshake Hybrid PQ, dan menghasilkan profil WireGuard 1/2/3-hop.

> **Status jujur:** `dvpn-client` v0.1.0 sudah mengimplementasikan discovery, handshake hybrid PQ (X25519 + ML-KEM-768 + ML-DSA-65), rendering config WireGuard, signing voucher EIP-712, dan API library untuk usage/rekey/disconnect. Yang **belum otomatis di CLI**: `lockEscrow` on-chain, apply `wg-quick`, dan loop voucher otomatis. Detail ada di [Batasan CLI](#8-batasan-cli-saat-ini).

---

## 1. Instalasi

### Unduh release (Linux x86_64 / aarch64)

```bash
VER=v0.1.0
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

## 3. `wallet-tier` — Klasifikasi Jujur Wallet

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

## 4. `connect` — Handshake Hybrid PQ & Profil WireGuard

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

Boolean menerima `--pq-required=false` maupun `--pq-required`.

### Alur yang terjadi

1. Client membuat ephemeral `sessionSigner` (secp256k1) baru di memori.
2. Per hop: `GET /v1/info` → cek diversity ASN → generate kunci WireGuard X25519 → `POST /v1/session/connect` dengan `ClientHello` (X25519 + ML-KEM-768) + tanda tangan kontrol `connect` (EIP-712/Keccak domain `avax-l1-dvpn:ctrl:v1`).
3. Node membalas `ServerHello` berisi ciphertext ML-KEM-768, public key ML-DSA-65, dan tanda tangan transcript; client memverifikasi `pq_identity_hash` (jika diharapkan), signature ML-DSA-65, lalu menurunkan PSK WireGuard 256-bit via HKDF-SHA-256.
4. Client mencetak profil `wg-quick` tiap hop.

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

Simpan tiap blok ke file terpisah, lalu (butuh root):

```bash
sudo mkdir -p /etc/wireguard
# misal 2-hop:
sudo tee /etc/wireguard/dvpn-entry.conf >/dev/null <<'EOF'
...blok Hop 1...
EOF
sudo tee /etc/wireguard/dvpn-exit.conf >/dev/null <<'EOF'
...blok Hop 2...
EOF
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
- **Batasan node saat ini:** `dvpn-node` belum mengikat kunci WireGuard in-memory-nya ke interface kernel `wg0`, sehingga handshake WireGuard nyata dapat gagal meski handshake PQ sukses. Lihat [RUN-NODE.md](RUN-NODE.md#8-batasan-saat-ini-pra-produksi).

---

## 5. `gen-signer` — Ephemeral Session Signer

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

## 6. Alur Pembayaran End-to-End (kontrak)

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

## 7. Troubleshooting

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
| Profil WireGuard gagal handshake | Node belum memakai kunci WG yang sama dengan host `wg0` (lihat batasan node); untuk uji control plane pakai `--mock-wg=true` |
| `wallet-tier` error RPC | RPC URL/L1 salah atau node belum jalan; `cast chain-id --rpc-url ...` harus `42661` |

---

## 8. Batasan CLI Saat Ini

1. `connect` belum memanggil `EscrowVault.lockEscrow` otomatis dan belum memverifikasi escrow aktif di node; `session_id` dibuat acak dan tidak terikat `circuitHash` escrow. Untuk alur penuh gunakan library Rust (`connect_circuit` dengan `session_id` yang sama dengan `circuitHash`) atau integrasi fase berikutnya.
2. `connect` hanya mencetak profil WireGuard; belum menerapkan `wg-quick up`, belum menjalankan loop voucher tiap 10 MB/60 detik, dan belum memanggil `Settlement.submitBatch`/`finalizeBatch`.
3. Belum ada dukungan wallet on-chain langsung (EOA/Safe/Quill) di CLI; `gen-signer` hanya membuat kunci ephemeral. Verifikasi on-chain memakai `cast`/library.
4. `--pq-required=true` adalah default; jangan dimatikan untuk penggunaan nyata. Perlindungan post-quantum **on-chain** (Quill ML-DSA precompile) tetap `UPSTREAM DEPENDENCY`.
5. Belum ada package desktop/mobile; shared core Rust (`dvpn-pqc`, `dvpn-voucher`, dll.) siap dipakai via FFI di fase berikutnya.
