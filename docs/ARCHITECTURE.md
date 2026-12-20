# Arsitektur & Spesifikasi Teknis — Avalanche L1 dVPN

**Versi:** `v0.4.0-arch` · **Status:** `PROPOSED` (Belum di-deploy, belum diaudit)

Dokumen ini merupakan cetak biru teknis untuk membangun jaringan **Decentralized VPN (dVPN)** berbasis **Avalanche L1 (Subnet-EVM, ACP-77/ACP-99)** menggunakan ekosistem **AvaCloud / Avalanche SDK**, kontrak *batch settlement* siap **Post-Quantum Smart Account (ERC-1271 / Quill)**, serta data plane **WireGuard + Hybrid Post-Quantum PSK** yang berkembang bertahap dari **1-hop → 2-hop → 3-hop**.

> **Label Status Jujur:** setiap komponen di dokumen ini diberi status eksplisit:
> `PHASE 1 MVP` (target bangun pertama) · `PHASE 2` · `PHASE 3` · `PROPOSED` · `UPSTREAM DEPENDENCY` (bergantung rilis upstream Avalanche).

---

## 1. Tujuan & Prinsip Desain

1. **Tiga Plane Terpisah (Data / Control / Settlement)**
   - **Data Plane (Off-Chain):** paket trafik internet pengguna **tidak pernah** melewati blockchain dan tidak pernah memerlukan RPC per paket.
   - **Control Plane (Off-Chain + Indexed On-Chain):** penemuan node, verifikasi identitas node, negosiasi *quote* & *hybrid PQ handshake*, *health probe*, serta pertukaran *bandwidth receipt*.
   - **Settlement Plane (On-Chain Avalanche L1):** registrasi & staking operator, kustodi `EscrowVault`, *idempotent batch settlement*, *dispute window*, pembagian fee ke *pull-based* `RewardsDistributor`, dan tata kelola validator.
2. **Pragmatis di Data Plane: Kernel WireGuard + Hybrid Post-Quantum PSK**
   - Daripada membangun protokol UDP/onion kustom dari nol yang rawan bug MTU/NAT/kriptografi, data plane memakai **WireGuard** (cepat, teruji di kernel Linux/Android/Windows/macOS).
   - Perlindungan pasca-kuantum (*Harvest Now, Decrypt Later*) dicapai lewat mekanisme **Hybrid X25519 + ML-KEM-768 (FIPS 203)** bergaya Rosenpass di *control plane* untuk merotasi **WireGuard PresharedKey (PSK)** 256-bit secara berkala (tiap 2–5 menit) + identitas node bertanda tangan **ML-DSA-65 (FIPS 204)**.
3. **Kontrak Pembayaran Aman, Hemat Gas, & Anti-Dana Nyangkut**
   - **Idempotent Batch Settlement:** operator mengirim hingga `MAX_BATCH = 64` klaim sesi dalam 1 transaksi on-chain; *replay* otomatis gagal (*revert*).
   - **Non-Pausable Permissionless Refund:** jalur `refund()` di `EscrowVault` **tidak pernah bisa di-pause** dan boleh dipanggil siapa saja setelah `LOCK_TIMEOUT` — dana selalu kembali ke wallet pengirim, tidak bisa disandera operator atau admin.
   - **Konservasi Dana Ketat & Pull-Based Payout:** dana tetap di kustodi `EscrowVault` selama *dispute window* sebelum ditarik lewat `RewardsDistributor`.
4. **Quill-Ready sejak Hari Pertama (Tanpa Klaim Berlebihan)**
   - Semua verifikasi tanda tangan voucher melewati **`ERC1271Adapter.sol`** (`ecrecover` untuk EOA biasa, `ERC-1271` untuk Smart Account seperti Safe / Avalanche **Quill**).
   - Karena precompile ML-DSA Avalanche Quill (`ava-labs/libevm`) masih berstatus **`UPSTREAM DEPENDENCY`**, aplikasi wajib menampilkan label jujur 3 tier wallet: `CLASSICAL` (EOA/ECDSA), `HYBRID`, dan `POST-QUANTUM SMART ACCOUNT`.
5. **Isolasi Identitas & Klaim Privasi yang Jujur**
   - Identitas **Validator L1** dipisahkan total dari identitas **Operator VPN Node** (proses, kunci, dan *staking* terpisah).
   - **Batasan jujur:** arsitektur multi-hop VPN melindungi dari pemantauan node tunggal/ISP lokal, namun **tidak menjamin anonimitas penuh terhadap *global passive adversary*** yang memantau seluruh lalu lintas internet secara bersamaan.

---

## 2. Gambaran Arsitektur Sistem (3-Plane)

```mermaid
flowchart LR
  subgraph Client["Client App (CLI -> Desktop / Mobile)"]
    W["Wallet (EOA / Safe / Quill) + Ephemeral Signer"]
    PQ_C["Hybrid PQ Handshake (X25519 + ML-KEM-768)"]
    WG_C["WireGuard Tunnel (1-Hop -> Nested Multi-Hop)"]
    SDK_C["@avalanche-sdk/client"]
  end

  subgraph DataPlane["VPN Data Plane (Off-Chain, Encrypted UDP)"]
    E["Entry Node (Lihat IP Client Saja)"]
    M["Middle Node (Phase 3 - Lihat Hop Saja)"]
    X["Exit Node (Lihat Tujuan Internet Saja)"]
  end

  subgraph AvaxL1["Avalanche L1 (Subnet-EVM, ACP-77/99)"]
    REG["ProviderRegistry + ProviderStaking"]
    ESC["EscrowVault (Non-Pausable Refund)"]
    ADP["ERC1271Adapter (EOA + Safe/Quill)"]
    SET["Settlement (Batch Max 64 + Dispute Window)"]
    REW["RewardsDistributor (Pull-Based Payout)"]
    VM["ValidatorManager (PoA -> PoS via Warp)"]
  end

  subgraph Infra["AvaCloud & Interchain"]
    CK["@avalanche-sdk/chainkit (Indexer & Node Catalog)"]
    IC["@avalanche-sdk/interchain (AWM / ICTT Bridge)"]
  end

  SDK_C -->|lockEscrow / refund| ESC
  SDK_C -->|query node & reputation| CK
  CK -->|index events| AvaxL1
  IC -->|bridge USDC / AVAX| AvaxL1
  PQ_C <-->|ML-DSA-65 Auth + Rotating PSK| E
  PQ_C <-->|ML-DSA-65 Auth + Rotating PSK| X
  WG_C <==>|WireGuard + PQ PSK| E
  E <==>|Phase 2/3 Hop| M
  M <==>|Phase 2/3 Hop| X
  E -->|submitBatch| SET
  X -->|submitBatch| SET
  SET -->|verify voucher sig| ADP
  SET -->|book & release| ESC
  ESC -->|finalized payout| REW
```

---

## 3. Spesifikasi Avalanche L1 & Ekosistem SDK

| Parameter | Spesifikasi Target | Status |
|---|---|---|
| **Execution VM** | `Subnet-EVM` (1 sovereign Avalanche L1, tanpa custom VM) | `PHASE 1 MVP` |
| **Native Gas Coin** | `DVPN` (18 desimal, *fixed max supply* dicetak penuh di genesis ke pool vesting/treasury/rewards; **tanpa minting precompile**) | `PROPOSED` |
| **Block Time & Gas** | `1–2 detik`, `minBaseFee` rendah agar `lockEscrow` & `submitBatch` < `$0.001` | `PHASE 1 MVP` |
| **Validator Set** | **ACP-99 `ValidatorManager`** (PoA internal 3–5 validator awal → transisi bertahap ke PoS `NativeTokenStakingManager` via Warp P-Chain) | `PHASE 1 -> 3` |
| **Biaya Operasional Validator** | Biaya P-Chain AVAX berkelanjutan (ACP-77) dibaca dinamis dari parameter live — **tidak di-hardcode** | `PROPOSED` |
| **Post-Quantum Accounts** | **Avalanche Quill** (ML-DSA FIPS 204 precompile + ERC-1271 + Safe) via `ERC1271Adapter.sol` | `UPSTREAM DEPENDENCY` |
| **Interoperability** | **AWM + ICTT** (`@avalanche-sdk/interchain`) untuk bridge `USDC` / aset C-Chain ↔ L1 | `PHASE 2` |
| **Indexer & Data API** | **`@avalanche-sdk/chainkit`** untuk direktori node aktif, status escrow, dan metrik | `PHASE 2` |

### Pemetaan Avalanche SDK (`developers.avacloud.io`)
- **`@avalanche-sdk/client`**: interaksi RPC/tx oleh Client App & Node Daemon (`lockEscrow`, `refund`, `submitBatch`, `finalizeBatch`, `claimRewards`).
- **`@avalanche-sdk/chainkit`**: katalog Provider aktif, filter negara/ASN/tarif, histori sesi, dan webhook monitoring tanpa membangun indexer manual.
- **`@avalanche-sdk/interchain`**: bridge aset dari Avalanche C-Chain ke L1 dVPN via ICTT.

---

## 4. Arsitektur Smart Contract (On-Chain, Foundry)

Kontrak dipecah secara modular agar mudah diaudit, memiliki pemisahan tanggung jawab ketat, dan mengikuti invarian keamanan *conservation of funds*.

### 4.1 `ProviderRegistry.sol` & `ProviderStaking.sol`
Mengelola pendaftaran operator VPN, jaminan stake, dan kapabilitas peran.

```solidity
// Role bitmask: 1 = ENTRY, 2 = MIDDLE, 4 = EXIT (bisa kombinasi, mis. 7 = semua)
struct ProviderInfo {
    address operator;           // Pemilik & penerima payout
    bytes32 wgPublicKey;        // Curve25519 WireGuard public key
    bytes32 pqIdentityHash;     // Hash ML-DSA-65 & ML-KEM-768 public key bundle
    string  endpoint;           // "ip-atau-domain:51820"
    bytes2  countryCode;        // ISO-3166 alpha-2 (mis. "SG", "JP", "NL")
    uint32  asn;                // Autonomous System Number (untuk diversity check)
    uint8   roleMask;           // Bitmask ENTRY | MIDDLE | EXIT
    uint96  pricePerGbWei;      // Tarif per 1 GiB
    uint96  minEscrowWei;       // Deposit minimum
    uint32  maxPeers;           // Kapasitas peer paralel
    bool    active;
}
```

- **Syarat Aktif:** `stakedAmount >= MIN_PROVIDER_STAKE`.
- **Unbonding Delay:** `UNBOND_DELAY` (kandidat: `7 hari`) wajib `>= DISPUTE_WINDOW` agar jaminan tetap bisa di-*slash* bila ada sengketa pada batch terakhir sebelum operator keluar.
- **Isolasi Validator:** kontrak `ProviderStaking` terpisah penuh dari `ValidatorManager` L1.

---

### 4.2 `EscrowVault.sol` (Single Emitter & Non-Pausable Refund)
Satu-satunya kontrak kustodi dana sesi dan satu-satunya *emitter* event escrow.

```solidity
enum EscrowState { None, Locked, Active, Settled, Refunded, DisputeHold }

struct EscrowRecord {
    EscrowState state;
    address     payer;              // Penerima refund sisa dana
    address     sessionSigner;      // Ephemeral key (EOA) atau Smart Account (ERC-1271)
    bytes32     circuitHash;        // Hash unik sesi/sirkuit
    bytes32     quoteHash;          // Hash quote: daftar hop + tarif per hop yang dikunci
    address[]   providers;          // 1 hop (MVP), 2 hop (Phase 2), atau 3 hop (Phase 3)
    uint96[]    hopMaxWei;          // Plafon pembayaran tiap hop sesuai quote (anti-ambigu)
    uint96      amountWei;          // Total dana terkunci
    uint96      claimedTotalWei;    // Total sudah dibukukan ke Settlement (belum keluar)
    uint96      paidOutWei;         // Total sudah dipindah ke RewardsDistributor
    uint96      refundedWei;        // Total sudah dikembalikan ke payer
    uint96      heldWei;            // Dana dibekukan karena sengketa aktif
    uint64      lockedAt;
    uint64      expiresAt;          // Batas timeout refund (mis. lockedAt + LOCK_TIMEOUT)
}
```

**Invarian Wajib (Diuji via Foundry Fuzz/Invariant Tests):**
1. **Konservasi Per-Escrow:** `amountWei == claimedTotalWei + refundedWei + heldWei + remainingWei` pada setiap blok.
2. **Konservasi Global:** `address(this).balance == totalLockedWei - totalPaidOutWei - totalRefundedWei`.
3. **Permissionless Non-Pausable Refund:** fungsi `refund(escrowId)` **sengaja tidak memakai modifier `whenNotPaused`**. Setelah `block.timestamp > expiresAt`, siapa saja boleh memicu pengembalian `remainingWei` langsung ke `record.payer`.
4. **Anti-Bait-and-Switch Multi-Hop:** tarif & plafon tiap hop (`hopMaxWei[i]`) dikunci di `quoteHash` sejak pembukaan sesi, sehingga tidak ada ambiguitas pembagian fee ketika 2 atau 3 operator dengan tarif pasar berbeda digabung dalam 1 sirkuit.

---

### 4.3 `ERC1271Adapter.sol` (Quill & Post-Quantum Ready)
Gerbang tunggal verifikasi tanda tangan voucher dari `sessionSigner`:

```solidity
interface ISignatureGate {
    function isValidSignature(
        address signer,
        bytes32 digest,
        bytes calldata signature
    ) external view returns (bool);
}
```

- Jika `signer.code.length == 0` (EOA klasik): verifikasi via `ecrecover` (termasuk proteksi *malleability* `s <= secp256k1n/2`).
- Jika `signer.code.length > 0` (Smart Account): panggil `IERC1271(signer).isValidSignature(digest, signature)` dan cek `magicValue == 0x1626ba7e`.
- **Keuntungan:** begitu Avalanche resmi merilis precompile ML-DSA (**Quill**), pengguna langsung bisa memakai Post-Quantum Smart Account tanpa memigrasi `EscrowVault` maupun `Settlement`.

---

### 4.4 `Vouchers.sol` & `Settlement.sol` (Idempotent Batch Settlement)
Mengelola verifikasi *cumulative voucher* off-chain dan penyelesaian massal per operator.

```solidity
// Ditandatangani EIP-712 oleh sessionSigner untuk tiap hop secara independen
struct VoucherClaim {
    bytes32 sessionId;              // circuitHash
    address provider;               // Hop spesifik (Entry / Middle / Exit)
    uint64  nonce;                  // Monotonik naik: 1, 2, 3, ...
    uint64  bytesUsed;              // Total kumulatif bytes (tx + rx) terverifikasi
    uint96  cumulativeAmountWei;    // Nilai kumulatif payable (<= hopMaxWei)
    uint64  expiry;                 // Batas validitas voucher
    uint16  pricingVersion;         // Versi tabel/aturan harga
    bytes   signature;              // Tanda tangan EOA atau ERC-1271 (Safe/Quill)
}
```

**Mekanisme Batch Settlement & Dispute Window:**
1. **`submitBatch(VoucherClaim[] calldata claims, bytes32 receiptsRoot)`**:
   - Dibatasi maksimal **`MAX_BATCH = 64`** sesi per transaksi agar konsumsi gas deterministik dan terukur.
   - **Atomik & Idempoten:** `batchId` adalah hash isi batch; replay batch atau `(sessionId, provider)` yang sudah *settled* otomatis *revert* tanpa memindahkan dana apa pun.
   - Verifikasi tiap klaim: tanda tangan via `ERC1271Adapter`, monotonisitas `nonce`, `cumulativeAmountWei <= hopMaxWei`, dan sisa escrow cukup.
   - **Credit-Only saat Submit:** batch hanya membukukan klaim di `EscrowVault`; dana **tetap di `EscrowVault`** selama `DISPUTE_WINDOW` (kandidat: `3 hari`, atau lebih pendek di testnet mis. `10 menit`).
2. **`disputeBatch(batchId, proof)`**:
   - Selama `DISPUTE_WINDOW` masih terbuka, client/watcher bisa mengajukan bukti sengketa (mis. voucher lebih baru/invalid) untuk membekukan dana ke `DisputeHold`.
3. **`finalizeBatch(batchId)`**:
   - Setelah `DISPUTE_WINDOW` berlalu tanpa sengketa yang dikabulkan, `EscrowVault` memindahkan dana *payable* ke `RewardsDistributor` dengan pembagian kandidat:
     - **90% ke Provider** (kredit *pull-based* ke operator terkait).
     - **10% ke Protocol Pools** (kandidat: 5% Treasury, 3% Validator Rewards, 2% Security/Audit Reserve).
   - Sisa dana escrow yang tidak terpakai (`escrowAmount - totalClaimed`) otomatis bebas untuk di-refund ke `payer`.

---

### 4.5 `RewardsDistributor.sol` (Pull-Based Payout)
- Menyimpan saldo klaim terpisah per `operator` dan per `pool`.
- Operator menarik penghasilan kapan saja lewat `claimRewards()` (pola *pull over push*), melindungi kontrak `Settlement` dari kegagalan transfer ke alamat kontrak penerima yang jahat/revert.

---

## 5. Kriptografi Data Plane & Multi-Hop Routing

### 5.1 Suite Kriptografi v1 (Hybrid Post-Quantum di Atas WireGuard)

| Fungsi | Pilihan v1 | Status | Catatan |
|---|---|---|---|
| **Tunnel Transport & AEAD** | **WireGuard** (Noise IKpsk2, ChaCha20-Poly1305, BLAKE2s) | `PHASE 1 MVP` | Berjalan di kernel OS; performa & NAT traversal sudah teruji |
| **Post-Quantum Key Exchange** | **Hybrid X25519 + ML-KEM-768** (FIPS 203) → `HKDF-SHA-256` → WireGuard 256-bit `PSK` | `PHASE 2` | Rotasi PSK tiap 2–5 menit bergaya Rosenpass; proteksi *Harvest Now, Decrypt Later* |
| **Identitas Node & Handshake Auth** | **ML-DSA-65** (FIPS 204) | `PHASE 2` | Tanda tangan metadata node & respons handshake control plane |
| **Replay Protection** | WireGuard built-in sliding window + voucher `nonce` monotonik | `PHASE 1 MVP` | Mencegah *packet replay* dan *voucher replay* |
| **Post-Quantum Smart Account** | **Avalanche Quill** (ML-DSA on-chain via `ERC1271Adapter`) | `UPSTREAM DEPENDENCY` | Aktif otomatis saat precompile resmi rilis di Subnet-EVM |

> **Aturan Keras Kriptografi:** dilarang menulis implementasi PQC (ML-KEM / ML-DSA) dari nol. Selalu gunakan pustaka teraudit/standar (mis. `ml-kem` / `ml-dsa` RustCrypto, `liboqs`, atau `rosenpass`) dan wajib menerapkan *downgrade protection* (client mode `PQ_REQUIRED` menolak fallback ke klasik).

### 5.2 Evolusi Multi-Hop Bertahap

| Mode | Topologi | Apa yang Diketahui Tiap Node | Target |
|---|---|---|---|
| **1-Hop (`LOW_LATENCY`)** | `Client ──▶ Exit` | Exit tahu IP client & tujuan (cocok untuk kecepatan/MVP) | `PHASE 1 MVP` |
| **2-Hop (`BALANCED_PRIVACY`)** | `Client ──▶ Entry ──▶ Exit` (Nested WireGuard) | Entry tahu IP client saja; Exit tahu tujuan internet saja | `PHASE 2` |
| **3-Hop (`HIGH_ANONYMITY`)** | `Client ──▶ Entry ──▶ Middle ──▶ Exit` | Pemisahan penuh + aturan *diversity* (beda Negara, beda ASN, beda Operator) + opsi *cover traffic* (default OFF) | `PHASE 3` |

---

## 6. Alur Sesi End-to-End (Handshake, PQ PSK, Metering & Batch Settlement)

```mermaid
sequenceDiagram
  participant C as Client App
  participant L1 as Avalanche L1 (Escrow & Settlement)
  participant N as Node Daemon (Entry / Exit)
  participant WG as WireGuard Engine

  C->>L1: 1. lockEscrow(circuitHash, quoteHash, providers[], hopMaxWei[])
  L1-->>C: EscrowLocked (escrowId, finalized ~1-2s)
  C->>N: 2. POST /v1/session/connect (escrowId, clientWgPub, mlKemPub, sig)
  N->>L1: 3. Verifikasi Escrow Active & hopMaxWei cocok
  N-->>C: 4. Balas ML-KEM ciphertext + ML-DSA-65 sig + serverWgPub + assignedIP
  Note over C,N: Kedua sisi turunkan 256-bit PQ PSK = HKDF(X25519 || ML-KEM-768)
  N->>WG: 5. wg set wg0 peer <clientWgPub> preshared-key <PSK> allowed-ips 10.66.x.y/32
  Note over C,WG: Tunnel WireGuard aktif (rotasi PQ PSK tiap 2-5 menit, trafik 100% off-chain)
  loop Setiap +10 MB atau 60 detik (per hop)
    WG-->>N: Baca counter bytes (tx + rx)
    N->>C: Kirim UsageChallenge(sessionId, nonce, bytesUsed)
    C->>N: Balas signed VoucherClaim (EIP-712 / ERC-1271)
    Note over N: Jika client telat balas > 2 siklus -> cabut peer WG
  end
  C->>N: 6. Disconnect + final VoucherClaim
  N->>WG: 7. Hapus peer & hapus PSK dari RAM
  N->>L1: 8. submitBatch(claims[1..64], receiptsRoot) (periodik, hemat gas)
  L1->>L1: Verifikasi via ERC1271Adapter + mulai DISPUTE_WINDOW
  N->>L1: 9. finalizeBatch(batchId) setelah dispute window selesai
  L1-->>N: Kredit 90% ke RewardsDistributor (pull claimRewards)
  L1-->>C: Sisa escrow bebas di-refund ke payer
```

**Kenapa mekanisme ini seimbang secara ekonomi?**
- **Risiko maksimal Node:** maksimal 10 MB trafik tak terbayar jika client mendadak kabur sebelum menandatangani voucher terakhir.
- **Risiko maksimal Client:** node tidak bisa menagih lebih dari `cumulativeAmountWei` yang ditandatangani client (client membandingkan dengan counter lokal interface WireGuard-nya dengan toleransi overhead header ~5–8%) dan tidak bisa melebihi `hopMaxWei`.
- **Anti Dana Nyangkut:** jika node mati total sebelum `submitBatch`, siapa saja dapat memanggil `refund(escrowId)` setelah `expiresAt` (jalur non-pausable).

---

## 7. Privasi, Keamanan & Anti-Abuse

| Aspek | Risiko | Mitigasi Teknis |
|---|---|---|
| **Korelasi Wallet ↔ Sesi** | Alamat wallet utama publik mengaitkan user dengan node tertentu | Gunakan **ephemeral `sessionSigner`** baru tiap sesi + dukungan *relayer/paymaster* & *blind-voucher* (Phase 3) |
| **Log Trafik Node** | Node jahat menyimpan IP asal & riwayat situs user | Daemon *stateless/RAM-only* (hanya simpan counter bytes & voucher terakhir, tanpa disk log trafik) + **2-Hop/3-Hop** dengan aturan *ASN & operator diversity* |
| **Abuse / DMCA di Exit Node** | Trafik spam SMTP, port scanning, atau DDoS membuat IP VPS operator diblokir | Firewall *egress* default di daemon Exit Node: blokir port SMTP (`25`, `465`, `587`), rate-limit SYN/UDP flood, dan profil kategori node (*restricted* vs *open*) |
| **Sybil / Fake Node** | Node mendaftar murah lalu tidak meneruskan trafik | Wajib `MIN_PROVIDER_STAKE` + *unbonding* 7 hari + *health prober* berkala (latensi, throughput, uptime) |
| **Kompromi Kunci Kuantum Masa Depan** | Penyerang merekam trafik hari ini untuk didekripsi di masa depan (*HNDL*) | Rotasi **WireGuard PSK** via **Hybrid X25519 + ML-KEM-768** + kesiapan **Quill (ERC-1271)** untuk akun on-chain |
| **DoS / Dana Disandera Admin** | Bug kontrak atau admin jahat mem-pause kontrak saat dana user terkunci | `EscrowVault.refund()` **tidak bisa di-pause** dan **permissionless**; `RewardsDistributor` memakai pola **pull-based** |

---

## 8. Struktur Repositori Target

```text
avax-l1-vpn/
├── docs/
│   └── ARCHITECTURE.md              # Dokumen spesifikasi ini
├── chain/
│   ├── genesis.json                 # Konfigurasi Subnet-EVM (chainId, feeConfig, fixed supply)
│   └── avalanche-l1.json            # Konfigurasi avalanche-cli / ACP-77 & ACP-99
├── contracts/                       # Foundry project (Solidity 0.8.24+)
│   ├── src/
│   │   ├── registry/
│   │   │   ├── ProviderRegistry.sol
│   │   │   └── ProviderStaking.sol
│   │   ├── payments/
│   │   │   ├── EscrowVault.sol
│   │   │   ├── Vouchers.sol
│   │   │   ├── Settlement.sol
│   │   │   └── RewardsDistributor.sol
│   │   └── account/
│   │       └── ERC1271Adapter.sol   # EOA + Safe + Quill-ready gate
│   └── test/
│       ├── EscrowInvariant.t.sol    # Fuzz/invariant konservasi dana & non-pausable refund
│       └── BatchSettlement.t.sol    # Idempotency, dispute window, multi-hop cap
└── vpn-rs/                          # Rust workspace: node daemon + client library/CLI
    ├── crates/
    │   ├── dvpn-pqc/                # Hybrid X25519 + ML-KEM-768 & ML-DSA-65 handshake + HKDF PSK
    │   ├── dvpn-voucher/            # EIP-712 voucher digest, low-S sign/recover, control auth
    │   ├── dvpn-wireguard/          # Wrapper `wg set`/`wg show dump`, mock backend, config render
    │   ├── dvpn-chain/              # JSON-RPC client, wallet-tier inspection, on-chain verify
    │   ├── dvpn-firewall/           # Egress anti-abuse rules (nftables)
    │   ├── dvpn-node/               # Axum control plane /v1/session/* + `dvpn-node` binary
    │   └── dvpn-client/             # Discover, nested WG session, auto-sign voucher + CLI
    └── Cargo.toml
├── systemd/dvpn-node.service        # VPS operator unit
└── (client Desktop GUI / Mobile direncanakan Phase 3 di atas `dvpn-client` crate)
```

---

## 9. Estimasi Biaya Infrastruktur

| Lingkungan | Komponen | Estimasi Biaya |
|---|---|---|
| **Lokal / Devnet** | `avalanche-cli` + Foundry + 1 Exit Node lokal/VPS test | **$0 / bulan** |
| **Fuji Testnet** | Avalanche L1 di Fuji + AvaCloud testnet tier + 2–3 VPS node (Entry/Exit) | **$15–$30 / bulan** (hanya sewa VPS node) |
| **Mainnet Awal (Self-Hosted)** | 3 Validator L1 (3 VPS 8 vCPU / 16 GB RAM) + RPC + biaya dinamis P-Chain AVAX (ACP-77) | **~$150–$300 / bulan** + P-Chain AVAX |
| **Mainnet Managed (AvaCloud)** | Managed validators, RPC, Explorer, ChainKit, & ICTT Bridge | Sesuai paket AvaCloud |

---

## 10. Roadmap Implementasi Bertahap

### Fase 1 — Proof of Concept 1-Hop End-to-End (1–2 Minggu)
- [ ] Inisialisasi L1 Subnet-EVM lokal via `avalanche-cli` (fixed supply native `DVPN`, tanpa minting precompile).
- [ ] Bangun & uji lengkap smart contract di Foundry: `ProviderRegistry`, `ProviderStaking`, `EscrowVault` (invarian konservasi + non-pausable refund), `ERC1271Adapter`, `Vouchers`, `Settlement` (batch maks 64 + dispute window), dan `RewardsDistributor`.
- [ ] Bangun `node-daemon` minimal di 1 VPS Linux + WireGuard (`wg0`) yang otomatis `add/remove peer`, metering bytes, dan mengirim *batch settlement*.
- [ ] Bangun `client-cli` 1-hop untuk *lock escrow* → konek WireGuard → browsing nyata lewat VPS → *rolling voucher* tiap 10 MB → disconnect & verifikasi payout + refund sisa dana.

### Fase 2 — Fuji Testnet, Hybrid Post-Quantum PSK & 2-Hop (2–4 Minggu)
- [ ] Deploy L1 ke **Avalanche Fuji Testnet**, hubungkan **ChainKit** (katalog node) & **ICTT Bridge** (`@avalanche-sdk/interchain`).
- [ ] Aktifkan **Hybrid X25519 + ML-KEM-768** + tanda tangan **ML-DSA-65** untuk rotasi **WireGuard PSK** berkala (proteksi HNDL tanpa meninggalkan performa kernel WireGuard).
- [ ] Tambah dukungan **2-Hop Nested WireGuard** (`Client → Entry → Exit`) dengan *quote* plafon per hop terpisah.
- [ ] Aktifkan firewall *egress* anti-abuse dan *health prober* otomatis (latensi, throughput, uptime).

### Fase 3 — 3-Hop, Quill PQ Smart Account & Kesiapan Mainnet
- [ ] Tambah mode **3-Hop (`HIGH_ANONYMITY`)** dengan aturan *ASN/country/operator diversity* dan opsi *cover traffic* (default OFF).
- [ ] Aktifkan dukungan penuh **Avalanche Quill** di `ERC1271Adapter` begitu rilis resmi Subnet-EVM/libevm menyertakan precompile ML-DSA.
- [ ] Audit keamanan smart contract & handshake kriptografi, transisi validator PoA → PoS, serta rilis aplikasi Desktop GUI (Tauri) / Mobile.

---

## 11. Keputusan Desain yang Sudah Dikunci (`v0.3.0`)

1. **Mata Uang Pembayaran Sesi (Dual-Rail):** mendukung **keduanya** — native coin **`DVPN`** (`address(0)`, 18 desimal) **dan** stablecoin **`USDC`** (ERC-20 via bridge ICTT, 6 desimal). `EscrowVault`, `Vouchers`, `Settlement`, dan `RewardsDistributor` memisahkan saldo & invarian konservasi per alamat token.
2. **Bahasa `node-daemon` & `client-cli`:** dibangun dalam **Rust** (`vpn-rs/`, workspace 7 crate) memanfaatkan RustCrypto `ml-kem` (ML-KEM-768 FIPS 203), RustCrypto `ml-dsa` (ML-DSA-65 FIPS 204), `x25519-dalek` + `hkdf`, `k256` + `sha3` (EIP-712 low-S), `num-bigint`, `axum`/`tokio` untuk control plane, `reqwest` untuk JSON-RPC/HTTP, serta integrasi langsung Linux WireGuard (`wg`). Implementasi Go sebelumnya (`vpn-go/`, commit `262abd2`) digantikan setelah port dengan format wire/DTO/EIP-712 yang kompatibel byte-for-byte dan uji interoperabilitas lintas bahasa.
3. **Target Implementasi Penuh:** seluruh fondasi dibangun sekaligus — konfigurasi Avalanche L1 (`chain/`), kontrak Foundry lengkap dengan unit & invariant tests (`contracts/`), serta daemon node + client CLI Rust lengkap dengan unit & test E2E (`vpn-rs/`).
