# Riset arXiv untuk `avax-l1-vpn`

**Tanggal riset:** 2026-12-21
**Metode:** pencarian arXiv API (`export.arxiv.org/api/query`) untuk topik dVPN, VPN privacy/measurement, WireGuard, post-quantum VPN/hybrid key exchange, onion routing/mixnet, traffic analysis, insentif/PoW-Sybil, micropayment bandwidth, dan konsensus Avalanche. Ringkasan di bawah disusun dari **judul + abstrak + metadata arXiv** (bukan review full-text). Sebagian paper 2026 masih **preprint** dan belum tentu peer-reviewed; verifikasi ulang sebelum dikutip sebagai klaim final.

---

## 1. Ringkasan eksekutif

1. **Riset dVPN-native masih sangat tipis di arXiv.** Satu-satunya paper dVPN langsung yang ditemukan adalah **VPN0 (2019)**. Sebagian besar ilmu relevan datang dari Tor/mixnet, keamanan VPN komersial, PQC, dan insentif DePIN — ini peluang riset sekaligus validasi bahwa desain kita tidak bisa mengandalkan klaim tanpa pengukuran sendiri.
2. **Pilihan hybrid `X25519 + ML-KEM-768` untuk merotasi PSK WireGuard sejalan dengan state-of-the-art.** PQP2P (2026) melakukan pertukaran hybrid ML-KEM-768/X25519 tiap **2 menit** untuk mengganti PSK WireGuard, dengan biaya **~0,5 ms CPU dan 2,6 kB per rekey**, dan **fail-closed** saat rekey berhenti. NoisePQC++ (2026) menunjukkan handshake Noise hybrid/PQ layak dipakai dengan overhead kecil.
3. **PQC key exchange lebih mudah dimigrasikan daripada autentikasi; ukuran pesan/fragmentasi lebih menentukan daripada kecepatan algoritma.** Survei 9 protokol (2026) dan eksperimen IKEv2 PQ (2024, 2026) menunjukkan handshake PQ bisa memburuk drastis di link lossy/high-RTT (400–1000× overhead data pada wireless lossy). Desain kita menaruh PQC di **control plane via TCP/HTTP** dan memakai ML-DSA-65 hanya untuk identitas node (bukan per paket) — arah yang tepat, tetapi tetap perlu benchmark di RTT/loss tinggi.
4. **WireGuard cepat tetapi rentan DoS flooding stateless.** Evaluasi 2021 menunjukkan transfer WireGuard mapan bisa dihentikan total dengan **700 Mb/s** serangan pada interface 40 Gb/s (strongSwan 75 Mb/s, OpenVPN 100 Mb/s). Control plane HTTP kita perlu rate-limit/firewall; jangan mengandalkan body limit 1 MiB saja.
5. **Anonymity bukan properti gratis dari multi-hop.** Fingerprinting/klasifikasi VPN (OpenVPN >85% terdeteksi; WireGuard early-flow classification akurasi balanced 0,84–0,93) dan traffic analysis Tor menunjukkan padding biasa tidak cukup melawan passive/global adversary. Constant-rate circuit + chaff menekan WF ke ~5% tetapi butuh **~24 Mbps per arah**. Klaim privasi kita harus jujur: 2–3 hop melindungi dari pengamat satu node, **bukan** global passive adversary; mode cover-traffic/constant-rate harus opt-in dengan biaya jelas.
6. **Exit node dan client rawan bocor/isolasi.** Studi "Bad Neighbors" menemukan mayoritas VPN provider tidak memfilter tujuan internal network; "Invisible Adversaries" menemukan serangan manipulasi sesi via connection tracking di 8/9 provider (19 CVE/CNVD). Di repo ini, template nftables saat ini **belum memblokir RFC1918 (`10/8`, `172.16/12`, `192.168/16`)**, dan config client IPv4-only tidak menangkap IPv6 (`::/0`) sehingga berisiko IPv6 leak.
7. **Ekonomi & insentif:** model DePIN repeated-game (2026) memberi kondisi formal kapan slashing + reputasi cukup menahan pelanggaran (rasio deterrence Γ). MicroCash/micropayment pool menawarkan alternatif voucher kumulatif yang lebih privat/hemat on-chain. Kontrak kita sudah punya stake + slash + dispute, tetapi belum ada reputasi/health-probe dan node selection baru memeriksa duplikasi ASN.
8. **Konsensus Avalanche/Snow punya batas liveness/safety yang perlu dicatat.** Studi Snowball (2024) menunjukkan liveness bisa diganggu dengan ~5,2% stake (n=2000) oleh adversary sederhana, dan safety bisa rusak dengan 25% pada network 3000 node (ekspektasi 265 ronde). Ini analisis keluarga Snow/Avalanche; untuk L1 Subnet-EVM, validator set kecil PoA awal mengandalkan kepercayaan operator — perlu rencana desentralisasi dan asumsi finality yang eksplisit.

---

## 2. Paper kunci per tema

### 2.1 Decentralized VPN & arsitektur VPN
| Paper | Temuan relevan | Implikasi untuk kita |
|---|---|---|
| **VPN0: A Privacy-Preserving Decentralized Virtual Private Network** — [1910.00159](https://arxiv.org/abs/1910.00159) (2019) | dVPN node hanya meneruskan trafik yang "whitelisted" tanpa tahu tujuannya, via attestation TLS + zero-knowledge proof + dynamic chain of VPN tunnels; demo dengan BitTorrent DHT & ProtonVPN. | Mendukung model multi-hop dan pembayaran on-chain, tetapi menunjukkan kebutuhan **kontrol abuse** (whitelist/policy) dan **attestation** yang belum ada di node kita. |
| **Characterizing the VPN Ecosystem in the Wild** — [2302.06566](https://arxiv.org/abs/2302.06566) (2023) | 9,8 juta VPN server ditemukan; banyak rentan/terdeteksi; klasifikasi berbasis port tidak cukup. | Node kita harus transparan soal fingerprint/versi dan tidak mengandalkan "obscurity" port. |
| **Client-side Vulnerabilities in Commercial VPNs** — [1912.04669](https://arxiv.org/abs/1912.04669) (2019) | Cacat konfigurasi client Windows/macOS/Ubuntu bisa melepas enkripsi atau mem-bypass auth gateway. | Audit konfigurasi `wg-quick` yang dihasilkan: DNS, routing, kill-switch, izin file kunci `0600`. |
| **WebRTC IP Address Leaks** — [1709.05395](https://arxiv.org/abs/1709.05395) (2017) | WebRTC bisa membocorkan IP asli di luar tunnel. | Client desktop/mobile harus punya kebijakan leak protection; CLI harus mendokumentasikan IPv6/DNS leak. |
| **ShieldShare** — [2605.01569](https://arxiv.org/abs/2605.01569) (2026) | Hotspot Android berbasis proxy + VPN dengan **per-user traffic accounting** tanpa root. | Relevan untuk fitur metering multi-user/mobile; kita sudah punya metering `wg show dump` di node. |

### 2.2 Post-quantum VPN, hybrid handshake, dan rekeying
| Paper | Temuan relevan | Implikasi untuk kita |
|---|---|---|
| **Removing the Last Trusted Server: Self-Hosted VPNs with Live Post-Quantum Rekeying Through NATs (PQP2P)** — [2612.18453](https://arxiv.org/abs/2612.18453) (2026) | WireGuard tanpa server koordinasi; PSK diganti tiap **2 menit** via hybrid **ML-KEM-768/X25519** di socket yang sama; fail-closed saat rekey berhenti; biaya **0,5 ms CPU + 2,6 kB/rekey**; NAT traversal. | Arsitektur rekey kita (X25519+ML-KEM-768 → HKDF → PSK WireGuard) hampir identik. **Gap kita:** `rekey_hop` baru API/manual; belum ada scheduler periodik & fail-closed. |
| **NoisePQC++** — [2608.00954](https://arxiv.org/abs/2608.00954) (2026) | Implementasi Noise dengan ML-KEM + hybrid ECDH, 57 pola klasik, 13 PQ + hybrid; overhead minimal di kondisi normal. | Validasi bahwa pendekatan PSK hybrid di atas WireGuard/Noise realistis; bisa dipertimbangkan sebagai opsi mengganti Noise IKpsk2 secara native di masa depan (bukan sekarang, karena WireGuard kernel dipakai). |
| **Study of Post Quantum status of Widely Used Protocols** — [2603.28728](https://arxiv.org/abs/2603.28728) (2026) | 9 protokol; key exchange lebih mudah dari autentikasi; ukuran pesan/fragmentasi dominan; TLS/Signal memimpin, IPsec/SSH belum adopsi luas. | Strategi kita benar: PQ key exchange (PSK rekey) + ML-DSA-65 untuk identitas node di control plane; jangan per-packet PQ signature. |
| **Assessing the Viability of Quantum-Resistant IKEv2...** — [2411.15936](https://arxiv.org/abs/2411.15936) (2024) | Bottleneck handshake QRC pada RTT tinggi/loss; **400–1000× data overhead** di wireless lossy. | Perlu benchmark control plane kita (JSON + base64 ML-DSA 3,3 kB / ML-KEM ct 1,1 kB) pada RTT/loss; pertimbangkan kompresi/QUIC/retry cerdas. |
| **Embedding Large PQC KEMs in IKEv2** — [2610.32356](https://arxiv.org/abs/2610.32356) (2026) | 126.500 handshake dalam 1296 konfigurasi; tidak ada mekanisme yang sepenuhnya menutupi ukuran kunci; ML-KEM/FrodoKEM bisa via ekstensi standar atau QUIKE-composite. | Handshake kita lewat HTTP/TCP tidak punya batas fragmen IKEv2, tetapi tetap bisa terhambat di loss tinggi; rekey di koneksi persisten membantu. |
| **Hybrid Quantum Security for IPsec** — [2507.09288](https://arxiv.org/abs/2507.09288) (2025) | Perbandingan strategi hybrid QKD-PQC sekuensial vs paralel; paralel menghindari penalti latensi multiplikatif. | Prinsip "paralel hybrid" (X25519 ∥ ML-KEM) sudah kita pakai; jangan beralih ke sequential. |

### 2.3 WireGuard performance & keamanan operasional
| Paper | Temuan relevan | Implikasi untuk kita |
|---|---|---|
| **Lightweight Security for Private Networks: Real-World Evaluation of WireGuard** — [2512.10135](https://arxiv.org/abs/2512.10135) (2025) | Evaluasi pabrik 5G O-RAN; WireGuard punya overhead throughput/latency/CPU minimal, sebanding IPsec, konfigurasi jauh lebih sederhana. | Pilihan kernel WireGuard + PSK rotation sudah tepat untuk data plane. |
| **Wireguard: An Efficient Solution for Securing IoT...** — [2402.02093](https://arxiv.org/abs/2402.02093) (2024) | WireGuard kompetitif untuk perangkat lemah. | Mendukung target client mobile/edge ringan via Rust core. |
| **Evaluating Susceptibility of VPN Implementations to DoS Attacks** — [2110.00407](https://arxiv.org/abs/2110.00407) (2021) | Flooding stateless dapat memblokir total koneksi WireGuard mapan dengan **700 Mb/s** (interface 40 Gb/s); strongSwan 75 Mb/s; OpenVPN 100 Mb/s; bug concurrency. | Tambahkan rate-limiting / SYN cookies / firewall di control plane & UDP; audit ketahanan DoS daemon Rust dan `/v1/*`. |
| **Invisible Adversaries: Session Manipulation Attacks on VPNs** — [2604.04099](https://arxiv.org/abs/2604.04099) (2026) | Tiga serangan manipulasi sesi via connection tracking server VPN; 5 framework, 9 provider; 8/9 rentan; 19 CVE/CNVD; bisa DoS, hijack TCP, inject DNS. | Exit node perlu isolasi conntrack/per-client, blokir akses ke jaringan internal, validasi transisi state; hindari NAT longgar antar client. |
| **Bad Neighbors: On Understanding VPN Provider Networks** — [2410.08737](https://arxiv.org/abs/2410.08737) (2024) | Mayoritas provider tidak memfilter tujuan internal network (RFC1918/link-local) → risiko eksposur internal/klien lain. | **Action item konkret:** ruleset nftables kita belum memblokir `10/8`, `172.16/12`, `192.168/16`, `100.64/10`. Tambahkan sebelum produksi. |

### 2.4 Traffic analysis, fingerprinting, anonymity
| Paper | Temuan relevan | Implikasi untuk kita |
|---|---|---|
| **OpenVPN is Open to VPN Fingerprinting** — [2403.03998](https://arxiv.org/abs/2403.03998) (2024) | >85% flow OpenVPN teridentifikasi; 34/41 konfigurasi obfuscated tetap terdeteksi. | WireGuard bukan solusi anti-censorship; siapkan mode obfuscation hanya jika target ancaman mencakup DPI. |
| **Efficacy of Full-Packet Encryption in Mitigating Protocol Detection** — [2412.17352](https://arxiv.org/abs/2412.17352) (2024) | Protokol evasive full-packet-encryption tetap terdeteksi ML classifier dalam traffic campuran. | Jangan klaim "tidak bisa diblokir". |
| **Matched-View Cross-Domain Evaluation of WireGuard VPN Traffic Classification** — [2608.30000](https://arxiv.org/abs/2608.30000) (2026) | Klasifikasi trafik WireGuard early-flow; tree ensembles balanced accuracy 0,84–0,93 dengan FlowFeatures; CNN1D transfer terkuat. | Trafik WireGuard tetap membocorkan pola aplikasi; multi-hop tidak menghilangkan fingerprint tujuan akhir. |
| **A Comprehensive Survey of Website Fingerprinting Attacks and Defenses in Tor** — [2510.11804](https://arxiv.org/abs/2510.11804) (2025) | Survei dataset, attack model, defense; trade-off privacy/usability/performa. | Rujukan untuk threat model dan opsi defense kita. |
| **Application-Independent Circuits Protection Against Website Fingerprinting** — [2612.15765](https://arxiv.org/abs/2612.15765) (2025/2026) | Shaping biasa hanya turunkan akurasi 93,2%→85,8%; circuit fixed-size/fixed-rate + chaff → **5,0%** (random baseline) pada 20 website, biaya **24 Mbps per arah**. | Mode "cover traffic/constant-rate" harus opt-in dan diukur biayanya; jangan default. |
| **You get PADDING, everybody gets PADDING!** — [2203.07806](https://arxiv.org/abs/2203.07806) | Padding network-layer tidak melindungi dari powerful adversary, bahkan terbatas. | Padding saja bukan solusi; butuh shaping constant-rate atau terima batasan. |
| **DeTorrent** — [2302.02012](https://arxiv.org/abs/2302.02012) (2023) | Defense padding-only berbasis adversarial NN mengurangi akurasi WF closed-world 61,5%. | Alternatif lebih murah dari constant-rate jika hanya butuh mitigasi parsial. |
| **The Loopix Anonymity System** — [1703.00536](https://arxiv.org/abs/1703.00536) (2017) | Mix network latency rendah dengan cover traffic + Poisson mixing + loop monitoring. | Konsep cover traffic/loop probe bisa diadaptasi untuk health check node. |
| **Are we collaborative yet? Mixnet Latency Usability** — [2601.17845](https://arxiv.org/abs/2601.17845) (2026) | Delay rata-rata 1 s & 4 s masih usable; 7 s mulai sulit; 10 s merusak UX. | Mendukung pilihan kita: nested WireGuard low-latency, bukan mixnet untuk mode default. |
| **Outfox: a Packet Format for a Layered Mixnet** — [2412.19937](https://arxiv.org/abs/2412.19937) (2024) | Varian Sphinx PQ dengan fixed-length routes; UC-secure, biaya lebih rendah. | Referensi jika suatu saat ingin mode PQ per-hop packet (bukan arsitektur default kita). |
| **Echomix** — [2501.02933](https://arxiv.org/abs/2501.02933) (2025) | Sistem anonimitas kuat, tahan global adversary, hybrid post-quantum nested packet encryption. | Benchmark ambisi "strong anonymity"; jauh lebih mahal dari WireGuard PSK. |
| **Onion-Routed Multi-Circuit Key Establishment for Quantum-Resilient Sessions** — [2605.21349](https://arxiv.org/abs/2605.21349) (2026) | Key establishment via banyak fragmen circuit Tor; latensi 13–20 s rata-rata (88% delay Tor). | Tidak cocok untuk default low-latency VPN; berguna untuk perbandingan mode high-anonymity. |

### 2.5 Pembayaran, voucher, privasi, insentif, Sybil
| Paper | Temuan relevan | Implikasi untuk kita |
|---|---|---|
| **Off-Chain Micropayment Pool for High-Throughput Bandwidth Sharing Rewards** — [2103.02160](https://arxiv.org/abs/2103.02160) (2021) | Layer-2 micropayment pool untuk reward bandwidth; lebih cocok daripada payment channel biasa. | Bandingkan desain voucher kumulatif + `submitBatch` dengan pool off-chain untuk sesi mikro/volume tinggi. |
| **MicroCash: Practical Concurrent Processing of Micropayments** — [1911.08520](https://arxiv.org/abs/1911.08520) (2019) | Probabilistic micropayments concurrent dengan satu escrow; ribuan tiket/detik (1,7–4,2× skema sekuensial); hemat biaya/data ~50%. | Alternatif jika `submitBatch` on-chain per 64 klaim terlalu mahal/berat; voucher kita sekarang deterministik kumulatif. |
| **Counting Down Thunder: Timing Attacks on Privacy in Payment Channel Networks** — [2006.12143](https://arxiv.org/abs/2006.12143) (2020) | Adversary on-path bisa infer endpoint pembayaran dari timing pesan negosiasi HTLC. | Pola submit/batch dan waktu voucher kita juga bisa membocorkan korelasi pembayaran; pertimbangkan delay/jitter & agregasi. |
| **An Evaluation of Cryptocurrency Payment Channel Networks and Their Privacy Implications** — [2102.02659](https://arxiv.org/abs/2102.02659) (2021) & **An Empirical Analysis of Privacy in the Lightning Network** — [2003.12470](https://arxiv.org/abs/2003.12470) (2020) | Informasi publik PCN bisa membocorkan saldo, pengirim/penerima. | Escrow on-chain mengungkap payer, providers, cap, waktu; pertimbangkan relayer/blind voucher/stealth payout (sudah disebut di ARCHITECTURE Phase 3). |
| **A Repeated-Game Framework for Incentives in Decentralized Infrastructure Protocols** — [2608.12576](https://arxiv.org/abs/2608.12576) (2026) | Kondisi formal DePIN: compliance incentive-compatible jika slashing langsung + kerugian reputasi terdiskonto ≥ rasio deterrence Γ di tiap tier. | Kalibrasi `MIN_PROVIDER_STAKE`, `slashAmount`, dan sistem reputasi/probation secara kuantitatif; jangan hanya mengandalkan stake minimal. |
| **Fair Incentivization of Bandwidth Sharing in Decentralized Storage Networks** — [2208.07067](https://arxiv.org/abs/2208.07067) (2022) | Simulasi insentif bandwidth Swarm; Gini fairness. | Ukur distribusi reward/earning antar operator untuk menghindari winner-take-all. |
| **Incentive Schemes for Mobile P2P Systems and Free Riding Problem: A Survey** — [1606.07785](https://arxiv.org/abs/1606.07785) (2016) | Free-riding problem pada P2P. | Model "client membayar sesi" kita menghindari free-riding klasik, tetapi node kosong/tidak meneruskan trafik tetap perlu health probe/slashing. |
| **A Sybil-Resistant and Decentralized Market Place** — [2201.10407](https://arxiv.org/abs/2201.10407) (2022) & **A Review of Techniques to Mitigate Sybil Attacks** — [1207.2617](https://arxiv.org/abs/1207.2617) (2012) | Self-sovereign identity / beragam mitigasi Sybil. | Stake + `payoutOf` belum cukup; operator bisa bikin banyak alamat. Perlu pembatasan identitas/operator, skor reputasi, dan verifikasi independen.
| **Decentralized Reliability Estimation for Low Latency Mixnets** — [2406.06760](https://arxiv.org/abs/2406.06760) (2024) | VRF-based measurement packets tak bisa dibedakan dari traffic normal; reliabilitas node/edge diukur tanpa menambah latency. | Ide untuk health-probe/reputasi provider kita yang saat ini belum ada; bisa diadaptasi dengan probe acak bertanda tangan.

### 2.6 Konsensus Avalanche / L1
| Paper | Temuan relevan | Implikasi untuk kita |
|---|---|---|
| **When is Spring coming? A Security Analysis of Avalanche Consensus** — [2210.03423](https://arxiv.org/abs/2210.03423) (2022) | Formalisasi pseudocode Avalanche; analisis properti formal. | Dasar asumsi finality/liveness L1; jangan anggap finality instan tanpa syarat. |
| **Quantifying Liveness and Safety of Avalanche's Snowball** — [2409.02217](https://arxiv.org/abs/2409.02217) (2024) | Simulasi Rust; adversary ~5,2% stake (n=2000) bisa ganggu liveness (2,8% dengan info tambahan); safety rusak pada 25% stake network 3000 dalam ~265 ronde. | Validator set kecil/PoA butuh kepercayaan ekstra; rencanakan set validator cukup besar & terdistribusi sebelum mainnet. |
| **Frosty: strong liveness for Snow family** — [2404.14250](https://arxiv.org/abs/2404.14250) (2024) | Perbaikan liveness Snowman; mengurangi serangan liveness pada skenario tertentu. | Pantau upgrade AvalancheGo/Snowman yang mengadopsi perbaikan ini. |
| **Snowman for partial synchrony** — [2501.15904](https://arxiv.org/abs/2501.15904) (2025) | Modifikasi Snowman untuk konsistensi di partial synchrony dan sampling asinkron lokal. | Relevan untuk asumsi keamanan L1 produksi. |

---

## 3. Rekomendasi konkret untuk `avax-l1-vpn`

Prioritas berdasarkan dampak keamanan/kejujuran klaim:

### P0 — Keamanan & leak (sebelum produksi)
1. **Blokir RFC1918 di exit firewall.** Ruleset `dvpn-firewall` saat ini baru memblokir `169.254.0.0/16` dan `127.0.0.0/8`; tambahkan `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, serta multicast/broadcast, dan blokir akses klien ke alamat control-plane node. (Bad Neighbors 2410.08737)
2. **Isolasi client & conntrack.** Terapkan aturan nftables per-client/forward ketat, matikan helper conntrack yang tidak perlu, tolak spoofing, test serangan session manipulation. Waspadai kelas serangan Invisible Adversaries 2604.04099.
3. **Leak protection di client.** Config IPv4-only saat ini `AllowedIPs = 0.0.0.0/0` → tambahkan `::/0` (dengan IPv6 blackhole/tunnel) atau dokumentasikan disable IPv6; pastikan DNS hanya di hop inner (sudah); pertimbangkan kill-switch; audit `wg-quick` seperti temuan 1912.04669/1709.05395.
4. **Rate limit & proteksi DoS control plane/UDP.** Tambah per-IP rate limit, connection limit, dan reverse proxy; audit ketahanan terhadap flooding (2110.00407). Jangan expose `/v1/batches` tanpa auth.

### P1 — Post-quantum lifecycle & privasi
5. **Rekey otomatis + fail-closed.** Tambahkan scheduler rekey periodik (misal tiap 2–5 menit seperti PQP2P 2612.18453) dengan batas umur PSK; tolak trafik bila rekey gagal. Saat ini `rekey_hop` hanya manual/API.
6. **Benchmark handshake/rekey di loss & RTT tinggi.** Ukur ukuran payload nyata (ML-KEM ct ~1,1 kB, ML-DSA pub 1,95 kB + sig 3,3 kB) pada control plane; pertimbangkan kompresi/HTTP2/QUIC atau retry policy (pelajaran 2411.15936, 2610.32356).
7. **Verifikasi formal & pengujian protokol.** Modelkan handshake transcript, HKDF, binding `pq_identity_hash`, epoch/replay, dan downgrade protection (ProVerif/Tamarin) sebelum audit. Bandingkan dengan NoisePQC++ 2608.00954/PQP2P.
8. **Kebijakan privasi pembayaran.** Kurangi korelasi on-chain payer↔provider↔session: relayer/blind voucher, payout ke alamat baru, jitter waktu `submitBatch`, agregasi lebih besar/probabilistic micropayment pool; evaluasi terhadap analisis privasi PCN (2003.12470, 2102.02659, 2006.12143).

### P1 — Insentif, reputasi, dan diversity
9. **Health probe + reputasi provider.** Tambahkan pengukuran reliabilitas (ide VRF probe 2406.06760) dan tier reputasi/probation; kalibrasi `MIN_PROVIDER_STAKE` vs `slashAmount` dengan kerangka deterrence 2608.12576.
10. **Diversity node selection.** Saat ini client hanya mengecek duplikat ASN. Tambahkan operator, negara, hoster/prefix IP, dan verifikasi independen (node bisa berbohong soal ASN/negara); pertimbangkan aturan like Tor trust-aware path selection. (2410.08737, 2605.30692)
11. **Kurangi risiko Sybil.** Stake saja tidak cukup; pertimbangkan reputasi berbasis stake+umur+keberhasilan sesi, pembatasan pendaftaran per operator, atau identity attestation (2201.10407, 1207.2617).

### P2 — Fitur & riset lanjutan
12. **Mode privasi opt-in.** Cover traffic/constant-rate circuit atau padding-only defense (2612.15765, 2302.02012) dengan pengukuran biaya (24 Mbps/arah untuk circuit penuh). Jangan klaim anonimitas global pada mode default.
13. **Kepatuhan/anti-abuse ala VPN0.** Whitelist/kebijakan exit node dengan attestation/ZK-proof (1910.00159) atau minimal policy engine + logging minimal; jangan log trafik (sudah RAM-only).
14. **Konsensus L1.** Rencanakan desentralisasi validator (bukan hanya 3–5 PoA) dan pantau literatur Snow/Avalanche (2409.02217, 2404.14250, 2501.15904); evaluasi parameter dispute window terhadap asumsi finality.

---

## 4. Gap riset & peluang publikasi

Dari pencarian arXiv, **belum ada paper yang menggabungkan**: (a) VPN multi-hop berbasis WireGuard dengan PQ PSK rekey hybrid, (b) settlement voucher/escrow di Avalanche L1 (ACP-77/99) dengan dual-rail DVPN/USDC, (c) bukti empiris biaya rekey + settlement + ketahanan abuse. Peluang riset:
- Pengukuran end-to-end biaya handshake/rekey/settlement dVPN L1 di Fuji/mainnet, termasuk pengaruh ukuran ML-DSA-65/ML-KEM-768 pada RTT/loss.
- Perbandingan voucher kumulatif batch-64 vs micropayment pool/probabilistic tickets untuk privasi dan biaya.
- Integrasi verifiable reliability estimation (VRF probe) dengan registry/slashing dan pengukuran dampak pada Sybil/free-riding.
- Studi traffic analysis khusus multi-hop WireGuard dengan PSK rotation + evaluasi defense opt-in.

---

## 5. Catatan keterbatasan riset ini

- Pencarian dilakukan via arXiv API pada 2026-12-21; pencarian teks arXiv tidak sempurna untuk sinonim ("dVPN", "decentralized VPN", "sovereign VPN") dan tidak mencakup paper non-arXiv (USENIX/NDSS/CCS/IEEE).
- Analisis di atas berbasis abstrak/metadata; angka dan klaim perlu diverifikasi di full text sebelum dijadikan dasar desain final.
- Paper bertanggal 2026 adalah preprint terbaru dan bisa berubah.
