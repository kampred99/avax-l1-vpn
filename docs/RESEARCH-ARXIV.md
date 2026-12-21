# arXiv Research Notes for `avax-l1-vpn`

**Research date:** 2026-12-21
**Method:** arXiv API (`export.arxiv.org/api/query`) queries for dVPN, VPN privacy/measurement, WireGuard, post-quantum VPN/hybrid key exchange, onion routing/mixnets, traffic analysis, incentives/Sybil, bandwidth micropayments, and Avalanche consensus. Summaries are based on **titles + abstracts + metadata** (not a full-text review). Some 2026 papers are **preprints** and may not be peer-reviewed; verify before citing as final claims.

---

## 1. Executive Summary

1. **dVPN-native research is still sparse on arXiv.** The only directly relevant dVPN paper found is **VPN0 (2019)**. Most relevant knowledge comes from Tor/mixnets, commercial VPN security, PQC, and DePIN incentives — both a research opportunity and a reminder that our design needs its own measurements.
2. **Hybrid `X25519 + ML-KEM-768` PSK rotation matches state of the art.** PQP2P (2026) rotates the WireGuard PSK every **2 minutes** via hybrid ML-KEM-768/X25519 at **~0.5 ms CPU and 2.6 kB per rekey**, and **fails closed** if rekey stops. NoisePQC++ (2026) shows hybrid/PQ Noise handshakes are practical with low overhead.
3. **PQC key exchange is easier to migrate than authentication; message size/fragmentation matters more than raw algorithm speed.** A 9-protocol survey (2026) and IKEv2 PQ experiments (2024, 2026) show PQ handshakes can degrade sharply on lossy/high-RTT links (400–1000× data overhead on lossy wireless). Our design places PQC in the **control plane over TCP/HTTP** and uses ML-DSA-65 only for node identity (not per packet) — the right direction, but still needs benchmarking under high RTT/loss.
4. **WireGuard is fast but susceptible to stateless flooding DoS.** A 2021 evaluation showed established WireGuard transfers can be fully denied with **700 Mb/s** of attack traffic on a 40 Gb/s interface (strongSwan 75 Mb/s, OpenVPN 100 Mb/s). Our HTTP control plane needs rate limiting/firewalling; a 1 MiB body limit alone is not enough.
5. **Anonymity is not free from multi-hop.** VPN fingerprinting/classification (OpenVPN >85% detected; WireGuard early-flow classification balanced accuracy 0.84–0.93) and Tor traffic analysis show plain padding is insufficient against passive/global adversaries. Constant-rate circuits + chaff reduce WF to ~5% but cost **~24 Mbps per direction**. Privacy claims must stay honest: 2–3 hops protect against a single-node observer, **not** a global passive adversary; cover-traffic/constant-rate must be opt-in with explicit cost.
6. **Exit nodes and clients leak/isolate easily.** "Bad Neighbors" found most VPN providers do not filter internal network destinations; "Invisible Adversaries" found session manipulation attacks via connection tracking in 8/9 providers (19 CVEs/CNVDs). Our earlier template was **missing RFC1918 blocks** (`10/8`, `172.16/12`, `192.168/16`) — now fixed — and IPv4-only client profiles could leak IPv6 (now dual-stack `::/0`).
7. **Economics & incentives:** DePIN repeated-game modeling (2026) gives formal conditions for slashing + reputation (deterrence ratio Γ). MicroCash/micropayment pools offer alternatives to cumulative vouchers that are more private/cheaper on-chain. Our contracts have stake + slash + dispute plus a new quorum-attestor `ProviderReputation`, but no full VRF reputation yet; node selection now checks ASN, operator, and IPv4 `/24` diversity.
8. **Avalanche/Snow consensus has documented liveness/safety limits.** Snowball studies (2024) show liveness can be disrupted with ~5.2% stake (n=2000) by a simple adversary (2.8% with extra info), and safety can break with 25% on a 3000-node network (expected 265 rounds). These analyze the Snow/Avalanche family; small initial PoA L1 validator sets rely on operator trust and need an explicit decentralization plan and finality assumptions.

---

## 2. Key Papers by Theme

### 2.1 Decentralized VPN & VPN architecture
| Paper | Relevant finding | Implication for us |
|---|---|---|
| **VPN0: A Privacy-Preserving Decentralized Virtual Private Network** — [1910.00159](https://arxiv.org/abs/1910.00159) (2019) | dVPN node only forwards "whitelisted" traffic without knowing destinations via TLS attestation + zero-knowledge proof + dynamic chain of VPN tunnels; demo with BitTorrent DHT & ProtonVPN. | Supports multi-hop and on-chain payment, but highlights **abuse control** and **attestation** missing from nodes. |
| **Characterizing the VPN Ecosystem in the Wild** — [2302.06566](https://arxiv.org/abs/2302.06566) (2023) | 9.8M VPN servers found; many vulnerable/detectable; port-based classification insufficient. | Node software should be transparent about fingerprint/version and not rely on port obscurity. |
| **Client-side Vulnerabilities in Commercial VPNs** — [1912.04669](https://arxiv.org/abs/1912.04669) (2019) | Client configuration flaws on Windows/macOS/Ubuntu can strip encryption or bypass gateway auth. | Audit generated `wg-quick` configs: DNS, routing, kill-switch, `0600` key permissions. |
| **WebRTC IP Address Leaks** — [1709.05395](https://arxiv.org/abs/1709.05395) (2017) | WebRTC can leak real IP outside tunnel. | Desktop/mobile clients need leak protection; CLI must document IPv6/DNS leaks. |
| **ShieldShare** — [2605.01569](https://arxiv.org/abs/2605.01569) (2026) | Proxy-based Android hotspot + VPN with per-user traffic accounting, no root. | Relevant for multi-user/mobile metering; our node already meters via `wg show dump`. |

### 2.2 Post-quantum VPN, hybrid handshake, rekeying
| Paper | Relevant finding | Implication for us |
|---|---|---|
| **Removing the Last Trusted Server: Self-Hosted VPNs with Live Post-Quantum Rekeying Through NATs (PQP2P)** — [2612.18453](https://arxiv.org/abs/2612.18453) (2026) | WireGuard without coordination server; PSK replaced every **2 minutes** via hybrid **ML-KEM-768/X25519** in the same socket; fail-closed when rekey stops; cost **0.5 ms CPU + 2.6 kB/rekey**; NAT traversal. | Our rekey architecture (X25519+ML-KEM-768 → HKDF → WireGuard PSK) is almost identical. **Gap:** `rekey_hop` was manual; node now enforces fail-closed PSK age (`--max-psk-age`), but a long-running client auto-rekey loop is still library-level. |
| **NoisePQC++** — [2608.00954](https://arxiv.org/abs/2608.00954) (2026) | Noise with ML-KEM + hybrid ECDH, 57 classical patterns, 13 PQ + hybrid; minimal overhead under normal conditions. | Validates hybrid PSK over WireGuard/Noise; potential future option for native Noise IKpsk2 replacement (not now, since kernel WireGuard is used). |
| **Study of Post Quantum status of Widely Used Protocols** — [2603.28728](https://arxiv.org/abs/2603.28728) (2026) | 9 protocols; key exchange easier than auth; message size/fragmentation dominates; TLS/Signal lead, IPsec/SSH lag. | Our strategy is right: PQ key exchange (PSK rekey) + ML-DSA-65 node identity in control plane; no per-packet PQ signature. |
| **Assessing the Viability of Quantum-Resistant IKEv2...** — [2411.15936](https://arxiv.org/abs/2411.15936) (2024) | QRC handshake bottlenecks under high RTT/loss; **400–1000× data overhead** on lossy wireless. | Benchmark our control plane (JSON + base64 ML-DSA 3.3 kB / ML-KEM ct 1.1 kB) under RTT/loss; consider compression/QUIC/smart retry. |
| **Embedding Large PQC KEMs in IKEv2** — [2610.32356](https://arxiv.org/abs/2610.32356) (2026) | 126,500 handshakes across 1296 configurations; no mechanism fully hides key size; ML-KEM/FrodoKEM viable via standard extensions or QUIKE-composite. | HTTP/TCP control plane avoids IKEv2 fragmentation limits, but still suffers under high loss; persistent rekey connection helps. |
| **Hybrid Quantum Security for IPsec** — [2507.09288](https://arxiv.org/abs/2507.09288) (2025) | Sequential vs parallel hybrid QKD-PQC; parallel avoids multiplicative latency penalties. | Parallel hybrid (X25519 ∥ ML-KEM) already used; don't switch to sequential. |

### 2.3 WireGuard performance & operational security
| Paper | Relevant finding | Implication for us |
|---|---|---|
| **Lightweight Security for Private Networks: Real-World Evaluation of WireGuard** — [2512.10135](https://arxiv.org/abs/2512.10135) (2025) | Industrial 5G O-RAN evaluation; WireGuard has minimal throughput/latency/CPU overhead, comparable to IPsec, far simpler config. | Kernel WireGuard + PSK rotation is the right data-plane choice. |
| **Wireguard: An Efficient Solution for Securing IoT...** — [2402.02093](https://arxiv.org/abs/2402.02093) (2024) | WireGuard competitive for constrained devices. | Supports lightweight mobile/edge targets via Rust core. |
| **Evaluating Susceptibility of VPN Implementations to DoS Attacks** — [2110.00407](https://arxiv.org/abs/2110.00407) (2021) | Stateless flooding can fully deny established WireGuard with **700 Mb/s** (40 Gb/s iface); strongSwan 75 Mb/s; OpenVPN 100 Mb/s; concurrency bugs. | Add rate limiting/SYN cookies/firewall on control plane & UDP; audit Rust daemon and `/v1/*` DoS resilience. |
| **Invisible Adversaries: Session Manipulation Attacks on VPNs** — [2604.04099](https://arxiv.org/abs/2604.04099) (2026) | Three session manipulations via VPN server connection tracking; 5 frameworks, 9 providers; 8/9 vulnerable; 19 CVE/CNVD; DoS, TCP hijack, DNS injection. | Exit node needs per-client/conntrack isolation, block internal networks, validate state transitions; avoid loose NAT between clients. |
| **Bad Neighbors: On Understanding VPN Provider Networks** — [2410.08737](https://arxiv.org/abs/2410.08737) (2024) | Most providers do not filter internal network destinations (RFC1918/link-local) → internal/client exposure risk. | **Concrete action:** our nftables template initially missed `10/8`, `172.16/12`, `192.168/16`, `100.64/10` — fixed, plus client-to-client drop and control-port block. |

### 2.4 Traffic analysis, fingerprinting, anonymity
| Paper | Relevant finding | Implication for us |
|---|---|---|
| **OpenVPN is Open to VPN Fingerprinting** — [2403.03998](https://arxiv.org/abs/2403.03998) (2024) | >85% of OpenVPN flows identified; 34/41 obfuscated configs still detected. | WireGuard is not an anti-censorship solution; obfuscation mode only if threat model includes DPI. |
| **Efficacy of Full-Packet Encryption in Mitigating Protocol Detection** — [2412.17352](https://arxiv.org/abs/2412.17352) (2024) | Full-packet-encryption evasion protocols still detected by ML classifiers in mixed traffic. | Never claim "unblockable". |
| **Matched-View Cross-Domain Evaluation of WireGuard VPN Traffic Classification** — [2608.30000](https://arxiv.org/abs/2608.30000) (2026) | WireGuard early-flow classification; tree ensembles balanced accuracy 0.84–0.93 with FlowFeatures; CNN1D strongest transfer. | WireGuard traffic still leaks application patterns; multi-hop does not hide final destination fingerprint. |
| **A Comprehensive Survey of Website Fingerprinting Attacks and Defenses in Tor** — [2510.11804](https://arxiv.org/abs/2510.11804) (2025) | Survey of datasets, attack models, defenses; privacy/usability/performance tradeoffs. | Reference for threat model and defense options. |
| **Application-Independent Circuits Protection Against Website Fingerprinting** — [2612.15765](https://arxiv.org/abs/2612.15765) (2025/2026) | Ordinary shaping only drops accuracy 93.2%→85.8%; fixed-size/fixed-rate circuit + chaff → **5.0%** (random baseline) across 20 websites, cost **24 Mbps per direction**. | Cover-traffic/constant-rate must be opt-in and costed; not default. |
| **You get PADDING, everybody gets PADDING!** — [2203.07806](https://arxiv.org/abs/2203.07806) | Network-layer padding doesn't protect against powerful adversaries or even constrained ones. | Padding alone isn't a solution; need constant-rate shaping or accept limits. |
| **DeTorrent** — [2302.02012](https://arxiv.org/abs/2302.02012) (2023) | Adversarial NN padding-only defense reduces closed-world WF accuracy by 61.5%. | Cheaper alternative to constant-rate if partial mitigation suffices. |
| **The Loopix Anonymity System** — [1703.00536](https://arxiv.org/abs/1703.00536) (2017) | Low-latency mixnet with cover traffic + Poisson mixing + loop monitoring. | Cover traffic/loop probe concepts adaptable for node health checks. |
| **Are we collaborative yet? Mixnet Latency Usability** — [2601.17845](https://arxiv.org/abs/2601.17845) (2026) | Mean delays 1 s & 4 s usable; 7 s starts to hurt; 10 s breaks UX. | Supports our default: low-latency nested WireGuard, not a mixnet. |
| **Outfox: a Packet Format for a Layered Mixnet** — [2412.19937](https://arxiv.org/abs/2412.19937) (2024) | PQ Sphinx variant with fixed-length routes; UC-secure, lower cost. | Reference if a per-hop PQ packet mode is ever wanted (not our default). |
| **Echomix** — [2501.02933](https://arxiv.org/abs/2501.02933) (2025) | Strong anonymity system resistant to global adversaries, hybrid post-quantum nested packet encryption. | Benchmark for "strong anonymity"; far more expensive than WireGuard PSK. |
| **Onion-Routed Multi-Circuit Key Establishment for Quantum-Resilient Sessions** — [2605.21349](https://arxiv.org/abs/2605.21349) (2026) | Key establishment via multiple Tor circuit fragments; latency 13–20 s average (88% Tor delay). | Unsuitable for default low-latency VPN; useful for high-anonymity mode comparison. |

### 2.5 Payments, vouchers, privacy, incentives, Sybil
| Paper | Relevant finding | Implication for us |
|---|---|---|
| **Off-Chain Micropayment Pool for High-Throughput Bandwidth Sharing Rewards** — [2103.02160](https://arxiv.org/abs/2103.02160) (2021) | Layer-2 micropayment pool for bandwidth rewards; better fit than classic payment channels. | Compare cumulative vouchers + `submitBatch` against off-chain pools for high-volume micro sessions. |
| **MicroCash: Practical Concurrent Processing of Micropayments** — [1911.08520](https://arxiv.org/abs/1911.08520) (2019) | Concurrent probabilistic micropayments with one escrow; thousands of tickets/s (1.7–4.2× sequential); ~50% fee/data savings. | Alternative if on-chain batch per 64 claims is too costly; our vouchers are deterministic cumulative. |
| **Counting Down Thunder: Timing Attacks on Privacy in Payment Channel Networks** — [2006.12143](https://arxiv.org/abs/2006.12143) (2020) | On-path adversary can infer payment endpoints from HTLC negotiation timing. | Our batch submit timing/amounts can also leak correlation; `settle --jitter-ms` and aggregation help; relayer still roadmap. |
| **An Evaluation of Cryptocurrency Payment Channel Networks and Their Privacy Implications** — [2102.02659](https://arxiv.org/abs/2102.02659) (2021) & **An Empirical Analysis of Privacy in the Lightning Network** — [2003.12470](https://arxiv.org/abs/2003.12470) (2020) | Public PCN information leaks balances, senders/receivers. | On-chain escrow reveals payer, providers, caps, timing; consider relayer/blind vouchers/stealth payouts (Phase 3). |
| **A Repeated-Game Framework for Incentives in Decentralized Infrastructure Protocols** — [2608.12576](https://arxiv.org/abs/2608.12576) (2026) | DePIN formal condition: compliance incentive-compatible if immediate slashing + discounted reputation loss ≥ deterrence ratio Γ at every tier. | Calibrate `MIN_PROVIDER_STAKE`, `slashAmount`, and reputation/probation quantitatively; don't rely on minimum stake alone. |
| **Fair Incentivization of Bandwidth Sharing in Decentralized Storage Networks** — [2208.07067](https://arxiv.org/abs/2208.07067) (2022) | Swarm bandwidth incentive simulations; Gini fairness. | Measure reward/earning distribution across operators to avoid winner-take-all. |
| **Incentive Schemes for Mobile P2P Systems and Free Riding Problem: A Survey** — [1606.07785](https://arxiv.org/abs/1606.07785) (2016) | Free-riding problem in P2P. | Our per-session client-paid model avoids classic free-riding, but empty/non-forwarding nodes still need health probes/slashing. |
| **A Sybil-Resistant and Decentralized Market Place** — [2201.10407](https://arxiv.org/abs/2201.10407) (2022) & **A Review of Techniques to Mitigate Sybil Attacks** — [1207.2617](https://arxiv.org/abs/1207.2617) (2012) | Self-sovereign identity / various Sybil mitigations. | Stake + payout mapping alone isn't enough; operators can create many addresses. Need identity limits, reputation, independent verification. |
| **Decentralized Reliability Estimation for Low Latency Mixnets** — [2406.06760](https://arxiv.org/abs/2406.06760) (2024) | VRF-based measurement packets indistinguishable from normal traffic; node/edge reliability measured without added latency. | Idea for provider health probes/reputation (we currently have ML-DSA signed probes + quorum attestor reports). |

### 2.6 Avalanche / L1 consensus
| Paper | Relevant finding | Implication for us |
|---|---|---|
| **When is Spring coming? A Security Analysis of Avalanche Consensus** — [2210.03423](https://arxiv.org/abs/2210.03423) (2022) | Formalizes Avalanche pseudocode; analyzes formal properties. | Basis for L1 finality/liveness assumptions; don't assume unconditional instant finality. |
| **Quantifying Liveness and Safety of Avalanche's Snowball** — [2409.02217](https://arxiv.org/abs/2409.02217) (2024) | Rust simulation; ~5.2% stake (n=2000) can disrupt liveness (2.8% with extra info); safety breaks at 25% stake on 3000-node network in ~265 rounds. | Small/PoA validator sets need extra trust; plan for a sufficiently large, distributed validator set before mainnet. |
| **Frosty: strong liveness for Snow family** — [2404.14250](https://arxiv.org/abs/2404.14250) (2024) | Liveness improvements for Snowman; reduces liveness attacks in certain scenarios. | Watch AvalancheGo/Snowman upgrades adopting these fixes. |
| **Snowman for partial synchrony** — [2501.15904](https://arxiv.org/abs/2501.15904) (2025) | Modifies Snowman for consistency under partial synchrony and asynchronous local sampling. | Relevant for production L1 security assumptions. |

---

## 3. Prioritized Recommendations & Implementation Status

### P0 — Security & leaks (before production) — implemented
1. **Block RFC1918 at exit firewall** — done: `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, link-local, loopback, multicast/reserved IPv4+IPv6; plus control-plane ports and client-to-client isolation.
2. **Client & conntrack isolation** — done: `wg0→wg0 drop`, `ct state invalid drop`, conntrack helper disabled by `setup.sh`, control ports `22/8443/9650` blocked from tunnel.
3. **Client leak protection** — done: dual-stack `AllowedIPs = 0.0.0.0/0, ::/0` on inner hop; outer IPv4 `/32` or IPv6 `/128`, no DNS; `0600` config/key files.
4. **DoS rate limiting & `/v1/batches` protection** — done: per-IP token bucket, concurrent handshake semaphore, 1 MiB body cap, bearer/X-API-Key token for `/v1/batches`, TLS reverse-proxy guidance.

### P1 — Post-quantum lifecycle & privacy
5. **Auto rekey + fail-closed** — node enforces `--max-psk-age` (default 300s) and rejects stale vouchers; client library exposes `hops_needing_rekey` + `rekey_hop` (long-running auto loop still integration work).
6. **Benchmark under loss/RTT** — `scripts/bench-handshake.sh` + `dvpn-client probe` measure signed-probe latency; lossy-netem benchmark still recommended.
7. **Formal verification** — bounded TLA+/TLC model in `formal/` verified (1710 distinct states, 0 errors); full ProVerif/Tamarin refinement still roadmap.
8. **Payment privacy** — `settle --jitter-ms` reduces timing correlation; relayer/blind vouchers/probabilistic micropayments still roadmap.

### P1 — Incentives, reputation, diversity
9. **Health probe + reputation** — signed ML-DSA liveness probe (`probe`), quorum-attestor `ProviderReputation` + `report`/`reputation` CLI implemented; full VRF/decentralized attestor election roadmap.
10. **Node diversity** — client rejects duplicate ASN, operator, and IPv4 `/24` endpoint subnet.
11. **Sybil resistance** — stake + unbonding + reputation in place; decentralized attestor/VRF and identity attestation roadmap.

### P2 — Features & further research
12. **Opt-in privacy mode** — chaff cover traffic (`dvpn-client cover` + node `--chaff-port`) implemented; true constant-rate shaping + `tc`/userspace tunnel roadmap.
13. **VPN0-style policy/attestation** — signed Merkle exit-domain allowlist (`--policy-domains-file`, `/v1/policy/proof`, `dvpn-client policy`) implemented; ZK TLS session proof roadmap.
14. **Validator decentralization** — `setup.sh validator` installs Avalanche CLI and prints join/addValidator steps; multi-operator Fuji/mainnet deployment requires real VPS/AVAX/operator keys (external resources).

---

## 4. Research Gaps & Publication Opportunities

No arXiv paper found yet that combines: (a) multi-hop WireGuard VPN with hybrid PQ PSK rekeying, (b) voucher/escrow settlement on Avalanche L1 (ACP-77/99) with dual-rail DVPN/USDC, and (c) empirical cost/abuse-resistance measurements. Opportunities:
- End-to-end measurement of handshake/rekey/settlement cost on dVPN L1 (Fuji/mainnet), including ML-DSA-65/ML-KEM-768 payload under RTT/loss.
- Comparison of batch-64 cumulative vouchers vs micropayment pools/probabilistic tickets for privacy and cost.
- Integrating verifiable reliability estimation (VRF probes) with registry/slashing and measuring Sybil/free-riding impact.
- Traffic analysis study of multi-hop WireGuard with PSK rotation plus evaluation of opt-in chaff defenses.

---

## 5. Caveats

- Search performed via the arXiv API on 2026-12-21; arXiv text search is imperfect for synonyms ("dVPN", "decentralized VPN", "sovereign VPN") and excludes non-arXiv venues (USENIX/NDSS/CCS/IEEE).
- Analysis above is based on abstracts/metadata; numbers and claims should be checked in full text before final design decisions.
- Papers dated 2026 are recent preprints and may change.
