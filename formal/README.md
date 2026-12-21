# Formal model (TLA+ / TLC)

`DvpnProtocol.tla` is a bounded formal model of the control-plane security state machine:

- Hybrid-PQ handshake acceptance: client accepts only an exact transcript signed by the node
  identity, matching its own `sid`, `epoch`, `x25519_pub`, `mlkem768_encap_key`, and an active
  node session (`AuthAgreement`).
- Downgrade protection: `pq_required=true` rejects classical suites (`NoDowngrade`).
- Rekey epochs are strictly increasing per session in `Rekey`.
- Fail-closed PSK age: vouchers are accepted only while `now - lastRekey <= MaxPskAge`
  (`VoucherFresh`, `StaleRejected`).

Crypto primitives are abstracted symbolically: the attacker may deliver arbitrary candidate
server transcripts, but only transcripts in `signed` (produced by `NodeRespond`) can be accepted.
Constants are kept small (`Clients={c1}`, `Sids={s1}`, `Epochs={0,1}`, `Tokens={t1}`,
`MaxPskAge=1`, `MaxTime=2`) so TLC explores the complete reachable state space in <1s.

Run:

```bash
./formal/run-tlc.sh
```

Verified locally on 2026-12-21: TLC v1.8.0, **1710 distinct states, 0 errors** across all
invariants (`TypeOK`, `AuthAgreement`, `NoDowngrade`, `VoucherFresh`, `StaleRejected`).

Limitations: bounded model checking over an abstraction, not a proof of the Rust implementation.
Full computational-soundness proofs / ProVerif or Tamarin equivalence remain future work.
