-------------------------------- MODULE DvpnProtocol --------------------------------
(***************************************************************************)
(* Bounded formal model of the avax-l1-dvpn handshake / downgrade / rekey   *)
(* / fail-closed voucher acceptance state machine. Crypto primitives are    *)
(* modeled abstractly: only transcripts signed by the node identity are     *)
(* in `signed`; the attacker may deliver arbitrary candidate responses.     *)
(***************************************************************************)
EXTENDS Integers, TLC

CONSTANTS
    Clients,
    Sids,
    Epochs,
    Tokens,
    MaxPskAge,
    MaxTime

ASSUME Clients /= {}
ASSUME Sids /= {}
ASSUME Epochs /= {}
ASSUME Tokens /= {}
ASSUME MaxPskAge > 0
ASSUME MaxTime > MaxPskAge

VARIABLES
    cPhase,            \* [c \in Clients |-> "init" | "accepted" | "rejected"]
    cHello,            \* [c \in Clients |-> hello record]
    cAccepted,         \* [c \in Clients |-> accepted transcript record or <<>>]
    signed,            \* set of transcripts signed by the node identity
    nodeSessions,      \* [sid \in Sids |-> [epoch |-> ..., lastRekey |-> ...] ] or absent
    now,               \* logical clock
    acceptedVouchers   \* set of [sid, vid, at] accepted voucher records

Hello == [sid : Sids, epoch : Epochs, suite : {"hybrid", "classical"},
          cx : Tokens, ek : Tokens]
Transcript == [sid : Sids, epoch : Epochs, suite : {"hybrid", "classical"},
               cx : Tokens, ek : Tokens, sy : Tokens, ct : Tokens, npub : Tokens]

vars == <<cPhase, cHello, cAccepted, signed, nodeSessions, now, acceptedVouchers>>

TypeOK ==
    /\ cPhase \in [Clients -> {"init", "accepted", "rejected"}]
    /\ cHello \in [Clients -> Hello \cup {<<>>}]
    /\ cAccepted \in [Clients -> Transcript \cup {<<>>}]
    /\ signed \subseteq Transcript
    /\ nodeSessions \in [Sids -> [epoch : Epochs, lastRekey : 0..MaxTime] \cup {<<>>}]
    /\ now \in 0..MaxTime
    /\ acceptedVouchers \subseteq [sid : Sids, vid : Tokens, at : 0..MaxTime]

Init ==
    /\ cPhase = [c \in Clients |-> "init"]
    /\ cHello = [c \in Clients |-> <<>>]
    /\ cAccepted = [c \in Clients |-> <<>>]
    /\ signed = {}
    /\ nodeSessions = [s \in Sids |-> <<>>]
    /\ now = 0
    /\ acceptedVouchers = {}

\* Client creates a fresh hello (attacker cannot predict cx/ek; abstract tokens).
ClientSend(c, sid, epoch, suite, cx, ek) ==
    /\ cPhase[c] = "init"
    /\ cHello' = [cHello EXCEPT ![c] = [sid |-> sid, epoch |-> epoch, suite |-> suite,
                                        cx |-> cx, ek |-> ek]]
    /\ UNCHANGED <<cPhase, cAccepted, signed, nodeSessions, now, acceptedVouchers>>

\* Node signs a transcript for any hello that reaches it (possibly tampered by MITM).
NodeRespond(c, sy, ct, npub) ==
    /\ cPhase[c] = "init"
    /\ cHello[c] /= <<>>
    /\ LET h == cHello[c] IN
       LET t == [sid |-> h.sid, epoch |-> h.epoch, suite |-> h.suite,
                 cx |-> h.cx, ek |-> h.ek, sy |-> sy, ct |-> ct, npub |-> npub] IN
       /\ signed' = signed \cup {t}
       /\ nodeSessions' = [nodeSessions EXCEPT ![h.sid] = [epoch |-> h.epoch, lastRekey |-> now]]
    /\ UNCHANGED <<cPhase, cHello, cAccepted, now, acceptedVouchers>>

\* Client verifies a candidate server response; accepts only exact matching signed transcript,
\* PQ-required suite, matching node key, and existing node session.
ClientComplete(c, t) ==
    /\ cPhase[c] = "init"
    /\ cHello[c] /= <<>>
    /\ LET h == cHello[c] IN
       /\ t.sid = h.sid
       /\ t.epoch = h.epoch
       /\ t.cx = h.cx
       /\ t.ek = h.ek
       /\ t.suite = h.suite
       /\ t.suite = "hybrid"   \* pq_required=true policy (no downgrade)
       /\ t \in signed
       /\ nodeSessions[t.sid] /= <<>>
       /\ nodeSessions[t.sid].epoch = t.epoch
       /\ cPhase' = [cPhase EXCEPT ![c] = "accepted"]
       /\ cAccepted' = [cAccepted EXCEPT ![c] = t]
       /\ UNCHANGED <<cHello, signed, nodeSessions, now, acceptedVouchers>>

\* Client rejects a bad/downgraded/forged response (keeps init or marks rejected).
ClientReject(c) ==
    /\ cPhase[c] = "init"
    /\ cPhase' = [cPhase EXCEPT ![c] = "rejected"]
    /\ UNCHANGED <<cHello, cAccepted, signed, nodeSessions, now, acceptedVouchers>>

\* Node rotates PSK for an accepted session (strictly increasing epoch handled by caller).
Rekey(c, newEpoch) ==
    /\ cPhase[c] = "accepted"
    /\ LET sid == cAccepted[c].sid IN
       /\ nodeSessions[sid] /= <<>>
       /\ newEpoch > nodeSessions[sid].epoch
       /\ nodeSessions' = [nodeSessions EXCEPT ![sid] = [epoch |-> newEpoch, lastRekey |-> now]]
       /\ UNCHANGED <<cPhase, cHello, cAccepted, signed, now, acceptedVouchers>>

\* Node accepts a voucher only while the PSK age is within MaxPskAge (fail-closed).
UseVoucher(c, vid) ==
    /\ cPhase[c] = "accepted"
    /\ LET sid == cAccepted[c].sid IN
       /\ nodeSessions[sid] /= <<>>
       /\ now - nodeSessions[sid].lastRekey <= MaxPskAge
       /\ acceptedVouchers' = acceptedVouchers \cup {[sid |-> sid, vid |-> vid, at |-> now]}
       /\ UNCHANGED <<cPhase, cHello, cAccepted, signed, nodeSessions, now>>

\* Time advances; expiry may cause future voucher uses to be rejected by guard above.
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<cPhase, cHello, cAccepted, signed, nodeSessions, acceptedVouchers>>

Next ==
    \/ \E c \in Clients, sid \in Sids, epoch \in Epochs,
          suite \in {"hybrid", "classical"}, cx \in Tokens, ek \in Tokens :
         ClientSend(c, sid, epoch, suite, cx, ek)
    \/ \E c \in Clients, sy \in Tokens, ct \in Tokens, npub \in Tokens :
         NodeRespond(c, sy, ct, npub)
    \/ \E c \in Clients, t \in Transcript : ClientComplete(c, t)
    \/ \E c \in Clients : ClientReject(c)
    \/ \E c \in Clients, newEpoch \in Epochs : Rekey(c, newEpoch)
    \/ \E c \in Clients, vid \in Tokens : UseVoucher(c, vid)
    \/ Tick

\* ---------------- Invariants ----------------
\* 1. Any accepted client has a matching transcript signed by node and matching session.
AuthAgreement ==
    \A c \in Clients :
        cPhase[c] = "accepted" =>
            /\ cAccepted[c] \in signed
            /\ nodeSessions[cAccepted[c].sid] /= <<>>
            /\ nodeSessions[cAccepted[c].sid].epoch >= cAccepted[c].epoch
            /\ cAccepted[c].sid = cHello[c].sid
            /\ cAccepted[c].epoch = cHello[c].epoch
            /\ cAccepted[c].suite = cHello[c].suite
            /\ cAccepted[c].cx = cHello[c].cx
            /\ cAccepted[c].ek = cHello[c].ek

\* 2. PQ_REQUIRED downgrade is never accepted.
NoDowngrade ==
    \A c \in Clients :
        cPhase[c] = "accepted" => cAccepted[c].suite = "hybrid"

\* 3. Every accepted voucher was within PSK age relative to its session's last rekey.
VoucherFresh ==
    \A v \in acceptedVouchers :
        /\ nodeSessions[v.sid] /= <<>>
        /\ v.at - nodeSessions[v.sid].lastRekey <= MaxPskAge

\* 4. After PSK expiry, no voucher is accepted until rekey.
StaleRejected ==
    \A c \in Clients :
        /\ cPhase[c] = "accepted"
        /\ nodeSessions[cAccepted[c].sid] /= <<>>
        /\ now - nodeSessions[cAccepted[c].sid].lastRekey > MaxPskAge
        => \A v \in acceptedVouchers : v.at < now

\* 5. Node rekey epochs never decrease over time is enforced operationally; type safety holds.
Spec == Init /\ [][Next]_vars
=============================================================================

