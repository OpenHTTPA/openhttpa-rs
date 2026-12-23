# Tamarin Prover Model: `OpenHTTPA` Handshake

Run with `make formal-tamarin` (`tamarin-prover --prove formal/handshake.spthy`).

## Status (VV-07 — 2026-12-09)

**Re-run on 2026-12-22: inconclusive.** Each of the six lemmas was run alone
with Tamarin 1.12.0 and Maude 3.5.1 (`--prove=<lemma> --heuristic=s`, 4 cores,
14 GB). All six reached the 25-minute limit without a result: none was verified
and none was falsified. A longer run, or helper lemmas, is still needed.

**Results remain pending.** The previous version of this report listed lemma
names that do not exist in `handshake.spthy` and its step counts could not be
reproduced. The 2026-12-09 audit also found two lemma statements that did not
mean what their names claim (see the header of the lemma block in the model):

- `Perfect_Forward_Secrecy` tolerated identity reveals _after_ acceptance,
  making it weaker than secrecy; it now tolerates only reveals _before_
  acceptance (the standard PFS statement).
- `Mutual_Authentication` asserted that two accepting peers imply no key was
  ever revealed, which is false; it is replaced by `Server_Authentication` and
  `Client_Authentication_KCI` (agreement unless the peer's key was revealed
  beforehand, with the acceptor's own key free to be compromised).
- `Injective_Agreement` now allows for an earlier reveal of the client key,
  without which the lemma is false.

Tamarin was not available in the audit environment, so these lemmas have not
yet been re-proven. **Audit disposition (2026-12-09, accepted by the
maintainer):** ProVerif is the proof of record for the handshake, TrR and
0-RTT; this Tamarin model is secondary and stays pending until
`make formal-tamarin` is run and its results are recorded here. Until a run is recorded here, rely on the ProVerif results
in [PROVERIF.md](PROVERIF.md), which cover the same handshake (and TrR and 0-RTT)
under a stronger adversary.

## Lemmas

| Lemma                       | Kind         | Statement                                                                          |
| --------------------------- | ------------ | ---------------------------------------------------------------------------------- |
| `Executability`             | exists-trace | a server can accept                                                                |
| `Session_Key_Secrecy`       | all-traces   | `k` secret unless some identity key is revealed                                    |
| `Perfect_Forward_Secrecy`   | all-traces   | `k` secret unless an identity key was revealed before acceptance                   |
| `Server_Authentication`     | all-traces   | client acceptance ⇒ matching server hello, unless server key revealed earlier      |
| `Client_Authentication_KCI` | all-traces   | server acceptance ⇒ matching client acceptance, unless client key revealed earlier |
| `Injective_Agreement`       | all-traces   | one distinct earlier client acceptance per server acceptance                       |
