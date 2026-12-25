# Tamarin Prover Model: `OpenHTTPA` Handshake

Run with `make formal-tamarin` (`tamarin-prover --prove formal/handshake.spthy`).

## Status

**All six lemmas are verified** (2026-12-24, Tamarin 1.12.0, Maude 3.5.1, about 6 seconds).

| Lemma                       | Result   | Steps |
| --------------------------- | -------- | ----- |
| `Executability`             | verified | 16    |
| `Session_Key_Secrecy`       | verified | 11    |
| `Perfect_Forward_Secrecy`   | verified | 11    |
| `Server_Authentication`     | verified | 8     |
| `Client_Authentication_KCI` | verified | 15    |
| `Injective_Agreement`       | verified | 19    |

Until this date every lemma ran out of time. The model used a second Diffie-Hellman exchange in place of
ML-KEM. That was not what ML-KEM does, and it made the proof search explode. ML-KEM is now modelled as a KEM:
the server picks a secret and encapsulates it to the client's key.

`Executability` was also too weak. It now requires a run in which both sides accept the same key and no
identity key was revealed.

To check that the lemmas can fail, the model was broken on purpose:

| Change                                               | Falsified                                                                 |
| ---------------------------------------------------- | ------------------------------------------------------------------------- |
| Client does not check the server's signature         | `Session_Key_Secrecy`, `Perfect_Forward_Secrecy`, `Server_Authentication` |
| Server does not check the client's signature         | `Client_Authentication_KCI`, `Injective_Agreement`                        |
| Server signs the client's random, not the transcript | `Session_Key_Secrecy`, `Perfect_Forward_Secrecy`, `Server_Authentication` |

This covers the mutual handshake. Resumption, 0-RTT, responses, streams, negotiation and an attacker with a
quantum computer are covered in [PROVERIF.md](PROVERIF.md) only.

## Lemmas

| Lemma                       | Kind         | Statement                                                                          |
| --------------------------- | ------------ | ---------------------------------------------------------------------------------- |
| `Executability`             | exists-trace | both sides accept the same key, with no key revealed                               |
| `Session_Key_Secrecy`       | all-traces   | `k` secret unless some identity key is revealed                                    |
| `Perfect_Forward_Secrecy`   | all-traces   | `k` secret unless an identity key was revealed before acceptance                   |
| `Server_Authentication`     | all-traces   | client acceptance ⇒ matching server hello, unless server key revealed earlier      |
| `Client_Authentication_KCI` | all-traces   | server acceptance ⇒ matching client acceptance, unless client key revealed earlier |
| `Injective_Agreement`       | all-traces   | one distinct earlier client acceptance per server acceptance                       |

**Negotiation (ADR-009, reviewed 2026-12-24).** The model has one constant, `'params'`, for the suite and
version, so it says nothing about negotiation. The offer that ADR-009 adds to the transcript would be
another constant here. Downgrade is covered in ProVerif only.
