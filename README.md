# hvault-fd

Fee-decoupled spends for relayable hash-based Bitcoin vaults: grind the vault spend once at zero fee with a
P2A anchor (TRUC v3), pay and bump the fee in an ordinary CPFP child.

**Research prototype. Not audited. Do not use with real funds.** Regtest only.

![flow](docs/fd-flow.png)

## Why

QSB, PQB and PQSB fix the spending transaction by grinding, and the witness may be published exactly once. The fee
is therefore frozen at grind time: no RBF, and for legacy scripts no CPFP (malleable txid). PQSB-segwit spends
relay under standard policy, the legacy ones don't. A SegWit txid is not malleable, so the spend can carry a P2A
output in a v3 transaction and leave all fee handling to a child.

## What is here

| Path | Contents |
|---|---|
| `hvault/hvault.py` | P2WSH hash vault: distance predicate with its ECDSA realisation (PQSB paper, sec. 5.2-5.4, 6), own simplified layout |
| `hvault/hvtx.py` | minimal tx, ECDSA, BIP143 code, no dependencies |
| `hvault/scenarios.py` | regtest scenarios A0, A, B, C, D, E, F, negative tests |
| `hvault/check.py` | fails the run if any scenario result is off |
| `hvault/grind_c.py`, `grinder/grind.c` | multithreaded nLockTime search with SHA-256 midstates |
| `hvault/grind_py.py` | pure-Python reference search |
| `results/` | `results.json`, `scenarios.json`, `bench_demo.json` |
| `proposal.md` | the convention (v0.2), security notes, open questions |

```
./run.sh            # downloads Bitcoin Core 32.1, checks SHA256SUMS, builds the grinder, runs all scenarios
BENCH=1 ./run.sh    # also the slow demo-level benchmark
```

## Results (Bitcoin Core 32.1, regtest, minrelaytxfee 2 sat/vB, 2026-12-05)

| Scenario | Result |
|---|---|
| A0 control, v2, fee inside the vault spend | accepted, mined, 1,088 vB |
| A baseline, fee frozen at 1.01 sat/vB | rejected: `min relay fee not met` |
| B v3, fee 0, 0-value P2A | package accepted at 3.0 sat/vB, child replaced at 8.0 sat/vB, parent wtxid unchanged, mined |
| C child's fee input double-spent | parent stayed (this node), new child accepted for the same parent bytes, mined |
| D v3, parent pays 2.07 sat/vB, 240-sat P2A | parent relays alone, survives child eviction, mined |
| E fee coins without change (see below) | snipe with the stolen coin alone rejected (`insufficient fee`), with own money accepted at a loss of 800 sat for the attacker; new child in under 100 ms; bump from 3,000 to 18,000 sat by adding a coin; mined; no revealed key left unspent |
| F hash-locked fee input | hash-vault coin: child about 1,130 vB, rejected (TRUC child limit 1,000 vB). Plain hashlock: preimage read from the mempool, 45,957 of 50,000 sat taken without any key |
| negative | changed recipient, out-of-range index, entry from another group: all rejected |

Vault spend 1,102 vB with anchor (+13 vB), child 151 vB: about 15% more block space than the baseline.
Grinder on the test box (8 vCPU): C 5.84 M nonces/s, Python 63 k nonces/s.

## Limits

- Demo security levels only: forgery targets of 42, 50 and 58 bits classical. Not secure.
- The layout is simpler than PQSB-segwit (fixed group per position instead of pool and pins). At equal signing
  work the forgery target is about 22 bits lower (58 vs 80 bits at about 2^32 signer trials).
- The security bound relies on the PQSB paper's lemma; not re-derived here.
- Single regtest node. No signet, no multi-node relay test, no GPU grinder, no external review.
- The fee child's input is still ordinary ECDSA. What that means and what we did about it is below.

## The fee coin

The child needs a normal coin to pay the fee, and that coin is signed with ECDSA. Its public key shows up in the
mempool as soon as the child is broadcast. Someone with a quantum computer fast enough to recover a key in minutes
could take that coin and knock the child out. The vault itself is not touched, but the spend would sit there
without a fee.

What the prototype does about it (scenario E):

- Fee coins are fresh P2WPKH outputs. Until the child goes out, the chain only shows HASH160 of the key, like any
  unused bc1q address. They don't have to be created at the last minute, they just must never be reused.
- Each coin is the whole fee. The child has no change output, only an empty OP_RETURN. To get the coin back the
  attacker has to replace the child, and the RBF rules make him pay more than the child's entire fee. With the
  stolen coin alone that is impossible (rejected on regtest), with his own money he loses at least the
  difference (800 sat in the test).
- If the child disappears, the wallet attaches a new one with the next unused coin to the same parent bytes. That
  took under 100 ms on regtest. The vault witness is never produced twice.
- A bump adds a coin instead of swapping one, so a key that was already shown never stays behind as a spendable
  coin. A child with one coin is 135 vB, each extra coin adds 68 vB, so up to 13 coins fit under the 1,000 vB
  TRUC child limit.
- In the keep-alive variant (D) the vault spend pays the floor fee itself. That part needs no key at all, and
  ECDSA only comes in for the part above the floor.

What doesn't work (scenario F):

- A hash-vault coin as the fee input. The child comes out at about 1,130 vB (about 1,029 vB for the vault input alone), over
  the TRUC child limit, and the node rejects it.
- A plain hashlock coin (`OP_SHA256 <h> OP_EQUAL`). The preimage sits in the mempool and isn't tied to the
  transaction, so anyone can spend the coin. In the test a third party without any keys took 45,957 of 50,000
  sat. That is worse than ECDSA, not better.

How big is the window? Babbush et al. (arXiv:2603.28846, March 2026) estimate 18 to 23 minutes per key on a
superconducting machine that doesn't exist yet, about 9 to 12 minutes with precomputation. With 10-minute blocks
the chance that the child is still unconfirmed after that long is about 41% at 9 min, 30% at 12, 17% at 18 and 10%
at 23. Even when the attacker is in time, he gets one eviction per recovered key, paid out of his own pocket,
and the owner answers with one small coin.

What stays open: the attacker can still delay a spend by evicting children at his own cost, and a miner with a
quantum computer doesn't have to follow mempool RBF rules at all. A real fix for the fee input needs a
post-quantum signature in script, which means a soft fork. Until then this keeps the damage small, it doesn't
remove it.

## Credits

- QSB: Avihu Levy, StarkWare (MIT), https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions
- PQB: Oren Yomtov, Fireblocks (MIT), https://github.com/fireblocks-labs/pqb
- PQSB: Ben Fisch, Benedikt Bünz et al., Espresso Systems, https://github.com/EspressoSystems/PQSB.
  The vault follows the construction in their paper. No PQSB code is used; the repository has no license file.
- BIP 431 (TRUC) and BIP 433 (P2A) authors.

No third-party code is included. MIT, see `LICENSE`.
