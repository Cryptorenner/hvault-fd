# hvault-fd

Fee-decoupled spends for relayable hash-based Bitcoin vaults: grind the vault spend once at zero fee with a
P2A anchor (TRUC v3), pay and bump the fee in an ordinary CPFP child.

**Research prototype. Not audited. Do not use with real funds.** Regtest only.

![flow](docs/fd-flow.png)

## Why

QSB, PQB and PQSB fix the spending transaction by grinding, and the witness may be published exactly once. The fee
is therefore frozen at grind time: no RBF, and for legacy scripts no CPFP (malleable txid). PQSB-segwit is the
first such spend that relays under standard policy. A SegWit txid is not malleable, so the spend can carry a P2A
output in a v3 transaction and leave all fee handling to a child.

## What is here

| Path | Contents |
|---|---|
| `hvault/hvault.py` | P2WSH hash vault: distance predicate with its ECDSA realisation (PQSB paper, sec. 5.2-5.4, 6), own simplified layout |
| `hvault/hvtx.py` | minimal tx, ECDSA, BIP143 code, no dependencies |
| `hvault/scenarios.py` | regtest scenarios A0, A, B, C, D, negative tests |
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
| negative | changed recipient, out-of-range index, entry from another group: all rejected |

Vault spend 1,102 vB with anchor (+13 vB), child 151 vB: about 15% more block space than the baseline.
Grinder on the test box (8 vCPU): C 5.84 M nonces/s, Python 63 k nonces/s.

## Limits

- Demo security levels only: forgery targets of 42, 50 and 58 bits classical. Not secure.
- The layout is simpler than PQSB-segwit (fixed group per position instead of pool and pins). At equal signing
  work the forgery target is about 22 bits lower (58 vs 80 bits at about 2^32 signer trials).
- The security bound relies on the PQSB paper's lemma; not re-derived here.
- Single regtest node. No signet, no multi-node relay test, no GPU grinder, no external review.
- The fee child's input is ordinary ECDSA and can be sniped by a quantum attacker; see `proposal.md`.

## Credits

- QSB: Avihu Levy, StarkWare (MIT), https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions
- PQB: Oren Yomtov, Fireblocks (MIT), https://github.com/fireblocks-labs/pqb
- PQSB: Ben Fisch, Benedikt Bünz et al., Espresso Systems, https://github.com/EspressoSystems/PQSB.
  The vault follows the construction in their paper. No PQSB code is used; the repository has no license file.
- BIP 431 (TRUC) and BIP 433 (P2A) authors.

No third-party code is included. MIT, see `LICENSE`.
