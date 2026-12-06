# hvault-fd

Fee-decoupled spends for hash-based Bitcoin vaults: grind the vault spend once at zero fee with a
P2A anchor (TRUC v3), pay and bump the fee in an ordinary CPFP child.

**Research prototype. Not audited. Do not use with real funds.** Regtest only. This is demo code: the EC and
ECDSA code is our own, not constant-time, and the key derivation uses fixed seeds. Never use it with real secrets.

![flow](docs/fd-flow.png)

## Why

QSB, PQB and PQSB fix the spending transaction by grinding, and the witness may be published exactly once. The fee
is therefore frozen at grind time: no RBF, and for legacy scripts no CPFP (malleable txid). PQSB-segwit spends
relay under standard policy, the legacy ones don't. A SegWit txid is not malleable, so the spend can carry a P2A
output in a v3 transaction and leave all fee handling to a child.

What this adds over plain CPFP: a SegWit spend that pays to an output its owner controls can already be bumped
by an ordinary v2 child of that output, even at zero fee (scenario J1, Core 32.1). The anchor matters when the fee
payer controls no output of the spend, when the fee should not come from the key of the payment or change
output, and, with TRUC, when a third party must not be able to pin the spend (J3).

## What is here

| Path | Contents |
|---|---|
| `hvault/hvault.py` | P2WSH hash vault: distance predicate with its ECDSA realisation (PQSB paper, sec. 5.2 and 6), own simplified layout |
| `hvault/hvtx.py` | minimal tx, ECDSA, BIP143 code, no dependencies |
| `hvault/scenarios.py` | regtest scenarios A0, A, B, C, D, E, F, G, negative tests |
| `hvault/relay.py` | scenario H: four local regtest nodes, relay of package, bump, eviction and re-attach |
| `hvault/scenario_i.py` | scenario I: unconfirmed funding, the witness cannot be reused for a fee-paying variant, and the same under consensus rules (`generateblock`) |
| `hvault/scenario_j.py` | scenario J: plain CPFP and v2 anchors as alternatives, pinning without TRUC, witness mutation |
| `hvault/scenario_k.py` | scenario K: the fee coin as a second input of the vault spend versus the fee coin in the child |
| `hvault/nonce.py` | the 32-byte transaction nonce in an `OP_RETURN` output, from `os.urandom` (seeded mode for tests only) |
| `hvault/regtest.py` | shared regtest helpers for scenarios I, J and K |
| `hvault/test_offline.py` | offline checks: disjoint acceptance windows (with negative tests), nonce source, RIPEMD-160 fallback |
| `hvault/ripemd160.py` | pure-Python RIPEMD-160, used only if `hashlib` has none |
| `hvault/rates.py` | grinder rates on the machine that runs the scenarios (Python, C one thread, C all threads) |
| `hvault/check.py` | fails the run if any scenario result is off |
| `hvault/grind_c.py`, `grinder/grind.c` | multithreaded nLockTime search with SHA-256 midstates |
| `hvault/grind_py.py` | pure-Python reference search |
| `results/` | committed run: `results.json`, `scenarios.json`, `relay.json`, `scenario_i.json`, `scenario_j.json`, `scenario_k.json`, `offline.json`, `rates.json`, `bench_demo.json` |
| `data/pqsb-spends-979008.json`, `tools/pqsb_spends.py` | snapshot of the PQSB spends up to block 979,008 and the script that counts them (section on scenario K) |
| `proposal.md` | the convention (working draft v0.5), security notes, open questions |

Needs Linux x86_64, Python 3.7 or later (standard library only; if `hashlib` has no RIPEMD-160, a pure-Python
fallback is used), gcc and curl.
A run downloads about 90 MB, uses about 300 MB of disk and the regtest ports 18443/18444 and 18744-18747/18844-18847,
and took about 3.5 minutes on 8 vCPU.

```
./run.sh                      # downloads Bitcoin Core 32.1, checks SHA256SUMS, builds the grinder, runs all scenarios
BENCH=1 ./run.sh              # also the slow demo-level benchmark
GRIND_NATIVE=1 ./run.sh       # grinder built with -march=native (default build is portable)
RESULTS_DIR=results ./run.sh  # overwrite the committed results instead of writing to results-local/
```

A run writes to `results-local/` (ignored by git) and fails if any check is off. The committed `results/` come from
one full run with `GRIND_NATIVE=1` and a random nonce on 6 December 2026 (50 of 50 checks green), so sizes can
differ by 1 vB and timings by more in your run. `results/bench_demo.json` comes from a separate `BENCH=1` run on
the same day with the same code; it is a single sample and not checked by `check.py`. Grinder rates are measured
in each run (`rates.json`), not typed in.

## Results (Bitcoin Core 32.1, regtest, minrelaytxfee 2 sat/vB, 2026-12-06)

| Scenario | Result |
|---|---|
| A0 control, v2, fee inside the vault spend | accepted, mined, 1,112 vB |
| A baseline, fee frozen at 0.99 sat/vB | rejected: `min relay fee not met` |
| B v3, fee 0, 0-value P2A | package accepted at 3.0 sat/vB, child replaced at 8.0 sat/vB, parent wtxid unchanged, mined |
| C child's fee input double-spent | parent stayed (this node), new child accepted for the same parent bytes, mined |
| D v3, parent pays 2.03 sat/vB, 240-sat P2A | parent relays alone, survives child eviction, mined |
| E fee coins without change (see below) | snipe with the stolen coin alone rejected (`insufficient fee`), with own money accepted at a loss of 800 sat for the attacker; new child in under 100 ms; bump from 3,000 to 18,000 sat by adding a coin; mined; no revealed key left unspent |
| F hash-locked fee input | hash-vault coin: child 1,154 vB, rejected (TRUC child limit 1,000 vB). Plain hashlock: preimage read from the mempool, 45,885 of 50,000 sat taken without any key |
| negative | changed recipient, out-of-range index, entry from another group: all rejected |
| offline | 150 derived vaults (three levels): 0 overlapping acceptance windows; a planted overlap and a self-overlapping secret are detected and refused; nonce 32 bytes, fresh per call |
| I1 vault funding still unconfirmed (v2 wallet tx) | package [T, C] rejected: `TRUC-violation ... cannot spend from non-version=3 tx`; the same bytes of T accepted and mined one block later |
| J1 plain CPFP, v2 spend paying to an owner key, no anchor | fee frozen at about 1 sat/vB or zero: rescued by a v2 child of the owner's output (package `success`), mined |
| J2 v2 zero-fee spend with a 0-value P2A, no TRUC | package `success`, mined: ephemeral anchors do not require v3 on Core 32.1 |
| J3 pinning a v2 anchor parent | a third party's 40,166 vB child at 2.0 sat/vB (82,594 sat) blocks the owner: a child at 8 sat/vB, and one paying 40,000 sat, rejected (`less fees than conflicting txs`). TRUC caps that child at 1,000 vB |
| J4 mutations of a ground v3 T, sent with a valid child | hashtype byte of a short signature (0x02, 0x03, 0x81) or of an opening, output order, anchor value: all rejected by script; changed nSequence rejected as non-final |
| K1/K2 fee coin (P2WPKH, P2TR) as a second input of a v2 vault spend, no RBF signal | a conflicting spend of the fee coin replaced T; after the next block the same T is `missing-inputs`, the vault coin is unspent, and T's published witness with another fee coin fails script verification |
| K3 fee coin in the child (this design) | the conflict removed only the child; T stayed and was mined with a new child, same bytes |
| I2 T's witness reused for a fee-paying variant (v3 or v2, with or without anchor) | all rejected by script verification (`NULLFAIL`); the untouched T confirmed with its child |
| I3 consensus only (`generateblock`, no mempool policy) | the fee-paying variant with T's witness and a T with a changed short-signature hash-type byte: both refused as invalid blocks (script verification); the untouched zero-fee T alone, without a child: valid and mined |

Vault spend 1,126 vB with anchor (+13 vB), child 151 vB: 1,277 vB against 1,112 vB, about 15% more block space than
the baseline. The 32-byte nonce output costs 24 vB more than the 8-byte counter output used up to v0.4 (then
1,102 and 1,088 vB). Grinder rates in this run (`rates.json`, 8 vCPU, `-march=native`): C 5.67 M nonces/s on 8 threads, 0.79 M on one
thread, Python 81 k nonces/s.

## Limits

- Demo security levels only: forgery targets of 42, 50 and 58 bits classical. Not secure.
- The layout is simpler than PQSB-segwit (fixed group per position instead of pool and pins). At equal signing
  work the forgery target is about 22 bits lower (58 vs 80 bits at about 2^32 signer trials).
- The security bound relies on the PQSB paper's lemma; not re-derived here. Two deviations from the paper's model
  found in review were fixed on 6 December 2026: each grind attempt now draws a uniform 32-byte nonce from
  `os.urandom` into a zero-value `OP_RETURN` (paper, sec. 4.3; before: an 8-byte counter, under 2^38 values), and
  `derive_secrets` now redraws any secret whose acceptance windows would meet another one in its group, so all
  windows of a group are pairwise disjoint (the paper asks this for its one shared list; with one group per position
  that is what the check needs) (checked: 0 overlaps in 150 vaults; the old
  derivation had 194 overlapping pairs in 5 vaults). One gap remains: inside an attempt the grinder counts
  nLockTime upwards for speed, so the trials of one attempt share their rho. The challenges stay unpredictable,
  but this is not literally one fresh uniform nonce per trial as in the formal signing algorithm.
- The short signatures T_l carry a hash-type byte that the script does not pin. The paper's Appendix A.3 covers
  other hash types for its construction; for our layout we only checked that changing that byte in an existing witness (0x02, 0x03, 0x81) breaks it (J4);
  a forger who grinds with another hash type from the start was not tested.
- Everything here is relay policy, not consensus: TRUC and P2A spends need Core 28.0 or later, 0-value anchors
  Core 29.0 or later; a zero-fee non-TRUC parent in a 1p1c package (J1, J2) needs Core 31.0 or later. Core's 28.0
  release notes call 1p1c package relay over P2P "not yet reliable under adversarial conditions".
- Regtest only. Relay was tested on four local regtest nodes of one Core version (v0.4, below), not on signet or a
  real network. No GPU grinder, no external review.
- The vault output must be confirmed before T is broadcast. A TRUC transaction may not spend an unconfirmed
  non-TRUC output, and a TRUC transaction with an unconfirmed parent may not have a child of its own (BIP 431,
  rules 2 and 3). Measured in I1. A lock that is funded and spent right away therefore waits one block.
- The fee child's input is still ordinary ECDSA. What that means and what we did about it is below.

## Why not grind again with a higher fee?

Grinding is getting fast: the PQSB README (commit `bf36c86`, read 6 December 2026) lists about a second on an
RTX 5090 and about 73 s on a laptop GPU at 80 bits, and the PQSB authors announced a faster SegWit signer the same
day. So why not replace T with a newly ground, higher-fee version (RBF) instead of using a child?

Because the limit is not the grind time, it is the one-time secrets. A new version of T is a new message, so the
signer will in general open other committed entries. The PQSB paper's security statement assumes that each one-time key
releases at most one signature (section 3, "Assumption on Π"), and the PQSB signer refuses a second spend of a
lock because "it would show more openings" (`pqai-btc-everything/implementation-app/docs/p2wsh.md` in their repository). Scenario I2 also shows that
T's witness cannot be carried over to a version that pays a fee: every such variant fails script verification.
How much a second opening costs in bits depends on the layout and is not computed here.

What faster grinding does change: at 80 bits the owner can grind at broadcast time with the current fee, so
guessing the fee long in advance matters less. Fee decoupling still covers what happens after broadcast (a fee
floor or fee spike that rises while T waits) and spends that are ground ahead of time or at higher levels
(88 bits: about 4 min on an RTX 5090, about 5 h on a laptop GPU, per the PQSB README table).

## PQSB spends on mainnet

The PQSB-segwit spends on mainnet that we looked at (6 December 2026) are nVersion 2, pay their fee inside the
spend, have no anchor and were relayed normally, for example
`3a237ee5f8c07b72d1b38d5dc213833016e1eb6d13da2702f80dd3b96d390bc9` (block 978,774, 1.0 sat/vB) and
`a6551510f2984a99003ce644caf7f6e26e6167e599301cafc33f2b4ae1aedc5e` (block 979,008, 3.0 sat/vB). This repository
does not touch mainnet; the convention here would change those spends to v3 with a P2A output and a child.

## A fee coin inside the vault spend (scenario K)

Of the 230 PQSB spends in the PQSB explorer list up to block 979,008 (https://quantum.espressosys.com/index.json,
read 6 December 2026), 224 have the vault coin as their only input. Six also spend an ordinary coin in the same
transaction to pay the fee, with change back: one with a P2TR coin, five with one or two P2WPKH coins. PQSB's own spend builder
(`p2wsh_build_spend` in `pqai-btc-everything/implementation-app/qsb2/cli.py`, commit bf36c86) makes one input and one output and takes the fee from the
vault coin, so these six come from other tools. The six, all confirmed (checked on mempool.space):

| txid | block | fee coin |
|---|---|---|
| `16cd86c2fe3e9385c09837567be7cd7cd532e33a995fd0e712f25a7b3557021a` | 978,971 | P2TR |
| `4288c332fadff7832ec61653d83e0848a2be86d2629fd1df8deb4a6ea5660c5e` | 978,898 | 2 x P2WPKH |
| `6ea9335edbbcc6ab8f65b3888e262b1bba39d39d2dc12e2b27b3f10800f290a5` | 978,888 | 2 x P2WPKH |
| `944eedbf706fb954a1611699b9abb92d60a7e92a063dd602a8408dbf7fbc885b` | 978,911 | P2WPKH |
| `966795e60385f5d6d87bf7a0941199afc6053cf2a5da2c83456c09e3abde01a1` | 978,879 | P2WPKH |
| `f1b8f40a83507e5449039b2053616042955fd5ed19d8dedc7f9a0704402ec77c` | 978,910 | P2WPKH |

The vault witness signs all inputs (SIGHASH_ALL), so the vault spend is only valid together with that fee coin.
Scenario K rebuilds this on regtest. Whoever can sign for the fee coin can send a conflicting transaction. With
Core's default full RBF that conflict replaced the vault spend even though neither input signalled RBF (the six
mainnet spends do signal it). After the next block the same vault spend is `missing-inputs`. The vault coin is
still unspent, but its openings are public, and moving it needs a new grind and a second signature for the same
lock, which the PQSB tool refuses (`implementation-app/docs/p2wsh.md`: "a second spend is refused: it would show more openings"). Reusing the
published witness with another fee coin failed script verification. On regtest the vault spend with its fee coin was 1,212 vB
(P2WPKH) and 1,201 vB (P2TR) at about 2.5 sat/vB, and the conflict paid 6,000 sat.

Who can sign for the fee coin: today its owner, or a wallet that spends the same coin twice. Under a quantum
attacker, the P2TR output key is public from the moment the coin was funded, a P2WPKH key from the moment the
vault spend is broadcast.

With the fee coin in the child (K3, as in C and E), the same conflict only removes the child. T stays valid and
was mined with a new child, without a new grind.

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
  stolen coin alone that is impossible (rejected on regtest). With his own money it works, and his net cost is
  only the replacement premium: 18 sat at Core's default incremental relay fee of 0.1 sat/vB (scenario G). The
  800 sat in E was a margin we chose, not the minimum. The coin itself goes to the miner, so the owner loses it
  either way.
- If the child disappears, the wallet attaches a new one with the next unused coin to the same parent bytes. That
  took under 100 ms on regtest. The vault witness is never produced twice.
- A bump adds a coin instead of swapping one, so a key that was already shown never stays behind as a spendable
  coin. A child with one coin is 135 vB, each extra coin adds 68 vB, so up to 13 coins fit under the 1,000 vB
  TRUC child limit.
- In the keep-alive variant (D) the vault spend pays the floor fee itself. That part needs no key at all, and
  ECDSA only comes in for the part above the floor.

What doesn't work (scenario F):

- A hash-vault coin as the fee input. The child comes out at about 1,154 vB (about 1,029 vB for the vault input alone), over
  the TRUC child limit, and the node rejects it.
- A plain hashlock coin (`OP_SHA256 <h> OP_EQUAL`). The preimage sits in the mempool and isn't tied to the
  transaction, so anyone can spend the coin. In the test a third party without any keys took 45,885 of 50,000
  sat. That is worse than ECDSA, not better.

How big is the window? Babbush et al. (arXiv:2603.28846, March 2026) estimate 18 to 23 minutes per key on a
superconducting machine that doesn't exist yet, about 9 to 12 minutes with precomputation. With 10-minute blocks
the chance that the child is still unconfirmed after that long is about 41% at 9 min, 30% at 12, 17% at 18 and 10%
at 23. Even when the attacker is in time, he gets one eviction per recovered key. In sats that costs him almost
nothing (18 sat net in G), while the owner loses the evicted coin and answers with the next one.

What stays open: the attacker can still delay a spend by evicting children, one recovered key per block (measured
in G, below), and a miner with a quantum computer doesn't have to follow mempool RBF rules at all. A real fix for
the fee input needs a post-quantum signature in script, which means a soft fork. Until then this keeps the damage
small, it doesn't remove it.

## Measurements G and H (committed run, 6 December 2026)

Bitcoin Core 32.1.0, regtest, `-minrelaytxfee=2` sat/vB,
`incrementalrelayfee` 0.1 sat/vB and `blockmintxfee` 0.001 sat/vB (Core defaults). First measured on 5 December 2026
(v0.4), re-run with the 32-byte random nonce and disjoint windows. Numbers are from `results/scenarios.json` and
`results/relay.json` of the committed run. The costs per block did not change between runs.

### G. Repeated eviction (delay)

Setup as in E: T is 1,126 vB at zero fee, the child spends the anchor plus one 3,800-sat coin (135 vB, package
3.01 sat/vB). Each round the attacker spends the child's coin in his own transaction, together with his own
money (key recovery simulated with our test keys). Worst case for the owner: the eviction lands after the owner's
re-attach and right before the block, so we mine directly after it. Then the owner re-attaches with the next coin.

| G1: one coin per child, 20 rounds | Measured |
|---|---|
| Conflict at exactly the child's fee | rejected, `insufficient fee` |
| Smallest accepted conflict fee (binary search with `testmempoolaccept`) | 3,818 sat, i.e. child fee + 18 sat; 18 sat = 0.1 sat/vB x 177-178 vB |
| Attacker's net cost per round | 18 sat (the stolen 3,800 sat covers the rest of his fee) |
| Owner's loss per round | the evicted coin, 3,800 sat (goes to the miner as part of the attacker's fee) |
| T after eviction and after the block | stayed in the mempool every round; not mined in any of the 20 blocks |
| Attacker's transaction | mined in every block |
| Owner's re-attach (build, sign, submit) | 40 to 48 ms (median 43); submit alone 2 to 3 ms; accepted every round |
| After the attacker stopped | T and the child confirmed in the next block, wtxid unchanged, one grind |

So yes, an attacker can delay confirmation, here 20 blocks out of 20. Per block of delay it cost him 18 sat and
one recovered key; it cost the owner 3,800 sat (76,000 sat over 20 blocks). The sat cost is not what limits the
attacker. What limits him is recovering each new key between the owner's re-attach (tens of ms) and the next
block. Regtest mines on command, so that race is **not measured** here.

| G2: two 2,000-sat coins per child, attacker recovers one key per round, 5 rounds | Measured |
|---|---|
| Child | 203 vB, 4,000 sat, package 3.01 sat/vB |
| Smallest accepted conflict fee | 4,018 sat (child fee + 18 sat) |
| Attacker's net cost per round | 2,018 sat: he has to pay for the coin he did not recover |
| Owner's loss per round | 2,000 sat; the other coin's key was shown, so it goes into the next child |
| Result | T delayed 5 of 5 blocks, confirmed after the attacker stopped |

Splitting the fee over k coins makes a one-key eviction cost the attacker about (k-1)/k of the child's fee
instead of 18 sat. This is arithmetic from G2; only k = 1 and k = 2 were run. Each coin adds 68 vB, and up to
13 coins fit in a TRUC child.

G3, the other route: replacing the child through the keyless anchor. The attacker's own child needed at least
3,849 sat against the owner's 3,800 (`insufficient fee` at equal fee). It replaced the owner's child, and T was
**confirmed** in the next block, paid by the attacker. Replacing via the anchor does not delay the spend. The
owner's coin stayed unspent; its key was shown, so the wallet has to spend it soon.

### H. Multi-node relay

Four `bitcoind` 32.1.0 processes on one box, own datadirs and ports, connected in a line A - B - C (checked with
`getpeerinfo` at start and end), D joins C later. Default relay delays, no whitelisting, polled every 50 ms.
Times are seconds from submission on the source node, one run; transaction relay delays are random, so they vary
between runs.

| Step | Result |
|---|---|
| H0. T alone on A | rejected on A (`min relay fee not met, 0 < 2252`), never seen on B or C |
| H1. Package [T, C1] on A (C1 3,000 sat, 2.38 sat/vB) | `success`; T and C1 on B after 5.79 s, on C after 10.93 s (opportunistic 1p1c package relay) |
| H2. Bump on A, C2 adds a 6,000-sat coin (9,000 sat, 6.78 sat/vB) | C2 replaced C1 on B after 6.68 s, on C after 17.68 s; T stayed on all three |
| H3. Conflict submitted on C, spends C2's 3,000-sat coin (fee 9,018 sat, premium 18) | C2 evicted on B after 8.54 s, on A after 17.96 s; T stayed in all three mempools |
| H4. Re-attach on A, C3 = shown 6,000-sat coin + fresh 12,000-sat coin (18,000 sat) | on B after 22.11 s, on C after 23.59 s |
| H5. Node D connects to C after H4 | **did not** receive T or C3 within 30 s |
| H6. One block mined on C | contains T and C3; confirmed on A, B, C and D (block on all nodes within 0.07 s); all mempools empty |

What did not propagate: T on its own (by design, it pays zero fee), and nothing reached the late node D. Core
does not hand its existing mempool to a new peer, and T cannot be re-announced on its own. A wallet has to
re-submit the package to nodes that come online later. The previous run on 6 December gave the same picture with other delays (package on C after 12.80 s, eviction on A
after 5.11 s, re-attach on C after 11.58 s), and so did the initial v0.4 run (5 December): package on C after 4.85 s, bump after 4.68 s, eviction on A after 18.14 s, re-attach on C after
5.46 s; two runs with an earlier version of the script gave 7.6 to 14.3 s on C. Only one Core version was tested;
how older nodes on the real network treat zero-fee TRUC parents is still open.

## Credits

- QSB: Avihu Levy, StarkWare (MIT), https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions
- PQB: Oren Yomtov, Fireblocks (MIT), https://github.com/fireblocks-labs/pqb
- PQSB: Ben Fisch, Benedikt Bünz et al., Espresso Systems, https://github.com/EspressoSystems/PQSB.
  The vault follows the construction in their paper. No PQSB code is used; the repository has no license file.
- BIP 431 (TRUC) and BIP 433 (P2A) authors.

No third-party code is included. MIT, see `LICENSE`. The license covers the original code and text in this
repository (`hvault/`, `grinder/`, `tools/`, `docs/`, `run.sh`, `README.md`, `proposal.md`). It does not cover
third-party works that are referenced or credited above. `data/` holds public mainnet transaction data as read
from the PQSB explorer and mempool.space.
