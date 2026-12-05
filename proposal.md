# Fee-Decoupled Spends for Relayable Hash-Based Bitcoin Vaults

**Draft for discussion. Not reviewed. Do not use with real funds.**
Status: working draft v0.2, 5 December 2026 (v0.1 used a stand-in script; v0.2 uses a real hash-based vault). Author: CRYPTORENNER UG research draft (René Schönberger).
Type (if ever submitted as a BIP): Informational / wallet and policy convention. No consensus change.

> Nobody outside the author has reviewed this text. Feedback, corrections and review are explicitly welcome.
> Every statement below is marked as **[verified]** (we ran or read it, with the source),
> **[cited]** (taken from a named source) or **[assumption]** (our reasoning, not yet checked by anyone else).

## Abstract

Three constructions published in 2026 lock bitcoin behind hash-based one-time signatures without a soft fork:
QSB (StarkWare, August 2026), PQB (Fireblocks, 1 December 2026) and PQSB (Espresso Systems, December 2026).
In all three, the spending transaction is fixed by an expensive search ("grind") and its witness may be
published **exactly once**: a second witness for the same lock reveals more one-time secrets and collapses
security. As a consequence the fee of a hash-vault spend is frozen at grind time and cannot be repaired by
RBF. PQB additionally forbids CPFP because legacy-script txids are third-party malleable.

PQSB-segwit is the first of these spends that relays under standard policy, inside a P2WSH output. We observe
that this changes the fee problem: a SegWit spend has a non-malleable txid, so it can safely carry a
Pay-to-Anchor (P2A, BIP 433) output in a TRUC (v3, BIP 431) transaction. We propose a convention in which the
vault spend is ground **once, at zero fee**, with a P2A anchor, and all fee payment and fee bumping happens in an
ordinary, freely re-signable CPFP child. We demonstrate the mechanism on Bitcoin Core 32.1 regtest with a
real, independently implemented SegWit hash vault (distance predicate as in the PQSB paper, simplified layout,
demo security level): a spend ground for a fee floor that later rose is rejected in the baseline, while the
fee-decoupled spend confirms, its child is replaced at 2.7x the fee, and the vault witness is never produced a
second time. The overhead on the vault spend is 13 vB; the child adds 151 vB.

## 1. Motivation

### 1.1 The problem, in the words of the existing work

- PQB operating rules: "Broadcast once. Never replace-by-fee." A second witness lowers the Grover security of
  the hash-based half from 64.05 to 44.94 bits. "The fee has to be right the first time." "Never CPFP", because
  "the txid is third-party malleable at every hashtype". And: "If this family is ever made relayable, the
  operational analysis has to be redone." **[cited]** `fireblocks-labs/pqb`, `pqb/docs/OPERATING-RULES.md`, read 05.12.2026.
- Press summary of PQB: its fee "must be set before the GPU search, preventing common fee-bumping options
  such as replacement or a higher-fee child transaction." **[cited]** Cropty, 03.12.2026.
- PQSB's in-flight security argument assumes the spend is confirmed in "about ten minutes on average"; the
  forgery bound applies "only in between", while the spend is in flight. **[cited]** PQSB paper, section
  "Interpreting the security level", Dec. 2026.
- PQSB code and paper do not discuss RBF, CPFP, anchors or package relay. **[verified]** full-text search of
  `EspressoSystems/PQSB` for rbf, cpfp, anchor, bump, package, TRUC, P2A on 05.12.2026 (only false positives).

### 1.2 Why it matters

1. **Stuck spend, no fix.** If the mempool fee floor rises between grind and broadcast, the spend does not
   relay. The only repair is a new witness, which is forbidden.
2. **In-flight time is security.** For relayable hash-vault spends the forger works while the spend is
   unconfirmed. A spend that waits in the mempool because its frozen fee is too low gives the forger more time,
   and the owner cannot react. **[assumption]** follows from the PQSB argument in 1.1.
3. **Grind latency vs. fee timing.** PQSB-segwit at 91 bits takes about half an hour on an RTX 5090
   **[cited]** PQSB README/paper. With a frozen fee the owner must guess the fee half an hour ahead.

## 2. Specification

A **fee-decoupled hash-vault spend (FD spend)** is a transaction T that spends a SegWit hash-vault output and:

1. has `nVersion = 3` (TRUC, BIP 431);
2. pays **zero fee** (ephemeral variant, 2a) **or** a fee at least at the expected minimum relay rate
   (keep-alive variant, 2b);
3. contains exactly one P2A output, `scriptPubKey = OP_1 <0x4e73>` (BIP 433), with value 0 in variant 2a or
   at least the P2A dust threshold (240 sat) in variant 2b;
4. keeps all other outputs (payment, change to a fresh vault, the scheme's own nonce outputs such as PQSB's
   32-byte `OP_RETURN`) unchanged;
5. keeps the scheme's own rules for `nSequence` (BIP 68 disabled, as PQSB already does with
   `SEQ_NO_RELATIVE`) and `nLockTime`;
6. is ground and signed by the scheme **once**. The wallet records "witness published" before broadcast
   (as PQB's journal does) and never produces a second witness for the same lock.

A **fee child** C:

1. has `nVersion = 3` and vsize at most 1,000 vB (TRUC child limit);
2. spends the P2A output of T (empty witness) plus one or more ordinary fee inputs;
3. is freely re-signable; fee bumping is done **only** by replacing C (RBF of the child), never T.

**Broadcast.** Variant 2a: submit `[T, C]` as a package (`submitpackage`, 1-parent-1-child package relay).
Variant 2b: T may be broadcast alone; C is added when needed.

**Re-broadcast.** If C is evicted, the wallet re-attaches a new child to the **same bytes** of T. Re-sending the
same T reveals nothing new **[cited]** PQB rules ("The same txid is the same witness").

**Scope.** Only SegWit hash vaults (today: PQSB-segwit). Not applicable to legacy-script spends (QSB, PQB,
PQSB-legacy): they are non-standard, go miner-direct, and their txids are malleable, so a child could be
invalidated **[cited]** PQB rules.

### 2.1 Proposed PSBT fields (sketch, not implemented)

Proprietary PSBT keys (BIP 174 `0xFC` prefix, identifier `hvfd`):
- `PSBT_OUT_HVFD_ANCHOR` marks the P2A output index;
- `PSBT_GLOBAL_HVFD_WITNESS_PUBLISHED` is a flag a signer must refuse to sign past;
- `PSBT_GLOBAL_HVFD_SCHEME` names the hash-vault scheme and level.
These are open for discussion and untested.

## 3. Security considerations

| Topic | Analysis | Status |
|---|---|---|
| One-time property | T is ground and witnessed once. All fee changes touch C only. | [verified] in prototype: T's wtxid unchanged across two child versions |
| Forgery bound of the scheme | The anchor and v3 are just transaction content committed by the scheme's SIGHASH_ALL digest; they should not change the grind cost or forgery bound. | [assumption], needs the scheme authors' review |
| TRUC size limits | PQSB-segwit spends measured at 1,060 and 1,120 vB on mainnet, bound 1,103 vB in the paper; TRUC parent limit is 10,000 vB. | [cited] PQSB docs; [cited] BIP 431 |
| Txid malleability | SegWit txids exclude the witness, so a third party cannot change T's txid; C stays valid. | [verified] by construction of BIP 141; legacy excluded |
| Anyone can spend the anchor | A stranger can attach a child, but under TRUC sibling eviction and RBF rules a replacement must pay more, so a stranger can only raise the package fee. | [cited] BIP 431/433 design; [assumption] no new pinning vector for this case |
| Fee-input sniping (quantum) | C's fee input is an ordinary ECDSA input. A quantum attacker could derive its key and double-spend it, evicting C. Observed: T stayed in our node's mempool and confirmed after a new child was attached; in the keep-alive variant T stays relayable on its own. The attacker pays a higher fee each round. | [verified] on one regtest node; network behaviour [assumption] |
| Competing forged spend | A forger who finds T' must outbid T's package. With FD the owner can respond by bumping C; without FD the owner cannot respond at all. | [assumption] |
| Pre-grinding | A zero-fee T can be ground days ahead (e.g. an emergency sweep to own cold storage) at a higher security level, because the fee is chosen at broadcast. | [assumption] use case, not measured |
| Zero-fee parent eviction | Ephemeral-dust parents rely on package relay; peer support depends on node version (P2A spend standard since Core 28.0, ephemeral dust since Core 29.0). | [cited] Spark research 11.11.2026; network share not measured |

## 4. Prototype and results

### 4.1 v0.2: real hash-based vault (this release)

Code: `hvault/` (own Python: vault script, secrets, witness, scenarios), `grinder/grind.c` (own C nonce search),
`run.sh`. Bitcoin Core 32.1.0 (SHA256SUMS hash verified), regtest, `-minrelaytxfee` = 2 sat/vB to emulate a fee
floor that rose after grinding. No PQSB code was used or copied (no license file as of 05.12.2026); the
construction was implemented from the paper's mathematics (sections 5.2 to 5.4 and 6). **[verified]**

**The vault (hvault).** P2WSH script, 2,798 bytes, 191 non-push opcodes, 6 positions, 20 committed entries per
position (HASH160 commitments of DER signatures with the fixed small-r nonce), distance predicate checked with four
ECDSA verifications per position across OP_CODESEPARATOR contexts. Spend: 1,088 vB (varies by 1 vB with DER lengths), 31 witness items,
standard under default policy. **[verified]**

**Deviation from PQSB-segwit (important).** Our script layout is our own and simpler: one fixed group of n entries per
position, instead of PQSB's pool with pins. The forger therefore has one arrangement and the signer a selection
factor of n^h (about 26 bits), versus about 48 bits for PQSB. At equal signing work our forgery target is about
22 bits lower: 2^32.1 signer trials buy 58 bits here, versus 80 bits for PQSB-segwit at 2^31.8 **[cited]** PQSB README,
04.12.2026. The bound uses the paper's lemma for the relaxed predicate; we did not re-derive it. **[assumption]**

| Level D | Signer work (expected nonces) | Forgery target (classical) | Time on this box (8 vCPU, C) |
|---|---|---|---|
| (59,59,59,59,59,59) | 2^16.1 | 42 bits | under 0.1 s |
| (58,59,59,59,59,59), used in scenarios | 2^24.1 | 50 bits | about 3 s expected; 0.5 to 10.7 s measured (12 spends, two runs) |
| (57,59,59,59,59,59) | 2^32.1 | 58 bits | about 13 min expected; one run hit after 2^28.8 nonces in 79 s |

**None of these levels is secure.** They are chosen to run on a CPU box. The point of the prototype is the fee
mechanism, which is independent of the level.

Grinder rates measured on the box: Python 63,000 nonces/s; C 0.85 M nonces/s on one thread, 5.84 M nonces/s on
8 threads. The C grinder's first hit matched the Python reference exactly (single thread, same job). **[verified]**

| Scenario (regtest, 05.12.2026) | Result |
|---|---|
| A0. Control: v2, fee 3,500 sat inside the vault spend | Accepted, mined; 1,088 vB, 3.2 sat/vB |
| A. Baseline: v2, fee frozen at 1.01 sat/vB, floor now 2 sat/vB | Rejected, "min relay fee not met". Only repair: a second grind and witness. |
| B. FD ephemeral: v3, fee 0, 0-value P2A (1,102 vB, of which 13 vB anchor) | T alone rejected (expected); package [T, C1] "success", C1 151 vB, 3,760 sat, 3.0 sat/vB; C1 replaced by C2, 10,025 sat, 8.0 sat/vB; T's wtxid unchanged; mined, one grind |
| C. Fee-input sniping on B | C evicted, T stayed in this node's mempool; new child with another fee input accepted for the same T bytes; mined |
| D. FD keep-alive: v3, T pays 2.07 sat/vB + 240-sat P2A | T alone accepted; after sniping T stayed, child evicted; mined |
| N. Negative tests | Changed recipient: rejected (failed CHECKSIG, NULLFAIL). Out-of-range entry index: rejected (OP_VERIFY). Entry from another group: rejected (OP_EQUALVERIFY). Unchanged reference: accepted. |

Cost of fee decoupling per spend: 1,102 + 151 = 1,253 vB versus 1,088 vB for the baseline, about 15% more at the same
feerate (13 vB anchor plus the child). In exchange the fee can be chosen and raised after grinding.

### 4.2 v0.1: stand-in script

Same scenarios with a stand-in script (`OP_SHA256 <h> OP_EQUALVERIFY <pk> OP_CHECKSIG`): identical qualitative
results, anchor overhead 13 vB, child 151 vB. Kept in the research folder, not in this release.

**Not done:** a full PQSB-segwit layout (pool and pins), secure parameters, a GPU grinder, a multi-node network
test, signet (no faucet without an account was found), any security proof, and any external review.

## 5. Candidates considered

| Candidate | Novelty (searched 05.12.2026) | Feasible for us | Impact | Needs top cryptography |
|---|---|---|---|---|
| **Fee decoupling via TRUC + P2A (this draft)** | Not found in QSB/PQB/PQSB repos or papers, nor in web search; PQB explicitly lists the gap | Yes | Medium to high for relayable vaults | No |
| Descriptor and PSBT standard for hash vaults | PQB uses `raw()` descriptors and PSBT for funding only; no cross-scheme standard found | Yes | Depends on wallet adoption | No |
| Deterministic derivation of one-time secrets from a wallet seed | Already done by PQB (BIP85 child per vault) | Yes | Low (exists) | No |
| Batch / multi-input vault spends | PQB: one input per spend; joint grinding is an open research question | No | High | Yes |
| Higher in-flight security for the SegWit variant | Core research of the scheme authors | No | High | Yes |

## 6. Open questions

1. Does adding a P2A output and `nVersion = 3` interact with any scheme-specific digest or pin rule of the full
   PQSB-segwit layout? (In our simplified vault it did not; needs the PQSB authors for theirs.)
2. Network-level behaviour of zero-fee TRUC parents after child eviction across node versions.
3. A quantitative model of fee-input sniping vs. a quantum attacker's key-recovery time.
4. Should a wallet prefer variant 2a (cheaper, cleaner) or 2b (survives without a child)?
5. Formal treatment: does fee decoupling measurably shorten the in-flight window under realistic fee spikes?

## 7. References (accessed 05.12.2026 unless noted)

- QSB paper and code (MIT): https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions (StarkWare blog 26.08.2026)
- PQB whitepaper, code (MIT) and operating rules: https://github.com/fireblocks-labs/pqb (01.12.2026)
- PQSB paper and code (no license file): https://github.com/EspressoSystems/PQSB (Dec. 2026)
- BIP 431 (TRUC), BIP 433 (P2A), BIP 141, BIP 143, BIP 174: https://github.com/bitcoin/bips
- Spark research, "Pay-to-Anchor and V3 Transactions", 11.11.2026
- Cropty, "Bitcoin gets a new quantum defense that costs just $3...", 03.12.2026
- The Block, "Espresso reveals quantum-safe Bitcoin method", 04.12.2026
