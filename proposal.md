# Fee-Decoupled Spends for Relayable Hash-Based Bitcoin Vaults

**Draft for discussion. Not reviewed. Do not use with real funds.**
Status: working draft v0.4, 5 December 2026 (v0.1 used a stand-in script; v0.2 uses a real hash-based vault; v0.3 adds fee-coin rules, section 3.1; v0.4 adds measured repeated eviction and multi-node relay, scenarios G and H; review fixes of 6 December 2026 add scenario I, confirmed funding and the re-grind question; review 2 adds scenario J, a 32-byte random nonce and disjoint acceptance windows, with all measurements re-run; scenario K compares a fee coin inside the vault spend, as in six mainnet spends, with the fee coin in the child). Author: CRYPTORENNER UG research draft (René Schönberger).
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

Of these, only PQSB-segwit spends relay under standard policy, inside a P2WSH output. We observe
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
  `EspressoSystems/PQSB` for rbf, cpfp, anchor, bump, package, TRUC, P2A on 05.12.2026 (only false positives),
  repeated on 06.12.2026 at commit `bf36c86` with the same result.
- PQSB is one-time as well: the paper's security statement assumes "each base key releases at most one
  signature" (section 3), and the signer refuses a second spend of a lock because "it would show more openings".
  **[cited]** PQSB paper; `docs/p2wsh.md` and `docs/pqsb-app.md` in `EspressoSystems/PQSB`, read 06.12.2026.

### 1.2 Why it matters

1. **Stuck spend.** If the mempool fee floor rises between grind and broadcast, the spend does not relay on its
   own, and RBF would need a new witness, which is forbidden. If the spend pays to an output the owner controls,
   an ordinary v2 child of that output can still bump it through 1p1c package relay, even at zero fee
   **[verified]** scenario J1, Core 32.1. That repair is not available when no output belongs to the fee payer,
   it spends the key of the payment or change output in the mempool, and it can be pinned by anyone else who can
   spend an output of the spend (J3).
2. **In-flight time is security.** For relayable hash-vault spends the forger works while the spend is
   unconfirmed. A spend that waits in the mempool because its frozen fee is too low gives the forger more time,
   and the owner cannot react. **[assumption]** follows from the PQSB argument in 1.1.
3. **Grind latency vs. fee timing.** PQSB-segwit at 91 bits takes about half an hour on an RTX 5090
   **[cited]** PQSB paper. With a frozen fee the owner must guess the fee that far ahead. This point has become
   weaker for the default level: the PQSB README (commit `bf36c86`, 06.12.2026) lists about a second on an RTX
   5090 and about 73 s on a laptop GPU at 80 bits, and the authors announced a faster SegWit signer on
   06.12.2026. At those speeds the owner can grind at broadcast time with the current fee. It still applies to
   higher levels (88 bits: about 4 min on an RTX 5090, about 5 h on a laptop GPU) and to spends ground ahead of
   time. Fast grinding does not allow re-grinding after broadcast: see point 1 and section 3, "Re-grinding
   instead of a child".

## 2. Specification

A **fee-decoupled hash-vault spend (FD spend)** is a transaction T that spends a SegWit hash-vault output and:

1. has `nVersion = 3` (TRUC, BIP 431);
2. pays **zero fee** (ephemeral variant, 2a) **or** a fee at least at the expected minimum relay rate
   (keep-alive variant, 2b);
3. contains exactly one P2A output, `scriptPubKey = OP_1 <0x4e73>` (BIP 433), with value 0 in variant 2a or
   at least the P2A dust threshold (240 sat) in variant 2b;
4. keeps all other outputs (payment, change to a fresh vault, and any nonce output of the scheme, such as the
   32-byte `OP_RETURN` in the PQSB paper, which this prototype also uses; the PQSB implementation varies
   nLockTime and nSequence instead) unchanged;
5. keeps the scheme's own rules for `nSequence` (BIP 68 disabled, as PQSB already does with
   `SEQ_NO_RELATIVE`) and `nLockTime`;
6. is ground and signed by the scheme **once**. The wallet records "witness published" before broadcast
   (as PQB's journal does) and never produces a second witness for the same lock;
7. spends a **confirmed** vault output. BIP 431 rule 2 forbids a TRUC transaction with an unconfirmed non-TRUC
   ancestor, and rule 3 allows only one unconfirmed ancestor, so with an unconfirmed (v2 or v3) funding the child
   C could not be added. **[cited]** BIP 431; **[verified]** scenario I1.

A **fee child** C:

1. has `nVersion = 3` and vsize at most 1,000 vB (TRUC child limit);
2. spends the P2A output of T (empty witness) plus one or more ordinary fee inputs;
3. is freely re-signable; fee bumping is done **only** by replacing C (RBF of the child), never T;
4. should follow the fee-coin rules in section 3.1: fresh single-use coins, no change, bump by adding.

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
| TRUC size limits | PQSB-segwit spends are about 1,060 to 1,076 vB with the current lock with pins; spends of the earlier lock without pins on mainnet were 1,120 to 1,130 vB; the paper bounds the 79-commitment lock at 1,103 vB. All far below the TRUC parent limit of 10,000 vB. | [cited] PQSB README and paper; [verified] mainnet spends via a public explorer, 06.12.2026; [cited] BIP 431 |
| Txid malleability | SegWit txids exclude the witness, so a third party cannot change T's txid; C stays valid. | [verified] by construction of BIP 141; legacy excluded |
| Anyone can spend the anchor | A stranger can attach his own child spending the anchor. It conflicts with the owner's child on the same input, so it is an ordinary replacement and must pay more; a stranger can only raise the package fee. TRUC limits his child to 1,000 vB and forbids it other unconfirmed parents, which bounds absolute-fee pinning (BIP 431). Sibling eviction only matters for a second child that spends another output of T (the payment), i.e. the recipient. | [cited] BIP 431/433 design; [verified] G3: an attacker's anchor child needed 3,850 sat against the owner's 3,800 and T confirmed, paid by him; [assumption] no new pinning vector for this case |
| Fee-input sniping (quantum) | C's fee input is an ordinary ECDSA input. A quantum attacker could derive its key and double-spend it, evicting C. With the rules in 3.1 his transaction must pay more than C's whole fee, but the stolen coin covers almost all of it: his net cost is the replacement premium, 18 sat at 0.1 sat/vB incremental relay fee, while the owner loses the coin. The owner re-attaches a new child to the same T. Not removed. | [verified] regtest, scenarios C, E, G; relay of eviction and re-attach [verified] on four local regtest nodes (H) |
| Repeated eviction (delay) | One recovered key per block keeps T out of every block: 20 of 20 blocks in G1, at 18 sat net per block for the attacker and 3,800 sat (one coin) per block for the owner. With the fee split over two coins and one key per block the attacker pays 2,018 sat per block (G2). T confirmed in the next block once he stopped. Whether a key can be recovered between re-attach and the next block is not measured. | [verified] regtest, single node (G); key-recovery race [assumption] |
| Why TRUC and not v2 | A v2 zero-fee parent with a 0-value P2A also relays as a package (J2), and v2 avoids the confirmed-funding rule. But anyone can then attach a large child to the anchor and pin the spend: in J3 a 40,166 vB child at 2.0 sat/vB made the owner's 40,000-sat child fail. TRUC caps such a child at 1,000 vB. | [verified] J2, J3; [cited] BIP 431 |
| Fee coin inside the vault spend | If the fee is paid by an ordinary coin that is a second input of the vault spend, the vault witness commits to that coin. A conflicting spend of the fee coin replaces the vault spend (full RBF, no signal needed) and makes it permanently invalid; moving the vault coin then needs a second signature for the same lock, with its openings already public. 6 of 230 PQSB spends in the PQSB explorer list up to block 979,008 are built this way (1 P2TR, 5 P2WPKH fee coins); PQSB's own builder makes one input and one output, so these come from other tools. With the fee coin in C, a conflict only removes C and T stays valid. | [verified] K1, K2, K3 on regtest; mainnet count from https://quantum.espressosys.com/index.json (read 06.12.2026) and the transactions on mempool.space; builder in PQSB `qsb2/cli.py` at bf36c86 |
| Policy, not consensus | T is consensus-valid in any form; its relay depends on TRUC, P2A and ephemeral-dust policy (Core 28.0 and 29.0 or later) and on 1p1c package relay, which Core's 31.0 release notes call not yet reliable under adversarial conditions. | [cited] Bitcoin Core release notes 28.0, 29.0, 31.0 |
| Confirmed funding | T can only be broadcast with its child once the vault output is confirmed (BIP 431 rules 2 and 3). A lock funded and spent at once waits one block. | [verified] I1: rejected with `TRUC-violation` while the v2 funding was unconfirmed, the same bytes accepted and mined one block later |
| Re-grinding instead of a child | A higher-fee version of T is a new message and in general opens other committed entries, which the scheme's bound does not cover (see 1.1). T's witness cannot be reused for a fee-paying variant. Faster grinding does not change this. How many bits a second opening costs depends on the layout; not computed here. | [cited] PQSB paper sec. 3, PQSB docs; [verified] I2: v3 and v2 variants with a fee, with or without anchor, all fail script verification |
| Competing forged spend | A forger who finds T' must outbid T's package. With FD the owner can respond by bumping C; without FD the owner cannot respond at all. | [assumption] |
| Pre-grinding | A zero-fee T can be ground days ahead (e.g. an emergency sweep to own cold storage) at a higher security level, because the fee is chosen at broadcast. | [assumption] use case, not measured |
| Zero-fee parent eviction | Ephemeral-dust parents rely on package relay; peer support depends on node version (P2A spend standard since Core 28.0, ephemeral dust since Core 29.0). Between Core 32.1 nodes the package, a bump, an eviction and a re-attach all relayed over two hops, and T stayed in every mempool after its child was evicted. A node that connected later did not get T or its child. | [cited] Spark research 11.11.2026; [verified] H, four local regtest nodes, one Core version; real network and older versions not measured |

### 3.1 The fee input under a quantum attacker

T is protected by hash commitments. C is not: its fee input is a P2WPKH coin, and the public key is in the mempool
from the moment C is broadcast until it confirms. A quantum attacker who recovers that key in time can spend the
coin elsewhere and evict C. He cannot touch T, but T then sits without a fee (ephemeral variant) or at its floor
fee (keep-alive variant). We looked at three ways to deal with this.

**(a) Single-use fee coins without change (built, scenario E).** Rules for the wallet:

1. Fee coins are fresh P2WPKH (or P2WSH) outputs whose key was never revealed. At rest only HASH160 of the key is
   on chain, so a long-exposure attack has nothing to work with. The coins can be prepared days ahead; what matters
   is that each key is used once. Note that an xpub or descriptor that leaks also reveals keys.
2. A coin's value is the fee. C has no change output, only an empty `OP_RETURN`. An attacker who wants the coin
   has to replace C, so BIP 125 style rules make him pay more than C's total fee. With the stolen coin alone that
   is impossible, so the snipe is always a loss for him, but the loss can be as small as the replacement premium
   (18 sat in scenario G); the coin itself is lost to the owner either way. With change, as in v0.2, the attacker could keep most of
   the coin (in scenario C about 46,000 of 50,000 sat).
3. When C is evicted, the wallet re-attaches a new child with the next unused coin to the same bytes of T.
4. A bump adds a coin rather than replacing one. A coin whose key was shown in a replaced child would otherwise
   stay on chain with an exposed key.
5. Prefer the keep-alive variant when the floor is predictable: the part of the fee paid inside T needs no key.

Measured (regtest, coins of 3,000, 6,000 and 12,000 sat, T 1,125 vB at 0 fee) **[verified]**:

| Step | Result |
|---|---|
| C1 = anchor + 3,000-sat coin, 135 vB | package accepted, 2.38 sat/vB for the package |
| Snipe with the stolen coin only (94 vB, all value as fee) | rejected, `insufficient fee` |
| Snipe with 20,000 sat of the attacker's own money, fee 3,800 sat | accepted, C1 evicted, T stays; attacker net -800 sat (a chosen margin; the minimum is the premium, 18 sat, see G) |
| Re-attach C2 = anchor + 6,000-sat coin | accepted 43 ms after the eviction (build, sign, submit; 53 to 62 ms in two earlier runs) |
| Bump C3 = anchor + 6,000 + 12,000 sat, 203 vB | replaces C2, 13.55 sat/vB for the package |
| Snipe the 6,000-sat coin out of C3 | rejected, `insufficient fee` (would need more than 18,000 sat) |
| Block | T and C3 confirmed, T's wtxid unchanged, one grind, no revealed key left unspent |

Size: 135 vB for one coin, 68 vB per extra coin, so 13 coins fit in a TRUC child. With coins in doubling steps,
each bump roughly doubles the fee. The cost is that the wallet has to keep a ladder of small coins ready; each one
costs about 31 vB to create and 68 vB to spend.

**(b) A hash-locked fee input (tested, does not work).**
- A hash-vault coin as fee input: the child is about 1,154 vB (varies by 1 vB with DER lengths), of which about 1,029 vB is the vault input, over the 1,000 vB
  TRUC child limit. Rejected by Core 32.1. PQSB-segwit spends are bounded at 1,103 vB in the paper, so a full
  PQSB coin does not fit either. A v3 parent cannot have a non-v3 child, so there is no way around the limit.
  **[verified]** for our vault; **[cited]** BIP 431, PQSB paper.
- A plain hashlock (`OP_SHA256 <h> OP_EQUAL`): spending it reveals the preimage, which is not bound to the
  transaction. A third party with no keys read it from the mempool and replaced C, keeping 45,885 of 50,000 sat.
  Worse than ECDSA. **[verified]**

**(c) Other ideas we looked at.**
- A reserve in the anchor itself, burned by a keyless child (P2A input, `OP_RETURN` output). Nobody can skim it,
  since any other child must pay more than the full reserve. But the fee is fixed at grind time again, and paying
  the same amount inside T (keep-alive variant) is smaller. Not built.
- Paying the miner out of band (accelerator services). No key in the mempool at all, but it relies on one pool
  and gives up open relay. Not built.
- A post-quantum signature for the fee input (for example the hash-based signature drafts discussed on Delving
  Bitcoin and the bitcoin-dev list in 2026). This is the real fix and needs a soft fork. **[cited]**

**How large is the window.** Babbush et al. estimate 18 to 23 minutes per secp256k1 key on a hypothetical
superconducting machine with fewer than 500,000 physical qubits, about 9 to 12 minutes with precomputation
**[cited]** arXiv:2603.28846. With blocks as a Poisson process at 10 minutes, the chance that C is still
unconfirmed after t minutes is e^(-t/10): 41% at 9 min, 30% at 12, 17% at 18, 10% at 23, under 0.3% at one hour.
The slower designs (days, for example Cain et al. at about 10 days) have no realistic chance against a spend that
pays a normal fee **[assumption]** standard model, ignores fee competition. In the cases where the attacker is in
time, one recovered key buys him one eviction. Net of the stolen coin it costs him only the replacement premium
(18 sat in G); the owner loses the coin and answers with the next one.

**Repeated eviction, measured (scenario G, v0.4).** Worst case for the owner: each eviction lands after the
re-attach and right before the block. With one 3,800-sat coin per child, T was kept out of 20 of 20 blocks. Each
round the attacker's smallest accepted fee was the child's fee + 18 sat (equal fee: `insufficient fee`), so his
net cost was 18 sat per block, while the owner lost 3,800 sat per block. With two 2,000-sat coins per child and
one recovered key per round, the attacker paid 2,018 sat net per block (5 of 5 blocks delayed). Splitting the fee
over k coins raises a one-key eviction to about (k-1)/k of the fee (arithmetic; only k = 1, 2 run). Replacing the
child through the anchor instead (G3) got T confirmed, paid by the attacker. After the attacker stopped, T
confirmed in the next block every time. **[verified]** regtest, Core 32.1. Not measured: whether a key can be
recovered between the owner's re-attach (42 to 90 ms with one coin, 80 to 109 ms with two, including signing) and the next block.

**Multi-node relay (scenario H, v0.4).** Four local Core 32.1 regtest nodes, A - B - C in a line, D late. The
package reached C over two hops in 12.80 s, a bump in 15.71 s, an eviction sent from C reached A in 5.11 s with T
staying in all mempools, and a re-attach reached C in 11.58 s (initial v0.4 run: 4.85, 4.68, 18.14 and 5.46 s). A block mined on C confirmed T on all nodes. T alone
was not relayed (zero fee), and node D, which connected afterwards, did not receive T or its child within 30 s.
**[verified]** one run each, one Core version, default (random) relay delays.

**What stays open.** The key-recovery race against the block interval, a miner with a quantum computer (not bound
by mempool RBF rules), older node versions and the real network.

## 4. Prototype and results

### 4.1 Real hash-based vault (since v0.2)

Code: `hvault/` (own Python: vault script, secrets, witness, scenarios), `grinder/grind.c` (own C nonce search),
`run.sh`. Bitcoin Core 32.1.0 (SHA256SUMS hash verified), regtest, `-minrelaytxfee` = 2 sat/vB to emulate a fee
floor that rose after grinding. No PQSB code was used or copied (no license file as of 05.12.2026); the
construction was implemented from the paper's mathematics (sections 5.2 to 5.4 and 6). **[verified]**

**The vault (hvault).** P2WSH script, 2,798 bytes, 191 non-push opcodes, 6 positions, 20 committed entries per
position (HASH160 commitments of DER signatures with the fixed small-r nonce), distance predicate checked with four
ECDSA verifications per position across OP_CODESEPARATOR contexts. Spend: 1,113 vB with the 32-byte nonce output (1,088 vB with the 8-byte counter up to v0.4; varies by 1 vB with DER lengths), 31 witness items,
standard under default policy. **[verified]**

**Deviation from PQSB-segwit (important).** Our script layout is our own and simpler: one fixed group of n entries per
position, instead of PQSB's pool with pins. The forger therefore has one arrangement and the signer a selection
factor of n^h (about 26 bits), versus about 48 bits for PQSB. At equal signing work our forgery target is about
22 bits lower: 2^32.1 signer trials buy 58 bits here, versus 80 bits for PQSB-segwit at 2^31.8 **[cited]** PQSB README,
04.12.2026. The bound uses the paper's lemma for the relaxed predicate; we did not re-derive it. **[assumption]**
Two deviations from the paper's model were found in review and fixed on 06.12.2026. (1) Nonce: up to v0.4 an
8-byte counter plus nLockTime (under 2^38 values, predictable; the paper treats predictable nonces as outside its
model, Remark 3). Now every grind attempt draws a uniform 32-byte rho from `os.urandom` into a zero-value
`OP_RETURN`, as in the paper's construction (sec. 4.3); a seeded mode exists for tests only. Inside an attempt the
grinder still counts nLockTime upwards, so the trials of one attempt share rho: the challenges stay unpredictable,
but this is not literally one fresh nonce per trial. Cost: 24 vB more per spend. (2) Key generation: the paper
requires all acceptance windows W_L +- s_j of a list to be pairwise disjoint (sec. 5.2). The old derivation did not
enforce this (194 overlapping pairs in 5 demo vaults); `derive_secrets` now redraws a secret whose windows would
meet another, `Vault` refuses overlapping secrets, and the offline test finds 0 overlaps in 150 vaults and detects
planted overlaps. **[verified]** code, tests and paper.

| Level D | Signer work (expected nonces) | Forgery target (classical) | Time on this box (8 vCPU, C) |
|---|---|---|---|
| (59,59,59,59,59,59) | 2^16.1 | 42 bits | under 0.1 s |
| (58,59,59,59,59,59), used in scenarios | 2^24.1 | 50 bits | about 3 s expected; 0.5 to 10.7 s measured (12 spends, two runs) |
| (57,59,59,59,59,59) | 2^32.1 | 58 bits | about 13 min expected; one run hit after 2^28.8 nonces in 79 s |

**None of these levels is secure.** They are chosen to run on a CPU box. The point of the prototype is the fee
mechanism, which is independent of the level.

Grinder rates measured on the box: Python 63,000 nonces/s; C 0.85 M nonces/s on one thread, 5.84 M nonces/s on
8 threads. The C grinder's hit matched the Python reference exactly (single thread, same job). **[verified]**

| Scenario (regtest, 05.12.2026) | Result |
|---|---|
| A0. Control: v2, fee 3,500 sat inside the vault spend | Accepted, mined; 1,113 vB, 3.14 sat/vB |
| A. Baseline: v2, fee frozen at 0.99 sat/vB, floor now 2 sat/vB | Rejected alone, "min relay fee not met". Repair by RBF would need a second grind and witness; plain CPFP from an owner-controlled output works (J1). |
| B. FD ephemeral: v3, fee 0, 0-value P2A (1,126 vB, of which 13 vB anchor) | T alone rejected (expected); package [T, C1] "success", C1 151 vB, 3,832 sat, 3.0 sat/vB; C1 replaced by C2, 10,217 sat, 8.0 sat/vB; T's wtxid unchanged; mined, one grind |
| C. Fee-input sniping on B | C evicted, T stayed in this node's mempool; new child with another fee input accepted for the same T bytes; mined |
| D. FD keep-alive: v3, T pays 2.03 sat/vB + 240-sat P2A | T alone accepted; after sniping T stayed, child evicted; mined |
| E. Fee coins without change, bump by adding | see section 3.1; attacker's snipe rejected or at a loss, re-attach in under 100 ms, mined |
| F. Hash-locked fee input | hash-vault coin: child about 1,154 vB, TRUC limit hit; plain hashlock: coin taken by a third party without keys |
| G. Repeated eviction (v0.4) | T delayed 20 of 20 blocks; attacker net 18 sat per block (one coin per child) or 2,018 sat (two coins); owner loses the evicted coin; anchor route confirms T |
| H. Multi-node relay (v0.4) | 4 local nodes: package, bump, eviction, re-attach relayed over two hops in 1 to 16 s (initial run 2 to 18 s); late node got nothing; block on C confirmed T everywhere |
| I. Preconditions and binding (review fixes) | I1: unconfirmed v2 funding, package rejected (`TRUC-violation`), accepted and mined after one block. I2: T's witness reused with a fee inside (v3 or v2, with or without anchor): all fail script verification; untouched T mined with its child |
| J. Alternatives and mutation (review 2) | J1: v2 spend paying to an owner key, frozen fee or zero fee, rescued by a v2 child of that output. J2: v2 zero-fee parent with a 0-value P2A relays as a package (no TRUC needed). J3: on a v2 anchor parent a third party's 40,166 vB child at 2.0 sat/vB blocks the owner, whose 40,000-sat child is rejected (attacker paid 82,594 sat). J4: hashtype-byte, output-order and anchor-value mutations of T rejected by script, nSequence change rejected as non-final |
| K. Fee coin inside the vault spend | K1 (P2WPKH) and K2 (P2TR): v2 vault spend with the fee coin as second input, nSequence 0xffffffff on both inputs: a conflicting spend of the fee coin replaced it, after the next block the same spend is `missing-inputs`, the vault coin is unspent, and its published witness with another fee coin fails script verification. K3: fee coin in the child, the conflict removed only the child, T stayed and was mined with a new child |
| Offline (review 2) | 150 derived vaults at three levels: 0 overlapping acceptance windows; planted overlap and self-overlapping secret detected, Vault refuses them; nonce 32 bytes from os.urandom, fresh per call; seeded mode reproducible |
| N. Negative tests | Changed recipient: rejected (failed CHECKSIG, NULLFAIL). Out-of-range entry index: rejected (OP_VERIFY). Entry from another group: rejected (OP_EQUALVERIFY). Unchanged reference: accepted. |

Cost of fee decoupling per spend: 1,126 + 151 = 1,277 vB versus 1,113 vB for the baseline, about 15% more at the same
feerate (13 vB anchor plus the child). In exchange the fee can be chosen and raised after grinding.

### 4.2 v0.1: stand-in script

Same scenarios with a stand-in script (`OP_SHA256 <h> OP_EQUALVERIFY <pk> OP_CHECKSIG`): identical qualitative
results, anchor overhead 13 vB, child 151 vB. Kept in the research folder, not in this release.

**Not done:** a full PQSB-segwit layout (pool and pins), secure parameters, a GPU grinder, a network test beyond
four local regtest nodes, signet (no faucet without an account was found), any security proof, and any external review.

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
2. Network-level behaviour of zero-fee TRUC parents after child eviction across node versions. (v0.4: works between
   Core 32.1 regtest nodes, scenario H; other versions and the real network open.)
3. Fee-input sniping: a better model than e^(-t/10) that includes fee competition and repeated evictions, and a
   multi-node test of re-attaching children. (v0.4: cost per block measured in G, multi-node re-attach in H; the
   key-recovery race is still unmodelled.)
4. Should a wallet prefer variant 2a (cheaper, cleaner) or 2b (survives without a child)?
5. Formal treatment: does fee decoupling measurably shorten the in-flight window under realistic fee spikes?

## 7. References (accessed 05.12.2026 unless noted)

- QSB paper and code (MIT): https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions (StarkWare blog 26.08.2026)
- PQB whitepaper, code (MIT) and operating rules: https://github.com/fireblocks-labs/pqb (01.12.2026)
- PQSB paper and code (no license file): https://github.com/EspressoSystems/PQSB (Dec. 2026; re-read at commit bf36c86 on 06.12.2026)
- BIP 431 (TRUC), BIP 433 (P2A), BIP 141, BIP 143, BIP 174: https://github.com/bitcoin/bips
- Babbush et al., resource estimates for breaking elliptic curve keys, arXiv:2603.28846 (30.03.2026, revised
  15.04.2026)
- Cain et al., "Shor's algorithm is possible with as few as 10,000 reconfigurable atomic qubits", arXiv:2603.28627
- Spark research, "Pay-to-Anchor and V3 Transactions", 11.11.2026
- Cropty, "Bitcoin gets a new quantum defense that costs just $3...", 03.12.2026
- The Block, "Espresso reveals quantum-safe Bitcoin method", 04.12.2026
