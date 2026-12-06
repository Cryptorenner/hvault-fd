# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Scenario J: alternatives and witness mutation. Regtest only, demo parameters, test keys.

J1  Plain CPFP without an anchor: a v2 vault spend with its fee frozen below the floor (as in A), or at zero
    fee, is bumped by a v2 child that spends the owner's own payment output (1p1c package relay).
J2  Zero-fee v2 parent with a 0-value P2A (ephemeral dust outside TRUC), with a keyless child.
J3  Pinning without TRUC: on a v2 zero-fee parent with an anchor, a third party attaches a large, low-feerate
    child; we record what the owner then has to pay to replace it. With TRUC the child is capped at 1,000 vB.
J4  Witness mutation of a ground v3 T, submitted with a valid child so that only script checks decide:
    hashtype byte of a short signature T_l or of an opening, output order, anchor value, nSequence.
"""
from regtest import *


R = {}
OWNER = fee_key('J/owner-payout')
PAYOUT_SPK = OWNER['spk']                               # the vault pays to a key the owner controls
_ground = ground
def ground(u, version=3, fee=0, anchor=True): return _ground(v, u, PAYOUT_SPK, version, fee, anchor)

def spend_out(parent, vout, value, fk, extra=None, fee=0, version=2, outs=None):
    c = Tx(version=version); c.add_in(parent.txid(), vout, value, seq=0xfffffffd)
    if extra: c.add_in(extra[0], extra[1], extra[2], seq=0xfffffffd)
    total = value + (extra[2] if extra else 0)
    for o in (outs or [(total - fee, b'\x00\x14' + hash160(pubkey(det_key('J/sink'))))]): c.add_out(*o)
    if fk: sign_input(c, 0, fk)
    if extra: sign_input(c, 1, extra[3])
    return c

# J1: plain CPFP on the owner's output, no anchor, v2
J1 = {}
for tag, fee in (('frozen_1_01_sat_vb', 1_100), ('zero_fee', 0)):
    v, u = vault_utxo('J'); mine()
    p = ground(u, version=2, fee=fee, anchor=False)
    alone = tma(p)[0]
    c = spend_out(p, 0, p.vout[0][0], OWNER, fee=4_000)
    res = outcome(p, c); blk = mine()[0]
    J1[tag] = dict(parent_vsize=p.vsize(), parent_fee=fee, parent_alone=alone.get('reject-reason') or 'accepted',
                   child_vsize=c.vsize(), child_fee=4_000, **res,
                   parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0))
R['J1_plain_cpfp_v2'] = J1

# J2: v2 zero-fee parent with 0-value P2A, keyless child plus a fee coin
v, u = vault_utxo('J'); fk = fee_key('J2/coin'); fu = send(fk['addr'], 5_000) + (fk,); mine()
p = ground(u, version=2, fee=0, anchor=True)
c = spend_out(p, 2, 0, None, extra=fu, fee=5_000, outs=[(0, b'\x6a\x04hvfd')])
res = outcome(p, c); blk = mine()[0]
R['J2_v2_ephemeral_anchor'] = dict(parent_vsize=p.vsize(), child_vsize=c.vsize(), **res,
    parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0))

# J3: pinning a v2 anchor parent with a large child (Core 30+ relays large OP_RETURN outputs by default)
v, u = vault_utxo('J'); atk = fee_key('J3/attacker'); au = send(atk['addr'], 300_000) + (atk,)
ok_ = fee_key('J3/owner-coin'); ou = send(ok_['addr'], 40_000) + (ok_,); mine()
p = ground(u, version=2, fee=0, anchor=True)
FLOOR = cli('getmempoolinfo')['minrelaytxfee'] * 1e5
big = Tx(version=2); big.add_in(p.txid(), 2, 0); big.add_in(au[0], au[1], au[2]); big.add_out(0, b'\x6a' + push(b'\x00' * 40_000))
big.add_out(1_000, b'\x00\x14' + hash160(atk['pk']))
def sign_big(fee):
    big.vout[1] = (au[2] - fee, big.vout[1][1])
    sign_input(big, 1, atk)
sign_big(1_000); afee = int(FLOOR * (p.vsize() + big.vsize())) + 10; sign_big(afee)
res_big = outcome(p, big)
def owner_child(fee):
    return spend_out(p, 2, 0, None, extra=ou, fee=fee, outs=[(ou[2] - fee, b'\x00\x14' + hash160(pubkey(det_key('J3/owner-back'))))] if ou[2] > fee else [(0, b'\x6a\x04hvfd')])
f_small = int(4 * FLOOR * (p.vsize() + 150))                         # about twice the attacker's package feerate
small_hi = owner_child(f_small); r_small = outcome(small_hi)
r_need = outcome(owner_child(40_000))                                # the owner's whole 40,000-sat coin as fee
R['J3_pinning_without_truc'] = dict(attacker_child_vsize=big.vsize(), attacker_fee=afee,
    attacker_pkg_rate=round(afee / (p.vsize() + big.vsize()), 2), attacker_package=res_big,
    owner_small_child_fee=f_small, owner_small_child_pkg_rate=round(f_small / (p.vsize() + small_hi.vsize()), 2),
    owner_small_child=r_small, owner_child_fee_40000=r_need)
mine()

# J4: witness mutation of a ground v3 T, with a valid child
v, u = vault_utxo('J'); fk4 = fee_key('J4/coin'); fu4 = send(fk4['addr'], 5_000); mine()
p = ground(u, version=3, fee=0, anchor=True)
def child_for(t):
    ai = [i for i, o in enumerate(t.vout) if o[1] == P2A_SPK][0]
    c = Tx(version=3); c.add_in(t.txid(), ai, t.vout[ai][0], seq=0xfffffffd)
    c.add_in(fu4[0], fu4[1], fu4[2], seq=0xfffffffd); c.add_out(0, b'\x6a\x04hvfd')
    sign_input(c, 1, fk4)
    return c
def mutated(f):
    t = Tx(version=p.version, locktime=p.locktime); t.vin = [dict(x, witness=list(x['witness'])) for x in p.vin]
    t.vout = list(p.vout); f(t); return outcome(t, child_for(t))
h = P.h
def set_ht(idx, ht): return lambda t: t.vin[0]['witness'].__setitem__(idx, t.vin[0]['witness'][idx][:-1] + bytes([ht]))
J4 = {}
for name, idx in (('short_sig_T_pos0', 4 * (h - 1)), ('short_sig_T_pos5', 0), ('opening_sigma_pos0', 4 * (h - 1) + 3)):
    for ht in (0x02, 0x03, 0x81):
        J4[f'{name}_hashtype_{ht:#04x}'] = mutated(set_ht(idx, ht))
def swap_outs(t): t.vout = [t.vout[1], t.vout[0], t.vout[2]]
def anchor_240(t): t.vout = [(t.vout[0][0] - 240, t.vout[0][1]), t.vout[1], (240, P2A_SPK)]
def seq_change(t): t.vin[0]['seq'] = 0xfffffffe   # enables nLockTime, so the ground locktime is checked before the script
J4['outputs_reordered'] = mutated(swap_outs)
J4['anchor_value_240_from_payment'] = mutated(anchor_240)
J4['nsequence_changed'] = mutated(seq_change)
J4['untouched'] = mutated(lambda t: None); blk = mine()[0]
J4['untouched']['parent_confirmations'] = cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0)
R['J4_witness_mutation'] = J4
R['node'] = cli('getnetworkinfo')['subversion']
print(json.dumps(R, indent=1))
