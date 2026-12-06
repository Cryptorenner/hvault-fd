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
import json, os, subprocess
from hvault import *
from hvtx import Tx, P2A_SPK, sign, pubkey, sha256, hash160, push, N
import grind_c

BIN = os.environ['BITCOIN_BIN']; DATADIR = os.environ['DATADIR']
D = tuple(int(x) for x in os.environ.get('HV_D', '58,59,59,59,59,59').split(','))
P = Params(h=6, n=20, D=D)
W = 'w'

def cli(*a, wallet=None):
    cmd = [f'{BIN}/bitcoin-cli', '-regtest', f'-datadir={DATADIR}'] + ([f'-rpcwallet={wallet}'] if wallet else []) + \
          [('true' if x is True else 'false' if x is False else str(x)) for x in a]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr.strip())
    try: return json.loads(r.stdout)
    except Exception: return r.stdout.strip()
def mine(n=1): return cli('generatetoaddress', n, cli('getnewaddress', wallet=W))
def in_mempool(txid): return txid in cli('getrawmempool')
def tma(*txs): return cli('testmempoolaccept', json.dumps([t.serialize().hex() for t in txs]))

def send(addr, sats):
    txid = cli('sendtoaddress', addr, f'{sats/1e8:.8f}', wallet=W)
    vout = next(o['n'] for o in cli('getrawtransaction', txid, True)['vout'] if o['scriptPubKey'].get('address') == addr)
    return txid, vout, sats

def det_key(tag): return int.from_bytes(sha256(b'hvault-regtest-fee/' + tag.encode()), 'big') % N
def fee_key(tag):
    sk = det_key(tag); pk = pubkey(sk)
    desc = cli('getdescriptorinfo', f'wpkh({pk.hex()})')['descriptor']
    return dict(sk=sk, pk=pk, addr=cli('deriveaddresses', desc)[0])

PAYOUT_SPK = bytes.fromhex(cli('getaddressinfo', cli('getnewaddress', wallet=W), wallet=W)['scriptPubKey'])
v = Vault(P, derive_secrets(b'hvault-regtest-demo-seed/J', P, 1))
v.addr = cli('decodescript', v.script.hex())['segwit']['address']

def ground(utxo, version=3, fee=0, anchor=True):
    for outer in range(64):
        t = Tx(version=version); t.add_in(utxo[0], utxo[1], utxo[2], seq=0xffffffff)
        t.add_out(utxo[2] - fee, PAYOUT_SPK)
        t.add_out(0, b'\x6a' + push(outer.to_bytes(8, 'little')))
        if anchor: t.add_out(0, P2A_SPK)
        r = grind_c.search(v, t, 0)
        if r['found']: break
    t.vin[0]['witness'] = witness(v, r['zs'], r['hits'])
    return t

def exact_child(parent, fk, u):
    c = Tx(version=3); c.add_in(parent.txid(), 2, 0, seq=0xfffffffd); c.add_in(u[0], u[1], u[2], seq=0xfffffffd)
    c.add_out(0, b'\x6a\x04hvfd')
    sc = b'\x76\xa9\x14' + hash160(fk['pk']) + b'\x88\xac'
    c.vin[1]['witness'] = [sign(fk['sk'], c.sighash143(1, sc)), fk['pk']]
    return c

def submitpackage(*txs):
    try: return cli('submitpackage', json.dumps([t.serialize().hex() for t in txs]))
    except RuntimeError as e: return dict(error=str(e)[:300])

def reasons(res):
    if 'error' in res: return [res['error']]
    return sorted({x.get('error') for x in res.get('tx-results', {}).values() if x.get('error')}) or [res.get('package_msg')]

R = {}
OWNER = fee_key('J/owner-payout')
PAYOUT_SPK = b'\x00\x14' + hash160(OWNER['pk'])        # the vault pays to a key the owner controls

def spend_out(parent, vout, value, fk, extra=None, fee=0, version=2, outs=None):
    c = Tx(version=version); c.add_in(parent.txid(), vout, value, seq=0xfffffffd)
    if extra: c.add_in(extra[0], extra[1], extra[2], seq=0xfffffffd)
    total = value + (extra[2] if extra else 0)
    for o in (outs or [(total - fee, b'\x00\x14' + hash160(pubkey(det_key('J/sink'))))]): c.add_out(*o)
    sc = lambda k: b'\x76\xa9\x14' + hash160(k['pk']) + b'\x88\xac'
    if fk: c.vin[0]['witness'] = [sign(fk['sk'], c.sighash143(0, sc(fk))), fk['pk']]
    if extra: c.vin[1]['witness'] = [sign(extra[3]['sk'], c.sighash143(1, sc(extra[3]))), extra[3]['pk']]
    return c

def outcome(*txs):
    r = submitpackage(*txs)
    return dict(package_msg=r.get('package_msg'), reasons=reasons(r) if r.get('package_msg') != 'success' else [],
                in_mempool=[in_mempool(t.txid()) for t in txs])

# J1: plain CPFP on the owner's output, no anchor, v2
J1 = {}
for tag, fee in (('frozen_1_01_sat_vb', 1_100), ('zero_fee', 0)):
    u = send(v.addr, 100_000); mine()
    p = ground(u, version=2, fee=fee, anchor=False)
    alone = tma(p)[0]
    c = spend_out(p, 0, p.vout[0][0], OWNER, fee=4_000)
    res = outcome(p, c); blk = mine()[0]
    J1[tag] = dict(parent_vsize=p.vsize(), parent_fee=fee, parent_alone=alone.get('reject-reason') or 'accepted',
                   child_vsize=c.vsize(), child_fee=4_000, **res,
                   parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0))
R['J1_plain_cpfp_v2'] = J1

# J2: v2 zero-fee parent with 0-value P2A, keyless child plus a fee coin
u = send(v.addr, 100_000); fk = fee_key('J2/coin'); fu = send(fk['addr'], 5_000) + (fk,); mine()
p = ground(u, version=2, fee=0, anchor=True)
c = spend_out(p, 2, 0, None, extra=fu, fee=5_000, outs=[(0, b'\x6a\x04hvfd')])
res = outcome(p, c); blk = mine()[0]
R['J2_v2_ephemeral_anchor'] = dict(parent_vsize=p.vsize(), child_vsize=c.vsize(), **res,
    parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0))

# J3: pinning a v2 anchor parent with a large child (Core 30+ relays large OP_RETURN outputs by default)
u = send(v.addr, 100_000); atk = fee_key('J3/attacker'); au = send(atk['addr'], 300_000) + (atk,)
ok_ = fee_key('J3/owner-coin'); ou = send(ok_['addr'], 40_000) + (ok_,); mine()
p = ground(u, version=2, fee=0, anchor=True)
FLOOR = cli('getmempoolinfo')['minrelaytxfee'] * 1e5
big = Tx(version=2); big.add_in(p.txid(), 2, 0); big.add_in(au[0], au[1], au[2]); big.add_out(0, b'\x6a' + push(b'\x00' * 40_000))
big.add_out(1_000, b'\x00\x14' + hash160(atk['pk']))
def sign_big(fee):
    big.vout[1] = (au[2] - fee, big.vout[1][1])
    sc = b'\x76\xa9\x14' + hash160(atk['pk']) + b'\x88\xac'
    big.vin[1]['witness'] = [sign(atk['sk'], big.sighash143(1, sc)), atk['pk']]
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
u = send(v.addr, 100_000); fk4 = fee_key('J4/coin'); fu4 = send(fk4['addr'], 5_000); mine()
p = ground(u, version=3, fee=0, anchor=True)
def child_for(t):
    ai = [i for i, o in enumerate(t.vout) if o[1] == P2A_SPK][0]
    c = Tx(version=3); c.add_in(t.txid(), ai, t.vout[ai][0], seq=0xfffffffd)
    c.add_in(fu4[0], fu4[1], fu4[2], seq=0xfffffffd); c.add_out(0, b'\x6a\x04hvfd')
    sc = b'\x76\xa9\x14' + hash160(fk4['pk']) + b'\x88\xac'
    c.vin[1]['witness'] = [sign(fk4['sk'], c.sighash143(1, sc)), fk4['pk']]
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
def seq_change(t): t.vin[0]['seq'] = 0xfffffffe   # enables nLockTime, so the ground locktime decides first
J4['outputs_reordered'] = mutated(swap_outs)
J4['anchor_value_240_from_payment'] = mutated(anchor_240)
J4['nsequence_changed'] = mutated(seq_change)
J4['untouched'] = mutated(lambda t: None); blk = mine()[0]
J4['untouched']['parent_confirmations'] = cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0)
R['J4_witness_mutation'] = J4
R['node'] = cli('getnetworkinfo')['subversion']
print(json.dumps(R, indent=1))
