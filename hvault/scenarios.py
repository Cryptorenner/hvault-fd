# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Regtest scenarios: fee-decoupled hash-vault spends (v3 + P2A + CPFP child). Demo parameters, not secure."""
import json, os, subprocess, sys, time
from hvault import *
from hvtx import Tx, P2A_SPK, sign, pubkey, sha256, hash160, push, N
import grind_c

BIN = os.environ['BITCOIN_BIN']; DATADIR = os.environ['DATADIR']
D = tuple(int(x) for x in os.environ.get('HV_D', '58,59,59,59,59,59').split(','))
P = Params(h=6, n=20, D=D)

def cli(*a, wallet=None):
    cmd = [f'{BIN}/bitcoin-cli', '-regtest', f'-datadir={DATADIR}'] + ([f'-rpcwallet={wallet}'] if wallet else []) + \
          [('true' if x is True else 'false' if x is False else str(x)) for x in a]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr.strip())
    try: return json.loads(r.stdout)
    except Exception: return r.stdout.strip()
W = 'w'
def mine(n=1): return cli('generatetoaddress', n, cli('getnewaddress', wallet=W))
def in_mempool(txid): return txid in cli('getrawmempool')
def tma(*txs): return cli('testmempoolaccept', json.dumps([t.serialize().hex() for t in txs]))
def fee_of(t): return t.vin[0]['amount'] - sum(v for v, _ in t.vout)

def fund(addr, sats):
    txid = cli('sendtoaddress', addr, f'{sats/1e8:.8f}', wallet=W); mine()
    vout = next(o['n'] for o in cli('getrawtransaction', txid, True)['vout'] if o['scriptPubKey'].get('address') == addr)
    return txid, vout, sats

VAULT_N = [0]
def new_vault():
    VAULT_N[0] += 1
    v = Vault(P, derive_secrets(b'hvault-regtest-demo-seed', P, VAULT_N[0]))
    v.addr = cli('decodescript', v.script.hex())['segwit']['address']
    return v

def det_key(tag): return int.from_bytes(sha256(b'hvault-regtest-fee/' + tag.encode()), 'big') % N
def fee_key(tag):
    sk = det_key(tag); pk = pubkey(sk)
    desc = cli('getdescriptorinfo', f'wpkh({pk.hex()})')['descriptor']
    return dict(sk=sk, pk=pk, spk=b'\x00\x14' + hash160(pk), addr=cli('deriveaddresses', desc)[0])

PAYOUT_SPK = bytes.fromhex(cli('getaddressinfo', cli('getnewaddress', wallet=W), wallet=W)['scriptPubKey'])
GRINDS = []

def ground_spend(v, utxo, fee, version, anchor_value=None, tag=''):
    # inner nonce nLockTime (nSequence final), outer nonce in an 8-byte OP_RETURN
    t_all = time.time(); tries = 0
    for outer in range(64):
        t = Tx(version=version); t.add_in(utxo[0], utxo[1], utxo[2], seq=0xffffffff)
        t.add_out(utxo[2] - fee - (anchor_value or 0), PAYOUT_SPK)
        t.add_out(0, b'\x6a' + push(outer.to_bytes(8, 'little')))
        if anchor_value is not None: t.add_out(anchor_value, P2A_SPK)
        r = grind_c.search(v, t, 0); tries += r['tries']
        if r['found']: break
    t.vin[0]['witness'] = witness(v, r['zs'], r['hits'])
    GRINDS.append(dict(tag=tag, tries=tries, seconds=round(time.time() - t_all, 2), outer_nonces_used=outer + 1))
    return t

def child(parent, anchor_vout, anchor_value, fk, futxo, target_pkg_rate):
    c = Tx(version=3); c.add_in(parent.txid(), anchor_vout, anchor_value, seq=0xfffffffd)
    c.add_in(futxo[0], futxo[1], futxo[2], seq=0xfffffffd); c.add_out(0, fk['spk'])
    sc = b'\x76\xa9\x14' + hash160(fk['pk']) + b'\x88\xac'
    def signit(fee):
        c.vout[0] = (anchor_value + futxo[2] - fee, fk['spk'])
        c.vin[1]['witness'] = [sign(fk['sk'], c.sighash143(1, sc)), fk['pk']]
    signit(1000)
    fee = int(target_pkg_rate * (parent.vsize() + c.vsize())) - fee_of(parent) + 1
    signit(fee); return c, fee

def snipe(fk, futxo):
    s = Tx(version=2); s.add_in(futxo[0], futxo[1], futxo[2]); s.add_out(futxo[2] - 20_000, PAYOUT_SPK)
    sc = b'\x76\xa9\x14' + hash160(fk['pk']) + b'\x88\xac'
    s.vin[0]['witness'] = [sign(fk['sk'], s.sighash143(0, sc)), fk['pk']]
    return cli('sendrawtransaction', s.serialize().hex())

R = dict(vault=dict(h=P.h, n=P.n, D=list(P.D), script_bytes=len(new_vault().script), ops=None))
VAULT_N[0] = 0
mine(101)
FLOOR = cli('getmempoolinfo')['minrelaytxfee'] * 1e5
R['node'] = dict(version=cli('getnetworkinfo')['subversion'], minrelay_sat_vb=FLOOR)

# A0: v2, fee in the vault spend, above the floor
v = new_vault(); R['vault']['ops'] = v.count_ops(); u = fund(v.addr, 100_000)
p = ground_spend(v, u, 3_500, 2, tag='A0')
ok = tma(p)[0]; cli('sendrawtransaction', p.serialize().hex()); blk = mine()[0]
R['A0_control'] = dict(vsize=p.vsize(), fee=fee_of(p), rate=round(fee_of(p) / p.vsize(), 2), accepted=ok['allowed'],
    confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0), witness_items=len(p.vin[0]['witness']))

# A: v2, fee frozen at ~1 sat/vB, floor 2 sat/vB
v = new_vault(); u = fund(v.addr, 100_000)
p = ground_spend(v, u, 1_100, 2, tag='A')
r = tma(p)[0]
R['A_baseline'] = dict(vsize=p.vsize(), fee=fee_of(p), rate=round(fee_of(p) / p.vsize(), 2), accepted=r['allowed'],
    reason=r.get('reject-reason'), recourse='only a new grind = a second one-time vault witness')

# B: v3, fee 0, 0-value P2A; bump by replacing the child
v = new_vault(); u = fund(v.addr, 100_000); fk = fee_key('B'); fu = fund(fk['addr'], 50_000)
p = ground_spend(v, u, 0, 3, anchor_value=0, tag='B'); wt0 = p.wtxid()
alone = tma(p)[0]
c1, f1 = child(p, 2, 0, fk, fu, FLOOR + 1)
sp = cli('submitpackage', json.dumps([p.serialize().hex(), c1.serialize().hex()]))
ok1 = in_mempool(p.txid()) and in_mempool(c1.txid())
c2, f2 = child(p, 2, 0, fk, fu, 4 * FLOOR); cli('sendrawtransaction', c2.serialize().hex())
ok2 = in_mempool(p.txid()) and in_mempool(c2.txid()) and not in_mempool(c1.txid())
blk = mine()[0]
noanchor = Tx(version=3); noanchor.vin = p.vin; noanchor.vout = p.vout[:2]
R['B_ephemeral'] = dict(parent_vsize=p.vsize(), parent_vsize_without_anchor=noanchor.vsize(), parent_fee=fee_of(p),
    parent_alone_accepted=alone['allowed'], parent_alone_reason=alone.get('reject-reason'),
    package_msg=sp.get('package_msg'), package_in_mempool=ok1,
    child_vsize=c1.vsize(), child1_fee=f1, child2_fee=f2, child_rbf_ok=ok2, parent_wtxid_unchanged=(p.wtxid() == wt0),
    pkg_rate_1=round(f1 / (p.vsize() + c1.vsize()), 2), pkg_rate_2=round(f2 / (p.vsize() + c2.vsize()), 2),
    vault_grinds=1, parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0))

# C: child's fee input double-spent, new child for the same parent
v = new_vault(); u = fund(v.addr, 100_000); fk = fee_key('C'); fu = fund(fk['addr'], 50_000)
fk2 = fee_key('C2'); fu2 = fund(fk2['addr'], 50_000)
p = ground_spend(v, u, 0, 3, anchor_value=0, tag='C')
c, _ = child(p, 2, 0, fk, fu, FLOOR + 1); cli('submitpackage', json.dumps([p.serialize().hex(), c.serialize().hex()]))
snipe(fk, fu)
after = dict(parent=in_mempool(p.txid()), child=in_mempool(c.txid()))
c2, _ = child(p, 2, 0, fk2, fu2, FLOOR + 1)
sp2 = cli('submitpackage', json.dumps([p.serialize().hex(), c2.serialize().hex()]))
back = in_mempool(p.txid()) and in_mempool(c2.txid()); blk = mine()[0]
R['C_snipe'] = dict(after_snipe=after, resubmit_msg=sp2.get('package_msg'), parent_and_new_child_in_mempool=back,
    same_parent_bytes=True, vault_grinds=1, parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0))

# D: v3, parent pays the floor, 240-sat P2A
v = new_vault(); u = fund(v.addr, 100_000); fk = fee_key('D'); fu = fund(fk['addr'], 50_000)
p = ground_spend(v, u, int(FLOOR * 1_140) + 1, 3, anchor_value=240, tag='D')
aloneD = tma(p)[0]; cli('sendrawtransaction', p.serialize().hex())
c, fD = child(p, 2, 240, fk, fu, 3 * FLOOR); cli('sendrawtransaction', c.serialize().hex())
snipe(fk, fu); afterD = dict(parent=in_mempool(p.txid()), child=in_mempool(c.txid()))
blk = mine()[0]
R['D_keepalive'] = dict(parent_vsize=p.vsize(), parent_fee=fee_of(p), parent_rate=round(fee_of(p) / p.vsize(), 2),
    parent_alone_accepted=aloneD['allowed'], child_fee=fD, after_snipe=afterD, vault_grinds=1,
    parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0))

# N: negative tests
v = new_vault(); u = fund(v.addr, 100_000)
p = ground_spend(v, u, 0, 3, anchor_value=0, tag='N')
fk = fee_key('N'); fu = fund(fk['addr'], 50_000); c, _ = child(p, 2, 0, fk, fu, FLOOR + 1)
def pkg_ok(par):
    try:
        r = cli('submitpackage', json.dumps([par.serialize().hex(), child(par, 2, 0, fk, fu, FLOOR + 1)[0].serialize().hex()]))
        return r.get('package_msg'), [x.get('error') for x in r.get('tx-results', {}).values() if x.get('error')]
    except RuntimeError as e: return 'rpc-error', [str(e)[:160]]
import copy
def variant(f):
    q = copy.deepcopy(p); f(q); return q
H = P.h
neg = {}
neg['tampered_recipient'] = pkg_ok(variant(lambda q: q.vout.__setitem__(0, (q.vout[0][0], q.vout[0][1][:-1] + bytes([q.vout[0][1][-1] ^ 1])))))
neg['index_out_of_range'] = pkg_ok(variant(lambda q: q.vin[0]['witness'].__setitem__(4 * H + H - 1, scriptnum(P.n))))
neg['sigma_from_other_group'] = pkg_ok(variant(lambda q: q.vin[0]['witness'].__setitem__(4 * H - 1, v.sigma[P.n])))
neg['valid_reference'] = pkg_ok(p)
mine()
R['N_negative'] = neg
R['grinds'] = GRINDS
print(json.dumps(R, indent=1))
