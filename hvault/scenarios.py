# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Regtest scenarios (A0-G): fee-decoupled hash-vault spends (v3 + P2A + CPFP child). Demo parameters, not secure."""
import json, os, subprocess, sys, time
from hvault import *
from hvtx import Tx, P2A_SPK, sign, pubkey, sha256, hash160, push, N
import grind_c
from nonce import nonce_spk, MODE as NONCE_MODE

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
def fresh_spk(tag): return b'\x00\x14' + hash160(pubkey(det_key(tag)))
def fee_key(tag):
    sk = det_key(tag); pk = pubkey(sk)
    desc = cli('getdescriptorinfo', f'wpkh({pk.hex()})')['descriptor']
    return dict(sk=sk, pk=pk, spk=b'\x00\x14' + hash160(pk), addr=cli('deriveaddresses', desc)[0])

PAYOUT_SPK = bytes.fromhex(cli('getaddressinfo', cli('getnewaddress', wallet=W), wallet=W)['scriptPubKey'])
GRINDS = []

def ground_spend(v, utxo, fee, version, anchor_value=None, tag=''):
    # nonce: a fresh 32-byte rho in a zero-value OP_RETURN per attempt (nonce.py), nLockTime counted inside it (nSequence final)
    t_all = time.time(); tries = 0
    for outer in range(64):
        t = Tx(version=version); t.add_in(utxo[0], utxo[1], utxo[2], seq=0xffffffff)
        t.add_out(utxo[2] - fee - (anchor_value or 0), PAYOUT_SPK)
        t.add_out(0, nonce_spk())
        if anchor_value is not None: t.add_out(anchor_value, P2A_SPK)
        r = grind_c.search(v, t, 0); tries += r['tries']
        if r['found']: break
    t.vin[0]['witness'] = witness(v, r['zs'], r['hits'])
    GRINDS.append(dict(tag=tag, tries=tries, seconds=round(time.time() - t_all, 2), nonces_rho_used=outer + 1))
    return t

def child(parent, anchor_vout, anchor_value, fk, futxo, target_pkg_rate):
    c = Tx(version=3); c.add_in(parent.txid(), anchor_vout, anchor_value, seq=0xfffffffd)
    # change goes to a fresh key, never back to the key the child just revealed
    chg = fresh_spk('change/' + futxo[0])
    c.add_in(futxo[0], futxo[1], futxo[2], seq=0xfffffffd); c.add_out(0, chg)
    sc = b'\x76\xa9\x14' + hash160(fk['pk']) + b'\x88\xac'
    def signit(fee):
        c.vout[0] = (anchor_value + futxo[2] - fee, chg)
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
R['node'] = dict(version=cli('getnetworkinfo')['subversion'], minrelay_sat_vb=FLOOR, nonce_mode=NONCE_MODE)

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
# ---------------------------------------------------------------------------------------------------------
# E: fee-coin hygiene. Fee coins are fresh P2WPKH outputs, so only HASH160(pubkey) is on chain until the
# child is broadcast. Each coin is sized so the child has no change: the whole coin value is fee. A quantum
# attacker who recovers a coin key while the child is in flight can only take the coin back out by paying
# more fee than the whole child (RBF rule), so the snipe is a net loss for him. The owner re-attaches a new
# child with the next unexposed coin to the same parent bytes. A bump adds a coin instead of swapping one,
# so no revealed key is left behind unspent. Key recovery is simulated: we use our own test keys.
OPRET = b'\x6a\x04hvfd'
def p2wpkh_sign(tx, idx, fk):
    sc = b'\x76\xa9\x14' + hash160(fk['pk']) + b'\x88\xac'
    tx.vin[idx]['witness'] = [sign(fk['sk'], tx.sighash143(idx, sc)), fk['pk']]

def exact_child(parent, anchor_vout, anchor_value, coins):
    c = Tx(version=3); c.add_in(parent.txid(), anchor_vout, anchor_value, seq=0xfffffffd)
    for fk, u in coins: c.add_in(u[0], u[1], u[2], seq=0xfffffffd)
    c.add_out(0, OPRET)
    for i, (fk, u) in enumerate(coins): p2wpkh_sign(c, i + 1, fk)
    return c, anchor_value + sum(u[2] for _, u in coins)

def conflict(stolen, extra, fee, to_spk):
    s = Tx(version=2)
    for fk, u in stolen + extra: s.add_in(u[0], u[1], u[2], seq=0xfffffffd)
    total = sum(u[2] for _, u in stolen + extra)
    s.add_out(total - fee, to_spk) if total - fee > 0 else s.add_out(0, OPRET)
    for i, (fk, u) in enumerate(stolen + extra): p2wpkh_sign(s, i, fk)
    r = tma(s)[0]
    if r['allowed']: cli('sendrawtransaction', s.serialize().hex())
    return s, r

def utxo_unspent(u): return bool(cli('gettxout', u[0], u[1], True))

v = new_vault(); u = fund(v.addr, 100_000)
DEN = [3_000, 6_000, 12_000]
coins = []
for i, val in enumerate(DEN):
    fk = fee_key(f'E/coin{i}'); coins.append((fk, fund(fk['addr'], val)))
funded_spk_only = all(cli('getrawtransaction', u_[0], True)['vout'][u_[1]]['scriptPubKey']['type'] == 'witness_v0_keyhash'
                      for _, u_ in coins)
atk = fee_key('E/attacker-own-funds'); atk_u = fund(atk['addr'], 20_000); ATK_SPK = fresh_spk('E/attacker-out')
p = ground_spend(v, u, 0, 3, anchor_value=0, tag='E'); wt0 = p.wtxid()
c1, f1 = exact_child(p, 2, 0, [coins[0]])
sp1 = cli('submitpackage', json.dumps([p.serialize().hex(), c1.serialize().hex()]))
ok1 = in_mempool(p.txid()) and in_mempool(c1.txid())
# attacker recovers coin0's key from the mempool child and tries to take the coin back with only that coin
s_a, r_a = conflict([coins[0]], [], coins[0][1][2], ATK_SPK)
# attacker adds own money to outbid the child
fee_b = f1 + 800
s_b, r_b = conflict([coins[0]], [(atk, atk_u)], fee_b, ATK_SPK)
after_snipe = dict(parent=in_mempool(p.txid()), child=in_mempool(c1.txid()))
# owner notices and re-attaches with the next unexposed coin
t0 = time.time()
gone = not in_mempool(c1.txid())
c2, f2 = exact_child(p, 2, 0, [coins[1]])
sp2 = cli('submitpackage', json.dumps([p.serialize().hex(), c2.serialize().hex()]))
reattach_ms = round(1000 * (time.time() - t0))
ok2 = in_mempool(p.txid()) and in_mempool(c2.txid())
# bump by adding coin2 to coin1 (coin1's key is already revealed, so it must be spent, not dropped)
c3, f3 = exact_child(p, 2, 0, [coins[1], coins[2]])
cli('sendrawtransaction', c3.serialize().hex())
ok3 = in_mempool(c3.txid()) and not in_mempool(c2.txid())
# second snipe on the bumped child, with only the stolen coin: needs more than the whole child fee
s_c, r_c = conflict([coins[1]], [], coins[1][1][2], ATK_SPK)
blk = mine()[0]
conf = cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0)
c3conf = cli('getrawtransaction', c3.txid(), True, blk).get('confirmations', 0)
revealed = [i for i in range(3)]          # every coin's pubkey appeared in some broadcast tx
left = [i for i in revealed if utxo_unspent(coins[i][1])]
c_one_coin = c1.vsize(); c_two = c3.vsize()
per_coin = c_two - c_one_coin
R['E_fee_coins'] = dict(
    denominations=DEN, coins_funded_as_p2wpkh_hash_only=funded_spk_only,
    parent_vsize=p.vsize(), parent_fee=fee_of(p), package_msg_1=sp1.get('package_msg'), package_in_mempool_1=ok1,
    child_vsize_one_coin=c_one_coin, child_vsize_two_coins=c_two, vsize_per_extra_coin=per_coin,
    max_coins_in_truc_child=(1000 - (c_one_coin - per_coin)) // per_coin,
    child1_fee=f1, pkg_rate_1=round(f1 / (p.vsize() + c1.vsize()), 2),
    snipe_with_stolen_coin_only=dict(allowed=r_a['allowed'], reason=r_a.get('reject-reason'), vsize=s_a.vsize()),
    snipe_with_own_funds=dict(allowed=r_b['allowed'], fee=fee_b, vsize=s_b.vsize(),
                              attacker_net_sats=coins[0][1][2] - fee_b),
    after_snipe=after_snipe, reattach_ms=reattach_ms, reattach_msg=sp2.get('package_msg'), package_in_mempool_2=ok2,
    child2_fee=f2, bump_child_fee=f3, bump_by_adding_ok=ok3, pkg_rate_bump=round(f3 / (p.vsize() + c3.vsize()), 2),
    snipe_after_bump_stolen_coin_only=dict(allowed=r_c['allowed'], reason=r_c.get('reject-reason'),
                                           needed_more_than=f3, coin_value=coins[1][1][2]),
    parent_wtxid_unchanged=(p.wtxid() == wt0), vault_grinds=1, parent_confirmations=conf, child_confirmations=c3conf,
    revealed_keys_left_unspent=left)

# F: hash-locked fee inputs. F2: a hash-vault coin as the child's fee input; F1: a plain hashlock coin.
v = new_vault(); u = fund(v.addr, 100_000)
vf = new_vault(); uf = fund(vf.addr, 20_000)
p = ground_spend(v, u, 0, 3, anchor_value=0, tag='F')
t_all = time.time(); tries = 0
for outer in range(64):
    hc = Tx(version=3); hc.add_in(p.txid(), 2, 0, seq=0xffffffff); hc.add_in(uf[0], uf[1], uf[2], seq=0xffffffff)
    hc.add_out(uf[2] - 5_000, PAYOUT_SPK); hc.add_out(0, nonce_spk())
    r = grind_c.search(vf, hc, 1); tries += r['tries']
    if r['found']: break
hc.vin[1]['witness'] = witness(vf, r['zs'], r['hits'])
GRINDS.append(dict(tag='F2-child', tries=tries, seconds=round(time.time() - t_all, 2), nonces_rho_used=outer + 1))
def vin_vsize(t, i):
    q = copy.deepcopy(t); del q.vin[i]; return t.vsize() - q.vsize()
def pkg_err(par, ch):
    try:
        x = cli('submitpackage', json.dumps([par.serialize().hex(), ch.serialize().hex()]))
        return x.get('package_msg'), [y.get('error') for y in x.get('tx-results', {}).values() if y.get('error')]
    except RuntimeError as e: return 'rpc-error', [str(e)[:200]]
f2 = pkg_err(p, hc)
f2_in = in_mempool(hc.txid())
# F1: OP_SHA256 <H> OP_EQUAL coin. Spending it reveals the preimage, and the preimage is not bound to the tx.
pre = sha256(b'hvault-regtest-hashlock-demo'); ws = b'\xa8\x20' + sha256(pre) + b'\x87'
haddr = cli('decodescript', ws.hex())['segwit']['address']; hu = fund(haddr, 50_000)
c = Tx(version=3); c.add_in(p.txid(), 2, 0, seq=0xfffffffd); c.add_in(hu[0], hu[1], hu[2], seq=0xfffffffd)
c.add_out(0, fresh_spk('F1/owner-change')); c.vin[1]['witness'] = [pre, ws]
fee_c = int((FLOOR + 1) * (p.vsize() + c.vsize())) + 1
c.vout[0] = (hu[2] - fee_c, c.vout[0][1])
sp = cli('submitpackage', json.dumps([p.serialize().hex(), c.serialize().hex()]))
ok_c = in_mempool(c.txid())
seen = bytes.fromhex(cli('getrawtransaction', c.txid(), True)['vin'][1]['txinwitness'][0])
th = Tx(version=2); th.add_in(hu[0], hu[1], hu[2], seq=0xfffffffd)
th.add_out(0, fresh_spk('F1/thief')); th.vin[0]['witness'] = [seen, ws]
fee_th = fee_c + 3 * th.vsize() + 10
th.vout[0] = (hu[2] - fee_th, th.vout[0][1])
r_th = tma(th)[0]
if r_th['allowed']: cli('sendrawtransaction', th.serialize().hex())
after_th = dict(parent=in_mempool(p.txid()), child=in_mempool(c.txid()), thief=in_mempool(th.txid()))
# clean up: re-attach a normal child and confirm the parent
fk = fee_key('F/cleanup'); fu = fund(fk['addr'], 6_000)
cc, _ = exact_child(p, 2, 0, [(fk, fu)]); cli('submitpackage', json.dumps([p.serialize().hex(), cc.serialize().hex()]))
blk = mine()[0]
R['F_hash_fee_inputs'] = dict(
    F2_vault_coin_child=dict(child_vsize=hc.vsize(), truc_child_limit=1000, msg=f2[0], errors=f2[1], in_mempool=f2_in,
                             vault_input_vsize=vin_vsize(hc, 1)),
    F1_hashlock_coin=dict(child_vsize=c.vsize(), package_msg=sp.get('package_msg'), child_in_mempool=ok_c,
                          preimage_read_from_mempool=(seen == pre), thief_needs_keys=False,
                          thief_allowed=r_th['allowed'], thief_reason=r_th.get('reject-reason'),
                          thief_gain_sats=hu[2] - fee_th, after=after_th),
    parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0), vault_grinds=1)
# ---------------------------------------------------------------------------------------------------------
# G: repeated eviction (delay). The honest child is evicted again and again by a transaction that spends one
# of its fee coins elsewhere (key recovery simulated: we use our own test keys). Worst case for the owner: the
# eviction lands after the owner's re-attach and just before each block, so we mine right after the eviction
# and let the owner re-attach afterwards. Regtest mines on command, so this measures policy and cost per
# block, not whether an attacker can recover a key within one block interval.
INCR = cli('getnetworkinfo')['incrementalfee'] * 1e5      # sat/vB
def fund_many(items):
    txid = cli('sendmany', '', json.dumps({fk['addr']: round(s / 1e8, 8) for fk, s in items}), wallet=W); mine()
    outs = cli('getrawtransaction', txid, True)['vout']
    return [(fk, (txid, next(o['n'] for o in outs if o['scriptPubKey'].get('address') == fk['addr']), s)) for fk, s in items]
def conflict_tx(ins, fee, to_spk, version=2):
    s = Tx(version=version)
    for fk, u in ins: s.add_in(u[0], u[1], u[2], seq=0xfffffffd)
    s.add_out(sum(u[2] for _, u in ins) - fee, to_spk)
    for i, (fk, u) in enumerate(ins): p2wpkh_sign(s, i, fk)
    return s
def anchor_child_tx(parent, own, fee, to_spk):
    s = Tx(version=3); s.add_in(parent.txid(), 2, 0, seq=0xfffffffd); s.add_in(own[1][0], own[1][1], own[1][2], seq=0xfffffffd)
    s.add_out(own[1][2] - fee, to_spk); p2wpkh_sign(s, 1, own[0]); return s
def min_fee(build, lo, hi):
    """smallest fee in (lo, hi] that testmempoolaccept allows; lo itself is checked and must fail"""
    r_lo = tma(build(lo))[0]
    if r_lo['allowed'] or not tma(build(hi))[0]['allowed']: return None, r_lo
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if tma(build(mid))[0]['allowed']: hi = mid
        else: lo = mid
    return hi, r_lo
def submit_child(p, c):
    t0 = time.time(); sp = cli('submitpackage', json.dumps([p.serialize().hex(), c.serialize().hex()]))
    return round(1000 * (time.time() - t0)), sp.get('package_msg'), in_mempool(p.txid()) and in_mempool(c.txid())

def g_run(tag, k, n_rounds, coin_val):
    v = new_vault(); u = fund(v.addr, 100_000)
    fresh = fund_many([(fee_key(f'{tag}/coin{i}'), coin_val) for i in range(k + n_rounds)])
    atk = fee_key(f'{tag}/attacker-own'); own = (atk, fund(atk['addr'], 200_000))
    p = ground_spend(v, u, 0, 3, anchor_value=0, tag=tag); wt0 = p.wtxid()
    cur = [fresh.pop(0) for _ in range(k)]
    c, fee = exact_child(p, 2, 0, cur); _, msg0, ok0 = submit_child(p, c)
    rounds = []
    for r in range(1, n_rounds + 1):
        stolen, carry = cur[:1], cur[1:]
        build = lambda f: conflict_tx(stolen + [own], f, atk['spk'])
        fmin, r_eq = min_fee(build, fee, fee + 20_000)
        s = build(fmin); cli('sendrawtransaction', s.serialize().hex())
        evicted = not in_mempool(c.txid()); par_after_evict = in_mempool(p.txid())
        blk = mine()[0]; btx = cli('getblock', blk)['tx']
        row = dict(round=r, honest_child_vsize=c.vsize(), honest_child_fee=fee,
                   honest_pkg_rate=round(fee / (p.vsize() + c.vsize()), 2), conflict_vsize=s.vsize(),
                   conflict_at_equal_fee=r_eq.get('reject-reason'), attacker_min_fee=fmin, premium=fmin - fee,
                   premium_floor_incremental=math.ceil(INCR * s.vsize()),
                   attacker_net_sats=stolen[0][1][2] - fmin, honest_coin_lost_sats=stolen[0][1][2],
                   child_evicted=evicted, parent_in_mempool_after_eviction=par_after_evict,
                   parent_in_block=p.txid() in btx, conflict_in_block=s.txid() in btx,
                   parent_in_mempool_after_block=in_mempool(p.txid()))
        own = (atk, (s.txid(), 0, s.vout[0][0]))
        t0 = time.time()                       # owner re-attaches: build, sign, submit (same scope as E)
        cur = carry + [fresh.pop(0)]
        c, fee = exact_child(p, 2, 0, cur)
        row['submit_ms'], row['reattach_msg'], row['reattach_ok'] = submit_child(p, c)
        row['reattach_ms'] = round(1000 * (time.time() - t0))
        rounds.append(row)
    blk = mine()[0]
    conf = cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0)
    nets = [x['attacker_net_sats'] for x in rounds]
    return dict(k_coins_per_child=k, coin_value=coin_val, rounds_n=n_rounds, parent_vsize=p.vsize(),
                package_msg_0=msg0, package_in_mempool_0=ok0, rounds=rounds,
                blocks_delayed=sum(1 for x in rounds if not x['parent_in_block']),
                attacker_net_per_block_min=min(nets), attacker_net_per_block_max=max(nets),
                attacker_net_total=sum(nets), honest_coins_lost_total=sum(x['honest_coin_lost_sats'] for x in rounds),
                reattach_ms_max=max(x['reattach_ms'] for x in rounds),
                parent_wtxid_unchanged=(p.wtxid() == wt0), vault_grinds=1,
                final_parent_confirmations=conf, final_child_fee=fee)

import math
G1 = g_run('G1', 1, 20, 3_800)          # one coin per child, 20 rounds
G2 = g_run('G2', 2, 5, 2_000)           # two coins per child, attacker recovers one key per round
# G3: the other route, replacing the child through the anchor (P2A is keyless). The attacker's child pays for T.
v = new_vault(); u = fund(v.addr, 100_000); fk = fee_key('G3/coin'); fu = fund(fk['addr'], 3_800)
atk = fee_key('G3/attacker-own'); own = (atk, fund(atk['addr'], 200_000))
p = ground_spend(v, u, 0, 3, anchor_value=0, tag='G3')
c, fee = exact_child(p, 2, 0, [(fk, fu)]); submit_child(p, c)
build = lambda f: anchor_child_tx(p, own, f, atk['spk'])
fmin3, r_eq3 = min_fee(build, fee, fee + 20_000)
a = build(fmin3); cli('sendrawtransaction', a.serialize().hex())
g3_after = dict(parent=in_mempool(p.txid()), honest_child=in_mempool(c.txid()), attacker_child=in_mempool(a.txid()))
blk = mine()[0]
G3 = dict(honest_child_fee=fee, attacker_child_vsize=a.vsize(), at_equal_fee=r_eq3.get('reject-reason'),
          attacker_min_fee=fmin3, attacker_pkg_rate=round(fmin3 / (p.vsize() + a.vsize()), 2), after=g3_after,
          parent_confirmations=cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0),
          honest_coin_unspent_after=utxo_unspent(fu))
R['G_repeated_eviction'] = dict(policy=dict(core=R['node']['version'], minrelay_sat_vb=FLOOR, incremental_sat_vb=INCR,
                                            blockmintxfee_sat_vb_default=0.001),
                                G1_one_coin=G1, G2_two_coins=G2, G3_anchor_route=G3)
R['grinds'] = GRINDS
print(json.dumps(R, indent=1))
