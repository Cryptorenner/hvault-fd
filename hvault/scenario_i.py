# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Scenario I: preconditions and binding of the fee-decoupled spend. Regtest only, demo parameters, test keys.

I1  The vault funding is still unconfirmed. A v3 spend of an unconfirmed v2 output breaks BIP 431 rule 2
    (unconfirmed ancestors of a TRUC transaction must be TRUC), so the package [T, C] must be rejected.
    After one block the same bytes of T are accepted with their child.
I2  The vault witness commits to nVersion and to every output (BIP143 SIGHASH_ALL), and so to the fee. Reusing
    the witness of a ground T for a variant that pays a fee (v3 or v2, with or without the anchor) must fail
    script verification; the untouched T is accepted with its child.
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
v = Vault(P, derive_secrets(b'hvault-regtest-demo-seed/I', P, 1))
v.addr = cli('decodescript', v.script.hex())['segwit']['address']

def ground_v3(utxo):
    for outer in range(64):
        t = Tx(version=3); t.add_in(utxo[0], utxo[1], utxo[2], seq=0xffffffff)
        t.add_out(utxo[2], PAYOUT_SPK)
        t.add_out(0, b'\x6a' + push(outer.to_bytes(8, 'little')))
        t.add_out(0, P2A_SPK)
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
# I1: unconfirmed v2 funding
fk = fee_key('I/coin'); fu = send(fk['addr'], 5_000); mine()     # the fee coin itself is confirmed
u = send(v.addr, 100_000)                                          # vault funding, wallet tx (v2), not mined
fund_ver = cli('getrawtransaction', u[0], True)['version']
p = ground_v3(u); c = exact_child(p, fk, u=fu)
r1 = submitpackage(p, c)
unconf = dict(funding_version=fund_ver, funding_in_mempool=in_mempool(u[0]),
              package_msg=r1.get('package_msg'), reasons=reasons(r1),
              parent_in_mempool=in_mempool(p.txid()), child_in_mempool=in_mempool(c.txid()))
mine()                                                             # funding confirms
r2 = submitpackage(p, c)
conf = dict(package_msg=r2.get('package_msg'), parent_in_mempool=in_mempool(p.txid()), child_in_mempool=in_mempool(c.txid()))
blk = mine()[0]
conf['parent_confirmations'] = cli('getrawtransaction', p.txid(), True, blk).get('confirmations', 0)
R['I1_unconfirmed_funding'] = dict(unconfirmed=unconf, after_one_block_same_bytes=conf)

# I2: the witness binds nVersion, the outputs and so the fee. Reusing T's witness for a fee-paying variant
# (the "just re-sign with a fee" shortcut without a new grind) must fail script verification. Each variant
# pays 3,000 sat taken from the payment, so the fee and dust checks pass and the script check decides.
u2 = send(v.addr, 100_000); fk2 = fee_key('I/coin2'); fu2 = send(fk2['addr'], 5_000); mine()
p2 = ground_v3(u2)
def variant(version, keep_anchor):
    t = Tx(version=version); t.vin = [dict(x) for x in p2.vin]
    # a fee-paying parent may not carry a 0-value anchor (ephemeral dust needs a zero-fee parent), so the kept
    # anchor gets the 240-sat P2A dust threshold, also taken from the payment
    t.add_out(p2.vout[0][0] - 3_000 - (240 if keep_anchor else 0), p2.vout[0][1]); t.add_out(*p2.vout[1])
    if keep_anchor: t.add_out(240, P2A_SPK)
    r = tma(t)[0]; return dict(allowed=r['allowed'], reason=r.get('reject-reason'))
R['I2_binding'] = dict(v3_fee_inside=variant(3, True), v2_fee_inside_no_anchor=variant(2, False),
                       v2_fee_inside_with_anchor=variant(2, True))
c2 = exact_child(p2, fk2, fu2); r3 = submitpackage(p2, c2); blk = mine()[0]
R['I2_binding']['untouched_T_with_child'] = dict(package_msg=r3.get('package_msg'),
    parent_confirmations=cli('getrawtransaction', p2.txid(), True, blk).get('confirmations', 0))
R['node'] = cli('getnetworkinfo')['subversion']
print(json.dumps(R, indent=1))
