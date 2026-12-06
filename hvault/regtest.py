# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Shared regtest helpers for scenarios I, J and K. REGTEST ONLY, test keys, demo parameters."""
import json, os, subprocess
from hvault import *
from hvtx import Tx, P2A_SPK, sign, pubkey, sha256, hash160, push, N
import grind_c
from nonce import nonce_spk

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
def confirmations(txid, blk): return cli('getrawtransaction', txid, True, blk).get('confirmations', 0)

def send(addr, sats):
    """Wallet payment to addr, not mined."""
    txid = cli('sendtoaddress', addr, f'{sats/1e8:.8f}', wallet=W)
    vout = next(o['n'] for o in cli('getrawtransaction', txid, True)['vout'] if o['scriptPubKey'].get('address') == addr)
    return txid, vout, sats

def det_key(tag): return int.from_bytes(sha256(b'hvault-regtest-fee/' + tag.encode()), 'big') % N
def fee_key(tag):
    sk = det_key(tag); pk = pubkey(sk)
    desc = cli('getdescriptorinfo', f'wpkh({pk.hex()})')['descriptor']
    return dict(sk=sk, pk=pk, spk=b'\x00\x14' + hash160(pk), addr=cli('deriveaddresses', desc)[0])

def p2pkh_code(fk): return b'\x76\xa9\x14' + hash160(fk['pk']) + b'\x88\xac'
def sign_input(tx, idx, fk): tx.vin[idx]['witness'] = [sign(fk['sk'], tx.sighash143(idx, p2pkh_code(fk))), fk['pk']]

def new_vault(tag, index=1):
    v = Vault(P, derive_secrets(b'hvault-regtest-demo-seed/' + tag.encode(), P, index))
    v.addr = cli('decodescript', v.script.hex())['segwit']['address']
    return v

_VN = [0]
def vault_utxo(tag, sats=100_000):
    """A fresh vault for every spend (a lock is spent once), funded by a wallet payment that is not mined yet."""
    _VN[0] += 1; v = new_vault(tag, _VN[0])
    return v, send(v.addr, sats)

def ground(v, utxo, payout_spk, version=3, fee=0, anchor=True):
    """Grind the vault spend once: payment, 32-byte nonce OP_RETURN, optional 0-value P2A."""
    for _ in range(64):
        t = Tx(version=version); t.add_in(utxo[0], utxo[1], utxo[2], seq=0xffffffff)
        t.add_out(utxo[2] - fee, payout_spk)
        t.add_out(0, nonce_spk())
        if anchor: t.add_out(0, P2A_SPK)
        r = grind_c.search(v, t, 0)
        if r['found']: break
    t.vin[0]['witness'] = witness(v, r['zs'], r['hits'])
    return t

def submitpackage(*txs):
    try: return cli('submitpackage', json.dumps([t.serialize().hex() for t in txs]))
    except RuntimeError as e: return dict(error=str(e)[:300])

def reasons(res):
    if 'error' in res: return [res['error']]
    return sorted({x.get('error') for x in res.get('tx-results', {}).values() if x.get('error')}) or [res.get('package_msg')]

def outcome(*txs):
    r = submitpackage(*txs)
    return dict(package_msg=r.get('package_msg'), reasons=reasons(r) if r.get('package_msg') != 'success' else [],
                in_mempool=[in_mempool(t.txid()) for t in txs])
