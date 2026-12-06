# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Scenario K: the fee coin inside the vault spend versus the fee coin in a child. Regtest only, demo
parameters, test keys.

K1  The vault spend T pays its fee from an ordinary P2WPKH coin that is a second input of T itself. Both inputs
    have nSequence 0xffffffff, so T signals no RBF. Whoever can spend the fee coin broadcasts a conflicting
    transaction. We record whether that conflict replaces T, whether the same bytes of T are still valid after the
    next block, whether the vault coin is still unspent, and whether T's published witness can be reused for a new
    spend of the vault coin with another fee coin (it cannot: the witness commits to all inputs).
K2  The same with a P2TR fee coin from the node wallet. Its output key is in the funding scriptPubKey.
K3  The design of this repository: T is v3, pays no fee and has a P2A anchor; the fee coin is in the child C.
    A conflict on C's fee coin removes C (and with it the zero-fee T from the mempool); after the next block the
    same bytes of T are attached to a new child with another coin and mined.
"""
from regtest import *

R = {}
SINK = b'\x00\x14' + hash160(pubkey(det_key('K/sink')))
FEE_T = 3_000                    # fee of T in K1/K2, about 2.4 sat/vB, above the 2 sat/vB floor
FEE_CONFLICT = 6_000             # the conflicting spend of the fee coin pays more in total and per vB

def ground_with_fee_input(v, vu, fu, change_spk, fee):
    """T: vault input plus an ordinary fee input; payout of the full vault value, change, 32-byte nonce."""
    for _ in range(64):
        t = Tx(version=2)
        t.add_in(vu[0], vu[1], vu[2], seq=0xffffffff); t.add_in(fu[0], fu[1], fu[2], seq=0xffffffff)
        t.add_out(vu[2], SINK); t.add_out(fu[2] - fee, change_spk); t.add_out(0, nonce_spk())
        r = grind_c.search(v, t, 0)
        if r['found']: break
    t.vin[0]['witness'] = witness(v, r['zs'], r['hits'])
    return t

def wallet_sign_input(t, idx, prevouts):
    """Sign input idx with the node wallet (P2TR key path) and copy only that witness into t."""
    raw = t.serialize(False).hex()
    pv = [dict(txid=i['txid'], vout=i['vout'], scriptPubKey=spk.hex(), amount=f"{i['amount']/1e8:.8f}")
          for i, spk in zip(t.vin, prevouts)]
    r = cli('signrawtransactionwithwallet', raw, json.dumps(pv), wallet=W)
    t.vin[idx]['witness'] = [bytes.fromhex(x) for x in cli('decoderawtransaction', r['hex'])['vin'][idx]['txinwitness']]

def conflict_p2wpkh(fu, fk, fee):
    c = Tx(version=2); c.add_in(fu[0], fu[1], fu[2], seq=0xffffffff); c.add_out(fu[2] - fee, SINK)
    sign_input(c, 0, fk); return c

def conflict_wallet(fu, fee):
    raw = cli('createrawtransaction', json.dumps([dict(txid=fu[0], vout=fu[1], sequence=0xffffffff)]),
              json.dumps([{cli('getnewaddress', wallet=W): f'{(fu[2]-fee)/1e8:.8f}'}]))
    return cli('signrawtransactionwithwallet', raw, wallet=W)['hex']

def send_raw(h):
    try: return dict(accepted=True, txid=cli('sendrawtransaction', h))
    except RuntimeError as e: return dict(accepted=False, reason=str(e)[:200])

def reuse_witness(t, v, vu, fu2, sign2):
    """The vault input with T's published witness, but another fee coin: needs a new signature, so it must fail."""
    x = Tx(version=2, locktime=t.locktime)
    x.add_in(vu[0], vu[1], vu[2], seq=0xffffffff); x.add_in(fu2[0], fu2[1], fu2[2], seq=0xffffffff)
    x.vout = list(t.vout); x.vout[1] = (fu2[2] - FEE_T, x.vout[1][1])
    x.vin[0]['witness'] = list(t.vin[0]['witness']); sign2(x)
    r = tma(x)[0]; return dict(allowed=r['allowed'], reason=r.get('reject-reason'))

def fee_in_spend(kind):
    v, vu = vault_utxo('K')
    vault_spk = bytes.fromhex(cli('getrawtransaction', vu[0], True)['vout'][vu[1]]['scriptPubKey']['hex'])
    if kind == 'p2wpkh':
        fk = fee_key('K1/fee'); fu = send(fk['addr'], 10_000); fk2 = fee_key('K1/fee2'); fu2 = send(fk2['addr'], 10_000)
        change = fk['spk']
        sign_t = lambda t: sign_input(t, 1, fk); sign_x = lambda x: sign_input(x, 1, fk2)
        fee_spk = fk['spk']
    else:
        a = cli('getnewaddress', '', 'bech32m', wallet=W); fu = send(a, 10_000)
        a2 = cli('getnewaddress', '', 'bech32m', wallet=W); fu2 = send(a2, 10_000)
        fee_spk = bytes.fromhex(cli('getaddressinfo', a, wallet=W)['scriptPubKey'])
        fee_spk2 = bytes.fromhex(cli('getaddressinfo', a2, wallet=W)['scriptPubKey'])
        change = bytes.fromhex(cli('getaddressinfo', cli('getnewaddress', wallet=W), wallet=W)['scriptPubKey'])
        sign_t = lambda t: wallet_sign_input(t, 1, [vault_spk, fee_spk])
        sign_x = lambda x: wallet_sign_input(x, 1, [vault_spk, fee_spk2])
    mine()
    t = ground_with_fee_input(v, vu, fu, change, FEE_T); sign_t(t)
    acc = send_raw(t.serialize().hex())
    conf = send_raw(conflict_p2wpkh(fu, fk, FEE_CONFLICT).serialize().hex()) if kind == 'p2wpkh' \
        else send_raw(conflict_wallet(fu, FEE_CONFLICT))
    t_after_conflict = in_mempool(t.txid())
    blk = mine()[0]
    conflict_conf = cli('getrawtransaction', conf['txid'], True, blk).get('confirmations', 0) if conf['accepted'] else 0
    again = tma(t)[0]
    vault_unspent = cli('gettxout', vu[0], vu[1]) not in (None, '', {})
    reuse = reuse_witness(t, v, vu, fu2, sign_x)
    mine()
    return dict(fee_coin_type=kind, fee_coin_spk_len=len(fee_spk), T_vsize=t.vsize(), T_fee=FEE_T,
                T_rate=round(FEE_T / t.vsize(), 2), T_inputs=len(t.vin), T_nsequence=[hex(i['seq']) for i in t.vin],
                T_accepted=acc['accepted'], vault_witness_items=len(t.vin[0]['witness']),
                conflict_fee=FEE_CONFLICT, conflict=conf, T_in_mempool_after_conflict=t_after_conflict,
                conflict_confirmations=conflict_conf,
                same_T_after_block=dict(allowed=again['allowed'], reason=again.get('reject-reason')),
                vault_coin_unspent=vault_unspent, T_witness_with_other_fee_coin=reuse)

R['K1_fee_coin_p2wpkh_in_T'] = fee_in_spend('p2wpkh')
R['K2_fee_coin_p2tr_in_T'] = fee_in_spend('p2tr')

# K3: fee coin in the child
OWNER = fee_key('K3/owner'); v, vu = vault_utxo('K')
ka = fee_key('K3/coin-a'); ua = send(ka['addr'], 10_000); kb = fee_key('K3/coin-b'); ub = send(kb['addr'], 10_000); mine()
t = ground(v, vu, OWNER['spk'])
def child(u, fk, fee):
    c = Tx(version=3); c.add_in(t.txid(), 2, 0, seq=0xfffffffd); c.add_in(u[0], u[1], u[2], seq=0xfffffffd)
    c.add_out(u[2] - fee, SINK); sign_input(c, 1, fk); return c
c1 = child(ua, ka, 4_000)
r1 = outcome(t, c1)
conf = send_raw(conflict_p2wpkh(ua, ka, FEE_CONFLICT).serialize().hex())
after = dict(T_in_mempool=in_mempool(t.txid()), C1_in_mempool=in_mempool(c1.txid()))
blk = mine()[0]
conflict_conf = cli('getrawtransaction', conf['txid'], True, blk).get('confirmations', 0) if conf['accepted'] else 0
c2 = child(ub, kb, 4_000); r2 = outcome(t, c2); blk = mine()[0]
R['K3_fee_coin_in_child'] = dict(T_vsize=t.vsize(), T_fee=0, package_C1=r1, conflict=conf, after_conflict=after,
    conflict_confirmations=conflict_conf, same_T_with_new_child=r2,
    T_confirmations=cli('getrawtransaction', t.txid(), True, blk).get('confirmations', 0))
R['node'] = cli('getnetworkinfo')['subversion']
print(json.dumps(R, indent=1))
