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
from regtest import *

PAYOUT_SPK = bytes.fromhex(cli('getaddressinfo', cli('getnewaddress', wallet=W), wallet=W)['scriptPubKey'])

def ground_v3(utxo): return ground(v, utxo, PAYOUT_SPK)

def exact_child(parent, fk, u):
    c = Tx(version=3); c.add_in(parent.txid(), 2, 0, seq=0xfffffffd); c.add_in(u[0], u[1], u[2], seq=0xfffffffd)
    c.add_out(0, b'\x6a\x04hvfd'); sign_input(c, 1, fk)
    return c

R = {}
# I1: unconfirmed v2 funding
fk = fee_key('I/coin'); fu = send(fk['addr'], 5_000); mine()     # the fee coin itself is confirmed
v, u = vault_utxo('I')                                          # vault funding, wallet tx (v2), not mined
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
v, u2 = vault_utxo('I'); fk2 = fee_key('I/coin2'); fu2 = send(fk2['addr'], 5_000); mine()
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
