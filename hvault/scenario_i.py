# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Scenario I: preconditions and binding of the fee-decoupled spend. Regtest only, demo parameters, test keys.

I1  The vault funding is still unconfirmed. A v3 spend of an unconfirmed v2 output breaks BIP 431 rule 2
    (unconfirmed ancestors of a TRUC transaction must be TRUC), so the package [T, C] must be rejected.
    After one block the same bytes of T are accepted with their child.
I2  The vault witness commits to nVersion and to every output (BIP143 SIGHASH_ALL), and so to the fee. Reusing
    the witness of a ground T for a variant that pays a fee (v3 or v2, with or without the anchor) must fail
    script verification; the untouched T is accepted with its child.
I3  The same checks under consensus rules only: generateblock with one transaction runs full block validation
    without mempool policy. A fee-paying variant with T's witness and a T whose short-signature hash-type byte was
    changed must be refused as invalid blocks; the untouched zero-fee T alone (no child, unspent 0-value anchor) is
    consensus-valid and is mined.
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

# I3: consensus only (generateblock = block validation, no mempool policy)
v, u3 = vault_utxo('I3'); mine()
p3 = ground_v3(u3)
def gen(t):
    try:
        blk = cli('generateblock', cli('getnewaddress', wallet=W), json.dumps([t.serialize().hex()]))
        return dict(mined=True, error=None, block=blk['hash'])
    except RuntimeError as e: return dict(mined=False, error=str(e)[:200])
fee_var = Tx(version=3); fee_var.vin = [dict(x) for x in p3.vin]
fee_var.add_out(p3.vout[0][0] - 3_240, p3.vout[0][1]); fee_var.add_out(*p3.vout[1]); fee_var.add_out(240, P2A_SPK)
ht_var = Tx(version=3); ht_var.vin = [dict(x) for x in p3.vin]; ht_var.vout = list(p3.vout)
w = list(p3.vin[0]['witness']); w[0] = w[0][:-1] + b'\x02'; ht_var.vin[0] = dict(ht_var.vin[0], witness=w)
R['I3_consensus'] = dict(fee_paying_variant=gen(fee_var), short_sig_hashtype_0x02=gen(ht_var), untouched_T_alone=gen(p3))
R['I3_consensus']['untouched_T_alone']['confirmations'] = (
    confirmations(p3.txid(), R['I3_consensus']['untouched_T_alone']['block']) if R['I3_consensus']['untouched_T_alone']['mined'] else 0)
R['node'] = cli('getnetworkinfo')['subversion']
print(json.dumps(R, indent=1))
