# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Scenario H: multi-node relay of a zero-fee TRUC vault spend and its CPFP children. REGTEST ONLY.
Nodes A - B - C in a line (own datadirs and ports), node D joins late. Default relay delays, no whitelisting."""
import json, os, subprocess, sys, time, shutil
from hvault import *
from hvtx import Tx, P2A_SPK, sign, pubkey, sha256, hash160, push, N
import grind_c

BIN = os.environ['BITCOIN_BIN']
ROOT = os.environ.get('RELAY_DIR', os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'regtest-relay')))
D_ = tuple(int(x) for x in os.environ.get('HV_D', '58,59,59,59,59,59').split(','))
P = Params(h=6, n=20, D=D_)
NAMES = 'ABCD'; P2P = {n: 18744 + i for i, n in enumerate(NAMES)}; RPC = {n: 18844 + i for i, n in enumerate(NAMES)}
POLL, TIMEOUT = 0.05, 60

def cli(n, *a, wallet=None):
    cmd = [f'{BIN}/bitcoin-cli', '-regtest', f'-datadir={ROOT}/{n}', f'-rpcport={RPC[n]}'] + ([f'-rpcwallet={wallet}'] if wallet else []) + \
          [('true' if x is True else 'false' if x is False else str(x)) for x in a]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr.strip())
    try: return json.loads(r.stdout)
    except Exception: return r.stdout.strip()

def start(n):
    os.makedirs(f'{ROOT}/{n}', exist_ok=True)
    subprocess.run([f'{BIN}/bitcoind', '-regtest', '-daemon', f'-datadir={ROOT}/{n}', f'-port={P2P[n]}', f'-rpcport={RPC[n]}',
                    '-bind=127.0.0.1', '-listen=1', '-dnsseed=0', '-fixedseeds=0', '-discover=0', '-listenonion=0',
                    '-minrelaytxfee=0.00002', '-fallbackfee=0.0002', '-txindex=1'], check=True, capture_output=True)
    for _ in range(60):
        try: cli(n, 'getblockchaininfo'); return
        except RuntimeError: time.sleep(0.5)
    raise RuntimeError(f'node {n} did not start')

def wait(fn, timeout=TIMEOUT):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if fn(): return round(time.time() - t0, 2)
        time.sleep(POLL)
    return None
def wait_nodes(t0, pred, ns, timeout=TIMEOUT):
    """seconds from t0 until pred(node) first held, per node, polled together; None = not within timeout"""
    got = {}
    while time.time() - t0 < timeout and len(got) < len(ns):
        for n in ns:
            if n not in got and pred(n): got[n] = round(time.time() - t0, 2)
        time.sleep(POLL)
    return {n: got.get(n) for n in ns}
def mp(n, txid): return txid in cli(n, 'getrawmempool')
def peers(n): return sorted((p['addr'], 'in' if p['inbound'] else 'out') for p in cli(n, 'getpeerinfo'))
def synced(ns): return len({cli(n, 'getbestblockhash') for n in ns}) == 1

shutil.rmtree(ROOT, ignore_errors=True); os.makedirs(ROOT)
started = []
R = {}
try:
    for n in 'ABC': start(n); started.append(n)
    cli('B', 'addnode', f'127.0.0.1:{P2P["A"]}', 'onetry'); cli('C', 'addnode', f'127.0.0.1:{P2P["B"]}', 'onetry')
    assert wait(lambda: cli('B', 'getconnectioncount') == 2 and cli('A', 'getconnectioncount') == 1 and cli('C', 'getconnectioncount') == 1) is not None
    cli('A', 'createwallet', 'w')
    def mine(n_blocks=1, node='A'):
        h = cli(node, 'generatetoaddress', n_blocks, cli('A', 'getnewaddress', wallet='w'))
        assert wait(lambda: synced(started)) is not None; return h
    mine(101)
    def fund_many(items):
        txid = cli('A', 'sendmany', '', json.dumps({a: round(s / 1e8, 8) for a, s in items}), wallet='w'); mine()
        outs = cli('A', 'getrawtransaction', txid, True)['vout']
        return [(txid, next(o['n'] for o in outs if o['scriptPubKey'].get('address') == a), s) for a, s in items]
    def det_key(tag): return int.from_bytes(sha256(b'hvault-regtest-relay/' + tag.encode()), 'big') % N
    def fee_key(tag):
        sk = det_key(tag); pk = pubkey(sk)
        desc = cli('A', 'getdescriptorinfo', f'wpkh({pk.hex()})')['descriptor']
        return dict(sk=sk, pk=pk, spk=b'\x00\x14' + hash160(pk), addr=cli('A', 'deriveaddresses', desc)[0])
    def p2wpkh_sign(tx, idx, fk):
        sc = b'\x76\xa9\x14' + hash160(fk['pk']) + b'\x88\xac'
        tx.vin[idx]['witness'] = [sign(fk['sk'], tx.sighash143(idx, sc)), fk['pk']]
    OPRET = b'\x6a\x04hvfd'
    def exact_child(parent, coins):
        c = Tx(version=3); c.add_in(parent.txid(), 2, 0, seq=0xfffffffd)
        for fk, u in coins: c.add_in(u[0], u[1], u[2], seq=0xfffffffd)
        c.add_out(0, OPRET)
        for i, (fk, u) in enumerate(coins): p2wpkh_sign(c, i + 1, fk)
        return c, sum(u[2] for _, u in coins)

    v = Vault(P, derive_secrets(b'hvault-regtest-demo-seed', P, 1000))
    v.addr = cli('A', 'decodescript', v.script.hex())['segwit']['address']
    keys = [fee_key(f'H/coin{i}') for i in range(4)]; atk = fee_key('H/attacker-own')
    vals = [3_000, 6_000, 12_000, 6_000]
    us = fund_many([(v.addr, 100_000)] + [(k['addr'], s) for k, s in zip(keys, vals)] + [(atk['addr'], 50_000)])
    u, coins, own = us[0], list(zip(keys, us[1:5])), (atk, us[5])
    payout = bytes.fromhex(cli('A', 'getaddressinfo', cli('A', 'getnewaddress', wallet='w'), wallet='w')['scriptPubKey'])
    t = None
    for outer in range(64):
        t = Tx(version=3); t.add_in(u[0], u[1], u[2], seq=0xffffffff)
        t.add_out(u[2], payout); t.add_out(0, b'\x6a' + push(outer.to_bytes(8, 'little'))); t.add_out(0, P2A_SPK)
        r = grind_c.search(v, t, 0)
        if r['found']: break
    t.vin[0]['witness'] = witness(v, r['zs'], r['hits'])
    R['nodes'] = dict(version=cli('A', 'getnetworkinfo')['subversion'], minrelay_sat_vb=cli('A', 'getmempoolinfo')['minrelaytxfee'] * 1e5,
                      incremental_sat_vb=cli('A', 'getnetworkinfo')['incrementalfee'] * 1e5, topology='A - B - C, D joins C later',
                      relay_delays='Core defaults (no whitelist / noban)', poll_interval_s=POLL)
    R['topology_start'] = {n: len(peers(n)) for n in 'ABC'}

    # H0: T alone on A
    try: cli('A', 'sendrawtransaction', t.serialize().hex()); h0 = 'accepted'
    except RuntimeError as e: h0 = str(e).split('\n')[-1][:160]
    R['H0_parent_alone_on_A'] = dict(result=h0, on_B=mp('B', t.txid()), on_C=mp('C', t.txid()))

    # H1: package [T, C1] on A, does it reach B and C (1p1c opportunistic package relay)?
    c1, f1 = exact_child(t, [coins[0]])
    t0 = time.time(); sp = cli('A', 'submitpackage', json.dumps([t.serialize().hex(), c1.serialize().hex()]))
    both = lambda n, c: mp(n, t.txid()) and mp(n, c.txid())
    w = wait_nodes(t0, lambda n: both(n, c1), 'BC')
    R['H1_package'] = dict(package_msg=sp.get('package_msg'), child_fee=f1, pkg_rate=round(f1 / (t.vsize() + c1.vsize()), 2),
                           s_to_B=w['B'], s_to_C=w['C'])

    # H2: bump on A by adding a coin (RBF of the child)
    c2, f2 = exact_child(t, [coins[0], coins[1]])
    t0 = time.time(); cli('A', 'sendrawtransaction', c2.serialize().hex())
    rep = lambda n: mp(n, c2.txid()) and not mp(n, c1.txid())
    w = wait_nodes(t0, rep, 'BC')
    R['H2_bump'] = dict(child_fee=f2, pkg_rate=round(f2 / (t.vsize() + c2.vsize()), 2), s_to_B=w['B'],
                        s_to_C=w['C'], parent_on_all=all(mp(n, t.txid()) for n in 'ABC'))

    # H3: conflict submitted on C, spending coin0 elsewhere (simulated key recovery), evicts C2 everywhere?
    def conflict(fee):
        s = Tx(version=2)
        for fk, uu in [coins[0], own]: s.add_in(uu[0], uu[1], uu[2], seq=0xfffffffd)
        s.add_out(coins[0][1][2] + own[1][2] - fee, atk['spk'])
        for i, (fk, uu) in enumerate([coins[0], own]): p2wpkh_sign(s, i, fk)
        return s
    lo, hi = f2, f2 + 20_000
    assert not cli('C', 'testmempoolaccept', json.dumps([conflict(lo).serialize().hex()]))[0]['allowed']
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if cli('C', 'testmempoolaccept', json.dumps([conflict(mid).serialize().hex()]))[0]['allowed']: hi = mid
        else: lo = mid
    s = conflict(hi); t0 = time.time(); cli('C', 'sendrawtransaction', s.serialize().hex())
    ev = lambda n: mp(n, s.txid()) and not mp(n, c2.txid())
    w = wait_nodes(t0, ev, 'BA')
    R['H3_conflict_from_C'] = dict(attacker_fee=hi, premium=hi - f2, s_to_B=w['B'], s_to_A=w['A'],
                                   parent_still_on={n: mp(n, t.txid()) for n in 'ABC'})

    # H4: owner re-attaches on A with the revealed coin1 (must be spent) plus fresh coin2
    c3, f3 = exact_child(t, [coins[1], coins[2]])
    t0 = time.time(); sp3 = cli('A', 'submitpackage', json.dumps([t.serialize().hex(), c3.serialize().hex()]))
    w = wait_nodes(t0, lambda n: both(n, c3), 'BC')
    R['H4_reattach'] = dict(package_msg=sp3.get('package_msg'), child_fee=f3, s_to_B=w['B'], s_to_C=w['C'])

    # H5: node D joins C after the package is already in mempools. Does D learn about it without a new broadcast?
    start('D'); started.append('D'); cli('D', 'addnode', f'127.0.0.1:{P2P["C"]}', 'onetry')
    assert wait(lambda: cli('D', 'getconnectioncount') == 1) is not None; assert wait(lambda: synced(started)) is not None
    td = wait(lambda: mp('D', t.txid()) or mp('D', c3.txid()), 30)
    R['H5_late_node_D'] = dict(waited_s=30, got_parent=mp('D', t.txid()), got_child=mp('D', c3.txid()), s=td)

    # H6: mine one block on C; is the spend confirmed on every node?
    t0 = time.time(); blk = cli('C', 'generatetoaddress', 1, cli('A', 'getnewaddress', wallet='w'))[0]
    ts = wait(lambda: synced(started))  # block relay
    btx = cli('C', 'getblock', blk)['tx']
    R['H6_mined_on_C'] = dict(parent_in_block=t.txid() in btx, child_in_block=c3.txid() in btx, s_to_all_nodes=ts,
                              parent_confirmations={n: cli(n, 'getrawtransaction', t.txid(), True).get('confirmations', 0) for n in started},
                              mempools_empty={n: cli(n, 'getrawmempool') == [] for n in started})
    R['topology_end'] = {n: peers(n) for n in started}
    R['line_kept'] = [len(peers(n)) for n in 'ABCD'] == [1, 2, 2, 1]
finally:
    for n in started:
        try: cli(n, 'stop')
        except Exception: pass
    time.sleep(2); shutil.rmtree(ROOT, ignore_errors=True)
print(json.dumps(R, indent=1))
