# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Count PQSB spends up to a block height and list those that pay the fee with an ordinary coin as an extra input.

Default: reads the snapshot data/pqsb-spends-979008.json (PQSB explorer list and mempool.space transaction data,
read 6 December 2026). --fetch rebuilds the rows from the live sources (read-only HTTP GETs, mainnet data only).
  python3 tools/pqsb_spends.py                      # snapshot, up to block 979,008
  python3 tools/pqsb_spends.py --fetch --max-height 979008
"""
import argparse, collections, json, os, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SNAP = os.path.join(HERE, '..', 'data', 'pqsb-spends-979008.json')
VAULT_TYPES = {'v0_p2wsh', 'p2sh', 'nonstandard', 'unknown', 'multisig', 'p2pk', 'bare'}

def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'hvault-fd'}), timeout=30) as r:
        return json.load(r)

def fetch(max_height):
    idx = get('https://quantum.espressosys.com/index.json')
    rows = []
    for x in sorted((e for e in idx['entries'] if e['kind'] == 'spend' and e['height'] <= max_height),
                    key=lambda e: (e['height'], e['txid'])):
        t = get(f"https://mempool.space/api/tx/{x['txid']}"); time.sleep(0.2)
        rows.append(dict(txid=x['txid'], height=x['height'], mode=x['mode'], level=x.get('level'), version=t['version'],
                         inputs=[dict(type=i['prevout']['scriptpubkey_type'], sequence=i['sequence']) for i in t['vin']],
                         outputs=[o['scriptpubkey_type'] for o in t['vout']], fee=x['fee'], vsize=x['vsize']))
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--fetch', action='store_true'); ap.add_argument('--max-height', type=int, default=979008)
    a = ap.parse_args()
    rows = fetch(a.max_height) if a.fetch else [r for r in json.load(open(SNAP))['spends'] if r['height'] <= a.max_height]
    print(f'spends up to block {a.max_height:,}: {len(rows)}', dict(collections.Counter(r['mode'] for r in rows)))
    print('inputs per spend:', dict(sorted(collections.Counter(len(r['inputs']) for r in rows).items())))
    print('nVersion:', dict(collections.Counter(r['version'] for r in rows)),
          '| P2A outputs:', sum(o == 'anchor' for r in rows for o in r['outputs']))
    extra = [r for r in rows if any(i['type'] in ('v0_p2wpkh', 'v1_p2tr', 'p2pkh') for i in r['inputs'])]
    print(f'spends with an ordinary fee coin as extra input: {len(extra)}')
    for r in extra:
        coins = [i['type'] for i in r['inputs'] if i['type'] not in VAULT_TYPES]
        rbf = any(i['sequence'] < 0xfffffffe for i in r['inputs'])
        print(f"  {r['txid']}  block {r['height']:,}  {' + '.join(coins)}  outputs {len(r['outputs'])}  "
              f"{r['fee'] / r['vsize']:.1f} sat/vB  rbf-signal {rbf}")

if __name__ == '__main__':
    main()
