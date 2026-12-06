# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
import json, math, os
from hvault import Q, L_of

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', os.environ.get('RESULTS_DIR', 'results')))

r = json.load(open('rates.json')) if os.path.exists('rates.json') else None
RATE = r['c_all_threads']['per_s'] if r else None   # measured by rates.py in this run

def level(D, n=20):
    p = [4 * (L_of(d) + 1) / Q for d in D]
    signer = -sum(math.log2(min(1, n * x)) for x in p)
    forge = -sum(math.log2(x) for x in p)
    return dict(D=list(D), signer_log2=round(signer, 1), forgery_bits=round(forge, 1),
                forgery_bits_grover=round(forge / 2, 1),
                expected_s_all_threads=round(2 ** signer / RATE, 1) if RATE else None)

s = json.load(open('scenarios.json'))
b = json.load(open('bench_demo.json')) if os.path.exists('bench_demo.json') else None
h = json.load(open('relay.json')) if os.path.exists('relay.json') else None
A0, B = s['A0_control'], s['B_ephemeral']
fd = B['parent_vsize'] + B['child_vsize']
out = dict(node=s['node'], vault=s['vault'],
           grinder=r if r else 'not measured (rates.json missing)',
           levels=[level((59,) * 6), level((58,) + (59,) * 5), level((57,) + (59,) * 5)],
           bench_demo=b, relay=h, scenarios={k: v for k, v in s.items() if k not in ('vault', 'node')},
           fee_coin_exposure=dict(model='P(child unconfirmed after t min) = exp(-t/10)',
               source='Babbush et al., arXiv:2603.28846: 18-23 min per key, 9-12 min with precomputation',
               p_unconfirmed={str(t): round(math.exp(-t / 10), 3) for t in (9, 12, 18, 23, 60)}),
           cost=dict(baseline_vsize=A0['vsize'], fd_vsize=fd, overhead_pct=round(100 * (fd - A0['vsize']) / A0['vsize'], 1)))
json.dump(out, open('results.json', 'w'), indent=1)
