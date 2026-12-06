# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""C grinder at D=(57,59,59,59,59,59)."""
import json, time, datetime
from hvault import *
from hvtx import P2A_SPK
import grind_c, os
from nonce import nonce_spk
P = Params(); v = Vault(P, derive_secrets(b'bench', P, 0))
res = []; t0 = time.time()
for outer in range(4):
    tx = Tx(version=3); tx.add_in('11'*32, 0, 100000, seq=0xffffffff)
    tx.add_out(0, nonce_spk()); tx.add_out(0, P2A_SPK); tx.add_out(100000, b'\x00\x14' + b'\x22'*20)
    r = grind_c.search(v, tx, 0)
    res.append(dict(outer=outer, found=r['found'], tries=r['tries'], seconds=round(r['seconds'], 1), locktime=r.get('locktime')))
    print(res[-1], flush=True)
    if r['found']: break
tries = sum(r['tries'] for r in res); secs = sum(r['seconds'] for r in res)
json.dump(dict(D=P.D, h=P.h, n=P.n, threads=os.cpu_count(), nonce_bytes=32, date=datetime.date.today().isoformat(),
               runs=res, total_s=round(time.time()-t0, 1), c_rate_per_s=round(tries / secs) if secs else None), open(os.path.join('..', os.environ.get('RESULTS_DIR', 'results'), 'bench_demo.json'), 'w'), indent=1)
