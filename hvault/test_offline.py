# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Offline checks without a node: disjoint acceptance windows (with negative tests) and the nonce source."""
import hashlib, hmac, json, os, struct, subprocess, sys
from hvault import *
import nonce

R = {}
# windows: every derived vault has 0 overlapping pairs, at all three demo levels
levels = [(59,) * 6, (58,) + (59,) * 5, (57,) + (59,) * 5]
counts = []
for D in levels:
    P = Params(D=D)
    for i in range(1, 51):
        counts.append(window_overlaps(derive_secrets(b'hvault-offline-test', P, i), P))
R['windows'] = dict(vaults_checked=len(counts), groups_per_vault=6, overlapping_pairs_total=sum(counts))

# negative 1: an overlap planted by hand is detected and Vault refuses the secrets
P = Params(); s = derive_secrets(b'hvault-offline-test', P, 1)
bad = list(s); bad[1] = (bad[0] + 5) % Q                         # second entry of group 0 right next to entry 0
try: Vault(P, bad); refused = False
except ValueError: refused = True
R['negative_planted_overlap'] = dict(overlaps_found=window_overlaps(bad, P), vault_refused=refused)
# negative 2: a secret whose two windows W_L + s and W_L - s meet (s close to q/2)
bad2 = list(s); bad2[0] = (Q - 1) // 2
R['negative_self_overlap'] = dict(overlaps_found=window_overlaps(bad2, P))
# for comparison: the previous derivation (no rejection) on the regtest seed
def old_derive(seed, P, vi):
    out = []
    for j in range(P.N):
        ctr = 0
        while True:
            m = hmac.new(seed, b'hvault/v0' + struct.pack('>III', vi, j, ctr), hashlib.sha512).digest()
            x = int.from_bytes(m[:32], 'big') % Q
            if 1 <= x <= (Q - 1) // 2: break
            ctr += 1
        out.append(x)
    return out
R['previous_derivation'] = dict(overlapping_pairs=sum(window_overlaps(old_derive(b'hvault-regtest-demo-seed', P, i), P)
                                                      for i in range(1, 6)), vaults=5)

# nonce: default mode is os.urandom, 32 bytes, fresh every call; seeded mode is reproducible
a, b = nonce.rho(), nonce.rho()
def seeded():
    code = 'import nonce; print(nonce.rho().hex(), nonce.MODE)'
    env = dict(os.environ, HV_NONCE_SEED='t')
    return subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, env=env,
                          cwd=os.path.dirname(os.path.abspath(__file__))).stdout.split()[0]
R['nonce'] = dict(mode=nonce.MODE, length=len(a), fresh=(a != b), output_script_len=len(nonce.nonce_spk()),
                  seeded_reproducible=(seeded() == seeded()))
print(json.dumps(R, indent=1))
