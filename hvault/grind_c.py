# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Front end for grinder/grind: SHA-256 midstates of the BIP143 preimages, nLockTime search."""
import os, struct, subprocess, time, hashlib, tempfile
from grind_py import preimage_parts
from hvault import try_nonce, L_of, Q

K = [int(x, 16) for x in '''428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 d807aa98 12835b01 243185be 550c7dc3
72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da 983e5152 a831c66d b00327c8
bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85 a2bfe8a1 a81a664b
c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 748f82ee
78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2'''.split()]
IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
M32 = 0xffffffff
def _ror(x, n): return ((x >> n) | (x << (32 - n))) & M32
def _compress(st, blk):
    w = list(struct.unpack('>16I', blk))
    for i in range(16, 64):
        s0 = _ror(w[i-15], 7) ^ _ror(w[i-15], 18) ^ (w[i-15] >> 3); s1 = _ror(w[i-2], 17) ^ _ror(w[i-2], 19) ^ (w[i-2] >> 10)
        w.append((w[i-16] + s0 + w[i-7] + s1) & M32)
    a, b, c, d, e, f, g, h = st
    for i in range(64):
        t1 = (h + (_ror(e, 6) ^ _ror(e, 11) ^ _ror(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) & M32
        t2 = ((_ror(a, 2) ^ _ror(a, 13) ^ _ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return [(x + y) & M32 for x, y in zip(st, [a, b, c, d, e, f, g, h])]
def midstate(prefix):
    st = IV[:]; nfull = len(prefix) // 64
    for i in range(nfull): st = _compress(st, prefix[64*i:64*i+64])
    return st, nfull * 64, prefix[nfull*64:]

GRIND = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'grinder', 'grind')

def write_job(v, tx, idx, path):
    lines = [str(v.P.h)]
    for code in v.script_codes():
        st, done, rem = midstate(preimage_parts(tx, idx, code))
        lines.append(' '.join('%08x' % x for x in st) + f' {done} {len(rem)} ' + rem.hex())
    for l in range(v.P.h):
        vals = sorted({s % Q for s in v.s[l*v.P.n:(l+1)*v.P.n]} | {(-s) % Q for s in v.s[l*v.P.n:(l+1)*v.P.n]})
        lines.append('%064x' % L_of(v.P.D[l]) + f' {len(vals)} ' + ' '.join('%064x' % x for x in vals))
    open(path, 'w').write('\n'.join(lines) + '\n')

def search(v, tx, idx, threads=None, chunk=1 << 32):
    threads = threads or os.cpu_count()
    job = tempfile.NamedTemporaryFile('w', suffix='.job', delete=False).name
    write_job(v, tx, idx, job)
    t0 = time.time()
    out = subprocess.run([GRIND, job, '0', str(chunk), str(threads)], capture_output=True, text=True).stdout.split()
    dt = time.time() - t0; os.unlink(job)
    if out[0] != 'HIT': return dict(found=False, tries=int(out[1]), seconds=dt)
    lt = int(out[1]); tries = int(out[2])
    tx.locktime = lt
    from hvault import digests
    zs = digests(tx, idx, v.script_codes())
    hits = try_nonce(v, zs)
    assert hits, 'C grinder hit not confirmed by Python'
    return dict(found=True, locktime=lt, zs=zs, hits=hits, tries=tries, seconds=dt)
