# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""P2WSH hash-based one-time vault.

Distance predicate with its ECDSA realisation from Espresso Systems, "Practical Quantum Safe Bitcoin"
(Dec. 2026), sec. 5.2-5.4 and 6, implemented from the paper; no PQSB code used. The layout below is simpler
than PQSB-segwit (fixed group per position instead of pool and pins), so at equal signing work the forgery
target is about 22 bits lower. Not audited.

Layout (h positions, group size n, N = h*n committed entries):
  committed entry j : Sigma_j = DER(r, s_j) || 0x01, with r = x(G/2) and secret low scalar s_j
  commitment        : HASH160(Sigma_j), pushed in the witness script
  position l        : opens one entry of group l (index i_l in [0, n)), and passes 4 ECDSA checks at two
                      neighbouring OP_CODESEPARATOR contexts z_{l-1}, z_l (BIP143), with a short signature
                      T_l = (r, t), size(T_l) <= D_l bytes.
"""
import hashlib, hmac, struct
from hvtx import N as Q, G, _mul, pubkey, sha256, dsha, hash160, varint, push, Tx, _der_int

KAPPA = (Q + 1) // 2
R_PT = _mul(KAPPA)
R_X = R_PT[0] % Q
OP = dict(DUP=0x76, WITHIN=0xa5, VERIFY=0x69, ADD=0x93, PICK=0x79, ROLL=0x7a, HASH160=0xa9, EQUALVERIFY=0x88,
          TWODROP=0x6d, SWAP=0x7c, CHECKSIG=0xac, CHECKSIGVERIFY=0xad, SIZE=0x82, LESSTHAN=0x9f, CODESEP=0xab)

def num(n):
    if n == 0: return b'\x00'
    if 1 <= n <= 16: return bytes([0x50 + n])
    return push(scriptnum(n))

def scriptnum(n):
    if n == 0: return b''
    neg = n < 0; a = abs(n); out = bytearray()
    while a: out.append(a & 0xff); a >>= 8
    if out[-1] & 0x80: out.append(0x80 if neg else 0)
    elif neg: out[-1] |= 0x80
    return bytes(out)

def der_sig(r, s, ht=1):
    body = _der_int(r) + _der_int(s)
    return b'\x30' + bytes([len(body)]) + body + bytes([ht])

def L_of(D):
    b = D - 28
    return (1 << (8 * b - 1)) - 1

class Params:
    def __init__(self, h=6, n=20, D=(57, 59, 59, 59, 59, 59)):
        assert len(D) == h
        self.h, self.n, self.D = h, n, list(D)
        self.N = h * n
        for d in self.D: assert 4 * n * (L_of(d) + 1) < Q, 'packing condition 4n(L+1) < q (needed so disjoint windows exist)'
    def p(self, l): return 4 * L_of(self.D[l]) / Q

def _dist(a, b):
    d = (a - b) % Q
    return min(d, Q - d)

def window_overlaps(secrets, params: 'Params'):
    """Number of overlapping pairs among the 2n acceptance windows W_L + s_j and W_L - s_j of each group.
    The paper's key generation requires 0 (sec. 5.2: all 2N sets W_L +- s_j pairwise disjoint, with the
    largest L of the positions). W_L + x and W_L + y meet exactly when dist(x, y) <= 2L."""
    L = max(L_of(d) for d in params.D); n = params.n; bad = 0
    for l in range(params.h):
        g = secrets[l * n:(l + 1) * n]
        pts = [x % Q for x in g] + [(-x) % Q for x in g]
        for i in range(len(pts)):
            for j in range(i + 1, len(pts)):
                if _dist(pts[i], pts[j]) <= 2 * L: bad += 1
    return bad

def derive_secrets(seed: bytes, params: Params, vault_index: int):
    """Demo key derivation (HMAC-SHA512 from a seed). A candidate is rejected and redrawn when its windows would
    meet a window already taken in its group, so the acceptance windows are pairwise disjoint as the paper
    requires. Demo code: never use it with real secrets."""
    L = max(L_of(d) for d in params.D)
    out = []
    for j in range(params.N):
        group_start = (j // params.n) * params.n
        taken = [x for s in out[group_start:] for x in (s, (-s) % Q)]
        ctr = 0
        while True:
            m = hmac.new(seed, b'hvault/v1' + struct.pack('>III', vault_index, j, ctr), hashlib.sha512).digest()
            s = int.from_bytes(m[:32], 'big') % Q
            ctr += 1
            if not 1 <= s <= (Q - 1) // 2: continue
            if _dist(s, (-s) % Q) <= 2 * L: continue
            if any(_dist(c, t) <= 2 * L for c in (s, (-s) % Q) for t in taken): continue
            break
        out.append(s)
    return out

class Vault:
    def __init__(self, params: Params, secrets, cosign_sk=None):
        self.P = params; self.s = secrets
        if window_overlaps(secrets, params):
            raise ValueError('acceptance windows overlap: secrets must come from derive_secrets or an equivalent')
        self.sigma = [der_sig(R_X, s) for s in secrets]
        self.commit = [hash160(x) for x in self.sigma]
        self.script, self.codesep_pos = self._build()
        self.spk = b'\x00\x20' + sha256(self.script)

    def _build(self):
        P = self.P; h, n, N = P.h, P.n, P.N
        o = OP; sc = bytearray()
        for j in reversed(range(N)): sc += push(self.commit[j])      # depth k = entry k
        for l in range(h):
            sc += num(N) + bytes([o['ROLL'], o['DUP']]) + num(0) + num(n) + bytes([o['WITHIN'], o['VERIFY']])
            if l * n: sc += num(l * n) + bytes([o['ADD']])
            sc += bytes([o['PICK']])
            depth = 1 + N + (h - 1 - l) + 4 * l
            sc += num(depth) + bytes([o['PICK'], o['HASH160'], o['EQUALVERIFY']])
        sc += bytes([o['TWODROP']]) * (N // 2)
        cpos = []
        def first_half(l):
            nonlocal sc
            sc += bytes([o['DUP']]) + num(3) + bytes([o['PICK'], o['CHECKSIGVERIFY']])
            sc += num(3) + bytes([o['PICK'], o['SIZE']]) + num(P.D[l] + 1) + bytes([o['LESSTHAN'], o['VERIFY']])
            sc += num(2) + bytes([o['PICK'], o['CHECKSIGVERIFY']])
        def second_half(l, last):
            nonlocal sc
            sc += bytes([o['SWAP'], o['CHECKSIGVERIFY'], o['CHECKSIG'] if last else o['CHECKSIGVERIFY']])
        first_half(0)
        for k in range(1, h + 1):
            cpos.append(len(sc)); sc += bytes([o['CODESEP']])
            second_half(k - 1, k == h)
            if k < h: first_half(k)
        return bytes(sc), cpos

    def count_ops(self):
        i, ops, sc = 0, 0, self.script
        while i < len(sc):
            b = sc[i]; i += 1
            if b <= 0x4e:
                if b < 0x4c: i += b
                elif b == 0x4c: i += 1 + sc[i]
                elif b == 0x4d: i += 2 + int.from_bytes(sc[i:i+2], 'little')
            elif b > 0x60: ops += 1
        return ops

    def script_codes(self):
        return [self.script] + [self.script[p + 1:] for p in self.codesep_pos]


def digests(tx: Tx, idx: int, codes):
    return [tx.sighash143(idx, c) for c in codes]

def try_nonce(v: Vault, zs):
    P = v.P; res = []
    for l in range(P.h):
        z0, z1 = zs[l], zs[l + 1]
        d = 2 * (z0 - z1) % Q
        L = L_of(P.D[l]); hit = None
        for i in range(P.n):
            s = v.s[l * P.n + i]
            a = (d - s) % Q; a = a if a <= Q // 2 else Q - a
            if 0 < a <= L: hit = (i, -1, a); break
            b = (d + s) % Q; b = b if b <= Q // 2 else Q - b
            if 0 < b <= L: hit = (i, 1, b); break
        if hit is None: return None
        res.append(hit)
    return res

def witness(v: Vault, zs, hits):
    P = v.P; items = []
    rinv = pow(R_X, Q - 2, Q)
    blocks = []
    for l, (i, e, t) in enumerate(hits):
        s = v.s[l * P.n + i]; z0, z1 = zs[l], zs[l + 1]
        a = (e * s * KAPPA - z1) * rinv % Q
        b = (-e * s * KAPPA - z0) * rinv % Q
        assert a and b, 'zero key: retry with another nonce'
        A, B = pubkey(a), pubkey(b)
        T = der_sig(R_X, t)
        assert len(T) <= P.D[l]
        blocks.append([T, B, A, v.sigma[l * P.n + i]])
    for l in reversed(range(P.h)): items += blocks[l]
    for l in reversed(range(P.h)): items.append(scriptnum(hits[l][0]))  # i_1 on top
    return items + [v.script]
