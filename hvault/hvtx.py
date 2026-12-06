# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""secp256k1 ECDSA (RFC 6979), BIP143 sighash, segwit serialization. Not constant time; test keys only."""
import hashlib, hmac, struct

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b: l = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else: l = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def _mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = _add(r, pt)
        pt = _add(pt, pt); k >>= 1
    return r

def pubkey(sk):
    x, y = _mul(sk)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, 'big')

def _rfc6979(sk, z):
    x = sk.to_bytes(32, 'big'); h = z.to_bytes(32, 'big')
    V = b'\x01' * 32; K = b'\x00' * 32
    K = hmac.new(K, V + b'\x00' + x + h, hashlib.sha256).digest(); V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b'\x01' + x + h, hashlib.sha256).digest(); V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest(); k = int.from_bytes(V, 'big')
        if 1 <= k < N: return k
        K = hmac.new(K, V + b'\x00', hashlib.sha256).digest(); V = hmac.new(K, V, hashlib.sha256).digest()

def _der_int(v):
    b = v.to_bytes(32, 'big').lstrip(b'\x00') or b'\x00'
    if b[0] & 0x80: b = b'\x00' + b
    return b'\x02' + bytes([len(b)]) + b

def sign(sk, z, hashtype=1):
    k = _rfc6979(sk, z); r = _mul(k)[0] % N
    s = pow(k, N - 2, N) * (z + r * sk) % N
    if s > N // 2: s = N - s
    body = _der_int(r) + _der_int(s)
    return b'\x30' + bytes([len(body)]) + body + bytes([hashtype])

def sha256(b): return hashlib.sha256(b).digest()
def dsha(b): return sha256(sha256(b))
try:
    hashlib.new('ripemd160', b'')
    def _ripemd(b): return hashlib.new('ripemd160', b).digest()
    RIPEMD_SOURCE = 'hashlib'
except ValueError:                      # some OpenSSL 3 builds ship without RIPEMD-160
    from ripemd160 import ripemd160 as _ripemd
    RIPEMD_SOURCE = 'pure Python fallback'
def hash160(b): return _ripemd(sha256(b))

def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)

def push(b):
    if len(b) < 0x4c: return bytes([len(b)]) + b
    if len(b) <= 0xff: return b'\x4c' + bytes([len(b)]) + b
    return b'\x4d' + struct.pack('<H', len(b)) + b

P2A_SPK = bytes.fromhex('51024e73')          # OP_1 <0x4e73>, BIP 433

class Tx:
    def __init__(self, version=2, locktime=0):
        self.version, self.locktime = version, locktime
        self.vin = []    # dicts: txid(hex), vout, seq, amount, witness(list of bytes)
        self.vout = []   # (value, spk)
    def add_in(self, txid, vout, amount, seq=0xfffffffd):
        self.vin.append(dict(txid=txid, vout=vout, seq=seq, amount=amount, witness=[]))
    def add_out(self, value, spk): self.vout.append((value, spk))
    def _outpoint(self, i): return bytes.fromhex(i['txid'])[::-1] + struct.pack('<I', i['vout'])
    def _outs(self): return b''.join(struct.pack('<q', v) + varint(len(s)) + s for v, s in self.vout)
    def serialize(self, witness=True):
        wit = witness and any(i['witness'] for i in self.vin)
        b = struct.pack('<I', self.version) + (b'\x00\x01' if wit else b'') + varint(len(self.vin))
        for i in self.vin: b += self._outpoint(i) + b'\x00' + struct.pack('<I', i['seq'])
        b += varint(len(self.vout)) + self._outs()
        if wit:
            for i in self.vin: b += varint(len(i['witness'])) + b''.join(varint(len(w)) + w for w in i['witness'])
        return b + struct.pack('<I', self.locktime)
    def txid(self): return dsha(self.serialize(False))[::-1].hex()
    def wtxid(self): return dsha(self.serialize(True))[::-1].hex()
    def vsize(self):
        base = len(self.serialize(False)); tot = len(self.serialize(True))
        return (base * 3 + tot + 3) // 4
    def sighash143(self, idx, script_code, hashtype=1):
        assert hashtype == 1, 'only SIGHASH_ALL is implemented'
        prevouts = dsha(b''.join(self._outpoint(i) for i in self.vin))
        seqs = dsha(b''.join(struct.pack('<I', i['seq']) for i in self.vin))
        i = self.vin[idx]
        pre = (struct.pack('<I', self.version) + prevouts + seqs + self._outpoint(i) + varint(len(script_code)) +
               script_code + struct.pack('<qI', i['amount'], i['seq']) + dsha(self._outs()) +
               struct.pack('<II', self.locktime, hashtype))
        return int.from_bytes(dsha(pre), 'big')
