# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Reference nLockTime search in pure Python."""
import hashlib, struct, time
from hvtx import varint
from hvault import try_nonce

def preimage_parts(tx, idx, code):
    import hvtx
    prevouts = hvtx.dsha(b''.join(tx._outpoint(i) for i in tx.vin))
    seqs = hvtx.dsha(b''.join(struct.pack('<I', i['seq']) for i in tx.vin))
    i = tx.vin[idx]
    prefix = (struct.pack('<I', tx.version) + prevouts + seqs + tx._outpoint(i) + varint(len(code)) + code +
              struct.pack('<qI', i['amount'], i['seq']) + hvtx.dsha(tx._outs()))
    return prefix

def search(v, tx, idx, start=0, limit=1 << 32, log=None):
    codes = v.script_codes()
    mids = [hashlib.sha256(preimage_parts(tx, idx, c)) for c in codes]
    t0 = time.time()
    for lt in range(start, start + limit):
        tail = struct.pack('<II', lt, 1)
        zs = []
        for m in mids:
            h = m.copy(); h.update(tail)
            zs.append(int.from_bytes(hashlib.sha256(h.digest()).digest(), 'big'))
        hits = try_nonce(v, zs)
        if hits:
            return lt, zs, hits, lt - start + 1, time.time() - t0
    return None
