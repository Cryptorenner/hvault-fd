# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""The 32-byte transaction nonce rho, carried in a zero-value OP_RETURN output (PQSB paper, sec. 4.3).

Default: os.urandom, a fresh uniform 256-bit value for every grind attempt, so nobody can predict the
challenges before the spend is published. Within one attempt the grinder still counts nLockTime upwards for
speed; the attempt's challenges stay unpredictable because rho is.
Set HV_NONCE_SEED for a reproducible test run: rho is then SHA-256(seed, counter). Never use that mode for a
real spend.
"""
import hashlib, os

SEED = os.environ.get('HV_NONCE_SEED')
MODE = 'seeded (HV_NONCE_SEED, tests only)' if SEED else 'os.urandom'
_ctr = [0]

def rho() -> bytes:
    if SEED is None: return os.urandom(32)
    _ctr[0] += 1
    return hashlib.sha256(b'hvault-nonce/' + SEED.encode() + _ctr[0].to_bytes(8, 'big')).digest()

def nonce_spk() -> bytes:
    """OP_RETURN <32-byte rho>: 34-byte script, 43 bytes as an output."""
    return b'\x6a\x20' + rho()
