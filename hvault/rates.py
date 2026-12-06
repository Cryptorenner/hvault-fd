# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Grinder rates on this machine at D=(57,59,59,59,59,59): pure Python, C with one thread, C with all threads.
Fixed nonce ranges; a hit inside the range only ends that run early, the rate is tries / seconds either way."""
import json, os, subprocess, tempfile, time
from hvault import Params, Vault, derive_secrets, Tx
from hvtx import P2A_SPK
import grind_c, grind_py
from nonce import nonce_spk

P = Params(); v = Vault(P, derive_secrets(b'rates', P, 0))
tx = Tx(version=3); tx.add_in('22' * 32, 0, 100000, seq=0xffffffff)
tx.add_out(100000, b'\x00\x14' + b'\x33' * 20); tx.add_out(0, nonce_spk()); tx.add_out(0, P2A_SPK)

t0 = time.time(); n_py = 40_000; grind_py.search(v, tx, 0, start=0, limit=n_py); py_s = time.time() - t0

def c_rate(threads, count):
    job = tempfile.NamedTemporaryFile('w', suffix='.job', delete=False).name
    grind_c.write_job(v, tx, 0, job); t = time.time()
    out = subprocess.run([grind_c.GRIND, job, '0', str(count), str(threads)], capture_output=True, text=True).stdout.split()
    dt = time.time() - t; os.unlink(job)
    tries = int(out[2] if out[0] == 'HIT' else out[1])
    return dict(threads=threads, tries=tries, seconds=round(dt, 2), per_s=round(tries / dt))

cpus = os.cpu_count()
print(json.dumps(dict(D=P.D, cpus=cpus, python=dict(tries=n_py, seconds=round(py_s, 2), per_s=round(n_py / py_s)),
                      c_1_thread=c_rate(1, 1 << 23), c_all_threads=c_rate(cpus, 1 << 26)), indent=1))
