# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Draws docs/fd-flow.png (1600x900) with Pillow. Numbers come from results/results.json."""
import json, os
from PIL import Image, ImageDraw, ImageFont
here = os.path.dirname(os.path.abspath(__file__))
r = json.load(open(os.path.join(here, '..', 'results', 'results.json')))
B = r['scenarios']['B_ephemeral']; A = r['scenarios']['A_baseline']
F = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'; FB = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'
f = lambda s, b=False: ImageFont.truetype(FB if b else F, s)
W, H = 1600, 900
im = Image.new('RGB', (W, H), '#0f1419'); d = ImageDraw.Draw(im)
INK, MUT, ORA, GRN, RED, BLU = '#e6e6e6', '#9aa4ad', '#f7931a', '#3fb950', '#f85149', '#58a6ff'
d.text((60, 40), 'Fee-decoupled spend of a hash-based Bitcoin vault', font=f(44, True), fill=INK)
d.text((60, 100), 'Grind the vault spend once at 0 fee. Pay and bump the fee in a separate child.', font=f(26), fill=MUT)

def box(x, y, w, h, title, lines, col):
    d.rounded_rectangle((x, y, x + w, y + h), 18, outline=col, width=4, fill='#161b22')
    d.text((x + 24, y + 18), title, font=f(28, True), fill=col)
    for i, t in enumerate(lines): d.text((x + 24, y + 66 + 38 * i), t, font=f(23), fill=INK)
def arrow(x1, y1, x2, y2, col, label=None):
    d.line((x1, y1, x2, y2), fill=col, width=5)
    import math; a = math.atan2(y2 - y1, x2 - x1)
    p = [(x2, y2), (x2 - 22 * math.cos(a - 0.4), y2 - 22 * math.sin(a - 0.4)), (x2 - 22 * math.cos(a + 0.4), y2 - 22 * math.sin(a + 0.4))]
    d.polygon(p, fill=col)
    if label: d.text(((x1 + x2) / 2 - 60, (y1 + y2) / 2 - 40), label, font=f(22), fill=col)

box(60, 170, 620, 330, '1  Vault spend T  (ground once)', [
    'nVersion 3 (TRUC, BIP 431)', 'fee: 0 sat', 'witness: hash-based one-time vault',
    f'size: {B["parent_vsize"]} vB (+13 vB for the anchor)', 'outputs: payment, nonce,', '         P2A anchor 0 sat (BIP 433)'], ORA)
box(860, 170, 680, 210, '2  Fee child C1', ['spends the P2A anchor + a normal coin',
    f'{B["child_vsize"]} vB, pays for T + C1', f'package rate {B["pkg_rate_1"]} sat/vB, accepted'], GRN)
box(860, 440, 680, 250, '3  Fee bump: C2 replaces C1', ['RBF of the child only',
    f'package rate {B["pkg_rate_2"]} sat/vB', 'T unchanged (same wtxid), no new grind', 'T + C2 mined'], BLU)
arrow(680, 300, 860, 280, GRN)
d.text((690, 240), 'package', font=f(22), fill=GRN)
arrow(1200, 380, 1200, 440, BLU)
d.rounded_rectangle((60, 560, 680, 690), 18, outline=RED, width=3, fill='#161b22')
d.text((84, 578), 'Today: fee frozen inside the vault witness', font=f(24, True), fill=RED)
d.text((84, 625), f'ground at {A["rate"]} sat/vB, floor rose to 2: "{A["reason"]}"', font=f(21), fill=INK)
d.text((60, 770), f'Bitcoin Core 32.1 regtest, 05.12.2026. Real hash vault (h=6, n=20), demo security level only.', font=f(22), fill=MUT)
d.text((60, 806), 'Research prototype. Not audited. Do not use with real funds.', font=f(22, True), fill=ORA)
d.text((60, 842), 'Builds on QSB (StarkWare), PQB (Fireblocks), PQSB (Espresso Systems).', font=f(22), fill=MUT)
im.save(os.path.join(here, 'fd-flow.png'))
