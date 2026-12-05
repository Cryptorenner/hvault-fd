# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Fail loudly if a scenario did not behave as described in README.md."""
import json, os, sys
s = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'results', 'scenarios.json')))
A0, A, B, C, D, E, F = (s[k] for k in ('A0_control', 'A_baseline', 'B_ephemeral', 'C_snipe', 'D_keepalive',
                                       'E_fee_coins', 'F_hash_fee_inputs'))
F1, F2 = F['F1_hashlock_coin'], F['F2_vault_coin_child']
checks = {
    'A0 mined': A0['accepted'] and A0['confirmations'] == 1,
    'A rejected': not A['accepted'],
    'B package, rbf, mined': B['package_in_mempool'] and B['child_rbf_ok'] and B['parent_wtxid_unchanged'] and B['parent_confirmations'] == 1,
    'C re-attach mined': C['parent_and_new_child_in_mempool'] and C['parent_confirmations'] == 1,
    'D keep-alive': D['parent_alone_accepted'] and D['after_snipe']['parent'] and D['parent_confirmations'] == 1,
    'E snipe with stolen coin rejected': not E['snipe_with_stolen_coin_only']['allowed'],
    'E snipe costs attacker': E['snipe_with_own_funds']['allowed'] and E['snipe_with_own_funds']['attacker_net_sats'] < 0,
    'E re-attach': E['package_in_mempool_2'] and E['after_snipe']['parent'],
    'E bump by adding': E['bump_by_adding_ok'] and not E['snipe_after_bump_stolen_coin_only']['allowed'],
    'E mined, one witness': E['parent_wtxid_unchanged'] and E['parent_confirmations'] == 1 and E['child_confirmations'] == 1,
    'E no exposed key left': E['revealed_keys_left_unspent'] == [],
    'E child fits TRUC': E['child_vsize_two_coins'] <= 1000,
    'F2 vault child too big': F2['child_vsize'] > 1000 and not F2['in_mempool'] and 'too big' in (F2['msg'] or ''),
    'F1 hashlock stolen': F1['thief_allowed'] and F1['after']['thief'] and not F1['after']['child'],
    'F mined': F['parent_confirmations'] == 1,
    'N negative': all(v[0] != 'success' for k, v in s['N_negative'].items() if k != 'valid_reference')
                  and s['N_negative']['valid_reference'][0] == 'success',
}
bad = [k for k, ok in checks.items() if not ok]
for k, ok in checks.items(): print(('ok   ' if ok else 'FAIL ') + k)
sys.exit(1 if bad else 0)
