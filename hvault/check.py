# SPDX-License-Identifier: MIT
# Copyright (c) 2026 CRYPTORENNER UG / René Schönberger
"""Fail loudly if a scenario did not behave as described in README.md."""
import json, os, sys
RD = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', os.environ.get('RESULTS_DIR', 'results'))
s = json.load(open(os.path.join(RD, 'scenarios.json')))
A0, A, B, C, D, E, F = (s[k] for k in ('A0_control', 'A_baseline', 'B_ephemeral', 'C_snipe', 'D_keepalive',
                                       'E_fee_coins', 'F_hash_fee_inputs'))
F1, F2 = F['F1_hashlock_coin'], F['F2_vault_coin_child']
G = s['G_repeated_eviction']; G1, G2, G3 = G['G1_one_coin'], G['G2_two_coins'], G['G3_anchor_route']
H = json.load(open(os.path.join(RD, 'relay.json')))
IP = os.path.join(RD, 'scenario_i.json')
I = json.load(open(IP))
I1, I2 = I['I1_unconfirmed_funding'], I['I2_binding']
I3 = I['I3_consensus']
J = json.load(open(os.path.join(RD, 'scenario_j.json')))
J1, J2, J3, J4 = J['J1_plain_cpfp_v2'], J['J2_v2_ephemeral_anchor'], J['J3_pinning_without_truc'], J['J4_witness_mutation']
O = json.load(open(os.path.join(RD, 'offline.json')))
K = json.load(open(os.path.join(RD, 'scenario_k.json')))
RT = json.load(open(os.path.join(RD, 'rates.json')))
K1, K2, K3 = K['K1_fee_coin_p2wpkh_in_T'], K['K2_fee_coin_p2tr_in_T'], K['K3_fee_coin_in_child']
checks = {
    'windows: 0 overlapping pairs in all derived vaults': O['windows']['overlapping_pairs_total'] == 0 and O['windows']['vaults_checked'] >= 150,
    'windows: planted overlap detected and refused': O['negative_planted_overlap']['overlaps_found'] > 0 and O['negative_planted_overlap']['vault_refused'],
    'windows: self-overlapping secret detected': O['negative_self_overlap']['overlaps_found'] > 0,
    'nonce: 32 random bytes, fresh per call, seeded mode reproducible': O['nonce']['length'] == 32 and O['nonce']['fresh']
        and O['nonce']['output_script_len'] == 34 and O['nonce']['seeded_reproducible'],
    'ripemd160 fallback matches the test vectors': O['ripemd160']['fallback_matches_vectors'],
    'grinder rates measured in this run': all(RT[k]['per_s'] > 0 for k in ('python', 'c_1_thread', 'c_all_threads')),
    'A0 mined': A0['accepted'] and A0['confirmations'] == 1,
    'A rejected': not A['accepted'] and 'min relay fee not met' in A['reason'],
    'B package, rbf, mined': not B['parent_alone_accepted'] and B['package_in_mempool'] and B['child_rbf_ok'] and B['parent_wtxid_unchanged'] and B['parent_confirmations'] == 1,
    'C re-attach mined': C['parent_and_new_child_in_mempool'] and C['parent_confirmations'] == 1,
    'D keep-alive': D['parent_alone_accepted'] and D['after_snipe']['parent'] and D['parent_confirmations'] == 1,
    'E snipe with stolen coin rejected': not E['snipe_with_stolen_coin_only']['allowed'] and E['snipe_with_stolen_coin_only']['reason'] == 'insufficient fee',
    'E snipe costs attacker': E['snipe_with_own_funds']['allowed'] and E['snipe_with_own_funds']['attacker_net_sats'] < 0,
    'E re-attach': E['package_in_mempool_2'] and E['after_snipe']['parent'],
    'E bump by adding': E['bump_by_adding_ok'] and not E['snipe_after_bump_stolen_coin_only']['allowed'],
    'E mined, one witness': E['parent_wtxid_unchanged'] and E['parent_confirmations'] == 1 and E['child_confirmations'] == 1,
    'E no exposed key left': E['revealed_keys_left_unspent'] == [],
    'E child fits TRUC': E['child_vsize_two_coins'] <= 1000,
    'cost: anchor 13 vB, overhead about 15%': B['parent_vsize'] - B['parent_vsize_without_anchor'] == 13
        and 14 <= 100 * (B['parent_vsize'] + B['child_vsize'] - A0['vsize']) / A0['vsize'] <= 16,
    'F2 vault child too big': F2['child_vsize'] > 1000 and not F2['in_mempool'] and 'too big' in (F2['msg'] or ''),
    'F1 hashlock stolen': F1['thief_allowed'] and F1['after']['thief'] and not F1['after']['child'],
    'F mined': F['parent_confirmations'] == 1,
    'N negative': all(v[0] != 'success' and any('script-verify' in r for r in v[1]) for k, v in s['N_negative'].items() if k != 'valid_reference')
                  and s['N_negative']['valid_reference'][0] == 'success',
    # v0.4
    'G1 attacker delays every block': G1['blocks_delayed'] == G1['rounds_n'] == 20 and all(
        r['child_evicted'] and r['parent_in_mempool_after_block'] and r['conflict_in_block'] for r in G1['rounds']),
    'G1 premium = incremental relay fee': all(r['conflict_at_equal_fee'] == 'insufficient fee' and
        0 < r['premium'] <= r['premium_floor_incremental'] + 1 for r in G1['rounds']),
    'G re-attach every round': all(r['reattach_ok'] for g in (G1, G2) for r in g['rounds']),
    'G mined after attacker stops': G1['final_parent_confirmations'] == 1 and G2['final_parent_confirmations'] == 1
        and G1['parent_wtxid_unchanged'] and G2['parent_wtxid_unchanged'],
    'G2 attacker pays the other coin': all(r['attacker_net_sats'] <= -G2['coin_value'] for r in G2['rounds']),
    'G3 anchor route confirms T': G3['after']['attacker_child'] and not G3['after']['honest_child'] and G3['parent_confirmations'] == 1,
    'H line topology': H['line_kept'] and H['topology_start'] == {'A': 1, 'B': 2, 'C': 1},
    'H parent alone not relayed': 'min relay fee not met' in H['H0_parent_alone_on_A']['result']
        and not H['H0_parent_alone_on_A']['on_B'],
    'H package reached B and C': H['H1_package']['package_msg'] == 'success' and None not in (H['H1_package']['s_to_B'], H['H1_package']['s_to_C']),
    'H bump replaced on B and C': None not in (H['H2_bump']['s_to_B'], H['H2_bump']['s_to_C']) and H['H2_bump']['parent_on_all'],
    'H conflict evicted child on A and B, T stayed': None not in (H['H3_conflict_from_C']['s_to_A'], H['H3_conflict_from_C']['s_to_B'])
        and all(H['H3_conflict_from_C']['parent_still_on'].values()),
    'H re-attach reached B and C': None not in (H['H4_reattach']['s_to_B'], H['H4_reattach']['s_to_C']),
    'H mined on C, confirmed on all': H['H6_mined_on_C']['parent_in_block'] and H['H6_mined_on_C']['child_in_block']
        and all(v == 1 for v in H['H6_mined_on_C']['parent_confirmations'].values()),
    'I1 unconfirmed v2 funding: package rejected (TRUC)': I1['unconfirmed']['funding_version'] == 2
        and not I1['unconfirmed']['parent_in_mempool'] and any('TRUC-violation' in r for r in I1['unconfirmed']['reasons']),
    'I1 same T accepted and mined after funding confirmed': I1['after_one_block_same_bytes']['package_msg'] == 'success'
        and I1['after_one_block_same_bytes']['parent_confirmations'] == 1,
    'I2 witness not reusable for a fee-paying variant': all(not I2[k]['allowed'] and 'script-verify' in (I2[k]['reason'] or '')
        for k in ('v3_fee_inside', 'v2_fee_inside_no_anchor', 'v2_fee_inside_with_anchor')),
    'I3 consensus (generateblock): witness reuse and hash-type change invalid, untouched zero-fee T valid':
        all(not I3[k]['mined'] and 'script-verify' in (I3[k]['error'] or '') for k in ('fee_paying_variant', 'short_sig_hashtype_0x02'))
        and I3['untouched_T_alone']['mined'] and I3['untouched_T_alone']['confirmations'] == 1,
    'I2 untouched T mined with child': I2['untouched_T_with_child']['parent_confirmations'] == 1,
    'J1 plain v2 CPFP on the owner output rescues a frozen and a zero-fee spend': all(
        J1[k]['package_msg'] == 'success' and J1[k]['parent_confirmations'] == 1 for k in ('frozen_1_01_sat_vb', 'zero_fee')),
    'J2 v2 zero-fee parent with 0-value P2A relays as a package': J2['package_msg'] == 'success' and J2['parent_confirmations'] == 1,
    'J3 v2 anchor pinned by a large child: owner rejected below the attacker fee': J3['attacker_package']['package_msg'] == 'success'
        and all(not J3[k]['in_mempool'][0] and any('insufficient fee' in r for r in J3[k]['reasons'])
                for k in ('owner_small_child', 'owner_child_fee_40000')),
    'J4 every witness or field mutation rejected by script (nSequence: non-final)': all(r['package_msg'] != 'success' and any(
        ('non-final' if k == 'nsequence_changed' else 'script-verify') in x for x in r['reasons']) for k, r in J4.items() if k != 'untouched'),
    'J4 untouched T mined': J4['untouched']['package_msg'] == 'success' and J4['untouched']['parent_confirmations'] == 1,
    'K1/K2 fee coin inside T, no RBF signal: a conflict on the fee coin replaces T': all(
        k['T_accepted'] and k['T_inputs'] == 2 and k['T_nsequence'] == ['0xffffffff'] * 2 and k['conflict']['accepted']
        and not k['T_in_mempool_after_conflict'] for k in (K1, K2)),
    'K1/K2 after the block the same T is missing-inputs, the vault coin unspent': all(
        k['conflict_confirmations'] == 1 and not k['same_T_after_block']['allowed']
        and k['same_T_after_block']['reason'] == 'missing-inputs' and k['vault_coin_unspent'] for k in (K1, K2)),
    'K1/K2 published vault witness not reusable with another fee coin': all(
        not k['T_witness_with_other_fee_coin']['allowed'] and 'script-verify' in (k['T_witness_with_other_fee_coin']['reason'] or '')
        for k in (K1, K2)),
    'K3 fee coin in the child: conflict removes the child, the same T is mined with a new child':
        K3['package_C1']['package_msg'] == 'success' and K3['conflict']['accepted'] and not K3['after_conflict']['C1_in_mempool']
        and K3['conflict_confirmations'] == 1 and K3['same_T_with_new_child']['package_msg'] == 'success' and K3['T_confirmations'] == 1,
}
bad = [k for k, ok in checks.items() if not ok]
for k, ok in checks.items(): print(('ok   ' if ok else 'FAIL ') + k)
sys.exit(1 if bad else 0)
