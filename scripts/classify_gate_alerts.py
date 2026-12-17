#!/usr/bin/env python3
"""Mechanically classify all 16-gate alerts across 14 APKs into structural buckets.

Reads either a combined JSON (`all14_gates_full.json`) or a `full14_*` directory
containing `*/gates_full.json`, buckets every alert by (gate, subkind,
instruction/event shape), and prints per-bucket counts, per-APK breakdown,
and representative samples (>= 3 per bucket, or all if < 3).
"""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple


def _classify_polarity(it: list) -> str:
    detail = it[3]
    if not isinstance(detail, list) or not detail:
        return 'polarity:other'
    sub = detail[0]
    if sub == 'branch_write_reversed':
        return 'polarity:branch_write_reversed'
    if sub != 'branch_polarity_shift' or len(detail) < 3:
        return f'polarity:{sub}'
    d_ev, c_ev = detail[1], detail[2]
    if d_ev is not None and c_ev is None:
        ds = str(d_ev)
        if 'I_REM' in ds:
            return 'polarity:dex_only:opaque_rem'
        if 'CALL_RET' in ds:
            return 'polarity:dex_only:call_ret'
        if 'IFIELD' in ds or 'SFIELD' in ds:
            return 'polarity:dex_only:field'
        if 'PARAM' in ds:
            return 'polarity:dex_only:param'
        return 'polarity:dex_only:const_or_other'
    if d_ev is None and c_ev is not None:
        cs = str(c_ev)
        if 'I_XOR' in cs or 'I_REM' in cs:
            return 'polarity:javac_only:xor_or_rem'
        if 'IFIELD' in cs or 'SFIELD' in cs:
            return 'polarity:javac_only:field'
        if 'CONST' in cs or 'NULL_ZERO' in cs:
            return 'polarity:javac_only:const_or_zero'
        return 'polarity:javac_only:other'
    if d_ev == c_ev:
        dk = d_ev[0] if isinstance(d_ev, list) and d_ev else ''
        ds = str(d_ev)
        if dk == 'EQ_LIT' and len(d_ev) >= 3 and d_ev[2] == 0:
            if 'CALL_RET' in ds:
                return 'polarity:same_pred:eq0_call_ret'
            if 'IFIELD' in ds or 'SFIELD' in ds:
                return 'polarity:same_pred:eq0_field'
            if 'PARAM' in ds:
                return 'polarity:same_pred:eq0_param'
            return 'polarity:same_pred:eq0_other'
        if dk == 'EQ_LIT' and len(d_ev) >= 3 and d_ev[2] != 0:
            return 'polarity:same_pred:eq_nonzero_lit'
        if dk in ('LT_LIT', 'LT'):
            return 'polarity:same_pred:lt_bound'
        return f'polarity:same_pred:{dk}'
    # Paired with different predicate keys
    dk = d_ev[0] if isinstance(d_ev, list) and d_ev else ''
    ck = c_ev[0] if isinstance(c_ev, list) and c_ev else ''
    if 'I_REM' in str(d_ev) or 'I_REM' in str(c_ev):
        return 'polarity:diff_pred:opaque_rem'
    if dk == ck == 'EQ_LIT' and len(d_ev) >= 3 and len(c_ev) >= 3 and d_ev[2] == c_ev[2]:
        return 'polarity:diff_pred:eq_lit_same_val_diff_prov'
    return 'polarity:diff_pred:other'


def _classify_missing_or_extra(it: list) -> str:
    cls, method = it[0], it[1]
    missing, extra = it[3], it[4]
    if missing and not extra:
        owners = {x[0] for x in missing}
        names = {(x[0], x[1]) for x in missing}
        if owners == {'java/lang/UnsupportedOperationException'}:
            return 'moe:miss_only:UnsupportedOperationException'
        if 'java/lang/AssertionError' in owners:
            return 'moe:miss_only:AssertionError_guard'
        if method == '<clinit>' and all(o.endswith('Jni') for o in owners):
            return 'moe:miss_only:ChromiumJni_clinit'
        if any(o.endswith('Exception') or o.endswith('Error') for o in owners):
            return 'moe:miss_only:other_throw_branch'
        return 'moe:miss_only:non_throw_call'
    if extra and not missing:
        names = {x[1] for x in extra}
        owners = {x[0] for x in extra}
        if 'asc_values' in names or 'values' in names:
            return 'moe:extra_only:enum_asc_values'
        if 'java/lang/IllegalMonitorStateException' in owners:
            return 'moe:extra_only:asc_monitor_guard'
        if any(n.startswith('invoke_') for n in names):
            return 'moe:extra_only:renamed_invoke_bridge'
        return 'moe:extra_only:other'
    # Both missing and extra
    e_names = {x[1] for x in extra}
    if 'valueOf' in e_names:
        return 'moe:both:enum_valueOf_swap'
    return 'moe:both:call_substitution'


def _classify_try(it: list) -> str:
    detail = it[3]
    sub = detail[0]
    if sub == 'catch_types_shift':
        d_t, c_t = set(detail[1]), set(detail[2])
        if c_t < d_t:
            return 'try:catch_types:javac_subset'
        if d_t < c_t:
            return 'try:catch_types:javac_superset'
        return 'try:catch_types:diff'
    if sub == 'try_covered_events_shift':
        d_e, c_e = detail[1], detail[2]
        if not d_e and c_e:
            cats = {e[0] for e in c_e if isinstance(e, list) and e}
            if cats == {'fput'}:
                return 'try:covered_events:extra_fput_in_try'
            if cats == {'athrow'}:
                return 'try:covered_events:extra_athrow_in_try'
            return 'try:covered_events:extra_call_in_try'
        if d_e and not c_e:
            return 'try:covered_events:missing_events_in_try'
        return 'try:covered_events:both_diff'
    if sub == 'try_access_shift':
        ev = detail[1]
        kind = ev[0] if isinstance(ev, list) and ev else str(ev)
        if kind in ('iget', 'iput', 'sget', 'sput'):
            return f'try:access_shift:field_{kind}'
        if kind == 'call':
            mname = ev[3] if len(ev) >= 5 else (ev[2] if len(ev) >= 3 else '')
            if mname in ('close', 'addSuppressed'):
                return f'try:access_shift:call_{mname}'
            return 'try:access_shift:call_other'
        return f'try:access_shift:{kind}'
    return f'try:{sub}'


def _classify_arith(it: list) -> str:
    detail = it[3]
    sub = detail[0]
    if sub == 'operand_prov_shift':
        op = detail[1]
        if op == 'I_REM':
            return 'arith:operand_prov:I_REM_opaque'
        if op in ('I_OR', 'I_XOR', 'I_AND'):
            return f'arith:operand_prov:bitwise_{op}'
        return f'arith:operand_prov:{op}'
    if sub in ('op_set_shift', 'op_multiset_shift'):
        return f'arith:{sub}'
    return f'arith:{sub}'


def _classify_provenance(it: list) -> str:
    if len(it) < 5 or not isinstance(it[4], list) or not it[4]:
        return 'provenance:other'
    sub = it[4][0]
    if sub != 'disjoint' or len(it[4]) < 4:
        return f'provenance:{sub}'
    d_p, c_p = it[4][2], it[4][3]
    ds, cs = ' '.join(d_p), ' '.join(c_p)
    if 'COMPUTED_CONST' in ds and 'COMPUTED(' in cs or 'COMPUTED_CONST' in cs and 'COMPUTED(' in ds:
        return 'provenance:disjoint:computed_const_tag'
    if ('L_SUB' in ds and 'L_ADD' in cs) or ('L_ADD' in ds and 'L_SUB' in cs) or ('I_SUB' in ds and 'I_ADD' in cs) or ('I_ADD' in ds and 'I_SUB' in cs):
        return 'provenance:disjoint:add_sub_neg_const'
    if ('CONST' in ds and 'NULL_ZERO' in cs) or ('NULL_ZERO' in ds and 'CONST' in cs) or (set(c_p) <= {'CONST', 'NULL_ZERO'} and 'CALL_RET' in ds) or (set(d_p) <= {'CONST', 'NULL_ZERO'} and 'CALL_RET' in cs):
        return 'provenance:disjoint:bool_const_materialization'
    if 'COMPUTED' in ds and 'COMPUTED' in cs:
        return 'provenance:disjoint:computed_expr_depth_or_shape'
    if 'CALL_RET' in ds and 'CALL_RET' in cs:
        return 'provenance:disjoint:call_ret_mismatch'
    return 'provenance:disjoint:other'


def _classify_return(it: list) -> str:
    detail = it[3]
    d_r, c_r = detail[1], detail[2]
    ds, cs = ' '.join(d_r), ' '.join(c_r)
    if 'readInt/0' in ds and set(c_r) <= {'CONST', 'NULL_ZERO'}:
        return 'return:aidl_readInt_bool_materialization'
    if set(c_r) <= {'CONST', 'NULL_ZERO'} or set(d_r) <= {'CONST', 'NULL_ZERO'}:
        return 'return:const_or_bool_materialization'
    if d_r == ['THIS'] and 'CALL_RET' in cs:
        return 'return:this_vs_call_ret'
    if 'Boolean;->' in cs or 'Boolean;->' in ds:
        return 'return:boxed_boolean_vs_call'
    return 'return:other_disjoint'


def classify_alert(gate: str, it: list) -> str:
    if gate == 'polarity':
        return _classify_polarity(it)
    if gate == 'missing_or_extra':
        return _classify_missing_or_extra(it)
    if gate == 'try':
        return _classify_try(it)
    if gate == 'arith':
        return _classify_arith(it)
    if gate == 'provenance':
        return _classify_provenance(it)
    if gate == 'return':
        return _classify_return(it)
    if gate == 'array':
        return f'array:{it[3][0]}'
    if gate == 'const':
        if not it[3]:
            return 'const:javac_extra_const'
        return 'const:use_value_mismatch'
    if gate == 'monitor':
        return f'monitor:{it[3][0]}'
    if gate == 'order':
        return f'order:{it[3][0]}'
    if gate == 'type':
        return 'type:check_cast_multiset'
    if gate == 'cond':
        return f'cond:{it[3][0]}'
    if gate == 'path':
        return f'path:{it[3][0]}'
    if gate == 'overload':
        return 'overload:widened_param_type'
    return f'{gate}:other'


def load_all(path: Path) -> Dict[str, Any]:
    if path.is_file():
        return json.loads(path.read_text(encoding='utf-8'))
    out = {}
    for p in sorted(path.glob('*/gates_full.json')):
        out[p.parent.name] = json.loads(p.read_text(encoding='utf-8'))
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description='Classify 16-gate alerts into mechanical buckets.')
    ap.add_argument('input', type=Path, help='Path to all14_gates_full.json or full14_* dir')
    ap.add_argument('--tsv', type=Path, default=None, help='Optional output TSV for all alerts')
    ap.add_argument('--samples', type=int, default=3, help='Representative samples per bucket')
    args = ap.parse_args()

    data = load_all(args.input)
    buckets: Dict[str, List[Tuple[str, str, list]]] = defaultdict(list)
    rows = []
    for apk, d in sorted(data.items()):
        for gate, items in sorted(d.get('all_shifts', {}).items()):
            for it in items:
                b = classify_alert(gate, it)
                buckets[b].append((apk, gate, it))
                rows.append((apk, gate, b, it[0], it[1], it[2], json.dumps(it[3:], ensure_ascii=False)))

    total = len(rows)
    print(f'Total alerts: {total} across {len(buckets)} buckets\n')
    print(f'{"Count":>5s}  {"MT2":>3s}  {"Bucket":46s}  Top APKs')
    print('-' * 95)
    for b, items in sorted(buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        apks = Counter(x[0].split('_')[0].split('-')[0] for x in items)
        mt2 = sum(1 for x in items if x[0] == 'MT2.26.4')
        top_str = ', '.join(f'{k}:{v}' for k, v in apks.most_common(4))
        print(f'{len(items):5d}  {mt2:3d}  {b:46s}  {top_str}')

    print('\n=== REPRESENTATIVE SAMPLES PER BUCKET ===')
    for b, items in sorted(buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print(f'\n[{b}] (n={len(items)})')
        # Prefer diverse APKs and include MT2 if present
        picked = []
        seen_apks = set()
        for x in items:
            if x[0] == 'MT2.26.4' and len(picked) < args.samples:
                picked.append(x)
                seen_apks.add(x[0])
                break
        for x in items:
            if len(picked) >= args.samples:
                break
            if x[0] not in seen_apks and x not in picked:
                picked.append(x)
                seen_apks.add(x[0])
        for x in items:
            if len(picked) >= args.samples:
                break
            if x not in picked:
                picked.append(x)
        for apk, gate, it in picked:
            print(f'  - {apk} | {it[0]}.{it[1]}{it[2]} | {json.dumps(it[3:], ensure_ascii=False)[:180]}')

    if args.tsv:
        lines = ['apk\tgate\tbucket\tclass\tmethod\tdesc\tdetail']
        for r in rows:
            lines.append('\t'.join(str(x).replace('\t', ' ').replace('\n', ' ') for x in r))
        args.tsv.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        print(f'\nWrote {len(rows)} rows to {args.tsv}')


if __name__ == '__main__':
    main()
