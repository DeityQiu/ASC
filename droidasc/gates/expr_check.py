#!/usr/bin/env python3
"""Equivalence gates 11-15: arithmetic/bitwise expressions, array r/w, return provenance,
monitor-enter/exit pairing & critical-section scope, and try-catch handler types & protected events.

Closes the five highest-risk expression and scope gaps not covered by invoke/const/field/type/cfg gates:
  11. arith_shifts   : Arithmetic, bitwise, shift, and unary operators + directional operand provenance
                       on non-commutative ops (SUB, DIV, REM, SHL, SHR, USHR).
  12. array_shifts   : Array element reads/writes (aget*/aput* vs *aload/*astore) element categories
                       and array/value provenance (accounting for array literal initializers).
  13. return_shifts  : Return value category and reaching provenance across all return* exits.
  14. monitor_shifts : monitor-enter/exit lock-object provenance, normal-exit balance, and
                       critical-section protected event set (locked_events).
  15. try_shifts     : Explicit try-catch handler exception hierarchies and try-covered event sets.
"""
import argparse
import collections
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from droidasc.gates.invoke_check import (  # noqa: E402
    BOX_TYPES,
    _ClasspathLookup,
    _DESC_CLASS_RE,
    _UNBOX_NUMBER_METHODS,
    _UNBOX_NUMBER_OWNERS,
    _decompile_entry,
    _desc_slots,
    _is_inlined_dex_anon_cls,
    _load_dex_model,
    _prov_join,
    _read_dex_inputs,
    _read_uleb_fast,
    _reset_util_hooks,
    build_stubs,
    is_boxing,
    is_string_builder,
    split_params,
)
from droidasc.gates.semantic_stats import ERROR, check_all, javac  # noqa: E402

_H = struct.Struct('<H').unpack_from
_I = struct.Struct('<I').unpack_from
_b = struct.Struct('<b').unpack_from
_h = struct.Struct('<h').unpack_from
_i = struct.Struct('<i').unpack_from

_NON_COMM_OPS = frozenset({
    'I_SUB', 'L_SUB', 'F_SUB', 'D_SUB',
    'I_DIV', 'L_DIV', 'F_DIV', 'D_DIV',
    'I_REM', 'L_REM', 'F_REM', 'D_REM',
    'I_SHL', 'L_SHL', 'I_SHR', 'L_SHR', 'I_USHR', 'L_USHR',
})
_UNARY_OPS = frozenset({'I_NEG', 'L_NEG', 'F_NEG', 'D_NEG', 'I_NOT', 'L_NOT'})
_CONST_ONLY_PROV = frozenset({'CONST', 'NULL_ZERO'})

_JVM_BIN_INT_OPS = {
    0x60: 'I_ADD', 0x64: 'I_SUB', 0x68: 'I_MUL', 0x6C: 'I_DIV', 0x70: 'I_REM',
    0x78: 'I_SHL', 0x7A: 'I_SHR', 0x7C: 'I_USHR',
    0x7E: 'I_AND', 0x80: 'I_OR', 0x82: 'I_XOR',
    0x62: 'F_ADD', 0x66: 'F_SUB', 0x6A: 'F_MUL', 0x6E: 'F_DIV', 0x72: 'F_REM',
}
_JVM_BIN_WIDE_OPS = {
    0x61: 'L_ADD', 0x65: 'L_SUB', 0x69: 'L_MUL', 0x6D: 'L_DIV', 0x71: 'L_REM',
    0x7F: 'L_AND', 0x81: 'L_OR', 0x83: 'L_XOR',
    0x63: 'D_ADD', 0x67: 'D_SUB', 0x6B: 'D_MUL', 0x6F: 'D_DIV', 0x73: 'D_REM',
}
_JVM_SHIFT_WIDE_OPS = {0x79: 'L_SHL', 0x7B: 'L_SHR', 0x7D: 'L_USHR'}
_JVM_UNARY_OPS = {0x74: 'I_NEG', 0x75: 'L_NEG', 0x76: 'F_NEG', 0x77: 'D_NEG'}

_DEX_BIN_TABLE = (
    'I_ADD', 'I_SUB', 'I_MUL', 'I_DIV', 'I_REM', 'I_AND', 'I_OR', 'I_XOR', 'I_SHL', 'I_SHR', 'I_USHR',
    'L_ADD', 'L_SUB', 'L_MUL', 'L_DIV', 'L_REM', 'L_AND', 'L_OR', 'L_XOR', 'L_SHL', 'L_SHR', 'L_USHR',
    'F_ADD', 'F_SUB', 'F_MUL', 'F_DIV', 'F_REM',
    'D_ADD', 'D_SUB', 'D_MUL', 'D_DIV', 'D_REM',
)
_DEX_LIT16_OPS = {
    0xD0: 'I_ADD', 0xD1: 'I_RSUB', 0xD2: 'I_MUL', 0xD3: 'I_DIV',
    0xD4: 'I_REM', 0xD5: 'I_AND', 0xD6: 'I_OR', 0xD7: 'I_XOR',
}
_DEX_LIT8_OPS = {
    0xD8: 'I_ADD', 0xD9: 'I_RSUB', 0xDA: 'I_MUL', 0xDB: 'I_DIV',
    0xDC: 'I_REM', 0xDD: 'I_AND', 0xDE: 'I_OR', 0xDF: 'I_XOR',
    0xE0: 'I_SHL', 0xE1: 'I_SHR', 0xE2: 'I_USHR',
}


_LIT_CONST_TAGS = frozenset({'ZERO', 'POS_ONE', 'NEG_ONE', 'NEG_CONST', 'POS_CONST'})


def _is_single_const(p) -> bool:
    return bool(p) and len(p) == 1 and p <= _CONST_ONLY_PROV


def _const_fold_depth(tag):
    if tag in _LIT_CONST_TAGS:
        return 0
    if isinstance(tag, tuple) and len(tag) == 2 and tag[0] == 'FOLD':
        return tag[1]
    return None


def _is_foldable_const(p, tag) -> bool:
    return _is_single_const(p) and _const_fold_depth(tag) is not None


def _folded_entry(*tags):
    ds = [_const_fold_depth(t) for t in tags]
    if any(d is None for d in ds):
        return (frozenset({'COMPUTED'}), None)
    return (frozenset({'CONST'}), ('FOLD', min(16, max(ds) + 1)))


def _join_prov_tag(a_it, b_it):
    ap = a_it[0] if a_it else frozenset()
    bp = b_it[0] if b_it else frozenset()
    at = a_it[1] if a_it else None
    bt = b_it[1] if b_it else None
    mp = _prov_join(ap, bp)
    if at == bt:
        return (mp, at)
    if (isinstance(at, tuple) and at[0] == 'FOLD') or (isinstance(bt, tuple) and bt[0] == 'FOLD'):
        mp = mp | frozenset({'COMPUTED'})
    return (mp, None)


def _canon_arith(op_name: str, lhs_p, rhs_p=None, lhs_tag=None, rhs_tag=None):
    """Canonicalize an arithmetic/bitwise operation and filter JLS §15.28 constant-foldable literals."""
    lp = lhs_p or frozenset({'COMPUTED'})
    if op_name in _UNARY_OPS:
        if _is_foldable_const(lp, lhs_tag):
            return None
        return (op_name, lp, None)
    rp = rhs_p or frozenset({'COMPUTED'})
    if _is_foldable_const(lp, lhs_tag) and _is_foldable_const(rp, rhs_tag):
        return None
    if op_name in ('I_XOR', 'L_XOR'):
        not_op = 'I_NOT' if op_name == 'I_XOR' else 'L_NOT'
        if rhs_tag == 'NEG_ONE':
            return None if _is_foldable_const(lp, lhs_tag) else (not_op, lp, None)
        if lhs_tag == 'NEG_ONE':
            return None if _is_foldable_const(rp, rhs_tag) else (not_op, rp, None)
    if op_name == 'I_ADD' and rhs_tag in ('NEG_CONST', 'NEG_ONE'):
        return ('I_SUB', lp, frozenset({'CONST'}))
    if op_name == 'L_ADD' and rhs_tag in ('NEG_CONST', 'NEG_ONE'):
        return ('L_SUB', lp, frozenset({'CONST'}))
    if op_name in _NON_COMM_OPS:
        return (op_name, lp, rp)
    pair = tuple(sorted((lp, rp), key=lambda s: tuple(sorted(str(x) for x in s))))
    return (op_name, pair[0], pair[1])


def _fmt_prov(pset) -> list:
    if not pset:
        return []
    return sorted(f'PARAM#{a[1]}' if isinstance(a, tuple) else str(a) for a in pset)


def parse_class_expr_and_scopes(data: bytes):
    """Parse a JVM .class file for gates 11-15 (arith, array, return, monitor, try)."""
    if data[:4] != b'\xca\xfe\xba\xbe':
        return None
    pos = 8
    cp_count = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    cp = [None] * cp_count
    i = 1
    while i < cp_count:
        tag = data[pos]
        pos += 1
        if tag == 1:
            ln = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            cp[i] = ('utf8', data[pos : pos + ln].decode('utf-8', 'replace'))
            pos += ln
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = (tag, struct.unpack_from('>H', data, pos)[0])
            pos += 2
        elif tag in (9, 10, 11, 12, 17, 18):
            a, b = struct.unpack_from('>HH', data, pos)
            cp[i] = (tag, a, b)
            pos += 4
        elif tag == 3:
            iv = struct.unpack_from('>i', data, pos)[0]
            ctag = 'ZERO' if iv == 0 else ('NEG_ONE' if iv == -1 else ('NEG_CONST' if iv < 0 else 'POS_CONST'))
            cp[i] = (3, iv == 0, ctag)
            pos += 4
        elif tag == 4:
            fv = struct.unpack_from('>f', data, pos)[0]
            cp[i] = (4, fv == 0.0, 'ZERO' if fv == 0.0 else 'POS_CONST')
            pos += 4
        elif tag == 5:
            lv = struct.unpack_from('>q', data, pos)[0]
            ctag = 'ZERO' if lv == 0 else ('NEG_ONE' if lv == -1 else ('NEG_CONST' if lv < 0 else 'POS_CONST'))
            cp[i] = (5, lv == 0, ctag)
            pos += 8
            i += 1
        elif tag == 6:
            dv = struct.unpack_from('>d', data, pos)[0]
            cp[i] = (6, dv == 0.0, 'ZERO' if dv == 0.0 else 'POS_CONST')
            pos += 8
            i += 1
        elif tag == 15:
            rk, ri = struct.unpack_from('>BH', data, pos)
            cp[i] = (15, rk, ri)
            pos += 3
        else:
            return None
        i += 1

    cflags, this_idx, sup_idx = struct.unpack_from('>HHH', data, pos)
    pos += 6
    this_cls = cp[cp[this_idx][1]][1]
    sup_cls = cp[cp[sup_idx][1]][1] if sup_idx else None
    icount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    itfs = [cp[cp[struct.unpack_from('>H', data, pos + 2 * k)[0]][1]][1] for k in range(icount)]
    pos += 2 * icount

    fcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    for _ in range(fcount):
        _, _, _, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        for _ in range(ac):
            _, al = struct.unpack_from('>HI', data, pos)
            pos += 6 + al

    mcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    raw_methods = []
    for _ in range(mcount):
        mflags, mname_idx, mdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        mname = cp[mname_idx][1]
        mdesc = cp[mdesc_idx][1]
        code_bytes = None
        exc_table = ()
        for _ in range(ac):
            aname_idx, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[aname_idx][1] == 'Code':
                code_len = struct.unpack_from('>I', data, pos + 4)[0]
                code_bytes = data[pos + 8 : pos + 8 + code_len]
                epos = pos + 8 + code_len
                elen = struct.unpack_from('>H', data, epos)[0]
                epos += 2
                etable = []
                for _ in range(elen):
                    sp, ep, hp, ct = struct.unpack_from('>HHHH', data, epos)
                    epos += 8
                    etable.append((sp, ep, hp, ct))
                exc_table = tuple(etable)
            pos += al
        raw_methods.append((mflags, mname, mdesc, code_bytes, exc_table))

    bsms = []
    cls_ac = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    for _ in range(cls_ac):
        aname_idx, al = struct.unpack_from('>HI', data, pos)
        pos += 6
        if cp[aname_idx][1] == 'BootstrapMethods':
            bpos = pos
            nb = struct.unpack_from('>H', data, bpos)[0]
            bpos += 2
            for _ in range(nb):
                mh_idx, n_args = struct.unpack_from('>HH', data, bpos)
                bpos += 4
                b_args = struct.unpack_from(f'>{n_args}H', data, bpos) if n_args else ()
                bpos += 2 * n_args
                bsms.append((mh_idx, b_args))
        pos += al

    def resolve_ref(ref_idx):
        ref = cp[ref_idx]
        owner = cp[cp[ref[1]][1]][1]
        nt = cp[ref[2]]
        return owner, cp[nt[1]][1], cp[nt[2]][1]

    def cls_desc_from_cp(cls_idx):
        cname = cp[cp[cls_idx][1]][1]
        return cname if cname.startswith('[') else f'L{cname};'

    methods = {}
    for mflags, mname, mdesc, code_bytes, exc_table in raw_methods:
        if code_bytes is None:
            continue
        methods[(mname, mdesc)] = _scan_jvm_method(
            this_cls, mflags, mname, mdesc, code_bytes, exc_table, cp, bsms, resolve_ref, cls_desc_from_cp
        )
    return {
        'this': this_cls,
        'super': sup_cls,
        'interfaces': itfs,
        'flags': cflags,
        'methods': methods,
    }


def _scan_jvm_method(
    this_cls, mflags, mname, mdesc, code_bytes, exc_table, cp, bsms, resolve_ref, cls_desc_from_cp
):
    n = len(code_bytes)
    leaders = {0}
    for sp, ep, hp, _ in exc_table:
        leaders.update((sp, hp))
        if ep < n:
            leaders.add(ep)

    insns = []
    switch_pcs = []
    pc = 0
    while pc < n:
        op = code_bytes[pc]
        info = None
        jtargets = ()
        falls = True
        if op in (0xB2, 0xB3, 0xB4, 0xB5):
            idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
            fkind = {0xB2: 'sget', 0xB3: 'sput', 0xB4: 'iget', 0xB5: 'iput'}[op]
            info = (fkind, *resolve_ref(idx))
            npc = pc + 3
        elif op in (0xB6, 0xB7, 0xB8, 0xB9):
            idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
            kind = {0xB6: 'virtual', 0xB7: 'special', 0xB8: 'static', 0xB9: 'interface'}[op]
            info = ('call', kind, *resolve_ref(idx))
            npc = pc + (5 if op == 0xB9 else 3)
        elif op == 0xBA:
            idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
            indy = cp[idx]
            bsm_idx, nt_idx = indy[1], indy[2]
            dyn_desc = cp[cp[nt_idx][2]][1]
            bsm_owner = ''
            target = None
            if bsm_idx < len(bsms):
                mh_idx, b_args = bsms[bsm_idx]
                bsm_owner, _, _ = resolve_ref(cp[mh_idx][2])
                if bsm_owner == 'java/lang/invoke/LambdaMetafactory' and len(b_args) >= 2:
                    tmh = cp[b_args[1]]
                    if tmh and tmh[0] == 15:
                        target = (tmh[1], *resolve_ref(tmh[2]))
            info = ('indy', bsm_owner, dyn_desc, target)
            npc = pc + 5
        elif (0x99 <= op <= 0xA6) or op in (0xC6, 0xC7):
            t = pc + struct.unpack_from('>h', code_bytes, pc + 1)[0]
            npc = pc + 3
            jtargets = (t,)
            leaders.update((t, npc))
        elif op in (0xA7, 0xA8):
            t = pc + struct.unpack_from('>h', code_bytes, pc + 1)[0]
            npc = pc + 3
            jtargets = (t,)
            falls = op == 0xA8
            leaders.update((t, npc))
        elif op in (0xC8, 0xC9):
            t = pc + struct.unpack_from('>i', code_bytes, pc + 1)[0]
            npc = pc + 5
            jtargets = (t,)
            falls = op == 0xC9
            leaders.update((t, npc))
        elif op == 0xAA:
            switch_pcs.append(pc)
            pad = (4 - ((pc + 1) % 4)) % 4
            base = pc + 1 + pad
            def_off, low, high = struct.unpack_from('>iii', code_bytes, base)
            cnt = high - low + 1
            offs = struct.unpack_from(f'>{cnt}i', code_bytes, base + 12) if cnt > 0 else ()
            npc = base + 12 + 4 * cnt
            jtargets = tuple({pc + def_off, *(pc + o for o in offs)})
            falls = False
            leaders.update(jtargets)
            if npc < n:
                leaders.add(npc)
        elif op == 0xAB:
            switch_pcs.append(pc)
            pad = (4 - ((pc + 1) % 4)) % 4
            base = pc + 1 + pad
            def_off, npairs = struct.unpack_from('>ii', code_bytes, base)
            ts = [pc + def_off]
            for k in range(npairs):
                ts.append(pc + struct.unpack_from('>i', code_bytes, base + 12 + 8 * k)[0])
            npc = base + 8 + 8 * npairs
            jtargets = tuple(set(ts))
            falls = False
            leaders.update(jtargets)
            if npc < n:
                leaders.add(npc)
        elif op in (0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xBF, 0xA9):
            npc = pc + (2 if op == 0xA9 else 1)
            falls = False
            if npc < n:
                leaders.add(npc)
        elif op == 0xC4:
            sub = code_bytes[pc + 1]
            npc = pc + (6 if sub == 0x84 else 4)
        elif op == 0xC5:
            info = ('multianewarray', code_bytes[pc + 3])
            npc = pc + 4
        elif op in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xBC):
            npc = pc + 2
        elif op in (0x11, 0x13, 0x14, 0x84, 0xBB, 0xBD, 0xC0, 0xC1):
            npc = pc + 3
        else:
            npc = pc + 1
        insns.append((pc, npc, op, info, jtargets, falls))
        pc = npc

    s_leaders = sorted(l for l in leaders if 0 <= l < n)
    if not s_leaders or not insns:
        return _empty_method_scan()
    b_ranges = [
        (lpc, s_leaders[bi + 1] if bi + 1 < len(s_leaders) else n)
        for bi, lpc in enumerate(s_leaders)
    ]
    block_of_pc = {lpc: bi for bi, (lpc, _) in enumerate(b_ranges)}

    def find_block(tpc):
        if tpc in block_of_pc:
            return block_of_pc[tpc]
        for bi_k, (sp_k, ep_k) in enumerate(b_ranges):
            if sp_k <= tpc < ep_k:
                return bi_k
        return None

    n_blks = len(b_ranges)
    block_insns = [[] for _ in range(n_blks)]
    bi_cur = 0
    for item in insns:
        while bi_cur + 1 < n_blks and item[0] >= b_ranges[bi_cur + 1][0]:
            bi_cur += 1
        block_insns[bi_cur].append(item)

    # Detect switch-loop state machine methods
    norm_succs = {bi: set() for bi in range(n_blks)}
    norm_preds = {bi: set() for bi in range(n_blks)}
    for bi_k, bins_k in enumerate(block_insns):
        if not bins_k:
            continue
        _, l_npc, _, _, l_jts, l_falls = bins_k[-1]
        for jt in l_jts:
            jb = find_block(jt)
            if jb is not None:
                norm_succs[bi_k].add(jb)
                norm_preds[jb].add(bi_k)
        if l_falls and l_npc < n:
            fb = find_block(l_npc)
            if fb is not None:
                norm_succs[bi_k].add(fb)
                norm_preds[fb].add(bi_k)

    has_switch_loop = False
    for sw_pc in switch_pcs:
        sw_b = find_block(sw_pc)
        if sw_b is None:
            continue
        seen_f = set()
        q = list(norm_succs[sw_b])
        while q:
            x = q.pop()
            if x not in seen_f:
                seen_f.add(x)
                q.extend(norm_succs[x])
        if sw_b in seen_f:
            has_switch_loop = True
            break

    # Detect 2-arm / 1-arm boolean diamonds (same sound rule as invoke_check)
    blk_ends_cond = {}
    bool_const_sole_succ = {}

    def _istore_slot_of(ins_tup):
        op_x = ins_tup[2]
        if 0x3B <= op_x <= 0x3E:
            return op_x - 0x3B
        if op_x == 0x36:
            return code_bytes[ins_tup[0] + 1]
        if op_x == 0xC4 and code_bytes[ins_tup[0] + 1] == 0x36:
            return struct.unpack_from('>H', code_bytes, ins_tup[0] + 2)[0]
        return None

    for bi_k, bins_k in enumerate(block_insns):
        if not bins_k:
            continue
        last_op_k = bins_k[-1][2]
        blk_ends_cond[bi_k] = (0x99 <= last_op_k <= 0xA6) or (last_op_k in (0xC6, 0xC7))
        if bi_k != 0 and bins_k[0][2] in (0x03, 0x04):
            c_val = bins_k[0][2] - 0x03
            if len(norm_succs[bi_k]) == 1:
                sole_j = next(iter(norm_succs[bi_k]))
                if len(bins_k) == 1 or (len(bins_k) == 2 and last_op_k in (0xA7, 0xC8)):
                    bool_const_sole_succ[bi_k] = (c_val, sole_j, None)
                elif len(bins_k) == 2 and _istore_slot_of(bins_k[1]) is not None:
                    bool_const_sole_succ[bi_k] = (c_val, sole_j, _istore_slot_of(bins_k[1]))
                elif len(bins_k) == 3 and _istore_slot_of(bins_k[1]) is not None and last_op_k in (0xA7, 0xC8):
                    bool_const_sole_succ[bi_k] = (c_val, sole_j, _istore_slot_of(bins_k[1]))
            elif len(bins_k) == 2 and last_op_k == 0xAC:
                bool_const_sole_succ[bi_k] = (c_val, 'RET', None)

    def _collect_cond_chain(seed_preds, terminal_set):
        cset = set(seed_preds)
        allowed = set(cset) | set(terminal_set)
        for _ in range(6):
            added = False
            for cb in list(cset):
                for pq in norm_preds[cb]:
                    if pq not in cset and blk_ends_cond.get(pq, False):
                        if norm_succs[pq] and norm_succs[pq] <= allowed:
                            cset.add(pq)
                            allowed.add(pq)
                            added = True
            if not added:
                break
        return frozenset(cset)

    by_join_arm = collections.defaultdict(lambda: {0: [], 1: []})
    for bi_k, (c_val, j_bi, slot_k) in bool_const_sole_succ.items():
        if norm_preds[bi_k] and all(blk_ends_cond.get(p, False) for p in norm_preds[bi_k]):
            by_join_arm[(j_bi, slot_k)][c_val].append(bi_k)

    bool_arm_conds = {}
    cond_feeds_arms = collections.defaultdict(set)
    for (j_bi, slot_k), arms in by_join_arm.items():
        if arms[0] and arms[1]:
            all_arms = set(arms[0]) | set(arms[1])
            seed_ps = set().union(*(norm_preds[b] for b in all_arms)) - all_arms
            fc = _collect_cond_chain(seed_ps, all_arms)
            for b_a in all_arms:
                bool_arm_conds[b_a] = fc
            for cb in fc:
                cond_feeds_arms[cb].update(all_arms)
        elif j_bi != 'RET' and slot_k is not None and (len(arms[0]) + len(arms[1]) == 1):
            b_arm = (arms[0] or arms[1])[0]
            if all(j_bi in norm_succs[p] or norm_succs[p] <= (norm_preds[b_arm] | {b_arm, j_bi}) for p in norm_preds[b_arm]):
                fc = _collect_cond_chain(norm_preds[b_arm], {b_arm, j_bi})
                bool_arm_conds[b_arm] = fc
                for cb in fc:
                    cond_feeds_arms[cb].add(b_arm)

    # Identify synthetic monitor-exit / cleanup catch-all handlers (ct == 0)
    synth_cleanup_handler_bis = set()
    for _, _, hp, ct in exc_table:
        if ct == 0:
            hb = find_block(hp)
            if hb is not None:
                synth_cleanup_handler_bis.add(hb)

    params, _ = split_params(mdesc)
    loc0 = {}
    slot = 0
    if not (mflags & 0x0008):
        loc0[0] = (frozenset({'THIS'}), None)
        slot = 1
    for pi, pdesc in enumerate(params):
        loc0[slot] = (frozenset({('PARAM', pi)}), None)
        slot += 2 if pdesc in ('J', 'D') else 1

    init_locks = (
        (frozenset({'CONST'}) if (mflags & 0x0008) else frozenset({'THIS'}),)
        if (mflags & 0x0020)
        else ()
    )
    in_states = {0: (loc0, (), init_locks)}
    work = collections.deque([0])
    in_work = {0}
    cond_prov_of_blk = {}

    def _join_entry(a_it, b_it):
        return _join_prov_tag(a_it, b_it)

    def merge_into(target_bi, new_loc, new_stk, new_locks):
        if target_bi is None:
            return
        prev = in_states.get(target_bi)
        if prev is None:
            in_states[target_bi] = (dict(new_loc), tuple(new_stk), tuple(new_locks))
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)
            return
        old_loc, old_stk, old_locks = prev
        changed = False
        m_loc = dict(old_loc)
        for k in set(old_loc) | set(new_loc):
            mj = _join_entry(old_loc.get(k), new_loc.get(k))
            if k not in old_loc or mj != old_loc[k]:
                m_loc[k] = mj
                changed = True
        m_stk = old_stk
        if len(old_stk) == len(new_stk):
            m_stk = tuple(_join_entry(a, b) for a, b in zip(old_stk, new_stk))
            if m_stk != old_stk:
                changed = True
        m_locks = old_locks
        if len(new_locks) < len(old_locks):
            m_locks = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks[:len(new_locks)], new_locks))
            changed = True
        elif len(new_locks) == len(old_locks) and old_locks:
            cand_l = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks, new_locks))
            if cand_l != old_locks:
                m_locks = cand_l
                changed = True
        if changed:
            in_states[target_bi] = (m_loc, m_stk, m_locks)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    def sim_block(bi, record_out=None):
        in_loc, in_stk, in_locks = in_states[bi]
        cur_loc = dict(in_loc)
        stk = list(in_stk)
        locks = list(in_locks)
        b_ins = block_insns[bi]
        last_cmp_prov = None

        def pop1():
            return stk.pop() if stk else (frozenset({'COMPUTED'}), None)

        def pop2_wide():
            a = pop1()
            b = pop1()
            return a if a[0] is not None else b

        for idx_in_b, (pc, npc, op, info, jtargets, falls) in enumerate(b_ins):
            no_throw = (
                op in (0x00, 0xA7, 0xA8, 0xC4, 0xC8, 0xC9, 0xAA, 0xAB, 0xB1)
                or (0x01 <= op <= 0x11)
                or (0x15 <= op <= 0x2D)
                or (0x36 <= op <= 0x4E)
                or (0x57 <= op <= 0x5F)
                or (0x84 <= op <= 0xA6)
                or op in (0xC6, 0xC7)
            )
            if record_out is None and exc_table and not no_throw:
                for sp, ep, hp, ct in exc_table:
                    if sp <= pc < ep:
                        hb = find_block(hp)
                        if hb != bi:
                            merge_into(hb, cur_loc, ((frozenset({'CAUGHT_EXC'}), None),), locks)
                        ct_cls = cp[cp[ct][1]][1] if ct and cp[ct] else None
                        if ct == 0 or ct_cls == 'java/lang/Throwable':
                            break

            ev_for_scope = None
            if op == 0x00 or op in (0xA7, 0xC8, 0xC0):
                pass
            elif op in (0xA8, 0xC9):
                stk.append((frozenset({'CONST'}), 'POS_CONST'))
            elif op == 0x01:
                stk.append((frozenset({'NULL_ZERO'}), 'ZERO'))
            elif op in (0x03, 0x0B):
                if op == 0x03 and idx_in_b == 0 and bi in bool_arm_conds:
                    u_cp = frozenset().union(*(cond_prov_of_blk.get(cb, frozenset()) for cb in bool_arm_conds[bi]))
                    non_lit = u_cp - _CONST_ONLY_PROV
                    stk.append((frozenset(non_lit or u_cp or {'NULL_ZERO'}), None))
                else:
                    stk.append((frozenset({'NULL_ZERO'}), 'ZERO'))
            elif op in (0x09, 0x0E):
                z = (frozenset({'NULL_ZERO'}), 'ZERO')
                stk.extend((z, z))
            elif op == 0x02:
                stk.append((frozenset({'CONST'}), 'NEG_ONE'))
            elif op in (0x04, 0x05, 0x06, 0x07, 0x08, 0x0C, 0x0D):
                if op == 0x04 and idx_in_b == 0 and bi in bool_arm_conds:
                    u_cp = frozenset().union(*(cond_prov_of_blk.get(cb, frozenset()) for cb in bool_arm_conds[bi]))
                    non_lit = u_cp - _CONST_ONLY_PROV
                    stk.append((frozenset(non_lit or u_cp or {'CONST'}), None))
                else:
                    stk.append((frozenset({'CONST'}), 'POS_ONE' if op == 0x04 else 'POS_CONST'))
            elif op in (0x0A, 0x0F):
                c = (frozenset({'CONST'}), 'POS_CONST')
                stk.extend((c, c))
            elif op == 0x10:
                v = _b(code_bytes, pc + 1)[0]
                ctag = 'ZERO' if v == 0 else ('NEG_ONE' if v == -1 else ('NEG_CONST' if v < 0 else 'POS_CONST'))
                stk.append((frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), ctag))
            elif op == 0x11:
                v = struct.unpack_from('>h', code_bytes, pc + 1)[0]
                ctag = 'ZERO' if v == 0 else ('NEG_ONE' if v == -1 else ('NEG_CONST' if v < 0 else 'POS_CONST'))
                stk.append((frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), ctag))
            elif op in (0x12, 0x13):
                ci = cp[code_bytes[pc + 1] if op == 0x12 else struct.unpack_from('>H', code_bytes, pc + 1)[0]]
                is_z = bool(ci and ci[0] in (3, 4) and len(ci) > 1 and ci[1])
                ctag = ci[2] if (ci and ci[0] in (3, 4) and len(ci) > 2) else None
                stk.append((frozenset({'NULL_ZERO' if is_z else 'CONST'}), ctag))
            elif op == 0x14:
                ci = cp[struct.unpack_from('>H', code_bytes, pc + 1)[0]]
                is_z = bool(ci and ci[0] in (5, 6) and len(ci) > 1 and ci[1])
                ctag = ci[2] if (ci and ci[0] in (5, 6) and len(ci) > 2) else None
                e = (frozenset({'NULL_ZERO' if is_z else 'CONST'}), ctag)
                stk.extend((e, e))
            elif op in (0x15, 0x17, 0x19):
                stk.append(cur_loc.get(code_bytes[pc + 1], (frozenset({'COMPUTED'}), None)))
            elif op in (0x16, 0x18):
                e = cur_loc.get(code_bytes[pc + 1], (frozenset({'COMPUTED'}), None))
                stk.extend((e, e))
            elif 0x1A <= op <= 0x1D:
                stk.append(cur_loc.get(op - 0x1A, (frozenset({'COMPUTED'}), None)))
            elif 0x1E <= op <= 0x21:
                e = cur_loc.get(op - 0x1E, (frozenset({'COMPUTED'}), None))
                stk.extend((e, e))
            elif 0x22 <= op <= 0x25:
                stk.append(cur_loc.get(op - 0x22, (frozenset({'COMPUTED'}), None)))
            elif 0x26 <= op <= 0x29:
                e = cur_loc.get(op - 0x26, (frozenset({'COMPUTED'}), None))
                stk.extend((e, e))
            elif 0x2A <= op <= 0x2D:
                stk.append(cur_loc.get(op - 0x2A, (frozenset({'COMPUTED'}), None)))
            elif 0x2E <= op <= 0x35:
                idx_it = pop1()
                arr_it = pop1()
                acat = {
                    0x2E: 'I32', 0x30: 'I32', 0x2F: 'W64', 0x31: 'W64',
                    0x32: 'REF', 0x33: 'BZ', 0x34: 'C', 0x35: 'S',
                }[op]
                if record_out is not None:
                    record_out['array_ops'].append(('aget', acat, arr_it[0], idx_it[0], None))
                e = (frozenset({'ARRAY_ELEM'}), None)
                if op in (0x2F, 0x31):
                    stk.extend((e, e))
                else:
                    stk.append(e)
            elif op in (0x36, 0x38, 0x3A):
                cur_loc[code_bytes[pc + 1]] = pop1()
            elif op in (0x37, 0x39):
                cur_loc[code_bytes[pc + 1]] = pop2_wide()
            elif 0x3B <= op <= 0x3E:
                cur_loc[op - 0x3B] = pop1()
            elif 0x3F <= op <= 0x42:
                cur_loc[op - 0x3F] = pop2_wide()
            elif 0x43 <= op <= 0x46:
                cur_loc[op - 0x43] = pop1()
            elif 0x47 <= op <= 0x4A:
                cur_loc[op - 0x47] = pop2_wide()
            elif 0x4B <= op <= 0x4E:
                cur_loc[op - 0x4B] = pop1()
            elif 0x4F <= op <= 0x56:
                val_it = pop2_wide() if op in (0x50, 0x52) else pop1()
                idx_it = pop1()
                arr_it = pop1()
                acat = {
                    0x4F: 'I32', 0x51: 'I32', 0x50: 'W64', 0x52: 'W64',
                    0x53: 'REF', 0x54: 'BZ', 0x55: 'C', 0x56: 'S',
                }[op]
                if not (arr_it[1] in ('NEW_ARR', 'DUP_INIT_ARR') and idx_it[0] <= _CONST_ONLY_PROV):
                    ev_for_scope = ('aput', acat)
                    if record_out is not None:
                        record_out['array_ops'].append(('aput', acat, arr_it[0], idx_it[0], val_it[0]))
            elif op == 0x57:
                pop1()
            elif op == 0x58:
                pop1()
                pop1()
            elif op == 0x59:
                top = stk[-1] if stk else (frozenset({'COMPUTED'}), None)
                dup_tag = 'DUP_INIT_ARR' if top[1] in ('NEW_ARR', 'DUP_INIT_ARR') else top[1]
                stk.append((top[0], dup_tag))
            elif op == 0x5A:
                t1, t2 = pop1(), pop1()
                stk.extend((t1, t2, t1))
            elif op == 0x5B:
                t1, t2, t3 = pop1(), pop1(), pop1()
                stk.extend((t1, t3, t2, t1))
            elif op == 0x5C:
                t1 = stk[-1] if stk else (frozenset({'COMPUTED'}), None)
                t2 = stk[-2] if len(stk) >= 2 else (frozenset({'COMPUTED'}), None)
                stk.extend((t2, t1))
            elif op == 0x5D:
                t1, t2, t3 = pop1(), pop1(), pop1()
                stk.extend((t2, t1, t3, t2, t1))
            elif op == 0x5E:
                t1, t2, t3, t4 = pop1(), pop1(), pop1(), pop1()
                stk.extend((t2, t1, t4, t3, t2, t1))
            elif op == 0x5F:
                if len(stk) >= 2:
                    stk[-1], stk[-2] = stk[-2], stk[-1]
            elif op in _JVM_BIN_INT_OPS:
                r_it = pop1()
                l_it = pop1()
                if record_out is not None:
                    ca = _canon_arith(_JVM_BIN_INT_OPS[op], l_it[0], r_it[0], l_it[1], r_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                if _is_foldable_const(l_it[0], l_it[1]) and _is_foldable_const(r_it[0], r_it[1]):
                    stk.append(_folded_entry(l_it[1], r_it[1]))
                elif op == 0x82 and r_it[1] == 'POS_ONE' and l_it[0]:
                    stk.append((l_it[0], None))
                elif op == 0x82 and l_it[1] == 'POS_ONE' and r_it[0]:
                    stk.append((r_it[0], None))
                else:
                    stk.append((frozenset({'COMPUTED'}), None))
            elif op in _JVM_BIN_WIDE_OPS:
                r_it = pop2_wide()
                l_it = pop2_wide()
                if record_out is not None:
                    ca = _canon_arith(_JVM_BIN_WIDE_OPS[op], l_it[0], r_it[0], l_it[1], r_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                e = _folded_entry(l_it[1], r_it[1]) if (_is_foldable_const(l_it[0], l_it[1]) and _is_foldable_const(r_it[0], r_it[1])) else (frozenset({'COMPUTED'}), None)
                stk.extend((e, e))
            elif op in _JVM_SHIFT_WIDE_OPS:
                r_it = pop1()
                l_it = pop2_wide()
                if record_out is not None:
                    ca = _canon_arith(_JVM_SHIFT_WIDE_OPS[op], l_it[0], r_it[0], l_it[1], r_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                e = _folded_entry(l_it[1], r_it[1]) if (_is_foldable_const(l_it[0], l_it[1]) and _is_foldable_const(r_it[0], r_it[1])) else (frozenset({'COMPUTED'}), None)
                stk.extend((e, e))
            elif op in _JVM_UNARY_OPS:
                s_it = pop2_wide() if op in (0x75, 0x77) else pop1()
                if record_out is not None:
                    ca = _canon_arith(_JVM_UNARY_OPS[op], s_it[0], lhs_tag=s_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                e = _folded_entry(s_it[1]) if _is_foldable_const(s_it[0], s_it[1]) else (frozenset({'COMPUTED'}), None)
                if op in (0x75, 0x77):
                    stk.extend((e, e))
                else:
                    stk.append(e)
            elif op in (0xBE, 0xC1):
                pop1()
                stk.append((frozenset({'COMPUTED'}), None))
            elif op in (0x86, 0x8B, 0x91, 0x92, 0x93):
                s_it = pop1()
                stk.append((s_it[0] or frozenset({'COMPUTED'}), s_it[1] if _is_foldable_const(s_it[0], s_it[1]) else None))
            elif op in (0x8A, 0x8F):
                s_it = pop2_wide()
                e = (s_it[0] or frozenset({'COMPUTED'}), s_it[1] if _is_foldable_const(s_it[0], s_it[1]) else None)
                stk.extend((e, e))
            elif op in (0x85, 0x87, 0x8C, 0x8D):
                s_it = pop1()
                e = (s_it[0] or frozenset({'COMPUTED'}), s_it[1] if _is_foldable_const(s_it[0], s_it[1]) else None)
                stk.extend((e, e))
            elif op in (0x88, 0x89, 0x8E, 0x90):
                s_it = pop2_wide()
                stk.append((s_it[0] or frozenset({'COMPUTED'}), s_it[1] if _is_foldable_const(s_it[0], s_it[1]) else None))
            elif op == 0x84:
                sl = code_bytes[pc + 1]
                delta = _b(code_bytes, pc + 2)[0]
                old_it = cur_loc.get(sl, (frozenset({'COMPUTED'}), None))
                if record_out is not None and delta != 0:
                    ca = _canon_arith('I_ADD' if delta > 0 else 'I_SUB', old_it[0], frozenset({'CONST'}), old_it[1], 'POS_CONST')
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                cur_loc[sl] = _folded_entry(old_it[1], 'POS_CONST') if (delta != 0 and _is_foldable_const(old_it[0], old_it[1])) else (old_it if delta == 0 else (frozenset({'COMPUTED'}), None))
            elif op in (0x95, 0x96):
                p1, p2 = pop1(), pop1()
                last_cmp_prov = (p1[0] or frozenset()) | (p2[0] or frozenset())
                stk.append((frozenset({'COMPUTED'}), None))
            elif op in (0x94, 0x97, 0x98):
                p1, p2 = pop2_wide(), pop2_wide()
                last_cmp_prov = (p1[0] or frozenset()) | (p2[0] or frozenset())
                stk.append((frozenset({'COMPUTED'}), None))
            elif (0x99 <= op <= 0x9E) or op in (0xC6, 0xC7):
                p1 = pop1()
                cp_u = last_cmp_prov if (0x99 <= op <= 0x9E and last_cmp_prov is not None) else (p1[0] or frozenset())
                last_cmp_prov = None
                if record_out is None:
                    old_cp = cond_prov_of_blk.get(bi, frozenset())
                    new_cp = old_cp | cp_u
                    if new_cp != old_cp:
                        cond_prov_of_blk[bi] = new_cp
                        for arm_bi in cond_feeds_arms.get(bi, ()):
                            if arm_bi in in_states and arm_bi not in in_work:
                                in_work.add(arm_bi)
                                work.append(arm_bi)
            elif 0x9F <= op <= 0xA6:
                p1, p2 = pop1(), pop1()
                last_cmp_prov = None
                if record_out is None:
                    cp_u = (p1[0] or frozenset()) | (p2[0] or frozenset())
                    old_cp = cond_prov_of_blk.get(bi, frozenset())
                    new_cp = old_cp | cp_u
                    if new_cp != old_cp:
                        cond_prov_of_blk[bi] = new_cp
                        for arm_bi in cond_feeds_arms.get(bi, ()):
                            if arm_bi in in_states and arm_bi not in in_work:
                                in_work.add(arm_bi)
                                work.append(arm_bi)
            elif op in (0xAA, 0xAB):
                pop1()
            elif op == 0xB1:
                if record_out is not None:
                    record_out['returns'].append(('V', None, len(locks) - len(init_locks)))
            elif op in (0xAC, 0xAE, 0xB0):
                rv = pop1()
                rcat = 'REF' if op == 0xB0 else 'I32'
                if record_out is not None:
                    record_out['returns'].append((rcat, rv[0], len(locks) - len(init_locks)))
            elif op in (0xAD, 0xAF):
                rv = pop2_wide()
                if record_out is not None:
                    record_out['returns'].append(('W64', rv[0], len(locks) - len(init_locks)))
            elif op == 0xC2:
                lk = pop1()
                locks.append(lk[0] or frozenset({'COMPUTED'}))
                if record_out is not None:
                    record_out['monitor_enters'].append(lk[0] or frozenset({'COMPUTED'}))
            elif op in (0xC3,):
                pop1()
                if locks:
                    locks.pop()
                elif record_out is not None and bi not in synth_cleanup_handler_bis:
                    record_out['monitor_underflow'] = True
            elif op == 0xBF:
                stk.clear()
                ev_for_scope = ('athrow',)
            elif op == 0xA9:
                stk.clear()
            elif op == 0xBB:
                stk.append((frozenset({'NEW'}), None))
            elif op in (0xBC, 0xBD):
                pop1()
                stk.append((frozenset({'NEW'}), 'NEW_ARR'))
            elif op == 0xC4:
                sub = code_bytes[pc + 1]
                widx = struct.unpack_from('>H', code_bytes, pc + 2)[0]
                if sub in (0x15, 0x17, 0x19):
                    stk.append(cur_loc.get(widx, (frozenset({'COMPUTED'}), None)))
                elif sub in (0x16, 0x18):
                    e = cur_loc.get(widx, (frozenset({'COMPUTED'}), None))
                    stk.extend((e, e))
                elif sub in (0x36, 0x38, 0x3A):
                    cur_loc[widx] = pop1()
                elif sub in (0x37, 0x39):
                    cur_loc[widx] = pop2_wide()
                elif sub == 0x84:
                    delta = struct.unpack_from('>h', code_bytes, pc + 4)[0]
                    old_it = cur_loc.get(widx, (frozenset({'COMPUTED'}), None))
                    if record_out is not None and delta != 0:
                        ca = _canon_arith('I_ADD' if delta > 0 else 'I_SUB', old_it[0], frozenset({'CONST'}), old_it[1], 'POS_CONST')
                        if ca is not None:
                            record_out['arith_ops'].append(ca)
                    cur_loc[widx] = _folded_entry(old_it[1], 'POS_CONST') if (delta != 0 and _is_foldable_const(old_it[0], old_it[1])) else (old_it if delta == 0 else (frozenset({'COMPUTED'}), None))
            elif op == 0xC5:
                for _ in range(info[1]):
                    pop1()
                stk.append((frozenset({'NEW'}), 'NEW_ARR'))
            elif info is not None and info[0] in ('sget', 'sput', 'iget', 'iput'):
                fk, f_own, f_nm, fdesc = info
                w = 2 if fdesc in ('J', 'D') else 1
                if fk == 'sget':
                    if (f_own in BOX_TYPES or f_own == 'java/lang/Void') and f_nm == 'TYPE' and fdesc == 'Ljava/lang/Class;':
                        a = (frozenset({'CONST'}), None)
                    else:
                        a = (frozenset({'SFIELD'}), None)
                    stk.extend([a] * w)
                elif fk == 'iget':
                    pop1()
                    a = (frozenset({'IFIELD'}), None)
                    stk.extend([a] * w)
                elif fk == 'sput':
                    for _ in range(w):
                        pop1()
                    ev_for_scope = ('fput', 'sput', f_own, f_nm, fdesc)
                else:
                    for _ in range(w):
                        pop1()
                    pop1()
                    ev_for_scope = ('fput', 'iput', f_own, f_nm, fdesc)
            elif info is not None and info[0] == 'indy':
                _, bsm_own, dyn_desc, target = info
                a_s, r_s = _desc_slots(dyn_desc)
                for _ in range(a_s):
                    pop1()
                rp = frozenset({'NEW' if bsm_own == 'java/lang/invoke/LambdaMetafactory' else 'CALL_RET'})
                stk.extend([(rp, None)] * r_s)
                if record_out is not None:
                    record_out['indys'].append((bsm_own, dyn_desc, target))
            elif info is not None and info[0] == 'call':
                _, kind, c_own, c_nm, desc = info
                c_params, c_ret = split_params(desc)
                arg_ps = [None] * len(c_params)
                for ai in range(len(c_params) - 1, -1, -1):
                    arg_ps[ai] = (pop2_wide() if c_params[ai] in ('J', 'D') else pop1())[0]
                recv_p = pop1()[0] if kind != 'static' else None
                r_s = 0 if c_ret == 'V' else (2 if c_ret in ('J', 'D') else 1)
                if r_s:
                    if is_boxing(c_own, c_nm, desc) or (
                        c_own in _UNBOX_NUMBER_OWNERS and (c_nm, desc) in _UNBOX_NUMBER_METHODS
                    ):
                        if kind != 'static':
                            rp = recv_p
                        elif arg_ps and arg_ps[0]:
                            a0 = arg_ps[0]
                            rp = frozenset((a0 - {'NULL_ZERO'}) or {'CONST'})
                        else:
                            rp = frozenset({'CALL_RET'})
                    elif (c_own, c_nm, desc) == (
                        'java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'
                    ) and arg_ps:
                        rp = arg_ps[0]
                    elif c_own.endswith('$AscClass') and c_nm == 'of' and desc == '(Ljava/lang/String;)Ljava/lang/Class;':
                        rp = frozenset({'CONST'})
                    elif (c_own.endswith('$AscCmp') and c_nm in ('cmpl', 'cmpg')) or (
                        c_own, c_nm, desc
                    ) == ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'):
                        rp = frozenset({'COMPUTED'})
                    else:
                        rp = frozenset({'CALL_RET'})
                    stk.extend([(rp, None)] * r_s)
                is_this_obj_init = (
                    mname == '<init>'
                    and kind == 'special'
                    and c_own == 'java/lang/Object'
                    and c_nm == '<init>'
                    and desc == '()V'
                    and recv_p == frozenset({'THIS'})
                )
                if not is_this_obj_init:
                    ev_for_scope = ('call', kind, c_own, c_nm, desc)
                    if record_out is not None:
                        record_out['calls'].append((kind, c_own, c_nm, desc))

            if record_out is not None and ev_for_scope is not None:
                if locks:
                    record_out['locked_events'].append(ev_for_scope)
                for sp, ep, _, ct in exc_table:
                    if ct != 0 and sp <= pc < ep:
                        record_out['try_events'][cls_desc_from_cp(ct)].append(ev_for_scope)

            if record_out is None and idx_in_b == len(b_ins) - 1:
                for jt in jtargets:
                    merge_into(find_block(jt), cur_loc, stk, locks)
                if falls and npc < n:
                    merge_into(find_block(npc), cur_loc, stk, locks)

    while work:
        bi = work.popleft()
        in_work.discard(bi)
        sim_block(bi, record_out=None)

    out = {
        'mflags': mflags,
        'has_switch_loop': has_switch_loop,
        'arith_ops': [],
        'array_ops': [],
        'returns': [],
        'monitor_enters': list(init_locks),
        'monitor_underflow': False,
        'locked_events': [],
        'try_events': collections.defaultdict(list),
        'finally_events': [],
        'has_finally_catchall': False,
        'explicit_catch_types': set(),
        'calls': [],
        'indys': [],
    }
    for _, _, _, ct in exc_table:
        if ct != 0:
            out['explicit_catch_types'].add(cls_desc_from_cp(ct))
    for bi in sorted(in_states):
        sim_block(bi, record_out=out)
    out['try_events'] = dict(out['try_events'])
    return out


def _empty_method_scan():
    return {
        'mflags': 0,
        'has_switch_loop': False,
        'arith_ops': [],
        'array_ops': [],
        'returns': [],
        'monitor_enters': [],
        'monitor_underflow': False,
        'locked_events': [],
        'try_events': {},
        'explicit_catch_types': set(),
        'calls': [],
        'indys': [],
    }


def scan_dex_method_expr_and_scopes(dex, method, synth_methods=frozenset()):
    """Scan a Dalvik DexMethod for gates 11-15 (arith, array, return, monitor, try)."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return None
    buf = dex.buf
    regs_size = _H(buf, off)[0]
    ins_size = _H(buf, off + 2)[0]
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    if insns_size == 0:
        return _empty_method_scan()
    start = off + 16
    end = start + insns_size * 2

    mflags = method.access_flags
    is_static = bool(mflags & 0x0008)
    proto = dex.get_prototype(method.proto_idx)
    param_descs = [p.descriptor for p in proto.parameters_type]
    reg0 = {}
    cur_r = regs_size - ins_size
    this_reg = -1
    if not is_static:
        this_reg = cur_r
        reg0[cur_r] = (frozenset({'THIS'}), None)
        cur_r += 1
    for pi, pdesc in enumerate(param_descs):
        e = (frozenset({('PARAM', pi)}), None)
        reg0[cur_r] = e
        if pdesc in ('J', 'D'):
            reg0[cur_r + 1] = e
            cur_r += 2
        else:
            cur_r += 1

    leaders = {0}
    tries_list = []
    if tries_size > 0:
        pad = 2 if (insns_size & 1) else 0
        t_pos = end + pad
        h_base = t_pos + tries_size * 8
        for ti in range(tries_size):
            s_addr = _I(buf, t_pos + ti * 8)[0]
            i_cnt, h_off = struct.unpack_from('<HH', buf, t_pos + ti * 8 + 4)
            hp = h_base + h_off
            b0 = buf[hp]
            if b0 < 0x80:
                h_size = b0 - 0x80 if (b0 & 0x40) else b0
                hp += 1
            else:
                v, sh = 0, 0
                while True:
                    bb = buf[hp]
                    hp += 1
                    v |= (bb & 0x7F) << sh
                    sh += 7
                    if not (bb & 0x80):
                        if sh < 64 and (bb & 0x40):
                            v |= -(1 << sh)
                        break
                h_size = v
            h_pairs = []
            for _ in range(abs(h_size)):
                t_idx, hp = _read_uleb_fast(buf, hp)
                h_addr, hp = _read_uleb_fast(buf, hp)
                h_pairs.append((dex.get_type(t_idx).descriptor, h_addr))
                leaders.add(h_addr)
            if h_size <= 0:
                ca_addr, hp = _read_uleb_fast(buf, hp)
                h_pairs.append((None, ca_addr))
                leaders.add(ca_addr)
            leaders.add(s_addr)
            if s_addr + i_cnt < insns_size:
                leaders.add(s_addr + i_cnt)
            tries_list.append((s_addr, s_addr + i_cnt, tuple(h_pairs)))

    insns = []
    switch_us = []
    pos = start
    while pos < end:
        u = (pos - start) >> 1
        op = buf[pos]
        if op == 0x00 and buf[pos + 1] in (1, 2, 3):
            kind, count = buf[pos + 1], _H(buf, pos + 2)[0]
            units = (
                count * 2 + 4
                if kind == 1
                else (count * 4 + 2 if kind == 2 else (_I(buf, pos + 4)[0] * count + 1) // 2 + 4)
            )
            pos += units * 2
            continue
        known = dvm_opcodes.get(op)
        if known is None:
            break
        ulen = known.oplen
        jtargets = ()
        falls = True
        if op == 0x28:
            t = u + _b(buf, pos + 1)[0]
            jtargets = (t,)
            falls = False
            leaders.update((t, u + ulen))
        elif op == 0x29:
            t = u + _h(buf, pos + 2)[0]
            jtargets = (t,)
            falls = False
            leaders.update((t, u + ulen))
        elif op == 0x2A:
            t = u + _i(buf, pos + 2)[0]
            jtargets = (t,)
            falls = False
            leaders.update((t, u + ulen))
        elif 0x32 <= op <= 0x3D:
            t = u + _h(buf, pos + 2)[0]
            jtargets = (t,)
            leaders.update((t, u + ulen))
        elif op in (0x2B, 0x2C):
            switch_us.append(u)
            pay_u = u + _i(buf, pos + 2)[0]
            p_pos = start + pay_u * 2
            ts = []
            if start <= p_pos < end and buf[p_pos] == 0x00:
                pk, cnt = buf[p_pos + 1], _H(buf, p_pos + 2)[0]
                if pk == 1:
                    for k in range(cnt):
                        ts.append(u + _i(buf, p_pos + 8 + 4 * k)[0])
                elif pk == 2:
                    base_t = p_pos + 4 + 4 * cnt
                    for k in range(cnt):
                        ts.append(u + _i(buf, base_t + 4 * k)[0])
            jtargets = tuple(set(ts))
            leaders.update(jtargets)
            leaders.add(u + ulen)
        elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
            falls = False
            leaders.add(u + ulen)
        insns.append((u, u + ulen, pos, op, jtargets, falls))
        pos += ulen * 2

    s_leaders = sorted(l for l in leaders if 0 <= l < insns_size)
    if not s_leaders or not insns:
        return _empty_method_scan()
    b_ranges = [
        (lpc, s_leaders[bi + 1] if bi + 1 < len(s_leaders) else insns_size)
        for bi, lpc in enumerate(s_leaders)
    ]
    block_of_u = {lpc: bi for bi, (lpc, _) in enumerate(b_ranges)}

    def find_block(tu):
        if tu in block_of_u:
            return block_of_u[tu]
        for bi_k, (su, eu) in enumerate(b_ranges):
            if su <= tu < eu:
                return bi_k
        return None

    n_blks = len(b_ranges)
    block_insns = [[] for _ in range(n_blks)]
    bi_cur = 0
    for item in insns:
        while bi_cur + 1 < n_blks and item[0] >= b_ranges[bi_cur + 1][0]:
            bi_cur += 1
        block_insns[bi_cur].append(item)

    d_norm_preds = {bi: set() for bi in range(n_blks)}
    d_norm_succs = {bi: set() for bi in range(n_blks)}
    d_blk_ends_cond = {}
    d_bool_sole_succ = {}

    blk0_bool_regs = {}
    if block_insns and block_insns[0]:
        for _, _, ip0, op0, _, _ in block_insns[0]:
            if op0 == 0x12:
                ra0 = buf[ip0 + 1] & 0xF
                lv0 = _b(buf, ip0 + 1)[0] >> 4
                if lv0 in (0, 1):
                    blk0_bool_regs[ra0] = lv0
                else:
                    blk0_bool_regs.pop(ra0, None)
            elif op0 == 0x13:
                ra0 = buf[ip0 + 1]
                lv0 = _h(buf, ip0 + 2)[0]
                if lv0 in (0, 1):
                    blk0_bool_regs[ra0] = lv0
                else:
                    blk0_bool_regs.pop(ra0, None)
            elif op0 in (0x01, 0x0A, 0x0C, 0x0D) or (0x52 <= op0 <= 0x58) or (0x60 <= op0 <= 0x66):
                ra0 = (buf[ip0 + 1] & 0xF) if (op0 == 0x01 or 0x52 <= op0 <= 0x58) else buf[ip0 + 1]
                blk0_bool_regs.pop(ra0, None)

    def _dex_bool_const(ins_t):
        ip_x, op_x = ins_t[2], ins_t[3]
        if op_x == 0x12:
            ra = buf[ip_x + 1] & 0xF
            lv = (buf[ip_x + 1] >> 4) & 0xF
            if lv in (0, 1):
                return (lv, ra)
        elif op_x == 0x13:
            ra = buf[ip_x + 1]
            lv = _h(buf, ip_x + 2)[0]
            if lv in (0, 1):
                return (lv, ra)
        elif op_x == 0x01:
            ra = buf[ip_x + 1] & 0xF
            rb = (buf[ip_x + 1] >> 4) & 0xF
            if rb in blk0_bool_regs:
                return (blk0_bool_regs[rb], ra)
        return None

    for bi_d, bins_d in enumerate(block_insns):
        if not bins_d:
            continue
        _, l_nu, _, l_op, l_jts, l_falls = bins_d[-1]
        for jt_d in l_jts:
            tb_d = find_block(jt_d)
            if tb_d is not None:
                d_norm_succs[bi_d].add(tb_d)
                d_norm_preds[tb_d].add(bi_d)
        if l_falls and l_nu < insns_size:
            fb_d = find_block(l_nu)
            if fb_d is not None:
                d_norm_succs[bi_d].add(fb_d)
                d_norm_preds[fb_d].add(bi_d)
        d_blk_ends_cond[bi_d] = 0x32 <= l_op <= 0x3D
        if bi_d != 0:
            bc0 = _dex_bool_const(bins_d[0])
            if bc0 is not None:
                if len(d_norm_succs[bi_d]) == 1 and (
                    len(bins_d) == 1 or (len(bins_d) == 2 and l_op in (0x28, 0x29, 0x2A))
                ):
                    d_bool_sole_succ[bi_d] = (bc0[0], next(iter(d_norm_succs[bi_d])), bc0[1])
                elif len(bins_d) == 2 and l_op == 0x0F and buf[bins_d[1][2] + 1] == bc0[1]:
                    d_bool_sole_succ[bi_d] = (bc0[0], 'RET', None)

    has_switch_loop = False
    for sw_u in switch_us:
        sw_b = find_block(sw_u)
        if sw_b is None:
            continue
        seen_f = set()
        q = list(d_norm_succs[sw_b])
        while q:
            x = q.pop()
            if x not in seen_f:
                seen_f.add(x)
                q.extend(d_norm_succs[x])
        if sw_b in seen_f:
            has_switch_loop = True
            break

    def _d_collect_cond_chain(seed_ps, term_s):
        cset = set(seed_ps)
        allowed = set(cset) | set(term_s)
        for _ in range(6):
            added = False
            for cb in list(cset):
                for pq in d_norm_preds[cb]:
                    if pq not in cset and d_blk_ends_cond.get(pq, False):
                        if d_norm_succs[pq] and d_norm_succs[pq] <= allowed:
                            cset.add(pq)
                            allowed.add(pq)
                            added = True
            if not added:
                break
        return frozenset(cset)

    d_by_join = collections.defaultdict(lambda: {0: [], 1: []})
    for bi_d, (cv_d, j_d, reg_d) in d_bool_sole_succ.items():
        if d_norm_preds[bi_d] and all(d_blk_ends_cond.get(p, False) for p in d_norm_preds[bi_d]):
            d_by_join[(j_d, reg_d)][cv_d].append(bi_d)

    d_bool_arm_conds = {}
    d_cond_feeds_arms = collections.defaultdict(set)
    for (j_d, reg_d), arms_d in d_by_join.items():
        if arms_d[0] and arms_d[1]:
            all_arms_d = set(arms_d[0]) | set(arms_d[1])
            seed_ps_d = set().union(*(d_norm_preds[b] for b in all_arms_d)) - all_arms_d
            fc = _d_collect_cond_chain(seed_ps_d, all_arms_d)
            for b_a in all_arms_d:
                d_bool_arm_conds[b_a] = fc
            for cb in fc:
                d_cond_feeds_arms[cb].update(all_arms_d)
        elif j_d != 'RET' and (len(arms_d[0]) + len(arms_d[1]) == 1):
            b_arm = (arms_d[0] or arms_d[1])[0]
            if all(j_d in d_norm_succs[p] or d_norm_succs[p] <= (d_norm_preds[b_arm] | {b_arm, j_d}) for p in d_norm_preds[b_arm]):
                fc = _d_collect_cond_chain(d_norm_preds[b_arm], {b_arm, j_d})
                d_bool_arm_conds[b_arm] = fc
                for cb in fc:
                    d_cond_feeds_arms[cb].add(b_arm)

    # Classify DEX `tdesc is None` catch-all handlers:
    # - monitor-exit + throw cleanup handlers (forward transitively to any outer catch covering the throw!)
    # - finally cleanup handlers (end in `throw` without monitor-exit)
    # - explicit `catch (Throwable t)` handlers (do NOT unconditionally rethrow!)
    synth_cleanup_bis = set()
    catchall_rethrow_outer = {}
    explicit_throwable_catchalls = set()
    finally_catchalls = set()
    for _, _, h_pairs in tries_list:
        for tdesc, h_addr in h_pairs:
            if tdesc is None:
                hb = find_block(h_addr)
                if hb is None:
                    continue
                # Follow up to 3 blocks (e.g. `move-exception; goto -> monitor-exit; throw`)
                has_mon_exit = False
                has_side_effect = False
                rethrow_us = []
                visited_h = set()
                hq = [hb]
                while hq and len(visited_h) < 4:
                    cur_hb = hq.pop()
                    if cur_hb in visited_h:
                        continue
                    visited_h.add(cur_hb)
                    for hu, _, _, hop, _, _ in block_insns[cur_hb]:
                        if hop == 0x1E:
                            has_mon_exit = True
                        elif hop == 0x27:
                            rethrow_us.append(hu)
                        elif (0x4B <= hop <= 0x51) or (0x59 <= hop <= 0x5F) or (0x67 <= hop <= 0x78):
                            has_side_effect = True
                    for sb in d_norm_succs[cur_hb]:
                        if sb not in visited_h:
                            hq.append(sb)
                if has_mon_exit and rethrow_us:
                    synth_cleanup_bis.update(visited_h)
                    if has_side_effect:
                        finally_catchalls.add(h_addr)
                    outer_ts = set()
                    for ru in rethrow_us:
                        for ts2, te2, hp2 in tries_list:
                            if ts2 <= ru < te2:
                                for td2, _ in hp2:
                                    if td2 is not None:
                                        outer_ts.add(td2)
                    if outer_ts:
                        catchall_rethrow_outer[h_addr] = frozenset(outer_ts)
                elif not rethrow_us:
                    explicit_throwable_catchalls.add(h_addr)
                else:
                    finally_catchalls.add(h_addr)

    init_locks = (
        (frozenset({'CONST'}) if is_static else frozenset({'THIS'}),)
        if (mflags & 0x0020)
        else ()
    )
    in_states = {0: (reg0, (None, None), init_locks)}
    work = collections.deque([0])
    in_work = {0}
    d_cond_prov_of_blk = {}

    def _join_reg(a_it, b_it):
        return _join_prov_tag(a_it, b_it)

    def merge_into(target_bi, new_regs, new_res, new_locks):
        if target_bi is None:
            return
        prev = in_states.get(target_bi)
        if prev is None:
            in_states[target_bi] = (dict(new_regs), new_res, tuple(new_locks))
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)
            return
        old_regs, old_res, old_locks = prev
        changed = False
        m_regs = dict(old_regs)
        for k in set(old_regs) | set(new_regs):
            mj = _join_reg(old_regs.get(k), new_regs.get(k))
            if k not in old_regs or mj != old_regs[k]:
                m_regs[k] = mj
                changed = True
        m_res = _join_reg(old_res, new_res) if (old_res[0] is not None and new_res[0] is not None) else (None, None)
        if m_res != old_res:
            changed = True
        m_locks = old_locks
        if len(new_locks) < len(old_locks):
            m_locks = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks[:len(new_locks)], new_locks))
            changed = True
        elif len(new_locks) == len(old_locks) and old_locks:
            cand_l = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks, new_locks))
            if cand_l != old_locks:
                m_locks = cand_l
                changed = True
        if changed:
            in_states[target_bi] = (m_regs, m_res, m_locks)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    def sim_dex_block(bi, record_out=None):
        in_regs, in_res, in_locks = in_states[bi]
        cur_regs = dict(in_regs)
        last_res = in_res
        locks = list(in_locks)
        b_ins = block_insns[bi]
        d_cmp_regs = {}

        def get_r(r):
            it = cur_regs.get(r)
            return it if (it and it[0] is not None) else (frozenset({'COMPUTED'}), None)

        for idx_in_b, (u, nu, ipos, op, jtargets, falls) in enumerate(b_ins):
            no_throw = (
                op == 0x00
                or (0x01 <= op <= 0x11)
                or (0x12 <= op <= 0x19)
                or (0x28 <= op <= 0x3D)
                or (0x7B <= op <= 0x92)
                or (0x95 <= op <= 0xB2)
                or (0xB5 <= op <= 0xDA)
                or (0xDD <= op <= 0xE2)
            )
            if record_out is None and tries_list and not no_throw:
                for ts, te, h_pairs in tries_list:
                    if ts <= u < te:
                        for tdesc, h_addr in h_pairs:
                            hb = find_block(h_addr)
                            if hb != bi:
                                merge_into(hb, cur_regs, (None, None), locks)
                            if tdesc in (None, 'Ljava/lang/Throwable;'):
                                break

            ev_for_scope = None
            if op == 0x00 or op in (0x1F, 0x26) or (0x28 <= op <= 0x2C):
                pass
            elif 0x32 <= op <= 0x3D:
                if op <= 0x37:
                    r1 = buf[ipos + 1] & 0xF
                    r2 = (buf[ipos + 1] >> 4) & 0xF
                    cp_d = get_r(r1)[0] | get_r(r2)[0]
                else:
                    r1 = buf[ipos + 1]
                    cp_d = d_cmp_regs.get(r1) or get_r(r1)[0]
                if record_out is None:
                    old_dcp = d_cond_prov_of_blk.get(bi, frozenset())
                    new_dcp = old_dcp | cp_d
                    if new_dcp != old_dcp:
                        d_cond_prov_of_blk[bi] = new_dcp
                        for arm_bi in d_cond_feeds_arms.get(bi, ()):
                            if arm_bi in in_states and arm_bi not in in_work:
                                in_work.add(arm_bi)
                                work.append(arm_bi)
            elif op == 0x0E:
                if record_out is not None:
                    record_out['returns'].append(('V', None, len(locks) - len(init_locks)))
            elif op in (0x0F, 0x10, 0x11):
                rv = get_r(buf[ipos + 1])
                rcat = {0x0F: 'I32', 0x10: 'W64', 0x11: 'REF'}[op]
                if record_out is not None:
                    record_out['returns'].append((rcat, rv[0], len(locks) - len(init_locks)))
            elif op == 0x1D:
                lk = get_r(buf[ipos + 1])
                locks.append(lk[0])
                if record_out is not None:
                    record_out['monitor_enters'].append(lk[0])
            elif op == 0x1E:
                if locks:
                    locks.pop()
                elif record_out is not None and bi not in synth_cleanup_bis:
                    record_out['monitor_underflow'] = True
            elif op == 0x27:
                ev_for_scope = ('athrow',)
            elif op in (0x01, 0x04, 0x07):
                a = buf[ipos + 1] & 0xF
                b = (buf[ipos + 1] >> 4) & 0xF
                if idx_in_b == 0 and op == 0x01 and b in blk0_bool_regs and bi in d_bool_arm_conds:
                    u_cp = frozenset().union(*(d_cond_prov_of_blk.get(cb, frozenset()) for cb in d_bool_arm_conds[bi]))
                    non_lit = u_cp - _CONST_ONLY_PROV
                    cur_regs[a] = (frozenset(non_lit or u_cp or ({'NULL_ZERO'} if blk0_bool_regs[b] == 0 else {'CONST'})), None)
                else:
                    cur_regs[a] = get_r(b)
                if op == 0x04:
                    cur_regs[a + 1] = cur_regs.get(b + 1, cur_regs[a])
            elif op in (0x02, 0x05, 0x08):
                a = buf[ipos + 1]
                b = _H(buf, ipos + 2)[0]
                cur_regs[a] = get_r(b)
                if op == 0x05:
                    cur_regs[a + 1] = cur_regs.get(b + 1, cur_regs[a])
            elif op in (0x03, 0x06, 0x09):
                a = _H(buf, ipos + 2)[0]
                b = _H(buf, ipos + 4)[0]
                cur_regs[a] = get_r(b)
                if op == 0x06:
                    cur_regs[a + 1] = cur_regs.get(b + 1, cur_regs[a])
            elif op in (0x0A, 0x0B, 0x0C):
                a = buf[ipos + 1]
                e = last_res if last_res[0] is not None else (frozenset({'CALL_RET'}), None)
                cur_regs[a] = e
                if op == 0x0B:
                    cur_regs[a + 1] = e
            elif op == 0x0D:
                cur_regs[buf[ipos + 1]] = (frozenset({'CAUGHT_EXC'}), None)
            elif op == 0x12:
                a = buf[ipos + 1] & 0xF
                s_lit = _b(buf, ipos + 1)[0] >> 4
                u_lit = (buf[ipos + 1] >> 4) & 0xF
                if idx_in_b == 0 and u_lit in (0, 1) and bi in d_bool_arm_conds:
                    u_cp = frozenset().union(*(d_cond_prov_of_blk.get(cb, frozenset()) for cb in d_bool_arm_conds[bi]))
                    non_lit = u_cp - _CONST_ONLY_PROV
                    cur_regs[a] = (frozenset(non_lit or u_cp or ({'NULL_ZERO'} if u_lit == 0 else {'CONST'})), None)
                else:
                    ctag = 'ZERO' if s_lit == 0 else ('POS_ONE' if s_lit == 1 else ('NEG_ONE' if s_lit == -1 else ('NEG_CONST' if s_lit < 0 else 'POS_CONST')))
                    cur_regs[a] = (frozenset({'NULL_ZERO' if s_lit == 0 else 'CONST'}), ctag)
            elif op == 0x13:
                a = buf[ipos + 1]
                v = _h(buf, ipos + 2)[0]
                if idx_in_b == 0 and v in (0, 1) and bi in d_bool_arm_conds:
                    u_cp = frozenset().union(*(d_cond_prov_of_blk.get(cb, frozenset()) for cb in d_bool_arm_conds[bi]))
                    non_lit = u_cp - _CONST_ONLY_PROV
                    cur_regs[a] = (frozenset(non_lit or u_cp or ({'NULL_ZERO'} if v == 0 else {'CONST'})), None)
                else:
                    ctag = 'ZERO' if v == 0 else ('POS_ONE' if v == 1 else ('NEG_ONE' if v == -1 else ('NEG_CONST' if v < 0 else 'POS_CONST')))
                    cur_regs[a] = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), ctag)
            elif op == 0x15:
                a = buf[ipos + 1]
                v = _h(buf, ipos + 2)[0]
                cur_regs[a] = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), 'ZERO' if v == 0 else 'POS_CONST')
            elif op == 0x14:
                a = buf[ipos + 1]
                v = _i(buf, ipos + 2)[0]
                ctag = 'ZERO' if v == 0 else ('POS_ONE' if v == 1 else ('NEG_ONE' if v == -1 else ('NEG_CONST' if v < 0 else 'POS_CONST')))
                cur_regs[a] = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), ctag)
            elif op in (0x16, 0x19):
                a = buf[ipos + 1]
                v = _h(buf, ipos + 2)[0]
                ctag = 'ZERO' if v == 0 else ('NEG_ONE' if (op == 0x16 and v == -1) else ('NEG_CONST' if (op == 0x16 and v < 0) else 'POS_CONST'))
                e = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), ctag)
                cur_regs[a] = cur_regs[a + 1] = e
            elif op == 0x17:
                a = buf[ipos + 1]
                v = _i(buf, ipos + 2)[0]
                ctag = 'ZERO' if v == 0 else ('NEG_ONE' if v == -1 else ('NEG_CONST' if v < 0 else 'POS_CONST'))
                e = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), ctag)
                cur_regs[a] = cur_regs[a + 1] = e
            elif op == 0x18:
                a = buf[ipos + 1]
                v = struct.unpack_from('<q', buf, ipos + 2)[0]
                ctag = 'ZERO' if v == 0 else ('NEG_ONE' if v == -1 else ('NEG_CONST' if v < 0 else 'POS_CONST'))
                e = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), ctag)
                cur_regs[a] = cur_regs[a + 1] = e
            elif op in (0x1A, 0x1B, 0x1C, 0xFE, 0xFF):
                cur_regs[buf[ipos + 1]] = (frozenset({'CONST'}), 'POS_CONST')
            elif op in (0x20, 0x21):
                cur_regs[buf[ipos + 1] & 0xF] = (frozenset({'COMPUTED'}), None)
            elif op == 0x22:
                cur_regs[buf[ipos + 1]] = (frozenset({'NEW'}), None)
            elif op == 0x23:
                cur_regs[buf[ipos + 1] & 0xF] = (frozenset({'NEW'}), 'NEW_ARR')
            elif op in (0x24, 0x25):
                last_res = (frozenset({'NEW'}), 'NEW_ARR')
            elif 0x44 <= op <= 0x4A:
                a = buf[ipos + 1]
                arr_it = get_r(buf[ipos + 2])
                idx_it = get_r(buf[ipos + 3])
                acat = {
                    0x44: 'I32', 0x45: 'W64', 0x46: 'REF',
                    0x47: 'BZ', 0x48: 'BZ', 0x49: 'C', 0x4A: 'S',
                }[op]
                if record_out is not None:
                    record_out['array_ops'].append(('aget', acat, arr_it[0], idx_it[0], None))
                e = (frozenset({'ARRAY_ELEM'}), None)
                cur_regs[a] = e
                if op == 0x45:
                    cur_regs[a + 1] = e
            elif 0x4B <= op <= 0x51:
                val_it = get_r(buf[ipos + 1])
                arr_it = get_r(buf[ipos + 2])
                idx_it = get_r(buf[ipos + 3])
                acat = {
                    0x4B: 'I32', 0x4C: 'W64', 0x4D: 'REF',
                    0x4E: 'BZ', 0x4F: 'BZ', 0x50: 'C', 0x51: 'S',
                }[op]
                if arr_it[1] != 'NEW_ARR':
                    ev_for_scope = ('aput', acat)
                    if record_out is not None:
                        record_out['array_ops'].append(('aput', acat, arr_it[0], idx_it[0], val_it[0]))
                elif not (idx_it[0] <= _CONST_ONLY_PROV):
                    # Non-constant index write onto a local NEW_ARR is a real dynamic array store, not literal init
                    ev_for_scope = ('aput', acat)
                    if record_out is not None:
                        record_out['array_ops'].append(('aput', acat, arr_it[0], idx_it[0], val_it[0]))
            elif 0x52 <= op <= 0x5F:
                a = buf[ipos + 1] & 0xF
                df_p = dex.get_field(_H(buf, ipos + 2)[0])
                fo_d = df_p.cls.fullname
                fo_i = fo_d[1:-1] if fo_d.startswith('L') else fo_d
                if op <= 0x58:
                    e = (frozenset({'IFIELD'}), None)
                    cur_regs[a] = e
                    if op == 0x53:
                        cur_regs[a + 1] = e
                else:
                    ev_for_scope = ('fput', 'iput', fo_i, df_p.name, df_p.type.descriptor)
            elif 0x60 <= op <= 0x6D:
                a = buf[ipos + 1]
                df_s = dex.get_field(_H(buf, ipos + 2)[0])
                fo_sd = df_s.cls.fullname
                fo_si = fo_sd[1:-1] if fo_sd.startswith('L') else fo_sd
                if op <= 0x66:
                    p = frozenset({'SFIELD'})
                    if (
                        op == 0x62
                        and (fo_si in BOX_TYPES or fo_si == 'java/lang/Void')
                        and df_s.name == 'TYPE'
                        and df_s.type.descriptor == 'Ljava/lang/Class;'
                    ):
                        p = frozenset({'CONST'})
                    e = (p, None)
                    cur_regs[a] = e
                    if op == 0x61:
                        cur_regs[a + 1] = e
                else:
                    ev_for_scope = ('fput', 'sput', fo_si, df_s.name, df_s.type.descriptor)
            elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                dm_c = dex.get_method(_H(buf, ipos + 2)[0])
                owner_desc = dm_c.cls.fullname
                owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
                pr = dm_c.prototype
                p_types = tuple(p.descriptor for p in pr.parameters_type)
                p_str = ''.join(p_types)
                r_str = dex.get_type(pr.return_type_idx).descriptor
                call_desc = f'({p_str}){r_str}'
                ikind = {
                    0x6E: 'virtual', 0x74: 'virtual',
                    0x6F: 'super',   0x75: 'super',
                    0x70: 'direct',  0x76: 'direct',
                    0x71: 'static',  0x77: 'static',
                    0x72: 'interface', 0x78: 'interface',
                }[op]
                if op <= 0x72:
                    argc = (buf[ipos + 1] >> 4) & 0xF
                    g = buf[ipos + 1] & 0xF
                    w = _H(buf, ipos + 4)[0]
                    arg_regs = [w & 0xF, (w >> 4) & 0xF, (w >> 8) & 0xF, (w >> 12) & 0xF, g][:argc]
                else:
                    argc = buf[ipos + 1]
                    c0 = _H(buf, ipos + 4)[0]
                    arg_regs = list(range(c0, c0 + argc))
                # Any array register passed to a call escapes and is no longer a local literal init
                for ar in arg_regs:
                    old_ar = cur_regs.get(ar)
                    if old_ar and old_ar[1] == 'NEW_ARR':
                        cur_regs[ar] = (old_ar[0], None)
                pos_r = 0
                if ikind != 'static':
                    recv_p = get_r(arg_regs[0])[0] if arg_regs else frozenset({'COMPUTED'})
                    pos_r = 1
                else:
                    recv_p = None
                arg_ps = []
                for pd in p_types:
                    arg_ps.append(get_r(arg_regs[pos_r])[0] if pos_r < len(arg_regs) else frozenset({'COMPUTED'}))
                    pos_r += 2 if pd in ('J', 'D') else 1
                if is_boxing(owner_int, dm_c.name, call_desc) or (
                    owner_int in _UNBOX_NUMBER_OWNERS and (dm_c.name, call_desc) in _UNBOX_NUMBER_METHODS
                ):
                    if ikind != 'static':
                        rp = recv_p
                    elif arg_ps and arg_ps[0]:
                        rp = frozenset((arg_ps[0] - {'NULL_ZERO'}) or {'CONST'})
                    else:
                        rp = frozenset({'CALL_RET'})
                elif (owner_int, dm_c.name, call_desc) == (
                    'java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'
                ) and arg_ps:
                    rp = arg_ps[0]
                elif (owner_int, dm_c.name, call_desc) == (
                    'java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'
                ):
                    rp = frozenset({'COMPUTED'})
                elif dm_c.name.startswith('access$') or (owner_int, dm_c.name, call_desc) in synth_methods:
                    rp = frozenset({'CALL_RET', 'IFIELD', 'SFIELD'})
                else:
                    rp = frozenset({'CALL_RET'})
                last_res = (rp, None)
                is_this_obj_init = (
                    this_reg >= 0
                    and op in (0x70, 0x76)
                    and owner_int == 'java/lang/Object'
                    and dm_c.name == '<init>'
                    and p_str == ''
                    and r_str == 'V'
                    and arg_regs
                    and arg_regs[0] == this_reg
                )
                if not is_this_obj_init:
                    ev_for_scope = ('call', ikind, owner_int, dm_c.name, call_desc)
                    if record_out is not None:
                        record_out['calls'].append((ikind, owner_int, dm_c.name, call_desc))
            elif 0x7B <= op <= 0x8F:
                a = buf[ipos + 1] & 0xF
                b = (buf[ipos + 1] >> 4) & 0xF
                sb_it = get_r(b)
                if op <= 0x80:
                    uop = {0x7B: 'I_NEG', 0x7C: 'I_NOT', 0x7D: 'L_NEG', 0x7E: 'L_NOT', 0x7F: 'F_NEG', 0x80: 'D_NEG'}[op]
                    if record_out is not None:
                        ca = _canon_arith(uop, sb_it[0], lhs_tag=sb_it[1])
                        if ca is not None:
                            record_out['arith_ops'].append(ca)
                    e = _folded_entry(sb_it[1]) if _is_foldable_const(sb_it[0], sb_it[1]) else (frozenset({'COMPUTED'}), None)
                else:
                    e = (sb_it[0], sb_it[1] if _is_foldable_const(sb_it[0], sb_it[1]) else None)
                cur_regs[a] = e
                if op in (0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B):
                    cur_regs[a + 1] = e
            elif (0x90 <= op <= 0xAF) or (0xB0 <= op <= 0xCF):
                if op <= 0xAF:
                    a, b, c = buf[ipos + 1], buf[ipos + 2], buf[ipos + 3]
                    op_nm = _DEX_BIN_TABLE[op - 0x90]
                else:
                    a = buf[ipos + 1] & 0xF
                    b = a
                    c = (buf[ipos + 1] >> 4) & 0xF
                    op_nm = _DEX_BIN_TABLE[op - 0xB0]
                lb_it, rc_it = get_r(b), get_r(c)
                if op_nm == 'I_XOR' and (rc_it[1] == 'POS_ONE' or lb_it[1] == 'POS_ONE'):
                    other_p = lb_it[0] if rc_it[1] == 'POS_ONE' else rc_it[0]
                    cur_regs[a] = (other_p, None)
                    if record_out is not None:
                        record_out['xor1_ops'].append(('I_XOR', other_p, frozenset({'CONST'})))
                else:
                    if record_out is not None:
                        ca = _canon_arith(op_nm, lb_it[0], rc_it[0], lb_it[1], rc_it[1])
                        if ca is not None:
                            record_out['arith_ops'].append(ca)
                    e = (
                        _folded_entry(lb_it[1], rc_it[1])
                        if (_is_foldable_const(lb_it[0], lb_it[1]) and _is_foldable_const(rc_it[0], rc_it[1]))
                        else (frozenset({'COMPUTED'}), None)
                    )
                    cur_regs[a] = e
                    if op_nm.startswith(('L_', 'D_')):
                        cur_regs[a + 1] = e
            elif 0x2D <= op <= 0x31:
                a, b, c = buf[ipos + 1], buf[ipos + 2], buf[ipos + 3]
                d_cmp_regs[a] = get_r(b)[0] | get_r(c)[0]
                cur_regs[a] = (frozenset({'COMPUTED'}), None)
            elif (0xD0 <= op <= 0xD7) or (0xD8 <= op <= 0xE2):
                if op <= 0xD7:
                    a = buf[ipos + 1] & 0xF
                    b = (buf[ipos + 1] >> 4) & 0xF
                    lit = _h(buf, ipos + 2)[0]
                    op_nm = _DEX_LIT16_OPS[op]
                else:
                    a = buf[ipos + 1]
                    b = buf[ipos + 2]
                    lit = _b(buf, ipos + 3)[0]
                    op_nm = _DEX_LIT8_OPS[op]
                lb_it = get_r(b)
                lit_p = frozenset({'NULL_ZERO' if lit == 0 else 'CONST'})
                lit_tag = 'ZERO' if lit == 0 else ('NEG_ONE' if lit == -1 else ('NEG_CONST' if lit < 0 else 'POS_CONST'))
                if op_nm == 'I_XOR' and lit == 1:
                    # Dalvik boolean negation `!z` (`xor-int/lit8 vA, vB, 1`) compiles to branch diamond in javac
                    cur_regs[a] = (lb_it[0], None)
                    if record_out is not None:
                        record_out['xor1_ops'].append(('I_XOR', lb_it[0], frozenset({'CONST'})))
                else:
                    if record_out is not None:
                        if op_nm == 'I_RSUB':
                            ca = _canon_arith('I_NEG', lb_it[0], lhs_tag=lb_it[1]) if lit == 0 else _canon_arith('I_SUB', lit_p, lb_it[0], lit_tag, lb_it[1])
                        elif op_nm == 'I_ADD' and lit == 0:
                            ca = None
                        else:
                            ca = _canon_arith(op_nm, lb_it[0], lit_p, lb_it[1], lit_tag)
                        if ca is not None:
                            record_out['arith_ops'].append(ca)
                    cur_regs[a] = (
                        lb_it
                        if (op_nm == 'I_ADD' and lit == 0)
                        else (_folded_entry(lb_it[1], lit_tag) if _is_foldable_const(lb_it[0], lb_it[1]) else (frozenset({'COMPUTED'}), None))
                    )
            else:
                last_res = (None, None)

            if record_out is not None and ev_for_scope is not None:
                if locks:
                    record_out['locked_events'].append(ev_for_scope)
                for ts, te, h_pairs in tries_list:
                    if ts <= u < te:
                        for tdesc, h_addr in h_pairs:
                            if tdesc is not None:
                                record_out['try_events'][tdesc].append(ev_for_scope)
                            else:
                                if h_addr in explicit_throwable_catchalls:
                                    record_out['try_events']['Ljava/lang/Throwable;'].append(ev_for_scope)
                                elif h_addr in finally_catchalls:
                                    record_out['finally_events'].append(ev_for_scope)
                                for otd in catchall_rethrow_outer.get(h_addr, ()):
                                    record_out['try_events'][otd].append(ev_for_scope)

            if record_out is None and idx_in_b == len(b_ins) - 1:
                for jt in jtargets:
                    merge_into(find_block(jt), cur_regs, last_res, locks)
                if falls and nu < insns_size:
                    merge_into(find_block(nu), cur_regs, last_res, locks)

    while work:
        bi = work.popleft()
        in_work.discard(bi)
        sim_dex_block(bi, record_out=None)

    out = {
        'mflags': mflags,
        'has_switch_loop': has_switch_loop,
        'arith_ops': [],
        'xor1_ops': [],
        'array_ops': [],
        'returns': [],
        'monitor_enters': list(init_locks),
        'monitor_underflow': False,
        'locked_events': [],
        'try_events': collections.defaultdict(list),
        'finally_events': [],
        'has_finally_catchall': bool(finally_catchalls),
        'explicit_catch_types': set(),
        'calls': [],
    }
    for _, _, h_pairs in tries_list:
        for tdesc, h_addr in h_pairs:
            if tdesc is not None:
                out['explicit_catch_types'].add(tdesc)
            elif h_addr in explicit_throwable_catchalls:
                out['explicit_catch_types'].add('Ljava/lang/Throwable;')
    for bi in sorted(in_states):
        sim_dex_block(bi, record_out=out)
    out['try_events'] = dict(out['try_events'])
    return out


def compare_expr_and_scopes(model: dict, out_dir: Path, classpath: str = None):
    """Run equivalence gates 11-15 across all compiled .class files in out_dir."""
    from dadguard.decompiler import enums, util
    from droidasc.asc_client import platform_api

    plat = platform_api.get()
    cp_lookup = _ClasspathLookup(classpath)
    cls_records = model['cls_records']
    bin_name_of = model['bin_name_of']
    dex_desc_of_bin = model['dex_desc_of_bin']
    supers_of = model['supers_of']

    compiled_classes = {}
    anon_compiled = {}
    for cf in sorted(out_dir.rglob('*.class')):
        info = parse_class_expr_and_scopes(cf.read_bytes())
        if info is None:
            continue
        bname = info['this']
        if bname in dex_desc_of_bin:
            compiled_classes[bname] = info
        else:
            anon_compiled[bname] = info

    def unmap_bin(bname: str) -> str:
        if bname.startswith('['):
            return unmap_desc(bname)
        d = dex_desc_of_bin.get(bname)
        if d is not None:
            return d[1:-1]
        if bname in anon_compiled:
            return '@anon:' + bname
        return bname

    def unmap_desc(desc_str: str) -> str:
        return _DESC_CLASS_RE.sub(
            lambda m: dex_desc_of_bin.get(
                m.group(1),
                f'L@anon:{m.group(1)};' if m.group(1) in anon_compiled else m.group(0),
            ),
            desc_str,
        )

    hier_cache = {}
    anc_cache = {}
    fdecl_cache = {}
    fres_cache = {}

    def get_hierarchy(d_str: str):
        if d_str in hier_cache:
            return hier_cache[d_str]
        res = (None, ())
        if d_str.startswith('L@anon:') and d_str.endswith(';'):
            ainfo = anon_compiled.get(d_str[7:-1])
            if ainfo:
                sup_d = f"L{unmap_bin(ainfo['super'])};" if ainfo['super'] else None
                itf_ds = tuple(f'L{unmap_bin(i)};' for i in ainfo['interfaces'])
                res = (sup_d, itf_ds)
        elif d_str in supers_of and d_str in cls_records:
            sups = supers_of[d_str]
            _, _, cd, _ = cls_records[d_str]
            has_sup = cd.superclass_idx != 0xFFFFFFFF
            sup_d = sups[0] if (has_sup and sups) else None
            itf_ds = sups[1:] if has_sup else sups
            res = (sup_d, itf_ds)
        else:
            cph = cp_lookup.get(d_str)
            if cph is not None:
                res = (cph[0], cph[1])
            else:
                pcls = plat.cls(d_str)
                if pcls is not None:
                    res = (pcls[1], pcls[2])
                elif d_str != 'Ljava/lang/Object;' and d_str.startswith('L'):
                    res = ('Ljava/lang/Object;', ())
        hier_cache[d_str] = res
        return res

    def ancestors(d_str: str):
        if d_str in anc_cache:
            return anc_cache[d_str]
        seen = {d_str}
        q = [d_str]
        while q:
            cur = q.pop()
            if cur == 'Ljava/lang/Object;' or not cur:
                continue
            sup, itfs = get_hierarchy(cur)
            for nxt in ([sup] if sup else []) + list(itfs):
                if nxt and nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        seen.add('Ljava/lang/Object;')
        res = frozenset(seen)
        anc_cache[d_str] = res
        return res

    def is_sub_desc(sub: str, sup: str) -> bool:
        if sub == sup:
            return True
        if sup in ('Ljava/lang/Object;', 'Ljava/io/Serializable;', 'Ljava/lang/Cloneable;') and sub.startswith('['):
            return True
        if sub.startswith('[') and sup.startswith('['):
            return is_sub_desc(sub[1:], sup[1:])
        if not (sub.startswith('L') and sup.startswith('L')):
            return False
        return sup in ancestors(sub)

    def same_hierarchy(oa: str, ob: str) -> bool:
        if oa == ob:
            return True
        da = oa if oa.startswith('[') else f'L{oa};'
        db = ob if ob.startswith('[') else f'L{ob};'
        return is_sub_desc(da, db) or is_sub_desc(db, da)

    def is_enum_owner(oi: str) -> bool:
        d = f'L{oi};'
        if d in cls_records and (cls_records[d][3] & 0x4000):
            return True
        return oi == 'java/lang/Enum' or 'Ljava/lang/Enum;' in ancestors(d)

    def get_decl_fields(d_str: str):
        if d_str in fdecl_cache:
            return fdecl_cache[d_str]
        res = ()
        if d_str in cls_records:
            dx, _, cd, _ = cls_records[d_str]
            out_f = []
            for f in cd.fields:
                fd = f.type.descriptor
                al = util.field_alias(d_str, f.name, fd)
                out_f.append((util.field_name(al), f.name, fd, f.access_flags))
            res = tuple(out_f)
        else:
            cph = cp_lookup.get(d_str)
            if cph is not None and len(cph) >= 4:
                res = tuple((fn, fn, fd, fl) for fn, fd, fl in cph[3])
        fdecl_cache[d_str] = res
        return res

    def resolve_field(oi: str, fn: str, fd: str, is_cls_side: bool):
        key = (oi, fn, fd, is_cls_side)
        if key in fres_cache:
            return fres_cache[key]
        start_d = oi if oi.startswith('[') else f'L{oi};'
        seen = set()

        def _walk(cur):
            if not cur or cur in seen:
                return None
            seen.add(cur)
            for shown_n, raw_n, f_d, fl in get_decl_fields(cur):
                if (shown_n if is_cls_side else raw_n) == fn and f_d == fd:
                    return (cur, shown_n, fl)
            sup, itfs = get_hierarchy(cur)
            for itf in itfs:
                r = _walk(itf)
                if r is not None:
                    return r
            return _walk(sup) if sup else None

        ans = _walk(start_d)
        if ans is None:
            ans = (start_d, fn if is_cls_side else util.field_name(fn), 0)
        fres_cache[key] = ans
        return ans

    stats = collections.Counter()
    sugar = collections.Counter()
    arith_shifts = []
    array_shifts = []
    return_shifts = []
    monitor_shifts = []
    try_shifts = []

    try:
        prev_dex = None
        for bin_name, cinfo in sorted(compiled_classes.items()):
            desc = dex_desc_of_bin.get(bin_name)
            if desc is None or desc not in cls_records:
                continue
            dex, cons, cdef, cdef_flags = cls_records[desc]
            if dex is not prev_dex:
                prev_dex = dex
                enums._tables.clear()
            util.set_constructions(cons)
            is_enum = bool(cdef_flags & 0x4000) and supers_of.get(desc, (None,))[0] == 'Ljava/lang/Enum;'
            static_twins, inst_twins = enums._twins_of(desc)

            dex_methods_by_key = {}
            dex_synth_methods = set()
            for m in cdef.methods:
                if not m._code_off:
                    continue
                pr = dex.get_prototype(m.proto_idx)
                p_str = ''.join(p.descriptor for p in pr.parameters_type)
                r_str = dex.get_type(pr.return_type_idx).descriptor
                raw_d = f'({p_str}){r_str}'
                if m.access_flags & 0x1000:
                    dex_synth_methods.add((desc[1:-1], m.name, raw_d))
                mn = m.name
                if mn in ('<init>', '<clinit>'):
                    cm_k = mn
                else:
                    sh = util.java_name(mn)
                    if m.access_flags & 0x8:
                        cm_k = static_twins.get((mn, raw_d)) or enums.static_name(desc, mn, raw_d) or sh
                    else:
                        cm_k = inst_twins.get((mn, raw_d)) or enums.inherited_instance_twin_name(desc, mn, raw_d) or sh
                dex_methods_by_key[(cm_k, raw_d)] = m
                if is_enum and mn == '<init>':
                    ps = enums._parameter_types(raw_d)
                    st = [p for idx_p, p in enumerate(ps) if idx_p not in (0, 1)]
                    dex_methods_by_key.setdefault(('<init>', f"(Ljava/lang/String;I{''.join(st)})V"), m)

            top_dex_prefix = desc[1:-1].split('$', 1)[0] + '$'
            asc_static_bin = f'{bin_name}$AscStatic'

            for (cmname, cmdesc), cm_scan in cinfo['methods'].items():
                if cm_scan['mflags'] & 0x1000:
                    continue
                if is_enum and cmname in ('<clinit>', 'values', 'valueOf'):
                    continue
                unmapped_cmdesc = unmap_desc(cmdesc)
                dm = dex_methods_by_key.get((cmname, unmapped_cmdesc))
                if dm is None:
                    continue
                dm_scan = scan_dex_method_expr_and_scopes(dex, dm, synth_methods=dex_synth_methods)
                if dm_scan is None:
                    continue

                stats['compared_methods'] += 1
                has_dispatch = dm_scan['has_switch_loop'] or cm_scan['has_switch_loop']

                # Parameter provenance remapping for rebuilt enum constructors
                dm_pr = dex.get_prototype(dm.proto_idx)
                dm_ps = tuple(p.descriptor for p in dm_pr.parameters_type)
                cm_ps, cm_ret = split_params(unmapped_cmdesc)
                dm_raw_desc = f"({''.join(dm_ps)}){dex.get_type(dm_pr.return_type_idx).descriptor}"
                enum_param_map = None
                if is_enum and cmname == '<init>' and unmapped_cmdesc != dm_raw_desc:
                    if len(cm_ps) == len(dm_ps) + 2:
                        enum_param_map = {i: i + 2 for i in range(len(dm_ps))}
                    elif (
                        len(cm_ps) == len(dm_ps)
                        and len(dm_ps) >= 2
                        and dm_ps[:2] == ('I', 'Ljava/lang/String;')
                        and cm_ps[:2] == ('Ljava/lang/String;', 'I')
                    ):
                        enum_param_map = {0: 1, 1: 0}
                is_inner_ctor = cmname == '<init>' and (model['owners'].get(desc) is not None or '$' in desc)

                def shift_d_p(pset):
                    if not pset or not enum_param_map:
                        return pset
                    return frozenset(
                        ('PARAM', enum_param_map.get(a[1], a[1])) if (isinstance(a, tuple) and a[0] == 'PARAM') else a
                        for a in pset
                    )

                def prov_compatible(pd_set, pc_set, is_ref: bool = False, slot_desc: str = '') -> bool:
                    if not pd_set or not pc_set:
                        return True
                    ed = set(pd_set)
                    ec = set(pc_set)
                    if 'SFIELD' in ed:
                        ed.update(('CONST', 'NULL_ZERO', 'COMPUTED'))
                    if not is_ref:
                        if 'NULL_ZERO' in ed and 'CONST' in ed:
                            ed.add('COMPUTED')
                        if 'NULL_ZERO' in ec and 'CONST' in ec:
                            ec.add('COMPUTED')
                    else:
                        if is_inner_ctor:
                            if ('PARAM', 0) in ed or 'IFIELD' in ed:
                                ed.update((('PARAM', 0), 'IFIELD'))
                            if ('PARAM', 0) in ec or 'IFIELD' in ec:
                                ec.update((('PARAM', 0), 'IFIELD'))
                        has_sb = any(is_string_builder(o, n) for _, o, n, _ in dm_scan['calls'])
                        if has_sb and 'CALL_RET' in ed and slot_desc in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;', 'Ljava/lang/Object;'):
                            ed.add('CONST')
                    return bool(ed & ec)

                # Handle $AscStatic.<clinit> delegation for interface initializers
                eff_c = cm_scan
                if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                    as_sc = anon_compiled[asc_static_bin]['methods'].get(('<clinit>', '()V'))
                    if as_sc is not None:
                        eff_c = as_sc

                # Method-level sugar indicators (String switch, Enum switch, try-with-resources, enhanced-for array)
                c_has_str_sw = any(cn == 'hashCode' and cd == '()I' and co == 'java/lang/String' for _, co, cn, cd in eff_c['calls']) and any(
                    cn == 'equals' and cd == '(Ljava/lang/Object;)Z' for _, _, cn, cd in eff_c['calls']
                )
                d_has_str_sw = any(dn == 'hashCode' and dd == '()I' and do == 'java/lang/String' for _, do, dn, dd in dm_scan['calls'])
                has_str_switch = c_has_str_sw and not d_has_str_sw
                has_twr = any(cn == 'addSuppressed' and co == 'java/lang/Throwable' for _, co, cn, _ in eff_c['calls']) or any(
                    dn == 'closeFinally' for _, _, dn, _ in dm_scan['calls']
                )
                has_inlined_anon = any(
                    dn == '<init>'
                    and _is_inlined_dex_anon_cls(do, top_dex_prefix, dex, cls_records, bin_name_of, compiled_classes, model['owners'])
                    for _, do, dn, _ in dm_scan['calls']
                ) or any(b_own == 'java/lang/invoke/LambdaMetafactory' for b_own, _, _ in eff_c['indys']) or any(
                    cn == '<init>' and co in anon_compiled for _, co, cn, _ in eff_c['calls']
                )

                # ---------------- GATE 13: RETURN PROVENANCE ----------------
                d_rets = [(rc, shift_d_p(rp)) for rc, rp, _ in dm_scan['returns']]
                c_rets = [(rc, rp) for rc, rp, _ in eff_c['returns']]
                if d_rets and c_rets and not has_dispatch:
                    stats['return_compared_methods'] += 1
                    d_rcats = {rc for rc, _ in d_rets}
                    c_rcats = {rc for rc, _ in c_rets}
                    if d_rcats != c_rcats:
                        return_shifts.append((bin_name, cmname, cmdesc, ('return_kind_shift', sorted(d_rcats), sorted(c_rcats))))
                    elif 'V' not in d_rcats:
                        is_ref_ret = 'REF' in d_rcats
                        d_runion = frozenset().union(*(rp for _, rp in d_rets if rp))
                        c_runion = frozenset().union(*(rp for _, rp in c_rets if rp))
                        if d_runion and c_runion:
                            if is_ref_ret and c_runion == frozenset({'NULL_ZERO'}) and d_runion != frozenset({'NULL_ZERO'}):
                                return_shifts.append(
                                    (bin_name, cmname, cmdesc, ('collapsed_return_to_null', _fmt_prov(d_runion), _fmt_prov(c_runion)))
                                )
                            elif not prov_compatible(d_runion, c_runion, is_ref=is_ref_ret, slot_desc=cm_ret):
                                # Primitive boolean return: 2-arm `true / false` ({'CONST', 'NULL_ZERO'}) vs boolean expr provenance
                                if not (
                                    not is_ref_ret
                                    and cm_ret == 'Z'
                                    and (c_runion == _CONST_ONLY_PROV or d_runion == _CONST_ONLY_PROV)
                                ):
                                    return_shifts.append(
                                        (bin_name, cmname, cmdesc, ('disjoint_return', _fmt_prov(d_runion), _fmt_prov(c_runion)))
                                    )

                if has_dispatch or has_inlined_anon:
                    # Skip intra-method flat expression/scope multisets when anon/lambda bodies or state-machine dispatch alter local blocks
                    continue

                # ---------------- GATE 11: ARITHMETIC & BITWISE EXPRESSIONS ----------------
                if not has_str_switch:
                    stats['arith_compared_methods'] += 1
                    d_arith = [(opn, shift_d_p(lp), shift_d_p(rp)) for opn, lp, rp in dm_scan['arith_ops']]
                    c_arith = list(eff_c['arith_ops'])
                    # Re-attach DEX `xor-int/lit8 1` when javac also emitted an explicit `I_XOR` (i.e. `int ^ 1` rather than `!bool`)
                    c_ixor_cnt = sum(1 for opn, _, _ in c_arith if opn == 'I_XOR')
                    d_ixor_cnt = sum(1 for opn, _, _ in d_arith if opn == 'I_XOR')
                    if c_ixor_cnt > d_ixor_cnt and dm_scan['xor1_ops']:
                        need_x = c_ixor_cnt - d_ixor_cnt
                        for opn, lp, rp in dm_scan['xor1_ops'][:need_x]:
                            d_arith.append((opn, shift_d_p(lp), shift_d_p(rp)))

                    d_op_counts = collections.Counter(x[0] for x in d_arith)
                    c_op_counts = collections.Counter(x[0] for x in c_arith)
                    if d_op_counts != c_op_counts:
                        # Only flag operator shifts (both sides have arithmetic ops that mutated, or non-trivial op disappeared/appeared);
                        # exclude finally/shared-tail multiplicity when identical operator sets match (`set(d) == set(c)`).
                        if set(d_op_counts) != set(c_op_counts):
                            arith_shifts.append(
                                (bin_name, cmname, cmdesc, ('op_set_shift', dict(d_op_counts), dict(c_op_counts)))
                            )
                    else:
                        def _bipartite_mismatch(d_items, c_items, ok_fn):
                            n_d, n_c = len(d_items), len(c_items)
                            adj = [[j for j in range(n_c) if ok_fn(d_items[i], c_items[j])] for i in range(n_d)]
                            match_c = [-1] * n_c

                            def _aug(u, vis):
                                for v in adj[u]:
                                    if vis[v]:
                                        continue
                                    vis[v] = True
                                    if match_c[v] == -1 or _aug(match_c[v], vis):
                                        match_c[v] = u
                                        return True
                                return False

                            for u in range(n_d):
                                if not _aug(u, [False] * n_c):
                                    uc_idx = next((k for k in range(n_c) if match_c[k] == -1), 0)
                                    return (d_items[u], c_items[uc_idx])
                            return None

                        # Verify operand provenance compatibility (directional on SUB, DIV, REM, SHL, SHR, USHR!)
                        by_op_d = collections.defaultdict(list)
                        by_op_c = collections.defaultdict(list)
                        for opn, lp, rp in d_arith:
                            by_op_d[opn].append((lp, rp))
                        for opn, lp, rp in c_arith:
                            by_op_c[opn].append((lp, rp))
                        for opn, d_list in by_op_d.items():
                            c_list = by_op_c[opn]
                            if opn in _UNARY_OPS:
                                mis = _bipartite_mismatch(d_list, c_list, lambda d, c: prov_compatible(d[0], c[0]))
                            elif opn in _NON_COMM_OPS:
                                mis = _bipartite_mismatch(
                                    d_list, c_list, lambda d, c: prov_compatible(d[0], c[0]) and prov_compatible(d[1], c[1])
                                )
                            else:
                                mis = _bipartite_mismatch(
                                    d_list,
                                    c_list,
                                    lambda d, c: (prov_compatible(d[0], c[0]) and prov_compatible(d[1], c[1]))
                                    or (prov_compatible(d[0], c[1]) and prov_compatible(d[1], c[0])),
                                )
                            if mis is not None:
                                unmatched_d, uc_first = mis
                                arith_shifts.append(
                                    (
                                        bin_name,
                                        cmname,
                                        cmdesc,
                                        (
                                            'operand_prov_shift',
                                            opn,
                                            [_fmt_prov(unmatched_d[0]), _fmt_prov(unmatched_d[1])],
                                            [_fmt_prov(uc_first[0]), _fmt_prov(uc_first[1])],
                                        ),
                                    )
                                )
                                break

                # ---------------- GATE 12: ARRAY ELEMENT READS & WRITES ----------------
                stats['array_compared_methods'] += 1
                d_arr = [
                    (ak, ac, shift_d_p(ap), shift_d_p(ip), shift_d_p(vp))
                    for ak, ac, ap, ip, vp in dm_scan['array_ops']
                ]
                c_arr = list(eff_c['array_ops'])
                # Filter enum `$SwitchMap` synthetic int[] table read (`sget $SwitchMap; iaload`)
                has_enum_sw = any(
                    cn == 'ordinal' and cd == '()I' and is_enum_owner(unmap_bin(co))
                    for _, co, cn, cd in eff_c['calls']
                )
                d_arr_cats = {(ak, ac) for ak, ac, _, _, _ in d_arr}
                c_arr_cats = {(ak, ac) for ak, ac, _, _, _ in c_arr}
                if has_enum_sw:
                    d_arr_cats.discard(('aget', 'I32'))
                    c_arr_cats.discard(('aget', 'I32'))
                if d_arr_cats != c_arr_cats:
                    array_shifts.append(
                        (bin_name, cmname, cmdesc, ('array_op_cat_shift', sorted(d_arr_cats), sorted(c_arr_cats)))
                    )
                else:
                    def _bipartite_arr(d_items, c_items, is_aget: bool, is_ref_e: bool):
                        n_d, n_c = len(d_items), len(c_items)
                        adj = [
                            [
                                j
                                for j in range(n_c)
                                if prov_compatible(d_items[i][0], c_items[j][0], is_ref=True)
                                and prov_compatible(d_items[i][1], c_items[j][1], is_ref=False)
                                and (True if is_aget else prov_compatible(d_items[i][2], c_items[j][2], is_ref=is_ref_e))
                            ]
                            for i in range(n_d)
                        ]
                        match_c = [-1] * n_c

                        def _aug_a(u, vis):
                            for v in adj[u]:
                                if vis[v]:
                                    continue
                                vis[v] = True
                                if match_c[v] == -1 or _aug_a(match_c[v], vis):
                                    match_c[v] = u
                                    return True
                            return False

                        for u in range(n_d):
                            if not _aug_a(u, [False] * n_c):
                                uc_idx = next((k for k in range(n_c) if match_c[k] == -1), 0)
                                return (d_items[u], c_items[uc_idx])
                        return None

                    for key_ac in sorted(d_arr_cats):
                        d_sub = [(ap, ip, vp) for ak, ac, ap, ip, vp in d_arr if (ak, ac) == key_ac]
                        c_sub = [(ap, ip, vp) for ak, ac, ap, ip, vp in c_arr if (ak, ac) == key_ac]
                        if len(d_sub) == len(c_sub):
                            bad_pair = _bipartite_arr(d_sub, c_sub, key_ac[0] == 'aget', key_ac[1] == 'REF')
                            if bad_pair is not None:
                                (dap, dip, dvp), (cap, cip, cvp) = bad_pair
                                array_shifts.append(
                                    (
                                        bin_name,
                                        cmname,
                                        cmdesc,
                                        (
                                            'array_prov_shift',
                                            key_ac,
                                            [_fmt_prov(dap), _fmt_prov(dip), _fmt_prov(dvp)],
                                            [_fmt_prov(cap), _fmt_prov(cip), _fmt_prov(cvp)],
                                        ),
                                    )
                                )
                                break

                # Normalize scope events for Gates 14 (monitor) & 15 (try)
                has_sb_d = any(is_string_builder(do, dn) for _, do, dn, _ in dm_scan['calls'])
                has_sb_c = any(b_own == 'java/lang/invoke/StringConcatFactory' for b_own, _, _ in eff_c['indys']) or any(
                    is_string_builder(unmap_bin(co), cn) for _, co, cn, _ in eff_c['calls']
                )

                def norm_scope_ev(ev, is_cls_side: bool):
                    tag = ev[0]
                    if tag == 'athrow':
                        return ('athrow',)
                    if tag == 'aput':
                        return ('aput', ev[1])
                    if tag == 'fput':
                        _, fk, o, fn, fd = ev
                        uo = unmap_bin(o) if is_cls_side else o
                        ufd = unmap_desc(fd) if is_cls_side else fd
                        if uo.startswith('@anon:'):
                            return None
                        decl_d, shown_fn, rfl = resolve_field(uo, fn, ufd, is_cls_side)
                        if rfl & 0x1000:
                            return None
                        return ('fput', fk, decl_d, shown_fn)
                    _, ck, o, n, d = ev
                    uo = unmap_bin(o) if is_cls_side else o
                    ud = unmap_desc(d) if is_cls_side else d
                    if is_boxing(uo, n, ud):
                        return None
                    if (uo, n, ud) in (
                        ('java/lang/Long', 'compare', '(JJ)I'),
                        ('java/lang/Float', 'compare', '(FF)I'),
                        ('java/lang/Double', 'compare', '(DD)I'),
                        ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'),
                        ('java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'),
                        ('java/lang/Class', 'getName', '()Ljava/lang/String;'),
                        ('java/lang/Class', 'forName', '(Ljava/lang/String;)Ljava/lang/Class;'),
                        ('java/lang/Throwable', 'addSuppressed', '(Ljava/lang/Throwable;)V'),
                    ) or (n == 'getClass' and ud == '()Ljava/lang/Class;'):
                        return None
                    if (
                        n in ('asc_rethrow', 'closeFinally')
                        or (n == 'close' and ud == '()V' and has_twr)
                        or (uo.endswith('$AscThrows') and n == 'declared')
                        or (uo.endswith('$AscCmp') and n in ('cmpl', 'cmpg'))
                        or (uo.endswith('$AscClass') and n == 'of' and ud == '(Ljava/lang/String;)Ljava/lang/Class;')
                    ):
                        return None
                    if is_string_builder(uo, n) and (has_sb_c if not is_cls_side else has_sb_d):
                        return None
                    if (
                        is_cls_side
                        and has_sb_c
                        and (uo, n, ud) == ('java/lang/String', 'valueOf', '(Ljava/lang/Object;)Ljava/lang/String;')
                    ):
                        return None
                    if (
                        (n == 'ordinal' and ud == '()I' and is_enum_owner(uo))
                        or (n == 'values' and ud == f'()[L{uo};' and is_enum_owner(uo))
                        or (n == 'clone' and ud == '()Ljava/lang/Object;' and uo.startswith('[L') and uo.endswith(';') and is_enum_owner(uo[2:-1]))
                    ):
                        return None
                    jn = n if (is_cls_side or n in ('<init>', '<clinit>')) else util.java_name(n)
                    return ('call', jn == '<init>', ck == 'static', jn, len(split_params(ud)[0]))

                # ---------------- GATE 14: MONITOR PAIRING & CRITICAL-SECTION SCOPE ----------------
                d_mons = [shift_d_p(mp) for mp in dm_scan['monitor_enters']]
                c_mons = list(eff_c['monitor_enters'])
                if d_mons or c_mons or eff_c['monitor_underflow']:
                    stats['monitor_compared_methods'] += 1
                    c_unbal = any(ld != 0 for _, _, ld in eff_c['returns']) or eff_c['monitor_underflow']
                    d_unbal = any(ld != 0 for _, _, ld in dm_scan['returns']) or dm_scan['monitor_underflow']
                    if bool(d_mons) != bool(c_mons):
                        monitor_shifts.append(
                            (bin_name, cmname, cmdesc, ('monitor_presence_shift', len(d_mons), len(c_mons)))
                        )
                    elif c_unbal and not d_unbal:
                        monitor_shifts.append((bin_name, cmname, cmdesc, ('unbalanced_javac_monitor',)))
                    else:
                        d_m_union = frozenset().union(*d_mons) if d_mons else frozenset()
                        c_m_union = frozenset().union(*c_mons) if c_mons else frozenset()
                        if d_m_union and c_m_union and not prov_compatible(d_m_union, c_m_union, is_ref=True):
                            monitor_shifts.append(
                                (bin_name, cmname, cmdesc, ('monitor_lock_prov_shift', _fmt_prov(d_m_union), _fmt_prov(c_m_union)))
                            )
                        else:
                            d_levs = {
                                x
                                for e in dm_scan['locked_events']
                                for x in (norm_scope_ev(e, False),)
                                if x is not None and x != ('athrow',)
                            }
                            c_levs = {
                                x
                                for e in eff_c['locked_events']
                                for x in (norm_scope_ev(e, True),)
                                if x is not None and x != ('athrow',)
                            }
                            if d_levs != c_levs:
                                monitor_shifts.append(
                                    (
                                        bin_name,
                                        cmname,
                                        cmdesc,
                                        ('monitor_scope_shift', sorted(d_levs - c_levs), sorted(c_levs - d_levs)),
                                    )
                                )

                # ---------------- GATE 15: EXPLICIT TRY HANDLER TYPES & COVERED EVENTS ----------------
                has_asc_rethrow = any(cn == 'asc_rethrow' for _, _, cn, _ in eff_c['calls'])
                if not has_twr and not has_asc_rethrow:
                    d_ct_types = set(dm_scan['explicit_catch_types'])
                    c_ct_types = {unmap_desc(ct) for ct in eff_c['explicit_catch_types']}
                    use_fin_as_thr = (
                        'Ljava/lang/Throwable;' in c_ct_types
                        and 'Ljava/lang/Throwable;' not in d_ct_types
                        and dm_scan.get('has_finally_catchall', False)
                    )
                    if use_fin_as_thr:
                        d_ct_types.add('Ljava/lang/Throwable;')
                    if d_ct_types or c_ct_types:
                        stats['try_compared_methods'] += 1
                        # Match catch exception types up to hierarchy identity (unmapped DEX descriptors match 1-to-1)
                        types_ok = len(d_ct_types) == len(c_ct_types) and all(
                            any(dt == ct or same_hierarchy(dt[1:-1], ct[1:-1]) for ct in c_ct_types)
                            for dt in d_ct_types
                        ) and all(
                            any(dt == ct or same_hierarchy(dt[1:-1], ct[1:-1]) for dt in d_ct_types)
                            for ct in c_ct_types
                        )
                        if not types_ok:
                            try_shifts.append(
                                (bin_name, cmname, cmdesc, ('catch_types_shift', sorted(d_ct_types), sorted(c_ct_types)))
                            )
                        else:
                            d_tevs = {
                                x
                                for evs in dm_scan['try_events'].values()
                                for e in evs
                                for x in (norm_scope_ev(e, False),)
                                if x is not None
                            }
                            if use_fin_as_thr:
                                d_tevs.update(
                                    x for e in dm_scan.get('finally_events', ()) for x in (norm_scope_ev(e, False),) if x is not None
                                )
                            c_tevs = {
                                x
                                for evs in eff_c['try_events'].values()
                                for e in evs
                                for x in (norm_scope_ev(e, True),)
                                if x is not None
                            }
                            if d_tevs != c_tevs:
                                try_shifts.append(
                                    (
                                        bin_name,
                                        cmname,
                                        cmdesc,
                                        ('try_covered_events_shift', sorted(d_tevs - c_tevs), sorted(c_tevs - d_tevs)),
                                    )
                                )
    finally:
        cp_lookup.close()

    return {
        'stats': stats,
        'sugar': sugar,
        'arith_shifts': arith_shifts,
        'array_shifts': array_shifts,
        'return_shifts': return_shifts,
        'monitor_shifts': monitor_shifts,
        'try_shifts': try_shifts,
    }


def run_expr_check(target: str, classpath: str = None, dex_arg: str = 'all', jobs: int = 4):
    """Decompile target, compile clean sources, and run gates 11-15."""
    import subprocess

    compiler = javac()
    with tempfile.TemporaryDirectory(prefix='asc_expr_') as work_str:
        work = Path(work_str)
        bufs, _ = _read_dex_inputs(target, dex_arg)
        files = []
        for entry, _ in bufs:
            files.extend(_decompile_entry((target, entry, str(work))))
        files.sort()
        model = _load_dex_model(target, dex_arg)
        try:
            stubs_jar = work / 'stubs.jar'
            build_stubs(model, stubs_jar)
            cp_parts = [str(stubs_jar)]
            if classpath:
                cp_parts.append(classpath)
            full_cp = os.pathsep.join(cp_parts)
            (work / 'flow_out').mkdir(parents=True, exist_ok=True)
            cmd_flow = [
                compiler, '-J-Duser.language=en', '-proc:none', '-nowarn',
                '-encoding', 'UTF-8', '-Xmaxerrs', '1000000',
                '-d', str(work / 'flow_out'),
                '--should-stop=ifError=FLOW', '-XDdev', '-XDverboseCompilePolicy',
                '-cp', full_cp,
            ]
            report, gave_up, _ = check_all(cmd_flow, files, work, jobs=jobs)
            shutil.rmtree(work / 'flow_out', ignore_errors=True)
            bad = {m.group(1) for m in ERROR.finditer(report)} | set(gave_up)
            clean = [f for f in files if f not in bad]
            classes_dir = work / 'classes'
            classes_dir.mkdir(parents=True, exist_ok=True)
            if clean:
                subprocess.run(
                    [
                        compiler, '-proc:none', '-implicit:none', '-nowarn', '-encoding', 'UTF-8',
                        '-Xprefer:source', '-sourcepath', str(work / 'src'),
                        '-classpath', full_cp, '-d', str(classes_dir), *clean,
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                )
            return compare_expr_and_scopes(model, classes_dir, classpath=full_cp)
        finally:
            _reset_util_hooks()


def main():
    ap = argparse.ArgumentParser(description='Run expression & scope equivalence gates 11-15.')
    ap.add_argument('target', help='APK or DEX file')
    ap.add_argument('--classpath', default=os.environ.get('CP'))
    ap.add_argument('--dex', default='all')
    ap.add_argument('--jobs', type=int, default=4)
    args = ap.parse_args()
    res = run_expr_check(args.target, classpath=args.classpath, dex_arg=args.dex, jobs=args.jobs)
    print('Stats:', dict(res['stats']))
    for k in ('arith_shifts', 'array_shifts', 'return_shifts', 'monitor_shifts', 'try_shifts'):
        print(f'{k}: {len(res[k])}')
        for s in res[k][:10]:
            print('  ', s)


if __name__ == '__main__':
    main()
