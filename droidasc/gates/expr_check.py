#!/usr/bin/env python3
"""Equivalence gates 11-16: arithmetic/bitwise expressions, array r/w, return provenance,
monitor-enter/exit pairing & critical-section scope, try-catch handler types & protected events,
and branch polarity / exact constant-bound / outcome correspondence.

Closes the six expression, scope, and branch-polarity gaps not covered by invoke/const/field/type/cfg gates:
  11. arith_shifts    : Arithmetic, bitwise, shift, and unary operators + directional operand provenance
                        on non-commutative ops (SUB, DIV, REM, SHL, SHR, USHR).
  12. array_shifts    : Array element reads/writes (aget*/aput* vs *aload/*astore) element categories
                        and array/value provenance (accounting for array literal initializers).
  13. return_shifts   : Return value category and reaching provenance across all return* exits.
  14. monitor_shifts  : monitor-enter/exit lock-object provenance, normal-exit balance, and
                        critical-section protected event set (locked_events).
  15. try_shifts      : Explicit try-catch handler exception hierarchies and try-covered event sets.
  16. polarity_shifts : Conditional branch operator polarity, exact integer constant bounds (< k vs <= k),
                        operand provenance direction, and (true_outcome, false_outcome) correspondence.
"""
import argparse
import collections
import math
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

from dadguard.decompiler import util  # noqa: E402
from droidasc.gates.invoke_check import (  # noqa: E402
    BOX_TYPES,
    _ClasspathLookup,
    _DESC_CLASS_RE,
    _INLINE_PAIR,
    _PROV_FINE_CATS,
    _PROV_NON_COMM_OPS,
    _PROV_UNARY_OPS,
    _UNBOX_NUMBER_METHODS,
    _UNBOX_NUMBER_OWNERS,
    _anonymous_callbacks,
    _atom_cat,
    _atoms_match_norm,
    _decompile_entry,
    _desc_slots,
    _dex_bit_assignment,
    _dex_insn_use_def,
    _dex_reaching_bit,
    _effect_permutation,
    _elided_unlock_markers,
    _fmt_prov_atom,
    _is_cexpr_prov,
    _is_inlined_dex_anon_cls,
    _jvm_call,
    _load_dex_model,
    _make_computed_atom,
    _merge_call_ords,
    _next_call_ord,
    _prov_has_cat,
    _prov_head,
    _prov_join,
    _read_dex_inputs,
    _read_uleb_fast,
    _reset_util_hooks,
    _shared_defaults,
    _super_bridge_targets,
    _widen_prov_set,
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


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if (v & 0x80000000) else v


def _s64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if (v & 0x8000000000000000) else v


def _lit_i(v: int):
    return ('LIT_I', _s32(int(v)))


def _lit_l(v: int):
    return ('LIT_L', _s64(int(v)))


def _lit_f_bits(u32: int):
    return ('LIT_F', int(u32) & 0xFFFFFFFF)


def _lit_d_bits(u64: int):
    return ('LIT_D', int(u64) & 0xFFFFFFFFFFFFFFFF)


def _tag_int_val(tag):
    if isinstance(tag, tuple) and len(tag) == 2 and tag[0] in ('LIT_I', 'LIT_L'):
        return tag[1]
    return None


def _tag_float_val(tag):
    if isinstance(tag, tuple) and len(tag) == 2:
        if tag[0] in ('LIT_F', 'LIT_I'):
            return struct.unpack('>f', struct.pack('>I', int(tag[1]) & 0xFFFFFFFF))[0]
    return None


def _tag_double_val(tag):
    if isinstance(tag, tuple) and len(tag) == 2:
        if tag[0] in ('LIT_D', 'LIT_L'):
            return struct.unpack('>d', struct.pack('>Q', int(tag[1]) & 0xFFFFFFFFFFFFFFFF))[0]
    return None


def _eval_const_cmp_pair(dom_k: str, op_k: str, l_it_k, r_it_k):
    if not (_is_single_const(l_it_k[0]) and _is_single_const(r_it_k[0])):
        return None
    if dom_k in ('INT', 'REF', 'LONG'):
        lv_k = _tag_int_val(l_it_k[1])
        rv_k = _tag_int_val(r_it_k[1])
        if lv_k is None or rv_k is None:
            return None
    elif dom_k == 'FLOAT':
        lv_k = _tag_float_val(l_it_k[1])
        rv_k = _tag_float_val(r_it_k[1])
        if lv_k is None or rv_k is None or math.isnan(lv_k) or math.isnan(rv_k):
            return None
    elif dom_k == 'DOUBLE':
        lv_k = _tag_double_val(l_it_k[1])
        rv_k = _tag_double_val(r_it_k[1])
        if lv_k is None or rv_k is None or math.isnan(lv_k) or math.isnan(rv_k):
            return None
    else:
        return None
    return {
        'EQ': lv_k == rv_k,
        'NE': lv_k != rv_k,
        'LT': lv_k < rv_k,
        'LE': lv_k <= rv_k,
        'GT': lv_k > rv_k,
        'GE': lv_k >= rv_k,
    }[op_k]


def _tag_is_zero(tag) -> bool:
    if isinstance(tag, tuple) and len(tag) == 2:
        tk, tv = tag
        if tk in ('LIT_I', 'LIT_L'):
            return tv == 0
        if tk == 'LIT_F':
            return (tv & 0x7FFFFFFF) == 0
        if tk == 'LIT_D':
            return (tv & 0x7FFFFFFFFFFFFFFF) == 0
    return False


def _tag_is_int_zero(tag) -> bool:
    return isinstance(tag, tuple) and len(tag) == 2 and tag[0] in ('LIT_I', 'LIT_L') and tag[1] == 0


def _tag_is_nonzero_int(tag) -> bool:
    return isinstance(tag, tuple) and len(tag) == 2 and tag[0] in ('LIT_I', 'LIT_L') and tag[1] != 0


def _tag_is_nonneg_int(tag) -> bool:
    return isinstance(tag, tuple) and len(tag) == 2 and tag[0] == 'LIT_I' and tag[1] >= 0


def _tag_is_pos_one(tag) -> bool:
    return isinstance(tag, tuple) and len(tag) == 2 and tag[0] in ('LIT_I', 'LIT_L') and tag[1] == 1


def _tag_is_neg_one(tag) -> bool:
    return isinstance(tag, tuple) and len(tag) == 2 and tag[0] in ('LIT_I', 'LIT_L') and tag[1] == -1


def _tag_is_neg_int(tag) -> bool:
    return isinstance(tag, tuple) and len(tag) == 2 and tag[0] in ('LIT_I', 'LIT_L') and tag[1] < 0


def _is_new_arr_tag(tag) -> bool:
    return isinstance(tag, tuple) and len(tag) == 2 and tag[0] == 'NEW_ARR'


def _escape_array(it, slots, stack=None):
    """Drop the literal-initializer exemption for every live alias.

    Tags identify allocation instructions, not mutable register/slot numbers.
    A move, dup or local store preserves identity. Reusing a slot for a
    different allocation must not transfer escape state between arrays.
    """
    if not it or not _is_new_arr_tag(it[1]):
        return
    tag = it[1]
    for key, value in slots.items():
        if value and value[1] == tag:
            slots[key] = (value[0], None)
    if stack:
        for pos, value in enumerate(stack):
            if value and value[1] == tag:
                stack[pos] = (value[0], None)


def _is_single_const(p) -> bool:
    return bool(p) and len(p) == 1 and p <= _CONST_ONLY_PROV


def _has_const_phi_arm(p) -> bool:
    """True iff provenance set p is (or derives from) a Phi merge mixing constant-only arm(s) with dynamic arm(s)."""
    return bool(p) and (
        'CONST_PHI' in p or (bool(p & _CONST_ONLY_PROV) and not (p <= _CONST_ONLY_PROV))
    )


def _arith_comp_entry(op_nm: str, l_it, r_it=None, is_dex: bool = False):
    lp = l_it[0] if l_it else None
    lt = l_it[1] if l_it else None
    rp = r_it[0] if r_it is not None else None
    rt = r_it[1] if r_it is not None else None
    atom = _make_computed_atom(
        op_nm,
        lp,
        rp,
        l_zero=_tag_is_int_zero(lt),
        r_zero=_tag_is_int_zero(rt) if r_it is not None else False,
        l_neg1=_tag_is_neg_one(lt),
        r_neg1=_tag_is_neg_one(rt) if r_it is not None else False,
        l_neg=_tag_is_neg_int(lt),
        r_neg=_tag_is_neg_int(rt) if r_it is not None else False,
    )
    aset = {atom}
    if _has_const_phi_arm(lp) or (r_it is not None and _has_const_phi_arm(rp)):
        aset.add('CONST_PHI')
    if is_dex and _is_expr_const_prov(lp) and (r_it is None or _is_expr_const_prov(rp)):
        aset.add('CONST_EXPR')
    return (frozenset(aset), None)


def _is_expr_const_prov(pset) -> bool:
    if not pset:
        return False
    for a in pset:
        if _atom_cat(a) not in ('CONST', 'NULL_ZERO', 'SFIELD', 'CONST_EXPR'):
            return False
    return True


def _const_fold_depth(tag):
    if isinstance(tag, tuple) and len(tag) == 2:
        if tag[0] in ('LIT_I', 'LIT_L', 'LIT_F', 'LIT_D'):
            return 0
        if tag[0] == 'FOLD':
            return tag[1]
    return None


def _is_foldable_const(p, tag) -> bool:
    return _is_single_const(p) and _const_fold_depth(tag) is not None


def _folded_entry(*tags):
    ds = [_const_fold_depth(t) for t in tags]
    if any(d is None for d in ds):
        return (frozenset({'COMPUTED'}), None)
    return (frozenset({'CONST'}), ('FOLD', min(16, max(ds) + 1)))


def _eval_const_fold(op_name: str, lhs_tag, rhs_tag=None):
    lv = _tag_int_val(lhs_tag)
    if op_name in _UNARY_OPS and lv is not None:
        is_l = op_name.startswith('L_')
        if op_name in ('I_NEG', 'L_NEG'):
            rv_out = _s64(-lv) if is_l else _s32(-lv)
        elif op_name in ('I_NOT', 'L_NOT'):
            rv_out = _s64(~lv) if is_l else _s32(~lv)
        else:
            return _folded_entry(lhs_tag)
        return (frozenset({'NULL_ZERO' if rv_out == 0 else 'CONST'}), _lit_l(rv_out) if is_l else _lit_i(rv_out))
    rv = _tag_int_val(rhs_tag)
    if lv is not None and rv is not None and op_name.startswith(('I_', 'L_')):
        is_l = op_name.startswith('L_')
        wrap = _s64 if is_l else _s32
        mask = 0xFFFFFFFFFFFFFFFF if is_l else 0xFFFFFFFF
        sh_m = 63 if is_l else 31
        sub = op_name[2:]
        out_v = None
        if sub == 'ADD':
            out_v = wrap(lv + rv)
        elif sub == 'SUB':
            out_v = wrap(lv - rv)
        elif sub == 'MUL':
            out_v = wrap(lv * rv)
        elif sub == 'AND':
            out_v = wrap(lv & rv)
        elif sub == 'OR':
            out_v = wrap(lv | rv)
        elif sub == 'XOR':
            out_v = wrap(lv ^ rv)
        elif sub == 'SHL':
            out_v = wrap(lv << (rv & sh_m))
        elif sub == 'SHR':
            out_v = wrap(lv >> (rv & sh_m))
        elif sub == 'USHR':
            out_v = wrap((lv & mask) >> (rv & sh_m))
        elif sub == 'DIV' and rv != 0:
            q_abs = abs(lv) // abs(rv)
            out_v = wrap(-q_abs if ((lv < 0) ^ (rv < 0)) else q_abs)
        elif sub == 'REM' and rv != 0:
            q_abs = abs(lv) // abs(rv)
            q_s = -q_abs if ((lv < 0) ^ (rv < 0)) else q_abs
            out_v = wrap(lv - q_s * rv)
        if out_v is not None:
            return (frozenset({'NULL_ZERO' if out_v == 0 else 'CONST'}), _lit_l(out_v) if is_l else _lit_i(out_v))
    return _folded_entry(lhs_tag) if rhs_tag is None else _folded_entry(lhs_tag, rhs_tag)


def _is_z_compatible_tag(t) -> bool:
    if isinstance(t, tuple) and t[0] == 'INT_PHI':
        return t[2]
    return t == 'Z_VAL' or (isinstance(t, tuple) and t[0] == 'LIT_I' and t[1] in (0, 1))


def _narrow_int_it(it_v, narrow_op: int):
    if _is_foldable_const(it_v[0], it_v[1]):
        iv_n = _tag_int_val(it_v[1])
        if iv_n is not None:
            cv_n = (
                ((iv_n + 128) % 256 - 128)
                if narrow_op in (0x91, 0x8D)
                else ((iv_n & 0xFFFF) if narrow_op in (0x92, 0x8E) else ((iv_n + 32768) % 65536 - 32768))
            )
            return (frozenset({'NULL_ZERO' if cv_n == 0 else 'CONST'}), _lit_i(cv_n))
    return (it_v[0] or frozenset({'COMPUTED'}), None)


def _z01_bitwise_join(op_nm: str, l_it, r_it):
    if op_nm in ('I_AND', 'I_OR', 'I_XOR') and _is_z_compatible_tag(l_it[1]) and _is_z_compatible_tag(r_it[1]):
        u_p = _widen_prov_set((l_it[0] or frozenset()) | (r_it[0] or frozenset()))
        non_c = u_p - _CONST_ONLY_PROV
        return (_widen_prov_set(frozenset(non_c or u_p or {'COMPUTED'})), 'Z_VAL')
    return None


def _join_prov_tag(a_it, b_it, _depth: int = 0):
    ap = a_it[0] if a_it else frozenset()
    bp = b_it[0] if b_it else frozenset()
    at = a_it[1] if a_it else None
    bt = b_it[1] if b_it else None
    mp = _prov_join(ap, bp)
    if at == bt:
        return (mp, at)
    if a_it is not None and b_it is not None and _is_z_compatible_tag(at) and _is_z_compatible_tag(bt):
        return (mp, 'Z_VAL')
    if (
        _depth == 0
        and isinstance(at, tuple)
        and len(at) == 4
        and at[0] == 'CMP_PAIR'
        and isinstance(bt, tuple)
        and len(bt) == 4
        and bt[0] == 'CMP_PAIR'
        and at[1] == bt[1]
    ):
        jl = _join_prov_tag(at[2], bt[2], 1)
        jr = _join_prov_tag(at[3], bt[3], 1)
        return (mp, ('CMP_PAIR', at[1], jl, jr))
    if (isinstance(at, tuple) and at[0] == 'FOLD') or (isinstance(bt, tuple) and bt[0] == 'FOLD'):
        mp = mp | frozenset({'COMPUTED'})
    return (mp, None)


def _canon_arith(op_name: str, lhs_p, rhs_p=None, lhs_tag=None, rhs_tag=None):
    """Canonicalize an arithmetic/bitwise operation and filter JLS §15.28 constant-foldable literals."""
    lp = (frozenset(lhs_p - {'CONST_PHI'}) if lhs_p else None) or frozenset({'COMPUTED'})
    if op_name in _UNARY_OPS:
        if _is_foldable_const(lp, lhs_tag):
            return None
        return (op_name, lp, None)
    rp = (frozenset(rhs_p - {'CONST_PHI'}) if rhs_p else None) or frozenset({'COMPUTED'})
    if _is_foldable_const(lp, lhs_tag) and _is_foldable_const(rp, rhs_tag):
        return None
    # Two's-complement integer additive identity `x + 0 == 0 + x == x - 0 == x`
    # and negation identity `0 - x == -x` (JLS §15.15.4 / §15.18.2; NOT valid for IEEE-754 float/double `-0.0`!).
    if op_name in ('I_ADD', 'L_ADD') and (
        (_is_single_const(lp) and _tag_is_int_zero(lhs_tag))
        or (_is_single_const(rp) and _tag_is_int_zero(rhs_tag))
    ):
        return None
    if op_name in ('I_SUB', 'L_SUB') and _is_single_const(rp) and _tag_is_int_zero(rhs_tag):
        return None
    if op_name == 'I_SUB' and _is_single_const(lp) and _tag_is_int_zero(lhs_tag):
        return _canon_arith('I_NEG', rp, lhs_tag=rhs_tag)
    if op_name == 'L_SUB' and _is_single_const(lp) and _tag_is_int_zero(lhs_tag):
        return _canon_arith('L_NEG', rp, lhs_tag=rhs_tag)
    if op_name in ('I_XOR', 'L_XOR'):
        not_op = 'I_NOT' if op_name == 'I_XOR' else 'L_NOT'
        if _tag_is_neg_one(rhs_tag):
            return None if _is_foldable_const(lp, lhs_tag) else (not_op, lp, None)
        if _tag_is_neg_one(lhs_tag):
            return None if _is_foldable_const(rp, rhs_tag) else (not_op, rp, None)
    if op_name == 'I_ADD' and _tag_is_neg_int(rhs_tag):
        return ('I_SUB', lp, frozenset({'CONST'}))
    if op_name == 'L_ADD' and _tag_is_neg_int(rhs_tag):
        return ('L_SUB', lp, frozenset({'CONST'}))
    if op_name in _NON_COMM_OPS:
        return (op_name, lp, rp)
    pair = tuple(sorted((lp, rp), key=lambda s: tuple(sorted(repr(x) for x in s))))
    return (op_name, pair[0], pair[1])


def _fmt_prov(pset) -> list:
    if not pset:
        return []
    cleaned = [a for a in pset if a not in ('CONST_PHI', 'CONST_EXPR')]
    return sorted(_fmt_prov_atom(a) for a in (cleaned or pset))


def _rethrow_wrappers(methods, owner, resolve_ref, class_desc, host, members, proven):
    """Recognize only a final handler that forwards the very same throwable.

    The helper's name alone proves nothing. Check its body, the local slot
    and the call target, and require the handler to end in athrow.
    """
    signature = '(Ljava/lang/Throwable;)Ljava/lang/RuntimeException;'
    targets = set()
    if any(
        name == 'asc_rethrow' and desc == signature and flags & 0x2F == 0x0A
        and code == b'\x2a\xbf' and not handlers
        for flags, name, desc, code, handlers in methods
    ):
        targets.add(owner)
        if proven is not None:
            proven.update((owner, member) for member in members)
    if proven is not None and (host, owner) in proven:
        targets.add(host)
    if not targets:
        return {}, targets

    wrappers = {}
    for _, name, desc, code, handlers in methods:
        for _, end, hp, caught in handlers:
            if not caught or end > hp or class_desc(caught) != 'Ljava/lang/Throwable;':
                continue
            tail = code[hp:]
            # javac can put the normal void return after the outer catch.
            if desc.endswith(')V') and tail.endswith(b'\xbf\xb1'):
                tail = tail[:-1]
            if not 6 <= len(tail) <= 12 or tail[-4] != 0xB8 or tail[-1] != 0xBF:
                continue
            pair = tail[:-4]
            if len(pair) == 2:
                same = 0x4B <= pair[0] <= 0x4E and pair[1] == 0x2A + pair[0] - 0x4B
            elif len(pair) == 4:
                same = pair[0] == 0x3A and pair[2] == 0x19 and pair[1] == pair[3]
            else:
                same = (len(pair) == 8 and pair[:2] == b'\xc4\x3a' and pair[4:6] == b'\xc4\x19'
                        and pair[2:4] == pair[6:8])
            if same:
                target, fn, sig = resolve_ref(struct.unpack_from('>H', tail, len(tail) - 3)[0])
                if target in targets and fn == 'asc_rethrow' and sig == signature:
                    wrappers.setdefault((name, desc), set()).add(hp)
    return wrappers, targets


def parse_class_expr_and_scopes(data: bytes, *, integer_methods=None, proven_rethrows=None, only_methods=None):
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
            cp[i] = (3, iv == 0, _lit_i(iv))
            pos += 4
        elif tag == 4:
            fv = struct.unpack_from('>f', data, pos)[0]
            fu = struct.unpack_from('>I', data, pos)[0]
            cp[i] = (4, fv == 0.0, _lit_f_bits(fu))
            pos += 4
        elif tag == 5:
            lv = struct.unpack_from('>q', data, pos)[0]
            cp[i] = (5, lv == 0, _lit_l(lv))
            pos += 8
            i += 1
        elif tag == 6:
            dv = struct.unpack_from('>d', data, pos)[0]
            du = struct.unpack_from('>Q', data, pos)[0]
            cp[i] = (6, dv == 0.0, _lit_d_bits(du))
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
    nest_host, nest_members = None, ()
    cls_ac = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    for _ in range(cls_ac):
        aname_idx, al = struct.unpack_from('>HI', data, pos)
        pos += 6
        if cp[aname_idx][1] == 'NestHost' and al == 2:
            nest_host = cp[cp[struct.unpack_from('>H', data, pos)[0]][1]][1]
        elif cp[aname_idx][1] == 'NestMembers' and al >= 2:
            count = struct.unpack_from('>H', data, pos)[0]
            nest_members = tuple(cp[cp[i][1]][1] for i in struct.unpack_from(f'>{count}H', data, pos + 2))
        elif cp[aname_idx][1] == 'BootstrapMethods':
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

    bridges = _super_bridge_targets(raw_methods, this_cls, sup_cls, itfs, resolve_ref)
    if cflags & 0x0200 and b'asc_default$' in data:
        bridges.update(_shared_defaults(raw_methods, this_cls, resolve_ref))
    wrappers, rethrow_targets = _rethrow_wrappers(
        raw_methods, this_cls, resolve_ref, cls_desc_from_cp, nest_host, nest_members, proven_rethrows
    )
    methods = {}
    for mflags, mname, mdesc, code_bytes, exc_table in raw_methods:
        key = (mname, mdesc)
        if code_bytes is None or (integer_methods is not None and key not in integer_methods):
            continue
        if (
            only_methods is not None
            and not (mflags & 0x1000)
            and not mname.startswith(('lambda$', 'access$', '<clinit>'))
            and '$' not in this_cls
            and (this_cls, mname) not in only_methods
        ):
            continue
        methods[key] = _scan_jvm_method(
            this_cls, mflags, mname, mdesc, code_bytes, exc_table, cp, bsms, resolve_ref, cls_desc_from_cp, bridges,
            integer_uses=integer_methods[key] if integer_methods is not None else None,
            transparent=wrappers.get(key, ()), rethrow_targets=rethrow_targets,
        )
    return {
        'this': this_cls,
        'super': sup_cls,
        'interfaces': itfs,
        'flags': cflags,
        'methods': methods,
    }


def _scan_jvm_method(
    this_cls, mflags, mname, mdesc, code_bytes, exc_table, cp, bsms, resolve_ref, cls_desc_from_cp,
    bridges=None, *, integer_uses=None, transparent=(), rethrow_targets=(),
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
            info = ('call', *_jvm_call(op, resolve_ref(idx), bridges))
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
    one_arm_bool_slot = {}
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
        # A one-sided write keeps the slot's other incoming value. For
        # integer uses, track the written literal and the join separately
        # from the predicate that controls the write.
        elif (integer_uses is None and j_bi != 'RET' and slot_k is not None
              and len(arms[0]) + len(arms[1]) == 1):
            b_arm = (arms[0] or arms[1])[0]
            if all(j_bi in norm_succs[p] or norm_succs[p] <= (norm_preds[b_arm] | {b_arm, j_bi}) for p in norm_preds[b_arm]):
                fc = _collect_cond_chain(norm_preds[b_arm], {b_arm, j_bi})
                bool_arm_conds[b_arm] = fc
                one_arm_bool_slot[b_arm] = slot_k
                for cb in fc:
                    cond_feeds_arms[cb].add(b_arm)

    # Classify JVM ct == 0 catch-all handlers into pure synchronized monitorexit+athrow
    # cleanup handlers vs real finally cleanup handlers.
    synth_cleanup_handler_bis = set()
    finally_handler_hps = set()
    for _, _, hp, ct in exc_table:
        if ct == 0:
            hb = find_block(hp)
            if hb is None:
                continue
            has_mexit = False
            has_athrow = False
            has_other_se = False
            visited_jh = set()
            jq = [hb]
            while jq and len(visited_jh) < 12:
                cb_h = jq.pop()
                if cb_h in visited_jh:
                    continue
                visited_jh.add(cb_h)
                for _, _, hop, hinfo, _, _ in block_insns[cb_h]:
                    if hop == 0xC3:
                        has_mexit = True
                    elif hop == 0xBF:
                        has_athrow = True
                    elif (0x4F <= hop <= 0x56) or (
                        hinfo is not None and hinfo[0] in ('call', 'indy', 'sput', 'iput')
                    ):
                        has_other_se = True
                for sb_h in norm_succs[cb_h]:
                    if sb_h not in visited_jh:
                        jq.append(sb_h)
            if has_mexit and has_athrow and not has_other_se:
                synth_cleanup_handler_bis.update(visited_jh)
            else:
                finally_handler_hps.add(hp)

    def _jvm_load_slot_of(ins_tup):
        op_l = ins_tup[2]
        if op_l in (0x15, 0x16, 0x17, 0x18, 0x19):
            return code_bytes[ins_tup[0] + 1]
        if 0x1A <= op_l <= 0x1D:
            return op_l - 0x1A
        if 0x1E <= op_l <= 0x21:
            return op_l - 0x1E
        if 0x22 <= op_l <= 0x25:
            return op_l - 0x22
        if 0x26 <= op_l <= 0x29:
            return op_l - 0x26
        if 0x2A <= op_l <= 0x2D:
            return op_l - 0x2A
        if op_l == 0xC4 and code_bytes[ins_tup[0] + 1] in (0x15, 0x16, 0x17, 0x18, 0x19):
            return struct.unpack_from('>H', code_bytes, ins_tup[0] + 2)[0]
        return None

    def _jvm_const_it_of(ins_tup):
        op_c, pc_c = ins_tup[2], ins_tup[0]
        if op_c == 0x01:
            return (frozenset({'NULL_ZERO'}), _lit_i(0))
        if 0x02 <= op_c <= 0x08:
            iv = op_c - 0x03
            return (frozenset({'NULL_ZERO' if iv == 0 else 'CONST'}), _lit_i(iv))
        if op_c in (0x09, 0x0A):
            lv = op_c - 0x09
            return (frozenset({'NULL_ZERO' if lv == 0 else 'CONST'}), _lit_l(lv))
        if op_c in (0x0B, 0x0C, 0x0D):
            fb = 0 if op_c == 0x0B else (0x3F800000 if op_c == 0x0C else 0x40000000)
            return (frozenset({'NULL_ZERO' if fb == 0 else 'CONST'}), _lit_f_bits(fb))
        if op_c in (0x0E, 0x0F):
            db = 0 if op_c == 0x0E else 0x3FF0000000000000
            return (frozenset({'NULL_ZERO' if db == 0 else 'CONST'}), _lit_d_bits(db))
        if op_c == 0x10:
            bv = _b(code_bytes, pc_c + 1)[0]
            return (frozenset({'NULL_ZERO' if bv == 0 else 'CONST'}), _lit_i(bv))
        if op_c == 0x11:
            sv = struct.unpack_from('>h', code_bytes, pc_c + 1)[0]
            return (frozenset({'NULL_ZERO' if sv == 0 else 'CONST'}), _lit_i(sv))
        if op_c in (0x12, 0x13, 0x14):
            ci = code_bytes[pc_c + 1] if op_c == 0x12 else struct.unpack_from('>H', code_bytes, pc_c + 1)[0]
            ce = cp[ci] if ci < len(cp) else None
            if ce is not None and ce[0] in (3, 4, 5, 6) and len(ce) >= 3:
                return (frozenset({'NULL_ZERO' if ce[1] else 'CONST'}), ce[2])
        return None

    def _jvm_store_slot_of(ins_tup):
        op_s = ins_tup[2]
        if 0x36 <= op_s <= 0x3A:
            return code_bytes[ins_tup[0] + 1]
        if 0x3B <= op_s <= 0x3E:
            return op_s - 0x3B
        if 0x3F <= op_s <= 0x42:
            return op_s - 0x3F
        if 0x43 <= op_s <= 0x46:
            return op_s - 0x43
        if 0x47 <= op_s <= 0x4A:
            return op_s - 0x47
        if 0x4B <= op_s <= 0x4E:
            return op_s - 0x4B
        if op_s == 0xC4 and 0x36 <= code_bytes[ins_tup[0] + 1] <= 0x3A:
            return struct.unpack_from('>H', code_bytes, ins_tup[0] + 2)[0]
        return None

    def _strip_jvm_monexit_pairs(seq):
        while len(seq) >= 2 and seq[-1][2] == 0xC3 and _jvm_load_slot_of(seq[-2]) is not None:
            seq = seq[:-2]
        return seq

    def dispatch_arm(seq, exception_slot, tested):
        """An optional exception binding followed by pc = case; goto switch."""
        if len(seq) not in (3, 5, 6):
            return None
        if len(seq) > 3:
            if (_jvm_load_slot_of(seq[0]) != exception_slot
                    or _jvm_store_slot_of(seq[-4]) in (None, exception_slot)):
                return None
            if len(seq) == 6:
                if seq[1][2] != 0xC0:
                    return None
                cast = cls_desc_from_cp(struct.unpack_from('>H', code_bytes, seq[1][0] + 1)[0])
                if cast != tested:
                    return None
        value, store, jump = seq[-3:]
        pc_slot = _jvm_store_slot_of(store)
        if pc_slot in (None, exception_slot) or jump[2] not in (0xA7, 0xC8):
            return None
        dest = block_of_pc.get(jump[4][0])
        if dest is None:
            return None
        loop = block_insns[dest]
        if len(loop) != 2 or _jvm_load_slot_of(loop[0]) != pc_slot or loop[1][2] not in (0xAA, 0xAB):
            return None
        if 0x02 <= value[2] <= 0x08:
            key = value[2] - 3
        elif value[2] in (0x10, 0x11):
            key = struct.unpack_from('>b' if value[2] == 0x10 else '>h', code_bytes, value[0] + 1)[0]
        else:
            return None
        switch = loop[1][0]
        base = (switch + 4) & ~3
        default = struct.unpack_from('>i', code_bytes, base)[0]
        if loop[1][2] == 0xAA:
            lo, hi = struct.unpack_from('>ii', code_bytes, base + 4)
            if not lo <= key <= hi:
                return None
            offset = struct.unpack_from('>i', code_bytes, base + 12 + 4 * (key - lo))[0]
        else:
            size = struct.unpack_from('>i', code_bytes, base + 4)[0]
            cases = (struct.unpack_from('>ii', code_bytes, base + 8 + 8 * i) for i in range(size))
            offset = next((v for k, v in cases if k == key), default)
        if offset == default or switch + offset not in block_of_pc:
            return None
        return dest, switch + offset

    def filtered_catch(hp):
        """Recover the type tests in a state-machine catch in DEX order.

        A miss must rethrow the same object via a proven private helper,
        or all arms including the final catch-all must route to actual
        cases in the same dispatcher without any intervening effects.
        """
        entry = block_of_pc.get(hp)
        if entry is None or not block_insns[entry]:
            return ()
        slot = _jvm_store_slot_of(block_insns[entry][0])
        if slot is None:
            return ()
        current = block_insns[entry][1:]
        types, arms = [], []
        while len(current) == 3 and current[1][2] == 0xC1 and current[2][2] == 0x99:
            if _jvm_load_slot_of(current[0]) != slot:
                return ()
            _, test, branch = current
            hit, miss = block_of_pc.get(branch[1]), block_of_pc.get(branch[4][0])
            if hit is None or miss is None or miss <= hit:
                return ()
            caught = cls_desc_from_cp(struct.unpack_from('>H', code_bytes, test[0] + 1)[0])
            types.append(caught)
            arms.append(dispatch_arm(block_insns[hit], slot, caught))
            current = block_insns[miss]
        if not types or not current:
            return ()
        if (len(current) == 3 and _jvm_load_slot_of(current[0]) == slot
                and current[1][2] == 0xB8 and current[2][2] == 0xBF):
            if any(sp < current[-1][1] and ep > current[0][0] and handler not in transparent
                   for sp, ep, handler, _ in exc_table):
                return ()
            owner, name, desc = resolve_ref(struct.unpack_from('>H', code_bytes, current[1][0] + 1)[0])
            if (owner not in rethrow_targets or name != 'asc_rethrow'
                    or desc != '(Ljava/lang/Throwable;)Ljava/lang/RuntimeException;'):
                return ()
            if len(types) == 1:
                return tuple(types)
        else:
            types.append('Ljava/lang/Throwable;')
            arms.append(dispatch_arm(current, slot, types[-1]))
        if (None in arms or len({a[0] for a in arms}) != 1 or len(set(arms)) != len(arms)):
            return ()
        return tuple(types)

    filtered = {}
    if (rethrow_targets or switch_pcs) and integer_uses is None:
        candidates = {handler for _, _, handler, ct in exc_table
                      if ct and cls_desc_from_cp(ct) == 'Ljava/lang/Throwable;'}
        candidates.difference_update(handler for _, _, handler, ct in exc_table
                                     if not ct or cls_desc_from_cp(ct) != 'Ljava/lang/Throwable;')
        for hp in candidates:
            types = filtered_catch(hp)
            if types:
                filtered[hp] = types

    def rethrow_exits(hp):
        """Find typed handlers reached by the original throwable.

        A synchronized exit or cleanup can rethrow to another cleanup.
        Loop iterations are internal to a cleanup if every normal exit
        rethrows the unmodified handler slot and no block is trapped.
        """
        first = find_block(hp)
        if first is None or not block_insns[first]:
            return ()
        slot = _jvm_store_slot_of(block_insns[first][0])
        if slot is None:
            return ()

        pending = [first]
        visited = set()
        predecessors = collections.defaultdict(set)
        exits = set()
        routes = []
        while pending:
            bi = pending.pop()
            if bi in visited:
                continue
            if len(visited) >= 32:
                return ()
            visited.add(bi)
            insns = block_insns[bi]
            for pc, _, op, _, _, _ in insns[int(bi == first):]:
                if slot in _jvm_insn_local_use_def(code_bytes, pc, op)[1]:
                    return ()
            if insns and insns[-1][2] == 0xBF:
                if len(insns) < 2 or _jvm_load_slot_of(insns[-2]) != slot:
                    return ()
                pc = insns[-1][0]
                reached = set()
                outer = None
                for sp, ep, target, ct in exc_table:
                    if sp <= pc < ep:
                        if not ct or cls_desc_from_cp(ct) == 'Ljava/lang/Throwable;':
                            outer = target
                            break
                        if target != hp:
                            reached.add(cls_desc_from_cp(ct))
                routes.append((frozenset(reached), outer))
                exits.add(bi)
            else:
                for nxt in norm_succs[bi]:
                    if nxt == first:
                        return ()  # would overwrite the handler slot
                    predecessors[nxt].add(bi)
                    pending.append(nxt)
        # A return or closed loop is a path for which forwarding is unproved.
        pending = list(exits)
        while pending:
            for pred in predecessors[pending.pop()] - exits:
                exits.add(pred)
                pending.append(pred)
        return routes if exits == visited else ()

    consuming = set()
    forwarded = {}

    if any(ct and cls_desc_from_cp(ct) != 'Ljava/lang/Throwable;' for _, _, _, ct in exc_table):
        handlers = {hp for _, _, hp, ct in exc_table if not ct or cls_desc_from_cp(ct) == 'Ljava/lang/Throwable;'}
        consuming = {
            hp for _, _, hp, ct in exc_table
            if ct and cls_desc_from_cp(ct) == 'Ljava/lang/Throwable;'
            and hp not in filtered and hp not in transparent
        }
        if consuming:
            # Accept a handler when every normal route ends in a return, OR when
            # the handler discards the caught exception (pop / dead astore) so no
            # rethrow of the caught exception to an outer catch is possible.
            returns = {
                bi for bi, block in enumerate(block_insns)
                if block and 0xAC <= block[-1][2] <= 0xB1
            }
            pending = list(returns)
            while pending:
                for pred in norm_preds[pending.pop()] - returns:
                    if norm_succs[pred] <= returns and block_insns[pred][-1][2] not in (0xA8, 0xA9, 0xC9):
                        returns.add(pred)
                        pending.append(pred)

            def _discards_caught_exc(hp_c: int) -> bool:
                bi_c = find_block(hp_c)
                if bi_c is None:
                    return False
                bins_c = block_insns[bi_c]
                if not bins_c:
                    return False
                first_op = bins_c[0][2]
                if first_op == 0x57:  # pop: caught Throwable immediately discarded
                    return True
                sl_c = _jvm_store_slot_of(bins_c[0])
                if sl_c is None:
                    return False
                # Verify local slot `sl_c` is never read along any reachable path before overwrite.
                vis_d = set()
                stk_d = [(bi_c, 1)]
                while stk_d:
                    cur_b, start_i = stk_d.pop()
                    if (cur_b, start_i) in vis_d:
                        continue
                    vis_d.add((cur_b, start_i))
                    overwritten = False
                    for ins_d in block_insns[cur_b][start_i:]:
                        if _jvm_load_slot_of(ins_d) == sl_c:
                            return False
                        if _jvm_store_slot_of(ins_d) == sl_c:
                            overwritten = True
                            break
                    if not overwritten:
                        for nxt_b in norm_succs[cur_b]:
                            stk_d.append((nxt_b, 0))
                return True

            consuming = {hp for hp in consuming if find_block(hp) in returns or _discards_caught_exc(hp)}
        routes = {hp: rethrow_exits(hp) for hp in handlers}
        # Start with no inferred coverage. Each pass proves one more
        # level of nesting. A cycle alone cannot establish a route.
        for _ in range(min(8, len(handlers))):
            result = {
                hp: frozenset.intersection(*(
                    reached | forwarded.get(outer, frozenset()) for reached, outer in exits
                )) if exits else frozenset()
                for hp, exits in routes.items()
            }
            if result == forwarded:
                break
            forwarded = result

    # Identify pure `*return`, `(*load slot | *const); [i2b/i2c/i2s]; [aload mon; monitorexit]*; *return` blocks
    # and close backward over `goto` trampolines, `*store slot -> *load slot` joins, and `monitorexit` blocks.
    jvm_all_pure_ret_bis = {}
    for bi_r, bins_r in enumerate(block_insns):
        if not bins_r or bins_r[-1][2] not in (0xAC, 0xAD, 0xAE, 0xAF, 0xB0):
            continue
        rop_r = bins_r[-1][2]
        body_r = _strip_jvm_monexit_pairs(bins_r[:-1])
        if len(body_r) == 0:
            jvm_all_pure_ret_bis[bi_r] = (rop_r, None)
        elif len(body_r) == 1:
            l_sl = _jvm_load_slot_of(body_r[0])
            if l_sl is not None:
                jvm_all_pure_ret_bis[bi_r] = (rop_r, l_sl)
            elif rop_r == 0xAC and body_r[0][2] in (0x91, 0x92, 0x93):
                jvm_all_pure_ret_bis[bi_r] = (0xAC, ('NARROW_TOS', body_r[0][2]))
            else:
                c_it_r = _jvm_const_it_of(body_r[0])
                if c_it_r is not None:
                    jvm_all_pure_ret_bis[bi_r] = (rop_r, ('CONST_IT', c_it_r))
        elif len(body_r) == 2:
            if rop_r == 0xAC and body_r[1][2] in (0x91, 0x92, 0x93):
                l_sl = _jvm_load_slot_of(body_r[0])
                if l_sl is not None:
                    jvm_all_pure_ret_bis[bi_r] = (0xAC, ('NARROW_SLOT', l_sl, body_r[1][2]))
                else:
                    c_it_r = _jvm_const_it_of(body_r[0])
                    if c_it_r is not None:
                        jvm_all_pure_ret_bis[bi_r] = (0xAC, ('CONST_IT', _narrow_int_it(c_it_r, body_r[1][2])))
            else:
                st_r3 = _jvm_store_slot_of(body_r[0])
                ld_r3 = _jvm_load_slot_of(body_r[1])
                if st_r3 is not None and st_r3 == ld_r3:
                    jvm_all_pure_ret_bis[bi_r] = (rop_r, None)
        elif len(body_r) == 3:
            if (
                rop_r == 0xAC
                and body_r[2][2] in (0x91, 0x92, 0x93)
                and _jvm_store_slot_of(body_r[0]) is not None
                and _jvm_store_slot_of(body_r[0]) == _jvm_load_slot_of(body_r[1])
            ):
                jvm_all_pure_ret_bis[bi_r] = (0xAC, ('NARROW_TOS', body_r[2][2]))
            else:
                st_r4 = _jvm_store_slot_of(body_r[1])
                ld_r4 = _jvm_load_slot_of(body_r[2])
                if st_r4 is not None and st_r4 == ld_r4:
                    l_src4 = _jvm_load_slot_of(body_r[0])
                    if l_src4 is not None:
                        jvm_all_pure_ret_bis[bi_r] = (rop_r, l_src4)
                    else:
                        c_it4 = _jvm_const_it_of(body_r[0])
                        if c_it4 is not None:
                            jvm_all_pure_ret_bis[bi_r] = (rop_r, ('CONST_IT', c_it4))
    chg_jret = True
    while chg_jret:
        chg_jret = False
        for bi_g, bins_g in enumerate(block_insns):
            if bi_g in jvm_all_pure_ret_bis or not bins_g or len(norm_succs[bi_g]) != 1:
                continue
            nxt_g = next(iter(norm_succs[bi_g]))
            if nxt_g not in jvm_all_pure_ret_bis:
                continue
            rop_n, spec_n = jvm_all_pure_ret_bis[nxt_g]
            body_g = bins_g[:-1] if bins_g[-1][2] in (0xA7, 0xC8) else bins_g
            body_g = _strip_jvm_monexit_pairs(body_g)
            if len(body_g) == 0:
                jvm_all_pure_ret_bis[bi_g] = (rop_n, spec_n)
                chg_jret = True
                continue
            if len(body_g) == 1:
                l_sl_g = _jvm_load_slot_of(body_g[0])
                if l_sl_g is not None:
                    if spec_n is None:
                        jvm_all_pure_ret_bis[bi_g] = (rop_n, l_sl_g)
                        chg_jret = True
                    elif isinstance(spec_n, tuple) and spec_n[0] == 'NARROW_TOS':
                        jvm_all_pure_ret_bis[bi_g] = (0xAC, ('NARROW_SLOT', l_sl_g, spec_n[1]))
                        chg_jret = True
                    continue
                st_sl_g = _jvm_store_slot_of(body_g[0])
                if st_sl_g is not None:
                    if isinstance(spec_n, int) and spec_n == st_sl_g:
                        jvm_all_pure_ret_bis[bi_g] = (rop_n, None)
                        chg_jret = True
                    elif isinstance(spec_n, tuple) and spec_n[0] == 'NARROW_SLOT' and spec_n[1] == st_sl_g:
                        jvm_all_pure_ret_bis[bi_g] = (0xAC, ('NARROW_TOS', spec_n[2]))
                        chg_jret = True
                    continue
                if body_g[0][2] in (0x91, 0x92, 0x93) and rop_n == 0xAC and spec_n is None:
                    jvm_all_pure_ret_bis[bi_g] = (0xAC, ('NARROW_TOS', body_g[0][2]))
                    chg_jret = True
                    continue
                c_it_g = _jvm_const_it_of(body_g[0])
                if c_it_g is not None:
                    if spec_n is None:
                        jvm_all_pure_ret_bis[bi_g] = (rop_n, ('CONST_IT', c_it_g))
                        chg_jret = True
                    elif isinstance(spec_n, tuple) and spec_n[0] == 'NARROW_TOS':
                        jvm_all_pure_ret_bis[bi_g] = (0xAC, ('CONST_IT', _narrow_int_it(c_it_g, spec_n[1])))
                        chg_jret = True
                continue
            if len(body_g) == 2:
                st0_g = _jvm_store_slot_of(body_g[0])
                ld1_g = _jvm_load_slot_of(body_g[1])
                if st0_g is not None and st0_g == ld1_g and (
                    spec_n is None or (isinstance(spec_n, tuple) and spec_n[0] == 'NARROW_TOS')
                ):
                    jvm_all_pure_ret_bis[bi_g] = (rop_n, spec_n)
                    chg_jret = True
                    continue
                st_sl2 = _jvm_store_slot_of(body_g[1])
                if st_sl2 is not None:
                    if isinstance(spec_n, int) and spec_n == st_sl2:
                        l_sl2 = _jvm_load_slot_of(body_g[0])
                        if l_sl2 is not None:
                            jvm_all_pure_ret_bis[bi_g] = (rop_n, l_sl2)
                            chg_jret = True
                        else:
                            c_it2 = _jvm_const_it_of(body_g[0])
                            if c_it2 is not None:
                                jvm_all_pure_ret_bis[bi_g] = (rop_n, ('CONST_IT', c_it2))
                                chg_jret = True
                    elif isinstance(spec_n, tuple) and spec_n[0] == 'NARROW_SLOT' and spec_n[1] == st_sl2:
                        l_sl2 = _jvm_load_slot_of(body_g[0])
                        if l_sl2 is not None:
                            jvm_all_pure_ret_bis[bi_g] = (0xAC, ('NARROW_SLOT', l_sl2, spec_n[2]))
                            chg_jret = True
                        else:
                            c_it2 = _jvm_const_it_of(body_g[0])
                            if c_it2 is not None:
                                jvm_all_pure_ret_bis[bi_g] = (0xAC, ('CONST_IT', _narrow_int_it(c_it2, spec_n[2])))
                                chg_jret = True
            elif len(body_g) == 3:
                st_sl3 = _jvm_store_slot_of(body_g[1])
                ld_sl3 = _jvm_load_slot_of(body_g[2])
                if st_sl3 is not None and st_sl3 == ld_sl3:
                    if spec_n is None:
                        l_sl3 = _jvm_load_slot_of(body_g[0])
                        if l_sl3 is not None:
                            jvm_all_pure_ret_bis[bi_g] = (rop_n, l_sl3)
                            chg_jret = True
                        else:
                            c_it3 = _jvm_const_it_of(body_g[0])
                            if c_it3 is not None:
                                jvm_all_pure_ret_bis[bi_g] = (rop_n, ('CONST_IT', c_it3))
                                chg_jret = True
                    elif isinstance(spec_n, tuple) and spec_n[0] == 'NARROW_TOS':
                        l_sl3 = _jvm_load_slot_of(body_g[0])
                        if l_sl3 is not None:
                            jvm_all_pure_ret_bis[bi_g] = (0xAC, ('NARROW_SLOT', l_sl3, spec_n[1]))
                            chg_jret = True
                        else:
                            c_it3 = _jvm_const_it_of(body_g[0])
                            if c_it3 is not None:
                                jvm_all_pure_ret_bis[bi_g] = (0xAC, ('CONST_IT', _narrow_int_it(c_it3, spec_n[1])))
                                chg_jret = True
    jvm_pure_ireturn_bis = {bi_r for bi_r, (rop_k, l_sl) in jvm_all_pure_ret_bis.items() if rop_k == 0xAC and l_sl is None}

    def _is_jvm_bool_ret_join(j_b, sl_b) -> bool:
        return (
            j_b == 'RET'
            or (sl_b is None and j_b in jvm_pure_ireturn_bis)
            or (sl_b is not None and jvm_all_pure_ret_bis.get(j_b) == (0xAC, sl_b))
        )

    jvm_bool_ret_lit_of_blk = {}
    for bi_k, (c_val, j_bi, slot_k) in bool_const_sole_succ.items():
        if _is_jvm_bool_ret_join(j_bi, slot_k):
            jvm_bool_ret_lit_of_blk[bi_k] = c_val
    pure_bool_expr_cond_bis = {
        cb
        for (j_bi, slot_k), arms in by_join_arm.items()
        if not _is_jvm_bool_ret_join(j_bi, slot_k) and (arms[0] or arms[1])
        for b_a in (arms[0] + arms[1])
        for cb in bool_arm_conds.get(b_a, ())
    }

    params, m_ret_desc = split_params(mdesc)
    loc0 = {}
    slot = 0
    if not (mflags & 0x0008):
        loc0[0] = (frozenset({'THIS'}), None)
        slot = 1
    for pi, pdesc in enumerate(params):
        loc0[slot] = (frozenset({('PARAM', pi)}), 'Z_VAL' if pdesc == 'Z' else None)
        slot += 2 if pdesc in ('J', 'D') else 1

    init_locks = (
        (frozenset({'CONST'}) if (mflags & 0x0008) else frozenset({'THIS'}),)
        if (mflags & 0x0020)
        else ()
    )
    in_states = {0: (loc0, (), init_locks)}
    work = collections.deque([0])
    in_work = {0}
    in_ords = {0: {}}
    cond_prov_of_blk = {}
    latest_const_taken = {}
    pruned_const_taken = None
    _missing = object()

    def _join_entry(a_it, b_it):
        if a_it is b_it and a_it is not None:
            return a_it
        joined = _join_prov_tag(a_it, b_it)
        if integer_uses is not None:
            return integer_uses.merge(a_it, b_it, joined)
        return joined

    def merge_into(target_bi, new_loc, new_stk, new_locks, new_ords):
        if target_bi is None:
            return
        prev = in_states.get(target_bi)
        m_ords, ord_chg = _merge_call_ords(in_ords.get(target_bi), new_ords)
        if ord_chg:
            in_ords[target_bi] = m_ords
        if prev is None:
            in_states[target_bi] = (dict(new_loc), tuple(new_stk), tuple(new_locks))
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)
            return
        old_loc, old_stk, old_locks = prev
        changed = ord_chg
        m_loc = None
        if old_loc != new_loc or None in old_loc.values():
            for k, nv in new_loc.items():
                ov = old_loc.get(k, _missing)
                if ov == nv and ov is not None:
                    continue
                if ov is _missing:
                    mj = _join_entry(None, nv)
                    if m_loc is None:
                        m_loc = dict(old_loc)
                    m_loc[k] = mj
                    changed = True
                else:
                    mj = _join_entry(ov, nv)
                    if mj != ov:
                        if m_loc is None:
                            m_loc = dict(old_loc)
                        m_loc[k] = mj
                        changed = True
            for k, ov in old_loc.items():
                if k not in new_loc:
                    mj = _join_entry(ov, None)
                    if mj != ov:
                        if m_loc is None:
                            m_loc = dict(old_loc)
                        m_loc[k] = mj
                        changed = True
        if m_loc is None:
            m_loc = old_loc
        m_stk = old_stk
        if len(old_stk) == len(new_stk) and (old_stk != new_stk or None in old_stk):
            m_stk = tuple(_join_entry(a, b) for a, b in zip(old_stk, new_stk))
            if m_stk != old_stk:
                changed = True
        m_locks = old_locks
        if len(new_locks) < len(old_locks):
            m_locks = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks[:len(new_locks)], new_locks))
            changed = True
        elif len(new_locks) == len(old_locks) and old_locks and (old_locks != new_locks or not all(old_locks)):
            cand_l = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks, new_locks))
            if cand_l != old_locks:
                m_locks = cand_l
                changed = True
        if changed:
            in_states[target_bi] = (m_loc, m_stk, m_locks)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    branch_exits = {}
    int_fields = collections.defaultdict(list)

    def sim_block(bi, record_out=None):
        # The convergence pass can visit a block many times. Only its final
        # incoming definitions are valid evidence for positional constants.
        ints = integer_uses if record_out is not None else None
        in_loc, in_stk, in_locks = in_states[bi]
        cur_loc = dict(in_loc)
        cur_ords = dict(in_ords.get(bi, ()))
        stk = list(in_stk)
        locks = list(in_locks)
        b_ins = block_insns[bi]
        last_cmp_prov = None
        last_cmp_pair = None

        def pop1():
            return stk.pop() if stk else (frozenset({'COMPUTED'}), None)

        def pop2_wide():
            a = pop1()
            b = pop1()
            return a if a[0] is not None else b

        def escape_arr(it):
            _escape_array(it, cur_loc, stk)

        for idx_in_b, (pc, npc, op, info, jtargets, falls) in enumerate(b_ins):
            no_throw = (
                op in (0x00, 0xA7, 0xA8, 0xC4, 0xC8, 0xC9, 0xAA, 0xAB, 0xB1)
                or (0x01 <= op <= 0x11)
                or (0x15 <= op <= 0x2D)
                or (0x36 <= op <= 0x4E)
                or (0x57 <= op <= 0x5F)
                or (0x84 <= op <= 0xA6)
                or op in (0xC6, 0xC7)
                or (
                    info is not None
                    and info[0] == 'call'
                    and info[1] == 'static'
                    and info[2].endswith('$AscThrows')
                    and info[3] == 'declared'
                    and info[4] == '()V'
                )
            )
            if record_out is None and exc_table and not no_throw:
                for sp, ep, hp, ct in exc_table:
                    if sp <= pc < ep:
                        hb = find_block(hp)
                        if hb != bi:
                            merge_into(hb, cur_loc, ((frozenset({'CAUGHT_EXC'}), None),), locks, cur_ords)
                        ct_cls = cp[cp[ct][1]][1] if ct and cp[ct] else None
                        if ct == 0 or ct_cls == 'java/lang/Throwable':
                            break

            ev_for_scope = None
            read_for_scope = None
            const_taken_bi = None
            if op == 0xC0:
                if record_out is not None and exc_table:
                    read_for_scope = ('cast', cls_desc_from_cp(struct.unpack_from('>H', code_bytes, pc + 1)[0]))
            elif op == 0x00 or op in (0xA7, 0xC8):
                pass
            elif op in (0xA8, 0xC9):
                stk.append((frozenset({'CONST'}), _lit_i(1)))
            elif op == 0x01:
                stk.append((frozenset({'NULL_ZERO'}), _lit_i(0)))
            elif op in (0x03, 0x0B):
                if (
                    op == 0x03
                    and idx_in_b == 0
                    and bi in bool_arm_conds
                    and (m_ret_desc == 'Z' or bi not in jvm_bool_ret_lit_of_blk)
                    and (
                        bi not in one_arm_bool_slot
                        or (one_arm_bool_slot[bi] in cur_loc and _is_z_compatible_tag(cur_loc[one_arm_bool_slot[bi]][1]))
                    )
                ):
                    u_cp = frozenset().union(*(cond_prov_of_blk.get(cb, frozenset()) for cb in bool_arm_conds[bi]))
                    non_lit = u_cp - _CONST_ONLY_PROV
                    if non_lit:
                        base_z0 = frozenset(non_lit) | ({'NULL_ZERO'} if (m_ret_desc == 'Z' and bi in jvm_bool_ret_lit_of_blk) else set())
                        stk.append((_widen_prov_set(base_z0), 'Z_VAL'))
                    else:
                        stk.append((frozenset({'NULL_ZERO'}), _lit_i(0)))
                else:
                    stk.append((frozenset({'NULL_ZERO'}), _lit_i(0) if op == 0x03 else _lit_f_bits(0)))
            elif op in (0x09, 0x0E):
                z = (frozenset({'NULL_ZERO'}), _lit_l(0) if op == 0x09 else _lit_d_bits(0))
                stk.extend((z, z))
            elif op == 0x02:
                stk.append((frozenset({'CONST'}), _lit_i(-1)))
            elif op in (0x04, 0x05, 0x06, 0x07, 0x08, 0x0C, 0x0D):
                if (
                    op == 0x04
                    and idx_in_b == 0
                    and bi in bool_arm_conds
                    and (m_ret_desc == 'Z' or bi not in jvm_bool_ret_lit_of_blk)
                    and (
                        bi not in one_arm_bool_slot
                        or (one_arm_bool_slot[bi] in cur_loc and _is_z_compatible_tag(cur_loc[one_arm_bool_slot[bi]][1]))
                    )
                ):
                    u_cp = frozenset().union(*(cond_prov_of_blk.get(cb, frozenset()) for cb in bool_arm_conds[bi]))
                    non_lit = u_cp - _CONST_ONLY_PROV
                    if non_lit:
                        base_z1 = frozenset(non_lit) | ({'CONST'} if (m_ret_desc == 'Z' and bi in jvm_bool_ret_lit_of_blk) else set())
                        stk.append((_widen_prov_set(base_z1), 'Z_VAL'))
                    else:
                        stk.append((frozenset({'CONST'}), _lit_i(1)))
                elif op <= 0x08:
                    stk.append((frozenset({'CONST'}), _lit_i(op - 0x03)))
                else:
                    stk.append((frozenset({'CONST'}), _lit_f_bits(0x3F800000 if op == 0x0C else 0x40000000)))
            elif op in (0x0A, 0x0F):
                c = (frozenset({'CONST'}), _lit_l(1) if op == 0x0A else _lit_d_bits(0x3FF0000000000000))
                stk.extend((c, c))
            elif op == 0x10:
                v = _b(code_bytes, pc + 1)[0]
                stk.append((frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_i(v)))
            elif op == 0x11:
                v = struct.unpack_from('>h', code_bytes, pc + 1)[0]
                stk.append((frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_i(v)))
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
                if ints is not None:
                    ints.add(('aget', acat), idx_it[1])
                if record_out is not None:
                    read_for_scope = ('aget', acat)
                    record_out['array_ops'].append(('aget', acat, arr_it[0], idx_it[0], None))
                    record_out['array_block_counts'][('aget', acat, bi)] += 1
                e = (frozenset({('ARRAY_ELEM', _prov_head(arr_it[0]), _prov_head(idx_it[0]))}), None)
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
                if op == 0x53:
                    escape_arr(val_it)
                idx_it = pop1()
                arr_it = pop1()
                acat = {
                    0x4F: 'I32', 0x51: 'I32', 0x50: 'W64', 0x52: 'W64',
                    0x53: 'REF', 0x54: 'BZ', 0x55: 'C', 0x56: 'S',
                }[op]
                if ints is not None:
                    ints.array_store(acat, idx_it[1], val_it[1])
                if _is_new_arr_tag(arr_it[1]) and idx_it[0] <= _CONST_ONLY_PROV:
                    if record_out is not None and ints is None:
                        seq = record_out.setdefault('array_inits', {}).setdefault((acat, arr_it[1], bi), [])
                        seq.append((_tag_int_val(idx_it[1]), val_it[0]))
                else:
                    ev_for_scope = ('aput', acat)
                    if record_out is not None:
                        record_out['array_ops'].append(('aput', acat, arr_it[0], idx_it[0], val_it[0]))
                        record_out['array_block_counts'][('aput', acat, bi)] += 1
            elif op == 0x57:
                pop1()
            elif op == 0x58:
                pop1()
                pop1()
            elif op == 0x59:
                top = stk[-1] if stk else (frozenset({'COMPUTED'}), None)
                stk.append(top)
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
                op_nm_j = _JVM_BIN_INT_OPS[op]
                if ints is not None:
                    ints.binary(op_nm_j, l_it[1], r_it[1])
                if record_out is not None:
                    ca = _canon_arith(op_nm_j, l_it[0], r_it[0], l_it[1], r_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                if _is_foldable_const(l_it[0], l_it[1]) and _is_foldable_const(r_it[0], r_it[1]):
                    stk.append(_eval_const_fold(op_nm_j, l_it[1], r_it[1]))
                elif op == 0x60 and _is_single_const(r_it[0]) and _tag_is_int_zero(r_it[1]):
                    stk.append(l_it)
                elif op == 0x60 and _is_single_const(l_it[0]) and _tag_is_int_zero(l_it[1]):
                    stk.append(r_it)
                elif op == 0x64 and _is_single_const(r_it[0]) and _tag_is_int_zero(r_it[1]):
                    stk.append(l_it)
                elif op == 0x82 and _tag_is_pos_one(r_it[1]) and l_it[0]:
                    stk.append((l_it[0], 'Z_VAL' if _is_z_compatible_tag(l_it[1]) else None))
                elif op == 0x82 and _tag_is_pos_one(l_it[1]) and r_it[0]:
                    stk.append((r_it[0], 'Z_VAL' if _is_z_compatible_tag(r_it[1]) else None))
                else:
                    zb_j = _z01_bitwise_join(op_nm_j, l_it, r_it)
                    stk.append(zb_j if zb_j is not None else _arith_comp_entry(op_nm_j, l_it, r_it))
            elif op in _JVM_BIN_WIDE_OPS:
                r_it = pop2_wide()
                l_it = pop2_wide()
                op_nm_w = _JVM_BIN_WIDE_OPS[op]
                if ints is not None:
                    ints.binary(op_nm_w, l_it[1], r_it[1])
                if record_out is not None:
                    ca = _canon_arith(op_nm_w, l_it[0], r_it[0], l_it[1], r_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                if _is_foldable_const(l_it[0], l_it[1]) and _is_foldable_const(r_it[0], r_it[1]):
                    e = _eval_const_fold(op_nm_w, l_it[1], r_it[1])
                elif op == 0x61 and _is_single_const(r_it[0]) and _tag_is_int_zero(r_it[1]):
                    e = l_it
                elif op == 0x61 and _is_single_const(l_it[0]) and _tag_is_int_zero(l_it[1]):
                    e = r_it
                elif op == 0x65 and _is_single_const(r_it[0]) and _tag_is_int_zero(r_it[1]):
                    e = l_it
                else:
                    e = _arith_comp_entry(op_nm_w, l_it, r_it)
                stk.extend((e, e))
            elif op in _JVM_SHIFT_WIDE_OPS:
                r_it = pop1()
                l_it = pop2_wide()
                op_nm_sw = _JVM_SHIFT_WIDE_OPS[op]
                if ints is not None:
                    ints.binary(op_nm_sw, l_it[1], r_it[1])
                if record_out is not None:
                    ca = _canon_arith(op_nm_sw, l_it[0], r_it[0], l_it[1], r_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                e = (
                    _eval_const_fold(op_nm_sw, l_it[1], r_it[1])
                    if (_is_foldable_const(l_it[0], l_it[1]) and _is_foldable_const(r_it[0], r_it[1]))
                    else _arith_comp_entry(op_nm_sw, l_it, r_it)
                )
                stk.extend((e, e))
            elif op in _JVM_UNARY_OPS:
                s_it = pop2_wide() if op in (0x75, 0x77) else pop1()
                op_nm_u = _JVM_UNARY_OPS[op]
                if record_out is not None:
                    ca = _canon_arith(op_nm_u, s_it[0], lhs_tag=s_it[1])
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                e = _eval_const_fold(op_nm_u, s_it[1]) if _is_foldable_const(s_it[0], s_it[1]) else _arith_comp_entry(op_nm_u, s_it)
                if op in (0x75, 0x77):
                    stk.extend((e, e))
                else:
                    stk.append(e)
            elif op in (0xBE, 0xC1):
                s_al = pop1()
                if op == 0xBE:
                    read_for_scope = ('length',)
                    stk.append((frozenset({_make_computed_atom('ARR_LEN', s_al[0])}), None))
                else:
                    stk.append((frozenset({'COMPUTED'}), 'Z_VAL'))
            elif op in (0x86, 0x8B, 0x91, 0x92, 0x93):
                s_it = pop1()
                if _is_foldable_const(s_it[0], s_it[1]):
                    iv_c = _tag_int_val(s_it[1])
                    if iv_c is not None and op in (0x91, 0x92, 0x93):
                        cv_o = ((iv_c + 128) % 256 - 128) if op == 0x91 else ((iv_c & 0xFFFF) if op == 0x92 else ((iv_c + 32768) % 65536 - 32768))
                        stk.append((frozenset({'NULL_ZERO' if cv_o == 0 else 'CONST'}), _lit_i(cv_o)))
                    elif iv_c is not None and op == 0x86:
                        fb_c = struct.unpack('>I', struct.pack('>f', float(iv_c)))[0]
                        stk.append((frozenset({'NULL_ZERO' if (fb_c & 0x7FFFFFFF) == 0 else 'CONST'}), _lit_f_bits(fb_c)))
                    else:
                        stk.append((s_it[0] or frozenset({'COMPUTED'}), _folded_entry(s_it[1])[1]))
                else:
                    stk.append((s_it[0] or frozenset({'COMPUTED'}), None))
            elif op in (0x8A, 0x8F):
                s_it = pop2_wide()
                if op == 0x8A and _is_foldable_const(s_it[0], s_it[1]) and _tag_int_val(s_it[1]) is not None:
                    db_l = struct.unpack('>Q', struct.pack('>d', float(_tag_int_val(s_it[1]))))[0]
                    e = (frozenset({'NULL_ZERO' if (db_l & 0x7FFFFFFFFFFFFFFF) == 0 else 'CONST'}), _lit_d_bits(db_l))
                else:
                    e = (s_it[0] or frozenset({'COMPUTED'}), _folded_entry(s_it[1])[1] if _is_foldable_const(s_it[0], s_it[1]) else None)
                stk.extend((e, e))
            elif op in (0x85, 0x87, 0x8C, 0x8D):
                s_it = pop1()
                if op == 0x85 and _is_foldable_const(s_it[0], s_it[1]) and _tag_int_val(s_it[1]) is not None:
                    iv_l = _tag_int_val(s_it[1])
                    e = (frozenset({'NULL_ZERO' if iv_l == 0 else 'CONST'}), _lit_l(iv_l))
                elif op == 0x87 and _is_foldable_const(s_it[0], s_it[1]) and _tag_int_val(s_it[1]) is not None:
                    db_i = struct.unpack('>Q', struct.pack('>d', float(_tag_int_val(s_it[1]))))[0]
                    e = (frozenset({'NULL_ZERO' if (db_i & 0x7FFFFFFFFFFFFFFF) == 0 else 'CONST'}), _lit_d_bits(db_i))
                elif op == 0x8D and _is_foldable_const(s_it[0], s_it[1]) and _tag_float_val(s_it[1]) is not None:
                    db_f = struct.unpack('>Q', struct.pack('>d', _tag_float_val(s_it[1])))[0]
                    e = (frozenset({'NULL_ZERO' if (db_f & 0x7FFFFFFFFFFFFFFF) == 0 else 'CONST'}), _lit_d_bits(db_f))
                else:
                    e = (s_it[0] or frozenset({'COMPUTED'}), _folded_entry(s_it[1])[1] if _is_foldable_const(s_it[0], s_it[1]) else None)
                stk.extend((e, e))
            elif op in (0x88, 0x89, 0x8E, 0x90):
                s_it = pop2_wide()
                if op == 0x88 and _is_foldable_const(s_it[0], s_it[1]) and _tag_int_val(s_it[1]) is not None:
                    iv_i = _s32(_tag_int_val(s_it[1]))
                    stk.append((frozenset({'NULL_ZERO' if iv_i == 0 else 'CONST'}), _lit_i(iv_i)))
                elif op == 0x89 and _is_foldable_const(s_it[0], s_it[1]) and _tag_int_val(s_it[1]) is not None:
                    fb_l = struct.unpack('>I', struct.pack('>f', float(_tag_int_val(s_it[1]))))[0]
                    stk.append((frozenset({'NULL_ZERO' if (fb_l & 0x7FFFFFFF) == 0 else 'CONST'}), _lit_f_bits(fb_l)))
                elif op == 0x90 and _is_foldable_const(s_it[0], s_it[1]) and _tag_double_val(s_it[1]) is not None:
                    fb_d = struct.unpack('>I', struct.pack('>f', _tag_double_val(s_it[1])))[0]
                    stk.append((frozenset({'NULL_ZERO' if (fb_d & 0x7FFFFFFF) == 0 else 'CONST'}), _lit_f_bits(fb_d)))
                else:
                    stk.append((s_it[0] or frozenset({'COMPUTED'}), _folded_entry(s_it[1])[1] if _is_foldable_const(s_it[0], s_it[1]) else None))
            elif op == 0x84:
                sl = code_bytes[pc + 1]
                delta = _b(code_bytes, pc + 2)[0]
                old_it = cur_loc.get(sl, (frozenset({'COMPUTED'}), None))
                op_inc = 'I_ADD' if delta > 0 else 'I_SUB'
                if ints is not None:
                    ints.binary('I_ADD', old_it[1], _lit_i(delta))
                if record_out is not None and delta != 0:
                    ca = _canon_arith(op_inc, old_it[0], frozenset({'CONST'}), old_it[1], _lit_i(abs(delta)))
                    if ca is not None:
                        record_out['arith_ops'].append(ca)
                cur_loc[sl] = (
                    _eval_const_fold('I_ADD', old_it[1], _lit_i(delta))
                    if (delta != 0 and _is_foldable_const(old_it[0], old_it[1]))
                    else (old_it if delta == 0 else _arith_comp_entry(op_inc, old_it, (frozenset({'CONST'}), _lit_i(abs(delta)))))
                )
            elif op in (0x95, 0x96):
                r_cmp, l_cmp = pop1(), pop1()
                cp_f = _widen_prov_set((l_cmp[0] or frozenset()) | (r_cmp[0] or frozenset()))
                last_cmp_prov = cp_f
                last_cmp_pair = ('FLOAT', l_cmp, r_cmp)
                stk.append((cp_f or frozenset({'COMPUTED'}), ('CMP_PAIR', 'FLOAT', l_cmp, r_cmp)))
            elif op in (0x94, 0x97, 0x98):
                r_cmp, l_cmp = pop2_wide(), pop2_wide()
                cp_w = _widen_prov_set((l_cmp[0] or frozenset()) | (r_cmp[0] or frozenset()))
                cdom_w = 'LONG' if op == 0x94 else 'DOUBLE'
                last_cmp_prov = cp_w
                last_cmp_pair = (cdom_w, l_cmp, r_cmp)
                stk.append((cp_w or frozenset({'COMPUTED'}), ('CMP_PAIR', cdom_w, l_cmp, r_cmp)))
            elif (0x99 <= op <= 0x9E) or op in (0xC6, 0xC7):
                p1 = pop1()
                p1_cmp = p1[1] if (0x99 <= op <= 0x9E and isinstance(p1[1], tuple) and len(p1[1]) == 4 and p1[1][0] == 'CMP_PAIR') else None
                eff_cmp = (p1_cmp[1], p1_cmp[2], p1_cmp[3]) if p1_cmp is not None else (last_cmp_pair if 0x99 <= op <= 0x9E else None)
                cp_u = ((eff_cmp[1][0] or frozenset()) | (eff_cmp[2][0] or frozenset())) if eff_cmp is not None else (p1[0] or frozenset())
                if record_out is not None and jtargets:
                    tb_j = find_block(jtargets[0])
                    fb_j = find_block(npc) if (falls and npc < n) else None
                    if tb_j is not None and fb_j is not None and tb_j != fb_j:
                        if 0x99 <= op <= 0x9E:
                            opk_j = {0x99: 'EQ', 0x9A: 'NE', 0x9B: 'LT', 0x9C: 'GE', 0x9D: 'GT', 0x9E: 'LE'}[op]
                            if eff_cmp is not None:
                                record_out['cond_branches'].append((bi, eff_cmp[0], opk_j, eff_cmp[1], eff_cmp[2], tb_j, fb_j))
                            else:
                                record_out['cond_branches'].append((bi, 'INT', opk_j, p1, (frozenset({'NULL_ZERO'}), _lit_i(0)), tb_j, fb_j))
                                if idx_in_b >= 1:
                                    ld_vc = _jvm_load_slot_of(b_ins[idx_in_b - 1])
                                    if ld_vc is not None:
                                        record_out['blk_var_cond'][bi] = (ld_vc, opk_j, 0, tb_j, fb_j)
                        else:
                            opk_j = 'EQ' if op == 0xC6 else 'NE'
                            record_out['cond_branches'].append((bi, 'REF', opk_j, p1, (frozenset({'NULL_ZERO'}), _lit_i(0)), tb_j, fb_j))
                            if idx_in_b >= 1:
                                ld_vc = _jvm_load_slot_of(b_ins[idx_in_b - 1])
                                if ld_vc is not None:
                                    record_out['blk_var_cond'][bi] = (ld_vc, opk_j, 0, tb_j, fb_j)
                last_cmp_prov = None
                last_cmp_pair = None
                if record_out is None:
                    if jtargets and falls and npc < n:
                        tb_c0, fb_c0 = find_block(jtargets[0]), find_block(npc)
                        if tb_c0 is not None and fb_c0 is not None and tb_c0 != fb_c0:
                            opk_c0 = (
                                {0x99: 'EQ', 0x9A: 'NE', 0x9B: 'LT', 0x9C: 'GE', 0x9D: 'GT', 0x9E: 'LE'}[op]
                                if 0x99 <= op <= 0x9E
                                else ('EQ' if op == 0xC6 else 'NE')
                            )
                            if eff_cmp is not None:
                                tk_c0 = _eval_const_cmp_pair(eff_cmp[0], opk_c0, eff_cmp[1], eff_cmp[2])
                            else:
                                tk_c0 = _eval_const_cmp_pair(
                                    'INT' if 0x99 <= op <= 0x9E else 'REF',
                                    opk_c0,
                                    p1,
                                    (frozenset({'NULL_ZERO'}), _lit_i(0)),
                                )
                            if tk_c0 is not None:
                                const_taken_bi = tb_c0 if tk_c0 else fb_c0
                    old_cp = cond_prov_of_blk.get(bi, frozenset())
                    new_cp = _widen_prov_set(old_cp | cp_u)
                    if new_cp != old_cp:
                        cond_prov_of_blk[bi] = new_cp
                        for arm_bi in cond_feeds_arms.get(bi, ()):
                            if arm_bi in in_states and arm_bi not in in_work:
                                in_work.add(arm_bi)
                                work.append(arm_bi)
            elif 0x9F <= op <= 0xA6:
                r_br, l_br = pop1(), pop1()
                if record_out is not None and jtargets:
                    tb_j = find_block(jtargets[0])
                    fb_j = find_block(npc) if (falls and npc < n) else None
                    if tb_j is not None and fb_j is not None and tb_j != fb_j:
                        if op <= 0xA4:
                            opk_j = {0x9F: 'EQ', 0xA0: 'NE', 0xA1: 'LT', 0xA2: 'GE', 0xA3: 'GT', 0xA4: 'LE'}[op]
                            if isinstance(l_br[1], tuple) and len(l_br[1]) == 4 and l_br[1][0] == 'CMP_PAIR' and _is_single_const(r_br[0]) and _tag_is_int_zero(r_br[1]):
                                _, cd_j, cl_j, cr_j = l_br[1]
                                record_out['cond_branches'].append((bi, cd_j, opk_j, cl_j, cr_j, tb_j, fb_j))
                            elif isinstance(r_br[1], tuple) and len(r_br[1]) == 4 and r_br[1][0] == 'CMP_PAIR' and _is_single_const(l_br[0]) and _tag_is_int_zero(l_br[1]):
                                _, cd_j, cl_j, cr_j = r_br[1]
                                flip_j = {'LT': 'GT', 'LE': 'GE', 'GT': 'LT', 'GE': 'LE', 'EQ': 'EQ', 'NE': 'NE'}[opk_j]
                                record_out['cond_branches'].append((bi, cd_j, flip_j, cl_j, cr_j, tb_j, fb_j))
                            else:
                                record_out['cond_branches'].append((bi, 'INT', opk_j, l_br, r_br, tb_j, fb_j))
                                if idx_in_b >= 2:
                                    i_m2, i_m1 = b_ins[idx_in_b - 2], b_ins[idx_in_b - 1]
                                    ld_l_vc = _jvm_load_slot_of(i_m2)
                                    ld_r_vc = _jvm_load_slot_of(i_m1)
                                    if (
                                        ld_l_vc is not None
                                        and (_jvm_const_it_of(i_m1) is not None or i_m1[2] == 0xB2)
                                        and _is_single_const(r_br[0])
                                        and _tag_int_val(r_br[1]) is not None
                                    ):
                                        record_out['blk_var_cond'][bi] = (ld_l_vc, opk_j, _tag_int_val(r_br[1]), tb_j, fb_j)
                                    elif (
                                        ld_r_vc is not None
                                        and (_jvm_const_it_of(i_m2) is not None or i_m2[2] == 0xB2)
                                        and _is_single_const(l_br[0])
                                        and _tag_int_val(l_br[1]) is not None
                                    ):
                                        fl_vc = {'LT': 'GT', 'LE': 'GE', 'GT': 'LT', 'GE': 'LE', 'EQ': 'EQ', 'NE': 'NE'}[opk_j]
                                        record_out['blk_var_cond'][bi] = (ld_r_vc, fl_vc, _tag_int_val(l_br[1]), tb_j, fb_j)
                        else:
                            opk_j = 'EQ' if op == 0xA5 else 'NE'
                            record_out['cond_branches'].append((bi, 'REF', opk_j, l_br, r_br, tb_j, fb_j))
                last_cmp_prov = None
                last_cmp_pair = None
                if record_out is None:
                    if jtargets and falls and npc < n and op <= 0xA4:
                        tb_c1, fb_c1 = find_block(jtargets[0]), find_block(npc)
                        if tb_c1 is not None and fb_c1 is not None and tb_c1 != fb_c1:
                            opk_c1 = {0x9F: 'EQ', 0xA0: 'NE', 0xA1: 'LT', 0xA2: 'GE', 0xA3: 'GT', 0xA4: 'LE'}[op]
                            tk_c1 = _eval_const_cmp_pair('INT', opk_c1, l_br, r_br)
                            if tk_c1 is not None:
                                const_taken_bi = tb_c1 if tk_c1 else fb_c1
                    cp_u = (r_br[0] or frozenset()) | (l_br[0] or frozenset())
                    old_cp = cond_prov_of_blk.get(bi, frozenset())
                    new_cp = _widen_prov_set(old_cp | cp_u)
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
                    record_out['blk_ret'][bi] = ('V', None, None)
            elif op in (0xAC, 0xAE, 0xB0):
                rv = pop1()
                if op == 0xB0:
                    escape_arr(rv)
                rcat = 'REF' if op == 0xB0 else 'I32'
                if record_out is not None:
                    record_out['returns'].append((rcat, rv[0], len(locks) - len(init_locks)))
                    r_tag = _lit_i(jvm_bool_ret_lit_of_blk[bi]) if (op == 0xAC and bi in jvm_bool_ret_lit_of_blk) else rv[1]
                    record_out['blk_ret'][bi] = (rcat, rv[0], r_tag)
                    if idx_in_b >= 1:
                        ld_rv_j = _jvm_load_slot_of(b_ins[idx_in_b - 1])
                        if ld_rv_j is None and op == 0xB0 and b_ins[idx_in_b - 1][2] == 0xC0 and idx_in_b >= 2:
                            ld_rv_j = _jvm_load_slot_of(b_ins[idx_in_b - 2])
                        if ld_rv_j is not None:
                            record_out['blk_ret_var'][bi] = ld_rv_j
            elif op in (0xAD, 0xAF):
                rv = pop2_wide()
                if record_out is not None:
                    record_out['returns'].append(('W64', rv[0], len(locks) - len(init_locks)))
                    record_out['blk_ret'][bi] = ('W64', rv[0], rv[1])
                    if idx_in_b >= 1:
                        ld_rv_w = _jvm_load_slot_of(b_ins[idx_in_b - 1])
                        if ld_rv_w is not None:
                            record_out['blk_ret_var'][bi] = ld_rv_w
            elif op == 0xC2:
                lk = pop1()
                locks.append(lk[0] or frozenset({'COMPUTED'}))
                if record_out is not None:
                    record_out['monitor_enters'].append(lk[0] or frozenset({'COMPUTED'}))
                    record_out['blk_events'][bi].append(('monitorenter',))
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
                size_it = pop1()
                if ints is not None:
                    ints.add(('length',), size_it[1])
                if record_out is not None and not (_is_single_const(size_it[0]) and _tag_is_nonneg_int(size_it[1])):
                    read_for_scope = ('new_array',)
                stk.append((frozenset({'NEW'}), ('NEW_ARR', pc)))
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
                    op_winc = 'I_ADD' if delta > 0 else 'I_SUB'
                    if ints is not None:
                        ints.binary('I_ADD', old_it[1], _lit_i(delta))
                    if record_out is not None and delta != 0:
                        ca = _canon_arith(op_winc, old_it[0], frozenset({'CONST'}), old_it[1], _lit_i(abs(delta)))
                        if ca is not None:
                            record_out['arith_ops'].append(ca)
                    cur_loc[widx] = (
                        _eval_const_fold('I_ADD', old_it[1], _lit_i(delta))
                        if (delta != 0 and _is_foldable_const(old_it[0], old_it[1]))
                        else (old_it if delta == 0 else _arith_comp_entry(op_winc, old_it, (frozenset({'CONST'}), _lit_i(abs(delta)))))
                    )
            elif op == 0xC5:
                for _ in range(info[1]):
                    pop1()
                stk.append((frozenset({'NEW'}), ('NEW_ARR', pc)))
            elif info is not None and info[0] in ('sget', 'sput', 'iget', 'iput'):
                fk, f_own, f_nm, fdesc = info
                w = 2 if fdesc in ('J', 'D') else 1
                if record_out is not None and fk in ('iput', 'sput') and stk:
                    if ints is not None:
                        ints.field(fk, f_nm, fdesc, stk[-1][1])
                    elif fdesc == 'I':
                        field = ('IFIELD' if fk == 'iput' else 'SFIELD', f_own, f_nm, fdesc)
                        int_fields[bi].append((field, stk[-1]))
                if fk == 'sget':
                    read_for_scope = ('fget', fk, f_own, f_nm, fdesc, f_own == this_cls)
                    if record_out is not None:
                        record_out['sgets'].append((f_own, f_nm, fdesc))
                        record_out.setdefault('block_sgets', {}).setdefault(bi, []).append((f_own, f_nm, fdesc))
                    if (f_own in BOX_TYPES or f_own == 'java/lang/Void') and f_nm == 'TYPE' and fdesc == 'Ljava/lang/Class;':
                        a = (frozenset({'CONST'}), None)
                    else:
                        a = (frozenset({('SFIELD', f_own, f_nm, fdesc)}), 'Z_VAL' if fdesc == 'Z' else None)
                    stk.extend([a] * w)
                elif fk == 'iget':
                    recv_f = pop1()
                    is_nn = bool(recv_f[0] and recv_f[0] <= frozenset({'THIS', 'NEW'}))
                    read_for_scope = ('fget', fk, f_own, f_nm, fdesc, is_nn)
                    a = (frozenset({('IFIELD', f_own, f_nm, fdesc)}), 'Z_VAL' if fdesc == 'Z' else None)
                    stk.extend([a] * w)
                elif fk == 'sput':
                    for _ in range(w):
                        escape_arr(pop1())
                    ev_for_scope = ('fput', 'sput', f_own, f_nm, fdesc, mname == '<clinit>' and f_own == this_cls)
                else:
                    for _ in range(w):
                        escape_arr(pop1())
                    recv_f = pop1()
                    is_nn = bool(recv_f[0] and recv_f[0] <= frozenset({'THIS', 'NEW'}))
                    ev_for_scope = ('fput', 'iput', f_own, f_nm, fdesc, is_nn)
            elif info is not None and info[0] == 'indy':
                _, bsm_own, dyn_desc, target = info
                a_s, r_s = _desc_slots(dyn_desc)
                for _ in range(a_s):
                    escape_arr(pop1())
                _, d_ret = split_params(dyn_desc)
                if bsm_own == 'java/lang/invoke/LambdaMetafactory':
                    rp = frozenset({'NEW'})
                elif bsm_own == 'java/lang/invoke/StringConcatFactory':
                    rp = frozenset({('CALL_RET', False, 'java/lang/StringBuilder', 'toString', '()Ljava/lang/String;', None)})
                else:
                    rp = frozenset({'CALL_RET'})
                stk.extend([(rp, 'Z_VAL' if d_ret == 'Z' else None)] * r_s)
                if record_out is not None:
                    record_out['indys'].append((bsm_own, dyn_desc, target))
            elif info is not None and info[0] == 'call':
                _, kind, c_own, c_nm, desc = info
                c_params, c_ret = split_params(desc)
                arg_its = [None] * len(c_params)
                arg_ps = [None] * len(c_params)
                for ai in range(len(c_params) - 1, -1, -1):
                    ait = pop2_wide() if c_params[ai] in ('J', 'D') else pop1()
                    escape_arr(ait)
                    arg_its[ai] = ait
                    arg_ps[ai] = ait[0]
                if ints is not None:
                    ints.call(c_nm, c_params, arg_its)
                if kind != 'static':
                    rit_c = pop1()
                    escape_arr(rit_c)
                    recv_p = rit_c[0]
                else:
                    recv_p = None
                is_exact_int_long_cmp = (
                    kind == 'static'
                    and (c_own, c_nm, desc) in (
                        ('java/lang/Long', 'compare', '(JJ)I'),
                        ('java/lang/Integer', 'compare', '(II)I'),
                    )
                    and len(arg_its) == 2
                )
                is_asc_cmp_call = c_own.endswith('$AscCmp') and c_nm in ('cmpl', 'cmpg') and len(arg_its) == 2
                if is_asc_cmp_call or is_exact_int_long_cmp:
                    cdom_a = (
                        'DOUBLE'
                        if c_params[0] == 'D'
                        else ('FLOAT' if c_params[0] == 'F' else ('LONG' if c_params[0] == 'J' else 'INT'))
                    )
                    last_cmp_prov = _widen_prov_set((arg_ps[0] or frozenset()) | (arg_ps[1] or frozenset()))
                    last_cmp_pair = (cdom_a, arg_its[0], arg_its[1])
                r_s = 0 if c_ret == 'V' else (2 if c_ret in ('J', 'D') else 1)
                is_synth_c_call = (
                    c_nm == 'asc_rethrow'
                    or (c_own.endswith('$AscThrows') and c_nm == 'declared')
                    or (c_own.endswith('$AscClass') and c_nm == 'of' and desc == '(Ljava/lang/String;)Ljava/lang/Class;')
                    or is_asc_cmp_call
                    or is_exact_int_long_cmp
                    or is_boxing(c_own, c_nm, desc)
                    or (c_own in _UNBOX_NUMBER_OWNERS and (c_nm, desc) in _UNBOX_NUMBER_METHODS)
                    or (c_own, c_nm, desc) in (
                        ('java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'),
                        ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'),
                    )
                    or (c_nm == 'getClass' and desc == '()Ljava/lang/Class;')
                )
                rcat_c = 'REF' if c_ret.startswith(('L', '[')) else c_ret
                ord_key_c = (
                    (True, c_own, c_nm, len(c_params), rcat_c)
                    if kind == 'static'
                    else (False, c_nm, len(c_params), rcat_c)
                )
                ord_c = (
                    None
                    if (not r_s or is_synth_c_call or is_string_builder(c_own, c_nm))
                    else _next_call_ord(cur_ords, ord_key_c)
                )
                if r_s:
                    if is_asc_cmp_call or is_exact_int_long_cmp:
                        rtag_c = ('CMP_PAIR', last_cmp_pair[0], last_cmp_pair[1], last_cmp_pair[2])
                    else:
                        rtag_c = 'Z_VAL' if c_ret == 'Z' else None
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
                    elif is_asc_cmp_call or is_exact_int_long_cmp:
                        rp = last_cmp_prov or frozenset({'COMPUTED'})
                    elif (
                        c_own, c_nm, desc
                    ) == ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'):
                        rp = frozenset({_make_computed_atom('ARR_LEN', arg_ps[0] if arg_ps else None)})
                    elif c_nm.startswith('access$') or c_nm == 'asc_rethrow':
                        rp = frozenset({'CALL_RET', 'IFIELD', 'SFIELD'})
                    else:
                        rp = frozenset({('CALL_RET', kind == 'static', c_own, c_nm, desc, ord_c)})
                    stk.extend([(rp, rtag_c)] * r_s)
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

            if record_out is not None and ints is None:
                access = read_for_scope or ev_for_scope
                _record_depth(record_out, access, locks)
                if access and exc_table and access[0] != 'athrow':
                    handlers = []
                    for sp, ep, hp, ct in exc_table:
                        if sp <= pc < ep and hp not in transparent and (ct or hp in finally_handler_hps):
                            if hp in filtered:
                                handlers.extend(filtered[hp])
                            else:
                                handlers.append(cls_desc_from_cp(ct) if ct else '@FINALLY')
                    _record_handlers(record_out, access, handlers)
            if record_out is not None and ev_for_scope is not None:
                if ints is None and not record_out['blk_events'].get(bi):
                    if ev_for_scope[0] == 'call':
                        record_out.setdefault('first_inputs', {})[bi] = tuple(arg_its)
                    elif ev_for_scope[0] == 'aput':
                        record_out.setdefault('first_inputs', {})[bi] = (arr_it, idx_it, val_it)
                record_out['blk_events'][bi].append(ev_for_scope)
                if locks:
                    record_out['locked_events'].append(ev_for_scope)
                can_forward = True
                consumed = False
                for sp, ep, hp, ct in exc_table:
                    if sp <= pc < ep:
                        if ct != 0:
                            # javac can cover a whole inner try with the outer
                            # catch. Keep that coverage for the handler itself
                            # and for all other occurrences of the same event.
                            if not consumed:
                                for caught in filtered.get(hp) or (cls_desc_from_cp(ct),):
                                    record_out['try_events'][caught].append(ev_for_scope)
                                if hp in consuming and cls_desc_from_cp(ct) == 'Ljava/lang/Throwable;':
                                    consumed = True
                        elif hp in finally_handler_hps:
                            record_out['finally_events'].append(ev_for_scope)
                        if (can_forward and hp in forwarded
                                and (not ct or cls_desc_from_cp(ct) == 'Ljava/lang/Throwable;')):
                            for outer in forwarded[hp]:
                                record_out['try_events'][outer].append(ev_for_scope)
                            # Any further catch-all is reachable only via
                            # this one's rethrow, not directly from pc.
                            can_forward = False

            if record_out is None and idx_in_b == len(b_ins) - 1:
                if const_taken_bi is not None:
                    latest_const_taken[bi] = const_taken_bi
                else:
                    latest_const_taken.pop(bi, None)
                if pruned_const_taken is not None and bi in pruned_const_taken:
                    merge_into(pruned_const_taken[bi], cur_loc, stk, locks, cur_ords)
                else:
                    for jt in jtargets:
                        merge_into(find_block(jt), cur_loc, stk, locks, cur_ords)
                    if falls and npc < n:
                        merge_into(find_block(npc), cur_loc, stk, locks, cur_ords)
            elif (
                record_out is not None
                and idx_in_b == len(b_ins) - 1
                and bi not in jvm_all_pure_ret_bis
            ):
                for nxt_jr in norm_succs[bi]:
                    if nxt_jr in jvm_all_pure_ret_bis:
                        rop_jr, l_sl_jr = jvm_all_pure_ret_bis[nxt_jr]
                        rcat_jr = {0xAC: 'I32', 0xAE: 'I32', 0xAD: 'W64', 0xAF: 'W64', 0xB0: 'REF'}[rop_jr]
                        ret_it_jr = None
                        if l_sl_jr is None and stk:
                            ret_it_jr = (rcat_jr, stk[-1][0], stk[-1][1])
                        elif isinstance(l_sl_jr, tuple) and l_sl_jr[0] == 'CONST_IT':
                            ret_it_jr = (rcat_jr, l_sl_jr[1][0], l_sl_jr[1][1])
                        elif isinstance(l_sl_jr, tuple) and l_sl_jr[0] == 'NARROW_TOS' and stk:
                            nw_jr = _narrow_int_it(stk[-1], l_sl_jr[1])
                            ret_it_jr = (rcat_jr, nw_jr[0], nw_jr[1])
                        elif isinstance(l_sl_jr, tuple) and l_sl_jr[0] == 'NARROW_SLOT':
                            nw_jr = _narrow_int_it(cur_loc.get(l_sl_jr[1], (frozenset({'COMPUTED'}), None)), l_sl_jr[2])
                            ret_it_jr = (rcat_jr, nw_jr[0], nw_jr[1])
                        elif isinstance(l_sl_jr, int):
                            v_loc_jr = cur_loc.get(l_sl_jr, (frozenset({'COMPUTED'}), None))
                            ret_it_jr = (rcat_jr, v_loc_jr[0], v_loc_jr[1])
                        if ret_it_jr is not None:
                            # A ternary can put ARETURN in a shared successor
                            # after ALOAD v, CHECKCAST on one incoming edge.
                            # Carry the slot, not just the merged value source,
                            # so only the tested local can refine to null.
                            if (
                                rop_jr == 0xB0 and l_sl_jr is None and len(b_ins) == 2
                                and b_ins[1][2] == 0xC0
                            ):
                                l_sl_jr = _jvm_load_slot_of(b_ins[0])
                            record_out['edge_ret'][(bi, nxt_jr)] = ret_it_jr
                            if isinstance(l_sl_jr, int):
                                record_out['edge_ret_var'][(bi, nxt_jr)] = l_sl_jr
                            if len(norm_succs[bi]) == 1 and bi not in record_out['blk_ret']:
                                record_out['blk_ret'][bi] = ret_it_jr
                                if isinstance(l_sl_jr, int):
                                    record_out['blk_ret_var'][bi] = l_sl_jr
        if record_out is not None and ints is None:
            # Preserve the actual 0/1 arm here. The provenance join uses
            # the guard as its boolean source on *both* edges.
            if bi in bool_const_sole_succ:
                val, target, slot = bool_const_sole_succ[bi]
                if target != 'RET':
                    if slot is not None:
                        cur_loc[slot] = (cur_loc.get(slot, (None,))[0], _lit_i(val))
                    elif stk:
                        stk[-1] = (stk[-1][0], _lit_i(val))
            branch_exits[bi] = (cur_loc, stk)

    while work:
        bi = work.popleft()
        in_work.discard(bi)
        sim_block(bi, record_out=None)

    if latest_const_taken:
        pruned_const_taken = dict(latest_const_taken)
        in_states = {0: (loc0, (), init_locks)}
        in_ords = {0: {}}
        cond_prov_of_blk.clear()
        work = collections.deque([0])
        in_work = {0}
        while work:
            bi = work.popleft()
            in_work.discard(bi)
            sim_block(bi, record_out=None)

    out = {
        'mflags': mflags,
        'has_switch_loop': has_switch_loop,
        'arith_ops': [],
        'array_ops': [],
        'array_block_counts': collections.Counter(),
        'returns': [],
        'monitor_enters': list(init_locks),
        'monitor_underflow': False,
        'locked_events': [],
        'try_events': collections.defaultdict(list),
        'finally_events': [],
        'has_finally_catchall': bool(finally_handler_hps),
        'explicit_catch_types': set(),
        'calls': [],
        'sgets': [],
        'indys': [],
        'cond_branches': [],
        'blk_events': collections.defaultdict(list),
        'blk_ret': {},
        'edge_ret': {},
        'blk_var_ops': {},
        'blk_var_cond': {},
        'blk_ret_var': {},
        'edge_ret_var': {},
        'norm_succs': {bi_s: tuple(sorted(ss)) for bi_s, ss in norm_succs.items()},
        'bool_ret_cond_prov': (
            _widen_prov_set(
                frozenset().union(
                    *(cond_prov_of_blk.get(cb, frozenset()) for bi_r in jvm_bool_ret_lit_of_blk for cb in bool_arm_conds.get(bi_r, ()))
                )
                - _CONST_ONLY_PROV
            )
            if len(set(jvm_bool_ret_lit_of_blk.values())) == 2
            else frozenset()
        ),
        'pure_bool_expr_cond_bis': pure_bool_expr_cond_bis,
        'exc_handler_bis': frozenset(hb_e for _, _, hp_e, _ in exc_table if (hb_e := find_block(hp_e)) is not None),
    }
    for _, _, hp, ct in exc_table:
        if ct != 0:
            out['explicit_catch_types'].update(filtered.get(hp) or (cls_desc_from_cp(ct),))
    for bi in sorted(in_states):
        b_ops_j = []
        bins_vj = block_insns[bi]
        for idx_vj, ins_vj in enumerate(bins_vj):
            st_vj = _jvm_store_slot_of(ins_vj)
            if st_vj is not None:
                prv_vj = bins_vj[idx_vj - 1] if idx_vj > 0 else None
                c_vj = _jvm_const_it_of(prv_vj) if prv_vj is not None else None
                ld_vj = _jvm_load_slot_of(prv_vj) if (prv_vj is not None and c_vj is None) else None
                if ld_vj is None and prv_vj is not None and prv_vj[2] == 0xC0 and idx_vj >= 2:
                    ld_vj = _jvm_load_slot_of(bins_vj[idx_vj - 2])
                if c_vj is not None and _tag_int_val(c_vj[1]) is not None:
                    b_ops_j.append(('CONST', st_vj, _tag_int_val(c_vj[1])))
                elif ld_vj is not None:
                    b_ops_j.append(('COPY', st_vj, ld_vj))
                else:
                    b_ops_j.append(('KILL', st_vj))
                if (
                    ins_vj[2] in (0x37, 0x39)
                    or (0x3F <= ins_vj[2] <= 0x42)
                    or (0x47 <= ins_vj[2] <= 0x4A)
                    or (ins_vj[2] == 0xC4 and code_bytes[ins_vj[0] + 1] in (0x37, 0x39))
                ):
                    b_ops_j.append(('KILL', st_vj + 1))
            else:
                _, d_ls_vj = _jvm_insn_local_use_def(code_bytes, ins_vj[0], ins_vj[2])
                for dl_vj in d_ls_vj:
                    b_ops_j.append(('KILL', dl_vj))
        if b_ops_j:
            out['blk_var_ops'][bi] = tuple(b_ops_j)
        if bi in jvm_bool_ret_lit_of_blk and bi not in out['blk_ret']:
            out['blk_ret'][bi] = ('I32', None, _lit_i(jvm_bool_ret_lit_of_blk[bi]))
        sim_block(bi, record_out=out)
    out['try_events'] = dict(out['try_events'])
    out['blk_events'] = dict(out['blk_events'])
    _prune_dead_noop_jvm_conds(out, block_insns, code_bytes, cp, exc_table, in_states, find_block)
    if branch_exits and out['cond_branches']:
        out['branch_writes'] = _join_writes(
            out, branch_exits, int_fields, block_insns,
            lambda ins: _jvm_insn_local_use_def(code_bytes, ins[0], ins[2]),
        )
    return out


def _jvm_insn_local_use_def(code_bytes, pc: int, op: int):
    if op in (0x15, 0x17, 0x19):
        return (code_bytes[pc + 1],), ()
    if op in (0x16, 0x18):
        s = code_bytes[pc + 1]
        return (s, s + 1), ()
    if 0x1A <= op <= 0x1D:
        return (op - 0x1A,), ()
    if 0x1E <= op <= 0x21:
        s = op - 0x1E
        return (s, s + 1), ()
    if 0x22 <= op <= 0x25:
        return (op - 0x22,), ()
    if 0x26 <= op <= 0x29:
        s = op - 0x26
        return (s, s + 1), ()
    if 0x2A <= op <= 0x2D:
        return (op - 0x2A,), ()
    if op in (0x36, 0x38, 0x3A):
        return (), (code_bytes[pc + 1],)
    if op in (0x37, 0x39):
        s = code_bytes[pc + 1]
        return (), (s, s + 1)
    if 0x3B <= op <= 0x3E:
        return (), (op - 0x3B,)
    if 0x3F <= op <= 0x42:
        s = op - 0x3F
        return (), (s, s + 1)
    if 0x43 <= op <= 0x46:
        return (), (op - 0x43,)
    if 0x47 <= op <= 0x4A:
        s = op - 0x47
        return (), (s, s + 1)
    if 0x4B <= op <= 0x4E:
        return (), (op - 0x4B,)
    if op == 0x84:
        s = code_bytes[pc + 1]
        return (s,), (s,)
    if op == 0xC4:
        sub = code_bytes[pc + 1]
        s = struct.unpack_from('>H', code_bytes, pc + 2)[0]
        if sub in (0x15, 0x17, 0x19):
            return (s,), ()
        if sub in (0x16, 0x18):
            return (s, s + 1), ()
        if sub in (0x36, 0x38, 0x3A):
            return (), (s,)
        if sub in (0x37, 0x39):
            return (), (s, s + 1)
        if sub == 0x84:
            return (s,), (s,)
    return (), ()


def _is_pure_nonthrowing_jvm_op(code_bytes, pc: int, op: int, cp) -> bool:
    if (
        op in (0x00, 0xA7, 0xC6, 0xC7, 0xC8)
        or (0x01 <= op <= 0x11)
        or (0x15 <= op <= 0x2D)
        or (0x36 <= op <= 0x4E)
        or (0x57 <= op <= 0x5F)
        or (0x99 <= op <= 0xA6)
    ):
        return True
    if op in (0x12, 0x13, 0x14):
        ci = code_bytes[pc + 1] if op == 0x12 else struct.unpack_from('>H', code_bytes, pc + 1)[0]
        ce = cp[ci] if ci < len(cp) else None
        return bool(ce is not None and ce[0] in (3, 4, 5, 6, 8))
    if (0x60 <= op <= 0x6B) or (0x74 <= op <= 0x98):
        return True
    if op == 0xC4:
        return code_bytes[pc + 1] in (0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x84)
    return False


def _initializer_shift(dex, cls, normalize):
    """Check stores omitted from the ordinary post-publication array stream.

    javac can implement filled-new-array with a sequence of xastore. Bound
    missing stores using *all* stores on both sides, so losing a fresh-array
    tag in a merge is harmless. Never order writes across blocks/allocations.
    """
    if not dex.get('array_inits'):
        return None

    def totals(scan):
        result = collections.Counter()
        for (kind, _, _), entries in scan.get('array_inits', {}).items():
            result[kind] += len(entries)
        result.update(ac for op, ac, *_ in scan['array_ops'] if op == 'aput')
        return result

    original, compiled = totals(dex), totals(cls)
    for kind in dict.fromkeys(k[0] for k in dex['array_inits']):
        if original[kind] > compiled[kind]:
            return 'initializer_store_missing', kind, original[kind], compiled[kind]

    def blocks(scan, is_class):
        for (kind, _, _), entries in scan.get('array_inits', {}).items():
            if len(entries) > 1 and all(index is not None for index, _ in entries):
                yield [(kind, index, tuple(sorted(normalize(value, is_class) or (), key=repr)))
                       for index, value in entries]

    shift = _effect_permutation(blocks(dex, False), blocks(cls, True))
    if shift:
        return ('initializer_store_order', *shift[1:])
    return None


def _record_depth(out, event, locks):
    """Keep total counts too. A shared tail can duplicate a locked access."""
    if event is not None and event[0] in ('fget', 'fput', 'call', 'aget', 'aput', 'length'):
        depths = out.setdefault('access_depths', collections.Counter())
        depths[(event, len(locks))] += 1


def _record_handlers(out, event, handlers):
    """Associate all simultaneous handlers with one occurrence, including
    accesses before the first try or after the last try. Exception-table
    splitting must not turn one access into multiple observations.
    """
    counts = out.setdefault('access_handlers', collections.Counter())
    counts[(event, tuple(dict.fromkeys(handlers)))] += 1


def _coverage_shift(dex, cls, normalize):
    """Compare occurrences only when the same number of sites survived."""
    def grouped(counts, is_class):
        result = collections.defaultdict(collections.Counter)
        for (event, region), count in counts.items():
            key = normalize(event, is_class)
            if key is not None:
                result[key][region] += count
        return result

    d = grouped(dex, False)
    c = grouped(cls, True)
    for key in sorted(d.keys() & c.keys(), key=repr):
        if d[key] != c[key] and sum(d[key].values()) == sum(c[key].values()):
            return key, sorted(d[key].items()), sorted(c[key].items())


def _join_writes(scan, exits, fields, blocks, use_def):
    """Record the two values that reach a common use, without slot numbers.

    A DEX register at a merge can be a Java local or a value on javac's
    operand stack. Compare only slot definitions read before a subsequent
    overwrite. A write to a state field (e.g. a coroutine's label) is itself
    observable. A split, cycle or unknown value cannot prove a reversal.
    """
    succs = scan['norm_succs']
    reads = {}

    def chain(start, guard):
        path = {}
        node, prev = start, guard
        while node != guard and node not in path and len(path) < 32:
            path[node] = prev
            outgoing = succs.get(node, ())
            if len(outgoing) != 1:
                break
            prev, node = node, outgoing[0]
        return path

    def live_at(join):
        if join not in reads:
            live, killed = set(), set()
            for block in chain(join, None):
                for ins in blocks[block]:
                    uses, defs = use_def(ins)
                    live.update(r for r in uses if r not in killed)
                    killed.update(defs)
            reads[join] = live
        return reads[join]

    def state_stores(path, join):
        found = {}
        for node in path:
            if node == join:
                break
            for name, value in fields.get(node, ()):
                found[name] = value
        return found

    writes = {}
    for guard, _, _, _, _, taken, fall in scan['cond_branches']:
        if taken == fall:
            continue
        left, right = chain(taken, guard), chain(fall, guard)
        join = next((b for b in left if b in right), None)
        if join is None or left[join] not in exits or right[join] not in exits:
            continue
        lt, ls = exits[left[join]]
        rt, rs = exits[right[join]]
        pairs = []
        for slot in live_at(join):
            if slot in lt and slot in rt and lt[slot] != rt[slot]:
                pairs.append(('local', lt[slot], rt[slot]))
        if len(ls) == len(rs):
            pairs.extend(('local', x, y) for x, y in zip(ls, rs) if x != y)
        if fields:
            lf, rf = state_stores(left, join), state_stores(right, join)
            for field in lf.keys() | rf.keys():
                if lf.get(field) != rf.get(field):
                    pairs.append((field, lf.get(field), rf.get(field)))
        if pairs:
            writes[guard] = pairs
    return writes


def _choice_orientations(scan, normalize, is_class):
    """Index live assignments and first actions by predicate and alternative pair."""
    writes = scan.get('branch_writes', {})
    guards = {}

    def value(entry):
        if entry is None:
            return ('no_store',)
        prov, tag = entry
        literal = _tag_int_val(tag)
        if literal is not None:
            return ('int', literal)
        atoms = normalize(prov, is_class)
        if not atoms:
            return None
        if len(atoms) > 1:
            return ('merged', tuple(sorted(atoms, key=repr)))
        atom = next(iter(atoms))
        if atom == 'NULL_ZERO':
            return ('int', 0)
        if atom in ('THIS', 'CALL_RET', 'IFIELD', 'SFIELD') or isinstance(atom, tuple):
            return ('source', atom)
        return None

    result = collections.defaultdict(collections.Counter)
    for block, kind, op, lhs, rhs, taken, fall in scan['cond_branches']:
        if rhs is None or kind not in ('INT', 'REF', 'LONG'):
            continue
        l, r = value(lhs), value(rhs)
        if l is None or r is None or l == r:
            continue
        reverse = op in ('NE', 'GE', 'LE')
        if op in ('EQ', 'NE'):
            if (l == ('int', 1) and rhs[1] == 'Z_VAL') or (r == ('int', 1) and lhs[1] == 'Z_VAL'):
                reverse = not reverse
                l, r = (l if r == ('int', 1) else r), ('int', 0)
            guard = ('EQ', *sorted((l, r), key=repr))
        elif op in ('LT', 'GE', 'GT', 'LE'):
            if op in ('GT', 'LE'):
                l, r = r, l
            guard = ('LT', l, r)
        else:
            continue
        guards[block] = (guard, reverse, taken, fall)
        for target, yes, no in writes.get(block, ()):
            a, b = value(yes), value(no)
            if a is None or b is None or a == b:
                continue
            if target != 'local':
                target = value((frozenset({target}), None))
                if target is None:
                    continue
            pair = tuple(sorted((a, b), key=repr))
            result[(guard, target, pair)][(b if reverse else a) == pair[0]] += 1

    def first(start, origin):
        # Never look past a second decision, or use the destination of a
        # switch as evidence about which case will execute.
        node = start
        seen = {origin}
        while node not in seen and len(seen) <= 32:
            seen.add(node)
            events = scan['blk_events'].get(node)
            if events:
                event = events[0]
                if event[0] == 'call':
                    _, mode, owner, name, desc = event
                    head = ('CALL_RET', mode == 'static', owner, name, desc, 0)
                    callee = value((frozenset({head}), None))
                    if not callee or callee == ('source', 'CALL_RET'):
                        return None
                    inputs = scan.get('first_inputs', {}).get(node, ())
                    return ('call', callee, tuple(map(value, inputs)))
                if event[0] == 'fput':
                    _, mode, owner, name, desc = event[:5]
                    head = ('IFIELD' if mode == 'iput' else 'SFIELD', owner, name, desc)
                    return ('store', value((frozenset({head}), None)))
                if event[0] == 'aput':
                    inputs = scan.get('first_inputs', {}).get(node, ())
                    return (*event, tuple(map(value, inputs)))
                return event
            if node in guards:
                return ('test', guards[node][0])
            if node in scan['blk_ret']:
                kind, ps, tag = scan['blk_ret'][node]
                return ('return', kind, value((ps, tag)))
            successors = scan['norm_succs'].get(node, ())
            if len(successors) != 1:
                return None
            node = successors[0]
        return None

    for block, (guard, reverse, taken, fall) in guards.items():
        a, b = first(taken, block), first(fall, block)
        if a is None or b is None or a == b:
            continue
        pair = tuple(sorted((a, b), key=repr))
        result[(guard, 'next', pair)][(b if reverse else a) == pair[0]] += 1
    return result


def _bipartite_mismatch(d_items, c_items, compatible):
    """Inject DEX sites into distinct compatible class sites in input order.

    A long initializer often repeats a few array operations thousands of
    times. Keep one bit per candidate, with separate bits for duplicate
    sites. Traversal follows the same left-to-right augmenting paths as
    recursive DFS, including which unmatched pair is reported on failure.
    The caller checks counts and any extra class sites separately.
    """
    if len(d_items) <= len(c_items) and all(compatible(d, c) for d, c in zip(d_items, c_items)):
        return None
    columns = {}
    for i, item in enumerate(c_items):
        columns[item] = columns.get(item, 0) | (1 << i)
    masks = {}
    for item in d_items:
        if item not in masks:
            masks[item] = sum(bits for other, bits in columns.items() if compatible(item, other))

    owners = [-1] * len(c_items)
    for source in range(len(d_items)):
        path = [source]
        edges = []
        visited = 0
        while path:
            candidates = masks[d_items[path[-1]]] & ~visited
            if not candidates:
                path.pop()
                if edges:
                    edges.pop()
                continue
            first = candidates & -candidates
            visited |= first
            target = first.bit_length() - 1
            edges.append(target)
            if owners[target] < 0:
                for u, v in zip(path, edges):
                    owners[v] = u
                break
            path.append(owners[target])
        else:
            free = next((i for i, owner in enumerate(owners) if owner < 0), None)
            return (d_items[source], c_items[free] if free is not None else None)
    return None


def _reversed_operands(dex_ops, class_ops):
    """Prove a change in direction without pairing blocks by layout.

    Even in a dispatch loop the same two exact input sets can reach an
    ordered operation. Compare both orientations together. A copied tail,
    an unknown operand or a different producer cannot establish a swap.
    """
    def directions(ops):
        return collections.Counter(
            (op, left, right) for op, left, right in ops
            if op in _NON_COMM_OPS and left and right and left != right
        )

    expected = directions(dex_ops)
    if not expected:
        return False, None
    actual = directions(class_ops)
    compared = False
    for key, count in expected.items():
        op, left, right = key
        other = op, right, left
        if count + expected[other] != actual[key] + actual[other]:
            continue
        compared = True
        if count > actual[key]:
            return True, (
                'operand_reversed', op, _fmt_prov(left), _fmt_prov(right),
                (count, expected[other]), (actual[key], actual[other]),
            )
    return compared, None


def _reversed_choice(dex_scan, cls_scan, normalize):
    """A forward proof works even for switch loops and inlined bodies.

    Unlike a whole-method comparison it does not require their control
    flow graphs to match. Extra or unknown choices prove nothing.
    """
    if not dex_scan.get('cond_branches') or not cls_scan.get('cond_branches'):
        return False, None
    original = _choice_orientations(dex_scan, normalize, False)
    compared = False
    if original:
        compiled = _choice_orientations(cls_scan, normalize, True)
        for key in sorted(original.keys() & compiled.keys(), key=repr):
            d, c = original[key], compiled[key]
            if sum(d.values()) != sum(c.values()):
                continue
            compared = True
            if d != c:
                kind = 'branch_action_reversed' if key[1] == 'next' else 'branch_write_reversed'
                return True, (kind, key, d[True], c[True])
    return compared, None


def _prune_dead_noop_jvm_conds(out: dict, block_insns: list, code_bytes, cp, exc_table: list, in_states: dict, find_block):
    cbrs = out.get('cond_branches')
    if not cbrs:
        return
    cur_succs = dict(out['norm_succs'])
    collapsed_bis = set()

    def _follow_goto(b_id):
        cur = b_id
        for _ in range(4):
            bins_g = block_insns[cur]
            if len(bins_g) == 1 and bins_g[0][2] in (0xA7, 0xC8) and len(cur_succs.get(cur, ())) == 1:
                nxt = cur_succs[cur][0]
                if nxt == cur:
                    break
                cur = nxt
            elif cur in collapsed_bis and not bins_g[:-1] and len(cur_succs.get(cur, ())) == 1:
                nxt = cur_succs[cur][0]
                if nxt == cur:
                    break
                cur = nxt
            else:
                break
        return cur

    def _join_has_empty_stack(join_b) -> bool:
        st_j = in_states.get(join_b)
        return st_j is not None and len(st_j[1]) == 0

    def _blk_pure_candidate(b_id, join_b) -> bool:
        if b_id == join_b or b_id in out['blk_events'] or b_id in out['blk_ret']:
            return False
        if not _join_has_empty_stack(join_b):
            return False
        ss = cur_succs.get(b_id, ())
        if len(ss) != 1 or _follow_goto(ss[0]) != join_b:
            return False
        ins_slice = block_insns[b_id][:-1] if b_id in collapsed_bis else block_insns[b_id]
        return all(_is_pure_nonthrowing_jvm_op(code_bytes, ins_t[0], ins_t[2], cp) for ins_t in ins_slice)

    has_cand = False
    for bi_x, _, _, _, _, tb_x, fb_x in cbrs:
        te_x, fe_x = _follow_goto(tb_x), _follow_goto(fb_x)
        if (te_x == fe_x and _join_has_empty_stack(te_x)) or _blk_pure_candidate(te_x, fe_x) or _blk_pure_candidate(fe_x, te_x):
            has_cand = True
            break
    if not has_cand:
        return

    exc_succs = collections.defaultdict(set)
    if exc_table:
        for b_i, bins_i in enumerate(block_insns):
            if not bins_i:
                continue
            b_p0, b_p1 = bins_i[0][0], bins_i[-1][1]
            for sp, ep, hp, _ in exc_table:
                if b_p0 < ep and sp < b_p1:
                    hb = find_block(hp)
                    if hb is not None:
                        exc_succs[b_i].add(hb)

    n_blks = len(block_insns)
    for _ in range(8):
        blk_gen = [set() for _ in range(n_blks)]
        blk_kill = [set() for _ in range(n_blks)]
        for b_i, bins_i in enumerate(block_insns):
            ins_eff = bins_i[:-1] if b_i in collapsed_bis else bins_i
            g_s, k_s = set(), set()
            for pc_i, _, op_i, _, _, _ in ins_eff:
                u_ls, d_ls = _jvm_insn_local_use_def(code_bytes, pc_i, op_i)
                for ul in u_ls:
                    if ul not in k_s:
                        g_s.add(ul)
                k_s.update(d_ls)
            blk_gen[b_i] = g_s
            blk_kill[b_i] = k_s

        live_in = [set() for _ in range(n_blks)]
        chg_l = True
        while chg_l:
            chg_l = False
            for b_i in range(n_blks - 1, -1, -1):
                if not block_insns[b_i]:
                    continue
                l_out = set()
                for s_i in cur_succs.get(b_i, ()):
                    l_out.update(live_in[s_i])
                for eh_i in exc_succs.get(b_i, ()):
                    l_out.update(live_in[eh_i])
                new_in = blk_gen[b_i] | (l_out - blk_kill[b_i])
                if new_in != live_in[b_i]:
                    live_in[b_i] = new_in
                    chg_l = True

        collapsed_round = False
        kept_cbrs = []
        for br_item in cbrs:
            bi_x, _, _, _, _, tb_x, fb_x = br_item
            te_x, fe_x = _follow_goto(tb_x), _follow_goto(fb_x)
            join_target = None
            if te_x == fe_x and _join_has_empty_stack(te_x):
                join_target = te_x
            elif _blk_pure_candidate(te_x, fe_x) and blk_kill[te_x].isdisjoint(live_in[fe_x]):
                join_target = fe_x
            elif _blk_pure_candidate(fe_x, te_x) and blk_kill[fe_x].isdisjoint(live_in[te_x]):
                join_target = te_x
            if join_target is not None:
                collapsed_bis.add(bi_x)
                cur_succs[bi_x] = (join_target,)
                collapsed_round = True
            else:
                kept_cbrs.append(br_item)
        cbrs = kept_cbrs
        if not collapsed_round or not cbrs:
            break

    if collapsed_bis:
        out['cond_branches'] = cbrs
        out['norm_succs'] = cur_succs
        vcond_p = out.get('blk_var_cond')
        if vcond_p:
            for cbi_p in collapsed_bis:
                vcond_p.pop(cbi_p, None)


def _is_pure_nonthrowing_dex_op(op: int) -> bool:
    if op in (0x00, 0x1A, 0x1B) or (0x01 <= op <= 0x09) or (0x12 <= op <= 0x19) or (0x28 <= op <= 0x3D) or (0x7B <= op <= 0x8F):
        return True
    if 0x90 <= op <= 0xAF:
        return op not in (0x93, 0x94, 0x9E, 0x9F)
    if 0xB0 <= op <= 0xCF:
        return op not in (0xB3, 0xB4, 0xBE, 0xBF)
    if 0xD0 <= op <= 0xE2:
        return op not in (0xD3, 0xD4, 0xDB, 0xDC)
    return False


def _prune_dead_noop_dex_conds(
    out: dict, block_insns: list, buf, regs_size: int, tries_list: list, find_block, dex=None, this_reg: int = -1,
    static_read_key=None,
):
    cbrs = out.get('cond_branches')
    if not cbrs:
        return
    cur_succs = dict(out['norm_succs'])
    collapsed_bis = set()
    safe_this_reg = this_reg
    if safe_this_reg >= 0:
        for bins_chk in block_insns:
            for _, _, ip_chk, op_chk, _, _ in bins_chk:
                _, d_chk = _dex_insn_use_def(buf, ip_chk, op_chk, regs_size)
                if safe_this_reg in d_chk:
                    safe_this_reg = -1
                    break
            if safe_this_reg < 0:
                break

    this_already_held = safe_this_reg >= 0 and (
        bool(out.get('mflags', 0) & 0x20020)
        or bool(
            block_insns
            and block_insns[0]
            and block_insns[0][0][3] == 0x1D
            and buf[block_insns[0][0][2] + 1] == safe_this_reg
        )
    )

    def _is_pure_dex_ins(ins_t) -> bool:
        ip_p, op_p = ins_t[2], ins_t[3]
        if _is_pure_nonthrowing_dex_op(op_p):
            return True
        if 0x52 <= op_p <= 0x58 and safe_this_reg >= 0 and (buf[ip_p + 1] >> 4) == safe_this_reg:
            return True
        if 0x60 <= op_p <= 0x66:
            return True
        return False

    def _follow_goto(b_id):
        cur = b_id
        for _ in range(8):
            bins_g = block_insns[cur]
            if len(bins_g) == 1 and bins_g[0][3] in (0x28, 0x29, 0x2A) and len(cur_succs.get(cur, ())) == 1:
                nxt = cur_succs[cur][0]
                if nxt == cur:
                    break
                cur = nxt
            elif cur in collapsed_bis and not bins_g[:-1] and len(cur_succs.get(cur, ())) == 1:
                nxt = cur_succs[cur][0]
                if nxt == cur:
                    break
                cur = nxt
            else:
                break
        return cur

    def _is_reentrant_empty_this_mon(b_id) -> bool:
        if not this_already_held or out['blk_events'].get(b_id) != [('monitorenter',)]:
            return False
        ins_sl = block_insns[b_id][:-1] if b_id in collapsed_bis else block_insns[b_id]
        if not (len(ins_sl) == 2 or (len(ins_sl) == 3 and ins_sl[2][3] in (0x28, 0x29, 0x2A))):
            return False
        return (
            ins_sl[0][3] == 0x1D
            and ins_sl[1][3] == 0x1E
            and buf[ins_sl[0][2] + 1] == safe_this_reg
            and buf[ins_sl[1][2] + 1] == safe_this_reg
        )

    def _pure_chain_to_join(start_b, join_b):
        cur = _follow_goto(start_b)
        if cur == join_b:
            return None
        chain = []
        seen = {join_b}
        for _ in range(4):
            if cur in seen or cur in out['blk_ret']:
                return None
            if not _is_reentrant_empty_this_mon(cur):
                if cur in out['blk_events']:
                    return None
                ins_sl = block_insns[cur][:-1] if cur in collapsed_bis else block_insns[cur]
                if not all(_is_pure_dex_ins(ins_t) for ins_t in ins_sl):
                    return None
            ss = cur_succs.get(cur, ())
            if len(ss) != 1:
                return None
            seen.add(cur)
            chain.append(cur)
            nxt = _follow_goto(ss[0])
            if nxt == join_b:
                return tuple(chain)
            cur = nxt
        return None

    # Fast bail-out if no branch in the method even structurally resembles a converging diamond
    has_cand = False
    for bi_x, _, _, _, _, tb_x, fb_x in cbrs:
        te_x, fe_x = _follow_goto(tb_x), _follow_goto(fb_x)
        if te_x == fe_x or _pure_chain_to_join(te_x, fe_x) is not None or _pure_chain_to_join(fe_x, te_x) is not None:
            has_cand = True
            break
    if not has_cand:
        return

    exc_succs = collections.defaultdict(set)
    if tries_list:
        for b_i, bins_i in enumerate(block_insns):
            if not bins_i:
                continue
            b_u0, b_u1 = bins_i[0][0], bins_i[-1][1]
            for ts, te, h_pairs in tries_list:
                if b_u0 < te and ts < b_u1:
                    for _, ha in h_pairs:
                        hb = find_block(ha)
                        if hb is not None:
                            exc_succs[b_i].add(hb)

    n_blks = len(block_insns)
    for _ in range(8):
        blk_gen = [set() for _ in range(n_blks)]
        blk_kill = [set() for _ in range(n_blks)]
        for b_i, bins_i in enumerate(block_insns):
            ins_eff = bins_i[:-1] if b_i in collapsed_bis else bins_i
            g_s, k_s = set(), set()
            for _, _, ip_i, op_i, _, _ in ins_eff:
                u_rs, d_rs = _dex_insn_use_def(buf, ip_i, op_i, regs_size)
                for ur in u_rs:
                    if ur not in k_s:
                        g_s.add(ur)
                k_s.update(d_rs)
            blk_gen[b_i] = g_s
            blk_kill[b_i] = k_s

        live_in = [set() for _ in range(n_blks)]
        chg_l = True
        while chg_l:
            chg_l = False
            for b_i in range(n_blks - 1, -1, -1):
                if not block_insns[b_i]:
                    continue
                l_out = set()
                for s_i in cur_succs.get(b_i, ()):
                    l_out.update(live_in[s_i])
                for eh_i in exc_succs.get(b_i, ()):
                    l_out.update(live_in[eh_i])
                new_in = blk_gen[b_i] | (l_out - blk_kill[b_i])
                if new_in != live_in[b_i]:
                    live_in[b_i] = new_in
                    chg_l = True

        collapsed_round = False
        kept_cbrs = []
        for br_item in cbrs:
            bi_x, _, _, _, _, tb_x, fb_x = br_item
            te_x, fe_x = _follow_goto(tb_x), _follow_goto(fb_x)
            join_target = None
            pruned_chain = ()
            if te_x == fe_x:
                join_target = te_x
            else:
                ch_tf = _pure_chain_to_join(te_x, fe_x)
                if ch_tf is not None:
                    ck_tf = set().union(*(blk_kill[bk] for bk in ch_tf))
                    eh_live_tf = set().union(*(live_in[eh] for bk in ch_tf for eh in exc_succs.get(bk, ())))
                    if ck_tf.isdisjoint(live_in[fe_x] | eh_live_tf):
                        join_target = fe_x
                        pruned_chain = ch_tf
                if join_target is None:
                    ch_ft = _pure_chain_to_join(fe_x, te_x)
                    if ch_ft is not None:
                        ck_ft = set().union(*(blk_kill[bk] for bk in ch_ft))
                        eh_live_ft = set().union(*(live_in[eh] for bk in ch_ft for eh in exc_succs.get(bk, ())))
                        if ck_ft.isdisjoint(live_in[te_x] | eh_live_ft):
                            join_target = te_x
                            pruned_chain = ch_ft
            if pruned_chain and static_read_key is not None:
                # A dead *result* does not make a class initialization or
                # volatile read unobservable. Retain the predicate and its
                # selected arm, including reads kept by both compilers.
                guarded = {}
                for block in pruned_chain:
                    for _, _, pos, op, _, _ in block_insns[block]:
                        if 0x60 <= op <= 0x66:
                            field = dex.get_field(_H(buf, pos + 2)[0])
                            key = static_read_key(field.cls.fullname[1:-1], field.name, field.type.descriptor)
                            if key is not None:
                                guarded.setdefault(block, []).append(key)
                if guarded:
                    out.setdefault('guarded_sgets', {}).update(guarded)
                    kept_cbrs.append(br_item)
                    continue
            if join_target is not None:
                collapsed_bis.add(bi_x)
                cur_succs[bi_x] = (join_target,)
                for p_bk in pruned_chain:
                    if _is_reentrant_empty_this_mon(p_bk):
                        out['blk_events'].pop(p_bk, None)
                collapsed_round = True
            else:
                kept_cbrs.append(br_item)
        cbrs = kept_cbrs
        if not collapsed_round or not cbrs:
            break

    if collapsed_bis:
        out['cond_branches'] = cbrs
        out['norm_succs'] = cur_succs
        vcond_p = out.get('blk_var_cond')
        if vcond_p:
            for cbi_p in collapsed_bis:
                vcond_p.pop(cbi_p, None)


def _empty_method_scan():
    return {
        'mflags': 0,
        'has_switch_loop': False,
        'arith_ops': [],
        'xor1_ops': [],
        'dead_nonzero_divrem': [],
        'array_ops': [],
        'returns': [],
        'monitor_enters': [],
        'monitor_underflow': False,
        'locked_events': [],
        'try_events': {},
        'finally_events': [],
        'has_finally_catchall': False,
        'explicit_catch_types': set(),
        'calls': [],
        'sgets': [],
        'indys': [],
        'cond_branches': [],
        'blk_events': {},
        'blk_ret': {},
        'edge_ret': {},
        'blk_var_ops': {},
        'blk_var_cond': {},
        'blk_ret_var': {},
        'edge_ret_var': {},
        'norm_succs': {},
        'pure_bool_expr_cond_bis': set(),
    }


def _redundant_catch_type(routes, missing, retained, is_subtype):
    """A subtype can disappear only if a later same-handler supertype in the same
    try row catches it with no intervening handler pointing elsewhere."""
    seen = False
    for row in routes:
        for i, (typ, handler) in enumerate(row):
            if typ != missing:
                continue
            found_parent = False
            for j in range(i + 1, len(row)):
                parent_raw, other = row[j]
                if other != handler:
                    return False
                parent = 'Ljava/lang/Throwable;' if parent_raw is None else parent_raw
                if parent in retained and is_subtype(missing, parent):
                    found_parent = True
                    break
            if not found_parent:
                return False
            seen = True
    return seen


def scan_dex_method_expr_and_scopes(
    dex, method, synth_methods=frozenset(), const_sfield_fn=None, *, integer_uses=None, static_read_key=None,
):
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
    self_cls_desc = method.cls.fullname
    self_cls_int = self_cls_desc[1:-1] if self_cls_desc.startswith('L') else self_cls_desc
    mname_dex = method.name
    proto = dex.get_prototype(method.proto_idx)
    m_ret_desc = dex.get_type(proto.return_type_idx).descriptor
    param_descs = [p.descriptor for p in proto.parameters_type]
    reg0 = {}
    cur_r = regs_size - ins_size
    this_reg = -1
    if not is_static:
        this_reg = cur_r
        reg0[cur_r] = (frozenset({'THIS'}), None)
        cur_r += 1
    for pi, pdesc in enumerate(param_descs):
        e = (frozenset({('PARAM', pi)}), 'Z_VAL' if pdesc == 'Z' else None)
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

    copied_bits = {}
    d_handlers = collections.defaultdict(list)
    for ts, te, hs in tries_list:
        for _, addr in hs:
            d_handlers[find_block(addr)].append((find_block(ts), te))
    for bi_d, bins_d in enumerate(block_insns):
        if not bi_d or not bins_d or bi_d in d_handlers:
            continue
        last = bins_d[-1][3]
        body = bins_d[:-1] if last in (0x28, 0x29, 0x2A, 0x0F) else bins_d
        if last == 0x0F and len(body) == 1:
            target = 'RET'
        elif len(d_norm_succs[bi_d]) == 1 and 1 <= len(body) <= 4:
            target = next(iter(d_norm_succs[bi_d]))
        else:
            continue
        bits = {}
        copies = set()
        for ins in body:
            ip, op = ins[2:4]
            if 0x01 <= op <= 0x03:
                uses, defs = _dex_insn_use_def(buf, ip, op, regs_size)
                reg = defs[0]
                bit = bits.get(uses[0])
                if bit is None:
                    bit = _dex_reaching_bit(buf, block_insns, d_norm_preds, d_handlers, d_norm_preds[bi_d], uses[0])
                copies.add(reg)
            else:
                pair = _dex_bit_assignment(buf, ins)
                if not pair:
                    break
                bit, reg = pair
            if bit not in (0, 1) or reg in bits:
                break
            bits[reg] = bit
        else:
            if target == 'RET' and buf[bins_d[-1][2] + 1] not in bits:
                continue
            d_bool_sole_succ[bi_d] = [(val, target, dst) for dst, val in bits.items()]
            for dst in copies:
                copied_bits[bi_d, dst] = bits[dst]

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

    def _d_is_goto_tramp(b_idx):
        bins_t = block_insns[b_idx]
        return len(bins_t) == 1 and bins_t[0][3] in (0x28, 0x29, 0x2A) and bool(d_norm_preds[b_idx])

    def _d_eff_preds(b_idx):
        res = set()
        for p1 in d_norm_preds[b_idx]:
            if _d_is_goto_tramp(p1):
                for p2 in d_norm_preds[p1]:
                    if _d_is_goto_tramp(p2):
                        res.update(d_norm_preds[p2])
                    else:
                        res.add(p2)
            else:
                res.add(p1)
        return res

    def _d_eff_succs(b_idx):
        res = set()
        for s1 in d_norm_succs[b_idx]:
            if _d_is_goto_tramp(s1):
                for s2 in d_norm_succs[s1]:
                    if _d_is_goto_tramp(s2):
                        res.update(d_norm_succs[s2])
                    else:
                        res.add(s2)
            else:
                res.add(s1)
        return res

    def _d_collect_cond_chain(seed_ps, term_s):
        cset = set(seed_ps)
        allowed = set(cset) | set(term_s)
        for _ in range(6):
            added = False
            for cb in list(cset):
                for pq in _d_eff_preds(cb):
                    if pq not in cset and d_blk_ends_cond.get(pq, False):
                        eff_s = _d_eff_succs(pq)
                        if eff_s and eff_s <= allowed:
                            cset.add(pq)
                            allowed.add(pq)
                            added = True
            if not added:
                break
        return frozenset(cset)

    d_by_join = collections.defaultdict(lambda: {0: [], 1: []})
    d_ep_of_arm = {}
    for bi_d, entries_d in d_bool_sole_succ.items():
        ep_d = _d_eff_preds(bi_d)
        if ep_d and any(d_blk_ends_cond.get(p, False) for p in ep_d):
            d_ep_of_arm[bi_d] = ep_d
            for cv_d, j_d, reg_d in entries_d:
                d_by_join[(j_d, reg_d)][cv_d].append(bi_d)

    d_bool_arm_conds = {}
    d_cond_feeds_arms = collections.defaultdict(set)
    for (j_d, reg_d), arms_d in d_by_join.items():
        if arms_d[0] and arms_d[1]:
            all_arms_d = set(arms_d[0]) | set(arms_d[1])
            seed_ps_d = {p for b in all_arms_d for p in d_ep_of_arm[b] if d_blk_ends_cond.get(p, False)} - all_arms_d
            if seed_ps_d:
                fc = _d_collect_cond_chain(seed_ps_d, all_arms_d)
                for b_a in all_arms_d:
                    d_bool_arm_conds[(b_a, reg_d)] = fc
                for cb in fc:
                    d_cond_feeds_arms[cb].update(all_arms_d)
        # As on the JVM side, a conditional move from a constant
        # register does not turn the destination into the tested value.
        elif (integer_uses is None and j_d != 'RET'
              and len(arms_d[0]) + len(arms_d[1]) == 1):
            b_arm = (arms_d[0] or arms_d[1])[0]
            # Exclude `return-object` (`0x11`): `const/4 r, 0` feeding `return-object` is `null`, never boolean!
            is_ref_ret_join = isinstance(j_d, int) and len(block_insns[j_d]) == 1 and block_insns[j_d][0][3] == 0x11
            ep_arm = d_ep_of_arm[b_arm]
            if (b_arm, reg_d) in copied_bits:
                other = d_norm_preds[j_d] - {b_arm}
                if not other or j_d in d_handlers:
                    continue
                previous = _dex_reaching_bit(buf, block_insns, d_norm_preds, d_handlers, other, reg_d)
                if previous != 1 - copied_bits[b_arm, reg_d]:
                    continue
            if not is_ref_ret_join and all(d_blk_ends_cond.get(p, False) for p in ep_arm) and all(
                j_d in _d_eff_succs(p) or _d_eff_succs(p) <= (ep_arm | {b_arm, j_d}) for p in ep_arm
            ):
                fc = _d_collect_cond_chain(ep_arm, {b_arm, j_d})
                d_bool_arm_conds[(b_arm, reg_d)] = fc
                for cb in fc:
                    d_cond_feeds_arms[cb].add(b_arm)

    # Carry only the assignments selected by a proven materialization.
    # Direct constants and all three widths of move have identical semantics.
    bit_sites = {
        ins[2]: (dst, val, d_bool_arm_conds[block, dst])
        for block, entries in d_bool_sole_succ.items()
        for ins, (val, _, dst) in zip(block_insns[block], entries)
        if (block, dst) in d_bool_arm_conds
    }

    def _dex_move_dst_src(ins_t):
        ip_m, op_m = ins_t[2], ins_t[3]
        if op_m in (0x01, 0x04, 0x07):
            b1_m = buf[ip_m + 1]
            return (b1_m & 0xF, b1_m >> 4)
        if op_m in (0x02, 0x05, 0x08):
            return (buf[ip_m + 1], _H(buf, ip_m + 2)[0])
        if op_m in (0x03, 0x06, 0x09):
            return (_H(buf, ip_m + 2)[0], _H(buf, ip_m + 4)[0])
        return None

    dex_all_pure_ret_bis = {}
    for bi_r, bins_r in enumerate(block_insns):
        if len(bins_r) == 1 and bins_r[0][3] in (0x0F, 0x10, 0x11):
            dex_all_pure_ret_bis[bi_r] = (bins_r[0][3], buf[bins_r[0][2] + 1])
        elif len(bins_r) == 2 and bins_r[1][3] in (0x0F, 0x10, 0x11):
            rop_dr = bins_r[1][3]
            rreg_dr = buf[bins_r[1][2] + 1]
            mv_ds = _dex_move_dst_src(bins_r[0])
            if mv_ds is not None and mv_ds[0] == rreg_dr:
                dex_all_pure_ret_bis[bi_r] = (rop_dr, mv_ds[1])
            elif bins_r[0][3] == 0x1E:
                dex_all_pure_ret_bis[bi_r] = (rop_dr, rreg_dr)
            elif rop_dr == 0x0F and bins_r[0][3] in (0x8D, 0x8E, 0x8F):
                b1_n = buf[bins_r[0][2] + 1]
                if (b1_n & 0xF) == rreg_dr:
                    dex_all_pure_ret_bis[bi_r] = (0x0F, ('NARROW_REG', b1_n >> 4, bins_r[0][3]))
    chg_dret = True
    while chg_dret:
        chg_dret = False
        for bi_g, bins_g in enumerate(block_insns):
            if bi_g in dex_all_pure_ret_bis or not bins_g or len(d_norm_succs[bi_g]) != 1:
                continue
            nxt_g = next(iter(d_norm_succs[bi_g]))
            if nxt_g not in dex_all_pure_ret_bis:
                continue
            rop_dn, spec_dn = dex_all_pure_ret_bis[nxt_g]
            if len(bins_g) == 1 and bins_g[0][3] in (0x28, 0x29, 0x2A):
                dex_all_pure_ret_bis[bi_g] = (rop_dn, spec_dn)
                chg_dret = True
                continue
            if len(bins_g) == 1 or (len(bins_g) == 2 and bins_g[1][3] in (0x28, 0x29, 0x2A)):
                if bins_g[0][3] == 0x1E:
                    dex_all_pure_ret_bis[bi_g] = (rop_dn, spec_dn)
                    chg_dret = True
                    continue
                mv_g = _dex_move_dst_src(bins_g[0])
                if mv_g is not None:
                    if isinstance(spec_dn, int) and spec_dn == mv_g[0]:
                        dex_all_pure_ret_bis[bi_g] = (rop_dn, mv_g[1])
                        chg_dret = True
                    elif isinstance(spec_dn, tuple) and spec_dn[0] == 'NARROW_REG' and spec_dn[1] == mv_g[0]:
                        dex_all_pure_ret_bis[bi_g] = (0x0F, ('NARROW_REG', mv_g[1], spec_dn[2]))
                        chg_dret = True
                elif rop_dn == 0x0F and bins_g[0][3] in (0x8D, 0x8E, 0x8F) and isinstance(spec_dn, int):
                    b1_gn = buf[bins_g[0][2] + 1]
                    if (b1_gn & 0xF) == spec_dn:
                        dex_all_pure_ret_bis[bi_g] = (0x0F, ('NARROW_REG', b1_gn >> 4, bins_g[0][3]))
                        chg_dret = True
    dex_pure_ret_bis = {
        bi_r: sp_r
        for bi_r, (rop_r, sp_r) in dex_all_pure_ret_bis.items()
        if rop_r == 0x0F and isinstance(sp_r, int)
    }
    dex_bool_ret_lit_of_blk = {}
    for bi_d, entries_d in d_bool_sole_succ.items():
        for cv_d, j_d, reg_d in entries_d:
            if j_d == 'RET' or (j_d in dex_pure_ret_bis and dex_pure_ret_bis[j_d] == reg_d):
                dex_bool_ret_lit_of_blk[bi_d] = cv_d
    d_pure_bool_expr_cond_bis = {
        cb
        for (j_d, reg_d), arms_d in d_by_join.items()
        if j_d != 'RET' and not (j_d in dex_pure_ret_bis and dex_pure_ret_bis[j_d] == reg_d) and (arms_d[0] or arms_d[1])
        for b_a in (arms_d[0] + arms_d[1])
        for cb in d_bool_arm_conds.get((b_a, reg_d), ())
    }

    # Classify DEX `tdesc is None` catch-all handlers:
    # - monitor-exit + throw cleanup handlers
    # - finally cleanup handlers (end in `throw` without monitor-exit)
    # - explicit `catch (Throwable t)` handlers (do NOT rethrow)
    # In ALL rethrowing cases (`monitor-exit + throw` AND `finally + throw`), forward transitively
    # to any outer catch handler covering the rethrow instruction(s).
    synth_cleanup_bis = set()
    catchall_rethrow_outer = {}
    # Preserve handler precedence through cleanup chains. Sorting the
    # descriptors can place RuntimeException before SecurityException,
    # falsely shadowing a reachable handler.
    catchall_rethrow_next_ca = collections.defaultdict(dict)
    explicit_throwable_catchalls = set()
    finally_catchalls = set()
    seen_ca_addrs = set()
    for _, _, h_pairs in tries_list:
        for tdesc, h_addr in h_pairs:
            if tdesc is None and h_addr not in seen_ca_addrs:
                seen_ca_addrs.add(h_addr)
                hb = find_block(h_addr)
                if hb is None:
                    continue
                has_mon_exit = False
                has_side_effect = False
                rethrow_us = []
                visited_h = set()
                hq = [hb]
                while hq and len(visited_h) < 16:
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
                if rethrow_us:
                    if has_mon_exit:
                        synth_cleanup_bis.update(visited_h)
                        if has_side_effect:
                            finally_catchalls.add(h_addr)
                    else:
                        finally_catchalls.add(h_addr)
                    outer_ts = {}
                    for ru in sorted(rethrow_us):
                        for ts2, te2, hp2 in tries_list:
                            if ts2 <= ru < te2:
                                for td2, ha2 in hp2:
                                    if td2 is not None:
                                        outer_ts[td2] = None
                                    elif ha2 != h_addr:
                                        catchall_rethrow_next_ca[h_addr][ha2] = None
                    if outer_ts:
                        catchall_rethrow_outer[h_addr] = outer_ts
                else:
                    explicit_throwable_catchalls.add(h_addr)
    for ha_src, next_cas in catchall_rethrow_next_ca.items():
        cur_ot = catchall_rethrow_outer.setdefault(ha_src, {})
        for ha_dst in next_cas:
            if ha_dst in explicit_throwable_catchalls:
                cur_ot['Ljava/lang/Throwable;'] = None
            elif ha_dst in finally_catchalls:
                cur_ot['@FINALLY'] = None
    for _ in range(4):
        prog = False
        for ha_src, next_cas in catchall_rethrow_next_ca.items():
            cur_ot = catchall_rethrow_outer.setdefault(ha_src, {})
            for ha_dst in next_cas:
                add_ot = catchall_rethrow_outer.get(ha_dst, ())
                if any(t not in cur_ot for t in add_ot):
                    cur_ot.update(add_ot)
                    prog = True
        if not prog:
            break
    catchall_rethrow_outer = {k: tuple(v) for k, v in catchall_rethrow_outer.items() if v}

    init_locks = (
        (frozenset({'CONST'}) if is_static else frozenset({'THIS'}),)
        if (mflags & 0x0020)
        else ()
    )
    in_states = {0: (reg0, (None, None), init_locks)}
    work = collections.deque([0])
    in_work = {0}
    d_cond_prov_of_blk = {}
    d_latest_const_taken = {}
    d_pruned_const_taken = None
    in_ords = {0: {}}
    _d_missing = object()

    def _join_reg(a_it, b_it):
        if a_it is b_it and a_it is not None:
            return a_it
        joined = _join_prov_tag(a_it, b_it)
        if integer_uses is not None:
            return integer_uses.merge(a_it, b_it, joined)
        return joined

    def merge_into(target_bi, new_regs, new_res, new_locks, new_ords):
        if target_bi is None:
            return
        prev = in_states.get(target_bi)
        m_ords, ord_chg = _merge_call_ords(in_ords.get(target_bi), new_ords)
        if ord_chg:
            in_ords[target_bi] = m_ords
        if prev is None:
            in_states[target_bi] = (dict(new_regs), new_res, tuple(new_locks))
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)
            return
        old_regs, old_res, old_locks = prev
        changed = ord_chg
        m_regs = None
        if old_regs != new_regs or None in old_regs.values():
            for k, nv in new_regs.items():
                ov = old_regs.get(k, _d_missing)
                if ov == nv and ov is not None:
                    continue
                if ov is _d_missing:
                    mj = _join_reg(None, nv)
                    if m_regs is None:
                        m_regs = dict(old_regs)
                    m_regs[k] = mj
                    changed = True
                else:
                    mj = _join_reg(ov, nv)
                    if mj != ov:
                        if m_regs is None:
                            m_regs = dict(old_regs)
                        m_regs[k] = mj
                        changed = True
            for k, ov in old_regs.items():
                if k not in new_regs:
                    mj = _join_reg(ov, None)
                    if mj != ov:
                        if m_regs is None:
                            m_regs = dict(old_regs)
                        m_regs[k] = mj
                        changed = True
        if m_regs is None:
            m_regs = old_regs
        if old_res is new_res and old_res[0] is not None:
            m_res = old_res
        else:
            m_res = _join_reg(old_res, new_res) if (old_res[0] is not None and new_res[0] is not None) else (None, None)
            if m_res != old_res:
                changed = True
        m_locks = old_locks
        if len(new_locks) < len(old_locks):
            m_locks = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks[:len(new_locks)], new_locks))
            changed = True
        elif len(new_locks) == len(old_locks) and old_locks and (old_locks != new_locks or not all(old_locks)):
            cand_l = tuple(_prov_join(a, b) or frozenset({'COMPUTED'}) for a, b in zip(old_locks, new_locks))
            if cand_l != old_locks:
                m_locks = cand_l
                changed = True
        if changed:
            in_states[target_bi] = (m_regs, m_res, m_locks)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    branch_exits = {}
    int_fields = collections.defaultdict(list)

    def _dex_reg_dead_after(start_bi: int, start_idx: int, def_regs: tuple) -> bool:
        """True iff every register in ``def_regs`` is never read on any normal or
        exceptional path after ``block_insns[start_bi][start_idx]`` before overwrite.
        """
        todo = []
        seen = set()

        def _scan_from(b_idx: int, from_idx: int, live: frozenset) -> bool:
            cur = live
            bins_cur = block_insns[b_idx]
            for k in range(from_idx, len(bins_cur)):
                u_k, _, ip_k, op_k, _, _ = bins_cur[k]
                uses_k, defs_k = _dex_insn_use_def(buf, ip_k, op_k, regs_size)
                for r in uses_k:
                    if r in cur:
                        return False
                if tries_list:
                    for ts, te, h_pairs in tries_list:
                        if ts <= u_k < te:
                            for tdesc, h_addr in h_pairs:
                                hb = find_block(h_addr)
                                if hb is not None and (hb, cur) not in seen:
                                    seen.add((hb, cur))
                                    todo.append((hb, cur))
                                if tdesc in (None, 'Ljava/lang/Throwable;'):
                                    break
                if defs_k:
                    cur = cur - frozenset(defs_k)
                    if not cur:
                        return True
            for sb in d_norm_succs[b_idx]:
                if (sb, cur) not in seen:
                    seen.add((sb, cur))
                    todo.append((sb, cur))
            return True

        if not _scan_from(start_bi, start_idx + 1, frozenset(def_regs)):
            return False
        while todo:
            if len(seen) > 512:
                return False
            b_idx, cur = todo.pop()
            if not _scan_from(b_idx, 0, cur):
                return False
        return True

    def sim_dex_block(bi, record_out=None):
        # The convergence pass can visit a block many times. Only its final
        # incoming definitions are valid evidence for positional constants.
        ints = integer_uses if record_out is not None else None
        in_regs, in_res, in_locks = in_states[bi]
        cur_regs = dict(in_regs)
        cur_ords = dict(in_ords.get(bi, ()))
        last_res = in_res
        locks = list(in_locks)
        b_ins = block_insns[bi]
        d_cmp_regs = {}
        d_cmp_pairs = {}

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
                                merge_into(hb, cur_regs, (None, None), locks, cur_ords)
                            if tdesc in (None, 'Ljava/lang/Throwable;'):
                                break

            ev_for_scope = None
            read_for_scope = None
            d_const_taken_bi = None
            if op == 0x1F:
                if record_out is not None and tries_list:
                    read_for_scope = ('cast', dex.get_type(_H(buf, ipos + 2)[0]).descriptor)
            elif op == 0x00 or op == 0x26 or (0x28 <= op <= 0x2C):
                pass
            elif 0x32 <= op <= 0x3D:
                if op <= 0x37:
                    r1 = buf[ipos + 1] & 0xF
                    r2 = (buf[ipos + 1] >> 4) & 0xF
                    it1, it2 = get_r(r1), get_r(r2)
                    cp_d = _widen_prov_set(it1[0] | it2[0])
                    opk_d = {0x32: 'EQ', 0x33: 'NE', 0x34: 'LT', 0x35: 'GE', 0x36: 'GT', 0x37: 'LE'}[op]
                    if jtargets:
                        tb_d = find_block(jtargets[0])
                        fb_d = find_block(nu) if (falls and nu < insns_size) else None
                        if tb_d is not None and fb_d is not None and tb_d != fb_d:
                            if isinstance(it1[1], tuple) and len(it1[1]) == 4 and it1[1][0] == 'CMP_PAIR' and _is_single_const(it2[0]) and _tag_is_int_zero(it2[1]):
                                _, cd_d, cl_d, cr_d = it1[1]
                                if record_out is not None:
                                    record_out['cond_branches'].append((bi, cd_d, opk_d, cl_d, cr_d, tb_d, fb_d))
                                else:
                                    tk_dc = _eval_const_cmp_pair(cd_d, opk_d, cl_d, cr_d)
                                    if tk_dc is not None:
                                        d_const_taken_bi = tb_d if tk_dc else fb_d
                            elif isinstance(it2[1], tuple) and len(it2[1]) == 4 and it2[1][0] == 'CMP_PAIR' and _is_single_const(it1[0]) and _tag_is_int_zero(it1[1]):
                                _, cd_d, cl_d, cr_d = it2[1]
                                flip_d = {'LT': 'GT', 'LE': 'GE', 'GT': 'LT', 'GE': 'LE', 'EQ': 'EQ', 'NE': 'NE'}[opk_d]
                                if record_out is not None:
                                    record_out['cond_branches'].append((bi, cd_d, flip_d, cl_d, cr_d, tb_d, fb_d))
                                else:
                                    tk_dc = _eval_const_cmp_pair(cd_d, flip_d, cl_d, cr_d)
                                    if tk_dc is not None:
                                        d_const_taken_bi = tb_d if tk_dc else fb_d
                            elif record_out is not None:
                                record_out['cond_branches'].append((bi, 'INT', opk_d, it1, it2, tb_d, fb_d))
                                if _is_single_const(it2[0]) and _tag_int_val(it2[1]) is not None:
                                    record_out['blk_var_cond'][bi] = (r1, opk_d, _tag_int_val(it2[1]), tb_d, fb_d)
                                elif _is_single_const(it1[0]) and _tag_int_val(it1[1]) is not None:
                                    fl_d2 = {'LT': 'GT', 'LE': 'GE', 'GT': 'LT', 'GE': 'LE', 'EQ': 'EQ', 'NE': 'NE'}[opk_d]
                                    record_out['blk_var_cond'][bi] = (r2, fl_d2, _tag_int_val(it1[1]), tb_d, fb_d)
                            else:
                                tk_dc = _eval_const_cmp_pair('INT', opk_d, it1, it2)
                                if tk_dc is not None:
                                    d_const_taken_bi = tb_d if tk_dc else fb_d
                else:
                    r1 = buf[ipos + 1]
                    it1 = get_r(r1)
                    it1_cmp = it1[1] if (isinstance(it1[1], tuple) and len(it1[1]) == 4 and it1[1][0] == 'CMP_PAIR') else None
                    eff_dc = (it1_cmp[1], it1_cmp[2], it1_cmp[3]) if it1_cmp is not None else d_cmp_pairs.get(r1)
                    cp_d = (
                        _widen_prov_set((eff_dc[1][0] or frozenset()) | (eff_dc[2][0] or frozenset()))
                        if eff_dc is not None
                        else (d_cmp_regs.get(r1) or it1[0])
                    )
                    opk_d = {0x38: 'EQ', 0x39: 'NE', 0x3A: 'LT', 0x3B: 'GE', 0x3C: 'GT', 0x3D: 'LE'}[op]
                    if jtargets:
                        tb_d = find_block(jtargets[0])
                        fb_d = find_block(nu) if (falls and nu < insns_size) else None
                        if tb_d is not None and fb_d is not None and tb_d != fb_d:
                            if record_out is not None:
                                if eff_dc is not None:
                                    record_out['cond_branches'].append((bi, eff_dc[0], opk_d, eff_dc[1], eff_dc[2], tb_d, fb_d))
                                else:
                                    record_out['cond_branches'].append((bi, 'INT', opk_d, it1, (frozenset({'NULL_ZERO'}), _lit_i(0)), tb_d, fb_d))
                                    record_out['blk_var_cond'][bi] = (r1, opk_d, 0, tb_d, fb_d)
                            else:
                                tk_dc = (
                                    _eval_const_cmp_pair(eff_dc[0], opk_d, eff_dc[1], eff_dc[2])
                                    if eff_dc is not None
                                    else _eval_const_cmp_pair('INT', opk_d, it1, (frozenset({'NULL_ZERO'}), _lit_i(0)))
                                )
                                if tk_dc is not None:
                                    d_const_taken_bi = tb_d if tk_dc else fb_d
                if record_out is None:
                    old_dcp = d_cond_prov_of_blk.get(bi, frozenset())
                    new_dcp = _widen_prov_set(old_dcp | cp_d)
                    if new_dcp != old_dcp:
                        d_cond_prov_of_blk[bi] = new_dcp
                        for arm_bi in d_cond_feeds_arms.get(bi, ()):
                            if arm_bi in in_states and arm_bi not in in_work:
                                in_work.add(arm_bi)
                                work.append(arm_bi)
            elif op == 0x0E:
                if record_out is not None:
                    record_out['returns'].append(('V', None, len(locks) - len(init_locks)))
                    record_out['blk_ret'][bi] = ('V', None, None)
            elif op in (0x0F, 0x10, 0x11):
                rv = get_r(buf[ipos + 1])
                rcat = {0x0F: 'I32', 0x10: 'W64', 0x11: 'REF'}[op]
                if record_out is not None:
                    record_out['returns'].append((rcat, rv[0], len(locks) - len(init_locks)))
                    r_tag_d = _lit_i(dex_bool_ret_lit_of_blk[bi]) if (op == 0x0F and bi in dex_bool_ret_lit_of_blk) else rv[1]
                    record_out['blk_ret'][bi] = (rcat, rv[0], r_tag_d)
                    record_out['blk_ret_var'][bi] = buf[ipos + 1]
            elif op == 0x1D:
                lk = get_r(buf[ipos + 1])
                locks.append(lk[0])
                if record_out is not None:
                    record_out['monitor_enters'].append(lk[0])
                    record_out['blk_events'][bi].append(('monitorenter',))
            elif op == 0x1E:
                if locks:
                    locks.pop()
                elif record_out is not None and bi not in synth_cleanup_bis:
                    record_out['monitor_underflow'] = True
            elif op == 0x27:
                ev_for_scope = ('athrow',)
            elif ipos in bit_sites and (m_ret_desc == 'Z' or bi not in dex_bool_ret_lit_of_blk):
                a, bit, conditions = bit_sites[ipos]
                sources = frozenset().union(*(d_cond_prov_of_blk.get(cb, ()) for cb in conditions))
                non_lit = sources - _CONST_ONLY_PROV
                literal = frozenset({'NULL_ZERO' if bit == 0 else 'CONST'})
                if non_lit:
                    if bi in dex_bool_ret_lit_of_blk:
                        non_lit |= literal
                    cur_regs[a] = (_widen_prov_set(non_lit), 'Z_VAL')
                else:
                    cur_regs[a] = (literal, _lit_i(bit))
            elif 0x01 <= op <= 0x09:
                a, b = _dex_move_dst_src(b_ins[idx_in_b])
                cur_regs[a] = get_r(b)
                if op in (0x04, 0x05, 0x06):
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
                v = _b(buf, ipos + 1)[0] >> 4
                cur_regs[a] = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_i(v))
            elif op == 0x13:
                a = buf[ipos + 1]
                v = _h(buf, ipos + 2)[0]
                cur_regs[a] = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_i(v))
            elif op == 0x15:
                a = buf[ipos + 1]
                vh = _H(buf, ipos + 2)[0]
                v32 = _s32(vh << 16)
                # Note: Dalvik `const/high16` loads top 16 bits for either int or float; store exact 32-bit int
                # (which also works for float bit equality and prevents false merging with distinct constants!).
                cur_regs[a] = (frozenset({'NULL_ZERO' if v32 == 0 else 'CONST'}), _lit_i(v32))
            elif op == 0x14:
                a = buf[ipos + 1]
                v = _i(buf, ipos + 2)[0]
                cur_regs[a] = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_i(v))
            elif op == 0x16:
                a = buf[ipos + 1]
                v = _h(buf, ipos + 2)[0]
                e = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_l(v))
                cur_regs[a] = cur_regs[a + 1] = e
            elif op == 0x19:
                a = buf[ipos + 1]
                vh = _H(buf, ipos + 2)[0]
                v64 = _s64(vh << 48)
                e = (frozenset({'NULL_ZERO' if v64 == 0 else 'CONST'}), _lit_l(v64))
                cur_regs[a] = cur_regs[a + 1] = e
            elif op == 0x17:
                a = buf[ipos + 1]
                v = _i(buf, ipos + 2)[0]
                e = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_l(v))
                cur_regs[a] = cur_regs[a + 1] = e
            elif op == 0x18:
                a = buf[ipos + 1]
                v = struct.unpack_from('<q', buf, ipos + 2)[0]
                e = (frozenset({'NULL_ZERO' if v == 0 else 'CONST'}), _lit_l(v))
                cur_regs[a] = cur_regs[a + 1] = e
            elif op in (0x1A, 0x1B, 0x1C, 0xFE, 0xFF):
                cur_regs[buf[ipos + 1]] = (frozenset({'CONST'}), None)
            elif op in (0x20, 0x21):
                b_al = (buf[ipos + 1] >> 4) & 0xF
                if op == 0x21:
                    read_for_scope = ('length',)
                    cur_regs[buf[ipos + 1] & 0xF] = (frozenset({_make_computed_atom('ARR_LEN', get_r(b_al)[0])}), None)
                else:
                    cur_regs[buf[ipos + 1] & 0xF] = (frozenset({'COMPUTED'}), 'Z_VAL')
            elif op == 0x22:
                nt_d = dex.get_type(_H(buf, ipos + 2)[0]).descriptor
                cur_regs[buf[ipos + 1]] = (
                    frozenset({'NEW'}),
                    'SB_INST' if nt_d == 'Ljava/lang/StringBuilder;' else ('NEW_TYPE', nt_d[1:-1]),
                )
            elif op == 0x23:
                size_it_d = get_r(buf[ipos + 1] >> 4)
                if ints is not None:
                    ints.add(('length',), size_it_d[1])
                if record_out is not None and not (_is_single_const(size_it_d[0]) and _tag_is_nonneg_int(size_it_d[1])):
                    read_for_scope = ('new_array',)
                cur_regs[buf[ipos + 1] & 0xF] = (frozenset({'NEW'}), ('NEW_ARR', u))
            elif op in (0x24, 0x25):
                regs = _dex_insn_use_def(buf, ipos, op, regs_size)[0]
                if record_out is not None:
                    desc = dex.get_type(_H(buf, ipos + 2)[0]).descriptor
                    if ints is not None:
                        ints.filled(desc, [get_r(reg)[1] for reg in regs])
                    elif regs:
                        acat = {'[Z': 'BZ', '[B': 'BZ', '[C': 'C', '[S': 'S',
                                '[I': 'I32', '[F': 'I32'}.get(desc, 'REF')
                        record_out.setdefault('array_inits', {})[(acat, ('NEW_ARR', u), bi)] = [
                            (index, get_r(reg)[0]) for index, reg in enumerate(regs)
                        ]
                for reg in regs:
                    _escape_array(cur_regs.get(reg), cur_regs)
                last_res = (frozenset({'NEW'}), ('NEW_ARR', u))
            elif 0x44 <= op <= 0x4A:
                a = buf[ipos + 1]
                arr_it = get_r(buf[ipos + 2])
                idx_it = get_r(buf[ipos + 3])
                acat = {
                    0x44: 'I32', 0x45: 'W64', 0x46: 'REF',
                    0x47: 'BZ', 0x48: 'BZ', 0x49: 'C', 0x4A: 'S',
                }[op]
                if ints is not None:
                    ints.add(('aget', acat), idx_it[1])
                if record_out is not None:
                    read_for_scope = ('aget', acat)
                    record_out['array_ops'].append(('aget', acat, arr_it[0], idx_it[0], None))
                e = (frozenset({('ARRAY_ELEM', _prov_head(arr_it[0]), _prov_head(idx_it[0]))}), None)
                cur_regs[a] = e
                if op == 0x45:
                    cur_regs[a + 1] = e
            elif 0x4B <= op <= 0x51:
                val_it = get_r(buf[ipos + 1])
                if op == 0x4D:
                    _escape_array(val_it, cur_regs)
                arr_it = get_r(buf[ipos + 2])
                idx_it = get_r(buf[ipos + 3])
                acat = {
                    0x4B: 'I32', 0x4C: 'W64', 0x4D: 'REF',
                    0x4E: 'BZ', 0x4F: 'BZ', 0x50: 'C', 0x51: 'S',
                }[op]
                if ints is not None:
                    value = val_it[1]
                    if op in (0x4B, 0x4C) and _is_new_arr_tag(arr_it[1]):
                        # DEX aput[-wide] uses the same opcode for int/float
                        # and long/double. Keep the index but do not compare
                        # the raw floating bits with an unrelated int[].
                        allocation = start + 2 * arr_it[1][1]
                        if dex.get_type(_H(buf, allocation + 2)[0]).descriptor in ('[F', '[D'):
                            value = None
                    ints.array_store(acat, idx_it[1], value)
                if _is_new_arr_tag(arr_it[1]) and idx_it[0] <= _CONST_ONLY_PROV:
                    if record_out is not None and ints is None:
                        seq = record_out.setdefault('array_inits', {}).setdefault((acat, arr_it[1], bi), [])
                        seq.append((_tag_int_val(idx_it[1]), val_it[0]))
                else:
                    ev_for_scope = ('aput', acat)
                    if record_out is not None:
                        record_out['array_ops'].append(('aput', acat, arr_it[0], idx_it[0], val_it[0]))
            elif 0x52 <= op <= 0x5F:
                a = buf[ipos + 1] & 0xF
                recv_r = (buf[ipos + 1] >> 4) & 0xF
                df_p = dex.get_field(_H(buf, ipos + 2)[0])
                fo_d = df_p.cls.fullname
                fo_i = fo_d[1:-1] if fo_d.startswith('L') else fo_d
                fd_p = df_p.type.descriptor
                if op <= 0x58:
                    rp_f = get_r(recv_r)[0]
                    is_nn_d = bool(rp_f and rp_f <= frozenset({'THIS', 'NEW'}))
                    read_for_scope = ('fget', 'iget', fo_i, df_p.name, fd_p, is_nn_d)
                    e = (frozenset({('IFIELD', fo_i, df_p.name, fd_p)}), 'Z_VAL' if fd_p == 'Z' else None)
                    cur_regs[a] = e
                    if op == 0x53:
                        cur_regs[a + 1] = e
                else:
                    if op == 0x5B:
                        _escape_array(cur_regs.get(a), cur_regs)
                    if ints is not None:
                        ints.field('iput', df_p.name, fd_p, get_r(a)[1], owner=f'L{fo_i};')
                    elif record_out is not None and fd_p == 'I':
                        int_fields[bi].append((('IFIELD', fo_i, df_p.name, fd_p), get_r(a)))
                    rp_f = get_r(recv_r)[0]
                    is_nn_d = bool(rp_f and rp_f <= frozenset({'THIS', 'NEW'}))
                    ev_for_scope = ('fput', 'iput', fo_i, df_p.name, fd_p, is_nn_d)
            elif 0x60 <= op <= 0x6D:
                a = buf[ipos + 1]
                df_s = dex.get_field(_H(buf, ipos + 2)[0])
                fo_sd = df_s.cls.fullname
                fo_si = fo_sd[1:-1] if fo_sd.startswith('L') else fo_sd
                fd_s = df_s.type.descriptor
                if op <= 0x66:
                    read_for_scope = ('fget', 'sget', fo_si, df_s.name, fd_s, fo_si == self_cls_int)
                    cst_sf = const_sfield_fn(fo_si, df_s.name, fd_s) if const_sfield_fn is not None else None
                    if cst_sf is not None:
                        e = cst_sf
                    else:
                        p = frozenset({('SFIELD', fo_si, df_s.name, fd_s)})
                        if (
                            op == 0x62
                            and (fo_si in BOX_TYPES or fo_si == 'java/lang/Void')
                            and df_s.name == 'TYPE'
                            and fd_s == 'Ljava/lang/Class;'
                        ):
                            p = frozenset({'CONST'})
                        e = (p, 'Z_VAL' if fd_s == 'Z' else None)
                    cur_regs[a] = e
                    if op == 0x61:
                        cur_regs[a + 1] = e
                else:
                    if op == 0x69:
                        _escape_array(cur_regs.get(a), cur_regs)
                    if ints is not None:
                        ints.field('sput', df_s.name, fd_s, get_r(a)[1], owner=fo_sd)
                    elif record_out is not None and fd_s == 'I':
                        int_fields[bi].append((('SFIELD', fo_si, df_s.name, fd_s), get_r(a)))
                    ev_for_scope = ('fput', 'sput', fo_si, df_s.name, fd_s, mname_dex == '<clinit>' and fo_si == self_cls_int)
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
                    _escape_array(cur_regs.get(ar), cur_regs)
                pos_r = 0
                if ikind != 'static':
                    recv_it_d = get_r(arg_regs[0]) if arg_regs else (frozenset({'COMPUTED'}), None)
                    recv_p = recv_it_d[0]
                    pos_r = 1
                else:
                    recv_it_d = (None, None)
                    recv_p = None
                arg_its_d = []
                arg_ps = []
                for pd in p_types:
                    ait_d = get_r(arg_regs[pos_r]) if pos_r < len(arg_regs) else (frozenset({'COMPUTED'}), None)
                    arg_its_d.append(ait_d)
                    arg_ps.append(ait_d[0])
                    pos_r += 2 if pd in ('J', 'D') else 1
                if ints is not None:
                    ints.call(dm_c.name, p_types, arg_its_d)
                is_dex_int_long_cmp = (
                    ikind == 'static'
                    and (owner_int, dm_c.name, call_desc) in (
                        ('java/lang/Long', 'compare', '(JJ)I'),
                        ('java/lang/Integer', 'compare', '(II)I'),
                    )
                    and len(arg_its_d) == 2
                )
                eff_owner_int = (
                    'java/lang/StringBuilder'
                    if (
                        ikind == 'virtual'
                        and owner_int == 'java/lang/Object'
                        and dm_c.name == 'toString'
                        and call_desc == '()Ljava/lang/String;'
                        and recv_it_d[1] == 'SB_INST'
                    )
                    else owner_int
                )
                is_synth_d_call = (
                    is_dex_int_long_cmp
                    or is_boxing(eff_owner_int, dm_c.name, call_desc)
                    or (eff_owner_int in _UNBOX_NUMBER_OWNERS and (dm_c.name, call_desc) in _UNBOX_NUMBER_METHODS)
                    or (eff_owner_int, dm_c.name, call_desc) in (
                        ('java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'),
                        ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'),
                    )
                    or (dm_c.name == 'getClass' and call_desc == '()Ljava/lang/Class;')
                    or dm_c.name == 'closeFinally'
                    or dm_c.name.startswith('access$')
                    or (owner_int, dm_c.name, call_desc) in synth_methods
                )
                jn_d_ord = dm_c.name if dm_c.name in ('<init>', '<clinit>') else util.java_name(dm_c.name)
                rcat_d = 'REF' if r_str.startswith(('L', '[')) else r_str
                ord_key_d = (
                    (True, eff_owner_int, jn_d_ord, len(p_types), rcat_d)
                    if ikind == 'static'
                    else (False, jn_d_ord, len(p_types), rcat_d)
                )
                ord_d = (
                    None
                    if (r_str == 'V' or is_synth_d_call or is_string_builder(eff_owner_int, dm_c.name))
                    else _next_call_ord(cur_ords, ord_key_d)
                )
                if is_dex_int_long_cmp:
                    cdom_dc = 'LONG' if p_types[0] == 'J' else 'INT'
                    rp = _widen_prov_set((arg_ps[0] or frozenset()) | (arg_ps[1] or frozenset())) or frozenset({'COMPUTED'})
                    last_res = (rp, ('CMP_PAIR', cdom_dc, arg_its_d[0], arg_its_d[1]))
                else:
                    if is_boxing(eff_owner_int, dm_c.name, call_desc) or (
                        eff_owner_int in _UNBOX_NUMBER_OWNERS
                        and (dm_c.name, call_desc) in _UNBOX_NUMBER_METHODS
                        and not (eff_owner_int == 'java/lang/Number' and recv_p == frozenset({'THIS'}))
                    ):
                        if ikind != 'static':
                            rp = recv_p
                        elif arg_ps and arg_ps[0]:
                            rp = frozenset((arg_ps[0] - {'NULL_ZERO'}) or {'CONST'})
                        else:
                            rp = frozenset({'CALL_RET'})
                    elif (eff_owner_int, dm_c.name, call_desc) == (
                        'java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'
                    ) and arg_ps:
                        rp = arg_ps[0]
                    elif (eff_owner_int, dm_c.name, call_desc) == (
                        'java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'
                    ):
                        rp = frozenset({_make_computed_atom('ARR_LEN', arg_ps[0] if arg_ps else None)})
                    elif dm_c.name.startswith('access$') or (owner_int, dm_c.name, call_desc) in synth_methods:
                        rp = frozenset({'CALL_RET', 'IFIELD', 'SFIELD'})
                    else:
                        rp = frozenset({('CALL_RET', ikind == 'static', eff_owner_int, dm_c.name, call_desc, ord_d)})
                    last_res = (
                        rp,
                        'Z_VAL'
                        if r_str == 'Z'
                        else ('SB_INST' if r_str == 'Ljava/lang/StringBuilder;' else None),
                    )
                # R8 can initialize a new subclass directly through
                # Object.<init> after reusing the incoming receiver register.
                # As on the JVM, only the original receiver in a constructor
                # represents the implicit call to the superclass.
                is_this_obj_init = (
                    mname_dex == '<init>'
                    and op in (0x70, 0x76)
                    and owner_int == 'java/lang/Object'
                    and dm_c.name == '<init>'
                    and p_str == ''
                    and r_str == 'V'
                    and recv_p == frozenset({'THIS'})
                )
                if not is_this_obj_init:
                    ev_for_scope = ('call', ikind, eff_owner_int, dm_c.name, call_desc)
                    if record_out is not None:
                        record_out['calls'].append((ikind, eff_owner_int, dm_c.name, call_desc))
                        if dm_c.name == '<init>':
                            tag = recv_it_d[1]
                            if isinstance(tag, tuple) and tag[0] == 'NEW_TYPE':
                                # R8 may call an ancestor constructor directly
                                # after allocating a concrete subclass.
                                index = len(record_out['blk_events'].get(bi, ()))
                                record_out.setdefault('allocated_types', {})[(bi, index)] = tag[1]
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
                    e = _eval_const_fold(uop, sb_it[1]) if _is_foldable_const(sb_it[0], sb_it[1]) else _arith_comp_entry(uop, sb_it, is_dex=True)
                elif op == 0x81 and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_int_val(sb_it[1]) is not None:
                    iv_l = _tag_int_val(sb_it[1])
                    e = (frozenset({'NULL_ZERO' if iv_l == 0 else 'CONST'}), _lit_l(iv_l))
                elif op == 0x82 and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_int_val(sb_it[1]) is not None:
                    fb_i = struct.unpack('>I', struct.pack('>f', float(_tag_int_val(sb_it[1]))))[0]
                    e = (frozenset({'NULL_ZERO' if (fb_i & 0x7FFFFFFF) == 0 else 'CONST'}), _lit_f_bits(fb_i))
                elif op == 0x83 and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_int_val(sb_it[1]) is not None:
                    db_i = struct.unpack('>Q', struct.pack('>d', float(_tag_int_val(sb_it[1]))))[0]
                    e = (frozenset({'NULL_ZERO' if (db_i & 0x7FFFFFFFFFFFFFFF) == 0 else 'CONST'}), _lit_d_bits(db_i))
                elif op == 0x84 and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_int_val(sb_it[1]) is not None:
                    iv_i = _s32(_tag_int_val(sb_it[1]))
                    e = (frozenset({'NULL_ZERO' if iv_i == 0 else 'CONST'}), _lit_i(iv_i))
                elif op == 0x85 and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_int_val(sb_it[1]) is not None:
                    fb_l = struct.unpack('>I', struct.pack('>f', float(_tag_int_val(sb_it[1]))))[0]
                    e = (frozenset({'NULL_ZERO' if (fb_l & 0x7FFFFFFF) == 0 else 'CONST'}), _lit_f_bits(fb_l))
                elif op == 0x86 and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_int_val(sb_it[1]) is not None:
                    db_l = struct.unpack('>Q', struct.pack('>d', float(_tag_int_val(sb_it[1]))))[0]
                    e = (frozenset({'NULL_ZERO' if (db_l & 0x7FFFFFFFFFFFFFFF) == 0 else 'CONST'}), _lit_d_bits(db_l))
                elif op == 0x89 and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_float_val(sb_it[1]) is not None:
                    db_f = struct.unpack('>Q', struct.pack('>d', _tag_float_val(sb_it[1])))[0]
                    e = (frozenset({'NULL_ZERO' if (db_f & 0x7FFFFFFFFFFFFFFF) == 0 else 'CONST'}), _lit_d_bits(db_f))
                elif op == 0x8C and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_double_val(sb_it[1]) is not None:
                    fb_d = struct.unpack('>I', struct.pack('>f', _tag_double_val(sb_it[1])))[0]
                    e = (frozenset({'NULL_ZERO' if (fb_d & 0x7FFFFFFF) == 0 else 'CONST'}), _lit_f_bits(fb_d))
                elif op in (0x8D, 0x8E, 0x8F) and _is_foldable_const(sb_it[0], sb_it[1]) and _tag_int_val(sb_it[1]) is not None:
                    iv_c = _tag_int_val(sb_it[1])
                    cv_o = ((iv_c + 128) % 256 - 128) if op == 0x8D else ((iv_c & 0xFFFF) if op == 0x8E else ((iv_c + 32768) % 65536 - 32768))
                    e = (frozenset({'NULL_ZERO' if cv_o == 0 else 'CONST'}), _lit_i(cv_o))
                else:
                    e = (sb_it[0], _folded_entry(sb_it[1])[1] if _is_foldable_const(sb_it[0], sb_it[1]) else None)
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
                if ints is not None:
                    ints.binary(op_nm, lb_it[1], rc_it[1])
                if op_nm == 'I_XOR' and (_tag_is_pos_one(rc_it[1]) or _tag_is_pos_one(lb_it[1])):
                    other_it = lb_it if _tag_is_pos_one(rc_it[1]) else rc_it
                    if _is_foldable_const(lb_it[0], lb_it[1]) and _is_foldable_const(rc_it[0], rc_it[1]):
                        cur_regs[a] = _eval_const_fold(op_nm, lb_it[1], rc_it[1])
                    else:
                        cur_regs[a] = (other_it[0], 'Z_VAL' if _is_z_compatible_tag(other_it[1]) else None)
                    if record_out is not None:
                        record_out['xor1_ops'].append(('I_XOR', other_it[0], frozenset({'CONST'})))
                else:
                    if record_out is not None:
                        ca = _canon_arith(op_nm, lb_it[0], rc_it[0], lb_it[1], rc_it[1])
                        if ca is not None:
                            _dead_dst = (a, a + 1) if op_nm.startswith(('L_', 'D_')) else (a,)
                            _is_safe_dead_op = (
                                op_nm not in ('I_DIV', 'I_REM', 'L_DIV', 'L_REM')
                                or (_is_single_const(rc_it[0]) and _tag_is_nonzero_int(rc_it[1]))
                            )
                            if _is_safe_dead_op and _dex_reg_dead_after(bi, idx_in_b, _dead_dst):
                                record_out['dead_nonzero_divrem'].append(ca)
                            else:
                                record_out['arith_ops'].append(ca)
                    if _is_foldable_const(lb_it[0], lb_it[1]) and _is_foldable_const(rc_it[0], rc_it[1]):
                        e = _eval_const_fold(op_nm, lb_it[1], rc_it[1])
                    elif op_nm in ('I_ADD', 'L_ADD') and _is_single_const(rc_it[0]) and _tag_is_int_zero(rc_it[1]):
                        e = lb_it
                    elif op_nm in ('I_ADD', 'L_ADD') and _is_single_const(lb_it[0]) and _tag_is_int_zero(lb_it[1]):
                        e = rc_it
                    elif op_nm in ('I_SUB', 'L_SUB') and _is_single_const(rc_it[0]) and _tag_is_int_zero(rc_it[1]):
                        e = lb_it
                    else:
                        zb_d = _z01_bitwise_join(op_nm, lb_it, rc_it)
                        e = zb_d if zb_d is not None else _arith_comp_entry(op_nm, lb_it, rc_it, is_dex=True)
                    cur_regs[a] = e
                    if op_nm.startswith(('L_', 'D_')):
                        cur_regs[a + 1] = e
            elif 0x2D <= op <= 0x31:
                a, b, c = buf[ipos + 1], buf[ipos + 2], buf[ipos + 3]
                it_b, it_c = get_r(b), get_r(c)
                cp_cx = _widen_prov_set(it_b[0] | it_c[0])
                d_cmp_regs[a] = cp_cx
                cdom_x = 'FLOAT' if op in (0x2D, 0x2E) else ('DOUBLE' if op in (0x2F, 0x30) else 'LONG')
                d_cmp_pairs[a] = (cdom_x, it_b, it_c)
                cur_regs[a] = (cp_cx or frozenset({'COMPUTED'}), ('CMP_PAIR', cdom_x, it_b, it_c))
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
                lit_tag = _lit_i(lit)
                if ints is not None:
                    if op_nm == 'I_RSUB':
                        ints.binary('I_SUB', lit_tag, lb_it[1])
                    else:
                        ints.binary(op_nm, lb_it[1], lit_tag)
                if op_nm == 'I_XOR' and lit == 1:
                    # Dalvik boolean negation `!z` (`xor-int/lit8 vA, vB, 1`) compiles to branch diamond in javac
                    if _is_foldable_const(lb_it[0], lb_it[1]):
                        cur_regs[a] = _eval_const_fold(op_nm, lb_it[1], lit_tag)
                    else:
                        cur_regs[a] = (lb_it[0], 'Z_VAL' if _is_z_compatible_tag(lb_it[1]) else None)
                    if record_out is not None:
                        record_out['xor1_ops'].append(('I_XOR', lb_it[0], frozenset({'CONST'})))
                else:
                    if record_out is not None:
                        if op_nm == 'I_RSUB':
                            ca = _canon_arith('I_SUB', lit_p, lb_it[0], lit_tag, lb_it[1])
                        else:
                            ca = _canon_arith(op_nm, lb_it[0], lit_p, lb_it[1], lit_tag)
                        if ca is not None:
                            _is_safe_dead_lit = op_nm not in ('I_DIV', 'I_REM') or lit != 0
                            if _is_safe_dead_lit and _dex_reg_dead_after(bi, idx_in_b, (a,)):
                                record_out['dead_nonzero_divrem'].append(ca)
                            else:
                                record_out['arith_ops'].append(ca)
                    if op_nm == 'I_ADD' and lit == 0:
                        cur_regs[a] = lb_it
                    elif _is_foldable_const(lb_it[0], lb_it[1]):
                        cur_regs[a] = _eval_const_fold('I_SUB' if op_nm == 'I_RSUB' else op_nm, lit_tag if op_nm == 'I_RSUB' else lb_it[1], lb_it[1] if op_nm == 'I_RSUB' else lit_tag)
                    else:
                        zb_dl = _z01_bitwise_join(op_nm, lb_it, (lit_p, lit_tag))
                        cur_regs[a] = zb_dl if zb_dl is not None else _arith_comp_entry(op_nm, lb_it, (lit_p, lit_tag), is_dex=True)
            else:
                last_res = (None, None)

            if record_out is not None and ints is None:
                access = read_for_scope or ev_for_scope
                _record_depth(record_out, access, locks)
                if access and tries_list and access[0] != 'athrow':
                    handlers = []
                    for ts, te, h_pairs in tries_list:
                        if ts <= u < te:
                            for tdesc, h_addr in h_pairs:
                                if tdesc is not None:
                                    handlers.append(tdesc)
                                elif h_addr in explicit_throwable_catchalls:
                                    handlers.append('Ljava/lang/Throwable;')
                                elif h_addr in finally_catchalls:
                                    handlers.append('@FINALLY')
                                else:
                                    # A pure monitor cleanup only forwards the
                                    # exception. A real finally runs code first.
                                    handlers.extend(catchall_rethrow_outer.get(h_addr, ()))
                    _record_handlers(record_out, access, handlers)
            if record_out is not None and ev_for_scope is not None:
                if ints is None and not record_out['blk_events'].get(bi):
                    if ev_for_scope[0] == 'call':
                        record_out.setdefault('first_inputs', {})[bi] = tuple(arg_its_d)
                    elif ev_for_scope[0] == 'aput':
                        record_out.setdefault('first_inputs', {})[bi] = (arr_it, idx_it, val_it)
                record_out['blk_events'][bi].append(ev_for_scope)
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
                                    if otd == '@FINALLY':
                                        record_out['finally_events'].append(ev_for_scope)
                                    else:
                                        record_out['try_events'][otd].append(ev_for_scope)

            if record_out is None and idx_in_b == len(b_ins) - 1:
                if d_const_taken_bi is not None:
                    d_latest_const_taken[bi] = d_const_taken_bi
                else:
                    d_latest_const_taken.pop(bi, None)
                if d_pruned_const_taken is not None and bi in d_pruned_const_taken:
                    merge_into(d_pruned_const_taken[bi], cur_regs, last_res, locks, cur_ords)
                else:
                    for jt in jtargets:
                        merge_into(find_block(jt), cur_regs, last_res, locks, cur_ords)
                    if falls and nu < insns_size:
                        merge_into(find_block(nu), cur_regs, last_res, locks, cur_ords)
            elif (
                record_out is not None
                and idx_in_b == len(b_ins) - 1
                and bi not in dex_all_pure_ret_bis
            ):
                for nxt_dr in d_norm_succs[bi]:
                    if nxt_dr in dex_all_pure_ret_bis:
                        rop_dr2, rreg_dr2 = dex_all_pure_ret_bis[nxt_dr]
                        rcat_dr2 = {0x0F: 'I32', 0x10: 'W64', 0x11: 'REF'}[rop_dr2]
                        if isinstance(rreg_dr2, tuple) and rreg_dr2[0] == 'NARROW_REG':
                            rv_dr2 = _narrow_int_it(get_r(rreg_dr2[1]), rreg_dr2[2])
                        else:
                            rv_dr2 = get_r(rreg_dr2)
                        rtag_dr2 = _lit_i(dex_bool_ret_lit_of_blk[bi]) if (rop_dr2 == 0x0F and bi in dex_bool_ret_lit_of_blk) else rv_dr2[1]
                        ret_it_dr = (rcat_dr2, rv_dr2[0], rtag_dr2)
                        record_out['edge_ret'][(bi, nxt_dr)] = ret_it_dr
                        if isinstance(rreg_dr2, int):
                            record_out['edge_ret_var'][(bi, nxt_dr)] = rreg_dr2
                        if len(d_norm_succs[bi]) == 1 and bi not in record_out['blk_ret']:
                            record_out['blk_ret'][bi] = ret_it_dr
                            if isinstance(rreg_dr2, int):
                                record_out['blk_ret_var'][bi] = rreg_dr2
        if record_out is not None and ints is None:
            for val, target, slot in d_bool_sole_succ.get(bi, ()):
                if slot in cur_regs and target != 'RET':
                    cur_regs[slot] = (cur_regs[slot][0], _lit_i(val))
            branch_exits[bi] = (cur_regs, ())

    while work:
        bi = work.popleft()
        in_work.discard(bi)
        sim_dex_block(bi, record_out=None)

    if d_latest_const_taken:
        d_pruned_const_taken = dict(d_latest_const_taken)
        in_states = {0: (reg0, (None, None), init_locks)}
        in_ords = {0: {}}
        d_cond_prov_of_blk.clear()
        work = collections.deque([0])
        in_work = {0}
        while work:
            bi = work.popleft()
            in_work.discard(bi)
            sim_dex_block(bi, record_out=None)

    out = {
        'mflags': mflags,
        'has_switch_loop': has_switch_loop,
        'arith_ops': [],
        'xor1_ops': [],
        'dead_nonzero_divrem': [],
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
        'cond_branches': [],
        'blk_events': collections.defaultdict(list),
        'blk_ret': {},
        'edge_ret': {},
        'blk_var_ops': {},
        'blk_var_cond': {},
        'blk_ret_var': {},
        'edge_ret_var': {},
        'norm_succs': {bi_s: tuple(sorted(ss)) for bi_s, ss in d_norm_succs.items()},
        'bool_ret_cond_prov': (
            _widen_prov_set(
                frozenset().union(
                    *(
                        d_cond_prov_of_blk.get(cb, frozenset())
                        for bi_r in dex_bool_ret_lit_of_blk
                        for _, _, reg_r in d_bool_sole_succ.get(bi_r, ())
                        for cb in d_bool_arm_conds.get((bi_r, reg_r), ())
                    )
                )
                - _CONST_ONLY_PROV
            )
            if len(set(dex_bool_ret_lit_of_blk.values())) == 2
            else frozenset()
        ),
        'pure_bool_expr_cond_bis': d_pure_bool_expr_cond_bis,
        'exc_handler_bis': frozenset(
            hb_e for _, _, hps_e in tries_list for _, ha_e in hps_e if (hb_e := find_block(ha_e)) is not None
        ),
    }
    # Preserve the landing pads and the order within each DEX try range.
    out['catch_routes'] = tuple(h_pairs for _, _, h_pairs in tries_list)
    for _, _, h_pairs in tries_list:
        for tdesc, h_addr in h_pairs:
            if tdesc is not None:
                out['explicit_catch_types'].add(tdesc)
            elif h_addr in explicit_throwable_catchalls:
                out['explicit_catch_types'].add('Ljava/lang/Throwable;')
    for bi in sorted(in_states):
        b_ops_d = []
        for _, _, ip_vd, op_vd, _, _ in block_insns[bi]:
            mv_vd = _dex_move_dst_src((0, 0, ip_vd, op_vd))
            if mv_vd is not None:
                b_ops_d.append(('COPY', mv_vd[0], mv_vd[1]))
                if op_vd in (0x04, 0x05, 0x06):
                    b_ops_d.append(('KILL', mv_vd[0] + 1))
            elif op_vd == 0x12:
                b_ops_d.append(('CONST', buf[ip_vd + 1] & 0xF, _b(buf, ip_vd + 1)[0] >> 4))
            elif op_vd == 0x13:
                b_ops_d.append(('CONST', buf[ip_vd + 1], _h(buf, ip_vd + 2)[0]))
            elif op_vd == 0x14:
                b_ops_d.append(('CONST', buf[ip_vd + 1], _i(buf, ip_vd + 2)[0]))
            elif op_vd == 0x15:
                b_ops_d.append(('CONST', buf[ip_vd + 1], _s32(_H(buf, ip_vd + 2)[0] << 16)))
            elif op_vd == 0x16:
                rd_w = buf[ip_vd + 1]
                b_ops_d.extend((('CONST', rd_w, _h(buf, ip_vd + 2)[0]), ('KILL', rd_w + 1)))
            elif op_vd == 0x17:
                rd_w = buf[ip_vd + 1]
                b_ops_d.extend((('CONST', rd_w, _i(buf, ip_vd + 2)[0]), ('KILL', rd_w + 1)))
            elif op_vd == 0x18:
                rd_w = buf[ip_vd + 1]
                b_ops_d.extend((('CONST', rd_w, struct.unpack_from('<q', buf, ip_vd + 2)[0]), ('KILL', rd_w + 1)))
            elif op_vd == 0x19:
                rd_w = buf[ip_vd + 1]
                b_ops_d.extend((('CONST', rd_w, _s64(_H(buf, ip_vd + 2)[0] << 48)), ('KILL', rd_w + 1)))
            else:
                _, d_rs_vd = _dex_insn_use_def(buf, ip_vd, op_vd, regs_size)
                for dr_vd in d_rs_vd:
                    b_ops_d.append(('KILL', dr_vd))
        if b_ops_d:
            out['blk_var_ops'][bi] = tuple(b_ops_d)
        if bi in dex_bool_ret_lit_of_blk and bi not in out['blk_ret']:
            out['blk_ret'][bi] = ('I32', None, _lit_i(dex_bool_ret_lit_of_blk[bi]))
        sim_dex_block(bi, record_out=out)
    out['try_events'] = dict(out['try_events'])
    out['blk_events'] = dict(out['blk_events'])
    _prune_dead_noop_dex_conds(
        out, block_insns, buf, regs_size, tries_list, find_block, dex=dex, this_reg=this_reg,
        static_read_key=static_read_key,
    )
    if branch_exits and out['cond_branches']:
        out['branch_writes'] = _join_writes(
            out, branch_exits, int_fields, block_insns,
            lambda ins: _dex_insn_use_def(buf, ins[2], ins[3], regs_size),
        )
    return out


def compare_expr_and_scopes(model: dict, out_dir: Path, classpath: str = None, only_methods=None):
    """Run equivalence gates 11-15 across all compiled .class files in out_dir."""
    from dadguard.decompiler import enums, util
    from droidasc.asc_client import platform_api

    plat = platform_api.get()
    cp_lookup = _ClasspathLookup(classpath)
    cls_records = model['cls_records']
    bin_name_of = model['bin_name_of']
    dex_desc_of_bin = model['dex_desc_of_bin']
    supers_of = model['supers_of']

    only_bin_methods = (
        {(bin_name_of.get(d, d[1:-1] if d.startswith('L') and d.endswith(';') else d), mn) for d, mn in only_methods}
        if only_methods is not None
        else None
    )
    only_parse_methods = (
        only_bin_methods
        if only_bin_methods is not None and not any('$' in b for b, _ in only_bin_methods)
        else None
    )

    compiled_classes = {}
    anon_compiled = {}
    # Verify each nest host's helper before its members. A '$' in a name
    # alone does not establish either nest membership or helper behavior.
    proven_rethrows = set()
    for cf in sorted(out_dir.rglob('*.class'), key=lambda path: path.with_suffix('')):
        info = parse_class_expr_and_scopes(
            cf.read_bytes(), proven_rethrows=proven_rethrows, only_methods=only_parse_methods
        )
        if info is None:
            continue
        bname = info['this']
        if bname in dex_desc_of_bin:
            compiled_classes[bname] = info
        else:
            info['class_path'] = cf
            anon_compiled[bname] = info

    relocate_unnamed = bool(model.get('relocate_unnamed'))

    def unmap_bin(bname: str) -> str:
        if bname.startswith('['):
            return unmap_desc(bname)
        d = dex_desc_of_bin.get(bname)
        if d is not None:
            return d[1:-1]
        if bname in anon_compiled:
            return '@anon:' + bname
        if relocate_unnamed and bname.startswith('asc_unnamed/') and '/' not in bname[12:]:
            return bname[12:]
        return bname

    def unmap_desc(desc_str: str) -> str:
        return _DESC_CLASS_RE.sub(
            lambda m: f'L{unmap_bin(m.group(1))};',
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
                out_f.append((util.field_name(al, d_str, fd), f.name, fd, f.access_flags))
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
            ans = (start_d, fn if is_cls_side else util.field_name(fn, start_d, fd), 0)
        fres_cache[key] = ans
        return ans

    twins_cache = {}
    mname_cache = {}
    enum_aliases = set()
    enums_tables_by_cons = {}

    def resolve_dex_method_name(oi: str, mn: str, md: str, is_static_call: bool) -> str:
        if mn in ('<init>', '<clinit>'):
            return mn
        key = (oi, mn, md, is_static_call)
        if key in mname_cache:
            return mname_cache[key]
        sh = util.java_name(mn)
        td = f'L{oi};'
        if td in cls_records:
            _, t_cons, _, flags = cls_records[td]
            prev_c = util.constructions
            # In a sampled APK the defining entry can be inactive. Its
            # Constructions is then None, but the caller can still consult
            # the sibling definition, including occupied alias names.
            enum_lookup = is_static_call and flags & 0x4000 and (
                (mn == 'values' and md == '()[' + td) or
                (mn == 'valueOf' and md == '(Ljava/lang/String;)' + td)
            )
            if t_cons is None and prev_c is not None:
                # In a sampled APK the defining entry can be inactive (`t_cons is None`),
                # but the caller's active `prev_c` carries `app` siblings for cross-DEX
                # `outline(td)` / `_twins_of(td)` / `instance_twin_name(td, ...)` resolution,
                # aligning return-type twin names (e.g. `getState` -> `getState_2`) with
                # what the decompiler and stubs emit.
                t_cons = prev_c
            swapped = t_cons is not prev_c
            if swapped:
                enums_tables_by_cons[id(prev_c)] = dict(enums._tables)
                enums._tables.clear()
                enums._tables.update(enums_tables_by_cons.get(id(t_cons), ()))
                util.set_constructions(t_cons)
            try:
                # Do not reuse an empty table from a previous inactive lookup.
                table_key = (td, t_cons is None)
                if table_key not in twins_cache:
                    twins_cache[table_key] = enums._twins_of(td)
                st_tw, in_tw = twins_cache[table_key]
                if is_static_call:
                    ans_m = st_tw.get((mn, md)) or enums.static_name(td, mn, md) or sh
                    if enum_lookup and ans_m.startswith('asc_' + mn) and (mn, md) not in st_tw:
                        # static_name checked the exact prototype and DEX
                        # implementation. The reserved spelling is unique,
                        # so repeated results still have distinct ordinals.
                        enum_aliases.add(key)
                else:
                    ans_m = in_tw.get((mn, md)) or enums.instance_twin_name(td, mn, md) or sh
            finally:
                if swapped:
                    enums_tables_by_cons[id(t_cons)] = dict(enums._tables)
                    enums._tables.clear()
                    enums._tables.update(enums_tables_by_cons.get(id(prev_c), ()))
                    util.set_constructions(prev_c)
        else:
            ans_m = sh
        mname_cache[key] = ans_m
        return ans_m

    def is_checked_only_exc(exc_d: str) -> bool:
        if not exc_d or exc_d in ('Ljava/lang/Throwable;', 'Ljava/lang/Exception;'):
            return False
        if not (exc_d.startswith('L') and exc_d.endswith(';')):
            return False
        anc = ancestors(exc_d)
        if 'Ljava/lang/RuntimeException;' in anc or 'Ljava/lang/Error;' in anc:
            return False
        if 'Ljava/lang/Throwable;' in anc:
            return True
        return False

    from droidasc.asc_core.models.dvm_opcode import opcodes as _dvm_ops_jls
    from droidasc.gates.const_check import parse_dex_static_values as _parse_dex_sv

    jls_const_owner_cache = {}

    def _owner_jls_consts(owner_int: str) -> dict:
        cached = jls_const_owner_cache.get(owner_int)
        if cached is not None:
            return cached
        cdesc_k = f'L{owner_int};'
        rec_k = cls_records.get(cdesc_k)
        if rec_k is None:
            jls_const_owner_cache[owner_int] = {}
            return {}
        dx_k, _, cdef_k, _ = rec_k
        cand_fs = [
            f
            for f in cdef_k.fields
            if (f.access_flags & 0x0018) == 0x0018 and f.type.descriptor in ('Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D')
        ]
        if not cand_fs:
            jls_const_owner_cache[owner_int] = {}
            return {}
        clinit_written = set()
        for m_k in cdef_k.methods:
            if m_k.name == '<clinit>' and m_k._code_off:
                buf_k = dx_k.buf
                ins_sz_k = _I(buf_k, m_k._code_off + 12)[0]
                p_k = m_k._code_off + 16
                end_k = p_k + ins_sz_k * 2
                while p_k < end_k:
                    op_k = buf_k[p_k]
                    if op_k == 0x00 and buf_k[p_k + 1] in (1, 2, 3):
                        kd_k, cnt_k = buf_k[p_k + 1], _H(buf_k, p_k + 2)[0]
                        un_k = (
                            cnt_k * 2 + 4
                            if kd_k == 1
                            else (cnt_k * 4 + 2 if kd_k == 2 else (_I(buf_k, p_k + 4)[0] * cnt_k + 1) // 2 + 4)
                        )
                        p_k += un_k * 2
                        continue
                    kn_k = _dvm_ops_jls.get(op_k)
                    if kn_k is None:
                        break
                    if 0x67 <= op_k <= 0x6D:
                        df_w = dx_k.get_field(_H(buf_k, p_k + 2)[0])
                        if df_w.cls.fullname == cdesc_k:
                            clinit_written.add((df_w.name, df_w.type.descriptor))
                    p_k += kn_k.oplen * 2
        sv_map = {}
        for f_sv, k_sv, v_sv in _parse_dex_sv(dx_k, cdef_k, {}):
            sv_map[(f_sv.name, f_sv.type.descriptor)] = (k_sv, v_sv)
        f_out = {}
        for f_c in cand_fs:
            fd_c = f_c.type.descriptor
            key_c = (f_c.name, fd_c)
            if key_c in clinit_written:
                continue
            _, v_c = sv_map.get(key_c, ('I', 0))
            if fd_c == 'Z':
                iv_z = 1 if (int(v_c) & 1) else 0
                f_out[key_c] = (frozenset({'NULL_ZERO' if iv_z == 0 else 'CONST'}), _lit_i(iv_z))
            elif fd_c in ('B', 'S', 'C', 'I'):
                iv_32 = _s32(int(v_c))
                f_out[key_c] = (frozenset({'NULL_ZERO' if iv_32 == 0 else 'CONST'}), _lit_i(iv_32))
            elif fd_c == 'J':
                lv_64 = _s64(int(v_c))
                f_out[key_c] = (frozenset({'NULL_ZERO' if lv_64 == 0 else 'CONST'}), _lit_l(lv_64))
            elif fd_c == 'F':
                fu_32 = int(v_c) & 0xFFFFFFFF
                f_out[key_c] = (frozenset({'NULL_ZERO' if (fu_32 & 0x7FFFFFFF) == 0 else 'CONST'}), _lit_f_bits(fu_32))
            elif fd_c == 'D':
                du_64 = int(v_c) & 0xFFFFFFFFFFFFFFFF
                f_out[key_c] = (
                    frozenset({'NULL_ZERO' if (du_64 & 0x7FFFFFFFFFFFFFFF) == 0 else 'CONST'}),
                    _lit_d_bits(du_64),
                )
        jls_const_owner_cache[owner_int] = f_out
        return f_out

    def _lookup_dex_jls_const_field(owner_int: str, fname: str, fdesc: str):
        key_f = (fname, fdesc)
        hit = _owner_jls_consts(owner_int).get(key_f)
        if hit is not None:
            return hit
        seen_a = {f'L{owner_int};'}
        q_a = list(supers_of.get(f'L{owner_int};', ()))
        while q_a and len(seen_a) < 16:
            ad = q_a.pop(0)
            if not ad or ad in seen_a or not ad.startswith('L'):
                continue
            seen_a.add(ad)
            hit_a = _owner_jls_consts(ad[1:-1]).get(key_f)
            if hit_a is not None:
                return hit_a
            q_a.extend(supers_of.get(ad, ()))
        return None

    pure_synth_getter_cache = {}

    def _owner_pure_synth_static_getters(owner_int: str) -> frozenset:
        cached = pure_synth_getter_cache.get(owner_int)
        if cached is not None:
            return cached
        rec_g = cls_records.get(f'L{owner_int};')
        if rec_g is None:
            pure_synth_getter_cache[owner_int] = frozenset()
            return frozenset()
        dx_g, _, cdef_g, _ = rec_g
        buf_g = dx_g.buf
        out_g = set()
        for m_g in cdef_g.methods:
            if (m_g.access_flags & 0x1008) != 0x1008 or not m_g._code_off:
                continue
            isz_g = _I(buf_g, m_g._code_off + 12)[0]
            if isz_g != 3:
                continue
            p0_g = m_g._code_off + 16
            op0_g, op1_g = buf_g[p0_g], buf_g[p0_g + 4]
            if not (0x60 <= op0_g <= 0x66 and 0x0F <= op1_g <= 0x11):
                continue
            pr_g = dx_g.get_prototype(m_g.proto_idx)
            if pr_g.parameters_type:
                continue
            rd_g = f'(){dx_g.get_type(pr_g.return_type_idx).descriptor}'
            jn_g = resolve_dex_method_name(owner_int, m_g.name, rd_g, True)
            out_g.add((jn_g, rd_g))
        res_g = frozenset(out_g)
        pure_synth_getter_cache[owner_int] = res_g
        return res_g

    stats = collections.Counter()
    sugar = collections.Counter()
    arith_shifts = []
    array_shifts = []
    return_shifts = []
    monitor_shifts = []
    try_shifts = []
    polarity_shifts = []

    try:
        prev_dex = None
        callbacks = _anonymous_callbacks(model, compiled_classes, anon_compiled)
        stats['anonymous_bodies_matched'] = len(callbacks)
        bodies = {**compiled_classes, **{name: anon_compiled[name] for name in callbacks}}
        for bin_name, cinfo in sorted(bodies.items()):
            desc = dex_desc_of_bin.get(bin_name) or callbacks.get(bin_name)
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
                if cm_scan['mflags'] & 0x1000 or (bin_name in callbacks and cmname.startswith('<')):
                    continue
                if is_enum and cmname in ('<clinit>', 'values', 'valueOf'):
                    continue
                unmapped_cmdesc = unmap_desc(cmdesc)
                dm = dex_methods_by_key.get((cmname, unmapped_cmdesc))
                if dm is None:
                    continue
                if (
                    only_methods is not None
                    and (desc, cmname) not in only_methods
                    and (desc, dm.name) not in only_methods
                ):
                    continue
                eff_c = cm_scan
                if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                    as_sc = anon_compiled[asc_static_bin]['methods'].get(('<clinit>', '()V'))
                    if as_sc is not None:
                        eff_c = as_sc
                c_live_sget_keys = {(fn_s, unmap_desc(fd_s)) for _, fn_s, fd_s in eff_c.get('sgets', ())}

                def _method_const_sfield(o_i: str, f_n: str, f_d: str):
                    if (f_n, f_d) in c_live_sget_keys or (util.java_name(f_n), f_d) in c_live_sget_keys:
                        return None
                    return _lookup_dex_jls_const_field(o_i, f_n, f_d)

                c_read_blocks = None

                def _static_read_key(owner, name, fd):
                    nonlocal c_read_blocks
                    if c_read_blocks is None:
                        c_read_blocks = collections.defaultdict(list)
                        for block, reads in eff_c.get('block_sgets', {}).items():
                            for co, cn, cd in reads:
                                raw_fd = unmap_desc(cd)
                                decl, shown, _ = resolve_field(unmap_bin(co), cn, raw_fd, True)
                                c_read_blocks[block].append((decl, shown, raw_fd))
                    decl, shown, flags = resolve_field(owner, name, fd, False)
                    key = (decl, shown, fd)
                    if flags & 0x0040 or any(key in reads for reads in c_read_blocks.values()):
                        return key
                    if decl != desc and decl in cls_records and any(
                        m.name == '<clinit>' and m._code_off for m in cls_records[decl][2].methods
                    ):
                        return key
                    return None

                dm_scan = scan_dex_method_expr_and_scopes(
                    dex, dm, synth_methods=dex_synth_methods, const_sfield_fn=_method_const_sfield,
                    static_read_key=_static_read_key,
                )
                if dm_scan is None:
                    continue

                stats['compared_methods'] += 1
                # Only treat a switch-loop as synthesized state-machine dispatch
                # when JVM introduces one that DEX did not already have; natural
                # `while { switch }` loops present on both sides stay checked.
                has_dispatch = cm_scan['has_switch_loop'] and not dm_scan['has_switch_loop']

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
                has_sb_d = any(is_string_builder(do, dn) for _, do, dn, _ in dm_scan['calls'])
                has_sb_c = any(b_own == 'java/lang/invoke/StringConcatFactory' for b_own, _, _ in eff_c['indys']) or any(
                    is_string_builder(unmap_bin(co), cn) for _, co, cn, _ in eff_c['calls']
                )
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

                def _norm_prov_atom(a, is_cls_side: bool):
                    if not isinstance(a, tuple) or not a:
                        return a
                    k = a[0]
                    if k == 'PARAM':
                        if not is_cls_side and enum_param_map:
                            return ('PARAM', enum_param_map.get(a[1], a[1]))
                        return a
                    if k in ('IFIELD', 'SFIELD') and len(a) == 4:
                        _, fo, fn, fd = a
                        if is_cls_side:
                            uo = desc[1:-1] if (cmname == '<clinit>' and k == 'SFIELD' and fo == asc_static_bin) else unmap_bin(fo)
                            if uo.startswith('@anon:'):
                                return k
                            ufd = unmap_desc(fd)
                            decl_d, shown_fn, rfl = resolve_field(uo, fn, ufd, True)
                        else:
                            if _is_inlined_dex_anon_cls(
                                fo, top_dex_prefix, dex, cls_records, bin_name_of, compiled_classes, model['owners']
                            ):
                                return k
                            decl_d, shown_fn, rfl = resolve_field(fo, fn, fd, False)
                        if (rfl & 0x1000) and (k == 'SFIELD' or '$' in fn or '$' in shown_fn):
                            return k
                        return (k, decl_d, shown_fn)
                    if k == 'CALL_RET' and len(a) == 6:
                        _, st, co, mn, cd, ord_v = a
                        if is_cls_side:
                            uo = unmap_bin(co)
                            ud = unmap_desc(cd)
                            if uo.startswith('@anon:'):
                                return 'CALL_RET'
                            nn = mn
                            ar = len(split_params(ud)[0])
                        else:
                            if _is_inlined_dex_anon_cls(
                                co, top_dex_prefix, dex, cls_records, bin_name_of, compiled_classes, model['owners']
                            ):
                                return 'CALL_RET'
                            nn = resolve_dex_method_name(co, mn, cd, st)
                            base_jn = mn if mn in ('<init>', '<clinit>') else util.java_name(mn)
                            if nn != base_jn and (co, mn, cd, st) not in enum_aliases:
                                ord_v = None
                            ar = len(split_params(cd)[0])
                        if st and (nn, ud if is_cls_side else cd) in _owner_pure_synth_static_getters(uo if is_cls_side else co):
                            return 'CALL_RET'
                        if has_sb_d and nn in ('toString', 'valueOf', 'concat'):
                            ord_v = None
                        if c_has_str_sw and not st and nn == 'equals' and ar == 1:
                            ord_v = None
                        return ('CALL_RET', st, nn, ar, ord_v)
                    if k == 'ARRAY_ELEM' and len(a) == 3:
                        nh1 = tuple(sorted((_norm_prov_atom(x, is_cls_side) for x in a[1]), key=repr))
                        nh2 = tuple(sorted((_norm_prov_atom(x, is_cls_side) for x in a[2]), key=repr))
                        return ('ARRAY_ELEM', nh1, nh2)
                    if k == 'COMPUTED' and len(a) == 4:
                        opn_c = a[1]
                        nh1 = tuple(sorted((_norm_prov_atom(x, is_cls_side) for x in a[2]), key=repr))
                        nh2 = tuple(sorted((_norm_prov_atom(x, is_cls_side) for x in a[3]), key=repr))
                        if opn_c not in _PROV_UNARY_OPS and opn_c not in _PROV_NON_COMM_OPS and repr(nh2) < repr(nh1):
                            nh1, nh2 = nh2, nh1
                        return ('COMPUTED', opn_c, nh1, nh2)
                    return a

                def norm_prov_set(pset, is_cls_side: bool):
                    if not pset:
                        return pset
                    return frozenset(_norm_prov_atom(a, is_cls_side) for a in pset if a not in ('_ONE', '_BIT01', '_BOOL_MAT'))

                def prov_compatible(pd_set, pc_set, is_ref: bool = False, slot_desc: str = '') -> bool:
                    if not pd_set or not pc_set:
                        return True
                    ed = set(pd_set) - {'CONST_PHI'}
                    ec = set(pc_set) - {'CONST_PHI'}
                    if not ed or not ec:
                        return True
                    d_had_01_phi = 'NULL_ZERO' in ed and 'CONST' in ed
                    c_had_01_phi = 'NULL_ZERO' in ec and 'CONST' in ec
                    d_had_orig_const = 'CONST' in ed
                    d_had_orig_comp = _prov_has_cat(ed, 'COMPUTED')
                    if 'CONST_EXPR' in ed:
                        ed.update(('CONST', 'NULL_ZERO'))
                    if _prov_has_cat(pd_set, 'SFIELD'):
                        ed.update(('CONST', 'NULL_ZERO', 'COMPUTED'))
                    if not is_ref:
                        if d_had_01_phi:
                            ed.add('COMPUTED')
                        if c_had_01_phi:
                            ec.add('COMPUTED')
                        if slot_desc in ('F', 'D'):
                            if d_had_orig_const:
                                ed.add('COMPUTED')
                            if d_had_orig_comp:
                                ed.add('CONST')
                    else:
                        if has_sb_d and _prov_has_cat(ed, 'CALL_RET') and slot_desc in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;', 'Ljava/lang/Object;'):
                            ed.add('CONST')
                    return any(
                        _atoms_match_norm(ad, ac, is_inner_ctor=(is_inner_ctor if is_ref else False), has_sb=has_sb_d)
                        for ad in ed
                        for ac in ec
                    )

                # ---------------- GATE 13: RETURN PROVENANCE ----------------
                d_rets = [(rc, norm_prov_set(rp, False)) for rc, rp, _ in dm_scan['returns']]
                c_rets = [(rc, norm_prov_set(rp, True)) for rc, rp, _ in eff_c['returns']]
                if d_rets and c_rets and not has_dispatch:
                    stats['return_compared_methods'] += 1
                    d_rcats = {rc for rc, _ in d_rets}
                    c_rcats = {rc for rc, _ in c_rets}
                    if d_rcats != c_rcats:
                        return_shifts.append((bin_name, cmname, cmdesc, ('return_kind_shift', sorted(d_rcats), sorted(c_rcats))))
                    elif 'V' not in d_rcats:
                        is_ref_ret = 'REF' in d_rcats
                        d_rprovs = [rp for _, rp in d_rets if rp]
                        c_rprovs = [rp for _, rp in c_rets if rp]
                        d_runion = frozenset().union(*d_rprovs) if d_rprovs else frozenset()
                        c_runion = frozenset().union(*c_rprovs) if c_rprovs else frozenset()
                        if d_runion and c_runion:
                            if is_ref_ret and c_runion == frozenset({'NULL_ZERO'}) and d_runion != frozenset({'NULL_ZERO'}):
                                return_shifts.append(
                                    (bin_name, cmname, cmdesc, ('collapsed_return_to_null', _fmt_prov(d_runion), _fmt_prov(c_runion)))
                                )
                            else:
                                c_bool_ret_cp = (
                                    norm_prov_set(eff_c.get('bool_ret_cond_prov'), True)
                                    if cm_ret in ('Z', 'I', 'B', 'S', 'C', 'J')
                                    else None
                                )
                                d_zret_p_set = (
                                    {
                                        norm_prov_set(rt_v[1], False)
                                        for rt_v in dm_scan.get('blk_ret', {}).values()
                                        if (cm_ret == 'Z' or rt_v[2] == 'Z_VAL') and rt_v[1]
                                    }
                                    if c_bool_ret_cp
                                    else set()
                                )

                                c_z_cond_provs = (
                                    [
                                        norm_prov_set(br_l[0], True)
                                        for _, _, _, br_l, _, _, _ in eff_c.get('cond_branches', ())
                                        if br_l and br_l[0]
                                    ]
                                    if cm_ret == 'Z' and _CONST_ONLY_PROV <= c_runion
                                    else ()
                                )
                                d_bool_ret_cp = (
                                    norm_prov_set(dm_scan.get('bool_ret_cond_prov'), False)
                                    if cm_ret == 'Z' and _CONST_ONLY_PROV <= d_runion
                                    else None
                                )

                                def _is_z_to_int01_ret(dp_s, cp_s) -> bool:
                                    if not (bool(cp_s) and cp_s <= _CONST_ONLY_PROV):
                                        return False
                                    if (
                                        c_bool_ret_cp
                                        and (dp_s in d_zret_p_set or (cm_ret == 'Z' and bool(dp_s)))
                                        and prov_compatible(dp_s, c_bool_ret_cp, is_ref=False, slot_desc='Z')
                                    ):
                                        return True
                                    if (
                                        c_z_cond_provs
                                        and bool(dp_s)
                                        and not (dp_s <= _CONST_ONLY_PROV)
                                        and any(
                                            prov_compatible(dp_s, zcp, is_ref=False, slot_desc='Z')
                                            for zcp in c_z_cond_provs
                                        )
                                    ):
                                        return True
                                    return False

                                def _is_int01_to_z_ret(dp_s, cp_s) -> bool:
                                    if not (
                                        cm_ret == 'Z'
                                        and bool(dp_s)
                                        and dp_s <= _CONST_ONLY_PROV
                                        and _CONST_ONLY_PROV <= d_runion
                                    ):
                                        return False
                                    if not (bool(cp_s) and not (cp_s <= _CONST_ONLY_PROV)):
                                        return False
                                    return bool(
                                        d_bool_ret_cp
                                        and prov_compatible(d_bool_ret_cp, cp_s, is_ref=False, slot_desc='Z')
                                    )

                                def _ret_fwd_ok(dp_s, cp_s) -> bool:
                                    if _is_z_to_int01_ret(dp_s, cp_s) or _is_int01_to_z_ret(dp_s, cp_s):
                                        return True
                                    return prov_compatible(dp_s, cp_s, is_ref=is_ref_ret, slot_desc=cm_ret)

                                def _ret_rev_ok(dp_s, cp_s) -> bool:
                                    if _is_z_to_int01_ret(dp_s, cp_s) or _is_int01_to_z_ret(dp_s, cp_s):
                                        return True
                                    if (
                                        'CONST_PHI' in dp_s
                                        and bool(cp_s)
                                        and cp_s <= _CONST_ONLY_PROV
                                        and not (c_runion <= _CONST_ONLY_PROV)
                                    ):
                                        return True
                                    return prov_compatible(dp_s, cp_s, is_ref=is_ref_ret, slot_desc=cm_ret)

                                bad_d = next((dp_s for dp_s in d_rprovs if not any(_ret_fwd_ok(dp_s, cp_s) for cp_s in c_rprovs)), None)
                                bad_c = (
                                    None
                                    if bad_d is not None
                                    else next((cp_s for cp_s in c_rprovs if not any(_ret_rev_ok(dp_s, cp_s) for dp_s in d_rprovs)), None)
                                )
                                if bad_d is not None:
                                    return_shifts.append(
                                        (bin_name, cmname, cmdesc, ('disjoint_return', _fmt_prov(bad_d), _fmt_prov(c_runion)))
                                    )
                                elif bad_c is not None:
                                    return_shifts.append(
                                        (bin_name, cmname, cmdesc, ('disjoint_return', _fmt_prov(d_runion), _fmt_prov(bad_c)))
                                    )

                def access_key(event, is_class):
                    kind = event[0]
                    if kind in ('fget', 'fput'):
                        _, op, owner, name, fd = event[:5]
                        if is_class:
                            owner = unmap_bin(owner)
                            fd = unmap_desc(fd)
                        if owner.startswith('@anon:'):
                            return None
                        decl, shown, _ = resolve_field(owner, name, fd, is_class)
                        return op, decl, shown, fd
                    if kind == 'call':
                        _, mode, owner, name, md = event
                        static = mode == 'static'
                        if is_class:
                            owner, md = unmap_bin(owner), unmap_desc(md)
                        elif name != '<init>':
                            name = resolve_dex_method_name(owner, name, md, static)
                        if owner.startswith('@anon:'):
                            return None
                        if static or name == '<init>':
                            return 'call', static, owner, name, md
                        return 'call', False, name, md
                    if kind == 'cast' and is_class:
                        return kind, unmap_desc(event[1])
                    return event

                # Balanced site counts are independent of the layout of a
                # dispatch loop. Preserve the older scope and presence checks
                # as well, without emitting two diagnostics for one method.
                depth_shift = None
                if dm_scan['monitor_enters'] and eff_c['monitor_enters']:
                    depth_shift = _coverage_shift(dm_scan.get('access_depths', {}),
                                                  eff_c.get('access_depths', {}), access_key)
                    if depth_shift:
                        depth_shift = (bin_name, cmname, cmdesc, ('monitor_access_shift', *depth_shift))

                def try_access_shift():
                    def types(scan, is_class):
                        caught = {unmap_desc(t) if is_class else t for t in scan['explicit_catch_types']}
                        if scan.get('has_finally_catchall'):
                            caught.add('Ljava/lang/Throwable;')
                        return caught

                    shared = types(dm_scan, False) & types(eff_c, True)
                    if not shared:
                        return None
                    # A builder chain can be lowered to invokedynamic while
                    # another chain is duplicated. Even a balanced count of
                    # append(Object) need not represent the same operations.
                    def builders(scan):
                        return collections.Counter(
                            (name, desc) for _, owner, name, desc in scan['calls']
                            if is_string_builder(owner, name)
                        )

                    mixed_concat = any(
                        owner == 'java/lang/invoke/StringConcatFactory' for owner, _, _ in eff_c['indys']
                    ) and builders(dm_scan) != builders(eff_c)

                    # Bytecode optimizers can shorten a protected range past
                    # a non-throwing access. Only compare meaningful edges.
                    def relevant(event, handler):
                        kind = event[0]
                        if kind == 'call' and event[3:5] != ('getClass', '()Ljava/lang/Class;'):
                            if mixed_concat and is_string_builder(event[2], event[3]):
                                return False
                            if (event[1:4] == ('static', 'java/lang/Math', 'min')
                                    and event[4] in ('(II)I', '(JJ)J')
                                    and is_checked_only_exc(handler)):
                                return False
                            return True
                        if kind in ('fget', 'fput') and event[5]:
                            return False  # non-null receiver or own static field
                        if handler == 'Ljava/lang/Throwable;':
                            return True
                        if is_checked_only_exc(handler):
                            return False
                        if kind in ('fget', 'fput') and event[1] in ('sget', 'sput'):
                            return handler in ancestors('Ljava/lang/Error;') or 'Ljava/lang/Error;' in ancestors(handler)
                        if kind == 'new_array':
                            return handler in ancestors('Ljava/lang/NegativeArraySizeException;')
                        if kind == 'cast':
                            return handler in ancestors('Ljava/lang/ClassCastException;')
                        if handler in ancestors('Ljava/lang/NullPointerException;'):
                            return True
                        if kind in ('aget', 'aput') and handler in ancestors('Ljava/lang/ArrayIndexOutOfBoundsException;'):
                            return True
                        return kind == 'aput' and handler in ancestors('Ljava/lang/ArrayStoreException;')

                    def is_sub_exc(sub: str, sup: str) -> bool:
                        if sup == 'Ljava/lang/Throwable;' and sub.startswith('L'):
                            return True
                        return is_sub_desc(sub, sup)

                    def regions(scan, is_class):
                        result = collections.Counter()
                        routes_d = () if is_class else scan.get('catch_routes', ())
                        for (event, raw), n in scan.get('access_handlers', {}).items():
                            covered = set()
                            for c in raw:
                                caught = ('Ljava/lang/Throwable;' if c == '@FINALLY'
                                          else (unmap_desc(c) if is_class else c))
                                if not any(is_sub_exc(caught, earlier) for earlier in covered):
                                    covered.add(caught)
                            if not is_class and routes_d and len(covered) > 1:
                                for cand_r in list(covered):
                                    if _redundant_catch_type(routes_d, cand_r, covered - {cand_r}, is_sub_exc):
                                        covered.remove(cand_r)
                            region = tuple(sorted(c for c in covered & shared if relevant(event, c)))
                            result[(event, region)] += n
                        return result

                    sh = _coverage_shift(regions(dm_scan, False), regions(eff_c, True), access_key)
                    if sh is not None:
                        ev_k, d_cnts, c_cnts = sh
                        # One-way sound equivalence: JVM §5.5 guarantees own-class `sput`
                        # cannot throw once the class is initialized, so moving it INTO a
                        # try block (`DEX = 100% uncaught -> javac = caught`, same site count)
                        # is behavior-preserving. Moving it OUT of a try block (`DEX = caught
                        # -> javac = uncaught`, e.g. Clash #1135) can alter catch-fallthrough
                        # execution and MUST still be flagged.
                        if (
                            isinstance(ev_k, tuple)
                            and len(ev_k) >= 2
                            and ev_k[0] == 'sput'
                            and ev_k[1] == desc
                            and len(d_cnts) == 1
                            and d_cnts[0][0] == ()
                            and sum(c for _, c in c_cnts) == d_cnts[0][1]
                            and all(bool(r) for r, _ in c_cnts)
                        ):
                            return None
                    return sh

                handler_shift = None
                if dm_scan.get('access_handlers') and eff_c.get('access_handlers'):
                    sites = try_access_shift()
                    if sites:
                        handler_shift = (bin_name, cmname, cmdesc, ('try_access_shift', *sites))
                try_before = len(try_shifts)
                choice_compared, choice_shift = _reversed_choice(dm_scan, eff_c, norm_prov_set)
                if choice_compared:
                    stats['polarity_compared_methods'] += 1
                polarity_before = len(polarity_shifts)
                init_shift = _initializer_shift(dm_scan, eff_c, norm_prov_set)
                if has_dispatch or has_inlined_anon:
                    def directional(scan, is_class):
                        for op, lp, rp in scan['arith_ops']:
                            if op in _NON_COMM_OPS:
                                yield op, norm_prov_set(lp, is_class), norm_prov_set(rp, is_class)
                    compared, reversal = _reversed_operands(
                        directional(dm_scan, False), directional(eff_c, True)
                    )
                    if compared:
                        stats['arith_compared_methods'] += 1
                        stats['arith_direction_compared_methods'] += 1
                    if reversal:
                        arith_shifts.append((bin_name, cmname, cmdesc, reversal))
                    if dm_scan.get('array_inits'):
                        stats['array_compared_methods'] += 1
                    if init_shift:
                        array_shifts.append((bin_name, cmname, cmdesc, init_shift))
                    if handler_shift:
                        stats['try_compared_methods'] += 1
                        try_shifts.append(handler_shift)
                    if depth_shift:
                        stats['monitor_compared_methods'] += 1
                        monitor_shifts.append(depth_shift)
                    if choice_shift:
                        polarity_shifts.append((bin_name, cmname, cmdesc, choice_shift))
                    # Skip intra-method flat expression/scope multisets when anon/lambda bodies or state-machine dispatch alter local blocks
                    continue

                # ---------------- GATE 11: ARITHMETIC & BITWISE EXPRESSIONS ----------------
                if not has_str_switch:
                    stats['arith_compared_methods'] += 1
                    arith_before = len(arith_shifts)
                    d_arith = [(opn, norm_prov_set(lp, False), norm_prov_set(rp, False)) for opn, lp, rp in dm_scan['arith_ops']]
                    c_arith = [(opn, norm_prov_set(lp, True), norm_prov_set(rp, True)) for opn, lp, rp in eff_c['arith_ops']]
                    # Re-attach DEX `xor-int/lit8 1` when javac also emitted an explicit `I_XOR` (i.e. `int ^ 1` rather than `!bool`),
                    # preferring `xor1_ops` entries that provenance-match `.class` `I_XOR` operands.
                    c_ixors = [(lp, rp) for opn, lp, rp in c_arith if opn == 'I_XOR']
                    c_ixor_cnt = len(c_ixors)
                    d_ixor_cnt = sum(1 for opn, _, _ in d_arith if opn == 'I_XOR')
                    if c_ixor_cnt > d_ixor_cnt and dm_scan['xor1_ops']:
                        need_x = c_ixor_cnt - d_ixor_cnt
                        shifted_x1 = [(opn, norm_prov_set(lp, False), norm_prov_set(rp, False)) for opn, lp, rp in dm_scan['xor1_ops']]
                        matched_x1 = []
                        unmatched_x1 = []
                        for item_x in shifted_x1:
                            _, xlp, xrp = item_x
                            if any(
                                (prov_compatible(xlp, clp) and prov_compatible(xrp, crp))
                                or (prov_compatible(xlp, crp) and prov_compatible(xrp, clp))
                                for clp, crp in c_ixors
                            ):
                                matched_x1.append(item_x)
                            else:
                                unmatched_x1.append(item_x)
                        for item_x in (matched_x1 + unmatched_x1)[:need_x]:
                            d_arith.append(item_x)

                    # Re-attach provably-dead integer/long div/rem with a provably non-zero
                    # constant divisor only when `.class` retained them; if the decompiler
                    # elided them, no ArithmeticException path was lost.
                    if dm_scan.get('dead_nonzero_divrem'):
                        dead_by_op = collections.defaultdict(list)
                        for opn, lp, rp in dm_scan['dead_nonzero_divrem']:
                            dead_by_op[opn].append((opn, norm_prov_set(lp, False), norm_prov_set(rp, False)))
                        c_divrem_by_op = collections.defaultdict(list)
                        for opn, clp, crp in c_arith:
                            if opn in dead_by_op:
                                c_divrem_by_op[opn].append((clp, crp))
                        d_divrem_cnt = collections.Counter(x[0] for x in d_arith)
                        for opn, c_list_op in c_divrem_by_op.items():
                            need_d = len(c_list_op) - d_divrem_cnt[opn]
                            if need_d <= 0 or not dead_by_op.get(opn):
                                continue
                            matched_d, unmatched_d = [], []
                            for item_d in dead_by_op[opn]:
                                _, dlp, drp = item_d
                                if any(
                                    prov_compatible(dlp, clp) and prov_compatible(drp, crp)
                                    for clp, crp in c_list_op
                                ):
                                    matched_d.append(item_d)
                                else:
                                    unmatched_d.append(item_d)
                            for item_d in (matched_d + unmatched_d)[:need_d]:
                                d_arith.append(item_d)

                    d_op_counts = collections.Counter(x[0] for x in d_arith)
                    c_op_counts = collections.Counter(x[0] for x in c_arith)
                    if set(d_op_counts) != set(c_op_counts):
                        arith_shifts.append(
                            (bin_name, cmname, cmdesc, ('op_set_shift', dict(d_op_counts), dict(c_op_counts)))
                        )
                    elif any(c_op_counts[opk] < d_cnt for opk, d_cnt in d_op_counts.items()):
                        arith_shifts.append(
                            (bin_name, cmname, cmdesc, ('op_multiset_shift', dict(d_op_counts), dict(c_op_counts)))
                        )
                    else:
                        # Verify 1-to-1 DEX->CLASS operand provenance injection (directional on SUB, DIV, REM, SHL, SHR, USHR)
                        # AND reverse CLASS->DEX provenance coverage whenever shared-tail/finally duplication increases len(c_list) > len(d_list).
                        by_op_d = collections.defaultdict(list)
                        by_op_c = collections.defaultdict(list)
                        for opn, lp, rp in d_arith:
                            by_op_d[opn].append((lp, rp))
                        for opn, lp, rp in c_arith:
                            by_op_c[opn].append((lp, rp))
                        for opn, d_list in by_op_d.items():
                            c_list = by_op_c[opn]
                            if opn in _UNARY_OPS:
                                ok_fn = lambda d, c: prov_compatible(d[0], c[0])
                            elif opn in _NON_COMM_OPS:
                                ok_fn = lambda d, c: prov_compatible(d[0], c[0]) and prov_compatible(d[1], c[1])
                            else:
                                ok_fn = lambda d, c: (
                                    (prov_compatible(d[0], c[0]) and prov_compatible(d[1], c[1]))
                                    or (prov_compatible(d[0], c[1]) and prov_compatible(d[1], c[0]))
                                )
                            mis = _bipartite_mismatch(d_list, c_list, ok_fn)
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
                            if len(c_list) > len(d_list) and not all(
                                any(ok_fn(d_it, c_it) for d_it in d_list) for c_it in c_list
                            ):
                                arith_shifts.append(
                                    (bin_name, cmname, cmdesc, ('op_multiset_shift', dict(d_op_counts), dict(c_op_counts)))
                                )
                                break

                    # Overlapping possible values may pass the compatibility
                    # matching even when their full sets have changed sides.
                    if len(arith_shifts) == arith_before:
                        _, reversal = _reversed_operands(d_arith, c_arith)
                        if reversal:
                            arith_shifts.append((bin_name, cmname, cmdesc, reversal))

                # ---------------- GATE 12: ARRAY ELEMENT READS & WRITES ----------------
                stats['array_compared_methods'] += 1
                array_before = len(array_shifts)
                d_arr = [
                    (ak, ac, norm_prov_set(ap, False), norm_prov_set(ip, False), norm_prov_set(vp, False))
                    for ak, ac, ap, ip, vp in dm_scan['array_ops']
                ]
                c_arr = [
                    (ak, ac, norm_prov_set(ap, True), norm_prov_set(ip, True), norm_prov_set(vp, True))
                    for ak, ac, ap, ip, vp in eff_c['array_ops']
                ]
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
                    for key_ac in sorted(d_arr_cats):
                        d_sub = [(ap, ip, vp) for ak, ac, ap, ip, vp in d_arr if (ak, ac) == key_ac]
                        c_sub = [(ap, ip, vp) for ak, ac, ap, ip, vp in c_arr if (ak, ac) == key_ac]
                        is_aget_k = key_ac[0] == 'aget'
                        is_ref_ek = key_ac[1] == 'REF'
                        # Copies of a shared tail can lie on different paths.
                        # Operations in a single block execute together, so
                        # they cannot all stand for the same DEX instruction.
                        if len(c_sub) < len(d_sub) or (
                            len(c_sub) > len(d_sub)
                            and any(
                                count > len(d_sub)
                                for (ak, ac, _), count in eff_c['array_block_counts'].items()
                                if (ak, ac) == key_ac
                            )
                        ):
                            array_shifts.append(
                                (bin_name, cmname, cmdesc, ('array_multiset_shift', key_ac, len(d_sub), len(c_sub)))
                            )
                            break
                        _LOOP_SEED_CATS = frozenset(('NULL_ZERO', 'IFIELD', 'CALL_RET', 'ARRAY_ELEM'))
                        _LOOP_STEP_OPS = frozenset(('I_ADD', 'I_SUB', 'L_ADD', 'L_SUB'))

                        def _is_loop_step(a) -> bool:
                            if not (isinstance(a, tuple) and len(a) == 4 and a[0] == 'COMPUTED' and a[1] in _LOOP_STEP_OPS):
                                return False
                            for const_s, rec_s in ((a[2], a[3]), (a[3], a[2])):
                                if const_s == ('CONST',) and isinstance(rec_s, tuple):
                                    for sub in rec_s:
                                        if (
                                            isinstance(sub, tuple)
                                            and len(sub) >= 2
                                            and sub[0] in ('COMPUTED', 'COMPUTED_CONST', 'COMPUTED_CEX')
                                            and sub[1] == a[1]
                                        ):
                                            return True
                            return False

                        def _has_loop_seed(pset) -> bool:
                            for a in pset:
                                if a == 'NULL_ZERO' or (isinstance(a, tuple) and a and a[0] == 'PARAM'):
                                    return True
                                if _atom_cat(a) in _LOOP_SEED_CATS:
                                    return True
                            return False

                        def _index_seed_ok(di, ci) -> bool:
                            if not di or not ci or _prov_has_cat(di, 'SFIELD') or _prov_has_cat(ci, 'SFIELD'):
                                return True
                            if not (any(_is_loop_step(a) for a in di) and any(_is_loop_step(a) for a in ci)):
                                return True
                            return _has_loop_seed(di) == _has_loop_seed(ci)

                        def array_compatible(d, c):
                            return (
                                prov_compatible(d[0], c[0], is_ref=True)
                                and prov_compatible(d[1], c[1], is_ref=False)
                                and _index_seed_ok(d[1], c[1])
                                and (is_aget_k or prov_compatible(d[2], c[2], is_ref=is_ref_ek))
                            )

                        bad_pair = _bipartite_mismatch(d_sub, c_sub, array_compatible)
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
                        if len(c_sub) > len(d_sub) and not all(
                            any(array_compatible(d_it, c_it) for d_it in d_sub) for c_it in c_sub
                        ):
                            array_shifts.append(
                                (bin_name, cmname, cmdesc, ('array_multiset_shift', key_ac, len(d_sub), len(c_sub)))
                            )
                            break

                if init_shift and len(array_shifts) == array_before:
                    array_shifts.append((bin_name, cmname, cmdesc, init_shift))

                # Normalize scope events for Gates 14 (monitor), 15 (try), & 16 (branch polarity)

                empty_unlocks = _elided_unlock_markers(
                    dex, dm, cls_records, dm_scan['calls'], eff_c['calls']
                )

                def norm_scope_ev(ev, is_cls_side: bool, for_try: bool = False, catch_desc: str = None):
                    tag = ev[0]
                    if tag == 'monitorenter':
                        return ('monitorenter',)
                    if tag == 'athrow':
                        return ('athrow',)
                    if tag == 'aput':
                        if for_try and catch_desc and is_checked_only_exc(catch_desc):
                            return None
                        return ('aput', ev[1])
                    if tag == 'fput':
                        fk, o, fn, fd = ev[1], ev[2], ev[3], ev[4]
                        is_nonthrow_recv = bool(ev[5]) if len(ev) > 5 else False
                        if for_try and (is_nonthrow_recv or (catch_desc and is_checked_only_exc(catch_desc))):
                            return None
                        if is_cls_side and cmname == '<clinit>' and fk == 'sput' and o == asc_static_bin:
                            uo = desc[1:-1]
                        else:
                            uo = unmap_bin(o) if is_cls_side else o
                        ufd = unmap_desc(fd) if is_cls_side else fd
                        if uo.startswith('@anon:'):
                            return None
                        decl_d, shown_fn, rfl = resolve_field(uo, fn, ufd, is_cls_side)
                        if rfl & 0x1000:
                            return None
                        return ('fput', fk, decl_d, shown_fn)
                    _, ck, o, n, d = ev
                    if empty_unlocks and not is_cls_side and ev[1:] in _INLINE_PAIR:
                        return None
                    uo = unmap_bin(o) if is_cls_side else o
                    ud = unmap_desc(d) if is_cls_side else d
                    if is_boxing(uo, n, ud) or (uo in _UNBOX_NUMBER_OWNERS and (n, ud) in _UNBOX_NUMBER_METHODS):
                        return None
                    # Keep addSuppressed as a real mutation of the receiver.
                    # DEX can name Throwable while javac names its subclass.
                    # Both must reach the same call event below.
                    if (uo, n, ud) in (
                        ('java/lang/Integer', 'compare', '(II)I'),
                        ('java/lang/Long', 'compare', '(JJ)I'),
                        ('java/lang/Float', 'compare', '(FF)I'),
                        ('java/lang/Double', 'compare', '(DD)I'),
                        ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'),
                        ('java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'),
                        ('java/lang/Class', 'getName', '()Ljava/lang/String;'),
                        ('java/lang/Class', 'forName', '(Ljava/lang/String;)Ljava/lang/Class;'),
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
                        has_sb_c
                        and has_sb_d
                        and (uo, n, ud) == ('java/lang/String', 'valueOf', '(Ljava/lang/Object;)Ljava/lang/String;')
                    ):
                        return None
                    if (
                        (n == 'ordinal' and ud == '()I' and is_enum_owner(uo))
                        # Only javac's default enum lookup is scaffolding.
                        # A preserved DEX implementation can call user code.
                        or (
                            n == 'values' and ud == f'()[L{uo};' and is_enum_owner(uo)
                            and (is_cls_side or resolve_dex_method_name(uo, n, ud, True) == n)
                        )
                        or (n == 'clone' and ud == '()Ljava/lang/Object;' and uo.startswith('[L') and uo.endswith(';') and is_enum_owner(uo[2:-1]))
                    ):
                        return None
                    jn = n if is_cls_side else resolve_dex_method_name(uo, n, ud, ck == 'static')
                    if ck == 'static' and (jn, ud) in _owner_pure_synth_static_getters(uo):
                        return None
                    return ('call', jn == '<init>', ck == 'static', jn, len(split_params(ud)[0]))

                # ---------------- GATE 14: MONITOR PAIRING & CRITICAL-SECTION SCOPE ----------------
                d_mons = [norm_prov_set(mp, False) for mp in dm_scan['monitor_enters']]
                c_mons = [norm_prov_set(mp, True) for mp in eff_c['monitor_enters']]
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
                            if d_levs == c_levs and depth_shift:
                                monitor_shifts.append(depth_shift)
                            elif d_levs != c_levs:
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
                    d_ct_raw = set(dm_scan['explicit_catch_types'])
                    c_ct_raw = {unmap_desc(ct) for ct in eff_c['explicit_catch_types']}
                    c_te_by_unmapped = collections.defaultdict(list)
                    for raw_ct, evs_c in eff_c['try_events'].items():
                        c_te_by_unmapped[unmap_desc(raw_ct)].extend(evs_c)

                    # Rule T1: Synthetic R8 InitClass `try { Class.forName(T.class.getName()); } catch (ClassNotFoundException)`
                    cnfe_d = 'Ljava/lang/ClassNotFoundException;'
                    if cnfe_d in c_ct_raw and cnfe_d not in d_ct_raw:
                        cnfe_evs = c_te_by_unmapped.get(cnfe_d, ())
                        has_for_name = any(
                            e[0] == 'call' and e[2] == 'java/lang/Class' and e[3] == 'forName'
                            for e in cnfe_evs
                        )
                        if has_for_name and all(norm_scope_ev(e, True, for_try=True, catch_desc=cnfe_d) is None for e in cnfe_evs):
                            c_ct_raw.discard(cnfe_d)
                            c_te_by_unmapped.pop(cnfe_d, None)

                    # Rule T4: JLS §11.2.3 unreachable checked catch pruned when DEX try range has zero call/athrow
                    for dt_cand in list(d_ct_raw - c_ct_raw):
                        if is_checked_only_exc(dt_cand):
                            dt_evs = dm_scan['try_events'].get(dt_cand, ())
                            if not any(e[0] in ('call', 'athrow') for e in dt_evs):
                                d_ct_raw.discard(dt_cand)

                    d_has_any = ('Ljava/lang/Throwable;' in d_ct_raw) or dm_scan.get('has_finally_catchall', False)
                    c_has_any = ('Ljava/lang/Throwable;' in c_ct_raw) or eff_c.get('has_finally_catchall', False)
                    d_spec = d_ct_raw - {'Ljava/lang/Throwable;'}
                    c_spec = c_ct_raw - {'Ljava/lang/Throwable;'}
                    # javac rejects multi-catch alternatives related by
                    # subclassing. Require the same target on every route,
                    # with no intervening filter, and a surviving parent (including Throwable).
                    def _is_sub_exc(sub: str, sup: str) -> bool:
                        if sup == 'Ljava/lang/Throwable;' and sub.startswith('L'):
                            return True
                        return is_sub_desc(sub, sup)

                    retained_t = (d_spec & c_spec) | ({'Ljava/lang/Throwable;'} if (d_has_any and c_has_any) else set())
                    for absent in list(d_spec - c_spec):
                        if _redundant_catch_type(
                            dm_scan.get('catch_routes', ()), absent, retained_t, _is_sub_exc
                        ):
                            d_spec.remove(absent)

                    if d_spec or c_spec or d_has_any or c_has_any:
                        stats['try_compared_methods'] += 1
                        spec_ok = (
                            len(d_spec) == len(c_spec)
                            and all(any(dt == ct or same_hierarchy(dt[1:-1], ct[1:-1]) for ct in c_spec) for dt in d_spec)
                            and all(any(dt == ct or same_hierarchy(dt[1:-1], ct[1:-1]) for dt in d_spec) for ct in c_spec)
                        )
                        if not spec_ok or (d_has_any != c_has_any):
                            d_shown_t = sorted(d_spec | ({'Ljava/lang/Throwable;'} if d_has_any else set()))
                            c_shown_t = sorted(c_spec | ({'Ljava/lang/Throwable;'} if c_has_any else set()))
                            try_shifts.append((bin_name, cmname, cmdesc, ('catch_types_shift', d_shown_t, c_shown_t)))
                        else:
                            d_spec_evs = {
                                x
                                for td_k in d_spec
                                for e in dm_scan['try_events'].get(td_k, ())
                                for x in (norm_scope_ev(e, False, for_try=True, catch_desc=td_k),)
                                if x is not None
                            }
                            c_spec_evs = {
                                x
                                for tc_k in c_spec
                                for e in c_te_by_unmapped.get(tc_k, ())
                                for x in (norm_scope_ev(e, True, for_try=True, catch_desc=tc_k),)
                                if x is not None
                            }
                            d_any_evs = {
                                x
                                for e in (
                                    list(dm_scan['try_events'].get('Ljava/lang/Throwable;', ()))
                                    + list(dm_scan.get('finally_events', ()))
                                )
                                for x in (norm_scope_ev(e, False, for_try=True, catch_desc='Ljava/lang/Throwable;'),)
                                if x is not None
                            }
                            c_any_evs = {
                                x
                                for e in (
                                    list(c_te_by_unmapped.get('Ljava/lang/Throwable;', ()))
                                    + list(eff_c.get('finally_events', ()))
                                )
                                for x in (norm_scope_ev(e, True, for_try=True, catch_desc='Ljava/lang/Throwable;'),)
                                if x is not None
                            }
                            # Note: In D8/R8, non-throwing string switch `String.equals` / `String.equalsIgnoreCase`
                            # predicates cannot throw checked exceptions or IllegalArgumentException/IllegalStateException;
                            # filter pure `String.equals`/`equalsIgnoreCase` only when `d_spec` has no NPE/RuntimeException/Exception supertype.
                            if d_spec_evs != c_spec_evs:
                                diff_c_only = c_spec_evs - d_spec_evs
                                diff_d_only = d_spec_evs - c_spec_evs
                                if (
                                    not diff_d_only
                                    and diff_c_only <= {
                                        ('call', False, False, 'equals', 1),
                                        ('call', False, False, 'equalsIgnoreCase', 1),
                                        ('call', False, True, 'c0', 2),
                                    }
                                    and all(
                                        'Ljava/lang/NullPointerException;' not in ancestors(td_k)
                                        and td_k not in ('Ljava/lang/RuntimeException;', 'Ljava/lang/Exception;', 'Ljava/lang/NullPointerException;')
                                        for td_k in d_spec
                                    )
                                ):
                                    diff_c_only = set()
                                diff_c_only = {
                                    ev for ev in diff_c_only
                                    if not (isinstance(ev, tuple) and len(ev) >= 3 and ev[0] == 'fput' and ev[1] == 'sput' and ev[2] == desc)
                                }
                                if diff_d_only or diff_c_only:
                                    try_shifts.append(
                                        (
                                            bin_name,
                                            cmname,
                                            cmdesc,
                                            ('try_covered_events_shift', sorted(diff_d_only), sorted(diff_c_only)),
                                        )
                                    )
                            elif d_has_any and d_any_evs != c_any_evs:
                                # Exclude synthetic `athrow` inside catch/rethrow wrapper blocks on finally/catchall
                                d_af = d_any_evs - {('athrow',)}
                                c_af = c_any_evs - {('athrow',)}
                                d_only_af = d_af - c_af
                                c_only_af = {
                                    ev for ev in (c_af - d_af)
                                    if not (isinstance(ev, tuple) and len(ev) >= 3 and ev[0] == 'fput' and ev[1] == 'sput' and ev[2] == desc)
                                }
                                if d_only_af or c_only_af:
                                    try_shifts.append(
                                        (
                                            bin_name,
                                            cmname,
                                            cmdesc,
                                            ('try_covered_events_shift', sorted(d_only_af), sorted(c_only_af)),
                                        )
                                    )

                if handler_shift and len(try_shifts) == try_before:
                    if has_twr or has_asc_rethrow:
                        stats['try_compared_methods'] += 1
                    try_shifts.append(handler_shift)

                # ---------------- GATE 16: BRANCH POLARITY, CONSTANT BOUND & OUTCOME CORRESPONDENCE ----------------
                if not has_str_switch and not has_enum_sw and not has_twr and not has_asc_rethrow:
                    d_raw_brs = dm_scan.get('cond_branches', ())
                    c_raw_brs = eff_c.get('cond_branches', ())
                    if d_raw_brs or c_raw_brs:
                        # Distinct implementations can have identical constructor
                        # names and arities. Use the allocated type when both
                        # representations contain the same alternatives.
                        alloc = dm_scan.get('allocated_types', {})
                        d_ctors = {
                            alloc.get((block, index), ev[2])
                            for block, events in dm_scan['blk_events'].items()
                            for index, ev in enumerate(events)
                            if ev[0] == 'call' and ev[3] == '<init>'
                        }
                        c_ctors = {unmap_bin(o) for _, o, n, _ in eff_c['calls'] if n == '<init>'}
                        shared_ctors = d_ctors & c_ctors

                        def _build_outcome_fn(scan_dict, is_cls_side: bool):
                            b_evs = scan_dict.get('blk_events', {})
                            guarded = dm_scan.get('guarded_sgets', {})
                            if guarded and is_cls_side:
                                active = {k for keys in guarded.values() for k in keys}
                                guarded = {
                                    b: [k for k in keys if k in active]
                                    for b, keys in c_read_blocks.items()
                                }
                            b_ret = scan_dict.get('blk_ret', {})
                            e_ret = scan_dict.get('edge_ret', {})
                            b_vops = scan_dict.get('blk_var_ops', {})
                            b_vcond = dict(scan_dict.get('blk_var_cond', {}))
                            b_rvar = scan_dict.get('blk_ret_var', {})
                            e_rvar = scan_dict.get('edge_ret_var', {})
                            raw_suc = scan_dict.get('norm_succs', {})
                            n_suc = dict(raw_suc)
                            for bi_c, dom_c, opk_c, l_it_c, r_it_c, tb_c, fb_c in scan_dict.get('cond_branches', ()):
                                taken_c = _eval_const_cmp_pair(dom_c, opk_c, l_it_c, r_it_c)
                                if taken_c is not None:
                                    n_suc[bi_c] = (tb_c if taken_c else fb_c,)
                                    b_vcond.pop(bi_c, None)
                            all_bs = set(n_suc) | {s for ss in n_suc.values() for s in ss} | set(b_evs) | set(b_ret)
                            terms = {b for b in all_bs if not n_suc.get(b)}
                            if not terms:
                                pdoms = {b: frozenset({b}) for b in all_bs}
                            else:
                                pdoms = {b: ({b} if b in terms else set(all_bs)) for b in all_bs}
                                chg_pd = True
                                while chg_pd:
                                    chg_pd = False
                                    for b in all_bs:
                                        if b in terms:
                                            continue
                                        succ_sets = [pdoms[s] for s in n_suc.get(b, ()) if s in pdoms]
                                        new_pd = ({b} | set.intersection(*succ_sets)) if succ_sets else {b}
                                        if new_pd != pdoms[b]:
                                            pdoms[b] = new_pd
                                            chg_pd = True

                            _MIN_IV = -(1 << 63)
                            _MAX_IV = (1 << 63) - 1
                            _NEG_VOP = {'EQ': 'NE', 'NE': 'EQ', 'LT': 'GE', 'GE': 'LT', 'GT': 'LE', 'LE': 'GT'}

                            def _refine_vc(cur_c, op_k: str, k_v: int):
                                lo_v, hi_v, nq_v = cur_c if cur_c is not None else (_MIN_IV, _MAX_IV, frozenset())
                                if op_k == 'EQ':
                                    if k_v < lo_v or k_v > hi_v or k_v in nq_v:
                                        return None
                                    return (k_v, k_v, frozenset())
                                if op_k == 'NE':
                                    if lo_v == k_v and hi_v == k_v:
                                        return None
                                    n_lo = lo_v + 1 if lo_v == k_v else lo_v
                                    n_hi = hi_v - 1 if hi_v == k_v else hi_v
                                    while n_lo in nq_v and n_lo <= n_hi:
                                        n_lo += 1
                                    while n_hi in nq_v and n_lo <= n_hi:
                                        n_hi -= 1
                                    if n_lo > n_hi:
                                        return None
                                    n_nq = frozenset(x for x in nq_v if n_lo < x < n_hi)
                                    if n_lo < k_v < n_hi and len(n_nq) < 4:
                                        n_nq = n_nq | {k_v}
                                    return (n_lo, n_hi, n_nq)
                                n_lo, n_hi = lo_v, hi_v
                                if op_k == 'LT':
                                    n_hi = min(hi_v, k_v - 1)
                                elif op_k == 'LE':
                                    n_hi = min(hi_v, k_v)
                                elif op_k == 'GT':
                                    n_lo = max(lo_v, k_v + 1)
                                else:  # GE
                                    n_lo = max(lo_v, k_v)
                                while n_lo in nq_v and n_lo <= n_hi:
                                    n_lo += 1
                                while n_hi in nq_v and n_lo <= n_hi:
                                    n_hi -= 1
                                if n_lo > n_hi:
                                    return None
                                return (n_lo, n_hi, frozenset(x for x in nq_v if n_lo < x < n_hi))

                            def _apply_vops(env_d: dict, b_id: int):
                                ops_seq = b_vops.get(b_id)
                                if not ops_seq:
                                    return
                                for op_it in ops_seq:
                                    ok_t = op_it[0]
                                    if ok_t == 'KILL':
                                        env_d.pop(op_it[1], None)
                                    elif ok_t == 'CONST':
                                        cv_i = op_it[2]
                                        env_d[op_it[1]] = (cv_i, cv_i, frozenset())
                                    else:  # COPY
                                        dst_v, src_v = op_it[1], op_it[2]
                                        if dst_v != src_v:
                                            if src_v in env_d:
                                                env_d[dst_v] = env_d[src_v]
                                            else:
                                                env_d.pop(dst_v, None)

                            dom_in_env = {rb_e: {} for rb_e in ({0} | set(scan_dict.get('exc_handler_bis', ())))}
                            if b_vcond or b_vops:
                                q_de = collections.deque(dom_in_env.keys())
                                in_q_de = set(dom_in_env.keys())
                                while q_de:
                                    cb_de = q_de.popleft()
                                    in_q_de.discard(cb_de)
                                    base_de = dict(dom_in_env[cb_de])
                                    _apply_vops(base_de, cb_de)
                                    ss_de = n_suc.get(cb_de, ())
                                    vc_de = b_vcond.get(cb_de) if len(ss_de) == 2 else None
                                    for sb_de in ss_de:
                                        if vc_de is not None and vc_de[3] != vc_de[4]:
                                            vk_d, op_d, kv_d, tb_d2, fb_d2 = vc_de
                                            eop_d = op_d if sb_de == tb_d2 else (_NEG_VOP[op_d] if sb_de == fb_d2 else None)
                                            if eop_d is not None:
                                                rc_d = _refine_vc(base_de.get(vk_d), eop_d, kv_d)
                                                if rc_d is None:
                                                    continue
                                                out_de = dict(base_de)
                                                out_de[vk_d] = rc_d
                                            else:
                                                out_de = base_de
                                        else:
                                            out_de = base_de
                                        if sb_de not in dom_in_env:
                                            dom_in_env[sb_de] = dict(out_de)
                                            if sb_de not in in_q_de:
                                                in_q_de.add(sb_de)
                                                q_de.append(sb_de)
                                        else:
                                            old_de = dom_in_env[sb_de]
                                            if not old_de:
                                                continue
                                            j_de = {}
                                            for vk_j, oc_j in old_de.items():
                                                cc_j = out_de.get(vk_j)
                                                if cc_j is None:
                                                    continue
                                                j_lo = oc_j[0] if cc_j[0] >= oc_j[0] else _MIN_IV
                                                j_hi = oc_j[1] if cc_j[1] <= oc_j[1] else _MAX_IV
                                                gap_nq = ()
                                                if oc_j[1] < cc_j[0] and (cc_j[0] - oc_j[1] - 1) <= 4:
                                                    gap_nq = tuple(range(oc_j[1] + 1, cc_j[0]))
                                                elif cc_j[1] < oc_j[0] and (oc_j[0] - cc_j[1] - 1) <= 4:
                                                    gap_nq = tuple(range(cc_j[1] + 1, oc_j[0]))
                                                cand_nq = (
                                                    (oc_j[2] & cc_j[2])
                                                    | frozenset(x for x in oc_j[2] if x < cc_j[0] or x > cc_j[1])
                                                    | frozenset(x for x in cc_j[2] if x < oc_j[0] or x > oc_j[1])
                                                    | frozenset(gap_nq)
                                                )
                                                j_nq = frozenset(x for x in cand_nq if j_lo < x < j_hi)
                                                if len(j_nq) > 4:
                                                    j_nq = frozenset(sorted(j_nq)[:4])
                                                if j_lo > _MIN_IV or j_hi < _MAX_IV or j_nq:
                                                    j_de[vk_j] = (j_lo, j_hi, j_nq)
                                            if j_de != old_de:
                                                dom_in_env[sb_de] = j_de
                                                if sb_de not in in_q_de:
                                                    in_q_de.add(sb_de)
                                                    q_de.append(sb_de)

                            own_ev_cache = {}
                            own_cache = {}
                            cont_cache = {}
                            sig_cache = {}

                            def _ret_atom_from_info(rt_info, r_var=None, env_d=None):
                                rc_k, rp_k, rtag_k = rt_info
                                if rc_k == 'V':
                                    return ('RET_V',)
                                if cm_ret == 'F' and isinstance(rtag_k, tuple) and len(rtag_k) == 2 and rtag_k[0] in ('LIT_F', 'LIT_I'):
                                    return ('RET_FBITS', int(rtag_k[1]) & 0xFFFFFFFF)
                                if cm_ret == 'D' and isinstance(rtag_k, tuple) and len(rtag_k) == 2 and rtag_k[0] in ('LIT_D', 'LIT_L'):
                                    return ('RET_DBITS', int(rtag_k[1]) & 0xFFFFFFFFFFFFFFFF)
                                iv_r = _tag_int_val(rtag_k)
                                if cm_ret.startswith(('L', '[')) and iv_r == 0:
                                    return ('RET_NULL',)
                                if iv_r is not None:
                                    return ('RET_LIT', iv_r)
                                p_norm = norm_prov_set(rp_k, is_cls_side)
                                is_pure_param_or_this = bool(p_norm) and all(
                                    x == 'THIS' or (isinstance(x, tuple) and x[0] == 'PARAM')
                                    for x in p_norm
                                )
                                if r_var is not None and env_d and r_var in env_d:
                                    lo_rv, hi_rv, _ = env_d[r_var]
                                    if lo_rv == hi_rv:
                                        if cm_ret.startswith(('L', '[')) and lo_rv == 0:
                                            return ('RET_NULL',)
                                        if not is_pure_param_or_this and cm_ret in ('Z', 'B', 'S', 'C', 'I', 'J'):
                                            return ('RET_LIT', lo_rv)
                                return ('RET_P', p_norm or frozenset({'COMPUTED'}), rtag_k == 'Z_VAL')

                            def _own_ev(b_id):
                                if b_id in own_ev_cache:
                                    return own_ev_cache[b_id]
                                for index, raw_e in enumerate(b_evs.get(b_id, ())):
                                    ne = norm_scope_ev(raw_e, is_cls_side)
                                    if ne is not None:
                                        if len(shared_ctors) > 1 and raw_e[0] == 'call' and raw_e[3] == '<init>':
                                            owner = (unmap_bin(raw_e[2]) if is_cls_side
                                                     else alloc.get((b_id, index), raw_e[2]))
                                            if owner in shared_ctors:
                                                ne = (*ne, owner)
                                        ans_o = frozenset({('EV', ne)})
                                        own_ev_cache[b_id] = ans_o
                                        return ans_o
                                if guarded.get(b_id) and b_id not in b_ret:
                                    ans_o = frozenset({('EV', ('sget', *guarded[b_id][0]))})
                                    own_ev_cache[b_id] = ans_o
                                    return ans_o
                                own_ev_cache[b_id] = None
                                return None

                            def _own(b_id):
                                if b_id in own_cache:
                                    return own_cache[b_id]
                                ev_o = _own_ev(b_id)
                                if ev_o is not None:
                                    own_cache[b_id] = ev_o
                                    return ev_o
                                rt_info = b_ret.get(b_id)
                                if rt_info is not None:
                                    ans_o = frozenset({_ret_atom_from_info(rt_info)})
                                    own_cache[b_id] = ans_o
                                    return ans_o
                                own_cache[b_id] = None
                                return None

                            def _canon_out_set(aset):
                                if len(aset) <= 1:
                                    return frozenset(aset)
                                ret_ps = [a for a in aset if a[0] == 'RET_P']
                                if len(ret_ps) <= 1:
                                    return frozenset(aset)
                                return frozenset(
                                    a
                                    for a in aset
                                    if not (
                                        a[0] == 'RET_P'
                                        and any(b[2] == a[2] and a[1] < b[1] for b in ret_ps)
                                    )
                                )

                            def _cont_sig(start_pdom):
                                if start_pdom in cont_cache:
                                    return cont_cache[start_pdom]
                                c_atoms = set()
                                vis_c = set()
                                q_c = collections.deque([start_pdom])
                                while q_c and len(vis_c) < 256:
                                    cb_c = q_c.popleft()
                                    if cb_c in vis_c:
                                        continue
                                    vis_c.add(cb_c)
                                    oa_c = _own(cb_c)
                                    if oa_c is not None:
                                        c_atoms.update(oa_c)
                                    else:
                                        for sb_c in n_suc.get(cb_c, ()):
                                            er_c = e_ret.get((cb_c, sb_c))
                                            if er_c is not None and not any(norm_scope_ev(e, is_cls_side) is not None for e in b_evs.get(sb_c, ())):
                                                c_atoms.add(_ret_atom_from_info(er_c))
                                            elif sb_c not in vis_c:
                                                q_c.append(sb_c)
                                ans_c = _canon_out_set(c_atoms) or frozenset({('PASS',)})
                                cont_cache[start_pdom] = ans_c
                                return ans_c

                            def _sig(br_bi, start_b):
                                key_s = (br_bi, start_b)
                                if key_s in sig_cache:
                                    return sig_cache[key_s]
                                init_e = dict(dom_in_env.get(br_bi, ()))
                                _apply_vops(init_e, br_bi)
                                vc0 = b_vcond.get(br_bi) if len(n_suc.get(br_bi, ())) == 2 else None
                                if vc0 is not None and vc0[3] != vc0[4]:
                                    v0_k, op0_k, kv0_k, tb0_k, fb0_k = vc0
                                    eop0 = op0_k if start_b == tb0_k else (_NEG_VOP[op0_k] if start_b == fb0_k else None)
                                    if eop0 is not None:
                                        rc0 = _refine_vc(init_e.get(v0_k), eop0, kv0_k)
                                        if rc0 is not None:
                                            init_e[v0_k] = rc0
                                er0 = e_ret.get((br_bi, start_b))
                                if er0 is not None and not any(norm_scope_ev(e, is_cls_side) is not None for e in b_evs.get(start_b, ())):
                                    res0 = frozenset({_ret_atom_from_info(er0, e_rvar.get((br_bi, start_b)), init_e)})
                                    pair0 = (res0, res0)
                                    sig_cache[key_s] = pair0
                                    return pair0
                                stop_bs = pdoms.get(br_bi, frozenset()) - {br_bi}
                                atoms = set()
                                exp_atoms = set()
                                vis_b = set()
                                q_b = collections.deque([(start_b, False, tuple(sorted(init_e.items())))])
                                while q_b and len(vis_b) < 256:
                                    cb_x, exp_only, env_t = q_b.popleft()
                                    st_k = (cb_x, exp_only, env_t)
                                    if st_k in vis_b:
                                        continue
                                    vis_b.add(st_k)
                                    if not exp_only and cb_x in stop_bs:
                                        atoms.add(('PASS',))
                                        if not env_t:
                                            exp_atoms.update(_cont_sig(cb_x))
                                            continue
                                        exp_only = True
                                    ev_oa = _own_ev(cb_x)
                                    if ev_oa is not None:
                                        if not exp_only:
                                            atoms.update(ev_oa)
                                        exp_atoms.update(ev_oa)
                                        continue
                                    cur_e = dict(env_t)
                                    _apply_vops(cur_e, cb_x)
                                    rt_x = b_ret.get(cb_x)
                                    if rt_x is not None:
                                        ra_b = _ret_atom_from_info(rt_x, b_rvar.get(cb_x), cur_e)
                                        if not exp_only:
                                            atoms.add(ra_b)
                                        exp_atoms.add(ra_b)
                                        continue
                                    ss_x = n_suc.get(cb_x, ())
                                    vc_x = b_vcond.get(cb_x) if len(ss_x) == 2 else None
                                    for sb_x in ss_x:
                                        if vc_x is not None and vc_x[3] != vc_x[4]:
                                            vx_k, opx_k, kvx_k, tbx_k, fbx_k = vc_x
                                            eopx = opx_k if sb_x == tbx_k else (_NEG_VOP[opx_k] if sb_x == fbx_k else None)
                                            if eopx is not None:
                                                rcx = _refine_vc(cur_e.get(vx_k), eopx, kvx_k)
                                                if rcx is None:
                                                    continue
                                                nxt_e = dict(cur_e)
                                                nxt_e[vx_k] = rcx
                                            else:
                                                nxt_e = cur_e
                                        else:
                                            nxt_e = cur_e
                                        er_s = e_ret.get((cb_x, sb_x))
                                        if er_s is not None and not any(norm_scope_ev(e, is_cls_side) is not None for e in b_evs.get(sb_x, ())):
                                            ra_s = _ret_atom_from_info(er_s, e_rvar.get((cb_x, sb_x)), nxt_e)
                                            if not exp_only:
                                                atoms.add(ra_s)
                                            exp_atoms.add(ra_s)
                                        else:
                                            nxt_t = tuple(sorted(nxt_e.items()))
                                            if (sb_x, exp_only, nxt_t) not in vis_b:
                                                q_b.append((sb_x, exp_only, nxt_t))
                                c_at_s = _canon_out_set(atoms)
                                c_exp_s = _canon_out_set(exp_atoms)
                                pair_s = (
                                    c_at_s,
                                    c_exp_s or (c_at_s - {('PASS',)}) or frozenset({('PASS',)}),
                                )
                                sig_cache[key_s] = pair_s
                                return pair_s

                            return _sig

                        _FLIP_OP = {'LT': 'GT', 'LE': 'GE', 'GT': 'LT', 'GE': 'LE', 'EQ': 'EQ', 'NE': 'NE'}

                        def _canon_branches(scan_dict, is_cls_side: bool):
                            raw_cbrs = scan_dict.get('cond_branches', ())
                            eff_scan = scan_dict
                            reach_bis = None
                            const_outcome_of_bi = {}
                            for bi_c, dom_c, opk_c, l_it_c, r_it_c, tb_c, fb_c in raw_cbrs:
                                lp_c0 = norm_prov_set(l_it_c[0], is_cls_side)
                                rp_c0 = norm_prov_set(r_it_c[0], is_cls_side)
                                cv_c = _eval_const_cmp_pair(dom_c, opk_c, (lp_c0, l_it_c[1]), (rp_c0, r_it_c[1]))
                                if (
                                    cv_c is None
                                    and dom_c in ('INT', 'REF', 'LONG')
                                    and opk_c in ('EQ', 'NE')
                                    and lp_c0 == frozenset({'NULL_ZERO'})
                                    and rp_c0 == frozenset({'NULL_ZERO'})
                                ):
                                    cv_c = opk_c == 'EQ'
                                if cv_c is not None:
                                    const_outcome_of_bi[bi_c] = (cv_c, tb_c if cv_c else fb_c)
                            if const_outcome_of_bi:
                                eff_succs = dict(scan_dict.get('norm_succs', {}))
                                for bi_f, (_, live_t) in const_outcome_of_bi.items():
                                    eff_succs[bi_f] = (live_t,)
                                eff_vc = {
                                    k_vc: v_vc
                                    for k_vc, v_vc in scan_dict.get('blk_var_cond', {}).items()
                                    if k_vc not in const_outcome_of_bi
                                }
                                eff_scan = {**scan_dict, 'norm_succs': eff_succs, 'blk_var_cond': eff_vc}
                                reach_bis = set()
                                q_r = collections.deque({0} | set(scan_dict.get('exc_handler_bis', ())))
                                while q_r:
                                    cur_r = q_r.popleft()
                                    if cur_r in reach_bis:
                                        continue
                                    reach_bis.add(cur_r)
                                    for nx_r in eff_succs.get(cur_r, ()):
                                        if nx_r not in reach_bis:
                                            q_r.append(nx_r)

                            sig_fn = _build_outcome_fn(eff_scan, is_cls_side)
                            pure_b = scan_dict.get('pure_bool_expr_cond_bis', set())
                            items_out = []
                            for bi_b, dom_b, opk_b, l_it_b, r_it_b, tb_b, fb_b in raw_cbrs:
                                if reach_bis is not None and bi_b not in reach_bis:
                                    continue
                                if bi_b in const_outcome_of_bi:
                                    continue
                                lp_b = norm_prov_set(l_it_b[0], is_cls_side)
                                rp_b = norm_prov_set(r_it_b[0], is_cls_side)
                                lt_b, rt_b = l_it_b[1], r_it_b[1]
                                is_int_dom = dom_b in ('INT', 'REF', 'LONG')
                                liv = _tag_int_val(lt_b) if (is_int_dom and _is_single_const(lp_b)) else None
                                riv = _tag_int_val(rt_b) if (is_int_dom and _is_single_const(rp_b)) else None
                                op_eff = opk_b
                                if liv is not None and riv is None:
                                    lp_b, rp_b = rp_b, lp_b
                                    lt_b, rt_b = rt_b, lt_b
                                    liv, riv = riv, liv
                                    op_eff = _FLIP_OP[op_eff]
                                (ot_b, eot_b), (of_b, eof_b) = sig_fn(bi_b, tb_b), sig_fn(bi_b, fb_b)
                                is_pure_bool_br = bi_b in pure_b
                                if dom_b in ('INT', 'REF', 'LONG') and riv is not None:
                                    max_lim = 0x7FFFFFFFFFFFFFFF if dom_b == 'LONG' else 0x7FFFFFFF
                                    if op_eff == 'EQ':
                                        pk, bnd, outs, eouts = 'EQ_LIT', riv, (ot_b, of_b), (eot_b, eof_b)
                                    elif op_eff == 'NE':
                                        pk, bnd, outs, eouts = 'EQ_LIT', riv, (of_b, ot_b), (eof_b, eot_b)
                                    elif op_eff == 'LT':
                                        pk, bnd, outs, eouts = 'LT_LIT', riv, (ot_b, of_b), (eot_b, eof_b)
                                    elif op_eff == 'GE':
                                        pk, bnd, outs, eouts = 'LT_LIT', riv, (of_b, ot_b), (eof_b, eot_b)
                                    elif op_eff == 'LE':
                                        if riv < max_lim:
                                            pk, bnd, outs, eouts = 'LT_LIT', riv + 1, (ot_b, of_b), (eot_b, eof_b)
                                        else:
                                            pk, bnd, outs, eouts = 'LE_MAX', riv, (ot_b, of_b), (eot_b, eof_b)
                                    else:  # GT
                                        if riv < max_lim:
                                            pk, bnd, outs, eouts = 'LT_LIT', riv + 1, (of_b, ot_b), (eof_b, eot_b)
                                        else:
                                            pk, bnd, outs, eouts = 'LE_MAX', riv, (of_b, ot_b), (eof_b, eot_b)
                                    is_z_pred = lt_b == 'Z_VAL'
                                    if is_z_pred:
                                        if pk == 'EQ_LIT' and bnd == 1:
                                            pk, bnd, outs, eouts = 'EQ_LIT', 0, (outs[1], outs[0]), (eouts[1], eouts[0])
                                        elif pk == 'LT_LIT' and bnd == 1:
                                            pk, bnd = 'EQ_LIT', 0
                                    is_ref_c = (dom_b == 'REF') or (bnd == 0 and pk == 'EQ_LIT')
                                    items_out.append(('LIT', pk, lp_b, bnd, is_ref_c, outs, is_pure_bool_br, is_z_pred, eouts))
                                else:
                                    fam = 'FD' if dom_b in ('FLOAT', 'DOUBLE') else 'ORD'
                                    is_ref_c = (dom_b == 'REF') or (op_eff in ('EQ', 'NE') and fam == 'ORD')
                                    lz_b, rz_b = lt_b == 'Z_VAL', rt_b == 'Z_VAL'
                                    if op_eff == 'EQ':
                                        items_out.append(('REL', 'EQ', fam, lp_b, rp_b, is_ref_c, (ot_b, of_b), is_pure_bool_br, (eot_b, eof_b), (lz_b, rz_b)))
                                    elif op_eff == 'NE':
                                        items_out.append(('REL', 'EQ', fam, lp_b, rp_b, is_ref_c, (of_b, ot_b), is_pure_bool_br, (eof_b, eot_b), (lz_b, rz_b)))
                                    elif op_eff == 'LT':
                                        items_out.append(('REL', 'LT', fam, lp_b, rp_b, False, (ot_b, of_b), is_pure_bool_br, (eot_b, eof_b), (lz_b, rz_b)))
                                    elif op_eff == 'GE':
                                        items_out.append(('REL', 'LT', fam, lp_b, rp_b, False, (of_b, ot_b), is_pure_bool_br, (eof_b, eot_b), (lz_b, rz_b)))
                                    elif op_eff == 'GT':
                                        items_out.append(('REL', 'LT', fam, rp_b, lp_b, False, (ot_b, of_b), is_pure_bool_br, (eot_b, eof_b), (rz_b, lz_b)))
                                    else:  # LE
                                        items_out.append(('REL', 'LT', fam, rp_b, lp_b, False, (of_b, ot_b), is_pure_bool_br, (eof_b, eot_b), (rz_b, lz_b)))
                            return items_out

                        def _atom_compat(ad, ac) -> bool:
                            if ad[0] == ac[0]:
                                if ad[0] in ('EV', 'RET_V', 'RET_LIT', 'RET_FBITS', 'RET_DBITS', 'RET_NULL', 'PASS'):
                                    return ad == ac
                                if 'CONST_PHI' in ad[1] and bool(ac[1]) and ac[1] <= _CONST_ONLY_PROV:
                                    return True
                                return prov_compatible(ad[1], ac[1], is_ref=cm_ret.startswith(('L', '[')), slot_desc=cm_ret)
                            # Shared post-dominator variable/void return vs duplicated arm variable/void return
                            if {ad[0], ac[0]} in ({'PASS', 'RET_P'}, {'PASS', 'RET_V'}):
                                return True
                            # Merged nullable local reference return (`v = cond ? obj : null; return v;`) vs split `return null`
                            if cm_ret.startswith(('L', '[')) and {ad[0], ac[0]} == {'RET_NULL', 'RET_P'}:
                                rp_a = ad if ad[0] == 'RET_P' else ac
                                return 'NULL_ZERO' in rp_a[1] and len(rp_a[1]) > 1
                            # Primitive boolean return where one side collapsed 0/1 diamond to boolean expr provenance
                            if cm_ret == 'Z' and {ad[0], ac[0]} == {'RET_LIT', 'RET_P'}:
                                lit_a = ad if ad[0] == 'RET_LIT' else ac
                                return lit_a[1] in (0, 1)
                            # Shared DEX post-Phi arithmetic return (`v = cond ? const : dyn; return op(v);`) vs
                            # javac tail-duplicated constant-folded return arm (`return op(const);`)
                            if ad[0] == 'RET_P' and 'CONST_PHI' in ad[1] and (
                                (cm_ret in ('B', 'S', 'C', 'I', 'J') and ac[0] == 'RET_LIT')
                                or (cm_ret == 'F' and ac[0] == 'RET_FBITS')
                                or (cm_ret == 'D' and ac[0] == 'RET_DBITS')
                            ):
                                return True
                            return False

                        _RET_01_PAIR = frozenset({('RET_LIT', 0), ('RET_LIT', 1)})
                        method_has_d_zret = any(rt_v[2] == 'Z_VAL' for rt_v in dm_scan.get('blk_ret', {}).values())
                        allow_xor1_zret = bool(cm_ret == 'Z' and dm_scan.get('xor1_ops'))

                        def _outs_compat(od, oc) -> bool:
                            if not od or not oc:
                                return True
                            has_c_01 = _RET_01_PAIR <= oc and (
                                (cm_ret in ('I', 'B', 'S', 'C', 'J') and method_has_d_zret)
                                or allow_xor1_zret
                            )
                            has_d_z_or_pass = any((a[0] == 'RET_P' and a[2]) or a[0] == 'PASS' for a in od)

                            def _d_in_c(a):
                                if any(_atom_compat(a, b) for b in oc):
                                    return True
                                return bool(has_c_01 and ((a[0] == 'RET_P' and a[2]) or a[0] == 'PASS'))

                            def _c_in_d(b):
                                if any(_atom_compat(a, b) for a in od):
                                    return True
                                return bool(has_c_01 and has_d_z_or_pass and b in _RET_01_PAIR)

                            return all(_d_in_c(a) for a in od) and all(_c_in_d(b) for b in oc)

                        def _outs_sub_dc(sub_d, sup_c) -> bool:
                            if not sub_d or not sup_c:
                                return True
                            return all(any(_atom_compat(ad, ac) for ac in sup_c) for ad in sub_d)

                        def _outs_sub_cd(sub_c, sup_d) -> bool:
                            if not sub_c or not sup_d:
                                return True
                            return all(any(_atom_compat(ad, ac) for ad in sup_d) for ac in sub_c)

                        def _strip_common_tail_evs(o0, o1):
                            common_ev = frozenset(x for x in (o0 & o1) if x[0] == 'EV')
                            if not common_ev:
                                return (o0, o1)
                            return (
                                (o0 - common_ev) | frozenset({('PASS',)}),
                                (o1 - common_ev) | frozenset({('PASS',)}),
                            )

                        def _coarse_out_set(oset):
                            out_c = set()
                            for a in oset:
                                if a[0] == 'RET_P':
                                    if allow_xor1_zret and a[2]:
                                        out_c.update(_RET_01_PAIR)
                                    else:
                                        out_c.add(('RET_P', frozenset(_atom_cat(x) for x in a[1] if x != 'CONST_EXPR'), a[2]))
                                else:
                                    out_c.add(a)
                            return frozenset(out_c)

                        def _out_set_asym(oa, ob) -> bool:
                            return _coarse_out_set(oa) != _coarse_out_set(ob) or not _outs_compat(oa, ob)

                        def _raw_pair_outs_compat(outs_d, outs_c, allow_strip: bool = True, allow_sub: bool = True) -> bool:
                            od0, od1 = outs_d
                            oc0, oc1 = outs_c
                            has_pass = ('PASS',) in (od0 | od1 | oc0 | oc1)
                            asym_fn = (lambda oa, ob: _coarse_out_set(oa) != _coarse_out_set(ob)) if has_pass else _out_set_asym
                            d_asym = asym_fn(od0, od1)
                            c_asym = asym_fn(oc0, oc1)
                            if d_asym != c_asym:
                                return False
                            d_sem_asym = d_asym and not _outs_compat(od0, od1)
                            c_sem_asym = c_asym and not _outs_compat(oc0, oc1)
                            if _outs_compat(od0, oc0) and _outs_compat(od1, oc1):
                                if d_sem_asym and c_sem_asym and _outs_compat(od0, oc1) and _outs_compat(od1, oc0):
                                    return False
                                return True
                            if allow_sub:
                                sub_fwd = (_outs_sub_dc(od0, oc0) and _outs_sub_dc(od1, oc1)) or (
                                    _outs_sub_cd(oc0, od0) and _outs_sub_cd(oc1, od1)
                                )
                                if sub_fwd:
                                    if d_asym:
                                        sub_rev = (_outs_sub_dc(od0, oc1) and _outs_sub_dc(od1, oc0)) or (
                                            _outs_sub_cd(oc1, od0) and _outs_sub_cd(oc0, od1)
                                        )
                                        if sub_rev:
                                            return False
                                    return True
                            if not allow_strip:
                                return False
                            # Factor out tail-duplicated post-merge continuation events (`_repeat_returns` / `finally`)
                            # common to BOTH arms of a branch while preserving strict semantic arm asymmetry.
                            nod0, nod1 = _strip_common_tail_evs(od0, od1)
                            noc0, noc1 = _strip_common_tail_evs(oc0, oc1)
                            has_npass = ('PASS',) in (nod0 | nod1 | noc0 | noc1)
                            nasym_fn = (lambda oa, ob: _coarse_out_set(oa) != _coarse_out_set(ob)) if has_npass else _out_set_asym
                            if nasym_fn(nod0, nod1) != nasym_fn(noc0, noc1):
                                return False
                            if d_sem_asym and _outs_compat(nod0, nod1):
                                return False
                            if c_sem_asym and _outs_compat(noc0, noc1):
                                return False
                            if _outs_compat(nod0, noc0) and _outs_compat(nod1, noc1):
                                if d_asym and _outs_compat(nod0, noc1) and _outs_compat(nod1, noc0):
                                    return False
                                return True
                            if not allow_sub:
                                return False
                            # Short-circuit DAG node-splitting `(A && B) || (C && D)` refines one arm
                            # from `T` to `T | F` while preserving strict arm asymmetry (`oc0 != oc1`).
                            sub_s_fwd = (_outs_sub_dc(nod0, noc0) and _outs_sub_dc(nod1, noc1)) or (
                                _outs_sub_cd(noc0, nod0) and _outs_sub_cd(noc1, nod1)
                            )
                            if not sub_s_fwd:
                                return False
                            if d_asym:
                                sub_s_rev = (_outs_sub_dc(nod0, noc1) and _outs_sub_dc(nod1, noc0)) or (
                                    _outs_sub_cd(noc1, nod0) and _outs_sub_cd(noc0, nod1)
                                )
                                if sub_s_rev:
                                    return False
                            return True

                        def _pass_vs_ret_p_sound(outs_d, outs_c, eouts_d, eouts_c) -> bool:
                            for idx_a in (0, 1):
                                od_a, oc_a = outs_d[idx_a], outs_c[idx_a]
                                if od_a == frozenset({('PASS',)}) and all(x[0] == 'RET_P' for x in oc_a) and oc_a:
                                    eod_a = eouts_d[idx_a]
                                    if eod_a and all(x[0] == 'EV' for x in eod_a):
                                        return False
                                if oc_a == frozenset({('PASS',)}) and all(x[0] == 'RET_P' for x in od_a) and od_a:
                                    eoc_a = eouts_c[idx_a]
                                    if eoc_a and all(x[0] == 'EV' for x in eoc_a):
                                        return False
                            return True

                        def _pair_outs_compat(outs_d, outs_c, eouts_d, eouts_c, allow_sub: bool = True) -> bool:
                            if not _pass_vs_ret_p_sound(outs_d, outs_c, eouts_d, eouts_c):
                                return False
                            if _raw_pair_outs_compat(outs_d, outs_c, allow_strip=True, allow_sub=allow_sub):
                                return True
                            d_asym = _out_set_asym(outs_d[0], outs_d[1])
                            c_asym = _out_set_asym(outs_c[0], outs_c[1])
                            if d_asym and c_asym and _raw_pair_outs_compat(outs_d, (outs_c[1], outs_c[0]), allow_strip=True, allow_sub=allow_sub):
                                return False

                            def _exp_match_ok(dc, cc) -> bool:
                                if not _raw_pair_outs_compat(dc, cc, allow_strip=False, allow_sub=False):
                                    return False
                                if _out_set_asym(dc[0], dc[1]) and _raw_pair_outs_compat(dc, (cc[1], cc[0]), allow_strip=False, allow_sub=False):
                                    return False
                                return True

                            # One-sided shared post-dominator `PASS` vs already-unshared (`_repeat_returns`) tail
                            # duplication on the other side: never expand BOTH sides from asymmetric to symmetric.
                            if eouts_d != outs_d and _exp_match_ok(eouts_d, outs_c):
                                return True
                            if eouts_c != outs_c and _exp_match_ok(outs_d, eouts_c):
                                return True
                            d_cands = [outs_d]
                            if eouts_d != outs_d and _out_set_asym(eouts_d[0], eouts_d[1]) == d_asym:
                                d_cands.append(eouts_d)
                            c_cands = [outs_c]
                            if eouts_c != outs_c and _out_set_asym(eouts_c[0], eouts_c[1]) == c_asym:
                                c_cands.append(eouts_c)
                            return any(
                                (dc is not outs_d or cc is not outs_c) and _exp_match_ok(dc, cc)
                                for dc in d_cands
                                for cc in c_cands
                            )

                        def _branch_compat(bd, bc) -> bool:
                            if bd[0] != bc[0]:
                                # `int == ((boolConst) ? 1 : 0)` in javac (`REL EQ ORD` against `_CONST_ONLY_PROV`)
                                # vs `int == 0|1` in DEX (`LIT EQ_LIT 0|1`):
                                if (
                                    bd[0] == 'LIT'
                                    and bc[0] == 'REL'
                                    and bd[1] == 'EQ_LIT'
                                    and bd[3] in (0, 1)
                                    and bc[1] == 'EQ'
                                    and bc[2] == 'ORD'
                                    and _pair_outs_compat(bd[5], bc[6], bd[8], bc[8])
                                ):
                                    lp_d, _ = bd[2], bd[5]
                                    lp_c, rp_c = bc[3], bc[4]
                                    if (rp_c <= _CONST_ONLY_PROV and prov_compatible(lp_d, lp_c, is_ref=False)) or (
                                        lp_c <= _CONST_ONLY_PROV and prov_compatible(lp_d, rp_c, is_ref=False)
                                    ):
                                        return True
                                return False
                            if bd[0] == 'LIT':
                                _, pk_d, lp_d, bnd_d, ref_d, outs_d, _, is_z_d, eouts_d = bd
                                _, pk_c, lp_c, bnd_c, ref_c, outs_c, _, is_z_c, eouts_c = bc
                                if pk_d != pk_c or bnd_d != bnd_c:
                                    return False
                                is_phi_bool_flag = (
                                    is_z_d
                                    and is_z_c
                                    and pk_d == 'EQ_LIT'
                                    and bnd_d == 0
                                    and (
                                        (bool(lp_d) and lp_d <= _CONST_ONLY_PROV)
                                        or (bool(lp_c) and lp_c <= _CONST_ONLY_PROV)
                                    )
                                )
                                if not is_phi_bool_flag and not prov_compatible(lp_d, lp_c, is_ref=(ref_d or ref_c)):
                                    return False
                                if (
                                    c_has_str_sw
                                    and pk_d == 'EQ_LIT'
                                    and bnd_d == 0
                                    and is_z_d
                                    and is_z_c
                                    and _prov_has_cat(lp_d, 'CALL_RET')
                                    and _prov_has_cat(lp_c, 'CALL_RET')
                                    and frozenset({('PASS',)}) in outs_c
                                ):
                                    _str_eq_ev = ('EV', ('call', False, False, 'equals', 1))
                                    _sw_disp_allowed = frozenset({('PASS',), _str_eq_ev})
                                    if outs_c[0] <= _sw_disp_allowed and outs_c[1] <= _sw_disp_allowed:
                                        sw_true_sup = eouts_c[0] | eouts_c[1]
                                        sw_false_sup = sw_true_sup | frozenset({('PASS',), _str_eq_ev})
                                        if _outs_sub_dc(outs_d[0], sw_false_sup) and (
                                            (
                                                not (outs_d[1] == frozenset({('PASS',)}) and outs_d[0] != frozenset({('PASS',)}))
                                                and _outs_sub_dc(outs_d[1], sw_true_sup)
                                            )
                                            or (
                                                outs_d[1] == frozenset({('PASS',)})
                                                and _outs_sub_dc(eouts_d[1], sw_true_sup)
                                                and _outs_sub_dc(outs_d[0], sw_true_sup)
                                                and _outs_sub_cd(sw_true_sup, outs_d[0] | eouts_d[1])
                                            )
                                        ):
                                            return True
                                return _pair_outs_compat(outs_d, outs_c, eouts_d, eouts_c)
                            _, pk_d, fam_d, lp_d, rp_d, ref_d, outs_d, _, eouts_d, zpair_d = bd
                            _, pk_c, fam_c, lp_c, rp_c, ref_c, outs_c, _, eouts_c, zpair_c = bc
                            if pk_d != pk_c or fam_d != fam_c:
                                return False
                            if not _pair_outs_compat(outs_d, outs_c, eouts_d, eouts_c):
                                return False
                            use_r = ref_d or ref_c
                            if pk_d == 'EQ':
                                def _eq_op_ok(p_d, z_d, p_c, z_c):
                                    if prov_compatible(p_d, p_c, is_ref=use_r):
                                        return True
                                    return bool(
                                        fam_d == 'ORD'
                                        and z_d
                                        and z_c
                                        and (
                                            (bool(p_d) and p_d <= _CONST_ONLY_PROV)
                                            or (bool(p_c) and p_c <= _CONST_ONLY_PROV)
                                        )
                                    )

                                return (_eq_op_ok(lp_d, zpair_d[0], lp_c, zpair_c[0]) and _eq_op_ok(rp_d, zpair_d[1], rp_c, zpair_c[1])) or (
                                    _eq_op_ok(lp_d, zpair_d[0], rp_c, zpair_c[1]) and _eq_op_ok(rp_d, zpair_d[1], lp_c, zpair_c[0])
                                )
                            return prov_compatible(lp_d, lp_c, is_ref=False) and prov_compatible(rp_d, rp_c, is_ref=False)

                        def _fmt_br(b_item):
                            if b_item[0] == 'LIT':
                                return (b_item[1], _fmt_prov(b_item[2]), b_item[3])
                            return (b_item[1], b_item[2], _fmt_prov(b_item[3]), _fmt_prov(b_item[4]))

                        d_brs = _canon_branches(dm_scan, False)
                        c_brs = _canon_branches(eff_c, True)
                        if d_brs or c_brs:
                            if not choice_compared:
                                stats['polarity_compared_methods'] += 1
                            unmatched_d_br = next((bd for bd in d_brs if not any(_branch_compat(bd, bc) for bc in c_brs)), None)
                            allow_extra_bool_c = bool(dm_scan.get('xor1_ops'))

                            d_direct_ret_ps = [
                                norm_prov_set(rt_v[1], False)
                                for rt_v in dm_scan.get('blk_ret', {}).values()
                                if rt_v[1]
                            ]

                            def _is_benign_c_bool_widen(bc):
                                if bc[0] == 'LIT':
                                    _, pk_c, p_c, bnd_c, _, outs_c, is_pb_c, is_z_c, _ = bc
                                    if is_pb_c and (is_z_c or allow_extra_bool_c):
                                        return True
                                    if (
                                        is_pb_c
                                        and not is_z_c
                                        and pk_c == 'EQ_LIT'
                                        and bnd_c == 0
                                        and bool(p_c)
                                        and not (p_c <= _CONST_ONLY_PROV)
                                        and unmatched_d_br is None
                                        and len(d_brs) < len(c_brs)
                                        and outs_c == (frozenset({('PASS',)}), frozenset({('PASS',)}))
                                    ):
                                        return True
                                    if (
                                        pk_c == 'EQ_LIT'
                                        and bnd_c == 0
                                        and outs_c == (frozenset({('RET_LIT', 0)}), frozenset({('RET_LIT', 1)}))
                                        and (
                                            (is_z_c and (cm_ret in ('I', 'B', 'S', 'C', 'J') or (cm_ret == 'Z' and method_has_d_zret)))
                                            or (
                                                cm_ret == 'Z'
                                                and bool(p_c)
                                                and not (p_c <= _CONST_ONLY_PROV)
                                                and len(d_brs) < len(c_brs)
                                                and any(prov_compatible(dp_r, p_c, is_ref=False) for dp_r in d_direct_ret_ps)
                                            )
                                        )
                                    ):
                                        return True
                                    return False
                                return bool(allow_extra_bool_c and bc[7])

                            def _is_sc_dup_guard_c(bc) -> bool:
                                if unmatched_d_br is not None:
                                    return False
                                outs_c_s = bc[5] if bc[0] == 'LIT' else bc[6]
                                c_is_sym = outs_c_s[0] == outs_c_s[1]
                                for bd_s in d_brs:
                                    if bd_s[0] != bc[0]:
                                        continue
                                    outs_d_s = bd_s[5] if bd_s[0] == 'LIT' else bd_s[6]
                                    d_is_sym = outs_d_s[0] == outs_d_s[1]
                                    if c_is_sym == d_is_sym:
                                        continue
                                    if bd_s[0] == 'LIT':
                                        if bd_s[7] != bc[7]:
                                            continue
                                        is_pbf_s = (
                                            bd_s[7]
                                            and bc[7]
                                            and bd_s[1] == 'EQ_LIT'
                                            and bd_s[3] == 0
                                            and (
                                                (bool(bd_s[2]) and bd_s[2] <= _CONST_ONLY_PROV)
                                                or (bool(bc[2]) and bc[2] <= _CONST_ONLY_PROV)
                                            )
                                        )
                                        if (
                                            bd_s[1] != bc[1]
                                            or bd_s[3] != bc[3]
                                            or (not is_pbf_s and not prov_compatible(bd_s[2], bc[2], is_ref=(bd_s[4] or bc[4])))
                                        ):
                                            continue
                                    else:
                                        if bd_s[1] != bc[1] or bd_s[2] != bc[2]:
                                            continue
                                        ur_s = bd_s[5] or bc[5]
                                        if bd_s[1] == 'EQ':
                                            zp_d_s, zp_c_s = bd_s[9], bc[9]

                                            def _eq_s_ok(p_ds, z_ds, p_cs, z_cs):
                                                if prov_compatible(p_ds, p_cs, is_ref=ur_s):
                                                    return True
                                                return bool(
                                                    bd_s[2] == 'ORD'
                                                    and z_ds
                                                    and z_cs
                                                    and (
                                                        (bool(p_ds) and p_ds <= _CONST_ONLY_PROV)
                                                        or (bool(p_cs) and p_cs <= _CONST_ONLY_PROV)
                                                    )
                                                )

                                            if not (
                                                (_eq_s_ok(bd_s[3], zp_d_s[0], bc[3], zp_c_s[0]) and _eq_s_ok(bd_s[4], zp_d_s[1], bc[4], zp_c_s[1]))
                                                or (_eq_s_ok(bd_s[3], zp_d_s[0], bc[4], zp_c_s[1]) and _eq_s_ok(bd_s[4], zp_d_s[1], bc[3], zp_c_s[0]))
                                            ):
                                                continue
                                        elif not (
                                            prov_compatible(bd_s[3], bc[3], is_ref=False)
                                            and prov_compatible(bd_s[4], bc[4], is_ref=False)
                                        ):
                                            continue
                                    if d_is_sym and _outs_sub_cd(outs_c_s[0], outs_d_s[0]) and _outs_sub_cd(outs_c_s[1], outs_d_s[1]):
                                        return True
                                    if c_is_sym and _outs_sub_dc(outs_d_s[0], outs_c_s[0]) and _outs_sub_dc(outs_d_s[1], outs_c_s[1]):
                                        return True
                                return False

                            unmatched_c_br = next(
                                (
                                    bc
                                    for bc in c_brs
                                    if not _is_benign_c_bool_widen(bc)
                                    and not _is_sc_dup_guard_c(bc)
                                    and not any(_branch_compat(bd, bc) for bd in d_brs)
                                ),
                                None,
                            )
                            if unmatched_d_br is None and unmatched_c_br is None and len(d_brs) == len(c_brs) and len(d_brs) > 1:
                                c_core_ok = all(not _is_benign_c_bool_widen(bc) and not _is_sc_dup_guard_c(bc) for bc in c_brs)
                                if c_core_ok:
                                    full_adj = [
                                        [ci for ci, bc in enumerate(c_brs) if _branch_compat(bd, bc)]
                                        for bd in d_brs
                                    ]
                                    m_c2d = {}
                                    for di_f in range(len(d_brs)):
                                        vis_f = set()

                                        def _aug_f(u_f: int) -> bool:
                                            for v_f in full_adj[u_f]:
                                                if v_f in vis_f:
                                                    continue
                                                vis_f.add(v_f)
                                                if v_f not in m_c2d or _aug_f(m_c2d[v_f]):
                                                    m_c2d[v_f] = u_f
                                                    return True
                                            return False

                                        if not _aug_f(di_f):
                                            unmatched_d_br = d_brs[di_f]
                                            break
                                    if unmatched_d_br is not None:
                                        matched_cs = set(m_c2d.keys())
                                        unmatched_c_br = next(
                                            (bc for ci_f, bc in enumerate(c_brs) if ci_f not in matched_cs),
                                            None,
                                        )
                            if unmatched_d_br is not None or unmatched_c_br is not None:
                                polarity_shifts.append(
                                    (
                                        bin_name,
                                        cmname,
                                        cmdesc,
                                        (
                                            'branch_polarity_shift',
                                            _fmt_br(unmatched_d_br) if unmatched_d_br else None,
                                            _fmt_br(unmatched_c_br) if unmatched_c_br else None,
                                        ),
                                    )
                                )
                if choice_shift and len(polarity_shifts) == polarity_before:
                    polarity_shifts.append((bin_name, cmname, cmdesc, choice_shift))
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
        'polarity_shifts': polarity_shifts,
    }


def run_expr_check(target: str, classpath: str = None, dex_arg: str = 'all', jobs: int = 4):
    """Decompile target, compile clean sources, and run gates 11-16."""
    from droidasc.gates.invoke_check import compile_clean_sources

    compiler = javac()
    with tempfile.TemporaryDirectory(prefix='asc_expr_') as work_str:
        work = Path(work_str)
        src_dir = work / 'src'
        src_dir.mkdir(parents=True, exist_ok=True)
        bufs, _ = _read_dex_inputs(target, dex_arg)
        files = []
        for entry, _ in bufs:
            files.extend(_decompile_entry((target, entry, str(src_dir))))
        files.sort()
        model = _load_dex_model(target, dex_arg)
        try:
            stubs_dir = work / 'stubs'
            build_stubs(model, stubs_dir)
            cp_parts = [str(stubs_dir)]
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
                compile_clean_sources(
                    compiler, src_dir, clean, stubs_dir, classpath, classes_dir, work, jobs=jobs
                )
            return compare_expr_and_scopes(model, classes_dir, classpath=full_cp)
        finally:
            _reset_util_hooks()


def main():
    ap = argparse.ArgumentParser(description='Run expression, scope & polarity equivalence gates 11-16.')
    ap.add_argument('target', help='APK or DEX file')
    ap.add_argument('--classpath', default=os.environ.get('CP'))
    ap.add_argument('--dex', default='all')
    ap.add_argument('--jobs', type=int, default=4)
    args = ap.parse_args()
    res = run_expr_check(args.target, classpath=args.classpath, dex_arg=args.dex, jobs=args.jobs)
    print('Stats:', dict(res['stats']))
    for k in ('arith_shifts', 'array_shifts', 'return_shifts', 'monitor_shifts', 'try_shifts', 'polarity_shifts'):
        print(f'{k}: {len(res[k])}')
        for s in res[k][:10]:
            print('  ', s)


if __name__ == '__main__':
    main()
