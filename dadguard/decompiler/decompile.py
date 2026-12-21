# This file is part of Androguard.
#
# Copyright (c) 2012 Geoffroy Gueguen <geoffroy.gueguen@gmail.com>
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS-IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Allows type hinting of types not-yet-declared
# in Python >= 3.7
# see https://peps.python.org/pep-0563/
from __future__ import annotations

from typing import TYPE_CHECKING, Union

if TYPE_CHECKING:
    from dadguard.core.analysis.analysis import Analysis, MethodAnalysis
    from dadguard.core.dex import EncodedField

import math
import os
import struct
import sys
from collections import defaultdict


import dadguard.core.androconf as androconf
import dadguard.decompiler.util as util
# [slim] dadguard.core.apk removed from top-level import (pulls
# cryptography/lxml/asn1crypto). Only used by the APK-file branch in
# add_from_file below, which asc never hits; lazy-imported there. 20260801
from dadguard.core import dex
from dadguard.core.analysis import analysis
from dadguard.decompiler.dataflow import (
    _eval_children,
    build_def_use,
    dead_code_elimination,
    place_declarations,
    propagate_reaching_nulls,
    register_propagation,
    split_variables,
    zero_moves,
)
from dadguard.decompiler.graph import construct, simplify, split_if_nodes
from dadguard.decompiler.instruction import (
    AssignExpression,
    BaseClass,
    InvokeInstruction,
    InvokeStaticInstruction,
    IRForm,
    MoveExceptionExpression,
    MoveExpression,
    NewInstance,
    Param,
    StaticExpression,
    StaticInstruction,
    ThisParam,
    Variable,
)
from dadguard.decompiler.consttype import type_constants
from dadguard.decompiler.node import reset_node_ids
from dadguard.decompiler.signature import (
    _prescan_formal_type_params,
    parse_class_signature,
    parse_class_signature_checked,
    parse_class_super_type_args,
    parse_field_signature,
    parse_formal_bounds,
    parse_method_signature,
    parse_method_signature_details,
    returns_type_variable,
)
from dadguard.decompiler import enums, inline, structure
from dadguard.decompiler.regions import (
    drop_self_protection,
    drop_unreachable_catches,
    split_outer_catch_heads,
    split_retry_calls,
)
from dadguard.decompiler.writer import Writer, _MADE_UP, string as java_string
from dadguard.decompiler.treewriter import TreeWriter
from dadguard.util import readFile


_JAVA_LANG_RESERVED_NAMES = frozenset((
    'Boolean', 'Byte', 'Character', 'CharSequence', 'Class', 'ClassLoader',
    'Cloneable', 'Comparable', 'Compiler', 'Double', 'Enum', 'Error',
    'Exception', 'Float', 'InheritableThreadLocal', 'Integer', 'Iterable',
    'Long', 'Math', 'Number', 'Object', 'Package', 'Process', 'ProcessBuilder',
    'Readable', 'Runnable', 'Runtime', 'RuntimeException', 'SecurityManager',
    'Short', 'StackTraceElement', 'StrictMath', 'String', 'StringBuffer',
    'StringBuilder', 'System', 'Thread', 'ThreadGroup', 'ThreadLocal',
    'Throwable', 'Void', 'AscRethrow', 'AscThrows', 'AscStatic', 'AscCmp',
    'AscClass',
))


_NON_GENERIC_PLATFORM_OBJECT_PARAM_METHODS = frozenset((
    'equals',
    'contains',
    'remove',
    'indexOf',
    'lastIndexOf',
    'containsKey',
    'containsValue',
    'get',
    'getOrDefault',
    'removeFirstOccurrence',
    'removeLastOccurrence',
))

# Generic Android/JDK platform classes & interfaces whose raw use erases all
# instance method signatures per JLS §4.8 (including `<T> T[] toArray(T[])`
# and `containsAll(Collection<?>)`).
_GENERIC_PLATFORM_TYPES = frozenset((
    'Ljava/lang/Comparable;',
    'Ljava/lang/Iterable;',
    'Ljava/util/Collection;',
    'Ljava/util/Set;',
    'Ljava/util/SortedSet;',
    'Ljava/util/NavigableSet;',
    'Ljava/util/List;',
    'Ljava/util/Queue;',
    'Ljava/util/Deque;',
    'Ljava/util/Map;',
    'Ljava/util/SortedMap;',
    'Ljava/util/NavigableMap;',
    'Ljava/util/Map$Entry;',
    'Ljava/util/Iterator;',
    'Ljava/util/ListIterator;',
    'Ljava/util/Comparator;',
    'Ljava/util/AbstractCollection;',
    'Ljava/util/AbstractList;',
    'Ljava/util/AbstractSequentialList;',
    'Ljava/util/AbstractSet;',
    'Ljava/util/AbstractQueue;',
    'Ljava/util/AbstractMap;',
    'Ljava/util/ArrayList;',
    'Ljava/util/LinkedList;',
    'Ljava/util/HashSet;',
    'Ljava/util/LinkedHashSet;',
    'Ljava/util/TreeSet;',
    'Ljava/util/HashMap;',
    'Ljava/util/LinkedHashMap;',
    'Ljava/util/TreeMap;',
    'Ljava/util/WeakHashMap;',
    'Ljava/util/IdentityHashMap;',
    'Ljava/util/concurrent/ConcurrentMap;',
    'Ljava/util/concurrent/ConcurrentNavigableMap;',
    'Ljava/util/concurrent/ConcurrentHashMap;',
    'Ljava/util/concurrent/BlockingQueue;',
    'Ljava/util/concurrent/BlockingDeque;',
    'Ljava/util/concurrent/Future;',
    'Ljava/util/concurrent/Callable;',
    'Ljava/util/function/Function;',
    'Ljava/util/function/BiFunction;',
    'Ljava/util/function/Consumer;',
    'Ljava/util/function/BiConsumer;',
    'Ljava/util/function/Predicate;',
    'Ljava/util/function/BiPredicate;',
    'Ljava/util/function/Supplier;',
    'Landroid/util/SparseArray;',
    'Landroid/util/LongSparseArray;',
    'Landroid/util/LruCache;',
    'Landroid/os/AsyncTask;',
))


def _debug_type_compatible(dbg_type: Union[str, None], var_type: Union[str, None]) -> bool:
    if not dbg_type or not var_type:
        return True
    dt = dbg_type.replace(' ', '')
    vt = var_type.replace(' ', '')
    if dt == vt:
        return True
    if dt == 'Z' or vt == 'Z':
        return dt == vt
    if dt in ('B', 'S', 'C', 'I') and vt in ('B', 'S', 'C', 'I'):
        return True
    if dt[:1] in ('L', '[') and vt[:1] in ('L', '['):
        return True
    return False


def _extract_dex_debug_info(method):
    """Return `(parameter_names, {reg: [(start_pc, end_pc, name, type_desc)]})` from DEX debug_info_item."""
    try:
        code = method.get_code()
        if code is None or not getattr(code, 'debug_info_off', 0):
            return None, {}
        dbg = code.get_debug()
        if dbg is None:
            return None, {}
        pnames = dbg.get_translated_parameter_names()
        if not any(isinstance(x, str) and x for x in pnames):
            pnames = None
        cm = dbg.CM
        total_units = max(code.get_length(), 1)
        pc = 0
        active = {}
        last_ended = {}
        intervals = defaultdict(list)
        for bc in dbg.get_bytecodes():
            op = bc.get_op_value()
            if op == dex.DBG_END_SEQUENCE:
                break
            if op == dex.DBG_ADVANCE_PC:
                pc += bc.format[0][0]
            elif op in (dex.DBG_START_LOCAL, dex.DBG_START_LOCAL_EXTENDED):
                reg = bc.format[0][0]
                if reg in active:
                    s_pc, p_nm, p_tp = active.pop(reg)
                    intervals[reg].append((s_pc, max(s_pc, pc), p_nm, p_tp))
                nm_idx = bc.format[1][0]
                tp_idx = bc.format[2][0]
                nm = cm.get_string(nm_idx) if nm_idx != -1 else None
                tp = cm.get_type(tp_idx) if tp_idx != -1 else None
                if isinstance(nm, str) and nm:
                    active[reg] = (pc, nm, tp)
            elif op == dex.DBG_END_LOCAL:
                reg = bc.format[0][0]
                if reg in active:
                    s_pc, p_nm, p_tp = active.pop(reg)
                    intervals[reg].append((s_pc, max(s_pc, pc), p_nm, p_tp))
                    last_ended[reg] = (p_nm, p_tp)
            elif op == dex.DBG_RESTART_LOCAL:
                reg = bc.format[0][0]
                if reg not in active and reg in last_ended:
                    p_nm, p_tp = last_ended[reg]
                    active[reg] = (pc, p_nm, p_tp)
            elif op >= 0x0A:
                pc += (op - 0x0A) // 15
        for reg, (s_pc, p_nm, p_tp) in active.items():
            intervals[reg].append((s_pc, max(s_pc, total_units), p_nm, p_tp))
        return pnames, dict(intervals)
    except Exception:
        return None, {}


_CONTEXTUAL_ESCAPE_KEYWORDS = frozenset((
    'var',
    'yield',
))

_RESTRICTED_DEBUG_KEYWORDS = frozenset((
    'var',
    'yield',
    '_',
))

_SYNTHETIC_LOCAL_RESERVED = frozenset((
    'asc_t',
    'asc_e',
    'asc_end',
))


def _forbid_java_type_str(type_str: str, forbidden: set) -> None:
    if not isinstance(type_str, str) or not type_str:
        return
    cleaned = (
        type_str.replace('<', ' ')
        .replace('>', ' ')
        .replace(',', ' ')
        .replace('&', ' ')
        .replace('[', ' ')
        .replace(']', ' ')
        .replace('...', ' ')
    )
    for token in cleaned.split():
        if token in ('?', 'extends', 'super', 'this') or token in util.JAVA_KEYWORDS:
            continue
        parts = [p for p in token.split('.') if p]
        if not parts:
            continue
        forbidden.add(parts[0])
        forbidden.add(parts[-1])
        for seg in parts[1:-1]:
            if seg[:1].isupper() or '$' in seg:
                forbidden.add(seg)


def _forbid_type_desc(desc: str, forbidden: set) -> None:
    if not isinstance(desc, str) or not desc:
        return
    elem = desc.lstrip('[')
    if not (elem.startswith('L') and elem.endswith(';')):
        return
    raw_tail = elem[1:-1].rsplit('/', 1)[-1]
    for seg in raw_tail.split('$'):
        if seg:
            forbidden.add(util.java_name(seg))
            forbidden.add(util.class_name(seg))
    _forbid_java_type_str(util.get_type(elem), forbidden)


def _clean_debug_ident(raw, forbidden) -> Union[str, None]:
    if not isinstance(raw, str) or not raw:
        return None
    if '$' in raw or '<' in raw or '>' in raw or '/' in raw or ' ' in raw or raw == '_':
        return None
    shown = (raw + '_') if raw in _CONTEXTUAL_ESCAPE_KEYWORDS else util.java_name(raw)
    if (
        not shown
        or '$' in shown
        or shown in util.JAVA_KEYWORDS
        or shown in _RESTRICTED_DEBUG_KEYWORDS
        or shown in forbidden
        or _MADE_UP.match(shown)
    ):
        return None
    return shown


def _static_qualifiers(graph):
    """Expression names start with a variable if one is in scope (JLS 6.5.2).

    Inspect the flat IR before propagation nests static accesses. Only the
    heads actually referenced by this method can shadow a register name.
    """
    heads = set()
    for node in graph.rpo:
        for ins in node.get_ins():
            op = ins.rhs if isinstance(ins, AssignExpression) else ins
            if type(op) in (InvokeStaticInstruction, StaticExpression, StaticInstruction):
                head = op.cls.partition('.')[0]
                if head.startswith(('p', 'v')) and head[1:2].isdigit():
                    heads.add(head)
    return heads


def _assign_debug_names(dvmethod: DvMethod, graph=None, tree=None) -> None:
    """Populate `dvmethod.parameter_names` and SSA `Variable.debug_name` from DEX `debug_info_item`."""
    dbg_pnames, intervals_by_reg = _extract_dex_debug_info(dvmethod.method)
    has_existing_pnames = bool(getattr(dvmethod, 'parameter_names', None))
    if not dbg_pnames and not intervals_by_reg and not has_existing_pnames:
        return

    forbidden = set(_JAVA_LANG_RESERVED_NAMES)
    forbidden.update(util.JAVA_LANG_NAMES)
    forbidden.update(util._roots)
    forbidden.update(util._packages)
    forbidden.update(util._local_names)
    forbidden.add(util.UNNAMED_PKG_QUALIFIER)
    forbidden.update(_SYNTHETIC_LOCAL_RESERVED)
    forbidden.update(getattr(dvmethod, '_enclosing_static_field_names', ()))
    forbidden.update(getattr(dvmethod, '_enclosing_type_names', ()))
    all_field_names = set(getattr(dvmethod, '_enclosing_field_names', ()))

    cls_desc = getattr(dvmethod, 'cls_name', '') or ''
    if cls_desc.startswith('L') and cls_desc.endswith(';'):
        _forbid_type_desc(cls_desc, forbidden)
        cur_c = cls_desc
        seen_c = set()
        while cur_c and cur_c not in seen_c:
            seen_c.add(cur_c)
            _forbid_type_desc(cur_c, forbidden)
            if util._fields_of is not None:
                try:
                    for fn in util._fields_of(cur_c) or ():
                        all_field_names.add(util.field_name(fn))
                        all_field_names.add(util.java_name(fn))
                except Exception:
                    pass
            par = util.nested_parent(cur_c)
            cur_c = par[0] if par else None
    if getattr(dvmethod, 'name', '') == '<clinit>':
        forbidden.update(all_field_names)

    for p_td in getattr(dvmethod, 'params_type', ()) or ():
        _forbid_type_desc(p_td, forbidden)
    _forbid_type_desc(getattr(dvmethod, 'type', ''), forbidden)
    for th_s in getattr(dvmethod, 'throws', ()) or ():
        _forbid_java_type_str(th_s, forbidden)
    for b_tv in (getattr(dvmethod, 'in_scope_bounds', None) or ()):
        if b_tv:
            forbidden.add(b_tv)

    generic = getattr(dvmethod, 'generic', None)
    if generic:
        if generic[0]:
            for tok in generic[0].replace('<', ' ').replace('>', ' ').replace(',', ' ').split():
                if tok and tok[0].isalpha() and tok not in ('extends', 'super'):
                    forbidden.add(tok)
        for g_arg in generic[1] or ():
            _forbid_java_type_str(g_arg, forbidden)
        if generic[2]:
            _forbid_java_type_str(generic[2], forbidden)
        for g_th in generic[3] or ():
            _forbid_java_type_str(g_th, forbidden)

    var_order = []
    var_seen = {}
    var_def_pcs = defaultdict(list)

    def _register_var(v_obj, def_pc=None):
        if isinstance(v_obj, Variable) and not isinstance(v_obj, Param):
            if v_obj.v not in var_seen:
                var_seen[v_obj.v] = v_obj
                var_order.append(v_obj)
            if def_pc is not None and def_pc not in var_def_pcs[v_obj.v]:
                var_def_pcs[v_obj.v].append(def_pc)

    seen_forms = set()

    def _walk_form(form, is_top_stmt=False):
        if not isinstance(form, IRForm) or id(form) in seen_forms:
            return
        seen_forms.add(id(form))
        end_pc = getattr(form, 'dex_end_pc', None)
        if isinstance(form, BaseClass):
            cls_s = getattr(form, 'cls', None)
            if isinstance(cls_s, str) and cls_s not in ('this', 'super') and cls_s:
                _forbid_java_type_str(cls_s, forbidden)
        elif isinstance(form, (StaticExpression, StaticInstruction)):
            cls_s = getattr(form, 'cls', None)
            if isinstance(cls_s, str) and cls_s:
                _forbid_java_type_str(cls_s, forbidden)
            _forbid_type_desc(getattr(form, 'clsdesc', None), forbidden)
        elif isinstance(form, Variable):
            _register_var(form)
            _forbid_type_desc(form.get_type(), forbidden)
        if isinstance(form, InvokeInstruction):
            tr = getattr(form, 'triple', None)
            if tr and tr[0]:
                _forbid_type_desc(
                    tr[0] if tr[0].startswith(('[', 'L')) else ('L%s;' % tr[0]),
                    forbidden,
                )
        t_attr = getattr(form, 'type', None)
        if isinstance(t_attr, str):
            if t_attr == 'Ljava/lang/Class;':
                cst_d = getattr(form, 'cst', None)
                if isinstance(cst_d, str):
                    _forbid_type_desc(cst_d, forbidden)
            else:
                _forbid_type_desc(t_attr, forbidden)
        if isinstance(form, (AssignExpression, MoveExpression)) and form.lhs is not None:
            lhs_v = (getattr(form, 'var_map', None) or {}).get(form.lhs)
            _register_var(lhs_v, end_pc)
        elif isinstance(form, MoveExceptionExpression):
            exc_v = (getattr(form, 'var_map', None) or {}).get(form.ref)
            _register_var(exc_v, end_pc)
        if hasattr(form, 'base'):
            b_obj = (getattr(form, 'var_map', None) or {}).get(form.base)
            if isinstance(b_obj, BaseClass):
                _walk_form(b_obj)
        for child in _eval_children(form):
            if child is not form and isinstance(child, IRForm):
                _walk_form(child)
        if hasattr(form, 'if_true') and hasattr(form, 'if_false'):
            for t_ch in (getattr(form, 'if_true', None), getattr(form, 'if_false', None)):
                if isinstance(t_ch, IRForm):
                    _walk_form(t_ch)
            t_cd = getattr(form, 'cond', None)
            if isinstance(t_cd, tuple):
                _walk_cond(t_cd)
            elif isinstance(t_cd, IRForm):
                _walk_form(t_cd)
        for fol in getattr(form, 'followers', ()) or ():
            _walk_form(fol)

    def _walk_cond(cond):
        if not cond:
            return
        if cond[0] == 'ins':
            for ins in cond[1].get_ins()[-1:]:
                _walk_form(ins)
            return
        for part in cond[1:]:
            if isinstance(part, tuple):
                _walk_cond(part)

    decl_only_vars = []

    def _walk_stmts(stmts):
        for stmt in stmts or ():
            if isinstance(stmt, structure.Basic):
                for var in getattr(stmt.node, 'var_to_declare', ()):
                    decl_only_vars.append(var)
                for ins in stmt.instructions:
                    _walk_form(ins, is_top_stmt=True)
            elif isinstance(stmt, structure.If):
                _walk_cond(stmt.cond)
                _walk_stmts(stmt.then)
                _walk_stmts(stmt.orelse)
            elif isinstance(stmt, structure.Loop):
                _walk_cond(stmt.cond)
                _walk_stmts(stmt.body)
            elif isinstance(stmt, structure.Switch):
                if stmt.subject is not None:
                    _walk_form(stmt.subject)
                else:
                    for ins in stmt.node.get_ins()[-1:]:
                        _walk_form(ins)
                for _, _, gbody in stmt.groups:
                    _walk_stmts(gbody)
            elif isinstance(stmt, structure.Try):
                for res_ins in stmt.resources or ():
                    _walk_form(res_ins, is_top_stmt=True)
                _walk_stmts(stmt.body)
                for catch in stmt.catches:
                    for c_tp in getattr(catch, 'types', ()) or ():
                        if isinstance(c_tp, str) and c_tp != 'any':
                            if c_tp.startswith(('L', '[')):
                                _forbid_type_desc(c_tp, forbidden)
                            else:
                                _forbid_java_type_str(c_tp, forbidden)
                    if catch.exception is not None:
                        _walk_form(catch.exception, is_top_stmt=True)
                    _walk_stmts(catch.body)
                if stmt.final is not None:
                    _walk_stmts(stmt.final)
            elif isinstance(stmt, structure.Sync):
                _walk_form(stmt.enter)
                _walk_stmts(stmt.body)
            elif isinstance(stmt, structure.Block):
                _walk_stmts(stmt.body)
            else:
                for sub in structure._bodies(stmt):
                    _walk_stmts(sub)

    if tree is not None:
        _walk_stmts(tree)
    elif graph is not None:
        for node in getattr(graph, 'rpo', ()):
            for ins in node.get_ins():
                _walk_form(ins)
    if graph is not None:
        for var in getattr(graph, 'param_inits', ()):
            if var.v in var_seen:
                _register_var(var)
        for var in getattr(graph, 'default_inits', ()):
            if var.v in var_seen:
                _register_var(var)
    for var in decl_only_vars:
        if var.v in var_seen:
            _register_var(var)

    dvmethod._forbidden_debug_names = frozenset(forbidden)

    params = list(dvmethod.lparams)
    if 'static' not in dvmethod.access:
        params = params[1:]
    if dvmethod.name == '<init>' and getattr(dvmethod, 'enum_rebuilt', False):
        extras = dvmethod.enum_info[1].get(
            enums.key(dvmethod.method.get_descriptor()), ()
        )
        params = enums.without(params, extras)

    if not has_existing_pnames and dbg_pnames and params:
        aligned = None
        if len(dbg_pnames) == len(params):
            aligned = list(dbg_pnames)
        elif (
            dvmethod.name == '<init>'
            and 0 < len(dbg_pnames) < len(params)
            and len(params) - len(dbg_pnames) <= 2
        ):
            aligned = [None] * (len(params) - len(dbg_pnames)) + list(dbg_pnames)
        if aligned is not None:
            cleaned = []
            seen_p = set()
            for raw in aligned:
                c_nm = _clean_debug_ident(raw, forbidden)
                if c_nm is not None and c_nm not in seen_p:
                    seen_p.add(c_nm)
                    cleaned.append(c_nm)
                else:
                    cleaned.append(None)
            if any(x is not None for x in cleaned):
                dvmethod.parameter_names = cleaned

    taken = set(forbidden)
    taken.update(getattr(dvmethod, '_outer_capture_names', ()))
    for p_reg in dvmethod.lparams:
        taken.add('p%s' % p_reg)
    fallback_local_names = set()
    for var_tmp in var_order:
        v_fb = 'v%s' % var_tmp.name
        taken.add(v_fb)
        fallback_local_names.add(v_fb)
        _forbid_type_desc(var_tmp.get_type(), forbidden)
    taken.update(forbidden)
    dvmethod._forbidden_debug_names = frozenset(forbidden)
    dvmethod._fallback_local_names = frozenset(fallback_local_names)

    cur_pnames = getattr(dvmethod, 'parameter_names', None)
    if cur_pnames and len(cur_pnames) == len(params):
        p_shown = []
        ok_p = True
        for raw in cur_pnames:
            if raw is None:
                continue
            s_nm = _clean_debug_ident(raw, forbidden)
            if s_nm is None or s_nm in p_shown:
                ok_p = False
                break
            p_shown.append(s_nm)
        if ok_p:
            taken.update(p_shown)
        else:
            dvmethod.parameter_names = [
                (s if (s := _clean_debug_ident(r, forbidden)) and s not in taken and not taken.add(s) else None)
                for r in cur_pnames
            ]
            if not any(x is not None for x in dvmethod.parameter_names):
                dvmethod.parameter_names = None

    if not intervals_by_reg or not var_order:
        return

    # Classify local SSA variables across 3 priority tiers so split variables from the
    # same Dalvik register prioritize exact `DBG_START_LOCAL` PC matches over containing
    # ranges, and default-init (`def_pcs == ()`) siblings never steal a split register's name.
    tier_exact = []
    tier_contain = []
    tier_no_def = []
    regs_with_def_match = set()

    for var in var_order:
        head = str(var.name).split('_', 1)[0]
        if not head.isdigit():
            continue
        orig_reg = int(head)
        ivs = intervals_by_reg.get(orig_reg)
        if not ivs:
            continue
        v_type = var.get_type()
        compat = [iv for iv in ivs if _debug_type_compatible(iv[3], v_type)]
        if not compat:
            continue
        def_pcs = var_def_pcs.get(var.v, ())
        if def_pcs:
            exact = [
                iv[2]
                for iv in compat
                if any(pc == iv[0] or pc + 1 == iv[0] for pc in def_pcs)
            ]
            if exact:
                uniq_e = list(dict.fromkeys(exact))
                if len(uniq_e) == 1:
                    tier_exact.append((var, orig_reg, uniq_e[0]))
                    regs_with_def_match.add(orig_reg)
                continue
            containing = [
                iv[2]
                for iv in compat
                if any(iv[0] <= pc <= iv[1] for pc in def_pcs)
            ]
            if containing:
                uniq_c = list(dict.fromkeys(containing))
                if len(uniq_c) == 1:
                    tier_contain.append((var, orig_reg, uniq_c[0]))
                    regs_with_def_match.add(orig_reg)
        elif len({iv[2] for iv in compat}) == 1:
            tier_no_def.append((var, orig_reg, compat[0][2]))

    chosen_locals = set()
    local_forbidden = forbidden | all_field_names
    taken.update(all_field_names)
    ordered_cands = (
        tier_exact
        + tier_contain
        + [it for it in tier_no_def if it[1] not in regs_with_def_match]
    )
    for var, _orig_reg, raw_nm in ordered_cands:
        base_nm = _clean_debug_ident(raw_nm, local_forbidden)
        if base_nm is None:
            continue
        cand = base_nm
        suffix = 2
        while (
            cand in taken
            or cand in util.JAVA_KEYWORDS
            or cand in _RESTRICTED_DEBUG_KEYWORDS
            or _MADE_UP.match(cand)
        ):
            cand = '%s_%d' % (base_nm, suffix)
            suffix += 1
        var.debug_name = cand
        taken.add(cand)
        chosen_locals.add(cand)

    dvmethod._debug_local_names = frozenset(chosen_locals)



class DvMethod:
    """
    This is a wrapper around :class:`~androguard.core.analysis.analysis.MethodAnalysis` and
    :class:`~androguard.core.dex.EncodedMethod` inside the decompiler.

    :param androguard.core.analysis.analysis.MethodAnalysis methanalysis:
    """

    def __init__(self, methanalysis: MethodAnalysis) -> None:
        method = methanalysis.get_method()
        self.method = method
        self.start_block = next(methanalysis.get_basic_blocks().get(), None)
        self.cls_name = method.get_class_name()
        self.name = method.get_name()
        self.lparams = []
        self.var_to_name = defaultdict()
        self.writer = None
        self.graph = None

        self.access = util.get_access_method(method.get_access_flags())

        desc = method.get_descriptor()
        self.type = desc.split(')')[-1]
        self.params_type = util.get_params_type(desc)
        self.triple = method.get_triple()

        self.exceptions = methanalysis.exceptions.exceptions

        # set by DvClass before process(): default methods need the keyword
        self.in_interface = False

        code = method.get_code()
        # abstract and native methods have no registers; number their
        # parameters from zero so the signature still lists them
        start = 0 if code is None else code.registers_size - code.ins_size
        if 'static' not in self.access:
            this_param = ThisParam(start, self.cls_name)
            if code is not None:
                this_param.new_types = frozenset(
                    ins.get_string()
                    for ins in method.get_instructions()
                    if ins.get_op_value() == 0x22 and ins.AA == start
                )
            self.var_to_name[start] = this_param
            self.lparams.append(start)
            start += 1
        num_param = 0
        for ptype in self.params_type:
            param = start + num_param
            self.lparams.append(param)
            self.var_to_name[param] = Param(param, ptype)
            num_param += util.get_type_size(ptype)

        # [slim] Removed a dead `if not __debug__:` block that called
        # bytecode.method2png to dump per-method CFG images to /tmp/dad/graphs.
        # __debug__ is True under normal CPython, so it never ran; it only
        # created a hard link to the pydot/graphviz export path. 20260801

    def process(self) -> None:
        """
        Decompile the method: lift the bytecode to a graph of basic blocks,
        clean up the data flow, build the statement tree and write it.
        """

        # Native methods... no blocks.
        if self.start_block is None:
            _assign_debug_names(self)
            self.writer = Writer(None, self)
            self.writer.write_method()
            return

        # Construct the CFG
        reset_node_ids()
        graph = construct(self.start_block, self.var_to_name, self.exceptions)
        self.static_qualifiers = _static_qualifiers(graph)
        graph.declaring_class = self.cls_name
        graph.return_type = self.type
        graph.generic_return = bool(
            getattr(self, 'generic', None)
            and ('<' in self.generic[2] or getattr(self, 'returns_type_var', False))
        )
        self.graph = graph

        use_defs, def_uses = build_def_use(graph, self.lparams)
        zero_moves(graph, def_uses, use_defs)
        split_variables(graph, self.var_to_name, def_uses, use_defs, self.type)
        dead_code_elimination(graph, def_uses, use_defs)
        register_propagation(graph, def_uses, use_defs)
        if self.name == '<init>':
            _discard_unused_receiver_copies(graph, def_uses, use_defs)
        propagate_reaching_nulls(graph, self.var_to_name, def_uses, use_defs)
        # constants now sit where they are used, which is what types them
        type_constants(graph, self.type)

        # FIXME var_to_name need to contain the created tmp variables.
        # This seems to be a workaround, we add them into the list manually
        for var, i in def_uses:
            if not isinstance(var, int):
                self.var_to_name[var] = var.upper()

        place_declarations(graph, self.var_to_name, def_uses, use_defs)
        _join_late_constructors(graph, def_uses, use_defs)
        enum = getattr(self, 'enum_info', None)
        if enum and self.name == '<clinit>':
            self.enum_plan = enums.plan(
                graph, self.cls_name, *enum,
                values_field=getattr(self, 'enum_values_field', None),
                expose_values=getattr(self, 'expose_enum_values', False),
                fields=getattr(self, 'enum_fields', ()),
            )
            if self.enum_plan is not None and not enums.settle(
                self.enum_plan, graph
            ):
                # (an argument that is a variable of the initialiser and
                # not one that stands for a field or a constant: there
                # are no variables where the constants are declared. The
                # enum stays as the bytecode has it.)
                self.enum_plan = None
        del def_uses, use_defs
        # After the DCE pass, some nodes may be empty, so we can simplify the
        # graph to delete these nodes.
        # We start by restructuring the graph by spliting the conditional nodes
        # into a pre-header and a header part.
        split_if_nodes(graph)
        # We then simplify the graph by merging multiple statement nodes into
        # a single statement node when possible. This also delete empty nodes.

        simplify(graph)
        graph.compute_rpo()

        # The statement tree of structure.py. What it refuses (an
        # irreducible loop, try blocks that do not nest) is written as a
        # state machine (structure.dispatch), which says any graph;
        # ASC_STRUCTURE=dispatch does that to every method, which is how
        # it is tested. There is nothing after that: a method neither can
        # say fails, and is shown as one that failed.
        self.tree_refused = None
        split_retry_calls(graph)
        idoms = graph.immediate_dominators()
        drop_self_protection(graph, idoms)
        drop_unreachable_catches(graph)
        split_outer_catch_heads(graph)
        try:
            if (
                os.environ.get('ASC_STRUCTURE') == 'dispatch'
                and self.name != '<clinit>'
            ):  # ('knot': every loop a state machine of its own, structure.py)
                raise structure.Unsupported('ASC_STRUCTURE=dispatch')
            # (not in a static initialiser: `return` has no place in one)
            self.tree = structure.build(graph, machines=self.name != '<clinit>')
        except structure.Unsupported as error:
            self.tree_refused = str(error)
            self.tree = structure.dispatch(
                graph, constructor=self.name == '<init>'
            )
        tree, caught = self.tree
        _assign_debug_names(self, graph, tree)
        self.writer = TreeWriter(graph, self, tree, caught)
        self.writer.write_method()

    def show_source(self) -> None:
        print(self.get_source())

    def get_source(self) -> str:
        if self.writer:
            return str(self.writer)
        return ''

    def get_source_ext(self) -> list[tuple]:
        if self.writer:
            return self.writer.str_ext()
        return []

    def __repr__(self):
        # return 'Method %s' % self.name
        return '<class DvMethod(object): %s>' % self.name


def field_initializer(field: EncodedField) -> Union[str, None]:
    """
    Java source for a static field's initial value, or None if it has none.

    A null entry is not an initialiser: static_values lists every field up to
    the last one with a value, so fields assigned in <clinit> show up as null.
    """
    init_value = field.get_init_value()
    if init_value is None:
        return None
    value = init_value.value
    if value is None:
        return None
    descriptor = field.get_descriptor()
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, str):
        return java_string(value)
    if isinstance(value, float):
        return util.java_float_literal(value, descriptor == 'F')
    if not isinstance(value, int):
        return str(value)
    if descriptor == 'C':
        return util.java_char_literal(value)
    if descriptor == 'B':
        # VALUE_BYTE is read unsigned; Java bytes are signed
        return str(struct.unpack('b', struct.pack('B', value & 0xFF))[0])
    if descriptor == 'J':
        return '%dL' % value
    return str(value)


def _is_default_field_init(field: EncodedField) -> bool:
    """Whether static_values_off holds nothing beyond the JVM default zero/false/null."""
    init_value = field.get_init_value()
    if init_value is None or init_value.value is None:
        return True
    val = init_value.value
    if isinstance(val, bool):
        return val is False
    if isinstance(val, int):
        return val == 0
    if isinstance(val, float):
        return val == 0.0 and not math.copysign(1.0, val) < 0
    return False


def _flatten_tokens(tokens, parts: list) -> None:
    """Append the text of a (possibly nested) source token list to parts."""
    for token in tokens:
        value = token[1]
        if isinstance(value, list):
            _flatten_tokens(value, parts)
        else:
            parts.append(str(value))


def _drop_var_declaration(graph, var_key) -> None:
    for node in graph.nodes:
        decls = getattr(node, 'var_to_declare', None)
        if decls:
            for v in list(decls):
                if getattr(v, 'v', None) == var_key:
                    decls.pop(v, None)


def _discard_unused_receiver_copies(graph, du, ud):
    """Do not emit reads of uninitialized this after folding all their uses.

    Inlining v.f into v.accept(v.f) can put the call site in DU twice.
    Replacing the receiver and the field base consumes both occurrences
    at once. Only prune an entry copy when no operand still reads it,
    including uses in other blocks and exception handlers.
    """
    entry = graph.entry
    stop = structure._constructor_call(entry.get_ins() or ())
    if not stop:
        return
    live = None
    for loc, ins in entry.get_loc_with_ins()[:stop]:
        if not (
            type(ins) is MoveExpression
            and type(ins.var_map.get(ins.lhs)) is Variable
            and isinstance(ins.get_rhs(), ThisParam)
        ):
            continue
        param = ins.get_rhs().v
        defs = ud.get((param, loc), ())
        if not defs or any(d >= 0 for d in defs):
            continue
        if live is None:
            live = {v for op in graph.loc_to_ins.values() for v in op.get_used_vars()}
        if ins.lhs in live:
            continue
        for use in du.pop((ins.lhs, loc), ()):
            ud.pop((ins.lhs, use), None)
        for d in ud.pop((param, loc)):
            du[param, d] = [use for use in du[param, d] if use != loc]
        graph.remove_ins(loc)


def _join_late_constructors(graph, def_uses, use_defs=None) -> None:
    """
    `v = new T; if (c) { v.<init>(a) } else { v.<init>(b) }`

    An object created in one block and constructed in others (the
    arguments were computed with branches in between, or each branch calls
    a different constructor) cannot be propagated into a single call.
    Java has no statement for the bare allocation, so it is dropped and
    each constructor call is written as `new T(...)`.
    """
    for (var, loc), uses in list(def_uses.items()):
        if loc < 0:
            continue
        created = graph.get_ins_from_loc(loc)
        if isinstance(created, AssignExpression) and isinstance(
            created.rhs, NewInstance
        ):
            new_rhs = created.rhs
        elif isinstance(created, MoveExpression) and isinstance(
            created.var_map.get(created.rhs), NewInstance
        ):
            new_rhs = created.var_map[created.rhs]
        else:
            continue
        target_var = var
        target_uses = uses
        branch_copies = []
        self_moves = []
        loop_cycle_vars = []
        calls, inside, others, copies = [], [], 0, []
        for use in uses:
            ins = graph.get_ins_from_loc(use)
            if isinstance(ins, MoveExpression) and ins.rhs == var:
                if ins.lhs == var:
                    self_moves.append((use, ins))
                    continue
                copies.append((use, ins))
            call = getattr(ins, 'rhs', None)
            if (
                isinstance(ins, AssignExpression)
                and isinstance(call, InvokeInstruction)
                and call.name == '<init>'
                and call.base == var
            ):
                if var in call.args:
                    calls = None
                    break
                calls.append((ins, call))
                continue
            # The constructor call hands the object on, and that value was
            # moved to where it is used: `use(v.<init>(a))`.
            nested = _constructor_calls_in(ins, var)
            if nested:
                inside.extend((ins, ch) for ch in nested)
            else:
                others += 1
        # Diamond / multi-hop pure-copy cone before `<init>`:
        # `v10 = new T; if (c1) { v20 = v10; } else { v20 = v10; } if (c2) { v30 = v20; } else { v30 = v20; } use(v30.<init>(...))`
        if (
            use_defs is not None
            and calls is not None
            and not calls
            and not inside
            and copies
            and len(copies) + len(self_moves) == len(uses)
        ):
            cur_var = var
            cur_def_locs = {loc}
            cur_uses = list(uses)
            cur_copies = list(copies)
            cur_self_moves = list(self_moves)
            acc_branch_copies = []
            acc_self_moves = list(self_moves)
            acc_loop_vars = []
            acc_inter_vars = []
            seen_chain_vars = {var}
            for _hop in range(8):
                hop_self_moves = []
                hop_loop_vars = []
                by_lhs = {}
                for u_c, ins_c in cur_copies:
                    by_lhs.setdefault(ins_c.lhs, []).append((u_c, ins_c))
                if len(by_lhs) > 1:
                    use_set = set(cur_uses)
                    base_self_locs = {u for u, _ in cur_self_moves}
                    for cand_var, cand_list in list(by_lhs.items()):
                        cand_locs = {u for u, _ in cand_list}
                        cand_uses = {
                            cu for cl in cand_locs for cu in def_uses.get((cand_var, cl), ())
                        }
                        if (
                            cand_uses
                            and all(
                                isinstance(graph.get_ins_from_loc(cu), MoveExpression)
                                and graph.get_ins_from_loc(cu).rhs == cand_var
                                and graph.get_ins_from_loc(cu).lhs == cur_var
                                and set(use_defs.get((cand_var, cu), ())) <= cand_locs
                                and set(def_uses.get((cur_var, cu), ())) <= use_set
                                for cu in cand_uses
                            )
                            and all(
                                set(use_defs.get((cur_var, cl), ()))
                                <= (cur_def_locs | base_self_locs | cand_uses)
                                for cl in cand_locs
                            )
                        ):
                            hop_self_moves.extend(cand_list)
                            for cu in sorted(cand_uses):
                                hop_self_moves.append((cu, graph.get_ins_from_loc(cu)))
                            base_self_locs |= cand_locs | cand_uses
                            hop_loop_vars.append(cand_var)
                            del by_lhs[cand_var]
                    if hop_loop_vars:
                        cur_copies = [it for lst in by_lhs.values() for it in lst]
                copy_lhs_set = {ins.lhs for _, ins in cur_copies}
                if len(copy_lhs_set) != 1:
                    break
                cvar = next(iter(copy_lhs_set))
                if cvar in seen_chain_vars:
                    break
                copy_locs = {u for u, _ in cur_copies}
                cur_self_locs = {u for u, _ in cur_self_moves} | {u for u, _ in hop_self_moves}
                c_uses = sorted(
                    {cu for cl in copy_locs for cu in def_uses.get((cvar, cl), ())}
                )
                c_self_locs = {
                    cu
                    for cu in c_uses
                    if isinstance(graph.get_ins_from_loc(cu), MoveExpression)
                    and graph.get_ins_from_loc(cu).rhs == cvar
                    and graph.get_ins_from_loc(cu).lhs == cvar
                }
                if not (
                    c_uses
                    and all(
                        set(use_defs.get((cvar, cu), ())) <= (copy_locs | c_self_locs)
                        for cu in c_uses
                    )
                    and all(
                        set(use_defs.get((cur_var, cl), ())) <= (cur_def_locs | cur_self_locs)
                        for cl in copy_locs
                    )
                ):
                    break
                c_calls, c_inside, c_others, c_copies, c_self_moves = [], [], 0, [], []
                for cu in c_uses:
                    cins = graph.get_ins_from_loc(cu)
                    if isinstance(cins, MoveExpression) and cins.rhs == cvar:
                        if cins.lhs == cvar:
                            c_self_moves.append((cu, cins))
                            continue
                        c_copies.append((cu, cins))
                    ccall = getattr(cins, 'rhs', None)
                    if (
                        isinstance(cins, AssignExpression)
                        and isinstance(ccall, InvokeInstruction)
                        and ccall.name == '<init>'
                        and ccall.base == cvar
                    ):
                        if cvar in ccall.args:
                            c_calls = None
                            break
                        c_calls.append((cins, ccall))
                        continue
                    cnested = _constructor_calls_in(cins, cvar)
                    if cnested:
                        c_inside.extend((cins, ch) for ch in cnested)
                    else:
                        c_others += 1
                if c_calls is None:
                    break
                if c_calls or c_inside:
                    target_var = cvar
                    target_uses = c_uses
                    branch_copies = acc_branch_copies + [ins for _, ins in cur_copies]
                    self_moves = acc_self_moves + hop_self_moves + c_self_moves
                    loop_cycle_vars = acc_loop_vars + hop_loop_vars + acc_inter_vars
                    calls, inside, others, copies = (
                        c_calls,
                        c_inside,
                        c_others,
                        c_copies,
                    )
                    break
                if c_copies and len(c_copies) + len(c_self_moves) == len(c_uses):
                    acc_branch_copies.extend(ins for _, ins in cur_copies)
                    acc_self_moves.extend(hop_self_moves)
                    acc_self_moves.extend(c_self_moves)
                    acc_loop_vars.extend(hop_loop_vars)
                    if cur_var != var:
                        acc_inter_vars.append(cur_var)
                    seen_chain_vars.add(cvar)
                    cur_var = cvar
                    cur_def_locs = copy_locs
                    cur_uses = c_uses
                    cur_copies = c_copies
                    cur_self_moves = c_self_moves
                else:
                    break
        if calls is not None and inside and not calls:
            if any(target_var in call.args for _, call in inside):
                continue
            created.silent = True
            for bc in branch_copies:
                bc.silent = True
            for _, sm in self_moves:
                sm.silent = True
            need_assign = bool(others) or len(inside) > 1
            for _, call in inside:
                call.late_new = new_rhs
                # (read elsewhere as well: the variable gets its value
                # where the object is made, `use(v = new T(a))`)
                call.late_assign = need_assign
            for lcv in loop_cycle_vars:
                _drop_var_declaration(graph, lcv)
            if branch_copies:
                _drop_var_declaration(graph, var)
                if not need_assign:
                    _drop_var_declaration(graph, target_var)
            continue
        if calls and inside:
            if any(target_var in call.args for _, call in inside):
                continue
            if not _apart(graph, [ins for ins, _ in calls] + [ins for ins, _ in inside]):
                continue
            if others and any(
                ins.lhs is not None and ins.lhs != target_var for ins, _ in calls
            ):
                continue
            created.silent = True
            for bc in branch_copies:
                bc.silent = True
            for _, sm in self_moves:
                sm.silent = True
            for _, call in inside:
                call.late_new = new_rhs
                call.late_assign = bool(others)
            for ins, call in calls:
                call.late_new = new_rhs
                if others:
                    ins.lhs = target_var
                    ins.var_map[target_var] = call.var_map[target_var]
            for lcv in loop_cycle_vars:
                _drop_var_declaration(graph, lcv)
            if branch_copies:
                _drop_var_declaration(graph, var)
            if (
                not others
                and not copies
                and all(ins.lhs is None or ins.lhs != target_var for ins, _ in calls)
            ):
                _drop_var_declaration(graph, target_var)
            continue
        if not calls or inside:
            continue
        if others and len(calls) > 1 and (
            any(ins.lhs is not None and ins.lhs != target_var for ins, _ in calls)
            or not _apart(graph, [ins for ins, _ in calls])
        ):
            continue
        created.silent = True
        for bc in branch_copies:
            bc.silent = True
        for _, sm in self_moves:
            sm.silent = True
        if len(calls) == 1 and copies:
            # `new-instance v1; move-object v2, v1; invoke-direct {v1, ...}`:
            # the reference is copied before the object is constructed
            # (R8 does that). Until then there is nothing Java could
            # copy: the copy is written after the call.
            # (the instructions are numbered as they lie in the method:
            # between the two, the copy is of what is not constructed yet)
            call_ins = calls[0][0]
            at = next(
                (use for use in target_uses if graph.get_ins_from_loc(use) is call_ins),
                None,
            )
            early = [
                ins for use, ins in copies if at is not None and loc < use < at
            ]
            for ins in early:
                ins.silent = True
            if early:
                call_ins.followers = early
        for ins, call in calls:
            call.late_new = new_rhs
            if others:
                # The object is used after it is constructed (and only
                # then: the verifier sees to that): the call is what gives
                # the variable its value, `v = new T(...)`.
                old_lhs = ins.lhs
                old_var = ins.var_map.get(old_lhs) if old_lhs is not None else None
                target_obj = call.var_map[target_var]
                ins.lhs = target_var
                ins.var_map[target_var] = target_obj
                if old_lhs is not None and old_lhs != target_var and old_var is not None:
                    call_loc = next(
                        (u for u in target_uses if graph.get_ins_from_loc(u) is ins),
                        None,
                    )
                    old_type = old_var.get_type()
                    if (
                        call_loc is not None
                        and def_uses.get((old_lhs, call_loc))
                        and isinstance(old_type, str)
                        and old_type[:1] in 'L['
                    ):
                        ins.followers = list(getattr(ins, 'followers', ())) + [
                            MoveExpression(old_var, target_obj, kind='L')
                        ]
        for lcv in loop_cycle_vars:
            _drop_var_declaration(graph, lcv)
        if branch_copies:
            _drop_var_declaration(graph, var)
            if not others:
                _drop_var_declaration(graph, target_var)
        elif (
            not others
            and not copies
            and all(ins.lhs != target_var for ins, _ in calls)
        ):
            _drop_var_declaration(graph, target_var)


def _constructor_calls_in(ins, var, depth=0) -> list:
    """The `<init>` calls on the variable somewhere inside an instruction."""
    found = []
    if depth > 12:
        return found
    children = list(getattr(ins, 'var_map', {}).values())
    rhs = getattr(ins, 'rhs', None)
    if hasattr(rhs, 'var_map'):
        children.append(rhs)
    for child in children:
        if child is ins:
            continue
        if (
            isinstance(child, InvokeInstruction)
            and child.name == '<init>'
            and child.base == var
        ):
            found.append(child)
        if hasattr(child, 'var_map'):
            found.extend(_constructor_calls_in(child, var, depth + 1))
    return found


def _apart(graph, instructions) -> bool:
    """Whether the instructions are in different nodes (the constructor
    calls of the branches of one `if`, not one after another)."""
    nodes = []
    for node in graph.nodes:
        if any(ins in node.get_ins() for ins in instructions):
            nodes.append(node)
    return len(nodes) == len(instructions)


FAILED_METHOD_MARKER = '// ASC: decompile failed'


def failed_method_source(encoded: dex.EncodedMethod, error: Exception) -> str:
    """
    Render a method that could not be decompiled as a block of line comments:
    the failure reason, the method signature and its Dalvik instructions.

    Line comments are used rather than a block comment so a string operand
    containing ``*/`` cannot terminate it early.
    """

    def clean(text) -> str:
        return str(text).replace('\r', '\\r').replace('\n', '\\n')

    reason = clean(error) or '(no message)'
    lines = [
        '',
        '    %s: %s: %s' % (FAILED_METHOD_MARKER, type(error).__name__, reason),
        '    // %s %s->%s%s'
        % (
            encoded.get_access_flags_string(),
            encoded.get_class_name(),
            encoded.get_name(),
            encoded.get_descriptor(),
        ),
    ]
    offset = 0
    try:
        for ins in encoded.get_instructions():
            try:
                operands = ins.get_output(offset)
            except Exception:
                operands = '<operands unavailable>'
            lines.append(
                '    //   %04x: %s %s'
                % (offset // 2, ins.get_name(), clean(operands or ''))
            )
            offset += ins.get_length()
    except Exception as e:
        # The bytecode itself could not be decoded; fall back to the raw code
        # units so the method body is still available to the reader.
        lines.append('    //   <disassembly failed: %s>' % clean(e))
        try:
            raw = bytes(encoded.get_code().get_bc().insn)
        except Exception:
            raw = b''
        for start in range(0, len(raw), 16):
            chunk = raw[start : start + 16]
            units = ' '.join(
                '%02x%02x' % (chunk[i + 1], chunk[i])
                for i in range(0, len(chunk) - 1, 2)
            )
            lines.append('    //   %04x: %s' % (start // 2, units))
    return '\n'.join(line.rstrip() for line in lines) + '\n'


class DvClass:
    """
    This is a wrapper for :class:`~androguard.core.bytecodes.dvm.ClassDefItem` inside the decompiler.

    At first, :py:attr:`methods` contains a list of :class:`~androguard.core.dex.EncodedMethod`,
    which are successively replaced by :class:`DvMethod` in the process of decompilation.

    :param androguard.core.dex.ClassDefItem dvclass: the class item
    :param androguard.core.analysis.analysis.Analysis vma: an Analysis object
    """

    def __init__(
        self, dvclass: dex.ClassDefItem, vma: analysis.Analysis
    ) -> None:
        # (the package and name it is declared under: its other name, if
        # it has been given one)
        name = util.class_alias(dvclass.get_name()) or dvclass.get_name()
        if name.find('/') > 0:
            pckg, name = name.rsplit('/', 1)
        else:
            pckg, name = '', name
        self.package = (
            '.'.join(util.java_name(part) for part in pckg[1:].split('/'))
            if pckg
            else ''
        )
        self.name = name[:-1]

        self.vma = vma
        self.methods = dvclass.get_methods()
        self.fields = dvclass.get_fields()
        self.code = []
        self.inner = False

        access = dvclass.get_access_flags()
        # If interface we remove the class and abstract keywords
        if 0x200 & access:
            prototype = '%s %s'
            if access & 0x400:
                access -= 0x400
        else:
            prototype = '%s class %s'

        self.access = util.get_access_class(access)
        self.prototype = prototype % (' '.join(self.access), self.name)

        self.interfaces = dvclass.get_interfaces()
        self.superclass = dvclass.get_superclassname()
        self.thisclass = dvclass.get_name()

        for meth in self.methods:
            pass

    # process() fills this in; kept at class level because droidasc replaces
    # __init__ with its own faster constructor.
    failures = None

    # Source-level information that only exists in annotations. Whoever builds
    # the DvClass may fill these in; empty means "print the erased form".
    class_signature = None  # raw Signature string of the class
    class_annotations = ()  # Java text of each class annotation
    field_signatures = {}  # field_idx -> raw Signature string
    field_annotations = {}  # field_idx -> [Java text]
    method_signatures = {}  # method_idx -> raw Signature string
    method_throws = {}  # method_idx -> [type descriptor]
    parameter_annotations = {}  # method_idx -> [[Java text]]
    annotation_defaults = {}  # element name -> Java text of its default

    def get_methods(self) -> list[dex.EncodedMethod]:
        return self.methods

    def _declared_names(self) -> dict:
        """
        Names for the methods that cannot be declared under their own.

        Java tells methods apart by name and parameters; the VM also by
        return type. A bridge method (`Object clone()` next to
        `Foo clone()`) or an obfuscator's overload therefore has no valid
        declaration next to its twin. The first of each set keeps the
        name (a real method before a synthetic one), the others get a
        suffix (enums.twin_names). A call of a static one is written with
        the name its method got (writer.visit_invoke); of any other the
        call is not changed: in source it resolves to the one that kept
        the name, as it did in the original program.
        """
        names = getattr(self, '_method_names', None)
        if names is None:
            every = [
                method.method if isinstance(method, DvMethod) else method
                for method in self.methods
            ]
            names = self._method_names = {
                encoded.get_method_idx(): shown
                for encoded, shown in enums.twin_names(every, self.thisclass)
            }
            inst_counts = {}
            for encoded in every:
                if not (encoded.get_access_flags() & 0x8):
                    desc = encoded.get_descriptor()
                    sig = (encoded.get_name(), enums.key(desc[: desc.index(')') + 1]))
                    inst_counts[sig] = inst_counts.get(sig, 0) + 1
            supers = [self.superclass] if self.superclass else []
            supers.extend(self.interfaces or ())
            for encoded in every:
                # (a static method under the name of an inherited one)
                if encoded.get_access_flags() & 0x8:
                    shown = enums.static_name(
                        self.thisclass, encoded.get_name(), encoded.get_descriptor()
                    )
                    if shown:
                        names.setdefault(encoded.get_method_idx(), shown)
                elif supers:
                    desc = encoded.get_descriptor()
                    sig = (encoded.get_name(), enums.key(desc[: desc.index(')') + 1]))
                    if inst_counts.get(sig) == 1:
                        shown = enums.inherited_instance_twin_name(
                            self.thisclass, encoded.get_name(), desc
                        )
                        if shown:
                            names[encoded.get_method_idx()] = shown
        return names

    def _reconcile_generic_supers(self, generic_supers):
        known = util.constructions
        if known is None or not hasattr(known, 'apk_signatures'):
            return generic_supers
        generic_supers = dict(generic_supers) if generic_supers else {}
        declared = [self.superclass] + list(self.interfaces)
        declared_supers = [d for d in declared if d and d != 'Ljava/lang/Object;']

        has_generic_super = any('<' in s for s in generic_supers.values())

        # 1. Arity and formal upper-bound check against APK generic supertypes
        super_targs = (
            parse_class_super_type_args(self.class_signature, declared=declared)
            if has_generic_super and self.class_signature
            else {}
        )
        own_formals = (
            dict(parse_formal_bounds(self.class_signature) or ())
            if has_generic_super and self.class_signature
            else {}
        )
        def arg_drops_parameterized_bound(arg_desc, bound_desc):
            """True when concrete type argument `arg_desc` will itself drop the
            parameterization of `bound_desc` in step 3 due to a lone erased
            ACC_BRIDGE method clashing with a generic method on `bound_desc`
            (e.g. R8-mangled Wire `Builder` whose `build(): M` was renamed and
            only bridge `build(): Message` remains), violating JLS 4.5 bounds."""
            if not arg_desc or arg_desc == self.thisclass or not hasattr(known, '_declared_instance_methods'):
                return False
            decl_arg = known._declared_instance_methods(arg_desc)
            if not decl_arg:
                return False
            nonbridge_na = {
                (mn, len(mp))
                for mn, mp, _, is_br in decl_arg
                if not is_br
            }
            arg_sig = known.apk_signatures(arg_desc)
            arg_msigs = arg_sig[1] if arg_sig else {}
            lone_bridges = [
                (mn, mp, mr)
                for mn, mp, mr, is_br in decl_arg
                if is_br
                and (mn, len(mp)) not in nonbridge_na
                and (mn, mp, mr) not in arg_msigs
            ]
            if not lone_bridges:
                return False
            # Walk bound_desc and its supertypes to see if any declares one of those
            # lone-bridge methods as generic (exact match with step 3 below).
            seen_b = set()
            todo_b = [bound_desc]
            while todo_b and len(seen_b) < 32:
                cur_b = todo_b.pop()
                if not cur_b or cur_b == 'Ljava/lang/Object;' or cur_b in seen_b:
                    continue
                seen_b.add(cur_b)
                b_sig = known.apk_signatures(cur_b)
                b_decl = known._declared_instance_methods(cur_b) or ()
                if b_sig and b_sig[1]:
                    b_nonbr = {(mn, mp, mr) for mn, mp, mr, is_br in b_decl if not is_br}
                    for lb in lone_bridges:
                        if lb in b_nonbr and lb in b_sig[1]:
                            return True
                todo_b.extend(known.above(cur_b) or ())
            return False

        for sup_desc in list(generic_supers):
            if '<' not in generic_supers[sup_desc]:
                continue
            apk_sig = known.apk_signatures(sup_desc)
            if not apk_sig or not apk_sig[0]:
                continue
            sup_formals = parse_formal_bounds(apk_sig[0])
            sup_param_bounds = parse_formal_bounds(apk_sig[0], only_parameterized=True)
            targs = super_targs.get(sup_desc)
            if sup_formals is None or targs is None:
                continue
            if len(targs) != len(sup_formals):
                del generic_supers[sup_desc]
                continue
            bad_bound = False
            for idx_f, ((arg_kind, arg_info), (_, f_bounds)) in enumerate(zip(targs, sup_formals)):
                if not f_bounds:
                    continue
                if arg_kind == 'concrete':
                    dims, base = arg_info
                    arg_desc = ('[' * dims + base) if base else None
                    if arg_desc and any(known.is_a(arg_desc, fb) is False for fb in f_bounds):
                        bad_bound = True
                        break
                    pf_bounds = sup_param_bounds[idx_f][1] if (sup_param_bounds and idx_f < len(sup_param_bounds)) else ()
                    if arg_desc and dims == 0 and pf_bounds and any(
                        arg_drops_parameterized_bound(arg_desc, pfb) for pfb in pf_bounds
                    ):
                        bad_bound = True
                        break
                elif arg_kind == 'tvar':
                    tv_name, (dims, base) = arg_info
                    if dims == 0:
                        tv_bounds = own_formals.get(tv_name) or ((base,) if base else ('Ljava/lang/Object;',))
                        if any(all(known.is_a(tb, fb) is False for tb in tv_bounds) for fb in f_bounds):
                            bad_bound = True
                            break
            if bad_bound:
                del generic_supers[sup_desc]

        # 2. JLS §4.8 / §8.1.5: raw generic supertype + parameterized supertype sharing a generic ancestor
        def ancestors_and_mentions(root_descs):
            seen_a, mentions = set(), set()
            todo = list(root_descs)
            while todo and len(seen_a) < 128:
                cur = todo.pop()
                if not cur or cur == 'Ljava/lang/Object;' or cur in seen_a:
                    continue
                seen_a.add(cur)
                csig = (known.apk_signatures(cur) or (None, {}))[0]
                if csig:
                    p_idx = csig.find('<')
                    # Collect any `Lpkg/Cls<` parameterized supertype mentions
                    scan = 0
                    while True:
                        l_pos = csig.find('L', scan)
                        if l_pos < 0:
                            break
                        end_p = l_pos + 1
                        while end_p < len(csig) and csig[end_p] not in '<;.':
                            end_p += 1
                        if end_p < len(csig) and csig[end_p] == '<':
                            mentions.add(csig[l_pos : end_p + 1])
                        scan = end_p + 1
                    _ = p_idx
                todo.extend(known.above(cur) or ())
            return seen_a, mentions

        if any('<' in s for s in generic_supers.values()):
            raw_generic_supers = []
            for d in declared_supers:
                if '<' not in generic_supers.get(d, ''):
                    d_sig = known.apk_signatures(d)
                    if d_sig and d_sig[0] and d_sig[0].startswith('<'):
                        raw_generic_supers.append(d)
            if raw_generic_supers:
                raw_ancs, raw_mentions = ancestors_and_mentions(raw_generic_supers)
                for sup_desc in list(generic_supers):
                    if '<' not in generic_supers[sup_desc]:
                        continue
                    sup_ancs, sup_mentions = ancestors_and_mentions([sup_desc])
                    all_mentions = raw_mentions | sup_mentions
                    for anc in raw_ancs & sup_ancs:
                        anc_sig = known.apk_signatures(anc)
                        if (anc_sig and anc_sig[0] and anc_sig[0].startswith('<')) or ((anc[:-1] + '<') in all_mentions):
                            del generic_supers[sup_desc]
                            break

        if not any('<' in s for s in generic_supers.values()):
            self._synthesize_matching_raw_interfaces(generic_supers, declared_supers, super_targs)
            return generic_supers

        # 3. Unsuppressed erased ACC_BRIDGE or @Signature-stripped method clashing with a parameterized supertype
        renames = getattr(self, '_method_names', None)
        every = [m.method if isinstance(m, DvMethod) else m for m in self.methods]
        renamed_objs = {id(m) for m, _ in enums.twin_names(every, self.thisclass)} if renames is None else None
        decl_names = self._declared_names()

        erased_cands = []
        nonbridge_name_arity = defaultdict(int)
        for encoded in every:
            fl = encoded.get_access_flags()
            if fl & 0x4A:
                continue
            d_tmp = encoded.get_descriptor()
            nonbridge_name_arity[
                (util.method_alias(self.thisclass, encoded.get_name(), d_tmp), len(util.get_params_type(d_tmp)))
            ] += 1

        for encoded in every:
            flags = encoded.get_access_flags()
            if flags & 0x8:
                continue
            if self.method_signatures.get(encoded.get_method_idx()):
                continue
            is_br_cand = bool(flags & 0x40)
            if not is_br_cand:
                if (flags & 0x2) or encoded.get_name() in ('<init>', '<clinit>'):
                    continue
            desc = encoded.get_descriptor()
            if enums.instance_twin_name(self.thisclass, encoded.get_name(), desc) is not None:
                continue
            if decl_names.get(encoded.get_method_idx()) is not None:
                continue
            if (encoded.get_method_idx() in renames) if renames is not None else (id(encoded) in renamed_objs):
                continue
            shown_name = util.method_alias(self.thisclass, encoded.get_name(), desc)
            enc_ret = enums.key(desc).rsplit(')', 1)[1]
            count = len(util.get_params_type(desc))
            if is_br_cand:
                has_twin = False
                for twin in every:
                    if twin is encoded or (twin.get_access_flags() & 0x48):
                        continue
                    if (twin.get_method_idx() in renames) if renames is not None else (id(twin) in renamed_objs):
                        continue
                    if decl_names.get(twin.get_method_idx()) is not None:
                        continue
                    twin_desc = twin.get_descriptor()
                    if util.method_alias(self.thisclass, twin.get_name(), twin_desc) != shown_name:
                        continue
                    if len(util.get_params_type(twin_desc)) != count:
                        continue
                    if enums._incompatible_return(known, enums.key(twin_desc).rsplit(')', 1)[1], enc_ret):
                        continue
                    if (flags & 0x400) or self._calls(encoded, twin):
                        has_twin = True
                        break
                if not has_twin and not self._bridge_to_above(encoded):
                    erased_cands.append((encoded.get_name(), tuple(enums._parameter_types(desc)), enc_ret, True))
            else:
                if nonbridge_name_arity[(shown_name, count)] == 1:
                    erased_cands.append((encoded.get_name(), tuple(enums._parameter_types(desc)), enc_ret, False))

        if erased_cands and hasattr(known, '_declared_instance_methods'):
            for sup_desc in list(generic_supers):
                if '<' not in generic_supers[sup_desc]:
                    continue
                targs = super_targs.get(sup_desc) or ()
                if targs and all(
                    ak == 'concrete' and ainf == (0, 'Ljava/lang/Object;') for ak, ainf in targs
                ):
                    continue
                last_targ_is_obj = bool(
                    targs and targs[-1][0] == 'concrete' and targs[-1][1] == (0, 'Ljava/lang/Object;')
                )
                sup_ancs, _ = ancestors_and_mentions([sup_desc])
                drop_sup = False
                for anc in sup_ancs:
                    decl_m = known._declared_instance_methods(anc)
                    if not decl_m:
                        continue
                    apk_sig = known.apk_signatures(anc)
                    for e_name, e_params, e_ret, is_br_cand in erased_cands:
                        for mn, mp, mr, is_br in decl_m:
                            if is_br or mn != e_name or mp != e_params:
                                continue
                            if is_br_cand:
                                if apk_sig is not None:
                                    if (mn, mp, mr) in apk_sig[1]:
                                        drop_sup = True
                                        break
                                elif 'Ljava/lang/Object;' in mp or mr.lstrip('[') == 'Ljava/lang/Object;':
                                    drop_sup = True
                                    break
                            else:
                                if apk_sig is not None:
                                    msig = apk_sig[1].get((mn, mp, mr))
                                    if msig:
                                        anc_tvs, _ = _prescan_formal_type_params(apk_sig[0] or '', 0)
                                        m_tvs, m_pos = _prescan_formal_type_params(msig, 0)
                                        cls_tvs = [tv for tv in anc_tvs if tv not in m_tvs]
                                        close_p = msig.find(')', m_pos)
                                        if cls_tvs and close_p >= 0:
                                            p_part = msig[m_pos + 1 : close_p]
                                            r_part = msig[close_p + 1 :].split('^', 1)[0]
                                            if any(('T%s;' % tv) in p_part for tv in cls_tvs):
                                                drop_sup = True
                                                break
                                            if (
                                                e_ret == mr
                                                and not last_targ_is_obj
                                                and any(r_part.lstrip('[') == ('T%s;' % tv) for tv in cls_tvs)
                                            ):
                                                drop_sup = True
                                                break
                                else:
                                    if (
                                        'Ljava/lang/Object;' in mp
                                        and mn not in _NON_GENERIC_PLATFORM_OBJECT_PARAM_METHODS
                                    ):
                                        drop_sup = True
                                        break
                                    if (
                                        e_ret == mr
                                        and mr.lstrip('[') == 'Ljava/lang/Object;'
                                        and (mn, mp) not in (('clone', ()), ('toArray', ()))
                                        and not last_targ_is_obj
                                    ):
                                        drop_sup = True
                                        break
                        if drop_sup:
                            break
                    if drop_sup:
                        break
                if drop_sup:
                    del generic_supers[sup_desc]

        self._synthesize_matching_raw_interfaces(generic_supers, declared_supers, super_targs)
        return generic_supers

    def _synthesize_matching_raw_interfaces(self, generic_supers, declared_supers, super_targs):
        """JLS §8.1.5: if a class inherits a parameterized ancestor interface
        `A<Object>` via one supertype (e.g. Kotlin `SuspendLambda` -> `Function<Object>`)
        and also implements a `@Signature`-stripped raw generic interface `I` (e.g.
        `Function2<P1, P2, R> extends Function<R>`), synthesize `I<Object, ...>` when
        every bound type argument matches `I`'s erased upper bound (identical JVM
        erasure, zero override/bridge change)."""
        if len(declared_supers) < 2 or not self.interfaces:
            return
        known = util.constructions
        if known is None or not hasattr(known, 'apk_signatures'):
            return

        def _formal_prefix_has_nested_generics(csig):
            if not csig or not csig.startswith('<'):
                return False
            depth = 0
            for idx, ch in enumerate(csig):
                if ch == '<':
                    depth += 1
                    if idx > 0 and depth >= 2:
                        return True
                elif ch == '>':
                    depth -= 1
                    if depth == 0:
                        return False
            return True

        raw_itfs = []
        for itf in self.interfaces:
            if '<' in generic_supers.get(itf, ''):
                continue
            isig = known.apk_signatures(itf)
            if isig and isig[0] and isig[0].startswith('<') and not _formal_prefix_has_nested_generics(isig[0]):
                raw_itfs.append((itf, isig[0]))
        if not raw_itfs:
            return

        # Collect parameterized ancestor interfaces inherited via each declared supertype.
        inherited_param = {}  # anc_desc -> {root_sup: (concrete_desc, ...)}
        for root_sup in declared_supers:
            root_env = {}
            if '<' in generic_supers.get(root_sup, ''):
                targs = super_targs.get(root_sup)
                rsig = known.apk_signatures(root_sup)
                rformals = parse_formal_bounds(rsig[0]) if (rsig and rsig[0]) else None
                if targs and rformals and len(targs) == len(rformals):
                    for (tv, _), (ak, ai) in zip(rformals, targs):
                        if ak == 'concrete' and ai[1]:
                            root_env[tv] = '[' * ai[0] + ai[1]
            else:
                rsig = known.apk_signatures(root_sup)
                if rsig and rsig[0] and rsig[0].startswith('<'):
                    # Raw use of a generic supertype erases all inherited type args (JLS §4.8).
                    continue
            todo = [(root_sup, root_env)]
            visited = set()
            while todo and len(visited) < 64:
                cur, cur_env = todo.pop(0)
                if not cur or cur == 'Ljava/lang/Object;' or cur in visited:
                    continue
                visited.add(cur)
                csig = (known.apk_signatures(cur) or (None, {}))[0]
                handled_next = set()
                if csig:
                    next_targs = parse_class_super_type_args(csig)
                    for nxt, nargs in next_targs.items():
                        handled_next.add(nxt)
                        if nxt in visited or nxt == 'Ljava/lang/Object;':
                            continue
                        if nargs:
                            resolved = []
                            for ak, ai in nargs:
                                if ak == 'concrete' and ai[1]:
                                    resolved.append('[' * ai[0] + ai[1])
                                elif ak == 'tvar' and ai[0] in cur_env:
                                    resolved.append(cur_env[ai[0]])
                                else:
                                    resolved.append(None)
                            if all(resolved):
                                inherited_param.setdefault(nxt, {})[root_sup] = tuple(resolved)
                            nsig = (known.apk_signatures(nxt) or (None, {}))[0]
                            nformals = parse_formal_bounds(nsig) if nsig else None
                            nenv = {}
                            if nformals and len(nformals) == len(resolved):
                                for (tv, _), rdesc in zip(nformals, resolved):
                                    if rdesc:
                                        nenv[tv] = rdesc
                            todo.append((nxt, nenv))
                        else:
                            nsig = (known.apk_signatures(nxt) or (None, {}))[0]
                            if not (nsig and nsig.startswith('<')):
                                todo.append((nxt, {}))
                for nxt in known.above(cur) or ():
                    if nxt in visited or nxt in handled_next or nxt == 'Ljava/lang/Object;':
                        continue
                    nsig = (known.apk_signatures(nxt) or (None, {}))[0]
                    if not (nsig and nsig.startswith('<')):
                        todo.append((nxt, {}))

        if not inherited_param:
            return

        for itf, isig in raw_itfs:
            i_formals = parse_formal_bounds(isig)
            if not i_formals:
                continue
            erased_bounds = {
                tv: (fb[0] if fb else 'Ljava/lang/Object;')
                for tv, fb in i_formals
            }
            # Walk `itf`'s superinterfaces propagating `itf`'s formal type vars.
            todo = [(itf, {tv: ('tvar', tv) for tv, _ in i_formals})]
            visited = set()
            bindings = {}
            conflict = False
            while todo and len(visited) < 32 and not conflict:
                cur, cur_map = todo.pop(0)
                if cur in visited:
                    continue
                visited.add(cur)
                csig = (known.apk_signatures(cur) or (None, {}))[0]
                if not csig:
                    continue
                for nxt, nargs in parse_class_super_type_args(csig).items():
                    if not nargs:
                        continue
                    mapped = []
                    for ak, ai in nargs:
                        if ak == 'tvar' and ai[0] in cur_map:
                            mapped.append(cur_map[ai[0]])
                        elif ak == 'concrete' and ai[1]:
                            mapped.append(('concrete', '[' * ai[0] + ai[1]))
                        else:
                            mapped.append(('other', None))
                    other_targets = inherited_param.get(nxt)
                    if other_targets:
                        for root_sup, tgt_descs in other_targets.items():
                            if root_sup == itf or len(tgt_descs) != len(mapped):
                                continue
                            for (mk, mv), td in zip(mapped, tgt_descs):
                                if mk == 'tvar':
                                    prev = bindings.get(mv)
                                    if prev is not None and prev != td:
                                        conflict = True
                                        break
                                    bindings[mv] = td
                                elif mk == 'concrete' and mv != td:
                                    conflict = True
                                    break
                            if conflict:
                                break
                    if conflict or nxt in visited:
                        continue
                    nsig = (known.apk_signatures(nxt) or (None, {}))[0]
                    nformals = parse_formal_bounds(nsig) if nsig else None
                    if nformals and len(nformals) == len(mapped):
                        n_map = {
                            tv: mitem
                            for (tv, _), mitem in zip(nformals, mapped)
                            if mitem[0] in ('tvar', 'concrete')
                        }
                        if n_map:
                            todo.append((nxt, n_map))
            if conflict or not bindings:
                continue
            # Only synthesize when every bound argument equals the formal's erased upper bound
            # so method signatures, overrides, and bridges remain 100% unchanged.
            if any(td != erased_bounds.get(tv) for tv, td in bindings.items()):
                continue
            arg_descs = [erased_bounds[tv] for tv, _ in i_formals]
            generic_supers[itf] = '%s<%s>' % (
                util.get_type(itf),
                ', '.join(util.get_type(d) for d in arg_descs),
            )

    def _class_signature_info(self):
        info = getattr(self, '_cached_class_sig_info', None)
        if info is None:
            declared = [self.superclass] + list(self.interfaces)
            parameters, generic_supers, bounds = parse_class_signature_checked(
                self.class_signature, declared=declared
            )
            self._orig_generic_supers = dict(generic_supers)
            generic_supers = self._reconcile_generic_supers(generic_supers)
            info = self._cached_class_sig_info = (parameters, generic_supers, bounds)
        return info

    def _reconcile_method_generic(self, method, generic, raw_param_sigs=None):
        """JLS §8.4.8.1 / §4.8: a subclass method with generic parameters or class type
        variables cannot override a raw supertype method or an APK supertype method whose
        `@Signature` was stripped."""
        if generic is None:
            return None
        m_tparams, m_args, m_ret, m_thrown = generic
        erased_args = [
            util.get_type(p) for p in util.get_params_type(method.get_descriptor())
        ]
        if not m_tparams and (len(m_args) != len(erased_args) or m_args == erased_args):
            return generic
        known = util.constructions
        if known is None or not hasattr(known, 'apk_signatures'):
            return generic
        _, generic_supers, class_bounds = self._class_signature_info()
        used_cls_tvs = set()
        if class_bounds:
            if raw_param_sigs:
                used_cls_tvs = {
                    tv
                    for tv in class_bounds
                    if any(('T%s;' % tv) in (rs or '') for rs in raw_param_sigs)
                }
            else:
                for arg_t in m_args:
                    base_t = arg_t.rstrip('[]')
                    if base_t in class_bounds:
                        used_cls_tvs.add(base_t)

        def _collect_ancs(roots):
            vis = set()
            q = list(roots)
            while q and len(vis) < 128:
                c = q.pop(0)
                if not c or c == 'Ljava/lang/Object;' or c in vis:
                    continue
                vis.add(c)
                q.extend(known.above(c) or ())
            return vis

        declared_supers = [
            d for d in ([self.superclass] + list(self.interfaces)) if d and d != 'Ljava/lang/Object;'
        ]
        param_supers = [d for d in declared_supers if '<' in generic_supers.get(d, '')]
        raw_supers = [d for d in declared_supers if '<' not in generic_supers.get(d, '')]
        param_ancs = _collect_ancs(param_supers) if param_supers else set()
        raw_only_ancs = (_collect_ancs(raw_supers) - param_ancs) if raw_supers else set()
        orig_generic_supers = getattr(self, '_orig_generic_supers', None) or {}
        orig_param_raw_supers = [
            d for d in raw_supers if '<' in orig_generic_supers.get(d, '')
        ]
        orig_param_raw_ancs = (
            (_collect_ancs(orig_param_raw_supers) - param_ancs)
            if orig_param_raw_supers
            else set()
        )

        dex_params = tuple(enums._parameter_types(method.get_descriptor()))
        m_name = method.get_name()
        has_decl_inst = hasattr(known, '_declared_instance_methods')
        has_np_apk = hasattr(known, 'nonprivate_apk_methods')
        seen = {self.thisclass}
        todo = list(known.above(self.thisclass) or ())
        while todo and len(seen) < 128:
            anc = todo.pop(0)
            if not anc or anc == 'Ljava/lang/Object;' or anc in seen:
                continue
            seen.add(anc)
            decl_m = None
            if has_decl_inst:
                decl_m = known._declared_instance_methods(anc)
            elif has_np_apk:
                np_m = known.nonprivate_apk_methods(anc)
                if np_m is not None:
                    decl_m = [(mn, mp, mr, is_br) for mn, mp, mr, is_br, _ in np_m]
            if decl_m:
                apk_sig = known.apk_signatures(anc)
                for mn, mp, mr, is_br in decl_m:
                    if is_br or mn != m_name or mp != dex_params:
                        continue
                    must_erase = False
                    if apk_sig is not None and (mn, mp, mr) not in apk_sig[1]:
                        must_erase = True
                    elif anc in raw_only_ancs:
                        if used_cls_tvs:
                            must_erase = True
                        elif apk_sig is not None and apk_sig[0] and apk_sig[0].startswith('<'):
                            must_erase = True
                        elif apk_sig is None:
                            if anc in orig_param_raw_ancs or anc in _GENERIC_PLATFORM_TYPES:
                                must_erase = True
                            elif (
                                'Ljava/lang/Object;' in mp
                                and mn not in _NON_GENERIC_PLATFORM_OBJECT_PARAM_METHODS
                            ):
                                must_erase = True
                    if must_erase:
                        if m_tparams:
                            return None
                        return ('', erased_args, m_ret, m_thrown)
            todo.extend(known.above(anc) or ())
        return generic

    def _tvar_member_metadata(self):
        cached = getattr(self, '_cached_tvar_meta', None)
        if cached is not None:
            return cached
        _, generic_supers, class_bounds = self._class_signature_info()
        field_generic = {}
        field_raw = {}
        own_m_tvars = {}
        super_raw = {}
        for field in self.fields:
            raw_fsig = self.field_signatures.get(field.get_field_idx())
            if not raw_fsig:
                continue
            f_desc = field.get_descriptor().replace(' ', '')
            if class_bounds and not (field.get_access_flags() & 0x8):
                shown_f = parse_field_signature(raw_fsig, descriptor=f_desc, type_bounds=class_bounds)
                if shown_f is not None:
                    field_generic[(field.get_name(), f_desc)] = shown_f
                    field_raw[(field.get_name(), f_desc)] = raw_fsig
            elif '<' in raw_fsig:
                f_bounds = {} if (field.get_access_flags() & 0x8) else class_bounds
                if parse_field_signature(raw_fsig, descriptor=f_desc, type_bounds=f_bounds) is not None:
                    field_raw[(field.get_name(), f_desc)] = raw_fsig
        if class_bounds:
            for m_item in self.methods:
                enc = m_item.method if isinstance(m_item, DvMethod) else m_item
                if enc.get_access_flags() & 0x8:
                    continue
                raw_msig = self.method_signatures.get(enc.get_method_idx())
                if not raw_msig or raw_msig.startswith('<'):
                    continue
                m_desc = enc.get_descriptor()
                det = parse_method_signature_details(raw_msig, descriptor=m_desc, type_bounds=class_bounds)
                if det is None or not det[1]:
                    continue
                if not (enc.get_access_flags() & 0x2) and enc.get_name() != '<init>':
                    if self._reconcile_method_generic(enc, det[0], raw_param_sigs=det[1]) != det[0]:
                        continue
                tv_list = tuple(
                    rs[1:-1] if (rs and rs.startswith('T') and rs.endswith(';') and rs[1:-1] in class_bounds) else None
                    for rs in det[1]
                )
                if any(tv_list):
                    own_m_tvars[(enc.get_name(), enums.key(m_desc))] = tv_list
        if self.class_signature and any('<' in s for s in generic_supers.values()):
            # Extract raw per-supertype slices from ClassSignature for supertypes kept generic
            from dadguard.decompiler.signature import _Parser, _parse

            declared = [self.superclass] + list(self.interfaces)

            def slice_supers(p):
                p.type_parameters()
                out_s = []
                while not p.at_end():
                    s0 = p.pos
                    _, (_, d_er) = p.class_type_info()
                    out_s.append((d_er, p.text[s0 : p.pos]))
                return out_s

            sliced = _parse(self.class_signature, slice_supers)
            if sliced and len(sliced) == len(declared):
                for exp, (got, raw_s) in zip(declared, sliced):
                    if exp and exp == got and '<' in generic_supers.get(exp, ''):
                        super_raw[exp] = raw_s
        cached = self._cached_tvar_meta = (field_generic, field_raw, own_m_tvars, super_raw)
        return cached

    def _in_scope_debug_collisions(self):
        cached = getattr(self, '_cached_debug_collisions', None)
        if cached is not None:
            return cached
        from dadguard.decompiler import inline

        static_f_names = set()
        f_names = set()
        t_names = set()
        if getattr(self, 'name', None):
            t_names.add(self.name)
        _, _, class_bounds = self._class_signature_info()
        t_names.update(class_bounds.keys())
        for f in self.fields:
            fn = f.get_name()
            if fn:
                sfn = util.field_name(fn, self.thisclass, f.get_descriptor())
                jfn = util.java_name(fn)
                f_names.add(sfn)
                f_names.add(jfn)
                if f.get_access_flags() & 0x8:
                    static_f_names.add(sfn)
                    static_f_names.add(jfn)
        inlined_regs = inline.registry or {}
        for m_desc, (m_cls, _) in (enums.members or {}).items():
            t_names.add(util.member_name(m_desc))
            if getattr(m_cls, 'name', None):
                t_names.add(m_cls.name)
            if m_desc in inlined_regs:
                for mm in getattr(m_cls, 'methods', ()):
                    t_names.update(getattr(mm, '_forbidden_debug_names', ()))
            cur_p = self.thisclass
            while cur_p:
                if cur_p == m_desc:
                    for mf in getattr(m_cls, 'fields', ()):
                        mfn = mf.get_name()
                        if mfn:
                            smfn = util.field_name(mfn, m_desc, mf.get_descriptor())
                            jmfn = util.java_name(mfn)
                            f_names.add(smfn)
                            f_names.add(jmfn)
                            if mf.get_access_flags() & 0x8:
                                static_f_names.add(smfn)
                                static_f_names.add(jmfn)
                    break
                np = util.nested_parent(cur_p)
                cur_p = np[0] if np else None
        known = util.constructions
        if known is not None and util._fields_of is not None:
            seen_a = {self.thisclass}
            q_a = list(known.above(self.thisclass) or ())
            while q_a and len(seen_a) < 64:
                anc = q_a.pop(0)
                if not anc or anc == 'Ljava/lang/Object;' or anc in seen_a:
                    continue
                seen_a.add(anc)
                try:
                    for afn in util._fields_of(anc) or ():
                        f_names.add(util.field_name(afn))
                        f_names.add(util.java_name(afn))
                except Exception:
                    pass
                q_a.extend(known.above(anc) or ())
        cached = self._cached_debug_collisions = (
            frozenset(static_f_names),
            frozenset(f_names),
            frozenset(t_names),
        )
        return cached

    def process_method(self, num: int) -> None:
        method = self.methods[num]
        if not isinstance(method, DvMethod):
            dvmethod = self.methods[num] = DvMethod(self.vma.get_method(method))
            enc_sf_names, enc_f_names, enc_t_names = self._in_scope_debug_collisions()
            dvmethod._enclosing_static_field_names = enc_sf_names
            dvmethod._enclosing_field_names = enc_f_names
            dvmethod._enclosing_type_names = enc_t_names
            dvmethod.in_interface = 'interface' in self.access
            method_idx = method.get_method_idx()
            raw_signature = self.method_signatures.get(method_idx)
            is_static_method = bool(method.get_access_flags() & 0x8)
            method_bounds = {} if is_static_method else self._class_signature_info()[2]
            sig_details = (
                parse_method_signature_details(
                    raw_signature,
                    descriptor=method.get_descriptor(),
                    type_bounds=method_bounds,
                )
                if raw_signature
                else None
            )
            dvmethod.generic = sig_details[0] if sig_details is not None else None
            erased_method_params = False
            if (
                dvmethod.generic is not None
                and not is_static_method
                and not (method.get_access_flags() & 0x2)
                and method.get_name() != '<init>'
            ):
                reconciled = self._reconcile_method_generic(
                    method,
                    dvmethod.generic,
                    raw_param_sigs=sig_details[1] if sig_details is not None else None,
                )
                if reconciled != dvmethod.generic:
                    dvmethod.generic = reconciled
                    erased_method_params = True
                    if reconciled is None:
                        sig_details = None
            dvmethod.in_scope_bounds = sig_details[2] if sig_details is not None else dict(method_bounds)
            dvmethod.raw_param_sigs = (
                sig_details[1] if (sig_details is not None and not erased_method_params) else None
            )
            dvmethod.raw_return_sig = (
                raw_signature.rsplit(')', 1)[1].split('^', 1)[0]
                if (sig_details is not None and raw_signature and ')' in raw_signature)
                else None
            )
            fg, fr, omt, sr = self._tvar_member_metadata()
            dvmethod.own_field_raw_sigs = fr
            if not is_static_method:
                dvmethod.own_field_generic_types = fg
                dvmethod.own_method_param_tvars = omt
                dvmethod.own_super_raw_sigs = sr
            dvmethod.returns_type_var = (
                returns_type_variable(raw_signature)
                if dvmethod.generic
                else False
            )
            # (what the DEX says, and what was worked out where it says
            # nothing: R8 takes the annotation out)
            declared = list(self.method_throws.get(method_idx, ()))
            declared += [
                name
                for name in util.thrown(
                    self.thisclass, method.get_name(), method.get_descriptor()
                )
                if name not in declared
            ]
            dvmethod.throws = [util.get_type(name) for name in declared]
            if dvmethod.generic and dvmethod.generic[3]:
                written_throws = set(dvmethod.generic[3])
                dvmethod.declared_throws = tuple(
                    name for name in declared if util.get_type(name) in written_throws
                )
            else:
                dvmethod.declared_throws = tuple(declared)
            dvmethod.annotation_default = self.annotation_defaults.get(
                method.get_name()
            )
            dvmethod.parameter_annotations = self.parameter_annotations.get(
                method_idx
            )
            dvmethod.declared_name = self._declared_names().get(method_idx)
            # what the parameters are called, where something says so
            # (Kotlin metadata)
            dvmethod.parameter_names = getattr(self, 'parameter_names', {}).get(
                (method.get_name(), method.get_descriptor().replace(' ', ''))
            )
            # (names of the constants, {constructor: its extra parameters})
            dvmethod.enum_info = getattr(self, '_enum_info', None)
            if dvmethod.enum_info and dvmethod.name == '<clinit>':
                dvmethod.enum_fields = self.fields
            dvmethod.enum_values_field = self._enum_values_field()
            dvmethod.expose_enum_values = self._expose_enum_values
            dvmethod.enum_rebuilt = getattr(self, 'enum_values', None) is not None
        else:
            dvmethod = method
        # Do not keep the whole class alive through every method's writer.
        dvmethod.super_bridge = self._super_bridge
        try:
            dvmethod.process()
        finally:
            del dvmethod.super_bridge

    def _bridge_name(self, prefix, index):
        if not hasattr(self, '_bridge_names'):
            self._bridge_names = set(self._declared_names().values())
            self._bridge_names.update(
                util.java_name(self._method_name(i)) for i in range(len(self.methods))
            )
        while prefix + str(index) in self._bridge_names:
            index += 1
        name = prefix + str(index)
        self._bridge_names.add(name)
        return name

    @staticmethod
    def _share_default_body(method, tokens, name):
        """Leave the public signature virtual. Share its body without dispatch.

        Keep both parts in the original METHOD section so a reader retrieving
        just this DEX method still sees the implementation and its references.
        """
        kinds = [t[0] for t in tokens]
        if 'PROTOTYPE_ACCESS' not in kinds or 'METHOD_START' not in kinds:
            return tokens
        start = kinds.index('PROTOTYPE_ACCESS') + 1
        end = kinds.index('METHOD_START') + 1
        header = tokens[start:end]
        args = ', '.join(t[1] for t in header if t[0] == 'NAME_ARG')
        result = '' if method.type == 'V' else 'return '
        wrapper = [
            ('COMMENT', '        // ASC: invoke-super must bypass overrides of this default.\n'),
            ('ASC_DEFAULT', '        %sthis.%s(%s);\n    }\n\n    private ' % (result, name, args)),
        ]
        # Retain generic types, checked exceptions and parameter names. The
        # original prototype is the only DEX declaration in this section.
        private = [
            ('ASC_DEFAULT', name) if t[0] == 'NAME_METHOD_PROTOTYPE' else t
            for t in header if t[0] not in ('ANNOTATION', 'COMMENT_RENAMED')
        ]
        return tokens[:end] + wrapper + private + tokens[end:]

    def _super_bridge(self, call, qualifier, shown):
        """Run invokespecial on the DEX receiver, even when it is not this.

        A private instance method cannot be overridden. Its own this is the
        receiver supplied by the caller, and its super is still lexical.
        """
        key = tuple(call.triple)
        if 'interface' in self.access and key[0] == self.thisclass[1:-1]:
            # Kotlin's static access$...$jd calls a default in this very
            # interface. Neither Parent.super nor a virtual call denotes it.
            defaults = self.__dict__.setdefault('_default_bodies', {})
            if key in defaults:
                return defaults[key]
            for method in self.methods:
                encoded = method.method if isinstance(method, DvMethod) else method
                if encoded.get_triple() != key:
                    continue
                flags = encoded.get_access_flags()
                # Public instance method with an implementation in this DEX.
                if (
                    flags & 0x0001
                    and not flags & (0x0002 | 0x0008 | 0x0100 | 0x0400)
                    and encoded.get_code()
                ):
                    defaults[key] = self._bridge_name('asc_default$', len(defaults))
                    return defaults[key]
                break
        bridges = self.__dict__.setdefault('_super_bridges', {})
        if key in bridges:
            return bridges[key][0]
        name = self._bridge_name('asc_super$', len(bridges))
        args = ['p%d' % i for i in range(len(call.ptype))]
        params = ', '.join('%s %s' % (util.get_type(t), a) for t, a in zip(call.ptype, args))
        target = qualifier or self.superclass
        known = util.constructions
        if hasattr(known, 'declared_throws'):
            thrown = known.declared_throws(target, call.name, call.triple[2])
        else:
            thrown = util.thrown(target, call.name, call.triple[2])
        throws = ' throws ' + ', '.join(map(util.get_type, thrown)) if thrown else ''
        prefix = util.get_type(qualifier) + '.' if qualifier else ''
        result = '' if call.rtype == 'V' else 'return '
        tokens = [
            ('COMMENT', '\n    // ASC: preserve the receiver of invoke-super.\n'),
            ('ASC_SUPER', '    private %s %s(%s)%s\n    {\n        %s%ssuper.' % (
                util.get_type(call.rtype), name, params, throws, result, prefix,
            )),
            ('NAME_METHOD_INVOKE', shown, 'super -> ' + call.name, call.ptype,
             call.rtype, call.var_map[call.base], call),
            ('ASC_SUPER', '(%s);\n    }\n' % ', '.join(args)),
        ]
        bridges[key] = (name, tokens)
        return name

    def process(self, *, enum_initializer_only=False) -> None:
        # A method that cannot be decompiled must stay visible: record why it
        # failed so get_source can emit a marker and its bytecode instead of
        # silently dropping it from the class.
        self.failures = {}
        order = list(range(len(self.methods)))
        self.enum_values = None
        self.enum_names = {}
        self.enum_hook = None
        if 'enum' in self.access and self.superclass == 'Ljava/lang/Enum;':
            # the static initialiser first: whether it has the shape of an
            # enum decides how the constructors are written
            encoded = [
                method.method if isinstance(method, DvMethod) else method
                for method in self.methods
            ]
            constructors = enums.constructor_extras(encoded, self.thisclass)
            if constructors is not None:
                # every constructor a constant may go through: the enum's
                # and those of the member classes extending it
                methods = {}
                for owner, methods_of in [(self.thisclass, encoded)] + [
                    (
                        descriptor,
                        [
                            m.method if isinstance(m, DvMethod) else m
                            for m in member[0].methods
                        ],
                    )
                    for descriptor, member in enums.members.items()
                    if member[0].superclass == self.thisclass
                ]:
                    for method in methods_of:
                        if method.get_name() == '<init>':
                            methods[owner, enums.key(method.get_descriptor())] = method
                self._enum_info = (self._enum_constants(), constructors, methods)
            order.sort(key=lambda i: self._method_name(i) != '<clinit>')
        if enum_initializer_only:
            order = [i for i in order if self._method_name(i) == '<clinit>']
        for i in order:
            method = self.methods[i]
            encoded = method.method if isinstance(method, DvMethod) else method
            try:
                self.process_method(i)
            except Exception as e:
                self.failures[i] = (encoded, e)
            if encoded.get_name() == '<clinit>' and self.enum_values is None:
                processed = self.methods[i]
                if getattr(processed, 'enum_plan', None):
                    self.enum_values = getattr(processed, 'enum_values', {})
                    self.enum_bodies = processed.enum_plan.bodies
                    self.enum_order = processed.enum_plan.order
                    self.enum_names = processed.enum_plan.runtime_names
                    if processed.enum_plan.before_constants is not None:
                        self.enum_hook = (self._bridge_name('asc_beforeEnum', 0),
                                          processed.enum_plan.before_tokens)

    def _method_name(self, index):
        method = self.methods[index]
        return (method.method if isinstance(method, DvMethod) else method).get_name()

    def get_source(self) -> str:
        # The plain text is the token stream flattened, so the CLI and the
        # GUI (which reads the tokens) can never show different code.
        parts = []
        _flatten_tokens(self.get_source_ext(), parts)
        return ''.join(parts)

    def _class_header(self):
        """
        Java declaration parts for this class: (notes, modifiers, keyword,
        superclass descriptor or None, interface descriptors, relation word).

        DEX has one flag set for every kind of type; Java spells them as
        different declarations with different implied modifiers.
        """
        access = list(self.access)
        superclass = self.superclass
        interfaces = list(self.interfaces)
        notes = ['synthetic'] if 'synthetic' in access else []
        relation = ' implements '
        if 'annotation' in access:
            keyword = '@interface'
            drop = {'interface', 'abstract', 'annotation', 'synthetic'}
            interfaces = [
                name
                for name in interfaces
                if name != 'Ljava/lang/annotation/Annotation;'
            ]
        elif 'interface' in access:
            keyword = 'interface'
            drop = {'interface', 'abstract', 'synthetic'}
            relation = ' extends '
        elif 'enum' in access and superclass == 'Ljava/lang/Enum;':
            keyword = 'enum'
            drop = {'enum', 'final', 'abstract', 'synthetic'}
            superclass = None
        elif self._record() is not None:
            keyword = 'record'
            drop = {'final', 'synthetic'}
            superclass = None
        else:
            # includes the anonymous bodies of enum constants, which carry
            # the enum flag but extend their enum rather than java.lang.Enum
            keyword = 'class'
            drop = {'enum', 'synthetic'}
            if 'enum' in access:
                notes.append('enum')
        if superclass == 'Ljava/lang/Object;':
            superclass = None
        modifiers = [name for name in access if name not in drop]
        return notes, modifiers, keyword, superclass, interfaces, relation

    def _enum_values_field(self) -> str:
        """
        The name of the field with the array of all constants: `$VALUES`,
        or whatever an obfuscator made of it, which is then the one static
        synthetic field that is an array of the enum itself.
        """
        found = getattr(self, '_values_field', None)
        if found is None:
            wanted = '[' + self.thisclass
            names = [
                field.get_name()
                for field in self.fields
                if field.get_descriptor() == wanted
                and field.get_access_flags() & 0x1008 == 0x1008
            ]
            found = enums.VALUES_FIELD
            if enums.VALUES_FIELD not in names and len(names) == 1:
                found = names[0]
            self._values_field = found
            # A public, protected or package-visible array remains addressable
            # from other classes, including after R8 renamed the field.
            self._expose_enum_values = any(
                field.get_name() == found and field.get_descriptor() == wanted
                and field.get_access_flags() & 0x100a == 0x1008
                for field in self.fields
            )
            if 'enum' in self.access and not self._expose_enum_values:
                # Keep reads in an instrumented values() tied to the DEX
                # array rather than to a second implicit Java copy.
                self._expose_enum_values = bool(
                    enums.static_name(self.thisclass, 'values', '()' + wanted)
                )
        return found

    def _enum_hook(self):
        """Evaluate a leading DEX call before the first enum constructor."""
        name, call = self.enum_hook
        return [
            ('COMMENT', '\n    // ASC: run the original initializer hook before any constant is visible.\n'),
            ('ASC_ENUM', '    private static int %s()\n    {\n        try {\n            ' % name),
            *call,
            ('ASC_ENUM', ';\n            return 0;\n        } catch (%s asc_t) {\n'
             '            throw asc_rethrow(asc_t);\n        }\n    }\n' %
             util.get_type('Ljava/lang/Throwable;')),
            ('COMMENT', '\n    // ASC: accept the hook result and delegate to the DEX constructor.\n'),
            ('ASC_ENUM', '    private %s(int asc_unused) { this(); }\n' %
             util.member_name(self.thisclass)),
        ]

    def _enum_constants(self) -> list[str]:
        """
        Names of this enum's constants in declaration (ordinal) order.

        The field table is sorted by name, so the order is taken from
        <clinit>, which creates and stores the constants one after another.
        """
        names = [
            field.get_name()
            for field in self.fields
            if field.get_access_flags() & 0x4000
        ]
        ordered = []
        try:
            for method in self.methods:
                encoded = method.method if isinstance(method, DvMethod) else method
                if encoded.get_name() != '<clinit>':
                    continue
                for ins in encoded.get_instructions():
                    if ins.get_op_value() != 0x69:  # sput-object
                        continue
                    cls, _type, name = ins.cm.get_field(ins.BBBB)
                    if cls == self.thisclass and name in names and name not in ordered:
                        ordered.append(name)
        except Exception:
            pass
        return ordered + [name for name in names if name not in ordered]

    def get_source_ext(self) -> list[tuple[str, list]]:
        source = []
        if not self.inner:
            if self.package:
                source.append(
                    (
                        'PACKAGE',
                        [
                            ('PACKAGE_START', 'package '),
                            ('NAME_PACKAGE', '%s' % self.package),
                            ('PACKAGE_END', ';\n'),
                        ],
                    )
                )
            elif util.unnamed_pkg_relocated():
                orig_name = (
                    self.thisclass[1:-1]
                    if self.thisclass.startswith('L') and self.thisclass.endswith(';')
                    else self.name
                )
                source.append(
                    (
                        'PACKAGE',
                        [
                            ('PACKAGE_START', 'package '),
                            ('NAME_PACKAGE', util.UNNAMED_PKG_QUALIFIER),
                            ('PACKAGE_END', ';'),
                            (
                                'COMMENT',
                                ' // ASC: synthetic package for default-package DEX class %s\n'
                                % orig_name,
                            ),
                        ],
                    )
                )
        notes, modifiers, keyword, superclass, interfaces, relation = (
            self._class_header()
        )
        # generic forms of the type parameters, superclass and interfaces
        type_parameters, generic_supers, class_bounds = self._class_signature_info()

        list_proto = []
        for annotation in self.class_annotations:
            if annotation in (
                '@FunctionalInterface',
                '@java.lang.FunctionalInterface',
            ) and not self._is_valid_functional_interface():
                list_proto.append(('COMMENT', '/* %s */\n' % annotation))
            elif (
                annotation.startswith(('@JvmName(', '@kotlin.jvm.JvmName('))
                or annotation in ('@JvmName', '@kotlin.jvm.JvmName')
            ):
                list_proto.append(
                    ('COMMENT', '/* ASC: Kotlin @file:JvmName is not a Java TYPE annotation: %s */\n' % annotation)
                )
            else:
                list_proto.append(('ANNOTATION', '%s\n' % annotation))
        if notes:
            list_proto.append(('COMMENT', '/* %s */ ' % ' '.join(notes)))
        if (
            util.nested_parent(self.thisclass) is not None
            and keyword == 'class'
            and 'static' not in modifiers
        ):
            # Always static: the reference to the outer object is the
            # explicit this$0 field and constructor parameter the compiler
            # made of it, not Java's implicit one.
            modifiers = modifiers + ['static']
        list_proto.append(
            ('PROTOTYPE_ACCESS', ' '.join(modifiers + [keyword]) + ' ')
        )
        nested = util.nested_parent(self.thisclass)
        if nested is not None:
            # written inside its outer class under its simple name; the
            # token keeps the descriptor for navigation
            list_proto.append(
                (
                    'NAME_PROTOTYPE',
                    util.member_name(self.thisclass),
                    self.package,
                    self.thisclass,
                )
            )
        else:
            list_proto.append(
                ('NAME_PROTOTYPE', '%s' % util.member_name(self.thisclass), self.package)
            )
        if type_parameters:
            list_proto.append(('TYPE_PARAMETERS', type_parameters))
        record = self._record() if keyword == 'record' else None
        if record is not None:
            list_proto.append(
                (
                    'RECORD_COMPONENTS',
                    '(%s)'
                    % ', '.join(
                        '%s %s' % (shown, util.field_name(name))
                        for shown, name in record[0]
                    ),
                )
            )
            # the helper class D8 generates for equals/hashCode/toString
            for descriptor in enums.members:
                parent = util.nested_parent(descriptor)
                if (
                    parent is not None
                    and parent[0] == self.thisclass
                    and 'SyntheticRecord' in parent[1]
                ):
                    inline.used.add(descriptor)
        if superclass is not None:
            raw = superclass[1:-1].replace('/', '.')
            list_proto.append(('EXTEND', ' extends '))
            shown = generic_supers.get(superclass) or util.get_type(superclass)
            list_proto.append(('NAME_SUPERCLASS', shown, raw))

        if len(interfaces) > 0:
            list_proto.append(('IMPLEMENTS', relation))
            for i, interface in enumerate(interfaces):
                if i != 0:
                    list_proto.append(('COMMA', ', '))
                raw = interface[1:-1].replace('/', '.')
                shown = generic_supers.get(interface) or util.get_type(interface)
                list_proto.append(('NAME_INTERFACE', shown, raw))
        list_proto.append(('PROTOTYPE_END', ' {\n'))
        source.append(("PROTOTYPE", list_proto))

        enum_constants = self._enum_constants() if keyword == 'enum' else []
        # constant -> its constructor arguments, when the enum was rebuilt
        rebuilt = getattr(self, 'enum_values', None)
        is_rebuilt = keyword == 'enum' and rebuilt is not None
        rebuilt = rebuilt or {}
        if is_rebuilt and getattr(self, 'enum_order', None):
            # (with the constants that have no field: enums.plan)
            enum_constants = list(self.enum_order)
        if keyword == 'enum':
            # An enum body starts with its constants. They are the static
            # fields flagged ACC_ENUM; <clinit> below shows how each is built.
            bodies = getattr(self, 'enum_bodies', None) if is_rebuilt else None
            def constant(name):
                # (the token says which field it is: names.py)
                runtime = self.enum_names.get(name)
                if runtime is None:
                    found = [('ENUM_CONSTANT', util.field_name(name, self.thisclass, self.thisclass), self.thisclass, name)]
                else:
                    found = [('ASC_ENUM_NAME', runtime)]
                if self.enum_hook and name == enum_constants[0]:
                    found.append(('ENUM_ARGUMENTS', '(%s())' % self.enum_hook[0]))
                elif rebuilt.get(name):
                    found.append(('ENUM_ARGUMENTS', '(%s)' % rebuilt[name]))
                return found

            if not bodies:
                tokens = [('FIELD_INDENT', '    ')]
                for position, name in enumerate(enum_constants):
                    if position:
                        tokens.append(('ENUM_SEPARATOR', ', '))
                    tokens.extend(constant(name))
                tokens.append(('FIELD_END', ';\n'))
            else:
                # a constant with a body: the member class extending the
                # enum, without its constructors, in braces after it
                tokens = []
                for position, name in enumerate(enum_constants):
                    last = position == len(enum_constants) - 1
                    tokens.append(('FIELD_INDENT', '    '))
                    tokens.extend(constant(name))
                    body = bodies.get(name)
                    if body is not None:
                        inline.used.add(body)
                        tokens.append(('ENUM_BODY_START', ' {\n'))
                        tokens.append(
                            (
                                'ENUM_BODY',
                                util.indent_tokens(
                                    enums.body_tokens(body), '    ', [True]
                                ),
                            )
                        )
                        tokens.append(('ENUM_BODY_END', '    }'))
                    tokens.append(('FIELD_END', ';\n' if last else ',\n'))
            source.append(('FIELD', tokens))
        for field in self.fields:
            if field.get_name() in enum_constants and (
                field.get_access_flags() & 0x4000
            ):
                runtime = self.enum_names.get(field.get_name())
                shown = util.field_name(field.get_name(), self.thisclass, field.get_descriptor())
                if runtime and runtime != shown:
                    source.append(('FIELD', [
                        ('COMMENT', '    // ASC: DEX field for the constant named %s.\n' % runtime),
                        ('FIELD_ACCESS', '    public static final '),
                        ('FIELD_TYPE', util.get_type(self.thisclass), self.thisclass),
                        ('SPACE', ' '),
                        ('NAME_FIELD', shown, util.get_type(self.thisclass), field),
                        ('FIELD_VALUE', ' = ' + runtime),
                        ('FIELD_END', ';\n'),
                    ]))
                continue
            if (
                is_rebuilt and field.get_name() == self._enum_values_field()
                and not self._expose_enum_values
            ):
                continue
            if record is not None and not field.get_access_flags() & 0x8:
                continue  # a component
            access = util.get_access_field(field.get_access_flags())
            # not Java modifiers: keep them visible as a comment
            notes = [name for name in access if name in ('synthetic', 'enum')]
            final_omitted = False
            if 'final' in access and (
                field.get_name() in self._reassigned()
                # (or Java could not tell that it is assigned once)
                or (record is None and field.get_name() in self._final_doubts()[0])
            ):
                # final to the VM, but R8 moved its initialisation out of
                # the constructor, where Java does not allow it
                notes.append('final')
                final_omitted = True
            access = [name for name in access if name not in notes]
            descriptor = field.get_descriptor()
            raw_signature = self.field_signatures.get(field.get_field_idx())
            field_bounds = {} if 'static' in access else class_bounds
            f_type = (
                parse_field_signature(
                    raw_signature,
                    descriptor=descriptor,
                    type_bounds=field_bounds,
                )
                if raw_signature
                else None
            ) or util.get_type(descriptor)
            raw_name = field.get_name()
            name = util.field_name(raw_name, self.thisclass, descriptor)
            overload_disambiguated = (
                name != util._base_field_name(raw_name, self.thisclass)
            )
            if name != raw_name and not overload_disambiguated:
                notes.append(raw_name)
            tokens = []
            for annotation in self.field_annotations.get(
                field.get_field_idx(), ()
            ):
                tokens.append(('ANNOTATION', '    %s\n' % annotation))
            tokens.append(('FIELD_INDENT', '    '))
            if final_omitted:
                tokens.append(
                    (
                        'COMMENT',
                        '// ASC: DEX ACC_FINAL omitted for javac definite-assignment\n',
                    )
                )
                tokens.append(('FIELD_INDENT', '    '))
            if overload_disambiguated:
                tokens.append(
                    (
                        'COMMENT',
                        '// ASC: overloaded DEX field %s:%s\n'
                        % (raw_name, descriptor.replace(' ', '')),
                    )
                )
                tokens.append(('FIELD_INDENT', '    '))
            if notes:
                tokens.append(('COMMENT', '/* %s */ ' % ' '.join(notes)))
            if access:
                tokens.append(('FIELD_ACCESS', '%s ' % ' '.join(access)))
            tokens.append(('FIELD_TYPE', '%s' % f_type, descriptor))
            tokens.append(('SPACE', ' '))
            tokens.append(('NAME_FIELD', '%s' % name, f_type, field))
            value = field_initializer(field)
            if (
                value is not None
                and ('final' in access or 'interface' in self.access)
                and _is_default_field_init(field)
                and field.get_name() not in self._final_doubts()[1]
            ):
                value = None
            if value is not None:
                tokens.append(('FIELD_VALUE', ' = %s' % value))
            tokens.append(('FIELD_END', ';\n'))
            source.append(('FIELD', tokens))

        failures = self.failures or {}
        defaults = getattr(self, '_default_bodies', None)
        for idx, method in enumerate(self.methods):
            if idx in failures:
                source.append(
                    (
                        "METHOD",
                        [('COMMENT', failed_method_source(*failures[idx]))],
                    )
                )
            elif isinstance(method, DvMethod):
                if is_rebuilt and self._enum_generated(method):
                    continue
                if is_rebuilt and self._marked_by_body(method):
                    continue
                if self._bridge_forwarder(method):
                    continue
                if record is not None and self._record_generated(method):
                    continue
                tokens = method.get_source_ext()
                if defaults and method.triple in defaults:
                    tokens = self._share_default_body(method, tokens, defaults[method.triple])
                source.append(("METHOD", tokens))
        if 'interface' in self.access:
            source = self._interface_initialiser(source)
        source = self._default_values(source)
        if 'interface' in self.access:
            pass
        else:
            source.extend(self._missing_constructors(is_rebuilt))
            source.extend(self._unimplemented())
        if is_rebuilt and self.enum_hook:
            source.append(('ASC_HELPER', self._enum_hook()))
        for _, tokens in getattr(self, '_super_bridges', {}).values():
            source.append(('ASC_HELPER', tokens))
        source.append(("CLASS_END", [('CLASS_END', '}\n')]))
        return source

    def _missing_constructors(self, is_enum):
        """
        Constructors the optimiser took away: R8 does that where one only
        called the superclass's, and has objects of the class made by
        `new C; Super.<init>(...)`. Written down, `new C(...)` needs a
        constructor C does not have (and a subclass of C one to call).
        Each is written as one that passes its arguments on: not in the
        DEX, and said so. Which ones: for a class left without any, those
        of the nearest superclass in the DEX that has some; and for every
        class those the program is seen to run on its objects.
        """
        if is_enum or 'enum' in self.access or 'annotation' in self.access:
            return []
        own = {
            enums.key((m.method if isinstance(m, DvMethod) else m).get_descriptor())
            for m in self.methods
            if (m.method if isinstance(m, DvMethod) else m).get_name() == '<init>'
        }
        name = util.member_name(self.thisclass)
        sections, written = [], set()

        def forward(descriptor, access, above):
            types = util.get_params_type(descriptor)
            parameters = ', '.join(
                '%s p%d' % (util.get_type(_type), number)
                for number, _type in enumerate(types, 1)
            )
            arguments = ', '.join('p%d' % number for number in range(1, len(types) + 1))
            # (it throws what the one it calls does)
            thrown = list(util.thrown(above, '<init>', descriptor))
            if not thrown and util.constructions is not None:
                known = util.constructions.platform.thrown(above) or {}
                thrown = list(known.get(
                    ('<init>', tuple(enums._parameter_types(descriptor))), ()
                ))
            throws = (
                ' throws %s' % ', '.join(util.get_type(one) for one in thrown)
                if thrown else ''
            )
            text = (
                '\n    /* not in the DEX: the class has no such constructor, '
                'objects of it are made by that of %s */\n'
                '    %s%s(%s)%s\n    {\n        super(%s);\n    }\n'
                % (util.get_type(above), access, name, parameters, throws, arguments)
            )
            written.add(enums.key(descriptor))
            sections.append(('METHOD', [('ASC_CONSTRUCTOR', text)]))

        found = util.constructions
        raw_wanted = found.missing(self.thisclass) if found is not None else ()
        if not own:
            for descriptor, flags, above in self._constructors_above(
                allow_platform=not raw_wanted
            ):
                access = 'public ' if flags & 0x1 else 'protected ' if flags & 0x4 else ''
                forward(descriptor, access, above)
        # Constructors of classes further up that are run on objects of
        # this class somewhere in the program (constructions.py): of a
        # platform class too, and where the class has kept others.
        wanted = [
            (descriptor, above) for descriptor, above in raw_wanted
            if enums.key(descriptor) not in own | written
        ]
        if not own and not sections and [d for d, _ in wanted] == ['()V']:
            return []  # what Java gives a class by itself
        for descriptor, above in wanted:
            forward(descriptor, 'public ', above)
        return sections

    def _default_values(self, source):
        """
        A constant that is 0, false or null has no value in the DEX: that
        is what a field is before anything is assigned to it. Java wants it
        written for a field of an interface, and for a `static final` one
        of a class whose initialiser does not assign it (or which has
        none).
        """
        interface = 'interface' in self.access
        # (of a class with an initialiser: the fields that does not assign)
        unassigned = self._final_doubts()[1]
        changed = []
        for section in source:
            tokens = section[1] if section[0] == 'FIELD' else ()
            kinds = [token[0] for token in tokens]
            if (
                tokens
                and kinds[-1] == 'FIELD_END'
                and 'FIELD_VALUE' not in kinds
                and 'FIELD_TYPE' in kinds
            ):
                access = next(
                    (token[1] for token in tokens if token[0] == 'FIELD_ACCESS'), ''
                ).split()
                descriptor = tokens[kinds.index('FIELD_TYPE')][2]
                field_token = next(
                    (t for t in tokens if t[0] == 'NAME_FIELD' and len(t) > 3), None
                )
                name = field_token[3].get_name() if field_token else None
                if interface or (
                    'static' in access and 'final' in access and name in unassigned
                ):
                    # R8 uses reads of an unassigned synthetic int to trigger
                    # class initialization. A declaration initializer of 0
                    # makes it a Java constant and javac erases the getstatic.
                    if (
                        field_token and descriptor == 'I'
                        and field_token[3].get_access_flags() & 0x1000
                        and any(self._method_name(i) == '<clinit>' for i in range(len(self.methods)))
                    ):
                        if interface:
                            # A qualified reference is legal during interface
                            # initialization. It reads the default zero before
                            # assignment and prevents ConstantValue inlining.
                            ref = StaticExpression(self.thisclass, descriptor, name)
                            changed.append(('FIELD', [
                                ('COMMENT', '    // ASC: read the default zero so uses initialize this interface.\n'),
                                *tokens[:-1],
                                ('FIELD_VALUE', ' = '),
                                ('GET_STATIC', '%s.%s' % (util.get_type(self.thisclass), field_token[1]), ref),
                                tokens[-1],
                            ]))
                            continue
                        changed.append(section)
                        changed.append(('ASC_HELPER', [
                            ('COMMENT', '    // ASC: keep reads of this field active for class initialization.\n'),
                            ('STATIC_INIT', '    static { '),
                            ('PUT_STATIC', field_token[1], StaticExpression(self.thisclass, descriptor, name)),
                            ('STATIC_INIT', ' = 0; }\n'),
                        ]))
                        continue
                    value = (
                        'false' if descriptor == 'Z'
                        else 'null' if descriptor[:1] in ('L', '[')
                        else {'J': '0L', 'F': '0.0f', 'D': '0.0', 'C': "'\\0'"}.get(
                            descriptor, '0'
                        )
                    )
                    section = (
                        'FIELD',
                        list(tokens[:-1]) + [('FIELD_VALUE', ' = %s' % value), tokens[-1]],
                    )
            changed.append(section)
        return changed

    def _is_valid_functional_interface(self) -> bool:
        """Whether this interface satisfies JLS 9.8 (one abstract non-Object method)."""
        if 'interface' not in self.access or 'annotation' in self.access:
            return False

        def signature(name, descriptor):
            descriptor = enums.key(descriptor)
            return name, descriptor[: descriptor.index(')') + 1]

        obj_methods = {
            ('equals', '(Ljava/lang/Object;)'),
            ('hashCode', '()'),
            ('toString', '()'),
        }
        abstracts = set()
        defaults = set()
        for idx, method in enumerate(self.methods):
            if isinstance(method, DvMethod) and self._bridge_forwarder(method):
                continue
            encoded = method.method if isinstance(method, DvMethod) else method
            flags = encoded.get_access_flags()
            name = encoded.get_name()
            if flags & 0x8 or name.startswith('<'):
                continue
            desc = encoded.get_descriptor()
            shown = self._declared_names().get(encoded.get_method_idx()) or util.method_alias(
                self.thisclass, name, desc
            )
            sig = signature(shown, desc)
            if sig in obj_methods:
                continue
            if flags & 0x400:
                abstracts.add(sig)
            else:
                defaults.add(sig)

        known = util.constructions
        queue = list(self.interfaces or ())
        seen = {self.thisclass}
        unknown_super = False
        while queue and len(seen) <= 256:
            itf = queue.pop()
            if itf in seen:
                continue
            seen.add(itf)
            loaded = enums.outline(itf) if enums.load_class is not None else None
            if (
                loaded is None
                and known is not None
                and not known.defines(itf)
            ):
                kind = known.platform.cls(itf)
                pmethods = known.platform.methods(itf)
                if kind is not None and pmethods is not None:
                    loaded = (
                        kind[1],
                        kind[2],
                        [
                            (
                                mname,
                                '(%s)%s' % (' '.join(params), ret),
                                0x1
                                | (0x8 if 's' in mflags else 0)
                                | (0x400 if 'a' in mflags else 0),
                            )
                            for mname, params, ret, mflags in pmethods
                        ],
                    )
            if loaded is None:
                unknown_super = True
                continue
            for mname, desc, flags in loaded[2]:
                if flags & 0x8 or mname.startswith('<'):
                    continue
                shown = util.method_alias(itf, mname, desc)
                sig = signature(shown, desc)
                if sig in obj_methods:
                    continue
                if flags & 0x400:
                    # Ignore erased bridge redeclarations on superinterfaces
                    # when a narrower overload with the same name is present
                    if flags & 0x40:
                        continue
                    abstracts.add(sig)
                else:
                    defaults.add(sig)
            queue.extend(loaded[1])

        remaining = abstracts - defaults
        if len(remaining) == 1:
            return True
        if unknown_super and len(remaining) == 0:
            return True
        return False

    def _unimplemented(self):
        """
        Abstract methods the class inherits and has no code for. Java does
        not take a class like that; Dalvik does, and R8 makes them: it puts
        abstract classes together that had nothing in common (each subclass
        then has the methods of its own and none of the others'), and takes
        away a method nothing calls while the declaration stays. Each is
        written as a method that throws what calling it throws on Android:
        not in the DEX, and said so.

        What the DEX and the platform file say: the abstract methods of
        the classes above this one and of their interfaces, less those one
        of these classes has code for. Nothing of the interfaces where a
        class above is not known (it could be what implements them).
        """
        if (
            enums.load_class is None
            or 'abstract' in self.access
            or 'interface' in self.access
            or 'annotation' in self.access
        ):
            return []

        def signature(name, descriptor):
            descriptor = enums.key(descriptor)
            return name, descriptor[: descriptor.index(')') + 1]

        has = set()
        for method in self.methods:
            method = method.method if isinstance(method, DvMethod) else method
            # (a static method is no code for an inherited one, whatever
            # it is called: enums.static_name)
            if not method.get_access_flags() & 0x408:
                # (by the name it is written under: with a mapping file a
                # method the DEX calls `a` is the `run` of a Runnable)
                has.add(signature(
                    util.method_alias(
                        self.thisclass, method.get_name(), method.get_descriptor()
                    ),
                    method.get_descriptor(),
                ))
        wanted, interfaces, whole = [], list(self.interfaces or ()), True
        above, seen = self.superclass, {self.thisclass}

        def outline(descriptor):
            # a class of the DEX, or one of the platform as the file that
            # comes along has it (asc_client/platform_api.py)
            found = enums.outline(descriptor)
            known = util.constructions
            if found is not None or known is None or known.defines(descriptor):
                return found
            kind, methods = known.platform.cls(descriptor), known.platform.methods(descriptor)
            if kind is None or methods is None:
                return None
            return (
                kind[1],
                kind[2],
                [
                    (
                        name,
                        '(%s)%s' % (' '.join(parameters), returned),
                        0x1 | (0x8 if 's' in flags else 0) | (0x400 if 'a' in flags else 0),
                    )
                    for name, parameters, returned, flags in methods
                ],
            )

        def take(owner, methods):
            for name, descriptor, flags in methods:
                if flags & 0x8 or name.startswith('<'):
                    continue
                shown = util.method_alias(owner, name, descriptor)
                if flags & 0x400:
                    wanted.append((name, shown, descriptor, flags, owner))
                else:  # (in an interface: a default method)
                    has.add(signature(shown, descriptor))

        # (what every class has from Object: an interface may declare
        # `equals` again, as Comparator does, and it is implemented)
        for name in ('equals', 'hashCode', 'toString'):
            has.add((name, '(Ljava/lang/Object;)' if name == 'equals' else '()'))
        while above and above != 'Ljava/lang/Object;':
            if above in seen or len(seen) > 64:
                break
            seen.add(above)
            loaded = outline(above)
            if loaded is None:
                whole = False  # (a class neither the DEX nor the platform file has)
                break
            take(above, loaded[2])
            interfaces.extend(loaded[1])
            above = loaded[0]
        while whole and interfaces and len(seen) <= 256:
            name = interfaces.pop()
            if name in seen:
                continue
            seen.add(name)
            loaded = outline(name)
            if loaded is None:
                continue
            take(name, loaded[2])
            interfaces.extend(loaded[1])
        def _owner_type_envs():
            """Map each parameterized ancestor descriptor of this class to
            `{owner_tvar: ('concrete', desc) | ('tvar', own_tvar)}`."""
            known = util.constructions
            if known is None or not hasattr(known, 'apk_signatures'):
                return {}
            _, generic_supers, own_bounds = self._class_signature_info()
            if not self.class_signature or not any('<' in s for s in generic_supers.values()):
                return {}
            declared_self = [self.superclass] + list(self.interfaces)
            self_targs = parse_class_super_type_args(self.class_signature, declared=declared_self)
            own_env = {
                tv: ('tvar', (tv, '[' * dims + (base or 'Ljava/lang/Object;')))
                for tv, (dims, base) in own_bounds.items()
            }
            envs = {}
            todo = []
            for sup_desc, targs in self_targs.items():
                if '<' not in generic_supers.get(sup_desc, ''):
                    continue
                todo.append((sup_desc, targs, own_env))
            visited = {self.thisclass}
            while todo and len(visited) < 128:
                cur_desc, targs, parent_env = todo.pop(0)
                if cur_desc in visited:
                    continue
                visited.add(cur_desc)
                cur_sig = known.apk_signatures(cur_desc)
                if not cur_sig or not cur_sig[0]:
                    continue
                formals = parse_formal_bounds(cur_sig[0])
                if not formals or len(formals) != len(targs):
                    continue
                cur_env = {}
                for (tv_name, _), (kind, info) in zip(formals, targs):
                    if kind == 'concrete':
                        dims, base = info
                        if base:
                            cur_env[tv_name] = ('concrete', '[' * dims + base)
                    elif kind == 'tvar':
                        src_tv = info[0]
                        if src_tv in parent_env:
                            cur_env[tv_name] = parent_env[src_tv]
                if not cur_env:
                    continue
                envs[cur_desc] = cur_env
                next_targs = parse_class_super_type_args(cur_sig[0])
                for nxt_desc, nxt_args in next_targs.items():
                    if nxt_desc not in visited and nxt_args:
                        todo.append((nxt_desc, nxt_args, cur_env))
            return envs

        def _subst_tvar_sig(raw_type_sig, owner_env, erased_desc, method_tvs=()):
            if not raw_type_sig or not owner_env:
                return None
            dims = 0
            while dims < len(raw_type_sig) and raw_type_sig[dims] == '[':
                dims += 1
            core = raw_type_sig[dims:]
            if not (core.startswith('T') and core.endswith(';')):
                return None
            tv = core[1:-1]
            if tv in method_tvs:
                return None
            mapped = owner_env.get(tv)
            if mapped is None:
                return None
            kind, val = mapped
            if kind == 'tvar':
                own_tv, own_erased = val
                return own_tv + '[]' * dims, '[' * dims + own_erased
            sub_desc = '[' * dims + val
            if sub_desc == erased_desc:
                return None
            sub_dims = len(sub_desc) - len(sub_desc.lstrip('['))
            er_dims = len(erased_desc) - len(erased_desc.lstrip('['))
            sub_base = sub_desc[sub_dims:]
            er_base = erased_desc[er_dims:]
            known = util.constructions
            if (
                erased_desc == 'Ljava/lang/Object;'
                or (
                    sub_dims == er_dims
                    and (
                        er_base == 'Ljava/lang/Object;'
                        or (known is not None and known.is_a(sub_base, er_base) is True)
                    )
                )
            ):
                return util.get_type(sub_desc), sub_desc
            return None

        owner_envs = _owner_type_envs()
        known_sigs = util.constructions if (util.constructions is not None and hasattr(util.constructions, 'apk_signatures')) else None
        owner_bounds_cache = {}
        sections = []
        for name, written, descriptor, flags, owner in wanted:
            if signature(written, descriptor) in has:
                continue
            access = 'public ' if flags & 0x1 else 'protected ' if flags & 0x4 else ''
            types = util.get_params_type(descriptor)
            dex_ps = tuple(enums._parameter_types(descriptor))
            erased_ret = enums.key(descriptor).rsplit(')', 1)[1]
            ret_shown = util.get_type(erased_ret)
            param_shown = [util.get_type(_type) for _type in types]
            subst_param_descs = list(dex_ps)
            o_env = owner_envs.get(owner)
            if o_env and known_sigs is not None:
                o_sig = known_sigs.apk_signatures(owner)
                if o_sig and o_sig[1]:
                    raw_msig = o_sig[1].get((name, dex_ps, erased_ret))
                    if raw_msig and ')' in raw_msig:
                        method_tvs = (
                            {
                                tv
                                for tv, _ in (
                                    parse_formal_bounds(
                                        raw_msig.split('(', 1)[0] + 'Ljava/lang/Object;'
                                    )
                                    or ()
                                )
                            }
                            if raw_msig.startswith('<') and '(' in raw_msig
                            else ()
                        )
                        raw_ret = raw_msig.rsplit(')', 1)[1].split('^', 1)[0]
                        sub_ret = _subst_tvar_sig(raw_ret, o_env, erased_ret, method_tvs)
                        if sub_ret:
                            ret_shown = sub_ret[0]
                        if owner not in owner_bounds_cache:
                            owner_bounds_cache[owner] = parse_class_signature_checked(o_sig[0])[2] if o_sig[0] else {}
                        det = parse_method_signature_details(
                            raw_msig, descriptor=descriptor, type_bounds=owner_bounds_cache[owner]
                        )
                        if det is not None and det[1] and len(det[1]) == len(dex_ps):
                            for idx_p, (rs_p, er_p) in enumerate(zip(det[1], dex_ps)):
                                sub_p = _subst_tvar_sig(rs_p, o_env, er_p, method_tvs)
                                if sub_p:
                                    param_shown[idx_p] = sub_p[0]
                                    subst_param_descs[idx_p] = sub_p[1]
            subst_sig = (written, '(%s)' % ''.join(subst_param_descs))
            if subst_sig in has:
                continue
            has.add(signature(written, descriptor))
            has.add(subst_sig)
            parameters = ', '.join(
                '%s p%d' % (p_t, number)
                for number, p_t in enumerate(param_shown, 1)
            )
            shown = util.java_name(util.method_alias(owner, name, descriptor))
            text = (
                '\n    /* not in the DEX: the class has no code for this method '
                'of %s, which it would have to */\n'
                '    %s%s %s(%s)\n    {\n        throw new AbstractMethodError();\n    }\n'
                % (
                    util.get_type(owner),
                    access,
                    ret_shown,
                    shown,
                    parameters,
                )
            )
            sections.append(('METHOD', [('ASC_CONSTRUCTOR', text)]))
        return sections

    def _constructors_above(self, allow_platform=True):
        """[(descriptor, access_flags, owner_class)] of the nearest superclass
        (across DEX, sibling DEXes, or platform API) that declares constructors,
        for a class that has none of its own."""
        if enums.load_class is None and util.constructions is None:
            return []

        def pkg(desc):
            body = desc[1:-1] if desc[:1] == 'L' else desc
            return body.rsplit('/', 1)[0] if '/' in body else ''

        own_pkg = pkg(self.thisclass)
        known = util.constructions
        found, above, seen, from_platform = None, self.superclass, 0, False
        while above and above != 'Ljava/lang/Object;' and seen < 32:
            seen += 1
            loaded = None
            if known is not None:
                try:
                    loaded = known.outline(above)
                except Exception:
                    loaded = None
            if loaded is None and enums.load_class is not None:
                try:
                    cls_obj = enums.load_class(above)
                except Exception:
                    cls_obj = None
                if cls_obj is not None:
                    loaded = (
                        cls_obj.get_superclassname(),
                        (),
                        tuple(
                            (m.get_name(), m.get_descriptor(), m.get_access_flags())
                            for m in cls_obj.get_methods()
                        ),
                    )
            is_plat = False
            if (
                loaded is None
                and allow_platform
                and known is not None
                and not known.defines(above)
            ):
                kind = known.platform.cls(above)
                pmethods = known.platform.methods(above)
                if kind is not None and pmethods is not None:
                    is_plat = True
                    loaded = (
                        kind[1],
                        kind[2],
                        [
                            (
                                mname,
                                '(%s)%s' % (' '.join(params), ret),
                                0x1,
                            )
                            for mname, params, ret, _ in pmethods
                        ],
                    )
            if loaded is None:
                return []
            ctors = [
                (desc, flags)
                for mname, desc, flags in loaded[2]
                if mname == '<init>'
            ]
            if ctors:
                found = ctors
                from_platform = is_plat
                break
            above = loaded[0]
        if not found:
            return []
        accessible = [
            (desc, flags, above)
            for desc, flags in found
            if not (flags & 0x2) and ((flags & 0x5) or pkg(above) == own_pkg)
        ]
        if not accessible:
            return []
        if from_platform:
            if any(enums.key(desc) == '()V' for desc, _, _ in accessible):
                return []
        elif len(accessible) == 1 and enums.key(accessible[0][0]) == '()V':
            return []  # what Java gives a class by itself
        return accessible

    HOLDER = 'AscStatic'

    def _interface_initialiser(self, source):
        """
        An interface cannot have `static { ... }`: its fields are given
        their values where they are declared. The bytecode has an
        initialiser all the same (a Kotlin companion, a constant that is
        computed). Where that is one `FIELD = expression;` after another
        the expressions go to the declarations. Else the block is moved
        into a member class (not in the DEX, and said so) which has the
        fields as its own, and the interface takes them from there.
        """
        block = None
        for position, section in enumerate(source):
            tokens = section[1]
            if section[0] != 'METHOD' or len(tokens) <= 3:
                continue
            # (after the indentation, and a comment where the block is
            # synthetic)
            opened = next(
                (
                    index for index, token in enumerate(tokens[:6])
                    if token[0] == 'METHOD_START'
                ),
                None,
            )
            if (
                opened
                and tokens[opened - 1][:2] == ('PROTOTYPE_ACCESS', 'static')
                and tokens[-1][0] == 'METHOD_END'
            ):
                block, start = position, opened + 1
        if block is None:
            return source
        body = source[block][1][start:-1]
        if all(token[0] == 'INDENTATION' or not str(token[1]).strip() for token in body):
            # (nothing left in it: `String NONE = null;` makes javac write
            # an initialiser, and D8 takes the assignment out again)
            return source[:block] + source[block + 1 :]
        mine = util.get_type(self.thisclass)

        def own(token):
            target = token[2] if len(token) > 2 else None
            return getattr(target, 'clsdesc', None) == self.thisclass or (
                getattr(target, 'cls', None) == mine
            )

        # -- one assignment after another: [(field name, expression tokens)]
        statements, current, plain = [], [], True
        for token in body:
            if token[0] == 'INDENTATION':
                continue
            if isinstance(token[1], list):
                plain = False
                break
            if token[0] == 'END_INSTRUCTION':
                statements.append(current)
                current = []
            else:
                current.append(token)
        if current:
            plain = False
        values = {}
        for statement in statements if plain else ():
            if (
                len(statement) < 3
                or statement[0][0] != 'PUT_STATIC'
                or not own(statement[0])
                or statement[1][0] != 'FIELD_ASSIGN'
                or statement[0][1] in values
                or any(
                    token[0] in ('NAME_VARIABLE', 'DECLARATION', 'ANONYMOUS_BODY')
                    or '\n' in str(token[1])
                    for token in statement[2:]
                )
            ):
                plain = False
                break
            values[statement[0][1]] = statement[2:]

        def name_of(section):
            if section[0] != 'FIELD':
                return None
            return next(
                (token[1] for token in section[1] if token[0] == 'NAME_FIELD'), None
            )

        def with_value(section, value):
            tokens = list(section[1])
            end = len(tokens) - 1
            if tokens[end][0] != 'FIELD_END' or any(
                token[0] == 'FIELD_VALUE' for token in tokens
            ):
                return None
            return (
                'FIELD',
                tokens[:end] + [('FIELD_VALUE', ' = ')] + value + [tokens[end]],
            )

        if plain and values:
            fields = {name_of(section): section for section in source}
            changed = {}
            for name, value in values.items():
                section = fields.get(name)
                changed[name] = with_value(section, value) if section else None
            if all(changed.values()):
                # (in the order they are given their values)
                result = [
                    section
                    for position, section in enumerate(source)
                    if position != block and name_of(section) not in changed
                ]
                first = min(
                    position
                    for position, section in enumerate(source)
                    if name_of(section) in changed
                )
                first = sum(
                    1
                    for position, section in enumerate(source[:first])
                    if position != block and name_of(section) not in changed
                )
                return result[:first] + list(changed.values()) + result[first:]

        # -- anything else: the block in a class of its own
        moved = []
        for token in body:
            if token[0] == 'PUT_STATIC' and own(token) and token[1] not in moved:
                moved.append(token[1])
        if not moved:
            # Code and no field of the interface to hang it on: the class
            # gets it all the same, and a constant of the interface (not
            # in the DEX either) is what has that class initialised when
            # the interface is.
            holder = [
                ('NEWLINE', '\n'),
                (
                    'COMMENT',
                    '    // ASC: initialize the holder when the interface is initialized.\n',
                ),
                (
                    'HOLDER_FIELD',
                    '    boolean ASC_INITIALISED = %s.done();\n\n' % self.HOLDER,
                ),
                ('HOLDER_START', '    final class %s {\n' % self.HOLDER),
                ('HOLDER_BLOCK', '        static\n        {\n'),
            ]
            holder += util.indent_tokens(list(body), '    ', [True])
            holder += [
                ('HOLDER_BLOCK_END', '        }\n'),
                (
                    'HOLDER_METHOD',
                    '\n        static boolean done()\n        {\n'
                    '            return true;\n        }\n',
                ),
                ('HOLDER_END', '    }\n'),
            ]
            return (
                source[:block] + source[block + 1 :] + [('ASC_HELPER', holder)]
            )
        result, declared = [], []
        for position, section in enumerate(source):
            if position == block:
                continue
            name = name_of(section)
            if name in moved:
                kind = next(
                    token for token in section[1] if token[0] == 'FIELD_TYPE'
                )
                # (the name as the token it is in the declaration: whoever
                # calls the field something else does so here as well)
                named = next(
                    token for token in section[1] if token[0] == 'NAME_FIELD'
                )
                value = [('HOLDER_VALUE', '%s.' % self.HOLDER), named]
                replaced = with_value(section, value)
                if replaced is None:
                    return source
                declared += [
                    ('FIELD_INDENT', '        '),
                    ('FIELD_ACCESS', 'static '),
                    kind,
                    ('SPACE', ' '),
                    named,
                    ('FIELD_END', ';\n'),
                ]
                section = replaced
            result.append(section)
        if len(declared) != 6 * len(moved):
            return source
        inner = []
        for token in body:
            if token[0] == 'GET_STATIC' and own(token):
                short = getattr(token[2], 'name', None)
                if short in moved:
                    # (its own field, not the interface's, which is not
                    # set yet)
                    token = ('GET_STATIC', util.field_name(short)) + tuple(token[2:])
            inner.append(token)
        holder = [
            ('NEWLINE', '\n'),
            (
                'COMMENT',
                '    /* not in the DEX: an interface has no static initialiser; '
                'this class has what it computes */\n',
            ),
            ('HOLDER_START', '    final class %s {\n' % self.HOLDER),
        ]
        holder += declared
        holder += [('HOLDER_BLOCK', '\n        static\n        {\n')]
        holder += util.indent_tokens(inner, '    ', [True])
        holder += [('HOLDER_BLOCK_END', '        }\n'), ('HOLDER_END', '    }\n')]
        result.append(('ASC_HELPER', holder))
        return result

    _RECORD_SUPERS = ('Ljava/lang/Record;', 'Lcom/android/tools/r8/RecordTag;')

    def _record(self):
        """
        (components, canonical constructor) if the class is a record, else
        None. A record is a final class extending java.lang.Record (or
        the RecordTag D8 puts in its place) whose instance fields are all
        set, one from each parameter, by one constructor that does nothing
        else: that constructor gives the components their order. A
        constructor that does more would have to be written with the
        component names as its parameters, so such a class stays a class.
        """
        found = getattr(self, '_record_info', False)
        if found is not False:
            return found
        self._record_info = None
        if self.superclass not in self._RECORD_SUPERS or 'final' not in self.access:
            return None
        fields = {
            field.get_name(): field
            for field in self.fields
            if not field.get_access_flags() & 0x8
        }
        for method in self.methods:
            encoded = method.method if isinstance(method, DvMethod) else method
            if encoded.get_name() != '<init>':
                continue
            try:
                shape = inline._constructor_shape(
                    encoded, self.thisclass, self.superclass
                )
            except Exception:
                shape = None
            if shape is None or shape[1]:
                continue
            captures = sorted(shape[0])
            if [index for index, _, _ in captures] != list(range(len(fields))):
                continue
            if {name for _, name, _ in captures} != set(fields):
                continue
            components = []
            class_bounds = self._class_signature_info()[2]
            for _, name, descriptor in captures:
                raw = self.field_signatures.get(fields[name].get_field_idx())
                shown = (
                    parse_field_signature(
                        raw, descriptor=descriptor, type_bounds=class_bounds
                    )
                    if raw
                    else None
                ) or util.get_type(
                    descriptor
                )
                components.append((shown, name))
            self._record_info = (components, encoded.get_method_idx())
            break
        return self._record_info

    def _bridge_forwarder(self, method) -> bool:
        """
        Whether method is a bridge javac will write again by itself: the
        compiler's `compare(Object, Object)` that casts and calls the
        `compare(String, String)` of a `Comparator<String>`, or
        `Object clone()` next to `Foo clone()`. Written out as well, the
        two clash (same erasure, neither overrides the other). Without the
        class's generic signature the typed method does not implement the
        interface in source, and the bridge is what does: it stays.
        """
        encoded = method.method if isinstance(method, DvMethod) else method
        flags = encoded.get_access_flags()
        # (a bridge is an instance method. D8 also sets the flag on the
        # static methods of its outline classes, several `m()` that differ
        # in what they return: those are all there is of them)
        if not flags & 0x40 or flags & 0x8:
            return False
        owner = self.thisclass
        descriptor = encoded.get_descriptor()
        if enums.instance_twin_name(owner, encoded.get_name(), descriptor) is not None:
            return False
        renames = getattr(self, '_method_names', None)
        renamed_objs = None
        if renames is None:
            every = [
                m.method if isinstance(m, DvMethod) else m
                for m in self.methods
            ]
            renamed_objs = {id(m) for m, _ in enums.twin_names(every, owner)}
        name = util.method_alias(owner, encoded.get_name(), descriptor)
        parameters = enums.key(descriptor[: descriptor.index(')') + 1])
        enc_ret = enums.key(descriptor).rsplit(')', 1)[1]
        count = len(util.get_params_type(descriptor))
        for other in self.methods:
            twin = other.method if isinstance(other, DvMethod) else other
            if twin is encoded or twin.get_access_flags() & 0x48:
                continue
            if (
                twin.get_method_idx() in renames
                if renames is not None
                else id(twin) in renamed_objs
            ):
                continue
            twin_descriptor = twin.get_descriptor()
            if util.method_alias(owner, twin.get_name(), twin_descriptor) != name:
                continue
            same_params = enums.key(twin_descriptor[: twin_descriptor.index(')') + 1]) == parameters
            if enums._incompatible_return(
                util.constructions,
                enums.key(twin_descriptor).rsplit(')', 1)[1],
                enc_ret,
            ):
                continue
            if not same_params and self._needs_explicit_raw_bridge(encoded):
                continue
            if not (
                same_params
                or (
                    len(util.get_params_type(twin_descriptor)) == count
                    and (
                        any('<' in s for s in self._class_signature_info()[1].values())
                        # (or a class of the platform above has the typed
                        # method as well: `setAdapter(ListAdapter)` of an
                        # AdapterView<ListAdapter>. The compiler knows the
                        # type parameters of those whatever R8 left of
                        # this class's signature.)
                        or enums._above_has(
                            owner, twin.get_name(),
                            tuple(enums._parameter_types(twin_descriptor)), True,
                        )
                    )
                )
            ):
                continue
            # and it is the twin that it calls: only then does javac make
            # the same method again from the twin's declaration. (One
            # without a body, in an interface or an abstract class, has
            # nothing else it could be.)
            if flags & 0x400 or self._calls(encoded, twin):
                return True
        return self._bridge_to_above(encoded)

    def _needs_explicit_raw_bridge(self, encoded) -> bool:
        """Whether a cross-parameter bridge `encoded` implements a method of a
        direct generic supertype that is emitted raw (e.g. after raw-super diamond
        reconciliation), so `javac` would not synthesize the bridge on its own."""
        known = util.constructions
        if known is None or not hasattr(known, '_declared_instance_methods'):
            return False
        _, generic_supers, _ = self._class_signature_info()
        orig_supers = getattr(self, '_orig_generic_supers', {})
        declared_supers = [
            d for d in ([self.superclass] + list(self.interfaces))
            if d and d != 'Ljava/lang/Object;'
        ]
        raw_generic_direct = []
        for d in declared_supers:
            if '<' in generic_supers.get(d, ''):
                continue
            if '<' in orig_supers.get(d, ''):
                raw_generic_direct.append(d)
            elif hasattr(known, 'apk_signatures'):
                d_sig = known.apk_signatures(d)
                if d_sig and d_sig[0] and d_sig[0].startswith('<'):
                    raw_generic_direct.append(d)
        if not raw_generic_direct:
            return False
        m_name = encoded.get_name()
        enc_params = tuple(enums._parameter_types(encoded.get_descriptor()))
        # Do not force-keep if a superclass has a final method of the exact signature
        cur = self.superclass
        seen_sup = set()
        while cur and cur != 'Ljava/lang/Object;' and cur not in seen_sup:
            seen_sup.add(cur)
            if hasattr(known, 'nonprivate_apk_methods'):
                np_m = known.nonprivate_apk_methods(cur)
                if np_m and any(mn == m_name and mp == enc_params and is_fin for mn, mp, _, _, is_fin in np_m):
                    return False
            ab = known.above(cur)
            cur = ab[0] if ab else None

        seen = set()
        todo = list(raw_generic_direct)
        while todo and len(seen) < 128:
            anc = todo.pop(0)
            if not anc or anc == 'Ljava/lang/Object;' or anc in seen:
                continue
            seen.add(anc)
            decl_m = known._declared_instance_methods(anc)
            if decl_m and any(not is_br and mn == m_name and mp == enc_params for mn, mp, _, is_br in decl_m):
                return True
            todo.extend(known.above(anc) or ())
        return False

    def _bridge_to_above(self, encoded) -> bool:
        """
        Whether a bridge does nothing but call the method of its name and
        parameters that a class above has, which returns no less:
        `Object parseFrom(InputStream)` in a class whose superclass has
        `Message parseFrom(InputStream)`. That one is inherited, and is
        what Java takes to implement the interface the bridge was made
        for; written out, the bridge overrides it with a return type that
        does not fit.
        """
        known = util.constructions
        if known is None:
            return False
        try:
            if encoded.get_code() is None:
                return False
            descriptor = encoded.get_descriptor().replace(' ', '')
            parameters, _, returned = descriptor.rpartition(')')
            name = encoded.get_name()
            code = [
                ins for ins in encoded.get_instructions() if ins.get_op_value() != 0x00
            ]
            # the call, what it returns taken, cast perhaps, and returned
            if not 2 <= len(code) <= 4 or code[0].get_op_value() not in (
                0x6E, 0x6F, 0x72, 0x74, 0x75, 0x78
            ):
                return False
            if not 0x0E <= code[-1].get_op_value() <= 0x11:
                return False
            if any(
                not (0x0A <= ins.get_op_value() <= 0x0C or ins.get_op_value() == 0x1F)
                for ins in code[1:-1]
            ):
                return False
            called = code[0].cm.get_method_ref(code[0].BBBB)
            target = called.get_descriptor().replace(' ', '')
            above = called.get_class_name()
            if (
                util.method_alias(above, called.get_name(), target)
                != util.method_alias(self.thisclass, name, descriptor)
                or target.rpartition(')')[0] != parameters
            ):
                return False
            if target == descriptor:
                if (
                    (encoded.get_access_flags() & 0x1040) != 0x1040
                    or code[0].get_op_value() not in (0x6F, 0x75)
                    or any(not (0x0A <= ins.get_op_value() <= 0x0C) for ins in code[1:-1])
                    or not hasattr(known, 'redundant_default_interface_bridge')
                ):
                    return False
                cobj = encoded.get_code()
                exp_regs = list(
                    range(cobj.registers_size - cobj.ins_size, cobj.registers_size)
                )
                if code[0].get_op_value() == 0x6F:
                    act_regs = [
                        code[0].C,
                        code[0].D,
                        code[0].E,
                        code[0].F,
                        code[0].G,
                    ][: code[0].A]
                else:
                    act_regs = list(range(code[0].CCCC, code[0].NNNN + 1))
                if act_regs != exp_regs:
                    return False
                if enums.instance_twin_name(above, called.get_name(), target) is not None:
                    return False
                return known.redundant_default_interface_bridge(
                    self.thisclass, above, name, descriptor
                )
            if above != self.thisclass and known.is_a(self.thisclass, above) is not True:
                return False
            if enums.instance_twin_name(above, called.get_name(), target) is not None:
                return False
            # (named as of this class and declared above it: inherited)
            result = target.rpartition(')')[2]
            return result[:1] in 'L[' and (
                returned == 'Ljava/lang/Object;'
                or known.is_a(result, returned) is True
            )
        except Exception:
            return False

    def _calls(self, encoded, target) -> bool:
        """Whether the code of encoded has a call of target, a method of
        this class."""
        wanted = '%s->%s%s' % (
            self.thisclass,
            target.get_name(),
            target.get_descriptor().replace(' ', ''),
        )
        try:
            for ins in encoded.get_instructions():
                if ins.get_name().startswith('invoke') and wanted in (
                    ins.get_output().replace(' ', '')
                ):
                    return True
        except Exception:
            pass
        return False

    def _record_generated(self, method) -> bool:
        """What a record declaration provides by itself."""
        encoded = method.method
        # (by the name it goes by: a mapping file gives `$record$...` back)
        name = util.method_alias(
            self.thisclass, encoded.get_name(), encoded.get_descriptor()
        )
        if encoded.get_method_idx() == self._record()[1]:
            return True
        if name.startswith('$record$'):
            return True
        if name in ('equals', 'hashCode', 'toString'):
            tokens = method.get_source_ext()
            parts = []
            _flatten_tokens(tokens, parts)
            text = ''.join(parts)
            # generated: the ObjectMethods call site, or what D8 makes of it
            return (
                'ObjectMethods.bootstrap' in text
                or '$record$' in text
                or 'SyntheticRecord' in text
                or self._calls_record_helper(tokens)
            )
        return False

    def _calls_record_helper(self, tokens) -> bool:
        """Whether a method of this class that goes by `$record$...` is
        called in tokens."""
        for token in tokens:
            if len(token) >= 2 and isinstance(token[1], list):
                if self._calls_record_helper(token[1]):
                    return True
            elif token[0] == 'NAME_METHOD_INVOKE' and len(token) >= 7:
                triple = getattr(token[6], 'triple', None)
                if triple and util.method_alias(
                    'L%s;' % triple[0], triple[1], triple[2].replace(' ', '')
                ).startswith('$record$'):
                    return True
        return False

    def _reassigned(self) -> set:
        """
        Names of this class's fields that are written where Java only lets a
        non-final field be written: outside the initialisers, or in a
        constructor through a register other than `this`.
        """
        names = getattr(self, '_reassigned_fields', None)
        if names is not None:
            return names
        names = self._reassigned_fields = set()
        try:
            for method in self.methods:
                encoded = method.method if isinstance(method, DvMethod) else method
                code = encoded.get_code()
                if code is None:
                    continue
                name = encoded.get_name()
                this = code.get_registers_size() - code.get_ins_size()
                for ins in encoded.get_instructions():
                    opcode = ins.get_op_value()
                    if 0x59 <= opcode <= 0x5F:  # iput*
                        allowed = name == '<init>' and ins.B == this
                        cls, _type, field = ins.cm.get_field(ins.CCCC)
                    elif 0x67 <= opcode <= 0x6D:  # sput*
                        allowed = name == '<clinit>'
                        cls, _type, field = ins.cm.get_field(ins.BBBB)
                    else:
                        continue
                    if not allowed and cls == self.thisclass:
                        names.add(field)
        except Exception:
            pass
        return names

    def _final_doubts(self):
        """
        (the final fields Java would not take as final, the static final
        ones nothing assigns).

        Java wants a final field assigned once on every way through each
        constructor (the static initialiser, for a static one) and can
        see that it is: not in a loop, not in one branch only, not in a
        try. Bytecode wants nothing of the kind, and an obfuscator that
        winds a constructor into a loop with a switch in it leaves
        fields that are final to the VM and to nobody else. Such a field
        is written without the word (it stays as a comment). This looks
        at the bytecode and errs on that side: a field assigned in an
        `if` and in its `else` loses the word as well.
        """
        found = getattr(self, '_doubted_fields', None)
        if found is not None:
            return found
        doubted, unassigned = set(), set()
        found = self._doubted_fields = (doubted, unassigned)
        try:
            instance, static = set(), set()
            for field in self.fields:
                flags = field.get_access_flags()
                if flags & 0x10:
                    (static if flags & 0x8 else instance).add(field.get_name())
            initialiser, constructors = False, []
            for method in self.methods:
                encoded = method.method if isinstance(method, DvMethod) else method
                name = encoded.get_name()
                if name not in ('<init>', '<clinit>') or encoded.get_code() is None:
                    continue
                wanted = static if name == '<clinit>' else instance
                constructors.append(name)
                counted = self._assigned_plainly(encoded, name == '<init>')
                if name == '<clinit>':
                    initialiser = True
                    unassigned.update(
                        field for field in static if field not in counted
                    )
                if counted.get(None):  # this(...): the other one assigns
                    doubted.update(field for field in counted if field in wanted)
                    continue
                if self._as_machine(method):
                    # (written as a loop over its blocks: assigned in a
                    # loop, whatever the bytecode looked like)
                    doubted.update(field for field in counted if field in wanted)
                for field in wanted:
                    times = counted.get(field, 0)
                    if times != 1 and not (name == '<clinit>' and times == 0):
                        doubted.add(field)
            if not initialiser:
                unassigned.update(static)
            else:
                for field in self.fields:
                    fname = field.get_name()
                    if (
                        fname in static
                        and fname not in unassigned
                        and not _is_default_field_init(field)
                    ):
                        doubted.add(fname)
            # (a constructor that is not in the DEX and is written all the
            # same assigns nothing: _missing_constructors)
            known = util.constructions
            if instance and (
                not any(name == '<init>' for name in constructors)
                or (known is not None and known.missing(self.thisclass))
            ):
                doubted.update(instance)
        except Exception:
            doubted.clear()
            unassigned.clear()
        return found

    @staticmethod
    def _as_machine(method) -> bool:
        """Whether the method was written as a state machine, or with
        one in it."""
        tree = getattr(method, 'tree', None)
        if not tree:
            return False
        found = []

        def look(body):
            found.extend(
                1 for statement in body if isinstance(statement, structure.Dispatch)
            )

        try:
            structure._walk(tree[0], look)
        except Exception:
            return True
        return bool(found)

    def _assigned_plainly(self, encoded, constructor):
        """
        {field of this class: 1 if the method assigns it once, where
        nothing returns before it, jumps over or back, or catches across
        it and no try covers it; else 2}, for the fields it assigns
        (through `this`, in a constructor). The key None is there if a
        constructor calls another of the class.
        """
        code = encoded.get_code()
        this = code.get_registers_size() - code.get_ins_size()
        this_aliases = {this}
        places, reads, switches, returns = {}, {}, set(), set()
        succs = {}
        offset = 0
        found = {}
        for ins in encoded.get_instructions():
            opcode = ins.get_op_value()
            next_off = offset + ins.get_length()
            if opcode == 0x00 and ins.get_length() > 2:
                succs[offset] = ()
            elif 0x0E <= opcode <= 0x11:
                returns.add(offset)
                succs[offset] = ()
            elif opcode == 0x27:
                succs[offset] = ()
            elif opcode in (0x28, 0x29, 0x2A):
                jump = ins.AA if opcode == 0x28 else ins.AAAA if opcode == 0x29 else ins.AAAAAAAA
                succs[offset] = (offset + jump * 2,)
            elif 0x32 <= opcode <= 0x3D:
                jump = ins.CCCC if opcode <= 0x37 else ins.BBBB
                succs[offset] = (next_off, offset + jump * 2)
            elif opcode in (0x2B, 0x2C):
                switches.add(offset)
                succs[offset] = (next_off,)
            else:
                succs[offset] = (next_off,)

            if constructor and opcode in (0x07, 0x08, 0x09):
                dst, src = (
                    (ins.A, ins.B)
                    if opcode == 0x07
                    else (ins.AA, ins.BBBB)
                    if opcode == 0x08
                    else (ins.AAAA, ins.BBBB)
                )
                if src in this_aliases:
                    this_aliases.add(dst)
                elif dst != this:
                    this_aliases.discard(dst)
            elif constructor and 0x59 <= opcode <= 0x5F:
                cls, _, field = ins.cm.get_field(ins.CCCC)
                if cls == self.thisclass and ins.B == this:
                    places.setdefault(field, []).append(offset)
            elif constructor and 0x52 <= opcode <= 0x58:
                cls, _, field = ins.cm.get_field(ins.CCCC)
                if cls == self.thisclass and ins.B == this:
                    reads.setdefault(field, set()).add(offset)
            elif not constructor and 0x60 <= opcode <= 0x66:
                cls, _, field = ins.cm.get_field(ins.BBBB)
                if cls == self.thisclass:
                    reads.setdefault(field, set()).add(offset)
            elif not constructor and 0x67 <= opcode <= 0x6D:
                cls, _, field = ins.cm.get_field(ins.BBBB)
                if cls == self.thisclass:
                    places.setdefault(field, []).append(offset)
            elif constructor and opcode in (0x70, 0x76):
                called = ins.cm.get_method_ref(ins.BBBB)
                argc = ins.A if opcode == 0x70 else ins.AA
                receiver = (ins.C if opcode == 0x70 else ins.CCCC) if argc > 0 else -1
                if (
                    called.get_name() == '<init>'
                    and called.get_class_name() == self.thisclass
                    and receiver in this_aliases
                ):
                    found[None] = 1
            offset = next_off
        raw_tries = code.get_tries() or ()
        tries = [
            (item.get_start_addr() * 2, (item.get_start_addr() + item.get_insn_count()) * 2)
            for item in raw_tries
        ]
        catch_succs = {}
        if raw_tries:
            try:
                h_list = code.get_handlers()
                base_off = h_list.get_off()
                by_off = {hc.get_off(): hc for hc in h_list.get_list()}
                for item in raw_tries:
                    t_start = item.get_start_addr() * 2
                    t_end = (item.get_start_addr() + item.get_insn_count()) * 2
                    hc = by_off.get(item.get_handler_off() + base_off)
                    if hc is None:
                        continue
                    h_addrs = [h.get_addr() * 2 for h in hc.get_handlers()]
                    if hc.get_size() <= 0:
                        h_addrs.append(hc.get_catch_all_addr() * 2)
                    if h_addrs:
                        for off in succs:
                            if t_start <= off < t_end:
                                catch_succs.setdefault(off, []).extend(h_addrs)
            except Exception:
                pass
        for field, offsets in places.items():
            plain = len(offsets) == 1
            if plain:
                at = offsets[0]
                if any(start <= at < end for start, end in tries):
                    plain = False
                else:
                    before_at = set()
                    at_reached = (at == 0)
                    work = [] if at == 0 else [0]
                    while work:
                        cur = work.pop()
                        if cur == at:
                            at_reached = True
                            continue
                        if cur in before_at or cur not in succs:
                            continue
                        before_at.add(cur)
                        work.extend(succs[cur])
                        if cur in catch_succs:
                            work.extend(catch_succs[cur])
                    if (
                        not at_reached
                        or (before_at & returns)
                        or (before_at & switches)
                        or (before_at & reads.get(field, set()))
                    ):
                        plain = False
                    else:
                        after_at = set()
                        work = list(succs.get(at, ()))
                        while work:
                            cur = work.pop()
                            if cur == at:
                                plain = False
                                break
                            if cur in after_at or cur not in succs:
                                continue
                            after_at.add(cur)
                            work.extend(succs[cur])
                            if cur in catch_succs:
                                work.extend(catch_succs[cur])
            found[field] = 1 if plain else 2
        return found

    def _marked_by_body(self, method) -> bool:
        """
        Whether this is a constructor of the enum only the body of a
        constant calls: R8 gives it a parameter of that body's class to
        tell it from the others. The body is written after its constant,
        where it has no constructor and its class no name.
        """
        encoded = method.method if isinstance(method, DvMethod) else method
        if encoded.get_name() != '<init>':
            return False
        bodies = set((getattr(self, 'enum_bodies', None) or {}).values())
        return any(
            parameter in bodies
            for parameter in enums._parameter_types(encoded.get_descriptor())
        )

    def _enum_generated(self, method) -> bool:
        """values(), valueOf(String), $values() and an emptied initialiser."""
        encoded = method.method
        name = encoded.get_name()
        if name == '<clinit>':
            parts = []
            _flatten_tokens(method.get_source_ext(), parts)
            return ''.join(''.join(parts).split()) == 'static{}'
        if not encoded.get_access_flags() & 0x8:  # static
            return False
        descriptor = encoded.get_descriptor()
        if name in ('values', 'valueOf') and getattr(method, 'declared_name', None):
            return False  # the DEX method has its own body and a distinct name
        if name not in enums.GENERATED_METHODS:
            # (values() under another name, an obfuscator's, stays: what
            # calls it calls it by that name. It reads `values()` where
            # it read the array: Writer.visit_get_static)
            return False
        expected = {
            'values': '()[%s' % self.thisclass,
            '$values': '()[%s' % self.thisclass,
            'valueOf': '(Ljava/lang/String;)%s' % self.thisclass,
        }[name]
        return descriptor.replace(' ', '') == expected

    def show_source(self) -> None:
        print(self.get_source())

    def __repr__(self):
        return '<Class(%s)>' % self.name


class DvMachine:
    """
    Wrapper class for a Dalvik Object, like a DEX or ODEX file.

    The wrapper allows to take a Dalvik file and get a list of Classes out of it.
    The :class:`~androguard.decompiler.decompile.DvMachine` can take either an APK file directly,
    where all DEX files from the multidex are used, or a single DEX or ODEX file as an argument.

    At first, :py:attr:`classes` contains only :class:`~androguard.core.dex.ClassDefItem` as values.
    Then these objects are replaced by :class:`DvClass` items successively.
    """

    def __init__(self, name: str) -> None:
        """

        :param name: filename to load
        """
        self.vma = analysis.Analysis()

        # Proper detection which supports multidex inside APK
        ftype = androconf.is_android(name)
        if ftype == 'APK':
            from dadguard.core import apk  # [slim] lazy: keeps apk out of import graph
            for d in apk.APK(name).get_all_dex():
                self.vma.add(dex.DEX(d))
        elif ftype == 'DEX':
            self.vma.add(dex.DEX(readFile(name)))
        elif ftype == 'DEY':
            self.vma.add(dex.ODEX(readFile(name)))
        else:
            raise ValueError("Format not recognised for filename '%s'" % name)

        self.classes = {
            dvclass.orig_class.get_name(): dvclass.orig_class
            for dvclass in self.vma.get_classes()
        }
        # TODO why not?

    def get_classes(self) -> list[str]:
        """
        Return a list of classnames contained in this machine.
        The format of each name is Lxxx;

        :return: list of class names
        """
        return list(self.classes.keys())

    def get_class(self, class_name: str) -> DvClass:
        """
        Return the :class:`DvClass` with the given name

        The name is partially matched against the known class names and the first result is returned.
        For example, the input `foobar` will match on Lfoobar/bla/foo;

        :param str class_name:
        :return: the class matching on the name
        :rtype: :class:`DvClass`
        """
        for name, klass in self.classes.items():
            # TODO why use the name partially?
            if class_name in name:
                if isinstance(klass, DvClass):
                    return klass
                dvclass = self.classes[name] = DvClass(klass, self.vma)
                return dvclass

    def process(self) -> None:
        """
        Process all classes inside the machine.

        This calls :meth:`~androgaurd.decompiler.decompile.DvClass.process` on each :class:`DvClass`.
        """
        for name, klass in self.classes.items():
            if isinstance(klass, DvClass):
                klass.process()
            else:
                dvclass = self.classes[name] = DvClass(klass, self.vma)
                dvclass.process()

    def show_source(self) -> None:
        """
        Calls `show_source` on all classes inside the machine.
        This prints the source to stdout.

        This calls :meth:`~androgaurd.decompiler.decompile.DvClass.show_source` on each :class:`DvClass`.
        """
        for klass in self.classes.values():
            klass.show_source()

    def process_and_show(self) -> None:
        """
        Run :meth:`process` and :meth:`show_source` after each other.
        """
        for name, klass in sorted(self.classes.items()):
            if not isinstance(klass, DvClass):
                klass = DvClass(klass, self.vma)
            klass.process()
            klass.show_source()
