#!/usr/bin/env python3
"""Static and differential control-flow equivalence gate for Droid ASC.

Checks compiled zero-error `.class` methods against original DEX methods on:
1. Static CFG invariants:
   - Normalized conditional-jump domain/kind multisets (`cond_shifts`)
   - Integer `switch` non-default key sets and per-case first side-effect event (`switch_shifts`)
   - Natural loop / cyclic SCC preservation (`loop_shifts`)
   - Cross-branch `event -> branch -> event` mutual-exclusion & reachability (`path_shifts`)
2. Differential execution (`--differential`):
   - Executes pure static methods on boundary + seeded random inputs in both a
     pure-Python Dalvik bytecode interpreter (`TinyDexInterpreter`) on the
     original DEX and OpenJDK `java` on the `javac`-recompiled `.class` files,
     comparing return values (exact IEEE-754 bits / UTF-16 code units), mutated
     argument arrays, and thrown exception types bit-for-bit.
"""
import argparse
import collections
import hashlib
import json
import math
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from droidasc.gates.invoke_check import (
    _DESC_CLASS_RE,
    _H,
    _I,
    _anonymous_callbacks,
    _b,
    _desc_slots,
    _h,
    _i,
    _jvm_call,
    _load_dex_model,
    _read_dex_inputs,
    _reset_util_hooks,
    _shared_defaults,
    _super_bridge_targets,
    build_stubs,
    compile_clean_sources,
    is_boxing,
    is_string_builder,
    split_params,
)
from droidasc.gates.semantic_stats import check_all, javac

_PURE_TYPES = frozenset({
    'Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D',
    'Ljava/lang/String;',
    '[Z', '[B', '[S', '[C', '[I', '[J', '[F', '[D',
})


def _tarjan_loop_sccs(n_nodes: int, succs: dict) -> tuple[int, set]:
    """Return (loop_scc_count, set_of_nodes_in_any_loop_scc)."""
    index = {}
    low = {}
    on_stack = set()
    stack = []
    loop_sccs = 0
    loop_nodes = set()

    for root in range(n_nodes):
        if root in index:
            continue
        work = [(root, iter(sorted(s for s in succs.get(root, ()) if 0 <= s < n_nodes)))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        while work:
            v, it = work[-1]
            advanced = False
            for nxt in it:
                if nxt not in index:
                    index[nxt] = low[nxt] = len(index)
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(sorted(s for s in succs.get(nxt, ()) if 0 <= s < n_nodes))))
                    advanced = True
                    break
                if nxt in on_stack:
                    if index[nxt] < low[v]:
                        low[v] = index[nxt]
            if not advanced:
                work.pop()
                if work:
                    p = work[-1][0]
                    if low[v] < low[p]:
                        low[p] = low[v]
                if low[v] == index[v]:
                    comp = []
                    while True:
                        w = stack.pop()
                        on_stack.discard(w)
                        comp.append(w)
                        if w == v:
                            break
                    if len(comp) > 1 or (len(comp) == 1 and comp[0] in succs.get(comp[0], ())):
                        loop_sccs += 1
                        loop_nodes.update(comp)
    return loop_sccs, loop_nodes


def _reachable_map(n_nodes: int, succs: dict) -> list[set]:
    reach = [set() for _ in range(n_nodes)]
    for src in range(n_nodes):
        seen = set()
        stk = list(succs.get(src, ()))
        while stk:
            cur = stk.pop()
            if 0 <= cur < n_nodes and cur not in seen:
                seen.add(cur)
                stk.extend(succs.get(cur, ()))
        reach[src] = seen
    return reach


def parse_class_cfg(data: bytes):
    """Parse JVM .class methods into basic-block CFGs, conditional jumps, switches, and events."""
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
            cp[i] = (tag,) + struct.unpack_from('>HH', data, pos)
            pos += 4
        elif tag in (3, 4):
            cp[i] = (tag, struct.unpack_from('>i', data, pos)[0])
            pos += 4
        elif tag in (5, 6):
            pos += 8
            i += 1
        elif tag == 15:
            cp[i] = (15,) + struct.unpack_from('>BH', data, pos)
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
    itfs = tuple(cp[cp[struct.unpack_from('>H', data, pos + 2 * k)[0]][1]][1] for k in range(icount))
    pos += 2 * icount

    fcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    fields = []
    for _ in range(fcount):
        fflags, fn_i, fd_i, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        fields.append((cp[fn_i][1], cp[fd_i][1], fflags))
        for _ in range(ac):
            pos += 2
            al = struct.unpack_from('>I', data, pos)[0]
            pos += 4 + al

    mcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    raw_methods = []
    for _ in range(mcount):
        mflags, mn_i, md_i, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        mname, mdesc = cp[mn_i][1], cp[md_i][1]
        code_bytes = None
        exc_table = ()
        for _ in range(ac):
            an_i, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[an_i][1] == 'Code':
                clen = struct.unpack_from('>I', data, pos + 4)[0]
                code_bytes = data[pos + 8 : pos + 8 + clen]
                epos = pos + 8 + clen
                elen = struct.unpack_from('>H', data, epos)[0]
                epos += 2
                excs = []
                for _ in range(elen):
                    sp, ep, hp, ct = struct.unpack_from('>HHHH', data, epos)
                    epos += 8
                    excs.append((sp, ep, hp, ct))
                exc_table = tuple(excs)
            pos += al
        raw_methods.append((mflags, mname, mdesc, code_bytes, exc_table))

    bsms = []
    if pos + 2 <= len(data):
        cac = struct.unpack_from('>H', data, pos)[0]
        pos += 2
        for _ in range(cac):
            if pos + 6 > len(data):
                break
            an_i, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[an_i] and cp[an_i][1] == 'BootstrapMethods':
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

    bridges = _super_bridge_targets(raw_methods, this_cls, sup_cls, itfs, resolve_ref)
    if cflags & 0x0200 and b'asc_default$' in data:
        bridges.update(_shared_defaults(raw_methods, this_cls, resolve_ref))
    methods = {}
    for mflags, mname, mdesc, code_bytes, exc_table in raw_methods:
        if code_bytes is None:
            continue
        n = len(code_bytes)
        leaders = {0}
        for sp, ep, hp, _ in exc_table:
            if 0 <= sp < n:
                leaders.add(sp)
            if 0 <= ep < n:
                leaders.add(ep)
            if 0 <= hp < n:
                leaders.add(hp)

        insns = []
        pc = 0
        while pc < n:
            op = code_bytes[pc]
            jtargets = ()
            falls = True
            info = None
            if op in (0xB6, 0xB7, 0xB8, 0xB9):
                idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                info = ('call', *_jvm_call(op, resolve_ref(idx), bridges))
                npc = pc + (5 if op == 0xB9 else 3)
            elif op == 0xBA:
                idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                indy = cp[idx]
                bsm_idx, nt_idx = indy[1], indy[2]
                nt = cp[nt_idx]
                dyn_name, dyn_desc = cp[nt[1]][1], cp[nt[2]][1]
                if bsm_idx < len(bsms):
                    mh_idx, b_args = bsms[bsm_idx]
                    mh = cp[mh_idx]
                    bsm_owner, bsm_name, _ = resolve_ref(mh[2])
                    target = None
                    if bsm_owner == 'java/lang/invoke/LambdaMetafactory' and len(b_args) >= 2:
                        tmh = cp[b_args[1]]
                        if tmh and tmh[0] == 15:
                            target = (tmh[1],) + resolve_ref(tmh[2])
                    info = ('indy', bsm_owner, bsm_name, dyn_desc, dyn_name, target)
                npc = pc + 5
            elif op in (0xB2, 0xB3, 0xB4, 0xB5):
                idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                owner, fname, fdesc = resolve_ref(idx)
                fkind = {0xB2: 'sget', 0xB3: 'sput', 0xB4: 'iget', 0xB5: 'iput'}[op]
                info = (fkind, owner, fname, fdesc)
                npc = pc + 3
            elif 0x94 <= op <= 0x98:
                info = ('cmp', {0x94: 'LONG', 0x95: 'FLOAT', 0x96: 'FLOAT', 0x97: 'DOUBLE', 0x98: 'DOUBLE'}[op])
                npc = pc + 1
            elif 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
                rel = struct.unpack_from('>h', code_bytes, pc + 1)[0]
                npc = pc + 3
                tgt = pc + rel
                jtargets = (tgt,)
                leaders.add(tgt)
                if npc < n:
                    leaders.add(npc)
                if op in (0x99, 0x9A, 0x9F, 0xA0, 0xA5, 0xA6, 0xC6, 0xC7):
                    ckind = 'EQ_NE'
                else:
                    ckind = 'ORD'
                info = ('cond', op, ckind, tgt, npc)
            elif op in (0xA7, 0xA8):
                rel = struct.unpack_from('>h', code_bytes, pc + 1)[0]
                npc = pc + 3
                jtargets = (pc + rel,)
                falls = op == 0xA8
                leaders.add(pc + rel)
                if npc < n:
                    leaders.add(npc)
            elif op in (0xC8, 0xC9):
                rel = struct.unpack_from('>i', code_bytes, pc + 1)[0]
                npc = pc + 5
                jtargets = (pc + rel,)
                falls = op == 0xC9
                leaders.add(pc + rel)
                if npc < n:
                    leaders.add(npc)
            elif op == 0xAA:
                pad = (4 - ((pc + 1) % 4)) % 4
                base = pc + 1 + pad
                def_off, low, high = struct.unpack_from('>iii', code_bytes, base)
                cnt = high - low + 1
                offs = struct.unpack_from(f'>{cnt}i', code_bytes, base + 12)
                npc = base + 12 + 4 * cnt
                falls = False
                cases = {}
                for idx_k, o in enumerate(offs):
                    if o != def_off:
                        cases[low + idx_k] = pc + o
                jtargets = tuple([pc + def_off] + [pc + o for o in offs])
                for t in jtargets:
                    if 0 <= t < n:
                        leaders.add(t)
                if npc < n:
                    leaders.add(npc)
                info = ('switch', cases, pc + def_off)
            elif op == 0xAB:
                pad = (4 - ((pc + 1) % 4)) % 4
                base = pc + 1 + pad
                def_off, npairs = struct.unpack_from('>ii', code_bytes, base)
                cases = {}
                ts = [pc + def_off]
                for idx_k in range(npairs):
                    mk, o = struct.unpack_from('>ii', code_bytes, base + 8 + 8 * idx_k)
                    ts.append(pc + o)
                    if o != def_off:
                        cases[mk] = pc + o
                npc = base + 8 + 8 * npairs
                falls = False
                jtargets = tuple(ts)
                for t in jtargets:
                    if 0 <= t < n:
                        leaders.add(t)
                if npc < n:
                    leaders.add(npc)
                info = ('switch', cases, pc + def_off)
            elif 0xAC <= op <= 0xB1 or op == 0xBF:
                npc = pc + 1
                falls = False
                info = ('term', 'throw' if op == 0xBF else 'return')
            elif op == 0xC4:
                sub = code_bytes[pc + 1]
                npc = pc + (6 if sub == 0x84 else 4)
            elif op in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9, 0xBC):
                npc = pc + 2
            elif op in (0x11, 0x13, 0x14, 0x84, 0xBB, 0xBD, 0xC0, 0xC1):
                npc = pc + 3
            elif op == 0xC5:
                npc = pc + 4
            else:
                npc = pc + 1
            insns.append((pc, npc, op, info, jtargets, falls))
            pc = npc

        sorted_leaders = sorted(p for p in leaders if 0 <= p < n)
        blk_of_pc = {p: idx for idx, p in enumerate(sorted_leaders)}
        n_blks = len(sorted_leaders)
        blk_pcs = [[] for _ in range(n_blks)]
        cur_b = 0
        for item in insns:
            if item[0] in blk_of_pc:
                cur_b = blk_of_pc[item[0]]
            blk_pcs[cur_b].append(item)

        norm_succs = {bi: set() for bi in range(n_blks)}
        succs = {bi: set() for bi in range(n_blks)}
        for bi, items in enumerate(blk_pcs):
            if not items:
                continue
            b_start = items[0][0]
            for sp, ep, hp, _ in exc_table:
                if sp <= b_start < ep and hp in blk_of_pc and hp != b_start:
                    succs[bi].add(blk_of_pc[hp])
            _, npc, _, _, jts, falls = items[-1]
            for jt in jts:
                if jt in blk_of_pc:
                    norm_succs[bi].add(blk_of_pc[jt])
                    succs[bi].add(blk_of_pc[jt])
            if falls and npc in blk_of_pc:
                norm_succs[bi].add(blk_of_pc[npc])
                succs[bi].add(blk_of_pc[npc])

        # Extract events, conds, and switches (propagating cmp-result local slots across blocks)
        blocks_events = [[] for _ in range(n_blks)]
        conds = []
        switches = []
        preds = {bi: [] for bi in range(n_blks)}
        for bi, ss in norm_succs.items():
            for sb in ss:
                preds[sb].append(bi)
        cmp_locals_out = [{} for _ in range(n_blks)]
        for bi, items in enumerate(blk_pcs):
            stk = []
            prev_cmp_domain = None
            cmp_locals = {}
            if preds[bi]:
                avail = [cmp_locals_out[p] for p in preds[bi] if cmp_locals_out[p]]
                if avail:
                    for k_slot, dom_v in avail[0].items():
                        if all(m.get(k_slot) == dom_v for m in avail[1:]):
                            cmp_locals[k_slot] = dom_v

            def pop_n(cnt):
                for _ in range(cnt):
                    if stk:
                        stk.pop()

            for pc, npc, op, info, _, _ in items:
                if op in (0xBC, 0xBD):
                    pop_n(1)
                    stk.append('NEW_ARR')
                elif op == 0x59:
                    top = stk[-1] if stk else 'O'
                    stk.append('DUP_INIT_ARR' if top == 'NEW_ARR' else top)
                elif 0x4F <= op <= 0x56:
                    pop_n(2 if op in (0x50, 0x52) else 1)
                    pop_n(1)
                    arr_tag = stk.pop() if stk else 'O'
                    if arr_tag != 'DUP_INIT_ARR':
                        acat = {
                            0x4F: 'I32', 0x51: 'I32', 0x50: 'W64', 0x52: 'W64',
                            0x53: 'L', 0x54: 'B', 0x55: 'C', 0x56: 'S',
                        }[op]
                        blocks_events[bi].append(('aput', acat))
                    prev_cmp_domain = None
                elif info is not None and info[0] == 'cmp':
                    prev_cmp_domain = info[1]
                    pop_n(2)
                    stk.append('CMP')
                elif info is not None and info[0] == 'call':
                    _, kind, c_own, c_nm, c_d = info
                    a_s, r_s = _desc_slots(c_d)
                    recv_tag = stk[-(a_s + 1)] if kind != 'static' and len(stk) >= a_s + 1 else 'O'
                    pop_n(a_s + (0 if kind == 'static' else 1))
                    stk.extend(['O'] * r_s)
                    if kind == 'static' and (c_own, c_nm, c_d) == ('java/lang/Long', 'compare', '(JJ)I'):
                        prev_cmp_domain = 'LONG'
                    elif kind == 'static' and c_own.endswith('$AscCmp') and c_nm in ('cmpl', 'cmpg') and c_d in ('(FF)I', '(DD)I'):
                        prev_cmp_domain = 'FLOAT' if c_d == '(FF)I' else 'DOUBLE'
                    else:
                        prev_cmp_domain = None
                    if (
                        mname == '<init>'
                        and kind == 'special'
                        and c_own == 'java/lang/Object'
                        and c_nm == '<init>'
                        and c_d == '()V'
                        and recv_tag == 'THIS'
                    ):
                        blocks_events[bi].append(('this_obj_init',))
                    else:
                        blocks_events[bi].append(info)
                elif info is not None and info[0] == 'indy':
                    a_s, r_s = _desc_slots(info[3])
                    pop_n(a_s)
                    stk.extend(['O'] * r_s)
                    blocks_events[bi].append(info)
                    prev_cmp_domain = None
                elif info is not None and info[0] in ('sput', 'iput'):
                    fk, f_own, f_nm, f_d = info
                    pop_n(2 if f_d in ('J', 'D') else 1)
                    if fk == 'iput':
                        pop_n(1)
                    blocks_events[bi].append(('fput', fk, f_own, f_nm, f_d))
                    prev_cmp_domain = None
                elif info is not None and info[0] == 'cond':
                    _, cop, ckind, tgt, fall_pc = info
                    dom = prev_cmp_domain if (0x99 <= cop <= 0x9E and prev_cmp_domain) else 'INT_OR_REF'
                    prev_cmp_domain = None
                    pop_n(1 if (0x99 <= cop <= 0x9E or cop in (0xC6, 0xC7)) else 2)
                    conds.append((dom, ckind))
                elif info is not None and info[0] == 'switch':
                    _, cases_pc, def_pc = info
                    cases_bi = {k: blk_of_pc[t] for k, t in cases_pc.items() if t in blk_of_pc}
                    def_bi = blk_of_pc.get(def_pc, -1)
                    switches.append((bi, cases_bi, def_bi))
                    pop_n(1)
                    prev_cmp_domain = None
                elif op == 0x2A and not (mflags & 0x0008):
                    stk.append('THIS')
                elif op == 0x36 or (0x3B <= op <= 0x3E) or (op == 0xC4 and code_bytes[pc + 1] == 0x36):
                    slot = (
                        code_bytes[pc + 1]
                        if op == 0x36
                        else ((op - 0x3B) if op <= 0x3E else struct.unpack_from('>H', code_bytes, pc + 2)[0])
                    )
                    pop_n(1)
                    if prev_cmp_domain:
                        cmp_locals[slot] = prev_cmp_domain
                    else:
                        cmp_locals.pop(slot, None)
                    prev_cmp_domain = None
                elif op == 0x15 or (0x1A <= op <= 0x1D) or (op == 0xC4 and code_bytes[pc + 1] == 0x15):
                    slot = (
                        code_bytes[pc + 1]
                        if op == 0x15
                        else ((op - 0x1A) if op <= 0x1D else struct.unpack_from('>H', code_bytes, pc + 2)[0])
                    )
                    stk.append('I')
                    prev_cmp_domain = cmp_locals.get(slot)
                elif op in (0x37, 0x38, 0x39, 0x3A, 0x84) or (0x3F <= op <= 0x4E):
                    if op in (0x37, 0x38, 0x39, 0x3A, 0x84):
                        slot = code_bytes[pc + 1]
                    elif op <= 0x42:
                        slot = op - 0x3F
                    elif op <= 0x46:
                        slot = op - 0x43
                    elif op <= 0x4A:
                        slot = op - 0x47
                    else:
                        slot = op - 0x4B
                    cmp_locals.pop(slot, None)
                    prev_cmp_domain = None
                else:
                    if op not in (0x00, 0x03):  # keep prev_cmp_domain across iconst_0 if javac emits `cmp; iconst_0; if_icmp*`
                        prev_cmp_domain = None
            cmp_locals_out[bi] = cmp_locals

        methods[(mname, mdesc)] = {
            'flags': mflags,
            'n_blocks': n_blks,
            'norm_succs': norm_succs,
            'succs': succs,
            'blocks_events': blocks_events,
            'conds': conds,
            'switches': switches,
        }

    return {
        'this': this_cls,
        'super': sup_cls,
        'interfaces': itfs,
        'flags': cflags,
        'fields': tuple(fields),
        'methods': methods,
    }


def scan_dex_method_cfg(dex, method):
    """Parse a tinydex DexMethod into basic-block CFG, conds, switches, and events."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes
    from droidasc.asc_core.utils.leb128 import read_sleb128, read_uleb128_fast

    off = method._code_off
    if off == 0:
        return None
    buf = dex.buf
    regs_cnt, ins_cnt = _H(buf, off)[0], _H(buf, off + 2)[0]
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2
    this_reg = (regs_cnt - ins_cnt) if (method.name == '<init>' and not (method.access_flags & 0x8)) else -1

    leaders = {0}
    try_ranges = []
    if tries_size > 0:
        t_off = end + (2 if (insns_size & 1) else 0)
        h_base = t_off + 8 * tries_size
        for ti in range(tries_size):
            s_u = _I(buf, t_off + 8 * ti)[0]
            c_u = _H(buf, t_off + 8 * ti + 4)[0]
            h_rel = _H(buf, t_off + 8 * ti + 6)[0]
            hp = h_base + h_rel
            h_sz, c = read_sleb128(buf, hp)
            hp += c
            h_ts = []
            for _ in range(abs(h_sz)):
                _, c = read_uleb128_fast(buf, hp)
                hp += c
                addr, c = read_uleb128_fast(buf, hp)
                hp += c
                leaders.add(addr)
                h_ts.append(addr)
            if h_sz <= 0:
                addr, _ = read_uleb128_fast(buf, hp)
                leaders.add(addr)
                h_ts.append(addr)
            leaders.add(s_u)
            if s_u + c_u < insns_size:
                leaders.add(s_u + c_u)
            try_ranges.append((s_u, s_u + c_u, tuple(h_ts)))

    insns = []
    pos = start
    while pos < end:
        u = (pos - start) // 2
        op = buf[pos]
        if op == 0x00 and buf[pos + 1] in (1, 2, 3):
            kind, count = buf[pos + 1], _H(buf, pos + 2)[0]
            units = count * 2 + 4 if kind == 1 else (count * 4 + 2 if kind == 2 else (_I(buf, pos + 4)[0] * count + 1) // 2 + 4)
            pos += units * 2
            continue
        known = dvm_opcodes.get(op)
        if known is None:
            break
        ulen = known.oplen
        jts = ()
        falls = True
        info = None
        if op == 0x28:
            t = u + _b(buf, pos + 1)[0]
            jts = (t,); falls = False; leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif op == 0x29:
            t = u + _h(buf, pos + 2)[0]
            jts = (t,); falls = False; leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif op == 0x2A:
            t = u + _i(buf, pos + 2)[0]
            jts = (t,); falls = False; leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif 0x2D <= op <= 0x31:
            va = buf[pos + 1]
            dom = {0x2D: 'FLOAT', 0x2E: 'FLOAT', 0x2F: 'DOUBLE', 0x30: 'DOUBLE', 0x31: 'LONG'}[op]
            info = ('cmp', va, dom)
        elif 0x32 <= op <= 0x3D:
            t = u + _h(buf, pos + 2)[0]
            jts = (t,); leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
            ckind = 'EQ_NE' if op in (0x32, 0x33, 0x38, 0x39) else 'ORD'
            reg_tested = buf[pos + 1] if op >= 0x38 else -1
            info = ('cond', op, ckind, reg_tested)
        elif op in (0x2B, 0x2C):
            pay_rel = _i(buf, pos + 2)[0]
            p = start + (u + pay_rel) * 2
            cases = {}
            def_u = u + ulen
            ts = [def_u]
            if start <= p < end and buf[p] == 0x00 and buf[p + 1] in (1, 2):
                pk, cnt = buf[p + 1], _H(buf, p + 2)[0]
                if pk == 1:
                    fk = _i(buf, p + 4)[0]
                    for k in range(cnt):
                        rel = _i(buf, p + 8 + 4 * k)[0]
                        tu = u + rel
                        ts.append(tu)
                        if tu != def_u:
                            cases[fk + k] = tu
                else:
                    for k in range(cnt):
                        kv = _i(buf, p + 4 + 4 * k)[0]
                        rel = _i(buf, p + 4 + 4 * cnt + 4 * k)[0]
                        tu = u + rel
                        ts.append(tu)
                        if tu != def_u:
                            cases[kv] = tu
            jts = tuple(ts)
            falls = False
            for tu in ts:
                leaders.add(tu)
            info = ('switch', cases, def_u)
        elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
            falls = False
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
            midx = _H(buf, pos + 2)[0]
            dm = dex.get_method(midx)
            od = dm.cls.fullname
            oi = od[1:-1] if od.startswith('L') else od
            pr = dm.prototype
            p_str = ''.join(pt.descriptor for pt in pr.parameters_type)
            r_str = dex.get_type(pr.return_type_idx).descriptor
            ikind = {
                0x6E: 'virtual', 0x74: 'virtual',
                0x6F: 'super',   0x75: 'super',
                0x70: 'direct',  0x76: 'direct',
                0x71: 'static',  0x77: 'static',
                0x72: 'interface', 0x78: 'interface',
            }[op]
            if (
                this_reg >= 0
                and op in (0x70, 0x76)
                and oi == 'java/lang/Object'
                and dm.name == '<init>'
                and p_str == ''
                and r_str == 'V'
                and ((_H(buf, pos + 4)[0] & 0xF) if op == 0x70 else _H(buf, pos + 4)[0]) == this_reg
            ):
                info = ('this_obj_init',)
            else:
                info = ('call', ikind, oi, dm.name, f'({p_str}){r_str}')
        elif 0x59 <= op <= 0x5F or 0x67 <= op <= 0x6D:
            fidx = _H(buf, pos + 2)[0]
            df = dex.get_field(fidx)
            od = df.cls.fullname
            oi = od[1:-1] if od.startswith('L') else od
            fk = 'iput' if op <= 0x5F else 'sput'
            info = ('fput', fk, oi, df.name, df.type.descriptor)
        elif 0x4B <= op <= 0x51:
            acat = {
                0x4B: 'I32', 0x4C: 'W64', 0x4D: 'L',
                0x4E: 'B', 0x4F: 'B', 0x50: 'C', 0x51: 'S',
            }[op]
            info = ('aput', acat)
        insns.append((u, pos, op, ulen, info, jts, falls))
        pos += ulen * 2

    sorted_leaders = sorted(u for u in leaders if 0 <= u < insns_size)
    blk_of_u = {lu: idx for idx, lu in enumerate(sorted_leaders)}
    n_blks = len(sorted_leaders) if sorted_leaders else 1
    blk_insns = [[] for _ in range(n_blks)]
    cur_b = 0
    for item in insns:
        if item[0] in blk_of_u:
            cur_b = blk_of_u[item[0]]
        blk_insns[cur_b].append(item)

    norm_succs = {bi: set() for bi in range(n_blks)}
    succs = {bi: set() for bi in range(n_blks)}
    for bi, items in enumerate(blk_insns):
        if not items:
            continue
        bu0 = items[0][0]
        for s_u, e_u, h_ts in try_ranges:
            if s_u <= bu0 < e_u:
                for ht in h_ts:
                    if ht in blk_of_u and ht != bu0:
                        succs[bi].add(blk_of_u[ht])
        lu, _, _, ulen, _, jts, falls = items[-1]
        for jt in jts:
            if jt in blk_of_u:
                norm_succs[bi].add(blk_of_u[jt])
                succs[bi].add(blk_of_u[jt])
        if falls and (lu + ulen) in blk_of_u:
            norm_succs[bi].add(blk_of_u[lu + ulen])
            succs[bi].add(blk_of_u[lu + ulen])

    blocks_events = [[] for _ in range(n_blks)]
    conds = []
    switches = []

    # Forward must-constant register propagation across basic blocks for JLS §15.28 constant folding
    def _sim_const_block(items, in_c: set):
        c_regs = set(in_c)
        c_arrs = set()
        for _, pos_i, op_i, _, _, _, _ in items:
            if op_i == 0x12:
                d_r = buf[pos_i + 1] & 0xF
                c_regs.add(d_r)
                c_arrs.discard(d_r)
            elif 0x13 <= op_i <= 0x1B:
                d_r = buf[pos_i + 1]
                c_regs.add(d_r)
                c_arrs.discard(d_r)
                if 0x16 <= op_i <= 0x19:
                    c_regs.add(d_r + 1)
                    c_arrs.discard(d_r + 1)
            elif op_i in (0x01, 0x04, 0x07) or (0x7B <= op_i <= 0x8F):
                d_r = buf[pos_i + 1] & 0xF
                s_r = (buf[pos_i + 1] >> 4) & 0xF
                src_wide = op_i == 0x04 or op_i in (0x7D, 0x7E, 0x80, 0x84, 0x85, 0x86, 0x8A, 0x8B, 0x8C)
                dst_wide = op_i == 0x04 or op_i in (0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B)
                is_c = (s_r in c_regs) and (not src_wide or (s_r + 1) in c_regs)
                if is_c:
                    c_regs.add(d_r)
                    if dst_wide:
                        c_regs.add(d_r + 1)
                else:
                    c_regs.discard(d_r)
                    if dst_wide:
                        c_regs.discard(d_r + 1)
                if op_i in (0x01, 0x04, 0x07) and s_r in c_arrs:
                    c_arrs.add(d_r)
                else:
                    c_arrs.discard(d_r)
            elif op_i in (0x02, 0x05, 0x08):
                d_r = buf[pos_i + 1]
                s_r = _H(buf, pos_i + 2)[0]
                w = op_i == 0x05
                is_c = (s_r in c_regs) and (not w or (s_r + 1) in c_regs)
                if is_c:
                    c_regs.add(d_r)
                    if w:
                        c_regs.add(d_r + 1)
                else:
                    c_regs.discard(d_r)
                    if w:
                        c_regs.discard(d_r + 1)
                c_arrs.discard(d_r)
            elif op_i in (0x03, 0x06, 0x09):
                d_r = _H(buf, pos_i + 2)[0]
                s_r = _H(buf, pos_i + 4)[0]
                w = op_i == 0x06
                is_c = (s_r in c_regs) and (not w or (s_r + 1) in c_regs)
                if is_c:
                    c_regs.add(d_r)
                    if w:
                        c_regs.add(d_r + 1)
                else:
                    c_regs.discard(d_r)
                    if w:
                        c_regs.discard(d_r + 1)
                c_arrs.discard(d_r)
            elif op_i == 0x23:
                d_r = buf[pos_i + 1] & 0xF
                sz_r = (buf[pos_i + 1] >> 4) & 0xF
                c_regs.discard(d_r)
                if sz_r in c_regs:
                    c_arrs.add(d_r)
                else:
                    c_arrs.discard(d_r)
            elif op_i == 0x21:
                d_r = buf[pos_i + 1] & 0xF
                a_r = (buf[pos_i + 1] >> 4) & 0xF
                c_arrs.discard(d_r)
                if a_r in c_arrs:
                    c_regs.add(d_r)
                else:
                    c_regs.discard(d_r)
            elif 0xB0 <= op_i <= 0xCF:
                d_r = buf[pos_i + 1] & 0xF
                s_r = (buf[pos_i + 1] >> 4) & 0xF
                is_div = op_i in (0xB3, 0xB4, 0xBE, 0xBF)
                w = (0xBB <= op_i <= 0xC5) or (0xCB <= op_i <= 0xCF)
                s_wide = (0xBB <= op_i <= 0xC2) or (0xCB <= op_i <= 0xCF)
                is_c = (
                    not is_div
                    and d_r in c_regs
                    and (not w or (d_r + 1) in c_regs)
                    and s_r in c_regs
                    and (not s_wide or (s_r + 1) in c_regs)
                )
                if is_c:
                    c_regs.add(d_r)
                    if w:
                        c_regs.add(d_r + 1)
                else:
                    c_regs.discard(d_r)
                    if w:
                        c_regs.discard(d_r + 1)
                c_arrs.discard(d_r)
            elif 0xD0 <= op_i <= 0xD7:
                d_r = buf[pos_i + 1] & 0xF
                s_r = (buf[pos_i + 1] >> 4) & 0xF
                is_div = op_i in (0xD3, 0xD4)
                if not is_div and s_r in c_regs:
                    c_regs.add(d_r)
                else:
                    c_regs.discard(d_r)
                c_arrs.discard(d_r)
            elif 0x52 <= op_i <= 0x58:
                d_r = buf[pos_i + 1] & 0xF
                c_regs.discard(d_r)
                if op_i == 0x53:
                    c_regs.discard(d_r + 1)
                c_arrs.discard(d_r)
            elif 0x90 <= op_i <= 0xAF:
                d_r = buf[pos_i + 1]
                b_r, c_r = buf[pos_i + 2], buf[pos_i + 3]
                is_div = op_i in (0x93, 0x94, 0x9E, 0x9F)
                w = (0x9B <= op_i <= 0xA5) or (0xAB <= op_i <= 0xAF)
                c_wide = (0x9B <= op_i <= 0xA2) or (0xAB <= op_i <= 0xAF)
                is_c = (
                    not is_div
                    and b_r in c_regs
                    and (not w or (b_r + 1) in c_regs)
                    and c_r in c_regs
                    and (not c_wide or (c_r + 1) in c_regs)
                )
                if is_c:
                    c_regs.add(d_r)
                    if w:
                        c_regs.add(d_r + 1)
                else:
                    c_regs.discard(d_r)
                    if w:
                        c_regs.discard(d_r + 1)
                c_arrs.discard(d_r)
            elif 0xD8 <= op_i <= 0xE2:
                d_r = buf[pos_i + 1]
                b_r = buf[pos_i + 2]
                is_div = op_i in (0xDB, 0xDC)
                if not is_div and b_r in c_regs:
                    c_regs.add(d_r)
                else:
                    c_regs.discard(d_r)
                c_arrs.discard(d_r)
            elif op_i in (0x0A, 0x0B, 0x0C, 0x0D) or (0x2D <= op_i <= 0x31) or (0x44 <= op_i <= 0x4A) or (0x60 <= op_i <= 0x66) or op_i in (0x1C, 0x1F, 0x20, 0x22):
                d_r = buf[pos_i + 1] if op_i != 0x20 else (buf[pos_i + 1] & 0xF)
                if op_i in (0x2D, 0x2E, 0x2F, 0x30, 0x31):
                    b_r, c_r = buf[pos_i + 2], buf[pos_i + 3]
                    w = op_i in (0x2F, 0x30, 0x31)
                    if b_r in c_regs and c_r in c_regs and (not w or ((b_r + 1) in c_regs and (c_r + 1) in c_regs)):
                        c_regs.add(d_r)
                    else:
                        c_regs.discard(d_r)
                else:
                    c_regs.discard(d_r)
                    if op_i in (0x0B, 0x45, 0x61):
                        c_regs.discard(d_r + 1)
                c_arrs.discard(d_r)
        return c_regs

    in_const_of = {0: set()}
    out_const_of = {}
    c_work = collections.deque([0])
    while c_work:
        cbi = c_work.popleft()
        new_out = _sim_const_block(blk_insns[cbi], in_const_of[cbi])
        if out_const_of.get(cbi) == new_out:
            continue
        out_const_of[cbi] = new_out
        for sbi in succs[cbi]:
            if sbi not in in_const_of:
                in_const_of[sbi] = set(new_out)
                c_work.append(sbi)
            else:
                inter = in_const_of[sbi] & new_out
                if inter != in_const_of[sbi]:
                    in_const_of[sbi] = inter
                    c_work.append(sbi)

    for bi, items in enumerate(blk_insns):
        cmp_regs = {}
        const_regs = set(in_const_of.get(bi, ()))
        const_len_arrs = set()
        pending_call_cmp_dom = None
        for u, pos, op, ulen, info, _, _ in items:
            if info is not None:
                tag = info[0]
                if tag == 'cmp':
                    src_b, src_c = buf[pos + 2], buf[pos + 3]
                    w_cmp = info[2] in ('LONG', 'DOUBLE')
                    both_const = (
                        (src_b in const_regs)
                        and (src_c in const_regs)
                        and (not w_cmp or ((src_b + 1) in const_regs and (src_c + 1) in const_regs))
                    )
                    cmp_regs[info[1]] = (info[2], both_const)
                    pending_call_cmp_dom = None
                elif tag == 'cond':
                    _, cop, ckind, r_t = info
                    if cop >= 0x38 and r_t in cmp_regs:
                        dom, both_const = cmp_regs[r_t]
                        if both_const:
                            continue
                    elif cop < 0x38 and (buf[pos + 1] & 0xF) in const_regs and ((buf[pos + 1] >> 4) & 0xF) in const_regs:
                        continue
                    elif cop >= 0x38 and r_t in const_regs:
                        continue
                    else:
                        dom = 'INT_OR_REF'
                    conds.append((dom, ckind))
                    pending_call_cmp_dom = None
                elif tag == 'switch':
                    _, cases_u, def_u = info
                    cases_bi = {k: blk_of_u[tu] for k, tu in cases_u.items() if tu in blk_of_u}
                    def_bi = blk_of_u.get(def_u, -1)
                    switches.append((bi, cases_bi, def_bi))
                    pending_call_cmp_dom = None
                elif tag in ('call', 'fput', 'aput', 'this_obj_init'):
                    blocks_events[bi].append(info)
                    if info == ('call', 'static', 'java/lang/Long', 'compare', '(JJ)I'):
                        pending_call_cmp_dom = 'LONG'
                    else:
                        pending_call_cmp_dom = None
            # Track constant registers & invalidate overwritten cmp_regs
            const_regs = _sim_const_block([(u, pos, op, ulen, info, (), True)], const_regs)
            if op == 0x12:
                d_r = buf[pos + 1] & 0xF
                cmp_regs.pop(d_r, None)
                const_len_arrs.discard(d_r)
                pending_call_cmp_dom = None
            elif 0x13 <= op <= 0x1B:
                d_r = buf[pos + 1]
                cmp_regs.pop(d_r, None)
                const_len_arrs.discard(d_r)
                pending_call_cmp_dom = None
            elif op in (0x01, 0x04, 0x07) or (0x7B <= op <= 0x8F):
                d_r = buf[pos + 1] & 0xF
                s_r = (buf[pos + 1] >> 4) & 0xF
                cmp_regs.pop(d_r, None)
                if op in (0x01, 0x04, 0x07) and s_r in const_len_arrs:
                    const_len_arrs.add(d_r)
                else:
                    const_len_arrs.discard(d_r)
                pending_call_cmp_dom = None
            elif op == 0x23:
                d_r = buf[pos + 1] & 0xF
                sz_r = (buf[pos + 1] >> 4) & 0xF
                cmp_regs.pop(d_r, None)
                if sz_r in const_regs:
                    const_len_arrs.add(d_r)
                else:
                    const_len_arrs.discard(d_r)
                pending_call_cmp_dom = None
            elif op == 0x21:
                d_r = buf[pos + 1] & 0xF
                a_r = (buf[pos + 1] >> 4) & 0xF
                cmp_regs.pop(d_r, None)
                const_len_arrs.discard(d_r)
                if a_r in const_len_arrs:
                    const_regs.add(d_r)
                pending_call_cmp_dom = None
            elif (0x52 <= op <= 0x58) or (0xB0 <= op <= 0xD7):
                d_r = buf[pos + 1] & 0xF
                cmp_regs.pop(d_r, None)
                const_len_arrs.discard(d_r)
                pending_call_cmp_dom = None
            elif op in (0x0A, 0x0B, 0x0C, 0x0D) or (0x2D <= op <= 0x31) or (0x44 <= op <= 0x4A) or (0x60 <= op <= 0x66) or (0x90 <= op <= 0xAF) or (0xD8 <= op <= 0xE2):
                d_r = buf[pos + 1]
                if op == 0x0A and pending_call_cmp_dom is not None:
                    cmp_regs[d_r] = (pending_call_cmp_dom, False)
                elif not (0x2D <= op <= 0x31):
                    cmp_regs.pop(d_r, None)
                const_len_arrs.discard(d_r)
                pending_call_cmp_dom = None

    return {
        'n_blocks': n_blks,
        'norm_succs': norm_succs,
        'succs': succs,
        'blocks_events': blocks_events,
        'conds': conds,
        'switches': switches,
    }


def compare_cfg(model: dict, out_dir: Path, classpath: str = None):
    """Compare static CFG invariants between DEX methods and compiled .class methods."""
    from dadguard.decompiler import enums, util
    from droidasc.asc_client import platform_api
    from droidasc.gates.invoke_check import _ClasspathLookup

    plat = platform_api.get()
    cp_lookup = _ClasspathLookup(classpath)
    cls_records = model['cls_records']
    bin_name_of = model['bin_name_of']
    dex_desc_of_bin = model['dex_desc_of_bin']

    compiled_classes = {}
    for root, _, fs in os.walk(out_dir):
        for f in fs:
            if f.endswith('.class'):
                path = Path(root) / f
                parsed = parse_class_cfg(path.read_bytes())
                if parsed is not None:
                    if parsed['this'] not in dex_desc_of_bin:
                        parsed['class_path'] = path
                    compiled_classes[parsed['this']] = parsed

    anon_compiled = {
        bname: cinfo for bname, cinfo in compiled_classes.items() if bname not in dex_desc_of_bin
    }

    relocate_unnamed = bool(model.get('relocate_unnamed'))

    def unmap_bin(bname: str) -> str:
        d = dex_desc_of_bin.get(bname)
        if d is not None:
            return d[1:-1]
        if bname in anon_compiled:
            return f'@anon:{bname}'
        if relocate_unnamed and bname.startswith('asc_unnamed/') and '/' not in bname[12:]:
            return bname[12:]
        return bname

    def unmap_desc(d: str) -> str:
        if 'L' not in d:
            return d
        return _DESC_CLASS_RE.sub(lambda m: f'L{unmap_bin(m.group(1))};', d)

    enum_descs = {d for d, (_, _, _, flags) in cls_records.items() if (flags & 0x4000)}
    dex_fields_map = {
        d: tuple((f.name, f.type.descriptor, f.access_flags) for f in cd.fields)
        for d, (_, _, cd, _) in cls_records.items()
    }
    ancestors_cache = {}
    f_resolve_cache = {}

    def get_hierarchy(cur: str):
        if cur.startswith('['):
            return 'Ljava/lang/Object;', ('Ljava/lang/Cloneable;', 'Ljava/io/Serializable;')
        if cur.startswith('L@anon:') and cur.endswith(';'):
            ac = anon_compiled[cur[7:-1]]
            sup = f"L{unmap_bin(ac['super'])};" if ac['super'] else None
            itfs = tuple(f"L{unmap_bin(i)};" for i in ac['interfaces'])
            return sup, itfs
        if cur in cls_records:
            dx, _, cd, _ = cls_records[cur]
            sup = dx.get_type(cd.superclass_idx).descriptor if cd.superclass_idx != 0xFFFFFFFF else None
            itfs = tuple(dx.get_type(ti).descriptor for ti in cd.interface_type_idxs)
            return sup, itfs
        cph = cp_lookup.get(cur)
        if cph is not None:
            return cph[0], cph[1]
        pcls = plat.cls(cur)
        if pcls is not None:
            return pcls[1], tuple(pcls[2])
        return None, ()

    def ancestors(desc_s: str) -> frozenset:
        res = ancestors_cache.get(desc_s)
        if res is not None:
            return res
        seen = {desc_s, 'Ljava/lang/Object;'}
        q = [desc_s]
        while q and len(seen) < 256:
            cur = q.pop()
            sup, itfs = get_hierarchy(cur)
            for nxt in ([sup] if sup else []) + list(itfs):
                if nxt and nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        res = frozenset(seen)
        ancestors_cache[desc_s] = res
        return res

    def is_sub_desc(sub_d: str, sup_d: str) -> bool:
        if sub_d == sup_d or sup_d == 'Ljava/lang/Object;':
            return True
        if sub_d.startswith('[') and sup_d in ('Ljava/io/Serializable;', 'Ljava/lang/Cloneable;'):
            return True
        if sub_d.startswith('[') and sup_d.startswith('['):
            return is_sub_desc(sub_d[1:], sup_d[1:])
        if sub_d.startswith('L') and sup_d.startswith('L'):
            return sup_d in ancestors(sub_d)
        return False

    def same_hierarchy(oa: str, ob: str) -> bool:
        if oa == ob:
            return True
        da = oa if oa.startswith('[') else f'L{oa};'
        db = ob if ob.startswith('[') else f'L{ob};'
        return is_sub_desc(da, db) or is_sub_desc(db, da)

    def is_enum_owner(owner_int: str) -> bool:
        d = f'L{owner_int};'
        if d in enum_descs:
            return True
        cph = cp_lookup.get(d)
        if cph is not None and cph[0] == 'Ljava/lang/Enum;':
            return True
        pcls = plat.cls(d)
        return bool(pcls is not None and pcls[1] == 'Ljava/lang/Enum;')

    def resolve_field(owner_int: str, fname: str, fdesc: str, is_cls_side: bool):
        key = (owner_int, fname, fdesc, is_cls_side)
        if key in f_resolve_cache:
            return f_resolve_cache[key]
        start_d = owner_int if owner_int.startswith('[') else f'L{owner_int};'
        seen = set()
        q = collections.deque([start_d])
        while q:
            cur = q.popleft()
            if not cur or cur in seen:
                continue
            seen.add(cur)
            if cur in dex_fields_map:
                for dfn, dfd, dfl in dex_fields_map[cur]:
                    shown = util.field_name(dfn, cur, dfd)
                    if (shown if is_cls_side else dfn) == fname and (dfd == fdesc or is_sub_desc(dfd, fdesc) or is_sub_desc(fdesc, dfd)):
                        res = (cur, shown, dfd, dfl)
                        f_resolve_cache[key] = res
                        return res
            elif cur.startswith('L@anon:'):
                ac = anon_compiled[cur[7:-1]]
                for cfn, cfd, cfl in ac.get('fields', ()):
                    ufd = unmap_desc(cfd)
                    if cfn == fname and ufd == fdesc:
                        res = (cur, cfn, ufd, cfl)
                        f_resolve_cache[key] = res
                        return res
            else:
                cph = cp_lookup.get(cur)
                if cph is not None and len(cph) >= 4:
                    for cfn, cfd, cfl in cph[3]:
                        if cfn == fname:
                            res = (cur, cfn, cfd, cfl)
                            f_resolve_cache[key] = res
                            return res
            sup, itfs = get_hierarchy(cur)
            for itf in itfs:
                q.append(itf)
            if sup:
                q.append(sup)
        res = (start_d, util.field_name(fname, start_d, fdesc) if not is_cls_side else fname, fdesc, 0)
        f_resolve_cache[key] = res
        return res

    stats = collections.Counter()
    sugar = collections.Counter()
    cond_shifts = []
    switch_shifts = []
    loop_shifts = []
    path_shifts = []

    try:
        prev_dex = None
        callbacks = _anonymous_callbacks(model, compiled_classes, anon_compiled)
        stats['anonymous_bodies_matched'] = len(callbacks)
        for bin_name, cinfo in sorted(compiled_classes.items()):
            desc = dex_desc_of_bin.get(bin_name) or callbacks.get(bin_name)
            if desc is None or desc not in cls_records:
                continue
            dex, cons, cdef, cdef_flags = cls_records[desc]
            if dex is not prev_dex:
                prev_dex = dex
                enums._tables.clear()
            util.set_constructions(cons)

            sup_desc = dex.get_type(cdef.superclass_idx).descriptor if cdef.superclass_idx != 0xFFFFFFFF else None
            is_enum = bool(cdef_flags & 0x4000) and sup_desc == 'Ljava/lang/Enum;'
            static_twins, inst_twins = enums._twins_of(desc)
            top_dex_prefix = desc[1:-1].split('$', 1)[0] + '$'

            dex_methods = {}
            for m in cdef.methods:
                if m._code_off == 0:
                    continue
                pr = dex.get_prototype(m.proto_idx)
                p_str = ''.join(p.descriptor for p in pr.parameters_type)
                r_str = dex.get_type(pr.return_type_idx).descriptor
                raw_desc = f'({p_str}){r_str}'
                mn = m.name
                if mn in ('<init>', '<clinit>'):
                    cmn = mn
                else:
                    sh = util.java_name(mn)
                    if m.access_flags & 0x8:
                        cmn = static_twins.get((mn, raw_desc)) or enums.static_name(desc, mn, raw_desc) or sh
                    else:
                        cmn = inst_twins.get((mn, raw_desc)) or enums.inherited_instance_twin_name(desc, mn, raw_desc) or sh
                dex_methods[(cmn, raw_desc)] = m
                if is_enum and mn == '<init>':
                    ps = enums._parameter_types(raw_desc)
                    st = [p for ip, p in enumerate(ps) if ip not in (0, 1)]
                    dex_methods.setdefault(('<init>', f"(Ljava/lang/String;I{''.join(st)})V"), m)

            for (cmname, cmdesc), cm_cfg in cinfo['methods'].items():
                if cm_cfg['flags'] & 0x1000 or (bin_name in callbacks and cmname.startswith('<')):
                    continue
                if is_enum and cmname in ('<clinit>', 'values', 'valueOf'):
                    continue
                unmapped_cmdesc = unmap_desc(cmdesc)
                dm = dex_methods.get((cmname, unmapped_cmdesc))
                if dm is None:
                    continue
                dm_cfg = scan_dex_method_cfg(dex, dm)
                if dm_cfg is None:
                    continue

                asc_static_bin = f'{bin_name}$AscStatic'
                if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                    as_m = anon_compiled[asc_static_bin]['methods'].get(('<clinit>', '()V'))
                    if as_m is not None:
                        cm_cfg = as_m

                stats['compared_methods'] += 1

                # Detect structural sugar modes on this method
                c_all_evs = [ev for b in cm_cfg['blocks_events'] for ev in b]
                d_all_evs = [ev for b in dm_cfg['blocks_events'] for ev in b]
                has_dispatch = any(
                    ev[0] == 'call' and (ev[2], ev[3], ev[4]) == ('java/lang/IllegalStateException', '<init>', '()V')
                    for ev in c_all_evs
                )
                has_str_switch = bool(cm_cfg['switches']) and any(
                    ev[0] == 'call' and (ev[2], ev[3], ev[4]) == ('java/lang/String', 'hashCode', '()I')
                    for ev in c_all_evs
                )
                has_enum_switch = bool(cm_cfg['switches']) and any(
                    ev[0] == 'call' and ev[3] == 'ordinal' and ev[4] == '()I'
                    for ev in c_all_evs
                )
                has_twr = any(
                    ev[0] == 'call' and (ev[2], ev[3], ev[4]) == ('java/lang/Throwable', 'addSuppressed', '(Ljava/lang/Throwable;)V')
                    for ev in c_all_evs
                )
                has_inlined_anon = any(
                    ev[0] == 'call'
                    and ev[3] == '<init>'
                    and ev[2].startswith(top_dex_prefix)
                    and f'L{ev[2]};' in cls_records
                    and bin_name_of.get(f'L{ev[2]};') not in compiled_classes
                    for ev in d_all_evs
                ) or any(ev[0] == 'indy' and ev[1] == 'java/lang/invoke/LambdaMetafactory' for ev in c_all_evs)

                if has_inlined_anon:
                    sugar['inlined_anon_or_lambda_skipped'] += 1
                    continue

                # --- Invariant 1: Loop / cyclic SCC preservation ---
                d_loops, d_loop_nodes = _tarjan_loop_sccs(dm_cfg['n_blocks'], dm_cfg['norm_succs'])
                c_loops, c_loop_nodes = _tarjan_loop_sccs(cm_cfg['n_blocks'], cm_cfg['norm_succs'])
                if d_loops > 0 and c_loops == 0:
                    loop_shifts.append((bin_name, cmname, cmdesc, ('loop_lost', d_loops, c_loops)))
                elif d_loops == 0 and c_loops > 0 and not has_dispatch:
                    loop_shifts.append((bin_name, cmname, cmdesc, ('spurious_loop_added', d_loops, c_loops)))
                else:
                    stats['loop_ok_methods'] += 1

                # --- Invariant 2: Conditional jump domain/kind compatibility ---
                # Flag if non-INT_OR_REF domain (LONG/FLOAT/DOUBLE) disappeared or mutated,
                # OR if method has single conditional in both DEX and .class whose EQ_NE vs ORD kind mutated!
                d_conds = dm_cfg['conds']
                c_conds = cm_cfg['conds']
                if not has_dispatch and not has_str_switch and not has_enum_switch and not has_twr:
                    d_non_int = collections.Counter(dom for dom, _ in d_conds if dom != 'INT_OR_REF')
                    c_non_int = collections.Counter(dom for dom, _ in c_conds if dom != 'INT_OR_REF')
                    if any(c_non_int[dom] == 0 and cnt > 0 for dom, cnt in d_non_int.items()) and c_conds:
                        cond_shifts.append((bin_name, cmname, cmdesc, ('domain_lost', dict(d_non_int), dict(c_non_int))))
                    elif len(d_conds) == 1 and len(c_conds) == 1 and d_conds[0] != c_conds[0]:
                        cond_shifts.append((bin_name, cmname, cmdesc, ('single_cond_kind_shift', d_conds[0], c_conds[0])))
                    else:
                        stats['cond_ok_methods'] += 1

                # --- Invariant 3: Integer switch key-set & per-case first event ---
                d_sws = dm_cfg['switches']
                c_sws = cm_cfg['switches']
                sw_keys_matched = False
                if d_sws and c_sws and not has_dispatch and not has_str_switch and not has_enum_switch:
                    if len(d_sws) == 1 and len(c_sws) == 1:
                        _, d_cases, _ = d_sws[0]
                        _, c_cases, _ = c_sws[0]
                        if set(d_cases.keys()) != set(c_cases.keys()):
                            switch_shifts.append(
                                (bin_name, cmname, cmdesc, ('case_keys_differ', sorted(d_cases), sorted(c_cases)))
                            )
                        else:
                            sw_keys_matched = True

                # --- Invariant 4: Cross-branch event -> branch -> event mutual exclusion & reachability ---
                if not has_dispatch and not has_twr and (dm_cfg['n_blocks'] > 1 or sw_keys_matched) and (cm_cfg['n_blocks'] > 1 or sw_keys_matched):
                    has_sb_d = any(ev[0] == 'call' and is_string_builder(ev[2], ev[3]) for ev in d_all_evs)
                    has_sb_c = any(
                        (ev[0] == 'indy' and ev[1] == 'java/lang/invoke/StringConcatFactory')
                        or (ev[0] == 'call' and is_string_builder(unmap_bin(ev[2]), ev[3]))
                        for ev in c_all_evs
                    )

                    def _norm_ev(ev, is_cls):
                        if ev[0] == 'this_obj_init' or ev[0] == 'indy':
                            return None
                        if ev[0] == 'aput':
                            return ('aput', ev[1])
                        if ev[0] == 'fput':
                            _, fk, o, fn, fd = ev
                            uo = unmap_bin(o) if is_cls else o
                            ufd = unmap_desc(fd) if is_cls else fd
                            if uo.startswith('@anon:'):
                                return None
                            decl_d, shown_fn, _, rfl = resolve_field(uo, fn, ufd, is_cls)
                            if rfl & 0x1000:
                                return None
                            return ('fput', fk, decl_d, shown_fn)
                        _, ck, o, n, d = ev
                        uo = unmap_bin(o) if is_cls else o
                        ud = unmap_desc(d) if is_cls else d
                        if is_boxing(uo, n, ud):
                            return None
                        if (uo, n, ud) in (
                            ('java/lang/Long', 'compare', '(JJ)I'),
                            ('java/lang/Float', 'compare', '(FF)I'),
                            ('java/lang/Double', 'compare', '(DD)I'),
                            ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'),
                            ('java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'),
                            ('java/lang/Object', 'getClass', '()Ljava/lang/Class;'),
                            ('java/lang/Class', 'getName', '()Ljava/lang/String;'),
                            ('java/lang/Class', 'forName', '(Ljava/lang/String;)Ljava/lang/Class;'),
                        ):
                            return None
                        if (
                            n == 'asc_rethrow'
                            or (uo.endswith('$AscThrows') and n == 'declared')
                            or (uo.endswith('$AscCmp') and n in ('cmpl', 'cmpg'))
                            or (uo.endswith('$AscClass') and n == 'of' and ud == '(Ljava/lang/String;)Ljava/lang/Class;')
                        ):
                            return None
                        if is_string_builder(uo, n) and (has_sb_c if not is_cls else has_sb_d):
                            return None
                        if (n == 'ordinal' and ud == '()I' and is_enum_owner(uo)) or (
                            n == 'values' and ud == f'()[L{uo};' and is_enum_owner(uo)
                        ) or (n == 'clone' and ud == '()Ljava/lang/Object;' and uo.startswith('[L')):
                            return None
                        jn = n if (is_cls or n in ('<init>', '<clinit>')) else util.java_name(n)
                        if cmname == '<init>' and jn == '<init>' and same_hierarchy(uo, desc[1:-1]):
                            return None
                        return ('call', jn == '<init>', ck == 'static', jn, len(split_params(ud)[0]))

                    d_ev_blks = [[x for e in b for x in (_norm_ev(e, False),) if x is not None] for b in dm_cfg['blocks_events']]
                    c_ev_blks = [[x for e in b for x in (_norm_ev(e, True),) if x is not None] for b in cm_cfg['blocks_events']]
                    d_flat = [(bi, ei, s) for bi, b in enumerate(d_ev_blks) for ei, s in enumerate(b)]
                    c_flat = [(bi, ei, s) for bi, b in enumerate(c_ev_blks) for ei, s in enumerate(b)]
                    d_cnt = collections.Counter(s for _, _, s in d_flat)
                    c_cnt = collections.Counter(s for _, _, s in c_flat)
                    uniq_sigs = [s for s, cnt in d_cnt.items() if cnt == 1 and c_cnt[s] == 1]
                    uniq_set = set(uniq_sigs)

                    if sw_keys_matched:
                        _, d_cases, d_def = d_sws[0]
                        _, c_cases, c_def = c_sws[0]

                        def _case_first_ev(start_bi, def_bi, ev_blks, succ_map):
                            cur = start_bi
                            seen_b = set()
                            for _ in range(8):
                                if cur < 0 or cur == def_bi or cur in seen_b:
                                    return None
                                seen_b.add(cur)
                                if ev_blks[cur]:
                                    return ev_blks[cur][0]
                                nxts = succ_map.get(cur, ())
                                if len(nxts) != 1:
                                    return None
                                cur = next(iter(nxts))
                            return None

                        sw_swap = None
                        for k in sorted(d_cases):
                            dev = _case_first_ev(d_cases[k], d_def, d_ev_blks, dm_cfg['succs'])
                            cev = _case_first_ev(c_cases[k], c_def, c_ev_blks, cm_cfg['succs'])
                            if dev in uniq_set and cev in uniq_set and dev != cev:
                                sw_swap = ('case_target_swapped', k, dev, cev)
                                break
                        if sw_swap is not None:
                            switch_shifts.append((bin_name, cmname, cmdesc, sw_swap))
                        else:
                            stats['switch_ok_methods'] += 1

                    if 2 <= len(uniq_sigs) <= 64 and dm_cfg['n_blocks'] > 1 and cm_cfg['n_blocks'] > 1:
                        d_pos = {s: (bi, ei) for bi, ei, s in d_flat if s in uniq_set}
                        c_pos = {s: (bi, ei) for bi, ei, s in c_flat if s in uniq_set}
                        d_reach = _reachable_map(dm_cfg['n_blocks'], dm_cfg['norm_succs'])
                        c_reach = _reachable_map(cm_cfg['n_blocks'], cm_cfg['norm_succs'])

                        def _can_follow(pos_map, reach_map, sa, sb):
                            ba, ea = pos_map[sa]
                            bb, eb = pos_map[sb]
                            if ba == bb:
                                return ea < eb or (ba in reach_map[ba])
                            return bb in reach_map[ba]

                        found_path_shift = None
                        for idx_a in range(len(uniq_sigs)):
                            sa = uniq_sigs[idx_a]
                            for idx_b in range(idx_a + 1, len(uniq_sigs)):
                                sb = uniq_sigs[idx_b]
                                d_ab = _can_follow(d_pos, d_reach, sa, sb)
                                d_ba = _can_follow(d_pos, d_reach, sb, sa)
                                c_ab = _can_follow(c_pos, c_reach, sa, sb)
                                c_ba = _can_follow(c_pos, c_reach, sb, sa)
                                if not d_ab and not d_ba and (c_ab or c_ba):
                                    found_path_shift = ('branch_fallthrough_leak', sa, sb, (c_ab, c_ba))
                                    break
                                if d_ab and not d_ba and not c_ab:
                                    found_path_shift = ('reachable_path_severed', sa, sb)
                                    break
                                if d_ba and not d_ab and not c_ba:
                                    found_path_shift = ('reachable_path_severed', sb, sa)
                                    break
                            if found_path_shift:
                                break
                        if found_path_shift:
                            path_shifts.append((bin_name, cmname, cmdesc, found_path_shift))
                        else:
                            stats['path_ok_methods'] += 1
    finally:
        cp_lookup.close()

    return {
        'stats': stats,
        'sugar': sugar,
        'cond_shifts': cond_shifts,
        'switch_shifts': switch_shifts,
        'loop_shifts': loop_shifts,
        'path_shifts': path_shifts,
    }


# ---------------------------------------------------------------------------
# Stage 2B: Differential Execution Engine (TinyDexInterpreter vs OpenJDK JVM)
# ---------------------------------------------------------------------------


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _s64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v >= 0x8000000000000000 else v


def _u64(v: int) -> int:
    return v & 0xFFFFFFFFFFFFFFFF


def _s8(v: int) -> int:
    v &= 0xFF
    return v - 256 if v >= 128 else v


def _s16(v: int) -> int:
    v &= 0xFFFF
    return v - 65536 if v >= 32768 else v


def _f32_to_bits(val: float) -> int:
    return struct.unpack('<I', struct.pack('<f', val))[0]


def _bits_to_f32(bits: int) -> float:
    return struct.unpack('<f', struct.pack('<I', bits & 0xFFFFFFFF))[0]


def _f64_to_bits(val: float) -> int:
    return struct.unpack('<Q', struct.pack('<d', val))[0]


def _bits_to_f64(bits: int) -> float:
    return struct.unpack('<d', struct.pack('<Q', bits & 0xFFFFFFFFFFFFFFFF))[0]


def _canon_f32_bits(bits: int) -> int:
    bits &= 0xFFFFFFFF
    if (bits & 0x7F800000) == 0x7F800000 and (bits & 0x007FFFFF) != 0:
        return 0x7FC00000
    return bits


def _canon_f64_bits(bits: int) -> int:
    bits &= 0xFFFFFFFFFFFFFFFF
    if (bits & 0x7FF0000000000000) == 0x7FF0000000000000 and (bits & 0x000FFFFFFFFFFFFF) != 0:
        return 0x7FF8000000000000
    return bits


def _idiv32(a: int, b: int) -> int:
    a, b = _s32(a), _s32(b)
    if a == -0x80000000 and b == -1:
        return -0x80000000
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _irem32(a: int, b: int) -> int:
    a, b = _s32(a), _s32(b)
    if a == -0x80000000 and b == -1:
        return 0
    r = abs(a) % abs(b)
    return -r if a < 0 else r


def _idiv64(a: int, b: int) -> int:
    a, b = _s64(a), _s64(b)
    if a == -0x8000000000000000 and b == -1:
        return -0x8000000000000000
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _irem64(a: int, b: int) -> int:
    a, b = _s64(a), _s64(b)
    if a == -0x8000000000000000 and b == -1:
        return 0
    r = abs(a) % abs(b)
    return -r if a < 0 else r


def _float_to_int(val: float, bits: int = 32) -> int:
    if math.isnan(val):
        return 0
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    if val >= hi:
        return hi
    if val <= lo:
        return lo
    return int(val)


class _DalvikException(Exception):
    def __init__(self, exc_desc: str):
        super().__init__(exc_desc)
        self.exc_desc = exc_desc


class _UnsupportedDexOp(Exception):
    pass


class _StepBudgetExceeded(Exception):
    pass


class _DexArray:
    def __init__(self, desc: str, items: list):
        self.desc = desc
        self.items = items


class _DexObj:
    def __init__(self, desc: str, kind: str, value=None):
        self.desc = desc
        self.kind = kind  # 'str', 'sb', 'box', 'exc'
        self.value = value


_STD_EXCEPTIONS = frozenset({
    'Ljava/lang/Throwable;',
    'Ljava/lang/Exception;',
    'Ljava/lang/RuntimeException;',
    'Ljava/lang/IllegalArgumentException;',
    'Ljava/lang/IllegalStateException;',
    'Ljava/lang/IndexOutOfBoundsException;',
    'Ljava/lang/ArrayIndexOutOfBoundsException;',
    'Ljava/lang/StringIndexOutOfBoundsException;',
    'Ljava/lang/NullPointerException;',
    'Ljava/lang/ArithmeticException;',
    'Ljava/lang/NumberFormatException;',
    'Ljava/lang/NegativeArraySizeException;',
    'Ljava/lang/UnsupportedOperationException;',
    'Ljava/lang/AssertionError;',
})

_BOX_TYPES = {
    'Ljava/lang/Boolean;': 'Z',
    'Ljava/lang/Byte;': 'B',
    'Ljava/lang/Short;': 'S',
    'Ljava/lang/Character;': 'C',
    'Ljava/lang/Integer;': 'I',
    'Ljava/lang/Long;': 'J',
    'Ljava/lang/Float;': 'F',
    'Ljava/lang/Double;': 'D',
}


def _exc_matches(thrown_desc: str, catch_desc: str) -> bool:
    if thrown_desc == catch_desc or catch_desc == 'Ljava/lang/Throwable;':
        return True
    if catch_desc == 'Ljava/lang/Exception;':
        return thrown_desc != 'Ljava/lang/AssertionError;'
    if catch_desc == 'Ljava/lang/RuntimeException;':
        return thrown_desc not in ('Ljava/lang/AssertionError;', 'Ljava/lang/Exception;', 'Ljava/lang/Throwable;')
    if catch_desc == 'Ljava/lang/IndexOutOfBoundsException;':
        return thrown_desc in (
            'Ljava/lang/ArrayIndexOutOfBoundsException;',
            'Ljava/lang/StringIndexOutOfBoundsException;',
        )
    if catch_desc == 'Ljava/lang/IllegalArgumentException;':
        return thrown_desc == 'Ljava/lang/NumberFormatException;'
    return False


class TinyDexInterpreter:
    """Deterministic Dalvik bytecode interpreter for pure static methods."""

    def __init__(self, cls_records: dict, max_steps: int = 20000):
        self.cls_records = cls_records
        self.max_steps = max_steps
        self._method_lookup = {}
        for desc, (dex, _, cdef, _) in cls_records.items():
            for m in cdef.methods:
                if m._code_off == 0 or not (m.access_flags & 0x0008):
                    continue
                pr = dex.get_prototype(m.proto_idx)
                p_str = ''.join(p.descriptor for p in pr.parameters_type)
                r_str = dex.get_type(pr.return_type_idx).descriptor
                self._method_lookup[(desc, m.name, f'({p_str}){r_str}')] = (dex, m)

    def is_candidate(self, dex, method, depth: int = 0, seen: set = None) -> tuple[bool, set]:
        """Return (ok, int_constants_hint) if `method` is a pure static method."""
        from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

        if not (method.access_flags & 0x0008) or (method.access_flags & 0x1000) or method._code_off == 0:
            return False, set()
        if method.name.startswith('<'):
            return False, set()
        pr = dex.get_prototype(method.proto_idx)
        p_descs = [p.descriptor for p in pr.parameters_type]
        r_desc = dex.get_type(pr.return_type_idx).descriptor
        if any(p not in _PURE_TYPES for p in p_descs):
            return False, set()
        if r_desc != 'V' and r_desc not in _PURE_TYPES:
            return False, set()

        off = method._code_off
        buf = dex.buf
        insns_size = _I(buf, off + 12)[0]
        if depth == 0 and insns_size < 2:
            return False, set()
        start = off + 16
        end = start + insns_size * 2
        int_hints = set()
        if seen is None:
            seen = set()
        m_key = (method.cls.fullname, method.name, f"({''.join(p_descs)}){r_desc}")
        seen = seen | {m_key}

        pos = start
        while pos < end:
            op = buf[pos]
            if op == 0x00 and buf[pos + 1] in (1, 2, 3):
                kind, count = buf[pos + 1], _H(buf, pos + 2)[0]
                if kind == 1:
                    fk = _i(buf, pos + 4)[0]
                    for k in range(min(count, 16)):
                        int_hints.add(fk + k)
                    units = count * 2 + 4
                elif kind == 2:
                    for k in range(min(count, 16)):
                        int_hints.add(_i(buf, pos + 4 + 4 * k)[0])
                    units = count * 4 + 2
                else:
                    units = (_I(buf, pos + 4)[0] * count + 1) // 2 + 4
                pos += units * 2
                continue
            known = dvm_opcodes.get(op)
            if known is None:
                return False, set()
            ulen = known.oplen
            # Reject field accesses, monitors, check-cast/instance-of on arbitrary classes, dynamic invokes
            if (0x52 <= op <= 0x6D) or op in (0x1D, 0x1E, 0xFE, 0xFF) or (0xFA <= op <= 0xFD):
                return False, set()
            if op in (0x1C, 0x1F, 0x20):
                td = dex.get_type(_H(buf, pos + 2)[0]).descriptor
                if op == 0x1C:
                    return False, set()
                if td not in _PURE_TYPES and td not in _BOX_TYPES and td != 'Ljava/lang/Object;':
                    return False, set()
            elif op == 0x22:  # new-instance
                td = dex.get_type(_H(buf, pos + 2)[0]).descriptor
                if td not in _STD_EXCEPTIONS and td != 'Ljava/lang/StringBuilder;':
                    return False, set()
            elif op in (0x23, 0x24, 0x25):  # new-array / filled-new-array
                td = dex.get_type(_H(buf, pos + 2)[0]).descriptor
                if td not in _PURE_TYPES and td != '[Ljava/lang/String;':
                    return False, set()
            elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                dm = dex.get_method(_H(buf, pos + 2)[0])
                od = dm.cls.fullname
                dpr = dm.prototype
                dp_s = ''.join(pt.descriptor for pt in dpr.parameters_type)
                dr_s = dex.get_type(dpr.return_type_idx).descriptor
                callee_sig = f'({dp_s}){dr_s}'
                if not self._is_supported_call(op, od, dm.name, callee_sig, depth, seen):
                    return False, set()
            elif op == 0x12:
                int_hints.add(_s8((buf[pos + 1] >> 4) | (0xF0 if (buf[pos + 1] & 0x80) else 0)))
            elif op == 0x13:
                int_hints.add(_h(buf, pos + 2)[0])
            elif op == 0x14:
                int_hints.add(_i(buf, pos + 2)[0])
            elif op in (0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7):
                int_hints.add(_h(buf, pos + 2)[0])
            elif 0xD8 <= op <= 0xE2:
                int_hints.add(_b(buf, pos + 3)[0])
            pos += ulen * 2
        return True, int_hints

    def _is_supported_call(self, op: int, od: str, name: str, sig: str, depth: int, seen: set) -> bool:
        if op in (0x70, 0x76) and name == '<init>':
            if od in _STD_EXCEPTIONS and sig in ('()V', '(Ljava/lang/String;)V'):
                return True
            if od == 'Ljava/lang/StringBuilder;' and sig in ('()V', '(I)V', '(Ljava/lang/String;)V'):
                return True
            return False
        if od == 'Ljava/lang/StringBuilder;':
            return (name == 'toString' and sig == '()Ljava/lang/String;') or (
                name == 'append'
                and sig in (
                    '(Ljava/lang/String;)Ljava/lang/StringBuilder;',
                    '(Ljava/lang/CharSequence;)Ljava/lang/StringBuilder;',
                    '(I)Ljava/lang/StringBuilder;',
                    '(J)Ljava/lang/StringBuilder;',
                    '(Z)Ljava/lang/StringBuilder;',
                    '(C)Ljava/lang/StringBuilder;',
                )
            )
        if od == 'Ljava/lang/String;':
            return (name, sig) in {
                ('length', '()I'),
                ('isEmpty', '()Z'),
                ('charAt', '(I)C'),
                ('equals', '(Ljava/lang/Object;)Z'),
                ('hashCode', '()I'),
                ('substring', '(I)Ljava/lang/String;'),
                ('substring', '(II)Ljava/lang/String;'),
                ('indexOf', '(I)I'),
                ('indexOf', '(Ljava/lang/String;)I'),
                ('startsWith', '(Ljava/lang/String;)Z'),
                ('endsWith', '(Ljava/lang/String;)Z'),
                ('valueOf', '(I)Ljava/lang/String;'),
                ('valueOf', '(J)Ljava/lang/String;'),
                ('valueOf', '(Z)Ljava/lang/String;'),
            }
        if od == 'Ljava/lang/Math;':
            return (name, sig) in {
                ('abs', '(I)I'), ('abs', '(J)J'), ('abs', '(F)F'), ('abs', '(D)D'),
                ('min', '(II)I'), ('min', '(JJ)J'), ('min', '(FF)F'), ('min', '(DD)D'),
                ('max', '(II)I'), ('max', '(JJ)J'), ('max', '(FF)F'), ('max', '(DD)D'),
            }
        if od == 'Ljava/lang/Integer;':
            return (name, sig) in {
                ('valueOf', '(I)Ljava/lang/Integer;'), ('intValue', '()I'),
                ('compare', '(II)I'), ('bitCount', '(I)I'),
                ('numberOfLeadingZeros', '(I)I'), ('numberOfTrailingZeros', '(I)I'),
                ('highestOneBit', '(I)I'), ('lowestOneBit', '(I)I'),
                ('rotateLeft', '(II)I'), ('rotateRight', '(II)I'), ('reverseBytes', '(I)I'),
            }
        if od == 'Ljava/lang/Long;':
            return (name, sig) in {
                ('valueOf', '(J)Ljava/lang/Long;'), ('longValue', '()J'),
                ('compare', '(JJ)I'), ('bitCount', '(J)I'),
                ('numberOfLeadingZeros', '(J)I'), ('numberOfTrailingZeros', '(J)I'),
                ('rotateLeft', '(JI)J'), ('rotateRight', '(JI)J'),
            }
        if od == 'Ljava/lang/Float;':
            return (name, sig) in {
                ('valueOf', '(F)Ljava/lang/Float;'), ('floatValue', '()F'),
                ('compare', '(FF)I'), ('isNaN', '(F)Z'), ('isInfinite', '(F)Z'),
                ('floatToIntBits', '(F)I'), ('floatToRawIntBits', '(F)I'), ('intBitsToFloat', '(I)F'),
            }
        if od == 'Ljava/lang/Double;':
            return (name, sig) in {
                ('valueOf', '(D)Ljava/lang/Double;'), ('doubleValue', '()D'),
                ('compare', '(DD)I'), ('isNaN', '(D)Z'), ('isInfinite', '(D)Z'),
                ('doubleToLongBits', '(D)J'), ('doubleToRawLongBits', '(D)J'), ('longBitsToDouble', '(J)D'),
            }
        if od in _BOX_TYPES:
            prim = _BOX_TYPES[od]
            val_m = {
                'Z': 'booleanValue', 'B': 'byteValue', 'S': 'shortValue', 'C': 'charValue',
            }.get(prim)
            if (name == 'valueOf' and sig == f'({prim}){od}') or (name == val_m and sig == f'(){prim}'):
                return True
        if od == 'Ljava/util/Objects;':
            return (name, sig) in {
                ('equals', '(Ljava/lang/Object;Ljava/lang/Object;)Z'),
                ('requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;'),
            }
        if op in (0x71, 0x77) and (od, name, sig) in self._method_lookup:
            if (od, name, sig) in seen:
                return depth < 2
            if depth >= 2:
                return False
            cdx, cm = self._method_lookup[(od, name, sig)]
            ok, _ = self.is_candidate(cdx, cm, depth + 1, seen)
            return ok
        return False

    def execute_case(self, dex, method, param_descs: list, ret_desc: str, raw_args: list):
        """Execute `method` on `raw_args`; return canonical outcome dict."""
        steps = [0]
        dex_args = []
        tracked_arrays = []
        for pd, val in zip(param_descs, raw_args):
            dv = self._wrap_input(pd, val)
            dex_args.append((pd, dv))
            if pd.startswith('['):
                tracked_arrays.append((pd, dv))
        try:
            rv = self._exec_method(dex, method, dex_args, ret_desc, steps)
            return {
                'status': 'ret',
                'value': self._encode_output(ret_desc, rv),
                'arrays': [self._encode_output(pd, arr) for pd, arr in tracked_arrays],
            }
        except _DalvikException as exc:
            return {'status': 'exc', 'exc': exc.exc_desc[1:-1].replace('/', '.')}
        except _StepBudgetExceeded:
            return {'status': 'timeout'}
        except _UnsupportedDexOp as uex:
            return {'status': 'unsupported', 'reason': str(uex)}

    def _wrap_input(self, pd: str, val):
        if val is None:
            return None
        if pd == 'Z':
            return 1 if val else 0
        if pd == 'B':
            return _s8(val)
        if pd == 'S':
            return _s16(val)
        if pd == 'C':
            return val & 0xFFFF
        if pd == 'I':
            return _u32(val)
        if pd == 'J':
            return _u64(val)
        if pd == 'F':
            return val & 0xFFFFFFFF  # passed as raw IEEE-754 bits!
        if pd == 'D':
            return val & 0xFFFFFFFFFFFFFFFF  # passed as raw IEEE-754 bits!
        if pd == 'Ljava/lang/String;':
            return _DexObj('Ljava/lang/String;', 'str', ''.join(chr(c) for c in val))
        if pd.startswith('['):
            elem = pd[1:]
            return _DexArray(pd, [self._wrap_input(elem, x) for x in val])
        raise _UnsupportedDexOp(pd)

    def _encode_output(self, desc: str, val):
        if desc == 'V':
            return None
        if val is None and (desc.startswith('L') or desc.startswith('[')):
            return None
        if desc == 'Z':
            return bool(val & 1)
        if desc == 'B':
            return _s8(val)
        if desc == 'S':
            return _s16(val)
        if desc == 'C':
            return val & 0xFFFF
        if desc == 'I':
            return _s32(val)
        if desc == 'J':
            return _s64(val)
        if desc == 'F':
            return _canon_f32_bits(val)
        if desc == 'D':
            return _canon_f64_bits(val)
        if desc == 'Ljava/lang/String;':
            if val is None or (isinstance(val, int) and val == 0):
                return None
            return [ord(ch) for ch in val.value]
        if desc.startswith('['):
            if val is None or (isinstance(val, int) and val == 0):
                return None
            elem = desc[1:]
            return [self._encode_output(elem, x) for x in val.items]
        raise _UnsupportedDexOp(desc)

    def _exec_method(self, dex, method, typed_args: list, ret_desc: str, steps: list):
        from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes
        from droidasc.asc_core.utils.leb128 import read_sleb128, read_uleb128_fast

        off = method._code_off
        buf = dex.buf
        regs_sz, ins_sz = _H(buf, off)[0], _H(buf, off + 2)[0]
        tries_sz = _H(buf, off + 6)[0]
        insns_sz = _I(buf, off + 12)[0]
        start = off + 16
        end = start + insns_sz * 2
        u16 = memoryview(buf)[start:end].cast('H')

        tries = []
        if tries_sz > 0:
            t_off = end + (2 if (insns_sz & 1) else 0)
            h_base = t_off + 8 * tries_sz
            for ti in range(tries_sz):
                s_u = _I(buf, t_off + 8 * ti)[0]
                c_u = _H(buf, t_off + 8 * ti + 4)[0]
                h_rel = _H(buf, t_off + 8 * ti + 6)[0]
                hp = h_base + h_rel
                h_sz, c = read_sleb128(buf, hp)
                hp += c
                hs = []
                for _ in range(abs(h_sz)):
                    tidx, c = read_uleb128_fast(buf, hp)
                    hp += c
                    addr, c = read_uleb128_fast(buf, hp)
                    hp += c
                    hs.append((dex.get_type(tidx).descriptor, addr))
                if h_sz <= 0:
                    addr, _ = read_uleb128_fast(buf, hp)
                    hs.append(('Ljava/lang/Throwable;', addr))
                tries.append((s_u, s_u + c_u, hs))

        regs = [0] * regs_sz
        r_cursor = regs_sz - ins_sz
        for pd, dv in typed_args:
            if pd in ('J', 'D'):
                regs[r_cursor] = dv & 0xFFFFFFFF
                regs[r_cursor + 1] = (dv >> 32) & 0xFFFFFFFF
                r_cursor += 2
            else:
                regs[r_cursor] = dv
                r_cursor += 1

        def get64(r):
            return (regs[r] & 0xFFFFFFFF) | ((regs[r + 1] & 0xFFFFFFFF) << 32)

        def set64(r, v):
            v &= 0xFFFFFFFFFFFFFFFF
            regs[r] = v & 0xFFFFFFFF
            regs[r + 1] = (v >> 32) & 0xFFFFFFFF

        last_res = None
        last_exc = None
        pc = 0

        while pc < insns_sz:
            steps[0] += 1
            if steps[0] > self.max_steps:
                raise _StepBudgetExceeded()
            w0 = u16[pc]
            op = w0 & 0xFF
            hi = w0 >> 8
            ulen = dvm_opcodes[op].oplen if op in dvm_opcodes else 1
            try:
                if op == 0x00:
                    if w0 != 0:
                        kind = hi
                        cnt = u16[pc + 1]
                        if kind == 1:
                            ulen = cnt * 2 + 4
                        elif kind == 2:
                            ulen = cnt * 4 + 2
                        elif kind == 3:
                            ew = u16[pc + 1]
                            sz = u16[pc + 2] | (u16[pc + 3] << 16)
                            ulen = (ew * sz + 1) // 2 + 4
                elif op in (0x01, 0x07):
                    regs[hi & 0xF] = regs[hi >> 4]
                elif op in (0x02, 0x08):
                    regs[hi] = regs[u16[pc + 1]]
                elif op in (0x03, 0x09):
                    regs[u16[pc + 1]] = regs[u16[pc + 2]]
                elif op == 0x04:
                    d, s = hi & 0xF, hi >> 4
                    v0, v1 = regs[s], regs[s + 1]
                    regs[d], regs[d + 1] = v0, v1
                elif op == 0x05:
                    d, s = hi, u16[pc + 1]
                    v0, v1 = regs[s], regs[s + 1]
                    regs[d], regs[d + 1] = v0, v1
                elif op == 0x06:
                    d, s = u16[pc + 1], u16[pc + 2]
                    v0, v1 = regs[s], regs[s + 1]
                    regs[d], regs[d + 1] = v0, v1
                elif op in (0x0A, 0x0C):
                    regs[hi] = last_res
                elif op == 0x0B:
                    set64(hi, last_res)
                elif op == 0x0D:
                    regs[hi] = last_exc
                elif op == 0x0E:
                    return None
                elif op in (0x0F, 0x11):
                    v = regs[hi]
                    return None if (op == 0x11 and v == 0) else v
                elif op == 0x10:
                    return get64(hi)
                elif op == 0x12:
                    n = hi >> 4
                    regs[hi & 0xF] = _u32(n - 16 if n >= 8 else n)
                elif op == 0x13:
                    regs[hi] = _u32(_s16(u16[pc + 1]))
                elif op == 0x14:
                    regs[hi] = u16[pc + 1] | (u16[pc + 2] << 16)
                elif op == 0x15:
                    regs[hi] = (u16[pc + 1] << 16) & 0xFFFFFFFF
                elif op == 0x16:
                    set64(hi, _s16(u16[pc + 1]))
                elif op == 0x17:
                    set64(hi, _s32(u16[pc + 1] | (u16[pc + 2] << 16)))
                elif op == 0x18:
                    v = (
                        u16[pc + 1]
                        | (u16[pc + 2] << 16)
                        | (u16[pc + 3] << 32)
                        | (u16[pc + 4] << 48)
                    )
                    set64(hi, v)
                elif op == 0x19:
                    set64(hi, (u16[pc + 1] << 48) & 0xFFFFFFFFFFFFFFFF)
                elif op == 0x1A:
                    regs[hi] = _DexObj('Ljava/lang/String;', 'str', dex.get_string(u16[pc + 1]))
                elif op == 0x1B:
                    sidx = u16[pc + 1] | (u16[pc + 2] << 16)
                    regs[hi] = _DexObj('Ljava/lang/String;', 'str', dex.get_string(sidx))
                elif op == 0x1F:  # check-cast
                    v = regs[hi]
                    if v is not None and v != 0:
                        td = dex.get_type(u16[pc + 1]).descriptor
                        if td != 'Ljava/lang/Object;':
                            v_desc = v.desc if hasattr(v, 'desc') else ''
                            if v_desc != td:
                                raise _DalvikException('Ljava/lang/ClassCastException;')
                    elif v == 0:
                        regs[hi] = None
                elif op == 0x20:  # instance-of
                    v = regs[hi >> 4]
                    td = dex.get_type(u16[pc + 1]).descriptor
                    if v is None or v == 0:
                        regs[hi & 0xF] = 0
                    else:
                        v_desc = v.desc if hasattr(v, 'desc') else ''
                        regs[hi & 0xF] = 1 if (td == 'Ljava/lang/Object;' or v_desc == td) else 0
                elif op == 0x21:  # array-length
                    arr = regs[hi >> 4]
                    if arr is None or arr == 0:
                        raise _DalvikException('Ljava/lang/NullPointerException;')
                    regs[hi & 0xF] = _u32(len(arr.items))
                elif op == 0x22:  # new-instance
                    td = dex.get_type(u16[pc + 1]).descriptor
                    if td == 'Ljava/lang/StringBuilder;':
                        regs[hi] = _DexObj(td, 'sb', [])
                    elif td in _STD_EXCEPTIONS:
                        regs[hi] = _DexObj(td, 'exc', '')
                    else:
                        raise _UnsupportedDexOp(f'new-instance {td}')
                elif op == 0x23:  # new-array
                    sz = _s32(regs[hi >> 4])
                    if sz < 0:
                        raise _DalvikException('Ljava/lang/NegativeArraySizeException;')
                    if sz > 65536:
                        raise _StepBudgetExceeded()
                    td = dex.get_type(u16[pc + 1]).descriptor
                    default_v = None if (td[1:].startswith('L') or td[1:].startswith('[')) else 0
                    regs[hi & 0xF] = _DexArray(td, [default_v] * sz)
                elif op in (0x24, 0x25):  # filled-new-array
                    td = dex.get_type(u16[pc + 1]).descriptor
                    if op == 0x24:
                        cnt = hi >> 4
                        w2 = u16[pc + 2]
                        r_list = [(w2 >> (4 * k)) & 0xF for k in range(min(cnt, 4))]
                        if cnt == 5:
                            r_list.append(hi & 0xF)
                    else:
                        cnt = hi
                        c_reg = u16[pc + 2]
                        r_list = [c_reg + k for k in range(cnt)]
                    elem = td[1:]
                    items = []
                    for r in r_list:
                        v = regs[r]
                        if elem in ('B', 'S', 'C', 'Z'):
                            v = (v & 1) if elem == 'Z' else (_s8(v) if elem == 'B' else (_s16(v) if elem == 'S' else (v & 0xFFFF)))
                        elif elem.startswith('L') and v == 0:
                            v = None
                        items.append(v)
                    last_res = _DexArray(td, items)
                elif op == 0x26:  # fill-array-data
                    arr = regs[hi]
                    if arr is None or arr == 0:
                        raise _DalvikException('Ljava/lang/NullPointerException;')
                    pay_off = _s32(u16[pc + 1] | (u16[pc + 2] << 16))
                    p_pc = pc + pay_off
                    ew = u16[p_pc + 1]
                    sz = u16[p_pc + 2] | (u16[p_pc + 3] << 16)
                    if sz > len(arr.items):
                        raise _DalvikException('Ljava/lang/ArrayIndexOutOfBoundsException;')
                    raw_b = buf[start + (p_pc + 4) * 2 : start + (p_pc + 4) * 2 + ew * sz]
                    elem = arr.desc[1:]
                    for k in range(sz):
                        chunk = raw_b[k * ew : (k + 1) * ew]
                        if ew == 1:
                            val = (chunk[0] & 1) if elem == 'Z' else _s8(chunk[0])
                        elif ew == 2:
                            u_v = struct.unpack_from('<H', chunk, 0)[0]
                            val = u_v if elem == 'C' else _s16(u_v)
                        elif ew == 4:
                            val = struct.unpack_from('<I', chunk, 0)[0]
                        else:
                            val = struct.unpack_from('<Q', chunk, 0)[0]
                        arr.items[k] = val
                elif op == 0x27:  # throw
                    ex_obj = regs[hi]
                    if ex_obj is None or ex_obj == 0:
                        raise _DalvikException('Ljava/lang/NullPointerException;')
                    raise _DalvikException(ex_obj.desc)
                elif op == 0x28:
                    pc += _s8(hi)
                    continue
                elif op == 0x29:
                    pc += _s16(u16[pc + 1])
                    continue
                elif op == 0x2A:
                    pc += _s32(u16[pc + 1] | (u16[pc + 2] << 16))
                    continue
                elif op == 0x2B:  # packed-switch
                    key_v = _s32(regs[hi])
                    p_pc = pc + _s32(u16[pc + 1] | (u16[pc + 2] << 16))
                    cnt = u16[p_pc + 1]
                    fk = _s32(u16[p_pc + 2] | (u16[p_pc + 3] << 16))
                    if fk <= key_v < fk + cnt:
                        idx_k = key_v - fk
                        rel = _s32(u16[p_pc + 4 + 2 * idx_k] | (u16[p_pc + 5 + 2 * idx_k] << 16))
                        pc += rel
                        continue
                elif op == 0x2C:  # sparse-switch
                    key_v = _s32(regs[hi])
                    p_pc = pc + _s32(u16[pc + 1] | (u16[pc + 2] << 16))
                    cnt = u16[p_pc + 1]
                    jumped = False
                    for k in range(cnt):
                        kv = _s32(u16[p_pc + 2 + 2 * k] | (u16[p_pc + 3 + 2 * k] << 16))
                        if kv == key_v:
                            rel = _s32(u16[p_pc + 2 + 2 * cnt + 2 * k] | (u16[p_pc + 3 + 2 * cnt + 2 * k] << 16))
                            pc += rel
                            jumped = True
                            break
                    if jumped:
                        continue
                elif 0x2D <= op <= 0x31:
                    rB, rC = u16[pc + 1] & 0xFF, u16[pc + 1] >> 8
                    if op == 0x31:  # cmp-long
                        a, b = _s64(get64(rB)), _s64(get64(rC))
                        res = -1 if a < b else (1 if a > b else 0)
                    elif op in (0x2D, 0x2E):
                        a, b = _bits_to_f32(regs[rB]), _bits_to_f32(regs[rC])
                        if math.isnan(a) or math.isnan(b):
                            res = -1 if op == 0x2D else 1
                        else:
                            res = -1 if a < b else (1 if a > b else 0)
                    else:
                        a, b = _bits_to_f64(get64(rB)), _bits_to_f64(get64(rC))
                        if math.isnan(a) or math.isnan(b):
                            res = -1 if op == 0x2F else 1
                        else:
                            res = -1 if a < b else (1 if a > b else 0)
                    regs[hi] = _u32(res)
                elif 0x32 <= op <= 0x37:
                    rA, rB = hi & 0xF, hi >> 4
                    va, vb = regs[rA], regs[rB]
                    if op in (0x32, 0x33) and (isinstance(va, (_DexObj, _DexArray)) or isinstance(vb, (_DexObj, _DexArray)) or va is None or vb is None):
                        na = None if (va is None or va == 0) else va
                        nb = None if (vb is None or vb == 0) else vb
                        cond = (na is nb) if op == 0x32 else (na is not nb)
                    else:
                        ia = 0 if va is None else _s32(va)
                        ib = 0 if vb is None else _s32(vb)
                        cond = {
                            0x32: ia == ib, 0x33: ia != ib,
                            0x34: ia < ib,  0x35: ia >= ib,
                            0x36: ia > ib,  0x37: ia <= ib,
                        }[op]
                    if cond:
                        pc += _s16(u16[pc + 1])
                        continue
                elif 0x38 <= op <= 0x3D:
                    va = regs[hi]
                    if op in (0x38, 0x39) and (isinstance(va, (_DexObj, _DexArray)) or va is None):
                        cond = (va is None) if op == 0x38 else (va is not None)
                    else:
                        ia = 0 if va is None else _s32(va)
                        cond = {
                            0x38: ia == 0, 0x39: ia != 0,
                            0x3A: ia < 0,  0x3B: ia >= 0,
                            0x3C: ia > 0,  0x3D: ia <= 0,
                        }[op]
                    if cond:
                        pc += _s16(u16[pc + 1])
                        continue
                elif 0x44 <= op <= 0x4A:  # aget*
                    rB, rC = u16[pc + 1] & 0xFF, u16[pc + 1] >> 8
                    arr = regs[rB]
                    if arr is None or arr == 0:
                        raise _DalvikException('Ljava/lang/NullPointerException;')
                    idx_i = _s32(regs[rC])
                    if idx_i < 0 or idx_i >= len(arr.items):
                        raise _DalvikException('Ljava/lang/ArrayIndexOutOfBoundsException;')
                    val = arr.items[idx_i]
                    if op == 0x45:
                        set64(hi, val)
                    elif op == 0x46:
                        regs[hi] = val
                    elif op == 0x47:
                        regs[hi] = 1 if val else 0
                    elif op == 0x48:
                        regs[hi] = _u32(_s8(val))
                    elif op == 0x49:
                        regs[hi] = val & 0xFFFF
                    elif op == 0x4A:
                        regs[hi] = _u32(_s16(val))
                    else:
                        regs[hi] = _u32(val)
                elif 0x4B <= op <= 0x51:  # aput*
                    rB, rC = u16[pc + 1] & 0xFF, u16[pc + 1] >> 8
                    arr = regs[rB]
                    if arr is None or arr == 0:
                        raise _DalvikException('Ljava/lang/NullPointerException;')
                    idx_i = _s32(regs[rC])
                    if idx_i < 0 or idx_i >= len(arr.items):
                        raise _DalvikException('Ljava/lang/ArrayIndexOutOfBoundsException;')
                    if op == 0x4C:
                        arr.items[idx_i] = get64(hi)
                    elif op == 0x4D:
                        v = regs[hi]
                        arr.items[idx_i] = None if v == 0 else v
                    elif op == 0x4E:
                        arr.items[idx_i] = 1 if (regs[hi] & 1) else 0
                    elif op == 0x4F:
                        arr.items[idx_i] = _s8(regs[hi])
                    elif op == 0x50:
                        arr.items[idx_i] = regs[hi] & 0xFFFF
                    elif op == 0x51:
                        arr.items[idx_i] = _s16(regs[hi])
                    else:
                        arr.items[idx_i] = _u32(regs[hi])
                elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                    dm = dex.get_method(u16[pc + 1])
                    if op < 0x74:
                        cnt = hi >> 4
                        w2 = u16[pc + 2]
                        r_list = [(w2 >> (4 * k)) & 0xF for k in range(min(cnt, 4))]
                        if cnt == 5:
                            r_list.append(hi & 0xF)
                    else:
                        cnt = hi
                        c_reg = u16[pc + 2]
                        r_list = [c_reg + k for k in range(cnt)]
                    last_res = self._exec_invoke(op, dm, regs, r_list, steps)
                elif 0x7B <= op <= 0x8F:
                    d, s = hi & 0xF, hi >> 4
                    if op == 0x7B:
                        regs[d] = _u32(-_s32(regs[s]))
                    elif op == 0x7C:
                        regs[d] = _u32(~regs[s])
                    elif op == 0x7D:
                        set64(d, -_s64(get64(s)))
                    elif op == 0x7E:
                        set64(d, ~get64(s))
                    elif op == 0x7F:
                        regs[d] = regs[s] ^ 0x80000000
                    elif op == 0x80:
                        set64(d, get64(s) ^ 0x8000000000000000)
                    elif op == 0x81:
                        set64(d, _s32(regs[s]))
                    elif op == 0x82:
                        regs[d] = _f32_to_bits(float(_s32(regs[s])))
                    elif op == 0x83:
                        set64(d, _f64_to_bits(float(_s32(regs[s]))))
                    elif op == 0x84:
                        regs[d] = _u32(get64(s))
                    elif op == 0x85:
                        regs[d] = _f32_to_bits(float(_s64(get64(s))))
                    elif op == 0x86:
                        set64(d, _f64_to_bits(float(_s64(get64(s)))))
                    elif op == 0x87:
                        regs[d] = _u32(_float_to_int(_bits_to_f32(regs[s]), 32))
                    elif op == 0x88:
                        set64(d, _float_to_int(_bits_to_f32(regs[s]), 64))
                    elif op == 0x89:
                        set64(d, _f64_to_bits(_bits_to_f32(regs[s])))
                    elif op == 0x8A:
                        regs[d] = _u32(_float_to_int(_bits_to_f64(get64(s)), 32))
                    elif op == 0x8B:
                        set64(d, _float_to_int(_bits_to_f64(get64(s)), 64))
                    elif op == 0x8C:
                        regs[d] = _f32_to_bits(_bits_to_f64(get64(s)))
                    elif op == 0x8D:
                        regs[d] = _u32(_s8(regs[s]))
                    elif op == 0x8E:
                        regs[d] = regs[s] & 0xFFFF
                    elif op == 0x8F:
                        regs[d] = _u32(_s16(regs[s]))
                elif 0x90 <= op <= 0xAF or 0xB0 <= op <= 0xCF:
                    if op <= 0xAF:
                        rA = hi
                        rB, rC = u16[pc + 1] & 0xFF, u16[pc + 1] >> 8
                        k = op - 0x90
                    else:
                        rA = hi & 0xF
                        rB, rC = rA, hi >> 4
                        k = op - 0xB0
                    if k <= 10:  # int32
                        a, b = _s32(regs[rB]), _s32(regs[rC])
                        if k in (3, 4) and b == 0:
                            raise _DalvikException('Ljava/lang/ArithmeticException;')
                        res = (
                            a + b if k == 0 else
                            a - b if k == 1 else
                            a * b if k == 2 else
                            _idiv32(a, b) if k == 3 else
                            _irem32(a, b) if k == 4 else
                            (a & b) if k == 5 else
                            (a | b) if k == 6 else
                            (a ^ b) if k == 7 else
                            (a << (b & 0x1F)) if k == 8 else
                            (a >> (b & 0x1F)) if k == 9 else
                            (_u32(a) >> (b & 0x1F))
                        )
                        regs[rA] = _u32(res)
                    elif k <= 21:  # int64
                        lk = k - 11
                        a = _s64(get64(rB))
                        b = _s32(regs[rC]) if lk >= 8 else _s64(get64(rC))
                        if lk in (3, 4) and b == 0:
                            raise _DalvikException('Ljava/lang/ArithmeticException;')
                        res = (
                            a + b if lk == 0 else
                            a - b if lk == 1 else
                            a * b if lk == 2 else
                            _idiv64(a, b) if lk == 3 else
                            _irem64(a, b) if lk == 4 else
                            (a & b) if lk == 5 else
                            (a | b) if lk == 6 else
                            (a ^ b) if lk == 7 else
                            (a << (b & 0x3F)) if lk == 8 else
                            (a >> (b & 0x3F)) if lk == 9 else
                            (_u64(a) >> (b & 0x3F))
                        )
                        set64(rA, res)
                    elif k <= 26:  # float32
                        fk = k - 22
                        a, b = _bits_to_f32(regs[rB]), _bits_to_f32(regs[rC])
                        regs[rA] = self._eval_fp_binop(fk, a, b, is_f32=True)
                    else:  # float64
                        dk = k - 27
                        a, b = _bits_to_f64(get64(rB)), _bits_to_f64(get64(rC))
                        set64(rA, self._eval_fp_binop(dk, a, b, is_f32=False))
                elif 0xD0 <= op <= 0xE2:
                    if op <= 0xD7:
                        rA, rB = hi & 0xF, hi >> 4
                        lit = _s16(u16[pc + 1])
                        k = op - 0xD0
                    else:
                        rA = hi
                        rB = u16[pc + 1] & 0xFF
                        lit = _s8(u16[pc + 1] >> 8)
                        k = op - 0xD8
                    a = _s32(regs[rB])
                    if k in (3, 4) and lit == 0:
                        raise _DalvikException('Ljava/lang/ArithmeticException;')
                    res = (
                        a + lit if k == 0 else
                        lit - a if k == 1 else
                        a * lit if k == 2 else
                        _idiv32(a, lit) if k == 3 else
                        _irem32(a, lit) if k == 4 else
                        (a & lit) if k == 5 else
                        (a | lit) if k == 6 else
                        (a ^ lit) if k == 7 else
                        (a << (lit & 0x1F)) if k == 8 else
                        (a >> (lit & 0x1F)) if k == 9 else
                        (_u32(a) >> (lit & 0x1F))
                    )
                    regs[rA] = _u32(res)
                else:
                    raise _UnsupportedDexOp(f'op 0x{op:02x}')
                pc += ulen
            except _DalvikException as dex_exc:
                handled = False
                for s_u, e_u, hs in tries:
                    if s_u <= pc < e_u:
                        for c_desc, h_addr in hs:
                            if _exc_matches(dex_exc.exc_desc, c_desc):
                                last_exc = _DexObj(dex_exc.exc_desc, 'exc', '')
                                pc = h_addr
                                handled = True
                                break
                        if handled:
                            break
                if not handled:
                    raise
        return None

    @staticmethod
    def _eval_fp_binop(fk: int, a: float, b: float, is_f32: bool) -> int:
        to_b = _f32_to_bits if is_f32 else _f64_to_bits
        try:
            if fk == 0:
                res = a + b
            elif fk == 1:
                res = a - b
            elif fk == 2:
                res = a * b
            elif fk == 3:
                if b == 0.0:
                    if math.isnan(a) or a == 0.0:
                        res = float('nan')
                    else:
                        neg = math.copysign(1.0, a) * math.copysign(1.0, b) < 0
                        res = float('-inf') if neg else float('inf')
                else:
                    res = a / b
            else:
                if math.isnan(a) or math.isnan(b) or math.isinf(a) or b == 0.0:
                    res = float('nan')
                elif math.isinf(b):
                    res = a
                else:
                    res = math.fmod(a, b)
            return to_b(res)
        except OverflowError:
            neg = (a < 0) ^ (b < 0) if fk in (2, 3) else (a < 0)
            return to_b(float('-inf') if neg else float('inf'))

    def _exec_invoke(self, op: int, dm, regs: list, r_list: list, steps: list):
        od = dm.cls.fullname
        name = dm.name
        dpr = dm.prototype
        p_descs = [pt.descriptor for pt in dpr.parameters_type]
        r_desc = dm.dex.get_type(dpr.return_type_idx).descriptor
        sig = f"({''.join(p_descs)}){r_desc}"

        def read_arg(idx_slot: int, desc: str):
            if desc in ('J', 'D'):
                return (regs[r_list[idx_slot]] & 0xFFFFFFFF) | ((regs[r_list[idx_slot + 1]] & 0xFFFFFFFF) << 32)
            v = regs[r_list[idx_slot]]
            return None if (desc.startswith('L') or desc.startswith('[')) and v == 0 else v

        if op not in (0x71, 0x77):
            recv = regs[r_list[0]]
            if recv is None or recv == 0:
                raise _DalvikException('Ljava/lang/NullPointerException;')
            slot = 1
        else:
            recv = None
            slot = 0
        args = []
        for pd in p_descs:
            args.append(read_arg(slot, pd))
            slot += 2 if pd in ('J', 'D') else 1

        if op in (0x70, 0x76) and name == '<init>':
            if od == 'Ljava/lang/StringBuilder;' and sig == '(Ljava/lang/String;)V':
                if args[0] is None:
                    raise _DalvikException('Ljava/lang/NullPointerException;')
                recv.value.append(args[0].value)
            return None
        if od == 'Ljava/lang/StringBuilder;':
            if name == 'toString':
                return _DexObj('Ljava/lang/String;', 'str', ''.join(recv.value))
            if name == 'append':
                a0 = args[0]
                if sig.startswith('(Ljava/lang/'):
                    recv.value.append('null' if a0 is None else a0.value)
                elif sig.startswith('(I)'):
                    recv.value.append(str(_s32(a0)))
                elif sig.startswith('(J)'):
                    recv.value.append(str(_s64(a0)))
                elif sig.startswith('(Z)'):
                    recv.value.append('true' if (a0 & 1) else 'false')
                elif sig.startswith('(C)'):
                    recv.value.append(chr(a0 & 0xFFFF))
                return recv
        if od == 'Ljava/lang/String;':
            if op in (0x71, 0x77) and name == 'valueOf':
                if sig == '(I)Ljava/lang/String;':
                    return _DexObj(od, 'str', str(_s32(args[0])))
                if sig == '(J)Ljava/lang/String;':
                    return _DexObj(od, 'str', str(_s64(args[0])))
                if sig == '(Z)Ljava/lang/String;':
                    return _DexObj(od, 'str', 'true' if (args[0] & 1) else 'false')
            s = recv.value
            if name == 'length':
                return _u32(len(s))
            if name == 'isEmpty':
                return 1 if len(s) == 0 else 0
            if name == 'charAt':
                i = _s32(args[0])
                if i < 0 or i >= len(s):
                    raise _DalvikException('Ljava/lang/StringIndexOutOfBoundsException;')
                return ord(s[i])
            if name == 'equals':
                o = args[0]
                return 1 if (isinstance(o, _DexObj) and o.kind == 'str' and o.value == s) else 0
            if name == 'hashCode':
                h = 0
                for ch in s:
                    h = _s32(31 * h + ord(ch))
                return _u32(h)
            if name == 'substring':
                b = _s32(args[0])
                e = len(s) if len(args) == 1 else _s32(args[1])
                if b < 0 or e > len(s) or b > e:
                    raise _DalvikException('Ljava/lang/StringIndexOutOfBoundsException;')
                return _DexObj(od, 'str', s[b:e])
            if name == 'indexOf':
                if sig == '(I)I':
                    ch = _s32(args[0])
                    return _u32(s.find(chr(ch)) if 0 <= ch <= 0x10FFFF else -1)
                if args[0] is None:
                    raise _DalvikException('Ljava/lang/NullPointerException;')
                return _u32(s.find(args[0].value))
            if name in ('startsWith', 'endsWith'):
                if args[0] is None:
                    raise _DalvikException('Ljava/lang/NullPointerException;')
                sub = args[0].value
                return 1 if (s.startswith(sub) if name == 'startsWith' else s.endswith(sub)) else 0
        if od == 'Ljava/lang/Math;':
            if sig == '(I)I':
                v = _s32(args[0])
                return _u32(-0x80000000 if v == -0x80000000 else abs(v))
            if sig == '(J)J':
                v = _s64(args[0])
                return _u64(-0x8000000000000000 if v == -0x8000000000000000 else abs(v))
            if sig == '(F)F':
                return args[0] & 0x7FFFFFFF
            if sig == '(D)D':
                return args[0] & 0x7FFFFFFFFFFFFFFF
            if sig == '(II)I':
                a, b = _s32(args[0]), _s32(args[1])
                return _u32(min(a, b) if name == 'min' else max(a, b))
            if sig == '(JJ)J':
                a, b = _s64(args[0]), _s64(args[1])
                return _u64(min(a, b) if name == 'min' else max(a, b))
            if sig == '(FF)F':
                a, b = _bits_to_f32(args[0]), _bits_to_f32(args[1])
                if math.isnan(a) or math.isnan(b):
                    return 0x7FC00000
                if a == 0.0 and b == 0.0:
                    if name == 'min':
                        return 0x80000000 if ((args[0] | args[1]) & 0x80000000) else 0
                    return 0 if ((args[0] & args[1]) & 0x80000000) == 0 else 0x80000000
                return _f32_to_bits(min(a, b) if name == 'min' else max(a, b))
            if sig == '(DD)D':
                a, b = _bits_to_f64(args[0]), _bits_to_f64(args[1])
                if math.isnan(a) or math.isnan(b):
                    return 0x7FF8000000000000
                if a == 0.0 and b == 0.0:
                    if name == 'min':
                        return 0x8000000000000000 if ((args[0] | args[1]) & 0x8000000000000000) else 0
                    return 0 if ((args[0] & args[1]) & 0x8000000000000000) == 0 else 0x8000000000000000
                return _f64_to_bits(min(a, b) if name == 'min' else max(a, b))
        if od == 'Ljava/lang/Integer;':
            if name == 'valueOf':
                return _DexObj(od, 'box', _u32(args[0]))
            if name == 'intValue':
                return _u32(recv.value)
            u = _u32(args[0])
            if name == 'compare':
                a, b = _s32(args[0]), _s32(args[1])
                return _u32(-1 if a < b else (1 if a > b else 0))
            if name == 'bitCount':
                return u.bit_count()
            if name == 'numberOfLeadingZeros':
                return 32 if u == 0 else (32 - u.bit_length())
            if name == 'numberOfTrailingZeros':
                return 32 if u == 0 else ((u & -u).bit_length() - 1)
            if name == 'highestOneBit':
                return 0 if u == 0 else (1 << (u.bit_length() - 1))
            if name == 'lowestOneBit':
                return u & -u
            if name == 'rotateLeft':
                sh = args[1] & 31
                return _u32((u << sh) | (u >> ((32 - sh) & 31)))
            if name == 'rotateRight':
                sh = args[1] & 31
                return _u32((u >> sh) | (u << ((32 - sh) & 31)))
            if name == 'reverseBytes':
                return struct.unpack('>I', struct.pack('<I', u))[0]
        if od == 'Ljava/lang/Long;':
            if name == 'valueOf':
                return _DexObj(od, 'box', _u64(args[0]))
            if name == 'longValue':
                return _u64(recv.value)
            u = _u64(args[0])
            if name == 'compare':
                a, b = _s64(args[0]), _s64(args[1])
                return _u32(-1 if a < b else (1 if a > b else 0))
            if name == 'bitCount':
                return u.bit_count()
            if name == 'numberOfLeadingZeros':
                return 64 if u == 0 else (64 - u.bit_length())
            if name == 'numberOfTrailingZeros':
                return 64 if u == 0 else ((u & -u).bit_length() - 1)
            if name == 'rotateLeft':
                sh = args[1] & 63
                return _u64((u << sh) | (u >> ((64 - sh) & 63)))
            if name == 'rotateRight':
                sh = args[1] & 63
                return _u64((u >> sh) | (u << ((64 - sh) & 63)))
        if od == 'Ljava/lang/Float;':
            if name == 'valueOf':
                return _DexObj(od, 'box', _u32(args[0]))
            if name == 'floatValue':
                return _u32(recv.value)
            if name == 'floatToRawIntBits' or name == 'intBitsToFloat':
                return _u32(args[0])
            if name == 'floatToIntBits':
                return _canon_f32_bits(args[0])
            fv = _bits_to_f32(args[0])
            if name == 'isNaN':
                return 1 if math.isnan(fv) else 0
            if name == 'isInfinite':
                return 1 if math.isinf(fv) else 0
            if name == 'compare':
                b = _bits_to_f32(args[1])
                # Java Float.compare: -0.0f < +0.0f < ... < +Inf < NaN (NaN == NaN)
                def _ford(bits, f):
                    if math.isnan(f):
                        return (2, 0)
                    if f == 0.0:
                        return (0, -1 if (bits & 0x80000000) else 1)
                    return (1, f)
                oa, ob = _ford(args[0], fv), _ford(args[1], b)
                return _u32(-1 if oa < ob else (1 if oa > ob else 0))
        if od == 'Ljava/lang/Double;':
            if name == 'valueOf':
                return _DexObj(od, 'box', _u64(args[0]))
            if name == 'doubleValue':
                return _u64(recv.value)
            if name == 'doubleToRawLongBits' or name == 'longBitsToDouble':
                return _u64(args[0])
            if name == 'doubleToLongBits':
                return _canon_f64_bits(args[0])
            dv = _bits_to_f64(args[0])
            if name == 'isNaN':
                return 1 if math.isnan(dv) else 0
            if name == 'isInfinite':
                return 1 if math.isinf(dv) else 0
            if name == 'compare':
                b = _bits_to_f64(args[1])
                def _dord(bits, f):
                    if math.isnan(f):
                        return (2, 0)
                    if f == 0.0:
                        return (0, -1 if (bits & 0x8000000000000000) else 1)
                    return (1, f)
                oa, ob = _dord(args[0], dv), _dord(args[1], b)
                return _u32(-1 if oa < ob else (1 if oa > ob else 0))
        if od in _BOX_TYPES:
            if name == 'valueOf':
                return _DexObj(od, 'box', args[0])
            return recv.value
        if od == 'Ljava/util/Objects;':
            if name == 'requireNonNull':
                if args[0] is None:
                    raise _DalvikException('Ljava/lang/NullPointerException;')
                return args[0]
            if name == 'equals':
                a0, a1 = args[0], args[1]
                if a0 is None or a1 is None:
                    return 1 if a0 is a1 else 0
                if isinstance(a0, _DexObj) and isinstance(a1, _DexObj) and a0.desc == a1.desc:
                    return 1 if a0.value == a1.value else 0
                return 1 if a0 is a1 else 0
        if op in (0x71, 0x77) and (od, name, sig) in self._method_lookup:
            cdx, cm = self._method_lookup[(od, name, sig)]
            return self._exec_method(cdx, cm, list(zip(p_descs, args)), r_desc, steps)
        raise _UnsupportedDexOp(f'invoke {od}->{name}{sig}')


_JAVA_HARNESS_SRC = r"""
import java.io.*;
import java.lang.reflect.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

public final class AscDiffHarness {
    private static final ExecutorService EXEC = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r);
        t.setDaemon(true);
        return t;
    });

    private static Class<?> parseType(String d, ClassLoader cl) throws Exception {
        switch (d) {
            case "Z": return boolean.class;
            case "B": return byte.class;
            case "S": return short.class;
            case "C": return char.class;
            case "I": return int.class;
            case "J": return long.class;
            case "F": return float.class;
            case "D": return double.class;
            case "V": return void.class;
            case "Ljava/lang/String;": return String.class;
            case "[Z": return boolean[].class;
            case "[B": return byte[].class;
            case "[S": return short[].class;
            case "[C": return char[].class;
            case "[I": return int[].class;
            case "[J": return long[].class;
            case "[F": return float[].class;
            case "[D": return double[].class;
            default:
                String cn = d.startsWith("L") && d.endsWith(";") ? d.substring(1, d.length() - 1).replace('/', '.') : d.replace('/', '.');
                return Class.forName(cn, false, cl);
        }
    }

    private static Object decodeArg(String d, String tok) {
        if ("null".equals(tok)) return null;
        switch (d) {
            case "Z": return "1".equals(tok) || "true".equals(tok);
            case "B": return (byte) Integer.parseInt(tok);
            case "S": return (short) Integer.parseInt(tok);
            case "C": return (char) Integer.parseInt(tok);
            case "I": return Integer.parseInt(tok);
            case "J": return Long.parseLong(tok);
            case "F": return Float.intBitsToFloat(Integer.parseUnsignedInt(tok));
            case "D": return Double.longBitsToDouble(Long.parseUnsignedLong(tok));
            case "Ljava/lang/String;": {
                if (tok.isEmpty()) return "";
                String[] parts = tok.split(",");
                char[] cs = new char[parts.length];
                for (int i = 0; i < parts.length; i++) cs[i] = (char) Integer.parseInt(parts[i]);
                return new String(cs);
            }
            default: {
                String elem = d.substring(1);
                String[] parts = tok.isEmpty() ? new String[0] : tok.split(",");
                int n = parts.length;
                switch (elem) {
                    case "Z": { boolean[] a = new boolean[n]; for (int i=0;i<n;i++) a[i] = "1".equals(parts[i]); return a; }
                    case "B": { byte[] a = new byte[n]; for (int i=0;i<n;i++) a[i] = (byte) Integer.parseInt(parts[i]); return a; }
                    case "S": { short[] a = new short[n]; for (int i=0;i<n;i++) a[i] = (short) Integer.parseInt(parts[i]); return a; }
                    case "C": { char[] a = new char[n]; for (int i=0;i<n;i++) a[i] = (char) Integer.parseInt(parts[i]); return a; }
                    case "I": { int[] a = new int[n]; for (int i=0;i<n;i++) a[i] = Integer.parseInt(parts[i]); return a; }
                    case "J": { long[] a = new long[n]; for (int i=0;i<n;i++) a[i] = Long.parseLong(parts[i]); return a; }
                    case "F": { float[] a = new float[n]; for (int i=0;i<n;i++) a[i] = Float.intBitsToFloat(Integer.parseUnsignedInt(parts[i])); return a; }
                    case "D": { double[] a = new double[n]; for (int i=0;i<n;i++) a[i] = Double.longBitsToDouble(Long.parseUnsignedLong(parts[i])); return a; }
                }
                return null;
            }
        }
    }

    private static String encodeVal(String d, Object v) {
        if ("V".equals(d)) return "null";
        if (v == null) return "null";
        switch (d) {
            case "Z": return ((Boolean) v) ? "true" : "false";
            case "B": return Integer.toString((Byte) v);
            case "S": return Integer.toString((Short) v);
            case "C": return Integer.toString((int) ((Character) v).charValue());
            case "I": return Integer.toString((Integer) v);
            case "J": return Long.toString((Long) v);
            case "F": {
                int b = Float.floatToRawIntBits((Float) v);
                if ((b & 0x7F800000) == 0x7F800000 && (b & 0x007FFFFF) != 0) b = 0x7FC00000;
                return Integer.toUnsignedString(b);
            }
            case "D": {
                long b = Double.doubleToRawLongBits((Double) v);
                if ((b & 0x7FF0000000000000L) == 0x7FF0000000000000L && (b & 0x000FFFFFFFFFFFFFL) != 0) b = 0x7FF8000000000000L;
                return Long.toUnsignedString(b);
            }
            case "Ljava/lang/String;": {
                String s = (String) v;
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < s.length(); i++) {
                    if (i > 0) sb.append(',');
                    sb.append((int) s.charAt(i));
                }
                sb.append(']');
                return sb.toString();
            }
            default: {
                String elem = d.substring(1);
                int n = Array.getLength(v);
                StringBuilder sb = new StringBuilder("[");
                for (int i = 0; i < n; i++) {
                    if (i > 0) sb.append(',');
                    sb.append(encodeVal(elem, Array.get(v, i)));
                }
                sb.append(']');
                return sb.toString();
            }
        }
    }

    public static void main(String[] args) throws Exception {
        ClassLoader cl = AscDiffHarness.class.getClassLoader();
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintWriter out = new PrintWriter(new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8)), true);
        String line;
        while ((line = br.readLine()) != null) {
            if (line.isEmpty()) continue;
            // Format: clsBin \t methodName \t retDesc \t p1Desc,p2Desc \t arg1;arg2
            String[] cols = line.split("\t", -1);
            String clsBin = cols[0].replace('/', '.');
            String mName = cols[1];
            String retDesc = cols[2];
            String[] pDescs = cols[3].isEmpty() ? new String[0] : cols[3].split(",");
            String[] argToks = cols[4].isEmpty() && pDescs.length == 0 ? new String[0] : cols[4].split(";", -1);
            try {
                Class<?> targetCls = Class.forName(clsBin, false, cl);
                Class<?>[] pClasses = new Class<?>[pDescs.length];
                Object[] callArgs = new Object[pDescs.length];
                List<Integer> arrIdxs = new ArrayList<>();
                for (int i = 0; i < pDescs.length; i++) {
                    pClasses[i] = parseType(pDescs[i], cl);
                    callArgs[i] = decodeArg(pDescs[i], argToks[i]);
                    if (pDescs[i].startsWith("[")) arrIdxs.add(i);
                }
                Method m = targetCls.getDeclaredMethod(mName, pClasses);
                m.setAccessible(true);
                Future<Object> fut = EXEC.submit(() -> m.invoke(null, callArgs));
                try {
                    Object rv = fut.get(150, TimeUnit.MILLISECONDS);
                    StringBuilder arrJson = new StringBuilder("[");
                    for (int k = 0; k < arrIdxs.size(); k++) {
                        if (k > 0) arrJson.append(',');
                        int ai = arrIdxs.get(k);
                        arrJson.append(encodeVal(pDescs[ai], callArgs[ai]));
                    }
                    arrJson.append(']');
                    out.println("{\"status\":\"ret\",\"value\":" + encodeVal(retDesc, rv) + ",\"arrays\":" + arrJson + "}");
                } catch (TimeoutException te) {
                    fut.cancel(true);
                    out.println("{\"status\":\"timeout\"}");
                } catch (ExecutionException ee) {
                    Throwable cause = ee.getCause();
                    if (cause instanceof InvocationTargetException && cause.getCause() != null) {
                        cause = cause.getCause();
                    }
                    out.println("{\"status\":\"exc\",\"exc\":\"" + cause.getClass().getName() + "\"}");
                }
            } catch (Throwable t) {
                out.println("{\"status\":\"harness_err\",\"reason\":\"" + t.getClass().getName() + "\"}");
            }
        }
    }
}
"""


def _generate_inputs(param_descs: list, int_hints: set, seed_str: str, max_cases: int = 12) -> list:
    if not param_descs:
        return [[]]
    rng = random.Random(int(hashlib.sha256(seed_str.encode('utf-8')).hexdigest()[:16], 16))
    hint_i32 = [_s32(h) for h in sorted(int_hints)[:8]]

    def pool_for(pd: str) -> list:
        if pd == 'Z':
            return [False, True]
        if pd == 'B':
            return [0, 1, -1, 127, -128, rng.randint(-128, 127)]
        if pd == 'S':
            return [0, 1, -1, 32767, -32768, rng.randint(-32768, 32767)]
        if pd == 'C':
            return [0, 1, 65, 97, 0x7F, 0xFFFF]
        if pd == 'I':
            base = [0, 1, -1, 2, -2, 31, 0x7FFFFFFF, -0x80000000]
            for h in hint_i32:
                if h not in base:
                    base.append(h)
                if _s32(h + 1) not in base:
                    base.append(_s32(h + 1))
            base.append(rng.randint(-1000, 1000))
            return base
        if pd == 'J':
            return [0, 1, -1, 2, -2, 0x7FFFFFFFFFFFFFFF, -0x8000000000000000, rng.randint(-100000, 100000)]
        if pd == 'F':
            return [
                0x00000000, 0x80000000, _f32_to_bits(1.0), _f32_to_bits(-1.0),
                _f32_to_bits(2.5), 0x7FC00000, 0x7F800000, 0xFF800000,
            ]
        if pd == 'D':
            return [
                0x0000000000000000, 0x8000000000000000, _f64_to_bits(1.0), _f64_to_bits(-1.0),
                _f64_to_bits(2.5), 0x7FF8000000000000, 0x7FF0000000000000, 0xFFF0000000000000,
            ]
        if pd == 'Ljava/lang/String;':
            return [None, [], [97], [48], [116, 101, 115, 116]]
        if pd.startswith('['):
            ep = pd[1:]
            ep_pool = [x for x in pool_for(ep) if x is not None]
            e0 = ep_pool[0]
            e1 = ep_pool[min(1, len(ep_pool) - 1)]
            e2 = ep_pool[min(2, len(ep_pool) - 1)]
            return [None, [], [e0], [e1, e2, e0]]
        return [None]

    pools = [pool_for(pd) for pd in param_descs]
    cases = []
    seen = set()
    max_len = max(len(p) for p in pools)
    for k in range(max_len):
        vec = [p[k % len(p)] for p in pools]
        key = repr(vec)
        if key not in seen:
            seen.add(key)
            cases.append(vec)
        if len(cases) >= max_cases:
            break
    while len(cases) < max_cases and len(param_descs) > 1:
        vec = [rng.choice(p) for p in pools]
        key = repr(vec)
        if key not in seen:
            seen.add(key)
            cases.append(vec)
        else:
            break
    return cases


def _encode_wire_arg(pd: str, val) -> str:
    if val is None:
        return 'null'
    if pd == 'Z':
        return '1' if val else '0'
    if pd in ('B', 'S', 'C', 'I', 'J', 'F', 'D'):
        return str(val)
    if pd == 'Ljava/lang/String;':
        return ','.join(str(c) for c in val)
    if pd.startswith('['):
        ep = pd[1:]
        return ','.join(_encode_wire_arg(ep, x) for x in val)
    return 'null'


def compare_differential(
    model: dict,
    out_dir: Path,
    classpath: str = None,
    max_methods: int = 500,
    cases_per_method: int = 12,
):
    """Differentially execute pure static DEX methods vs compiled .class methods."""
    from dadguard.decompiler import enums, util

    cls_records = model['cls_records']
    dex_desc_of_bin = model['dex_desc_of_bin']
    interp = TinyDexInterpreter(cls_records)

    # Locate compiled .class files & their static methods
    compiled_methods = {}
    for root, _, fs in os.walk(out_dir):
        for f in fs:
            if not f.endswith('.class'):
                continue
            parsed = parse_class_cfg((Path(root) / f).read_bytes())
            if parsed is not None:
                compiled_methods[parsed['this']] = set(parsed['methods'].keys())

    candidates = []
    prev_dex = None
    for bin_name in sorted(compiled_methods):
        desc = dex_desc_of_bin.get(bin_name)
        if desc is None or desc not in cls_records:
            continue
        dex, cons, cdef, _ = cls_records[desc]
        if dex is not prev_dex:
            prev_dex = dex
            enums._tables.clear()
        util.set_constructions(cons)
        static_twins, _ = enums._twins_of(desc)
        c_mset = compiled_methods[bin_name]

        for m in cdef.methods:
            ok, hints = interp.is_candidate(dex, m)
            if not ok:
                continue
            pr = dex.get_prototype(m.proto_idx)
            p_descs = [p.descriptor for p in pr.parameters_type]
            r_desc = dex.get_type(pr.return_type_idx).descriptor
            raw_desc = f"({''.join(p_descs)}){r_desc}"
            sh = util.java_name(m.name)
            cmn = static_twins.get((m.name, raw_desc)) or enums.static_name(desc, m.name, raw_desc) or sh
            if (cmn, raw_desc) not in c_mset:
                continue
            candidates.append((bin_name, cmn, raw_desc, p_descs, r_desc, dex, m, hints))
            if len(candidates) >= max_methods:
                break
        if len(candidates) >= max_methods:
            break

    stats = collections.Counter()
    stats['candidate_methods'] = len(candidates)
    diff_shifts = []
    if not candidates:
        return {'stats': stats, 'diff_shifts': diff_shifts}

    with tempfile.TemporaryDirectory() as htmp:
        hp = Path(htmp)
        (hp / 'AscDiffHarness.java').write_text(_JAVA_HARNESS_SRC, encoding='utf-8')
        compiler = javac()
        subprocess.run([compiler, '--release', '17', '-d', str(hp), str(hp / 'AscDiffHarness.java')], check=True)
        java_bin = str(Path(compiler).with_name('java')) if Path(compiler).with_name('java').exists() else 'java'
        run_cp = os.pathsep.join([p for p in [str(hp), str(out_dir), classpath] if p])

        wire_lines = []
        plan = []
        for bin_name, cmn, raw_desc, p_descs, r_desc, dex, m, hints in candidates:
            cases = _generate_inputs(p_descs, hints, f'{bin_name}.{cmn}{raw_desc}', max_cases=cases_per_method)
            dex_outcomes = []
            kept_cases = []
            for vec in cases:
                out_d = interp.execute_case(dex, m, p_descs, r_desc, vec)
                if out_d['status'] in ('unsupported', 'timeout'):
                    stats[f"dex_{out_d['status']}_cases"] += 1
                    continue
                dex_outcomes.append(out_d)
                kept_cases.append(vec)
                wire_args = ';'.join(_encode_wire_arg(pd, v) for pd, v in zip(p_descs, vec))
                wire_lines.append(f"{bin_name}\t{cmn}\t{r_desc}\t{','.join(p_descs)}\t{wire_args}")
            if kept_cases:
                plan.append((bin_name, cmn, raw_desc, kept_cases, dex_outcomes))

        if not wire_lines:
            return {'stats': stats, 'diff_shifts': diff_shifts}

        proc = subprocess.run(
            [java_bin, '-Xmx1g', '-cp', run_cp, 'AscDiffHarness'],
            input='\n'.join(wire_lines) + '\n',
            capture_output=True,
            text=True,
            timeout=120,
        )
        jvm_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        cursor = 0
        for bin_name, cmn, raw_desc, kept_cases, dex_outcomes in plan:
            n_k = len(kept_cases)
            method_jvm_lines = jvm_lines[cursor : cursor + n_k]
            cursor += n_k
            if len(method_jvm_lines) < n_k:
                break
            method_matched = False
            for vec, d_out, j_raw in zip(kept_cases, dex_outcomes, method_jvm_lines):
                j_out = json.loads(j_raw)
                if j_out.get('status') == 'harness_err':
                    stats['jvm_harness_err_cases'] += 1
                    continue
                if j_out.get('status') == 'exc' and j_out.get('exc') in (
                    'java.lang.UnsatisfiedLinkError',
                    'java.lang.ExceptionInInitializerError',
                    'java.lang.NoClassDefFoundError',
                ):
                    stats['jvm_env_skip_cases'] += 1
                    continue
                if j_out.get('status') == 'timeout':
                    diff_shifts.append((bin_name, cmn, raw_desc, vec, d_out, j_out))
                    break
                stats['compared_cases'] += 1
                if d_out != j_out:
                    diff_shifts.append((bin_name, cmn, raw_desc, vec, d_out, j_out))
                    break
                method_matched = True
            if method_matched:
                stats['executed_methods'] += 1

    return {'stats': stats, 'diff_shifts': diff_shifts}


def _decompile_share_cfg(job):
    target, entries, share, shares, work = job
    from dadguard.decompiler import util
    from droidasc.asc_client import siblings
    from droidasc.asc_client.apk.dex_reader import list_dex_classes
    from droidasc.asc_client.asc_handler import AscHandler
    from droidasc.asc_client.dex_container import iter_logical_dex_buffers
    from droidasc.gates.semantic_stats import DECLARED

    if zipfile.is_zipfile(target):
        with zipfile.ZipFile(target) as zf:
            raws = [(e, zf.read(e)) for e in entries]
        app = siblings.of_apk(target)
        app.tables()
        app.thrown()
        app.wanted('')
    else:
        raws = [(entries[0], Path(target).read_bytes())]
        app = None
    handler = AscHandler()
    handler.siblings = app
    files = []
    idx = 0
    for en, raw in raws:
        for _, vw in iter_logical_dex_buffers(en, raw):
            buf = bytes(vw)
            for name in list_dex_classes(buf):
                my = idx
                idx += 1
                if my % shares != share:
                    continue
                if handler.member_owner(buf, name) is not None:
                    continue
                try:
                    source = handler.getclass(buf, name)
                except Exception:
                    continue
                declared = DECLARED.search(source)
                if '/' in name[1:-1]:
                    raw_pkg = name[1:-1].rsplit('/', 1)[0]
                    package = '/'.join(util.java_name(s) for s in raw_pkg.split('/'))
                elif source.startswith(f'package {util.UNNAMED_PKG_QUALIFIER};'):
                    package = util.UNNAMED_PKG_QUALIFIER
                else:
                    package = ''
                short = declared.group(1) if declared else util.java_name(name[1:-1].rsplit('/', 1)[-1])
                out_path = Path(work) / 'src' / package / (short + '.java')
                out_path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with open(out_path, 'xb') as fp:
                        fp.write(source.encode('utf-8'))
                    files.append(str(out_path))
                except FileExistsError:
                    continue
    return files


def run_cfg_check(
    target: str,
    dex_arg: str = 'classes.dex',
    classpath: str = None,
    jobs: int = 4,
    work_dir: Path = None,
    stubs_cache: Path = None,
    differential: bool = False,
    max_diff_methods: int = 500,
):
    """End-to-end decompile -> javac -> static CFG + optional differential check."""
    from concurrent.futures import ProcessPoolExecutor
    from droidasc.asc_client import siblings
    from droidasc.gates.invoke_check import _decompile_entry

    cleanup = False
    if work_dir is None:
        work_dir = Path(tempfile.mkdtemp(prefix='asc-cfg-check-'))
        cleanup = True
    else:
        shutil.rmtree(work_dir, ignore_errors=True)
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        bufs, _ = _read_dex_inputs(target, dex_arg)
        entries = [e for e, _ in bufs]
        files = []
        if jobs > 1 and zipfile.is_zipfile(target):
            app_pre = siblings.of_apk(target)
            app_pre.tables()
            app_pre.thrown()
            with ProcessPoolExecutor(jobs) as pool:
                for sub in pool.map(
                    _decompile_share_cfg,
                    [(target, entries, sh, jobs, str(work_dir)) for sh in range(jobs)],
                ):
                    files.extend(sub)
        else:
            for entry in entries:
                files.extend(_decompile_entry((target, entry, str(work_dir))))
        files.sort()

        compiler = javac()
        base = [
            compiler, '-J-Duser.language=en', '-proc:none', '-nowarn',
            '-encoding', 'UTF-8', '-Xmaxerrs', '1000000', '-d', str(work_dir / 'flow_out'),
        ]
        (work_dir / 'flow_out').mkdir(parents=True, exist_ok=True)
        cmd_flow = base + ['--should-stop=ifError=FLOW', '-XDdev', '-XDverboseCompilePolicy'] + (
            ['-cp', classpath] if classpath else []
        )
        report, gave_up, _ = check_all(cmd_flow, files, work_dir, jobs=jobs)
        shutil.rmtree(work_dir / 'flow_out', ignore_errors=True)
        from droidasc.gates.semantic_stats import ERROR

        failing = {m.group(1) for m in ERROR.finditer(report)} | set(gave_up)
        clean_files = [f for f in files if f not in failing]

        model = _load_dex_model(target, dex_arg)
        try:
            stubs_dir = stubs_cache if stubs_cache is not None else (work_dir / 'stubs.jar')
            if stubs_cache is None or not stubs_cache.exists():
                build_stubs(model, stubs_dir)
            out_dir = work_dir / 'classes'
            comp_top, miss_top = compile_clean_sources(
                compiler, work_dir / 'src', clean_files, stubs_dir, classpath or '', out_dir, work_dir, jobs=jobs
            )
            full_cp = os.pathsep.join([p for p in (classpath, str(stubs_dir)) if p])
            cfg_res = compare_cfg(model, out_dir, classpath=full_cp)
            diff_res = (
                compare_differential(model, out_dir, classpath=full_cp, max_methods=max_diff_methods)
                if differential
                else None
            )
        finally:
            _reset_util_hooks()

        res = {
            'total_files': len(files),
            'clean_files': len(clean_files),
            'compiled_top_files': comp_top,
            'missing_top_files': len(miss_top),
            **cfg_res,
        }
        if diff_res is not None:
            res['differential'] = diff_res
        return res
    finally:
        if cleanup:
            shutil.rmtree(work_dir, ignore_errors=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('target', help='APK or DEX path')
    p.add_argument('--dex', default='classes.dex', help='DEX entry name(s) or "all"')
    p.add_argument('--classpath', default=os.environ.get('CP', ''), help='Android/JDK classpath')
    p.add_argument('--jobs', type=int, default=4)
    p.add_argument('--work', type=Path, default=None)
    p.add_argument('--stubs-cache', type=Path, default=None)
    p.add_argument('--differential', action='store_true', help='Also run differential bytecode execution')
    p.add_argument('--max-diff-methods', type=int, default=500)
    args = p.parse_args()

    res = run_cfg_check(
        args.target,
        dex_arg=args.dex,
        classpath=args.classpath,
        jobs=args.jobs,
        work_dir=args.work,
        stubs_cache=args.stubs_cache,
        differential=args.differential,
        max_diff_methods=args.max_diff_methods,
    )
    st = res['stats']
    print(
        f"CFG gate: compared={st['compared_methods']} | "
        f"cond_shifts={len(res['cond_shifts'])} switch_shifts={len(res['switch_shifts'])} "
        f"loop_shifts={len(res['loop_shifts'])} path_shifts={len(res['path_shifts'])}"
    )
    if 'differential' in res:
        dst = res['differential']['stats']
        dsh = res['differential']['diff_shifts']
        print(
            f"Differential gate: candidates={dst['candidate_methods']} "
            f"executed_methods={dst['executed_methods']} compared_cases={dst['compared_cases']} "
            f"diff_shifts={len(dsh)}"
        )
        for sample in dsh[:10]:
            print('  DIFF SHIFT:', sample)
    for label in ('cond_shifts', 'switch_shifts', 'loop_shifts', 'path_shifts'):
        for sample in res[label][:10]:
            print(f'  {label.upper()}:', sample)
    total_shifts = (
        len(res['cond_shifts'])
        + len(res['switch_shifts'])
        + len(res['loop_shifts'])
        + len(res['path_shifts'])
        + (len(res['differential']['diff_shifts']) if 'differential' in res else 0)
    )
    sys.exit(1 if total_shifts else 0)


if __name__ == '__main__':
    main()
