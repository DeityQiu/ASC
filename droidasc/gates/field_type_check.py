#!/usr/bin/env python3
"""Compare javac-emitted .class field & type instructions against original DEX.

    python tests/java_field_type_check.py app.apk --classpath android.jar [--dex all]

Compiles every zero-error .java file through javac's GENERATE phase (or reuses
--reuse / --reuse-classes) and performs two mechanical bytecode checks per method:

1. Field read/write target alignment:
   DEX iget*/iput*/sget*/sput* vs JVM getfield/putfield/getstatic/putstatic.
   Resolves (owner, name, descriptor) per JVMS 5.4.3.2 along class ->
   superinterfaces -> superclass and requires BOTH sides to:
   - have identical direction (read vs write) and kind (instance vs static), and
   - resolve to the exact same field declaration (catching subclass field hiding
     where v.x resolves to Sub.x instead of ((Super) v).x, static/instance
     mixups, and dropped/extra field reads or writes).

2. Type-instruction sequence alignment:
   DEX new-instance, new-array/filled-new-array, check-cast, instance-of, and
   const-class vs JVM new, newarray/anewarray/multianewarray, checkcast,
   instanceof, and ldc Class / Wrapper.TYPE.
"""
import argparse
import collections
from concurrent.futures import ProcessPoolExecutor
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes  # noqa: E402
from droidasc.gates.invoke_check import (  # noqa: E402
    BATCH,
    ERROR,
    _ANON_BIN_RE,
    _ANON_DEX_RE,
    _DESC_CLASS_RE,
    _H,
    _I,
    _decompile_entry,
    _load_dex_model,
    _read_dex_inputs,
    _reset_util_hooks,
    _shared_defaults,
    build_stubs,
    check_all,
    compile_clean_sources,
    javac,
)

_PRIM_NEWARRAY = {
    4: '[Z',
    5: '[C',
    6: '[F',
    7: '[D',
    8: '[B',
    9: '[S',
    10: '[I',
    11: '[J',
}

_WRAPPER_TO_PRIM_DESC = {
    'java/lang/Boolean': 'Z',
    'java/lang/Byte': 'B',
    'java/lang/Character': 'C',
    'java/lang/Short': 'S',
    'java/lang/Integer': 'I',
    'java/lang/Long': 'J',
    'java/lang/Float': 'F',
    'java/lang/Double': 'D',
    'java/lang/Void': 'V',
}


def parse_class_header_with_fields(data: bytes):
    """Fast .class header parser returning (this, super, itfs, fields)."""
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
            cp[i] = data[pos : pos + ln].decode('utf-8', 'replace')
            pos += ln
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = struct.unpack_from('>H', data, pos)[0]
            pos += 2
        elif tag in (9, 10, 11, 12, 17, 18):
            pos += 4
        elif tag in (3, 4):
            pos += 4
        elif tag in (5, 6):
            pos += 8
            i += 1
        elif tag == 15:
            pos += 3
        else:
            return None
        i += 1
    _, this_idx, sup_idx = struct.unpack_from('>HHH', data, pos)
    pos += 6
    this_cls = cp[cp[this_idx]]
    sup_cls = cp[cp[sup_idx]] if sup_idx else None
    icount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    itfs = tuple(cp[cp[struct.unpack_from('>H', data, pos + 2 * k)[0]]] for k in range(icount))
    pos += 2 * icount
    fcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    fields = []
    for _ in range(fcount):
        fflags, fname_idx, fdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        has_cv = False
        for _ in range(ac):
            aname_idx, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[aname_idx] == 'ConstantValue':
                has_cv = True
            pos += al
        fields.append((cp[fname_idx], cp[fdesc_idx], fflags, has_cv))
    return this_cls, sup_cls, itfs, tuple(fields)


class _FieldClasspathLookup:
    """Lazy .class field/hierarchy reader over --classpath jars and JDK jmods."""

    def __init__(self, classpath: str):
        self.jars = []  # [(ZipFile, prefix)]
        self.cache = {}
        if classpath:
            for part in classpath.split(os.pathsep):
                p = Path(part)
                if p.is_file() and zipfile.is_zipfile(p):
                    self.jars.append((zipfile.ZipFile(p), ''))
        try:
            jc = Path(javac()).resolve()
            jmods = jc.parent.parent / 'jmods'
            if jmods.is_dir():
                for jm in sorted(jmods.glob('java.*.jmod')):
                    try:
                        self.jars.append((zipfile.ZipFile(jm), 'classes/'))
                    except Exception:
                        pass
        except Exception:
            pass

    def get(self, desc: str):
        if desc in self.cache:
            return self.cache[desc]
        if not (desc.startswith('L') and desc.endswith(';')):
            self.cache[desc] = None
            return None
        rel = desc[1:-1] + '.class'
        parsed = None
        for zf, prefix in self.jars:
            try:
                data = zf.read(prefix + rel)
            except KeyError:
                continue
            hdr = parse_class_header_with_fields(data)
            if hdr is not None:
                _, sup, itfs, fields = hdr
                sup_d = f'L{sup};' if sup else None
                itf_ds = tuple(f'L{i};' for i in itfs)
                parsed = (sup_d, itf_ds, fields)
                break
        self.cache[desc] = parsed
        return parsed

    def close(self):
        for zf, _ in self.jars:
            zf.close()


def parse_class_fields_and_types(data: bytes):
    """Parse a .class file into class metadata, declared fields, and per-method ops."""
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
            idx = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            cp[i] = (tag, idx)
        elif tag in (9, 10, 11, 12, 17, 18):
            a, b = struct.unpack_from('>HH', data, pos)
            pos += 4
            cp[i] = (tag, a, b)
        elif tag in (3, 4):
            pos += 4
            cp[i] = (tag,)
        elif tag in (5, 6):
            pos += 8
            cp[i] = (tag,)
            i += 1
        elif tag == 15:
            rk, ri = struct.unpack_from('>BH', data, pos)
            pos += 3
            cp[i] = (15, rk, ri)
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
    decl_fields = []
    for _ in range(fcount):
        fflags, fname_idx, fdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        has_cv = False
        for _ in range(ac):
            aname_idx, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[aname_idx][1] == 'ConstantValue':
                has_cv = True
            pos += al
        decl_fields.append((cp[fname_idx][1], cp[fdesc_idx][1], fflags, has_cv))

    mcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    raw_methods = []
    for _ in range(mcount):
        mflags, mname_idx, mdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        mname = cp[mname_idx][1]
        mdesc = cp[mdesc_idx][1]
        code_bytes = None
        exc_handler_pcs = ()
        for _ in range(ac):
            aname_idx, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[aname_idx][1] == 'Code':
                code_len = struct.unpack_from('>I', data, pos + 4)[0]
                code_bytes = data[pos + 8 : pos + 8 + code_len]
                epos = pos + 8 + code_len
                elen = struct.unpack_from('>H', data, epos)[0]
                exc_handler_pcs = tuple(
                    struct.unpack_from('>H', data, epos + 2 + 8 * k + 4)[0] for k in range(elen)
                )
            pos += al
        raw_methods.append((mflags, mname, mdesc, code_bytes, exc_handler_pcs))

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

    defaults = {}
    if cflags & 0x0200 and b'asc_default$' in data:
        defaults = _shared_defaults(raw_methods, this_cls, resolve_ref)
    methods = {}
    null_casts_by_method = {}
    for mflags, mname, mdesc, code_bytes, exc_handler_pcs in raw_methods:
        fops = []
        tops = []
        calls = []
        null_casts = []
        if code_bytes is not None:
            jump_targets = set(exc_handler_pcs)
            jpc = 0
            jn = len(code_bytes)
            while jpc < jn:
                jop = code_bytes[jpc]
                if (0x99 <= jop <= 0xA8) or jop in (0xC6, 0xC7):
                    jump_targets.add(jpc + struct.unpack_from('>h', code_bytes, jpc + 1)[0])
                    jpc += 3
                elif jop in (0xC8, 0xC9):
                    jump_targets.add(jpc + struct.unpack_from('>i', code_bytes, jpc + 1)[0])
                    jpc += 5
                elif jop == 0xAA:
                    pad = (4 - ((jpc + 1) % 4)) % 4
                    base = jpc + 1 + pad
                    def_o, low, high = struct.unpack_from('>iii', code_bytes, base)
                    jump_targets.add(jpc + def_o)
                    for k in range(high - low + 1):
                        jump_targets.add(jpc + struct.unpack_from('>i', code_bytes, base + 12 + 4 * k)[0])
                    jpc = base + 12 + 4 * (high - low + 1)
                elif jop == 0xAB:
                    pad = (4 - ((jpc + 1) % 4)) % 4
                    base = jpc + 1 + pad
                    def_o, npairs = struct.unpack_from('>ii', code_bytes, base)
                    jump_targets.add(jpc + def_o)
                    for k in range(npairs):
                        jump_targets.add(jpc + struct.unpack_from('>i', code_bytes, base + 12 + 8 * k)[0])
                    jpc = base + 8 + 8 * npairs
                elif jop == 0xC4:
                    jpc += 6 if code_bytes[jpc + 1] == 0x84 else 4
                elif jop in (0xB9, 0xBA):
                    jpc += 5
                elif jop == 0xC5:
                    jpc += 4
                elif jop in (0x11, 0x13, 0x14, 0x84, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xBB, 0xBD, 0xC0, 0xC1):
                    jpc += 3
                elif jop in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9, 0xBC):
                    jpc += 2
                else:
                    jpc += 1
            pc = 0
            n = len(code_bytes)
            prev_op = -1
            while pc < n:
                op = code_bytes[pc]
                cur_pc = pc
                if op in (0xB2, 0xB3, 0xB4, 0xB5):
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    owner, fname, fdesc = resolve_ref(idx)
                    fkind = {0xB2: 'sget', 0xB3: 'sput', 0xB4: 'iget', 0xB5: 'iput'}[op]
                    fops.append((fkind, owner, fname, fdesc))
                    pc += 3
                elif op == 0xBB:
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    tops.append(('new', cls_desc_from_cp(idx)))
                    pc += 3
                elif op == 0xBC:
                    atype = code_bytes[pc + 1]
                    tops.append(('new_array', _PRIM_NEWARRAY[atype]))
                    pc += 2
                elif op == 0xBD:
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    tops.append(('new_array', '[' + cls_desc_from_cp(idx)))
                    pc += 3
                elif op == 0xC5:
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    dims = code_bytes[pc + 3]
                    tops.append(('multi_new_array', cls_desc_from_cp(idx), dims))
                    pc += 4
                elif op == 0xC0:
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    cdesc = cls_desc_from_cp(idx)
                    tops.append(('check_cast', cdesc))
                    if prev_op == 0x01 and cur_pc not in jump_targets:
                        null_casts.append(cdesc)
                    pc += 3
                elif op == 0xC1:
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    tops.append(('instance_of', cls_desc_from_cp(idx)))
                    pc += 3
                elif op in (0x12, 0x13):
                    if op == 0x12:
                        idx = code_bytes[pc + 1]
                        pc += 2
                    else:
                        idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                        pc += 3
                    entry = cp[idx]
                    if entry and entry[0] == 7:
                        cname = cp[entry[1]][1]
                        tops.append(('const_class', cname if cname.startswith('[') else f'L{cname};'))
                    elif (
                        entry
                        and entry[0] == 8
                        and '/' in this_cls
                        and pc + 3 <= n
                        and code_bytes[pc] == 0xB8
                    ):
                        c_str = cp[entry[1]][1]
                        mo, mn, md = resolve_ref(struct.unpack_from('>H', code_bytes, pc + 1)[0])
                        if (
                            mo.endswith('$AscClass')
                            and mn == 'of'
                            and md == '(Ljava/lang/String;)Ljava/lang/Class;'
                            and '/' not in c_str
                            and '.' not in c_str
                        ):
                            tops.append(('const_class', c_str if c_str.startswith('[') else f'L{c_str};'))
                elif op in (0xB6, 0xB7, 0xB8, 0xB9):
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    ref = resolve_ref(idx)
                    if defaults and op in (0xB7, 0xB9):
                        ref = defaults.get(ref, ref)
                    calls.append(('call', *ref))
                    pc += 5 if op == 0xB9 else 3
                elif op == 0xBA:
                    idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    indy = cp[idx]
                    bsm_idx, nt_idx = indy[1], indy[2]
                    nt = cp[nt_idx]
                    dyn_desc = cp[nt[2]][1]
                    if bsm_idx < len(bsms):
                        mh_idx, b_args = bsms[bsm_idx]
                        mh = cp[mh_idx]
                        bsm_owner, _, _ = resolve_ref(mh[2])
                        target = None
                        if bsm_owner == 'java/lang/invoke/LambdaMetafactory' and len(b_args) >= 2:
                            tmh = cp[b_args[1]]
                            if tmh and tmh[0] == 15:
                                target = (tmh[1],) + resolve_ref(tmh[2])
                        calls.append(('indy', bsm_owner, dyn_desc, target))
                    pc += 5
                elif op == 0xAA:
                    pad = (4 - ((pc + 1) % 4)) % 4
                    base = pc + 1 + pad
                    low, high = struct.unpack_from('>ii', code_bytes, base + 4)
                    pc = base + 12 + 4 * (high - low + 1)
                elif op == 0xAB:
                    pad = (4 - ((pc + 1) % 4)) % 4
                    base = pc + 1 + pad
                    npairs = struct.unpack_from('>i', code_bytes, base + 4)[0]
                    pc = base + 8 + 8 * npairs
                elif op == 0xC4:
                    sub = code_bytes[pc + 1]
                    pc += 6 if sub == 0x84 else 4
                elif op in (0x10, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9):
                    pc += 2
                elif op in (
                    0x11, 0x14, 0x84, 0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E,
                    0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
                    0xC6, 0xC7,
                ):
                    pc += 3
                elif op in (0xC8, 0xC9):
                    pc += 5
                else:
                    pc += 1
                prev_op = op
        methods[(mname, mdesc)] = (mflags, fops, tops, calls)
        if null_casts:
            null_casts_by_method[(mname, mdesc)] = tuple(null_casts)
    return {
        'this': this_cls,
        'super': sup_cls,
        'interfaces': itfs,
        'flags': cflags,
        'fields': tuple(decl_fields),
        'methods': methods,
        'null_casts': null_casts_by_method,
    }


def scan_dex_method_fields_and_types(dex, method):
    """Return (fops, tops, dinvs) for a tinydex DexMethod."""
    off = method._code_off
    if off == 0:
        return None
    buf = dex.buf
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2
    pos = start
    fops = []
    tops = []
    dinvs = []
    while pos < end:
        op = buf[pos]
        if op == 0x00 and buf[pos + 1] in (1, 2, 3):
            kind, count = buf[pos + 1], _H(buf, pos + 2)[0]
            if kind == 1:
                units = count * 2 + 4
            elif kind == 2:
                units = count * 4 + 2
            else:
                units = (_I(buf, pos + 4)[0] * count + 1) // 2 + 4
            pos += units * 2
            continue
        if 0x52 <= op <= 0x6D:
            fidx = _H(buf, pos + 2)[0]
            df = dex.get_field(fidx)
            owner_desc = df.cls.fullname
            owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
            if op <= 0x58:
                fkind = 'iget'
            elif op <= 0x5F:
                fkind = 'iput'
            elif op <= 0x66:
                fkind = 'sget'
            else:
                fkind = 'sput'
            fops.append((fkind, owner_int, df.name, df.type.descriptor))
            pos += 4
            continue
        if op in (0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24, 0x25):
            tidx = _H(buf, pos + 2)[0]
            tdesc = dex.get_type(tidx).descriptor
            tkind = {
                0x1C: 'const_class',
                0x1F: 'check_cast',
                0x20: 'instance_of',
                0x22: 'new',
                0x23: 'new_array',
                0x24: 'new_array',
                0x25: 'new_array',
            }[op]
            tops.append((tkind, tdesc))
            pos += 6 if op in (0x24, 0x25) else 4
            continue
        if op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
            midx = _H(buf, pos + 2)[0]
            dm = dex.get_method(midx)
            owner_desc = dm.cls.fullname
            owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
            proto = dm.prototype
            p_str = ''.join(p.descriptor for p in proto.parameters_type)
            r_str = dex.get_type(proto.return_type_idx).descriptor
            dinvs.append((owner_int, dm.name, f'({p_str}){r_str}'))
            pos += 6
            continue
        known = dvm_opcodes.get(op)
        if known is None:
            break
        pos += known.oplen * 2
    return fops, tops, dinvs


def _count_verified_dex_upcasts(dex, method, this_desc: str, is_sub_fn) -> collections.Counter:
    """Mechanically count `check-cast vA, T` instructions in `method` where `vA`
    already holds `null` or a static reference subtype `S <= T` on all incoming
    CFG paths (which `javac` JLS §5.5 / `Gen.visitTypeCast` elides)."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes
    from droidasc.asc_core.utils.leb128 import read_sleb128, read_uleb128_fast

    upcasts = collections.Counter()
    off = method._code_off
    if off == 0:
        return upcasts
    buf = dex.buf
    regs_cnt, ins_cnt = _H(buf, off)[0], _H(buf, off + 2)[0]
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2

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
            h_targets = []
            for _ in range(abs(h_sz)):
                _, c = read_uleb128_fast(buf, hp)
                hp += c
                addr, c = read_uleb128_fast(buf, hp)
                hp += c
                leaders.add(addr)
                h_targets.append(addr)
            if h_sz <= 0:
                addr, _ = read_uleb128_fast(buf, hp)
                leaders.add(addr)
                h_targets.append(addr)
            leaders.add(s_u)
            if s_u + c_u < insns_size:
                leaders.add(s_u + c_u)
            try_ranges.append((s_u, s_u + c_u, tuple(h_targets)))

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
        if op == 0x28:
            t = u + struct.unpack_from('<b', buf, pos + 1)[0]
            jts = (t,); falls = False; leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif op == 0x29:
            t = u + struct.unpack_from('<h', buf, pos + 2)[0]
            jts = (t,); falls = False; leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif op == 0x2A:
            t = u + struct.unpack_from('<i', buf, pos + 2)[0]
            jts = (t,); falls = False; leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif 0x32 <= op <= 0x3D:
            t = u + struct.unpack_from('<h', buf, pos + 2)[0]
            jts = (t,); leaders.add(t)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif op in (0x2B, 0x2C):
            p = pos + struct.unpack_from('<i', buf, pos + 2)[0] * 2
            ts = []
            if start <= p < end and buf[p] == 0x00 and buf[p + 1] in (1, 2):
                pk, cnt = buf[p + 1], _H(buf, p + 2)[0]
                tbase = (p + 8) if pk == 1 else (p + 4 + 4 * cnt)
                for k in range(cnt):
                    t = u + struct.unpack_from('<i', buf, tbase + 4 * k)[0]
                    ts.append(t); leaders.add(t)
            jts = tuple(ts)
            if u + ulen < insns_size: leaders.add(u + ulen)
        elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
            falls = False
            if u + ulen < insns_size: leaders.add(u + ulen)
        insns.append((u, pos, op, ulen, jts, falls))
        pos += ulen * 2

    if not insns:
        return upcasts

    sorted_leaders = sorted(u for u in leaders if 0 <= u < insns_size)
    blk_of_u = {lu: idx for idx, lu in enumerate(sorted_leaders)}
    n_blks = len(sorted_leaders)
    blk_insns = [[] for _ in range(n_blks)]
    cur_b = 0
    for item in insns:
        if item[0] in blk_of_u:
            cur_b = blk_of_u[item[0]]
        blk_insns[cur_b].append(item)

    succs = [set() for _ in range(n_blks)]
    for bi, bins in enumerate(blk_insns):
        if not bins:
            continue
        bu0 = bins[0][0]
        for s_u, e_u, h_ts in try_ranges:
            if s_u <= bu0 < e_u:
                for ht in h_ts:
                    if ht in blk_of_u:
                        succs[bi].add(blk_of_u[ht])
        lu, _, _, ulen, jts, falls = bins[-1]
        for jt in jts:
            if jt in blk_of_u:
                succs[bi].add(blk_of_u[jt])
        if falls and (lu + ulen) in blk_of_u:
            succs[bi].add(blk_of_u[lu + ulen])

    entry_regs = {}
    p_reg = regs_cnt - ins_cnt
    if not (method.access_flags & 0x8):
        entry_regs[p_reg] = this_desc
        p_reg += 1
    for pt in dex.get_prototype(method.proto_idx).parameters_type:
        pd = pt.descriptor
        if pd[:1] in ('L', '['):
            entry_regs[p_reg] = pd
        p_reg += 2 if pd in ('J', 'D') else 1

    def merge_types(t1: str, t2: str):
        if t1 == t2:
            return t1
        if t1 == 'null':
            return t2
        if t2 == 'null':
            return t1
        if is_sub_fn(t1, t2):
            return t2
        if is_sub_fn(t2, t1):
            return t1
        return None

    def step_block(bi, st_in, record=False):
        st = dict(st_in)
        last_res = None
        for _, p, op, _, _, _ in blk_insns[bi]:
            if op == 0x07:
                va, vb = buf[p + 1] & 0xF, buf[p + 1] >> 4
                if vb in st: st[va] = st[vb]
                else: st.pop(va, None)
            elif op == 0x08:
                va, vb = buf[p + 1], _H(buf, p + 2)[0]
                if vb in st: st[va] = st[vb]
                else: st.pop(va, None)
            elif op == 0x09:
                va, vb = _H(buf, p + 2)[0], _H(buf, p + 4)[0]
                if vb in st: st[va] = st[vb]
                else: st.pop(va, None)
            elif op == 0x0C:
                va = buf[p + 1]
                if last_res is not None: st[va] = last_res
                else: st.pop(va, None)
                last_res = None
            elif op == 0x0D:
                st[buf[p + 1]] = 'Ljava/lang/Throwable;'
                last_res = None
            elif op == 0x12:
                va = buf[p + 1] & 0xF
                nib = (buf[p + 1] >> 4) & 0xF
                if nib == 0: st[va] = 'null'
                else: st.pop(va, None)
            elif op in (0x13, 0x14, 0x15):
                va = buf[p + 1]
                val = struct.unpack_from('<h', buf, p + 2)[0] if op == 0x13 else (_I(buf, p + 2)[0] if op == 0x14 else _H(buf, p + 2)[0])
                if val == 0: st[va] = 'null'
                else: st.pop(va, None)
            elif op in (0x1A, 0x1B):
                st[buf[p + 1]] = 'Ljava/lang/String;'
            elif op == 0x1C:
                st[buf[p + 1]] = 'Ljava/lang/Class;'
            elif op == 0x1F:
                va = buf[p + 1]
                td = dex.get_type(_H(buf, p + 2)[0]).descriptor
                cur = st.get(va)
                if record and cur is not None and (cur == 'null' or is_sub_fn(cur, td)):
                    upcasts[td] += 1
                st[va] = td
            elif op == 0x22:
                st[buf[p + 1]] = dex.get_type(_H(buf, p + 2)[0]).descriptor
            elif op == 0x23:
                st[buf[p + 1] & 0xF] = dex.get_type(_H(buf, p + 2)[0]).descriptor
            elif op in (0x24, 0x25):
                last_res = dex.get_type(_H(buf, p + 2)[0]).descriptor
            elif op == 0x46:
                va, vb = buf[p + 1], buf[p + 2]
                at = st.get(vb)
                if at and at.startswith('[') and at[1:2] in ('L', '['):
                    st[va] = at[1:]
                else:
                    st.pop(va, None)
            elif op == 0x54:
                va = buf[p + 1] & 0xF
                fd = dex.get_field(_H(buf, p + 2)[0]).type.descriptor
                if fd[:1] in ('L', '['): st[va] = fd
                else: st.pop(va, None)
            elif op == 0x62:
                va = buf[p + 1]
                fd = dex.get_field(_H(buf, p + 2)[0]).type.descriptor
                if fd[:1] in ('L', '['): st[va] = fd
                else: st.pop(va, None)
            elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                dm = dex.get_method(_H(buf, p + 2)[0])
                rd = dex.get_type(dm.prototype.return_type_idx).descriptor
                last_res = rd if rd[:1] in ('L', '[') else None
            elif op == 0xFA or op == 0xFB:
                last_res = None
            else:
                # Invalidate overwritten primitive destination registers
                if op in (0x01, 0x04, 0x20, 0x21) or (0x52 <= op <= 0x58) or (0x7B <= op <= 0x8F) or (0xB0 <= op <= 0xD7):
                    va = buf[p + 1] & 0xF
                    st.pop(va, None)
                    if op in (0x04, 0x53, 0x7D, 0x7E, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B) or (0xBB <= op <= 0xC5) or (0xCB <= op <= 0xCF):
                        st.pop(va + 1, None)
                elif op in (0x02, 0x05, 0x0A, 0x0B, 0x16, 0x17, 0x18, 0x19) or (0x2D <= op <= 0x31) or (0x44 <= op <= 0x4A) or (0x60 <= op <= 0x66) or (0x90 <= op <= 0xAF) or (0xD8 <= op <= 0xE2):
                    va = buf[p + 1]
                    st.pop(va, None)
                    if op in (0x05, 0x0B, 0x16, 0x17, 0x18, 0x19, 0x45, 0x61) or (0x9B <= op <= 0xA5) or (0xAB <= op <= 0xAF):
                        st.pop(va + 1, None)
                elif op in (0x03, 0x06):
                    va = _H(buf, p + 2)[0]
                    st.pop(va, None)
                    if op == 0x06:
                        st.pop(va + 1, None)
        return st

    in_states = [None] * n_blks
    in_states[0] = entry_regs
    work = collections.deque([0])
    in_q = {0}
    iters = 0
    max_iters = n_blks * 12 + 32
    while work and iters < max_iters:
        iters += 1
        bi = work.popleft()
        in_q.discard(bi)
        st_out = step_block(bi, in_states[bi], record=False)
        for nb in succs[bi]:
            cur_in = in_states[nb]
            if cur_in is None:
                in_states[nb] = dict(st_out)
                if nb not in in_q:
                    work.append(nb); in_q.add(nb)
            else:
                merged = {}
                for r, tv in cur_in.items():
                    if r in st_out:
                        mt = merge_types(tv, st_out[r])
                        if mt is not None:
                            merged[r] = mt
                if merged != cur_in:
                    in_states[nb] = merged
                    if nb not in in_q:
                        work.append(nb); in_q.add(nb)

    for bi in range(n_blks):
        if in_states[bi] is not None:
            step_block(bi, in_states[bi], record=True)
    return upcasts


def compare_fields_and_types(model: dict, out_dir: Path, classpath: str = None):
    """Compare all compiled .class files in out_dir against DEX methods in model."""
    from dadguard.decompiler import enums, util
    from droidasc.asc_core.utils.leb128 import read_uleb128_fast
    from droidasc.gates.invoke_check import _is_inlined_dex_anon_cls

    cls_records = model['cls_records']
    bin_name_of = model['bin_name_of']
    dex_desc_of_bin = model['dex_desc_of_bin']
    supers_of = model['supers_of']

    cp_lookup = _FieldClasspathLookup(classpath)

    compiled_classes = {}
    anon_compiled = {}
    for cf in sorted(out_dir.rglob('*.class')):
        info = parse_class_fields_and_types(cf.read_bytes())
        if info is None:
            continue
        bname = info['this']
        if bname in dex_desc_of_bin:
            compiled_classes[bname] = info
        else:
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

    # Precompute DEX static_values_off non-null field indices per class
    dex_const_fields = {}

    def _has_dex_static_const(c_desc: str, f_idx_in_static: int) -> bool:
        s = dex_const_fields.get(c_desc)
        if s is None:
            s = set()
            rec = cls_records.get(c_desc)
            if rec is not None:
                dx, _, cd, _ = rec
                sv_off = _I(dx.buf, cd._class_def_off + 28)[0]
                if sv_off:
                    from droidasc.asc_core.utils.dex_parser import parse_encoded_array

                    elems = parse_encoded_array(dx.buf, sv_off, set(), set(), set(), set())
                    for k_i, el in enumerate(elems):
                        if el[0] != 0x1E:  # not VALUE_NULL
                            s.add(k_i)
            dex_const_fields[c_desc] = s
        return f_idx_in_static in s

    hier_cache = {}
    fdecl_cache = {}
    ancestors_cache = {}
    fresolve_cache = {}

    def pkg_of(d: str) -> str:
        if not d.startswith('L'):
            return ''
        inner = d[1:-1]
        if inner.startswith('@anon:'):
            inner = inner[6:]
        return inner[: inner.rfind('/')] if '/' in inner else ''

    def get_hierarchy(cur: str):
        res = hier_cache.get(cur)
        if res is not None:
            return res
        if cur.startswith('L@anon:'):
            raw_anon = cur[7:-1]
            ainfo = anon_compiled.get(raw_anon)
            if ainfo is not None:
                sup = f"L{unmap_bin(ainfo['super'])};" if ainfo['super'] else None
                itfs = tuple(f'L{unmap_bin(i)};' for i in ainfo['interfaces'])
                res = (sup, itfs)
                hier_cache[cur] = res
                return res
        if cur in cls_records:
            sups = supers_of.get(cur, ())
            sup = None
            itfs = []
            rec_dex, _, rec_cdef, _ = cls_records[cur]
            has_sup = rec_cdef.superclass_idx != 0xFFFFFFFF
            if has_sup and sups:
                sup = sups[0]
                itfs = list(sups[1:])
            else:
                itfs = list(sups)
            res = (sup, tuple(itfs))
        else:
            cph = cp_lookup.get(cur)
            if cph is not None:
                res = (cph[0], cph[1])
            else:
                res = ('Ljava/lang/Object;' if cur != 'Ljava/lang/Object;' else None, ())
        hier_cache[cur] = res
        return res

    def get_declared_fields(cur: str):
        """Return [(norm_fname, raw_fname, ftype_desc, flags, is_compile_const)] on cur."""
        res = fdecl_cache.get(cur)
        if res is not None:
            return res
        out = []
        if cur.startswith('L@anon:'):
            raw_anon = cur[7:-1]
            ainfo = anon_compiled.get(raw_anon)
            if ainfo is not None:
                for fn, fd, fl, hcv in ainfo['fields']:
                    ufd = unmap_desc(fd)
                    out.append((fn, fn, ufd, fl, hcv))
        elif cur in cls_records:
            dx, _, cd, _ = cls_records[cur]
            st_idx = 0
            for f in cd.fields:
                fn = f.name
                fd = f.type.descriptor
                fl = f.access_flags
                nfn = util.field_name(util.field_alias(cur, fn, fd), cur, fd)
                is_cv = False
                if f.is_static:
                    if (fl & 0x0018) == 0x0018 and (fd in ('Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D', 'Ljava/lang/String;')):
                        is_cv = _has_dex_static_const(cur, st_idx)
                    st_idx += 1
                out.append((nfn, fn, fd, fl, is_cv))
        else:
            cph = cp_lookup.get(cur)
            if cph is not None:
                for fn, fd, fl, hcv in cph[2]:
                    out.append((fn, fn, fd, fl, hcv))
        fdecl_cache[cur] = tuple(out)
        return fdecl_cache[cur]

    def ancestors(d: str) -> frozenset:
        res = ancestors_cache.get(d)
        if res is not None:
            return res
        seen = {d, 'Ljava/lang/Object;'}
        q = [d]
        while q and len(seen) < 256:
            c = q.pop()
            sup, itfs = get_hierarchy(c)
            for nxt in ([sup] if sup else []) + list(itfs):
                if nxt and nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        res = frozenset(seen)
        ancestors_cache[d] = res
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

    def resolve_jvm_field(owner_int: str, fname: str, fdesc: str, want_static: bool = None, by_raw: bool = False):
        """Resolve (owner, fname, fdesc) per JVMS 5.4.3.2 to (decl_desc, norm_name, flags, is_cv)."""
        key = (owner_int, fname, fdesc, want_static, by_raw)
        if key in fresolve_cache:
            return fresolve_cache[key]
        start_d = owner_int if owner_int.startswith('[') else f'L{owner_int};'
        start_pkg = pkg_of(start_d)
        seen = set()

        def _search(cur: str):
            if not cur or cur in seen:
                return None
            seen.add(cur)
            for nfn, rfn, fd, fl, is_cv in get_declared_fields(cur):
                cand_name = rfn if by_raw else nfn
                if cand_name != fname or fd != fdesc:
                    continue
                if cur != start_d and (fl & 0x0002):
                    continue
                if cur != start_d and not (fl & 0x0005) and pkg_of(cur) != start_pkg:
                    continue
                if want_static is not None and bool(fl & 0x0008) != want_static:
                    continue
                return (cur, nfn, fl, is_cv)
            sup, itfs = get_hierarchy(cur)
            for itf in itfs:
                r = _search(itf)
                if r is not None:
                    return r
            if sup:
                return _search(sup)
            return None

        res = _search(start_d)
        fresolve_cache[key] = res
        return res

    stats = collections.Counter()
    field_sugar = collections.Counter()
    type_sugar = collections.Counter()
    field_shifts = []
    field_missing_or_extra = []
    dead_dex_field_reads = []
    type_shifts = []
    type_missing_or_extra = []
    dead_dex_types = []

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
            stats['matched_classes'] += 1

            sup_desc = (
                dex.get_type(cdef.superclass_idx).descriptor
                if cdef.superclass_idx != 0xFFFFFFFF
                else None
            )
            is_enum = bool(cdef_flags & 0x4000) and sup_desc == 'Ljava/lang/Enum;'
            static_twins, inst_twins = enums._twins_of(desc)

            # Rebuilt enum's synthetic $VALUES array field name
            enum_values_fname = None
            if is_enum:
                wanted_arr = '[' + desc
                arr_cands = [
                    f.name
                    for f in cdef.fields
                    if f.type.descriptor == wanted_arr and (f.access_flags & 0x1008) == 0x1008
                ]
                if enums.VALUES_FIELD in arr_cands:
                    enum_values_fname = enums.VALUES_FIELD
                elif len(arr_cands) == 1:
                    enum_values_fname = arr_cands[0]

            dex_methods_by_cls_key = {}
            for m in cdef.methods:
                if m._code_off == 0:
                    continue
                proto = dex.get_prototype(m.proto_idx)
                p_str = ''.join(p.descriptor for p in proto.parameters_type)
                r_str = dex.get_type(proto.return_type_idx).descriptor
                raw_desc = f'({p_str}){r_str}'
                mname = m.name
                if mname in ('<init>', '<clinit>'):
                    cls_mname = mname
                else:
                    shown = util.java_name(mname)
                    if m.access_flags & 0x8:
                        cls_mname = (
                            static_twins.get((mname, raw_desc))
                            or enums.static_name(desc, mname, raw_desc)
                            or shown
                        )
                    else:
                        cls_mname = (
                            inst_twins.get((mname, raw_desc))
                            or enums.inherited_instance_twin_name(desc, mname, raw_desc)
                            or shown
                        )
                dex_methods_by_cls_key[(cls_mname, raw_desc)] = m
                if is_enum and mname == '<init>':
                    params = enums._parameter_types(raw_desc)
                    stripped = [p for idx_p, p in enumerate(params) if idx_p not in (0, 1)]
                    std_enum_desc = f"(Ljava/lang/String;I{''.join(stripped)})V"
                    dex_methods_by_cls_key.setdefault(('<init>', std_enum_desc), m)

            lambda_bodies = {
                (mn, md): (fops, tops, calls)
                for (mn, md), (mf, fops, tops, calls) in cinfo['methods'].items()
                if mn.startswith('lambda$') and (mf & 0x1000)
            }

            top_dex_prefix = desc[1:-1].split('$', 1)[0] + '$'
            top_bin_prefix = bin_name.split('$', 1)[0] + '$'

            for (cmname, cmdesc), (cmflags, raw_cfops, raw_ctops, raw_ccalls) in cinfo['methods'].items():
                if cmflags & 0x1000:
                    continue
                unmapped_cmdesc = unmap_desc(cmdesc)
                dm = dex_methods_by_cls_key.get((cmname, unmapped_cmdesc))
                if dm is None:
                    continue
                if is_enum and cmname in ('<clinit>', 'values', 'valueOf'):
                    continue
                scanned = scan_dex_method_fields_and_types(dex, dm)
                if scanned is None:
                    continue
                raw_dfops, raw_dtops, raw_dinvs = scanned
                stats['compared_methods'] += 1

                had_indy_concat = False
                had_lambda_indy = 0
                cfops = []
                ctops = []

                c_null_casts = collections.Counter(
                    unmap_desc(nc) for nc in cinfo.get('null_casts', {}).get((cmname, cmdesc), ())
                )

                def expand_c(f_list, t_list, call_list, owner_bin, loc_lambdas, skip_anon_owner=None, depth=0):
                    nonlocal had_indy_concat, had_lambda_indy
                    for fk, fo, fn, fd in f_list:
                        if skip_anon_owner and fo == skip_anon_owner and (fn.startswith('val$') or fn.startswith('this$')):
                            continue
                        cfops.append((fk, unmap_bin(fo), fn, unmap_desc(fd)))
                    for t_item in t_list:
                        if t_item[0] == 'multi_new_array':
                            ctops.append(('multi_new_array', unmap_desc(t_item[1]), t_item[2]))
                        else:
                            tk, td = t_item
                            if tk == 'new' and td[1:-1] in anon_compiled:
                                ctops.append(('new_anon', f'L@anon:{td[1:-1]};'))
                            else:
                                ctops.append((tk, unmap_desc(td)))
                    for c_item in call_list:
                        if c_item[0] == 'indy':
                            _, bsm_owner, _, target = c_item
                            if bsm_owner == 'java/lang/invoke/StringConcatFactory':
                                had_indy_concat = True
                            elif bsm_owner == 'java/lang/invoke/LambdaMetafactory':
                                had_lambda_indy += 1
                                if target and depth < 4:
                                    _, towner, tname, tdesc = target
                                    if towner == owner_bin and (tname, tdesc) in loc_lambdas:
                                        lf, lt, lc = loc_lambdas[(tname, tdesc)]
                                        expand_c(lf, lt, lc, owner_bin, loc_lambdas, None, depth + 1)
                        else:
                            _, cowner, cname, _ = c_item
                            if cname == '<init>' and cowner in anon_compiled and depth < 4:
                                acinfo = anon_compiled[cowner]
                                alambdas = {
                                    (amn, amd): (af, at, ac)
                                    for (amn, amd), (amf, af, at, ac) in acinfo['methods'].items()
                                    if amn.startswith('lambda$') and (amf & 0x1000)
                                }
                                for (amn, _), (amf, af, at, ac) in acinfo['methods'].items():
                                    if amf & 0x1000:
                                        continue
                                    expand_c(af, at, ac, cowner, alambdas, cowner, depth + 1)

                expand_c(raw_cfops, raw_ctops, raw_ccalls, bin_name, lambda_bodies)
                asc_static_bin = f'{bin_name}$AscStatic'
                if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                    as_info = anon_compiled[asc_static_bin]
                    as_clinit = as_info['methods'].get(('<clinit>', '()V'))
                    if as_clinit is not None:
                        as_lambdas = {
                            (amn, amd): (af, at, ac)
                            for (amn, amd), (amf, af, at, ac) in as_info['methods'].items()
                            if amn.startswith('lambda$') and (amf & 0x1000)
                        }
                        expand_c(as_clinit[1], as_clinit[2], as_clinit[3], asc_static_bin, as_lambdas, None, 1)

                dfops = []
                dtops = []

                def _is_inlined_anon_desc(td_desc: str, cur_dx) -> bool:
                    if not (td_desc.startswith('L') and td_desc.endswith(';')):
                        return False
                    return _is_inlined_dex_anon_cls(
                        td_desc[1:-1],
                        top_dex_prefix,
                        cur_dx,
                        cls_records,
                        bin_name_of,
                        compiled_classes,
                        model['owners'],
                    )

                def expand_d(f_list, t_list, inv_list, cur_dx, skip_capture_fields=None, depth=0):
                    inlined_here = {
                        f'L{downer};'
                        for downer, dname, _ in inv_list
                        if dname == '<init>' and _is_inlined_anon_desc(f'L{downer};', cur_dx)
                    }
                    for fk, fo, fn, fd in f_list:
                        if skip_capture_fields is not None and f'L{fo};' == skip_capture_fields[0] and fn in skip_capture_fields[1]:
                            continue
                        dfops.append((fk, fo, fn, fd))
                    for tk, td in t_list:
                        if tk == 'new' and td in inlined_here:
                            dtops.append(('new_inlined_anon', td))
                        else:
                            dtops.append((tk, td))
                    if depth >= 4:
                        return
                    for downer, dname, _ in inv_list:
                        downer_desc = f'L{downer};'
                        if dname == '<init>' and downer_desc in inlined_here:
                            idex, _, icdef, _ = cls_records[downer_desc]
                            # Inlined anon/lambda capture fields are written in <init> and read in body
                            cap_fields = set()
                            for im in icdef.methods:
                                if im._code_off and im.name == '<init>':
                                    isc = scan_dex_method_fields_and_types(idex, im)
                                    if isc:
                                        for sfk, sfo, sfn, _ in isc[0]:
                                            if sfk == 'iput' and f'L{sfo};' == downer_desc:
                                                cap_fields.add(sfn)
                            for im in icdef.methods:
                                if not im._code_off or (im.access_flags & 0x0040):
                                    continue
                                isc = scan_dex_method_fields_and_types(idex, im)
                                if isc:
                                    expand_d(isc[0], isc[1], isc[2], idex, (downer_desc, cap_fields), depth + 1)

                expand_d(raw_dfops, raw_dtops, raw_dinvs, dex)

                # Cross-match DEX ('const_class', prim) <-> .class ('sget', Wrapper, 'TYPE', 'Ljava/lang/Class;')
                d_prim_cls = collections.Counter(
                    td for tk, td in dtops if tk == 'const_class' and td in _WRAPPER_TO_PRIM_DESC.values()
                )
                if d_prim_cls:
                    new_cfops = []
                    matched_prim = collections.Counter()
                    for fk, fo, fn, fd in cfops:
                        prim_d = _WRAPPER_TO_PRIM_DESC.get(fo)
                        if fk == 'sget' and prim_d and fn == 'TYPE' and fd == 'Ljava/lang/Class;' and matched_prim[prim_d] < d_prim_cls[prim_d]:
                            matched_prim[prim_d] += 1
                            type_sugar['primitive_class_literal'] += 1
                        else:
                            new_cfops.append((fk, fo, fn, fd))
                    if matched_prim:
                        cfops = new_cfops
                        rem_prim = collections.Counter(matched_prim)
                        new_dtops = []
                        for tk, td in dtops:
                            if tk == 'const_class' and rem_prim[td] > 0:
                                rem_prim[td] -= 1
                            else:
                                new_dtops.append((tk, td))
                        dtops = new_dtops

                # ---------------- 1. FIELD COMPARISON ----------------
                stats['total_dex_fields'] += len(dfops)
                stats['total_javac_fields'] += len(cfops)

                def norm_dfop(fop):
                    fk, fo, fn, fd = fop
                    odesc = f'L{fo};'
                    nfn = util.field_name(util.field_alias(odesc, fn, fd), odesc, fd)
                    return (fk, fo, nfn, fn, fd)

                d_fcounter = collections.Counter(norm_dfop(x) for x in dfops)
                c_fcounter = collections.Counter((fk, fo, fn, fn, fd) for fk, fo, fn, fd in cfops)

                # Exact match when (fk, fo, nfn, fd) match
                d_fsimple = collections.Counter((fk, fo, nfn, fd) for fk, fo, nfn, _, fd in d_fcounter.elements())
                c_fsimple = collections.Counter((fk, fo, fn, fd) for fk, fo, fn, _, fd in c_fcounter.elements())
                if d_fsimple == c_fsimple:
                    stats['field_exact_methods'] += 1
                else:
                    fcommon = d_fsimple & c_fsimple
                    # Build remaining lists preserving raw DEX field name for resolution
                    d_frem = []
                    rem_counts = d_fsimple - fcommon
                    for fk, fo, nfn, rfn, fd in (norm_dfop(x) for x in dfops):
                        if rem_counts[(fk, fo, nfn, fd)] > 0:
                            rem_counts[(fk, fo, nfn, fd)] -= 1
                            d_frem.append((fk, fo, nfn, rfn, fd))
                    c_frem = list((c_fsimple - fcommon).elements())

                    def _anon_swap(oa: str, ob: str) -> bool:
                        if ob.startswith('@anon:'):
                            raw_ob = ob[6:]
                            if raw_ob.startswith(top_bin_prefix) and _ANON_BIN_RE.search(raw_ob):
                                da_d = f'L{oa};'
                                db_d = f'L{ob};'
                                if (oa.startswith(top_dex_prefix) and _ANON_DEX_RE.search(oa)) or model['owners'].get(da_d) == desc:
                                    return get_hierarchy(da_d) == get_hierarchy(db_d)
                        return False

                    def same_field(df_item, cf_item):
                        fk_a, oa, nfn_a, rfn_a, fd_a = df_item
                        fk_b, ob, fn_b, fd_b = cf_item
                        # Strict direction (get vs put) and kind (instance vs static)
                        if fk_a != fk_b or nfn_a != fn_b or fd_a != fd_b:
                            return None
                        if oa == ob or _anon_swap(oa, ob):
                            return 'receiver_hierarchy'
                        if not same_hierarchy(oa, ob):
                            return None
                        want_st = fk_a in ('sget', 'sput')
                        rd = resolve_jvm_field(oa, rfn_a, fd_a, want_st, by_raw=True)
                        rc = resolve_jvm_field(ob, fn_b, fd_b, want_st, by_raw=False)
                        # MUST resolve to the exact same declaration (rejects field hiding!)
                        if rd is not None and rc is not None and rd[0] == rc[0]:
                            return 'receiver_hierarchy'
                        return None

                    adj_f = [
                        [idx_c for idx_c, cc in enumerate(c_frem) if same_field(dc, cc) is not None]
                        for dc in d_frem
                    ]
                    match_cf = [-1] * len(c_frem)

                    def _aug_f(u, vis):
                        for v in adj_f[u]:
                            if vis[v]:
                                continue
                            vis[v] = True
                            if match_cf[v] == -1 or _aug_f(match_cf[v], vis):
                                match_cf[v] = u
                                return True
                        return False

                    matched_df = set()
                    for u in range(len(d_frem)):
                        _aug_f(u, [False] * len(c_frem))
                    for v, u in enumerate(match_cf):
                        if u != -1:
                            matched_df.add(u)
                            field_sugar['receiver_hierarchy'] += 1
                    d_frem = [dc for idx_d, dc in enumerate(d_frem) if idx_d not in matched_df]
                    c_frem = [cc for idx_c, cc in enumerate(c_frem) if match_cf[idx_c] == -1]

                    # Multiplicity differences (finally / shared-tail duplication)
                    d_fall = [(fk, fo, nfn, rfn, fd) for fk, fo, nfn, rfn, fd in set(norm_dfop(x) for x in dfops)]
                    c_fall = list(c_fsimple.keys())
                    d_frem = [
                        dc
                        for dc in d_frem
                        if not (
                            any(same_field(dc, cc) is not None for cc in c_fall)
                            and (field_sugar.update(['tail_or_finally_duplication']) or True)
                        )
                    ]
                    c_frem = [
                        cc
                        for cc in c_frem
                        if not (
                            any(same_field(dc, cc) is not None for dc in d_fall)
                            and (field_sugar.update(['tail_or_finally_duplication']) or True)
                        )
                    ]

                    # Rebuilt enum $VALUES array read -> E.values(), javac ConstantValue inlining,
                    # enum switch restoration (sugar.py), and <clinit> static_values_off / AscStatic
                    c_enum_switch = []
                    still_c = []
                    for cc in c_frem:
                        fk_b, ob, fn_b, fd_b = cc
                        if fk_b == 'sget':
                            rc_e = resolve_jvm_field(ob, fn_b, fd_b, True, by_raw=False)
                            if (rc_e is not None and (rc_e[2] & 0x4000)) or (
                                ob.startswith('@anon:') and fn_b.startswith('$SwitchMap$') and fd_b == '[I'
                            ):
                                c_enum_switch.append(cc)
                                continue
                        if cmname == '<clinit>':
                            if (cdef_flags & 0x0200) and (ob == desc[1:-1] or ob == f'@anon:{asc_static_bin}'):
                                field_sugar['interface_clinit_field'] += 1
                                continue
                            if fk_b == 'sput' and ob == desc[1:-1]:
                                # Non-final static field with static_values_off, or static final non-String ref = null
                                rc_s = resolve_jvm_field(ob, fn_b, fd_b, True, by_raw=False)
                                if rc_s is not None:
                                    is_non_cv_ref = fd_b not in ('Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D', 'Ljava/lang/String;')
                                    if is_non_cv_ref and (rc_s[2] & 0x0010):
                                        field_sugar['nonfinal_static_value_init'] += 1
                                        continue
                                    if not (rc_s[2] & 0x0010) and _I(dex.buf, cdef._class_def_off + 28)[0] != 0:
                                        field_sugar['nonfinal_static_value_init'] += 1
                                        continue
                        still_c.append(cc)
                    if c_enum_switch:
                        field_sugar['enum_switch_sugar'] += len(c_enum_switch)
                    c_frem = still_c

                    still_d = []
                    for dc in d_frem:
                        fk_a, oa, nfn_a, rfn_a, fd_a = dc
                        if is_enum and fk_a == 'sget' and f'L{oa};' == desc and rfn_a == enum_values_fname:
                            field_sugar['enum_values_array'] += 1
                            continue
                        if c_enum_switch and fk_a == 'sget' and fd_a == '[I':
                            field_sugar['enum_switch_sugar'] += 1
                            continue
                        if cmname == '<clinit>' and (cdef_flags & 0x0200) and oa == desc[1:-1]:
                            field_sugar['interface_clinit_field'] += 1
                            continue
                        if fk_a in ('sget', 'iget'):
                            rd = resolve_jvm_field(oa, rfn_a, fd_a, fk_a == 'sget', by_raw=True)
                            if rd is not None and rd[3]:
                                field_sugar['javac_const_field_inline'] += 1
                                continue
                        still_d.append(dc)
                    d_frem = still_d

                    if not d_frem and not c_frem:
                        stats['field_sugar_methods'] += 1
                    elif d_frem and not c_frem and all(dc[0] in ('sget', 'iget') for dc in d_frem):
                        # Pure unread DEX field reads (e.g. R8 $r8$clinit barriers or dead reads eliminated by DCE);
                        # field writes (iput/sput) are NEVER allowed here.
                        stats['field_sugar_methods'] += 1
                        field_sugar['dead_dex_field_read'] += len(d_frem)
                        dead_dex_field_reads.append((bin_name, cmname, cmdesc, d_frem))
                    elif d_frem and c_frem:
                        field_shifts.append((bin_name, cmname, cmdesc, d_frem, c_frem))
                    else:
                        field_missing_or_extra.append((bin_name, cmname, cmdesc, d_frem, c_frem))

                # ---------------- 2. TYPE COMPARISON ----------------
                stats['total_dex_types'] += len(dtops)
                stats['total_javac_types'] += len(ctops)

                d_tcounter = collections.Counter(dtops)
                c_tcounter = collections.Counter(ctops)
                if d_tcounter == c_tcounter:
                    stats['type_exact_methods'] += 1
                else:
                    tcommon = d_tcounter & c_tcounter
                    d_trem = list((d_tcounter - tcommon).elements())
                    c_trem = list((c_tcounter - tcommon).elements())

                    # Pair inlined anonymous classes: DEX ('new_inlined_anon', dex_d) <->
                    # .class ('new_anon', '@anon:...') or LambdaMetafactory indy
                    rem_lambda = had_lambda_indy
                    new_dt = []
                    used_ct = [False] * len(c_trem)
                    for tk, td in d_trem:
                        if tk == 'new_inlined_anon':
                            paired = False
                            for idx_c, c_it in enumerate(c_trem):
                                if not used_ct[idx_c] and c_it[0] == 'new_anon':
                                    if get_hierarchy(td) == get_hierarchy(c_it[1]):
                                        used_ct[idx_c] = True
                                        paired = True
                                        type_sugar['anon_or_lambda_inline'] += 1
                                        break
                            if not paired and rem_lambda > 0:
                                rem_lambda -= 1
                                paired = True
                                type_sugar['anon_or_lambda_inline'] += 1
                            if not paired:
                                new_dt.append((tk, td))
                        elif tk == 'new' and td == 'Ljava/lang/StringBuilder;' and had_indy_concat:
                            type_sugar['string_concat'] += 1
                        else:
                            new_dt.append((tk, td))
                    d_trem = new_dt
                    c_trem = [c_it for idx_c, c_it in enumerate(c_trem) if not used_ct[idx_c]]

                    # Multiplicity differences (finally / shared-tail duplication)
                    d_tall = set(d_tcounter.keys())
                    c_tall = set(c_tcounter.keys())
                    d_trem = [
                        dt
                        for dt in d_trem
                        if not (dt in c_tall and (type_sugar.update(['tail_or_finally_duplication']) or True))
                    ]
                    c_trem = [
                        ct
                        for ct in c_trem
                        if not (ct in d_tall and (type_sugar.update(['tail_or_finally_duplication']) or True))
                    ]

                    # Synchronized static class monitor (DEX const-class Own + monitor-enter -> JVM ACC_SYNCHRONIZED)
                    # and Record ObjectMethods.bootstrap (Class constant lives in BootstrapMethods attribute)
                    is_record = bool(cinfo['flags'] & 0x10000)
                    is_sync_static = bool(cmflags & 0x0028) == True and (cmflags & 0x0028) == 0x0028
                    still_dt = []
                    for tk, td in d_trem:
                        if tk == 'const_class' and td == desc and (is_sync_static or is_record):
                            type_sugar['synchronized_or_record_class'] += 1
                            continue
                        still_dt.append((tk, td))
                    d_trem = still_dt

                    # R8 InitClass bare `new-instance T` (without `<init>`) ->
                    # `Class.forName(T.class.getName()) /* ASC: class initialization */`
                    all_ccalls = list(raw_ccalls)
                    if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                        as_cl = anon_compiled[asc_static_bin]['methods'].get(('<clinit>', '()V'))
                        if as_cl is not None:
                            all_ccalls.extend(as_cl[3])
                    has_clinit_forname = (
                        any(c_it == ('call', 'java/lang/Class', 'forName', '(Ljava/lang/String;)Ljava/lang/Class;') for c_it in all_ccalls)
                        and any(c_it == ('call', 'java/lang/Class', 'getName', '()Ljava/lang/String;') for c_it in all_ccalls)
                    )
                    if has_clinit_forname and d_trem and c_trem:
                        d_non_self_inits = max(
                            0,
                            sum(1 for _, dn, _ in raw_dinvs if dn == '<init>') - (1 if cmname == '<init>' else 0),
                        )
                        bare_budget = max(0, sum(1 for tk, _ in raw_dtops if tk == 'new') - d_non_self_inits)
                        if bare_budget > 0:
                            used_cl_c = [False] * len(c_trem)
                            rem_dt_cl = []
                            for tk, td in d_trem:
                                paired_cl = False
                                if tk == 'new' and bare_budget > 0:
                                    for idx_c, c_it in enumerate(c_trem):
                                        if not used_cl_c[idx_c] and c_it == ('const_class', td):
                                            used_cl_c[idx_c] = True
                                            bare_budget -= 1
                                            paired_cl = True
                                            type_sugar['asc_helper'] += 1
                                            break
                                if not paired_cl:
                                    rem_dt_cl.append((tk, td))
                            d_trem = rem_dt_cl
                            c_trem = [c_it for idx_c, c_it in enumerate(c_trem) if not used_cl_c[idx_c]]

                    # ASC state-machine default (new IllegalStateException() + catch instanceof)
                    # and javac implicit super(new Elem[0]) varargs constructor synthesis
                    has_ise_noarg = any(
                        c_it == ('call', 'java/lang/IllegalStateException', '<init>', '()V')
                        for c_it in raw_ccalls
                    )
                    dex_has_tries = _H(dex.buf, dm._code_off + 6)[0] > 0
                    still_ct = []
                    for tk, td in c_trem:
                        if tk == 'new' and td == 'Ljava/lang/IllegalStateException;' and has_ise_noarg:
                            type_sugar['asc_helper'] += 1
                            continue
                        if tk == 'instance_of' and has_ise_noarg and dex_has_tries and is_sub_desc(td, 'Ljava/lang/Throwable;'):
                            type_sugar['asc_helper'] += 1
                            continue
                        if (
                            tk == 'new_array'
                            and cmname == '<init>'
                            and sup_desc
                            and not any(dn == '<init>' for _, dn, _ in raw_dinvs)
                            and any(
                                c_it[0] == 'call'
                                and unmap_bin(c_it[1]) == sup_desc[1:-1]
                                and c_it[2] == '<init>'
                                and unmap_desc(c_it[3]) == f'({td})V'
                                for c_it in raw_ccalls
                            )
                        ):
                            type_sugar['javac_implicit_super_init'] += 1
                            continue
                        still_ct.append((tk, td))
                    c_trem = still_ct

                    # Filter benign check_cast differences:
                    # - DEX-only check_cast: typed local variable / propagation satisfied javac without runtime cast
                    # - javac-only check_cast: generic return erasure cast or consttype overload disambiguation cast
                    # Flag ONLY if DEX check_cast and javac check_cast shifted between unrelated types,
                    # or keep non-check_cast mismatches strict!
                    d_non_cc = [x for x in d_trem if x[0] != 'check_cast']
                    c_non_cc = [x for x in c_trem if x[0] != 'check_cast']
                    d_cc = [x for x in d_trem if x[0] == 'check_cast']
                    c_cc = [x for x in c_trem if x[0] == 'check_cast']

                    if d_cc and not c_cc:
                        type_sugar['elided_redundant_checkcast'] += len(d_cc)
                        d_cc = []
                    elif c_cc and not d_cc:
                        type_sugar['inserted_disambig_or_generic_cast'] += len(c_cc)
                        c_cc = []
                    elif d_cc and c_cc:
                        # Strip DEX check-casts mechanically proven to be redundant upcasts
                        # (operand register already holds `null` or static subtype `S <= T` on all paths)
                        verified_up = _count_verified_dex_upcasts(dex, dm, desc, is_sub_desc)
                        if verified_up:
                            filtered_dcc = []
                            for _, d_cd in d_cc:
                                if verified_up[d_cd] > 0:
                                    verified_up[d_cd] -= 1
                                    type_sugar['elided_redundant_checkcast'] += 1
                                else:
                                    filtered_dcc.append(('check_cast', d_cd))
                            d_cc = filtered_dcc
                        if not d_cc and c_cc:
                            type_sugar['inserted_disambig_or_generic_cast'] += len(c_cc)
                            c_cc = []
                        elif d_cc and c_cc and c_null_casts:
                            # JVMS §6.5: `aconst_null; checkcast T` is an unconditional runtime no-op on null
                            # used strictly for compile-time overload disambiguation `((T) null)`.
                            rem_nc = collections.Counter(c_null_casts)
                            filtered_ccc = []
                            for _, c_cd in c_cc:
                                if rem_nc[c_cd] > 0:
                                    rem_nc[c_cd] -= 1
                                    type_sugar['inserted_disambig_or_generic_cast'] += 1
                                else:
                                    filtered_ccc.append(('check_cast', c_cd))
                            c_cc = filtered_ccc
                            if d_cc and not c_cc:
                                type_sugar['elided_redundant_checkcast'] += len(d_cc)
                                d_cc = []
                    if d_cc and c_cc:
                        # Pair compatible subtype casts; flag unrelated cast target shifts!
                        used_ccc = [False] * len(c_cc)
                        rem_dcc = []
                        for _, d_cd in d_cc:
                            paired = False
                            for idx_c, (_, c_cd) in enumerate(c_cc):
                                if not used_ccc[idx_c] and (is_sub_desc(d_cd, c_cd) or is_sub_desc(c_cd, d_cd)):
                                    used_ccc[idx_c] = True
                                    paired = True
                                    type_sugar['compatible_checkcast_refinement'] += 1
                                    break
                            if not paired:
                                rem_dcc.append(('check_cast', d_cd))
                        rem_ccc = [c_cc[i] for i in range(len(c_cc)) if not used_ccc[i]]
                        if rem_dcc and not rem_ccc:
                            type_sugar['elided_redundant_checkcast'] += len(rem_dcc)
                            rem_dcc = []
                        elif rem_ccc and not rem_dcc:
                            type_sugar['inserted_disambig_or_generic_cast'] += len(rem_ccc)
                            rem_ccc = []
                        d_cc, c_cc = rem_dcc, rem_ccc

                    d_trem = d_non_cc + d_cc
                    c_trem = c_non_cc + c_cc

                    if not d_trem and not c_trem:
                        stats['type_sugar_methods'] += 1
                    elif d_trem and not c_trem and all(x[0] != 'check_cast' for x in d_trem):
                        stats['type_sugar_methods'] += 1
                        type_sugar['dead_dex_type_op'] += len(d_trem)
                        dead_dex_types.append((bin_name, cmname, cmdesc, d_trem))
                    elif d_trem and c_trem:
                        type_shifts.append((bin_name, cmname, cmdesc, d_trem, c_trem))
                    else:
                        type_missing_or_extra.append((bin_name, cmname, cmdesc, d_trem, c_trem))
    finally:
        cp_lookup.close()

    return {
        'stats': stats,
        'field_sugar': field_sugar,
        'type_sugar': type_sugar,
        'field_shifts': field_shifts,
        'field_missing_or_extra': field_missing_or_extra,
        'dead_dex_field_reads': dead_dex_field_reads,
        'type_shifts': type_shifts,
        'type_missing_or_extra': type_missing_or_extra,
        'dead_dex_types': dead_dex_types,
    }


def run_field_type_check(
    target: str,
    classpath: str = None,
    dex_arg: str = 'classes.dex',
    work_dir: Path = None,
    reuse_dir: Path = None,
    reuse_classes_dir: Path = None,
    jobs: int = 4,
):
    if reuse_classes_dir is not None:
        model = _load_dex_model(target, dex_arg)
        try:
            res = compare_fields_and_types(model, reuse_classes_dir, classpath=classpath)
        finally:
            _reset_util_hooks()
        res['clean_files'] = 0
        res['compiled_top_files'] = 0
        return res

    compiler = javac()
    own_work = work_dir is None
    work = Path(work_dir) if work_dir is not None else Path(tempfile.mkdtemp(prefix='asc-ft-'))
    work.mkdir(parents=True, exist_ok=True)
    try:
        if reuse_dir is not None:
            reuse_dir = Path(reuse_dir)
            src_dir = reuse_dir / 'src'
            all_files = [p for p in (reuse_dir / 'files.txt').read_text(encoding='utf-8').splitlines() if p]
            err_text = (reuse_dir / 'errors.txt').read_text(encoding='utf-8')
            failing = {m.group(1) for m in ERROR.finditer(err_text)}
            clean_files = [p for p in all_files if p not in failing]
        else:
            entries_bufs, _ = _read_dex_inputs(target, dex_arg)
            entries = [e for e, _ in entries_bufs]
            shutil.rmtree(work / 'src', ignore_errors=True)
            files = []
            with ProcessPoolExecutor(min(len(entries), os.cpu_count() or 1)) as pool:
                for written in pool.map(_decompile_entry, [(target, entry, str(work)) for entry in entries]):
                    files.extend(written)
            base = [
                compiler, '-J-Duser.language=en', '-proc:none', '-nowarn',
                '-encoding', 'UTF-8', '-Xmaxerrs', '1000000', '-d', str(work / 'flow_out'),
            ]
            unparsed = set()
            for start in range(0, len(files), BATCH):
                r = subprocess.run(
                    base + ['--should-stop=ifError=PARSE', '--should-stop=ifNoError=PARSE'] + files[start : start + BATCH],
                    capture_output=True,
                    text=True,
                )
                unparsed.update(m.group(1) for m in ERROR.finditer(r.stderr))
            parsed = [p for p in files if p not in unparsed]
            cmd = base + ['-J-Xmx3g', '--should-stop=ifError=FLOW', '-XDdev', '-XDverboseCompilePolicy']
            if classpath:
                cmd += ['-cp', classpath]
            report, gave_up, _ = check_all(cmd, parsed, work, jobs=jobs)
            shutil.rmtree(work / 'flow_out', ignore_errors=True)
            failing = {m.group(1) for m in ERROR.finditer(report)} | set(gave_up)
            clean_files = [p for p in parsed if p not in failing]
            src_dir = work / 'src'

        model = _load_dex_model(target, dex_arg)
        try:
            stubs_dir = work / 'stubs'
            out_dir = work / 'classes'
            build_stubs(model, stubs_dir)
            compiled_top, _ = compile_clean_sources(
                compiler, src_dir, clean_files, stubs_dir, classpath, out_dir, work, jobs=jobs
            )
            res = compare_fields_and_types(model, out_dir, classpath=classpath)
        finally:
            _reset_util_hooks()
        res['clean_files'] = len(clean_files)
        res['compiled_top_files'] = compiled_top
        return res
    finally:
        if own_work:
            shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('apk', help='APK or DEX file to check')
    parser.add_argument('--classpath', help='jar(s) with Android framework / library classes')
    parser.add_argument('--dex', default='classes.dex', help="DEX entry in APK, or 'all'")
    parser.add_argument('--top', type=int, default=30)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--keep', help='directory to keep generated stubs and .class files in')
    parser.add_argument('--reuse', help='existing java_semantic_stats --keep directory')
    parser.add_argument('--reuse-classes', help='existing compiled .class directory')
    args = parser.parse_args()

    res = run_field_type_check(
        args.apk,
        classpath=args.classpath,
        dex_arg=args.dex,
        work_dir=Path(args.keep) if args.keep else None,
        reuse_dir=Path(args.reuse) if args.reuse else None,
        reuse_classes_dir=Path(args.reuse_classes) if args.reuse_classes else None,
        jobs=args.jobs,
    )
    st = res['stats']
    print(
        'matched_classes=%d compared_methods=%d dex_fields=%d javac_fields=%d dex_types=%d javac_types=%d'
        % (
            st['matched_classes'],
            st['compared_methods'],
            st['total_dex_fields'],
            st['total_javac_fields'],
            st['total_dex_types'],
            st['total_javac_types'],
        )
    )
    print(
        'fields: exact=%d sugar=%d field_shifts=%d field_missing_or_extra=%d dead_dex_reads=%d'
        % (
            st['field_exact_methods'],
            st['field_sugar_methods'],
            len(res['field_shifts']),
            len(res['field_missing_or_extra']),
            len(res['dead_dex_field_reads']),
        )
    )
    print(
        'types:  exact=%d sugar=%d type_shifts=%d type_missing_or_extra=%d dead_dex_types=%d'
        % (
            st['type_exact_methods'],
            st['type_sugar_methods'],
            len(res['type_shifts']),
            len(res['type_missing_or_extra']),
            len(res['dead_dex_types']),
        )
    )
    if res['field_sugar']:
        print('field_sugar_sites:', dict(res['field_sugar'].most_common()))
    if res['type_sugar']:
        print('type_sugar_sites:', dict(res['type_sugar'].most_common()))
    for label, key in (
        ('field_shifts', 'field_shifts'),
        ('field_missing_or_extra', 'field_missing_or_extra'),
        ('type_shifts', 'type_shifts'),
        ('type_missing_or_extra', 'type_missing_or_extra'),
    ):
        items = res[key]
        if items:
            print(f'{label} ({len(items)}):')
            for cls_n, m_n, m_d, d_rem, c_rem in items[: args.top]:
                print(f'  {cls_n}.{m_n}{m_d}: dex={d_rem} javac={c_rem}')


if __name__ == '__main__':
    main()
