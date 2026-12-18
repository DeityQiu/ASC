#!/usr/bin/env python3
"""Compare javac-emitted .class constants against original DEX constants.

    python tests/java_const_check.py app.apk --classpath android.jar [--dex all]

java_invoke_check.py verifies per-method invoke* targets and overload selection,
but cannot see a silent constant corruption inside an otherwise well-typed call
or expression: a lone UTF-16 surrogate turned into U+FFFD, a '$' turned into '.'
inside a Class.forName("...") string literal, a float/double rounded by 1 ULP or
losing '-0.0', or an integer/long literal truncated by a cast.

This script compiles every zero-error .java file through javac's GENERATE phase
(or reuses --reuse / --reuse-classes) and compares constants at two levels:
1. Class static final ConstantValue attributes vs DEX static_values_off entries
   (exact IEEE-754 32/64-bit patterns for float/double, lossless UTF-16 code
   units for MUTF-8 strings).
2. Per-method DEX constants (const*, const-wide*, const-string*, fill-array-data,
   *-int/lit16, *-int/lit8, packed/sparse-switch payloads) vs javac .class
   constants (aconst_null, iconst_*/lconst_*/fconst_*/dconst_*, bipush/sipush,
   ldc/ldc_w/ldc2_w, iinc, tableswitch/lookupswitch non-default keys, and
   StringConcatFactory makeConcatWithConstants recipes), expanding local
   LambdaMetafactory lambdas, inlined anonymous inner classes, and AscStatic.
"""
import argparse
import collections
from concurrent.futures import ProcessPoolExecutor
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes  # noqa: E402
from droidasc.asc_core.utils.leb128 import read_uleb128_fast  # noqa: E402
from droidasc.gates.invoke_check import (  # noqa: E402
    BATCH,
    ERROR,
    _DESC_CLASS_RE,
    _H,
    _I,
    _anonymous_callbacks,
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

_STD_CONSTANT_FIELDS = (
    ('java/lang/Float', 'MAX_VALUE', ('F', 0x7F7FFFFF)),
    ('java/lang/Float', 'MIN_VALUE', ('F', 0x00000001)),
    ('java/lang/Float', 'MIN_NORMAL', ('F', 0x00800000)),
    ('java/lang/Float', 'POSITIVE_INFINITY', ('F', 0x7F800000)),
    ('java/lang/Float', 'NEGATIVE_INFINITY', ('F', 0xFF800000)),
    ('java/lang/Float', 'NaN', ('F', 0x7FC00000)),
    ('java/lang/Double', 'MAX_VALUE', ('D', 0x7FEFFFFFFFFFFFFF)),
    ('java/lang/Double', 'MIN_VALUE', ('D', 0x0000000000000001)),
    ('java/lang/Double', 'MIN_NORMAL', ('D', 0x0010000000000000)),
    ('java/lang/Double', 'POSITIVE_INFINITY', ('D', 0x7FF0000000000000)),
    ('java/lang/Double', 'NEGATIVE_INFINITY', ('D', 0xFFF0000000000000)),
    ('java/lang/Double', 'NaN', ('D', 0x7FF8000000000000)),
    ('java/lang/Integer', 'MAX_VALUE', ('I', 0x7FFFFFFF)),
    ('java/lang/Integer', 'MIN_VALUE', ('I', 0x80000000)),
    ('java/lang/Integer', 'SIZE', ('I', 32)),
    ('java/lang/Integer', 'BYTES', ('I', 4)),
    ('java/lang/Long', 'MAX_VALUE', ('J', 0x7FFFFFFFFFFFFFFF)),
    ('java/lang/Long', 'MIN_VALUE', ('J', 0x8000000000000000)),
    ('java/lang/Long', 'SIZE', ('I', 64)),
    ('java/lang/Long', 'BYTES', ('I', 8)),
    ('java/lang/Short', 'MAX_VALUE', ('I', 0x7FFF)),
    ('java/lang/Short', 'MIN_VALUE', ('I', 0xFFFF8000)),
    ('java/lang/Byte', 'MAX_VALUE', ('I', 0x7F)),
    ('java/lang/Byte', 'MIN_VALUE', ('I', 0xFFFFFF80)),
    ('java/lang/Character', 'MAX_VALUE', ('I', 0xFFFF)),
    ('java/lang/Character', 'MIN_VALUE', ('I', 0)),
    ('java/lang/Math', 'PI', ('D', 0x400921FB54442D18)),
    ('java/lang/Math', 'E', ('D', 0x4005BF0A8B145769)),
)


def decode_mutf8_units(raw: bytes) -> bytes:
    """Decode MUTF-8 bytes losslessly into big-endian UTF-16 code units (2 bytes/char)."""
    if raw.isascii():
        return raw.decode('ascii').encode('utf-16-be')
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b0 = raw[i]
        if b0 < 0x80:
            out.append(0)
            out.append(b0)
            i += 1
        elif (b0 & 0xE0) == 0xC0 and i + 1 < n:
            b1 = raw[i + 1]
            if b0 == 0xC0 and b1 == 0x80:
                out.extend(b'\x00\x00')
            else:
                unit = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
                out.append((unit >> 8) & 0xFF)
                out.append(unit & 0xFF)
            i += 2
        elif (b0 & 0xF0) == 0xE0 and i + 2 < n:
            b1 = raw[i + 1]
            b2 = raw[i + 2]
            unit = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
            out.append((unit >> 8) & 0xFF)
            out.append(unit & 0xFF)
            i += 3
        else:
            out.extend(b'\xff\xfd')
            i += 1
    return bytes(out)


def format_u16(u16: bytes, max_chars: int = 48) -> str:
    chars = [struct.unpack_from('>H', u16, k)[0] for k in range(0, len(u16), 2)]
    parts = []
    for c in chars[:max_chars]:
        if 0x20 <= c <= 0x7E and c not in (0x22, 0x5C):
            parts.append(chr(c))
        else:
            parts.append(f'\\u{c:04x}')
    if len(chars) > max_chars:
        parts.append('...')
    return '"' + ''.join(parts) + '"'


def format_const_item(kind: str, val) -> str:
    if kind == 'S':
        return f'S:{format_u16(val)}'
    if kind == 'F':
        fval = struct.unpack('>f', struct.pack('>I', val))[0]
        return f'F:{val:#010x}({fval!r})'
    if kind == 'D':
        dval = struct.unpack('>d', struct.pack('>Q', val))[0]
        return f'D:{val:#018x}({dval!r})'
    if kind in ('J', 'W64'):
        sval = val - 0x10000000000000000 if val >= 0x8000000000000000 else val
        return f'{kind}:{val:#x}({sval})'
    if kind == 'NULL':
        return 'NULL:0'
    sval = val - 0x100000000 if val >= 0x80000000 else val
    return f'{kind}:{val:#x}({sval})'


def java_string_hashcode(u16: bytes) -> int:
    h = 0
    for k in range(0, len(u16), 2):
        h = (31 * h + ((u16[k] << 8) | u16[k + 1])) & 0xFFFFFFFF
    return h


def get_dex_raw_u16(dex, sidx: int, cache: dict) -> bytes:
    res = cache.get(sidx)
    if res is not None:
        return res
    str_idx_off = dex.header.strings[0]
    string_off = _I(dex.buf, str_idx_off + sidx * 4)[0]
    utf16_size, c = read_uleb128_fast(dex.buf, string_off)
    data_start = string_off + c
    end = data_start + utf16_size
    if end >= len(dex.buf) or dex.buf[end] != 0:
        raw_buf = dex.buf.obj
        if hasattr(raw_buf, 'find') and len(raw_buf) == len(dex.buf):
            end = raw_buf.find(b'\x00', data_start, len(dex.buf))
        else:
            end = data_start
            while end < len(dex.buf) and dex.buf[end] != 0:
                end += 1
    res = decode_mutf8_units(bytes(dex.buf[data_start:end]))
    cache[sidx] = res
    return res


def parse_dex_static_values(dex, cdef, str_cache: dict):
    """Parse DEX encoded_array_item at static_values_off into [(field, kind, val)]."""
    sv_off = _I(dex.buf, cdef._class_def_off + 28)[0]
    if sv_off == 0:
        return []
    buf = dex.buf
    static_fields = [f for f in cdef.fields if f.access_flags & 0x8]
    cnt, c = read_uleb128_fast(buf, sv_off)
    pos = sv_off + c
    out = []
    for idx in range(min(cnt, len(static_fields))):
        f = static_fields[idx]
        hdr = buf[pos]
        pos += 1
        vtype = hdr & 0x1F
        varg = (hdr >> 5) & 0x7
        sz = varg + 1
        if vtype == 0x00:
            v = int.from_bytes(buf[pos : pos + 1], 'little', signed=True) & 0xFFFFFFFF
            pos += 1
            out.append((f, 'I', v))
        elif vtype == 0x02:
            v = int.from_bytes(buf[pos : pos + sz], 'little', signed=True) & 0xFFFFFFFF
            pos += sz
            out.append((f, 'I', v))
        elif vtype == 0x03:
            v = int.from_bytes(buf[pos : pos + sz], 'little', signed=False) & 0xFFFFFFFF
            pos += sz
            out.append((f, 'I', v))
        elif vtype == 0x04:
            v = int.from_bytes(buf[pos : pos + sz], 'little', signed=True) & 0xFFFFFFFF
            pos += sz
            out.append((f, 'I', v))
        elif vtype == 0x06:
            v = int.from_bytes(buf[pos : pos + sz], 'little', signed=True) & 0xFFFFFFFFFFFFFFFF
            pos += sz
            out.append((f, 'J', v))
        elif vtype == 0x10:
            raw4 = b'\x00' * (4 - sz) + bytes(buf[pos : pos + sz])
            v = struct.unpack('<I', raw4)[0]
            pos += sz
            out.append((f, 'F', v))
        elif vtype == 0x11:
            raw8 = b'\x00' * (8 - sz) + bytes(buf[pos : pos + sz])
            v = struct.unpack('<Q', raw8)[0]
            pos += sz
            out.append((f, 'D', v))
        elif vtype == 0x17:
            sidx = int.from_bytes(buf[pos : pos + sz], 'little', signed=False)
            pos += sz
            out.append((f, 'S', get_dex_raw_u16(dex, sidx, str_cache)))
        elif vtype == 0x1E:
            out.append((f, 'NULL', 0))
        elif vtype == 0x1F:
            out.append((f, 'I', varg & 1))
        else:
            break
    return out


def scan_dex_method_consts(dex, method, str_cache: dict = None):
    """Extract per-method DEX constants, sget references, array lengths, and invokes."""
    if str_cache is None:
        str_cache = {}
    off = method._code_off
    if off == 0:
        return None
    buf = dex.buf
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2
    pos = start
    consts = []
    invokes = []
    sgets = []
    unnamed_cls_consts = []
    integer_arrays = []
    arr_types = {}
    last_reg_int = {}
    max_arr_len = 0
    has_switch = False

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

        if op == 0x12:
            va = buf[pos + 1] & 0xF
            nib = (buf[pos + 1] >> 4) & 0xF
            s = nib - 16 if nib >= 8 else nib
            consts.append(('W32', s & 0xFFFFFFFF, 'const'))
            last_reg_int[va] = s
        elif op == 0x13:
            va = buf[pos + 1]
            s = struct.unpack_from('<h', buf, pos + 2)[0]
            consts.append(('W32', s & 0xFFFFFFFF, 'const'))
            last_reg_int[va] = s
        elif op == 0x14:
            va = buf[pos + 1]
            u32 = _I(buf, pos + 2)[0]
            consts.append(('W32', u32, 'const'))
            last_reg_int[va] = u32 if u32 < 0x80000000 else u32 - 0x100000000
        elif op == 0x15:
            va = buf[pos + 1]
            u32 = (_H(buf, pos + 2)[0] << 16) & 0xFFFFFFFF
            consts.append(('W32', u32, 'const'))
            last_reg_int[va] = u32 if u32 < 0x80000000 else u32 - 0x100000000
        elif op == 0x16:
            s = struct.unpack_from('<h', buf, pos + 2)[0]
            consts.append(('W64', s & 0xFFFFFFFFFFFFFFFF, 'const'))
        elif op == 0x17:
            s = struct.unpack_from('<i', buf, pos + 2)[0]
            consts.append(('W64', s & 0xFFFFFFFFFFFFFFFF, 'const'))
        elif op == 0x18:
            consts.append(('W64', struct.unpack_from('<Q', buf, pos + 2)[0], 'const'))
        elif op == 0x19:
            consts.append(('W64', (_H(buf, pos + 2)[0] << 48) & 0xFFFFFFFFFFFFFFFF, 'const'))
        elif op == 0x1A:
            consts.append(('S', get_dex_raw_u16(dex, _H(buf, pos + 2)[0], str_cache), 'const'))
        elif op == 0x1B:
            consts.append(('S', get_dex_raw_u16(dex, _I(buf, pos + 2)[0], str_cache), 'const'))
        elif op == 0x1C:
            tdesc = dex.get_type(_H(buf, pos + 2)[0]).descriptor
            if '/' not in tdesc and tdesc.lstrip('[').startswith('L'):
                unnamed_cls_consts.append(tdesc)
        elif op == 0x23:
            va = buf[pos + 1] & 0xF
            vb = (buf[pos + 1] >> 4) & 0xF
            arr_types[va] = dex.get_type(_H(buf, pos + 2)[0]).descriptor
            est = last_reg_int.get(vb, 0)
            if 0 < est <= 65536 and est > max_arr_len:
                max_arr_len = est
        elif op == 0x24:
            cnt = (buf[pos + 1] >> 4) & 0xF
            if cnt > max_arr_len:
                max_arr_len = cnt
        elif op == 0x25:
            cnt = buf[pos + 1]
            if cnt > max_arr_len:
                max_arr_len = cnt
        elif op == 0x26:
            va = buf[pos + 1]
            rel = struct.unpack_from('<i', buf, pos + 2)[0]
            p = pos + rel * 2
            if start <= p < end and buf[p] == 0x00 and buf[p + 1] == 0x03:
                ew = _H(buf, p + 2)[0]
                sz = _I(buf, p + 4)[0]
                if sz > max_arr_len:
                    max_arr_len = sz
                adesc = arr_types.get(va, '')
                if ew == 1:
                    if adesc == '[Z':
                        for b in buf[p + 8 : p + 8 + sz]:
                            consts.append(('W32', 1 if b else 0, 'fill_array'))
                    else:
                        for v in struct.unpack_from(f'<{sz}b', buf, p + 8):
                            consts.append(('W32', v & 0xFFFFFFFF, 'fill_array'))
                elif ew == 2:
                    if adesc == '[C':
                        for v in struct.unpack_from(f'<{sz}H', buf, p + 8):
                            consts.append(('W32', v, 'fill_array'))
                    else:
                        for v in struct.unpack_from(f'<{sz}h', buf, p + 8):
                            consts.append(('W32', v & 0xFFFFFFFF, 'fill_array'))
                elif ew == 4:
                    for v in struct.unpack_from(f'<{sz}I', buf, p + 8):
                        consts.append(('W32', v, 'fill_array'))
                elif ew == 8:
                    for v in struct.unpack_from(f'<{sz}Q', buf, p + 8):
                        consts.append(('W64', v, 'fill_array'))
                if sz and ew == {'[B': 1, '[C': 2, '[S': 2, '[I': 4, '[J': 8}.get(adesc):
                    # Reuse the decoded (and sign-extended) element bits. The
                    # original payload itself has no explicit index constants.
                    integer_arrays.append((adesc, consts[-sz:]))
        elif op == 0x2B:
            has_switch = True
            rel = struct.unpack_from('<i', buf, pos + 2)[0]
            p = pos + rel * 2
            if start <= p < end and buf[p] == 0x00 and buf[p + 1] == 0x01:
                sz = _H(buf, p + 2)[0]
                fk = struct.unpack_from('<i', buf, p + 4)[0]
                targets = struct.unpack_from(f'<{sz}i', buf, p + 8)
                for k_idx, tgt in enumerate(targets):
                    if tgt != 3:
                        consts.append(('W32', (fk + k_idx) & 0xFFFFFFFF, 'switch'))
        elif op == 0x2C:
            has_switch = True
            rel = struct.unpack_from('<i', buf, pos + 2)[0]
            p = pos + rel * 2
            if start <= p < end and buf[p] == 0x00 and buf[p + 1] == 0x02:
                sz = _H(buf, p + 2)[0]
                keys = struct.unpack_from(f'<{sz}i', buf, p + 4)
                targets = struct.unpack_from(f'<{sz}i', buf, p + 4 + 4 * sz)
                for k_val, tgt in zip(keys, targets):
                    if tgt != 3:
                        consts.append(('W32', k_val & 0xFFFFFFFF, 'switch'))
        elif 0x60 <= op <= 0x66:
            f = dex.get_field(_H(buf, pos + 2)[0])
            fd = f.cls.fullname
            sgets.append((fd[1:-1] if fd.startswith('L') else fd, f.name))
        elif 0xD0 <= op <= 0xD7:
            lit = struct.unpack_from('<h', buf, pos + 2)[0]
            consts.append(('W32', lit & 0xFFFFFFFF, f'lit:{op:#04x}'))
        elif 0xD8 <= op <= 0xE2:
            lit = struct.unpack_from('<b', buf, pos + 3)[0]
            consts.append(('W32', lit & 0xFFFFFFFF, f'lit:{op:#04x}'))
        elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
            dm = dex.get_method(_H(buf, pos + 2)[0])
            od = dm.cls.fullname
            invokes.append((od[1:-1] if od.startswith('L') else od, dm.name))

        known = dvm_opcodes.get(op)
        if known is None:
            break
        pos += known.oplen * 2

    return {
        'consts': consts,
        'invokes': invokes,
        'sgets': sgets,
        'unnamed_cls_consts': unnamed_cls_consts,
        'max_arr_len': max_arr_len,
        'integer_arrays': integer_arrays,
        'has_switch': has_switch,
    }


def _split_concat_recipe(u16: bytes):
    chunks = []
    cur = bytearray()
    for k in range(0, len(u16), 2):
        unit = (u16[k] << 8) | u16[k + 1]
        if unit in (1, 2):
            if cur:
                chunks.append(bytes(cur))
                cur.clear()
        else:
            cur.extend(u16[k : k + 2])
    if cur:
        chunks.append(bytes(cur))
    return chunks


def parse_class_consts(data: bytes, *, fields_only: bool = False):
    """Parse a JVM .class file into ConstantValue fields and per-method constants."""
    if data[:4] != b'\xca\xfe\xba\xbe':
        return None
    pos = 8
    cp_count = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    cp = [None] * cp_count
    cp_raw = [None] * cp_count
    cp_u16 = [None] * cp_count
    i = 1
    while i < cp_count:
        tag = data[pos]
        pos += 1
        if tag == 1:
            ln = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            raw = data[pos : pos + ln]
            cp[i] = ('utf8', raw.decode('utf-8', 'replace'))
            cp_raw[i] = raw
            pos += ln
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = (tag, struct.unpack_from('>H', data, pos)[0])
            pos += 2
        elif tag in (9, 10, 11, 12, 17, 18):
            cp[i] = (tag,) + struct.unpack_from('>HH', data, pos)
            pos += 4
        elif tag == 3:
            cp[i] = ('I', struct.unpack_from('>I', data, pos)[0])
            pos += 4
        elif tag == 4:
            cp[i] = ('F', struct.unpack_from('>I', data, pos)[0])
            pos += 4
        elif tag == 5:
            cp[i] = ('J', struct.unpack_from('>Q', data, pos)[0])
            pos += 8
            i += 1
        elif tag == 6:
            cp[i] = ('D', struct.unpack_from('>Q', data, pos)[0])
            pos += 8
            i += 1
        elif tag == 15:
            cp[i] = (15,) + struct.unpack_from('>BH', data, pos)
            pos += 3
        else:
            raise ValueError(f'Unknown constant-pool tag {tag}')
        i += 1

    cflags, this_idx, sup_idx = struct.unpack_from('>HHH', data, pos)
    pos += 6
    this_cls = cp[cp[this_idx][1]][1]
    sup_cls = cp[cp[sup_idx][1]][1] if sup_idx else None
    icount = struct.unpack_from('>H', data, pos)[0]
    pos += 2 + 2 * icount

    def cp_const(idx):
        item = cp[idx]
        if item is None:
            return None
        if item[0] in ('I', 'F', 'J', 'D'):
            return item
        if item[0] == 8:
            u_idx = item[1]
            u16 = cp_u16[u_idx]
            if u16 is None:
                raw_u = cp_raw[u_idx]
                u16 = decode_mutf8_units(raw_u) if raw_u is not None else b''
                cp_u16[u_idx] = u16
            return ('S', u16)
        return None

    fcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    field_cvals = {}
    for _ in range(fcount):
        _, fname_idx, fdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        fname = cp[fname_idx][1]
        fdesc = cp[fdesc_idx][1]
        cval = None
        for _ in range(ac):
            aname_idx, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[aname_idx][1] == 'ConstantValue' and al == 2:
                cval = cp_const(struct.unpack_from('>H', data, pos)[0])
            pos += al
        if cval is not None:
            field_cvals[(fname, fdesc)] = cval

    if fields_only:
        return {
            'this': this_cls,
            'super': sup_cls,
            'flags': cflags,
            'field_cvals': field_cvals,
            'methods': {},
            'enclosing_method': None,
        }

    mcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    raw_methods = []
    for _ in range(mcount):
        mflags, mname_idx, mdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        mname = cp[mname_idx][1]
        mdesc = cp[mdesc_idx][1]
        code_bytes = None
        handler_count = 0
        for _ in range(ac):
            aname_idx, al = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[aname_idx][1] == 'Code':
                code_len = struct.unpack_from('>I', data, pos + 4)[0]
                code_bytes = data[pos + 8 : pos + 8 + code_len]
                handler_count = struct.unpack_from('>H', data, pos + 8 + code_len)[0]
            pos += al
        raw_methods.append((mflags, mname, mdesc, code_bytes, handler_count))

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

    defaults = {}
    if cflags & 0x0200 and b'asc_default$' in data:
        defaults = _shared_defaults(raw_methods, this_cls, resolve_ref)
    methods = {}
    for mflags, mname, mdesc, code_bytes, _ in raw_methods:
        consts = []
        calls = []
        if code_bytes is not None:
            pc = 0
            n = len(code_bytes)
            while pc < n:
                op = code_bytes[pc]
                if op == 0x01:
                    consts.append(('NULL', 0, 'null'))
                    pc += 1
                elif 0x02 <= op <= 0x08:
                    consts.append(('I', (op - 3) & 0xFFFFFFFF, 'const'))
                    pc += 1
                elif op in (0x09, 0x0A):
                    consts.append(('J', op - 0x09, 'const'))
                    pc += 1
                elif op in (0x0B, 0x0C, 0x0D):
                    consts.append(('F', {0x0B: 0, 0x0C: 0x3F800000, 0x0D: 0x40000000}[op], 'const'))
                    pc += 1
                elif op in (0x0E, 0x0F):
                    consts.append(('D', {0x0E: 0, 0x0F: 0x3FF0000000000000}[op], 'const'))
                    pc += 1
                elif op == 0x10:
                    consts.append(('I', struct.unpack_from('>b', code_bytes, pc + 1)[0] & 0xFFFFFFFF, 'const'))
                    pc += 2
                elif op == 0x11:
                    consts.append(('I', struct.unpack_from('>h', code_bytes, pc + 1)[0] & 0xFFFFFFFF, 'const'))
                    pc += 3
                elif op == 0x12:
                    c = cp_const(code_bytes[pc + 1])
                    pc += 2
                    if c is not None:
                        src = 'const'
                        if c[0] == 'S' and '/' in this_cls and pc + 3 <= n and code_bytes[pc] == 0xB8:
                            mo, mn, md = resolve_ref(struct.unpack_from('>H', code_bytes, pc + 1)[0])
                            if mo.endswith('$AscClass') and mn == 'of' and md == '(Ljava/lang/String;)Ljava/lang/Class;':
                                src = 'asc_class'
                        consts.append((c[0], c[1], src))
                elif op in (0x13, 0x14):
                    c = cp_const(struct.unpack_from('>H', code_bytes, pc + 1)[0])
                    pc += 3
                    if c is not None:
                        src = 'const'
                        if c[0] == 'S' and '/' in this_cls and pc + 3 <= n and code_bytes[pc] == 0xB8:
                            mo, mn, md = resolve_ref(struct.unpack_from('>H', code_bytes, pc + 1)[0])
                            if mo.endswith('$AscClass') and mn == 'of' and md == '(Ljava/lang/String;)Ljava/lang/Class;':
                                src = 'asc_class'
                        consts.append((c[0], c[1], src))
                elif op == 0x84:
                    consts.append(('I', struct.unpack_from('>b', code_bytes, pc + 2)[0] & 0xFFFFFFFF, 'iinc'))
                    pc += 3
                elif op == 0xC4:
                    sub = code_bytes[pc + 1]
                    if sub == 0x84:
                        consts.append(('I', struct.unpack_from('>h', code_bytes, pc + 4)[0] & 0xFFFFFFFF, 'iinc'))
                        pc += 6
                    else:
                        pc += 4
                elif op == 0xAA:
                    pad = (4 - ((pc + 1) % 4)) % 4
                    base = pc + 1 + pad
                    def_off, low, high = struct.unpack_from('>iii', code_bytes, base)
                    cnt = high - low + 1
                    offs = struct.unpack_from(f'>{cnt}i', code_bytes, base + 12)
                    for idx_k, joff in enumerate(offs):
                        if joff != def_off:
                            consts.append(('I', (low + idx_k) & 0xFFFFFFFF, 'switch'))
                    pc = base + 12 + 4 * cnt
                elif op == 0xAB:
                    pad = (4 - ((pc + 1) % 4)) % 4
                    base = pc + 1 + pad
                    def_off, npairs = struct.unpack_from('>ii', code_bytes, base)
                    for idx_k in range(npairs):
                        mk, joff = struct.unpack_from('>ii', code_bytes, base + 8 + 8 * idx_k)
                        if joff != def_off:
                            consts.append(('I', mk & 0xFFFFFFFF, 'switch'))
                    pc = base + 8 + 8 * npairs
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
                    bsm_idx = indy[1]
                    if bsm_idx < len(bsms):
                        mh_idx, b_args = bsms[bsm_idx]
                        mh = cp[mh_idx]
                        bsm_owner, bsm_name, _ = resolve_ref(mh[2])
                        if bsm_owner == 'java/lang/invoke/LambdaMetafactory' and len(b_args) >= 2:
                            tmh = cp[b_args[1]]
                            if tmh and tmh[0] == 15:
                                towner, tname, tdesc = resolve_ref(tmh[2])
                                calls.append(('lambda', towner, tname, tdesc))
                        elif bsm_owner == 'java/lang/invoke/StringConcatFactory' and b_args:
                            calls.append(('concat',))
                            if bsm_name == 'makeConcatWithConstants':
                                r_c = cp_const(b_args[0])
                                if r_c and r_c[0] == 'S':
                                    for chunk in _split_concat_recipe(r_c[1]):
                                        consts.append(('S', chunk, 'concat'))
                                for extra_idx in b_args[1:]:
                                    ec = cp_const(extra_idx)
                                    if ec is not None:
                                        consts.append((ec[0], ec[1], 'concat'))
                    pc += 5
                elif op in (
                    0x15, 0x16, 0x17, 0x18, 0x19,
                    0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9, 0xBC,
                ):
                    pc += 2
                elif op in (
                    0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E,
                    0x9F, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
                    0xB2, 0xB3, 0xB4, 0xB5, 0xBB, 0xBD, 0xC0, 0xC1, 0xC6, 0xC7,
                ):
                    pc += 3
                elif op == 0xC5:
                    pc += 4
                elif op in (0xC8, 0xC9):
                    pc += 5
                else:
                    pc += 1
        methods[(mname, mdesc)] = (mflags, consts, calls)
    return {
        'this': this_cls,
        'super': sup_cls,
        'flags': cflags,
        'field_cvals': field_cvals,
        'methods': methods,
    }


_JAR_CVALS_CACHE = {}


class _ClasspathCvals:
    """Lazy per-owner ConstantValue lookup over classpath JARs.

    Avoids eagerly decompressing and parsing every `.class` entry in large
    framework JARs (e.g. `android-all.jar`) when verifying a single class.
    """

    def __init__(self, classpath: str = None):
        self._std = collections.defaultdict(set)
        for o, fn, kv in _STD_CONSTANT_FIELDS:
            self._std[(o, fn)].add(kv)
        self._jars = []
        if classpath:
            for p in classpath.split(os.pathsep):
                if not p or not os.path.isfile(p):
                    continue
                try:
                    st = os.stat(p)
                    ckey = (p, st.st_mtime_ns, st.st_size)
                except OSError:
                    continue
                entry = _JAR_CVALS_CACHE.get(ckey)
                if entry is None:
                    if len(_JAR_CVALS_CACHE) > 32:
                        _JAR_CVALS_CACHE.clear()
                    entry = {'names': None, 'owners': {}}
                    _JAR_CVALS_CACHE[ckey] = entry
                self._jars.append((p, entry, None))

    def _owner_cvals(self, owner: str) -> dict:
        merged = None
        for idx, (p, entry, zf) in enumerate(self._jars):
            owners = entry['owners']
            cached = owners.get(owner)
            if cached is None:
                names = entry['names']
                if names is None or zf is None:
                    try:
                        zf = zipfile.ZipFile(p)
                    except Exception:
                        owners[owner] = {}
                        continue
                    self._jars[idx] = (p, entry, zf)
                    if names is None:
                        names = frozenset(n for n in zf.namelist() if n.endswith('.class'))
                        entry['names'] = names
                cname = f'{owner}.class'
                if cname not in names:
                    cached = {}
                else:
                    try:
                        data = zf.read(cname)
                        if data[:4] == b'\xca\xfe\xba\xbe' and b'ConstantValue' in data:
                            info = parse_class_consts(data, fields_only=True)
                            if info and info['field_cvals']:
                                tmp = collections.defaultdict(set)
                                for (fn, _), kv in info['field_cvals'].items():
                                    tmp[fn].add(kv)
                                cached = {fn: frozenset(vs) for fn, vs in tmp.items()}
                            else:
                                cached = {}
                        else:
                            cached = {}
                    except Exception:
                        cached = {}
                owners[owner] = cached
            if cached:
                if merged is None:
                    merged = dict(cached)
                else:
                    for fn, vs in cached.items():
                        merged[fn] = merged[fn] | vs if fn in merged else vs
        return merged or {}

    def get(self, key, default=None):
        owner, fn = key
        std_vals = self._std.get(key)
        jar_vals = self._owner_cvals(owner).get(fn)
        if std_vals and jar_vals:
            return std_vals | jar_vals
        if std_vals:
            return std_vals
        if jar_vals:
            return jar_vals
        return default

    def close(self):
        for idx, (p, entry, zf) in enumerate(self._jars):
            if zf is not None:
                try:
                    zf.close()
                except Exception:
                    pass
                self._jars[idx] = (p, entry, None)


def _load_classpath_cvals(classpath: str):
    return _ClasspathCvals(classpath)


def _derive_folded_consts(w32_seeds: set, w64_seeds: set):
    """Compute typed (fold_i32, fold_f32, fold_j64, fold_d64) javac constant-fold results.

    Keeping int/float and long/double sets separate ensures an integer fold
    (such as int(-0.0f) == 0) never excuses a float sign-bit loss (-0.0f -> +0.0f).
    """
    fold_i32 = set()
    fold_f32 = set()
    fold_j64 = set()
    fold_d64 = set()

    s32_list = []
    f32_list = []
    for u in w32_seeds:
        s = u - 0x100000000 if u >= 0x80000000 else u
        s32_list.append(s)
        fold_i32.add((-s) & 0xFFFFFFFF)
        fold_i32.add((~s) & 0xFFFFFFFF)
        fold_i32.add(((s + 128) % 256 - 128) & 0xFFFFFFFF)
        fold_i32.add(((s + 32768) % 65536 - 32768) & 0xFFFFFFFF)
        fold_i32.add(s & 0xFFFF)
        fold_j64.add(s & 0xFFFFFFFFFFFFFFFF)
        try:
            fbits = struct.unpack('>I', struct.pack('>f', float(s)))[0]
            if not (u == 0x80000000 and fbits == 0):
                fold_f32.add(fbits)
        except OverflowError:
            pass
        if u != 0x80000000:
            fold_d64.add(struct.unpack('>Q', struct.pack('>d', float(s)))[0])
        fval = struct.unpack('>f', struct.pack('>I', u))[0]
        if fval == fval and abs(fval) != float('inf'):
            f32_list.append(fval)
            if u not in (0, 0x80000000):
                fold_f32.add(u ^ 0x80000000)
            fold_d64.add(struct.unpack('>Q', struct.pack('>d', fval))[0])
            iv = int(fval)
            if -0x80000000 <= iv <= 0x7FFFFFFF:
                fold_i32.add(iv & 0xFFFFFFFF)
                s32_list.append(iv)
            else:
                fold_i32.add(0x7FFFFFFF if fval > 0 else 0x80000000)

    s64_list = []
    d64_list = []
    for u64 in w64_seeds:
        s64 = u64 - 0x10000000000000000 if u64 >= 0x8000000000000000 else u64
        s64_list.append(s64)
        fold_j64.add((-s64) & 0xFFFFFFFFFFFFFFFF)
        fold_j64.add((~s64) & 0xFFFFFFFFFFFFFFFF)
        fold_i32.add(u64 & 0xFFFFFFFF)
        fold_i32.add((((u64 & 0xFF) + 128) % 256 - 128) & 0xFFFFFFFF)
        fold_i32.add((((u64 & 0xFFFF) + 32768) % 65536 - 32768) & 0xFFFFFFFF)
        try:
            fbits = struct.unpack('>I', struct.pack('>f', float(s64)))[0]
            if not (u64 == 0x8000000000000000 and fbits == 0):
                fold_f32.add(fbits)
        except OverflowError:
            pass
        if u64 != 0x8000000000000000:
            try:
                fold_d64.add(struct.unpack('>Q', struct.pack('>d', float(s64)))[0])
            except OverflowError:
                pass
        dval = struct.unpack('>d', struct.pack('>Q', u64))[0]
        if dval == dval and abs(dval) != float('inf'):
            d64_list.append(dval)
            if u64 not in (0, 0x8000000000000000):
                fold_d64.add(u64 ^ 0x8000000000000000)
            try:
                fold_f32.add(struct.unpack('>I', struct.pack('>f', dval))[0])
            except OverflowError:
                pass

    def _trunc_div(x: int, y: int) -> int:
        q = abs(x) // abs(y)
        return -q if (x < 0) ^ (y < 0) else q

    s32_uniq = list(dict.fromkeys(s32_list))
    for s in s32_uniq:
        if s != 0 and -16777216 <= s <= 16777216:
            try:
                fold_f32.add(struct.unpack('>I', struct.pack('>f', 1.0 / float(s)))[0])
            except OverflowError:
                pass
    if len(s32_uniq) <= 40:
        step1_i = set(s32_uniq)
        for a in s32_uniq:
            for b in s32_uniq:
                for v in (a + b, a - b, a * b, a & b, a | b, a ^ b):
                    iv = ((v + 0x80000000) % 0x100000000) - 0x80000000
                    fold_i32.add(iv & 0xFFFFFFFF)
                    step1_i.add(iv)
                if 0 <= (b & 0x1F) <= 31:
                    for v in (a << (b & 0x1F), a >> (b & 0x1F), (a & 0xFFFFFFFF) >> (b & 0x1F)):
                        iv = ((v + 0x80000000) % 0x100000000) - 0x80000000
                        fold_i32.add(iv & 0xFFFFFFFF)
                        step1_i.add(iv)
                if b != 0:
                    q = _trunc_div(a, b)
                    fold_i32.add(q & 0xFFFFFFFF)
                    fold_i32.add((a - q * b) & 0xFFFFFFFF)
                    step1_i.add(q)
        if len(step1_i) <= 256:
            for a in step1_i:
                for b in s32_uniq:
                    fold_i32.add((a + b) & 0xFFFFFFFF)
                    fold_i32.add((a - b) & 0xFFFFFFFF)
                    if 0 <= (b & 0x1F) <= 31:
                        fold_i32.add((a << (b & 0x1F)) & 0xFFFFFFFF)
                        fold_i32.add((a >> (b & 0x1F)) & 0xFFFFFFFF)
                    if b != 0:
                        fold_i32.add(_trunc_div(a, b) & 0xFFFFFFFF)
        all_f = list(
            dict.fromkeys(
                f32_list
                + [
                    float(s)
                    for s in s32_uniq
                    if -16777216 <= s <= 16777216 and not (s == -2147483648)
                ]
                + ([1.0] if 1 in s32_uniq or not s32_uniq else [1.0])
            )
        )
        if len(all_f) <= 40:
            for fa in all_f:
                for fb in all_f:
                    for expr in (fa + fb, fa - fb, fa * fb, (fa / fb if fb != 0.0 else None)):
                        if expr is not None and expr != 0.0:
                            try:
                                fold_f32.add(struct.unpack('>I', struct.pack('>f', expr))[0])
                            except OverflowError:
                                pass

    all_s64 = list(
        dict.fromkeys(
            s64_list
            + s32_uniq[:24]
            + [-1, -0x8000000000000000, 0x7FFFFFFFFFFFFFFF]
        )
    )
    if len(all_s64) <= 40:
        step1_j = set()
        for a in all_s64:
            for b in all_s64:
                fold_j64.add((a + b) & 0xFFFFFFFFFFFFFFFF)
                fold_j64.add((a - b) & 0xFFFFFFFFFFFFFFFF)
                fold_j64.add((a * b) & 0xFFFFFFFFFFFFFFFF)
                if 0 <= (b & 0x3F) <= 63:
                    fold_j64.add((a << (b & 0x3F)) & 0xFFFFFFFFFFFFFFFF)
                if b != 0:
                    q = _trunc_div(a, b)
                    fold_j64.add(q & 0xFFFFFFFFFFFFFFFF)
                    step1_j.add(q)
                    fold_j64.add(
                        ((a & 0xFFFFFFFFFFFFFFFF) // (b & 0xFFFFFFFFFFFFFFFF))
                        & 0xFFFFFFFFFFFFFFFF
                    )
        for q in step1_j:
            for sh in (1, 2, 3):
                fold_j64.add((q << sh) & 0xFFFFFFFFFFFFFFFF)

    all_d = list(
        dict.fromkeys(
            d64_list
            + [float(f) for f in f32_list[:20] if f != 0.0]
            + [float(s) for s in s32_uniq[:20] if s != 0 and s != -2147483648]
        )
    )
    if len(all_d) <= 32:
        step1 = set(all_d)
        for da in all_d:
            for db in all_d:
                step1.add(da + db)
                step1.add(da - db)
                step1.add(da * db)
                if db != 0.0:
                    step1.add(da / db)
        for d1 in step1:
            if d1 != 0.0:
                try:
                    fold_d64.add(struct.unpack('>Q', struct.pack('>d', d1))[0])
                except OverflowError:
                    pass
        if len(step1) <= 512:
            for d1 in step1:
                for db in all_d:
                    if db != 0.0:
                        for expr in (d1 / db, d1 * db):
                            if expr != 0.0:
                                try:
                                    fold_d64.add(struct.unpack('>Q', struct.pack('>d', expr))[0])
                                except OverflowError:
                                    pass

    return fold_i32, fold_f32, fold_j64, fold_d64


def _eval_dex_folded_consts(dex, method, sget_cval_fn=None):
    """Mechanically evaluate intra-basic-block constant expressions in `method`'s
    Dalvik bytecode under exact two's-complement / IEEE-754 semantics."""
    import math
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes
    from droidasc.asc_core.utils.leb128 import read_sleb128, read_uleb128_fast

    fold_i32, fold_f32, fold_j64, fold_d64 = set(), set(), set(), set()
    off = method._code_off
    if off == 0:
        return fold_i32, fold_f32, fold_j64, fold_d64
    buf = dex.buf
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
        return fold_i32, fold_f32, fold_j64, fold_d64

    def as_s32(item):
        if item is None or item[0] not in ('W32', 'I'):
            return None
        u32 = item[1] & 0xFFFFFFFF
        return u32 - 0x100000000 if u32 >= 0x80000000 else u32

    def as_f32(item):
        if item is None or item[0] not in ('W32', 'F'):
            return None
        return struct.unpack('>f', struct.pack('>I', item[1] & 0xFFFFFFFF))[0]

    def as_s64(item):
        if item is None or item[0] not in ('W64', 'J'):
            return None
        u64 = item[1] & 0xFFFFFFFFFFFFFFFF
        return u64 - 0x10000000000000000 if u64 >= 0x8000000000000000 else u64

    def as_d64(item):
        if item is None or item[0] not in ('W64', 'D'):
            return None
        return struct.unpack('>d', struct.pack('>Q', item[1] & 0xFFFFFFFFFFFFFFFF))[0]

    def pack_f32(val):
        try:
            return struct.unpack('>I', struct.pack('>f', val))[0]
        except OverflowError:
            return 0x7F800000 if val > 0 else 0xFF800000

    def pack_d64(val):
        try:
            return struct.unpack('>Q', struct.pack('>d', val))[0]
        except OverflowError:
            return 0x7FF0000000000000 if val > 0 else 0xFFF0000000000000

    def trunc_div(x, y):
        q = abs(x) // abs(y)
        return -q if (x < 0) ^ (y < 0) else q

    def float_to_int(val, bits):
        if math.isnan(val):
            return 0
        lo = -(1 << (bits - 1))
        hi = (1 << (bits - 1)) - 1
        if val >= hi:
            return hi
        if val <= lo:
            return lo
        return int(val)

    def float_rem(a, b):
        if math.isnan(a) or math.isnan(b) or math.isinf(a) or b == 0.0:
            return float('nan')
        if math.isinf(b):
            return a
        r = math.fmod(a, b)
        return math.copysign(r, a)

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

    def step_block(bi, st_in):
        regs = dict(st_in)
        for _, pos, op, _, _, _ in blk_insns[bi]:

            if op in (0x01, 0x02, 0x03):
                if op == 0x01:
                    va, vb = buf[pos + 1] & 0xF, buf[pos + 1] >> 4
                elif op == 0x02:
                    va, vb = buf[pos + 1], _H(buf, pos + 2)[0]
                else:
                    va, vb = _H(buf, pos + 2)[0], _H(buf, pos + 4)[0]
                if vb in regs:
                    regs[va] = regs[vb]
                else:
                    regs.pop(va, None)
            elif op in (0x04, 0x05, 0x06):
                if op == 0x04:
                    va, vb = buf[pos + 1] & 0xF, buf[pos + 1] >> 4
                elif op == 0x05:
                    va, vb = buf[pos + 1], _H(buf, pos + 2)[0]
                else:
                    va, vb = _H(buf, pos + 2)[0], _H(buf, pos + 4)[0]
                if vb in regs:
                    regs[va] = regs[vb]
                    regs.pop(va + 1, None)
                else:
                    regs.pop(va, None)
                    regs.pop(va + 1, None)
            elif op == 0x12:
                va = buf[pos + 1] & 0xF
                nib = (buf[pos + 1] >> 4) & 0xF
                s = nib - 16 if nib >= 8 else nib
                regs[va] = ('W32', s & 0xFFFFFFFF)
            elif op == 0x13:
                regs[buf[pos + 1]] = ('W32', struct.unpack_from('<h', buf, pos + 2)[0] & 0xFFFFFFFF)
            elif op == 0x14:
                regs[buf[pos + 1]] = ('W32', _I(buf, pos + 2)[0])
            elif op == 0x15:
                regs[buf[pos + 1]] = ('W32', (_H(buf, pos + 2)[0] << 16) & 0xFFFFFFFF)
            elif op == 0x16:
                va = buf[pos + 1]
                regs[va] = ('W64', struct.unpack_from('<h', buf, pos + 2)[0] & 0xFFFFFFFFFFFFFFFF)
                regs.pop(va + 1, None)
            elif op == 0x17:
                va = buf[pos + 1]
                regs[va] = ('W64', struct.unpack_from('<i', buf, pos + 2)[0] & 0xFFFFFFFFFFFFFFFF)
                regs.pop(va + 1, None)
            elif op == 0x18:
                va = buf[pos + 1]
                regs[va] = ('W64', struct.unpack_from('<Q', buf, pos + 2)[0])
                regs.pop(va + 1, None)
            elif op == 0x19:
                va = buf[pos + 1]
                regs[va] = ('W64', (_H(buf, pos + 2)[0] << 48) & 0xFFFFFFFFFFFFFFFF)
                regs.pop(va + 1, None)
            elif 0x60 <= op <= 0x66:
                va = buf[pos + 1]
                regs.pop(va, None)
                if op == 0x61:
                    regs.pop(va + 1, None)
                if sget_cval_fn is not None:
                    f = dex.get_field(_H(buf, pos + 2)[0])
                    fd = f.cls.fullname
                    cv = sget_cval_fn(fd[1:-1] if fd.startswith('L') else fd, f.name)
                    if cv is not None and cv[0] in ('I', 'F', 'J', 'D'):
                        regs[va] = cv
            elif 0x7B <= op <= 0x8F:
                va, vb = buf[pos + 1] & 0xF, buf[pos + 1] >> 4
                src = regs.get(vb)
                regs.pop(va, None)
                if op in (0x7D, 0x7E, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B):
                    regs.pop(va + 1, None)
                if src is not None:
                    if op in (0x7B, 0x7C, 0x81, 0x82, 0x83, 0x8D, 0x8E, 0x8F):
                        sv = as_s32(src)
                        if sv is not None:
                            if op == 0x7B:
                                r = (-sv) & 0xFFFFFFFF; regs[va] = ('I', r); fold_i32.add(r)
                            elif op == 0x7C:
                                r = (~sv) & 0xFFFFFFFF; regs[va] = ('I', r); fold_i32.add(r)
                            elif op == 0x81:
                                r = sv & 0xFFFFFFFFFFFFFFFF; regs[va] = ('J', r); fold_j64.add(r)
                            elif op == 0x82:
                                r = pack_f32(float(sv)); regs[va] = ('F', r); fold_f32.add(r)
                            elif op == 0x83:
                                r = pack_d64(float(sv)); regs[va] = ('D', r); fold_d64.add(r)
                            elif op == 0x8D:
                                r = (((sv + 128) % 256) - 128) & 0xFFFFFFFF; regs[va] = ('I', r); fold_i32.add(r)
                            elif op == 0x8E:
                                r = sv & 0xFFFF; regs[va] = ('I', r); fold_i32.add(r)
                            elif op == 0x8F:
                                r = (((sv + 32768) % 65536) - 32768) & 0xFFFFFFFF; regs[va] = ('I', r); fold_i32.add(r)
                    elif op in (0x7D, 0x7E, 0x84, 0x85, 0x86):
                        lv = as_s64(src)
                        if lv is not None:
                            if op == 0x7D:
                                r = (-lv) & 0xFFFFFFFFFFFFFFFF; regs[va] = ('J', r); fold_j64.add(r)
                            elif op == 0x7E:
                                r = (~lv) & 0xFFFFFFFFFFFFFFFF; regs[va] = ('J', r); fold_j64.add(r)
                            elif op == 0x84:
                                r = lv & 0xFFFFFFFF; regs[va] = ('I', r); fold_i32.add(r)
                            elif op == 0x85:
                                r = pack_f32(float(lv)); regs[va] = ('F', r); fold_f32.add(r)
                            elif op == 0x86:
                                r = pack_d64(float(lv)); regs[va] = ('D', r); fold_d64.add(r)
                    elif op in (0x7F, 0x87, 0x88, 0x89):
                        fv = as_f32(src)
                        if fv is not None:
                            if op == 0x7F:
                                r = (src[1] ^ 0x80000000) & 0xFFFFFFFF; regs[va] = ('F', r); fold_f32.add(r)
                            elif op == 0x87:
                                r = float_to_int(fv, 32) & 0xFFFFFFFF; regs[va] = ('I', r); fold_i32.add(r)
                            elif op == 0x88:
                                r = float_to_int(fv, 64) & 0xFFFFFFFFFFFFFFFF; regs[va] = ('J', r); fold_j64.add(r)
                            elif op == 0x89:
                                r = pack_d64(fv); regs[va] = ('D', r); fold_d64.add(r)
                    elif op in (0x80, 0x8A, 0x8B, 0x8C):
                        dv = as_d64(src)
                        if dv is not None:
                            if op == 0x80:
                                r = (src[1] ^ 0x8000000000000000) & 0xFFFFFFFFFFFFFFFF; regs[va] = ('D', r); fold_d64.add(r)
                            elif op == 0x8A:
                                r = float_to_int(dv, 32) & 0xFFFFFFFF; regs[va] = ('I', r); fold_i32.add(r)
                            elif op == 0x8B:
                                r = float_to_int(dv, 64) & 0xFFFFFFFFFFFFFFFF; regs[va] = ('J', r); fold_j64.add(r)
                            elif op == 0x8C:
                                r = pack_f32(dv); regs[va] = ('F', r); fold_f32.add(r)
            elif 0x90 <= op <= 0xCF:
                if op <= 0xAF:
                    bop = op
                    va, vb, vc = buf[pos + 1], buf[pos + 2], buf[pos + 3]
                else:
                    bop = op - 0x20
                    va = vb = buf[pos + 1] & 0xF
                    vc = buf[pos + 1] >> 4
                sa, sb = regs.get(vb), regs.get(vc)
                regs.pop(va, None)
                if 0x9B <= bop <= 0xA5 or 0xAB <= bop <= 0xAF:
                    regs.pop(va + 1, None)
                if sa is not None and sb is not None:
                    if 0x90 <= bop <= 0x9A:
                        a, b = as_s32(sa), as_s32(sb)
                        if a is not None and b is not None and not (bop in (0x93, 0x94) and b == 0):
                            if bop == 0x90: r = a + b
                            elif bop == 0x91: r = a - b
                            elif bop == 0x92: r = a * b
                            elif bop == 0x93: r = trunc_div(a, b)
                            elif bop == 0x94: r = a - trunc_div(a, b) * b
                            elif bop == 0x95: r = a & b
                            elif bop == 0x96: r = a | b
                            elif bop == 0x97: r = a ^ b
                            elif bop == 0x98: r = a << (b & 0x1F)
                            elif bop == 0x99: r = a >> (b & 0x1F)
                            else: r = (a & 0xFFFFFFFF) >> (b & 0x1F)
                            ru = r & 0xFFFFFFFF
                            regs[va] = ('I', ru)
                            fold_i32.add(ru)
                    elif 0x9B <= bop <= 0xA5:
                        a = as_s64(sa)
                        b = as_s32(sb) if bop in (0xA3, 0xA4, 0xA5) else as_s64(sb)
                        if a is not None and b is not None and not (bop in (0x9E, 0x9F) and b == 0):
                            if bop == 0x9B: r = a + b
                            elif bop == 0x9C: r = a - b
                            elif bop == 0x9D: r = a * b
                            elif bop == 0x9E: r = trunc_div(a, b)
                            elif bop == 0x9F: r = a - trunc_div(a, b) * b
                            elif bop == 0xA0: r = a & b
                            elif bop == 0xA1: r = a | b
                            elif bop == 0xA2: r = a ^ b
                            elif bop == 0xA3: r = a << (b & 0x3F)
                            elif bop == 0xA4: r = a >> (b & 0x3F)
                            else: r = (a & 0xFFFFFFFFFFFFFFFF) >> (b & 0x3F)
                            ru = r & 0xFFFFFFFFFFFFFFFF
                            regs[va] = ('J', ru)
                            fold_j64.add(ru)
                    elif 0xA6 <= bop <= 0xAA:
                        a, b = as_f32(sa), as_f32(sb)
                        if a is not None and b is not None:
                            if bop == 0xA6: r = a + b
                            elif bop == 0xA7: r = a - b
                            elif bop == 0xA8: r = a * b
                            elif bop == 0xA9:
                                if b == 0.0:
                                    r = float('nan') if (a == 0.0 or math.isnan(a)) else math.copysign(float('inf'), a * b)
                                else:
                                    r = a / b
                            else: r = float_rem(a, b)
                            ru = pack_f32(r)
                            regs[va] = ('F', ru)
                            fold_f32.add(ru)
                    elif 0xAB <= bop <= 0xAF:
                        a, b = as_d64(sa), as_d64(sb)
                        if a is not None and b is not None:
                            if bop == 0xAB: r = a + b
                            elif bop == 0xAC: r = a - b
                            elif bop == 0xAD: r = a * b
                            elif bop == 0xAE:
                                if b == 0.0:
                                    r = float('nan') if (a == 0.0 or math.isnan(a)) else math.copysign(float('inf'), a * b)
                                else:
                                    r = a / b
                            else: r = float_rem(a, b)
                            ru = pack_d64(r)
                            regs[va] = ('D', ru)
                            fold_d64.add(ru)
            elif 0xD0 <= op <= 0xE2:
                if op <= 0xD7:
                    va, vb = buf[pos + 1] & 0xF, buf[pos + 1] >> 4
                    lit = struct.unpack_from('<h', buf, pos + 2)[0]
                    lop = op - 0xD0
                else:
                    va, vb = buf[pos + 1], buf[pos + 2]
                    lit = struct.unpack_from('<b', buf, pos + 3)[0]
                    lop = op - 0xD8
                sa = regs.get(vb)
                regs.pop(va, None)
                a = as_s32(sa)
                if a is not None and not (lop in (3, 4) and lit == 0):
                    if lop == 0: r = a + lit
                    elif lop == 1: r = lit - a
                    elif lop == 2: r = a * lit
                    elif lop == 3: r = trunc_div(a, lit)
                    elif lop == 4: r = a - trunc_div(a, lit) * lit
                    elif lop == 5: r = a & lit
                    elif lop == 6: r = a | lit
                    elif lop == 7: r = a ^ lit
                    elif lop == 8: r = a << (lit & 0x1F)
                    elif lop == 9: r = a >> (lit & 0x1F)
                    else: r = (a & 0xFFFFFFFF) >> (lit & 0x1F)
                    ru = r & 0xFFFFFFFF
                    regs[va] = ('I', ru)
                    fold_i32.add(ru)
            elif op in (0x07, 0x0A, 0x0C, 0x0D, 0x1A, 0x1B, 0x1C, 0x1F, 0x21, 0x22) or (0x2D <= op <= 0x31) or (0x44 <= op <= 0x4A) or (0x52 <= op <= 0x58):
                va = buf[pos + 1] & 0xF if op in (0x07, 0x20, 0x21, 0x23) or (0x52 <= op <= 0x58) else buf[pos + 1]
                regs.pop(va, None)
                if op in (0x45, 0x53):
                    regs.pop(va + 1, None)
            elif op == 0x20 or op == 0x23:
                regs.pop(buf[pos + 1] & 0xF, None)
            elif op in (0x08, 0x0B):
                va = buf[pos + 1]
                regs.pop(va, None)
                if op == 0x0B:
                    regs.pop(va + 1, None)
            elif op == 0x09:
                regs.pop(_H(buf, pos + 2)[0], None)
        return regs

    in_states = [None] * n_blks
    in_states[0] = {}
    work = collections.deque([0])
    in_q = {0}
    iters = 0
    max_iters = n_blks * 10 + 32
    while work and iters < max_iters:
        iters += 1
        bi = work.popleft()
        in_q.discard(bi)
        st_out = step_block(bi, in_states[bi])
        for nb in succs[bi]:
            cur_in = in_states[nb]
            if cur_in is None:
                in_states[nb] = dict(st_out)
                if nb not in in_q:
                    work.append(nb); in_q.add(nb)
            else:
                merged = {r: v for r, v in cur_in.items() if st_out.get(r) == v}
                if merged != cur_in:
                    in_states[nb] = merged
                    if nb not in in_q:
                        work.append(nb); in_q.add(nb)

    return fold_i32, fold_f32, fold_j64, fold_d64


class _IntegerUses:
    """Literal values at observable uses, independent of local slots and PCs.

    The expression scanners resolve registers, stack shuffles and constant
    expressions. Keep the argument/operand position, not evaluation order
    across disjoint branches. Never infer an integer from a bare CONST atom.
    """

    def __init__(self, dex_side):
        self.dex_side = dex_side
        self.sites = collections.defaultdict(list)
        self.joined = set()
        self.directions = collections.defaultdict(list)

    @staticmethod
    def number(tag):
        if isinstance(tag, tuple) and tag[0] in ('LIT_I', 'LIT_L'):
            return tag[1]
        return None

    def merge(self, a, b, joined):
        """Carry the set of constant arms without treating a phi as a literal.

        Widening is sticky so a loop cannot oscillate between a small set
        and an unknown value. The original boolean flag remains available
        to the expression scanner.
        """
        if joined[1] not in (None, 'Z_VAL'):
            return joined
        values = set()
        for entry in (a, b):
            tag = entry[1] if entry is not None else None
            if isinstance(tag, tuple) and tag[0] == 'INT_PHI':
                if tag[1] is None:
                    return (joined[0], ('INT_PHI', None, joined[1] == 'Z_VAL'))
                values.update(tag[1])
            elif self.number(tag) is not None:
                values.add(tag[1])
        if not values:
            return joined
        kept = frozenset(values) if len(values) <= 16 else None
        return (joined[0], ('INT_PHI', kept, joined[1] == 'Z_VAL'))

    def add(self, key, tag):
        value = self.number(tag)
        if value is not None:
            self.sites[key].append(value)
        elif isinstance(tag, tuple) and tag[0] == 'INT_PHI' and tag[1]:
            self.sites[key].extend(tag[1])
            self.joined.add(key)

    def call(self, name, params, args):
        from dadguard.decompiler import util
        if self.dex_side and name != '<init>':
            name = util.java_name(name)
        for pos, (desc, arg) in enumerate(zip(params, args)):
            if desc in ('B', 'C', 'S', 'I', 'J'):
                self.add(('arg', name, len(params), pos, desc), arg[1])

    def field(self, kind, name, desc, tag, owner=None):
        from dadguard.decompiler import util
        if desc in ('B', 'C', 'S', 'I', 'J'):
            self.add((kind, util.field_name(name, owner, desc) if self.dex_side else name, desc), tag)

    def array_store(self, kind, index, value):
        self.add(('aput', kind), index)
        if kind != 'REF':
            self.add(('element', kind, self.number(index)), value)

    def payload(self, desc, elements):
        kind = {'[B': 'BZ', '[C': 'C', '[S': 'S', '[I': 'I32', '[J': 'W64'}[desc]
        for pos, (width, bits, _) in enumerate(elements):
            sign = 1 << (63 if width == 'W64' else 31)
            self.sites[('element', kind, pos)].append((bits ^ sign) - sign)
            self.sites[('aput', kind)].append(pos)

    def filled(self, desc, elements):
        kind = {'[B': 'BZ', '[C': 'C', '[S': 'S', '[I': 'I32'}.get(desc)
        if kind is None:
            return
        # filled-new-array[/range] encodes the length implicitly.
        self.sites[('length',)].append(len(elements))
        for pos, tag in enumerate(elements):
            self.array_store(kind, ('LIT_I', pos), tag)

    def binary(self, op, left, right):
        if not op.startswith(('I_', 'L_')):
            return
        a, b = self.number(left), self.number(right)
        for side, tag in (('lhs', left), ('rhs', right)):
            if isinstance(tag, tuple) and tag[0] == 'INT_PHI':
                # An arm may feed arithmetic without first reaching a store,
                # e.g. acc + (obj == null ? 0 : obj.hashCode()).
                # Keep independent masked joins apart. A Java boolean
                # materialization can add a literal arm to one of them.
                peer = b if side == 'lhs' else a
                self.add(('arm', op, side, peer), tag)
        if (a is None) == (b is None):
            return  # pure literal expressions are observed at their folded use
        which = 'rhs' if a is None else 'lhs'
        value = b if a is None else a
        if op.endswith(('_SUB', '_DIV', '_REM', '_SHL', '_SHR', '_USHR')):
            self.directions[op].append((which, value))
        if op.endswith('_SUB') and a is None:
            op = op[0] + '_ADD'
            # Negating MIN_VALUE wraps in the original operand width.
            sign = 1 << (63 if op.startswith('L_') else 31)
            value = (sign - value) % (sign << 1) - sign
        if op.endswith(('_ADD', '_MUL', '_AND', '_OR', '_XOR')):
            which = 'either'
        if op.endswith(('_SHL', '_SHR', '_USHR')) and a is None:
            value &= 63 if op.startswith('L_') else 31
        self.sites[('op', op, which)].append(value)

    def branch_source(self, operand):
        """Keep unrelated comparisons apart even if one test was lowered."""
        from dadguard.decompiler import util
        heads = set()
        for atom in operand[0] or ():
            if not isinstance(atom, tuple):
                heads.add(atom)
            elif atom[0] == 'CALL_RET' and len(atom) == 6:
                name = util.java_name(atom[3]) if self.dex_side else atom[3]
                heads.add('call:' + name)
            elif atom[0] in ('IFIELD', 'SFIELD') and len(atom) == 4:
                owner = atom[1] if atom[1].startswith('[') else f'L{atom[1]};'
                name = util.field_name(atom[2], owner, atom[3]) if self.dex_side else atom[2]
                heads.add(atom[0] + ':' + name)
            elif atom[0] in ('PARAM', 'COMPUTED') and len(atom) >= 2:
                heads.add(atom[0] + ':' + str(atom[1]))
            else:
                heads.add(atom[0])
        return '|'.join(sorted(heads))

    def finish(self, scan, ret):
        if ret in ('B', 'C', 'S', 'I', 'J'):
            for _, _, tag in scan['blk_ret'].values():
                self.add(('return', ret), tag)
        for _, kind, cmp, lhs, rhs, _, _ in scan['cond_branches']:
            if kind not in ('INT', 'LONG') or rhs is None:
                continue
            a, b = self.number(lhs[1]), self.number(rhs[1])
            if (a is None) == (b is None):
                continue
            # Inverting a branch and exchanging operands leave its cut point
            # unchanged. Distinguish strict and inclusive integer boundaries.
            if a is not None:
                cmp = {'LT': 'GT', 'LE': 'GE', 'GE': 'LE', 'GT': 'LT'}.get(cmp, cmp)
            value = a if a is not None else b
            group = 'eq' if cmp in ('EQ', 'NE') else 'range'
            if cmp in ('GT', 'LE'):
                value += 1
            source = self.branch_source(rhs if a is not None else lhs)
            self.sites[('branch', kind, group, source)].append(value)

    @staticmethod
    def _wide_operand(op, side):
        return op.startswith('L_') and not (
            side == 'rhs' and op.endswith(('_SHL', '_SHR', '_USHR'))
        )

    def differences(self, other):
        def directed(op, side, value, dex):
            wide = self._wide_operand(op, side)
            mask = (1 << (64 if wide else 32)) - 1
            kind = ('W64' if wide else 'W32') if dex else ('J' if wide else 'I')
            return kind, value & mask, f'use:op/{op}/{side}'

        for op, expected in self.directions.items():
            actual = other.directions.get(op, ())
            if len(expected) != len(actual):
                continue
            # With exactly one literal on each operation, moving it to the
            # opposite side cannot be masked by a whole-method match.
            left, right = collections.Counter(expected), collections.Counter(actual)
            if sum(side == 'lhs' for side, _ in expected) != sum(side == 'lhs' for side, _ in actual):
                yield (
                    [directed(op, s, v, True) for s, v in (left - right).elements()],
                    [directed(op, s, v, False) for s, v in (right - left).elements()],
                )

        for key, expected in self.sites.items():
            actual = other.sites.get(key)
            if not actual or expected == actual:
                continue
            if key in self.joined or key in other.joined:
                expected, actual = set(expected), set(actual)
            if len(expected) != len(actual):
                continue
            left, right = collections.Counter(expected), collections.Counter(actual)
            if left == right:
                continue
            where = 'use:' + '/'.join(map(str, key))
            wide = (
                (key[0] in ('arg', 'iput', 'sput', 'return') and key[-1] == 'J')
                or (key[0] == 'branch' and key[1] == 'LONG')
                or (key[0] == 'element' and key[1] == 'W64')
                or (key[0] in ('op', 'arm') and self._wide_operand(key[1], key[2]))
            )
            mask = (1 << (64 if wide else 32)) - 1
            yield (
                [('W64' if wide else 'W32', v & mask, where) for v in sorted((left - right).elements())],
                [('J' if wide else 'I', v & mask, where) for v in sorted((right - left).elements())],
            )


def _compare_integer_uses(path, dex, selected):
    """Inspect live uses, including permutations within an equal multiset."""
    from droidasc.gates import expr_check
    targets = {key: _IntegerUses(False) for key in selected}
    methods = expr_check.parse_class_expr_and_scopes(path.read_bytes(), integer_methods=targets)['methods']
    for key, c_scan in methods.items():
        dex_uses = _IntegerUses(True)
        method, arrays = selected[key]
        for desc, elements in arrays:
            dex_uses.payload(desc, elements)
        d_scan = expr_check.scan_dex_method_expr_and_scopes(dex, method, integer_uses=dex_uses)
        if not d_scan:
            continue
        ret = key[1].rsplit(')', 1)[1]
        dex_uses.finish(d_scan, ret)
        targets[key].finish(c_scan, ret)
        diffs = list(dex_uses.differences(targets[key]))
        if diffs:
            yield key, [x for d, _ in diffs for x in d], [x for _, c in diffs for x in c]


def compare_consts(model: dict, classes_dir: Path, classpath: str = None, only_methods=None):
    """Compare DEX static_values_off and method constants against compiled .class files."""
    from dadguard.decompiler import enums, util

    cls_records = model['cls_records']
    bin_name_of = model['bin_name_of']
    dex_desc_of_bin = model['dex_desc_of_bin']
    supers_of = model['supers_of']

    cp_cvals = _load_classpath_cvals(classpath)
    apk_cvals = collections.defaultdict(set)
    class_sv_all = {}
    for desc, (dex, _, cdef, _) in cls_records.items():
        owner_int = desc[1:-1]
        sv_list = parse_dex_static_values(dex, cdef, {})
        class_sv_all[desc] = sv_list
        for f, dk, dv in sv_list:
            apk_cvals[(owner_int, f.name)].add((dk, dv))

    def ancestors(desc: str):
        seen = []
        stack = [desc]
        visited = set()
        while stack:
            cur = stack.pop()
            if cur in visited or not cur:
                continue
            visited.add(cur)
            seen.append(cur)
            for s in supers_of.get(cur, ()):
                if s:
                    stack.append(s)
        return seen

    compiled_classes = {}
    anon_compiled = {}
    for root, _, files in os.walk(classes_dir):
        for fn in files:
            if not fn.endswith('.class'):
                continue
            parsed = parse_class_consts((Path(root) / fn).read_bytes())
            if parsed is None:
                continue
            bname = parsed['this']
            parsed['class_path'] = Path(root) / fn
            if bname in dex_desc_of_bin:
                compiled_classes[bname] = parsed
            else:
                anon_compiled[bname] = parsed

    relocate_unnamed = bool(model.get('relocate_unnamed'))

    def unmap_bin(bname: str) -> str:
        d = dex_desc_of_bin.get(bname)
        if d is not None:
            return d[1:-1]
        if bname in anon_compiled and anon_compiled[bname]['super']:
            sd = dex_desc_of_bin.get(anon_compiled[bname]['super'])
            if sd is not None:
                return sd[1:-1]
        if relocate_unnamed and bname.startswith('asc_unnamed/') and '/' not in bname[12:]:
            return bname[12:]
        return bname

    def unmap_desc(d: str) -> str:
        if 'L' not in d:
            return d
        return _DESC_CLASS_RE.sub(lambda m: f'L{unmap_bin(m.group(1))};', d)

    def map_desc_to_bin(d: str) -> str:
        if 'L' not in d:
            return d
        return _DESC_CLASS_RE.sub(
            lambda m: f"L{bin_name_of[f'L{m.group(1)};']};"
            if f'L{m.group(1)};' in bin_name_of
            else m.group(0),
            d,
        )

    stats = collections.Counter()
    sugar_rules = collections.Counter()
    sugar_rule_methods = collections.Counter()
    field_const_shifts = []
    const_shifts = []
    dead_dex_consts = []

    prev_dex = None
    str_cache = {}
    callbacks = _anonymous_callbacks(model, compiled_classes, anon_compiled)
    stats['anonymous_bodies_matched'] = len(callbacks)
    bodies = {**compiled_classes, **{name: anon_compiled[name] for name in callbacks}}
    for bin_name, cinfo in sorted(bodies.items()):
        desc = dex_desc_of_bin.get(bin_name) or callbacks.get(bin_name)
        if desc is None or desc not in cls_records:
            stats['anon_or_helper_classes'] += 1
            continue
        dex, cons, cdef, cdef_flags = cls_records[desc]
        if dex is not prev_dex:
            prev_dex = dex
            str_cache = {}
            enums._tables.clear()
        util.set_constructions(cons)
        stats['matched_classes'] += 1

        # 1. Verify static final ConstantValue attributes on this class
        sv_list = class_sv_all.get(desc, ())
        if cinfo['field_cvals'] and sv_list:
            dex_fmap = {}
            for f, dk, dv in sv_list:
                dex_fmap[(util.field_name(f.name, desc, f.type.descriptor), map_desc_to_bin(f.type.descriptor))] = (dk, dv)
            for (cfn, cfd), (ck, cv) in cinfo['field_cvals'].items():
                if cfn == '$r8$clinit':
                    continue
                if (cfn, cfd) in dex_fmap:
                    stats['field_consts_checked'] += 1
                    dk, dv = dex_fmap[(cfn, cfd)]
                    if (dk, dv) != (ck, cv):
                        field_const_shifts.append((bin_name, cfn, cfd, (dk, dv), (ck, cv)))

        sup_desc = (
            dex.get_type(cdef.superclass_idx).descriptor
            if cdef.superclass_idx != 0xFFFFFFFF
            else None
        )
        is_enum = bool(cdef_flags & 0x4000) and sup_desc == 'Ljava/lang/Enum;'
        static_twins, inst_twins = enums._twins_of(desc)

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
            elif m.access_flags & 0x8:
                cls_mname = (
                    static_twins.get((mname, raw_desc))
                    or enums.static_name(desc, mname, raw_desc)
                    or util.java_name(mname)
                )
            else:
                cls_mname = (
                    inst_twins.get((mname, raw_desc))
                    or enums.inherited_instance_twin_name(desc, mname, raw_desc)
                    or util.java_name(mname)
                )
            dex_methods_by_cls_key[(cls_mname, raw_desc)] = m
            if is_enum and mname == '<init>':
                params = enums._parameter_types(raw_desc)
                stripped = [p for idx_p, p in enumerate(params) if idx_p not in (0, 1)]
                dex_methods_by_cls_key.setdefault(
                    ('<init>', f"(Ljava/lang/String;I{''.join(stripped)})V"), m
                )

        lambda_bodies = {
            (mn, md): (mc, mcalls)
            for (mn, md), (mf, mc, mcalls) in cinfo['methods'].items()
            if mn.startswith('lambda$') and (mf & 0x1000)
        }
        top_dex_prefix = desc[1:-1].split('$', 1)[0] + '$'

        integer_candidates = {}
        provisional_matches = {}
        initial_dead = len(dead_dex_consts)
        for (cmname, cmdesc), (cmflags, raw_cconsts, raw_ccalls) in cinfo['methods'].items():
            if cmflags & 0x1000 or (bin_name in callbacks and cmname.startswith('<')):
                continue
            dm = dex_methods_by_cls_key.get((cmname, unmap_desc(cmdesc)))
            if dm is None or (is_enum and cmname == '<clinit>'):
                continue
            if (
                only_methods is not None
                and (desc, cmname) not in only_methods
                and (desc, dm.name) not in only_methods
            ):
                continue
            d_scan = scan_dex_method_consts(dex, dm, str_cache)
            if d_scan is None:
                continue
            stats['compared_methods'] += 1

            d_consts = list(d_scan['consts'])
            d_sgets = list(d_scan['sgets'])
            max_arr_len = d_scan['max_arr_len']
            has_dex_switch = d_scan['has_switch']
            d_unnamed_cls = list(d_scan.get('unnamed_cls_consts', ()))

            def expand_dex(d_invs, depth=0):
                nonlocal max_arr_len, has_dex_switch
                for downer, dname in d_invs:
                    dd = f'L{downer};'
                    if (
                        dname == '<init>'
                        and downer.startswith(top_dex_prefix)
                        and dd in cls_records
                        and bin_name_of.get(dd) not in compiled_classes
                        and depth < 4
                    ):
                        idex, _, icdef, _ = cls_records[dd]
                        isc = str_cache if idex is dex else {}
                        for im in icdef.methods:
                            if not im._code_off:
                                continue
                            sub = scan_dex_method_consts(idex, im, isc)
                            if sub:
                                d_consts.extend(sub['consts'])
                                d_sgets.extend(sub['sgets'])
                                d_unnamed_cls.extend(sub.get('unnamed_cls_consts', ()))
                                if sub['max_arr_len'] > max_arr_len:
                                    max_arr_len = sub['max_arr_len']
                                if sub['has_switch']:
                                    has_dex_switch = True
                                expand_dex(sub['invokes'], depth + 1)

            expand_dex(d_scan['invokes'])

            c_consts = []
            c_calls_flat = []
            had_concat = False

            def expand_cls(cl, calls, ob, ll, depth=0):
                nonlocal had_concat
                c_consts.extend(cl)
                for it in calls:
                    if it[0] == 'concat':
                        had_concat = True
                    elif it[0] == 'lambda':
                        _, towner, tname, tdesc = it
                        if towner == ob and (tname, tdesc) in ll and depth < 4:
                            expand_cls(ll[(tname, tdesc)][0], ll[(tname, tdesc)][1], ob, ll, depth + 1)
                    elif it[0] == 'call':
                        _, co, cn, cdesc_m = it
                        c_calls_flat.append((co, cn, cdesc_m))
                        if cn in ('append', 'toString') and co in (
                            'java/lang/StringBuilder',
                            'java/lang/StringBuffer',
                        ):
                            had_concat = True
                        if cn == '<init>' and co in anon_compiled and depth < 4:
                            ac = anon_compiled[co]
                            al = {
                                (amn, amd): (amc, amcalls)
                                for (amn, amd), (amf, amc, amcalls) in ac['methods'].items()
                                if amn.startswith('lambda$') and (amf & 0x1000)
                            }
                            for (amn, _), (amf, amc, amcalls) in ac['methods'].items():
                                if not (amf & 0x1000):
                                    expand_cls(amc, amcalls, co, al, depth + 1)

            expand_cls(raw_cconsts, raw_ccalls, bin_name, lambda_bodies)
            asc_static_bin = f'{bin_name}$AscStatic'
            if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                as_info = anon_compiled[asc_static_bin]
                as_cl = as_info['methods'].get(('<clinit>', '()V'))
                if as_cl is not None:
                    al = {
                        (amn, amd): (amc, amcalls)
                        for (amn, amd), (amf, amc, amcalls) in as_info['methods'].items()
                        if amn.startswith('lambda$') and (amf & 0x1000)
                    }
                    expand_cls(as_cl[1], as_cl[2], asc_static_bin, al, 1)

            if d_unnamed_cls and '/' in bin_name:
                allowed_asc_cls = collections.Counter()
                for utd in d_unnamed_cls:
                    udims = len(utd) - len(utd.lstrip('['))
                    uelem = utd[udims:]
                    ub = bin_name_of.get(uelem, uelem[1:-1])
                    ufn = (f"{'[' * udims}L{ub};" if udims else ub).encode('utf-16-be')
                    allowed_asc_cls[ufn] += 1
                filtered_cc = []
                matched_asc_cls = 0
                for ck, cv, csrc in c_consts:
                    if ck == 'S' and csrc == 'asc_class' and allowed_asc_cls[cv] > 0:
                        allowed_asc_cls[cv] -= 1
                        matched_asc_cls += 1
                        continue
                    filtered_cc.append((ck, cv, csrc))
                if matched_asc_cls:
                    sugar_rules['asc_class_literal'] += matched_asc_cls
                    sugar_rule_methods['asc_class_literal'] += 1
                c_consts = filtered_cc

            stats['total_dex_consts'] += len(d_consts)
            stats['total_javac_consts'] += len(c_consts)

            def norm_c(k, v):
                if k == 'S':
                    return ('S', v)
                if k in ('J', 'D'):
                    return ('W64', v)
                return ('W32', v)

            d_counter = collections.Counter((k, v) for k, v, _ in d_consts)
            c_counter = collections.Counter(norm_c(k, v) for k, v, _ in c_consts)

            key = (cmname, cmdesc)
            if any(k in ('W32', 'W64') for k, v in d_counter) or any(k in ('I', 'J') for k, _, _ in c_consts):
                integer_candidates[key] = (dm, d_scan['integer_arrays'])

            if d_counter == c_counter:
                provisional_matches[key] = 'exact_match_methods'
                stats['exact_match_methods'] += 1
                continue

            m_sugar = collections.Counter()
            common = d_counter & c_counter

            # Keep typed metadata on unmatched items
            rem_d_counts = d_counter - common
            rem_c_counts = c_counter - common

            d_all_set = set(d_counter.keys())
            c_all_set = set(c_counter.keys())

            # Rule 1: const_propagation_or_dup (value exists on BOTH sides, only count differs)
            for kv in list(rem_d_counts.keys()):
                if kv in c_all_set:
                    m_sugar['const_propagation_or_dup'] += rem_d_counts.pop(kv)
            for kv in list(rem_c_counts.keys()):
                if kv in d_all_set:
                    m_sugar['const_propagation_or_dup'] += rem_c_counts.pop(kv)

            # Collect typed details for remaining c_consts & d_consts
            c_rem_typed = []
            temp_rc = collections.Counter(rem_c_counts)
            for k, v, src in c_consts:
                nk = norm_c(k, v)
                if temp_rc[nk] > 0:
                    temp_rc[nk] -= 1
                    c_rem_typed.append((k, v, src))

            d_rem_typed = []
            temp_rd = collections.Counter(rem_d_counts)
            for k, v, src in d_consts:
                if temp_rd[(k, v)] > 0:
                    temp_rd[(k, v)] -= 1
                    d_rem_typed.append((k, v, src))

            # Build method-scoped ConstantValue lookup from sget* (including ancestor field owners)
            inlined_sget = set()
            for so, sfn in d_sgets:
                for anc in ancestors(f'L{so};'):
                    ao = anc[1:-1]
                    for kv in apk_cvals.get((ao, sfn), set()) | cp_cvals.get((ao, sfn), set()):
                        inlined_sget.add(kv)
            if cmname == '<clinit>':
                for _, dk, dv in sv_list:
                    inlined_sget.add((dk, dv))

            def _lookup_sget_cval(s_own: str, s_fn: str):
                for anc in ancestors(f'L{s_own};'):
                    ao = anc[1:-1]
                    cset = apk_cvals.get((ao, s_fn), set()) | cp_cvals.get((ao, s_fn), set())
                    for kv in cset:
                        if kv[0] in ('I', 'F', 'J', 'D'):
                            return kv
                return None

            w32_seeds = {v for k, v in d_all_set if k == 'W32'} | {
                v for k, v in inlined_sget if k in ('I', 'F', 'NULL')
            }
            w64_seeds = {v for k, v in d_all_set if k == 'W64'} | {
                v for k, v in inlined_sget if k in ('J', 'D')
            }
            fold_i32, fold_f32, fold_j64, fold_d64 = _derive_folded_consts(w32_seeds, w64_seeds)
            df_i32, df_f32, df_j64, df_d64 = _eval_dex_folded_consts(dex, dm, _lookup_sget_cval)
            fold_i32 |= df_i32
            fold_f32 |= df_f32
            fold_j64 |= df_j64
            fold_d64 |= df_d64

            # String switch hashCode()s for strings present in DEX or sget ConstantValue
            all_d_strs = {v for k, v in d_all_set if k == 'S'} | {
                v for k, v in inlined_sget if k == 'S'
            }
            str_hashes = {java_string_hashcode(s) for s in all_d_strs}

            has_dispatch = any(
                (co, cn, cd) == ('java/lang/IllegalStateException', '<init>', '()V')
                for co, cn, cd in c_calls_flat
            )
            has_cls_switch = any(src == 'switch' for _, _, src in c_consts)
            has_str_switch = has_cls_switch and any(
                (co, cn, cd) == ('java/lang/String', 'hashCode', '()I')
                for co, cn, cd in c_calls_flat
            )
            is_coroutine_or_enum_switch = (
                cmname == 'invokeSuspend'
                or has_dex_switch
                or any(cn == 'ordinal' and cd == '()I' for _, cn, cd in c_calls_flat)
            )
            enum_switch_max = sum(1 for _, _, src in d_consts if src == 'switch') + sum(
                1 for _, _, src in c_consts if src == 'switch'
            )

            all_c_strs = {v for k, v in c_all_set if k == 'S'}

            # Filter .class-only constants
            c_left = []
            for k, v, src in c_rem_typed:
                if (
                    (k, v) in inlined_sget
                    or (k in ('I', 'F') and ('I', v) in inlined_sget)
                    or (k in ('J', 'D') and ('D' if k == 'D' else 'J', v) in inlined_sget)
                ):
                    m_sugar['sget_or_field_init_inline'] += 1
                elif k in ('NULL', 'I') and v in (0, 1, 0xFFFFFFFF):
                    m_sugar['null_or_bool_or_cmp'] += 1
                elif k == 'J' and v in (0, 1, 0xFFFFFFFFFFFFFFFF):
                    m_sugar['null_or_bool_or_cmp'] += 1
                elif k == 'S' and v == b'' and had_concat:
                    m_sugar['null_or_bool_or_cmp'] += 1
                elif k == 'I' and max_arr_len > 0 and 0 <= v <= max_arr_len:
                    m_sugar['array_init_index'] += 1
                elif k == 'I' and v in fold_i32:
                    m_sugar['javac_const_fold'] += 1
                elif k == 'F' and v in fold_f32:
                    m_sugar['javac_const_fold'] += 1
                elif k == 'J' and v in fold_j64:
                    m_sugar['javac_const_fold'] += 1
                elif k == 'D' and v in fold_d64:
                    m_sugar['javac_const_fold'] += 1
                elif k == 'I' and (
                    (src == 'switch' and (v in str_hashes or has_dispatch))
                    or (has_dispatch and 0 <= v <= 1024)
                    or (has_str_switch and 0 <= v <= len(all_d_strs))
                    or (is_coroutine_or_enum_switch and has_cls_switch and 1 <= v <= max(enum_switch_max, 256))
                ):
                    m_sugar['switch_or_dispatch'] += 1
                elif k == 'S' and all_d_strs and any(ds and ds in v for ds in all_d_strs):
                    if not any(
                        ds not in all_c_strs and not any(ds in cs for cs in all_c_strs)
                        for ds in all_d_strs
                        if ds
                    ):
                        m_sugar['javac_const_fold'] += 1
                    else:
                        c_left.append((k, v, src))
                elif cmname == '<init>' and k in ('I', 'F', 'J', 'D', 'S'):
                    other_init_has = False
                    for om in cdef.methods:
                        if om is not dm and om.name == '<init>' and om._code_off:
                            oscan = scan_dex_method_consts(dex, om, str_cache)
                            if oscan and any(
                                ok == norm_c(k, v)[0] and ov == v for ok, ov, _ in oscan['consts']
                            ):
                                other_init_has = True
                                break
                    if other_init_has:
                        m_sugar['sget_or_field_init_inline'] += 1
                    else:
                        c_left.append((k, v, src))
                else:
                    c_left.append((k, v, src))

            # Filter DEX-only constants (only when c_left has no mutated counterpart!)
            c_i32 = {v for k, v, _ in c_consts if k == 'I'}
            c_f32 = {v for k, v, _ in c_consts if k == 'F'}
            c_j64 = {v for k, v, _ in c_consts if k == 'J'}
            c_d64 = {v for k, v, _ in c_consts if k == 'D'}
            any_folded_present = bool(
                (fold_i32 & c_i32) or (fold_f32 & c_f32) or (fold_j64 & c_j64) or (fold_d64 & c_d64)
            )

            d_left = []
            for k, v, src in d_rem_typed:
                if k == 'W32' and v in (0, 1, 0xFFFFFFFF):
                    m_sugar['null_or_bool_or_cmp'] += 1
                elif k == 'W64' and v in (0, 1, 0xFFFFFFFFFFFFFFFF):
                    m_sugar['null_or_bool_or_cmp'] += 1
                elif k == 'S' and v == b'':
                    m_sugar['null_or_bool_or_cmp'] += 1
                elif k in ('W32', 'W64') and not c_left and any_folded_present:
                    m_sugar['javac_const_fold'] += 1
                elif k == 'W32' and not c_left and (
                    src == 'switch'
                    or src.startswith('lit:')
                    or (is_coroutine_or_enum_switch and 0 <= v <= 512)
                ):
                    m_sugar['switch_or_dispatch'] += 1
                elif k == 'S' and not c_left and any(v in cs for cs in all_c_strs):
                    m_sugar['javac_const_fold'] += 1
                else:
                    d_left.append((k, v, src))

            sugar_rules.update(m_sugar)
            for rk in m_sugar:
                sugar_rule_methods[rk] += 1

            if not c_left and not d_left:
                provisional_matches[key] = 'sugar_equivalent_methods'
                stats['sugar_equivalent_methods'] += 1
                continue

            if c_left:
                integer_candidates.pop(key, None)
                const_shifts.append((bin_name, cmname, cmdesc, d_left, c_left))
            else:
                dead_dex_consts.append((bin_name, cmname, cmdesc, d_left))

        # The set-based rules above cannot prove that a mask, index, call
        # argument or branch still uses the same literal at the same site.
        if integer_candidates:
            reopened = set()
            for (mn, md), left, right in _compare_integer_uses(cinfo['class_path'], dex, integer_candidates):
                previous = provisional_matches.get((mn, md))
                if previous:
                    stats[previous] -= 1
                else:
                    reopened.add((mn, md))
                stats['integer_use_shifts'] += 1
                const_shifts.append((bin_name, mn, md, left, right))
            if reopened:
                dead_dex_consts[initial_dead:] = [
                    entry for entry in dead_dex_consts[initial_dead:] if entry[1:3] not in reopened
                ]

    cp_cvals.close()
    return {
        'stats': stats,
        'sugar_rules': sugar_rules,
        'sugar_rule_methods': sugar_rule_methods,
        'field_const_shifts': field_const_shifts,
        'const_shifts': const_shifts,
        'dead_dex_consts': dead_dex_consts,
    }


def run_const_check(
    target: str,
    classpath: str = None,
    dex_arg: str = 'classes.dex',
    work_dir: Path = None,
    reuse_dir: Path = None,
    reuse_classes_dir: Path = None,
    jobs: int = 4,
):
    compiler = javac()
    own_work = work_dir is None and reuse_classes_dir is None
    work = Path(work_dir or tempfile.mkdtemp(prefix='asc-const-'))
    work.mkdir(parents=True, exist_ok=True)
    try:
        if reuse_classes_dir is not None:
            model = _load_dex_model(target, dex_arg)
            try:
                result = compare_consts(model, Path(reuse_classes_dir), classpath=classpath)
            finally:
                _reset_util_hooks()
            result['clean_files'] = 0
            result['compiled_top_files'] = 0
            return result
        if reuse_dir is not None:
            reuse = Path(reuse_dir)
            src_dir = reuse / 'src'
            files = [
                l.strip()
                for l in (reuse / 'files.txt').read_text(encoding='utf-8').splitlines()
                if l.strip()
            ]
            failing = {
                m.group(1)
                for m in ERROR.finditer((reuse / 'errors.txt').read_text(encoding='utf-8'))
            }
            clean_files = [f for f in files if f not in failing]
        else:
            shutil.rmtree(work / 'src', ignore_errors=True)
            bufs, _ = _read_dex_inputs(target, dex_arg)
            entries = [e for e, _ in bufs]
            files = []
            with ProcessPoolExecutor(max(1, min(len(entries), os.cpu_count() or 1))) as pool:
                for written in pool.map(
                    _decompile_entry, [(target, entry, str(work)) for entry in entries]
                ):
                    files.extend(written)
            base = [
                compiler,
                '-J-Duser.language=en',
                '-proc:none',
                '-nowarn',
                '-encoding',
                'UTF-8',
                '-Xmaxerrs',
                '1000000',
                '-d',
                str(work / 'flow_out'),
            ]
            unparsed = set()
            for start in range(0, len(files), BATCH):
                res = subprocess.run(
                    base
                    + ['--should-stop=ifError=PARSE', '--should-stop=ifNoError=PARSE']
                    + files[start : start + BATCH],
                    capture_output=True,
                    text=True,
                )
                unparsed.update(m.group(1) for m in ERROR.finditer(res.stderr))
            parsed = [p for p in files if p not in unparsed]
            cmd = base + ['-J-Xmx3g', '--should-stop=ifError=FLOW', '-XDdev', '-XDverboseCompilePolicy']
            if classpath:
                cmd += ['-cp', classpath]
            report, gave_up, _ = check_all(cmd, parsed, work, jobs=jobs)
            (work / 'errors.txt').write_text(report, encoding='utf-8')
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
            result = compare_consts(model, out_dir, classpath=classpath)
        finally:
            _reset_util_hooks()

        result['clean_files'] = len(clean_files)
        result['compiled_top_files'] = compiled_top
        return result
    finally:
        if own_work:
            shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('apk', help='APK or DEX file to check')
    parser.add_argument('--classpath', help='jar(s) with Android framework / library classes')
    parser.add_argument(
        '--dex',
        default='classes.dex',
        help="the DEX entry in an APK, or 'all' for multidex APKs",
    )
    parser.add_argument('--top', type=int, default=30, help='max shifts/diffs to display')
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--keep', help='directory to keep generated stubs and .class files in')
    parser.add_argument(
        '--reuse',
        help='existing java_semantic_stats --keep directory (reuses src/, files.txt, errors.txt)',
    )
    parser.add_argument(
        '--reuse-classes',
        help='existing compiled .class directory (skips decompilation and javac)',
    )
    args = parser.parse_args()

    res = run_const_check(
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
        f"clean_files={res['clean_files']} compiled_files={res['compiled_top_files']} "
        f"matched_classes={st['matched_classes']} compared_methods={st['compared_methods']} "
        f"field_consts_checked={st['field_consts_checked']} "
        f"dex_consts={st['total_dex_consts']} javac_consts={st['total_javac_consts']}"
    )
    print(
        f"exact_match={st['exact_match_methods']} "
        f"sugar_equivalent={st['sugar_equivalent_methods']} "
        f"field_const_shifts={len(res['field_const_shifts'])} "
        f"const_shifts={len(res['const_shifts'])} "
        f"dead_dex_const_methods={len(res['dead_dex_consts'])}"
    )
    if res['sugar_rules']:
        srm = res['sugar_rule_methods']
        print('sugar_breakdown (methods / sites):')
        for k, cnt in res['sugar_rules'].most_common():
            print(f'  {k}: {srm[k]} / {cnt}')
    if res['field_const_shifts']:
        print(f"\nfield_const_shifts ({len(res['field_const_shifts'])}):")
        for b, fn, fd, dkv, ckv in res['field_const_shifts'][: args.top]:
            print(f'  {b}.{fn}:{fd}: dex={format_const_item(*dkv)} javac={format_const_item(*ckv)}')
    if res['const_shifts']:
        print(f"\nconst_shifts ({len(res['const_shifts'])}):")
        for b, m, d, dl, cl in res['const_shifts'][: args.top]:
            d_fmt = [format_const_item(k, v) for k, v, _ in dl[:6]]
            c_fmt = [format_const_item(k, v) for k, v, _ in cl[:6]]
            print(f'  {b}.{m}{d}: dex_unmatched={d_fmt} javac_unmatched={c_fmt}')
    if res['dead_dex_consts']:
        print(f"\ndead_dex_const_methods ({len(res['dead_dex_consts'])}):")
        for b, m, d, dl in res['dead_dex_consts'][: args.top]:
            d_fmt = [format_const_item(k, v) for k, v, _ in dl[:6]]
            print(f'  {b}.{m}{d}: dex_only={d_fmt}')


if __name__ == '__main__':
    main()
