#!/usr/bin/env python3
"""Compare javac-emitted invoke* targets against original DEX invoke-* targets.

    python tests/java_invoke_check.py app.apk --classpath android.jar [--dex all]

java_semantic_stats.py stops after javac's FLOW phase. A decompiled file with
zero javac errors can still silently shift semantics: calling a narrower or
wider overload than the bytecode, dropping a side-effecting branch condition,
or moving a throwing cast outside its try block.

This script goes all the way through javac's GENERATE phase for every zero-error
source file:
1. Decompiles the DEX/APK and runs check_all (--should-stop=ifError=FLOW) to
   find all zero-error .java files (or reuses an existing --reuse directory).
2. Emits lightweight JVM .class header stubs from the DEX tables as fallback on
   -classpath behind -Xprefer:source, so clean .java files compile to .class
   bytecode without cascading errors or javac TransTypes crashes from failing
   neighbor files.
3. Parses every compiled .class method's invoke* and invokedynamic instructions
   (expanding LambdaMetafactory lambdas, anonymous inner classes, and AscStatic
   interface initialisers) and compares them method-by-method against the
   original DEX method's invoke-* instructions.
4. Separates expected compiler/decompiler sugar from genuine overload shifts
   and missing/extra calls, printing raw mismatch counts and exact noise
   breakdowns.
"""
import argparse
import collections
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import contextmanager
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

from dadguard.decompiler import util  # noqa: E402
from droidasc.gates.semantic_stats import (  # noqa: E402
    ATTRIBUTED,
    BATCH,
    CRASH,
    DECLARED,
    ERROR,
    check_all,
    javac,
    platform_sources,
    with_platform,
)

_H = struct.Struct('<H').unpack_from
_I = struct.Struct('<I').unpack_from
_b = struct.Struct('<b').unpack_from
_h = struct.Struct('<h').unpack_from
_i = struct.Struct('<i').unpack_from
_DESC_CLASS_RE = re.compile(r'L([^;<]+);')
_TWIN_SUFFIX_RE = re.compile(r'(?:bridge|static|\d+)(?:_(?:bridge|static|\d+))*')
_ANON_DEX_RE = re.compile(r'\$\d+$')
_ANON_BIN_RE = re.compile(r'\$_?\d+$')
_INLINE_CANDIDATE_RE = re.compile(r'(?:^|\$)\d+$|Lambda')
_UNBOX_NUMBER_OWNERS = frozenset({'java/lang/Number', 'java/math/BigInteger', 'java/math/BigDecimal'})
_UNBOX_NUMBER_METHODS = frozenset({
    ('byteValue', '()B'),
    ('shortValue', '()S'),
    ('intValue', '()I'),
    ('longValue', '()J'),
    ('floatValue', '()F'),
    ('doubleValue', '()D'),
})


def _is_inlined_dex_anon_cls(
    internal_name: str,
    top_dex_prefix: str,
    cur_dex,
    cls_records: dict,
    bin_name_of: dict,
    compiled_classes: dict,
    owners: dict,
) -> bool:
    """Return True iff `L<internal_name>;` is an anonymous/synthetic-lambda DEX class
    in the same compilation unit and DEX that was inlined into its enclosing class."""
    if not internal_name.startswith(top_dex_prefix):
        return False
    d_desc = f'L{internal_name};'
    rec = cls_records.get(d_desc)
    if rec is None or bin_name_of.get(d_desc) in compiled_classes:
        return False
    idex, _, _, icflags = rec
    if d_desc in owners:
        return True
    if idex is not cur_dex:
        return False
    return bool(_INLINE_CANDIDATE_RE.search(internal_name) or (icflags & 0x1000))

BOX_TYPES = {
    'java/lang/Boolean': ('Z', 'booleanValue'),
    'java/lang/Byte': ('B', 'byteValue'),
    'java/lang/Short': ('S', 'shortValue'),
    'java/lang/Character': ('C', 'charValue'),
    'java/lang/Integer': ('I', 'intValue'),
    'java/lang/Long': ('J', 'longValue'),
    'java/lang/Float': ('F', 'floatValue'),
    'java/lang/Double': ('D', 'doubleValue'),
}


def split_params(desc: str):
    """Return ((param_descriptors,), return_descriptor) for a method descriptor."""
    params, pos = [], 1
    while desc[pos] != ')':
        start = pos
        while desc[pos] == '[':
            pos += 1
        if desc[pos] == 'L':
            pos = desc.index(';', pos)
        pos += 1
        params.append(desc[start:pos])
    return tuple(params), desc[pos + 1 :]


def _desc_slots(desc: str):
    params, ret = split_params(desc)
    arg_s = sum(2 if p in ('J', 'D') else 1 for p in params)
    ret_s = 0 if ret == 'V' else (2 if ret in ('J', 'D') else 1)
    return arg_s, ret_s


def _forward_target(code, desc, resolve_ref, *, interface=False):
    """Exactly this, the ordered parameter loads, one call and its return."""
    params, ret = split_params(desc)
    loads = bytearray([0x2A])
    slot = 1
    # iload, lload, fload, dload, aload (also the xreturn order).
    kinds = {'J': 1, 'F': 2, 'D': 3, 'L': 4, '[': 4, 'V': 5}
    for param in params:
        kind = kinds.get(param[0], 0)
        if slot <= 3:
            loads.append(0x1A + 4 * kind + slot)
        elif slot <= 255:
            loads.extend((0x15 + kind, slot))
        else:
            return None
        slot += 2 if param in ('J', 'D') else 1
    if slot > 255 or not code.startswith(loads):
        return None
    tail = code[len(loads):]
    # Java 9/10 use invokespecial for private interface methods. Newer
    # compilers can use invokeinterface, with an exact slot count and zero.
    if len(tail) == 6 and interface and tail[0] == 0xB9:
        if tail[3] != slot or tail[4]:
            return None
    elif len(tail) != 4 or tail[0] != 0xB7:
        return None
    if tail[-1] != 0xAC + kinds.get(ret[0], 0):
        return None
    target = resolve_ref(struct.unpack_from('>H', tail, 1)[0])
    return target if target[2] == desc else None


def _shared_defaults(raw_methods, this_cls, resolve_ref):
    """Reattach the private implementation to its unique public default.

    Only the exact entry thunk disappears. Its callee's entire Code attribute,
    including all exceptional paths, is checked under the original DEX name.
    A direct call of the private method bypasses overrides, a call of the
    public default still dispatches virtually.
    """
    private = {
        (this_cls, name, desc): (flags, code, handlers)
        for flags, name, desc, code, handlers in raw_methods
        if flags in (0x02, 0x82) and code and name.startswith('asc_default$')
        and name[len('asc_default$'):].isascii() and name[len('asc_default$'):].isdigit()
    }
    candidates = collections.defaultdict(list)
    if private:
        for index, (flags, name, desc, code, handlers) in enumerate(raw_methods):
            if flags not in (0x01, 0x81) or not code or handlers:
                continue
            ref = _forward_target(code, desc, resolve_ref, interface=True)
            if ref in private and (private[ref][0] & 0x80) == (flags & 0x80):
                candidates[ref].append(index)
    bridges = {}
    for ref, entries in candidates.items():
        if len(entries) != 1:
            continue
        index = entries[0]
        flags, name, desc, _, _ = raw_methods[index]
        _, code, handlers = private[ref]
        raw_methods[index] = (flags, name, desc, code, handlers)
        bridges[ref] = (this_cls, name, desc)
    return bridges


def _super_bridge_targets(raw_methods, this_cls, sup_cls, itfs, resolve_ref):
    """Recognize private, exact forwards of the receiver and every argument.

    A name alone proves nothing. Require the entire body to be aload_0,
    the descriptor's ordered local loads, invokespecial on a direct parent
    with the same descriptor, and the corresponding return. No handlers,
    synchronization, argument conversions, side effects or virtual dispatch.
    """
    bridges = {}
    for flags, name, desc, code, handlers in raw_methods:
        if flags != 0x0002 or not name.startswith('asc_super$') or handlers or not code:
            continue
        if not name[len('asc_super$'):].isdigit():
            continue
        target = _forward_target(code, desc, resolve_ref)
        if target is None:
            continue
        owner, method, _ = target
        if (owner == sup_cls or owner in itfs) and method != '<init>':
            bridges[(this_cls, name, desc)] = target
    return bridges


def _jvm_call(op, ref, bridges):
    # Only the symbolic callee changes. Scan the real caller's operands,
    # execution order and protected regions at the original instruction.
    if bridges and op in (0xB6, 0xB7, 0xB9) and ref in bridges:
        return ('special', *bridges[ref])
    return (('virtual', 'special', 'static', 'interface')[op - 0xB6], *ref)


def _read_uleb(buf: bytes, pos: int):
    res, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7


def _read_sleb(buf: bytes, pos: int):
    res, shift = 0, 0
    while True:
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if shift < 32 and (b & 0x40):
                res |= -(1 << shift)
            return res, pos


def is_boxing(owner: str, name: str, desc: str) -> bool:
    info = BOX_TYPES.get(owner)
    if not info:
        return False
    prim, unbox = info
    return (name == 'valueOf' and desc == f'({prim})L{owner};') or (
        name == unbox and desc == f'(){prim}'
    )


_SB_REF_APPEND_DESCS = frozenset((
    '(Ljava/lang/String;)Ljava/lang/StringBuilder;',
    '(Ljava/lang/Object;)Ljava/lang/StringBuilder;',
    '(Ljava/lang/CharSequence;)Ljava/lang/StringBuilder;',
    '(Ljava/lang/StringBuffer;)Ljava/lang/StringBuilder;',
))
_SB_PRIM_APPEND_CATS = {
    '(Z)Ljava/lang/StringBuilder;': 'Z',
    '(C)Ljava/lang/StringBuilder;': 'C',
    '(I)Ljava/lang/StringBuilder;': 'I',
    '(J)Ljava/lang/StringBuilder;': 'J',
    '(F)Ljava/lang/StringBuilder;': 'F',
    '(D)Ljava/lang/StringBuilder;': 'D',
}
_CONCAT_CAT_TO_SB_DESC = {
    'Z': '(Z)Ljava/lang/StringBuilder;',
    'C': '(C)Ljava/lang/StringBuilder;',
    'I': '(I)Ljava/lang/StringBuilder;',
    'J': '(J)Ljava/lang/StringBuilder;',
    'F': '(F)Ljava/lang/StringBuilder;',
    'D': '(D)Ljava/lang/StringBuilder;',
    'REF': '(@CONCAT_REF;)Ljava/lang/StringBuilder;',
}


def _concat_param_cat(p_desc: str) -> str:
    if p_desc in ('Z', 'C', 'J', 'F', 'D'):
        return p_desc
    if p_desc in ('B', 'S', 'I'):
        return 'I'
    return 'REF'


def _decode_mutf8_units(raw: bytes) -> bytes:
    """Decode MUTF-8 bytes losslessly into big-endian UTF-16 code units (2 bytes/char)."""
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


def _get_dex_raw_u16(dex, sidx: int, cache: dict) -> bytes:
    res = cache.get(sidx)
    if res is not None:
        return res
    str_idx_off = dex.header.strings[0]
    string_off = _I(dex.buf, str_idx_off + sidx * 4)[0]
    utf16_size, pos = _read_uleb(dex.buf, string_off)
    end = pos + utf16_size
    if end >= len(dex.buf) or dex.buf[end] != 0:
        raw_buf = getattr(dex.buf, 'obj', None)
        if hasattr(raw_buf, 'find') and len(raw_buf) == len(dex.buf):
            end = raw_buf.find(b'\x00', pos, len(dex.buf))
        else:
            end = pos
            while end < len(dex.buf) and dex.buf[end] != 0:
                end += 1
    res = _decode_mutf8_units(bytes(dex.buf[pos:end]))
    cache[sidx] = res
    return res


def _cp_item_to_u16(item, cp_u16) -> bytes:
    if item is None:
        return b''
    tag = item[0]
    if tag == 8:
        return cp_u16[item[1]] or b''
    if tag == 'utf8':
        return item[1].encode('utf-16-be', 'surrogatepass')
    if tag == 3 and len(item) >= 3:
        return str(item[2]).encode('utf-16-be')
    if tag == 5 and len(item) >= 3:
        return str(item[2]).encode('utf-16-be')
    if tag == 4 and len(item) >= 3:
        fval = struct.unpack('>f', struct.pack('>i', item[2]))[0]
        return repr(fval).encode('utf-16-be')
    if tag == 6 and len(item) >= 3:
        dval = struct.unpack('>d', struct.pack('>q', item[2]))[0]
        return repr(dval).encode('utf-16-be')
    return b''


def _parse_string_concat_indy(bsm_name: str, dyn_desc: str, b_args: tuple, cp: list, cp_u16: list):
    """Parse StringConcatFactory call site into `(dyn_cats, norm_segments, lit_chunks, dyn_params)`.

    `norm_segments` is the alternating canonical tuple `(lit_0_u16, cat_0, lit_1_u16, ..., lit_m_u16)`.
    """
    params, _ = split_params(dyn_desc)
    dyn_params = tuple(params)
    dyn_cats = tuple(_concat_param_cat(p) for p in dyn_params)
    if bsm_name == 'makeConcat' or not b_args:
        segs = [b'']
        for c in dyn_cats:
            segs.append(c)
            segs.append(b'')
        return dyn_cats, tuple(segs), 0, dyn_params

    r_item = cp[b_args[0]]
    if r_item is not None and r_item[0] == 8:
        recipe_u16 = cp_u16[r_item[1]] or b''
    elif b_args[0] < len(cp_u16) and cp_u16[b_args[0]] is not None:
        recipe_u16 = cp_u16[b_args[0]]
    else:
        recipe_u16 = b''

    segs = []
    cur_lit = bytearray()
    dyn_i = 0
    cst_i = 0
    lit_chunks = 0
    in_lit_chunk = False
    for k in range(0, len(recipe_u16), 2):
        unit = (recipe_u16[k] << 8) | recipe_u16[k + 1]
        if unit == 1:
            if in_lit_chunk:
                lit_chunks += 1
                in_lit_chunk = False
            segs.append(bytes(cur_lit))
            cur_lit.clear()
            cat = dyn_cats[dyn_i] if dyn_i < len(dyn_cats) else 'REF'
            dyn_i += 1
            segs.append(cat)
        elif unit == 2:
            if in_lit_chunk:
                lit_chunks += 1
                in_lit_chunk = False
            c_idx = 1 + cst_i
            cst_i += 1
            if c_idx < len(b_args):
                c_u16 = _cp_item_to_u16(cp[b_args[c_idx]], cp_u16)
                if c_u16:
                    lit_chunks += 1
                    cur_lit.extend(c_u16)
        else:
            in_lit_chunk = True
            cur_lit.extend(recipe_u16[k : k + 2])
    if in_lit_chunk:
        lit_chunks += 1
    segs.append(bytes(cur_lit))
    while dyn_i < len(dyn_cats):
        segs.append(dyn_cats[dyn_i])
        segs.append(b'')
        dyn_i += 1
    return dyn_cats, tuple(segs), lit_chunks, dyn_params


def _format_norm_segments(segs: tuple) -> str:
    parts = []
    for s in segs:
        if isinstance(s, tuple) and len(s) == 2:
            tk, tv = s
            if tk == 'LIT':
                if tv:
                    txt = tv.decode('utf-16-be', 'replace')
                    if len(txt) > 24:
                        txt = txt[:24] + '...'
                    parts.append(repr(txt))
            else:
                parts.append(f'<{tv}>')
        elif isinstance(s, bytes):
            if s:
                txt = s.decode('utf-16-be', 'replace')
                if len(txt) > 24:
                    txt = txt[:24] + '...'
                parts.append(repr(txt))
        else:
            parts.append(f'<{s}>')
    return '+'.join(parts) if parts else '""'


def _indy_matches_dex_tokens(
    dex_toks: tuple,
    norm_segs: tuple,
    indy_params: tuple,
    m_ldc_u16: set,
    has_str_getstatic: bool,
) -> bool:
    """Match an atomic DEX StringBuilder token sequence against a StringConcatFactory recipe.

    Allows a DEX constant string `('LIT', u16)` to match either:
      (a) an exact UTF-16BE slice of the static StringConcatFactory recipe string, or
      (b) a dynamic `String`/`CharSequence` operand (`\x01`) when D8/R8 CSE or loop-hoisting
          kept the constant in a non-final Java local variable (verified by requiring `u16`
          in the compiled method's `ldc` string constants or a `String` `getstatic`).
    """
    indy_toks = []
    for k, seg in enumerate(norm_segs):
        if k % 2 == 0:
            if seg:
                indy_toks.append(('LIT', seg))
        else:
            p_i = (k - 1) // 2
            raw_p = indy_params[p_i] if p_i < len(indy_params) else ''
            indy_toks.append(('DYN', seg, raw_p))
    n_d = len(dex_toks)
    n_j = len(indy_toks)
    memo = {}

    def _dp(i: int, j: int, off: int) -> bool:
        state = (i, j, off)
        cached = memo.get(state)
        if cached is not None:
            return cached
        if i == n_d:
            ans = (j == n_j and off == 0)
            memo[state] = ans
            return ans
        dk, dv = dex_toks[i]
        ans = False
        if dk == 'DYN':
            if off == 0 and j < n_j and indy_toks[j][0] == 'DYN' and indy_toks[j][1] == dv:
                ans = _dp(i + 1, j + 1, 0)
        else:
            if len(dv) == 0:
                if _dp(i + 1, j, off):
                    ans = True
                elif (
                    off == 0
                    and j < n_j
                    and indy_toks[j][0] == 'DYN'
                    and indy_toks[j][2] in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;')
                    and (b'' in m_ldc_u16 or has_str_getstatic)
                    and _dp(i + 1, j + 1, 0)
                ):
                    ans = True
            else:
                if j < n_j and indy_toks[j][0] == 'LIT' and indy_toks[j][1].startswith(dv, off):
                    noff = off + len(dv)
                    if (
                        _dp(i + 1, j + 1, 0)
                        if noff == len(indy_toks[j][1])
                        else _dp(i + 1, j, noff)
                    ):
                        ans = True
                if (
                    not ans
                    and off == 0
                    and j < n_j
                    and indy_toks[j][0] == 'DYN'
                    and indy_toks[j][2] in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;')
                    and (dv in m_ldc_u16 or has_str_getstatic)
                    and _dp(i + 1, j + 1, 0)
                ):
                    ans = True
        memo[state] = ans
        return ans

    return _dp(0, 0, 0)


def is_string_builder(owner: str, name: str) -> bool:
    return owner == 'java/lang/StringBuilder' and name in (
        '<init>',
        'append',
        'toString',
    )


class _ConstantPool:
    """Minimal JVM .class constant pool builder for header stubs."""

    def __init__(self):
        self.items = [None]
        self.index_of = {}

    def utf8(self, text: str) -> int:
        key = ('u', text)
        idx = self.index_of.get(key)
        if idx is None:
            raw = text.encode('utf-8', 'surrogatepass')
            idx = len(self.items)
            self.items.append(b'\x01' + struct.pack('>H', len(raw)) + raw)
            self.index_of[key] = idx
        return idx

    def cls(self, internal_name: str) -> int:
        key = ('c', internal_name)
        idx = self.index_of.get(key)
        if idx is None:
            u_idx = self.utf8(internal_name)
            idx = len(self.items)
            self.items.append(b'\x07' + struct.pack('>H', u_idx))
            self.index_of[key] = idx
        return idx

    def int_zero(self) -> int:
        idx = self.index_of.get(('i', 0))
        if idx is None:
            idx = len(self.items)
            self.items.append(b'\x03\x00\x00\x00\x00')
            self.index_of[('i', 0)] = idx
        return idx

    def float_zero(self) -> int:
        idx = self.index_of.get(('f', 0))
        if idx is None:
            idx = len(self.items)
            self.items.append(b'\x04\x00\x00\x00\x00')
            self.index_of[('f', 0)] = idx
        return idx

    def long_zero(self) -> int:
        idx = self.index_of.get(('j', 0))
        if idx is None:
            idx = len(self.items)
            self.items.append(b'\x05' + b'\x00' * 8)
            self.items.append(b'')
            self.index_of[('j', 0)] = idx
        return idx

    def double_zero(self) -> int:
        idx = self.index_of.get(('d', 0))
        if idx is None:
            idx = len(self.items)
            self.items.append(b'\x06' + b'\x00' * 8)
            self.items.append(b'')
            self.index_of[('d', 0)] = idx
        return idx

    def name_and_type(self, name: str, desc: str) -> int:
        key = ('nt', name, desc)
        idx = self.index_of.get(key)
        if idx is None:
            n_idx = self.utf8(name)
            d_idx = self.utf8(desc)
            idx = len(self.items)
            self.items.append(b'\x0c' + struct.pack('>HH', n_idx, d_idx))
            self.index_of[key] = idx
        return idx

    def methodref(self, cls_name: str, name: str, desc: str) -> int:
        key = ('mr', cls_name, name, desc)
        idx = self.index_of.get(key)
        if idx is None:
            c_idx = self.cls(cls_name)
            nt_idx = self.name_and_type(name, desc)
            idx = len(self.items)
            self.items.append(b'\x0a' + struct.pack('>HH', c_idx, nt_idx))
            self.index_of[key] = idx
        return idx

    def pack(self) -> bytes:
        return struct.pack('>H', len(self.items)) + b''.join(self.items[1:])


def parse_class_header(data: bytes, *, declared_members=None):
    """Read the class header and optionally collect directly declared member type names."""
    if data[:4] != b'\xca\xfe\xba\xbe':
        return None
    pos = 8
    cp_count = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    cp = [None] * cp_count
    cp_u16 = [None] * cp_count
    i = 1
    while i < cp_count:
        tag = data[pos]
        pos += 1
        if tag == 1:
            ln = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            raw = data[pos : pos + ln]
            cp[i] = raw.decode('utf-8', 'replace')
            cp_u16[i] = _decode_mutf8_units(raw)
            pos += ln
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = struct.unpack_from('>H', data, pos)[0]
            pos += 2
        elif tag in (9, 10, 11, 12, 17, 18):
            cp[i] = (tag,) + struct.unpack_from('>HH', data, pos)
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
    cflags, this_idx, sup_idx = struct.unpack_from('>HHH', data, pos)
    pos += 6
    this_cls = cp[cp[this_idx]]
    sup_cls = cp[cp[sup_idx]] if sup_idx else None
    icount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    itfs = [cp[cp[struct.unpack_from('>H', data, pos + 2 * k)[0]]] for k in range(icount)]
    pos += 2 * icount
    fcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    fields = []
    field_cstrs = {}
    for _ in range(fcount):
        fflags, fname_idx, fdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        fn_h, fd_h = cp[fname_idx], cp[fdesc_idx]
        fields.append((fn_h, fd_h, fflags))
        for _ in range(ac):
            an_idx = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            al = struct.unpack_from('>I', data, pos)[0]
            if fd_h == 'Ljava/lang/String;' and cp[an_idx] == 'ConstantValue' and al == 2:
                cv_idx = struct.unpack_from('>H', data, pos + 4)[0]
                u_idx = cp[cv_idx] if cv_idx < len(cp) else None
                if isinstance(u_idx, int) and u_idx < len(cp_u16) and cp_u16[u_idx] is not None:
                    field_cstrs[fn_h] = cp_u16[u_idx]
            pos += 4 + al
    mcount = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    methods = []
    empty_zero_init = False
    has_any_init = False
    for _ in range(mcount):
        mflags, mname_idx, mdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        mn, md = cp[mname_idx], cp[mdesc_idx]
        if mn == '<init>':
            has_any_init = True
        methods.append((mn, md, mflags))
        for _ in range(ac):
            an_idx = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            al = struct.unpack_from('>I', data, pos)[0]
            if mn == '<init>' and md == '()V' and cp[an_idx] == 'Code' and al >= 13:
                clen = struct.unpack_from('>I', data, pos + 8)[0]
                cbytes = data[pos + 12 : pos + 12 + clen]
                if clen == 1 and cbytes == b'\xb1' and this_cls == 'java/lang/Object':
                    empty_zero_init = True
                elif clen == 5 and cbytes[0] == 0x2A and cbytes[1] == 0xB7 and cbytes[4] == 0xB1:
                    mr = cp[struct.unpack_from('>H', cbytes, 2)[0]]
                    if isinstance(mr, tuple) and mr[0] == 10:
                        m_own = cp[cp[mr[1]]]
                        nt = cp[mr[2]]
                        if m_own == sup_cls and isinstance(nt, tuple) and cp[nt[1]] == '<init>' and cp[nt[2]] == '()V':
                            empty_zero_init = True
            pos += 4 + al
    if declared_members is not None:
        # A binary filename with a dollar sign need not name a member.
        attributes = struct.unpack_from('>H', data, pos)[0]
        pos += 2
        for _ in range(attributes):
            name_idx, size = struct.unpack_from('>HI', data, pos)
            pos += 6
            if cp[name_idx] == 'InnerClasses' and size >= 2:
                count = struct.unpack_from('>H', data, pos)[0]
                if size == 2 + 8 * count:
                    for k in range(count):
                        inner, outer, short = struct.unpack_from('>HHH', data, pos + 2 + 8 * k)
                        if outer == this_idx and short and cp[cp[inner]] == this_cls + '$' + cp[short]:
                            declared_members.add(cp[short])
            pos += size
    if not has_any_init and (cflags & 0x0200) == 0:
        empty_zero_init = True
    return this_cls, sup_cls, tuple(itfs), tuple(methods), tuple(fields), cflags, empty_zero_init, field_cstrs


def parse_class_file(data: bytes, only_methods=None):
    """Parse a JVM .class file into class metadata and per-method invoke* sequences."""
    if data[:4] != b'\xca\xfe\xba\xbe':
        return None
    pos = 8
    cp_count = struct.unpack_from('>H', data, pos)[0]
    pos += 2
    cp = [None] * cp_count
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
            cp_u16[i] = _decode_mutf8_units(raw)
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
            val = struct.unpack_from('>i', data, pos)[0]
            pos += 4
            cp[i] = (tag, val == 0, val)
        elif tag in (5, 6):
            val = struct.unpack_from('>q', data, pos)[0]
            pos += 8
            cp[i] = (tag, val == 0, val)
            i += 1
        elif tag == 15:
            rk, ri = struct.unpack_from('>BH', data, pos)
            pos += 3
            cp[i] = (15, rk, ri)
        else:
            raise ValueError(f'Unknown constant-pool tag {tag}')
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
    field_cstrs = {}
    for _ in range(fcount):
        fflags, fname_idx, fdesc_idx, ac = struct.unpack_from('>HHHH', data, pos)
        pos += 8
        fn_c, fd_c = cp[fname_idx][1], cp[fdesc_idx][1]
        decl_fields.append((fn_c, fd_c, fflags))
        for _ in range(ac):
            an_idx = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            al = struct.unpack_from('>I', data, pos)[0]
            if fd_c == 'Ljava/lang/String;' and cp[an_idx][1] == 'ConstantValue' and al == 2:
                cv_idx = struct.unpack_from('>H', data, pos + 4)[0]
                cv_item = cp[cv_idx] if cv_idx < len(cp) else None
                if cv_item is not None and cv_item[0] == 8 and cp_u16[cv_item[1]] is not None:
                    field_cstrs[fn_c] = cp_u16[cv_item[1]]
            pos += 4 + al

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
                excs = []
                for _ in range(elen):
                    sp, ep, hp, ct = struct.unpack_from('>HHHH', data, epos)
                    epos += 8
                    excs.append((sp, ep, hp, ct))
                exc_table = tuple(excs)
            pos += al
        raw_methods.append((mflags, mname, mdesc, code_bytes, exc_table))

    bsms = []
    enclosing_method = None
    anonymous = False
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
        elif cp[aname_idx][1] == 'EnclosingMethod' and al == 4:
            owner_idx, method_idx = struct.unpack_from('>HH', data, pos)
            if method_idx:
                nt = cp[method_idx]
                enclosing_method = (cp[cp[owner_idx][1]][1], cp[nt[1]][1], cp[nt[2]][1])
        elif cp[aname_idx][1] == 'InnerClasses' and al >= 2:
            count = struct.unpack_from('>H', data, pos)[0]
            if al == 2 + 8 * count:
                for k in range(count):
                    inner, _, short = struct.unpack_from('>HHH', data, pos + 2 + k * 8)
                    if inner == this_idx and not short:
                        anonymous = True
        pos += al

    def resolve_ref(ref_idx):
        ref = cp[ref_idx]
        owner = cp[cp[ref[1]][1]][1]
        nt = cp[ref[2]]
        return owner, cp[nt[1]][1], cp[nt[2]][1]

    # For an interface without field assignments the generated <clinit>
    # triggers its holder. Before that call javac may emit self-reads for
    # R8's unassigned initialization markers. Require the exact instructions.
    asc_trigger_fields = None
    asc_done = False
    if cflags & 0x0200 and ('ASC_INITIALISED', 'Z', 0x19) in decl_fields:
        for flags, name, desc, code, handlers in raw_methods:
            if (name, desc) != ('<clinit>', '()V') or flags != 8 or not code or handlers:
                continue
            if (
                len(code) < 7 or code[-7::3] != b'\xb8\xb3\xb1'
                or resolve_ref(struct.unpack_from('>H', code, -6)[0]) != (this_cls + '$AscStatic', 'done', '()Z')
                or resolve_ref(struct.unpack_from('>H', code, -3)[0]) != (this_cls, 'ASC_INITIALISED', 'Z')
            ):
                continue
            markers = set()
            pc_t = 0
            end_t = len(code) - 7
            while pc_t < end_t:
                if (
                    pc_t + 6 <= end_t
                    and code[pc_t : pc_t + 6 : 3] == b'\xb2\xb3'
                    and code[pc_t + 1 : pc_t + 3] == code[pc_t + 4 : pc_t + 6]
                ):
                    owner, field, fd = resolve_ref(struct.unpack_from('>H', code, pc_t + 1)[0])
                    if owner != this_cls or fd != 'I' or (field, fd, 0x19) not in decl_fields or field in markers:
                        break
                    markers.add(field)
                    pc_t += 6
                elif pc_t + 4 <= end_t and code[pc_t : pc_t + 2] == b'\x01\xb3':
                    owner, field, fd = resolve_ref(struct.unpack_from('>H', code, pc_t + 2)[0])
                    if owner != this_cls or not fd.startswith(('L', '[')) or (field, fd, 0x19) not in decl_fields:
                        break
                    pc_t += 4
                else:
                    break
            else:
                asc_trigger_fields = frozenset(markers)
    elif this_cls.endswith('$AscStatic') and cflags & 0x10 and sup_cls == 'java/lang/Object' and not itfs:
        asc_done = any(
            (flags, name, desc, code) == (8, 'done', '()Z', b'\x04\xac') and not handlers
            for flags, name, desc, code, handlers in raw_methods
        )
    bridges = _super_bridge_targets(raw_methods, this_cls, sup_cls, itfs, resolve_ref)
    if cflags & 0x0200 and b'asc_default$' in data:
        bridges.update(_shared_defaults(raw_methods, this_cls, resolve_ref))
    methods = {}
    order_methods = {}
    order_lits = {}
    boolean_runs = {}
    prov_methods = {}
    str_info_methods = {}
    for mflags, mname, mdesc, code_bytes, exc_table in raw_methods:
        if (
            only_methods is not None
            and not (mflags & 0x1000)
            and not mname.startswith(('lambda$', 'access$', '<clinit>', 'asc_values', 'asc_valueOf'))
            and '$' not in this_cls
            and (this_cls, mname) not in only_methods
        ):
            continue
        invokes = []
        ldc_u16_set = set()
        has_str_getstatic = False
        if code_bytes is None:
            methods[(mname, mdesc)] = (mflags, invokes)
            order_methods[(mname, mdesc)] = (mflags, [], {}, frozenset())
            order_lits[(mname, mdesc)] = []
            prov_methods[(mname, mdesc)] = ()
            str_info_methods[(mname, mdesc)] = (frozenset(), False)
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
                call = _jvm_call(op, resolve_ref(idx), bridges)
                invokes.append(call)
                info = ('call', *call)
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
                    elif bsm_owner == 'java/lang/invoke/StringConcatFactory':
                        target = _parse_string_concat_indy(bsm_name, dyn_desc, b_args, cp, cp_u16)
                    inv_item = ('indy', bsm_owner, bsm_name, dyn_desc, dyn_name, target)
                    invokes.append(inv_item)
                    info = inv_item
                npc = pc + 5
            elif op in (0xB2, 0xB3, 0xB4, 0xB5):
                idx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                owner, fname, fdesc = resolve_ref(idx)
                fkind = {0xB2: 'sget', 0xB3: 'sput', 0xB4: 'iget', 0xB5: 'iput'}[op]
                if op == 0xB2 and fdesc in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;'):
                    has_str_getstatic = True
                info = (fkind, owner, fname, fdesc)
                npc = pc + 3
            elif 0x99 <= op <= 0xA6 or op in (0xC6, 0xC7):
                rel = struct.unpack_from('>h', code_bytes, pc + 1)[0]
                npc = pc + 3
                jtargets = (pc + rel,)
                leaders.add(pc + rel)
                if npc < n:
                    leaders.add(npc)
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
                dfl, low, high = struct.unpack_from('>iii', code_bytes, base)
                cnt = high - low + 1
                offs = struct.unpack_from(f'>{cnt}i', code_bytes, base + 12)
                npc = base + 12 + 4 * cnt
                jtargets = tuple({pc + dfl} | {pc + o for o in offs})
                falls = False
                for t in jtargets:
                    leaders.add(t)
                if npc < n:
                    leaders.add(npc)
            elif op == 0xAB:
                pad = (4 - ((pc + 1) % 4)) % 4
                base = pc + 1 + pad
                dfl, npairs = struct.unpack_from('>ii', code_bytes, base)
                offs = [struct.unpack_from('>i', code_bytes, base + 8 + 8 * k + 4)[0] for k in range(npairs)]
                npc = base + 8 + 8 * npairs
                jtargets = tuple({pc + dfl} | {pc + o for o in offs})
                falls = False
                for t in jtargets:
                    leaders.add(t)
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
            elif op in (0x10, 0x12, 0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xBC):
                if op == 0x12:
                    cidx = code_bytes[pc + 1]
                    if cidx < len(cp) and cp[cidx] is not None and cp[cidx][0] == 8:
                        u16 = cp_u16[cp[cidx][1]]
                        if u16 is not None:
                            ldc_u16_set.add(u16)
                npc = pc + 2
            elif op in (0x11, 0x13, 0x14, 0x84, 0xBB, 0xBD, 0xC0, 0xC1):
                if op == 0x13:
                    cidx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                    if cidx < len(cp) and cp[cidx] is not None and cp[cidx][0] == 8:
                        u16 = cp_u16[cp[cidx][1]]
                        if u16 is not None:
                            ldc_u16_set.add(u16)
                npc = pc + 3
            elif op == 0xC5:
                info = ('multi', code_bytes[pc + 3])
                npc = pc + 4
            else:
                npc = pc + 1
            insns.append((pc, npc, op, info, jtargets, falls))
            pc = npc

        sorted_leaders = sorted(l for l in leaders if 0 <= l < n)
        block_of_pc = {}
        b_ranges = []
        for bi, lpc in enumerate(sorted_leaders):
            end_pc = sorted_leaders[bi + 1] if bi + 1 < len(sorted_leaders) else n
            b_ranges.append((lpc, end_pc))
            block_of_pc[lpc] = bi

        def find_block(target_pc):
            if target_pc in block_of_pc:
                return block_of_pc[target_pc]
            for bi_k, (s_pc, e_pc) in enumerate(b_ranges):
                if s_pc <= target_pc < e_pc:
                    return bi_k
            return None

        blocks_events = [[] for _ in b_ranges]
        succs = {bi: set() for bi in range(len(b_ranges))}
        for bi, (s_pc, e_pc) in enumerate(b_ranges):
            for sp, ep, hp, _ in exc_table:
                if s_pc < ep and e_pc > sp:
                    hb = find_block(hp)
                    if hb is not None:
                        succs[bi].add(hb)

        cur_bi = 0
        stk = []
        block_lits = [{} for _ in b_ranges]
        slot0_untouched = not (mflags & 0x0008)
        switch_bis = set()

        def pop_n(cnt):
            for _ in range(cnt):
                if stk:
                    stk.pop()

        for pc, npc, op, info, jtargets, falls in insns:
            if pc in block_of_pc and block_of_pc[pc] != cur_bi:
                cur_bi = block_of_pc[pc]
                stk = []
            if 0x2E <= op <= 0x35:
                block_type = ('I32', 'W64', 'I32', 'W64', 'L', 'B', 'C', 'S')[op - 0x2E]
                blocks_events[cur_bi].append(('aget', block_type))
            elif op == 0xBE:
                blocks_events[cur_bi].append(('length',))
            if op in (0xAA, 0xAB):
                switch_bis.add(cur_bi)
                pop_n(1)
            elif op in (0xBC, 0xBD):
                pop_n(1)
                stk.append('NEW_ARR')
            elif op == 0x59:
                top = stk[-1] if stk else 'O'
                stk.append('DUP_INIT_ARR' if top == 'NEW_ARR' else top)
            elif 0x4F <= op <= 0x56:
                w_av = 2 if op in (0x50, 0x52) else 1
                val_tag = stk[-w_av] if len(stk) >= w_av else 'O'
                idx_tag = stk[-(w_av + 1)] if len(stk) >= w_av + 1 else 'O'
                pop_n(w_av)
                pop_n(1)
                arr_tag = stk.pop() if stk else 'O'
                if arr_tag != 'DUP_INIT_ARR':
                    acat = {
                        0x4F: 'I32', 0x51: 'I32',
                        0x50: 'W64', 0x52: 'W64',
                        0x53: 'L',
                        0x54: 'B',
                        0x55: 'C',
                        0x56: 'S',
                    }[op]
                    blocks_events[cur_bi].append(('aput', acat))
                    il = idx_tag if isinstance(idx_tag, tuple) else None
                    vl = val_tag if isinstance(val_tag, tuple) else None
                    if il is not None or vl is not None:
                        block_lits[cur_bi][len(blocks_events[cur_bi]) - 1] = (il, vl)
            elif info is not None and info[0] == 'call':
                _, kind, c_own, c_nm, desc = info
                a_s, r_s = _desc_slots(desc)
                recv_tag = (
                    stk[-(a_s + 1)]
                    if kind != 'static' and len(stk) >= a_s + 1
                    else 'O'
                )
                call_lits = None
                if a_s > 0 and len(stk) >= a_s:
                    arg_slice = stk[len(stk) - a_s :]
                    p_ds = split_params(desc)[0]
                    lt = []
                    si = 0
                    for pd in p_ds:
                        if si < len(arg_slice) and isinstance(arg_slice[si], tuple):
                            lt.append(arg_slice[si])
                        else:
                            lt.append(None)
                        si += 2 if pd in ('J', 'D') else 1
                    if any(x is not None for x in lt):
                        call_lits = tuple(lt)
                pop_n(a_s + (0 if kind == 'static' else 1))
                stk.extend(['O'] * r_s)
                if (
                    mname == '<init>'
                    and kind == 'special'
                    and c_own == 'java/lang/Object'
                    and c_nm == '<init>'
                    and desc == '()V'
                    and recv_tag == 'THIS'
                ):
                    blocks_events[cur_bi].append(('this_obj_init',))
                else:
                    blocks_events[cur_bi].append(info)
                    if call_lits is not None:
                        block_lits[cur_bi][len(blocks_events[cur_bi]) - 1] = call_lits
            elif info is not None and info[0] == 'indy':
                _, _, _, dyn_desc, _, _ = info
                a_s, r_s = _desc_slots(dyn_desc)
                pop_n(a_s)
                stk.extend(['O'] * r_s)
                blocks_events[cur_bi].append(info)
            elif info is not None and info[0] in ('sget', 'sput', 'iget', 'iput'):
                fk, owner, fname, fdesc = info
                w = 2 if fdesc in ('J', 'D') else 1
                if fk in ('iget', 'sget'):
                    blocks_events[cur_bi].append(('fget', fk, owner, fname, fdesc))
                if fk == 'sget':
                    stk.extend(['O'] * w)
                elif fk == 'iget':
                    pop_n(1)
                    stk.extend(['O'] * w)
                elif fk == 'sput':
                    pop_n(w)
                    blocks_events[cur_bi].append(('fput', 'sput', owner, fname, fdesc))
                else:
                    pop_n(1 + w)
                    blocks_events[cur_bi].append(('fput', 'iput', owner, fname, fdesc))
            elif op == 0x2A:
                stk.append('THIS' if slot0_untouched else 'O')
            elif 0x02 <= op <= 0x08:
                stk.append(('I', op - 3))
            elif op == 0x10:
                stk.append(('I', struct.unpack_from('>b', code_bytes, pc + 1)[0]))
            elif op == 0x11:
                stk.append(('I', struct.unpack_from('>h', code_bytes, pc + 1)[0]))
            elif op in (0x12, 0x13):
                cidx = code_bytes[pc + 1] if op == 0x12 else struct.unpack_from('>H', code_bytes, pc + 1)[0]
                ent = cp[cidx] if cidx < len(cp) else None
                if ent is not None and ent[0] == 3:
                    stk.append(('I', ent[2]))
                elif ent is not None and ent[0] == 8 and cp[ent[1]] is not None:
                    stk.append(('S', cp[ent[1]][1]))
                else:
                    stk.append('O')
            elif op in (0x09, 0x0A):
                stk.extend([('J', op - 9), 'O'])
            elif op == 0x14:
                cidx = struct.unpack_from('>H', code_bytes, pc + 1)[0]
                ent = cp[cidx] if cidx < len(cp) else None
                if ent is not None and ent[0] == 5:
                    stk.extend([('J', ent[2]), 'O'])
                else:
                    stk.extend(['O', 'O'])
            elif op in (0x01, 0x0B, 0x0C, 0x0D, 0x15, 0x17, 0x19) or (0x1A <= op <= 0x1D) or (0x22 <= op <= 0x29) or (0x2B <= op <= 0x2D) or op == 0xBB:
                stk.append('O')
            elif op in (0x0E, 0x0F, 0x16, 0x18) or (0x1E <= op <= 0x21):
                stk.extend(['O', 'O'])
            elif op in (0x2E, 0x30, 0x32, 0x33, 0x34, 0x35):
                pop_n(2)
                stk.append('O')
            elif op in (0x2F, 0x31):
                pop_n(2)
                stk.extend(['O', 'O'])
            elif op in (0x36, 0x38, 0x3A) or (0x3B <= op <= 0x3E) or (0x43 <= op <= 0x4E) or op == 0x57 or op in (0xC2, 0xC3):
                if op in (0x3B, 0x43, 0x4B) or (op in (0x36, 0x38, 0x3A) and code_bytes[pc + 1] == 0):
                    slot0_untouched = False
                pop_n(1)
            elif op in (0x37, 0x39) or (0x3F <= op <= 0x42) or op == 0x58:
                pop_n(2)
            elif op == 0x5A:
                t1 = stk.pop() if stk else 'O'
                t2 = stk.pop() if stk else 'O'
                stk.extend([t1, t2, t1])
            elif op == 0x5B:
                t1 = stk.pop() if stk else 'O'
                t2 = stk.pop() if stk else 'O'
                t3 = stk.pop() if stk else 'O'
                stk.extend([t1, t3, t2, t1])
            elif op == 0x5C:
                t1 = stk[-1] if stk else 'O'
                t2 = stk[-2] if len(stk) >= 2 else 'O'
                stk.extend([t2, t1])
            elif op == 0x5F:
                if len(stk) >= 2:
                    stk[-1], stk[-2] = stk[-2], stk[-1]
            elif op in (0x60, 0x62, 0x64, 0x66, 0x68, 0x6A, 0x6C, 0x6E, 0x70, 0x72, 0x78, 0x7A, 0x7C, 0x7E, 0x80, 0x82, 0x95, 0x96):
                pop_n(2)
                stk.append('O')
            elif op in (0x61, 0x63, 0x65, 0x67, 0x69, 0x6B, 0x6D, 0x6F, 0x71, 0x73, 0x7F, 0x81, 0x83):
                pop_n(4)
                stk.extend(['O', 'O'])
            elif op in (0x79, 0x7B, 0x7D):
                pop_n(3)
                stk.extend(['O', 'O'])
            elif op in (0x85, 0x87, 0x8C, 0x8D):
                pop_n(1)
                stk.extend(['O', 'O'])
            elif op in (0x88, 0x89, 0x8E, 0x90):
                pop_n(2)
                stk.append('O')
            elif op in (0x94, 0x97, 0x98):
                pop_n(4)
                stk.append('O')
            elif op == 0xC5:
                pop_n(info[1])
                stk.append('O')

            if npc >= n or npc in block_of_pc:
                for jt in jtargets:
                    jb = find_block(jt)
                    if jb is not None:
                        succs[cur_bi].add(jb)
                if falls and npc < n:
                    fb = find_block(npc)
                    if fb is not None:
                        succs[cur_bi].add(fb)

        switch_loop_nodes = set()
        if switch_bis and b_ranges:
            rev_succs = {bi: set() for bi in range(len(b_ranges))}
            for bi, nxts in succs.items():
                for nb in nxts:
                    rev_succs[nb].add(bi)
            for sw_b in switch_bis:
                fwd = set()
                fq = list(succs.get(sw_b, ()))
                while fq:
                    x = fq.pop()
                    if x not in fwd:
                        fwd.add(x)
                        fq.extend(succs.get(x, ()))
                if sw_b not in fwd:
                    continue
                bwd = set()
                bq = list(rev_succs.get(sw_b, ()))
                while bq:
                    x = bq.pop()
                    if x not in bwd:
                        bwd.add(x)
                        bq.extend(rev_succs.get(x, ()))
                switch_loop_nodes.update(fwd & bwd)

        methods[(mname, mdesc)] = (mflags, invokes)
        runs = _boolean_runs(code_bytes, b_ranges, succs)
        if runs:
            boolean_runs[(mname, mdesc)] = runs
        order_methods[(mname, mdesc)] = (mflags, blocks_events, succs, frozenset(switch_loop_nodes))
        order_lits[(mname, mdesc)] = block_lits
        prov_methods[(mname, mdesc)] = _compute_jvm_call_provenance(
            mflags, mname, mdesc, code_bytes, exc_table, insns, b_ranges, find_block, cp
        )
        str_info_methods[(mname, mdesc)] = (frozenset(ldc_u16_set), has_str_getstatic)
    return {
        'this': this_cls,
        'super': sup_cls,
        'interfaces': itfs,
        'flags': cflags,
        'fields': tuple(decl_fields),
        'field_cstrs': field_cstrs,
        'methods': methods,
        'order_methods': order_methods,
        'order_lits': order_lits,
        'boolean_runs': boolean_runs,
        'prov_methods': prov_methods,
        'str_info_methods': str_info_methods,
        'anonymous': anonymous,
        'enclosing_method': enclosing_method,
        'asc_trigger_fields': asc_trigger_fields,
        'asc_done': asc_done,
    }


_PROV_FINE_CATS = frozenset({'IFIELD', 'SFIELD', 'CALL_RET', 'ARRAY_ELEM', 'COMPUTED'})
_PROV_NON_COMM_OPS = frozenset({
    'I_SUB', 'L_SUB', 'F_SUB', 'D_SUB', 'L_CMP',
    'I_DIV', 'L_DIV', 'F_DIV', 'D_DIV',
    'I_REM', 'L_REM', 'F_REM', 'D_REM',
    'I_SHL', 'L_SHL', 'I_SHR', 'L_SHR', 'I_USHR', 'L_USHR',
})
_PROV_UNARY_OPS = frozenset({'I_NEG', 'L_NEG', 'F_NEG', 'D_NEG', 'I_NOT', 'L_NOT', 'ARR_LEN', 'INSTANCEOF'})
_PROV_JVM_BIN_INT = {
    0x60: 'I_ADD', 0x64: 'I_SUB', 0x68: 'I_MUL', 0x6C: 'I_DIV', 0x70: 'I_REM',
    0x78: 'I_SHL', 0x7A: 'I_SHR', 0x7C: 'I_USHR',
    0x7E: 'I_AND', 0x80: 'I_OR', 0x82: 'I_XOR',
    0x62: 'F_ADD', 0x66: 'F_SUB', 0x6A: 'F_MUL', 0x6E: 'F_DIV', 0x72: 'F_REM',
}
_PROV_JVM_BIN_WIDE = {
    0x61: 'L_ADD', 0x65: 'L_SUB', 0x69: 'L_MUL', 0x6D: 'L_DIV', 0x71: 'L_REM',
    0x7F: 'L_AND', 0x81: 'L_OR', 0x83: 'L_XOR',
    0x63: 'D_ADD', 0x67: 'D_SUB', 0x6B: 'D_MUL', 0x6F: 'D_DIV', 0x73: 'D_REM',
}
_PROV_JVM_SHIFT_WIDE = {0x79: 'L_SHL', 0x7B: 'L_SHR', 0x7D: 'L_USHR'}
_PROV_JVM_UNARY = {0x74: 'I_NEG', 0x75: 'L_NEG', 0x76: 'F_NEG', 0x77: 'D_NEG', 0xBE: 'ARR_LEN', 0xC1: 'INSTANCEOF'}
_PROV_DEX_BIN_TABLE = (
    'I_ADD', 'I_SUB', 'I_MUL', 'I_DIV', 'I_REM', 'I_AND', 'I_OR', 'I_XOR', 'I_SHL', 'I_SHR', 'I_USHR',
    'L_ADD', 'L_SUB', 'L_MUL', 'L_DIV', 'L_REM', 'L_AND', 'L_OR', 'L_XOR', 'L_SHL', 'L_SHR', 'L_USHR',
    'F_ADD', 'F_SUB', 'F_MUL', 'F_DIV', 'F_REM',
    'D_ADD', 'D_SUB', 'D_MUL', 'D_DIV', 'D_REM',
)
_PROV_DEX_LIT16 = {
    0xD0: 'I_ADD', 0xD1: 'I_RSUB', 0xD2: 'I_MUL', 0xD3: 'I_DIV',
    0xD4: 'I_REM', 0xD5: 'I_AND', 0xD6: 'I_OR', 0xD7: 'I_XOR',
}
_PROV_DEX_LIT8 = {
    0xD8: 'I_ADD', 0xD9: 'I_RSUB', 0xDA: 'I_MUL', 0xDB: 'I_DIV',
    0xDC: 'I_REM', 0xDD: 'I_AND', 0xDE: 'I_OR', 0xDF: 'I_XOR',
    0xE0: 'I_SHL', 0xE1: 'I_SHR', 0xE2: 'I_USHR',
}


def _atom_cat(a):
    if isinstance(a, tuple) and a:
        if a[0] in _PROV_FINE_CATS:
            return a[0]
        if a[0] in ('COMPUTED_CONST', 'COMPUTED_CEX'):
            return 'COMPUTED'
    return a


def _prov_has_cat(pset, cat: str) -> bool:
    return bool(pset) and any(_atom_cat(a) == cat for a in pset)


def _widen_prov_set(u):
    if len(u) <= 4 and not (u & _PROV_FINE_CATS):
        return u
    by_cat = collections.defaultdict(list)
    keep = set()
    for a in u:
        if isinstance(a, tuple) and a and a[0] in _PROV_FINE_CATS:
            by_cat[a[0]].append(a)
        else:
            keep.add(a)
    for cat, items in by_cat.items():
        if cat in keep or len(items) > 4:
            keep.add(cat)
        else:
            keep.update(items)
    if len(keep) > 16:
        keep = {_atom_cat(a) for a in keep}
    return None if len(keep) > 64 else frozenset(keep)


_CONST_SUBHEAD_CATS = frozenset({'CONST', 'NULL_ZERO', 'SFIELD', 'CONST_EXPR'})


def _is_const_head_tuple(h: tuple) -> bool:
    return bool(h) and all(
        (isinstance(x, tuple) and x and x[0] in ('COMPUTED_CONST', 'COMPUTED_CEX'))
        or _atom_cat(x) in _CONST_SUBHEAD_CATS
        for x in h
    )


def _prov_head(pset, *, keep_compare=True) -> tuple:
    """Summarize an operand, retaining at most one signed comparison."""
    if not pset:
        return ()
    has_cex = 'CONST_EXPR' in pset
    out = set()
    for a in pset:
        if a in ('CONST_PHI', 'CONST_EXPR', '_ONE', '_BIT01', '_BOOL_MAT'):
            continue
        if isinstance(a, tuple) and a:
            k = a[0]
            if k == 'COMPUTED':
                if keep_compare and len(a) == 4 and a[1] == 'L_CMP':
                    out.add(a)
                elif (
                    len(a) == 4
                    and _is_const_head_tuple(a[2])
                    and (a[1] in _PROV_UNARY_OPS or _is_const_head_tuple(a[3]))
                ):
                    out.add(('COMPUTED_CEX' if has_cex else 'COMPUTED_CONST', a[1]))
                else:
                    out.add(('COMPUTED', a[1]) if len(a) >= 2 else 'COMPUTED')
            elif k in ('COMPUTED_CONST', 'COMPUTED_CEX'):
                out.add(a)
            elif k == 'ARRAY_ELEM':
                out.add('ARRAY_ELEM')
            elif k == 'CALL_RET' and len(a) == 6:
                out.add(('CALL_RET', a[1], a[2], a[3], a[4], None))
            else:
                out.add(a)
        else:
            out.add(a)
    if not out or len(out) > 6:
        return ()
    return tuple(sorted(out, key=repr))


def _long_compare_result(left, right):
    # DEX cmp-long returns -1, 0 or 1, as does Long.compare on the JVM.
    # Retain the ordered operands even inside e.g. 14 - compare(a, b).
    # Cut off further comparisons here so a loop cannot grow an atom forever.
    lhs = _prov_head(left, keep_compare=False)
    rhs = _prov_head(right, keep_compare=False)
    return frozenset({('COMPUTED', 'L_CMP', lhs, rhs)})


def _make_computed_atom(
    op_nm: str,
    lp,
    rp=None,
    l_zero: bool = False,
    r_zero: bool = False,
    l_neg1: bool = False,
    r_neg1: bool = False,
    l_neg: bool = False,
    r_neg: bool = False,
):
    if op_nm in _PROV_UNARY_OPS:
        return ('COMPUTED', op_nm, _prov_head(lp), ())
    if op_nm == 'I_RSUB':
        op_nm, lp, rp = 'I_SUB', rp, lp
        l_zero, r_zero = r_zero, l_zero
        l_neg1, r_neg1 = r_neg1, l_neg1
        l_neg, r_neg = r_neg, l_neg
    if op_nm in ('I_SUB', 'L_SUB') and l_zero:
        neg_op = 'I_NEG' if op_nm == 'I_SUB' else 'L_NEG'
        return ('COMPUTED', neg_op, _prov_head(rp), ())
    if op_nm in ('I_XOR', 'L_XOR'):
        not_op = 'I_NOT' if op_nm == 'I_XOR' else 'L_NOT'
        if r_neg1:
            return ('COMPUTED', not_op, _prov_head(lp), ())
        if l_neg1:
            return ('COMPUTED', not_op, _prov_head(rp), ())
    if op_nm in ('I_ADD', 'L_ADD'):
        sub_op = 'I_SUB' if op_nm == 'I_ADD' else 'L_SUB'
        if r_neg:
            return ('COMPUTED', sub_op, _prov_head(lp), ('CONST',))
        if l_neg:
            return ('COMPUTED', sub_op, _prov_head(rp), ('CONST',))
    lh = _prov_head(lp)
    rh = _prov_head(rp)
    if op_nm in _PROV_NON_COMM_OPS:
        return ('COMPUTED', op_nm, lh, rh)
    if repr(rh) < repr(lh):
        lh, rh = rh, lh
    return ('COMPUTED', op_nm, lh, rh)


def _is_cexpr_prov(pset) -> bool:
    if not pset:
        return False
    for a in pset:
        c = _atom_cat(a)
        if c not in ('CONST', 'NULL_ZERO', 'SFIELD', 'IFIELD', 'CONST_EXPR', '_ONE', '_BIT01'):
            return False
    return True


def _next_call_ord(cur_ords: dict, key):
    prev = cur_ords.get(key, 0)
    if prev is None:
        return None
    cur_ords[key] = prev + 1
    return min(prev, 4)


_MISSING = object()


def _merge_call_ords(old_ords, new_ords: dict):
    if old_ords is None:
        return dict(new_ords), True
    if old_ords == new_ords:
        return old_ords, False
    changed = False
    merged = None
    for k, nv in new_ords.items():
        ov = old_ords.get(k, _MISSING)
        if ov is _MISSING:
            mv = 0 if nv == 0 else None
            if merged is None:
                merged = dict(old_ords)
            merged[k] = mv
            changed = True
        elif ov != nv:
            if ov is not None:
                if merged is None:
                    merged = dict(old_ords)
                merged[k] = None
                changed = True
    for k, ov in old_ords.items():
        if k not in new_ords and ov != 0 and ov is not None:
            if merged is None:
                merged = dict(old_ords)
            merged[k] = None
            changed = True
    return (merged if merged is not None else old_ords), changed


def _fmt_prov_atom(a) -> str:
    if isinstance(a, tuple) and a:
        k = a[0]
        if k == 'PARAM' and len(a) == 2:
            return f'PARAM#{a[1]}'
        if k in ('IFIELD', 'SFIELD') and len(a) >= 3:
            return f'{k}({a[1]}->{a[2]})'
        if k == 'CALL_RET' and len(a) == 5:
            ord_s = f'#{a[4]}' if a[4] is not None else ''
            return f'CALL_RET({a[2]}/{a[3]}{ord_s})'
        if k == 'ARRAY_ELEM' and len(a) == 3:
            return f'ARRAY_ELEM({_fmt_head(a[1])}[{_fmt_head(a[2])}])'
        if k in ('COMPUTED', 'COMPUTED_CONST', 'COMPUTED_CEX'):
            if len(a) == 2:
                tag_c = 'COMPUTED' if k == 'COMPUTED' else 'COMPUTED_CONST'
                return f'{tag_c}({a[1]})'
            if len(a) == 4:
                return f'COMPUTED({a[1]},{_fmt_head(a[2])},{_fmt_head(a[3])})'
    return str(a)


def _fmt_head(h) -> str:
    if not h:
        return '*'
    return '|'.join(_fmt_prov_atom(x) for x in h)


def _depth1_atom_match(ad, ac, is_inner_ctor: bool = False, has_sb: bool = False) -> bool:
    if ad == ac:
        return True
    cd = _atom_cat(ad)
    cc = _atom_cat(ac)
    if ad in _PROV_FINE_CATS and cc == ad:
        return True
    if ac in _PROV_FINE_CATS and cd == ac:
        return True
    if ad in ('CONST_EXPR', 'CONST', 'NULL_ZERO') and ac in ('CONST_EXPR', 'CONST', 'NULL_ZERO'):
        return True
    if isinstance(ad, tuple) and ad and ad[0] == 'COMPUTED_CEX' and ac in ('CONST', 'NULL_ZERO'):
        return True
    if cd == 'SFIELD' and ac in ('CONST', 'NULL_ZERO', 'COMPUTED'):
        return True
    if is_inner_ctor and (
        (ad == ('PARAM', 0) and cc == 'IFIELD') or (ac == ('PARAM', 0) and cd == 'IFIELD')
    ):
        return True
    if has_sb and cd == 'CALL_RET' and ac == 'CONST':
        return True
    if isinstance(ad, tuple) and isinstance(ac, tuple) and cd == cc:
        if cd in ('IFIELD', 'SFIELD') and len(ad) == 3 and len(ac) == 3:
            return ad[1] == ac[1] and ad[2] == ac[2]
        if cd == 'CALL_RET' and len(ad) == 5 and len(ac) == 5:
            if has_sb and ad[2] in ('toString', 'concat', 'valueOf') and ac[2] in ('toString', 'concat', 'valueOf'):
                return True
            return ad[1] == ac[1] and ad[2] == ac[2] and ad[3] == ac[3] and (
                ad[4] is None or ac[4] is None or ad[4] == ac[4]
            )
        if cd == 'COMPUTED':
            op_d = ad[1] if len(ad) >= 2 else None
            op_c = ac[1] if len(ac) >= 2 else None
            if op_d == op_c == 'L_CMP' and len(ad) == len(ac) == 4:
                return _atoms_match_norm(ad, ac, is_inner_ctor=is_inner_ctor, has_sb=has_sb)
            return op_d == op_c and (ad[0] == 'COMPUTED') == (ac[0] == 'COMPUTED')
    return False


def _heads_match(hd: tuple, hc: tuple, is_inner_ctor: bool = False, has_sb: bool = False) -> bool:
    if not hd or not hc:
        return True
    if 'NULL_ZERO' in hd and 'CONST' in hd and any(
        _atom_cat(x) in _PROV_FINE_CATS or (isinstance(x, tuple) and x[0] == 'PARAM') for x in hc
    ):
        return True
    if 'NULL_ZERO' in hc and 'CONST' in hc and any(
        _atom_cat(x) in _PROV_FINE_CATS or (isinstance(x, tuple) and x[0] == 'PARAM') for x in hd
    ):
        return True
    return any(_depth1_atom_match(ad, ac, is_inner_ctor=is_inner_ctor, has_sb=has_sb) for ad in hd for ac in hc)


def _atoms_match_norm(ad, ac, is_inner_ctor: bool = False, has_sb: bool = False) -> bool:
    if ad == ac:
        return True
    cd = _atom_cat(ad)
    cc = _atom_cat(ac)
    if ad in _PROV_FINE_CATS and cc == ad:
        return True
    if ac in _PROV_FINE_CATS and cd == ac:
        return True
    if is_inner_ctor and (
        (ad == ('PARAM', 0) and cc == 'IFIELD') or (ac == ('PARAM', 0) and cd == 'IFIELD')
    ):
        return True
    if not (isinstance(ad, tuple) and isinstance(ac, tuple) and cd == cc):
        return False
    if cd in ('IFIELD', 'SFIELD') and len(ad) == 3 and len(ac) == 3:
        return ad[1] == ac[1] and ad[2] == ac[2]
    if cd == 'CALL_RET' and len(ad) == 5 and len(ac) == 5:
        if has_sb and ad[2] in ('toString', 'concat', 'valueOf') and ac[2] in ('toString', 'concat', 'valueOf'):
            return True
        return ad[1] == ac[1] and ad[2] == ac[2] and ad[3] == ac[3] and (
            ad[4] is None or ac[4] is None or ad[4] == ac[4]
        )
    if cd == 'ARRAY_ELEM' and len(ad) == 3 and len(ac) == 3:
        return _heads_match(ad[1], ac[1], is_inner_ctor=is_inner_ctor, has_sb=has_sb) and _heads_match(
            ad[2], ac[2], is_inner_ctor=is_inner_ctor, has_sb=has_sb
        )
    if cd == 'COMPUTED':
        if len(ad) == 2 or len(ac) == 2:
            return ad[1] == ac[1]
        if len(ad) == 4 and len(ac) == 4:
            if ad[1] != ac[1]:
                return False
            opn = ad[1]
            if opn in _PROV_UNARY_OPS:
                return _heads_match(ad[2], ac[2], is_inner_ctor=is_inner_ctor, has_sb=has_sb)
            if opn == 'L_CMP':
                for hd, hc in zip(ad[2:], ac[2:]):
                    if {hd, hc} == {('NULL_ZERO',), ('CONST',)}:
                        return False
            if opn in _PROV_NON_COMM_OPS:
                return _heads_match(ad[2], ac[2], is_inner_ctor=is_inner_ctor, has_sb=has_sb) and _heads_match(
                    ad[3], ac[3], is_inner_ctor=is_inner_ctor, has_sb=has_sb
                )
            return (
                _heads_match(ad[2], ac[2], is_inner_ctor=is_inner_ctor, has_sb=has_sb)
                and _heads_match(ad[3], ac[3], is_inner_ctor=is_inner_ctor, has_sb=has_sb)
            ) or (
                _heads_match(ad[2], ac[3], is_inner_ctor=is_inner_ctor, has_sb=has_sb)
                and _heads_match(ad[3], ac[2], is_inner_ctor=is_inner_ctor, has_sb=has_sb)
            )
    return False


_BIT_CONST_ATOMS = frozenset({'NULL_ZERO', 'CONST', '_ONE', '_BIT01'})
_PROV_CONST_ONLY_RAW = frozenset({'CONST', 'NULL_ZERO', 'CONST_EXPR', '_ONE', '_BIT01', '_BOOL_MAT'})


def _prov_join(a, b):
    if a is None or b is None:
        return None
    if a == b:
        return a
    a_has_non1 = 'CONST' in a and '_ONE' not in a and '_BIT01' not in a
    b_has_non1 = 'CONST' in b and '_ONE' not in b and '_BIT01' not in b
    u = (a | b) - {'_ONE', '_BIT01'}
    if (
        a <= _BIT_CONST_ATOMS
        and b <= _BIT_CONST_ATOMS
        and not a_has_non1
        and not b_has_non1
        and 'NULL_ZERO' in u
        and 'CONST' in u
    ):
        return frozenset({'NULL_ZERO', 'CONST', '_BIT01'})
    return _widen_prov_set(u)


def _prov_union(items):
    acc = frozenset()
    for it in items:
        if it is None:
            return None
        acc = _widen_prov_set(acc | it)
        if acc is None:
            return None
    return acc


def _compute_jvm_call_provenance(
    mflags, mname, mdesc, code_bytes, exc_table, insns, b_ranges, find_block, cp
):
    """Intramethod reaching-definitions call receiver & argument provenance on JVM bytecode."""
    if not b_ranges or not insns:
        return ()
    n = len(code_bytes)
    params, _ = split_params(mdesc)
    loc0 = {}
    slot = 0
    if not (mflags & 0x0008):
        loc0[0] = frozenset({'THIS'})
        slot = 1
    for pi, pdesc in enumerate(params):
        loc0[slot] = frozenset({('PARAM', pi)})
        slot += 2 if pdesc in ('J', 'D') else 1

    block_insns = [[] for _ in b_ranges]
    bi_cur = 0
    for item in insns:
        pc_i = item[0]
        while bi_cur + 1 < len(b_ranges) and pc_i >= b_ranges[bi_cur + 1][0]:
            bi_cur += 1
        block_insns[bi_cur].append(item)

    in_states = {0: (loc0, ())}
    in_ords = {0: {}}
    work = collections.deque([0])
    in_work = {0}
    call_sites_at_pc = {}

    def merge_into(target_bi, new_loc, new_stk, new_ords):
        if target_bi is None:
            return
        prev = in_states.get(target_bi)
        m_ords, ord_chg = _merge_call_ords(in_ords.get(target_bi), new_ords)
        if ord_chg:
            in_ords[target_bi] = m_ords
        if prev is None:
            in_states[target_bi] = (dict(new_loc), tuple(new_stk))
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)
            return
        old_loc, old_stk = prev
        changed = ord_chg
        merged_loc = None
        if old_loc != new_loc:
            for k, na in new_loc.items():
                oa = old_loc.get(k, _MISSING)
                if oa == na:
                    continue
                if oa is _MISSING:
                    mj = _prov_join(frozenset(), na)
                    if merged_loc is None:
                        merged_loc = dict(old_loc)
                    merged_loc[k] = mj
                    changed = True
                else:
                    mj = _prov_join(oa, na)
                    if mj != oa:
                        if merged_loc is None:
                            merged_loc = dict(old_loc)
                        merged_loc[k] = mj
                        changed = True
            for k, oa in old_loc.items():
                if k not in new_loc:
                    mj = _prov_join(oa, frozenset())
                    if mj != oa:
                        if merged_loc is None:
                            merged_loc = dict(old_loc)
                        merged_loc[k] = mj
                        changed = True
        if merged_loc is None:
            merged_loc = old_loc
        if len(old_stk) == len(new_stk):
            if old_stk == new_stk:
                merged_stk = old_stk
            else:
                merged_stk = tuple(a if a is b else _prov_join(a, b) for a, b in zip(old_stk, new_stk))
                if merged_stk != old_stk:
                    changed = True
        else:
            max_l = max(len(old_stk), len(new_stk))
            merged_stk = tuple([None] * max_l)
            if merged_stk != old_stk:
                changed = True
        if changed:
            in_states[target_bi] = (merged_loc, merged_stk)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    # Detect javac boolean value materialization diamonds (stack ternary/!z & local flag stores):
    n_jblks = len(block_insns)
    norm_preds = {bi: set() for bi in range(n_jblks)}
    norm_succs_j = {bi: set() for bi in range(n_jblks)}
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
        _, last_npc_k, last_op_k, _, last_jts_k, last_falls_k = bins_k[-1]
        for jt_k in last_jts_k:
            tb_k = find_block(jt_k)
            if tb_k is not None:
                norm_succs_j[bi_k].add(tb_k)
                norm_preds[tb_k].add(bi_k)
        if last_falls_k and last_npc_k < n:
            fb_k = find_block(last_npc_k)
            if fb_k is not None:
                norm_succs_j[bi_k].add(fb_k)
                norm_preds[fb_k].add(bi_k)
        blk_ends_cond[bi_k] = (0x99 <= last_op_k <= 0xA6) or (last_op_k in (0xC6, 0xC7))
        if bi_k != 0 and bins_k[0][2] in (0x03, 0x04) and len(norm_succs_j[bi_k]) == 1:
            c_val = bins_k[0][2] - 0x03
            sole_j = next(iter(norm_succs_j[bi_k]))
            if len(bins_k) == 1:
                bool_const_sole_succ[bi_k] = (c_val, sole_j, None)
            elif len(bins_k) == 2 and last_op_k in (0xA7, 0xC8):
                bool_const_sole_succ[bi_k] = (c_val, sole_j, None)
            elif len(bins_k) == 2 and _istore_slot_of(bins_k[1]) is not None:
                bool_const_sole_succ[bi_k] = (c_val, sole_j, _istore_slot_of(bins_k[1]))
            elif len(bins_k) == 3 and _istore_slot_of(bins_k[1]) is not None and last_op_k in (0xA7, 0xC8):
                bool_const_sole_succ[bi_k] = (c_val, sole_j, _istore_slot_of(bins_k[1]))

    def _collect_cond_chain(seed_preds, terminal_set):
        cset = set(seed_preds)
        allowed = set(cset) | set(terminal_set)
        for _ in range(6):
            added = False
            for cb in list(cset):
                for pq in norm_preds[cb]:
                    if pq not in cset and blk_ends_cond.get(pq, False):
                        if norm_succs_j[pq] and norm_succs_j[pq] <= allowed:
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
        if len(arms[0]) == 1 and len(arms[1]) == 1:
            b0, b1 = arms[0][0], arms[1][0]
            fc = _collect_cond_chain(norm_preds[b0] | norm_preds[b1], {b0, b1})
            bool_arm_conds[b0] = fc
            bool_arm_conds[b1] = fc
            for cb in fc:
                cond_feeds_arms[cb].add(b0)
                cond_feeds_arms[cb].add(b1)
        elif slot_k is not None and (len(arms[0]) + len(arms[1]) == 1):
            # 1-arm guarded boolean flag store: `boolean v = false; if (cond) v = true;`
            b_arm = (arms[0] or arms[1])[0]
            if all(j_bi in norm_succs_j[p] or norm_succs_j[p] <= (norm_preds[b_arm] | {b_arm, j_bi}) for p in norm_preds[b_arm]):
                fc = _collect_cond_chain(norm_preds[b_arm], {b_arm, j_bi})
                bool_arm_conds[b_arm] = fc
                for cb in fc:
                    cond_feeds_arms[cb].add(b_arm)

    cond_prov_of_blk = {}

    while work:
        bi = work.popleft()
        in_work.discard(bi)
        in_loc, in_stk = in_states[bi]
        cur_loc = dict(in_loc)
        cur_ords = dict(in_ords.get(bi, ()))
        stk = list(in_stk)
        # An iconst_0 may remain below the arguments to another call.
        # Track its slot only while the literal stays on this block's stack.
        zero_slots = set()

        def pop1():
            if zero_slots:
                zero_slots.discard(len(stk) - 1)
            return stk.pop() if stk else None

        def pop2_wide():
            a = pop1()
            b = pop1()
            return a if a is not None else b

        b_ins = block_insns[bi]
        last_cmp_prov = None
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
            if exc_table and not no_throw:
                for sp, ep, hp, ct in exc_table:
                    if sp <= pc < ep:
                        merge_into(find_block(hp), cur_loc, (frozenset({'CAUGHT_EXC'}),), cur_ords)
                        ct_cls = cp[cp[ct][1]][1] if ct and cp[ct] else None
                        if ct == 0 or ct_cls == 'java/lang/Throwable':
                            break

            if op == 0x00 or op in (0xA7, 0xC8, 0xB1, 0xC0):
                pass
            elif op in (0xA8, 0xC9):
                stk.append(frozenset({'CONST'}))
            elif op == 0x01 or op in (0x03, 0x0B):
                if op == 0x03 and idx_in_b == 0 and bi in bool_arm_conds:
                    u_cp = frozenset().union(*(cond_prov_of_blk.get(cb, frozenset()) for cb in bool_arm_conds[bi]))
                    non_lit = u_cp - frozenset({'NULL_ZERO', 'CONST', '_ONE', '_BIT01', '_BOOL_MAT'})
                    stk.append(_widen_prov_set(frozenset(non_lit or u_cp or {'NULL_ZERO'}) | {'_BOOL_MAT'}))
                else:
                    if op == 0x03:
                        zero_slots.add(len(stk))
                    stk.append(frozenset({'NULL_ZERO'}))
            elif op in (0x09, 0x0E):
                z = frozenset({'NULL_ZERO'})
                stk.extend((z, z))
            elif op in (0x02, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0C, 0x0D):
                if op == 0x04 and idx_in_b == 0 and bi in bool_arm_conds:
                    u_cp = frozenset().union(*(cond_prov_of_blk.get(cb, frozenset()) for cb in bool_arm_conds[bi]))
                    non_lit = u_cp - frozenset({'NULL_ZERO', 'CONST', '_ONE', '_BIT01', '_BOOL_MAT'})
                    stk.append(_widen_prov_set(frozenset(non_lit or u_cp or {'CONST'}) | {'_BOOL_MAT'}))
                elif op == 0x04:
                    stk.append(frozenset({'CONST', '_ONE'}))
                else:
                    stk.append(frozenset({'CONST'}))
            elif op in (0x0A, 0x0F):
                c = frozenset({'CONST'})
                stk.extend((c, c))
            elif op == 0x10:
                v = _b(code_bytes, pc + 1)[0]
                stk.append(frozenset({'CONST', '_ONE'}) if v == 1 else frozenset({'NULL_ZERO' if v == 0 else 'CONST'}))
            elif op == 0x11:
                v = struct.unpack_from('>h', code_bytes, pc + 1)[0]
                stk.append(frozenset({'CONST', '_ONE'}) if v == 1 else frozenset({'NULL_ZERO' if v == 0 else 'CONST'}))
            elif op == 0x12:
                ci = cp[code_bytes[pc + 1]]
                is_z = bool(ci and ci[0] in (3, 4) and len(ci) > 1 and ci[1])
                is_1 = bool(ci and ci[0] == 3 and len(ci) > 2 and ci[2] == 1)
                stk.append(frozenset({'CONST', '_ONE'}) if is_1 else frozenset({'NULL_ZERO' if is_z else 'CONST'}))
            elif op == 0x13:
                ci = cp[struct.unpack_from('>H', code_bytes, pc + 1)[0]]
                is_z = bool(ci and ci[0] in (3, 4) and len(ci) > 1 and ci[1])
                is_1 = bool(ci and ci[0] == 3 and len(ci) > 2 and ci[2] == 1)
                stk.append(frozenset({'CONST', '_ONE'}) if is_1 else frozenset({'NULL_ZERO' if is_z else 'CONST'}))
            elif op == 0x14:
                ci = cp[struct.unpack_from('>H', code_bytes, pc + 1)[0]]
                is_z = bool(ci and ci[0] in (5, 6) and len(ci) > 1 and ci[1])
                a = frozenset({'NULL_ZERO' if is_z else 'CONST'})
                stk.extend((a, a))
            elif op in (0x15, 0x17, 0x19):
                stk.append(cur_loc.get(code_bytes[pc + 1]))
            elif op in (0x16, 0x18):
                p = cur_loc.get(code_bytes[pc + 1])
                stk.extend((p, p))
            elif 0x1A <= op <= 0x1D:
                stk.append(cur_loc.get(op - 0x1A))
            elif 0x1E <= op <= 0x21:
                p = cur_loc.get(op - 0x1E)
                stk.extend((p, p))
            elif 0x22 <= op <= 0x25:
                stk.append(cur_loc.get(op - 0x22))
            elif 0x26 <= op <= 0x29:
                p = cur_loc.get(op - 0x26)
                stk.extend((p, p))
            elif 0x2A <= op <= 0x2D:
                stk.append(cur_loc.get(op - 0x2A))
            elif op in (0x2E, 0x30, 0x32, 0x33, 0x34, 0x35):
                idx_p = pop1()
                arr_p = pop1()
                stk.append(frozenset({('ARRAY_ELEM', _prov_head(arr_p), _prov_head(idx_p))}))
            elif op in (0x2F, 0x31):
                idx_p = pop1()
                arr_p = pop1()
                a = frozenset({('ARRAY_ELEM', _prov_head(arr_p), _prov_head(idx_p))})
                stk.extend((a, a))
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
                if op in (0x50, 0x52):
                    pop2_wide()
                else:
                    pop1()
                pop1()
                pop1()
            elif op == 0x57:
                pop1()
            elif op == 0x58:
                pop1()
                pop1()
            elif op == 0x59:
                stk.append(stk[-1] if stk else None)
            elif op == 0x5A:
                t1, t2 = pop1(), pop1()
                stk.extend((t1, t2, t1))
            elif op == 0x5B:
                t1, t2, t3 = pop1(), pop1(), pop1()
                stk.extend((t1, t3, t2, t1))
            elif op == 0x5C:
                t1 = stk[-1] if stk else None
                t2 = stk[-2] if len(stk) >= 2 else None
                stk.extend((t2, t1))
            elif op == 0x5D:
                t1, t2, t3 = pop1(), pop1(), pop1()
                stk.extend((t2, t1, t3, t2, t1))
            elif op == 0x5E:
                t1, t2, t3, t4 = pop1(), pop1(), pop1(), pop1()
                stk.extend((t2, t1, t4, t3, t2, t1))
            elif op == 0x5F:
                if len(stk) >= 2:
                    zero_slots.discard(len(stk) - 1)
                    zero_slots.discard(len(stk) - 2)
                    stk[-1], stk[-2] = stk[-2], stk[-1]
            elif op in _PROV_JVM_BIN_INT:
                right_zero = op == 0x60 and len(stk) - 1 in zero_slots
                left_zero = op == 0x60 and len(stk) - 2 in zero_slots
                r_p = pop1()
                l_p = pop1()
                op_nm_j = _PROV_JVM_BIN_INT[op]
                prev_op = b_ins[idx_in_b - 1][2] if idx_in_b >= 1 else -1
                prev_pc = b_ins[idx_in_b - 1][0] if idx_in_b >= 1 else -1
                r_is_z = r_p == frozenset({'NULL_ZERO'})
                l_is_z = l_p == frozenset({'NULL_ZERO'})
                r_neg1 = prev_op == 0x02 or (prev_op == 0x10 and _b(code_bytes, prev_pc + 1)[0] == -1)
                r_neg = r_neg1 or (prev_op == 0x10 and _b(code_bytes, prev_pc + 1)[0] < 0) or (
                    prev_op == 0x11 and struct.unpack_from('>h', code_bytes, prev_pc + 1)[0] < 0
                )
                if prev_op in (0x12, 0x13):
                    ci_i = cp[code_bytes[prev_pc + 1] if prev_op == 0x12 else struct.unpack_from('>H', code_bytes, prev_pc + 1)[0]]
                    if ci_i and ci_i[0] == 3 and len(ci_i) > 2 and isinstance(ci_i[2], int):
                        r_neg1 = r_neg1 or (ci_i[2] == -1)
                        r_neg = r_neg or (ci_i[2] < 0)
                _c_only_j = _PROV_CONST_ONLY_RAW
                if right_zero and l_p:
                    stk.append(l_p)
                elif left_zero and r_p:
                    stk.append(r_p)
                elif op == 0x82 and '_ONE' in (r_p or ()) and l_p and not (l_p <= _c_only_j):
                    stk.append(l_p)
                elif op == 0x82 and '_ONE' in (l_p or ()) and r_p and not (r_p <= _c_only_j):
                    stk.append(r_p)
                else:
                    stk.append(
                        frozenset(
                            {
                                _make_computed_atom(
                                    op_nm_j,
                                    l_p,
                                    r_p,
                                    l_zero=l_is_z,
                                    r_zero=r_is_z,
                                    r_neg1=r_neg1,
                                    r_neg=r_neg,
                                )
                            }
                        )
                    )
            elif op in (0x95, 0x96):
                p1, p2 = pop1(), pop1()
                last_cmp_prov = (p1 or frozenset()) | (p2 or frozenset())
                stk.append(frozenset({'COMPUTED'}))
            elif op in _PROV_JVM_BIN_WIDE:
                r_p = pop2_wide()
                l_p = pop2_wide()
                op_nm_w = _PROV_JVM_BIN_WIDE[op]
                r_is_z = r_p == frozenset({'NULL_ZERO'})
                l_is_z = l_p == frozenset({'NULL_ZERO'})
                prev_op = b_ins[idx_in_b - 1][2] if idx_in_b >= 1 else -1
                prev_pc = b_ins[idx_in_b - 1][0] if idx_in_b >= 1 else -1
                r_neg1 = False
                r_neg = False
                if prev_op == 0x14:
                    ci_w = cp[struct.unpack_from('>H', code_bytes, prev_pc + 1)[0]]
                    if ci_w and ci_w[0] == 5 and len(ci_w) > 2 and isinstance(ci_w[2], int):
                        r_neg1 = ci_w[2] == -1
                        r_neg = ci_w[2] < 0
                a = frozenset(
                    {
                        _make_computed_atom(
                            op_nm_w,
                            l_p,
                            r_p,
                            l_zero=l_is_z,
                            r_zero=r_is_z,
                            r_neg1=r_neg1,
                            r_neg=r_neg,
                        )
                    }
                )
                stk.extend((a, a))
            elif op in (0x74, 0x76, 0xBE, 0xC1):
                src_u = pop1()
                stk.append(frozenset({_make_computed_atom(_PROV_JVM_UNARY[op], src_u)}))
            elif op in (0x86, 0x8B, 0x91, 0x92, 0x93):
                src_p = pop1()
                stk.append(src_p if src_p else frozenset({'COMPUTED'}))
            elif op in (0x75, 0x77):
                src_uw = pop2_wide()
                a = frozenset({_make_computed_atom(_PROV_JVM_UNARY[op], src_uw)})
                stk.extend((a, a))
            elif op in (0x8A, 0x8F):
                src_p = pop2_wide()
                a = src_p if src_p else frozenset({'COMPUTED'})
                stk.extend((a, a))
            elif op in _PROV_JVM_SHIFT_WIDE:
                r_sh = pop1()
                l_sh = pop2_wide()
                a = frozenset({_make_computed_atom(_PROV_JVM_SHIFT_WIDE[op], l_sh, r_sh)})
                stk.extend((a, a))
            elif op == 0x84:
                sl_i = code_bytes[pc + 1]
                d_i = _b(code_bytes, pc + 2)[0]
                if d_i != 0:
                    cur_loc[sl_i] = frozenset(
                        {_make_computed_atom('I_ADD' if d_i > 0 else 'I_SUB', cur_loc.get(sl_i), frozenset({'CONST'}))}
                    )
            elif op in (0x85, 0x87, 0x8C, 0x8D):
                src_p = pop1()
                a = src_p if src_p else frozenset({'COMPUTED'})
                stk.extend((a, a))
            elif op in (0x88, 0x89, 0x8E, 0x90):
                src_p = pop2_wide()
                stk.append(src_p if src_p else frozenset({'COMPUTED'}))
            elif op in (0x94, 0x97, 0x98):
                p1, p2 = pop2_wide(), pop2_wide()
                last_cmp_prov = (p1 or frozenset()) | (p2 or frozenset())
                stk.append(_long_compare_result(p2, p1) if op == 0x94 else frozenset({'COMPUTED'}))
            elif (0x99 <= op <= 0x9E) or op in (0xC6, 0xC7):
                p1 = pop1()
                cp_u = last_cmp_prov if (0x99 <= op <= 0x9E and last_cmp_prov is not None) else (p1 or frozenset())
                last_cmp_prov = None
                old_cp = cond_prov_of_blk.get(bi, frozenset())
                new_cp = _widen_prov_set(old_cp | cp_u)
                if new_cp != old_cp:
                    cond_prov_of_blk[bi] = new_cp
                    for arm_bi in cond_feeds_arms.get(bi, ()):
                        if arm_bi in in_states and arm_bi not in in_work:
                            in_work.add(arm_bi)
                            work.append(arm_bi)
            elif op in (0xAA, 0xAB, 0xAC, 0xAE, 0xB0, 0xC2, 0xC3):
                pop1()
            elif 0x9F <= op <= 0xA6:
                p1, p2 = pop1(), pop1()
                last_cmp_prov = None
                cp_u = _widen_prov_set((p1 or frozenset()) | (p2 or frozenset()))
                old_cp = cond_prov_of_blk.get(bi, frozenset())
                new_cp = _widen_prov_set(old_cp | cp_u)
                if new_cp != old_cp:
                    cond_prov_of_blk[bi] = new_cp
                    for arm_bi in cond_feeds_arms.get(bi, ()):
                        if arm_bi in in_states and arm_bi not in in_work:
                            in_work.add(arm_bi)
                            work.append(arm_bi)
            elif op in (0xAD, 0xAF):
                pop2_wide()
            elif op in (0xBF, 0xA9):
                stk.clear()
                zero_slots.clear()
            elif op == 0xBB:
                stk.append(frozenset({'NEW'}))
            elif op in (0xBC, 0xBD):
                pop1()
                stk.append(frozenset({'NEW'}))
            elif op == 0xC4:
                sub = code_bytes[pc + 1]
                widx = struct.unpack_from('>H', code_bytes, pc + 2)[0]
                if sub in (0x15, 0x17, 0x19):
                    stk.append(cur_loc.get(widx))
                elif sub in (0x16, 0x18):
                    p = cur_loc.get(widx)
                    stk.extend((p, p))
                elif sub in (0x36, 0x38, 0x3A):
                    cur_loc[widx] = pop1()
                elif sub in (0x37, 0x39):
                    cur_loc[widx] = pop2_wide()
                elif sub == 0x84:
                    d_w = struct.unpack_from('>h', code_bytes, pc + 4)[0]
                    if d_w != 0:
                        cur_loc[widx] = frozenset(
                            {_make_computed_atom('I_ADD' if d_w > 0 else 'I_SUB', cur_loc.get(widx), frozenset({'CONST'}))}
                        )
            elif op == 0xC5:
                for _ in range(info[1]):
                    pop1()
                stk.append(frozenset({'NEW'}))
            elif info is not None and info[0] in ('sget', 'sput', 'iget', 'iput'):
                fk, f_own, f_nm, fdesc = info
                w = 2 if fdesc in ('J', 'D') else 1
                if fk == 'sget':
                    if (f_own in BOX_TYPES or f_own == 'java/lang/Void') and f_nm == 'TYPE' and fdesc == 'Ljava/lang/Class;':
                        a = frozenset({'CONST'})
                    else:
                        a = frozenset({('SFIELD', f_own, f_nm, fdesc)})
                    stk.extend([a] * w)
                elif fk == 'iget':
                    f_recv = pop1()
                    a = frozenset({('IFIELD', f_own, f_nm, fdesc)})
                    stk.extend([a] * w)
                    call_sites_at_pc[pc] = ('ifield', 'iget', f_own, f_nm, fdesc, f_recv)
                elif fk == 'sput':
                    for _ in range(w):
                        pop1()
                else:
                    for _ in range(w):
                        pop1()
                    f_recv = pop1()
                    call_sites_at_pc[pc] = ('ifield', 'iput', f_own, f_nm, fdesc, f_recv)
            elif info is not None and info[0] == 'indy':
                _, bsm_own, _, dyn_desc, _, _ = info
                a_s, r_s = _desc_slots(dyn_desc)
                for _ in range(a_s):
                    pop1()
                if bsm_own == 'java/lang/invoke/LambdaMetafactory':
                    rp = frozenset({'NEW'})
                elif bsm_own == 'java/lang/invoke/StringConcatFactory':
                    rp = frozenset({('CALL_RET', False, 'java/lang/StringBuilder', 'toString', '()Ljava/lang/String;', None)})
                else:
                    rp = frozenset({'CALL_RET'})
                stk.extend([rp] * r_s)
            elif info is not None and info[0] == 'call':
                _, kind, c_own, c_nm, desc = info
                c_params, c_ret = split_params(desc)
                arg_ps = [None] * len(c_params)
                for ai in range(len(c_params) - 1, -1, -1):
                    arg_ps[ai] = pop2_wide() if c_params[ai] in ('J', 'D') else pop1()
                recv_p = pop1() if kind != 'static' else None
                r_s = 0 if c_ret == 'V' else (2 if c_ret in ('J', 'D') else 1)
                if r_s:
                    if is_boxing(c_own, c_nm, desc) or (
                        c_own in _UNBOX_NUMBER_OWNERS and (c_nm, desc) in _UNBOX_NUMBER_METHODS
                    ):
                        if kind != 'static':
                            rp = recv_p
                        elif arg_ps and arg_ps[0]:
                            # Box.valueOf(prim) always returns a non-null boxed reference;
                            # primitive 0/false ('NULL_ZERO') becomes a boxed constant ('CONST').
                            a0 = arg_ps[0] - {'NULL_ZERO', '_ONE', '_BIT01', '_BOOL_MAT'}
                            rp = frozenset(a0 or {'CONST'})
                        else:
                            rp = frozenset({'CALL_RET'})
                    elif (c_own, c_nm, desc) == (
                        'java/util/Objects',
                        'requireNonNull',
                        '(Ljava/lang/Object;)Ljava/lang/Object;',
                    ) and arg_ps:
                        rp = arg_ps[0]
                    elif (
                        c_own.endswith('$AscClass')
                        and c_nm == 'of'
                        and desc == '(Ljava/lang/String;)Ljava/lang/Class;'
                    ):
                        rp = frozenset({'CONST'})
                    elif c_own.endswith('$AscCmp') and c_nm in ('cmpl', 'cmpg'):
                        rp = frozenset({'COMPUTED'})
                    elif (kind, c_own, c_nm, desc) == ('static', 'java/lang/Long', 'compare', '(JJ)I'):
                        rp = _long_compare_result(*arg_ps)
                    elif (
                        c_own,
                        c_nm,
                        desc,
                    ) == ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'):
                        rp = frozenset({_make_computed_atom('ARR_LEN', arg_ps[0] if arg_ps else None)})
                    elif c_nm.startswith('access$'):
                        rp = frozenset({'CALL_RET', 'IFIELD', 'SFIELD'})
                    else:
                        rcat_j = 'REF' if c_ret.startswith(('L', '[')) else c_ret
                        ord_key_j = (
                            (True, c_own, c_nm, len(c_params), rcat_j)
                            if kind == 'static'
                            else (False, c_nm, len(c_params), rcat_j)
                        )
                        ord_j = (
                            None
                            if (is_string_builder(c_own, c_nm) or c_own.endswith(('$AscThrows', '$AscClass', '$AscCmp')))
                            else _next_call_ord(cur_ords, ord_key_j)
                        )
                        rp = frozenset({('CALL_RET', kind == 'static', c_own, c_nm, desc, ord_j)})
                    stk.extend([rp] * r_s)
                if (
                    mname == '<init>'
                    and kind == 'special'
                    and c_own == 'java/lang/Object'
                    and c_nm == '<init>'
                    and desc == '()V'
                    and recv_p == frozenset({'THIS'})
                ):
                    call_sites_at_pc[pc] = ('this_obj_init', recv_p, ())
                else:
                    call_sites_at_pc[pc] = ('call', kind, c_own, c_nm, desc, recv_p, tuple(arg_ps))

            if idx_in_b == len(b_ins) - 1:
                out_stk = tuple(stk)
                for jt in jtargets:
                    merge_into(find_block(jt), cur_loc, out_stk, cur_ords)
                if falls and npc < n:
                    merge_into(find_block(npc), cur_loc, out_stk, cur_ords)

    out_sites = [call_sites_at_pc[pc] for pc in sorted(call_sites_at_pc)]
    if cond_prov_of_blk:
        all_cp = frozenset().union(*cond_prov_of_blk.values())
        if all_cp:
            out_sites.append(('cond_provs', all_cp))
    return tuple(out_sites)


def _anonymous_callbacks(model, compiled, anonymous):
    """Identify anonymous callback bodies without relying on javac's numbering.

    An enclosing method and direct supertypes must agree. Either the DEX method
    constructs exactly one candidate of that shape (with no other JVM class
    claiming it), or all `k >= 2` DEX and JVM candidates of that shape are each
    constructed exactly once within a single straight-line basic block of the
    enclosing method, pairing them by unambiguous basic-block construction
    order without inspecting callback bodies. Keep the original naming tables
    intact: the outer method still needs the ordinary inlining and capture
    rules.
    """
    from dadguard.decompiler import util

    dnames = model['dex_desc_of_bin']
    records = model['cls_records']

    def unmap(md):
        return _DESC_CLASS_RE.sub(lambda m: dnames.get(m[1], m[0]), md)

    sites = {}
    site_blocks = {}
    claims = collections.defaultdict(list)
    multi_groups = collections.defaultdict(list)
    for name, info in anonymous.items():
        if not _ANON_DEX_RE.search(name):
            continue
        if 'enclosing_method' not in info:
            info = parse_class_file(info['class_path'].read_bytes())
        enclosing = info.get('enclosing_method')
        if not enclosing or not info['anonymous']:
            continue
        owner, mn, md = enclosing
        parent = dnames.get(owner)
        if (parent not in records or owner not in compiled
                or (mn, md) not in compiled[owner]['methods']
                or name.rsplit('$', 1)[0] != owner):
            continue
        if enclosing not in sites:
            dex, _, cdef, _ = records[parent]
            found = []
            for method in cdef.methods:
                if not method._code_off:
                    continue
                shown = method.name if method.name == '<init>' else util.java_name(method.name)
                if shown != mn:
                    continue
                proto = dex.get_prototype(method.proto_idx)
                args = ''.join(p.descriptor for p in proto.parameters_type)
                ret = dex.get_type(proto.return_type_idx).descriptor
                if f'({args}){ret}' == unmap(md):
                    found.append(method)
            targets = set()
            d_blk_inits = []
            if len(found) == 1:
                for _, target, callee, _ in scan_dex_method_invokes(dex, found[0]) or ():
                    if (callee != '<init>' or not _ANON_DEX_RE.search(target)
                            or target.rsplit('$', 1)[0] != parent[1:-1]):
                        continue
                    desc = f'L{target};'
                    if desc in records and model['bin_name_of'].get(desc) not in compiled:
                        targets.add(desc)
                if len(targets) >= 2:
                    for blk in scan_dex_method_order(dex, found[0]) or ():
                        seq = []
                        for ev in blk:
                            if ev[0] == 'call' and ev[3] == '<init>':
                                desc = f'L{ev[2]};'
                                if desc in targets:
                                    seq.append(desc)
                        if seq:
                            d_blk_inits.append(seq)
            sites[enclosing] = targets
            site_blocks[enclosing] = d_blk_inits
        parents = tuple(unmap(f'L{p};') for p in (info['super'], *info['interfaces']))
        matching = [d for d in sites[enclosing] if model['supers_of'][d] == parents]
        if len(matching) == 1:
            claims[matching[0]].append(name)
        elif len(matching) >= 2:
            multi_groups[(enclosing, parents)].append(name)

    matched = {names[0]: desc for desc, names in claims.items() if len(names) == 1}
    parsed_owners = {}
    for (enclosing, parents), jvm_names in multi_groups.items():
        owner, mn, md = enclosing
        dex_set = {d for d in sites[enclosing] if model['supers_of'][d] == parents}
        jvm_set = set(jvm_names)
        if len(jvm_set) != len(dex_set) or len(dex_set) < 2:
            continue
        # Require all `k` DEX candidates to be constructed exactly once within
        # a single basic block of the enclosing DEX method.
        dex_hits = []
        for seq in site_blocks.get(enclosing, ()):
            sub = [d for d in seq if d in dex_set]
            if sub:
                dex_hits.append(sub)
        if len(dex_hits) != 1 or len(dex_hits[0]) != len(dex_set) or len(set(dex_hits[0])) != len(dex_set):
            continue
        # Require all `k` JVM candidates to be constructed exactly once within
        # a single basic block of the enclosing JVM method.
        owner_info = compiled[owner]
        if 'order_methods' not in owner_info:
            if owner not in parsed_owners:
                cp = owner_info.get('class_path')
                if cp is None:
                    sample_cp = anonymous[jvm_names[0]].get('class_path')
                    if sample_cp is not None:
                        cand_cp = sample_cp.parent / f"{owner.rsplit('/', 1)[-1]}.class"
                        if cand_cp.exists():
                            cp = cand_cp
                parsed_owners[owner] = parse_class_file(cp.read_bytes()) if cp is not None else {}
            owner_info = parsed_owners[owner]
        c_ord = owner_info.get('order_methods', {}).get((mn, md))
        if c_ord is None:
            continue
        jvm_hits = []
        for blk in c_ord[1]:
            sub = [ev[2] for ev in blk if ev[0] == 'call' and ev[3] == '<init>' and ev[2] in jvm_set]
            if sub:
                jvm_hits.append(sub)
        if len(jvm_hits) != 1 or len(jvm_hits[0]) != len(jvm_set) or len(set(jvm_hits[0])) != len(jvm_set):
            continue
        for c_nm, d_desc in zip(jvm_hits[0], dex_hits[0]):
            matched[c_nm] = d_desc
    return matched


def _boolean_runs(code, ranges, successors):
    """Return straight-line runs split only by javac's 0/1 selection.

    Require both arms to push just one literal and go directly to the
    same continuation. No external edge may enter either arm or the
    continuation. Keep all original blocks for CFG and reaching defs.
    """
    candidates = []
    for i in range(len(ranges) - 3):
        start, end = ranges[i]
        if end - start < 3 or code[end - 3] not in (0x99, 0x9A):
            continue
        if (code[end - 2:end] != b'\x00\x07'
                or code[end:end + 5] not in (b'\x04\xa7\x00\x04\x03', b'\x03\xa7\x00\x04\x04')
                or ranges[i + 1] != (end, end + 4)
                or ranges[i + 2] != (end + 4, end + 5)):
            continue
        if (successors[i] == {i + 1, i + 2}
                and successors[i + 1] == successors[i + 2] == {i + 3}):
            candidates.append(i)
    if not candidates:
        return ()
    incoming = collections.Counter(dst for edges in successors.values() for dst in edges)
    runs = []
    for i in candidates:
        if (incoming[i + 1], incoming[i + 2], incoming[i + 3]) != (1, 1, 2):
            continue
        if runs and runs[-1][-1] == i:
            runs[-1].append(i + 3)
        else:
            runs.append([i, i + 3])
    return tuple(tuple(run) for run in runs)


def _effect_permutation(d_blocks, c_blocks, runs=()):
    """Compare straight-line occurrences, even of non-unique effects.

    Physical block order is not an execution order. Within a block, keep
    the sequence of calls and stores. Across blocks compare its multiplicity
    only when both sides have the same number of blocks with the same bag
    of effects. Splitting a block or duplicating a tail is not a permutation.
    """
    def group(blocks):
        bags = collections.defaultdict(collections.Counter)
        for block in blocks:
            if len(block) < 2:
                continue
            bag = frozenset(collections.Counter(block).items())
            if len(bag) > 1:
                bags[bag][tuple(block)] += 1
        return bags

    original = group(d_blocks)
    if not original:
        return None
    compiled = group(c_blocks)
    # A middle fragment of a long run can have exactly the bag of a
    # different, shorter block. Only clear that mismatch when both the
    # short block and the enclosing run match with full multiplicity.
    joined = compiled
    affected = collections.defaultdict(set)
    if runs:
        rebuilt = list(c_blocks)
        for run in runs:
            complete = tuple(ev for bi in run for ev in c_blocks[bi])
            full_bag = frozenset(collections.Counter(complete).items())
            for bi in run:
                fragment = frozenset(collections.Counter(c_blocks[bi]).items())
                affected[fragment].add(full_bag)
                rebuilt[bi] = ()
            rebuilt[run[0]] = complete
        joined = group(rebuilt)

    projections = (joined, compiled) if runs else (compiled,)
    for bag, d in original.items():
        for projection in projections:
            c = projection.get(bag)
            if not c or c == d or sum(d.values()) != sum(c.values()):
                continue
            if (runs and joined.get(bag) == d and affected[bag]
                    and all(original.get(other) == joined.get(other) for other in affected[bag])):
                continue
            before, after = next(iter(d - c)), next(iter(c - d))
            at = next(i for i in range(len(before)) if before[i] != after[i])
            return ('block_effect_order', at, before[at], after[at])
    return None


def scan_dex_method_order(dex, method, with_lits: bool = False):
    """Return basic-block sequences of calls, field accesses and array accesses."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return None
    buf = dex.buf
    regs_size = _H(buf, off)[0]
    ins_size = _H(buf, off + 2)[0]
    this_reg = (regs_size - ins_size) if (method.name == '<init>' and not (method.access_flags & 0x0008)) else -1
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2

    leaders = {0}
    if tries_size > 0:
        tries_pos = end + (2 if insns_size % 2 else 0)
        handlers_base = tries_pos + 8 * tries_size
        for k in range(tries_size):
            t_start = _I(buf, tries_pos + 8 * k)[0]
            t_cnt = _H(buf, tries_pos + 8 * k + 4)[0]
            h_off = _H(buf, tries_pos + 8 * k + 6)[0]
            if 0 <= t_start < insns_size:
                leaders.add(t_start)
            if 0 <= t_start + t_cnt < insns_size:
                leaders.add(t_start + t_cnt)
            hp = handlers_base + h_off
            h_sz, hp = _read_sleb(buf, hp)
            for _ in range(abs(h_sz)):
                _, hp = _read_uleb(buf, hp)
                h_addr, hp = _read_uleb(buf, hp)
                if 0 <= h_addr < insns_size:
                    leaders.add(h_addr)
            if h_sz <= 0:
                ca_addr, hp = _read_uleb(buf, hp)
                if 0 <= ca_addr < insns_size:
                    leaders.add(ca_addr)

    pos = start
    decoded = []
    while pos < end:
        u = (pos - start) // 2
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
        known = dvm_opcodes.get(op)
        if known is None:
            break
        ulen = known.oplen
        ev = None
        if op == 0x28:
            leaders.add(u + _b(buf, pos + 1)[0])
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op == 0x29 or (0x32 <= op <= 0x3D):
            leaders.add(u + _h(buf, pos + 2)[0])
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op == 0x2A:
            leaders.add(u + _i(buf, pos + 2)[0])
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x2B, 0x2C):
            pay_rel = _i(buf, pos + 2)[0]
            pay_pos = start + (u + pay_rel) * 2
            if start <= pay_pos < end and buf[pay_pos] == 0:
                pkind, pcnt = buf[pay_pos + 1], _H(buf, pay_pos + 2)[0]
                if pkind == 1:
                    for k in range(pcnt):
                        leaders.add(u + _i(buf, pay_pos + 8 + 4 * k)[0])
                elif pkind == 2:
                    for k in range(pcnt):
                        leaders.add(u + _i(buf, pay_pos + 4 + 4 * pcnt + 4 * k)[0])
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
            midx = _H(buf, pos + 2)[0]
            dm = dex.get_method(midx)
            owner_desc = dm.cls.fullname
            owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
            proto = dm.prototype
            p_str = ''.join(p.descriptor for p in proto.parameters_type)
            r_str = dex.get_type(proto.return_type_idx).descriptor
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
                and owner_int == 'java/lang/Object'
                and dm.name == '<init>'
                and p_str == ''
                and r_str == 'V'
            ):
                arg0 = (_H(buf, pos + 4)[0] & 0xF) if op == 0x70 else _H(buf, pos + 4)[0]
                if arg0 == this_reg:
                    ev = ('this_obj_init',)
                else:
                    ev = ('call', ikind, owner_int, dm.name, f'({p_str}){r_str}')
            else:
                ev = ('call', ikind, owner_int, dm.name, f'({p_str}){r_str}')
        elif op == 0x21:
            ev = ('length',)
        elif 0x44 <= op <= 0x4A:
            ev = ('aget', ('I32', 'W64', 'L', 'B', 'B', 'C', 'S')[op - 0x44])
        elif 0x52 <= op <= 0x58 or 0x60 <= op <= 0x66:
            df = dex.get_field(_H(buf, pos + 2)[0])
            owner = df.cls.fullname
            owner = owner[1:-1] if owner.startswith('L') else owner
            ev = ('fget', 'iget' if op <= 0x58 else 'sget', owner, df.name, df.type.descriptor)
        elif 0x59 <= op <= 0x5F or 0x67 <= op <= 0x6D:
            fidx = _H(buf, pos + 2)[0]
            df = dex.get_field(fidx)
            owner_desc = df.cls.fullname
            owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
            ev = ('fput', 'iput' if op <= 0x5F else 'sput', owner_int, df.name, df.type.descriptor)
        elif 0x4B <= op <= 0x51:
            acat = {
                0x4B: 'I32',
                0x4C: 'W64',
                0x4D: 'L',
                0x4E: 'B',
                0x4F: 'B',
                0x50: 'C',
                0x51: 'S',
            }[op]
            ev = ('aput', acat)
        decoded.append((u, pos, op, ev))
        pos += ulen * 2

    s_leaders = sorted(l for l in leaders if 0 <= l < insns_size)
    if not s_leaders:
        return ([[]], [{}]) if with_lits else [[]]
    blocks = [[] for _ in s_leaders]
    block_lits = [{} for _ in s_leaders] if with_lits else None
    li = 0
    reg_lit = {}
    for u, ipos, op, ev in decoded:
        while li + 1 < len(s_leaders) and u >= s_leaders[li + 1]:
            li += 1
            if with_lits:
                reg_lit.clear()
        if with_lits:
            if op == 0x12:
                b1 = buf[ipos + 1]
                v = b1 >> 4
                if v >= 8:
                    v -= 16
                reg_lit[b1 & 0xF] = ('I', v)
            elif op == 0x13:
                reg_lit[buf[ipos + 1]] = ('I', _h(buf, ipos + 2)[0])
            elif op == 0x14:
                reg_lit[buf[ipos + 1]] = ('I', _i(buf, ipos + 2)[0])
            elif op == 0x15:
                reg_lit[buf[ipos + 1]] = ('I', _h(buf, ipos + 2)[0] << 16)
            elif op == 0x16:
                ra = buf[ipos + 1]
                reg_lit[ra] = ('J', _h(buf, ipos + 2)[0])
                reg_lit.pop(ra + 1, None)
            elif op == 0x17:
                ra = buf[ipos + 1]
                reg_lit[ra] = ('J', _i(buf, ipos + 2)[0])
                reg_lit.pop(ra + 1, None)
            elif op == 0x18:
                ra = buf[ipos + 1]
                reg_lit[ra] = ('J', struct.unpack_from('<q', buf, ipos + 2)[0])
                reg_lit.pop(ra + 1, None)
            elif op == 0x19:
                ra = buf[ipos + 1]
                reg_lit[ra] = ('J', _h(buf, ipos + 2)[0] << 48)
                reg_lit.pop(ra + 1, None)
            elif op == 0x1A:
                reg_lit[buf[ipos + 1]] = ('S', dex.get_string(_H(buf, ipos + 2)[0]))
            elif op == 0x1B:
                reg_lit[buf[ipos + 1]] = ('S', dex.get_string(_I(buf, ipos + 2)[0]))
            elif op in (0x01, 0x07):
                b1 = buf[ipos + 1]
                lv = reg_lit.get(b1 >> 4)
                if lv is not None:
                    reg_lit[b1 & 0xF] = lv
                else:
                    reg_lit.pop(b1 & 0xF, None)
            elif op in (0x02, 0x08):
                lv = reg_lit.get(_H(buf, ipos + 2)[0])
                if lv is not None:
                    reg_lit[buf[ipos + 1]] = lv
                else:
                    reg_lit.pop(buf[ipos + 1], None)
            elif op in (0x03, 0x09):
                dst, src = _H(buf, ipos + 2)[0], _H(buf, ipos + 4)[0]
                lv = reg_lit.get(src)
                if lv is not None:
                    reg_lit[dst] = lv
                else:
                    reg_lit.pop(dst, None)
            elif op in (0x04, 0x05, 0x06):
                if op == 0x04:
                    b1 = buf[ipos + 1]
                    dst, src = b1 & 0xF, b1 >> 4
                elif op == 0x05:
                    dst, src = buf[ipos + 1], _H(buf, ipos + 2)[0]
                else:
                    dst, src = _H(buf, ipos + 2)[0], _H(buf, ipos + 4)[0]
                lv = reg_lit.get(src)
                if lv is not None:
                    reg_lit[dst] = lv
                else:
                    reg_lit.pop(dst, None)
                reg_lit.pop(dst + 1, None)
            else:
                if ev is not None:
                    if ev[0] == 'aput':
                        il = reg_lit.get(buf[ipos + 3])
                        vl = reg_lit.get(buf[ipos + 1])
                        if il is not None or vl is not None:
                            block_lits[li][len(blocks[li])] = (il, vl)
                    elif ev[0] == 'call':
                        is_st = ev[1] == 'static'
                        p_ds = split_params(ev[4])[0]
                        if p_ds:
                            if op >= 0x74:
                                r0 = _H(buf, ipos + 4)[0]
                                arg_regs = [r0 + k for k in range(buf[ipos + 1])]
                            else:
                                cnt = buf[ipos + 1] >> 4
                                w2 = _H(buf, ipos + 4)[0]
                                arg_regs = [w2 & 0xF, (w2 >> 4) & 0xF, (w2 >> 8) & 0xF, (w2 >> 12) & 0xF, buf[ipos + 1] & 0xF][:cnt]
                            si = 0 if is_st else 1
                            lt = []
                            for pd in p_ds:
                                lt.append(reg_lit.get(arg_regs[si]) if si < len(arg_regs) else None)
                                si += 2 if pd in ('J', 'D') else 1
                            if any(x is not None for x in lt):
                                block_lits[li][len(blocks[li])] = tuple(lt)
                for dr in _dex_insn_use_def(buf, ipos, op, regs_size)[1]:
                    reg_lit.pop(dr, None)
        if ev is not None:
            blocks[li].append(ev)
    return (blocks, block_lits) if with_lits else blocks


def _dex_insn_use_def(buf, ipos: int, op: int, regs_size: int):
    b1 = buf[ipos + 1]
    if op == 0x00 or op == 0x0E or (0x28 <= op <= 0x2A):
        return (), ()
    if op in (0x01, 0x07, 0x20, 0x21, 0x23):
        return (b1 >> 4,), (b1 & 0xF,)
    if op == 0x04:
        a, b = b1 & 0xF, b1 >> 4
        return (b, b + 1), (a, a + 1)
    if op in (0x02, 0x08):
        return (_H(buf, ipos + 2)[0],), (b1,)
    if op == 0x05:
        b = _H(buf, ipos + 2)[0]
        return (b, b + 1), (b1, b1 + 1)
    if op in (0x03, 0x09):
        return (_H(buf, ipos + 4)[0],), (_H(buf, ipos + 2)[0],)
    if op == 0x06:
        a, b = _H(buf, ipos + 2)[0], _H(buf, ipos + 4)[0]
        return (b, b + 1), (a, a + 1)
    if op in (0x0A, 0x0C, 0x0D, 0x13, 0x14, 0x15, 0x1A, 0x1B, 0x1C, 0x22):
        return (), (b1,)
    if op in (0x0B, 0x16, 0x17, 0x18, 0x19):
        return (), (b1, b1 + 1)
    if op == 0x12:
        return (), (b1 & 0xF,)
    if op in (0x0F, 0x11, 0x1D, 0x1E, 0x1F, 0x26, 0x27, 0x2B, 0x2C) or (0x38 <= op <= 0x3D):
        return (b1,), ()
    if op == 0x10:
        return (b1, b1 + 1), ()
    if 0x2D <= op <= 0x31:
        b, c = buf[ipos + 2], buf[ipos + 3]
        return ((b, c) if op in (0x2D, 0x2E) else (b, b + 1, c, c + 1)), (b1,)
    if 0x32 <= op <= 0x37:
        return (b1 & 0xF, b1 >> 4), ()
    if 0x44 <= op <= 0x4A:
        b, c = buf[ipos + 2], buf[ipos + 3]
        return (b, c), ((b1, b1 + 1) if op == 0x45 else (b1,))
    if 0x4B <= op <= 0x51:
        b, c = buf[ipos + 2], buf[ipos + 3]
        return ((b1, b1 + 1, b, c) if op == 0x4C else (b1, b, c)), ()
    if 0x52 <= op <= 0x58:
        a, b = b1 & 0xF, b1 >> 4
        return (b,), ((a, a + 1) if op == 0x53 else (a,))
    if 0x59 <= op <= 0x5F:
        a, b = b1 & 0xF, b1 >> 4
        return ((a, a + 1, b) if op == 0x5A else (a, b)), ()
    if 0x60 <= op <= 0x66:
        return (), ((b1, b1 + 1) if op == 0x61 else (b1,))
    if 0x67 <= op <= 0x6D:
        return ((b1, b1 + 1) if op == 0x68 else (b1,)), ()
    if op in (0x24, 0x6E, 0x6F, 0x70, 0x71, 0x72):
        argc, g, w = (b1 >> 4) & 0xF, b1 & 0xF, _H(buf, ipos + 4)[0]
        return tuple([w & 0xF, (w >> 4) & 0xF, (w >> 8) & 0xF, (w >> 12) & 0xF, g][:argc]), ()
    if op in (0x25, 0x74, 0x75, 0x76, 0x77, 0x78):
        c0 = _H(buf, ipos + 4)[0]
        return tuple(range(c0, c0 + b1)), ()
    if 0x7B <= op <= 0x8F:
        a, b = b1 & 0xF, b1 >> 4
        u_r = (b, b + 1) if op in (0x7D, 0x7E, 0x80, 0x84, 0x85, 0x86, 0x8A, 0x8B, 0x8C) else (b,)
        d_r = (a, a + 1) if op in (0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B) else (a,)
        return u_r, d_r
    if 0x90 <= op <= 0xAF:
        b, c = buf[ipos + 2], buf[ipos + 3]
        is_w = (0x9B <= op <= 0xA5) or (0xAB <= op <= 0xAF)
        u_r = (b, b + 1, c) if op in (0xA3, 0xA4, 0xA5) else ((b, b + 1, c, c + 1) if is_w else (b, c))
        return u_r, ((b1, b1 + 1) if is_w else (b1,))
    if 0xB0 <= op <= 0xCF:
        a, c = b1 & 0xF, b1 >> 4
        is_w = (0xBB <= op <= 0xC5) or (0xCB <= op <= 0xCF)
        u_r = (a, a + 1, c) if op in (0xC3, 0xC4, 0xC5) else ((a, a + 1, c, c + 1) if is_w else (a, c))
        return u_r, ((a, a + 1) if is_w else (a,))
    if 0xD0 <= op <= 0xD7:
        return (b1 >> 4,), (b1 & 0xF,)
    if 0xD8 <= op <= 0xE2:
        return (buf[ipos + 2],), (b1,)
    return tuple(range(regs_size)), ()


def _dex_bit_assignment(buf, ins):
    ip, op = ins[2:4]
    if op == 0x12:
        return buf[ip + 1] >> 4, buf[ip + 1] & 0xF
    if op in (0x13, 0x14):
        return (_h if op == 0x13 else _i)(buf, ip + 2)[0], buf[ip + 1]
    return None


def _dex_reaching_bit(buf, blocks, preds, handlers, sources, reg, *, before=None):
    """Trace a copied bit at a use (or at block exit) on every incoming path."""
    todo = [(p, reg, before) for p in sources]
    seen = set()
    bit = None
    while todo:
        bi, r, stop = todo.pop()
        # A back edge must visit the full block, including writes at
        # or after the use. Its state differs from the initial prefix.
        if (bi, r, stop) in seen:
            continue
        if len(seen) >= 96:
            return None
        seen.add((bi, r, stop))
        block = blocks[bi]
        end = len(block) if stop is None else stop
        for i in range(end - 1, -1, -1):
            ins = block[i]
            ip, op = ins[2:4]
            if op > 0xE2:
                return None
            uses, defs = _dex_insn_use_def(buf, ip, op, 0)
            if r not in defs:
                continue
            if 0x01 <= op <= 0x03:
                r = uses[0]
                continue
            pair = _dex_bit_assignment(buf, ins)
            if not pair or pair[0] not in (0, 1) or bit is not None and pair[0] != bit:
                return None
            bit = pair[0]
            break
        else:
            # An exceptional edge may leave before the block's last write.
            if bi == 0 or (not preds[bi] and bi not in handlers):
                return None
            for start, stop in handlers.get(bi, ()):
                if start is None:
                    return None
                # A handler can see any pre-throw state in its region.
                # Admit only flags untouched throughout the protected range.
                for src in range(start, len(blocks)):
                    if not blocks[src] or blocks[src][0][0] >= stop:
                        break
                    for ins in blocks[src]:
                        ip, op = ins[2:4]
                        if op > 0xE2 or r in _dex_insn_use_def(buf, ip, op, 0)[1]:
                            return None
                    todo.append((src, r, None))
            todo.extend((p, r, None) for p in preds[bi])
    return bit


def scan_dex_method_provenance(
    dex, method, synth_methods: frozenset = frozenset(), emitted_names=None,
):
    """Intramethod reaching-definitions call receiver & argument provenance on Dalvik bytecode."""
    emitted_names = emitted_names or {}
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return None
    buf = dex.buf
    regs_size = _H(buf, off)[0]
    ins_size = _H(buf, off + 2)[0]
    is_static = bool(method.access_flags & 0x0008)
    this_reg = (regs_size - ins_size) if (method.name == '<init>' and not is_static) else -1
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    if insns_size == 0:
        return ()
    start = off + 16
    end = start + insns_size * 2

    proto_self = dex.get_prototype(method.proto_idx)
    self_p_descs = tuple(p.descriptor for p in proto_self.parameters_type)
    reg0 = {}
    cur_r = regs_size - ins_size
    if not is_static:
        reg0[cur_r] = frozenset({'THIS'})
        cur_r += 1
    for pi, pd in enumerate(self_p_descs):
        reg0[cur_r] = frozenset({('PARAM', pi)})
        if pd in ('J', 'D'):
            reg0[cur_r + 1] = frozenset({('PARAM', pi)})
            cur_r += 2
        else:
            cur_r += 1

    leaders = {0}
    tries_list = []
    if tries_size > 0:
        tries_pos = end + (2 if insns_size % 2 else 0)
        handlers_base = tries_pos + 8 * tries_size
        for k in range(tries_size):
            t_start = _I(buf, tries_pos + 8 * k)[0]
            t_cnt = _H(buf, tries_pos + 8 * k + 4)[0]
            h_off = _H(buf, tries_pos + 8 * k + 6)[0]
            if 0 <= t_start < insns_size:
                leaders.add(t_start)
            if 0 <= t_start + t_cnt < insns_size:
                leaders.add(t_start + t_cnt)
            hp = handlers_base + h_off
            h_sz, hp = _read_sleb(buf, hp)
            h_pairs = []
            for _ in range(abs(h_sz)):
                t_idx, hp = _read_uleb(buf, hp)
                h_addr, hp = _read_uleb(buf, hp)
                if 0 <= h_addr < insns_size:
                    leaders.add(h_addr)
                tdesc = dex.get_type(t_idx).descriptor
                h_pairs.append((tdesc, h_addr))
            if h_sz <= 0:
                ca_addr, hp = _read_uleb(buf, hp)
                if 0 <= ca_addr < insns_size:
                    leaders.add(ca_addr)
                h_pairs.append((None, ca_addr))
            tries_list.append((t_start, t_start + t_cnt, tuple(h_pairs)))

    pos = start
    insns = []
    while pos < end:
        u = (pos - start) // 2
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
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op == 0x29:
            t = u + _h(buf, pos + 2)[0]
            jtargets = (t,)
            falls = False
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op == 0x2A:
            t = u + _i(buf, pos + 2)[0]
            jtargets = (t,)
            falls = False
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif 0x32 <= op <= 0x3D:
            t = u + _h(buf, pos + 2)[0]
            jtargets = (t,)
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x2B, 0x2C):
            pay_rel = _i(buf, pos + 2)[0]
            pay_pos = start + (u + pay_rel) * 2
            sw_t = []
            if start <= pay_pos < end and buf[pay_pos] == 0:
                pkind, pcnt = buf[pay_pos + 1], _H(buf, pay_pos + 2)[0]
                if pkind == 1:
                    for k in range(pcnt):
                        sw_t.append(u + _i(buf, pay_pos + 8 + 4 * k)[0])
                elif pkind == 2:
                    for k in range(pcnt):
                        sw_t.append(u + _i(buf, pay_pos + 4 + 4 * pcnt + 4 * k)[0])
            jtargets = tuple(set(sw_t))
            for t in jtargets:
                leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
            falls = False
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        insns.append((u, u + ulen, pos, op, jtargets, falls))
        pos += ulen * 2

    s_leaders = sorted(l for l in leaders if 0 <= l < insns_size)
    if not s_leaders or not insns:
        return ()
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

    block_insns = [[] for _ in b_ranges]
    bi_cur = 0
    for item in insns:
        while bi_cur + 1 < len(b_ranges) and item[0] >= b_ranges[bi_cur + 1][0]:
            bi_cur += 1
        block_insns[bi_cur].append(item)

    in_states = {0: (reg0, None)}
    in_ords = {0: {}}
    work = collections.deque([0])
    in_work = {0}
    call_sites_at_u = {}

    def merge_into(target_bi, new_regs, new_res, new_ords):
        if target_bi is None:
            return
        prev = in_states.get(target_bi)
        m_ords, ord_chg = _merge_call_ords(in_ords.get(target_bi), new_ords)
        if ord_chg:
            in_ords[target_bi] = m_ords
        if prev is None:
            in_states[target_bi] = (dict(new_regs), new_res)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)
            return
        old_regs, old_res = prev
        changed = ord_chg
        merged_regs = None
        if old_regs != new_regs:
            for k, na in new_regs.items():
                oa = old_regs.get(k, _MISSING)
                if oa == na:
                    continue
                if oa is _MISSING:
                    mj = _prov_join(frozenset(), na)
                    if merged_regs is None:
                        merged_regs = dict(old_regs)
                    merged_regs[k] = mj
                    changed = True
                else:
                    mj = _prov_join(oa, na)
                    if mj != oa:
                        if merged_regs is None:
                            merged_regs = dict(old_regs)
                        merged_regs[k] = mj
                        changed = True
            for k, oa in old_regs.items():
                if k not in new_regs:
                    mj = _prov_join(oa, frozenset())
                    if mj != oa:
                        if merged_regs is None:
                            merged_regs = dict(old_regs)
                        merged_regs[k] = mj
                        changed = True
        if merged_regs is None:
            merged_regs = old_regs
        if old_res is new_res:
            merged_res = old_res
        else:
            merged_res = _prov_join(old_res, new_res) if (old_res is not None and new_res is not None) else (
                old_res if new_res is None else None
            )
            if old_res != merged_res:
                changed = True
        if changed:
            in_states[target_bi] = (merged_regs, merged_res)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    # Symmetric DEX 2-arm / 1-arm boolean materialization diamond propagation:
    # conditional branches (0x32..0x3D) -> {const/4 vA, 0 -> join, const/4 vA, 1 -> join}
    n_dblks = len(block_insns)
    d_norm_preds = {bi: set() for bi in range(n_dblks)}
    d_norm_succs = {bi: set() for bi in range(n_dblks)}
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

    d_handlers = collections.defaultdict(list)
    for ts, te, handlers in tries_list:
        for _, addr in handlers:
            d_handlers[find_block(addr)].append((find_block(ts), te))
    # An empty goto often links a short-circuit test to a shared flag arm.
    # Contract only in this normal-edge view, never in the VM simulation.
    for bi_d, bins_d in enumerate(block_insns):
        if (not bi_d or bi_d in d_handlers or len(bins_d) != 1
                or not 0x28 <= bins_d[0][3] <= 0x2A or len(d_norm_succs[bi_d]) != 1):
            continue
        target = next(iter(d_norm_succs[bi_d]))
        if target == bi_d:
            continue
        d_norm_preds[target].discard(bi_d)
        for pred in d_norm_preds[bi_d]:
            d_norm_succs[pred].discard(bi_d)
            d_norm_succs[pred].add(target)
            d_norm_preds[target].add(pred)
        d_norm_succs[bi_d].clear()

    for bi_d, bins_d in enumerate(block_insns):
        if not bi_d or bi_d in d_handlers or len(d_norm_succs[bi_d]) != 1:
            continue
        if len(bins_d) != 1 and not (len(bins_d) == 2 and 0x28 <= bins_d[-1][3] <= 0x2A):
            continue
        if not d_norm_preds[bi_d] or not all(d_blk_ends_cond[p] for p in d_norm_preds[bi_d]):
            continue
        first_d = bins_d[0]
        if first_d[3] in (0x01, 0x02, 0x03):
            uses, defs = _dex_insn_use_def(buf, first_d[2], first_d[3], regs_size)
            value = _dex_reaching_bit(buf, block_insns, d_norm_preds, d_handlers, d_norm_preds[bi_d], uses[0])
            pair = (value, defs[0])
        else:
            pair = _dex_bit_assignment(buf, first_d)
        if pair and pair[0] in (0, 1):
            d_bool_sole_succ[bi_d] = (pair[0], next(iter(d_norm_succs[bi_d])), pair[1])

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
        if len(arms_d[0]) == 1 and len(arms_d[1]) == 1:
            b0, b1 = arms_d[0][0], arms_d[1][0]
            fc = _d_collect_cond_chain(d_norm_preds[b0] | d_norm_preds[b1], {b0, b1})
            d_bool_arm_conds[b0] = fc
            d_bool_arm_conds[b1] = fc
            for cb in fc:
                d_cond_feeds_arms[cb].add(b0)
                d_cond_feeds_arms[cb].add(b1)
        elif len(arms_d[0]) + len(arms_d[1]) == 1:
            b_arm = (arms_d[0] or arms_d[1])[0]
            # A single zero store can null out a reference. Treat it as
            # a flag only when the skipped path already supplies the
            # opposite bit, including after an empty goto is contracted.
            other = d_norm_preds[j_d] - {b_arm}
            if not other or j_d in d_handlers:
                continue
            bit = _dex_reaching_bit(buf, block_insns, d_norm_preds, d_handlers, other, reg_d)
            if bit != 1 - d_bool_sole_succ[b_arm][0]:
                continue
            if all(j_d in d_norm_succs[p] or d_norm_succs[p] <= (d_norm_preds[b_arm] | {b_arm, j_d}) for p in d_norm_preds[b_arm]):
                fc = _d_collect_cond_chain(d_norm_preds[b_arm], {b_arm, j_d})
                d_bool_arm_conds[b_arm] = fc
                for cb in fc:
                    d_cond_feeds_arms[cb].add(b_arm)

    d_cond_prov_of_blk = {}
    in_ones = {0: frozenset()}
    in_neg1 = {0: frozenset()}
    in_negs = {0: frozenset()}

    def _merge_reg_set(store_dict, target_bi, new_s):
        if target_bi is None:
            return
        fo = frozenset(new_s)
        prev_o = store_dict.get(target_bi)
        if prev_o is None:
            store_dict[target_bi] = fo
            return
        mo = prev_o & fo
        if mo != prev_o:
            store_dict[target_bi] = mo
            if target_bi in in_states and target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    def _merge_const_flags(target_bi, c_ones, c_neg1, c_negs):
        _merge_reg_set(in_ones, target_bi, c_ones)
        _merge_reg_set(in_neg1, target_bi, c_neg1)
        _merge_reg_set(in_negs, target_bi, c_negs)

    while work:
        bi = work.popleft()
        in_work.discard(bi)
        in_regs, in_res = in_states[bi]
        cur_regs = dict(in_regs)
        cur_ords = dict(in_ords.get(bi, ()))
        cur_ones = set(in_ones.get(bi, ()))
        cur_neg1 = set(in_neg1.get(bi, ()))
        cur_negs = set(in_negs.get(bi, ()))
        last_res = in_res
        b_ins = block_insns[bi]
        d_cmp_regs = {}

        def _zero_operand(reg):
            # A singleton zero can be provisional until a loop back edge
            # reaches this block. Check all definitions at the use itself.
            return cur_regs.get(reg) == {'NULL_ZERO'} and _dex_reaching_bit(
                buf, block_insns, d_norm_preds, d_handlers, (bi,), reg, before=idx_in_b
            ) == 0

        def _clear_flags(reg_idx):
            cur_ones.discard(reg_idx)
            cur_neg1.discard(reg_idx)
            cur_negs.discard(reg_idx)

        def _set_int_flags(reg_idx, val: int, wide: bool = False):
            _clear_flags(reg_idx)
            if val == 1:
                cur_ones.add(reg_idx)
            elif val == -1:
                cur_neg1.add(reg_idx)
                cur_negs.add(reg_idx)
            elif val < 0:
                cur_negs.add(reg_idx)
            if wide:
                _clear_flags(reg_idx + 1)

        def _copy_flags(dst_r, src_r, wide: bool = False):
            _clear_flags(dst_r)
            if src_r in cur_ones:
                cur_ones.add(dst_r)
            if src_r in cur_neg1:
                cur_neg1.add(dst_r)
            if src_r in cur_negs:
                cur_negs.add(dst_r)
            if wide:
                _clear_flags(dst_r + 1)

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
            if tries_list and not no_throw:
                for ts, te, h_pairs in tries_list:
                    if ts <= u < te:
                        for tdesc, h_addr in h_pairs:
                            hb_t = find_block(h_addr)
                            merge_into(hb_t, cur_regs, None, cur_ords)
                            _merge_const_flags(hb_t, cur_ones, cur_neg1, cur_negs)
                            if tdesc in (None, 'Ljava/lang/Throwable;'):
                                break

            if op == 0x00 or op in (0x0E, 0x0F, 0x10, 0x11, 0x1D, 0x1E, 0x1F, 0x26, 0x27) or (0x28 <= op <= 0x2C):
                pass
            elif 0x32 <= op <= 0x3D:
                if op <= 0x37:
                    r1 = buf[ipos + 1] & 0xF
                    r2 = (buf[ipos + 1] >> 4) & 0xF
                    cp_d = _widen_prov_set((cur_regs.get(r1) or frozenset()) | (cur_regs.get(r2) or frozenset()))
                else:
                    r1 = buf[ipos + 1]
                    cp_d = d_cmp_regs.get(r1) or cur_regs.get(r1) or frozenset()
                old_dcp = d_cond_prov_of_blk.get(bi, frozenset())
                new_dcp = _widen_prov_set(old_dcp | cp_d)
                if new_dcp != old_dcp:
                    d_cond_prov_of_blk[bi] = new_dcp
                    for arm_bi in d_cond_feeds_arms.get(bi, ()):
                        if arm_bi in in_states and arm_bi not in in_work:
                            in_work.add(arm_bi)
                            work.append(arm_bi)
            elif idx_in_b == 0 and bi in d_bool_arm_conds:
                value, _, a = d_bool_sole_succ[bi]
                sources = frozenset().union(*(d_cond_prov_of_blk.get(cb, ()) for cb in d_bool_arm_conds[bi]))
                non_lit = sources - {'NULL_ZERO', 'CONST', '_ONE', '_BIT01', '_BOOL_MAT'}
                fallback = {'NULL_ZERO' if value == 0 else 'CONST'}
                cur_regs[a] = _widen_prov_set(frozenset(non_lit or sources or fallback) | {'_BOOL_MAT'})
                _clear_flags(a)
            elif op in (0x01, 0x04, 0x07):
                a = buf[ipos + 1] & 0xF
                b = (buf[ipos + 1] >> 4) & 0xF
                p = cur_regs.get(b)
                cur_regs[a] = p
                if op in (0x01, 0x04):
                    _copy_flags(a, b, wide=(op == 0x04))
                else:
                    _clear_flags(a)
                if op == 0x04:
                    cur_regs[a + 1] = cur_regs.get(b + 1, p)
            elif op in (0x02, 0x05, 0x08):
                a = buf[ipos + 1]
                b = _H(buf, ipos + 2)[0]
                p = cur_regs.get(b)
                cur_regs[a] = p
                if op in (0x02, 0x05):
                    _copy_flags(a, b, wide=(op == 0x05))
                else:
                    _clear_flags(a)
                if op == 0x05:
                    cur_regs[a + 1] = cur_regs.get(b + 1, p)
            elif op in (0x03, 0x06, 0x09):
                a = _H(buf, ipos + 2)[0]
                b = _H(buf, ipos + 4)[0]
                p = cur_regs.get(b)
                cur_regs[a] = p
                if op in (0x03, 0x06):
                    _copy_flags(a, b, wide=(op == 0x06))
                else:
                    _clear_flags(a)
                if op == 0x06:
                    cur_regs[a + 1] = cur_regs.get(b + 1, p)
            elif op in (0x0A, 0x0B, 0x0C):
                a = buf[ipos + 1]
                cur_regs[a] = last_res
                _clear_flags(a)
                if op == 0x0B:
                    cur_regs[a + 1] = last_res
                    _clear_flags(a + 1)
            elif op == 0x0D:
                a = buf[ipos + 1]
                cur_regs[a] = frozenset({'CAUGHT_EXC'})
                _clear_flags(a)
            elif op == 0x12:
                a = buf[ipos + 1] & 0xF
                lit = (buf[ipos + 1] >> 4) & 0xF
                s_lit = _b(buf, ipos + 1)[0] >> 4
                cur_regs[a] = (
                    frozenset({'CONST', '_ONE'})
                    if s_lit == 1
                    else frozenset({'NULL_ZERO' if lit == 0 else 'CONST'})
                )
                _set_int_flags(a, s_lit)
            elif op in (0x13, 0x15):
                a = buf[ipos + 1]
                v = _h(buf, ipos + 2)[0]
                cur_regs[a] = (
                    frozenset({'CONST', '_ONE'})
                    if (op == 0x13 and v == 1)
                    else frozenset({'NULL_ZERO' if v == 0 else 'CONST'})
                )
                if op == 0x13:
                    _set_int_flags(a, v)
                else:
                    _clear_flags(a)
            elif op == 0x14:
                a = buf[ipos + 1]
                v = _i(buf, ipos + 2)[0]
                cur_regs[a] = (
                    frozenset({'CONST', '_ONE'})
                    if v == 1
                    else frozenset({'NULL_ZERO' if v == 0 else 'CONST'})
                )
                _set_int_flags(a, v)
            elif 0x16 <= op <= 0x25 or 0x44 <= op <= 0x66:
                if op in (0x16, 0x19):
                    a = buf[ipos + 1]
                    v = _h(buf, ipos + 2)[0]
                    p = frozenset({'NULL_ZERO' if v == 0 else 'CONST'})
                    cur_regs[a] = cur_regs[a + 1] = p
                    if op == 0x16:
                        _set_int_flags(a, v, wide=True)
                    else:
                        _clear_flags(a)
                        _clear_flags(a + 1)
                elif op == 0x17:
                    a = buf[ipos + 1]
                    v = _i(buf, ipos + 2)[0]
                    p = frozenset({'NULL_ZERO' if v == 0 else 'CONST'})
                    cur_regs[a] = cur_regs[a + 1] = p
                    _set_int_flags(a, v, wide=True)
                elif op == 0x18:
                    a = buf[ipos + 1]
                    v = struct.unpack_from('<q', buf, ipos + 2)[0]
                    p = frozenset({'NULL_ZERO' if v == 0 else 'CONST'})
                    cur_regs[a] = cur_regs[a + 1] = p
                    _set_int_flags(a, v, wide=True)
                elif op in (0x1A, 0x1B, 0x1C, 0xFE, 0xFF):
                    a = buf[ipos + 1]
                    cur_regs[a] = frozenset({'CONST'})
                    _clear_flags(a)
                elif op in (0x20, 0x21):
                    a = buf[ipos + 1] & 0xF
                    src_u = cur_regs.get((buf[ipos + 1] >> 4) & 0xF)
                    cur_regs[a] = frozenset({_make_computed_atom('INSTANCEOF' if op == 0x20 else 'ARR_LEN', src_u)})
                    _clear_flags(a)
                elif op == 0x22:
                    a = buf[ipos + 1]
                    cur_regs[a] = frozenset({'NEW'})
                    _clear_flags(a)
                elif op == 0x23:
                    a = buf[ipos + 1] & 0xF
                    cur_regs[a] = frozenset({'NEW'})
                    _clear_flags(a)
                elif op in (0x24, 0x25):
                    last_res = frozenset({'NEW'})
                elif 0x44 <= op <= 0x4A:
                    a = buf[ipos + 1]
                    arr_p = cur_regs.get(buf[ipos + 2])
                    idx_p = cur_regs.get(buf[ipos + 3])
                    p = frozenset({('ARRAY_ELEM', _prov_head(arr_p), _prov_head(idx_p))})
                    cur_regs[a] = p
                    _clear_flags(a)
                    if op == 0x45:
                        cur_regs[a + 1] = p
                        _clear_flags(a + 1)
                elif (0x4B <= op <= 0x51):
                    pass
                elif 0x52 <= op <= 0x5F:
                    a = buf[ipos + 1] & 0xF
                    b_obj = (buf[ipos + 1] >> 4) & 0xF
                    fidx = _H(buf, ipos + 2)[0]
                    df_p = dex.get_field(fidx)
                    fo_d = df_p.cls.fullname
                    fo_i = fo_d[1:-1] if fo_d.startswith('L') else fo_d
                    f_recv = cur_regs.get(b_obj)
                    if op <= 0x58:
                        call_sites_at_u[u] = ('ifield', 'iget', fo_i, df_p.name, df_p.type.descriptor, f_recv)
                        p = frozenset({('IFIELD', fo_i, df_p.name, df_p.type.descriptor)})
                        cur_regs[a] = p
                        _clear_flags(a)
                        if op == 0x53:
                            cur_regs[a + 1] = p
                            _clear_flags(a + 1)
                    else:
                        call_sites_at_u[u] = ('ifield', 'iput', fo_i, df_p.name, df_p.type.descriptor, f_recv)
                elif 0x60 <= op <= 0x66:
                    a = buf[ipos + 1]
                    df_s = dex.get_field(_H(buf, ipos + 2)[0])
                    fo_sd = df_s.cls.fullname
                    fo_si = fo_sd[1:-1] if fo_sd.startswith('L') else fo_sd
                    fd_s = df_s.type.descriptor
                    if (
                        op == 0x62
                        and (fo_si in BOX_TYPES or fo_si == 'java/lang/Void')
                        and df_s.name == 'TYPE'
                        and fd_s == 'Ljava/lang/Class;'
                    ):
                        p = frozenset({'CONST'})
                    else:
                        p = frozenset({('SFIELD', fo_si, df_s.name, fd_s)})
                    cur_regs[a] = p
                    _clear_flags(a)
                    if op == 0x61:
                        cur_regs[a + 1] = p
                        _clear_flags(a + 1)
            elif 0x67 <= op <= 0x6D:
                pass
            elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                midx = _H(buf, ipos + 2)[0]
                dm_c = dex.get_method(midx)
                owner_desc = dm_c.cls.fullname
                owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
                proto = dm_c.prototype
                p_types = tuple(p.descriptor for p in proto.parameters_type)
                p_str = ''.join(p_types)
                r_str = dex.get_type(proto.return_type_idx).descriptor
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
                pos_r = 0
                if ikind != 'static':
                    recv_p = cur_regs.get(arg_regs[0]) if arg_regs else None
                    pos_r = 1
                else:
                    recv_p = None
                arg_ps = []
                for pd in p_types:
                    arg_ps.append(cur_regs.get(arg_regs[pos_r]) if pos_r < len(arg_regs) else None)
                    pos_r += 2 if pd in ('J', 'D') else 1
                if is_boxing(owner_int, dm_c.name, call_desc) or (
                    owner_int in _UNBOX_NUMBER_OWNERS and (dm_c.name, call_desc) in _UNBOX_NUMBER_METHODS
                ):
                    if ikind != 'static':
                        last_res = recv_p
                    elif arg_ps and arg_ps[0]:
                        a0 = arg_ps[0] - {'NULL_ZERO', '_ONE', '_BIT01', '_BOOL_MAT'}
                        last_res = frozenset(a0 or {'CONST'})
                    else:
                        last_res = frozenset({'CALL_RET'})
                elif (owner_int, dm_c.name, call_desc) == (
                    'java/util/Objects',
                    'requireNonNull',
                    '(Ljava/lang/Object;)Ljava/lang/Object;',
                ) and arg_ps:
                    last_res = arg_ps[0]
                elif (ikind, owner_int, dm_c.name, call_desc) == ('static', 'java/lang/Long', 'compare', '(JJ)I'):
                    last_res = _long_compare_result(*arg_ps)
                elif (owner_int, dm_c.name, call_desc) == (
                    'java/lang/reflect/Array',
                    'getLength',
                    '(Ljava/lang/Object;)I',
                ):
                    last_res = frozenset({_make_computed_atom('ARR_LEN', arg_ps[0] if arg_ps else None)})
                elif dm_c.name.startswith('access$') or (
                    (owner_int, dm_c.name, call_desc) in synth_methods
                    and (owner_int, dm_c.name, call_desc) not in emitted_names
                ):
                    last_res = frozenset({'CALL_RET', 'IFIELD', 'SFIELD'})
                elif r_str == 'V':
                    last_res = None
                else:
                    jn_d = emitted_names.get((owner_int, dm_c.name, call_desc))
                    if jn_d is None:
                        jn_d = dm_c.name if dm_c.name in ('<init>', '<clinit>') else util.java_name(dm_c.name)
                    rcat_d = 'REF' if r_str.startswith(('L', '[')) else r_str
                    ord_key_d = (
                        (True, owner_int, jn_d, len(p_types), rcat_d)
                        if ikind == 'static'
                        else (False, jn_d, len(p_types), rcat_d)
                    )
                    ord_d = (
                        None
                        if is_string_builder(owner_int, dm_c.name)
                        else _next_call_ord(cur_ords, ord_key_d)
                    )
                    last_res = frozenset({('CALL_RET', ikind == 'static', owner_int, dm_c.name, call_desc, ord_d)})
                if (
                    this_reg >= 0
                    and op in (0x70, 0x76)
                    and owner_int == 'java/lang/Object'
                    and dm_c.name == '<init>'
                    and p_str == ''
                    and r_str == 'V'
                    and arg_regs
                    and arg_regs[0] == this_reg
                ):
                    call_sites_at_u[u] = ('this_obj_init', recv_p, ())
                else:
                    call_sites_at_u[u] = ('call', ikind, owner_int, dm_c.name, call_desc, recv_p, tuple(arg_ps))
            elif (0x7B <= op <= 0x8F) or (0xB0 <= op <= 0xCF):
                a = buf[ipos + 1] & 0xF
                b = (buf[ipos + 1] >> 4) & 0xF
                if 0x81 <= op <= 0x8F:
                    src_p = cur_regs.get(b)
                    p = src_p if src_p else frozenset({'COMPUTED'})
                elif 0x7B <= op <= 0x80:
                    src_p = cur_regs.get(b)
                    uop_d = {0x7B: 'I_NEG', 0x7C: 'I_NOT', 0x7D: 'L_NEG', 0x7E: 'L_NOT', 0x7F: 'F_NEG', 0x80: 'D_NEG'}[op]
                    ca_u = _make_computed_atom(uop_d, src_p)
                    p = frozenset({ca_u, 'CONST_EXPR'}) if _is_cexpr_prov(src_p) else frozenset({ca_u})
                elif op == 0xB0 and _zero_operand(b) and cur_regs.get(a):
                    p = cur_regs[a]
                elif op == 0xB0 and _zero_operand(a) and cur_regs.get(b):
                    p = cur_regs[b]
                elif op == 0xB7 and b in cur_ones and cur_regs.get(a) and not (cur_regs.get(a) <= _PROV_CONST_ONLY_RAW):
                    p = cur_regs.get(a)
                elif op == 0xB7 and a in cur_ones and cur_regs.get(b) and not (cur_regs.get(b) <= _PROV_CONST_ONLY_RAW):
                    p = cur_regs.get(b)
                else:
                    pa, pb = cur_regs.get(a), cur_regs.get(b)
                    op_nm_2a = _PROV_DEX_BIN_TABLE[op - 0xB0]
                    a_z = pa == frozenset({'NULL_ZERO'})
                    b_z = pb == frozenset({'NULL_ZERO'})
                    ca_2a = _make_computed_atom(
                        op_nm_2a,
                        pa,
                        pb,
                        l_zero=a_z,
                        r_zero=b_z,
                        l_neg1=(a in cur_neg1),
                        r_neg1=(b in cur_neg1),
                        l_neg=(a in cur_negs),
                        r_neg=(b in cur_negs),
                    )
                    p = frozenset({ca_2a, 'CONST_EXPR'}) if (_is_cexpr_prov(pa) and _is_cexpr_prov(pb)) else frozenset({ca_2a})
                cur_regs[a] = p
                _clear_flags(a)
                if (
                    op in (0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B)
                    or (0xBB <= op <= 0xC5)
                    or (0xCB <= op <= 0xCF)
                ):
                    cur_regs[a + 1] = p
                    _clear_flags(a + 1)
            elif (0x90 <= op <= 0xAF) or (0xD8 <= op <= 0xE2) or (0x2D <= op <= 0x31):
                a = buf[ipos + 1]
                if 0xD8 <= op <= 0xE2:
                    pb = cur_regs.get(buf[ipos + 2])
                    lit_b = _b(buf, ipos + 3)[0]
                    op_nm_l8 = _PROV_DEX_LIT8[op]
                    if op == 0xDF and lit_b == 1 and pb and not (pb <= _PROV_CONST_ONLY_RAW):
                        p = pb
                    elif op == 0xD8 and lit_b == 0 and pb:
                        p = pb
                    else:
                        lit_p8 = frozenset({'NULL_ZERO' if lit_b == 0 else 'CONST'})
                        ca_l8 = _make_computed_atom(
                            op_nm_l8,
                            pb,
                            lit_p8,
                            l_zero=(pb == frozenset({'NULL_ZERO'})),
                            r_zero=(lit_b == 0),
                            r_neg1=(lit_b == -1),
                            r_neg=(lit_b < 0),
                        )
                        p = frozenset({ca_l8, 'CONST_EXPR'}) if _is_cexpr_prov(pb) else frozenset({ca_l8})
                else:
                    rb_i, rc_i = buf[ipos + 2], buf[ipos + 3]
                    pb, pc_r = cur_regs.get(rb_i), cur_regs.get(rc_i)
                    if 0x2D <= op <= 0x31:
                        d_cmp_regs[a] = (pb or frozenset()) | (pc_r or frozenset())
                        p = _long_compare_result(pb, pc_r) if op == 0x31 else frozenset({'COMPUTED'})
                    else:
                        d_cmp_regs.pop(a, None)
                        op_nm_3r = _PROV_DEX_BIN_TABLE[op - 0x90]
                        b_z = pb == frozenset({'NULL_ZERO'})
                        c_z = pc_r == frozenset({'NULL_ZERO'})
                        if op == 0x90 and _zero_operand(rc_i) and pb:
                            p = pb
                        elif op == 0x90 and _zero_operand(rb_i) and pc_r:
                            p = pc_r
                        elif op == 0x97 and rc_i in cur_ones and pb and not (pb <= _PROV_CONST_ONLY_RAW):
                            p = pb
                        elif op == 0x97 and rb_i in cur_ones and pc_r and not (pc_r <= _PROV_CONST_ONLY_RAW):
                            p = pc_r
                        else:
                            ca_3r = _make_computed_atom(
                                op_nm_3r,
                                pb,
                                pc_r,
                                l_zero=b_z,
                                r_zero=c_z,
                                l_neg1=(rb_i in cur_neg1),
                                r_neg1=(rc_i in cur_neg1),
                                l_neg=(rb_i in cur_negs),
                                r_neg=(rc_i in cur_negs),
                            )
                            p = frozenset({ca_3r, 'CONST_EXPR'}) if (_is_cexpr_prov(pb) and _is_cexpr_prov(pc_r)) else frozenset({ca_3r})
                cur_regs[a] = p
                _clear_flags(a)
                if (0x9B <= op <= 0xA5) or (0xAB <= op <= 0xAF):
                    cur_regs[a + 1] = p
                    _clear_flags(a + 1)
            elif 0xD0 <= op <= 0xD7:
                dst_a = buf[ipos + 1] & 0xF
                pb = cur_regs.get((buf[ipos + 1] >> 4) & 0xF)
                lit_h = _h(buf, ipos + 2)[0]
                op_nm_l16 = _PROV_DEX_LIT16[op]
                if op == 0xD7 and lit_h == 1 and pb and not (pb <= _PROV_CONST_ONLY_RAW):
                    cur_regs[dst_a] = pb
                elif op == 0xD0 and lit_h == 0 and pb:
                    cur_regs[dst_a] = pb
                else:
                    lit_p16 = frozenset({'NULL_ZERO' if lit_h == 0 else 'CONST'})
                    ca_l16 = _make_computed_atom(
                        op_nm_l16,
                        pb,
                        lit_p16,
                        l_zero=(pb == frozenset({'NULL_ZERO'})),
                        r_zero=(lit_h == 0),
                        r_neg1=(lit_h == -1),
                        r_neg=(lit_h < 0),
                    )
                    cur_regs[dst_a] = frozenset({ca_l16, 'CONST_EXPR'}) if _is_cexpr_prov(pb) else frozenset({ca_l16})
                _clear_flags(dst_a)
            else:
                last_res = None

            if idx_in_b == len(b_ins) - 1:
                for jt in jtargets:
                    tb_j = find_block(jt)
                    merge_into(tb_j, cur_regs, last_res, cur_ords)
                    _merge_const_flags(tb_j, cur_ones, cur_neg1, cur_negs)
                if falls and nu < insns_size:
                    fb_j = find_block(nu)
                    merge_into(fb_j, cur_regs, last_res, cur_ords)
                    _merge_const_flags(fb_j, cur_ones, cur_neg1, cur_negs)

    out_sites = [call_sites_at_u[u] for u in sorted(call_sites_at_u)]
    if d_cond_prov_of_blk:
        all_dcp = frozenset().union(*d_cond_prov_of_blk.values())
        if all_dcp:
            out_sites.append(('cond_provs', all_dcp))
    return tuple(out_sites)


_INLINE_MARKER = 'kotlin/jvm/internal/InlineMarker'
_INLINE_PAIR = (
    ('static', _INLINE_MARKER, 'finallyStart', '(I)V'),
    ('static', _INLINE_MARKER, 'finallyEnd', '(I)V'),
)


def _elided_unlock_markers(dex, method, records, dex_calls, jvm_calls):
    """Require two empty marker pairs for every distinct lock register.

    Check the input bytes independently of the decompiled source. Neither
    a missing definition nor a partial deletion is an equivalence proof.
    """
    owner = 'L' + _INLINE_MARKER + ';'
    if owner not in records or _INLINE_PAIR[0] not in dex_calls:
        return False
    if any(call[1] == _INLINE_MARKER for call in jvm_calls):
        return False
    calls = tuple(c for c in dex_calls if c[1] == _INLINE_MARKER)
    count = len(calls) // 4
    if not count or calls != _INLINE_PAIR * (2 * count):
        return False
    from droidasc.asc_client.constructions import empty_finally_markers
    from droidasc.asc_core.models.dvm_opcode import opcodes

    if not empty_finally_markers(records[owner][0]):
        return False
    buf, off = dex.buf, method._code_off
    if not off or _H(buf, off + 6)[0] < count:
        return False
    pc = off + 16
    end = pc + 2 * _I(buf, off + 12)[0]
    markers, exits, enters = [], [], []
    while pc < end:
        op = buf[pc]
        if op not in opcodes or (op == 0 and buf[pc + 1]):
            return False
        if op == 0x1d:
            enters.append(buf[pc + 1])
        elif op == 0x1e:
            exits.append((pc, buf[pc + 1]))
        elif op in (0x71, 0x77):
            target = dex.get_method(_H(buf, pc + 2)[0])
            if target.cls.fullname == owner:
                if op == 0x71:
                    if buf[pc + 1] >> 4 != 1:
                        return False
                    arg = buf[pc + 4] & 15
                else:
                    if buf[pc + 1] != 1:
                        return False
                    arg = _H(buf, pc + 4)[0]
                markers.append((pc, arg))
        pc += opcodes[op].oplen * 2
    return (
        len(enters) == len(set(enters)) == count
        and collections.Counter(reg for _, reg in exits) == collections.Counter(enters * 2)
        and len(markers) == len(calls) and len({arg for _, arg in markers}) == 1
        and all(markers[i * 2][0] == pos - 6 and markers[i * 2 + 1][0] == pos + 2
                for i, (pos, _) in enumerate(exits))
    )


def scan_dex_method_invokes(dex, method):
    """Return [(kind, owner_internal, name, desc)] for a tinydex DexMethod."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return None
    buf = dex.buf
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2
    pos = start
    invokes = []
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
        if op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
            midx = _H(buf, pos + 2)[0]
            dm = dex.get_method(midx)
            owner_desc = dm.cls.fullname
            owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
            proto = dm.prototype
            p_str = ''.join(p.descriptor for p in proto.parameters_type)
            r_str = dex.get_type(proto.return_type_idx).descriptor
            ikind = {
                0x6E: 'virtual', 0x74: 'virtual',
                0x6F: 'super',   0x75: 'super',
                0x70: 'direct',  0x76: 'direct',
                0x71: 'static',  0x77: 'static',
                0x72: 'interface', 0x78: 'interface',
            }[op]
            invokes.append((ikind, owner_int, dm.name, f'({p_str}){r_str}'))
            pos += 6
            continue
        known = dvm_opcodes.get(op)
        if known is None:
            break
        pos += known.oplen * 2
    return invokes


def _dex_has_monitor_exit(dex, method) -> bool:
    """Return True if a DEX method contains at least one monitor-exit (0x1E)."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return False
    buf = dex.buf
    insns_size = _I(buf, off + 12)[0]
    pos = off + 16
    end = pos + insns_size * 2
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
        if op == 0x1E:
            return True
        known = dvm_opcodes.get(op)
        if known is None:
            break
        pos += known.oplen * 2
    return False


def _read_uleb128(buf, pos: int):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _s32_val(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def _s64_val(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v >= 0x8000000000000000 else v


def _scan_dex_reachable_invokes(dex, method, const_sfield_fn, is_checked_exc_fn):
    """Return (reachable_invokes, all_invokes) using sound JLS constant-folding & checked-catch reachability.

    Only prunes:
      1. Branch arms statically proven unreachable from literal constants or JLS §15.28
         compile-time constant `static final` primitive fields (never written in `<clinit>`
         and never live-read via `getstatic` in `.class`).
      2. Catch handlers for provably checked exceptions whose reachable `try` instructions
         contain zero `invoke-*` or `athrow` opcodes (non-invoke/non-athrow Dalvik ops
         cannot throw checked exceptions).
    """
    import math
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return [], []
    buf = dex.buf
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    if insns_size == 0:
        return [], []
    start = off + 16
    end = start + insns_size * 2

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
                t_idx, hp = _read_uleb128(buf, hp)
                h_addr, hp = _read_uleb128(buf, hp)
                h_pairs.append((dex.get_type(t_idx).descriptor, h_addr))
                leaders.add(h_addr)
            if h_size <= 0:
                ca_addr, hp = _read_uleb128(buf, hp)
                h_pairs.append((None, ca_addr))
                leaders.add(ca_addr)
            leaders.add(s_addr)
            if s_addr + i_cnt < insns_size:
                leaders.add(s_addr + i_cnt)
            tries_list.append((s_addr, s_addr + i_cnt, tuple(h_pairs)))

    insns = []
    pos = start
    while pos < end:
        u = (pos - start) // 2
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
        known = dvm_opcodes.get(op)
        if known is None:
            break
        nu = u + known.oplen
        insns.append((u, nu, op, pos))
        if op == 0x28:
            t = u + _b(buf, pos + 1)[0]
            leaders.add(t)
            if nu < insns_size:
                leaders.add(nu)
        elif op == 0x29:
            t = u + _h(buf, pos + 2)[0]
            leaders.add(t)
            if nu < insns_size:
                leaders.add(nu)
        elif op == 0x2A:
            t = u + _i(buf, pos + 2)[0]
            leaders.add(t)
            if nu < insns_size:
                leaders.add(nu)
        elif 0x32 <= op <= 0x3D:
            t = u + _h(buf, pos + 2)[0]
            leaders.add(t)
            if nu < insns_size:
                leaders.add(nu)
        elif op in (0x2B, 0x2C):
            rel = _i(buf, pos + 2)[0]
            p_off = start + (u + rel) * 2
            if start <= p_off < end:
                cnt = _H(buf, p_off + 2)[0]
                if op == 0x2B:
                    for k in range(cnt):
                        if p_off + 8 + 4 * k + 4 <= end:
                            leaders.add(u + _i(buf, p_off + 8 + 4 * k)[0])
                else:
                    for k in range(cnt):
                        if p_off + 4 + 4 * cnt + 4 * k + 4 <= end:
                            leaders.add(u + _i(buf, p_off + 4 + 4 * cnt + 4 * k)[0])
            if nu < insns_size:
                leaders.add(nu)
        elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
            if nu < insns_size:
                leaders.add(nu)
        pos += known.oplen * 2

    unit_to_idx = {u: idx for idx, (u, _, _, _) in enumerate(insns)}
    sorted_leaders = sorted(u for u in leaders if u in unit_to_idx)
    if not sorted_leaders:
        return [], []
    leader_to_bi = {u: bi for bi, u in enumerate(sorted_leaders)}
    blocks = []
    for bi, lu in enumerate(sorted_leaders):
        lo = unit_to_idx[lu]
        hi = unit_to_idx[sorted_leaders[bi + 1]] if bi + 1 < len(sorted_leaders) else len(insns)
        blocks.append(insns[lo:hi])

    def _kill_dst(st, op, ipos):
        if op in (0x0A, 0x0C, 0x0D, 0x1A, 0x1B, 0x1C, 0x1F, 0x22, 0x23, 0x26):
            st.pop(buf[ipos + 1], None)
        elif op == 0x0B:
            r = buf[ipos + 1]
            st.pop(r, None)
            st.pop(r + 1, None)
        elif op in (0x20, 0x21):
            st.pop(buf[ipos + 1] & 0xF, None)
        elif 0x44 <= op <= 0x4A:
            r = buf[ipos + 1]
            st.pop(r, None)
            if op == 0x45:
                st.pop(r + 1, None)
        elif 0x52 <= op <= 0x58:
            r = buf[ipos + 1] & 0xF
            st.pop(r, None)
            if op == 0x53:
                st.pop(r + 1, None)
        elif 0x7B <= op <= 0x8F:
            r = buf[ipos + 1] & 0xF
            st.pop(r, None)
            if op in (0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x89, 0x8B):
                st.pop(r + 1, None)
        elif 0x90 <= op <= 0xAF:
            r = buf[ipos + 1]
            st.pop(r, None)
            if (0x9B <= op <= 0xA5) or (0xAB <= op <= 0xAF):
                st.pop(r + 1, None)
        elif 0xB0 <= op <= 0xCF:
            r = buf[ipos + 1] & 0xF
            st.pop(r, None)
            if (0xBB <= op <= 0xC5) or (0xCB <= op <= 0xCF):
                st.pop(r + 1, None)
        elif 0xD0 <= op <= 0xE2:
            st.pop(buf[ipos + 1] & 0xF, None)

    def _f32_from_i32(iv: int) -> float:
        return struct.unpack('<f', struct.pack('<I', iv & 0xFFFFFFFF))[0]

    def _f64_from_i64(lv: int) -> float:
        return struct.unpack('<d', struct.pack('<Q', lv & 0xFFFFFFFFFFFFFFFF))[0]

    def _i32_from_f32(fv: float) -> int:
        return _s32_val(struct.unpack('<I', struct.pack('<f', fv))[0])

    def _i64_from_f64(dv: float) -> int:
        return _s64_val(struct.unpack('<Q', struct.pack('<d', dv))[0])

    entry_state = {}
    reachable_bis = set()
    worklist = collections.deque()

    def _enqueue(target_u, out_st):
        bi = leader_to_bi.get(target_u)
        if bi is None:
            return
        if bi not in entry_state:
            entry_state[bi] = dict(out_st)
            reachable_bis.add(bi)
            worklist.append(bi)
        else:
            prev = entry_state[bi]
            changed = False
            for r in list(prev.keys()):
                if r not in out_st or out_st[r] != prev[r]:
                    del prev[r]
                    changed = True
            if changed:
                worklist.append(bi)

    _enqueue(0, {})
    while worklist:
        bi = worklist.popleft()
        st = dict(entry_state[bi])
        blk = blocks[bi]
        falls_through = True
        for u, nu, op, ipos in blk:
            # Propagate exception edges for any active try range covering unit u.
            if tries_list:
                can_throw_checked = (0x6E <= op <= 0x78) or op == 0x27
                for s_a, e_a, h_pairs in tries_list:
                    if s_a <= u < e_a:
                        for etype, h_u in h_pairs:
                            if etype is None or not is_checked_exc_fn(etype):
                                _enqueue(h_u, {})
                            elif can_throw_checked:
                                _enqueue(h_u, {})
            # Abstract constant transfer.
            if op == 0x12:
                b1 = buf[ipos + 1]
                r = b1 & 0xF
                val = (b1 >> 4)
                if val >= 8:
                    val -= 16
                st[r] = ('I', val)
            elif op == 0x13:
                st[buf[ipos + 1]] = ('I', _h(buf, ipos + 2)[0])
            elif op == 0x14:
                st[buf[ipos + 1]] = ('I', _i(buf, ipos + 2)[0])
            elif op == 0x15:
                st[buf[ipos + 1]] = ('I', _s32_val(_H(buf, ipos + 2)[0] << 16))
            elif op == 0x16:
                r = buf[ipos + 1]
                st[r] = ('J', _h(buf, ipos + 2)[0])
                st.pop(r + 1, None)
            elif op == 0x17:
                r = buf[ipos + 1]
                st[r] = ('J', _i(buf, ipos + 2)[0])
                st.pop(r + 1, None)
            elif op == 0x18:
                r = buf[ipos + 1]
                st[r] = ('J', struct.unpack_from('<q', buf, ipos + 2)[0])
                st.pop(r + 1, None)
            elif op == 0x19:
                r = buf[ipos + 1]
                st[r] = ('J', _s64_val(_H(buf, ipos + 2)[0] << 48))
                st.pop(r + 1, None)
            elif op in (0x01, 0x07):
                b1 = buf[ipos + 1]
                dst, src = b1 & 0xF, (b1 >> 4) & 0xF
                if src in st:
                    st[dst] = st[src]
                else:
                    st.pop(dst, None)
            elif op in (0x02, 0x08):
                dst, src = buf[ipos + 1], _H(buf, ipos + 2)[0]
                if src in st:
                    st[dst] = st[src]
                else:
                    st.pop(dst, None)
            elif op in (0x03, 0x09):
                dst, src = _H(buf, ipos + 2)[0], _H(buf, ipos + 4)[0]
                if src in st:
                    st[dst] = st[src]
                else:
                    st.pop(dst, None)
            elif op == 0x04:
                b1 = buf[ipos + 1]
                dst, src = b1 & 0xF, (b1 >> 4) & 0xF
                if src in st:
                    st[dst] = st[src]
                else:
                    st.pop(dst, None)
                st.pop(dst + 1, None)
            elif op == 0x05:
                dst, src = buf[ipos + 1], _H(buf, ipos + 2)[0]
                if src in st:
                    st[dst] = st[src]
                else:
                    st.pop(dst, None)
                st.pop(dst + 1, None)
            elif op == 0x06:
                dst, src = _H(buf, ipos + 2)[0], _H(buf, ipos + 4)[0]
                if src in st:
                    st[dst] = st[src]
                else:
                    st.pop(dst, None)
                st.pop(dst + 1, None)
            elif 0x60 <= op <= 0x66:
                r = buf[ipos + 1]
                df_s = dex.get_field(_H(buf, ipos + 2)[0])
                fo_sd = df_s.cls.fullname
                fo_si = fo_sd[1:-1] if fo_sd.startswith('L') else fo_sd
                cst = const_sfield_fn(fo_si, df_s.name, df_s.type.descriptor) if const_sfield_fn else None
                if cst is not None:
                    st[r] = cst
                else:
                    st.pop(r, None)
                if op == 0x61:
                    st.pop(r + 1, None)
            elif op == 0x7B:
                b1 = buf[ipos + 1]
                dst, src = b1 & 0xF, (b1 >> 4) & 0xF
                sv = st.get(src)
                if sv is not None and sv[0] == 'I':
                    st[dst] = ('I', _s32_val(-sv[1]))
                else:
                    st.pop(dst, None)
            elif op in (0x81, 0x82, 0x83, 0x84, 0x87, 0x89, 0x8A, 0x8C, 0x8D, 0x8E, 0x8F):
                b1 = buf[ipos + 1]
                dst, src = b1 & 0xF, (b1 >> 4) & 0xF
                sv = st.get(src)
                res_v = None
                if sv is not None:
                    if op == 0x81 and sv[0] == 'I':
                        res_v = ('J', sv[1])
                    elif op == 0x82 and sv[0] == 'I':
                        res_v = ('I', _i32_from_f32(float(sv[1])))
                    elif op == 0x83 and sv[0] == 'I':
                        res_v = ('J', _i64_from_f64(float(sv[1])))
                    elif op == 0x84 and sv[0] == 'J':
                        res_v = ('I', _s32_val(sv[1]))
                    elif op == 0x89 and sv[0] == 'I':
                        res_v = ('J', _i64_from_f64(_f32_from_i32(sv[1])))
                    elif op == 0x8C and sv[0] == 'J':
                        try:
                            res_v = ('I', _i32_from_f32(_f64_from_i64(sv[1])))
                        except OverflowError:
                            res_v = None
                    elif op == 0x8D and sv[0] == 'I':
                        b8 = sv[1] & 0xFF
                        res_v = ('I', b8 - 256 if b8 >= 128 else b8)
                    elif op == 0x8E and sv[0] == 'I':
                        res_v = ('I', sv[1] & 0xFFFF)
                    elif op == 0x8F and sv[0] == 'I':
                        s16 = sv[1] & 0xFFFF
                        res_v = ('I', s16 - 65536 if s16 >= 32768 else s16)
                if res_v is not None:
                    st[dst] = res_v
                else:
                    st.pop(dst, None)
                if op in (0x81, 0x83, 0x89):
                    st.pop(dst + 1, None)
            elif op in (0xDD, 0xDF):
                dst, src = buf[ipos + 1], buf[ipos + 2]
                lit = _b(buf, ipos + 3)[0]
                sv = st.get(src)
                if sv is not None and sv[0] == 'I':
                    nv = (sv[1] & lit) if op == 0xDD else (sv[1] ^ lit)
                    st[dst] = ('I', _s32_val(nv))
                else:
                    st.pop(dst, None)
            elif 0x2D <= op <= 0x31:
                dst, r1, r2 = buf[ipos + 1], buf[ipos + 2], buf[ipos + 3]
                v1, v2 = st.get(r1), st.get(r2)
                cmp_res = None
                if op in (0x2D, 0x2E) and v1 and v2 and v1[0] == 'I' and v2[0] == 'I':
                    f1, f2 = _f32_from_i32(v1[1]), _f32_from_i32(v2[1])
                    if math.isnan(f1) or math.isnan(f2):
                        cmp_res = -1 if op == 0x2D else 1
                    else:
                        cmp_res = -1 if f1 < f2 else (1 if f1 > f2 else 0)
                elif op in (0x2F, 0x30) and v1 and v2 and v1[0] == 'J' and v2[0] == 'J':
                    d1, d2 = _f64_from_i64(v1[1]), _f64_from_i64(v2[1])
                    if math.isnan(d1) or math.isnan(d2):
                        cmp_res = -1 if op == 0x2F else 1
                    else:
                        cmp_res = -1 if d1 < d2 else (1 if d1 > d2 else 0)
                elif op == 0x31 and v1 and v2 and v1[0] == 'J' and v2[0] == 'J':
                    cmp_res = -1 if v1[1] < v2[1] else (1 if v1[1] > v2[1] else 0)
                if cmp_res is not None:
                    st[dst] = ('I', cmp_res)
                else:
                    st.pop(dst, None)
            elif op == 0x28:
                _enqueue(u + _b(buf, ipos + 1)[0], st)
                falls_through = False
            elif op == 0x29:
                _enqueue(u + _h(buf, ipos + 2)[0], st)
                falls_through = False
            elif op == 0x2A:
                _enqueue(u + _i(buf, ipos + 2)[0], st)
                falls_through = False
            elif 0x32 <= op <= 0x37:
                b1 = buf[ipos + 1]
                r1, r2 = b1 & 0xF, (b1 >> 4) & 0xF
                tgt = u + _h(buf, ipos + 2)[0]
                v1, v2 = st.get(r1), st.get(r2)
                taken = None
                if v1 is not None and v2 is not None and v1[0] == 'I' and v2[0] == 'I':
                    a, b = v1[1], v2[1]
                    taken = (
                        a == b if op == 0x32 else
                        a != b if op == 0x33 else
                        a < b if op == 0x34 else
                        a >= b if op == 0x35 else
                        a > b if op == 0x36 else
                        a <= b
                    )
                if taken is True:
                    _enqueue(tgt, st)
                    falls_through = False
                elif taken is False:
                    pass
                else:
                    _enqueue(tgt, st)
            elif 0x38 <= op <= 0x3D:
                r1 = buf[ipos + 1]
                tgt = u + _h(buf, ipos + 2)[0]
                v1 = st.get(r1)
                taken = None
                if v1 is not None and v1[0] == 'I':
                    a = v1[1]
                    taken = (
                        a == 0 if op == 0x38 else
                        a != 0 if op == 0x39 else
                        a < 0 if op == 0x3A else
                        a >= 0 if op == 0x3B else
                        a > 0 if op == 0x3C else
                        a <= 0
                    )
                if taken is True:
                    _enqueue(tgt, st)
                    falls_through = False
                elif taken is False:
                    pass
                else:
                    _enqueue(tgt, st)
            elif op in (0x2B, 0x2C):
                rel = _i(buf, ipos + 2)[0]
                p_off = start + (u + rel) * 2
                if start <= p_off < end:
                    cnt = _H(buf, p_off + 2)[0]
                    if op == 0x2B:
                        for k in range(cnt):
                            if p_off + 8 + 4 * k + 4 <= end:
                                _enqueue(u + _i(buf, p_off + 8 + 4 * k)[0], st)
                    else:
                        for k in range(cnt):
                            if p_off + 4 + 4 * cnt + 4 * k + 4 <= end:
                                _enqueue(u + _i(buf, p_off + 4 + 4 * cnt + 4 * k)[0], st)
            elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
                falls_through = False
            else:
                _kill_dst(st, op, ipos)
        if falls_through and blk:
            _enqueue(blk[-1][1], st)

    all_invokes = []
    reach_invokes = []
    for bi, blk in enumerate(blocks):
        is_reach = bi in reachable_bis
        for _, _, op, ipos in blk:
            if op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                midx = _H(buf, ipos + 2)[0]
                dm_i = dex.get_method(midx)
                owner_desc = dm_i.cls.fullname
                owner_int = owner_desc[1:-1] if owner_desc.startswith('L') else owner_desc
                proto = dm_i.prototype
                p_str = ''.join(p.descriptor for p in proto.parameters_type)
                r_str = dex.get_type(proto.return_type_idx).descriptor
                ikind = {
                    0x6E: 'virtual', 0x74: 'virtual',
                    0x6F: 'super',   0x75: 'super',
                    0x70: 'direct',  0x76: 'direct',
                    0x71: 'static',  0x77: 'static',
                    0x72: 'interface', 0x78: 'interface',
                }[op]
                item = (ikind, owner_int, dm_i.name, f'({p_str}){r_str}')
                all_invokes.append(item)
                if is_reach:
                    reach_invokes.append(item)
    return reach_invokes, all_invokes


def _sb_segs_add_lit(segs: tuple, lit_u16: bytes) -> tuple:
    return segs + (('LIT', lit_u16),)


def _sb_segs_add_dyn(segs: tuple, cat: str) -> tuple:
    return segs + (('DYN', cat),)


def _sb_segs_splice(outer_segs: tuple, inner_segs: tuple) -> tuple:
    return outer_segs + inner_segs


def _empty_dex_sb_info():
    return {
        'const_str_inits': 0,
        'nested_sb_inits': 0,
        'const_ref_appends': 0,
        'empty_const_appends': 0,
        'nested_sb_appends': 0,
        'complete_chains': [],
    }


def _merge_dex_sb_info(dst: dict, src: dict):
    for k in (
        'const_str_inits',
        'nested_sb_inits',
        'const_ref_appends',
        'empty_const_appends',
        'nested_sb_appends',
    ):
        dst[k] += src[k]
    dst['complete_chains'].extend(src['complete_chains'])


def scan_dex_sb_info(dex, method, const_str_lookup=None, str_cache: dict = None):
    """Extract StringBuilder literal/nested arguments and canonical chain segment sets."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return _empty_dex_sb_info()
    if str_cache is None:
        str_cache = {}
    buf = dex.buf
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    if insns_size == 0:
        return _empty_dex_sb_info()
    start = off + 16
    end = start + insns_size * 2

    leaders = {0}
    tries_list = []
    if tries_size > 0:
        tries_pos = end + (2 if insns_size % 2 else 0)
        handlers_base = tries_pos + 8 * tries_size
        for k in range(tries_size):
            t_start = _I(buf, tries_pos + 8 * k)[0]
            t_cnt = _H(buf, tries_pos + 8 * k + 4)[0]
            h_off = _H(buf, tries_pos + 8 * k + 6)[0]
            if 0 <= t_start < insns_size:
                leaders.add(t_start)
            if 0 <= t_start + t_cnt < insns_size:
                leaders.add(t_start + t_cnt)
            hp = handlers_base + h_off
            h_sz, hp = _read_sleb(buf, hp)
            h_addrs = []
            for _ in range(abs(h_sz)):
                _, hp = _read_uleb(buf, hp)
                h_addr, hp = _read_uleb(buf, hp)
                if 0 <= h_addr < insns_size:
                    leaders.add(h_addr)
                    h_addrs.append(h_addr)
            if h_sz <= 0:
                ca_addr, hp = _read_uleb(buf, hp)
                if 0 <= ca_addr < insns_size:
                    leaders.add(ca_addr)
                    h_addrs.append(ca_addr)
            tries_list.append((t_start, t_start + t_cnt, tuple(h_addrs)))

    pos = start
    insns = []
    has_sb = False
    while pos < end:
        u = (pos - start) // 2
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
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op == 0x29:
            t = u + _h(buf, pos + 2)[0]
            jtargets = (t,)
            falls = False
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op == 0x2A:
            t = u + _i(buf, pos + 2)[0]
            jtargets = (t,)
            falls = False
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif 0x32 <= op <= 0x3D:
            t = u + _h(buf, pos + 2)[0]
            jtargets = (t,)
            leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x2B, 0x2C):
            pay_rel = _i(buf, pos + 2)[0]
            pay_pos = start + (u + pay_rel) * 2
            sw_t = []
            if start <= pay_pos < end and buf[pay_pos] == 0:
                pkind, pcnt = buf[pay_pos + 1], _H(buf, pay_pos + 2)[0]
                if pkind == 1:
                    for k in range(pcnt):
                        sw_t.append(u + _i(buf, pay_pos + 8 + 4 * k)[0])
                elif pkind == 2:
                    for k in range(pcnt):
                        sw_t.append(u + _i(buf, pay_pos + 4 + 4 * pcnt + 4 * k)[0])
            jtargets = tuple(set(sw_t))
            for t in jtargets:
                leaders.add(t)
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x0E, 0x0F, 0x10, 0x11, 0x27):
            falls = False
            if u + ulen < insns_size:
                leaders.add(u + ulen)
        elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
            if dex.get_method(_H(buf, pos + 2)[0]).cls.fullname == 'Ljava/lang/StringBuilder;':
                has_sb = True
        insns.append((u, u + ulen, pos, op, jtargets, falls))
        pos += ulen * 2

    if not has_sb or not insns:
        return _empty_dex_sb_info()

    s_leaders = sorted(l for l in leaders if 0 <= l < insns_size)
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

    block_insns = [[] for _ in b_ranges]
    bi_cur = 0
    for item in insns:
        while bi_cur + 1 < len(b_ranges) and item[0] >= b_ranges[bi_cur + 1][0]:
            bi_cur += 1
        block_insns[bi_cur].append(item)

    def _join_val(a, b):
        return a if a == b else 'DYN'

    in_states = {0: ({}, 'DYN')}
    work = collections.deque([0])
    in_work = {0}
    site_records = {}

    def merge_into(target_bi, new_regs, new_res):
        if target_bi is None:
            return
        prev = in_states.get(target_bi)
        if prev is None:
            in_states[target_bi] = (dict(new_regs), new_res)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)
            return
        old_regs, old_res = prev
        changed = False
        merged_regs = dict(old_regs)
        for k in set(old_regs) | set(new_regs):
            mj = _join_val(old_regs.get(k, 'DYN'), new_regs.get(k, 'DYN'))
            if k not in old_regs or mj != old_regs[k]:
                merged_regs[k] = mj
                changed = True
        merged_res = _join_val(old_res, new_res)
        if merged_res != old_res:
            changed = True
        if changed:
            in_states[target_bi] = (merged_regs, merged_res)
            if target_bi not in in_work:
                in_work.add(target_bi)
                work.append(target_bi)

    def _replace_sb_aliases(regs_dict, old_val, new_val):
        for rk, rv in list(regs_dict.items()):
            if rv == old_val:
                regs_dict[rk] = new_val

    while work:
        bi = work.popleft()
        in_work.discard(bi)
        in_regs, in_res = in_states[bi]
        cur_regs = dict(in_regs)
        last_res = in_res
        b_ins = block_insns[bi]

        for idx_in_b, (u, nu, ipos, op, jtargets, falls) in enumerate(b_ins):
            no_throw = (
                op == 0x00
                or (0x01 <= op <= 0x19)
                or (0x28 <= op <= 0x3D)
                or (0x7B <= op <= 0x92)
                or (0x95 <= op <= 0xB2)
                or (0xB5 <= op <= 0xDA)
                or (0xDD <= op <= 0xE2)
            )
            if tries_list and not no_throw:
                for ts, te, h_addrs in tries_list:
                    if ts <= u < te:
                        for h_addr in h_addrs:
                            merge_into(find_block(h_addr), cur_regs, 'DYN')

            if op == 0x00 or op in (0x0E, 0x0F, 0x10, 0x11, 0x1D, 0x1E, 0x26, 0x27) or (0x28 <= op <= 0x3D):
                pass
            elif op == 0x1F:
                a = buf[ipos + 1]
                tdesc = dex.get_type(_H(buf, ipos + 2)[0]).descriptor
                if tdesc not in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;', 'Ljava/lang/Object;'):
                    cur_regs[a] = 'DYN'
            elif op in (0x01, 0x04, 0x07):
                a = buf[ipos + 1] & 0xF
                b = (buf[ipos + 1] >> 4) & 0xF
                cur_regs[a] = cur_regs.get(b, 'DYN') if op == 0x07 else 'DYN'
                if op == 0x04:
                    cur_regs[a + 1] = 'DYN'
            elif op in (0x02, 0x05, 0x08):
                a = buf[ipos + 1]
                b = _H(buf, ipos + 2)[0]
                cur_regs[a] = cur_regs.get(b, 'DYN') if op == 0x08 else 'DYN'
                if op == 0x05:
                    cur_regs[a + 1] = 'DYN'
            elif op in (0x03, 0x06, 0x09):
                a = _H(buf, ipos + 2)[0]
                b = _H(buf, ipos + 4)[0]
                cur_regs[a] = cur_regs.get(b, 'DYN') if op == 0x09 else 'DYN'
                if op == 0x06:
                    cur_regs[a + 1] = 'DYN'
            elif op in (0x0A, 0x0B, 0x0C):
                a = buf[ipos + 1]
                cur_regs[a] = last_res if op == 0x0C else 'DYN'
                if op == 0x0B:
                    cur_regs[a + 1] = 'DYN'
            elif op == 0x0D:
                cur_regs[buf[ipos + 1]] = 'DYN'
            elif op == 0x12:
                cur_regs[buf[ipos + 1] & 0xF] = 'DYN'
            elif op in (0x13, 0x14, 0x15, 0x1C, 0xFE, 0xFF):
                cur_regs[buf[ipos + 1]] = 'DYN'
            elif op in (0x16, 0x17, 0x18, 0x19):
                a = buf[ipos + 1]
                cur_regs[a] = cur_regs[a + 1] = 'DYN'
            elif op == 0x1A:
                cur_regs[buf[ipos + 1]] = ('STR', _get_dex_raw_u16(dex, _H(buf, ipos + 2)[0], str_cache))
            elif op == 0x1B:
                cur_regs[buf[ipos + 1]] = ('STR', _get_dex_raw_u16(dex, _I(buf, ipos + 2)[0], str_cache))
            elif op in (0x20, 0x21, 0x23):
                cur_regs[buf[ipos + 1] & 0xF] = 'DYN'
            elif op == 0x22:
                a = buf[ipos + 1]
                tdesc = dex.get_type(_H(buf, ipos + 2)[0]).descriptor
                cur_regs[a] = ('SB_UNINIT', u) if tdesc == 'Ljava/lang/StringBuilder;' else 'DYN'
            elif op in (0x24, 0x25):
                last_res = 'DYN'
            elif 0x44 <= op <= 0x4A:
                a = buf[ipos + 1]
                cur_regs[a] = 'DYN'
                if op == 0x45:
                    cur_regs[a + 1] = 'DYN'
            elif (0x4B <= op <= 0x51) or (0x59 <= op <= 0x5F) or (0x67 <= op <= 0x6D):
                pass
            elif 0x52 <= op <= 0x58:
                a = buf[ipos + 1] & 0xF
                cur_regs[a] = 'DYN'
                if op == 0x53:
                    cur_regs[a + 1] = 'DYN'
            elif 0x60 <= op <= 0x66:
                a = buf[ipos + 1]
                val = 'DYN'
                if op == 0x62 and const_str_lookup is not None:
                    df = dex.get_field(_H(buf, ipos + 2)[0])
                    if df.type.descriptor == 'Ljava/lang/String;':
                        fo_d = df.cls.fullname
                        fo_i = fo_d[1:-1] if fo_d.startswith('L') else fo_d
                        c_u16 = const_str_lookup(fo_i, df.name)
                        if c_u16 is not None:
                            val = ('STR', c_u16)
                cur_regs[a] = val
                if op == 0x61:
                    cur_regs[a + 1] = 'DYN'
            elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                dm_c = dex.get_method(_H(buf, ipos + 2)[0])
                owner_desc = dm_c.cls.fullname
                if op <= 0x72:
                    argc = (buf[ipos + 1] >> 4) & 0xF
                    g = buf[ipos + 1] & 0xF
                    w = _H(buf, ipos + 4)[0]
                    arg_regs = [w & 0xF, (w >> 4) & 0xF, (w >> 8) & 0xF, (w >> 12) & 0xF, g][:argc]
                else:
                    argc = buf[ipos + 1]
                    c0 = _H(buf, ipos + 4)[0]
                    arg_regs = list(range(c0, c0 + argc))

                last_res = 'DYN'
                if owner_desc == 'Ljava/lang/StringBuilder;' and arg_regs:
                    proto = dm_c.prototype
                    p_str = ''.join(p.descriptor for p in proto.parameters_type)
                    r_str = dex.get_type(proto.return_type_idx).descriptor
                    cdesc = f'({p_str}){r_str}'
                    m_nm = dm_c.name
                    recv_v = cur_regs.get(arg_regs[0], 'DYN')
                    arg1_v = cur_regs.get(arg_regs[1], 'DYN') if len(arg_regs) >= 2 else 'DYN'

                    if m_nm == '<init>':
                        if cdesc == '()V':
                            if isinstance(recv_v, tuple) and recv_v[0] == 'SB_UNINIT':
                                _replace_sb_aliases(
                                    cur_regs, recv_v, ('SB', recv_v[1], frozenset({()}))
                                )
                            site_records[u] = ('init_empty',)
                        elif cdesc == '(Ljava/lang/String;)V':
                            if isinstance(arg1_v, tuple) and arg1_v[0] == 'STR':
                                site_records[u] = ('init_const_str',)
                                if isinstance(recv_v, tuple) and recv_v[0] == 'SB_UNINIT':
                                    _replace_sb_aliases(
                                        cur_regs, recv_v, ('SB', recv_v[1], frozenset({(('LIT', arg1_v[1]),)}))
                                    )
                            elif isinstance(arg1_v, tuple) and arg1_v[0] == 'SB_STR':
                                site_records[u] = ('init_nested_sb',)
                                if isinstance(recv_v, tuple) and recv_v[0] == 'SB_UNINIT':
                                    _replace_sb_aliases(
                                        cur_regs, recv_v, ('SB', recv_v[1], arg1_v[2])
                                    )
                            else:
                                site_records[u] = ('init_dyn',)
                                if isinstance(recv_v, tuple) and recv_v[0] == 'SB_UNINIT':
                                    _replace_sb_aliases(cur_regs, recv_v, 'DYN')
                        else:
                            site_records[u] = ('init_other',)
                            if isinstance(recv_v, tuple) and recv_v[0] == 'SB_UNINIT':
                                _replace_sb_aliases(cur_regs, recv_v, 'DYN')
                    elif m_nm == 'append':
                        prim_cat = _SB_PRIM_APPEND_CATS.get(cdesc)
                        if prim_cat is not None:
                            if isinstance(recv_v, tuple) and recv_v[0] == 'SB':
                                nxt_set = frozenset(
                                    _sb_segs_add_dyn(s, prim_cat) for s in recv_v[2] if len(s) <= 512
                                )
                                nxt_v = ('SB', recv_v[1], nxt_set) if nxt_set else 'DYN'
                                _replace_sb_aliases(cur_regs, recv_v, nxt_v)
                                last_res = nxt_v
                        elif cdesc in _SB_REF_APPEND_DESCS:
                            if isinstance(arg1_v, tuple) and arg1_v[0] == 'STR':
                                site_records[u] = ('append_const_str', len(arg1_v[1]) == 0)
                                if isinstance(recv_v, tuple) and recv_v[0] == 'SB':
                                    nxt_set = frozenset(
                                        _sb_segs_add_lit(s, arg1_v[1]) for s in recv_v[2] if len(s) <= 512
                                    )
                                    nxt_v = ('SB', recv_v[1], nxt_set) if nxt_set else 'DYN'
                                    _replace_sb_aliases(cur_regs, recv_v, nxt_v)
                                    last_res = nxt_v
                            elif isinstance(arg1_v, tuple) and arg1_v[0] == 'SB_STR':
                                site_records[u] = ('append_nested_sb',)
                                if isinstance(recv_v, tuple) and recv_v[0] == 'SB':
                                    cands = []
                                    for s in recv_v[2]:
                                        if len(s) <= 512:
                                            cands.append(_sb_segs_add_dyn(s, 'REF'))
                                            for iv in arg1_v[2]:
                                                if len(s) + len(iv) <= 512:
                                                    cands.append(_sb_segs_splice(s, iv))
                                    nxt_set = frozenset(cands[:12])
                                    nxt_v = ('SB', recv_v[1], nxt_set) if nxt_set else 'DYN'
                                    _replace_sb_aliases(cur_regs, recv_v, nxt_v)
                                    last_res = nxt_v
                            else:
                                site_records[u] = ('append_dyn_ref',)
                                if isinstance(recv_v, tuple) and recv_v[0] == 'SB':
                                    nxt_set = frozenset(
                                        _sb_segs_add_dyn(s, 'REF') for s in recv_v[2] if len(s) <= 512
                                    )
                                    nxt_v = ('SB', recv_v[1], nxt_set) if nxt_set else 'DYN'
                                    _replace_sb_aliases(cur_regs, recv_v, nxt_v)
                                    last_res = nxt_v
                        else:
                            site_records[u] = ('append_other',)
                            if isinstance(recv_v, tuple) and recv_v[0] == 'SB':
                                _replace_sb_aliases(cur_regs, recv_v, 'DYN')
                    elif m_nm == 'toString' and cdesc == '()Ljava/lang/String;':
                        if isinstance(recv_v, tuple) and recv_v[0] == 'SB':
                            site_records[u] = ('tostr_chain', recv_v[2])
                            last_res = ('SB_STR', recv_v[1], recv_v[2])
                        else:
                            site_records[u] = ('tostr_dyn',)
                    else:
                        if isinstance(recv_v, tuple) and recv_v[0] in ('SB', 'SB_UNINIT'):
                            _replace_sb_aliases(cur_regs, recv_v, 'DYN')
                else:
                    # Any non-StringBuilder call passing an SB instance invalidates straight-line folding
                    for ar in arg_regs:
                        av = cur_regs.get(ar)
                        if isinstance(av, tuple) and av[0] in ('SB', 'SB_UNINIT'):
                            _replace_sb_aliases(cur_regs, av, 'DYN')
            elif (0x7B <= op <= 0x8F) or (0xB0 <= op <= 0xCF):
                a = buf[ipos + 1] & 0xF
                cur_regs[a] = 'DYN'
                if (
                    op in (0x7D, 0x7E, 0x80, 0x81, 0x83, 0x86, 0x88, 0x89, 0x8B)
                    or (0xBB <= op <= 0xC5)
                    or (0xCB <= op <= 0xCF)
                ):
                    cur_regs[a + 1] = 'DYN'
            elif (0x90 <= op <= 0xAF) or (0xD8 <= op <= 0xE2) or (0x2D <= op <= 0x31):
                a = buf[ipos + 1]
                cur_regs[a] = 'DYN'
                if (0x9B <= op <= 0xA5) or (0xAB <= op <= 0xAF):
                    cur_regs[a + 1] = 'DYN'
            elif 0xD0 <= op <= 0xD7:
                cur_regs[buf[ipos + 1] & 0xF] = 'DYN'
            else:
                last_res = 'DYN'

            if idx_in_b == len(b_ins) - 1:
                for jt in jtargets:
                    merge_into(find_block(jt), cur_regs, last_res)
                if falls and nu < insns_size:
                    merge_into(find_block(nu), cur_regs, last_res)

    info = _empty_dex_sb_info()
    for u in sorted(site_records):
        rec = site_records[u]
        tag = rec[0]
        if tag == 'init_const_str':
            info['const_str_inits'] += 1
        elif tag == 'init_nested_sb':
            info['nested_sb_inits'] += 1
        elif tag == 'append_const_str':
            info['const_ref_appends'] += 1
            if rec[1]:
                info['empty_const_appends'] += 1
        elif tag == 'append_nested_sb':
            info['nested_sb_appends'] += 1
        elif tag == 'tostr_chain':
            info['complete_chains'].append(rec[1])
    return info


def _count_bare_dex_news(dex, method) -> int:
    """Count `new-instance` opcodes in `method` that have no matching `<init>` call."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = method._code_off
    if off == 0:
        return 0
    buf = dex.buf
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2
    pos = start
    news = 0
    inits = 0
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
        if op == 0x22:
            news += 1
        elif op in (0x70, 0x76):
            midx = _H(buf, pos + 2)[0]
            if dex.get_method(midx).name == '<init>':
                inits += 1
        known = dvm_opcodes.get(op)
        if known is None:
            break
        pos += known.oplen * 2
    non_self_inits = max(0, inits - (1 if method.name == '<init>' else 0))
    return max(0, news - non_self_inits)


def _read_dex_inputs(target: str, dex_arg: str):
    """Return ([(entry_name, bytes)], siblings_or_None) for an APK or standalone DEX."""
    path = Path(target)
    if zipfile.is_zipfile(path):
        from droidasc.asc_client import siblings

        with zipfile.ZipFile(path) as zf:
            if dex_arg == 'all':
                entries = sorted(
                    n for n in zf.namelist() if re.fullmatch(r'classes\d*\.dex', n)
                )
            else:
                entries = [e.strip() for e in dex_arg.split(',') if e.strip()]
            bufs = [(entry, zf.read(entry)) for entry in entries]
        app = siblings.of_apk(str(path))
        return bufs, app
    return [(path.name, path.read_bytes())], None


def _decompile_entry(job):
    target, entry, work = job
    from dadguard.decompiler import util
    from droidasc.asc_client import siblings
    from droidasc.asc_client.apk.dex_reader import list_dex_classes
    from droidasc.asc_client.asc_handler import AscHandler

    if zipfile.is_zipfile(target):
        buf = zipfile.ZipFile(target).read(entry)
        app = siblings.of_apk(target)
    else:
        buf = Path(target).read_bytes()
        app = None
    handler = AscHandler()
    handler.siblings = app
    files = []
    for name in list_dex_classes(buf):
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
        if out_path.exists():
            continue
        out_path.write_text(source, encoding='utf-8')
        files.append(str(out_path))
    return files


def _load_dex_model(target: str, dex_arg: str, active_entries: set = None):
    """Load DEX tables, naming maps, hierarchy, and thrown table for stubbing & comparison."""
    from dadguard.decompiler import util
    from droidasc.asc_client import siblings
    from droidasc.asc_client.apk.dex_reader import enum_classes, list_dex_classes
    from droidasc.asc_client.asc_handler import AscHandler
    from droidasc.asc_client.constructions import Constructions
    from droidasc.asc_core.findrefs.findrefs_manager import FindRefManager
    from droidasc.asc_core.utils.tinydex import DEX

    bufs, app = _read_dex_inputs(target, dex_arg)
    all_defined = set()
    parsed_dexes = []
    above_enums = {}
    for entry, buf in bufs:
        all_defined.update(list_dex_classes(buf))
        above_enums.update(enum_classes(buf))
        dex = DEX.parse(memoryview(buf), 'dex')
        if active_entries is None or entry in active_entries:
            cons = Constructions(dex, FindRefManager(dex))
            cons.app = app
        else:
            cons = None
        parsed_dexes.append((entry, buf, dex, cons))

    owners = siblings.bodies(above_enums)
    handler = AscHandler()
    handler.siblings = app

    util.set_class_lookup(lambda d: d in all_defined)
    util.set_body_lookup(owners.get)
    inner_lookup = None
    pkg_roots = (set(), set())
    if parsed_dexes:
        inner_lookup, _, _ = handler._inner_info(parsed_dexes[0][1])
        pkg_roots = handler._package_roots(parsed_dexes[0][1])
        util.set_inner_lookup(inner_lookup)
        util.set_package_roots(*pkg_roots)

    fields_by_cls = {}
    cls_records = {}
    supers_of = {}
    for entry, buf, dex, cons in parsed_dexes:
        for idx in range(len(dex.classes)):
            cdef = dex.classes[idx]
            desc = cdef.fullname
            if desc in cls_records:
                continue
            cflags_raw = _I(dex.buf, cdef._class_def_off + 4)[0]
            cls_records[desc] = (dex, cons, cdef, cflags_raw)
            fields_by_cls[desc] = [f.name for f in cdef.fields]
            sup = (
                dex.get_type(cdef.superclass_idx).descriptor
                if cdef.superclass_idx != 0xFFFFFFFF
                else None
            )
            itfs = [dex.get_type(ti).descriptor for ti in cdef.interface_type_idxs]
            supers_of[desc] = tuple(([sup] if sup else []) + itfs)

    all_fields_cache = {}

    def all_fields_of(d: str):
        res = all_fields_cache.get(d)
        if res is None:
            names = set()
            seen = set()
            todo = [d]
            while todo and len(seen) < 64:
                cur = todo.pop()
                if not cur or cur in seen or cur == 'Ljava/lang/Object;':
                    continue
                seen.add(cur)
                names.update(fields_by_cls.get(cur, ()))
                todo.extend(supers_of.get(cur, ()))
            res = all_fields_cache[d] = tuple(names)
        return res

    field_overload_of = _make_model_field_overload_lookup(cls_records, supers_of)
    util.set_field_lookup(all_fields_of)
    util.set_field_overload_lookup(field_overload_of)

    bin_name_of = {}
    dex_desc_of_bin = {}
    nested_info = {}

    relocate_unnamed = util.unnamed_pkg_relocated()

    def get_bin_name(desc: str) -> str:
        res = bin_name_of.get(desc)
        if res is not None:
            return res
        parent = util.nested_parent(desc)
        if parent is not None and parent[0] in cls_records:
            p_bin = get_bin_name(parent[0])
            m_name = util.member_name(desc)
            nested_info[desc] = (parent[0], m_name)
            res = f'{p_bin}${m_name}'
        else:
            if '/' in desc[1:-1]:
                raw_pkg = desc[1:-1].rsplit('/', 1)[0]
                pkg = '/'.join(util.java_name(s) for s in raw_pkg.split('/')) + '/'
            elif relocate_unnamed:
                pkg = f'{util.UNNAMED_PKG_QUALIFIER}/'
            else:
                pkg = ''
            m_name = util.member_name(desc)
            res = f'{pkg}{m_name}'
        bin_name_of[desc] = res
        dex_desc_of_bin[res] = desc
        return res

    for desc in cls_records:
        get_bin_name(desc)

    thrown_table = handler._thrown(parsed_dexes[0][1]) if parsed_dexes else None
    return {
        'parsed_dexes': parsed_dexes,
        'all_defined': all_defined,
        'owners': owners,
        'fields_by_cls': fields_by_cls,
        'cls_records': cls_records,
        'supers_of': supers_of,
        'bin_name_of': bin_name_of,
        'dex_desc_of_bin': dex_desc_of_bin,
        'relocate_unnamed': relocate_unnamed,
        'nested_info': nested_info,
        'thrown_table': thrown_table,
        'handler': handler,
        'util_hooks': (all_defined, owners, inner_lookup, pkg_roots, all_fields_of, field_overload_of),
    }


def _extract_class_descs_from_str(s: str, out: set):
    if not s or 'L' not in s:
        return
    for m in _DESC_CLASS_RE.finditer(s):
        raw = m.group(1)
        if '.' in raw:
            parts = raw.split('.')
            cur = parts[0]
            out.add(f'L{cur};')
            for seg in parts[1:]:
                cur = f'{cur}${seg}'
                out.add(f'L{cur};')
        else:
            out.add(f'L{raw};')


def _scan_aset_types(dex, aset_off: int, out: set):
    if not aset_off:
        return
    buf = dex.buf
    sz = _I(buf, aset_off)[0]
    for i in range(sz):
        a_off = _I(buf, aset_off + 4 + (i << 2))[0]
        t_idx, _ = _read_uleb_fast(buf, a_off + 1)
        _extract_class_descs_from_str(dex.get_type(t_idx).descriptor, out)


def _scan_dex_cdef_referenced_descs(dex, cdef, out: set):
    """Collect all DEX class descriptors referenced by a single ClassDef's header, members, annotations, and bytecode."""
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes
    from droidasc.asc_core.utils.leb128 import read_uleb128_fast

    if cdef.superclass_idx != 0xFFFFFFFF:
        _extract_class_descs_from_str(dex.get_type(cdef.superclass_idx).descriptor, out)
    for ti in cdef.interface_type_idxs:
        _extract_class_descs_from_str(dex.get_type(ti).descriptor, out)
    buf = dex.buf
    ann_dir_off = _I(buf, cdef._class_def_off + 20)[0]
    if ann_dir_off:
        cls_aoff, f_asz, m_asz, p_asz = struct.unpack_from('<4I', buf, ann_dir_off)
        _scan_aset_types(dex, cls_aoff, out)
        ap = ann_dir_off + 16
        for _ in range(f_asz + m_asz):
            _, aoff = struct.unpack_from('<2I', buf, ap)
            ap += 8
            _scan_aset_types(dex, aoff, out)
        for _ in range(p_asz):
            _, rl_off = struct.unpack_from('<2I', buf, ap)
            ap += 8
            if rl_off:
                rsz = _I(buf, rl_off)[0]
                for ri in range(rsz):
                    _scan_aset_types(dex, _I(buf, rl_off + 4 + (ri << 2))[0], out)
    cls_sig, f_sigs, m_sigs = _dex_class_signatures(dex, cdef)
    if cls_sig:
        _extract_class_descs_from_str(cls_sig, out)
    for fs in f_sigs.values():
        _extract_class_descs_from_str(fs, out)
    for ms in m_sigs.values():
        _extract_class_descs_from_str(ms, out)
    for f in cdef.fields:
        _extract_class_descs_from_str(f.type.descriptor, out)
    buf = dex.buf
    for m in cdef.methods:
        proto = dex.get_prototype(m.proto_idx)
        for p in proto.parameters_type:
            _extract_class_descs_from_str(p.descriptor, out)
        _extract_class_descs_from_str(dex.get_type(proto.return_type_idx).descriptor, out)
        if not m._code_off:
            continue
        off = m._code_off
        tries_size = _H(buf, off + 6)[0]
        insns_size = _I(buf, off + 12)[0]
        pos = off + 16
        end = pos + insns_size * 2
        while pos < end:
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
            if op in (0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24, 0x25):
                t_idx = _H(buf, pos + 2)[0]
                _extract_class_descs_from_str(dex.get_type(t_idx).descriptor, out)
            elif 0x52 <= op <= 0x6D:
                df = dex.get_field(_H(buf, pos + 2)[0])
                _extract_class_descs_from_str(df.cls.fullname, out)
                _extract_class_descs_from_str(df.type.descriptor, out)
            elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78):
                dm = dex.get_method(_H(buf, pos + 2)[0])
                _extract_class_descs_from_str(dm.cls.fullname, out)
                pr = dm.prototype
                for p in pr.parameters_type:
                    _extract_class_descs_from_str(p.descriptor, out)
                _extract_class_descs_from_str(dex.get_type(pr.return_type_idx).descriptor, out)
            pos += known.oplen * 2
        if tries_size > 0:
            pad = 2 if (insns_size & 1) else 0
            t_pos = end + pad
            h_base = t_pos + tries_size * 8
            list_sz, hp = _read_uleb_fast(buf, h_base)
            for _ in range(list_sz):
                h_cnt, hp = _read_sleb_fast(buf, hp)
                for _ in range(abs(h_cnt)):
                    t_idx, hp = _read_uleb_fast(buf, hp)
                    _, hp = _read_uleb_fast(buf, hp)
                    _extract_class_descs_from_str(dex.get_type(t_idx).descriptor, out)
                if h_cnt <= 0:
                    _, hp = _read_uleb_fast(buf, hp)


def _read_sleb_fast(buf, pos: int):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if shift < 64 and (b & 0x40):
                result |= -(1 << shift)
            return result, pos


def _load_targeted_dex_model(
    target: str,
    seed_descs,
    source_text: str = None,
    base_cache: dict = None,
):
    """Build a targeted DEX model + minimal transitive stub closure for single-class verification.

    Avoids running FindRefManager/Constructions or emitting .class stubs for unrelated DEX files in
    multi-DEX APKs, while preserving exact supertype, nested-class, and member-signature closure.
    """
    from dadguard.decompiler import util
    from droidasc.asc_client import siblings
    from droidasc.asc_client.apk.dex_reader import enum_classes, list_dex_classes
    from droidasc.asc_client.asc_handler import AscHandler
    from droidasc.asc_client.constructions import Constructions
    from droidasc.asc_core.findrefs.findrefs_manager import FindRefManager
    from droidasc.asc_core.utils.tinydex import DEX

    if base_cache is None:
        base_cache = {}

    if 'raw_entries' not in base_cache:
        bufs, app = _read_dex_inputs(target, 'all')
        all_defined = set()
        above_enums = {}
        raw_entries = []
        table_cons_by_entry = {}
        app_early = app
        for entry, buf in bufs:
            all_defined.update(list_dex_classes(buf))
            above_enums.update(enum_classes(buf))
            dex = DEX.parse(memoryview(buf), 'dex')
            # Lightweight header-only Constructions (no FindRefManager bytecode scan) so
            # cross-DEX twin renaming and covariant return resolution work identically to full model.
            t_cons = Constructions(dex, None)
            t_cons.app = app_early
            table_cons_by_entry[entry] = t_cons
            raw_entries.append((entry, buf, dex))
        owners = siblings.bodies(above_enums)
        handler = AscHandler()
        handler.siblings = app
        inner_lookup = None
        pkg_roots = (set(), set())
        if raw_entries:
            inner_lookup, _, _ = handler._inner_info(raw_entries[0][1])
            pkg_roots = handler._package_roots(raw_entries[0][1])
        raw_cls = {}
        entry_of_desc = {}
        supers_of = {}
        top_groups = collections.defaultdict(list)
        for entry, buf, dex in raw_entries:
            e_cons = table_cons_by_entry[entry]
            for idx in range(len(dex.classes)):
                cdef = dex.classes[idx]
                desc = cdef.fullname
                if desc in raw_cls:
                    continue
                cflags_raw = _I(dex.buf, cdef._class_def_off + 4)[0]
                raw_cls[desc] = (dex, e_cons, cdef, cflags_raw)
                entry_of_desc[desc] = entry
                sup = (
                    dex.get_type(cdef.superclass_idx).descriptor
                    if cdef.superclass_idx != 0xFFFFFFFF
                    else None
                )
                itfs = [dex.get_type(ti).descriptor for ti in cdef.interface_type_idxs]
                supers_of[desc] = tuple(([sup] if sup else []) + itfs)
                top_key = desc.split('$', 1)[0] + ';' if '$' in desc else desc
                top_groups[top_key].append(desc)

        fields_by_cls = {}
        all_fields_cache = {}

        def _init_all_fields_of(d: str):
            res = all_fields_cache.get(d)
            if res is None:
                names = set()
                seen = set()
                todo = [d]
                while todo and len(seen) < 64:
                    cur = todo.pop()
                    if not cur or cur in seen or cur == 'Ljava/lang/Object;':
                        continue
                    seen.add(cur)
                    fnames = fields_by_cls.get(cur)
                    if fnames is None:
                        rec = raw_cls.get(cur)
                        fnames = [f.name for f in rec[2].fields] if rec is not None else []
                        fields_by_cls[cur] = fnames
                    names.update(fnames)
                    todo.extend(supers_of.get(cur, ()))
                res = all_fields_cache[d] = tuple(names)
            return res

        util.set_class_lookup(lambda d: d in all_defined)
        util.set_body_lookup(owners.get)
        util.set_field_lookup(_init_all_fields_of)
        if inner_lookup is not None:
            util.set_inner_lookup(inner_lookup)
            util.set_package_roots(*pkg_roots)

        bin_name_of = {}
        dex_desc_of_bin = {}
        nested_info = {}

        relocate_unnamed = util.unnamed_pkg_relocated()

        def get_bin_name(d: str) -> str:
            res = bin_name_of.get(d)
            if res is not None:
                return res
            parent = util.nested_parent(d)
            if parent is not None and parent[0] in raw_cls:
                p_bin = get_bin_name(parent[0])
                m_name = util.member_name(d)
                nested_info[d] = (parent[0], m_name)
                res = f'{p_bin}${m_name}'
            else:
                if '/' in d[1:-1]:
                    raw_pkg = d[1:-1].rsplit('/', 1)[0]
                    pkg = '/'.join(util.java_name(s) for s in raw_pkg.split('/')) + '/'
                elif relocate_unnamed:
                    pkg = f'{util.UNNAMED_PKG_QUALIFIER}/'
                else:
                    pkg = ''
                m_name = util.member_name(d)
                res = f'{pkg}{m_name}'
            bin_name_of[d] = res
            dex_desc_of_bin[res] = d
            return res

        for d in raw_cls:
            get_bin_name(d)

        children_of = collections.defaultdict(list)
        for c_d, (p_d, _) in nested_info.items():
            children_of[p_d].append(c_d)

        thrown_table = handler._thrown(raw_entries[0][1]) if raw_entries else None
        base_cache.update({
            'app': app,
            'raw_entries': raw_entries,
            'table_cons_by_entry': table_cons_by_entry,
            'cons_by_entry': {},
            'all_defined': all_defined,
            'owners': owners,
            'handler': handler,
            'inner_lookup': inner_lookup,
            'pkg_roots': pkg_roots,
            'raw_cls': raw_cls,
            'entry_of_desc': entry_of_desc,
            'supers_of': supers_of,
            'top_groups': top_groups,
            'fields_by_cls': fields_by_cls,
            'all_fields_cache': all_fields_cache,
            'bin_name_of': bin_name_of,
            'dex_desc_of_bin': dex_desc_of_bin,
            'relocate_unnamed': relocate_unnamed,
            'nested_info': nested_info,
            'children_of': children_of,
            'thrown_table': thrown_table,
        })

    all_defined = base_cache['all_defined']
    owners = base_cache['owners']
    raw_cls = base_cache['raw_cls']
    entry_of_desc = base_cache['entry_of_desc']
    supers_of = base_cache['supers_of']
    top_groups = base_cache['top_groups']
    fields_by_cls = base_cache['fields_by_cls']
    all_fields_cache = base_cache['all_fields_cache']
    bin_name_of = base_cache['bin_name_of']
    dex_desc_of_bin = base_cache['dex_desc_of_bin']
    nested_info = base_cache['nested_info']
    children_of = base_cache['children_of']
    thrown_table = base_cache['thrown_table']

    util.set_class_lookup(lambda d: d in all_defined)
    util.set_body_lookup(owners.get)
    if base_cache['inner_lookup'] is not None:
        util.set_inner_lookup(base_cache['inner_lookup'])
        util.set_package_roots(*base_cache['pkg_roots'])

    def all_fields_of(d: str):
        res = all_fields_cache.get(d)
        if res is None:
            names = set()
            seen = set()
            todo = [d]
            while todo and len(seen) < 64:
                cur = todo.pop()
                if not cur or cur in seen or cur == 'Ljava/lang/Object;':
                    continue
                seen.add(cur)
                fnames = fields_by_cls.get(cur)
                if fnames is None:
                    rec = raw_cls.get(cur)
                    fnames = [f.name for f in rec[2].fields] if rec is not None else []
                    fields_by_cls[cur] = fnames
                names.update(fnames)
                todo.extend(supers_of.get(cur, ()))
            res = all_fields_cache[d] = tuple(names)
        return res

    field_overload_of = _make_model_field_overload_lookup(raw_cls, supers_of)
    util.set_field_lookup(all_fields_of)
    util.set_field_overload_lookup(field_overload_of)

    unit_descs = set()
    for sd in seed_descs:
        top_k = sd.split('$', 1)[0] + ';' if '$' in sd else sd
        for gd in top_groups.get(top_k, ()):
            unit_descs.add(gd)
        if sd in raw_cls:
            unit_descs.add(sd)

    active_entries = {entry_of_desc[d] for d in unit_descs if d in entry_of_desc}
    cons_by_entry = base_cache['cons_by_entry']
    app = base_cache['app']
    for entry, buf, dex in base_cache['raw_entries']:
        if entry in active_entries and entry not in cons_by_entry:
            cons = Constructions(dex, FindRefManager(dex))
            cons.app = app
            cons_by_entry[entry] = cons

    # Update raw_cls with Constructions for active entries
    for d in unit_descs:
        ent = entry_of_desc.get(d)
        if ent in cons_by_entry:
            dx, _, cd, fl = raw_cls[d]
            raw_cls[d] = (dx, cons_by_entry[ent], cd, fl)

    ref_descs = set(unit_descs)
    for d in list(unit_descs):
        rec = raw_cls.get(d)
        if rec is not None:
            _scan_dex_cdef_referenced_descs(rec[0], rec[2], ref_descs)

    if source_text:
        unit_pkgs = {
            bin_name_of[d].rsplit('/', 1)[0]
            for d in unit_descs
            if d in bin_name_of and '/' in bin_name_of[d]
        }
        has_root_pkg = any(d in bin_name_of and '/' not in bin_name_of[d] for d in unit_descs)
        # Match qualified `pkg.Cls` / `pkg.Outer.Inner` references (including Unicode Mn combining marks)
        _J_IDENT = r'[^\s.;,(){}\[\]<>:?+*/%&|^!~=@"\'\-]+'
        for m_q in re.finditer(rf'({_J_IDENT}(?:\.{_J_IDENT})+)', source_text):
            parts = m_q.group(1).split('.')
            for split_k in range(1, len(parts) + 1):
                prefix_slash = '/'.join(parts[:split_k])
                if prefix_slash in dex_desc_of_bin:
                    ref_descs.add(dex_desc_of_bin[prefix_slash])
                if split_k < len(parts):
                    nested_bin = prefix_slash + '$' + '$'.join(parts[split_k:])
                    if nested_bin in dex_desc_of_bin:
                        ref_descs.add(dex_desc_of_bin[nested_bin])
            for upkg in unit_pkgs:
                for end_k in range(1, len(parts) + 1):
                    cand_p = f'{upkg}/{parts[0]}' + (('$' + '$'.join(parts[1:end_k])) if end_k > 1 else '')
                    if cand_p in dex_desc_of_bin:
                        ref_descs.add(dex_desc_of_bin[cand_p])
        # Match same-package simple class identifiers in source_text
        for tok in set(re.findall(_J_IDENT, source_text)):
            if has_root_pkg and tok in dex_desc_of_bin:
                ref_descs.add(dex_desc_of_bin[tok])
            for upkg in unit_pkgs:
                cand_b = f'{upkg}/{tok}'
                if cand_b in dex_desc_of_bin:
                    ref_descs.add(dex_desc_of_bin[cand_b])

    stub_descs = set()

    def _add_with_hierarchy_and_parents(start_d: str):
        todo = [start_d]
        while todo:
            cur = todo.pop()
            if not cur or cur in stub_descs or cur not in raw_cls:
                continue
            stub_descs.add(cur)
            todo.extend(supers_of.get(cur, ()))
            ni = nested_info.get(cur)
            if ni is not None:
                todo.append(ni[0])

    for rd in ref_descs:
        if rd in raw_cls:
            _add_with_hierarchy_and_parents(rd)

    # Expand 4-hop member signature & thrown types so overload parameter types on receiver hierarchies are stubbed
    expanded_sig_cls = set()
    for _hop in range(4):
        frontier = [d for d in stub_descs if d not in expanded_sig_cls]
        if not frontier:
            break
        hop_refs = set()
        for d in frontier:
            expanded_sig_cls.add(d)
            for ch_d in children_of.get(d, ()):
                hop_refs.add(ch_d)
            dx, _, cd, _ = raw_cls[d]
            ann_off = _I(dx.buf, cd._class_def_off + 20)[0]
            if ann_off:
                _scan_aset_types(dx, _I(dx.buf, ann_off)[0], hop_refs)
                for exceptions in _stub_declared_throws(dx, cd, d).values():
                    hop_refs.update(exceptions)
            cls_sig, f_sigs, m_sigs = _dex_class_signatures(dx, cd)
            if cls_sig:
                _extract_class_descs_from_str(cls_sig, hop_refs)
            for fs in f_sigs.values():
                _extract_class_descs_from_str(fs, hop_refs)
            for ms in m_sigs.values():
                _extract_class_descs_from_str(ms, hop_refs)
            for f in cd.fields:
                _extract_class_descs_from_str(f.type.descriptor, hop_refs)
            for m in cd.methods:
                pr = dx.get_prototype(m.proto_idx)
                for p in pr.parameters_type:
                    _extract_class_descs_from_str(p.descriptor, hop_refs)
                r_d = dx.get_type(pr.return_type_idx).descriptor
                _extract_class_descs_from_str(r_d, hop_refs)
                if thrown_table is not None:
                    raw_md = f"({''.join(p.descriptor for p in pr.parameters_type)}){r_d}"
                    for td in (thrown_table.of(d, m.name, raw_md) or ()):
                        _extract_class_descs_from_str(td, hop_refs)
        for hr in hop_refs:
            if hr in raw_cls:
                _add_with_hierarchy_and_parents(hr)
    # Include direct nested children so InnerClasses attributes remain self-consistent
    for d in list(stub_descs):
        for ch_d in children_of.get(d, ()):
            if ch_d in raw_cls:
                _add_with_hierarchy_and_parents(ch_d)

    t_cons_map = base_cache['table_cons_by_entry']
    parsed_dexes = [
        (entry, buf, dex, cons_by_entry.get(entry) or t_cons_map.get(entry))
        for entry, buf, dex in base_cache['raw_entries']
    ]
    return {
        'parsed_dexes': parsed_dexes,
        'all_defined': all_defined,
        'owners': owners,
        'fields_by_cls': fields_by_cls,
        'cls_records': raw_cls,
        'supers_of': supers_of,
        'bin_name_of': bin_name_of,
        'dex_desc_of_bin': dex_desc_of_bin,
        'relocate_unnamed': base_cache.get('relocate_unnamed', False),
        'nested_info': nested_info,
        'thrown_table': thrown_table,
        'handler': base_cache['handler'],
        'stub_descs': stub_descs,
        'util_hooks': (
            all_defined,
            owners,
            base_cache['inner_lookup'],
            base_cache['pkg_roots'],
            all_fields_of,
            field_overload_of,
        ),
    }


def _make_model_field_overload_lookup(cls_records: dict, supers_of: dict):
    from dadguard.decompiler import util

    ov_cache = {}

    def field_overload_of(owner: str, name: str, ftype: str):
        if not owner or not name or not ftype:
            return None
        rgen = util._roots_gen
        q = [owner]
        seen = set()
        while q and len(seen) < 64:
            cur = q.pop(0)
            if not cur or cur in seen or cur == 'Ljava/lang/Object;':
                continue
            seen.add(cur)
            rec = cls_records.get(cur)
            if rec is not None:
                cdef = rec[2]
                if cdef.fields:
                    for f in cdef.fields:
                        if f.name == name and f.type.descriptor == ftype:
                            cached = ov_cache.get(cur)
                            if cached is None or cached[0] != rgen:
                                ov = util.build_field_overload_map(
                                    ((ff.name, ff.type.descriptor) for ff in cdef.fields),
                                    cur,
                                )
                                ov_cache[cur] = (rgen, ov)
                            else:
                                ov = cached[1]
                            return ov.get((name, ftype))
            sups = supers_of.get(cur)
            if sups:
                q.extend(sups)
        return None

    return field_overload_of


def _apply_util_hooks(model: dict):
    from dadguard.decompiler import util

    hooks = model.get('util_hooks')
    if not hooks:
        return
    all_defined, owners, inner_lookup, pkg_roots, all_fields_of = hooks[:5]
    field_overload_of = hooks[5] if len(hooks) > 5 else None
    util.set_class_lookup(lambda d: d in all_defined)
    util.set_body_lookup(owners.get)
    if inner_lookup is not None:
        util.set_inner_lookup(inner_lookup)
        util.set_package_roots(*pkg_roots)
    util.set_field_lookup(all_fields_of)
    util.set_field_overload_lookup(field_overload_of)


def _reset_util_hooks():
    from dadguard.decompiler import enums, util

    util.set_class_lookup(None)
    util.set_body_lookup(None)
    util.set_inner_lookup(None)
    util.set_field_lookup(None)
    util.set_field_overload_lookup(None)
    util.set_constructions(None)
    util.set_package_roots(set(), set())
    util.set_current_scope(None)
    enums._tables.clear()


def _read_uleb_fast(buf, pos: int):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _skip_dex_encoded_value(buf, pos: int) -> int:
    hdr = buf[pos]
    pos += 1
    vtype = hdr & 0x1F
    varg = hdr >> 5
    if vtype in (0x1E, 0x1F):
        return pos
    if vtype == 0x1C:
        cnt, pos = _read_uleb_fast(buf, pos)
        for _ in range(cnt):
            pos = _skip_dex_encoded_value(buf, pos)
        return pos
    if vtype == 0x1D:
        _, pos = _read_uleb_fast(buf, pos)
        cnt, pos = _read_uleb_fast(buf, pos)
        for _ in range(cnt):
            _, pos = _read_uleb_fast(buf, pos)
            pos = _skip_dex_encoded_value(buf, pos)
        return pos
    return pos + varg + 1


def _read_dex_signature_value(dex, pos: int):
    """Decode a dalvik.annotation.Signature annotation_item payload starting after type_idx & num_elements."""
    buf = dex.buf
    _, pos = _read_uleb_fast(buf, pos)  # name_idx ("value")
    hdr = buf[pos]
    pos += 1
    if (hdr & 0x1F) != 0x1C:
        return None
    cnt, pos = _read_uleb_fast(buf, pos)
    parts = []
    for _ in range(cnt):
        eh = buf[pos]
        pos += 1
        if (eh & 0x1F) != 0x17:
            return None
        nbytes = (eh >> 5) + 1
        s_idx = int.from_bytes(buf[pos : pos + nbytes], 'little')
        pos += nbytes
        parts.append(dex.get_string(s_idx))
    return ''.join(parts)


def _extract_sig_from_aset(dex, aset_off: int):
    if not aset_off:
        return None
    buf = dex.buf
    aset_sz = _I(buf, aset_off)[0]
    for i in range(aset_sz):
        a_off = _I(buf, aset_off + 4 + (i << 2))[0]
        pos = a_off + 1
        t_idx, pos = _read_uleb_fast(buf, pos)
        n_el, pos = _read_uleb_fast(buf, pos)
        if n_el >= 1 and dex.get_type(t_idx).descriptor == 'Ldalvik/annotation/Signature;':
            return _read_dex_signature_value(dex, pos)
    return None


def _stub_declared_throws(dex, cdef, owner):
    """Call-visible DEX declarations, even for a sibling without inference."""
    from droidasc.asc_client.constructions import _dex_throws

    try:
        if _I(dex.buf, cdef._class_def_off + 20)[0]:
            return _dex_throws(dex, owner)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, struct.error):
        # Like optional signatures, malformed metadata cannot be trusted.
        pass
    return {}


def _dex_class_signatures(dex, cdef):
    """Return (class_sig_or_None, {(fname, fdesc): sig}, {(mname, mdesc): sig}) from DEX annotations."""
    cls_sig = None
    field_sigs = {}
    method_sigs = {}
    try:
        buf = dex.buf
        ann_dir_off = _I(buf, cdef._class_def_off + 20)[0]
        if not ann_dir_off:
            return None, field_sigs, method_sigs
        cls_ann_off, f_sz, m_sz, _ = struct.unpack_from('<4I', buf, ann_dir_off)
        if cls_ann_off:
            cls_sig = _extract_sig_from_aset(dex, cls_ann_off)
        p = ann_dir_off + 16
        for _ in range(f_sz):
            f_idx, f_aoff = struct.unpack_from('<2I', buf, p)
            p += 8
            fs = _extract_sig_from_aset(dex, f_aoff)
            if fs:
                df = dex.get_field(f_idx)
                field_sigs[(df.name, df.type.descriptor)] = fs
        for _ in range(m_sz):
            m_idx, m_aoff = struct.unpack_from('<2I', buf, p)
            p += 8
            ms = _extract_sig_from_aset(dex, m_aoff)
            if ms:
                dm = dex.get_method(m_idx)
                pr = dex.get_prototype(dm.proto_idx)
                p_s = ''.join(pt.descriptor for pt in pr.parameters_type)
                r_s = dex.get_type(pr.return_type_idx).descriptor
                method_sigs[(dm.name, f'({p_s}){r_s}')] = ms
    except Exception:
        pass
    return cls_sig, field_sigs, method_sigs


def _prescan_formal_type_params(sig: str) -> set:
    """Collect formal type variable names declared in a leading `<T:...;U:...;>` block."""
    if not sig or sig[0] != '<':
        return set()
    names = set()
    depth = 0
    i = 0
    n = len(sig)
    while i < n:
        ch = sig[i]
        if ch == '<':
            if depth == 0:
                i += 1
                st = i
                while i < n and sig[i] not in ':<>':
                    i += 1
                if i > st and i < n and sig[i] == ':':
                    names.add(sig[st:i])
                depth = 1
                continue
            depth += 1
        elif ch == '>':
            depth -= 1
            if depth == 0:
                break
            if depth < 0:
                return set()
        elif ch == ';' and depth == 1 and i + 1 < n and sig[i + 1] != '>':
            st = i + 1
            j = st
            while j < n and sig[j] not in ':<>':
                j += 1
            if j > st and j < n and sig[j] == ':':
                names.add(sig[st:j])
                i = j
                continue
        i += 1
    return names


def _map_jvms_signature(sig: str, kind: str, bin_name_of: dict, inherited_tvars: set = ()):
    """Validate and rewrite a JVMS 4.7.9.1 Signature string onto stub binary names; return (mapped_sig, own_tvars) or (None, set())."""
    if not sig:
        return None, set()
    own_tvars = _prescan_formal_type_params(sig) if kind in ('class', 'method') and sig.startswith('<') else set()
    allowed_tvars = own_tvars | set(inherited_tvars)
    n = len(sig)
    pos = [0]

    def peek():
        return sig[pos[0]] if pos[0] < n else ''

    def take(exp=None):
        if pos[0] >= n:
            raise ValueError('eof')
        ch = sig[pos[0]]
        if exp is not None and ch != exp:
            raise ValueError(f'expected {exp} got {ch}')
        pos[0] += 1
        return ch

    def until(stops):
        st = pos[0]
        while pos[0] < n and sig[pos[0]] not in stops:
            pos[0] += 1
        if pos[0] >= n:
            raise ValueError('unterminated')
        return sig[st : pos[0]]

    def parse_type_params():
        if peek() != '<':
            return ''
        out = [take('<')]
        if peek() == '>':
            raise ValueError('empty <>')
        while peek() != '>':
            ident = until(':<>.;/[')
            if not ident or peek() != ':':
                raise ValueError('bad tvar')
            out.append(ident)
            while peek() == ':':
                out.append(take(':'))
                if peek() not in (':', '>'):
                    out.append(parse_field_type())
        out.append(take('>'))
        return ''.join(out)

    def parse_type_args():
        if peek() != '<':
            return ''
        out = [take('<')]
        if peek() == '>':
            raise ValueError('empty type args')
        while peek() != '>':
            ch = peek()
            if ch == '*':
                out.append(take('*'))
            elif ch in ('+', '-'):
                out.append(take())
                out.append(parse_field_type())
            else:
                out.append(parse_field_type())
        out.append(take('>'))
        return ''.join(out)

    def parse_class_type():
        take('L')
        raw_base = until('<;.')
        if not raw_base:
            raise ValueError('empty class')
        targs0 = parse_type_args()
        segs = [(raw_base, targs0)]
        cur_raw = raw_base
        while peek() == '.':
            take('.')
            inner = until('<;.')
            if not inner:
                raise ValueError('empty inner')
            cur_raw = f'{cur_raw}${inner}'
            segs.append((inner, parse_type_args()))
        take(';')
        full_desc = f'L{cur_raw};'
        if len(segs) == 1:
            mapped_bin = bin_name_of.get(full_desc, raw_base)
            return f'L{mapped_bin}{targs0};'
        if full_desc in bin_name_of:
            # In build_stubs all APK member classes are emitted with ACC_STATIC in InnerClasses,
            # so `Outer<T>.StaticInner<U>` must be encoded as `LOuter$StaticInner<U>;`.
            return f'L{bin_name_of[full_desc]}{segs[-1][1]};'
        # External/platform non-static inner class chain
        base_bin = bin_name_of.get(f'L{raw_base};', raw_base)
        parts = [f'L{base_bin}{targs0}']
        for in_nm, in_ta in segs[1:]:
            parts.append(f'.{in_nm}{in_ta}')
        parts.append(';')
        return ''.join(parts)

    def parse_field_type():
        ch = peek()
        if ch == 'L':
            return parse_class_type()
        if ch == '[':
            take('[')
            sub = parse_java_type(allow_void=False)
            return '[' + sub
        if ch == 'T':
            take('T')
            tv = until(';<>.')
            if not tv or tv not in allowed_tvars:
                raise ValueError('undeclared tvar')
            take(';')
            return f'T{tv};'
        raise ValueError(f'bad field type {ch}')

    def parse_java_type(allow_void=False):
        ch = peek()
        if ch in 'ZBCSIJFD' or (allow_void and ch == 'V'):
            return take()
        return parse_field_type()

    try:
        if kind == 'class':
            out = [parse_type_params()]
            if pos[0] >= n:
                return None, set()
            while pos[0] < n:
                out.append(parse_class_type())
            return ''.join(out), own_tvars
        if kind == 'field':
            res = parse_field_type()
            return (res, set()) if pos[0] == n else (None, set())
        if kind == 'method':
            out = [parse_type_params(), take('(')]
            while peek() != ')':
                out.append(parse_java_type(allow_void=False))
            out.append(take(')'))
            out.append(parse_java_type(allow_void=True))
            while peek() == '^':
                out.append(take('^'))
                if peek() == 'T':
                    out.append(parse_field_type())
                else:
                    out.append(parse_class_type())
            return (''.join(out), own_tvars) if pos[0] == n else (None, set())
    except Exception:
        return None, set()
    return None, set()


def _dex_annotation_default_names(dex, cdef) -> set:
    """Return the set of @interface element names declared in dalvik.annotation.AnnotationDefault."""
    names = set()
    try:
        ann_dir_off = _I(dex.buf, cdef._class_def_off + 20)[0]
        if not ann_dir_off:
            return names
        cls_ann_off = _I(dex.buf, ann_dir_off)[0]
        if not cls_ann_off:
            return names
        aset_sz = _I(dex.buf, cls_ann_off)[0]
        for i in range(aset_sz):
            a_off = _I(dex.buf, cls_ann_off + 4 + (i << 2))[0]
            pos = a_off + 1  # skip 1-byte visibility
            t_idx, pos = _read_uleb_fast(dex.buf, pos)
            n_el, pos = _read_uleb_fast(dex.buf, pos)
            if dex.get_type(t_idx).descriptor == 'Ldalvik/annotation/AnnotationDefault;' and n_el >= 1:
                _, pos = _read_uleb_fast(dex.buf, pos)
                hdr = dex.buf[pos]
                pos += 1
                if (hdr & 0x1F) == 0x1D:
                    _, pos = _read_uleb_fast(dex.buf, pos)
                    inner_n, pos = _read_uleb_fast(dex.buf, pos)
                    for _ in range(inner_n):
                        m_idx, pos = _read_uleb_fast(dex.buf, pos)
                        names.add(dex.get_string(m_idx))
                        pos = _skip_dex_encoded_value(dex.buf, pos)
    except Exception:
        pass
    return names


def _stub_annotation_default_payload(cp: _ConstantPool, ret_mapped: str, ret_raw: str, cls_records: dict):
    """Build a valid JVMS §4.7.22 element_value payload for an @interface method with a DEX default."""
    from dadguard.decompiler import util

    if ret_mapped.startswith('['):
        return b'[\x00\x00'
    if ret_mapped == 'Ljava/lang/String;':
        return b's' + struct.pack('>H', cp.utf8(''))
    if ret_mapped == 'Ljava/lang/Class;':
        return b'c' + struct.pack('>H', cp.utf8('Ljava/lang/Object;'))
    if ret_mapped in ('B', 'C', 'I', 'S', 'Z'):
        return ret_mapped.encode('ascii') + struct.pack('>H', cp.int_zero())
    if ret_mapped == 'J':
        return b'J' + struct.pack('>H', cp.long_zero())
    if ret_mapped == 'F':
        return b'F' + struct.pack('>H', cp.float_zero())
    if ret_mapped == 'D':
        return b'D' + struct.pack('>H', cp.double_zero())
    if ret_raw in cls_records:
        _, _, r_cdef, r_flags = cls_records[ret_raw]
        if r_flags & 0x4000:  # enum
            for rf in r_cdef.fields:
                if rf.access_flags & 0x4000:
                    return b'e' + struct.pack('>HH', cp.utf8(ret_mapped), cp.utf8(util.field_name(rf.name)))
        if r_flags & 0x2000:  # nested @interface
            return b'@' + struct.pack('>HH', cp.utf8(ret_mapped), 0)
    return None


def build_stubs(model: dict, stubs_dir: Path, only_descs: set = None):
    """Emit minimal JVM .class header stubs for DEX classes into stubs_dir (or stubs.jar)."""
    from dadguard.decompiler import enums, signature as sig_mod, util

    if only_descs is None:
        only_descs = model.get('stub_descs')

    is_jar = stubs_dir.suffix == '.jar'
    zf_stubs = None
    if is_jar:
        stubs_dir.unlink(missing_ok=True)
        stubs_dir.parent.mkdir(parents=True, exist_ok=True)
        zf_stubs = zipfile.ZipFile(stubs_dir, 'w', compression=zipfile.ZIP_STORED)
    else:
        shutil.rmtree(stubs_dir, ignore_errors=True)
        stubs_dir.mkdir(parents=True, exist_ok=True)

    cls_records = model['cls_records']
    bin_name_of = model['bin_name_of']
    nested_info = model['nested_info']
    thrown_table = model['thrown_table']
    supers_of = model.get('supers_of') or {}

    children_of = {}
    for desc, (p_desc, m_name) in nested_info.items():
        children_of.setdefault(p_desc, []).append((desc, m_name))

    def map_desc(d: str) -> str:
        if 'L' not in d:
            return d
        return _DESC_CLASS_RE.sub(
            lambda m: 'L' + bin_name_of[f'L{m.group(1)};'] + ';'
            if f'L{m.group(1)};' in bin_name_of
            else m.group(0),
            d,
        )

    _anc_sig_cache = {}

    def _anc_method_sig_info(anc_desc: str):
        """Lazily return `(param_generic_map, cls_tvar_param_methods, raw_nosig_pks)` for `anc_desc`:
        - `param_generic_map[(mname, '(params)')]`: False if any non-private instance method
          with `(mname, params)` lacks `<...>` method type params, else True.
        - `cls_tvar_param_methods`: set of `(mname, raw_desc)` declared non-private instance
          methods on `anc_desc` whose DEX `@Signature` parameter list mentions a class type
          variable `T...;`.
        - `raw_nosig_pks`: set of `(mname, '(params)')` declared non-private non-bridge
          instance methods on `anc_desc` that have no DEX `@Signature` (mirroring
          `decompile._reconcile_method_generic`)."""
        res = _anc_sig_cache.get(anc_desc)
        if res is not None:
            return res
        rec = cls_records.get(anc_desc)
        if rec is None:
            res = _anc_sig_cache[anc_desc] = ({}, frozenset(), frozenset())
            return res
        adex, _, acdef, _ = rec
        acsig, _, amsigs = _dex_class_signatures(adex, acdef)
        anc_cls_tvs = set()
        if acsig and acsig.startswith('<'):
            anc_cls_tvs, _ = sig_mod._prescan_formal_type_params(acsig, 0)
            anc_cls_tvs = set(anc_cls_tvs)
        param_gen = {}
        tvar_params = set()
        raw_nosig = set()
        for am in acdef.methods:
            if (am.access_flags & 0x000A) or am.name in ('<init>', '<clinit>'):
                continue
            aproto = adex.get_prototype(am.proto_idx)
            ap_str = ''.join(p.descriptor for p in aproto.parameters_type)
            ar_str = adex.get_type(aproto.return_type_idx).descriptor
            ard = f'({ap_str}){ar_str}'
            ams = amsigs.get((am.name, ard))
            is_gen = bool(ams and ams.startswith('<'))
            pk = (am.name, f'({ap_str})')
            if pk not in param_gen or not is_gen:
                param_gen[pk] = is_gen
            if not (am.access_flags & 0x0040) and not ams:
                raw_nosig.add(pk)
            if ams and anc_cls_tvs:
                m_tvs, m_pos = sig_mod._prescan_formal_type_params(ams, 0)
                eff_cls_tvs = anc_cls_tvs - set(m_tvs)
                close_p = ams.find(')', m_pos)
                if eff_cls_tvs and close_p >= 0:
                    p_part = ams[m_pos + 1 : close_p]
                    r_part = ams[close_p + 1 :].split('^', 1)[0]
                    if any(
                        (f'T{tv};' in p_part) or (r_part.lstrip('[') == f'T{tv};')
                        for tv in eff_cls_tvs
                    ):
                        tvar_params.add((am.name, ard))
        res = _anc_sig_cache[anc_desc] = (param_gen, frozenset(tvar_params), frozenset(raw_nosig))
        return res

    def _anc_has_nongeneric_override(start_desc: str, mname: str, params_prefix: str) -> bool:
        seen = {start_desc}
        todo = list(supers_of.get(start_desc) or ())
        while todo and len(seen) < 64:
            anc = todo.pop(0)
            if not anc or anc == 'Ljava/lang/Object;' or anc in seen:
                continue
            seen.add(anc)
            pmap, _, _ = _anc_method_sig_info(anc)
            if pmap.get((mname, params_prefix)) is False:
                return True
            todo.extend(supers_of.get(anc) or ())
        return False

    def _anc_has_nosig_override(start_desc: str, mname: str, params_prefix: str) -> bool:
        seen = {start_desc}
        todo = list(supers_of.get(start_desc) or ())
        while todo and len(seen) < 128:
            anc = todo.pop(0)
            if not anc or anc == 'Ljava/lang/Object;' or anc in seen:
                continue
            seen.add(anc)
            _, _, rnosig = _anc_method_sig_info(anc)
            if (mname, params_prefix) in rnosig:
                return True
            todo.extend(supers_of.get(anc) or ())
        return False

    def _strip_super_type_args(cls_sig: str, drop_bins: set) -> str:
        """Strip `<...>` type arguments from top-level supertype entries in `cls_sig`
        whose erased binary name is in `drop_bins`, keeping formal type parameters."""
        if not cls_sig or not drop_bins:
            return cls_sig
        i = 0
        n = len(cls_sig)
        if cls_sig[0] == '<':
            depth = 0
            while i < n:
                if cls_sig[i] == '<':
                    depth += 1
                elif cls_sig[i] == '>':
                    depth -= 1
                    if depth == 0:
                        i += 1
                        break
                i += 1
        out = [cls_sig[:i]]
        while i < n:
            if cls_sig[i] != 'L':
                out.append(cls_sig[i:])
                break
            start = i
            depth = 0
            i += 1
            while i < n:
                ch = cls_sig[i]
                if ch == '<':
                    depth += 1
                elif ch == '>':
                    depth -= 1
                elif ch == ';' and depth == 0:
                    i += 1
                    break
                i += 1
            entry = cls_sig[start:i]
            if '<' in entry:
                head = entry[1 : entry.index('<')]
                # Only drop top-level class type args (not inner `.Foo<...>` chains)
                if '.' not in entry[entry.rindex('>') :]:
                    if head in drop_bins:
                        entry = f'L{head};'
            out.append(entry)
        return ''.join(out)

    prev_dex = None
    dex_headers = None
    app_siblings = getattr(model.get('handler'), 'siblings', None)
    _anc_sig_rets_cache = {}

    def _own_sig_rets(anc_desc: str):
        res = _anc_sig_rets_cache.get(anc_desc)
        if res is not None:
            return res
        rec = cls_records.get(anc_desc)
        if rec is None:
            _anc_sig_rets_cache[anc_desc] = {}
            return {}
        adex, _, acdef, _ = rec
        m_map = {}
        for am in acdef.methods:
            if (am.access_flags & 0x000A) or am.name in ('<init>', '<clinit>'):
                continue
            ap = adex.get_prototype(am.proto_idx)
            apk = (am.name, ''.join(p.descriptor for p in ap.parameters_type))
            ar = adex.get_type(ap.return_type_idx).descriptor
            if apk not in m_map:
                m_map[apk] = ar
            elif m_map[apk] != ar:
                m_map[apk] = None
        _anc_sig_rets_cache[anc_desc] = m_map
        return m_map

    def _get_dex_headers(cur_dex):
        nonlocal dex_headers
        if dex_headers is None:
            from droidasc.asc_client.constructions import Constructions
            dex_headers = Constructions(cur_dex, None)
            dex_headers.app = app_siblings
        return dex_headers

    written_bins = set()
    iter_items = (
        ((d, cls_records[d]) for d in only_descs if d in cls_records)
        if only_descs is not None
        else cls_records.items()
    )
    for desc, (dex, cons, cdef, cdef_flags) in iter_items:
        this_bin = bin_name_of[desc]
        if this_bin in written_bins:
            continue
        written_bins.add(this_bin)
        if dex is not prev_dex:
            prev_dex = dex
            dex_headers = None
            enums._tables.clear()
        if cons is None and cdef_flags & 0x4000:
            # An active DEX can call a custom values/valueOf implementation
            # in an unsampled one. Resolve the same alias as its Java source
            # without constructing a reference graph for the inactive DEX.
            cons = _get_dex_headers(dex)
            enums._tables.pop(('outline', desc), None)
        util.set_constructions(cons)

        cp = _ConstantPool()
        this_idx = cp.cls(this_bin)
        sup_desc = (
            dex.get_type(cdef.superclass_idx).descriptor
            if cdef.superclass_idx != 0xFFFFFFFF
            else None
        )
        sup_bin = map_desc(sup_desc)[1:-1] if sup_desc else 'java/lang/Object'
        sup_idx = 0 if this_bin == 'java/lang/Object' else cp.cls(sup_bin)
        itf_idxs = [
            cp.cls(map_desc(dex.get_type(ti).descriptor)[1:-1])
            for ti in cdef.interface_type_idxs
        ]

        cflags = cdef_flags & 0x661F
        if not (cflags & 0x0200):
            cflags |= 0x0020

        raw_cls_sig, raw_field_sigs, raw_method_sigs = _dex_class_signatures(dex, cdef)
        declared = _stub_declared_throws(dex, cdef, desc)
        itf_descs_raw = [dex.get_type(ti).descriptor for ti in cdef.interface_type_idxs]
        declared_supers = [sup_desc or 'Ljava/lang/Object;'] + itf_descs_raw
        mapped_cls_sig = None
        cls_tvars = set()
        cls_bounds = {}
        raw_drop_method_pks = set()
        clear_bridge_keys = set()
        if raw_cls_sig:
            tp_txt, gen_sups, c_bnds = sig_mod.parse_class_signature_checked(
                raw_cls_sig, declared=declared_supers
            )
            if (tp_txt or gen_sups) and len(gen_sups) == len(declared_supers):
                mapped_cls_sig, cls_tvars = _map_jvms_signature(raw_cls_sig, 'class', bin_name_of)
                if mapped_cls_sig is not None:
                    cls_bounds = {k: v for k, v in c_bnds.items() if k in cls_tvars}
                    if not (cdef_flags & 0x0200):
                        # If a concrete/abstract class declares a lone R8-merged ACC_BRIDGE
                        # (no non-bridge sibling with the same name & parameter types) WITHOUT
                        # `@Signature` that implements an ancestor's class-tvar method
                        # (e.g. R8-merged `UIAssem.getReceiverForHostVM() -> _069O` vs
                        # `_0M4o<RECEIVER>.getReceiverForHostVM() -> RECEIVER`), drop `<...>`
                        # on that supertype entry (and `<...>` on concrete overrides of its
                        # methods per JLS §4.8) so subclasses compile cleanly.
                        nonbridge_sigs = set()
                        for om in cdef.methods:
                            if (om.access_flags & 0x004A) or om.name in ('<init>', '<clinit>'):
                                continue
                            oproto = dex.get_prototype(om.proto_idx)
                            op_s = ''.join(p.descriptor for p in oproto.parameters_type)
                            nonbridge_sigs.add((om.name, op_s))
                        erased_own = set()
                        for om in cdef.methods:
                            if (
                                not (om.access_flags & 0x0040)
                                or (om.access_flags & 0x040A)
                                or om.name in ('<init>', '<clinit>')
                            ):
                                continue
                            oproto = dex.get_prototype(om.proto_idx)
                            op_s = ''.join(p.descriptor for p in oproto.parameters_type)
                            if (om.name, op_s) in nonbridge_sigs:
                                continue
                            or_s = dex.get_type(oproto.return_type_idx).descriptor
                            ord_s = f'({op_s}){or_s}'
                            if (om.name, ord_s) not in raw_method_sigs:
                                erased_own.add((om.name, ord_s))
                        if erased_own:
                            drop_bins = set()
                            drop_descs = set()
                            # Only strip superinterfaces (never the superclass `sup_desc`,
                            # whose type arguments are required for subclass assignability
                            # such as `Class<? extends ActionBarCell<T>>` and inherited overrides).
                            for sd in itf_descs_raw:
                                s_txt = gen_sups.get(sd) or ''
                                if '<' not in s_txt or not sd or sd == 'Ljava/lang/Object;':
                                    continue
                                if s_txt.endswith('<Object>'):
                                    continue
                                seen_s = set()
                                q_s = [sd]
                                hit = False
                                while q_s and len(seen_s) < 64:
                                    anc_s = q_s.pop(0)
                                    if not anc_s or anc_s == 'Ljava/lang/Object;' or anc_s in seen_s:
                                        continue
                                    seen_s.add(anc_s)
                                    _, tvar_ms, _ = _anc_method_sig_info(anc_s)
                                    matched_ms = (erased_own & tvar_ms) if tvar_ms else None
                                    if matched_ms:
                                        hit = True
                                        clear_bridge_keys.update(matched_ms)
                                        break
                                    q_s.extend(supers_of.get(anc_s) or ())
                                if hit:
                                    drop_bins.add(map_desc(sd)[1:-1])
                                    drop_descs.add(sd)
                            if drop_bins:
                                mapped_cls_sig = _strip_super_type_args(mapped_cls_sig, drop_bins)
                                # JLS §4.8: stripping `<...>` on a supertype makes all methods
                                # inherited through it raw (non-generic), so concrete generic
                                # method overrides on this class must also drop `<...>` Signature.
                                seen_dd = set()
                                q_dd = list(drop_descs)
                                while q_dd and len(seen_dd) < 64:
                                    anc_d = q_dd.pop(0)
                                    if not anc_d or anc_d == 'Ljava/lang/Object;' or anc_d in seen_dd:
                                        continue
                                    seen_dd.add(anc_d)
                                    pmap_d, _, _ = _anc_method_sig_info(anc_d)
                                    raw_drop_method_pks.update(pmap_d.keys())
                                    q_dd.extend(supers_of.get(anc_d) or ())

        f_bytes = []
        seen_fields = set()
        enum_names = {}
        if cdef_flags & 0x4000 and sup_desc == 'Ljava/lang/Enum;' and cons is not None:
            enum_names = cons.enum_constant_names(desc)
        for f in cdef.fields:
            f_raw_desc = f.type.descriptor
            fname = util.field_name(f.name, desc, f_raw_desc)
            fdesc = map_desc(f_raw_desc)
            if (fname, fdesc) in seen_fields:
                continue
            seen_fields.add((fname, fdesc))
            fflags = f.access_flags & 0x40DF
            if not (fflags & 0x4000):
                fflags &= ~0x0010
            elif f_raw_desc == desc and f.name in enum_names and enum_names[f.name] != fname:
                # The enum plan proved that the public DEX field was
                # renamed. Only the actual constant is annotation-eligible.
                real = enum_names[f.name]
                if (real, fdesc) not in seen_fields:
                    f_bytes.append(struct.pack('>HHHH', 0x4019, cp.utf8(real), cp.utf8(fdesc), 0))
                    seen_fields.add((real, fdesc))
                fflags &= ~0x4000
            f_attrs = []
            raw_fsig = raw_field_sigs.get((f.name, f_raw_desc))
            if raw_fsig and sig_mod.parse_field_signature(
                raw_fsig, descriptor=f_raw_desc, type_bounds=cls_bounds
            ) is not None:
                inh_tv = set() if (fflags & 0x0008) else cls_tvars
                mapped_fsig, _ = _map_jvms_signature(raw_fsig, 'field', bin_name_of, inh_tv)
                if mapped_fsig is not None:
                    f_attrs.append(struct.pack('>HIH', cp.utf8('Signature'), 2, cp.utf8(mapped_fsig)))
            f_bytes.append(
                struct.pack('>HHHH', fflags, cp.utf8(fname), cp.utf8(fdesc), len(f_attrs))
                + b''.join(f_attrs)
            )

        m_bytes = []
        seen_methods = set()
        is_itf = bool(cdef_flags & 0x0200)
        is_anno = bool(cdef_flags & 0x2000)
        anno_defaults = _dex_annotation_default_names(dex, cdef) if is_anno else ()
        is_enum = bool(cdef_flags & 0x4000) and sup_desc == 'Ljava/lang/Enum;'

        def add_method(
            mname: str,
            mdesc_raw: str,
            mflags_raw: int,
            orig_name: str = None,
            is_dup_bridge: bool = False,
        ):
            if mname == '<clinit>':
                return
            mdesc = map_desc(mdesc_raw)
            if (mname, mdesc) in seen_methods:
                return
            seen_methods.add((mname, mdesc))
            mflags = mflags_raw & 0x0DFF
            if mflags & 0x0080:  # ACC_VARARGS
                # Optimized DEX can retain the flag after losing the array.
                # javac rejects the entire class if the last parameter is
                # absent or not an array. Keep the exact erased descriptor.
                params, _ = split_params(mdesc)
                if not params or not params[-1].startswith('['):
                    mflags &= ~0x0080
            if is_dup_bridge:
                mflags |= 0x1040
            elif (mflags & 0x0040) and (orig_name or mname, mdesc_raw) in clear_bridge_keys:
                # Lone R8-merged ACC_BRIDGE implementing a superinterface whose `<...>`
                # was dropped above: clearing ACC_BRIDGE lets javac see it as concrete
                # without disturbing lone bridges that override a generic superclass method.
                mflags &= ~0x0040
            if mname == '<init>':
                mflags &= ~(0x0400 | 0x0010 | 0x0008 | 0x0100 | 0x0020)
            elif is_itf and not (mflags & 0x0008):
                mflags &= ~(0x0010 | 0x0100 | 0x0020)
            else:
                mflags &= ~0x0100
                if not (mflags & 0x0002):
                    mflags &= ~0x0010
            m_attrs = []
            raw_msig = (
                raw_method_sigs.get((orig_name or mname, mdesc_raw))
                if not is_dup_bridge and not (mflags & 0x1040)
                else None
            )
            if raw_msig:
                parsed_msig = sig_mod.parse_method_signature(
                    raw_msig, descriptor=mdesc_raw, type_bounds=cls_bounds
                )
                if parsed_msig is not None:
                    dex_ps_split = sig_mod._split_method_descriptor(mdesc_raw)
                    if dex_ps_split is not None and len(parsed_msig[1]) == len(dex_ps_split[0]):
                        inh_tv = set() if (mflags & 0x0008) else cls_tvars
                        mapped_msig, _ = _map_jvms_signature(raw_msig, 'method', bin_name_of, inh_tv)
                        if mapped_msig is not None and not (mflags & 0x000A) and mname != '<init>':
                            pk_raw = (orig_name or mname, mdesc_raw.split(')', 1)[0] + ')')
                            if mapped_msig.startswith('<'):
                                if pk_raw in raw_drop_method_pks or _anc_has_nongeneric_override(
                                    desc, pk_raw[0], pk_raw[1]
                                ):
                                    mapped_msig = None
                            else:
                                # Mirror decompile._reconcile_method_generic (JLS §8.4.8.1 / §4.8):
                                # erase parameterized parameter types when overriding a non-bridge
                                # APK ancestor method whose DEX `@Signature` was stripped,
                                # preserving any generic return type.
                                open_p = mapped_msig.find('(')
                                close_p = mapped_msig.find(')', open_p) if open_p >= 0 else -1
                                erased_params = mdesc.split(')', 1)[0] + ')'
                                if (
                                    open_p == 0
                                    and close_p >= 0
                                    and mapped_msig[: close_p + 1] != erased_params
                                    and _anc_has_nosig_override(desc, pk_raw[0], pk_raw[1])
                                ):
                                    reconciled_msig = erased_params + mapped_msig[close_p + 1 :]
                                    mapped_msig = None if reconciled_msig == mdesc else reconciled_msig
                        if mapped_msig is not None:
                            m_attrs.append(
                                struct.pack('>HIH', cp.utf8('Signature'), 2, cp.utf8(mapped_msig))
                            )
            method_key = (orig_name or mname, mdesc_raw)
            inferred = thrown_table.of(desc, *method_key) if thrown_table is not None else ()
            excs = dict.fromkeys((*inferred, *declared.get(method_key, ())))
            if excs:
                ex_name_idx = cp.utf8('Exceptions')
                ex_cls_idxs = [cp.cls(map_desc(e)[1:-1]) for e in excs]
                ex_payload = struct.pack(
                    f'>H{len(ex_cls_idxs)}H', len(ex_cls_idxs), *ex_cls_idxs
                )
                m_attrs.append(struct.pack('>HI', ex_name_idx, len(ex_payload)) + ex_payload)
            if (
                is_anno
                and (orig_name or mname) in anno_defaults
                and mdesc.startswith('()')
                and not (mflags & 0x0008)
            ):
                ad_payload = _stub_annotation_default_payload(
                    cp, mdesc[2:], mdesc_raw[2:], cls_records
                )
                if ad_payload is not None:
                    ad_name_idx = cp.utf8('AnnotationDefault')
                    m_attrs.append(struct.pack('>HI', ad_name_idx, len(ad_payload)) + ad_payload)
            if not (mflags & 0x0500):
                # JVMS 4.7.3: non-abstract, non-native methods must carry a Code attribute
                # so HotSpot runtime loading (differential testing) does not raise ClassFormatError.
                p_slots = 0 if (mflags & 0x0008) else 1
                pi = 1
                pend = mdesc.index(')')
                while pi < pend:
                    ch = mdesc[pi]
                    if ch == '[':
                        while mdesc[pi] == '[':
                            pi += 1
                        if mdesc[pi] == 'L':
                            pi = mdesc.index(';', pi) + 1
                        else:
                            pi += 1
                        p_slots += 1
                    elif ch == 'L':
                        pi = mdesc.index(';', pi) + 1
                        p_slots += 1
                    elif ch in ('J', 'D'):
                        pi += 1
                        p_slots += 2
                    else:
                        pi += 1
                        p_slots += 1
                ule_cls = cp.cls('java/lang/UnsatisfiedLinkError')
                ule_init = cp.methodref('java/lang/UnsatisfiedLinkError', '<init>', '()V')
                stub_code = (
                    b'\xbb' + struct.pack('>H', ule_cls)
                    + b'\x59\xb7' + struct.pack('>H', ule_init)
                    + b'\xbf'
                )
                code_payload = struct.pack('>HHI', 2, p_slots, len(stub_code)) + stub_code + b'\x00\x00\x00\x00'
                m_attrs.append(struct.pack('>HI', cp.utf8('Code'), len(code_payload)) + code_payload)
            m_bytes.append(
                struct.pack('>HHHH', mflags, cp.utf8(mname), cp.utf8(mdesc), len(m_attrs))
                + b''.join(m_attrs)
            )

        raw_methods = []
        own_inits = set()
        seen_sig_keys = set()
        has_dup_sig = False
        inst_sigs = []
        for m in cdef.methods:
            proto = dex.get_prototype(m.proto_idx)
            p_str = ''.join(p.descriptor for p in proto.parameters_type)
            r_str = dex.get_type(proto.return_type_idx).descriptor
            raw_desc = f'({p_str}){r_str}'
            flags = m.access_flags
            # I.super.m() requires a concrete interface method in the stub
            # even if I is in an unselected DEX. Never invent a default
            # implementation for a declaration with no code.
            if is_itf and not (flags & 0x0008) and (is_anno or not m.code_offset):
                flags |= 0x0400
            raw_methods.append((m.name, raw_desc, flags))
            if m.name == '<init>':
                own_inits.add(raw_desc)
            elif m.name != '<clinit>':
                sk = (m.name, p_str)
                if sk in seen_sig_keys:
                    has_dup_sig = True
                else:
                    seen_sig_keys.add(sk)
                if not (flags & 0x000A):
                    inst_sigs.append((sk, r_str))

        if cons is None and (has_dup_sig or inst_sigs):
            needs_twins = has_dup_sig
            if not needs_twins and inst_sigs:
                seen_anc = {desc}
                todo_anc = list(supers_of.get(desc) or ())
                while todo_anc and len(seen_anc) < 64 and not needs_twins:
                    anc = todo_anc.pop(0)
                    if not anc or anc == 'Ljava/lang/Object;' or anc in seen_anc:
                        continue
                    seen_anc.add(anc)
                    amap = _own_sig_rets(anc)
                    if amap:
                        for sk, r_str in inst_sigs:
                            if sk in amap and amap[sk] != r_str:
                                needs_twins = True
                                break
                    todo_anc.extend(supers_of.get(anc) or ())
            if needs_twins:
                # Resolve return-type twin aliases (e.g. AssemViewModel.getState_2,
                # AssemListViewModel.getState_3) on unsampled DEX classes without
                # paying the FindRefManager or full-APK ancestor-walk cost for plain classes.
                cons = _get_dex_headers(dex)
                enums._tables.pop(('outline', desc), None)
                util.set_constructions(cons)

        if cons is not None:
            static_twins, inst_twins = enums._twins_of(desc)
        else:
            static_twins, inst_twins = {}, {}
        resolved_methods = []
        param_groups = {}
        for mname, raw_desc, mflags in raw_methods:
            if mname == '<init>':
                resolved_methods.append(('<init>', raw_desc, mflags, '<init>'))
                continue
            shown = util.java_name(mname)
            if cons is not None:
                if mflags & 0x8:
                    final_name = (
                        static_twins.get((mname, raw_desc))
                        or enums.static_name(desc, mname, raw_desc)
                        or shown
                    )
                else:
                    tw = inst_twins.get((mname, raw_desc)) or enums.inherited_instance_twin_name(
                        desc, mname, raw_desc
                    )
                    final_name = tw or shown
            else:
                final_name = shown
            resolved_methods.append((final_name, raw_desc, mflags, mname))
            pkey = (final_name, raw_desc[: raw_desc.index(')') + 1], bool(mflags & 0x8))
            param_groups.setdefault(pkey, []).append(
                (raw_desc[raw_desc.index(')') + 1 :], raw_desc, mflags)
            )

        primary_desc_of = {}
        for pkey, grp in param_groups.items():
            if len(grp) == 1:
                primary_desc_of[pkey] = grp[0][1]
            else:
                best = grp[0]
                for cand in grp[1:]:
                    r_best, _, fl_best = best
                    r_cand, _, fl_cand = cand
                    if r_cand != r_best:
                        is_narrower = cons.is_a(r_cand, r_best) if cons is not None else None
                        is_wider = cons.is_a(r_best, r_cand) if cons is not None else None
                        if is_narrower is True:
                            best = cand
                        elif is_wider is not True:
                            if r_best == 'Ljava/lang/Object;' and r_cand.startswith(('L', '[')):
                                best = cand
                            elif (
                                (fl_best & 0x0040)
                                and not (fl_cand & 0x0040)
                                and not (
                                    r_cand == 'Ljava/lang/Object;'
                                    and r_best.startswith(('L', '['))
                                )
                            ):
                                best = cand
                    elif (fl_best & 0x0040) and not (fl_cand & 0x0040):
                        best = cand
                primary_desc_of[pkey] = best[1]

        for final_name, raw_desc, mflags, orig_mname in resolved_methods:
            if final_name == '<init>':
                add_method('<init>', raw_desc, mflags)
                if is_enum:
                    params = enums._parameter_types(raw_desc)
                    if len(params) >= 2 and params[0] == 'Ljava/lang/String;' and params[1] == 'I':
                        add_method('<init>', f"({''.join(params[2:])})V", mflags)
                continue
            pkey = (final_name, raw_desc[: raw_desc.index(')') + 1], bool(mflags & 0x8))
            is_dup_bridge = primary_desc_of.get(pkey) != raw_desc
            add_method(final_name, raw_desc, mflags, orig_mname, is_dup_bridge=is_dup_bridge)

        if is_enum:
            add_method('values', f'()[{desc}', 0x0009)
            add_method('valueOf', f'(Ljava/lang/String;){desc}', 0x0009)
        elif not is_itf:
            wanted = cons.missing(desc) if cons is not None else ()
            for w_desc, _ in wanted:
                add_method('<init>', w_desc.replace(' ', ''), 0x0001)
            if not own_inits:
                cur = sup_desc
                seen_sup = set()
                added_sup = False
                while cur and cur in cls_records and cur not in seen_sup:
                    seen_sup.add(cur)
                    sdx, _, scd, _ = cls_records[cur]
                    sinits = [
                        f"({''.join(p.descriptor for p in sdx.get_prototype(sm.proto_idx).parameters_type)})V"
                        for sm in scd.methods
                        if sm.name == '<init>' and not (sm.access_flags & 0x0002)
                    ]
                    if sinits:
                        for si in sinits:
                            add_method('<init>', si, 0x0001)
                        added_sup = True
                        break
                    cur = (
                        sdx.get_type(scd.superclass_idx).descriptor
                        if scd.superclass_idx != 0xFFFFFFFF
                        else None
                    )
                if not added_sup and not wanted and cons is not None:
                    while cur and cur != 'Ljava/lang/Object;' and cur not in seen_sup:
                        seen_sup.add(cur)
                        kind = cons.platform.cls(cur)
                        pm = cons.platform.methods(cur)
                        if kind is None or pm is None:
                            break
                        pinits = [
                            f"({''.join(ps)})V"
                            for mn, ps, _, _ in pm
                            if mn == '<init>'
                        ]
                        if pinits:
                            for pi in pinits:
                                add_method('<init>', pi, 0x0001)
                            added_sup = True
                            break
                        cur = kind[1]
                if not added_sup and not wanted:
                    add_method('<init>', '()V', 0x0001)

        cls_attrs = []
        if mapped_cls_sig is not None:
            cls_attrs.append(struct.pack('>HIH', cp.utf8('Signature'), 2, cp.utf8(mapped_cls_sig)))
        ic_entries = []
        chain = []
        cur_d = desc
        while cur_d in nested_info:
            p_d, m_n = nested_info[cur_d]
            chain.append((cur_d, p_d, m_n))
            cur_d = p_d
        for c_d, p_d, m_n in reversed(chain):
            ic_flags = (cls_records[c_d][3] & 0x661F) | 0x0008
            ic_entries.append((bin_name_of[c_d], bin_name_of[p_d], m_n, ic_flags))
        for c_d, m_n in children_of.get(desc, ()):
            ic_flags = (cls_records[c_d][3] & 0x661F) | 0x0008
            ic_entries.append((bin_name_of[c_d], this_bin, m_n, ic_flags))

        if ic_entries:
            ic_name_idx = cp.utf8('InnerClasses')
            ic_body = [struct.pack('>H', len(ic_entries))]
            for in_bin, out_bin, in_simple, ic_fl in ic_entries:
                ic_body.append(
                    struct.pack(
                        '>HHHH',
                        cp.cls(in_bin),
                        cp.cls(out_bin),
                        cp.utf8(in_simple),
                        ic_fl,
                    )
                )
            payload = b''.join(ic_body)
            cls_attrs.append(struct.pack('>HI', ic_name_idx, len(payload)) + payload)

        body = (
            struct.pack('>HHH', cflags, this_idx, sup_idx)
            + struct.pack('>H', len(itf_idxs))
            + (struct.pack(f'>{len(itf_idxs)}H', *itf_idxs) if itf_idxs else b'')
            + struct.pack('>H', len(f_bytes))
            + b''.join(f_bytes)
            + struct.pack('>H', len(m_bytes))
            + b''.join(m_bytes)
            + struct.pack('>H', len(cls_attrs))
            + b''.join(cls_attrs)
        )
        # Private interface methods need Java 9 class files.
        major = 53 if is_itf and any(f & 0x0002 for _, _, f in raw_methods) else 52
        cls_bytes = b'\xca\xfe\xba\xbe\x00\x00' + struct.pack('>H', major) + cp.pack() + body
        if zf_stubs is not None:
            zf_stubs.writestr(this_bin + '.class', cls_bytes)
        else:
            out_path = stubs_dir / (this_bin + '.class')
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(cls_bytes)
    if zf_stubs is not None:
        zf_stubs.close()


@contextmanager
def generation_output(chunk, declarations, src, out):
    """Only the owning batch publishes a class, including its inner classes."""
    extra = set(declarations).difference(chunk)
    if not extra:
        yield out
        return
    # javac also generates classes for explicitly named dependencies. Do
    # not race another worker writing those files or count its output here.
    owners = {str(Path(f).relative_to(src).with_suffix('')): f for f in [*chunk, *extra]}
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        yield Path(tmp)
        for generated in Path(tmp).rglob('*.class'):
            rel = generated.relative_to(tmp)
            owner = str(rel.with_suffix(''))
            while owner not in owners and '$' in owner:
                owner = owner.rpartition('$')[0]
            if owners.get(owner) not in extra:
                (out / rel).parent.mkdir(exist_ok=True, parents=True)
                generated.replace(out / rel)


def compile_clean_sources(
    compiler: str,
    src_dir: Path,
    clean_files: list,
    stubs_dir: Path,
    classpath: str,
    out_dir: Path,
    work_dir: Path,
    jobs: int = 4,
):
    """Compile zero-error .java files to .class files in out_dir; return (compiled_top, missing_top)."""
    csrc = work_dir / 'clean_src'
    shutil.rmtree(csrc, ignore_errors=True)
    csrc.mkdir(parents=True, exist_ok=True)
    c_files = []
    for p in clean_files:
        rel = Path(p).relative_to(src_dir)
        dst = csrc / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(p, dst)
        c_files.append(str(dst))

    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    if not c_files:
        return 0, []

    cp_parts = [p for p in (classpath, str(stubs_dir)) if p]
    full_cp = os.pathsep.join(cp_parts)
    chunk_sz = max(300, min(2500, (len(c_files) + max(1, jobs) * 2 - 1) // (max(1, jobs) * 2)))
    chunks = [c_files[i : i + chunk_sz] for i in range(0, len(c_files), chunk_sz)]
    declarations = platform_sources(c_files, csrc)

    by_cls = {}
    for p in c_files:
        rel_c = Path(p).relative_to(csrc).with_suffix('')
        by_cls['.'.join(rel_c.parts)] = p

    def file_of(cname):
        while cname and cname not in by_cls:
            cname = cname.rpartition('.')[0]
        return by_cls.get(cname)

    def run_chunk(idx_chunk):
        idx, ch = idx_chunk
        with generation_output(ch, declarations, csrc, out_dir) as dest:
            generate(idx, ch, dest)

    def generate(idx, ch, out_dir):
        rem = list(ch)
        runs = 0
        lst = work_dir / f'gen_files_{idx}.txt'
        while rem and runs < 32:
            runs += 1
            lst.write_text('\n'.join(with_platform(rem, declarations)), encoding='utf-8')
            r = subprocess.run(
                [
                    compiler,
                    '-J-Duser.language=en',
                    '-J-Xmx4g',
                    '-J-Xss16m',
                    '-proc:none',
                    '-implicit:none',
                    '-Xprefer:source',
                    '-nowarn',
                    '-encoding',
                    'UTF-8',
                    '-Xmaxerrs',
                    '1000000',
                    '--should-stop=ifError=GENERATE',
                    '-XDdev',
                    '-XDverboseCompilePolicy',
                    '-cp',
                    full_cp,
                    '-sourcepath',
                    str(csrc),
                    '-d',
                    str(out_dir),
                    f'@{lst}',
                ],
                capture_output=True,
                text=True,
            )
            said = r.stderr.split(CRASH)[0]
            done = {
                f
                for f in rem
                if (out_dir / Path(f).relative_to(csrc).with_suffix('.class')).exists()
            }
            if len(done) == len(rem):
                break
            all_err_fs = {m.group(1) for m in ERROR.finditer(said)}
            if CRASH in r.stderr or r.returncode > 1:
                attrs_all = [file_of(n) for n in ATTRIBUTED.findall(said)]
                attrs_all = [
                    f for f in attrs_all
                    if f and not (out_dir / Path(f).relative_to(csrc).with_suffix('.class')).exists()
                ]
                if attrs_all:
                    all_err_fs.add(attrs_all[-1])
            for ef in all_err_fs:
                if ef and ef.startswith(str(csrc)) and ef not in declarations:
                    Path(ef).unlink(missing_ok=True)
            err_fs = all_err_fs & set(rem)
            if not err_fs and not done:
                if rem[0] not in declarations:
                    Path(rem[0]).unlink(missing_ok=True)
                err_fs.add(rem[0])
            rem = [f for f in rem if f not in done and f not in err_fs and Path(f).exists()]
        lst.unlink(missing_ok=True)

    with ThreadPoolExecutor(max(1, min(jobs, len(chunks)))) as pool:
        list(pool.map(run_chunk, enumerate(chunks)))

    # Iterative poison-pill recovery against already-compiled classes + stubs.
    # A single failing file in a javac batch aborts codegen for all clean siblings
    # in that chunk; compile remaining files without `-sourcepath` and strip only
    # erroring files (or bisect on crashes/line-less errors) so zero innocent files
    # are left without `.class` output.
    explicit = [str(src_dir / Path(f).relative_to(csrc)) for f in declarations]
    recov_cp = os.pathsep.join([str(out_dir)] + cp_parts)

    def _recover_batch(batch_files, use_sourcepath=False):
        queue = [list(batch_files)]
        lst = work_dir / ('gen_fallback_src.txt' if use_sourcepath else 'gen_recover.txt')
        while queue:
            rem = [
                f for f in queue.pop()
                if not (out_dir / Path(f).relative_to(src_dir).with_suffix('.class')).exists()
            ]
            runs = 0
            while rem and runs < 32:
                runs += 1
                lst.write_text('\n'.join(with_platform(rem, explicit)), encoding='utf-8')
                cmd = [
                    compiler,
                    '-J-Duser.language=en',
                    '-J-Xmx3g',
                    '-proc:none',
                    '-implicit:none',
                    '-nowarn',
                    '-encoding',
                    'UTF-8',
                    '-Xmaxerrs',
                    '1000000',
                    '-XDdev',
                    '-cp',
                    full_cp if use_sourcepath else recov_cp,
                ]
                if use_sourcepath:
                    cmd += ['-Xprefer:source', '--should-stop=ifError=GENERATE', '-sourcepath', str(src_dir)]
                with generation_output(rem, explicit, src_dir, out_dir) as dest:
                    r = subprocess.run(cmd + ['-d', str(dest), f'@{lst}'], capture_output=True, text=True)
                done = {
                    f for f in rem
                    if (out_dir / Path(f).relative_to(src_dir).with_suffix('.class')).exists()
                }
                if len(done) == len(rem):
                    break
                said = r.stderr.split(CRASH)[0]
                err_fs = {m.group(1) for m in ERROR.finditer(said)} & set(rem)
                if not done and not err_fs:
                    if len(rem) > 1:
                        mid = len(rem) // 2
                        queue.append(rem[mid:])
                        queue.append(rem[:mid])
                    break
                rem = [f for f in rem if f not in done and f not in err_fs]
        lst.unlink(missing_ok=True)

    still = [
        str(src_dir / Path(f).relative_to(csrc))
        for f in c_files
        if not (out_dir / Path(f).relative_to(csrc).with_suffix('.class')).exists()
    ]
    if still:
        for pos in range(0, len(still), 600):
            _recover_batch(still[pos : pos + 600], use_sourcepath=False)

    # Fallback against full `src_dir` for any clean file whose package shadowed java.lang in stubs
    still = [
        str(src_dir / Path(f).relative_to(csrc))
        for f in c_files
        if not (out_dir / Path(f).relative_to(csrc).with_suffix('.class')).exists()
    ]
    if still and len(still) <= 64:
        _recover_batch(still, use_sourcepath=True)

    missing = [
        str(Path(f).relative_to(csrc).with_suffix('.class'))
        for f in c_files
        if not (out_dir / Path(f).relative_to(csrc).with_suffix('.class')).exists()
    ]
    shutil.rmtree(csrc, ignore_errors=True)
    return len(c_files) - len(missing), missing


def compile_isolated_failing_sources(
    compiler: str,
    src_dir: Path,
    failing_err_lines: dict,
    stubs_dir: Path,
    classpath: str,
    out_dir: Path,
    work_dir: Path,
    max_rounds: int = 3,
):
    """Compile isolated verification copies of partially-failing `.java` files into `out_dir`.

    Only failing member bodies / failing declarations / failing nested types are stubbed
    or commented out in a temporary directory (exported sources under `src_dir` are NEVER
    modified). Returns `(ok_orig_files, excluded_ranges_by_orig_file)` where callers MUST
    exclude every method intersecting `excluded_ranges_by_orig_file[orig_file]` from
    `verified` promotion.
    """
    from droidasc.gates.sibling_isolate import isolate_failing_methods_for_verify

    iso_src_root = work_dir / 'iso_src'
    shutil.rmtree(iso_src_root, ignore_errors=True)
    iso_src_root.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    cp_parts = [p for p in (classpath, str(stubs_dir)) if p]
    full_cp = os.pathsep.join(cp_parts)
    err_re = re.compile(r'(?m)^([^\n:]+\.java):(\d+): error:')

    cur_src = {}
    acc_excl = collections.defaultdict(list)
    dst_to_orig = {}
    for orig_f, elines in failing_err_lines.items():
        op = Path(orig_f)
        if not op.exists():
            continue
        raw = op.read_text(encoding='utf-8', errors='replace')
        iso, ex = isolate_failing_methods_for_verify(raw, elines)
        if iso is None:
            continue
        rel = op.relative_to(src_dir)
        dst = iso_src_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(iso, encoding='utf-8')
        dst_s = str(dst)
        cur_src[dst_s] = iso
        acc_excl[orig_f].extend(ex)
        dst_to_orig[dst_s] = orig_f

    active = list(cur_src.keys())
    ok_orig_files = set()
    for _ in range(max_rounds):
        if not active:
            break
        errs_by_dst = collections.defaultdict(list)
        # Compile in batches of 400 to keep command-line length safe.
        for start in range(0, len(active), 400):
            batch = active[start : start + 400]
            r = subprocess.run(
                [
                    compiler,
                    '-J-Duser.language=en',
                    '-J-Xmx2g',
                    '-proc:none',
                    '-implicit:none',
                    '-nowarn',
                    '-encoding',
                    'UTF-8',
                    '-Xmaxerrs',
                    '100000',
                    '-cp',
                    full_cp,
                    '-d',
                    str(out_dir),
                ]
                + batch,
                capture_output=True,
                text=True,
            )
            for m in err_re.finditer(r.stderr):
                errs_by_dst[m.group(1)].append(int(m.group(2)))
        next_active = []
        for dst_s in active:
            if dst_s not in errs_by_dst:
                ok_orig_files.add(dst_to_orig[dst_s])
            else:
                iso2, ex2 = isolate_failing_methods_for_verify(cur_src[dst_s], errs_by_dst[dst_s])
                if iso2 is not None and iso2 != cur_src[dst_s]:
                    cur_src[dst_s] = iso2
                    Path(dst_s).write_text(iso2, encoding='utf-8')
                    acc_excl[dst_to_orig[dst_s]].extend(ex2)
                    next_active.append(dst_s)
        active = next_active

    # Remove `.class` files emitted for any file that never reached 0 errors
    # (shouldn't happen on javac failure, but enforce cleanly).
    shutil.rmtree(iso_src_root, ignore_errors=True)
    return ok_orig_files, {k: list(v) for k, v in acc_excl.items() if k in ok_orig_files}


class _ClasspathLookup:
    """Lazy .class header reader over --classpath jars and JDK jmods."""

    def __init__(self, classpath: str):
        self.jars = []
        self.cache = {}
        if classpath:
            for part in classpath.split(os.pathsep):
                p = Path(part)
                if p.is_file() and zipfile.is_zipfile(p):
                    self.jars.append((zipfile.ZipFile(p), ''))
        try:
            jc_bin = shutil.which('javac')
            if jc_bin:
                jmods = Path(jc_bin).resolve().parent.parent / 'jmods'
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
            hdr = parse_class_header(data)
            if hdr is not None:
                _, sup, itfs, methods, fields, cflags, empty_zero_init, field_cstrs = hdr
                sup_d = f'L{sup};' if sup else None
                itf_ds = tuple(f'L{i};' for i in itfs)
                parsed = (sup_d, itf_ds, methods, fields, cflags, empty_zero_init, field_cstrs)
                break
        self.cache[desc] = parsed
        return parsed

    def close(self):
        for zf, _ in self.jars:
            zf.close()


def _dex_singleton_enum_super_args(dex, dm):
    """If straight-line entry code of DEX enum `<init>` invokes `Enum.<init>(String, int)`
    with an exact `const-string` and `const` int literal, return `(str_val, int_val)`.
    Returns `None` on any control-flow branch/merge, non-constant arg, or multiple calls.
    """
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    code_off = getattr(dm, '_code_off', 0)
    if not code_off:
        return None
    buf = dex.buf
    insns_size = struct.unpack_from('<I', buf, code_off + 12)[0]
    if insns_size <= 0:
        return None
    start = code_off + 16
    end = start + insns_size * 2
    pos = start
    str_regs = {}
    int_regs = {}
    found = None
    while pos < end:
        op = buf[pos]
        known = dvm_opcodes.get(op)
        if known is None or known.oplen <= 0:
            return None
        # Bail out on any branch/switch before the super call so straight-line
        # constant tracking is 100% sound.
        if (0x28 <= op <= 0x3D) or op in (0x2B, 0x2C):
            return None
        if op == 0x1A:  # const-string vAA, string@BBBB
            va = buf[pos + 1]
            sidx = struct.unpack_from('<H', buf, pos + 2)[0]
            str_regs[va] = dex.get_string(sidx)
            int_regs.pop(va, None)
        elif op == 0x1B:  # const-string/jumbo vAA, string@BBBBBBBB
            va = buf[pos + 1]
            sidx = struct.unpack_from('<I', buf, pos + 2)[0]
            str_regs[va] = dex.get_string(sidx)
            int_regs.pop(va, None)
        elif op == 0x12:  # const/4 vA, #+B
            b1 = buf[pos + 1]
            va = b1 & 0xF
            val = (b1 >> 4) & 0xF
            if val >= 8:
                val -= 16
            int_regs[va] = val
            str_regs.pop(va, None)
        elif op == 0x13:  # const/16 vAA, #+BBBB
            va = buf[pos + 1]
            int_regs[va] = struct.unpack_from('<h', buf, pos + 2)[0]
            str_regs.pop(va, None)
        elif op == 0x14:  # const vAA, #+BBBBBBBB
            va = buf[pos + 1]
            int_regs[va] = struct.unpack_from('<i', buf, pos + 2)[0]
            str_regs.pop(va, None)
        elif op == 0x15:  # const/high16 vAA, #+BBBB0000
            va = buf[pos + 1]
            int_regs[va] = struct.unpack_from('<h', buf, pos + 2)[0] << 16
            str_regs.pop(va, None)
        elif op in (0x01, 0x07):  # move / move-object vA, vB
            b1 = buf[pos + 1]
            va, vb = b1 & 0xF, (b1 >> 4) & 0xF
            if vb in str_regs:
                str_regs[va] = str_regs[vb]
            else:
                str_regs.pop(va, None)
            if vb in int_regs:
                int_regs[va] = int_regs[vb]
            else:
                int_regs.pop(va, None)
        elif op in (0x02, 0x08):  # move/from16 / move-object/from16
            va = buf[pos + 1]
            vb = struct.unpack_from('<H', buf, pos + 2)[0]
            if vb in str_regs:
                str_regs[va] = str_regs[vb]
            else:
                str_regs.pop(va, None)
            if vb in int_regs:
                int_regs[va] = int_regs[vb]
            else:
                int_regs.pop(va, None)
        elif op in (0x03, 0x09):  # move/16 / move-object/16
            va = struct.unpack_from('<H', buf, pos + 2)[0]
            vb = struct.unpack_from('<H', buf, pos + 4)[0]
            if vb in str_regs:
                str_regs[va] = str_regs[vb]
            else:
                str_regs.pop(va, None)
            if vb in int_regs:
                int_regs[va] = int_regs[vb]
            else:
                int_regs.pop(va, None)
        elif op in (0x70, 0x76):  # invoke-direct / invoke-direct/range
            midx = struct.unpack_from('<H', buf, pos + 2)[0]
            mref = dex.get_method(midx)
            if mref.cls.fullname == 'Ljava/lang/Enum;' and mref.name == '<init>':
                pr = dex.get_prototype(mref.proto_idx)
                mdesc = f"({''.join(p.descriptor for p in pr.parameters_type)}){dex.get_type(pr.return_type_idx).descriptor}"
                if mdesc == '(Ljava/lang/String;I)V':
                    if found is not None:
                        return None
                    if op == 0x70:
                        cnt = (buf[pos + 1] >> 4) & 0xF
                        if cnt != 3:
                            return None
                        w2 = struct.unpack_from('<H', buf, pos + 4)[0]
                        r_name = (w2 >> 4) & 0xF
                        r_ord = (w2 >> 8) & 0xF
                    else:
                        cnt = buf[pos + 1]
                        if cnt != 3:
                            return None
                        r0 = struct.unpack_from('<H', buf, pos + 4)[0]
                        r_name = r0 + 1
                        r_ord = r0 + 2
                    s_val = str_regs.get(r_name)
                    i_val = int_regs.get(r_ord)
                    if s_val is None or i_val is None:
                        return None
                    found = (s_val, i_val)
                    return found
        else:
            # Conservative invalidation on any other register-writing opcode
            if op not in (0x00, 0x0E, 0x0F, 0x10, 0x11, 0x1D, 0x1E, 0x27) and not (0x59 <= op <= 0x6D) and not (0x6E <= op <= 0x78):
                va = buf[pos + 1] & 0xF if known.oplen == 1 else buf[pos + 1]
                str_regs.pop(va, None)
                int_regs.pop(va, None)
        pos += known.oplen * 2
    return found


def compare_invokes(model: dict, out_dir: Path, classpath: str = None, only_methods=None):
    """Compare all compiled .class files in out_dir against DEX methods in model."""
    from dadguard.decompiler import enums, util
    from droidasc.asc_client import platform_api

    plat = platform_api.get()
    cp_lookup = _ClasspathLookup(classpath)
    cls_records = model['cls_records']
    supers_of = dict(model['supers_of'])
    bin_name_of = model['bin_name_of']
    dex_desc_of_bin = model['dex_desc_of_bin']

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
    for root, _, fs in os.walk(out_dir):
        for f in fs:
            if f.endswith('.class'):
                parsed = parse_class_file((Path(root) / f).read_bytes(), only_methods=only_parse_methods)
                if parsed is not None:
                    compiled_classes[parsed['this']] = parsed

    anon_compiled = {
        bname: cinfo
        for bname, cinfo in compiled_classes.items()
        if bname not in dex_desc_of_bin
    }

    relocate_unnamed = bool(model.get('relocate_unnamed'))

    def unmap_bin(bname: str) -> str:
        if bname.startswith('['):
            return unmap_desc(bname)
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
        return _DESC_CLASS_RE.sub(
            lambda m: f'L{unmap_bin(m.group(1))};',
            d,
        )

    for bname, ac in anon_compiled.items():
        supers_of[f'L@anon:{bname};'] = tuple(
            ([f"L{unmap_bin(ac['super'])};"] if ac['super'] else [])
            + [f'L{unmap_bin(itf)};' for itf in ac['interfaces']]
        )

    enum_descs = {
        d for d, (_, _, _, flags) in cls_records.items() if (flags & 0x4000)
    }
    _init_descs_cache = {}
    _fields_map_cache = {}
    _synth_by_owner_cache = {}

    def _get_dex_init_descs(d: str):
        cached = _init_descs_cache.get(d)
        if cached is not None:
            return cached
        rec = cls_records.get(d)
        if rec is None:
            return None
        dx, _, cd, _ = rec
        inits = set()
        for m in cd.methods:
            if m.name == '<init>':
                pr = dx.get_prototype(m.proto_idx)
                p_s = ''.join(p.descriptor for p in pr.parameters_type)
                inits.add(f'({p_s})V')
        _init_descs_cache[d] = inits
        return inits

    def _get_dex_fields(d: str):
        cached = _fields_map_cache.get(d)
        if cached is not None:
            return cached
        rec = cls_records.get(d)
        if rec is None:
            return None
        _, _, cd, _ = rec
        flds = tuple((f.name, f.type.descriptor, f.access_flags) for f in cd.fields)
        _fields_map_cache[d] = flds
        return flds

    class _LazyDexSynthSet:
        def __contains__(self, key) -> bool:
            if not isinstance(key, tuple) or len(key) != 3:
                return False
            d_int = key[0]
            cached = _synth_by_owner_cache.get(d_int)
            if cached is None:
                d_desc = d_int if (d_int.startswith('L') and d_int.endswith(';')) else f'L{d_int};'
                rec = cls_records.get(d_desc)
                if rec is None:
                    cached = frozenset()
                else:
                    dx, _, cd, _ = rec
                    s = set()
                    for m in cd.methods:
                        if m.access_flags & 0x1040:
                            pr = dx.get_prototype(m.proto_idx)
                            p_s = ''.join(p.descriptor for p in pr.parameters_type)
                            r_s = dx.get_type(pr.return_type_idx).descriptor
                            s.add((d_int, m.name, f'({p_s}){r_s}'))
                    cached = frozenset(s)
                _synth_by_owner_cache[d_int] = cached
            return key in cached

    dex_synth_methods = _LazyDexSynthSet()

    ancestors_cache = {}
    decl_cache = {}
    resolve_cache = {}
    f_resolve_cache = {}

    def pkg_of(d_str: str) -> str:
        inner = d_str[1:-1] if d_str.startswith('L') and d_str.endswith(';') else d_str
        if inner.startswith('@anon:'):
            inner = inner[6:]
        return inner.rsplit('/', 1)[0] if '/' in inner else ''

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
            sup = (
                dx.get_type(cd.superclass_idx).descriptor
                if cd.superclass_idx != 0xFFFFFFFF
                else None
            )
            itfs = tuple(dx.get_type(ti).descriptor for ti in cd.interface_type_idxs)
            return sup, itfs
        cph = cp_lookup.get(cur)
        if cph is not None:
            return cph[0], cph[1]
        pcls = plat.cls(cur)
        if pcls is not None:
            return pcls[1], tuple(pcls[2])
        return None, ()

    def get_declared_methods(cur: str):
        res = decl_cache.get(cur)
        if res is not None:
            return res
        out = []
        if cur.startswith('['):
            out.append(('clone', (), 'Ljava/lang/Object;', 0x0001))
        elif cur.startswith('L@anon:') and cur.endswith(';'):
            ac = anon_compiled[cur[7:-1]]
            for (mn, md), (mf, _) in ac['methods'].items():
                ps, rt = split_params(unmap_desc(md))
                out.append((mn, ps, rt, mf))
        elif cur in cls_records:
            dx, _, cd, _ = cls_records[cur]
            for m in cd.methods:
                pr = dx.get_prototype(m.proto_idx)
                ps = tuple(p.descriptor for p in pr.parameters_type)
                rt = dx.get_type(pr.return_type_idx).descriptor
                jn = m.name if m.name in ('<init>', '<clinit>') else util.java_name(m.name)
                out.append((jn, ps, rt, m.access_flags))
        else:
            cph = cp_lookup.get(cur)
            if cph is not None:
                for cm_n, cm_d, cm_f in cph[2]:
                    ps, rt = split_params(cm_d)
                    out.append((cm_n, ps, rt, cm_f))
            else:
                pms = plat.methods(cur)
                if pms is not None:
                    for pm_n, pm_ps, pm_rt, pm_fl in pms:
                        fl = 0x0001
                        if 's' in pm_fl:
                            fl |= 0x0008
                        if 'a' in pm_fl:
                            fl |= 0x0400
                        if 'b' in pm_fl:
                            fl |= 0x0040
                        out.append((pm_n, tuple(pm_ps), pm_rt, fl))
        decl_cache[cur] = out
        return out

    def ancestors(desc: str) -> frozenset:
        res = ancestors_cache.get(desc)
        if res is not None:
            return res
        seen = {desc, 'Ljava/lang/Object;'}
        q = [desc]
        while q and len(seen) < 256:
            cur = q.pop()
            sup, itfs = get_hierarchy(cur)
            for nxt in ([sup] if sup else []) + list(itfs):
                if nxt and nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        res = frozenset(seen)
        ancestors_cache[desc] = res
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

    def same_hierarchy(owner_a: str, owner_b: str) -> bool:
        if owner_a == owner_b:
            return True
        da = owner_a if owner_a.startswith('[') else f'L{owner_a};'
        db = owner_b if owner_b.startswith('[') else f'L{owner_b};'
        return is_sub_desc(da, db) or is_sub_desc(db, da)

    def same_return(ret_a: str, ret_b: str) -> bool:
        return ret_a == ret_b or is_sub_desc(ret_a, ret_b) or is_sub_desc(ret_b, ret_a)

    def is_interface_desc(d_str: str) -> bool:
        if not d_str.startswith('L'):
            return False
        if d_str.startswith('L@anon:') and d_str.endswith(';'):
            return bool(anon_compiled[d_str[7:-1]]['flags'] & 0x0200)
        if d_str in cls_records:
            return bool(cls_records[d_str][3] & 0x0200)
        cph = cp_lookup.get(d_str)
        if cph is not None and len(cph) >= 5:
            return bool(cph[4] & 0x0200)
        pcls = plat.cls(d_str)
        if pcls is not None:
            return 'i' in pcls[0]
        return False

    empty_init_cache = {'Ljava/lang/Object;': True}

    def is_empty_super_init_chain(start_desc: str) -> bool:
        """Mechanically verify that every `<init>()V` from `start_desc` up to
        `Ljava/lang/Object;` executes zero instructions other than delegating
        `super.<init>()V` and returning."""
        if not start_desc:
            return False
        if start_desc in empty_init_cache:
            return empty_init_cache[start_desc]
        cur = start_desc
        seen = set()
        while cur and cur != 'Ljava/lang/Object;':
            if cur in empty_init_cache:
                ok = empty_init_cache[cur]
                empty_init_cache[start_desc] = ok
                return ok
            if cur in seen:
                empty_init_cache[start_desc] = False
                return False
            seen.add(cur)
            if cur in cls_records:
                dx, _, cd, cfl = cls_records[cur]
                if cfl & 0x0200:
                    empty_init_cache[start_desc] = False
                    return False
                ctors = [m for m in cd.methods if m.name == '<init>']
                if not ctors:
                    cur = dx.get_type(cd.superclass_idx).descriptor if cd.superclass_idx != 0xFFFFFFFF else None
                    continue
                zctor = None
                for m in ctors:
                    if not dx.get_prototype(m.proto_idx).parameters_type:
                        zctor = m
                        break
                if zctor is None or not zctor._code_off:
                    empty_init_cache[start_desc] = False
                    return False
                off = zctor._code_off
                dbuf = dx.buf
                regs_cnt, ins_cnt = _H(dbuf, off)[0], _H(dbuf, off + 2)[0]
                this_r = regs_cnt - ins_cnt
                p_pos = off + 16
                p_end = p_pos + _I(dbuf, off + 12)[0] * 2
                copies = {this_r}
                delegated = None
                while p_pos < p_end:
                    dop = dbuf[p_pos]
                    if dop == 0x00 and dbuf[p_pos + 1] == 0:
                        p_pos += 2
                        continue
                    if dop == 0x07:
                        dst, src = dbuf[p_pos + 1] & 0xF, dbuf[p_pos + 1] >> 4
                        if src not in copies:
                            empty_init_cache[start_desc] = False
                            return False
                        copies.add(dst)
                        p_pos += 2
                        continue
                    if dop == 0x08:
                        dst, src = dbuf[p_pos + 1], _H(dbuf, p_pos + 2)[0]
                        if src not in copies:
                            empty_init_cache[start_desc] = False
                            return False
                        copies.add(dst)
                        p_pos += 4
                        continue
                    if dop == 0x09:
                        dst, src = _H(dbuf, p_pos + 2)[0], _H(dbuf, p_pos + 4)[0]
                        if src not in copies:
                            empty_init_cache[start_desc] = False
                            return False
                        copies.add(dst)
                        p_pos += 6
                        continue
                    if dop in (0x70, 0x76):
                        if delegated is not None:
                            empty_init_cache[start_desc] = False
                            return False
                        acnt = (dbuf[p_pos + 1] >> 4) if dop == 0x70 else dbuf[p_pos + 1]
                        recv = (dbuf[p_pos + 4] & 0xF) if dop == 0x70 else _H(dbuf, p_pos + 4)[0]
                        if acnt != 1 or recv not in copies:
                            empty_init_cache[start_desc] = False
                            return False
                        dm_t = dx.get_method(_H(dbuf, p_pos + 2)[0])
                        td = dm_t.cls.fullname
                        if (
                            dm_t.name != '<init>'
                            or dx.get_prototype(dm_t.proto_idx).parameters_type
                            or td == cur
                            or not is_sub_desc(cur, td)
                        ):
                            empty_init_cache[start_desc] = False
                            return False
                        delegated = td
                        p_pos += 6
                        continue
                    if dop == 0x0E:
                        p_pos += 2
                        continue
                    empty_init_cache[start_desc] = False
                    return False
                if delegated is None:
                    empty_init_cache[start_desc] = False
                    return False
                cur = delegated
            else:
                cph = cp_lookup.get(cur)
                if cph is None or len(cph) < 6 or (cph[4] & 0x0200) or not cph[5]:
                    empty_init_cache[start_desc] = False
                    return False
                cur = cph[0]
        ok = cur == 'Ljava/lang/Object;'
        empty_init_cache[start_desc] = ok
        return ok

    def resolve_jvm_method(owner_int: str, name: str, desc_m: str, want_static: bool = None):
        """Resolve (owner, name, desc) per JVMS 5.4.3.3/5.4.3.4 to (declaring_desc, flags)."""
        key = (owner_int, name, desc_m, want_static)
        if key in resolve_cache:
            return resolve_cache[key]
        start_d = owner_int if owner_int.startswith('[') else f'L{owner_int};'
        params, ret = split_params(desc_m)
        start_pkg = pkg_of(start_d)

        cur = start_d
        visited = set()
        while cur and cur not in visited:
            visited.add(cur)
            cands = []
            for mn, ps, rt, fl in get_declared_methods(cur):
                if mn != name or ps != params or not same_return(rt, ret):
                    continue
                if cur != start_d and (fl & 0x0002):
                    continue
                if cur != start_d and not (fl & 0x0005) and pkg_of(cur) != start_pkg:
                    continue
                if want_static is not None and bool(fl & 0x0008) != want_static:
                    continue
                cands.append((0 if rt == ret else 1, 0 if not (fl & 0x0040) else 1, fl))
            if cands:
                cands.sort()
                res = (cur, cands[0][2])
                resolve_cache[key] = res
                return res
            sup, _ = get_hierarchy(cur)
            cur = sup

        q = [start_d]
        seen_i = {start_d}
        itf_hits = []
        while q:
            c = q.pop(0)
            sup, itfs = get_hierarchy(c)
            for nxt in ([sup] if sup else []) + list(itfs):
                if nxt and nxt not in seen_i:
                    seen_i.add(nxt)
                    q.append(nxt)
                    for mn, ps, rt, fl in get_declared_methods(nxt):
                        if mn == name and ps == params and same_return(rt, ret):
                            if fl & 0x0002:
                                continue
                            if (fl & 0x0008) and nxt != start_d:
                                continue
                            if want_static is not None and bool(fl & 0x0008) != want_static:
                                continue
                            itf_hits.append((nxt, fl))
        if itf_hits:
            for ih_d, ih_fl in itf_hits:
                if not any(
                    other_d != ih_d and is_sub_desc(other_d, ih_d) for other_d, _ in itf_hits
                ):
                    res = (ih_d, ih_fl)
                    resolve_cache[key] = res
                    return res
            res = itf_hits[0]
            resolve_cache[key] = res
            return res

        resolve_cache[key] = None
        return None

    def is_enum_owner(owner_int: str) -> bool:
        d = f'L{owner_int};'
        return d in enum_descs or owner_int == 'java/lang/Enum' or 'Ljava/lang/Enum;' in ancestors(d)

    def is_generic_bridge_pair(do, dn, dd, co, cn, cd) -> bool:
        if dn != cn or dn == '<init>' or not same_hierarchy(do, co):
            return False
        dp, dr = split_params(dd)
        cp_, cr = split_params(cd)
        if len(dp) != len(cp_):
            return False
        if not (all(is_sub_desc(c_t, d_t) for d_t, c_t in zip(dp, cp_)) and same_return(dr, cr)):
            return False
        sub_owner = f'L{co};' if is_sub_desc(f'L{co};', f'L{do};') else f'L{do};'
        for anc in ancestors(sub_owner):
            if anc in cls_records:
                adx, _, acd, _ = cls_records[anc]
                for am in acd.methods:
                    if util.java_name(am.name) == cn and (am.access_flags & 0x0040):
                        ap = tuple(
                            p.descriptor for p in adx.get_prototype(am.proto_idx).parameters_type
                        )
                        if ap == dp:
                            return True
            else:
                pms = plat.methods(anc)
                if pms is not None:
                    for pm_name, pm_params, _, pm_flags in pms:
                        if pm_name == cn and 'b' in pm_flags and tuple(pm_params) == dp:
                            return True
                else:
                    cph = cp_lookup.get(anc)
                    if cph is not None:
                        for cm_n, cm_d, cm_f in cph[2]:
                            if cm_n == cn and (cm_f & 0x0040) and split_params(cm_d)[0] == dp:
                                return True
        return False

    stats = collections.Counter()
    noise = collections.Counter()
    noise_methods = collections.Counter()
    sugar_rule_methods = collections.Counter()
    overload_shifts = []
    missing_or_extra = []
    order_shifts = []
    provenance_shifts = []
    cstr_field_cache = {}
    dex_str_u16_cache = {}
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
            if (f.access_flags & 0x0018) == 0x0018
            and f.type.descriptor in ('Z', 'B', 'S', 'C', 'I', 'J', 'F', 'D')
        ]
        if not cand_fs:
            jls_const_owner_cache[owner_int] = {}
            return {}
        from droidasc.asc_core.models.dvm_opcode import opcodes as _dvm_ops_jls
        from droidasc.gates.const_check import parse_dex_static_values as _parse_dex_sv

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
                f_out[key_c] = ('I', 1 if (int(v_c) & 1) else 0)
            elif fd_c in ('B', 'S', 'C', 'I', 'F'):
                f_out[key_c] = ('I', _s32_val(int(v_c)))
            elif fd_c in ('J', 'D'):
                f_out[key_c] = ('J', _s64_val(int(v_c)))
        jls_const_owner_cache[owner_int] = f_out
        return f_out

    def _lookup_dex_jls_const_field(owner_int: str, fname: str, fdesc: str):
        key_f = (fname, fdesc)
        hit = _owner_jls_consts(owner_int).get(key_f)
        if hit is not None:
            return hit
        seen_a = {f'L{owner_int};'}
        sup_a, itfs_a = get_hierarchy(f'L{owner_int};')
        q_a = list(itfs_a) + ([sup_a] if sup_a else [])
        while q_a and len(seen_a) < 16:
            ad = q_a.pop(0)
            if not ad or ad in seen_a or not ad.startswith('L'):
                continue
            seen_a.add(ad)
            hit_a = _owner_jls_consts(ad[1:-1]).get(key_f)
            if hit_a is not None:
                return hit_a
            s_n, i_n = get_hierarchy(ad)
            q_a.extend(i_n)
            if s_n:
                q_a.append(s_n)
        return None

    def _is_checked_exc(exc_desc) -> bool:
        if not exc_desc or exc_desc in (
            'Ljava/lang/Throwable;',
            'Ljava/lang/Exception;',
            'Ljava/lang/Error;',
            'Ljava/lang/RuntimeException;',
        ):
            return False
        return (
            is_sub_desc(exc_desc, 'Ljava/lang/Throwable;')
            and not is_sub_desc(exc_desc, 'Ljava/lang/RuntimeException;')
            and not is_sub_desc(exc_desc, 'Ljava/lang/Error;')
        )

    def lookup_const_str_field(owner_int: str, raw_fname: str):
        key = (owner_int, raw_fname)
        if key in cstr_field_cache:
            return cstr_field_cache[key]
        start_d = f'L{owner_int};'
        q = [start_d]
        seen = set()
        res = None
        while q and res is None:
            cur = q.pop(0)
            if not cur or cur in seen:
                continue
            seen.add(cur)
            bname = bin_name_of.get(cur)
            shown_candidates = {raw_fname, util.field_name(util.field_alias(cur, raw_fname, 'Ljava/lang/String;')), util.java_name(raw_fname)}
            if bname and bname in compiled_classes:
                fc = compiled_classes[bname].get('field_cstrs') or {}
                for cand in shown_candidates:
                    if cand in fc:
                        res = fc[cand]
                        break
            else:
                cph = cp_lookup.get(cur)
                if cph is not None and len(cph) >= 7:
                    fc = cph[6] or {}
                    for cand in shown_candidates:
                        if cand in fc:
                            res = fc[cand]
                            break
            if res is None:
                sup, itfs = get_hierarchy(cur)
                for itf in itfs:
                    q.append(itf)
                if sup:
                    q.append(sup)
        cstr_field_cache[key] = res
        return res

    def resolve_field(owner_int: str, fname: str, fdesc: str, is_cls_side: bool):
        key = (owner_int, fname, fdesc, is_cls_side)
        if key in f_resolve_cache:
            return f_resolve_cache[key]
        start_d = f'L{owner_int};'
        q = [start_d]
        seen = set()
        while q:
            cur = q.pop(0)
            if cur in seen or not cur:
                continue
            seen.add(cur)
            cur_flds = _get_dex_fields(cur)
            if cur_flds is not None:
                for dfn, dfd, dfl in cur_flds:
                    al_n = util.field_alias(cur, dfn, dfd)
                    shown = util.field_name(al_n, cur, dfd)
                    match_n = (
                        (shown == fname or (shown == util.field_name(al_n, cur) and util.java_name(dfn) == fname))
                        if is_cls_side
                        else (dfn == fname and dfd == fdesc)
                    )
                    if match_n and (dfd == fdesc or is_sub_desc(dfd, fdesc) or is_sub_desc(fdesc, dfd)):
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

    try:
        prev_dex = None
        callbacks = _anonymous_callbacks(model, compiled_classes, anon_compiled)
        stats['anonymous_bodies_matched'] = len(callbacks)
        for bin_name, cinfo in sorted(compiled_classes.items()):
            desc = dex_desc_of_bin.get(bin_name) or callbacks.get(bin_name)
            if desc is None or desc not in cls_records:
                stats['anon_or_helper_classes'] += 1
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
            cls_super_int = (
                sup_desc[1:-1]
                if sup_desc and sup_desc.startswith('L')
                else (unmap_bin(cinfo['super']) if cinfo.get('super') else None)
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
                if (
                    is_enum and mname in ('values', 'valueOf')
                    and not cls_mname.startswith('asc_' + mname)
                    and any(
                        cn == 'asc_' + mname and unmap_desc(cd) == raw_desc
                        for cn, cd in cinfo['methods']
                    )
                ):
                    cls_mname = 'asc_' + mname
                dex_methods_by_cls_key[(cls_mname, raw_desc)] = m
                if (
                    is_enum and mname in ('values', 'valueOf')
                    and cls_mname.startswith('asc_' + mname)
                    and not any(
                        cn == cls_mname and unmap_desc(cd) == raw_desc
                        for cn, cd in cinfo['methods']
                    )
                ):
                    # Missing custom implementation. Compare the generated
                    # enum method against the DEX body instead of skipping both.
                    dex_methods_by_cls_key[(mname, raw_desc)] = m
                if is_enum and mname == '<init>':
                    params = enums._parameter_types(raw_desc)
                    stripped = [p for idx_p, p in enumerate(params) if idx_p not in (0, 1)]
                    std_enum_desc = f"(Ljava/lang/String;I{''.join(stripped)})V"
                    dex_methods_by_cls_key.setdefault(('<init>', std_enum_desc), m)

            lambda_bodies = {
                (mn, md): invs
                for (mn, md), (mf, invs) in cinfo['methods'].items()
                if mn.startswith('lambda$') and (mf & 0x1000)
            }

            for (cmname, cmdesc), (cmflags, raw_cinvs) in cinfo['methods'].items():
                if cmflags & 0x1000 or (bin_name in callbacks and cmname.startswith('<')):
                    continue
                unmapped_cmdesc = unmap_desc(cmdesc)
                dm = dex_methods_by_cls_key.get((cmname, unmapped_cmdesc))
                if dm is None:
                    if cmname == '<init>' or (is_enum and cmname in ('values', 'valueOf')):
                        stats['synthesized_methods_skipped'] += 1
                    else:
                        stats['unmatched_class_methods'] += 1
                    continue
                if is_enum and cmname == '<clinit>':
                    stats['rebuilt_enum_clinit_skipped'] += 1
                    continue
                if (
                    only_methods is not None
                    and (desc, cmname) not in only_methods
                    and (desc, dm.name) not in only_methods
                ):
                    continue

                dinvs = scan_dex_method_invokes(dex, dm)
                if dinvs is None:
                    continue

                stats['compared_methods'] += 1
                stats['total_dex_invokes'] += len(dinvs)

                m_noise = collections.Counter()
                m_sugar = collections.Counter()
                had_indy_concat = False
                indy_concats = []
                cinvs = []
                base_str_info = cinfo.get('str_info_methods', {}).get((cmname, cmdesc), (frozenset(), False))
                cur_ldc_u16 = set(base_str_info[0])
                cur_has_str_getstatic = bool(base_str_info[1])

                def expand_cinvs(inv_list, owner_bin, loc_lambdas, depth=0):
                    nonlocal had_indy_concat, cur_has_str_getstatic
                    for item in inv_list:
                        if item[0] == 'indy':
                            _, bsm_owner, _, _, _, target = item
                            if bsm_owner == 'java/lang/invoke/StringConcatFactory':
                                m_noise['string_concat'] += 1
                                had_indy_concat = True
                                if target is not None:
                                    dyn_cats, norm_segs, lit_chunks, dyn_params = target
                                    indy_concats.append((dyn_cats, norm_segs, lit_chunks, dyn_params))
                                    cinvs.append(('special', 'java/lang/StringBuilder', '<init>', '(@CONCAT_INIT;)V'))
                                    for cat in dyn_cats:
                                        cinvs.append(
                                            ('virtual', 'java/lang/StringBuilder', 'append', _CONCAT_CAT_TO_SB_DESC[cat])
                                        )
                                    cinvs.append(
                                        ('virtual', 'java/lang/StringBuilder', 'toString', '()Ljava/lang/String;')
                                    )
                            elif bsm_owner == 'java/lang/invoke/LambdaMetafactory' and target:
                                rk, towner, tname, tdesc = target
                                if towner == owner_bin and (tname, tdesc) in loc_lambdas and depth < 4:
                                    m_noise['lambda_desugar'] += 1
                                    owner_ci = anon_compiled.get(owner_bin) or (cinfo if owner_bin == bin_name else None)
                                    if owner_ci is not None:
                                        lsi = owner_ci.get('str_info_methods', {}).get((tname, tdesc))
                                        if lsi is not None:
                                            cur_ldc_u16.update(lsi[0])
                                            if lsi[1]:
                                                cur_has_str_getstatic = True
                                    expand_cinvs(
                                        loc_lambdas[(tname, tdesc)], owner_bin, loc_lambdas, depth + 1
                                    )
                                else:
                                    mk = {
                                        5: 'virtual',
                                        6: 'static',
                                        7: 'special',
                                        8: 'special',
                                        9: 'interface',
                                    }.get(rk, 'virtual')
                                    cinvs.append((mk, unmap_bin(towner), tname, unmap_desc(tdesc)))
                        else:
                            kind, cowner, cname, cdesc = item
                            if (
                                cname == 'asc_rethrow'
                                or (cowner.endswith('$AscThrows') and cname == 'declared')
                                or (cowner.endswith('$AscCmp') and cname in ('cmpl', 'cmpg'))
                                or (cowner.endswith('$AscClass') and cname == 'of' and cdesc == '(Ljava/lang/String;)Ljava/lang/Class;')
                            ):
                                m_noise['asc_helper'] += 1
                                continue
                            if cname == '<init>' and cowner in anon_compiled and depth < 4:
                                acinfo = anon_compiled[cowner]
                                for asi in acinfo.get('str_info_methods', {}).values():
                                    cur_ldc_u16.update(asi[0])
                                    if asi[1]:
                                        cur_has_str_getstatic = True
                                alambdas = {
                                    (amn, amd): ainvs
                                    for (amn, amd), (amf, ainvs) in acinfo['methods'].items()
                                    if amn.startswith('lambda$') and (amf & 0x1000)
                                }
                                non_synth_ac = {
                                    (amn, amd)
                                    for (amn, amd), (amf, _) in acinfo['methods'].items()
                                    if not (amf & 0x1000)
                                }
                                for (amn, amd), (amf, ainvs) in acinfo['methods'].items():
                                    if amf & 0x1000:
                                        continue
                                    if amn == '<init>':
                                        for sub in ainvs:
                                            if sub[0] == 'indy':
                                                expand_cinvs([sub], cowner, alambdas, depth + 1)
                                            elif not (
                                                sub[2] == '<init>' and sub[1] in ('java/lang/Object', cowner)
                                            ):
                                                cinvs.append(
                                                    (sub[0], unmap_bin(sub[1]), sub[2], unmap_desc(sub[3]))
                                                )
                                    else:
                                        filt_ainvs = []
                                        amn_params = split_params(amd)[0]
                                        for sub in ainvs:
                                            if (
                                                sub[0] != 'indy'
                                                and sub[1] == cowner
                                                and (sub[2], sub[3]) in non_synth_ac
                                                and sub[2].startswith(amn + '_')
                                                and sub[2][len(amn) + 1 :].isdigit()
                                                and split_params(sub[3])[0] == amn_params
                                            ):
                                                m_noise['bridge_or_twin_rename'] += 1
                                                continue
                                            filt_ainvs.append(sub)
                                        expand_cinvs(filt_ainvs, cowner, alambdas, depth + 1)
                                m_noise['anon_or_lambda_inline'] += 1
                            else:
                                cinvs.append((kind, unmap_bin(cowner), cname, unmap_desc(cdesc)))

                asc_static_bin = f'{bin_name}$AscStatic'
                as_info = anon_compiled.get(asc_static_bin) if cmname == '<clinit>' else None
                marker_fields = cinfo.get('asc_trigger_fields')
                if (
                    as_info and as_info.get('asc_done') and ('<clinit>', '()V') in as_info['methods']
                    and cdef_flags & 0x0200 and marker_fields is not None
                    and raw_cinvs == [('static', asc_static_bin, 'done', '()Z')]
                    and not any(util.field_name(f.name) == 'ASC_INITIALISED' for f in cdef.fields)
                    and marker_fields <= {
                        util.field_name(f.name) for f in cdef.fields
                        if f.type.descriptor == 'I' and f.access_flags & 0x1019 == 0x1019
                    }
                ):
                    # Still expand and compare the real initialization body.
                    m_noise['asc_static_trigger'] += 1
                else:
                    expand_cinvs(raw_cinvs, bin_name, lambda_bodies)
                if as_info:
                    as_si = as_info.get('str_info_methods', {}).get(('<clinit>', '()V'))
                    if as_si is not None:
                        cur_ldc_u16.update(as_si[0])
                        if as_si[1]:
                            cur_has_str_getstatic = True
                    as_clinit = as_info['methods'].get(('<clinit>', '()V'))
                    if as_clinit is not None:
                        as_lambdas = {
                            (amn, amd): ainvs
                            for (amn, amd), (amf, ainvs) in as_info['methods'].items()
                            if amn.startswith('lambda$') and (amf & 0x1000)
                        }
                        expand_cinvs(as_clinit[1], asc_static_bin, as_lambdas, 1)
                        m_noise['asc_helper'] += 1
                stats['total_javac_invokes'] += len(cinvs)
                empty_unlocks = _elided_unlock_markers(dex, dm, cls_records, dinvs, cinvs)
                if empty_unlocks:
                    before = len(dinvs)
                    dinvs = [call for call in dinvs if call not in _INLINE_PAIR]
                    m_sugar['empty_inline_unlock_markers'] += before - len(dinvs)

                top_dex_prefix = desc[1:-1].split('$', 1)[0] + '$'
                top_bin_prefix = bin_name.split('$', 1)[0] + '$'
                expanded_dinvs = []
                dex_sb_cache_map = dex_str_u16_cache.setdefault(id(dex), {})
                dex_sb_info = (
                    scan_dex_sb_info(dex, dm, lookup_const_str_field, dex_sb_cache_map)
                    if had_indy_concat
                    else _empty_dex_sb_info()
                )

                def expand_dinvs(d_list, depth=0):
                    for dkind, downer, dname, ddesc in d_list:
                        downer_desc = f'L{downer};'
                        if (
                            dname == '<init>'
                            and depth < 4
                            and _is_inlined_dex_anon_cls(
                                downer,
                                top_dex_prefix,
                                dex,
                                cls_records,
                                bin_name_of,
                                compiled_classes,
                                model['owners'],
                            )
                        ):
                            idex, _, icdef, _ = cls_records[downer_desc]
                            idex_cache = dex_str_u16_cache.setdefault(id(idex), {})
                            for im in icdef.methods:
                                if not im._code_off:
                                    continue
                                if had_indy_concat:
                                    _merge_dex_sb_info(
                                        dex_sb_info,
                                        scan_dex_sb_info(idex, im, lookup_const_str_field, idex_cache),
                                    )
                                sub_invs = scan_dex_method_invokes(idex, im) or []
                                if im.name == '<init>':
                                    for sk, so, sn, sd in sub_invs:
                                        if not (sn == '<init>' and so in ('java/lang/Object', downer)):
                                            expanded_dinvs.append((sk, so, sn, sd))
                                else:
                                    expand_dinvs(sub_invs, depth + 1)
                            m_noise['anon_or_lambda_inline'] += 1
                        else:
                            expanded_dinvs.append((dkind, downer, dname, ddesc))

                expand_dinvs(dinvs)
                bare_dex_news = _count_bare_dex_news(dex, dm)
                if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                    # bare new-instance may also live in <clinit> folded into AscStatic
                    pass

                raw_d = collections.Counter((o, n, d) for _, o, n, d in dinvs)
                raw_c = collections.Counter((o, n, d) for item in raw_cinvs if item[0] != 'indy' for _, o, n, d in [item])
                if raw_d != raw_c:
                    stats['raw_diff_methods'] += 1

                def lookup_alias(owner_int, name, signature):
                    odesc = f'L{owner_int};'
                    expected = ('()[' if name == 'values' else '(Ljava/lang/String;)') + odesc
                    if signature != expected:
                        return None
                    shown = enums.static_name(odesc, name, signature)
                    return shown if shown and shown.startswith('asc_' + name) else None

                def norm_dname(dname, owner_int, signature):
                    if dname in ('values', 'valueOf'):
                        renamed = lookup_alias(owner_int, dname, signature)
                        if renamed:
                            return renamed
                    if dname in ('<init>', '<clinit>'):
                        return dname
                    jname = util.java_name(dname)
                    if jname != dname:
                        m_noise['identifier_escape'] += 1
                    return jname

                def norm_cname(owner_int, cname, cdesc):
                    if cname in ('<init>', '<clinit>'):
                        return cname
                    if cname.startswith(('asc_values', 'asc_valueOf')):
                        reserved = 'values' if cname.startswith('asc_values') else 'valueOf'
                        if cname == lookup_alias(owner_int, reserved, cdesc):
                            return cname
                    odesc = f'L{owner_int};'
                    for anc in ancestors(odesc):
                        if anc not in cls_records:
                            continue
                        odex, _, ocdef, _ = cls_records[anc]
                        for om in ocdef.methods:
                            if util.java_name(om.name) == cname:
                                op = odex.get_prototype(om.proto_idx)
                                od = f"({''.join(p.descriptor for p in op.parameters_type)}){odex.get_type(op.return_type_idx).descriptor}"
                                if od == cdesc:
                                    return cname
                    if '_' in cname:
                        for anc in ancestors(odesc):
                            if anc not in cls_records:
                                continue
                            odex, _, ocdef, _ = cls_records[anc]
                            for om in ocdef.methods:
                                jm = util.java_name(om.name)
                                if cname != jm and (
                                    (
                                        cname.startswith(jm + '_')
                                        and _TWIN_SUFFIX_RE.fullmatch(cname[len(jm) + 1 :])
                                    )
                                    or (
                                        om.name.startswith('lambda$')
                                        and cname == util.java_name(om.name.replace('$', '_'))
                                    )
                                ):
                                    op = odex.get_prototype(om.proto_idx)
                                    od = f"({''.join(p.descriptor for p in op.parameters_type)}){odex.get_type(op.return_type_idx).descriptor}"
                                    if od == cdesc:
                                        m_noise['bridge_or_twin_rename'] += 1
                                        return jm
                    return cname

                def canon_dkind(dk: str, dn: str) -> str:
                    if dn == '<init>':
                        return 'init'
                    if dk == 'static':
                        return 'static'
                    if dk == 'super':
                        return 'super'
                    if dk == 'direct':
                        return 'private'
                    return 'virt'

                def canon_ckind(ck: str, co: str, cn: str, cd: str) -> str:
                    if cn == '<init>':
                        return 'init'
                    if ck == 'static':
                        return 'static'
                    if ck == 'special':
                        rm = resolve_jvm_method(co, cn, cd, False)
                        if (rm is not None and (rm[1] & 0x0002)) or (rm is None and co == desc[1:-1]):
                            return 'private'
                        return 'super'
                    # JEP 181 nestmates: javac compiles private instance calls to invokevirtual
                    rm = resolve_jvm_method(co, cn, cd, False)
                    if rm is not None and rm[0] == f'L{co};' and (rm[1] & 0x0002):
                        return 'private'
                    return 'virt'

                d_counter = collections.Counter(
                    (canon_dkind(k, n), o, norm_dname(n, o, d), d) for k, o, n, d in expanded_dinvs
                )
                c_counter = collections.Counter()
                emitted_calls = collections.defaultdict(set)
                has_renames = False
                for kind_c, owner_c, name_c, desc_c in cinvs:
                    canonical = norm_cname(owner_c, name_c, desc_c)
                    dispatch = canon_ckind(kind_c, owner_c, canonical, desc_c)
                    c_counter[(dispatch, owner_c, canonical, desc_c)] += 1
                    emitted_calls[(dispatch, canonical, desc_c)].add((owner_c, name_c))
                    has_renames |= canonical != name_c

                def _check_method_order():
                    prior_order = len(order_shifts)
                    c_order_entry = cinfo.get('order_methods', {}).get((cmname, cmdesc))
                    if c_order_entry is None:
                        return
                    _, c_blocks_raw, c_succs, c_sw_loop_nodes = c_order_entry
                    c_lits_raw = cinfo.get('order_lits', {}).get((cmname, cmdesc), ())
                    d_order_res = scan_dex_method_order(dex, dm, with_lits=True)
                    if d_order_res is None:
                        return
                    d_blocks_raw, d_lits_raw = d_order_res

                    o_has_indy_concat = any(
                        ev[0] == 'indy' and ev[1] == 'java/lang/invoke/StringConcatFactory'
                        for b in c_blocks_raw
                        for ev in b
                    )
                    o_has_sb_d = any(
                        ev[0] == 'call' and is_string_builder(ev[2], ev[3])
                        for b in d_blocks_raw
                        for ev in b
                    )
                    o_has_sb_c = o_has_indy_concat or any(
                        ev[0] == 'call' and is_string_builder(unmap_bin(ev[2]), ev[3])
                        for b in c_blocks_raw
                        for ev in b
                    )
                    o_has_dex_super_init = any(
                        ev[0] == 'this_obj_init'
                        or (
                            ev[0] == 'call'
                            and ev[3] == '<init>'
                            and (
                                same_hierarchy(ev[2], desc[1:-1])
                                or (cinfo['super'] and ev[2] == unmap_bin(cinfo['super']))
                            )
                        )
                        for b in d_blocks_raw
                        for ev in b
                    )
                    o_has_close_d = any(
                        ev[0] == 'call' and ((ev[3] == 'close' and ev[4] == '()V') or ev[3] == 'closeFinally')
                        for b in d_blocks_raw
                        for ev in b
                    )
                    o_has_close_c = any(
                        ev[0] == 'call' and ev[3] == 'close' and ev[4] == '()V'
                        for b in c_blocks_raw
                        for ev in b
                    )
                    o_has_enum_values = any(
                        (
                            ev[0] == 'call'
                            and ev[3] in ('values', 'ordinal')
                            and is_enum_owner(unmap_bin(ev[2]))
                        )
                        or (
                            ev[0] == 'fput'
                            and unmap_bin(ev[2]).startswith('@anon:')
                            and ev[3].startswith('$SwitchMap$')
                        )
                        for b in c_blocks_raw
                        for ev in b
                    ) or any(
                        ev[0] == 'call' and ev[3] in ('values', 'ordinal') and is_enum_owner(ev[2])
                        for b in d_blocks_raw
                        for ev in b
                    )
                    d_clinit_sputs = (
                        {
                            resolve_field(ev[2], ev[3], ev[4], False)[:2]
                            for b in d_blocks_raw
                            for ev in b
                            if ev[0] == 'fput' and ev[1] == 'sput'
                        }
                        if cmname == '<clinit>'
                        else set()
                    )

                    def _is_order_sugar_call(o, n, d, side):
                        if empty_unlocks and side == 'dex' and ('static', o, n, d) in _INLINE_PAIR:
                            return True
                        if is_boxing(o, n, d):
                            return True
                        if side == 'javac' and (o, n, d) in (
                            ('java/lang/Long', 'compare', '(JJ)I'),
                            ('java/lang/Float', 'compare', '(FF)I'),
                            ('java/lang/Double', 'compare', '(DD)I'),
                            ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'),
                            ('java/lang/IllegalStateException', '<init>', '()V'),
                        ):
                            return True
                        if (
                            side == 'javac'
                            and bare_dex_news > 0
                            and (o, n, d)
                            in (
                                ('java/lang/Class', 'getName', '()Ljava/lang/String;'),
                                ('java/lang/Class', 'forName', '(Ljava/lang/String;)Ljava/lang/Class;'),
                            )
                        ):
                            return True
                        if (
                            n == 'asc_rethrow'
                            or (o.endswith('$AscThrows') and n == 'declared')
                            or (o.endswith('$AscCmp') and n in ('cmpl', 'cmpg'))
                            or (o.endswith('$AscClass') and n == 'of' and d == '(Ljava/lang/String;)Ljava/lang/Class;')
                        ):
                            return True
                        if (
                            o == 'java/lang/StringBuilder'
                            and (o_has_sb_c if side == 'dex' else o_has_sb_d)
                            and (
                                (n == '<init>' and d in ('()V', '(I)V', '(Ljava/lang/String;)V', '(Ljava/lang/CharSequence;)V'))
                                or (n == 'append' and (d in _SB_PRIM_APPEND_CATS or d in _SB_REF_APPEND_DESCS or d in ('([C)Ljava/lang/StringBuilder;', '([CII)Ljava/lang/StringBuilder;', '(Ljava/lang/CharSequence;II)Ljava/lang/StringBuilder;')))
                                or (n == 'toString' and d == '()Ljava/lang/String;')
                            )
                        ):
                            return True
                        if (
                            o_has_indy_concat
                            and (o, n, d)
                            in (
                                ('java/lang/String', 'valueOf', '(Ljava/lang/Object;)Ljava/lang/String;'),
                                ('java/lang/Object', 'toString', '()Ljava/lang/String;'),
                            )
                        ):
                            return True
                        if (
                            (n == 'ordinal' and d == '()I' and is_enum_owner(o))
                            or (n == 'values' and d == f'()[L{o};' and is_enum_owner(o))
                            or (o_has_enum_values and n == 'clone' and d == '()Ljava/lang/Object;' and o.startswith('[L'))
                        ):
                            return True
                        if (
                            (o, n, d) == ('java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;')
                            or (n == 'getClass' and d == '()Ljava/lang/Class;')
                        ):
                            return True
                        if (
                            (o, n, d) == ('java/lang/Throwable', 'addSuppressed', '(Ljava/lang/Throwable;)V')
                            or (n == 'closeFinally' and d == '(Ljava/io/Closeable;Ljava/lang/Throwable;)V')
                            or (side == 'dex' and d == '(Ljava/io/Closeable;Ljava/lang/Throwable;)V' and o_has_close_c)
                            or (n == 'close' and d == '()V' and (o_has_close_c if side == 'dex' else o_has_close_d))
                        ):
                            return True
                        if (
                            side == 'javac'
                            and cmname == '<init>'
                            and n == '<init>'
                            and d == '()V'
                            and (same_hierarchy(o, desc[1:-1]) or (cinfo['super'] and o == unmap_bin(cinfo['super'])))
                            and not o_has_dex_super_init
                        ):
                            return True
                        return False

                    def _norm_d_ev(ev):
                        if ev[0] == 'this_obj_init':
                            if sup_desc == 'Ljava/lang/Object;':
                                return None
                            return ('call', True, False, 'java/lang/Object', '<init>', '()V')
                        if ev[0] == 'aput':
                            return ev
                        if ev[0] == 'fput':
                            _, fk, o, fn, fd = ev
                            if _is_inlined_dex_anon_cls(
                                o,
                                top_dex_prefix,
                                dex,
                                cls_records,
                                bin_name_of,
                                compiled_classes,
                                model['owners'],
                            ):
                                return None
                            decl_d, shown_fn, rfd, rfl = resolve_field(o, fn, fd, False)
                            if rfl & 0x1000:
                                return None
                            return ('fput', fk, decl_d, shown_fn, rfd)
                        _, dk, o, n, d = ev
                        if n == '<init>' and _is_inlined_dex_anon_cls(
                            o,
                            top_dex_prefix,
                            dex,
                            cls_records,
                            bin_name_of,
                            compiled_classes,
                            model['owners'],
                        ):
                            return None
                        if _is_order_sugar_call(o, n, d, 'dex'):
                            return None
                        jn = n if n in ('<init>', '<clinit>') else util.java_name(n)
                        if n in ('values', 'valueOf'):
                            jn = lookup_alias(o, n, d) or jn
                        return ('call', n == '<init>', dk == 'static', o, jn, d)

                    def _norm_c_ev(ev):
                        if ev[0] == 'this_obj_init':
                            if sup_desc == 'Ljava/lang/Object;':
                                return None
                            return ('call', True, False, 'java/lang/Object', '<init>', '()V')
                        if ev[0] == 'aput':
                            return ev
                        if ev[0] == 'fput':
                            _, fk, co, fn, fd = ev
                            uo = unmap_bin(co)
                            ufd = unmap_desc(fd)
                            if uo == f'@anon:{bin_name}$AscStatic':
                                uo = desc[1:-1]
                            elif uo.startswith('@anon:'):
                                return None
                            decl_d, shown_fn, rfd, rfl = resolve_field(uo, fn, ufd, True)
                            if rfl & 0x1000:
                                return None
                            if (
                                cmname == '<clinit>'
                                and fk == 'sput'
                                and decl_d == desc
                                and (decl_d, shown_fn) not in d_clinit_sputs
                                and not (rfl & 0x0010)
                                and _I(dex.buf, cdef._class_def_off + 28)[0] != 0
                            ):
                                return None
                            return ('fput', fk, decl_d, shown_fn, rfd)
                        if ev[0] == 'indy':
                            return None
                        _, ck, co, cn, cd = ev
                        # Calls on the proven callback itself use the DEX
                        # owner even when javac assigned a different suffix.
                        uo = desc[1:-1] if co == bin_name and co in callbacks else unmap_bin(co)
                        ud = unmap_desc(cd)
                        if cn == '<init>' and co in anon_compiled:
                            return None
                        if _is_order_sugar_call(uo, cn, ud, 'javac'):
                            return None
                        nn = norm_cname(uo, cn, ud)
                        return ('call', nn == '<init>', ck == 'static', uo, nn, ud)

                    cls_super_int = unmap_bin(cinfo['super']) if cinfo.get('super') else None

                    def _ev_match(de, ce):
                        if de[0] != ce[0]:
                            return False
                        if de[0] == 'aput':
                            return de[1] == ce[1]
                        if de[0] == 'fput':
                            return de[1] == ce[1] and de[2] == ce[2] and de[3] == ce[3]
                        _, d_init, d_stat, do, dn, dd = de
                        _, c_init, c_stat, co, cn, cd = ce
                        if d_init != c_init or d_stat != c_stat or dn != cn:
                            return False
                        dp, _ = split_params(dd)
                        cp_, _ = split_params(cd)
                        if len(dp) != len(cp_):
                            return False
                        if d_init:
                            do_sub = is_sub_desc(desc, f'L{do};')
                            co_sub = is_sub_desc(desc, f'L{co};') or (cls_super_int is not None and co == cls_super_int)
                            if cmname == '<init>' and do_sub and co_sub:
                                if (f'L{do};' == desc) != (f'L{co};' == desc):
                                    return False
                                return dp == cp_
                            return same_hierarchy(do, co) and dp == cp_
                        if not same_hierarchy(do, co):
                            return False
                        return all(
                            d_t == c_t or is_sub_desc(c_t, d_t) or is_sub_desc(d_t, c_t)
                            for d_t, c_t in zip(dp, cp_)
                        )

                    def event_blocks(raw, is_class):
                        # Keep the original projection. An extra or optimized-out
                        # read must never mask an existing call/store permutation.
                        effects, accesses = [], []
                        normalize = _norm_c_ev if is_class else _norm_d_ev
                        for block in raw:
                            writes, ordered = [], []
                            has_read = False
                            for ev in block:
                                if ev[0] == 'fget':
                                    _, mode, owner, name, fd = ev
                                    if is_class:
                                        owner, fd = unmap_bin(owner), unmap_desc(fd)
                                        if owner.startswith('@anon:'):
                                            continue
                                    decl, shown, rd, flags = resolve_field(owner, name, fd, is_class)
                                    if flags & 0x1000:
                                        continue
                                    ordered.append(('fget', mode, decl, shown, rd))
                                    has_read = True
                                elif ev[0] in ('aget', 'length'):
                                    ordered.append(ev)
                                    has_read = True
                                else:
                                    item = normalize(ev)
                                    if item is not None:
                                        writes.append(item)
                                        if not (item[0] == 'call' and item[1] and cmname == '<init>'):
                                            ordered.append(item)
                            effects.append(writes)
                            # Keep JVM positions even for blocks with no
                            # reads. They can surround a 0/1 conversion and
                            # form a single run with a neighbouring read.
                            if is_class or (has_read and len(ordered) >= 2):
                                accesses.append(ordered)
                        return effects, accesses

                    d_blocks, d_accesses = event_blocks(d_blocks_raw, False)
                    c_blocks, c_accesses = event_blocks(c_blocks_raw, True)
                    runs = cinfo.get('boolean_runs', {}).get((cmname, cmdesc), ())
                    c_cfg = {bi: set(nxts) for bi, nxts in c_succs.items()}
                    if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                        as_m = anon_compiled[asc_static_bin].get('order_methods', {}).get(('<clinit>', '()V'))
                        if as_m is not None and as_m[1]:
                            c_blocks, c_accesses = event_blocks(as_m[1], True)
                            runs = anon_compiled[asc_static_bin].get('boolean_runs', {}).get(('<clinit>', '()V'), ())
                            c_cfg = {bi: set(nxts) for bi, nxts in as_m[2].items()}
                            c_sw_loop_nodes = as_m[3]

                    if cmname == '<init>' and d_blocks and c_blocks and c_blocks[0]:
                        # Pre-super statement check (`pre_super_empty_init`):
                        # ONLY allow javac's hoisted entry `super()` (`c0`) to move ahead of
                        # preceding DEX events when `c0` is a 0-arg superclass `<init>()V`
                        # whose ENTIRE superclass `<init>()V` chain up to `java/lang/Object`
                        # is mechanically proven side-effect-free.
                        c0 = c_blocks[0][0]
                        if (
                            c0[0] == 'call'
                            and c0[1]
                            and not c0[2]
                            and c0[5] == '()V'
                            and f'L{c0[3]};' != desc
                            and (same_hierarchy(c0[3], desc[1:-1]) or (cls_super_int is not None and c0[3] == cls_super_int))
                        ):
                            d_matches = [
                                (bi_s, ei_s)
                                for bi_s, blk_s in enumerate(d_blocks)
                                for ei_s, ev_s in enumerate(blk_s)
                                if _ev_match(ev_s, c0)
                            ]
                            if d_matches:
                                chosen_bi, chosen_ei = d_matches[0]
                                if c0[3] != 'java/lang/Object':
                                    non_obj = [
                                        (bi_s, ei_s)
                                        for bi_s, ei_s in d_matches
                                        if d_blocks[bi_s][ei_s][3] != 'java/lang/Object'
                                    ]
                                    if non_obj:
                                        chosen_bi, chosen_ei = non_obj[0]
                                if (chosen_bi > 0 or chosen_ei > 0) and is_empty_super_init_chain(sup_desc):
                                    moved_ev = d_blocks[chosen_bi].pop(chosen_ei)
                                    d_blocks[0].insert(0, moved_ev)
                                    stats['pre_super_empty_init_methods'] += 1
                                    m_noise['pre_super_empty_init'] += 1

                    def _sig(e):
                        if e[0] == 'aput':
                            return ('aput', e[1])
                        if e[0] == 'fput':
                            return ('fput', e[1], e[2], e[3])
                        return ('call', e[1], e[2], e[4], len(split_params(e[5])[0]))

                    if len(d_blocks) == 1 and len(c_blocks) == 1:
                        ds, cs = d_blocks[0], c_blocks[0]
                        if len(ds) == len(cs):
                            stats['order_straight_methods'] += 1
                            if not all(_ev_match(a, b) for a, b in zip(ds, cs)):
                                order_shifts.append((bin_name, cmname, cmdesc, ('straight', ds, cs)))
                    else:
                        stats['order_branch_methods'] += 1

                        d_flat = [(bi, ei, e, _sig(e)) for bi, b in enumerate(d_blocks) for ei, e in enumerate(b)]
                        c_flat = [(bi, ei, e, _sig(e)) for bi, b in enumerate(c_blocks) for ei, e in enumerate(b)]
                        d_scnt = collections.Counter(s for _, _, _, s in d_flat)
                        c_scnt = collections.Counter(s for _, _, _, s in c_flat)
                        c_pos_of = {
                            s: (bi, ei, e) for bi, ei, e, s in c_flat if c_scnt[s] == 1 and d_scnt[s] == 1
                        }

                        dom_cache = {}

                        def _entry_reaches_without(target_bi, avoid_bi):
                            if avoid_bi == 0:
                                return False
                            seen_b = dom_cache.get(avoid_bi)
                            if seen_b is None:
                                seen_b = {0}
                                stack_b = [0]
                                while stack_b:
                                    cur_b = stack_b.pop()
                                    for nb in c_cfg.get(cur_b, ()):
                                        if nb != avoid_bi and nb not in seen_b:
                                            seen_b.add(nb)
                                            stack_b.append(nb)
                                dom_cache[avoid_bi] = seen_b
                            return target_bi in seen_b

                        found_shift = None
                        for b in d_blocks:
                            uniq = [(e, _sig(e)) for e in b if _sig(e) in c_pos_of]
                            for k in range(len(uniq) - 1):
                                (de1, s1), (de2, s2) = uniq[k], uniq[k + 1]
                                cb1, ci1, ce1 = c_pos_of[s1]
                                cb2, ci2, ce2 = c_pos_of[s2]
                                if not (_ev_match(de1, ce1) and _ev_match(de2, ce2)):
                                    continue
                                if cb1 == cb2:
                                    if ci1 > ci2:
                                        found_shift = ('same_block_swap', s1, s2)
                                        break
                                elif not (cb1 in c_sw_loop_nodes and cb2 in c_sw_loop_nodes) and _entry_reaches_without(cb2, cb1):
                                    found_shift = ('dominance_broken', s1, s2)
                                    break
                            if found_shift:
                                break

                        if (
                            not found_shift
                            and d_blocks
                            and c_blocks
                            and len(d_blocks[0]) >= 2
                            and len(d_blocks[0]) == len(c_blocks[0])
                            and collections.Counter(_sig(e) for e in d_blocks[0])
                            == collections.Counter(_sig(e) for e in c_blocks[0])
                            and not all(_ev_match(a, b) for a, b in zip(d_blocks[0], c_blocks[0]))
                        ):
                            found_shift = (
                                'entry_block_perm',
                                [_sig(x) for x in d_blocks[0]],
                                [_sig(x) for x in c_blocks[0]],
                            )

                        if not found_shift:
                            found_shift = _effect_permutation(d_blocks, c_blocks, runs)
                        if found_shift:
                            order_shifts.append((bin_name, cmname, cmdesc, found_shift))

                    read_shift = None
                    if len(order_shifts) == prior_order and d_accesses and c_accesses:
                        shift = _effect_permutation(d_accesses, c_accesses, runs)
                        if shift:
                            read_shift = ('read_order', *shift[1:])
                            order_shifts.append((bin_name, cmname, cmdesc, read_shift))

                    # Same-block repeated-signature literal-argument order check
                    # (e.g. `set(12, 0); set(13, 0);`, `put(k1, 1); put(k2, 2);`,
                    # `bindLong(9, a); bindLong(10, b);`, `arr[48] = 551; arr[69] = 550;`).
                    if len(order_shifts) == prior_order and d_lits_raw and c_lits_raw:
                        c_lits_eff = c_lits_raw
                        c_raw_eff = c_blocks_raw
                        if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                            as_m = anon_compiled[asc_static_bin].get('order_methods', {}).get(('<clinit>', '()V'))
                            if as_m is not None and as_m[1]:
                                c_raw_eff = as_m[1]
                                c_lits_eff = anon_compiled[asc_static_bin].get('order_lits', {}).get(('<clinit>', '()V'), ())
                        d_lit_by_sig = collections.defaultdict(list)
                        for bi_l, blk_l in enumerate(d_blocks_raw):
                            bl_map = d_lits_raw[bi_l] if bi_l < len(d_lits_raw) else {}
                            for ei_l, raw_ev in enumerate(blk_l):
                                if raw_ev[0] in ('fget', 'aget', 'length', 'fput', 'indy', 'this_obj_init'):
                                    continue
                                nev = _norm_d_ev(raw_ev)
                                if nev is not None and nev[0] in ('call', 'aput'):
                                    d_lit_by_sig[_sig(nev)].append((bi_l, bl_map.get(ei_l)))
                        c_lit_by_sig = collections.defaultdict(list)
                        for bi_l, blk_l in enumerate(c_raw_eff):
                            bl_map = c_lits_eff[bi_l] if bi_l < len(c_lits_eff) else {}
                            for ei_l, raw_ev in enumerate(blk_l):
                                if raw_ev[0] in ('fget', 'aget', 'length', 'fput', 'indy', 'this_obj_init'):
                                    continue
                                nev = _norm_c_ev(raw_ev)
                                if nev is not None and nev[0] in ('call', 'aput'):
                                    c_lit_by_sig[_sig(nev)].append((bi_l, bl_map.get(ei_l)))
                        for s_lit, d_occ in d_lit_by_sig.items():
                            c_occ = c_lit_by_sig.get(s_lit)
                            if not c_occ or len(d_occ) != len(c_occ) or len(d_occ) < 2:
                                continue
                            if len({b for b, _ in d_occ}) != 1 or len({b for b, _ in c_occ}) != 1:
                                continue
                            d_seq = [l for _, l in d_occ]
                            c_seq = [l for _, l in c_occ]
                            if (
                                all(l is not None for l in d_seq)
                                and all(l is not None for l in c_seq)
                                and collections.Counter(d_seq) == collections.Counter(c_seq)
                                and len(set(d_seq)) >= 2
                                and d_seq != c_seq
                            ):
                                order_shifts.append((bin_name, cmname, cmdesc, ('same_sig_lit_order', s_lit, d_seq, c_seq)))
                                break

                        # Explicit StringBuilder call-sequence order check (when javac did NOT lower to StringConcatFactory):
                        # project onto java/lang/StringBuilder calls alone so interleaving with pure arg evaluations
                        # (e.g. D8 evaluating args before <init>) never false-positives, while append/toString swaps are caught.
                        if len(order_shifts) == prior_order and not o_has_indy_concat and o_has_sb_d and o_has_sb_c:
                            d_sb_occ = []
                            for bi_l, blk_l in enumerate(d_blocks_raw):
                                bl_map = d_lits_raw[bi_l] if bi_l < len(d_lits_raw) else {}
                                for ei_l, raw_ev in enumerate(blk_l):
                                    if raw_ev[0] == 'call' and raw_ev[2] == 'java/lang/StringBuilder':
                                        d_sb_occ.append((bi_l, (raw_ev[3], raw_ev[4], bl_map.get(ei_l))))
                            c_sb_occ = []
                            for bi_l, blk_l in enumerate(c_raw_eff):
                                bl_map = c_lits_eff[bi_l] if bi_l < len(c_lits_eff) else {}
                                for ei_l, raw_ev in enumerate(blk_l):
                                    if raw_ev[0] == 'call' and raw_ev[2] == 'java/lang/StringBuilder':
                                        c_sb_occ.append((bi_l, (raw_ev[3], raw_ev[4], bl_map.get(ei_l))))
                            if (
                                len(d_sb_occ) == len(c_sb_occ)
                                and len(d_sb_occ) >= 2
                                and len({b for b, _ in d_sb_occ}) == 1
                                and len({b for b, _ in c_sb_occ}) == 1
                            ):
                                d_sb_seq = [x for _, x in d_sb_occ]
                                c_sb_seq = [x for _, x in c_sb_occ]
                                if (
                                    collections.Counter(d_sb_seq) == collections.Counter(c_sb_seq)
                                    and len(set(d_sb_seq)) >= 2
                                    and d_sb_seq != c_sb_seq
                                ):
                                    order_shifts.append((bin_name, cmname, cmdesc, ('sb_call_order', d_sb_seq, c_sb_seq)))

                    # Gate 10: Intramethod reaching-definitions call receiver & argument provenance
                    c_prov_raw = cinfo.get('prov_methods', {}).get((cmname, cmdesc))
                    if cmname == '<clinit>' and asc_static_bin in anon_compiled:
                        as_pr = anon_compiled[asc_static_bin].get('prov_methods', {}).get(('<clinit>', '()V'))
                        if as_pr:
                            c_prov_raw = as_pr
                    if c_prov_raw is None:
                        return
                    # Compute occurrence numbers in the same name space as javac.
                    # A return-type twin has its own emitted name. Conversely, a
                    # retained synthetic overload still consumes an ordinal. Only
                    # use exact signatures with a unique resolved spelling.
                    emitted_names = {}
                    matched_twins = set()
                    for dk, do, dn, dd in dinvs:
                        if dd.endswith('V'):
                            continue
                        key = (do, dn, dd)
                        if dn in ('values', 'valueOf'):
                            renamed = lookup_alias(do, dn, dd)
                            if renamed:
                                emitted_names[key] = renamed
                                continue
                        if not has_renames and key not in dex_synth_methods:
                            continue
                        dispatch = canon_dkind(dk, dn)
                        shown = util.java_name(dn)
                        candidates = {
                            (co, cn) for co, cn in emitted_calls.get((dispatch, shown, dd), ())
                            if co == do or (dispatch == 'virt' and same_hierarchy(co, do))
                        }
                        # javac names the static receiver type at invokevirtual.
                        # Several subtypes can reference the same retained bridge.
                        # Ordinals of virtual calls depend on the spelling, not
                        # the receiver owner. Never guess across distinct names.
                        spellings = {cn for _, cn in candidates}
                        if len(spellings) == 1:
                            cn = next(iter(spellings))
                            emitted_names[key] = cn
                            if cn != shown:
                                matched_twins.update((co, cn, dd) for co, _ in candidates)
                    d_prov_raw = scan_dex_method_provenance(
                        dex, dm, synth_methods=dex_synth_methods, emitted_names=emitted_names,
                    )
                    if not d_prov_raw:
                        return
                    dm_proto = dex.get_prototype(dm.proto_idx)
                    dm_ps = tuple(p.descriptor for p in dm_proto.parameters_type)
                    cm_ps, _ = split_params(unmapped_cmdesc)
                    dm_raw_desc = (
                        f"({''.join(dm_ps)})"
                        f"{dex.get_type(dm_proto.return_type_idx).descriptor}"
                    )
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
                    is_inner_ctor = cmname == '<init>' and (
                        model['owners'].get(desc) is not None or '$' in desc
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
                                uo = unmap_bin(fo)
                                if uo == f'@anon:{bin_name}$AscStatic':
                                    uo = desc[1:-1]
                                elif uo.startswith('@anon:'):
                                    return k
                                ufd = unmap_desc(fd)
                                decl_d, shown_fn, _, rfl = resolve_field(uo, fn, ufd, True)
                            else:
                                if _is_inlined_dex_anon_cls(
                                    fo, top_dex_prefix, dex, cls_records, bin_name_of, compiled_classes, model['owners']
                                ):
                                    return k
                                decl_d, shown_fn, _, rfl = resolve_field(fo, fn, fd, False)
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
                                nn = mn if (uo, mn, ud) in matched_twins else norm_cname(uo, mn, ud)
                                ar = len(split_params(ud)[0])
                            else:
                                if _is_inlined_dex_anon_cls(
                                    co, top_dex_prefix, dex, cls_records, bin_name_of, compiled_classes, model['owners']
                                ):
                                    return 'CALL_RET'
                                nn = emitted_names.get((co, mn, cd))
                                if nn is None:
                                    nn = mn if mn in ('<init>', '<clinit>') else util.java_name(mn)
                                ar = len(split_params(cd)[0])
                            if o_has_sb_d and nn in ('toString', 'valueOf', 'concat'):
                                ord_v = None
                            if (
                                not st
                                and nn == 'equals'
                                and ar == 1
                                and any(
                                    co_x == 'java/lang/String' and cn_x == 'hashCode' and cd_x == '()I'
                                    for _, co_x, cn_x, cd_x in cinvs
                                )
                            ):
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

                    _PROV_META_TAGS = frozenset({'_ONE', '_BIT01', '_BOOL_MAT'})

                    def _norm_prov_set(pset, is_cls_side: bool):
                        if pset is None:
                            return None
                        return frozenset(_norm_prov_atom(a, is_cls_side) for a in pset if a not in _PROV_META_TAGS)

                    def _prov_bit_flags(pset):
                        if not pset:
                            return (False, False)
                        return ('_BIT01' in pset, '_BOOL_MAT' in pset)

                    def ordered_inputs(blocks, sites, is_class):
                        """Align proven inputs with the raw call sequence before
                        discarding builder sugar or grouping by signature.
                        Layout changes across branches are not permutations.
                        """
                        calls = iter(site for site in sites if site[0] == 'call')
                        result = []
                        for block in blocks:
                            groups = collections.defaultdict(list)
                            for ev in block:
                                if ev[0] != 'call':
                                    continue
                                site = next(calls, None)
                                if site is None or site[:5] != ev:
                                    return ()  # unreachable code or a synthetic bridge
                                _, mode, own, name, md, recv, args = site
                                if name == '<init>':
                                    continue
                                if is_class:
                                    own = desc[1:-1] if own == bin_name and own in callbacks else unmap_bin(own)
                                    md = unmap_desc(md)
                                else:
                                    name = util.java_name(name)
                                groups[(own, name)].append((mode == 'static', md, recv, args))
                            for (own, name), group in groups.items():
                                if len(group) < 2:
                                    continue
                                seq = []
                                for static, md, recv, args in group:
                                    inputs = tuple(
                                        tuple(sorted(_norm_prov_set(ps, is_class) or (), key=repr))
                                        for ps in (recv, *args)
                                    )
                                    seq.append((own, name, static, md, inputs))
                                result.append(seq)
                        return result if next(calls, None) is None else ()

                    if len(order_shifts) == prior_order or read_shift:
                        ordered = ordered_inputs(d_blocks_raw, d_prov_raw, False)
                        if ordered:
                            paired = ordered_inputs(c_blocks_raw, c_prov_raw, True)
                            shift = _effect_permutation(ordered, paired)
                            if shift:
                                # One diagnostic per method, but keep both pieces
                                # of evidence. A pre-existing read shift must not
                                # hide a new permutation of the call arguments.
                                detail = ('call_input_order', *shift[1:])
                                if read_shift:
                                    order_shifts[-1] = (bin_name, cmname, cmdesc, (*detail, read_shift))
                                else:
                                    order_shifts.append((bin_name, cmname, cmdesc, detail))

                    d_p_by_sig = collections.defaultdict(list)
                    d_ifield_by_sig = collections.defaultdict(list)
                    d_all_cond_provs = frozenset()
                    for item in d_prov_raw:
                        if item[0] == 'cond_provs':
                            d_all_cond_provs = _norm_prov_set(item[1], False) or frozenset()
                            continue
                        if item[0] == 'ifield':
                            _, fk_p, fo_i, fn_p, fd_p, fr_p = item
                            if _is_inlined_dex_anon_cls(
                                fo_i,
                                top_dex_prefix,
                                dex,
                                cls_records,
                                bin_name_of,
                                compiled_classes,
                                model['owners'],
                            ):
                                continue
                            decl_d, shown_fn, _, rfl = resolve_field(fo_i, fn_p, fd_p, False)
                            if not (rfl & 0x1000):
                                d_ifield_by_sig[('ifield', fk_p, decl_d, shown_fn)].append(_norm_prov_set(fr_p, False))
                            continue
                        if item[0] == 'this_obj_init':
                            nev = _norm_d_ev(('this_obj_init',))
                            rp, aps = item[1], item[2]
                        else:
                            nev = _norm_d_ev(item[:5])
                            rp, aps = item[5], item[6]
                        if nev is not None and nev[0] == 'call':
                            d_p_by_sig[_sig(nev)].append(
                                (
                                    nev,
                                    _norm_prov_set(rp, False),
                                    tuple(_norm_prov_set(x, False) for x in aps),
                                    tuple(_prov_bit_flags(x) for x in aps),
                                )
                            )

                    c_p_by_sig = collections.defaultdict(list)
                    c_ifield_by_sig = collections.defaultdict(list)
                    c_all_cond_provs = frozenset()
                    for item in c_prov_raw:
                        if item[0] == 'cond_provs':
                            c_all_cond_provs = _norm_prov_set(item[1], True) or frozenset()
                            continue
                        if item[0] == 'ifield':
                            _, fk_p, co_p, fn_p, fd_p, fr_p = item
                            uo_p = unmap_bin(co_p)
                            if uo_p.startswith('@anon:'):
                                continue
                            decl_d, shown_fn, _, rfl = resolve_field(uo_p, fn_p, unmap_desc(fd_p), True)
                            if not (rfl & 0x1000):
                                c_ifield_by_sig[('ifield', fk_p, decl_d, shown_fn)].append(_norm_prov_set(fr_p, True))
                            continue
                        if item[0] == 'this_obj_init':
                            nev = _norm_c_ev(('this_obj_init',))
                            rp, aps = item[1], item[2]
                        else:
                            nev = _norm_c_ev(item[:5])
                            rp, aps = item[5], item[6]
                        if nev is not None and nev[0] == 'call':
                            c_p_by_sig[_sig(nev)].append(
                                (
                                    nev,
                                    _norm_prov_set(rp, True),
                                    tuple(_norm_prov_set(x, True) for x in aps),
                                    tuple(_prov_bit_flags(x) for x in aps),
                                )
                            )

                    def _expand_prov(pset, is_ref_slot: bool, p_d: str, side: str):
                        e = set(pset)
                        had_01_phi = 'NULL_ZERO' in pset and 'CONST' in pset
                        had_orig_const = 'CONST' in pset
                        had_orig_comp = _prov_has_cat(pset, 'COMPUTED')
                        if side == 'dex' and 'CONST_EXPR' in e:
                            # JLS 15.28: folded arithmetic on literals/constant fields can become CONST / NULL_ZERO in javac
                            e.update(('CONST', 'NULL_ZERO'))
                        if not is_ref_slot:
                            if had_01_phi:
                                e.add('COMPUTED')
                            if p_d in ('F', 'D'):
                                if had_orig_const:
                                    e.add('COMPUTED')
                                if had_orig_comp:
                                    e.add('CONST')
                            if side == 'dex' and _prov_has_cat(pset, 'SFIELD'):
                                # JLS 4.12.4: javac inlines static final primitive constants (e.g. R.id.*, Double.NaN)
                                e.update(('CONST', 'NULL_ZERO', 'COMPUTED'))
                        else:
                            if (
                                side == 'dex'
                                and _prov_has_cat(e, 'SFIELD')
                                and p_d in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;', 'Ljava/lang/Object;')
                            ):
                                # JLS 4.12.4: javac inlines static final String constant variables
                                e.add('CONST')
                            if (
                                side == 'dex'
                                and o_has_sb_d
                                and _prov_has_cat(e, 'CALL_RET')
                                and p_d in ('Ljava/lang/String;', 'Ljava/lang/CharSequence;', 'Ljava/lang/Object;')
                            ):
                                e.add('CONST')
                        return e

                    def _fmt_prov(pset):
                        return sorted(_fmt_prov_atom(a) for a in pset)

                    def _slot_prov_shift(slot_lbl: str, is_ref_slot: bool, p_d: str, pd_set, pc_set, d_bf=(False, False), c_bf=(False, False)):
                        if not pd_set or not pc_set:
                            return None
                        if p_d == 'Z' and (
                            (
                                pc_set == {'NULL_ZERO', 'CONST'}
                                and any(
                                    _atom_cat(a) in _PROV_FINE_CATS
                                    or (isinstance(a, tuple) and a[0] == 'PARAM')
                                    for a in pd_set
                                )
                            )
                            or (
                                pd_set == {'NULL_ZERO', 'CONST'}
                                and any(
                                    _atom_cat(a) in _PROV_FINE_CATS
                                    or (isinstance(a, tuple) and a[0] == 'PARAM')
                                    for a in pc_set
                                )
                            )
                        ):
                            # Symmetric 0/1 boolean materialization diamond vs direct boolean provenance
                            # (only valid for boolean `Z` slots, not arbitrary `int`/`long` constants).
                            return None
                        # Exact {0, 1} boolean-diamond materialization into int/byte/short/char slots:
                        # require strictly `{0, 1}` literals (`_BIT01`, no non-1 `CONST`) on one side,
                        # a `bool_arm_conds`-derived boolean materialization (`_BOOL_MAT`) on the other,
                        # AND condition-provenance overlap with an actual branch condition on the `{0,1}` side.
                        d_is_bit01, d_is_bmat = d_bf
                        c_is_bit01, c_is_bmat = c_bf
                        if p_d in ('I', 'B', 'S', 'C') and (
                            (
                                c_is_bit01
                                and pc_set == {'NULL_ZERO', 'CONST'}
                                and d_is_bmat
                                and bool(c_all_cond_provs)
                                and any(_atoms_match_norm(ad, ac, is_inner_ctor=False, has_sb=False) for ad in pd_set for ac in c_all_cond_provs)
                            )
                            or (
                                d_is_bit01
                                and pd_set == {'NULL_ZERO', 'CONST'}
                                and c_is_bmat
                                and bool(d_all_cond_provs)
                                and any(_atoms_match_norm(ad, ac, is_inner_ctor=False, has_sb=False) for ad in d_all_cond_provs for ac in pc_set)
                            )
                        ):
                            return None
                        ed = _expand_prov(pd_set, is_ref_slot, p_d, 'dex')
                        ec = _expand_prov(pc_set, is_ref_slot, p_d, 'javac')
                        use_ic = is_inner_ctor and is_ref_slot
                        use_sb = o_has_sb_d and is_ref_slot
                        if not any(_atoms_match_norm(ad, ac, is_inner_ctor=use_ic, has_sb=use_sb) for ad in ed for ac in ec):
                            return ('disjoint', slot_lbl, _fmt_prov(pd_set), _fmt_prov(pc_set))
                        if is_ref_slot:
                            if pc_set == frozenset({'NULL_ZERO'}) and pd_set != frozenset({'NULL_ZERO'}):
                                return ('collapsed_to_null', slot_lbl, _fmt_prov(pd_set), _fmt_prov(pc_set))
                            only_hard_nonnull = all(
                                a in ('THIS', 'NEW') or (isinstance(a, tuple) and a[0] == 'PARAM')
                                for a in pd_set
                            )
                            if only_hard_nonnull and 'NULL_ZERO' in pc_set and not c_sw_loop_nodes:
                                return ('spurious_null', slot_lbl, _fmt_prov(pd_set), _fmt_prov(pc_set))
                        elif (
                            p_d in ('I', 'J', 'S', 'B', 'C')
                            and not c_sw_loop_nodes
                            and not _prov_has_cat(pd_set, 'SFIELD')
                            and not _prov_has_cat(pc_set, 'SFIELD')
                        ):
                            _step_ops = ('I_ADD', 'I_SUB', 'L_ADD', 'L_SUB')

                            def _is_lstep(a):
                                if not (isinstance(a, tuple) and len(a) == 4 and a[0] == 'COMPUTED' and a[1] in _step_ops):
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

                            if any(_is_lstep(a) for a in pd_set) and any(_is_lstep(a) for a in pc_set):
                                _seed_cats = ('NULL_ZERO', 'IFIELD', 'CALL_RET', 'ARRAY_ELEM')
                                d_seed = any(
                                    (isinstance(a, tuple) and a and a[0] == 'PARAM') or _atom_cat(a) in _seed_cats
                                    for a in pd_set
                                )
                                c_seed = any(
                                    (isinstance(a, tuple) and a and a[0] == 'PARAM') or _atom_cat(a) in _seed_cats
                                    for a in pc_set
                                )
                                if d_seed != c_seed:
                                    return ('loop_index_seed_shift', slot_lbl, _fmt_prov(pd_set), _fmt_prov(pc_set))
                        return None

                    singleton_enum_super_ok = False
                    if is_enum and cmname == '<init>':
                        dm_pr = dex.get_prototype(dm.proto_idx)
                        dm_raw_p = ''.join(p.descriptor for p in dm_pr.parameters_type)
                        if not dm_raw_p.startswith('Ljava/lang/String;I'):
                            dex_enum_flds = [
                                f for f in cdef.fields if (f.access_flags & 0x4008) == 0x4008
                            ] or [
                                f for f in cdef.fields
                                if (f.access_flags & 0x0018) == 0x0018 and f.type.descriptor == desc
                            ]
                            cls_enum_flds = [
                                fn_c for fn_c, fd_c, ff_c in cinfo.get('fields', ())
                                if (ff_c & 0x4018) == 0x4018 and fd_c == f"L{cinfo['this']};"
                            ]
                            if len(dex_enum_flds) == 1 and len(cls_enum_flds) == 1:
                                dex_super_args = _dex_singleton_enum_super_args(dex, dm)
                                if (
                                    dex_super_args is not None
                                    and dex_super_args[1] == 0
                                    and dex_super_args[0] == dex_enum_flds[0].name
                                    and dex_super_args[0] == cls_enum_flds[0]
                                ):
                                    singleton_enum_super_ok = True

                    def _call_site_shift(d_site, c_site):
                        de_s, d_rp_s, d_aps_s, d_bfs_s = d_site
                        ce_s, c_rp_s, c_aps_s, c_bfs_s = c_site
                        if not _ev_match(de_s, ce_s):
                            return ('ev_mismatch',)
                        cp_ds, _ = split_params(de_s[5])
                        if len(d_aps_s) != len(cp_ds) or len(c_aps_s) != len(cp_ds):
                            return None
                        if not de_s[2]:
                            r_sh = _slot_prov_shift('receiver', True, f'L{de_s[3]};', d_rp_s, c_rp_s)
                            if r_sh is not None:
                                return r_sh
                        is_singleton_enum_super = (
                            singleton_enum_super_ok
                            and de_s[3] == 'java/lang/Enum'
                            and de_s[4] == '<init>'
                            and de_s[5] == '(Ljava/lang/String;I)V'
                        )
                        for aj_s, ap_d_s in enumerate(cp_ds):
                            if is_singleton_enum_super and (
                                (aj_s == 0 and d_aps_s[0] == frozenset({'CONST'}) and c_aps_s[0] == frozenset({('PARAM', 0)}))
                                or (aj_s == 1 and d_aps_s[1] == frozenset({'NULL_ZERO'}) and c_aps_s[1] == frozenset({('PARAM', 1)}))
                            ):
                                continue
                            a_sh = _slot_prov_shift(
                                f'arg#{aj_s}',
                                ap_d_s.startswith(('L', '[')),
                                ap_d_s,
                                d_aps_s[aj_s],
                                c_aps_s[aj_s],
                                d_bfs_s[aj_s],
                                c_bfs_s[aj_s],
                            )
                            if a_sh is not None:
                                return a_sh
                        return None

                    def _bipartite_sites(left_sites, right_sites, ok_pred):
                        n_l, n_r = len(left_sites), len(right_sites)
                        adj = [[j for j in range(n_r) if ok_pred(left_sites[i], right_sites[j])] for i in range(n_l)]
                        match_r = [-1] * n_r

                        def _aug_s(u, vis):
                            for v in adj[u]:
                                if vis[v]:
                                    continue
                                vis[v] = True
                                if match_r[v] == -1 or _aug_s(match_r[v], vis):
                                    match_r[v] = u
                                    return True
                            return False

                        for u in range(n_l):
                            if not _aug_s(u, [False] * n_r):
                                ur_idx = next((k for k in range(n_r) if match_r[k] == -1), 0)
                                return (left_sites[u], right_sites[ur_idx])
                        return None

                    stats['prov_compared_methods'] += 1
                    for sig_k, d_items in d_p_by_sig.items():
                        c_items = c_p_by_sig.get(sig_k)
                        if not c_items:
                            continue
                        if len(d_items) == 1 and len(c_items) == 1:
                            if not _ev_match(d_items[0][0], c_items[0][0]):
                                continue
                            stats['prov_compared_calls'] += 1
                            sh = _call_site_shift(d_items[0], c_items[0])
                            if sh is not None and sh != ('ev_mismatch',):
                                provenance_shifts.append((bin_name, cmname, cmdesc, sig_k, sh))
                                break
                        else:
                            if not any(_ev_match(d_it[0], c_it[0]) for d_it in d_items for c_it in c_items):
                                continue
                            stats['prov_compared_calls'] += min(len(d_items), len(c_items))
                            ok_cs = lambda ds, cs: _call_site_shift(ds, cs) is None
                            if len(d_items) <= len(c_items):
                                mis_cs = _bipartite_sites(d_items, c_items, ok_cs)
                                if mis_cs is not None:
                                    sh = _call_site_shift(mis_cs[0], mis_cs[1])
                                    if sh is not None and sh != ('ev_mismatch',):
                                        provenance_shifts.append((bin_name, cmname, cmdesc, sig_k, sh))
                                        break
                                if len(c_items) > len(d_items):
                                    bad_extra = next(
                                        (c_it for c_it in c_items if not any(ok_cs(d_it, c_it) for d_it in d_items)),
                                        None,
                                    )
                                    if bad_extra is not None:
                                        sh = _call_site_shift(d_items[0], bad_extra)
                                        if sh is not None and sh != ('ev_mismatch',):
                                            provenance_shifts.append((bin_name, cmname, cmdesc, sig_k, sh))
                                            break
                            else:
                                mis_rev = _bipartite_sites(c_items, d_items, lambda cs, ds: ok_cs(ds, cs))
                                if mis_rev is not None:
                                    sh = _call_site_shift(mis_rev[1], mis_rev[0])
                                    if sh is not None and sh != ('ev_mismatch',):
                                        provenance_shifts.append((bin_name, cmname, cmdesc, sig_k, sh))
                                        break
                    else:
                        for fsig_k, d_fr_list in d_ifield_by_sig.items():
                            c_fr_list = c_ifield_by_sig.get(fsig_k)
                            if not c_fr_list:
                                continue
                            ok_fr = lambda d_fr, c_fr: _slot_prov_shift('field_receiver', True, fsig_k[2], d_fr, c_fr) is None
                            if len(d_fr_list) <= len(c_fr_list):
                                mis_fr = _bipartite_sites(d_fr_list, c_fr_list, ok_fr)
                                if mis_fr is not None:
                                    sh = _slot_prov_shift('field_receiver', True, fsig_k[2], mis_fr[0], mis_fr[1])
                                    if sh is not None:
                                        provenance_shifts.append((bin_name, cmname, cmdesc, fsig_k, sh))
                                        break
                                if len(c_fr_list) > len(d_fr_list):
                                    bad_fr = next(
                                        (c_fr for c_fr in c_fr_list if not any(ok_fr(d_fr, c_fr) for d_fr in d_fr_list)),
                                        None,
                                    )
                                    if bad_fr is not None:
                                        sh = _slot_prov_shift('field_receiver', True, fsig_k[2], d_fr_list[0], bad_fr)
                                        if sh is not None:
                                            provenance_shifts.append((bin_name, cmname, cmdesc, fsig_k, sh))
                                            break
                            else:
                                mis_fr_r = _bipartite_sites(c_fr_list, d_fr_list, lambda c_fr, d_fr: ok_fr(d_fr, c_fr))
                                if mis_fr_r is not None:
                                    sh = _slot_prov_shift('field_receiver', True, fsig_k[2], mis_fr_r[1], mis_fr_r[0])
                                    if sh is not None:
                                        provenance_shifts.append((bin_name, cmname, cmdesc, fsig_k, sh))
                                        break

                if d_counter == c_counter:
                    _check_method_order()
                    if m_sugar:
                        stats['sugar_equivalent_methods'] += 1
                        sugar_rule_methods.update(m_sugar.keys())
                    else:
                        stats['exact_match_methods'] += 1
                    combined = m_noise + m_sugar
                    noise.update(combined)
                    for k in combined:
                        noise_methods[k] += 1
                    continue

                common = d_counter & c_counter
                d_rem = list((d_counter - common).elements())
                c_rem = list((c_counter - common).elements())
                if had_indy_concat:
                    rem_tag_init = dex_sb_info['const_str_inits'] + dex_sb_info['nested_sb_inits']
                    for idx_dr, dc_item in enumerate(d_rem):
                        if (
                            rem_tag_init > 0
                            and dc_item == ('init', 'java/lang/StringBuilder', '<init>', '(Ljava/lang/String;)V')
                        ):
                            d_rem[idx_dr] = ('init', 'java/lang/StringBuilder', '<init>', '(@CONST_STR_INIT;)V')
                            rem_tag_init -= 1

                def _anon_sibling_swap(oa, ob):
                    if ob.startswith('@anon:'):
                        raw_ob = ob[6:]
                        if raw_ob.startswith(top_bin_prefix) and _ANON_BIN_RE.search(raw_ob):
                            da_desc = f'L{oa};'
                            db_desc = f'L{ob};'
                            if (
                                (oa.startswith(top_dex_prefix) and _ANON_DEX_RE.search(oa))
                                or model['owners'].get(da_desc) == desc
                            ):
                                return (
                                    supers_of.get(da_desc) is not None
                                    and supers_of.get(da_desc) == supers_of.get(db_desc)
                                )
                    if not (
                        oa.startswith(top_dex_prefix)
                        and _ANON_DEX_RE.search(oa)
                        and (ob.startswith(top_dex_prefix) or ob.startswith(top_bin_prefix))
                        and _ANON_BIN_RE.search(ob)
                    ):
                        return False
                    da_desc = f'L{oa};'
                    db_desc = dex_desc_of_bin.get(ob) or f'L{ob};'
                    return supers_of.get(da_desc) is not None and supers_of.get(da_desc) == supers_of.get(db_desc)

                def _valid_virtual_override(oa: str, ob: str, rd, rc) -> bool:
                    d1, f1 = rd
                    d2, f2 = rc
                    if (f1 & 0x000A) or (f2 & 0x000A):
                        return False
                    if is_sub_desc(d1, d2):
                        return bool(f2 & 0x0005) or pkg_of(d1) == pkg_of(d2)
                    if is_sub_desc(d2, d1):
                        return bool(f1 & 0x0005) or pkg_of(d1) == pkg_of(d2)
                    # JLS 8.4.8.4: subtype inherits concrete/abstract method satisfying interface
                    da_d = oa if oa.startswith('[') else f'L{oa};'
                    db_d = ob if ob.startswith('[') else f'L{ob};'
                    sub_owner = db_d if is_sub_desc(db_d, da_d) else da_d
                    if is_sub_desc(sub_owner, d1) and is_sub_desc(sub_owner, d2):
                        ok1 = bool(f1 & 0x0005) or pkg_of(sub_owner) == pkg_of(d1)
                        ok2 = bool(f2 & 0x0005) or pkg_of(sub_owner) == pkg_of(d2)
                        return ok1 and ok2
                    return False

                def same_call(call_a, call_b):
                    ka, oa, na, da = call_a
                    kb, ob, nb, db = call_b
                    if ka == 'static' and kb == 'static' and oa == ob and da == db and f'L{oa};' not in cls_records:
                        if (na, nb) == ('values', 'asc_values') and da == f'()[L{oa};':
                            return 'enum_sugar'
                        if (na, nb) == ('valueOf', 'asc_valueOf') and da == f'(Ljava/lang/String;)L{oa};':
                            return 'enum_sugar'
                    if na != nb:
                        return None
                    if oa == 'java/lang/StringBuilder' and ob == 'java/lang/StringBuilder':
                        if (
                            na == '<init>'
                            and ka == 'init'
                            and kb == 'init'
                            and db == '(@CONCAT_INIT;)V'
                            and da in ('()V', '(@CONST_STR_INIT;)V')
                        ):
                            return 'string_concat'
                        if (
                            na == 'append'
                            and ka == 'virt'
                            and kb == 'virt'
                            and da in _SB_REF_APPEND_DESCS
                            and (db == '(@CONCAT_REF;)Ljava/lang/StringBuilder;' or db in _SB_REF_APPEND_DESCS)
                        ):
                            return 'string_concat' if db.startswith('(@') else 'receiver_hierarchy'
                    pa, ra = da[: da.index(')') + 1], da[da.index(')') + 1 :]
                    pb, rb = db[: db.index(')') + 1], db[db.index(')') + 1 :]
                    if pa != pb or not same_return(ra, rb):
                        return None
                    if na == '<init>':
                        if ka != 'init' or kb != 'init':
                            return None
                        oa_desc = f'L{oa};'
                        ob_desc = dex_desc_of_bin.get(ob) or f'L{ob};'
                        if oa_desc == ob_desc:
                            return 'receiver_hierarchy'
                        if is_sub_desc(ob_desc, oa_desc):
                            ob_inits = _get_dex_init_descs(ob_desc)
                            if (
                                (ob_inits is not None and da not in ob_inits)
                                or ob.startswith('@anon:')
                                or ob in anon_compiled
                            ):
                                return 'receiver_hierarchy'
                            return 'r8_constructor_inline'
                        if cmname == '<init>' and is_sub_desc(desc, oa_desc) and is_sub_desc(desc, ob_desc):
                            if (oa_desc == desc) != (ob_desc == desc):
                                return None
                            return 'receiver_hierarchy'
                        return 'receiver_hierarchy' if _anon_sibling_swap(oa, ob) else None
                    # Static vs non-static never match
                    if (ka == 'static') != (kb == 'static'):
                        return None
                    if ka == 'static':
                        if oa == ob:
                            return 'receiver_hierarchy'
                        if not same_hierarchy(oa, ob):
                            return None
                        rd = resolve_jvm_method(oa, na, da, True)
                        rc = resolve_jvm_method(ob, nb, db, True)
                        if rd is not None and rc is not None and rd[0] == rc[0]:
                            return 'receiver_hierarchy'
                        return None
                    # Non-virtual (super / private): require exact same resolved declaration!
                    if (ka == 'super') != (kb == 'super'):
                        return None
                    if ka == 'super':
                        if not (oa == ob or same_hierarchy(oa, ob)):
                            return None
                        rd = resolve_jvm_method(oa, na, da, False)
                        rc = resolve_jvm_method(ob, nb, db, False)
                        if rd is not None and rc is not None and rd[0] == rc[0]:
                            return 'receiver_hierarchy'
                        # Dalvik `invoke-super` on a non-interface ancestor class `oa`
                        # always dispatches starting from `current_class`'s direct superclass:
                        oa_desc = f'L{oa};'
                        if (
                            cls_super_int is not None
                            and oa_desc != desc
                            and is_sub_desc(desc, oa_desc)
                            and not is_interface_desc(oa_desc)
                        ):
                            rd_actual = resolve_jvm_method(cls_super_int, na, da, False)
                            if rd_actual is not None and rc is not None and rd_actual[0] == rc[0]:
                                return 'invoke_super_ancestor'
                        return None
                    if ka == 'private' or kb == 'private':
                        if ka == 'private' and kb == 'private' and _anon_sibling_swap(oa, ob):
                            return 'receiver_hierarchy'
                        if oa != ob:
                            return None
                        rd = resolve_jvm_method(oa, na, da, False)
                        rc = resolve_jvm_method(ob, nb, db, False)
                        if rd is not None and rc is not None and rd[0] == rc[0]:
                            return 'receiver_hierarchy'
                        return None
                    # Both are virtual/interface:
                    if oa == ob or _anon_sibling_swap(oa, ob):
                        return 'receiver_hierarchy'
                    if not same_hierarchy(oa, ob):
                        return None
                    rd = resolve_jvm_method(oa, na, da, False)
                    rc = resolve_jvm_method(ob, nb, db, False)
                    if rd is None or rc is None:
                        return None
                    if rd[0] == rc[0]:
                        return 'receiver_hierarchy'
                    if _valid_virtual_override(oa, ob, rd, rc):
                        return 'virtual_override_chain'
                    return None

                def pair_edge_kind(dcall, ccall):
                    k = same_call(dcall, ccall)
                    if k is not None:
                        return k
                    if dcall[0] == 'virt' and ccall[0] == 'virt':
                        if is_generic_bridge_pair(dcall[1], dcall[2], dcall[3], ccall[1], ccall[2], ccall[3]):
                            return 'bridge_or_twin_rename'
                    return None

                # Maximum bipartite matching (Kuhn's augmenting-path DFS) with exact
                # declaration matches prioritized ahead of override-chain edges.
                _edge_prio = {
                    'receiver_hierarchy': 0,
                    'invoke_super_ancestor': 0,
                    'string_concat': 0,
                    'r8_constructor_inline': 1,
                    'virtual_override_chain': 2,
                    'bridge_or_twin_rename': 3,
                }
                adj = []
                for dcall in d_rem:
                    edges = []
                    for idx_c, ccall in enumerate(c_rem):
                        ek = pair_edge_kind(dcall, ccall)
                        if ek is not None:
                            edges.append((_edge_prio.get(ek, 9), idx_c, ek))
                    edges.sort()
                    adj.append([(idx_c, ek) for _, idx_c, ek in edges])
                match_c = [-1] * len(c_rem)
                match_kind = [None] * len(c_rem)

                def _augment(u, visited):
                    for v, ek in adj[u]:
                        if visited[v]:
                            continue
                        visited[v] = True
                        if match_c[v] == -1 or _augment(match_c[v], visited):
                            match_c[v] = u
                            match_kind[v] = ek
                            return True
                    return False

                matched_d = set()
                for u in range(len(d_rem)):
                    if _augment(u, [False] * len(c_rem)):
                        pass
                for v, u in enumerate(match_c):
                    if u != -1:
                        matched_d.add(u)
                        m_sugar[match_kind[v]] += 1
                d_rem = [dc for idx_d, dc in enumerate(d_rem) if idx_d not in matched_d]
                c_rem = [cc for idx_c, cc in enumerate(c_rem) if match_c[idx_c] == -1]

                d_all = list(d_counter.keys())
                if had_indy_concat and (dex_sb_info['const_str_inits'] + dex_sb_info['nested_sb_inits']) > 0:
                    d_all.append(('init', 'java/lang/StringBuilder', '<init>', '(@CONST_STR_INIT;)V'))
                c_all = list(c_counter.keys())
                d_rem = [
                    dc
                    for dc in d_rem
                    if not (
                        any(pair_edge_kind(dc, cc) is not None for cc in c_all)
                        and (m_sugar.update(['tail_or_finally_duplication']) or True)
                    )
                ]
                c_rem = [
                    cc
                    for cc in c_rem
                    if not (
                        any(pair_edge_kind(dc, cc) is not None for dc in d_all)
                        and (m_sugar.update(['tail_or_finally_duplication']) or True)
                    )
                ]

                has_close_d = any(
                    (n == 'close' and d == '()V') or n == 'closeFinally' for _, _, n, d in d_all
                )
                has_close_c = any(n == 'close' and d == '()V' for _, _, n, d in c_all)

                def _is_synth_inner_bridge(owner_int: str, m_name: str) -> bool:
                    odesc = f'L{owner_int};'
                    if odesc not in cls_records:
                        return False
                    _, _, icd, _ = cls_records[odesc]
                    return any(
                        util.java_name(im.name) == m_name and (im.access_flags & 0x1040)
                        for im in icd.methods
                    )

                indy_lit_chunk_cap = sum(lc for _, _, lc, _ in indy_concats) + dex_sb_info['empty_const_appends']
                indy_ref_slot_cap = sum(dc.count('REF') for dc, _, _, _ in indy_concats)
                dex_unmatched_str_valof = sum(
                    1 for _k, o, n, _d in d_rem if o == 'java/lang/String' and n == 'valueOf'
                )
                nested_sb_cap = dex_sb_info['nested_sb_appends'] + dex_sb_info['nested_sb_inits']
                had_dup_sugar = m_sugar['tail_or_finally_duplication'] > 0

                def _untag_sb_desc(d: str) -> str:
                    if d == '(@CONST_STR_INIT;)V':
                        return '(Ljava/lang/String;)V'
                    return d

                def filter_sugar(items, side):
                    leftover = []
                    rem_clinit_gn = bare_dex_news if side == 'javac' else 0
                    rem_clinit_fn = bare_dex_news if side == 'javac' else 0
                    if side == 'javac' and had_indy_concat:
                        c_obj_valof_cnt = sum(
                            1
                            for _k, o, n, d in items
                            if (o, n, d) == ('java/lang/String', 'valueOf', '(Ljava/lang/Object;)Ljava/lang/String;')
                        )
                        avail_valof = max(0, c_obj_valof_cnt - dex_unmatched_str_valof)
                        rem_javac_concat_valof = avail_valof if had_dup_sugar else min(avail_valof, indy_ref_slot_cap)
                    else:
                        rem_javac_concat_valof = 0
                    if side == 'dex' and had_indy_concat:
                        dex_const_cap = dex_sb_info['const_ref_appends'] + dex_sb_info['nested_sb_appends']
                        rem_sb_const_append = (
                            dex_const_cap
                            if had_dup_sugar
                            else min(dex_const_cap, indy_lit_chunk_cap + dex_sb_info['nested_sb_appends'])
                        )
                        rem_sb_nested_init = nested_sb_cap
                        rem_sb_nested_tostr = nested_sb_cap
                    else:
                        rem_sb_const_append = 0
                        rem_sb_nested_init = 0
                        rem_sb_nested_tostr = 0
                    for _k, o, n, d in items:
                        if is_boxing(o, n, d):
                            m_sugar['boxing'] += 1
                        elif (o, n, d) == ('java/lang/Class', 'getName', '()Ljava/lang/String;') and rem_clinit_gn > 0:
                            rem_clinit_gn -= 1
                            m_sugar['asc_helper'] += 1
                        elif (o, n, d) == ('java/lang/Class', 'forName', '(Ljava/lang/String;)Ljava/lang/Class;') and rem_clinit_fn > 0:
                            rem_clinit_fn -= 1
                            m_sugar['asc_helper'] += 1
                        elif (o, n, d) in (
                            ('java/lang/Long', 'compare', '(JJ)I'),
                            ('java/lang/Float', 'compare', '(FF)I'),
                            ('java/lang/Double', 'compare', '(DD)I'),
                            ('java/lang/reflect/Array', 'getLength', '(Ljava/lang/Object;)I'),
                            ('java/lang/IllegalStateException', '<init>', '()V'),
                        ) and side == 'javac':
                            m_sugar['asc_helper'] += 1
                        elif (
                            side == 'javac'
                            and (o, n, d) == ('java/lang/String', 'valueOf', '(Ljava/lang/Object;)Ljava/lang/String;')
                            and rem_javac_concat_valof > 0
                        ):
                            rem_javac_concat_valof -= 1
                            m_sugar['string_concat'] += 1
                        elif (
                            side == 'dex'
                            and o == 'java/lang/StringBuilder'
                            and n == 'append'
                            and d in _SB_REF_APPEND_DESCS
                            and rem_sb_const_append > 0
                        ):
                            rem_sb_const_append -= 1
                            m_sugar['string_concat'] += 1
                        elif (
                            side == 'javac'
                            and (o, n, d) == ('java/lang/String', 'valueOf', '(Ljava/lang/Object;)Ljava/lang/String;')
                            and rem_javac_concat_valof > 0
                        ):
                            rem_javac_concat_valof -= 1
                            m_sugar['string_concat'] += 1
                        elif (
                            side == 'dex'
                            and o == 'java/lang/StringBuilder'
                            and n == '<init>'
                            and d in ('()V', '(@CONST_STR_INIT;)V')
                            and rem_sb_nested_init > 0
                        ):
                            rem_sb_nested_init -= 1
                            m_sugar['string_concat'] += 1
                        elif (
                            side == 'javac'
                            and (o, n, d) == ('java/lang/String', 'valueOf', '(Ljava/lang/Object;)Ljava/lang/String;')
                            and rem_javac_concat_valof > 0
                        ):
                            rem_javac_concat_valof -= 1
                            m_sugar['string_concat'] += 1
                        elif (
                            side == 'dex'
                            and o == 'java/lang/StringBuilder'
                            and n == 'toString'
                            and d == '()Ljava/lang/String;'
                            and rem_sb_nested_tostr > 0
                        ):
                            rem_sb_nested_tostr -= 1
                            m_sugar['string_concat'] += 1
                        elif (
                            (n == 'ordinal' and d == '()I' and is_enum_owner(o))
                            or (n == 'values' and d == f'()[L{o};' and is_enum_owner(o))
                            or (n == 'clone' and d == '()Ljava/lang/Object;' and o.startswith('[L') and o.endswith(';') and is_enum_owner(o[2:-1]))
                        ):
                            m_sugar['enum_sugar'] += 1
                        elif (
                            (o, n, d) == ('java/util/Objects', 'requireNonNull', '(Ljava/lang/Object;)Ljava/lang/Object;')
                            or (n == 'getClass' and d == '()Ljava/lang/Class;')
                        ):
                            m_sugar['javac_nullcheck'] += 1
                        elif (
                            (o, n, d) == ('java/lang/Throwable', 'addSuppressed', '(Ljava/lang/Throwable;)V')
                            or (n == 'closeFinally' and d == '(Ljava/io/Closeable;Ljava/lang/Throwable;)V')
                            or (
                                side == 'dex'
                                and _k == 'static'
                                and d == '(Ljava/io/Closeable;Ljava/lang/Throwable;)V'
                                and has_close_c
                            )
                            or (
                                n == 'close'
                                and d == '()V'
                                and (has_close_c if side == 'dex' else has_close_d)
                            )
                        ):
                            m_sugar['try_with_resources'] += 1
                        elif (
                            side == 'javac'
                            and cmname == '<init>'
                            and n == '<init>'
                            and same_hierarchy(o, desc[1:-1])
                            and not any(
                                dn == '<init>' and same_hierarchy(do, desc[1:-1])
                                for _, do, dn, _ in dinvs
                            )
                        ):
                            m_sugar['javac_implicit_super_init'] += 1
                        elif (
                            side == 'javac'
                            and ((o.startswith('@anon:') and o[6:] in anon_compiled) or o in anon_compiled)
                            and any(
                                amn == n and (amf & 0x1040)
                                for (amn, _), (amf, _) in anon_compiled[
                                    o[6:] if o.startswith('@anon:') else o
                                ]['methods'].items()
                            )
                        ) or (
                            side == 'dex'
                            and o.startswith(top_dex_prefix)
                            and bin_name_of.get(f'L{o};') not in compiled_classes
                            and _is_synth_inner_bridge(o, n)
                        ):
                            m_sugar['bridge_or_twin_rename'] += 1
                        else:
                            leftover.append((o, n, _untag_sb_desc(d)))
                    return leftover

                d_left = filter_sugar(d_rem, 'dex')
                c_left = filter_sugar(c_rem, 'javac')

                if c_left:
                    _hl_sig = ('java/lang/Thread', 'holdsLock', '(Ljava/lang/Object;)Z')
                    _imse_sig = ('java/lang/IllegalMonitorStateException', '<init>', '()V')
                    _cnt_hl = c_left.count(_hl_sig)
                    _cnt_imse = c_left.count(_imse_sig)
                    if _cnt_hl > 0 and _cnt_imse > 0 and _dex_has_monitor_exit(dex, dm):
                        _drop_pairs = min(_cnt_hl, _cnt_imse)
                        _rem_hl = _drop_pairs
                        _rem_imse = _drop_pairs
                        _new_c_left = []
                        for _ci in c_left:
                            if _ci == _hl_sig and _rem_hl > 0:
                                _rem_hl -= 1
                                m_sugar['asc_helper'] += 1
                            elif _ci == _imse_sig and _rem_imse > 0:
                                _rem_imse -= 1
                                m_sugar['asc_helper'] += 1
                            else:
                                _new_c_left.append(_ci)
                        c_left = _new_c_left

                if d_left:
                    _c_ord = cinfo['order_methods'].get((cmname, cmdesc))
                    _c_sget_keys = {
                        (ev[3], unmap_desc(ev[4]))
                        for bl in (_c_ord[1] if _c_ord else ())
                        for ev in bl
                        if ev[0] == 'fget' and ev[1] == 'sget'
                    }
                    if cmname == '<clinit>' and as_info:
                        _as_ord = as_info['order_methods'].get(('<clinit>', '()V'))
                        if _as_ord:
                            for bl in _as_ord[1]:
                                for ev in bl:
                                    if ev[0] == 'fget' and ev[1] == 'sget':
                                        _c_sget_keys.add((ev[3], unmap_desc(ev[4])))

                    def _m_const_sfield(o_i: str, f_n: str, f_d: str):
                        if (f_n, f_d) in _c_sget_keys or (util.java_name(f_n), f_d) in _c_sget_keys:
                            return None
                        return _lookup_dex_jls_const_field(o_i, f_n, f_d)

                    _r_invs, _a_invs = _scan_dex_reachable_invokes(dex, dm, _m_const_sfield, _is_checked_exc)
                    _unreach_ctr = collections.Counter(
                        (o, norm_dname(n, o, d), d) for _, o, n, d in _a_invs
                    ) - collections.Counter(
                        (o, norm_dname(n, o, d), d) for _, o, n, d in _r_invs
                    )
                    if _unreach_ctr:
                        _new_d_left = []
                        for _di in d_left:
                            if _unreach_ctr[_di] > 0:
                                _unreach_ctr[_di] -= 1
                                m_sugar['dex_unreachable_branch_or_catch'] += 1
                            else:
                                _new_d_left.append(_di)
                        d_left = _new_d_left

                if not d_left and not c_left and indy_concats:
                    dex_chains = dex_sb_info['complete_chains']
                    # Bipartite match each StringConcatFactory recipe+operand sequence against DEX chains
                    c_adj = [
                        [
                            j
                            for j, vset in enumerate(dex_chains)
                            if any(
                                _indy_matches_dex_tokens(
                                    dtoks, norm_segs, dyn_params, cur_ldc_u16, cur_has_str_getstatic
                                )
                                for dtoks in vset
                            )
                        ]
                        for _, norm_segs, _, dyn_params in indy_concats
                    ]
                    if had_dup_sugar:
                        unmatched_indy = [
                            idx_ic for idx_ic, edges_ic in enumerate(c_adj) if not edges_ic
                        ]
                    else:
                        d_chain_match = [-1] * len(dex_chains)

                        def _aug_chain(u_ic, vis_dc):
                            for v_dc in c_adj[u_ic]:
                                if vis_dc[v_dc]:
                                    continue
                                vis_dc[v_dc] = True
                                if d_chain_match[v_dc] == -1 or _aug_chain(d_chain_match[v_dc], vis_dc):
                                    d_chain_match[v_dc] = u_ic
                                    return True
                            return False

                        unmatched_indy = [
                            u_ic
                            for u_ic in range(len(indy_concats))
                            if not _aug_chain(u_ic, [False] * len(dex_chains))
                        ]
                    if unmatched_indy:
                        bad_segs = indy_concats[unmatched_indy[0]][1]
                        avail_fmt = (
                            '|'.join(_format_norm_segments( next(iter(vs)) ) for vs in dex_chains[:3] if vs)
                            or 'none'
                        )
                        overload_shifts.append((
                            bin_name,
                            cmname,
                            cmdesc,
                            ('java/lang/StringBuilder', 'concat_recipe', avail_fmt),
                            ('java/lang/invoke/StringConcatFactory', 'concat_recipe', _format_norm_segments(bad_segs)),
                        ))
                        combined = m_noise + m_sugar
                        noise.update(combined)
                        for k in combined:
                            noise_methods[k] += 1
                        continue

                combined = m_noise + m_sugar
                noise.update(combined)
                for k in combined:
                    noise_methods[k] += 1

                if not d_left and not c_left:
                    _check_method_order()
                    stats['sugar_equivalent_methods'] += 1
                    for rname in sorted(m_sugar.keys()) or sorted(m_noise.keys()):
                        sugar_rule_methods[rname] += 1
                    continue

                paired_d = set()
                paired_c = set()
                for i_d, (do, dn, dd) in enumerate(d_left):
                    for i_c, (co, cn, cd) in enumerate(c_left):
                        if i_c in paired_c:
                            continue
                        if dn == cn and same_hierarchy(do, co):
                            paired_d.add(i_d)
                            paired_c.add(i_c)
                            overload_shifts.append(
                                (bin_name, cmname, cmdesc, (do, dn, dd), (co, cn, cd))
                            )
                            break

                rem_d = [x for idx, x in enumerate(d_left) if idx not in paired_d]
                rem_c = [x for idx, x in enumerate(c_left) if idx not in paired_c]
                if rem_d or rem_c:
                    missing_or_extra.append((bin_name, cmname, cmdesc, rem_d, rem_c))
    finally:
        cp_lookup.close()

    return {
        'stats': stats,
        'noise': noise,
        'noise_methods': noise_methods,
        'sugar_rule_methods': sugar_rule_methods,
        'overload_shifts': overload_shifts,
        'missing_or_extra': missing_or_extra,
        'order_shifts': order_shifts,
        'provenance_shifts': provenance_shifts,
    }


def run_invoke_check(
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
    work = Path(work_dir or tempfile.mkdtemp(prefix='asc-invoke-'))
    work.mkdir(parents=True, exist_ok=True)
    try:
        if reuse_classes_dir is not None:
            model = _load_dex_model(target, dex_arg)
            try:
                result = compare_invokes(model, Path(reuse_classes_dir), classpath=classpath)
            finally:
                _reset_util_hooks()
            result['clean_files'] = 0
            result['compiled_top_files'] = 0
            result['missing_top_files'] = []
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
            compiled_top, missing_top = compile_clean_sources(
                compiler, src_dir, clean_files, stubs_dir, classpath, out_dir, work, jobs=jobs
            )
            result = compare_invokes(model, out_dir, classpath=classpath)
        finally:
            _reset_util_hooks()

        result['clean_files'] = len(clean_files)
        result['compiled_top_files'] = compiled_top
        result['missing_top_files'] = missing_top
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

    res = run_invoke_check(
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
        'clean_files=%d compiled_files=%d matched_classes=%d compared_methods=%d '
        'dex_invokes=%d javac_invokes=%d'
        % (
            res['clean_files'],
            res['compiled_top_files'],
            st['matched_classes'],
            st['compared_methods'],
            st['total_dex_invokes'],
            st['total_javac_invokes'],
        )
    )
    print(
        'raw_diff_methods=%d exact_after_norm=%d sugar_equivalent=%d '
        'overload_shifts=%d missing_or_extra_methods=%d order_shifts=%d provenance_shifts=%d'
        % (
            st['raw_diff_methods'],
            st['exact_match_methods'],
            st['sugar_equivalent_methods'],
            len(res['overload_shifts']),
            len(res['missing_or_extra']),
            len(res['order_shifts']),
            len(res['provenance_shifts']),
        )
    )
    if res['noise']:
        print('noise_breakdown (sugar_methods / all_methods / call_sites):')
        all_cats = sorted(
            res['noise'].keys(),
            key=lambda c: (-res['sugar_rule_methods'][c], -res['noise_methods'][c], -res['noise'][c]),
        )
        for category in all_cats:
            print(
                '  %8d / %8d / %8d  %s'
                % (
                    res['sugar_rule_methods'][category],
                    res['noise_methods'][category],
                    res['noise'][category],
                    category,
                )
            )
    if res['overload_shifts']:
        print('overload_shifts (%d):' % len(res['overload_shifts']))
        for cls_n, m_n, m_d, d_call, c_call in res['overload_shifts'][: args.top]:
            print('  %s.%s%s: dex=%s.%s%s -> javac=%s.%s%s' % ((cls_n, m_n, m_d) + d_call + c_call))
    if res['missing_or_extra']:
        print('missing_or_extra (%d):' % len(res['missing_or_extra']))
        for cls_n, m_n, m_d, d_only, c_only in res['missing_or_extra'][: args.top]:
            print('  %s.%s%s: dex_only=%s javac_only=%s' % (cls_n, m_n, m_d, d_only, c_only))
    if res['order_shifts']:
        print('order_shifts (%d):' % len(res['order_shifts']))
        for cls_n, m_n, m_d, detail in res['order_shifts'][: args.top]:
            print('  %s.%s%s: %s' % (cls_n, m_n, m_d, detail))
    if res['provenance_shifts']:
        print('provenance_shifts (%d):' % len(res['provenance_shifts']))
        for cls_n, m_n, m_d, call_sig, detail in res['provenance_shifts'][: args.top]:
            print('  %s.%s%s @ %s: %s' % (cls_n, m_n, m_d, call_sig, detail))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
