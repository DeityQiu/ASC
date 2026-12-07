"""
The checked exceptions a method has to declare, where nothing says so.

`void read() throws IOException` is in a DEX as an annotation
(dalvik.annotation.Throws) the VM never looks at, and R8 takes it out
unless told to keep it. What is left is a method that calls
`InputStream.read()` and, to javac, forgets to say what that throws: an
error in every such method, and in every `catch (IOException e)` around a
call of one ("is never thrown in the body of the try").

What a method throws can be worked out again: what it throws itself, what
the methods of the platform it calls are declared to throw
(platform_api.py), what the methods of the app it calls throw, less what
it catches. That is a question about the whole app, all its DEX files:
`scan` reads one, `solve` answers for all.

Not every method can declare what gets out of it. One that overrides a
method of the platform may throw what that one is declared to and no more
(`run()`, `onClick(View)`: nothing), a static initialiser nothing, nor
what a lambda is made of. Kotlin has no checked exceptions, and a method
written in it throws IOException out of `run()` without anybody minding.
And a method that cannot declare an exception is in the way of all it
calls: were they to declare it, the error would only move, from the
method that reads the stream to each one that calls it. So an exception
is declared by a method only where all that then has to declare it too
(what calls it and does not catch it, what it overrides) can. The rest
stays as it is: one error where the exception comes from.
"""

import collections
import hashlib
import json
import os
import struct
import tempfile

from droidasc.asc_client.apk.dex_reader import _decode_name, _read_string_data_bytes

THROWABLE = 'Ljava/lang/Throwable;'
_INVOKES = frozenset(range(0x6E, 0x73)) | frozenset(range(0x74, 0x79))
VERSION = 10

_U32 = struct.Struct('<I').unpack_from
_U16 = struct.Struct('<H').unpack_from
_CODE_HDR = struct.Struct('<HHHHII').unpack_from
_TRY_ITEM = struct.Struct('<IHH').unpack_from
_MAP_ITEM = struct.Struct('<HHII').unpack_from
_MH_ITEM = struct.Struct('<HHHH').unpack_from

_RETURNS = frozenset(range(0x0E, 0x12))
_GOTOS = (0x28, 0x29, 0x2A)
# (the instructions that write no register, or none but the one they read)
_READ_ONLY = (
    frozenset(range(0x0E, 0x12)) | {0x1D, 0x1E, 0x1F, 0x24, 0x25, 0x26, 0x27}
    | frozenset(range(0x28, 0x2D)) | frozenset(range(0x32, 0x3E))
    | frozenset(range(0x4B, 0x52)) | frozenset(range(0x59, 0x60))
    | frozenset(range(0x67, 0x6E)) | _INVOKES | frozenset(range(0xFA, 0xFE))
    | {0x00}
)
_NIBBLE_DEST_OPS = frozenset([
    0x01, 0x04, 0x12, 0x20, 0x21, 0x23,
    *range(0x52, 0x59),
    *range(0x7B, 0x90),
    *range(0xB0, 0xD8),
])
_NONE_DEST_OPS = frozenset([
    0x03, 0x06,
    *range(0x3E, 0x44),
    0x73, 0x79, 0x7A,
    *range(0xE3, 0xFA),
])
UNKNOWN = -1
_OPLEN = None


def _opcode_lengths():
    global _OPLEN
    if _OPLEN is None:
        from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

        _OPLEN = tuple(dvm_opcodes[op].oplen if op in dvm_opcodes else 0 for op in range(256))
    return _OPLEN


def _read_uleb(buf, pos):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _read_sleb(buf, pos):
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


def _thrown_on_words(insns, positions, code_pcs, handler_byte_off):
    """
    Where the exception a handler caught is thrown again: the offsets of
    those throws, [] if it is not (the handler ends some other way on
    every path), [UNKNOWN] if that cannot be told. The code after the
    `move-exception` is followed along its jumps, with the registers the
    exception is in.
    """
    start = positions.get(handler_byte_off)
    if start is None:
        return [UNKNOWN]
    w0 = insns[handler_byte_off >> 1]
    if (w0 & 0xFF) != 0x0D:
        # (the handler does not even take the exception: it is gone)
        return []
    found, seen = set(), set()
    queue = [(start + 1, frozenset([w0 >> 8]))]
    steps = 0
    n_code = len(code_pcs)
    while queue:
        index, held = queue.pop()
        while True:
            steps += 1
            if steps > 400 or index >= n_code:
                return [UNKNOWN]
            if (index, held) in seen or not held:
                break
            seen.add((index, held))
            byte_off = code_pcs[index]
            pc = byte_off >> 1
            w = insns[pc]
            opcode = w & 0xFF
            hi = w >> 8
            if opcode == 0x00 and w != 0:
                return [UNKNOWN]
            if opcode == 0x27:
                if hi in held:
                    found.add(byte_off)
                break
            if opcode in _RETURNS:
                break
            if opcode in (0x2B, 0x2C):  # a switch
                return [UNKNOWN]
            if opcode in _GOTOS:
                if opcode == 0x28:
                    jump = hi - 256 if hi >= 128 else hi
                elif opcode == 0x29:
                    w1 = insns[pc + 1]
                    jump = w1 - 65536 if w1 >= 32768 else w1
                else:
                    v = insns[pc + 1] | (insns[pc + 2] << 16)
                    jump = v - (1 << 32) if v >= (1 << 31) else v
                index = positions.get(byte_off + jump * 2)
                if index is None:
                    return [UNKNOWN]
                continue
            if 0x32 <= opcode <= 0x3D:  # if-test, if-testz
                w1 = insns[pc + 1]
                jump = w1 - 65536 if w1 >= 32768 else w1
                target = positions.get(byte_off + jump * 2)
                if target is None:
                    return [UNKNOWN]
                queue.append((target, held))
            elif 0x07 <= opcode <= 0x09:  # move-object
                if opcode == 0x07:
                    written, read = hi & 0xF, hi >> 4
                elif opcode == 0x08:
                    written, read = hi, insns[pc + 1]
                else:
                    written, read = insns[pc + 1], insns[pc + 2]
                held = held | {written} if read in held else held - {written}
            elif opcode not in _READ_ONLY:
                if opcode in _NONE_DEST_OPS:
                    return [UNKNOWN]
                written = (hi & 0xF) if opcode in _NIBBLE_DEST_OPS else hi
                held = held - {written}
            index += 1
    return sorted(found)


def scan(dex_buf, _intern=None):
    """
    What `solve` wants of one DEX:

    classes   {descriptor: (superclass, interfaces)}
    methods   {(class, name, descriptor): (access flags, sites, rethrown)}
              a site is (what, value, handlers): 'call' and the method
              named, or 'throw' and the class of what is thrown; handlers
              [(class caught, address)] in the order they are tried.
              rethrown: {address of a handler: for each place where it
              throws what it caught the handlers there, None for a place
              not known}.
    handles   the methods a method handle names (a lambda is made of one)
    """
    mv = memoryview(dex_buf)
    buf = bytes(mv) if not isinstance(dex_buf, (bytes, bytearray)) else dex_buf
    if len(buf) < 0x70 or buf[:3] != b'dex':
        return {'classes': {}, 'methods': {}, 'handles': set()}
    if _intern is None:
        _intern = {}
    intern = _intern.setdefault
    oplen = _opcode_lengths()

    string_ids_size = _U32(buf, 0x38)[0]
    string_ids_off = _U32(buf, 0x3C)[0]
    type_ids_size = _U32(buf, 0x40)[0]
    type_ids_off = _U32(buf, 0x44)[0]
    proto_ids_size = _U32(buf, 0x48)[0]
    proto_ids_off = _U32(buf, 0x4C)[0]
    method_ids_size = _U32(buf, 0x58)[0]
    method_ids_off = _U32(buf, 0x5C)[0]
    class_defs_size = _U32(buf, 0x60)[0]
    class_defs_off = _U32(buf, 0x64)[0]
    map_off = _U32(buf, 0x34)[0]

    str_cache = [None] * string_ids_size

    def get_str(s_idx):
        s = str_cache[s_idx]
        if s is None:
            s_off = _U32(buf, string_ids_off + (s_idx << 2))[0]
            decoded = _decode_name(_read_string_data_bytes(buf, s_off))
            s = intern(decoded, decoded)
            str_cache[s_idx] = s
        return s

    types = [get_str(_U32(buf, type_ids_off + (i << 2))[0]) for i in range(type_ids_size)]

    protos = [None] * proto_ids_size
    for i in range(proto_ids_size):
        p_off = proto_ids_off + i * 12
        ret_s = types[_U32(buf, p_off + 4)[0]]
        params_off = _U32(buf, p_off + 8)[0]
        if params_off:
            p_cnt = _U32(buf, params_off)[0]
            p_str = ''.join(types[_U16(buf, params_off + 4 + (j << 1))[0]] for j in range(p_cnt))
            desc = f'({p_str}){ret_s}'
        else:
            desc = f'(){ret_s}'
        protos[i] = intern(desc, desc)

    m_triples = [None] * method_ids_size
    for i in range(method_ids_size):
        m_off = method_ids_off + (i << 3)
        c_idx = _U16(buf, m_off)[0]
        p_idx = _U16(buf, m_off + 2)[0]
        n_idx = _U32(buf, m_off + 4)[0]
        m_triples[i] = (types[c_idx], get_str(n_idx), protos[p_idx])

    handles = set()
    if map_off and map_off + 4 <= len(buf):
        map_sz = _U32(buf, map_off)[0]
        for i in range(map_sz):
            item_type, _, item_sz, item_off = _MAP_ITEM(buf, map_off + 4 + i * 12)
            if item_type == 0x0008:  # TYPE_METHOD_HANDLE_ITEM
                for j in range(item_sz):
                    htype, _, fom_id, _ = _MH_ITEM(buf, item_off + j * 8)
                    if htype >= 4 and fom_id < method_ids_size:
                        handles.add(m_triples[fom_id])

    classes = {}
    methods = {}
    u16_all = mv.cast('H') if (len(mv) & 1) == 0 else memoryview(buf[: len(buf) & ~1]).cast('H')
    empty_handlers = ()

    for c_i in range(class_defs_size):
        c_off = class_defs_off + (c_i << 5)
        cls_name = types[_U32(buf, c_off)[0]]
        sup_idx = _U32(buf, c_off + 8)[0]
        sup_name = None if sup_idx == 0xFFFFFFFF else types[sup_idx]
        itf_off = _U32(buf, c_off + 12)[0]
        if itf_off:
            itf_cnt = _U32(buf, itf_off)[0]
            itfs = tuple(types[_U16(buf, itf_off + 4 + (j << 1))[0]] for j in range(itf_cnt))
        else:
            itfs = ()
        classes[cls_name] = (sup_name, itfs)

        cdata_off = _U32(buf, c_off + 24)[0]
        if not cdata_off:
            continue
        pos = cdata_off
        sf_sz, pos = _read_uleb(buf, pos)
        if_sz, pos = _read_uleb(buf, pos)
        dm_sz, pos = _read_uleb(buf, pos)
        vm_sz, pos = _read_uleb(buf, pos)
        for _ in range((sf_sz + if_sz) << 1):
            _, pos = _read_uleb(buf, pos)

        for grp_sz in (dm_sz, vm_sz):
            m_idx = 0
            for _ in range(grp_sz):
                m_diff, pos = _read_uleb(buf, pos)
                m_flags, pos = _read_uleb(buf, pos)
                code_off, pos = _read_uleb(buf, pos)
                m_idx += m_diff
                key = (cls_name, m_triples[m_idx][1], m_triples[m_idx][2])
                if not code_off:
                    methods[key] = (m_flags, empty_handlers, {})
                    continue
                try:
                    regs_sz, ins_sz, _, tries_sz, _, insns_sz = _CODE_HDR(buf, code_off)
                    insns_start = (code_off + 16) >> 1
                    insns = u16_all[insns_start : insns_start + insns_sz]

                    ranges = []
                    if tries_sz > 0:
                        try:
                            tries_off = code_off + 16 + (insns_sz << 1) + (2 if (insns_sz & 1) else 0)
                            handlers_base = tries_off + (tries_sz << 3)
                            h_groups = {}
                            for t_i in range(tries_sz):
                                s_addr, i_cnt, h_off = _TRY_ITEM(buf, tries_off + (t_i << 3))
                                h_abs = handlers_base + h_off
                                h_groups.setdefault(h_abs, []).append((s_addr, i_cnt))
                            hl_sz, h_pos = _read_uleb(buf, handlers_base)
                            parsed_handlers = {}
                            for _ in range(hl_sz):
                                entry_off = h_pos
                                ch_sz, h_pos = _read_sleb(buf, h_pos)
                                h_list = []
                                for _ in range(abs(ch_sz)):
                                    tidx, h_pos = _read_uleb(buf, h_pos)
                                    addr, h_pos = _read_uleb(buf, h_pos)
                                    h_list.append((types[tidx], addr << 1))
                                if ch_sz <= 0:
                                    ca_addr, h_pos = _read_uleb(buf, h_pos)
                                    h_list.append((THROWABLE, ca_addr << 1))
                                parsed_handlers[entry_off] = h_list
                            for h_abs, t_items in h_groups.items():
                                h_list = parsed_handlers.get(h_abs)
                                if h_list is None:
                                    continue
                                for s_addr, i_cnt in t_items:
                                    ranges.append((s_addr << 1, ((s_addr + i_cnt) << 1) - 1, h_list))
                        except Exception:
                            ranges = []

                    uninit_this = {regs_sz - ins_sz} if key[1] == '<init>' else set()
                    held = {}
                    returned = None
                    sites = []
                    positions = {} if ranges else None
                    code_pcs = [] if ranges else None
                    pc = 0
                    while pc < insns_sz:
                        byte_off = pc << 1
                        if positions is not None:
                            positions[byte_off] = len(code_pcs)
                            code_pcs.append(byte_off)
                        w0 = insns[pc]
                        op = w0 & 0xFF
                        if op == 0x00 and w0 != 0:
                            kind = w0 >> 8
                            if kind == 1:
                                units = insns[pc + 1] * 2 + 4
                            elif kind == 2:
                                units = insns[pc + 1] * 4 + 2
                            elif kind == 3:
                                ew = insns[pc + 1]
                                sz = insns[pc + 2] | (insns[pc + 3] << 16)
                                units = (ew * sz + 1) // 2 + 4
                            else:
                                units = 1
                            pc += units
                            continue
                        ulen = oplen[op] or 1
                        hi = w0 >> 8
                        try:
                            if op in _INVOKES:
                                named = m_triples[insns[pc + 1]]
                                descriptor = named[2]
                                call_kind = 'call_super' if uninit_this else 'call'
                                sites.append((byte_off, call_kind, named))
                                if (
                                    uninit_this
                                    and op in (0x70, 0x76)
                                    and named[1] == '<init>'
                                    and ((insns[pc + 2] & 0xF) if op == 0x70 else insns[pc + 2]) in uninit_this
                                ):
                                    uninit_this.clear()
                                returned = descriptor.rsplit(')', 1)[1]
                                if (
                                    op in (0x71, 0x77)
                                    and descriptor.endswith(';Ljava/lang/Throwable;)V')
                                    and descriptor.count(';') == 2
                                ):
                                    # Kotlin's closeFinally(resource, cause): try-with-resources
                                    reg = (insns[pc + 2] & 0xF) if op == 0x71 else insns[pc + 2]
                                    resource = held.get(reg) or (descriptor[1:].split(';', 1)[0] + ';')
                                    if isinstance(resource, str) and resource[:1] == 'L':
                                        sites.append((byte_off, call_kind, (resource, 'close', '()V')))
                            elif op in (0x22, 0x1F):  # new-instance, check-cast
                                held[hi] = types[insns[pc + 1]]
                            elif op == 0x0D:  # move-exception
                                held[hi] = None
                            elif op == 0x0C:  # move-result-object
                                held[hi] = returned
                            elif op == 0x07:
                                rA, rB = hi & 0xF, hi >> 4
                                held[rA] = held.get(rB)
                                if uninit_this:
                                    if rB in uninit_this:
                                        uninit_this.add(rA)
                                    else:
                                        uninit_this.discard(rA)
                            elif op == 0x08:
                                rB = insns[pc + 1]
                                held[hi] = held.get(rB)
                                if uninit_this:
                                    if rB in uninit_this:
                                        uninit_this.add(hi)
                                    else:
                                        uninit_this.discard(hi)
                            elif op == 0x09:
                                rA, rB = insns[pc + 1], insns[pc + 2]
                                held[rA] = held.get(rB)
                                if uninit_this:
                                    if rB in uninit_this:
                                        uninit_this.add(rA)
                                    else:
                                        uninit_this.discard(rA)
                            elif op == 0x27:  # throw
                                if held.get(hi):
                                    sites.append((byte_off, 'throw', held[hi]))
                        except Exception:
                            pass
                        pc += ulen

                    if not ranges:
                        final_sites = [(what, val, empty_handlers) for _, what, val in sites]
                        rethrown = {}
                    else:
                        def around(off):
                            return [
                                h
                                for s_b, e_b, hs in ranges
                                if s_b <= off <= e_b
                                for h in hs
                            ]

                        rethrown = {}
                        for _, _, hs in ranges:
                            for _, addr in hs:
                                if addr not in rethrown:
                                    try:
                                        th = _thrown_on_words(insns, positions, code_pcs, addr)
                                    except Exception:
                                        th = [UNKNOWN]
                                    rethrown[addr] = [
                                        None if one == UNKNOWN else around(one)
                                        for one in th
                                    ]
                        final_sites = [
                            (what, val, around(off) or empty_handlers)
                            for off, what, val in sites
                        ]
                    methods[key] = (m_flags, final_sites, rethrown)
                except Exception:
                    methods[key] = (m_flags, empty_handlers, {})
    return {'classes': classes, 'methods': methods, 'handles': handles}


def _parameters(descriptor):
    from droidasc.asc_client.platform_api import parameters

    return tuple(parameters(descriptor[: descriptor.index(')') + 1]))


def solve(scans, platform):
    """{(class, name, descriptor): the exceptions it is to declare} for the
    methods of the DEX files scanned that are to declare any."""
    classes, methods, handles = {}, {}, set()
    for found in scans:
        for name, value in found['classes'].items():
            classes.setdefault(name, value)
        for key, value in found['methods'].items():
            methods.setdefault(key, value)
        handles |= found['handles']

    declared_in = {}
    for cls, name, descriptor in methods:
        declared_in.setdefault(cls, set()).add((name, descriptor))

    above_cache = {}

    def above(cls):
        res = above_cache.get(cls, False)
        if res is not False:
            return res
        known = classes.get(cls)
        if known is not None:
            res = ([known[0]] if known[0] else []) + list(known[1])
        else:
            pknown = platform.cls(cls)
            res = (
                None
                if pknown is None
                else (([pknown[1]] if pknown[1] else []) + list(pknown[2]))
            )
        above_cache[cls] = res
        return res

    related = {}

    def is_a(one, other):
        """True, False, or None where a class in between is not known."""
        if one == other:
            return True
        key = (one, other)
        res = related.get(key, False)
        if res is not False:
            return res
        seen, queue, found, unknown = set(), [one], False, False
        while queue:
            name = queue.pop()
            if name == other:
                found = True
                break
            if name in seen:
                continue
            seen.add(name)
            over = above(name)
            if over is None:
                unknown = True
            else:
                queue.extend(over)
        res = True if found else None if unknown else False
        related[key] = res
        return res

    checks = {}

    def checked(exception):
        found = checks.get(exception)
        if found is None:
            found = checks[exception] = (
                is_a(exception, THROWABLE) is True
                and is_a(exception, 'Ljava/lang/RuntimeException;') is False
                and is_a(exception, 'Ljava/lang/Error;') is False
            )
        return found

    param_cache = {}

    def get_params(descriptor):
        p = param_cache.get(descriptor)
        if p is None:
            p = param_cache[descriptor] = _parameters(descriptor)
        return p

    def platform_method(cls, name, parameters, instance=False):
        """What the method is declared to throw if the class of the
        platform declares it, else None."""
        known = platform.methods(cls)
        if known is None:
            return None
        for method, taken, _, flags in known:
            if method == name and taken == parameters and not (instance and 's' in flags):
                return (platform.thrown(cls) or {}).get((name, parameters), ())
        return None

    resolved = {}

    def resolve(named):
        """The method a call is of, as javac finds it: ('app', key),
        ('platform', what it throws), or None."""
        res = resolved.get(named, False)
        if res is not False:
            return res
        cls, name, descriptor = named
        parameters, found = None, None
        seen, queue = set(), [cls]
        q_idx = 0
        while q_idx < len(queue) and found is None:
            current = queue[q_idx]
            q_idx += 1
            if current in seen:
                continue
            seen.add(current)
            if current in classes:
                if (name, descriptor) in declared_in.get(current, ()):
                    found = ('app', (current, name, descriptor))
                else:
                    queue.extend(above(current) or ())
            else:
                if parameters is None:
                    parameters = get_params(descriptor)
                thrown = platform_method(current, name, parameters)
                if thrown is not None:
                    found = ('platform', thrown)
                else:
                    queue.extend(above(current) or ())
        resolved[named] = found
        return found

    keys = list(methods)
    n_methods = len(keys)
    id_of = {k: i for i, k in enumerate(keys)}
    obj_methods = {m[0] for m in (platform.methods('Ljava/lang/Object;') or ())}

    over_app = [() for _ in range(n_methods)]
    over_plat = [None] * n_methods
    overriders = {}

    for m_id, key in enumerate(keys):
        cls, name, descriptor = key
        if name.startswith('<') or (methods[key][0] & 0xA):  # private, static
            continue
        ab = above(cls)
        if not ab:
            continue
        if ab == ['Ljava/lang/Object;'] and name not in obj_methods:
            continue
        seen, queue = {cls}, list(ab)
        q_idx = 0
        parameters = None
        app_list, plat_list = [], []
        while q_idx < len(queue):
            current = queue[q_idx]
            q_idx += 1
            if current in seen:
                continue
            seen.add(current)
            if current in classes:
                other = (current, name, descriptor)
                other_id = id_of.get(other)
                if other_id is not None and not (methods[other][0] & 0xA):
                    app_list.append(other_id)
                    overriders.setdefault(other_id, []).append(m_id)
            else:
                if parameters is None:
                    parameters = get_params(descriptor)
                thrown = platform_method(current, name, parameters, True)
                if thrown is not None:
                    plat_list.append(thrown)
            queue.extend(above(current) or ())
        if app_list:
            over_app[m_id] = tuple(app_list)
        if plat_list:
            over_plat[m_id] = plat_list

    def gets_out(rethrown, exception, handlers, depth=0):
        """Whether an exception thrown where these handlers are gets out
        of the method."""
        for caught, address in handlers:
            if caught == THROWABLE or is_a(exception, caught) is True:
                again = rethrown.get(address, [None])
                if depth >= 6:
                    return True
                return any(
                    onward is None or gets_out(rethrown, exception, onward, depth + 1)
                    for onward in again
                )
        return True

    exc_index = {}
    exc_list = []

    def get_exc_bit(exc):
        bit = exc_index.get(exc)
        if bit is None:
            bit = 1 << len(exc_list)
            exc_index[exc] = bit
            exc_list.append(exc)
        return bit

    seed_mask = [0] * n_methods
    rethrown_of = [None] * n_methods
    callers_of = {}
    app_calls_of = {}
    init_super_calls = []

    for m_id, key in enumerate(keys):
        _, sites, rethrown = methods.pop(key)
        rethrown_of[m_id] = rethrown
        if not sites:
            continue
        is_init = (key[1] == '<init>') and (key not in handles)
        smask = 0
        seen_edges = set()
        for what, value, handlers in sites:
            h_tup = tuple(handlers) if handlers else None
            if what == 'throw':
                if checked(value) and (h_tup is None or gets_out(rethrown, value, h_tup)):
                    smask |= get_exc_bit(value)
            elif what in ('call', 'call_super'):
                target = resolve(value)
                if target is None:
                    continue
                if target[0] == 'platform':
                    for exc in target[1]:
                        if checked(exc) and (h_tup is None or gets_out(rethrown, exc, h_tup)):
                            smask |= get_exc_bit(exc)
                    if is_init and what == 'call_super' and target[1]:
                        init_super_calls.append((m_id, 'platform', target[1], h_tup))
                else:
                    t_id = id_of[target[1]]
                    edge_key = (t_id, h_tup)
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        callers_of.setdefault(t_id, []).append((m_id, h_tup))
                        app_calls_of.setdefault(m_id, []).append((t_id, h_tup))
                    if is_init and what == 'call_super':
                        init_super_calls.append((m_id, 'app', t_id, h_tup))
        seed_mask[m_id] = smask

    # Release large temporary resolution tables before fixpoint propagation
    resolved.clear()
    declared_in.clear()
    param_cache.clear()
    id_of.clear()

    if not exc_list:
        return {}

    bit_to_idx = {1 << i: i for i in range(len(exc_list))}

    def filter_handlers_mask(m_id, mask, h_tup):
        if h_tup is None or mask == 0:
            return mask
        rethrown = rethrown_of[m_id]
        out = 0
        rem = mask
        while rem:
            lsb = rem & -rem
            rem ^= lsb
            exc = exc_list[bit_to_idx[lsb]]
            if gets_out(rethrown, exc, h_tup):
                out |= lsb
        return out

    def spread(allowed=None):
        """The least bitmasks that hold: a method throws what gets out of
        it and what the methods overriding it throw."""
        if allowed is None:
            thrown = list(seed_mask)
        else:
            thrown = [seed_mask[i] & allowed[i] for i in range(n_methods)]
        pushed = [0] * n_methods
        in_work = bytearray(n_methods)
        work = collections.deque()
        for i, m in enumerate(thrown):
            if m:
                work.append(i)
                in_work[i] = 1
        while work:
            u = work.popleft()
            in_work[u] = 0
            delta = thrown[u] & ~pushed[u]
            if not delta:
                continue
            pushed[u] = thrown[u]
            for sup_id in over_app[u]:
                add = delta if allowed is None else (delta & allowed[sup_id])
                new_b = add & ~thrown[sup_id]
                if new_b:
                    thrown[sup_id] |= new_b
                    if not in_work[sup_id]:
                        in_work[sup_id] = 1
                        work.append(sup_id)
            for caller_id, h_tup in callers_of.get(u, ()):
                cand = delta & ~thrown[caller_id]
                if allowed is not None:
                    cand &= allowed[caller_id]
                if not cand:
                    continue
                uncaught = filter_handlers_mask(caller_id, cand, h_tup)
                if uncaught:
                    thrown[caller_id] |= uncaught
                    if not in_work[caller_id]:
                        in_work[caller_id] = 1
                        work.append(caller_id)
        return thrown

    # 1. were every method to declare what gets out of it
    everything = spread()
    # 2. what cannot be declared: by a static initialiser, by what a
    #    lambda is made of, by a method overriding one of the platform
    #    that is not declared to throw it
    refused = [0] * n_methods
    for m_id, emask in enumerate(everything):
        if not emask:
            continue
        key = keys[m_id]
        if key[1] == '<clinit>' or key in handles:
            refused[m_id] = emask
            continue
        limits = over_plat[m_id]
        if limits:
            rmask = 0
            rem = emask
            while rem:
                lsb = rem & -rem
                rem ^= lsb
                exc = exc_list[bit_to_idx[lsb]]
                if any(
                    not any(is_a(exc, alw) is True for alw in limit)
                    for limit in limits
                ):
                    rmask |= lsb
            refused[m_id] = rmask

    # 3. and what would have to be declared by one of those: a method
    #    called there with the exception getting out, a method overriding.
    #    Exception: a constructor `<init>` whose `super(...)` / `this(...)`
    #    invocation itself throws a checked exception cannot enclose `super`
    #    in a `try` block (JLS §8.8.7), so it must keep its `throws` clause
    #    while its constrained callers catch via `asc_rethrow`.
    must_declare = [0] * n_methods
    if init_super_calls:
        init_dependents = {}
        init_work = collections.deque()
        for m_id, t_kind, t_val, h_tup in init_super_calls:
            if t_kind == 'platform':
                pmask = 0
                for exc in t_val:
                    if checked(exc):
                        pmask |= get_exc_bit(exc)
                pmask = filter_handlers_mask(m_id, pmask, h_tup)
                if pmask & ~must_declare[m_id]:
                    must_declare[m_id] |= pmask
                    init_work.append(m_id)
            else:
                init_dependents.setdefault(t_val, []).append((m_id, h_tup))
        while init_work:
            t_id = init_work.popleft()
            t_mask = must_declare[t_id]
            for caller_init_id, h_tup in init_dependents.get(t_id, ()):
                cand = filter_handlers_mask(
                    caller_init_id, t_mask & ~must_declare[caller_init_id], h_tup
                )
                if cand:
                    must_declare[caller_init_id] |= cand
                    init_work.append(caller_init_id)

    pushed_ref = [0] * n_methods
    in_rq = bytearray(n_methods)
    rqueue = collections.deque()
    for m_id, rmask in enumerate(refused):
        if rmask:
            rqueue.append(m_id)
            in_rq[m_id] = 1
    while rqueue:
        u = rqueue.popleft()
        in_rq[u] = 0
        r_delta = refused[u] & ~pushed_ref[u]
        if not r_delta:
            continue
        pushed_ref[u] = refused[u]
        for callee_id, h_tup in app_calls_of.get(u, ()):
            cand = (
                r_delta
                & everything[callee_id]
                & ~refused[callee_id]
                & ~must_declare[callee_id]
            )
            if not cand:
                continue
            passed = filter_handlers_mask(u, cand, h_tup)
            if passed:
                refused[callee_id] |= passed
                if not in_rq[callee_id]:
                    in_rq[callee_id] = 1
                    rqueue.append(callee_id)
        for ovr_id in overriders.get(u, ()):
            cand = (
                r_delta
                & everything[ovr_id]
                & ~refused[ovr_id]
                & ~must_declare[ovr_id]
            )
            if cand:
                refused[ovr_id] |= cand
                if not in_rq[ovr_id]:
                    in_rq[ovr_id] = 1
                    rqueue.append(ovr_id)

    allowed = [everything[i] & ~refused[i] for i in range(n_methods)]
    # 4. what is then thrown: less, the sources that stay undeclared no
    #    longer reaching the methods that call them
    final_masks = spread(allowed)
    result = {}
    for m_id, fmask in enumerate(final_masks):
        if not fmask:
            continue
        excs = []
        rem = fmask
        while rem:
            lsb = rem & -rem
            rem ^= lsb
            excs.append(exc_list[bit_to_idx[lsb]])
        if len(excs) == 1:
            result[keys[m_id]] = (excs[0],)
        else:
            # (an exception is declared with a class above it once)
            kept = sorted(
                one for one in excs
                if not any(other != one and is_a(one, other) is True for other in excs)
            )
            if kept:
                result[keys[m_id]] = tuple(kept)
    return result


class Thrown:
    """What `solve` found, to be asked method by method."""

    def __init__(self, table):
        self.table = table  # {class: {name + descriptor: (exceptions)}}

    def of(self, cls, name, descriptor):
        found = self.table.get(cls)
        if not found:
            return ()
        return tuple(found.get(name + descriptor.replace(' ', ''), ()))


def _cache_path(fingerprints):
    from droidasc.asc_client import platform_api

    # (the answer is that of this program, this platform file, this app)
    digest = hashlib.sha1(
        repr((VERSION, platform_api.get().source, sorted(fingerprints))).encode('utf-8')
    ).hexdigest()
    return os.path.join(tempfile.gettempdir(), 'asc-throws-%s.json' % digest[:20])


def for_buffers(buffers, fingerprints=None):
    """
    The Thrown of the DEX files of an app. buffers: a function giving
    them one after the other. fingerprints: what tells this app from
    another, where the answer may be kept in a file for the next process
    (an export has a dozen, and each would work it out again).
    """
    from droidasc.asc_client import platform_api

    path = _cache_path(fingerprints) if fingerprints else None
    if path is not None:
        try:
            with open(path, encoding='utf-8') as kept:
                return Thrown(json.load(kept))
        except (OSError, ValueError):
            pass
    table = {}
    ok = False
    intern_pool = {}
    try:
        solved = solve(
            (scan(buffer, intern_pool) for buffer in buffers()),
            platform_api.get(),
        )
        ok = True
    except Exception:
        solved = {}
    intern_pool.clear()
    for (cls, name, descriptor), exceptions in solved.items():
        table.setdefault(cls, {})[name + descriptor] = list(exceptions)
    if ok and path is not None:
        try:
            temporary = '%s.%d' % (path, os.getpid())
            with open(temporary, 'w', encoding='utf-8') as kept:
                json.dump(table, kept)
            os.replace(temporary, path)
        except OSError:
            pass
    return Thrown(table)
