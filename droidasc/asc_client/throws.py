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
import struct

from droidasc.asc_client import disk_cache
from droidasc.asc_client.apk.dex_reader import _decode_name, _read_string_data_bytes

THROWABLE = 'Ljava/lang/Throwable;'
_INVOKES = frozenset(range(0x6E, 0x73)) | frozenset(range(0x74, 0x79))
VERSION = 11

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
    field_ids_size = _U32(buf, 0x50)[0]
    field_ids_off = _U32(buf, 0x54)[0]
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
    f_types = [types[_U16(buf, field_ids_off + (i << 3) + 2)[0]] for i in range(field_ids_size)]

    protos = [None] * proto_ids_size
    proto_params = [()] * proto_ids_size
    for i in range(proto_ids_size):
        p_off = proto_ids_off + i * 12
        ret_s = types[_U32(buf, p_off + 4)[0]]
        params_off = _U32(buf, p_off + 8)[0]
        if params_off:
            p_cnt = _U32(buf, params_off)[0]
            p_tup = tuple(types[_U16(buf, params_off + 4 + (j << 1))[0]] for j in range(p_cnt))
            proto_params[i] = p_tup
            desc = f"({''.join(p_tup)}){ret_s}"
        else:
            desc = f'(){ret_s}'
        protos[i] = intern(desc, desc)

    m_triples = [None] * method_ids_size
    m_ptypes = [()] * method_ids_size
    for i in range(method_ids_size):
        m_off = method_ids_off + (i << 3)
        c_idx = _U16(buf, m_off)[0]
        p_idx = _U16(buf, m_off + 2)[0]
        n_idx = _U32(buf, m_off + 4)[0]
        m_triples[i] = (types[c_idx], get_str(n_idx), protos[p_idx])
        m_ptypes[i] = proto_params[p_idx]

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
                    arr_held = {}
                    if ins_sz:
                        preg = regs_sz - ins_sz
                        if not (m_flags & 0x0008):
                            preg += 1
                        for pt in m_ptypes[m_idx]:
                            if pt[:1] == '[':
                                arr_held[preg] = pt
                            preg += 2 if pt in ('J', 'D') else 1
                    returned = None
                    arr_returned = None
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
                                if (
                                    op in (0x6E, 0x74)
                                    and named == ('Ljava/lang/Object;', 'clone', '()Ljava/lang/Object;')
                                ):
                                    recv_r = (insns[pc + 2] & 0xF) if op == 0x6E else insns[pc + 2]
                                    recv_t = arr_held.get(recv_r) or held.get(recv_r)
                                    if isinstance(recv_t, str) and recv_t[:1] == '[':
                                        named = (recv_t, 'clone', '()Ljava/lang/Object;')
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
                                arr_returned = returned if returned[:1] == '[' else None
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
                                t_s = types[insns[pc + 1]]
                                held[hi] = t_s
                                arr_held[hi] = t_s if t_s[:1] == '[' else None
                            elif op == 0x23:  # new-array
                                arr_held[hi & 0xF] = types[insns[pc + 1]]
                                held.pop(hi & 0xF, None)
                            elif op in (0x24, 0x25):  # filled-new-array(/range)
                                arr_returned = types[insns[pc + 1]]
                                returned = None
                            elif op == 0x46:  # aget-object
                                arr_t = arr_held.get(insns[pc + 1] & 0xFF)
                                sub_t = arr_t[1:] if isinstance(arr_t, str) and arr_t[:1] == '[' else None
                                arr_held[hi] = sub_t if (sub_t and sub_t[:1] == '[') else None
                                held.pop(hi, None)
                            elif op == 0x54:  # iget-object
                                ft_s = f_types[insns[pc + 1]]
                                arr_held[hi & 0xF] = ft_s if ft_s[:1] == '[' else None
                                held.pop(hi & 0xF, None)
                            elif op == 0x62:  # sget-object
                                ft_s = f_types[insns[pc + 1]]
                                arr_held[hi] = ft_s if ft_s[:1] == '[' else None
                                held.pop(hi, None)
                            elif op == 0x0D:  # move-exception
                                held[hi] = None
                                arr_held[hi] = None
                            elif op == 0x0C:  # move-result-object
                                held[hi] = returned
                                arr_held[hi] = arr_returned
                            elif op == 0x07:
                                rA, rB = hi & 0xF, hi >> 4
                                held[rA] = held.get(rB)
                                arr_held[rA] = arr_held.get(rB)
                                if uninit_this:
                                    if rB in uninit_this:
                                        uninit_this.add(rA)
                                    else:
                                        uninit_this.discard(rA)
                            elif op == 0x08:
                                rB = insns[pc + 1]
                                held[hi] = held.get(rB)
                                arr_held[hi] = arr_held.get(rB)
                                if uninit_this:
                                    if rB in uninit_this:
                                        uninit_this.add(hi)
                                    else:
                                        uninit_this.discard(hi)
                            elif op == 0x09:
                                rA, rB = insns[pc + 1], insns[pc + 2]
                                held[rA] = held.get(rB)
                                arr_held[rA] = arr_held.get(rB)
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

                    if not sites:
                        final_sites = empty_handlers
                        rethrown = {}
                    elif not ranges:
                        final_sites = tuple(
                            dict.fromkeys((what, val, None) for _, what, val in sites)
                        )
                        rethrown = {}
                    else:
                        def around(off):
                            return tuple(
                                h
                                for s_b, e_b, hs in ranges
                                if s_b <= off <= e_b
                                for h in hs
                            ) or None

                        rethrown = {}
                        for _, _, hs in ranges:
                            for _, addr in hs:
                                if addr not in rethrown:
                                    try:
                                        th = _thrown_on_words(insns, positions, code_pcs, addr)
                                    except Exception:
                                        th = [UNKNOWN]
                                    rethrown[addr] = [
                                        None if one == UNKNOWN else (around(one) or ())
                                        for one in th
                                    ]
                        final_sites = tuple(
                            dict.fromkeys((what, val, around(off)) for off, what, val in sites)
                        )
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
    if isinstance(scans, list):
        while scans:
            found = scans.pop(0)
            for name, value in found['classes'].items():
                classes.setdefault(name, value)
            for key, value in found['methods'].items():
                methods.setdefault(key, value)
            handles |= found['handles']
            found.clear()
    else:
        for found in scans:
            for name, value in found['classes'].items():
                classes.setdefault(name, value)
            for key, value in found['methods'].items():
                methods.setdefault(key, value)
            handles |= found['handles']

    keys = list(methods)
    n_methods = len(keys)
    method_by_cls = {}
    for m_id, (cls, name, descriptor) in enumerate(keys):
        cls_map = method_by_cls.get(cls)
        if cls_map is None:
            cls_map = method_by_cls[cls] = {}
        cls_map[(name, descriptor)] = (m_id, methods[(cls, name, descriptor)][0])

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

    plat_method_map = {}

    def platform_maps(cls):
        by_cls = plat_method_map.get(cls)
        if by_cls is None:
            known = platform.methods(cls)
            if known is None:
                plat_method_map[cls] = False
                return None
            th_map = platform.thrown(cls) or {}
            any_map, inst_map = {}, {}
            inst_names = set()
            for method, taken, _, flags in known:
                mkey = (method, taken)
                th = th_map.get(mkey, ())
                any_map.setdefault(mkey, th)
                if 's' not in flags:
                    inst_map.setdefault(mkey, th)
                    inst_names.add(method)
            by_cls = plat_method_map[cls] = (any_map, inst_map, frozenset(inst_names))
        elif by_cls is False:
            return None
        return by_cls

    def platform_method(cls, name, parameters, instance=False):
        """What the method is declared to throw if the class of the
        platform declares it, else None."""
        by_cls = platform_maps(cls)
        if by_cls is None:
            return None
        return by_cls[1 if instance else 0].get((name, parameters))

    ancestors_cache = {}
    override_anc_cache = {}

    def ancestors_of(cls):
        cached = ancestors_cache.get(cls)
        if cached is not None:
            return cached
        ab = above(cls)
        if not ab:
            ancestors_cache[cls] = ()
            return ()
        if len(ab) == 1:
            sup = ab[0]
            if sup != cls:
                sup_ancs = ancestors_of(sup)
                if cls not in sup_ancs:
                    res = (sup,) + sup_ancs
                    ancestors_cache[cls] = res
                    return res
        seen = {cls}
        queue = list(ab)
        order = []
        q_idx = 0
        while q_idx < len(queue):
            current = queue[q_idx]
            q_idx += 1
            if current in seen:
                continue
            seen.add(current)
            order.append(current)
            queue.extend(above(current) or ())
        res = tuple(order)
        ancestors_cache[cls] = res
        return res

    def override_ancestors_of(cls):
        cached = override_anc_cache.get(cls)
        if cached is not None:
            return cached
        ab = above(cls)
        if not ab:
            res = ((), (), frozenset())
            override_anc_cache[cls] = res
            return res
        if len(ab) == 1:
            sup = ab[0]
            if sup != cls and cls not in ancestors_of(sup):
                s_app, s_plat, s_names = override_ancestors_of(sup)
                if sup in classes:
                    cm = method_by_cls.get(sup)
                    res = ((cm,) + s_app if cm is not None else s_app, s_plat, s_names)
                else:
                    pm = platform_maps(sup)
                    if pm is not None and pm[1]:
                        res = (s_app, (pm[1],) + s_plat, pm[2] | s_names)
                    else:
                        res = (s_app, s_plat, s_names)
                override_anc_cache[cls] = res
                return res
        ancs = ancestors_of(cls)
        app_maps = []
        plat_inst_maps = []
        plat_names = set()
        for current in ancs:
            if current in classes:
                cm = method_by_cls.get(current)
                if cm is not None:
                    app_maps.append(cm)
            else:
                pm = platform_maps(current)
                if pm is not None and pm[1]:
                    plat_inst_maps.append(pm[1])
                    plat_names |= pm[2]
        res = (tuple(app_maps), tuple(plat_inst_maps), frozenset(plat_names))
        override_anc_cache[cls] = res
        return res

    resolved = {}

    def resolve(named):
        """The method a call is of, as javac finds it: ('app', key),
        ('platform', what it throws), or None."""
        res = resolved.get(named, False)
        if res is not False:
            return res
        cls, name, descriptor = named
        if cls and cls[0] == '[':
            if name == 'clone' and descriptor == '()Ljava/lang/Object;':
                resolved[named] = ('platform', ())
                return ('platform', ())
            res_obj = resolve(('Ljava/lang/Object;', name, descriptor))
            resolved[named] = res_obj
            return res_obj
        m_sig = (name, descriptor)
        parameters, found = None, None
        if cls in classes:
            cm = method_by_cls.get(cls)
            if cm is not None and m_sig in cm:
                found = ('app', m_id_of_hit := cm[m_sig][0])
        else:
            parameters = get_params(descriptor)
            thrown = platform_method(cls, name, parameters)
            if thrown is not None:
                found = ('platform', thrown)
        if found is None:
            for current in ancestors_of(cls):
                if current in classes:
                    cm = method_by_cls.get(current)
                    if cm is not None and m_sig in cm:
                        found = ('app', cm[m_sig][0])
                        break
                else:
                    if parameters is None:
                        parameters = get_params(descriptor)
                    thrown = platform_method(current, name, parameters)
                    if thrown is not None:
                        found = ('platform', thrown)
                        break
        resolved[named] = found
        return found

    obj_methods = {m[0] for m in (platform.methods('Ljava/lang/Object;') or ())}

    plain_up_sets = [None] * n_methods
    over_plat = [None] * n_methods
    overriders = {}

    for cls, cls_map in method_by_cls.items():
        ab = above(cls)
        if not ab:
            continue
        if ab == ['Ljava/lang/Object;']:
            for (name, descriptor), (m_id, m_flags) in cls_map.items():
                if name in obj_methods and not (m_flags & 0xA) and not name.startswith('<'):
                    thrown = platform_method('Ljava/lang/Object;', name, get_params(descriptor), True)
                    if thrown is not None:
                        over_plat[m_id] = [thrown]
            continue
        app_maps, plat_inst_maps, plat_names = override_ancestors_of(cls)
        if not app_maps and not plat_names:
            continue
        for m_sig, (m_id, m_flags) in cls_map.items():
            if m_flags & 0xA:
                continue
            name, descriptor = m_sig
            if name.startswith('<'):
                continue
            if app_maps:
                for cm in app_maps:
                    hit = cm.get(m_sig)
                    if hit is not None and not (hit[1] & 0xA):
                        other_id = hit[0]
                        s = plain_up_sets[m_id]
                        if s is None:
                            plain_up_sets[m_id] = [other_id]
                        else:
                            s.append(other_id)
                        overriders.setdefault(other_id, []).append(m_id)
            if name in plat_names:
                mkey = (name, get_params(descriptor))
                plat_list = []
                for p_inst in plat_inst_maps:
                    thrown = p_inst.get(mkey)
                    if thrown is not None:
                        plat_list.append(thrown)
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
    caught_callers = {}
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
        for site in sites:
            if len(site) == 2:
                (what, value), handlers = site
            else:
                what, value, handlers = site
            h_tup = (
                None
                if not handlers
                else (handlers if isinstance(handlers, tuple) else tuple(handlers))
            )
            if what == 'throw':
                if checked(value) and (h_tup is None or gets_out(rethrown, value, h_tup)):
                    smask |= get_exc_bit(value)
            elif what in ('call', 'call_super'):
                target = resolved.get(value, False)
                if target is False:
                    target = resolve(value)
                if target is None:
                    continue
                if target[0] == 'platform':
                    pmask = 0
                    for exc in target[1]:
                        if checked(exc):
                            bit = get_exc_bit(exc)
                            if h_tup is None or gets_out(rethrown, exc, h_tup):
                                smask |= bit
                            if is_init and what == 'call_super':
                                pmask |= bit
                    if pmask:
                        init_super_calls.append((m_id, 'platform', pmask, h_tup))
                else:
                    t_id = target[1]
                    edge_key = (t_id, h_tup)
                    if edge_key not in seen_edges:
                        seen_edges.add(edge_key)
                        if h_tup is None:
                            s = plain_up_sets[t_id]
                            if s is None:
                                plain_up_sets[t_id] = [m_id]
                            else:
                                s.append(m_id)
                        else:
                            caught_callers.setdefault(t_id, []).append((m_id, h_tup))
                        app_calls_of.setdefault(m_id, []).append((t_id, h_tup))
                    if is_init and what == 'call_super':
                        init_super_calls.append((m_id, 'app', t_id, h_tup))
        seed_mask[m_id] = smask

    # Release large temporary resolution tables before fixpoint propagation
    resolved.clear()
    method_by_cls.clear()
    param_cache.clear()
    ancestors_cache.clear()
    override_anc_cache.clear()
    plat_method_map.clear()

    if not exc_list:
        return {}

    plain_up = [
        () if s is None else (tuple(s) if len(s) <= 2 else tuple(dict.fromkeys(s)))
        for s in plain_up_sets
    ]
    plain_up_sets.clear()

    n_exc = len(exc_list)
    all_exc_bits = (1 << n_exc) - 1
    bit_to_idx = {1 << i: i for i in range(n_exc)}
    empty_known = {}
    empty_esc = {}
    method_known = {}
    method_esc = {}

    def filter_handlers_mask(m_id, mask, h_tup):
        if h_tup is None or mask == 0:
            return mask
        rethrown = rethrown_of[m_id]
        if not rethrown:
            kn = empty_known.get(h_tup, 0)
            unk = mask & ~kn
            if unk:
                em = empty_esc.get(h_tup, 0)
                rem = unk
                while rem:
                    lsb = rem & -rem
                    rem ^= lsb
                    if gets_out(rethrown, exc_list[bit_to_idx[lsb]], h_tup):
                        em |= lsb
                empty_known[h_tup] = kn | unk
                empty_esc[h_tup] = em
                return mask & em
            return mask & empty_esc.get(h_tup, 0)
        mh_key = (m_id, h_tup)
        kn = method_known.get(mh_key, 0)
        unk = mask & ~kn
        if unk:
            em = method_esc.get(mh_key, 0)
            rem = unk
            while rem:
                lsb = rem & -rem
                rem ^= lsb
                if gets_out(rethrown, exc_list[bit_to_idx[lsb]], h_tup):
                    em |= lsb
            method_known[mh_key] = kn | unk
            method_esc[mh_key] = em
            return mask & em
        return mask & method_esc.get(mh_key, 0)

    def spread(allowed=None):
        """The least bitmasks that hold: a method throws what gets out of
        it and what the methods overriding it throw."""
        pushed = [0] * n_methods
        in_work = bytearray(n_methods)
        work = collections.deque()
        append = work.append
        popleft = work.popleft
        if allowed is None:
            thrown = list(seed_mask)
            for i, m in enumerate(thrown):
                if m:
                    append(i)
                    in_work[i] = 1
            while work:
                u = popleft()
                in_work[u] = 0
                delta = thrown[u] & ~pushed[u]
                if not delta:
                    continue
                pushed[u] = thrown[u]
                for v in plain_up[u]:
                    if delta & ~thrown[v]:
                        thrown[v] |= delta
                        if not in_work[v]:
                            in_work[v] = 1
                            append(v)
                c_list = caught_callers.get(u)
                if c_list is not None:
                    for caller_id, h_tup in c_list:
                        cand = delta & ~thrown[caller_id]
                        if cand:
                            uncaught = filter_handlers_mask(caller_id, cand, h_tup)
                            if uncaught:
                                thrown[caller_id] |= uncaught
                                if not in_work[caller_id]:
                                    in_work[caller_id] = 1
                                    append(caller_id)
            return thrown

        thrown = [seed_mask[i] & allowed[i] for i in range(n_methods)]
        for i, m in enumerate(thrown):
            if m:
                append(i)
                in_work[i] = 1
        while work:
            u = popleft()
            in_work[u] = 0
            delta = thrown[u] & ~pushed[u]
            if not delta:
                continue
            pushed[u] = thrown[u]
            for v in plain_up[u]:
                new_b = delta & allowed[v] & ~thrown[v]
                if new_b:
                    thrown[v] |= new_b
                    if not in_work[v]:
                        in_work[v] = 1
                        append(v)
            c_list = caught_callers.get(u)
            if c_list is not None:
                for caller_id, h_tup in c_list:
                    cand = delta & allowed[caller_id] & ~thrown[caller_id]
                    if cand:
                        uncaught = filter_handlers_mask(caller_id, cand, h_tup)
                        if uncaught:
                            thrown[caller_id] |= uncaught
                            if not in_work[caller_id]:
                                in_work[caller_id] = 1
                                append(caller_id)
        return thrown

    # 1. were every method to declare what gets out of it
    everything = spread()
    # 2. what cannot be declared: by a static initialiser, by what a
    #    lambda is made of, by a method overriding one of the platform
    #    that is not declared to throw it
    limit_allow_cache = {(): 0}

    def allow_mask_of_limit(limit):
        am = limit_allow_cache.get(limit)
        if am is None:
            am = 0
            for i, exc in enumerate(exc_list):
                if any(is_a(exc, alw) is True for alw in limit):
                    am |= 1 << i
            limit_allow_cache[limit] = am
        return am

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
            allow = all_exc_bits
            for limit in limits:
                allow &= allow_mask_of_limit(limit)
                if not allow:
                    break
            refused[m_id] = emask & ~allow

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
                pmask = filter_handlers_mask(m_id, t_val, h_tup)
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
            passed = cand if h_tup is None else filter_handlers_mask(u, cand, h_tup)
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


def _cache_key(fingerprints) -> str | None:
    if not fingerprints:
        return None
    from droidasc.asc_client import platform_api

    return disk_cache.make_key(
        'throws',
        [VERSION, str(platform_api.get().source), sorted(str(f) for f in fingerprints)],
    )


def _cache_path(fingerprints) -> str | None:
    key = _cache_key(fingerprints)
    if key is None:
        return None
    return str(disk_cache._entry_path(disk_cache.get_cache_dir(), 'throws', key))


def load_cached(fingerprints):
    """Return cached ``Thrown`` for ``fingerprints`` if valid in user-private cache, else ``None``."""
    key = _cache_key(fingerprints)
    if key is None:
        return None
    raw = disk_cache.read_json('throws', key)
    if not isinstance(raw, dict):
        return None
    table = {}
    for cls, methods in raw.items():
        if not isinstance(cls, str) or not isinstance(methods, dict):
            return None
        clean_m = {}
        for sig, excs in methods.items():
            if not isinstance(sig, str) or not isinstance(excs, list) or not all(isinstance(e, str) for e in excs):
                return None
            clean_m[sig] = excs
        table[cls] = clean_m
    return Thrown(table)


def from_scans(scans, fingerprints=None):
    """Solve pre-scanned DEX dicts (in deterministic DEX order) and atomically cache ``Thrown``."""
    from droidasc.asc_client import platform_api

    cached = load_cached(fingerprints)
    if cached is not None:
        return cached
    key = _cache_key(fingerprints)
    table = {}
    ok = False
    try:
        solved = solve(scans, platform_api.get())
        ok = True
    except Exception:
        solved = {}
    for (cls, name, descriptor), exceptions in solved.items():
        table.setdefault(cls, {})[name + descriptor] = list(exceptions)
    if ok and key is not None:
        disk_cache.write_json('throws', key, table)
    return Thrown(table)


def for_buffers(buffers, fingerprints=None):
    """
    The Thrown of the DEX files of an app. buffers: a function giving
    them one after the other. fingerprints: what tells this app from
    another, where the answer may be kept in a file for the next process
    (an export has a dozen, and each would work it out again).
    """
    cached = load_cached(fingerprints)
    if cached is not None:
        return cached
    intern_pool = {}
    try:
        return from_scans((scan(buffer, intern_pool) for buffer in buffers()), fingerprints)
    finally:
        intern_pool.clear()
