"""Build a small DEX with two static methods sharing one code_item."""
import hashlib
import struct
import zlib


def uleb(value):
    result = bytearray()
    while value > 127:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return result


def make_dex():
    strings = [b'Lexample/Test;', b'Ljava/lang/Object;', b'V', b'first', b'second', b'token']
    buf = bytearray(112)
    sections = [(0, 1, 0)]

    def section(kind, size, data, align=4):
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, 3, struct.pack('<III', 0, 1, 2))
    proto_ids = section(3, 1, struct.pack('<III', 2, 2, 0))
    method_ids = section(5, 2, struct.pack('<HHIHHI', 0, 0, 3, 0, 0, 4))
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)
    string_data = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
    off = section(0x2002, len(strings), string_data, align=1)
    for i, value in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)
        off += len(uleb(len(value))) + len(value) + 1
    # const-string v0, string@5; return-void
    code = section(0x2001, 1, struct.pack('<HHHHII', 1, 0, 0, 0, 0, 3) + b'\x1a\0\x05\0\x0e\0')
    class_data = section(0x2000, 1, b'\0\0\x02\0' + b'\0\x09' + uleb(code) + b'\x01\x09' + uleb(code), align=1)
    struct.pack_into('<IIIIIIII', buf, class_defs, 0, 1, 1, 0, 0xffffffff, 0, class_data, 0)
    buf.extend(b'\0' * (-len(buf) % 4))
    map_off = len(buf)
    sections.append((0x1000, 1, map_off))
    buf.extend(struct.pack('<I', len(sections)))
    for kind, count, offset in sections:
        buf.extend(struct.pack('<HHII', kind, 0, count, offset))
    buf[:8] = b'dex\n035\0'
    struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
    struct.pack_into('<IIIIIIIIIIIIII', buf, 56,
                     len(strings), string_ids, 3, type_ids, 1, proto_ids,
                     0, 0, 2, method_ids, 1, class_defs, len(buf) - data_off, data_off)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xffffffff)
    return bytes(buf)


def make_invoke_dex():
    """Build a class whose run method invokes example.Target.callToMethod."""
    strings = [
        b'Lexample/Test;', b'Ljava/lang/Object;', b'V', b'run',
        b'Lexample/Target;', b'callToMethod',
    ]
    buf = bytearray(112)
    sections = [(0, 1, 0)]

    def section(kind, size, data, align=4):
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, 4, struct.pack('<IIII', 0, 1, 2, 4))
    proto_ids = section(3, 1, struct.pack('<III', 2, 2, 0))
    method_ids = section(5, 2, struct.pack('<HHIHHI', 0, 0, 3, 3, 0, 5))
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)
    string_data = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
    off = section(0x2002, len(strings), string_data, align=1)
    for i, value in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)
        off += len(uleb(len(value))) + len(value) + 1

    # invoke-static {}, method@1; return-void
    code = section(
        0x2001, 1,
        struct.pack('<HHHHII', 0, 0, 0, 0, 0, 4) + b'\x71\x00\x01\x00\x00\x00\x0e\x00',
    )
    class_data = section(0x2000, 1, b'\0\0\x01\0' + b'\0\x09' + uleb(code), align=1)
    struct.pack_into('<IIIIIIII', buf, class_defs, 0, 1, 1, 0, 0xffffffff, 0, class_data, 0)
    buf.extend(b'\0' * (-len(buf) % 4))
    map_off = len(buf)
    sections.append((0x1000, 1, map_off))
    buf.extend(struct.pack('<I', len(sections)))
    for kind, count, offset in sections:
        buf.extend(struct.pack('<HHII', kind, 0, count, offset))
    buf[:8] = b'dex\n035\0'
    struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
    struct.pack_into('<IIIIIIIIIIIIII', buf, 56,
                     len(strings), string_ids, 4, type_ids, 1, proto_ids,
                     0, 0, 2, method_ids, 1, class_defs, len(buf) - data_off, data_off)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xffffffff)
    return bytes(buf)


def make_instance_field_dex():
    """Build a class whose getA method reads this.a with iget-object."""
    strings = [
        b'Lexample/Test;', b'Ljava/lang/Object;', b'Lexample/Target;',
        b'L', b'getA', b'a',
    ]
    buf = bytearray(112)
    sections = [(0, 1, 0)]

    def section(kind, size, data, align=4):
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, 3, struct.pack('<III', 0, 1, 2))
    proto_ids = section(3, 1, struct.pack('<III', 3, 2, 0))
    field_ids = section(4, 1, struct.pack('<HHI', 0, 2, 5))
    method_ids = section(5, 1, struct.pack('<HHI', 0, 0, 4))
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)
    string_data = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
    off = section(0x2002, len(strings), string_data, align=1)
    for i, value in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)
        off += len(uleb(len(value))) + len(value) + 1

    # iget-object v0, p0, field@0; return-object v0
    code = section(
        0x2001, 1,
        struct.pack('<HHHHII', 1, 1, 0, 0, 0, 3) + b'\x54\x00\x00\x00\x11\x00',
    )
    class_data = section(
        0x2000, 1, b'\x00\x01\x00\x01' + b'\x00\x01' + b'\x00\x01' + uleb(code),
        align=1,
    )
    struct.pack_into('<IIIIIIII', buf, class_defs, 0, 1, 1, 0, 0xffffffff, 0, class_data, 0)
    buf.extend(b'\0' * (-len(buf) % 4))
    map_off = len(buf)
    sections.append((0x1000, 1, map_off))
    buf.extend(struct.pack('<I', len(sections)))
    for kind, count, offset in sections:
        buf.extend(struct.pack('<HHII', kind, 0, count, offset))
    buf[:8] = b'dex\n035\0'
    struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
    struct.pack_into('<IIIIIIIIIIIIII', buf, 56,
                     len(strings), string_ids, 3, type_ids, 1, proto_ids,
                     1, field_ids, 1, method_ids, 1, class_defs, len(buf) - data_off, data_off)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xffffffff)
    return bytes(buf)


def make_field_invoke_chain_dex():
    """Build run() with the bytecode equivalent of this.a.callToMethod()."""
    strings = [
        b'Lexample/Test;', b'Ljava/lang/Object;', b'Lexample/Target;', b'V',
        b'run', b'a', b'callToMethod',
    ]
    buf = bytearray(112)
    sections = [(0, 1, 0)]

    def section(kind, size, data, align=4):
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, 4, struct.pack('<IIII', 0, 1, 2, 3))
    proto_ids = section(3, 1, struct.pack('<III', 3, 3, 0))
    field_ids = section(4, 1, struct.pack('<HHI', 0, 2, 5))
    method_ids = section(5, 2, struct.pack('<HHIHHI', 0, 0, 4, 2, 0, 6))
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)
    string_data = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
    off = section(0x2002, len(strings), string_data, align=1)
    for i, value in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)
        off += len(uleb(len(value))) + len(value) + 1

    # iget-object v0, p0, field@0; invoke-virtual {v0}, method@1; return-void
    insns = b'\x54\x10\x00\x00\x6e\x10\x01\x00\x00\x00\x0e\x00'
    code = section(
        0x2001, 1, struct.pack('<HHHHII', 2, 1, 1, 0, 0, 6) + insns
    )
    class_data = section(
        0x2000, 1, b'\x00\x01\x01\x00' + b'\x00\x01' + b'\x00\x01' + uleb(code),
        align=1,
    )
    struct.pack_into('<IIIIIIII', buf, class_defs, 0, 1, 1, 0, 0xffffffff, 0, class_data, 0)
    buf.extend(b'\0' * (-len(buf) % 4))
    map_off = len(buf)
    sections.append((0x1000, 1, map_off))
    buf.extend(struct.pack('<I', len(sections)))
    for kind, count, offset in sections:
        buf.extend(struct.pack('<HHII', kind, 0, count, offset))
    buf[:8] = b'dex\n035\0'
    struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
    struct.pack_into('<IIIIIIIIIIIIII', buf, 56,
                     len(strings), string_ids, 4, type_ids, 1, proto_ids,
                     1, field_ids, 2, method_ids, 1, class_defs, len(buf) - data_off, data_off)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xffffffff)
    return bytes(buf)


def make_static_field_dex():
    """Build a DEX whose static_values and sget field operand must agree."""
    strings = [b'Lexample/Statics;', b'Ljava/lang/Object;', b'I', b'FIRST', b'SECOND', b'getSecond']
    buf = bytearray(112)
    sections = [(0, 1, 0)]

    def section(kind, size, data, align=4):
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, 3, struct.pack('<III', 0, 1, 2))
    proto_ids = section(3, 1, struct.pack('<III', 2, 2, 0))
    field_ids = section(4, 2, struct.pack('<HHIHHI', 0, 2, 3, 0, 2, 4))
    method_ids = section(5, 1, struct.pack('<HHI', 0, 0, 5))
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)

    string_data_off = section(0x2002, len(strings),
                              b''.join(uleb(len(s)) + s + b'\0' for s in strings), align=1)
    off = string_data_off
    for i, value in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)
        off += len(uleb(len(value))) + len(value) + 1

    # sget v0, field@1 (SECOND); return v0
    code = section(0x2001, 1, struct.pack('<HHHHII', 1, 0, 0, 0, 0, 3) + b'\x60\x00\x01\x00\x0f\x00')
    class_data = section(0x2000, 1, b'\x02\x00\x01\x00' + b'\x00\x09\x01\x09' + b'\x00\x09' + uleb(code), align=1)
    static_values = section(0x2005, 1, b'\x02\x04\x0b\x04\x16', align=1)
    struct.pack_into('<IIIIIIII', buf, class_defs, 0, 1, 1, 0, 0xffffffff, 0, class_data, static_values)

    buf.extend(b'\0' * (-len(buf) % 4))
    map_off = len(buf)
    sections.append((0x1000, 1, map_off))
    buf.extend(struct.pack('<I', len(sections)))
    for kind, count, offset in sections:
        buf.extend(struct.pack('<HHII', kind, 0, count, offset))

    buf[:8] = b'dex\n035\0'
    struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
    struct.pack_into('<IIIIIIIIIIIIII', buf, 56,
                     len(strings), string_ids, 3, type_ids, 1, proto_ids,
                     2, field_ids, 1, method_ids, 1, class_defs, len(buf) - data_off, data_off)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xffffffff)
    return bytes(buf)


def _uleb5(value):
    """value as a uleb128 of five bytes whatever it is, so that another
    value can be written over it."""
    return bytes([(value >> shift) & 127 | 128 for shift in (0, 7, 14, 21)] + [value >> 28])


def make_rich_dex():
    """(dex bytes, {name: offset}) of a class that has one of everything a
    damaged DEX may have lost. In Java:

        @Deprecated
        public class Rich implements Runnable {
            public static final int COUNT = 7;
            public static int guarded() { try { Target.callToMethod(); return 0; } catch (Exception e) { return 1; } }
            public static int plain() { return 2; }
            public void run() { String msg = "token"; }
        }

    The offsets say where each offset that DAMAGE overwrites is written.
    """
    strings = [
        b'Lexample/Rich;', b'Ljava/lang/Object;', b'Ljava/lang/Runnable;',
        b'Ljava/lang/Exception;', b'Ljava/lang/Deprecated;', b'Lexample/Target;',
        b'Ljava/lang/String;', b'V', b'I', b'COUNT', b'run', b'guarded', b'plain',
        b'callToMethod', b'token', b'msg',
    ]
    buf = bytearray(112)
    sections = [(0, 1, 0)]
    at = {}

    def section(kind, size, data, align=4):
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, 9, struct.pack('<9I', 0, 1, 2, 3, 4, 5, 6, 7, 8))
    proto_ids = section(3, 2, struct.pack('<IIIIII', 7, 7, 0, 8, 8, 0))
    field_ids = section(4, 1, struct.pack('<HHI', 0, 8, 9))
    method_ids = section(5, 4, struct.pack('<HHIHHIHHIHHI', 0, 1, 11, 0, 1, 12, 0, 0, 10, 5, 0, 13))
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)
    string_data = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
    off = section(0x2002, len(strings), string_data, align=1)
    for i, value in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)
        off += len(uleb(len(value))) + len(value) + 1

    interfaces = section(0x1001, 1, struct.pack('<IH', 1, 2))
    # @Deprecated, kept at run time, no elements
    annotation = section(0x2004, 1, b'\x01\x04\x00', align=1)
    annotation_set = section(0x1003, 1, struct.pack('<II', 1, annotation))
    at['annotation_item_off'] = annotation_set + 4
    directory = section(0x2006, 1, struct.pack('<IIII', annotation_set, 0, 0, 0))
    static_values = section(0x2005, 1, b'\x01\x04\x07', align=1)
    # line 1; no parameters; v0 is `String msg`; a position; the end
    debug = section(0x2003, 1, b'\x01\x00\x03\x00\x10\x07\x0e\x00', align=1)
    # Not items of the DEX: what a damaged offset may point at instead.
    #   a debug_info_item that names string 65534
    at['debug_bad_string'] = len(buf); buf.extend(b'\x01\x01\xff\xff\x03\x00')
    #   a debug_info_item that names register v9 (the method has two)
    at['debug_bad_register'] = len(buf); buf.extend(b'\x01\x00\x03\x09\x10\x07\x00')
    #   an annotation_item of type 65535
    at['annotation_bad_type'] = len(buf); buf.extend(b'\x01\xff\xff\x03\x00')

    # invoke-static Target.callToMethod; const/4 v0, 0; return v0;
    # move-exception v0; const/4 v0, 1; return v0
    guarded = section(
        0x2001, 3,
        struct.pack('<HHHHII', 1, 0, 0, 1, 0, 8)
        + b'\x71\x00\x03\x00\x00\x00\x12\x00\x0f\x00\x0d\x00\x12\x10\x0f\x00'
        + struct.pack('<IHH', 0, 3, 1)       # try 0..3, handler at 1
        + b'\x01' + b'\x01\x03\x05',         # one handler: Exception -> 5
    )
    at['guarded_tries_size'] = guarded + 6
    at['guarded_catch_type'] = guarded + 16 + 16 + 8 + 2
    # const/4 v0, 2; return v0
    plain = section(0, 0, struct.pack('<HHHHII', 1, 0, 0, 0, 0, 2) + b'\x12\x20\x0f\x00')
    sections.pop()
    at['plain_insns_size'] = plain + 12
    # const-string v0, "token"; return-void
    run = section(0, 0, struct.pack('<HHHHII', 2, 1, 0, 0, debug, 3) + b'\x1a\x00\x0e\x00\x0e\x00')
    sections.pop()
    at['run_debug_info_off'] = run + 8
    at['run_string_index'] = run + 16 + 2

    class_data = section(
        0x2000, 1,
        b'\x01\x00\x02\x01' + b'\x00\x19'
        + b'\x00\x09' + _uleb5(guarded) + b'\x01\x09' + _uleb5(plain)
        + b'\x02\x01' + _uleb5(run),
        align=1,
    )
    at['plain_code_off'] = class_data + 4 + 2 + 2 + 5 + 2
    struct.pack_into('<IIIIIIII', buf, class_defs, 0, 1, 1, interfaces, 0xffffffff,
                     directory, class_data, static_values)
    at['interfaces_off'] = class_defs + 12
    at['annotations_off'] = class_defs + 20
    at['class_data_off'] = class_defs + 24
    at['static_values_off'] = class_defs + 28
    at['class_defs_off'] = 0x64
    at['map_off'] = 0x34
    buf.extend(b'\0' * (-len(buf) % 4))
    map_off = len(buf)
    sections.append((0x1000, 1, map_off))
    buf.extend(struct.pack('<I', len(sections)))
    for kind, count, offset in sections:
        buf.extend(struct.pack('<HHII', kind, 0, count, offset))
    buf[:8] = b'dex\n035\0'
    struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
    struct.pack_into('<IIIIIIIIIIIIII', buf, 56,
                     len(strings), string_ids, 9, type_ids, 2, proto_ids,
                     1, field_ids, 4, method_ids, 1, class_defs, len(buf) - data_off, data_off)
    return _signed(buf), at


def _signed(buf):
    buf = bytearray(buf)
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xffffffff)
    return bytes(buf)


# An offset no file of this size has: what a packer leaves in a dumped DEX.
NOWHERE = 0x3fee11c

# name of the damage: (what is overwritten, with what). A string is the name
# of an offset make_rich_dex() gives; 'end' is the last byte of the file.
DAMAGE = {
    # the debug_info_item of run()
    'debug_info_off outside the file': ('run_debug_info_off', NOWHERE),
    'debug_info_item cut off by the end of the file': ('run_debug_info_off', 'end'),
    'debug_info_item with a string index of nothing': ('run_debug_info_off', 'debug_bad_string'),
    'debug_info_item with a register the method lacks': ('run_debug_info_off', 'debug_bad_register'),
    # what the class says of itself
    'annotations_off outside the file': ('annotations_off', NOWHERE),
    'annotation_item with a type index of nothing': ('annotation_item_off', 'annotation_bad_type'),
    'static_values_off outside the file': ('static_values_off', NOWHERE),
    'interfaces_off outside the file': ('interfaces_off', NOWHERE),
    'map_off outside the file': ('map_off', NOWHERE),
    # the try blocks of guarded()
    'try_items run past the end of the file': ('guarded_tries_size', b'\xff\xff'),
    'catch handler with a type index of nothing': ('guarded_catch_type', b'\x7f'),
    # the code of plain() and of run()
    'code_off outside the file': ('plain_code_off', _uleb5(NOWHERE)),
    'instructions run past the end of the file': ('plain_insns_size', 0x7fffffff),
    'instruction with a string index of nothing': ('run_string_index', b'\xf0\xff'),
    # the members of the class
    'class_data_off outside the file': ('class_data_off', NOWHERE),
}


def make_damaged_dex(name):
    """make_rich_dex() with the damage of that name."""
    dex, at = make_rich_dex()
    where, value = DAMAGE[name]
    buf = bytearray(dex)
    if value == 'end':
        value = len(buf) - 1
    elif isinstance(value, str):
        value = at[value]
    if isinstance(value, int):
        value = struct.pack('<I', value)
    buf[at[where] : at[where] + len(value)] = value
    return _signed(buf)
