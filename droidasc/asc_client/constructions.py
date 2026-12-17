"""
Which constructors the code of a DEX runs on the objects of each class.

Java has one way to make an object: `new C(args)` runs a constructor of C,
which runs one of its superclass. Bytecode only asks that some constructor
of C or of its superclass is run on the new object, and R8 uses that: a
constructor that did nothing but call `super(...)` is removed, and

    new-instance v0, LC;
    invoke-direct {v0, v1}, LSuper;-><init>(Ljava/lang/String;)V

is what is left of `new C(message)`. Written back as `new C(message)`, C
needs a constructor it does not have. The same in a subclass: its
`super(a, b)` goes to the constructor of a class further up.

This finds every such call in a DEX, so that the decompiler can give a
class the constructors its objects are made with (decompile.py,
_missing_constructors) and say where a constructor the class does have is
not the one that is run.

It has to look at all the code of the DEX and must not cost what that
sounds like: the reference scanner (findrefs) finds every `new-instance`
of a class of the DEX and every `invoke-direct` of an `<init>` at the
speed of a regular expression, and only the methods where the two do not
match (an object of C made, no constructor of C called) are read
instruction by instruction.
"""
import struct

_H = struct.Struct('<H').unpack_from
_I = struct.Struct('<I').unpack_from
OBJECT = 'Ljava/lang/Object;'


KOTLIN_MARKER = 'Lkotlin/jvm/internal/InlineMarker;'


def _implicit_enum_lookup(dex, method):
    """The exact forwarding body of javac's implicit valueOf(String).

    Check the class literal, both argument registers, target prototype,
    result, cast and return. An instrumented lookup can look just like
    this one except for its callee.
    """
    off = method.code_offset
    regs, params, _, tries, _, size = struct.unpack_from('<HHHHII', dex.buf, off)
    if (
        method.access_flags != 0x09 or params != 1 or tries or size != 9
        or regs < 2
    ):
        return False
    code = struct.unpack_from('<9H', dex.buf, off + 16)
    literal, result = code[0] >> 8, code[5] >> 8
    if (
        code[0] & 255 != 0x1c or code[1] != method.class_idx
        or literal >= regs - 1 or result >= regs
        or code[5] & 255 != 0x0c
        or code[6] != (result << 8 | 0x1f) or code[7] != method.class_idx
        or code[8] != (result << 8 | 0x11)
    ):
        return False
    if code[2] == 0x2071:  # invoke-static
        if regs > 16 or code[4] != (literal | (regs - 1) << 4):
            return False
    elif code[2] == 0x0277:  # invoke-static/range
        if code[4] != literal or literal + 1 != regs - 1:
            return False
    else:
        return False
    target = dex.get_method(code[3])
    return (
        target.cls.fullname == 'Ljava/lang/Enum;' and target.name == 'valueOf'
        and [t.descriptor for t in target.prototype.parameters_type]
        == ['Ljava/lang/Class;', 'Ljava/lang/String;']
        and dex.get_type(target.prototype.return_type_idx).descriptor == 'Ljava/lang/Enum;'
    )


def _implicit_enum_values(dex, method):
    """Only a clone of a private backing array is implicit in Java.

    An exposed DEX array is independently mutable. Its reader must clone
    that array, even when the code is otherwise the javac template.
    """
    off = method.code_offset
    regs, params, _, tries, _, size = struct.unpack_from('<HHHHII', dex.buf, off)
    if (
        method.access_flags != 0x09 or regs != 1 or params or tries or size != 9
    ):
        return False
    code = struct.unpack_from('<9H', dex.buf, off + 16)
    if (
        code[0] != 0x62 or code[2] != 0x106e or code[4:7] != (0, 0x0c, 0x1f)
        or code[7] != method.prototype.return_type_idx or code[8] != 0x11
    ):
        return False
    field = dex.get_field(code[1])
    clone = dex.get_method(code[3])
    return (
        field.class_idx == method.class_idx
        and field.type_idx == method.prototype.return_type_idx
        and field.access_flags == 0x101a
        and clone.cls.fullname in (field.type.descriptor, OBJECT)
        and clone.name == 'clone' and not clone.prototype.parameters_type
        and dex.get_type(clone.prototype.return_type_idx).descriptor == OBJECT
    )


def _shares_enum_values(dex, cls, method):
    """A private array may still be returned or modified by its owner.

    The implicit clone is safe only when no other reader needs the original
    object. An exact clone under a different name doesn't expose it either.
    Search for aligned sget-object operands. A match in payload data can
    conservatively keep an extra field but cannot erase a real access.
    """
    buf = dex.buf
    field = _H(buf, method.code_offset + 18)[0]
    for reader in cls.methods:
        off = reader.code_offset
        if not off or reader is method:
            continue
        start = off + 16
        end = start + 2 * _I(buf, off + 12)[0]
        for pos in range(start, end - 2, 2):
            if buf[pos] == 0x62 and _H(buf, pos + 2)[0] == field:
                if not _implicit_enum_values(dex, reader):
                    return True
                break
    return False


def empty_finally_markers(dex):
    """Prove both Kotlin marker calls are inert in this program."""
    if dex is None:
        return False
    cls = dex.get_class(KOTLIN_MARKER)
    if cls is None or cls.interface_type_idxs or cls.fields:
        return False
    flags = _I(dex.buf, cls._class_def_off + 4)[0]
    if flags not in (0x01, 0x11) or dex.get_type(cls.superclass_idx).descriptor != OBJECT:
        return False
    found = set()
    for m in cls.methods:
        if m.name == '<clinit>':
            return False
        if m.name not in ('finallyStart', 'finallyEnd'):
            continue
        proto = dex.get_prototype(m.proto_idx)
        off = m._code_off
        if (
            m.name in found or not off or m.access_flags not in (0x09, 0x19)
            or [t.descriptor for t in proto.parameters_type] != ['I']
            or dex.get_type(proto.return_type_idx).descriptor != 'V'
            or _H(dex.buf, off + 2)[0] != 1 or _H(dex.buf, off + 6)[0] != 0
            or _I(dex.buf, off + 12)[0] != 1 or _H(dex.buf, off + 16)[0] != 0x0e
        ):
            return False
        found.add(m.name)
    return len(found) == 2


def _init_name_index(dex):
    """The index of the string "<init>" (the strings are sorted), or None."""
    low, high = 0, dex.header.strings[1] - 1
    wanted = [ord(char) for char in '<init>']
    while low <= high:
        middle = (low + high) // 2
        found = [ord(char) for char in dex.get_string(middle)]
        if found == wanted:
            return middle
        if found < wanted:
            low = middle + 1
        else:
            high = middle - 1
    return None


def _platform(descriptor):
    return descriptor.startswith(('Ljava/', 'Ljavax/', 'Landroid/', 'Ldalvik/'))


def methods_of(dex, descriptor):
    """((name, descriptor, access flags)) of the methods a class of the
    DEX declares; the descriptor with a space between the parameters, as
    the decompiler has them."""
    methods = []
    for method in dex.get_class(descriptor).methods:
        prototype = dex.get_prototype(method.proto_idx)
        methods.append((
            method.name,
            '(%s)%s' % (
                ' '.join(one.descriptor for one in prototype.parameters_type),
                dex.get_type(prototype.return_type_idx).descriptor,
            ),
            method.access_flags,
        ))
    return tuple(methods)


def _annotation_array(dex, buf, ann_set_off, annotation, element_type):
    """String or type indices in a system annotation's single array."""
    if not ann_set_off:
        return ()
    from droidasc.asc_core.utils.leb128 import read_uleb128_fast

    set_sz = struct.unpack_from('<I', buf, ann_set_off)[0]
    for si in range(set_sz):
        item_off = struct.unpack_from('<I', buf, ann_set_off + 4 + 4 * si)[0]
        pos = item_off + 1
        type_idx, step = read_uleb128_fast(buf, pos)
        pos += step
        if dex.get_type(type_idx).descriptor != annotation:
            continue
        nelems, step = read_uleb128_fast(buf, pos)
        pos += step
        if not nelems or (element_type == 0x18 and nelems != 1):
            continue
        key, step = read_uleb128_fast(buf, pos)
        pos += step
        if buf[pos] != 0x1C or (element_type == 0x18 and dex.get_string(key) != 'value'):
            continue
        arr_len, step = read_uleb128_fast(buf, pos + 1)
        pos += 1 + step
        indices = []
        for _ in range(arr_len):
            hdr = buf[pos]
            size = (hdr >> 5) + 1
            pos += 1
            if (hdr & 0x1F) != element_type or size > 4 or pos + size > len(buf):
                break
            indices.append(int.from_bytes(buf[pos : pos + size], 'little'))
            pos += size
        else:
            return tuple(indices)
    return ()


def _read_signature_from_ann_set(dex, buf, ann_set_off):
    parts = _annotation_array(dex, buf, ann_set_off, 'Ldalvik/annotation/Signature;', 0x17)
    return ''.join(dex.get_string(i) for i in parts) if parts else None


def _call_exceptions(declared, signature, descriptor):
    """At a call without type arguments javac can infer RuntimeException
    for a throws-only type variable (JLS 18.4). Its erased bound in
    @Throws must not make a surrounding checked catch appear reachable.
    Keep concrete throws and variables constrained by other uses.
    """
    if not signature or not signature.startswith('<') or '^T' not in signature:
        return declared
    from dadguard.decompiler.signature import parse_formal_bounds, parse_method_signature_details

    clauses = signature.split('^')[1:]
    parsed = parse_method_signature_details(signature, descriptor)
    if len(clauses) != len(declared) or parsed is None or parsed[1] is None or None in parsed[1]:
        return declared
    bounds = dict(parse_formal_bounds(signature.partition('(')[0]) or ())

    def unchecked(raw, erased):
        return (
            raw.startswith('T')
            and erased in ('Ljava/lang/Throwable;', 'Ljava/lang/Exception;')
            and bounds.get(raw[1:-1]) == (erased,)
            and signature.count(raw) == 1
        )

    return tuple(t for raw, t in zip(clauses, declared) if not unchecked(raw, t))


def _dex_throws(dex, owner):
    """Explicit declarations, including ones the body doesn't need."""
    buf = dex.buf
    cls = dex.get_class(owner)
    directory = _I(buf, cls._class_def_off + 20)[0]
    if not directory:
        return {}
    fields, methods = struct.unpack_from('<II', buf, directory + 4)
    start = directory + 16 + 8 * fields
    found = {}
    for off in range(start, start + 8 * methods, 8):
        mid, annotations = struct.unpack_from('<II', buf, off)
        indices = _annotation_array(dex, buf, annotations, 'Ldalvik/annotation/Throws;', 0x18)
        if not indices:
            continue
        method = dex.get_method(mid)
        if dex.get_type(method.class_idx).descriptor != owner:
            continue
        proto = method.prototype
        params = ''.join(t.descriptor for t in proto.parameters_type)
        descriptor = '(%s)%s' % (params, dex.get_type(proto.return_type_idx).descriptor)
        declared = tuple(dex.get_type(i).descriptor for i in indices)
        signature = _read_signature_from_ann_set(dex, buf, annotations)
        found[method.name, descriptor] = _call_exceptions(declared, signature, descriptor)
    return found


def dex_signatures(dex, index_or_desc):
    """Return ``(class_sig_or_None, {(m_name, param_tuple, ret_desc): method_sig})``
    for ``index_or_desc`` in ``dex``."""
    from droidasc.asc_client.apk.dex_reader import _find_type_idx

    cls_sig = None
    m_sigs = {}
    try:
        buf = dex.buf.obj if isinstance(dex.buf, memoryview) else dex.buf
        if isinstance(index_or_desc, str):
            index = _find_type_idx(buf, index_or_desc.encode('utf-8'))
            if index < 0 and any(ord(ch) > 0xFFFF for ch in index_or_desc):
                t_off, t_sz = dex.header.types
                for tid in range(t_sz):
                    s_id = struct.unpack_from('<I', buf, t_off + 4 * tid)[0]
                    if dex.get_string(s_id) == index_or_desc:
                        index = tid
                        break
            if index < 0:
                return None, {}
        else:
            index = index_or_desc

        cdefs_off, cdefs_sz = dex.header.classes
        cdefs_end = cdefs_off + (cdefs_sz << 5)
        ann_dir_off = 0
        needle = index.to_bytes(4, 'little')
        pos_cd = buf.find(needle, cdefs_off, cdefs_end)
        while pos_cd != -1:
            if ((pos_cd - cdefs_off) & 0x1F) == 0:
                ann_dir_off = struct.unpack_from('<I', buf, pos_cd + 20)[0]
                break
            pos_cd = buf.find(needle, pos_cd + 1, cdefs_end)

        if ann_dir_off:
            cls_ann_off, f_sz, m_sz, _ = struct.unpack_from('<IIII', buf, ann_dir_off)
            if cls_ann_off:
                cls_sig = _read_signature_from_ann_set(dex, buf, cls_ann_off)
            if m_sz:
                m_table = ann_dir_off + 16 + 8 * f_sz
                methods_off, _ = dex.header.methods
                for mi in range(m_sz):
                    m_idx, m_ann_off = struct.unpack_from('<II', buf, m_table + 8 * mi)
                    msig = _read_signature_from_ann_set(dex, buf, m_ann_off)
                    if msig:
                        _, proto_idx, name_idx = struct.unpack_from('<HHI', buf, methods_off + 8 * m_idx)
                        proto = dex.get_prototype(proto_idx)
                        m_sigs[(
                            dex.get_string(name_idx),
                            tuple(p.descriptor for p in proto.parameters_type),
                            dex.get_type(proto.return_type_idx).descriptor,
                        )] = msig
    except Exception:
        pass
    return cls_sig, m_sigs


def dex_field_signatures(dex, index_or_desc):
    """Return ``{(f_name, f_desc): field_sig}`` for ``index_or_desc`` in ``dex``."""
    from droidasc.asc_client.apk.dex_reader import _find_type_idx

    f_sigs = {}
    try:
        buf = dex.buf.obj if isinstance(dex.buf, memoryview) else dex.buf
        if isinstance(index_or_desc, str):
            index = _find_type_idx(buf, index_or_desc.encode('utf-8'))
            if index < 0 and any(ord(ch) > 0xFFFF for ch in index_or_desc):
                t_off, t_sz = dex.header.types
                for tid in range(t_sz):
                    s_id = struct.unpack_from('<I', buf, t_off + 4 * tid)[0]
                    if dex.get_string(s_id) == index_or_desc:
                        index = tid
                        break
            if index < 0:
                return f_sigs
        else:
            index = index_or_desc

        cdefs_off, cdefs_sz = dex.header.classes
        cdefs_end = cdefs_off + (cdefs_sz << 5)
        needle = struct.pack('<I', index)
        ann_dir_off = 0
        pos_cd = buf.find(needle, cdefs_off, cdefs_end)
        while pos_cd != -1:
            if ((pos_cd - cdefs_off) & 0x1F) == 0:
                ann_dir_off = struct.unpack_from('<I', buf, pos_cd + 20)[0]
                break
            pos_cd = buf.find(needle, pos_cd + 1, cdefs_end)

        if ann_dir_off:
            _, f_sz, _, _ = struct.unpack_from('<IIII', buf, ann_dir_off)
            if f_sz:
                f_table = ann_dir_off + 16
                fields_off, _ = dex.header.fields
                for fi in range(f_sz):
                    f_idx, f_ann_off = struct.unpack_from('<II', buf, f_table + 8 * fi)
                    fsig = _read_signature_from_ann_set(dex, buf, f_ann_off)
                    if fsig:
                        _, t_idx, name_idx = struct.unpack_from('<HHI', buf, fields_off + 8 * f_idx)
                        f_sigs[(dex.get_string(name_idx), dex.get_type(t_idx).descriptor)] = fsig
    except Exception:
        pass
    return f_sigs


def dex_poly_methods(dex, index_or_desc):
    """Return ``frozenset((name, param_tuple, ret_desc), ...)`` of methods on
    ``index_or_desc`` (type_idx int or descriptor str) in ``dex`` whose
    ``@dalvik.annotation.Signature`` returns an unconstrained ``<T ...> T``."""
    from dadguard.decompiler import signature as sig_mod

    _, m_sigs = dex_signatures(dex, index_or_desc)
    return frozenset(
        key for key, msig in m_sigs.items() if sig_mod.returns_unconstrained_type_variable(msig)
    )


_HIDDEN_PLATFORM_OVERLOADS = {
    # @hide narrower-subtype overloads present in android-all.jar (hidden API)
    # but omitted from public android.jar / platform_api.bin. Without knowing
    # them, passing a String to ShortcutManager.disableShortcuts(List, CharSequence)
    # resolves to the hidden (List, String) overload under android-all.jar.
    'Landroid/content/pm/ShortcutManager;': (
        ('disableShortcuts', ('Ljava/util/List;', 'Ljava/lang/String;'), 'V', ''),
    ),
    'Landroid/graphics/Paint;': (
        ('getTextRunCursor', ('Ljava/lang/String;', 'I', 'I', 'Z', 'I', 'I'), 'I', ''),
    ),
    'Landroid/net/ipsec/ike/IkeSessionCallback;': (
        ('onError', ('Landroid/net/ipsec/ike/exceptions/IkeProtocolException;',), 'V', ''),
    ),
}


class Constructions:
    def __init__(self, dex, manager):
        """dex: the parsed DEX (tinydex); manager: a FindRefManager of it."""
        self.dex = dex
        self.buf = dex.buf
        self.superclass = {}  # type idx of a class of the DEX -> of its superclass
        self.flags = {}  # type idx of a class of the DEX -> its access flags
        self.interfaces = {}  # type idx -> the type idx of what it implements
        self.inits = {}  # method idx of a constructor -> (type idx, proto idx)
        self.own = {}  # type idx -> the proto idx of its constructors
        self.wanted = {}  # type idx -> {proto idx: type idx of the constructor run}
        # the same for an object of a class the DEX does not have, or one
        # whose way up to the constructor leaves it: (type idx of the
        # class, of the constructor's, proto idx). Another DEX of the app
        # has the class (siblings.py puts these together).
        self.abroad = set()
        # what the other DEX files of the app say of the classes of this
        # one: an object with `wanted(descriptor)`, or None
        self.app = None
        self._descriptors = {}
        from droidasc.asc_client import platform_api

        self.platform = platform_api.get()
        self._read_tables()
        try:
            self._scan(manager)
        except Exception:
            self.wanted = {}

    # -- what the DEX declares -------------------------------------------------

    def declares_instance_field(self, descriptor, name, field_type, *, caller=None):
        """Require direct declarations. For an external access both must be public."""
        try:
            cls = self.dex.get_class(descriptor)
            own = caller == descriptor
            if cls is None or not (own or _I(self.dex.buf, cls._class_def_off + 4)[0] & 1):
                return False
            return any(
                f.name == name and f.type.descriptor == field_type
                and not f.is_static and (own or (f.access_flags & 0x0f) == 1)
                for f in cls.fields
            )
        except (AttributeError, IndexError, KeyError, TypeError, ValueError, struct.error):
            return False

    def is_resource_closer(self, triple, caller):
        """Prove the direct close / close-and-suppress helper for a non-null resource.

        A static call on another class could also trigger class initialization.
        Keep it, and any delegation to a platform compatibility helper.
        """
        owner, name, signature = triple
        if caller != 'L' + owner + ';':
            return False
        dex = self.dex
        cls = dex.get_class(caller)
        if cls is None:
            return False
        for method in cls.methods:
            if method.name != name or not method.code_offset:
                continue
            proto = method.prototype
            params = [p.descriptor for p in proto.parameters_type]
            if (
                len(params) != 2 or params[1] != 'Ljava/lang/Throwable;'
                or params[0] not in ('Ljava/lang/AutoCloseable;', 'Ljava/io/Closeable;')
                or dex.get_type(proto.return_type_idx).descriptor != 'V'
                or signature.replace(' ', '') != '(' + ''.join(params) + ')V'
                or method.access_flags & (0x08 | 0x20 | 0x20000) != 0x08
            ):
                continue
            off = method.code_offset
            regs, args, _, tries, _, size = struct.unpack_from('<4HII', dex.buf, off)
            if (regs, args, tries, size) != (2, 2, 1, 15):
                return False
            code = struct.unpack_from('<15H', dex.buf, off + 16)
            close, add = code[3], code[12]
            if code != (
                0x0139, 6,              # if cause != null, go to the protected close
                0x1072, close, 0, 0x0928,
                0x1072, close, 0, 0x0528,
                0x000d,                 # move-exception v0
                0x206e, add, 0x01,      # cause.addSuppressed(v0)
                0x000e,
            ):
                return False
            # Only the second close is protected, by one catch-all at pc 10.
            table = off + 16 + 2 * (size + 1)
            if struct.unpack_from('<IHH3B', dex.buf, table) != (6, 3, 1, 1, 0, 10):
                return False

            def target(index, typ, member, arguments):
                m = dex.get_method(index)
                return (
                    dex.get_type(m.class_idx).descriptor == typ and m.name == member
                    and dex.get_type(m.prototype.return_type_idx).descriptor == 'V'
                    and [p.descriptor for p in m.prototype.parameters_type] == arguments
                )

            return target(close, params[0], 'close', []) and target(
                add, params[1], 'addSuppressed', [params[1]]
            )
        return False

    def is_throw_helper(self, triple):
        """Prove a direct static call has no normal continuation in this DEX."""
        owner, name, signature = triple
        dex = self.dex
        cls = dex.get_class('L' + owner + ';')
        if cls is None:
            return False
        for method in cls.methods:
            if method.name != name or not method.access_flags & 8 or not method.code_offset:
                continue
            proto = method.prototype
            if dex.get_type(proto.return_type_idx).descriptor != 'V':
                continue
            params = ''.join(p.descriptor for p in proto.parameters_type)
            if signature.replace(' ', '') != '(' + params + ')V':
                continue
            # new-instance vX, C / invoke-direct {vX, ...}, C.<init> / throw vX.
            # No branch and no local handler that might return instead.
            off = method.code_offset
            regs, _, _, tries, _, size = struct.unpack_from('<4HII', dex.buf, off)
            if tries or size != 6:
                return False
            new, cls_idx, op, target, args, end = struct.unpack_from('<6H', dex.buf, off + 16)
            reg = new >> 8
            if new & 255 != 0x22 or reg >= regs or end != (reg << 8 | 0x27):
                return False
            if op & 255 == 0x70:
                if not 1 <= op >> 12 <= 5 or args & 15 != reg:
                    return False
            elif op & 255 != 0x76 or not op >> 8 or args != reg:
                return False
            ctor = dex.get_method(target)
            return ctor.class_idx == cls_idx and ctor.name == '<init>'
        return False

    def enum_constant_names(self, owner):
        """DEX fields of directly stored enum constants mapped to Enum.name().

        Java requires a real enum constant in an annotation. A field alias
        with the same value isn't sufficient. Use the initializer's full
        proof, including slot order and absence of intervening observations.
        """
        cache = self.__dict__.setdefault('_enum_constant_names', {})
        if owner in cache:
            return cache[owner]
        # An annotation on the enum itself may refer back to this class.
        cache[owner] = {}
        try:
            dex = self.dex
            if dex.get_class(owner) is None and self.app is not None:
                dex = self.app.defining_dex(owner)
            cls = dex.get_class(owner) if dex is not None else None
            if (
                cls is None or not (_I(dex.buf, cls._class_def_off + 4)[0] & 0x4000)
                or not any(f.access_flags & 0x401f == 0x4019 and f.type.descriptor == owner
                           for f in cls.fields)
                or not any(f.access_flags & 8 and f.type.descriptor == '[' + owner
                           for f in cls.fields)
            ):
                return {}
            # _direct_enum_slots requires a two-instruction constructor
            # (invoke-direct and return-void, four code units) and an
            # aput-object for each declared constant plus at least one
            # fieldless slot. Counting aligned bytes gives an upper bound.
            if not any(m.name == '<init>' and len(m.bytecode) == 8 for m in cls.methods):
                return {}
            fields = {f.name for f in cls.fields if f.access_flags & 0x4000}
            if not any(m.name == '<clinit>' and m.bytecode[::2].count(0x4d) > len(fields)
                       for m in cls.methods):
                return {}
            from droidasc.asc_core.core.dex.dex_manager import DexManager
            from droidasc.asc_core.utils.decompiler import _decompile_class

            raw = DexManager(memoryview(dex.buf), debug=False).extract_and_rebuild(owner)
            parsed = _decompile_class(raw, owner, enum_initializer_only=True)
            if parsed is not None and parsed.enum_values is not None:
                cache[owner] = dict(parsed.enum_names)
        except Exception:
            # A missing or undecodable sibling is not evidence of a rename.
            pass
        return cache[owner]

    def has_custom_enum_method(self, owner, name):
        dex = self.dex
        if dex.get_class(owner) is None and self.app is not None:
            dex = self.app.defining_dex(owner)
        cls = dex.get_class(owner) if dex is not None else None
        if cls is None or not _I(dex.buf, cls._class_def_off + 4)[0] & 0x4000:
            return False
        for method in cls.methods:
            if method.name != name or not method.access_flags & 8 or not method.code_offset:
                continue
            proto = method.prototype
            params = [t.descriptor for t in proto.parameters_type]
            if name == 'values':
                if not params and dex.get_type(proto.return_type_idx).descriptor == '[' + owner:
                    return (
                        not _implicit_enum_values(dex, method)
                        or _shares_enum_values(dex, cls, method)
                    )
            elif name == 'valueOf' and params == ['Ljava/lang/String;']:
                if proto.return_type_idx == method.class_idx:
                    return not _implicit_enum_lookup(dex, method)
        return False

    def has_empty_finally_markers(self):
        try:
            dex = self.dex
            if dex.get_class(KOTLIN_MARKER) is None and self.app is not None:
                dex = self.app.defining_dex(KOTLIN_MARKER)
            return empty_finally_markers(dex)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError, struct.error):
            return False  # unavailable or malformed definitions cannot authorize removal

    def _read_tables(self):
        dex, buf = self.dex, self.buf
        offset, size = dex.header.classes
        for index in range(size):
            class_idx = _I(buf, offset + index * 32)[0]
            self.superclass[class_idx] = _I(buf, offset + index * 32 + 8)[0]
            self.flags[class_idx] = _I(buf, offset + index * 32 + 4)[0]
            listed = _I(buf, offset + index * 32 + 12)[0]
            if listed:
                self.interfaces[class_idx] = struct.unpack_from(
                    '<%dH' % _I(buf, listed)[0], buf, listed + 4
                )
        name = _init_name_index(dex)
        if name is None:
            return
        offset, size = dex.header.methods
        table = bytes(buf[offset : offset + size * 8])
        for index, (class_idx, proto_idx, name_idx) in enumerate(
            struct.iter_unpack('<HHI', table)
        ):
            if name_idx == name:
                self.inits[index] = (class_idx, proto_idx)
                if class_idx in self.superclass:
                    self.own.setdefault(class_idx, set()).add(proto_idx)

    def _descriptor(self, proto_idx):
        found = self._descriptors.get(proto_idx)
        if found is None:
            prototype = self.dex.get_prototype(proto_idx)
            # (with a space between the parameters, as the decompiler has them)
            found = '(%s)V' % ' '.join(
                parameter.descriptor for parameter in prototype.parameters_type
            )
            self._descriptors[proto_idx] = found
        return found

    # -- the code --------------------------------------------------------------

    def _scan(self, manager):
        if not self.inits or not self.superclass:
            return
        scanner = manager._get_code_scanner()
        locator = manager.insn_locator

        def hits(opcodes, indexes):
            offsets, marks = [], []
            scanner._scan_code_item_dense(opcodes, indexes, True, offsets, marks)
            return zip(locator.locate(offsets), marks)

        made, called = {}, {}
        # (objects of the classes of the DEX, and of those another DEX of
        # the app may have)
        news = set(self.superclass)
        for index in range(self.dex.header.types[1]):
            if index not in news:
                descriptor = self.dex.get_type(index).descriptor
                if descriptor[:1] == 'L' and not _platform(descriptor):
                    news.add(index)
        for method, index in hits(b'\x22', news):
            if method is not None:
                key = method if isinstance(method, int) else method[0]
                made.setdefault(key, []).append(index)
        for method, index in hits(b'\x70\x76', set(self.inits)):
            if method is not None:
                # (the same code can belong to several methods: R8 shares it)
                for one in [method] if isinstance(method, int) else method:
                    called.setdefault(one, []).append(index)
        suspects = set()
        for method, types in made.items():
            owners = [self.inits[index][0] for index in called.get(method, ())]
            if any(types.count(one) > owners.count(one) for one in set(types)):
                suspects.add(method)
        for method, indexes in called.items():
            mine = self.inits.get(method)
            if mine is None or mine[0] not in self.superclass:
                continue
            direct = (mine[0], self.superclass[mine[0]])
            if any(self.inits[index][0] not in direct for index in indexes):
                suspects.add(method)
        bounds = locator.method_bounds
        for method in suspects:
            start = bounds.get(method)
            if start is not None:
                self._read(method, start)

    def _read(self, method, start):
        """One method, instruction by instruction: which constructor is run
        on each new object, and (in a constructor) on `this`."""
        from droidasc.asc_core.models.dvm_opcode import opcodes

        buf = self.buf
        registers, ins = _H(buf, start - 16)[0], _H(buf, start - 14)[0]
        end = start + _I(buf, start - 4)[0] * 2
        mine = self.inits.get(method)
        this = registers - ins if mine is not None and mine[0] in self.superclass else None
        fresh, copies = {}, {}
        position = start
        while position < end:
            opcode = buf[position]
            if opcode == 0x00 and buf[position + 1] in (1, 2, 3):
                # the tables of a switch or an array: not instructions
                kind, count = buf[position + 1], _H(buf, position + 2)[0]
                if kind == 1:
                    units = count * 2 + 4
                elif kind == 2:
                    units = count * 4 + 2
                else:  # (count is the width of an element here)
                    units = (_I(buf, position + 4)[0] * count + 1) // 2 + 4
                position += units * 2
                continue
            known = opcodes.get(opcode)
            if known is None:
                return
            if opcode == 0x22:  # new-instance vAA, type@BBBB
                register = buf[position + 1]
                fresh[register] = _H(buf, position + 2)[0]
                copies.pop(register, None)
            elif opcode == 0x07:  # move-object vA, vB
                target, source = buf[position + 1] & 0xF, buf[position + 1] >> 4
                copies[target] = copies.get(source, source)
            elif opcode == 0x08:  # move-object/from16 vAA, vBBBB
                source = _H(buf, position + 2)[0]
                copies[buf[position + 1]] = copies.get(source, source)
            elif opcode == 0x09:  # move-object/16 vAAAA, vBBBB
                source = _H(buf, position + 4)[0]
                copies[_H(buf, position + 2)[0]] = copies.get(source, source)
            elif opcode in (0x70, 0x76):
                target = self.inits.get(_H(buf, position + 2)[0])
                if target is not None:
                    if opcode == 0x70:
                        register = buf[position + 4] & 0xF
                    else:
                        register = _H(buf, position + 4)[0]
                    register = copies.get(register, register)
                    if register in fresh:
                        self._want(fresh.pop(register), *target)
                    elif register == this and target[0] != mine[0]:
                        self._want(self.superclass[mine[0]], *target)
            position += known.oplen * 2

    def _want(self, made, owner, proto_idx):
        """An object of class `made` is constructed by `owner`'s constructor:
        `made` and every class between the two needs one like it."""
        seen = 0
        while made != owner and made in self.superclass and seen < 64:
            self.wanted.setdefault(made, {}).setdefault(proto_idx, owner)
            made = self.superclass[made]
            seen += 1
        if made != owner and made != 0xFFFFFFFF and seen < 64:
            # (the rest of the way is in another DEX)
            self.abroad.add((made, owner, proto_idx))

    def wanted_abroad(self):
        """[(class, class whose constructor is run on its objects, that
        constructor's descriptor)] for the classes this DEX does not
        have, by descriptor."""
        name = lambda index: self.dex.get_type(index).descriptor
        return [
            (name(made), name(owner), self._descriptor(proto))
            for made, owner, proto in self.abroad
        ]

    def superclasses(self):
        """{class of the DEX: its superclass}, by descriptor."""
        name = lambda index: self.dex.get_type(index).descriptor
        return {
            name(index): name(above)
            for index, above in self.superclass.items()
            if above != 0xFFFFFFFF
        }

    # -- what the decompiler asks ----------------------------------------------

    def _type_index(self, descriptor):
        found = getattr(self, '_indexes', None)
        if found is None:
            found = self._indexes = {
                self.dex.get_type(index).descriptor: index for index in self.superclass
            }
        return found.get(descriptor)

    def above(self, descriptor):
        """
        The descriptors of what a class extends and implements: from the
        DEX for a class it defines, from the platform (platform_api.py)
        for one of that. None where neither knows the class: one of
        another DEX of the application, or of a newer platform.
        """
        cache = self.__dict__.setdefault('_above', {})
        if descriptor not in cache:
            index = self._type_index(descriptor)
            if index is not None:
                found = [
                    self.dex.get_type(one).descriptor
                    for one in (self.superclass[index],) + tuple(
                        self.interfaces.get(index, ())
                    )
                    if one != 0xFFFFFFFF
                ]
            else:
                known = self.platform.cls(descriptor)
                found = None
                if known is not None:
                    found = ([known[1]] if known[1] else []) + list(known[2])
                elif self.app is not None:
                    # (a class of another DEX of the app)
                    known = self.app.cls(descriptor)
                    if known is not None:
                        found = ([known[0]] if known[0] else []) + list(known[1])
            cache[descriptor] = found
        return cache[descriptor]

    def is_a(self, descriptor, wanted):
        """
        Whether an object of the one class is one of the other: True, False,
        or None where that is not known (a class neither the DEX nor the
        platform file has is in the way).
        """
        if descriptor == wanted or (wanted == OBJECT and descriptor[:1] in 'L['):
            return True
        if descriptor[:1] == '[' or wanted[:1] == '[':
            d, w = descriptor, wanted
            while d[:1] == '[' and w[:1] == '[':
                d, w = d[1:], w[1:]
            if d == w or (w == OBJECT and d[:1] in 'L['):
                return True
            if d[:1] == '[':
                return w in ('Ljava/lang/Cloneable;', 'Ljava/io/Serializable;')
            if w[:1] == '[' or d[:1] != 'L' or w[:1] != 'L':
                return False
            descriptor, wanted = d, w
        cache = self.__dict__.setdefault('_related', {})
        key = (descriptor, wanted)
        if key not in cache:
            cache[key] = self._reaches(descriptor, wanted)
        return cache[key]

    def common_type(self, descriptors):
        """Unique most-specific common reference supertype of `descriptors`,
        or OBJECT when none or multiple incomparable supertypes exist."""
        unique = list(
            dict.fromkeys(
                d for d in descriptors if isinstance(d, str) and d[:1] in 'L['
            )
        )
        if not unique:
            return OBJECT
        if len(unique) == 1:
            return unique[0]
        if OBJECT in unique or any(d[:1] == '[' for d in unique):
            if all(d[:1] == '[' and d[1:2] in 'L[' for d in unique):
                sub = self.common_type([d[1:] for d in unique])
                return ('[' + sub) if sub[:1] in 'L[' else OBJECT
            return OBJECT
        ancestors = []
        seen, queue = set(), [unique[0]]
        while queue:
            cur = queue.pop(0)
            if cur in seen or cur == OBJECT:
                continue
            seen.add(cur)
            ancestors.append(cur)
            for sup in self.above(cur) or ():
                if sup not in seen and sup != OBJECT:
                    queue.append(sup)
        common = [
            cand
            for cand in ancestors
            if all(self.is_a(other, cand) is True for other in unique[1:])
        ]
        if not common:
            return OBJECT
        minimal = [
            cand
            for cand in common
            if not any(
                other != cand and self.is_a(other, cand) is True
                for other in common
            )
        ]
        _MIXINS = (
            'Ljava/io/Serializable;',
            'Ljava/lang/Cloneable;',
            'Ljava/util/RandomAccess;',
            'Ljava/lang/Comparable;',
        )
        non_mixins = [
            cand for cand in minimal if cand not in _MIXINS or cand in unique
        ]
        return non_mixins[0] if len(non_mixins) == 1 else OBJECT

    def _reaches(self, start, goal):
        unknown, beyond, seen, queue = False, False, set(), [start]
        while queue:
            name = queue.pop()
            if name == goal:
                return True
            if name in seen or name == OBJECT:
                continue
            seen.add(name)
            found = self.above(name)
            if found is None:
                unknown = True
                # (a class of another DEX of the application can be
                # anything, one of this DEX as well)
                beyond = beyond or not _platform(name)
                continue
            queue.extend(found)
        # (no class of the platform is one of a class of the DEX)
        if unknown and (beyond or self._type_index(goal) is None):
            return None
        return False

    def defines(self, descriptor):
        """Whether the class is one of this DEX."""
        return self._type_index(descriptor) is not None

    def is_final(self, descriptor):
        index = self._type_index(descriptor)
        if index is not None:
            return bool(self.flags[index] & 0x10)
        known = self.platform.cls(descriptor)
        if known is None and self.app is not None:
            known = self.app.cls(descriptor)
            return known is not None and bool(known[2] & 0x10)
        return known is not None and 'f' in known[0]

    def nonstatic_inner(self, descriptor):
        """`(outer_descriptor, simple_name)` when `descriptor` is a non-static
        member class of the platform (whose source constructor takes an
        enclosing `outer.new Inner(...)` receiver rather than an explicit
        `Outer` first parameter), else `None`."""
        if not isinstance(descriptor, str) or descriptor[:1] != 'L' or '$' not in descriptor:
            return None
        known = self.platform.cls(descriptor)
        if known is None or 'm' not in known[0]:
            return None
        cut = descriptor.rfind('$')
        if cut <= 1 or cut + 1 >= len(descriptor) - 1:
            return None
        return 'L%s;' % descriptor[1:cut], descriptor[cut + 1 : -1]

    def is_interface(self, descriptor):
        """True or False for a class of the DEX or of the platform, None
        for one that is not known."""
        index = self._type_index(descriptor)
        if index is not None:
            return bool(self.flags[index] & 0x200)
        known = self.platform.cls(descriptor)
        if known is None and self.app is not None:
            known = self.app.cls(descriptor)
            return None if known is None else bool(known[2] & 0x200)
        return None if known is None else 'i' in known[0]

    def _methods_of(self, index):
        table = self.__dict__.get('_methods')
        if table is None:
            table = self._methods = {}
            offset, size = self.dex.header.methods
            for class_idx, proto_idx, name_idx in struct.iter_unpack(
                '<HHI', bytes(self.buf[offset : offset + size * 8])
            ):
                table.setdefault(class_idx, []).append((name_idx, proto_idx))
        return table.get(index, ())

    def declares_field_name(self, descriptor, name):
        """Whether `descriptor` directly declares any field (static or instance)
        named `name` in the current DEX or a sibling DEX."""
        cache = self.__dict__.setdefault('_decl_field_names', {})
        names = cache.get(descriptor)
        if names is None:
            cls = self.dex.get_class(descriptor) if self._type_index(descriptor) is not None else None
            if cls is not None:
                names = frozenset(f.name for f in cls.fields)
            elif self.app is not None:
                names = frozenset(self.app.field_names(descriptor))
            else:
                names = frozenset()
            cache[descriptor] = names
        return name in names

    def declared_fields(self, descriptor):
        """Tuple of `(name, type_descriptor)` pairs declared directly on `descriptor`
        in the current DEX or a sibling DEX."""
        cache = self.__dict__.setdefault('_decl_field_pairs', {})
        found = cache.get(descriptor)
        if found is None:
            cls = self.dex.get_class(descriptor) if self._type_index(descriptor) is not None else None
            if cls is not None:
                found = tuple((f.name, f.type.descriptor) for f in cls.fields)
            elif self.app is not None:
                found = self.app.declared_fields(descriptor)
            else:
                found = ()
            cache[descriptor] = found
        return found

    def field_overload_name(self, owner, name, ftype):
        """Disambiguated Java field name for `(owner, name, ftype)` when the
        declaring class defines multiple fields colliding on the same Java name,
        else None."""
        from dadguard.decompiler import util

        if not owner or not name or not ftype:
            return None
        ov_cache = self.__dict__.setdefault('_field_ov_cache', {})
        rgen = util._roots_gen
        q = [owner]
        seen = set()
        while q and len(seen) < 64:
            cur = q.pop(0)
            if not cur or cur in seen or cur == 'Ljava/lang/Object;':
                continue
            seen.add(cur)
            fields = self.declared_fields(cur)
            if fields:
                for fn, fd in fields:
                    if fn == name and fd == ftype:
                        cached = ov_cache.get(cur)
                        if cached is None or cached[0] != rgen:
                            ov = util.build_field_overload_map(fields, cur)
                            ov_cache[cur] = (rgen, ov)
                        else:
                            ov = cached[1]
                        return ov.get((name, ftype))
            above = self.above(cur)
            if above:
                q.extend(above)
        return None

    def field_names(self, descriptor):
        """The names of the fields the DEX knows of a class: those it
        declares, for a class of the DEX (or of another DEX of the app,
        where `self.app` knows it). Empty for a class not known."""
        table = self.__dict__.get('_fields')
        if table is None:
            table = self._fields = {}
            offset, size = self.dex.header.fields
            for class_idx, _, name_idx in struct.iter_unpack(
                '<HHI', bytes(self.buf[offset : offset + size * 8])
            ):
                table.setdefault(class_idx, set()).add(name_idx)
            self._field_names = {}
        index = self._type_index(descriptor)
        if index is None:
            return self.app.field_names(descriptor) if self.app is not None else ()
        found = self._field_names.get(index)
        if found is None:
            found = self._field_names[index] = tuple(
                self.dex.get_string(name) for name in table.get(index, ())
            )
        return found

    def all_field_names(self, descriptor):
        """Declared and inherited field names of `descriptor` across its
        superclass and interface hierarchy."""
        cache = self.__dict__.setdefault('_all_field_names', {})
        found = cache.get(descriptor)
        if found is None:
            names = set()
            seen = set()
            todo = [descriptor]
            while todo and len(seen) < 64:
                cur = todo.pop()
                if not cur or cur in seen or cur == 'Ljava/lang/Object;':
                    continue
                seen.add(cur)
                names.update(self.field_names(cur))
                todo.extend(self.above(cur) or ())
            found = cache[descriptor] = tuple(names)
        return found

    def field_owner(self, start, name, kind=None, shown=None):
        """
        The class a field is found in, looking as Java and the VM do: in
        the class, then in what it extends, and so on. kind: the type the
        field has to have (the VM goes by name and type, Java by name
        alone: R8 puts classes together and leaves a class with a field
        called like one of a class above it). shown(class, name, type):
        what a field is called where that is not its name in the DEX (a
        mapping file's); `name` is then what the field looked for is
        called. None if there is none, or the way up leaves the DEX
        before one is found.
        """
        table = self.__dict__.setdefault('_declared', {})
        current, steps = start, 0
        while current is not None and steps < 64:
            index = self._type_index(current)
            if index is None:
                return None
            fields = table.get(index)
            if fields is None:
                fields = table[index] = [
                    (field.name, field.type.descriptor)
                    for field in self.dex.get_class(current).fields
                    if not getattr(field, 'is_static', False)
                ]
            for called, has in fields:
                if kind is not None and has != kind:
                    continue
                if (shown(current, called, has) if shown else called) == name:
                    return current
            above = self.superclass[index]
            current = None if above == 0xFFFFFFFF else self.dex.get_type(above).descriptor
            steps += 1
        return None

    def outline(self, descriptor):
        """
        (superclass, interfaces, [(method name, descriptor, access flags)])
        of a class of the DEX as its tables have it, None for any other.
        (The descriptor with a space between the parameters, as the
        decompiler has them.)
        """
        index = self._type_index(descriptor)
        if index is None:
            # (a class of another DEX of the app, where that is known)
            return self.app.outline(descriptor) if self.app is not None else None
        name = lambda one: (
            None if one == 0xFFFFFFFF else self.dex.get_type(one).descriptor
        )
        return (
            name(self.superclass[index]),
            tuple(name(one) for one in self.interfaces.get(index, ())),
            methods_of(self.dex, descriptor),
        )

    def _signatures(self, index):
        """[(name, parameter descriptors, return descriptor)] of the
        methods of a class; read once (a class of static helpers has
        thousands, and is asked about at every call of one)."""
        cache = self.__dict__.setdefault('_signed', {})
        found = cache.get(index)
        if found is None:
            found = cache[index] = []
            for name_idx, proto_idx in self._methods_of(index):
                prototype = self.dex.get_prototype(proto_idx)
                found.append((
                    self.dex.get_string(name_idx),
                    tuple(one.descriptor for one in prototype.parameters_type),
                    self.dex.get_type(prototype.return_type_idx).descriptor,
                ))
        return found

    def _abroad(self, descriptor):
        """[(name, parameter descriptors, return descriptor)] of the
        methods of a class another DEX of the app has, None if nothing
        knows the class."""
        if self.app is None:
            return None
        cache = self.__dict__.setdefault('_signed_abroad', {})
        if descriptor not in cache:
            found = None
            try:
                known = self.app.outline(descriptor)
            except Exception:
                known = None
            if known is not None:
                found = []
                for name, signature, _ in known[2]:
                    taken, _, returned = signature.rpartition(')')
                    found.append((name, tuple(taken[1:].split()), returned))
            cache[descriptor] = found
        return cache[descriptor]

    def twins(self, owner, name, parameters):
        """Whether the class has two methods of the name with these
        parameters, which then differ in what they return."""
        index = self._type_index(owner)
        if index is None:
            return False
        found = self.__dict__.setdefault('_twins', {}).get(index)
        if found is None:
            seen, found = set(), set()
            for name_idx, proto_idx in self._methods_of(index):
                one = (name_idx, tuple(
                    kind.descriptor
                    for kind in self.dex.get_prototype(proto_idx).parameters_type
                ))
                if one in seen:
                    found.add((self.dex.get_string(one[0]), one[1]))
                seen.add(one)
            self._twins[index] = found
        return (name, tuple(parameters)) in found

    _takes_actuals = True

    def _other_applicable(self, other, parameters, position, actuals):
        if actuals is None or len(actuals) != len(other):
            return True
        widens = {
            'B': 'SIJFD', 'S': 'IJFD', 'C': 'IJFD',
            'I': 'JFD', 'J': 'FD', 'F': 'D',
        }
        unbox = (
            'Ljava/lang/Boolean;', 'Ljava/lang/Byte;', 'Ljava/lang/Short;',
            'Ljava/lang/Character;', 'Ljava/lang/Integer;', 'Ljava/lang/Long;',
            'Ljava/lang/Float;', 'Ljava/lang/Double;',
        )
        for k, (ak, qk, pk) in enumerate(zip(actuals, other, parameters)):
            if k == position or qk == pk or ak is None:
                continue
            if ak == 'null':
                if qk[0] not in 'L[':
                    return False
            elif qk[0] in 'L[':
                if ak[0] in 'L[':
                    if ak != qk and self.is_a(ak, qk) is False:
                        return False
                elif (
                    qk[0] == '['
                    or self.defines(qk)
                    or (self.app is not None and self.app.cls(qk) is not None)
                ):
                    return False
            else:
                if ak[0] in 'L[':
                    if ak not in unbox:
                        return False
                elif ak != qk and qk not in widens.get(ak, ''):
                    return False
        return True

    def overloaded(
        self, owner, name, parameters, position,
        shown=None, sure=False, actual=None, actuals=None,
    ):
        """
        Whether an argument at `position` could be meant for another
        method: one of the same name and as many parameters, with another
        class there. The methods of the class and of everything above it,
        as the DEX and the platform file have them.
        parameters: the descriptors of the parameters of the method called.
        shown(class, name, descriptor): what a method is written as, where
        that is not its name (two methods an obfuscator told apart by name
        are one name again once they have their own back); `name` is then
        the name the method called is written as.
        sure: False for what is not known (a class neither has), which is
        otherwise taken for a yes.
        actual: the class of the argument where it is not `null`. Then
        only a method Java would call instead counts: one whose parameter
        the argument is as well, and that is the narrower of the two
        (`append(String)` for a String handed to `append(Object)`).
        """
        unknown, seen, queue = False, set(), [owner]
        while queue and len(seen) < 256:
            current = queue.pop()
            if current in seen:
                continue
            seen.add(current)
            index = self._type_index(current)
            own = index is not None
            raw_has_init = False
            if own:
                listed = self._signatures(index)
                raw_has_init = any(entry[0] == '<init>' for entry in listed)
                if name == '<init>':
                    synth = self.missing(current)
                    if synth:
                        from droidasc.asc_client.platform_api import parameters as _params

                        listed = list(listed) + [
                            (
                                '<init>',
                                _params(desc.replace(' ', '')[: desc.replace(' ', '').index(')') + 1]),
                                'V',
                            )
                            for desc, _ in synth
                        ]
            else:
                listed = self.platform.methods(current)
                if listed is not None and current in _HIDDEN_PLATFORM_OVERLOADS:
                    listed = list(listed) + list(_HIDDEN_PLATFORM_OVERLOADS[current])
                if listed is None:
                    # (a class of another DEX of the app: a call there
                    # that Java reads as of another method is not seen
                    # by anything, it compiles)
                    listed = self._abroad(current)
                    own = listed is not None
                    if own:
                        raw_has_init = any(entry[0] == '<init>' for entry in listed)
                    if own and name == '<init>' and self.app is not None:
                        synth = self.app.wanted(current)
                        if synth:
                            from droidasc.asc_client.platform_api import parameters as _params

                            have = {entry[1] for entry in listed if entry[0] == '<init>'}
                            extra = []
                            for desc in synth:
                                clean = desc.replace(' ', '')
                                ps = _params(clean[: clean.index(')') + 1])
                                if ps not in have:
                                    have.add(ps)
                                    extra.append(('<init>', ps, 'V'))
                            if extra:
                                listed = list(listed) + extra
                if listed is None:
                    unknown = unknown or current != OBJECT
                    continue
            if not own and any(
                entry[0] == name
                and tuple(entry[1]) == tuple(parameters)
                and 'b' in entry[3]
                for entry in listed
            ):
                # The class of the platform has the method called as a
                # bridge: `compareTo(Object)` of a Long, beside the
                # `compareTo(Long)` it is the bridge of. That one is no
                # other method, it is this one as the class declares it,
                # and what Java has to find.
                continue
            for entry in listed:
                called, other, returned = entry[0], entry[1], entry[2]
                if not own and 'b' in entry[3]:
                    continue  # (a bridge: nothing a call can mean)
                if shown is not None and name != '<init>' and own:
                    called = shown(current, called, '(%s)%s' % (''.join(other), returned))
                if called != name:
                    continue
                if len(other) != len(parameters) or other[position] == parameters[position]:
                    continue
                if not self._other_applicable(other, parameters, position, actuals):
                    continue
                if parameters[position][0] not in 'L[':
                    widens = {'B': 'SIJFD', 'S': 'IJFD', 'C': 'IJFD'}
                    if (
                        actual is not None
                        and (
                            other[position] == actual
                            or other[position] in widens.get(actual, '')
                        )
                        and parameters[position] in widens.get(other[position], '')
                    ):
                        return True
                    continue
                if other[position][0] not in 'L[':
                    continue
                if actual is None or (
                    self.is_a(actual, other[position]) is True
                    and (
                        self.is_a(other[position], parameters[position]) is True
                        or self.is_a(parameters[position], other[position]) is False
                    )
                ):
                    return True
            if name != '<init>':
                queue.extend(self.above(current) or ())
            elif own and not raw_has_init:
                sup = (self.above(current) or (None,))[0]
                if sup and sup != OBJECT:
                    queue.append(sup)
        return unknown and not sure and parameters[position] != OBJECT

    def _dex_poly_methods(self, index):
        cache = self.__dict__.setdefault('_poly_dex', {})
        if index not in cache:
            cache[index] = dex_poly_methods(self.dex, index)
        return cache[index]

    def is_poly_return(self, owner, name, descriptor):
        """Whether `(owner, name, descriptor)` resolves to a generic method
        returning an unconstrained method-level type variable `<T ...> T`."""
        from droidasc.asc_client.platform_api import parameters

        if not isinstance(owner, str) or owner[:1] != 'L' or name == '<init>':
            return False
        descriptor = descriptor.replace(' ', '')
        key = (owner, name, descriptor)
        cache = self.__dict__.setdefault('_poly_return', {})
        if key in cache:
            return cache[key]
        params = parameters(descriptor[: descriptor.index(')') + 1])
        ret = descriptor[descriptor.index(')') + 1 :]
        if ret[:1] != 'L':
            cache[key] = False
            return False
        seen, queue, result = set(), [owner], False
        while queue and len(seen) < 128:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            index = self._type_index(current)
            if index is not None:
                if any(
                    m_name == name and m_params == params and m_ret == ret
                    for m_name, m_params, m_ret in self._signatures(index)
                ):
                    result = (name, params, ret) in self._dex_poly_methods(index)
                    break
            else:
                listed = self.platform.methods(current)
                if listed is not None:
                    non_bridge = [
                        entry
                        for entry in listed
                        if entry[0] == name and tuple(entry[1]) == params and 'b' not in entry[3]
                    ]
                    if non_bridge:
                        result = any('g' in entry[3] for entry in non_bridge)
                        break
                elif self.app is not None:
                    abroad = self._abroad(current)
                    if abroad is not None and any(
                        m_name == name and m_params == params and m_ret == ret
                        for m_name, m_params, m_ret in abroad
                    ):
                        if hasattr(self.app, 'poly_methods'):
                            result = (name, params, ret) in self.app.poly_methods(current)
                        break
            queue.extend(self.above(current) or ())
        cache[key] = result
        return result

    def missing(self, descriptor):
        """
        [(constructor descriptor, class whose constructor is run)]: the
        constructors objects of the class are made with and the class does
        not have.
        """
        index = self._type_index(descriptor)
        own = self.own.get(index, ())
        found = {
            self._descriptor(proto): self.dex.get_type(owner).descriptor
            for proto, owner in self.wanted.get(index, {}).items()
            if proto not in own
        }
        if self.app is not None and index is not None:
            # (objects of it made in the other DEX files of the app)
            has = {self._descriptor(proto) for proto in own}
            for constructor, owner in self.app.wanted(descriptor).items():
                if constructor not in has:
                    found.setdefault(constructor, owner)
        return sorted(found.items())

    def has_constructor(self, descriptor, constructor):
        """Whether the class is in the DEX and has this constructor. (Where
        an object of it is made by the same constructor of a class above,
        its own is passed over, and Java cannot say that.)"""
        index = self._type_index(descriptor)
        return any(
            self._descriptor(proto).replace(' ', '') == constructor.replace(' ', '')
            for proto in self.own.get(index, ())
        )

    def has_clinit(self, descriptor):
        """Whether instantiating `descriptor` can trigger an app `<clinit>`."""
        cur = descriptor
        seen = set()
        while cur and cur not in seen and not _platform(cur):
            seen.add(cur)
            index = self._type_index(cur)
            if index is not None:
                if any(m_name == '<clinit>' for m_name, _, _ in self._signatures(index)):
                    return True
                out = self.outline(cur)
                cur = out[0] if out else None
            elif self.app is not None and self.app.outline(cur):
                return True
            else:
                break
        return False

    def has_empty_super_init(self, descriptor):
        """Whether the entire zero-arg superclass `<init>()V` chain of
        `descriptor` up to `Ljava/lang/Object;` is side-effect-free."""
        from droidasc.asc_core.models.dvm_opcode import opcodes

        out = self.outline(descriptor)
        cur = out[0] if out else None
        seen = set()
        while cur and cur != OBJECT:
            if cur in seen:
                return False
            seen.add(cur)
            cdef = self.dex.get_class(cur)
            if cdef is None:
                return False
            ctors = [m for m in cdef.methods if m.name == '<init>']
            if not ctors:
                nxt_out = self.outline(cur)
                cur = nxt_out[0] if nxt_out else None
                continue
            zero_ctor = None
            for m in ctors:
                if not self.dex.get_prototype(m.proto_idx).parameters_type:
                    zero_ctor = m
                    break
            if zero_ctor is None or not zero_ctor._code_off:
                return False
            off = zero_ctor._code_off
            buf = self.buf
            registers, ins = _H(buf, off)[0], _H(buf, off + 2)[0]
            this_reg = registers - ins
            pos = off + 16
            end = pos + _I(buf, off + 12)[0] * 2
            copies = {this_reg: this_reg}
            delegated = None
            while pos < end:
                op = buf[pos]
                if op == 0x00 and buf[pos + 1] == 0:
                    pos += 2
                    continue
                if op == 0x07:
                    dst, src = buf[pos + 1] & 0xF, buf[pos + 1] >> 4
                    if src not in copies:
                        return False
                    copies[dst] = this_reg
                    pos += 2
                    continue
                if op == 0x08:
                    dst, src = buf[pos + 1], _H(buf, pos + 2)[0]
                    if src not in copies:
                        return False
                    copies[dst] = this_reg
                    pos += 4
                    continue
                if op == 0x09:
                    dst, src = _H(buf, pos + 2)[0], _H(buf, pos + 4)[0]
                    if src not in copies:
                        return False
                    copies[dst] = this_reg
                    pos += 6
                    continue
                if op in (0x70, 0x76):
                    if delegated is not None:
                        return False
                    arg_cnt = (buf[pos + 1] >> 4) if op == 0x70 else buf[pos + 1]
                    recv = (buf[pos + 4] & 0xF) if op == 0x70 else _H(buf, pos + 4)[0]
                    if arg_cnt != 1 or recv not in copies:
                        return False
                    dm = self.dex.get_method(_H(buf, pos + 2)[0])
                    if (
                        dm.name != '<init>'
                        or self.dex.get_prototype(dm.proto_idx).parameters_type
                        or self.is_a(cur, dm.cls.fullname) is not True
                        or dm.cls.fullname == cur
                    ):
                        return False
                    delegated = dm.cls.fullname
                    pos += 6
                    continue
                if op == 0x0E:
                    pos += 2
                    continue
                return False
            if delegated is None:
                return False
            cur = delegated
        return cur == OBJECT

    def _app_throws(self, owner, name, descriptor):
        # Match DvClass.process_method: the source declaration includes
        # @Throws even when whole-app inference refused an exception.
        from dadguard.decompiler import util

        cache = self.__dict__.setdefault('_throws_annotations', {})
        if owner not in cache:
            try:
                dex = self.dex if self._type_index(owner) is not None else self.app.defining_dex(owner)
                cache[owner] = _dex_throws(dex, owner)
            except Exception:
                # Missing sibling data or malformed optional metadata.
                cache[owner] = {}
        explicit = cache[owner].get((name, descriptor), ())
        inferred = util.thrown(owner, name, descriptor)
        return explicit + tuple(t for t in inferred if t not in explicit)

    def declared_throws(self, owner, name, descriptor):
        """The checked exception descriptors javac sees declared on the
        method `(owner, name, descriptor)` resolves to; `('Ljava/lang/Throwable;',)`
        when the hierarchy reaches an unknown class."""
        from droidasc.asc_client.platform_api import parameters

        descriptor = descriptor.replace(' ', '')
        if owner and owner[0] == '[':
            if name == 'clone' and descriptor == '()Ljava/lang/Object;':
                return ()
            return self.declared_throws(OBJECT, name, descriptor)
        key = (owner, name, descriptor)
        cache = self.__dict__.setdefault('_declared_throws', {})
        if key in cache:
            return cache[key]
        params = parameters(descriptor[: descriptor.index(')') + 1])
        ret = descriptor[descriptor.index(')') + 1 :]
        unknown, seen, queue, result = False, set(), [owner], None
        while queue and len(seen) < 256:
            current = queue.pop(0)
            if current in seen:
                continue
            seen.add(current)
            index = self._type_index(current)
            if index is not None:
                if any(
                    m_name == name and m_params == params and (name == '<init>' or m_ret == ret)
                    for m_name, m_params, m_ret in self._signatures(index)
                ):
                    result = self._app_throws(current, name, descriptor)
                    break
            else:
                listed = self.platform.methods(current)
                if listed is not None:
                    matched = [
                        entry for entry in listed
                        if entry[0] == name and tuple(entry[1]) == params
                    ]
                    if matched:
                        if any('b' not in entry[3] for entry in matched):
                            result = tuple(
                                (self.platform.thrown(current) or {}).get((name, params), ())
                            )
                            break
                else:
                    abroad = self._abroad(current)
                    if abroad is not None:
                        if any(
                            m_name == name and m_params == params and (name == '<init>' or m_ret == ret)
                            for m_name, m_params, m_ret in abroad
                        ):
                            result = self._app_throws(current, name, descriptor)
                            break
                    else:
                        unknown = unknown or current != OBJECT
                        continue
            queue.extend(self.above(current) or ())
        if result is None:
            result = ('Ljava/lang/Throwable;',) if unknown else ()
        cache[key] = result
        return result

    def _declared_instance_methods(self, descriptor):
        """[(name, param_tuple, ret_desc, is_bridge)] of non-static methods declared on `descriptor`."""
        cache = self.__dict__.setdefault('_inst_methods', {})
        if descriptor in cache:
            return cache[descriptor]
        from droidasc.asc_client.platform_api import parameters as parse_params

        found = None
        index = self._type_index(descriptor)
        if index is not None:
            cls_obj = self.dex.get_class(descriptor)
            found = []
            if cls_obj is not None:
                for m in cls_obj.methods:
                    if m.access_flags & 0x0008:
                        continue
                    pr = self.dex.get_prototype(m.proto_idx)
                    ps = tuple(one.descriptor for one in pr.parameters_type)
                    rs = self.dex.get_type(pr.return_type_idx).descriptor
                    found.append((m.name, ps, rs, bool(m.access_flags & 0x0040)))
        else:
            plat_m = self.platform.methods(descriptor)
            if plat_m is not None:
                found = [
                    (mn, tuple(mp), mr, 'b' in mf)
                    for mn, mp, mr, mf in plat_m
                    if 's' not in mf
                ]
            elif self.app is not None:
                try:
                    out = self.app.outline(descriptor)
                except Exception:
                    out = None
                if out is not None:
                    found = []
                    for mn, msig, mfl in out[2]:
                        if mfl & 0x0008:
                            continue
                        clean = msig.replace(' ', '')
                        found.append(
                            (
                                mn,
                                parse_params(clean),
                                clean[clean.index(')') + 1 :],
                                bool(mfl & 0x0040),
                            )
                        )
        cache[descriptor] = found
        return found

    def apk_signatures(self, descriptor):
        """Return ``(class_sig_or_None, {(m_name, param_tuple, ret_desc): method_sig})``
        for an APK-defined class ``descriptor`` (same DEX or sibling DEX), or ``None``."""
        cache = self.__dict__.setdefault('_apk_sigs', {})
        if descriptor in cache:
            return cache[descriptor]
        found = None
        index = self._type_index(descriptor)
        if index is not None:
            found = dex_signatures(self.dex, index)
        elif self.platform.cls(descriptor) is None and self.app is not None and hasattr(self.app, 'signatures'):
            if self.app.cls(descriptor) is not None:
                found = self.app.signatures(descriptor)
        cache[descriptor] = found
        return found

    def field_signatures(self, descriptor):
        """Return ``{(f_name, f_desc): field_sig}`` for APK class ``descriptor``."""
        if not descriptor or not descriptor.startswith('L'):
            return {}
        cache = self.__dict__.setdefault('_field_sigs', {})
        if descriptor in cache:
            return cache[descriptor]
        found = {}
        index = self._type_index(descriptor)
        if index is not None:
            found = dex_field_signatures(self.dex, index)
        elif (
            self.platform.cls(descriptor) is None
            and self.app is not None
            and hasattr(self.app, 'field_signatures')
            and self.app.cls(descriptor) is not None
        ):
            found = self.app.field_signatures(descriptor)
        cache[descriptor] = found
        return found

    def generic_array_field_owner(self, owner, name, ftype):
        """Return declaring class descriptor when `(owner, name, ftype)` is an erased
        `Object[]` (`[...Ljava/lang/Object;`) field whose `@Signature` is a type-variable
        array (`[...TT;`), else ``None``."""
        if (
            not owner
            or not name
            or not isinstance(ftype, str)
            or not ftype.startswith('[')
            or ftype.lstrip('[') != OBJECT
        ):
            return None
        meant = self.field_owner(owner, name, ftype) or owner
        fsig = self.field_signatures(meant).get((name, ftype))
        if isinstance(fsig, str) and fsig.startswith('[') and fsig.lstrip('[').startswith('T'):
            return meant
        return None

    def nonprivate_apk_methods(self, descriptor):
        """Return ``[(name, param_tuple, ret_desc, is_bridge, is_final)]`` of non-static,
        non-private methods declared on an APK class ``descriptor``, or ``None``."""
        cache = self.__dict__.setdefault('_np_apk_methods', {})
        if descriptor in cache:
            return cache[descriptor]
        from droidasc.asc_client.platform_api import parameters as parse_params

        found = None
        index = self._type_index(descriptor)
        if index is not None:
            cls_obj = self.dex.get_class(descriptor)
            found = []
            if cls_obj is not None:
                for m in cls_obj.methods:
                    if m.access_flags & 0x000A:  # static or private
                        continue
                    pr = self.dex.get_prototype(m.proto_idx)
                    ps = tuple(one.descriptor for one in pr.parameters_type)
                    rs = self.dex.get_type(pr.return_type_idx).descriptor
                    found.append((
                        m.name,
                        ps,
                        rs,
                        bool(m.access_flags & 0x0040),
                        bool(m.access_flags & 0x0010),
                    ))
        elif self.platform.cls(descriptor) is None and self.app is not None:
            try:
                out = self.app.outline(descriptor)
            except Exception:
                out = None
            if out is not None:
                found = []
                for mn, msig, mfl in out[2]:
                    if mfl & 0x000A:
                        continue
                    clean = msig.replace(' ', '')
                    found.append((
                        mn,
                        parse_params(clean),
                        clean[clean.index(')') + 1 :],
                        bool(mfl & 0x0040),
                        bool(mfl & 0x0010),
                    ))
        cache[descriptor] = found
        return found

    def interface_super_qualifier(self, caller_desc, target_desc, name, descriptor):
        """Return direct superinterface `LDirectItf;` for JLS 15.12.1 `DirectItf.super.m(...)`,
        or `None` when `super.m(...)` applies."""
        if (
            not caller_desc
            or not target_desc
            or self.is_interface(target_desc) is not True
        ):
            return None
        from droidasc.asc_client.platform_api import parameters as parse_params

        out = self.outline(caller_desc)
        if out is None:
            return None
        sup_desc, direct_itfs, _ = out
        if not direct_itfs:
            return None
        cands = [
            di
            for di in direct_itfs
            if di == target_desc or self.is_a(di, target_desc) is True
        ]
        if not cands:
            return None
        clean_desc = descriptor.replace(' ', '')
        params = parse_params(clean_desc)

        # JLS 15.12.3: if a superclass implementing `target_desc` declares `(name, params)`,
        # `DirectItf.super.name(...)` is rejected by javac as overridden in that superclass.
        if self.is_interface(caller_desc) is not True:
            cur = sup_desc
            seen = set()
            while cur and cur != OBJECT and cur not in seen:
                seen.add(cur)
                if self.is_a(cur, target_desc) is True:
                    decl = self._declared_instance_methods(cur)
                    if decl and any(mn == name and mp == params for mn, mp, _, _ in decl):
                        return None
                ab = self.above(cur)
                cur = ab[0] if ab else None

        # JLS 15.12.1: pick a most-specific direct superinterface (never a redundant base
        # interface already extended by another direct superinterface of `caller_desc`).
        minimal = [
            di
            for di in cands
            if not any(
                other != di and self.is_a(other, di) is True
                for other in direct_itfs
            )
        ]
        pool = minimal or cands
        return target_desc if target_desc in pool else pool[0]

    def redundant_default_interface_bridge(self, caller_desc, target_desc, name, descriptor):
        """Whether an `ACC_BRIDGE | ACC_SYNTHETIC` same-signature `invoke-super TargetItf->m`
        forwarding method is a redundant Kotlin `-Xjvm-default=all-compatibility` stub."""
        if (
            not caller_desc
            or not target_desc
            or caller_desc == target_desc
            or self.is_interface(target_desc) is not True
        ):
            return False
        from droidasc.asc_client.platform_api import parameters as parse_params

        out = self.outline(caller_desc)
        if out is None:
            return False
        sup_desc, direct_itfs, _ = out
        clean_desc = descriptor.replace(' ', '')
        params = parse_params(clean_desc)

        # Never drop a method that could be resolving a diamond conflict between two
        # unrelated superinterfaces declaring `(name, params)`.
        seen_anc = set()
        todo = list(direct_itfs) + ([sup_desc] if sup_desc and sup_desc != OBJECT else [])
        while todo and len(seen_anc) < 128:
            anc = todo.pop()
            if not anc or anc in seen_anc or anc == OBJECT:
                continue
            seen_anc.add(anc)
            if (
                self.is_interface(anc) is True
                and anc != target_desc
                and self.is_a(anc, target_desc) is not True
                and self.is_a(target_desc, anc) is not True
            ):
                decl = self._declared_instance_methods(anc)
                if decl and any(mn == name and mp == params for mn, mp, _, _ in decl):
                    return False
            todo.extend(self.above(anc) or ())

        if self.is_interface(caller_desc) is True:
            return self.is_a(caller_desc, target_desc) is True

        if not sup_desc or sup_desc == OBJECT or self.is_a(sup_desc, target_desc) is not True:
            return False
        cur = sup_desc
        seen_sup = set()
        while cur and cur != OBJECT and cur not in seen_sup:
            seen_sup.add(cur)
            decl = self._declared_instance_methods(cur)
            if decl is None:
                return False
            for mn, mp, _, is_br in decl:
                if mn == name and mp == params and not is_br:
                    return False
            ab = self.above(cur)
            cur = ab[0] if ab else None
        return True
