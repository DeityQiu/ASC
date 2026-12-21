"""
Which classes a code search for a literal can skip without decompiling them.

`search_source(scope="code")` decompiles every class and greps the text,
which on an app of 28,000 classes takes minutes. Most classes cannot hold
the text looked for, and the DEX says so before anything is decompiled.

The text of a decompiled class is made of four things:

1. what the class itself names in its DEX: strings, and the names and
   descriptors of the types, methods and fields its code, its declarations,
   its annotations and its debug information refer to;
2. what classes it uses say about themselves, and what their ancestors
   say: the type a call returns with its type arguments, the name of a
   common supertype, an enum constant behind a number, an abstract method
   it has to implement, the body of a synthetic method written in place;
3. what the decompiler writes on its own: keywords, `v0`, the comments
   on its own constructs, numbers, the names of resources and of the
   project file;
4. the exceptions a method lets through, which follow the calls across
   the whole program.

A search for a literal is reduced to its *pieces*: the runs of letters and
digits in it. A line that holds the literal holds each piece, and each
piece inside one run of letters and digits of the line. Names are written
with their letters and digits as the DEX has them (see util.java_name:
other characters become `_`, and what is added starts with `_`), strings
with those of their escaped form. So for a piece that (3) and (4) cannot
produce, the classes that can hold it are

    the classes that name a DEX string with the piece in it        (1)
    and the classes that use one of those, or a descendant of one  (2)

Two pieces of the literal with only `-`, `/`, `:` or `#` between them
are looked up together, as one text of a DEX string, whatever (3) and (4)
say of each: the decompiler puts none of these between two things it
writes, except in the literals of its own that have them.

`Index.candidates` returns that set, or None when a piece may come from
(3) or (4) or the set would not be worth having; the caller then scans
everything, as before. A class left out is one the scan would not have
matched: the answer of a search does not change, only its cost.
"""
import ast
from array import array
import bisect
from pathlib import Path
import re
import struct

_U16 = struct.Struct('<H').unpack_from
_U32 = struct.Struct('<I').unpack_from
_ID = struct.Struct('<HHI')
_PROTO = struct.Struct('<III')
_CLASS_DEF = struct.Struct('<IIIIIIII')
_CODE = struct.Struct('<HHHHII').unpack_from
_MAP_ITEM = struct.Struct('<HHII').unpack_from

_PIECE = re.compile(r'[^\W_]+')
# 0x7f, 10l, 1e10, 0.5f, 1.0d and what is cut out of them; u00e9 of '\\u00e9'
_NUMBER_LIKE = re.compile(r'u?[0-9a-fxlpd]*')
_ESCAPED = re.compile(r'[^ -~]')
# letters `re.IGNORECASE` takes for another whose lower case differs:
# those whose lower case is not that of their upper case
_ODD_CASE = re.compile('[%s]' % ''.join(
    chr(c) for c in range(0x80, 0x10000)
    if chr(c).lower() == chr(c) and len(chr(c).upper()) == 1 and chr(c).upper().lower() != chr(c)
))
MIN_PIECE = 3
THROWABLE = 'Ljava/lang/Throwable;'
OBJECT = 'Ljava/lang/Object;'

# what an instruction refers to at its second code unit
_STRING, _STRING_JUMBO, _TYPE, _FIELD, _METHOD, _POLY, _CALL_SITE, _HANDLE, _PROTO_REF = range(1, 10)


def _ref_kinds():
    kinds = [0] * 256
    kinds[0x1A] = _STRING
    kinds[0x1B] = _STRING_JUMBO
    for op in (0x1C, 0x1F, 0x20, 0x22, 0x23, 0x24, 0x25):
        kinds[op] = _TYPE
    for op in range(0x52, 0x6E):
        kinds[op] = _FIELD
    for op in (*range(0x6E, 0x73), *range(0x74, 0x79)):
        kinds[op] = _METHOD
    kinds[0xFA] = kinds[0xFB] = _POLY
    kinds[0xFC] = kinds[0xFD] = _CALL_SITE
    kinds[0xFE] = _HANDLE
    kinds[0xFF] = _PROTO_REF
    return tuple(kinds)


_KINDS = _ref_kinds()
_LENGTHS = None


def _lengths():
    global _LENGTHS
    if _LENGTHS is None:
        from droidasc.asc_core.models.dvm_opcode import opcodes

        _LENGTHS = tuple(opcodes[op].oplen if op in opcodes else 0 for op in range(256))
    return _LENGTHS


def pieces(text: str) -> list:
    """The runs of letters and digits of `text`, lower case."""
    return [found.lower() for found in _PIECE.findall(text)]


def required_literals(pattern: str, flags: int = 0):
    """The literal texts every match of the regular expression `pattern`
    holds: what stands at the top level of the pattern, outside every
    alternative, option and repetition that may be empty."""
    try:
        import re._parser as parser
    except ImportError:  # Python < 3.11
        import sre_parse as parser
    try:
        parsed = parser.parse(pattern, flags)
    except Exception:
        return []
    literal = getattr(parser, 'LITERAL', None)
    if literal is None:
        import sre_constants

        literal = sre_constants.LITERAL
    found, run = [], []
    for op, value in parsed:
        if op is literal or str(op) == 'LITERAL':
            run.append(chr(value))
        else:
            if run:
                found.append(''.join(run))
            run = []
    if run:
        found.append(''.join(run))
    return found


from droidasc.asc_core.utils.tinydex import code_item_problem


class _Refs:
    """What one class names: string ids, with the ids of its types, methods
    and fields still to be turned into the strings they are made of."""
    __slots__ = ('strings', 'types', 'methods', 'fields', 'protos')

    def __init__(self):
        self.strings, self.types, self.methods, self.fields, self.protos = set(), set(), set(), set(), set()


def _uleb(buf, pos):
    result = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7


def _sleb(buf, pos):
    result = shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, pos


class DexScan:
    """One DEX read through: what each of its classes names."""

    def __init__(self, buf, strings):
        self.buf = buf = bytes(buf)
        self.strings = strings  # decoded, by string id
        self.string_off, self.string_count = _U32(buf, 0x3C)[0], _U32(buf, 0x38)[0]
        type_count, type_off = _U32(buf, 0x40)[0], _U32(buf, 0x44)[0]
        proto_count, proto_off = _U32(buf, 0x48)[0], _U32(buf, 0x4C)[0]
        field_count, field_off = _U32(buf, 0x50)[0], _U32(buf, 0x54)[0]
        method_count, method_off = _U32(buf, 0x58)[0], _U32(buf, 0x5C)[0]
        self.class_count, self.class_off = _U32(buf, 0x60)[0], _U32(buf, 0x64)[0]
        self.type_string = array('I', buf[type_off : type_off + 4 * type_count])
        self.protos = []
        for _shorty, returned, params_off in _PROTO.iter_unpack(buf[proto_off : proto_off + 12 * proto_count]):
            types = [returned]
            if params_off:
                count = _U32(buf, params_off)[0]
                types.extend(array('H', buf[params_off + 4 : params_off + 4 + 2 * count]))
            self.protos.append(tuple(types))
        self.fields = list(_ID.iter_unpack(buf[field_off : field_off + 8 * field_count]))
        self.methods = list(_ID.iter_unpack(buf[method_off : method_off + 8 * method_count]))
        self.call_sites, self.handles = [], []
        from droidasc.asc_core.utils.dex_parser import DexLimits

        self._limits = DexLimits(
            len(buf), self.string_count, type_count, proto_count, field_count, method_count
        )
        map_off = _U32(buf, 0x34)[0]
        # (a map_off that points outside the file is a DEX without a map: a
        # class that names a call site is then one that cannot be read)
        if map_off and map_off + 4 <= len(buf) and map_off + 4 + 12 * _U32(buf, map_off)[0] <= len(buf):
            for index in range(_U32(buf, map_off)[0]):
                kind, _, size, offset = _MAP_ITEM(buf, map_off + 4 + 12 * index)
                if kind == 0x0007:
                    self.call_sites = list(array('I', buf[offset : offset + 4 * size]))
                elif kind == 0x0008:
                    self.handles = [
                        struct.unpack_from('<HHHH', buf, offset + 8 * n) for n in range(size)
                    ]
        self._call_site_refs = {}

    # --- the parts of a class -------------------------------------------

    def _handle(self, index, refs):
        kind, _, member, _ = self.handles[index]
        (refs.fields if kind <= 3 else refs.methods).add(member)

    def _value(self, pos, refs):
        buf = self.buf
        head = buf[pos]
        pos += 1
        kind, arg = head & 0x1F, head >> 5
        if kind == 0x1C:
            return self._array(pos, refs)
        if kind == 0x1D:
            return self._annotation(pos, refs)
        if kind in (0x1E, 0x1F):
            return pos
        size = arg + 1
        if 0x15 <= kind <= 0x1B:
            index = int.from_bytes(buf[pos : pos + size], 'little')
            if kind == 0x15:
                refs.protos.add(index)
            elif kind == 0x16:
                self._handle(index, refs)
            elif kind == 0x17:
                refs.strings.add(index)
            elif kind == 0x18:
                refs.types.add(index)
            elif kind == 0x1A:
                refs.methods.add(index)
            else:  # a field, an enum constant
                refs.fields.add(index)
        elif kind not in (0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11):
            raise ValueError('encoded value of type 0x%02x' % kind)
        return pos + size

    def _array(self, pos, refs):
        count, pos = _uleb(self.buf, pos)
        for _ in range(count):
            pos = self._value(pos, refs)
        return pos

    def _annotation(self, pos, refs):
        buf = self.buf
        type_idx, pos = _uleb(buf, pos)
        refs.types.add(type_idx)
        count, pos = _uleb(buf, pos)
        for _ in range(count):
            name, pos = _uleb(buf, pos)
            refs.strings.add(name)
            pos = self._value(pos, refs)
        return pos

    def _annotation_set(self, offset, refs):
        if not offset:
            return
        buf = self.buf
        for index in range(_U32(buf, offset)[0]):
            item = _U32(buf, offset + 4 + 4 * index)[0]
            self._annotation(item + 1, refs)  # (after the visibility byte)

    def _annotations(self, offset, refs):
        buf = self.buf
        class_set, fields, methods, parameters = struct.unpack_from('<IIII', buf, offset)
        self._annotation_set(class_set, refs)
        pos = offset + 16
        for _ in range(fields + methods):
            self._annotation_set(_U32(buf, pos + 4)[0], refs)
            pos += 8
        for _ in range(parameters):
            listed = _U32(buf, pos + 4)[0]
            pos += 8
            for index in range(_U32(buf, listed)[0]):
                self._annotation_set(_U32(buf, listed + 4 + 4 * index)[0], refs)

    def _call_site(self, index, refs):
        found = self._call_site_refs.get(index)
        if found is None:
            found = _Refs()
            self._array(self.call_sites[index], found)
            self._call_site_refs[index] = found
        refs.strings |= found.strings
        refs.types |= found.types
        refs.methods |= found.methods
        refs.fields |= found.fields
        refs.protos |= found.protos

    def _debug_info(self, pos, refs, registers, size):
        """What the debug_info_item at pos names. One that the decompiler
        gives up (dex_parser.read_debug_info: the method is then written
        without it) names nothing; whether it does is asked there, so that
        the two never differ."""
        strings, types = set(), set()
        try:
            self._debug_info_names(pos, strings, types)
        except IndexError:
            from droidasc.asc_core.utils.dex_parser import DexItemError, read_debug_info

            try:
                _, strings, types = read_debug_info(self.buf, pos, self._limits, registers, size)
            except DexItemError:
                return
        limits = self._limits
        if (strings and max(strings) >= limits.strings) or (types and max(types) >= limits.types):
            # (a string or type the DEX does not have: given up there too)
            return
        refs.strings.update(strings)
        refs.types.update(types)

    def _debug_info_names(self, pos, strings, types):
        buf = self.buf
        _, pos = _uleb(buf, pos)
        count, pos = _uleb(buf, pos)
        for _ in range(count):
            name, pos = _uleb(buf, pos)
            if name:
                strings.add(name - 1)
        while True:
            op = buf[pos]
            pos += 1
            if op >= 0x0A or op in (0x07, 0x08):
                continue
            if op == 0x00:
                return
            if op == 0x01 or op in (0x05, 0x06):
                _, pos = _uleb(buf, pos)
            elif op == 0x02:
                _, pos = _sleb(buf, pos)
            elif op in (0x03, 0x04):
                _, pos = _uleb(buf, pos)
                name, pos = _uleb(buf, pos)
                if name:
                    strings.add(name - 1)
                kind, pos = _uleb(buf, pos)
                if kind:
                    types.add(kind - 1)
                if op == 0x04:
                    signature, pos = _uleb(buf, pos)
                    if signature:
                        strings.add(signature - 1)
            else:  # 0x09, the source file
                name, pos = _uleb(buf, pos)
                if name:
                    strings.add(name - 1)

    def _code(self, offset, refs):
        buf = self.buf
        registers, _, _, tries, debug_off, size = _CODE(buf, offset)
        start = offset + 16
        insns = array('H', buf[start : start + 2 * size])
        kinds, lengths = _KINDS, _lengths()
        strings, types, methods, fields = refs.strings, refs.types, refs.methods, refs.fields
        pc = 0
        while pc < size:
            unit = insns[pc]
            op = unit & 0xFF
            kind = kinds[op]
            if kind:
                index = insns[pc + 1]
                if kind == _METHOD:
                    methods.add(index)
                elif kind == _FIELD:
                    fields.add(index)
                elif kind == _STRING:
                    strings.add(index)
                elif kind == _TYPE:
                    types.add(index)
                elif kind == _STRING_JUMBO:
                    strings.add(index | insns[pc + 2] << 16)
                elif kind == _POLY:
                    methods.add(index)
                    refs.protos.add(insns[pc + 3])
                elif kind == _CALL_SITE:
                    self._call_site(index, refs)
                elif kind == _HANDLE:
                    self._handle(index, refs)
                else:
                    refs.protos.add(index)
                pc += lengths[op]
            elif op == 0 and unit:
                if unit == 0x0100:
                    pc += insns[pc + 1] * 2 + 4
                elif unit == 0x0200:
                    pc += insns[pc + 1] * 4 + 2
                elif unit == 0x0300:
                    count = insns[pc + 2] | insns[pc + 3] << 16
                    pc += (count * insns[pc + 1] + 1) // 2 + 4
                else:
                    raise ValueError('pseudo-instruction 0x%04x' % unit)
            else:
                step = lengths[op]
                if not step:
                    raise ValueError('opcode 0x%02x' % op)
                pc += step
        if pc != size:
            raise ValueError('instructions end at %d of %d' % (pc, size))
        if tries:
            pos = start + 2 * size
            pos += pos & 2  # (padding to four bytes)
            pos += 8 * tries
            count, pos = _uleb(buf, pos)
            for _ in range(count):
                handlers, pos = _sleb(buf, pos)
                for _ in range(abs(handlers)):
                    caught, pos = _uleb(buf, pos)
                    types.add(caught)
                    _, pos = _uleb(buf, pos)
                if handlers <= 0:
                    _, pos = _uleb(buf, pos)
        # (a debug_info_off outside the file is no debug info, as in
        # dex_parser.read_debug_info)
        if debug_off and debug_off < len(buf):
            self._debug_info(debug_off, refs, registers, size)

    def _class_data(self, pos, refs):
        buf = self.buf
        counts = []
        for _ in range(4):
            count, pos = _uleb(buf, pos)
            counts.append(count)
        for count in counts[:2]:
            index = 0
            for _ in range(count):
                step, pos = _uleb(buf, pos)
                index += step
                refs.fields.add(index)
                _, pos = _uleb(buf, pos)
        for count in counts[2:]:
            index = 0
            for _ in range(count):
                step, pos = _uleb(buf, pos)
                index += step
                refs.methods.add(index)
                _, pos = _uleb(buf, pos)
                code, pos = _uleb(buf, pos)
                # (a method whose code is not in the file is written without
                # a body: tinydex.code_item_problem)
                if code and not code_item_problem(buf, code):
                    self._code(code, refs)

    # --- a class ---------------------------------------------------------

    def classes(self):
        """(descriptor, superclass descriptor or None, interface descriptors,
        string ids the class names or None if it could not be read) of each
        class the DEX defines."""
        buf, strings, type_string = self.buf, self.strings, self.type_string
        for number in range(self.class_count):
            (own, _access, above, interfaces_off, source, annotations, data,
             static_values) = _CLASS_DEF.unpack_from(buf, self.class_off + 32 * number)
            interfaces = ()
            if interfaces_off:
                count = _U32(buf, interfaces_off)[0]
                interfaces = tuple(array('H', buf[interfaces_off + 4 : interfaces_off + 4 + 2 * count]))
            refs = _Refs()
            refs.types.add(own)
            refs.types.update(interfaces)
            if above != 0xFFFFFFFF:
                refs.types.add(above)
            if source != 0xFFFFFFFF:
                refs.strings.add(source)
            try:
                if annotations:
                    self._annotations(annotations, refs)
                if static_values:
                    self._array(static_values, refs)
                if data:
                    self._class_data(data, refs)
                named = self._strings_of(refs)
            except Exception:
                # (a class that cannot be read is one nothing is known of:
                # the caller keeps it in every search)
                named = None
            yield (
                strings[type_string[own]],
                strings[type_string[above]] if above != 0xFFFFFFFF else None,
                tuple(strings[type_string[one]] for one in interfaces),
                named,
            )

    def _strings_of(self, refs):
        type_string, protos = self.type_string, self.protos
        named = refs.strings
        types = refs.types
        for index in refs.methods:
            owner, proto, name = self.methods[index]
            types.add(owner)
            refs.protos.add(proto)
            named.add(name)
        for index in refs.fields:
            owner, kind, name = self.fields[index]
            types.add(owner)
            types.add(kind)
            named.add(name)
        for index in refs.protos:
            types.update(protos[index])
        for index in types:
            named.add(type_string[index])
        if named and max(named) >= self.string_count:
            raise ValueError('string id out of range')
        return named


def _element(descriptor: str) -> str:
    return descriptor.lstrip('[')


_vocabulary = None
_written = ''
# Between two things the decompiler writes, of its own or out of the DEX,
# there is a space or the punctuation of Java, unless one of its literals
# has them together (`invoke-super`, `cmpl/cmpg`). Words joined by these
# alone, as in `Content-Length`, `text/plain`, `https://host`, stand
# together in one string of the program wherever no literal has the pair.
_NEVER_BETWEEN_WRITTEN = frozenset('-/:#')
_NOT_THE_DECOMPILER = ('mcp_server.py', 'cli.py', 'code_prefilter.py', '__main__.py')
# gates check a source that is already written: nothing the decompiler
# runs (dadguard, asc_client, asc_core) imports them
_NOT_THE_DECOMPILER_DIRS = frozenset(('gui', 'gates'))


def decompiler_vocabulary() -> str:
    """Every piece of every string literal in the source of the decompiler
    (dadguard, droidasc), joined by newlines: what it can write that no
    DEX says. None if the source cannot be read."""
    global _vocabulary, _written
    if _vocabulary is None:
        words, texts = set(), []
        root = Path(__file__).resolve().parent
        roots = [root.parent, root.parent.parent / 'dadguard']
        try:
            # (not what calls the decompiler and never runs under it: its
            # words are the ones most searched for, `token`, `sha256`)
            files = [
                path for base in roots for path in sorted(base.rglob('*.py'))
                if path.name not in _NOT_THE_DECOMPILER
                and not _NOT_THE_DECOMPILER_DIRS.intersection(path.parts)
            ]
            if not files:
                raise OSError('no source')
            for path in files:
                tree = ast.parse(path.read_text(encoding='utf-8'))
                # a docstring is prose for the reader of the code, and
                # most of the plain words (`content`, `length`) were its
                unwritten = set()
                for node in ast.walk(tree):
                    if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                        first = node.body[0] if node.body else None
                        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                            unwritten.add(id(first.value))
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Constant) or id(node) in unwritten:
                        continue
                    value = node.value
                    if isinstance(value, bytes):
                        value = value.decode('latin-1')
                    if isinstance(value, str):
                        words.update(pieces(value))
                        texts.append(value.lower())
        except (OSError, SyntaxError, ValueError):
            _vocabulary = False
        else:
            from dadguard.decompiler import util

            words.update(word.lower() for word in util.JAVA_KEYWORDS)
            _vocabulary = '\n'.join(sorted(words))
            _written = '\n'.join(texts)
    return _vocabulary or None


def decompiler_text() -> str:
    """The string literals themselves, lower case, joined by newlines."""
    return _written if decompiler_vocabulary() else ''


class Index:
    """What every class of an APK names, to answer `candidates`."""

    def __init__(self):
        self.classes = []       # descriptor, by class number
        self.unread = set()     # class numbers nothing is known of
        self.parents = {}       # descriptor -> (superclass, interfaces...)
        self._dexes = []        # (text of all strings, start of each, posting lists, type strings by class)
        self._children = None
        self._platform_children = None
        self._platform_text = None
        self._odd = None

    def add_dex(self, buf, strings, escape=None):
        """strings: the decoded strings of the DEX, by id. escape: how a
        string constant is written in the source."""
        scan = DexScan(buf, strings)
        postings = {}
        for descriptor, above, interfaces, named in scan.classes():
            number = len(self.classes)
            self.classes.append(descriptor)
            self.parents[descriptor] = tuple(one for one in (above, *interfaces) if one)
            if named is None:
                self.unread.add(number)
                continue
            for string in named:
                found = postings.get(string)
                if found is None:
                    postings[string] = found = array('I')
                found.append(number)
        low = []
        for text in strings:
            if escape is not None and _ESCAPED.search(text):
                # (a string constant is searched as it is written:
                # `\n`, `\u00e9` have letters and digits of their own)
                low.append(text.lower() + '\n' + escape(text).lower())
            else:
                low.append(text.lower())
        starts = array('I', [0])
        total = 0
        for text in low:
            total += len(text) + 1
            starts.append(total)
        by_class = {}
        for string in scan.type_string:
            text = strings[string]
            if text.endswith(';'):
                by_class.setdefault(_element(text), []).append(string)
        type_strings = frozenset(scan.type_string)
        self._dexes.append(('\n'.join(low), starts, postings, by_class, type_strings, strings))
        self._children = None
        self._odd = None

    # --- the hierarchy ----------------------------------------------------

    def _descendants(self, descriptors, platform):
        """descriptors and every class below one of them, of the program and
        of the platform."""
        if self._children is None:
            children = {}
            for descriptor, parents in self.parents.items():
                for parent in parents:
                    children.setdefault(parent, []).append(descriptor)
            self._children = children
        if self._platform_children is None:
            below = {}
            if platform is not None:
                for raw in platform._lines:
                    known = platform.cls('L%s;' % raw)
                    if known is None:
                        continue
                    for parent in (known[1], *known[2]):
                        if parent:
                            below.setdefault(parent, []).append('L%s;' % raw)
            self._platform_children = below
        seen = set(descriptors)
        todo = list(seen)
        while todo:
            one = todo.pop()
            for table in (self._children, self._platform_children):
                for child in table.get(one, ()):
                    if child not in seen:
                        seen.add(child)
                        todo.append(child)
        return seen

    def _may_be_throwable(self, descriptor, platform, seen):
        """False only if every ancestor of the class is known and none is
        Throwable."""
        if descriptor == THROWABLE:
            return True
        if descriptor in seen or descriptor == OBJECT:
            return False
        seen.add(descriptor)
        parents = self.parents.get(descriptor)
        if parents is None:
            known = platform.cls(descriptor) if platform is not None else None
            if known is None:
                return True
            parents = tuple(one for one in (known[1], *known[2]) if one)
        return any(self._may_be_throwable(parent, platform, seen) for parent in parents)

    def _platform_hits(self, piece, platform):
        """(classes of the platform with the piece anywhere in what is
        known of them, those with it in their name)."""
        if platform is None:
            return set(), set()
        if self._platform_text is None:
            names = list(platform._lines)
            starts, total = array('I', [0]), 0
            lines = []
            for raw in names:
                line = platform._lines[raw].lower()
                lines.append(line)
                total += len(line) + 1
                starts.append(total)
            self._platform_text = ('\n'.join(lines), starts, names)
        text, starts, names = self._platform_text
        hit, named = set(), set()
        position = text.find(piece)
        while position >= 0:
            line = bisect.bisect_right(starts, position) - 1
            hit.add('L%s;' % names[line])
            if piece in names[line].lower():
                named.add('L%s;' % names[line])
            position = text.find(piece, starts[line + 1])
        # (a type the lines mention without being a class of the table)
        return hit, named

    # --- a search ----------------------------------------------------------

    def _named(self, piece):
        """(class numbers that name a string with the piece in it, the type
        descriptors with the piece in them)."""
        classes, types = set(), set()
        for text, starts, postings, _by_class, type_strings, strings in self._dexes:
            position = text.find(piece)
            last = -1
            while position >= 0:
                string = bisect.bisect_right(starts, position) - 1
                if string != last:
                    last = string
                    found = postings.get(string)
                    if found is not None:
                        classes.update(found)
                    if string in type_strings:
                        types.add(strings[string])
                # (on to the next string: this one is counted)
                position = text.find(piece, starts[string + 1])
        return classes, types

    def _users(self, descriptors):
        classes = set()
        for _text, _starts, postings, by_class, _types, _strings in self._dexes:
            if len(descriptors) < len(by_class):
                strings = [s for one in descriptors for s in by_class.get(one, ())]
            else:
                strings = [s for one, found in by_class.items() if one in descriptors for s in found]
            for string in strings:
                found = postings.get(string)
                if found is not None:
                    classes.update(found)
        return classes

    def candidates_of_piece(self, piece, platform=None, extra_vocabulary='', from_the_dex=False):
        """(the numbers of the classes whose source can hold `piece`, a run
        of lower-case letters and digits; those of them that name it
        themselves), or (None, why) if that cannot be said from the DEX.
        from_the_dex: the classes where the text (any, not only a run) comes
        from a string the class names or uses, whether or not the
        decompiler, a rename or an inferred `throws` can write it too."""
        if len(piece) < MIN_PIECE:
            return None, 'short'
        if piece[0].isdigit() or _NUMBER_LIKE.fullmatch(piece):
            return None, 'number'
        vocabulary = decompiler_vocabulary()
        if vocabulary is None:
            return None, 'vocabulary'
        bare = piece.rstrip('0123456789')
        if not from_the_dex:
            if bare in vocabulary or piece in vocabulary:
                return None, 'decompiler'
            if piece in extra_vocabulary or bare in extra_vocabulary:
                return None, 'names'
        named, types = self._named(piece)
        hit = {self.classes[number] for number in named}
        # a class of the platform says more than its name: the signatures
        # of its constructors and methods are what a class below it is
        # written with where the DEX has none of its own
        platform_hit, platform_named = self._platform_hits(piece, platform)
        checked = set()
        for descriptor in (() if from_the_dex else (*types, *platform_named)):
            # (`throws X` and `import a.b.X;` of a method that only calls
            # what throws it: written with spaces, commas and dots)
            if self._may_be_throwable(_element(descriptor), platform, checked):
                return None, 'exception'
        below = self._descendants(hit | platform_hit | {_element(one) for one in types}, platform)
        found = named | self._users(below) | self.unread
        return found, named

    def folds_oddly(self) -> bool:
        """Whether a string of the program has a letter that a search
        ignoring case matches with one `str.lower` does not give
        (`\u017f` for s, `\u0131` for i)."""
        if self._odd is None:
            self._odd = any(_ODD_CASE.search(dex[0]) is not None for dex in self._dexes)
        return self._odd

    def candidates(self, literals, platform=None, extra_vocabulary='', extra_text=''):
        """(the class numbers whose source can hold every one of
        `literals`, the pieces that said so, the classes that name all of
        those pieces themselves: where a match is most likely);
        (None, reasons, None) if no piece can be told from the DEX."""
        found, direct, used, reasons = None, None, [], {}
        seen = set()
        for literal in literals:
            for piece in pieces(literal):
                if piece in seen:
                    continue
                seen.add(piece)
                classes, named = self.candidates_of_piece(piece, platform, extra_vocabulary)
                if classes is None:
                    reasons[piece] = named
                    continue
                used.append(piece)
                found = classes if found is None else found & classes
                direct = named if direct is None else direct & named
        # Two pieces with nothing between them that the decompiler puts
        # between two things it writes (see _NEVER_BETWEEN_WRITTEN): the
        # two and what joins them are of one string of the DEX, whatever
        # each piece is alone. (extra_text: the renames and comments of
        # the project, which may have the pair as it is.)
        written = decompiler_text()
        for literal in literals:
            low = literal.lower()
            runs = list(_PIECE.finditer(low))
            for left, right in zip(runs, runs[1:]):
                pair = low[left.start() : right.end()]
                if (
                    left.end() == right.start()
                    or not _NEVER_BETWEEN_WRITTEN.issuperset(low[left.end() : right.start()])
                    or pair in used
                    or pair in written
                    or pair in extra_text
                ):
                    continue
                classes, named = self.candidates_of_piece(pair, platform, from_the_dex=True)
                if classes is None:
                    continue
                used.append(pair)
                found = classes if found is None else found & classes
                direct = named if direct is None else direct & named
        if found is None:
            return None, reasons, None
        return found, used, direct & found
