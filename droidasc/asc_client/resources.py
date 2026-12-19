"""
Names for resource ids: what `resources.arsc` knows about 0x7f0a0012.

Compiled code and the binary manifest refer to resources by number. The
table that gives each number its type and name (`id/toolbar`,
`string/app_name`) is `resources.arsc`. This reads just enough of it:

* walking the chunk headers once gives, for every package and type, where
  its entry tables are (a few thousand headers, whatever the size of the
  file);
* a name is then looked up when someone asks for it: the entry's offset,
  the index of its key, that one string of the key pool.

So nothing is paid for a table nobody asks about, and little for the first
question. Values are read for the simple cases (a string, a number, a
reference) of the default configuration; that is what the listing shows.
"""

import struct

_U16 = struct.Struct('<H').unpack_from
_U32 = struct.Struct('<I').unpack_from

RES_STRING_POOL = 0x0001
RES_TABLE = 0x0002
RES_TABLE_PACKAGE = 0x0200
RES_TABLE_TYPE = 0x0201

NO_ENTRY = 0xFFFFFFFF
FLAG_SPARSE = 0x01
FLAG_OFFSET16 = 0x02
ENTRY_COMPLEX = 0x0001
ENTRY_COMPACT = 0x0008

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

_DIMENSION_UNITS = ('px', 'dp', 'sp', 'pt', 'in', 'mm')
_RADIX = (1.0 / (1 << 8), 1.0 / (1 << 15), 1.0 / (1 << 23), 1.0 / (1 << 31))


class StringPool:
    """A ResStringPool chunk; strings are decoded when asked for."""

    def __init__(self, data, offset):
        self.data = data
        self.offset = offset
        header_size = _U16(data, offset + 2)[0]
        self.count = _U32(data, offset + 8)[0]
        self.utf8 = bool(_U32(data, offset + 16)[0] & 0x100)
        self.strings_start = offset + _U32(data, offset + 20)[0]
        self.offsets = offset + header_size
        self.size = _U32(data, offset + 4)[0]

    def __len__(self):
        return self.count

    def get(self, index):
        if not 0 <= index < self.count:
            return None
        data = self.data
        position = self.strings_start + _U32(data, self.offsets + 4 * index)[0]
        end = self.offset + self.size
        try:
            if self.utf8:
                # length in characters, then in bytes; each one or two bytes
                for _ in range(2):
                    length = data[position]
                    position += 1
                    if length & 0x80:
                        length = ((length & 0x7F) << 8) | data[position]
                        position += 1
                if position + length > end:
                    return None
                return bytes(data[position:position + length]).decode('utf-8', 'replace')
            length = _U16(data, position)[0]
            position += 2
            if length & 0x8000:
                length = ((length & 0x7FFF) << 16) | _U16(data, position)[0]
                position += 2
            if position + 2 * length > end:
                return None
            return bytes(data[position:position + 2 * length]).decode('utf-16-le', 'replace')
        except (IndexError, struct.error):
            return None


class _Package:
    def __init__(self, number, name, types, keys):
        self.number = number
        self.name = name
        self.types = types
        self.keys = keys
        # {type number: [offset of a ResTable_type chunk]}, default
        # configuration first
        self.chunks = {}


class ResourceTable:
    """`resources.arsc`, for looking ids up."""

    def __init__(self, data):
        self.data = data = memoryview(data)
        self.values = None
        self.packages = {}
        if len(data) < 12 or _U16(data, 0)[0] != RES_TABLE:
            raise ValueError('not a resource table')
        end = min(len(data), _U32(data, 4)[0])
        position = _U16(data, 2)[0]
        while position + 8 <= end:
            kind = _U16(data, position)[0]
            size = _U32(data, position + 4)[0]
            if size < 8 or position + size > end:
                break
            if kind == RES_STRING_POOL and self.values is None:
                self.values = StringPool(data, position)
            elif kind == RES_TABLE_PACKAGE:
                self._package(position, size)
            position += size

    def _package(self, start, size):
        data = self.data
        header = _U16(data, start + 2)[0]
        number = _U32(data, start + 8)[0]
        name = bytes(data[start + 12:start + 12 + 256]).decode('utf-16-le', 'replace')
        name = name.split('\x00', 1)[0]
        types = StringPool(data, start + _U32(data, start + 268)[0])
        keys = StringPool(data, start + _U32(data, start + 276)[0])
        package = self.packages.setdefault(number, _Package(number, name, types, keys))
        end = start + size
        position = start + header
        while position + 8 <= end:
            kind = _U16(data, position)[0]
            chunk = _U32(data, position + 4)[0]
            if chunk < 8 or position + chunk > end:
                break
            if kind == RES_TABLE_TYPE:
                number_of_type = data[position + 8]
                found = package.chunks.setdefault(number_of_type, [])
                if self._default_config(position):
                    found.insert(0, position)
                else:
                    found.append(position)
            position += chunk

    def _default_config(self, chunk):
        # ResTable_config after the 20 fixed bytes: all zero when default
        data = self.data
        size = _U32(data, chunk + 20)[0]
        return not any(data[chunk + 24:chunk + 20 + min(size, 64)])

    def _entry(self, chunk, index):
        """Offset of entry number index in a type chunk, or None."""
        data = self.data
        header = _U16(data, chunk + 2)[0]
        flags = data[chunk + 9]
        count = _U32(data, chunk + 12)[0]
        start = chunk + _U32(data, chunk + 16)[0]
        table = chunk + header
        if flags & FLAG_SPARSE:
            low, high = 0, count - 1
            while low <= high:
                middle = (low + high) // 2
                found = _U16(data, table + 4 * middle)[0]
                if found == index:
                    return start + 4 * _U16(data, table + 4 * middle + 2)[0]
                if found < index:
                    low = middle + 1
                else:
                    high = middle - 1
            return None
        if index >= count:
            return None
        if flags & FLAG_OFFSET16:
            offset = _U16(data, table + 2 * index)[0]
            return None if offset == 0xFFFF else start + 4 * offset
        offset = _U32(data, table + 4 * index)[0]
        return None if offset == NO_ENTRY else start + offset

    def _find(self, number):
        package = self.packages.get(number >> 24)
        if package is None:
            return None
        for chunk in package.chunks.get((number >> 16) & 0xFF, ()):
            try:
                entry = self._entry(chunk, number & 0xFFFF)
            except (IndexError, struct.error):
                entry = None
            if entry is not None:
                return package, entry
        return None

    def name(self, number):
        """('id', 'toolbar') for 0x7f0a0012, or None."""
        found = self._find(number)
        if found is None:
            return None
        package, entry = found
        data = self.data
        try:
            flags = _U16(data, entry + 2)[0]
            if flags & ENTRY_COMPACT:
                key = _U16(data, entry)[0]
            else:
                key = _U32(data, entry + 4)[0]
        except (IndexError, struct.error):
            return None
        type_name = package.types.get(((number >> 16) & 0xFF) - 1)
        key_name = package.keys.get(key)
        if not type_name or key_name is None:
            return None
        return type_name, key_name

    def reference(self, number):
        """'@id/toolbar', or None."""
        found = self.name(number)
        return None if found is None else '@%s/%s' % found

    def value(self, number):
        """The value in the default configuration as text, None if it is
        not a simple one (a style, an array, a file is: its path)."""
        found = self._find(number)
        if found is None:
            return None
        _, entry = found
        data = self.data
        try:
            flags = _U16(data, entry + 2)[0]
            if flags & ENTRY_COMPACT:
                kind, word = flags >> 8, _U32(data, entry + 4)[0]
            elif flags & ENTRY_COMPLEX:
                return None
            else:
                size = _U16(data, entry)[0]
                kind, word = data[entry + size + 3], _U32(data, entry + size + 4)[0]
        except (IndexError, struct.error):
            return None
        return self.format(kind, word)

    def format(self, kind, word):
        if kind == TYPE_STRING:
            return self.values.get(word) if self.values is not None else None
        if kind == TYPE_REFERENCE:
            return self.reference(word) or '@0x%08x' % word
        if kind == TYPE_INT_BOOLEAN:
            return 'true' if word else 'false'
        if kind == TYPE_INT_DEC:
            return str(word - (1 << 32) if word & 0x80000000 else word)
        if kind == TYPE_INT_HEX:
            return '0x%x' % word
        if 0x1C <= kind <= 0x1F:
            return '#%08x' % word
        if kind == TYPE_FLOAT:
            return '%g' % struct.unpack('<f', struct.pack('<I', word))[0]
        if kind in (TYPE_DIMENSION, TYPE_FRACTION):
            mantissa = word >> 8
            if mantissa & 0x800000:
                mantissa -= 1 << 24
            number = mantissa * _RADIX[(word >> 4) & 3] * 256
            if kind == TYPE_FRACTION:
                return '%g%%%s' % (number * 100, 'p' if word & 0xF else '')
            unit = word & 0xF
            return '%g%s' % (number, _DIMENSION_UNITS[unit] if unit < 6 else '')
        return None

    def entries(self):
        """(id, type, name) of every resource, in id order."""
        for number in sorted(self.packages):
            package = self.packages[number]
            for type_number in sorted(package.chunks):
                seen = set()
                for chunk in package.chunks[type_number]:
                    for index in self._indices(chunk):
                        if index in seen:
                            continue
                        seen.add(index)
                yield from self._named(number, type_number, sorted(seen))

    def _named(self, package, type_number, indices):
        for index in indices:
            identifier = (package << 24) | (type_number << 16) | index
            found = self.name(identifier)
            if found is not None:
                yield identifier, found[0], found[1]

    def _indices(self, chunk):
        data = self.data
        header = _U16(data, chunk + 2)[0]
        flags = data[chunk + 9]
        count = _U32(data, chunk + 12)[0]
        table = chunk + header
        try:
            if flags & FLAG_SPARSE:
                for position in range(count):
                    yield _U16(data, table + 4 * position)[0]
            elif flags & FLAG_OFFSET16:
                for index in range(count):
                    if _U16(data, table + 2 * index)[0] != 0xFFFF:
                        yield index
            else:
                for index in range(count):
                    if _U32(data, table + 4 * index)[0] != NO_ENTRY:
                        yield index
        except (IndexError, struct.error):
            return


def read_apk_entry(apk_path, name):
    """
    The bytes of one file of an APK, None if it is not there. Read the way
    Android reads it (loader.py): a bogus compression method is "stored".
    """
    import mmap

    from droidasc.asc_client.apk.loader import _find_entry, _inflate_dex

    with open(apk_path, 'rb') as fp:
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            entry = _find_entry(mm, name.encode('utf-8'))
            if entry is None:
                return None
            return _inflate_dex(mm, entry)
        finally:
            mm.close()


def names_for(apk_path):
    """
    lookup(number) -> (type, name) or None, for dadguard's
    util.set_resource_names. The table is read at the first question.
    """
    state = []

    def lookup(number):
        if not state:
            state.append(load(apk_path))
        table = state[0]
        return table.name(number) if table is not None else None

    return lookup


_REFERENCE = None


def name_references(xml, table):
    """
    `@7F10015A` and `?7F040012` in decoded binary XML as `@string/app_name`
    and `?attr/colorPrimary`; framework references (`@android:01030011`)
    by the names the axml package knows.
    """
    global _REFERENCE
    import re

    if _REFERENCE is None:
        _REFERENCE = re.compile(r'"([@?])(android:)?([0-9A-Fa-f]{8})"')
    system = {}

    def framework(number):
        if not system:
            try:
                from axml.resources import public

                for kind, key in (('attr', 'attributes'), ('style', 'styles')):
                    for value, name in public.SYSTEM_RESOURCES[key]['inverse'].items():
                        system[value] = (kind, name)
            except Exception:
                pass
            system.setdefault(None, None)
        return system.get(number)

    def replace(match):
        sign, android, digits = match.groups()
        number = int(digits, 16)
        if android or number >> 24 == 1:
            found = framework(number)
            if found is None:
                return match.group(0)
            return '"%sandroid:%s/%s"' % (sign, found[0], found[1])
        found = table.name(number) if table is not None else None
        if found is None:
            return match.group(0)
        return '"%s%s/%s"' % (sign, found[0], _xml_text(found[1]))

    return _REFERENCE.sub(replace, xml)


def _xml_text(text):
    return (
        text.replace('&', '&amp;').replace('"', '&quot;').replace('<', '&lt;')
    )


def read_apk_entry_or_none(apk_path, name):
    try:
        return read_apk_entry(apk_path, name)
    except Exception:
        return None


def simple_value(table, number, kind):
    """The value a listing shows for one entry, None if it has none."""
    # (an id is only a number, an attr a declaration: no value to show)
    return None if kind in ("id", "attr") else table.value(number)


def describe(table, number, kind, name):
    """One line of a listing: `0x7f100036 string/app_name = My App`."""
    value = simple_value(table, number, kind)
    text = "0x%08x %s/%s" % (number, kind, name)
    if value is not None:
        text += " = " + value.replace("\\", "\\\\").replace("\n", "\\n")
    return text


def load(apk_path):
    """The ResourceTable of an APK, None if it has none that can be read."""
    try:
        data = read_apk_entry(apk_path, 'resources.arsc')
        return ResourceTable(data) if data else None
    except (OSError, ValueError, struct.error, IndexError):
        return None
