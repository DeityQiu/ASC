"""
What `@kotlin.Metadata` says that the bytecode does not: parameter names.

Kotlin writes a description of every class into an annotation on it, for
reflection and for its own compiler: `d1` is a protobuf message (packed
into strings), `d2` the strings it refers to. Apps that keep it keep, among
much else, the names of the parameters of their functions and
constructors, which a DEX file only has in debug information.

This reads those. The message is taken apart by field number (the schema
is Kotlin's metadata.proto and jvm_metadata.proto); nothing here depends on
a protobuf library.

    entries(kind, d1, d2)   ->  [(JVM name, descriptor or None, [names])]
    assign(entries, methods) -> {(name, descriptor): [names]}

Names are in the order of the JVM parameters: an extension function's
receiver first, a suspend function's continuation last.
"""

RECEIVER = 'receiver'
CONTINUATION = 'continuation'

_PREDEFINED = (
    'kotlin/Any kotlin/Nothing kotlin/Unit kotlin/Throwable kotlin/Number '
    'kotlin/Byte kotlin/Double kotlin/Float kotlin/Int kotlin/Long kotlin/Short '
    'kotlin/Boolean kotlin/Char kotlin/CharSequence kotlin/String '
    'kotlin/Comparable kotlin/Enum kotlin/Array kotlin/ByteArray '
    'kotlin/DoubleArray kotlin/FloatArray kotlin/IntArray kotlin/LongArray '
    'kotlin/ShortArray kotlin/BooleanArray kotlin/CharArray kotlin/Cloneable '
    'kotlin/Annotation kotlin/collections/Iterable '
    'kotlin/collections/MutableIterable kotlin/collections/Collection '
    'kotlin/collections/MutableCollection kotlin/collections/List '
    'kotlin/collections/MutableList kotlin/collections/Set '
    'kotlin/collections/MutableSet kotlin/collections/Map '
    'kotlin/collections/MutableMap kotlin/collections/Map.Entry '
    'kotlin/collections/MutableMap.MutableEntry kotlin/collections/Iterator '
    'kotlin/collections/MutableIterator kotlin/collections/ListIterator '
    'kotlin/collections/MutableListIterator'
).split()

IS_SUSPEND = 1 << 13


class Malformed(ValueError):
    pass


def _varint(data, position):
    result = shift = 0
    while True:
        if position >= len(data) or shift > 63:
            raise Malformed('varint')
        byte = data[position]
        position += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, position
        shift += 7


def _fields(data):
    """A message as {field number: [values]}: ints and bytes."""
    found = {}
    position = 0
    while position < len(data):
        key, position = _varint(data, position)
        number, wire = key >> 3, key & 7
        if wire == 0:
            value, position = _varint(data, position)
        elif wire == 2:
            length, position = _varint(data, position)
            if position + length > len(data):
                raise Malformed('length')
            value = bytes(data[position:position + length])
            position += length
        elif wire == 1:
            value, position = bytes(data[position:position + 8]), position + 8
        elif wire == 5:
            value, position = bytes(data[position:position + 4]), position + 4
        else:
            raise Malformed('wire type %d' % wire)
        found.setdefault(number, []).append(value)
    return found


def _packed(values):
    """Repeated ints, whether packed into one field or not."""
    found = []
    for value in values:
        if isinstance(value, int):
            found.append(value)
        else:
            position = 0
            while position < len(value):
                number, position = _varint(value, position)
                found.append(number)
    return found


def decode_bytes(strings):
    """The bytes Kotlin packed into the strings of d1."""
    text = ''.join(strings)
    if not text:
        return b''
    if text[0] == '\x00':
        # one character for each byte
        return bytes(ord(char) & 0xFF for char in text[1:])
    # the older form: seven bits in each character, shifted by one
    data = [(ord(char) + 0x7F) & 0x7F for char in text]
    result = bytearray(len(data) * 7 // 8)
    index = bit = 0
    for position in range(len(result)):
        first = (data[index] & 0xFF) >> bit
        index += 1
        second = (data[index] & ((1 << (bit + 1)) - 1)) << (7 - bit)
        result[position] = (first + second) & 0xFF
        if bit == 6:
            index += 1
            bit = 0
        else:
            bit += 1
    return bytes(result)


class _Strings:
    """JvmNameResolver: the strings of d2 as the string table edits them."""

    def __init__(self, table, strings):
        self.strings = strings
        self.records = []
        for raw in table.get(1, ()):
            record = _fields(raw)
            for _ in range(record.get(1, [1])[0] or 1):
                self.records.append(record)

    def get(self, index):
        record = self.records[index] if index < len(self.records) else {}
        if 6 in record:
            text = record[6][0].decode('utf-8', 'replace')
        elif 2 in record and record[2][0] < len(_PREDEFINED):
            text = _PREDEFINED[record[2][0]]
        elif index < len(self.strings):
            text = self.strings[index]
        else:
            raise Malformed('string %d' % index)
        cut = _packed(record.get(4, ()))
        if len(cut) >= 2 and 0 <= cut[0] <= cut[1] <= len(text):
            text = text[cut[0]:cut[1]]
        swap = _packed(record.get(5, ()))
        if len(swap) >= 2:
            text = text.replace(chr(swap[0]), chr(swap[1]))
        operation = record.get(3, [0])[0]
        if operation == 2 and len(text) >= 2:
            text = text[1:-1]          # a descriptor to a class id
        if operation in (1, 2):
            text = text.replace('$', '.')
        return text


def _signature(raw, strings):
    """(name or None, descriptor or None) of a JvmMethodSignature."""
    message = _fields(raw)
    name = strings.get(message[1][0]) if 1 in message else None
    descriptor = strings.get(message[2][0]) if 2 in message else None
    return name, descriptor


def _parameters(raws, strings):
    return [strings.get(_fields(raw)[2][0]) for raw in raws]


def _function(raw, strings):
    message = _fields(raw)
    name = strings.get(message[2][0])
    names = _parameters(message.get(6, ()), strings)
    if 5 in message or 8 in message:
        names.insert(0, RECEIVER)
    flags = message.get(9, message.get(1, [6]))[0]
    if flags & IS_SUSPEND:
        names.append(CONTINUATION)
    descriptor = None
    if 100 in message:
        jvm_name, descriptor = _signature(message[100][0], strings)
        name = jvm_name or name
    return name, descriptor, names


def _constructor(raw, strings):
    message = _fields(raw)
    descriptor = None
    if 100 in message:
        descriptor = _signature(message[100][0], strings)[1]
    return '<init>', descriptor, _parameters(message.get(2, ()), strings)


def entries(kind, d1, d2):
    """
    [(JVM name, descriptor or None, [parameter names])] for the functions
    and constructors of a class (kind 1), a file facade (2), a lambda (3)
    or a part of a multi-file class (5). Empty for anything else, and for
    metadata that cannot be read.
    """
    try:
        data = decode_bytes(d1)
        if not data:
            return []
        length, position = _varint(data, 0)
        strings = _Strings(_fields(data[position:position + length]), list(d2))
        message = _fields(data[position + length:])
        found = []
        if kind == 1:
            found.extend(_constructor(raw, strings) for raw in message.get(8, ()))
            found.extend(_function(raw, strings) for raw in message.get(9, ()))
        elif kind in (2, 5):
            found.extend(_function(raw, strings) for raw in message.get(3, ()))
        elif kind == 3:
            found.append(_function(data[position + length:], strings))
        return [entry for entry in found if entry[2]]
    except (Malformed, IndexError, KeyError, UnicodeError):
        return []


def _count(descriptor):
    """How many parameters a method descriptor has."""
    count = 0
    position = descriptor.index('(') + 1
    while descriptor[position] != ')':
        while descriptor[position] == '[':
            position += 1
        if descriptor[position] == 'L':
            position = descriptor.index(';', position)
        position += 1
        count += 1
    return count


def assign(found, methods):
    """
    {(name, descriptor): [names]} for methods = [(name, descriptor)] of the
    class. An entry that carries its descriptor is matched by it. One that
    does not (the common case: Kotlin only writes it down where it differs
    from what the declaration implies) is matched by name and number of
    parameters, and only if that leaves no choice.
    """
    methods = [(name, descriptor.replace(' ', '')) for name, descriptor in methods]
    result = {}
    loose = {}
    for name, descriptor, names in found:
        if descriptor is not None:
            key = (name, descriptor.replace(' ', ''))
            if key in methods and _count(key[1]) == len(names):
                result[key] = names
        else:
            loose.setdefault((name, len(names)), []).append(names)
    for (name, count), candidates in loose.items():
        if len(candidates) != 1:
            continue
        fitting = [
            method for method in methods
            if method[0] == name and method not in result and _count(method[1]) == count
        ]
        if len(fitting) == 1:
            result[fitting[0]] = candidates[0]
    return result
