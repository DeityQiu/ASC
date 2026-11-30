"""resources.arsc: names and simple values for resource ids."""
import struct
import unittest

from droidasc.asc_client import resources


def _pool(strings, utf8):
    """A ResStringPool chunk."""
    body, offsets = b'', []
    for text in strings:
        offsets.append(len(body))
        if utf8:
            raw = text.encode('utf-8')
            body += bytes([len(text), len(raw)]) + raw + b'\x00'
        else:
            raw = text.encode('utf-16-le')
            body += struct.pack('<H', len(text)) + raw + b'\x00\x00'
    body += b'\x00' * (-len(body) % 4)
    header = 28
    start = header + 4 * len(strings)
    return struct.pack(
        '<HHIIIIII', 0x0001, header, start + len(body), len(strings), 0,
        0x100 if utf8 else 0, start, 0,
    ) + b''.join(struct.pack('<I', offset) for offset in offsets) + body


def _type(number, entries, flags=0, config=b''):
    """A ResTable_type chunk. entries: {index: (key, value kind, data)} or
    {index: ('compact', key, kind, data)}."""
    config = struct.pack('<I', 28 + len(config) if config else 28) + (config or b'').ljust(24, b'\x00')
    header = 20 + len(config)
    blobs, offsets = b'', {}
    for index, entry in sorted(entries.items()):
        offsets[index] = len(blobs)
        if entry[0] == 'compact':
            _, key, kind, data = entry
            blobs += struct.pack('<HHI', key, 0x0008 | (kind << 8), data)
        else:
            key, kind, data = entry
            blobs += struct.pack('<HHI', 8, 0, key) + struct.pack('<HBBI', 8, 0, kind, data)
    if flags & 0x01:      # sparse
        table = b''.join(struct.pack('<HH', index, offsets[index] // 4) for index in sorted(entries))
        count = len(entries)
    else:
        count = max(entries) + 1
        if flags & 0x02:  # 16-bit offsets
            table = b''.join(
                struct.pack('<H', offsets[index] // 4 if index in offsets else 0xFFFF)
                for index in range(count)
            )
            table += b'\x00' * (-len(table) % 4)
        else:
            table = b''.join(
                struct.pack('<I', offsets.get(index, 0xFFFFFFFF)) for index in range(count)
            )
    start = header + len(table)
    return struct.pack(
        '<HHIBBHII', 0x0201, header, start + len(blobs), number, flags, 0, count, start
    ) + config + table + blobs


def _table(values, types, keys, chunks, utf8=True, package=0x7F, name='com.example'):
    type_pool, key_pool = _pool(types, utf8), _pool(keys, False)
    header = 288
    body = type_pool + key_pool + b''.join(chunks)
    package_chunk = struct.pack('<HHII', 0x0200, header, header + len(body), package)
    package_chunk += name.encode('utf-16-le').ljust(256, b'\x00')
    package_chunk += struct.pack('<IIIII', header, len(types), header + len(type_pool), len(keys), 0)
    package_chunk += body
    value_pool = _pool(values, utf8)
    return struct.pack('<HHII', 0x0002, 12, 12 + len(value_pool) + len(package_chunk), 1) + value_pool + package_chunk


class ResourceTableTests(unittest.TestCase):
    def table(self, **options):
        # types: 1 string, 2 id, 3 dimen
        strings = _type(1, {0: (0, 0x03, 1), 2: (1, 0x03, 0)})
        french = _type(1, {0: (0, 0x03, 2)}, config=b'\x00\x00\x00\x00fr')
        ids = _type(2, {5: (2, 0x12, 0), 70: (3, 0x12, 0)}, flags=options.get('flags', 0))
        dimens = _type(3, {0: ('compact', 4, 0x05, (16 << 8) | 1), 1: (5, 0x01, 0x7F010002)})
        return resources.ResourceTable(_table(
            ['Hello', 'My App', 'Mon appli'], ['string', 'id', 'dimen'],
            ['app_name', 'greeting', 'toolbar', 'title', 'margin', 'alias'],
            [french, strings, ids, dimens], utf8=options.get('utf8', True),
        ))

    def test_names(self):
        for utf8 in (True, False):
            table = self.table(utf8=utf8)
            self.assertEqual(table.name(0x7F010000), ('string', 'app_name'))
            self.assertEqual(table.name(0x7F010002), ('string', 'greeting'))
            self.assertEqual(table.name(0x7F020005), ('id', 'toolbar'))
            self.assertEqual(table.reference(0x7F020046), '@id/title')
            # a hole in the entry table, an entry past its end, another package
            self.assertIsNone(table.name(0x7F010001))
            self.assertIsNone(table.name(0x7F0200FF))
            self.assertIsNone(table.name(0x7E010000))
            self.assertIsNone(table.name(0x7F090000))

    def test_sparse_and_short_offset_tables(self):
        for flags in (0x01, 0x02):
            table = self.table(flags=flags)
            self.assertEqual(table.name(0x7F020005), ('id', 'toolbar'))
            self.assertEqual(table.name(0x7F020046), ('id', 'title'))
            self.assertIsNone(table.name(0x7F020006))

    def test_values_come_from_the_default_configuration(self):
        table = self.table()
        self.assertEqual(table.value(0x7F010000), 'My App')      # not 'Mon appli'
        self.assertEqual(table.value(0x7F010002), 'Hello')
        self.assertEqual(table.value(0x7F030000), '16dp')         # a compact entry
        self.assertEqual(table.value(0x7F030001), '@string/greeting')

    def test_every_entry_is_listed_once(self):
        self.assertEqual(
            [(hex(number), kind, name) for number, kind, name in self.table().entries()],
            [('0x7f010000', 'string', 'app_name'), ('0x7f010002', 'string', 'greeting'),
             ('0x7f020005', 'id', 'toolbar'), ('0x7f020046', 'id', 'title'),
             ('0x7f030000', 'dimen', 'margin'), ('0x7f030001', 'dimen', 'alias')],
        )

    def test_a_damaged_table_gives_no_names_instead_of_failing(self):
        data = bytearray(_table(['x'], ['id'], ['a'], [_type(1, {0: (0, 0x12, 0)})]))
        with self.assertRaises(ValueError):
            resources.ResourceTable(b'\x00' * 40)
        table = resources.ResourceTable(bytes(data[:-6]))   # the last chunk cut short
        self.assertIsNone(table.name(0x7F010000))

    def test_references_in_decoded_xml(self):
        xml = '<a android:label="@7F010000" b="?7F020005" c="@7F0900AA" d="@android:01030005" e="text @7F010000"/>'
        named = resources.name_references(xml, self.table())
        self.assertIn('android:label="@string/app_name"', named)
        self.assertIn('b="?id/toolbar"', named)
        self.assertIn('c="@7F0900AA"', named)             # not in the table: as it was
        self.assertIn('d="@android:style/Theme', named)   # a framework style by name
        self.assertIn('e="text @7F010000"', named)        # only whole attribute values


class ResourceCommentTests(unittest.TestCase):
    def test_numbers_that_are_ids_get_their_name(self):
        from dadguard.decompiler import util

        asked = []

        def lookup(number):
            asked.append(number)
            return {0x7F020005: ('id', 'toolbar'), 0x7F0B0001: ('style', 'Theme.App*/x')}.get(number)

        util.set_resource_names(lookup)
        try:
            self.assertEqual(util.resource_comment(0x7F020005), ' /* R.id.toolbar */')
            # a name cannot end the comment it is written in
            self.assertEqual(util.resource_comment(0x7F0B0001), ' /* R.style.Theme_App* /x */')
            self.assertEqual(util.resource_comment(0x7F020006), '')
            # not asked about what cannot be an id
            for value in (0, 7, -1, 0x01030005, 0x7F000001, True, 'x', 2.0):
                self.assertEqual(util.resource_comment(value), '')
            self.assertEqual(asked, [0x7F020005, 0x7F0B0001, 0x7F020006])
        finally:
            util.set_resource_names(None)
        self.assertEqual(util.resource_comment(0x7F020005), '')


if __name__ == '__main__':
    unittest.main()
