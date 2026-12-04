"""Reference search against the corpus DEX: query syntax and output options."""
import io
from pathlib import Path
import contextlib
import tempfile
import unittest
import zipfile

from droidasc.asc_client.asc_handler import AscHandler

CORPUS_DEX = (Path(__file__).resolve().parent / 'corpus' / 'corpus.dex').read_bytes()


def search(find_type, find, **options):
    return AscHandler().findrefs('corpus.dex', CORPUS_DEX, find_type, find, **options)


def methods(lines):
    return sorted(line.split(' | ')[1] for line in lines)


class LiteralQueryTests(unittest.TestCase):
    """Roadmap 3.7: queries are text, not regular expressions, unless asked."""

    def test_inner_class_descriptor(self):
        # `$` used to anchor at the end of the string data and match nothing
        lines = search('type', {'type': 'Lcorpus/Basics$Color;'})
        self.assertIn('Lcorpus/Basics$Color;->valueOf', methods(lines))
        self.assertTrue(all('Basics$Color;' in line for line in lines))

    def test_regex_metacharacters_are_ordinary_text(self):
        self.assertEqual(methods(search('type', {'type': '[I'})),
                         ['Lcorpus/Basics;-><clinit>', 'Lcorpus/Basics;->arrays',
                          'Lcorpus/Control;->jagged', 'Lcorpus/Control;->sameItems',
                          'Lcorpus/Flow$Maps;-><clinit>', 'Lcorpus/Flow;->instance'])
        for text in ('(', ')', '[', '*', '+', '?', '.*', 'a|b', '\\'):
            with self.subTest(text=text):
                search('string', {'string': text})  # must not raise

    def test_dot_is_not_a_wildcard(self):
        self.assertEqual(methods(search('string', {'string': 'a='})), ['Lcorpus/Basics;->concat'])
        self.assertEqual(search('string', {'string': 'a.'}), [])

    def test_regex_is_opt_in(self):
        lines = search('string', {'string': '^(fin|a=)$'}, regex=True)
        self.assertEqual(methods(lines), ['Lcorpus/Basics;->concat', 'Lcorpus/Basics;->tryit'])
        self.assertEqual(search('string', {'string': '^(fin|a=)$'}), [])

    def test_regex_is_applied_per_string(self):
        # the string table is one run of bytes; anchors mean the ends of a
        # string and a wildcard must not glue neighbouring strings together
        self.assertEqual(methods(search('string', {'string': '^fin$'}, regex=True)),
                         ['Lcorpus/Basics;->tryit'])
        self.assertEqual(search('string', {'string': '^in$'}, regex=True), [])
        self.assertEqual(search('string', {'string': 'fin.+a='}, regex=True), [])
        self.assertTrue(search('string', {'string': '.*'}, regex=True))

    def test_match_cannot_start_on_the_length_prefix(self):
        from droidasc.asc_core.findrefs.locator.string_locator import StringLocator
        from droidasc.asc_core.utils.tinydex import DEX
        from dex_fixture import make_dex

        dex = bytes(make_dex())
        # "token" (length 5) is stored as 05 't' 'o' 'k' 'e' 'n' 00
        self.assertIn(b'\x05token\x00', dex)
        locator = StringLocator(DEX.parse(memoryview(dex), 'fixture.dex'))
        self.assertEqual(locator.locate('token'), {5})
        self.assertEqual(locator.locate('\x05token'), set())
        self.assertEqual(locator.locate('\x05'), set())


class OutputTests(unittest.TestCase):
    QUERY = {'method': {'class': ['Ljava/lang/StringBuilder;', True], 'method': 'append'}}

    def test_overloads_are_listed_once_without_signatures(self):
        # roadmap 3.8: three append overloads printed the same name three times
        line = next(line for line in search('method', self.QUERY) if '->concat' in line)
        self.assertEqual(
            line, 'corpus.dex | Lcorpus/Basics;->concat | matched=(Ljava/lang/StringBuilder;->append)')

    def test_signatures_tell_overloads_apart(self):
        line = next(line for line in search('method', self.QUERY, signatures=True)
                    if '->concat' in line)
        self.assertTrue(line.startswith(
            'corpus.dex | Lcorpus/Basics;->concat(ILjava/lang/String;J)Ljava/lang/String; | '))
        for descriptor in ('append(I)', 'append(J)', 'append(Ljava/lang/String;)'):
            self.assertIn(descriptor, line)

    def test_class_hierarchy_queries(self):
        # roadmap 3.9
        self.assertEqual(
            search('extends', {'extends': 'Ljava/lang/Enum;'}),
            ['corpus.dex | Lcorpus/Basics$Color;', 'corpus.dex | Lcorpus/Control$Level;',
             'corpus.dex | Lcorpus/Flow$Dir;', 'corpus.dex | Lcorpus/Flow$Op;'])
        implementers = search('impl', {'impl': 'Ljava/lang/Runnable;'})
        self.assertIn('corpus.dex | Lcorpus/Basics;', implementers)
        self.assertEqual(search('extends', {'extends': 'Lno/such/Type;'}), [])


class CommandLineTests(unittest.TestCase):
    def run_cli(self, *argv):
        from droidasc import cli
        import sys
        from unittest import mock

        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / 'corpus.apk'
            with zipfile.ZipFile(apk, 'w') as archive:
                archive.writestr('classes.dex', CORPUS_DEX)
            out = io.StringIO()
            args = ['droidasc', 'findrefs', '--threads', '1']
            args += [str(apk) if arg == 'APK' else arg for arg in argv]
            with mock.patch.object(sys, 'argv', args), contextlib.redirect_stdout(out):
                cli.main()
            return out.getvalue().splitlines()

    def test_dotted_type_names_and_exact_member_names(self):
        lines = self.run_cli('APK', 'type', 'corpus.Basics$Color')
        self.assertTrue(lines)
        self.assertTrue(all('Lcorpus/Basics$Color;' in line for line in lines))

        fuzzy = self.run_cli('APK', 'field', 'ARR')
        self.assertEqual(fuzzy, ['classes.dex | Lcorpus/Basics;-><clinit> | '
                                 'matched=(Lcorpus/Basics;->ARR; Lcorpus/Basics;->SARR)'])
        exact = self.run_cli('APK', 'field', 'ARR', '--exact')
        self.assertEqual(exact, ['classes.dex | Lcorpus/Basics;-><clinit> | '
                                 'matched=(Lcorpus/Basics;->ARR)'])

    def test_hierarchy_and_regex_flags(self):
        self.assertEqual(self.run_cli('APK', 'extends', 'java.lang.Enum'),
                         ['classes.dex | Lcorpus/Basics$Color;',
                          'classes.dex | Lcorpus/Control$Level;',
                          'classes.dex | Lcorpus/Flow$Dir;', 'classes.dex | Lcorpus/Flow$Op;'])
        self.assertEqual(
            sorted(line.split(' | ')[1] for line in self.run_cli('--regex', 'APK', 'string', '^fin$')),
            ['Lcorpus/Basics;->tryit'])


class MetadataStringSearchTests(unittest.TestCase):
    """Roadmap P4: string search covers static_values_off and source-visible annotations."""

    def test_static_field_string_initializer_is_searchable(self):
        lines = search('string', {'string': '中文'})
        self.assertEqual(
            lines,
            ['corpus.dex | Lcorpus/Basics;->CS | matched=(hello\n"q" 中文 😀)'],
        )
        sig_lines = search('string', {'string': '中文'}, signatures=True)
        self.assertEqual(
            sig_lines,
            ['corpus.dex | Lcorpus/Basics;->CS:Ljava/lang/String; | matched=(hello\n"q" 中文 😀)'],
        )
        raw_lines = search('string', {'string': '中文'}, aggregate=False)
        self.assertEqual(
            raw_lines,
            ['corpus.dex | Lcorpus/Basics;->CS:Ljava/lang/String; | matched=(hello\n"q" 中文 😀) | occurrence=0'],
        )

    def test_method_class_and_default_annotations_are_searchable_but_dalvik_system_is_not(self):
        # @Rt(s = "q\"\n", ...) on Basics.annotated()
        self.assertEqual(
            search('string', {'string': 'q"\n'}),
            ['corpus.dex | Lcorpus/Basics;->annotated | matched=(q"\n)'],
        )
        # @interface Rt { String s() default "d"; } via dalvik.annotation.AnnotationDefault
        def_lines = search('string', {'string': '^d$'}, regex=True)
        self.assertIn('corpus.dex | Lcorpus/Basics$Rt;->s | matched=(d)', def_lines)
        # @kotlin.Metadata(d2 = {..., "padded", ...}) on class corpus.Named
        cls_lines = search('string', {'string': '^padded$'}, regex=True)
        self.assertEqual(cls_lines, ['corpus.dex | Lcorpus/Named; | matched=(padded)'])
        # dalvik.annotation.Signature chunks must NOT be returned as user string literals
        self.assertEqual(search('string', {'string': 'Ljava/util/List<'}), [])
        # Annotation attribute names (e.g. `sh` in `@Rt(..., sh = -300)`) must NOT match as string values
        self.assertEqual(search('string', {'string': '^sh$'}, regex=True), [])

    def test_field_and_parameter_annotation_strings_are_searchable(self):
        import hashlib
        import struct
        import zlib
        from dex_fixture import uleb

        strings = sorted(
            [
                b'<init>',
                b'I',
                b'LTag;',
                b'Ljava/lang/Object;',
                b'Lp/C;',
                b'V',
                b'VI',
                b'f',
                b'field_anno_val',
                b'm',
                b'param_anno_val',
                b'value',
            ]
        )
        sidx = {s: i for i, s in enumerate(strings)}
        types = sorted([b'I', b'LTag;', b'Ljava/lang/Object;', b'Lp/C;', b'V'])
        tidx = {t: i for i, t in enumerate(types)}
        protos = [(b'V', b'V', ()), (b'VI', b'V', (b'I',))]
        fields = [(b'Lp/C;', b'I', b'f')]
        methods_tbl = [(b'Lp/C;', 1, b'm')]

        buf = bytearray(112)
        secs = [(0x0000, 1, 0)]

        def add_sec(kind, cnt, payload, align=4):
            if align > 1:
                buf.extend(b'\0' * (-len(buf) % align))
            off = len(buf)
            buf.extend(payload)
            secs.append((kind, cnt, off))
            return off

        s_ids = add_sec(0x0001, len(strings), b'\0' * (4 * len(strings)))
        t_ids = add_sec(0x0002, len(types), b''.join(struct.pack('<I', sidx[t]) for t in types))
        p_ids = add_sec(0x0003, len(protos), b'\0' * (12 * len(protos)))
        f_ids = add_sec(0x0004, len(fields), struct.pack('<HHI', tidx[b'Lp/C;'], tidx[b'I'], sidx[b'f']))
        m_ids = add_sec(0x0005, len(methods_tbl), struct.pack('<HHI', tidx[b'Lp/C;'], 1, sidx[b'm']))
        c_defs = add_sec(0x0006, 1, b'\0' * 32)
        buf.extend(b'\0' * (-len(buf) % 4))
        data_off = len(buf)

        tlist_off = add_sec(0x1001, 1, struct.pack('<IH', 1, tidx[b'I']) + b'\0\0', align=4)
        struct.pack_into('<III', buf, p_ids, sidx[b'V'], tidx[b'V'], 0)
        struct.pack_into('<III', buf, p_ids + 12, sidx[b'VI'], tidx[b'V'], tlist_off)

        s_blob = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
        s_off = add_sec(0x2002, len(strings), s_blob, align=1)
        for i, s in enumerate(strings):
            struct.pack_into('<I', buf, s_ids + 4 * i, s_off)
            s_off += len(uleb(len(s))) + len(s) + 1

        def enc_str_ann(val_s):
            sid = sidx[val_s]
            return (
                b'\x01'  # VISIBILITY_RUNTIME
                + uleb(tidx[b'LTag;'])
                + uleb(1)
                + uleb(sidx[b'value'])
                + bytes([0x17, sid])
            )

        a1 = enc_str_ann(b'field_anno_val')
        a2 = enc_str_ann(b'param_anno_val')
        ann1_off = add_sec(0x2004, 2, a1 + a2, align=1)
        ann2_off = ann1_off + len(a1)

        aset_f = struct.pack('<II', 1, ann1_off)
        aset_p = struct.pack('<II', 1, ann2_off)
        aset_f_off = add_sec(0x1003, 2, aset_f + aset_p, align=4)
        aset_p_off = aset_f_off + 8
        aref_off = add_sec(0x1002, 1, struct.pack('<II', 1, aset_p_off), align=4)
        adir_off = add_sec(
            0x2006,
            1,
            struct.pack('<4I2I2I', 0, 1, 0, 1, 0, aset_f_off, 0, aref_off),
            align=4,
        )

        code_off = add_sec(0x2001, 1, struct.pack('<HHHHII', 2, 2, 0, 0, 0, 1) + b'\x0e\x00', align=4)
        cdata = uleb(0) + uleb(1) + uleb(0) + uleb(1) + uleb(0) + uleb(0x0001) + uleb(0) + uleb(0x0001) + uleb(code_off)
        cdata_off = add_sec(0x2000, 1, cdata, align=1)

        struct.pack_into(
            '<8I', buf, c_defs,
            tidx[b'Lp/C;'], 0x0001, tidx[b'Ljava/lang/Object;'], 0, 0xFFFFFFFF, adir_off, cdata_off, 0,
        )
        buf.extend(b'\0' * (-len(buf) % 4))
        map_off = len(buf)
        secs.append((0x1000, 1, map_off))
        buf.extend(struct.pack('<I', len(secs)))
        for k, c, o in sorted(secs, key=lambda x: x[2]):
            buf.extend(struct.pack('<HHII', k, 0, c, o))
        buf[:8] = b'dex\n035\0'
        struct.pack_into('<6I', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
        struct.pack_into(
            '<14I', buf, 56,
            len(strings), s_ids, len(types), t_ids, len(protos), p_ids,
            len(fields), f_ids, len(methods_tbl), m_ids, 1, c_defs,
            len(buf) - data_off, data_off,
        )
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
        dex_bytes = bytes(buf)

        h = AscHandler()
        self.assertEqual(
            h.findrefs('test.dex', dex_bytes, 'string', {'string': 'field_anno_val'}),
            ['test.dex | Lp/C;->f | matched=(field_anno_val)'],
        )
        self.assertEqual(
            h.findrefs('test.dex', dex_bytes, 'string', {'string': 'param_anno_val'}, signatures=True),
            ['test.dex | Lp/C;->m(I)V | matched=(param_anno_val)'],
        )


if __name__ == '__main__':
    unittest.main()
