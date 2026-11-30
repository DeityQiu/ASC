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


if __name__ == '__main__':
    unittest.main()
