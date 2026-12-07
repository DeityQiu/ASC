"""export and grep: every class of an APK, in worker processes."""
import os
from pathlib import Path
import tempfile
import unittest
import zipfile

from droidasc.asc_client import export

CORPUS = Path(__file__).resolve().parent / 'corpus'


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.apk = str(cls.dir / 'app.apk')
        with zipfile.ZipFile(cls.apk, 'w', zipfile.ZIP_DEFLATED) as out:
            out.writestr('classes.dex', (CORPUS / 'corpus.dex').read_bytes())
            # the same classes again: written once
            out.writestr('classes2.dex', (CORPUS / 'corpus.dex').read_bytes())
            out.writestr('res/raw/note.txt', b'plain file')
            out.writestr('res/raw/Note.txt', b'another, the name differs in case')
            out.writestr('assets/skipped.bin', b'not a resource')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_sources_and_resources_are_written(self):
        out = self.dir / 'out'
        result = export.export(self.apk, str(out), threads=3)
        self.assertEqual(result['failed'], [])
        sources = sorted(
            path.relative_to(out / 'sources').as_posix()
            for path in (out / 'sources').rglob('*.java')
        )
        # top-level classes only: member classes are inside their outer class
        self.assertIn('corpus/Control.java', sources)
        self.assertIn('corpus/Flow.java', sources)
        self.assertFalse([name for name in sources if '$' in name and name.startswith('corpus/Flow$')])
        self.assertEqual(result['classes'], len(sources))
        text = (out / 'sources' / 'corpus' / 'Flow.java').read_text(encoding='utf-8')
        self.assertIn('package corpus;', text)
        self.assertIn('enum Dir {', text)
        self.assertTrue(text.endswith('\n'))
        # both resource files are there whatever the file system does with case
        written = sorted(path.name for path in (out / 'res' / 'raw').iterdir())
        self.assertEqual(len(written), 2)
        self.assertEqual(result['resources'], 2)
        self.assertEqual(
            sorted((out / 'res' / 'raw' / name).read_bytes() for name in written),
            [b'another, the name differs in case', b'plain file'],
        )
        self.assertFalse((out / 'assets').exists())
        self.assertFalse((out / 'export-errors.txt').exists())

    def test_prefix_and_switches(self):
        out = self.dir / 'only'
        result = export.export(self.apk, str(out), prefix='Lcorpus/Con', threads=2, res=False)
        self.assertEqual(
            [path.name for path in (out / 'sources').rglob('*.java')], ['Control.java']
        )
        self.assertEqual(result['classes'], 1)
        self.assertFalse((out / 'res').exists())
        none = self.dir / 'none'
        result = export.export(self.apk, str(none), threads=2, sources=False)
        self.assertEqual(result['classes'], 0)
        self.assertFalse((none / 'sources').exists())

    def test_a_bare_dex_exports_too(self):
        out = self.dir / 'dex'
        result = export.export(str(CORPUS / 'corpus.dex'), str(out), threads=2)
        self.assertTrue((out / 'sources' / 'corpus' / 'Basics.java').exists())
        self.assertEqual(result['resources'], 0)

    def test_names_a_file_system_cannot_take(self):
        self.assertEqual(
            export.source_path('o', 'Lcom/x/Main;'), os.path.join('o', 'sources', 'com', 'x', 'Main.java')
        )
        path = export.source_path('o', 'La/con/b:c*;')
        self.assertEqual(path, os.path.join('o', 'sources', 'a', 'con_', 'b_c_.java'))
        long_name = export.source_path('o', 'La/%s;' % ('x' * 400))
        self.assertLess(len(os.path.basename(long_name).encode('utf-8')), 255)
        self.assertNotEqual(long_name, export.source_path('o', 'La/%s;' % ('x' * 399 + 'y')))

    def test_a_name_is_written_once(self):
        target = str(self.dir / 'once' / 'A.java')
        self.assertTrue(export._write_new(target, 'first', 'La;'))
        self.assertFalse(export._write_new(target, 'second', 'La;'))
        self.assertEqual(Path(target).read_text(), 'first\n')

    def test_case_colliding_package_directories_preserve_all_files(self):
        root = self.dir / 'case_pkg'
        # Reproduce the exact race order: La/b; creates lowercase `sources/a/`,
        # then LA/a; writes into `sources/A/a.java`, then La/a; writes `sources/a/a.java`.
        cases = [
            ('La/b;', 'class b in a'),
            ('LA/a;', 'class a in A'),
            ('La/a;', 'class a in a'),
            ('LA/A;', 'class A in A'),
            ('La/A;', 'class A in a'),
        ]
        for desc, body in cases:
            self.assertTrue(
                export._write_new(export.source_path(str(root), desc), body, desc, root=str(root)),
                desc,
            )
        for desc, body in cases:
            self.assertFalse(
                export._write_new(export.source_path(str(root), desc), 'dup', desc, root=str(root)),
                desc,
            )
        java_files = list((root / 'sources').rglob('*.java'))
        self.assertEqual(len(java_files), 5)
        self.assertEqual(
            sorted(f.read_text() for f in java_files),
            sorted(body + '\n' for _, body in cases),
        )

    def test_grep(self):
        found = list(export.grep(self.apk, 'synchronized (', threads=3))
        self.assertEqual(found[-1], (None, []))
        classes = {name for name, _ in found[:-1]}
        self.assertIn('Lcorpus/Control;', classes)
        lines = dict(found[:-1])['Lcorpus/Control;']
        self.assertTrue(all(hit and 'synchronized (' in text for _, text, hit in lines))
        # the same class in the second DEX is reported for it as well
        self.assertEqual([name for name, _ in found[:-1]].count('Lcorpus/Control;'), 2)

    def test_grep_options(self):
        found = list(export.grep(
            self.apk, r'SYNCHRONIZED \(\w+\)', regex=True, ignore_case=True,
            prefix='Lcorpus/Basics', threads=2, context=1,
        ))[:-1]
        self.assertEqual({name for name, _ in found}, {'Lcorpus/Basics;'})
        lines = found[0][1]
        self.assertTrue(any(hit for _, _, hit in lines))
        self.assertTrue(any(not hit for _, _, hit in lines))   # the context
        numbers = [number for number, _, _ in lines]
        self.assertEqual(numbers, sorted(numbers))
        with self.assertRaises(Exception):
            list(export.grep(self.apk, '(', regex=True))
        self.assertEqual(list(export.grep(self.apk, 'no such text anywhere', threads=2)), [(None, [])])


if __name__ == '__main__':
    unittest.main()
