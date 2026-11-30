"""Other names and comments: a mapping file, and what a reader gives."""
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

from droidasc.asc_client import names as nm
from droidasc.asc_client.asc_handler import AscHandler

CORPUS = Path(__file__).resolve().parent / 'corpus'


def _source(names, descriptor='Lcorpus/Control;', dex='corpus.dex'):
    handler = AscHandler()
    handler.names = names
    return handler.getclass((CORPUS / dex).read_bytes(), descriptor)


class TargetTests(unittest.TestCase):
    def test_what_a_person_types(self):
        self.assertEqual(nm.parse_target('com.a.B'), ('class', 'Lcom/a/B;'))
        self.assertEqual(nm.parse_target('Lcom/a/B;'), ('class', 'Lcom/a/B;'))
        self.assertEqual(nm.parse_target('Lcom/a/B;->c:I'), ('field', 'Lcom/a/B;', 'c', 'I'))
        self.assertEqual(
            nm.parse_target('com.a.B->d(I Ljava/lang/String;)V'),
            ('method', 'Lcom/a/B;', 'd', '(ILjava/lang/String;)V'),
        )
        names = nm.Names()
        with self.assertRaises(ValueError):
            names.rename(nm.parse_target('Lcom/a/B;->c'), 'x')        # which c?
        with self.assertRaises(ValueError):
            names.rename(nm.parse_target('Lcom/a/B;->c:I'), 'not valid')


class RenameTests(unittest.TestCase):
    def names(self):
        names = nm.Names()
        names.rename(nm.parse_target('corpus.Control'), 'app.flow.Controller')
        names.rename(nm.parse_target('Lcorpus/Control;->count:I'), 'counter')
        names.rename(nm.parse_target('Lcorpus/Control;->fetch(I)Ljava/lang/String;'), 'download')
        names.rename(nm.parse_target('Lcorpus/Control$Level;'), 'Priority')
        names.rename(nm.parse_target('Lcorpus/Control$Level;->weight:I'), 'cost')
        names.rename(nm.parse_target('Lcorpus/Control$Level;->LOW:Lcorpus/Control$Level;'), 'MINOR')
        return names

    def test_a_class_is_declared_and_referred_to_by_its_other_name(self):
        source = _source(self.names())
        self.assertTrue(source.startswith('package app.flow;\npublic class Controller {'))
        self.assertIn('    public Controller()\n', source)
        # a member class keeps its place, under its new simple name
        self.assertIn('public enum Priority {', source)
        self.assertIn('app.flow.Controller.Priority.valueOf(', source)
        self.assertNotIn('corpus.Control', source)
        self.assertNotIn('Level', source)

    def test_the_members_of_a_renamed_class_stay_its_members(self):
        names = nm.Names()
        names.rename(nm.parse_target('corpus.Control'), 'app.flow.Controller')
        source = _source(names)
        self.assertIn('    public enum Level {', source)
        self.assertIn('app.flow.Controller.Level.valueOf(', source)
        self.assertNotIn('corpus.Control', source)

    def test_a_simple_name_keeps_the_class_where_it_is(self):
        names = nm.Names()
        names.rename_class('Lcom/a/b;', 'Parser')
        self.assertEqual(names.cls('Lcom/a/b;'), 'Lcom/a/Parser;')
        names.rename_class('Lcom/a/b$c;', 'State')
        self.assertEqual(names.cls('Lcom/a/b$c;'), 'Lcom/a/Parser$State;')
        # the outer class again: what is called a member of it follows
        names.rename_class('Lcom/a/b;', 'org.x.Reader')
        self.assertEqual(names.cls('Lcom/a/b$c;'), 'Lorg/x/Reader$State;')
        self.assertEqual(names.shown('Lcom/a/b$d;'), 'Lorg/x/Reader$d;')
        names.rename_class('Lcom/a/b;', '')
        self.assertIsNone(names.cls('Lcom/a/b;'))
        self.assertEqual(names.cls('Lcom/a/b$c;'), 'Lcom/a/b$State;')
        with self.assertRaises(ValueError):
            names.rename_class('Lcom/a/z;', 'com.a.b$State')   # taken
        with self.assertRaises(ValueError):
            names.rename_class('Lcom/a/z;', 'not a name')

    def test_a_class_named_as_a_member_is_written_as_one(self):
        # what a mapping file does: `corpus.Basics` is called a member of
        # Control, so that is where it is written, whatever the DEX says
        names = nm.Names()
        names.rename_class('Lcorpus/Basics;', 'corpus.Control$Helper')
        dex = (CORPUS / 'corpus.dex').read_bytes()
        handler = AscHandler()
        handler.names = names
        self.assertEqual(handler.member_owner(dex, 'Lcorpus/Basics;'), 'Lcorpus/Control;')
        self.assertEqual(handler.member_owner(dex, 'Lcorpus/Control$Level;'), 'Lcorpus/Control;')
        self.assertIsNone(handler.member_owner(dex, 'Lcorpus/Control;'))
        source = handler.getclass(dex, 'Lcorpus/Control;')
        self.assertRegex(source, r'\n    public static class Helper')
        self.assertIn('// member class of corpus.Control\n', handler.getclass(dex, 'Lcorpus/Basics;'))

    def test_members_everywhere_they_are_written(self):
        source = _source(self.names())
        self.assertIn('    int counter;\n', source)
        self.assertIn('this.counter', source)
        self.assertIn('this$0.counter', source)            # in an anonymous class
        self.assertNotRegex(source, r'\bcount\b')
        self.assertIn('String download(int p1) throws java.io.IOException', source)
        self.assertIn('this.download(p1)', source)
        self.assertNotRegex(source, r'\bfetch\(')
        self.assertIn('final int cost;', source)
        self.assertIn('this.cost = p3;', source)
        # an enum constant: in the header of the enum and where it is used
        self.assertIn('MINOR(1, "l"), MID(5, "m"), HIGH(9, "h");', source)
        self.assertIn('app.flow.Controller.Priority.MINOR', source)

    def test_other_classes_follow(self):
        # nothing of Basics is renamed, so nothing in it changes
        self.assertEqual(_source(self.names(), 'Lcorpus/Basics;'), _source(None, 'Lcorpus/Basics;'))

    def test_a_member_is_named_where_it_is_declared(self):
        names = nm.Names()
        names.rename(nm.parse_target('Lcorpus/Flow$Op;->ap(II)I'), 'apply')
        source = _source(names, 'Lcorpus/Flow;')
        # declared abstract in Op, overridden in the bodies of its constants,
        # called through Op
        self.assertIn('abstract int apply(int p1, int p2);', source)
        self.assertEqual(source.count(' ap('), 0)
        self.assertGreaterEqual(source.count('int apply(int p'), 3)
        self.assertIn('corpus.Flow.Op.ADD.apply(p', source)

    def test_comments(self):
        names = nm.Names()
        names.comment('Lcorpus/Control;', 'control flow samples\nsecond line')
        names.comment('Lcorpus/Control;->fetch(I)Ljava/lang/String;', 'throws for n > 3')
        names.comment('Lcorpus/Control;->count:I', 'how often')
        names.comment('Lcorpus/Control$Level;', 'three of them')
        source = _source(names)
        self.assertIn('// control flow samples\n// second line\npublic class Control {', source)
        self.assertIn('    // how often\n    int count;\n', source)
        self.assertIn('    // throws for n > 3\n    String fetch(int p1)', source)
        self.assertIn('    // three of them\n    public enum Level {', source)
        names.comment('Lcorpus/Control;->count:I', '')
        self.assertNotIn('how often', _source(names))

    def test_the_project_file(self):
        names = self.names()
        names.comment('Lcorpus/Control;', 'kept')
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'app.apk' + nm.PROJECT_SUFFIX)
            names.save(path)
            loaded = nm.Names.load(path)
            self.assertEqual(loaded.to_json(), names.to_json())
            self.assertEqual(_source(loaded), _source(names))
            self.assertIsNotNone(nm.load_for(os.path.join(tmp, 'app.apk')))
            self.assertIsNone(nm.load_for(os.path.join(tmp, 'other.apk')))
            with self.assertRaises(ValueError):
                nm.load_for(os.path.join(tmp, 'other.apk'), project=os.path.join(tmp, 'missing.json'))
        names.rename(nm.parse_target('corpus.Control'), '')
        self.assertNotIn('Lcorpus/Control;', names.classes)
        self.assertEqual(names.original_class('Lcorpus/Control$Priority;'), 'Lcorpus/Control$Level;')


class MappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.names = nm.parse_mapping(str(CORPUS / 'corpus_obfuscated_mapping.txt'))

    def test_what_the_file_says(self):
        names = self.names
        control = names.original_class('Lcorpus/Control;')
        self.assertIsNotNone(control)
        self.assertNotEqual(control, 'Lcorpus/Control;')
        self.assertEqual(names.cls(control), 'Lcorpus/Control;')
        # members are keyed by the obfuscated class and the obfuscated types
        self.assertIn('count', [new for (owner, _, kind), new in names.fields.items()
                                if owner == control and kind == 'I'])
        fetch = [key for key, new in names.methods.items() if key[0] == control and new == 'fetch']
        self.assertEqual(len(fetch), 1)
        self.assertEqual(fetch[0][2], '(I)Ljava/lang/String;')
        # `String dir(Dir)`: the file writes the parameter as corpus.Flow$Dir,
        # the key has the name that class has in the DEX
        direction = names.original_class('Lcorpus/Flow$Dir;')
        found = [key for key, new in names.methods.items() if new == 'dir']
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0][2], '(%s)Ljava/lang/String;' % direction)
        self.assertNotEqual(direction, 'Lcorpus/Flow$Dir;')

    def test_the_source_reads_as_before_obfuscation(self):
        control = self.names.original_class('Lcorpus/Control;')
        mapped = _source(self.names, control, 'corpus_obfuscated.dex')
        self.assertTrue(mapped.startswith('package corpus;\npublic class Control {'))
        for text in ('int count;', 'String fetch(int p1) throws java.io.IOException',
                     'public enum Level {', 'LOW(1, "l"), MID(5, "m"), HIGH(9, "h");',
                     'this.count', 'synchronized ('):
            self.assertIn(text, mapped)
        bare = _source(None, control, 'corpus_obfuscated.dex')
        self.assertNotIn('fetch', bare)
        self.assertNotIn('class Control', bare)

    def test_a_reader_s_names_go_first(self):
        control = self.names.original_class('Lcorpus/Control;')
        mine = nm.Names()
        mine.rename(('class', control), 'my.Name')
        mine.merge(self.names)
        self.assertEqual(mine.cls(control), 'Lmy/Name;')
        self.assertEqual(mine.cls(self.names.original_class('Lcorpus/Basics;')), 'Lcorpus/Basics;')

    def test_lines_that_are_not_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'mapping.txt')
            Path(path).write_text(
                '# compiler: R8\n'
                'com.app.Main -> a.a:\n'
                '# {"id":"sourceFile","fileName":"Main.kt"}\n'
                '    int count -> a\n'
                '    com.app.Util helper -> b\n'
                '    1:5:void run(int,com.app.Util[]):10:14 -> c\n'
                '    6:6:void com.app.Other.inlined():3:3 -> c\n'
                '    6:6:void run(int,com.app.Util[]):15 -> c\n'
                '    void <init>() -> <init>\n'
                '    void same() -> same\n'
                'com.app.Util -> a.b:\n'
                'com.app.Kept -> com.app.Kept:\n'
            )
            names = nm.parse_mapping(path)
        self.assertEqual(names.classes, {'La/a;': 'Lcom/app/Main;', 'La/b;': 'Lcom/app/Util;'})
        self.assertEqual(names.fields, {
            ('La/a;', 'a', 'I'): 'count', ('La/a;', 'b', 'La/b;'): 'helper',
        })
        self.assertEqual(names.methods, {('La/a;', 'c', '(I[La/b;)V'): 'run'})


class CommandTests(unittest.TestCase):
    def run_cli(self, *argv):
        from droidasc import cli

        saved, sys.argv = sys.argv, ['droidasc', *argv]
        out = io.StringIO()
        try:
            with redirect_stdout(out):
                cli.main()
        finally:
            sys.argv = saved
        return out.getvalue()

    def test_rename_comment_names_getclass(self):
        with tempfile.TemporaryDirectory() as tmp:
            dex = os.path.join(tmp, 'app.dex')
            Path(dex).write_bytes((CORPUS / 'corpus.dex').read_bytes())
            self.run_cli('rename', dex, 'corpus.Control', 'app.Controller')
            self.run_cli('rename', dex, 'Lcorpus/Control;->count:I', 'counter')
            self.run_cli('comment', dex, 'corpus.Control', 'read this first')
            listed = self.run_cli('names', dex)
            self.assertIn('class\tLcorpus/Control;\tLapp/Controller;', listed)
            self.assertIn('field\tLcorpus/Control;->count:I\tcounter', listed)
            self.assertIn('comment\tLcorpus/Control;\tread this first', listed)
            # asked for by either name
            for asked in ('corpus.Control', 'app.Controller'):
                source = self.run_cli('getclass', dex, asked)
                self.assertIn('// read this first\npublic class Controller {', source)
                self.assertIn('int counter;', source)
            self.run_cli('rename', dex, 'Lcorpus/Control;->count:I', '')
            self.assertIn('int count;', self.run_cli('getclass', dex, 'corpus.Control'))

    def test_mapping_option_and_import(self):
        mapping = str(CORPUS / 'corpus_obfuscated_mapping.txt')
        dex = str(CORPUS / 'corpus_obfuscated.dex')
        source = self.run_cli('getclass', dex, 'corpus.Flow', '--mapping', mapping)
        self.assertIn('public class Flow {', source)
        self.assertIn('enum Dir {', source)
        with tempfile.TemporaryDirectory() as tmp:
            copy = os.path.join(tmp, 'app.dex')
            Path(copy).write_bytes(Path(dex).read_bytes())
            said = self.run_cli('rename', copy, '--import-mapping', mapping)
            self.assertRegex(said, r'\d+ classes, \d+ fields, \d+ methods')
            self.assertIn('public class Flow {', self.run_cli('getclass', copy, 'corpus.Flow'))

    def test_export_writes_files_under_the_other_names(self):
        from droidasc.asc_client import export

        with tempfile.TemporaryDirectory() as tmp:
            result = export.export(
                str(CORPUS / 'corpus_obfuscated.dex'), tmp, threads=2, res=False,
                names=(str(CORPUS / 'corpus_obfuscated.dex'),
                       str(CORPUS / 'corpus_obfuscated_mapping.txt'), None),
            )
            self.assertEqual(result['failed'], [])
            written = Path(tmp) / 'sources' / 'corpus' / 'Control.java'
            self.assertTrue(written.exists())
            self.assertIn('public class Control {', written.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()


class MappedNestingTests(unittest.TestCase):
    """In corpus_obfuscated.dex the classes D8 made for lambdas and records
    are called `corpus.a`, `corpus.k`: that they belong inside another
    class is only in the names of the mapping file."""

    @classmethod
    def setUpClass(cls):
        cls.names = nm.parse_mapping(str(CORPUS / 'corpus_obfuscated_mapping.txt'))
        cls.dex = (CORPUS / 'corpus_obfuscated.dex').read_bytes()
        cls.handler = AscHandler()
        cls.handler.names = cls.names

    def test_member_classes_are_found_by_their_names(self):
        control = self.names.original_class('Lcorpus/Control;')
        level = self.names.original_class('Lcorpus/Control$Level;')
        self.assertEqual(self.handler.member_owner(self.dex, level), control)
        self.assertIsNone(self.handler.member_owner(self.dex, control))
        for inner, outer in (
            ('Lcorpus/Flow$Rec$$ExternalSyntheticRecord0;', 'Lcorpus/Flow$Rec;'),
            ('Lcorpus/Basics$$ExternalSyntheticLambda0;', 'Lcorpus/Basics;'),
        ):
            inner = self.names.original_class(inner)
            self.assertNotIn('$', inner)
            self.assertEqual(
                self.handler.member_owner(self.dex, inner), self.names.original_class(outer)
            )

    def test_they_are_written_inside_and_anonymous_ones_where_created(self):
        control = self.names.original_class('Lcorpus/Control;')
        source = self.handler.getclass(self.dex, control)
        plain = _source(None)
        self.assertIn('    public enum Level {', source)
        self.assertIn('corpus.Control.Level.', source)
        self.assertNotIn('Control$', source.replace('Control$$', ''))
        # (as many anonymous classes written in place as without obfuscation)
        self.assertGreater(plain.count(') { // '), 0)
        self.assertEqual(source.count(') { // '), plain.count(') { // '))

    def test_what_a_lambda_captured_goes_by_its_name(self):
        basics = self.names.original_class('Lcorpus/Basics;')
        source = self.handler.getclass(self.dex, basics)
        # a lambda held in a captured variable calls a method of the
        # class: by the name the mapping gives, as its declaration is
        for line in source.splitlines():
            if 'final java.util.function.' in line and '->' in line:
                self.assertRegex(line, r'corpus\.Basics\.\$r8\$lambda\$')

    def test_a_record_is_one_again(self):
        flow = self.names.original_class('Lcorpus/Flow;')
        source = self.handler.getclass(self.dex, flow)
        self.assertIn('record Rec(int a, String b) {', source)
        self.assertNotIn('SyntheticRecord', source)
        self.assertNotIn('$record$', source)
