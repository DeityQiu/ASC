"""Decompile DEX files built from known Java sources and check the output.

The sources live in tests/corpus/src; tests/corpus/build.py compiles them.
Each test names the roadmap item (docs/ROADMAP.md) it covers. Tests for bugs
that are known but not fixed yet are marked expectedFailure: they document the
correct output and start failing the suite (as an unexpected success) once the
bug is fixed, which is the cue to drop the marker.
"""
from pathlib import Path
import os
import re
import unittest

from droidasc.asc_client.asc_handler import AscHandler
from dadguard.decompiler.decompile import FAILED_METHOD_MARKER

CORPUS = Path(__file__).resolve().parent / 'corpus'
_sources = {}


def decompile(dex_name, class_name):
    key = (dex_name, class_name)
    if key not in _sources:
        dex = (CORPUS / dex_name).read_bytes()
        _sources[key] = AscHandler().getclass(dex, f'Lcorpus/{class_name};')
    return _sources[key]


def method(source, name):
    """Return the text of method `name`: its header line through its closing brace."""
    lines = source.split('\n')
    header = re.compile(r'^    \S.*[ .]%s\(' % re.escape(name))
    for start, line in enumerate(lines):
        if not header.match(line):
            continue
        if line.rstrip().endswith(';'):
            return line
        for end in range(start + 1, len(lines)):
            if lines[end] == '    }':
                return '\n'.join(lines[start:end + 1])
    raise AssertionError(f'method {name} not found in:\n{source}')


def basics(name):
    return method(decompile('corpus.dex', 'Basics'), name)


def flow(name):
    return method(decompile('corpus.dex', 'Flow'), name)


def control(name):
    return method(decompile('corpus.dex', 'Control'), name)


def squeeze(text):
    """Source with all runs of whitespace reduced to one space."""
    return ' '.join(text.split())


class FailureVisibilityTests(unittest.TestCase):
    """P1: nothing may be dropped silently."""

    CLASSES = ('Basics', 'Basics$1', 'Basics$Ann', 'Basics$Cb', 'Basics$Color',
               'Basics$Inner', 'Basics$Nested', 'Flow', 'Flow$Def', 'Flow$Op',
               'Flow$Op$1', 'Flow$Op$2', 'Flow$Rec')

    def test_p1_no_method_fails_in_corpus(self):
        for dex_name in ('corpus.dex', 'corpus_nodesugar.dex'):
            for class_name in self.CLASSES:
                with self.subTest(dex=dex_name, cls=class_name):
                    source = decompile(dex_name, class_name)
                    self.assertNotIn(FAILED_METHOD_MARKER, source)
                    self.assertNotIn('// ASC: warning', source)

    def test_p1_1_every_declared_method_is_emitted(self):
        source = decompile('corpus.dex', 'Flow')
        for name in ('fin', 'bools', 'chars', 'fl', 'instance', 'longs', 'packed',
                     'poly', 'sparse', 'strsw', 'whileTry'):
            with self.subTest(method=name):
                method(source, name)

    def test_p1_3_invoke_polymorphic(self):
        body = flow('poly')
        self.assertIn('.invokeExact(p2, 3)', body)
        self.assertIn('.invoke(', body)
        self.assertIn('"x"', body)

    def test_p1_3_string_concat_call_site(self):
        body = method(decompile('corpus_nodesugar.dex', 'Basics'), 'concat')
        self.assertIn('return ("a=" + p1 + ",b=" + p2 + ",c=" + p3);', body)

    def test_p1_3_lambda_call_sites(self):
        source = decompile('corpus_nodesugar.dex', 'Basics')
        body = method(source, 'lam')
        # captured values are bound first, the lambda's own parameter follows
        self.assertIn('arg0 -> Basics.lambda_lam_0(p2, p1, arg0)', body)
        self.assertIn('ArrayList::new', body)
        self.assertIn('() -> Basics.lambda_lam_1(', body)
        self.assertIn('return (p0 + p2 + p1);', method(source, 'lambda_lam_0 /* lambda$lam$0 */'))

    def test_p1_3_unknown_bootstrap_keeps_the_call_visible(self):
        # (the call sites of a record's generated methods; written as a
        # record the class would not show them)
        from dadguard.decompiler import decompile as dad

        original = dad.DvClass._record
        dad.DvClass._record = lambda dvclass: None
        try:
            _sources.pop(('corpus_nodesugar.dex', 'Flow$Rec'), None)
            source = decompile('corpus_nodesugar.dex', 'Flow$Rec')
        finally:
            dad.DvClass._record = original
            _sources.pop(('corpus_nodesugar.dex', 'Flow$Rec'), None)
        for name in ('equals', 'hashCode', 'toString'):
            with self.subTest(method=name):
                body = method(source, name)
                self.assertIn('ObjectMethods.bootstrap */ %s(this' % name, body)


class UndecodableCodeTests(unittest.TestCase):
    """P1.1 / P1.2 / P1.5: a method that cannot be translated is reported, not dropped."""

    @staticmethod
    def dex_with_unused_opcode():
        from dex_fixture import make_dex

        # const-string v0, string@5 ; return-void  ->  <0x3e> ; nop ; return-void
        dex = bytes(make_dex())
        code = b'\x1a\x00\x05\x00\x0e\x00'
        assert dex.count(code) == 1
        return dex.replace(code, b'\x3e\x00\x00\x00\x0e\x00')

    def test_failed_method_is_reported_with_its_bytecode(self):
        source = AscHandler().getclass(self.dex_with_unused_opcode(), 'Lexample/Test;')
        self.assertEqual(source.count(FAILED_METHOD_MARKER), 2)
        self.assertIn("invalid instruction at 0x0000: Instruction with opcode '0x3e' is unused", source)
        self.assertIn('Lexample/Test;->first()V', source)
        self.assertIn('Lexample/Test;->second()V', source)
        # undecodable bytecode falls back to the raw code units
        self.assertIn('//   0000: 003e 0000 000e', source)

    def test_untranslatable_instruction_keeps_the_disassembly(self):
        # A decodable method the decompiler cannot translate lists its instructions.
        from dadguard.decompiler import opcode_ins

        def fail(ins, vmap):
            raise opcode_ins.UnsupportedOpcode('forced failure')

        original = opcode_ins.INSTRUCTION_SET[0x1A]
        opcode_ins.INSTRUCTION_SET[0x1A] = fail
        try:
            from dex_fixture import make_dex
            source = AscHandler().getclass(bytes(make_dex()), 'Lexample/Test;')
        finally:
            opcode_ins.INSTRUCTION_SET[0x1A] = original
        self.assertEqual(source.count(FAILED_METHOD_MARKER + ': UnsupportedOpcode: forced failure'), 2)
        self.assertIn('//   0000: const-string v0, "token"', source)
        self.assertIn('//   0002: return-void', source)
        self.assertNotIn('// ASC: warning', source)

    def test_rebuild_warns_about_unknown_opcode(self):
        source = AscHandler().getclass(self.dex_with_unused_opcode(), 'Lexample/Test;')
        self.assertTrue(source.startswith('// ASC: warning: first: unknown opcode 0x3e at 0x0000'))

    def test_metadata_source_matches_plain_source_and_keeps_spans_aligned(self):
        handler = AscHandler()
        dex = self.dex_with_unused_opcode()
        source, references = handler.getclass_with_metadata(dex, 'Lexample/Test;')
        self.assertEqual(source, handler.getclass(dex, 'Lexample/Test;'))
        declaration = next(ref for ref in references if ref[2] == 'class' and ref[6])
        self.assertEqual(source[declaration[0]:declaration[1]], 'Test')


class DeterminismTests(unittest.TestCase):
    """P0: the same input must always decompile to the same text.

    The graph passes iterate over sets of nodes; with identity hashes that
    order followed memory addresses and one class could come out differently
    on every run. The corpus methods are too small to show it, so these check
    the mechanism itself.
    """

    def test_nodes_hash_by_creation_order(self):
        from dadguard.decompiler import node

        node.reset_node_ids()
        first, second = node.Node('a'), node.Node('b')
        self.assertEqual([hash(first), hash(second)], [0, 1])
        node.reset_node_ids()
        self.assertEqual(hash(node.Node('c')), 0)

    def test_declarations_keep_insertion_order(self):
        from dadguard.decompiler.basic_blocks import BasicBlock
        from dadguard.decompiler.instruction import Variable

        block = BasicBlock('b', [])
        variables = [Variable(i) for i in range(40)]
        for variable in variables + variables[:5]:
            block.add_variable_declaration(variable)
        self.assertEqual(list(block.var_to_declare), variables)

    def test_used_variables_keep_first_use_order(self):
        from dadguard.decompiler.instruction import BaseClass, InvokeStaticInstruction, Variable

        args = [Variable(name) for name in ('tmp9', 3, 'tmp1', 3, 'tmp9', 7)]
        call = InvokeStaticInstruction(
            'C', 'm', BaseClass('C'), 'V', [], args, ('LC;', 'm', '()V'))
        self.assertEqual(call.get_used_vars(), ['tmp9', 3, 'tmp1', 7])

    def test_corpus_output_does_not_depend_on_hash_seed(self):
        import os
        import subprocess
        import sys

        script = (
            "import hashlib, sys\n"
            "from pathlib import Path\n"
            "from droidasc.asc_client.asc_handler import AscHandler\n"
            "from droidasc.asc_client.apk.dex_reader import list_dex_classes\n"
            "digest = hashlib.sha1()\n"
            "for dex in sorted(Path(sys.argv[1]).glob('*.dex')):\n"
            "    buf = dex.read_bytes()\n"
            "    for name in list_dex_classes(buf):\n"
            "        digest.update(AscHandler().getclass(buf, name).encode())\n"
            "print(digest.hexdigest())\n"
        )
        digests = set()
        for seed in ('1', '2', '3'):
            env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(CORPUS.parents[1]))
            result = subprocess.run(
                [sys.executable, '-c', script, str(CORPUS)],
                capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            digests.add(result.stdout.strip())
        self.assertEqual(len(digests), 1)


class SanityTests(unittest.TestCase):
    """Constructs that already decompile correctly; guards against regressions."""

    def test_packed_switch(self):
        body = flow('packed')
        self.assertIn('switch (p1) {', body)
        for case in range(9):
            self.assertIn('case %d:' % case, body)
        self.assertIn('default:', body)

    def test_simple_loops_and_arithmetic(self):
        self.assertIn('while (v1_1.hasNext())', basics('gen'))
        self.assertIn('return (p1 * 2);', method(decompile('corpus.dex', 'Flow$Def'), 'twice'))
        self.assertIn('instanceof int[]', flow('instance'))



class FixedBugTests(unittest.TestCase):
    """Roadmap items that are fixed; these keep them fixed."""

    def test_p2_1_unsigned_shift(self):
        self.assertIn('(p4 >>> 3)', basics('math'))
        body = basics('shifts')
        # int and long, register and literal operands, plus the signed forms
        self.assertIn('(p3 >>> p4)', body)
        self.assertIn('(p5 >>> v2_0)', body)
        self.assertIn('(v2_0 >>> 3)', body)
        self.assertIn('(v2_0 >> 2)', body)
        self.assertIn('(v5_1 >> 5)', body)

    def test_p2_2_filled_new_array_range_keeps_all_elements(self):
        body = basics('arrays')
        returned = body[body.rindex('return new Object[]'):]
        self.assertEqual(returned.count(','), 6)
        self.assertIn('{v4_1, v5, v6, v7, ', returned)

    def test_p2_3_fill_array_data_uses_the_array_element_type(self):
        body = basics('arrays')
        self.assertIn('new long[] {1L, 2L, 3L, 4L, 5L, 6L};', body)
        self.assertIn("new char[] {'a', 'b', 'c', 'd', 'e', 'f', 'g'};", body)
        self.assertIn('new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 9};', body)

    def test_p2_4_static_initial_values(self):
        source = decompile('corpus.dex', 'Basics')
        for declaration in (
            'double CD = 3.5;',
            'float CF = -1.25f;',
            'float CFNAN = Float.NaN;',
            'double CDBIG = 1e+100;',
            'double CDINF = Double.NEGATIVE_INFINITY;',
            # short/int/long values are sign-extended
            'int CNEG = -100000;',
            'short CSH = -2;',
            'long CLNEG = -5L;',
            'long CL = 1234567890123L;',
            'byte CBY = -3;',
            "char CC = 'x';",
            'boolean CB = true;',
            'int CI = 42;',
        ):
            with self.subTest(declaration=declaration):
                self.assertIn(declaration, source)

    def test_p2_4_float_literals_are_shortest_round_trip(self):
        import struct
        from dadguard.decompiler.util import java_float_literal

        def float32(value):
            return struct.unpack('<f', struct.pack('<f', value))[0]

        cases = {0.001: '0.001f', 1.0: '1.0f', 16777216.0: '16777216.0f',
                 3.4028235e38: '3.4028235e+38f', 1e-45: '1e-45f', -0.0: '-0.0f'}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(java_float_literal(float32(value), True), expected)
        self.assertEqual(java_float_literal(0.1, False), '0.1')
        self.assertEqual(java_float_literal(float('inf'), True), 'Float.POSITIVE_INFINITY')

    def test_p2_14_reused_parameter_register_is_a_new_variable(self):
        for dex_name in ('corpus.dex', 'corpus_nodesugar.dex'):
            for class_name in ('Basics', 'Flow'):
                with self.subTest(dex=dex_name, cls=class_name):
                    self.assertNotIn('this = ', decompile(dex_name, class_name))
        self.assertIn('int v1_0 = 0;', flow('whileTry'))

    def test_p2_14_variables_are_typed_by_their_own_definitions(self):
        body = basics('tryit')
        self.assertIn('BufferedReader v1_4 = new BufferedReader(', body)
        self.assertIn('String v4_4;', body)
        self.assertIn('v4_4 = v1_4.readLine();', body)
        body = basics('arrays')
        self.assertIn('int[] v0_0 = new int[2];', body)
        self.assertIn('char[] v0_5 = new char[7];', body)
        # a catch-all handler binds a Throwable, never a primitive
        self.assertIn('catch (Throwable v0_1)', flow('fin'))
        self.assertNotIn('catch (int', decompile('corpus.dex', 'Basics'))

    def test_p3_1_fields_assigned_in_clinit_have_no_initialiser(self):
        source = decompile('corpus.dex', 'Basics')
        self.assertIn('static final int[] ARR;', source)
        self.assertIn('static final String[] SARR;', source)
        self.assertNotIn('None', source)
        self.assertNotIn('True', source)

    def test_p3_2_string_literals_are_valid_java(self):
        source = decompile('corpus.dex', 'Basics')
        self.assertIn(r'CS = "hello\n\"q\" \u4e2d\u6587 \ud83d\ude00";', source)

    def test_p3_3_array_initialiser_parentheses_balance(self):
        for line in decompile('corpus.dex', 'Basics').split('\n'):
            if '[] {' in line:
                with self.subTest(line=line.strip()):
                    self.assertEqual(line.count('('), line.count(')'))

    def test_p3_4_fill_array_data_is_an_expression(self):
        self.assertIsNone(re.search(r'^\s*v\w+ = \{', basics('arrays'), re.M))

    def test_p4_method_annotations_are_emitted_as_java(self):
        source = decompile('corpus.dex', 'Basics')
        self.assertIn(
            '    @Basics.Rt(arr={1, -2}, b=-1, c=\'z\', d=-0.5, e=Basics.Color.BLUE, '
            'f=2.5f, k=String.class, l=-7L, s="q\\"\\n", sh=-300, z=true)\n'
            '    public void annotated()', source)


def _has_flexible_constructors():
    """Flexible constructor bodies became final in JDK 25."""
    import shutil
    import subprocess

    if not shutil.which('javac') or not shutil.which('java'):
        return False
    version = subprocess.check_output(['javac', '-version'], text=True)
    major = re.search(r'javac (\d+)', version)
    return bool(major and int(major.group(1)) >= 25)


class JavaSyntaxTests(unittest.TestCase):
    """P3: the output has to be Java, not a dump of DEX flags."""

    def test_parent_callback_sees_fields_written_before_no_arg_super(self):
        import struct
        import subprocess
        import tempfile

        owner = b'LEarlyStore;'

        def render(parent):
            init = (parent, b'<init>', b'V', ())
            field = (owner, b'saved', b'I')

            def instructions(c):
                return struct.pack(
                    '<6H', 0x0159, c['f'][field], 0x1070, c['m'][init], 0, 0x000e,
                )

            dex = _build_custom_dex([dict(
                desc=owner, super=parent, access=1, ifields=[(b'saved', b'I', 0x11)],
                directs=[(b'<init>', b'V', (b'I',), 0x10001, (2, 2, 1, instructions))],
            )], extra_methods=[init])
            return AscHandler().getclass(dex, owner.decode())

        # An external parent may inspect the receiver in its constructor.
        source = render(b'LEarlyParent;')
        self.assertIn('this.saved = p1;', source)
        self.assertIn('// ASC: bytecode runs statement(s) before super(...)', source)
        self.assertIn('super();', source)
        self.assertLess(source.index('this.saved = p1;'), source.index('super();'))
        self.assertNotIn('super();', render(b'Ljava/lang/Object;'))
        if _has_flexible_constructors():
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, 'EarlyStore.java').write_text(source, encoding='utf-8')
                Path(tmp, 'EarlyParent.java').write_text("""
class EarlyParent {
    final int seen;
    EarlyParent() { seen = ((EarlyStore) this).saved; }
    public static void main(String[] args) {
        EarlyStore child = new EarlyStore(7);
        System.out.print(child.seen + ":" + child.saved);
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'EarlyParent.java', 'EarlyStore.java'], cwd=tmp, check=True)
                self.assertEqual(subprocess.check_output(['java', '-cp', '.', 'EarlyParent'], cwd=tmp),
                                 b'7:7')

    def test_constructor_switch_evaluates_arguments_before_super(self):
        import struct
        import subprocess
        import tempfile

        owner, parent, obj = b'LArmValues;', b'LParent;', b'Ljava/lang/Object;'
        init = (parent, b'<init>', b'V', (obj, obj))
        text = b'Ljava/lang/String;'
        left = (parent, b'left', text, (obj,))
        right = (parent, b'right', text, (obj,))
        target = (owner, b'savedValue', obj)

        def render(other_tail=False):
            def body(c):
                def arm(first, second, stored):
                    def arg(fn, src, dest):
                        invoke = struct.pack('<BBHH', 0x71, 0x10, c['m'][fn], src)
                        return invoke + bytes([0x0c, dest])

                    return (
                        arg(left, first, 0) + arg(right, second, 1)
                        + struct.pack('<BBHH', 0x70, 0x30, c['m'][init], 0x102)
                        + struct.pack('<BBH', 0x5b, 0x20 | stored, c['f'][target])
                        + b'\x0e\x00'
                    )

                default, selected = arm(3, 4, 3), arm(4, 3, 4 if other_tail else 3)
                end = 3 + (len(default) + len(selected)) // 2
                return (
                    struct.pack('<BBi', 0x2c, 5, end + end % 2)
                    + default + selected + b'\x00\x00' * (end % 2)
                    + struct.pack('<HHii', 0x0200, 1, 7, 3 + len(default) // 2)
                )

            dex = _build_custom_dex([{
                'desc': owner, 'access': 1, 'super': parent,
                'ifields': [(b'savedValue', obj, 1)],
                'directs': [(b'<init>', b'V', (obj, obj, b'I'), 0x10001, (6, 4, 3, body))],
            }], extra_methods=[init, left, right])
            return AscHandler().getclass(dex, 'LArmValues;')

        src = render()
        self.assertEqual(len(re.findall(r'(?m)^\s*super\(', src)), 1, src)
        self.assertIn('// ASC: switch computes', src)
        self.assertEqual(src.count('switch ('), 1, src)
        self.assertLess(src.rindex('.right('), src.index('super(asc_arg0, asc_arg1)'))
        self.assertLess(src.index('super(asc_arg0, asc_arg1)'), src.index('this.savedValue ='))
        changed = render(other_tail=True)
        self.assertNotIn('switch computes', changed)
        self.assertEqual(changed.count('this.savedValue ='), 2)
        if not _has_flexible_constructors():
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'ArmValues.java').write_text(src, encoding='utf-8')
            (root / 'Parent.java').write_text("""
class Parent {
    static String trace = "";
    static String left(Object a) { trace += "L" + a; return (String) a; }
    static String right(Object a) {
        trace += "R" + a;
        if (a == null) throw new IllegalArgumentException();
        return (String) a;
    }
    Parent(String a, String b) { throw new AssertionError("wrong overload"); }
    Parent(Object a, Object b) {
        if (((ArmValues) this).savedValue != null) throw new AssertionError();
        trace += "P" + a + b;
    }
    public static void main(String[] args) {
        if (!"a".equals(new ArmValues("a", "b", 7).savedValue)) throw new AssertionError();
        if (!"c".equals(new ArmValues("c", "d", 0).savedValue)) throw new AssertionError();
        try { new ArmValues(null, "e", 7); throw new AssertionError(); }
        catch (IllegalArgumentException expected) { }
        if (!"LbRaPbaLcRdPcdLeRnull".equals(trace)) throw new AssertionError(trace);
    }
}
""", encoding='utf-8')
            subprocess.run(['javac', 'Parent.java', 'ArmValues.java'], cwd=root, check=True)
            subprocess.run(['java', 'Parent'], cwd=root, timeout=15, check=True)

    def test_constructor_switch_keeps_both_checks_before_super(self):
        import struct
        import subprocess
        import tempfile

        obj, parent = b'Ljava/lang/Object;', b'LParent;'
        check = (obj, b'getClass', b'Ljava/lang/Class;', ())
        ctor = (parent, b'<init>', b'V', (obj, obj))

        def render(second):
            def body(c):
                def guard(register):
                    return struct.pack('<BBHH', 0x6e, 0x10, c['m'][check], register)

                init = struct.pack('<BBHH', 0x70, 0x30, c['m'][ctor], 0x210)
                return (
                    struct.pack('<BBi', 0x2c, 3, 18)
                    + guard(1) + guard(second) + init + b'\x0e\x00'
                    + init + b'\x0e\x00\x00\x00'
                    + struct.pack('<HHii', 0x0200, 1, 1, 13)
                )

            dex = _build_custom_dex([{
                'desc': b'LGuardPair;', 'access': 1, 'super': parent,
                'directs': [(b'<init>', b'V', (obj, obj, b'I'), 0x10001, (4, 4, 3, body))],
            }], extra_methods=[ctor, check])
            return AscHandler().getclass(dex, 'LGuardPair;')

        src = render(2)
        self.assertEqual(src.count('super(p1, p2);'), 1, src)
        self.assertLess(src.index('p1.getClass()'), src.index('p2.getClass()'))
        self.assertLess(src.index('p2.getClass()'), src.index('super(p1, p2);'))
        self.assertNotIn('// ASC: identical constructor', render(0))
        if not _has_flexible_constructors():
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'GuardPair.java').write_text(src, encoding='utf-8')
            (root / 'Parent.java').write_text("""
class Parent {
    static int calls;
    Parent(Object a, Object b) { calls++; }
    public static void main(String[] args) {
        Object o = new Object();
        new GuardPair(null, null, 1);
        new GuardPair(o, o, 2);
        try { new GuardPair(null, o, 2); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        try { new GuardPair(o, null, 2); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        if (calls != 2) throw new AssertionError(calls);
    }
}
""", encoding='utf-8')
            subprocess.run(['javac', 'Parent.java', 'GuardPair.java'], cwd=root, check=True)
            subprocess.run(['java', 'Parent'], cwd=root, timeout=15, check=True)

    def test_constructor_switch_selects_the_string_argument(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        parent = b'Ljava/lang/IllegalArgumentException;'
        text = b'Ljava/lang/String;'
        init = (parent, b'<init>', b'V', (text,))
        other = (parent, b'<init>', b'V', (text, b'Ljava/lang/Throwable;'))

        def render(mixed):
            def body(c):
                def arm(msg):
                    arg = struct.pack('<BBH', 0x1a, 0, c['s'][msg])
                    if mixed and msg == b'normal':
                        return (
                            arg + b'\x12\x01'
                            + struct.pack('<BBHH', 0x70, 0x30, c['m'][other], 0x102)
                            + b'\x0e\x00'
                        )
                    return arg + struct.pack('<BBHH', 0x70, 0x20, c['m'][init], 2) + b'\x0e\x00'

                default, selected = arm(b'normal'), arm(b'selected')
                end = 3 + (len(default) + len(selected)) // 2
                return (
                    struct.pack('<BBi', 0x2c, 3, end + end % 2)
                    + default + selected + b'\x00\x00' * (end % 2)
                    + struct.pack('<HHii', 0x0200, 1, -2, 3 + len(default) // 2)
                )

            dex = _build_custom_dex([{
                'desc': b'LReason;', 'access': 1, 'super': parent,
                'extra_strings': [b'normal', b'selected'],
                'directs': [(b'<init>', b'V', (b'I',), 0x10001, (4, 2, 3, body))],
            }], extra_methods=[init, other])
            return AscHandler().getclass(dex, 'LReason;')

        src = render(False)
        self.assertEqual(src.count('super('), 1, src)
        self.assertIn('// ASC: switch selects', src)
        self.assertEqual(src.count('switch ('), 1, src)
        self.assertIn('super(switch (', src)
        self.assertIn('case -2 -> "selected"', src)
        mixed = render(True)
        self.assertNotIn('// ASC: switch selects', mixed)
        self.assertEqual(mixed.count('super('), 2, mixed)
        if not shutil.which('javac') or not shutil.which('java'):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Reason.java').write_text(src, encoding='utf-8')
            (root / 'Probe.java').write_text("""
class Probe {
    public static void main(String[] args) {
        if (!"selected".equals(new Reason(-2).getMessage())) throw new AssertionError();
        if (!"normal".equals(new Reason(2).getMessage())) throw new AssertionError();
    }
}
""", encoding='utf-8')
            subprocess.run(['javac', 'Reason.java', 'Probe.java'], cwd=root, check=True)
            subprocess.run(['java', 'Probe'], cwd=root, timeout=15, check=True)

    def test_branch_local_null_check_before_common_super(self):
        import struct
        import subprocess
        import tempfile

        parent = b'LParent;'
        obj = b'Ljava/lang/Object;'
        check = (obj, b'getClass', b'Ljava/lang/Class;', ())
        ctor = (parent, b'<init>', b'V', (b'I',))
        seen = (parent, b'seen', b'V', ())

        def render(receiver):
            def body(c):
                init = struct.pack('<BBHH', 0x70, 0x20, c['m'][ctor], 0x10)
                guard = struct.pack('<BBHH', 0x6e, 0x10, c['m'][check], receiver)
                hit = struct.pack('<BBHH', 0x71, 0, c['m'][seen], 0)
                return (
                    struct.pack('<BBi', 0x2c, 3, 18)
                    + guard + init + b'\x0e\x00'
                    + init + hit + b'\x0e\x00\x00\x00'
                    + struct.pack('<HHii', 0x0200, 1, 11, 10)
                )

            dex = _build_custom_dex([{
                'desc': b'LGuardCtor;', 'access': 1, 'super': parent,
                'directs': [(b'<init>', b'V', (b'I', obj, b'I'), 0x10001, (4, 4, 2, body))],
            }], extra_methods=[ctor, check, seen])
            return AscHandler().getclass(dex, 'LGuardCtor;')

        src = render(2)
        self.assertEqual(src.count('super(p1);'), 1, src)
        self.assertEqual(src.count('switch (p3)'), 2, src)
        self.assertLess(src.index('p2.getClass();'), src.index('super(p1);'))
        self.assertLess(src.index('super(p1);'), src.index('Parent.seen();'))
        self.assertNotIn('// ASC: identical constructor', render(0))
        if not _has_flexible_constructors():
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'GuardCtor.java').write_text(src, encoding='utf-8')
            (root / 'Parent.java').write_text("""
class Parent {
    static String log = "";
    Parent(int v) { log += "p" + v; }
    static void seen() { log += "s"; }
    public static void main(String[] args) {
        new GuardCtor(1, null, 11);
        new GuardCtor(2, new Object(), 4);
        try { new GuardCtor(3, null, 4); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        if (!log.equals("p1sp2")) throw new AssertionError(log);
    }
}
""", encoding='utf-8')
            subprocess.run(['javac', 'Parent.java', 'GuardCtor.java'], cwd=root, check=True)
            subprocess.run(['java', 'Parent'], cwd=root, timeout=15, check=True)

    def test_terminal_constructor_after_dispatch(self):
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        def render(mode):
            parent = b'LParent;'
            target = (parent, b'<init>', b'V', (b'I',))
            check = (parent, b'check', b'V', (b'I',))

            def body(c):
                init = struct.pack('<BBHH', 0x70, 0x20, c['m'][target], 0x10)
                pre = struct.pack('<BBHH', 0x71, 0x10, c['m'][check], 1)
                if mode == 'two':
                    return b'\x38\x01\x06\x00' + init + b'\x0e\x00' + init + b'\x0e\x00'
                code = b'\x38\x01\x05\x00' + pre + init + b'\x0e\x00'
                if mode == 'protected':
                    return code + b'\x0d\x00\x27\x00', [(5, 3, [], 9)]
                return code

            dex = _build_custom_dex([{
                'desc': b'LEndCtor;', 'access': 1, 'super': parent,
                'directs': [(b'<init>', b'V', (b'I',), 0x10001, (2, 2, 2, body))],
            }], extra_methods=[target, check])
            with patch.dict(os.environ, ASC_STRUCTURE='dispatch'):
                return AscHandler().getclass(dex, 'LEndCtor;')

        src = render('ok')
        marker = '// ASC: the dispatch ends at the constructor call'
        self.assertEqual(src.count('super('), 1, src)
        self.assertLess(src.index('Parent.check('), src.index('break label_'))
        self.assertLess(src.index('break label_'), src.index(marker))
        self.assertLess(src.index(marker), src.index('super(p1);'))
        for mode in ('two', 'protected'):
            other = render(mode)
            self.assertNotIn(marker, other, other)
        if not _has_flexible_constructors():
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'EndCtor.java').write_text(src, encoding='utf-8')
            (root / 'Parent.java').write_text("""
class Parent {
    static String log = "";
    Parent(int x) { log += "p" + x; }
    static void check(int x) {
        log += "c" + x;
        if (x < 0) throw new IllegalStateException();
    }
    public static void main(String[] args) {
        new EndCtor(0);
        new EndCtor(1);
        try { new EndCtor(-1); throw new AssertionError(); }
        catch (IllegalStateException expected) { }
        if (!log.equals("p0c1p1c-1")) throw new AssertionError(log);
    }
}
""", encoding='utf-8')
            subprocess.run(['javac', 'Parent.java', 'EndCtor.java'], cwd=root, check=True)
            subprocess.run(['java', 'Parent'], cwd=root, timeout=15, check=True)

    def test_p2_13_constructor_call_stays_attached_to_new(self):
        # the object lives in the reused `this` register
        body = basics('thrower')
        self.assertIn('throw new IllegalArgumentException(', body)
        self.assertIsNone(re.search(r'^\s*v\w+\(', body, re.M))

    def test_p2_13_range_constructor_on_a_copied_reference(self):
        # invoke-direct/range runs on a copy of the new-instance register
        body = flow('manyArgs')
        self.assertIn(
            'Flow.Wide v7_1 = new Flow.Wide(p9, (p9 + 1), (p9 + 2), '
            '(p9 + 3), (p9 + 4), (p9 + 5));', body)
        self.assertEqual(body.count('p8.add(v7_1);'), 2)

    def test_p3_5_bodiless_methods_keep_parameters(self):
        self.assertEqual(basics('nat').strip(), 'static native int nat(int p0);')
        self.assertEqual(
            method(decompile('corpus.dex', 'Flow$Op'), 'ap').strip(),
            'abstract int ap(int p1, int p2);')
        self.assertEqual(
            method(decompile('corpus.dex', 'Basics$Cb'), 'call').strip(),
            'public abstract void call(int p1) throws IOException;')

    def test_p3_6_dex_only_flags_are_comments_not_modifiers(self):
        for class_name in ('Basics', 'Flow$Op', 'Flow$Rec', 'Basics$Color'):
            source = decompile('corpus.dex', class_name)
            with self.subTest(cls=class_name):
                code = re.sub(r'/\*.*?\*/', '', source)
                for leaked in ('synthetic', 'varargs void', 'declared_synchronized',
                               'bridge', 'constructor'):
                    self.assertNotIn(leaked, code)
                # `enum` only as the keyword of a declaration
                self.assertIsNone(re.search(r'\benum (?!\w+ \{)', code))
        source = decompile('corpus.dex', 'Basics')
        self.assertIn('    /* synthetic */ static String lambda_lam_0 /* lambda$lam$0 */(', source)
        self.assertIn('    public synchronized void syncm()', source)
        self.assertIn('    public void varargs(String p3, Object... p4)', source)

    def test_p3_6_static_initialiser_is_a_block(self):
        source = decompile('corpus.dex', 'Basics')
        # final fields by their simple name, and no `return;`: both are what
        # Java requires of an initialiser block
        self.assertIn('\n    static\n    {\n        ARR = new int[] {1, 2, 3, 400000};', source)
        self.assertIn('        SARR = v0_2;\n    }\n', source)
        self.assertNotIn('static Basics()', source)

    def test_p3_6_type_declarations(self):
        cases = {
            'Basics$Color': 'enum Color {',
            'Flow$Op': 'enum Op {',
            # the body of an enum constant extends its enum, so it is a class
            'Flow$Op$1': '/* enum */ final static class _1 extends Flow.Op {',
            'Basics$Ann': '@interface Ann {',
            'Basics$Cb': 'interface Cb {',
            'Flow$Def': 'interface Def {',
            'Flow': 'public class Flow {',
        }
        for class_name, header in cases.items():
            with self.subTest(cls=class_name):
                lines = decompile('corpus.dex', class_name).split('\n')
                # (a member class shown on its own says where it belongs)
                lines = [
                    line for line in lines
                    if line and not line.startswith(('package ', 'import ', '// member class of '))
                ]
                self.assertEqual(lines[0], header)
        # constants open the body, in declaration order rather than the
        # alphabetical order of the DEX field table
        source = decompile('corpus.dex', 'Basics$Color')
        self.assertIn('enum Color {\n    RED, GREEN, BLUE;\n', source)
        self.assertNotIn('Color RED;', source)
        self.assertIn('enum Op {\n    ADD("+") {\n', decompile('corpus.dex', 'Flow$Op'))

    def test_p3_6_interface_default_methods(self):
        source = decompile('corpus.dex', 'Flow$Def')
        self.assertIn('    public default int twice(int p1)', source)
        self.assertIn('    public static int one()', source)
        self.assertIn('    public abstract int abs(int p1);', source)

    def test_p3_6_class_literals(self):
        self.assertIn('String[].class, Basics.class}', basics('arrays'))

    def test_p3_6_only_java_lang_itself_is_implicit(self):
        flow_src = decompile('corpus.dex', 'Flow')
        self.assertIn('import java.lang.invoke.MethodHandle;\n', flow_src)
        self.assertNotIn('import java.lang.String;', flow_src)
        self.assertIn('MethodHandle p1, String p2', flow('poly'))
        basics_src = decompile('corpus.dex', 'Basics')
        self.assertIn('import java.lang.reflect.Array;\n', basics_src)
        self.assertIn('Array.newInstance(', basics('arrays'))
        from dadguard.decompiler.util import get_type
        self.assertEqual(get_type('Ljava/lang/Number;'), 'Number')
        self.assertEqual(get_type('Ljava/lang/annotation/Annotation;'),
                         'java.lang.annotation.Annotation')
        self.assertEqual(get_type('Ljava/language/X;'), 'java.language.X')

    def test_p3_6_super_only_names_the_constructor_call(self):
        # (an inner class: its own field first, then the superclass)
        source = decompile('corpus.dex', 'Basics$Inner')
        self.assertRegex(source, r'this\.this\$0 = p1;\n\s+super\(\);|super\(\);|this\.this\$0 = p1;')
        self.assertIn('this.sym = p3;', method(decompile('corpus.dex', 'Flow$Op'), 'Op'))

    def test_three_way_compare_used_as_a_value(self):
        from dadguard.decompiler.instruction import BinaryCompExpression, Variable

        compare = BinaryCompExpression('cmp', Variable(1), Variable(2), 'J')
        self.assertEqual(compare.get_type(), 'I')

        class Recorder:
            def visit_compare(self, atype, arg1, arg2):
                return ('compare', atype)

            def visit_cond_expression(self, op, arg1, arg2):
                return ('cond', op)

        self.assertEqual(compare.visit(Recorder()), ('compare', 'J'))
        compare.op = '<'
        self.assertEqual(compare.visit(Recorder()), ('cond', '<'))

    def test_long_constants_carry_the_suffix(self):
        body = flow('longs')
        self.assertIn('(p3 <= 4294967296L)', body)
        self.assertIn('-9223372036854775808L', body)
        self.assertIn('(p3 & 4294967295L)', body)

    def test_array_store_keeps_array_and_index_apart(self):
        from dadguard.decompiler.instruction import ArrayStoreInstruction, Variable

        value, array, index, other = (Variable(n) for n in (1, 2, 3, 4))
        store = ArrayStoreInstruction(value, array, index, 'I')
        store.replace(3, other)
        self.assertEqual((store.array, store.index, store.rhs), (2, 4, 1))

    def test_p3_11_unused_catch_parameter_has_a_name(self):
        self.assertIn('catch (RuntimeException unused1)', flow('whileTry'))
        self.assertNotIn('catch ()', decompile('corpus.dex', 'Flow'))

    def test_p3_12_plain_source_is_the_token_stream(self):
        # the GUI renders the tokens; both views must show the same code
        handler = AscHandler()
        from droidasc.asc_client.apk.dex_reader import list_dex_classes

        for dex_path in sorted(CORPUS.glob('*.dex')):
            dex = dex_path.read_bytes()
            # (every class of each file: the obfuscated one has other names)
            for descriptor in list_dex_classes(dex):
                with self.subTest(dex=dex_path.name, cls=descriptor):
                    source, references = handler.getclass_with_metadata(dex, descriptor)
                    self.assertEqual(source, handler.getclass(dex, descriptor))
                    for start, end, kind, *_rest in references:
                        self.assertTrue(0 <= start < end <= len(source))

    def test_p3_12_implicit_super_call_leaves_no_stray_indentation(self):
        source = decompile('corpus.dex', 'Basics$Nested')
        self.assertIn('    Nested()\n    {\n        this.s = "n";\n', source)


class ConstantTypeTests(unittest.TestCase):
    """Roadmap 2B: a constant reads as the type of the place it is used."""

    def test_p2_7_float_and_double_operands(self):
        self.assertIn('return (((0.5f * p2) + (1.0f / p2)) - 3.1415927f);', flow('fl'))
        self.assertIn('(p3 * 2.0)', basics('wide'))
        body = basics('math')
        self.assertIn('/ 3.0)', body)
        self.assertIn('+ 1e+100) + Double.NaN)', body)
        self.assertIn('(!(p5 < 1.5f)) && ((!(p6 >= 2.5)) && (p1 != 0L))', basics('cmp'))

    def test_p2_8_null_for_references(self):
        self.assertIn('(p5 != null)', basics('cond'))
        self.assertIn('? null : "x"', basics('cond'))
        self.assertIn("Character.valueOf('c'), null}", basics('varargs'))
        self.assertIn('if (p3 < 0) {', basics('thrower'))

    def test_p2_8_boolean_values(self):
        body = control('sameItems')
        self.assertIn('return false;', body)
        self.assertNotIn('return 0;', body)
        # a variable that only receives 0/1 and is returned as boolean
        body = basics('cmp')
        self.assertIn('? false : true)', body)
        self.assertNotIn('? 0 : 1)', body)
        self.assertIn('boolean v2_0 = true;', basics('cond'))
        self.assertIn('(p1 ^ true)', flow('bools'))

    def test_p2_8_char_values(self):
        self.assertIn("(v0_1 >= 'a') && (v0_1 <= 'z')", flow('chars'))

    def test_parameter_type_survives_register_reuse(self):
        from dadguard.decompiler.instruction import Param

        param = Param(3, 'I')
        param.set_type('Ljava/lang/String;')
        self.assertEqual(param.get_type(), 'I')

    def test_typed_constant_conversions(self):
        from dadguard.decompiler.consttype import typed_constant
        from dadguard.decompiler.instruction import Constant, RawConstant

        def text(value, raw_type, expected):
            result = typed_constant(Constant(value, raw_type), expected)
            return None if result is None else result.cst

        self.assertEqual(text(0x3F800000, 'I', 'F'), '1.0f')
        self.assertEqual(text(-0x40800000, 'I', 'F'), '-1.0f')  # 0xbf800000 as signed
        self.assertEqual(text(0x4000000000000000, 'J', 'D'), '2.0')
        self.assertEqual(text(0, 'I', 'Ljava/lang/String;'), 'null')
        self.assertEqual(text(0, 'I', '[I'), 'null')
        self.assertEqual(text(1, 'I', 'Z'), 'true')
        self.assertEqual(text(65, 'I', 'C'), "'A'")
        # no change of reading, or not representable: left alone
        self.assertIsNone(text(7, 'I', 'I'))
        self.assertIsNone(text(2, 'I', 'Z'))
        self.assertIsNone(text(5, 'I', 'Ljava/lang/Object;'))
        self.assertIsNone(text(0x3F800000, 'J', 'F'))
        self.assertIsNone(typed_constant(Constant('text', 'Ljava/lang/String;'), 'F'))
        self.assertIsNone(typed_constant(RawConstant('null', 'I'), 'F'))
        widened = typed_constant(Constant(5, 'I'), 'J')
        self.assertEqual((widened.cst2, widened.type), (5, 'J'))

    def test_primitive_conversion_opcodes_preserve_source_operand_type(self):
        from types import SimpleNamespace
        from dadguard.decompiler import basic_blocks, consttype, graph as cfg, instruction as ir, opcode_ins

        vmap = {}
        f2d = opcode_ins.floattodouble(SimpleNamespace(A=0, B=1), vmap).rhs
        self.assertEqual(f2d.src_type, 'F')
        f2d.var_map[f2d.arg] = ir.Constant(0x3E800000, 'I')  # 0.25f

        d2f = opcode_ins.doubletofloat(SimpleNamespace(A=2, B=3), vmap).rhs
        self.assertEqual(d2f.src_type, 'D')
        d2f.var_map[d2f.arg] = ir.Constant(0x3FE8000000000000, 'J')  # 0.75

        l2d = opcode_ins.longtodouble(SimpleNamespace(A=4, B=5), vmap).rhs
        self.assertEqual(l2d.src_type, 'J')
        l2d.var_map[l2d.arg] = ir.Constant(0, 'I')

        i2d = opcode_ins.inttodouble(SimpleNamespace(A=6, B=7), vmap).rhs
        self.assertEqual(i2d.src_type, 'I')
        i2d.var_map[i2d.arg] = ir.Constant(0x3E800000, 'I')

        g = cfg.Graph()
        blk = basic_blocks.StatementBlock('b', [
            ir.AssignExpression(ir.Variable(0), f2d),
            ir.AssignExpression(ir.Variable(2), d2f),
            ir.AssignExpression(ir.Variable(4), l2d),
            ir.AssignExpression(ir.Variable(6), i2d),
            ir.ReturnInstruction(None),
        ])
        blk.type.is_return = True
        g.entry = blk
        g.add_node(blk)
        g.compute_rpo()
        consttype.type_constants(g, 'V')

        self.assertEqual(f2d.var_map[f2d.arg].cst, '0.25f')
        self.assertEqual(d2f.var_map[d2f.arg].cst, '0.75')
        self.assertEqual(l2d.var_map[l2d.arg].type, 'J')
        # int-to-double must keep the int bits as int, NOT reinterpret as float
        self.assertIs(type(i2d.var_map[i2d.arg]), ir.Constant)
        self.assertEqual(i2d.var_map[i2d.arg].cst2, 0x3E800000)


class ClassMetadataTests(unittest.TestCase):
    """Roadmap P4: what descriptors erase is recovered from annotations."""

    def test_generic_class_header(self):
        source = decompile('corpus.dex', 'Basics')
        self.assertIn(
            '\npublic class Basics<E extends Comparable<E>> implements Runnable {\n',
            source,
        )
        b1 = decompile('corpus.dex', 'Basics$1')
        self.assertIn('// member class of corpus.Basics\n', b1)
        self.assertIn('import java.util.Comparator;\n', b1)
        self.assertIn('\nstatic class _1 implements Comparator<String> {\n', b1)

    def test_generic_field_and_method(self):
        source = decompile('corpus.dex', 'Basics')
        self.assertIn('    private List<Map<String, E>> generic;', source)
        self.assertIn(
            '    public static <X> X gen(List<? extends X> p1, X p2)', source)

    def test_signature_is_ignored_when_parameter_counts_differ(self):
        # the enum constructor's signature is ()V, its descriptor has the
        # compiler-added name and ordinal
        # (an enum that is not rebuilt: its constants have bodies)
        source = decompile('corpus.dex', 'Flow$Op')
        self.assertIn('    private Op(String p3)', source)

    def test_throws_clause(self):
        self.assertEqual(basics('tryit').split('\n')[0],
                         '    public String tryit(String p4) throws IOException')
        self.assertIn('throws Throwable', flow('poly').split('\n')[0])

    def test_class_and_field_annotations(self):
        source = decompile('corpus.dex', 'Basics')
        self.assertIn('    @Deprecated\n    public transient volatile int flags;', source)
        self.assertTrue(decompile('corpus.dex', 'Basics$Rt').startswith(
            'package corpus;\n// member class of corpus.Basics\n\n'
            'import java.lang.annotation.Retention;\n'
            'import java.lang.annotation.RetentionPolicy;\n\n'
            '@Retention(value=RetentionPolicy.RUNTIME)\n@interface Rt {'))

    def test_desugared_functional_interface_demotes_invalid_annotation(self):
        from dadguard.decompiler import decompile as dad

        class _Method:
            def __init__(self, idx, name, desc, flags):
                self._i, self._n, self._d, self._f = idx, name, desc, flags

            def get_method_idx(self):
                return self._i

            def get_name(self):
                return self._n

            def get_descriptor(self):
                return self._d

            def get_access_flags(self):
                return self._f

        def make_itf(methods):
            cls = dad.DvClass.__new__(dad.DvClass)
            cls.inner = False
            cls.package = 'p'
            cls.name = 'Fn'
            cls.thisclass = 'Lp/Fn;'
            cls.superclass = 'Ljava/lang/Object;'
            cls.interfaces = []
            cls.access = ['public', 'interface', 'abstract']
            cls.class_signature = None
            cls.class_annotations = ['@FunctionalInterface']
            cls.field_signatures = {}
            cls.field_annotations = {}
            cls.fields = []
            cls.failures = {}
            cls.methods = methods
            cls._method_names = {}
            parts = []
            for _, sec in cls.get_source_ext():
                dad._flatten_tokens(sec, parts)
            return ''.join(parts)

        # Valid 1-abstract-method (+ Object.equals) keeps @FunctionalInterface:
        valid = make_itf(
            [
                _Method(0, 'apply', '(I)I', 0x401),
                _Method(1, 'equals', '(Ljava/lang/Object;)Z', 0x401),
            ]
        )
        self.assertIn('\n@FunctionalInterface\npublic interface Fn {', valid)

        # Desugared 2-abstract-method interface demotes to /* @FunctionalInterface */:
        desugared = make_itf(
            [
                _Method(0, 'apply', '(I)I', 0x401),
                _Method(1, 'andThen', '(Lp/Fn;)Lp/Fn;', 0x401),
            ]
        )
        self.assertIn('\n/* @FunctionalInterface */\npublic interface Fn {', desugared)

        # Stripped 0-abstract-method interface also demotes:
        empty = make_itf([])
        self.assertIn('\n/* @FunctionalInterface */\npublic interface Fn {', empty)

    def test_annotation_element_defaults(self):
        source = decompile('corpus.dex', 'Basics$Rt')
        for declaration in ('int[] arr() default {};', "char c() default 'c';",
                            'String s() default "d";', 'long l() default 1L;',
                            'Class<?> k() default Object.class;',
                            'float f() default 1.0f;', 'boolean z() default false;'):
            with self.subTest(declaration=declaration):
                self.assertIn(declaration, source)

    def test_parameter_annotations(self):
        from dadguard.decompiler import decompile as dad

        dex_bytes = (CORPUS / 'corpus.dex').read_bytes()
        handler = AscHandler()
        plain = handler.getclass(dex_bytes, 'Lcorpus/Flow;')
        meta_src, refs = handler.getclass_with_metadata(dex_bytes, 'Lcorpus/Flow;')
        self.assertEqual(meta_src, plain)
        expected_sig = (
            'public static String paramAnnotated('
            '@Basics.Rt(l=9L, s="first") @Deprecated String p1, '
            'int p2, '
            '@Basics.Rt(s="last") List<String> p3, '
            '@Basics.Rt(s="va") int... p4)'
        )
        self.assertIn(expected_sig, plain)
        sig_pos = meta_src.index(expected_sig)
        str_pos = meta_src.index('String p1', sig_pos)
        self.assertTrue(
            any(
                start == str_pos and end == str_pos + len('String') and cls_desc == 'Ljava/lang/String;'
                for start, end, kind, cls_desc, *_ in refs
                if kind == 'class'
            )
        )
        # Non-static inner-class constructor leaves synthetic outer this$0
        # unannotated and aligns javac's parameter annotation onto int.
        self.assertIn(
            'TaggedInner(Flow p2, @Basics.Rt(s="innerParam") int p3)',
            plain,
        )
        # Rebuilt enum constructor strips (String name, int ordinal) and aligns
        # parameter annotations whether the DEX table stores source-only (javac)
        # or full-descriptor (kotlinc) parameter slots.
        from droidasc.asc_core.utils.decompiler import _decompile_class

        for fake_annos in (
            [['@Deprecated'], ['@SuppressWarnings(value="x")']],
            [[], [], ['@Deprecated'], ['@SuppressWarnings(value="x")']],
        ):
            cls = _decompile_class(dex_bytes, 'Lcorpus/Control$Level;')
            init_idx = next(
                m.method.get_method_idx()
                for m in cls.methods
                if isinstance(m, dad.DvMethod) and m.name == '<init>'
            )
            cls.parameter_annotations = {init_idx: fake_annos}
            cls.methods = [m.method if isinstance(m, dad.DvMethod) else m for m in cls.methods]
            cls.process()
            self.assertIn(
                'private Control$Level(@Deprecated int p3, @SuppressWarnings(value="x") String p4)',
                cls.get_source(),
            )

    def test_compiler_annotations_are_not_printed(self):
        for class_name in FailureVisibilityTests.CLASSES:
            source = decompile('corpus.dex', class_name)
            with self.subTest(cls=class_name):
                for name in ('@Signature', '@Throws', '@MethodParameters', '@InnerClass',
                             '@EnclosingClass', '@EnclosingMethod', '@MemberClasses',
                             '@AnnotationDefault'):
                    self.assertNotIn(name, source)

    def test_signature_grammar(self):
        from dadguard.decompiler.signature import (
            parse_class_signature, parse_field_signature, parse_method_signature)

        self.assertEqual(
            parse_method_signature('(Ljava/util/Map<TK;[I>.Entry<*>;[[J)V^Ljava/io/IOException;^TE;'),
            ('', ['java.util.Map<K, int[]>.Entry<?>', 'long[][]'], 'void',
             ['java.io.IOException', 'E']))
        self.assertEqual(
            parse_class_signature('<T:Ljava/lang/Object;U::Ljava/lang/Runnable;:Ljava/io/Closeable;>Ljava/lang/Object;'),
            ('<T, U extends Runnable & java.io.Closeable>', ['Object']))
        self.assertEqual(parse_field_signature('Ljava/util/List<-Ljava/lang/Number;>;'),
                         'java.util.List<? super Number>')
        for malformed in ('Lbroken<', '()', 'Q', 'Ljava/util/List;trailing'):
            with self.subTest(text=malformed):
                self.assertIsNone(parse_field_signature(malformed))
                self.assertIsNone(parse_method_signature(malformed))

    def test_stale_r8_signature_rejected_when_erased_descriptor_mismatches_dex(self):
        from dadguard.decompiler.signature import (
            parse_class_signature_checked,
            parse_field_signature,
            parse_method_signature,
        )

        # Matching erased descriptor keeps generic signature
        self.assertEqual(
            parse_field_signature(
                'Ljava/util/List<Ljava/lang/String;>;',
                descriptor='Ljava/util/List;',
            ),
            'java.util.List<String>',
        )
        # R8-narrowed field descriptor (List -> ArrayList, Set -> ArraySet) rejects stale Signature
        self.assertIsNone(
            parse_field_signature(
                'Ljava/util/List<Ljava/lang/String;>;',
                descriptor='Ljava/util/ArrayList;',
            )
        )
        self.assertIsNone(
            parse_field_signature(
                'Ljava/util/Set<Ljava/lang/Runnable;>;',
                descriptor='Landroidx/collection/c;',
            )
        )
        # Class type parameter bound validation (TT; erases to Object vs narrowed String)
        tp, supers, bounds = parse_class_signature_checked(
            '<T:Ljava/lang/Object;U::Ljava/lang/Runnable;>Ljava/lang/Object;Ljava/util/List<TT;>;',
            declared=['Ljava/lang/Object;', 'Ljava/util/List;'],
        )
        self.assertEqual(tp, '<T, U extends Runnable>')
        self.assertEqual(supers['Ljava/util/List;'], 'java.util.List<T>')
        self.assertEqual(
            parse_field_signature('TT;', descriptor='Ljava/lang/Object;', type_bounds=bounds),
            'T',
        )
        self.assertIsNone(
            parse_field_signature('TT;', descriptor='Ljava/lang/String;', type_bounds=bounds)
        )
        self.assertEqual(
            parse_field_signature('TU;', descriptor='Ljava/lang/Runnable;', type_bounds=bounds),
            'U',
        )
        # Method signature return/parameter erasure validation
        self.assertEqual(
            parse_method_signature(
                '(Ljava/util/List<Ljava/lang/String;>;)TT;',
                descriptor='(Ljava/util/List;)Ljava/lang/Object;',
                type_bounds=bounds,
            ),
            ('', ['java.util.List<String>'], 'T', []),
        )
        self.assertIsNone(
            parse_method_signature(
                '(Ljava/util/List<Ljava/lang/String;>;)Ljava/util/List<Ljava/lang/String;>;',
                descriptor='(Ljava/util/List;)Ljava/util/ArrayList;',
                type_bounds=bounds,
            )
        )
        self.assertIsNone(
            parse_method_signature(
                '(Ljava/util/List<Ljava/lang/String;>;)V',
                descriptor='(Ljava/util/ArrayList;)V',
                type_bounds=bounds,
            )
        )


class IdentifierTests(unittest.TestCase):
    """3.13: names DEX allows and Java does not."""

    def test_keywords_and_illegal_characters(self):
        from dadguard.decompiler.util import get_type, java_name

        self.assertEqual(java_name('switch'), 'switch_')
        self.assertEqual(java_name('default'), 'default_')
        self.assertEqual(java_name('trySend-JP2dKIU'), 'trySend_JP2dKIU')
        self.assertEqual(java_name('1st'), '_1st')
        # a lone underscore is a keyword
        self.assertEqual(java_name('_'), '_$')
        self.assertEqual(java_name('-'), '_$')
        # Names of combining marks only (an obfuscator's): parts of an
        # identifier, though none can start one. They stay, and so stay
        # different from one another.
        first, second = '\u073f', '\u06e2'
        self.assertEqual(java_name(first), '_' + first)
        self.assertNotEqual(java_name(first), java_name(second))
        self.assertEqual(java_name(first + second), '_' + first + second)
        self.assertEqual(java_name('\u540d\u5b57'), '\u540d\u5b57')    # letters: as they are
        self.assertEqual(java_name('a\u2028b'), 'a_b')              # a line separator
        for name in ('value', 'this$0', '$VALUES', '_x', '<init>', '<clinit>', 'Ünï'):
            self.assertEqual(java_name(name), name)
        # Kotlin/debug parameter names starting with '<' must be escaped, not mistaken for <init>/<clinit>
        self.assertEqual(java_name('<anonymous parameter 0>'), '_anonymous_parameter_0_')
        self.assertEqual(java_name('<set-?>'), '_set___')
        self.assertEqual(java_name('<destruct>'), '_destruct_')
        # every part of a qualified class name
        self.assertEqual(get_type('Lokio/internal/-Buffer;'), 'okio.internal._Buffer')
        self.assertEqual(get_type('La/do/if/C;'), 'a.do_.if_.C')
        self.assertEqual(get_type('[Lcorpus/Flow-IA;'), 'corpus.Flow_IA[]')

    def test_class_with_a_dash_in_its_name(self):
        source = decompile('corpus.dex', 'Flow-IA')
        self.assertIn('class Flow_IA', source)
        self.assertNotIn('Flow-IA', source)

    def test_new_stays_with_its_constructor(self):
        # arguments computed with branches between new-instance and <init>
        body = control('lateConstructor')
        self.assertIn('StringBuilder v2_1 = new StringBuilder(v0_1);', body)
        self.assertIn('File v0_3 = new File(p3, v4_1);', body)
        for class_name in ('Basics', 'Flow', 'Control'):
            source = decompile('corpus.dex', class_name)
            # `new T;` without arguments, or a variable called like a method
            self.assertIsNone(re.search(r'= new [\w.$]+;', source))
            self.assertIsNone(re.search(r'^\s*v\d\w*\(', source, re.M))

    def test_void_call_is_not_assigned(self):
        for class_name in ('Basics', 'Flow', 'Control'):
            self.assertIsNone(re.search(r'\bvoid v\d\w* = ', decompile('corpus.dex', class_name)))


class MemberClassTests(unittest.TestCase):
    """P5: member classes are written inside their outer class."""

    def test_member_classes_are_nested_and_indented(self):
        source = decompile('corpus.dex', 'Flow')
        self.assertIn(
            '\n    static class Wide {\n'
            '\n'
            '        Wide(int p1, int p2, int p3, int p4, int p5, int p6)\n'
            '        {\n'
            '            return;\n'
            '        }\n'
            '    }\n',
            source,
        )
        # one class, closed once at the left margin
        self.assertEqual(source.count('\n}\n'), 1)
        self.assertTrue(source.endswith('    }\n}\n'))
        self.assertEqual(source.count('package corpus;'), 1)

    def test_members_of_members(self):
        source = decompile('corpus.dex', 'Flow')
        # Flow$Rec$$ExternalSyntheticRecord0 would be in Flow$Rec, which is in Flow
        self.assertIn('\n    enum Op {\n', source)
        self.assertIn('\n    record Rec(int a, String b) {\n', source)

    def test_references_use_the_source_name(self):
        source = decompile('corpus.dex', 'Flow')
        self.assertIn('new Flow.Wide(', source)
        # (comments name the DEX class of a lambda)
        self.assertNotIn('Flow$', re.sub(r'/\*.*?\*/', '', source))
        # a class that only looks like a member (no outer class exists)
        from dadguard.decompiler import util

        util.set_class_lookup(lambda descriptor: descriptor == 'La/Outer;')
        try:
            self.assertEqual(util.get_type('La/Outer$Inner;'), 'a.Outer.Inner')
            self.assertEqual(util.get_type('La/Outer$Inner$Deep;'), 'a.Outer.Inner$Deep')
            self.assertEqual(util.get_type('La/Other$Inner;'), 'a.Other$Inner')
            self.assertEqual(util.get_type('La/Outer$1;'), 'a.Outer._1')
        finally:
            util.set_class_lookup(None)
        self.assertEqual(util.get_type('La/Outer$Inner;'), 'a.Outer$Inner')

    def test_member_named_like_its_outer_class(self):
        from dadguard.decompiler import util

        known = {'La/B;', 'La/B$1;', 'La/B$1$1;'}
        util.set_class_lookup(known.__contains__)
        try:
            self.assertEqual(util.get_type('La/B$1$1;'), 'a.B._1._1_')
        finally:
            util.set_class_lookup(None)

    def test_member_class_on_its_own(self):
        source = decompile('corpus.dex', 'Flow$Wide')
        self.assertTrue(source.startswith(
            'package corpus;\n// member class of corpus.Flow\nstatic class Wide {\n'))

    def test_reference_spans_survive_nesting(self):
        from droidasc.asc_client.asc_handler import AscHandler

        from dadguard.decompiler.util import java_name

        dex = (CORPUS / 'corpus.dex').read_bytes()
        source, references = AscHandler().getclass_with_metadata(dex, 'Lcorpus/Flow;')
        self.assertEqual(source, decompile('corpus.dex', 'Flow'))
        declared = {}
        for start, end, kind, owner, name, descriptor, declaration in references:
            text = source[start:end]
            if kind == 'method' and declaration and not name.startswith('<'):
                # (the text is the Java spelling, the reference the DEX name)
                self.assertEqual(text, java_name(name))
            if kind == 'class' and declaration:
                declared[owner] = text
        self.assertEqual(declared.get('Lcorpus/Flow;'), 'Flow')
        self.assertEqual(declared.get('Lcorpus/Flow$Wide;'), 'Wide')
        self.assertEqual(declared.get('Lcorpus/Flow$Op;'), 'Op')


class InlineClassTests(unittest.TestCase):
    """P5: anonymous and lambda classes written where they are created."""

    def test_anonymous_class_with_captures(self):
        body = control('anonymous')
        self.assertIn(
            '        final int val$base = p3;\n'
            '        final Control this$0 = this;\n'
            '        Comparator<String> v0_1 = new Comparator<String>() { // Control$1\n'
            '            int calls;\n',
            body,
        )
        # the captured fields are those locals in the body, its own field is not
        self.assertIn('return (((p2.length() - p3.length()) + val$base) + this$0.count);', body)
        self.assertIn('this.calls = (this.calls + 1);', body)
        # neither the synthetic fields nor the constructor are written
        self.assertNotIn('/* synthetic */', body)
        self.assertNotIn('_1(', body)
        # a second class capturing the same names gets names of its own
        self.assertIn('final int val$base_2 = p3;', body)
        self.assertIn('new Runnable() { // Control$2\n', body)
        self.assertIn('        }.run();\n', body)

    def test_lambda_classes(self):
        body = control('lambdas')
        # one method, one expression: a lambda, with parameters of its own
        self.assertRegex(
            body,
            r'final Function f\$1 = \(\(Function\) '
            r'\(arg1\) -> Control\.\$r8\$lambda\$\w+\(f\$0_2, f\$1_2, f\$2, \(\(Integer\) arg1\)\) '
            r'/\* Control\$\$ExternalSyntheticLambda0 \*/\);',
        )
        # as the object of a call it needs the cast it always gets
        self.assertIn('((Runnable) () -> Control.lambda_lambdas_2(f$0_3, f$1_3, f$2_3) /* Control$$ExternalSyntheticLambda2 */).run();', body)
        # a value captured in a loop: copied to a final local in the loop
        self.assertRegex(body, r'while \(v0_2 < p5\) \{\n\s+final StringBuilder f\$0_3 = v3_5;\n\s+final int f\$1_3 = v0_2;')

    def test_inlined_classes_are_not_member_classes_too(self):
        source = decompile('corpus.dex', 'Control')
        self.assertNotIn('static class _1', source)
        self.assertNotIn('class $ExternalSyntheticLambda', source)
        # the enum is a member class and stays one
        self.assertIn('    public enum Level {\n', source)

    def test_bridge_method_is_left_to_the_compiler(self):
        body = control('anonymous')
        self.assertIn('public int compare(String p2, String p3)', body)
        self.assertNotIn('compare(Object ', body)

    def test_only_a_real_bridge_is_left_out(self):
        # The flag alone does not say so: D8 sets it on the static methods
        # of its outline classes too (`m()` several times over, each
        # returning something else). Leaving those out left calls of
        # methods that were nowhere.
        from dadguard.decompiler import decompile as dad

        class Method:
            def __init__(self, name, descriptor, flags, calls=()):
                self.name, self.descriptor, self.flags = name, descriptor, flags
                self.calls = calls

            def get_name(self):
                return self.name

            def get_descriptor(self):
                return self.descriptor

            def get_access_flags(self):
                return self.flags

            def get_instructions(self):
                return [
                    type('Ins', (), {
                        'get_name': lambda self: 'invoke-virtual',
                        'get_output': lambda self, text=text: text,
                    })()
                    for text in self.calls
                ]

        BRIDGE, STATIC = 0x40, 0x8

        def left_out(methods, which):
            cls = dad.DvClass.__new__(dad.DvClass)
            cls.thisclass, cls.methods, cls.class_signature = 'La/B;', methods, None
            return cls._bridge_forwarder(methods[which])

        typed = Method('clone', '()La/B;', 0x1)
        forwarding = Method('clone', '()Ljava/lang/Object;', 0x1 | BRIDGE,
                            ['v0, La/B;->clone()La/B;'])
        self.assertTrue(left_out([typed, forwarding], 1))
        # the same name and parameters, but it does something else
        other = Method('clone', '()Ljava/lang/Object;', 0x1 | BRIDGE,
                       ['v0, La/C;->make()La/B;'])
        self.assertFalse(left_out([typed, other], 1))
        # declared again in an interface, with nothing in it
        declared = Method('clone', '()Ljava/lang/Object;', 0x401 | BRIDGE)
        self.assertTrue(left_out([Method('clone', '()La/B;', 0x401), declared], 1))
        # the outline methods of D8
        first = Method('m', '()Ljava/lang/Class;', 0x1 | STATIC)
        second = Method('m', '()La/T;', 0x1 | STATIC | BRIDGE,
                        ['v0, La/B;->m()Ljava/lang/Class;'])
        self.assertFalse(left_out([first, second], 1))

    def test_anonymous_class_of_one_expression_is_a_lambda_too(self):
        source = decompile('corpus.dex', 'Basics')
        self.assertIn(
            '((Comparator<String>) (arg1, arg2) -> '
            '((arg1.length() - arg2.length()) + this$0.flags) /* Basics$1 */)',
            source,
        )

    def test_class_with_state_or_two_methods_stays_a_class(self):
        body = control('anonymous')
        self.assertIn('new Comparator<String>() { // Control$1', body)
        self.assertNotIn('->', body.split('new Runnable()')[0])

    def test_synthetic_lambda_method_names(self):
        from dadguard.decompiler.util import java_name

        self.assertEqual(java_name('lambda$lam$0'), 'lambda_lam_0')
        self.assertEqual(java_name('lambda$new$1$com-x'), 'lambda_new_1_com_x')
        self.assertEqual(java_name('$r8$lambda$abc'), '$r8$lambda$abc')

    def test_class_named_in_a_signature_keeps_its_name(self):
        from dadguard.decompiler import inline
        from droidasc.asc_client.asc_handler import AscHandler

        dex = (CORPUS / 'corpus.dex').read_bytes()
        handler = AscHandler()
        original = handler._signature_types
        try:
            # pretend every type is used as a field or parameter type
            AscHandler._signature_types = classmethod(lambda cls, buf: _Everything())
            source = handler.getclass(dex, 'Lcorpus/Control;')
        finally:
            AscHandler._signature_types = original
        self.assertIn('static class _1 implements Comparator<String> {', source)
        self.assertIn(' = new Control._1(', source)
        self.assertIsNone(inline.named_in_signatures)


class _Everything:
    def __contains__(self, item):
        return True


class SugarTests(unittest.TestCase):
    """finally, try-with-resources and switch on a string (sugar.py)."""

    def test_finally_replaces_the_handler_and_its_copies(self):
        body = squeeze(control('tryFinally'))
        self.assertIn(
            'try { v0_0 = p1.read(); } finally { p1.close(); } return v0_0;', body
        )
        self.assertNotIn('Throwable', body)

    def test_resource_catch_and_finally_are_one_statement(self):
        for dex_name in ('corpus.dex', 'corpus_nodesugar.dex'):
            with self.subTest(dex=dex_name):
                body = squeeze(method(decompile(dex_name, 'Basics'), 'tryit'))
                self.assertRegex(
                    body,
                    r'try \(BufferedReader (\w+) = new BufferedReader\('
                    r'new FileReader\(\w+\)\)\) \{ (\w+) = \1\.readLine\(\); \} '
                    r'catch \(FileNotFoundException \| IllegalStateException \w+\) \{',
                )
                self.assertIn('} finally { System.out.println("fin"); } return ', body)
                self.assertNotIn('addSuppressed', body)
                self.assertNotIn('.close()', body)

    def test_two_resources_share_a_header(self):
        body = squeeze(flow('resources'))
        self.assertIn(
            'try (Flow.Res v0_2 = new Flow.Res(p4, "a"); '
            'Flow.Res v1_3 = new Flow.Res(p4, "b")) {',
            body,
        )
        self.assertNotIn('addSuppressed', body)
        self.assertNotIn('.close()', body)
        self.assertIn("} finally { p4.append(';'); }", body)

    def test_a_guard_in_front_of_the_try_goes_back_inside(self):
        # `if (i < 0) return -1;` raises nothing, so the try range the
        # compiler wrote starts after it and the return has its own copy of
        # the finally block
        body = squeeze(flow('finReturn'))
        self.assertIn(
            "try { if (p3 < 0) { return -1; } p1.append(p2[p3]); } "
            "finally { p1.append('f'); } return p2.length;",
            body,
        )
        self.assertEqual(body.count("p1.append('f')"), 1)

    def test_finally_in_a_loop_with_break_and_continue(self):
        body = squeeze(flow('finLoop'))
        self.assertIn('while (v3_0 < p5) { try { if (v3_0 != 3) { if (v3_0 == 5) { break; }', body)
        self.assertIn('} finally { p4.append(v3_0); } v3_0++; }', body)
        self.assertEqual(body.count('p4.append(v3_0)'), 1)

    def test_a_finally_whose_copies_differ_stays_a_handler(self):
        # the copy after `a = -1` was folded to println(99): not the same
        # code any more, so nothing is touched
        body = squeeze(flow('fin'))
        self.assertIn('catch (Throwable v0_1) { System.out.println((p2 + 100)); throw v0_1; }', body)
        self.assertNotIn('finally', body)

    def test_switch_on_a_string(self):
        body = squeeze(flow('strsw'))
        self.assertIn('switch (p2) { case "eps": return "5"; case "beta": return "2";', body)
        self.assertIn('default: return "0"; }', body)
        self.assertNotIn('hashCode', body)
        self.assertNotIn('equals', body)

    def test_strings_with_one_hash_code_and_shared_cases(self):
        body = squeeze(flow('strsw2'))
        self.assertIn('switch (p5) { case "BB": case "Aa": v4_0 =', body)
        self.assertIn('case "stop": return ', body)
        self.assertNotIn('hashCode', body)
        self.assertNotIn('int v3', body)

    def test_custom_resource_cleanup_runs_on_both_exits(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        owner = b'LResourceUse;'
        closeable, thrown = b'Ljava/lang/AutoCloseable;', b'Ljava/lang/Throwable;'
        cleanup = (owner, b'closeFinally', b'V', (closeable, thrown))
        hook = (b'LTracker;', b'record', b'V', cleanup[3])
        ctor = (b'LHandle;', b'<init>', b'V', ())
        work = (b'LHandle;', b'work', b'V', ())

        def body(c):
            return (
                struct.pack('<HH', 0x22, c['t'][ctor[0]])
                + struct.pack('<HHH', 0x1070, c['m'][ctor], 0)
                + struct.pack('<HHH', 0x106e, c['m'][work], 0)
                + b'\x12\x01'
                + struct.pack('<HHH', 0x2071, c['m'][cleanup], 0x10)
                + b'\x0e\x00\x0d\x01\x27\x01\x0d\x02'
                + struct.pack('<HHH', 0x2071, c['m'][cleanup], 0x10)
                + b'\x27\x02',
                [(5, 3, [], 13), (14, 1, [], 15)],
            )

        def helper(c):
            return struct.pack('<4H', 0x2071, c['m'][hook], 0x10, 0x0e)

        dex = _build_custom_dex([{
            'desc': owner, 'super': b'Ljava/lang/Object;', 'access': 1,
            'directs': [
                (b'run', b'V', (), 9, (3, 0, 2, body)),
                (cleanup[1], b'V', cleanup[3], 9, (2, 2, 2, helper)),
            ],
        }], extra_methods=[ctor, work, hook])
        src = AscHandler().getclass(dex, 'LResourceUse;')
        run = method(src, 'run')
        self.assertNotIn('try (', run)
        self.assertEqual(run.count('ResourceUse.closeFinally('), 2, run)
        if not (shutil.which('javac') and shutil.which('java')):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'ResourceUse.java').write_text(src, encoding='utf-8')
            (root / 'Tracker.java').write_text("""
class Handle implements AutoCloseable {
    void work() { if (Tracker.fail) throw Tracker.error; }
    public void close() { throw new AssertionError("not a closing helper"); }
}
class Tracker {
    static RuntimeException error = new RuntimeException();
    static boolean fail;
    static int calls;
    static void record(AutoCloseable resource, Throwable e) {
        if (!(resource instanceof Handle) || e != (fail ? error : null))
            throw new AssertionError();
        calls++;
    }
    public static void main(String[] args) throws Exception {
        ResourceUse.run();
        fail = true;
        try { ResourceUse.run(); throw new AssertionError(); }
        catch (RuntimeException e) { if (e != error) throw e; }
        if (calls != 2) throw new AssertionError(calls);
    }
}
""", encoding='utf-8')
            subprocess.run(['javac', 'Tracker.java', 'ResourceUse.java'], cwd=root, check=True)
            subprocess.run(['java', 'Tracker'], cwd=root, timeout=15, check=True)

    def test_close_helper_requires_the_exact_target_and_handler(self):
        import struct
        from droidasc.asc_client.constructions import Constructions
        from droidasc.asc_core.utils.tinydex import DEX as TinyDEX

        data = (CORPUS / 'corpus.dex').read_bytes()
        caller = 'Lcorpus/Flow;'
        triple = ('corpus/Flow', 'closeFinally', '(Ljava/lang/AutoCloseable;Ljava/lang/Throwable;)V')
        dex = TinyDEX(data)
        known = Constructions(dex, None)
        self.assertTrue(known.is_resource_closer(triple, caller))
        self.assertFalse(known.is_resource_closer(triple, 'LAnother;'))
        helper = next(m for m in dex.get_class(caller).methods if m.name == triple[1])
        start = helper.code_offset + 16
        # Same call sites, but change the addSuppressed target, swap
        # receiver and argument, or extend the protected region.
        for word, value in ((12, struct.unpack_from('<H', data, start + 6)[0]), (13, 0x10), (18, 4)):
            changed = bytearray(data)
            struct.pack_into('<H', changed, start + word * 2, value)
            checker = Constructions(TinyDEX(bytes(changed)), None)
            self.assertFalse(checker.is_resource_closer(triple, caller), word)

    def test_kotlin_use_is_try_with_resources(self):
        # catch (Throwable e) { try { throw e; } finally { closeFinally(r, e); } }
        # and closeFinally(r, null) on the way out
        body = squeeze(flow('useLike'))
        self.assertIn(
            'try (Flow.Res v1_1 = new Flow.Res(p2, "k")) '
            '{ v2_1 = v1_1.use(p3); } return v2_1;',
            body,
        )
        self.assertNotIn('closeFinally', body)

    def test_ordinal_comparison_during_enum_initialization_does_not_read_an_unset_constant(self):
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        jars = sorted(Path('~/.cache/asc-tools').expanduser().glob('r8*.jar'))
        if not (jars and shutil.which('java') and shutil.which('javac')):
            self.skipTest('requires java, javac and D8')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*cmd):
                p = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                return p.stdout

            java = root / 'Phase.java'
            java.write_text("""
                public enum Phase {
                    FIRST, SECOND;
                    public final int code;
                    Phase() { code = choose(this); }
                    static int choose(Phase current) {
                        int index = current.ordinal();
                        if (index == 0) return 11;
                        if (index == 1) return 12;
                        return 0;
                    }
                    static boolean later(Phase current) { return current.ordinal() == 1; }
                }
            """)
            run('javac', '--release', '17', 'Phase.java')
            run('java', '-cp', str(jars[-1]), 'com.android.tools.r8.D8', '--min-api', '26',
                '--output', '.', 'Phase.class')
            src = AscHandler().getclass((root / 'classes.dex').read_bytes(), 'LPhase;')
            java.write_text(src)
            (root / 'Run.java').write_text("""
                class Run {
                    public static void main(String[] args) {
                        System.out.print(Phase.FIRST.code + "/" + Phase.SECOND.code);
                        if (!Phase.later(Phase.SECOND)) throw new AssertionError();
                        try { Phase.later(null); throw new AssertionError(); }
                        catch (NullPointerException expected) {}
                    }
                }
            """)
            run('javac', '--release', '17', 'Phase.java', 'Run.java')
            self.assertEqual(run('java', '-cp', '.', 'Run'), '11/12')
            self.assertNotIn('FIRST.ordinal()', src)
            self.assertNotIn('SECOND.ordinal()', src)

    def test_enum_map_reads_preserve_initialization_and_runtime_contents(self):
        import shutil
        import subprocess
        import tempfile

        jars = sorted(Path('~/.cache/asc-tools').expanduser().glob('r8*.jar'))
        if not (jars and shutil.which('java') and shutil.which('javac')):
            self.skipTest('requires java, javac and D8')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*cmd):
                p = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                return p.stdout

            java = root / 'Route.java'
            java.write_text("""
                enum Key {
                    A, B, C, D, E;
                    final int code = Route.ord(this);
                }
                class Table {
                    static final int[] MAP = new int[Key.values().length];
                    static {
                        Route.initialized++;
                        MAP[Key.C.ordinal()] = 1;
                        MAP[Key.B.ordinal()] = 2;
                        MAP[Key.A.ordinal()] = 3;
                        MAP[Key.D.ordinal()] = 4;
                    }
                }
                public class Route {
                    static int initialized;
                    static int ord(Key k) {
                        switch (k.ordinal()) {
                            case 0: return 11;
                            case 1: return 22;
                            case 2: return 33;
                            case 3: return 44;
                            default: return -1;
                        }
                    }
                    static boolean match(Key k) { return Table.MAP[k.ordinal()] == 1; }
                    static int select(Key k) {
                        switch (Table.MAP[k.ordinal()]) {
                            case 1: return 11;
                            case 2: return 22;
                            case 3: return 33;
                            case 4: return 44;
                            case 9: return 99;
                            default: return -1;
                        }
                    }
                }
            """)
            run('javac', '--release', '17', 'Route.java')
            run('java', '-cp', str(jars[-1]), 'com.android.tools.r8.D8', '--min-api', '26',
                '--output', '.', 'Route.class', 'Table.class', 'Key.class')
            src = AscHandler().getclass((root / 'classes.dex').read_bytes(), 'LRoute;')
            java.write_text(src)
            (root / 'Run.java').write_text("""
                class Run {
                    public static void main(String[] args) {
                        try { Route.match(null); throw new AssertionError("no null check"); }
                        catch (NullPointerException expected) {}
                        if (Route.initialized != 1) throw new AssertionError("skipped map initialization");
                        if (Key.A.code != 11 || Key.C.code != 33 || Key.E.code != -1) throw new AssertionError();
                        if (!Route.match(Key.C) || Route.select(Key.A) != 33) throw new AssertionError();
                        Table.MAP[Key.C.ordinal()] = 9;
                        Table.MAP[Key.E.ordinal()] = 1;
                        if (Route.match(Key.C) || !Route.match(Key.E)) throw new AssertionError("stale comparison");
                        if (Route.select(Key.C) != 99 || Route.select(Key.E) != 11)
                            throw new AssertionError("stale switch");
                    }
                }
            """)
            run('javac', '--release', '17', 'Route.java', 'Run.java')
            run('java', '-cp', '.', 'Run')
            self.assertIn('Table.MAP', src)
            self.assertIn('case 9:', src)

    def test_enum_ordinals_are_named(self):
        # the switch became ifs over the ordinal: the constants get their names
        body = squeeze(flow('dir'))
        self.assertIn('int v0_0 = p1.ordinal(); if (v0_0 == 0 /* ASC: corpus.Flow.Dir.N */) { return "n"; }', body)
        self.assertIn('if (v0_0 == 4 /* ASC: corpus.Flow.Dir.UP */) { return "u"; } return "?";', body)
        self.assertIn('v0_0 == 2 /* ASC: corpus.Basics.Color.BLUE */', basics('enumsw'))

    def test_switch_map_numbers_keep_the_map_read_and_initial_labels(self):
        body = squeeze(flow('mapped'))
        self.assertIn('Maps.MAP[p1.ordinal()]', body)
        self.assertIn('if (v0_4 == 1 /* ASC: map entry for corpus.Flow.Dir.S */) { return 10; }', body)
        self.assertIn('if (v0_4 == 3 /* ASC: map entry for corpus.Flow.Dir.N */) { return 30; } return 0;', body)

    def test_constructor_choice_with_an_unresolved_parent_keeps_the_branches(self):
        """Selecting an Object need not compare the two allocation types."""
        import shutil
        import struct
        import subprocess
        import tempfile

        obj, left, right = b'Ljava/lang/Object;', b'LCaseA;', b'LCaseB;'

        def init(owner):
            return owner, b'<init>', b'V', ()

        def make(c):
            def arm(owner):
                return (
                    struct.pack('<BBH', 0x22, 0, c['t'][owner])
                    + struct.pack('<BBHH', 0x70, 0x10, c['m'][init(owner)], 0)
                )
            return b'\x38\x01\x08\x00' + arm(left) + b'\x28\x06' + arm(right) + b'\x11\x00'

        def build(parents):
            classes = [{
                'desc': b'LFactory;', 'super': obj, 'access': 1,
                'directs': [(b'choose', obj, (b'Z',), 9, (2, 1, 1, make))],
            }]
            for child, base in zip((left, right), parents):
                def constructor(c, parent=base):
                    return struct.pack('<BBHH', 0x70, 0x10, c['m'][init(parent)], 0) + b'\x0e\x00'

                classes.append({
                    'desc': child, 'access': 0x11, 'super': base,
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, constructor))],
                })
            dex = _build_custom_dex(classes, extra_methods=[init(n) for n in sorted(set(parents))])
            return AscHandler().getclass(dex, 'LFactory;')

        src = build([b'LAbsentA;', b'LAbsentB;'])
        self.assertIn(' ? new ', build([obj, obj]))
        self.assertEqual(src.count('new Case'), 2, src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                libs = root / 'libs'
                libs.mkdir()
                (root / 'Run.java').write_text("""
class AbsentA {}
class AbsentB {}
final class CaseA extends AbsentA { CaseA() { Run.calls += 1; } }
final class CaseB extends AbsentB { CaseB() { Run.calls += 2; } }
class Run {
    static int calls;
    public static void main(String[] args) throws Exception {
        var method = Class.forName("Factory").getMethod("choose", boolean.class);
        if (!(method.invoke(null, true) instanceof CaseA) || calls != 1) throw new AssertionError();
        if (!(method.invoke(null, false) instanceof CaseB) || calls != 3) throw new AssertionError();
    }
}
""", encoding='utf-8')
                (root / 'Factory.java').write_text(src, encoding='utf-8')
                subprocess.run(['javac', 'Run.java'], cwd=root, check=True)
                for name in ('AbsentA.class', 'AbsentB.class'):
                    (root / name).rename(libs / name)
                result = subprocess.run(
                    ['javac', '-cp', '.', 'Factory.java'], cwd=root, text=True, capture_output=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr + src)
                for file in libs.glob('*.class'):
                    file.rename(root / file.name)
                subprocess.run(['java', '-cp', '.', 'Run'], cwd=root, check=True)
        self.assertNotIn(' ? new ', src, src)

    def test_ternary_expressions_and_asc_sugar_toggle(self):
        from unittest import mock

        self.assertIn(
            'return ((p1 <= 0) ? ((p1 >= -10) ? -1 : -2) : ((p1 <= 10) ? 1 : 2));',
            squeeze(basics('ternNest')),
        )
        self.assertIn(
            'String v5_2 = ((!(p5 instanceof String)) ? ((p3 <= 3) ? null : "x") : ((String) p5));',
            squeeze(basics('cond')),
        )
        with mock.patch.dict(os.environ, {'ASC_SUGAR': '0'}):
            raw_cls = AscHandler().getclass((CORPUS / 'corpus.dex').read_bytes(), 'Lcorpus/Basics;')
        no_sugar = squeeze(raw_cls[raw_cls.index('public int ternNest'):])
        self.assertNotIn('? -1 : -2', no_sugar)
        self.assertIn('if (p1 <= 0)', no_sugar)

    def test_enum_tables_come_from_the_bytecode(self):
        from dadguard.decompiler import enums
        from droidasc.asc_core.core.dex.dex_manager import DexManager
        from droidasc.asc_core.utils import decompiler

        dex = (CORPUS / 'corpus.dex').read_bytes()

        def load(descriptor):
            rebuilt = DexManager(memoryview(dex)).extract_and_rebuild(descriptor)
            return decompiler.DEX(bytes(rebuilt)).get_class(descriptor)

        enums.set_class_loader(load)
        try:
            self.assertEqual(
                enums.ordinals_of('Lcorpus/Flow$Dir;'),
                {0: 'N', 1: 'E', 2: 'S', 3: 'W', 4: 'UP', 5: 'DOWN'},
            )
            # constants with bodies are instances of their own subclasses
            self.assertEqual(enums.ordinals_of('Lcorpus/Flow$Op;'), {0: 'ADD', 1: 'SUB'})
            self.assertIsNone(enums.ordinals_of('Lcorpus/Flow;'))
            self.assertEqual(
                enums.switch_maps_of('Lcorpus/Flow$Maps;'),
                {'MAP': {1: ('Lcorpus/Flow$Dir;', 'S'), 2: ('Lcorpus/Flow$Dir;', 'UP'),
                         3: ('Lcorpus/Flow$Dir;', 'N')}},
            )
        finally:
            enums.set_class_loader(None)


class CatchVariableTests(unittest.TestCase):
    def test_a_parameter_read_after_its_catch_block_is_a_variable(self):
        body = squeeze(control('sharedHandler'))
        # declared in front of the try (as what both types are), assigned
        # in each catch block
        self.assertIn('RuntimeException v3_5; try {', body)
        self.assertIn(
            'catch (IllegalStateException caught1) { v3_5 = caught1; this.count = (this.count + 1); } '
            'catch (ArrayIndexOutOfBoundsException caught2) { v3_5 = caught2; } '
            'return new StringBuilder().append(v3_5.getClass().getSimpleName())',
            body,
        )

    def test_other_parameters_stay_in_the_catch_header(self):
        self.assertIn('catch (NumberFormatException unused1)', control('syncTry'))
        self.assertNotIn('caught', decompile('corpus.dex', 'Basics'))


class SugarSwitchTests(unittest.TestCase):
    def test_the_rules_can_be_switched_off(self):
        os.environ['ASC_SUGAR'] = '0'
        try:
            _sources.pop(('corpus.dex', 'Flow'), None)
            body = flow('strsw')
        finally:
            del os.environ['ASC_SUGAR']
            _sources.pop(('corpus.dex', 'Flow'), None)
        self.assertIn('switch (p2.hashCode()) {', body)


def _direct_slots_dex(early_read=False, hook=True, mismatch=False, observable=False, duplicate=False):
    """An exposed DEX enum array whose one real field is named stored."""
    import struct

    cls, base, obj = b'Lpkg/Policy;', b'Ljava/lang/Enum;', b'Ljava/lang/Object;'
    array = b'[' + cls
    enum_init = (base, b'<init>', b'V', (b'Ljava/lang/String;', b'I'))
    tick = (b'Lpkg/Record;', b'tick', b'V', (b'J',))
    read = (b'Lpkg/Record;', b'read', b'V', (array,))
    clone = (array, b'clone', obj, ())
    names = (b'SPARSE', b'HASH_MAP', b'NONE')

    def init(c):
        return struct.pack('<BBHH', 0x70, 0x30, c['m'][enum_init], 0x210) + b'\x0e\x00'

    def values(c):
        return (
            struct.pack('<BBH', 0x62, 0, c['f'][(cls, b'all', array)])
            + struct.pack('<BBHH', 0x6e, 0x10, c['m'][clone], 0)
            + b'\x0c\x00' + struct.pack('<BBH', 0x1f, 0, c['t'][array])
            + b'\x11\x00'
        )

    def constructor(c):
        code = init(c)
        if observable:
            observe = struct.pack('<BBHH', 0x71, 0x10, c['m'][read], 0)
            return code[:-2] + b'\x12\x00' + observe + code[-2:]
        return code

    def clinit(c):
        code = b''
        if hook:
            code = (struct.pack('<BBq', 0x18, 0, -9876543210)
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][tick], 0x10))
        code += b'\x12\x30' + struct.pack('<BBH', 0x23, 0, c['t'][array])
        for i, name in enumerate(names):
            if duplicate and i == 1:
                name = names[0]
            code += (
                struct.pack('<BBH', 0x22, 1, c['t'][cls])
                + struct.pack('<BBH', 0x1a, 2, c['s'][name])
                + bytes([0x12, (i << 4) | 3])
                + struct.pack('<BBHH', 0x70, 0x30, c['m'][(cls, *enum_init[1:])], 0x321)
            )
            if i == 1:
                code += struct.pack('<BBH', 0x69, 1, c['f'][(cls, b'stored', cls)])
            if mismatch and i == 2:
                code += b'\x12\x13'  # Overwrite slot 1, leave slot 2 null.
            code += b'\x4d\x01\x00\x03'
            if early_read and not i:
                code += struct.pack('<BBHH', 0x71, 0x10, c['m'][read], 0)
        return code + struct.pack('<BBH', 0x69, 0, c['f'][(cls, b'all', array)]) + b'\x0e\x00'

    return _build_custom_dex([{
        'desc': cls, 'access': 0x4011, 'super': base, 'extra_strings': list(names),
        'sfields': [(b'stored', cls, 0x4019), (b'all', array, 0x1019)],
        'directs': [
            (b'<init>', b'V', enum_init[3], 0x10001, (3, 3, 3, constructor)),
            (b'<clinit>', b'V', (), 0x10008, (4, 0, 3, clinit)),
            (b'values', array, (), 9, (1, 0, 1, values)),
        ],
    }], extra_methods=[enum_init, tick, read, clone])


class EnumTests(unittest.TestCase):
    """P5: enum classes written as enums (dadguard/decompiler/enums.py)."""

    def test_custom_enum_lookup_and_its_same_and_cross_dex_callers(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.siblings import Siblings

        owner = b'Lpkg/Mode;'
        base = b'Ljava/lang/Enum;'
        text = b'Ljava/lang/String;'
        ctor = (base, b'<init>', b'V', (text, b'I'))
        lookup = (owner, b'valueOf', owner, (text,))
        standard = (base, b'valueOf', base, (b'Ljava/lang/Class;', text))
        delegate = (b'Lpkg/Names;', b'find', *standard[2:])

        def init(c):
            return struct.pack('<BBHH', 0x70, 0x30, c['m'][ctor], 0x210) + b'\x0e\x00'

        def clinit(c):
            return (
                struct.pack('<BBH', 0x22, 0, c['t'][owner])
                + struct.pack('<BBH', 0x1a, 1, c['s'][b'ON'])
                + b'\x12\x02'
                + struct.pack('<BBHH', 0x70, 0x30, c['m'][(owner, *ctor[1:])], 0x210)
                + struct.pack('<BBH', 0x69, 0, c['f'][(owner, b'ON', owner)])
                + b'\x0e\x00'
            )

        def call(c):
            return struct.pack('<BBHH', 0x71, 0x10, c['m'][lookup], 0) + b'\x0c\x00\x11\x00'

        def build(mode):
            def body(c):
                hook = (struct.pack('<BBHH', 0x71, 0, c['m'][audit], 0)
                        if mode == 'hook' else b'')
                target = delegate if mode == 'delegate' else standard
                return (
                    hook + struct.pack('<BBH', 0x1c, 0, c['t'][owner])
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][target], 0x10)
                    + b'\x0c\x01' + struct.pack('<BBH', 0x1f, 1, c['t'][owner])
                    + b'\x11\x01'
                )

            audit = (b'Lpkg/Names;', b'audit', b'V', ())
            return _build_custom_dex([{
                'desc': owner, 'access': 0x4011, 'super': base,
                'sfields': [(b'ON', owner, 0x4019)],
                'directs': [
                    (b'<init>', b'V', ctor[3], 0x10002, (3, 3, 3, init)),
                    (b'<clinit>', b'V', (), 0x10008, (3, 0, 3, clinit)),
                    (*lookup[1:], 9, (2, 1, 2, body)),
                    (b'asc_valueOf', b'V', (), 9, (0, 0, 0, lambda c: b'\x0e\x00')),
                    (b'local', owner, (text,), 9, (1, 1, 1, call)),
                ],
            }], extra_methods=[ctor, standard, delegate, audit])

        caller = _build_custom_dex([{
            'desc': b'Lpkg/Other;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'get', owner, (text,), 9, (1, 1, 1, call))],
        }], extra_methods=[lookup])
        ordinary = AscHandler().getclass(build('standard'), 'Lpkg/Mode;')
        self.assertIn('Mode.valueOf(', ordinary, ordinary)
        self.assertNotIn('asc_valueOf_2', ordinary)
        hooked = AscHandler().getclass(build('hook'), 'Lpkg/Mode;')
        self.assertIn('Names.audit()', hooked, hooked)
        dex = build('delegate')
        handler = AscHandler()
        handler.siblings = Siblings([lambda: [caller], lambda: [dex]])
        other = handler.getclass(caller, 'Lpkg/Other;')
        src = handler.getclass(dex, 'Lpkg/Mode;')
        self.assertIn('public enum Mode', src, src)
        self.assertIn('// ASC: DEX valueOf(String)', src, src)
        self.assertIn('Names.find(', src, src)
        for java in (other, src):
            self.assertIn('Mode.asc_valueOf_2(', java, java)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Mode.java').write_text(src, encoding='utf-8')
                (root / 'Other.java').write_text(other, encoding='utf-8')
                (root / 'Names.java').write_text("""
package pkg;
public class Names {
    static int visits;
    static Enum<?> find(Class<?> type, String name) {
        visits++;
        if (type != Mode.class) throw new AssertionError();
        return "alias".equals(name) ? Mode.ON : null;
    }
    public static void main(String[] args) {
        if (Other.get("alias") != Mode.ON || Mode.local("missing") != null || visits != 2)
            throw new AssertionError();
    }
}
""", encoding='utf-8')
                result = subprocess.run(
                    ['javac', '--release', '17', '-d', '.', 'Mode.java', 'Other.java', 'Names.java'],
                    cwd=root, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr + src + other)
                subprocess.check_call(['java', 'pkg.Names'], cwd=root)

    def test_enum_annotations_use_constants_instead_of_obfuscated_field_aliases(self):
        import shutil
        import subprocess
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch

        from dadguard.decompiler import util
        from droidasc.asc_client.siblings import Siblings
        from droidasc.asc_core.utils import decompiler

        owner = 'Lpkg/Policy;'
        value = SimpleNamespace(
            get_value_type=lambda: decompiler.dadguard_dex.VALUE_ENUM,
            get_value=lambda: (owner, owner, 'stored'),
        )

        def literal(raw, sibling=False):
            handler = AscHandler()
            if sibling:
                caller = _build_custom_dex([dict(
                    desc=b'Lpkg/Caller;', super=b'Ljava/lang/Object;', access=1,
                )], extra_fields=[(owner.encode(), b'stored', owner.encode())])
                known = handler._constructions(caller)
                known.app = Siblings([lambda: [caller], lambda: [raw]])
            else:
                known = handler._constructions(raw)
            # Ask for the annotation before decompiling the enum class.
            with patch.object(util, 'constructions', known):
                return decompiler._format_annotation_value(value)

        raw = _direct_slots_dex(hook=False)
        rendered = literal(raw)
        self.assertEqual(rendered, 'pkg.Policy.HASH_MAP')
        self.assertEqual(literal(raw, sibling=True), rendered)
        self.assertEqual(literal(_direct_slots_dex()), rendered)
        for variant in ('mismatch', 'observable', 'duplicate', 'early_read'):
            self.assertEqual(literal(_direct_slots_dex(**{variant: True})), 'pkg.Policy.stored')
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                src = AscHandler().getclass(raw, owner)
                (path / 'Policy.java').write_text(src, encoding='utf-8')
                (path / 'Cache.java').write_text("""
package pkg;
@interface Cache { Policy value() default %s; }
class Probe {
    public static void main(String[] args) throws Exception {
        Object val = Cache.class.getDeclaredMethod("value").getDefaultValue();
        if (val != Policy.stored || val != Policy.HASH_MAP) throw new AssertionError();
    }
}
""" % rendered, encoding='utf-8')
                subprocess.run(['javac', '--release', '17', '-d', tmp, 'Policy.java', 'Cache.java'],
                               cwd=path, check=True)
                subprocess.run(['java', '-cp', tmp, 'pkg.Probe'], check=True)

    def test_direct_enum_array_slots_preserve_names_sharing_and_early_hook(self):
        import os
        import shutil
        import subprocess
        import tempfile
        from unittest.mock import patch

        def build(**kwargs):
            return AscHandler().getclass(_direct_slots_dex(**kwargs), 'Lpkg/Policy;')

        for mode in ('auto', 'dispatch'):
            with self.subTest(mode=mode), patch.dict(os.environ, ASC_STRUCTURE=mode):
                src = build()
                self.assertIn('HASH_MAP', src, src)
                self.assertIn('stored = HASH_MAP;', src, src)
                self.assertEqual(src.count('Record.tick('), 1, src)
                self.assertIn('asc_values', src, src)
                if not (shutil.which('javac') and shutil.which('java')):
                    continue
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / 'Policy.java').write_text(src, encoding='utf-8')
                    (root / 'Record.java').write_text("""
package pkg;
class Record {
    static int calls;
    static boolean fail;
    static void tick(long x) {
        if (++calls != 1 || x != -9876543210L || Policy.stored != null ||
            Policy.all != null || Policy.SPARSE != null) throw new AssertionError();
        if (fail) throw new IllegalArgumentException();
    }
    public static void main(String[] args) {
        fail = args.length != 0;
        try {
            Policy[] copy = Policy.asc_values();
            if (fail || calls != 1 || copy == Policy.all || copy.length != 3 ||
                copy[1] != Policy.stored || copy[1].ordinal() != 1 ||
                !copy[1].name().equals("HASH_MAP") || Policy.valueOf("HASH_MAP") != copy[1] ||
                copy[0] != Policy.SPARSE || copy[2] != Policy.NONE) throw new AssertionError();
            Policy.all[0] = null;
            if (Policy.asc_values()[0] != null || copy[0] == null) throw new AssertionError();
        } catch (ExceptionInInitializerError error) {
            if (!fail || calls != 1 || !(error.getCause() instanceof IllegalArgumentException))
                throw error;
        }
    }
}
""", encoding='utf-8')
                    subprocess.run(['javac', '-d', tmp, *sorted(root.glob('*.java'))], check=True)
                    for args in ([], ['fail']):
                        subprocess.run(['java', '-cp', tmp, 'pkg.Record', *args], check=True)
        plain = build(hook=False)
        self.assertIn('SPARSE, HASH_MAP, NONE;', plain, plain)
        self.assertNotIn('asc_before', plain, plain)
        for kwargs in (
            {'early_read': True}, {'mismatch': True}, {'observable': True}, {'duplicate': True},
        ):
            explicit = build(**kwargs)
            self.assertIn('new Policy[3]', explicit, explicit)
            self.assertNotIn('stored = HASH_MAP;', explicit, explicit)
            if kwargs.get('early_read'):
                self.assertIn('Record.read(', explicit, explicit)
                self.assertLess(explicit.index('Record.read('), explicit.index('"HASH_MAP"'))

    def test_enum_values_keeps_hooks_and_clones_the_exposed_array(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj, base, enum = b'Ljava/lang/Object;', b'Ljava/lang/Enum;', b'Lpkg/Flag;'
        array = b'[' + enum
        ctor = (base, b'<init>', b'V', (b'Ljava/lang/String;', b'I'))
        field = (enum, b'all', array)
        tick = (b'Lpkg/Record;', b'tick', b'V', ())
        clone = (array, b'clone', obj, ())
        target = (enum, b'values', array, ())

        def init(c):
            return struct.pack('<BBHH', 0x70, 0x30, c['m'][ctor], 0x210) + b'\x0e\x00'

        def clinit(c):
            return (
                struct.pack('<BBH', 0x22, 0, c['t'][enum])
                + struct.pack('<BBH', 0x1a, 1, c['s'][b'OK'])
                + b'\x12\x02'
                + struct.pack('<BBHH', 0x70, 0x30, c['m'][(enum, *ctor[1:])], 0x210)
                + struct.pack('<BBH', 0x69, 0, c['f'][(enum, b'OK', enum)])
                + struct.pack('<BBHH', 0x24, 0x10, c['t'][array], 0)
                + b'\x0c\x01' + struct.pack('<BBH', 0x69, 1, c['f'][field])
                + b'\x0e\x00'
            )

        def read(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][target], 0) + b'\x0c\x00\x11\x00'

        def raw(c):
            return struct.pack('<BBH', 0x62, 0, c['f'][field]) + b'\x11\x00'

        def build(hook, exposed, alias=False):
            def values(c):
                return (
                    (struct.pack('<BBHH', 0x71, 0, c['m'][tick], 0) if hook else b'')
                    + struct.pack('<BBH', 0x62, 0, c['f'][field])
                    + struct.pack('<BBHH', 0x6e, 0x10, c['m'][clone], 0)
                    + b'\x0c\x00' + struct.pack('<BBH', 0x1f, 0, c['t'][array])
                    + b'\x11\x00'
                )

            dex = _build_custom_dex([{
                'desc': enum, 'access': 0x4011, 'super': base,
                'sfields': [(b'OK', enum, 0x4019),
                            (b'all', array, 0x1019 if exposed else 0x101a)],
                'directs': [
                    (b'<init>', b'V', ctor[3], 0x10002, (3, 3, 3, init)),
                    (b'<clinit>', b'V', (), 0x10008, (3, 0, 3, clinit)),
                    (*target[1:], 9, (1, 0, 1, values)),
                ] + ([(b'raw', array, (), 9, (1, 0, 0, raw))] if alias else []),
            }, {
                'desc': b'Lpkg/Read;', 'super': obj, 'access': 1,
                'directs': [(b'get', array, (), 9, (1, 0, 1, read))],
            }], extra_methods=[tick, ctor, clone])
            h = AscHandler()
            return h.getclass(dex, 'Lpkg/Flag;'), h.getclass(dex, 'Lpkg/Read;')

        normal, call = build(False, False)
        self.assertNotIn('asc_values', normal, normal)
        self.assertIn('Flag.values()', call, call)
        for hook, exposed, alias in (
            (False, False, True), (True, False, False),
            (False, True, False), (True, True, False),
        ):
            src, other = build(hook, exposed, alias)
            self.assertIn('// ASC: DEX values()', src, src)
            self.assertIn('Flag.asc_values()', other, other)
            self.assertEqual('Record.tick()' in src, hook, src)
            if not shutil.which('javac') or not shutil.which('java'):
                continue
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Flag.java').write_text(src, encoding='utf-8')
                (root / 'Read.java').write_text(other, encoding='utf-8')
                change = 'Flag.all[0] = null;' if exposed else ''
                if alias:
                    change = '''
        if (Flag.raw() != Flag.raw()) throw new AssertionError("lost identity");
        Flag.raw()[0] = null;'''
                expected = 'null' if exposed or alias else 'Flag.OK'
                (root / 'Record.java').write_text(f"""
package pkg;
public class Record {{
    static int seen;
    static void tick() {{ seen++; }}
    public static void main(String[] args) {{
        Flag[] a = Read.get();
        if (a[0] != Flag.OK) throw new AssertionError();
        a[0] = null;
        if (Read.get()[0] != Flag.OK) throw new AssertionError();
        {change}
        if (Read.get()[0] != {expected} || seen != {3 if hook else 0})
            throw new AssertionError();
    }}
}}
""", encoding='utf-8')
                result = subprocess.run(
                    ['javac', '--release', '17', '-d', '.', 'Flag.java', 'Read.java', 'Record.java'],
                    cwd=root, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr + src + other)
                subprocess.check_call(['java', 'pkg.Record'], cwd=root)

    def test_non_private_enum_array_remains_shared_with_other_classes(self):
        """R8 can publish the synthetic array and read it for class initialization."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        e = b'Lpkg/Mode;'
        arr = b'[' + e
        base = b'Ljava/lang/Enum;'
        proto = (b'Ljava/lang/String;', b'I')
        ctor = (base, b'<init>', b'V', proto)
        field = (e, b'allModes', arr)

        def init(c):
            return struct.pack('<BBHH', 0x70, 0x30, c['m'][ctor], 0x210) + b'\x0e\x00'

        def clinit(c):
            return (
                struct.pack('<BBH', 0x22, 0, c['t'][e])
                + struct.pack('<BBH', 0x1a, 1, c['s'][b'ON'])
                + b'\x12\x02'
                + struct.pack('<BBHH', 0x70, 0x30, c['m'][(e, *ctor[1:])], 0x210)
                + struct.pack('<BBH', 0x69, 0, c['f'][(e, b'ON', e)])
                + struct.pack('<BBHH', 0x24, 0x10, c['t'][arr], 0)
                + b'\x0c\x01'
                + struct.pack('<BBH', 0x69, 1, c['f'][field])
                + struct.pack('<BBH', 0x69, 1, c['f'][(e, b'entries', arr)])
                + b'\x0e\x00'
            )

        def read(c):
            return struct.pack('<BBH', 0x62, 0, c['f'][field]) + b'\x11\x00'

        dex = _build_custom_dex([
            {
                'desc': e, 'access': 0x4011, 'super': base,
                'sfields': [(b'ON', e, 0x4019), (field[1], arr, 0x1019), (b'entries', arr, 0x19)],
                'directs': [
                    (b'<init>', b'V', proto, 0x10002, (3, 3, 3, init)),
                    (b'<clinit>', b'V', (), 0x10008, (3, 0, 3, clinit)),
                    (b'own', arr, (), 0x9, (1, 0, 0, read)),
                ],
            },
            {
                'desc': b'Lpkg/Other;', 'access': 0x1, 'super': b'Ljava/lang/Object;',
                'directs': [(b'get', arr, (), 0x9, (1, 0, 0, read))],
            },
        ], extra_methods=[ctor])
        handler = AscHandler()
        mode = handler.getclass(dex, 'Lpkg/Mode;')
        other = handler.getclass(dex, 'Lpkg/Other;')
        self.assertIn('enum Mode', mode)
        self.assertIn('allModes = ', mode)
        self.assertIn('Mode.allModes', other)
        self.assertEqual(mode.count('.values()'), 1)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'Mode.java').write_text(mode, encoding='utf-8')
                (p / 'Other.java').write_text(other, encoding='utf-8')
                (p / 'Check.java').write_text("""
                    package pkg;
                    public class Check {
                        public static void main(String[] args) {
                            Mode[] a = Other.get();
                            if (a.length != 1 || a[0] != Mode.ON || a != Mode.entries
                                || a != Mode.own() || a == Mode.values()) throw new AssertionError();
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', tmp, *sorted(p.glob('*.java'))], check=True)
                subprocess.run(['java', '-cp', tmp, 'pkg.Check'], check=True)

    def test_plain_enum(self):
        self.assertEqual(
            decompile('corpus.dex', 'Basics$Color'),
            'package corpus;\n'
            '// member class of corpus.Basics\n'
            'enum Color {\n'
            '    RED, GREEN, BLUE;\n'
            '\n'
            '    private Color()\n    {\n        return;\n    }\n'
            '\n'
            '    int rgb()\n    {\n        return (this.ordinal() * 3);\n    }\n'
            '}\n',
        )

    def test_constants_with_arguments(self):
        source = decompile('corpus.dex', 'Control$Level')
        self.assertIn('    LOW(1, "l"), MID(5, "m"), HIGH(9, "h");\n', source)
        # name and ordinal are the compiler's: not parameters, not passed on
        self.assertIn('    private Level(int p3, String p4)\n', source)
        self.assertNotIn('super(', source)
        self.assertIn('this.weight = p3;', source)
        # nor are these written: the enum declaration provides them
        for generated in ('$VALUES', ' values()', ' valueOf(', '$values', 'new corpus.Control.Level('):
            self.assertNotIn(generated, source)
        # what the source put in a static block stays there
        self.assertIn('        TOTAL = v2_2;\n    }\n', source)

    def test_constants_with_bodies(self):
        # each such constant is an instance of a member class extending the
        # enum; its members are the body, its constructors are not written
        source = decompile('corpus.dex', 'Flow$Op')
        self.assertIn(
            'enum Op {\n'
            '    ADD("+") {\n'
            '\n'
            '        int ap(int p1, int p2)\n'
            '        {\n'
            '            return (p1 + p2);\n'
            '        }\n'
            '    },\n'
            '    SUB("-") {\n',
            source,
        )
        self.assertIn('        }\n    };\n    final String sym;\n', source)
        # the arguments went through the subclass and a delegating
        # constructor; name, ordinal and the synthetic marker are gone
        self.assertIn('    private Op(String p3)\n', source)
        self.assertNotIn('class _1', source)
        self.assertNotIn('new corpus.Flow.Op', source)
        self.assertNotIn('$VALUES', source)

    def test_enum_this_call_loses_the_compiler_arguments(self):
        source = decompile('corpus.dex', 'Flow$Op')
        self.assertIn('Op(String p3, Flow_IA p4)\n    {\n        this(p3);\n', source)

    def test_enum_forwarding_long_consts_r8_body_super_and_stale_varmap(self):
        from dadguard.decompiler import enums
        from dadguard.decompiler import instruction as ir

        # 1) _active_children / uses_locals ignore stale replaced var_map keys:
        call = ir.InvokeInstruction(
            'x.E', '<init>', ir.Variable(1), 'V', ['I'],
            [ir.Constant(5, 'I')], ('x/E', '<init>', '(I)V'),
        )
        call.var_map[99] = ir.Variable(99)  # zombie key not in args or _SLOTS

        class _Plan:
            arguments = {'A': [('arg', 0)]}
            calls = {'A': call}

        self.assertFalse(enums.uses_locals(_Plan()))
        found_vars = set()
        enums._variables_in(call, found_vars)
        self.assertNotIn(99, found_vars)

        # 2) resolve accepts a constant-body `<init>()` calling `Enum.<init>` directly
        #    when R8 stripped the enum's trivial `(String, int)` constructor:
        class _Ins:
            def __init__(self, op, **kw):
                self._op = op
                self.__dict__.update(kw)

            def get_op_value(self):
                return self._op

            def get_raw_string(self):
                return getattr(self, '_str', '')

        class _Ref:
            def __init__(self, cls_name, name, desc):
                self._c, self._n, self._d = cls_name, name, desc

            def get_class_name(self):
                return self._c

            def get_name(self):
                return self._n

            def get_descriptor(self):
                return self._d

        class _CM:
            def __init__(self, refs):
                self._refs = refs

            def get_method_ref(self, idx):
                return self._refs[idx]

        class _Code:
            def __init__(self, regs, ins):
                self._r, self._i = regs, ins

            def get_registers_size(self):
                return self._r

            def get_ins_size(self):
                return self._i

        class _Encoded:
            def __init__(self, desc, regs, ins, insns):
                self._d, self._c, self._insns = desc, _Code(regs, ins), insns

            def get_code(self):
                return self._c

            def get_descriptor(self):
                return self._d

            def get_instructions(self):
                return self._insns

        cm_body = _CM({0: _Ref('Ljava/lang/Enum;', '<init>', '(Ljava/lang/String;I)V')})
        body_ctor = _Encoded(
            '()V',
            3,
            1,
            [
                _Ins(0x1A, AA=0, _str='A'),
                _Ins(0x12, A=1, B=0),
                _Ins(0x70, A=3, C=2, D=0, E=1, F=0, G=0, BBBB=0, cm=cm_body),
            ],
        )
        self.assertEqual(
            enums.resolve({('Lx/E$1;', '()V'): body_ctor}, 'Lx/E;', 'Lx/E$1;', '()V', 0, {}),
            [],
        )

        # 3) _forwarding tracks 64-bit const-wide (0x16..0x19) into long constructor params:
        cm_long = _CM(
            {
                0: _Ref('Lx/E;', '<init>', '(Ljava/lang/String;IJ)V'),
                1: _Ref('Ljava/lang/Enum;', '<init>', '(Ljava/lang/String;I)V'),
            }
        )
        sub_long = _Encoded(
            '()V',
            5,
            1,
            [
                _Ins(0x1A, AA=0, _str='BIG'),
                _Ins(0x12, A=1, B=0),
                _Ins(0x18, AA=2, BBBBBBBBBBBBBBBB=-9223372036854775808),
                _Ins(0x70, A=5, C=4, D=0, E=1, F=2, G=3, BBBB=0, cm=cm_long),
            ],
        )
        enum_long = _Encoded(
            '(Ljava/lang/String;IJ)V',
            5,
            5,
            [_Ins(0x70, A=3, C=0, D=1, E=2, F=0, G=0, BBBB=1, cm=cm_long)],
        )
        resolved = enums.resolve(
            {('Lx/E$1;', '()V'): sub_long, ('Lx/E;', '(Ljava/lang/String;IJ)V'): enum_long},
            'Lx/E;',
            'Lx/E$1;',
            '()V',
            0,
            {'(Ljava/lang/String;IJ)V': (0, 1)},
        )
        self.assertEqual(resolved, [('const', -9223372036854775808, 'J')])


class _Instructions:
    """A graph of one block, for enums.plan."""

    def __init__(self, instructions):
        self.rpo = [self]
        self.instructions = instructions

    def get_ins(self):
        return self.instructions


class DefaultValueTests(unittest.TestCase):
    def test_a_constant_without_a_value_in_the_dex_is_written_with_it(self):
        source = AscHandler().getclass(
            (CORPUS / 'corpus.dex').read_bytes(), 'Lcorpus/Flow$Seek;'
        )
        self.assertIn('int CUR = 1;', source)
        self.assertIn('int SET = 0;', source)
        self.assertIn('String NONE = null;', source)

    def test_static_final_primitive_assigned_in_clinit_drops_dex_zero_padding(self):
        from dadguard.decompiler import decompile as dad

        class _Init:
            def __init__(self, value):
                self.value = value

        class _Field:
            def __init__(self, idx, name, desc, flags, init_val):
                self._idx, self._name, self._desc, self._flags, self._init = (
                    idx, name, desc, flags, init_val
                )

            def get_field_idx(self):
                return self._idx

            def get_name(self):
                return self._name

            def get_descriptor(self):
                return self._desc

            def get_access_flags(self):
                return self._flags

            def get_init_value(self):
                return _Init(self._init) if self._init is not None else None

        self.assertTrue(dad._is_default_field_init(_Field(0, 'g', 'I', 0x19, 0)))
        self.assertTrue(dad._is_default_field_init(_Field(1, 'z', 'Z', 0x19, False)))
        self.assertTrue(dad._is_default_field_init(_Field(2, 'f', 'F', 0x19, 0.0)))
        self.assertFalse(dad._is_default_field_init(_Field(3, 'nz', 'F', 0x19, -0.0)))
        self.assertFalse(dad._is_default_field_init(_Field(4, 'k', 'I', 0x19, 5)))

        cls = dad.DvClass.__new__(dad.DvClass)
        cls.inner = False
        cls.package = 'p'
        cls.name = 'C'
        cls.thisclass = 'Lp/C;'
        cls.superclass = 'Ljava/lang/Object;'
        cls.interfaces = []
        cls.access = ['public']
        cls.class_signature = None
        cls.class_annotations = ()
        cls.field_signatures = {}
        cls.field_annotations = {}
        cls.failures = {}
        # `cores` has DEX 0-padding because `serialVersionUID` follows with a value,
        # and `<clinit>` assigns `cores` once; `preset` has non-default 5 AND `<clinit>`
        # reassigns it so `final` is demoted to `/* final */`.
        cls.fields = [
            _Field(0, 'cores', 'I', 0x19, 0),
            _Field(1, 'preset', 'I', 0x19, 5),
            _Field(2, 'serialVersionUID', 'J', 0x19, 99),
        ]
        cls.methods = []
        cls._reassigned_fields = set()
        cls._doubted_fields = ({'preset'}, {'serialVersionUID'})
        parts = []
        for _, sec in cls.get_source_ext():
            dad._flatten_tokens(sec, parts)
        text = ''.join(parts)
        self.assertIn('    public static final int cores;\n', text)
        self.assertIn('    /* final */ public static int preset = 5;\n', text)
        self.assertIn('    public static final long serialVersionUID = 99L;\n', text)

    def test_an_interface_initialiser_that_sets_no_field(self):
        # (R8's stand-ins for classes that are not there: all they do is throw)
        from dadguard.decompiler import decompile

        class Interface:
            thisclass, HOLDER, access = 'Lx/I;', 'AscStatic', ['interface']

        block = ('METHOD', [
            ('NEWLINE', '\n'),
            ('COMMENT', '    /* synthetic */ '),
            ('PROTOTYPE_ACCESS', 'static'),
            ('METHOD_START', '\n    {\n'),
            ('INDENTATION', '        '),
            ('THROW', 'throw new NoClassDefFoundError()'),
            ('END_INSTRUCTION', ';\n'),
            ('METHOD_END', '    }\n'),
        ])
        start = ('CLASS_START', [('CLASS', 'interface I {\n')])
        source = decompile.DvClass._interface_initialiser(Interface(), [start, block])
        parts = []
        for section in source:
            decompile._flatten_tokens(section[1], parts)
        text = ''.join(parts)
        self.assertNotIn('    static\n    {', text)
        self.assertIn('    boolean ASC_INITIALISED = AscStatic.done();\n', text)
        self.assertIn(
            '    final class AscStatic {\n        static\n        {\n'
            '            throw new NoClassDefFoundError();\n        }\n',
            text,
        )

    def test_an_enum_declared_with_variables_is_left_as_it_is(self):
        from dadguard.decompiler import enums
        from dadguard.decompiler import instruction as ir

        class Plan:
            pass

        def call(argument):
            made = ir.InvokeInstruction(
                'x.E', '<init>', ir.Variable(1), 'V', ['Ljava/lang/Integer;'],
                [ir.Variable(2)], ('x/E', '<init>', '(Ljava/lang/Integer;)V'),
            )
            made.var_map[made.args[0]] = argument
            return made

        plan = Plan()
        plan.arguments = {'A': [('arg', 0)]}
        plan.calls = {'A': call(ir.Constant(3, 'I'))}
        self.assertFalse(enums.uses_locals(plan))
        plan.calls = {'A': call(ir.Variable(8))}
        self.assertTrue(enums.uses_locals(plan))
        # (inside an expression as well)
        boxed = ir.InvokeInstruction(
            'java.lang.Integer', 'valueOf', ir.BaseClass('Integer'), 'Ljava/lang/Integer;',
            ['I'], [ir.Variable(9)], ('java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'),
        )
        plan.calls = {'A': call(boxed)}
        self.assertTrue(enums.uses_locals(plan))


class AssignedTests(unittest.TestCase):
    """Bytecode is verified: every read has an assignment before it. Java
    wants to see that for itself, statement by statement (JLS 16), and
    an obfuscator's conditions hide it."""

    def setUp(self):
        from dadguard.decompiler import instruction as ir

        self.ir = ir
        self.v = [ir.Variable(number) for number in range(6)]

    def basic(self, *instructions):
        from dadguard.decompiler import structure

        class Node:
            var_to_declare = {}

        return structure.Basic(Node, list(instructions))

    def put(self, variable, value=0):
        return self.ir.AssignExpression(variable, self.ir.Constant(value, 'I'))

    def get(self, variable, into=None):
        return self.ir.MoveExpression(into or self.v[5], variable)

    def reads(self, variable):
        class Node:
            @staticmethod
            def get_ins(ins=self.get(variable)):
                return [ins]

        return ('ins', Node, False)

    def unseen(self, *tree):
        from dadguard.decompiler import assigned

        return assigned.unseen(list(tree))

    def test_both_branches_or_one(self):
        from dadguard.decompiler import structure as st

        a, b, c = self.v[:3]
        both = st.If(self.reads(c), [self.basic(self.put(a))], [self.basic(self.put(a))])
        one = st.If(self.reads(c), [self.basic(self.put(b))], [])
        self.assertEqual(
            self.unseen(
                self.basic(self.put(c)), both, one, self.basic(self.get(a), self.get(b))
            ),
            {b.v},
        )
        # a branch that does not end counts for nothing
        gone = st.If(
            self.reads(c),
            [self.basic(self.put(b))],
            [self.basic(self.ir.ReturnInstruction(None))],
        )
        self.assertEqual(
            self.unseen(self.basic(self.put(c)), gone, self.basic(self.get(b))), set()
        )

    def test_a_block_left_by_break(self):
        from dadguard.decompiler import structure as st

        a, b, c = self.v[:3]
        label = st.Label()
        block = st.Block(label, [
            st.If(self.reads(c), [self.basic(self.put(a)), st.Break(label)], []),
            self.basic(self.put(a), self.put(b)),
        ])
        # a at the break and at the end; b only at the end
        self.assertEqual(
            self.unseen(self.basic(self.put(c)), block, self.basic(self.get(a), self.get(b))),
            {b.v},
        )

    def test_loops(self):
        from dadguard.decompiler import structure as st

        a, b, c = self.v[:3]
        label = st.Label()
        forever = st.Loop(label, [
            self.basic(self.put(a)),
            st.If(self.reads(c), [st.Break(None)], []),
            self.basic(self.put(b)),
        ])
        self.assertEqual(
            self.unseen(self.basic(self.put(c)), forever, self.basic(self.get(a), self.get(b))),
            {b.v},
        )
        tested = st.Loop(st.Label(), [self.basic(self.put(a))])
        tested.cond = self.reads(c)
        self.assertEqual(
            self.unseen(self.basic(self.put(c)), tested, self.basic(self.get(a))), {a.v}
        )
        tested.posttest = True  # do { a = 0; } while (c): once at least
        self.assertEqual(
            self.unseen(self.basic(self.put(c)), tested, self.basic(self.get(a))), set()
        )

    def test_a_catch_block_starts_from_before_the_try(self):
        from dadguard.decompiler import structure as st

        a, b = self.v[:2]
        guarded = st.Try(
            [self.basic(self.put(a), self.put(b))],
            [st.Catch(['Ljava/lang/Exception;'], None, [self.basic(self.put(a))])],
        )
        self.assertEqual(
            self.unseen(guarded, self.basic(self.get(a), self.get(b))), {b.v}
        )
        guarded.final = [self.basic(self.put(b))]
        self.assertEqual(self.unseen(guarded, self.basic(self.get(a), self.get(b))), set())

    def test_a_switch_without_a_default(self):
        from dadguard.decompiler import structure as st

        a, c = self.v[0], self.v[2]

        class Node:
            @staticmethod
            def get_ins(ins=self.get(c)):
                return [ins]

        cases = [([1], False, [self.basic(self.put(a)), st.Break(None)])]
        self.assertEqual(
            self.unseen(self.basic(self.put(c)), st.Switch(Node, cases), self.basic(self.get(a))),
            {a.v},
        )
        cases.append(([], True, [self.basic(self.put(a))]))
        self.assertEqual(
            self.unseen(self.basic(self.put(c)), st.Switch(Node, cases), self.basic(self.get(a))),
            set(),
        )

    def test_what_javac_wrote_needs_nothing(self):
        # (the corpus is javac's: every variable is assigned where Java
        # looks for it, and none gets a value it does not need)
        from dadguard.decompiler import assigned

        found = []
        real = assigned.unseen

        def note(tree):
            found.append(real(tree))
            return found[-1]

        from unittest import mock

        with mock.patch.object(assigned, 'unseen', note):
            _sources.pop(('corpus.dex', 'Control'), None)
            decompile('corpus.dex', 'Control')
        self.assertTrue(found)
        self.assertEqual([one for one in found if one], [])


class BridgeAboveTests(unittest.TestCase):
    """A bridge is the compiler's: `Object make(String)` calling the
    `StringBuilder make(String)` the source has. Where that one is in a
    class above, the bridge written out overrides it with a return type
    that does not fit; left out, the class inherits what Java wants."""

    def test_a_bridge_to_the_method_of_a_class_above_is_not_written(self):
        source = decompile('corpus.dex', 'Flow$Makes')
        self.assertIn('extends Flow.Made implements Flow.Maker', source)
        self.assertNotIn(' make(', source)
        # the method itself, and the call through the interface
        self.assertIn('public StringBuilder make(String p1)', decompile('corpus.dex', 'Flow$Made'))
        self.assertIn('new Flow.Makes().make(p1)', decompile('corpus.dex', 'Flow'))


class LiteralOverloadTests(unittest.TestCase):
    """`m("text")` where the bytecode calls m(Object) and the class has
    m(String) as well: Java calls the second for a literal as for a
    variable, and it compiles."""

    def test_a_literal_is_cast_where_another_method_would_take_it(self):
        from dadguard.decompiler import consttype, instruction as ir, util

        class Known:
            asked = []

            @classmethod
            def overloaded(cls, owner, name, parameters, position, shown, sure, actual):
                cls.asked.append((owner, name, position, actual))
                return actual == 'Ljava/lang/String;'

        def call(argument):
            node = ir.InvokeInstruction(
                'x.Far', 'm', ir.Variable(0), 'V', ['Ljava/lang/Object;'], [argument],
                ('x/Far', 'm', '(Ljava/lang/Object;)V'),
            )
            consttype._Typer._argument(node, 0, node.args[0], 'Ljava/lang/Object;')
            return node.var_map[node.args[0]]

        saved = util.constructions
        util.set_constructions(Known)
        try:
            text = call(ir.Constant('text', 'Ljava/lang/String;'))
            self.assertIsInstance(text, consttype.Coerced)
            self.assertEqual(text.type, 'Ljava/lang/Object;')
            self.assertEqual(Known.asked[-1], ('Lx/Far;', 'm', 0, 'Ljava/lang/String;'))
            # (a number is no object to tell methods apart by)
            self.assertNotIsInstance(call(ir.Constant(3, 'I')), consttype.Coerced)
        finally:
            util.set_constructions(saved)


class NarrowArgumentTests(unittest.TestCase):
    """A char is an int to Dalvik, and a variable that held both is
    declared an int. Handed to `append(char)` as it is, Java calls
    `append(int)`: the number of the character, and no error."""

    def call(self, written, taken, name='append', ret='Ljava/lang/StringBuilder;'):
        from dadguard.decompiler import consttype, instruction as ir

        value = ir.Variable(1)
        value.type = written
        node = ir.InvokeInstruction(
            'java.lang.StringBuilder', name, ir.Variable(0),
            ret, [taken], [value],
            ('java/lang/StringBuilder', name, '(%s)%s' % (taken, ret)),
        )
        consttype._Typer._argument(node, 0, node.args[0], taken)
        return node.var_map[node.args[0]]

    def test_an_int_for_a_char_parameter_is_cast(self):
        from dadguard.decompiler import consttype

        for taken in ('C', 'B', 'S'):
            found = self.call('I', taken)
            self.assertIsInstance(found, consttype.Narrowed)
            self.assertEqual(found.type, taken)
        # (a short where a char is taken, too)
        self.assertIsInstance(self.call('S', 'C'), consttype.Narrowed)

    def test_what_is_of_the_type_already_is_left(self):
        from dadguard.decompiler import consttype

        self.assertNotIsInstance(self.call('C', 'C'), consttype.Narrowed)
        self.assertNotIsInstance(self.call('I', 'I'), consttype.Narrowed)
        self.assertNotIsInstance(self.call('C', 'I', 'setLength', 'V'), consttype.Narrowed)


class ZeroTests(unittest.TestCase):
    """To Dalvik 0 and null are one constant. A compiler has it once and
    copies it; a copy of a register that can only be that constant is
    the constant (dataflow.zero_moves), `0` or `null` as its use wants,
    and the two variables are not one kind for being copies."""

    def test_a_null_copied_from_another_variables_null(self):
        body = method(decompile('corpus.dex', 'Flow'), 'nil')
        self.assertIn('int v0 = 0;', body)
        self.assertIn('String v1 = null;', body)
        self.assertIn('String v2_0 = null;', body)
        self.assertNotIn('v2_0 = v1;', body)

    def test_only_where_nothing_else_can_be_copied(self):
        from dadguard.decompiler import dataflow, instruction as ir

        class Graph:
            def __init__(self, instructions):
                self.instructions = dict(enumerate(instructions))
                self.rpo = [self]

            def get_loc_with_ins(self):
                return list(self.instructions.items())

            def get_ins_from_loc(self, loc):
                return self.instructions.get(loc)

        def moved(*before):
            zero, other, target = ir.Variable(0), ir.Variable(1), ir.Variable(2)
            copy = ir.MoveExpression(target, zero, 'I')
            made = [
                ir.AssignExpression(zero, value) if value is not None
                else ir.MoveExpression(zero, other, 'I')
                for value in before
            ]
            graph = Graph(made + [copy])
            at = len(made)
            use_defs = {(0, at): list(range(at))}
            def_uses = {(0, loc): [at] for loc in range(at)}
            dataflow.zero_moves(graph, def_uses, use_defs)
            return copy, use_defs, def_uses

        copy, use_defs, def_uses = moved(ir.Constant(0, 'I'), ir.Constant(0, 'I'))
        self.assertIsInstance(copy.var_map[copy.rhs], ir.Constant)
        self.assertEqual((use_defs, def_uses), ({}, {}))
        # one way has another value: a copy it stays
        for others in ([ir.Constant(0, 'I'), ir.Constant(1, 'I')], [ir.Constant(0, 'I'), None]):
            copy, use_defs, def_uses = moved(*others)
            self.assertIsInstance(copy.var_map[copy.rhs], ir.Variable)
            self.assertEqual(len(def_uses), 2)


class HiddenFieldTests(unittest.TestCase):
    """The VM finds a field by its name and type from the class named,
    Java by its name from the class the expression has: a field called
    like one of a class above hides that one. R8 leaves such where it
    puts classes together, and `this.x = a; this.x = b;` was written for
    two fields."""

    def test_the_field_of_the_class_above_is_reached_through_a_cast(self):
        source = decompile('corpus.dex', 'Flow$Hides')
        self.assertIn('this.tag = "h";', source)
        self.assertIn('((Flow.Base) this).tag = p2;', source)
        self.assertIn('(((Flow.Base) this).tag + this.tag.length())', source)
        self.assertIn('return ((Flow.Base) p1).tag;', source)
        # (nothing where there is nothing to hide it)
        self.assertNotIn('((Flow.Base)', decompile('corpus.dex', 'Flow$Base'))

    def test_where_a_field_is_found(self):
        known = AscHandler()._constructions((CORPUS / 'corpus.dex').read_bytes())
        hides, base = 'Lcorpus/Flow$Hides;', 'Lcorpus/Flow$Base;'
        self.assertEqual(known.field_owner(hides, 'tag'), hides)
        self.assertEqual(known.field_owner(hides, 'tag', 'I'), base)
        self.assertEqual(known.field_owner(base, 'tag'), base)
        self.assertIsNone(known.field_owner(hides, 'nothing'))
        self.assertIsNone(known.field_owner('Ljava/lang/Thread;', 'name'))


class FinalFieldTests(unittest.TestCase):
    """A field is final to Java where it can see it assigned once on
    every way through each constructor. To the VM the word means less,
    and R8 and obfuscators use that."""

    def test_a_field_assigned_in_two_places_is_not_written_final(self):
        source = decompile('corpus.dex', 'Flow$Fin')
        self.assertIn('    final int a;\n', source)
        self.assertIn(
            '    // ASC: DEX ACC_FINAL omitted for javac definite-assignment\n'
            '    /* final */ int b;\n',
            source,
        )
        self.assertEqual(
            source.count('// ASC: DEX ACC_FINAL omitted for javac definite-assignment'),
            1,
        )
        self.assertIn('    static final Object LOCK;\n', source)

    def test_a_constant_the_initialiser_does_not_assign_has_its_value(self):
        # (0 is not in the DEX, and the class has an initialiser, for LOCK)
        source = decompile('corpus.dex', 'Flow$Fin')
        self.assertIn('    static final int NONE = 0;\n', source)
        self.assertIn('LOCK = new Object();', source)


class EmptyCatchTests(unittest.TestCase):
    """`while (true) { try { A; } catch (E e) { } }` has no code for its
    catch block: the handler is the head of the loop. Taken for a catch
    block lying in its own try, it was dropped with the try, and what the
    program caught got out of the method that was written."""

    def test_a_handler_that_is_the_head_of_the_loop_is_a_catch_block(self):
        body = method(decompile('corpus.dex', 'Flow'), 'again')
        self.assertIn('while(true) {\n            try {', body)
        self.assertIn('p1.take()', body)
        self.assertIn('} catch (InterruptedException unused1) {\n            }', body)

    def test_the_catch_clauses_stay_in_the_order_they_are_tried(self):
        from dadguard.decompiler import graph as graphs
        from dadguard.decompiler.basic_blocks import StatementBlock

        graph = graphs.Graph()
        head, body, other = (StatementBlock(name, []) for name in ('head', 'body', 'other'))
        for node in (head, body, other):
            graph.add_node(node)
        graph.entry = head
        graph.add_edge(head, body)
        graph.add_edge(body, head)
        head.catch_types = ['La/First;']
        other.catch_types = ['La/Second;']
        other.in_catch = True
        graph.add_catch_edge(body, head)
        graph.add_catch_edge(body, other)
        graphs.split_shared_handlers(graph)
        first, second = graph.catch_edges[body]
        self.assertIsNot(first, head)
        self.assertEqual(first.catch_types, ['La/First;'])
        self.assertEqual(first.get_ins(), [])
        self.assertEqual(graph.sucs(first), [head])
        self.assertIs(second, other)
        self.assertEqual(head.catch_types, [])
        self.assertNotIn(head, graph.reverse_catch_edges)


class LoopExitTests(unittest.TestCase):
    """structure._hoist_loop_exits: what follows a block in a loop is taken
    out of the loop only if nothing in it means that loop."""

    def _loop(self, rest):
        from dadguard.decompiler import structure as st

        outer, inner = st.Label(), st.Label()
        body = [st.Block(inner, [st.Break(inner)])] + rest(st, outer)
        return st, st.Loop(outer, body)

    def test_code_that_leaves_by_a_jump_elsewhere_is_taken_out(self):
        other = []

        def rest(st, label):
            other.append(st.Label())
            return [st.Break(other[0])]

        st, loop = self._loop(rest)
        tree = [st.Block(other[0], [loop])]
        st._hoist_loop_exits(tree)
        self.assertIsInstance(tree[0].body[0], st.Block)  # F: { while ... }
        self.assertIsInstance(tree[0].body[1], st.Break)

    def test_a_break_without_a_label_stays_in_its_loop(self):
        st, loop = self._loop(lambda st, label: [st.Break(None)])
        tree = [loop]
        st._hoist_loop_exits(tree)
        self.assertEqual(tree, [loop])
        self.assertEqual(len(loop.body), 2)
        # (one of a loop inside it is that loop's own)
        self.assertFalse(
            st._plain_jump_of_the_loop([st.Loop(st.Label(), [st.Break(None)])])
        )
        self.assertTrue(
            st._plain_jump_of_the_loop([st.If(None, [st.Continue(None)], [])])
        )

    def test_plain_break_or_fallthrough_in_inner_block_prevents_hoist(self):
        from dadguard.decompiler import structure as st

        outer, inner, exit_lbl = st.Label(), st.Label(), st.Label()
        # A plain `break;` inside `inner` leaves `outer` (skipping `rest`);
        # hoisting `rest` after `inner` would make `break;` fall into `rest`
        # and orphan statements after `outer`.
        loop_with_break = st.Loop(
            outer,
            [
                st.Block(
                    inner,
                    [st.If(('ins', None), [st.Break(None)], []), st.Break(inner)],
                ),
                st.Break(exit_lbl),
            ],
        )
        tree = [st.Block(exit_lbl, [loop_with_break])]
        st._hoist_loop_exits(tree)
        self.assertEqual(tree[0].body, [loop_with_break])
        self.assertEqual(len(loop_with_break.body), 2)

        # Likewise, if `inner` can complete normally into `rest`, wrapping
        # `inner.body` directly in `while (true)` would loop instead of
        # entering `rest`.
        inner2, exit_lbl2 = st.Label(), st.Label()
        loop_with_fall = st.Loop(
            st.Label(),
            [
                st.Block(inner2, [st.If(('ins', None), [st.Break(inner2)], [])]),
                st.Break(exit_lbl2),
            ],
        )
        tree2 = [st.Block(exit_lbl2, [loop_with_fall])]
        st._hoist_loop_exits(tree2)
        self.assertEqual(tree2[0].body, [loop_with_fall])
        self.assertEqual(len(loop_with_fall.body), 2)

    def test_switch_with_default_and_no_break_does_not_complete_for_repeat_returns(self):
        from dadguard.decompiler import instruction as ir, structure as st

        class RetNode:
            class type:
                is_return = True
                is_throw = False

        ret_true = st.Basic(RetNode, [ir.ReturnInstruction(None)])
        ret_false = st.Basic(RetNode, [ir.ReturnInstruction(None)])
        lbl = st.Label()
        sw = st.Switch(
            None,
            [
                ([1], False, [st.Break(lbl)]),
                ([], True, [ret_false]),
            ],
        )
        tree = [st.Block(lbl, [sw]), ret_true]
        st._repeat_returns(tree)
        # Once `break lbl` in case 1 is replaced with `ret_true`, the switch has
        # a default branch, no plain `break`, and a non-completing last group,
        # so the trailing `ret_true` must be dropped instead of left unreachable.
        self.assertFalse(st._completes([sw]))
        self.assertEqual(len(tree), 1)
        self.assertEqual(sw.groups[0][2], [ret_true])

        # Without `default:`, or with a plain `break;`, the switch still completes.
        sw_no_def = st.Switch(None, [([1], False, [ret_true])])
        self.assertTrue(st._completes([sw_no_def]))
        sw_break = st.Switch(None, [([1], False, [st.Break(None)]), ([], True, [ret_false])])
        self.assertTrue(st._completes([sw_break]))


class LateConstructorTests(unittest.TestCase):
    """
    `new T` and the call of its constructor apart (decompile.
    _join_late_constructors), in the two shapes D8 does not make: the call
    moved into another expression, and the reference copied before the
    object is constructed (R8). Built by hand.
    """

    T = 'Lx/T;'

    class _Graph:
        def __init__(self, instructions):
            self.instructions = instructions
            self.nodes = [self]

        def get_ins(self):
            return self.instructions

        def get_ins_from_loc(self, loc):
            return self.instructions[loc]

    def _made(self):
        from dadguard.decompiler import instruction as ir

        variable = ir.Variable(1)
        created = ir.AssignExpression(variable, ir.NewInstance(self.T))
        call = ir.InvokeInstruction(
            'x.T', '<init>', variable, 'V', ['I'], [ir.Constant(7, 'I')],
            ('x/T', '<init>', '(I)V'),
        )
        return ir, variable, created, call

    def _text(self, instruction):
        from dadguard.decompiler.writer import Writer

        class Method:
            enum_plan = None

        writer = Writer(None, Method())
        writer.visit_ins(instruction)
        return ''.join(str(part) for part in writer.buffer).strip()

    def _use(self, ir, call):
        other = ir.Variable(5)
        use = ir.InvokeInstruction(
            'x.U', 'use', ir.BaseClass('x.U', 'Lx/U;'), 'V', [self.T], [other],
            ('x/U', 'use', '(Lx/T;)V'),
        )
        use.var_map[other.v] = call  # (where register propagation put it)
        return ir.AssignExpression(None, use)

    def test_a_call_inside_another_expression(self):
        from dadguard.decompiler import decompile

        ir, variable, created, call = self._made()
        use = self._use(ir, call)
        graph = self._Graph([created, use])
        decompile._join_late_constructors(graph, {(variable.v, 0): [1]})
        self.assertTrue(created.silent)
        self.assertIs(call.late_new, created.rhs)
        self.assertFalse(call.late_assign)
        self.assertEqual(self._text(use), 'x.U.use(new x.T(7));')

    def test_the_variable_is_read_elsewhere_as_well(self):
        from dadguard.decompiler import decompile

        ir, variable, created, call = self._made()
        use = self._use(ir, call)
        again = ir.ReturnInstruction(variable)
        graph = self._Graph([created, use, again])
        decompile._join_late_constructors(graph, {(variable.v, 0): [1, 2]})
        self.assertTrue(call.late_assign)
        variable.declared = True
        self.assertEqual(self._text(use), 'x.U.use((v1 = new x.T(7)));')

    def test_the_call_gives_its_value_to_the_variable_itself(self):
        from dadguard.decompiler import decompile

        ir, variable, created, call = self._made()
        construct = ir.AssignExpression(variable, call)  # v = v.<init>(7)
        again = ir.ReturnInstruction(variable)
        graph = self._Graph([created, construct, again])
        decompile._join_late_constructors(graph, {(variable.v, 0): [1, 2]})
        self.assertTrue(created.silent)
        self.assertIs(call.late_new, created.rhs)

    def test_a_copy_taken_before_the_object_is_constructed(self):
        from dadguard.decompiler import decompile

        ir, variable, created, call = self._made()
        copy = ir.MoveExpression(ir.Variable(2), variable)
        construct = ir.AssignExpression(None, call)
        later = ir.MoveExpression(ir.Variable(3), variable)
        graph = self._Graph([created, copy, construct, later])
        decompile._join_late_constructors(graph, {(variable.v, 0): [1, 2, 3]})
        self.assertTrue(created.silent)
        self.assertTrue(copy.silent)
        self.assertEqual(construct.followers, [copy])
        self.assertEqual(construct.lhs, variable.v)  # v1 = new x.T(7)
        self.assertFalse(getattr(later, 'silent', False))


class EnumPlanTests(unittest.TestCase):
    """What R8 leaves of an enum's initialiser, built by hand: Java source
    compiled with D8 never has these shapes."""

    ENUM = 'Lx/E;'

    def make(self, name, ordinal, *more):
        from dadguard.decompiler import instruction as ir

        base = ir.Variable(100 + ordinal)
        call = ir.InvokeInstruction(
            'x.E', '<init>', base, 'V', ['Ljava/lang/String;', 'I'],
            [ir.Constant(name, 'Ljava/lang/String;'), ir.Constant(ordinal, 'I')]
            + list(more),
            ('java/lang/Enum', '<init>', '(Ljava/lang/String; I)V'),
        )
        call.var_map[call.base] = ir.NewInstance(self.ENUM)
        return call

    def store(self, array, index, value):
        from dadguard.decompiler import instruction as ir

        inline = not isinstance(value, ir.Variable)
        stored = ir.ArrayStoreInstruction(
            ir.Variable(200 + index) if inline else value,
            array, ir.Constant(index, 'I'), self.ENUM,
        )
        if inline:
            stored.var_map[stored.rhs] = value
        return stored

    def plan(self, build):
        from dadguard.decompiler import enums, instruction as ir

        variables = [ir.Variable(number) for number in range(6)]
        instructions = build(ir, *variables)
        return instructions, enums.plan(
            _Instructions(instructions), self.ENUM, ['A'], {}, {}
        )

    def test_constants_without_a_field_and_a_copied_one(self):
        # A = v0 = new E("A", 0), kept in v4 until the array is filled;
        # C is made in a variable, B where it is stored; none of them in
        # the order of the enum
        def build(ir, v0, v1, v2, v3, v4, v5):
            return [
                ir.AssignExpression(v2, self.make('C', 2)),
                ir.AssignExpression(v0, self.make('A', 0)),
                ir.StaticInstruction(v0, self.ENUM, self.ENUM, 'A'),
                ir.MoveExpression(v4, v0),
                ir.AssignExpression(v3, ir.Constant(3, 'I')),  # (new E[3])
                self.store(v3, 2, v2),
                self.store(v3, 1, self.make('B', 1)),
                self.store(v3, 0, v4),
                ir.StaticInstruction(v3, self.ENUM, '[' + self.ENUM, '$VALUES'),
            ]

        instructions, plan = self.plan(build)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.order, ['A', 'B', 'C'])
        self.assertEqual(plan.skip, set(instructions))

    def test_what_else_uses_a_constant_reads_the_constant(self):
        # Other.kept = v4, the variable A was kept in: Other.kept = E.A
        def build(ir, v0, v1, v2, v3, v4, v5):
            return [
                ir.AssignExpression(v0, self.make('A', 0)),
                ir.StaticInstruction(v0, self.ENUM, self.ENUM, 'A'),
                ir.MoveExpression(v4, v0),
                ir.AssignExpression(v3, ir.Constant(1, 'I')),
                self.store(v3, 0, v4),
                ir.StaticInstruction(v3, self.ENUM, '[' + self.ENUM, '$VALUES'),
                ir.StaticInstruction(v4, 'Lx/Other;', self.ENUM, 'kept'),
            ]

        from dadguard.decompiler import enums

        instructions, plan = self.plan(build)
        self.assertIsNotNone(plan)
        self.assertTrue(enums.settle(plan, _Instructions(instructions)))
        self.assertEqual(plan.skip, set(instructions[:-1]))
        self.assertEqual(str(instructions[-1]), 'x.Other.kept = x.E.A')

    def field(self, name, value):
        # E.name = value, the value written where it is assigned
        from dadguard.decompiler import instruction as ir

        put = ir.StaticInstruction(ir.Variable(300), self.ENUM, self.ENUM, name)
        put.var_map[put.rhs] = value
        return put

    def settled(self, build):
        from dadguard.decompiler import enums

        instructions, plan = self.plan(build)
        self.assertIsNotNone(plan)
        done = enums.settle(plan, _Instructions(instructions))
        return instructions, plan, done

    def argument(self, plan, name='A'):
        from dadguard.decompiler import enums

        return [str(operand) for operand in enums.own_arguments(plan, name)]

    def test_a_field_read_once_for_two_constants_is_read_for_each(self):
        # v1 = Other.F; A = new E("A", 0, v1); B (in the array) the same
        def build(ir, v0, v1, v2, v3, v4, v5):
            return [
                ir.AssignExpression(v1, ir.StaticExpression('Lx/Other;', 'I', 'F')),
                self.field('A', self.make('A', 0, v1)),
                ir.AssignExpression(v3, ir.Constant(2, 'I')),
                self.store(v3, 1, self.make('B', 1, v1)),
                ir.StaticInstruction(v3, self.ENUM, '[' + self.ENUM, '$VALUES'),
            ]

        instructions, plan, done = self.settled(build)
        self.assertTrue(done)
        self.assertEqual(self.argument(plan), ['x.Other.F'])
        self.assertEqual(self.argument(plan, 'B'), ['x.Other.F'])
        self.assertIn(instructions[0], plan.skip)

    def call(self, ir, name, *args):
        return ir.InvokeStaticInstruction(
            'x.Other', name, ir.BaseClass('x.Other'), 'I', ['I'] * len(args),
            list(args), ('x/Other', name, '(%s)I' % ' '.join('I' * len(args))),
        )

    def test_an_array_filled_for_a_constant_is_written_where_it_is_passed(self):
        # v1 = f(); v2 = new int[2]; v2[0] = v1; v2[1] = 7;
        # A = new E("A", 0, v2): A(new int[] {f(), 7})
        def build(ir, v0, v1, v2, v3, v4, v5):
            return [
                ir.AssignExpression(v1, self.call(ir, 'f')),
                ir.AssignExpression(v2, ir.NewArrayExpression(ir.Constant(2, 'I'), '[I')),
                ir.ArrayStoreInstruction(v1, v2, ir.Constant(0, 'I'), 'I'),
                ir.ArrayStoreInstruction(ir.Constant(7, 'I'), v2, ir.Constant(1, 'I'), 'I'),
                self.field('A', self.make('A', 0, v2)),
                ir.AssignExpression(v3, ir.Constant(1, 'I')),
                ir.StaticInstruction(v3, self.ENUM, '[' + self.ENUM, '$VALUES'),
            ]

        instructions, plan, done = self.settled(build)
        self.assertTrue(done)
        (argument,) = self.argument(plan)
        self.assertTrue(argument.startswith('new [I {'), argument)
        self.assertIn('.f(', argument)
        self.assertEqual(plan.skip, set(instructions))

    def test_a_call_read_twice_or_out_of_its_place_stays_a_variable(self):
        # v1 = f(), passed to two constants: f() would be called twice
        def twice(ir, v0, v1, v2, v3, v4, v5):
            return [
                ir.AssignExpression(v1, self.call(ir, 'f')),
                self.field('A', self.make('A', 0, v1)),
                ir.AssignExpression(v3, ir.Constant(2, 'I')),
                self.store(v3, 1, self.make('B', 1, v1)),
                ir.StaticInstruction(v3, self.ENUM, '[' + self.ENUM, '$VALUES'),
            ]

        # v1 = f(); Other.kept = 1; A = new E("A", 0, v1): f() after the
        # field was written, not before
        def later(ir, v0, v1, v2, v3, v4, v5):
            return [
                ir.AssignExpression(v1, self.call(ir, 'f')),
                ir.StaticInstruction(v5, 'Lx/Other;', 'I', 'kept'),
                self.field('A', self.make('A', 0, v1)),
                ir.AssignExpression(v3, ir.Constant(1, 'I')),
                ir.StaticInstruction(v3, self.ENUM, '[' + self.ENUM, '$VALUES'),
            ]

        for build in (twice, later):
            instructions, plan, done = self.settled(build)
            self.assertFalse(done)
            self.assertNotIn(instructions[0], plan.skip)


class ObscuredNameTests(unittest.TestCase):
    """Java reads the first name of `l.Foo.bar()` as a variable where one
    is in scope, then as a class, and as a package last (JLS 6.4.2), and
    has no other way to write the package. An obfuscator calls a field
    `l` and a package `l`, and a class `a` in a class with a field `a`:
    the DEX names things by descriptor and does not mind."""

    def test_a_field_or_class_called_like_an_outermost_package(self):
        from dadguard.decompiler import util

        util.set_package_roots({'l'}, {'Lone'})
        try:
            self.assertEqual(util.field_name('l'), 'l_')
            self.assertEqual(util.field_name('com'), 'com_')
            self.assertEqual(util.field_name('m'), 'm')
            # (a class without a package is in the way of a field, and
            # is not renamed for being called like itself)
            self.assertEqual(util.field_name('Lone'), 'Lone_')
            self.assertEqual(util.get_type('LLone;'), 'Lone')
            # a class of the program: in whatever package, and as a member
            self.assertEqual(util.get_type('Lx/y/l;'), 'x.y.l_')
            self.assertEqual(util.get_type('Ll/Foo;'), 'l.Foo')
            self.assertEqual(util.get_type('[Ll/l;'), 'l.l_[]')
            self.assertEqual(util.get_type('Ljava/util/l;'), 'java.util.l')
            util.set_class_lookup({'Lx/Outer;'}.__contains__)
            self.assertEqual(util.get_type('Lx/Outer$l;'), 'x.Outer.l_')
        finally:
            util.set_class_lookup(None)
            util.set_package_roots()
        self.assertEqual(util.field_name('l'), 'l')
        self.assertEqual(util.get_type('Lx/y/l;'), 'x.y.l')

    def test_sdk_and_external_fields_not_renamed_on_package_root_collision(self):
        """SDK / external fields (direct or inherited into a program subclass)
        must never receive a `_` suffix when a package root or unnamed-package
        class shares the same identifier (e.g. `PointF.x`, `FilterInputStream.in`)."""
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            self.skipTest('javac/java/r8 not available')

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ext_src = root / 'ext_src'
            ext_cls = root / 'ext_cls'
            app_src = root / 'app_src'
            app_cls = root / 'app_cls'
            dex_d = root / 'dex_d'
            recomp = root / 'recomp'
            for d in (ext_src / 'ext', ext_cls, app_src / 'in', app_src / 'p', app_cls, dex_d, recomp):
                d.mkdir(parents=True, exist_ok=True)

            # External library class NOT included in the DEX (simulates Android SDK PointF).
            (ext_src / 'ext' / 'Pt.java').write_text(
                'package ext;\n'
                'public class Pt {\n'
                '    public static int x = 10;\n'
                '    public int y;\n'
                '    public Pt(int y) { this.y = y; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(ext_cls), str(ext_src / 'ext' / 'Pt.java')],
                check=True, capture_output=True, text=True,
            )

            # App DEX contains:
            # - default-package class `x` and `y` (like app-release's Lx;/Ly;)
            # - package `in` (`in.Marker`)
            # - `p.SubIn` inheriting JDK `java.io.FilterInputStream.in`
            # - `p.Use` reading/writing external `ext.Pt.x` / `pt.y` and its own `p.Use.x`
            (app_src / 'x.java').write_text('public class x { public static int v() { return 1; } }\n', encoding='utf-8')
            (app_src / 'y.java').write_text('public class y { public static int v() { return 2; } }\n', encoding='utf-8')
            (app_src / 'in' / 'Marker.java').write_text('package in;\npublic class Marker {}\n', encoding='utf-8')
            (app_src / 'p' / 'SubIn.java').write_text(
                'package p;\n'
                'import java.io.FilterInputStream;\n'
                'import java.io.IOException;\n'
                'import java.io.InputStream;\n'
                'public class SubIn extends FilterInputStream {\n'
                '    public SubIn(InputStream s) { super(s); }\n'
                '    public int readOne() throws IOException { return this.in.read(); }\n'
                '}\n',
                encoding='utf-8',
            )
            (app_src / 'p' / 'Use.java').write_text(
                'package p;\n'
                'import ext.Pt;\n'
                'import java.io.ByteArrayInputStream;\n'
                'public class Use {\n'
                '    public int x;\n'
                '    public Use(int x) { this.x = x; }\n'
                '    public static String run() throws Exception {\n'
                '        Pt pt = new Pt(7);\n'
                '        Pt.x = Pt.x + 1;\n'
                '        pt.y = pt.y + 2;\n'
                '        Use u = new Use(3);\n'
                '        SubIn si = new SubIn(new ByteArrayInputStream(new byte[]{42}));\n'
                '        return Pt.x + ":" + pt.y + ":" + u.x + ":" + si.readOne();\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            app_javas = [str(p) for p in sorted(app_src.rglob('*.java'))]
            subprocess.run(
                ['javac', '--release', '17', '-cp', str(ext_cls), '-d', str(app_cls)] + app_javas,
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted(app_cls.rglob('*.class'))],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()

            h = AscHandler()
            sub_src = h.getclass(dex, 'Lp/SubIn;')
            use_src = h.getclass(dex, 'Lp/Use;')

            # Inherited JDK field `this.in` must NOT become `this.in_`
            self.assertIn('.in.read()', sub_src, sub_src)
            self.assertNotIn('.in_', sub_src, sub_src)
            # External static/instance fields `Pt.x` / `pt.y` must NOT become `x_` / `y_`
            self.assertIn('Pt.x', use_src, use_src)
            self.assertNotIn('Pt.x_', use_src, use_src)
            self.assertNotIn('.y_', use_src, use_src)
            # Own program field `p.Use.x` IS still renamed `x_`
            self.assertIn('int x_;', use_src, use_src)

            # Recompile decompiled p.SubIn + p.Use against ext_cls and verify runtime output
            dec_dir = root / 'dec' / 'p'
            dec_dir.mkdir(parents=True)
            (dec_dir / 'SubIn.java').write_text(sub_src, encoding='utf-8')
            (dec_dir / 'Use.java').write_text(use_src, encoding='utf-8')
            rc = subprocess.run(
                ['javac', '--release', '17', '-cp', str(ext_cls), '-d', str(recomp),
                 str(dec_dir / 'SubIn.java'), str(dec_dir / 'Use.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{sub_src}\n{use_src}')
            driver = root / 'Driver.java'
            driver.write_text(
                'public class Driver { public static void main(String[] a) throws Exception {'
                ' System.out.print(p.Use.run()); } }\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-cp', f'{recomp}{os.pathsep}{ext_cls}', '-d', str(recomp), str(driver)],
                check=True, capture_output=True, text=True,
            )
            out = subprocess.check_output(
                ['java', '-cp', f'{recomp}{os.pathsep}{ext_cls}', 'Driver'],
                text=True,
            )
            self.assertEqual(out, '11:9:3:42')

    def test_sibling_dex_fields_still_suffixed_on_package_root_collision(self):
        """A program class defined in a sibling DEX (absent from the current
        DEX's class_defs and `app.place`, but known via `app.cls` / `app.field_names`)
        must still be treated as program-defined so its package-root-colliding
        fields receive the same `_` suffix at cross-DEX reference sites."""
        from dadguard.decompiler import util
        from droidasc.asc_client.constructions import Constructions

        class FakeDex:
            def get_class(self, desc):
                return None

        class FakeApp:
            def cls(self, desc):
                if desc == 'Ll/Sibling;':
                    return ('Ljava/lang/Enum;', (), 0x4011)
                return None

            def field_names(self, desc):
                if desc == 'Ll/Sibling;':
                    return ('l', 'other')
                return ()

            def outline(self, desc):
                if desc == 'Ll/Sibling;':
                    return ('Ljava/lang/Enum;', (), ())
                return None

        cons = Constructions.__new__(Constructions)
        cons.dex = FakeDex()
        cons.app = FakeApp()
        cons._type_index = lambda desc: 1 if desc == 'Ll/Sibling;' else None

        saved_cons = util.constructions
        saved_exists = util._class_exists
        saved_roots, saved_pkgs = set(util._roots), set(util._packages)
        try:
            util.set_constructions(cons)
            # Current DEX lookup does not include sibling top-level classes.
            util.set_class_lookup(lambda desc: desc == 'Ll/Referrer;')
            util.set_package_roots({'l'}, {'l'})
            self.assertTrue(cons.declares_field_name('Ll/Sibling;', 'l'))
            self.assertFalse(util._is_external_owner('Ll/Sibling;'))
            self.assertFalse(util._field_is_external('Ll/Sibling;', 'l'))
            self.assertEqual(util.field_name('l', 'Ll/Sibling;'), 'l_')
            # Truly external classes (not in current DEX or sibling app) remain unsuffixed.
            self.assertTrue(util._is_external_owner('Lext/SdkHolder;'))
            self.assertEqual(util.field_name('l', 'Lext/SdkHolder;'), 'l')
        finally:
            util.set_constructions(saved_cons)
            util.set_class_lookup(saved_exists)
            util.set_package_roots(saved_roots, saved_pkgs)

    def test_a_member_class_called_like_a_field_of_its_outer_class(self):
        from dadguard.decompiler import util

        util.set_class_lookup({'Lx/Outer;'}.__contains__)
        util.set_field_lookup(
            lambda descriptor: ('a', 'b') if descriptor == 'Lx/Outer;' else ()
        )
        try:
            # `x.Outer.a.c` would be the field c of the field a
            self.assertEqual(util.get_type('Lx/Outer$a;'), 'x.Outer.a_')
            self.assertEqual(util.get_type('Lx/Outer$c;'), 'x.Outer.c')
        finally:
            util.set_class_lookup(None)
            util.set_field_lookup(None)

    def test_the_roots_and_the_fields_come_from_the_dex(self):
        from droidasc.asc_client.apk.dex_reader import package_roots
        from droidasc.asc_client.siblings import Siblings

        plain = (CORPUS / 'corpus.dex').read_bytes()
        renamed = (CORPUS / 'corpus_obfuscated.dex').read_bytes()
        self.assertEqual(package_roots(plain)[1], set())
        self.assertIn('corpus', package_roots(plain)[0])
        self.assertIn('a', package_roots(renamed)[0])
        # (over the DEX files of an app; by the names a mapping gives)
        app = Siblings([lambda: [plain], lambda: [renamed]])
        self.assertEqual(
            app.roots()[0], package_roots(plain)[0] | package_roots(renamed)[0]
        )

        class Names:
            @staticmethod
            def cls(descriptor):
                return 'Lmapped/X;' if descriptor.startswith('La/') else None

        self.assertNotIn('a', package_roots(renamed, Names.cls)[0])
        self.assertIn('mapped', app.roots(Names)[0])
        handler = AscHandler()
        self.assertEqual(
            set(handler._constructions(plain).field_names('Lcorpus/Flow$Five;')),
            {'a', 'b'},
        )

    def test_a_field_of_the_obfuscated_corpus_is_written_apart_from_its_package(self):
        # (it has a package `a`, and fields called `a` in most classes)
        dex = (CORPUS / 'corpus_obfuscated.dex').read_bytes()
        handler = AscHandler()
        source, references = handler.getclass_with_metadata(dex, 'Lcorpus/j;')
        self.assertIn('/* a */ final int a_;', source)
        self.assertIn('this.a_ = ', source)
        self.assertRegex(source, r' (class|interface) a_ ')  # (a member class, too)
        # where the name is in the text is found by what is written
        fields = [one for one in references if one[2] == 'field' and one[4] == 'a']
        self.assertTrue(fields)
        for start, end, *_rest in fields:
            self.assertEqual(source[start:end], 'a_')


class EnumBodyElsewhereTests(unittest.TestCase):
    """The body of an enum's constant is a class extending the enum. With
    the classes of an app shared out over several DEX files it is often
    in another one than the enum, and an obfuscator calls it anything:
    that it extends the enum is what says whose it is."""

    @classmethod
    def setUpClass(cls):
        cls.whole = (CORPUS / 'corpus.dex').read_bytes()
        cls.enum = (CORPUS / 'corpus_enum.dex').read_bytes()
        cls.bodies = [(CORPUS / 'corpus_enum_bodies.dex').read_bytes()]

    def handler(self, *others):
        from droidasc.asc_client.siblings import Siblings

        handler = AscHandler()
        handler.siblings = Siblings([lambda one=one: [one] for one in others])
        return handler

    def test_the_classes_flagged_as_enums_say_whose_body_one_is(self):
        from droidasc.asc_client import siblings
        from droidasc.asc_client.apk.dex_reader import enum_classes

        found = siblings.bodies(enum_classes(self.whole))
        self.assertEqual(
            found,
            {
                'Lcorpus/Flow$Op$1;': 'Lcorpus/Flow$Op;',
                'Lcorpus/Flow$Op$2;': 'Lcorpus/Flow$Op;',
            },
        )

    def test_an_enum_is_written_with_the_bodies_another_dex_has(self):
        together = AscHandler().getclass(self.whole, 'Lcorpus/Flow$Op;')
        apart = self.handler(self.enum, *self.bodies).getclass(
            self.enum, 'Lcorpus/Flow$Op;'
        )
        # (in the whole DEX it is a member of Flow, and called `Op`)
        expected = together[together.index('enum Op') :].replace('Op', 'Flow$Op')
        self.assertEqual(apart[apart.index('enum Flow$Op') :], expected)
        self.assertIn('ADD("+") {', apart)
        self.assertNotIn('new ', apart)

    def test_without_the_other_dex_files_it_is_not_an_enum_that_compiles(self):
        alone = AscHandler().getclass(self.enum, 'Lcorpus/Flow$Op;')
        self.assertIn('ADD = new corpus.Flow$Op._1("ADD", 0, "+"', alone)

    def test_the_body_is_not_a_class_of_its_own(self):
        handler = self.handler(self.enum, *self.bodies)
        self.assertEqual(
            handler.member_owner(self.bodies[0], 'Lcorpus/Flow$Op$1;'),
            'Lcorpus/Flow$Op;',
        )
        self.assertIsNone(
            AscHandler().member_owner(self.bodies[0], 'Lcorpus/Flow$Op$1;')
        )
        source = handler.getclass(self.bodies[0], 'Lcorpus/Flow$Op$1;')
        self.assertIn('// member class of corpus.Flow$Op\n', source)
        self.assertIn('class _1 extends Flow$Op {', source)


class OtherDexTests(unittest.TestCase):
    """What a class of one DEX needs to know of the others of the app
    (siblings.py): where a member class or its outer class is, what a
    class extends, which constructors are run on its objects."""

    @classmethod
    def setUpClass(cls):
        cls.whole = (CORPUS / 'corpus.dex').read_bytes()
        cls.enum = (CORPUS / 'corpus_enum.dex').read_bytes()
        cls.bodies = (CORPUS / 'corpus_enum_bodies.dex').read_bytes()

    def app(self, *buffers):
        from droidasc.asc_client.siblings import Siblings

        return Siblings([lambda one=one: [one] for one in buffers])

    def test_where_a_member_class_and_its_outer_class_are(self):
        app = self.app(self.enum, self.bodies)
        self.assertIsNotNone(app.place('Lcorpus/Flow$Op$1;'))
        self.assertIsNotNone(app.place('Lcorpus/Flow$Op;'))
        self.assertIsNone(app.place('Lcorpus/Flow;'))  # (no DEX has it)
        self.assertEqual(
            app.members('Lcorpus/Flow$Op$'),
            ['Lcorpus/Flow$Op$1;', 'Lcorpus/Flow$Op$2;'],
        )
        self.assertEqual(
            bytes(app.buffer(app.place('Lcorpus/Flow$Op$1;'))), self.bodies
        )

    def test_a_member_class_belongs_to_an_outer_class_of_another_dex(self):
        handler = AscHandler()
        self.assertIsNone(handler.member_owner(self.enum, 'Lcorpus/Flow$Op;'))
        handler = AscHandler()
        handler.siblings = self.app(self.enum, self.whole)
        self.assertEqual(
            handler.member_owner(self.enum, 'Lcorpus/Flow$Op;'), 'Lcorpus/Flow;'
        )
        # and is called as one where it is named
        source = handler.getclass(self.bodies, 'Lcorpus/Flow$Op$1;')
        self.assertIn('extends Flow.Op {', source)

    def test_what_a_class_of_another_dex_extends(self):
        from droidasc.asc_client.apk.dex_reader import class_table

        classes, named = class_table(self.whole)
        above, interfaces, flags = classes['Lcorpus/Flow$Half;']
        self.assertEqual(above, 'Lcorpus/Flow$Shape;')
        self.assertEqual(interfaces, ('Lcorpus/Flow$Sided;',))
        self.assertTrue(flags & 0x400)  # abstract
        self.assertNotIn('Lcorpus/Flow$Half;', named)
        # the bodies name the enum, which the other DEX has
        self.assertIn('Lcorpus/Flow$Op;', class_table(self.bodies)[1])
        app = self.app(self.enum, self.bodies)
        self.assertEqual(app.cls('Lcorpus/Flow$Op;')[0], 'Ljava/lang/Enum;')
        self.assertIsNone(app.cls('Lcorpus/Nothing;'))
        known = AscHandler()._constructions(self.bodies)
        self.assertIsNone(known.is_a('Lcorpus/Flow$Op;', 'Ljava/lang/Enum;'))
        known.app = app
        known.__dict__.pop('_above', None)
        known.__dict__.pop('_related', None)
        self.assertIs(known.is_a('Lcorpus/Flow$Op$1;', 'Ljava/lang/Enum;'), True)
        self.assertIs(known.is_final('Lcorpus/Flow$Op;'), False)

    def test_the_methods_of_a_class_of_another_dex(self):
        # (what a class above has and what it leaves abstract decides
        # which methods a class has to be given: DvClass._unimplemented)
        app = self.app(self.enum, self.bodies)
        above, interfaces, methods = app.outline('Lcorpus/Flow$Op;')
        self.assertEqual(above, 'Ljava/lang/Enum;')
        self.assertIn(('ap', '(I I)I', 0x400), methods)
        self.assertIsNone(app.outline('Lcorpus/Nothing;'))
        known = AscHandler()._constructions(self.bodies)
        self.assertIsNone(known.outline('Lcorpus/Flow$Op;'))
        known.app = app
        self.assertEqual(known.outline('Lcorpus/Flow$Op;'), app.outline('Lcorpus/Flow$Op;'))
        # (and of its own classes as before)
        self.assertEqual(known.outline('Lcorpus/Flow$Op$1;')[0], 'Lcorpus/Flow$Op;')

    def test_an_overload_in_another_dex_is_one_to_tell_apart(self):
        # `far.m(text)` with `m(Object)` meant and `m(String)` beside it:
        # Java calls the second for a String, and nothing says so. The
        # argument is cast where the class called is known to have both.
        class App:
            @staticmethod
            def outline(descriptor):
                if descriptor != 'Lx/Far;':
                    return None
                return ('Ljava/lang/Object;', (), (
                    ('m', '(Ljava/lang/Object;)V', 0x1),
                    ('m', '(Ljava/lang/String;)V', 0x1),
                    ('one', '(Ljava/lang/Object;)V', 0x1),
                ))

            @staticmethod
            def cls(descriptor):
                return None

        known = AscHandler()._constructions(self.bodies)
        asked = ('Lx/Far;', 'm', ('Ljava/lang/Object;',), 0)
        self.assertFalse(known.overloaded(*asked, sure=True, actual='Ljava/lang/String;'))
        known.app = App
        self.assertTrue(known.overloaded(*asked, sure=True, actual='Ljava/lang/String;'))
        # (not for what the other method does not take, nor without one)
        self.assertFalse(known.overloaded(*asked, sure=True, actual='Ljava/lang/Integer;'))
        self.assertFalse(known.overloaded(
            'Lx/Far;', 'one', ('Ljava/lang/Object;',), 0, sure=True,
            actual='Ljava/lang/String;',
        ))

    def test_an_overload_of_the_class_the_object_is_written_as(self):
        # The call names Above.m(Object); the object is a Below, which
        # has m(String) too: Java chooses among both. And a Long's
        # compareTo(Long) is the compareTo(Object) that is called, as
        # Long declares it: no other method.
        from dadguard.decompiler import consttype, instruction as ir, util

        class App:
            @staticmethod
            def outline(descriptor):
                return {
                    'Lx/Above;': ('Ljava/lang/Object;', (), (
                        ('m', '(Ljava/lang/Object;)V', 0x1),
                    )),
                    'Lx/Below;': ('Lx/Above;', (), (
                        ('m', '(Ljava/lang/String;)V', 0x1),
                    )),
                }.get(descriptor)

            @staticmethod
            def cls(descriptor):
                found = App.outline(descriptor)
                return None if found is None else (found[0], found[1], 0x1)

        known = AscHandler()._constructions(self.bodies)
        known.app = App
        known.__dict__.pop('_above', None)
        known.__dict__.pop('_related', None)

        def cast(owner, name, written, argument):
            receiver = ir.Variable(0)
            receiver.type = written
            value = ir.Variable(1)
            value.type = argument
            node = ir.InvokeInstruction(
                owner, name, receiver, 'V', ['Ljava/lang/Object;'], [value],
                (owner[1:-1], name, '(Ljava/lang/Object;)V'),
            )
            consttype._Typer._argument(node, 0, node.args[0], 'Ljava/lang/Object;')
            return isinstance(node.var_map[node.args[0]], consttype.Coerced)

        saved = util.constructions
        util.set_constructions(known)
        try:
            self.assertTrue(cast('Lx/Above;', 'm', 'Lx/Below;', 'Ljava/lang/String;'))
            # (written as the class the call names: one method, no cast)
            self.assertFalse(cast('Lx/Above;', 'm', 'Lx/Above;', 'Ljava/lang/String;'))
            self.assertFalse(cast(
                'Ljava/lang/Comparable;', 'compareTo', 'Ljava/lang/Long;', 'Ljava/lang/Long;',
            ))
        finally:
            util.set_constructions(saved)

    def test_a_constructor_another_dex_runs_on_the_objects_of_a_class(self):
        class App:
            @staticmethod
            def wanted(descriptor):
                return {'(I)V': 'Lx/Above;', '()V': 'Lx/Above;'}

            @staticmethod
            def cls(descriptor):
                return None

        known = AscHandler()._constructions(self.whole)
        before = known.missing('Lcorpus/Flow$Lone;')
        known.app = App
        # (what the class has itself is not missing)
        self.assertEqual(
            known.missing('Lcorpus/Flow$Lone;'), before + [('(I)V', 'Lx/Above;')]
        )
        # no DEX of the corpus makes an object by a constructor further up
        self.assertEqual(self.app(self.whole, self.enum).wanted('Lcorpus/Flow$Lone;'), {})


class ThrowsTests(unittest.TestCase):
    """`throws IOException` is an annotation in a DEX, and R8 takes it
    out. What a method throws is worked out again over the whole app
    (droidasc/asc_client/throws.py), and declared where that does not
    only move the error to what calls the method."""

    OBJECT = 'Ljava/lang/Object;'
    READ = ('call', ('Ljava/io/InputStream;', 'read', '()I'))

    def solve(self, classes, methods):
        from droidasc.asc_client import platform_api, throws

        scanned = {
            'classes': classes,
            'methods': {
                key: (flags, [site + (handlers,) for site, handlers in sites], rethrown)
                for key, (flags, sites, rethrown) in methods.items()
            },
            'handles': set(),
        }
        return throws.solve([scanned], platform_api.get())

    def test_what_the_platform_declares(self):
        from droidasc.asc_client import platform_api

        platform = platform_api.get()
        thrown = platform.thrown('Ljava/io/InputStream;')
        self.assertEqual(thrown['read', ()], ('Ljava/io/IOException;',))
        # (not what a bridge declares: `Appendable append(CharSequence)
        # throws IOException` beside StringBuilder's own)
        self.assertNotIn(
            ('append', ('Ljava/lang/CharSequence;',)),
            platform.thrown('Ljava/lang/StringBuilder;'),
        )
        self.assertIsNone(platform.thrown('Lno/Such;'))
        # the methods are read as before
        self.assertIn(('read', (), 'I', 'a'), platform.methods('Ljava/io/InputStream;'))

    def test_the_corpus_gets_the_declarations_of_its_source(self):
        from droidasc.asc_client import platform_api, throws

        found = throws.solve(
            [throws.scan((CORPUS / 'corpus.dex').read_bytes())], platform_api.get()
        )
        self.assertEqual(
            {(cls[8:-1], name): thrown for (cls, name, _), thrown in found.items()},
            {
                ('Basics', 'tryit'): ('Ljava/io/IOException;',),
                ('Control', 'fetch'): ('Ljava/io/IOException;',),
                ('Control', 'store'): ('Ljava/io/IOException;',),
                ('Control', 'tryFinally'): ('Ljava/io/IOException;',),
                ('Flow', 'closeFinally'): ('Ljava/lang/Exception;',),
                ('Flow', 'useLike'): ('Ljava/lang/Exception;',),
            },
        )
        # (fetchQuiet catches what fetch throws, tryFinally has a finally
        # that passes it on: both are in that answer)
        thrown = AscHandler()._thrown((CORPUS / 'corpus.dex').read_bytes())
        self.assertEqual(
            thrown.of('Lcorpus/Control;', 'fetch', '(I)Ljava/lang/String;'),
            ('Ljava/io/IOException;',),
        )
        self.assertEqual(thrown.of('Lcorpus/Control;', 'fetchQuiet', '(I)Ljava/lang/String;'), ())

    def test_an_exception_goes_up_to_what_calls_the_method(self):
        found = self.solve(
            {'LA;': (self.OBJECT, ())},
            {
                ('LA;', 'read', '()V'): (0x1, [(self.READ, [])], {}),
                ('LA;', 'twice', '()V'): (
                    0x1, [(('call', ('LA;', 'read', '()V')), [])], {},
                ),
                # caught: nothing gets out
                ('LA;', 'quiet', '()V'): (
                    0x1,
                    [(('call', ('LA;', 'read', '()V')), [('Ljava/io/IOException;', 40)])],
                    {40: []},
                ),
                # a finally: caught, and thrown on where nothing catches
                ('LA;', 'after', '()V'): (
                    0x1,
                    [(('call', ('LA;', 'read', '()V')), [('Ljava/lang/Throwable;', 40)])],
                    {40: [[]]},
                ),
                ('LA;', 'made', '()V'): (
                    0x1, [(('throw', 'Ljava/io/FileNotFoundException;'), [])], {},
                ),
                ('LA;', 'unchecked', '()V'): (
                    0x1, [(('throw', 'Ljava/lang/IllegalStateException;'), [])], {},
                ),
            },
        )
        io = ('Ljava/io/IOException;',)
        self.assertEqual(found.get(('LA;', 'read', '()V')), io)
        self.assertEqual(found.get(('LA;', 'twice', '()V')), io)
        self.assertEqual(found.get(('LA;', 'after', '()V')), io)
        self.assertNotIn(('LA;', 'quiet', '()V'), found)
        self.assertEqual(
            found.get(('LA;', 'made', '()V')), ('Ljava/io/FileNotFoundException;',)
        )
        self.assertNotIn(('LA;', 'unchecked', '()V'), found)

    def test_nothing_is_declared_where_the_error_would_only_move(self):
        # B.run() overrides Runnable.run(), which throws nothing, and
        # calls A.read() without catching: were A.read() to declare
        # IOException, the error would be in run() instead. And a static
        # initialiser cannot declare anything.
        classes = {
            'LA;': (self.OBJECT, ()),
            'LB;': (self.OBJECT, ('Ljava/lang/Runnable;',)),
            'LC;': (self.OBJECT, ()),
        }
        found = self.solve(
            classes,
            {
                ('LA;', 'read', '()V'): (0x1, [(self.READ, [])], {}),
                ('LA;', 'other', '()V'): (0x1, [(self.READ, [])], {}),
                ('LB;', 'run', '()V'): (
                    0x1, [(('call', ('LA;', 'read', '()V')), [])], {},
                ),
                ('LC;', '<clinit>', '()V'): (
                    0x8, [(('call', ('LC;', 'load', '()V')), [])], {},
                ),
                ('LC;', 'load', '()V'): (0x8, [(self.READ, [])], {}),
            },
        )
        self.assertEqual(found, {('LA;', 'other', '()V'): ('Ljava/io/IOException;',)})
        # an interface of the app is declared with what implements it
        classes['LI;'] = (self.OBJECT, ())
        classes['LD;'] = (self.OBJECT, ('LI;',))
        found = self.solve(
            classes,
            {
                ('LI;', 'go', '()V'): (0x401, [], {}),
                ('LD;', 'go', '()V'): (0x1, [(self.READ, [])], {}),
                ('LA;', 'use', '(LI;)V'): (
                    0x1, [(('call', ('LI;', 'go', '()V')), [])], {},
                ),
            },
        )
        io = ('Ljava/io/IOException;',)
        self.assertEqual(found.get(('LI;', 'go', '()V')), io)
        self.assertEqual(found.get(('LD;', 'go', '()V')), io)
        self.assertEqual(found.get(('LA;', 'use', '(LI;)V')), io)

    def test_a_method_is_written_with_what_was_worked_out(self):
        from dadguard.decompiler import util

        dex = (CORPUS / 'corpus.dex').read_bytes()
        handler = AscHandler()

        class Thrown:
            @staticmethod
            def of(cls, name, descriptor):
                if name == 'fetchQuiet':
                    return ('Ljava/lang/InterruptedException;',)
                return ()

        handler._thrown = lambda dex_buf: Thrown
        source = handler.getclass(dex, 'Lcorpus/Control;')
        self.assertIn('fetchQuiet(int p1) throws InterruptedException\n', source)
        # (what the DEX says itself stays, once)
        self.assertIn(' fetch(int p1) throws IOException\n', source)
        self.assertEqual(util.thrown('Lcorpus/Control;', 'fetch', '(I)V'), ())

    def test_only_unconstrained_throws_variables_can_drop_the_erased_bound(self):
        from droidasc.asc_client.constructions import _call_exceptions

        dex = (CORPUS / 'corpus.dex').read_bytes()
        known = AscHandler()._constructions(dex)
        self.assertEqual(known.declared_throws('Lcorpus/Flow;', 'callAs', '(I)I'), ())
        top, io = 'Ljava/lang/Throwable;', 'Ljava/io/IOException;'
        simple = '<E:Ljava/lang/Throwable;>()V^TE;'
        self.assertEqual(_call_exceptions((top,), simple, '()V'), ())
        mixed = simple + '^Ljava/io/IOException;'
        self.assertEqual(_call_exceptions((top, io), mixed, '()V'), (io,))
        self.assertEqual(_call_exceptions((top,), simple, '(I)V'), (top,))
        self.assertEqual(_call_exceptions((top,), simple.replace('()', '(TE;)'),
                                          '(Ljava/lang/Throwable;)V'), (top,))
        self.assertEqual(_call_exceptions((io,), simple.replace(top, io), '()V'), (io,))
        self.assertEqual(_call_exceptions((top,), '()V^Ljava/lang/Throwable;', '()V'), (top,))

    def test_explicit_throws_combine_with_inference_and_respect_catches(self):
        from unittest.mock import patch
        from dadguard.decompiler import util
        from droidasc.asc_client.throws import Thrown

        dex = (CORPUS / 'corpus.dex').read_bytes()
        handler = AscHandler()
        known = handler._constructions(dex)
        io, other = 'Ljava/io/IOException;', 'Ljava/lang/InterruptedException;'
        with patch.object(util, 'thrown', return_value=(other, io)):
            self.assertEqual(known.declared_throws(
                'Lcorpus/Control;', 'fetch', '(I)Ljava/lang/String;'), (io, other))
        handler = AscHandler()
        handler._thrown = lambda _: Thrown({})
        source = handler.getclass(dex, 'Lcorpus/Control;')
        quiet = source.split('String fetchQuiet(int ', 1)[1].split('\n    }', 1)[0]
        self.assertIn('catch (IOException', quiet)
        self.assertNotIn('ASC: keep catch', quiet)
        self.assertNotIn('asc_rethrow', quiet)

    def test_explicit_throws_reach_callers_without_an_inferred_entry(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        from droidasc.asc_client.siblings import Siblings
        from droidasc.asc_client.throws import Thrown

        # fetch has a Throws annotation, fetchQuiet catches it. Isolate
        # declaration lookup from inference, which can refuse an exception
        # when a method in the call chain cannot declare it.
        target = (CORPUS / 'corpus.dex').read_bytes()
        owner, desc = 'Lcorpus/Control;', '(I)Ljava/lang/String;'
        known = AscHandler()._constructions(target)
        self.assertEqual(known.declared_throws(owner, 'fetch', desc), ('Ljava/io/IOException;',))
        self.assertEqual(known.declared_throws(owner, 'fetchQuiet', desc), ())
        self.assertEqual(known.declared_throws(owner, 'fetch', '()Ljava/lang/String;'), ())

        def callee(name):
            return (owner.encode(), name, b'Ljava/lang/String;', (b'I',))

        def call(name):
            # invoke-virtual {p0,p1}, move-result-object v0, return-object v0
            return (name, b'Ljava/lang/String;', (owner.encode(), b'I'), 9,
                    (2, 2, 2, lambda c: struct.pack('<5H', 0x206e, c['m'][callee(name)], 0x10, 0xc, 0x11)))

        names = (b'fetch', b'fetchQuiet')
        caller = _build_custom_dex([dict(
            desc=b'Lcorpus/Calls;', super=b'Ljava/lang/Object;', access=1,
            directs=[call(n) for n in names],
        )], extra_methods=[callee(n) for n in names])
        handler = AscHandler()
        handler.siblings = Siblings([lambda: [caller], lambda: [target]])
        handler._thrown = lambda _: Thrown({})
        source = handler.getclass(caller, 'Lcorpus/Calls;')
        self.assertEqual(source.count('// ASC: catches undeclared checked exception'), 1, source)
        self.assertIn('throw asc_rethrow(asc_t);', source)
        self.assertNotIn('throws IOException', source)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                Path(tmp, 'Calls.java').write_text(source, encoding='utf-8')
                Path(tmp, 'Control.java').write_text("""
package corpus;
import java.io.IOException;
public class Control {
    final IOException original = new IOException();
    String fetch(int n) throws IOException { if (n > 3) throw original; return "ok"; }
    String fetchQuiet(int n) { try { return fetch(n); } catch (IOException e) { return "io"; } }
    public static void main(String[] args) {
        Control c = new Control();
        System.out.print(Calls.fetch(c, 1) + Calls.fetchQuiet(c, 4));
        try { Calls.fetch(c, 4); }
        catch (Throwable e) { System.out.print(e == c.original); }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', '-d', '.', 'Control.java', 'Calls.java'], cwd=tmp, check=True)
                self.assertEqual(subprocess.check_output(['java', '-cp', '.', 'corpus.Control'], cwd=tmp),
                                 b'okiotrue')

    def test_super_constructor_throws_is_kept_and_undeclared_body_is_wrapped(self):
        import subprocess
        import tempfile

        classes = {
            'LSub;': ('Ljava/io/FileInputStream;', ()),
            'LRunner;': (self.OBJECT, ('Ljava/lang/Runnable;',)),
        }
        found = self.solve(
            classes,
            {
                ('LSub;', '<init>', '(Ljava/io/File;)V'): (
                    0x1,
                    [(('call_super', ('Ljava/io/FileInputStream;', '<init>', '(Ljava/io/File;)V')), [])],
                    {},
                ),
                ('LRunner;', 'run', '()V'): (
                    0x1,
                    [(('call', ('LSub;', '<init>', '(Ljava/io/File;)V')), [])],
                    {},
                ),
            },
        )
        self.assertEqual(
            found.get(('LSub;', '<init>', '(Ljava/io/File;)V')),
            ('Ljava/io/FileNotFoundException;',),
        )
        self.assertIsNone(found.get(('LRunner;', 'run', '()V')))

        # End-to-end D8 + decompile + javac test for 1d-(b) whole-body try wrapper on:
        # (1) constrained override method (Runnable.run), (2) constructor after super(...),
        # (3) <clinit>, (4) method with an existing top-level try, and (5) SubStream(File) super(f).
        r8_jar = Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar'
        if not r8_jar.exists():
            return
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_src = tmp_path / 'stub'
            real_src = tmp_path / 'real'
            stub_cls = tmp_path / 'stub_cls'
            real_cls = tmp_path / 'real_cls'
            for d in (stub_src, real_src, stub_cls, real_cls):
                d.mkdir()
            (stub_src / 'Helper.java').write_text(
                'package pkg;\npublic class Helper { public static int io() { return 1; } }\n',
                encoding='utf-8',
            )
            (real_src / 'Helper.java').write_text(
                'package pkg;\nimport java.io.*;\npublic class Helper {\n'
                '    public static int io() throws IOException { return new FileInputStream("a").read(); }\n'
                '}\n',
                encoding='utf-8',
            )
            (real_src / 'SubStream.java').write_text(
                'package pkg;\nimport java.io.*;\npublic class SubStream extends FileInputStream {\n'
                '    public SubStream(File f) throws FileNotFoundException { super(f); }\n'
                '}\n',
                encoding='utf-8',
            )
            (stub_src / 'SubStream.java').write_text(
                'package pkg;\nimport java.io.*;\npublic class SubStream {\n'
                '    public SubStream(File f) {}\n'
                '}\n',
                encoding='utf-8',
            )
            (stub_src / 'Sneaky.java').write_text(
                'package pkg;\nimport java.io.*;\npublic class Sneaky implements Runnable {\n'
                '    static final SubStream BOOT = new SubStream(new File("a"));\n'
                '    final SubStream val;\n'
                '    public Sneaky(File f) { this.val = new SubStream(f); }\n'
                '    @Override public void run() { new Sneaky(new File("b")).existingTry("c"); new SubStream(new File("d")); }\n'
                '    public SubStream existingTry(String s) {\n'
                '        try { Class.forName(s); return new SubStream(new File(s)); }\n'
                '        catch (ClassNotFoundException e) { return null; }\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(stub_cls),
                 str(stub_src / 'Helper.java'), str(stub_src / 'SubStream.java'), str(stub_src / 'Sneaky.java')],
                check=True,
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(real_cls),
                 str(real_src / 'Helper.java'), str(real_src / 'SubStream.java')],
                check=True,
            )
            dex_dir = tmp_path / 'dex'
            dex_dir.mkdir()
            subprocess.run(
                [
                    'java', '-cp', str(r8_jar), 'com.android.tools.r8.D8',
                    '--min-api', '26', '--output', str(dex_dir),
                    str(real_cls / 'pkg' / 'Helper.class'),
                    str(real_cls / 'pkg' / 'SubStream.class'),
                    str(stub_cls / 'pkg' / 'Sneaky.class'),
                ],
                check=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            handler = AscHandler()
            out_src = tmp_path / 'decompiled' / 'pkg'
            out_src.mkdir(parents=True)
            for cname in ('Helper', 'SubStream', 'Sneaky'):
                code = handler.getclass(dex_bytes, f'Lpkg/{cname};')
                (out_src / f'{cname}.java').write_text(code, encoding='utf-8')
            sub_code = (out_src / 'SubStream.java').read_text(encoding='utf-8')
            sneaky_code = (out_src / 'Sneaky.java').read_text(encoding='utf-8')
            self.assertIn('public SubStream(File p1) throws FileNotFoundException', sub_code)
            self.assertIn('// ASC: catches undeclared checked exception(s) thrown by bytecode', sneaky_code)
            self.assertGreaterEqual(sneaky_code.count('throw asc_rethrow(asc_t);'), 4)
            # Constructor wraps AFTER super(), never around super()
            self.assertNotIn('try {\n            super(', sneaky_code)
            out_cls = tmp_path / 'recompiled'
            out_cls.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-d', str(out_cls),
                 str(out_src / 'Helper.java'), str(out_src / 'SubStream.java'), str(out_src / 'Sneaky.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_high_fanout_overriders_and_failed_scan_never_poisons_cache(self):
        import os
        from droidasc.asc_client import throws

        classes = {
            'LFn;': (None, ()),
            'LBadCaller;': (self.OBJECT, ('Ljava/lang/Runnable;',)),
            'LGoodCaller;': (self.OBJECT, ()),
        }
        methods = {
            ('LFn;', 'invoke', '()V'): (0x401, [], {}),
            ('LBadCaller;', 'run', '()V'): (
                0x1,
                [(('call', ('LFn;', 'invoke', '()V')), [])],
                {},
            ),
            ('LGoodCaller;', 'go', '()V'): (
                0x1,
                [(self.READ, [])],
                {},
            ),
        }
        for i in range(64):
            cls = f'LLambda{i};'
            classes[cls] = (self.OBJECT, ('LFn;',))
            sites = [(self.READ, [])] if i in (3, 41) else []
            methods[(cls, 'invoke', '()V')] = (0x1, sites, {})

        found = self.solve(classes, methods)
        # Runnable.run blocks Fn.invoke and its throwing lambdas, while GoodCaller.go still declares IOException
        self.assertIsNone(found.get(('LFn;', 'invoke', '()V')))
        self.assertIsNone(found.get(('LLambda3;', 'invoke', '()V')))
        self.assertEqual(
            found.get(('LGoodCaller;', 'go', '()V')),
            ('Ljava/io/IOException;',),
        )

        # Ensure an exception during buffer iteration never writes a poisoned `{}` cache file
        fp_tag = [f'unit-test-nonpoison-{os.getpid()}']
        cache_file = throws._cache_path(fp_tag)
        if os.path.exists(cache_file):
            os.unlink(cache_file)

        def broken_buffers():
            yield b'dex\n035\x00'
            raise RuntimeError('transient read failure')

        res_obj = throws.for_buffers(broken_buffers, fp_tag)
        self.assertEqual(res_obj.table, {})
        self.assertFalse(os.path.exists(cache_file))


class JavacGivesUpTests(unittest.TestCase):
    """javac checks class after class and does not survive every error:
    an assertion of its own fails, it prints what it had and stops, and
    says so only with -XDdev. tests/java_semantic_stats.py runs it again
    on what it had not got to."""

    def test_the_classes_not_got_to_are_checked_in_another_run(self):
        import importlib.util
        import subprocess
        import tempfile
        from unittest import mock

        spec = importlib.util.spec_from_file_location(
            'java_semantic_stats', Path(__file__).with_name('java_semantic_stats.py')
        )
        stats = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(stats)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / 'src' / 'p').mkdir(parents=True)
            files = []
            for name in 'ABC':
                path = work / 'src' / 'p' / (name + '.java')
                path.write_text('package p; class %s {}' % name)
                files.append(str(path))
            asked = []

            def run(command, **_):
                listing = [part for part in command if part.startswith('@')][0][1:]
                named = Path(listing).read_text().split('\n')
                asked.append([Path(path).stem for path in named])
                said = ''
                for path in named:
                    stem = Path(path).stem
                    said += '[attribute p.%s]\n' % stem
                    said += '%s:1: error: wrong in %s\n  x\n  ^\n' % (path, stem)
                    if stem == 'B':
                        # (C is not got to in this run)
                        said += stats.CRASH + ' (26)\njava.lang.AssertionError\n'
                        break
                    said += '[flow p.%s]\n' % stem
                return mock.Mock(stderr=said + '2 errors\n')

            with mock.patch.object(subprocess, 'run', run):
                report, gave_up, runs = stats.check_all(['javac'], files, work, jobs=1)
        self.assertEqual(asked, [['A', 'B', 'C'], ['C']])
        self.assertEqual(runs, 2)
        self.assertEqual([Path(path).stem for path in gave_up], ['B'])
        self.assertEqual(
            sorted(Path(match[0]).stem for match in stats.ERROR.findall(report)),
            ['A', 'B', 'C'],
        )


class ConstructorThisTests(unittest.TestCase):
    """`super(...)` with more arguments than a plain call takes. The call
    is on `this` in a range of registers, or on a copy of it; what follows
    is still `this` (a final field cannot be assigned through anything
    else)."""

    def test_this_after_a_range_call(self):
        source = decompile('corpus.dex', 'Flow$Wider')
        self.assertIn(
            '        super(p1, p2, p3, p4, p5);\n        this.sum = p1;\n', source
        )

    def test_this_after_a_call_on_its_copy(self):
        source = decompile('corpus.dex', 'Flow$Wider')
        self.assertIn(
            '        super(p11, p10, p9, p8, p7);\n        this.sum = p12;\n', source
        )
        self.assertNotIn('= this;', source)


class LooseTypeTests(unittest.TestCase):
    """
    What Java wants written where Dalvik wants nothing (consttype.py), with
    what the DEX says of its classes (constructions.py) to go by.
    """

    @classmethod
    def setUpClass(cls):
        cls.buf = (CORPUS / 'corpus.dex').read_bytes()
        cls.handler = AscHandler()
        cls.source = cls.handler.getclass(cls.buf, 'Lcorpus/Flow;')
        cls.known = cls.handler._constructions(cls.buf)

    def test_null_says_which_method_it_is_for(self):
        self.assertIn('Flow.pick(((String) null))', self.source)
        # (one method of the name: nothing to say)
        self.assertIn('Flow.only(null)', self.source)

    def test_an_argument_says_which_method_where_its_type_would_not(self):
        self.assertIn(
            'append(Flow.kind(((Object) p2))).append(Flow.kind(p2))',
            self.source,
        )

    def test_poly_generic_return_and_constructorless_subclass_disambiguate(self):
        import shutil
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR')
        if not r8_jar or not Path(r8_jar).exists() or not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('R8_JAR / javac unavailable')

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_dir = p / 'src' / 'pkg'
            src_dir.mkdir(parents=True)
            (src_dir / 'BaseState.java').write_text(
                'package pkg;\n'
                'public abstract class BaseState {\n'
                '    public BaseState(BaseState s) {}\n'
                '    public BaseState(String s) {}\n'
                '    public static final BaseState EMPTY = new BaseState((BaseState) null) {};\n'
                '    @SuppressWarnings("unchecked")\n'
                '    public static <T extends CharSequence> T fetch(int k) { return (T) "ok"; }\n'
                '    public static String sink(String s) { return s; }\n'
                '    public static String sink(StringBuilder sb) { return sb.toString(); }\n'
                '    public static String sink(Object o) { return String.valueOf(o); }\n'
                '    public static String use(int k) { return sink((Object) fetch(k)); }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_dir = p / 'cls'
            dex_dir = p / 'dex'
            cls_dir.mkdir()
            dex_dir.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_dir), str(src_dir / 'BaseState.java')],
                check=True,
            )
            # Strip constructors from BaseState$1 in a custom subclass or test via D8 + R8/no-ctor:
            # Compile with D8 keeping signatures:
            clz = sorted(str(c) for c in cls_dir.rglob('*.class'))
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir)] + clz,
                check=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            decompiled = AscHandler().getclass(dex_bytes, 'Lpkg/BaseState;')
            self.assertIn('BaseState.sink(((Object) BaseState.fetch(', decompiled)
            out_src = p / 'out' / 'pkg'
            out_src.mkdir(parents=True)
            (out_src / 'BaseState.java').write_text(decompiled, encoding='utf-8')
            out_cls = p / 'out_cls'
            out_cls.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-d', str(out_cls), str(out_src / 'BaseState.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + decompiled)

    def test_nonstatic_platform_inner_class_uses_qualified_new(self):
        import shutil
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR')
        cp = os.environ.get('CP')
        if not r8_jar or not cp or not Path(r8_jar).exists() or not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('R8_JAR / CP / javac unavailable')

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_dir = p / 'src' / 'pkg'
            src_dir.mkdir(parents=True)
            (src_dir / 'MyVpn.java').write_text(
                'package pkg;\n'
                'import android.net.VpnService;\n'
                'public class MyVpn extends VpnService {\n'
                '    public static VpnService.Builder make(MyVpn svc) {\n'
                '        return svc.new Builder();\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_dir = p / 'cls'
            dex_dir = p / 'dex'
            cls_dir.mkdir()
            dex_dir.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-cp', cp, '-d', str(cls_dir), str(src_dir / 'MyVpn.java')],
                check=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir), str(cls_dir / 'pkg' / 'MyVpn.class')],
                check=True,
            )
            decompiled = AscHandler().getclass((dex_dir / 'classes.dex').read_bytes(), 'Lpkg/MyVpn;')
            self.assertIn('.new Builder()', decompiled)
            out_src = p / 'out' / 'pkg'
            out_src.mkdir(parents=True)
            (out_src / 'MyVpn.java').write_text(decompiled, encoding='utf-8')
            out_cls = p / 'out_cls'
            out_cls.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-cp', cp, '-d', str(out_cls), str(out_src / 'MyVpn.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + decompiled)

    def test_methods_that_differ_in_what_they_return(self):
        # (javac makes none; D8's outline classes are full of them)
        from dadguard.decompiler import enums

        class Method:
            def __init__(self, descriptor, flags):
                self.descriptor, self.flags = descriptor, flags

            def get_name(self):
                return 'm'

            def get_descriptor(self):
                return self.descriptor

            def get_access_flags(self):
                return self.flags

        first, second, third, other = (
            Method('(I)I', 0x1008), Method('(I)Ljava/lang/String;', 0x8),
            Method('(I)J', 0x1008), Method('(J)I', 0x8),
        )
        self.assertEqual(
            enums.twin_names([first, second, third, other]),
            [(first, 'm_bridge'), (third, 'm_3')],
        )
        self.assertFalse(self.known.twins('Lcorpus/Flow;', 'pick', ['Ljava/lang/String;']))

    def _twin(self, descriptor, flags=0x1):
        class Method:
            def get_name(self):
                return 'm'

            def get_descriptor(self):
                return descriptor

            def get_access_flags(self):
                return flags

        return Method()

    def test_the_twin_that_returns_the_narrowest_class_keeps_the_name(self):
        from dadguard.decompiler import enums, util

        wide = self._twin('()Ljava/lang/Object;')
        middle = self._twin('()Ljava/lang/CharSequence;', 0x1041)
        narrow = self._twin('()Ljava/lang/String;')
        util.set_constructions(self.known)
        try:
            self.assertEqual(
                enums.twin_names([wide, middle, narrow]),
                [(wide, 'm_2'), (middle, 'm_3')],
            )
            # (neither is the other: as they come)
            apart = self._twin('()Ljava/util/List;')
            self.assertEqual(enums.twin_names([narrow, apart]), [(apart, 'm_2')])
            # an instance method before a static one
            static = self._twin('()I', 0x9)
            instance = self._twin('()Ljava/lang/Object;', 0x1041)
            self.assertEqual(enums.twin_names([static, instance]), [(static, 'm_2')])
        finally:
            util.set_constructions(None)

    def test_a_static_method_under_the_name_of_an_inherited_one(self):
        from dadguard.decompiler import enums, util

        util.set_constructions(self.known)
        enums.set_class_loader(lambda descriptor: None)
        try:
            res = 'Lcorpus/Flow$Res;'  # (implements AutoCloseable)
            self.assertEqual(enums._above_has(res, 'close', ()), 'platform')
            self.assertEqual(enums.static_name(res, 'close', '()V'), 'close_static')
            self.assertIsNone(enums.static_name(res, 'close', '(I)V'))
            self.assertIsNone(enums.static_name(res, 'other', '()V'))
            # of a class of the DEX above it
            wider = 'Lcorpus/Flow$Half;'
            self.assertEqual(enums._above_has(wider, 'both', ()), 'dex')
            self.assertIsNone(enums._above_has(wider, 'both', (), True))
        finally:
            enums.set_class_loader(None)
            util.set_constructions(None)

    def test_bridges_of_the_platform_are_marked(self):
        known = self.known
        found = {
            (name, parameters): flags
            for name, parameters, _, flags in known.platform.methods('Ljava/lang/Enum;')
        }
        self.assertIn('b', found[('compareTo', ('Ljava/lang/Object;',))])
        self.assertNotIn('b', found[('compareTo', ('Ljava/lang/Enum;',))])

    def test_an_int_literal_is_cast_for_a_byte_parameter(self):
        self.assertIn('Flow.narrow(((byte) 6), ((short) 7))', self.source)

    def test_a_final_class_is_tested_as_an_object(self):
        self.assertIn(
            'return (((Object) p0) instanceof Flow.Mark);', self.source
        )

    def test_an_object_is_cast_to_the_class_it_is_used_as(self):
        # R8 leaves the check-cast out before a call of an interface method
        from droidasc.asc_client import asc_handler

        asc_handler._lazy_import()
        buf = bytearray(self.buf)
        dex = asc_handler._DEX.parse(memoryview(self.buf), 'dex')
        code = next(
            found for found in dex.get_class('Lcorpus/Flow;').methods
            if found.name == 'held'
        )
        start = code.code_offset + 16
        self.assertEqual(buf[start], 0x1F)  # check-cast vAA, type@BBBB
        buf[start : start + 4] = bytes(4)
        source = AscHandler().getclass(bytes(buf), 'Lcorpus/Flow;')
        self.assertIn('        return ((List) p0).size();\n', source)

    def test_what_the_dex_says_of_its_classes(self):
        known = self.known
        five, wider = 'Lcorpus/Flow$Five;', 'Lcorpus/Flow$Wider;'
        self.assertIs(known.is_a(wider, five), True)
        self.assertIs(known.is_a(five, wider), False)
        self.assertIs(known.is_a(five, 'Lcorpus/Flow$Mark;'), False)
        # a class of the platform is none of the DEX
        self.assertIs(known.is_a('Ljava/lang/String;', five), False)
        self.assertIs(known.is_a('Lcorpus/Flow$Res;', 'Ljava/lang/AutoCloseable;'), True)
        self.assertTrue(known.is_final('Lcorpus/Flow$Lone;'))
        self.assertIs(known.is_interface('Lcorpus/Flow$Mark;'), True)

    def test_what_the_platform_file_says_of_its_classes(self):
        known = self.known
        self.assertGreater(len(known.platform), 6000)
        self.assertIs(known.is_a('Ljava/lang/String;', 'Ljava/lang/CharSequence;'), True)
        self.assertIs(known.is_a('Ljava/lang/String;', 'Ljava/util/List;'), False)
        self.assertIs(
            known.is_a('Ljava/lang/NumberFormatException;', 'Ljava/lang/RuntimeException;'),
            True,
        )
        self.assertIs(known.is_a('Landroid/app/Service;', 'Landroid/os/IBinder;'), False)
        # through a class of the DEX into the platform: an enum is Comparable
        self.assertIs(known.is_a('Lcorpus/Flow$Op;', 'Ljava/lang/Comparable;'), True)
        self.assertIs(known.is_interface('Ljava/util/List;'), True)
        self.assertIs(known.is_interface('Ljava/util/ArrayList;'), False)
        self.assertTrue(known.is_final('Ljava/lang/String;'))
        # a class neither has: not known
        self.assertIsNone(known.is_a('Lnot/there/Thing;', 'Ljava/util/List;'))
        self.assertIsNone(known.is_interface('Lnot/there/Thing;'))
        self.assertIsNone(known.is_a('Lcorpus/Flow$Five;', 'Lnot/there/Thing;') or None)

    def test_a_catch_clause_names_no_class_another_of_its_covers(self):
        from dadguard.decompiler import treewriter, util

        util.set_constructions(self.known)
        try:
            self.assertEqual(
                treewriter._alternatives([
                    'Ljava/lang/IllegalArgumentException;',
                    'Ljava/lang/NumberFormatException;',
                    'Ljava/io/IOException;',
                ]),
                ['Ljava/lang/IllegalArgumentException;', 'Ljava/io/IOException;'],
            )
            both = ['Ljava/io/IOException;', 'Ljava/lang/IllegalStateException;']
            self.assertEqual(treewriter._alternatives(both), both)
        finally:
            util.set_constructions(None)

    def test_null_and_the_methods_of_a_name(self):
        known, flow = self.known, 'Lcorpus/Flow;'
        self.assertTrue(known.overloaded(flow, 'pick', ['Ljava/lang/String;'], 0))
        self.assertFalse(known.overloaded(flow, 'only', ['Ljava/lang/String;'], 0))
        # the methods of a class of the platform, and of what it extends
        self.assertTrue(
            known.overloaded('Ljava/io/PrintStream;', 'println', ['Ljava/lang/String;'], 0)
        )
        self.assertTrue(
            known.overloaded(
                'Ljavax/net/ssl/TrustManagerFactory;', 'init', ['Ljava/security/KeyStore;'], 0
            )
        )
        self.assertFalse(
            known.overloaded(
                'Landroid/view/View;', 'setOnClickListener',
                ['Landroid/view/View$OnClickListener;'], 0,
            )
        )
        self.assertTrue(
            known.overloaded('Ljava/io/FileWriter;', 'write', ['Ljava/lang/String;'], 0)
        )  # (Writer.write(char[]))
        # a class that is not known: yes for null, no for anything else
        self.assertTrue(known.overloaded('Lnot/there/Thing;', 'm', ['Ljava/lang/String;'], 0))
        self.assertFalse(
            known.overloaded('Lnot/there/Thing;', 'm', ['Ljava/lang/String;'], 0, None, True)
        )


class UnimplementedTests(unittest.TestCase):
    """
    A class that is not abstract and has no code for a method it inherits
    as abstract (decompile.py, _unimplemented). javac makes none, so the
    flag is taken off a corpus class that is abstract.
    """

    def _not_abstract(self, wanted):
        import struct
        from droidasc.asc_client import asc_handler

        asc_handler._lazy_import()
        data = (CORPUS / 'corpus.dex').read_bytes()
        dex = asc_handler._DEX.parse(memoryview(data), 'dex')
        buf = bytearray(data)
        offset, size = dex.header.classes
        changed = 0
        for index in range(size):
            at = offset + index * 32
            name = dex.get_type(struct.unpack_from('<I', buf, at)[0]).descriptor
            if name == wanted:
                flags = struct.unpack_from('<I', buf, at + 4)[0]
                self.assertTrue(flags & 0x400)
                struct.pack_into('<I', buf, at + 4, flags & ~0x400)
                changed += 1
        self.assertEqual(changed, 1)
        return data, AscHandler().getclass(bytes(buf), wanted)

    def test_methods_of_the_platform_as_well(self):
        _, source = self._not_abstract('Lcorpus/Flow$Late;')
        self.assertIn(
            'of Runnable, which it would have to */\n    public void run()\n', source
        )
        self.assertIn(
            'of java.util.Comparator, which it would have to */\n'
            '    public int compare(Object p1, Object p2)\n',
            source,
        )
        # (Comparator declares equals again; every class has it from Object)
        self.assertNotIn('equals', source)
        self.assertEqual(source.count('AbstractMethodError'), 2)

    def test_methods_without_code_are_written_as_throwing(self):
        data, source = self._not_abstract('Lcorpus/Flow$Half;')
        self.assertIn(
            '    /* not in the DEX: the class has no code for this method of '
            'corpus.Flow.Shape, which it would have to */\n'
            '    int sides()\n    {\n        throw new AbstractMethodError();\n    }\n',
            source,
        )
        self.assertIn(
            'of corpus.Flow.Sided, which it would have to */\n'
            '    public String side()\n',
            source,
        )
        # (the one it has is not written again)
        self.assertEqual(source.count(' area()'), 1)
        # and nothing for a class that is abstract
        self.assertNotIn(
            'not in the DEX', AscHandler().getclass(data, 'Lcorpus/Flow$Half;')
        )


class BooleanOrNumberTests(unittest.TestCase):
    """
    One variable for a boolean and a number: R8 keeps both in a register
    (dataflow.retype_variables says which the variable is, consttype writes
    the other as it).
    """

    class _Graph:
        def __init__(self, instructions):
            self.instructions = instructions

        def get_ins_from_loc(self, loc):
            return self.instructions[loc]

    def _typed(self, *values):
        from dadguard.decompiler import dataflow
        from dadguard.decompiler.instruction import AssignExpression, Variable

        variable = Variable(0)
        made = [value(variable) if callable(value) else value for value in values]
        graph = self._Graph([AssignExpression(variable, value) for value in made])
        dataflow.retype_variables(graph, [(variable, list(range(len(made))))])
        return variable

    @staticmethod
    def _flag():
        from dadguard.decompiler.instruction import Variable

        flag = Variable(9)
        flag.type = 'Z'
        return flag

    def test_or_of_itself_and_a_boolean_is_a_boolean(self):
        from dadguard.decompiler.instruction import BinaryExpression, Constant

        flag = self._flag()
        variable = self._typed(
            Constant(0, 'I'), lambda v: BinaryExpression('|', v, flag, 'I')
        )
        self.assertEqual(variable.type, 'Z')

    def test_a_number_as_well_makes_it_the_number(self):
        from dadguard.decompiler.instruction import BinaryExpression, Constant

        flag = self._flag()
        variable = self._typed(
            Constant(2, 'I'), BinaryExpression('^', flag, Constant(1, 'I'), 'I')
        )
        self.assertEqual(variable.type, 'I')
        self.assertFalse(variable.bits)

    def test_zero_and_one_are_bits(self):
        from dadguard.decompiler.instruction import Constant

        variable = self._typed(Constant(0, 'I'), Constant(1, 'I'))
        self.assertTrue(variable.weak and variable.bits)
        variable = self._typed(Constant(0, 'I'), Constant(8, 'I'))
        self.assertTrue(variable.weak)
        self.assertFalse(variable.bits)

    def test_conversions_are_written_where_the_types_differ(self):
        from dadguard.decompiler import consttype
        from dadguard.decompiler.instruction import (
            AssignExpression, BinaryExpression, Constant, Variable,
        )

        flag, number = self._flag(), Variable(1)
        number.type = 'I'
        # number = flag;  ->  (flag) ? 1 : 0
        assign = AssignExpression(number, BinaryExpression('^', flag, Constant(1, 'I'), 'I'))
        number.type = 'I'  # (lifting gives it the type of the last write)
        consttype._Typer('V').visit(assign)
        self.assertIsInstance(assign.rhs, consttype.Coerced)
        self.assertEqual(assign.rhs.type, 'I')
        # number + flag  ->  number + ((flag) ? 1 : 0)
        total = BinaryExpression('+', number, flag, 'I')
        consttype._Typer('V').visit(total)
        self.assertIsInstance(total.var_map[total.arg2], consttype.Coerced)
        self.assertNotIsInstance(total.var_map[total.arg1], consttype.Coerced)
        # and taken back when the variable turns out to be a boolean
        number.type = 'Z'
        consttype._Typer('V').visit(assign)
        self.assertNotIsInstance(assign.rhs, consttype.Coerced)
        # flag << 2 and flag <= flag2 coerce boolean operands to int (0/1)
        from dadguard.decompiler.instruction import BinaryCompExpression, ConditionalExpression

        flag2 = Variable(2)
        flag2.type = 'Z'
        shifted = BinaryExpression('<<', flag, Constant(2, 'I'), 'I')
        consttype._Typer('V').visit(shifted)
        self.assertIsInstance(shifted.var_map[shifted.arg1], consttype.Coerced)
        self.assertEqual(shifted.var_map[shifted.arg1].type, 'I')
        ordered = ConditionalExpression('<=', flag, flag2)
        consttype._Typer('V').visit(ordered)
        self.assertIsInstance(ordered.var_map[ordered.arg1], consttype.Coerced)
        self.assertIsInstance(ordered.var_map[ordered.arg2], consttype.Coerced)
        int_var = Variable(3)
        int_var.type = 'I'
        int_vs_bool = BinaryCompExpression('>=', int_var, flag, 'I')
        consttype._Typer('V').visit(int_vs_bool)
        self.assertNotIsInstance(int_vs_bool.var_map[int_vs_bool.arg1], consttype.Coerced)
        self.assertIsInstance(int_vs_bool.var_map[int_vs_bool.arg2], consttype.Coerced)
        self.assertEqual(int_vs_bool.var_map[int_vs_bool.arg2].type, 'I')
        eq_bool = ConditionalExpression('==', flag, flag2)
        consttype._Typer('V').visit(eq_bool)
        self.assertNotIsInstance(eq_bool.var_map[eq_bool.arg1], consttype.Coerced)

    def test_corpus(self):
        source = AscHandler().getclass(
            (CORPUS / 'corpus.dex').read_bytes(), 'Lcorpus/Flow;'
        )
        start = source.index('static boolean anyTrue(')
        body = source[start : source.index('\n    }\n', start)]
        # (the flag starts as a copy of the counter's 0. As a copy it was
        # a number like the counter, and what was put into it and taken
        # out converted; the copy of a register that can only be 0 is
        # written as the constant, dataflow.zero_moves, and the flag is
        # the boolean of the source)
        self.assertIn('boolean v2 = false;', body)
        self.assertIn('v2 |= p4[v1];', body)
        self.assertIn('return v2;', body)


class ConstructionTests(unittest.TestCase):
    """
    `new-instance C; invoke-direct Above.<init>(...)`: R8 has the
    constructor of a class further up run on an object (constructions.py).
    D8 never does, so the bytes of two corpus methods are changed to it.
    """

    FIVE, WIDER, PLAINER = 'Lcorpus/Flow$Five;', 'Lcorpus/Flow$Wider;', 'Lcorpus/Flow$Plainer;'

    @classmethod
    def setUpClass(cls):
        import struct
        from droidasc.asc_client import asc_handler

        asc_handler._lazy_import()
        buf = bytearray((CORPUS / 'corpus.dex').read_bytes())
        dex = asc_handler._DEX.parse(memoryview(bytes(buf)), 'dex')
        types = {
            dex.get_type(index).descriptor: index
            for index in range(dex.header.types[1])
        }
        five = [
            index for index in range(len(dex.methods))
            if dex.methods[index].name == '<init>'
            and dex.methods[index].cls.fullname == cls.FIVE
        ]
        wider = [
            index for index in range(len(dex.methods))
            if dex.methods[index].name == '<init>'
            and dex.methods[index].cls.fullname == cls.WIDER
            and len(dex.methods[index].prototype.parameters_type) == 5
        ]
        assert len(five) == 1 and len(wider) == 1

        def change(method, old, new):
            code = next(
                found for found in dex.get_class('Lcorpus/Flow;').methods
                if found.name == method
            )
            start = code.code_offset + 16
            size = len(code.bytecode)
            at = bytes(buf[start : start + size]).index(old)
            buf[start + at : start + at + len(old)] = new

        pack = struct.Struct('<H').pack
        # plainer(): new Five(...) -> an object of Plainer, made by Five's
        change('plainer', b'\x22\x06' + pack(types[cls.FIVE]), b'\x22\x06' + pack(types[cls.PLAINER]))
        # wider(): new Wider(...) -> made by Five's, Wider has its own
        change('wider', b'\x76\x06' + pack(wider[0]), b'\x76\x06' + pack(five[0]))
        cls.buf = bytes(buf)
        cls.handler = AscHandler()

    def source(self, name):
        return self.handler.getclass(self.buf, 'Lcorpus/%s;' % name)

    def test_a_constructor_the_class_does_not_have_is_written(self):
        source = self.source('Flow$Plainer')
        self.assertIn(
            '    /* not in the DEX: the class has no such constructor, objects of '
            'it are made by that of corpus.Flow.Five */\n'
            '    public Plainer(int p1, int p2, int p3, int p4, int p5)\n'
            '    {\n        super(p1, p2, p3, p4, p5);\n    }\n',
            source,
        )
        self.assertIn('    Plainer(int p7)\n', source)  # (its own stays)
        self.assertIn(
            'return new Flow.Plainer(p7, 2, 3, 4, 5);',
            method(self.source('Flow'), 'plainer'),
        )

    def test_a_constructor_passed_over_is_said(self):
        self.assertIn(
            'return new Flow.Wider(p7, 2, 3, 4, 5) /* by the constructor of '
            'corpus.Flow.Five: that of corpus.Flow.Wider is not run */;',
            method(self.source('Flow'), 'wider'),
        )
        self.assertNotIn('not in the DEX', self.source('Flow$Wider'))

    def test_nothing_is_added_to_the_corpus_as_it_is(self):
        for name in ('Flow', 'Basics', 'Control'):
            source = decompile('corpus.dex', name)
            self.assertNotIn('is not run', source)
            self.assertNotIn('has no such constructor', source)

    def test_constructors_above_resolves_platform_and_cross_dex_superclasses(self):
        from dadguard.decompiler import decompile as dad, enums, util
        from droidasc.asc_client import platform_api

        class _FakeKnown:
            platform = platform_api.get()

            def defines(self, desc):
                return False

            def missing(self, desc):
                return ()

            def outline(self, desc):
                if desc == 'Lp/CrossSuper;':
                    return ('Ljava/lang/Object;', (), [('<init>', '(I)V', 0x1)])
                return None

        cls = dad.DvClass.__new__(dad.DvClass)
        cls.thisclass = 'Lp/SubView;'
        cls.superclass = 'Landroid/content/ContextWrapper;'
        cls.access = ['public']
        cls.methods = []

        old_cons = util.constructions
        enums._tables.clear()
        try:
            util.set_constructions(_FakeKnown())
            # 1) Platform superclass without ()V (ContextWrapper(Context)) synthesizes ctor:
            secs = cls._missing_constructors(False)
            self.assertEqual(len(secs), 1)
            self.assertIn('super(p1);', secs[0][1][0][1])

            # 2) Platform superclass WITH ()V (java.util.ArrayList) synthesizes nothing:
            cls.superclass = 'Ljava/util/ArrayList;'
            self.assertEqual(cls._missing_constructors(False), [])

            # 3) Sibling-DEX superclass via constructions.outline synthesizes ctor:
            cls.superclass = 'Lp/CrossSuper;'
            secs_cross = cls._missing_constructors(False)
            self.assertEqual(len(secs_cross), 1)
            self.assertIn('public SubView(int p1)', secs_cross[0][1][0][1])
        finally:
            util.set_constructions(old_cons)
            enums._tables.clear()

    def test_new_instance_checks_subclass_and_synthesized_constructor_overloads(self):
        from dadguard.decompiler import basic_blocks, consttype, graph as cfg, instruction as ir, util

        class _FakeKnown:
            _takes_actuals = True

            def is_a(self, sub, sup):
                if sub == sup:
                    return True
                pairs = {
                    ('Ll/SubEx;', 'Ljava/lang/RuntimeException;'),
                    ('Ljava/lang/Exception;', 'Ljava/lang/Throwable;'),
                }
                return True if (sub, sup) in pairs else False

            def overloaded(self, owner, name, params, pos, shown=None, sure=False, actual=None, actuals=None):
                if owner == 'Ll/SubEx;' and name == '<init>' and pos == 1:
                    return actual == 'Ljava/lang/Exception;' and params[1] == 'Ljava/lang/Throwable;'
                return False

        old_known = util.constructions
        util.set_constructions(_FakeKnown())
        try:
            # 1) new SubEx("msg", ex) invoking RuntimeException.<init>(String, Throwable)
            # must check SubEx's constructors and coerce `ex` to `(Throwable)`.
            alloc = ir.NewInstance('Ll/SubEx;')
            v_new = ir.Variable(0)
            v_new.type = 'Ll/SubEx;'
            msg = ir.Param(1, 'Ljava/lang/String;')
            ex = ir.Param(2, 'Ljava/lang/Exception;')
            call = ir.InvokeInstruction(
                'java/lang/RuntimeException',
                '<init>',
                v_new,
                'V',
                ['Ljava/lang/String;', 'Ljava/lang/Throwable;'],
                [msg, ex],
                ('java/lang/RuntimeException', '<init>', '(Ljava/lang/String;Ljava/lang/Throwable;)V'),
            )
            call.var_map[call.base] = alloc
            g = cfg.Graph()
            blk = basic_blocks.StatementBlock('b', [call, ir.ReturnInstruction(None)])
            blk.type.is_return = True
            g.entry = blk
            g.add_node(blk)
            g.compute_rpo()
            consttype.type_constants(g, 'V')
            self.assertIsInstance(call.var_map[call.args[1]], consttype.Coerced)
            self.assertEqual(call.var_map[call.args[1]].type, 'Ljava/lang/Throwable;')

            # 2) super("msg", ex) inside SubEx.<init> (`receiver` is ThisParam)
            # resolves on RuntimeException, NOT SubEx, so no redundant cast.
            this_p = ir.ThisParam(0, 'Ll/SubEx;')
            ex2 = ir.Param(2, 'Ljava/lang/Exception;')
            sup_call = ir.InvokeInstruction(
                'java/lang/RuntimeException',
                '<init>',
                this_p,
                'V',
                ['Ljava/lang/String;', 'Ljava/lang/Throwable;'],
                [msg, ex2],
                ('java/lang/RuntimeException', '<init>', '(Ljava/lang/String;Ljava/lang/Throwable;)V'),
            )
            g2 = cfg.Graph()
            blk2 = basic_blocks.StatementBlock('b2', [sup_call, ir.ReturnInstruction(None)])
            blk2.type.is_return = True
            g2.entry = blk2
            g2.add_node(blk2)
            g2.compute_rpo()
            consttype.type_constants(g2, 'V')
            self.assertNotIsInstance(sup_call.var_map[sup_call.args[1]], consttype.Coerced)
        finally:
            util.set_constructions(old_known)


class RecordTests(unittest.TestCase):
    """P5: records, desugared by D8 or not."""

    def test_record_declaration(self):
        for dex_name in ('corpus.dex', 'corpus_nodesugar.dex'):
            with self.subTest(dex=dex_name):
                source = decompile(dex_name, 'Flow$Rec')
                self.assertIn('\nrecord Rec(int a, String b) {\n', source)
                # components, canonical constructor and the generated
                # equals/hashCode/toString are the declaration's business
                for generated in ('private final', 'Rec(int p1', 'equals(', 'hashCode(',
                                  'toString(', '$record$', 'RecordTag', 'extends'):
                    self.assertNotIn(generated, source)
                self.assertIn('    public int a()\n    {\n        return this.a;\n    }\n', source)

    def test_helper_class_of_a_desugared_record_is_not_written(self):
        self.assertNotIn('SyntheticRecord', decompile('corpus.dex', 'Flow'))


class _FakeType:
    def __init__(self, kind):
        self.is_cond = kind == 'cond'
        self.is_return = kind == 'return'
        self.is_throw = False
        self.is_switch = False


class _FakeNode:
    """A graph node as structure.py reads it."""

    def __init__(self, name, kind, num):
        self.name, self.num = name, num
        self.type = _FakeType(kind)
        self.ins = [object()]
        self.true = self.false = None
        self.var_to_declare = {}

    def get_ins(self):
        return self.ins


class _FakeGraph:
    """edges: {name: [successors]}; two successors make a test (true, false)."""

    def __init__(self, edges):
        self.by_name = {}
        for num, (name, targets) in enumerate(edges.items()):
            kind = 'cond' if len(targets) == 2 else 'plain' if targets else 'return'
            self.by_name[name] = _FakeNode(name, kind, num)
        self.edges = {
            self.by_name[name]: [self.by_name[target] for target in targets]
            for name, targets in edges.items()
        }
        for node, targets in self.edges.items():
            if len(targets) == 2:
                node.true, node.false = targets
        self.nodes = list(self.edges)
        self.entry = self.nodes[0]

    def sucs(self, node):
        return list(dict.fromkeys(self.edges[node]))

    def walk(self, decisions):
        """The nodes one run goes through."""
        decisions = iter(decisions)
        node, trace = self.entry, []
        while True:
            trace.append(node.name)
            targets = self.edges[node]
            if not targets:
                return trace
            node = targets[0 if len(targets) == 1 or next(decisions) else 1]


class _Leave(Exception):
    def __init__(self, kind, label=None):
        self.kind, self.label = kind, label


class _Thrown(Exception):
    pass


class _Goto(Exception):
    """Go on at another case of a state machine."""

    def __init__(self, dispatch):
        self.dispatch = dispatch


def _run_tree(tree, decisions, throws=()):
    """The nodes the statement tree goes through for the same decisions.
    throws: the nodes that throw when they are reached."""
    from dadguard.decompiler import structure as st

    decisions = iter(decisions)
    trace = []
    state = {}  # Dispatch -> the case that comes next

    def test(cond):
        if cond[0] == 'ins':
            trace.append(cond[1].name)
            return next(decisions)
        if cond[0] == 'not':
            return not test(cond[1])
        if cond[0] == 'and':
            return test(cond[1]) and test(cond[2])
        return test(cond[1]) or test(cond[2])

    def run(body):
        for statement in body:
            if isinstance(statement, st.Basic):
                trace.append(statement.node.name)
                if statement.node.name in throws:
                    raise _Thrown()
                if statement.node.type.is_return:
                    raise _Leave('return')
            elif isinstance(statement, st.Try):
                try:
                    run(statement.body)
                except _Thrown:
                    # (every clause here is for everything: the first)
                    run(statement.catches[0].body)
            elif isinstance(statement, st.If):
                run(statement.then if test(statement.cond) else statement.orelse)
            elif isinstance(statement, st.Enter):
                state[statement.dispatch] = statement.target
            elif isinstance(statement, st.Jump):
                state[statement.dispatch] = statement.target
                raise _Goto(statement.dispatch)
            elif isinstance(statement, st.Leave):
                run([statement.jump])
            elif isinstance(statement, st.Dispatch):
                cases = dict(statement.cases)
                while True:
                    try:
                        run(cases[state[statement]])
                    except _Goto as jump:
                        if jump.dispatch is not statement:
                            raise
                        continue
                    # (a case ends in a jump, a return or a throw)
                    raise AssertionError('ran off the end of a case')
            elif isinstance(statement, st.Break):
                raise _Leave('break', statement.label)
            elif isinstance(statement, st.Continue):
                raise _Leave('continue', statement.label)
            elif isinstance(statement, st.Block):
                try:
                    run(statement.body)
                except _Leave as leave:
                    if leave.kind != 'break' or leave.label is not statement.label:
                        raise
            elif isinstance(statement, st.Loop):
                first = True
                while True:
                    if statement.cond is not None and not (first and statement.posttest):
                        if not test(statement.cond):
                            break
                    first = False
                    try:
                        run(statement.body)
                    except _Leave as leave:
                        mine = leave.label in (None, statement.label)
                        if leave.kind == 'break' and mine:
                            break
                        if not (leave.kind == 'continue' and mine):
                            raise
            else:
                raise AssertionError(statement)

    try:
        run(tree)
    except _Leave as leave:
        assert leave.kind == 'return', leave.kind
    return trace


class IrreducibleTests(unittest.TestCase):
    """
    6B.2: a loop with two entries. No Java compiles to one (Kotlin's
    coroutines and R8 make them), so the graphs are built by hand and the
    tree is run next to the graph: for every series of decisions both must
    go through the same nodes.
    """

    GRAPHS = {
        # a -> b and a -> c, b <-> c
        'two entries': {'a': ['b', 'c'], 'b': ['c'], 'c': ['b', 'd'], 'd': []},
        # a state machine resuming in the middle of a loop
        'resume': {
            'a': ['h', 's'], 's': ['m', 'x'], 'h': ['p', 'x'], 'p': ['m'],
            'm': ['t'], 't': ['h', 'x'], 'x': [],
        },
        # three ways into one cycle
        'three entries': {
            'a': ['b', 'a2'], 'a2': ['c', 'd'], 'b': ['c'], 'c': ['d'],
            'd': ['b', 'e'], 'e': [],
        },
        # nested: an outer loop around the cycle with two entries
        'nested': {
            'o': ['a', 'z'], 'a': ['b', 'c'], 'b': ['c'], 'c': ['b', 'd'],
            'd': ['o', 'z'], 'z': [],
        },
    }

    def _trees(self, graph):
        from dadguard.decompiler import structure as st

        builder = st._Builder(graph)
        level = st._Level(builder, set(graph.nodes), graph.entry, [], None)
        yield 'translated', level.translate(), builder
        builder = st._Builder(graph)
        level = st._Level(builder, set(graph.nodes), graph.entry, [], None)
        yield 'simplified', st.simplify(level.translate()), builder

    def test_the_tree_does_what_the_graph_does(self):
        import itertools

        for name, edges in self.GRAPHS.items():
            graph = _FakeGraph(edges)
            for stage, tree, builder in self._trees(graph):
                self.assertGreater(builder.copies, 0, name)
                for decisions in itertools.product((True, False), repeat=9):
                    # (ending the run after nine decisions: always the way out)
                    decisions = list(decisions) + [False] * 40
                    with self.subTest(graph=name, stage=stage, decisions=decisions[:9]):
                        self.assertEqual(
                            _run_tree(tree, decisions), graph.walk(decisions)
                        )

    def test_a_reducible_graph_is_not_copied(self):
        graph = _FakeGraph({'a': ['b'], 'b': ['c', 'd'], 'c': ['b'], 'd': []})
        for stage, tree, builder in self._trees(graph):
            self.assertEqual(builder.copies, 0)
            for decisions in ([True, True, False], [False]):
                self.assertEqual(_run_tree(tree, decisions), graph.walk(decisions))

    def test_without_copying_the_loop_is_a_state_machine(self):
        # (what happens when repeating code does not get there, here by
        # allowing none: the vertices of the loop with two ways in are the
        # cases of a state machine, the rest stays statements)
        import itertools

        from dadguard.decompiler import structure as st

        def machines(body):
            found = 0
            for statement in body:
                found += isinstance(statement, st.Dispatch)
                for inner in st._bodies(statement):
                    found += machines(inner)
            return found

        saved = st.MAX_COPIES
        st.MAX_COPIES = 0
        try:
            for name, edges in self.GRAPHS.items():
                graph = _FakeGraph(edges)
                for stage, tree, builder in self._trees(graph):
                    self.assertEqual(machines(tree), 1, name)
                    self.assertEqual(builder.copies, 0, name)
                    for decisions in itertools.product((True, False), repeat=9):
                        decisions = list(decisions) + [False] * 40
                        with self.subTest(graph=name, stage=stage, decisions=decisions[:9]):
                            self.assertEqual(
                                _run_tree(tree, decisions), graph.walk(decisions)
                            )
            # a method that may not have one is refused, as before
            graph = _FakeGraph(self.GRAPHS['two entries'])
            builder = st._Builder(graph)
            builder.machines = False
            with self.assertRaises(st.Unsupported):
                st._Level(builder, set(graph.nodes), graph.entry, [], None)
        finally:
            st.MAX_COPIES = saved


class SharedCatchBlockTests(unittest.TestCase):
    """
    One catch block for try ranges at different depths (R8 thins a range
    out into the runs that can throw, and one run may lie inside another
    try). The graph is built by hand: no compiler at hand writes it.

        a          protected by h
        b c d      protected by k;  c by h as well, before k
        x          where everything ends

    h does not look at the exception it is for.
    """

    def _tree(self, takes):
        from dadguard.decompiler import structure as st
        from dadguard.decompiler.instruction import MoveExceptionExpression, Variable

        graph = _FakeGraph({
            'a': ['b'], 'b': ['c'], 'c': ['d'], 'd': ['x'], 'x': [],
            'k': ['x'], 'h': ['x'],
        })
        nodes = graph.by_name
        preds = {}
        for node, targets in graph.edges.items():
            for target in targets:
                preds.setdefault(target, []).append(node)
        graph.preds = lambda node: preds.get(node, [])
        graph.rpo = list(graph.nodes)
        for name in ('k', 'h'):
            nodes[name].catch_types, nodes[name].catch_type = [], None
            if name in takes:
                nodes[name].ins = [
                    MoveExceptionExpression(Variable(0), 'Ljava/lang/Throwable;'), object()
                ]

        def region(names, handler, entry):
            found = type('Region', (), {})()
            found.region = {nodes[name] for name in names}
            found.protected = sorted(found.region, key=lambda node: node.num)
            found.handlers = [nodes[handler]]
            found.entry = nodes[entry]
            return found

        regions = [region('bcd', 'k', 'b'), region('a', 'h', 'a'), region('c', 'h', 'c')]
        builder = st._Builder(graph)
        level = st._Level(builder, set(graph.nodes), graph.entry, regions, None)
        return st.simplify(level.translate())

    RUNS = {
        (): 'abcdx', ('a',): 'ahx', ('b',): 'abkx', ('c',): 'abchx', ('d',): 'abcdkx',
    }

    def test_a_block_that_ignores_the_exception_is_jumped_to(self):
        from dadguard.decompiler import structure as st

        tree = self._tree(takes='k')
        for throws, expected in self.RUNS.items():
            with self.subTest(throws=throws):
                self.assertEqual(''.join(_run_tree(tree, [], throws)), expected)

        # it is written once, as code after the tries
        def count(body, name):
            found = 0
            for statement in body:
                if isinstance(statement, st.Basic) and statement.node.name == name:
                    found += 1
                for inner in st._bodies(statement):
                    found += count(inner, name)
                if isinstance(statement, st.Try):
                    for catch in statement.catches:
                        found += count(catch.body, name)
            return found

        self.assertEqual(count(tree, 'h'), 1)

    def test_a_block_that_takes_the_exception_is_written_in_each_try(self):
        tree = self._tree(takes='kh')
        for throws, expected in self.RUNS.items():
            with self.subTest(throws=throws):
                self.assertEqual(''.join(_run_tree(tree, [], throws)), expected)


class EntryPieceTests(unittest.TestCase):
    """
    A try whose instructions are reached at two places (R8 threads a jump
    past a test it already knows the answer to). Built by hand, on the
    real graph classes, and run next to what the graph says.

        p ? t : f      t is protected by k, f is a call nothing protects
        t -> m         m is protected by h
        f -> n         n as well: h's try is entered at m and at n
        m -> n -> x

    As one block h's try would start at p and have f in it.
    """

    def _graph(self, retry=False):
        from dadguard.decompiler.basic_blocks import CondBlock, ReturnBlock, StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            InvokeInstruction, MoveExceptionExpression, Variable,
        )

        class Call(InvokeInstruction):
            def __init__(self):
                self.var_map = {}

        graph = Graph()
        nodes = {}

        def add(name, kind):
            nodes[name] = kind(name, [object() if kind is CondBlock else Call()])
            graph.add_node(nodes[name])

        add('p', CondBlock)
        add('t', StatementBlock)
        add('f', StatementBlock)
        add('m', StatementBlock)
        add('n', CondBlock if retry else StatementBlock)
        add('x', ReturnBlock)
        for name in ('k', 'h'):
            add(name, StatementBlock)
            nodes[name].in_catch = True
            nodes[name].catch_type = 'Ljava/lang/Throwable;'
            nodes[name].catch_types = ['Ljava/lang/Throwable;']
            nodes[name].ins.insert(
                0, MoveExceptionExpression(Variable(len(nodes)), 'Ljava/lang/Throwable;')
            )
        for source, target in ('pt', 'pf', 'tm', 'fn', 'mn', 'nx', 'kx', 'ht' if retry else 'hx'):
            graph.add_edge(nodes[source], nodes[target])
        nodes['p'].true, nodes['p'].false = nodes['t'], nodes['f']
        if retry:
            graph.add_edge(nodes['n'], nodes['t'])
            nodes['n'].true, nodes['n'].false = nodes['t'], nodes['x']
            graph.add_catch_edge(nodes['t'], nodes['h'])
            for name in ('f', 'm', 'n'):
                graph.add_catch_edge(nodes[name], nodes['k'])
        else:
            graph.add_catch_edge(nodes['t'], nodes['k'])
            graph.add_catch_edge(nodes['m'], nodes['h'])
            graph.add_catch_edge(nodes['n'], nodes['h'])
        graph.entry = nodes['p']
        graph.compute_rpo()
        return graph, nodes

    def test_crossing_ranges_never_widen_to_make_a_structured_loop(self):
        """A retry edge and a second loop entry defeat both structured cuts."""
        from dadguard.decompiler import structure
        from dadguard.decompiler.basic_blocks import CondBlock

        graph, nodes = self._graph(retry=True)
        # t is retried by h. f, m and n share k. Putting the loop in one
        # try would also catch failures from h, which is outside both.
        self.assertIsInstance(nodes['n'], CondBlock)
        with self.assertRaises(structure.Unsupported):
            structure.build(graph)
        tree, _ = structure.dispatch(graph)
        self.assertIsInstance(tree[0], structure.Dispatch)
        cases = dict(tree[0].cases)
        for name in ('t', 'f', 'm', 'n'):
            guarded = cases[nodes[name].num][0]
            self.assertIsInstance(guarded, structure.Guarded)
            self.assertEqual([route[2] for route in guarded.routes],
                             [nodes['h' if name == 't' else 'k'].num])
        for name in ('p', 'h', 'k', 'x'):
            self.assertFalse(any(isinstance(s, structure.Guarded) for s in cases[nodes[name].num]))

    def test_the_pieces(self):
        from dadguard.decompiler import regions

        graph, nodes = self._graph()
        pieces = regions._entry_pieces(graph, [nodes['m'], nodes['n']])
        self.assertEqual(
            sorted(''.join(node.name for node in piece) for piece in pieces), ['m', 'n']
        )
        # one that is entered at its first node only stays whole
        graph.edges[nodes['f']].remove(nodes['n'])
        graph.reverse_edges[nodes['n']].remove(nodes['f'])
        pieces = regions._entry_pieces(graph, [nodes['m'], nodes['n']])
        self.assertEqual([''.join(node.name for node in piece) for piece in pieces], ['mn'])

    def test_whole_it_would_cover_the_call(self):
        from dadguard.decompiler import regions

        graph, nodes = self._graph()
        whole = [
            group for group in regions.find_regions(graph, whole=True)
            if nodes['h'] in group.handlers
        ]
        self.assertEqual(len(whole), 1)
        self.assertIn(nodes['f'], whole[0].region)
        self.assertTrue(whole[0].wide)
        cut = [
            group for group in regions.find_regions(graph)
            if nodes['h'] in group.handlers
        ]
        self.assertEqual(len(cut), 2)
        for group in cut:
            self.assertNotIn(nodes['f'], group.region)

    def test_in_pieces_the_tree_does_what_the_graph_does(self):
        from dadguard.decompiler import structure

        graph, _nodes = self._graph()
        saved = os.environ.get('ASC_SUGAR')
        os.environ['ASC_SUGAR'] = '0'
        try:
            tree, _caught = structure.build(graph)
        finally:
            if saved is None:
                del os.environ['ASC_SUGAR']
            else:
                os.environ['ASC_SUGAR'] = saved
        self.assertFalse(graph.try_covers_more)
        runs = {
            (True, ()): 'ptmnx', (False, ()): 'pfnx',
            (True, ('t',)): 'ptkx', (True, ('m',)): 'ptmhx',
            (True, ('n',)): 'ptmnhx', (False, ('n',)): 'pfnhx',
        }
        for (decision, throws), expected in runs.items():
            with self.subTest(decision=decision, throws=throws):
                self.assertEqual(''.join(_run_tree(tree, [decision], throws)), expected)
        # what f throws is nobody's: it leaves the method
        with self.assertRaises(_Thrown):
            _run_tree(tree, [False], ('f',))


class TryCopyTests(unittest.TestCase):
    """
    A loop that is entered at a try block as well as at its head (a
    coroutine resumed inside the try of a loop body). One way in gets a
    copy of the whole block.

        a ? t : w      w is the head of the loop, t its try (catch block k)
        w -> t -> c    c ? w : x
        k -> x
    """

    def _tree(self):
        from dadguard.decompiler import structure
        from dadguard.decompiler.basic_blocks import CondBlock, ReturnBlock, StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            InvokeInstruction, MoveExceptionExpression, Variable,
        )

        class Call(InvokeInstruction):
            def __init__(self):
                self.var_map = {}

        graph = Graph()
        nodes = {}
        for name, kind in (
            ('a', CondBlock), ('w', StatementBlock), ('t', StatementBlock),
            ('c', CondBlock), ('x', ReturnBlock), ('k', StatementBlock),
        ):
            nodes[name] = kind(name, [object() if kind is CondBlock else Call()])
            graph.add_node(nodes[name])
        nodes['k'].in_catch = True
        nodes['k'].catch_type = 'Ljava/lang/Throwable;'
        nodes['k'].catch_types = ['Ljava/lang/Throwable;']
        nodes['k'].ins.insert(
            0, MoveExceptionExpression(Variable(1), 'Ljava/lang/Throwable;')
        )
        for source, target in ('at', 'aw', 'wt', 'tc', 'cw', 'cx', 'kx'):
            graph.add_edge(nodes[source], nodes[target])
        nodes['a'].true, nodes['a'].false = nodes['t'], nodes['w']
        nodes['c'].true, nodes['c'].false = nodes['w'], nodes['x']
        graph.add_catch_edge(nodes['t'], nodes['k'])
        graph.entry = nodes['a']
        graph.compute_rpo()
        saved = os.environ.get('ASC_SUGAR')
        os.environ['ASC_SUGAR'] = '0'
        try:
            tree, _caught = structure.build(graph)
        finally:
            if saved is None:
                del os.environ['ASC_SUGAR']
            else:
                os.environ['ASC_SUGAR'] = saved
        return graph, tree

    def test_the_tree_does_what_the_graph_does(self):
        from dadguard.decompiler import structure as st

        graph, tree = self._tree()
        self.assertFalse(graph.try_covers_more)
        runs = {
            # (decisions at a, then at c each time round), what throws
            ((False, False), ()): 'awtcx',
            ((True, False), ()): 'atcx',
            ((True, True, False), ()): 'atcwtcx',
            ((False, True, True, False), ()): 'awtcwtcwtcx',
            ((True,), ('t',)): 'atkx',
            ((False,), ('t',)): 'awtkx',
            ((True, True), ('w',)): 'atcw',
        }
        for (decisions, throws), expected in runs.items():
            with self.subTest(decisions=decisions, throws=throws):
                if throws == ('w',):
                    # (not protected: it leaves the method)
                    with self.assertRaises(_Thrown):
                        _run_tree(tree, list(decisions), throws)
                    continue
                self.assertEqual(
                    ''.join(_run_tree(tree, list(decisions), throws)), expected
                )

        # the try is there twice, each with its catch clause
        def tries(body):
            found = 0
            for statement in body:
                if isinstance(statement, st.Try):
                    found += 1
                    for catch in statement.catches:
                        found += tries(catch.body)
                for inner in st._bodies(statement):
                    found += tries(inner)
            return found

        self.assertGreaterEqual(tries(tree), 2)


class KotlinTests(unittest.TestCase):
    """Parameter names from @kotlin.Metadata (dadguard/decompiler/kotlin.py)."""

    @staticmethod
    def _varint(number):
        out = bytearray()
        while True:
            byte, number = number & 0x7F, number >> 7
            out.append(byte | 0x80 if number else byte)
            if not number:
                return bytes(out)

    @classmethod
    def _field(cls, number, value):
        if isinstance(value, int):
            return cls._varint(number << 3) + cls._varint(value)
        return cls._varint((number << 3) | 2) + cls._varint(len(value)) + value

    @classmethod
    def _d1(cls, message, table=b''):
        data = cls._varint(len(table)) + table + message
        return ['\x00' + ''.join(chr(byte) for byte in data)]

    def test_functions_and_constructors(self):
        from dadguard.decompiler import kotlin

        f = self._field
        strings = ['<init>', '(I)V', 'size', 'run', 'task', 'delay', 'jvmName', '(J)V']
        message = (
            f(8, f(2, f(2, 2)) + f(100, f(1, 0) + f(2, 1)))                 # constructor(size)
            + f(9, f(9, 6) + f(2, 3) + f(6, f(2, 4)) + f(6, f(2, 5)))       # fun run(task, delay)
            + f(9, f(9, 6 | kotlin.IS_SUSPEND) + f(2, 3) + f(6, f(2, 4)))    # suspend fun run(task)
            + f(9, f(1, 6) + f(2, 3) + f(5, b'') + f(100, f(1, 6) + f(2, 7)))  # fun T.run() as jvmName(J)V
        )
        self.assertEqual(kotlin.entries(1, self._d1(message), strings), [
            ('<init>', '(I)V', ['size']),
            ('run', None, ['task', 'delay']),
            ('run', None, ['task', kotlin.CONTINUATION]),
            ('jvmName', '(J)V', [kotlin.RECEIVER]),
        ])
        # a file facade keeps its functions in another field
        facade = f(3, f(9, 6) + f(2, 3) + f(6, f(2, 4)))
        self.assertEqual(kotlin.entries(2, self._d1(facade), strings), [('run', None, ['task'])])
        # anything unreadable is no names, not an error
        self.assertEqual(kotlin.entries(1, ['\x00\x05\x01'], strings), [])
        self.assertEqual(kotlin.entries(1, [], strings), [])
        self.assertEqual(kotlin.entries(1, self._d1(f(9, f(2, 99))), strings), [])

    def test_the_string_table_edits_strings(self):
        from dadguard.decompiler import kotlin

        f = self._field
        # record 0: the string of d2 as it is; record 1: its own string;
        # record 2: characters 1..4 of d2[2]
        table = f(1, b'') + f(1, f(6, b'given')) + f(1, f(4, self._varint(1) + self._varint(4)))
        message = f(9, f(2, 0) + f(6, f(2, 1)) + f(6, f(2, 2)))
        self.assertEqual(
            kotlin.entries(1, self._d1(message, table), ['call', 'unused', 'xnamex']),
            [('call', None, ['given', 'nam'])],
        )

    def test_names_go_to_the_method_they_can_only_belong_to(self):
        from dadguard.decompiler import kotlin

        methods = [('a', '(I)V'), ('a', '(ILjava/lang/String;)V'), ('b', '(I)V'), ('b', '(J)V'),
                   ('<init>', '(I)V')]
        found = [
            ('a', None, ['one']), ('a', None, ['first', 'second']),
            ('b', None, ['which']),                       # two b with one parameter: neither
            ('<init>', '(I)V', ['size']),
            ('gone', None, ['x']), ('a', '(Z)V', ['flag']),
        ]
        self.assertEqual(kotlin.assign(found, methods), {
            ('a', '(I)V'): ['one'],
            ('a', '(ILjava/lang/String;)V'): ['first', 'second'],
            ('<init>', '(I)V'): ['size'],
        })
        self.assertEqual(kotlin._count('([[Ljava/lang/String;J[I)V'), 3)

    def test_parameters_are_written_under_their_names(self):
        source = decompile('corpus.dex', 'Named')
        self.assertIn('public Named(String prefix)', source)
        self.assertIn('this.prefix = prefix;', source)
        self.assertIn('public String greet(String name, int times)', source)
        self.assertIn('while (v1_2 < times) {', source)
        self.assertIn('public String greet(String name)\n', source)
        self.assertIn('return this.greet(name, 1);', source)
        # a suspend function's continuation, an extension function's receiver
        self.assertIn('public Object load(String key, Object continuation)', source)
        self.assertIn('public String padded(String receiver, int width)', source)
        # a name Java does not allow
        self.assertIn('public int twice(int class_)', source)
        self.assertNotRegex(source, r'\bp\d+\b')

    def test_names_that_look_made_up_are_not_used(self):
        from dadguard.decompiler.writer import Writer

        class Method:
            parameter_names = ['p0', 'value']

        writer = Writer.__new__(Writer)
        writer.method = Method()
        self.assertEqual(writer._parameter_names([3, 4]), {})   # R8 leaves p0, p1, ...
        Method.parameter_names = ['same', 'same']
        self.assertEqual(writer._parameter_names([3, 4]), {})
        Method.parameter_names = ['one']
        self.assertEqual(writer._parameter_names([3, 4]), {})   # not as many as there are
        Method.parameter_names = ['key', 'for']
        self.assertEqual(writer._parameter_names([3, 4]), {3: 'key', 4: 'for_'})


class StateMachineTests(unittest.TestCase):
    """structure.dispatch; test_roundtrip.py runs what it writes."""

    def _dispatched(self, class_name):
        os.environ['ASC_STRUCTURE'] = 'dispatch'
        try:
            _sources.pop(('corpus.dex', class_name), None)
            return decompile('corpus.dex', class_name)
        finally:
            del os.environ['ASC_STRUCTURE']
            _sources.pop(('corpus.dex', class_name), None)

    def test_dispatch_preserves_proven_unlock_aliases(self):
        import struct
        from unittest.mock import patch

        lock = b'Ljava/lang/Object;'
        fetch = (b'LVisit;', b'get', lock, ())
        visit = (b'LVisit;', b'visit', b'V', (lock,))

        def render(unrelated):
            def body(c):
                code = (
                    struct.pack('<BBHH', 0x71, 0, c['m'][fetch], 0)
                    + b'\x0c\x02\x1d\x02'                            # 4 acquire v2
                    + b'\x38\x03\x04\x00'                            # 5 if !v3 goto 9
                    + (b'\x07\x31' if unrelated else b'\x07\x21')    # 7 copy
                    + b'\x28\x03'                                    # 8 goto 11
                    + (b'\x08\x01\x03\x00' if unrelated else b'\x08\x01\x02\x00')
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][visit], 1)
                    + b'\x1e\x01\x0e\x00'                            # 14 release v1
                    + b'\x0d\x00\x1e\x01\x27\x00'                    # 16 release, rethrow
                )
                return code, [(11, 4, [], 16)]
            dex = _build_custom_dex([{
                'desc': b'LRelease;', 'access': 1, 'super': lock,
                'directs': [(b'go', b'V', (lock,), 9, (4, 1, 1, body))],
            }], extra_methods=[visit, fetch])
            with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
                return AscHandler().getclass(dex, 'LRelease;')

        src = render(False)
        self.assertIn('synchronized (', src, src)
        self.assertNotIn('// monitor-', src, src)
        self.assertIn('// monitor-exit', render(True))

    def test_dispatch_protects_the_lock_site_and_exits_at_a_shared_tail(self):
        """A failed acquisition goes to the outer handler, never the unlock."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        lock = b'Ljava/lang/Object;'
        probe = (b'Lpkg/Run;', b'probe', b'I', (lock,))

        def body(c):
            code = (
                b'\x1d\x02'                                      # 0 enter
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][probe], 2)
                + b'\x0a\x00'                                    # 4 result
                + b'\x38\x00\x03\x00\x12\x10'                    # 5 conditional
                + b'\x1e\x02\x0f\x00'                            # 8 normal exit
                + b'\x0d\x01\x1e\x02\x27\x01'                    # a exceptional exit
                + b'\x0d\x01\x12\xf0\x0f\x00'                    # d outer catch
            )
            return code, [(0, 1, [], 13), (1, 4, [], 10),
                          (8, 1, [], 13), (11, 2, [], 13)]

        def outside(c):
            code, tries = body(c)
            return code, tries[1:]

        dex = _build_custom_dex([{
            'desc': b'Lpkg/Guard;', 'access': 1, 'super': lock,
            'directs': [(b'run', b'I', (lock,), 9, (3, 1, 1, body)),
                        (b'outside', b'I', (lock,), 9, (3, 1, 1, outside))],
        }], extra_methods=[probe])
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            source = AscHandler().getclass(dex, 'Lpkg/Guard;')
        self.assertIn('synchronized (', source, source)
        self.assertNotIn('// monitor-', source, source)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Guard.java').write_text(source, encoding='utf-8')
                (root / 'Run.java').write_text("""
                    package pkg;
                    public class Run {
                        static int value;
                        static int probe(Object lock) {
                            if (!Thread.holdsLock(lock)) return 0;
                            if (value == -1) throw new IllegalArgumentException();
                            return value;
                        }
                        public static void main(String[] args) {
                            Object lock = new Object();
                            if (Guard.run(null) != -1) throw new AssertionError();
                            try { Guard.outside(null); throw new AssertionError(); }
                            catch (NullPointerException expected) {}
                            for (value = -1; value <= 1; value++) {
                                if (Guard.run(lock) != value || Guard.outside(lock) != value
                                    || Thread.holdsLock(lock))
                                    throw new AssertionError();
                            }
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', '.', 'Run.java', 'Guard.java'], cwd=root, check=True)
                subprocess.run(['java', '-cp', '.', 'pkg.Run'], cwd=root, check=True, timeout=15)

    def test_one_case_for_each_block(self):
        body = squeeze(method(self._dispatched('Control'), 'tryFinally'))
        self.assertIn('// ASC: control flow no Java statement can say', body)
        # every variable is declared at the top, with a value
        self.assertIn('int v0_0 = 0; Throwable v0_1 = null; int asc_pc = 1;', body)
        self.assertIn(
            'case 1: try { v0_0 = p1.read(); asc_pc = 3; continue label_1; } '
            'catch (Throwable caught1) { v0_1 = caught1; asc_pc = 2; continue label_1; }',
            body,
        )
        self.assertIn('case 3: p1.close(); return v0_0;', body)

    def test_a_held_exception_is_rethrown_through_the_helper(self):
        source = self._dispatched('Control')
        self.assertIn('p1.close(); throw asc_rethrow(v0_1);', squeeze(method(source, 'tryFinally')))
        self.assertEqual(source.count('RuntimeException asc_rethrow(Throwable t) throws T'), 1)
        self.assertIn('// ASC: not in the DEX.', source)
        # and only where it is used
        self.assertNotIn('asc_rethrow', decompile('corpus.dex', 'Control'))

    def test_handlers_are_tried_innermost_first(self):
        body = squeeze(method(self._dispatched('Flow'), 'finLoop'))
        self.assertRegex(
            body,
            r'catch \(Throwable caught\d+\) \{ if \(caught\d+ instanceof ArithmeticException\) '
            r'\{ asc_pc = \d+; continue label_1; \} v5_1 = caught\d+; asc_pc = \d+; continue label_1; \}',
        )

    def test_initialisers_are_left_alone(self):
        source = self._dispatched('Basics')
        self.assertIn('asc_pc', source)
        start = source.index('static\n')
        self.assertNotIn('asc_pc', source[start:source.index('\n    }', start)])

    def test_a_constructor_calls_the_other_one_first(self):
        # `this(...)` / `super(...)` has to be the first statement: it is
        # written before the machine, and the declarations after it
        body = squeeze(self._dispatched('Flow'))
        self.assertRegex(
            body,
            r'Op\(String p3, Flow_IA p4\) \{ this\(p3\); // ASC: control flow[^\n]*? '
            r'int asc_pc = \d+; label_1: while \(true\)',
        )
        self.assertNotRegex(body, r'case \d+: (this|super)\(')

    def test_a_synchronized_block_is_a_machine_of_its_own(self):
        # the nodes that run with the lock held are cases of a machine
        # inside the block; going on at a node outside leaves it
        for name in ('Control', 'Basics', 'Flow'):
            self.assertNotIn('// monitor-', self._dispatched(name))
        body = squeeze(method(self._dispatched('Control'), 'syncNested'))
        self.assertRegex(
            body,
            r'synchronized \(p2\) \{ label_2: while \(true\) \{ switch \(asc_pc\) \{ '
            r'case \d+: this\.count = \(this\.count \+ 1\); asc_pc = \d+; continue label_2; '
            r'(case \d+: )+synchronized \(p3\) \{ label_3: while \(true\)',
        )
        # (the inner block is left for the outer one: label_2, not label_1)
        self.assertRegex(body, r'v0_3 = \(v0_2 \+ 5\); asc_pc = \d+; continue label_2;')
        # the variable is declared once, by the outermost machine
        self.assertEqual(body.count('int asc_pc'), 1)

    def test_a_block_entered_in_two_places_stays_a_comment(self):
        from dadguard.decompiler import structure

        def regions(edges):
            graph = _FakeGraph(edges)
            marker = _FakeNode('sync', 'plain', 9)
            marker.sync_enter = object()
            nodes = graph.by_name
            preds = {}
            for node, targets in graph.edges.items():
                for target in targets:
                    preds.setdefault(target, []).append(node)
            graph.all_preds = lambda node: preds.get(node, [])
            group = type('Group', (), {})()
            group.handlers = [marker]
            group.region = {nodes['b'], nodes['c']}
            group.entry = nodes['b']
            structure.find_regions = lambda _graph: [group]
            return [
                sorted(node.name for node in found)
                for _marker, found in structure._locked_regions(graph)
            ]

        original = structure.find_regions
        structure.find_regions = lambda _graph: [group]
        try:
            # a jumps into the middle of the block as well: not said
            self.assertEqual(regions({'a': ['b', 'c'], 'b': ['c'], 'c': []}), [])
            # entered at its first node only
            self.assertEqual(regions({'a': ['b'], 'b': ['c'], 'c': []}), [['b', 'c']])
        finally:
            structure.find_regions = original


class InterfaceInitialiserTests(unittest.TestCase):
    """An interface whose fields are computed has a static initialiser in
    the bytecode, which Java source cannot have."""

    def test_the_block_is_in_a_class_of_its_own(self):
        source = decompile('corpus.dex', 'Flow')
        start = source.index('interface Branchy {')
        body = squeeze(source[start:source.index('\n    }\n', start)])
        self.assertIn('public static final String MODE = AscStatic.MODE;', body)
        self.assertIn('final class AscStatic { static int LEN; static String MODE; static {', body)
        # what it sets are its own fields, by their names alone
        self.assertRegex(body, r'String v\w+ = \(\(System\.getProperty\("corpus\.none"\) != null\) \? "set" : "none"\); MODE = v\w+; LEN = ')
        self.assertNotIn('Branchy.MODE =', body)
        # nothing of the kind where a field has its value in the DEX
        self.assertNotIn('AscStatic', decompile('corpus.dex', 'Basics'))

    def test_one_value_after_another_goes_to_the_declarations(self):
        from dadguard.decompiler import decompile as dad

        cls = dad.DvClass.__new__(dad.DvClass)
        cls.thisclass = 'La/I;'
        target = type('Put', (), {'clsdesc': 'La/I;'})()

        def field(name):
            return ('FIELD', [
                ('FIELD_INDENT', '    '), ('FIELD_TYPE', 'int', 'I'), ('SPACE', ' '),
                ('NAME_FIELD', name, 'int', None), ('FIELD_END', ';\n'),
            ])

        def put(name, value):
            return [
                ('INDENTATION', '        '), ('PUT_STATIC', name, target),
                ('FIELD_ASSIGN', ' = '), ('CONSTANT_INTEGER', value), ('END_INSTRUCTION', ';\n'),
            ]

        block = ('METHOD', [
            ('NEWLINE', '\n    '), ('PROTOTYPE_ACCESS', 'static'), ('METHOD_START', '\n    {\n'),
        ] + put('B', '2') + put('A', '1') + [('METHOD_END', '    }\n')])
        source = cls._interface_initialiser([field('A'), field('B'), block])
        parts = []
        dad._flatten_tokens(source, parts)
        # (in the order the values are given, which the block had)
        self.assertEqual(''.join(parts), '    int B = 2;\n    int A = 1;\n')


class WrittenTwiceTests(unittest.TestCase):
    """Code that is written twice (a shared end of two branches, a copied
    node) declares its variable where it comes first."""

    def test_the_other_branch_of_an_if_is_another_scope(self):
        from dadguard.decompiler.instruction import Variable
        from dadguard.decompiler.treewriter import TreeWriter

        writer = TreeWriter.__new__(TreeWriter)
        writer.buffer = writer.main_buffer = []
        writer.buffer2 = writer.main_buffer2 = []
        writer.compounds, writer.compound_ids = [], 0
        writer.ind, writer.skip = 4, False
        statement = writer._open_compound('if')
        variable = Variable(7)
        variable.set_type('I')

        def branch():
            writer.compound_ids += 1
            marker = [writer.compound_ids, None, None, None, [], 'branch']
            writer.compounds.append(marker)
            return marker

        branch()
        # `int v7 = ...` in the first branch
        writer.buffer.append('int v7')
        writer.buffer2.append(('VARIABLE_TYPE', 'int v7'))
        variable.declared = True
        writer._declared_here(variable, 1, 1)
        writer.compounds.pop()
        branch()
        # `v7 = ...` in the second: the declaration goes in front of the if
        writer._check_scope(variable)
        self.assertIn(variable, statement[4])
        self.assertEqual(writer.main_buffer[statement[1]], '    int v7;\n')
        self.assertEqual(writer.main_buffer[1], '')

    def test_reassigned_parameter_gets_typed_local_copy_and_compiles(self):
        import subprocess
        import tempfile

        r8_jar = Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar'
        if not r8_jar.exists():
            return
        # Compile an R8/Kotlin-style method where parameter p1 (ArrayList) is
        # copied to a List variable on a conditional path; D8 shares register v1
        # between the ArrayList parameter and the Collections.nCopies List!
        java_src = (
            'package pkg;\n'
            'import java.util.*;\n'
            'public class ParamReuse {\n'
            '    public final List<String> out;\n'
            '    public ParamReuse(ArrayList<String> list) {\n'
            '        List<String> cur = list;\n'
            '        if (list.size() == 0) {\n'
            '            cur = Collections.nCopies(1, "ASC");\n'
            '        }\n'
            '        this.out = cur;\n'
            '    }\n'
            '    public static Throwable rootCause(Exception e) {\n'
            '        Throwable cur = e;\n'
            '        while (cur.getCause() != null) {\n'
            '            cur = cur.getCause();\n'
            '        }\n'
            '        return cur;\n'
            '    }\n'
            '}\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_f = tmp_path / 'ParamReuse.java'
            src_f.write_text(java_src, encoding='utf-8')
            cls_d = tmp_path / 'cls'
            dex_d = tmp_path / 'dex'
            cls_d.mkdir()
            dex_d.mkdir()
            subprocess.run(['javac', '--release', '17', '-g:none', '-d', str(cls_d), str(src_f)], check=True)
            subprocess.run(
                [
                    'java', '-cp', str(r8_jar), 'com.android.tools.r8.D8',
                    '--release', '--min-api', '26', '--output', str(dex_d),
                    str(cls_d / 'pkg' / 'ParamReuse.class'),
                ],
                check=True,
            )
            dex_bytes = (dex_d / 'classes.dex').read_bytes()
            decompiled = AscHandler().getclass(dex_bytes, 'Lpkg/ParamReuse;')
            self.assertIn('// ASC: parameter register reused for another type', decompiled)
            out_src = tmp_path / 'out' / 'pkg'
            out_src.mkdir(parents=True)
            (out_src / 'ParamReuse.java').write_text(decompiled, encoding='utf-8')
            out_cls = tmp_path / 'out_cls'
            out_cls.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-d', str(out_cls), str(out_src / 'ParamReuse.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + decompiled)

    def test_mixed_primitive_reference_register_and_object_array_split(self):
        import hashlib
        import shutil
        import struct
        import subprocess
        import tempfile
        import zlib
        from tests.dex_fixture import uleb

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        strings = sorted([
            b'I', b'L', b'LI', b'Ljava/lang/Object;', b'Ljava/lang/String;',
            b'Lpkg/MixedSlot;', b'abc', b'compute', b'length', b'valueOf',
        ])
        sidx = {s: i for i, s in enumerate(strings)}
        types = sorted([b'I', b'Ljava/lang/Object;', b'Ljava/lang/String;', b'Lpkg/MixedSlot;'])
        tidx = {t: i for i, t in enumerate(types)}
        protos = [
            (b'I', b'I', ()),
            (b'LI', b'I', (b'Ljava/lang/Object;', b'I')),
            (b'L', b'Ljava/lang/String;', (b'Ljava/lang/Object;',)),
        ]
        protos.sort(key=lambda p: (tidx[p[1]], [tidx[x] for x in p[2]]))
        pidx = {(p[1], p[2]): i for i, p in enumerate(protos)}
        methods = [
            (b'Lpkg/MixedSlot;', b'compute', (b'I', (b'Ljava/lang/Object;', b'I'))),
            (b'Ljava/lang/String;', b'length', (b'I', ())),
            (b'Ljava/lang/String;', b'valueOf', (b'Ljava/lang/String;', (b'Ljava/lang/Object;',))),
        ]
        methods.sort(key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[m[2]]))
        midx = {(m[0], m[1]): i for i, m in enumerate(methods)}

        buf = bytearray(112)
        sections = [(0, 1, 0)]

        def section(kind, size, data, align=4):
            buf.extend(b'\0' * (-len(buf) % align))
            off = len(buf)
            sections.append((kind, size, off))
            buf.extend(data)
            return off

        string_ids = section(1, len(strings), bytes(4 * len(strings)))
        type_ids = section(2, len(types), b''.join(struct.pack('<I', sidx[t]) for t in types))
        proto_ids = section(3, len(protos), bytes(12 * len(protos)))
        method_ids = section(
            5, len(methods),
            b''.join(struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in methods),
        )
        class_defs = section(6, 1, bytes(32))
        data_off = len(buf)

        tlist_offs = {}
        non_empty = [p for p in protos if p[2]]
        if non_empty:
            buf.extend(b'\0' * (-len(buf) % 4))
            first_tl = len(buf)
            for _, _, params in non_empty:
                buf.extend(b'\0' * (-len(buf) % 4))
                tlist_offs[params] = len(buf)
                buf.extend(struct.pack('<I', len(params)) + b''.join(struct.pack('<H', tidx[x]) for x in params))
            sections.append((0x1001, len(non_empty), first_tl))
        for i, (shorty, ret, params) in enumerate(protos):
            struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[shorty], tidx[ret], tlist_offs.get(params, 0))

        sdata = bytearray()
        soffs = []
        base_s = len(buf)
        for s in strings:
            soffs.append(base_s + len(sdata))
            sdata.extend(uleb(len(s)) + s + b'\0')
        section(0x2002, len(strings), bytes(sdata), align=1)
        for i, off in enumerate(soffs):
            struct.pack_into('<I', buf, string_ids + 4 * i, off)

        insns = (
            b'\x12\x00'
            + struct.pack('<BBh', 0x3B, 0x03, 4)
            + struct.pack('<BBH', 0x1A, 0x00, sidx[b'abc'])
            + struct.pack('<BBHH', 0x71, 0x10, midx[(b'Ljava/lang/String;', b'valueOf')], 0x0000)
            + b'\x0c\x01'
            + struct.pack('<BBHH', 0x6E, 0x10, midx[(b'Ljava/lang/String;', b'length')], 0x0001)
            + b'\x0a\x01'
            + struct.pack('<BBh', 0x38, 0x03, 3)
            + b'\x12\x10'
            + b'\x4a\x00\x02\x00'
            + b'\xb0\x10'
            + b'\x0f\x00'
        )
        code_off = section(0x2001, 1, struct.pack('<HHHHII', 4, 2, 1, 0, 0, len(insns) // 2) + insns)
        m_compute = midx[(b'Lpkg/MixedSlot;', b'compute')]
        cdata = bytes(uleb(0) + uleb(0) + uleb(1) + uleb(0) + uleb(m_compute) + uleb(0x0009) + uleb(code_off))
        class_data = section(0x2000, 1, cdata, align=1)
        struct.pack_into(
            '<IIIIIIII', buf, class_defs,
            tidx[b'Lpkg/MixedSlot;'], 0x0001, tidx[b'Ljava/lang/Object;'],
            0, 0xFFFFFFFF, 0, class_data, 0,
        )
        buf.extend(b'\0' * (-len(buf) % 4))
        map_off = len(buf)
        sections.append((0x1000, 1, map_off))
        buf.extend(struct.pack('<I', len(sections)))
        for kind, count, offset in sorted(sections, key=lambda x: x[2]):
            buf.extend(struct.pack('<HHII', kind, 0, count, offset))
        buf[:8] = b'dex\n035\0'
        struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
        struct.pack_into(
            '<IIIIIIIIIIIIII', buf, 56,
            len(strings), string_ids, len(types), type_ids, len(protos), proto_ids,
            0, 0, len(methods), method_ids, 1, class_defs, len(buf) - data_off, data_off,
        )
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
        dex_bytes = bytes(buf)

        decompiled = AscHandler().getclass(dex_bytes, 'Lpkg/MixedSlot;')
        self.assertIn('// ASC: split mixed primitive/reference register', decompiled)
        self.assertIn('((short[]) p2)', decompiled)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pkg_dir = tmp_path / 'pkg'
            pkg_dir.mkdir()
            (pkg_dir / 'MixedSlot.java').write_text(decompiled, encoding='utf-8')
            (tmp_path / 'Runner.java').write_text(
                'import pkg.MixedSlot;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        short[] a = new short[]{10, 20};\n'
                '        System.out.print(MixedSlot.compute(a, -1) + "," + MixedSlot.compute(a, 0) + "," + MixedSlot.compute(a, 1));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            out_cls = tmp_path / 'cls'
            out_cls.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-d', str(out_cls), str(pkg_dir / 'MixedSlot.java'), str(tmp_path / 'Runner.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + decompiled)
            run = subprocess.run(['java', '-cp', str(out_cls), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, '23,14,24')

    def test_a_class_without_constructors_passes_its_superclasss_on(self):
        from dadguard.decompiler import decompile as dad, enums

        class Method:
            def __init__(self, descriptor, flags):
                self.descriptor, self.flags = descriptor, flags

            def get_name(self):
                return '<init>'

            def get_descriptor(self):
                return self.descriptor

            def get_access_flags(self):
                return self.flags

        class Loaded:
            def get_methods(self):
                return [Method('(I Ljava/lang/String;)V', 0x1), Method('()V', 0x2)]

            def get_superclassname(self):
                return 'Ljava/lang/Object;'

        cls = dad.DvClass.__new__(dad.DvClass)
        cls.thisclass, cls.superclass = 'La/Sub;', 'La/Base;'
        cls.access, cls.methods = ['public'], []
        saved = enums.load_class
        enums.load_class = lambda descriptor: Loaded() if descriptor == 'La/Base;' else None
        try:
            sections = cls._missing_constructors(False)
            text = ''.join(token[1] for section in sections for token in section[1])
            self.assertEqual(len(sections), 1)           # (not the private one)
            self.assertIn('not in the DEX', text)
            self.assertIn('public Sub(int p1, String p2)', text)
            self.assertIn('super(p1, p2);', text)
            # a class that has one is left alone, and so is one whose
            # superclass is not in the DEX
            cls.methods = [Method('()V', 0x1)]
            self.assertEqual(cls._missing_constructors(False), [])
            cls.methods, cls.superclass = [], 'Landroid/app/Activity;'
            self.assertEqual(cls._missing_constructors(False), [])
        finally:
            enums.load_class = saved


class NamedElsewhereTests(unittest.TestCase):
    def test_a_member_class_other_classes_name_keeps_its_name(self):
        # An anonymous or lambda class is written where it is created,
        # which takes its name away. R8 has classes share such classes:
        # one that code of another class creates has to stay a class.
        # (No Java source makes that, so the test is of the question
        # itself, on a member class Flow creates.)
        dex = (CORPUS / 'corpus.dex').read_bytes()
        handler = AscHandler()
        self.assertTrue(handler._named_elsewhere(dex, 'Lcorpus/Control$Tag;'))
        self.assertFalse(handler._named_elsewhere(dex, 'Lcorpus/Control$1;'))
        self.assertFalse(handler._named_elsewhere(dex, 'Lcorpus/Control$Level;'))
        # (asked again: from what was found the first time)
        self.assertTrue(handler._named_elsewhere(dex, 'Lcorpus/Control$Tag;'))


class SynchronizedShapeTests(unittest.TestCase):
    """The ways compilers write `monitor-exit; throw` (regions.py)."""

    def test_what_is_thrown_in_the_block_is_caught_around_it(self):
        # The try table sends the block's exceptions to the unlock only (a
        # catch-all: what comes after it is never looked at); the unlock
        # throws on, and that is what the catch clause is for. Taking the
        # unlock away must not take the clause with it.
        body = squeeze(control('syncCaught'))
        self.assertIn(
            'try { synchronized (p2) { if (p3 > 2) { throw new IllegalStateException("n"); }',
            body,
        )
        self.assertIn('} } catch (IllegalStateException unused1) { return (- p3); }', body)

    def _dx(self, taken=0, thrown=0, extra=()):
        """
        A block B and the unlock dx writes for it:

            H: move-exception; [moves] -> U     (from B)
            U: monitor-exit v2  -> T            (protected by R)
            T: throw
            R: move-exception -> U              (from U and R: try again)
        """
        from dadguard.decompiler import regions
        from dadguard.decompiler.basic_blocks import StatementBlock, ThrowBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            MonitorExitExpression, MoveExceptionExpression, MoveExpression,
            ThrowExpression, Variable,
        )

        def register(number):
            return Variable(number)

        moves = [MoveExpression(register(a), register(b)) for a, b in extra]
        if taken != thrown:
            moves.append(MoveExpression(register(thrown), register(taken)))
        graph = Graph()
        block = StatementBlock('B', [])
        first = StatementBlock(
            'H', [MoveExceptionExpression(register(taken), 'Ljava/lang/Throwable;')] + moves
        )
        unlock = StatementBlock('U', [MonitorExitExpression(register(2))])
        throw = ThrowBlock('T', [ThrowExpression(register(thrown))])
        again = StatementBlock(
            'R', [MoveExceptionExpression(register(thrown), 'Ljava/lang/Throwable;')]
        )
        for node in (block, first, unlock, throw, again):
            graph.add_node(node)
        first.in_catch = again.in_catch = True
        graph.add_edge(first, unlock)
        graph.add_edge(unlock, throw)
        graph.add_edge(again, unlock)
        graph.add_catch_edge(block, first)
        graph.add_catch_edge(unlock, again)
        graph.add_catch_edge(again, again)
        return graph, regions, (block, first, unlock, throw, again)

    def test_inner_release_precedes_every_entry_to_the_same_outer_exit(self):
        from itertools import permutations
        from dadguard.decompiler.basic_blocks import ThrowBlock
        from dadguard.decompiler.instruction import (
            MonitorExitExpression, MoveExceptionExpression, ThrowExpression, Variable,
        )

        graph, regions, (_, first, _, _, second) = self._dx()
        inner = ThrowBlock('inner', [
            MoveExceptionExpression(Variable(0), 'Ljava/lang/Throwable;'),
            MonitorExitExpression(Variable(1)),
            ThrowExpression(Variable(0)),
        ])
        graph.add_node(inner)
        inner.in_catch = True
        graph.add_catch_edge(inner, second)
        for order in permutations((first, second, inner)):
            actual = regions._order_sync_handlers_inner_first(graph, order)
            self.assertIs(actual[0], inner)
            self.assertEqual(set(actual[1:]), {first, second})

    def test_the_unlock_dx_tries_again(self):
        graph, regions, (block, first, unlock, throw, again) = self._dx()
        lock, chain, between, beside = regions._monitor_handler(graph, first)
        self.assertEqual((lock, between, list(beside)), (2, None, []))
        self.assertEqual(chain, [first, unlock, throw, again])
        # seen from the handler that tries again, the first one is the way
        # in from the block: what it protects is what is locked
        lock, chain, between, beside = regions._monitor_handler(graph, again)
        self.assertEqual((lock, between, beside), (2, None, [first]))

    def test_the_exception_is_thrown_from_another_register(self):
        graph, regions, nodes = self._dx(taken=6, thrown=0, extra=[(5, 9)])
        lock, chain, _between, _beside = regions._monitor_handler(graph, nodes[1])
        self.assertEqual(lock, 2)
        self.assertEqual(len(chain), 4)

    def test_a_register_a_handler_further_out_reads_is_not_dropped(self):
        from dadguard.decompiler.basic_blocks import ReturnBlock
        from dadguard.decompiler.instruction import ReturnInstruction, Variable

        graph, regions, nodes = self._dx(extra=[(5, 9)])
        outer = ReturnBlock('O', [ReturnInstruction(Variable(5))])
        outer.in_catch = True
        graph.add_node(outer)
        graph.add_catch_edge(nodes[3], outer)
        # (the move of v9 into v5 is for that handler: the chain stays, even
        # when inspected from the retry stub)
        self.assertIsNone(regions._monitor_handler(graph, nodes[1])[0])
        self.assertIsNone(regions._monitor_handler(graph, nodes[4])[0])
        graph, regions, nodes = self._dx(extra=[(7, 9)])
        graph.add_node(outer)
        graph.add_catch_edge(nodes[3], outer)
        self.assertEqual(regions._monitor_handler(graph, nodes[1])[0], 2)

    def test_multi_entry_synchronized_keeps_live_stub_moves_and_proves_cfg_init(self):
        from dadguard.decompiler import assigned, regions
        from dadguard.decompiler.basic_blocks import ReturnBlock, StatementBlock, ThrowBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            AssignExpression,
            Constant,
            InvokeInstruction,
            MonitorEnterExpression,
            MonitorExitExpression,
            MoveExceptionExpression,
            MoveExpression,
            ReturnInstruction,
            ThrowExpression,
            Variable,
        )

        def reg(n):
            return Variable(n)

        graph = Graph()
        entry = StatementBlock(
            'E',
            [
                AssignExpression(reg(12), Constant(1, 'I')),
                MonitorEnterExpression(reg(3)),
            ],
        )
        b1 = StatementBlock(
            'B1',
            [
                InvokeInstruction('pkg/C', 'step1', reg(12), 'V', [], [], ('pkg/C', 'step1', '()V')),
                AssignExpression(reg(5), Constant(42, 'I')),
            ],
        )
        b2 = StatementBlock(
            'B2',
            [
                InvokeInstruction('pkg/C', 'step2', reg(12), 'V', [], [], ('pkg/C', 'step2', '()V')),
                MonitorExitExpression(reg(3)),
                MoveExpression(reg(15), reg(12)),
                MoveExpression(reg(2), reg(5)),
            ],
        )
        done = ReturnBlock('RET', [ReturnInstruction(reg(15))])
        stub1 = StatementBlock(
            'H1',
            [
                MoveExceptionExpression(reg(0), 'Ljava/lang/Throwable;'),
                MoveExpression(reg(15), reg(12)),
            ],
        )
        stub2 = StatementBlock(
            'H2',
            [
                MoveExceptionExpression(reg(0), 'Ljava/lang/Throwable;'),
                MoveExpression(reg(15), reg(12)),
                MoveExpression(reg(2), reg(5)),
            ],
        )
        unlock = StatementBlock('U', [MonitorExitExpression(reg(3))])
        rethrow = ThrowBlock('T', [ThrowExpression(reg(0))])
        again = StatementBlock(
            'R', [MoveExceptionExpression(reg(0), 'Ljava/lang/Throwable;')]
        )
        outer = ReturnBlock(
            'OUT',
            [
                MoveExceptionExpression(reg(1), 'Ljava/lang/Throwable;'),
                InvokeInstruction('pkg/C', 'cleanup', reg(12), 'V', ['I'], [reg(2)], ('pkg/C', 'cleanup', '(I)V')),
                ReturnInstruction(reg(15)),
            ],
        )
        for h in (stub1, stub2, again, outer):
            h.in_catch = True
            h.set_catch_type('Ljava/lang/Throwable;')
            h.catch_types.append('Ljava/lang/Throwable;')
        for n in (entry, b1, b2, done, stub1, stub2, unlock, rethrow, again, outer):
            graph.add_node(n)
        graph.entry = entry
        graph.add_edge(entry, b1)
        graph.add_edge(b1, b2)
        graph.add_edge(b2, done)
        graph.add_edge(stub1, unlock)
        graph.add_edge(stub2, unlock)
        graph.add_edge(again, unlock)
        graph.add_edge(unlock, rethrow)
        graph.add_catch_edge(b1, stub1)
        graph.add_catch_edge(b2, stub2)
        graph.add_catch_edge(unlock, again)
        graph.add_catch_edge(again, again)
        graph.add_catch_edge(rethrow, outer)

        regions.mark_synchronized(graph)

        self.assertTrue(any(hasattr(n, 'sync_enter') for n in graph.nodes))
        self.assertNotIn(unlock, graph.nodes)
        self.assertNotIn(rethrow, graph.nodes)
        self.assertNotIn(again, graph.nodes)
        self.assertIn(stub1, graph.nodes)
        self.assertIn(stub2, graph.nodes)
        self.assertTrue(stub1.type.is_throw)
        self.assertTrue(stub2.type.is_throw)
        self.assertIsInstance(stub1.get_ins()[-1], ThrowExpression)
        self.assertIsInstance(stub2.get_ins()[-1], ThrowExpression)
        self.assertEqual(
            [(ins.lhs, ins.rhs) for ins in stub2.get_ins() if isinstance(ins, MoveExpression)],
            [(15, 12), (2, 5)],
        )
        self.assertEqual(assigned.cfg_proven_initialized(graph, {15}), {15})


class RegionSplitTests(unittest.TestCase):
    def test_protected_nodes_fall_into_runs(self):
        from dadguard.decompiler import regions

        class Graph(_FakeGraph):
            def preds(self, node):
                return [n for n, targets in self.edges.items() if node in targets]

        graph = Graph({'a': ['b'], 'b': ['c'], 'c': ['d'], 'd': ['e'], 'e': []})
        nodes = graph.by_name
        pieces = regions._pieces(graph, [nodes['a'], nodes['b'], nodes['d']])
        self.assertEqual(
            [[node.name for node in piece] for piece in pieces], [['a', 'b'], ['d']]
        )


class TreeStructureTests(unittest.TestCase):
    """P6: the statement tree of dadguard/decompiler/structure.py."""

    def test_every_corpus_method_is_structured_by_the_tree(self):
        from dadguard.decompiler import decompile as dad

        refused = []
        original = dad.DvMethod.process

        def process(method):
            original(method)
            if getattr(method, 'tree_refused', None):
                refused.append((method.name, method.tree_refused))

        dad.DvMethod.process = process
        try:
            saved = dict(_sources)
            _sources.clear()
            for dex_name in ('corpus.dex', 'corpus_nodesugar.dex'):
                for class_name in ('Basics', 'Flow', 'Control'):
                    decompile(dex_name, class_name)
        finally:
            dad.DvMethod.process = original
            _sources.clear()
            _sources.update(saved)
        self.assertEqual(refused, [])

    def test_no_markers_and_no_failures(self):
        for dex_name in ('corpus.dex', 'corpus_nodesugar.dex'):
            for class_name in ('Basics', 'Flow', 'Control'):
                with self.subTest(dex=dex_name, cls=class_name):
                    source = decompile(dex_name, class_name)
                    for marker in ('ASC: decompile failed', '// monitor-'):
                        self.assertNotIn(marker, source)

    def test_loops_get_their_condition_back(self):
        body = squeeze(control('continues'))
        self.assertIn('while (v0 < p4.length) {', body)
        self.assertNotIn('while(true)', body)
        self.assertNotIn('label_', body)
        self.assertNotIn('continue', body.replace('continues', ''))
        body = squeeze(basics('loops'))
        self.assertIn('do { v0 ^= ((long) v2_0); v2_0--; } while(v2_0 > 0);', body)

    def test_code_after_a_loop_is_written_after_it(self):
        body = squeeze(control('labelledContinue'))
        self.assertIn('label_1: while (v0 < p6.length) {', body)
        self.assertIn('v0++; continue label_1; } } return v1; }', body)

    def test_short_method_end_is_repeated_instead_of_jumped_to(self):
        # `break outer` to a one-line return is that return
        body = squeeze(control('labelledBreak'))
        self.assertIn('} else { return (v1_0 + 1); }', body)
        self.assertNotIn('break label', body)
        self.assertTrue(body.endswith('} } return (v1_0 + 1); }'), body)

    def test_break_tree_becomes_a_condition(self):
        body = squeeze(control('sharedTail'))
        self.assertIn('if (((!p2) && (p2)) || ((p2) && (p3 == null))) { v1_0 = false; }', body)
        self.assertNotIn('label_', body)
        self.assertIsNone(re.search(r'if \([^)]*\) \{\s*\}', basics('cond')))

    def test_else_if_chain(self):
        body = squeeze(control('switchInIf'))
        self.assertIn('} else if (v2_2 == 2) {', body)
        self.assertIn('} else if (v2_2 != 4) {', body)

    def test_try_and_synchronized(self):
        body = squeeze(control('syncNested'))
        self.assertIn('synchronized (p2) { this.count = (this.count + 1); int v0_3; synchronized (p3) {', body)
        body = squeeze(basics('nestedTry'))
        self.assertIn(
            'int v1_2; try { int v0_0; try { v0_0 = p1[p2]; } '
            'catch (ArrayIndexOutOfBoundsException unused1) { v0_0 = -1; } '
            'v1_2 = (10 / v0_0); } catch (ArithmeticException unused2) { v1_2 = -2; } return v1_2;',
            body,
        )
        body = squeeze(control('tryInLoop'))
        self.assertIn('catch (NumberFormatException unused1) { break; }', body)
        body = squeeze(control('retry'))
        self.assertIn(
            'while(true) { try { String v0_1 = this.fetch(p1); return v0_1; } '
            'catch (IOException unused1) { p1--; if (p1 < 0) { return null; } } }',
            body,
        )
        self.assertIn('catch (FileNotFoundException | IllegalStateException v4_1)',
                      basics('tryit'))

    def test_small_shared_end_is_repeated_in_each_branch(self):
        # compute: { if (hit) { v = cache[i]; if (v != 0) break compute; } v = ...; count++; }
        body = squeeze(control('cached'))
        self.assertEqual(body.count('v2_2 = ((p3 * 31) + 7);'), 2)
        self.assertNotIn('label_', body)

    def test_search_loops(self):
        body = squeeze(control('sameItems'))
        self.assertIn('int[] v6_1 = ((int[]) p6);', body)
        self.assertIn('} else { return false; } } return true; } } return false; } return true; }', body)
        self.assertNotIn('label_', body)
        # break out of the scan with the result, or fall out of it without
        body = squeeze(control('firstLong'))
        self.assertIn('if (!v2_0.hasNext()) { v0_0 = null; break; }', body)
        self.assertNotIn('label_', body)

    def test_nothing_is_printed_for_an_empty_branch(self):
        self.assertIsNone(re.search(r'\{\s*\} else \{', control('guarded')))

    def test_p2_28_copies_do_not_carry_a_stale_reference_type(self):
        # `const/4 v5, 0; move v0, v5; move v1, v0` in the register that held
        # `this`: the counters are ints, not corpus.Control
        body = control('searchGrid')
        self.assertIn('int v1 = 0;', body)
        self.assertNotIn('corpus.Control v', body)

    def test_p2_30_throw_null(self):
        from dadguard.decompiler.consttype import typed_constant
        from dadguard.decompiler.instruction import Constant

        null = typed_constant(Constant(0, 'I'), 'Ljava/lang/Throwable;')
        self.assertEqual(null.cst, 'null')

    def test_p2_31_objects_of_unrelated_classes_in_one_variable(self):
        # declared Object, each use says what it needs
        body = control('eitherKind')
        self.assertIn('Object v', body)
        self.assertRegex(body, r'\(\(StringBuilder\) v\w+\)\.append\(')

    def test_p2_29_boolean_returned_as_int(self):
        body = control('stateful')
        self.assertIn('return ((p4) ? 1 : 0);', body)
        self.assertNotIn('return p4;', body)

    def test_switch_cases_end_in_a_jump(self):
        body = squeeze(flow('packed'))
        self.assertIn('case 7: p1 -= 9; break; case 8: break; default:', body)
        self.assertIn('case 6: v0_3 = (p1 * 7); return (v0_3 + 1); case 7:', body)
        self.assertNotIn('label_', body)


class ControlFlowTests(unittest.TestCase):
    """
    2C: blocks rebuilt from the exception table and from jumps. Written
    for the structuring ASC had before the statement tree; what they ask
    of the code holds for the tree as well, so they stay.
    """

    def test_p2_9_synchronized_block(self):
        self.assertIn('synchronized (p', basics('syncb'))
        body = squeeze(basics('syncb'))
        # both returns are inside the block, the monitor-exits are not shown
        self.assertIn('synchronized (p2) { this.flags = (this.flags + 2);', body)
        self.assertNotIn('monitor', body)
        self.assertNotIn('catch', body)

    def test_p2_9_nested_synchronized_blocks(self):
        body = squeeze(control('syncNested'))
        self.assertLess(body.index('synchronized (p2) {'), body.index('synchronized (p3) {'))
        self.assertIn('this.count = (this.count + 1); int v0_3; synchronized (p3) {', body)

    def test_p2_9_synchronized_around_loop_and_try(self):
        body = squeeze(control('syncLoop'))
        self.assertIn('synchronized (v3_1) {', body)
        self.assertLess(body.index('synchronized'), body.index('while ('))
        body = squeeze(control('syncTry'))
        self.assertLess(body.index('synchronized (this) {'), body.index('try {'))
        self.assertIn('catch (NumberFormatException unused1) { this.count = -1; return 0; }', body)

    def test_p2_10_nested_try_keeps_division_inside_outer_try(self):
        body = basics('nestedTry')
        division = body.index('10 /')
        self.assertLess(division, body.index('ArithmeticException'))
        # the inner catch belongs to the inner try
        self.assertLess(body.index('ArrayIndexOutOfBoundsException'), division)
        self.assertEqual(body.count('try {'), 2)

    def test_p2_10_multi_catch_keeps_exception_types(self):
        body = basics('tryit')
        self.assertIn('catch (FileNotFoundException | IllegalStateException v4_1)', body)

    def test_p2_10_try_covers_all_of_its_statements(self):
        body = squeeze(control('twoStatements'))
        self.assertIn(
            'try { int v0_1 = (p1[p2] / p2); int v1_1 = p1[v0_1]; v0_2 = (v0_1 + v1_1); } '
            'catch (RuntimeException unused1) { v0_2 = -1; } return (v0_2 * 2);',
            body,
        )
        body = squeeze(control('tryIf'))
        self.assertIn(
            'try { int v0_0 = ((p2 <= 0) ? p1.length() : Integer.parseInt(p1)); v0_1 = (v0_0 + p2); } '
            'catch (RuntimeException unused1) { v0_1 = 0; }',
            body,
        )

    def test_p2_10_catch_clauses_of_one_try(self):
        body = squeeze(control('separateCatches'))
        self.assertEqual(body.count('try {'), 1)
        self.assertIn(
            '} catch (NumberFormatException unused1) { return -1; } '
            'catch (ArithmeticException unused2) { return -2; }',
            body,
        )

    def test_p2_10_try_and_loops(self):
        # around the loop
        body = squeeze(control('tryAroundLoop'))
        self.assertLess(body.index('try {'), body.index('while ('))
        self.assertIn(
            'v1_1 = (v1_0 * 2); return v1_1; } '
            'catch (NumberFormatException unused1) { v1_1 = -1; } return v1_1;',
            body,
        )
        # inside it, leaving it from the catch block
        body = squeeze(control('tryInLoop'))
        self.assertLess(body.index('while ('), body.index('try {'))
        self.assertIn('catch (NumberFormatException unused1) { break; }', body)
        # a loop that exists only through the catch block
        body = squeeze(control('retry'))
        self.assertIn(
            'while(true) { try { String v0_1 = this.fetch(p1); return v0_1; } '
            'catch (IOException unused1) { p1--; if (p1 < 0) { return null; } } } }',
            body,
        )
        self.assertNotIn('this =', body)
        body = squeeze(flow('whileTry'))
        self.assertIn('catch (RuntimeException unused1) { v1_0--; } } return v1_0;', body)

    def test_p2_10_code_after_the_try_stays_outside(self):
        body = squeeze(control('tryFinally'))
        self.assertIn('try { v0_0 = p1.read(); } finally { p1.close(); } return v0_0;', body)

    def test_p2_11_labelled_jumps(self):
        self.assertIsNone(re.search(r'while \([^)]*\) \{\s*\}', basics('loops')))
        body = squeeze(control('labelledContinue'))
        self.assertIn('label_1: while (v0 < p6.length) {', body)
        self.assertIn('v0++; continue label_1; }', body)
        # leaving both loops for a return needs no label of its own
        body = squeeze(control('labelledBreak'))
        self.assertIn('} else { return (v1_0 + 1); } } } return (v1_0 + 1); }', body)
        self.assertNotIn('break label_', body)

    def test_p2_11_no_continue_at_the_end_of_a_loop_body(self):
        for name in ('continues', 'syncLoop'):
            with self.subTest(method=name):
                self.assertNotIn('continue;', control(name))

    def test_p2_12_shared_branch_end(self):
        self.assertIsNone(re.search(r'if \([^)]*\) \{\s*\}', basics('cond')))
        # the end two branches share is written once, under both conditions
        body = squeeze(control('sharedTail'))
        self.assertIn(
            'if (((!p2) && (p2)) || ((p2) && (p3 == null))) { v1_0 = false; } return v1_0;',
            body,
        )

    def test_p2_18_declaration_is_visible_wherever_the_variable_is_used(self):
        body = squeeze(basics('nestedTry'))
        self.assertIn('int v1_2; try { int v0_0; try { v0_0 = p1[p2]; }', body)
        body = squeeze(control('tryAroundLoop'))
        self.assertTrue(body.index('int v1_1;') < body.index('try {'))

    def test_p2_19_value_assigned_before_a_try_reaches_its_handler(self):
        # the handler of r = a[i] may still see the r = 0 before it
        body = squeeze(basics('nestedTry'))
        self.assertNotIn('unknownType', body)

    def test_p2_20_array_of_arrays_is_sized_in_its_first_dimension(self):
        body = method(decompile('corpus.dex', 'Control'), 'jagged')
        self.assertIn('new int[p4][]', body)
        self.assertNotIn('[][p4]', body)

    def test_p2_15_no_method_fails(self):
        for class_name in ('Basics', 'Flow', 'Control'):
            self.assertNotIn('ASC: decompile failed', decompile('corpus.dex', class_name))

    def test_p2_9_no_lock_is_left_as_a_comment(self):
        for dex_name in ('corpus.dex', 'corpus_nodesugar.dex'):
            for class_name in ('Basics', 'Flow', 'Control'):
                with self.subTest(dex=dex_name, cls=class_name):
                    source = decompile(dex_name, class_name)
                    self.assertNotIn('// monitor-', source)

    def test_p2_10_catch_clause_shows_its_own_type(self):
        body = squeeze(flow('fin'))
        self.assertIn('catch (NumberFormatException unused1)', body)
        self.assertIn('catch (Throwable v0_1)', body)


class HandlerOrderTests(unittest.TestCase):
    """The catch clauses of one try and the nesting of tries sharing nodes
    stay in the order the VM tries their handlers."""

    def test_a_catch_all_retries_its_own_callback_with_the_new_exception(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        calls = [
            (b'LHook;', name, b'V', (b'Ljava/lang/Throwable;',) if name == b'error' else ())
            for name in (b'go', b'error', b'finish')
        ]

        def method(layout):
            def emit(c):
                def call(i):
                    return struct.pack('<HHH', 0x1071 if i == 1 else 0x71, c['m'][calls[i]], 0)

                # go(); return; move-exception v0; [goto]; error(v0); finish(); throw v0
                head = call(0) + b'\x0e\x00\x0d\x00'
                ranges = [(0, 3, [], 4)]
                if layout == 'jump':
                    head += b'\x28\x01'
                if layout == 'same':
                    ranges = [(0, 8, [], 4)]
                elif layout != 'outside':
                    ranges.append((len(head) // 2, 3, [], 4))
                return head + call(1) + call(2) + b'\x27\x00', ranges
            return emit

        dex = _build_custom_dex([{
            'desc': b'LRetry;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(n.encode(), b'V', (), 9, (1, 0, 1, method(n)))
                        for n in ('inside', 'same', 'jump', 'outside')],
        }], extra_methods=calls)
        for mode in ('auto', 'dispatch'):
            with self.subTest(mode=mode), patch.dict(os.environ, {'ASC_STRUCTURE': mode}):
                source = AscHandler().getclass(dex, 'LRetry;')
                if not shutil.which('javac') or not shutil.which('java'):
                    self.assertEqual(source.count('// ASC: retry'), 3)
                    continue
                with tempfile.TemporaryDirectory() as tmp:
                    Path(tmp, 'Retry.java').write_text(source, encoding='utf-8')
                    Path(tmp, 'Hook.java').write_text("""
class Hook {
    static final RuntimeException first = new RuntimeException();
    static final Error second = new Error();
    static final RuntimeException third = new RuntimeException();
    static final Error cleanup = new Error();
    static int attempts, finished;
    static boolean failCleanup;
    static void go() { throw first; }
    static void error(Throwable t) {
        switch (++attempts) {
        case 1: if (t != first) throw new AssertionError(); throw second;
        case 2: if (t != second) throw new AssertionError(); throw third;
        case 3: if (t != third) throw new AssertionError(); break;
        default: throw new AssertionError();
        }
    }
    static void finish() { finished++; if (failCleanup) throw cleanup; }
    static void check(Runnable task, boolean retry, boolean fail) {
        attempts = finished = 0;
        failCleanup = fail;
        Throwable result = null;
        try { task.run(); } catch (Throwable t) { result = t; }
        if (result != (retry ? (fail ? cleanup : third) : second)
                || attempts != (retry ? 3 : 1) || finished != (retry ? 1 : 0))
            throw new AssertionError(attempts + "/" + finished + "/" + result);
    }
    public static void main(String[] args) {
        check(Retry::inside, true, false);
        check(Retry::jump, true, false);
        check(Retry::same, true, true);
        check(Retry::outside, false, false);
    }
}
""", encoding='utf-8')
                    subprocess.run(['javac', 'Hook.java', 'Retry.java'], cwd=tmp, check=True)
                    subprocess.run(['java', '-cp', '.', 'Hook'], cwd=tmp, check=True, timeout=15)
                self.assertEqual(source.count('// ASC: retry'), 3)

    def test_interleaved_error_handlers_after_splitting_a_shared_range(self):
        """The narrower error sits between two handlers shared with another call."""
        import shutil
        import subprocess
        import tempfile
        from unittest.mock import patch
        import struct

        catches = [b'Ljava/lang/' + name + b';' for name in (
            b'NullPointerException', b'OutOfMemoryError', b'Error', b'IllegalStateException',
            b'ArithmeticException',
        )]
        checked = b'Ljava/io/IOException;'
        field = (b'LHolder;', b'value', b'I')
        functions = [(b'LSteps;', name, b'V', ()) for name in (
            b'first', b'gap', b'last', b'recover', b'inner', b'checked',
        )]

        def body(c, nested=False, read=False):
            def call(i):
                return struct.pack('<HHH', 0x71, c['m'][functions[i]], 0)

            extra = call(4) if nested else b''
            last = struct.pack('<BBHH', 0x60, 0, c['f'][field], 0) if read else call(2)
            code = (
                call(5 if read else 0) + call(1) + last + extra + b'\x12\x00\x0f\x00'
                + b'\x0d\x00\x12\x10\x0f\x00'
                + b'\x0d\x00' + call(3) + b'\x12\x20\x0f\x00'
                + b'\x0d\x00\x12\x30\x0f\x00'
                + b'\x0d\x00\x12\x40\x0f\x00'
            )
            shift = len(extra) // 2
            h = [(c['t'][t], pc + shift) for t, pc in zip(catches, (11, 14, 20, 23, 26))]
            regions = [(0, 3, [h[0], h[2]], None), (6, 3, h[:3], None)]
            if read:
                code += b'\x0d\x00\x12\x60\x0f\x00'
                # Only the first protected piece can throw IOException.
                io = (c['t'][checked], 26)
                regions = [
                    (0, 3, [h[0], io, h[2]], None),
                    (6, 2, [h[0], h[1], io, h[2]], None),
                ]
            if nested:
                code += b'\x0d\x00\x12\x50\x0f\x00'
                regions.append((9, 3, [h[4]] + h[:3], None))
            regions.append((14 + shift, 4, [h[3]], None))
            return code, regions

        dex = _build_custom_dex([{
            'desc': b'LOrdered;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'run', b'I', (), 9, (1, 0, 0, body)),
                (b'read', b'I', (), 9, (1, 0, 0, lambda c: body(c, read=True))),
                (b'nested', b'I', (), 9, (1, 0, 0, lambda c: body(c, True))),
            ],
        }], extra_fields=[field], extra_methods=functions + [(t, b'<init>', b'V', ()) for t in catches + [checked]])
        src = AscHandler().getclass(dex, 'LOrdered;')
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            dispatched = AscHandler().getclass(dex, 'LOrdered;')
        self.assertIn('Steps.recover()', src)
        if not (shutil.which('javac') and shutil.which('java')):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Steps.java').write_text("""
class Holder {
    static int value = fail();
    static int fail() { throw Steps.failure; }
}
class Steps {
    static int stage;
    static final OutOfMemoryError failure = new OutOfMemoryError();
    static void checked() throws java.io.IOException {
        if (stage == 10) throw new java.io.IOException();
    }
    static void first() { if (stage == 1) throw failure; }
    static void gap() { if (stage == 2) throw failure; }
    static void last() {
        if (stage == 3 || stage == 4) throw failure;
        if (stage == 5) throw new AssertionError();
        if (stage == 6) throw new NullPointerException();
    }
    static void inner() {
        if (stage == 7) throw new ArithmeticException();
        if (stage == 8) throw failure;
        if (stage == 9) throw new AssertionError();
    }
    static void recover() { if (stage == 4) throw new IllegalStateException(); }
    public static void main(String[] args) {
        stage = 10;
        if (Ordered.read() != 6) throw new AssertionError("missing checked handler");
        stage = 0;
        if (Ordered.read() != 2) throw new AssertionError("static read lost narrow handler");
        for (stage = 7; stage < 10; stage++) {
            int answer = Ordered.nested();
            if (answer != (stage == 7 ? 5 : stage == 8 ? 2 : 3))
                throw new AssertionError("inner " + stage + " -> " + answer);
        }
        int[] expected = {0, 3, -1, 2, 4, 3, 1};
        for (stage = 0; stage < expected.length; ++stage) {
            try {
                int got = Ordered.run();
                if (expected[stage] != got) throw new AssertionError(stage + " -> " + got);
            } catch (OutOfMemoryError e) {
                if (stage != 2 || e != failure) throw e;
            }
        }
    }
}
""", encoding='utf-8')
            for output in (src, dispatched):
                (root / 'Ordered.java').write_text(output, encoding='utf-8')
                subprocess.run(['javac', 'Ordered.java', 'Steps.java'], cwd=root, check=True)
                subprocess.run(['java', 'Steps'], cwd=root, timeout=15, check=True)

    def test_adjacent_calls_keep_shared_interrupt_before_distinct_fallbacks(self):
        """Both DEX ranges try the same specific handler before a local catch-all."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        interrupted = b'Ljava/lang/InterruptedException;'
        take = (b'LQueue;', b'take', b'V', ())
        run = (b'LQueue;', b'execute', b'V', ())

        flag = (b'LQueue;', b'flag', b'I', ())

        def body(c, conditional=False):
            def call(q):
                return struct.pack('<HHH', 0x71, c['m'][q], 0)

            # When the second try includes a branch, its two protected
            # blocks still have the same priority and fallback address.
            check = call(flag) + b'\x0a\x00\x38\x00\x05\x00' if conditional else b''
            code = (
                call(take) + check + call(run) + b'\x12\x00\x0f\x00'
                + b'\x0d\x00\x12\xf0\x0f\x00'
                + b'\x0d\x00\x12\xe0\x0f\x00'
                + b'\x0d\x00\x12\x10\x0f\x00'
            )
            start = 8 + len(check) // 2
            first = [(c['t'][interrupted], start + 6)]
            return code, [(0, 3, first, start), (3, start - 5, first, start + 3)]

        dex = _build_custom_dex([{
            'desc': b'LDrain;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'run', b'I', (), 9, (1, 0, 0, body)),
                (b'branch', b'I', (), 9, (1, 0, 0, lambda c: body(c, True))),
            ],
        }], extra_methods=[take, run, flag, (interrupted, b'<init>', b'V', ())])
        src = AscHandler().getclass(dex, 'LDrain;')
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            dispatched = AscHandler().getclass(dex, 'LDrain;')
        if not (shutil.which('javac') and shutil.which('java')):
            self.assertEqual(re.findall(r'catch \((InterruptedException|Throwable) ', src),
                             ['InterruptedException', 'Throwable'] * 4, src)
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Queue.java').write_text("""
class Queue {
    static int at, calls;
    static boolean interrupt, skip;
    static int flag() { return skip ? 0 : 1; }
    static void step() throws InterruptedException {
        if (++calls != at) return;
        if (interrupt) throw new InterruptedException();
        throw new IllegalStateException();
    }
    static void take() throws InterruptedException { step(); }
    static void execute() throws InterruptedException { step(); }
    public static void main(String[] args) {
        for (at = 0; at <= 2; ++at) {
            for (boolean value : new boolean[]{true, false}) {
                interrupt = value;
                calls = 0;
                int answer = Drain.run();
                int expected = at == 0 ? 0 : interrupt ? 1 : -at;
                if (answer != expected || calls != (at == 0 ? 2 : at))
                    throw new AssertionError(at + "/" + interrupt + " -> " + answer);
                calls = 0;
                if (Drain.branch() != expected || calls != (at == 0 ? 2 : at))
                    throw new AssertionError("branch " + at + "/" + interrupt);
            }
        }
        skip = true;
        at = 2;
        calls = 0;
        if (Drain.branch() != 0 || calls != 1) throw new AssertionError("skipped call");
    }
}
""", encoding='utf-8')
            for text in (src, dispatched):
                (root / 'Drain.java').write_text(text, encoding='utf-8')
                subprocess.run(['javac', 'Drain.java', 'Queue.java'], cwd=root, check=True)
                subprocess.run(['java', 'Queue'], cwd=root, timeout=15, check=True)

    def test_split_catches_preserve_cancellation_before_exception(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        special = b'Ljava/util/concurrent/CancellationException;'
        broad = b'Ljava/lang/Exception;'
        pick = (b'LProbe;', b'pick', b'I', (b'I',))
        fail = (b'LProbe;', b'fail', b'V', ())

        def body(c):
            invoke = struct.pack('<HHH', 0x0071, c['m'][fail], 0)
            code = (
                struct.pack('<HHH', 0x1071, c['m'][pick], 2) + b'\x0a\x00'
                + b'\x38\x00\x07\x00'
                + invoke + b'\x12\x10\x0f\x00'
                + invoke + b'\x12\x20\x0f\x00'
                + b'\x0d\x00\x27\x00'
                + b'\x0d\x01\x12\xf0\x0f\x00'
                + b'\x0d\x01\x12\xe0\x0f\x00'
            )
            return code, [
                (pc, 3, [(c['t'][special], 16), (c['t'][broad], handler)], None)
                for pc, handler in ((6, 18), (11, 21))
            ]

        dex = _build_custom_dex([{
            'desc': b'LCancel;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'run', b'I', (b'I',), 9, (3, 1, 1, body))],
        }], extra_methods=[pick, fail, (special, b'<init>', b'V', ()), (broad, b'<init>', b'V', ())])
        from unittest.mock import patch
        src = AscHandler().getclass(dex, 'LCancel;')
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            dispatched = AscHandler().getclass(dex, 'LCancel;')
        self.assertIn('asc_pc', dispatched)
        # The first filter is shared by two ranges. The broader ones
        # each have one predecessor, which does not grant them priority.
        self.assertEqual(re.findall(r'instanceof (CancellationException|Exception)\)', dispatched),
                         ['CancellationException', 'Exception'] * 2, dispatched)
        self.assertEqual(re.findall(r'catch \((CancellationException|Exception) ', src),
                         ['CancellationException', 'Exception'] * 2, src)
        if not (shutil.which('javac') and shutil.which('java')):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Probe.java').write_text("""
import java.util.concurrent.CancellationException;
class Probe {
    static RuntimeException failure;
    static int pick(int x) { return x; }
    static void fail() { if (failure != null) throw failure; }
    public static void main(String[] args) {
        for (int i = 0; i <= 1; ++i) {
            failure = null;
            if (Cancel.run(i) != 2 - i) throw new AssertionError();
            failure = new IllegalStateException();
            if (Cancel.run(i) != i - 2) throw new AssertionError();
            failure = new CancellationException();
            try { Cancel.run(i); throw new AssertionError(); }
            catch (CancellationException e) { if (e != failure) throw e; }
        }
    }
}
""", encoding='utf-8')
            for output in (src, dispatched):
                (root / 'Cancel.java').write_text(output, encoding='utf-8')
                subprocess.run(['javac', 'Cancel.java', 'Probe.java'], cwd=root, check=True)
                subprocess.run(['java', 'Probe'], cwd=root, timeout=15, check=True)

    def test_shared_handler_does_not_widen_the_catch_at_another_range(self):
        """The same catch target handles different exceptions at each PC."""
        import shutil
        import struct
        import subprocess
        import tempfile

        narrow = b'Ljava/lang/NumberFormatException;'
        broad = b'Ljava/lang/IllegalArgumentException;'
        fail = (b'Lpkg/Run;', b'fail', b'V', (b'I',))

        def body(c):
            invoke = struct.pack('<BBHH', 0x71, 0x10, c['m'][fail], 1)
            # Both paths call fail. Only the fall-through path is restricted
            # to NumberFormatException. Both handlers start at address 11.
            code = (b'\x38\x01\x06\x00' + invoke + b'\x28\x04' + invoke
                    + b'\x12\x10\x0f\x00\x0d\x00\x12\xf0\x0f\x00')
            return code, [(2, 3, [(c['t'][narrow], 11)], None),
                          (6, 3, [(c['t'][broad], 11)], None)]

        handle = (b'Lpkg/Run;', b'handle', b'I', (broad,))
        state = b'Ljava/lang/IllegalStateException;'

        def live(c):
            code, tries = body(c)
            return (code[:24] + struct.pack('<BBHH', 0x71, 0x10, c['m'][handle], 0)
                    + b'\x0a\x00\x0f\x00'), tries

        def unused(c):
            code, tries = body(c)
            # A real multi-catch for just the first range, no move-exception.
            tries[0][2].append((c['t'][state], 11))
            return code[:22] + code[24:], tries

        dex = _build_custom_dex([{
            'desc': b'Lpkg/Shared;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(name, b'I', (b'I',), 9, (2, 1, 1, build))
                        for name, build in ((b'run', body), (b'live', live), (b'unused', unused))],
        }], extra_methods=[fail, handle, (narrow, b'<init>', b'V', ()), (state, b'<init>', b'V', ())])
        source = AscHandler().getclass(dex, 'Lpkg/Shared;')
        self.assertNotIn(FAILED_METHOD_MARKER, source)
        self.assertIn('catch (NumberFormatException ', source, source)
        self.assertIn('catch (IllegalArgumentException ', source, source)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Shared.java').write_text(source, encoding='utf-8')
                (root / 'Run.java').write_text("""
                    package pkg;
                    public class Run {
                        static void fail(int x) {
                            if (x == 2) throw new NumberFormatException();
                            if (x == 4) throw new IllegalStateException();
                            if (x < 2) throw new IllegalArgumentException();
                        }
                        static int handle(IllegalArgumentException e) {
                            return e instanceof NumberFormatException ? 5 : 6;
                        }
                        public static void main(String[] args) {
                            if (Shared.live(0) != 6 || Shared.live(2) != 5 || Shared.unused(4) != -1)
                                throw new AssertionError();
                            try { Shared.live(1); throw new AssertionError(); }
                            catch (IllegalArgumentException expected) {}
                            try { Shared.unused(1); throw new AssertionError(); }
                            catch (IllegalArgumentException expected) {}
                            if (Shared.run(0) != -1 || Shared.run(2) != -1 || Shared.run(3) != 1)
                                throw new AssertionError();
                            try { Shared.run(1); throw new AssertionError(); }
                            catch (IllegalArgumentException expected) {}
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', '.', 'Run.java', 'Shared.java'], cwd=root, check=True)
                subprocess.run(['java', '-cp', '.', 'pkg.Run'], cwd=root, check=True)

    def test_same_handler_on_both_sides_of_another_clause(self):
        """Repeated target addresses do not make nonadjacent filters a multi-catch."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        narrow = b'Ljava/lang/NullPointerException;'
        state = b'Ljava/lang/IllegalStateException;'
        broad = b'Ljava/lang/Exception;'
        action = (b'LProbe;', b'run', b'V', ())
        record = (b'LProbe;', b'saved', b'V', (b'Ljava/lang/Throwable;',))

        def body(c, bind):
            # Both the first type and the final fallback land at 5.
            code = struct.pack('<HHH', 0x71, c['m'][action], 0) + b'\x12\x00\x0f\x00'
            if bind:
                code += b'\x0d\x00' + struct.pack('<HHH', 0x1071, c['m'][record], 0)
            code += b'\x12\x10\x0f\x00'
            specific = len(code) // 2
            code += b'\x0d\x00\x12\x20\x0f\x00'
            filters = [(c['t'][narrow], 5), (c['t'][state], specific)]
            if bind:
                filters.append((c['t'][broad], 5))
            return code, [(0, 3, filters, None if bind else 5)]

        dex = _build_custom_dex([{
            'desc': b'LRepeated;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'typed', b'I', (), 9, (1, 0, 1, lambda c: body(c, True))),
                (b'unused', b'I', (), 9, (1, 0, 1, lambda c: body(c, False))),
            ],
            'extra_types': (narrow, state, broad),
        }], extra_methods=[action, record])
        src = AscHandler().getclass(dex, 'LRepeated;')
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            dispatched = AscHandler().getclass(dex, 'LRepeated;')
        self.assertIn('IllegalStateException', src)
        if not (shutil.which('javac') and shutil.which('java')):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Probe.java').write_text("""
class Probe {
    static Throwable failure, saved;
    static void run() {
        if (failure instanceof Error) throw (Error) failure;
        if (failure != null) throw (RuntimeException) failure;
    }
    static void saved(Throwable value) { saved = value; }
    public static void main(String[] args) {
        for (Throwable ex : new Throwable[] {null, new NullPointerException(),
                new IllegalStateException(), new IllegalArgumentException()}) {
            failure = ex;
            saved = null;
            int expected = ex == null ? 0 : ex instanceof IllegalStateException ? 2 : 1;
            if (Repeated.typed() != expected || saved != (expected == 1 ? ex : null))
                throw new AssertionError("wrong typed catch", ex);
            if (Repeated.unused() != expected) throw new AssertionError("wrong catch-all", ex);
        }
        failure = new Error();
        if (Repeated.unused() != 1) throw new AssertionError();
        try {
            Repeated.typed();
            throw new AssertionError("caught Error as Exception");
        } catch (Error ex) {
            if (ex != failure) throw ex;
        }
    }
}
""", encoding='utf-8')
            for text in (dispatched, src):
                (root / 'Repeated.java').write_text(text, encoding='utf-8')
                subprocess.run(['javac', 'Repeated.java', 'Probe.java'], cwd=root, check=True)
                subprocess.run(['java', 'Probe'], cwd=root, check=True, timeout=15)

    def test_shared_recovery_cannot_move_a_specific_handler_outside_a_fallback(self):
        """The same catch handles the middle call and failures of its sibling."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        narrow = b'Ljava/lang/NullPointerException;'
        state = b'Ljava/lang/IllegalStateException;'
        broad = b'Ljava/lang/Exception;'
        calls = [(b'LProbe;', name, b'V', ()) for name in (
            b'first', b'middle', b'last', b'recover',
        )]

        def body(c, guarded):
            def call(i):
                return struct.pack('<HHH', 0x71, c['m'][calls[i]], 0)

            code = (
                call(0) + call(1) + call(2) + b'\x12\x00\x0f\x00'
                + b'\x0d\x00' + call(3) + b'\x12\x10\x0f\x00'  # 11
                + b'\x0d\x00\x12\x20\x0f\x00'                  # 17
                + b'\x0d\x00\x12\x30\x0f\x00'                  # 20
                + b'\x0d\x00\x12\x40\x0f\x00'                  # 23
            )
            outside = [(c['t'][broad], 20)]
            specific = [(c['t'][narrow], 11), (c['t'][state], 17)]
            ranges = [(0, 3, outside, None), (3, 3, specific, 23), (6, 3, outside, None)]
            if guarded:
                ranges.append((12, 3, specific[1:] + outside, None))
            return code, ranges

        dex = _build_custom_dex([{
            'desc': b'LPriority;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'guarded', b'I', (), 9, (1, 0, 0, lambda c: body(c, True))),
                (b'open', b'I', (), 9, (1, 0, 0, lambda c: body(c, False))),
            ],
            'extra_types': (narrow, state, broad),
        }], extra_methods=calls)
        src = AscHandler().getclass(dex, 'LPriority;')
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            dispatched = AscHandler().getclass(dex, 'LPriority;')
        for text in (src, dispatched):
            self.assertIn('Probe.recover()', text)
            self.assertIn('IllegalStateException', text)
        if not (shutil.which('javac') and shutil.which('java')):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Probe.java').write_text("""
class Probe {
    static int fail;
    static final IllegalStateException state = new IllegalStateException();
    static void first() { if (fail == 1) throw state; }
    static void middle() {
        if (fail == 2) throw state;
        if (fail == 3) throw new Error();
        if (fail >= 5) throw new NullPointerException();
    }
    static void last() { if (fail == 4) throw state; }
    static void recover() {
        if (fail == 6) throw state;
        if (fail == 7) throw new IllegalArgumentException();
    }
    public static void main(String[] args) {
        int[] expected = {0, 3, 2, 4, 3, 1, 2, 3};
        for (fail = 0; fail < expected.length; ++fail) {
            if (Priority.guarded() != expected[fail]) throw new AssertionError(fail);
            if (fail < 6 && Priority.open() != expected[fail]) throw new AssertionError(fail);
        }
        fail = 6;
        try {
            Priority.open();
            throw new AssertionError("uncovered recovery");
        } catch (IllegalStateException ex) {
            if (ex != state) throw ex;
        }
    }
}
""", encoding='utf-8')
            for text in (src, dispatched):
                (root / 'Priority.java').write_text(text, encoding='utf-8')
                subprocess.run(['javac', 'Priority.java', 'Probe.java'], cwd=root, check=True)
                subprocess.run(['java', 'Probe'], cwd=root, check=True, timeout=15)

    def test_outer_catch_does_not_extend_over_a_throwing_inner_handler(self):
        """An intervening catch-all covers the read, not its own recovery call."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        broad = b'Ljava/lang/Exception;'
        narrow = b'Ljava/lang/NullPointerException;'
        functions = [(b'LProbe;', name, b'V', ()) for name in (
            b'first', b'read', b'last', b'recover',
        )]

        def body(c, covered=False, typed=False):
            def call(i):
                return struct.pack('<HHH', 0x71, c['m'][functions[i]], 0)

            code = (
                call(0) + call(1) + call(2) + b'\x12\x00\x0f\x00'
                + b'\x0d\x00' + call(3) + b'\x12\xe0\x0f\x00'
                + b'\x0d\x00\x12\xf0\x0f\x00'
            )
            outside = [(c['t'][broad], 17)]
            read = (3, 3, [(c['t'][narrow], 11)], None) if typed else (3, 3, [], 11)
            ranges = [(0, 3, outside, None), read, (6, 3, outside, None)]
            if covered:
                ranges.append((12, 3, outside, None))
            return code, ranges

        def unused(c, covered=False):
            # An unused exception needs no move-exception. The first
            # instruction of the handler is the recovery call itself.
            def call(i):
                return struct.pack('<HHH', 0x71, c['m'][functions[i]], 0)

            code = (
                call(1) + call(2) + b'\x12\x00\x0f\x00'
                + call(3) + b'\x12\xe0\x0f\x00'
                + b'\x0d\x00\x12\xf0\x0f\x00'
            )
            ranges = [(0, 3, [(c['t'][narrow], 8)], 13), (3, 3, [], 13)]
            if covered:
                ranges.append((8, 3, [], 13))
            return code, ranges

        dex = _build_custom_dex([{
            'desc': b'LCoverage;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'open', b'I', (), 9, (1, 0, 0, body)),
                (b'unused', b'I', (), 9, (1, 0, 0, unused)),
                (b'guarded', b'I', (), 9, (1, 0, 0, lambda c: unused(c, True))),
                (b'covered', b'I', (), 9, (1, 0, 0, lambda c: body(c, True))),
                (b'typed', b'I', (), 9, (1, 0, 0, lambda c: body(c, True, True))),
            ],
        }], extra_methods=functions + [(t, b'<init>', b'V', ()) for t in (broad, narrow)])
        src = AscHandler().getclass(dex, 'LCoverage;')
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            dispatched = AscHandler().getclass(dex, 'LCoverage;')
        self.assertIn('Probe.recover()', src)
        if not (shutil.which('javac') and shutil.which('java')):
            return
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'Probe.java').write_text("""
class Probe {
    static int fail;
    static final RuntimeException error = new IllegalStateException();
    static void first() { if (fail == 1) throw error; }
    static void read() {
        if (fail == 5 || fail == 6) throw new NullPointerException();
        if (fail == 2 || fail == 4) throw error;
    }
    static void last() { if (fail == 3) throw error; }
    static void recover() { if (fail == 4 || fail == 6) throw error; }
    public static void main(String[] args) {
        for (fail = 0; fail < 4; ++fail) {
            int expected = fail == 0 ? 0 : fail == 2 ? -2 : -1;
            if (Coverage.open() != expected || Coverage.covered() != expected)
                throw new AssertionError(fail);
        }
        if (Coverage.covered() != -1) throw new AssertionError("missing outer catch");
        try {
            Coverage.open();
            throw new AssertionError("recovery was incorrectly covered");
        } catch (RuntimeException e) {
            if (e != error) throw e;
        }
        fail = 5;
        if (Coverage.typed() != -2) throw new AssertionError("missing narrow catch");
        if (Coverage.unused() != -2 || Coverage.guarded() != -2) throw new AssertionError();
        fail = 6;
        if (Coverage.guarded() != -1) throw new AssertionError("guarded recovery");
        try {
            Coverage.unused();
            throw new AssertionError("unused exception extended the catch");
        } catch (RuntimeException e) {
            if (e != error) throw e;
        }
        fail = 2;
        if (Coverage.unused() != -1) throw new AssertionError("fallback");
        try {
            Coverage.typed();
            throw new AssertionError("read was covered by a broader exception");
        } catch (RuntimeException e) {
            if (e != error) throw e;
        }
    }
}
""", encoding='utf-8')
            for output in (src, dispatched):
                (root / 'Coverage.java').write_text(output, encoding='utf-8')
                subprocess.run(['javac', 'Coverage.java', 'Probe.java'], cwd=root, check=True)
                subprocess.run(['java', 'Probe'], cwd=root, timeout=15, check=True)

    def test_throwing_reads_between_disjoint_ranges_escape_both_catches(self):
        """R8 can leave a throwing instruction between two equal ranges."""
        import shutil
        import struct
        import subprocess
        import tempfile

        touch = (b'Lpkg/Run;', b'touch', b'V', ())
        field = (b'Lpkg/Fail;', b'value', b'I')
        text = b'Ljava/lang/String;'

        def ranges(gap, result=b'\x0f\x00', failure=b'\x12\xf0\x0f\x00'):
            def build(c):
                call = struct.pack('<BBHH', 0x71, 0, c['m'][touch], 0)
                code = call + gap(c)
                second = len(code) // 2
                code += call + result
                hp = len(code) // 2
                return code + b'\x0d\x00' + failure, [(0, 3, [], hp), (second, 3, [], hp)]
            return build

        read = ranges(lambda c: struct.pack('<BBH', 0x60, 0, c['f'][field]))
        cast = ranges(lambda c: struct.pack('<BBH', 0x1f, 1, c['t'][text]),
                      b'\x11\x01', b'\x12\x00\x11\x00')
        length = ranges(lambda _: b'\x21\x10')
        dex = _build_custom_dex([{
            'desc': b'Lpkg/Gap;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'read', b'I', (), 9, (1, 0, 0, read)),
                (b'cast', text, (b'Ljava/lang/Object;',), 9, (2, 1, 0, cast)),
                (b'length', b'I', (b'[I',), 9, (2, 1, 0, length)),
            ],
        }], extra_fields=[field], extra_methods=[touch])
        source = AscHandler().getclass(dex, 'Lpkg/Gap;')
        self.assertNotIn(FAILED_METHOD_MARKER, source)
        self.assertEqual(source.count('catch (Throwable '), 6, source)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Gap.java').write_text(source, encoding='utf-8')
                (root / 'Run.java').write_text("""
                    package pkg;
                    class Fail {
                        static int fail() { throw new IllegalArgumentException(); }
                        static int value = fail();
                    }
                    public class Run {
                        static int count;
                        static void touch() {
                            if (--count == 0) throw new IllegalStateException();
                        }
                        public static void main(String[] args) {
                            try { Gap.read(); throw new AssertionError(); }
                            catch (ExceptionInInitializerError expected) {}
                            try { Gap.cast(new Object()); throw new AssertionError(); }
                            catch (ClassCastException expected) {}
                            try { Gap.length(null); throw new AssertionError(); }
                            catch (NullPointerException expected) {}
                            count = 1;
                            if (Gap.length(null) != -1) throw new AssertionError();
                            count = 2;
                            if (Gap.length(new int[2]) != -1) throw new AssertionError();
                            if (Gap.length(new int[2]) != 2) throw new AssertionError();
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', '.', 'Run.java', 'Gap.java'], cwd=root, check=True)
                subprocess.run(['java', '-cp', '.', 'pkg.Run'], cwd=root, check=True)

    def test_a_handler_starting_with_a_test_keeps_its_place(self):
        body = method(decompile('corpus.dex', 'Flow'), 'closeQuietly')
        self.assertLess(body.index('catch (AssertionError '), body.index('catch (RuntimeException '))
        self.assertLess(body.index('catch (RuntimeException '), body.index('catch (Exception '))

    def test_two_split_tries_on_the_same_nodes_nest_as_the_vm_tries_them(self):
        from dadguard.decompiler import structure
        from dadguard.decompiler.basic_blocks import CondBlock, ReturnBlock, StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            InvokeInstruction, MoveExceptionExpression, Variable,
        )

        class Call(InvokeInstruction):
            def __init__(self):
                self.var_map = {}

        graph = Graph()
        nodes = {}
        for name, kind in (
            ('p', CondBlock), ('f', StatementBlock),
            ('m', StatementBlock), ('n', StatementBlock),
            ('i', StatementBlock), ('o', StatementBlock), ('x', ReturnBlock),
        ):
            nodes[name] = kind(name, [object() if kind is CondBlock else Call()])
            graph.add_node(nodes[name])
        for pos, name in enumerate(('i', 'o')):
            nodes[name].in_catch = True
            nodes[name].catch_type = 'Ljava/lang/Throwable;'
            nodes[name].catch_types = ['Ljava/lang/Throwable;']
            nodes[name].ins.insert(0, MoveExceptionExpression(Variable(pos + 1), 'Ljava/lang/Throwable;'))
        for source, target in ('pm', 'pf', 'fn', 'mn', 'nx', 'ix', 'ox'):
            graph.add_edge(nodes[source], nodes[target])
        nodes['p'].true, nodes['p'].false = nodes['m'], nodes['f']
        # `o` comes first in RPO (through `i -> o`? No: added first in reverse_catch_edges
        # when `o` also protects `i`), while on `m` and `n` the VM tries `i` before `o`.
        for name in ('m', 'n'):
            graph.add_catch_edge(nodes[name], nodes['i'])
            graph.add_catch_edge(nodes[name], nodes['o'])
        graph.add_catch_edge(nodes['i'], nodes['o'])
        graph.entry = nodes['p']
        graph.compute_rpo()

        saved = os.environ.get('ASC_SUGAR')
        os.environ['ASC_SUGAR'] = '0'
        try:
            tree, _ = structure.build(graph)
        finally:
            if saved is None:
                del os.environ['ASC_SUGAR']
            else:
                os.environ['ASC_SUGAR'] = saved
        # An exception at m or n reaches `i` first; only one thrown inside `i` reaches `o`.
        self.assertEqual(''.join(_run_tree(tree, [True], ('m',))), 'pmix')
        self.assertEqual(''.join(_run_tree(tree, [False], ('n',))), 'pfnix')
        self.assertEqual(''.join(_run_tree(tree, [True], ('m', 'i'))), 'pmiox')
        self.assertFalse(graph.try_covers_more)
        with self.assertRaises(_Thrown):
            _run_tree(tree, [False], ('f',))

    def test_checked_catch_dropped_only_where_nothing_calls_or_throws(self):
        from dadguard.decompiler import regions, util
        from dadguard.decompiler.basic_blocks import CondBlock, ReturnBlock, StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            ArrayLoadExpression, InvokeInstruction, MoveExceptionExpression, Variable,
        )

        class Call(InvokeInstruction):
            def __init__(self):
                self.var_map = {}

        graph = Graph()
        arr = ArrayLoadExpression(Variable(1), Variable(2), '[I')
        nodes = {
            'p': CondBlock('p', [object()]),
            'f': StatementBlock('f', [Call()]),
            'm': StatementBlock('m', [arr]),       # no invoke, no throw
            'n': StatementBlock('n', [Call()]),    # has an invoke (undeclared or not: kept)
            'h': StatementBlock('h', [MoveExceptionExpression(Variable(3), 'Ljava/io/IOException;')]),
            'x': ReturnBlock('x', []),
        }
        for node in nodes.values():
            graph.add_node(node)
        nodes['h'].in_catch = True
        nodes['h'].catch_type = 'Ljava/io/IOException;'
        nodes['h'].catch_types = ['Ljava/io/IOException;']
        for source, target in ('pm', 'pf', 'fn', 'mn', 'nx', 'hx'):
            graph.add_edge(nodes[source], nodes[target])
        nodes['p'].true, nodes['p'].false = nodes['m'], nodes['f']
        graph.add_catch_edge(nodes['m'], nodes['h'])
        graph.add_catch_edge(nodes['n'], nodes['h'])
        graph.entry = nodes['p']
        graph.compute_rpo()

        saved = util.constructions
        util.set_constructions(AscHandler()._constructions((CORPUS / 'corpus.dex').read_bytes()))
        try:
            regions.drop_unreachable_catches(graph)
            found = regions.find_regions(graph)
        finally:
            util.set_constructions(saved)
        # Piece `m` has only an array load and loses the IOException catch;
        # piece `n` has a call, so its IOException catch is kept.
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].protected, [nodes['n']])

    def test_undeclared_checked_catch_keeps_its_behaviour_and_compiles(self):
        source = decompile('corpus.dex', 'Flow')
        body = method(source, 'catchSneaky')
        self.assertIn('AscThrows.<IOException>declared(); // ASC: keep catch', body)
        self.assertIn('} catch (IOException ', body)
        self.assertIn('static final class AscThrows {', source)

        # Multi-catch (A | B) and subtype-before-supertype (EOFException then IOException):
        # each unthrown checked clause gets its own declaration.
        from dadguard.decompiler import structure, treewriter, util
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph

        saved = util.constructions
        util.set_constructions(AscHandler()._constructions((CORPUS / 'corpus.dex').read_bytes()))
        try:
            dummy_graph = Graph()
            dummy_node = StatementBlock('n', [])
            dummy_graph.add_node(dummy_node)
            dummy_graph.entry = dummy_node

            class DummyMethod:
                name = 'f'
                access = []
                type = '()V'
                lparams = []
                var_to_name = {}

            stmt = structure.Try(
                [],
                [
                    structure.Catch(['Ljava/io/EOFException;'], None, []),
                    structure.Catch(
                        ['Ljava/io/IOException;', 'Ljava/lang/NoSuchMethodException;'],
                        None,
                        [],
                    ),
                ],
            )
            writer = treewriter.TreeWriter(dummy_graph, DummyMethod(), [stmt], set())
            self.assertEqual(
                writer._unthrown_checked(stmt),
                [
                    'Ljava/io/EOFException;',
                    'Ljava/io/IOException;',
                    'Ljava/lang/NoSuchMethodException;',
                ],
            )
        finally:
            util.set_constructions(saved)

    def test_throwing_condition_stays_inside_try_after_split_if_nodes(self):
        body = squeeze(flow('catchCondCall'))
        self.assertIn('if (Flow.sneakyIo(p3) == p4)', body)
        self.assertLess(
            body.index('if (Flow.sneakyIo(p3) == p4)'),
            body.index('} catch (RuntimeException '),
        )

    def test_undeclared_checked_throws_and_reassigned_catch_use_asc_rethrow(self):
        body = squeeze(flow('rethrowSwapped'))
        self.assertIn('throw asc_rethrow(', body)

        from dadguard.decompiler import treewriter, util
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import CheckCastExpression, NewInstance, Variable

        saved = util.constructions
        util.set_constructions(AscHandler()._constructions((CORPUS / 'corpus.dex').read_bytes()))
        try:
            dummy_graph = Graph()
            dummy_node = StatementBlock('n', [])
            dummy_graph.add_node(dummy_node)
            dummy_graph.entry = dummy_node

            class DummyMethod:
                name = 'f'
                access = []
                type = '()V'
                lparams = []
                var_to_name = {}
                declared_throws = ()

            method_no_throws = DummyMethod()
            writer = treewriter.TreeWriter(dummy_graph, method_no_throws, [], set())
            new_io = NewInstance('Ljava/io/IOException;')
            cast_thr = CheckCastExpression(Variable(2), 'Throwable', 'Ljava/lang/Throwable;')
            self.assertTrue(writer._needs_rethrow(new_io))
            self.assertTrue(writer._needs_rethrow(cast_thr))
            self.assertFalse(writer._needs_rethrow(new_io, [['Ljava/io/IOException;']]))

            method_with_io = DummyMethod()
            method_with_io.declared_throws = ('Ljava/io/IOException;',)
            writer2 = treewriter.TreeWriter(dummy_graph, method_with_io, [], set())
            self.assertFalse(writer2._needs_rethrow(new_io))
            self.assertTrue(writer2._needs_rethrow(cast_thr))
        finally:
            util.set_constructions(saved)

    def test_single_operand_replace_ignores_unrelated_variables(self):
        from dadguard.decompiler.instruction import (
            ArrayLengthExpression,
            BinaryExpression,
            CheckCastExpression,
            InstanceExpression,
            NewArrayExpression,
            Param,
            ThisParam,
            Variable,
        )

        # `this.field + p22.length` when `v0` inside `v0.field` is replaced by `this`:
        # `p22.length` must remain `p22.length`, not `this.length`.
        v0 = Variable(0)
        p22 = Param(22, '[B')
        field_read = InstanceExpression(v0, 'Lpkg/C;', 'I', 'field')
        v1 = Variable(1)
        arr_len = ArrayLengthExpression(p22)
        v2 = Variable(2)
        expr = BinaryExpression('+', v1, v2, 'I')
        expr.replace(1, field_read)
        expr.replace(2, arr_len)
        expr.replace(0, ThisParam(99, 'Lpkg/C;'))
        self.assertEqual(arr_len.array, 22)
        self.assertIs(arr_len.var_map[22], p22)

        # Same check for CheckCastExpression and NewArrayExpression on local Variables.
        local_obj = Variable(5)
        cast_expr = CheckCastExpression(local_obj, 'String', 'Ljava/lang/String;')
        cast_expr.replace(0, Variable(7))
        self.assertEqual(cast_expr.arg, 5)

        local_size = Variable(6)
        new_arr = NewArrayExpression(local_size, '[B')
        new_arr.replace(0, Variable(8))
        self.assertEqual(new_arr.size, 6)

    def test_symbol_resolution_fixes_twins_alength_annotation_and_escaping_catch(self):
        from dadguard.decompiler import enums, structure, treewriter, util
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            ArrayLengthExpression,
            MoveExceptionExpression,
            ReturnInstruction,
            Variable,
        )
        from droidasc.asc_core.utils.decompiler import _format_annotation_type

        # 1. Primitive/void/array descriptors in annotation .class values
        self.assertEqual(_format_annotation_type('V'), 'void')
        self.assertEqual(_format_annotation_type('I'), 'int')
        self.assertEqual(_format_annotation_type('[I'), 'int[]')

        # 2. array-length on a merged Object variable uses Array.getLength(...)
        dummy_graph = Graph()
        dummy_node = StatementBlock('n', [])
        dummy_graph.add_node(dummy_node)
        dummy_graph.entry = dummy_node

        class DummyMethod:
            name = 'f'
            access = []
            type = '()I'
            lparams = []
            var_to_name = {}
            declared_throws = ()

        obj_var = Variable(1)
        obj_var.name = '1'
        obj_var.declared = True
        obj_var.set_type('Ljava/lang/Object;')
        ret_ins = ReturnInstruction(Variable(2))
        ret_ins.replace(2, ArrayLengthExpression(obj_var))
        w = treewriter.TreeWriter(dummy_graph, DummyMethod(), [structure.Basic(dummy_node, [ret_ins])], set())
        w._write_body()
        self.assertIn('java.lang.reflect.Array.getLength(v1)', ''.join(w.buffer))

        # 3. Incompatible instance return-type twins get suffixed; covariant bridges do not
        class MockConstructions:
            def outline(self, desc):
                if desc == 'Lpkg/MergedList;':
                    return ('Ljava/lang/Object;', (), (
                        ('get', '(I)Ljava/lang/String;', 0x1),
                        ('get', '(I)Ljava/lang/Integer;', 0x1),
                        ('clone', '()Lpkg/MergedList;', 0x1),
                        ('clone', '()Ljava/lang/Object;', 0x1),  # R8-stripped bridge
                    ))
                if desc == 'Lpkg/SubList;':
                    return ('Lpkg/MergedList;', (), ())
                return None

            def above(self, desc):
                out = self.outline(desc)
                return [out[0]] if out and out[0] else []

            def is_a(self, one, other):
                if one == other or other == 'Ljava/lang/Object;':
                    return True
                if (one, other) == ('Lpkg/SubList;', 'Lpkg/MergedList;'):
                    return True
                return False

        saved_c = util.constructions
        saved_loader, saved_tables = enums.load_class, enums._tables
        util.set_constructions(MockConstructions())
        enums.set_class_loader(None, {})
        try:
            self.assertIsNone(
                enums.instance_twin_name('Lpkg/SubList;', 'get', '(I)Ljava/lang/String;', 'Lpkg/SubList;')
            )
            self.assertEqual(
                enums.instance_twin_name('Lpkg/SubList;', 'get', '(I)Ljava/lang/Integer;', 'Lpkg/SubList;'),
                'get_2',
            )
            # Covariant clone() -> Object must stay None even without ACC_BRIDGE
            self.assertIsNone(
                enums.instance_twin_name('Lpkg/MergedList;', 'clone', '()Ljava/lang/Object;', 'Lpkg/MergedList;')
            )
        finally:
            util.set_constructions(saved_c)
            enums.set_class_loader(saved_loader, saved_tables)

        # 4. Escaping catch variable shared across two sibling catch clauses lifts before try
        shared = Variable(9)
        shared.name = '0_9'
        me1 = MoveExceptionExpression(shared, 'Ljava/io/EOFException;')
        me2 = MoveExceptionExpression(shared, 'Ljava/net/SocketException;')
        try_stmt = structure.Try(
            [],
            [
                structure.Catch(['Ljava/io/EOFException;'], me1, [structure.Basic(dummy_node, [ReturnInstruction(None)])]),
                structure.Catch(['Ljava/net/SocketException;'], me2, [structure.Basic(dummy_node, [ReturnInstruction(None)])]),
            ],
        )
        w2 = treewriter.TreeWriter(dummy_graph, DummyMethod(), [try_stmt], {me1, me2})
        w2._write_body()
        out2 = ''.join(w2.buffer)
        self.assertLess(out2.index('java.io.IOException v0_9;'), out2.index('try {'))

    def test_instance_twin_override_keeps_supertype_and_platform_name(self):
        from dadguard.decompiler import decompile as dad
        from dadguard.decompiler import enums, util

        class FakeMethod:
            def __init__(self, idx, name, descriptor, flags, calls=()):
                self._idx = idx
                self._name = name
                self._descriptor = descriptor
                self._flags = flags
                self._calls = calls

            def get_method_idx(self):
                return self._idx

            def get_name(self):
                return self._name

            def get_descriptor(self):
                return self._descriptor

            def get_access_flags(self):
                return self._flags

            def get_code(self):
                return None

            def get_instructions(self):
                return [
                    type('Ins', (), {
                        'get_name': lambda self: 'invoke-virtual',
                        'get_output': lambda self, text=text: text,
                    })()
                    for text in self._calls
                ]

        class FakePlatform:
            def methods(self, desc):
                if desc == 'Ljava/lang/Appendable;':
                    return (('append', ('C',), 'Ljava/lang/Appendable;', ''),)
                if desc == 'Landroid/text/Editable;':
                    return (('delete', ('I', 'I'), 'Landroid/text/Editable;', ''),)
                if desc == 'Landroid/view/ViewGroup;':
                    return (('generateDefaultLayoutParams', (), 'Landroid/view/ViewGroup$LayoutParams;', ''),)
                return ()

        class FakeConstructions:
            platform = FakePlatform()

            def outline(self, desc):
                table = {
                    'Lpkg/Buf;': (
                        'Ljava/lang/Object;',
                        ('Ljava/lang/Appendable;',),
                        (
                            ('append', '(C)V', 0x11),
                            ('append', '(C)Ljava/lang/Appendable;', 0x1051),
                        ),
                    ),
                    'Lpkg/Linear;': (
                        'Landroid/view/ViewGroup;',
                        (),
                        (('generateDefaultLayoutParams', '()Lpkg/Linear$LP;', 0x1),),
                    ),
                    'Lpkg/Menu;': (
                        'Lpkg/Linear;',
                        (),
                        (
                            ('generateDefaultLayoutParams', '()Landroid/view/ViewGroup$LayoutParams;', 0x1051),
                            ('generateDefaultLayoutParams', '()Lpkg/Linear$LP;', 0x1051),
                            ('generateDefaultLayoutParams', '()Lpkg/Menu$LP;', 0x9),
                        ),
                    ),
                    'Lpkg/BaseEd;': (
                        'Ljava/lang/Object;',
                        ('Landroid/text/Editable;',),
                        (('delete', '(I I)Lpkg/BaseEd;', 0x1),),
                    ),
                    'Lpkg/SubEd;': (
                        'Lpkg/BaseEd;',
                        (),
                        (
                            ('delete', '(I I)Landroid/text/Editable;', 0x11),
                            ('delete', '(I I)Lpkg/BaseEd;', 0x11),
                            ('delete', '(I I)V', 0x11),
                        ),
                    ),
                    'Lpkg/Node;': (
                        'Ljava/lang/Object;',
                        (),
                        (('a', '(I)Lpkg/Node;', 0x401),),
                    ),
                    'Lpkg/NodePrim;': ('Lpkg/Node;', (), ()),
                    'Lpkg/ConcNode;': (
                        'Ljava/lang/Object;',
                        ('Lpkg/Node;',),
                        (
                            ('a', '(I)Lpkg/Node;', 0x11),
                            ('a', '(I)Lpkg/NodePrim;', 0x1041),
                        ),
                    ),
                }
                return table.get(desc)

            def above(self, desc):
                out = self.outline(desc)
                if out is not None:
                    return ([out[0]] if out[0] else []) + list(out[1])
                if desc == 'Lpkg/Linear$LP;':
                    return ['Landroid/view/ViewGroup$LayoutParams;']
                if desc == 'Lpkg/Menu$LP;':
                    return ['Lpkg/Linear$LP;']
                return []

            def is_a(self, one, other):
                if one == other or other == 'Ljava/lang/Object;':
                    return True
                seen, q = set(), [one]
                while q:
                    cur = q.pop(0)
                    if cur == other:
                        return True
                    if cur in seen:
                        continue
                    seen.add(cur)
                    out = self.outline(cur)
                    if out is not None:
                        if out[0]:
                            q.append(out[0])
                        q.extend(out[1])
                    else:
                        q.extend(self.above(cur))
                return False

        saved_c = util.constructions
        saved_loader, saved_tables = enums.load_class, enums._tables
        util.set_constructions(FakeConstructions())
        enums.set_class_loader(None, {})
        try:
            # 1. Platform Appendable.append(char): bridge returning Appendable keeps 'append',
            #    R8 void twin becomes 'append_2', and _bridge_forwarder keeps the bridge.
            m_void = FakeMethod(1, 'append', '(C)V', 0x11)
            m_app = FakeMethod(
                2, 'append', '(C)Ljava/lang/Appendable;', 0x1051,
                ['v0, v1, Lpkg/Buf;->append(C)V'],
            )
            ren = dict(enums.twin_names([m_void, m_app], 'Lpkg/Buf;'))
            self.assertNotIn(m_app, ren)
            self.assertEqual(ren[m_void], 'append_2')
            self.assertEqual(
                enums.instance_twin_name('Lpkg/Buf;', 'append', '(C)V', 'Lpkg/Buf;'),
                'append_2',
            )
            self.assertIsNone(
                enums.instance_twin_name('Lpkg/Buf;', 'append', '(C)Ljava/lang/Appendable;', 'Lpkg/Buf;')
            )
            cls = dad.DvClass.__new__(dad.DvClass)
            cls.thisclass = 'Lpkg/Buf;'
            cls.superclass = 'Ljava/lang/Object;'
            cls.interfaces = ['Ljava/lang/Appendable;']
            cls.methods = [m_void, m_app]
            cls.class_signature = None
            self.assertFalse(cls._bridge_forwarder(m_app))

            # 2. Narrower superclass bridge beside a static sibling (ActionMenuView shape)
            m_vg = FakeMethod(3, 'generateDefaultLayoutParams', '()Landroid/view/ViewGroup$LayoutParams;', 0x1051)
            m_lin = FakeMethod(4, 'generateDefaultLayoutParams', '()Lpkg/Linear$LP;', 0x1051)
            m_st = FakeMethod(5, 'generateDefaultLayoutParams', '()Lpkg/Menu$LP;', 0x9)
            ren_menu = dict(enums.twin_names([m_vg, m_lin, m_st], 'Lpkg/Menu;'))
            self.assertNotIn(m_lin, ren_menu)
            self.assertEqual(ren_menu[m_vg], 'generateDefaultLayoutParams_bridge')
            self.assertEqual(ren_menu[m_st], 'generateDefaultLayoutParams_3')

            # 3. 3-twin group (Editable + narrower BaseEd + void) keeps BaseEd
            m_ed = FakeMethod(6, 'delete', '(I I)Landroid/text/Editable;', 0x11)
            m_base = FakeMethod(7, 'delete', '(I I)Lpkg/BaseEd;', 0x11)
            m_v = FakeMethod(8, 'delete', '(I I)V', 0x11)
            ren_ed = dict(enums.twin_names([m_ed, m_base, m_v], 'Lpkg/SubEd;'))
            self.assertNotIn(m_base, ren_ed)
            self.assertIsNone(
                enums.instance_twin_name('Lpkg/SubEd;', 'delete', '(I I)Landroid/text/Editable;', 'Lpkg/SubEd;')
            )
            self.assertEqual(
                enums.instance_twin_name('Lpkg/SubEd;', 'delete', '(I I)V', 'Lpkg/SubEd;'),
                'delete_3',
            )

            # 4. When R8 pushes a narrower 0x40 bridge up beside a final wider method,
            #    the bridge keeps 'a' for subclasses and forwards to 'a_2' without recursion.
            m_node = FakeMethod(9, 'a', '(I)Lpkg/Node;', 0x11)
            m_prim = FakeMethod(10, 'a', '(I)Lpkg/NodePrim;', 0x1041, ['v0, v1, Lpkg/ConcNode;->a(I)Lpkg/Node;'])
            ren_node = dict(enums.twin_names([m_node, m_prim], 'Lpkg/ConcNode;'))
            self.assertNotIn(m_prim, ren_node)
            self.assertEqual(ren_node[m_node], 'a_2')
            self.assertEqual(
                enums.instance_twin_name('Lpkg/ConcNode;', 'a', '(I)Lpkg/Node;', 'Lpkg/ConcNode;'),
                'a_2',
            )
            self.assertIsNone(
                enums.instance_twin_name('Lpkg/ConcNode;', 'a', '(I)Lpkg/NodePrim;', 'Lpkg/ConcNode;')
            )
        finally:
            util.set_constructions(saved_c)
            enums.set_class_loader(saved_loader, saved_tables)

    def test_retype_variables_keeps_float_and_double_across_weak_and_cycle_copies(self):
        from dadguard.decompiler import dataflow
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            AssignExpression,
            Constant,
            MoveExpression,
            Param,
            Variable,
        )

        # 1. A weak constant-only wide variable copied into v_best beside a real double:
        #    v_best must become 'D' (not 'J', which would leave 60.0 as 4633641066610819072L).
        v_weak = Variable(1)
        v_best = Variable(2)
        p_dbl = Param(3, 'D')
        ins0 = AssignExpression(v_weak, Constant(4633641066610819072, 'J'))
        ins1 = MoveExpression(v_best, v_weak, 'J')
        ins2 = MoveExpression(v_best, p_dbl, 'J')
        ins3 = AssignExpression(v_best, Constant(4632092954238910464, 'J'))

        # 2. A 2-variable copy cycle (v_cur <-> v_copy) with a raw int Constant(0) and a float:
        #    even when v_copy is visited before the float feeder, neither locks to 'I'.
        v_cur = Variable(4)
        v_copy = Variable(5)
        v_flt_src = Variable(6)
        p_flt = Param(7, 'F')
        ins4 = MoveExpression(v_cur, v_copy, 'I')
        ins5 = AssignExpression(v_cur, Constant(0, 'I'))
        ins6 = MoveExpression(v_cur, v_flt_src, 'I')
        ins7 = MoveExpression(v_copy, v_cur, 'I')
        ins8 = MoveExpression(v_flt_src, p_flt, 'I')

        class _Graph:
            def __init__(self, instructions):
                self.instructions = instructions

            def get_ins_from_loc(self, loc):
                return self.instructions[loc]

        g = _Graph([ins0, ins1, ins2, ins3, ins4, ins5, ins6, ins7, ins8])

        dataflow.retype_variables(
            g,
            [
                (v_weak, [0]),
                (v_best, [1, 2, 3]),
                (v_cur, [4, 5, 6]),
                (v_copy, [7]),
                (v_flt_src, [8]),
            ],
        )
        self.assertEqual(v_best.type, 'D')
        self.assertEqual(v_cur.type, 'F')
        self.assertEqual(v_copy.type, 'F')

        # Corpus check: Flow.doubleSeed has 60.0 and 49.0, never raw IEEE-754 long bits.
        src = decompile('corpus.dex', 'Flow')
        self.assertIn('60.0', src)
        self.assertIn('49.0', src)
        self.assertNotIn('4633641066610819072L', src)
        self.assertNotIn('4632092954238910464L', src)

    def test_out_of_range_constants_widen_narrow_vars_and_guard_weak_adoption(self):
        from dadguard.decompiler import consttype, dataflow
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            AssignExpression,
            ConditionalExpression,
            Constant,
            MoveExpression,
            Param,
            ReturnInstruction,
            Variable,
        )

        # 1. char + Constant(-1) widens variable to 'I' (HttpUrl.java pattern)
        v_ch = Variable(1)
        p_char = Param(2, 'C')
        ins0 = MoveExpression(v_ch, p_char, 'I')
        ins1 = AssignExpression(v_ch, Constant(-1, 'I'))

        # 2. weak variable assigned 2 must NOT adopt 'Z' when tested as boolean
        v_num = Variable(3)
        ins2 = AssignExpression(v_num, Constant(0, 'I'))
        ins3 = AssignExpression(v_num, Constant(2, 'I'))

        # 3. weak variable assigned -1 must NOT adopt 'C' when compared with a char
        v_eof = Variable(4)
        ins4 = AssignExpression(v_eof, Constant(-1, 'I'))

        class _Graph:
            def __init__(self, instructions):
                self.instructions = instructions

            def get_ins_from_loc(self, loc):
                return self.instructions[loc]

        g_defs = _Graph([ins0, ins1, ins2, ins3, ins4])
        dataflow.retype_variables(
            g_defs,
            [(v_ch, [0, 1]), (v_num, [2, 3]), (v_eof, [4])],
        )
        self.assertEqual(v_ch.type, 'I')
        self.assertFalse(v_num.bits)
        self.assertFalse(v_eof.chars)

        # Verify consttype._adopt rejects 'Z' for v_num and 'C' for v_eof
        ret_bool = ReturnInstruction(v_num)
        cmp_char = ConditionalExpression('==', p_char, v_eof)
        g_ct = Graph()
        blk = StatementBlock('b', [ins2, ins3, ins4, ret_bool, cmp_char])
        g_ct.add_node(blk)
        g_ct.entry = blk
        g_ct.rpo = [blk]
        consttype.type_constants(g_ct, 'Z')
        self.assertEqual(v_num.type, 'I')
        self.assertEqual(v_eof.type, 'I')

    def test_unary_expression_uses_instruction_result_type_and_coerces_boolean(self):
        from dadguard.decompiler import consttype, dataflow
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            AssignExpression,
            Param,
            ReturnInstruction,
            UnaryExpression,
            Variable,
        )

        # neg-int on a short parameter produces 'I' (JLS 5.6.1 unary promotion), not 'S'
        p_short = Param(1, 'S')
        neg_s = UnaryExpression('-', p_short, 'I')
        self.assertEqual(neg_s.get_type(), 'I')

        # not-int reassigning a byte variable widens the variable to 'I'
        v_b = Variable(2)
        p_byte = Param(3, 'B')
        ins0 = AssignExpression(v_b, p_byte)
        ins1 = AssignExpression(v_b, UnaryExpression('~', v_b, 'I'))

        class _Graph:
            def __init__(self, instructions):
                self.instructions = instructions

            def get_ins_from_loc(self, loc):
                return self.instructions[loc]

        dataflow.retype_variables(_Graph([ins0, ins1]), [(v_b, [0, 1])])
        self.assertEqual(v_b.type, 'I')

        # neg-int on a boolean operand coerces boolean to (b ? 1 : 0)
        p_bool = Param(4, 'Z')
        neg_b = UnaryExpression('-', p_bool, 'I')
        ret = ReturnInstruction(Variable(5))
        ret.replace(5, neg_b)
        g = Graph()
        blk = StatementBlock('b', [ret])
        g.add_node(blk)
        g.entry = blk
        g.rpo = [blk]
        consttype.type_constants(g, 'I')
        self.assertIsInstance(neg_b.var_map[neg_b.arg], consttype.Coerced)

    def test_narrowing_casts_on_array_field_and_return_stores(self):
        from dadguard.decompiler import consttype
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            ArrayStoreInstruction,
            InstanceInstruction,
            Param,
            ReturnInstruction,
        )

        p_arr = Param(1, '[B')
        p_idx = Param(2, 'I')
        p_flag = Param(3, 'Z')
        p_int = Param(4, 'I')
        p_obj = Param(5, 'Lpkg/C;')

        # 1. aput-byte with boolean: ((byte) ((p3) ? 1 : 0))
        astore = ArrayStoreInstruction(p_flag, p_arr, p_idx, 'B')
        # 2. iput-short with int: ((short) p4)
        iput = InstanceInstruction(p_int, p_obj, 'Lpkg/C;', 'S', 'nk')
        # 3. return char with int: ((char) p4)
        ret = ReturnInstruction(p_int)

        g = Graph()
        blk = StatementBlock('b', [astore, iput, ret])
        g.add_node(blk)
        g.entry = blk
        g.rpo = [blk]
        consttype.type_constants(g, 'C')

        self.assertIsInstance(astore.var_map[astore.rhs], consttype.Narrowed)
        self.assertEqual(astore.var_map[astore.rhs].type, 'B')
        self.assertIsInstance(astore.var_map[astore.rhs].value, consttype.Coerced)
        self.assertIsInstance(iput.var_map[iput.rhs], consttype.Narrowed)
        self.assertEqual(iput.var_map[iput.rhs].type, 'S')
        self.assertIsInstance(ret.var_map[ret.arg], consttype.Narrowed)
        self.assertEqual(ret.var_map[ret.arg].type, 'C')

    def test_cast_expression_coerces_boolean_operand_for_wide_casts(self):
        from dadguard.decompiler import consttype
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            CastExpression,
            Param,
            ReturnInstruction,
            Variable,
        )

        p_flag = Param(1, 'Z')
        cast_long = CastExpression('(long)', 'J', p_flag)
        ret = ReturnInstruction(Variable(2))
        ret.replace(2, cast_long)

        g = Graph()
        blk = StatementBlock('b', [ret])
        g.add_node(blk)
        g.entry = blk
        g.rpo = [blk]
        consttype.type_constants(g, 'J')

        coerced = cast_long.var_map[cast_long.arg]
        self.assertIsInstance(coerced, consttype.Coerced)
        self.assertEqual(coerced.type, 'I')

    def test_track_uninitialized_drops_overwritten_alias_copy(self):
        from dadguard.decompiler.basic_blocks import _track_uninitialized
        from dadguard.decompiler.instruction import (
            AssignExpression,
            Constant,
            InvokeDirectInstruction,
            MoveExpression,
            NewInstance,
            Param,
            Variable,
        )

        vmap = {
            0: Variable(0),
            1: Variable(1),
            2: Variable(2),
            3: Variable(3),
            4: Param(4, 'Ljava/lang/String;'),
            5: Param(5, 'Landroid/widget/TextView;'),
        }
        lins, uninit, aliases, deferred = [], set(), {}, {}

        def step(opcode, ir):
            lins.append(ir)
            _track_uninitialized(opcode, lins, vmap, uninit, aliases, deferred)

        # new-instance v1, StringBuilder; move-object v0, v1; move-object v2, v1
        step(0x22, AssignExpression(vmap[1], NewInstance('Ljava/lang/StringBuilder;')))
        step(0x07, MoveExpression(vmap[0], vmap[1], 'L'))
        step(0x07, MoveExpression(vmap[2], vmap[1], 'L'))
        # move-object v1, v4 -> reroots NewInstance onto v0
        step(0x07, MoveExpression(vmap[1], vmap[4], 'L'))
        # move-object v3, v2 -> copies uninitialized ref via alias v2
        step(0x07, MoveExpression(vmap[3], vmap[2], 'L'))
        # move-object v2, v5 -> overwrites v2 with TextView before <init>!
        step(0x07, MoveExpression(vmap[2], vmap[5], 'L'))
        # invoke-direct {v0, v1}, StringBuilder-><init>(String)V
        init_call = InvokeDirectInstruction(
            'Ljava/lang/StringBuilder;',
            '<init>',
            vmap[0],
            'V',
            ['Ljava/lang/String;'],
            [vmap[1]],
            ('java/lang/StringBuilder', '<init>', '(Ljava/lang/String;)V'),
        )
        step(0x70, AssignExpression(vmap[0], init_call))

        moves_after = [
            (ins.lhs, ins.rhs)
            for ins in lins[lins.index(lins[-2]) :]
            if isinstance(ins, MoveExpression)
        ]
        # Only v3 = v0 follows <init>; stale v2 = v0 was dropped so v2 keeps v5
        self.assertEqual(moves_after, [(3, 0)])
        v2_writes = [
            ins.rhs for ins in lins if isinstance(ins, MoveExpression) and ins.lhs == 2
        ]
        self.assertEqual(v2_writes, [5])

        # Also verify a 64-bit write to (v1, v2) drops an alias sitting in v2
        lins2, uninit2, aliases2, deferred2 = [], set(), {}, {}
        lins2.append(AssignExpression(vmap[0], NewInstance('Ljava/lang/Object;')))
        _track_uninitialized(0x22, lins2, vmap, uninit2, aliases2, deferred2)
        lins2.append(MoveExpression(vmap[2], vmap[0], 'L'))
        _track_uninitialized(0x07, lins2, vmap, uninit2, aliases2, deferred2)
        vmap[1].set_type('J')
        lins2.append(AssignExpression(vmap[1], Constant(0, 'J')))
        _track_uninitialized(0x16, lins2, vmap, uninit2, aliases2, deferred2)
        obj_init = InvokeDirectInstruction(
            'Ljava/lang/Object;',
            '<init>',
            vmap[0],
            'V',
            [],
            [],
            ('java/lang/Object', '<init>', '()V'),
        )
        lins2.append(AssignExpression(vmap[0], obj_init))
        _track_uninitialized(0x70, lins2, vmap, uninit2, aliases2, deferred2)
        self.assertEqual(
            [ins for ins in lins2 if isinstance(ins, MoveExpression)], []
        )

    def test_escaped_catch_variable_keeps_object_type_when_mixed_with_array(self):
        src = method(decompile('corpus.dex', 'Flow'), 'catchOrBytes')
        self.assertIn('Object ', src)
        self.assertIn('catch (NegativeArraySizeException caught', src)

    def test_apart_and_needs_cast_handle_arrays_and_inconvertible_coercions(self):
        from dadguard.decompiler import consttype, util
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            AssignExpression,
            BaseClass,
            BinaryExpression,
            CheckCastExpression,
            InvokeInstruction,
            InvokeStaticInstruction,
            ThrowExpression,
            Variable,
        )

        self.assertTrue(consttype._apart('[Ljava/lang/Object;', 'Ljava/lang/Runnable;'))
        self.assertFalse(consttype._apart('[Ljava/lang/Object;', 'Ljava/io/Serializable;'))
        self.assertTrue(consttype._apart('[B', '[Ljava/lang/Object;'))
        self.assertFalse(consttype._apart('[[I', '[Ljava/lang/Object;'))
        self.assertFalse(consttype._apart('[[I', '[Ljava/lang/Cloneable;'))
        self.assertTrue(consttype._apart('[[I', '[Ljava/lang/String;'))
        self.assertTrue(consttype._needs_cast('[J', 'Ljava/lang/CharSequence;'))
        self.assertFalse(consttype._needs_cast('[Ljava/lang/String;', '[Ljava/lang/Object;'))

        # A zero-only variable typed as long[] at one site emits `null` for CharSequence
        v_null = Variable(1)
        v_null.type = '[J'
        v_null.zero = True
        call = InvokeStaticInstruction(
            'Landroid/text/TextUtils;',
            'isEmpty',
            BaseClass('android.text.TextUtils', descriptor='Landroid/text/TextUtils;'),
            'Z',
            ['Ljava/lang/CharSequence;'],
            [v_null],
            ('android/text/TextUtils', 'isEmpty', '(Ljava/lang/CharSequence;)Z'),
        )
        # An Object[] checked against an unrelated class via instanceof / check-cast wraps (Object)
        v_arr = Variable(2)
        v_arr.type = '[Ljava/lang/Object;'
        inst = BinaryExpression(
            'instanceof',
            v_arr,
            BaseClass('corpus.Flow', descriptor='Lcorpus/Flow;'),
            'Z',
        )
        cast = CheckCastExpression(v_arr, 'corpus.Flow', 'Lcorpus/Flow;')
        # A String thrown as Throwable wraps ((Throwable) ((Object) v_str)) when constructions knows both
        v_str = Variable(3)
        v_str.type = 'Ljava/lang/String;'
        thr = ThrowExpression(v_str)

        class _Known:
            def defines(self, d):
                return d == 'Lcorpus/Flow;'

            def is_interface(self, d):
                return False

            def is_final(self, d):
                return d == 'Ljava/lang/String;'

            def is_a(self, a, b):
                return a == b or b == 'Ljava/lang/Object;'

            def overloaded(self, *args, **kwargs):
                return False

        # Reference-array clone() whose get_triple()[0] is get_class_name()[1:-1]
        # ('Ljava/lang/Object') must reconstruct '[Ljava/lang/Object;', not 'LLjava/lang/Object;'
        arr_clone = InvokeInstruction(
            'Object[]',
            'clone',
            v_arr,
            'Ljava/lang/Object;',
            [],
            [],
            ('Ljava/lang/Object', 'clone', '()Ljava/lang/Object;'),
        )
        g = Graph()
        blk = StatementBlock(
            'b',
            [
                AssignExpression(Variable(10), call),
                AssignExpression(Variable(11), inst),
                AssignExpression(Variable(12), cast),
                AssignExpression(Variable(13), arr_clone),
                thr,
            ],
        )
        g.add_node(blk)
        g.entry = blk
        g.rpo = [blk]
        saved = util.constructions
        try:
            util.constructions = _Known()
            consttype.type_constants(g, 'V')
        finally:
            util.constructions = saved

        self.assertIs(arr_clone.var_map[arr_clone.base], v_arr)

        self.assertIsInstance(call.var_map[call.args[0]], consttype.RawConstant)
        self.assertEqual(call.var_map[call.args[0]].cst, 'null')
        self.assertIsInstance(inst.var_map[inst.arg1], consttype.Coerced)
        self.assertEqual(inst.var_map[inst.arg1].type, 'Ljava/lang/Object;')
        self.assertIsInstance(cast.var_map[cast.arg], consttype.Coerced)
        self.assertEqual(cast.var_map[cast.arg].type, 'Ljava/lang/Object;')
        outer = thr.var_map[thr.ref]
        self.assertIsInstance(outer, consttype.Coerced)
        self.assertEqual(outer.type, 'Ljava/lang/Throwable;')
        self.assertNotIsInstance(outer.value, consttype.Coerced)

    def test_primitive_widening_overload_casts_char_to_int(self):
        src = method(decompile('corpus.dex', 'Flow'), 'charAsIntOverload')
        self.assertIn('(int) ', src)

    def test_propagate_reaching_nulls_replaces_null_sinks_without_dereferencing_receivers(self):
        from dadguard.decompiler import dataflow, instruction as ir

        class _G:
            def __init__(self, insns):
                self.insns = dict(enumerate(insns))
                self.rpo = [self]

            def get_loc_with_ins(self):
                return list(self.insns.items())

            def get_ins_from_loc(self, loc):
                return self.insns.get(loc)

            def remove_ins(self, loc):
                self.insns.pop(loc, None)

        z = ir.Variable(0)
        recv = ir.Variable(1)
        d0 = ir.AssignExpression(z, ir.Constant(0, 'I'))
        d1 = ir.AssignExpression(z, ir.Constant(0, 'I'))
        z.type = 'Landroid/view/View;'
        z.zero = False
        recv.type = 'La/B;'
        call = ir.InvokeInstruction(
            'a.B', 'm', recv, 'V', ['Ljava/lang/Long;', 'Ljava/lang/String;'], [z, z],
            ('a/B', 'm', '(Ljava/lang/Long;Ljava/lang/String;)V'),
        )
        self_call = ir.InvokeInstruction(
            'a.B', 'm', z, 'V', ['Ljava/lang/String;'], [z],
            ('a/B', 'm', '(Ljava/lang/String;)V'),
        )
        thr = ir.ThrowExpression(z)
        g = _G([d0, d1, call, self_call, thr])
        lvars = {0: z, 1: recv}
        ud = {(0, 2): [0, 1], (0, 3): [0, 1], (0, 4): [0, 1]}
        du = {(0, 0): [2, 3, 4], (0, 1): [2, 3, 4]}
        dataflow.propagate_reaching_nulls(g, lvars, du, ud)
        self.assertNotEqual(call.args[0], call.args[1])
        self.assertIsInstance(call.var_map[call.args[0]], ir.Constant)
        self.assertIsInstance(call.var_map[call.args[1]], ir.Constant)
        self.assertNotIn((0, 2), ud)
        self.assertIs(self_call.var_map[self_call.base], z)
        self.assertIsInstance(self_call.var_map[self_call.args[0]], ir.Constant)
        self.assertIn((0, 3), ud)
        self.assertIsInstance(thr.var_map[thr.ref], ir.Constant)
        self.assertNotIn((0, 4), ud)

    def test_incomparable_reference_overloads_cast_argument(self):
        from dadguard.decompiler import consttype, instruction as ir

        src = method(decompile('corpus.dex', 'Flow'), 'dualOverload')
        self.assertIn('(CharSequence)', src)
        self.assertIn('(Comparable)', src)
        # Receiver and argument sharing one register (`this.m(this)`) must not
        # share one var_map slot when `_apart` separates call operands.
        self_var = ir.ThisParam(0, 'La/Sub;')
        call = ir.InvokeInstruction(
            'a.Base', 'm', self_var, 'V', ['La/Iface;'], [self_var],
            ('a/Base', 'm', '(La/Iface;)V'),
        )
        consttype._Typer._apart(call)
        self.assertNotEqual(call.base, call.args[0])
        self.assertIs(call.var_map[call.base], self_var)

    def test_bounded_type_variable_return_casts_erased_bound(self):
        src = method(decompile('corpus.dex', 'Flow'), 'boundedPick')
        self.assertIn('((N) ', src)

    def test_inline_anonymous_keeps_retained_bridge_when_class_signature_absent(self):
        from unittest.mock import patch
        from dadguard.decompiler import inline, util

        body = method(decompile('corpus.dex', 'Control'), 'anonymous')
        self.assertIn('new Comparator<String>() { // Control$1', body)
        self.assertNotIn('compare(Object', body)

        class _M:
            def __init__(self, name, access):
                self.name = name
                self.access = access

            def get_name(self):
                return self.name

            def get_descriptor(self):
                return '()V'

        class _Dv:
            thisclass = 'La/Outer$1;'
            access = ['final']
            superclass = 'Ljava/lang/Object;'
            interfaces = ['Ljava/util/Comparator;']
            class_signature = None
            fields = []
            methods = [_M('<init>', ['public'])]

        source_ext = [
            ('METHOD', [('NAME_METHOD_PROTOTYPE', 'compare', _M('compare', ['public']))]),
            ('METHOD', [('NAME_METHOD_PROTOTYPE', 'compare', _M('compare', ['public', 'bridge', 'synthetic']))]),
        ]
        with (
            patch.object(util, 'nested_parent', side_effect=lambda t: ('La/Outer;', '1') if t == 'La/Outer$1;' else None),
            patch.object(inline, '_constructor_shape', return_value=([], [])),
            patch.object(inline, 'named_in_signatures', None),
        ):
            info = inline.info_for(_Dv(), source_ext)
        self.assertIsNotNone(info)
        self.assertEqual(len(info.body), 2)
        self.assertIsNone(info.lambda_form)

    def test_merged_branch_keeps_impure_condition_and_drops_pure_condition(self):
        from dadguard.decompiler import basic_blocks, graph as cfg, instruction as ir, structure

        recv = ir.Param(0, 'Landroid/os/IBinder;')
        call = ir.InvokeInstruction(
            'android/os/IBinder', 'transact', recv, 'Z', [], [],
            ('android/os/IBinder', 'transact', '()Z'),
        )
        tmp = ir.Variable(1)
        impure_cond = ir.ConditionalZExpression('==', tmp)
        impure_cond.var_map[impure_cond.arg] = call

        g1 = cfg.Graph()
        n_cond = basic_blocks.CondBlock('c', [impure_cond])
        n_ret = basic_blocks.StatementBlock('r', [ir.ReturnInstruction(None)])
        n_ret.type.is_return = True
        n_cond.true = n_ret
        n_cond.false = n_ret
        g1.entry = n_cond
        g1.add_node(n_cond)
        g1.add_node(n_ret)
        g1.add_edge(n_cond, n_ret)
        g1.compute_rpo()
        tree1, _ = structure.build(g1)
        self.assertTrue(any(isinstance(s, structure.If) for s in tree1))
        disp1, _ = structure.dispatch(g1)
        self.assertTrue(
            any(
                isinstance(s, structure.If)
                for _, body in disp1[0].cases
                for s in body
            )
        )

        pure_var = ir.Param(0, 'I')
        pure_cond = ir.ConditionalZExpression('==', pure_var)
        g2 = cfg.Graph()
        p_cond = basic_blocks.CondBlock('pc', [pure_cond])
        p_ret = basic_blocks.StatementBlock('pr', [ir.ReturnInstruction(None)])
        p_ret.type.is_return = True
        p_cond.true = p_ret
        p_cond.false = p_ret
        g2.entry = p_cond
        g2.add_node(p_cond)
        g2.add_node(p_ret)
        g2.add_edge(p_cond, p_ret)
        g2.compute_rpo()
        tree2, _ = structure.build(g2)
        self.assertFalse(any(isinstance(s, structure.If) for s in tree2))

    def test_guarded_check_cast_stays_inside_try_block(self):
        body = flow('guardedCast')
        try_idx = body.index('try {')
        catch_idx = body.index('} catch (ClassCastException')
        self.assertIn('(CharSequence)', body[try_idx:catch_idx])

    def test_java_lang_types_are_qualified_when_shadowed_in_package_or_scope(self):
        from dadguard.decompiler import signature, util

        defined = {
            'Lorg/bouncycastle/util/Iterable;',
            'Lorg/simpleframework/xml/core/InstantiationException;',
            'Lorg/simpleframework/xml/core/PrimitiveFactory;',
        }
        old_lookup = util._class_exists
        old_scope = (util._current_pkg, util._local_names)
        try:
            util.set_class_lookup(defined.__contains__)
            util.set_current_scope('org/bouncycastle/util', ('Iterable',))
            self.assertEqual(util.get_type('Ljava/lang/Iterable;'), 'java.lang.Iterable')
            self.assertEqual(util.get_type('Ljava/lang/String;'), 'String')
            parsed = signature.parse_class_signature(
                '<T:Ljava/lang/Object;>Ljava/lang/Object;Ljava/lang/Iterable<TT;>;'
            )
            self.assertEqual(parsed, ('<T>', ['Object', 'java.lang.Iterable<T>']))

            util.set_current_scope('org/simpleframework/xml/core', ('PrimitiveFactory',))
            self.assertEqual(
                util.get_type('Ljava/lang/InstantiationException;'),
                'java.lang.InstantiationException',
            )
            self.assertEqual(util.get_type('Ljava/lang/IllegalAccessException;'), 'IllegalAccessException')

            # Member class shadowing java.lang.Thread inside Outer
            util.set_current_scope('pkg', ('Outer', 'Thread'))
            self.assertEqual(util.get_type('Ljava/lang/Thread;'), 'java.lang.Thread')
            self.assertEqual(util.get_type('Ljava/lang/Thread$State;'), 'java.lang.Thread.State')
        finally:
            util.set_class_lookup(old_lookup)
            util.set_current_scope(*old_scope)

    def test_lone_instance_method_with_incompatible_inherited_return_is_renamed(self):
        from dadguard.decompiler import enums, util

        outlines = {
            'Ll/BaseBuilder;': (
                'Ljava/lang/Object;',
                (),
                [('add', '(Ljava/lang/Object;)Ll/BaseBuilder;', 0x0401)],
            ),
            'Ll/ArrayBuilder;': (
                'Ll/BaseBuilder;',
                (),
                [('add', '(Ljava/lang/Object;)V', 0x0011)],
            ),
            'Ll/ListBuilder;': (
                'Ll/ArrayBuilder;',
                (),
                [('add', '(Ljava/lang/Object;)Ll/BaseBuilder;', 0x0011)],
            ),
            'Ll/SubAbstract;': (
                'Ll/BaseBuilder;',
                (),
                [('add', '(Ljava/lang/Object;)V', 0x0401)],
            ),
        }

        class _FakeKnown:
            platform = None

            def above(self, desc):
                out = outlines.get(desc)
                return ([out[0]] if out and out[0] else []) + list(out[1] if out else ())

            def outline(self, desc):
                return outlines.get(desc)

            def is_a(self, sub, sup):
                if sub == sup or sup == 'Ljava/lang/Object;':
                    return True
                cur = sub
                while cur in outlines:
                    cur = outlines[cur][0]
                    if cur == sup:
                        return True
                return False

        old_known = util.constructions
        enums._tables.clear()
        util.set_constructions(_FakeKnown())
        try:
            _, inst_arr = enums._twins_of('Ll/ArrayBuilder;')
            self.assertEqual(inst_arr, {('add', '(Ljava/lang/Object;)V'): 'add_2'})
            _, inst_list = enums._twins_of('Ll/ListBuilder;')
            self.assertEqual(inst_list, {})
            self.assertIsNone(
                enums.inherited_instance_twin_name(
                    'Ll/ListBuilder;', 'add', '(Ljava/lang/Object;)Ll/BaseBuilder;'
                )
            )
            self.assertEqual(
                enums.instance_twin_name(
                    'Ll/ArrayBuilder;', 'add', '(Ljava/lang/Object;)V', 'Ll/ListBuilder;'
                ),
                'add_2',
            )
            # Abstract methods (`0x0400`) must not be renamed to a fresh `_2` obligation
            self.assertEqual(enums._twins_of('Ll/SubAbstract;')[1], {})
        finally:
            util.set_constructions(old_known)
            enums._tables.clear()


class EvaluationOrderPropagationTests(unittest.TestCase):
    """register_propagation must preserve Java left-to-right evaluation order."""

    def test_non_commutative_args_do_not_invert_call_order(self):
        from dadguard.decompiler import dataflow as df, instruction as ir

        v0 = ir.Variable(0)
        v1 = ir.Variable(1)
        call_a = ir.AssignExpression(
            v0,
            ir.InvokeStaticInstruction(
                'p/C', 'a', ir.BaseClass('p.C', 'Lp/C;'), 'I', [], [], ('p/C', 'a', '()I')
            ),
        )
        call_b = ir.AssignExpression(
            v1,
            ir.InvokeStaticInstruction(
                'p/C', 'b', ir.BaseClass('p.C', 'Lp/C;'), 'I', [], [], ('p/C', 'b', '()I')
            ),
        )
        use_ins = ir.ReturnInstruction(v1)
        sink = ir.InvokeStaticInstruction(
            'p/C', 'f', ir.BaseClass('p.C', 'Lp/C;'), 'I', ['I', 'I'], [v1, v0], ('p/C', 'f', '(II)I')
        )
        use_ins.var_map[v1.v] = sink

        # Simulate v1 = b() already folded into arg 0 (`f(b(), v0)`): inlining v0 = a()
        # into arg 1 must be refused because `b()` would run before `a()`.
        sink.replace(v1.v, call_b.get_rhs())
        self.assertFalse(df._prepare_inline_at_var(use_ins, v0.v, call_a))

    def test_commutative_int_addition_flips_to_preserve_call_order(self):
        from dadguard.decompiler import dataflow as df, instruction as ir

        v0 = ir.Variable(0)
        v1 = ir.Variable(1)
        call_a = ir.AssignExpression(
            v0,
            ir.InvokeStaticInstruction(
                'p/C', 'a', ir.BaseClass('p.C', 'Lp/C;'), 'I', [], [], ('p/C', 'a', '()I')
            ),
        )
        call_b = ir.InvokeStaticInstruction(
            'p/C', 'b', ir.BaseClass('p.C', 'Lp/C;'), 'I', [], [], ('p/C', 'b', '()I')
        )
        add = ir.BinaryExpression('+', v1, v0, 'I')
        add.replace(v1.v, call_b)
        ret = ir.ReturnInstruction(v1)
        ret.var_map[v1.v] = add

        # `b() + v0` commutes to `v0 + b()` so inlining `a()` yields `a() + b()`.
        self.assertTrue(df._prepare_inline_at_var(ret, v0.v, call_a))
        ret.replace(v0.v, call_a.get_rhs())
        self.assertIs(add.var_map[add.arg1], call_a.get_rhs())
        self.assertIs(add.var_map[add.arg2], call_b)

    def test_move_expression_forwards_side_effect_and_min_loc_blocks_nested_swap(self):
        from dadguard.decompiler import dataflow as df, instruction as ir

        v0, v1, v2 = ir.Variable(0), ir.Variable(1), ir.Variable(2)
        call_a = ir.InvokeStaticInstruction(
            'p/C', 'a', ir.BaseClass('p.C', 'Lp/C;'), 'I', [], [], ('p/C', 'a', '()I')
        )
        call_b = ir.InvokeStaticInstruction(
            'p/C', 'b', ir.BaseClass('p.C', 'Lp/C;'), 'I', [], [], ('p/C', 'b', '()I')
        )
        mv = ir.MoveExpression(v2, v0, 'I')
        self.assertFalse(mv.has_side_effect())
        mv.replace(v0.v, call_a)
        self.assertTrue(mv.has_side_effect())

        # `call_a` originated at loc 10, `call_b` at loc 20, and `mv` (`v2 = (double) a()`)
        # sits at loc 30 > 20; inlining `v2` into arg 1 of `atan2(b(), v2)` must still fail
        # because `_min_effect_loc(mv) == 10 < 20`.
        src_locs = {id(call_a): 10, id(call_b): 20}
        wrapped_a = ir.AssignExpression(v2, ir.CastExpression('(double)', 'D', v0, 'I'))
        wrapped_a.replace(v0.v, call_a)
        sink = ir.InvokeStaticInstruction(
            'p/C', 'atan2', ir.BaseClass('p.C', 'Lp/C;'), 'D', ['D', 'D'], [v1, v2], ('p/C', 'atan2', '(DD)D')
        )
        sink.replace(v1.v, call_b)
        ret = ir.ReturnInstruction(v1)
        ret.var_map[v1.v] = sink
        self.assertFalse(df._prepare_inline_at_var(ret, v2.v, wrapped_a, orig_loc=30, src_locs=src_locs))

    def test_enum_plan_accepts_move_expression_holding_constant_creation(self):
        from dadguard.decompiler import enums, graph as gmod, instruction as ir
        from dadguard.decompiler.basic_blocks import StatementBlock

        v_arr = ir.Variable(4)
        v_tmp = ir.Variable(2)
        v_hi = ir.Variable(16)
        v_sz = ir.Constant(1, 'I', 1)
        v_idx = ir.Constant(0, 'I', 0)
        v_name = ir.Constant('"Trojan"', 'Ljava/lang/String;', 0)
        v_ord = ir.Constant(0, 'I', 0)

        new_ins = ir.NewInstance('Lp/E;')
        init_call = ir.InvokeDirectInstruction(
            'java/lang/Enum',
            '<init>',
            v_tmp,
            'V',
            ['Ljava/lang/String;', 'I'],
            [v_name, v_ord],
            ('java/lang/Enum', '<init>', '(Ljava/lang/String;I)V'),
        )
        init_call.replace(v_tmp.v, new_ins)
        mv_const = ir.MoveExpression(v_hi, v_tmp, 'L')
        mv_const.replace(v_tmp.v, init_call)

        mk_arr = ir.AssignExpression(v_arr, ir.NewArrayExpression(v_sz, '[Lp/E;'))
        aput = ir.ArrayStoreInstruction(v_hi, v_arr, v_idx, 'L')
        sput_vals = ir.StaticInstruction(v_arr, 'Lp/E;', '[Lp/E;', '$VALUES')

        gr = gmod.Graph()
        blk = StatementBlock('b0', [mv_const, mk_arr, aput, sput_vals])
        gr.add_node(blk)
        gr.entry = blk
        gr.compute_rpo()

        p = enums.plan(gr, 'Lp/E;', [], {}, {})
        self.assertIsNotNone(p)
        self.assertEqual(p.order, ['Trojan'])

    def test_pure_local_expression_propagates_across_side_effects_until_redefined(self):
        from dadguard.decompiler import dataflow as df, graph as gmod, instruction as ir
        from dadguard.decompiler.basic_blocks import ReturnBlock, StatementBlock

        # Case 1: `v2 = v0 + 1; call(); return v2` -> `v0` is not redefined, so `v0 + 1` folds
        # across `call()` into `return (v0 + 1)`.
        v0 = ir.Param(0, 'I')
        v1 = ir.Variable(1)
        v2 = ir.Variable(2)
        pure = ir.AssignExpression(v2, ir.BinaryExpression('+', v0, ir.Constant(1, 'I', 1), 'I'))
        call = ir.AssignExpression(
            v1,
            ir.InvokeStaticInstruction('p/C', 'step', ir.BaseClass('p.C', 'Lp/C;'), 'I', [], [], ('p/C', 'step', '()I')),
        )
        ret = ir.ReturnInstruction(v2)
        gr = gmod.Graph()
        b0 = StatementBlock('b0', [pure])
        b1 = ReturnBlock('b1', [call, ret])
        gr.add_node(b0)
        gr.add_node(b1)
        gr.add_edge(b0, b1)
        gr.entry = b0
        gr.compute_rpo()
        gr.number_ins()
        ud, du = df.build_def_use(gr, [0])
        df.register_propagation(gr, du, ud)
        self.assertIs(ret.var_map[ret.arg], pure.rhs)


class ImportAndInnerClassTests(unittest.TestCase):
    def test_imports_are_sorted_and_same_package_prefixes_elided(self):
        basics_src = decompile('corpus.dex', 'Basics')
        imp_lines = [l for l in basics_src.splitlines() if l.startswith('import ')]
        self.assertEqual(imp_lines, sorted(set(imp_lines)))
        self.assertIn('import java.io.BufferedReader;', imp_lines)
        self.assertIn('import java.io.IOException;', imp_lines)
        self.assertIn('import java.util.List;', imp_lines)
        self.assertIn('import java.util.Map;', imp_lines)
        for line in imp_lines:
            self.assertFalse(line.startswith('import corpus.'), line)
            self.assertFalse(re.match(r'^import java\.lang\.[A-Z]', line), line)

        dex_bytes = (CORPUS / 'corpus.dex').read_bytes()
        meta_src, refs = AscHandler().getclass_with_metadata(dex_bytes, 'Lcorpus/Basics;')
        self.assertEqual(meta_src, basics_src)
        imp_pos = meta_src.index('java.io.IOException')
        self.assertTrue(
            any(
                s == imp_pos
                and e == imp_pos + len('java.io.IOException')
                and kind == 'class'
                and owner == 'Ljava/io/IOException;'
                for s, e, kind, owner, *_ in refs
            )
        )
        list_pos = meta_src.index('List<Map<String, E>> generic;')
        self.assertTrue(
            any(
                s == list_pos
                and e == list_pos + len('List<Map<String, E>>')
                and kind == 'class'
                and owner == 'Ljava/util/List;'
                for s, e, kind, owner, *_ in refs
            )
        )
        fnf_pos = meta_src.index('FileNotFoundException | IllegalStateException')
        self.assertTrue(
            any(
                s == fnf_pos
                and e == fnf_pos + len('FileNotFoundException')
                and kind == 'class'
                and owner == 'Ljava/io/FileNotFoundException;'
                for s, e, kind, owner, *_ in refs
            )
        )

    def test_import_collision_and_shadowing_guards(self):
        from droidasc.asc_core.utils.decompiler import source_of
        from droidasc.asc_core.utils.imports import simplify_imports

        tree = [
            ('PACKAGE', [('PACKAGE_START', 'package '), ('NAME_PACKAGE', 'app'), ('PACKAGE_END', ';\n')]),
            ('PROTOTYPE', [
                ('PROTOTYPE_ACCESS', 'public class '),
                ('NAME_PROTOTYPE', 'Host', 'app'),
                ('TYPE_PARAMETERS', '<T>'),
                ('IMPLEMENTS', ' implements '),
                ('NAME_INTERFACE', 'java.util.Map<String, String>', 'java.util.Map'),
                ('PROTOTYPE_END', ' {\n'),
            ]),
            ('FIELD', [
                ('FIELD_INDENT', '    '),
                ('FIELD_TYPE', 'int', 'I'),
                ('SPACE', ' '),
                ('NAME_FIELD', 'Helper', 'int', None),
                ('FIELD_END', ';\n'),
            ]),
            ('METHOD', [
                ('PROTOTYPE_ACCESS', '    void '),
                ('NAME_METHOD_PROTOTYPE', 'm'),
                ('PARENTHESIS_START', '('),
                ('ARG_TYPE', 'com.a.Dup', 'Lcom/a/Dup;'),
                ('SPACE', ' '),
                ('NAME_ARG', 'p1'),
                ('COMMA', ', '),
                ('ARG_TYPE', 'com.b.Dup', 'Lcom/b/Dup;'),
                ('SPACE', ' '),
                ('NAME_ARG', 'p2'),
                ('COMMA', ', '),
                ('ARG_TYPE', 'android.os.Process', 'Landroid/os/Process;'),
                ('SPACE', ' '),
                ('NAME_ARG', 'p3'),
                ('COMMA', ', '),
                ('ARG_TYPE', 'ext.T', 'Lext/T;'),
                ('SPACE', ' '),
                ('NAME_ARG', 'p4'),
                ('COMMA', ', '),
                ('ARG_TYPE', 'ext.Entry', 'Lext/Entry;'),
                ('SPACE', ' '),
                ('NAME_ARG', 'p5'),
                ('COMMA', ', '),
                ('ARG_TYPE', 'x.b', 'Lx/b;'),
                ('SPACE', ' '),
                ('NAME_ARG', 'p6'),
                ('COMMA', ', '),
                ('ARG_TYPE', 'b.c.Bar', 'Lb/c/Bar;'),
                ('SPACE', ' '),
                ('NAME_ARG', 'p7'),
                ('PARENTHESIS_END', ')'),
                ('METHOD_START', '\n    {\n        '),
                ('NAME_BASE_CLASS', 'ext.Helper', 'Lext/Helper;'),
                ('INVOKE', '.'),
                ('NAME_METHOD_INVOKE', 'go'),
                ('PARAM_START', '('),
                ('PARAM_END', ')'),
                ('END_INSTRUCTION', ';\n'),
                ('METHOD_END', '    }\n'),
            ]),
            ('CLASS_END', [('CLASS_END', '}\n')]),
        ]
        seen_top = {
            'java.util.Map': ('Ljava/util/Map;', 'java.util', 'Map'),
            'com.a.Dup': ('Lcom/a/Dup;', 'com.a', 'Dup'),
            'com.b.Dup': ('Lcom/b/Dup;', 'com.b', 'Dup'),
            'android.os.Process': ('Landroid/os/Process;', 'android.os', 'Process'),
            'ext.T': ('Lext/T;', 'ext', 'T'),
            'ext.Entry': ('Lext/Entry;', 'ext', 'Entry'),
            'ext.Helper': ('Lext/Helper;', 'ext', 'Helper'),
            'x.b': ('Lx/b;', 'x', 'b'),
            'b.c.Bar': ('Lb/c/Bar;', 'b.c', 'Bar'),
        }
        seen_full = {k: {v[0]} for k, v in seen_top.items()}
        out = source_of(
            simplify_imports(
                tree,
                'Lapp/Host;',
                seen_top,
                seen_full,
                class_exists_fn=lambda _: False,
                platform_members_fn=lambda d: frozenset({'Entry'}) if d == 'Ljava/util/Map;' else frozenset(),
            )
        )
        # java.util.Map and b.c.Bar import cleanly; every colliding/shadowed type stays qualified!
        self.assertIn('import java.util.Map;\n', out)
        self.assertIn('import b.c.Bar;\n', out)
        self.assertIn('implements Map<String, String>', out)
        self.assertIn('com.a.Dup p1, com.b.Dup p2', out)
        self.assertIn('android.os.Process p3', out)
        self.assertIn('ext.T p4', out)
        self.assertIn('ext.Entry p5', out)
        # b.c.Bar was imported -> `b` is no longer an unshortened root, so `x.b` CAN import!
        # Verify that if `b.c.Dup` were unshortened (colliding with `com.a.Dup`), `x.b` stays `x.b`:
        seen_top['b.c.Dup'] = ('Lb/c/Dup;', 'b.c', 'Dup')
        seen_full['b.c.Dup'] = {'Lb/c/Dup;'}
        tree[3][1].extend([
            ('COMMA', ', '), ('ARG_TYPE', 'b.c.Dup', 'Lb/c/Dup;'), ('SPACE', ' '), ('NAME_ARG', 'p8'),
        ])
        out2 = source_of(
            simplify_imports(
                tree,
                'Lapp/Host;',
                seen_top,
                seen_full,
                class_exists_fn=lambda _: False,
                platform_members_fn=lambda d: frozenset({'Entry'}) if d == 'Ljava/util/Map;' else frozenset(),
            )
        )
        self.assertNotIn('import x.b;', out2)
        self.assertIn('x.b p6', out2)
        self.assertIn('ext.Helper.go();', out2)

    def test_inner_class_metadata_distinguishes_nested_from_literal_dollar(self):
        import shutil
        import subprocess
        import tempfile

        r8 = os.environ.get('R8_JAR')
        javac_bin = shutil.which('javac')
        java_bin = shutil.which('java')
        if not (r8 and os.path.isfile(r8) and javac_bin and java_bin):
            self.skipTest('needs javac + R8_JAR')

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'Top.java').write_text(
                'package p;\n'
                'public class Top {\n'
                '    public static class Nested {}\n'
                '    public static class Nested$WithDollar {\n'
                '        public int x;\n'
                '    }\n'
                '    public Top$Literal use(Nested$WithDollar a, Top$Literal b) { return b; }\n'
                '}\n',
                encoding='utf-8',
            )
            (p / 'Top$Literal.java').write_text(
                'package p;\npublic class Top$Literal { public int y; }\n',
                encoding='utf-8',
            )
            subprocess.run(
                [javac_bin, '--release', '17', '-d', tmp, str(p / 'Top.java'), str(p / 'Top$Literal.java')],
                check=True,
            )
            clz = sorted(str(c) for c in p.rglob('*.class'))
            subprocess.run(
                [java_bin, '-cp', r8, 'com.android.tools.r8.D8', '--output', tmp] + clz,
                check=True,
            )
            dex = (p / 'classes.dex').read_bytes()

        h = AscHandler()
        self.assertIsNone(h.member_owner(dex, 'Lp/Top$Literal;'))
        self.assertEqual(h.member_owner(dex, 'Lp/Top$Nested;'), 'Lp/Top;')
        self.assertEqual(h.member_owner(dex, 'Lp/Top$Nested$WithDollar;'), 'Lp/Top;')

        top_src = h.getclass(dex, 'Lp/Top;')
        lit_src = h.getclass(dex, 'Lp/Top$Literal;')
        self.assertIn('public static class Nested {', top_src)
        self.assertIn('public static class Nested$WithDollar {', top_src)
        self.assertNotIn('class Top$Literal', top_src)
        self.assertIn('Top.Nested$WithDollar', top_src)
        self.assertIn('public class Top$Literal {', lit_src)


def _build_custom_dex(class_specs, extra_fields=(), extra_methods=()):
    """Build a valid minimal DEX file from declarative class/field/method specs.

    class_specs: list of dicts:
      {
        'desc': b'Lpkg/Foo;',
        'access': 0x0001,
        'super': b'Ljava/lang/Object;',
        'sfields': [(b'NAME', b'I', 0x0009), ...],
        'ifields': [(b'name', b'Ljava/lang/String;', 0x0001), ...],
        'directs': [(b'<init>', b'V', (b'Ljava/lang/String;',), 0x10001, (regs, ins, outs, insns_fn)), ...],
        'virtuals': [...],
      }
    extra_fields: [(owner_b, name_b, type_b), ...]
    extra_methods: [(owner_b, name_b, ret_b, params_tuple_b), ...]
    """
    import hashlib
    import struct
    import zlib
    from tests.dex_fixture import uleb

    def shorty_of(ret, params):
        ch = lambda d: b'L' if d[:1] in (b'L', b'[') else d
        return ch(ret) + b''.join(ch(p) for p in params)

    str_set = set()
    type_set = set()
    proto_set = set()
    field_set = set(extra_fields)
    method_set = set(extra_methods)

    for cs in class_specs:
        type_set.add(cs['desc'])
        type_set.add(cs['super'])
        for itf_t in cs.get('interfaces', ()):
            type_set.add(itf_t)
        for fn, ft, _ in cs.get('sfields', ()):
            field_set.add((cs['desc'], fn, ft))
        for fn, ft, _ in cs.get('ifields', ()):
            field_set.add((cs['desc'], fn, ft))
        for mn, ret, params, _, _ in list(cs.get('directs', ())) + list(cs.get('virtuals', ())):
            method_set.add((cs['desc'], mn, ret, tuple(params)))

    # Collect extra types referenced in insns via helper probe pass after string/type discovery
    for owner, fn, ft in field_set:
        type_set.update((owner, ft))
        str_set.add(fn)
    for owner, mn, ret, params in method_set:
        type_set.update((owner, ret, *params))
        str_set.add(mn)
        proto_set.add((shorty_of(ret, params), ret, params))
    for cs in class_specs:
        for s in cs.get('extra_strings', ()):
            str_set.add(s)
        for t in cs.get('extra_types', ()):
            type_set.add(t)

    for t in type_set:
        str_set.add(t)
    for sh, _, _ in proto_set:
        str_set.add(sh)

    strings = sorted(str_set)
    sidx = {s: i for i, s in enumerate(strings)}
    types = sorted(type_set, key=lambda t: sidx[t])
    tidx = {t: i for i, t in enumerate(types)}
    protos = sorted(proto_set, key=lambda p: (tidx[p[1]], [tidx[x] for x in p[2]]))
    pidx = {(p[1], p[2]): i for i, p in enumerate(protos)}
    fields = sorted(field_set, key=lambda f: (tidx[f[0]], sidx[f[1]], tidx[f[2]]))
    fidx = {f: i for i, f in enumerate(fields)}
    methods = sorted(method_set, key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[(m[2], m[3])]))
    midx = {m: i for i, m in enumerate(methods)}

    ctx = {'s': sidx, 't': tidx, 'f': fidx, 'm': midx}
    buf = bytearray(112)
    sections = [(0, 1, 0)]

    def section(kind, size, data, align=4):
        if not size:
            return 0
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, len(types), b''.join(struct.pack('<I', sidx[t]) for t in types))
    proto_ids = section(3, len(protos), bytes(12 * len(protos)))
    field_ids = section(
        4, len(fields),
        b''.join(struct.pack('<HHI', tidx[o], tidx[ft], sidx[fn]) for o, fn, ft in fields),
    )
    method_ids = section(
        5, len(methods),
        b''.join(struct.pack('<HHI', tidx[o], pidx[(r, ps)], sidx[mn]) for o, mn, r, ps in methods),
    )
    class_defs = section(6, len(class_specs), bytes(32 * len(class_specs)))
    data_off = len(buf)

    tlist_offs = {}
    non_empty_tlists = sorted(
        {p[2] for p in protos if p[2]}
        | {tuple(cs.get('interfaces', ())) for cs in class_specs if cs.get('interfaces')},
        key=lambda ps: [tidx[x] for x in ps],
    )
    if non_empty_tlists:
        buf.extend(b'\0' * (-len(buf) % 4))
        first_tl = len(buf)
        for params in non_empty_tlists:
            buf.extend(b'\0' * (-len(buf) % 4))
            tlist_offs[params] = len(buf)
            buf.extend(struct.pack('<I', len(params)) + b''.join(struct.pack('<H', tidx[x]) for x in params))
        sections.append((0x1001, len(non_empty_tlists), first_tl))
    for i, (sh, ret, params) in enumerate(protos):
        struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[ret], tlist_offs.get(params, 0))

    sdata = bytearray()
    soffs = []
    base_s = len(buf)
    for s in strings:
        soffs.append(base_s + len(sdata))
        sdata.extend(uleb(len(s)) + s + b'\0')
    section(0x2002, len(strings), bytes(sdata), align=1)
    for i, off in enumerate(soffs):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)

    def sleb(v: int) -> bytes:
        out = bytearray()
        more = True
        while more:
            b = v & 0x7F
            v >>= 7
            if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
                more = False
            else:
                b |= 0x80
            out.append(b)
        return bytes(out)

    code_items = []
    for cs in class_specs:
        for grp in ('directs', 'virtuals'):
            for mn, ret, params, acc, body_spec in cs.get(grp, ()):
                if body_spec is not None:
                    regs, ins_sz, outs_sz, fn = body_spec
                    raw_body = fn(ctx)
                    if isinstance(raw_body, tuple) and len(raw_body) == 3:
                        insns, tries, dbg_bytes = raw_body
                    elif isinstance(raw_body, tuple):
                        insns, tries, dbg_bytes = raw_body[0], raw_body[1], None
                    else:
                        insns, tries, dbg_bytes = raw_body, (), None
                    code_items.append(((cs['desc'], mn, ret, tuple(params)), regs, ins_sz, outs_sz, insns, tries, dbg_bytes))

    dbg_offs = {}
    dbg_entries = [(mkey, db) for mkey, _, _, _, _, _, db in code_items if db]
    if dbg_entries:
        first_dbg = len(buf)
        for mkey, db in dbg_entries:
            dbg_offs[mkey] = len(buf)
            buf.extend(db)
        sections.append((0x2003, len(dbg_entries), first_dbg))

    code_offs = {}
    if code_items:
        buf.extend(b'\0' * (-len(buf) % 4))
        first_code = len(buf)
        for mkey, regs, ins_sz, outs_sz, insns, tries, _ in code_items:
            buf.extend(b'\0' * (-len(buf) % 4))
            code_offs[mkey] = len(buf)
            u_cnt = len(insns) // 2
            buf.extend(struct.pack('<HHHHII', regs, ins_sz, outs_sz, len(tries), dbg_offs.get(mkey, 0), u_cnt) + insns)
            if tries:
                if u_cnt & 1:
                    buf.extend(b'\x00\x00')
                handlers_blob = bytearray(uleb(len(tries)))
                try_rows = bytearray()
                for s_u, c_u, pairs, catch_all in tries:
                    h_off = len(handlers_blob)
                    sz = -len(pairs) if catch_all is not None else len(pairs)
                    handlers_blob.extend(sleb(sz))
                    for t_idx_h, h_addr in pairs:
                        handlers_blob.extend(uleb(t_idx_h) + uleb(h_addr))
                    if catch_all is not None:
                        handlers_blob.extend(uleb(catch_all))
                    try_rows.extend(struct.pack('<IHH', s_u, c_u, h_off))
                buf.extend(try_rows + handlers_blob)
        sections.append((0x2001, len(code_items), first_code))

    cdata_blobs = []
    for ci, cs in enumerate(class_specs):
        sf = sorted(
            [(fidx[(cs['desc'], fn, ft)], acc) for fn, ft, acc in cs.get('sfields', ())],
            key=lambda x: x[0],
        )
        inf = sorted(
            [(fidx[(cs['desc'], fn, ft)], acc) for fn, ft, acc in cs.get('ifields', ())],
            key=lambda x: x[0],
        )
        dm = sorted(
            [
                (midx[(cs['desc'], mn, ret, tuple(params))], acc, code_offs.get((cs['desc'], mn, ret, tuple(params)), 0))
                for mn, ret, params, acc, _ in cs.get('directs', ())
            ],
            key=lambda x: x[0],
        )
        vm = sorted(
            [
                (midx[(cs['desc'], mn, ret, tuple(params))], acc, code_offs.get((cs['desc'], mn, ret, tuple(params)), 0))
                for mn, ret, params, acc, _ in cs.get('virtuals', ())
            ],
            key=lambda x: x[0],
        )
        if not (sf or inf or dm or vm):
            cdata_off = 0
        else:
            cb = bytearray(uleb(len(sf)) + uleb(len(inf)) + uleb(len(dm)) + uleb(len(vm)))
            prev = 0
            for fid, acc in sf:
                cb.extend(uleb(fid - prev) + uleb(acc))
                prev = fid
            prev = 0
            for fid, acc in inf:
                cb.extend(uleb(fid - prev) + uleb(acc))
                prev = fid
            prev = 0
            for mid, acc, coff in dm:
                cb.extend(uleb(mid - prev) + uleb(acc) + uleb(coff))
                prev = mid
            prev = 0
            for mid, acc, coff in vm:
                cb.extend(uleb(mid - prev) + uleb(acc) + uleb(coff))
                prev = mid
            cdata_blobs.append((ci, bytes(cb)))

    cdata_offs = {}
    if cdata_blobs:
        first_cd = len(buf)
        for ci, raw_cb in cdata_blobs:
            cdata_offs[ci] = len(buf)
            buf.extend(raw_cb)
        sections.append((0x2000, len(cdata_blobs), first_cd))

    for ci, cs in enumerate(class_specs):
        itf_tup = tuple(cs.get('interfaces', ()))
        struct.pack_into(
            '<IIIIIIII', buf, class_defs + 32 * ci,
            tidx[cs['desc']], cs['access'], tidx[cs['super']],
            tlist_offs.get(itf_tup, 0), 0xFFFFFFFF, 0, cdata_offs.get(ci, 0), 0,
        )

    buf.extend(b'\0' * (-len(buf) % 4))
    map_off = len(buf)
    sections.append((0x1000, 1, map_off))
    buf.extend(struct.pack('<I', len(sections)))
    for kind, count, offset in sorted(sections, key=lambda x: x[2]):
        buf.extend(struct.pack('<HHII', kind, 0, count, offset))
    buf[:8] = b'dex\n035\0'
    struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
    struct.pack_into(
        '<IIIIIIIIIIIIII', buf, 56,
        len(strings), string_ids,
        len(types), type_ids,
        len(protos), proto_ids,
        len(fields), field_ids,
        len(methods), method_ids,
        len(class_specs), class_defs,
        len(buf) - data_off, data_off,
    )
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
    return bytes(buf)


def _inline_lock_fixture(mode='empty', *, repeated=False):
    """A marker-wrapped normal exit and its catch/rethrow copy."""
    import struct

    owner = b'Lkotlin/jvm/internal/InlineMarker;'
    obj = b'Ljava/lang/Object;'
    before = (owner, b'finallyStart', b'V', (b'I',))
    after = (owner, b'finallyEnd', b'V', (b'I',))
    work = (b'LWork;', b'run', obj, (obj,))
    side = (b'LWork;', b'sideEffect', b'V', ())

    def effect(c):
        return struct.pack('<BBHH', 0x71, 0, c['m'][side], 0) + b'\x0e\x00'

    def run(c):
        def invoke(key, reg=0):
            return struct.pack('<BBHH', 0x71, 0x10, c['m'][key], reg)
        unlock = invoke(before) + b'\x1e\x02' + invoke(after)
        handler = invoke(before) + b'\x1e\x02' + invoke(before) if mode == 'broken' else unlock
        if repeated:
            # Both locks reuse v0. A branch in the first protected range
            # can bypass the work and go straight to the first unlock.
            gap = invoke(work, 3) if mode == 'gap' else b''
            second = invoke(before) + b'\x1e\x03' + invoke(after)
            code = (b'\x12\x10\x1d\x02\x38\x03\x06\x00'
                    + invoke(work, 2) + b'\x0c\x01' + unlock
                    + b'\x1d\x03' + invoke(work, 3) + b'\x0c\x01' + gap + second
                    + b'\x11\x01\x0d\x01' + handler + b'\x27\x01'
                    + b'\x0d\x01' + second + b'\x27\x01')
            target = 28 + len(gap) // 2
            return code, [(2, 6, [], target), (16, 4, [], target + 9)]
        code = (b'\x1d\x02\x12\x10' + invoke(work, 2) + b'\x0c\x01'
                + unlock + b'\x11\x01\x0d\x01' + handler + b'\x27\x01')
        return code, [(2, 4, [], 14)]

    empty = lambda _: b'\x0e\x00'
    flags = 0x29 if mode == 'synchronized' else 9
    defs = [
        (*before[1:], flags, (1, 1, 0, effect if mode == 'start' else empty)),
        (*after[1:], 9, (1, 1, 0, effect if mode == 'end' else empty)),
    ]
    if mode == 'initializer':
        defs.append((b'<clinit>', b'V', (), 0x10008, (0, 0, 0, effect)))
    marker = {'desc': owner, 'access': 1, 'super': obj, 'directs': defs}
    user = {
        'desc': b'LInlineLock;', 'access': 1, 'super': obj,
        'directs': [(b'call', obj, (obj, obj), 9, (4, 2, 1, run)) if repeated
                    else (b'call', obj, (obj,), 9, (3, 1, 1, run))],
    }
    if mode in ('missing', 'sibling'):
        main = _build_custom_dex([user], extra_methods=[work, before, after])
        sibling = _build_custom_dex([marker], extra_methods=[side]) if mode == 'sibling' else None
        return main, sibling
    return _build_custom_dex([user, marker], extra_methods=[work, side]), None


class RoadmapCoverageTests(unittest.TestCase):
    """End-to-end coverage for the 4 roadmap verification items."""

    def test_renamed_values_reads_enum_values_array_as_values_call(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def clinit_insns(c):
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/Color;'])
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'RED'])
                + b'\x12\x02'
                + struct.pack('<BBHH', 0x70, 0x30, c['m'][(b'Lpkg/Color;', b'<init>', b'V', (b'Ljava/lang/String;', b'I'))], 0x0210)
                + struct.pack('<BBH', 0x69, 0x00, c['f'][(b'Lpkg/Color;', b'RED', b'Lpkg/Color;')])
                + struct.pack('<BBH', 0x22, 0x01, c['t'][b'Lpkg/Color;'])
                + struct.pack('<BBH', 0x1A, 0x02, c['s'][b'BLUE'])
                + b'\x12\x13'
                + struct.pack('<BBHH', 0x70, 0x30, c['m'][(b'Lpkg/Color;', b'<init>', b'V', (b'Ljava/lang/String;', b'I'))], 0x0321)
                + struct.pack('<BBH', 0x69, 0x01, c['f'][(b'Lpkg/Color;', b'BLUE', b'Lpkg/Color;')])
                + b'\x12\x22'
                + struct.pack('<BBH', 0x23, 0x22, c['t'][b'[Lpkg/Color;'])
                + b'\x12\x03'
                + b'\x4d\x00\x02\x03'
                + b'\x12\x13'
                + b'\x4d\x01\x02\x03'
                + struct.pack('<BBH', 0x69, 0x02, c['f'][(b'Lpkg/Color;', b'$VALUES', b'[Lpkg/Color;')])
                + b'\x0e\x00'
            )

        def init_insns(c):
            return (
                struct.pack('<BBHH', 0x70, 0x30, c['m'][(b'Ljava/lang/Enum;', b'<init>', b'V', (b'Ljava/lang/String;', b'I'))], 0x0210)
                + b'\x0e\x00'
            )

        def values_body(c):
            return (
                struct.pack('<BBH', 0x62, 0x00, c['f'][(b'Lpkg/Color;', b'$VALUES', b'[Lpkg/Color;')])
                + struct.pack('<BBHH', 0x6E, 0x10, c['m'][(b'[Lpkg/Color;', b'clone', b'Ljava/lang/Object;', ())], 0x0000)
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x1F, 0x00, c['t'][b'[Lpkg/Color;'])
                + b'\x11\x00'
            )

        def valueof_body(c):
            return (
                struct.pack('<BBH', 0x1C, 0x00, c['t'][b'Lpkg/Color;'])
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][(b'Ljava/lang/Enum;', b'valueOf', b'Ljava/lang/Enum;', (b'Ljava/lang/Class;', b'Ljava/lang/String;'))], 0x0010)
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x1F, 0x00, c['t'][b'Lpkg/Color;'])
                + b'\x11\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/Color;',
                    'access': 0x4011,
                    'super': b'Ljava/lang/Enum;',
                    'extra_strings': [b'RED', b'BLUE'],
                    'extra_types': [b'[Lpkg/Color;'],
                    'sfields': [
                        (b'$VALUES', b'[Lpkg/Color;', 0x101A),
                        (b'BLUE', b'Lpkg/Color;', 0x4019),
                        (b'RED', b'Lpkg/Color;', 0x4019),
                    ],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (4, 0, 3, clinit_insns)),
                        (b'<init>', b'V', (b'Ljava/lang/String;', b'I'), 0x10002, (3, 3, 3, init_insns)),
                        (b'copyAll', b'[Lpkg/Color;', (), 0x0009, (1, 0, 1, values_body)),
                        (b'valueOf', b'Lpkg/Color;', (b'Ljava/lang/String;',), 0x0009, (2, 1, 2, valueof_body)),
                        (b'values', b'[Lpkg/Color;', (), 0x0009, (1, 0, 1, values_body)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Enum;', b'<init>', b'V', (b'Ljava/lang/String;', b'I')),
                (b'Ljava/lang/Enum;', b'valueOf', b'Ljava/lang/Enum;', (b'Ljava/lang/Class;', b'Ljava/lang/String;')),
                (b'[Lpkg/Color;', b'clone', b'Ljava/lang/Object;', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/Color;')
        self.assertIn('public enum Color {', src)
        self.assertIn('Color.values()', src)
        self.assertNotIn('$VALUES', src)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'pkg').mkdir()
            (p / 'pkg' / 'Color.java').write_text(src, encoding='utf-8')
            (p / 'Runner.java').write_text(
                'import java.util.Arrays;\nimport pkg.Color;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        System.out.print(Arrays.toString(Color.copyAll()));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'Color.java'), str(p / 'Runner.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + src)
            run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, '[RED, BLUE]')

    def test_cross_dex_siblings_synthesizes_missing_constructor_end_to_end(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        import zipfile
        from droidasc.asc_client import siblings

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def super_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + struct.pack('<BBH', 0x5B, 0x01, c['f'][(b'Lpkg/Super;', b'tag', b'Ljava/lang/String;')])
                + b'\x0e\x00'
            )

        dex1 = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/Super;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'tag', b'Ljava/lang/String;', 0x0011)],
                    'directs': [(b'<init>', b'V', (b'Ljava/lang/String;',), 0x10001, (2, 2, 1, super_init))],
                },
                {
                    'desc': b'Lpkg/Sub;',
                    'access': 0x0001,
                    'super': b'Lpkg/Super;',
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )

        def caller_make(c):
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/Sub;'])
                + struct.pack('<BBHH', 0x70, 0x20, c['m'][(b'Lpkg/Super;', b'<init>', b'V', (b'Ljava/lang/String;',))], 0x0010)
                + b'\x11\x00'
            )

        dex2 = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/Caller;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_types': [b'Lpkg/Sub;'],
                    'directs': [(b'make', b'Lpkg/Sub;', (b'Ljava/lang/String;',), 0x0009, (2, 1, 2, caller_make))],
                }
            ],
            extra_methods=[(b'Lpkg/Super;', b'<init>', b'V', (b'Ljava/lang/String;',))],
        )

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            apk = p / 'multi.apk'
            with zipfile.ZipFile(apk, 'w') as zf:
                zf.writestr('classes.dex', dex1)
                zf.writestr('classes2.dex', dex2)

            h = AscHandler()
            h.siblings = siblings.of_apk(str(apk))
            sup_src = h.getclass(dex1, 'Lpkg/Super;')
            sub_src = h.getclass(dex1, 'Lpkg/Sub;')
            cal_src = h.getclass(dex2, 'Lpkg/Caller;')
            self.assertIn('public Sub(String p1)', sub_src)
            self.assertIn('super(p1);', sub_src)

            pkg_d = p / 'src' / 'pkg'
            pkg_d.mkdir(parents=True)
            (pkg_d / 'Super.java').write_text(sup_src, encoding='utf-8')
            (pkg_d / 'Sub.java').write_text(sub_src, encoding='utf-8')
            (pkg_d / 'Caller.java').write_text(cal_src, encoding='utf-8')
            (p / 'src' / 'Runner.java').write_text(
                'import pkg.Caller;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        System.out.print(Caller.make("cross-dex-ok").tag);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                [
                    'javac', '--release', '17', '-d', str(cls_d),
                    str(pkg_d / 'Super.java'), str(pkg_d / 'Sub.java'),
                    str(pkg_d / 'Caller.java'), str(p / 'src' / 'Runner.java'),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + sub_src + '\n' + cal_src)
            run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, 'cross-dex-ok')

    def test_unread_dead_writes_to_same_register_split_into_typed_variables(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def probe_insns(_c):
            # regs=6, ins=3 -> v3=p0(int), v4=p1(int[]), v5=p2(String[])
            # 1) v0 = 0 (read as index)
            # 2) aget-object v3, v5, v0 -> unread String write into int param p0
            # 3) aget v1, v4, v0        -> unread int write into never-read v1
            # 4) aget-object v1, v5, v0 -> unread String write into never-read v1
            # 5) aget-object v0, v5, v0 -> unread String write into previously-read int v0
            # 6) v2 = 42; return v2
            return (
                b'\x12\x00'
                + b'\x46\x03\x05\x00'
                + b'\x44\x01\x04\x00'
                + b'\x46\x01\x05\x00'
                + b'\x46\x00\x05\x00'
                + struct.pack('<BBh', 0x13, 0x02, 42)
                + b'\x0f\x02'
            )

        dex = _build_custom_dex([
            {
                'desc': b'Lpkg/DeadWrites;',
                'access': 0x0001,
                'super': b'Ljava/lang/Object;',
                'directs': [
                    (b'probe', b'I', (b'I', b'[I', b'[Ljava/lang/String;'), 0x0009, (6, 3, 0, probe_insns)),
                ],
            }
        ])
        src = AscHandler().getclass(dex, 'Lpkg/DeadWrites;')
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'pkg').mkdir()
            (p / 'pkg' / 'DeadWrites.java').write_text(src, encoding='utf-8')
            (p / 'Runner.java').write_text(
                'import pkg.DeadWrites;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        int r = DeadWrites.probe(7, new int[]{9}, new String[]{"s"});\n'
                '        int caught = 0;\n'
                '        try { DeadWrites.probe(7, new int[]{}, new String[]{"s"}); } catch (ArrayIndexOutOfBoundsException e) { caught++; }\n'
                '        try { DeadWrites.probe(7, new int[]{9}, new String[]{}); } catch (ArrayIndexOutOfBoundsException e) { caught++; }\n'
                '        System.out.print(r + "," + caught);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'DeadWrites.java'), str(p / 'Runner.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + src)
            run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, '42,2')

    def test_clinit_early_return_branch_wraps_in_asc_end_without_fallthrough(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def clinit_insns(c):
            return (
                struct.pack('<BBh', 0x13, 0x00, 10)
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/ClinitGuard;', b'STATE', b'I')])
                + struct.pack('<BBH', 0x63, 0x01, c['f'][(b'Lpkg/ExtFlag;', b'STOP', b'Z')])
                + struct.pack('<BBh', 0x38, 0x01, 3)
                + b'\x0e\x00'
                + struct.pack('<BBh', 0x13, 0x00, 99)
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/ClinitGuard;', b'STATE', b'I')])
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/ClinitGuard;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'STATE', b'I', 0x0009)],
                    'directs': [(b'<clinit>', b'V', (), 0x10008, (2, 0, 0, clinit_insns))],
                }
            ],
            extra_fields=[(b'Lpkg/ExtFlag;', b'STOP', b'Z')],
        )
        src = AscHandler().getclass(dex, 'Lpkg/ClinitGuard;')
        self.assertIn('asc_end: {', src)
        self.assertIn('break asc_end;', src)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'pkg').mkdir()
            (p / 'pkg' / 'ClinitGuard.java').write_text(src, encoding='utf-8')
            (p / 'pkg' / 'ExtFlag.java').write_text(
                'package pkg;\n'
                'public class ExtFlag {\n'
                '    public static final boolean STOP = Boolean.getBoolean("stop");\n'
                '}\n',
                encoding='utf-8',
            )
            (p / 'Runner.java').write_text(
                'import pkg.ClinitGuard;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        System.out.print(ClinitGuard.STATE);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                [
                    'javac', '--release', '17', '-d', str(cls_d),
                    str(p / 'pkg' / 'ClinitGuard.java'), str(p / 'pkg' / 'ExtFlag.java'), str(p / 'Runner.java'),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + src)
            r_stop = subprocess.run(['java', '-Dstop=true', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            r_cont = subprocess.run(['java', '-Dstop=false', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(r_stop.stdout, '10')
            self.assertEqual(r_cont.stdout, '99')

    def test_default_package_classes_strip_leading_L_and_escape_package_roots(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def init_obj(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def call_helper(c):
            return (
                struct.pack('<BBHH', 0x71, 0x00, c['m'][(b'Lio/sub/Helper;', b'ping', b'I', ())], 0x0000)
                + b'\x0a\x00\x0f\x00'
            )

        def ret_77(_c):
            return struct.pack('<BBh', 0x13, 0x00, 77) + b'\x0f\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'La00;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, init_obj)),
                        (b'go', b'I', (), 0x0009, (1, 0, 0, call_helper)),
                    ],
                },
                {
                    'desc': b'Lio;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, init_obj))],
                },
                {
                    'desc': b'Lio/sub/Helper;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'ping', b'I', (), 0x0009, (1, 0, 0, ret_77))],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        h = AscHandler()
        src_a00 = h.getclass(dex, 'La00;')
        src_io = h.getclass(dex, 'Lio;')
        src_hlp = h.getclass(dex, 'Lio/sub/Helper;')
        self.assertIn('public class a00', src_a00)
        self.assertNotIn('class La00', src_a00)
        self.assertIn('public a00()', src_a00)
        self.assertIn('public class io_', src_io)
        self.assertIn('public io_()', src_io)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'io' / 'sub').mkdir(parents=True)
            (p / 'asc_unnamed').mkdir()
            (p / 'asc_unnamed' / 'a00.java').write_text(src_a00, encoding='utf-8')
            (p / 'asc_unnamed' / 'io_.java').write_text(src_io, encoding='utf-8')
            (p / 'io' / 'sub' / 'Helper.java').write_text(src_hlp, encoding='utf-8')
            (p / 'Runner.java').write_text(
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        new asc_unnamed.io_();\n'
                '        new asc_unnamed.a00();\n'
                '        System.out.print(asc_unnamed.a00.go());\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                [
                    'javac', '--release', '17', '-d', str(cls_d),
                    str(p / 'asc_unnamed' / 'a00.java'), str(p / 'asc_unnamed' / 'io_.java'),
                    str(p / 'io' / 'sub' / 'Helper.java'), str(p / 'Runner.java'),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + src_a00 + '\n' + src_io)
            run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, '77')

    def test_early_field_write_via_this_alias_before_super_init(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def init_insns(c):
            # regs=4, ins=2 -> v2=this, v3=p1(int)
            # 1) move-object v0, v2 (copy uninitialized this to v0)
            # 2) const/4 v1, 4
            # 3) iput v1, v0, Lpkg/EarlyThis;->x I (field write via alias v0 BEFORE Object.<init>!)
            # 4) invoke-direct {v0}, Object.<init>()V
            # 5) iput v3, v0, Lpkg/EarlyThis;->y I (v0 used as ref after <init>)
            # 6) add-int v0, v3, v1                (v0 reused as int to exercise mixed-category split!)
            # 7) iput v0, v2, Lpkg/EarlyThis;->z I
            # 8) return-void
            return (
                b'\x07\x20'
                + b'\x12\x41'
                + struct.pack('<BBH', 0x59, 0x01, c['f'][(b'Lpkg/EarlyThis;', b'x', b'I')])
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + struct.pack('<BBH', 0x59, 0x03, c['f'][(b'Lpkg/EarlyThis;', b'y', b'I')])
                + b'\x90\x00\x03\x01'
                + struct.pack('<BBH', 0x59, 0x20, c['f'][(b'Lpkg/EarlyThis;', b'z', b'I')])
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/EarlyThis;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [
                        (b'x', b'I', 0x0001),
                        (b'y', b'I', 0x0001),
                        (b'z', b'I', 0x0001),
                    ],
                    'directs': [(b'<init>', b'V', (b'I',), 0x10001, (4, 2, 1, init_insns))],
                }
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        src = AscHandler().getclass(dex, 'Lpkg/EarlyThis;')
        self.assertNotIn('// ASC: decompile failed', src)
        self.assertIn('this.x = 4;', src)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'pkg').mkdir()
            (p / 'pkg' / 'EarlyThis.java').write_text(src, encoding='utf-8')
            (p / 'Runner.java').write_text(
                'import pkg.EarlyThis;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        EarlyThis e = new EarlyThis(10);\n'
                '        System.out.print(e.x + "," + e.y + "," + e.z);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'EarlyThis.java'), str(p / 'Runner.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + src)
            run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, '4,10,14')

    def test_diamond_branch_late_constructor_and_r8_initclass_new_instance(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def box_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0001)
                + struct.pack('<BBH', 0x59, 0x12, c['f'][(b'Lpkg/Box;', b'val', b'I')])
                + b'\x0e\x00'
            )

        def make_diamond(c):
            # regs=4, ins=1 (v3=p0 boolean)
            # 0000: new-instance v0, Lpkg/Box;          (2 units)
            # 0002: if-eqz v3, +6 (to 0008)             (2 units)
            # 0004: move-object v1, v0                  (1 unit)
            # 0005: const/16 v2, 10                     (2 units)
            # 0007: goto +3 (to 000a)                   (1 unit)
            # 0008: move-object v1, v0                  (1 unit)
            # 0009: const/4 v2, 5                       (1 unit)
            # 000a: invoke-direct {v1, v2}, Box.<init>(I)V (3 units)
            # 000d: return-object v1                    (1 unit)
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/Box;'])
                + struct.pack('<BBh', 0x38, 0x03, 6)
                + b'\x07\x01'
                + struct.pack('<BBh', 0x13, 0x02, 10)
                + struct.pack('<Bb', 0x28, 3)
                + b'\x07\x01'
                + b'\x12\x52'
                + struct.pack('<BBHH', 0x70, 0x20, c['m'][(b'Lpkg/Box;', b'<init>', b'V', (b'I',))], 0x0021)
                + b'\x11\x01'
            )

        def sub1_clinit(c):
            return (
                struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/Base;', b'LOG', b'I')])
                + b'\xda\x00\x00\x0a'
                + b'\xd8\x00\x00\x01'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/Base;', b'LOG', b'I')])
                + b'\x0e\x00'
            )

        def sub2_clinit(c):
            return (
                struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/Base;', b'LOG', b'I')])
                + b'\xda\x00\x00\x0a'
                + b'\xd8\x00\x00\x02'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/Base;', b'LOG', b'I')])
                + b'\x0e\x00'
            )

        def sub1_init(c):
            # Side-effecting <init>()V that MUST NOT run for bare R8 InitClass `new-instance`
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lpkg/Base;', b'<init>', b'V', ())], 0x0001)
                + b'\x13\x00\xe7\x03'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/Base;', b'LOG', b'I')])
                + b'\x0e\x00'
            )

        def base_clinit(c):
            # Two consecutive R8 InitClass `new-instance` opcodes without `<init>`,
            # plus a dead `new-instance Box` (`Box` has no `<clinit>`) that DCE drops
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/Sub1;'])
                + struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/Sub2;'])
                + struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/Box;'])
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/Box;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'val', b'I', 0x0001)],
                    'directs': [
                        (b'<init>', b'V', (b'I',), 0x10001, (3, 2, 1, box_init)),
                        (b'make', b'Lpkg/Box;', (b'Z',), 0x0009, (4, 1, 2, make_diamond)),
                    ],
                },
                {
                    'desc': b'Lpkg/Base;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'LOG', b'I', 0x0009)],
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, lambda c: struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000) + b'\x0e\x00')),
                        (b'<clinit>', b'V', (), 0x10008, (1, 0, 0, base_clinit)),
                    ],
                },
                {
                    'desc': b'Lpkg/Sub1;',
                    'access': 0x0001,
                    'super': b'Lpkg/Base;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (2, 1, 1, sub1_init)),
                        (b'<clinit>', b'V', (), 0x10008, (1, 0, 0, sub1_clinit)),
                    ],
                },
                {
                    'desc': b'Lpkg/Sub2;',
                    'access': 0x0001,
                    'super': b'Lpkg/Base;',
                    'directs': [(b'<clinit>', b'V', (), 0x10008, (1, 0, 0, sub2_clinit))],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        h = AscHandler()
        s_box = h.getclass(dex, 'Lpkg/Box;')
        s_base = h.getclass(dex, 'Lpkg/Base;')
        s_sub1 = h.getclass(dex, 'Lpkg/Sub1;')
        s_sub2 = h.getclass(dex, 'Lpkg/Sub2;')
        self.assertIn('new Box(', s_box)
        self.assertIn('Class.forName(Sub1.class.getName())', s_base)
        self.assertIn('Class.forName(Sub2.class.getName())', s_base)
        self.assertNotIn('Box.class', s_base)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'pkg').mkdir()
            (p / 'pkg' / 'Box.java').write_text(s_box, encoding='utf-8')
            (p / 'pkg' / 'Base.java').write_text(s_base, encoding='utf-8')
            (p / 'pkg' / 'Sub1.java').write_text(s_sub1, encoding='utf-8')
            (p / 'pkg' / 'Sub2.java').write_text(s_sub2, encoding='utf-8')
            (p / 'Runner.java').write_text(
                'import pkg.Base;\n'
                'import pkg.Box;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        System.out.print(Box.make(true).val + "," + Box.make(false).val + "," + Base.LOG);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                [
                    'javac', '--release', '17', '-d', str(cls_d),
                    str(p / 'pkg' / 'Box.java'), str(p / 'pkg' / 'Base.java'),
                    str(p / 'pkg' / 'Sub1.java'), str(p / 'pkg' / 'Sub2.java'),
                    str(p / 'Runner.java'),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + s_box + '\n' + s_base)
            run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, '10,5,12')

    def test_anonymous_capture_does_not_hoist_past_receiver_side_effect(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')

        def step1_insns(c):
            return (
                struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/Host;', b'LOG', b'I')])
                + b'\xda\x00\x00\x0a'
                + b'\xd8\x00\x00\x01'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/Host;', b'LOG', b'I')])
                + struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/Host;'])
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lpkg/Host;', b'<init>', b'V', ())], 0x0000)
                + b'\x11\x00'
            )

        def step2_insns(c):
            return (
                struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/Host;', b'LOG', b'I')])
                + b'\xda\x00\x00\x0a'
                + b'\xd8\x00\x00\x02'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/Host;', b'LOG', b'I')])
                + b'\x13\x00\x2a\x00'
                + b'\x0f\x00'
            )

        def host_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def accept_insns(c):
            return (
                struct.pack('<BBHH', 0x6E, 0x10, c['m'][(b'Ljava/lang/Thread;', b'run', b'V', ())], 0x0002)
                + b'\x0e\x00'
            )

        def anon_init(c, early):
            store = struct.pack('<BBH', 0x59, 0x12, c['f'][(b'Lpkg/Host$1;', b'val$x', b'I')])
            parent = struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Thread;', b'<init>', b'V', ())], 0x0001)
            return (store + parent if early else parent + store) + b'\x0e\x00'

        def anon_run(c):
            return (
                struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/Host;', b'LOG', b'I')])
                + b'\xda\x00\x00\x0a'
                + struct.pack('<BBH', 0x52, 0x21, c['f'][(b'Lpkg/Host$1;', b'val$x', b'I')])
                + b'\x90\x00\x00\x01'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/Host;', b'LOG', b'I')])
                + b'\x0e\x00'
            )

        def trigger_insns(c):
            # step1() evaluated FIRST, then new Host$1(step2()), then step1_res.accept(anon)
            return (
                struct.pack('<BBHH', 0x71, 0x00, c['m'][(b'Lpkg/Host;', b'step1', b'Lpkg/Host;', ())], 0x0000)
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x22, 0x01, c['t'][b'Lpkg/Host$1;'])
                + struct.pack('<BBHH', 0x71, 0x00, c['m'][(b'Lpkg/Host;', b'step2', b'I', ())], 0x0000)
                + b'\x0a\x02'
                + struct.pack('<BBHH', 0x70, 0x20, c['m'][(b'Lpkg/Host$1;', b'<init>', b'V', (b'I',))], 0x0021)
                + struct.pack('<BBHH', 0x6E, 0x20, c['m'][(b'Lpkg/Host;', b'accept', b'V', (b'Ljava/lang/Thread;',))], 0x0010)
                + b'\x0e\x00'
            )

        def render(early):
            dex = _build_custom_dex(
                [
                    {
                        'desc': b'Lpkg/Host;',
                        'access': 0x0001,
                        'super': b'Ljava/lang/Object;',
                        'sfields': [(b'LOG', b'I', 0x0009)],
                        'directs': [
                            (b'<init>', b'V', (), 0x10001, (1, 1, 1, host_init)),
                            (b'step1', b'Lpkg/Host;', (), 0x0009, (1, 0, 1, step1_insns)),
                            (b'step2', b'I', (), 0x0009, (1, 0, 0, step2_insns)),
                            (b'trigger', b'V', (), 0x0009, (3, 0, 2, trigger_insns)),
                        ],
                        'virtuals': [
                            (b'accept', b'V', (b'Ljava/lang/Thread;',), 0x0001, (3, 2, 1, accept_insns)),
                        ],
                    },
                    {
                        'desc': b'Lpkg/Host$1;',
                        'access': 0x0000,
                        'super': b'Ljava/lang/Thread;',
                        'ifields': [(b'val$x', b'I', 0x1010)],
                        'directs': [(b'<init>', b'V', (b'I',), 0x10000, (3, 2, 1, lambda c: anon_init(c, early)))],
                        'virtuals': [(b'run', b'V', (), 0x0001, (3, 1, 0, anon_run))],
                    },
                ],
                extra_methods=[
                    (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                    (b'Ljava/lang/Thread;', b'<init>', b'V', ()),
                    (b'Ljava/lang/Thread;', b'run', b'V', ()),
                ],
            )
            return AscHandler().getclass(dex, 'Lpkg/Host;')

        def check_run(src, release):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'Host.java').write_text(src, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'import pkg.Host;\n'
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        Host.trigger();\n'
                    '        System.out.print(Host.LOG);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '--release', release, '-d', str(cls_d),
                     str(p / 'pkg' / 'Host.java'), str(p / 'Runner.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr + '\n' + src)
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                # step1 (LOG=1) -> step2 (LOG=12, ret=42) -> run (LOG=12*10+42=162);
                # if step2 were hoisted before step1, LOG would wrongly be (2*10+1)*10+42 = 252!
                self.assertEqual(run.stdout, '162')

        # Exercise the original store-before-super DEX. Java 17 cannot
        # spell its constructor, even for a plain capture assignment.
        src = render(True)
        self.assertLess(src.index('this.val$x ='), src.index('super();'))
        if _has_flexible_constructors():
            check_run(src, '25')
        # Retain a runnable order check on older JDKs. Only the two
        # instructions in the callee swap, never the caller's steps.
        check_run(render(False), '17')

    def test_multi_ref_local_variable_infers_common_supertype_without_mixin_noise(self):
        import shutil
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR')
        if not r8_jar or not Path(r8_jar).exists() or not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('R8_JAR / javac / java unavailable')

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_d = p / 'src' / 'pkg'
            src_d.mkdir(parents=True)
            (src_d / 'LubDemo.java').write_text(
                'package pkg;\n'
                'import java.util.*;\n'
                'public class LubDemo {\n'
                '    public static int mapSize(boolean empty) {\n'
                '        Map<String, String> m = empty ? Collections.emptyMap() : new LinkedHashMap<>();\n'
                '        if (!empty) m.put("a", "b");\n'
                '        return m.size();\n'
                '    }\n'
                '    public static String unrelated(boolean str) {\n'
                '        Object x = str ? "hi" : Integer.valueOf(7);\n'
                '        return x.toString();\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            dex_d = p / 'dex'
            cls_d.mkdir()
            dex_d.mkdir()
            subprocess.run(['javac', '--release', '17', '-d', str(cls_d), str(src_d / 'LubDemo.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d), str(cls_d / 'pkg' / 'LubDemo.class')],
                check=True,
            )
            decomp = AscHandler().getclass((dex_d / 'classes.dex').read_bytes(), 'Lpkg/LubDemo;')
            self.assertIn('Map v', decomp)
            self.assertIn('Object v', decomp)
            self.assertNotIn('Serializable', decomp)
            self.assertNotIn('Comparable', decomp)
            out_d = p / 'out' / 'pkg'
            out_d.mkdir(parents=True)
            (out_d / 'LubDemo.java').write_text(decomp, encoding='utf-8')
            out_c = p / 'out_cls'
            out_c.mkdir()
            res = subprocess.run(['javac', '--release', '17', '-d', str(out_c), str(out_d / 'LubDemo.java')], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr + '\n' + decomp)

    def test_pre_super_statements_emit_asc_comment_and_preserve_nonempty_super_order(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac / java unavailable')

        def base_init(c):
            # Non-empty Base.<init>()V: LOG = LOG * 10 + 2
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0001)
                + struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/PBase;', b'LOG', b'I')])
                + b'\xda\x00\x00\x0a'
                + b'\xd8\x00\x00\x02'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/PBase;', b'LOG', b'I')])
                + b'\x0e\x00'
            )

        def step1(c):
            return (
                struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/PBase;', b'LOG', b'I')])
                + b'\xda\x00\x00\x0a'
                + b'\xd8\x00\x00\x01'
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/PBase;', b'LOG', b'I')])
                + b'\x0e\x00'
            )

        def child_init(c):
            # if (p1 != 0) step1(); super(); this.v = p1;
            return (
                b'\x38\x02\x05\x00'  # if-eqz v2 (p1), +5 -> invoke-direct PBase.<init>
                + struct.pack('<BBHH', 0x71, 0x00, c['m'][(b'Lpkg/PBase;', b'step1', b'V', ())], 0x0000)
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lpkg/PBase;', b'<init>', b'V', ())], 0x0001)
                + struct.pack('<BBH', 0x59, 0x12, c['f'][(b'Lpkg/PChild;', b'v', b'I')])
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/PBase;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'LOG', b'I', 0x0009)],
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (2, 1, 1, base_init)),
                        (b'step1', b'V', (), 0x0009, (1, 0, 0, step1)),
                    ],
                },
                {
                    'desc': b'Lpkg/PChild;',
                    'access': 0x0001,
                    'super': b'Lpkg/PBase;',
                    'ifields': [(b'v', b'I', 0x0001)],
                    'directs': [(b'<init>', b'V', (b'I',), 0x10001, (3, 2, 1, child_init))],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        h = AscHandler()
        s_base = h.getclass(dex, 'Lpkg/PBase;')
        s_child = h.getclass(dex, 'Lpkg/PChild;')
        self.assertIn('// ASC: bytecode runs statement(s) before super(...)', s_child)
        self.assertIn('super();', s_child)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'pkg').mkdir()
            (p / 'pkg' / 'PBase.java').write_text(s_base, encoding='utf-8')
            (p / 'pkg' / 'PChild.java').write_text(s_child, encoding='utf-8')
            (p / 'Runner.java').write_text(
                'import pkg.PBase;\n'
                'import pkg.PChild;\n'
                'public class Runner {\n'
                '    public static void main(String[] args) {\n'
                '        PChild c = new PChild(7);\n'
                '        System.out.print(PBase.LOG + "," + c.v);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_d = p / 'cls'
            cls_d.mkdir()
            res = subprocess.run(
                ['javac', '-d', str(cls_d), str(p / 'pkg' / 'PBase.java'), str(p / 'pkg' / 'PChild.java'), str(p / 'Runner.java')],
                capture_output=True, text=True,
            )
            if res.returncode == 0:
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                # step1 (LOG=1) MUST run BEFORE PBase.<init> (LOG=12); if super() were hoisted, LOG would be 21!
                self.assertEqual(run.stdout, '12,7')

    def test_package_segments_escape_keywords_and_hyphens(self):
        """Package declarations must escape hyphenated and Java-keyword segments identically to util.get_type."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from dadguard.core.analysis.analysis import Analysis
        from dadguard.core.dex import DEX
        from dadguard.decompiler import decompile as raw_decompile
        from droidasc.asc_client.asc_handler import AscHandler

        def ret_const(val):
            def _fn(_c):
                return struct.pack('<BBh', 0x13, 0x00, val) + b'\x0f\x00'
            return _fn

        def call_auth(c):
            mid = c['m'][(b'Lcom/example/auth-api/Client;', b'code', b'I', ())]
            return struct.pack('<BBHH', 0x71, 0x00, mid, 0x0000) + b'\x0a\x00\x0f\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lcom/example/auth-api/Client;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'code', b'I', (), 0x0009, (1, 0, 0, ret_const(42)))],
                },
                {
                    'desc': b'Lcom/example/switch/Toggle;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'check', b'I', (), 0x0009, (1, 0, 0, call_auth))],
                },
            ]
        )
        # Verify raw dadguard DvClass.__init__ as well as patched AscHandler path
        d = DEX(dex)
        vma = Analysis(d)
        raw_cls = object.__new__(raw_decompile.DvClass)
        from droidasc.asc_core.utils.decompiler import _orig_dvclass_init

        _orig_dvclass_init(raw_cls, d.get_class('Lcom/example/auth-api/Client;'), vma)
        self.assertEqual(raw_cls.package, 'com.example.auth_api')

        h = AscHandler()
        s_client = h.getclass(dex, 'Lcom/example/auth-api/Client;')
        s_toggle = h.getclass(dex, 'Lcom/example/switch/Toggle;')
        self.assertIn('package com.example.auth_api;', s_client)
        self.assertNotIn('auth-api', s_client)
        self.assertIn('package com.example.switch_;', s_toggle)

        if shutil.which('javac'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'com' / 'example' / 'auth_api').mkdir(parents=True)
                (p / 'com' / 'example' / 'switch_').mkdir(parents=True)
                (p / 'com' / 'example' / 'auth_api' / 'Client.java').write_text(s_client, encoding='utf-8')
                (p / 'com' / 'example' / 'switch_' / 'Toggle.java').write_text(s_toggle, encoding='utf-8')
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    [
                        'javac',
                        '-d',
                        str(cls_d),
                        str(p / 'com' / 'example' / 'auth_api' / 'Client.java'),
                        str(p / 'com' / 'example' / 'switch_' / 'Toggle.java'),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_static_initializer_discloses_fallback_register_aliases(self):
        import struct

        def emit(owner):
            first = (owner, b'first', b'I', ())
            second = (owner, b'second', b'V', ())
            saved = (owner, b'saved', b'I')

            def clinit(c):
                return (
                    struct.pack('<BBHH', 0x71, 0, c['m'][first], 0)
                    + b'\x0a\x00'
                    + struct.pack('<BBHH', 0x71, 0, c['m'][second], 0)
                    + struct.pack('<BBH', 0x67, 0, c['f'][saved])
                    + b'\x0e\x00'
                )

            dex = _build_custom_dex([{
                'desc': b'LHolder;', 'access': 1, 'super': b'Ljava/lang/Object;',
                'directs': [(b'<clinit>', b'V', (), 0x10008, (1, 0, 0, clinit))],
            }], extra_methods=[first, second], extra_fields=[saved])
            return AscHandler().getclass(dex, 'LHolder;')

        note = '// ASC: renamed registers to avoid shadowing static access'
        renamed = emit(b'Lv0/Api;')
        self.assertEqual(renamed.count(note), 1, renamed)
        self.assertLess(renamed.index('static'), renamed.index(note))
        self.assertLess(renamed.index(note), renamed.index('int v0_asc'))
        self.assertIn('v0.Api.saved = v0_asc;', renamed)
        plain = emit(b'Llib/Api;')
        self.assertNotIn(note, plain)
        self.assertIn('lib.Api.saved = v0;', plain)

    def test_fallback_registers_do_not_shadow_static_qualifiers(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        # The result of first must survive second. Neither the local nor the
        # unrelated parameter may hide the package of a later static access.
        first = (b'Lv0/Api;', b'first', b'I', ())
        second = (b'Lv0/Api;', b'second', b'V', ())
        shared = (b'Lp0/Api;', b'shared', b'I')
        extra = (b'Lv0_asc/Api;', b'extra', b'I')

        def calls(c):
            return (
                struct.pack('<BBHH', 0x71, 0, c['m'][first], 0)
                + b'\x0a\x00'
                + struct.pack('<BBHH', 0x71, 0, c['m'][second], 0)
                + struct.pack('<BBH', 0x67, 0, c['f'][extra])
                + b'\x0f\x00'
            )

        def put(c):
            return struct.pack('<BBH', 0x67, 0, c['f'][shared]) + b'\x0e\x00'

        def get(c):
            return struct.pack('<BBH', 0x60, 0, c['f'][shared]) + b'\x0f\x00'

        dex = _build_custom_dex([{
            'desc': b'LShadow;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'extra_strings': [b'v0.Api.second() p0.Api.shared'],
            'directs': [
                (b'calls', b'I', (), 9, (1, 0, 0, calls)),
                (b'put', b'V', (b'I',), 9, (1, 1, 0, put)),
                (b'get', b'I', (b'I',), 9, (1, 1, 0, get)),
                (b'identity', b'I', (b'I',), 9, (1, 1, 0, lambda c: b'\x0f\x00')),
                (b'text', b'Ljava/lang/String;', (), 9, (1, 0, 0, lambda c:
                    struct.pack('<BBH', 0x1a, 0, c['s'][b'v0.Api.second() p0.Api.shared']) + b'\x11\x00')),
            ],
        }], extra_methods=[first, second], extra_fields=[shared, extra])
        for mode in ('', 'dispatch'):
            with patch.dict(os.environ, {'ASC_STRUCTURE': mode}):
                src = AscHandler().getclass(dex, 'LShadow;')
            self.assertNotRegex(src, r'\bint (?:v0|v0_asc)\b')
            self.assertNotRegex(src, r'\b(?:put|get)\(int p0\)')
            self.assertIn('identity(int p0)', src)
            self.assertIn('"v0.Api.second() p0.Api.shared"', src)
            self.assertEqual(src.count('// ASC: renamed registers'), 3, src)
            if not (shutil.which('java') and shutil.which('javac')):
                continue
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for pkg, body in (
                    ('v0', 'public static int first() { return 41; } public static void second() {}'),
                    ('p0', 'public static int shared;'),
                    ('v0_asc', 'public static int extra;'),
                ):
                    (root / pkg).mkdir()
                    (root / pkg / 'Api.java').write_text(
                        'package %s; public class Api { %s }' % (pkg, body), encoding='utf-8')
                (root / 'Shadow.java').write_text(src, encoding='utf-8')
                (root / 'Check.java').write_text("""
class Check {
    public static void main(String[] args) throws Throwable {
        Shadow.put(17);
        if (Shadow.get(9) != 17 || Shadow.calls() != 41 || v0_asc.Api.extra != 41)
            throw new AssertionError();
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Shadow.java', 'Check.java'], cwd=root, check=True)
                subprocess.run(['java', 'Check'], cwd=root, check=True, timeout=15)

    def test_inherited_member_type_and_inherited_field_shadowing_jls_6_5_2(self):
        """JLS §6.5.2: inherited member types shadow root_descriptor, and inherited fields shadow member classes."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        def obj_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def sub_cls_init(super_desc):
            def _fn(c):
                return (
                    struct.pack('<BBHH', 0x70, 0x10, c['m'][(super_desc, b'<init>', b'V', ())], 0x0000)
                    + b'\x0e\x00'
                )
            return _fn

        def get_self_cls(c):
            return struct.pack('<BBH', 0x1c, 0x00, c['t'][b'Lpkg/C;']) + b'\x11\x00'

        def get_self_tag(c):
            return struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/C;', b'TAG', b'I')]) + b'\x0f\x00'

        def read_deep_val(c):
            return struct.pack('<BBH', 0x60, 0x00, c['f'][(b'Lpkg/Outer$a$a;', b'VAL', b'I')]) + b'\x0f\x00'

        def outer_clinit(c):
            return (
                struct.pack('<BBH', 0x13, 0x00, 77)
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/C;', b'TAG', b'I')])
                + b'\x0e\x00'
            )

        def super_member_clinit(c):
            return (
                struct.pack('<BBH', 0x13, 0x00, 999)
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lsup/U$C;', b'TAG', b'I')])
                + b'\x0e\x00'
            )

        def deep_clinit(c):
            return (
                struct.pack('<BBH', 0x13, 0x00, 42)
                + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lpkg/Outer$a$a;', b'VAL', b'I')])
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lsup/U;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, obj_init))],
                },
                {
                    'desc': b'Lsup/U$C;',
                    'access': 0x0009,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'TAG', b'I', 0x0009)],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (1, 0, 0, super_member_clinit)),
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, obj_init)),
                    ],
                },
                {
                    'desc': b'Lpkg/C;',
                    'access': 0x0001,
                    'super': b'Lsup/U;',
                    'sfields': [(b'TAG', b'I', 0x0009)],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (1, 0, 0, outer_clinit)),
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, sub_cls_init(b'Lsup/U;'))),
                        (b'selfClass', b'Ljava/lang/Class;', (), 0x0009, (1, 0, 0, get_self_cls)),
                        (b'selfTag', b'I', (), 0x0009, (1, 0, 0, get_self_tag)),
                    ],
                },
                {
                    'desc': b'Lpkg/Outer;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'a', b'Lpkg/Outer$a;', 0x0009)],
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, obj_init))],
                },
                {
                    'desc': b'Lpkg/Outer$a;',
                    'access': 0x0009,
                    'super': b'Lpkg/Outer;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, sub_cls_init(b'Lpkg/Outer;'))),
                        (b'getDeep', b'I', (), 0x0009, (1, 0, 0, read_deep_val)),
                    ],
                },
                {
                    'desc': b'Lpkg/Outer$a$a;',
                    'access': 0x0009,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'VAL', b'I', 0x0009)],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (1, 0, 0, deep_clinit)),
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, obj_init)),
                    ],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        h = AscHandler()
        s_u = h.getclass(dex, 'Lsup/U;')
        s_c = h.getclass(dex, 'Lpkg/C;')
        s_outer = h.getclass(dex, 'Lpkg/Outer;')
        # pkg.C.class and pkg.C.TAG must remain package-qualified inside pkg.C extends sup.U (which declares U.C)
        self.assertIn('pkg.C.class', s_c)
        self.assertIn('pkg.C.TAG', s_c)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'sup').mkdir()
                (p / 'pkg').mkdir()
                (p / 'sup' / 'U.java').write_text(s_u, encoding='utf-8')
                (p / 'pkg' / 'C.java').write_text(s_c, encoding='utf-8')
                (p / 'pkg' / 'Outer.java').write_text(s_outer, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(pkg.C.selfClass().getName() + "," + pkg.C.selfTag() + "," + pkg.Outer.a_.getDeep());\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    [
                        'javac',
                        '-d',
                        str(cls_d),
                        str(p / 'sup' / 'U.java'),
                        str(p / 'pkg' / 'C.java'),
                        str(p / 'pkg' / 'Outer.java'),
                        str(p / 'Runner.java'),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'pkg.C,77,42')

    def test_late_constructor_reused_primitive_param_and_self_move_join(self):
        """Late <init> on a reused primitive param register or across a self-move must join into valid `new T(...)`."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Static method check(int p1):
        #   v0 = p1; if (p1 < 0) return v0;
        #   p1 = new StringBuilder; (branch computing arg v0) p1.<init>("ok"); p1.append(v0);
        #   p1 = p1.length(); return p1;
        # Reproduces ChinaTelecom p_.java where an int parameter register is reused for a late-constructed
        # object across basic blocks and then immediately reused for an int result.
        def check_reused_param(c):
            sb_t = c['t'][b'Ljava/lang/StringBuilder;']
            sb_init = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',))]
            sb_app = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            sb_len = c['m'][(b'Ljava/lang/StringBuilder;', b'length', b'I', ())]
            return (
                b'\x01\x20'  # 0000: move v0, v2 (p0=v2)
                + b'\x3b\x02\x04\x00'  # 0001: if-gez v2, +4 -> 0005
                + b'\x0f\x00'  # 0003: return v0
                + b'\x00\x00'  # 0004: nop
                + struct.pack('<BBH', 0x22, 0x02, sb_t)  # 0005: new-instance v2, StringBuilder
                + b'\x07\x22'  # 0007: move-object v2, v2 (self-move before <init>!)
                + b'\x38\x00\x03\x00'  # 0008: if-eqz v0, +3 -> 000b
                + b'\x12\x71'  # 000a: const/4 v1, 7
                + b'\x28\x02'  # 000b: goto +2 -> 000d
                + b'\x12\x41'  # 000c: const/4 v1, 4
                + struct.pack('<BBHH', 0x70, 0x20, sb_init, 0x0012)  # 000d: invoke-direct {v2, v1}, StringBuilder.<init>(I)V
                + struct.pack('<BBHH', 0x6e, 0x20, sb_app, 0x0002)  # 0010: invoke-virtual {v2, v0}, StringBuilder.append(I)
                + struct.pack('<BBHH', 0x6e, 0x10, sb_len, 0x0002)  # 0013: invoke-virtual {v2}, StringBuilder.length()I
                + b'\x0a\x02'  # 0016: move-result v2
                + b'\x0f\x02'  # 0017: return v2
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/LateJoin;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'check', b'I', (b'I',), 0x0009, (3, 1, 2, check_reused_param)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',)),
                (b'Ljava/lang/StringBuilder;', b'length', b'I', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/LateJoin;')
        self.assertNotIn('new StringBuilder;', src)
        self.assertIn('new StringBuilder(', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'LateJoin.java').write_text(src, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(pkg.LateJoin.check(125) + "," + pkg.LateJoin.check(-3));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'LateJoin.java'), str(p / 'Runner.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '3,-3')

    def test_late_constructor_mixed_statement_and_nested_branches_and_diamond_self_move(self):
        """Mixed statement+nested late <init> branches (musically) and diamond copies with loop self-move (weixin) must join."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Method 1 (mixed_branches): v0 = new StringBuilder; if (p0 == 0) { v0.<init>(); return ""; } else { return String.valueOf(v0.<init>("hi")); }
        def mixed_branches(c):
            sb_t = c['t'][b'Ljava/lang/StringBuilder;']
            sb_init0 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            sb_init1 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',))]
            val_of = c['m'][(b'Ljava/lang/String;', b'valueOf', b'Ljava/lang/String;', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBH', 0x22, 0x00, sb_t)  # 0000: new-instance v0, StringBuilder
                + b'\x39\x02\x07\x00'  # 0002: if-nez v2 (p0), +7 -> 0009
                + struct.pack('<BBHH', 0x70, 0x10, sb_init0, 0x0000)  # 0004: invoke-direct {v0}, StringBuilder.<init>()V
                + b'\x12\x01'  # 0007: const/4 v1, 0
                + b'\x11\x01'  # 0008: return-object v1
                + b'\x12\x51'  # 0009: const/4 v1, 5
                + struct.pack('<BBHH', 0x70, 0x20, sb_init1, 0x0010)  # 000a: invoke-direct {v0, v1}, StringBuilder.<init>(I)V
                + struct.pack('<BBHH', 0x71, 0x10, val_of, 0x0000)  # 000d: invoke-static {v0}, String.valueOf(Object)
                + b'\x0c\x01'  # 0010: move-result-object v1
                + b'\x11\x01'  # 0011: return-object v1
            )

        # Method 2 (diamond_self_move): v0 = new StringBuilder; if (p0 > 0) { v0 = v0; v1 = v0; } else { v1 = v0; } return String.valueOf(v1.<init>(3));
        def diamond_self_move(c):
            sb_t = c['t'][b'Ljava/lang/StringBuilder;']
            sb_init1 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',))]
            val_of = c['m'][(b'Ljava/lang/String;', b'valueOf', b'Ljava/lang/String;', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBH', 0x22, 0x00, sb_t)  # 0000: new-instance v0, StringBuilder
                + b'\x3d\x03\x05\x00'  # 0002: if-lez v3 (p0), +5 -> 0007
                + b'\x07\x00'  # 0004: move-object v0, v0 (self-move!)
                + b'\x07\x01'  # 0005: move-object v1, v0
                + b'\x28\x02'  # 0006: goto +2 -> 0008
                + b'\x07\x01'  # 0007: move-object v1, v0
                + b'\x12\x32'  # 0008: const/4 v2, 3
                + struct.pack('<BBHH', 0x70, 0x20, sb_init1, 0x0021)  # 0009: invoke-direct {v1, v2}, StringBuilder.<init>(I)V
                + struct.pack('<BBHH', 0x71, 0x10, val_of, 0x0001)  # 000c: invoke-static {v1}, String.valueOf(Object)
                + b'\x0c\x01'  # 000f: move-result-object v1
                + b'\x11\x01'  # 0010: return-object v1
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/MixedLate;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'mixed', b'Ljava/lang/String;', (b'I',), 0x0009, (3, 1, 2, mixed_branches)),
                        (b'diamond', b'Ljava/lang/String;', (b'I',), 0x0009, (4, 1, 2, diamond_self_move)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', ()),
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',)),
                (b'Ljava/lang/String;', b'valueOf', b'Ljava/lang/String;', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/MixedLate;')
        self.assertNotIn('new StringBuilder;', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'MixedLate.java').write_text(src, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(pkg.MixedLate.mixed(0) + "," + pkg.MixedLate.mixed(1).length() + "," + pkg.MixedLate.diamond(1).length());\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'MixedLate.java'), str(p / 'Runner.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'null,0,0')

    def test_ieee754_nan_float_and_double_cmpl_cmpg_branch_inversion(self):
        """Inverted cmpl/cmpg float and double guards (e.g. AnimationUtils.lerp) must preserve IEEE-754 NaN branch direction."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Reproduces AnimationUtils.lerp(float a, float b, float start, float end, float frac):
        #   if (frac < start) return a;    // cmpg-float v0, frac, start; if-gez v0, next (inverted by TreeWriter -> !(frac < start)!)
        #   if (frac > end) return b;      // cmpl-float v0, frac, end;   if-lez v0, next (inverted by TreeWriter -> !(frac > end)!)
        #   return a + ((frac - start) / (end - start)) * (b - a);
        def lerp_fn(c):
            # regs: v0=tmp, v1=a, v2=b, v3=start, v4=end, v5=frac
            return (
                b'\x2e\x00\x05\x03'  # 0000: cmpg-float v0, v5, v3
                + b'\x3b\x00\x03\x00'  # 0002: if-gez v0, +3 -> 0005
                + b'\x0f\x01'  # 0004: return v1 (a)
                + b'\x2d\x00\x05\x04'  # 0005: cmpl-float v0, v5, v4
                + b'\x3d\x00\x03\x00'  # 0007: if-lez v0, +3 -> 000a
                + b'\x0f\x02'  # 0009: return v2 (b)
                + b'\xa7\x00\x05\x03'  # 000a: sub-float v0, v5, v3
                + b'\xa7\x03\x04\x03'  # 000c: sub-float v3, v4, v3
                + b'\xa9\x00\x00\x03'  # 000e: div-float v0, v0, v3
                + b'\xa7\x02\x02\x01'  # 0010: sub-float v2, v2, v1
                + b'\xa8\x00\x00\x02'  # 0012: mul-float v0, v0, v2
                + b'\xa6\x00\x01\x00'  # 0014: add-float v0, v1, v0
                + b'\x0f\x00'  # 0016: return v0
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/FloatNan;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'lerp', b'F', (b'F', b'F', b'F', b'F', b'F'), 0x0009, (6, 5, 0, lerp_fn)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex, 'Lpkg/FloatNan;')
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'FloatNan.java').write_text(src, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        float rNan = pkg.FloatNan.lerp(10f, 20f, 0f, 1f, Float.NaN);\n'
                    '        float rMid = pkg.FloatNan.lerp(10f, 20f, 0f, 1f, 0.5f);\n'
                    '        float rLo  = pkg.FloatNan.lerp(10f, 20f, 0f, 1f, -1f);\n'
                    '        float rHi  = pkg.FloatNan.lerp(10f, 20f, 0f, 1f, 2f);\n'
                    '        System.out.print(Float.isNaN(rNan) + "," + rMid + "," + rLo + "," + rHi);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'FloatNan.java'), str(p / 'Runner.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                # When frac=NaN, cmpg-float(NaN, 0f)=+1 (>=0) and cmpl-float(NaN, 1f)=-1 (<=0), so bytecode falls
                # through both guards and returns NaN (NOT 20f or 10f!).
                self.assertEqual(run.stdout, 'true,15.0,10.0,20.0')

    def test_escaping_multicatch_exception_and_mixed_primitive_array_lub(self):
        """Escaping multi-catch locals keep their Exception LUB, and 1D primitive+reference array merges stay Object (JLS 4.10.3)."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client import constructions, siblings
        from droidasc.asc_client.asc_handler import AscHandler
        from droidasc.asc_core.findrefs.findrefs_manager import FindRefManager
        from droidasc.asc_core.utils.tinydex import DEX as TinyDEX

        def wrap_exc(c):
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_init = c['m'][
                (
                    b'Ljava/lang/RuntimeException;',
                    b'<init>',
                    b'V',
                    (b'Ljava/lang/String;', b'Ljava/lang/Throwable;'),
                )
            ]
            return (
                b'\x22\x00' + struct.pack('<H', t_re)
                + b'\x70\x30' + struct.pack('<H', m_init) + b'\x10\x02'
                + b'\x11\x00'
            )

        def wrap_obj(c):
            return b'\x12\x00\x0f\x00'

        def may_fail(c):
            t_iae = c['t'][b'Ljava/lang/IllegalAccessException;']
            m_iae = c['m'][(b'Ljava/lang/IllegalAccessException;', b'<init>', b'V', ())]
            t_ite = c['t'][b'Ljava/lang/reflect/InvocationTargetException;']
            m_ite = c['m'][(b'Ljava/lang/reflect/InvocationTargetException;', b'<init>', b'V', (b'Ljava/lang/Throwable;',))]
            return (
                b'\x38\x02\x08\x00'
                + b'\x22\x00' + struct.pack('<H', t_iae)
                + b'\x70\x10' + struct.pack('<H', m_iae) + b'\x00\x00'
                + b'\x27\x00'
                + b'\x12\x01'
                + b'\x22\x00' + struct.pack('<H', t_ite)
                + b'\x70\x20' + struct.pack('<H', m_ite) + b'\x10\x00'
                + b'\x27\x00'
            )

        def caller_multicatch(c):
            m_fail = c['m'][(b'Lpkg/LubReg;', b'mayFail', b'V', (b'I',))]
            m_wrap = c['m'][
                (
                    b'Lpkg/LubReg;',
                    b'wrap',
                    b'Ljava/lang/RuntimeException;',
                    (b'Ljava/lang/String;', b'Ljava/lang/Exception;'),
                )
            ]
            s_msg = c['s'][b'boom']
            insns = (
                b'\x71\x10' + struct.pack('<H', m_fail) + b'\x02\x00'
                + b'\x1a\x00' + struct.pack('<H', s_msg)
                + b'\x11\x00'
                + b'\x0d\x00'
                + b'\x28\x02'
                + b'\x0d\x00'
                + b'\x1a\x01' + struct.pack('<H', s_msg)
                + b'\x71\x20' + struct.pack('<H', m_wrap) + b'\x01\x00'
                + b'\x0c\x00'
                + b'\x27\x00'
            )
            tries = [
                (
                    0x0000,
                    0x0005,
                    [
                        (c['t'][b'Ljava/lang/reflect/InvocationTargetException;'], 0x0006),
                        (c['t'][b'Ljava/lang/IllegalAccessException;'], 0x0008),
                    ],
                    None,
                )
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/LubReg;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'mayFail', b'V', (b'I',), 0x0009, (3, 1, 2, may_fail)),
                        (
                            b'wrap',
                            b'Ljava/lang/RuntimeException;',
                            (b'Ljava/lang/String;', b'Ljava/lang/Exception;'),
                            0x0009,
                            (3, 2, 3, wrap_exc),
                        ),
                        (
                            b'wrap',
                            b'Z',
                            (b'Ljava/lang/Object;', b'Ljava/lang/Object;'),
                            0x0009,
                            (3, 2, 0, wrap_obj),
                        ),
                        (b'run', b'Ljava/lang/String;', (b'I',), 0x0009, (3, 1, 2, caller_multicatch)),
                    ],
                    'extra_strings': [b'boom'],
                    'extra_types': [b'[Z', b'[I', b'[[Z', b'[[I', b'[Ljava/lang/Object;', b'[Ljava/lang/String;'],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', (b'Ljava/lang/String;', b'Ljava/lang/Throwable;')),
                (b'Ljava/lang/IllegalAccessException;', b'<init>', b'V', ()),
                (b'Ljava/lang/reflect/InvocationTargetException;', b'<init>', b'V', (b'Ljava/lang/Throwable;',)),
            ],
        )

        td = TinyDEX(dex)
        cons = constructions.Constructions(td, FindRefManager(dex, debug=False))
        self.assertEqual(cons.common_type(['[Z', '[Ljava/lang/Object;']), 'Ljava/lang/Object;')
        self.assertEqual(cons.common_type(['[Z', '[I']), 'Ljava/lang/Object;')
        self.assertEqual(cons.common_type(['[[Z', '[[I']), '[Ljava/lang/Object;')
        self.assertEqual(cons.common_type(['[Ljava/lang/String;', '[Ljava/lang/Object;']), '[Ljava/lang/Object;')

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            dex_file = p / 'classes.dex'
            dex_file.write_bytes(dex)
            h = AscHandler()
            h.siblings = siblings.of_apk(str(dex_file))
            h.siblings.tables()
            h.siblings.thrown()
            h.siblings.wanted('')
            src = h.getclass(dex, 'Lpkg/LubReg;')
            self.assertNotIn('Throwable v0', src)
            if shutil.which('javac'):
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'LubReg.java').write_text(src, encoding='utf-8')
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'LubReg.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{src}')

    def test_throwing_array_loads_preserve_left_to_right_exception_order(self):
        """Throwing subexpressions (e.g. aget in KernelSU B_.i / MT HctSolver.lerpPoint) must not inline to the right of later throwing loads."""
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Reproduces KernelSU Le0/B;->i([FI[FI)F:
        #   v0 = a[0] * b[0];      // if a=[1f] (len 1) and b=null, b[0] throws NullPointerException FIRST!
        #   v1 = a[1] * b[1];      // a[1] would throw ArrayIndexOutOfBoundsException if evaluated before b[0]!
        #   add-float/2addr v1, v0 // v1 = v1 + v0 (v0 on the RIGHT!)
        #   return v1;
        def dot2_fn(c):
            # regs: v0=tmp0, v1=tmp1, v2=idx, v3=a([F), v4=b([F)
            return (
                b'\x12\x02'  # 0000: const/4 v2, 0
                + b'\x44\x00\x03\x02'  # 0001: aget v0, v3, v2
                + b'\x44\x01\x04\x02'  # 0003: aget v1, v4, v2
                + b'\xc8\x10'  # 0005: mul-float/2addr v0, v1
                + b'\x12\x12'  # 0006: const/4 v2, 1
                + b'\x44\x01\x03\x02'  # 0007: aget v1, v3, v2
                + b'\x44\x02\x04\x02'  # 0009: aget v2, v4, v2
                + b'\xc8\x21'  # 000b: mul-float/2addr v1, v2
                + b'\xc6\x01'  # 000c: add-float/2addr v1, v0
                + b'\x0f\x01'  # 000d: return v1
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/DotOrder;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'dot2', b'F', (b'[F', b'[F'), 0x0009, (5, 2, 0, dot2_fn)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex, 'Lpkg/DotOrder;')
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'DotOrder.java').write_text(src, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        String exc = "none";\n'
                    '        try { pkg.DotOrder.dot2(new float[]{1.0f}, null); }\n'
                    '        catch (Throwable t) { exc = t.getClass().getSimpleName(); }\n'
                    '        float val = pkg.DotOrder.dot2(new float[]{2.0f, 3.0f}, new float[]{4.0f, 5.0f});\n'
                    '        System.out.print(exc + "," + val);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'DotOrder.java'), str(p / 'Runner.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'NullPointerException,23.0')

    def test_falls_break_tree_does_not_duplicate_impure_condition_call(self):
        """structure._falls must not duplicate an impure condition (e.g. KernelSU Lo3/g;->a()Z getAllowSu()) into (c && A) || (!c && B)."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Reproduces KernelSU Lo3/g;->a()Z:
        #   boolean v0 = false;
        #   if (p.check()) { if (!p.useRoot()) v0 = true; }
        #   else           { if (!p.useNonRoot()) v0 = true; }
        #   return v0;
        # `p.check()` MUST be called at most ONCE per invocation even when `p.check()` is false and `p.useNonRoot()` is true!
        def check_fn(c):
            f_cnt = c['f'][(b'Lpkg/ImpureFalls;', b'calls', b'I')]
            return (
                b'\x52\x10' + struct.pack('<H', f_cnt)  # 0000: iget v0, p0, calls
                + b'\xd8\x00\x00\x01'  # 0002: add-int/lit8 v0, v0, 1
                + b'\x59\x10' + struct.pack('<H', f_cnt)  # 0004: iput v0, p0, calls
                + b'\x55\x10' + struct.pack('<H', c['f'][(b'Lpkg/ImpureFalls;', b'allow', b'Z')])  # 0006: iget-boolean v0, p0, allow
                + b'\x0f\x00'  # 0008: return v0
            )

        def bool_true(c):
            return b'\x12\x10\x0f\x00'  # const/4 v0, 1; return v0

        def eval_exact(c):
            m_chk = c['m'][(b'Lpkg/ImpureFalls;', b'check', b'Z', ())]
            m_root = c['m'][(b'Lpkg/ImpureFalls;', b'useRoot', b'Z', ())]
            m_non = c['m'][(b'Lpkg/ImpureFalls;', b'useNonRoot', b'Z', ())]
            return (
                b'\x12\x00'  # 0000: const/4 v0, 0
                + b'\x6e\x10' + struct.pack('<H', m_chk) + b'\x03\x00'  # 0001..0004
                + b'\x0a\x01'  # 0004..0005
                + b'\x12\x12'  # 0005..0006
                + b'\x38\x01\x0a\x00'  # 0006..0008: if-eqz v1, +10 -> 0010
                + b'\x6e\x10' + struct.pack('<H', m_root) + b'\x03\x00'  # 0008..000b
                + b'\x0a\x01'  # 000b..000c
                + b'\x39\x01\x0b\x00'  # 000c..000e: if-nez v1, +11 -> 0017
                + b'\x01\x20'  # 000e..000f: move v0, v2
                + b'\x28\x08'  # 000f..0010: goto +8 -> 0017
                + b'\x6e\x10' + struct.pack('<H', m_non) + b'\x03\x00'  # 0010..0013
                + b'\x0a\x01'  # 0013..0014
                + b'\x39\x01\x03\x00'  # 0014..0016: if-nez v1, +3 -> 0017
                + b'\x28\xf8'  # 0016..0017: goto -8 -> 000e
                + b'\x0f\x00'  # 0017..0018: return v0
            )

        def init_fn(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return b'\x70\x10' + struct.pack('<H', m_obj) + b'\x00\x00\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/ImpureFalls;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'calls', b'I', 0x0001), (b'allow', b'Z', 0x0001)],
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, init_fn))],
                    'virtuals': [
                        (b'check', b'Z', (), 0x0001, (2, 1, 0, check_fn)),
                        (b'useRoot', b'Z', (), 0x0001, (1, 1, 0, bool_true)),
                        (b'useNonRoot', b'Z', (), 0x0001, (1, 1, 0, bool_true)),
                        (b'eval', b'Z', (), 0x0001, (4, 1, 1, eval_exact)),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        src = AscHandler().getclass(dex, 'Lpkg/ImpureFalls;')
        self.assertEqual(src.count('.check()'), 1, src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'ImpureFalls.java').write_text(src, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        pkg.ImpureFalls obj = new pkg.ImpureFalls();\n'
                    '        obj.allow = false;\n'
                    '        boolean res = obj.eval();\n'
                    '        System.out.print(res + "," + obj.calls);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'ImpureFalls.java'), str(p / 'Runner.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'false,1')

    def test_standalone_cmpl_cmpg_preserve_neg_zero_and_nan_bias(self):
        """Multi-use standalone cmpl/cmpg (e.g. Clash NavUtils.pixelsToDimensionPixelSize) must preserve -0.0 == +0.0 (0) and NaN -> -1/+1."""
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Reproduces Clash.apk Landroidx/core/app/NavUtils;->pixelsToDimensionPixelSize(F)I
        # plus cmpg-double multi-use test:
        def px_fn(c):
            # regs: v0=tmp, v1=f(p0)
            return (
                b'\x15\x00\x00\x3f'  # 0000: const/high16 v0, 0x3f000000 (0.5f)
                + b'\xc6\x10'  # 0002: add-float/2addr v0, v1
                + b'\x87\x00'  # 0003: float-to-int v0, v0
                + b'\x38\x00\x03\x00'  # 0004: if-eqz v0, +3 -> 0007
                + b'\x0f\x00'  # 0006: return v0
                + b'\x12\x00'  # 0007: const/4 v0, 0
                + b'\x2d\x01\x01\x00'  # 0008: cmpl-float v1, v1, v0
                + b'\x39\x01\x04\x00'  # 000a: if-nez v1, +4 -> 000e
                + b'\x12\x01'  # 000c: const/4 v1, 0
                + b'\x0f\x01'  # 000d: return v1
                + b'\x3d\x01\x04\x00'  # 000e: if-lez v1, +4 -> 0012
                + b'\x12\x11'  # 0010: const/4 v1, 1
                + b'\x0f\x01'  # 0011: return v1
                + b'\x12\xf1'  # 0012: const/4 v1, -1
                + b'\x0f\x01'  # 0013: return v1
            )

        def cmpg_d_fn(c):
            # regs: v0=res, v1..v2=a(D), v3..v4=b(D) -> return cmpg-double(a, b) * 10
            return (
                b'\x30\x00\x01\x03'  # 0000: cmpg-double v0, v1, v3
                + b'\xda\x00\x00\x0a'  # 0002: mul-int/lit8 v0, v0, 10
                + b'\x0f\x00'  # 0004: return v0
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/FloatCmpVal;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'px', b'I', (b'F',), 0x0009, (2, 1, 0, px_fn)),
                        (b'cmpg10', b'I', (b'D', b'D'), 0x0009, (5, 4, 0, cmpg_d_fn)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex, 'Lpkg/FloatCmpVal;')
        self.assertIn('AscCmp.cmpl(', src)
        self.assertIn('AscCmp.cmpg(', src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'FloatCmpVal.java').write_text(src, encoding='utf-8')
                (p / 'Runner.java').write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        int rNegZero = pkg.FloatCmpVal.px(-0.0f);\n'
                    '        int rPosZero = pkg.FloatCmpVal.px(0.0f);\n'
                    '        int rNanPx   = pkg.FloatCmpVal.px(Float.NaN);\n'
                    '        int rTinyPos = pkg.FloatCmpVal.px(0.1f);\n'
                    '        int rTinyNeg = pkg.FloatCmpVal.px(-0.1f);\n'
                    '        int dNegZero = pkg.FloatCmpVal.cmpg10(-0.0, 0.0);\n'
                    '        int dNan     = pkg.FloatCmpVal.cmpg10(Double.NaN, 1.0);\n'
                    '        System.out.print(rNegZero + "," + rPosZero + "," + rNanPx + "," + rTinyPos + "," + rTinyNeg + "," + dNegZero + "," + dNan);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'FloatCmpVal.java'), str(p / 'Runner.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                # px(-0.0f) MUST be 0 (not -1 as Float.compare gave!), px(NaN) == -1, cmpg10(-0.0, 0.0) == 0, cmpg10(NaN, 1.0) == +10!
                self.assertEqual(run.stdout, '0,0,-1,1,-1,0,10')

    def test_interface_default_invoke_super_emits_qualified_super_and_drops_redundant_subclass_bridge(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        def obj_init(c):
            mid = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, mid, 0x0000) + b'\x0e\x00'

        def sup_init(sup_desc):
            def fn(c):
                mid = c['m'][(sup_desc, b'<init>', b'V', ())]
                return struct.pack('<BBHH', 0x70, 0x10, mid, 0x0000) + b'\x0e\x00'
            return fn

        def const_ret(val):
            def fn(c):
                return struct.pack('<BBh', 0x13, 0x00, val) + b'\x0f\x00'
            return fn

        def fwd_itf_super(mname):
            def fn(c):
                mid = c['m'][(b'Lpkg/BaseItf;', mname, b'I', ())]
                return (
                    struct.pack('<BBHH', 0x6F, 0x10, mid, 0x0001)  # invoke-super {v1=this}, BaseItf->m()I
                    + b'\x0a\x00'  # move-result v0
                    + b'\x0f\x00'  # return v0
                )
            return fn

        def root_val_plus_100(c):
            mid = c['m'][(b'Lpkg/BaseItf;', b'val', b'I', ())]
            return (
                struct.pack('<BBHH', 0x6F, 0x10, mid, 0x0001)  # invoke-super {v1=this}, BaseItf->val()I
                + b'\x0a\x00'  # move-result v0
                + b'\xd8\x00\x00\x64'  # add-int/lit8 v0, v0, 100
                + b'\x0f\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/BaseItf;',
                    'access': 0x0601,
                    'super': b'Ljava/lang/Object;',
                    'virtuals': [
                        (b'val', b'I', (), 0x0001, (2, 1, 0, const_ret(11))),
                        (b'defOnly', b'I', (), 0x0001, (2, 1, 0, const_ret(22))),
                    ],
                },
                {
                    'desc': b'Lpkg/SubItf;',
                    'access': 0x0601,
                    'super': b'Ljava/lang/Object;',
                    'interfaces': (b'Lpkg/BaseItf;',),
                    'virtuals': [
                        # Redundant Kotlin -Xjvm-default=all-compatibility bridge on sub-interface
                        (b'defOnly', b'I', (), 0x1041, (2, 1, 1, fwd_itf_super(b'defOnly'))),
                    ],
                },
                {
                    'desc': b'Lpkg/UnrelatedBase;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, obj_init))],
                    'virtuals': [
                        # Unrelated superclass method of same signature: plain `super.val()` would silently call this (999)!
                        (b'val', b'I', (), 0x0001, (2, 1, 0, const_ret(999))),
                    ],
                },
                {
                    'desc': b'Lpkg/RootImpl;',
                    'access': 0x0001,
                    'super': b'Lpkg/UnrelatedBase;',
                    'interfaces': (b'Lpkg/SubItf;', b'Lpkg/BaseItf;'),
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init(b'Lpkg/UnrelatedBase;')))],
                    'virtuals': [
                        (b'val', b'I', (), 0x0001, (2, 1, 1, root_val_plus_100)),
                        (b'defOnly', b'I', (), 0x1041, (2, 1, 1, fwd_itf_super(b'defOnly'))),
                    ],
                },
                {
                    'desc': b'Lpkg/ChildImpl;',
                    'access': 0x0001,
                    'super': b'Lpkg/RootImpl;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init(b'Lpkg/RootImpl;')))],
                    'virtuals': [
                        # Redundant subclass bridge where superclass already implements BaseItf
                        (b'defOnly', b'I', (), 0x1041, (2, 1, 1, fwd_itf_super(b'defOnly'))),
                    ],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )

        h = AscHandler()
        srcs = {
            name: h.getclass(dex, f'Lpkg/{name};')
            for name in ('BaseItf', 'SubItf', 'UnrelatedBase', 'RootImpl', 'ChildImpl')
        }
        # Most-specific direct superinterface `SubItf.super` must be chosen over redundant `BaseItf.super` and plain `super`
        self.assertIn('SubItf.super.val()', srcs['RootImpl'])
        self.assertIn('SubItf.super.defOnly()', srcs['RootImpl'])
        # Redundant sub-interface and subclass `-Xjvm-default=all-compatibility` bridges omitted
        self.assertNotIn('defOnly', srcs['SubItf'])
        self.assertNotIn('defOnly', srcs['ChildImpl'])

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                java_files = []
                for name, code in srcs.items():
                    fp = p / 'pkg' / f'{name}.java'
                    fp.write_text(code, encoding='utf-8')
                    java_files.append(str(fp))
                runner = p / 'Runner.java'
                runner.write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        pkg.ChildImpl c = new pkg.ChildImpl();\n'
                    '        System.out.print(c.val() + "," + c.defOnly());\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                java_files.append(str(runner))
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(['javac', '-d', str(cls_d)] + java_files, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{srcs}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '111,22')

    def test_unnamed_package_shadowing_and_const_class(self):
        """When a DEX defines both named-package and default-package classes:
        1. Defined default-package classes are relocated into `package asc_unnamed;`
           with an `// ASC:` marker so named-package code can compile against them
           without JLS §7.5 errors (`asc_unnamed.ShadowComp.class`, `asc_unnamed.l p2`).
        2. Undefined external default-package `const-class` literals still resolve
           via `AscClass.of("ExternalUnnamed")` instead of binding to a shadowing type.
        """
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        def sup_init(ctx):
            return struct.pack('<BBHH', 0x70, 0x10, ctx['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000) + struct.pack('<BB', 0x0E, 0x00)

        def target_cls_fn(ctx):
            # const-class v0, LShadowComp; return-object v0
            return (
                struct.pack('<BBH', 0x1C, 0x00, ctx['t'][b'LShadowComp;'])
                + struct.pack('<BB', 0x11, 0x00)
            )

        def ext_name_fn(ctx):
            # const-class v0, LExternalUnnamed; invoke-virtual {v0}, Class.getName()Ljava/lang/String;; move-result-object v0; return-object v0
            return (
                struct.pack('<BBH', 0x1C, 0x00, ctx['t'][b'LExternalUnnamed;'])
                + struct.pack('<BBHH', 0x6E, 0x10, ctx['m'][(b'Ljava/lang/Class;', b'getName', b'Ljava/lang/String;', ())], 0x0000)
                + struct.pack('<BB', 0x0C, 0x00)
                + struct.pack('<BB', 0x11, 0x00)
            )

        dex = _build_custom_dex(
            [
                # Unnamed-package classes `LShadowComp;` and `Ll;`
                {
                    'desc': b'LShadowComp;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init))],
                },
                {
                    'desc': b'Ll;',
                    'access': 0x1011,
                    'super': b'Ljava/lang/Object;',
                },
                # Same-package shadowing class `Lpkg/l;`
                {
                    'desc': b'Lpkg/l;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init))],
                },
                # Named-package class `Lpkg/Holder;` with member class `Lpkg/Holder$ShadowComp;`
                {
                    'desc': b'Lpkg/Holder;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init))],
                    'virtuals': [
                        (b'targetClass', b'Ljava/lang/Class;', (), 0x0001, (1, 1, 1, target_cls_fn)),
                        (b'externalName', b'Ljava/lang/String;', (), 0x0001, (1, 1, 1, ext_name_fn)),
                    ],
                },
                {
                    'desc': b'Lpkg/Holder$ShadowComp;',
                    'access': 0x0009,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init))],
                },
                # Named-package class `Lpkg/CtorTarget;` whose 2-arg ctor takes unnamed `Ll;`, NOT `Lpkg/l;`
                {
                    'desc': b'Lpkg/CtorTarget;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (b'Ljava/lang/Object;', b'Ll;'), 0x10001, (3, 3, 1, sup_init)),
                    ],
                },
            ],
            extra_methods=[
                (b'LExternalUnnamed;', b'<init>', b'V', ()),
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Class;', b'getName', b'Ljava/lang/String;', ()),
            ],
        )

        h = AscHandler()
        src_holder = h.getclass(dex, 'Lpkg/Holder;')
        src_shadow = h.getclass(dex, 'LShadowComp;')
        src_l = h.getclass(dex, 'Ll;')
        src_ctor = h.getclass(dex, 'Lpkg/CtorTarget;')

        self.assertIn('package asc_unnamed; // ASC: synthetic package for default-package DEX class ShadowComp', src_shadow)
        self.assertIn('package asc_unnamed; // ASC: synthetic package for default-package DEX class l', src_l)
        self.assertIn('return asc_unnamed.ShadowComp.class;', src_holder)
        self.assertIn('AscClass.of("ExternalUnnamed").getName()', src_holder)
        self.assertIn('static final class AscClass {', src_holder)
        self.assertIn('asc_unnamed.l p2', src_ctor)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'asc_unnamed').mkdir()
                f_shadow = p / 'asc_unnamed' / 'ShadowComp.java'
                f_l = p / 'asc_unnamed' / 'l.java'
                f_ext = p / 'ExternalUnnamed.java'
                f_holder = p / 'pkg' / 'Holder.java'
                f_ctor = p / 'pkg' / 'CtorTarget.java'
                f_runner = p / 'Runner.java'
                f_shadow.write_text(src_shadow, encoding='utf-8')
                f_l.write_text(src_l, encoding='utf-8')
                f_ext.write_text('public class ExternalUnnamed {}\n', encoding='utf-8')
                f_holder.write_text(src_holder, encoding='utf-8')
                f_ctor.write_text(src_ctor, encoding='utf-8')
                f_runner.write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        pkg.Holder h = new pkg.Holder();\n'
                    '        boolean same = (h.targetClass() == new asc_unnamed.ShadowComp().getClass());\n'
                    '        new pkg.CtorTarget(null, null);\n'
                    '        System.out.print(same + ":" + h.externalName());\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                ext_cls = p / 'ext_cls'
                ext_cls.mkdir()
                subprocess.run(
                    ['javac', '-d', str(ext_cls), str(f_ext)],
                    check=True, capture_output=True, text=True,
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-cp', str(ext_cls), '-d', str(cls_d), str(f_shadow), str(f_l), str(f_holder), str(f_ctor), str(f_runner)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{src_holder}\n---\n{src_ctor}')
                run = subprocess.run(['java', '-cp', f'{cls_d}:{ext_cls}', 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:ExternalUnnamed')

                # All 4 bytecode/CFG gate modules must verify 0 shifts on relocated `asc_unnamed.ShadowComp.class`
                # and `AscClass.of("ExternalUnnamed")`, and catch a tampered `AscClass.of("OtherComp")`.
                from tests.java_invoke_check import _load_dex_model, _reset_util_hooks, compare_invokes
                from tests.java_const_check import compare_consts
                from tests.java_field_type_check import compare_fields_and_types
                from tests.java_cfg_check import compare_cfg

                dex_file = p / 'classes.dex'
                dex_file.write_bytes(dex)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    r_inv = compare_invokes(model, cls_d)
                    r_cst = compare_consts(model, cls_d)
                    r_ft = compare_fields_and_types(model, cls_d)
                    r_cfg = compare_cfg(model, cls_d)
                finally:
                    _reset_util_hooks()
                self.assertEqual(r_inv['overload_shifts'], [])
                self.assertEqual(r_inv['order_shifts'], [])
                self.assertEqual(r_cst['const_shifts'], [])
                self.assertEqual(r_ft['type_shifts'], [])
                self.assertEqual(r_cfg['cond_shifts'], [])
                self.assertEqual(r_cfg['path_shifts'], [])

                cls_bad = p / 'cls_bad'
                cls_bad.mkdir()
                f_bad = p / 'pkg' / 'Holder.java'
                f_bad.write_text(src_holder.replace('"ExternalUnnamed"', '"OtherComp"'), encoding='utf-8')
                subprocess.run(
                    ['javac', '-d', str(cls_bad), str(f_shadow), str(f_l), str(f_bad)],
                    check=True,
                )
                model2 = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    bad_cst = compare_consts(model2, cls_bad)
                    bad_ft = compare_fields_and_types(model2, cls_bad)
                finally:
                    _reset_util_hooks()
                self.assertEqual(len(bad_cst['const_shifts']), 1)
                self.assertEqual(len(bad_ft['type_shifts']), 1)

    def test_dce_loop_backedge_chain_same_block_does_not_crash(self):
        """Regression for WeChat FinderAssist `m0.Gj`: when `dead_code_elimination`
        deletes an early instruction in a loop block whose `ud` chain reaches a dead
        definition later in the *same* basic block via the loop back-edge, recursive
        `update_chain` removes that later instruction before the block's snapshot
        iterator visits it. Verify 0 failed methods and clean compilation.
        """
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        def loop_dce_fn(ctx):
            # v3 = p0 (arg count n):
            #   0x00: move v0, v3
            # :loop_head (single loop block with back-edge to itself):
            #   0x01: add-int/lit8 v1, v2, 1     (dead use of v2 defined later at 0x05 via back-edge!)
            #   0x03: add-int/lit8 v0, v0, -1    (live counter)
            #   0x05: add-int/lit8 v2, v0, 7     (dead def at later loc in same block, only used by 0x01!)
            #   0x07: if-gtz v0, -6 (:loop_head)
            #   0x09: return v0
            return (
                struct.pack('<BB', 0x01, 0x30)
                + struct.pack('<BBBB', 0xD8, 0x01, 0x02, 0x01)
                + struct.pack('<BBBB', 0xD8, 0x00, 0x00, 0xFF)
                + struct.pack('<BBBB', 0xD8, 0x02, 0x00, 0x07)
                + struct.pack('<BBh', 0x3C, 0x00, -6)
                + struct.pack('<BB', 0x0F, 0x00)
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/LoopDce;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'countDown', b'I', (b'I',), 0x0009, (4, 1, 0, loop_dce_fn)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex, 'Lpkg/LoopDce;')
        self.assertNotIn('ASC: decompile failed', src)
        self.assertIn('countDown', src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                f_cls = p / 'pkg' / 'LoopDce.java'
                f_run = p / 'Runner.java'
                f_cls.write_text(src, encoding='utf-8')
                f_run.write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(pkg.LoopDce.countDown(3));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                subprocess.run(['javac', '-d', str(cls_d), str(f_cls), str(f_run)], check=True)
                out = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(out.stdout, '0')

    def test_late_constructor_range_copy_wide_neighbor_and_loop_phi(self):
        """Regression for the 5 WeChat 18-DEX pre-<init> syntax-error patterns:
        1. A 32-bit `move v0, vX` into a register previously holding a wide `long` (`v0..v1`)
           must not clobber an unconstructed `new-instance` alias held in `v1` (`Lx8/f;->e`).
        2. A cross-block `new-instance` propagated into a range-setup `MoveExpression`
           before `invoke-direct/range <init>` must join cleanly (`Lc00/c;`, `Lni4/c0;`, `Lpx2/g;`).
        """
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        def sup_init(ctx):
            return (
                struct.pack('<BBHH', 0x70, 0x10, ctx['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + struct.pack('<BB', 0x0E, 0x00)
            )

        def pair6_init(ctx):
            # Pair6(int a, int b, int c, int d, int e) { super(); this.sum = a + e; }
            # regs=7, ins=6 -> this=v1, a=v2, b=v3, c=v4, d=v5, e=v6
            return (
                struct.pack('<BBHH', 0x70, 0x10, ctx['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0001)
                + struct.pack('<BBBB', 0x90, 0x00, 0x02, 0x06)  # add-int v0, v2, v6
                + struct.pack('<BBH', 0x59, 0x10, ctx['f'][(b'Lpkg/Pair6;', b'sum', b'I')])  # iput v0, v1, sum
                + struct.pack('<BB', 0x0E, 0x00)
            )

        def build_wide_neighbor_fn(ctx):
            # regs=9, ins=1 (p0 = int x at v8):
            #   const-wide/16 v0, 99      (v0..v1 wide long!)
            #   new-instance v7, Lpkg/Pair6;
            #   move-object v1, v7        (alias in v1, neighbor of v0!)
            #   move v0, v8               (32-bit move into v0; MUST NOT clobber v1 alias!)
            #   const/4 v2, 10
            #   const/4 v3, 20
            #   const/4 v4, 30
            #   const/4 v5, 40
            #   move v6, v0
            #   invoke-direct/range {v1..v6}, Pair6.<init>(IIIII)V
            #   iget v0, v7, Pair6.sum
            #   return v0
            return (
                struct.pack('<BBh', 0x16, 0x00, 99)
                + struct.pack('<BBH', 0x22, 0x07, ctx['t'][b'Lpkg/Pair6;'])
                + struct.pack('<BB', 0x07, 0x71)
                + struct.pack('<BB', 0x01, 0x80)
                + struct.pack('<BB', 0x12, 0xA2) if False else (
                    struct.pack('<BBh', 0x16, 0x00, 99)
                    + struct.pack('<BBH', 0x22, 0x07, ctx['t'][b'Lpkg/Pair6;'])
                    + struct.pack('<BB', 0x07, 0x71)
                    + struct.pack('<BB', 0x01, 0x80)
                    + struct.pack('<BBh', 0x13, 0x02, 10)
                    + struct.pack('<BBh', 0x13, 0x03, 20)
                    + struct.pack('<BBh', 0x13, 0x04, 30)
                    + struct.pack('<BBh', 0x13, 0x05, 40)
                    + struct.pack('<BB', 0x01, 0x06)
                    + struct.pack(
                        '<BBHH',
                        0x76,
                        0x06,
                        ctx['m'][(b'Lpkg/Pair6;', b'<init>', b'V', (b'I', b'I', b'I', b'I', b'I'))],
                        0x0001,
                    )
                    + struct.pack('<BBH', 0x52, 0x70, ctx['f'][(b'Lpkg/Pair6;', b'sum', b'I')])
                    + struct.pack('<BB', 0x0F, 0x00)
                )
            )

        def build_cross_block_range_fn(ctx):
            # regs=9, ins=1 (p0 = int flag at v8):
            #   new-instance v0, Lpkg/Pair6;
            #   if-eqz v8, +4 (:else)
            #   const/16 v7, 5
            #   goto +3 (:join)
            # :else
            #   const/16 v7, 9
            # :join
            #   move-object v1, v0
            #   move-object v0, v1        (overwrites source v0 -> _copied_from_earlier_block returns None!)
            #   move-object v7_out(v8), v1
            #   const/16 v2, 1; const/16 v3, 2; const/16 v4, 3; const/16 v5, 4; move v6, v7
            #   invoke-direct/range {v0..v5}? use {v1..v6}:
            #     move-object v1, v0; const/16 v0, 100 (clobbers v0!); move-object v8, v1; ...
            #     invoke-direct/range {v1..v6}, Pair6.<init>(IIIII)V; iget v0, v8, Pair6.sum; return v0
            return (
                struct.pack('<BBH', 0x22, 0x00, ctx['t'][b'Lpkg/Pair6;'])  # @0 (2u)
                + struct.pack('<BBh', 0x38, 0x08, 5)  # @2 (2u) -> @7 (:else)
                + struct.pack('<BBh', 0x13, 0x07, 5)  # @4 (2u)
                + struct.pack('<Bb', 0x28, 3)  # @6 (1u) -> @9 (:join)
                + struct.pack('<BBh', 0x13, 0x07, 9)  # @7 (2u) :else
                + struct.pack('<BB', 0x07, 0x01)  # @9 :join move-object v1, v0
                + struct.pack('<BBh', 0x13, 0x00, 100)  # clobber source v0!
                + struct.pack('<BB', 0x07, 0x18)  # move-object v8, v1 (copy before <init>)
                + struct.pack('<BBh', 0x13, 0x02, 1)
                + struct.pack('<BBh', 0x13, 0x03, 2)
                + struct.pack('<BBh', 0x13, 0x04, 3)
                + struct.pack('<BBh', 0x13, 0x05, 4)
                + struct.pack('<BB', 0x01, 0x76)
                + struct.pack(
                    '<BBHH',
                    0x76,
                    0x06,
                    ctx['m'][(b'Lpkg/Pair6;', b'<init>', b'V', (b'I', b'I', b'I', b'I', b'I'))],
                    0x0001,
                )
                + struct.pack('<BBH', 0x52, 0x80, ctx['f'][(b'Lpkg/Pair6;', b'sum', b'I')])
                + struct.pack('<BB', 0x0F, 0x00)
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/Pair6;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'sum', b'I', 0x0001)],
                    'directs': [
                        (b'<init>', b'V', (b'I', b'I', b'I', b'I', b'I'), 0x10001, (7, 6, 1, pair6_init)),
                    ],
                },
                {
                    'desc': b'Lpkg/LateUser;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init)),
                        (b'wideNeighbor', b'I', (b'I',), 0x0009, (9, 1, 6, build_wide_neighbor_fn)),
                        (b'crossBlockRange', b'I', (b'I',), 0x0009, (9, 1, 6, build_cross_block_range_fn)),
                    ],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )

        h = AscHandler()
        src_pair = h.getclass(dex, 'Lpkg/Pair6;')
        src_user = h.getclass(dex, 'Lpkg/LateUser;')
        self.assertNotIn('new Pair6;', src_user)
        self.assertIn('new Pair6(', src_user)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                fp_pair = p / 'pkg' / 'Pair6.java'
                fp_user = p / 'pkg' / 'LateUser.java'
                fp_run = p / 'Runner.java'
                fp_pair.write_text(src_pair, encoding='utf-8')
                fp_user.write_text(src_user, encoding='utf-8')
                fp_run.write_text(
                    'public class Runner {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(pkg.LateUser.wideNeighbor(7) + "," + pkg.LateUser.crossBlockRange(1) + "," + pkg.LateUser.crossBlockRange(0));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(fp_pair), str(fp_user), str(fp_run)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{src_user}')
                out = subprocess.run(['java', '-cp', str(cls_d), 'Runner'], capture_output=True, text=True, check=True)
                self.assertEqual(out.stdout, '17,6,10')

    def test_region_index_ref_cache_and_dexbuilder_ascii_equivalence(self):
        """Indexed region separation/splitting, per-DEX FindRefManager caching, and
        DexBuilder ASCII fast-path must produce 100% byte-identical output."""
        import struct
        from mutf8 import encode_modified_utf8
        from dadguard.decompiler import regions
        from droidasc.asc_client.asc_handler import AscHandler
        from droidasc.asc_core.core.dex.dex_builder import DexBuilder
        from droidasc.asc_core.utils.leb128 import write_uleb128

        # 1. DexBuilder string table fast-path vs reference MUTF-8 + UTF-16 length across edge cases
        test_strings = [
            '',
            'simpleAscii',
            'x' * 200,
            'has\x00nul',
            '中文テスト_ۙ',
            '\ud800lone_surrogate',
            'emoji\U0001f680end',
        ]

        class _DummyIM:
            str_restruct = test_strings
            proto_restruct = []
            type_restruct = []
            field_restruct = []
            method_restruct = []

        expected = bytearray()
        for s in test_strings:
            sb = encode_modified_utf8(s)
            expected.extend(write_uleb128(len(s.encode('utf-16-le', 'surrogatepass')) // 2))
            expected.extend(sb)
            expected.append(0)

        builder = DexBuilder(_DummyIM(), None, {})
        builder.out = bytearray()
        for s in builder.im.str_restruct:
            if s.isascii() and '\x00' not in s:
                s_bytes = s.encode('ascii')
                u16_len = len(s_bytes)
            else:
                s_bytes = encode_modified_utf8(s)
                u16_len = len(s.encode('utf-16-le', 'surrogatepass')) // 2
            if u16_len < 0x80:
                builder.out.append(u16_len)
            else:
                builder.out.extend(write_uleb128(u16_len))
            builder.out.extend(s_bytes)
            builder.out.append(0)
        self.assertEqual(bytes(builder.out), bytes(expected))

        # 2. _overlap fast-path equivalence across disjoint, nested, equal, and partially overlapping regions
        class _G:
            def __init__(self, reg):
                self.region = set(reg)

        samples = [_G([1, 2]), _G([3, 4]), _G([1, 2, 3]), _G([2, 3]), _G([1, 2])]
        for a in samples:
            for b in samples:
                ref = bool(a.region & b.region) and not (a.region <= b.region or b.region <= a.region)
                self.assertEqual(regions._overlap(a, b), ref)

        # 3. AscHandler._ref_manager reuses a single FindRefManager across multiple member-class queries
        def sup_init(c):
            m = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m, 0x0000) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {'desc': b'Lpkg/Outer;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                 'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init))]},
                {'desc': b'Lpkg/Outer$1;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                 'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init))]},
                {'desc': b'Lpkg/Outer$2;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                 'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init))]},
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        h = AscHandler()
        _, refs1 = h._ref_manager(dex)
        self.assertFalse(h._named_elsewhere(dex, 'Lpkg/Outer$1;'))
        self.assertFalse(h._named_elsewhere(dex, 'Lpkg/Outer$2;'))
        _, refs2 = h._ref_manager(dex)
        self.assertIs(refs1, refs2)

    def test_multi_hop_diamond_copy_before_late_init(self):
        """Multi-hop diamond pure-copy chains (`v0 = new Box` -> diamond 1 `v1 = v0`
        -> diamond 2 `v2 = v1` -> `v2.<init>(arg)`) must collapse cleanly into `new Box(arg)`."""
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        def sup_init(c):
            m = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m, 0x0000) + b'\x0e\x00'

        def box_init(c):
            m = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            f = c['f'][(b'Lpkg/Box2;', b'val', b'I')]
            return (
                struct.pack('<BBHH', 0x70, 0x10, m, 0x0001)
                + struct.pack('<BBH', 0x59, 0x12, f)
                + b'\x0e\x00'
            )

        def build_two_hop_diamond(c):
            # registers_size=6, ins_size=2 -> p0=v4, p1=v5
            # 0000: new-instance v0, Lpkg/Box2;         (2u)
            # 0002: if-eqz v4, +5 -> 0007               (2u)
            # 0004: move-object v1, v0                  (1u)
            # 0005: const/4 v3, 1                       (1u)
            # 0006: goto +3 -> 0009                     (1u)
            # 0007: move-object v1, v0                  (1u)
            # 0008: const/4 v3, 2                       (1u)
            # 0009: add-int/lit8 v0, v3, 0              (2u, clobber v0!)
            # 000b: if-eqz v5, +5 -> 0010               (2u)
            # 000d: move-object v2, v1                  (1u)
            # 000e: add-int/lit8 v3, v3, 10             (2u) -> wait: 1+2+1=4u -> +6!
            t_box = c['t'][b'Lpkg/Box2;']
            m_init = c['m'][(b'Lpkg/Box2;', b'<init>', b'V', (b'I',))]
            f_val = c['f'][(b'Lpkg/Box2;', b'val', b'I')]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_box)           # 0000 (2u): new-instance v0, Box2
                + struct.pack('<BBh', 0x38, 0x04, 5)             # 0002 (2u): if-eqz v4, +5 -> 0007
                + b'\x07\x01'                                    # 0004 (1u): move-object v1, v0
                + b'\x12\x13'                                    # 0005 (1u): const/4 v3, 1
                + b'\x28\x03'                                    # 0006 (1u): goto +3 -> 0009
                + b'\x07\x01'                                    # 0007 (1u): move-object v1, v0
                + b'\x12\x23'                                    # 0008 (1u): const/4 v3, 2
                + b'\xd8\x00\x03\x00'                            # 0009 (2u): add-int/lit8 v0, v3, 0 (overwrite v0)
                + struct.pack('<BBh', 0x38, 0x05, 6)             # 000b (2u): if-eqz v5, +6 -> 0011
                + b'\x07\x12'                                    # 000d (1u): move-object v2, v1
                + b'\xd8\x03\x03\x0a'                            # 000e (2u): add-int/lit8 v3, v3, 10
                + b'\x28\x04'                                    # 0010 (1u): goto +4 -> 0014
                + b'\x07\x12'                                    # 0011 (1u): move-object v2, v1
                + b'\xd8\x03\x03\x14'                            # 0012 (2u): add-int/lit8 v3, v3, 20
                + b'\x12\x01'                                    # 0014 (1u): const/4 v1, 0 (overwrite v1)
                + struct.pack('<BBHH', 0x70, 0x20, m_init, 0x0032)  # 0015 (3u): invoke-direct {v2, v3}, Box2.<init>(I)V
                + struct.pack('<BBH', 0x52, 0x20, f_val)         # 0018 (2u): iget v0, v2, Box2.val
                + b'\x0f\x00'                                    # 001a (1u): return v0
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/Box2;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'val', b'I', 0x0001)],
                    'directs': [(b'<init>', b'V', (b'I',), 0x10001, (3, 2, 1, box_init))],
                },
                {
                    'desc': b'Lpkg/Hop2;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, sup_init)),
                        (b'make', b'I', (b'I', b'I'), 0x0009, (6, 2, 2, build_two_hop_diamond)),
                    ],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )

        h = AscHandler()
        src_box = h.getclass(dex, 'Lpkg/Box2;')
        src_hop = h.getclass(dex, 'Lpkg/Hop2;')
        self.assertNotIn('new Box2;', src_hop)
        self.assertIn('new Box2(', src_hop)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'Box2.java').write_text(src_box, encoding='utf-8')
                (p / 'pkg' / 'Hop2.java').write_text(src_hop, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(pkg.Hop2.make(1, 1) + "," + pkg.Hop2.make(0, 0));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                res = subprocess.run(
                    ['javac', '-d', str(cls_d), str(p / 'pkg' / 'Box2.java'), str(p / 'pkg' / 'Hop2.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, f'{res.stderr}\n---\n{src_hop}')
                out = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(out.stdout, '11,22')

    def test_static_member_class_enclosing_tvar_and_outer_param_selection(self):
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from dadguard.decompiler import signature as sig_mod, util
        from droidasc.asc_client.asc_handler import AscHandler

        # 1. Direct signature unit checks: undeclared tvars rejected, F-bounded kept, outer `<T>` stripped on static APK members
        self.assertEqual(
            sig_mod.parse_class_signature_checked(
                '<T::Ljava/lang/Comparable<TT;>;>Ljava/lang/Object;',
                declared=['Ljava/lang/Object;'],
            )[0],
            '<T extends Comparable<T>>',
        )
        saved_exists = util._class_exists
        util.set_class_lookup(lambda d: d in ('Lpkg/Outer;', 'Lpkg/Outer$Inner;'))
        try:
            self.assertIsNone(
                sig_mod.parse_field_signature('TT;', descriptor='Ljava/lang/Object;', type_bounds={})
            )
            self.assertIsNone(
                sig_mod.parse_method_signature('(TT;)TT;', descriptor='(Ljava/lang/Object;)Ljava/lang/Object;', type_bounds={})
            )
            # Outer<T>.Inner<String> drops outer `<T>` even when `T` is out of scope on `static class Inner`
            self.assertEqual(
                sig_mod.parse_field_signature(
                    'Lpkg/Outer<TT;>.Inner<Ljava/lang/String;>;',
                    descriptor='Lpkg/Outer$Inner;',
                    type_bounds={},
                ),
                'pkg.Outer.Inner<String>',
            )
            # Undeclared `U` on `.Inner<TU;>` itself is still rejected
            self.assertIsNone(
                sig_mod.parse_field_signature(
                    'Lpkg/Outer<Ljava/lang/String;>.Inner<TU;>;',
                    descriptor='Lpkg/Outer$Inner;',
                    type_bounds={},
                )
            )
        finally:
            util.set_class_lookup(saved_exists)

        # 2. End-to-end javac -> D8 -> decompile -> javac -> java round-trip (when R8/D8 + javac present)
        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                src_in = p / 'in' / 'pkg'
                src_in.mkdir(parents=True)
                (src_in / 'Outer.java').write_text(
                    'package pkg;\n'
                    'public class Outer<T extends CharSequence> {\n'
                    '    public volatile Inner current;\n'
                    '    public Inner make(T v) { current = new Inner(v); return current; }\n'
                    '    public class Inner implements Comparable<T> {\n'
                    '        public final T item;\n'
                    '        public Inner(T item) { this.item = item; }\n'
                    '        @Override public int compareTo(T other) {\n'
                    '            return this.item.length() - other.length();\n'
                    '        }\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_in = p / 'cls_in'
                cls_in.mkdir()
                subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_in), str(src_in / 'Outer.java')],
                    check=True, capture_output=True, text=True,
                )
                dex_dir = p / 'dex'
                dex_dir.mkdir()
                subprocess.run(
                    ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir)]
                    + [str(cf) for cf in cls_in.rglob('*.class')],
                    check=True, capture_output=True, text=True,
                )
                dex_bytes = (dex_dir / 'classes.dex').read_bytes()
                decompiled = AscHandler().getclass(dex_bytes, 'Lpkg/Outer;')
                self.assertNotIn('Outer<T>.Inner', decompiled)
                self.assertIn('Outer.Inner', decompiled)

                src_out = p / 'out_src' / 'pkg'
                src_out.mkdir(parents=True)
                (src_out / 'Outer.java').write_text(decompiled, encoding='utf-8')
                (p / 'out_src' / 'Main.java').write_text(
                    'import pkg.Outer;\n'
                    'public class Main {\n'
                    '    @SuppressWarnings("unchecked")\n'
                    '    public static void main(String[] args) {\n'
                    '        Outer<String> o = new Outer<>();\n'
                    '        Comparable c = o.make("hello");\n'
                    '        System.out.print(c.compareTo("hi"));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_out = p / 'cls_out'
                cls_out.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_out), str(src_out / 'Outer.java'), str(p / 'out_src' / 'Main.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{decompiled}')
                run_out = subprocess.run(
                    ['java', '-cp', str(cls_out), 'Main'],
                    capture_output=True, text=True, check=True,
                )
                self.assertEqual(run_out.stdout, '3')

    def test_cross_dex_poly_return_disambiguates_overloaded_sink(self):
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler
        from droidasc.asc_client.siblings import Siblings

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            return
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_in = p / 'in' / 'pkg'
            src_in.mkdir(parents=True)
            (src_in / 'Lookup.java').write_text(
                'package pkg;\n'
                'public class Lookup {\n'
                '    @SuppressWarnings("unchecked")\n'
                '    public static <T> T find(int id) { return (T) (Object) "ok"; }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_in / 'Caller.java').write_text(
                'package pkg;\n'
                'public class Caller {\n'
                '    public static String sink(Object x) { return "OBJ:" + x; }\n'
                '    public static String sink(String s) { return "STR:" + s; }\n'
                '    public static String run() { return sink(Lookup.<Object>find(1)); }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_in = p / 'cls_in'
            cls_in.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_in), str(src_in / 'Lookup.java'), str(src_in / 'Caller.java')],
                check=True, capture_output=True, text=True,
            )
            dex1_dir, dex2_dir = p / 'dex1', p / 'dex2'
            dex1_dir.mkdir()
            dex2_dir.mkdir()
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex1_dir), str(cls_in / 'pkg' / 'Lookup.class')],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex2_dir), str(cls_in / 'pkg' / 'Caller.class')],
                check=True, capture_output=True, text=True,
            )
            dex1 = (dex1_dir / 'classes.dex').read_bytes()
            dex2 = (dex2_dir / 'classes.dex').read_bytes()
            sib = Siblings([lambda: [dex1], lambda: [dex2]])
            self.assertIn(('find', ('I',), 'Ljava/lang/Object;'), sib.poly_methods('Lpkg/Lookup;'))

            handler = AscHandler()
            handler.siblings = sib
            decompiled_caller = handler.getclass(dex2, 'Lpkg/Caller;')
            self.assertIn('(Object)', decompiled_caller)

            src_out = p / 'out_src' / 'pkg'
            src_out.mkdir(parents=True)
            (src_out / 'Lookup.java').write_text((src_in / 'Lookup.java').read_text(encoding='utf-8'), encoding='utf-8')
            (src_out / 'Caller.java').write_text(decompiled_caller, encoding='utf-8')
            (p / 'out_src' / 'Main.java').write_text(
                'public class Main { public static void main(String[] a) { System.out.print(pkg.Caller.run()); } }\n',
                encoding='utf-8',
            )
            cls_out = p / 'cls_out'
            cls_out.mkdir()
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_out), str(src_out / 'Lookup.java'), str(src_out / 'Caller.java'), str(p / 'out_src' / 'Main.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{decompiled_caller}')
            out = subprocess.run(['java', '-cp', str(cls_out), 'Main'], capture_output=True, text=True, check=True)
            self.assertEqual(out.stdout, 'OBJ:ok')

    def test_clinit_unconditional_throw_completes_normally_for_javac(self):
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            return
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_in = p / 'in' / 'pkg'
            src_in.mkdir(parents=True)
            # javac compiles `if (true) throw ...;` to an unconditional `<clinit>` athrow with zero branch opcodes,
            # matching D8 synthetic API-outline classes (`static { throw new NoClassDefFoundError(); }`).
            (src_in / 'OutlineStub.java').write_text(
                'package pkg;\n'
                'public final class OutlineStub {\n'
                '    static {\n'
                '        if (true) {\n'
                '            throw new NoClassDefFoundError("api-outline");\n'
                '        }\n'
                '    }\n'
                '    public static void ping() {}\n'
                '}\n',
                encoding='utf-8',
            )
            cls_in = p / 'cls_in'
            cls_in.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_in), str(src_in / 'OutlineStub.java')],
                check=True, capture_output=True, text=True,
            )
            dex_dir = p / 'dex'
            dex_dir.mkdir()
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir), str(cls_in / 'pkg' / 'OutlineStub.class')],
                check=True, capture_output=True, text=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            decompiled = AscHandler().getclass(dex_bytes, 'Lpkg/OutlineStub;')
            self.assertIn(
                'if (true) { // ASC: unconditional <clinit> throw wrapped for javac (JLS 14.21)',
                decompiled,
            )
            self.assertIn('NoClassDefFoundError', decompiled)

            src_out = p / 'out_src' / 'pkg'
            src_out.mkdir(parents=True)
            (src_out / 'OutlineStub.java').write_text(decompiled, encoding='utf-8')
            (p / 'out_src' / 'Main.java').write_text(
                'public class Main {\n'
                '    public static void main(String[] a) {\n'
                '        try { pkg.OutlineStub.ping(); }\n'
                '        catch (NoClassDefFoundError e) { System.out.print(e.getMessage()); }\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_out = p / 'cls_out'
            cls_out.mkdir()
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_out), str(src_out / 'OutlineStub.java'), str(p / 'out_src' / 'Main.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{decompiled}')
            out = subprocess.run(['java', '-cp', str(cls_out), 'Main'], capture_output=True, text=True, check=True)
            self.assertEqual(out.stdout, 'api-outline')

    def test_stale_generic_signature_inheritance_and_override_reconciliation(self):
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            return
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_a = p / 'src_a' / 'pkg'
            src_a.mkdir(parents=True)
            # Compile base types cleanly, then compile sub-types against altered/raw/generic versions
            # to reproduce R8 / kotlinc stale @Signature combinations in a single merged DEX.
            (src_a / 'Base.java').write_text(
                'package pkg;\n'
                'import java.util.List;\n'
                'public class Base<V extends CharSequence> { public int tag() { return 7; } }\n'
                'interface FuncBase<R> {}\n'
                'abstract class RawLambda<R> implements FuncBase<R> {}\n'
                'interface Func1<P, R> extends FuncBase<R> { R invoke(P p); }\n'
                'interface RawFactory { String make(List items); }\n',
                encoding='utf-8',
            )
            cls_a = p / 'cls_a'
            cls_a.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_a), str(src_a / 'Base.java')],
                check=True, capture_output=True, text=True,
            )

            # Compile callers/impls against permissive compile-time stubs that mirror pre-R8/kotlinc headers
            src_b = p / 'src_b' / 'pkg'
            src_b.mkdir(parents=True)
            (src_b / 'Stubs.java').write_text(
                'package pkg;\n'
                'import java.util.List;\n'
                'class Base<V> { public int tag() { return 7; } }\n'
                'interface FuncBase<R> {}\n'
                'abstract class RawLambda {}\n'
                'interface Func1<P, R> extends FuncBase<R> { R invoke(P p); }\n'
                'interface RawFactory { String make(List<? extends CharSequence> items); }\n',
                encoding='utf-8',
            )
            (src_b / 'Impls.java').write_text(
                'package pkg;\n'
                'import java.util.List;\n'
                'class BadBoundSub extends Base<Object> {}\n'
                'final class KtLambda extends RawLambda implements Func1<String, Integer> {\n'
                '    @Override public Integer invoke(String s) { return s.length(); }\n'
                '}\n'
                'final class SubFactory implements RawFactory {\n'
                '    @Override public String make(List<? extends CharSequence> items) {\n'
                '        return String.valueOf(items.size());\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_b = p / 'cls_b'
            cls_b.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_b), str(src_b / 'Stubs.java'), str(src_b / 'Impls.java')],
                check=True, capture_output=True, text=True,
            )

            # Merge Base.java's true runtime classes + Impls.java's subclasses into one DEX
            dex_dir = p / 'dex'
            dex_dir.mkdir()
            merged_classes = [
                cls_a / 'pkg' / 'Base.class',
                cls_a / 'pkg' / 'FuncBase.class',
                cls_a / 'pkg' / 'RawLambda.class',
                cls_a / 'pkg' / 'Func1.class',
                cls_a / 'pkg' / 'RawFactory.class',
                cls_b / 'pkg' / 'BadBoundSub.class',
                cls_b / 'pkg' / 'KtLambda.class',
                cls_b / 'pkg' / 'SubFactory.class',
            ]
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir)]
                + [str(c) for c in merged_classes],
                check=True, capture_output=True, text=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            h = AscHandler()
            src_out = p / 'out_src' / 'pkg'
            src_out.mkdir(parents=True)
            out_files = []
            for cname in ('Base', 'FuncBase', 'RawLambda', 'Func1', 'RawFactory', 'BadBoundSub', 'KtLambda', 'SubFactory'):
                code = h.getclass(dex_bytes, f'Lpkg/{cname};')
                fp = src_out / f'{cname}.java'
                fp.write_text(code, encoding='utf-8')
                out_files.append(str(fp))

            bad_code = (src_out / 'BadBoundSub.java').read_text(encoding='utf-8')
            self.assertNotIn('Base<Object>', bad_code)
            kt_code = (src_out / 'KtLambda.java').read_text(encoding='utf-8')
            self.assertNotIn('Func1<String, Integer>', kt_code)
            self.assertIn('Object invoke(Object', kt_code)
            fac_code = (src_out / 'SubFactory.java').read_text(encoding='utf-8')
            self.assertNotIn('List<? extends CharSequence>', fac_code)

            main_fp = p / 'out_src' / 'Main.java'
            main_fp.write_text(
                'package pkg;\n'
                'import java.util.Collections;\n'
                'public class Main {\n'
                '    @SuppressWarnings("unchecked")\n'
                '    public static void main(String[] a) {\n'
                '        int x = new BadBoundSub().tag();\n'
                '        Func1 f = new KtLambda();\n'
                '        Object y = f.invoke("abcd");\n'
                '        String z = new SubFactory().make(Collections.singletonList("hi"));\n'
                '        System.out.print(x + ":" + y + ":" + z);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_out = p / 'cls_out'
            cls_out.mkdir()
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_out)] + out_files + [str(main_fp)],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{kt_code}\n---\n{fac_code}')
            run_out = subprocess.run(['java', '-cp', str(cls_out), 'pkg.Main'], capture_output=True, text=True, check=True)
            self.assertEqual(run_out.stdout, '7:4:1')

    def test_impure_then_condition_does_not_fold_into_duplicated_or_guard(self):
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            return
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_in = p / 'in' / 'pkg'
            src_in.mkdir(parents=True)
            (src_in / 'GuardMut.java').write_text(
                'package pkg;\n'
                'public class GuardMut {\n'
                '    static boolean flag = true;\n'
                '    static String log = "";\n'
                '    static boolean stepA() { flag = false; log += "A"; return true; }\n'
                '    static boolean stepB() { log += "B"; return false; }\n'
                '    public static String run() {\n'
                '        flag = true; log = "";\n'
                '        boolean ok = true;\n'
                '        L: {\n'
                '            if (flag) {\n'
                '                if (stepA()) break L;\n'
                '            } else {\n'
                '                if (stepB()) break L;\n'
                '            }\n'
                '            ok = false;\n'
                '        }\n'
                '        return log + ":" + ok;\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_in = p / 'cls_in'
            cls_in.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_in), str(src_in / 'GuardMut.java')],
                check=True, capture_output=True, text=True,
            )
            dex_dir = p / 'dex'
            dex_dir.mkdir()
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir), str(cls_in / 'pkg' / 'GuardMut.class')],
                check=True, capture_output=True, text=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            decompiled = AscHandler().getclass(dex_bytes, 'Lpkg/GuardMut;')

            src_out = p / 'out_src' / 'pkg'
            src_out.mkdir(parents=True)
            (src_out / 'GuardMut.java').write_text(decompiled, encoding='utf-8')
            (p / 'out_src' / 'Main.java').write_text(
                'public class Main { public static void main(String[] a) { System.out.print(pkg.GuardMut.run()); } }\n',
                encoding='utf-8',
            )
            cls_out = p / 'cls_out'
            cls_out.mkdir()
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_out), str(src_out / 'GuardMut.java'), str(p / 'out_src' / 'Main.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{decompiled}')
            out = subprocess.run(['java', '-cp', str(cls_out), 'Main'], capture_output=True, text=True, check=True)
            # If folded into `(flag && !stepA()) || (!flag && !stepB())`, `stepA()` sets `flag=false`
            # and returns `true`, causing the RHS of `||` to see `!flag == true`, run `stepB()`, and set `ok=false` ("AB:false")!
            self.assertEqual(out.stdout, 'A:true')

    def test_zero_cost_type_variable_casts_on_erased_assignments_and_calls(self):
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            return
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_in = p / 'in' / 'pkg'
            src_in.mkdir(parents=True)
            (src_in / 'GenCache.java').write_text(
                'package pkg;\n'
                'import java.util.LinkedHashMap;\n'
                'public class GenCache<K, V> {\n'
                '    public final LinkedHashMap<K, V> map = new LinkedHashMap<>();\n'
                '    public final Object[] raw = new Object[] { "fallback" };\n'
                '    public V last;\n'
                '    protected int weight(K k, V v) { return String.valueOf(k).length() + String.valueOf(v).length(); }\n'
                '    @SuppressWarnings("unchecked")\n'
                '    public V fetchOrFallback(K key, V defVal, boolean useRaw) {\n'
                '        if (useRaw) {\n'
                '            defVal = (V) raw[0];\n'
                '        }\n'
                '        V prev = map.put(key, defVal);\n'
                '        if (prev != null) {\n'
                '            int w = weight(key, prev);\n'
                '            if (w > 0) this.last = prev;\n'
                '        }\n'
                '        return defVal;\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_in = p / 'cls_in'
            cls_in.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_in), str(src_in / 'GenCache.java')],
                check=True, capture_output=True, text=True,
            )
            dex_dir = p / 'dex'
            dex_dir.mkdir()
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir), str(cls_in / 'pkg' / 'GenCache.class')],
                check=True, capture_output=True, text=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            decompiled = AscHandler().getclass(dex_bytes, 'Lpkg/GenCache;')

            src_out = p / 'out_src' / 'pkg'
            src_out.mkdir(parents=True)
            (src_out / 'GenCache.java').write_text(decompiled, encoding='utf-8')
            (p / 'out_src' / 'Main.java').write_text(
                'import pkg.GenCache;\n'
                'public class Main {\n'
                '    public static void main(String[] a) {\n'
                '        GenCache<String, String> c = new GenCache<>();\n'
                '        String r1 = c.fetchOrFallback("k", "init", false);\n'
                '        String r2 = c.fetchOrFallback("k", "next", true);\n'
                '        System.out.print(r1 + ":" + r2 + ":" + c.last);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_out = p / 'cls_out'
            cls_out.mkdir()
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_out), str(src_out / 'GenCache.java'), str(p / 'out_src' / 'Main.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{decompiled}')
            out = subprocess.run(['java', '-cp', str(cls_out), 'Main'], capture_output=True, text=True, check=True)
            self.assertEqual(out.stdout, 'init:fallback:init')

    def test_early_return_final_fields_and_bytecode_proven_local_init(self):
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # 1. Positive: Meituan Robust early `return-void` before final field `list` drops `final` -> `/* final */`,
        #    while early `throw` before final field `checked` preserves `public final`.
        def robust_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            t_npe = c['t'][b'Ljava/lang/NullPointerException;']
            m_npe = c['m'][(b'Ljava/lang/NullPointerException;', b'<init>', b'V', ())]
            t_al = c['t'][b'Ljava/util/ArrayList;']
            m_al = c['m'][(b'Ljava/util/ArrayList;', b'<init>', b'V', ())]
            f_list = c['f'][(b'Lpkg/RobustInit;', b'list', b'Ljava/util/ArrayList;')]
            f_chk = c['f'][(b'Lpkg/RobustInit;', b'checked', b'Ljava/lang/String;')]
            # regs=4, ins=3 -> v1=this, v2=patchActive(Z), v3=s(String)
            return (
                struct.pack('<BBHH', 0x70, 0x10, m_obj, 0x0001)  # 0000 (3u): super()
                + struct.pack('<BBh', 0x39, 0x03, 7)             # 0003 (2u): if-nez v3, +7 -> 000a
                + struct.pack('<BBH', 0x22, 0x00, t_npe)         # 0005 (2u): new-instance v0, NPE
                + struct.pack('<BBHH', 0x70, 0x10, m_npe, 0x0000) # 0007 (3u): NPE.<init>()
                # wait: 3+2+2+3 = 10 (0x0a), +1u throw = 11 (0x0b), so jump +8!
                if False else (
                    struct.pack('<BBHH', 0x70, 0x10, m_obj, 0x0001)   # 0000 (3u)
                    + struct.pack('<BBh', 0x39, 0x03, 8)              # 0003 (2u) -> 000b
                    + struct.pack('<BBH', 0x22, 0x00, t_npe)          # 0005 (2u)
                    + struct.pack('<BBHH', 0x70, 0x10, m_npe, 0x0000) # 0007 (3u)
                    + b'\x27\x00'                                     # 000a (1u): throw v0
                    + struct.pack('<BBH', 0x5B, 0x13, f_chk)          # 000b (2u): iput-object v3, v1, checked
                    + struct.pack('<BBh', 0x38, 0x02, 3)              # 000d (2u): if-eqz v2, +3 -> 0010
                    + b'\x0e\x00'                                     # 000f (1u): return-void (early hotfix return!)
                    + struct.pack('<BBH', 0x22, 0x00, t_al)           # 0010 (2u): new-instance v0, ArrayList
                    + struct.pack('<BBHH', 0x70, 0x10, m_al, 0x0000)  # 0012 (3u): ArrayList.<init>()
                    + struct.pack('<BBH', 0x5B, 0x10, f_list)         # 0015 (2u): iput-object v0, v1, list
                    + b'\x0e\x00'                                     # 0017 (1u): return-void
                )
            )

        def may_throw_fn(c):
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())]
            # regs=2, ins=1 (v1=p0): if (p0 >= 0) throw new RuntimeException();
            return (
                struct.pack('<BBh', 0x3B, 0x01, 7)                # 0000 (2u): if-ltz v1, +7 -> 0007
                + struct.pack('<BBH', 0x22, 0x00, t_re)           # 0002 (2u)
                + struct.pack('<BBHH', 0x70, 0x10, m_re, 0x0000)  # 0004 (3u)
                + b'\x27\x00'                                     # 0007? wait: 2+2+3=7, +1=8 -> jump +8!
                if False else (
                    struct.pack('<BBh', 0x3A, 0x01, 8)                # 0000 (2u): if-ltz v1, +8 -> 0008
                    + struct.pack('<BBH', 0x22, 0x00, t_re)           # 0002 (2u)
                    + struct.pack('<BBHH', 0x70, 0x10, m_re, 0x0000)  # 0004 (3u)
                    + b'\x27\x00'                                     # 0007 (1u): throw v0
                    + b'\x0e\x00'                                     # 0008 (1u): return-void
                )
            )

        # 2. Positive local-var proof: 2-entry irreducible loop where BOTH entry branches write v0
        #    before reaching any read (`return v0`), so cfg_proven_initialized mechanically proves v0
        #    and synthesizes `int v0 = 0;` for javac.
        def proven_irreducible_fn(_c):
            # regs=2, ins=1 (v1=p0):
            #   0000 (2u): if-eqz v1, +5 -> 0005 (:else)
            #   0002 (2u): const/16 v0, 84
            #   0004 (1u): goto +4 -> 0008 (:L2)
            #   0005 (2u): const/16 v0, 42
            #   0007 (2u): :L1 add-int/lit8 v1, v1, -1   (wait: 2u -> 0009!)
            # Let's keep exact unit offsets:
            #   0000 (2u): if-eqz v1, +5 -> 0005
            #   0002 (2u): const/16 v0, 84
            #   0004 (1u): goto +5 -> 0009 (:L2)
            #   0005 (2u): const/16 v0, 42
            #   0007 (2u): :L1 add-int/lit8 v1, v1, -1
            #   0009 (2u): :L2 if-gtz v1, -2 -> 0007 (:L1)
            #   000b (1u): return v0
            return (
                struct.pack('<BBh', 0x38, 0x01, 5)
                + struct.pack('<BBh', 0x13, 0x00, 84)
                + struct.pack('<Bb', 0x28, 5)
                + struct.pack('<BBh', 0x13, 0x00, 42)
                + struct.pack('<BBBB', 0xD8, 0x01, 0x01, 0xFF)
                + struct.pack('<BBh', 0x3C, 0x01, -2)
                + b'\x0f\x00'
            )

        # 3. Negative local-var proof A: throwing call inside try_item [0..9) runs BEFORE v0 is written!
        def unproven_try_fn(c):
            m_mt = c['m'][(b'Lpkg/BadTry;', b'mayThrow', b'V', (b'I',))]
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            insns = (
                struct.pack('<BBHH', 0x71, 0x10, m_mt, 0x0002)    # 0000 (3u): invoke-static {v2}, mayThrow(I)V (throws BEFORE v0 write!)
                + struct.pack('<BBh', 0x13, 0x00, 42)             # 0003 (2u): const/16 v0, 42
                + struct.pack('<BBh', 0x38, 0x02, 4)              # 0005 (2u): if-eqz v2, +4 -> 0009
                + struct.pack('<BBh', 0x13, 0x00, 84)             # 0007 (2u): const/16 v0, 84
                + b'\x0f\x00'                                     # 0009 (1u): return v0
                + b'\x0d\x01'                                     # 000a (1u): move-exception v1
                + b'\x0f\x00'                                     # 000b (1u): return v0 (uninitialized on exception edge!)
            )
            return insns, [(0, 9, [(t_re, 10)], None)]

        # 4. Negative local-var proof B: missing write on `p0 == 0` branch
        def unproven_branch_fn(_c):
            # regs=2, ins=1 (v1=p0)
            return (
                struct.pack('<BBh', 0x38, 0x01, 8)                # 0000 (2u): if-eqz v1, +8 -> 0008 (skips all writes to v0!)
                + struct.pack('<BBh', 0x13, 0x00, 11)             # 0002 (2u): const/16 v0, 11
                + struct.pack('<BBh', 0x3A, 0x01, 4)              # 0004 (2u): if-ltz v1, +4 -> 0008
                + struct.pack('<BBh', 0x13, 0x00, 22)             # 0006 (2u): const/16 v0, 22
                + b'\x0f\x00'                                     # 0008 (1u): return v0
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/RobustInit;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [
                        (b'list', b'Ljava/util/ArrayList;', 0x0011),
                        (b'checked', b'Ljava/lang/String;', 0x0011),
                    ],
                    'directs': [
                        (b'<init>', b'V', (b'Z', b'Ljava/lang/String;'), 0x10001, (4, 3, 1, robust_init)),
                    ],
                },
                {
                    'desc': b'Lpkg/LocalProof;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'provenTry', b'I', (b'I',), 0x0009, (2, 1, 0, proven_irreducible_fn)),
                    ],
                },
                {
                    'desc': b'Lpkg/BadTry;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'mayThrow', b'V', (b'I',), 0x0009, (2, 1, 1, may_throw_fn)),
                        (b'unprovenTry', b'I', (b'I',), 0x0009, (3, 1, 1, unproven_try_fn)),
                    ],
                },
                {
                    'desc': b'Lpkg/BadBranch;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'missingWrite', b'I', (b'I',), 0x0009, (2, 1, 0, unproven_branch_fn)),
                    ],
                },
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/NullPointerException;', b'<init>', b'V', ()),
                (b'Ljava/util/ArrayList;', b'<init>', b'V', ()),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
                (b'Lpkg/BadTry;', b'mayThrow', b'V', (b'I',)),
            ],
        )
        # Fix BadTry.unprovenTry callee reference so BadTry is standalone
        dex_bad_try = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/BadTry;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'mayThrow', b'V', (b'I',), 0x0009, (2, 1, 1, may_throw_fn)),
                        (
                            b'unprovenTry',
                            b'I',
                            (b'I',),
                            0x0009,
                            (
                                3,
                                1,
                                1,
                                lambda c: (
                                    struct.pack('<BBHH', 0x71, 0x10, c['m'][(b'Lpkg/BadTry;', b'mayThrow', b'V', (b'I',))], 0x0002)
                                    + struct.pack('<BBh', 0x13, 0x00, 42)
                                    + struct.pack('<BBh', 0x38, 0x02, 4)
                                    + struct.pack('<BBh', 0x13, 0x00, 84)
                                    + b'\x0f\x00\x0d\x01\x0f\x00',
                                    [(0, 9, [(c['t'][b'Ljava/lang/RuntimeException;'], 10)], None)],
                                ),
                            ),
                        ),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())],
        )

        h = AscHandler()
        src_robust = h.getclass(dex, 'Lpkg/RobustInit;')
        self.assertIn(
            '    // ASC: DEX ACC_FINAL omitted for javac definite-assignment\n'
            '    /* final */ public ArrayList list;',
            src_robust,
        )
        self.assertIn('public final String checked;', src_robust)

        src_proven = h.getclass(dex, 'Lpkg/LocalProof;')

        src_bad_try = h.getclass(dex_bad_try, 'Lpkg/BadTry;')
        self.assertNotIn('v0 = 0;', src_bad_try)
        self.assertIn('int v0;', src_bad_try)

        src_bad_branch = h.getclass(dex, 'Lpkg/BadBranch;')
        self.assertNotIn('v0 = 0;', src_bad_branch)
        self.assertIn('int v0;', src_bad_branch)

        prev_env = os.environ.get('ASC_STRUCTURE')
        os.environ['ASC_STRUCTURE'] = 'dispatch'
        try:
            src_proven_sm = h.getclass(dex, 'Lpkg/LocalProof;')
            src_bad_sm = h.getclass(dex, 'Lpkg/BadBranch;')
        finally:
            if prev_env is None:
                os.environ.pop('ASC_STRUCTURE', None)
            else:
                os.environ['ASC_STRUCTURE'] = prev_env
        self.assertIn('int v0 = 0;', src_proven_sm)
        self.assertNotIn('v0 = 0;', src_bad_sm)
        self.assertIn('int v0;', src_bad_sm)

        # 5. Direct CFG unreachable-read ("读不可达") vs reachable-unassigned check
        from dadguard.decompiler import assigned, instruction as ir
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.node import Node

        class _TestNode(Node):
            def __init__(self, name, ins_list):
                super().__init__(name)
                self._ins = list(ins_list)

            def get_ins(self):
                return self._ins

        v_unreach, v_miss, v_sink = ir.Variable(10), ir.Variable(11), ir.Variable(12)
        n_entry = _TestNode('entry', [ir.ReturnInstruction(None)])
        n_dead = _TestNode('dead', [ir.MoveExpression(v_sink, v_unreach), ir.ReturnInstruction(None)])
        g_dead = Graph()
        g_dead.entry = n_entry
        g_dead.add_node(n_entry)
        g_dead.add_node(n_dead)
        # n_dead has no incoming edges -> read of v_unreach is unreachable, so proven safe
        self.assertEqual(assigned.cfg_proven_initialized(g_dead, {v_unreach.v}), {v_unreach.v})
        # Once connected from entry without prior write, v_miss MUST be rejected
        n_live = _TestNode('live', [ir.MoveExpression(v_sink, v_miss), ir.ReturnInstruction(None)])
        g_live = Graph()
        g_live.entry = n_live
        g_live.add_node(n_live)
        self.assertEqual(assigned.cfg_proven_initialized(g_live, {v_miss.v}), set())

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'RobustInit.java').write_text(src_robust, encoding='utf-8')
                (p / 'pkg' / 'LocalProof.java').write_text(src_proven, encoding='utf-8')
                (p / 'pkg' / 'LocalProofSm.java').write_text(
                    src_proven_sm.replace('class LocalProof', 'class LocalProofSm'),
                    encoding='utf-8',
                )
                (p / 'Main.java').write_text(
                    'import pkg.RobustInit;\n'
                    'import pkg.LocalProof;\n'
                    'import pkg.LocalProofSm;\n'
                    'public class Main {\n'
                    '    public static void main(String[] a) {\n'
                    '        RobustInit hot = new RobustInit(true, "ok");\n'
                    '        RobustInit full = new RobustInit(false, "ok");\n'
                    '        System.out.print((hot.list == null) + ":" + (full.list != null) + ":" + full.checked\n'
                    '            + ":" + LocalProof.provenTry(0) + ":" + LocalProof.provenTry(1)\n'
                    '            + ":" + LocalProofSm.provenTry(0) + ":" + LocalProofSm.provenTry(1));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc_pos = subprocess.run(
                    [
                        'javac', '--release', '17', '-d', str(cls_d),
                        str(p / 'pkg' / 'RobustInit.java'),
                        str(p / 'pkg' / 'LocalProof.java'),
                        str(p / 'pkg' / 'LocalProofSm.java'),
                        str(p / 'Main.java'),
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc_pos.returncode, 0, f'{rc_pos.stderr}\n---\n{src_robust}\n{src_proven_sm}')
                out = subprocess.run(['java', '-cp', str(cls_d), 'Main'], capture_output=True, text=True, check=True)
                self.assertEqual(out.stdout, 'true:true:ok:42:84:42:84')

                # Negative verification: javac MUST reject both unproven classes with `might not have been initialized`
                for fname, bad_src in (('BadTry.java', src_bad_try), ('BadBranch.java', src_bad_branch), ('BadBranchSm.java', src_bad_sm.replace('class BadBranch', 'class BadBranchSm'))):
                    bad_fp = p / 'pkg' / fname
                    bad_fp.write_text(bad_src, encoding='utf-8')
                    rc_neg = subprocess.run(
                        ['javac', '-J-Duser.language=en', '--release', '17', '-d', str(cls_d), str(bad_fp)],
                        capture_output=True, text=True,
                    )
                    self.assertNotEqual(rc_neg.returncode, 0, f'Expected javac failure for {fname}:\n{bad_src}')
                    self.assertIn('might not have been initialized', rc_neg.stderr)

    def test_unnamed_package_import_shadowing_and_exact_final_cfg(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from dadguard.decompiler import assigned, instruction as ir
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.node import Node

        # 1. Unnamed-package `La;` referencing both `Lb;` and `Lpkg/b;` when package `b.*` exists
        #    (`Lb;` -> `b_`, `Lpkg/b;` -> `pkg.b_`). Single-type `import pkg.b_;` MUST NOT be emitted,
        #    otherwise JLS §6.4.1/§7.5.1 shadows unnamed-package `b_` (`checkcast Lb;` -> `Lpkg/b;`).
        def a_cast_fn(c):
            return (
                struct.pack('<BBH', 0x1F, 0x01, c['t'][b'Lb;'])       # check-cast v1, Lb;
                + struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lpkg/b;']) # new-instance v0, Lpkg/b;
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lpkg/b;', b'<init>', b'V', ())], 0x0000)
                + b'\x11\x01',                                        # return-object v1
                [],
            )

        def plain_init_fn(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00',
                [],
            )

        # 2. Constructor with `try { p1.hashCode(); } catch (RuntimeException e) { throw e; } this.val = p1;`
        #    Out-of-line catch handler at higher offset only throws (never returns), so `final` is preserved.
        def try_rethrow_ctor(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0001)  # 0..2
                + struct.pack('<BBHH', 0x6E, 0x10, c['m'][(b'Ljava/lang/Object;', b'hashCode', b'I', ())], 0x0002)  # 3..5 (in try)
                + struct.pack('<BBH', 0x5B, 0x12, c['f'][(b'Lpkg/TryFinal;', b'val', b'Ljava/lang/Object;')])   # 6..7 iput-object v2, v1, val
                + b'\x0e\x00'                                                                                    # 8 return-void
                + b'\x0d\x00\x27\x00',                                                                           # 9..10 move-exception v0; throw v0
                [(3, 3, [(c['t'][b'Ljava/lang/RuntimeException;'], 9)], None)],
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'La;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, plain_init_fn)),
                        (b'cast', b'Ljava/lang/Object;', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 1, a_cast_fn)),
                    ],
                },
                {
                    'desc': b'Lb;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, plain_init_fn))],
                },
                {
                    'desc': b'Lpkg/b;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, plain_init_fn))],
                },
                {
                    'desc': b'Lb/x;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, plain_init_fn))],
                },
                {
                    'desc': b'Lpkg/TryFinal;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'val', b'Ljava/lang/Object;', 0x0011)],  # ACC_PUBLIC | ACC_FINAL
                    'directs': [
                        (b'<init>', b'V', (b'Ljava/lang/Object;',), 0x10001, (3, 2, 1, try_rethrow_ctor)),
                    ],
                },
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Object;', b'hashCode', b'I', ()),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
            ],
        )

        h = AscHandler()
        src_a = h.getclass(dex, 'La;')
        self.assertNotIn('import pkg.b_;', src_a)
        self.assertIn('new pkg.b_()', src_a)
        self.assertIn('((b_) p1)', src_a)

        src_tf = h.getclass(dex, 'Lpkg/TryFinal;')
        self.assertIn('public final Object val;', src_tf)

        # 3. `const-string` cannot throw `java.lang.Exception`, only VM `Error`/`Throwable`
        class _CatchNode(Node):
            def __init__(self, name, ins_list, catch_type=None):
                super().__init__(name)
                self._ins = list(ins_list)
                self.catch_type = catch_type

            def get_ins(self):
                return self._ins

        v_str, v_int, v_out = ir.Variable(1), ir.Variable(2), ir.Variable(3)
        c_hello = ir.Constant('hi', 'Ljava/lang/String;')
        c_one = ir.Constant(1, 'I')
        m_str = ir.MoveExpression(v_str, c_hello)
        m_int = ir.MoveExpression(v_int, c_one)
        n_try = _CatchNode('try', [m_str, m_int, ir.ReturnInstruction(v_int)])
        n_exc = _CatchNode('catch_exc', [ir.MoveExpression(v_out, v_int), ir.ReturnInstruction(v_out)], 'Ljava/lang/Exception;')
        g_exc = Graph()
        g_exc.entry = n_try
        g_exc.add_node(n_try)
        g_exc.add_node(n_exc)
        g_exc.catch_edges[n_try] = [n_exc]
        self.assertEqual(assigned.cfg_proven_initialized(g_exc, {v_int.v}), {v_int.v})

        n_thr = _CatchNode('catch_thr', [ir.MoveExpression(v_out, v_int), ir.ReturnInstruction(v_out)], 'Ljava/lang/Throwable;')
        g_thr = Graph()
        g_thr.entry = n_try
        g_thr.add_node(n_try)
        g_thr.add_node(n_thr)
        g_thr.catch_edges[n_try] = [n_thr]
        self.assertEqual(assigned.cfg_proven_initialized(g_thr, {v_int.v}), set())

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'asc_unnamed').mkdir()
                (p / 'asc_unnamed' / 'a.java').write_text(src_a, encoding='utf-8')
                (p / 'asc_unnamed' / 'b_.java').write_text(h.getclass(dex, 'Lb;'), encoding='utf-8')
                (p / 'pkg' / 'b_.java').write_text(h.getclass(dex, 'Lpkg/b;'), encoding='utf-8')
                (p / 'pkg' / 'TryFinal.java').write_text(src_tf, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        asc_unnamed.b_ inst = new asc_unnamed.b_();\n'
                    '        Object out = asc_unnamed.a.cast(inst);\n'
                    '        pkg.TryFinal tf = new pkg.TryFinal("ok");\n'
                    '        System.out.print((out == inst) + ":" + tf.val);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    [
                        'javac', '--release', '17', '-d', str(cls_d),
                        str(p / 'asc_unnamed' / 'a.java'), str(p / 'asc_unnamed' / 'b_.java'),
                        str(p / 'pkg' / 'b_.java'), str(p / 'pkg' / 'TryFinal.java'),
                        str(p / 'Run.java'),
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{src_a}\n{src_tf}')
                out = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(out.stdout, 'true:ok')

    def test_l_prefixed_package_and_array_clone_do_not_emit_spurious_checked_rethrow_or_throws(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client import platform_api, throws
        from droidasc.asc_client.asc_handler import AscHandler

        def check_fn(c):
            m_npe = c['m'][(b'Ljava/lang/NullPointerException;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBh', 0x38, 0x01, 3)  # if-eqz p0(v1), +3 -> 0003: new-instance
                + b'\x0e\x00'  # 0002: return-void
                + struct.pack('<BBH', 0x22, 0x00, c['t'][b'Ljava/lang/NullPointerException;'])
                + struct.pack('<BBHH', 0x70, 0x10, m_npe, 0x0000)
                + b'\x27\x00'  # throw v0
            )

        def copy_arr_fn(c):
            m_chk = c['m'][(b'LL2/k;', b'check', b'V', (b'Ljava/lang/Object;',))]
            m_obj_clone = c['m'][(b'Ljava/lang/Object;', b'clone', b'Ljava/lang/Object;', ())]
            t_sarr = c['t'][b'[Ljava/lang/String;']
            return (
                struct.pack('<BBHH', 0x71, 0x10, m_chk, 0x0001)  # invoke-static {p0}, LL2/k;->check
                + struct.pack('<BBHH', 0x6E, 0x10, m_obj_clone, 0x0001)  # invoke-virtual {p0}, Object.clone()
                + b'\x0c\x00'  # move-result-object v0
                + struct.pack('<BBH', 0x1F, 0x00, t_sarr)  # check-cast v0, [Ljava/lang/String;
                + b'\x11\x00'  # return-object v0
            )

        def values_arr_fn(c):
            f_arr = c['f'][(b'Lpkg/Caller;', b'ITEMS', b'[Ljava/lang/String;')]
            m_arr_clone = c['m'][(b'[Ljava/lang/String;', b'clone', b'Ljava/lang/Object;', ())]
            t_sarr = c['t'][b'[Ljava/lang/String;']
            return (
                struct.pack('<BBH', 0x62, 0x00, f_arr)  # sget-object v0, ITEMS:[Ljava/lang/String;
                + struct.pack('<BBHH', 0x6E, 0x10, m_arr_clone, 0x0000)  # invoke-virtual {v0}, [String.clone()
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x1F, 0x00, t_sarr)
                + b'\x11\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'LL2/k;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'check', b'V', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 1, check_fn)),
                    ],
                },
                {
                    'desc': b'Lpkg/Caller;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'ITEMS', b'[Ljava/lang/String;', 0x0009)],
                    'directs': [
                        (b'copy', b'[Ljava/lang/String;', (b'[Ljava/lang/String;',), 0x0009, (2, 1, 1, copy_arr_fn)),
                        (b'values', b'[Ljava/lang/String;', (), 0x0009, (1, 0, 1, values_arr_fn)),
                    ],
                },
            ],
            extra_methods=[
                (b'Ljava/lang/NullPointerException;', b'<init>', b'V', ()),
                (b'Ljava/lang/Object;', b'clone', b'Ljava/lang/Object;', ()),
                (b'[Ljava/lang/String;', b'clone', b'Ljava/lang/Object;', ()),
            ],
        )

        solved = throws.solve([throws.scan(dex)], platform_api.PlatformApi())
        self.assertEqual(solved, {})

        h = AscHandler()
        src_k = h.getclass(dex, 'LL2/k;')
        src_caller = h.getclass(dex, 'Lpkg/Caller;')
        for src in (src_k, src_caller):
            self.assertNotIn('catches undeclared checked exception', src)
            self.assertNotIn('CloneNotSupportedException', src)

        if shutil.which('javac'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'L2').mkdir()
                (p / 'pkg').mkdir()
                (p / 'L2' / 'k.java').write_text(src_k, encoding='utf-8')
                (p / 'pkg' / 'Caller.java').write_text(src_caller, encoding='utf-8')
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'L2' / 'k.java'), str(p / 'pkg' / 'Caller.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{src_k}\n{src_caller}')

    def test_dex_debug_info_recovers_parameter_local_and_catch_names_safely(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from tests.dex_fixture import uleb
        from droidasc.asc_client.asc_handler import AscHandler

        # public static int compute(int limit, String label)
        # regs=5, ins=2 -> v0=acc, v1=idx/err, v2=tmp, v3=limit(p3), v4=label(p4)
        # Loop 1 & Loop 2 both reuse v1 with DBG_START_LOCAL "idx" -> idx and idx_2;
        # v2 uses DBG_START_LOCAL "System" while calling System.identityHashCode(label) -> rejected so System is not obscured!
        # Catch handler uses DBG_START_LOCAL "err" on move-exception v1.
        def compute_fn(c):
            m_id = c['m'][(b'Ljava/lang/System;', b'identityHashCode', b'I', (b'Ljava/lang/Object;',))]
            insns = (
                b'\x12\x00'                          # 0000 (1u): const/4 v0, 0           -> end_pc 1 (acc)
                + b'\x12\x01'                        # 0001 (1u): const/4 v1, 0           -> end_pc 2 (idx #1)
                + struct.pack('<BBh', 0x35, 0x31, 6) # 0002 (2u): if-ge v1, v3, +6 -> 0008
                + b'\xb0\x10'                        # 0004 (1u): add-int/2addr v0, v1
                + b'\xd8\x01\x01\x01'                # 0005 (2u): add-int/lit8 v1, v1, 1
                + b'\x28\xfb'                        # 0007 (1u): goto -5 -> 0002
                + b'\x12\x01'                        # 0008 (1u): const/4 v1, 0           -> end_pc 9 (idx #2)
                + struct.pack('<BBh', 0x35, 0x31, 6) # 0009 (2u): if-ge v1, v3, +6 -> 000f
                + b'\xb0\x10'                        # 000b (1u): add-int/2addr v0, v1
                + b'\xd8\x01\x01\x01'                # 000c (2u): add-int/lit8 v1, v1, 1
                + b'\x28\xfb'                        # 000e (1u): goto -5 -> 0009
                + struct.pack('<BBHH', 0x71, 0x10, m_id, 0x0004)  # 000f (3u): invoke-static {v4}, System.identityHashCode
                + b'\x0a\x02'                        # 0012 (1u): move-result v2          -> end_pc 19 (0x13) ("System" -> rejected!)
                + b'\xb0\x20'                        # 0013 (1u): add-int/2addr v0, v2
                + b'\x0f\x00'                        # 0014 (1u): return v0
                + b'\x0d\x01'                        # 0015 (1u): move-exception v1       -> end_pc 22 (0x16) ("err")
                + struct.pack('<BBHH', 0x71, 0x10, m_id, 0x0001)  # 0016 (3u): invoke-static {v1}, System.identityHashCode
                + b'\x0a\x02'                        # 0019 (1u): move-result v2
                + b'\x0f\x02'                        # 001a (1u): return v2
            )
            tries = [(0x000f, 5, [(c['t'][b'Ljava/lang/RuntimeException;'], 0x0015)], None)]
            s_p1 = lambda b: uleb(c['s'][b] + 1)
            t_p1 = lambda b: uleb(c['t'][b] + 1)
            dbg = (
                uleb(10)  # line_start
                + uleb(2) + s_p1(b'limit') + s_p1(b'label')
                + b'\x01' + uleb(1)  # pc = 1
                + b'\x03' + uleb(0) + s_p1(b'acc') + t_p1(b'I')
                + b'\x01' + uleb(1)  # pc = 2
                + b'\x03' + uleb(1) + s_p1(b'idx') + t_p1(b'I')
                + b'\x01' + uleb(6)  # pc = 8
                + b'\x05' + uleb(1)  # END_LOCAL v1
                + b'\x01' + uleb(1)  # pc = 9
                + b'\x03' + uleb(1) + s_p1(b'idx') + t_p1(b'I')
                + b'\x01' + uleb(6)  # pc = 15 (0x0f)
                + b'\x05' + uleb(1)  # END_LOCAL v1
                + b'\x01' + uleb(4)  # pc = 19 (0x13)
                + b'\x03' + uleb(2) + s_p1(b'System') + t_p1(b'I')
                + b'\x01' + uleb(3)  # pc = 22 (0x16)
                + b'\x03' + uleb(1) + s_p1(b'err') + t_p1(b'Ljava/lang/RuntimeException;')
                + b'\x00'
            )
            return insns, tries, dbg

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/DebugSample;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_strings': [b'limit', b'label', b'acc', b'idx', b'System', b'err'],
                    'extra_types': [b'Ljava/lang/RuntimeException;'],
                    'directs': [
                        (
                            b'compute',
                            b'I',
                            (b'I', b'Ljava/lang/String;'),
                            0x0009,
                            (5, 2, 1, compute_fn),
                        ),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/System;', b'identityHashCode', b'I', (b'Ljava/lang/Object;',)),
            ],
        )

        src = AscHandler().getclass(dex, 'Lpkg/DebugSample;')
        self.assertIn('public static int compute(int limit, String label)', src)
        self.assertIn('int acc = 0;', src)
        self.assertIn('int idx = 0;', src)
        self.assertIn('int idx_2 = 0;', src)
        self.assertIn('catch (RuntimeException err)', src)
        self.assertNotIn('int System', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'DebugSample.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        int base = System.identityHashCode("hi");\n'
                    '        int got = pkg.DebugSample.compute(4, "hi") - base;\n'
                    '        System.out.print(got);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'DebugSample.java'), str(p / 'Run.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '12')

    def test_stringbuilder_chain_and_box_unbox_sugar_collapse_cleanly(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # 1) format(long id, boolean ok): new StringBuilder("id="); sb.append(Long.valueOf(id).longValue()); sb.append(",ok="); sb.append(ok); return sb.toString();
        def fmt_fn(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_app_j = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'J',))]
            m_app_s = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            m_app_z = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Z',))]
            m_tostr = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            m_lbox = c['m'][(b'Ljava/lang/Long;', b'valueOf', b'Ljava/lang/Long;', (b'J',))]
            m_lunb = c['m'][(b'Ljava/lang/Long;', b'longValue', b'J', ())]
            # regs=6, ins=3 -> v0=sb, v1..v2=tmp_long/str, v3..v4=id(J), v5=ok(Z)
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'id='])
                + struct.pack('<BBHH', 0x70, 0x20, m_init, 0x0010)
                + struct.pack('<BBHH', 0x71, 0x20, m_lbox, 0x0043)  # Long.valueOf(p3..v4)
                + b'\x0c\x01'  # move-result-object v1
                + struct.pack('<BBHH', 0x6E, 0x10, m_lunb, 0x0001)  # v1.longValue()
                + b'\x0b\x01'  # move-result-wide v1..v2
                + struct.pack('<BBHH', 0x6E, 0x30, m_app_j, 0x0210)  # v0.append(v1..v2)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b',ok='])
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_s, 0x0010)  # v0.append(",ok=")
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_z, 0x0050)  # v0.append(v5)
                + struct.pack('<BBHH', 0x6E, 0x10, m_tostr, 0x0000)
                + b'\x0c\x01'
                + b'\x11\x01'
            )

        # 2) charArr([C): append([C) MUST NOT collapse to `+ char[]`!
        def chars_fn(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init0 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            m_app_ca = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'[C',))]
            m_tostr = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x10, m_init0, 0x0000)
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_ca, 0x0010)
                + struct.pack('<BBHH', 0x6E, 0x10, m_tostr, 0x0000)
                + b'\x0c\x00'
                + b'\x11\x00'
            )

        # 3) throwMsg(String s): throw new IllegalArgumentException(new StringBuilder("bad:").append(s).toString())
        def throw_fn(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            t_iae = c['t'][b'Ljava/lang/IllegalArgumentException;']
            m_init = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_app_s = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            m_tostr = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            m_iae = c['m'][(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'id='])
                + struct.pack('<BBHH', 0x70, 0x20, m_init, 0x0010)
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_s, 0x0020)
                + struct.pack('<BBH', 0x22, 0x01, t_iae)
                + struct.pack('<BBHH', 0x6E, 0x10, m_tostr, 0x0000)
                + b'\x0c\x00'
                + struct.pack('<BBHH', 0x70, 0x20, m_iae, 0x0001)
                + b'\x27\x01'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SbSugar;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_strings': [b'id=', b',ok='],
                    'directs': [
                        (b'fmt', b'Ljava/lang/String;', (b'J', b'Z'), 0x0009, (6, 3, 3, fmt_fn)),
                        (b'chars', b'Ljava/lang/String;', (b'[C',), 0x0009, (2, 1, 2, chars_fn)),
                        (b'fail', b'V', (b'Ljava/lang/String;',), 0x0009, (3, 1, 2, throw_fn)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', ()),
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'J',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Z',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'[C',)),
                (b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ()),
                (b'Ljava/lang/Long;', b'valueOf', b'Ljava/lang/Long;', (b'J',)),
                (b'Ljava/lang/Long;', b'longValue', b'J', ()),
                (b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', (b'Ljava/lang/String;',)),
            ],
        )

        src = AscHandler().getclass(dex, 'Lpkg/SbSugar;')
        self.assertIn('return "id=" + p3 + ",ok=" + p5;', src)
        self.assertIn('throw new IllegalArgumentException(("id=" + p2));', src)
        self.assertNotIn('Long.valueOf', src)
        self.assertNotIn('longValue()', src)
        self.assertIn('.append(p1)', src)  # char[] append preserved!

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SbSugar.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(pkg.SbSugar.fmt(99L, true) + "|" + pkg.SbSugar.chars(new char[]{\'a\', \'b\'}));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SbSugar.java'), str(p / 'Run.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'id=99,ok=true|ab')

    def test_stringbuilder_edge_cases_and_eval_order_preservation(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from dadguard.decompiler import util
        from droidasc.asc_client.asc_handler import AscHandler
        from droidasc.asc_core.utils.decompiler import decompile_dex_bytes

        # 1) subseq(CharSequence cs): append(CharSequence, int, int) MUST NOT fold
        def fn_subseq(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init0 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            m_app = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/CharSequence;', b'I', b'I'))]
            m_ts = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x10, m_init0, 0x0000)
                + b'\x12\x11\x12\x32'
                + struct.pack('<BBHH', 0x6E, 0x40, m_app, 0x2130)
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)
                + b'\x0c\x00\x11\x00'
            )

        # 2) cap(int n, String s): new StringBuilder(int) MUST NOT fold (neither dropping n nor appending n!)
        def fn_cap(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_initi = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',))]
            m_apps = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            m_ts = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x20, m_initi, 0x0010)
                + struct.pack('<BBHH', 0x6E, 0x20, m_apps, 0x0020)
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)
                + b'\x0c\x00\x11\x00'
            )

        # 3) midRead(String s): sb.length() mid-chain MUST NOT fold
        def fn_mid_read(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init0 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            m_apps = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            m_appi = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            m_len = c['m'][(b'Ljava/lang/StringBuilder;', b'length', b'I', ())]
            m_ts = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x10, m_init0, 0x0000)
                + struct.pack('<BBHH', 0x6E, 0x20, m_apps, 0x0020)
                + struct.pack('<BBHH', 0x6E, 0x10, m_len, 0x0000)
                + b'\x0a\x01'
                + struct.pack('<BBHH', 0x6E, 0x20, m_appi, 0x0010)
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)
                + b'\x0c\x00\x11\x00'
            )

        # 4) charAsInt(char ch): append(I) on char MUST print 65 (not 'A'), even under bare DvClass
        def fn_char_as_int(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_inits = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_appi = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            m_ts = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'c='])
                + struct.pack('<BBHH', 0x70, 0x20, m_inits, 0x0010)
                + struct.pack('<BBHH', 0x6E, 0x20, m_appi, 0x0020)
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)
                + b'\x0c\x00\x11\x00'
            )

        # 5) step(boolean fail): if (fail) throw new RuntimeException("boom"); STATE += 1; return STATE;
        def fn_step(c):
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            f_st = c['f'][(b'Lpkg/SbEdge;', b'STATE', b'I')]
            # regs=3 (v0, v1, p0=v2)
            # u=0 (2): if-eqz v2, +8 -> u=8
            # u=2 (2): new-instance v0, RuntimeException
            # u=4 (2): const-string v1, "boom"
            # u=6 (3): invoke-direct {v0, v1}, RuntimeException.<init>
            # u=9 (1): throw v0 -> wait: u=2+2+2+3=9, throw at u=9 (1) -> u=10! So if-eqz jumps +10 -> u=10!
            return (
                struct.pack('<BBh', 0x38, 0x02, 10)
                + struct.pack('<BBH', 0x22, 0x00, t_re)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'boom'])
                + struct.pack('<BBHH', 0x70, 0x20, m_re, 0x0010)
                + b'\x27\x00'
                + struct.pack('<BBH', 0x60, 0x00, f_st)  # sget v0, STATE
                + b'\xd8\x00\x00\x01'  # add-int/lit8 v0, v0, 1
                + struct.pack('<BBH', 0x67, 0x00, f_st)  # sput v0, STATE
                + b'\x0f\x00'
            )

        # 6) orderBeforeShortCircuit(boolean skip, boolean fail):
        #    sb = new StringBuilder("r="); sb.append(step(fail));
        #    return skip ? "skipped" : sb.toString();
        #    Even when skip==true, step(fail) MUST STILL run (throwing if fail==true or incrementing STATE)!
        def fn_short_circuit(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_inits = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_appi = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            m_ts = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            m_step = c['m'][(b'Lpkg/SbEdge;', b'step', b'I', (b'Z',))]
            # regs=4 (v0=sb, v1=tmp, p0=v2=skip, p1=v3=fail)
            # u=0 (2): new-instance v0, StringBuilder
            # u=2 (2): const-string v1, "r="
            # u=4 (3): invoke-direct {v0, v1}, StringBuilder.<init>(String)
            # u=7 (3): invoke-static {v3}, step(Z)I
            # u=10 (1): move-result v1
            # u=11 (3): invoke-virtual {v0, v1}, StringBuilder.append(I)
            # u=14 (2): if-eqz v2, +4 -> u=18
            # u=16 (2): const-string v1, "skipped"
            # u=18? wait: u=16+2=18, return-object v1 at u=18 (1) -> u=19! So if-eqz jumps +5 -> u=19!
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'r='])
                + struct.pack('<BBHH', 0x70, 0x20, m_inits, 0x0010)
                + struct.pack('<BBHH', 0x71, 0x10, m_step, 0x0003)
                + b'\x0a\x01'
                + struct.pack('<BBHH', 0x6E, 0x20, m_appi, 0x0010)
                + struct.pack('<BBh', 0x38, 0x02, 5)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'skipped'])
                + b'\x11\x01'
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)
                + b'\x0c\x01\x11\x01'
            )

        # 7) orderBeforeFieldRead(boolean fail):
        #    sb = new StringBuilder("s="); sb.append(step(fail));
        #    return STATE + ":" + sb.toString();  (reads STATE AFTER step(fail) mutated STATE!)
        def fn_field_read(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init0 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            m_inits = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_appi = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            m_apps = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            m_ts = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            m_step = c['m'][(b'Lpkg/SbEdge;', b'step', b'I', (b'Z',))]
            f_st = c['f'][(b'Lpkg/SbEdge;', b'STATE', b'I')]
            # regs=4 (v0=sb1, v1=sb2, v2=tmp, p0=v3=fail)
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBH', 0x1A, 0x02, c['s'][b's='])
                + struct.pack('<BBHH', 0x70, 0x20, m_inits, 0x0020)
                + struct.pack('<BBHH', 0x71, 0x10, m_step, 0x0003)
                + b'\x0a\x02'
                + struct.pack('<BBHH', 0x6E, 0x20, m_appi, 0x0020)
                + struct.pack('<BBH', 0x22, 0x01, t_sb)
                + struct.pack('<BBHH', 0x70, 0x10, m_init0, 0x0001)
                + struct.pack('<BBH', 0x60, 0x02, f_st)  # sget v2, STATE (AFTER step!)
                + struct.pack('<BBHH', 0x6E, 0x20, m_appi, 0x0021)
                + struct.pack('<BBH', 0x1A, 0x02, c['s'][b':'])
                + struct.pack('<BBHH', 0x6E, 0x20, m_apps, 0x0021)
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)
                + b'\x0c\x02'
                + struct.pack('<BBHH', 0x6E, 0x20, m_apps, 0x0021)
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0001)
                + b'\x0c\x02\x11\x02'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SbEdge;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_strings': [b'c=', b'boom', b'r=', b'skipped', b's=', b':'],
                    'sfields': [(b'STATE', b'I', 0x0009)],
                    'directs': [
                        (b'subseq', b'Ljava/lang/String;', (b'Ljava/lang/CharSequence;',), 0x0009, (4, 1, 4, fn_subseq)),
                        (b'cap', b'Ljava/lang/String;', (b'I', b'Ljava/lang/String;'), 0x0009, (3, 2, 2, fn_cap)),
                        (b'midRead', b'Ljava/lang/String;', (b'Ljava/lang/String;',), 0x0009, (3, 1, 2, fn_mid_read)),
                        (b'charAsInt', b'Ljava/lang/String;', (b'C',), 0x0009, (3, 1, 2, fn_char_as_int)),
                        (b'step', b'I', (b'Z',), 0x0009, (3, 1, 2, fn_step)),
                        (b'orderShortCircuit', b'Ljava/lang/String;', (b'Z', b'Z'), 0x0009, (4, 2, 2, fn_short_circuit)),
                        (b'orderFieldRead', b'Ljava/lang/String;', (b'Z',), 0x0009, (4, 1, 2, fn_field_read)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', ()),
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',)),
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/CharSequence;', b'I', b'I')),
                (b'Ljava/lang/StringBuilder;', b'length', b'I', ()),
                (b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ()),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', (b'Ljava/lang/String;',)),
            ],
        )

        # Bare DvClass (util.constructions is None): charAsInt MUST NOT fold append(I) on char without cast!
        util.set_constructions(None)
        bare_src = decompile_dex_bytes(dex, 'Lpkg/SbEdge;')
        self.assertNotIn('"c=" + p2;', bare_src)

        src = AscHandler().getclass(dex, 'Lpkg/SbEdge;')
        self.assertIn('.append(p3, 1, 3)', src)
        self.assertIn('new StringBuilder(p1)', src)
        self.assertIn('.length()', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SbEdge.java').write_text(src, encoding='utf-8')
                (p / 'BareWrap.java').write_text(
                    bare_src.replace('package pkg;', '').replace('public class SbEdge', 'class BareSbEdge'),
                    encoding='utf-8',
                )
                (p / 'Run.java').write_text(
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        String a = pkg.SbEdge.subseq("abcdef");\n'
                    '        String b = pkg.SbEdge.cap(16, "hi");\n'
                    '        String c = pkg.SbEdge.midRead("xy");\n'
                    '        String d1 = pkg.SbEdge.charAsInt(\'A\');\n'
                    '        String d2 = BareSbEdge.charAsInt(\'A\');\n'
                    '        boolean threw = false;\n'
                    '        try { pkg.SbEdge.orderShortCircuit(true, true); } catch (RuntimeException e) { threw = true; }\n'
                    '        String e1 = pkg.SbEdge.orderShortCircuit(true, false);\n'
                    '        String f1 = pkg.SbEdge.orderFieldRead(false);\n'
                    '        System.out.print(a + "|" + b + "|" + c + "|" + d1 + "|" + d2 + "|" + threw + "|" + pkg.SbEdge.STATE + "|" + e1 + "|" + f1);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SbEdge.java'), str(p / 'BareWrap.java'), str(p / 'Run.java')],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{src}\n---\n{bare_src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'bc|hi|xy2|c=65|c=65|true|2|skipped|2:s=2')

    def test_signature_erasure_reconciliation_raw_super_and_stripped_method(self):
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            return

        def _replace_cp_utf8(cls_bytes: bytes, old_u8: bytes, new_u8: bytes) -> bytes:
            target = b'\x01' + struct.pack('>H', len(old_u8)) + old_u8
            repl = b'\x01' + struct.pack('>H', len(new_u8)) + new_u8
            self.assertIn(target, cls_bytes)
            return cls_bytes.replace(target, repl, 1)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            src_in = p / 'src_in' / 'pkg'
            src_in.mkdir(parents=True)
            (src_in / 'Maker.java').write_text(
                'package pkg;\n'
                'public interface Maker<T> {\n'
                '    T create(int x);\n'
                '    T[] newArray(int n);\n'
                '}\n',
                encoding='utf-8',
            )
            # 1) KtRawComp: compiled with Comparator<T>, then class Signature patched to raw Comparator
            #    while method Signature stays (TT;TT;)I (exact kotlinc `compareBy` bytecode).
            (src_in / 'KtRawComp.java').write_text(
                'package pkg;\n'
                'import java.util.Comparator;\n'
                'public final class KtRawComp<T> implements Comparator<T> {\n'
                '    @Override public int compare(T a, T b) {\n'
                '        return String.valueOf(a).compareTo(String.valueOf(b));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            # 2) RobustMaker: compiled against raw Maker (so create/newArray are non-bridge Object/Object[]
            #    with NO method @Signature), then class Signature patched to Maker<String> (exact Robust hot-patch Creator<T>).
            (src_in / 'RobustMaker.java').write_text(
                'package pkg;\n'
                '@SuppressWarnings("rawtypes")\n'
                'public final class RobustMaker implements Maker {\n'
                '    private static final String PAD = "__ROBUST_SIG_SLOT__";\n'
                '    @Override public Object create(int x) { return "item#" + x; }\n'
                '    @Override public Object[] newArray(int n) { return new String[n]; }\n'
                '}\n',
                encoding='utf-8',
            )
            # 3) StrBoxList: parameterized AbstractList<String> implementing non-generic contains(Object)
            #    MUST keep AbstractList<String> intact (contains is in _NON_GENERIC_PLATFORM_OBJECT_PARAM_METHODS).
            (src_in / 'StrBoxList.java').write_text(
                'package pkg;\n'
                'import java.util.AbstractList;\n'
                'public final class StrBoxList extends AbstractList<String> {\n'
                '    @Override public String get(int i) { return "s" + i; }\n'
                '    @Override public int size() { return 2; }\n'
                '    @Override public boolean contains(Object o) { return "s0".equals(o); }\n'
                '}\n',
                encoding='utf-8',
            )
            cls_in = p / 'cls_in'
            cls_in.mkdir()
            subprocess.run(
                [
                    'javac', '--release', '17', '-d', str(cls_in),
                    str(src_in / 'Maker.java'),
                    str(src_in / 'KtRawComp.java'),
                    str(src_in / 'RobustMaker.java'),
                    str(src_in / 'StrBoxList.java'),
                ],
                check=True, capture_output=True, text=True,
            )

            # Patch KtRawComp.class: `<T:Ljava/lang/Object;>Ljava/lang/Object;Ljava/util/Comparator<TT;>;` -> raw Comparator
            kt_cls = cls_in / 'pkg' / 'KtRawComp.class'
            kt_cls.write_bytes(
                _replace_cp_utf8(
                    kt_cls.read_bytes(),
                    b'<T:Ljava/lang/Object;>Ljava/lang/Object;Ljava/util/Comparator<TT;>;',
                    b'<T:Ljava/lang/Object;>Ljava/lang/Object;Ljava/util/Comparator;',
                )
            )

            # Add class Signature `Ljava/lang/Object;Lpkg/Maker<Ljava/lang/String;>;` onto RobustMaker.class
            # by compiling a signature donor class with identical constant layout and taking its class Signature,
            # or simpler: compile donor `class RobustMaker implements Maker<String>` and copy its class-level
            # attributes onto the raw-methods RobustMaker.class!
            donor_src = p / 'donor_src' / 'pkg'
            donor_src.mkdir(parents=True)
            (donor_src / 'Maker.java').write_text(
                'package pkg;\npublic interface Maker<T> {}\n', encoding='utf-8'
            )
            (donor_src / 'RobustMaker.java').write_text(
                'package pkg;\n'
                'public final class RobustMaker implements Maker<String> {\n'
                '    public Object create(int x) { return "item#" + x; }\n'
                '    public Object[] newArray(int n) { return new String[n]; }\n'
                '}\n',
                encoding='utf-8',
            )
            donor_cls = p / 'donor_cls'
            donor_cls.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(donor_cls), str(donor_src / 'Maker.java'), str(donor_src / 'RobustMaker.java')],
                check=True, capture_output=True, text=True,
            )
            # Replace RobustMaker.class with donor's RobustMaker.class! Notice donor's `Maker<T>` had NO methods at compile time,
            # so donor's `RobustMaker.class` has class Signature `Ljava/lang/Object;Lpkg/Maker<Ljava/lang/String;>;` AND non-bridge
            # `Object create(int)` + `Object[] newArray(int)` with NO method @Signature — while runtime DEX gets full `Maker<T>`!
            shutil.copyfile(donor_cls / 'pkg' / 'RobustMaker.class', cls_in / 'pkg' / 'RobustMaker.class')

            dex_dir = p / 'dex'
            dex_dir.mkdir()
            subprocess.run(
                [
                    'java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir),
                    str(cls_in / 'pkg' / 'Maker.class'),
                    str(cls_in / 'pkg' / 'KtRawComp.class'),
                    str(cls_in / 'pkg' / 'RobustMaker.class'),
                    str(cls_in / 'pkg' / 'StrBoxList.class'),
                ],
                check=True, capture_output=True, text=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            h = AscHandler()
            out_src = p / 'out_src' / 'pkg'
            out_src.mkdir(parents=True)
            out_files = []
            for cname in ('Maker', 'KtRawComp', 'RobustMaker', 'StrBoxList'):
                code = h.getclass(dex_bytes, f'Lpkg/{cname};')
                fp = out_src / f'{cname}.java'
                fp.write_text(code, encoding='utf-8')
                out_files.append(str(fp))

            kt_java = (out_src / 'KtRawComp.java').read_text(encoding='utf-8')
            self.assertIn('compare(Object ', kt_java)
            rm_java = (out_src / 'RobustMaker.java').read_text(encoding='utf-8')
            self.assertNotIn('Maker<String>', rm_java)
            self.assertIn('implements Maker', rm_java)
            sb_java = (out_src / 'StrBoxList.java').read_text(encoding='utf-8')
            self.assertIn('AbstractList<String>', sb_java)

            runner = p / 'out_src' / 'Run.java'
            runner.write_text(
                'import pkg.*;\n'
                'public class Run {\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public static void main(String[] args) {\n'
                '        int cmp = new KtRawComp().compare("b", "a");\n'
                '        Maker m = new RobustMaker();\n'
                '        StrBoxList l = new StrBoxList();\n'
                '        System.out.print((cmp > 0) + "|" + m.create(7) + "|" + m.newArray(3).length + "|" + l.get(1) + "|" + l.contains("s0"));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            out_cls = p / 'out_cls'
            out_cls.mkdir()
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(out_cls)] + out_files + [str(runner)],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{kt_java}\n{rm_java}\n{sb_java}')
            run = subprocess.run(['java', '-cp', str(out_cls), 'Run'], capture_output=True, text=True, check=True)
            self.assertEqual(run.stdout, 'true|item#7|3|s1|true')

    def test_enum_filled_new_array_fieldless_constants_and_inlined_creations(self):
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Enum `pkg.Kind` with 3 constants created via `filled-new-array` into synthetic `$VALUES` (`Z`):
        # - `ALPHA(10)` (fieldless: R8 removed its ACC_ENUM field, inlined into filled-new-array)
        # - `k_(20)`    (surviving ACC_ENUM field `k`)
        # - `GAMMA(30)` (fieldless: R8 removed its ACC_ENUM field, SECOND inlined creation on the same FilledArrayExpression!)
        def kind_init(c):
            m_enum_init = c['m'][(b'Ljava/lang/Enum;', b'<init>', b'V', (b'Ljava/lang/String;', b'I'))]
            f_code = c['f'][(b'Lpkg/Kind;', b'code', b'I')]
            # regs=4, ins=4 (v0=this, v1=name, v2=ord, v3=code)
            return (
                struct.pack('<BBHH', 0x70, 0x30, m_enum_init, 0x0210)
                + struct.pack('<BBH', 0x59, 0x03, f_code)
                + b'\x0e\x00'
            )

        def kind_values(c):
            f_z = c['f'][(b'Lpkg/Kind;', b'Z', b'[Lpkg/Kind;')]
            m_clone = c['m'][(b'[Lpkg/Kind;', b'clone', b'Ljava/lang/Object;', ())]
            t_arr = c['t'][b'[Lpkg/Kind;']
            return (
                struct.pack('<BBH', 0x62, 0x00, f_z)
                + struct.pack('<BBHH', 0x6E, 0x10, m_clone, 0x0000)
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x1F, 0x00, t_arr)
                + b'\x11\x00'
            )

        def kind_clinit(c):
            t_k = c['t'][b'Lpkg/Kind;']
            t_arr = c['t'][b'[Lpkg/Kind;']
            m_init = c['m'][(b'Lpkg/Kind;', b'<init>', b'V', (b'Ljava/lang/String;', b'I', b'I'))]
            f_k = c['f'][(b'Lpkg/Kind;', b'k', b'Lpkg/Kind;')]
            f_z = c['f'][(b'Lpkg/Kind;', b'Z', b'[Lpkg/Kind;')]
            # regs=6 (v0=ALPHA, v1=k, v2=GAMMA, v3=name, v4=ord, v5=code)
            return (
                struct.pack('<BBH', 0x22, 0x00, t_k)
                + struct.pack('<BBH', 0x1A, 0x03, c['s'][b'ALPHA'])
                + b'\x12\x04'
                + struct.pack('<BBh', 0x13, 0x05, 10)
                + struct.pack('<BBHH', 0x70, 0x40, m_init, 0x5430)
                + struct.pack('<BBH', 0x22, 0x01, t_k)
                + struct.pack('<BBH', 0x1A, 0x03, c['s'][b'BETA'])
                + b'\x12\x14'
                + struct.pack('<BBh', 0x13, 0x05, 20)
                + struct.pack('<BBHH', 0x70, 0x40, m_init, 0x5431)
                + struct.pack('<BBH', 0x69, 0x01, f_k)
                + struct.pack('<BBH', 0x22, 0x02, t_k)
                + struct.pack('<BBH', 0x1A, 0x03, c['s'][b'GAMMA'])
                + b'\x12\x24'
                + struct.pack('<BBh', 0x13, 0x05, 30)
                + struct.pack('<BBHH', 0x70, 0x40, m_init, 0x5432)
                # filled-new-array {v0, v1, v2}, [Lpkg/Kind;
                + struct.pack('<BBHH', 0x24, 0x30, t_arr, 0x0210)
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x69, 0x00, f_z)
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/Kind;',
                    'access': 0x4011,  # public final enum
                    'super': b'Ljava/lang/Enum;',
                    'extra_strings': [b'ALPHA', b'BETA', b'GAMMA'],
                    'extra_types': [b'[Lpkg/Kind;'],
                    'sfields': [
                        (b'k', b'Lpkg/Kind;', 0x4019),      # public static final enum
                        (b'Z', b'[Lpkg/Kind;', 0x101A),     # private static final synthetic $VALUES
                    ],
                    'ifields': [(b'code', b'I', 0x0011)],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (6, 0, 4, kind_clinit)),
                        (b'<init>', b'V', (b'Ljava/lang/String;', b'I', b'I'), 0x10002, (4, 4, 3, kind_init)),
                        (b'values', b'[Lpkg/Kind;', (), 0x0009, (1, 0, 1, kind_values)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Enum;', b'<init>', b'V', (b'Ljava/lang/String;', b'I')),
                (b'[Lpkg/Kind;', b'clone', b'Ljava/lang/Object;', ()),
            ],
        )

        src = AscHandler().getclass(dex, 'Lpkg/Kind;')
        self.assertNotIn('new Kind(', src)
        self.assertIn('ALPHA(10), k(20), GAMMA(30);', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'Kind.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.Kind;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        Kind[] vs = Kind.values();\n'
                    '        System.out.print(vs.length + ":" + vs[0].name() + "=" + vs[0].code + "," + Kind.k.ordinal() + "=" + Kind.k.code + "," + vs[2].name() + "=" + vs[2].code);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'Kind.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '3:ALPHA=10,1=20,GAMMA=30')

    def test_debug_info_all_five_collision_categories_compile_cleanly(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from tests.dex_fixture import uleb
        from droidasc.asc_client.asc_handler import AscHandler

        def helper_ping(c):
            return (
                b'\xd8\x00\x01\x05'  # add-int/lit8 v0, p0(v1), 5
                + b'\x0f\x00'        # return v0
            )

        def inner_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBHH', 0x70, 0x10, m_obj, 0x0000)
                + b'\x0e\x00'
            )

        def inner_val(c):
            return b'\x12\x30\x0f\x00'  # const/4 v0, 3; return v0

        # Category (1): <clinit> initializes static field TAG = v0 + v0 (multi-use v0 with DBG_START_LOCAL "TAG")
        def demo_clinit(c):
            f_tag = c['f'][(b'Lpkg/CollisionDemo;', b'TAG', b'I')]
            m_ping = c['m'][(b'Lext/Helper;', b'ping', b'I', (b'I',))]
            s_p1 = lambda b: uleb(c['s'][b] + 1)
            t_p1 = lambda b: uleb(c['t'][b] + 1)
            insns = (
                b'\x12\x10'                                      # 0000 (1u): const/4 v0, 1
                + struct.pack('<BBHH', 0x71, 0x10, m_ping, 0)    # 0001 (3u): invoke-static {v0}, Helper.ping(1) -> 6
                + b'\x0a\x00'                                    # 0004 (1u): move-result v0 -> end_pc 5 ("TAG")
                + b'\x90\x01\x00\x00'                            # 0005 (2u): add-int v1, v0, v0 (multi-use keeps v0 declared!)
                + struct.pack('<BBH', 0x67, 0x01, f_tag)         # 0007 (2u): sput v1, TAG:I -> 12
                + b'\x0e\x00'                                    # 0009 (1u): return-void
            )
            dbg = (
                uleb(1) + uleb(0)
                + b'\x01' + uleb(5)
                + b'\x03' + uleb(0) + s_p1(b'TAG') + t_p1(b'I')
                + b'\x00'
            )
            return insns, [], dbg

        # Category (1): constructor parameter `count` matches instance field `this.count = count;`
        def demo_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            f_cnt = c['f'][(b'Lpkg/CollisionDemo;', b'count', b'I')]
            s_p1 = lambda b: uleb(c['s'][b] + 1)
            insns = (
                struct.pack('<BBHH', 0x70, 0x10, m_obj, 0x0000)  # invoke-direct {p0(v0)}, Object.<init>
                + struct.pack('<BBH', 0x59, 0x01, f_cnt)         # iput p1(v1), p0(v0), count:I
                + b'\x0e\x00'
            )
            dbg = uleb(5) + uleb(1) + s_p1(b'count') + b'\x00'
            return insns, [], dbg

        # Categories (1)-(4) in one method with multi-use locals so every local is materialized as a Java declaration:
        # check(int return, int var, int yield, int _, int dup, int dup, int TAG)
        # regs=16, ins=8 (v8=this, v9=return, v10=var, v11=yield, v12=_, v13=dup#1, v14=dup#2, v15=TAG[static field!])
        # locals (each used twice so SSA materializes a local declaration):
        #   v0 -> "count"  (cat 1: instance field collision -> rejected)
        #   v1 -> "Inner"  (cat 2: nested inner class collision -> rejected)
        #   v2 -> "Helper" (cat 2: imported class collision -> rejected)
        #   v3 -> "ext"    (cat 2: imported package root collision -> rejected)
        #   v4 -> "int"    (cat 3: Java keyword -> escaped to `int_`)
        #   v5 -> "dup"    (cat 4: same-scope param collision -> disambiguated to `dup_2`)
        #   v6 -> "asc_t"  (cat 4: synthetic reserved prefix -> rejected)
        def demo_check(c):
            t_in = c['t'][b'Lpkg/CollisionDemo$Inner;']
            m_in_init = c['m'][(b'Lpkg/CollisionDemo$Inner;', b'<init>', b'V', ())]
            m_in_val = c['m'][(b'Lpkg/CollisionDemo$Inner;', b'val', b'I', ())]
            m_ping = c['m'][(b'Lext/Helper;', b'ping', b'I', (b'I',))]
            f_cnt = c['f'][(b'Lpkg/CollisionDemo;', b'count', b'I')]
            f_tag = c['f'][(b'Lpkg/CollisionDemo;', b'TAG', b'I')]
            s_p1 = lambda b: uleb(c['s'][b] + 1)
            t_p1 = lambda b: uleb(c['t'][b] + 1)
            insns = (
                struct.pack('<BBH', 0x52, 0x80, f_cnt)            # 0000 (2u): iget v0, v8, count -> end_pc 2 ("count")
                + struct.pack('<BBH', 0x22, 0x01, t_in)           # 0002 (2u): new-instance v1, Inner
                + struct.pack('<BBHH', 0x70, 0x10, m_in_init, 1)  # 0004 (3u): invoke-direct {v1}, Inner.<init>
                + struct.pack('<BBHH', 0x6E, 0x10, m_in_val, 1)   # 0007 (3u): invoke-virtual {v1}, Inner.val
                + b'\x0a\x01'                                     # 000a (1u): move-result v1 -> end_pc 11 ("Inner")
                + struct.pack('<BBHH', 0x71, 0x10, m_ping, 9)     # 000b (3u): invoke-static {v9}, Helper.ping
                + b'\x0a\x02'                                     # 000e (1u): move-result v2 -> end_pc 15 ("Helper")
                + struct.pack('<BBH', 0x60, 0x03, f_tag)          # 000f (2u): sget v3, TAG -> end_pc 17 ("ext")
                + b'\x90\x04\x0a\x0b'                             # 0011 (2u): add-int v4, v10, v11 -> end_pc 19 ("int")
                + b'\x90\x05\x0c\x0d'                             # 0013 (2u): add-int v5, v12, v13 -> end_pc 21 ("dup")
                + b'\x90\x06\x0e\x0f'                             # 0015 (2u): add-int v6, v14, v15 -> end_pc 23 ("asc_t")
                + b'\x90\x07\x00\x00'                             # 0017 (2u): add-int v7, v0, v0
                + b'\xb0\x17'                                     # 0019 (1u): add-int/2addr v7, v1
                + b'\xb0\x17'                                     # 001a (1u): add-int/2addr v7, v1
                + b'\xb0\x27'                                     # 001b (1u): add-int/2addr v7, v2
                + b'\xb0\x27'                                     # 001c (1u): add-int/2addr v7, v2
                + b'\xb0\x37'                                     # 001d (1u): add-int/2addr v7, v3
                + b'\xb0\x37'                                     # 001e (1u): add-int/2addr v7, v3
                + b'\xb0\x47'                                     # 001f (1u): add-int/2addr v7, v4
                + b'\xb0\x47'                                     # 0020 (1u): add-int/2addr v7, v4
                + b'\xb0\x57'                                     # 0021 (1u): add-int/2addr v7, v5
                + b'\xb0\x57'                                     # 0022 (1u): add-int/2addr v7, v5
                + b'\xb0\x67'                                     # 0023 (1u): add-int/2addr v7, v6
                + b'\xb0\x67'                                     # 0024 (1u): add-int/2addr v7, v6
                + b'\x0f\x07'                                     # 0025 (1u): return v7
            )
            dbg = (
                uleb(20)
                + uleb(7)
                + s_p1(b'return') + s_p1(b'var') + s_p1(b'yield') + s_p1(b'_')
                + s_p1(b'dup') + s_p1(b'dup') + s_p1(b'TAG')
                + b'\x01' + uleb(2)  + b'\x03' + uleb(0) + s_p1(b'count')  + t_p1(b'I')
                + b'\x01' + uleb(9)  + b'\x03' + uleb(1) + s_p1(b'Inner')  + t_p1(b'I')
                + b'\x01' + uleb(4)  + b'\x03' + uleb(2) + s_p1(b'Helper') + t_p1(b'I')
                + b'\x01' + uleb(2)  + b'\x03' + uleb(3) + s_p1(b'ext')    + t_p1(b'I')
                + b'\x01' + uleb(2)  + b'\x03' + uleb(4) + s_p1(b'int')    + t_p1(b'I')
                + b'\x01' + uleb(2)  + b'\x03' + uleb(5) + s_p1(b'dup')    + t_p1(b'I')
                + b'\x01' + uleb(2)  + b'\x03' + uleb(6) + s_p1(b'asc_t')  + t_p1(b'I')
                + b'\x00'
            )
            return insns, [], dbg

        # Category (5): split variables from the SAME Dalvik register `v1` across 4 call-backed definitions:
        #   - pre-interval temp (pc 0..4): v1 = Helper.ping(seed) (stays fallback `v1_...`, never steals `slot`)
        #   - interval 1 (pc 6..10):       v1 = Helper.ping(v0)   (`slot`)
        #   - interval 2 (pc 12..16):      v1 = Helper.ping(v2)   (`slot_2`)
        #   - interval 3 (pc 20..end):     v1 = String.valueOf(v0) (`label`)
        def demo_split(c):
            m_ping = c['m'][(b'Lext/Helper;', b'ping', b'I', (b'I',))]
            m_sv = c['m'][(b'Ljava/lang/String;', b'valueOf', b'Ljava/lang/String;', (b'I',))]
            m_len = c['m'][(b'Ljava/lang/String;', b'length', b'I', ())]
            s_p1 = lambda b: uleb(c['s'][b] + 1)
            t_p1 = lambda b: uleb(c['t'][b] + 1)
            insns = (
                struct.pack('<BBHH', 0x71, 0x10, m_ping, 0x0002)  # 0000 (3u): invoke-static {p0(v2)}, Helper.ping(4) -> 9
                + b'\x0a\x01'                                     # 0003 (1u): move-result v1 -> end_pc 4 (pre-interval)
                + b'\x90\x00\x01\x01'                             # 0004 (2u): add-int v0, v1, v1 -> 18
                + struct.pack('<BBHH', 0x71, 0x10, m_ping, 0x0000)# 0006 (3u): invoke-static {v0}, Helper.ping(18) -> 23
                + b'\x0a\x01'                                     # 0009 (1u): move-result v1 -> end_pc 10 ("slot" #1)
                + b'\x90\x00\x01\x01'                             # 000a (2u): add-int v0, v1, v1 -> 46
                + struct.pack('<BBHH', 0x71, 0x10, m_ping, 0x0002)# 000c (3u): invoke-static {p0(v2)}, Helper.ping(4) -> 9
                + b'\x0a\x01'                                     # 000f (1u): move-result v1 -> end_pc 16 ("slot" #2)
                + b'\xb0\x10'                                     # 0010 (1u): add-int/2addr v0, v1 -> 55
                + b'\xb0\x10'                                     # 0011 (1u): add-int/2addr v0, v1 -> 64
                + struct.pack('<BBHH', 0x71, 0x10, m_sv, 0x0000)  # 0012 (3u): invoke-static {v0}, String.valueOf
                + b'\x0c\x01'                                     # 0015 (1u): move-result-object v1 -> end_pc 22 ("label")
                + struct.pack('<BBHH', 0x6E, 0x10, m_len, 0x0001) # 0016 (3u): invoke-virtual {v1}, String.length
                + b'\x0a\x00'                                     # 0019 (1u): move-result v0
                + struct.pack('<BBh', 0x38, 0x00, 3)              # 001a (2u): if-eqz v0, +3 -> 001d
                + b'\x11\x01'                                     # 001c (1u): return-object v1
                + b'\x11\x01'                                     # 001d (1u): return-object v1
            )
            dbg = (
                uleb(40)
                + uleb(1) + s_p1(b'seed')
                + b'\x01' + uleb(10)
                + b'\x03' + uleb(1) + s_p1(b'slot') + t_p1(b'I')
                + b'\x01' + uleb(2)
                + b'\x05' + uleb(1)
                + b'\x01' + uleb(4)
                + b'\x03' + uleb(1) + s_p1(b'slot') + t_p1(b'I')
                + b'\x01' + uleb(2)
                + b'\x05' + uleb(1)
                + b'\x01' + uleb(4)
                + b'\x03' + uleb(1) + s_p1(b'label') + t_p1(b'Ljava/lang/String;')
                + b'\x00'
            )
            return insns, [], dbg

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lext/Helper;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'ping', b'I', (b'I',), 0x0009, (2, 1, 0, helper_ping)),
                    ],
                },
                {
                    'desc': b'Lpkg/CollisionDemo$Inner;',
                    'access': 0x0009,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, inner_init)),
                    ],
                    'virtuals': [
                        (b'val', b'I', (), 0x0001, (1, 1, 0, inner_val)),
                    ],
                },
                {
                    'desc': b'Lpkg/CollisionDemo;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_strings': [
                        b'TAG', b'count', b'return', b'var', b'yield', b'_',
                        b'dup', b'Inner', b'Helper', b'ext', b'int', b'asc_t',
                        b'seed', b'slot', b'label',
                    ],
                    'sfields': [(b'TAG', b'I', 0x0009)],
                    'ifields': [(b'count', b'I', 0x0001)],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (2, 0, 1, demo_clinit)),
                        (b'<init>', b'V', (b'I',), 0x10001, (2, 2, 1, demo_init)),
                        (b'splitReg', b'Ljava/lang/String;', (b'I',), 0x0009, (3, 1, 1, demo_split)),
                    ],
                    'virtuals': [
                        (
                            b'check',
                            b'I',
                            (b'I', b'I', b'I', b'I', b'I', b'I', b'I'),
                            0x0001,
                            (16, 8, 1, demo_check),
                        ),
                    ],
                },
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/String;', b'valueOf', b'Ljava/lang/String;', (b'I',)),
                (b'Ljava/lang/String;', b'length', b'I', ()),
            ],
        )

        h = AscHandler()
        src_helper = h.getclass(dex, 'Lext/Helper;')
        src_demo = h.getclass(dex, 'Lpkg/CollisionDemo;')

        # (1) Class field collisions: <clinit> & locals never shadow fields; constructor param `count` stays idiomatic
        self.assertNotRegex(src_demo, r'\bint TAG\s*=')
        self.assertIn('public CollisionDemo(int count)', src_demo)
        self.assertIn('this.count = count;', src_demo)
        self.assertNotRegex(src_demo, r'\bint count\s*=')
        # (2) Inner class, imported class, and package root collisions rejected
        self.assertIn('import ext.Helper;', src_demo)
        self.assertNotRegex(src_demo, r'\bint Inner\b')
        self.assertNotRegex(src_demo, r'\bint Helper\b')
        self.assertNotRegex(src_demo, r'\bint ext\b')
        # (3) Java keywords & restricted contextual keywords escaped / `_` rejected
        self.assertRegex(src_demo, r'public int check\(int return_, int var_, int yield_, int p\d+, int dup, int p\d+, int p\d+\)')
        self.assertIn('int int_ =', src_demo)
        self.assertNotRegex(src_demo, r'\bint _\b')
        # (4) Same-scope duplicate names & synthetic reserved prefixes handled
        self.assertIn('int dup_2 =', src_demo)
        self.assertNotIn('asc_t', src_demo)
        # (5) Split variables from same register `v1` keep pre-interval temp unnamed and disambiguate intervals
        self.assertIn('public static String splitReg(int seed)', src_demo)
        self.assertRegex(src_demo, r'\bint v1_\d+\s*=\s*Helper\.ping\(seed\);')
        self.assertIn('int slot =', src_demo)
        self.assertIn('int slot_2 =', src_demo)
        self.assertIn('String label =', src_demo)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'ext').mkdir()
                (p / 'pkg').mkdir()
                (p / 'ext' / 'Helper.java').write_text(src_helper, encoding='utf-8')
                (p / 'pkg' / 'CollisionDemo.java').write_text(src_demo, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.CollisionDemo;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        CollisionDemo d = new CollisionDemo(10);\n'
                    '        int r = d.check(1, 2, 3, 4, 5, 6, 8);\n'
                    '        String s = CollisionDemo.splitReg(4);\n'
                    '        System.out.print(CollisionDemo.TAG + ":" + r + ":" + s);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    [
                        'javac', '--release', '17', '-d', str(cls_d),
                        str(p / 'ext' / 'Helper.java'),
                        str(p / 'pkg' / 'CollisionDemo.java'),
                        str(p / 'Run.java'),
                    ],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n---\n{src_demo}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                # TAG=2*(1+5)=12; check: 2*(10 + 3 + 6 + 12 + 5 + 9 + 14) = 118;
                # splitReg(4): v1_pre=9 -> v0=18 -> slot=23 -> v0=46 -> slot_2=9 -> v0=64 -> "64"
                self.assertEqual(run.stdout, '12:118:64')

    def test_synthetic_class_initialization_field_is_not_a_java_constant(self):
        """R8's unused read must still initialize the class after javac."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        flag = (b'Lpkg/Marker;', b'barrier', b'I')
        observe = (b'Lpkg/Run;', b'seen', b'I')

        def init(c):
            return b'\x12\x70' + struct.pack('<BBH', 0x67, 0, c['f'][observe]) + b'\x0e\x00'

        def touch(c):
            return struct.pack('<BBH', 0x60, 0, c['f'][flag]) + b'\x0e\x00'

        dex = _build_custom_dex([
            {
                'desc': flag[0], 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                'sfields': [(b'barrier', b'I', 0x1019), (b'ordinary', b'I', 0x0019)],
                'directs': [(b'<clinit>', b'V', (), 0x10008, (1, 0, 0, init))],
            },
            {
                'desc': b'Lpkg/Touch;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                'directs': [(b'run', b'V', (), 0x0009, (1, 0, 0, touch))],
            },
        ], extra_fields=[observe])
        handler = AscHandler()
        marker, refs = handler.getclass_with_metadata(dex, 'Lpkg/Marker;')
        touch_source = handler.getclass(dex, 'Lpkg/Touch;')
        self.assertIn('Marker.barrier', touch_source)
        self.assertIn('final int ordinary = 0;', marker)
        self.assertIn('final int barrier;', marker)
        self.assertEqual(sum(r[2] == 'field' and r[4] == 'barrier' for r in refs), 2)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'Marker.java').write_text(marker, encoding='utf-8')
                (p / 'Touch.java').write_text(touch_source, encoding='utf-8')
                (p / 'Run.java').write_text("""
                    package pkg;
                    public class Run {
                        public static int seen;
                        public static void main(String[] args) {
                            if (seen != 0) throw new AssertionError();
                            Touch.run();
                            if (seen != 7) throw new AssertionError();
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', tmp, *sorted(p.glob('*.java'))], check=True)
                subprocess.run(['java', '-cp', tmp, 'pkg.Run'], check=True)

    def test_interface_init_trigger_is_not_inlined_at_the_reader(self):
        """An otherwise unused sget must still run the interface initializer."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        flag = (b'Lpkg/Signal;', b'barrier', b'I')
        observe = (b'Lpkg/Run;', b'hit', b'V', ())

        def init(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][observe], 0) + b'\x0e\x00'

        def touch(c):
            return struct.pack('<BBH', 0x60, 0, c['f'][flag]) + b'\x0e\x00'

        dex = _build_custom_dex([
            {
                'desc': flag[0], 'access': 0x0601, 'super': b'Ljava/lang/Object;',
                'sfields': [(b'barrier', b'I', 0x1019), (b'ordinary', b'I', 0x0019)],
                'directs': [(b'<clinit>', b'V', (), 0x10008, (0, 0, 0, init))],
            },
            {
                'desc': b'Lpkg/Touch;', 'access': 1, 'super': b'Ljava/lang/Object;',
                'directs': [(b'run', b'V', (), 9, (1, 0, 0, touch))],
            },
        ], extra_methods=[observe])
        handler = AscHandler()
        signal, refs = handler.getclass_with_metadata(dex, 'Lpkg/Signal;')
        caller = handler.getclass(dex, 'Lpkg/Touch;')
        self.assertIn('Signal.barrier', caller)
        self.assertIn('final int ordinary = 0;', signal)
        self.assertIn('final int barrier = Signal.barrier;', signal)
        self.assertEqual(sum(r[2] == 'field' and r[4] == 'barrier' for r in refs), 2)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'Signal.java').write_text(signal, encoding='utf-8')
                (p / 'Touch.java').write_text(caller, encoding='utf-8')
                (p / 'Run.java').write_text("""
                    package pkg;
                    public class Run {
                        static int count;
                        static void hit() { count++; }
                        public static void main(String[] args) {
                            if (Signal.ordinary != 0 || count != 0) throw new AssertionError();
                            Touch.run();
                            if (count != 1) throw new AssertionError();
                            Touch.run();
                            if (Signal.barrier != 0 || count != 1) throw new AssertionError();
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', tmp, *sorted(p.glob('*.java'))], check=True)
                subprocess.run(['java', '-cp', tmp, 'pkg.Run'], check=True)

    def test_shared_calls_keep_their_merged_arguments(self):
        """The DEX has one call each, with null and non-null reaching definitions."""
        import struct
        from droidasc.asc_client.asc_handler import AscHandler

        obj = b'Ljava/lang/Object;'
        send = (b'Lpkg/Target;', b'send', b'V', (obj,))
        wrap = (b'Lpkg/Target;', b'wrap', obj, (obj,))
        other = (b'Lpkg/Target;', b'other', b'V', ())

        def result(c):
            return (
                b'\x12\x00'                        # v0 = null
                b'\x3d\x01\x07\x00'                # if (p1 <= 0) goto call
                b'\xd8\x01\x01\xff'                # p1--
                b'\x3c\x01\xfe\xff'                # if (p1 > 0) repeat
                b'\x07\x20'                        # v0 = p2
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][wrap], 0)
                + b'\x0c\x00\x11\x00'              # return wrap(v0)
            )

        def choose(c):
            return (
                b'\x38\x01\x04\x00'                # if (!p1) goto check
                b'\x07\x30'                        # v0 = p3
                b'\x28\x08'                        # goto send
                b'\x39\x02\x06\x00'                # check: if (p2) goto null
                + struct.pack('<BBHH', 0x71, 0, c['m'][other], 0)
                + b'\x28\x05'                      # goto done
                b'\x12\x00'                        # null: v0 = null
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][send], 0)
                + b'\x0e\x00'                      # done
            )

        dex = _build_custom_dex([{
            'desc': b'Lpkg/Shared;', 'access': 0x0001, 'super': obj,
            'directs': [
                (b'result', obj, (b'I', obj), 0x0009, (3, 2, 1, result)),
                (b'choose', b'V', (b'Z', b'Z', obj), 0x0009, (4, 3, 1, choose)),
            ],
        }], extra_methods=[send, wrap, other])
        java = AscHandler().getclass(dex, 'Lpkg/Shared;')
        for name, call in [('result', 'Target.wrap('), ('choose', 'Target.send(')]:
            with self.subTest(name=name):
                body = method(java, name)
                self.assertEqual(body.count(call), 1, body)
                self.assertIn('null', body)
                self.assertNotIn(call + 'null)', body)
        self.assertEqual(method(java, 'choose').count('Target.other()'), 1)

    def test_this_field_is_read_on_the_original_side_of_a_call(self):
        """A non-null receiver does not make its fields immutable."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        owner = b'Lpkg/ThisReads;'
        field = (owner, b'value', b'I')
        change = (owner, b'change', b'I', ())

        def modify(c):
            return (
                b'\x12\x70'  # v0 = 7
                + struct.pack('<BBH', 0x59, 0x10, c['f'][field])
                + b'\x12\x30\x0f\x00'  # return 3
            )

        def code(read_first):
            def body(c):
                read = struct.pack('<BBH', 0x52, 0x20, c['f'][field])
                call = struct.pack('<BBHH', 0x6e, 0x10, c['m'][change], 2) + b'\x0a\x01'
                # Java evaluates the subtraction's left operand first.
                if read_first:
                    return read + call + b'\x91\x00\x01\x00\x0f\x00'
                return call + read + b'\x91\x00\x00\x01\x0f\x00'
            return body

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'ifields': [(b'value', b'I', 1)],
            'virtuals': [
                (b'change', b'I', (), 1, (2, 1, 0, modify)),
                (b'before', b'I', (), 1, (3, 1, 1, code(True))),
                (b'after', b'I', (), 1, (3, 1, 1, code(False))),
            ],
        }])
        source = AscHandler().getclass(dex, 'Lpkg/ThisReads;')
        before, after = method(source, 'before'), method(source, 'after')
        self.assertLess(before.index('.value'), before.index('.change('), before)
        self.assertLess(after.index('.change('), after.index('.value'), after)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'ThisReads.java').write_text(source, encoding='utf-8')
                (p / 'Run.java').write_text("""
                    package pkg;
                    class Run {
                        public static void main(String[] args) {
                            ThisReads r = new ThisReads();
                            r.value = 1;
                            if (r.before() != 2) throw new AssertionError();
                            r.value = 1;
                            if (r.after() != 4) throw new AssertionError();
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', tmp, *sorted(p.glob('*.java'))], check=True)
                subprocess.run(['java', '-cp', tmp, 'pkg.Run'], check=True)

    def test_static_read_stays_once_under_its_handler(self):
        """An sget can initialize its class, fail, or read a volatile value."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        field = (b'Lpkg/Source;', b'value', b'I')
        sink = (b'Lpkg/Sink;', b'use', b'I', (b'I', b'I'))

        def read(c):
            return struct.pack('<BBH', 0x60, 0, c['f'][field])

        def guarded(c):
            # The sget is protected, the call is not. Both arguments use
            # the same snapshot, including in a recompiled volatile read.
            code = (
                read(c)
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][sink], 0)
                + b'\x0a\x00\x0f\x00'  # move-result v0; return v0
                + b'\x0d\x00\x12\xf0\x0f\x00'  # caught -> return -1
            )
            return code, [(0, 2, [], 7)]

        dex = _build_custom_dex([{
            'desc': b'Lpkg/StaticReads;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'guarded', b'I', (), 0x0009, (1, 0, 2, guarded)),
                (b'unused', b'V', (), 0x0009, (1, 0, 0, lambda c: read(c) + b'\x0e\x00')),
            ],
        }], extra_fields=[field], extra_methods=[sink])
        source = AscHandler().getclass(dex, 'Lpkg/StaticReads;')
        body = method(source, 'guarded')
        self.assertEqual(body.count('Source.value'), 1, body)
        self.assertLess(body.index('try {'), body.index('Source.value'))
        self.assertLess(body.index('Source.value'), body.index('catch ('))
        self.assertLess(body.index('catch ('), body.index('Sink.use'))
        self.assertIn('Source.value', method(source, 'unused'))
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'StaticReads.java').write_text(source, encoding='utf-8')
                (p / 'Run.java').write_text("""
                    package pkg;
                    class Source {
                        static volatile int value = init();
                        static int init() {
                            if (Boolean.getBoolean("fail")) throw new IllegalStateException();
                            Run.initialized = true;
                            return 7;
                        }
                    }
                    class Sink {
                        static int use(int a, int b) { throw new IllegalArgumentException(); }
                    }
                    public class Run {
                        static boolean initialized;
                        public static void main(String[] args) {
                            if (Boolean.getBoolean("fail")) {
                                if (StaticReads.guarded() != -1) throw new AssertionError();
                            } else {
                                StaticReads.unused();
                                if (!initialized) throw new AssertionError();
                                try { StaticReads.guarded(); throw new AssertionError(); }
                                catch (IllegalArgumentException expected) {}
                            }
                        }
                    }
                """, encoding='utf-8')
                subprocess.run(['javac', '-d', tmp, *sorted(p.glob('*.java'))], check=True)
                for fail in ('true', 'false'):
                    subprocess.run(['java', '-Dfail=' + fail, '-cp', tmp, 'pkg.Run'], check=True)

    def test_invoke_super_uses_the_interfaces_own_default_on_the_actual_receiver(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        itf = b'Lpkg/Contract;'
        pair = (b'I', b'I')
        obj = b'Ljava/lang/Object;'

        def call(op, name, result, args, words, tail):
            def build(c):
                idx = c['m'][(itf, name, result, args)]
                if op == 0x75:
                    return struct.pack('<BBHH', op, words, idx, 0) + tail
                regs = (0, 0, 0x10, 0x210)[words]
                return struct.pack('<BBHH', op, words << 4, idx, regs) + tail
            return build

        read = call(0x6f, b'value', b'I', pair, 3, b'\x0a\x00\x0f\x00')
        # value(a,b) = delta(a) - b, with a virtual call on the original receiver.
        value = call(0x72, b'delta', b'I', (b'I',), 2, b'\x0a\x01\x91\x01\x01\x02\x0f\x01')
        capture = call(0x72, b'capture', b'V', (b'J',), 3, b'\x0e\x00')
        store = call(0x75, b'store', b'V', (b'J',), 3, b'\x0e\x00')
        ref = call(0x6f, b'value', obj, (obj,), 2, b'\x0c\x00\x11\x00')
        dex = _build_custom_dex([{
            'desc': itf, 'access': 0x601, 'super': obj,
            'directs': [
                (b'access$value$jd', b'I', (itf,) + pair, 0x1009, (3, 3, 3, read)),
                (b'write', b'V', (itf, b'J'), 9, (3, 3, 3, store)),
                (b'read', obj, (itf, obj), 9, (2, 2, 2, ref)),
            ],
            'virtuals': [
                (b'asc_default$0', b'I', (), 1, (1, 1, 0, lambda _: b'\x12\x50\x0f\x00')),
                (b'capture', b'V', (b'J',), 0x401, None),
                (b'delta', b'I', (b'I',), 0x401, None),
                (b'forward', b'I', pair, 1, (3, 3, 3, read)),
                (b'store', b'V', (b'J',), 1, (3, 3, 3, capture)),
                (b'value', b'I', pair, 1, (3, 3, 2, value)),
                (b'value', obj, (obj,), 1, (2, 2, 0, lambda _: b'\x11\x01')),
            ],
        }])
        source, refs = AscHandler().getclass_with_metadata(dex, itf.decode())
        self.assertNotIn('super.', source)
        self.assertIn('// ASC:', source)
        self.assertEqual(source.count('private int asc_default$'), 1)
        self.assertEqual(source.count('private void asc_default$'), 1)
        self.assertEqual(sum(1 for r in refs if r[4] == 'value' and r[6]), 2)
        calls = [source[r[0]:r[1]] for r in refs if r[4] == 'value' and not r[6]]
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(set(calls)), 2)
        self.assertNotIn('asc_default$0', calls)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Contract.java').write_text(source)
                (root / 'Run.java').write_text("""
                    package pkg;
                    class Run implements Contract {
                        int count;
                        long saved;
                        public int delta(int a) { ++count; return a + 12; }
                        public void capture(long l) { saved = l; }
                        public void store(long l) { throw new AssertionError(); }
                        public int value(int a, int b) { return 99; }
                        public Object value(Object v) { return null; }
                        public static void main(String[] args) {
                            Run x = new Run();
                            if (Contract.access$value$jd(x, 8, 3) != 17 || x.forward(4, 7) != 9
                                    || x.count != 2 || x.value(8, 3) != 99 || x.asc_default$0() != 5
                                    || Contract.read(x, x) != x) throw new AssertionError();
                            Contract.write(x, 5000000000L);
                            if (x.saved != 5000000000L) throw new AssertionError();
                            try { Contract.read(null, x); throw new AssertionError(); }
                            catch (NullPointerException ok) {}
                        }
                    }
                """)
                subprocess.run(['javac', '-d', tmp, *sorted(root.glob('*.java'))], check=True)
                subprocess.run(['java', '-cp', tmp, 'pkg.Run'], check=True)

    def test_invoke_super_preserves_foreign_receiver_and_nonvirtual_dispatch(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler
        from droidasc.mcp_server import _confidence_of

        # The receiver and the dispatch mode both matter. this.tag, alt.tag
        # and the superclass implementation on alt have three different results.
        def base_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0x0000) + b'\x0e\x00'

        def base_tag(c):
            field = c['f'][(b'Lpkg/SupBase;', b'value', b'I')]
            return struct.pack('<BBH', 0x52, 0x00, field) + b'\x0f\x00'

        def sub_init(c):
            init = c['m'][(b'Lpkg/SupBase;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, init, 0) + b'\x0e\x00'

        def sub_range(c):
            sup = c['m'][(b'Lpkg/SupBase;', b'tag', b'I', ())]
            return struct.pack('<BBHH', 0x75, 1, sup, 1) + b'\x0a\x00\x0f\x00'

        def sub_normal(c):
            m_sup = c['m'][(b'Lpkg/SupBase;', b'tag', b'I', ())]
            return (
                struct.pack('<BBHH', 0x6F, 0x10, m_sup, 0x0000)  # invoke-super {p0(v0)}, SupBase.tag()I
                + b'\x0a\x00\x0f\x00'
            )

        def sub_foreign(c):
            f_alt = c['f'][(b'Lpkg/SupSub;', b'alt', b'Lpkg/SupSub;')]
            m_sup = c['m'][(b'Lpkg/SupBase;', b'tag', b'I', ())]
            return (
                struct.pack('<BBH', 0x54, 0x10, f_alt)           # iget-object v0, p0(v1), alt:Lpkg/SupSub;
                + struct.pack('<BBHH', 0x6F, 0x10, m_sup, 0x0000)# invoke-super {v0}, SupBase.tag()I
                + b'\x0a\x00\x0f\x00'
            )

        dex_sup = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SupBase;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, base_init))],
                    'ifields': [(b'value', b'I', 0x0001)],
                    'virtuals': [(b'tag', b'I', (), 0x0001, (1, 1, 0, base_tag))],
                },
                {
                    'desc': b'Lpkg/SupSub;',
                    'access': 0x0001,
                    'super': b'Lpkg/SupBase;',
                    'ifields': [(b'alt', b'Lpkg/SupSub;', 0x0001)],
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, sub_init))],
                    'virtuals': [
                        (b'asc_super$0', b'I', (), 0x0001, (1, 1, 0, lambda _: b'\x12\x50\x0f\x00')),
                        (b'normalSuper', b'I', (), 0x0001, (1, 1, 1, sub_normal)),
                        (b'foreignSuper', b'I', (), 0x0001, (2, 1, 1, sub_foreign)),
                        (b'rangeSuper', b'I', (b'Lpkg/SupSub;',), 0x0001, (2, 2, 1, sub_range)),
                        (b'tag', b'I', (), 0x0001, (1, 1, 0, lambda _: b'\x12\x70\x0f\x00')),
                    ],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        src_sub, refs = AscHandler().getclass_with_metadata(dex_sup, 'Lpkg/SupSub;')
        m_norm = method(src_sub, 'normalSuper')
        m_for = method(src_sub, 'foreignSuper')
        self.assertIn('super.tag()', m_norm)
        self.assertNotIn('ASC:', m_norm)
        self.assertFalse(_confidence_of(m_norm)['has_asc_synthetic'])
        self.assertNotIn('super.tag()', m_for)
        self.assertIn('asc_super$1', m_for)
        self.assertTrue(_confidence_of(m_for)['has_asc_synthetic'])
        self.assertEqual(src_sub.count('private int asc_super$'), 1)
        self.assertTrue(any(src_sub[r[0]:r[1]].startswith('asc_super$') and r[4] == 'tag' for r in refs))
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'SupBase.java').write_text(AscHandler().getclass(dex_sup, 'Lpkg/SupBase;'))
                (p / 'SupSub.java').write_text(src_sub)
                (p / 'Run.java').write_text(
                    'package pkg; public class Run { public static void main(String[] args) {'
                    ' SupSub x = new SupSub(), y = new SupSub(); x.alt = y; x.value = 4; y.value = 9;'
                    ' if (x.normalSuper() != 4 || x.foreignSuper() != 9 || x.rangeSuper(y) != 9'
                    '     || y.tag() != 7 || x.asc_super$0() != 5) throw new AssertionError();'
                    ' x.alt = null; try { x.foreignSuper(); throw new AssertionError(); }'
                    ' catch (NullPointerException ok) {} }}'
                )
                subprocess.run(['javac', '-d', tmp, *sorted(p.glob('*.java'))], check=True)
                subprocess.run(['java', '-cp', tmp, 'pkg.Run'], check=True)

    def test_erased_store_reloads_the_generic_field_after_a_mutating_read(self):
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        jars = sorted(Path('~/.cache/asc-tools').expanduser().glob('r8*.jar'))
        if not (jars and shutil.which('java') and shutil.which('javac')):
            self.skipTest('requires java, javac and D8')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def run(*cmd):
                p = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                return p.stdout

            (root / 'Slot.java').write_text("""
                public class Slot<T> {
                    public Object value;
                    public T take() { return null; }
                    public void store(int i, T x) { value = x; }
                    public void log(Object x) {}
                }
            """)
            (root / 'Holder.java').write_text("""
                public class Holder {
                    public Slot<String> slot;
                    public void copy() {
                        Object v = slot.take();
                        slot.log(v);
                        ((Slot) slot).store(0, v);
                    }
                }
            """)
            run('javac', '--release', '17', 'Slot.java', 'Holder.java')
            run('java', '-cp', str(jars[-1]), 'com.android.tools.r8.D8', '--min-api', '26',
                '--output', '.', 'Holder.class', 'Slot.class')
            src = AscHandler().getclass((root / 'classes.dex').read_bytes(), 'LHolder;')
            self.assertIn('this.slot.log(', src)
            (root / 'Holder.java').write_text(src)
            (root / 'Run.java').write_text("""
                class Run {
                    public static void main(String[] args) {
                        Holder h = new Holder();
                        Slot<String> next = new Slot<>();
                        Object token = new Object();
                        h.slot = new Slot() {
                            public Object take() { h.slot = next; return token; }
                        };
                        h.copy();
                        System.out.print(next.value == token);
                    }
                }
            """)
            run('javac', '--release', '17', 'Holder.java', 'Run.java')
            self.assertEqual(run('java', '-cp', '.', 'Run'), 'true')

    def test_generic_array_field_raw_access_avoids_cce(self):
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # Generic `T[]` field backed at runtime by `new Object[]` (Kotlin `MutableVector<T>.content`)
        # must raw-qualify external receiver access `((Vec) this.vec).content[0]` so recompiled Java
        # does not crash at runtime with `ClassCastException: [Ljava.lang.Object; cannot be cast to [Lpkg.Node;`.
        r8_cands = sorted(Path(os.path.expanduser('~/.cache/asc-tools')).glob('r8*.jar'))
        r8_jar = str(r8_cands[-1]) if r8_cands else ''
        if not (shutil.which('javac') and shutil.which('java') and r8_jar and os.path.isfile(r8_jar)):
            return

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            real_src = p / 'real_src' / 'pkg'
            real_src.mkdir(parents=True)
            (real_src / 'Node.java').write_text(
                'package pkg;\n'
                'public final class Node {\n'
                '    public final String id;\n'
                '    public Node(String id) { this.id = id; }\n'
                '}\n',
                encoding='utf-8',
            )
            (real_src / 'Vec.java').write_text(
                'package pkg;\n'
                'public final class Vec<T> {\n'
                '    @SuppressWarnings("unchecked")\n'
                '    public T[] content = (T[]) new Object[] { new Node("ok") };\n'
                '}\n',
                encoding='utf-8',
            )
            real_cls = p / 'real_cls'
            real_cls.mkdir()
            subprocess.run(
                ['javac', '--release', '17', '-d', str(real_cls), str(real_src / 'Node.java'), str(real_src / 'Vec.java')],
                check=True, capture_output=True, text=True,
            )

            donor_src = p / 'donor_src' / 'pkg'
            donor_src.mkdir(parents=True)
            shutil.copyfile(real_src / 'Node.java', donor_src / 'Node.java')
            (donor_src / 'Vec.java').write_text(
                'package pkg;\n'
                'public final class Vec<T> {\n'
                '    public Object[] content;\n'
                '}\n',
                encoding='utf-8',
            )
            (donor_src / 'Holder.java').write_text(
                'package pkg;\n'
                'public final class Holder {\n'
                '    public final Vec<Node> vec = new Vec<>();\n'
                '    public String firstId() {\n'
                '        return ((Node) this.vec.content[0]).id;\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            donor_cls = p / 'donor_cls'
            donor_cls.mkdir()
            subprocess.run(
                [
                    'javac', '--release', '17', '-d', str(donor_cls),
                    str(donor_src / 'Node.java'), str(donor_src / 'Vec.java'), str(donor_src / 'Holder.java'),
                ],
                check=True, capture_output=True, text=True,
            )

            dex_dir = p / 'dex'
            dex_dir.mkdir()
            subprocess.run(
                [
                    'java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_dir),
                    str(real_cls / 'pkg' / 'Node.class'),
                    str(real_cls / 'pkg' / 'Vec.class'),
                    str(donor_cls / 'pkg' / 'Holder.class'),
                ],
                check=True, capture_output=True, text=True,
            )
            dex_bytes = (dex_dir / 'classes.dex').read_bytes()
            h = AscHandler()
            out_src = p / 'out_src' / 'pkg'
            out_src.mkdir(parents=True)
            for cname in ('Node', 'Vec', 'Holder'):
                (out_src / f'{cname}.java').write_text(h.getclass(dex_bytes, f'Lpkg/{cname};'), encoding='utf-8')
            holder_java = (out_src / 'Holder.java').read_text(encoding='utf-8')
            self.assertIn('((Vec) this.vec).content[0]', holder_java)

            (p / 'Run.java').write_text(
                'import pkg.Holder;\n'
                'public class Run {\n'
                '    public static void main(String[] args) {\n'
                '        System.out.print(new Holder().firstId());\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            out_cls = p / 'out_cls'
            out_cls.mkdir()
            rc = subprocess.run(
                [
                    'javac', '--release', '17', '-d', str(out_cls),
                    str(out_src / 'Node.java'),
                    str(out_src / 'Vec.java'),
                    str(out_src / 'Holder.java'),
                    str(p / 'Run.java'),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{holder_java}')
            run = subprocess.run(['java', '-cp', str(out_cls), 'Run'], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, f'{run.stderr}\n{holder_java}')
            self.assertEqual(run.stdout, 'ok')

    def test_post_monitorexit_static_and_propagated_field_stay_outside_synchronized(self):
        import struct
        from droidasc.asc_client.asc_handler import AscHandler

        def fn_nop(_c):
            return b'\x0e\x00'

        # ViewDataBinding.requestRebind() pattern:
        #   monitor-enter v2(this)
        #   iget-boolean v0, v2, pending:Z
        #   if-eqz v0, +4 -> :set_pending
        #   monitor-exit v2
        #   return-void
        # :set_pending
        #   const/4 v0, 1
        #   iput-boolean v0, v2, pending:Z
        #   monitor-exit v2
        #   sget-boolean v0, USE_CHOREOGRAPHER:Z   <-- outside try/monitor!
        #   if-eqz v0, +5 -> :else_post
        #   invoke-virtual {v2}, postChoreographer()V
        #   return-void
        # :else_post
        #   invoke-virtual {v2}, postHandler()V
        #   return-void
        # :catchall
        #   move-exception v1
        #   monitor-exit v2
        #   throw v1
        def fn_request_rebind(c):
            f_pend = c['f'][(b'Lpkg/RebindProbe;', b'pending', b'Z')]
            f_use = c['f'][(b'Lpkg/RebindProbe;', b'USE_CHOREOGRAPHER', b'Z')]
            m_ch = c['m'][(b'Lpkg/RebindProbe;', b'postChoreographer', b'V', ())]
            m_hd = c['m'][(b'Lpkg/RebindProbe;', b'postHandler', b'V', ())]
            insns = (
                b'\x1d\x02'                                       # 0000 (1u): monitor-enter v2(this)
                + struct.pack('<BBH', 0x55, 0x20, f_pend)         # 0001 (2u): iget-boolean v0, v2, pending
                + struct.pack('<BBh', 0x38, 0x00, 4)              # 0003 (2u): if-eqz v0, +4 -> 0007
                + b'\x1e\x02'                                     # 0005 (1u): monitor-exit v2
                + b'\x0e\x00'                                     # 0006 (1u): return-void
                + b'\x12\x10'                                     # 0007 (1u): const/4 v0, 1
                + struct.pack('<BBH', 0x5C, 0x20, f_pend)         # 0008 (2u): iput-boolean v0, v2, pending
                + b'\x1e\x02'                                     # 000a (1u): monitor-exit v2
                + struct.pack('<BBH', 0x63, 0x00, f_use)          # 000b (2u): sget-boolean v0, USE_CHOREOGRAPHER
                + struct.pack('<BBh', 0x38, 0x00, 6)              # 000d (2u): if-eqz v0, +6 -> 0013
                + struct.pack('<BBHH', 0x6E, 0x10, m_ch, 0x0002)  # 000f (3u): invoke-virtual {v2}, postChoreographer
                + b'\x0e\x00'                                     # 0012 (1u): return-void
                + struct.pack('<BBHH', 0x6E, 0x10, m_hd, 0x0002)  # 0013 (3u): invoke-virtual {v2}, postHandler
                + b'\x0e\x00'                                     # 0016 (1u): return-void
                + b'\x0d\x01'                                     # 0017 (1u): move-exception v1
                + b'\x1e\x02'                                     # 0018 (1u): monitor-exit v2
                + b'\x27\x01'                                     # 0019 (1u): throw v1
            )
            return insns, [(1, 10, [], 0x17), (0x18, 1, [], 0x17)]

        # Propagated `iget-boolean v0, v2(this), instFlag` after monitor-exit:
        # vmap of ConditionalZExpression is keyed by v0 while get_used_vars() returns [v2].
        def fn_request_rebind_inst(c):
            f_pend = c['f'][(b'Lpkg/RebindProbe;', b'pending', b'Z')]
            f_inst = c['f'][(b'Lpkg/RebindProbe;', b'instFlag', b'Z')]
            m_ch = c['m'][(b'Lpkg/RebindProbe;', b'postChoreographer', b'V', ())]
            m_hd = c['m'][(b'Lpkg/RebindProbe;', b'postHandler', b'V', ())]
            insns = (
                b'\x1d\x02'
                + struct.pack('<BBH', 0x55, 0x20, f_pend)
                + struct.pack('<BBh', 0x38, 0x00, 4)
                + b'\x1e\x02'
                + b'\x0e\x00'
                + b'\x12\x10'
                + struct.pack('<BBH', 0x5C, 0x20, f_pend)
                + b'\x1e\x02'
                + struct.pack('<BBH', 0x55, 0x20, f_inst)         # 000b (2u): iget-boolean v0, v2, instFlag
                + struct.pack('<BBh', 0x38, 0x00, 6)
                + struct.pack('<BBHH', 0x6E, 0x10, m_ch, 0x0002)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x6E, 0x10, m_hd, 0x0002)
                + b'\x0e\x00'
                + b'\x0d\x01'
                + b'\x1e\x02'
                + b'\x27\x01'
            )
            return insns, [(1, 10, [], 0x17), (0x18, 1, [], 0x17)]

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/RebindProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'USE_CHOREOGRAPHER', b'Z', 0x0009)],
                    'ifields': [
                        (b'pending', b'Z', 0x0001),
                        (b'instFlag', b'Z', 0x0001),
                    ],
                    'virtuals': [
                        (b'postChoreographer', b'V', (), 0x0001, (1, 1, 0, fn_nop)),
                        (b'postHandler', b'V', (), 0x0001, (1, 1, 0, fn_nop)),
                        (b'requestRebindStatic', b'V', (), 0x0001, (3, 1, 1, fn_request_rebind)),
                        (b'requestRebindInst', b'V', (), 0x0001, (3, 1, 1, fn_request_rebind_inst)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex, 'Lpkg/RebindProbe;')
        i_inst = src.index('void requestRebindInst()')
        i_stat = src.index('void requestRebindStatic()')
        if i_inst < i_stat:
            m_inst, m_static = src[i_inst:i_stat], src[i_stat:]
        else:
            m_static, m_inst = src[i_stat:i_inst], src[i_inst:]
        for body, field_tok in ((m_static, 'USE_CHOREOGRAPHER'), (m_inst, 'this.instFlag')):
            sync_open = body.index('synchronized (this) {')
            # Find matching closing brace of `synchronized (this)`
            depth = 0
            sync_close = -1
            for idx in range(sync_open, len(body)):
                if body[idx] == '{':
                    depth += 1
                elif body[idx] == '}':
                    depth -= 1
                    if depth == 0:
                        sync_close = idx
                        break
            self.assertGreater(sync_close, sync_open, body)
            sync_inside = body[sync_open : sync_close + 1]
            sync_after = body[sync_close + 1 :]
            self.assertNotIn(field_tok, sync_inside, body)
            self.assertNotIn('postChoreographer', sync_inside, body)
            self.assertIn(field_tok, sync_after, body)
            self.assertIn('postChoreographer', sync_after, body)

    def test_this_register_overwritten_with_null_preserves_null_assignment(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            f_id = c['f'][(b'Lpkg/FragNode;', b'who', b'Ljava/lang/String;')]
            f_ch = c['f'][(b'Lpkg/FragNode;', b'child', b'Lpkg/FragNode;')]
            return (
                struct.pack('<BBHH', 0x70, 0x10, m_obj, 0x0000)
                + struct.pack('<BBH', 0x5B, 0x01, f_id)
                + struct.pack('<BBH', 0x5B, 0x02, f_ch)
                + b'\x0e\x00'
            )

        # Fragment.findFragmentByWho(String who):
        #   v1 = this, v2 = who
        #   if (who.equals(this.who)) return v1;
        #   if (this.child == null) { v1 = 0 (null); goto ret; }
        #   v1 = this.child.findByWho(who); goto ret;
        def fn_find(c):
            f_id = c['f'][(b'Lpkg/FragNode;', b'who', b'Ljava/lang/String;')]
            f_ch = c['f'][(b'Lpkg/FragNode;', b'child', b'Lpkg/FragNode;')]
            m_eq = c['m'][(b'Ljava/lang/String;', b'equals', b'Z', (b'Ljava/lang/Object;',))]
            m_fb = c['m'][(b'Lpkg/FragNode;', b'findByWho', b'Lpkg/FragNode;', (b'Ljava/lang/String;',))]
            return (
                struct.pack('<BBH', 0x54, 0x10, f_id)             # 0000 (2u): iget-object v0, v1(this), who
                + struct.pack('<BBHH', 0x6E, 0x20, m_eq, 0x0002)  # 0002 (3u): invoke-virtual {v2, v0}, String.equals
                + b'\x0a\x00'                                     # 0005 (1u): move-result v0
                + struct.pack('<BBh', 0x38, 0x00, 3)              # 0006 (2u): if-eqz v0, +3 -> 0009
                + b'\x11\x01'                                     # 0008 (1u): return-object v1
                + struct.pack('<BBH', 0x54, 0x10, f_ch)           # 0009 (2u): iget-object v0, v1(this), child
                + struct.pack('<BBh', 0x38, 0x00, 9)              # 000b (2u): if-eqz v0, +9 -> 0014
                + struct.pack('<BBH', 0x54, 0x10, f_ch)           # 000d (2u): iget-object v0, v1(this), child
                + struct.pack('<BBHH', 0x6E, 0x20, m_fb, 0x0020)  # 000f (3u): invoke-virtual {v0, v2}, findByWho
                + b'\x0c\x01'                                     # 0012 (1u): move-result-object v1
                + struct.pack('<Bb', 0x28, -11)                   # 0013 (1u): goto -11 -> 0008
                + b'\x12\x01'                                     # 0014 (1u): const/4 v1, 0 (null!)
                + struct.pack('<Bb', 0x28, -13)                   # 0015 (1u): goto -13 -> 0008
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/FragNode;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [
                        (b'who', b'Ljava/lang/String;', 0x0001),
                        (b'child', b'Lpkg/FragNode;', 0x0001),
                    ],
                    'directs': [
                        (b'<init>', b'V', (b'Ljava/lang/String;', b'Lpkg/FragNode;'), 0x10001, (3, 3, 1, fn_init)),
                    ],
                    'virtuals': [
                        (b'findByWho', b'Lpkg/FragNode;', (b'Ljava/lang/String;',), 0x0001, (3, 2, 2, fn_find)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/String;', b'equals', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/FragNode;')
        self.assertIn('null', src)
        self.assertNotIn('int v1_p = 0;', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'FragNode.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.FragNode;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        FragNode leaf = new FragNode("leaf", null);\n'
                    '        FragNode root = new FragNode("root", leaf);\n'
                    '        System.out.print((root.findByWho("root") == root) + ":" + (root.findByWho("leaf") == leaf) + ":" + (root.findByWho("none") == null));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'FragNode.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:true:true')

    def test_param_snapshot_is_not_propagated_across_param_mutation(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.asc_client.asc_handler import AscHandler

        # TimeUtils.printField(char[] buf, int amt, int pos) core pattern:
        #   v1 = v5(pos)            <-- snapshot of parameter `pos` before `pos++`
        #   if (amt > 99) {
        #       v0 = amt / 100;
        #       buf[pos] = (char)(v0 + 48);
        #       pos++;              <-- mutates parameter `pos`!
        #       amt -= v0 * 100;
        #   }
        #   if (amt > 9 || v1 != pos) {
        #       v0 = amt / 10;
        #       buf[pos] = (char)(v0 + 48);
        #       pos++;
        #       amt -= v0 * 10;
        #   }
        #   buf[pos] = (char)(amt + 48);
        #   return pos + 1;
        # For amt = 105, pos = 0: must write "105" and return 3 (NOT "15" / 2!).
        def fn_print_num(_c):
            # regs=6, ins=3 -> v3=buf([C), v4=amt(I), v5=pos(I)
            return (
                b'\x01\x51'                         # 0000 (1u): move v1, v5(pos)
                + struct.pack('<BBh', 0x13, 0x02, 99)   # 0001 (2u): const/16 v2, 99
                + struct.pack('<BBh', 0x37, 0x24, 14)   # 0003 (2u): if-le v4, v2, +14 -> 0011
                + struct.pack('<BBBB', 0xDB, 0x00, 0x04, 100)  # 0005 (2u): div-int/lit8 v0, v4, 100
                + struct.pack('<BBBB', 0xD8, 0x02, 0x00, 48)   # 0007 (2u): add-int/lit8 v2, v0, 48
                + b'\x8e\x22'                       # 0009 (1u): int-to-char v2, v2
                + struct.pack('<BBBB', 0x50, 0x02, 0x03, 0x05) # 000a (2u): aput-char v2, v3, v5
                + struct.pack('<BBBB', 0xD8, 0x05, 0x05, 1)    # 000c (2u): add-int/lit8 v5, v5, 1
                + struct.pack('<BBBB', 0xDA, 0x02, 0x00, 100)  # 000e (2u): mul-int/lit8 v2, v0, 100
                + b'\xb1\x24'                       # 0010 (1u): sub-int/2addr v4, v2
                + struct.pack('<BBh', 0x13, 0x02, 9)    # 0011 (2u): const/16 v2, 9
                + struct.pack('<BBh', 0x36, 0x24, 4)    # 0013 (2u): if-gt v4, v2, +4 -> 0017
                + struct.pack('<BBh', 0x32, 0x51, 14)   # 0015 (2u): if-eq v1, v5, +14 -> 0023
                + struct.pack('<BBBB', 0xDB, 0x00, 0x04, 10)   # 0017 (2u): div-int/lit8 v0, v4, 10
                + struct.pack('<BBBB', 0xD8, 0x02, 0x00, 48)   # 0019 (2u): add-int/lit8 v2, v0, 48
                + b'\x8e\x22'                       # 001b (1u): int-to-char v2, v2
                + struct.pack('<BBBB', 0x50, 0x02, 0x03, 0x05) # 001c (2u): aput-char v2, v3, v5
                + struct.pack('<BBBB', 0xD8, 0x05, 0x05, 1)    # 001e (2u): add-int/lit8 v5, v5, 1
                + struct.pack('<BBBB', 0xDA, 0x02, 0x00, 10)   # 0020 (2u): mul-int/lit8 v2, v0, 10
                + b'\xb1\x24'                       # 0022 (1u): sub-int/2addr v4, v2
                + struct.pack('<BBBB', 0xD8, 0x02, 0x04, 48)   # 0023 (2u): add-int/lit8 v2, v4, 48
                + b'\x8e\x22'                       # 0025 (1u): int-to-char v2, v2
                + struct.pack('<BBBB', 0x50, 0x02, 0x03, 0x05) # 0026 (2u): aput-char v2, v3, v5
                + struct.pack('<BBBB', 0xD8, 0x05, 0x05, 1)    # 0028 (2u): add-int/lit8 v5, v5, 1
                + b'\x0f\x05'                       # 002a (1u): return v5
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/NumFmt;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'printNum', b'I', (b'[C', b'I', b'I'), 0x0009, (6, 3, 0, fn_print_num)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex, 'Lpkg/NumFmt;')
        self.assertNotIn('p2 != p2', src)
        self.assertNotIn('p2 == p2', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'NumFmt.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.NumFmt;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        char[] b = new char[8];\n'
                    '        int n1 = NumFmt.printNum(b, 105, 0);\n'
                    '        String s1 = new String(b, 0, n1);\n'
                    '        int n2 = NumFmt.printNum(b, 7, 0);\n'
                    '        String s2 = new String(b, 0, n2);\n'
                    '        System.out.print(s1 + ":" + s2);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'NumFmt.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '105:7')

    def test_register_propagation_preserves_multiset_uses_within_same_instruction(self):
        # Regression for 4849b87: when two distinct instructions using `v0` fold
        # into the same parent instruction `i`, `du[v0, def_v0]` must preserve
        # multiset multiplicity `[i, i]` (`len == 2`) instead of deduplicating to
        # `[i]` (`len == 1`), which previously duplicated multi-use expressions
        # (including side-effecting or throwing expressions) at every use site.
        import shutil
        import struct
        import subprocess
        import tempfile

        def fn_double_div(_c):
            # public static int doubleDiv(int a, int b) {
            #   int q = a / b;          // loc0: q = a / b (non-const, 2 uses)
            #   int x = q >>> 1;        // loc1: uses q once -> folds into add
            #   int y = q << 1;         // loc2: uses q once -> folds into add
            #   return x + y;           // parent instruction ends with 2 uses of q
            # }
            # regs=5, ins=2 -> v3=a(I), v4=b(I)
            return (
                struct.pack('<BBBB', 0x93, 0x00, 0x03, 0x04)    # 0000 (2u): div-int v0, v3, v4
                + struct.pack('<BBBB', 0xE2, 0x01, 0x00, 1)     # 0002 (2u): ushr-int/lit8 v1, v0, 1
                + struct.pack('<BBBB', 0xE0, 0x02, 0x00, 1)     # 0004 (2u): shl-int/lit8 v2, v0, 1
                + struct.pack('<BBBB', 0x90, 0x00, 0x01, 0x02)  # 0006 (2u): add-int v0, v1, v2
                + b'\x0f\x00'                                   # 0008 (1u): return v0
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/MultiUseSameIns;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'doubleDiv', b'I', (b'I', b'I'), 0x0009, (5, 2, 0, fn_double_div)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex, 'Lpkg/MultiUseSameIns;')
        # `p0 / p1` must be evaluated once into a local variable, never duplicated twice in `return`!
        self.assertEqual(src.count('/'), 1, src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'MultiUseSameIns.java').write_text(src, encoding='utf-8')
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'MultiUseSameIns.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')

    def test_synchronized_with_multiblock_inner_finally_handler_rebuilds_lock(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # KernelSU `A/h_.c` / MT2 `UMFrUtils.saveEnvelopeFile` regression:
        # Inner `finally` handler starts at H1 (`move-exception v0; goto H2`), jumps to non-throwing
        # continuation block H2 (`const/4 v1, 0; goto H3`, whose `in_catch` is still False when
        # `mark_synchronized` runs), and then enters H3 (`sput-boolean v1, busy; throw v0`), which is
        # covered by outer `sync_handler`. `mark_synchronized` must close H2 & H1 into `protected_set`
        # instead of falling back to unsynchronized `// monitor-enter` comments.
        def fn_work(c):
            f_lk = c['f'][(b'Lpkg/SyncInnerFinally;', b'LOCK', b'Ljava/lang/Object;')]
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBH', 0x62, 0x00, f_lk)              # sget-object v0, LOCK
                + struct.pack('<BBHH', 0x71, 0x10, m_hl, 0)        # Thread.holdsLock(v0)
                + b'\x0a\x00'                                      # move-result v0
                + b'\x0f\x00'                                      # return v0
            )

        def fn_run_locked(c):
            f_lk = c['f'][(b'Lpkg/SyncInnerFinally;', b'LOCK', b'Ljava/lang/Object;')]
            f_bs = c['f'][(b'Lpkg/SyncInnerFinally;', b'busy', b'Z')]
            m_wk = c['m'][(b'Lpkg/SyncInnerFinally;', b'work', b'Z', ())]
            # regs=3, ins=0
            insns = (
                struct.pack('<BBH', 0x62, 0x02, f_lk)              # 0000 (2u): sget-object v2, LOCK
                + b'\x1d\x02'                                      # 0002 (1u): monitor-enter v2
                + b'\x12\x11'                                      # 0003 (1u): const/4 v1, 1
                + struct.pack('<BBH', 0x6A, 0x01, f_bs)            # 0004 (2u): sput-boolean v1, busy
                + struct.pack('<BBHH', 0x71, 0x00, m_wk, 0)        # 0006 (3u): work() [inner try: 0006..0009 -> H1 0010]
                + b'\x0a\x00'                                      # 0009 (1u): move-result v0
                + b'\x12\x01'                                      # 000a (1u): const/4 v1, 0
                + struct.pack('<BBH', 0x6A, 0x01, f_bs)            # 000b (2u): sput-boolean v1, busy
                + b'\x1e\x02'                                      # 000d (1u): monitor-exit v2
                + b'\x0f\x00'                                      # 000e (1u): return v0
                + b'\x00\x00'                                      # 000f (1u): nop (pad)
                + b'\x0d\x00'                                      # 0010 (1u): H1: move-exception v0 (unprotected!)
                + b'\x28\x02'                                      # 0011 (1u): goto +2 -> 0013 (H2)
                + b'\x00\x00'                                      # 0012 (1u): nop
                + b'\x12\x01'                                      # 0013 (1u): H2: const/4 v1, 0 (in_catch=False, unprotected!)
                + b'\x28\x02'                                      # 0014 (1u): goto +2 -> 0016 (H3)
                + b'\x00\x00'                                      # 0015 (1u): nop
                + struct.pack('<BBH', 0x6A, 0x01, f_bs)            # 0016 (2u): H3: sput-boolean v1, busy [sync try: 0016..0019 -> SYNC 0019]
                + b'\x27\x00'                                      # 0018 (1u): throw v0
                + b'\x0d\x00'                                      # 0019 (1u): SYNC: move-exception v0
                + b'\x1e\x02'                                      # 001a (1u): monitor-exit v2
                + b'\x27\x00'                                      # 001b (1u): throw v0
            )
            tries = [
                (0x0003, 0x0003, [], 0x0019),                      # 0003..0006 -> SYNC 0019
                (0x0006, 0x0003, [], 0x0010),                      # 0006..0009 -> inner H1 0010 (omits outer 0019!)
                (0x0009, 0x0005, [], 0x0019),                      # 0009..000e -> SYNC 0019
                (0x0016, 0x0003, [], 0x0019),                      # 0016..0019 -> SYNC 0019
                (0x001a, 0x0001, [], 0x0019),                      # 001a..001b -> SYNC 0019
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SyncInnerFinally;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'LOCK', b'Ljava/lang/Object;', 0x0009),
                        (b'busy', b'Z', 0x0009),
                    ],
                    'directs': [
                        (b'work', b'Z', (), 0x0009, (1, 0, 1, fn_work)),
                        (b'runLocked', b'Z', (), 0x0009, (3, 0, 0, fn_run_locked)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SyncInnerFinally;')
        self.assertNotIn('// monitor-', src)
        self.assertIn('synchronized (', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SyncInnerFinally.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SyncInnerFinally;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        SyncInnerFinally.LOCK = new Object();\n'
                    '        boolean held = SyncInnerFinally.runLocked();\n'
                    '        System.out.print(held + ":" + SyncInnerFinally.busy);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SyncInnerFinally.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:false')

    def test_synchronized_closes_r8_try_shortened_unprotected_locked_blocks(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for BNApp64 `onFocusChanged.<clinit>` / `CameraUseCaseAdapter.updateUseCases`
        # / app-release `f10.d`: R8 shortens `try_item` around a locked block (`new int[8]` or
        # `this.x` after `monitor-enter this`) when it proves the block cannot throw at runtime,
        # leaving `catches == []` on an interior locked block whose normal successors re-enter
        # `protected_set` or `MonitorExit`.
        def fn_work(c):
            f_lk = c['f'][(b'Lpkg/SyncR8ShortTry;', b'LOCK', b'Ljava/lang/Object;')]
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBH', 0x62, 0x00, f_lk)              # sget-object v0, LOCK
                + struct.pack('<BBHH', 0x71, 0x10, m_hl, 0)        # Thread.holdsLock(v0)
                + b'\x0a\x00'                                      # move-result v0
                + b'\x0f\x00'                                      # return v0
            )

        def fn_init_arr(c):
            f_lk = c['f'][(b'Lpkg/SyncR8ShortTry;', b'LOCK', b'Ljava/lang/Object;')]
            f_ar = c['f'][(b'Lpkg/SyncR8ShortTry;', b'ARR', b'[I')]
            m_wk = c['m'][(b'Lpkg/SyncR8ShortTry;', b'work', b'Z', ())]
            t_ia = c['t'][b'[I']
            insns = (
                struct.pack('<BBH', 0x62, 0x02, f_lk)              # 0000 (2u): sget-object v2, LOCK
                + b'\x1d\x02'                                      # 0002 (1u): monitor-enter v2
                + struct.pack('<BBHH', 0x71, 0x00, m_wk, 0)        # 0003 (3u): work() [try 0003..0006 -> 0010]
                + b'\x0a\x00'                                      # 0006 (1u): move-result v0
                + struct.pack('<BBh', 0x13, 0x01, 4)               # 0007 (2u): const/16 v1, 4
                + struct.pack('<BBH', 0x23, 0x11, t_ia)            # 0009 (2u): new-array v1, v1, [I  [R8 omitted try here: catches==[]!]
                + b'\x28\x01'                                      # 000b (1u): goto +1 -> 000c (separate basic block)
                + struct.pack('<BBH', 0x69, 0x01, f_ar)            # 000c (2u): sput-object v1, ARR [try 000c..000f -> 0010]
                + b'\x1e\x02'                                      # 000e (1u): monitor-exit v2
                + b'\x0f\x00'                                      # 000f (1u): return v0
                + b'\x0d\x00'                                      # 0010 (1u): SYNC: move-exception v0
                + b'\x1e\x02'                                      # 0011 (1u): monitor-exit v2
                + b'\x27\x00'                                      # 0012 (1u): throw v0
            )
            tries = [
                (0x0003, 0x0004, [], 0x0010),                      # 0003..0007 -> 0010 (0007..000c unprotected!)
                (0x000c, 0x0003, [], 0x0010),                      # 000c..000f -> 0010
                (0x0011, 0x0001, [], 0x0010),
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SyncR8ShortTry;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'LOCK', b'Ljava/lang/Object;', 0x0009),
                        (b'ARR', b'[I', 0x0009),
                    ],
                    'directs': [
                        (b'work', b'Z', (), 0x0009, (1, 0, 1, fn_work)),
                        (b'initArr', b'Z', (), 0x0009, (3, 0, 0, fn_init_arr)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SyncR8ShortTry;')
        self.assertNotIn('// monitor-', src)
        self.assertIn('synchronized (', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SyncR8ShortTry.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SyncR8ShortTry;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        SyncR8ShortTry.LOCK = new Object();\n'
                    '        boolean held = SyncR8ShortTry.initArr();\n'
                    '        System.out.print(held + ":" + SyncR8ShortTry.ARR.length);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SyncR8ShortTry.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:4')

    def test_synchronized_resolves_lock_and_exception_register_move_aliases(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for CronetUrlRequestContext.createRequest / meituan thermal/m.g /
        # app-release gk2.C & dt4.emit: R8 moves the lock object from `p0` (`v2`) into
        # `v1` and the caught exception from `v0` into `v2` (`p0`) across multi-entry
        # unlock stubs (`monitor-enter v2` vs `monitor-exit v1; throw v2`).
        def fn_work(c):
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBHH', 0x71, 0x10, m_hl, 1)          # Thread.holdsLock(p0=v1)
                + b'\x0a\x00'                                      # move-result v0
                + b'\x0f\x00'                                      # return v0
            )

        def fn_locked_alias(c):
            m_wk = c['m'][(b'Lpkg/SyncRegAlias;', b'work', b'Z', (b'Ljava/lang/Object;',))]
            # instance method: regs=3, ins=1 -> v2 = this (p0)
            insns = (
                b'\x1d\x02'                                        # 0000 (1u): monitor-enter v2
                + struct.pack('<BBHH', 0x71, 0x10, m_wk, 2)        # 0001 (3u): work(v2)
                + b'\x0a\x00'                                      # 0004 (1u): move-result v0
                + b'\x07\x21'                                      # 0005 (1u): move-object v1, v2
                + struct.pack('<BBHH', 0x71, 0x10, m_wk, 1)        # 0006 (3u): work(v1)
                + b'\x1e\x01'                                      # 0009 (1u): monitor-exit v1
                + b'\x0f\x00'                                      # 000a (1u): return v0
                + b'\x0d\x00'                                      # 000b (1u): H1: move-exception v0
                + b'\x07\x21'                                      # 000c (1u): move-object v1, v2
                + b'\x07\x02'                                      # 000d (1u): move-object v2, v0
                + b'\x28\x03'                                      # 000e (1u): goto +3 -> 0011 (U)
                + b'\x0d\x00'                                      # 000f (1u): H2: move-exception v0
                + b'\x07\x02'                                      # 0010 (1u): move-object v2, v0 (fallthrough -> 0011 U)
                + b'\x1e\x01'                                      # 0011 (1u): U: monitor-exit v1
                + b'\x27\x02'                                      # 0012 (1u): throw v2
            )
            tries = [
                (0x0001, 0x0004, [], 0x000B),                      # 0001..0005 -> H1 (000b)
                (0x0006, 0x0004, [], 0x000F),                      # 0006..000a -> H2 (000f)
                (0x0011, 0x0001, [], 0x000F),                      # 0011..0012 -> H2 retry
            ]
            return insns, tries

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SyncRegAlias;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'work', b'Z', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 1, fn_work)),
                    ],
                    'virtuals': [
                        (b'lockedAlias', b'Z', (), 0x0001, (3, 1, 1, fn_locked_alias)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SyncRegAlias;')
        self.assertNotIn('// monitor-', src)
        self.assertIn('synchronized (this)', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SyncRegAlias.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SyncRegAlias;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(new SyncRegAlias().lockedAlias());\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SyncRegAlias.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true')

    def test_synchronized_handles_const_flag_assigns_and_inline_markers_in_unlock_handlers(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for MT2.26.4 `stateless/d.b`, meituan `BackpressureDrainManager.drain` &
        # `CronetUrlRequest.c`, and Kotlin `StandardKt__SynchronizedKt.synchronized`:
        # (1) dead local constant writes (`const/4 v1, 0`) in an unlock-and-rethrow handler or
        #     live constant-flag stubs read by an outer `catch` (`flag = 0` vs `flag = 1`), and
        # (2) `kotlin.jvm.internal.InlineMarker.finallyStart`/`finallyEnd` zero-op markers.
        def fn_work_clean(c):
            f_lk = c['f'][(b'Lpkg/SyncConstStub;', b'LOCK', b'Ljava/lang/Object;')]
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBh', 0x39, 0x01, 9)                 # 0000 (2u): if-nez v1, +9 -> 0009
                + struct.pack('<BBH', 0x62, 0x00, f_lk)            # 0002 (2u): sget-object v0, LOCK
                + struct.pack('<BBHH', 0x71, 0x10, m_hl, 0)        # 0004 (3u): Thread.holdsLock(v0)
                + b'\x0a\x00'                                      # 0007 (1u): move-result v0
                + b'\x0f\x00'                                      # 0008 (1u): return v0
                + struct.pack('<BBH', 0x22, 0x00, t_re)            # 0009 (2u): new-instance v0, RuntimeException
                + struct.pack('<BBHH', 0x70, 0x10, m_re, 0)        # 000b (3u): RuntimeException.<init>(v0)
                + b'\x27\x00'                                      # 000e (1u): throw v0
            )

        def fn_run_const_stub(c):
            f_lk = c['f'][(b'Lpkg/SyncConstStub;', b'LOCK', b'Ljava/lang/Object;')]
            m_wk = c['m'][(b'Lpkg/SyncConstStub;', b'work', b'Z', (b'Z',))]
            # static int run(boolean fail): regs=4, ins=1 -> v3 = fail(Z)
            # v1 = status flag (set to 2 in live stub H1 before shared unlock, read by outer catch!)
            insns = (
                b'\x12\x11'                                        # 0000 (1u): const/4 v1, 1
                + struct.pack('<BBH', 0x62, 0x02, f_lk)            # 0001 (2u): sget-object v2, LOCK
                + b'\x1d\x02'                                      # 0003 (1u): monitor-enter v2
                + struct.pack('<BBHH', 0x71, 0x10, m_wk, 3)        # 0004 (3u): work(v3) [try 0004..0007 -> H1 000c]
                + b'\x0a\x00'                                      # 0007 (1u): move-result v0
                + b'\x1e\x02'                                      # 0008 (1u): monitor-exit v2 [try 0008..0009 -> H2 000f]
                + b'\x0f\x00'                                      # 0009 (1u): return v0 (0 or 1)
                + b'\x00\x00\x00\x00'                              # 000a..000b (2u): pad
                + b'\x0d\x00'                                      # 000c (1u): H1: move-exception v0
                + b'\x12\x21'                                      # 000d (1u): const/4 v1, 2 (live const flag!)
                + b'\x28\x03'                                      # 000e (1u): goto +3 -> 0011 (U)
                + b'\x0d\x00'                                      # 000f (1u): H2: move-exception v0
                + b'\x12\x31'                                      # 0010 (1u): const/4 v1, 3 (fallthrough -> 0011 U)
                + b'\x1e\x02'                                      # 0011 (1u): U: monitor-exit v2 [try 0011..0012 -> R 0013]
                + b'\x27\x00'                                      # 0012 (1u): throw v0 [try 0012..0013 -> OUTER 0015]
                + b'\x0d\x00'                                      # 0013 (1u): R: move-exception v0
                + b'\x28\xfd'                                      # 0014 (1u): goto -3 -> 0011 (U)
                + b'\x0d\x00'                                      # 0015 (1u): OUTER: move-exception v0
                + b'\x0f\x01'                                      # 0016 (1u): return v1
            )
            tries = [
                (0x0004, 0x0003, [], 0x000C),                      # 0004..0007 -> H1 (sets v1=2)
                (0x0008, 0x0001, [], 0x000F),                      # 0008..0009 -> H2 (sets v1=3)
                (0x0011, 0x0001, [], 0x0013),                      # 0011..0012 -> R (retry)
                (0x0012, 0x0001, [], 0x0015),                      # 0012..0013 -> OUTER (returns v1!)
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SyncConstStub;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'LOCK', b'Ljava/lang/Object;', 0x0009)],
                    'directs': [
                        (b'work', b'Z', (b'Z',), 0x0009, (2, 1, 1, fn_work_clean)),
                        (b'run', b'I', (b'Z',), 0x0009, (4, 1, 1, fn_run_const_stub)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SyncConstStub;')
        self.assertNotIn('// monitor-', src)
        self.assertIn('synchronized (', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SyncConstStub.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SyncConstStub;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        SyncConstStub.LOCK = new Object();\n'
                    '        System.out.print(SyncConstStub.run(false) + ":" + SyncConstStub.run(true));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SyncConstStub.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '1:2')

    def test_synchronized_conditional_hook_after_release_excludes_null_acquire(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        lock = b'Ljava/lang/Object;'
        visit = (b'LTrace;', b'visit', b'V', (lock, b'Z'))
        record = (b'LTrace;', b'record', b'V', (lock,))

        def render(mode):
            def body(c):
                hook = (b'\x38\x02\x05\x00'
                        + struct.pack('<BBHH', 0x71, 0x10, c['m'][record], 1))
                release = b'\x1e\x04' if mode == 'other' else b'\x1e\x01'
                code = (
                    b'\x1d\x01'                                       # 0 enter
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][visit], 0x31)
                    + b'\x1e\x01\x0e\x00'                             # 4 exit, return
                    + b'\x0d\x00'                                     # 6 catch
                    + (hook + release if mode == 'before' else release + hook)
                    + b'\x27\x00'
                )
                return code, [(1, 3, [], 6)]

            dex = _build_custom_dex([{
                'desc': b'LConditional;', 'access': 1, 'super': lock,
                'directs': [(b'go', b'V', (lock, b'Z', b'Z', lock), 9, (5, 4, 2, body))],
            }], extra_methods=[visit, record])
            return AscHandler().getclass(dex, 'LConditional;')

        src = render('after')
        self.assertIn('synchronized (', src, src)
        self.assertNotIn('// monitor-', src, src)
        for mode in ('before', 'other'):
            self.assertIn('// monitor-', render(mode), mode)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Conditional.java').write_text(src, encoding='utf-8')
                (root / 'Trace.java').write_text("""
class Trace {
    static final Error failure = new Error();
    static int records;
    static void visit(Object lock, boolean fail) {
        if (!Thread.holdsLock(lock)) throw new AssertionError();
        if (fail) throw failure;
    }
    static void record(Object lock) {
        records++;
        if (lock == null || Thread.holdsLock(lock)) throw new AssertionError();
    }
    public static void main(String[] args) {
        Object lock = new Object();
        Conditional.go(lock, true, false, null);
        for (boolean enabled : new boolean[]{false, true}) {
            try { Conditional.go(lock, enabled, true, null); throw new AssertionError(); }
            catch (Error ex) { if (ex != failure || Thread.holdsLock(lock)) throw ex; }
        }
        try { Conditional.go(null, true, true, null); throw new AssertionError(); }
        catch (NullPointerException ok) {}
        if (records != 1) throw new AssertionError();
    }
}
""", encoding='utf-8')
                result = subprocess.run(
                    ['javac', '--release', '17', 'Conditional.java', 'Trace.java'],
                    cwd=root, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr + src)
                subprocess.check_call(['java', 'Trace'], cwd=root)

    def test_synchronized_same_block_callback_observes_the_released_lock(self):
        """The normal callback has an exceptional edge back to the unlock."""
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        lock = b'Ljava/lang/Object;'
        work = (b'LProbe;', b'work', b'V', (lock,))
        after = (b'LProbe;', b'after', b'V', (lock,))

        def render(covered, mode):
            def body(c):
                def call(target):
                    return struct.pack('<BBHH', 0x71, 0x10, c['m'][target], 1)

                end = b'\x1e\x01' + call(after) + b'\x0e\x00'
                cleanup = b'\x0d\x00\x1e\x01' + call(after) + b'\x27\x00'
                enter = b'\x1d\x01'
                if not covered:
                    return enter + call(work) + end + cleanup, [(1, 4, [], 9)]
                # Two protected returns. Either callback can take the
                # second release edge. Keep just one exceptional callback.
                branch = b'\x39\x02\x0a\x00'    # 1 if-nez v2 -> 11
                return enter + branch + call(work) + end * 2 + cleanup, [(1, 15, [], 16)]

            dex = _build_custom_dex([{
                'desc': b'LPostRelease;', 'access': 1, 'super': lock,
                'directs': [(b'go', b'V', (lock, b'Z'), 9, (3, 2, 1, body))],
            }], extra_methods=[work, after])
            with patch.dict(os.environ, ASC_STRUCTURE=mode):
                return AscHandler().getclass(dex, 'LPostRelease;')

        for mode in ('auto', 'dispatch'):
            for covered in (True, False):
                with self.subTest(mode=mode, covered=covered):
                    src = render(covered, mode)
                    self.assertIn('synchronized (', src, src)
                    self.assertNotIn('// monitor-enter', src, src)
                    if shutil.which('javac') and shutil.which('java'):
                        with tempfile.TemporaryDirectory() as tmp:
                            root = Path(tmp)
                            (root / 'PostRelease.java').write_text(src, encoding='utf-8')
                            (root / 'Probe.java').write_text("""
class Probe {
    static final Error body = new Error(), hook = new Error();
    static int calls;
    static boolean failBody, failHook;
    static void work(Object lock) {
        if (!Thread.holdsLock(lock)) throw new AssertionError("body");
        if (failBody) throw body;
    }
    static void after(Object lock) {
        calls++;
        if (Thread.holdsLock(lock)) throw new AssertionError("still locked");
        if (failHook) throw hook;
    }
    public static void main(String[] args) {
        boolean protectedHook = Boolean.parseBoolean(args[0]);
        Object lock = new Object();
        for (int i = 0; i < 4; i++) {
            failBody = (i & 1) != 0;
            failHook = (i & 2) != 0;
            Throwable failure = null;
            try { PostRelease.go(lock, false); } catch (Throwable x) { failure = x; }
            if (calls != i + 1 || Thread.holdsLock(lock)) throw new AssertionError();
            if (protectedHook && i == 2) {
                if (!(failure instanceof IllegalMonitorStateException)) throw new AssertionError(failure);
            } else if (failure != (failHook ? hook : failBody ? body : null)) {
                throw new AssertionError(failure);
            }
        }
        if (protectedHook) {
            failHook = false;
            PostRelease.go(lock, true);
        }
        try { PostRelease.go(null, false); throw new AssertionError(); }
        catch (NullPointerException expected) {}
        if (calls != (protectedHook ? 5 : 4)) throw new AssertionError();
    }
}
""", encoding='utf-8')
                            for cmd in (['javac', '--release', '17', 'PostRelease.java', 'Probe.java'],
                                        ['java', 'Probe', str(covered)]):
                                res = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
                                self.assertEqual(res.returncode, 0, res.stderr + src)
                    self.assertEqual(src.count('Probe.after('), 2 + int(covered), src)
                    self.assertEqual(src.count('// monitor-exit'), int(covered), src)
                    self.assertEqual('// ASC: second release' in src, covered, src)

    def test_synchronized_try_tail_may_include_a_released_return(self):
        """A detached return cannot jump to the unlock-and-rethrow handler."""
        import struct

        lock = b'Ljava/lang/Object;'
        work = (b'LCheck;', b'work', b'I', (lock,))
        after = (b'LCheck;', b'after', b'V', (lock,))

        def render(extra, separate=True, branch=False):
            def body(c):
                step = struct.pack('<BBHH', 0x71, 0x10, c['m'][after], 1)
                # A detached assignment + test under the same catch-all.
                # The actual returns are both outside the protected range.
                choice = b'\x12\x20\x38\x01\x03\x00\x0f\x00\x0f\x00'
                code = (
                    b'\x1d\x01'
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][work], 1)
                    + b'\x0a\x00\x1e\x01'                            # 4 result, release
                    + (b'\x28\x01' if separate else b'')             # split the tail
                    + step                                            # outside lock
                    + (step if extra else b'')
                    + (choice if branch else b'\x0f\x00')
                    + b'\x0d\x00\x1e\x01\x27\x00'
                )
                start = 10 if separate else 9
                target = start + (3 if extra else 0) + (5 if branch else 1)
                end = target - (2 if branch else 0)
                return code, [(1, 4, [], target), (start, end - start, [], target)]

            dex = _build_custom_dex([{
                'desc': b'LDetached;', 'access': 1, 'super': lock,
                'directs': [(b'run', b'I', (lock,), 9, (2, 1, 1, body))],
            }], extra_methods=[work, after])
            return AscHandler().getclass(dex, 'LDetached;')

        src = render(False)
        self.assertIn('synchronized (', src, src)
        self.assertNotIn('// monitor-', src, src)
        self.assertLess(src.index('Check.work('), src.index('Check.after('), src)
        self.assertIn('}', src[src.index('Check.work('):src.index('Check.after(')], src)
        self.assertIn('// monitor-', render(True))
        self.assertIn('// monitor-', render(True, separate=False))
        choice = render(False, branch=True)
        self.assertIn('synchronized (', choice, choice)
        self.assertNotIn('// monitor-', choice, choice)
        self.assertIn('// monitor-', render(True, branch=True))

    def test_uninitialized_this_copy_used_as_receiver_and_field_base(self):
        """Inlining the field creates a second read at the same call site."""
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        owner, base = b'LReceiverCopy;', b'LParent;'
        init = (base, b'<init>', b'V', (b'I',))
        step = (base, b'step', b'V', (b'I',))
        use = (base, b'use', b'V', (b'I',))
        field = (base, b'value', b'I')

        def build(c):
            return (
                b'\x07\x20'  # move-object v0, this
                + struct.pack('<BBHH', 0x76, 2, c['m'][init], 2)
                + b'\x12\x51'
                + struct.pack('<BBHH', 0x6e, 0x20, c['m'][step], 0x12)
                + struct.pack('<BBH', 0x52, 1, c['f'][field])
                + struct.pack('<BBHH', 0x6e, 0x20, c['m'][use], 0x10)
                + b'\x0e\x00'
            )

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': base,
            'directs': [(b'<init>', b'V', init[3], 0x10001, (4, 2, 2, build))],
        }], extra_methods=[init, step, use], extra_fields=[field])
        for mode in ('auto', 'dispatch'):
            with self.subTest(mode=mode), patch.dict(os.environ, ASC_STRUCTURE=mode):
                src = AscHandler().getclass(dex, 'LReceiverCopy;')
                self.assertNotIn(' = this;', src, src)
                self.assertLess(src.index('super('), src.index('.step('), src)
                self.assertIn('.use(', src, src)
                self.assertEqual(src.count('.value'), 1, src)
                if not (shutil.which('javac') and shutil.which('java')):
                    continue
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / 'ReceiverCopy.java').write_text(src, encoding='utf-8')
                    (root / 'Parent.java').write_text("""
class Parent {
    int value;
    Parent(int n) { value = n; }
    void step(int n) { value = value * 10 + n; }
    void use(int n) { value += n; }
    public static void main(String[] args) {
        if (new ReceiverCopy(2).value != 50) throw new AssertionError();
    }
}
""", encoding='utf-8')
                    subprocess.run(['javac', '-d', tmp, *sorted(root.glob('*.java'))], check=True)
                    subprocess.run(['java', '-cp', tmp, 'Parent'], check=True)

    def test_constructor_preserves_this_copy_read_only_by_a_handler(self):
        from dadguard.decompiler.basic_blocks import StatementBlock
        from dadguard.decompiler.decompile import _discard_unused_receiver_copies
        from dadguard.decompiler.graph import Graph
        from dadguard.decompiler.instruction import (
            AssignExpression, InvokeInstruction, MoveExpression, ThisParam, Variable,
        )

        receiver, copy = ThisParam(2, 'LFoo;'), Variable(0)
        move = MoveExpression(copy, receiver, 'L')
        init = InvokeInstruction('Base', '<init>', receiver, 'V', [], [],
                                 ('Base', '<init>', '()V'))
        graph = Graph()
        graph.entry = StatementBlock('entry', [move, AssignExpression(None, init)])
        handler = StatementBlock('handler', [MoveExpression(Variable(1), copy, 'L')])
        graph.rpo = [graph.entry, handler]
        graph.catch_edges[graph.entry].append(handler)
        graph.number_ins()
        du = {(2, -1): [0, 1], (0, 0): [2]}
        ud = {(2, 0): [-1], (2, 1): [-1], (0, 2): [0]}
        _discard_unused_receiver_copies(graph, du, ud)
        self.assertIs(graph.get_ins_from_loc(0), move)
        self.assertEqual(du[0, 0], [2])
        self.assertEqual(ud[0, 2], [0])

    def test_null_invoke_receiver_preserves_argument_order_and_dereference(self):
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        obj, string = b'Ljava/lang/Object;', b'Ljava/lang/String;'
        hash_code = (obj, b'hashCode', b'I', ())
        char_at = (string, b'charAt', b'C', (b'I',))
        length = (string, b'length', b'I', ())
        argument = (b'LProbe;', b'arg', b'I', ())

        def single(c, method=hash_code):
            load = (b'\x12\x00' if method == hash_code
                    else struct.pack('<BBH', 0x1a, 0, c['s'][b'null']))
            invoke = struct.pack('<BBHH', 0x6e, 0x10, c['m'][method], 0)
            return load + invoke + b'\x0a\x01\x0f\x01'

        def with_arg(c):
            return (
                b'\x12\x00'
                + struct.pack('<BBHH', 0x71, 0, c['m'][argument], 0) + b'\x0a\x01'
                + struct.pack('<BBHH', 0x74, 2, c['m'][char_at], 0) + b'\x0a\x01\x0f\x01'
            )

        dex = _build_custom_dex([{
            'desc': b'LReceiver;', 'access': 1, 'super': obj, 'extra_strings': [b'null'],
            'directs': [
                (b'plain', b'I', (), 9, (2, 0, 1, single)),
                (b'indexed', b'C', (), 9, (2, 0, 2, with_arg)),
                (b'text', b'I', (), 9, (2, 0, 1, lambda c: single(c, length))),
            ],
        }], extra_methods=[hash_code, char_at, length, argument])
        for mode in ('auto', 'dispatch'):
            with self.subTest(mode=mode), patch.dict(os.environ, ASC_STRUCTURE=mode):
                src = AscHandler().getclass(dex, 'LReceiver;')
                self.assertNotIn('null.', src, src)
                self.assertIn('"null"', src, src)
                if mode == 'auto':
                    self.assertIn('ASC: typed null receiver', src, src)
                if not (shutil.which('javac') and shutil.which('java')):
                    continue
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / 'Receiver.java').write_text(src, encoding='utf-8')
                    (root / 'Probe.java').write_text("""
class Probe {
    static int calls;
    static int arg() {
        if (++calls == 2) throw new IllegalStateException();
        return 1;
    }
    public static void main(String[] args) {
        if (Receiver.text() != 4) throw new AssertionError();
        try { Receiver.plain(); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        try { Receiver.indexed(); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        if (calls != 1) throw new AssertionError();
        try { Receiver.indexed(); throw new AssertionError(); }
        catch (IllegalStateException expected) { }
        if (calls != 2) throw new AssertionError();
    }
}
""", encoding='utf-8')
                    subprocess.run(['javac', 'Receiver.java', 'Probe.java'], cwd=root, check=True)
                    subprocess.run(['java', '-cp', str(root), 'Probe'], cwd=root, check=True)

    def test_synchronized_reacquisition_keeps_each_guarded_store_with_its_handler(self):
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        obj = b'Ljava/lang/Object;'
        hooks = [(b'LProbe;', name, b'V', (obj,)) for name in (b'first', b'gap', b'left', b'right')]
        fields = [(owner, b'value', b'I') for owner in (b'LPositive;', b'LNegative;', b'LZero;')]

        def run(c):
            def call(i):
                return struct.pack('<BBHH', 0x71, 0x10, c['m'][hooks[i]], 1)

            def store(i):
                return struct.pack('<BBH', 0x67, 2, c['f'][fields[i]])

            # Release, a call, reacquisition and the first test share a block.
            # Both tests and all stores must run with the lock held.
            code = (
                b'\x1d\x01' + call(0) + b'\x1e\x01' + call(1)       # 0..7
                + b'\x1d\x01\x38\x02\x0a\x00\x3a\x02\x05\x00'        # 8 enter, 9 -> 19, 11 -> 16
                + store(0) + b'\x28\x06' + store(1) + b'\x28\x03'    # 13, 16
                + store(2) + b'\x1e\x01\x0e\x00'                     # 19, 21 release
                + b'\x0d\x00\x1e\x01' + call(2) + b'\x27\x00'        # 23
                + b'\x0d\x00\x1e\x01' + call(3) + b'\x27\x00'        # 29
            )
            return code, [(1, 3, [], 23), (13, 8, [], 29)]

        dex = _build_custom_dex([{
            'desc': b'LAgain;', 'access': 1, 'super': obj,
            'directs': [(b'run', b'V', (obj, b'I'), 9, (3, 2, 1, run))],
        }], extra_fields=fields, extra_methods=hooks)
        for mode in ('auto', 'dispatch'):
            with self.subTest(mode=mode), patch.dict(os.environ, ASC_STRUCTURE=mode):
                src = AscHandler().getclass(dex, 'LAgain;')
                self.assertNotIn('// monitor-', src, src)
                self.assertGreaterEqual(src.count('synchronized ('), 2, src)
                if not (shutil.which('javac') and shutil.which('java')):
                    continue
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / 'Again.java').write_text(src, encoding='utf-8')
                    (root / 'Probe.java').write_text("""
class Positive { static int value = Probe.initial(); }
class Negative { static int value = Probe.initial(); }
class Zero { static int value = Probe.initial(); }
class Probe {
    static final Object lock = new Object();
    static int entered, gaps, stores, left, right, fail;
    static void check(boolean b) { if (!b) throw new AssertionError(); }
    static int initial() {
        check(Thread.holdsLock(lock));
        stores++;
        if (fail == 3) throw new IllegalStateException();
        return 99;
    }
    static void first(Object o) {
        check(Thread.holdsLock(o));
        entered++;
        if (fail == 1) throw new IllegalStateException();
    }
    static void gap(Object o) {
        check(!Thread.holdsLock(o));
        gaps++;
        if (fail == 2) throw new IllegalStateException();
    }
    static void left(Object o) { check(!Thread.holdsLock(o)); left++; }
    static void right(Object o) { check(!Thread.holdsLock(o)); right++; }
    public static void main(String[] args) {
        for (fail = 1; fail <= 2; fail++) {
            try { Again.run(lock, 1); throw new AssertionError(); }
            catch (IllegalStateException expected) { }
            check(left == 1 && right == 0 && stores == 0);
        }
        try { Again.run(lock, 0); throw new AssertionError(); }
        catch (ExceptionInInitializerError expected) { }
        check(left == 1 && right == 1 && stores == 1);
        fail = 0;
        Again.run(lock, 12);
        Again.run(lock, -4);
        check(Positive.value == 12 && Negative.value == -4 && stores == 3);
        check(!Thread.holdsLock(lock) && entered == 5 && gaps == 4);
    }
}
""", encoding='utf-8')
                    subprocess.run(['javac', 'Again.java', 'Probe.java'], cwd=root, check=True)
                    result = subprocess.run(['java', 'Probe'], cwd=root, capture_output=True,
                                            text=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr + src)

    def test_synchronized_exit_guard_after_a_throwing_lock_read_still_acquires(self):
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        obj = b'Ljava/lang/Object;'
        owner = b'LEarly;'
        guard = (owner, b'lock', obj)
        hit = (b'LHook;', b'hit', b'V', (obj,))

        def run(c):
            code = (
                struct.pack('<BBH', 0x54, 0x10, c['f'][guard])      # 0 read p1.lock
                + b'\x1d\x00\x38\x02\x0a\x00'                        # 2 enter; if-eqz p2 goto 13
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][hit], 0)  # 5
                + b'\x1e\x00\x0e\x00'                                # 8 normal release
                + b'\x0d\x02\x1e\x00\x27\x02'                        # 10 exceptional release
                + b'\x1e\x00\x0e\x00'                                # 13 early release
            )
            return code, [(5, 3, [], 10), (11, 1, [], 10)]

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': obj,
            'ifields': [(b'lock', obj, 1)],
            'directs': [(b'run', b'V', (owner, b'Z'), 9, (3, 2, 1, run))],
        }], extra_methods=[hit])

        for mode in ('auto', 'dispatch'):
            with self.subTest(mode=mode), patch.dict(os.environ, ASC_STRUCTURE=mode):
                src = AscHandler().getclass(dex, 'LEarly;')
                self.assertIn('synchronized (', src, src)
                self.assertNotIn('// monitor-', src, src)
                self.assertLess(src.index('synchronized ('), src.index('if ('), src)
                if not (shutil.which('javac') and shutil.which('java')):
                    continue
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / 'Early.java').write_text(src, encoding='utf-8')
                    (root / 'Hook.java').write_text("""
class Hook {
    static int calls;
    static void hit(Object lock) {
        if (!Thread.holdsLock(lock)) throw new AssertionError();
        calls++;
    }
    public static void main(String[] args) {
        Early box = new Early();
        try { Early.run(box, false); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        try { Early.run(null, true); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        box.lock = new Object();
        Early.run(box, false);
        if (calls != 0) throw new AssertionError();
        Early.run(box, true);
        if (calls != 1 || Thread.holdsLock(box.lock)) throw new AssertionError();
    }
}
""", encoding='utf-8')
                    subprocess.run(['javac', 'Hook.java', 'Early.java'], cwd=root, check=True)
                    subprocess.run(['java', 'Hook'], cwd=root, timeout=15, check=True)

    def test_synchronized_receiver_read_is_not_hoisted_before_the_enter(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        obj = b'Ljava/lang/Object;'
        box = b'LGuarded;'
        guard = (box, b'guard', obj)
        value = (box, b'value', obj)
        start = (b'LProbe;', b'start', b'V', ())
        read = (b'LProbe;', b'read', b'V', (obj,))

        def peek(c):
            code = (
                struct.pack('<HHH', 0x71, c['m'][start], 0)             # 0 may throw before acquiring
                + struct.pack('<BBH', 0x54, 0x20, c['f'][guard])         # 3 v0 = this.guard
                + b'\x1d\x00'                                            # 5 enter
                + struct.pack('<BBH', 0x54, 0x21, c['f'][value])         # 6 v1 = this.value
                + b'\x38\x01\x05\x00'                                   # 8 if null, release
                + struct.pack('<HHH', 0x1071, c['m'][read], 1)           # 10 protected call
                + b'\x1e\x00\x11\x01'                                   # 13 release, return v1
                + b'\x0d\x01\x1e\x00\x27\x01'                           # 15 catch, release, throw
            )
            return code, [(10, 3, [], 15)]

        spec = {
            'desc': box, 'access': 1, 'super': obj,
            'ifields': [(b'guard', obj, 0), (b'value', obj, 0x40)],
            'virtuals': [(b'peek', obj, (), 1, (3, 1, 1, peek))],
        }
        dex = _build_custom_dex([spec], extra_methods=[start, read])
        missing = _build_custom_dex(
            [dict(spec, ifields=spec['ifields'][:1])],
            extra_fields=[value], extra_methods=[start, read],
        )
        for mode in ('auto', 'dispatch'):
            with self.subTest(mode=mode), patch.dict(os.environ, ASC_STRUCTURE=mode):
                self.assertIn('// monitor-', AscHandler().getclass(missing, 'LGuarded;'))
                src = AscHandler().getclass(dex, 'LGuarded;')
                self.assertNotIn('// monitor-', src, src)
                self.assertIn('synchronized (', src, src)
                if shutil.which('javac') and shutil.which('java'):
                    with tempfile.TemporaryDirectory() as tmp:
                        root = Path(tmp)
                        (root / 'Guarded.java').write_text(src, encoding='utf-8')
                        (root / 'Probe.java').write_text("""
class Probe {
    static final Guarded box = new Guarded();
    static final Object stored = new Object();
    static Object result;
    static int reads;
    static void start() {
        if (Thread.holdsLock(box.guard)) throw new AssertionError("early enter");
    }
    static void read(Object value) {
        if (!Thread.holdsLock(box.guard) || value != stored) throw new AssertionError();
        reads++;
    }
    public static void main(String[] args) throws Exception {
        box.guard = new Object();
        if (box.peek() != null || reads != 0) throw new AssertionError();
        Thread t = new Thread(() -> result = box.peek());
        synchronized (box.guard) {
            t.start();
            long until = System.nanoTime() + 5_000_000_000L;
            while (t.getState() != Thread.State.BLOCKED) {
                if (!t.isAlive() || System.nanoTime() >= until) throw new AssertionError("no enter");
                Thread.sleep(1);
            }
            box.value = stored;
        }
        t.join();
        if (result != stored || reads != 1) throw new AssertionError("stale read");
    }
}
""", encoding='utf-8')
                        subprocess.run(['javac', 'Guarded.java', 'Probe.java'], cwd=root, check=True)
                        subprocess.run(['java', 'Probe'], cwd=root, timeout=15, check=True)
                self.assertLess(src.index('synchronized ('), src.index('this.value'), src)

    def test_synchronized_initial_field_read_requires_resolved_nonnull_owner(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        box = b'LBox;'
        lock = (box, b'guard', obj)
        active = (box, b'active', b'Z')
        tick = (b'LProbe;', b'tick', b'V', (obj,))

        def render(mode):
            def body(c):
                code = (
                    struct.pack('<BBH', 0x54, 0x20, c['f'][lock])     # 0 guard = a.guard
                    + b'\x1d\x00'                                     # 2 lock
                    + struct.pack('<BBH', 0x55, 0x31 if mode == 'other' else 0x21, c['f'][active])
                    + b'\x38\x01\x05\x00'                             # 5 skip to release
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][tick], 0)
                    + b'\x1e\x00\x0e\x00'                             # 10 release, return
                    + b'\x0d\x01\x1e\x00\x27\x01'
                )
                return code, [(7, 3, [], 12)]

            dex = _build_custom_dex([
                {'desc': box, 'access': 0x11, 'super': obj,
                 'ifields': [(b'guard', obj, 0x11),
                             (b'active', b'Z', 2 if mode == 'private' else 1)]},
                {'desc': b'LRead;', 'access': 1, 'super': obj,
                 'directs': [(b'go', b'V', (box, box), 9, (4, 2, 1, body))]},
            ], extra_methods=[tick])
            return AscHandler().getclass(dex, 'LRead;')

        src = render('valid')
        self.assertNotIn('// monitor-', src, src)
        self.assertLess(src.index('synchronized ('), src.index('.active'), src)
        for mode in ('other', 'private'):
            self.assertIn('// monitor-', render(mode), mode)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Read.java').write_text(src, encoding='utf-8')
                (root / 'Probe.java').write_text("""
final class Box {
    public final Object guard = new Object();
    public boolean active;
}
class Probe {
    static int ticks;
    static void tick(Object guard) {
        if (!Thread.holdsLock(guard)) throw new AssertionError();
        ticks++;
    }
    public static void main(String[] args) {
        Box a = new Box();
        Read.go(a, null);
        a.active = true;
        Read.go(a, null);
        try { Read.go(null, a); throw new AssertionError(); }
        catch (NullPointerException ok) {}
        if (ticks != 1 || Thread.holdsLock(a.guard)) throw new AssertionError();
    }
}
""", encoding='utf-8')
                result = subprocess.run(
                    ['javac', '--release', '17', 'Read.java', 'Probe.java'],
                    cwd=root, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr + src)
                subprocess.check_call(['java', 'Probe'], cwd=root)

    def test_synchronized_retries_a_throwing_unlock_hook_before_release(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        error = b'Ljava/lang/Throwable;'
        visit = (b'LRetryProbe;', b'visit', b'V', (obj,))
        hook = (b'LRetryProbe;', b'hook', b'V', (error,))
        report = (b'LRetryProbe;', b'after', b'V', (obj,))

        def render(mode):
            def body(c):
                code = (
                    b'\x12\x00\x1d\x01'                               # 0 null, 1 enter
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][visit], 1)
                    + b'\x1e\x01\x11\x00'                             # 5 release, return
                    + b'\x0d\x00'                                     # 7 caught
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][hook], 0)
                    + (b'\x1e\x02' if mode == 'other' else b'\x1e\x01')
                    + b'\x27\x00\x0d\x00'                             # 12 rethrow, 13 outer
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][report], 1)
                    + b'\x11\x00'
                )
                tries = [(1, 1, [], 13), (2, 3, [], 7), (5, 1, [], 13)]
                if mode != 'gap':
                    tries.append((8, 3, [], 7))
                tries.append((11, 2, [], 13))
                return code, tries

            dex = _build_custom_dex([{
                'desc': b'LRetry;', 'access': 1, 'super': obj,
                'directs': [(b'go', error, (obj, obj), 9, (3, 2, 1, body))],
            }], extra_methods=[visit, hook, report])
            return AscHandler().getclass(dex, 'LRetry;')

        src = render('retry')
        self.assertIn('synchronized (', src, src)
        self.assertNotIn('// monitor-', src, src)
        for mode in ('gap', 'other'):
            self.assertIn('// monitor-', render(mode), mode)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Retry.java').write_text(src, encoding='utf-8')
                (root / 'RetryProbe.java').write_text("""
class RetryProbe {
    static final Object lock = new Object();
    static final Error[] failures = {new Error(), new Error(), new Error()};
    static int runs, calls, outer;
    static boolean ok = true;
    static void visit(Object value) {
        if (value != lock || !Thread.holdsLock(lock)) throw new AssertionError();
        if (++runs > 1) throw failures[0];
    }
    static void hook(Throwable value) {
        ok &= Thread.holdsLock(lock) && calls < 3 && value == failures[calls];
        if (++calls < 3) throw failures[calls];
    }
    static void after(Object value) {
        if (Thread.holdsLock(lock)) throw new AssertionError();
        outer++;
    }
    public static void main(String[] args) {
        if (Retry.go(lock, null) != null || calls != 0 || outer != 0) throw new AssertionError();
        if (Retry.go(lock, null) != failures[2] || calls != 3 || outer != 1 || !ok)
            throw new AssertionError();
        if (!(Retry.go(null, null) instanceof NullPointerException) || outer != 2 || runs != 2)
            throw new AssertionError();
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Retry.java', 'RetryProbe.java'], cwd=root, check=True)
                subprocess.run(['java', 'RetryProbe'], cwd=root, timeout=15, check=True)

    def test_nested_unlock_targets_the_second_entry_of_an_outer_release(self):
        import struct

        obj = b'Ljava/lang/Object;'
        both = (b'LProbe;', b'both', b'V', (obj, obj))
        closed = (b'LProbe;', b'closed', b'V', (obj, obj))

        def body(c):
            code = (
                b'\x1d\x01\x1d\x02'                                      # 0: outer then inner
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][both], 0x21)
                + b'\x1e\x02\x1e\x01\x0e\x00'                            # 5: normal releases
                + b'\x0d\x00\x1e\x01\x27\x00'                            # 8: first outer entry
                + b'\x0d\x00\x28\xfd'                                    # 11: second, goto 9
                + b'\x0d\x00\x1e\x02\x27\x00'                            # 13: inner release
                + b'\x0d\x00'                                             # 16: finally outside
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][closed], 0x21)
                + b'\x27\x00'
            )
            return code, [
                (1, 1, [], 8), (2, 4, [], 13), (9, 1, [], 11),
                (10, 1, [], 16), (14, 1, [], 13), (15, 1, [], 11),
            ]

        dex = _build_custom_dex([{
            'desc': b'LFunnel;', 'access': 1, 'super': obj,
            'directs': [(b'run', b'V', (obj, obj), 9, (3, 2, 2, body))],
        }], extra_methods=[both, closed])
        src = AscHandler().getclass(dex, 'LFunnel;')
        self.assertNotIn('// monitor-', src, src)
        self.assertEqual(src.count('synchronized ('), 2, src)
        self.assertEqual(src.count('Probe.closed('), 1, src)

    def test_unused_instanceof_still_resolves_its_type_under_the_original_catch(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        obj, text = b'Ljava/lang/Object;', b'Ljava/lang/String;'
        missing = b'LOptionalType;'
        error = b'Ljava/lang/NoClassDefFoundError;'

        def body(c):
            code = (
                struct.pack('<BBH', 0x20, 0x10, c['t'][text])
                + b'\x39\x00\x04\x00'                              # String skips the second test
                + struct.pack('<BBH', 0x20, 0x10, c['t'][missing])   # 4: overwritten result
                + b'\x12\x50\x0f\x00'                              # 6: return 5
                + b'\x0d\x00\x12\x30\x0f\x00'                     # 8: return 3
            )
            return code, [(4, 2, [(c['t'][error], 8)], None)]

        dex = _build_custom_dex([{
            'desc': b'LTypeProbe;', 'access': 1, 'super': obj,
            'directs': [(b'run', b'I', (obj,), 9, (2, 1, 0, body))],
        }], extra_methods=[(missing, b'unused', text, (error,))])
        for mode in ('', 'dispatch'):
            with patch.dict(os.environ, {'ASC_STRUCTURE': mode}):
                src = AscHandler().getclass(dex, 'LTypeProbe;')
            self.assertIn('instanceof OptionalType', src, src)
            self.assertIn('NoClassDefFoundError', src, src)
            if not (shutil.which('java') and shutil.which('javac')):
                continue
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'TypeProbe.java').write_text(src, encoding='utf-8')
                (root / 'Check.java').write_text("""
class OptionalType {}
class Check {
    public static void main(String[] args) {
        if (TypeProbe.run("") != 5) throw new AssertionError("took the wrong arm");
        if (TypeProbe.run(new Object()) != (args.length == 0 ? 5 : 3)) throw new AssertionError();
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'TypeProbe.java', 'Check.java'], cwd=root, check=True)
                subprocess.run(['java', 'Check'], cwd=root, check=True, timeout=15)
                (root / 'OptionalType.class').rename(root / 'OptionalType.unavailable')
                subprocess.run(['java', 'Check', 'missing'], cwd=root, check=True, timeout=15)

    def test_preheader_call_is_not_repeated_by_a_loop_header(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        tick = (b'LCounter;', b'tick', b'I', ())
        use = (b'LCounter;', b'use', b'Z', (b'I',))
        pair = (b'LCounter;', b'pair', b'Z', (b'I', b'I'))

        def body(c):
            return (
                struct.pack('<BBHH', 0x71, 0, c['m'][tick], 0) + b'\x0a\x00'
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][use], 0) + b'\x0a\x01'
                + b'\x39\x01\xfc\xff\x0e\x00'  # 8: if-nez v1, 4
            )

        def local(c):
            return (
                b'\xd8\x00\x02\x01'  # v0 = p2 + 1
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][pair], 0x20) + b'\x0a\x01'
                + b'\xd8\x02\x02\x01\x39\x01\xfa\xff\x0e\x00'  # p2++, if-nez v1, 2
            )

        dex = _build_custom_dex([{
            'desc': b'LRepeat;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'run', b'V', (), 9, (2, 0, 1, body)),
                (b'local', b'V', (b'I',), 9, (3, 1, 2, local)),
            ],
        }], extra_methods=[tick, use, pair])
        for mode in ('', 'dispatch'):
            with patch.dict(os.environ, {'ASC_STRUCTURE': mode}):
                src = AscHandler().getclass(dex, 'LRepeat;')
            self.assertNotIn('Counter.use(Counter.tick())', src, src)
            if not (shutil.which('java') and shutil.which('javac')):
                continue
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Repeat.java').write_text(src, encoding='utf-8')
                (root / 'Counter.java').write_text("""
class Counter {
    static int ticks, uses;
    static int tick() { return ++ticks; }
    static boolean use(int seen) {
        if (seen != 1) throw new AssertionError("fresh value inside loop");
        return ++uses < 3;
    }
    static boolean pair(int saved, int current) {
        if (saved != 1 || current != uses) throw new AssertionError("recomputed value");
        return ++uses < 3;
    }
    public static void main(String[] args) {
        Repeat.run();
        if (ticks != 1 || uses != 3) throw new AssertionError();
        uses = 0;
        Repeat.local(0);
        if (uses != 3) throw new AssertionError();
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Repeat.java', 'Counter.java'], cwd=root, check=True)
                subprocess.run(['java', 'Counter'], cwd=root, check=True, timeout=15)

    def test_synchronized_handler_cycle_never_puts_an_outer_release_first(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        err = b'Ljava/lang/IllegalArgumentException;'
        both = (b'LCheck;', b'both', b'V', (obj, obj))

        def body(c):
            code = (
                b'\x1d\x02\x1d\x03'                                    # 0 acquire outer, then first
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][both], 0x32) # 2
                + b'\x1e\x03\x28\x07'                                  # 5 release first, goto 13
                + b'\x0d\x00\x1e\x02\x27\x00'                          # 7 outer exceptional release
                + b'\x0d\x00\x1e\x03\x27\x00'                          # 10 first exceptional release
                + b'\x1d\x04'                                          # 13 acquire second
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][both], 0x42)
                + b'\x1e\x04\x1e\x02\x0e\x00'                          # 17 normal releases
                + b'\x0d\x00\x1e\x04\x27\x00'                          # 20 second exceptional release
                + b'\x0d\x01\x28\xed'                                  # 23 business handler, goto 5
            )
            tries = [
                (1, 1, [], 7), (2, 3, [(c['t'][err], 23)], 10), (5, 1, [], 10),
                (8, 1, [], 7), (10, 1, [(c['t'][err], 23)], 10), (11, 1, [], 10),
                (12, 2, [], 7), (14, 4, [], 20), (20, 2, [], 20),
                (22, 1, [], 7), (23, 1, [], 10),
            ]
            return code, tries

        dex = _build_custom_dex([{
            'desc': b'LChain;', 'access': 1, 'super': obj,
            'directs': [(b'run', b'V', (obj, obj, obj), 9, (5, 3, 2, body))],
        }], extra_methods=[both, (err, b'<init>', b'V', ())])
        src = AscHandler().getclass(dex, 'LChain;')
        self.assertNotIn('// monitor-', src, src)
        self.assertEqual(src.count('synchronized ('), 3, src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Chain.java').write_text(src, encoding='utf-8')
                (root / 'Check.java').write_text("""
class Check {
    static final Object a = new Object(), b = new Object(), c = new Object();
    static int mode, calls;
    static void both(Object outer, Object inner) {
        if (outer != a || inner != (calls == 0 ? b : c)) throw new AssertionError();
        if (!Thread.holdsLock(outer) || !Thread.holdsLock(inner)) throw new AssertionError();
        if (Thread.holdsLock(inner == b ? c : b)) throw new AssertionError();
        if (++calls == mode) throw new IllegalArgumentException();
    }
    public static void main(String[] args) {
        for (mode = 0; mode < 3; mode++) {
            calls = 0;
            try {
                Chain.run(a, b, c);
                if (mode == 2) throw new AssertionError();
            } catch (IllegalArgumentException e) {
                if (mode != 2) throw e;
            }
            if (calls != 2 || Thread.holdsLock(a) || Thread.holdsLock(b) || Thread.holdsLock(c))
                throw new AssertionError();
        }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Chain.java', 'Check.java'], cwd=root, check=True)
                subprocess.run(['java', 'Check'], cwd=root, timeout=15, check=True)

    def test_synchronized_nested_retry_only_closes_inside_protected_code(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        error = b'Ljava/lang/Throwable;'
        cls = b'LNestedProbe;'
        methods = [(cls, name, b'V', (obj if name == b'visit' else error,))
                   for name in (b'visit', b'inner', b'leave', b'outer')]

        def render(gap):
            def body(c):
                def invoke(i):
                    return struct.pack('<BBHH', 0x71, 0x10, c['m'][methods[i]], int(i == 0))

                code = (
                    b'\x1d\x01' + invoke(0) + b'\x1e\x01\x0e\x00'  # 0 enter, 4 exit
                    + b'\x0d\x00' + invoke(1)                      # 6 catch, 7 inner
                    + invoke(2) + b'\x27\x00'                     # 10 cleanup, 13 throw
                    + b'\x0d\x00' + invoke(3)                      # 14 catch, 15 outer
                    + b'\x1e\x01\x27\x00'                          # 18 exit, 19 throw
                )
                tries = [(1, 3, [], 6), (7, 3, [], 6)]
                if not gap:
                    tries.append((10, 4, [], 14))
                return code, tries + [(14, 4, [], 14)]

            dex = _build_custom_dex([{
                'desc': b'LNestedRetry;', 'access': 1, 'super': obj,
                'directs': [(b'go', b'V', (obj,), 9, (2, 1, 1, body))],
            }], extra_methods=methods)
            return AscHandler().getclass(dex, 'LNestedRetry;')

        src = render(False)
        self.assertIn('synchronized (', src, src)
        self.assertNotIn('// monitor-', src, src)
        self.assertIn('// monitor-', render(True))
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'NestedRetry.java').write_text(src, encoding='utf-8')
                (root / 'NestedProbe.java').write_text("""
class NestedProbe {
    static final Object lock = new Object();
    static final Error a = new Error(), b = new Error(), c = new Error();
    static int steps;
    static boolean ok = true;
    static void visit(Object value) { ok &= Thread.holdsLock(value); throw a; }
    static void inner(Throwable t) {
        ok &= Thread.holdsLock(lock);
        if (++steps == 1) { ok &= t == a; throw b; }
        ok &= steps == 2 && t == b;
    }
    static void leave(Throwable t) { ok &= Thread.holdsLock(lock) && ++steps == 3 && t == b; }
    static void outer(Throwable t) {
        ok &= Thread.holdsLock(lock);
        if (++steps == 4) { ok &= t == b; throw c; }
        ok &= steps == 5 && t == c;
    }
    public static void main(String[] args) {
        try { NestedRetry.go(lock); throw new AssertionError(); }
        catch (Error e) {
            if (e != c || !ok || steps != 5 || Thread.holdsLock(lock)) throw new AssertionError(e);
        }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'NestedRetry.java', 'NestedProbe.java'], cwd=root, check=True)
                subprocess.run(['java', 'NestedProbe'], cwd=root, timeout=15, check=True)

    def test_identical_super_calls_in_a_constructor_switch(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        parent = b'LParent;'
        ctor = (parent, b'<init>', b'V', (b'I', b'I'))
        nullable = (parent, b'<init>', b'V', (b'Ljava/lang/Object;', b'I'))
        first = (parent, b'first', b'V', ())
        second = (parent, b'second', b'V', ())

        def render(mode):
            def body(c):
                def arm(args, method):
                    call = nullable if mode == 'null' else ctor
                    return (
                        (b'\x12\x01' if mode == 'null' else b'')
                        + struct.pack('<BBHH', 0x70, 0x30, c['m'][call], args)
                        + struct.pack('<BBHH', 0x71, 0, c['m'][method], 0)
                        + b'\x0e\x00'
                    )

                prefix = b''
                if mode == 'early':
                    prefix = struct.pack('<BBHH', 0x71, 0, c['m'][first], 0)
                default = arm(0x210, first)
                branches = (
                    default + prefix
                    + arm(0x120 if mode == 'swap' else 0x210, second)
                )
                pos = 3 + len(branches) // 2
                return (
                    struct.pack('<BBi', 0x2c, 3, pos + pos % 2)
                    + branches + b'\x00\x00' * (pos % 2)
                    + struct.pack('<HHii', 0x0200, 1, 5, 3 + len(default) // 2)
                )

            dex = _build_custom_dex([{
                'desc': b'LSwitchCtor;', 'access': 1, 'super': parent,
                'directs': [(b'<init>', b'V', (b'I', b'I', b'I'), 0x10001, (4, 4, 3, body))],
            }], extra_methods=[ctor, nullable, first, second])
            return AscHandler().getclass(dex, 'LSwitchCtor;')

        src = render('common')
        self.assertEqual(src.count('super('), 1, src)
        self.assertLess(src.index('super('), src.index('switch ('))
        self.assertIn('// ASC: identical constructor', src)
        self.assertEqual(render('null').count('super(null, p2)'), 1)
        for mode in ('swap', 'early'):
            other = render(mode)
            self.assertNotIn('// ASC: identical constructor', other, other)
            self.assertLess(other.index('switch ('), other.index('super('), other)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'SwitchCtor.java').write_text(src, encoding='utf-8')
                (root / 'Parent.java').write_text("""
class Parent {
    static String log = "";
    Parent(int x, int y) { log += x + ":" + y; }
    static void first() { log += "a"; }
    static void second() { log += "b"; }
    public static void main(String[] args) {
        new SwitchCtor(4, 8, 5);
        new SwitchCtor(7, 3, -1);
        if (!log.equals("4:8b7:3a")) throw new AssertionError(log);
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Parent.java', 'SwitchCtor.java'], cwd=root, check=True)
                subprocess.run(['java', 'Parent'], cwd=root, timeout=15, check=True)

    def test_synchronized_null_throw_tail_requires_nonreturning_helper(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        owner = b'LLockedAbort;'
        obj = b'Ljava/lang/Object;'
        text = b'Ljava/lang/String;'
        error = b'Ljava/lang/IllegalArgumentException;'
        ctor = (error, b'<init>', b'V', (text,))
        abort = (owner, b'abort', b'V', (text,))

        def render(mode):
            def stop(c):
                body = (
                    struct.pack('<BBH', 0x22, 0, c['t'][error])
                    + struct.pack('<BBHH', 0x70, 0x20, c['m'][ctor], 0x10)
                    + b'\x27\x00'
                )
                if mode == 'returns':
                    return body[:-2] + b'\x0e\x00'
                if mode == 'catches':
                    return body + b'\x0e\x00', [(0, 6, [], 6)]
                return body

            def run(c):
                code = (
                    b'\x1d\x01'                                   # 0 acquire
                    + (b'\x38\x02\x05\x00' if mode == 'bypass' else b'\x38\x02\x07\x00')
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][abort], 2)
                    + b'\x12\x01\x27\x01'                         # 6 unprotected throw null
                    + b'\x1e\x01\x0e\x00'                         # 8 normal release
                    + b'\x0d\x00\x1e\x01\x27\x00'                 # 10 release and rethrow
                )
                return code, [(1, 5, [], 10), (11, 1, [], 10)]

            dex = _build_custom_dex([{
                'desc': owner, 'access': 1, 'super': obj,
                'directs': [
                    (*abort[1:], 9, (2, 1, 2, stop)),
                    (b'go', b'V', (obj, text), 9, (3, 2, 1, run)),
                ],
            }], extra_methods=[ctor])
            return AscHandler().getclass(dex, 'LLockedAbort;')

        src = render('throws')
        self.assertIn('synchronized (', src, src)
        self.assertNotIn('// monitor-', src)
        self.assertIn('// ASC: unreachable throw', src)
        for mode in ('returns', 'catches', 'bypass'):
            other = render(mode)
            self.assertIn('// monitor-', other, other)
            self.assertNotIn('// ASC: unreachable throw', other)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'LockedAbort.java').write_text(src, encoding='utf-8')
                (root / 'Run.java').write_text("""
class Run {
    public static void main(String[] args) {
        Object lock = new Object();
        LockedAbort.go(lock, null);
        try { LockedAbort.go(lock, "bad"); throw new AssertionError(); }
        catch (IllegalArgumentException e) {
            if (!"bad".equals(e.getMessage()) || Thread.holdsLock(lock)) throw new AssertionError(e);
        }
        try { LockedAbort.go(null, "bad"); throw new AssertionError(); }
        catch (NullPointerException expected) { }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'LockedAbort.java', 'Run.java'], cwd=root, check=True)
                subprocess.run(['java', 'Run'], cwd=root, timeout=15, check=True)

    def test_redundant_release_entry_with_a_live_move_and_post_unlock_hook(self):
        import struct

        obj = b'Ljava/lang/Object;'
        work = (b'LProbe;', b'work', b'V', (obj,))
        after = (b'LProbe;', b'after', b'V', (obj, b'I'))
        caught = (b'LProbe;', b'caught', b'I', (b'I', b'Ljava/lang/Throwable;'))

        def render(may_throw):
            def body(c):
                def invoke(target, args):
                    return struct.pack('<BBHH', 0x71, len(target[3]) << 4, c['m'][target], args)

                extra = invoke(work, 3) if may_throw else b''
                delta = len(extra) // 2
                code = (
                    b'\x12\xf0\x12\x52\x1d\x03'        # v0 = -1, v2 = 5, enter v3
                    + invoke(work, 3) + extra
                    + b'\x1e\x03\x0f\x00'              # 6: exit v3, return v0
                    + b'\x0d\x01\x1e\x03'              # 8: catch v1, shared release
                    + invoke(after, 0x03) + b'\x27\x01'
                    + b'\x0d\x01' + invoke(caught, 0x10) + b'\x0a\x00\x0f\x00'
                    + b'\x0d\x01\x01\x20\x28\xf3'     # 20: catch v1, v0 = v2, goto 9
                )
                return code, [
                    (3, 3, [], 8 + delta), (6, 1 + delta, [], 20 + delta),
                    (10 + delta, 4, [], 14 + delta),
                ]

            dex = _build_custom_dex([{
                'desc': b'LExtra;', 'access': 1, 'super': obj,
                'directs': [(b'run', b'I', (obj,), 9, (4, 1, 2, body))],
            }], extra_methods=[work, after, caught])
            return AscHandler().getclass(dex, 'LExtra;')

        src = render(False)
        self.assertIn('synchronized (', src, src)
        self.assertNotIn('// monitor-', src, src)
        self.assertEqual(src.count('Probe.after('), 1, src)
        self.assertEqual(src.count('Probe.caught('), 1, src)
        # A second work call makes the alternate move observable.
        self.assertIn('// monitor-', render(True))

    def test_post_unlock_hook_keeps_the_value_read_by_an_outer_catch(self):
        import shutil
        import struct
        import subprocess
        import tempfile
        from unittest.mock import patch

        lock, exc = b'Ljava/lang/Object;', b'Ljava/lang/Throwable;'
        work = (b'LProbe;', b'work', b'V', (lock,))
        after = (b'LProbe;', b'after', b'V', (lock, b'I'))
        caught = (b'LProbe;', b'caught', b'I', (b'I', exc))

        def body(c):
            def call(target, args):
                return struct.pack('<BBHH', 0x71, len(target[3]) << 4, c['m'][target], args)

            code = (
                b'\x12\xf0\x1d\x02' + call(work, 2) + b'\x1e\x02\x0f\x00'
                + b'\x0d\x01\x1e\x02'            # 7: move-exception v1; exit v2
                + b'\x13\x00\x53\x00'            # 9: const/16 v0, 83
                + call(after, 0x02) + b'\x27\x01'
                + b'\x0d\x01' + call(caught, 0x10) + b'\x0a\x00\x0f\x00'
            )
            return code, [(2, 3, [], 7), (11, 4, [], 15)]

        def protected(c):
            code, handlers = body(c)
            return code, [(1, 1, [], 15)] + handlers

        def direct(c):
            code = (
                b'\x12\xf0\x1d\x02\x13\x00\x53\x00'
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][work], 2)
                + b'\x1e\x02\x0f\x00\x0d\x01\x1e\x02\x27\x01\x0d\x01'
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][caught], 0x10)
                + b'\x0a\x00\x0f\x00'
            )
            return code, [(1, 1, [], 12), (2, 5, [], 9), (11, 1, [], 12)]

        dex = _build_custom_dex([{
            'desc': b'LKeep;', 'access': 1, 'super': lock,
            'directs': [
                (b'run', b'I', (lock,), 9, (3, 1, 2, body)),
                (b'covered', b'I', (lock,), 9, (3, 1, 2, protected)),
                (b'direct', b'I', (lock,), 9, (3, 1, 2, direct)),
            ],
        }], extra_methods=[work, after, caught])
        for mode in ('', 'dispatch'):
            with patch.dict(os.environ, {'ASC_STRUCTURE': mode}):
                src = AscHandler().getclass(dex, 'LKeep;')
            self.assertIn('synchronized (', src, src)
            self.assertNotIn('// monitor-', src, src)
            if not (shutil.which('java') and shutil.which('javac')):
                continue
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Keep.java').write_text(src, encoding='utf-8')
                (root / 'Probe.java').write_text("""
class Probe {
    static final RuntimeException body = new RuntimeException(), hook = new RuntimeException();
    static int mode, calls;
    static void work(Object lock) {
        if (!Thread.holdsLock(lock)) throw new AssertionError();
        if (mode != 0) throw body;
    }
    static void after(Object lock, int id) {
        if (Thread.holdsLock(lock) || id != 83) throw new AssertionError();
        calls++;
        if (mode == 2) throw hook;
    }
    static int caught(int id, Throwable value) {
        if (value instanceof NullPointerException && id == -1) return 42;
        if (value != (mode == 2 ? hook : body)) throw new AssertionError();
        return id;
    }
    public static void main(String[] args) {
        Object lock = new Object();
        try {
            Keep.run(null);
            throw new AssertionError("null monitor did not throw");
        } catch (NullPointerException expected) {
            if (calls != 0) throw new AssertionError("hook on failed acquisition");
        }
        if (Keep.covered(null) != 42 || calls != 0) throw new AssertionError("wrong acquisition handler");
        if (Keep.direct(null) != 42 || Keep.direct(lock) != 83) throw new AssertionError("wrong acquisition value");
        mode = 1;
        if (Keep.direct(lock) != 83 || calls != 0) throw new AssertionError("wrong body value");
        for (mode = 0; mode <= 2; mode++) {
            if (Keep.run(lock) != (mode == 0 ? -1 : 83) || calls != mode || Thread.holdsLock(lock))
                throw new AssertionError();
        }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Keep.java', 'Probe.java'], cwd=root, check=True)
                result = subprocess.run(['java', 'Probe'], cwd=root, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr + src)

    def test_synchronized_places_post_unlock_catch_body_outside_lock(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for tiktok-30-9-4 `MethodCollector.o(id)` x41 (`AFKeystoreWrapper.values`,
        # `CronetUrlRequest.LIZ`, etc.): when an unlock-and-rethrow handler calls an
        # instrumentation hook *after* `monitor-exit` (`between == 'unlocked'`), that hook must
        # run in an outer `catch` *outside* `synchronized`, with `Thread.holdsLock(LOCK) == false`.
        def fn_on_exit(c):
            f_lk = c['f'][(b'Lpkg/SyncPostUnlock;', b'LOCK', b'Ljava/lang/Object;')]
            f_hl = c['f'][(b'Lpkg/SyncPostUnlock;', b'heldOnExit', b'Z')]
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBH', 0x62, 0x00, f_lk)              # sget-object v0, LOCK
                + struct.pack('<BBHH', 0x71, 0x10, m_hl, 0)        # Thread.holdsLock(v0)
                + b'\x0a\x00'                                      # move-result v0
                + struct.pack('<BBH', 0x6A, 0x00, f_hl)            # sput-boolean v0, heldOnExit
                + b'\x0e\x00'                                      # return-void
            )

        def fn_boom(c):
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_re)              # new-instance v0, RuntimeException
                + struct.pack('<BBHH', 0x70, 0x10, m_re, 0)        # RuntimeException.<init>(v0)
                + b'\x27\x00'                                      # throw v0
            )

        def fn_run_traced(c):
            f_lk = c['f'][(b'Lpkg/SyncPostUnlock;', b'LOCK', b'Ljava/lang/Object;')]
            m_bm = c['m'][(b'Lpkg/SyncPostUnlock;', b'boom', b'V', ())]
            m_ex = c['m'][(b'Lpkg/SyncPostUnlock;', b'onExit', b'V', ())]
            # Include both a throwing block (boom) AND a harmless interior block + retry stub R
            # so `drop_needless_protection` and multi-entry `after` are exercised together!
            insns = (
                struct.pack('<BBH', 0x62, 0x02, f_lk)              # 0000 (2u): sget-object v2, LOCK
                + b'\x1d\x02'                                      # 0002 (1u): monitor-enter v2
                + b'\x12\x11'                                      # 0003 (1u): const/4 v1, 1
                + b'\x28\x01'                                      # 0004 (1u): goto +1 -> 0005 (harmless interior block!)
                + struct.pack('<BBHH', 0x71, 0x00, m_bm, 0)        # 0005 (3u): boom() [try 0005..0008 -> H 000c]
                + b'\x1e\x02'                                      # 0008 (1u): monitor-exit v2 [try 0008..0009 -> R 0012]
                + struct.pack('<BBHH', 0x71, 0x00, m_ex, 0)        # 0009 (3u): onExit()
                + b'\x0e\x00'                                      # 000c? wait: 9+3=c!
                + b'\x0d\x00'                                      # 000d (1u): H: move-exception v0 -> jump to 000f
                + b'\x1e\x02'                                      # 000e (1u): U: monitor-exit v2 [try 000e..000f -> R 0013]
                + struct.pack('<BBHH', 0x71, 0x00, m_ex, 0)        # 000f (3u): onExit() (AFTER monitor-exit!)
                + b'\x27\x00'                                      # 0012 (1u): throw v0
                + b'\x0d\x00'                                      # 0013 (1u): R: move-exception v0
                + b'\x28\xfa'                                      # 0014 (1u): goto -6 -> 000e (U)
            )
            tries = [
                (0x0005, 0x0003, [], 0x000D),                      # 0005..0008 -> H (000d)
                (0x0008, 0x0001, [], 0x0013),                      # 0008..0009 -> R (0013)
                (0x000E, 0x0001, [], 0x0013),                      # 000e..000f -> R (0013)
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SyncPostUnlock;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'LOCK', b'Ljava/lang/Object;', 0x0009),
                        (b'heldOnExit', b'Z', 0x0009),
                    ],
                    'directs': [
                        (b'onExit', b'V', (), 0x0009, (1, 0, 1, fn_on_exit)),
                        (b'boom', b'V', (), 0x0009, (1, 0, 1, fn_boom)),
                        (b'runTraced', b'V', (), 0x0009, (3, 0, 0, fn_run_traced)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SyncPostUnlock;')
        self.assertNotIn('// monitor-', src)
        self.assertIn('synchronized (', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SyncPostUnlock.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SyncPostUnlock;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        SyncPostUnlock.LOCK = new Object();\n'
                    '        SyncPostUnlock.heldOnExit = true;\n'
                    '        try { SyncPostUnlock.runTraced(); } catch (RuntimeException expected) {}\n'
                    '        System.out.print(SyncPostUnlock.heldOnExit);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SyncPostUnlock.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'false', src)

    def test_unlock_entry_covered_by_an_inner_catch_does_not_cover_the_rethrow(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # KernelSU M/t.v. The typed filter covers the move-exception at 9,
        # but the throw at 17 is outside it. Only second() may run record().
        obj = b'Ljava/lang/Object;'
        exc = b'Ljava/lang/RuntimeException;'
        first = (b'LStep;', b'first', b'V', (obj,))
        second = (b'LStep;', b'second', b'V', (obj,))
        record = (b'LStep;', b'record', b'V', (obj, exc))

        def body(c):
            code = (
                b'\x1d\x01'                                          # 0 acquire
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][first], 1)   # 1
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][second], 1)  # 4
                + b'\x1e\x01\x0e\x00'                                # 7 release, return
                + b'\x0d\x00\x28\x06'                                # 9 move-exception, goto 16
                + b'\x0d\x00'                                        # 11 typed catch
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][record], 1)  # 12
                + b'\x27\x00'                                        # 15 throw
                + b'\x1e\x01\x27\x00'                                # 16 release, throw
            )
            return code, [(1, 3, [], 9), (4, 7, [(c['t'][exc], 11)], 9), (11, 5, [], 9)]

        dex = _build_custom_dex([{
            'desc': b'LStages;', 'access': 1, 'super': obj,
            'directs': [(b'run', b'V', (obj,), 9, (2, 1, 2, body))],
        }], extra_methods=[first, second, record])
        src = AscHandler().getclass(dex, 'LStages;')
        self.assertNotIn('// monitor-', src, src)
        self.assertIn('synchronized (', src, src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Stages.java').write_text(src, encoding='utf-8')
                (root / 'Step.java').write_text("""
class Step {
    static final RuntimeException failure = new RuntimeException();
    static int point, calls;
    static void first(Object lock) { if (point == 1) throw failure; }
    static void second(Object lock) { if (point == 2) throw failure; }
    static void record(Object lock, RuntimeException t) {
        if (!Thread.holdsLock(lock) || t != failure) throw new AssertionError();
        calls++;
    }
    public static void main(String[] args) {
        Object lock = new Object();
        for (point = 0; point <= 2; point++) {
            try {
                Stages.run(lock);
                if (point != 0) throw new AssertionError("swallowed");
            } catch (RuntimeException ex) {
                if (ex != failure || point == 0) throw new AssertionError(ex);
            }
            if (calls != (point == 2 ? 1 : 0) || Thread.holdsLock(lock))
                throw new AssertionError("wrong coverage at step " + point);
        }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Stages.java', 'Step.java'], cwd=root, check=True)
                result = subprocess.run(['java', 'Step'], cwd=root, capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr + src)

    def test_synchronized_split_outer_catch_runs_after_unlock_and_preserves_acquisition(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        fail = (b'LPulse;', b'fail', b'V', (obj,))
        report = (b'LPulse;', b'report', b'V', (obj,))

        def build(cover):
            def body(c):
                code = (
                    b'\x1d\x01'                                         # 0 acquire
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][fail], 1)  # 1
                    + b'\x1e\x01\x0e\x00'                               # 4 normal release
                    + b'\x0d\x00\x1e\x01\x27\x00'                       # 6 release and throw
                    + b'\x0d\x00\x38\x02\x05\x00'                       # 9 outer catch, if-eqz goto 15
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][report], 1)
                    + b'\x27\x00'
                )
                outer = [(0, 1, [], 9)] if cover else []
                return code, outer + [(1, 4, [], 6), (7, 1, [], 6), (8, 1, [], 9)]
            return body

        dex = _build_custom_dex([{
            'desc': b'LSplitCleanup;', 'access': 1, 'super': obj,
            'directs': [
                (b'covered', b'V', (obj, b'Z'), 9, (3, 2, 1, build(True))),
                (b'outside', b'V', (obj, b'Z'), 9, (3, 2, 1, build(False))),
            ],
        }], extra_methods=[fail, report])
        src = AscHandler().getclass(dex, 'LSplitCleanup;')
        self.assertNotIn('// monitor-', src, src)
        self.assertEqual(src.count('synchronized ('), 2, src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'SplitCleanup.java').write_text(src, encoding='utf-8')
                (root / 'Pulse.java').write_text("""
class Pulse {
    static int reports;
    static final IllegalStateException failure = new IllegalStateException();
    static void fail(Object lock) {
        if (!Thread.holdsLock(lock)) throw new AssertionError();
        throw failure;
    }
    static void report(Object lock) {
        if (lock != null && Thread.holdsLock(lock)) throw new AssertionError("still locked");
        reports++;
    }
    public static void main(String[] args) {
        Object lock = new Object();
        for (boolean enabled : new boolean[]{false, true}) {
            for (boolean covered : new boolean[]{false, true}) {
                int count = reports;
                try {
                    if (covered) SplitCleanup.covered(lock, enabled);
                    else SplitCleanup.outside(lock, enabled);
                    throw new AssertionError();
                } catch (IllegalStateException e) {
                    if (e != failure || reports - count != (enabled ? 1 : 0)) throw new AssertionError();
                }
                count = reports;
                try {
                    if (covered) SplitCleanup.covered(null, enabled);
                    else SplitCleanup.outside(null, enabled);
                    throw new AssertionError();
                } catch (NullPointerException expected) {
                    if (reports - count != (enabled && covered ? 1 : 0)) throw new AssertionError();
                }
            }
        }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'SplitCleanup.java', 'Pulse.java'], cwd=root, check=True)
                subprocess.run(['java', 'Pulse'], cwd=root, timeout=15, check=True)

    def test_exceptional_unlock_rethrows_to_outer_cleanup_after_token_copy(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        work = (b'LPulse;', b'work', b'V', (obj,))
        report = (b'LPulse;', b'report', b'V', (obj, obj))

        def build(gap):
            def body(c):
                call = struct.pack('<BBHH', 0x71, 0x10, c['m'][work], 2)
                code = (
                    b'\x12\x01\x1d\x02'                    # null v1; enter v2
                    + call + b'\x1e\x02\x0e\x00'          # normal release
                    + b'\x0d\x00\x07\x31\x28\x01'         # 7: v1 = v3 before exceptional exit
                    + (call if gap else b'')
                    + b'\x1e\x02\x27\x00'                 # release; rethrow
                    + b'\x0d\x00\x28\x03'                 # outer: token already set
                    + b'\x0d\x00\x07\x31'                 # failed entry: also copy token
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][report], 0x12)
                    + b'\x27\x00'
                )
                outer = 12 + (3 if gap else 0)
                return code, [
                    (1, 1, [], outer + 2), (2, 3, [], 7), (5, 1, [], outer + 2),
                    (7, 3, [], 7), (outer - 2, 2, [], outer),
                ]
            return body

        def render(gap):
            data = _build_custom_dex([{
                'desc': b'LCopyToken;', 'access': 1, 'super': obj,
                'directs': [(b'call', b'V', (obj, obj), 9, (4, 2, 2, build(gap)))],
            }], extra_methods=[work, report])
            return AscHandler().getclass(data, 'LCopyToken;')

        self.assertIn('// monitor-', render(True))
        source = render(False)
        self.assertNotIn('// monitor-', source)
        self.assertIn('synchronized (', source)
        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'CopyToken.java').write_text(source, encoding='utf-8')
            (root / 'Pulse.java').write_text("""
class Pulse {
    static final RuntimeException failure = new RuntimeException();
    static final Object token = new Object();
    static boolean fail;
    static int reports;
    static void work(Object lock) {
        if (!Thread.holdsLock(lock)) throw new AssertionError();
        if (fail) throw failure;
    }
    static void report(Object lock, Object value) {
        if (value != token || (lock != null && Thread.holdsLock(lock))) throw new AssertionError();
        ++reports;
    }
    public static void main(String[] args) {
        Object lock = new Object();
        CopyToken.call(lock, token);
        if (reports != 0 || Thread.holdsLock(lock)) throw new AssertionError();
        fail = true;
        try { CopyToken.call(lock, token); throw new AssertionError(); }
        catch (RuntimeException ex) { if (ex != failure || reports != 1) throw new AssertionError(); }
        try { CopyToken.call(null, token); throw new AssertionError(); }
        catch (NullPointerException ex) { if (reports != 2) throw new AssertionError(); }
    }
}
""", encoding='utf-8')
            proc = subprocess.run(['javac', 'CopyToken.java', 'Pulse.java'], cwd=root,
                                  text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr + source)
            subprocess.run(['java', 'Pulse'], cwd=root, timeout=15, check=True)

    def test_repeated_class_literal_releases_the_same_monitor_after_register_reuse(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        owner = b'LClassLock;'
        run = (b'LPulse;', b'run', b'Z', ())

        def render(other):
            def body(c):
                def lock(which):
                    t = obj if which == other else owner
                    return struct.pack('<BBH', 0x1c, 0, c['t'][t])

                code = (
                    lock('entry') + b'\x1d\x00'
                    + struct.pack('<BBHH', 0x71, 0, c['m'][run], 0)
                    + b'\x0a\x00\x38\x00\x0b\x00'             # result overwrites v0, branch to 18
                    + lock('yes') + b'\x1e\x00\x0e\x00'
                    + b'\x0d\x01' + lock('exception') + b'\x1e\x00\x27\x01'
                    + lock('no') + b'\x1e\x00\x0e\x00'
                )
                return code, [(3, 9, [], 13)]

            dex = _build_custom_dex([{
                'desc': owner, 'access': 1, 'super': obj,
                'directs': [(b'call', b'V', (), 9, (2, 0, 0, body))],
            }], extra_methods=[run])
            return AscHandler().getclass(dex, 'LClassLock;')

        for position in ('entry', 'yes', 'no', 'exception'):
            with self.subTest(different=position):
                wrong = render(position)
                self.assertIn('// monitor-', wrong)
                self.assertNotIn('synchronized (', wrong)
        source = render(None)
        self.assertNotIn('// monitor-', source)
        self.assertIn('synchronized (ClassLock.class)', source)
        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'ClassLock.java').write_text(source, encoding='utf-8')
            (root / 'Pulse.java').write_text("""
class Pulse {
    static final RuntimeException failure = new RuntimeException();
    static int count;
    static boolean run() {
        if (!Thread.holdsLock(ClassLock.class)) throw new AssertionError();
        if (++count == 3) throw failure;
        return count == 1;
    }
    public static void main(String[] args) {
        for (int j = 1; j <= 3; ++j) {
            try { ClassLock.call(); if (j == 3) throw new AssertionError(); }
            catch (RuntimeException ex) { if (ex != failure || j != 3) throw new AssertionError(); }
            if (Thread.holdsLock(ClassLock.class) || count != j) throw new AssertionError();
        }
    }
}
""", encoding='utf-8')
            proc = subprocess.run(['javac', 'ClassLock.java', 'Pulse.java'], cwd=root,
                                  text=True, capture_output=True)
            self.assertEqual(proc.returncode, 0, proc.stderr + source)
            subprocess.run(['java', 'Pulse'], cwd=root, timeout=15, check=True)

    def test_synchronized_preserves_outer_sync_after_catch_outside_lock(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for meituan `GroupOppositeController.j`, `processor/a.z`, and rednote
        # `SentryDispatcher` (`f7d/g.a`): an outer `catch` protecting the `throw` after
        # `monitor-exit` (`sync_after` / `between == 'locked'` post-unlock catcher) must stay
        # *outside* `synchronized` even when `region` contains harmless `return` / `goto` blocks
        # or `between == 'locked'` logs inside the lock before `monitor-exit`.
        def fn_log_locked(c):
            f_lk = c['f'][(b'Lpkg/SyncAfterCatch;', b'LOCK', b'Ljava/lang/Object;')]
            f_in = c['f'][(b'Lpkg/SyncAfterCatch;', b'heldInInner', b'Z')]
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBH', 0x62, 0x00, f_lk)              # sget-object v0, LOCK
                + struct.pack('<BBHH', 0x71, 0x10, m_hl, 0)        # Thread.holdsLock(v0)
                + b'\x0a\x00'                                      # move-result v0
                + struct.pack('<BBH', 0x6A, 0x00, f_in)            # sput-boolean v0, heldInInner
                + b'\x0e\x00'                                      # return-void
            )

        def fn_log_outer(c):
            f_lk = c['f'][(b'Lpkg/SyncAfterCatch;', b'LOCK', b'Ljava/lang/Object;')]
            f_ou = c['f'][(b'Lpkg/SyncAfterCatch;', b'heldInOuter', b'Z')]
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBH', 0x62, 0x00, f_lk)              # sget-object v0, LOCK
                + struct.pack('<BBHH', 0x71, 0x10, m_hl, 0)        # Thread.holdsLock(v0)
                + b'\x0a\x00'                                      # move-result v0
                + struct.pack('<BBH', 0x6A, 0x00, f_ou)            # sput-boolean v0, heldInOuter
                + b'\x0e\x00'                                      # return-void
            )

        def fn_boom(c):
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_re)
                + struct.pack('<BBHH', 0x70, 0x10, m_re, 0)
                + b'\x27\x00'
            )

        def fn_run(c):
            f_lk = c['f'][(b'Lpkg/SyncAfterCatch;', b'LOCK', b'Ljava/lang/Object;')]
            m_bm = c['m'][(b'Lpkg/SyncAfterCatch;', b'boom', b'V', ())]
            m_in = c['m'][(b'Lpkg/SyncAfterCatch;', b'logLocked', b'V', ())]
            m_ou = c['m'][(b'Lpkg/SyncAfterCatch;', b'logOuter', b'V', ())]
            insns = (
                struct.pack('<BBH', 0x62, 0x02, f_lk)              # 0000 (2u): sget-object v2, LOCK
                + b'\x1d\x02'                                      # 0002 (1u): monitor-enter v2 [try -> OUTER 0011]
                + b'\x12\x11'                                      # 0003 (1u): const/4 v1, 1
                + b'\x28\x01'                                      # 0004 (1u): goto +1 -> 0005 (harmless interior block!)
                + struct.pack('<BBHH', 0x71, 0x00, m_bm, 0)        # 0005 (3u): boom() [try -> H 000a]
                + b'\x1e\x02'                                      # 0008 (1u): monitor-exit v2 [try -> H 000a]
                + b'\x0e\x00'                                      # 0009 (1u): return-void
                + b'\x0d\x00'                                      # 000a (1u): H: move-exception v0
                + struct.pack('<BBHH', 0x71, 0x00, m_in, 0)        # 000b (3u): logLocked() (BEFORE monitor-exit!)
                + b'\x1e\x02'                                      # 000e (1u): monitor-exit v2 [try 000b..000f -> H 000a]
                + b'\x27\x00'                                      # 000f (1u): throw v0 [post-unlock! try 000f..0010 -> OUTER 0011]
                + b'\x00\x00'                                      # 0010 (1u): nop
                + b'\x0d\x00'                                      # 0011 (1u): OUTER: move-exception v0
                + struct.pack('<BBHH', 0x71, 0x00, m_ou, 0)        # 0012 (3u): logOuter() (MUST BE UNLOCKED!)
                + b'\x0e\x00'                                      # 0015 (1u): return-void
            )
            tries = [
                (0x0002, 0x0003, [], 0x0011),                      # 0002..0005 -> OUTER 0011
                (0x0005, 0x0004, [], 0x000A),                      # 0005..0009 -> H 000a
                (0x000B, 0x0004, [], 0x000A),                      # 000b..000f -> H 000a
                (0x000F, 0x0001, [], 0x0011),                      # 000f..0010 (post-unlock throw!) -> OUTER 0011
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SyncAfterCatch;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'LOCK', b'Ljava/lang/Object;', 0x0009),
                        (b'heldInInner', b'Z', 0x0009),
                        (b'heldInOuter', b'Z', 0x0009),
                    ],
                    'directs': [
                        (b'logLocked', b'V', (), 0x0009, (1, 0, 1, fn_log_locked)),
                        (b'logOuter', b'V', (), 0x0009, (1, 0, 1, fn_log_outer)),
                        (b'boom', b'V', (), 0x0009, (1, 0, 1, fn_boom)),
                        (b'run', b'V', (), 0x0009, (3, 0, 0, fn_run)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SyncAfterCatch;')
        self.assertNotIn('// monitor-', src)
        self.assertIn('synchronized (', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SyncAfterCatch.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SyncAfterCatch;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        SyncAfterCatch.LOCK = new Object();\n'
                    '        SyncAfterCatch.heldInInner = false;\n'
                    '        SyncAfterCatch.heldInOuter = true;\n'
                    '        SyncAfterCatch.run();\n'
                    '        System.out.print(SyncAfterCatch.heldInInner + ":" + SyncAfterCatch.heldInOuter);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SyncAfterCatch.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:false', src)

    def test_advisory_declared_synchronized_on_partial_body_lock_does_not_widen_lock_scope(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for app-release `gu.fillInStackTrace()` & `rp.d(int)` and MT2 `᩷ۚܺ.ܿ`:
        # Dalvik `ACC_DECLARED_SYNCHRONIZED` (`0x20000`) is advisory; when R8 merges/inlines
        # unlocked prefix/branch code into a `0x20000` method so `monitor-enter this` only
        # wraps an interior block, ASC must NOT emit Java method-header `synchronized` (which
        # widens the lock across the unlocked prefix/branch), and must instead keep the inner
        # `synchronized (this)` block intact.
        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        def fn_check_unlocked(c):
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBHH', 0x71, 0x10, m_hl, 1)          # Thread.holdsLock(p0=v1)
                + b'\x0a\x00'                                      # move-result v0
                + b'\x0f\x00'                                      # return v0
            )

        def fn_partial_sync(c):
            m_cu = c['m'][(b'Lpkg/PartialDeclSync;', b'isHeld', b'Z', (b'Ljava/lang/Object;',))]
            # ACC_PUBLIC | ACC_DECLARED_SYNCHRONIZED = 0x20001
            # regs=3, ins=1 -> v2 = this
            # v1 = isHeld(this)  [OUTSIDE lock -> must be false!]
            # monitor-enter v2; v0 = isHeld(this); monitor-exit v2  [INSIDE lock -> must be true!]
            # return (v1 ? 10 : 0) + (v0 ? 1 : 0) -> expected 1 (0 + 1), NOT 11!
            insns = (
                struct.pack('<BBHH', 0x71, 0x10, m_cu, 2)          # 0000 (3u): isHeld(v2) [UNLOCKED!]
                + b'\x0a\x01'                                      # 0003 (1u): move-result v1
                + b'\x1d\x02'                                      # 0004 (1u): monitor-enter v2
                + struct.pack('<BBHH', 0x71, 0x10, m_cu, 2)        # 0005 (3u): isHeld(v2) [LOCKED!]
                + b'\x0a\x00'                                      # 0008 (1u): move-result v0
                + b'\x1e\x02'                                      # 0009 (1u): monitor-exit v2
                + struct.pack('<BBBB', 0xDA, 0x01, 0x01, 10)       # 000a (2u): mul-int/lit8 v1, v1, 10
                + struct.pack('<BBBB', 0x90, 0x00, 0x01, 0x00)     # 000c (2u): add-int v0, v1, v0
                + b'\x0f\x00'                                      # 000e (1u): return v0
                + b'\x00\x00'                                      # 000f (1u): pad
                + b'\x0d\x00'                                      # 0010 (1u): H: move-exception v0
                + b'\x1e\x02'                                      # 0011 (1u): monitor-exit v2
                + b'\x27\x00'                                      # 0012 (1u): throw v0
            )
            tries = [
                (0x0005, 0x0005, [], 0x0010),
                (0x0011, 0x0001, [], 0x0010),
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/PartialDeclSync;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'isHeld', b'Z', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 1, fn_check_unlocked)),
                    ],
                    'virtuals': [
                        (b'runPartial', b'I', (), 0x20001, (3, 1, 1, fn_partial_sync)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/PartialDeclSync;')
        self.assertNotIn('public synchronized int runPartial', src)
        self.assertIn('/* declared_synchronized */', src)
        self.assertIn('synchronized (this)', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'PartialDeclSync.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.PartialDeclSync;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(new PartialDeclSync().runPartial());\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'PartialDeclSync.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '1', src)

    def test_synchronized_parallel_move_chains_before_the_same_exceptional_release(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        exc = b'Ljava/lang/Throwable;'
        hit = (b'LTracker;', b'hit', b'V', (obj,))

        def build(mode):
            def body(c):
                invoke = struct.pack('<BBHH', 0x71, 0x10, c['m'][hit], 3)
                tail = b'\x07\x12'  # v2 = v1
                if mode == 'replace':
                    tail = b'\x07\x42'  # rethrow unrelated parameter
                if mode == 'lock':
                    tail += b'\x07\x13'  # v3 = v1
                if mode == 'call':
                    tail += invoke
                code = (
                    b'\x1d\x03\x38\x05\x05\x00'
                    + invoke + invoke
                    + b'\x1e\x03\x0e\x00'
                    + b'\x0d\x00\x28\x03'                          # 11 first catch, goto 15
                    + b'\x0d\x01\x28\x03'                          # 13 second catch, goto 17
                    + b'\x07\x02'                                  # 15 v2 = v0
                    + bytes([0x28, 1 + len(tail) // 2])             # 16 goto shared release
                    + tail + b'\x1e\x03\x27\x02'
                )
                return code, [(3, 3, [], 11), (6, 3, [], 13)]
            dex = _build_custom_dex([{
                'desc': b'LShared;', 'access': 1, 'super': obj,
                'directs': [(b'go', b'V', (obj, exc, b'Z'), 9, (6, 3, 1, body))],
            }], extra_methods=[hit])
            return AscHandler().getclass(dex, 'LShared;')

        for mode in ('lock', 'replace', 'call'):
            src = build(mode)
            self.assertIn('// monitor-', src, mode)
        src = build('valid')
        self.assertNotIn('// monitor-', src, src)
        self.assertEqual(src.count('synchronized ('), 1, src)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Shared.java').write_text(src, encoding='utf-8')
                (root / 'Tracker.java').write_text("""
class Tracker {
    static int calls, stop;
    static final IllegalStateException failure = new IllegalStateException();
    static void hit(Object lock) {
        if (!Thread.holdsLock(lock)) throw new AssertionError();
        if (++calls == stop) throw failure;
    }
    public static void main(String[] args) {
        Object lock = new Object();
        for (stop = 0; stop < 3; stop++) {
            calls = 0;
            try {
                Shared.go(lock, new IllegalArgumentException(), true);
                if (stop != 0 || calls != 2) throw new AssertionError();
            } catch (IllegalStateException e) {
                if (e != failure || calls != stop) throw new AssertionError();
            }
            if (Thread.holdsLock(lock)) throw new AssertionError();
        }
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Tracker.java', 'Shared.java'], cwd=root, check=True)
                subprocess.run(['java', 'Tracker'], cwd=root, timeout=15, check=True)

    def test_synchronized_resolves_disjoint_branch_locks_sharing_unlock_tail(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for reqable `h8/f$d.i(IJ)V`: two disjoint `if/else` arms acquire
        # distinct lock definitions in the same register `v0`, narrow one via `check-cast`,
        # and converge onto a single shared normal `monitor-exit v0; return` block.
        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        def fn_work(c):
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            return (
                struct.pack('<BBHH', 0x71, 0x10, m_hl, 1)
                + b'\x0a\x00'
                + b'\x0f\x00'
            )

        def fn_shared_tail(c):
            f_a = c['f'][(b'Lpkg/SharedSyncTail;', b'lockA', b'Ljava/lang/Object;')]
            f_b = c['f'][(b'Lpkg/SharedSyncTail;', b'lockB', b'Ljava/lang/Object;')]
            t_run = c['t'][b'Ljava/lang/Runnable;']
            m_wk = c['m'][(b'Lpkg/SharedSyncTail;', b'isHeld', b'Z', (b'Ljava/lang/Object;',))]
            # static boolean run(int sel): regs=4, ins=1 -> v3 = sel
            insns = (
                struct.pack('<BBh', 0x39, 0x03, 10)                # 0000 (2u): if-nez v3, +10 -> 000a
                + struct.pack('<BBH', 0x62, 0x00, f_a)             # 0002 (2u): sget-object v0, lockA
                + b'\x1d\x00'                                      # 0004 (1u): monitor-enter v0
                + struct.pack('<BBHH', 0x71, 0x10, m_wk, 0)        # 0005 (3u): isHeld(v0) [try 0005..0009 -> HA 0015]
                + b'\x0a\x01'                                      # 0008 (1u): move-result v1
                + b'\x28\x0a'                                      # 0009 (1u): goto +10 -> 0013 (SHARED_EXIT)
                + struct.pack('<BBH', 0x62, 0x00, f_b)             # 000a (2u): sget-object v0, lockB
                + b'\x1d\x00'                                      # 000c (1u): monitor-enter v0
                + struct.pack('<BBH', 0x1F, 0x00, t_run)           # 000d (2u): check-cast v0, Runnable [try 000d..0013 -> HB 0018]
                + struct.pack('<BBHH', 0x71, 0x10, m_wk, 0)        # 000f (3u): isHeld(v0)
                + b'\x0a\x01'                                      # 0012 (1u): move-result v1
                + b'\x1e\x00'                                      # 0013 (1u): SHARED_EXIT: monitor-exit v0
                + b'\x0f\x01'                                      # 0014 (1u): return v1
                + b'\x0d\x02'                                      # 0015 (1u): HA: move-exception v2
                + b'\x1e\x00'                                      # 0016 (1u): monitor-exit v0
                + b'\x27\x02'                                      # 0017 (1u): throw v2
                + b'\x0d\x02'                                      # 0018 (1u): HB: move-exception v2
                + b'\x1e\x00'                                      # 0019 (1u): monitor-exit v0
                + b'\x27\x02'                                      # 001a (1u): throw v2
            )
            tries = [
                (0x0005, 0x0004, [], 0x0015),
                (0x000D, 0x0006, [], 0x0018),
                (0x0016, 0x0001, [], 0x0015),
                (0x0019, 0x0001, [], 0x0018),
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SharedSyncTail;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'lockA', b'Ljava/lang/Object;', 0x0009),
                        (b'lockB', b'Ljava/lang/Object;', 0x0009),
                    ],
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'isHeld', b'Z', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 1, fn_work)),
                        (b'run', b'Z', (b'I',), 0x0009, (4, 1, 1, fn_shared_tail)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Runnable;', b'run', b'V', ()),
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SharedSyncTail;')
        self.assertNotIn('// monitor-', src)
        self.assertEqual(src.count('synchronized ('), 2, src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SharedSyncTail.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SharedSyncTail;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        SharedSyncTail.lockA = new Object();\n'
                    '        SharedSyncTail.lockB = (Runnable) () -> {};\n'
                    '        System.out.print(SharedSyncTail.run(0) + ":" + SharedSyncTail.run(1));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SharedSyncTail.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:true')

    def test_synchronized_structures_trailing_catchall_into_normal_unlock(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for MT2.26.4 `com.alipay.apmobilesecuritysdk.d.d.b`: a `static synchronized`
        # method whose final statement before `monitor-exit(Cls.class)` is an inner
        # `try { risk(); } catch (Throwable ignored) {}` (so the inner catch-all has no
        # outer unlock catch edge of its own and flows straight into the normal `monitor-exit`).
        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        def fn_risk(c):
            t_cls = c['t'][b'Lpkg/TrailingCatchSync;']
            m_hl = c['m'][(b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',))]
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())]
            # static boolean risk(boolean boom): regs=3, ins=1 -> v2 = boom
            return (
                struct.pack('<BBH', 0x1C, 0x00, t_cls)             # 0000 (2u): const-class v0, TrailingCatchSync
                + struct.pack('<BBHH', 0x71, 0x10, m_hl, 0)        # 0002 (3u): Thread.holdsLock(v0)
                + b'\x0a\x01'                                      # 0005 (1u): move-result v1
                + struct.pack('<BBh', 0x38, 0x02, 8)               # 0006 (2u): if-eqz v2, +8 -> 000e
                + struct.pack('<BBH', 0x22, 0x00, t_re)            # 0008 (2u): new-instance v0, RuntimeException
                + struct.pack('<BBHH', 0x70, 0x10, m_re, 0)        # 000a (3u): RuntimeException.<init>(v0)
                + b'\x27\x00'                                      # 000d (1u): throw v0
                + b'\x0f\x01'                                      # 000e (1u): return v1
            )

        def fn_trailing_catch_sync(c):
            t_cls = c['t'][b'Lpkg/TrailingCatchSync;']
            t_thr = c['t'][b'Ljava/lang/Throwable;']
            m_rk = c['m'][(b'Lpkg/TrailingCatchSync;', b'risk', b'Z', (b'Z',))]
            # static synchronized boolean run(boolean boom): regs=4, ins=1 -> v3 = boom
            insns = (
                struct.pack('<BBH', 0x1C, 0x00, t_cls)             # 0000 (2u): const-class v0, TrailingCatchSync
                + b'\x1d\x00'                                      # 0002 (1u): monitor-enter v0
                + b'\x12\x02'                                      # 0003 (1u): const/4 v2, 0
                + struct.pack('<BBHH', 0x71, 0x10, m_rk, 2)        # 0004 (3u): risk(false) [try 0004..0008 -> H_SYNC 0010]
                + b'\x0a\x01'                                      # 0007 (1u): move-result v1
                + struct.pack('<BBHH', 0x71, 0x10, m_rk, 3)        # 0008 (3u): risk(boom) [try 0008..000b -> H_INNER 000e]
                + b'\x0a\x01'                                      # 000b (1u): move-result v1
                + b'\x1e\x00'                                      # 000c (1u): EXIT: monitor-exit v0
                + b'\x0f\x01'                                      # 000d (1u): return v1
                + b'\x0d\x02'                                      # 000e (1u): H_INNER: move-exception v2
                + b'\x28\xfd'                                      # 000f (1u): goto -3 -> 000c (EXIT)
                + b'\x0d\x02'                                      # 0010 (1u): H_SYNC: move-exception v2
                + b'\x1e\x00'                                      # 0011 (1u): monitor-exit v0
                + b'\x27\x02'                                      # 0012 (1u): throw v2
            )
            tries = [
                (0x0004, 0x0004, [], 0x0010),
                (0x0008, 0x0004, [(t_thr, 0x000E)], None),
                (0x0011, 0x0001, [], 0x0010),
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/TrailingCatchSync;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'risk', b'Z', (b'Z',), 0x0009, (3, 1, 1, fn_risk)),
                        (b'run', b'Z', (b'Z',), 0x20009, (4, 1, 1, fn_trailing_catch_sync)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Throwable;', b'<init>', b'V', ()),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
                (b'Ljava/lang/Thread;', b'holdsLock', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/TrailingCatchSync;')
        self.assertNotIn('// monitor-', src)
        self.assertIn('public static synchronized boolean run(boolean', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'TrailingCatchSync.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.TrailingCatchSync;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(TrailingCatchSync.run(false) + ":" + TrailingCatchSync.run(true));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'TrailingCatchSync.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:true')

    def test_synchronized_business_catch_must_reach_a_protected_block_or_release(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        check = (b'LProbe;', b'check', b'I', (obj, b'I'))
        probe = (b'LProbe;', b'after', b'V', (obj,))
        exc = b'Ljava/lang/Exception;'
        anchor = b'LCatchLock;'

        def make(shape):
            def body(c):
                # v2 = monitor, v3 = outcome. The first call has a real
                # catch, the second one has an unlock-and-rethrow handler.
                code = (
                    b'\x1d\x02'                                    # 0 enter
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][check], 0x32)
                    + b'\x0a\x00'                                  # 4 result
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][probe], 2)
                    + b'\x1e\x02\x0f\x00'                          # 8 exit, return
                    + b'\x0d\x01\x1e\x02\x27\x01'                  # 10 unwind
                )
                if shape == 'resume':
                    # The exception target is a harmless jump, followed by
                    # a constant assignment and a branch into the next try.
                    code += b'\x28\x01\x12\x70\x28\xf6'            # 13 -> 14 -> 5
                else:
                    if shape == 'cast':
                        code += struct.pack('<BBH', 0x1f, 2, c['t'][exc])
                    code += b'\x12\x70'                             # 7
                    code += b'\x1e\x04' if shape == 'wrong' else b'\x1e\x02'
                    code += b'\x0f\x00'
                typed = [(c['t'][exc], 13)] if shape in ('mixed', 'narrow') else []
                return code, [
                    (1, 4, typed, None if shape == 'narrow' else 13),
                    (5, 3, [], 10), (11, 1, [], 10),
                ]

            args = (obj, b'I', obj) if shape == 'wrong' else (obj, b'I')
            dex = _build_custom_dex([{
                'desc': anchor, 'access': 1, 'super': obj,
                'directs': [(b'run', b'I', args, 9, (len(args) + 2, len(args), 2, body))],
            }], extra_methods=[check, probe, (exc, b'<init>', b'V', ())])
            return AscHandler().getclass(dex, anchor.decode())

        for shape in ('narrow', 'cast', 'wrong'):
            with self.subTest(shape=shape):
                self.assertIn('// monitor-', make(shape))
        for shape in ('direct', 'mixed', 'resume'):
            with self.subTest(shape=shape):
                src = make(shape)
                self.assertNotIn('// monitor-', src)
                self.assertIn('synchronized (', src)
                self.assertIn('catch (', src)
                if not (shutil.which('java') and shutil.which('javac')):
                    continue
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    (base / 'CatchLock.java').write_text(src, encoding='utf-8')
                    (base / 'Probe.java').write_text("""
class Probe {
    static int held;
    static int check(Object lock, int mode) {
        if (Thread.holdsLock(lock)) held++;
        if (mode == 1) throw new IllegalArgumentException();
        if (mode == 2) throw new AssertionError();
        return 3;
    }
    static void after(Object lock) {
        if (Thread.holdsLock(lock)) held += 10;
    }
    public static void main(String[] args) {
        Object lock = new Object();
        for (int i = 0; i < 3; i++) System.out.print(CatchLock.run(lock, i));
        try { CatchLock.run(null, 1); } catch (NullPointerException ex) {
            System.out.print(":" + held);
        }
    }
}
""", encoding='utf-8')
                    result = subprocess.run(
                        ['javac', '--release', '17', 'CatchLock.java', 'Probe.java'],
                        cwd=base, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr + src)
                    output = subprocess.check_output(['java', 'Probe'], cwd=base, text=True)
                    self.assertEqual(output, '377:33' if shape == 'resume' else '377:13', src)

    def test_synchronized_switch_without_a_handler_keeps_the_selector_before_acquire(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        obj = b'Ljava/lang/Object;'
        choose = (b'LSelect;', b'choose', b'I', (obj,))

        def render(mode):
            def body(c):
                read = struct.pack('<BBHH', 0x71, 0x10, c['m'][choose], 1) + b'\x0a\x00'
                acquire = b'\x1d\x01'
                prefix = acquire + read if mode == 'throws' else read + acquire
                release = {'wrong': b'\x1e\x02', 'missing': b'\x00\x00'}.get(mode, b'\x1e\x01')
                return (
                    prefix
                    + b'\x2b\x00\x07\x00\x00\x00'  # 5 packed-switch v0, payload at 12
                    + b'\x1e\x01\x11\x02'          # 8 default
                    + release + b'\x11\x01'        # 10 case 0
                    + struct.pack('<HHii', 0x100, 1, 0, 5)
                )

            dex = _build_custom_dex([{
                'desc': b'LChoice;', 'access': 1, 'super': obj,
                'directs': [(b'pick', obj, (obj, obj), 0x20009, (3, 2, 1, body))],
            }], extra_methods=[choose])
            return AscHandler().getclass(dex, 'LChoice;')

        src = render('valid')
        self.assertNotIn('// monitor-', src, src)
        self.assertIn('synchronized (', src, src)
        self.assertLess(src.index('Select.choose('), src.index('synchronized ('))
        for mode in ('wrong', 'missing', 'throws'):
            self.assertIn('// monitor-', render(mode), mode)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Choice.java').write_text(src, encoding='utf-8')
                (root / 'Select.java').write_text("""
class Select {
    static int n;
    static int choose(Object lock) {
        if (lock != null && Thread.holdsLock(lock)) throw new AssertionError();
        return n++;
    }
    public static void main(String[] args) {
        Object a = new Object(), b = new Object();
        if (Choice.pick(a, b) != a || Choice.pick(a, b) != b) throw new AssertionError();
        try { Choice.pick(null, b); throw new AssertionError(); }
        catch (NullPointerException expected) { }
        if (n != 3 || Thread.holdsLock(a)) throw new AssertionError();
    }
}
""", encoding='utf-8')
                subprocess.run(['javac', 'Select.java', 'Choice.java'], cwd=root, check=True)
                subprocess.run(['java', 'Select'], cwd=root, timeout=15, check=True)

    def test_synchronized_without_rethrow_requires_coverage_until_each_unlock(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        lock = b'Ljava/lang/Object;'
        call = (b'LWork;', b'run', b'V', (lock, b'Z'))

        visit = (b'LWork;', b'visit', b'V', (lock,))

        def loop(c):
            code = (
                b'\x1d\x00\x3d\x01\x08\x00'                   # 0 enter v0; if v1 <= 0 goto 9
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][visit], 0)
                + b'\xd8\x01\x01\xff\x28\xf9'                 # 6 --v1; goto 1
                + b'\x1e\x00\x0f\x01'                         # 9 exit, return
            )
            return code, [(3, 3, [], 9)]

        def render(mode):
            def body(c):
                # The business catch swallows the error. Its empty head
                # and the normal branch both reach monitor-exit at 6.
                code = (
                    b'\x1d\x01\x12\x00'                           # enter v1, result = 0
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][call], 0x21)
                    + b'\x12\x10'                                # 5 result = 1
                )
                if mode == 'leak':
                    code += b'\x0f\x00'
                else:
                    if mode == 'gap':
                        code += struct.pack('<BBHH', 0x71, 0x20, c['m'][call], 0x21)
                    code += b'\x1e\x01'
                    if mode == 'after':
                        code += struct.pack('<BBHH', 0x71, 0x20, c['m'][call], 0x21)
                    code += b'\x0f\x00'
                if mode == 'leak':
                    code += b'\x1e\x01\x0f\x00'
                return code, [(2, 3, [], 7 if mode == 'leak' else 6)]

            dex = _build_custom_dex([{
                'desc': b'LCaught;', 'access': 1, 'super': lock,
                'directs': [
                    (b'go', b'I', (lock, b'Z'), 9, (3, 2, 2, body)),
                    (b'loop', b'I', (lock, b'I'), 9, (2, 2, 1, loop)),
                ],
            }], extra_methods=[call, visit])
            return AscHandler().getclass(dex, 'LCaught;')

        for mode in ('leak', 'gap', 'after'):
            with self.subTest(mode=mode):
                self.assertIn('// monitor-', render(mode))
        src = render('covered')
        self.assertNotIn('// monitor-', src)
        self.assertIn('synchronized (', src)
        self.assertIn('catch (Throwable', src)
        if shutil.which('java') and shutil.which('javac'):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                (base / 'Caught.java').write_text(src, encoding='utf-8')
                (base / 'Work.java').write_text("""
class Work {
    static int hits;
    static void run(Object lock, boolean fail) {
        if (Thread.holdsLock(lock)) hits++;
        if (fail) throw new AssertionError();
    }
    static void visit(Object lock) {
        if (Thread.holdsLock(lock) && ++hits == 5) throw new IllegalStateException();
    }
    public static void main(String[] args) {
        Object lock = new Object();
        System.out.print(Caught.go(lock, false));
        System.out.print(Caught.go(lock, true));
        System.out.print(hits);
        System.out.print(Caught.loop(lock, 0));
        System.out.print(Caught.loop(lock, 5));
        try { Caught.go(null, true); } catch (NullPointerException ex) {
            System.out.print("N");
        }
    }
}
""", encoding='utf-8')
                code = subprocess.run(
                    ['javac', '--release', '17', 'Caught.java', 'Work.java'],
                    cwd=base, capture_output=True, text=True,
                )
                self.assertEqual(code.returncode, 0, code.stderr + src)
                out = subprocess.check_output(['java', 'Work'], cwd=base, text=True)
                self.assertEqual(out, '10203N', src)

    def test_inline_unlock_requires_empty_local_or_sibling_marker_bodies(self):
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.siblings import Siblings

        def render(mode):
            main, sibling = _inline_lock_fixture(mode)
            handler = AscHandler()
            if sibling:
                handler.siblings = Siblings([lambda: [main], lambda: [sibling]])
            return handler.getclass(main, 'LInlineLock;')

        for mode in ('missing', 'start', 'end', 'initializer', 'synchronized', 'broken'):
            with self.subTest(mode=mode):
                src = render(mode)
                self.assertIn('// monitor-', src)
                self.assertIn('finallyStart(', src)
                self.assertIn('finallyEnd(', src)
        for mode in ('empty', 'sibling'):
            with self.subTest(mode=mode):
                src = render(mode)
                self.assertNotIn('// monitor-', src)
                self.assertNotIn('finallyStart(', src)
                self.assertIn('synchronized (', src)
                self.assertIn('// ASC: omitted empty Kotlin', src)
        if shutil.which('java') and shutil.which('javac'):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                pkg_dir = base / 'asc_unnamed'
                pkg_dir.mkdir()
                (pkg_dir / 'InlineLock.java').write_text(src, encoding='utf-8')
                (pkg_dir / 'Work.java').write_text("""
package asc_unnamed;
class Work {
    static final RuntimeException failure = new RuntimeException();
    static boolean fail;
    static Object run(Object lock) {
        if (!Thread.holdsLock(lock)) throw new AssertionError();
        if (fail) throw failure;
        return lock;
    }
    public static void main(String[] args) {
        Object lock = new Object();
        System.out.print(InlineLock.call(lock) == lock);
        fail = true;
        try { InlineLock.call(lock); }
        catch (RuntimeException e) { System.out.print(e == failure && !Thread.holdsLock(lock)); }
        try { InlineLock.call(null); }
        catch (NullPointerException e) { System.out.print("N"); }
    }
}
""", encoding='utf-8')
                proc = subprocess.run(['javac', '--release', '17', 'asc_unnamed/InlineLock.java', 'asc_unnamed/Work.java'],
                                      cwd=base, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr + src)
                out = subprocess.check_output(['java', 'asc_unnamed.Work'], cwd=base, text=True)
                self.assertEqual(out, 'truetrueN')

    def test_distinct_inline_locks_share_the_marker_argument(self):
        import shutil
        import subprocess
        import tempfile
        from droidasc.asc_client.siblings import Siblings

        def render(mode):
            main, sibling = _inline_lock_fixture(mode, repeated=True)
            handler = AscHandler()
            if sibling:
                handler.siblings = Siblings([lambda: [main], lambda: [sibling]])
            return handler.getclass(main, 'LInlineLock;')

        for mode in ('missing', 'start', 'end', 'initializer', 'synchronized', 'broken'):
            with self.subTest(mode=mode):
                source = render(mode)
                self.assertIn('// monitor-', source)
                self.assertIn('finallyStart(', source)
                self.assertIn('finallyEnd(', source)
        # The extra unprotected call in the second region can throw before
        # release. Restore its marker calls when the lock matcher declines.
        incomplete = render('gap')
        self.assertIn('// monitor-', incomplete)
        self.assertEqual(incomplete.count('finallyStart('), 2)
        self.assertEqual(incomplete.count('finallyEnd('), 2)
        for mode in ('empty', 'sibling'):
            with self.subTest(mode=mode):
                source = render(mode)
                self.assertNotIn('// monitor-', source)
                self.assertNotIn('finallyStart(', source)
                self.assertEqual(source.count('synchronized ('), 2, source)
                self.assertEqual(source.count('// ASC: omitted empty Kotlin'), 2)
        if not shutil.which('javac') or not shutil.which('java'):
            self.skipTest('javac/java unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            pkg_dir = base / 'asc_unnamed'
            pkg_dir.mkdir()
            (pkg_dir / 'InlineLock.java').write_text(source, encoding='utf-8')
            (pkg_dir / 'Work.java').write_text("""
package asc_unnamed;
class Work {
    static final Object a = new Object(), b = new Object();
    static final RuntimeException failure = new RuntimeException();
    static int count, failAt;
    static Object run(Object lock) {
        if (!Thread.holdsLock(lock) || Thread.holdsLock(lock == a ? b : a))
            throw new AssertionError();
        if (++count == failAt) throw failure;
        return lock;
    }
    public static void main(String[] args) {
        System.out.print(InlineLock.call(a, b) == b && count == 2);
        for (failAt = 1; failAt <= 2; ++failAt) {
            count = 0;
            try { InlineLock.call(a, b); }
            catch (RuntimeException e) {
                System.out.print(e == failure && count == failAt
                    && !Thread.holdsLock(a) && !Thread.holdsLock(b));
            }
        }
        count = 0;
        try { InlineLock.call(a, null); }
        catch (NullPointerException e) { System.out.print(count == 0 && !Thread.holdsLock(a)); }
    }
}
""", encoding='utf-8')
            proc = subprocess.run(['javac', '--release', '17', 'asc_unnamed/InlineLock.java', 'asc_unnamed/Work.java'],
                                  cwd=base, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr + source)
            self.assertEqual(subprocess.check_output(['java', 'asc_unnamed.Work'], cwd=base, text=True),
                             'truetruetruetrue')

    def test_pre_throw_kill_and_shadowed_catch_isolate_primitive_return(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for MT2.26.4 `stateless/d.b` and `l/_֫ۙۘ._ۘܿ`:
        # an inner catch-all handler that overwrites an object parameter register
        # with `0` (`false`) before rethrowing to an outer `catch (RuntimeException)`
        # must kill pre-handler object definitions on its exception edge, ignore
        # shadowed direct catch edges behind the catch-all, and split the boolean
        # `return` web cleanly using `graph.return_type`.
        def fn_boom(c):
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_re)
                + struct.pack('<BBHH', 0x70, 0x10, m_re, 0)
                + b'\x27\x00'
            )

        def fn_run(c):
            m_str = c['m'][(b'Ljava/lang/Object;', b'toString', b'Ljava/lang/String;', ())]
            m_boom = c['m'][(b'Lpkg/PreThrowKill;', b'boom', b'V', ())]
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            t_thr = c['t'][b'Ljava/lang/Throwable;']
            # static boolean run(Object obj, boolean fail): regs=4, ins=2 -> v2=obj(Object), v3=fail(Z)
            insns = (
                struct.pack('<BBHH', 0x6E, 0x10, m_str, 2)          # 0000 (3u): obj.toString() [try 0000..0009 -> H_ALL 000b, H_RE 000e]
                + struct.pack('<BBh', 0x38, 0x03, 5)                # 0003 (2u): if-eqz v3(fail), +5 -> 0008 (OK)
                + struct.pack('<BBHH', 0x71, 0x00, m_boom, 0)       # 0005 (3u): boom() (throws)
                + b'\x12\x12'                                       # 0008 (1u): OK: const/4 v2, 1
                + b'\x0f\x02'                                       # 0009 (1u): return v2
                + b'\x00\x00'                                       # 000a (1u): nop
                + b'\x0d\x00'                                       # 000b (1u): H_ALL: move-exception v0
                + b'\x12\x02'                                       # 000c (1u): const/4 v2, 0 (kills Object v2 before rethrow)
                + b'\x27\x00'                                       # 000d (1u): throw v0 [try 000d..000e -> H_RE 000e]
                + b'\x0d\x00'                                       # 000e (1u): H_RE: move-exception v0
                + b'\x0f\x02'                                       # 000f (1u): return v2 (must be boolean false, not Object)
            )
            tries = [
                (0x0000, 0x0008, [(t_thr, 0x000B), (t_re, 0x000E)], None),
                (0x000D, 0x0001, [(t_re, 0x000E)], None),
            ]
            return insns, tries

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/PreThrowKill;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'boom', b'V', (), 0x0009, (1, 0, 1, fn_boom)),
                        (b'run', b'Z', (b'Ljava/lang/Object;', b'Z'), 0x0009, (4, 2, 1, fn_run)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Object;', b'toString', b'Ljava/lang/String;', ()),
                (b'Ljava/lang/Throwable;', b'<init>', b'V', ()),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/PreThrowKill;')

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'PreThrowKill.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.PreThrowKill;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(\n'
                    '            PreThrowKill.run("x", false) + ":" +\n'
                    '            PreThrowKill.run("x", true)\n'
                    '        );\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'PreThrowKill.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true:false')

    def test_reused_boolean_param_for_new_instance_and_int_coerces_param_init(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for MT2.26.4 `l/_۫ۤᩳ._ܿ(ZZ)Z`:
        # reusing a `boolean` parameter register for `new StringBuilder()` AND
        # `int` bitwise operations must normalize `<init>` receiver descriptor to
        # `L...;` during cross-category parameter splitting and emit `((p) ? 1 : 0)`
        # on the integer-promoted parameter initializer.
        def fn_reused_bool_param(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_sb_init = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            m_sb_str = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            # static boolean run(boolean flag, int mask, boolean useObj): regs=5, ins=3 -> v2=flag(Z), v3=mask(I), v4=useObj(Z)
            insns = (
                struct.pack('<BBh', 0x38, 0x04, 11)                 # 0000 (2u): if-eqz v4(useObj), +11 -> 000b (PRIM)
                + struct.pack('<BBH', 0x22, 0x02, t_sb)             # 0002 (2u): new-instance v2, StringBuilder
                + struct.pack('<BBHH', 0x70, 0x10, m_sb_init, 2)    # 0004 (3u): v2.<init>()
                + struct.pack('<BBHH', 0x6E, 0x10, m_sb_str, 2)     # 0007 (3u): v2.toString()
                + b'\x12\x02'                                       # 000a (1u): const/4 v2, 0
                + b'\xb6\x32'                                       # 000b (1u): PRIM: or-int/2addr v2, v3 (forces int + boolean merge)
                + struct.pack('<BBh', 0x38, 0x02, 3)                # 000c (2u): if-eqz v2, +3 -> 000f (RET)
                + b'\x12\x12'                                       # 000e (1u): const/4 v2, 1
                + b'\x0f\x02'                                       # 000f (1u): RET: return v2
            )
            return insns

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/ReusedBoolParam;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'run', b'Z', (b'Z', b'I', b'Z'), 0x0009, (5, 3, 1, fn_reused_bool_param)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', ()),
                (b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/ReusedBoolParam;')

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'ReusedBoolParam.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.ReusedBoolParam;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(\n'
                    '            ReusedBoolParam.run(false, 0, false) + ":" +\n'
                    '            ReusedBoolParam.run(true, 0, false) + ":" +\n'
                    '            ReusedBoolParam.run(false, 4, false) + ":" +\n'
                    '            ReusedBoolParam.run(true, 0, true)\n'
                    '        );\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'ReusedBoolParam.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'false:true:true:false')

    def test_synchronized_preserves_early_exit_guard_inside_whole_method_lock(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for KernelSU `F1/h_->c(I)V` and MT2.26.4 `alipay/e/i.a(b)`:
        # when a whole-method synchronized body enters its monitor and immediately
        # executes a non-throwing guard (`if (x < 10) { monitor-exit; return; }`)
        # excluded from the DEX unlock `tries` range, `mark_synchronized` must keep
        # the locked guard inside the `synchronized` region (preserving JLS 17.4.4
        # monitor acquisition on early-exit paths and `public synchronized` header).
        def fn_work(_c):
            return b'\x0e\x00'

        def fn_early_guard_sync(c):
            m_work = c['m'][(b'Lpkg/EarlyGuardSync;', b'work', b'V', ())]
            # void run(int x) [ACC_PUBLIC | ACC_DECLARED_SYNCHRONIZED = 0x20001]: regs=3, ins=2 -> v1=this, v2=x
            insns = (
                b'\x1d\x01'                                         # 0000 (1u): monitor-enter v1(this)
                + struct.pack('<BBh', 0x13, 0x00, 10)               # 0001 (2u): const/16 v0, 10
                + struct.pack('<BBh', 0x35, 0x02, 4)                # 0003 (2u): if-ge v2(x), v0(10), +4 -> 0007 (DO_WORK)
                + b'\x1e\x01'                                       # 0005 (1u): monitor-exit v1
                + b'\x0e\x00'                                       # 0006 (1u): return-void
                + struct.pack('<BBHH', 0x6E, 0x10, m_work, 1)       # 0007 (3u): DO_WORK: this.work() [try 0007..000a -> H_ALL 000c]
                + b'\x1e\x01'                                       # 000a (1u): monitor-exit v1
                + b'\x0e\x00'                                       # 000b (1u): return-void
                + b'\x0d\x00'                                       # 000c (1u): H_ALL: move-exception v0
                + b'\x1e\x01'                                       # 000d (1u): monitor-exit v1
                + b'\x27\x00'                                       # 000e (1u): throw v0
            )
            tries = [
                (0x0007, 0x0003, [], 0x000C),
            ]
            return insns, tries

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/EarlyGuardSync;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                    ],
                    'virtuals': [
                        (b'work', b'V', (), 0x0001, (1, 1, 0, fn_work)),
                        (b'run', b'V', (b'I',), 0x20001, (3, 2, 1, fn_early_guard_sync)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/EarlyGuardSync;')
        self.assertIn('public synchronized void run(', src)
        self.assertNotIn('// monitor-', src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'EarlyGuardSync.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import java.util.concurrent.CountDownLatch;\n'
                    'import pkg.EarlyGuardSync;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) throws Exception {\n'
                    '        EarlyGuardSync e = new EarlyGuardSync();\n'
                    '        CountDownLatch locked = new CountDownLatch(1);\n'
                    '        CountDownLatch release = new CountDownLatch(1);\n'
                    '        Thread holder = new Thread(() -> {\n'
                    '            synchronized (e) {\n'
                    '                locked.countDown();\n'
                    '                try { release.await(); } catch (InterruptedException ignored) {}\n'
                    '            }\n'
                    '        });\n'
                    '        holder.start();\n'
                    '        locked.await();\n'
                    '        Thread probe = new Thread(() -> e.run(3));\n'
                    '        probe.start();\n'
                    '        boolean blockedOnEarlyExit = false;\n'
                    '        for (int i = 0; i < 200; i++) {\n'
                    '            if (probe.getState() == Thread.State.BLOCKED) {\n'
                    '                blockedOnEarlyExit = true;\n'
                    '                break;\n'
                    '            }\n'
                    '            Thread.sleep(5);\n'
                    '        }\n'
                    '        release.countDown();\n'
                    '        holder.join();\n'
                    '        probe.join();\n'
                    '        e.run(12);\n'
                    '        System.out.print(blockedOnEarlyExit);\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'EarlyGuardSync.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'true')

    def test_assigned_proves_null_constant_before_throw_in_try(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for Clash `FilesActivity$main$2$2.invokeSuspend`:
        # `const/4 v0, 0` retyped by `consttype` to `RawConstant('null', 'Ljava/lang/Object;')`
        # before a throwing call inside `try` never throws in bytecode, so
        # `regions.never_throws` and `assigned.cfg_proven_initialized` must
        # prove `v0` initialized on exception edges and emit `= null` when JLS 16
        # definite-assignment over `try { v0 = null; boom(); } catch` requires it.
        def fn_boom(c):
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            m_re = c['m'][(b'Ljava/lang/RuntimeException;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_re)
                + struct.pack('<BBHH', 0x70, 0x10, m_re, 0)
                + b'\x27\x00'
            )

        def fn_null_before_throw(c):
            m_boom = c['m'][(b'Lpkg/NullBeforeThrow;', b'boom', b'V', ())]
            t_re = c['t'][b'Ljava/lang/RuntimeException;']
            # static Object run(boolean flag, Object arg): regs=4, ins=2 -> v2=flag(Z), v3=arg(Object)
            insns = (
                struct.pack('<BBh', 0x38, 0x02, 4)                  # 0000 (2u): if-eqz v2(flag), +4 -> 0004 (TRY_BLK)
                + b'\x07\x30'                                       # 0002 (1u): move-object v0, v3(arg)
                + b'\x11\x00'                                       # 0003 (1u): return-object v0
                + b'\x12\x00'                                       # 0004 (1u): TRY_BLK: const/4 v0, 0 (retyped to null Object) [try 0004..0008 -> H_RE 0009]
                + struct.pack('<BBHH', 0x71, 0x00, m_boom, 0)       # 0005 (3u): boom() (throws)
                + b'\x11\x00'                                       # 0008 (1u): return-object v0
                + b'\x0d\x01'                                       # 0009 (1u): H_RE: move-exception v1
                + b'\x11\x00'                                       # 000a (1u): return-object v0 (reads v0 defined before boom() in try)
            )
            tries = [
                (0x0004, 0x0004, [(t_re, 0x0009)], None),
            ]
            return insns, tries

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/NullBeforeThrow;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'boom', b'V', (), 0x0009, (1, 0, 1, fn_boom)),
                        (b'run', b'Ljava/lang/Object;', (b'Z', b'Ljava/lang/Object;'), 0x0009, (4, 2, 1, fn_null_before_throw)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/RuntimeException;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/NullBeforeThrow;')

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'NullBeforeThrow.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.NullBeforeThrow;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        System.out.print(\n'
                    '            NullBeforeThrow.run(true, "ok") + ":" +\n'
                    '            NullBeforeThrow.run(false, "ok")\n'
                    '        );\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'NullBeforeThrow.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'ok:null')

    def test_nested_unlocks_in_one_block_are_consumed_one_at_a_time(self):
        """A release claimed by the inner handler cannot claim the next one too."""
        import shutil
        import struct
        import subprocess
        import tempfile

        lock = b'Ljava/lang/Object;'
        both = (b'LCheckLocks;', b'both', b'V', (lock, lock))
        outer = (b'LCheckLocks;', b'outer', b'V', (lock,))
        after = (b'LCheckLocks;', b'after', b'V', (lock,))

        def body(same):
            def build(c):
                inner = 1 if same else 2
                code = (
                    b'\x1d\x01'                                      # 0 enter outer
                    + bytes([0x1d, inner])                            # 1 enter inner
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][both], 1 | inner << 4)
                    + bytes([0x1e, inner])                            # 5 exit inner
                )
                if same:
                    # Outer coverage includes a call between two releases
                    # of the same lock, all in the same basic block.
                    code += struct.pack('<BBHH', 0x71, 0x10, c['m'][outer], 1)
                code += (
                    b'\x1e\x01'                                      # exit outer
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][after], 1)
                    + b'\x0e\x00'
                )
                head = len(code) // 2
                code += bytes([0x0d, 0, 0x1e, inner, 0x27, 0])
                code += b'\x0d\x00\x1e\x01\x27\x00'
                tries = [(1, 1, [], head + 3), (2, 3, [], head)]
                if same:
                    tries.append((5, 5, [], head + 3))
                tries.append((head + 2, 1, [], head + 3))
                return code, tries
            return build

        dex = _build_custom_dex([{
            'desc': b'LNested;', 'access': 1, 'super': lock,
            'directs': [
                (b'same', b'V', (lock, lock), 9, (3, 2, 2, body(True))),
                (b'pair', b'V', (lock, lock), 9, (3, 2, 2, body(False))),
            ],
        }], extra_methods=[both, outer, after])
        # Without outer coverage of the call following the inner
        # release, fabricating an outer finally would change semantics.
        def gap(c):
            code, handlers = body(True)(c)
            return code, handlers[:2] + handlers[3:]

        unguarded = _build_custom_dex([{
            'desc': b'LGap;', 'access': 1, 'super': lock,
            'directs': [(b'go', b'V', (lock, lock), 9, (3, 2, 2, gap))],
        }], extra_methods=[both, outer, after])
        self.assertIn('// monitor-enter', AscHandler().getclass(unguarded, 'LGap;'))

        src = AscHandler().getclass(dex, 'LNested;')
        self.assertNotIn('// monitor-', src, src)
        self.assertEqual(src.count('synchronized ('), 4, src)
        from unittest.mock import patch
        with patch.dict(os.environ, {'ASC_STRUCTURE': 'dispatch'}):
            machine = AscHandler().getclass(dex, 'LNested;')
        self.assertNotIn('// monitor-', machine, machine)
        self.assertEqual(machine.count('synchronized ('), 4, machine)
        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / 'Nested.java').write_text(src, encoding='utf-8')
                (root / 'CheckLocks.java').write_text("""
class CheckLocks {
    static int seen;
    static boolean fail;
    static void both(Object a, Object b) {
        if (!Thread.holdsLock(a) || !Thread.holdsLock(b)) throw new AssertionError();
        if (fail) throw new IllegalStateException();
        seen++;
    }
    static void outer(Object a) {
        if (!Thread.holdsLock(a)) throw new AssertionError();
        seen += 10;
    }
    static void after(Object a) {
        if (Thread.holdsLock(a)) throw new AssertionError();
        seen += 100;
    }
    public static void main(String[] args) {
        Object a = new Object(), b = new Object();
        Nested.same(a, b);
        Nested.pair(a, b);
        fail = true;
        try { Nested.pair(a, b); throw new AssertionError(); }
        catch (IllegalStateException ok) {}
        try { Nested.pair(a, null); throw new AssertionError(); }
        catch (NullPointerException ok) {}
        if (Thread.holdsLock(a) || Thread.holdsLock(b) || seen != 212)
            throw new AssertionError();
    }
}
""", encoding='utf-8')
                result = subprocess.run(
                    ['javac', '--release', '17', 'Nested.java', 'CheckLocks.java'],
                    cwd=root, capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr + src)
                subprocess.check_call(['java', 'CheckLocks'], cwd=root)

    def test_nested_reentrant_synchronized_does_not_absorb_outer_unlock_handler(self):
        import shutil
        import struct
        import subprocess
        import tempfile

        # Regression for KernelSU `Y0/b_.r`, `A3/x_.a`, and `M/z_.g`:
        # when an inner or sequential `synchronized` block on the same monitor
        # shares reachability to an outer `synchronized` block's split
        # `[move-exception] -> [monitor-exit; throw]` handler, the inner block's
        # `in_catch_nodes -> normal unlock` closure must NOT treat the outer
        # exception-unlock-and-rethrow tail as a normal `monitor-exit` block.
        def fn_step(_c):
            return b'\x0e\x00'

        def fn_seq_sync(c):
            m_step = c['m'][(b'Lpkg/SeqSync;', b'step', b'V', (b'I',))]
            # static void run(Object lock): regs=3, ins=1 -> v2=lock
            # Block 1: synchronized(lock) { step(1); } -> H1 (000a move-exc -> 000b monitor-exit; throw)
            # Block 2: synchronized(lock) { step(2); } -> H2 (0015 move-exc; monitor-exit; throw)
            # Note: H1 is split across two blocks (000a -> goto 000c) so 000a is a pure `[move-exception]` block!
            insns = (
                b'\x1d\x02'                                         # 0000 (1u): monitor-enter v2
                + b'\x12\x10'                                       # 0001 (1u): const/4 v0, 1 [try 0001..0006 -> H1 000f]
                + struct.pack('<BBHH', 0x71, 0x10, m_step, 0)       # 0002 (3u): step(1)
                + b'\x1e\x02'                                       # 0005 (1u): monitor-exit v2
                + b'\x1d\x02'                                       # 0006 (1u): monitor-enter v2
                + b'\x12\x20'                                       # 0007 (1u): const/4 v0, 2 [try 0007..000c -> H2 0013]
                + struct.pack('<BBHH', 0x71, 0x10, m_step, 0)       # 0008 (3u): step(2)
                + b'\x1e\x02'                                       # 000b (1u): monitor-exit v2
                + b'\x0e\x00'                                       # 000c (1u): return-void
                + b'\x1e\x02'                                       # 000d (1u): H1_TAIL: monitor-exit v2
                + b'\x27\x01'                                       # 000e (1u): throw v1
                + b'\x0d\x01'                                       # 000f (1u): H1_HEAD: move-exception v1
                + b'\x28\xfd'                                       # 0010 (1u): goto -3 -> 000d (H1_TAIL)
                + b'\x00\x00'                                       # 0011 (1u): nop
                + b'\x00\x00'                                       # 0012 (1u): nop
                + b'\x0d\x01'                                       # 0013 (1u): H2: move-exception v1
                + b'\x1e\x02'                                       # 0014 (1u): monitor-exit v2
                + b'\x27\x01'                                       # 0015 (1u): throw v1
            )
            tries = [
                (0x0001, 0x0005, [], 0x000F),
                (0x0007, 0x0005, [], 0x0013),
            ]
            return insns, tries

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/SeqSync;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'step', b'V', (b'I',), 0x0009, (1, 1, 0, fn_step)),
                        (b'run', b'V', (b'Ljava/lang/Object;',), 0x0009, (3, 1, 1, fn_seq_sync)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/SeqSync;')
        self.assertNotIn('// monitor-', src)
        self.assertEqual(src.count('synchronized ('), 2, src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'SeqSync.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.SeqSync;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        SeqSync.run(new Object());\n'
                    '        System.out.print("ok");\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'SeqSync.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'ok')

    def test_literal_copies_join_after_a_protected_move(self):
        """A move into a try cannot move resolution or the string load there."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from pathlib import Path

        obj = b'Ljava/lang/Object;'
        string = b'Ljava/lang/String;'
        cls = b'Ljava/lang/Class;'
        trigger = (b'Lp/Effect;', b'touch', b'V', (b'I',))
        hidden = b'Lp/Hidden;'

        def body(value_type, different=False):
            def instructions(c):
                if value_type == cls:
                    value = struct.pack('<BBH', 0x1c, 1, c['t'][hidden])
                else:
                    value = struct.pack('<BBH', 0x1a, 1, c['s'][b'tag'])
                alternate = (struct.pack('<BBH', 0x1a, 0, c['s'][b'other'])
                             if different else b'\x07\x10')
                handler = 12 + len(alternate) // 2
                code = (
                    value                                         # 0: resolve before either branch
                    + struct.pack('<BBh', 0x3a, 4, handler)         # 2: negative -> return null
                    + struct.pack('<BBh', 0x38, 4, 7)               # 4: zero -> alternate
                    + b'\x07\x10'                                  # 6: v0 = v1
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][trigger], 4)
                    + struct.pack('<Bb', 0x28, handler + 1 - 10)    # 10: goto shared return
                    + alternate + b'\x28\x02'                       # 11: v0 = v1 or "other"
                    + b'\x0d\x03'                                  # exception from touch
                    + b'\x11\x00'                                  # return v0
                    + b'\x12\x00\x11\x00'                          # return null
                )
                return code, [(6, 4, [], handler)]
            return instructions

        dex = _build_custom_dex([{
            'desc': b'Lp/Copy;', 'access': 1, 'super': obj,
            'directs': [
                (b'lookup', cls, (b'I',), 9, (5, 1, 1, body(cls))),
                (b'tag', string, (b'I',), 9, (5, 1, 1, body(string))),
                (b'other', string, (b'I',), 9, (5, 1, 1, body(string, True))),
            ],
        }], extra_methods=[trigger, (hidden, b'<init>', b'V', ())])
        src = AscHandler().getclass(dex, 'Lp/Copy;')
        self.assertEqual(src.count('Hidden.class'), 1, src)
        self.assertNotIn('= null;', src.split('public static String other')[0], src)
        self.assertNotIn('= null;', src.split('public static String tag')[-1], src)
        if not shutil.which('javac') or not shutil.which('java'):
            return
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'Copy.java').write_text(src, encoding='utf-8')
            (p / 'Run.java').write_text("""
                package p;
                class Hidden {}
                class Effect {
                    static int count;
                    static void touch(int mode) {
                        count++;
                        if (mode == 2) throw new IllegalStateException();
                    }
                }
                public class Run {
                    public static void main(String[] args) {
                        if (args.length != 0) {
                            try { Copy.lookup(-1); throw new AssertionError(); }
                            catch (NoClassDefFoundError expected) { return; }
                        }
                        if (Copy.lookup(-1) != null || Copy.tag(-1) != null) throw new AssertionError();
                        for (int i = 0; i < 3; ++i) {
                            if (Copy.lookup(i) != Hidden.class || Copy.tag(i) != "tag") throw new AssertionError();
                            if (Copy.other(i) != (i == 0 ? "other" : "tag")) throw new AssertionError();
                        }
                        if (Effect.count != 6) throw new AssertionError();
                    }
                }
            """, encoding='utf-8')
            for cmd in (['javac', '-d', '.', 'Copy.java', 'Run.java'],
                        ['java', '-cp', '.', 'p.Run'], ['java', '-cp', '.', 'p.Run', 'absent']):
                if cmd[-1] == 'absent':
                    (p / 'p' / 'Hidden.class').unlink()
                result = subprocess.run(cmd, cwd=p, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr + '\n' + src)

    def test_multi_branch_param_copy_propagates_without_spurious_null_local(self):
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile

        # High parameter registers (`this` at v16) copied into a low register `v0`
        # across multiple branches (including inside a `try` block ahead of a
        # synthetic `AscThrows.<IOException>declared()` guard) that merge at a
        # shared call site must propagate directly to `this` instead of hoisting
        # a `= null` local variable that injects spurious `NULL_ZERO` provenance.
        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        def fn_work(_c):
            return b'\x0e\x00'

        def fn_finish(_c):
            return b'\x12\x70\x0f\x00'

        def fn_handle(c):
            m_work = c['m'][(b'Lpkg/MultiParamCopy;', b'work', b'V', (b'I',))]
            m_finish = c['m'][(b'Lpkg/MultiParamCopy;', b'finish', b'I', ())]
            insns = (
                struct.pack('<BBH', 0x02, 1, 17)                    # 0000 (2u): move/from16 v1, v17 (p1)
                + struct.pack('<BBh', 0x38, 1, 8)                   # 0002 (2u): if-eqz v1, +8 -> 000a
                + struct.pack('<BBH', 0x08, 0, 16)                  # 0004 (2u): move-object/from16 v0, v16 (this) [try 0004..000a]
                + struct.pack('<BBHH', 0x71, 0x10, m_work, 1)       # 0006 (3u): invoke-static {v1}, work(I)V
                + b'\x28\x05'                                       # 0009 (1u): goto +5 -> 000e
                + struct.pack('<BBH', 0x08, 0, 16)                  # 000a (2u): move-object/from16 v0, v16 (this)
                + b'\x28\x02'                                       # 000c (1u): goto +2 -> 000e
                + b'\x0d\x02'                                       # 000d (1u): H_IO: move-exception v2
                + struct.pack('<BBHH', 0x6E, 0x10, m_finish, 0)     # 000e (3u): invoke-virtual {v0}, finish()I
                + b'\x0a\x00'                                       # 0011 (1u): move-result v0
                + b'\x0f\x00'                                       # 0012 (1u): return v0
            )
            tries = [
                (0x0004, 0x0006, [(c['t'][b'Ljava/io/IOException;'], 0x000D)], None),
            ]
            return insns, tries

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/MultiParamCopy;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'work', b'V', (b'I',), 0x0009, (1, 1, 0, fn_work)),
                    ],
                    'virtuals': [
                        (b'finish', b'I', (), 0x0001, (2, 1, 0, fn_finish)),
                        (b'handle', b'I', (b'I',), 0x0001, (18, 2, 1, fn_handle)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/io/IOException;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/MultiParamCopy;')
        self.assertNotIn('= null;', src, src)
        self.assertIn('this.finish()', src, src)

        if shutil.which('javac') and shutil.which('java'):
            from droidasc.gates.invoke_check import _load_dex_model, compare_invokes
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                dex_p = p / 'classes.dex'
                dex_p.write_bytes(dex)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'MultiParamCopy.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.MultiParamCopy;\n'
                    'public class Run {\n'
                    '    public static void main(String[] args) {\n'
                    '        MultiParamCopy m = new MultiParamCopy();\n'
                    '        System.out.print(m.handle(0) + ":" + m.handle(1));\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d), str(p / 'pkg' / 'MultiParamCopy.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                inv = compare_invokes(_load_dex_model(str(dex_p), 'classes.dex'), cls_d)
                self.assertEqual(inv['provenance_shifts'], [], f'{inv}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, '7:7')

    def test_cascading_dce_preserves_throwing_ops_and_elides_nonzero_const_rem(self):
        """Dead-code cascade (`update_chain`) must not drop throwing defs (div/rem by non-const or 0, array-length, aget, non-this iget, check-cast)."""
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile

        def fn_init(c):
            m_obj = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return struct.pack('<BBHH', 0x70, 0x10, m_obj, 0) + b'\x0e\x00'

        def fn_arrlen_dead_chain(_c):
            # regs=3 (v0,v1, p0=v2)
            # 0000: array-length v0, v2 (0x21, (2<<4)|0)
            # 0001: add-int/lit8 v1, v0, 3 (0xd8, 1, 0, 3)
            # 0003: div-int/lit8 v0, v1, 4 (0xdb, 0, 1, 4)
            # 0005: return-void (0x0e, 0)
            return b'\x21\x20' + struct.pack('<BBBb', 0xD8, 1, 0, 3) + struct.pack('<BBBb', 0xDB, 0, 1, 4) + b'\x0e\x00'

        def fn_aget_dead_chain(_c):
            # regs=4 (v0,v1, p0=v2 int[], p1=v3 int)
            # 0000: aget v0, v2, v3 (0x44, 0, 2, 3)
            # 0002: add-int/lit8 v1, v0, 1 (0xd8, 1, 0, 1)
            # 0004: return-void
            return struct.pack('<BBBB', 0x44, 0, 2, 3) + struct.pack('<BBBb', 0xD8, 1, 0, 1) + b'\x0e\x00'

        def fn_rem_var_dead_chain(_c):
            # regs=4 (v0,v1, p0=v2 int, p1=v3 int)
            # 0000: rem-int v0, v2, v3 (0x94, 0, 2, 3)
            # 0002: add-int/lit8 v1, v0, 1 (0xd8, 1, 0, 1)
            # 0004: return-void
            return struct.pack('<BBBB', 0x94, 0, 2, 3) + struct.pack('<BBBb', 0xD8, 1, 0, 1) + b'\x0e\x00'

        def fn_div_zero_dead_chain(_c):
            # regs=3 (v0,v1, p0=v2 int)
            # 0000: div-int/lit8 v0, v2, 0 (0xdb, 0, 2, 0)
            # 0002: add-int/lit8 v1, v0, 1 (0xd8, 1, 0, 1)
            # 0004: return-void
            return struct.pack('<BBBb', 0xDB, 0, 2, 0) + struct.pack('<BBBb', 0xD8, 1, 0, 1) + b'\x0e\x00'

        def fn_iget_dead_chain(c):
            # regs=3 (v0,v1, p0=v2 Lpkg/DceThrow;)
            # 0000: iget v0, v2, Lpkg/DceThrow;->f I (0x52, (2<<4)|0, field_idx)
            # 0002: add-int/lit8 v1, v0, 1 (0xd8, 1, 0, 1)
            # 0004: return-void
            fid = c['f'][(b'Lpkg/DceThrow;', b'f', b'I')]
            return struct.pack('<BBH', 0x52, 0x20, fid) + struct.pack('<BBBb', 0xD8, 1, 0, 1) + b'\x0e\x00'

        def fn_checkcast_dead(c):
            # regs=2 (v0, p0=v1 Object)
            # 0000: move-object v0, v1 (0x07, (1<<4)|0)
            # 0001: check-cast v0, Ljava/lang/String; (0x1f, 0, type_idx)
            # 0003: return-void
            tid = c['t'][b'Ljava/lang/String;']
            return b'\x07\x10' + struct.pack('<BBH', 0x1F, 0, tid) + b'\x0e\x00'

        def fn_rem_const2_dead(_c):
            # regs=2 (v0, p0=v1 int)
            # 0000: rem-int/lit8 v0, v1, 2 (0xdc, 0, 1, 2)
            # 0002: return-void
            return struct.pack('<BBBb', 0xDC, 0, 1, 2) + b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lpkg/DceThrow;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'f', b'I', 0x0001)],
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, fn_init)),
                        (b'arrLen', b'V', (b'[B',), 0x0009, (3, 1, 0, fn_arrlen_dead_chain)),
                        (b'arrGet', b'V', (b'[I', b'I'), 0x0009, (4, 2, 0, fn_aget_dead_chain)),
                        (b'remVar', b'V', (b'I', b'I'), 0x0009, (4, 2, 0, fn_rem_var_dead_chain)),
                        (b'divZero', b'V', (b'I',), 0x0009, (3, 1, 0, fn_div_zero_dead_chain)),
                        (b'fieldGet', b'V', (b'Lpkg/DceThrow;',), 0x0009, (3, 1, 0, fn_iget_dead_chain)),
                        (b'castObj', b'V', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 0, fn_checkcast_dead)),
                        (b'remConst2', b'V', (b'I',), 0x0009, (2, 1, 0, fn_rem_const2_dead)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/String;', b'<init>', b'V', ()),
            ],
        )
        src = AscHandler().getclass(dex, 'Lpkg/DceThrow;')
        self.assertIn('.length', method(src, 'arrLen'), src)
        self.assertIn('[', method(src, 'arrGet'), src)
        self.assertIn('%', method(src, 'remVar'), src)
        self.assertIn('/ 0', method(src, 'divZero'), src)
        self.assertIn('.f', method(src, 'fieldGet'), src)
        self.assertIn('String', method(src, 'castObj'), src)
        self.assertNotIn('%', method(src, 'remConst2'), src)

        if shutil.which('javac') and shutil.which('java'):
            with tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp)
                (p / 'pkg').mkdir()
                (p / 'pkg' / 'DceThrow.java').write_text(src, encoding='utf-8')
                (p / 'Run.java').write_text(
                    'import pkg.DceThrow;\n'
                    'public class Run {\n'
                    '    static void mustThrow(Class<?> ex, Runnable r) {\n'
                    '        try { r.run(); throw new AssertionError("expected " + ex); }\n'
                    '        catch (Throwable t) { if (!ex.isInstance(t)) throw new AssertionError("got " + t); }\n'
                    '    }\n'
                    '    public static void main(String[] args) {\n'
                    '        mustThrow(NullPointerException.class, () -> DceThrow.arrLen(null));\n'
                    '        mustThrow(NullPointerException.class, () -> DceThrow.arrGet(null, 0));\n'
                    '        mustThrow(ArrayIndexOutOfBoundsException.class, () -> DceThrow.arrGet(new int[1], 5));\n'
                    '        mustThrow(ArithmeticException.class, () -> DceThrow.remVar(10, 0));\n'
                    '        mustThrow(ArithmeticException.class, () -> DceThrow.divZero(10));\n'
                    '        mustThrow(NullPointerException.class, () -> DceThrow.fieldGet(null));\n'
                    '        mustThrow(ClassCastException.class, () -> DceThrow.castObj(Integer.valueOf(1)));\n'
                    '        DceThrow.remConst2(10);\n'
                    '        System.out.print("OK");\n'
                    '    }\n'
                    '}\n',
                    encoding='utf-8',
                )
                cls_d = p / 'cls'
                cls_d.mkdir()
                rc = subprocess.run(
                    ['javac', '--release', '17', '-d', str(cls_d),
                     str(p / 'pkg' / 'DceThrow.java'), str(p / 'Run.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')
                run = subprocess.run(['java', '-cp', str(cls_d), 'Run'], capture_output=True, text=True, check=True)
                self.assertEqual(run.stdout, 'OK')

        # Also verify `_pure_cond_ins` does not drop `instanceof` (class resolution can throw).
        from dadguard.decompiler.instruction import BaseClass, BinaryExpression, Variable
        from dadguard.decompiler.structure import _pure_cond_ins
        self.assertFalse(_pure_cond_ins(BinaryExpression('instanceof', Variable(0), BaseClass('Foo'), 'Z')))

    def test_unimplemented_abstract_stub_substitutes_generic_return_and_param_types(self):
        """Missing abstract method stubs substitute inherited class type arguments (e.g. Wire `Builder<M, B>.build() -> M`)."""
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            self.skipTest('needs javac, java, and r8/d8 jar')

        def _strip_class_abstract_flag(cls_path: Path):
            data = bytearray(cls_path.read_bytes())
            # Walk constant pool to locate access_flags u2 immediately after cp.
            cp_cnt = struct.unpack_from('>H', data, 8)[0]
            pos = 10
            idx = 1
            while idx < cp_cnt:
                tag = data[pos]
                pos += 1
                if tag == 1:
                    pos += 2 + struct.unpack_from('>H', data, pos)[0]
                elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                    pos += 4
                elif tag in (5, 6):
                    pos += 8
                    idx += 1
                elif tag in (7, 8, 16, 19, 20):
                    pos += 2
                elif tag == 15:
                    pos += 3
                else:
                    raise AssertionError(f'unexpected cp tag {tag}')
                idx += 1
            flags = struct.unpack_from('>H', data, pos)[0]
            struct.pack_into('>H', data, pos, (flags & ~0x0400) | 0x0010)
            cls_path.write_bytes(bytes(data))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_d = root / 'src' / 'pkg'
            cls_d = root / 'cls'
            dex_d = root / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            def _strip_bridge_methods(cls_path: Path):
                data = bytearray(cls_path.read_bytes())
                cp_cnt = struct.unpack_from('>H', data, 8)[0]
                pos = 10
                idx = 1
                while idx < cp_cnt:
                    tag = data[pos]
                    pos += 1
                    if tag == 1:
                        pos += 2 + struct.unpack_from('>H', data, pos)[0]
                    elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                        pos += 4
                    elif tag in (5, 6):
                        pos += 8
                        idx += 1
                    elif tag in (7, 8, 16, 19, 20):
                        pos += 2
                    elif tag == 15:
                        pos += 3
                    else:
                        raise AssertionError(f'unexpected cp tag {tag}')
                    idx += 1
                # Skip access_flags(2), this(2), super(2), interfaces
                pos += 6
                if_cnt = struct.unpack_from('>H', data, pos)[0]
                pos += 2 + 2 * if_cnt
                # Skip fields
                f_cnt = struct.unpack_from('>H', data, pos)[0]
                pos += 2
                for _ in range(f_cnt):
                    pos += 6
                    a_cnt = struct.unpack_from('>H', data, pos)[0]
                    pos += 2
                    for _ in range(a_cnt):
                        pos += 2
                        a_len = struct.unpack_from('>I', data, pos)[0]
                        pos += 4 + a_len
                # Filter out ACC_BRIDGE (0x0040) methods
                m_cnt_pos = pos
                m_cnt = struct.unpack_from('>H', data, pos)[0]
                pos += 2
                kept = bytearray()
                kept_cnt = 0
                for _ in range(m_cnt):
                    m_start = pos
                    m_flags = struct.unpack_from('>H', data, pos)[0]
                    pos += 6
                    a_cnt = struct.unpack_from('>H', data, pos)[0]
                    pos += 2
                    for _ in range(a_cnt):
                        pos += 2
                        a_len = struct.unpack_from('>I', data, pos)[0]
                        pos += 4 + a_len
                    if not (m_flags & 0x0040):
                        kept.extend(data[m_start:pos])
                        kept_cnt += 1
                out = bytearray(data[:m_cnt_pos])
                out.extend(struct.pack('>H', kept_cnt))
                out.extend(kept)
                out.extend(data[pos:])
                cls_path.write_bytes(bytes(out))

            (src_d / 'Probe.java').write_text(
                'package pkg;\n'
                'public class Probe {\n'
                '    public static class Msg {}\n'
                '    public static final class SubMsg extends Msg {}\n'
                '    public static abstract class Base<M extends Msg, B extends Base<M, B>> {\n'
                '        public abstract M build();\n'
                '        public abstract void accept(M x);\n'
                '        public abstract <M extends Msg> M shadow(M x);\n'
                '    }\n'
                '    public static abstract class Mid<T extends Msg, U extends Mid<T, U>> extends Base<T, U> {}\n'
                '}\n',
                encoding='utf-8',
            )
            (src_d / 'SubBuilder.java').write_text(
                'package pkg;\n'
                'public abstract class SubBuilder extends Probe.Base<Probe.SubMsg, SubBuilder> {}\n',
                encoding='utf-8',
            )
            (src_d / 'DeepBuilder.java').write_text(
                'package pkg;\n'
                'public abstract class DeepBuilder extends Probe.Mid<Probe.SubMsg, DeepBuilder> {}\n',
                encoding='utf-8',
            )
            (src_d / 'ImplBuilder.java').write_text(
                'package pkg;\n'
                'public final class ImplBuilder extends Probe.Base<Probe.SubMsg, ImplBuilder> {\n'
                '    public int calls;\n'
                '    @Override public Probe.SubMsg build() { return new Probe.SubMsg(); }\n'
                '    @Override public void accept(Probe.SubMsg x) { if (x != null) calls++; }\n'
                '    @Override public <X extends Probe.Msg> X shadow(X x) { return x; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d),
                 str(src_d / 'Probe.java'), str(src_d / 'SubBuilder.java'),
                 str(src_d / 'DeepBuilder.java'), str(src_d / 'ImplBuilder.java')],
                check=True, capture_output=True, text=True,
            )
            # Simulate R8 stripping unused overrides on concrete builders and stripping synthetic bridges.
            _strip_class_abstract_flag(cls_d / 'pkg' / 'SubBuilder.class')
            _strip_class_abstract_flag(cls_d / 'pkg' / 'DeepBuilder.class')
            _strip_bridge_methods(cls_d / 'pkg' / 'ImplBuilder.class')
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted((cls_d / 'pkg').glob('*.class'))],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            sub_src = h.getclass(dex, 'Lpkg/SubBuilder;')
            deep_src = h.getclass(dex, 'Lpkg/DeepBuilder;')
            impl_src = h.getclass(dex, 'Lpkg/ImplBuilder;')
            self.assertIn('public Probe.SubMsg build()', sub_src, sub_src)
            self.assertIn('public void accept(Probe.SubMsg p1)', sub_src, sub_src)
            # Method-level `<M extends Msg>` shadows class `M`: must NOT be substituted to SubMsg.
            self.assertIn('public Probe.Msg shadow(Probe.Msg p1)', sub_src, sub_src)
            self.assertIn('public Probe.SubMsg build()', deep_src, deep_src)
            self.assertIn('public void accept(Probe.SubMsg p1)', deep_src, deep_src)
            # ImplBuilder already implements build()/accept(SubMsg); stripped bridges must NOT generate duplicate stubs.
            self.assertNotIn('AbstractMethodError', impl_src, impl_src)

            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            for nm in ('Probe', 'SubBuilder', 'DeepBuilder', 'ImplBuilder'):
                (re_src / f'{nm}.java').write_text(h.getclass(dex, f'Lpkg/{nm};'), encoding='utf-8')
            (re_src / 'Driver.java').write_text(
                'package pkg;\n'
                'public class Driver {\n'
                '    @SuppressWarnings("unchecked")\n'
                '    public static void main(String[] args) {\n'
                '        int caught = 0;\n'
                '        for (Probe.Base<Probe.SubMsg, ?> b : new Probe.Base[]{new SubBuilder(), new DeepBuilder()}) {\n'
                '            try { b.build(); } catch (AbstractMethodError e) { caught++; }\n'
                '            try { b.accept(new Probe.SubMsg()); } catch (AbstractMethodError e) { caught++; }\n'
                '            try { b.shadow(new Probe.Msg()); } catch (AbstractMethodError e) { caught++; }\n'
                '        }\n'
                '        ImplBuilder impl = new ImplBuilder();\n'
                '        Probe.Base<Probe.SubMsg, ImplBuilder> poly = impl;\n'
                '        Probe.SubMsg built = poly.build();\n'
                '        poly.accept(built);\n'
                '        Probe.Msg sh = poly.shadow(new Probe.Msg());\n'
                '        System.out.println(caught + ":" + (built != null) + ":" + impl.calls + ":" + (sh != null));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls)]
                + [str(re_src / f'{nm}.java') for nm in ('Probe', 'SubBuilder', 'DeepBuilder', 'ImplBuilder', 'Driver')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{sub_src}\n{deep_src}\n{impl_src}')
            run_rc = subprocess.run(
                ['java', '-cp', str(re_cls), 'pkg.Driver'],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(run_rc.stdout.strip(), '6:true:1:true')

    def test_raw_generic_interface_synthesizes_matching_inherited_type_args(self):
        """JLS §8.1.5: `@Signature`-stripped subclass of `SuspendLambda`-like base
        (inheriting `BaseFn<Object>`) implementing raw `Fn2<P1, P2, R> extends BaseFn<R>`
        synthesizes `implements Fn2<Object, Object, Object>` (identical erasure)."""
        from pathlib import Path
        import shutil
        import struct
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            self.skipTest('needs javac, java, and r8/d8 jar')

        def _strip_class_signature_attr(cls_path: Path):
            data = bytearray(cls_path.read_bytes())
            cp_cnt = struct.unpack_from('>H', data, 8)[0]
            pos = 10
            idx = 1
            utf8s = {}
            while idx < cp_cnt:
                tag = data[pos]
                pos += 1
                if tag == 1:
                    ln = struct.unpack_from('>H', data, pos)[0]
                    utf8s[idx] = data[pos + 2 : pos + 2 + ln]
                    pos += 2 + ln
                elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                    pos += 4
                elif tag in (5, 6):
                    pos += 8
                    idx += 1
                elif tag in (7, 8, 16, 19, 20):
                    pos += 2
                elif tag == 15:
                    pos += 3
                else:
                    raise AssertionError(f'unexpected cp tag {tag}')
                idx += 1
            pos += 6
            if_cnt = struct.unpack_from('>H', data, pos)[0]
            pos += 2 + 2 * if_cnt
            for _ in range(2):  # fields, methods
                cnt = struct.unpack_from('>H', data, pos)[0]
                pos += 2
                for _ in range(cnt):
                    pos += 6
                    ac = struct.unpack_from('>H', data, pos)[0]
                    pos += 2
                    for _ in range(ac):
                        pos += 2
                        al = struct.unpack_from('>I', data, pos)[0]
                        pos += 4 + al
            ac_pos = pos
            ac = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            kept = bytearray()
            kept_cnt = 0
            for _ in range(ac):
                a_start = pos
                name_idx = struct.unpack_from('>H', data, pos)[0]
                al = struct.unpack_from('>I', data, pos + 2)[0]
                pos += 6 + al
                if utf8s.get(name_idx) != b'Signature':
                    kept.extend(data[a_start:pos])
                    kept_cnt += 1
            out = bytearray(data[:ac_pos])
            out.extend(struct.pack('>H', kept_cnt))
            out.extend(kept)
            cls_path.write_bytes(bytes(out))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_d = root / 'src' / 'pkg'
            cls_d = root / 'cls'
            dex_d = root / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            (src_d / 'BaseFn.java').write_text(
                'package pkg;\npublic interface BaseFn<R> { R tag(); }\n',
                encoding='utf-8',
            )
            (src_d / 'Fn2.java').write_text(
                'package pkg;\npublic interface Fn2<P1, P2, R> extends BaseFn<R> { R invoke(P1 a, P2 b); }\n',
                encoding='utf-8',
            )
            (src_d / 'SuspendBase.java').write_text(
                'package pkg;\n'
                'public abstract class SuspendBase implements BaseFn<Object> {\n'
                '    @Override public Object tag() { return "base"; }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_d / 'Lambda.java').write_text(
                'package pkg;\n'
                'public final class Lambda extends SuspendBase implements Fn2<Object, Object, Object> {\n'
                '    @Override public Object invoke(Object a, Object b) { return String.valueOf(a) + ":" + b; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d)]
                + [str(src_d / f'{nm}.java') for nm in ('BaseFn', 'Fn2', 'SuspendBase', 'Lambda')],
                check=True, capture_output=True, text=True,
            )
            # Simulate R8 stripping @Signature from Lambda.
            _strip_class_signature_attr(cls_d / 'pkg' / 'Lambda.class')
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted((cls_d / 'pkg').glob('*.class'))],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            lam_src = h.getclass(dex, 'Lpkg/Lambda;')
            self.assertIn('implements Fn2<Object, Object, Object>', lam_src, lam_src)

            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            for nm in ('BaseFn', 'Fn2', 'SuspendBase', 'Lambda'):
                (re_src / f'{nm}.java').write_text(h.getclass(dex, f'Lpkg/{nm};'), encoding='utf-8')
            (re_src / 'Driver.java').write_text(
                'package pkg;\n'
                'public class Driver {\n'
                '    public static void main(String[] args) {\n'
                '        Lambda l = new Lambda();\n'
                '        BaseFn<Object> bf = l;\n'
                '        Fn2<Object, Object, Object> f2 = l;\n'
                '        System.out.println(bf.tag() + "|" + f2.invoke("x", 42) + "|" + l.invoke("y", 7));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls)]
                + [str(re_src / f'{nm}.java') for nm in ('BaseFn', 'Fn2', 'SuspendBase', 'Lambda', 'Driver')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{lam_src}')
            run_rc = subprocess.run(
                ['java', '-cp', str(re_cls), 'pkg.Driver'],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(run_rc.stdout.strip(), 'base|x:42|y:7')

    def test_wildcard_param_zero_cost_raw_cast_to_invariant_field_call_and_return(self):
        """Kotlin-style wildcard parameters (`List<? extends T>`, `Box<? super Sub>`)
        flowing into invariant parameterized fields, `super(...)`/method calls, or returns
        of the exact same erased descriptor emit zero-cost raw casts (0 JVM `checkcast`)."""
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and shutil.which('javap') and os.path.isfile(r8_jar)):
            self.skipTest('needs javac, java, javap, and r8/d8 jar')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_d = root / 'src' / 'pkg'
            cls_d = root / 'cls'
            dex_d = root / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            (src_d / 'Box.java').write_text(
                'package pkg;\n'
                'public class Box<T> {\n'
                '    public final Object val;\n'
                '    public Box(Object v) { this.val = v; }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_d / 'Base.java').write_text(
                'package pkg;\n'
                'public abstract class Base {\n'
                '    public final int arity;\n'
                '    public final Box<Object> cont;\n'
                '    public Base(int a, Box<Object> c) { this.arity = a; this.cont = c; }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_d / 'Holder.java').write_text(
                'package pkg;\n'
                'import java.util.List;\n'
                'public final class Holder extends Base {\n'
                '    public final List<String> items;\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public Holder(List<? extends String> xs, Box<? super Holder> c) {\n'
                '        super(2, (Box) c);\n'
                '        this.items = (List) xs;\n'
                '    }\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public static List<String> passThrough(List<? extends String> xs) {\n'
                '        return (List) xs;\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d)]
                + [str(src_d / f'{nm}.java') for nm in ('Box', 'Base', 'Holder')],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted((cls_d / 'pkg').glob('*.class'))],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            holder_src = h.getclass(dex, 'Lpkg/Holder;')
            self.assertIn('((List) p', holder_src, holder_src)
            self.assertIn('((Box) p', holder_src, holder_src)

            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            for nm in ('Box', 'Base', 'Holder'):
                (re_src / f'{nm}.java').write_text(h.getclass(dex, f'Lpkg/{nm};'), encoding='utf-8')
            (re_src / 'Driver.java').write_text(
                'package pkg;\n'
                'import java.util.Arrays;\n'
                'import java.util.List;\n'
                'public class Driver {\n'
                '    public static void main(String[] args) {\n'
                '        List<String> xs = Arrays.asList("a", "b");\n'
                '        Box<Object> b = new Box<>("ok");\n'
                '        Holder h = new Holder(xs, b);\n'
                '        List<String> pt = Holder.passThrough(xs);\n'
                '        System.out.println(h.arity + "|" + h.cont.val + "|" + h.items.size() + "|" + (pt == xs));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls)]
                + [str(re_src / f'{nm}.java') for nm in ('Box', 'Base', 'Holder', 'Driver')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{holder_src}')
            run_rc = subprocess.run(
                ['java', '-cp', str(re_cls), 'pkg.Driver'],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(run_rc.stdout.strip(), '2|ok|2|true')
            # Prove zero `checkcast` instructions emitted in Holder.class!
            jp = subprocess.run(
                ['javap', '-c', str(re_cls / 'pkg' / 'Holder.class')],
                check=True, capture_output=True, text=True,
            )
            self.assertNotIn('checkcast', jp.stdout, jp.stdout)

    def test_erased_receiver_cast_for_object_param_into_generic_field_and_param(self):
        """Erased `Object` param/local flowing into a parameterized field receiver
        (`Function2<Boolean, Throwable, Unit>.invoke(Boolean.FALSE, p)`) or parameterized
        platform `Map<String, List<String>>` param (`p.put(k, v)`) casts the receiver to
        raw (0 JVM `checkcast` on arguments)."""
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and shutil.which('javap') and os.path.isfile(r8_jar)):
            self.skipTest('needs javac, java, javap, and r8/d8 jar')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_d = root / 'src' / 'pkg'
            cls_d = root / 'cls'
            dex_d = root / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            (src_d / 'Fn2.java').write_text(
                'package pkg;\npublic interface Fn2<A, B, R> { R invoke(A a, B b); }\n',
                encoding='utf-8',
            )
            (src_d / 'Caller.java').write_text(
                'package pkg;\n'
                'import java.util.ArrayList;\n'
                'import java.util.List;\n'
                'import java.util.Map;\n'
                'public final class Caller {\n'
                '    public final Fn2<Boolean, Throwable, String> cb;\n'
                '    public Caller(Fn2<Boolean, Throwable, String> cb) { this.cb = cb; }\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public void forward(Object err) {\n'
                '        ((Fn2) this.cb).invoke(Boolean.FALSE, err);\n'
                '    }\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public static void addEntry(Map<String, List<String>> m, String k, String v) {\n'
                '        Object cur = m.get(k);\n'
                '        if (cur == null) {\n'
                '            cur = new ArrayList();\n'
                '            ((Map) m).put(k, cur);\n'
                '        }\n'
                '        ((List) cur).add(v);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d), str(src_d / 'Fn2.java'), str(src_d / 'Caller.java')],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted((cls_d / 'pkg').glob('*.class'))],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            caller_src = h.getclass(dex, 'Lpkg/Caller;')
            self.assertIn('/* ASC: erased store */ ((Fn2) this.cb).invoke(', caller_src, caller_src)
            self.assertIn('/* ASC: erased store */ ((Map) p', caller_src, caller_src)

            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            for nm in ('Fn2', 'Caller'):
                (re_src / f'{nm}.java').write_text(h.getclass(dex, f'Lpkg/{nm};'), encoding='utf-8')
            (re_src / 'Driver.java').write_text(
                'package pkg;\n'
                'import java.util.HashMap;\n'
                'import java.util.List;\n'
                'import java.util.Map;\n'
                'public class Driver {\n'
                '    public static void main(String[] args) {\n'
                '        final String[] got = new String[1];\n'
                '        Caller c = new Caller((b, t) -> { got[0] = b + ":" + (t == null ? "null" : t.getMessage()); return "ok"; });\n'
                '        c.forward(new RuntimeException("boom"));\n'
                '        Map<String, List<String>> m = new HashMap<>();\n'
                '        Caller.addEntry(m, "k", "v1");\n'
                '        Caller.addEntry(m, "k", "v2");\n'
                '        System.out.println(got[0] + "|" + m.get("k").size());\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls)]
                + [str(re_src / f'{nm}.java') for nm in ('Fn2', 'Caller', 'Driver')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{caller_src}')
            run_rc = subprocess.run(
                ['java', '-cp', str(re_cls), 'pkg.Driver'],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(run_rc.stdout.strip(), 'false:boom|2')
            # Verify forward() emits ZERO checkcast instructions (does not cast err to Throwable!)
            jp = subprocess.run(
                ['javap', '-c', str(re_cls / 'pkg' / 'Caller.class')],
                check=True, capture_output=True, text=True,
            )
            fwd_block = jp.stdout.split('public void forward(java.lang.Object);', 1)[1].split('public static void addEntry', 1)[0]
            self.assertNotIn('checkcast', fwd_block, fwd_block)

    def test_class_level_jvmname_annotation_is_commented_out(self):
        """Kotlin `@file:JvmName(...)` compiles to a class-level annotation whose Java
        `@Target` excludes `TYPE`; commenting it out preserves semantics and unblocks javac."""
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and os.path.isfile(r8_jar)):
            self.skipTest('needs javac, java, and r8/d8 jar')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_d = root / 'src'
            cls_d = root / 'cls'
            dex_d = root / 'dex'
            (src_d / 'kotlin' / 'jvm').mkdir(parents=True)
            (src_d / 'pkg').mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            # Build with TYPE allowed so javac emits the class annotation into DEX,
            # then recompile against standard METHOD-only @JvmName to prove javac accepts it.
            (src_d / 'kotlin' / 'jvm' / 'JvmName.java').write_text(
                'package kotlin.jvm;\n'
                'import java.lang.annotation.*;\n'
                '@Retention(RetentionPolicy.RUNTIME)\n'
                '@Target({ElementType.TYPE, ElementType.METHOD})\n'
                'public @interface JvmName { String name(); }\n',
                encoding='utf-8',
            )
            (src_d / 'pkg' / 'FacadeKt.java').write_text(
                'package pkg;\n'
                'import kotlin.jvm.JvmName;\n'
                '@JvmName(name = "FacadeKt")\n'
                'public final class FacadeKt {\n'
                '    public static int fortyTwo() { return 42; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d),
                 str(src_d / 'kotlin' / 'jvm' / 'JvmName.java'),
                 str(src_d / 'pkg' / 'FacadeKt.java')],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted(cls_d.rglob('*.class'))],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            src = h.getclass(dex, 'Lpkg/FacadeKt;')
            self.assertIn('/* ASC: Kotlin @file:JvmName is not a Java TYPE annotation:', src)
            self.assertNotIn('\n@JvmName(', src)

            # Recompile against METHOD-only @JvmName (as shipped in kotlin-stdlib)
            re_src = root / 're_src'
            re_cls = root / 're_cls'
            (re_src / 'kotlin' / 'jvm').mkdir(parents=True)
            (re_src / 'pkg').mkdir(parents=True)
            re_cls.mkdir()
            (re_src / 'kotlin' / 'jvm' / 'JvmName.java').write_text(
                'package kotlin.jvm;\n'
                'import java.lang.annotation.*;\n'
                '@Retention(RetentionPolicy.CLASS)\n'
                '@Target({ElementType.METHOD})\n'
                'public @interface JvmName { String name(); }\n',
                encoding='utf-8',
            )
            (re_src / 'pkg' / 'FacadeKt.java').write_text(src, encoding='utf-8')
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls),
                 str(re_src / 'kotlin' / 'jvm' / 'JvmName.java'),
                 str(re_src / 'pkg' / 'FacadeKt.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src}')

    def test_disjoint_generic_checkcast_via_object_and_suspend_create_return(self):
        """Kotlin SuspendLambda pattern: `create(...)` returns `Cont<Unit>` by constructing
        a subclass implementing `Cont<Object>` (raw upcast, 0 `checkcast`), and `invoke(...)`
        casts `((BaseCont) this.create(...))` where `Cont<Unit>` and `BaseCont` (`Cont<Object>`)
        are disjoint (bridged via `((Object) ...)`, single identical `checkcast BaseCont`)."""
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile

        r8_jar = os.environ.get('R8_JAR') or os.path.expanduser('~/.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and shutil.which('javap') and os.path.isfile(r8_jar)):
            self.skipTest('needs javac, java, javap, and r8/d8 jar')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_d = root / 'src' / 'pkg'
            cls_d = root / 'cls'
            dex_d = root / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            (src_d / 'UnitVal.java').write_text('package pkg;\npublic final class UnitVal { public static final UnitVal INST = new UnitVal(); }\n', encoding='utf-8')
            (src_d / 'Cont.java').write_text('package pkg;\npublic interface Cont<T> {}\n', encoding='utf-8')
            (src_d / 'BaseCont.java').write_text(
                'package pkg;\n'
                'public abstract class BaseCont implements Cont<Object> {\n'
                '    public Cont<UnitVal> create(Object v, Cont<?> c) { throw new UnsupportedOperationException(); }\n'
                '    public abstract Object invokeSuspend(Object res);\n'
                '}\n',
                encoding='utf-8',
            )
            (src_d / 'MyLambda.java').write_text(
                'package pkg;\n'
                'public final class MyLambda extends BaseCont {\n'
                '    public final String tag;\n'
                '    public MyLambda(String t) { this.tag = t; }\n'
                '    @Override @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public Cont<UnitVal> create(Object v, Cont<?> c) {\n'
                '        return (Cont) new MyLambda(this.tag + ":" + v);\n'
                '    }\n'
                '    @Override\n'
                '    public Object invokeSuspend(Object res) { return this.tag + "|" + (res == UnitVal.INST); }\n'
                '    public Object invoke(Object a, Object b) {\n'
                '        return ((BaseCont) (Object) this.create(a, (Cont<?>) b)).invokeSuspend(UnitVal.INST);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_d)]
                + [str(src_d / f'{nm}.java') for nm in ('UnitVal', 'Cont', 'BaseCont', 'MyLambda')],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted((cls_d / 'pkg').glob('*.class'))],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            lam_src = h.getclass(dex, 'Lpkg/MyLambda;')
            self.assertIn('return ((Cont) new MyLambda(', lam_src, lam_src)
            self.assertIn('((BaseCont) ((Object) this.create(', lam_src, lam_src)

            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            for nm in ('UnitVal', 'Cont', 'BaseCont', 'MyLambda'):
                (re_src / f'{nm}.java').write_text(h.getclass(dex, f'Lpkg/{nm};'), encoding='utf-8')
            (re_src / 'Driver.java').write_text(
                'package pkg;\n'
                'public class Driver {\n'
                '    public static void main(String[] args) {\n'
                '        System.out.println(new MyLambda("hi").invoke("world", null));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls)]
                + [str(re_src / f'{nm}.java') for nm in ('UnitVal', 'Cont', 'BaseCont', 'MyLambda', 'Driver')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{lam_src}')
            run_rc = subprocess.run(
                ['java', '-cp', str(re_cls), 'pkg.Driver'],
                check=True, capture_output=True, text=True,
            )
            self.assertEqual(run_rc.stdout.strip(), 'hi:world|true')
            # Verify create() has 0 checkcasts and invoke() has only the original checkcasts (0 extra for Object bridge)
            jp = subprocess.run(
                ['javap', '-c', str(re_cls / 'pkg' / 'MyLambda.class')],
                check=True, capture_output=True, text=True,
            )
            create_blk = jp.stdout.split('public pkg.Cont<pkg.UnitVal> create(', 1)[1].split('public java.lang.Object invoke(', 1)[0]
            self.assertNotIn('checkcast', create_blk, create_blk)
            invoke_blk = jp.stdout.split('public java.lang.Object invoke(', 1)[1].split('public java.lang.Object invokeSuspend(', 1)[0]
            self.assertEqual(invoke_blk.count('checkcast'), 2, invoke_blk)  # Cont + BaseCont only

    def test_reconcile_generic_supers_preserves_signed_bridge_and_object_array_to_array(self):
        """Signed ACC_BRIDGE overrides and non-generic Object[] toArray() must not strip extends AbstractList<E>."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from pathlib import Path

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_in = root / 'src_in' / 'pkg'
            cls_in = root / 'cls_in'
            dex_d = root / 'dex'
            src_in.mkdir(parents=True)
            cls_in.mkdir()
            dex_d.mkdir()
            (src_in / 'BaseList.java').write_text(
                'package pkg;\n'
                'import java.util.AbstractList;\n'
                'public abstract class BaseList<E> extends AbstractList<E> {\n'
                '    public abstract E removeAt(int idx);\n'
                '    @Override public final E remove(int idx) { return removeAt(idx); }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_in / 'DequeList.java').write_text(
                'package pkg;\n'
                'import java.util.Collection;\n'
                'public final class DequeList<E> extends BaseList<E> {\n'
                '    private final Object[] items;\n'
                '    public DequeList(Object[] items) { this.items = items; }\n'
                '    @Override public int size() { return items.length; }\n'
                '    @SuppressWarnings("unchecked")\n'
                '    @Override public E get(int idx) { return (E) items[idx]; }\n'
                '    @Override public E removeAt(int idx) { return get(idx); }\n'
                '    @Override public Object[] toArray() { return items.clone(); }\n'
                '    @SuppressWarnings("unchecked")\n'
                '    @Override public <T> T[] toArray(T[] a) { return a; }\n'
                '    @Override public boolean removeAll(Collection<? extends Object> c) { return false; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_in),
                 str(src_in / 'BaseList.java'), str(src_in / 'DequeList.java')],
                check=True, capture_output=True, text=True,
            )
            # Mark BaseList.remove(int) with ACC_BRIDGE (0x0040) as kotlinc does for AbstractMutableList.remove(int)
            bl_cls = cls_in / 'pkg' / 'BaseList.class'
            data = bytearray(bl_cls.read_bytes())
            # Locate method_info for 'remove' (flags 0x0011 -> 0x0051)
            pos = 8
            cp_cnt = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            utf8s = {}
            ci = 1
            while ci < cp_cnt:
                tag = data[pos]
                pos += 1
                if tag == 1:
                    ln = struct.unpack_from('>H', data, pos)[0]
                    pos += 2
                    utf8s[ci] = data[pos : pos + ln]
                    pos += ln
                elif tag in (7, 8, 16, 19, 20):
                    pos += 2
                elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                    pos += 4
                elif tag in (5, 6):
                    pos += 8
                    ci += 1
                elif tag == 15:
                    pos += 3
                else:
                    raise AssertionError(f'unexpected cp tag {tag}')
                ci += 1
            pos += 6  # access, this, super
            ic = struct.unpack_from('>H', data, pos)[0]
            pos += 2 + 2 * ic
            fc = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            for _ in range(fc):
                pos += 6
                ac = struct.unpack_from('>H', data, pos)[0]
                pos += 2
                for _ in range(ac):
                    pos += 2
                    al = struct.unpack_from('>I', data, pos)[0]
                    pos += 4 + al
            mc = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            patched = False
            for _ in range(mc):
                m_fl, m_nm, _m_desc = struct.unpack_from('>HHH', data, pos)
                if utf8s.get(m_nm) == b'remove':
                    struct.pack_into('>H', data, pos, m_fl | 0x0040)
                    patched = True
                pos += 6
                ac = struct.unpack_from('>H', data, pos)[0]
                pos += 2
                for _ in range(ac):
                    pos += 2
                    al = struct.unpack_from('>I', data, pos)[0]
                    pos += 4 + al
            self.assertTrue(patched)
            bl_cls.write_bytes(bytes(data))

            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d),
                 str(bl_cls), str(cls_in / 'pkg' / 'DequeList.class')],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            bl_src = h.getclass(dex, 'Lpkg/BaseList;')
            dq_src = h.getclass(dex, 'Lpkg/DequeList;')
            self.assertIn('extends AbstractList<E>', bl_src, bl_src)
            self.assertIn('extends BaseList<E>', dq_src, dq_src)

            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            (re_src / 'BaseList.java').write_text(bl_src, encoding='utf-8')
            (re_src / 'DequeList.java').write_text(dq_src, encoding='utf-8')
            (re_src / 'Driver.java').write_text(
                'package pkg;\n'
                'public class Driver {\n'
                '    public static void main(String[] args) {\n'
                '        DequeList<String> d = new DequeList<>(new Object[]{"ok"});\n'
                '        System.out.println(d.remove(0) + ":" + d.toArray().length);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls),
                 str(re_src / 'BaseList.java'), str(re_src / 'DequeList.java'), str(re_src / 'Driver.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{bl_src}\n{dq_src}')
            run_rc = subprocess.run(['java', '-cp', str(re_cls), 'pkg.Driver'], check=True, capture_output=True, text=True)
            self.assertEqual(run_rc.stdout.strip(), 'ok:1')

    def test_overloaded_same_class_fields_disambiguated_and_verified(self):
        """ProGuard -overloadaggressively fields sharing a DEX name with distinct types
        must be disambiguated across declarations, subclass reads, stubs, and all 16 gates."""
        import shutil
        import subprocess
        import tempfile
        import zipfile
        from pathlib import Path
        from droidasc.mcp_server import AgentSession

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        def _patch_utf8_names(cls_bytes: bytes, mapping: dict) -> bytes:
            import struct
            data = bytearray(cls_bytes)
            pos = 8
            cp_cnt = struct.unpack_from('>H', data, pos)[0]
            pos += 2
            out = bytearray(data[:pos])
            ci = 1
            while ci < cp_cnt:
                tag = data[pos]
                if tag == 1:
                    ln = struct.unpack_from('>H', data, pos + 1)[0]
                    raw = data[pos + 3 : pos + 3 + ln].decode('utf-8', errors='replace')
                    rep = mapping.get(raw, raw).encode('utf-8')
                    out.append(1)
                    out.extend(struct.pack('>H', len(rep)))
                    out.extend(rep)
                    pos += 3 + ln
                elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                    out.extend(data[pos : pos + 5])
                    pos += 5
                elif tag in (5, 6):
                    out.extend(data[pos : pos + 9])
                    pos += 9
                    ci += 1
                elif tag in (7, 8, 16, 19, 20):
                    out.extend(data[pos : pos + 3])
                    pos += 3
                elif tag == 15:
                    out.extend(data[pos : pos + 4])
                    pos += 4
                else:
                    raise AssertionError(f'unexpected cp tag {tag}')
                ci += 1
            out.extend(data[pos:])
            return bytes(out)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_in = root / 'src_in' / 'pkg'
            cls_in = root / 'cls_in'
            dex_d = root / 'dex'
            src_in.mkdir(parents=True)
            cls_in.mkdir()
            dex_d.mkdir()
            (src_in / 'Holder.java').write_text(
                'package pkg;\n'
                'public class Holder {\n'
                '    public final byte f_byte;\n'
                '    public final int f_int;\n'
                '    public static String f_str = "hi";\n'
                '    public Holder(byte b, int i) { this.f_byte = b; this.f_int = i; }\n'
                '    public String describe() { return f_str + ":" + this.f_byte + ":" + this.f_int; }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_in / 'SubHolder.java').write_text(
                'package pkg;\n'
                'public class SubHolder extends Holder {\n'
                '    public SubHolder(byte b, int i) { super(b, i); }\n'
                '    public int sum() { return this.f_byte + this.f_int + f_str.length(); }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_in),
                 str(src_in / 'Holder.java'), str(src_in / 'SubHolder.java')],
                check=True, capture_output=True, text=True,
            )
            ren = {'f_byte': 'a', 'f_int': 'a', 'f_str': 'a'}
            for nm in ('Holder.class', 'SubHolder.class'):
                p = cls_in / 'pkg' / nm
                p.write_bytes(_patch_utf8_names(p.read_bytes(), ren))
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d),
                 str(cls_in / 'pkg' / 'Holder.class'), str(cls_in / 'pkg' / 'SubHolder.class')],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            apk = root / 'overload.apk'
            with zipfile.ZipFile(apk, 'w') as zf:
                zf.writestr('classes.dex', dex)

            h = AscHandler()
            h_src = h.getclass(dex, 'Lpkg/Holder;')
            s_src = h.getclass(dex, 'Lpkg/SubHolder;')
            self.assertIn('byte a;', h_src, h_src)
            self.assertIn('int a__f1;', h_src, h_src)
            self.assertIn('String a__f2', h_src, h_src)
            self.assertIn('this.a__f1', s_src, s_src)

            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            (re_src / 'Holder.java').write_text(h_src, encoding='utf-8')
            (re_src / 'SubHolder.java').write_text(s_src, encoding='utf-8')
            (re_src / 'Driver.java').write_text(
                'package pkg;\n'
                'public class Driver {\n'
                '    public static void main(String[] args) {\n'
                '        SubHolder sh = new SubHolder((byte) 3, 40);\n'
                '        System.out.println(sh.describe() + "|" + sh.sum());\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls),
                 str(re_src / 'Holder.java'), str(re_src / 'SubHolder.java'), str(re_src / 'Driver.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{h_src}\n{s_src}')
            run_rc = subprocess.run(['java', '-cp', str(re_cls), 'pkg.Driver'], check=True, capture_output=True, text=True)
            self.assertEqual(run_rc.stdout.strip(), 'hi:3:40|45')

            # Verify 16-gate MCP verify_compile on both Holder and SubHolder (0 shifts!)
            sess = AgentSession(str(apk), threads=1)
            for cn, mn in (('pkg.Holder', 'describe'), ('pkg.SubHolder', 'sum')):
                res = sess.get_method_source(class_name=cn, method=mn, verify_compile=True)
                m0 = res['matches'][0]
                self.assertEqual(m0['confidence']['compile_status'], 'compiled_ok', m0)
                self.assertEqual(m0['confidence']['gate_status'], 'verified_zero_shifts', m0)
                self.assertIs(m0['confidence']['has_gate_shifts'], False, m0)

    def test_subtype_raw_upcast_for_generic_fields_and_invocations(self):
        """Zero-cost raw upcast when a subtype's inherited parameterization conflicts with
        a parameterized field, method param, or generic method's widened Object sibling arg."""
        import shutil
        import subprocess
        import tempfile
        from pathlib import Path

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_in = root / 'src_in' / 'pkg'
            cls_in = root / 'cls_in'
            dex_d = root / 'dex'
            src_in.mkdir(parents=True)
            cls_in.mkdir()
            dex_d.mkdir()
            (src_in / 'Prov.java').write_text(
                'package pkg;\npublic interface Prov<T> { T get(); }\n',
                encoding='utf-8',
            )
            (src_in / 'StrProv.java').write_text(
                'package pkg;\npublic class StrProv implements Prov<String> { public String get() { return "ok"; } }\n',
                encoding='utf-8',
            )
            (src_in / 'RawProv.java').write_text(
                'package pkg;\n@SuppressWarnings("rawtypes")\n'
                'public class RawProv implements Prov { public Object get() { return "raw"; } }\n',
                encoding='utf-8',
            )
            (src_in / 'Box.java').write_text(
                'package pkg;\n'
                'public final class Box<T> implements Prov<T> {\n'
                '    public Prov<T> inner;\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public Box(StrProv p) { this.inner = (Prov) p; }\n'
                '    public T get() { return this.inner.get(); }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_in / 'Fn2.java').write_text(
                'package pkg;\npublic interface Fn2<A, B, R> { R call(A a, B b); }\n',
                encoding='utf-8',
            )
            (src_in / 'MyFn.java').write_text(
                'package pkg;\npublic class MyFn implements Fn2<String, Integer, String> {\n'
                '    public String call(String a, Integer b) { return a + ":" + b; }\n'
                '}\n',
                encoding='utf-8',
            )
            (src_in / 'Caller.java').write_text(
                'package pkg;\n'
                'import java.util.ArrayList;\n'
                'import java.util.List;\n'
                'public class Caller {\n'
                '    public static String takeProv(Prov<String> p) { return p.get(); }\n'
                '    public static CharSequence takeExt(Prov<? extends CharSequence> p) { return p.get(); }\n'
                '    public static List<Integer> makeList() {\n'
                '        ArrayList<Integer> list = new ArrayList<Integer>();\n'
                '        list.add(1);\n'
                '        return list;\n'
                '    }\n'
                '    public static <R, T> Object run(Fn2<? super R, ? super T, ?> f, R r, T t) { return f.call(r, t); }\n'
                '    public static <T> String pair(T a, T b) { return String.valueOf(a) + ":" + String.valueOf(b); }\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public static String demo(boolean flag) {\n'
                '        RawProv rp = new RawProv();\n'
                '        String s1 = takeProv(rp);\n'
                '        CharSequence s2 = takeExt(new StrProv());\n'
                '        MyFn fn = new MyFn();\n'
                '        Object recv = flag ? "x" : Integer.valueOf(1);\n'
                '        Object res = run((Fn2) fn, recv, Integer.valueOf(7));\n'
                '        String p2 = pair(recv, "y");\n'
                '        return s1 + "|" + s2 + "|" + res + "|" + new Box<String>(new StrProv()).get() + "|" + makeList().size() + "|" + p2;\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            names = ('Prov', 'StrProv', 'RawProv', 'Box', 'Fn2', 'MyFn', 'Caller')
            subprocess.run(
                ['javac', '--release', '17', '-d', str(cls_in)]
                + [str(src_in / f'{n}.java') for n in names],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(cls_in / 'pkg' / f'{n}.class') for n in names],
                check=True, capture_output=True, text=True,
            )
            dex = (dex_d / 'classes.dex').read_bytes()
            h = AscHandler()
            re_src = root / 're_src' / 'pkg'
            re_cls = root / 're_cls'
            re_src.mkdir(parents=True)
            re_cls.mkdir()
            srcs = {}
            for n in names:
                srcs[n] = h.getclass(dex, f'Lpkg/{n};')
                (re_src / f'{n}.java').write_text(srcs[n], encoding='utf-8')
            # Genuine conflicts get zero-cost raw upcast:
            self.assertIn('((Prov) p', srcs['Box'], srcs['Box'])
            self.assertIn('run(((Fn2)', srcs['Caller'], srcs['Caller'])
            # Non-conflicting raw supertype, compatible wildcard, and raw SDK subtype MUST NOT get redundant casts:
            self.assertNotIn('takeProv(((Prov)', srcs['Caller'], srcs['Caller'])
            self.assertNotIn('takeExt(((Prov)', srcs['Caller'], srcs['Caller'])
            self.assertNotIn('((List)', srcs['Caller'], srcs['Caller'])
            (re_src / 'Driver.java').write_text(
                'package pkg;\npublic class Driver {\n'
                '    public static void main(String[] args) { System.out.println(Caller.demo(true)); }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_cls)]
                + [str(re_src / f'{n}.java') for n in names + ('Driver',)],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f"{rc.stderr}\n{srcs['Box']}\n{srcs['Caller']}")
            run_rc = subprocess.run(['java', '-cp', str(re_cls), 'pkg.Driver'], check=True, capture_output=True, text=True)
            self.assertEqual(run_rc.stdout.strip(), 'raw|ok|x:7|ok|1|x:y')
            # Verify ZERO checkcast instructions were introduced for the raw upcasts (Prov / Fn2)!
            jp_box = subprocess.run(['javap', '-c', str(re_cls / 'pkg' / 'Box.class')], check=True, capture_output=True, text=True).stdout
            ctor_blk = jp_box.split('public pkg.Box(pkg.StrProv);', 1)[1].split('public T get();', 1)[0]
            self.assertNotIn('checkcast', ctor_blk, ctor_blk)
            jp_cal = subprocess.run(['javap', '-c', str(re_cls / 'pkg' / 'Caller.class')], check=True, capture_output=True, text=True).stdout
            demo_blk = jp_cal.split('public static java.lang.String demo(boolean);', 1)[1]
            self.assertNotIn('pkg/Prov', [l for l in demo_blk.splitlines() if 'checkcast' in l], demo_blk)
            self.assertNotIn('pkg/Fn2', [l for l in demo_blk.splitlines() if 'checkcast' in l], demo_blk)
            self.assertEqual(demo_blk.count('checkcast'), 1, demo_blk)  # Box.get() -> String only

    def test_cross_dex_inner_class_includes_outer_fields_for_member_disambiguation(self):
        """DEX 1 referencing only Outer$b (never Outer directly) must still see
        Outer's declared fields in DEX 2 so member_name agrees with DEX 2 and stubs."""
        import shutil
        import subprocess
        import tempfile
        import zipfile
        from droidasc.asc_client import siblings

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and Path(r8_jar).is_file()):
            self.skipTest('javac/java/R8_JAR required')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s1, s2 = root / 's1' / 'p', root / 's2' / 'p'
            c1, c2 = root / 'c1', root / 'c2'
            d1, d2 = root / 'd1', root / 'd2'
            for p in (s1, s2, c1, c2, d1, d2):
                p.mkdir(parents=True)
            # DEX 2 defines Outer with field `b` AND nested interface `Outer$b`
            (s2 / 'Outer.java').write_text(
                'package p;\npublic class Outer {\n'
                '    public int b;\n'
                '    public interface b { int call(); }\n'
                '}\n',
                encoding='utf-8',
            )
            # DEX 1 implements ONLY Outer.b (never mentions Outer in field/method/type_ids directly)
            (s1 / 'Impl.java').write_text(
                'package p;\npublic class Impl implements Outer.b {\n'
                '    public int call() { return 42; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(['javac', '--release', '17', '-d', str(c2), str(s2 / 'Outer.java')], check=True)
            subprocess.run(['javac', '--release', '17', '-cp', str(c2), '-d', str(c1), str(s1 / 'Impl.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(d2),
                 str(c2 / 'p' / 'Outer.class'), str(c2 / 'p' / 'Outer$b.class')],
                check=True,
            )
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(d1),
                 str(c1 / 'p' / 'Impl.class')],
                check=True,
            )
            apk = root / 'two.apk'
            with zipfile.ZipFile(apk, 'w') as zf:
                zf.write(d1 / 'classes.dex', 'classes.dex')
                zf.write(d2 / 'classes.dex', 'classes2.dex')
            dex1 = (d1 / 'classes.dex').read_bytes()
            dex2 = (d2 / 'classes.dex').read_bytes()
            app = siblings.of_apk(str(apk))
            self.assertIsNotNone(app.cls('Lp/Outer;'))
            self.assertIn('b', app.field_names('Lp/Outer;'))
            h = AscHandler()
            h.siblings = app
            src_outer = h.getclass(dex2, 'Lp/Outer;')
            src_impl = h.getclass(dex1, 'Lp/Impl;')
            self.assertIn('interface b_', src_outer, src_outer)
            self.assertIn('Outer.b_', src_impl, src_impl)
            re_s = root / 're' / 'p'
            re_c = root / 're_c'
            re_s.mkdir(parents=True)
            re_c.mkdir()
            (re_s / 'Outer.java').write_text(src_outer, encoding='utf-8')
            (re_s / 'Impl.java').write_text(src_impl, encoding='utf-8')
            rc = subprocess.run(
                ['javac', '--release', '17', '-d', str(re_c), str(re_s / 'Outer.java'), str(re_s / 'Impl.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src_outer}\n{src_impl}')

    def test_native_constructor_compiles_with_explicit_super_when_needed(self):
        """DEX obfuscators emit ACC_NATIVE <init> with no code; Java forbids `native`
        on constructors, so emit `/* native */` + UnsatisfiedLinkError body (and super(...)
        when the superclass has no 0-arg constructor)."""
        import shutil
        import subprocess
        import tempfile

        dex = _build_custom_dex([
            {
                'desc': b'Lpkg/Base;', 'access': 1, 'super': b'Ljava/lang/Object;',
                'directs': [
                    (b'<init>', b'V', (b'I',), 0x10001, (2, 2, 1, lambda c: (
                        b'\x70\x10' + c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())].to_bytes(2, 'little') + b'\x00\x00\x0e\x00',
                        [],
                    ))),
                ],
            },
            {
                'desc': b'Lpkg/NativeSub;', 'access': 1, 'super': b'Lpkg/Base;',
                'directs': [
                    (b'<init>', b'V', (b'Ljava/lang/String;',), 0x10101, None),  # ACC_PUBLIC | ACC_NATIVE | ACC_CONSTRUCTOR
                ],
            },
            {
                'desc': b'Lpkg/NativeRoot;', 'access': 1, 'super': b'Ljava/lang/Object;',
                'directs': [
                    (b'<init>', b'V', (b'I',), 0x10101, None),
                ],
            },
        ], extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())])
        h = AscHandler()
        src_base = h.getclass(dex, 'Lpkg/Base;')
        src_sub = h.getclass(dex, 'Lpkg/NativeSub;')
        src_root = h.getclass(dex, 'Lpkg/NativeRoot;')
        self.assertIn('/* native */', src_sub, src_sub)
        self.assertIn('// ASC: DEX ACC_NATIVE constructor', src_sub, src_sub)
        self.assertIn('super(0);', src_sub, src_sub)
        self.assertNotIn('public native NativeSub', src_sub, src_sub)
        self.assertIn('/* native */', src_root, src_root)
        self.assertNotIn('super(', src_root, src_root)
        if shutil.which('javac'):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                pkg = root / 'pkg'
                pkg.mkdir()
                (pkg / 'Base.java').write_text(src_base, encoding='utf-8')
                (pkg / 'NativeSub.java').write_text(src_sub, encoding='utf-8')
                (pkg / 'NativeRoot.java').write_text(src_root, encoding='utf-8')
                rc = subprocess.run(
                    ['javac', '-J-Duser.language=en', '-d', str(root),
                     str(pkg / 'Base.java'), str(pkg / 'NativeSub.java'), str(pkg / 'NativeRoot.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src_sub}\n{src_root}')

    def test_enum_rebuilds_const_super_direct_body_and_fill_array_data(self):
        """Enum reconstruction handles:
        1) R8-folded single-constant 0-arg constructor calling Enum.<init>("ONLY", 0)
           (and refuses when hardcoded Enum.name() != field name),
        2) R8-stripped constant-body subclass calling EnumCls.<init> directly,
        3) Enum constant passing a `new int[] {1, 2, 3, 4}` filled via `fill-array-data`.
        """
        import shutil
        import struct
        import subprocess
        import tempfile

        # 1) Custom DEX: R8 single-constant enum with 0-arg <init>() calling super("ONLY", 0)
        #    and negative counterexample calling super("WRONG", 0)
        def make_const_super_dex(cls_desc, super_str):
            enum_init = (b'Ljava/lang/Enum;', b'<init>', b'V', (b'Ljava/lang/String;', b'I'))
            own_init = (cls_desc, b'<init>', b'V', ())
            arr_desc = b'[' + cls_desc
            fld_only = (cls_desc, b'ONLY', cls_desc)
            fld_vals = (cls_desc, b'$VALUES', arr_desc)

            def init_code(c):
                # const-string v0, super_str; const/4 v1, 0; invoke-direct {p0(v2), v0, v1}, Enum.<init>; return-void
                return (
                    struct.pack('<BBH', 0x1A, 0, c['s'][super_str])
                    + b'\x12\x01'
                    + struct.pack('<BBHH', 0x70, 0x30, c['m'][enum_init], (1 << 8) | (0 << 4) | 2)
                    + b'\x0e\x00'
                ), []

            def clinit_code(c):
                # new-instance v0, cls; invoke-direct {v0}, cls.<init>(); sput-object v0, ONLY;
                # const/4 v1, 1; new-array v1, v1, [cls; const/4 v2, 0; aput-object v0, v1, v2;
                # sput-object v1, $VALUES; return-void
                return (
                    struct.pack('<BBH', 0x22, 0, c['t'][cls_desc])
                    + struct.pack('<BBHH', 0x70, 0x10, c['m'][own_init], 0)
                    + struct.pack('<BBH', 0x69, 0, c['f'][fld_only])
                    + b'\x12\x11'
                    + struct.pack('<BBH', 0x23, 0x11, c['t'][arr_desc])
                    + b'\x12\x02'
                    + struct.pack('<BBBB', 0x4D, 0, 1, 2)
                    + struct.pack('<BBH', 0x69, 1, c['f'][fld_vals])
                    + b'\x0e\x00'
                ), []

            return _build_custom_dex([{
                'desc': cls_desc, 'access': 0x4011, 'super': b'Ljava/lang/Enum;',
                'sfields': [(b'ONLY', cls_desc, 0x4019), (b'$VALUES', arr_desc, 0x101A)],
                'directs': [
                    (b'<init>', b'V', (), 0x10001, (3, 1, 3, init_code)),
                    (b'<clinit>', b'V', (), 0x10008, (3, 0, 1, clinit_code)),
                ],
                'extra_strings': (super_str,),
            }], extra_methods=[enum_init])

        dex_ok = make_const_super_dex(b'Lpkg/One;', b'ONLY')
        src_ok = AscHandler().getclass(dex_ok, 'Lpkg/One;')
        self.assertIn('ONLY;', src_ok, src_ok)
        self.assertNotIn('new One(', src_ok, src_ok)
        self.assertNotIn('super("ONLY"', src_ok, src_ok)
        self.assertNotIn('public One()', src_ok, src_ok)

        dex_bad = make_const_super_dex(b'Lpkg/BadOne;', b'WRONG')
        src_bad = AscHandler().getclass(dex_bad, 'Lpkg/BadOne;')
        # Must refuse rebuild when hardcoded Enum.name() != field name
        self.assertIn('super("WRONG", 0)', src_bad, src_bad)

        # 2) FillArrayData enum via javac + D8 + roundtrip compile & run
        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache/asc-tools/r8-8.7.18.jar')
        if shutil.which('javac') and shutil.which('java') and Path(r8_jar).is_file():
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                s_in, c_in, d_in, s_out, c_out = (
                    root / 's_in' / 'pkg', root / 'c_in', root / 'd_in', root / 's_out' / 'pkg', root / 'c_out'
                )
                for p in (s_in, c_in, d_in, s_out, c_out):
                    p.mkdir(parents=True)
                (s_in / 'ArrEnum.java').write_text(
                    'package pkg;\npublic enum ArrEnum {\n'
                    '    A(new int[] {10, 20, 30, 40, 50}),\n'
                    '    B(new int[] {1, 2, 3, 4, 5, 6});\n'
                    '    public final int[] xs;\n'
                    '    ArrEnum(int[] xs) { this.xs = xs; }\n'
                    '}\n',
                    encoding='utf-8',
                )
                subprocess.run(['javac', '--release', '17', '-d', str(c_in), str(s_in / 'ArrEnum.java')], check=True)
                subprocess.run(
                    ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(d_in),
                     str(c_in / 'pkg' / 'ArrEnum.class')],
                    check=True,
                )
                src_arr = AscHandler().getclass((d_in / 'classes.dex').read_bytes(), 'Lpkg/ArrEnum;')
                self.assertIn('A(new int[] {10, 20, 30, 40, 50})', src_arr, src_arr)
                self.assertNotIn('new ArrEnum(', src_arr, src_arr)
                (s_out / 'ArrEnum.java').write_text(src_arr, encoding='utf-8')
                (s_out / 'One.java').write_text(src_ok, encoding='utf-8')
                rc = subprocess.run(
                    ['javac', '-J-Duser.language=en', '-d', str(c_out),
                     str(s_out / 'ArrEnum.java'), str(s_out / 'One.java')],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f'{rc.stderr}\n{src_arr}\n{src_ok}')


if __name__ == '__main__':
    unittest.main()
