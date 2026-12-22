"""Unit, corpus, and negative mutation tests for equivalence gates 11-15 (droidasc.gates.expr_check)."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from droidasc.asc_client.asc_handler import AscHandler  # noqa: E402
from droidasc.gates.expr_check import compare_expr_and_scopes, run_expr_check  # noqa: E402
from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks  # noqa: E402
from test_corpus import _build_custom_dex  # noqa: E402
from test_roundtrip import JAVAC  # noqa: E402

CORPUS_DEX = TESTS_DIR / 'corpus' / 'corpus.dex'


def _compile_java(tmp: Path, code: str) -> Path:
    src_d = tmp / 'src'
    cls_d = tmp / 'cls'
    src_d.mkdir(parents=True, exist_ok=True)
    cls_d.mkdir(parents=True, exist_ok=True)
    fp = src_d / 'p' / 'ExprProbe.java'
    fp.parent.mkdir(parents=True, exist_ok=True)
    fp.write_text(code, encoding='utf-8')
    subprocess.run([JAVAC, '--release', '17', '-d', str(cls_d), str(fp)], check=True)
    return cls_d


class ExprCheckTests(unittest.TestCase):
    def test_suppressed_exception_is_observable_with_a_more_specific_receiver(self):
        """DEX names Throwable. javac can name the exception subclass."""
        obj = b'Ljava/lang/Object;'
        error = b'Ljava/lang/Throwable;'
        io = b'Ljava/io/IOException;'
        owner = b'Lp/ExprProbe;'
        add = (error, b'addSuppressed', b'V', (error,))
        touch = (owner, b'touch', b'V', ())

        def call(c):
            return struct.pack('<BBHH', 0x6e, 0x20, c['m'][add], 0x32)

        def locked(c):
            code = b'\x1d\x01' + call(c) + b'\x1e\x01\x0e\x00\x0d\x00\x1e\x01\x27\x00'
            return code, [(1, 4, [], 6), (7, 1, [], 6)]

        def guarded(c):
            before = struct.pack('<BBHH', 0x71, 0, c['m'][touch], 0)
            return before + call(c) + b'\x0e\x00\x0d\x00\x0e\x00', [(0, 6, [], 7)]

        def branch(c):
            return b'\x38\x01\x05\x00' + call(c) + b'\x0e\x00'

        cases = [
            (locked, obj, b'inside', b'outside'),
            (guarded, obj, b'covered', b'uncovered'),
            (branch, b'Z', b'positive', b'negative'),
        ]
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': obj,
            'directs': [(*touch[1:], 0x109, None)] + [
                (name, b'V', (arg, receiver, error), 9, (4, 3, 2, fn))
                for fn, arg, same, changed in cases
                for name, receiver in ((same, io), (changed, io), (changed + b'Base', error))
            ],
        }], extra_methods=[add])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / 'classes.dex').write_bytes(dex)
            classes = _compile_java(path, """
package p;
import java.io.IOException;
class ExprProbe {
    static native void touch();
    static void inside(Object o, IOException a, Throwable b) { synchronized (o) { a.addSuppressed(b); } }
    static void outside(Object o, IOException a, Throwable b) { synchronized (o) {} a.addSuppressed(b); }
    static void outsideBase(Object o, Throwable a, Throwable b) { synchronized (o) {} a.addSuppressed(b); }
    static void covered(Object o, IOException a, Throwable b) {
        try { touch(); a.addSuppressed(b); } catch (Throwable t) {}
    }
    static void uncovered(Object o, IOException a, Throwable b) {
        try { touch(); } catch (Throwable t) { return; }
        a.addSuppressed(b);
    }
    static void uncoveredBase(Object o, Throwable a, Throwable b) {
        try { touch(); } catch (Throwable t) { return; }
        a.addSuppressed(b);
    }
    static void positive(boolean f, IOException a, Throwable b) { if (f) a.addSuppressed(b); }
    static void negativeBase(boolean f, Throwable a, Throwable b) { if (!f) a.addSuppressed(b); }
    static void negative(boolean f, IOException a, Throwable b) { if (!f) a.addSuppressed(b); }
}
""")
            model = _load_dex_model(str(path / 'classes.dex'), 'all')
            try:
                result = compare_expr_and_scopes(model, classes)
            finally:
                _reset_util_hooks()
        for gate, name in [('monitor', 'outside'), ('try', 'uncovered'), ('polarity', 'negative')]:
            with self.subTest(gate=gate):
                shifts = result[gate + '_shifts']
                self.assertEqual({s[1] for s in shifts}, {name, name + 'Base'}, shifts)

    def test_custom_enum_sources_with_unsampled_sibling_and_occupied_alias(self):
        """Only the selected spelling of a proven custom lookup denotes the DEX call."""
        import zipfile

        obj = b'Ljava/lang/Object;'
        text = b'Ljava/lang/String;'
        mode = b'Lp/Mode;'
        values = (mode, b'values', b'[' + mode, ())
        lookup = (mode, b'valueOf', mode, (text,))
        tick = (b'Lp/Trace;', b'tick', b'V', ())

        def custom(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][tick], 0) + b'\x12\x00\x11\x00'

        def get(c):
            return struct.pack('<BBHH', 0x71, 0x10, c['m'][lookup], 0) + b'\x0c\x00\x11\x00'

        def read(c):
            call = struct.pack('<BBHH', 0x71, 0, c['m'][values], 0)
            return call + b'\x0c\x00\x46\x00\x00\x01\x11\x00'

        def second(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][values], 0) + read(c)

        source = _build_custom_dex([
            {'desc': b'Lp/ExprProbe;', 'access': 1, 'super': obj,
             'directs': [(name, mode, (b'I',), 9, (2, 1, 0, read))
                         for name in (b'good', b'bypass', b'occupied')] +
                        [(name, mode, (b'I',), 9, (2, 1, 0, second))
                         for name in (b'again', b'stale')] +
                        [(name, mode, (text,), 9, (1, 1, 1, get))
                         for name in (b'find', b'wrong')]},
        ], extra_methods=[values, lookup])
        sibling = _build_custom_dex([
            {'desc': mode, 'access': 0x4011, 'super': b'Ljava/lang/Enum;',
             'directs': [(*values[1:], 9, (1, 0, 0, custom)),
                         (*lookup[1:], 9, (1, 1, 0, custom)),
                         (b'asc_values', b'[' + mode, (), 9, (1, 0, 0, lambda c: b'\x12\x00\x11\x00'))]},
        ], extra_methods=[tick])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = root / 'probe.apk'
            with zipfile.ZipFile(apk, 'w') as zf:
                zf.writestr('classes.dex', source)
                zf.writestr('classes2.dex', sibling)
            classes = _compile_java(root, """
package p;
class Trace { static native void tick(); }
enum Mode {
    A;
    static Mode[] asc_values() { return null; }
    static Mode[] asc_values_2() { Trace.tick(); return null; }
    static Mode asc_valueOf(String s) { Trace.tick(); return null; }
}
class ExprProbe {
    static Mode good(int i) { return Mode.asc_values_2()[i]; }
    static Mode bypass(int i) { return Mode.values()[i]; }
    static Mode occupied(int i) { return Mode.asc_values()[i]; }
    static Mode again(int i) { Mode.asc_values_2(); return Mode.asc_values_2()[i]; }
    static Mode stale(int i) { Mode[] first = Mode.asc_values_2(); Mode.asc_values_2(); return first[i]; }
    static Mode find(String s) { return Mode.asc_valueOf(s); }
    static Mode wrong(String s) { return Mode.valueOf(s); }
}
""")
            (classes / 'p/Mode.class').unlink()
            for active in ({'classes.dex'}, None):
                with self.subTest(active=active):
                    model = _load_dex_model(str(apk), 'all', active_entries=active)
                    try:
                        result = compare_expr_and_scopes(model, classes)
                    finally:
                        _reset_util_hooks()
                    self.assertEqual(result['stats']['compared_methods'], 7)
                    self.assertEqual({r[1] for r in result['array_shifts']}, {'bypass', 'occupied', 'stale'})
                    self.assertEqual({r[1] for r in result['return_shifts']}, {'wrong', 'bypass', 'occupied'})

    def test_custom_enum_values_is_an_observable_branch_and_lock_event(self):
        owner = b'Lp/Mode;'
        obj = b'Ljava/lang/Object;'
        hook = (b'Lp/Trace;', b'tick', b'V', ())
        values = (owner, b'values', b'[' + owner, ())

        def body(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][hook], 0) + b'\x12\x00\x11\x00'

        def choice(c):
            call = struct.pack('<BBHH', 0x71, 0, c['m'][values], 0)
            return b'\x38\x00\x05\x00' + call + b'\x0e\x00'

        def held(c):
            call = struct.pack('<BBHH', 0x71, 0, c['m'][values], 0)
            code = b'\x1d\x01' + call + b'\x1e\x01\x0e\x00\x0d\x00\x1e\x01\x27\x00'
            return code, [(1, 4, [], 6), (7, 1, [], 6)]

        dex = _build_custom_dex([
            {'desc': owner, 'access': 0x4011, 'super': b'Ljava/lang/Enum;',
             'directs': [(*values[1:], 9, (1, 0, 0, body))]},
            {'desc': b'Lp/ExprProbe;', 'access': 1, 'super': obj,
             'directs': [(name, b'V', (b'Z',), 9, (1, 1, 0, choice))
                         for name in (b'good', b'flip', b'bypass')] +
                        [(name, b'V', (obj,), 9, (2, 1, 0, held))
                         for name in (b'inside', b'outside')]},
        ], extra_methods=[hook])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / 'classes.dex').write_bytes(dex)
            classes = _compile_java(path, """
package p;
class Trace { static native void tick(); }
enum Mode { A; static Mode[] asc_values() { Trace.tick(); return null; } }
class ExprProbe {
    static void good(boolean b) { if (b) Mode.asc_values(); }
    static void flip(boolean b) { if (!b) Mode.asc_values(); }
    static void bypass(boolean b) { if (b) Mode.values(); }
    static void inside(Object lock) { synchronized (lock) { Mode.asc_values(); } }
    static void outside(Object lock) { synchronized (lock) { } Mode.asc_values(); }
}
""")
            model = _load_dex_model(str(path / 'classes.dex'), 'all')
            try:
                result = compare_expr_and_scopes(model, classes)
            finally:
                _reset_util_hooks()
        self.assertEqual({r[1] for r in result['polarity_shifts']}, {'flip', 'bypass'})
        self.assertEqual({r[1] for r in result['monitor_shifts']}, {'outside'})

    def test_corpus_dex_passes_all_five_new_gates_with_zero_shifts(self):
        res = run_expr_check(str(CORPUS_DEX), jobs=1)
        self.assertGreaterEqual(res['stats']['compared_methods'], 190)
        self.assertEqual(res['arith_shifts'], [])
        self.assertEqual(res['array_shifts'], [])
        self.assertEqual(res['return_shifts'], [])
        self.assertEqual(res['monitor_shifts'], [])
        self.assertEqual(res['try_shifts'], [])
        self.assertEqual(res['polarity_shifts'], [])

    def test_lock_keeps_reads_and_repeated_calls_at_the_same_depth(self):
        owner = b'Lp/ExprProbe;'
        touch = (owner, b'touch', b'V', ())
        params = (owner, b'[I')

        def locked(body):
            def make(c):
                middle = body(c)
                n = len(middle) // 2
                insns = (b'\x1d\x02' + middle + b'\x1e\x02\x0f\x00'
                         + b'\x0d\x01\x1e\x02\x27\x01')
                return insns, [(1, n + 1, [], n + 3), (n + 4, 1, [], n + 3)]
            return make

        cases = [
            (b'field', locked(lambda c: struct.pack('<BBH', 0x52, 0x20, c['f'][(owner, b'x', b'I')]))),
            (b'staticRead', locked(lambda c: struct.pack('<BBH', 0x60, 0, c['f'][(owner, b'y', b'I')]))),
            (b'element', locked(lambda _: b'\x12\x01\x44\x00\x03\x01')),
            (b'length', locked(lambda _: b'\x21\x30')),
            (b'twice', locked(lambda c: struct.pack('<BBHH', 0x71, 0, c['m'][touch], 0) * 2 + b'\x12\x00')),
        ]
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'ifields': [(b'x', b'I', 1)], 'sfields': [(b'y', b'I', 9)],
            'directs': [(b'touch', b'V', (), 0x109, None)] + [
                (name, b'I', params, 9, (4, 2, 0, code)) for name, code in cases
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            for outside in (False, True):
                def method(name, read):
                    init = f'int t = {read};' if outside else 'int t;'
                    stmt = '' if outside else f't = {read};'
                    return (f'static int {name}(ExprProbe p, int[] a) {{ {init} '
                            f'synchronized (p) {{ {stmt} }} return t; }}')
                cls_dir = _compile_java(root, f"""
                    package p;
                    public class ExprProbe {{
                        int x;
                        static int y;
                        static native void touch();
                        {method('field', 'p.x')}
                        {method('staticRead', 'y')}
                        {method('element', 'a[0]')}
                        {method('length', 'a.length')}
                        static int twice(ExprProbe p, int[] a) {{
                            {'touch();' if outside else ''}
                            synchronized (p) {{ touch(); {'' if outside else 'touch();'} }}
                            return 0;
                        }}
                    }}
                """)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    shifts = compare_expr_and_scopes(model, cls_dir)['monitor_shifts']
                finally:
                    _reset_util_hooks()
                expected = {name.decode() for name, _ in cases} if outside else set()
                self.assertEqual({s[1] for s in shifts}, expected, shifts)
                self.assertTrue(all(s[3][0] == 'monitor_access_shift' for s in shifts), shifts)

    def test_try_redundant_subtype_needs_the_same_target_at_every_occurrence(self):
        owner = b'Lp/ExprProbe;'
        touch = (owner, b'touch', b'V', ())
        child = b'Ljava/lang/IllegalArgumentException;'
        parent = b'Ljava/lang/Exception;'
        middle = b'Ljava/lang/RuntimeException;'
        unrelated = b'Ljava/lang/Error;'

        def method(first, second):
            def body(c):
                call = struct.pack('<BBHH', 0x71, 0, c['m'][touch], 0)
                code = call + call + b'\x12\x00\x0f\x00\x0d\x00\x12\x10\x0f\x00'
                if any(dst == 11 for _, dst in first + second):
                    code += b'\x0d\x00\x12\x20\x0f\x00'
                return code, [
                    (pc, 3, [(c['t'][typ], dst) for typ, dst in handlers], None)
                    for pc, handlers in ((0, first), (3, second))
                ]
            return body

        shared = [(child, 8), (parent, 8)]
        split = [(child, 11), (parent, 8)]
        broad = [(parent, 8)]
        cases = {
            'same': (shared, broad),
            'different': (split, broad),
            'oneDifferent': (shared, split),
            'unrelated': ([(unrelated, 8), (parent, 8)], broad),
            'interrupted': ([(child, 8), (middle, 11), (parent, 8)], [(middle, 11), (parent, 8)]),
        }
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'touch', b'V', (), 0x109, None)] + [
                (name.encode(), b'I', (), 9, (1, 0, 0, method(*ranges)))
                for name, ranges in cases.items()
            ],
        }], extra_methods=[(t, b'<init>', b'V', ()) for t in (child, parent, middle, unrelated)])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            df = root / 'classes.dex'
            df.write_bytes(dex)
            methods = []
            for name in cases:
                prior = 'catch (RuntimeException e) { return 2; }' if name == 'interrupted' else ''
                methods.append(f'static int {name}() {{ try {{ touch(); touch(); return 0; }} '
                               + prior + ' catch (Exception e) { return 1; } }')
            cls_dir = _compile_java(root, 'package p; public class ExprProbe { static native void touch(); '
                                    + ' '.join(methods) + ' }')
            model = _load_dex_model(str(df), 'classes.dex')
            try:
                shifts = compare_expr_and_scopes(model, cls_dir)['try_shifts']
            finally:
                _reset_util_hooks()
        self.assertEqual({x[1] for x in shifts}, set(cases) - {'same'}, shifts)

    def test_try_preserves_read_failures_and_repeated_call_coverage(self):
        owner, npe = b'Lp/ExprProbe;', b'Ljava/lang/NullPointerException;'
        touch = (owner, b'touch', b'V', ())
        get_class = (b'Ljava/lang/Object;', b'getClass', b'Ljava/lang/Class;', ())
        params = (owner, b'[I')

        def call(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][touch], 0)

        def protected(read):
            def make(c):
                body = read(c) + call(c)
                n = len(body) // 2
                code = body + b'\x0f\x00\x0d\x01\x12\xf0\x0f\x00'
                return code, [(0, n, [(c['t'][npe], n + 1)], None)]
            return make

        cases = [
            (b'field', protected(lambda c: struct.pack('<BBH', 0x52, 0x20, c['f'][(owner, b'x', b'I')]))),
            (b'element', protected(lambda _: b'\x12\x01\x44\x00\x03\x01')),
            (b'length', protected(lambda _: b'\x21\x30')),
            (b'twice', protected(lambda c: call(c) + b'\x12\x00')),
            (b'nullCheck', protected(lambda c: struct.pack('<BBHH', 0x6e, 0x10, c['m'][get_class], 2)
                                      + b'\x12\x00')),
        ]
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'ifields': [(b'x', b'I', 1)],
            'directs': [(b'touch', b'V', (), 0x109, None)] + [
                (name, b'I', params, 9, (4, 2, 1, code)) for name, code in cases
            ],
        }], extra_methods=[get_class, (npe, b'<init>', b'V', ())])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            for outside in (False, True):
                def method(name, stmt):
                    return (f'static int {name}(ExprProbe p, int[] a) {{ int t; '
                            f'{stmt if outside else ""} try {{ {"" if outside else stmt} touch(); }} '
                            f'catch (NullPointerException e) {{ return -1; }} return t; }}')
                cls_dir = _compile_java(root, f"""
                    package p;
                    public class ExprProbe {{
                        int x;
                        static native void touch();
                        {method('field', 't = p.x;')}
                        {method('element', 't = a[0];')}
                        {method('length', 't = a.length;')}
                        {method('twice', 'touch(); t = 0;')}
                        {method('nullCheck', 'p.getClass(); t = 0;')}
                    }}
                """)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    shifts = compare_expr_and_scopes(model, cls_dir)['try_shifts']
                finally:
                    _reset_util_hooks()
                expected = {name.decode() for name, _ in cases} if outside else set()
                self.assertEqual({s[1] for s in shifts}, expected, shifts)
                self.assertTrue(all(s[3][0] == 'try_access_shift' for s in shifts), shifts)

    @unittest.skipUnless(JAVAC, 'javac required')
    def test_consuming_throwable_shadows_only_later_handlers_at_the_same_site(self):
        from droidasc.gates.expr_check import parse_class_expr_and_scopes

        owner = b'Lp/ExprProbe;'
        outer = b'Ljava/lang/Exception;'
        throwable = b'Ljava/lang/Throwable;'
        methods = (b'before', b'work', b'log', b'after', b'fail')

        def body(c):
            def call(name):
                return struct.pack('<BBHH', 0x71, 0, c['m'][owner, name, b'V', ()], 0)

            code = (
                call(b'before') + call(b'work') + b'\x28\x05'  # 6 -> 11
                + b'\x0d\x00' + call(b'log')                  # 7 inner catch
                + call(b'after') + b'\x0e\x00'
                + b'\x0d\x00' + call(b'fail') + b'\x0e\x00'   # 15 outer catch
            )
            named = [(c['t'][outer], 15)]
            return code, [(0, 3, named, None), (3, 3, [], 7), (7, 7, named, None)]

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(name, b'V', (), 0x109, None) for name in methods] + [
                (name, b'V', (), 9, (1, 0, 0, body)) for name in
                (b'run', b'outside', b'duplicate', b'movedLog', b'rethrow')
            ],
        }], extra_methods=[(outer, b'<init>', b'V', ())])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'classes.dex'
            path.write_bytes(dex)
            out = _compile_java(root, """
                package p;
                public class ExprProbe {
                    static native void before();
                    static native void work();
                    static native void log();
                    static native void after();
                    static native void fail();
                    static void run() {
                        try {
                            before();
                            try { work(); } catch (Throwable t) { log(); }
                            after();
                        } catch (Exception e) { fail(); }
                    }
                    static void outside() {
                        try {
                            before(); work();
                            try { after(); } catch (Throwable t) { log(); }
                        } catch (Exception e) { fail(); }
                    }
                    static void duplicate() {
                        try {
                            before();
                            try { work(); } catch (Throwable t) { log(); }
                            work(); after();
                        } catch (Exception e) { fail(); }
                    }
                    static void movedLog() {
                        try {
                            before();
                            try { work(); log(); } catch (Throwable t) {}
                            after();
                        } catch (Exception e) { fail(); }
                    }
                    static void rethrow() throws Throwable {
                        try {
                            before();
                            try { work(); } catch (Throwable t) { log(); throw t; }
                            after();
                        } catch (Exception e) { fail(); }
                    }
                    static void earlier() {
                        try {
                            before();
                            try { work(); }
                            catch (IllegalStateException first) { log(); }
                            catch (Throwable rest) { fail(); }
                            after();
                        } catch (Exception e) { fail(); }
                    }
                    static void mixed(boolean stop) throws Throwable {
                        try {
                            before();
                            try { work(); } catch (Throwable t) { if (stop) return; throw t; }
                            after();
                        } catch (Exception e) { fail(); }
                    }
                    static void narrow() {
                        try {
                            before();
                            try { work(); } catch (IllegalStateException t) { log(); }
                            after();
                        } catch (Exception e) { fail(); }
                    }
                }
            """)
            parsed = parse_class_expr_and_scopes((out / 'p/ExprProbe.class').read_bytes())
            model = _load_dex_model(str(path), 'classes.dex')
            try:
                shifts = compare_expr_and_scopes(model, out)['try_shifts']
            finally:
                _reset_util_hooks()

        def calls(method, desc=outer, signature='()V'):
            events = parsed['methods'][method, signature]['try_events'][desc.decode()]
            return [e[3] for e in events if e[0] == 'call']

        self.assertCountEqual(calls('run'), ['before', 'log', 'after'])
        self.assertEqual(calls('run', throwable), ['work'])
        self.assertEqual(calls('duplicate').count('work'), 1)
        self.assertIn('work', calls('rethrow'))
        self.assertIn('work', calls('narrow'))
        self.assertIn('work', calls('mixed', signature='(Z)V'))
        self.assertIn('work', calls('earlier', b'Ljava/lang/IllegalStateException;'))
        self.assertIn('work', calls('earlier', throwable))
        self.assertNotIn('work', calls('earlier'))
        self.assertEqual({s[1] for s in shifts}, {'outside', 'duplicate', 'movedLog', 'rethrow'}, shifts)

    def test_forwarded_unlock_preserves_narrow_before_broad_catch(self):
        from droidasc.gates.expr_check import scan_dex_method_expr_and_scopes

        owner = b'Lp/ExprProbe;'
        narrow, broad = b'Ljava/lang/SecurityException;', b'Ljava/lang/RuntimeException;'
        work = (owner, b'work', b'V', ())

        def guarded(c):
            outer = [(c['t'][narrow], 9), (c['t'][broad], 11)]
            code = (
                b'\x1d\x01'
                + struct.pack('<BBHH', 0x71, 0, c['m'][work], 0)
                + b'\x1e\x01\x0e\x00'                              # 4 release, return
                + b'\x0d\x00\x1e\x01\x27\x00'                      # 6 release, rethrow
                + b'\x0d\x00\x27\x00'                              # 9 SecurityException
                + b'\x0d\x00\x0e\x00'                              # 11 RuntimeException
            )
            return code, [(0, 1, outer, None), (1, 4, [], 6), (7, 1, [], 6), (8, 1, outer, None)]

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'work', b'V', (), 0x109, None),
                (b'run', b'V', (b'Ljava/lang/Object;',), 9, (2, 1, 0, guarded)),
            ],
        }], extra_methods=[(t, b'<init>', b'V', ()) for t in (narrow, broad)])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'classes.dex'
            path.write_bytes(dex)
            for shadow in (False, True):
                body = 'try { work(); } catch (RuntimeException swallowed) {}' if shadow else 'work();'
                out = _compile_java(root, f"""
                    package p;
                    public class ExprProbe {{
                        static native void work();
                        static void run(Object lock) {{
                            try {{ synchronized (lock) {{ {body} }} }}
                            catch (SecurityException e) {{ throw e; }}
                            catch (RuntimeException e) {{}}
                        }}
                    }}
                """)
                model = _load_dex_model(str(path), 'classes.dex')
                try:
                    vm, _, cls, _ = model['cls_records'][owner.decode()]
                    method = next(m for m in cls.methods if m.name == 'run')
                    scan = scan_dex_method_expr_and_scopes(vm, method)
                    self.assertEqual(
                        [ts for (event, ts) in scan['access_handlers'] if event[0] == 'call'],
                        [(narrow.decode(), broad.decode())],
                    )
                    shifts = compare_expr_and_scopes(model, out)['try_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual([s[3][0] for s in shifts], ['try_access_shift'] if shadow else [], shifts)

    def test_only_proven_empty_marker_pairs_may_disappear_at_both_exits(self):
        from droidasc.gates.invoke_check import compare_invokes
        from test_corpus import _inline_lock_fixture

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def_dir = root / 'def'
            rel_dir = root / 'rel'
            def_dir.mkdir()
            rel_dir.mkdir()
            body_src = """
                class Work { static native Object run(Object lock); }
                class InlineLock {
                    public static Object call(Object lock) {
                        synchronized (lock) { return Work.run(lock); }
                    }
                }
            """
            out_def = _compile_java(def_dir, body_src)
            (out_def / 'Work.class').unlink()
            out_rel = _compile_java(rel_dir, "package asc_unnamed;\n" + body_src)
            (out_rel / 'asc_unnamed' / 'Work.class').unlink()
            for mode in ('empty', 'start', 'end', 'synchronized', 'initializer', 'broken', 'missing'):
                with self.subTest(mode=mode):
                    path = root / 'classes.dex'
                    path.write_bytes(_inline_lock_fixture(mode)[0])
                    out = out_def if mode == 'missing' else out_rel
                    try:
                        model = _load_dex_model(str(path), 'classes.dex')
                        calls = compare_invokes(model, out)
                        scope = compare_expr_and_scopes(model, out)
                    finally:
                        _reset_util_hooks()
                    self.assertEqual(bool(calls['missing_or_extra']), mode != 'empty', calls)
                    self.assertEqual(bool(scope['monitor_shifts']), mode != 'empty', scope)
            # Removing the lock itself or moving the actual call past the
            # unlock must remain visible even when all four markers are inert.
            path.write_bytes(_inline_lock_fixture()[0])
            for body in ('', 'synchronized (lock) {}'):
                out = _compile_java(root, """
                    package asc_unnamed;
                    class Work { static native Object run(Object lock); }
                    class InlineLock {
                        public static Object call(Object lock) {
                            BODY
                            return Work.run(lock);
                        }
                    }
                """.replace('BODY', body))
                (out / 'asc_unnamed' / 'Work.class').unlink()
                try:
                    model = _load_dex_model(str(path), 'classes.dex')
                    scope = compare_expr_and_scopes(model, out)
                finally:
                    _reset_util_hooks()
                self.assertTrue(scope['monitor_shifts'], scope)

    def test_separate_inline_locks_require_every_empty_marker_pair(self):
        from droidasc.gates.invoke_check import compare_invokes
        from test_corpus import _inline_lock_fixture

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'classes.dex'
            code = """
                class Work { static native Object run(Object lock); }
                class InlineLock {
                    public static Object call(Object a, Object b) {
                        synchronized (a) { if (b != null) Work.run(a); }
                        synchronized (b) { return Work.run(b); }
                    }
                }
            """
            def_dir = root / 'def'
            rel_dir = root / 'rel'
            def_dir.mkdir()
            rel_dir.mkdir()
            out_def = _compile_java(def_dir, code)
            (out_def / 'Work.class').unlink()
            out_rel = _compile_java(rel_dir, "package asc_unnamed;\n" + code)
            (out_rel / 'asc_unnamed' / 'Work.class').unlink()
            for mode in ('empty', 'start', 'end', 'synchronized', 'initializer', 'broken', 'missing'):
                with self.subTest(mode=mode):
                    path.write_bytes(_inline_lock_fixture(mode, repeated=True)[0])
                    out = out_def if mode == 'missing' else out_rel
                    try:
                        model = _load_dex_model(str(path), 'classes.dex')
                        calls = compare_invokes(model, out)
                        scope = compare_expr_and_scopes(model, out)
                    finally:
                        _reset_util_hooks()
                    self.assertEqual(bool(calls['missing_or_extra']), mode != 'empty', calls)
                    self.assertEqual(bool(scope['monitor_shifts']), mode != 'empty', scope)
                    self.assertEqual(calls['noise'].get('empty_inline_unlock_markers', 0),
                                     8 if mode == 'empty' else 0)

            # Keep both calls, move only the second one past the release.
            path.write_bytes(_inline_lock_fixture(repeated=True)[0])
            out = _compile_java(root, ("package asc_unnamed;\n" + code).replace('synchronized (b)', 'synchronized (b) {}'))
            (out / 'asc_unnamed' / 'Work.class').unlink()
            try:
                model = _load_dex_model(str(path), 'classes.dex')
                scope = compare_expr_and_scopes(model, out)
            finally:
                _reset_util_hooks()
            self.assertTrue(scope['monitor_shifts'], scope)

    def test_dispatcher_preserves_each_ordered_filter_and_rejects_bad_routes(self):
        from droidasc.gates.expr_check import parse_class_expr_and_scopes

        def scan(tmp, second, extra='', sparse=False):
            code = """
                package p;
                import java.io.*;
                public class ExprProbe {
                    static native void read();
                    static native void log();
                    static int run() {
                        int pc = 0;
                        Throwable saved = null;
                        loop: while (true) {
                            switch (pc) {
                                case 0:
                                    try { read(); return 0; }
                                    catch (Throwable t) {
                                        if (t instanceof FileNotFoundException) {
                                            saved = (FileNotFoundException)t;
                                            pc = 1;
                                            continue loop;
                                        }
                                        if (t instanceof IOException) {
                                            saved = t;
                                            EXTRA
                                            pc = SECOND;
                                            continue loop;
                                        }
                                        saved = t;
                                        pc = OTHER;
                                        continue loop;
                                    }
                                case 1: return saved.hashCode();
                                case 2: return -2;
                                case OTHER: return -3;
                                default: throw new IllegalStateException();
                            }
                        }
                    }
                }
            """
            code = code.replace('EXTRA', extra).replace('SECOND', str(second))
            out = _compile_java(tmp, code.replace('OTHER', '900' if sparse else '3'))
            methods = parse_class_expr_and_scopes((out / 'p' / 'ExprProbe.class').read_bytes())['methods']
            run = methods['run', '()I']
            return [types for (event, types) in run['access_handlers']
                    if event[0] == 'call' and event[3] == 'read']

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = [('Ljava/io/FileNotFoundException;', 'Ljava/io/IOException;', 'Ljava/lang/Throwable;')]
            self.assertEqual(scan(root, 2), expected)
            self.assertEqual(scan(root, 2, sparse=True), expected)
            for state, extra in ((1, ''), (9, ''), (2, 'log();')):
                self.assertEqual(scan(root, state, extra), [('Ljava/lang/Throwable;',)])

    def test_dispatcher_filter_requires_the_same_rethrow_on_every_miss(self):
        from droidasc.gates.expr_check import parse_class_expr_and_scopes

        with tempfile.TemporaryDirectory() as tmp:
            out = _compile_java(Path(tmp), """
                package p;
                import java.io.IOException;
                public class ExprProbe {
                    static native void read();
                    static native void sideEffect();
                    @SuppressWarnings("unchecked")
                    private static <T extends Throwable> RuntimeException asc_rethrow(Throwable t) throws T {
                        throw (T) t;
                    }
                    static int guarded() {
                        try { read(); }
                        catch (Throwable t) {
                            if (t instanceof IOException) return 1;
                            throw asc_rethrow(t);
                        }
                        return 0;
                    }
                    static void swapped(Throwable other) {
                        try { read(); }
                        catch (Throwable t) {
                            if (t instanceof IOException) return;
                            throw asc_rethrow(other);
                        }
                    }
                    static void wrongTest(Throwable other) {
                        try { read(); }
                        catch (Throwable t) {
                            if (other instanceof IOException) return;
                            throw asc_rethrow(t);
                        }
                    }
                    static void inverted() {
                        try { read(); }
                        catch (Throwable t) {
                            if (!(t instanceof IOException)) return;
                            throw asc_rethrow(t);
                        }
                    }
                    static void logged() {
                        try { read(); }
                        catch (Throwable t) {
                            if (t instanceof IOException) return;
                            sideEffect();
                            throw asc_rethrow(t);
                        }
                    }
                    static void intercepted() {
                        try { read(); }
                        catch (Throwable t) {
                            if (t instanceof IOException) return;
                            try { throw asc_rethrow(t); } catch (RuntimeException expected) {}
                        }
                    }
                }
            """)
            methods = parse_class_expr_and_scopes((out / 'p' / 'ExprProbe.class').read_bytes())['methods']
            by_name = {name: scan for (name, _), scan in methods.items()}
            for name in ('guarded', 'swapped', 'wrongTest', 'inverted', 'logged', 'intercepted'):
                scan = by_name[name]
                got = [types for (event, types) in scan['access_handlers']
                       if event[0] == 'call' and event[3] == 'read']
                expected = 'Ljava/io/IOException;' if name == 'guarded' else 'Ljava/lang/Throwable;'
                self.assertEqual(got, [(expected,)], name)
                self.assertIn(expected, scan['explicit_catch_types'])

    def test_try_coverage_proves_exact_rethrow_and_checks_the_handler_slot(self):
        from droidasc.gates.expr_check import parse_class_expr_and_scopes

        with tempfile.TemporaryDirectory() as tmp:
            out = _compile_java(Path(tmp), """
                package p;
                public class ExprProbe {
                    static native void work();
                    static native void cleanup();
                    @SuppressWarnings("unchecked")
                    private static <T extends Throwable> RuntimeException asc_rethrow(Throwable t) throws T {
                        throw (T) t;
                    }
                    static void same() {
                        try { work(); } catch (Throwable e) { throw asc_rethrow(e); }
                    }
                    static void replaced(Throwable other) {
                        try { work(); } catch (Throwable e) { throw asc_rethrow(other); }
                    }
                    static void touched() {
                        try { work(); } catch (Throwable e) { cleanup(); throw asc_rethrow(e); }
                    }
                    static void forwarded(boolean b) throws Throwable {
                        try { work(); } catch (Throwable e) {
                            if (b) cleanup();
                            try { throw e; } catch (IllegalArgumentException expected) {}
                        }
                    }
                    static void swallowed(boolean b) throws Throwable {
                        try { work(); } catch (Throwable e) {
                            if (b) return;
                            try { throw e; } catch (IllegalArgumentException expected) {}
                        }
                    }
                    static void reassigned(Throwable other) throws Throwable {
                        try { work(); } catch (Throwable e) {
                            e = other;
                            try { throw e; } catch (IllegalArgumentException expected) {}
                        }
                    }
                    static class Inner {
                        static void nested() {
                            try { work(); } catch (Throwable e) { throw asc_rethrow(e); }
                        }
                    }
                    static class Fake {
                        private static RuntimeException asc_rethrow(Throwable t) { return new RuntimeException(t); }
                        static void wrong() {
                            try { work(); } catch (Throwable e) { throw asc_rethrow(e); }
                        }
                    }
                    static class Locked {
                        @SuppressWarnings("unchecked")
                        private static synchronized <T extends Throwable> RuntimeException asc_rethrow(Throwable t) throws T {
                            throw (T) t;
                        }
                        static void locked() {
                            try { work(); } catch (Throwable e) { throw asc_rethrow(e); }
                        }
                    }
                    static { try { work(); } catch (Throwable e) { throw asc_rethrow(e); } }
                }
            """)
            known = set()

            def read(suffix, proofs):
                data = (out / 'p' / ('ExprProbe' + suffix + '.class')).read_bytes()
                cls = parse_class_expr_and_scopes(data, proven_rethrows=proofs)
                return {name: scan for (name, _), scan in cls['methods'].items()}

            def coverage(scan):
                return [types for (event, types) in scan['access_handlers'] if event[0] == 'call' and event[3] == 'work']

            throwable = [('Ljava/lang/Throwable;',)]
            self.assertEqual(coverage(read('$Inner', set())['nested']), throwable)
            methods = read('', known)
            for name in ('same', '<clinit>'):
                self.assertEqual(coverage(methods[name]), [()], name)
            for name in ('replaced', 'touched'):
                self.assertEqual(coverage(methods[name]), throwable, name)
            self.assertEqual(coverage(read('$Inner', known)['nested']), [()])
            self.assertEqual(coverage(read('$Fake', known)['wrong']), throwable)
            self.assertEqual(coverage(read('$Locked', known)['locked']), throwable)
            for name in ('forwarded', 'swallowed', 'reassigned'):
                events = methods[name]['try_events'].get('Ljava/lang/IllegalArgumentException;', ())
                self.assertEqual(any(e[0] == 'call' and e[3] == 'work' for e in events), name == 'forwarded', name)

    def test_repeated_sites_keep_multiplicity_and_the_first_unmatched_pair(self):
        from droidasc.gates.expr_check import _bipartite_mismatch

        # Compare every 3 by 3 compatibility matrix against a small
        # recursive reference, including cases requiring reassignment.
        def reference(ok):
            assigned = [None] * 3

            def visit(left, used):
                for right, owner in enumerate(assigned):
                    if right in used or not ok(left, right):
                        continue
                    used.add(right)
                    if owner is None or visit(owner, used):
                        assigned[right] = left
                        return True
                return False

            for left in range(3):
                if not visit(left, set()):
                    return left, assigned.index(None)
            return None

        for mask in range(1 << 9):
            def possible(x, y):
                return mask & (1 << (3 * x + y))
            self.assertEqual(_bipartite_mismatch(range(3), range(3), possible), reference(possible), mask)

        # One augmenting path is longer than the normal recursion limit.
        sites = range(1200)

        def displaced(x, y):
            return y == 0 if x == 1199 else y in (x, x + 1)

        self.assertIsNone(_bipartite_mismatch(sites, sites, displaced))
        eq = lambda x, y: x == y
        self.assertIsNone(_bipartite_mismatch(['a'] * 4096, ['a'] * 4096, eq))
        self.assertEqual(_bipartite_mismatch(['b', 'b', 'a'], ['b', 'a', 'a'], eq), ('b', 'a'))

    def test_forwarding_through_nested_cleanup_with_a_loop_checks_every_exit(self):
        from droidasc.gates.expr_check import parse_class_expr_and_scopes

        with tempfile.TemporaryDirectory() as tmp:
            classes = _compile_java(Path(tmp), """
                package p;
                public class ExprProbe {
                    static native void work();
                    static native void cleanup();
                    static void nested(Object lock, int n) throws Throwable {
                        try {
                            synchronized (lock) { work(); }
                        } catch (Throwable t) {
                            try {
                                while (n-- > 0) cleanup();
                                throw t;
                            } catch (IllegalArgumentException done) {}
                        }
                    }
                    static void wrapped(int n) throws Throwable {
                        try {
                            try { work(); } catch (Throwable t) { cleanup(); throw t; }
                        } catch (Throwable t) {
                            try {
                                while (n-- > 0) cleanup();
                                throw t;
                            } catch (IllegalArgumentException done) {}
                        }
                    }
                    static void returns(int n) throws Throwable {
                        try { work(); } catch (Throwable t) {
                            while (n-- > 0) { if (n == 2) return; cleanup(); }
                            try { throw t; } catch (IllegalArgumentException done) {}
                        }
                    }
                    static void replaces(int n, Throwable other) throws Throwable {
                        try { work(); } catch (Throwable t) {
                            while (n-- > 0) { cleanup(); t = other; }
                            try { throw t; } catch (IllegalArgumentException done) {}
                        }
                    }
                    static void escapes(int n) throws Throwable {
                        try { work(); } catch (Throwable t) {
                            if (n < 0) throw t;
                            while (n-- > 0) cleanup();
                            try { throw t; } catch (IllegalArgumentException done) {}
                        }
                    }
                    static void substitutes(Throwable other) throws Throwable {
                        try {
                            try { work(); } catch (Throwable t) { throw other; }
                        } catch (Throwable t) {
                            try { throw t; } catch (IllegalArgumentException done) {}
                        }
                    }
                }
            """)
            info = parse_class_expr_and_scopes((classes / 'p' / 'ExprProbe.class').read_bytes())
            routed = {
                name for (name, _), scan in info['methods'].items()
                for ev in scan['try_events'].get('Ljava/lang/IllegalArgumentException;', ())
                if ev[0] == 'call' and ev[3] == 'work'
            }
            self.assertEqual(routed, {'nested', 'wrapped'})

    def test_try_access_distinguishes_real_calls_from_min_and_concat_lowering(self):
        owner = b'Lp/ExprProbe;'
        sb = b'Ljava/lang/StringBuilder;'
        interrupted = b'Ljava/lang/InterruptedException;'
        local_min = (owner, b'min', b'I', (b'I', b'I'))
        math_min = (b'Ljava/lang/Math;', b'min', b'I', (b'I', b'I'))
        append = (sb, b'append', sb, (b'I',))
        touch = (owner, b'touch', b'V', ())

        def calls(target):
            def make(c):
                op = 0x6e if target == append else 0x71
                invoke = struct.pack('<BBHH', op, 0x20, c['m'][target], 0x10)
                work = struct.pack('<BBHH', 0x71, 0, c['m'][touch], 0)
                # Only the second occurrence and touch are protected.
                code = invoke + invoke + work + b'\x0e\x00\x0d\x00\x0e\x00'
                return code, [(3, 6, [(c['t'][interrupted], 10)], None)]
            return make

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'touch', b'V', (), 0x109, None),
                (b'min', b'I', (b'I', b'I'), 0x109, None),
                (b'pure', b'V', (b'I', b'I'), 9, (2, 2, 2, calls(math_min))),
                (b'custom', b'V', (b'I', b'I'), 9, (2, 2, 2, calls(local_min))),
                (b'builder', b'V', (sb, b'I'), 9, (2, 2, 2, calls(append))),
            ],
        }], extra_methods=[math_min, append, (interrupted, b'<init>', b'V', ())])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / 'classes.dex'
            p.write_bytes(dex)
            out = _compile_java(root, """
                package p;
                public class ExprProbe {
                    static native void touch() throws InterruptedException;
                    static native int min(int a, int b);
                    static void pure(int a, int b) {
                        try { Math.min(a, b); Math.min(a, b); touch(); } catch (InterruptedException e) {}
                    }
                    static void custom(int a, int b) {
                        try { min(a, b); min(a, b); touch(); } catch (InterruptedException e) {}
                    }
                    static void builder(StringBuilder b, int i) {
                        String other = "prefix" + i;
                        try { b.append(i); b.append(i); touch(); } catch (InterruptedException e) {}
                    }
                }
            """)
            model = _load_dex_model(str(p), 'classes.dex')
            try:
                shifts = compare_expr_and_scopes(model, out)['try_shifts']
            finally:
                _reset_util_hooks()
            self.assertEqual({s[1] for s in shifts}, {'custom', 'builder'}, shifts)
            self.assertTrue(all(s[3][0] == 'try_access_shift' for s in shifts), shifts)

    def test_post_monitorexit_field_write_is_not_pulled_inside_synchronized(self):
        # Regression test for real JMM bug caught by monitor_shifts:
        # `monitor-enter p1; v0 = this.count; monitor-exit p1; this.count = v0; return;`
        def fn_obj_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def fn_sync_plain_with_try(c):
            f_cnt = c['f'][(b'Lp/SyncJmm;', b'count', b'I')]
            code = (
                b'\x1d\x02'                          # u=0: monitor-enter v2 (p1)
                + struct.pack('<BBH', 0x52, 0x10, f_cnt)  # u=1..2: iget v0, v1(this), count
                + b'\x1e\x02'                        # u=3: monitor-exit v2
                + struct.pack('<BBH', 0x59, 0x10, f_cnt)  # u=4..5: iput v0, v1(this), count (OUTSIDE lock!)
                + b'\x0e\x00'                        # u=6: return-void
                + b'\x0d\x01'                        # u=7: move-exception v1
                + b'\x1e\x02'                        # u=8: monitor-exit v2
                + b'\x27\x01'                        # u=9: throw v1
            )
            return code

        # Verify against corpus/Control.syncPlain directly
        src = AscHandler().getclass(CORPUS_DEX.read_bytes(), 'Lcorpus/Control;')
        idx = src.index('public void syncPlain(Object p2)')
        snippet = src[idx : idx + 220]
        self.assertIn('synchronized (p2) {\n            v0 = this.count;\n        }\n        this.count = v0;', snippet)

    def test_all_five_gates_accept_faithful_java_and_catch_every_mutation(self):
        # Build a compact DEX exercising all 5 new gates (arith, array, return, monitor, try)
        # 1) mSubShift(int p0, int p1): return (p0 - p1) + (p0 << p1) + (~p0)
        def fn_sub_shift(_c):
            return (
                b'\x91\x00\x02\x03'  # sub-int v0, v2(p0), v3(p1)
                + b'\x98\x01\x02\x03'  # shl-int v1, v2(p0), v3(p1)
                + b'\xb0\x10'          # add-int/2addr v0, v1
                + b'\x7c\x21'          # not-int v1, v2(p0)
                + b'\xb0\x10'          # add-int/2addr v0, v1
                + b'\x0f\x00'          # return v0
            )

        # 2) mArray([I p0, [I p1, int p2, int p3): p0[p2] = p3; return p1[p2]
        def fn_array(_c):
            return (
                b'\x4b\x04\x01\x03'  # aput v4(p3), v1(p0), v3(p2)
                + b'\x44\x00\x02\x03'  # aget v0, v2(p1), v3(p2)
                + b'\x0f\x00'          # return v0
            )

        # 3) mRetRef(String p0, String p1): return p0
        def fn_ret_ref(_c):
            return b'\x11\x00'  # return-object v0(p0)

        # 4) mRetBool(int p0, int p1): return p0 > p1
        def fn_ret_bool(_c):
            return (
                b'\x35\x10\x04\x00'  # if-ge v0(p0), v1(p1) -> +4 (const 0)
                + b'\x12\x10\x0f\x00'  # const/4 v0, 1; return v0
                + b'\x12\x00\x0f\x00'  # const/4 v0, 0; return v0
            )

        # 5) mSync(Object p0, Object p1): monitor-enter p0; sideEffect(); monitor-exit p0; return
        def fn_sync(c):
            m_se = c['m'][(b'Lp/ExprProbe;', b'sideEffect', b'V', ())]
            return (
                b'\x1d\x00'  # monitor-enter v0(p0)
                + struct.pack('<BBHH', 0x71, 0x00, m_se, 0x0000)
                + b'\x1e\x00'  # monitor-exit v0(p0)
                + b'\x0e\x00'  # return-void
            )

        def fn_nop(_c):
            return b'\x0e\x00'

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'sideEffect', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'mSubShift', b'I', (b'I', b'I'), 0x0009, (4, 2, 0, fn_sub_shift)),
                        (b'mArray', b'I', (b'[I', b'[I', b'I', b'I'), 0x0009, (5, 4, 0, fn_array)),
                        (b'mRetRef', b'Ljava/lang/String;', (b'Ljava/lang/String;', b'Ljava/lang/String;'), 0x0009, (2, 2, 0, fn_ret_ref)),
                        (b'mRetBool', b'Z', (b'I', b'I'), 0x0009, (2, 2, 0, fn_ret_bool)),
                        (b'mSync', b'V', (b'Ljava/lang/Object;', b'Ljava/lang/Object;'), 0x0009, (2, 2, 0, fn_sync)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex_bytes)

            # A) Faithful source -> 0 shifts across all 5 gates
            good_cls = _compile_java(
                t / 'good',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void sideEffect() {}\n'
                    '    public static int mSubShift(int a, int b) { return (a - b) + (a << b) + (~a); }\n'
                    '    public static int mArray(int[] a, int[] b, int idx, int val) { a[idx] = val; return b[idx]; }\n'
                    '    public static String mRetRef(String a, String b) { return a; }\n'
                    '    public static boolean mRetBool(int a, int b) { return a > b; }\n'
                    '    public static void mSync(Object lockA, Object lockB) {\n'
                    '        synchronized (lockA) { sideEffect(); }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                good = compare_expr_and_scopes(model, good_cls)
            finally:
                _reset_util_hooks()
            for gk in ('arith_shifts', 'array_shifts', 'return_shifts', 'monitor_shifts', 'try_shifts'):
                self.assertEqual(good[gk], [], gk)

            # B) Non-commutative operand swap `b - a` + wrong array target `b[idx] = val`
            #    + wrong return param `return b` + constant boolean `return false`
            #    + premature unlock `synchronized (lockA) {} sideEffect();`
            #    + bogus extra `try { sideEffect(); } catch (RuntimeException e)`!
            bad1_cls = _compile_java(
                t / 'bad1',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void sideEffect() {\n'
                    '        try { System.lineSeparator(); } catch (RuntimeException ignored) {}\n'
                    '    }\n'
                    '    public static int mSubShift(int a, int b) { return (b - a) + (a << b) + (~a); }\n'
                    '    public static int mArray(int[] a, int[] b, int idx, int val) { b[idx] = val; return b[idx]; }\n'
                    '    public static String mRetRef(String a, String b) { return b; }\n'
                    '    public static boolean mRetBool(int a, int b) { return false; }\n'
                    '    public static void mSync(Object lockA, Object lockB) {\n'
                    '        synchronized (lockA) {}\n'
                    '        sideEffect();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                bad1 = compare_expr_and_scopes(model, bad1_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad1['arith_shifts']}, {'mSubShift'})
            self.assertEqual(bad1['arith_shifts'][0][3][0], 'operand_prov_shift')
            self.assertEqual({m for _, m, _, _ in bad1['array_shifts']}, {'mArray'})
            self.assertEqual({m for _, m, _, _ in bad1['return_shifts']}, {'mRetRef', 'mRetBool'})
            self.assertEqual({m for _, m, _, _ in bad1['monitor_shifts']}, {'mSync'})
            self.assertEqual(bad1['monitor_shifts'][0][3][0], 'monitor_scope_shift')
            self.assertEqual({m for _, m, _, _ in bad1['try_shifts']}, {'sideEffect'})

            # C) Operator mutation `a + b` instead of `a - b`, missing array store, collapsed `return null`,
            #    and wrong lock object `synchronized (lockB)`!
            bad2_cls = _compile_java(
                t / 'bad2',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void sideEffect() {}\n'
                    '    public static int mSubShift(int a, int b) { return (a + b) + (a << b) + (-a); }\n'
                    '    public static int mArray(int[] a, int[] b, int idx, int val) { return b[idx]; }\n'
                    '    public static String mRetRef(String a, String b) { return null; }\n'
                    '    public static boolean mRetBool(int a, int b) { return true; }\n'
                    '    public static void mSync(Object lockA, Object lockB) {\n'
                    '        synchronized (lockB) { sideEffect(); }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                bad2 = compare_expr_and_scopes(model, bad2_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad2['arith_shifts']}, {'mSubShift'})
            self.assertEqual(bad2['arith_shifts'][0][3][0], 'op_set_shift')
            self.assertEqual({m for _, m, _, _ in bad2['array_shifts']}, {'mArray'})
            self.assertEqual(bad2['array_shifts'][0][3][0], 'array_op_cat_shift')
            ret_by_m = {m: d[0] for _, m, _, d in bad2['return_shifts']}
            self.assertEqual(
                ret_by_m,
                {
                    'mRetRef': 'collapsed_return_to_null',
                    'mRetBool': 'disjoint_return',
                    'mSubShift': 'disjoint_return',
                },
            )
            self.assertEqual({m for _, m, _, _ in bad2['monitor_shifts']}, {'mSync'})
            self.assertEqual(bad2['monitor_shifts'][0][3][0], 'monitor_lock_prov_shift')

    def test_synchronized_inner_catchall_keeps_normal_path_locked_and_rejects_unprotected_steal(self):
        # Regression test for KernelSU LM/t;->f()V bug caught by Gate 14 (monitor_shifts)
        # + negative counterexample ensuring outer monitor-enter is never stolen across unprotected calls.
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_apply_with_catch(c):
            m_work = c['m'][(b'Lp/SyncCatch;', b'work', b'V', ())]
            m_clean = c['m'][(b'Lp/SyncCatch;', b'cleanup', b'V', ())]
            insns = (
                b'\x1d\x01'                                      # u=0: monitor-enter v1(p0)
                + struct.pack('<BBHH', 0x71, 0x00, m_work, 0)    # u=1..3: invoke-static work()
                + b'\x1e\x01'                                    # u=4: monitor-exit v1
                + b'\x0e\x00'                                    # u=5: return-void
                + b'\x0d\x00'                                    # u=6: move-exception v0
                + struct.pack('<BBHH', 0x71, 0x00, m_clean, 0)   # u=7..9: invoke-static cleanup()
                + b'\x27\x00'                                    # u=10: throw v0
                + b'\x0d\x00'                                    # u=11: move-exception v0
                + b'\x1e\x01'                                    # u=12: monitor-exit v1
                + b'\x27\x00'                                    # u=13: throw v0
            )
            tries = [
                (1, 3, [], 6),   # work() -> catch_all u=6 (single DEX catch_all slot)
                (7, 4, [], 11),  # cleanup(); throw v0 -> catch_all u=11 (monitor-exit; throw)
            ]
            return (insns, tries)

        def fn_unprotected_steal_counterexample(c):
            m_work = c['m'][(b'Lp/SyncCatch;', b'work', b'V', ())]
            m_clean = c['m'][(b'Lp/SyncCatch;', b'cleanup', b'V', ())]
            insns = (
                b'\x1d\x01'                                      # u=0: monitor-enter v1(p0)
                + struct.pack('<BBHH', 0x71, 0x00, m_work, 0)    # u=1..3: work() -- UNPROTECTED!
                + struct.pack('<BBHH', 0x71, 0x00, m_clean, 0)   # u=4..6: cleanup() -- protected by u=9
                + b'\x1e\x01'                                    # u=7: monitor-exit v1
                + b'\x0e\x00'                                    # u=8: return-void
                + b'\x0d\x00'                                    # u=9: move-exception v0
                + b'\x1e\x01'                                    # u=10: monitor-exit v1
                + b'\x27\x00'                                    # u=11: throw v0
            )
            tries = [(4, 3, [], 9)]
            return (insns, tries)

        dex_ok = _build_custom_dex(
            [
                {
                    'desc': b'Lp/SyncCatch;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'work', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'cleanup', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'applyWithCatch', b'V', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 0, fn_apply_with_catch)),
                    ],
                }
            ]
        )
        src_ok = AscHandler().getclass(dex_ok, 'Lp/SyncCatch;')
        self.assertIn('synchronized (p1)', src_ok)
        self.assertNotIn('// monitor-enter', src_ok)
        sync_pos = src_ok.index('synchronized (p1)')
        work_pos = src_ok.index('SyncCatch.work()')
        self.assertLess(sync_pos, work_pos)
        with tempfile.TemporaryDirectory() as tmp:
            dp = Path(tmp) / 'ok.dex'
            dp.write_bytes(dex_ok)
            res = run_expr_check(str(dp), jobs=1)
            self.assertEqual(res['monitor_shifts'], [])
            self.assertEqual(res['try_shifts'], [])

        dex_bad = _build_custom_dex(
            [
                {
                    'desc': b'Lp/SyncCatch;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'work', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'cleanup', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (
                            b'unprotectedSteal',
                            b'V',
                            (b'Ljava/lang/Object;',),
                            0x0009,
                            (2, 1, 0, fn_unprotected_steal_counterexample),
                        ),
                    ],
                }
            ]
        )
        src_bad = AscHandler().getclass(dex_bad, 'Lp/SyncCatch;')
        # Must NOT silently drop monitor-enter from before work() and wrap synchronized only around cleanup()!
        self.assertIn('// monitor-enter', src_bad)
        self.assertNotIn('synchronized (p1)', src_bad)

    def test_loop_induction_var_not_constant_folded(self):
        # int v0 = 0, v1 = 1; while (v1 <= 256) { if ((p0 & v1) != 0) v0 += v1; v1 <<= 1; } return v0;
        def fn_loop_mask(_c):
            return (
                b'\x12\x00'              # u=0: const/4 v0, 0 (acc)
                + b'\x12\x11'            # u=1: const/4 v1, 1 (i)
                + b'\x13\x02\x00\x01'    # u=2..3: const/16 v2, 256
                + b'\x37\x21\x09\x00'    # u=4..5: if-gt v1, v2 -> u=13 (return v0)
                + b'\x95\x02\x03\x01'    # u=6..7: and-int v2, v3(p0), v1
                + b'\x38\x02\x03\x00'    # u=8..9: if-eqz v2 -> u=11
                + b'\xb0\x10'            # u=10: add-int/2addr v0, v1
                + b'\xe0\x01\x01\x01'    # u=11..12: shl-int/lit8 v1, v1, 1
                + b'\x28\xf5'            # u=13: goto u=2 (-11)
                + b'\x0f\x00'            # u=14: return v0
            )

        dex_loop = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'maskLoop', b'I', (b'I',), 0x0009, (4, 1, 0, fn_loop_mask)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'loop.dex'
            dp.write_bytes(dex_loop)
            res = run_expr_check(str(dp), jobs=1)
            self.assertEqual(res['arith_shifts'], [])
            bad_cls = _compile_java(
                t / 'bad_loop',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static int maskLoop(int mask) {\n'
                    '        int acc = 0;\n'
                    '        for (int i = 1; i <= 256; i >>= 1) {\n'
                    '            if ((mask & i) != 0) acc += i;\n'
                    '        }\n'
                    '        return acc;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(len(bad_res['arith_shifts']), 1)

    def test_dispatch_operand_reversal_preserves_counts_and_ignores_layout(self):
        from droidasc.gates.expr_check import _reversed_operands

        left = frozenset({('PARAM', 0)})
        right = frozenset({('PARAM', 1)})
        sub = ('I_SUB', left, right)
        rev = ('I_SUB', right, left)
        # Both directions are present in the DEX. Block layout alone
        # changes the order, whereas reversing one occurrence changes use.
        self.assertEqual(_reversed_operands([sub, rev], [rev, sub]), (True, None))
        self.assertIsNotNone(_reversed_operands([sub, rev, sub], [rev, sub, rev])[1])
        self.assertIsNone(_reversed_operands([sub, rev], [rev, sub, rev])[1])
        for op in ('I_ADD', 'F_MUL', 'I_AND'):
            self.assertEqual(_reversed_operands([(op, left, right)], [(op, right, left)]),
                             (False, None))
        self.assertEqual(_reversed_operands([sub], [('I_SUB', right, None)]), (False, None))

        dex = _build_custom_dex([{
            'desc': b'Lp/ExprProbe;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'sub', b'I', (b'I', b'I'), 9, (3, 2, 0, lambda _: (
                    b'\x91\x00\x01\x02\x0f\x00'
                ))),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'classes.dex'
            path.write_bytes(dex)
            for flip in (False, True):
                out = _compile_java(root, f"""
                    package p;
                    public class ExprProbe {{
                        static int sub(int x, int y) {{
                            int state = 0;
                            for (;;) switch (state) {{
                                case 0: state = 1; break;
                                default: return {'y - x' if flip else 'x - y'};
                            }}
                        }}
                    }}
                """)
                try:
                    gate = compare_expr_and_scopes(_load_dex_model(str(path), 'classes.dex'), out)
                finally:
                    _reset_util_hooks()
                self.assertEqual([s[3][:2] for s in gate['arith_shifts']],
                                 [('operand_reversed', 'I_SUB')] if flip else [])

    def test_dispatch_loop_keeps_argument_selection_on_each_edge(self):
        owner = b'Lp/ExprProbe;'
        sink = (owner, b'consume', b'V', (b'I',))

        def run(c):
            send = struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 0)
            return (
                b'\x12\x10' + struct.pack('<BBi', 0x2b, 0, 17)
                + b'\x0e\x00\x38\x01\x07\x00'
                + b'\x12\x10' + send + b'\x28\x05'
                + b'\x12\x20' + send + b'\x12\x00\x28\xf0'
                + struct.pack('<HHii', 0x100, 1, 1, 4)
            )

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'consume', b'V', (b'I',), 0x109, None),
                (b'run', b'V', (b'I',), 9, (2, 1, 1, run)),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            for flip in (False, True):
                cls_dir = _compile_java(root, f"""
                    package p;
                    public class ExprProbe {{
                        static native void consume(int x);
                        static void run(int x) {{
                            int state = 1;
                            for (;;) {{
                                switch (state) {{
                                    case 1:
                                        if (x {'!=' if flip else '=='} 0) consume(2);
                                        else consume(1);
                                        state = 0;
                                        break;
                                    default: return;
                                }}
                            }}
                        }}
                    }}
                """)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    shifts = compare_expr_and_scopes(model, cls_dir)['polarity_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual([(s[1], s[3][0]) for s in shifts],
                                 [('run', 'branch_action_reversed')] if flip else [], shifts)

    def test_live_branch_values_and_coroutine_labels_keep_their_orientation(self):
        owner = b'Lp/ExprProbe;'
        sink = (owner, b'consume', b'V', (b'I',))

        def local(c):
            # v1 == 0 selects 2, otherwise 1. Both arms have a single common call.
            return (
                b'\x38\x01\x04\x00\x12\x10\x28\x02\x12\x20'
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 0) + b'\x0e\x00'
            )

        def bit(c):
            return (
                b'\x38\x01\x04\x00\x12\x10\x28\x02\x12\x00'
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 0) + b'\x0e\x00'
            )

        def pick(c):
            # A source choice, not a constant choice. javac keeps it on the stack.
            return (
                b'\x38\x01\x04\x00\x01\x20\x28\x02\x01\x30'
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 0) + b'\x0e\x00'
            )

        def state(c):
            write = struct.pack('<BBH', 0x59, 0x10, c['f'][(owner, b'label', b'I')])
            return (
                b'\x38\x02\x06\x00\x12\x10' + write + b'\x28\x04\x12\x20' + write + b'\x0e\x00'
            )

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'ifields': [(b'label', b'I', 1)],
            'directs': [
                (b'consume', b'V', (b'I',), 0x109, None),
                (b'local', b'V', (b'I',), 9, (2, 1, 1, local)),
                (b'bit', b'V', (b'I',), 9, (2, 1, 1, bit)),
                (b'pick', b'V', (b'I', b'I', b'I'), 9, (4, 3, 1, pick)),
                (b'dead', b'V', (b'I',), 9, (2, 1, 0, lambda _: (
                    b'\x38\x01\x04\x00\x12\x10\x28\x02\x12\x20\x12\x30\x0e\x00'
                ))),
            ],
            'virtuals': [(b'invokeSuspend', b'V', (b'I',), 1, (3, 2, 0, state))],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            for flip in (False, True):
                cls_dir = _compile_java(root, f"""
                    package p;
                    public class ExprProbe {{
                        public int label;
                        static native void consume(int i);
                        static void local(int x) {{
                            int t;
                            if (x == 0) t = {1 if flip else 2}; else t = {2 if flip else 1};
                            consume(t);
                        }}
                        static void bit(int x) {{ consume(x {'==' if flip else '!='} 0 ? 1 : 0); }}
                        static void pick(int x, int a, int b) {{ consume(x {'==' if flip else '!='} 0 ? a : b); }}
                        static void dead(int x) {{ int d = (x == 0 ? 1 : 2); d = 3; }}
                        public void invokeSuspend(int x) {{
                            if (x {'==' if flip else '!='} 0) this.label = 1; else this.label = 2;
                        }}
                    }}
                """)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    result = compare_expr_and_scopes(model, cls_dir)
                finally:
                    _reset_util_hooks()
                shifts = {s[1]: s[3][0] for s in result['polarity_shifts']}
                expected = {'local', 'bit', 'pick', 'invokeSuspend'} if flip else set()
                self.assertEqual(set(shifts), expected, result['polarity_shifts'])
                self.assertEqual(set(shifts.values()), {'branch_write_reversed'} if flip else set())

    def test_guarded_read_preserves_initialization_and_volatile_effects(self):
        owner = b'Lp/ExprProbe;'
        other = b'Lp/External;'

        def guard(field):
            def body(c):
                return (
                    b'\x38\x01\x04\x00'
                    + struct.pack('<BBH', 0x60, 0, c['f'][field]) + b'\x0e\x00'
                )
            return body

        dex = _build_custom_dex([
            {
                'desc': other, 'access': 1, 'super': b'Ljava/lang/Object;',
                'sfields': [(b'init', b'I', 9)],
                'directs': [(b'<clinit>', b'V', (), 0x10008, (1, 0, 0, lambda c: (
                    b'\x12\x10' + struct.pack('<BBH', 0x67, 0, c['f'][(other, b'init', b'I')]) + b'\x0e\x00'
                )))],
            },
            {
                'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
                'sfields': [(b'flag', b'I', 0x49)],
                'directs': [
                    (b'first', b'V', (b'I',), 9, (2, 1, 0, guard((other, b'init', b'I')))),
                    (b'sample', b'V', (b'I',), 9, (2, 1, 0, guard((owner, b'flag', b'I')))),
                ],
            },
        ])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'classes.dex'
            target.write_bytes(dex)
            for case in ('same', 'flipped', 'deleted'):
                def read(field):
                    if case == 'deleted':
                        return ''
                    return f"if (x {'!=' if case == 'same' else '=='} 0) {{ int t = {field}; }}"

                out = _compile_java(root, f"""
                    package p;
                    class External {{ static int init = 1; }}
                    public class ExprProbe {{
                        public static volatile int flag;
                        public static void first(int x) {{ {read('External.init')} }}
                        public static void sample(int x) {{ {read('flag')} }}
                    }}
                """)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_expr_and_scopes(model, out)['polarity_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual({s[1] for s in shifts}, set() if case == 'same' else {'first', 'sample'},
                                 (case, shifts))

    def test_object_init_after_reusing_this_is_a_real_branch_event(self):
        from droidasc.gates.expr_check import scan_dex_method_expr_and_scopes

        obj = b'Ljava/lang/Object;'
        ctor = (obj, b'<init>', b'V', ())
        left, right = b'Lp/Left;', b'Lp/Right;'

        def body(c):
            def create(owner):
                # The fresh object occupies p0. R8 calls Object.<init>
                # directly, since both classes have empty constructors.
                return (struct.pack('<BBH', 0x22, 0, c['t'][owner])
                        + struct.pack('<BBHH', 0x70, 0x10, c['m'][ctor], 0))
            return b'\x38\x01\x08\x00' + create(left) + b'\x28\x06' + create(right) + b'\x11\x00'

        def init(c):
            # Initialize the original this via a copy and reuse p0.
            return (b'\x07\x10' + struct.pack('<BBHH', 0x70, 0x10, c['m'][ctor], 0)
                    + struct.pack('<HH', 0x0122, c['t'][left])
                    + struct.pack('<HHH', 0x1070, c['m'][ctor], 1)
                    + b'\x0e\x00')

        dex = _build_custom_dex([
            {'desc': left, 'super': obj, 'access': 1},
            {'desc': right, 'super': obj, 'access': 1},
            {'desc': b'Lp/ExprProbe;', 'super': obj, 'access': 1,
             'directs': [(b'<init>', b'V', (), 0x10001, (2, 1, 1, init))],
             'virtuals': [(b'pick', obj, (b'I',), 1, (2, 2, 1, body))]},
        ], extra_methods=[ctor])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'classes.dex'
            target.write_bytes(dex)
            for flipped in (False, True):
                out = _compile_java(root, f"""
                    package p;
                    class Left {{}}
                    class Right {{}}
                    public class ExprProbe {{
                        public ExprProbe() {{ new Left(); }}
                        public Object pick(int x) {{
                            return x {'==' if flipped else '!='} 0 ? new Left() : new Right();
                        }}
                    }}
                """)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    vm, _, cls, _ = model['cls_records']['Lp/ExprProbe;']
                    init_method = next(m for m in cls.methods if m.name == '<init>')
                    scan = scan_dex_method_expr_and_scopes(vm, init_method)
                    self.assertEqual(len(scan['calls']), 1)
                    self.assertEqual(list(scan['allocated_types'].values()), ['p/Left'])
                    shifts = compare_expr_and_scopes(model, out)['polarity_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual([row[1] for row in shifts], ['pick'] if flipped else [], shifts)

    def test_branch_uses_the_allocation_type_with_an_inlined_super_constructor(self):
        base, left, right = b'Lp/Base;', b'Lp/Left;', b'Lp/Right;'

        def build(c):
            def create(owner):
                return (struct.pack('<BBH', 0x22, 0, c['t'][owner])
                        + b'\x07\x01'  # pass an alias of the newly allocated object
                        + struct.pack('<BBHH', 0x70, 0x10, c['m'][(base, b'<init>', b'V', ())], 1))
            return b'\x38\x02\x09\x00' + create(left) + b'\x28\x07' + create(right) + b'\x11\x00'

        dex = _build_custom_dex([
            {'desc': base, 'access': 1, 'super': b'Ljava/lang/Object;'},
            {'desc': left, 'access': 1, 'super': base},
            {'desc': right, 'access': 1, 'super': base},
            {'desc': b'Lp/ExprProbe;', 'access': 1, 'super': b'Ljava/lang/Object;',
             'directs': [(b'pick', b'Ljava/lang/Object;', (b'I',), 9, (3, 1, 1, build))]},
        ], extra_methods=[(base, b'<init>', b'V', ())])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'classes.dex'
            target.write_bytes(dex)
            for flip in (False, True):
                out = _compile_java(root, f"""
                    package p;
                    class Base {{}}
                    class Left extends Base {{}}
                    class Right extends Base {{}}
                    public class ExprProbe {{
                        static Object pick(int x) {{
                            return x {'==' if flip else '!='} 0 ? new Left() : new Right();
                        }}
                    }}
                """)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_expr_and_scopes(model, out)['polarity_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual([s[1] for s in shifts], ['pick'] if flip else [], shifts)

    def test_guard_selects_the_same_constructor_owner(self):
        a, b = b'Ljava/util/ArrayList;', b'Ljava/util/HashSet;'

        def build(c):
            def create(owner):
                return (
                    struct.pack('<BBH', 0x22, 0, c['t'][owner])
                    + struct.pack('<BBHH', 0x70, 0x10, c['m'][(owner, b'<init>', b'V', ())], 0)
                )
            return b'\x38\x01\x08\x00' + create(a) + b'\x28\x06' + create(b) + b'\x11\x00'

        dex = _build_custom_dex([{
            'desc': b'Lp/ExprProbe;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'pick', b'Ljava/lang/Object;', (b'I',), 9, (2, 1, 1, build))],
        }], extra_methods=[(owner, b'<init>', b'V', ()) for owner in (a, b)])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'classes.dex'
            target.write_bytes(dex)
            for flip in (False, True):
                out = _compile_java(root, f"""
                    package p;
                    public class ExprProbe {{
                        static Object pick(int x) {{
                            return x {'!=' if flip else '=='} 0 ? new java.util.HashSet<>() : new java.util.ArrayList<>();
                        }}
                    }}
                """)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_expr_and_scopes(model, out)['polarity_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual([s[1] for s in shifts], ['pick'] if flip else [], shifts)

    def test_gate16_branch_polarity_catches_bound_and_polarity_flips_and_accepts_equivalences(self):
        def fn_lt256(_c):
            # if (p0 >= 256) goto false_arm; return 1; false_arm: return 0
            return (
                b'\x13\x00\x00\x01'  # const/16 v0, 256
                + b'\x35\x01\x04\x00'  # if-ge v1(p0), v0 -> +4
                + b'\x12\x10\x0f\x00'  # const/4 v0, 1; return v0
                + b'\x12\x00\x0f\x00'  # const/4 v0, 0; return v0
            )

        def fn_sdk33(c):
            m_hi = c['m'][(b'Lp/ExprProbe;', b'onApi33', b'V', ())]
            m_lo = c['m'][(b'Lp/ExprProbe;', b'onLegacy', b'V', ())]
            return (
                b'\x13\x00\x21\x00'  # const/16 v0, 33
                + b'\x34\x01\x06\x00'  # if-lt v1(p0), v0 -> +6 (onLegacy)
                + struct.pack('<BBHH', 0x71, 0x00, m_hi, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_lo, 0)
                + b'\x0e\x00'
            )

        def fn_eq256(_c):
            # Pure return x == 256 with ZERO calls and ZERO field writes
            return (
                b'\x13\x00\x00\x01'  # const/16 v0, 256
                + b'\x33\x01\x04\x00'  # if-ne v1(p0), v0 -> +4
                + b'\x12\x10\x0f\x00'  # const/4 v0, 1; return v0
                + b'\x12\x00\x0f\x00'  # const/4 v0, 0; return v0
            )

        def fn_min2(_c):
            # if (p0 >= p1) return p1; return p0;
            return (
                b'\x35\x10\x03\x00'  # if-ge v0(p0), v1(p1) -> +3
                + b'\x0f\x00'        # return v0(p0)
                + b'\x0f\x01'        # return v1(p1)
            )

        def fn_pos_equiv(c):
            # p0 >= 1 -> onApi33 else onLegacy (equivalent to p0 > 0)
            m_hi = c['m'][(b'Lp/ExprProbe;', b'onApi33', b'V', ())]
            m_lo = c['m'][(b'Lp/ExprProbe;', b'onLegacy', b'V', ())]
            return (
                b'\x12\x10'          # const/4 v0, 1
                + b'\x34\x01\x06\x00'  # if-lt v1(p0), v0 -> +6
                + struct.pack('<BBHH', 0x71, 0x00, m_hi, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_lo, 0)
                + b'\x0e\x00'
            )

        def fn_bool_eq_true(c):
            # boolean z: if (z != 1) onLegacy else onApi33
            m_hi = c['m'][(b'Lp/ExprProbe;', b'onApi33', b'V', ())]
            m_lo = c['m'][(b'Lp/ExprProbe;', b'onLegacy', b'V', ())]
            return (
                b'\x12\x10'          # const/4 v0, 1
                + b'\x33\x01\x06\x00'  # if-ne v1(p0:Z), v0 -> +6
                + struct.pack('<BBHH', 0x71, 0x00, m_hi, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_lo, 0)
                + b'\x0e\x00'
            )

        def fn_int_eq_one(c):
            # int x: if (x != 1) onLegacy else onApi33 (NOT equivalent to x != 0!)
            m_hi = c['m'][(b'Lp/ExprProbe;', b'onApi33', b'V', ())]
            m_lo = c['m'][(b'Lp/ExprProbe;', b'onLegacy', b'V', ())]
            return (
                b'\x12\x10'          # const/4 v0, 1
                + b'\x33\x01\x06\x00'  # if-ne v1(p0:I), v0 -> +6
                + struct.pack('<BBHH', 0x71, 0x00, m_hi, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_lo, 0)
                + b'\x0e\x00'
            )

        def fn_nop(_c):
            return b'\x0e\x00'

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'onApi33', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onLegacy', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'lt256', b'Z', (b'I',), 0x0009, (2, 1, 0, fn_lt256)),
                        (b'sdk33', b'V', (b'I',), 0x0009, (2, 1, 0, fn_sdk33)),
                        (b'eq256', b'Z', (b'I',), 0x0009, (2, 1, 0, fn_eq256)),
                        (b'min2', b'I', (b'I', b'I'), 0x0009, (2, 2, 0, fn_min2)),
                        (b'posEquiv', b'V', (b'I',), 0x0009, (2, 1, 0, fn_pos_equiv)),
                        (b'boolEqTrue', b'V', (b'Z',), 0x0009, (2, 1, 0, fn_bool_eq_true)),
                        (b'intEqOne', b'V', (b'I',), 0x0009, (2, 1, 0, fn_int_eq_one)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'pol.dex'
            dp.write_bytes(dex_bytes)

            # Faithful + provably equivalent forms (`n > 0` for `n >= 1`, `if (z)` for `z == true`) -> 0 polarity_shifts
            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onApi33() {}\n'
                    '    public static void onLegacy() {}\n'
                    '    public static boolean lt256(int x) { return x < 256; }\n'
                    '    public static void sdk33(int sdk) { if (sdk >= 33) onApi33(); else onLegacy(); }\n'
                    '    public static boolean eq256(int x) { return x == 256; }\n'
                    '    public static int min2(int a, int b) { return a < b ? a : b; }\n'
                    '    public static void posEquiv(int n) { if (n > 0) onApi33(); else onLegacy(); }\n'
                    '    public static void boolEqTrue(boolean z) { if (z) onApi33(); else onLegacy(); }\n'
                    '    public static void intEqOne(int x) { if (x == 1) onApi33(); else onLegacy(); }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            # Mutated polarity & bounds:
            # - lt256: `x <= 256` (< -> <=)
            # - sdk33: `sdk > 33` (>= -> >)
            # - eq256: `x != 256` (== -> != with no calls/field writes!)
            # - min2:  `a <= b ? a : b` (< -> <= on non-literals!)
            # - posEquiv: `n >= 0` (>= 1 -> >= 0 off-by-one!)
            # - intEqOne: `x != 0` (negative counterexample for boolean `== 1 <-> != 0` rule on int!)
            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onApi33() {}\n'
                    '    public static void onLegacy() {}\n'
                    '    public static boolean lt256(int x) { return x <= 256; }\n'
                    '    public static void sdk33(int sdk) { if (sdk > 33) onApi33(); else onLegacy(); }\n'
                    '    public static boolean eq256(int x) { return x != 256; }\n'
                    '    public static int min2(int a, int b) { return a <= b ? a : b; }\n'
                    '    public static void posEquiv(int n) { if (n >= 0) onApi33(); else onLegacy(); }\n'
                    '    public static void boolEqTrue(boolean z) { if (z) onApi33(); else onLegacy(); }\n'
                    '    public static void intEqOne(int x) { if (x != 0) onApi33(); else onLegacy(); }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'lt256', 'sdk33', 'eq256', 'min2', 'posEquiv', 'intEqOne'})

    def test_mechanical_rules_have_negative_counterexamples(self):
        # 1) `0 - x == -x` (int) vs counterexamples `1 - x != -x` and `0.0f - fx != -fx` (IEEE-754 -0.0f!)
        # 2) `x + 0 == x` (int) vs counterexamples `x + 1 != x` and `fx + 0.0f != fx`
        # 3) Distinct branch constants (-2147483648 vs -2147483647) must NOT constant-fold `/ 10`
        # 4) Escaped local array `sink(arr); arr[0] = 7` must fire if `arr[0] = 7` is dropped
        # 5) `String.valueOf(obj)` inside synchronized WITHOUT StringBuilder must fire if moved out
        # 6) Nullable `p.f = 1` wrapped in `catch (NullPointerException)` must fire
        # 7) Synthetic `ClassNotFoundException` covering an extra call besides `Class.forName` must fire
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_rsub0(_c):
            return b'\xd9\x00\x01\x00\x0f\x00'  # rsub-int/lit8 v0, v1(p0), 0; return v0

        def fn_fneg(_c):
            return b'\x7f\x10\x0f\x00'  # neg-float v0, v1(p0); return v0

        def fn_add0(_c):
            return b'\xd8\x00\x01\x00\x0f\x00'  # add-int/lit8 v0, v1(p0), 0; return v0

        def fn_fid(_c):
            return b'\x0f\x00'  # return v0(p0:F)

        def fn_branch_div(_c):
            # v0 = p0 != 0 ? -2147483648 : -2147483647; return v0 / 10;
            return (
                b'\x38\x02\x05\x00'              # if-eqz v2(p0) -> +5
                + b'\x15\x00\x00\x80'            # const/high16 v0, 0x80000000 (-2147483648)
                + b'\x28\x04'                    # goto +4
                + b'\x14\x00\x01\x00\x00\x80'    # const v0, -2147483647
                + b'\xdb\x00\x00\x0a'            # div-int/lit8 v0, v0, 10
                + b'\x0f\x00'                    # return v0
            )

        def fn_escaped_arr(c):
            t_ia = c['t'][b'[I']
            m_sink = c['m'][(b'Lp/ExprProbe;', b'sinkArr', b'V', (b'[I',))]
            return (
                b'\x12\x20'                              # const/4 v0, 2
                + struct.pack('<BBH', 0x23, 0x00, t_ia)  # new-array v0, v0, [I
                + struct.pack('<BBHH', 0x71, 0x10, m_sink, 0x0000)  # sinkArr(v0) -- ESCAPES!
                + b'\x12\x01\x12\x72'                    # const/4 v1, 0; const/4 v2, 7
                + b'\x4b\x02\x00\x01'                    # aput v2, v0, v1
                + b'\x11\x00'                            # return-object v0
            )

        def fn_sync_valof(c):
            m_vo = c['m'][(b'Ljava/lang/String;', b'valueOf', b'Ljava/lang/String;', (b'Ljava/lang/Object;',))]
            return (
                b'\x1d\x01'                              # monitor-enter v1(p0)
                + struct.pack('<BBHH', 0x71, 0x10, m_vo, 0x0001)  # String.valueOf(v1)
                + b'\x0c\x00'                            # move-result-object v0
                + b'\x1e\x01'                            # monitor-exit v1
                + b'\x11\x00'                            # return-object v0
            )

        def fn_nullable_put(c):
            f_x = c['f'][(b'Lp/ExprProbe;', b'val', b'I')]
            return (
                b'\x12\x10'
                + struct.pack('<BBH', 0x59, 0x10, f_x)   # iput v0, v1(p0: nullable param!), val (UNPROTECTED)
                + b'\x0e\x00'
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'val', b'I', 0x0001)],
                    'directs': [
                        (b'sinkArr', b'V', (b'[I',), 0x0009, (1, 1, 0, fn_nop)),
                        (b'side', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'rsub0', b'I', (b'I',), 0x0009, (2, 1, 0, fn_rsub0)),
                        (b'fneg', b'F', (b'F',), 0x0009, (2, 1, 0, fn_fneg)),
                        (b'add0', b'I', (b'I',), 0x0009, (2, 1, 0, fn_add0)),
                        (b'fid', b'F', (b'F',), 0x0009, (1, 1, 0, fn_fid)),
                        (b'branchDiv', b'I', (b'I',), 0x0009, (3, 1, 0, fn_branch_div)),
                        (b'escapedArr', b'[I', (), 0x0009, (3, 0, 0, fn_escaped_arr)),
                        (b'syncValOf', b'Ljava/lang/String;', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 0, fn_sync_valof)),
                        (b'nullablePut', b'V', (b'Lp/ExprProbe;',), 0x0009, (2, 1, 0, fn_nullable_put)),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/String;', b'valueOf', b'Ljava/lang/String;', (b'Ljava/lang/Object;',))],
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'mech.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public int val;\n'
                    '    public static void sinkArr(int[] a) {}\n'
                    '    public static void side() {\n'
                    '        try { Class.forName(ExprProbe.class.getName()); } catch (ClassNotFoundException e) {}\n'
                    '    }\n'
                    '    public static int rsub0(int x) { return 0 - x; }\n'
                    '    public static float fneg(float x) { return -x; }\n'
                    '    public static int add0(int x) { return x + 0; }\n'
                    '    public static float fid(float x) { return x; }\n'
                    '    public static int branchDiv(int p) {\n'
                    '        int lim = (p != 0) ? -2147483648 : -2147483647;\n'
                    '        return lim / 10;\n'
                    '    }\n'
                    '    public static int[] escapedArr() {\n'
                    '        int[] a = new int[2];\n'
                    '        sinkArr(a);\n'
                    '        a[0] = 7;\n'
                    '        return a;\n'
                    '    }\n'
                    '    public static String syncValOf(Object o) {\n'
                    '        synchronized (o) { return String.valueOf(o); }\n'
                    '    }\n'
                    '    public static void nullablePut(ExprProbe p) { p.val = 1; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            for gk in ('arith_shifts', 'array_shifts', 'return_shifts', 'monitor_shifts', 'try_shifts', 'polarity_shifts'):
                self.assertEqual(ok_res[gk], [], gk)

            # Negative counterexamples: every single invalid variant MUST fire!
            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public int val;\n'
                    '    public static void sinkArr(int[] a) {}\n'
                    '    public static void side() {\n'
                    '        try { Class.forName(ExprProbe.class.getName()); sinkArr(null); } catch (ClassNotFoundException e) {}\n'
                    '    }\n'
                    '    public static int rsub0(int x) { return 1 - x; }\n'
                    '    public static float fneg(float x) { return 0.0f - x; }\n'
                    '    public static int add0(int x) { return x + 1; }\n'
                    '    public static float fid(float x) { return x + 0.0f; }\n'
                    '    public static int branchDiv(int p) {\n'
                    '        int lim = (p != 0) ? -2147483648 : -2147483647;\n'
                    '        return lim;\n'
                    '    }\n'
                    '    public static int[] escapedArr() {\n'
                    '        int[] a = new int[2];\n'
                    '        sinkArr(a);\n'
                    '        return a;\n'
                    '    }\n'
                    '    public static String syncValOf(Object o) {\n'
                    '        synchronized (o) {}\n'
                    '        return String.valueOf(o);\n'
                    '    }\n'
                    '    public static void nullablePut(ExprProbe p) {\n'
                    '        try { p.val = 1; } catch (NullPointerException ignored) {}\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['arith_shifts']}, {'rsub0', 'fneg', 'add0', 'fid', 'branchDiv'})
            self.assertEqual({m for _, m, _, _ in bad_res['array_shifts']}, {'escapedArr'})
            self.assertEqual({m for _, m, _, _ in bad_res['monitor_shifts']}, {'syncValOf'})
            self.assertEqual({m for _, m, _, _ in bad_res['try_shifts']}, {'side', 'nullablePut'})

    def test_shared_tail_monitorexit_and_sync_field_read_and_outer_catch_head(self):
        # Regression tests for 3 real decompiler bugs fixed in this round:
        # 1) R8 tail-merged `monitor-exit` shared by two disjoint sibling `synchronized` branches (`reqable` Lh8/f$d;->i)
        # 2) `this.field` read inside `synchronized (this)` must NOT be sunk across `monitor-exit` (`Clash` RealConnection.isHealthy)
        # 3) Throwing catch handler shared across an inner sub-try must NOT inline its body inside the sub-try (`reqable` io/flutter/plugin/platform/h.r)
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_shared_exit_sync(c):
            m_a = c['m'][(b'Lp/DecompFixes;', b'branchA', b'V', ())]
            m_b = c['m'][(b'Lp/DecompFixes;', b'branchB', b'V', ())]
            insns = (
                b'\x39\x01\x0a\x00'                              # u=0..1: if-nez v1(p0:I) -> u=10
                + b'\x1d\x02'                                    # u=2: monitor-enter v2(p1)
                + struct.pack('<BBHH', 0x71, 0x00, m_a, 0)       # u=3..5: branchA()
                + b'\x28\x08'                                    # u=6: goto u=14 (shared exit!)
                + b'\x0d\x00'                                    # u=7: move-exception v0
                + b'\x1e\x02'                                    # u=8: monitor-exit v2
                + b'\x27\x00'                                    # u=9: throw v0
                + b'\x1d\x02'                                    # u=10: monitor-enter v2(p1)
                + struct.pack('<BBHH', 0x71, 0x00, m_b, 0)       # u=11..13: branchB()
                + b'\x1e\x02'                                    # u=14: SHARED monitor-exit v2
                + b'\x0e\x00'                                    # u=15: return-void
                + b'\x0d\x00'                                    # u=16: move-exception v0
                + b'\x1e\x02'                                    # u=17: monitor-exit v2
                + b'\x27\x00'                                    # u=18: throw v0
            )
            tries = [
                (3, 3, [], 7),
                (8, 2, [], 7),
                (11, 3, [], 16),
                (17, 2, [], 16),
            ]
            return (insns, tries)

        def fn_sync_read_this(c):
            f_ts = c['f'][(b'Lp/DecompFixes;', b'idleNs', b'J')]
            insns = (
                b'\x1d\x04'                              # u=0: monitor-enter v4(this)
                + struct.pack('<BBH', 0x53, 0x40, f_ts)  # u=1..2: iget-wide v0, v4(this), idleNs
                + b'\x9c\x02\x05\x00'                    # u=3..4: sub-long v2, v5(p1:J), v0 (OUTSIDE try range, before unlock!)
                + b'\x1e\x04'                            # u=5: monitor-exit v4(this)
                + b'\x16\x00\x0a\x00'                    # u=6..7: const-wide/16 v0, 10
                + b'\x31\x00\x02\x00'                    # u=8..9: cmp-long v0, v2, v0
                + b'\x3a\x00\x04\x00'                    # u=10..11: if-ltz v0 -> u=14
                + b'\x12\x10\x0f\x00'                    # u=12..13: const/4 v0, 1; return v0
                + b'\x12\x00\x0f\x00'                    # u=14..15: const/4 v0, 0; return v0
                + b'\x0d\x00'                            # u=16: move-exception v0
                + b'\x1e\x04'                            # u=17: monitor-exit v4
                + b'\x27\x00'                            # u=18: throw v0
            )
            tries = [(1, 2, [], 16)]
            return (insns, tries)

        def fn_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        dex_fixes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/DecompFixes;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'idleNs', b'J', 0x0001)],
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (2, 1, 0, fn_init)),
                        (b'branchA', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'branchB', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'sharedExitSync', b'V', (b'I', b'Ljava/lang/Object;'), 0x0009, (3, 2, 0, fn_shared_exit_sync)),
                    ],
                    'virtuals': [
                        (b'isIdle', b'Z', (b'J',), 0x0001, (7, 3, 0, fn_sync_read_this)),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        src = AscHandler().getclass(dex_fixes, 'Lp/DecompFixes;')
        self.assertNotIn('// monitor-enter', src)
        self.assertNotIn('synchronized (this) {\n        }', src)
        self.assertEqual(src.count('synchronized (p2)'), 2)
        with tempfile.TemporaryDirectory() as tmp:
            dp = Path(tmp) / 'fixes.dex'
            dp.write_bytes(dex_fixes)
            res = run_expr_check(str(dp), jobs=1)
            for gk in ('arith_shifts', 'array_shifts', 'return_shifts', 'monitor_shifts', 'try_shifts', 'polarity_shifts'):
                self.assertEqual(res[gk], [], gk)

    def test_int_eq_bool_coercion_and_unprotected_cond_call_before_try(self):
        # Regression tests for 2 real decompiler defects caught by Gates 15 & 16 on Clash.apk:
        # 1) `if-eq vInt, vBool` must widen `vBool` to `((vBool) ? 1 : 0)`, NEVER narrow `vInt` to `(vInt != 0)`
        #    (SupportMenuInflater.parseMenu bug where `eventType == 1` became `(eventType != 0) == true`!)
        # 2) Unprotected `if (isEnabled())` before `try { beginSection(); } finally { endSection(); }`
        #    must NOT be pulled inside `try` (AppInitializer.doInitialize bug!)
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        def fn_int_vs_bool(c):
            m_on1 = c['m'][(b'Lp/ClashFixes;', b'onEndDoc', b'V', ())]
            return (
                b'\x33\x21\x05\x00'                        # if-ne v1(p0:I), v2(p1:Z) -> +5
                + struct.pack('<BBHH', 0x71, 0x00, m_on1, 0)
                + b'\x0e\x00'
            )

        def fn_cond_before_try(c):
            m_en = c['m'][(b'Lp/ClashFixes;', b'isEnabled', b'Z', ())]
            m_beg = c['m'][(b'Lp/ClashFixes;', b'beginSec', b'V', ())]
            m_work = c['m'][(b'Lp/ClashFixes;', b'doWork', b'V', ())]
            m_end = c['m'][(b'Lp/ClashFixes;', b'endSec', b'V', ())]
            insns = (
                struct.pack('<BBHH', 0x71, 0x00, m_en, 0)      # u=0..2: isEnabled() -- UNPROTECTED!
                + b'\x0a\x00'                                  # u=3: move-result v0
                + b'\x38\x00\x05\x00'                          # u=4..5: if-eqz v0 -> u=9 (doWork)
                + struct.pack('<BBHH', 0x71, 0x00, m_beg, 0)   # u=6..8: beginSec() -- PROTECTED!
                + struct.pack('<BBHH', 0x71, 0x00, m_work, 0)  # u=9..11: doWork() -- PROTECTED!
                + struct.pack('<BBHH', 0x71, 0x00, m_end, 0)   # u=12..14: endSec()
                + b'\x0e\x00'                                  # u=15: return-void
                + b'\x0d\x00'                                  # u=16: move-exception v0
                + struct.pack('<BBHH', 0x71, 0x00, m_end, 0)   # u=17..19: endSec()
                + b'\x27\x00'                                  # u=20: throw v0
            )
            tries = [(6, 6, [], 16)]
            return (insns, tries)

        dex_cf = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ClashFixes;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'onEndDoc', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'isEnabled', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'beginSec', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'doWork', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'endSec', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'checkIntEqBool', b'V', (b'I', b'Z'), 0x0009, (3, 2, 0, fn_int_vs_bool)),
                        (b'traceInit', b'V', (), 0x0009, (1, 0, 0, fn_cond_before_try)),
                    ],
                }
            ]
        )
        src = AscHandler().getclass(dex_cf, 'Lp/ClashFixes;')
        self.assertNotIn('!= 0) ==', src)
        self.assertIn('((p2) ? 1 : 0)', src)
        self.assertLess(src.index('ClashFixes.isEnabled()'), src.index('try {'))
        with tempfile.TemporaryDirectory() as tmp:
            dp = Path(tmp) / 'cf.dex'
            dp.write_bytes(dex_cf)
            res = run_expr_check(str(dp), jobs=1)
            for gk in ('arith_shifts', 'array_shifts', 'return_shifts', 'monitor_shifts', 'try_shifts', 'polarity_shifts'):
                self.assertEqual(res[gk], [], gk)

    def test_gate16_return_atoms_float_bits_sipush_and_null_ref_counterexamples(self):
        # 1) Big-endian `sipush 256; ireturn` vs DEX `const/16 256; return` (and counterexample 257 / swapped)
        # 2) Float IEEE-754 bit return atoms `0.5f` vs `1.0f` (`LIT_I` on DEX vs `LIT_F` on JVM, plus `-0.0f` vs `+0.0f` counterexample)
        # 3) Local-slot boolean return join `boolean r = false; if (a) { if (b) r = true; } return r;` (and `!b` counterexample)
        # 4) Reference `null` vs non-null parameter `return z ? null : s;` (swapped `!z` counterexample must fire!)
        def fn_sipush256(_c):
            return (
                b'\x13\x00\x0a\x00'  # const/16 v0, 10
                + b'\x37\x01\x05\x00'  # if-le v1(p0), v0 -> +5
                + b'\x13\x00\x00\x01'  # const/16 v0, 256
                + b'\x0f\x00'          # return v0
                + b'\x13\x00\xa0\x00'  # const/16 v0, 160
                + b'\x0f\x00'          # return v0
            )

        def fn_float_ternary(_c):
            return (
                b'\x38\x01\x05\x00'    # if-eqz v1(p0) -> +5
                + b'\x15\x00\x00\x3f'  # const/high16 v0, 0x3f000000 (0.5f)
                + b'\x0f\x00'          # return v0
                + b'\x15\x00\x80\x3f'  # const/high16 v0, 0x3f800000 (1.0f)
                + b'\x0f\x00'          # return v0
            )

        def fn_float_signed_zero(_c):
            return (
                b'\x38\x01\x04\x00'    # if-eqz v1(p0) -> +4
                + b'\x12\x00\x0f\x00'  # const/4 v0, 0 (+0.0f); return v0
                + b'\x15\x00\x00\x80'  # const/high16 v0, 0x80000000 (-0.0f)
                + b'\x0f\x00'          # return v0
            )

        def fn_local_bool(_c):
            return (
                b'\x38\x01\x06\x00'    # if-eqz v1(p0:Z) -> +6 (ret 0)
                + b'\x38\x02\x04\x00'  # if-eqz v2(p1:Z) -> +4 (ret 0)
                + b'\x12\x10\x0f\x00'  # const/4 v0, 1; return v0
                + b'\x12\x00\x0f\x00'  # const/4 v0, 0; return v0
            )

        def fn_null_or_param(_c):
            return (
                b'\x38\x01\x04\x00'    # if-eqz v1(p0:Z) -> +4 (return s)
                + b'\x12\x00\x11\x00'  # const/4 v0, 0; return-object v0
                + b'\x11\x02'          # return-object v2(p1:String)
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'sipush256', b'I', (b'I',), 0x0009, (2, 1, 0, fn_sipush256)),
                        (b'floatTernary', b'F', (b'I',), 0x0009, (2, 1, 0, fn_float_ternary)),
                        (b'floatSignedZero', b'F', (b'I',), 0x0009, (2, 1, 0, fn_float_signed_zero)),
                        (b'localBool', b'Z', (b'Z', b'Z'), 0x0009, (3, 2, 0, fn_local_bool)),
                        (b'nullOrParam', b'Ljava/lang/String;', (b'Z', b'Ljava/lang/String;'), 0x0009, (3, 2, 0, fn_null_or_param)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'ret_atom.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static int sipush256(int x) { if (x > 10) return 256; return 160; }\n'
                    '    public static float floatTernary(int x) { return x != 0 ? 0.5f : 1.0f; }\n'
                    '    public static float floatSignedZero(int x) { return x != 0 ? 0.0f : -0.0f; }\n'
                    '    public static boolean localBool(boolean a, boolean b) {\n'
                    '        boolean r = false;\n'
                    '        if (a) { if (b) { r = true; } }\n'
                    '        return r;\n'
                    '    }\n'
                    '    public static String nullOrParam(boolean z, String s) { return z ? null : s; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static int sipush256(int x) { if (x > 10) return 1; return 160; }\n'
                    '    public static float floatTernary(int x) { return x != 0 ? 1.0f : 0.5f; }\n'
                    '    public static float floatSignedZero(int x) { return x != 0 ? -0.0f : 0.0f; }\n'
                    '    public static boolean localBool(boolean a, boolean b) {\n'
                    '        boolean r = false;\n'
                    '        if (a) { if (!b) { r = true; } }\n'
                    '        return r;\n'
                    '    }\n'
                    '    public static String nullOrParam(boolean z, String s) { return !z ? null : s; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'sipush256', 'floatTernary', 'floatSignedZero', 'localBool', 'nullOrParam'})

    def test_gate16_pdom_pass_continuation_expansion_and_asymmetry_counterexamples(self):
        # 1) Shared post-dominator `return 1` in DEX (`PASS`) vs tail-duplicated `return true;` in javac
        # 2) Shared post-dominator `cleanup()` in DEX (`PASS`) vs tail-duplicated `cleanup(); return;` in javac
        # 3) Asymmetry-collapse counterexample: `if (z) work(); work();` vs flipped `if (!z) work(); work();` MUST fire!
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_shared_ret1(c):
            m_w = c['m'][(b'Lp/ExprProbe;', b'work', b'V', ())]
            return (
                b'\x38\x01\x05\x00'  # if-eqz v1(p0:Z) -> +5 (B_ret1)
                + struct.pack('<BBHH', 0x71, 0x00, m_w, 0)
                + b'\x12\x10\x0f\x00'  # B_ret1: const/4 v0, 1; return v0
            )

        def fn_shared_cleanup(c):
            m_w = c['m'][(b'Lp/ExprProbe;', b'work', b'V', ())]
            m_cl = c['m'][(b'Lp/ExprProbe;', b'cleanup', b'V', ())]
            return (
                b'\x38\x01\x05\x00'  # if-eqz v1(p0:Z) -> +5 (B_clean)
                + struct.pack('<BBHH', 0x71, 0x00, m_w, 0)
                + struct.pack('<BBHH', 0x71, 0x00, m_cl, 0)  # B_clean: cleanup()
                + b'\x0e\x00'
            )

        def fn_same_call_collapse(c):
            m_w = c['m'][(b'Lp/ExprProbe;', b'work', b'V', ())]
            return (
                b'\x38\x01\x05\x00'  # if-eqz v1(p0:Z) -> +5 (B_dup)
                + struct.pack('<BBHH', 0x71, 0x00, m_w, 0)
                + struct.pack('<BBHH', 0x71, 0x00, m_w, 0)  # B_dup: work()
                + b'\x0e\x00'
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'work', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'cleanup', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'sharedRet1', b'Z', (b'Z',), 0x0009, (2, 1, 0, fn_shared_ret1)),
                        (b'sharedCleanup', b'V', (b'Z',), 0x0009, (2, 1, 0, fn_shared_cleanup)),
                        (b'sameCallCollapse', b'V', (b'Z',), 0x0009, (2, 1, 0, fn_same_call_collapse)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'pdom_cont.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void work() {}\n'
                    '    public static void cleanup() {}\n'
                    '    public static boolean sharedRet1(boolean z) {\n'
                    '        if (z) { work(); return true; }\n'
                    '        return true;\n'
                    '    }\n'
                    '    public static void sharedCleanup(boolean z) {\n'
                    '        if (z) { work(); cleanup(); return; }\n'
                    '        cleanup();\n'
                    '    }\n'
                    '    public static void sameCallCollapse(boolean z) {\n'
                    '        if (z) { work(); }\n'
                    '        work();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void work() {}\n'
                    '    public static void cleanup() {}\n'
                    '    public static boolean sharedRet1(boolean z) {\n'
                    '        if (!z) { work(); return true; }\n'
                    '        return true;\n'
                    '    }\n'
                    '    public static void sharedCleanup(boolean z) {\n'
                    '        if (!z) { work(); cleanup(); return; }\n'
                    '        cleanup();\n'
                    '    }\n'
                    '    public static void sameCallCollapse(boolean z) {\n'
                    '        if (!z) { work(); }\n'
                    '        work();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'sharedRet1', 'sharedCleanup', 'sameCallCollapse'})

    def test_gate16_cmp_pair_long_compare_multi_branch_and_counterexamples(self):
        # 1) Multi-block `cmp-long v0, a, b; if-ltz v0 ...; if-gtz v0 ...` vs `int c = Long.compare(a, b);`
        # 2) `cmp-long` against constant `100L` vs `Long.compare(a, 100L)` (counterexample `101L` and `<= 0`)
        # 3) `cmpl-float` multi-branch vs `$AscCmp.cmpl` (counterexample `Float.compare` must fire due to NaN/-0.0f!)
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_cmp_long_multi(c):
            m_lt = c['m'][(b'Lp/ExprProbe;', b'onLt', b'V', ())]
            m_gt = c['m'][(b'Lp/ExprProbe;', b'onGt', b'V', ())]
            m_eq = c['m'][(b'Lp/ExprProbe;', b'onEq', b'V', ())]
            # regs=5, ins=4 -> v1..v2=p0(J), v3..v4=p1(J)
            return (
                b'\x31\x00\x01\x03'  # u=0..1: cmp-long v0, v1, v3
                + b'\x3a\x00\x0a\x00'  # u=2..3: if-ltz v0 -> u=12 (onLt)
                + b'\x3c\x00\x0c\x00'  # u=4..5: if-gtz v0 -> u=16 (onGt)
                + struct.pack('<BBHH', 0x71, 0x00, m_eq, 0)  # u=6..8: onEq()
                + b'\x0e\x00'          # u=9: return-void
                + b'\x00\x00\x00\x00'  # u=10..11: nop; nop
                + struct.pack('<BBHH', 0x71, 0x00, m_lt, 0)  # u=12..14: onLt()
                + b'\x0e\x00'          # u=15: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_gt, 0)  # u=16..18: onGt()
                + b'\x0e\x00'          # u=19: return-void
            )

        def fn_cmp_long_const(c):
            m_lt = c['m'][(b'Lp/ExprProbe;', b'onLt', b'V', ())]
            m_gt = c['m'][(b'Lp/ExprProbe;', b'onGt', b'V', ())]
            # regs=5, ins=2 -> v3..v4=p0(J)
            return (
                b'\x16\x01\x64\x00'    # const-wide/16 v1, 100
                + b'\x31\x00\x03\x01'  # cmp-long v0, v3, v1
                + b'\x3a\x00\x06\x00'  # if-ltz v0 -> +6 (onLt)
                + struct.pack('<BBHH', 0x71, 0x00, m_gt, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_lt, 0)
                + b'\x0e\x00'
            )

        def fn_cmp_float_multi(c):
            m_lt = c['m'][(b'Lp/ExprProbe;', b'onLt', b'V', ())]
            m_gt = c['m'][(b'Lp/ExprProbe;', b'onGt', b'V', ())]
            m_eq = c['m'][(b'Lp/ExprProbe;', b'onEq', b'V', ())]
            # regs=3, ins=2 -> v1=p0(F), v2=p1(F)
            return (
                b'\x2d\x00\x01\x02'    # u=0..1: cmpl-float v0, v1, v2
                + b'\x3a\x00\x08\x00'  # u=2..3: if-ltz v0 -> u=10 (onLt)
                + b'\x3c\x00\x0a\x00'  # u=4..5: if-gtz v0 -> u=14 (onGt)
                + struct.pack('<BBHH', 0x71, 0x00, m_eq, 0)  # u=6..8: onEq()
                + b'\x0e\x00'          # u=9: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_lt, 0)  # u=10..12: onLt()
                + b'\x0e\x00'          # u=13: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_gt, 0)  # u=14..16: onGt()
                + b'\x0e\x00'          # u=17: return-void
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'onLt', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onGt', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onEq', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'cmpLongMulti', b'V', (b'J', b'J'), 0x0009, (5, 4, 0, fn_cmp_long_multi)),
                        (b'cmpLongConst', b'V', (b'J',), 0x0009, (5, 2, 0, fn_cmp_long_const)),
                        (b'cmpLongLe', b'V', (b'J',), 0x0009, (5, 2, 0, fn_cmp_long_const)),
                        (b'cmpFloatMulti', b'V', (b'F', b'F'), 0x0009, (3, 2, 0, fn_cmp_float_multi)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'cmp_pair.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    static final class $AscCmp {\n'
                    '        static int cmpl(float a, float b) { return a < b ? -1 : (a == b ? 0 : (a > b ? 1 : -1)); }\n'
                    '    }\n'
                    '    public static void onLt() {}\n'
                    '    public static void onGt() {}\n'
                    '    public static void onEq() {}\n'
                    '    public static void cmpLongMulti(long a, long b) {\n'
                    '        int c = Long.compare(a, b);\n'
                    '        if (c < 0) onLt(); else if (c > 0) onGt(); else onEq();\n'
                    '    }\n'
                    '    public static void cmpLongConst(long a) {\n'
                    '        int c = Long.compare(a, 100L);\n'
                    '        if (c < 0) onLt(); else onGt();\n'
                    '    }\n'
                    '    public static void cmpLongLe(long a) {\n'
                    '        int c = Long.compare(a, 100L);\n'
                    '        if (c < 0) onLt(); else onGt();\n'
                    '    }\n'
                    '    public static void cmpFloatMulti(float a, float b) {\n'
                    '        int c = $AscCmp.cmpl(a, b);\n'
                    '        if (c < 0) onLt(); else if (c > 0) onGt(); else onEq();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onLt() {}\n'
                    '    public static void onGt() {}\n'
                    '    public static void onEq() {}\n'
                    '    public static void cmpLongMulti(long a, long b) {\n'
                    '        int c = Long.compare(b, a);\n'
                    '        if (c < 0) onLt(); else if (c > 0) onGt(); else onEq();\n'
                    '    }\n'
                    '    public static void cmpLongConst(long a) {\n'
                    '        int c = Long.compare(a, 101L);\n'
                    '        if (c < 0) onLt(); else onGt();\n'
                    '    }\n'
                    '    public static void cmpLongLe(long a) {\n'
                    '        int c = Long.compare(a, 100L);\n'
                    '        if (c <= 0) onLt(); else onGt();\n'
                    '    }\n'
                    '    public static void cmpFloatMulti(float a, float b) {\n'
                    '        int c = Float.compare(a, b);\n'
                    '        if (c < 0) onLt(); else if (c > 0) onGt(); else onEq();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'cmpLongMulti', 'cmpLongConst', 'cmpLongLe', 'cmpFloatMulti'})

    def test_gate16_jls_const_sfields_and_float_const_branch_counterexamples(self):
        import hashlib
        import zlib

        def _attach_sv(dex_raw: bytes, enc_arr: bytes) -> bytes:
            b = bytearray(dex_raw)
            sv_off = len(b)
            b.extend(enc_arr)
            cdefs_off = struct.unpack_from('<I', b, 100)[0]
            data_off = struct.unpack_from('<I', b, 108)[0]
            struct.pack_into('<I', b, cdefs_off + 28, sv_off)
            struct.pack_into('<I', b, 32, len(b))
            struct.pack_into('<I', b, 104, len(b) - data_off)
            b[12:32] = hashlib.sha1(b[32:]).digest()
            struct.pack_into('<I', b, 8, zlib.adler32(b[12:]) & 0xFFFFFFFF)
            return bytes(b)

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_bool_src(_c):
            return b'\x12\x10\x0f\x00'

        def fn_clinit(c):
            m_src = c['m'][(b'Lp/ExprProbe;', b'computeDyn', b'Z', ())]
            f_dyn = c['f'][(b'Lp/ExprProbe;', b'DYN_FLAG', b'Z')]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_src, 0)
                + b'\x0a\x00'
                + struct.pack('<BBH', 0x6a, 0x00, f_dyn)  # sput-boolean v0, DYN_FLAG
                + b'\x0e\x00'
            )

        def fn_match_res(c):
            f_id = c['f'][(b'Lp/ExprProbe;', b'R_ID', b'I')]
            m_y = c['m'][(b'Lp/ExprProbe;', b'onYes', b'V', ())]
            m_n = c['m'][(b'Lp/ExprProbe;', b'onNo', b'V', ())]
            return (
                struct.pack('<BBH', 0x60, 0x00, f_id)  # sget v0, R_ID
                + b'\x33\x01\x06\x00'                  # if-ne v1(p0), v0 -> +6 (onNo)
                + struct.pack('<BBHH', 0x71, 0x00, m_y, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_n, 0)
                + b'\x0e\x00'
            )

        def fn_dead_if_false(c):
            f_tf = c['f'][(b'Lp/ExprProbe;', b'TESTING_FALSE', b'Z')]
            m_y = c['m'][(b'Lp/ExprProbe;', b'onYes', b'V', ())]
            m_n = c['m'][(b'Lp/ExprProbe;', b'onNo', b'V', ())]
            return (
                struct.pack('<BBH', 0x63, 0x00, f_tf)  # u=0..1: sget-boolean v0, TESTING_FALSE
                + b'\x38\x00\x05\x00'                  # u=2..3: if-eqz v0 -> u=7
                + struct.pack('<BBHH', 0x71, 0x00, m_y, 0)  # u=4..6: dead onYes()
                + b'\x38\x01\x06\x00'                  # u=7..8: if-eqz v1(p0) -> u=13 (onNo)
                + struct.pack('<BBHH', 0x71, 0x00, m_y, 0)  # u=9..11: onYes()
                + b'\x0e\x00'                          # u=12: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_n, 0)  # u=13..15: onNo()
                + b'\x0e\x00'                          # u=16: return-void
            )

        def fn_live_if_true(c):
            f_tt = c['f'][(b'Lp/ExprProbe;', b'TESTING_TRUE', b'Z')]
            m_y = c['m'][(b'Lp/ExprProbe;', b'onYes', b'V', ())]
            m_n = c['m'][(b'Lp/ExprProbe;', b'onNo', b'V', ())]
            return (
                struct.pack('<BBH', 0x63, 0x00, f_tt)  # u=0..1: sget-boolean v0, TESTING_TRUE
                + b'\x38\x00\x08\x00'                  # u=2..3: if-eqz v0 -> u=10 (onNo)
                + b'\x38\x01\x06\x00'                  # u=4..5: if-eqz v1(p0) -> u=10 (onNo)
                + struct.pack('<BBHH', 0x71, 0x00, m_y, 0)  # u=6..8: onYes()
                + b'\x0e\x00'                          # u=9: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_n, 0)  # u=10..12: onNo()
                + b'\x0e\x00'                          # u=13: return-void
            )

        def fn_dyn_flag(c):
            f_dyn = c['f'][(b'Lp/ExprProbe;', b'DYN_FLAG', b'Z')]
            m_y = c['m'][(b'Lp/ExprProbe;', b'onYes', b'V', ())]
            m_n = c['m'][(b'Lp/ExprProbe;', b'onNo', b'V', ())]
            return (
                struct.pack('<BBH', 0x63, 0x00, f_dyn)
                + b'\x38\x00\x06\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_y, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_n, 0)
                + b'\x0e\x00'
            )

        def fn_f2d_const(c):
            m_y = c['m'][(b'Lp/ExprProbe;', b'onYes', b'V', ())]
            m_n = c['m'][(b'Lp/ExprProbe;', b'onNo', b'V', ())]
            # regs=5, ins=1 -> v4=p0(I)
            return (
                b'\x15\x00\x80\x3f'    # u=0..1: const/high16 v0, 0x3f800000 (1.0f)
                + b'\x89\x00'          # u=2: float-to-double v0..v1, v0
                + b'\x16\x02\x00\x00'  # u=3..4: const-wide/16 v2..v3, 0
                + b'\x2f\x00\x00\x02'  # u=5..6: cmpl-double v0, v0, v2
                + b'\x3d\x00\x08\x00'  # u=7..8: if-lez v0 -> u=15 (onNo)
                + b'\x38\x04\x06\x00'  # u=9..10: if-eqz v4(p0) -> u=15 (onNo)
                + struct.pack('<BBHH', 0x71, 0x00, m_y, 0)  # u=11..13: onYes()
                + b'\x0e\x00'          # u=14: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_n, 0)  # u=15..17: onNo()
                + b'\x0e\x00'          # u=18: return-void
            )

        base_dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'DYN_FLAG', b'Z', 0x0019),
                        (b'R_ID', b'I', 0x0019),
                        (b'TESTING_FALSE', b'Z', 0x0019),
                        (b'TESTING_TRUE', b'Z', 0x0019),
                    ],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (1, 0, 0, fn_clinit)),
                        (b'computeDyn', b'Z', (), 0x0009, (1, 0, 0, fn_bool_src)),
                        (b'onYes', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onNo', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'matchResId', b'V', (b'I',), 0x0009, (2, 1, 0, fn_match_res)),
                        (b'deadIfFalse', b'V', (b'I',), 0x0009, (2, 1, 0, fn_dead_if_false)),
                        (b'liveIfTrue', b'V', (b'I',), 0x0009, (2, 1, 0, fn_live_if_true)),
                        (b'dynClinitFlag', b'V', (), 0x0009, (1, 0, 0, fn_dyn_flag)),
                        (b'f2dConst', b'V', (b'I',), 0x0009, (5, 1, 0, fn_f2d_const)),
                    ],
                }
            ]
        )
        # static_values for [DYN_FLAG=false, R_ID=2131230874, TESTING_FALSE=false, TESTING_TRUE=true]
        enc_sv = b'\x04\x1f\x64' + struct.pack('<i', 2131230874) + b'\x1f\x3f'
        dex_bytes = _attach_sv(base_dex, enc_sv)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'jls_const.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static final boolean DYN_FLAG;\n'
                    '    public static final int R_ID = 2131230874;\n'
                    '    public static final boolean TESTING_FALSE = false;\n'
                    '    public static final boolean TESTING_TRUE = true;\n'
                    '    static { DYN_FLAG = computeDyn(); }\n'
                    '    public static boolean computeDyn() { return true; }\n'
                    '    public static void onYes() {}\n'
                    '    public static void onNo() {}\n'
                    '    public static void matchResId(int id) { if (id == R_ID) onYes(); else onNo(); }\n'
                    '    public static void deadIfFalse(int x) {\n'
                    '        if (TESTING_FALSE) onYes();\n'
                    '        if (x != 0) onYes(); else onNo();\n'
                    '    }\n'
                    '    public static void liveIfTrue(int x) {\n'
                    '        if (TESTING_TRUE && x != 0) onYes(); else onNo();\n'
                    '    }\n'
                    '    public static void dynClinitFlag() { if (DYN_FLAG) onYes(); else onNo(); }\n'
                    '    public static void f2dConst(int x) {\n'
                    '        if (((double) 1.0f) > 0.0 && x != 0) onYes(); else onNo();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static final boolean DYN_FLAG;\n'
                    '    public static final int R_ID = 2131230874;\n'
                    '    public static final boolean TESTING_FALSE = false;\n'
                    '    public static final boolean TESTING_TRUE = true;\n'
                    '    static { DYN_FLAG = computeDyn(); }\n'
                    '    public static boolean computeDyn() { return true; }\n'
                    '    public static void onYes() {}\n'
                    '    public static void onNo() {}\n'
                    '    public static void matchResId(int id) { if (id == 2131230875) onYes(); else onNo(); }\n'
                    '    public static void deadIfFalse(int x) {\n'
                    '        if (TESTING_FALSE) onYes();\n'
                    '        if (x != 0) onYes(); else onNo();\n'
                    '    }\n'
                    '    public static void liveIfTrue(int x) {\n'
                    '        if (false && x != 0) onYes(); else onNo();\n'
                    '    }\n'
                    '    public static void dynClinitFlag() { if (false) onYes(); else onNo(); }\n'
                    '    public static void f2dConst(int x) {\n'
                    '        if (((double) 1.0f) > 0.0 && x == 0) onYes(); else onNo();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'matchResId', 'liveIfTrue', 'dynClinitFlag', 'f2dConst'})

    def test_gate16_dead_noop_dex_diamond_and_live_register_counterexamples(self):
        # 1) Empty `if (check()) {}` and compound `if (s != 4 && s == 3) {}` and dead-reg write -> 0 shifts
        # 2) Counterexample A: `v0` is LIVE at join (`sink(v0)`) -> eliminating branch MUST fire!
        # 3) Counterexample B: `div-int` (may throw ArithmeticException) even with dead dest reg -> MUST fire!
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        def fn_empty_call_if(c):
            m_chk = c['m'][(b'Lp/ExprProbe;', b'check', b'Z', ())]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_chk, 0)
                + b'\x0a\x00'          # move-result v0
                + b'\x38\x00\x02\x00'  # if-eqz v0 -> +2 (return-void; fallthrough is also return-void!)
                + b'\x0e\x00'
            )

        def fn_empty_compound_if(c):
            m_dn = c['m'][(b'Lp/ExprProbe;', b'onDone', b'V', ())]
            return (
                b'\x12\x40'            # u=0: const/4 v0, 4
                + b'\x32\x01\x06\x00'  # u=1..2: if-eq v1(p0), v0 -> u=7 (onDone)
                + b'\x12\x30'          # u=3: const/4 v0, 3
                + b'\x33\x01\x03\x00'  # u=4..5: if-ne v1(p0), v0 -> u=7 (onDone)
                + b'\x28\x01'          # u=6: goto +1 -> u=7 (onDone)
                + struct.pack('<BBHH', 0x71, 0x00, m_dn, 0)  # u=7..9: onDone()
                + b'\x0e\x00'          # u=10: return-void
            )

        def fn_dead_reg_if(_c):
            return (
                b'\x13\x00\x0a\x00'    # u=0..1: const/16 v0, 10
                + b'\x38\x01\x04\x00'  # u=2..3: if-eqz v1(p0) -> u=6 (return-void)
                + b'\x13\x00\x14\x00'  # u=4..5: const/16 v0, 20 (DEAD!)
                + b'\x0e\x00'          # u=6: return-void
            )

        def fn_live_reg_if(c):
            m_sk = c['m'][(b'Lp/ExprProbe;', b'sink', b'V', (b'I',))]
            return (
                b'\x13\x00\x0a\x00'    # u=0..1: const/16 v0, 10
                + b'\x38\x01\x04\x00'  # u=2..3: if-eqz v1(p0) -> u=6 (sink(v0))
                + b'\x13\x00\x14\x00'  # u=4..5: const/16 v0, 20 (LIVE into sink(v0)!)
                + struct.pack('<BBHH', 0x71, 0x10, m_sk, 0x0000)  # u=6..8: sink(v0)
                + b'\x0e\x00'          # u=9: return-void
            )

        def fn_div_throw_if(_c):
            return (
                b'\x38\x01\x04\x00'    # u=0..1: if-eqz v1(p0) -> u=4 (return-void)
                + b'\x93\x00\x01\x02'  # u=2..3: div-int v0, v1(p0), v2(p1) (DEAD v0, MAY THROW!)
                + b'\x0e\x00'          # u=4: return-void
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'check', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'onDone', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'sink', b'V', (b'I',), 0x0009, (1, 1, 0, fn_nop)),
                        (b'emptyCallIf', b'V', (), 0x0009, (1, 0, 0, fn_empty_call_if)),
                        (b'emptyCompoundIf', b'V', (b'I',), 0x0009, (2, 1, 0, fn_empty_compound_if)),
                        (b'deadRegIf', b'V', (b'I',), 0x0009, (2, 1, 0, fn_dead_reg_if)),
                        (b'liveRegIf', b'V', (b'I',), 0x0009, (2, 1, 0, fn_live_reg_if)),
                        (b'divThrowIf', b'V', (b'I', b'I'), 0x0009, (3, 2, 0, fn_div_throw_if)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'dead_nop.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean check() { return true; }\n'
                    '    public static void onDone() {}\n'
                    '    public static void sink(int v) {}\n'
                    '    public static void emptyCallIf() { if (check()) {} }\n'
                    '    public static void emptyCompoundIf(int s) { if (s != 4 && s == 3) {} onDone(); }\n'
                    '    public static void deadRegIf(int x) { if (x != 0) {} }\n'
                    '    public static void liveRegIf(int x) { sink(x != 0 ? 20 : 10); }\n'
                    '    public static void divThrowIf(int x, int y) { if (x != 0) { int unused = x / y; } }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean check() { return true; }\n'
                    '    public static void onDone() {}\n'
                    '    public static void sink(int v) {}\n'
                    '    public static void emptyCallIf() { if (check()) {} }\n'
                    '    public static void emptyCompoundIf(int s) { if (s != 4 && s == 3) {} onDone(); }\n'
                    '    public static void deadRegIf(int x) { if (x != 0) {} }\n'
                    '    public static void liveRegIf(int x) { sink(10); }\n'
                    '    public static void divThrowIf(int x, int y) {}\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'liveRegIf', 'divThrowIf'})

    def test_gate16_z01_phi_and_bitwise_closure_and_nonbool_counterexamples(self):
        # 1) `{0, 1}` Phi join across multi-statement arm: `v = 0; if (a > 5) { work(); v = 1; } if (v == 1) onHit else onMiss`
        #    matches `boolean v = false; ... if (v) onHit(); else onMiss();`
        # 2) `{0, 1}` bitwise `or-int` `return callA() | callB();` matches `(callA() | callB())` / `!= 0`
        # 3) Counterexamples:
        #    - Non-boolean `{0, 2}` Phi (`v = 0; if (a > 5) { work(); v = 2; } if (v == 1) ...` vs `if (v != 0) ...`) MUST fire!
        #    - Flipped `{0, 1}` Phi (`if (!v) onHit(); else onMiss();`) MUST fire!
        #    - Wrong boolean parameter (`if (b)` instead of `if (a)`) MUST fire!
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        def fn_phi_bool01(c):
            m_w = c['m'][(b'Lp/ExprProbe;', b'work', b'V', ())]
            m_h = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_m = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            # regs=3, ins=1 -> v2=p0(I)
            return (
                b'\x12\x00'            # u=0: const/4 v0, 0
                + b'\x12\x51'          # u=1: const/4 v1, 5
                + b'\x37\x12\x06\x00'  # u=2..3: if-le v2(p0), v1 -> u=8 (test_v0)
                + struct.pack('<BBHH', 0x71, 0x00, m_w, 0)  # u=4..6: work()
                + b'\x12\x10'          # u=7: const/4 v0, 1
                + b'\x12\x11'          # u=8: const/4 v1, 1
                + b'\x33\x10\x06\x00'  # u=9..10: if-ne v0, v1 -> u=15 (onMiss)
                + struct.pack('<BBHH', 0x71, 0x00, m_h, 0)  # u=11..13: onHit()
                + b'\x0e\x00'          # u=14: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_m, 0)  # u=15..17: onMiss()
                + b'\x0e\x00'          # u=18: return-void
            )

        def fn_phi_nonbool02(c):
            m_w = c['m'][(b'Lp/ExprProbe;', b'work', b'V', ())]
            m_h = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_m = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            return (
                b'\x12\x00'            # const/4 v0, 0
                + b'\x12\x51'          # const/4 v1, 5
                + b'\x37\x12\x06\x00'  # if-le v2(p0), v1 -> u=8
                + struct.pack('<BBHH', 0x71, 0x00, m_w, 0)
                + b'\x12\x20'          # const/4 v0, 2 (NOT in {0, 1}!)
                + b'\x12\x11'          # const/4 v1, 1
                + b'\x33\x10\x06\x00'  # if-ne v0, v1 -> onMiss
                + struct.pack('<BBHH', 0x71, 0x00, m_h, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_m, 0)
                + b'\x0e\x00'
            )

        def fn_bool_or_ret(c):
            m_a = c['m'][(b'Lp/ExprProbe;', b'callA', b'Z', ())]
            m_b = c['m'][(b'Lp/ExprProbe;', b'callB', b'Z', ())]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_a, 0)
                + b'\x0a\x00'          # move-result v0
                + struct.pack('<BBHH', 0x71, 0x00, m_b, 0)
                + b'\x0a\x01'          # move-result v1
                + b'\xb6\x10'          # or-int/2addr v0, v1
                + b'\x0f\x00'          # return v0
            )

        def fn_two_bool_params(c):
            m_h = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_m = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            # regs=2, ins=2 -> v0=p0(Z), v1=p1(Z)
            return (
                b'\x38\x00\x06\x00'    # if-eqz v0(p0) -> onMiss
                + struct.pack('<BBHH', 0x71, 0x00, m_h, 0)
                + b'\x0e\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_m, 0)
                + b'\x0e\x00'
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'work', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onHit', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onMiss', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'callA', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'callB', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'phiBool01', b'V', (b'I',), 0x0009, (3, 1, 0, fn_phi_bool01)),
                        (b'phiBoolFlip', b'V', (b'I',), 0x0009, (3, 1, 0, fn_phi_bool01)),
                        (b'phiNonBool02', b'V', (b'I',), 0x0009, (3, 1, 0, fn_phi_nonbool02)),
                        (b'boolOrRet', b'I', (), 0x0009, (2, 0, 0, fn_bool_or_ret)),
                        (b'twoBoolParams', b'V', (b'Z', b'Z'), 0x0009, (2, 2, 0, fn_two_bool_params)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dp = t / 'z01.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                t / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void work() {}\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static boolean callA() { return true; }\n'
                    '    public static boolean callB() { return true; }\n'
                    '    public static void phiBool01(int a) {\n'
                    '        boolean v = false;\n'
                    '        if (a > 5) { work(); v = true; }\n'
                    '        if (v) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void phiBoolFlip(int a) {\n'
                    '        boolean v = false;\n'
                    '        if (a > 5) { work(); v = true; }\n'
                    '        if (v) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void phiNonBool02(int a) {\n'
                    '        int v = 0;\n'
                    '        if (a > 5) { work(); v = 2; }\n'
                    '        if (v == 1) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static int boolOrRet() { return (callA() | callB()) ? 1 : 0; }\n'
                    '    public static void twoBoolParams(boolean a, boolean b) { if (a) onHit(); else onMiss(); }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                t / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void work() {}\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static boolean callA() { return true; }\n'
                    '    public static boolean callB() { return true; }\n'
                    '    public static void phiBool01(int a) {\n'
                    '        boolean v = false;\n'
                    '        if (a > 5) { work(); v = true; }\n'
                    '        if (v) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void phiBoolFlip(int a) {\n'
                    '        boolean v = false;\n'
                    '        if (a > 5) { work(); v = true; }\n'
                    '        if (!v) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void phiNonBool02(int a) {\n'
                    '        int v = 0;\n'
                    '        if (a > 5) { work(); v = 2; }\n'
                    '        if (v != 0) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static int boolOrRet() { return (callA() | callB()) ? 1 : 0; }\n'
                    '    public static void twoBoolParams(boolean a, boolean b) { if (b) onHit(); else onMiss(); }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'phiBoolFlip', 'phiNonBool02', 'twoBoolParams'})

    def test_gate16_pure_return_trampoline_store_and_narrowing_closure(self):
        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        # tryPreinitBool(int p0): if (p0 <= 0) return false; if (!checkA()) return false; return true;
        # Uses an explicit DEX `goto` trampoline in front of shared `return v0`.
        def fn_try_preinit(c):
            m_a = c['m'][(b'Lp/ExprProbe;', b'checkA', b'Z', ())]
            # regs=2, ins=1 -> v1=p0
            return (
                b'\x3d\x01\x0a\x00'    # u=0: if-lez v1, +10 (u=10: const 0)
                + struct.pack('<BBHH', 0x71, 0x00, m_a, 0)  # u=2..4
                + b'\x0a\x00'          # u=5: move-result v0
                + b'\x38\x00\x04\x00'  # u=6: if-eqz v0, +4 (u=10: const 0)
                + b'\x12\x10'          # u=8: const/4 v0, 1
                + b'\x28\x02'          # u=9: goto +2 (u=11 trampoline)
                + b'\x12\x00'          # u=10: const/4 v0, 0 -> falls to u=11 trampoline
                + b'\x28\x01'          # u=11: goto +1 (u=12 return)
                + b'\x0f\x00'          # u=12: return v0
            )

        def fn_ternary_store(c):
            m_a = c['m'][(b'Lp/ExprProbe;', b'checkA', b'Z', ())]
            m_b = c['m'][(b'Lp/ExprProbe;', b'checkB', b'Z', ())]
            return (
                b'\x3d\x01\x10\x00'    # u=0: if-lez v1, +16 (u=16: const 0)
                + struct.pack('<BBHH', 0x71, 0x00, m_a, 0)  # u=2..4
                + b'\x0a\x00'          # u=5: move-result v0
                + b'\x38\x00\x0a\x00'  # u=6: if-eqz v0, +10 (u=16: const 0)
                + struct.pack('<BBHH', 0x71, 0x00, m_b, 0)  # u=8..10
                + b'\x0a\x00'          # u=11: move-result v0
                + b'\x38\x00\x04\x00'  # u=12: if-eqz v0, +4 (u=16: const 0)
                + b'\x12\x10'          # u=14: const/4 v0, 1
                + b'\x28\x02'          # u=15: goto +2 (u=17)
                + b'\x12\x00'          # u=16: const/4 v0, 0
                + b'\x0f\x00'          # u=17: return v0
            )

        def fn_narrow_byte(_c):
            return (
                b'\x3d\x01\x04\x00'    # u=0: if-lez v1, +4 (u=4: const -1)
                + b'\x12\x70'          # u=2: const/4 v0, 7
                + b'\x28\x02'          # u=3: goto +2 (u=5)
                + b'\x12\xf0'          # u=4: const/4 v0, -1
                + b'\x8d\x00'          # u=5: int-to-byte v0, v0
                + b'\x0f\x00'          # u=6: return v0
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'checkA', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'checkB', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'tryPreinitBool', b'Z', (b'I',), 0x0009, (2, 1, 0, fn_try_preinit)),
                        (b'tryPreinitBoolFlip', b'Z', (b'I',), 0x0009, (2, 1, 0, fn_try_preinit)),
                        (b'ternaryStoreBool', b'Z', (b'I',), 0x0009, (2, 1, 0, fn_ternary_store)),
                        (b'ternaryStoreBoolFlip', b'Z', (b'I',), 0x0009, (2, 1, 0, fn_ternary_store)),
                        (b'narrowByteRet', b'B', (b'I',), 0x0009, (2, 1, 0, fn_narrow_byte)),
                        (b'narrowByteRetWrong', b'B', (b'I',), 0x0009, (2, 1, 0, fn_narrow_byte)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_ret_tramp_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)


            eq_cls = _compile_java(
                work / 'eq',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean checkA() { return true; }\n'
                    '    public static boolean checkB() { return true; }\n'
                    '    public static boolean tryPreinitBool(int x) {\n'
                    '        boolean v = true;\n'
                    '        if (x > 0) {\n'
                    '            try {\n'
                    '                if (!checkA()) { v = false; }\n'
                    '                return v;\n'
                    '            } catch (RuntimeException e) {}\n'
                    '        }\n'
                    '        return false;\n'
                    '    }\n'
                    '    public static boolean tryPreinitBoolFlip(int x) {\n'
                    '        boolean v = true;\n'
                    '        if (x > 0) {\n'
                    '            try {\n'
                    '                if (!checkA()) { v = false; }\n'
                    '                return v;\n'
                    '            } catch (RuntimeException e) {}\n'
                    '        }\n'
                    '        return false;\n'
                    '    }\n'
                    '    public static boolean ternaryStoreBool(int x) {\n'
                    '        boolean v;\n'
                    '        if (x > 0) {\n'
                    '            v = (checkA() && checkB()) ? true : false;\n'
                    '        } else {\n'
                    '            v = false;\n'
                    '        }\n'
                    '        return v;\n'
                    '    }\n'
                    '    public static boolean ternaryStoreBoolFlip(int x) {\n'
                    '        boolean v;\n'
                    '        if (x > 0) {\n'
                    '            v = (checkA() && checkB()) ? true : false;\n'
                    '        } else {\n'
                    '            v = false;\n'
                    '        }\n'
                    '        return v;\n'
                    '    }\n'
                    '    public static byte narrowByteRet(int x) {\n'
                    '        int r = -1;\n'
                    '        if (x > 0) { r = 263; }\n'
                    '        return (byte) r;\n'
                    '    }\n'
                    '    public static byte narrowByteRetWrong(int x) {\n'
                    '        int r = -1;\n'
                    '        if (x > 0) { r = 263; }\n'
                    '        return (byte) r;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                eq_res = compare_expr_and_scopes(model, eq_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(eq_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean checkA() { return true; }\n'
                    '    public static boolean checkB() { return true; }\n'
                    '    public static boolean tryPreinitBool(int x) {\n'
                    '        boolean v = true;\n'
                    '        if (x > 0) {\n'
                    '            try {\n'
                    '                if (!checkA()) { v = false; }\n'
                    '                return v;\n'
                    '            } catch (RuntimeException e) {}\n'
                    '        }\n'
                    '        return false;\n'
                    '    }\n'
                    '    public static boolean tryPreinitBoolFlip(int x) {\n'
                    '        boolean v = true;\n'
                    '        if (x > 0) {\n'
                    '            try {\n'
                    '                if (checkA()) { v = false; }\n'
                    '                return v;\n'
                    '            } catch (RuntimeException e) {}\n'
                    '        }\n'
                    '        return false;\n'
                    '    }\n'
                    '    public static boolean ternaryStoreBool(int x) {\n'
                    '        boolean v;\n'
                    '        if (x > 0) {\n'
                    '            v = (checkA() && checkB()) ? true : false;\n'
                    '        } else {\n'
                    '            v = false;\n'
                    '        }\n'
                    '        return v;\n'
                    '    }\n'
                    '    public static boolean ternaryStoreBoolFlip(int x) {\n'
                    '        boolean v;\n'
                    '        if (x > 0) {\n'
                    '            v = (checkA() && !checkB()) ? true : false;\n'
                    '        } else {\n'
                    '            v = false;\n'
                    '        }\n'
                    '        return v;\n'
                    '    }\n'
                    '    public static byte narrowByteRet(int x) {\n'
                    '        int r = -1;\n'
                    '        if (x > 0) { r = 263; }\n'
                    '        return (byte) r;\n'
                    '    }\n'
                    '    public static byte narrowByteRetWrong(int x) {\n'
                    '        int r = -1;\n'
                    '        if (x > 0) { r = 264; }\n'
                    '        return (byte) r;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'tryPreinitBoolFlip', 'ternaryStoreBoolFlip', 'narrowByteRetWrong'})

    def test_gate16_cmp_pair_fixpoint_join_and_float_zero_lhs_polarity(self):
        # ListViewAutoScrollHelper.computeTargetVelocity pattern:
        # `v` comes from a 2-path merge (`0.0f` vs `helper()`), then `int c = AscCmp.cmpl(v, 0.0f)`
        # is tested across TWO blocks (`if (c != 0)` then `c <= 0 ? ... : ...`), AND `0.0f < v`
        # has constant `0.0f` on the LHS in DEX (`const/4 0`, `LIT_I 0`) vs `fconst_0` (`LIT_F 0`) in JVM.
        def fn_helper(_c):
            return b'\x12\x00\x0f\x00'

        def fn_scale(_c):
            return b'\x0f\x00'

        def fn_cmp_join(c):
            m_h = c['m'][(b'Lp/ExprProbe;', b'helper', b'F', ())]
            m_s = c['m'][(b'Lp/ExprProbe;', b'scale', b'F', (b'F',))]
            # regs=4, ins=2 -> v2=p0(I), v3=p1(F)
            return (
                b'\x38\x02\x07\x00'    # u=0: if-eqz v2, +7 -> u=7 (v0 = v3(p1))
                + struct.pack('<BBHH', 0x71, 0x00, m_h, 0)  # u=2..4: helper()
                + b'\x0a\x00'          # u=5: move-result v0
                + b'\x28\x02'          # u=6: goto +2 -> u=8
                + b'\x01\x30'          # u=7: move v0, v3(p1)
                + b'\x12\x01'          # u=8: const/4 v1, 0 (0.0f)
                + b'\x2d\x01\x00\x01'  # u=9..10: cmpl-float v1, v0, v1
                + b'\x39\x01\x04\x00'  # u=11..12: if-nez v1, +4 -> u=15
                + b'\x12\x00'          # u=13: const/4 v0, 0 (+0.0f)
                + b'\x0f\x00'          # u=14: return v0 (+0.0f)
                + b'\x3d\x01\x07\x00'  # u=15..16: if-lez v1, +7 -> u=22
                + struct.pack('<BBHH', 0x71, 0x10, m_s, 0)  # u=17..19: scale(v0)
                + b'\x0a\x00'          # u=20: move-result v0
                + b'\x0f\x00'          # u=21: return v0
                + b'\x7f\x00'          # u=22: neg-float v0, v0
                + b'\x0f\x00'          # u=23: return v0
            )

        def fn_zero_lhs(_c):
            # regs=2, ins=1 -> v1=p0(F); computes `0.0f < p0`
            return (
                b'\x12\x00'            # u=0: const/4 v0, 0 (0.0f)
                + b'\x2d\x00\x00\x01'  # u=1..2: cmpl-float v0, v0(0.0f), v1(p0)
                + b'\x3b\x00\x04\x00'  # u=3..4: if-ltz v0, +4 -> u=7 (false)
                + b'\x12\x10\x0f\x00'  # u=5..6: return true
                + b'\x12\x00\x0f\x00'  # u=7..8: return false
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'helper', b'F', (), 0x0009, (1, 0, 0, fn_helper)),
                        (b'scale', b'F', (b'F',), 0x0009, (1, 1, 0, fn_scale)),
                        (b'cmpJoin', b'F', (b'I', b'F'), 0x0009, (4, 2, 0, fn_cmp_join)),
                        (b'cmpJoinFlip', b'F', (b'I', b'F'), 0x0009, (4, 2, 0, fn_cmp_join)),
                        (b'zeroLhsLt', b'Z', (b'F',), 0x0009, (2, 1, 0, fn_zero_lhs)),
                        (b'zeroLhsFlip', b'Z', (b'F',), 0x0009, (2, 1, 0, fn_zero_lhs)),
                    ],
                }
            ]
        )

        asc_cmp_helper = (
            '    public static final class ExprProbe$AscCmp {\n'
            '        public static int cmpl(float a, float b) { return a > b ? 1 : (a == b ? 0 : -1); }\n'
            '    }\n'
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_cmppair_join_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            eq_cls = _compile_java(
                work / 'eq',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    + asc_cmp_helper
                    + '    public static float helper() { return 0.0f; }\n'
                    '    public static float scale(float x) { return x; }\n'
                    '    public static float cmpJoin(int p, float pf) {\n'
                    '        float v = (p == 0) ? pf : helper();\n'
                    '        int c = ExprProbe$AscCmp.cmpl(v, 0.0f);\n'
                    '        if (c != 0) {\n'
                    '            return (c <= 0) ? (-v) : scale(v);\n'
                    '        }\n'
                    '        return 0.0f;\n'
                    '    }\n'
                    '    public static float cmpJoinFlip(int p, float pf) {\n'
                    '        float v = (p == 0) ? pf : helper();\n'
                    '        int c = ExprProbe$AscCmp.cmpl(v, 0.0f);\n'
                    '        if (c != 0) {\n'
                    '            return (c <= 0) ? (-v) : scale(v);\n'
                    '        }\n'
                    '        return 0.0f;\n'
                    '    }\n'
                    '    public static boolean zeroLhsLt(float x) { return 0.0f < x; }\n'
                    '    public static boolean zeroLhsFlip(float x) { return 0.0f < x; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                eq_res = compare_expr_and_scopes(model, eq_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(eq_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    + asc_cmp_helper
                    + '    public static float helper() { return 0.0f; }\n'
                    '    public static float scale(float x) { return x; }\n'
                    '    public static float cmpJoin(int p, float pf) {\n'
                    '        float v = (p == 0) ? pf : helper();\n'
                    '        int c = ExprProbe$AscCmp.cmpl(v, 0.0f);\n'
                    '        if (c != 0) {\n'
                    '            return (c <= 0) ? (-v) : scale(v);\n'
                    '        }\n'
                    '        return 0.0f;\n'
                    '    }\n'
                    '    public static float cmpJoinFlip(int p, float pf) {\n'
                    '        float v = (p == 0) ? pf : helper();\n'
                    '        int c = ExprProbe$AscCmp.cmpl(v, 0.0f);\n'
                    '        if (c != 0) {\n'
                    '            return (c >= 0) ? (-v) : scale(v);\n'
                    '        }\n'
                    '        return 0.0f;\n'
                    '    }\n'
                    '    public static boolean zeroLhsLt(float x) { return 0.0f < x; }\n'
                    '    public static boolean zeroLhsFlip(float x) { return 0.0f > x; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'cmpJoinFlip', 'zeroLhsFlip'})

    def test_gate16_jls_const_dead_arm_reachability_and_div_rem_const_fold(self):
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_false(_c):
            return b'\x12\x00\x0f\x00'

        def fn_clinit(c):
            m_d = c['m'][(b'Lp/ExprProbe;', b'computeFalse', b'Z', ())]
            f_dyn = c['f'][(b'Lp/ExprProbe;', b'DYN_FALSE', b'Z')]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_d, 0)
                + b'\x0a\x00'
                + struct.pack('<BBH', 0x6A, 0x00, f_dyn)
                + b'\x0e\x00'
            )

        # Chromium GEN_JNI pattern:
        #   if (TESTING_FALSE) {
        #       if (MOCK != null) return MOCK;
        #   }
        #   onMiss(); return new Object();
        # Note: TESTING_FALSE has static_values_off == 0 (trailing zero omitted in DEX) and zero <clinit> sput!
        def fn_gen_jni(c):
            f_tf = c['f'][(b'Lp/ExprProbe;', b'TESTING_FALSE', b'Z')]
            f_mk = c['f'][(b'Lp/ExprProbe;', b'MOCK', b'Ljava/lang/Object;')]
            m_ms = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            t_ob = c['t'][b'Ljava/lang/Object;']
            m_oi = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBH', 0x63, 0x00, f_tf)             # u=0..1: sget-boolean v0, TESTING_FALSE
                + b'\x38\x00\x07\x00'                             # u=2..3: if-eqz v0, +7 -> u=9
                + struct.pack('<BBH', 0x62, 0x00, f_mk)           # u=4..5: sget-object v0, MOCK
                + b'\x38\x00\x03\x00'                             # u=6..7: if-eqz v0, +3 -> u=9 (dead branch under TESTING_FALSE!)
                + b'\x11\x00'                                     # u=8: return-object v0
                + struct.pack('<BBHH', 0x71, 0x00, m_ms, 0)       # u=9..11: onMiss()
                + struct.pack('<BBH', 0x22, 0x00, t_ob)           # u=12..13: new-instance v0, Object
                + struct.pack('<BBHH', 0x70, 0x10, m_oi, 0)       # u=14..16: invoke-direct {v0}, Object.<init>
                + b'\x11\x00'                                     # u=17: return-object v0
            )

        # Negative counterexample: DYN_FALSE is assigned in <clinit> (NOT a JLS 4.12.4 compile-time constant),
        # so hardcoding `if (false)` in Java drops a live runtime branch and MUST fire!
        def fn_dyn_jni(c):
            f_df = c['f'][(b'Lp/ExprProbe;', b'DYN_FALSE', b'Z')]
            f_mk = c['f'][(b'Lp/ExprProbe;', b'MOCK', b'Ljava/lang/Object;')]
            m_ms = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            t_ob = c['t'][b'Ljava/lang/Object;']
            m_oi = c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBH', 0x63, 0x00, f_df)
                + b'\x38\x00\x07\x00'
                + struct.pack('<BBH', 0x62, 0x00, f_mk)
                + b'\x38\x00\x03\x00'
                + b'\x11\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_ms, 0)
                + struct.pack('<BBH', 0x22, 0x00, t_ob)
                + struct.pack('<BBHH', 0x70, 0x10, m_oi, 0)
                + b'\x11\x00'
            )

        # JLS 15.17.2 truncation-toward-zero long DIV & REM constant folding:
        #   q = (-17L) / 5L == -3L; r = (-17L) % 5L == -2L
        def fn_div_rem(c):
            m_h = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_m = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            # regs=7, ins=1 -> v6=p0(I)
            return (
                struct.pack('<BBh', 0x16, 0x00, -17)              # u=0..1: const-wide/16 v0, -17
                + struct.pack('<BBh', 0x16, 0x02, 5)              # u=2..3: const-wide/16 v2, 5
                + b'\x9e\x04\x00\x02'                             # u=4..5: div-long v4, v0, v2 (-3L)
                + struct.pack('<BBh', 0x16, 0x00, -3)             # u=6..7: const-wide/16 v0, -3
                + b'\x31\x00\x04\x00'                             # u=8..9: cmp-long v0, v4, v0 (0)
                + b'\x39\x00\x12\x00'                             # u=10..11: if-nez v0, +18 -> u=28 (onMiss)
                + struct.pack('<BBh', 0x16, 0x00, -17)            # u=12..13: const-wide/16 v0, -17
                + b'\x9f\x04\x00\x02'                             # u=14..15: rem-long v4, v0, v2 (-2L)
                + struct.pack('<BBh', 0x16, 0x00, -2)             # u=16..17: const-wide/16 v0, -2
                + b'\x31\x00\x04\x00'                             # u=18..19: cmp-long v0, v4, v0 (0)
                + b'\x39\x00\x08\x00'                             # u=20..21: if-nez v0, +8 -> u=28 (onMiss)
                + b'\x38\x06\x06\x00'                             # u=22..23: if-eqz v6(p0), +6 -> u=28
                + struct.pack('<BBHH', 0x71, 0x00, m_h, 0)        # u=24..26: onHit()
                + b'\x0e\x00'                                     # u=27: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_m, 0)        # u=28..30: onMiss()
                + b'\x0e\x00'                                     # u=31: return-void
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'DYN_FALSE', b'Z', 0x0019),
                        (b'MOCK', b'Ljava/lang/Object;', 0x0009),
                        (b'TESTING_FALSE', b'Z', 0x0019),
                    ],
                    'directs': [
                        (b'<clinit>', b'V', (), 0x10008, (1, 0, 0, fn_clinit)),
                        (b'computeFalse', b'Z', (), 0x0009, (1, 0, 0, fn_false)),
                        (b'onHit', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onMiss', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'genJniDead', b'Ljava/lang/Object;', (), 0x0009, (1, 0, 0, fn_gen_jni)),
                        (b'dynJniLive', b'Ljava/lang/Object;', (), 0x0009, (1, 0, 0, fn_dyn_jni)),
                        (b'divRemFold', b'V', (b'I',), 0x0009, (7, 1, 0, fn_div_rem)),
                        (b'divRemFlip', b'V', (b'I',), 0x0009, (7, 1, 0, fn_div_rem)),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_jls_dead_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            eq_cls = _compile_java(
                work / 'eq',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static final boolean DYN_FALSE;\n'
                    '    public static Object MOCK;\n'
                    '    public static final boolean TESTING_FALSE = false;\n'
                    '    static { DYN_FALSE = computeFalse(); }\n'
                    '    public static boolean computeFalse() { return false; }\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static Object genJniDead() {\n'
                    '        if (TESTING_FALSE) {\n'
                    '            if (MOCK != null) return MOCK;\n'
                    '        }\n'
                    '        onMiss();\n'
                    '        return new Object();\n'
                    '    }\n'
                    '    public static Object dynJniLive() {\n'
                    '        if (DYN_FALSE) {\n'
                    '            if (MOCK != null) return MOCK;\n'
                    '        }\n'
                    '        onMiss();\n'
                    '        return new Object();\n'
                    '    }\n'
                    '    public static void divRemFold(int x) {\n'
                    '        if ((-17L / 5L) == -3L && (-17L % 5L) == -2L && x != 0) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void divRemFlip(int x) {\n'
                    '        if ((-17L / 5L) == -3L && (-17L % 5L) == -2L && x != 0) onHit(); else onMiss();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                eq_res = compare_expr_and_scopes(model, eq_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(eq_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static final boolean DYN_FALSE;\n'
                    '    public static Object MOCK;\n'
                    '    public static final boolean TESTING_FALSE = false;\n'
                    '    static { DYN_FALSE = computeFalse(); }\n'
                    '    public static boolean computeFalse() { return false; }\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static Object genJniDead() {\n'
                    '        if (TESTING_FALSE) {\n'
                    '            if (MOCK != null) return MOCK;\n'
                    '        }\n'
                    '        onMiss();\n'
                    '        return new Object();\n'
                    '    }\n'
                    '    public static Object dynJniLive() {\n'
                    '        onMiss();\n'
                    '        return new Object();\n'
                    '    }\n'
                    '    public static void divRemFold(int x) {\n'
                    '        if ((-17L / 5L) == -3L && (-17L % 5L) == -2L && x != 0) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void divRemFlip(int x) {\n'
                    '        if ((-17L / 5L) == -3L && (-17L % 5L) == -2L && x == 0) onHit(); else onMiss();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'dynJniLive', 'divRemFlip'})

    def test_gate16_rel_eq_ord_phi_boolean_flags_and_counterexamples(self):
        def fn_nop(_c):
            return b'\x0e\x00'

        # KernelSU `A0/g_.c` / `t/w_.g` pattern:
        # DEX materializes `b1` (0/1 Phi with intervening work() so not pure diamond)
        # and compares `if (flag != b1) onHit(); else onMiss();` via `if-eq flag, b1`.
        def fn_flag_eq_phi_bool(c):
            m_h = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_m = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            # regs=4, ins=2 -> v2=p0(Z), v3=p1(F):
            # v0 = 0; if (p1 < 0.0f) v0 = 1; if (p0 != v0) onHit(); else onMiss();
            return (
                b'\x12\x00'                                       # u=0: const/4 v0, 0 (b = false)
                + b'\x12\x01'                                     # u=1: const/4 v1, 0 (0.0f)
                + b'\x2d\x01\x03\x01'                             # u=2..3: cmpl-float v1, v3(p1), v1(0.0f)
                + b'\x3b\x01\x03\x00'                             # u=4..5: if-ltz v1, +3 -> u=7
                + b'\x12\x10'                                     # u=6: const/4 v0, 1 (b = true)
                + b'\x32\x02\x06\x00'                             # u=7..8: if-eq v2(p0), v0(b), +6 -> u=13 (onMiss)
                + struct.pack('<BBHH', 0x71, 0x00, m_h, 0)        # u=9..11: onHit()
                + b'\x0e\x00'                                     # u=12: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_m, 0)        # u=13..15: onMiss()
                + b'\x0e\x00'                                     # u=16: return-void
            )

        # Negative counterexample: non-boolean {0, 2} Phi compared against {0, 1} boolean param!
        def fn_nonbool02_eq_bool(c):
            m_h = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_m = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            # regs=4, ins=2 -> v2=p0(Z), v3=p1(I)
            return (
                b'\x12\x00'                                       # u=0: const/4 v0, 0
                + b'\x3d\x03\x03\x00'                             # u=1..2: if-lez v3(p1), +3 -> u=4
                + b'\x12\x20'                                     # u=3: const/4 v0, 2 (NOT {0,1}!)
                + b'\x32\x02\x06\x00'                             # u=4..5: if-eq v2(p0), v0, +6 -> u=10
                + struct.pack('<BBHH', 0x71, 0x00, m_h, 0)        # u=6..8: onHit()
                + b'\x0e\x00'                                     # u=9: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_m, 0)        # u=10..12: onMiss()
                + b'\x0e\x00'                                     # u=13: return-void
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'work', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onHit', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onMiss', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'flagNeqPhiBool', b'V', (b'Z', b'F'), 0x0009, (4, 2, 0, fn_flag_eq_phi_bool)),
                        (b'flagNeqPhiBoolFlip', b'V', (b'Z', b'F'), 0x0009, (4, 2, 0, fn_flag_eq_phi_bool)),
                        (b'nonBool02NeqBool', b'V', (b'Z', b'I'), 0x0009, (4, 2, 0, fn_nonbool02_eq_bool)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_rel_zphi_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            eq_cls = _compile_java(
                work / 'eq',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void work() {}\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static void flagNeqPhiBool(boolean flag, float f) {\n'
                    '        boolean b = (f < 0.0f);\n'
                    '        if (flag != b) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void flagNeqPhiBoolFlip(boolean flag, float f) {\n'
                    '        boolean b = (f < 0.0f);\n'
                    '        if (flag != b) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void nonBool02NeqBool(boolean flag, int x) {\n'
                    '        int v = (x > 0) ? 2 : 0;\n'
                    '        if ((flag ? 1 : 0) != v) onHit(); else onMiss();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                eq_res = compare_expr_and_scopes(model, eq_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(eq_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void work() {}\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static void flagNeqPhiBool(boolean flag, float f) {\n'
                    '        boolean b = (f < 0.0f);\n'
                    '        if (flag != b) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void flagNeqPhiBoolFlip(boolean flag, float f) {\n'
                    '        boolean b = (f < 0.0f);\n'
                    '        if (flag == b) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void nonBool02NeqBool(boolean flag, int x) {\n'
                    '        boolean b = (x > 0);\n'
                    '        if (flag != b) onHit(); else onMiss();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'flagNeqPhiBoolFlip', 'nonBool02NeqBool'})

    def test_gate16_load_store_slot_copy_and_monitorexit_pure_return_closure(self):
        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        # Okio Buffer.completeSegmentByteCount (`G3/g_.a` / `m8/d_.k`) pattern:
        #   long v0 = this.size; long v2 = 0L;
        #   if (v0 != 0L) { if (tail < 8192) v0 -= tail; v2 = v0; }
        #   return v2;
        def fn_slot_copy_ret(_c):
            # regs=6, ins=4 -> v2..v3=p0(J), v4=p1(I), v5=p2(I)
            return (
                b'\x16\x00\x00\x00'                               # u=0..1: const-wide/16 v0, 0
                + b'\x31\x00\x02\x00'                             # u=2..3: cmp-long v0, v2(p0), v0(0L)
                + b'\x38\x00\x0a\x00'                             # u=4..5: if-eqz v0, +10 -> u=14 (return 0L)
                + struct.pack('<BBh', 0x13, 0x00, 8192)           # u=6..7: const/16 v0, 8192
                + b'\x35\x04\x05\x00'                             # u=8..9: if-ge v4(p1), v0, +5 -> u=13
                + b'\x81\x50'                                     # u=10: int-to-long v0..v1, v5(p2)
                + b'\xbc\x02'                                     # u=11: sub-long/2addr v2, v0
                + b'\x10\x02'                                     # u=12: return-wide v2
                + b'\x10\x02'                                     # u=13: return-wide v2
                + b'\x16\x00\x00\x00'                             # u=14..15: const-wide/16 v0, 0
                + b'\x10\x00'                                     # u=16: return-wide v0
            )

        # Synchronized boolean method lowered in DEX to `monitor-enter this; ...; monitor-exit this; return v0`:
        def fn_sync_bool_ret(c):
            m_a = c['m'][(b'Lp/ExprProbe;', b'checkA', b'Z', ())]
            m_b = c['m'][(b'Lp/ExprProbe;', b'checkB', b'Z', ())]
            # virtual method (0x0001 -> synchronized in Java 0x0021, explicit monitor-enter/exit in DEX):
            # regs=2, ins=1 -> v1=this
            insns = (
                b'\x1d\x01'                                       # u=0: monitor-enter v1(this)
                + struct.pack('<BBHH', 0x71, 0x00, m_a, 0)        # u=1..3: checkA()
                + b'\x0a\x00'                                     # u=4: move-result v0
                + b'\x39\x00\x0a\x00'                             # u=5..6: if-nez v0, +10 -> u=15 (return true)
                + struct.pack('<BBHH', 0x71, 0x00, m_b, 0)        # u=7..9: checkB()
                + b'\x0a\x00'                                     # u=10: move-result v0
                + b'\x38\x00\x04\x00'                             # u=11..12: if-eqz v0, +4 -> u=15 (return true)
                + b'\x12\x00'                                     # u=13: const/4 v0, 0
                + b'\x28\x02'                                     # u=14: goto +2 -> u=16
                + b'\x12\x10'                                     # u=15: const/4 v0, 1
                + b'\x1e\x01'                                     # u=16: monitor-exit v1
                + b'\x0f\x00'                                     # u=17: return v0
                + b'\x0d\x00\x1e\x01\x27\x00'                     # u=18..20: catchall
            )
            return insns, [(1, 16, [], 18)]

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'checkA', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'checkB', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'slotCopyRet', b'J', (b'J', b'I', b'I'), 0x0009, (6, 4, 0, fn_slot_copy_ret)),
                        (b'slotCopyRetFlip', b'J', (b'J', b'I', b'I'), 0x0009, (6, 4, 0, fn_slot_copy_ret)),
                    ],
                    'virtuals': [
                        (b'syncBoolRet', b'Z', (), 0x0001, (2, 1, 1, fn_sync_bool_ret)),
                        (b'syncBoolRetFlip', b'Z', (), 0x0001, (2, 1, 1, fn_sync_bool_ret)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_slot_copy_ret_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            eq_cls = _compile_java(
                work / 'eq',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean checkA() { return true; }\n'
                    '    public static boolean checkB() { return true; }\n'
                    '    public static long slotCopyRet(long size, int limit, int diff) {\n'
                    '        long v0 = size;\n'
                    '        long v2 = 0L;\n'
                    '        if (v0 != 0L) {\n'
                    '            if (limit < 8192) { v0 -= (long) diff; }\n'
                    '            v2 = v0;\n'
                    '        }\n'
                    '        return v2;\n'
                    '    }\n'
                    '    public static long slotCopyRetFlip(long size, int limit, int diff) {\n'
                    '        long v0 = size;\n'
                    '        long v2 = 0L;\n'
                    '        if (v0 != 0L) {\n'
                    '            if (limit < 8192) { v0 -= (long) diff; }\n'
                    '            v2 = v0;\n'
                    '        }\n'
                    '        return v2;\n'
                    '    }\n'
                    '    public final synchronized boolean syncBoolRet() {\n'
                    '        boolean r;\n'
                    '        if (!checkA()) {\n'
                    '            if (checkB()) { r = false; return r; }\n'
                    '        }\n'
                    '        r = true;\n'
                    '        return r;\n'
                    '    }\n'
                    '    public final synchronized boolean syncBoolRetFlip() {\n'
                    '        boolean r;\n'
                    '        if (!checkA()) {\n'
                    '            if (checkB()) { r = false; return r; }\n'
                    '        }\n'
                    '        r = true;\n'
                    '        return r;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                eq_res = compare_expr_and_scopes(model, eq_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(eq_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean checkA() { return true; }\n'
                    '    public static boolean checkB() { return true; }\n'
                    '    public static long slotCopyRet(long size, int limit, int diff) {\n'
                    '        long v0 = size;\n'
                    '        long v2 = 0L;\n'
                    '        if (v0 != 0L) {\n'
                    '            if (limit < 8192) { v0 -= (long) diff; }\n'
                    '            v2 = v0;\n'
                    '        }\n'
                    '        return v2;\n'
                    '    }\n'
                    '    public static long slotCopyRetFlip(long size, int limit, int diff) {\n'
                    '        long v0 = size;\n'
                    '        long v2 = 0L;\n'
                    '        if (v0 != 0L) {\n'
                    '            if (limit >= 8192) { v0 -= (long) diff; }\n'
                    '            v2 = v0;\n'
                    '        }\n'
                    '        return v2;\n'
                    '    }\n'
                    '    public final synchronized boolean syncBoolRet() {\n'
                    '        boolean r;\n'
                    '        if (!checkA()) {\n'
                    '            if (checkB()) { r = false; return r; }\n'
                    '        }\n'
                    '        r = true;\n'
                    '        return r;\n'
                    '    }\n'
                    '    public final synchronized boolean syncBoolRetFlip() {\n'
                    '        boolean r;\n'
                    '        if (!checkA()) {\n'
                    '            if (!checkB()) { r = false; return r; }\n'
                    '        }\n'
                    '        r = true;\n'
                    '        return r;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'slotCopyRetFlip', 'syncBoolRetFlip'})

    def test_gate16_dead_this_iget_and_r8_clinit_diamond_pruning_vs_nullable_iget(self):
        def fn_nop(_c):
            return b'\x0e\x00'

        # BottomSheetBehavior.setStateInternal pattern:
        #   if (p0 != 4 && p0 != 3 && p0 != 6) { v0 = this.hideable; /* dead! */ }
        #   onDone();
        def fn_dead_this_iget(c):
            f_hd = c['f'][(b'Lp/ExprProbe;', b'hideable', b'Z')]
            m_dn = c['m'][(b'Lp/ExprProbe;', b'onDone', b'V', ())]
            # virtual: regs=4, ins=2 -> v2=this, v3=p0(I)
            return (
                b'\x12\x40'                                       # u=0: const/4 v0, 4
                + b'\x12\x31'                                     # u=1: const/4 v1, 3
                + b'\x32\x03\x09\x00'                             # u=2..3: if-eq v3, v0(4), +9 -> u=11
                + b'\x32\x13\x07\x00'                             # u=4..5: if-eq v3, v1(3), +7 -> u=11
                + b'\x12\x60'                                     # u=6: const/4 v0, 6
                + b'\x32\x03\x04\x00'                             # u=7..8: if-eq v3, v0(6), +4 -> u=11
                + struct.pack('<BBH', 0x55, 0x20, f_hd)           # u=9..10: iget-boolean v0, v2(this), hideable (dead!)
                + struct.pack('<BBHH', 0x71, 0x00, m_dn, 0)       # u=11..13: onDone()
                + b'\x0e\x00'                                     # u=14: return-void
            )

        # AIDL Stub$Proxy pattern: `if (!transact()) { v0 = Stub.$r8$clinit; } onDone();`
        def fn_dead_r8_clinit(c):
            m_tr = c['m'][(b'Lp/ExprProbe;', b'transact', b'Z', ())]
            f_rc = c['f'][(b'Lp/ExprProbe;', b'$r8$clinit', b'I')]
            m_dn = c['m'][(b'Lp/ExprProbe;', b'onDone', b'V', ())]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_tr, 0)         # u=0..2: transact()
                + b'\x0a\x00'                                     # u=3: move-result v0
                + b'\x39\x00\x04\x00'                             # u=4..5: if-nez v0, +4 -> u=8
                + struct.pack('<BBH', 0x60, 0x00, f_rc)           # u=6..7: sget v0, $r8$clinit (dead!)
                + struct.pack('<BBHH', 0x71, 0x00, m_dn, 0)       # u=8..10: onDone()
                + b'\x0e\x00'                                     # u=11: return-void
            )

        # Negative counterexample: `iget` on a nullable parameter `other` CAN throw NullPointerException,
        # so dropping the branch in Java MUST fire!
        def fn_nullable_param_iget(c):
            f_hd = c['f'][(b'Lp/ExprProbe;', b'hideable', b'Z')]
            m_dn = c['m'][(b'Lp/ExprProbe;', b'onDone', b'V', ())]
            # static: regs=3, ins=2 -> v1=p0(I), v2=p1(ExprProbe, nullable!)
            return (
                b'\x38\x01\x04\x00'                               # u=0..1: if-eqz v1(p0), +4 -> u=4
                + struct.pack('<BBH', 0x55, 0x20, f_hd)           # u=2..3: iget-boolean v0, v2(p1), hideable (MAY THROW NPE!)
                + struct.pack('<BBHH', 0x71, 0x00, m_dn, 0)       # u=4..6: onDone()
                + b'\x0e\x00'                                     # u=7: return-void
            )

        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'$r8$clinit', b'I', 0x1008)],
                    'ifields': [(b'hideable', b'Z', 0x0001)],
                    'directs': [
                        (b'onDone', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'transact', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'deadR8Clinit', b'V', (), 0x0009, (1, 0, 0, fn_dead_r8_clinit)),
                        (b'nullableParamIget', b'V', (b'I', b'Lp/ExprProbe;'), 0x0009, (3, 2, 0, fn_nullable_param_iget)),
                    ],
                    'virtuals': [
                        (b'deadThisIget', b'V', (b'I',), 0x0001, (4, 2, 0, fn_dead_this_iget)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_dead_this_iget_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public boolean hideable;\n'
                    '    public static void onDone() {}\n'
                    '    public static boolean transact() { return true; }\n'
                    '    public final void deadThisIget(int s) {\n'
                    '        if (s != 4 && s == 3) {}\n'
                    '        onDone();\n'
                    '    }\n'
                    '    public static void deadR8Clinit() {\n'
                    '        if (transact()) {}\n'
                    '        onDone();\n'
                    '    }\n'
                    '    public static void nullableParamIget(int s, ExprProbe other) {\n'
                    '        if (s != 0) { boolean b = other.hideable; if (b) {} }\n'
                    '        onDone();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public boolean hideable;\n'
                    '    public static void onDone() {}\n'
                    '    public static boolean transact() { return true; }\n'
                    '    public final void deadThisIget(int s) { onDone(); }\n'
                    '    public static void deadR8Clinit() { if (transact()) {} onDone(); }\n'
                    '    public static void nullableParamIget(int s, ExprProbe other) {\n'
                    '        onDone();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['polarity_shifts']}
            self.assertEqual(flagged, {'nullableParamIget'})

    def test_gate16_synchronized_monitorexit_boolean_return_and_flip_counterexample(self):
        """Gate 16 resolves javac `aload mon; monitorexit` return tails for synchronized boolean returns, and flags inverted polarity."""

        def fn_sync_bool(c):
            f_lock = c['f'][(b'Lp/ExprProbe;', b'lock', b'Ljava/lang/Object;')]
            f_state = c['f'][(b'Lp/ExprProbe;', b'state', b'I')]
            # regs=3, ins=1 -> v2=this
            return (
                struct.pack('<BBH', 0x54, 0x20, f_lock)  # 0000: iget-object v0, v2, lock
                + b'\x1d\x00'                            # 0002: monitor-enter v0
                + struct.pack('<BBH', 0x52, 0x21, f_state)  # 0003: iget v1, v2, state
                + b'\x12\x42'                            # 0005: const/4 v2, 4
                + b'\x33\x21\x04\x00'                    # 0006: if-ne v1, v2 -> +4 (000a)
                + b'\x12\x11'                            # 0008: const/4 v1, 1
                + b'\x28\x02'                            # 0009: goto +2 (000b)
                + b'\x12\x01'                            # 000a: const/4 v1, 0
                + b'\x1e\x00'                            # 000b: monitor-exit v0
                + b'\x0f\x01'                            # 000c: return v1
                + b'\x0d\x01'                            # 000d: move-exception v1
                + b'\x1e\x00'                            # 000e: monitor-exit v0
                + b'\x27\x01'                            # 000f: throw v1
            )

        tries_sync = [(3, 9, [], 0x000D), (0x000E, 1, [], 0x000D)]

        def fn_sync_bool_with_tries(c):
            return (fn_sync_bool(c), tries_sync)

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [
                        (b'lock', b'Ljava/lang/Object;', 0x0001),
                        (b'state', b'I', 0x0001),
                    ],
                    'virtuals': [
                        (b'isConnected', b'Z', (), 0x0001, (3, 1, 0, fn_sync_bool_with_tries)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_sync_ret_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public Object lock;\n'
                    '    public int state;\n'
                    '    public boolean isConnected() {\n'
                    '        Object m = this.lock;\n'
                    '        synchronized (m) {\n'
                    '            boolean r = (this.state != 4) ? false : true;\n'
                    '            return r;\n'
                    '        }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public Object lock;\n'
                    '    public int state;\n'
                    '    public boolean isConnected() {\n'
                    '        Object m = this.lock;\n'
                    '        synchronized (m) {\n'
                    '            boolean r = (this.state == 4) ? false : true;\n'
                    '            return r;\n'
                    '        }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'isConnected'})

    def test_gate16_short_circuit_dag_interval_refinement_and_mutations(self):
        """Gate 16 propagates local/register interval constraints across `((!A && X) || A)` short-circuit DAGs and catches any predicate mutation."""

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_print_dag(c):
            m_hit = c['m'][(b'Lp/ExprProbe;', b'emitDigit', b'V', ())]
            m_end = c['m'][(b'Lp/ExprProbe;', b'finish', b'V', ())]
            # regs=4, ins=3 -> v1=always(Z), v2=zeropad(I), v3=amt(I)
            # DEX shape: if (!always) goto chk_amt; if (zeropad >= 3) goto hit; chk_amt: if (amt <= 99) goto end; hit: emitDigit(); end: finish(); return;
            return (
                b'\x38\x01\x05\x00'                        # 0000: if-eqz v1(always) -> +5 (0005: chk_amt)
                + b'\x12\x30'                              # 0002: const/4 v0, 3
                + b'\x35\x02\x06\x00'                      # 0003: if-ge v2(zeropad), v0(3) -> +6 (0009: hit)
                + b'\x13\x00\x63\x00'                      # 0005: chk_amt: const/16 v0, 99
                + b'\x37\x03\x05\x00'                      # 0007: if-le v3(amt), v0(99) -> +5 (000c: end)
                + struct.pack('<BBHH', 0x71, 0x00, m_hit, 0)  # 0009: hit: invoke-static emitDigit()
                + struct.pack('<BBHH', 0x71, 0x00, m_end, 0)  # 000c: end: invoke-static finish()
                + b'\x0e\x00'                              # 000f: return-void
            )

        def fn_range_dag(c):
            m_fb = c['m'][(b'Lp/ExprProbe;', b'fallback', b'I', (b'I',))]
            return (
                b'\x3a\x01\x06\x00'                        # 0000: if-ltz v1 -> +6 (0006)
                + b'\x12\x20'                              # 0002: const/4 v0, 2
                + b'\x35\x01\x03\x00'                      # 0003: if-ge v1, v0 -> +3 (0006)
                + b'\x28\x04'                              # 0005: goto +4 (0009)
                + b'\x12\xe0'                              # 0006: const/4 v0, -2
                + b'\x33\x01\x07\x00'                      # 0007: if-ne v1, v0 -> +7 (000e)
                + b'\x12\x10'                              # 0009: const/4 v0, 1
                + b'\x33\x02\x04\x00'                      # 000a: if-ne v2, v0 -> +4 (000e)
                + b'\x12\x70'                              # 000c: const/4 v0, 7
                + b'\x0f\x00'                              # 000d: return v0
                + struct.pack('<BBHH', 0x71, 0x10, m_fb, 0x0001)  # 000e: invoke-static fallback(v1)
                + b'\x0a\x00'                              # 0011: move-result v0
                + b'\x0f\x00'                              # 0012: return v0
            )

        def fn_id_int(_c):
            return b'\x0f\x00'

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'emitDigit', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'finish', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'fallback', b'I', (b'I',), 0x0009, (1, 1, 0, fn_id_int)),
                        (b'printDag', b'V', (b'Z', b'I', b'I'), 0x0009, (4, 3, 0, fn_print_dag)),
                        (b'rangeDag', b'I', (b'I', b'I'), 0x0009, (3, 2, 0, fn_range_dag)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_sc_dag_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void emitDigit() {}\n'
                    '    public static void finish() {}\n'
                    '    public static int fallback(int p) { return p; }\n'
                    '    public static void printDag(boolean always, int zeropad, int amt) {\n'
                    '        if (((!always || zeropad < 3) && amt > 99) || (always && zeropad >= 3)) {\n'
                    '            emitDigit();\n'
                    '        }\n'
                    '        finish();\n'
                    '    }\n'
                    '    public static int rangeDag(int p, int mode) {\n'
                    '        return ((((p < 0 || p >= 2) && p == -2) || (p >= 0 && p < 2)) ? (mode == 1 ? 7 : fallback(p)) : fallback(p));\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void emitDigit() {}\n'
                    '    public static void finish() {}\n'
                    '    public static int fallback(int p) { return p; }\n'
                    '    public static void printDag(boolean always, int zeropad, int amt) {\n'
                    '        if (((!always || zeropad < 3) && amt >= 99) || (always && zeropad >= 3)) {\n'
                    '            emitDigit();\n'
                    '        }\n'
                    '        finish();\n'
                    '    }\n'
                    '    public static int rangeDag(int p, int mode) {\n'
                    '        return ((((p < 0 || p >= 2) && p != -2) || (p >= 0 && p < 2)) ? (mode == 1 ? 7 : fallback(p)) : fallback(p));\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'printDag', 'rangeDag'})

    def test_gate16_onesided_tail_duplication_vs_shared_pdom_and_two_sided_flip_counterexample(self):
        """Gate 16 matches one-sided `_repeat_returns` tail duplication of an identical post-dominator event, while rejecting two-sided shared-pdom flips."""

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_shared_same_ev(c):
            m_ev = c['m'][(b'Lp/ExprProbe;', b'emitByte', b'V', (b'I',))]
            return (
                b'\x3d\x01\x06\x00'                            # 0000: if-lez v1(x) -> +6 (0006: tail)
                + b'\x12\x10'                                  # 0002: const/4 v0, 1
                + struct.pack('<BBHH', 0x71, 0x10, m_ev, 0)    # 0003: invoke-static emitByte(v0)
                + b'\x12\x20'                                  # 0006: tail: const/4 v0, 2
                + struct.pack('<BBHH', 0x71, 0x10, m_ev, 0)    # 0007: invoke-static emitByte(v0)
                + b'\x0e\x00'                                  # 000a: return-void
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'emitByte', b'V', (b'I',), 0x0009, (1, 1, 0, fn_nop)),
                        (b'writeVarInt', b'V', (b'I',), 0x0009, (2, 1, 0, fn_shared_same_ev)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_onesided_pdom_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void emitByte(int b) {}\n'
                    '    public static void writeVarInt(int x) {\n'
                    '        if (x <= 0) { emitByte(2); return; }\n'
                    '        emitByte(1);\n'
                    '        emitByte(2);\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            # Counterexample: when Java keeps the shared post-dominator `emitByte(2)` WITHOUT tail duplication
            # AND flips `x > 0` to `x < 0` (`if (x < 0) emitByte(1); emitByte(2);`), BOTH raw outcomes are
            # asymmetric with opposite polarity and MUST NOT both collapse to `({emitByte}, {emitByte})`!
            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void emitByte(int b) {}\n'
                    '    public static void writeVarInt(int x) {\n'
                    '        if (x < 0) { emitByte(1); }\n'
                    '        emitByte(2);\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'writeVarInt'})

    def test_gate16_two_stage_string_switch_with_dex_hashcode_and_guard_flip_counterexample(self):
        """Gate 16 matches javac two-stage `switch (String)` `equals` index-dispatch when DEX also calls `String.hashCode()`, while catching guard flips in the same method."""

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_str_sw(c):
            m_hc = c['m'][(b'Ljava/lang/String;', b'hashCode', b'I', ())]
            m_eq = c['m'][(b'Ljava/lang/String;', b'equals', b'Z', (b'Ljava/lang/Object;',))]
            m_pos = c['m'][(b'Lp/ExprProbe;', b'onPositive', b'V', ())]
            s_a = c['s'][b'alpha']
            s_b = c['s'][b'beta']
            s_g = c['s'][b'gamma']
            # regs=3, ins=2 -> v1=s(String), v2=x(I)
            # if (x <= 0) goto sw; onPositive();
            # sw: switch(s.hashCode()) -> sparse-switch on "alpha"(92909918), "beta"(3020272), "gamma"(98120615)
            # Here even direct hashCode + equals chain reproduces d_has_str_sw=True and c_has_str_sw=True!
            return (
                b'\x3d\x02\x05\x00'                            # 0000: if-lez v2(x) -> +5 (0005)
                + struct.pack('<BBHH', 0x71, 0x00, m_pos, 0)   # 0002: invoke-static onPositive()
                + struct.pack('<BBHH', 0x6E, 0x10, m_hc, 1)    # 0005: invoke-virtual s.hashCode()
                + b'\x0a\x00'                                  # 0008: move-result v0
                + struct.pack('<BBH', 0x1A, 0x00, s_a)         # 0009: const-string v0, "alpha"
                + struct.pack('<BBHH', 0x6E, 0x20, m_eq, 0x0001)  # 000b: invoke-virtual s.equals(v0)
                + b'\x0a\x00'                                  # 000e: move-result v0
                + b'\x38\x00\x04\x00'                          # 000f: if-eqz v0 -> +4 (0013)
                + b'\x12\x10'                                  # 0011: const/4 v0, 1
                + b'\x0f\x00'                                  # 0012: return v0
                + struct.pack('<BBH', 0x1A, 0x00, s_b)         # 0013: const-string v0, "beta"
                + struct.pack('<BBHH', 0x6E, 0x20, m_eq, 0x0001)  # 0015: invoke-virtual s.equals(v0)
                + b'\x0a\x00'                                  # 0018: move-result v0
                + b'\x38\x00\x04\x00'                          # 0019: if-eqz v0 -> +4 (001d)
                + b'\x12\x20'                                  # 001b: const/4 v0, 2
                + b'\x0f\x00'                                  # 001c: return v0
                + struct.pack('<BBH', 0x1A, 0x00, s_g)         # 001d: const-string v0, "gamma"
                + struct.pack('<BBHH', 0x6E, 0x20, m_eq, 0x0001)  # 001f: invoke-virtual s.equals(v0)
                + b'\x0a\x00'                                  # 0022: move-result v0
                + b'\x38\x00\x04\x00'                          # 0023: if-eqz v0 -> +4 (0027)
                + b'\x12\x30'                                  # 0025: const/4 v0, 3
                + b'\x0f\x00'                                  # 0026: return v0
                + b'\x12\x00'                                  # 0027: const/4 v0, 0
                + b'\x0f\x00'                                  # 0028: return v0
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'onPositive', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'kindOf', b'I', (b'Ljava/lang/String;', b'I'), 0x0009, (3, 2, 0, fn_str_sw)),
                    ],
                    'extra_strings': [b'alpha', b'beta', b'gamma'],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/String;', b'hashCode', b'I', ()),
                (b'Ljava/lang/String;', b'equals', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_str_sw_2stage_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onPositive() {}\n'
                    '    public static int kindOf(String s, int x) {\n'
                    '        if (x > 0) { onPositive(); }\n'
                    '        switch (s) {\n'
                    '            case "alpha": return 1;\n'
                    '            case "beta": return 2;\n'
                    '            case "gamma": return 3;\n'
                    '            default: return 0;\n'
                    '        }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onPositive() {}\n'
                    '    public static int kindOf(String s, int x) {\n'
                    '        if (x < 0) { onPositive(); }\n'
                    '        switch (s) {\n'
                    '            case "alpha": return 1;\n'
                    '            case "beta": return 2;\n'
                    '            case "gamma": return 3;\n'
                    '            default: return 0;\n'
                    '        }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'kindOf'})

    def test_gate16_dead_minified_sget_reentrant_this_mon_and_pure_chain_vs_live_counterexamples(self):
        """Gate 16 prunes unread minified R8 InitClass `sget`, re-entrant empty `this` monitors, and multi-block dead pure chains, while keeping live `sget` and unlocked monitors."""

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        def fn_dead_min_sget(c):
            f_s = c['f'][(b'Lp/OtherInit;', b'a', b'I')]
            m_done = c['m'][(b'Lp/ExprProbe;', b'onDone', b'V', ())]
            m_chk = c['m'][(b'Lp/ExprProbe;', b'chk', b'Z', ())]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_chk, 0)     # 0000: invoke-static chk()
                + b'\x0a\x00'                                  # 0003: move-result v0
                + b'\x38\x00\x04\x00'                          # 0004: if-eqz v0 -> +4 (0008)
                + struct.pack('<BBH', 0x60, 0x00, f_s)         # 0006: sget v0, OtherInit->a:I (dead!)
                + struct.pack('<BBHH', 0x71, 0x00, m_done, 0)  # 0008: invoke-static onDone()
                + b'\x0e\x00'                                  # 000b: return-void
            )

        def fn_live_min_sget(c):
            f_s = c['f'][(b'Lp/OtherInit;', b'a', b'I')]
            # regs=2, ins=1 -> v1=p(I), v0=res; if (p != 0) v0 = OtherInit.a; return v0;
            return (
                b'\x12\x00'                                    # 0000: const/4 v0, 0
                + b'\x38\x01\x04\x00'                          # 0001: if-eqz v1(p) -> +4 (0005)
                + struct.pack('<BBH', 0x60, 0x00, f_s)         # 0003: sget v0, OtherInit->a:I (LIVE!)
                + b'\x0f\x00'                                  # 0005: return v0
            )

        def fn_reentrant_this_mon(c):
            m_done = c['m'][(b'Lp/ExprProbe;', b'onDone', b'V', ())]
            # regs=2, ins=2 -> v0=this, v1=flag(I)
            return (
                b'\x1d\x00'                                    # 0000: monitor-enter v0(this)
                + b'\x38\x01\x04\x00'                          # 0001: if-eqz v1(flag) -> +4 (0005)
                + b'\x1d\x00'                                  # 0003: monitor-enter v0(this) (re-entrant empty!)
                + b'\x1e\x00'                                  # 0004: monitor-exit v0(this)
                + struct.pack('<BBHH', 0x71, 0x00, m_done, 0)  # 0005: invoke-static onDone()
                + b'\x1e\x00'                                  # 0008: monitor-exit v0(this)
                + b'\x0e\x00'                                  # 0009: return-void
            )

        def fn_two_blk_dead_chain(c):
            m_done = c['m'][(b'Lp/ExprProbe;', b'onDone', b'V', ())]
            # regs=4, ins=2 -> v2=a(F), v3=flag(I); if (flag != 0) { v0 = 0.0f; goto b2; b2: v1 = cmpg(v2, v0); } onDone();
            return (
                b'\x38\x03\x04\x00'                            # 0000: if-eqz v3 -> +4 (0004: join)
                + b'\x12\x00'                                  # 0002: const/4 v0, 0
                + b'\x28\x05'                                  # 0003: goto +5 (0008: blk2)
                + struct.pack('<BBHH', 0x71, 0x00, m_done, 0)  # 0004: join: invoke-static onDone()
                + b'\x0e\x00'                                  # 0007: return-void
                + b'\x2e\x01\x02\x00'                          # 0008: blk2: cmpg-float v1, v2, v0 (dead!)
                + b'\x28\xfa'                                  # 000a: goto -6 (0004: join)
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/OtherInit;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'a', b'I', 0x0009)],
                },
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'onDone', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'chk', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'deadMinSget', b'V', (), 0x0009, (1, 0, 0, fn_dead_min_sget)),
                        (b'liveMinSget', b'I', (b'I',), 0x0009, (2, 1, 0, fn_live_min_sget)),
                        (b'twoBlkDead', b'V', (b'F', b'I'), 0x0009, (4, 2, 0, fn_two_blk_dead_chain)),
                    ],
                    'virtuals': [
                        (b'reentrantThisMon', b'V', (b'I',), 0x0021, (2, 2, 0, fn_reentrant_this_mon)),
                    ],
                },
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_dead_chain_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'class OtherInit { public static int a; }\n'
                    'public class ExprProbe {\n'
                    '    public static void onDone() {}\n'
                    '    public static boolean chk() { return true; }\n'
                    '    public static void deadMinSget() { if (chk()) {} onDone(); }\n'
                    '    public static int liveMinSget(int p) { int r = 0; if (p != 0) r = OtherInit.a; return r; }\n'
                    '    public static void twoBlkDead(float a, int flag) { onDone(); }\n'
                    '    public synchronized void reentrantThisMon(int flag) { onDone(); }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            # Counterexample: dropping the branch around a LIVE `sget` (`liveMinSget` returning 0) MUST be caught!
            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'class OtherInit { public static int a; }\n'
                    'public class ExprProbe {\n'
                    '    public static void onDone() {}\n'
                    '    public static boolean chk() { return true; }\n'
                    '    public static void deadMinSget() { if (chk()) {} onDone(); }\n'
                    '    public static int liveMinSget(int p) { return 0; }\n'
                    '    public static void twoBlkDead(float a, int flag) { onDone(); }\n'
                    '    public synchronized void reentrantThisMon(int flag) { onDone(); }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'liveMinSget'})

    def test_gate16_pure_synthetic_static_field_getter_vs_side_effect_synth_counterexample(self):
        """Gate 16 ignores hoisted 2-insn `ACC_SYNTHETIC` static field getters (`sget*; return*`) in loop-head events, while keeping side-effecting synthetic methods."""

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_pure_getter(c):
            f_u = c['f'][(b'Lp/ExprProbe;', b'updater', b'Ljava/lang/Object;')]
            return struct.pack('<BBH', 0x62, 0x00, f_u) + b'\x11\x00'  # sget-object v0, updater; return-object v0 (3 units!)

        def fn_se_synth(c):
            m_t = c['m'][(b'Lp/ExprProbe;', b'touch', b'V', ())]
            return struct.pack('<BBHH', 0x71, 0x00, m_t, 0) + b'\x12\x10\x0f\x00'

        def fn_cas_loop(c):
            m_g = c['m'][(b'Lp/ExprProbe;', b'access$getUpdater', b'Ljava/lang/Object;', ())]
            m_step = c['m'][(b'Lp/ExprProbe;', b'tryStep', b'Z', (b'Ljava/lang/Object;',))]
            # DEX hoists access$getUpdater() before the do-while loop back-edge (`0004: tryStep`),
            # whereas Java calls `access$getUpdater()` inside `do { ... } while (!tryStep(access$getUpdater()))`!
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_g, 0)       # 0000: invoke-static access$getUpdater()
                + b'\x0c\x00'                                  # 0003: move-result-object v0
                + struct.pack('<BBHH', 0x71, 0x10, m_step, 0)  # 0004: loop: invoke-static tryStep(v0)
                + b'\x0a\x01'                                  # 0007: move-result v1
                + b'\x38\x01\xfc\xff'                          # 0008: if-eqz v1 -> -4 (0004: loop)
                + b'\x12\x11'                                  # 000a: const/4 v1, 1
                + b'\x0f\x01'                                  # 000b: return v1
            )

        def fn_se_guard(c):
            m_se = c['m'][(b'Lp/ExprProbe;', b'access$sideEffect', b'I', ())]
            return (
                b'\x3d\x01\x07\x00'                            # 0000: if-lez v1(x) -> +7 (0007)
                + struct.pack('<BBHH', 0x71, 0x00, m_se, 0)    # 0002: invoke-static access$sideEffect()
                + b'\x0a\x00'                                  # 0005: move-result v0
                + b'\x0f\x00'                                  # 0006: return v0
                + b'\x12\x00'                                  # 0007: const/4 v0, 0
                + b'\x0f\x00'                                  # 0008: return v0
            )

        def fn_true_1(_c):
            return b'\x12\x10\x0f\x00'

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'updater', b'Ljava/lang/Object;', 0x0009)],
                    'directs': [
                        (b'touch', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'tryStep', b'Z', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 0, fn_true_1)),
                        (b'access$getUpdater', b'Ljava/lang/Object;', (), 0x1009, (1, 0, 0, fn_pure_getter)),
                        (b'access$sideEffect', b'I', (), 0x1009, (1, 0, 0, fn_se_synth)),
                        (b'casLoop', b'Z', (), 0x0009, (2, 0, 0, fn_cas_loop)),
                        (b'seGuard', b'I', (b'I',), 0x0009, (2, 1, 0, fn_se_guard)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_synth_get_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static Object updater;\n'
                    '    public static void touch() {}\n'
                    '    public static boolean tryStep(Object u) { return true; }\n'
                    '    /* synthetic */ public static Object access$getUpdater() { return updater; }\n'
                    '    /* synthetic */ public static int access$sideEffect() { touch(); return 1; }\n'
                    '    public static boolean casLoop() {\n'
                    '        do {} while (!tryStep(access$getUpdater()));\n'
                    '        return true;\n'
                    '    }\n'
                    '    public static int seGuard(int x) {\n'
                    '        if (x > 0) return access$sideEffect();\n'
                    '        return 0;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static Object updater;\n'
                    '    public static void touch() {}\n'
                    '    public static boolean tryStep(Object u) { return true; }\n'
                    '    /* synthetic */ public static Object access$getUpdater() { return updater; }\n'
                    '    /* synthetic */ public static int access$sideEffect() { touch(); return 1; }\n'
                    '    public static boolean casLoop() {\n'
                    '        do {} while (!tryStep(access$getUpdater()));\n'
                    '        return true;\n'
                    '    }\n'
                    '    public static int seGuard(int x) {\n'
                    '        if (x < 0) return access$sideEffect();\n'
                    '        return 0;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'seGuard'})

    def test_gate16_one_arm_int_slot_zval_subset_and_twovar_sc_head_dup_counterexamples(self):
        """Gate 16 keeps non-boolean 1-armed `slot = 1` as literal `1`, matches single-arm `Z_VAL` Phi flags, and handles `((a == b && X) || a != b)` while catching tail flips."""

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_count(_c):
            return b'\x12\x20\x0f\x00'

        def fn_flag(_c):
            return b'\x12\x10\x0f\x00'

        def fn_limit_gt1(c):
            m_cnt = c['m'][(b'Lp/ExprProbe;', b'getCount', b'I', ())]
            m_hit = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            # regs=3, ins=1 -> v2=mode(I)
            # if (mode == 99) return; if (getCount() > 1) onHit();
            return (
                b'\x13\x00\x63\x00'                            # 0000: const/16 v0, 99
                + b'\x33\x02\x03\x00'                          # 0002: if-ne v2, v0 -> +3 (0005)
                + b'\x0e\x00'                                  # 0004: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_cnt, 0)   # 0005: invoke-static getCount()
                + b'\x0a\x00'                                  # 0008: move-result v0
                + b'\x12\x11'                                  # 0009: const/4 v1, 1
                + b'\x37\x10\x05\x00'                          # 000a: if-le v0, v1 -> +5 (000f)
                + struct.pack('<BBHH', 0x71, 0x00, m_hit, 0)   # 000c: invoke-static onHit()
                + b'\x0e\x00'                                  # 000f: return-void
            )

        def fn_twovar_sc(c):
            m_a = c['m'][(b'Lp/ExprProbe;', b'flagA', b'Z', ())]
            m_b = c['m'][(b'Lp/ExprProbe;', b'flagB', b'Z', ())]
            m_inv = c['m'][(b'Lp/ExprProbe;', b'invalidate', b'V', ())]
            m_end = c['m'][(b'Lp/ExprProbe;', b'onEnd', b'V', ())]
            # regs=3, ins=1 -> v2=xFlag(Z)
            # DEX: a = flagA(); b = flagB(); if (a != b) goto inv; if (!xFlag) goto end; inv: invalidate(); end: onEnd();
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_a, 0)       # 0000: flagA()
                + b'\x0a\x00'                                  # 0003: move-result v0
                + struct.pack('<BBHH', 0x71, 0x00, m_b, 0)     # 0004: flagB()
                + b'\x0a\x01'                                  # 0007: move-result v1
                + b'\x33\x10\x04\x00'                          # 0008: if-ne v0, v1 -> +4 (000c: inv)
                + b'\x38\x02\x05\x00'                          # 000a: if-eqz v2 -> +5 (000f: end)
                + struct.pack('<BBHH', 0x71, 0x00, m_inv, 0)   # 000c: inv: invalidate()
                + struct.pack('<BBHH', 0x71, 0x00, m_end, 0)   # 000f: end: onEnd()
                + b'\x0e\x00'                                  # 0012: return-void
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'onHit', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'invalidate', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onEnd', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'getCount', b'I', (), 0x0009, (1, 0, 0, fn_count)),
                        (b'flagA', b'Z', (), 0x0009, (1, 0, 0, fn_flag)),
                        (b'flagB', b'Z', (), 0x0009, (1, 0, 0, fn_flag)),
                        (b'limitGt1', b'V', (b'I',), 0x0009, (3, 1, 0, fn_limit_gt1)),
                        (b'twoVarSc', b'V', (b'Z',), 0x0009, (3, 1, 0, fn_twovar_sc)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_zval_sc2_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onHit() {}\n'
                    '    public static void invalidate() {}\n'
                    '    public static void onEnd() {}\n'
                    '    public static int getCount() { return 2; }\n'
                    '    public static boolean flagA() { return true; }\n'
                    '    public static boolean flagB() { return true; }\n'
                    '    public static void limitGt1(int mode) {\n'
                    '        int lim;\n'
                    '        int one = 1;\n'
                    '        if (mode == 99) return;\n'
                    '        if (one != 0) { lim = 1; } else { lim = 9; }\n'
                    '        if (getCount() > lim) onHit();\n'
                    '    }\n'
                    '    public static void twoVarSc(boolean xFlag) {\n'
                    '        boolean a = flagA();\n'
                    '        boolean b = flagB();\n'
                    '        if ((a == b && xFlag) || a != b) invalidate();\n'
                    '        onEnd();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onHit() {}\n'
                    '    public static void invalidate() {}\n'
                    '    public static void onEnd() {}\n'
                    '    public static int getCount() { return 2; }\n'
                    '    public static boolean flagA() { return true; }\n'
                    '    public static boolean flagB() { return true; }\n'
                    '    public static void limitGt1(int mode) {\n'
                    '        int lim;\n'
                    '        int one = 1;\n'
                    '        if (mode == 99) return;\n'
                    '        if (one != 0) { lim = 1; } else { lim = 9; }\n'
                    '        if (getCount() >= lim) onHit();\n'
                    '    }\n'
                    '    public static void twoVarSc(boolean xFlag) {\n'
                    '        boolean a = flagA();\n'
                    '        boolean b = flagB();\n'
                    '        if ((a == b && xFlag) || a == b) invalidate();\n'
                    '        onEnd();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'limitGt1', 'twoVarSc'})

    def test_gate16_shared_post_phi_arith_return_vs_folded_arm_and_counterexamples(self):
        # 1) `n/D.d` pattern: `long v = (p0 == 0) ? 0L : calcLong(p0); return v * 1000000L;`
        #    matches tail-duplicated `if (p0 == 0) return 0L; return calcLong(p0) * 1000000L;`
        # 2) `s0/a_.n` pattern: `float v = (p0 == 0) ? 0.0f : calcFloat(p0); return Float.valueOf(-v);`
        #    matches tail-duplicated `if (p0 == 0) return Float.valueOf(-0.0f); return Float.valueOf(-calcFloat(p0));`
        # 3) Negative counterexamples:
        #    - Flipping `p0 == 0` -> `p0 != 0` on shared Phi return MUST trigger `polarity_shifts`.
        #    - Flipping `p0 == 0` -> `p0 != 0` on unshared `(p1 + 1L) * 1000000L` vs `0L` MUST trigger `polarity_shifts`
        #      (ordinary dynamic arithmetic with a constant literal does NOT produce `CONST_PHI`).
        #    - Collapsing `sharedPhiLongCollapsed` to `return 42L;` MUST still trigger Gate 13 `return_shifts`.
        def fn_calc_long(_c):
            return b'\x16\x00\x05\x00\x10\x00'

        def fn_calc_float(_c):
            return b'\x12\x00\x0f\x00'

        def fn_shared_phi_long(c):
            m_cl = c['m'][(b'Lp/ExprProbe;', b'calcLong', b'J', (b'I',))]
            # regs=5, ins=1 -> v4=p0(I)
            return (
                b'\x38\x04\x07\x00'                           # u=0..1: if-eqz v4, +7 -> u=7
                + struct.pack('<BBHH', 0x71, 0x10, m_cl, 4)   # u=2..4: calcLong(v4)
                + b'\x0b\x00'                                 # u=5: move-result-wide v0
                + b'\x28\x03'                                 # u=6: goto +3 -> u=9
                + b'\x16\x00\x00\x00'                         # u=7..8: const-wide/16 v0, 0
                + struct.pack('<BBi', 0x17, 0x02, 1000000)    # u=9..11: const-wide/32 v2, 1000000
                + b'\xbd\x20'                                 # u=12: mul-long/2addr v0, v2
                + b'\x10\x00'                                 # u=13: return-wide v0
            )

        def fn_shared_phi_boxed_float(c):
            m_cf = c['m'][(b'Lp/ExprProbe;', b'calcFloat', b'F', (b'I',))]
            m_fvo = c['m'][(b'Ljava/lang/Float;', b'valueOf', b'Ljava/lang/Float;', (b'F',))]
            # regs=3, ins=1 -> v2=p0(I)
            return (
                b'\x38\x02\x07\x00'                           # u=0..1: if-eqz v2, +7 -> u=7
                + struct.pack('<BBHH', 0x71, 0x10, m_cf, 2)   # u=2..4: calcFloat(v2)
                + b'\x0a\x00'                                 # u=5: move-result v0
                + b'\x28\x02'                                 # u=6: goto +2 -> u=8
                + b'\x12\x00'                                 # u=7: const/4 v0, 0 (+0.0f)
                + b'\x7f\x00'                                 # u=8: neg-float v0, v0
                + struct.pack('<BBHH', 0x71, 0x10, m_fvo, 0)  # u=9..11: Float.valueOf(v0)
                + b'\x0c\x00'                                 # u=12: move-result-object v0
                + b'\x11\x00'                                 # u=13: return-object v0
            )

        def fn_unshared_arith_long(_c):
            # regs=7, ins=3 -> v4=p0(I), v5..v6=p1(J)
            return (
                b'\x39\x04\x05\x00'                           # u=0..1: if-nez v4, +5 -> u=5
                + b'\x16\x00\x00\x00'                         # u=2..3: const-wide/16 v0, 0
                + b'\x10\x00'                                 # u=4: return-wide v0
                + b'\x16\x00\x01\x00'                         # u=5..6: const-wide/16 v0, 1
                + b'\xbb\x50'                                 # u=7: add-long/2addr v0, v5
                + struct.pack('<BBi', 0x17, 0x02, 1000000)    # u=8..10: const-wide/32 v2, 1000000
                + b'\xbd\x20'                                 # u=11: mul-long/2addr v0, v2
                + b'\x10\x00'                                 # u=12: return-wide v0
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'calcLong', b'J', (b'I',), 0x0009, (2, 1, 0, fn_calc_long)),
                        (b'calcFloat', b'F', (b'I',), 0x0009, (1, 1, 0, fn_calc_float)),
                        (b'sharedPhiLong', b'J', (b'I',), 0x0009, (5, 1, 0, fn_shared_phi_long)),
                        (b'sharedPhiLongFlip', b'J', (b'I',), 0x0009, (5, 1, 0, fn_shared_phi_long)),
                        (b'sharedPhiLongCollapsed', b'J', (b'I',), 0x0009, (5, 1, 0, fn_shared_phi_long)),
                        (b'sharedPhiBoxedFloat', b'Ljava/lang/Float;', (b'I',), 0x0009, (3, 1, 0, fn_shared_phi_boxed_float)),
                        (b'unsharedArithFlip', b'J', (b'I', b'J'), 0x0009, (7, 3, 0, fn_unshared_arith_long)),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/Float;', b'valueOf', b'Ljava/lang/Float;', (b'F',))],
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_const_phi_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static long calcLong(int x) { return 5L; }\n'
                    '    public static float calcFloat(int x) { return 0.0f; }\n'
                    '    public static long sharedPhiLong(int x) {\n'
                    '        if (x == 0) return 0L;\n'
                    '        return calcLong(x) * 1000000L;\n'
                    '    }\n'
                    '    public static long sharedPhiLongFlip(int x) {\n'
                    '        if (x == 0) return 0L;\n'
                    '        return calcLong(x) * 1000000L;\n'
                    '    }\n'
                    '    public static long sharedPhiLongCollapsed(int x) {\n'
                    '        if (x == 0) return 0L;\n'
                    '        return calcLong(x) * 1000000L;\n'
                    '    }\n'
                    '    public static Float sharedPhiBoxedFloat(int x) {\n'
                    '        if (x == 0) return Float.valueOf(-0.0f);\n'
                    '        return Float.valueOf(-calcFloat(x));\n'
                    '    }\n'
                    '    public static long unsharedArithFlip(int x, long y) {\n'
                    '        if (x == 0) return 0L;\n'
                    '        return (y + 1L) * 1000000L;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])
            self.assertEqual(ok_res['return_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static long calcLong(int x) { return 5L; }\n'
                    '    public static float calcFloat(int x) { return 0.0f; }\n'
                    '    public static long sharedPhiLong(int x) {\n'
                    '        if (x == 0) return 0L;\n'
                    '        return calcLong(x) * 1000000L;\n'
                    '    }\n'
                    '    public static long sharedPhiLongFlip(int x) {\n'
                    '        if (x != 0) return 0L;\n'
                    '        return calcLong(x) * 1000000L;\n'
                    '    }\n'
                    '    public static long sharedPhiLongCollapsed(int x) {\n'
                    '        return 42L;\n'
                    '    }\n'
                    '    public static Float sharedPhiBoxedFloat(int x) {\n'
                    '        if (x == 0) return Float.valueOf(-0.0f);\n'
                    '        return Float.valueOf(-calcFloat(x));\n'
                    '    }\n'
                    '    public static long unsharedArithFlip(int x, long y) {\n'
                    '        if (x != 0) return 0L;\n'
                    '        return (y + 1L) * 1000000L;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(
                {m for _, m, _, _ in bad_res['polarity_shifts']},
                {'sharedPhiLongFlip', 'unsharedArithFlip', 'sharedPhiLongCollapsed'},
            )
            self.assertEqual(
                {m for _, m, _, _ in bad_res['return_shifts']},
                {'sharedPhiLongCollapsed'},
            )

    def test_gate16_checkcast_copy_constraint_dex_const_branch_and_subsumed_ret_p(self):
        # 1) `JobKt.getOrCreateCancellableContinuation` pattern: `s = (String) r` (`aload; checkcast; astore`)
        #    preserves `r != null` interval constraint into `s` so downstream `if (s != null)` prunes dead `s == null`.
        # 2) `JsonLiteralSerializer.serialize` pattern: symmetric DEX post-fixpoint constant-branch pruning +
        #    constant `0/1` ternary folding folds `lim = 90L + (long) ((5L < 10L) ? 1 : 0)` identically on DEX & JVM.
        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_fetch_obj(_c):
            return b'\x12\x00\x11\x00'

        def fn_cas(_c):
            return b'\x12\x10\x0f\x00'

        def fn_checkcast_copy(c):
            m_fo = c['m'][(b'Lp/ExprProbe;', b'fetchObj', b'Ljava/lang/Object;', (b'I',))]
            m_cs = c['m'][(b'Lp/ExprProbe;', b'casObj', b'Z', (b'Ljava/lang/Object;',))]
            m_nl = c['m'][(b'Lp/ExprProbe;', b'onNull', b'V', ())]
            m_ht = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_ms = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            t_st = c['t'][b'Ljava/lang/String;']
            # regs=3, ins=1 -> v2=p0(I)
            return (
                struct.pack('<BBHH', 0x71, 0x10, m_fo, 2)      # u=0..2: fetchObj(p0)
                + b'\x0c\x00'                                  # u=3: move-result-object v0
                + b'\x39\x00\x06\x00'                          # u=4..5: if-nez v0, +6 -> u=10
                + struct.pack('<BBHH', 0x71, 0x00, m_nl, 0)    # u=6..8: onNull()
                + b'\x12\x00'                                  # u=9: const/4 v0, 0
                + b'\x28\x0a'                                  # u=10? wait: u=9 is 1u, u=10 is goto +10 -> u=20! Wait: if-nez +6 from u=4 goes to u=10!
            )[:0] + (
                struct.pack('<BBHH', 0x71, 0x10, m_fo, 2)      # u=0..2: fetchObj(p0)
                + b'\x0c\x00'                                  # u=3: move-result-object v0
                + b'\x39\x00\x07\x00'                          # u=4..5: if-nez v0, +7 -> u=11
                + struct.pack('<BBHH', 0x71, 0x00, m_nl, 0)    # u=6..8: onNull()
                + b'\x12\x00'                                  # u=9: const/4 v0, 0
                + b'\x28\x09'                                  # u=10: goto +9 -> u=19 (if-eqz v0)
                + struct.pack('<BBHH', 0x71, 0x10, m_cs, 0)    # u=11..13: casObj(v0)
                + b'\x0a\x01'                                  # u=14: move-result v1
                + b'\x39\x01\x0a\x00'                          # u=15..16: if-nez v1, +10 -> u=25 (fail)
                + struct.pack('<BBH', 0x1F, 0x00, t_st)        # u=17..18: check-cast v0, String
                + b'\x38\x00\x06\x00'                          # u=19..20: if-eqz v0, +6 -> u=25 (fail)
                + struct.pack('<BBHH', 0x71, 0x00, m_ht, 0)    # u=21..23: onHit()
                + b'\x11\x00'                                  # u=24: return-object v0
                + struct.pack('<BBHH', 0x71, 0x00, m_ms, 0)    # u=25..27: onMiss()
                + b'\x12\x00\x11\x00'                          # u=28..29: return null
            )

        def fn_dex_const_fold(c):
            m_ht = c['m'][(b'Lp/ExprProbe;', b'onHit', b'V', ())]
            m_ms = c['m'][(b'Lp/ExprProbe;', b'onMiss', b'V', ())]
            # regs=7, ins=2 -> v5..v6=p0(J)
            return (
                b'\x16\x00\x00\x00'                            # u=0..1: const-wide/16 v0, 0 (z = 0L)
                + b'\x16\x02\x0a\x00'                          # u=2..3: const-wide/16 v2, 10
                + b'\x31\x04\x02\x00'                          # u=4..5: cmp-long v4, v2(10), v0(0) -> +1
                + b'\x3a\x04\x0e\x00'                          # u=6..7: if-ltz v4, +14 -> u=20 (else: lim = 1L)
                + b'\x16\x00\x05\x00'                          # u=8..9: const-wide/16 v0, 5
                + b'\x31\x04\x00\x02'                          # u=10..11: cmp-long v4, v0(5), v2(10) -> -1
                + b'\x3b\x04\x04\x00'                          # u=12..13: if-gez v4, +4 -> u=16
                + b'\x12\x14'                                  # u=14: const/4 v4, 1
                + b'\x28\x02'                                  # u=15: goto +2 -> u=17
                + b'\x12\x04'                                  # u=16: const/4 v4, 0
                + b'\x81\x40'                                  # u=17: int-to-long v0, v4 (1L)
                + b'\x16\x02\x5a\x00'                          # u=18..19: const-wide/16 v2, 90 -> WAIT add-long needed!
            )[:0] + (
                b'\x16\x00\x00\x00'                            # u=0..1: const-wide/16 v0, 0 (z = 0L)
                + b'\x16\x02\x0a\x00'                          # u=2..3: const-wide/16 v2, 10
                + b'\x31\x04\x02\x00'                          # u=4..5: cmp-long v4, v2(10), v0(0) -> +1
                + b'\x3a\x04\x10\x00'                          # u=6..7: if-ltz v4, +16 -> u=22 (else: lim = 1L)
                + b'\x16\x00\x05\x00'                          # u=8..9: const-wide/16 v0, 5
                + b'\x31\x04\x00\x02'                          # u=10..11: cmp-long v4, v0(5), v2(10) -> -1
                + b'\x3b\x04\x04\x00'                          # u=12..13: if-gez v4, +4 -> u=16
                + b'\x12\x14'                                  # u=14: const/4 v4, 1
                + b'\x28\x02'                                  # u=15: goto +2 -> u=17
                + b'\x12\x04'                                  # u=16: const/4 v4, 0
                + b'\x81\x40'                                  # u=17: int-to-long v0, v4 (1L)
                + b'\x16\x02\x5a\x00'                          # u=18..19: const-wide/16 v2, 90
                + b'\xbb\x20'                                  # u=20: add-long/2addr v0, v2 (91L)
                + b'\x28\x03'                                  # u=21: goto +3 -> u=24
                + b'\x16\x00\x01\x00'                          # u=22..23: const-wide/16 v0, 1
                + b'\x31\x04\x05\x00'                          # u=24..25: cmp-long v4, v5(p0), v0(91L)
                + b'\x3d\x04\x06\x00'                          # u=26..27: if-lez v4, +6 -> u=32 (onMiss)
                + struct.pack('<BBHH', 0x71, 0x00, m_ht, 0)    # u=28..30: onHit()
                + b'\x0e\x00'                                  # u=31: return-void
                + struct.pack('<BBHH', 0x71, 0x00, m_ms, 0)    # u=32..34: onMiss()
                + b'\x0e\x00'                                  # u=35: return-void
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'onNull', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onHit', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'onMiss', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                        (b'fetchObj', b'Ljava/lang/Object;', (b'I',), 0x0009, (1, 1, 0, fn_fetch_obj)),
                        (b'casObj', b'Z', (b'Ljava/lang/Object;',), 0x0009, (1, 1, 0, fn_cas)),
                        (b'checkcastCopy', b'Ljava/lang/String;', (b'I',), 0x0009, (3, 1, 0, fn_checkcast_copy)),
                        (b'checkcastCopyFlip', b'Ljava/lang/String;', (b'I',), 0x0009, (3, 1, 0, fn_checkcast_copy)),
                        (b'dexConstFold', b'V', (b'J',), 0x0009, (7, 2, 0, fn_dex_const_fold)),
                        (b'dexConstFlip', b'V', (b'J',), 0x0009, (7, 2, 0, fn_dex_const_fold)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_cc_copy_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onNull() {}\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static Object fetchObj(int x) { return null; }\n'
                    '    public static boolean casObj(Object o) { return true; }\n'
                    '    public static String checkcastCopy(int x) {\n'
                    '        Object r = fetchObj(x);\n'
                    '        String s;\n'
                    '        if (r != null) {\n'
                    '            if (casObj(r)) { onMiss(); return null; }\n'
                    '            s = (String) r;\n'
                    '        } else {\n'
                    '            onNull();\n'
                    '            s = null;\n'
                    '        }\n'
                    '        if (s != null) { onHit(); return s; }\n'
                    '        onMiss();\n'
                    '        return null;\n'
                    '    }\n'
                    '    public static String checkcastCopyFlip(int x) {\n'
                    '        Object r = fetchObj(x);\n'
                    '        String s;\n'
                    '        if (r != null) {\n'
                    '            if (casObj(r)) { onMiss(); return null; }\n'
                    '            s = (String) r;\n'
                    '        } else {\n'
                    '            onNull();\n'
                    '            s = null;\n'
                    '        }\n'
                    '        if (s != null) { onHit(); return s; }\n'
                    '        onMiss();\n'
                    '        return null;\n'
                    '    }\n'
                    '    public static void dexConstFold(long x) {\n'
                    '        long z = 0L;\n'
                    '        long lim;\n'
                    '        if (10L >= z) {\n'
                    '            int b = (5L < 10L) ? 1 : 0;\n'
                    '            lim = 90L + (long) b;\n'
                    '        } else {\n'
                    '            lim = 1L;\n'
                    '        }\n'
                    '        if (x > lim) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void dexConstFlip(long x) {\n'
                    '        long z = 0L;\n'
                    '        long lim;\n'
                    '        if (10L >= z) {\n'
                    '            int b = (5L < 10L) ? 1 : 0;\n'
                    '            lim = 90L + (long) b;\n'
                    '        } else {\n'
                    '            lim = 1L;\n'
                    '        }\n'
                    '        if (x > lim) onHit(); else onMiss();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onNull() {}\n'
                    '    public static void onHit() {}\n'
                    '    public static void onMiss() {}\n'
                    '    public static Object fetchObj(int x) { return null; }\n'
                    '    public static boolean casObj(Object o) { return true; }\n'
                    '    public static String checkcastCopy(int x) {\n'
                    '        Object r = fetchObj(x);\n'
                    '        String s;\n'
                    '        if (r != null) {\n'
                    '            if (casObj(r)) { onMiss(); return null; }\n'
                    '            s = (String) r;\n'
                    '        } else {\n'
                    '            onNull();\n'
                    '            s = null;\n'
                    '        }\n'
                    '        if (s != null) { onHit(); return s; }\n'
                    '        onMiss();\n'
                    '        return null;\n'
                    '    }\n'
                    '    public static String checkcastCopyFlip(int x) {\n'
                    '        Object r = fetchObj(x);\n'
                    '        String s;\n'
                    '        if (r != null) {\n'
                    '            if (!casObj(r)) { onMiss(); return null; }\n'
                    '            s = (String) r;\n'
                    '        } else {\n'
                    '            onNull();\n'
                    '            s = null;\n'
                    '        }\n'
                    '        if (s != null) { onHit(); return s; }\n'
                    '        onMiss();\n'
                    '        return null;\n'
                    '    }\n'
                    '    public static void dexConstFold(long x) {\n'
                    '        long z = 0L;\n'
                    '        long lim;\n'
                    '        if (10L >= z) {\n'
                    '            int b = (5L < 10L) ? 1 : 0;\n'
                    '            lim = 90L + (long) b;\n'
                    '        } else {\n'
                    '            lim = 1L;\n'
                    '        }\n'
                    '        if (x > lim) onHit(); else onMiss();\n'
                    '    }\n'
                    '    public static void dexConstFlip(long x) {\n'
                    '        long z = 0L;\n'
                    '        long lim;\n'
                    '        if (10L >= z) {\n'
                    '            int b = (5L < 10L) ? 1 : 0;\n'
                    '            lim = 90L + (long) b;\n'
                    '        } else {\n'
                    '            lim = 1L;\n'
                    '        }\n'
                    '        if (x <= lim) onHit(); else onMiss();\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(
                {m for _, m, _, _ in bad_res['polarity_shifts']},
                {'checkcastCopyFlip', 'dexConstFlip'},
            )

    def test_gate16_r8_object_tostring_on_stringbuilder_and_non_sb_counterexample(self):
        # R8 method-pool canonicalization rewrites `StringBuilder.toString()` to `Object.toString()`
        # when the receiver is a `new StringBuilder()` / `StringBuilder.append(...)` result (`SB_INST`).
        # Positive: `if (m == null) throw new IllegalArgumentException(sb.toString()); return m;`
        # Negative counterexamples:
        #   - `sbToStringFlip`: flips `m == null` -> `m != null` -> MUST trigger `polarity_shifts`.
        #   - `objToStringNotSb`: DEX calls `Object.toString()` on an `Object` parameter (NOT `StringBuilder`)
        #     on one arm while Java drops it / swaps arms -> MUST trigger `polarity_shifts`!
        def fn_r8_sb_throw(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_sbi = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_sba = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/Object;',))]
            m_ots = c['m'][(b'Ljava/lang/Object;', b'toString', b'Ljava/lang/String;', ())]
            t_iae = c['t'][b'Ljava/lang/IllegalArgumentException;']
            m_iae = c['m'][(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            s_msg = c['s'][b'missing: ']
            # regs=3, ins=1 -> v2=p0(Object)
            return (
                b'\x38\x02\x03\x00'                            # u=0..1: if-eqz v2(p0), +3 -> u=3
                + b'\x11\x02'                                  # u=2: return-object v2
                + struct.pack('<BBH', 0x22, 0x00, t_sb)        # u=3..4: new-instance v0, StringBuilder
                + struct.pack('<BBH', 0x1A, 0x01, s_msg)       # u=5..6: const-string v1, "missing: "
                + struct.pack('<BBHH', 0x70, 0x20, m_sbi, 0x0010)  # u=7..9: sb.<init>(v0, v1)
                + struct.pack('<BBHH', 0x6E, 0x20, m_sba, 0x0020)  # u=10..12: sb.append(v0, v2)
                + struct.pack('<BBH', 0x22, 0x01, t_iae)       # u=13..14: new-instance v1, IAE
                + struct.pack('<BBHH', 0x6E, 0x10, m_ots, 0x0000)  # u=15..17: Object.toString(v0) (R8 canonicalized!)
                + b'\x0c\x00'                                  # u=18: move-result-object v0
                + struct.pack('<BBHH', 0x70, 0x20, m_iae, 0x0001)  # u=19..21: IAE.<init>(v1, v0)
                + b'\x27\x01'                                  # u=22: throw v1
            )

        def fn_non_sb_obj_tostring(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_sbi = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_ots = c['m'][(b'Ljava/lang/Object;', b'toString', b'Ljava/lang/String;', ())]
            t_iae = c['t'][b'Ljava/lang/IllegalArgumentException;']
            m_iae = c['m'][(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            s_msg = c['s'][b'missing: ']
            # regs=4, ins=2 -> v2=p0(I), v3=p1(Object)
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)          # u=0..1: new-instance v0, StringBuilder (makes has_sb_d=True)
                + struct.pack('<BBH', 0x1A, 0x01, s_msg)       # u=2..3: const-string v1, "missing: "
                + struct.pack('<BBHH', 0x70, 0x20, m_sbi, 0x0010)  # u=4..6: sb.<init>(v0, v1)
                + b'\x38\x02\x03\x00'                          # u=7..8: if-eqz v2(p0), +3 -> u=10
                + b'\x11\x03'                                  # u=9: return-object v3
                + struct.pack('<BBHH', 0x6E, 0x10, m_ots, 0x0003)  # u=10..12: p1.toString() (NOT StringBuilder!)
                + b'\x0c\x00'                                  # u=13: move-result-object v0
                + struct.pack('<BBH', 0x22, 0x01, t_iae)       # u=14..15: new-instance v1, IAE
                + struct.pack('<BBHH', 0x70, 0x20, m_iae, 0x0001)  # u=16..18: IAE.<init>(v1, v0)
                + b'\x27\x01'                                  # u=19: throw v1
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_strings': [b'missing: '],
                    'directs': [
                        (b'sbToStringOk', b'Ljava/lang/Object;', (b'Ljava/lang/Object;',), 0x0009, (3, 1, 0, fn_r8_sb_throw)),
                        (b'sbToStringFlip', b'Ljava/lang/Object;', (b'Ljava/lang/Object;',), 0x0009, (3, 1, 0, fn_r8_sb_throw)),
                        (b'nonSbObjToString', b'Ljava/lang/Object;', (b'I', b'Ljava/lang/Object;'), 0x0009, (4, 2, 0, fn_non_sb_obj_tostring)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/Object;',)),
                (b'Ljava/lang/Object;', b'toString', b'Ljava/lang/String;', ()),
                (b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', (b'Ljava/lang/String;',)),
            ],
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_r8_sb_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static Object sbToStringOk(Object m) {\n'
                    '        if (m == null) {\n'
                    '            StringBuilder sb = new StringBuilder("missing: ");\n'
                    '            sb.append(m);\n'
                    '            throw new IllegalArgumentException(sb.toString());\n'
                    '        }\n'
                    '        return m;\n'
                    '    }\n'
                    '    public static Object sbToStringFlip(Object m) {\n'
                    '        if (m == null) {\n'
                    '            StringBuilder sb = new StringBuilder("missing: ");\n'
                    '            sb.append(m);\n'
                    '            throw new IllegalArgumentException(sb.toString());\n'
                    '        }\n'
                    '        return m;\n'
                    '    }\n'
                    '    public static Object nonSbObjToString(int c, Object o) {\n'
                    '        StringBuilder sb = new StringBuilder("missing: ");\n'
                    '        if (c == 0) throw new IllegalArgumentException(o.toString());\n'
                    '        return o;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static Object sbToStringOk(Object m) {\n'
                    '        if (m == null) {\n'
                    '            StringBuilder sb = new StringBuilder("missing: ");\n'
                    '            sb.append(m);\n'
                    '            throw new IllegalArgumentException(sb.toString());\n'
                    '        }\n'
                    '        return m;\n'
                    '    }\n'
                    '    public static Object sbToStringFlip(Object m) {\n'
                    '        if (m != null) {\n'
                    '            StringBuilder sb = new StringBuilder("missing: ");\n'
                    '            sb.append(m);\n'
                    '            throw new IllegalArgumentException(sb.toString());\n'
                    '        }\n'
                    '        return m;\n'
                    '    }\n'
                    '    public static Object nonSbObjToString(int c, Object o) {\n'
                    '        StringBuilder sb = new StringBuilder("missing: ");\n'
                    '        if (c == 0) throw new IllegalArgumentException(sb.toString());\n'
                    '        return o;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(
                {m for _, m, _, _ in bad_res['polarity_shifts']},
                {'sbToStringFlip', 'nonSbObjToString'},
            )

    def test_gate16_refines_only_the_checked_slot_at_a_shared_areturn(self):
        owner, obj, string = b'Lp/ExprProbe;', b'Ljava/lang/Object;', b'Ljava/lang/String;'
        make = (owner, b'make', string, (obj,))

        def call_or_cast(c):
            return (
                b'\x38\x01\x07\x00'  # null p goes to the cast
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][make], 1)
                + b'\x0c\x00\x11\x00'
                + struct.pack('<BBH', 0x1F, 1, c['t'][string]) + b'\x11\x01'
            )

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': obj,
            'directs': [(b'make', string, (obj,), 0x109, None)] + [
                (name, string, (obj, obj), 9, (3, 2, 1, call_or_cast))
                for name in (b'same', b'wrong', b'flipped')
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            df = root / 'classes.dex'
            df.write_bytes(dex)
            cls_dir = _compile_java(root, """
                package p;
                public class ExprProbe {
                    static native String make(Object p);
                    static String same(Object p, Object q) { return p != null ? make(p) : (String) p; }
                    static String wrong(Object p, Object q) { return p != null ? make(p) : (String) q; }
                    static String flipped(Object p, Object q) { return p == null ? make(p) : (String) p; }
                }
            """)
            model = _load_dex_model(str(df), 'classes.dex')
            try:
                shifts = compare_expr_and_scopes(model, cls_dir)['polarity_shifts']
            finally:
                _reset_util_hooks()
        self.assertEqual({x[1] for x in shifts}, {'wrong', 'flipped'}, shifts)

    def test_gate16_checkcast_return_slot_null_refinement_and_flip_counterexample(self):
        # BouncyCastle / SpongyCastle `ASN1*.getInstance(Object p0)` pattern:
        # DEX returns `const/4 0` on `p0 == null` and `(String) p0` on `p0 instanceof String`;
        # Java folds both into `if (p0 != null && !(p0 instanceof String)) throw ...; return (String) p0;`
        # (`aload_0; checkcast String; areturn`), which evaluates to `null` (`RET_NULL`) under `p0 == null` (JVMS §6.5).
        def fn_get_inst(c):
            t_st = c['t'][b'Ljava/lang/String;']
            t_iae = c['t'][b'Ljava/lang/IllegalArgumentException;']
            m_iae = c['m'][(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', ())]
            # regs=2, ins=1 -> v1=p0(Object)
            return (
                b'\x39\x01\x04\x00'                            # u=0..1: if-nez v1(p0), +4 -> u=4
                + b'\x12\x00\x11\x00'                          # u=2..3: return null
                + struct.pack('<BBH', 0x20, 0x10, t_st)        # u=4..5: instance-of v0, v1, String
                + b'\x38\x00\x05\x00'                          # u=6..7: if-eqz v0, +5 -> u=11 (throw)
                + struct.pack('<BBH', 0x1F, 0x01, t_st)        # u=8..9: check-cast v1, String
                + b'\x11\x01'                                  # u=10: return-object v1
                + struct.pack('<BBH', 0x22, 0x00, t_iae)       # u=11..12: new-instance v0, IAE
                + struct.pack('<BBHH', 0x70, 0x10, m_iae, 0)   # u=13..15: IAE.<init>(v0)
                + b'\x27\x00'                                  # u=16: throw v0
            )

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'getInstOk', b'Ljava/lang/String;', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 0, fn_get_inst)),
                        (b'getInstFlip', b'Ljava/lang/String;', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 0, fn_get_inst)),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', ())],
        )

        with tempfile.TemporaryDirectory(prefix='asc_test_cc_ret_') as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static String getInstOk(Object p) {\n'
                    '        if (p != null && !(p instanceof String)) {\n'
                    '            throw new IllegalArgumentException();\n'
                    '        }\n'
                    '        return (String) p;\n'
                    '    }\n'
                    '    public static String getInstFlip(Object p) {\n'
                    '        if (p != null && !(p instanceof String)) {\n'
                    '            throw new IllegalArgumentException();\n'
                    '        }\n'
                    '        return (String) p;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static String getInstOk(Object p) {\n'
                    '        if (p != null && !(p instanceof String)) {\n'
                    '            throw new IllegalArgumentException();\n'
                    '        }\n'
                    '        return (String) p;\n'
                    '    }\n'
                    '    public static String getInstFlip(Object p) {\n'
                    '        if (p != null && (p instanceof String)) {\n'
                    '            throw new IllegalArgumentException();\n'
                    '        }\n'
                    '        return (String) p;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(
                {m for _, m, _, _ in bad_res['polarity_shifts']},
                {'getInstFlip'},
            )

    def test_gate16_deleted_loop_sentinel_assign_not_masked_by_const_phi(self):
        """Tightening 28f815d: deleting `idx = -1;` before `break; return idx;` must NOT match DEX `return -1` via `CONST_PHI`."""
        def fn_index_of(c):
            # public static int indexOf(java.util.Iterator it, Object target) {
            #   int idx = 0;
            #   while (true) {
            #     if (!it.hasNext()) return -1;
            #     if (it.next() == target) return idx;
            #     idx++;
            #   }
            # }
            # regs=4, ins=2 -> v2=it(Iterator), v3=target(Object)
            m_hn = c['m'][(b'Ljava/util/Iterator;', b'hasNext', b'Z', ())]
            m_nx = c['m'][(b'Ljava/util/Iterator;', b'next', b'Ljava/lang/Object;', ())]
            return (
                b'\x12\x00'                                     # 0000 (1u): const/4 v0, 0
                + struct.pack('<BBHH', 0x72, 0x10, m_hn, 0x0002)# 0001 (3u): invoke-interface {v2}, hasNext
                + b'\x0a\x01'                                   # 0004 (1u): move-result v1
                + struct.pack('<BBh', 0x39, 0x01, 4)            # 0005 (2u): if-nez v1, +4 -> 0009
                + b'\x12\xf1'                                   # 0007 (1u): const/4 v1, -1
                + b'\x0f\x01'                                   # 0008 (1u): return v1
                + struct.pack('<BBHH', 0x72, 0x10, m_nx, 0x0002)# 0009 (3u): invoke-interface {v2}, next
                + b'\x0c\x01'                                   # 000c (1u): move-result-object v1
                + struct.pack('<BBh', 0x33, 0x31, 3)            # 000d (2u): if-ne v1, v3, +3 -> 0010
                + b'\x0f\x00'                                   # 000f (1u): return v0
                + struct.pack('<BBBB', 0xD8, 0x00, 0x00, 1)     # 0010 (2u): add-int/lit8 v0, v0, 1
                + b'\x28\xef'                                   # 0012 (1u): goto -17 -> 0001
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'indexOf', b'I', (b'Ljava/util/Iterator;', b'Ljava/lang/Object;'), 0x0009, (4, 2, 1, fn_index_of)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/util/Iterator;', b'hasNext', b'Z', ()),
                (b'Ljava/util/Iterator;', b'next', b'Ljava/lang/Object;', ()),
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'import java.util.Iterator;\n'
                    'public class ExprProbe {\n'
                    '    public static int indexOf(Iterator it, Object target) {\n'
                    '        int idx = 0;\n'
                    '        while (true) {\n'
                    '            if (!it.hasNext()) {\n'
                    '                idx = -1;\n'
                    '                break;\n'
                    '            }\n'
                    '            if (it.next() == target) {\n'
                    '                break;\n'
                    '            }\n'
                    '            idx++;\n'
                    '        }\n'
                    '        return idx;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'import java.util.Iterator;\n'
                    'public class ExprProbe {\n'
                    '    public static int indexOf(Iterator it, Object target) {\n'
                    '        int idx = 0;\n'
                    '        while (true) {\n'
                    '            if (!it.hasNext()) {\n'
                    '                break;\n'
                    '            }\n'
                    '            if (it.next() == target) {\n'
                    '                break;\n'
                    '            }\n'
                    '            idx++;\n'
                    '        }\n'
                    '        return idx;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'indexOf'})

    def test_gate16_sequential_null_guard_flip_not_collapsed_by_pdom_pass_expansion(self):
        """Tightening bbb436d: flipping one of several sequential field null-guards (`b == null` -> `b != null`) must not collapse under post-dominator PASS expansion."""
        def fn_two_vis(c):
            # public void setVis(boolean z) {
            #   Object a = this.f1; if (a != null) a.toString();
            #   Object b = this.f2; if (b != null) b.toString();
            # }
            # regs=4, ins=2 -> v2=this(Lp/ExprProbe;), v3=z(Z)
            f1 = c['f'][(b'Lp/ExprProbe;', b'f1', b'Ljava/lang/Object;')]
            f2 = c['f'][(b'Lp/ExprProbe;', b'f2', b'Ljava/lang/Object;')]
            m_ts = c['m'][(b'Ljava/lang/Object;', b'toString', b'Ljava/lang/String;', ())]
            return (
                struct.pack('<BBH', 0x54, 0x20, f1)             # 0000 (2u): iget-object v0, v2, f1
                + struct.pack('<BBh', 0x38, 0x00, 5)            # 0002 (2u): if-eqz v0, +5 -> 0007
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)# 0004 (3u): invoke-virtual {v0}, toString
                + struct.pack('<BBH', 0x54, 0x20, f2)           # 0007 (2u): iget-object v0, v2, f2
                + struct.pack('<BBh', 0x38, 0x00, 5)            # 0009 (2u): if-eqz v0, +5 -> 000e
                + struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000)# 000b (3u): invoke-virtual {v0}, toString
                + b'\x0e\x00'                                   # 000e (1u): return-void
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [
                        (b'f1', b'Ljava/lang/Object;', 0x0001),
                        (b'f2', b'Ljava/lang/Object;', 0x0001),
                    ],
                    'virtuals': [
                        (b'setVis', b'V', (b'Z',), 0x0001, (4, 2, 1, fn_two_vis)),
                    ],
                }
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'toString', b'Ljava/lang/String;', ())],
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public Object f1;\n'
                    '    public Object f2;\n'
                    '    public void setVis(boolean z) {\n'
                    '        Object a = this.f1;\n'
                    '        if (a != null) { a.toString(); }\n'
                    '        Object b = this.f2;\n'
                    '        if (b != null) { b.toString(); }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public Object f1;\n'
                    '    public Object f2;\n'
                    '    public void setVis(boolean z) {\n'
                    '        Object a = this.f1;\n'
                    '        if (a == null) { a.toString(); }\n'
                    '        Object b = this.f2;\n'
                    '        if (b != null) { b.toString(); }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'setVis'})

    def test_gate16_primitive_param_return_swap_and_bipartite_sibling_flip_caught(self):
        """Tightening b61f785: mutating `return callFlag;` to `return p0;` under `if (p0)` or flipping a sibling guard under equal-length branches must be caught."""
        def fn_vis_ret(c):
            # public boolean setVisRet(boolean p0) {
            #   boolean r = this.check();
            #   if (p0) { this.work(); }
            #   return r;
            # }
            # regs=3, ins=2 -> v1=this, v2=p0(Z)
            m_ck = c['m'][(b'Lp/ExprProbe;', b'check', b'Z', ())]
            m_wk = c['m'][(b'Lp/ExprProbe;', b'work', b'V', ())]
            return (
                struct.pack('<BBHH', 0x6E, 0x10, m_ck, 0x0001)  # 0000 (3u): invoke-virtual {v1}, check
                + b'\x0a\x00'                                   # 0003 (1u): move-result v0
                + struct.pack('<BBh', 0x38, 0x02, 5)            # 0004 (2u): if-eqz v2, +5 -> 0009
                + struct.pack('<BBHH', 0x6E, 0x10, m_wk, 0x0001)# 0006 (3u): invoke-virtual {v1}, work
                + b'\x0f\x00'                                   # 0009 (1u): return v0
            )

        def fn_check(_c):
            return b'\x12\x10\x0f\x00'

        def fn_work(_c):
            return b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'virtuals': [
                        (b'check', b'Z', (), 0x0001, (1, 1, 0, fn_check)),
                        (b'work', b'V', (), 0x0001, (1, 1, 0, fn_work)),
                        (b'setVisRet', b'Z', (b'Z',), 0x0001, (3, 2, 1, fn_vis_ret)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public boolean check() { return true; }\n'
                    '    public void work() {}\n'
                    '    public boolean setVisRet(boolean p0) {\n'
                    '        boolean r = this.check();\n'
                    '        if (p0) { this.work(); }\n'
                    '        return r;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['polarity_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public boolean check() { return true; }\n'
                    '    public void work() {}\n'
                    '    public boolean setVisRet(boolean p0) {\n'
                    '        boolean r = this.check();\n'
                    '        if (p0) { this.work(); }\n'
                    '        return p0;\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad_res['polarity_shifts']}, {'setVisRet'})

    def test_arith_multiset_catches_same_set_op_swap_and_deleted_term(self):
        # DEX computes:
        #   sameSet(a, b, c) = (a - b) + (a + c)  -> {'I_SUB': 1, 'I_ADD': 2}
        #   sumThree(a, b, c) = (a + b) + c       -> {'I_ADD': 2}
        # Mutating `(a - b) + (a + c)` to `(a - b) - (a + c)` keeps operator set `{'I_SUB', 'I_ADD'}`
        # identical (`{'I_SUB': 2, 'I_ADD': 1}`), and deleting `+ c` from `(a + b) + c` keeps
        # operator set `{'I_ADD'}` identical (`{'I_ADD': 1}`); Gate 11 (`arith`) must catch both!
        def fn_same_set(_c):
            # static int sameSet(int a, int b, int c): regs=5, ins=3 -> v2=a, v3=b, v4=c
            return (
                b'\x91\x00\x02\x03'  # 0000 (2u): sub-int v0, v2(a), v3(b)
                + b'\x90\x01\x02\x04'  # 0002 (2u): add-int v1, v2(a), v4(c)
                + b'\x90\x00\x00\x01'  # 0004 (2u): add-int v0, v0, v1
                + b'\x0f\x00'          # 0006 (1u): return v0
            )

        def fn_sum_three(_c):
            # static int sumThree(int a, int b, int c): regs=4, ins=3 -> v1=a, v2=b, v3=c
            return (
                b'\x90\x00\x01\x02'  # 0000 (2u): add-int v0, v1(a), v2(b)
                + b'\xb0\x30'        # 0002 (1u): add-int/2addr v0, v3(c)
                + b'\x0f\x00'        # 0003 (1u): return v0
            )

        def fn_extra_unmatched(_c):
            # static int extraUnmatched(int a, int b, int c): regs=4, ins=3 -> v1=a, v2=b, v3=c; DEX computes ONLY a + b!
            return (
                b'\x90\x00\x01\x02'  # 0000 (2u): add-int v0, v1(a), v2(b)
                + b'\x0f\x00'        # 0002 (1u): return v0
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'sameSet', b'I', (b'I', b'I', b'I'), 0x0009, (5, 3, 0, fn_same_set)),
                        (b'sumThree', b'I', (b'I', b'I', b'I'), 0x0009, (4, 3, 0, fn_sum_three)),
                        (b'extraUnmatched', b'I', (b'I', b'I', b'I'), 0x0009, (4, 3, 0, fn_extra_unmatched)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static int sameSet(int a, int b, int c) { return (a - b) + (a + c); }\n'
                    '    public static int sumThree(int a, int b, int c) { return (a + b) + c; }\n'
                    '    public static int extraUnmatched(int a, int b, int c) { return (c > 0) ? (a + b) : (a + b); }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['arith_shifts'], [])

            bad_cls = _compile_java(
                work / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static int sameSet(int a, int b, int c) { return (a - b) - (a + c); }\n'
                    '    public static int sumThree(int a, int b, int c) { return a + b; }\n'
                    '    public static int extraUnmatched(int a, int b, int c) { return (a + b) + c; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model, bad_cls)
            finally:
                _reset_util_hooks()
            by_m = {m: reason for _, m, _, reason in bad_res['arith_shifts']}
            self.assertEqual(set(by_m), {'sameSet', 'sumThree', 'extraUnmatched'})
            self.assertEqual(by_m['sameSet'][0], 'op_multiset_shift')
            self.assertEqual(by_m['sumThree'][0], 'op_multiset_shift')
            self.assertEqual(by_m['extraUnmatched'][0], 'op_multiset_shift')

    def test_array_initializers_keep_explicit_and_packed_stores(self):
        obj, array = b'Ljava/lang/Object;', b'[Ljava/lang/Object;'

        def repeated(c):
            return (
                b'\x12\x11'  # v1 = 1
                + struct.pack('<BBH', 0x23, 0x10, c['t'][array])
                + b'\x12\x01'              # v1 = 0
                + b'\x4d\x02\x00\x01'      # v0[0] = v2
                + b'\x4d\x03\x00\x01'      # v0[0] = v3
                + b'\x11\x00'
            )

        def packed(op):
            def body(c):
                args = (0x20, 0x21) if op == 0x24 else (2, 1)
                return struct.pack('<BBHH', op, args[0], c['t'][array], args[1]) + b'\x0c\x00\x11\x00'
            return body

        dex = _build_custom_dex([{
            'desc': b'Lp/ExprProbe;', 'access': 1, 'super': obj,
            'directs': [
                (b'repeat', array, (obj, obj), 9, (4, 2, 0, repeated)),
                (b'pair', array, (obj, obj), 9, (3, 2, 2, packed(0x24))),
                (b'range', array, (obj, obj), 9, (3, 2, 2, packed(0x25))),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'init.dex'
            path.write_bytes(dex)
            for idx, (stores, literal, expected) in enumerate([
                ('a[0] = x; a[0] = y;', 'new Object[] {x, y}', {}),
                ('a[0] = y; a[0] = x;', 'new Object[] {x, y}', {'repeat': 'initializer_store_order'}),
                ('a[0] = x;', 'new Object[2]', {
                    name: 'initializer_store_missing' for name in ('repeat', 'pair', 'range')
                }),
            ]):
                with self.subTest(stores=stores, literal=literal):
                    classes = _compile_java(path.parent / str(idx), f"""
                        package p;
                        public class ExprProbe {{
                            static Object[] repeat(Object x, Object y) {{
                                Object[] a = new Object[1];
                                {stores}
                                return a;
                            }}
                            static Object[] pair(Object x, Object y) {{ return {literal}; }}
                            static Object[] range(Object x, Object y) {{ return {literal}; }}
                        }}
                    """)
                    model = _load_dex_model(str(path), 'classes.dex')
                    try:
                        shifts = compare_expr_and_scopes(model, classes)['array_shifts']
                    finally:
                        _reset_util_hooks()
                    self.assertEqual({s[1]: s[3][0] for s in shifts}, expected, shifts)

    def test_array_escape_follows_aliases_of_one_allocation(self):
        """A constant-index store is observable after another alias escapes."""
        sink = (b'Lp/ExprProbe;', b'sink', b'V', (b'[I',))

        def put(c):
            new_array = struct.pack('<BBH', 0x23, 0x10, c['t'][b'[I'])
            return (
                b'\x12\x11'                                  # v1 = 1
                + new_array                                  # v0 = new int[1]
                + b'\x07\x03'                                # v3 = v0
                + struct.pack('<BBHH', 0x77, 1, c['m'][sink], 3)
                + struct.pack('<BBH', 0x23, 0x13, c['t'][b'[I'])  # v3 = new int[1]
                + b'\x12\x01\x12\x72'                        # v1 = 0, v2 = 7
                + b'\x4b\x02\x03\x01'                        # v3[0] = 7 (local init)
                + b'\x4b\x02\x00\x01'                        # v0[0] = 7 (published)
                + b'\x0e\x00'
            )

        dex = _build_custom_dex([{
            'desc': sink[0], 'access': 0x0001, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'sink', b'V', (b'[I',), 0x0009, (1, 1, 0, lambda _: b'\x0e\x00')),
                (b'put', b'V', (), 0x0009, (4, 0, 1, put)),
            ],
        }])
        template = """
            package p;
            public class ExprProbe {
                static void sink(int[] a) {}
                static void put() {
                    int[] a = new int[1];
                    int[] b = a;
                    sink(PUBLISHED);
                    b = new int[1];
                    b[0] = 7;
                    STORE
                }
            }
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'alias.dex'
            path.write_bytes(dex)
            model = _load_dex_model(str(path), 'classes.dex')
            try:
                for idx, (published, store, mismatch) in enumerate([
                    ('a', 'a[0] = 7;', False),
                    ('b', 'a[0] = 7;', False),
                    ('b', '', True),
                    ('b', 'b[0] = 7;', True),
                    ('a', 'a[0] = 7; a[0] = 7;', True),
                    ('a', 'if (a.length > 0) a[0] = 7; else a[0] = 7;', False),
                ]):
                    with self.subTest(published=published, store=store):
                        src = template.replace('PUBLISHED', published).replace('STORE', store)
                        classes = _compile_java(path.parent / str(idx), src)
                        result = compare_expr_and_scopes(model, classes)
                        self.assertEqual(result['stats']['array_compared_methods'], 2)
                        self.assertEqual(bool(result['array_shifts']), mismatch, result['array_shifts'])
            finally:
                _reset_util_hooks()

    def test_definition_site_provenance_in_return_array_and_arith(self):
        # Item 1: per-return-site bidirectional fine-grained provenance coverage (Gate 13),
        # array store multiset + fine provenance (Gate 12), and field-level arith provenance (Gate 11).
        def fn_next_int(_c):
            return b'\x12\x50\x0f\x00'

        def fn_branch_ret(c):
            # if (p1 != 0) return this.fx; else return this.fy;
            f_fx = c['f'][(b'Lp/ExprProbe;', b'fx', b'I')]
            f_fy = c['f'][(b'Lp/ExprProbe;', b'fy', b'I')]
            return (
                struct.pack('<BBh', 0x38, 2, 5)          # 0000 (2u): if-eqz v2(p1), +5 -> 0005
                + struct.pack('<BBH', 0x52, 0x10, f_fx)  # 0002 (2u): iget v0, v1(this), fx
                + b'\x0f\x00'                            # 0004 (1u): return v0
                + struct.pack('<BBH', 0x52, 0x10, f_fy)  # 0005 (2u): iget v0, v1(this), fy
                + b'\x0f\x00'                            # 0007 (1u): return v0
            )

        def fn_second_call_ret(c):
            m_ni = c['m'][(b'Lp/ExprProbe;', b'nextInt', b'I', ())]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_ni, 0)
                + b'\x0a\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_ni, 0)
                + b'\x0a\x01'
                + b'\x0f\x01'
            )

        def fn_two_aputs(c):
            # this.arrA[p1] = this.fx; this.arrB[p1] = this.fy;
            f_aa = c['f'][(b'Lp/ExprProbe;', b'arrA', b'[I')]
            f_ab = c['f'][(b'Lp/ExprProbe;', b'arrB', b'[I')]
            f_fx = c['f'][(b'Lp/ExprProbe;', b'fx', b'I')]
            f_fy = c['f'][(b'Lp/ExprProbe;', b'fy', b'I')]
            return (
                struct.pack('<BBH', 0x54, 0x20, f_aa)    # iget-object v0, v2(this), arrA
                + struct.pack('<BBH', 0x52, 0x21, f_fx)  # iget v1, v2(this), fx
                + struct.pack('<BBBB', 0x4B, 1, 0, 3)    # aput v1, v0, v3(p1)
                + struct.pack('<BBH', 0x54, 0x20, f_ab)  # iget-object v0, v2(this), arrB
                + struct.pack('<BBH', 0x52, 0x21, f_fy)  # iget v1, v2(this), fy
                + struct.pack('<BBBB', 0x4B, 1, 0, 3)    # aput v1, v0, v3(p1)
                + b'\x0e\x00'
            )

        def fn_field_sub(c):
            f_fx = c['f'][(b'Lp/ExprProbe;', b'fx', b'I')]
            f_fy = c['f'][(b'Lp/ExprProbe;', b'fy', b'I')]
            return (
                struct.pack('<BBH', 0x52, 0x20, f_fx)
                + struct.pack('<BBH', 0x52, 0x21, f_fy)
                + struct.pack('<BBBB', 0x91, 0, 0, 1)
                + b'\x0f\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [
                        (b'fx', b'I', 0x0001),
                        (b'fy', b'I', 0x0001),
                        (b'arrA', b'[I', 0x0001),
                        (b'arrB', b'[I', 0x0001),
                    ],
                    'directs': [
                        (b'nextInt', b'I', (), 0x0009, (1, 0, 0, fn_next_int)),
                        (b'secondCallRet', b'I', (), 0x0009, (2, 0, 0, fn_second_call_ret)),
                    ],
                    'virtuals': [
                        (b'branchRet', b'I', (b'Z',), 0x0001, (3, 2, 0, fn_branch_ret)),
                        (b'twoAputs', b'V', (b'I',), 0x0001, (4, 2, 0, fn_two_aputs)),
                        (b'fieldSub', b'I', (), 0x0001, (3, 1, 0, fn_field_sub)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)

            ok_cls = _compile_java(
                work / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public int fx;\n'
                    '    public int fy;\n'
                    '    public int[] arrA;\n'
                    '    public int[] arrB;\n'
                    '    public static int nextInt() { return 5; }\n'
                    '    public static int secondCallRet() { int a = nextInt(); int b = nextInt(); return b; }\n'
                    '    public int branchRet(boolean flag) { return flag ? this.fx : this.fy; }\n'
                    '    public void twoAputs(int i) { this.arrA[i] = this.fx; this.arrB[i] = this.fy; }\n'
                    '    public int fieldSub() { return this.fx - this.fy; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model, ok_cls)
            finally:
                _reset_util_hooks()
            for gk in ('arith_shifts', 'array_shifts', 'return_shifts', 'polarity_shifts'):
                self.assertEqual(ok_res[gk], [], f'{gk}: {ok_res[gk]}')

            bad1_cls = _compile_java(
                work / 'bad1',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public int fx;\n'
                    '    public int fy;\n'
                    '    public int[] arrA;\n'
                    '    public int[] arrB;\n'
                    '    public static int nextInt() { return 5; }\n'
                    '    public static int secondCallRet() { int a = nextInt(); int b = nextInt(); return a; }\n'
                    '    public int branchRet(boolean flag) { if (flag) return this.fx; return this.fx; }\n'
                    '    public void twoAputs(int i) { this.arrA[i] = this.fy; this.arrB[i] = this.fx; }\n'
                    '    public int fieldSub() { return this.fy - this.fx; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad1 = compare_expr_and_scopes(model, bad1_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad1['return_shifts']}, {'secondCallRet', 'branchRet', 'fieldSub'})
            self.assertEqual({m for _, m, _, _ in bad1['array_shifts']}, {'twoAputs'})
            self.assertEqual(bad1['array_shifts'][0][3][0], 'array_prov_shift')
            self.assertEqual({m for _, m, _, _ in bad1['arith_shifts']}, {'fieldSub'})

            # Deleting one of two `aput`s of the same element category triggers `array_multiset_shift`:
            bad2_cls = _compile_java(
                work / 'bad2',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public int fx;\n'
                    '    public int fy;\n'
                    '    public int[] arrA;\n'
                    '    public int[] arrB;\n'
                    '    public static int nextInt() { return 5; }\n'
                    '    public static int secondCallRet() { int a = nextInt(); int b = nextInt(); return b; }\n'
                    '    public int branchRet(boolean flag) { return flag ? this.fx : this.fy; }\n'
                    '    public void twoAputs(int i) { this.arrA[i] = this.fx; }\n'
                    '    public int fieldSub() { return this.fx - this.fy; }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad2 = compare_expr_and_scopes(model, bad2_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in bad2['array_shifts']}, {'twoAputs'})
            self.assertEqual(bad2['array_shifts'][0][3][0], 'array_multiset_shift')

    def test_boxed_flag_uses_the_reaching_definition_at_the_move(self):
        box = b'Ljava/lang/Boolean;'
        wrap = (box, b'valueOf', box, (b'Z',))

        def body(stale):
            def code(c):
                # v0 defaults to false. v1 is set after the first block,
                # or an entry constant is overwritten by the second argument.
                return (
                    b'\x12\x00' + (b'\x12\x11' if stale else b'')
                    + b'\x38\x03\x03\x00\x00\x00'
                    + (b'\x01\x31' if stale else b'\x12\x11')
                    + b'\x39\x02\x03\x00\x01\x10'
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][wrap], 0)
                    + b'\x0c\x00\x11\x00'
                )
            return code

        dex = _build_custom_dex([{
            'desc': b'Lp/ExprProbe;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(name, box, (b'Z', b'Z'), 9, (4, 2, 1, body(stale)))
                        for name, stale in ((b'kept', False), (b'reused', True))],
        }], extra_methods=[wrap])
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)
            for pred, expected in [('a', {'reused'}), ('b', {'kept', 'reused'})]:
                out = _compile_java(work / pred, """
                    package p;
                    class ExprProbe {
                        static Boolean kept(boolean a, boolean b) { return !PRED; }
                        static Boolean reused(boolean a, boolean b) { return !a; }
                    }
                """.replace('PRED', pred))
                model = _load_dex_model(str(dp), 'classes.dex')
                try:
                    checks = compare_expr_and_scopes(model, out)
                finally:
                    _reset_util_hooks()
                self.assertEqual({r[1] for r in checks['return_shifts']}, expected)

    def test_boolean_to_int01_return_and_negative_counterexamples(self):
        """Gate 13 matches Dalvik `return boolCall()` in an `int` method against Java `return boolCall() ? 1 : 0;`, while catching predicate swaps and `int` parameter substitution."""

        def fn_true(_c):
            return b'\x12\x10\x0f\x00'

        def fn_z_as_int(c):
            m_ca = c['m'][(b'Lp/ExprProbe;', b'checkA', b'Z', ())]
            # invoke-static checkA()Z; move-result v0; return v0 (in an `I`-returning DEX method!)
            return struct.pack('<BBHH', 0x71, 0x00, m_ca, 0) + b'\x0a\x00\x0f\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'checkA', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'checkB', b'Z', (), 0x0009, (1, 0, 0, fn_true)),
                        (b'deleteCount', b'I', (b'I',), 0x0009, (2, 1, 0, fn_z_as_int)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)

            for tag, body_s, expected in (
                ('ok', 'return checkA() ? 1 : 0;', set()),
                ('bad_pred', 'return checkB() ? 1 : 0;', {'deleteCount'}),
                ('bad_param', 'return fallback;', {'deleteCount'}),
                ('bad_const', 'return 0;', {'deleteCount'}),
            ):
                cls_d = _compile_java(
                    work / tag,
                    (
                        'package p;\n'
                        'public class ExprProbe {\n'
                        '    public static boolean checkA() { return true; }\n'
                        '    public static boolean checkB() { return true; }\n'
                        f'    public static int deleteCount(int fallback) {{ {body_s} }}\n'
                        '}\n'
                    ),
                )
                model = _load_dex_model(str(dp), 'classes.dex')
                try:
                    res = compare_expr_and_scopes(model, cls_d)
                finally:
                    _reset_util_hooks()
                self.assertEqual({m for _, m, _, _ in res['return_shifts']}, expected, tag)

    def test_dead_nonzero_const_divrem_exemption_and_counterexamples(self):
        """Gate 11 allows omitting a provably-dead integer/long `/` or `%` only when its divisor is a provably non-zero constant."""

        def fn_dead_lit_nz(_c):
            # regs=2 (v0, p0=v1): v0 = p0 % 2 (dead); v0 = p0 + 1; return v0
            return struct.pack('<BBBb', 0xDC, 0, 1, 2) + struct.pack('<BBBb', 0xD8, 0, 1, 1) + b'\x0f\x00'

        def fn_dead_reg_nz(_c):
            # regs=3 (v0, v1, p0=v2): v1 = 2; v0 = p0 % v1 (dead); v0 = p0 + 1; return v0
            return b'\x12\x21' + struct.pack('<BBBB', 0x94, 0, 2, 1) + struct.pack('<BBBb', 0xD8, 0, 2, 1) + b'\x0f\x00'

        def fn_dead_long_nz(_c):
            # regs=6 (v0..v3, p0=v4..v5): const-wide/16 v2, 3; div-long v0, v4, v2 (dead); return-wide v4
            return struct.pack('<BBh', 0x16, 2, 3) + struct.pack('<BBBB', 0x9E, 0, 4, 2) + b'\x10\x04'

        def fn_dead_zero_lit(_c):
            # regs=2 (v0, p0=v1): v0 = p0 % 0 (CAN throw ArithmeticException!); v0 = p0 + 1; return v0
            return struct.pack('<BBBb', 0xDC, 0, 1, 0) + struct.pack('<BBBb', 0xD8, 0, 1, 1) + b'\x0f\x00'

        def fn_dead_var_div(_c):
            # regs=3 (v0, p0=v1, p1=v2): v0 = p0 % p1 (non-constant divisor!); v0 = p0 + 1; return v0
            return struct.pack('<BBBB', 0x94, 0, 1, 2) + struct.pack('<BBBb', 0xD8, 0, 1, 1) + b'\x0f\x00'

        def fn_dead_maybe_zero(_c):
            # regs=4 (v0, v1, p0=v2, p1=v3):
            # 0000: if-eqz p1(v3), +4 -> 0004
            # 0002: const/4 v1, 2; 0003: goto +2 -> 0005
            # 0004: const/4 v1, 0
            # 0005: rem-int v0, v2, v1 (divisor is {2, 0} -> NOT provably non-zero!)
            # 0007: add-int/lit8 v0, v2, 1; 0009: return v0
            return (
                struct.pack('<BBh', 0x38, 3, 4)
                + b'\x12\x21\x28\x02\x12\x01'
                + struct.pack('<BBBB', 0x94, 0, 2, 1)
                + struct.pack('<BBBb', 0xD8, 0, 2, 1)
                + b'\x0f\x00'
            )

        def fn_live_nz(_c):
            # regs=2 (v0, p0=v1): v0 = p0 % 2; return v0 (LIVE!)
            return struct.pack('<BBBb', 0xDC, 0, 1, 2) + b'\x0f\x00'

        def fn_noop(_c):
            return b'\x0e\x00'

        def fn_catch_live_nz(c):
            # regs=3 (v0, v1, p0=v2):
            # 0000 (2u): rem-int/lit8 v0, v2, 2  (used ONLY in catch handler!)
            # 0002 (3u): invoke-static {} noop()V  [try 0002..0005 -> catchall 0006]
            # 0005 (1u): return v2
            # 0006 (1u): move-exception v1
            # 0007 (1u): return v0
            m_noop = c['m'][(b'Lp/ExprProbe;', b'noop', b'V', ())]
            insns = (
                struct.pack('<BBBb', 0xDC, 0, 2, 2)
                + struct.pack('<BBHH', 0x71, 0x00, m_noop, 0)
                + b'\x0f\x02'
                + b'\x0d\x01'
                + b'\x0f\x00'
            )
            return insns, [(2, 3, [], 6)]

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'noop', b'V', (), 0x0009, (0, 0, 0, fn_noop)),
                        (b'deadLitNz', b'I', (b'I',), 0x0009, (2, 1, 0, fn_dead_lit_nz)),
                        (b'deadRegNz', b'I', (b'I',), 0x0009, (3, 1, 0, fn_dead_reg_nz)),
                        (b'deadLongNz', b'J', (b'J',), 0x0009, (6, 2, 0, fn_dead_long_nz)),
                        (b'deadZeroLit', b'I', (b'I',), 0x0009, (2, 1, 0, fn_dead_zero_lit)),
                        (b'deadVarDiv', b'I', (b'I', b'I'), 0x0009, (3, 2, 0, fn_dead_var_div)),
                        (b'deadMaybeZero', b'I', (b'I', b'I'), 0x0009, (4, 2, 0, fn_dead_maybe_zero)),
                        (b'liveNz', b'I', (b'I',), 0x0009, (2, 1, 0, fn_live_nz)),
                        (b'catchLiveNz', b'I', (b'I',), 0x0009, (3, 1, 0, fn_catch_live_nz)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            dp = work / 'classes.dex'
            dp.write_bytes(dex)

            # Case 1: omit ALL div/rem -> only the 3 provably-dead non-zero-const methods pass;
            # all 5 counterexamples MUST be flagged!
            cls_elided = _compile_java(
                work / 'elided',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void noop() {}\n'
                    '    public static int deadLitNz(int a) { return a + 1; }\n'
                    '    public static int deadRegNz(int a) { return a + 1; }\n'
                    '    public static long deadLongNz(long a) { return a; }\n'
                    '    public static int deadZeroLit(int a) { return a + 1; }\n'
                    '    public static int deadVarDiv(int a, int b) { return a + 1; }\n'
                    '    public static int deadMaybeZero(int a, int b) { return a + 1; }\n'
                    '    public static int liveNz(int a) { return a; }\n'
                    '    public static int catchLiveNz(int a) { try { noop(); return a; } catch (Throwable t) { return 0; } }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                res = compare_expr_and_scopes(model, cls_elided)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in res['arith_shifts']}
            self.assertEqual(
                flagged,
                {'deadZeroLit', 'deadVarDiv', 'deadMaybeZero', 'liveNz', 'catchLiveNz'},
                res['arith_shifts'],
            )

            # Case 2: retain the dead non-zero-const rem (must ALSO pass, and mutating it to `* 2` must fail!)
            cls_kept = _compile_java(
                work / 'kept',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void noop() {}\n'
                    '    public static int deadLitNz(int a) { int u = a % 2; return a + 1; }\n'
                    '    public static int deadRegNz(int a) { int u = a * 2; return a + 1; }\n'
                    '    public static long deadLongNz(long a) { long u = a / 3L; return a; }\n'
                    '    public static int deadZeroLit(int a) { int u = a % 0; return a + 1; }\n'
                    '    public static int deadVarDiv(int a, int b) { int u = a % b; return a + 1; }\n'
                    '    public static int deadMaybeZero(int a, int b) { int d = b == 0 ? 0 : 2; int u = a % d; return a + 1; }\n'
                    '    public static int liveNz(int a) { return a % 2; }\n'
                    '    public static int catchLiveNz(int a) { int r = a % 2; try { noop(); return a; } catch (Throwable t) { return r; } }\n'
                    '}\n'
                ),
            )
            model2 = _load_dex_model(str(dp), 'classes.dex')
            try:
                res2 = compare_expr_and_scopes(model2, cls_kept)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in res2['arith_shifts']}, {'deadRegNz'}, res2['arith_shifts'])

    def test_try_access_catches_new_array_and_interface_subtype_call(self):
        """Gate 14 catches moving dynamic new_array and interface/subtype virtual calls
        out of try/finally while keeping 0 FPs on faithful code and non-negative const arrays."""
        import os
        import shutil
        import subprocess
        from droidasc.gates.expr_check import compare_expr_and_scopes
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src_d = work / 'src' / 'p'
            cls_d = work / 'cls'
            dex_d = work / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            orig_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    public static class Task implements Runnable { public void run() {} }\n'
                '    public static void cleanup() {}\n'
                '    public static void innerFin() {}\n'
                '    public static void work() {}\n'
                '    public static byte[] allocInTry(int n) {\n'
                '        try {\n'
                '            byte[] b = new byte[n];\n'
                '            work();\n'
                '            return b;\n'
                '        } finally {\n'
                '            cleanup();\n'
                '        }\n'
                '    }\n'
                '    public static byte[] constAllocInTry() {\n'
                '        try {\n'
                '            byte[] b = new byte[4];\n'
                '            work();\n'
                '            return b;\n'
                '        } finally {\n'
                '            cleanup();\n'
                '        }\n'
                '    }\n'
                '    public static void twoRuns(Task t, boolean flag) {\n'
                '        Runnable r = t;\n'
                '        if (flag) {\n'
                '            try { r.run(); } catch (Throwable e) { cleanup(); }\n'
                '        } else {\n'
                '            try { r.run(); } catch (Throwable e) { innerFin(); }\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            (src_d / 'ExprProbe.java').write_text(orig_java, encoding='utf-8')
            subprocess.run(['javac', '--release', '17', '-d', str(cls_d), str(src_d / 'ExprProbe.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d)]
                + [str(p) for p in sorted((cls_d / 'p').glob('*.class'))],
                check=True,
            )
            dp = dex_d / 'classes.dex'

            # 1) Faithful Java (even calling Task.run() via subtype instead of Runnable.run()) -> 0 shifts!
            faithful = orig_java.replace('r.run();', 't.run();')
            cls_ok = _compile_java(work / 'ok', faithful)
            m1 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_ok = compare_expr_and_scopes(m1, cls_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(r_ok['try_shifts'], [], r_ok['try_shifts'])

            # 2) Mutated Java: move dynamic new byte[n] out of try and move one t.run() out of try
            #    -> BOTH flagged; moving non-throwing const new byte[4] is semantically equivalent!
            mutated = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    public static class Task implements Runnable { public void run() {} }\n'
                '    public static void cleanup() {}\n'
                '    public static void innerFin() {}\n'
                '    public static void work() {}\n'
                '    public static byte[] allocInTry(int n) {\n'
                '        byte[] b = new byte[n];\n'
                '        try {\n'
                '            work();\n'
                '            return b;\n'
                '        } finally {\n'
                '            cleanup();\n'
                '        }\n'
                '    }\n'
                '    public static byte[] constAllocInTry() {\n'
                '        byte[] b = new byte[4];\n'
                '        try {\n'
                '            work();\n'
                '            return b;\n'
                '        } finally {\n'
                '            cleanup();\n'
                '        }\n'
                '    }\n'
                '    public static void twoRuns(Task t, boolean flag) {\n'
                '        if (flag) {\n'
                '            try { t.run(); } catch (Throwable e) { cleanup(); }\n'
                '        } else {\n'
                '            t.run();\n'
                '            try { cleanup(); } catch (Throwable e) { innerFin(); }\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            cls_bad = _compile_java(work / 'bad', mutated)
            m2 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_bad = compare_expr_and_scopes(m2, cls_bad)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in r_bad['try_shifts']}
            self.assertEqual(flagged, {'allocInTry', 'twoRuns'}, r_bad['try_shifts'])

    def test_loop_index_pre_post_increment_off_by_one_seed_check(self):
        """Swapping `arr[i] = v; i++;` or `sink(i); i++;` to `i++; ...` loses the initial
        loop seed atom (`NULL_ZERO`/`PARAM`) and must be flagged with 0 FPs on faithful loops."""
        import os
        import shutil
        import subprocess
        from droidasc.gates.expr_check import compare_expr_and_scopes
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, compare_invokes

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src_d = work / 'src' / 'p'
            cls_d = work / 'cls'
            dex_d = work / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            orig_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    public static void sink(int idx) {}\n'
                '    public static void fillArr(int[] a, int n) {\n'
                '        int i = 0;\n'
                '        while (i < n) {\n'
                '            a[i] = n;\n'
                '            i++;\n'
                '        }\n'
                '    }\n'
                '    public static void callLoop(int n) {\n'
                '        int i = 0;\n'
                '        while (i < n) {\n'
                '            sink(i);\n'
                '            i++;\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            (src_d / 'ExprProbe.java').write_text(orig_java, encoding='utf-8')
            subprocess.run(['javac', '--release', '17', '-d', str(cls_d), str(src_d / 'ExprProbe.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d),
                 str(cls_d / 'p' / 'ExprProbe.class')],
                check=True,
            )
            dp = dex_d / 'classes.dex'

            cls_ok = _compile_java(work / 'ok', orig_java)
            m1 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r1e = compare_expr_and_scopes(m1, cls_ok)
                r1i = compare_invokes(m1, cls_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(r1e['array_shifts'], [], r1e['array_shifts'])
            self.assertEqual(r1i['provenance_shifts'], [], r1i['provenance_shifts'])

            bad_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    public static void sink(int idx) {}\n'
                '    public static void fillArr(int[] a, int n) {\n'
                '        int i = 0;\n'
                '        while (i < n) {\n'
                '            i++;\n'
                '            a[i] = n;\n'
                '        }\n'
                '    }\n'
                '    public static void callLoop(int n) {\n'
                '        int i = 0;\n'
                '        while (i < n) {\n'
                '            i++;\n'
                '            sink(i);\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            cls_bad = _compile_java(work / 'bad', bad_java)
            m2 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r2e = compare_expr_and_scopes(m2, cls_bad)
                r2i = compare_invokes(m2, cls_bad)
            finally:
                _reset_util_hooks()
            self.assertEqual({m for _, m, _, _ in r2e['array_shifts']}, {'fillArr'}, r2e['array_shifts'])
            self.assertEqual({m for _, m, _, _, _ in r2i['provenance_shifts']}, {'callLoop'}, r2i['provenance_shifts'])

    def test_loop_step_same_op_recurrence_no_fp(self):
        """Non-recurrent arithmetic such as `arr.length - 2` (I_SUB over ARR_LEN) or
        `a[i - 1]` inside an `i++` loop (I_SUB over I_ADD) must NOT be treated as a
        loop-step recurrence by the loop-index seed check (MT2.26.4 FP regression)."""
        import os
        import shutil
        import subprocess
        from droidasc.gates.expr_check import compare_expr_and_scopes
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, compare_invokes

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src_d = work / 'src' / 'p'
            cls_d = work / 'cls'
            dex_d = work / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            orig_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    public static void sink(int idx) {}\n'
                '    public static void clampedLenSub(byte[] a) {\n'
                '        if (a.length < 2) return;\n'
                '        int idx = a.length - 2;\n'
                '        if (idx < 0) idx = 0;\n'
                '        sink(idx);\n'
                '    }\n'
                '    public static void shiftedLoopIdx(int[] a, int n) {\n'
                '        int i = 1;\n'
                '        while (i < n) {\n'
                '            int j = i - 1;\n'
                '            if (j < 0) j = 0;\n'
                '            a[j] = n;\n'
                '            i++;\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            (src_d / 'ExprProbe.java').write_text(orig_java, encoding='utf-8')
            subprocess.run(['javac', '--release', '17', '-d', str(cls_d), str(src_d / 'ExprProbe.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d),
                 str(cls_d / 'p' / 'ExprProbe.class')],
                check=True,
            )
            dp = dex_d / 'classes.dex'

            equiv_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    public static void sink(int idx) {}\n'
                '    public static void clampedLenSub(byte[] a) {\n'
                '        if (a.length < 2) return;\n'
                '        int idx = a.length - 2;\n'
                '        sink(idx);\n'
                '    }\n'
                '    public static void shiftedLoopIdx(int[] a, int n) {\n'
                '        int i = 1;\n'
                '        while (i < n) {\n'
                '            a[i - 1] = n;\n'
                '            i++;\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            cls_eq = _compile_java(work / 'eq', equiv_java)
            m = _load_dex_model(str(dp), 'classes.dex')
            try:
                re = compare_expr_and_scopes(m, cls_eq)
                ri = compare_invokes(m, cls_eq)
            finally:
                _reset_util_hooks()
            self.assertEqual(re['array_shifts'], [], re['array_shifts'])
            self.assertEqual(ri['provenance_shifts'], [], ri['provenance_shifts'])

    def test_stage1_commit1_equiv_rules_and_counterexamples(self):
        """Verify provably-equivalent Stage-1 gate rules (P1 xor1 toggle, P2 narrow ternary
        return, P4 int!=0 / xor1 bool materialization, A1 dead non-throwing arith, R1 AIDL
        try/finally Z-return) pass with 0 shifts while negative counterexamples are caught."""
        import os
        import shutil
        import subprocess
        from droidasc.gates.expr_check import compare_expr_and_scopes
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src_d = work / 'src' / 'p'
            cls_d = work / 'cls'
            dex_d = work / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            orig_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    int flag;\n'
                '    int otherFlag;\n'
                '    public static void sink() {}\n'
                '    public static int readCode() { return 1; }\n'
                '    public static int readOther() { return 2; }\n'
                '    public static void cleanup() {}\n'
                '    public static void xorToggle(int n) {\n'
                '        int t = 0;\n'
                '        for (int i = 0; i < n; i++) {\n'
                '            if (t == 0) sink();\n'
                '            t ^= 1;\n'
                '        }\n'
                '    }\n'
                '    public static byte narrowTernary(int x) {\n'
                '        int v = (x != 0) ? 1 : -1;\n'
                '        return (byte) v;\n'
                '    }\n'
                '    public boolean intFieldBool() {\n'
                '        return this.flag != 0;\n'
                '    }\n'
                '    public static int deadArith(int x, int y) {\n'
                '        int dead = x & 8;\n'
                '        int live = y + 3;\n'
                '        return live;\n'
                '    }\n'
                '    public static boolean aidlFinally(boolean fast) {\n'
                '        try {\n'
                '            if (fast) return readCode() > 5;\n'
                '            int c = readCode();\n'
                '            if (c == 0) return false;\n'
                '            return true;\n'
                '        } finally {\n'
                '            cleanup();\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            (src_d / 'ExprProbe.java').write_text(orig_java, encoding='utf-8')
            subprocess.run(['javac', '--release', '17', '-d', str(cls_d), str(src_d / 'ExprProbe.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d),
                 str(cls_d / 'p' / 'ExprProbe.class')],
                check=True,
            )
            dp = dex_d / 'classes.dex'

            # Positive: faithful recompilation (dead `x & 8` elided, all other semantics preserved)
            ok_java = orig_java.replace('        int dead = x & 8;\n', '')
            cls_ok = _compile_java(work / 'ok', ok_java)
            m1 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_ok = compare_expr_and_scopes(m1, cls_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(r_ok['polarity_shifts'], [], r_ok['polarity_shifts'])
            self.assertEqual(r_ok['arith_shifts'], [], r_ok['arith_shifts'])
            self.assertEqual(r_ok['return_shifts'], [], r_ok['return_shifts'])

            # Negative counterexamples: every rule must still reject real semantic flips
            bad_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    int flag;\n'
                '    int otherFlag;\n'
                '    public static void sink() {}\n'
                '    public static int readCode() { return 1; }\n'
                '    public static int readOther() { return 2; }\n'
                '    public static void cleanup() {}\n'
                '    public static void xorToggle(int n) {\n'
                '        int t = 0;\n'
                '        for (int i = 0; i < n; i++) {\n'
                '            if (t != 0) sink();\n'
                '            t ^= 1;\n'
                '        }\n'
                '    }\n'
                '    public static byte narrowTernary(int x) {\n'
                '        int v = (x != 0) ? -1 : 1;\n'
                '        return (byte) v;\n'
                '    }\n'
                '    public boolean intFieldBool() {\n'
                '        return this.otherFlag != 0;\n'
                '    }\n'
                '    public static int deadArith(int x, int y) {\n'
                '        int live = y - 3;\n'
                '        return live;\n'
                '    }\n'
                '    public static boolean aidlFinally(boolean fast) {\n'
                '        try {\n'
                '            if (fast) return readCode() > 5;\n'
                '            int c = readCode();\n'
                '            if (c == 0) return true;\n'
                '            return true;\n'
                '        } finally {\n'
                '            cleanup();\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            cls_bad = _compile_java(work / 'bad', bad_java)
            m2 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_bad = compare_expr_and_scopes(m2, cls_bad)
            finally:
                _reset_util_hooks()
            pol_bad = {m for _, m, _, _ in r_bad['polarity_shifts']}
            arith_bad = {m for _, m, _, _ in r_bad['arith_shifts']}
            ret_bad = {m for _, m, _, _ in r_bad['return_shifts']}
            self.assertIn('xorToggle', pol_bad, r_bad['polarity_shifts'])
            self.assertIn('narrowTernary', pol_bad, r_bad['polarity_shifts'])
            self.assertIn('intFieldBool', pol_bad, r_bad['polarity_shifts'])
            self.assertIn('aidlFinally', ret_bad | pol_bad, (r_bad['return_shifts'], r_bad['polarity_shifts']))
            self.assertIn('deadArith', arith_bad, r_bad['arith_shifts'])

    def test_stage1_commit2_try_equiv_rules_and_counterexamples(self):
        """Verify Stage-1 Commit 2 try-gate rules:
        - multi-step same-handler redundant subtype (including Throwable catch-all)
        - non-throwing own-class sput inside try
        - inner catch (Throwable) discarding caught exception before loop shadows outer catch
        and verify negative counterexamples (different handler, outer sput, rethrowing inner catch)
        are still caught."""
        from droidasc.gates.expr_check import _redundant_catch_type

        def _sub(a, b):
            if a == b or b == 'Ljava/lang/Throwable;':
                return True
            if b == 'Ljava/lang/Exception;' and a in (
                'Ljava/io/IOException;', 'Ljava/lang/IllegalStateException;', 'Ljava/lang/NoSuchMethodException;'
            ):
                return True
            return False

        # Positive: multi-step sibling chain all targeting same handler 31
        routes_same = ((('Ljava/io/IOException;', 31), ('Ljava/lang/IllegalStateException;', 31), ('Ljava/lang/Exception;', 31)),)
        self.assertTrue(_redundant_catch_type(routes_same, 'Ljava/io/IOException;', {'Ljava/lang/Exception;'}, _sub))
        # Positive: Exception + catch-all (None) targeting same handler 38
        routes_all = ((('Ljava/lang/Exception;', 38), (None, 38)),)
        self.assertTrue(_redundant_catch_type(routes_all, 'Ljava/lang/Exception;', {'Ljava/lang/Throwable;'}, _sub))
        # Negative counterexample: intervening handler points to a DIFFERENT handler 40
        routes_diff = ((('Ljava/io/IOException;', 31), ('Ljava/lang/IllegalStateException;', 40), ('Ljava/lang/Exception;', 31)),)
        self.assertFalse(_redundant_catch_type(routes_diff, 'Ljava/io/IOException;', {'Ljava/lang/Exception;'}, _sub))
        # Negative counterexample: subtype and Throwable point to DIFFERENT handlers
        routes_diff2 = ((('Ljava/lang/Exception;', 31), (None, 40)),)
        self.assertFalse(_redundant_catch_type(routes_diff2, 'Ljava/lang/Exception;', {'Ljava/lang/Throwable;'}, _sub))

        # End-to-end javac + D8 check for own-class sput + inner catch(Throwable) before loop
        import os
        import shutil
        import subprocess
        from droidasc.gates.expr_check import compare_expr_and_scopes
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            src_d = work / 'src' / 'p'
            cls_d = work / 'cls'
            dex_d = work / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            orig_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    static boolean done;\n'
                '    public static void work() {}\n'
                '    public static void cancel() {}\n'
                '    public static void ownSput() {\n'
                '        try { work(); } catch (Throwable t) { return; }\n'
                '        done = true;\n'
                '    }\n'
                '    public static void ownSputInTry() {\n'
                '        try { work(); done = true; } catch (Exception e) { cancel(); }\n'
                '    }\n'
                '    public static int innerConsumeLoop(int n) {\n'
                '        try {\n'
                '            try { work(); } catch (Throwable unused) { cancel(); }\n'
                '            int s = 0;\n'
                '            for (int i = 0; i < n; i++) s += i;\n'
                '            return s;\n'
                '        } catch (Exception e) {\n'
                '            return -1;\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            (src_d / 'ExprProbe.java').write_text(orig_java, encoding='utf-8')
            subprocess.run(['javac', '--release', '17', '-d', str(cls_d), str(src_d / 'ExprProbe.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d),
                 str(cls_d / 'p' / 'ExprProbe.class')],
                check=True,
            )
            dp = dex_d / 'classes.dex'

            # Positive: moving own-class `done = true;` inside try is provably equivalent;
            # inner catch(Throwable) discarding caught exc shadows outer catch(Exception).
            ok_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    static boolean done;\n'
                '    public static void work() {}\n'
                '    public static void cancel() {}\n'
                '    public static void ownSput() {\n'
                '        try { work(); done = true; } catch (Throwable t) { return; }\n'
                '    }\n'
                '    public static void ownSputInTry() {\n'
                '        try { work(); done = true; } catch (Exception e) { cancel(); }\n'
                '    }\n'
                '    public static int innerConsumeLoop(int n) {\n'
                '        try {\n'
                '            try { work(); } catch (Throwable unused) { cancel(); }\n'
                '            int s = 0;\n'
                '            for (int i = 0; i < n; i++) s += i;\n'
                '            return s;\n'
                '        } catch (Exception e) {\n'
                '            return -1;\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            cls_ok = _compile_java(work / 'ok', ok_java)
            m1 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_ok = compare_expr_and_scopes(m1, cls_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(r_ok['try_shifts'], [], r_ok['try_shifts'])

            # Negative counterexample: moving throwing `work()` OUTSIDE try MUST still be caught!
            bad_java = (
                'package p;\n'
                'public class ExprProbe {\n'
                '    static boolean done;\n'
                '    public static void work() {}\n'
                '    public static void cancel() {}\n'
                '    public static void ownSput() {\n'
                '        work();\n'
                '        try { done = true; } catch (Throwable t) { return; }\n'
                '    }\n'
                '    public static void ownSputInTry() {\n'
                '        try { work(); } catch (Exception e) { cancel(); }\n'
                '        done = true;\n'
                '    }\n'
                '    public static int innerConsumeLoop(int n) {\n'
                '        work();\n'
                '        try {\n'
                '            try { } catch (Throwable unused) { cancel(); }\n'
                '            int s = 0;\n'
                '            for (int i = 0; i < n; i++) s += i;\n'
                '            return s;\n'
                '        } catch (Exception e) {\n'
                '            return -1;\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
            cls_bad = _compile_java(work / 'bad', bad_java)
            m2 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_bad = compare_expr_and_scopes(m2, cls_bad)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in r_bad['try_shifts']}
            self.assertIn('ownSput', flagged, r_bad['try_shifts'])
            self.assertIn('ownSputInTry', flagged, r_bad['try_shifts'])
            self.assertIn('innerConsumeLoop', flagged, r_bad['try_shifts'])

    def test_only_methods_preserves_anonymous_inner_class_matching(self):
        """Targeting a nested/anonymous class method with only_methods must still match via _anonymous_callbacks."""
        from droidasc.gates import compare_invokes

        add_body = (3, 2, 0, lambda c: struct.pack('<BBBB', 0x90, 0, 1, 2) + b'\x0f\x00')
        init_obj = (
            1,
            1,
            1,
            lambda c: struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0)
            + b'\x0e\x00',
        )

        def make_runner_body(c):
            t_idx = c['t'][b'Lp/ExprProbe$2;']
            m_idx = c['m'][(b'Lp/ExprProbe$2;', b'<init>', b'V', ())]
            return (
                struct.pack('<BBH', 0x22, 0, t_idx)
                + struct.pack('<BBHH', 0x70, 0x10, m_idx, 0)
                + b'\x11\x00'
            )

        inner_calc = (3, 3, 0, lambda c: struct.pack('<BBBB', 0x90, 0, 1, 2) + b'\x0f\x00')
        directs = [(f'm{i}'.encode(), b'I', (b'I', b'I'), 0x0009, add_body) for i in range(14)]
        directs.append((b'makeRunner', b'Ljava/lang/Object;', (), 0x0009, (1, 0, 1, make_runner_body)))
        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ExprProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': directs,
                },
                {
                    'desc': b'Lp/ExprProbe$2;',
                    'access': 0x0000,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10000, init_obj)],
                    'virtuals': [(b'calc', b'I', (b'I', b'I'), 0x0001, inner_calc)],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        methods_java = '\n'.join(
            f'    public static int m{i}(int a, int b) {{ return a + b; }}'
            for i in range(14)
        )
        src_mut = (
            'package p;\n'
            'public class ExprProbe {\n'
            f'{methods_java}\n'
            '    public static Object makeRunner() {\n'
            '        return new Object() {\n'
            '            public int calc(int a, int b) { return a - b; }\n'
            '        };\n'
            '    }\n'
            '}\n'
        )
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            dp = work / 'classes.dex'
            dp.write_bytes(dex_bytes)
            cls_dir = _compile_java(work / 'mut', src_mut)
            model = _load_dex_model(str(dp), 'classes.dex')
            om = frozenset({('Lp/ExprProbe$2;', 'calc')})
            try:
                r_exp = compare_expr_and_scopes(model, cls_dir, only_methods=om)
                r_inv = compare_invokes(model, cls_dir, only_methods=om)
            finally:
                _reset_util_hooks()
            self.assertEqual(r_inv['stats']['compared_methods'], 1, r_inv['stats'])
            self.assertTrue(
                any(m == 'calc' for _, m, _, _ in r_exp['arith_shifts']),
                r_exp['arith_shifts'],
            )

    def test_unsampled_dex_non_enum_return_type_twin_alias_and_counterexample(self):
        """Calling a return-type twin in an inactive/unsampled DEX (including an
        inherited ACC_FINAL twin like AssemViewModel.getState() -> getState_2())
        resolves to its exact renamed twin in expr_check (0 try/return/polarity shifts),
        whereas calling a distinct non-twin `getState_2()` on a plain class MUST still alert."""
        import zipfile
        from droidasc.gates.invoke_check import build_stubs
        from test_corpus import _build_custom_dex

        ret_null = (1, 1, 0, lambda _: b'\x12\x00\x11\x00')
        # classes2.dex (unsampled): BaseVM (has return-type twin getState -> getState_2), SubVM, Plain
        dex2_bytes = _build_custom_dex([
            {'desc': b'Lp/StateA;', 'access': 0x601, 'super': b'Ljava/lang/Object;'},
            {'desc': b'Lp/StateB;', 'access': 0x601, 'super': b'Ljava/lang/Object;'},
            {
                'desc': b'Lp/IHost;', 'access': 0x601, 'super': b'Ljava/lang/Object;',
                'virtuals': [(b'getState', b'Lp/StateB;', (), 0x401, None)],
            },
            {
                'desc': b'Lp/BaseVM;', 'access': 0x401, 'super': b'Ljava/lang/Object;',
                'interfaces': [b'Lp/IHost;'],
                'virtuals': [
                    (b'getState', b'Lp/StateA;', (), 0x0011, ret_null),
                    (b'getState', b'Lp/StateB;', (), 0x1041, ret_null),
                ],
            },
            {'desc': b'Lp/SubVM;', 'access': 0x0001, 'super': b'Lp/BaseVM;'},
            {
                'desc': b'Lp/Plain;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                'virtuals': [
                    (b'getState', b'Lp/StateA;', (), 0x0001, ret_null),
                    (b'getState_2', b'Lp/StateA;', (), 0x0001, ret_null),
                ],
            },
        ])

        def call_sub_ret(c):
            m = c['m'][(b'Lp/SubVM;', b'getState', b'Lp/StateA;', ())]
            # regs=2, ins=1 -> v1=p0(SubVM)
            return struct.pack('<BBHH', 0x6E, 0x10, m, 1) + b'\x0c\x00\x11\x00'

        def call_sub_branch(c):
            m = c['m'][(b'Lp/SubVM;', b'getState', b'Lp/StateA;', ())]
            # if (p0.getState() == null) return 1; else return 2;
            return (
                struct.pack('<BBHH', 0x6E, 0x10, m, 1)
                + b'\x0c\x00'
                + b'\x39\x00\x04\x00'  # if-nez v0 -> +4 (u=8)
                + b'\x12\x10\x0f\x00'  # const/4 v0, 1; return v0
                + b'\x12\x20\x0f\x00'  # const/4 v0, 2; return v0
            )

        def call_plain_ret(c):
            m = c['m'][(b'Lp/Plain;', b'getState', b'Lp/StateA;', ())]
            return struct.pack('<BBHH', 0x6E, 0x10, m, 1) + b'\x0c\x00\x11\x00'

        dex1_bytes = _build_custom_dex(
            [{
                'desc': b'Lp/Caller;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                'directs': [
                    (b'okRet', b'Lp/StateA;', (b'Lp/SubVM;',), 0x0009, (2, 1, 1, call_sub_ret)),
                    (b'okBranch', b'I', (b'Lp/SubVM;',), 0x0009, (2, 1, 1, call_sub_branch)),
                    (b'badPlain', b'Lp/StateA;', (b'Lp/Plain;',), 0x0009, (2, 1, 1, call_plain_ret)),
                ],
            }],
            extra_methods=[
                (b'Lp/SubVM;', b'getState', b'Lp/StateA;', ()),
                (b'Lp/Plain;', b'getState', b'Lp/StateA;', ()),
            ],
        )

        caller_java = (
            'package p;\n'
            'public class Caller {\n'
            '    public static StateA okRet(SubVM vm) { return vm.getState_2(); }\n'
            '    public static int okBranch(SubVM vm) { return vm.getState_2() == null ? 1 : 2; }\n'
            '    public static StateA badPlain(Plain pl) { return pl.getState_2(); }\n'
            '}\n'
        )
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            apk = work / 'app.apk'
            with zipfile.ZipFile(apk, 'w') as zf:
                zf.writestr('classes.dex', dex1_bytes)
                zf.writestr('classes2.dex', dex2_bytes)
            model = _load_dex_model(str(apk), 'all', active_entries={'classes.dex'})
            stubs_jar = work / 'stubs.jar'
            try:
                build_stubs(model, stubs_jar)
            finally:
                _reset_util_hooks()
            src_dir = work / 'src' / 'p'
            cls_dir = work / 'cls'
            src_dir.mkdir(parents=True)
            cls_dir.mkdir()
            (src_dir / 'Caller.java').write_text(caller_java, encoding='utf-8')
            subprocess.run(
                ['javac', '-cp', str(stubs_jar), '-d', str(cls_dir), str(src_dir / 'Caller.java')],
                check=True, capture_output=True, text=True,
            )
            model2 = _load_dex_model(str(apk), 'all', active_entries={'classes.dex'})
            try:
                res = compare_expr_and_scopes(model2, cls_dir)
            finally:
                _reset_util_hooks()
            ret_m = {m for _, m, _, _ in res['return_shifts']}
            pol_m = {m for _, m, _, _ in res['polarity_shifts']}
            self.assertNotIn('okRet', ret_m, res['return_shifts'])
            self.assertNotIn('okBranch', pol_m, res['polarity_shifts'])
            # Counterexample: Plain.getState_2 is NOT a return-type twin of Plain.getState -> MUST alert!
            self.assertIn('badPlain', ret_m, res['return_shifts'])

    def test_natural_switch_loop_checked_by_arith_and_return_while_synth_dispatch_skipped(self):
        """A natural `while { switch }` loop present in BOTH DEX and JVM is NOT a
        synthesized state-machine dispatch loop, so Gates 11-16 (arith/return) stay active
        on it: matching code passes cleanly while mutated arith/return alerts. A JVM-only
        synthesized switch-loop (DEX had no switch-loop) still treats has_dispatch=True."""
        # Natural switch-loop in DEX (regs=4, ins=3 -> v1=p0(acc), v2=p1(n), v3=p2(step); v0=acc):
        # u=0:      move v0, v1               (1)
        # u=1..2:   if-lez v2, +13 (-> u=14)  (2)
        # u=3..5:   packed-switch v2, +13 (-> u=16) (3)
        # u=6..7:   sub-int v0, v0, v3        (2)
        # u=8:      goto +3 (-> u=11)         (1)
        # u=9..10:  add-int v0, v0, v3        (2)  [case 1 target: 3 + 6 = 9]
        # u=11..12: add-int/lit8 v2, v2, -1   (2)
        # u=13:     goto -12 (-> u=1)         (1)
        # u=14:     return v0                 (1)
        # u=15:     nop                       (1)
        # u=16..:   packed-switch payload: ident=0x0100, size=1, first_key=1, target=+6 (3+6=9)
        def fn_nat_sw(_c):
            return (
                b'\x01\x10'                           # u=0
                + b'\x3b\x02\x0d\x00'                 # u=1..2: if-lez v2 -> u=14
                + struct.pack('<BBi', 0x2b, 2, 13)    # u=3..5: packed-switch v2 -> u=16
                + b'\x91\x00\x00\x03'                 # u=6..7: sub-int v0, v0, v3
                + b'\x28\x03'                         # u=8: goto u=11
                + b'\x90\x00\x00\x03'                 # u=9..10: add-int v0, v0, v3
                + b'\xd8\x02\x02\xff'                 # u=11..12: add-int/lit8 v2, v2, -1
                + b'\x28\xf4'                         # u=13: goto u=1 (1 - 13 = -12 = 0xf4)
                + b'\x0f\x00'                         # u=14: return v0
                + b'\x00\x00'                         # u=15: nop (4-byte align for payload)
                + struct.pack('<HHii', 0x0100, 1, 1, 6)  # u=16..21: payload
            )

        # Straight-line DEX method (no switch-loop) to verify JVM-only synth dispatch stays skipped:
        def fn_straight_sub(_c):
            # regs=3, ins=2 -> v1=p0, v2=p1; return p0 - p1
            return b'\x91\x00\x01\x02\x0f\x00'

        dex_bytes = _build_custom_dex([{
            'desc': b'Lp/ExprProbe;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'loopArith', b'I', (b'I', b'I', b'I'), 0x0009, (4, 3, 0, fn_nat_sw)),
                (b'loopRet', b'I', (b'I', b'I', b'I'), 0x0009, (4, 3, 0, fn_nat_sw)),
                (b'synthDisp', b'I', (b'I', b'I'), 0x0009, (3, 2, 0, fn_straight_sub)),
            ],
        }])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dp = root / 'nat_sw.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                root / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static int loopArith(int acc, int n, int step) {\n'
                    '        while (n > 0) {\n'
                    '            switch (n) {\n'
                    '                case 1: acc = acc + step; break;\n'
                    '                default: acc = acc - step; break;\n'
                    '            }\n'
                    '            n = n - 1;\n'
                    '        }\n'
                    '        return acc;\n'
                    '    }\n'
                    '    public static int loopRet(int acc, int n, int step) {\n'
                    '        while (n > 0) {\n'
                    '            switch (n) {\n'
                    '                case 1: acc = acc + step; break;\n'
                    '                default: acc = acc - step; break;\n'
                    '            }\n'
                    '            n = n - 1;\n'
                    '        }\n'
                    '        return acc;\n'
                    '    }\n'
                    '    public static int synthDisp(int x, int y) {\n'
                    '        int st = 0;\n'
                    '        for (;;) switch (st) {\n'
                    '            case 0: st = 1; break;\n'
                    '            default: return x - y;\n'
                    '        }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model_ok = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model_ok, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['arith_shifts'], [], ok_res['arith_shifts'])
            self.assertEqual(ok_res['return_shifts'], [], ok_res['return_shifts'])

            bad_cls = _compile_java(
                root / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static int loopArith(int acc, int n, int step) {\n'
                    '        while (n > 0) {\n'
                    '            switch (n) {\n'
                    '                case 1: acc = acc * step; break;\n'  # + mutated to *
                    '                default: acc = acc - step; break;\n'
                    '            }\n'
                    '            n = n - 1;\n'
                    '        }\n'
                    '        return acc;\n'
                    '    }\n'
                    '    public static int loopRet(int acc, int n, int step) {\n'
                    '        while (n > 0) {\n'
                    '            switch (n) {\n'
                    '                case 1: acc = acc + step; break;\n'
                    '                default: acc = acc - step; break;\n'
                    '            }\n'
                    '            n = n - 1;\n'
                    '        }\n'
                    '        return step;\n'  # return acc mutated to return step
                    '    }\n'
                    '    public static int synthDisp(int x, int y) {\n'
                    '        int st = 0;\n'
                    '        for (;;) switch (st) {\n'
                    '            case 0: st = 1; break;\n'
                    '            default: return x - y;\n'
                    '        }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model_bad = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model_bad, bad_cls)
            finally:
                _reset_util_hooks()
            self.assertIn('loopArith', {m for _, m, _, _ in bad_res['arith_shifts']}, bad_res['arith_shifts'])
            self.assertIn('loopRet', {m for _, m, _, _ in bad_res['return_shifts']}, bad_res['return_shifts'])
            self.assertNotIn('synthDisp', {m for _, m, _, _ in bad_res['arith_shifts']})
            self.assertNotIn('synthDisp', {m for _, m, _, _ in bad_res['return_shifts']})

    def test_bool01_return_provenance_requires_matching_condition_source(self):
        """Gate 13 must accept 0/1 boolean materialization diamonds in either direction
        only when the direct boolean return provenance matches a branch condition on the
        0/1 side; replacing a boolean return with an unrelated parameter or collapsing
        `{true, false}` to a single constant MUST alert."""
        # fn_diamond_p0: if (p0 == 0) return 0 else return 1  (regs=2, ins=2: v0=p0, v1=p1)
        def fn_diamond_p0(_c):
            return (
                b'\x38\x00\x04\x00'  # u=0..1: if-eqz v0(p0) -> u=4
                + b'\x12\x10'        # u=2: const/4 v0, 1
                + b'\x0f\x00'        # u=3: return v0
                + b'\x12\x00'        # u=4: const/4 v0, 0
                + b'\x0f\x00'        # u=5: return v0
            )

        # fn_direct_p0: return p0 (regs=2, ins=2: v0=p0, v1=p1)
        def fn_direct_p0(_c):
            return b'\x0f\x00'

        dex_bytes = _build_custom_dex([{
            'desc': b'Lp/ExprProbe;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'diaToDirect', b'Z', (b'Z', b'Z'), 0x0009, (2, 2, 0, fn_diamond_p0)),
                (b'directToDia', b'Z', (b'Z', b'Z'), 0x0009, (2, 2, 0, fn_direct_p0)),
                (b'wrongParam', b'Z', (b'Z', b'Z'), 0x0009, (2, 2, 0, fn_diamond_p0)),
                (b'collapsedTrue', b'Z', (b'Z', b'Z'), 0x0009, (2, 2, 0, fn_diamond_p0)),
            ],
        }])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dp = root / 'bool_ret.dex'
            dp.write_bytes(dex_bytes)

            ok_cls = _compile_java(
                root / 'ok',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean diaToDirect(boolean a, boolean b) { return a; }\n'
                    '    public static boolean directToDia(boolean a, boolean b) { return a ? true : false; }\n'
                    '    public static boolean wrongParam(boolean a, boolean b) { return a ? true : false; }\n'
                    '    public static boolean collapsedTrue(boolean a, boolean b) { return a ? true : false; }\n'
                    '}\n'
                ),
            )
            model_ok = _load_dex_model(str(dp), 'classes.dex')
            try:
                ok_res = compare_expr_and_scopes(model_ok, ok_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['return_shifts'], [], ok_res['return_shifts'])

            bad_cls = _compile_java(
                root / 'bad',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static boolean diaToDirect(boolean a, boolean b) { return a; }\n'
                    '    public static boolean directToDia(boolean a, boolean b) { return a ? true : false; }\n'
                    '    public static boolean wrongParam(boolean a, boolean b) { return b; }\n'
                    '    public static boolean collapsedTrue(boolean a, boolean b) { if (a) return true; return true; }\n'
                    '}\n'
                ),
            )
            model_bad = _load_dex_model(str(dp), 'classes.dex')
            try:
                bad_res = compare_expr_and_scopes(model_bad, bad_cls)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in bad_res['return_shifts']}
            self.assertEqual(flagged, {'wrongParam', 'collapsedTrue'}, bad_res['return_shifts'])

    def test_gate16_string_switch_inside_loop_allows_false_pass_and_catches_flipped_equals(self):
        """In a `while { switch(String) }` loop, DEX 1-stage `equals == 0` falls through to
        the loop header (`PASS`) while `equals != 0` invokes the case body. Gate 16 must
        accept `PASS` on `outs_d[0]` (`equals == 0`) while still rejecting flipped
        `if (!s.equals(...))` (`PASS` on `outs_d[1]`) and mismatched case targets."""
        def fn_nop(_c):
            return b'\x0e\x00'

        def _make_loop_sw(flip_alpha=False, wrong_body=False):
            def fn(c):
                m_hc = c['m'][(b'Ljava/lang/String;', b'hashCode', b'I', ())]
                m_eq = c['m'][(b'Ljava/lang/String;', b'equals', b'Z', (b'Ljava/lang/Object;',))]
                m_a = c['m'][(b'Lp/ExprProbe;', b'onOther' if wrong_body else b'onAlpha', b'V', ())]
                m_b = c['m'][(b'Lp/ExprProbe;', b'onBeta', b'V', ())]
                s_a = c['s'][b'alpha']
                s_b = c['s'][b'beta']
                # Real D8/R8 1-stage `for { switch (arr[i]) }` with sparse-switch on hashCode()
                # so both DEX and JVM have `has_switch_loop=True` and Gate 16 stays active.
                # 0000: const/4 v2, 0
                # 0001: array-length v0, v3
                # 0002: if-ge v2, v0 -> 0028 (+0x26)
                # 0004: aget-object v1, v3, v2
                # 0006: invoke-virtual v1.hashCode()
                # 0009: move-result v0
                # 000a: sparse-switch v0, +0x1f (0029)
                # 000d: goto 0025 (+0x18: inc)
                # 000e: const-string v0, "alpha"
                # 0010: invoke-virtual v1.equals(v0)
                # 0013: move-result v0
                # 0014: if-eqz/if-nez v0 -> 0025 (+0x11: inc -> PASS!)
                # 0016: invoke-static onAlpha/onOther()
                # 0019: goto 0025 (+0x0c: inc)
                # 001a: const-string v0, "beta"
                # 001c: invoke-virtual v1.equals(v0)
                # 001f: move-result v0
                # 0020: if-eqz v0 -> 0025 (+0x05: inc -> PASS!)
                # 0022: invoke-static onBeta()
                # 0025: add-int/lit8 v2, v2, 1
                # 0027: goto 0001 (-0x26)
                # 0028: return-void
                # 0029: nop (padding for 4-byte aligned payload at 002a)
                # 002a: sparse-switch-payload (size=2, keys=[3020272("beta"), 92909918("alpha")], targets=[0x10(001a), 0x04(000e)])
                br_op = 0x39 if flip_alpha else 0x38
                return (
                    b'\x12\x02'                                         # 0000: const/4 v2, 0
                    + b'\x21\x30'                                       # 0001: array-length v0, v3
                    + struct.pack('<BBh', 0x35, 0x02, 0x26)             # 0002: if-ge v2, v0 -> 0028
                    + struct.pack('<BBBB', 0x46, 0x01, 0x03, 0x02)      # 0004: aget-object v1, v3, v2
                    + struct.pack('<BBHH', 0x6E, 0x10, m_hc, 1)         # 0006: invoke-virtual v1.hashCode()
                    + b'\x0a\x00'                                       # 0009: move-result v0
                    + struct.pack('<BBi', 0x2C, 0x00, 0x20)             # 000a: sparse-switch v0 -> 002a (+0x20)
                    + struct.pack('<Bb', 0x28, 0x18)                    # 000d: goto 0025 (+0x18)
                    + struct.pack('<BBH', 0x1A, 0x00, s_a)              # 000e: const-string v0, "alpha"
                    + struct.pack('<BBHH', 0x6E, 0x20, m_eq, 0x0001)    # 0010: invoke-virtual v1.equals(v0)
                    + b'\x0a\x00'                                       # 0013: move-result v0
                    + struct.pack('<BBh', br_op, 0x00, 0x11)            # 0014: if-eqz/if-nez v0 -> 0025
                    + struct.pack('<BBHH', 0x71, 0x00, m_a, 0)          # 0016: invoke-static onAlpha/onOther()
                    + struct.pack('<Bb', 0x28, 0x0C)                    # 0019: goto 0025 (+0x0c)
                    + struct.pack('<BBH', 0x1A, 0x00, s_b)              # 001a: const-string v0, "beta"
                    + struct.pack('<BBHH', 0x6E, 0x20, m_eq, 0x0001)    # 001c: invoke-virtual v1.equals(v0)
                    + b'\x0a\x00'                                       # 001f: move-result v0
                    + struct.pack('<BBh', 0x38, 0x00, 0x05)             # 0020: if-eqz v0 -> 0025
                    + struct.pack('<BBHH', 0x71, 0x00, m_b, 0)          # 0022: invoke-static onBeta()
                    + struct.pack('<BBBB', 0xD8, 0x02, 0x02, 0x01)      # 0025: add-int/lit8 v2, v2, 1
                    + struct.pack('<Bb', 0x28, -0x26)                   # 0027: goto 0001
                    + b'\x0e\x00'                                       # 0028: return-void
                    + b'\x00\x00'                                       # 0029: nop (4-byte align)
                    + struct.pack('<HHiiii', 0x0200, 2, 3020272, 92909918, 0x10, 0x04)  # 002a: sparse-switch payload
                )
            return fn

        dex_bytes = _build_custom_dex(
            [{
                'desc': b'Lp/ExprProbe;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
                'directs': [
                    (b'onAlpha', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                    (b'onBeta', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                    (b'onOther', b'V', (), 0x0009, (1, 0, 0, fn_nop)),
                    (b'okLoop', b'V', (b'[Ljava/lang/String;',), 0x0009, (4, 1, 2, _make_loop_sw(False, False))),
                    (b'flipLoop', b'V', (b'[Ljava/lang/String;',), 0x0009, (4, 1, 2, _make_loop_sw(True, False))),
                    (b'wrongBodyLoop', b'V', (b'[Ljava/lang/String;',), 0x0009, (4, 1, 2, _make_loop_sw(False, True))),
                ],
                'extra_strings': [b'alpha', b'beta'],
            }],
            extra_methods=[
                (b'Ljava/lang/String;', b'hashCode', b'I', ()),
                (b'Ljava/lang/String;', b'equals', b'Z', (b'Ljava/lang/Object;',)),
            ],
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dp = root / 'str_sw_loop.dex'
            dp.write_bytes(dex_bytes)
            cls_dir = _compile_java(
                root / 'cls',
                (
                    'package p;\n'
                    'public class ExprProbe {\n'
                    '    public static void onAlpha() {}\n'
                    '    public static void onBeta() {}\n'
                    '    public static void onOther() {}\n'
                    '    public static void okLoop(String[] arr) {\n'
                    '        for (int i = 0; i < arr.length; i++) {\n'
                    '            switch (arr[i]) {\n'
                    '                case "alpha": onAlpha(); break;\n'
                    '                case "beta": onBeta(); break;\n'
                    '            }\n'
                    '        }\n'
                    '    }\n'
                    '    public static void flipLoop(String[] arr) {\n'
                    '        for (int i = 0; i < arr.length; i++) {\n'
                    '            switch (arr[i]) {\n'
                    '                case "alpha": onAlpha(); break;\n'
                    '                case "beta": onBeta(); break;\n'
                    '            }\n'
                    '        }\n'
                    '    }\n'
                    '    public static void wrongBodyLoop(String[] arr) {\n'
                    '        for (int i = 0; i < arr.length; i++) {\n'
                    '            switch (arr[i]) {\n'
                    '                case "alpha": onAlpha(); break;\n'
                    '                case "beta": onBeta(); break;\n'
                    '            }\n'
                    '        }\n'
                    '    }\n'
                    '}\n'
                ),
            )
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                res = compare_expr_and_scopes(model, cls_dir)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in res['polarity_shifts']}
            self.assertNotIn('okLoop', flagged, res['polarity_shifts'])
            self.assertIn('flipLoop', flagged, res['polarity_shifts'])
            self.assertIn('wrongBodyLoop', flagged, res['polarity_shifts'])


if __name__ == '__main__':
    unittest.main()




