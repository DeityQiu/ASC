"""Unit and corpus tests for tests/java_invoke_check.py."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import sys

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from java_invoke_check import (  # noqa: E402
    _load_dex_model,
    _reset_util_hooks,
    compare_invokes,
    is_boxing,
    is_string_builder,
    parse_class_file,
    run_invoke_check,
    split_params,
)
from test_roundtrip import JAVAC, _works  # noqa: E402

CORPUS_DEX = TESTS_DIR / 'corpus' / 'corpus.dex'


def _build_probe_dex() -> bytes:
    """Build a minimal valid DEX for Probe without needing D8/R8 installed."""
    import hashlib
    import struct
    import zlib
    from dex_fixture import uleb

    raw_strings = [
        b'<init>',
        b'L',
        b'LL',
        b'Lp/Probe;',
        b'Ljava/io/Closeable;',
        b'Ljava/lang/Object;',
        b'Ljava/lang/String;',
        b'Ljava/lang/StringBuilder;',
        b'Ljava/util/ArrayList;',
        b'V',
        b'VL',
        b'append',
        b'close',
        b'foo',
        b'foo_bar',
        b'm1',
        b'm2',
        b'm3',
        b'm4',
    ]
    strings = sorted(set(raw_strings))
    sidx = {s: i for i, s in enumerate(strings)}

    type_descs = sorted(
        [
            b'Lp/Probe;',
            b'Ljava/io/Closeable;',
            b'Ljava/lang/Object;',
            b'Ljava/lang/String;',
            b'Ljava/lang/StringBuilder;',
            b'Ljava/util/ArrayList;',
            b'V',
        ],
        key=lambda d: sidx[d],
    )
    tidx = {d: i for i, d in enumerate(type_descs)}

    # (shorty, ret_desc, param_descs)
    proto_specs = sorted(
        [
            (b'V', b'V', ()),
            (b'L', b'Ljava/lang/Object;', ()),
            (b'VL', b'V', (b'Ljava/io/Closeable;',)),
            (b'VL', b'V', (b'Ljava/lang/StringBuilder;',)),
            (b'LL', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',)),
        ],
        key=lambda p: (tidx[p[1]], tuple(tidx[x] for x in p[2])),
    )
    pidx = {(p[1], p[2]): i for i, p in enumerate(proto_specs)}

    method_specs = sorted(
        [
            (b'Lp/Probe;', b'foo', (b'V', ())),
            (b'Lp/Probe;', b'foo_bar', (b'V', ())),
            (b'Lp/Probe;', b'm1', (b'Ljava/lang/Object;', ())),
            (b'Lp/Probe;', b'm2', (b'V', (b'Ljava/io/Closeable;',))),
            (b'Lp/Probe;', b'm3', (b'V', ())),
            (b'Lp/Probe;', b'm4', (b'V', (b'Ljava/lang/StringBuilder;',))),
            (b'Ljava/io/Closeable;', b'close', (b'V', ())),
            (b'Ljava/lang/StringBuilder;', b'append', (b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))),
            (b'Ljava/util/ArrayList;', b'<init>', (b'V', ())),
        ],
        key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[m[2]]),
    )
    midx = {(m[0], m[1], m[2]): i for i, m in enumerate(method_specs)}

    buf = bytearray(112)
    sections = [(0, 1, 0)]

    def section(kind, size, data, align=4):
        if size == 0:
            return 0
        buf.extend(b'\0' * (-len(buf) % align))
        off = len(buf)
        sections.append((kind, size, off))
        buf.extend(data)
        return off

    string_ids = section(1, len(strings), bytes(4 * len(strings)))
    type_ids = section(2, len(type_descs), b''.join(struct.pack('<I', sidx[d]) for d in type_descs))
    proto_ids = section(3, len(proto_specs), bytes(12 * len(proto_specs)))
    method_ids = section(
        5,
        len(method_specs),
        b''.join(
            struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in method_specs
        ),
    )
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)

    type_lists_bytes = bytearray()
    param_offs = []
    buf.extend(b'\0' * (-len(buf) % 4))
    tl_count = sum(1 for _, _, ps in proto_specs if ps)
    tl_base = len(buf)
    for _, _, ps in proto_specs:
        if not ps:
            param_offs.append(0)
        else:
            type_lists_bytes.extend(b'\0' * (-(tl_base + len(type_lists_bytes)) % 4))
            param_offs.append(tl_base + len(type_lists_bytes))
            type_lists_bytes.extend(struct.pack('<I', len(ps)))
            for pd in ps:
                type_lists_bytes.extend(struct.pack('<H', tidx[pd]))
    if tl_count:
        sections.append((0x1001, tl_count, param_offs[[i for i, o in enumerate(param_offs) if o][0]]))
        buf.extend(type_lists_bytes)
    for i, (sh, rt, _) in enumerate(proto_specs):
        struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[rt], param_offs[i])

    sdata = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
    soff = section(0x2002, len(strings), sdata, align=1)
    for i, s in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, soff)
        soff += len(uleb(len(s))) + len(s) + 1

    def ins_call(op, argc, m_key):
        return struct.pack('<BBHH', op, argc << 4, midx[m_key], 0)

    bodies = {
        b'foo': (1, 1, 0, b'\x0e\x00'),
        b'foo_bar': (1, 1, 0, b'\x0e\x00'),
        b'm1': (
            2, 1, 1,
            ins_call(0x70, 1, (b'Ljava/util/ArrayList;', b'<init>', (b'V', ()))) + b'\x11\x00',
        ),
        b'm2': (
            2, 2, 1,
            ins_call(0x72, 1, (b'Ljava/io/Closeable;', b'close', (b'V', ()))) + b'\x0e\x00',
        ),
        b'm3': (
            1, 1, 1,
            ins_call(0x6E, 1, (b'Lp/Probe;', b'foo', (b'V', ()))) + b'\x0e\x00',
        ),
        b'm4': (
            2, 2, 2,
            ins_call(
                0x6E, 2,
                (b'Ljava/lang/StringBuilder;', b'append', (b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))),
            )
            + b'\x0e\x00',
        ),
    }
    probe_virtuals = sorted(
        [(midx[(c, n, pr)], n) for c, n, pr in method_specs if c == b'Lp/Probe;']
    )
    buf.extend(b'\0' * (-len(buf) % 4))
    first_code = len(buf)
    code_offs = {}
    for _, n in probe_virtuals:
        buf.extend(b'\0' * (-len(buf) % 4))
        code_offs[n] = len(buf)
        regs, ins_sz, outs_sz, insns = bodies[n]
        buf.extend(struct.pack('<HHHHII', regs, ins_sz, outs_sz, 0, 0, len(insns) // 2) + insns)
    sections.append((0x2001, len(probe_virtuals), first_code))

    cdata = bytearray()
    cdata.extend(uleb(0) + uleb(0) + uleb(0) + uleb(len(probe_virtuals)))
    prev_m = 0
    for m_id, n in probe_virtuals:
        cdata.extend(uleb(m_id - prev_m) + uleb(0x0001) + uleb(code_offs[n]))
        prev_m = m_id
    class_data = section(0x2000, 1, bytes(cdata), align=1)
    struct.pack_into(
        '<IIIIIIII',
        buf,
        class_defs,
        tidx[b'Lp/Probe;'],
        0x0001,
        tidx[b'Ljava/lang/Object;'],
        0,
        0xFFFFFFFF,
        0,
        class_data,
        0,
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
        '<IIIIIIIIIIIIII',
        buf,
        56,
        len(strings),
        string_ids,
        len(type_descs),
        type_ids,
        len(proto_specs),
        proto_ids,
        0,
        0,
        len(method_specs),
        method_ids,
        1,
        class_defs,
        len(buf) - data_off,
        data_off,
    )
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
    return bytes(buf)


@unittest.skipUnless(_works(JAVAC), 'needs a JDK')
class InvokeCheckTests(unittest.TestCase):
    def test_compile_inputs_keep_declared_platform_dollar_parent(self):
        """A top-level Host$Callback can hide the SDK member from javac."""
        import os
        import struct
        from unittest.mock import patch
        import zipfile

        from droidasc import mcp_server
        from droidasc.gates import cfg_check, invoke_check, semantic_stats
        from test_corpus import _build_custom_dex

        parent = b'Landroid/fixture/Host$Callback;'
        obj = b'Ljava/lang/Object;'

        def spec(name, base):
            init = base, b'<init>', b'V', ()
            return {
                'desc': name, 'access': 1, 'super': base,
                'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, lambda c:
                    struct.pack('<BBHH', 0x70, 0x10, c['m'][init], 0) + b'\x0e\x00'))],
            }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdk = root / 'sdk'
            sdk.mkdir()
            host = root / 'Host.java'
            host.write_text(
                'package android.fixture;\n'
                'interface Older { class Callback {} }\n'
                'public class Host implements Older {\n'
                '    public static class Callback extends Older.Callback { public static class Deep {} }\n'
                '    public static void take(Callback value) {}\n'
                '}\n', encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(sdk), str(host)], check=True, capture_output=True)
            for local in (True, False):
                # With just the SDK, Host.Callback is the real member and must
                # still resolve. The app case has a separate top-level source.
                classes = [spec(b'LChild;', parent)]
                if local:
                    classes.append(spec(parent, obj))
                buf = _build_custom_dex(classes, extra_methods=[
                    (base, b'<init>', b'V', ()) for base in (obj, parent)
                ])
                case = root / ('local' if local else 'external')
                case.mkdir()
                apk = str(case / 'sample.apk')
                entry = 'classes.dex'
                with zipfile.ZipFile(apk, 'w') as zf:
                    zf.writestr(entry, buf)
                jobs = [
                    semantic_stats._decompile((apk, entry, case / 'sem')),
                    invoke_check._decompile_entry((apk, entry, case / 'calls')),
                    cfg_check._decompile_share_cfg((apk, [entry], 0, 1, case / 'cfg')),
                ]
                child_rel = 'src/asc_unnamed/Child.java' if local else 'src/Child.java'
                text = [
                    (src / child_rel).read_text(encoding='utf-8')
                    for src in (case / 'sem', case / 'calls', case / 'cfg')
                ]
                self.assertEqual(text[0], text[1])
                self.assertEqual(text[1], text[2])
                compiled = case / 'classes'
                compiled.mkdir()
                ordinary = case / 'sem/src/Other.java'
                child_ref = 'asc_unnamed.Child' if local else 'Child'
                ordinary.write_text(
                    f'class Other {{ void use({child_ref} c) {{ android.fixture.Host.take(c); }} }}',
                    encoding='utf-8',
                )
                inputs = jobs[0] + [str(ordinary)]
                declared = semantic_stats.platform_sources(inputs, case / 'sem/src')
                self.assertEqual([Path(f).stem for f in declared], ['Host$Callback'] if local else [])
                # An indirect user of the same type can be in a different
                # batch, where javac finds Child by source path.
                errors, lost, _ = semantic_stats.check_all(
                    [JAVAC, '-cp', str(sdk), '-d', str(case / 'flow'),
                     '-implicit:none', '-Xprefer:source', '--should-stop=ifError=FLOW',
                     '-XDdev', '-XDverboseCompilePolicy'],
                    inputs, case / 'sem', jobs=3,
                )
                self.assertFalse(lost)
                self.assertFalse(errors, errors)
                if local:
                    # Force the indirect user into the next generation batch.
                    for i in range(300 - len(jobs[0])):
                        path = case / ('sem/src/Pad%d.java' % i)
                        path.write_text('class Pad%d {}' % i, encoding='utf-8')
                        inputs.insert(-1, str(path))
                count, missing = invoke_check.compile_clean_sources(
                    JAVAC, case / 'sem/src', inputs, sdk, '', compiled, case, jobs=2,
                )
                self.assertEqual((count, missing), (len(inputs), []))
                if local:
                    # A real error in an explicitly repeated declaration must
                    # be charged exactly once, to its own batch.
                    with Path(declared[0]).open('a', encoding='utf-8') as fp:
                        fp.write('class Bad { int field = "not an int"; }')
                    errors, lost, _ = semantic_stats.check_all(
                        [JAVAC, '-cp', str(sdk), '-d', str(case / 'flow'), '-implicit:none',
                         '-J-Duser.language=en', '-Xprefer:source', '--should-stop=ifError=FLOW'],
                        jobs[0] + [str(ordinary)], case / 'sem', jobs=3,
                    )
                    self.assertFalse(lost)
                    self.assertEqual([m[0] for m in semantic_stats.ERROR.findall(errors)], declared)

                def superclass(folder):
                    cls_rel = 'asc_unnamed/Child.class' if local else 'Child.class'
                    data = (Path(folder) / cls_rel).read_bytes()
                    return invoke_check.parse_class_header(data)[1]

                self.assertEqual(superclass(compiled), 'android/fixture/Host$Callback')
                self.assertIn('Host$Callback' if local else 'Host.Callback', text[0])

                def verify_single(classpath):
                    observed = []

                    def capture(_apk, _entry, _name, out, *_args, **_kw):
                        observed.append(superclass(out))
                        return {}

                    with patch.object(mcp_server, '_find_android_classpath', return_value=str(classpath)), \
                            patch.object(mcp_server, '_run_class_gates', side_effect=capture):
                        info = mcp_server._verify_java_compile(
                            text[0], apk_path=apk, dex_entry=entry, class_desc='LChild;',
                        )
                    self.assertEqual(info['status'], 'compiled_ok', info.get('diagnostics'))
                    self.assertEqual(observed, ['android/fixture/Host$Callback'])

                verify_single(sdk)
                if local:
                    # In an older SDK only Older declares Callback. Host.Callback
                    # would compile and silently resolve to a different class.
                    old = case / 'old'
                    host.write_text(
                        'package android.fixture;\n'
                        'interface Older { class Callback {} }\n'
                        'public class Host implements Older {}\n', encoding='utf-8',
                    )
                    subprocess.run([JAVAC, '-d', str(old), str(host)], check=True, capture_output=True)
                    jar = case / 'old.jar'
                    with zipfile.ZipFile(jar, 'w') as zf:
                        for path in old.rglob('*.class'):
                            zf.write(path, path.relative_to(old))
                        # A matching filename alone does not prove membership.
                        binary = Path('android/fixture/Host$Callback.class')
                        zf.write(compiled / binary, binary)
                    verify_single(jar)
                    rewrite = mcp_server._rewrite_nested_platform_names
                    token = 'android.fixture.Host$Callback$Deep'
                    source = f'{token} value; String s = "{token}"; // {token}'
                    expected = source.replace(token, 'android.fixture.Host.Callback.Deep', 1)
                    self.assertEqual(rewrite(source, os.pathsep.join(map(str, [sdk, jar]))), expected)
                    self.assertEqual(rewrite(source, os.pathsep.join(map(str, [jar, sdk]))), source)
                    self.assertEqual(rewrite(source, ''), source)

    def test_only_the_owning_batch_writes_platform_classes(self):
        from droidasc.gates.invoke_check import generation_output

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / 'out'
            src = root / 'src'
            package = Path('android/fixture')
            parent = str(src / package / 'Host$Callback.java')
            # A second top-level name can start with the same binary prefix.
            child = str(src / package / 'Host$Callback$User.java')
            (out / package).mkdir(parents=True)
            original = out / package / 'Host$Callback.class'
            original.write_bytes(b'from owner')
            with generation_output([child], [parent, child], src, out) as batch:
                (batch / package).mkdir(parents=True)
                for suffix in ('', '$Inside', '$User', '$User$Inside'):
                    (batch / package / ('Host$Callback%s.class' % suffix)).write_bytes(b'batch')
            self.assertEqual(original.read_bytes(), b'from owner')
            self.assertFalse((out / package / 'Host$Callback$Inside.class').exists())
            for suffix in ('', '$Inside'):
                produced = out / package / ('Host$Callback$User%s.class' % suffix)
                self.assertEqual(produced.read_bytes(), b'batch')
    def test_split_params_and_sugar_predicates(self):
        self.assertEqual(
            split_params('(ILjava/lang/String;[J)Ljava/lang/Object;'),
            (('I', 'Ljava/lang/String;', '[J'), 'Ljava/lang/Object;'),
        )
        self.assertTrue(is_boxing('java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'))
        self.assertTrue(is_boxing('java/lang/Integer', 'intValue', '()I'))
        self.assertFalse(is_boxing('java/lang/Integer', 'parseInt', '(Ljava/lang/String;)I'))
        self.assertTrue(is_string_builder('java/lang/StringBuilder', 'append'))
        self.assertFalse(is_string_builder('java/lang/StringBuilder', 'setLength'))

    def test_parse_class_file_extracts_invokes_and_lambdas(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'Sample.java'
            src.write_text(
                'import java.util.function.IntUnaryOperator;\n'
                'public class Sample {\n'
                '    static int twice(int x) { return x * 2; }\n'
                '    public int run(int v) {\n'
                '        IntUnaryOperator fn = y -> twice(y + 1);\n'
                '        return fn.applyAsInt(Integer.valueOf(v));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            res = subprocess.run([JAVAC, '-d', tmp, str(src)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            parsed = parse_class_file((Path(tmp) / 'Sample.class').read_bytes())
            self.assertEqual(parsed['this'], 'Sample')
            _, run_invs = parsed['methods'][('run', '(I)I')]
            kinds = [item[0] for item in run_invs]
            self.assertIn('indy', kinds)
            self.assertIn(('static', 'java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'), run_invs)
            indy = [item for item in run_invs if item[0] == 'indy'][0]
            self.assertEqual(indy[1], 'java/lang/invoke/LambdaMetafactory')
            self.assertEqual(indy[5][1], 'Sample')
            self.assertTrue(indy[5][2].startswith('lambda$'))

    def test_interface_holder_only_elides_the_generated_done_trigger(self):
        import struct
        from test_corpus import _build_custom_dex

        run = b'Lp/Run;'
        touch = (run, b'touch', b'V', ())

        def init(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][touch], 0) + b'\x0e\x00'

        classes = [{
            'desc': run, 'super': b'Ljava/lang/Object;', 'access': 1,
            'directs': [(b'touch', b'V', (), 0x109, None), (b'other', b'V', (), 0x109, None)],
        }]
        java = ['package p; class Run { static native void touch(); static native void other(); }']
        for name in ('Exact', 'Marker', 'Regular', 'SideEffect', 'WrongValue', 'RealField', 'ChangedBody', 'ExtraCall'):
            spec = {
                'desc': f'Lp/{name};'.encode(), 'access': 0x601, 'super': b'Ljava/lang/Object;',
                'directs': [(b'<clinit>', b'V', (), 0x10008, (0, 0, 0, init))],
            }
            marker = ''
            if name in ('Marker', 'Regular'):
                spec['sfields'] = [(b'init', b'I', 0x1019 if name == 'Marker' else 0x19)]
                marker = f'int init = {name}.init;'
            if name == 'RealField':
                spec['sfields'] = [(b'ASC_INITIALISED', b'Z', 0x19)]
            classes.append(spec)
            java.append(f"""
                interface {name} {{
                    {marker}
                    boolean ASC_INITIALISED = AscStatic.done(){' & AscStatic.done()' if name == 'ExtraCall' else ''};
                    final class AscStatic {{
                        static {{ Run.{'other' if name == 'ChangedBody' else 'touch'}(); }}
                        static boolean done() {{
                            {'Run.touch();' if name == 'SideEffect' else ''}
                            return {'false' if name == 'WrongValue' else 'true'};
                        }}
                    }}
                }}
            """)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'Test.java'
            src.write_text('\n'.join(java), encoding='utf-8')
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(classes))
            subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
            model = _load_dex_model(str(dex), 'classes.dex')
            try:
                result = compare_invokes(model, root)
            finally:
                _reset_util_hooks()
            diffs = {x[0]: x for x in result['missing_or_extra'] if x[1] == '<clinit>'}
            self.assertEqual(set(diffs), {
                'p/SideEffect', 'p/WrongValue', 'p/RealField', 'p/ChangedBody', 'p/ExtraCall', 'p/Regular',
            }, diffs)
            self.assertIn('other', str(diffs['p/ChangedBody']))
            self.assertNotIn('done', str(diffs['p/ChangedBody']))

    def test_enum_lookup_compares_the_delegate_and_rejects_generated_bypass(self):
        import struct
        from test_corpus import _build_custom_dex

        text = b'Ljava/lang/String;'
        helper = (b'Lp/Names;', b'find', b'Ljava/lang/Enum;', (b'Ljava/lang/Class;', text))

        def build(owner):
            target = (owner, b'valueOf', owner, (text,))

            array = b'[' + owner
            steps = (b'Lp/Names;', b'tick', b'V', ())

            def list_body(c):
                return struct.pack('<BBHH', 0x71, 0, c['m'][steps], 0) + b'\x12\x00\x11\x00'

            def list_call(c):
                values = (owner, b'values', array, ())
                return struct.pack('<BBHH', 0x71, 0, c['m'][values], 0) + b'\x0c\x00\x11\x00'

            def body(c):
                return (
                    struct.pack('<BBH', 0x1c, 0, c['t'][owner])
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][helper], 0x10)
                    + b'\x0c\x01' + struct.pack('<BBH', 0x1f, 1, c['t'][owner])
                    + b'\x11\x01'
                )

            def call(c):
                return struct.pack('<BBHH', 0x71, 0x10, c['m'][target], 0) + b'\x0c\x00\x11\x00'

            return {
                'desc': owner, 'access': 0x4011, 'super': b'Ljava/lang/Enum;',
                'directs': [(*target[1:], 9, (2, 1, 2, body)),
                            (b'get', owner, (text,), 9, (1, 1, 1, call)),
                            (b'values', array, (), 9, (1, 0, 0, list_body)),
                            (b'getAll', array, (), 9, (1, 0, 0, list_call))],
            }

        specs = [{
            'desc': helper[0], 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'find', *helper[2:], 0x109, None),
                        (b'wrong', *helper[2:], 0x109, None),
                        (b'tick', b'V', (), 0x109, None),
                        (b'skip', b'V', (), 0x109, None)],
        }]
        java = ['package p; class Names { static native Enum<?> find(Class<?> c, String s);'
                ' static native Enum<?> wrong(Class<?> c, String s);'
                ' static native void tick(); static native void skip(); }']
        for name in ('Good', 'Bypass', 'Wrong', 'Lost'):
            specs.append(build(('Lp/' + name + ';').encode()))
            call = 'valueOf' if name in ('Bypass', 'Lost') else 'asc_valueOf'
            lookup = 'wrong' if name == 'Wrong' else 'find'
            body = '' if name == 'Lost' else (
                f'static {name} asc_valueOf(String s) {{ '
                f'return ({name}) Names.{lookup}({name}.class, s); }}'
            )
            all_call = 'values' if name in ('Bypass', 'Lost') else 'asc_values'
            hook = 'skip' if name == 'Wrong' else 'tick'
            if name != 'Lost':
                body += f'static {name}[] asc_values() {{ Names.{hook}(); return null; }}'
            java.append(f'enum {name} {{ X; {body} static {name} get(String s) {{ return {call}(s); }}'
                        f'static {name}[] getAll() {{ return {all_call}(); }} }}')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'Test.java'
            src.write_text('\n'.join(java), encoding='utf-8')
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(specs))
            subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
            model = _load_dex_model(str(dex), 'all')
            try:
                result = compare_invokes(model, root)
            finally:
                _reset_util_hooks()
            shifts = {(r[0], r[1]) for r in result['missing_or_extra']}
            self.assertEqual(shifts, {
                ('p/Bypass', 'get'), ('p/Wrong', 'asc_valueOf'),
                ('p/Lost', 'get'), ('p/Lost', 'valueOf'),
                ('p/Bypass', 'getAll'), ('p/Wrong', 'asc_values'),
                ('p/Lost', 'getAll'), ('p/Lost', 'values'),
            }, result['missing_or_extra'])

    def test_inactive_stubs_keep_explicit_and_inferred_throws(self):
        from droidasc.asc_client.throws import Thrown
        from droidasc.gates.invoke_check import build_stubs

        owner = 'Lcorpus/Control;'
        desc = '(I)Ljava/lang/String;'
        # This sibling wasn't part of inference. fetch declares IOException
        # in DEX. The separate fetchQuiet call must not inherit it.
        for table in (None, Thrown({owner: {'fetch' + desc: ('Ljava/lang/InterruptedException;',)}})):
            with self.subTest(inferred=table is not None), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                model = _load_dex_model(str(CORPUS_DEX), 'all', active_entries=set())
                try:
                    model['thrown_table'] = table
                    stubs = root / 'stubs.jar'
                    build_stubs(model, stubs)
                finally:
                    _reset_util_hooks()
                extra = 'catch (InterruptedException e) { return null; }' if table else ''
                probe = root / 'Probe.java'
                probe.write_text("""
package corpus;
class Probe {
    String read(Control c) {
        try { return c.fetch(3); }
        catch (java.io.IOException e) { return c.fetchQuiet(2); }
        %s
    }
}
""" % extra, encoding='utf-8')
                compile_cmd = [JAVAC, '--release', '17', '-cp', str(stubs), '-d', tmp, str(probe)]
                result = subprocess.run(compile_cmd, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                probe.write_text('package corpus; class Probe { void f(Control c) { c.fetch(1); } }',
                                 encoding='utf-8')
                bad = subprocess.run(compile_cmd, capture_output=True, text=True)
                self.assertNotEqual(bad.returncode, 0)

    def test_enum_stub_distinguishes_runtime_constant_from_alias_field(self):
        from droidasc.gates.invoke_check import build_stubs
        from test_corpus import _direct_slots_dex

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'classes.dex'
            probe = root / 'Cache.java'
            for mode, entries, invalid in (('sample', set(), False), ('full', None, False),
                                           ('rejected', set(), True)):
                with self.subTest(mode=mode):
                    path.write_bytes(_direct_slots_dex(mismatch=invalid))
                    stubs = root / (mode + '.jar')
                    model = _load_dex_model(str(path), 'all', active_entries=entries)
                    try:
                        build_stubs(model, stubs)
                    finally:
                        _reset_util_hooks()
                    check = [JAVAC, '--release', '17', '-cp', str(stubs), '-d', tmp, str(probe)]
                    for constant in ('HASH_MAP', 'stored'):
                        # Both fields are usable as values, but only a real
                        # constant is legal as an annotation default.
                        probe.write_text(
                            'package pkg; @interface Cache { Policy value() default Policy.'
                            + constant + '; } class Use { Policy read() { return Policy.stored; } }',
                            encoding='utf-8',
                        )
                        result = subprocess.run(check, capture_output=True, text=True)
                        self.assertEqual(result.returncode == 0, (constant == 'stored') == invalid,
                                         (mode, constant, result.stderr))

    def test_inactive_enum_stubs_expose_the_same_aliases_as_the_source(self):
        from droidasc.gates.invoke_check import build_stubs
        from test_corpus import _build_custom_dex

        owner = b'Lp/Mode;'
        array = b'[' + owner
        lookup = (b'Ljava/lang/String;',)
        specs = [{
            'desc': owner, 'access': 0x4011, 'super': b'Ljava/lang/Enum;',
            'directs': [
                (b'values', array, (), 9, (1, 0, 0, lambda c: b'\x12\x00\x11\x00')),
                (b'valueOf', owner, lookup, 9, (1, 1, 0, lambda c: b'\x12\x00\x11\x00')),
                (b'asc_values', b'I', (), 9, (1, 0, 0, lambda c: b'\x12\x10\x0f\x00')),
            ],
        }, {
            'desc': b'Lp/Plain;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'values', array, (), 9, (1, 0, 0, lambda c: b'\x12\x00\x11\x00'))],
        }]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(specs))
            for mode, active in (('sample', set()), ('full', None)):
                stubs = root / mode
                model = _load_dex_model(str(dex), 'all', active_entries=active)
                try:
                    build_stubs(model, stubs)
                finally:
                    _reset_util_hooks()
                methods = parse_class_file((stubs / 'p/Mode.class').read_bytes())['methods']
                self.assertIn(('asc_values_2', '()[Lp/Mode;'), methods, mode)
                self.assertIn(('asc_valueOf', '(Ljava/lang/String;)Lp/Mode;'), methods, mode)
                self.assertIn(('values', '()[Lp/Mode;'), methods)
                self.assertIn(('valueOf', '(Ljava/lang/String;)Lp/Mode;'), methods)
                self.assertIn(('asc_values', '()I'), methods)
                plain = parse_class_file((stubs / 'p/Plain.class').read_bytes())['methods']
                self.assertIn(('values', '()[Lp/Mode;'), plain)
                self.assertNotIn(('asc_values', '()[Lp/Mode;'), plain)
            source = root / 'User.java'
            source.write_text(
                'package p; class User { Mode[] read() { return Mode.asc_values_2(); }'
                ' Mode get(String s) { return Mode.asc_valueOf(s); } }',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(root), '-cp', str(root / 'sample'), str(source)], check=True)

    def test_inactive_non_enum_stubs_expose_return_type_twins(self):
        from droidasc.gates.invoke_check import build_stubs
        from test_corpus import _build_custom_dex

        ret_null = (1, 1, 0, lambda _: b'\x12\x00\x11\x00')
        specs = [
            {'desc': b'Lp/StateA;', 'access': 0x601, 'super': b'Ljava/lang/Object;'},
            {'desc': b'Lp/StateB;', 'access': 0x601, 'super': b'Ljava/lang/Object;'},
            {'desc': b'Lp/StateC;', 'access': 0x601, 'super': b'Ljava/lang/Object;'},
            {
                'desc': b'Lp/IHost;', 'access': 0x601, 'super': b'Ljava/lang/Object;',
                'virtuals': [(b'getState', b'Lp/StateB;', (), 0x401, None)],
            },
            {
                'desc': b'Lp/BaseVM;', 'access': 0x401, 'super': b'Ljava/lang/Object;',
                'interfaces': [b'Lp/IHost;'],
                'virtuals': [
                    # Two unrelated return types where StateB satisfies IHost (matching AssemViewModel).
                    (b'getState', b'Lp/StateA;', (), 0x0011, ret_null),
                    (b'getState', b'Lp/StateB;', (), 0x1041, ret_null),
                ],
            },
            {
                'desc': b'Lp/SubVM;', 'access': 0x401, 'super': b'Lp/BaseVM;',
                'virtuals': [
                    # Single method whose return clashes with ancestor twins (matching AssemListViewModel).
                    (b'getState', b'Lp/StateC;', (), 0x0011, ret_null),
                ],
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(specs))
            by_mode = {}
            sub_by_mode = {}
            for mode, active in (('sample', set()), ('full', None)):
                stubs = root / mode
                model = _load_dex_model(str(dex), 'all', active_entries=active)
                try:
                    build_stubs(model, stubs)
                finally:
                    _reset_util_hooks()
                by_mode[mode] = parse_class_file((stubs / 'p/BaseVM.class').read_bytes())['methods']
                sub_by_mode[mode] = parse_class_file((stubs / 'p/SubVM.class').read_bytes())['methods']
            self.assertEqual(set(by_mode['sample'].keys()), set(by_mode['full'].keys()))
            self.assertEqual(set(sub_by_mode['sample'].keys()), set(sub_by_mode['full'].keys()))
            self.assertIn(('getState_2', '()Lp/StateA;'), by_mode['sample'])
            self.assertIn(('getState', '()Lp/StateB;'), by_mode['sample'])
            self.assertIn(('getState_3', '()Lp/StateC;'), sub_by_mode['sample'])
            source = root / 'User.java'
            source.write_text(
                'package p; class User {'
                ' StateA read(BaseVM vm) { return vm.getState_2(); }'
                ' StateC readSub(SubVM vm) { return vm.getState_3(); }'
                ' }',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(root), '-cp', str(root / 'sample'), str(source)], check=True)

    def test_stub_varargs_requires_a_trailing_array(self):
        import zipfile
        from droidasc.gates.invoke_check import build_stubs
        from test_corpus import _build_custom_dex

        # An optimizer can remove a parameter without dropping ACC_VARARGS.
        methods = [
            (b'none', (), 0x89, 0x09),
            (b'scalar', (b'I',), 0x89, 0x09),
            (b'first', (b'[I', b'I'), 0x89, 0x09),
            (b'fixed', (b'[I',), 0x09, 0x09),
            (b'many', (b'I', b'[I'), 0x89, 0x89),
            (b'rows', (b'[[Ljava/lang/String;',), 0x89, 0x89),
        ]
        specs = [{
            'desc': b'Lp/Args;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (name, b'V', args, flags, (len(args), len(args), 0, lambda _: b'\x0e\x00'))
                for name, args, flags, _ in methods
            ],
        }]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(specs))
            for active, out in ((set(), root / 'stubs.jar'), (None, root / 'stubs')):
                model = _load_dex_model(str(dex), 'all', active_entries=active)
                try:
                    build_stubs(model, out)
                finally:
                    _reset_util_hooks()
                if out.is_dir():
                    data = (out / 'p/Args.class').read_bytes()
                else:
                    with zipfile.ZipFile(out) as jar:
                        data = jar.read('p/Args.class')
                emitted = parse_class_file(data)['methods']
                for name, args, _, expected in methods:
                    descriptor = '(' + b''.join(args).decode() + ')V'
                    self.assertEqual(emitted[name.decode(), descriptor][0], expected, name)

            caller = root / 'Caller.java'
            caller.write_text(
                'import p.Args; class Caller { void run(int[] a) { Args.none(); Args.scalar(1); '
                'Args.first(a, 2); Args.fixed(a); Args.many(1, 2, 3); Args.rows(new String[0]); } }',
                encoding='utf-8',
            )
            subprocess.run(
                [JAVAC, '-cp', str(root / 'stubs.jar'), '-d', str(root), str(caller)], check=True,
            )

    def test_interface_stubs_keep_default_private_and_abstract_methods_distinct(self):
        import zipfile
        from droidasc.gates.invoke_check import build_stubs
        from test_corpus import _build_custom_dex

        one = (1, 1, 0, lambda _: b'\x12\x10\x0f\x00')
        specs = [{
            'desc': b'Lp/Contract;', 'access': 0x601, 'super': b'Ljava/lang/Object;',
            'directs': [(b'hidden', b'I', (), 2, one)],
            'virtuals': [(b'value', b'I', (), 1, one), (b'required', b'I', (), 0x401, None)],
        }]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(specs))
            for active, out in ((set(), root / 'stubs.jar'), (None, root / 'stubs')):
                model = _load_dex_model(str(dex), 'all', active_entries=active)
                try:
                    build_stubs(model, out)
                finally:
                    _reset_util_hooks()
                if out.is_dir():
                    data = (out / 'p/Contract.class').read_bytes()
                else:
                    with zipfile.ZipFile(out) as jar:
                        data = jar.read('p/Contract.class')
                methods = parse_class_file(data)['methods']
                self.assertEqual(methods['value', '()I'][0], 1)
                self.assertEqual(methods['required', '()I'][0], 0x401)
                self.assertEqual(methods['hidden', '()I'][0], 2)
            source = root / 'Child.java'
            source.write_text("""
import p.Contract;
class Child implements Contract {
    public int required() { return Contract.super.value(); }
    public static void main(String[] args) throws Exception {
        if (!Contract.class.getMethod("value").isDefault()) throw new AssertionError();
        if (Contract.class.getMethod("required").isDefault()) throw new AssertionError();
        if (!java.lang.reflect.Modifier.isPrivate(Contract.class.getDeclaredMethod("hidden").getModifiers()))
            throw new AssertionError();
    }
}
""", encoding='utf-8')
            cp = str(root / 'stubs.jar')
            subprocess.run([JAVAC, '-cp', cp, '-d', tmp, str(source)], check=True)
            if shutil.which('java'):
                import os
                subprocess.run(['java', '-cp', tmp + os.pathsep + cp, 'Child'], check=True, timeout=15)
            source.write_text(
                'import p.Contract; class Child implements Contract { public int required() {'
                ' return Contract.super.required(); } }', encoding='utf-8',
            )
            bad = subprocess.run([JAVAC, '-cp', cp, '-d', tmp, str(source)], capture_output=True)
            self.assertNotEqual(bad.returncode, 0)

    def test_inactive_stubs_prefer_covariant_nonbridge_when_hierarchy_unavailable(self):
        import zipfile
        from droidasc.gates.invoke_check import build_stubs
        from test_corpus import _build_custom_dex

        ret_null = (1, 1, 0, lambda _: b'\x12\x00\x11\x00')
        specs = [{
            'desc': b'Lp/Tok;', 'access': 1, 'super': b'Ljava/lang/Object;',
        }, {
            'desc': b'Lp/Iface;', 'access': 0x601, 'super': b'Ljava/lang/Object;',
            'virtuals': [
                (b'peek', b'Ljava/lang/Object;', (), 0x401, None),
            ],
        }, {
            'desc': b'Lp/Base;', 'access': 1, 'super': b'Ljava/lang/Object;',
            'interfaces': [b'Lp/Iface;'],
            'virtuals': [
                # Listed bridge-first to exercise order-independent primary selection when cons is None.
                (b'peek', b'Ljava/lang/Object;', (), 0x1041, ret_null),
                (b'peek', b'Lp/Tok;', (), 0x0001, ret_null),
            ],
        }]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(specs))
            for active, out in ((set(), root / 'sample.jar'), (None, root / 'full.jar')):
                model = _load_dex_model(str(dex), 'all', active_entries=active)
                try:
                    build_stubs(model, out)
                finally:
                    _reset_util_hooks()
                with zipfile.ZipFile(out) as jar:
                    methods = parse_class_file(jar.read('p/Base.class'))['methods']
                self.assertEqual(methods['peek', '()Lp/Tok;'][0], 0x0001, active)
                self.assertEqual(methods['peek', '()Ljava/lang/Object;'][0], 0x1041, active)

                sub = root / 'Sub.java'
                sub.write_text(
                    'package p; public class Sub extends Base {'
                    ' public Tok use() { return peek(); }'
                    ' }',
                    encoding='utf-8',
                )
                res = subprocess.run(
                    [JAVAC, '-cp', str(out), '-d', tmp, str(sub)],
                    capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, (active, res.stderr))

    def test_shared_default_requires_exact_private_forwarding_in_all_readers(self):
        from droidasc.gates.cfg_check import parse_class_cfg
        from droidasc.gates.const_check import parse_class_consts
        from droidasc.gates.expr_check import parse_class_expr_and_scopes
        from droidasc.gates.field_type_check import parse_class_fields_and_types

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'Contract.java'
            src.write_text("""
                class Probe { static int number; }
                interface Parent { default int f(int i) { return i; } }
                interface Contract extends Parent {
                    int hook(int x);
                    private int asc_default$0(int a, int b) {
                        try { return hook(a) + Probe.number - b; }
                        catch (IllegalArgumentException ex) { return 5; }
                    }
                    default int value(int a, int b) { return this.asc_default$0(a, b); }
                    static int direct(Contract c, int a, int b) { return c.asc_default$0(a, b); }
                    static int virtual(Contract c, int a, int b) { return c.value(a, b); }
                    private void asc_default$1(long l, double d, Object... o) { hook(o.length); }
                    default void wide(long l, double d, Object... o) { asc_default$1(l, d, o); }
                    private int asc_super$0(int i) { return Parent.super.f(i); }
                    static int parent(Contract c, int i) { return c.asc_super$0(i); }
                    private int asc_default$2(int a, int b) { return a; }
                    default int swap(int a, int b) { return asc_default$2(b, a); }
                    private int asc_default$3(int a, int b) { return b; }
                    default int side(int a, int b) { hook(a); return asc_default$3(a, b); }
                    private int asc_default$4(int a, int b) { return a; }
                    default int caught(int a, int b) {
                        try { return asc_default$4(a, b); } catch (Exception e) { return 0; }
                    }
                    default int asc_default$5(int a, int b) { return a; }
                    default int dynamic(int a, int b) { return asc_default$5(a, b); }
                    private int asc_default$6(int a, int b) { return a; }
                    default int alias(int a, int b) { return asc_default$6(a, b); }
                    default int second(int a, int b) { return asc_default$6(a, b); }
                    private int asc_default$x(int a, int b) { return b; }
                    default int ordinary(int a, int b) { return asc_default$x(a, b); }
                }
            """, encoding='utf-8')
            subprocess.run([JAVAC, '-d', tmp, str(src)], check=True)
            data = (Path(tmp) / 'Contract.class').read_bytes()
        parsed = parse_class_file(data)
        cfg = parse_class_cfg(data)['methods']
        expr = parse_class_expr_and_scopes(data)['methods']
        fields = parse_class_fields_and_types(data)['methods']
        consts = parse_class_consts(data)['methods']
        value = ('value', '(II)I')
        direct = ('direct', '(LContract;II)I')
        target = ('special', 'Contract', *value)
        hook = ('interface', 'Contract', 'hook', '(I)I')
        for key, call in ((value, hook), (direct, target)):
            self.assertEqual(parsed['methods'][key][1], [call])
            self.assertEqual(expr[key]['calls'], [call])
            self.assertIn(('call', *call), cfg[key]['blocks_events'][0])
            for table in (fields, consts):
                self.assertEqual(table[key][-1], [('call', *call[1:])])
        self.assertIn(('sget', 'Probe', 'number', 'I'), fields[value][1])
        self.assertIn(('I', 5, 'const'), consts[value][1])
        self.assertEqual(parsed['prov_methods'][direct][0][5], {('PARAM', 0)})
        methods = parsed['methods']
        self.assertEqual(methods['virtual', direct[1]][1], [('interface', 'Contract', *value)])
        self.assertEqual(methods['wide', '(JD[Ljava/lang/Object;)V'][1], [hook])
        self.assertEqual(methods['parent', '(LContract;I)I'][1], [('special', 'Parent', 'f', '(I)I')])
        for name, suffix in [('swap', '2'), ('side', '3'), ('caught', '4'), ('dynamic', '5'),
                             ('alias', '6'), ('second', '6'), ('ordinary', 'x')]:
            key = (name, value[1])
            for calls in (methods[key][1], expr[key]['calls']):
                self.assertEqual(calls[-1][2], 'asc_default$' + suffix, name)

    def test_private_interface_forwarder_checks_slots_owner_and_return(self):
        from droidasc.gates.invoke_check import _shared_defaults

        # long consumes two slots. invokeinterface's count includes this.
        sig = '(JII)I'
        helper = (2, 'asc_default$1', sig, b'\x1d\xac', ())
        target = ('I', helper[1], sig)
        loads = b'\x2a\x1f\x1d\x15\x04'
        call = b'\xb9\x00\x01\x05\x00\xac'

        def check(code, ref=target, handlers=()):
            raw = [helper, (1, 'value', sig, code, handlers)]
            return _shared_defaults(raw, 'I', lambda _: ref)

        expected = {target: ('I', 'value', sig)}
        self.assertEqual(check(loads + call), expected)
        self.assertEqual(check(loads + b'\xb7\x00\x01\xac'), expected)
        self.assertFalse(check(loads + call, ('Other', *target[1:])))
        self.assertFalse(check(loads + call, (*target[:2], '(III)I')))
        self.assertFalse(check(loads + call, handlers=((0, 2, 3, 0),)))
        for bad in (b'\xb9\x00\x01\x04\x00\xac', b'\xb9\x00\x01\x05\x01\xac',
                    b'\xb6\x00\x01\xac', b'\xb7\x00\x01\xb0', call + b'\x00'):
            self.assertFalse(check(loads + bad))

    def test_shared_default_still_detects_virtual_dispatch_body_and_argument_changes(self):
        import struct
        from test_corpus import _build_custom_dex

        specs = []
        sources = ['package p;']
        for label in ('Good', 'Virtual', 'Changed', 'Reverse'):
            owner = ('Lp/' + label + ';').encode()

            def body(c, itf=owner):
                idx = c['m'][(itf, b'hook', b'I', (b'I',))]
                return struct.pack('<BBHH', 0x72, 0x20, idx, 0x10) + b'\x0a\x01\x0f\x01'

            def direct(c, itf=owner):
                idx = c['m'][(itf, b'value', b'I', (b'I', b'I'))]
                return struct.pack('<BBHH', 0x6f, 0x30, idx, 0x210) + b'\x0a\x00\x0f\x00'

            specs.append({
                'desc': owner, 'access': 0x601, 'super': b'Ljava/lang/Object;',
                'directs': [(b'direct', b'I', (owner, b'I', b'I'), 9, (3, 3, 3, direct))],
                'virtuals': [(b'hook', b'I', (b'I',), 0x401, None),
                             (b'other', b'I', (b'I',), 0x401, None),
                             (b'value', b'I', (b'I', b'I'), 1, (3, 3, 2, body))],
            })
            impl = 'other' if label == 'Changed' else 'hook'
            call = 'value' if label == 'Virtual' else 'asc_default$0'
            args = 'b, a' if label == 'Reverse' else 'a, b'
            sources.append(f"""
                interface {label} {{
                    int hook(int a);
                    int other(int a);
                    default int value(int a, int b) {{ return asc_default$0(a, b); }}
                    private int asc_default$0(int a, int b) {{ return {impl}(a); }}
                    static int direct({label} c, int a, int b) {{ return c.{call}({args}); }}
                }}
            """)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'Test.java'
            src.write_text('\n'.join(sources), encoding='utf-8')
            dex = root / 'classes.dex'
            dex.write_bytes(_build_custom_dex(specs))
            subprocess.run([JAVAC, '-d', tmp, str(src)], check=True)
            model = _load_dex_model(str(dex), 'all')
            try:
                result = compare_invokes(model, root)
            finally:
                _reset_util_hooks()
        mismatch = {(row[0], row[1]) for row in result['missing_or_extra']}
        self.assertEqual(mismatch, {('p/Changed', 'value')}, result['missing_or_extra'])
        dispatch = {(row[0], row[1]) for row in result['overload_shifts']}
        self.assertEqual(dispatch, {('p/Virtual', 'direct')}, result['overload_shifts'])
        provenance = {(row[0], row[1]) for row in result['provenance_shifts']}
        self.assertEqual(provenance, {('p/Reverse', 'direct')}, result['provenance_shifts'])

    def test_private_super_bridge_requires_exact_forwarding(self):
        from droidasc.gates.cfg_check import parse_class_cfg
        from droidasc.gates.expr_check import parse_class_expr_and_scopes

        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'Child.java'
            src.write_text("""
                class Parent {
                    int f(int x, int y) { return x - y; }
                    void g(long x, double y, Object[] z) {}
                }
                class Child extends Parent {
                    private int asc_super$0(int x, int y) { return super.f(x, y); }
                    private int asc_super$1(int x, int y) { return super.f(y, x); }
                    private int asc_super$2(int x, int y) { return this.f(x, y); }
                    private synchronized int asc_super$3(int x, int y) { return super.f(x, y); }
                    private int asc_super$4(int x, int y) { return super.f(x, y) + 1; }
                    private int asc_super$5(int x, int y) {
                        try { return super.f(x, y); } catch (Exception ex) { return 0; }
                    }
                    int asc_super$6(int x, int y) { return super.f(x, y); }
                    private void asc_super$7(long x, double y, Object[] z) { super.g(x, y, z); }
                    int good(Child other, int a, int b) { return other.asc_super$0(a, b); }
                    int wrongReceiver(Child other, int a, int b) { return this.asc_super$0(a, b); }
                    int bad(int a, int b) {
                        return asc_super$1(a,b) + asc_super$2(a,b) + asc_super$3(a,b)
                             + asc_super$4(a,b) + asc_super$5(a,b) + asc_super$6(a,b);
                    }
                    void wide(Child other, long a, double b, Object[] c) { other.asc_super$7(a,b,c); }
                }
            """, encoding='utf-8')
            subprocess.run([JAVAC, '-d', tmp, str(src)], check=True)
            data = (Path(tmp) / 'Child.class').read_bytes()
        parsed = parse_class_file(data)
        cfg = parse_class_cfg(data)
        expr = parse_class_expr_and_scopes(data)
        good = ('good', '(LChild;II)I')
        target = ('special', 'Parent', 'f', '(II)I')
        self.assertEqual(parsed['methods'][good][1], [target])
        self.assertEqual(expr['methods'][good]['calls'], [target])
        self.assertIn(('call', *target), cfg['methods'][good]['blocks_events'][0])
        self.assertEqual(parsed['prov_methods'][good][0][5], {('PARAM', 0)})
        self.assertEqual(parsed['prov_methods'][('wrongReceiver', good[1])][0][5], {'THIS'})
        wide = ('wide', '(LChild;JD[Ljava/lang/Object;)V')
        self.assertEqual(parsed['methods'][wide][1], [('special', 'Parent', 'g', '(JD[Ljava/lang/Object;)V')])
        bad = ('bad', '(II)I')
        for calls in (parsed['methods'][bad][1], expr['methods'][bad]['calls']):
            self.assertEqual([c[2] for c in calls], [f'asc_super${i}' for i in range(1, 7)])

    def test_corpus_dex_has_zero_overload_shifts(self):
        res = run_invoke_check(str(CORPUS_DEX), jobs=2)
        self.assertGreater(res['compiled_top_files'], 0)
        self.assertGreater(res['stats']['compared_methods'], 50)
        self.assertEqual(res['overload_shifts'], [])
        self.assertEqual(res['order_shifts'], [])
        self.assertEqual(res['provenance_shifts'], [])
        self.assertIn('sugar_rule_methods', res)
        self.assertIn('noise_methods', res)

    def test_tightened_sugar_rules_reject_genuine_semantic_shifts(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            cls_src = t / 'cls_src'
            cls_out = t / 'cls_out'
            cls_src.mkdir()
            cls_out.mkdir()
            dex_path.write_bytes(_build_probe_dex())
            # Mutated Java version with silent shifts that loose sugar rules could hide:
            # - m1(): new Object() instead of new ArrayList<>()
            # - m2(): dropped c.close()
            # - m3(): foo_bar() instead of foo()
            # - m4(): dropped sb.append("x")
            (cls_src / 'Probe.java').write_text(
                'package p;\nimport java.io.*;\n'
                'public class Probe {\n'
                '    public void foo() {}\n'
                '    public void foo_bar() {}\n'
                '    public Object m1() { return new Object(); }\n'
                '    public void m2(Closeable c) throws IOException {}\n'
                '    public void m3() { foo_bar(); }\n'
                '    public void m4(StringBuilder sb) {}\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(cls_out), str(cls_src / 'Probe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                res = compare_invokes(model, cls_out)
            finally:
                _reset_util_hooks()
            flagged = {
                m_name
                for _, m_name, _, _, _ in res['missing_or_extra']
            } | {
                m_name
                for _, m_name, _, _, _ in res['overload_shifts']
            }
            self.assertEqual(flagged, {'m1', 'm2', 'm3', 'm4'})

    def test_mechanical_method_resolution_rejects_static_hiding_and_super_shifts(self):
        import hashlib
        import struct
        import zlib
        from dex_fixture import uleb

        raw_strings = [
            b'Lp1/Super;',
            b'Lp2/Sub;',
            b'Ljava/lang/Object;',
            b'V',
            b'VL',
            b'pkgOnly',
            b'sHidden',
            b'sInherited',
            b'testPkgNonOverride',
            b'testStaticHidden',
            b'testStaticInherited',
            b'testSuperToCastSuper',
            b'testSuperToThis',
            b'testVirtualOverride',
            b'vOverridden',
        ]
        strings = sorted(set(raw_strings))
        sidx = {s: i for i, s in enumerate(strings)}
        type_descs = sorted(
            [b'Lp1/Super;', b'Lp2/Sub;', b'Ljava/lang/Object;', b'V'],
            key=lambda d: sidx[d],
        )
        tidx = {d: i for i, d in enumerate(type_descs)}
        proto_specs = sorted(
            [(b'V', b'V', ()), (b'VL', b'V', (b'Lp1/Super;',))],
            key=lambda p: (tidx[p[1]], tuple(tidx[x] for x in p[2])),
        )
        pidx = {(p[1], p[2]): i for i, p in enumerate(proto_specs)}
        p_void = (b'V', ())
        p_sup = (b'V', (b'Lp1/Super;',))

        method_specs = sorted(
            [
                (b'Lp1/Super;', b'pkgOnly', p_void),
                (b'Lp1/Super;', b'sHidden', p_void),
                (b'Lp1/Super;', b'sInherited', p_void),
                (b'Lp1/Super;', b'vOverridden', p_void),
                (b'Lp2/Sub;', b'pkgOnly', p_void),
                (b'Lp2/Sub;', b'sHidden', p_void),
                (b'Lp2/Sub;', b'testPkgNonOverride', p_sup),
                (b'Lp2/Sub;', b'testStaticHidden', p_void),
                (b'Lp2/Sub;', b'testStaticInherited', p_void),
                (b'Lp2/Sub;', b'testSuperToCastSuper', p_void),
                (b'Lp2/Sub;', b'testSuperToThis', p_void),
                (b'Lp2/Sub;', b'testVirtualOverride', p_sup),
                (b'Lp2/Sub;', b'vOverridden', p_void),
            ],
            key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[m[2]]),
        )
        midx = {(m[0], m[1], m[2]): i for i, m in enumerate(method_specs)}

        buf = bytearray(112)
        sections = [(0, 1, 0)]

        def section(kind, size, data, align=4):
            buf.extend(b'\0' * (-len(buf) % align))
            off = len(buf)
            sections.append((kind, size, off))
            buf.extend(data)
            return off

        string_ids = section(1, len(strings), bytes(4 * len(strings)))
        type_ids = section(2, len(type_descs), b''.join(struct.pack('<I', sidx[d]) for d in type_descs))
        proto_ids = section(3, len(proto_specs), bytes(12 * len(proto_specs)))
        method_ids = section(
            5,
            len(method_specs),
            b''.join(struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in method_specs),
        )
        class_defs = section(6, 2, bytes(64))
        data_off = len(buf)

        buf.extend(b'\0' * (-len(buf) % 4))
        tl_off = len(buf)
        sections.append((0x1001, 1, tl_off))
        buf.extend(struct.pack('<IH', 1, tidx[b'Lp1/Super;']))
        for i, (sh, rt, ps) in enumerate(proto_specs):
            struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[rt], tl_off if ps else 0)

        sdata = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
        soff = section(0x2002, len(strings), sdata, align=1)
        for i, s in enumerate(strings):
            struct.pack_into('<I', buf, string_ids + 4 * i, soff)
            soff += len(uleb(len(s))) + len(s) + 1

        def call0(op, m_key):
            return struct.pack('<BBHH', op, 0, midx[m_key], 0) + b'\x0e\x00'

        def call1(op, reg, m_key):
            return struct.pack('<BBHH', op, 0x10, midx[m_key], reg) + b'\x0e\x00'

        code_specs = {
            (b'Lp1/Super;', b'sHidden'): (0, 0, 0, b'\x0e\x00', 0x0009, True),
            (b'Lp1/Super;', b'sInherited'): (0, 0, 0, b'\x0e\x00', 0x0009, True),
            (b'Lp1/Super;', b'pkgOnly'): (1, 1, 0, b'\x0e\x00', 0x0000, False),
            (b'Lp1/Super;', b'vOverridden'): (1, 1, 0, b'\x0e\x00', 0x0001, False),
            (b'Lp2/Sub;', b'sHidden'): (0, 0, 0, b'\x0e\x00', 0x0009, True),
            (b'Lp2/Sub;', b'pkgOnly'): (1, 1, 0, b'\x0e\x00', 0x0001, False),
            (b'Lp2/Sub;', b'vOverridden'): (1, 1, 0, b'\x0e\x00', 0x0001, False),
            (b'Lp2/Sub;', b'testStaticHidden'): (
                1, 1, 0, call0(0x71, (b'Lp1/Super;', b'sHidden', p_void)), 0x0001, False
            ),
            (b'Lp2/Sub;', b'testStaticInherited'): (
                1, 1, 0, call0(0x71, (b'Lp1/Super;', b'sInherited', p_void)), 0x0001, False
            ),
            (b'Lp2/Sub;', b'testSuperToCastSuper'): (
                1, 1, 1, call1(0x6F, 0, (b'Lp1/Super;', b'vOverridden', p_void)), 0x0001, False
            ),
            (b'Lp2/Sub;', b'testSuperToThis'): (
                1, 1, 1, call1(0x6F, 0, (b'Lp1/Super;', b'vOverridden', p_void)), 0x0001, False
            ),
            (b'Lp2/Sub;', b'testPkgNonOverride'): (
                2, 2, 1, call1(0x6E, 1, (b'Lp1/Super;', b'pkgOnly', p_void)), 0x0001, False
            ),
            (b'Lp2/Sub;', b'testVirtualOverride'): (
                2, 2, 1, call1(0x6E, 1, (b'Lp1/Super;', b'vOverridden', p_void)), 0x0001, False
            ),
        }

        buf.extend(b'\0' * (-len(buf) % 4))
        first_code = len(buf)
        code_offs = {}
        for k, (regs, ins_sz, outs_sz, insns, _, _) in code_specs.items():
            buf.extend(b'\0' * (-len(buf) % 4))
            code_offs[k] = len(buf)
            buf.extend(struct.pack('<HHHHII', regs, ins_sz, outs_sz, 0, 0, len(insns) // 2) + insns)
        sections.append((0x2001, len(code_specs), first_code))

        cdefs_order = [
            (b'Lp1/Super;', b'Ljava/lang/Object;'),
            (b'Lp2/Sub;', b'Lp1/Super;'),
        ]
        first_cd = None
        for idx_cd, (cdesc, sdesc) in enumerate(cdefs_order):
            directs = sorted(
                (midx[(c, n, pr)], n)
                for c, n, pr in method_specs
                if c == cdesc and code_specs[(c, n)][5]
            )
            virts = sorted(
                (midx[(c, n, pr)], n)
                for c, n, pr in method_specs
                if c == cdesc and not code_specs[(c, n)][5]
            )
            cd_bytes = bytearray(uleb(0) + uleb(0) + uleb(len(directs)) + uleb(len(virts)))
            prev_m = 0
            for m_id, n in directs:
                cd_bytes.extend(uleb(m_id - prev_m) + uleb(code_specs[(cdesc, n)][4]) + uleb(code_offs[(cdesc, n)]))
                prev_m = m_id
            prev_m = 0
            for m_id, n in virts:
                cd_bytes.extend(uleb(m_id - prev_m) + uleb(code_specs[(cdesc, n)][4]) + uleb(code_offs[(cdesc, n)]))
                prev_m = m_id
            cd_off = len(buf)
            if first_cd is None:
                first_cd = cd_off
            buf.extend(cd_bytes)
            struct.pack_into(
                '<IIIIIIII',
                buf,
                class_defs + 32 * idx_cd,
                tidx[cdesc],
                0x0001,
                tidx[sdesc],
                0,
                0xFFFFFFFF,
                0,
                cd_off,
                0,
            )
        sections.append((0x2000, 2, first_cd))

        buf.extend(b'\0' * (-len(buf) % 4))
        map_off = len(buf)
        sections.append((0x1000, 1, map_off))
        buf.extend(struct.pack('<I', len(sections)))
        for kind, count, offset in sorted(sections, key=lambda x: x[2]):
            buf.extend(struct.pack('<HHII', kind, 0, count, offset))
        buf[:8] = b'dex\n035\0'
        struct.pack_into('<IIIIII', buf, 32, len(buf), 112, 0x12345678, 0, 0, map_off)
        struct.pack_into(
            '<IIIIIIIIIIIIII',
            buf,
            56,
            len(strings),
            string_ids,
            len(type_descs),
            type_ids,
            len(proto_specs),
            proto_ids,
            0,
            0,
            len(method_specs),
            method_ids,
            2,
            class_defs,
            len(buf) - data_off,
            data_off,
        )
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(bytes(buf))
            (t / 'src' / 'p1').mkdir(parents=True)
            (t / 'src' / 'p2').mkdir(parents=True)
            cls_out = t / 'cls_out'
            cls_out.mkdir()
            (t / 'src' / 'p1' / 'Super.java').write_text(
                'package p1;\n'
                'public class Super {\n'
                '    public static void sHidden() {}\n'
                '    public static void sInherited() {}\n'
                '    public void vOverridden() {}\n'
                '    void pkgOnly() {}\n'
                '}\n',
                encoding='utf-8',
            )
            (t / 'src' / 'p2' / 'Sub.java').write_text(
                'package p2;\n'
                'public class Sub extends p1.Super {\n'
                '    public static void sHidden() {}\n'
                '    @Override public void vOverridden() {}\n'
                '    public void pkgOnly() {}\n'
                '    public void testStaticHidden() { Sub.sHidden(); }\n'
                '    public void testStaticInherited() { Sub.sInherited(); }\n'
                '    public void testSuperToCastSuper() { ((p1.Super) this).vOverridden(); }\n'
                '    public void testSuperToThis() { this.vOverridden(); }\n'
                '    public void testPkgNonOverride(p1.Super x) { ((Sub) x).pkgOnly(); }\n'
                '    public void testVirtualOverride(p1.Super x) { ((Sub) x).vOverridden(); }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                [
                    JAVAC,
                    '-d',
                    str(cls_out),
                    str(t / 'src' / 'p1' / 'Super.java'),
                    str(t / 'src' / 'p2' / 'Sub.java'),
                ],
                check=True,
            )
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                res = compare_invokes(model, cls_out)
            finally:
                _reset_util_hooks()
            shifts = {m_name for _, m_name, _, _, _ in res['overload_shifts']}
            self.assertEqual(
                shifts,
                {'testStaticHidden', 'testSuperToCastSuper', 'testSuperToThis', 'testPkgNonOverride'},
            )
            self.assertEqual(res['missing_or_extra'], [])
            self.assertEqual(res['sugar_rule_methods']['receiver_hierarchy'], 1)
            self.assertEqual(res['sugar_rule_methods']['virtual_override_chain'], 1)

    def test_no_arg_this_delegation_preserved_and_shift_caught(self):
        import hashlib
        import struct
        import zlib
        from dex_fixture import uleb
        from droidasc.asc_client.asc_handler import AscHandler

        # Build a minimal DEX with p/Box:
        #   public final int tag;
        #   public Box() { super(); this.tag = 7; }
        #   public Box(String s) { this(); }
        raw_strings = [
            b'<init>',
            b'I',
            b'Ljava/lang/Object;',
            b'Ljava/lang/String;',
            b'Lp/Box;',
            b'V',
            b'VL',
            b'tag',
        ]
        strings = sorted(raw_strings)
        sidx = {s: i for i, s in enumerate(strings)}
        type_descs = sorted(
            [b'I', b'Ljava/lang/Object;', b'Ljava/lang/String;', b'Lp/Box;', b'V'],
            key=lambda d: sidx[d],
        )
        tidx = {d: i for i, d in enumerate(type_descs)}
        proto_specs = sorted(
            [(b'V', b'V', ()), (b'VL', b'V', (b'Ljava/lang/String;',))],
            key=lambda p: (tidx[p[1]], tuple(tidx[x] for x in p[2])),
        )
        pidx = {(p[1], p[2]): i for i, p in enumerate(proto_specs)}
        field_specs = [(b'Lp/Box;', b'I', b'tag')]
        method_specs = sorted(
            [
                (b'Ljava/lang/Object;', b'<init>', (b'V', ())),
                (b'Lp/Box;', b'<init>', (b'V', ())),
                (b'Lp/Box;', b'<init>', (b'V', (b'Ljava/lang/String;',))),
            ],
            key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[m[2]]),
        )
        midx = {m: i for i, m in enumerate(method_specs)}

        buf = bytearray(112)
        sections = [(0, 1, 0)]

        def section(kind, size, data, align=4):
            buf.extend(b'\0' * (-len(buf) % align))
            off = len(buf)
            sections.append((kind, size, off))
            buf.extend(data)
            return off

        string_ids = section(1, len(strings), bytes(4 * len(strings)))
        type_ids = section(2, len(type_descs), b''.join(struct.pack('<I', sidx[d]) for d in type_descs))
        proto_ids = section(3, len(proto_specs), bytes(12 * len(proto_specs)))
        field_ids = section(4, 1, struct.pack('<HHI', tidx[b'Lp/Box;'], tidx[b'I'], sidx[b'tag']))
        method_ids = section(
            5,
            len(method_specs),
            b''.join(struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in method_specs),
        )
        class_defs = section(6, 1, bytes(32))
        data_off = len(buf)

        buf.extend(b'\0' * (-len(buf) % 4))
        tl_off = len(buf)
        sections.append((0x1001, 1, tl_off))
        buf.extend(struct.pack('<IH', 1, tidx[b'Ljava/lang/String;']))
        for i, (sh, rt, ps) in enumerate(proto_specs):
            struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[rt], tl_off if ps else 0)

        sdata = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
        soff = section(0x2002, len(strings), sdata, align=1)
        for i, s in enumerate(strings):
            struct.pack_into('<I', buf, string_ids + 4 * i, soff)
            soff += len(uleb(len(s))) + len(s) + 1

        # Box(): regs=2, ins=1 (v1=this), outs=1:
        #   invoke-direct {v1}, Object.<init>()V ; const/4 v0, 7 ; iput v0, v1, Box.tag ; return-void
        ins_init0 = (
            struct.pack('<HHH', 0x1070, midx[(b'Ljava/lang/Object;', b'<init>', (b'V', ()))], 0x0001)
            + b'\x12\x70'
            + struct.pack('<BBH', 0x59, 0x10, 0)
            + b'\x0e\x00'
        )
        # Box(String): regs=2, ins=2 (v0=this, v1=s), outs=1:
        #   invoke-direct {v0}, Box.<init>()V ; return-void
        ins_init1 = (
            struct.pack('<HHH', 0x1070, midx[(b'Lp/Box;', b'<init>', (b'V', ()))], 0x0000)
            + b'\x0e\x00'
        )
        buf.extend(b'\0' * (-len(buf) % 4))
        c0_off = len(buf)
        buf.extend(struct.pack('<HHHHII', 2, 1, 1, 0, 0, len(ins_init0) // 2) + ins_init0)
        buf.extend(b'\0' * (-len(buf) % 4))
        c1_off = len(buf)
        buf.extend(struct.pack('<HHHHII', 2, 2, 1, 0, 0, len(ins_init1) // 2) + ins_init1)
        sections.append((0x2001, 2, c0_off))

        d_methods = sorted(
            [
                (midx[(b'Lp/Box;', b'<init>', (b'V', ()))], c0_off),
                (midx[(b'Lp/Box;', b'<init>', (b'V', (b'Ljava/lang/String;',)))], c1_off),
            ]
        )
        cd_bytes = bytearray(uleb(0) + uleb(1) + uleb(2) + uleb(0))
        cd_bytes.extend(uleb(0) + uleb(0x0011))  # public final int tag
        prev_m = 0
        for m_id, co in d_methods:
            cd_bytes.extend(uleb(m_id - prev_m) + uleb(0x10001) + uleb(co))
            prev_m = m_id
        cd_off = section(0x2000, 1, bytes(cd_bytes), align=1)
        struct.pack_into(
            '<IIIIIIII',
            buf,
            class_defs,
            tidx[b'Lp/Box;'],
            0x0001,
            tidx[b'Ljava/lang/Object;'],
            0,
            0xFFFFFFFF,
            0,
            cd_off,
            0,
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
            '<IIIIIIIIIIIIII',
            buf,
            56,
            len(strings),
            string_ids,
            len(type_descs),
            type_ids,
            len(proto_specs),
            proto_ids,
            1,
            field_ids,
            len(method_specs),
            method_ids,
            1,
            class_defs,
            len(buf) - data_off,
            data_off,
        )
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
        dex_bytes = bytes(buf)

        # 1) Decompiler emits `this();` so `final int tag` compiles cleanly and matches DEX:
        box_src = AscHandler().getclass(dex_bytes, 'Lp/Box;')
        self.assertIn('this();', box_src)
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(dex_bytes)
            ok = run_invoke_check(str(dex_path), jobs=1)
            self.assertEqual(ok['compiled_top_files'], 1)
            self.assertEqual(ok['overload_shifts'], [])

            # 2) Mutated Java class omitting `this()` (calling `super()` instead) is flagged:
            (t / 'src' / 'p').mkdir(parents=True)
            cls_out = t / 'cls_out'
            cls_out.mkdir()
            (t / 'src' / 'p' / 'Box.java').write_text(
                'package p;\n'
                'public class Box {\n'
                '    public int tag;\n'
                '    public Box() { this.tag = 7; }\n'
                '    public Box(String s) {}\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(cls_out), str(t / 'src' / 'p' / 'Box.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                bad = compare_invokes(model, cls_out)
            finally:
                _reset_util_hooks()
            self.assertEqual(len(bad['overload_shifts']), 1)
            self.assertEqual(bad['overload_shifts'][0][2], '(Ljava/lang/String;)V')

    def test_boolean_run_rejects_external_entries_and_nonliteral_arms(self):
        from droidasc.gates.invoke_check import _boolean_runs

        code = bytes.fromhex('99 00 07 04 a7 00 04 03 b1')
        blocks = [(0, 3), (3, 7), (7, 8), (8, 9)]
        edges = {0: {1, 2}, 1: {3}, 2: {3}, 3: set()}
        self.assertEqual(_boolean_runs(code, blocks, edges), ((0, 3),))
        for target in (1, 2, 3):
            self.assertFalse(_boolean_runs(code, blocks, {**edges, 4: {target}}))
        self.assertFalse(_boolean_runs(code, blocks, {**edges, 1: {3, 4}}))
        # iload_0 in place of iconst_1
        self.assertFalse(_boolean_runs(code[:3] + b'\x1a' + code[4:], blocks, edges))

    def test_boolean_index_split_keeps_complete_effect_sequences(self):
        import struct
        from test_corpus import _build_custom_dex

        owner = b'Lp/Index;'
        field = (owner, b'slot', b'I')
        first = (owner, b'a', b'V', ())
        second = (owner, b'b', b'V', (b'I',))

        def run(c, read=False):
            start = (struct.pack('<HH', 0x0060, c['f'][field]) if read
                     else struct.pack('<HHH', 0x0071, c['m'][first], 0))
            pair = start + struct.pack('<HHH', 0x1071, c['m'][second], 1)
            jump = struct.pack('<HH', 0x38, 3 + len(pair) // 2)
            return jump + pair + b'\x0e\x00' + pair * 2 + b'\x0e\x00'

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (*first[1:], 0x109, None), (*second[1:], 0x109, None),
                (b'run', b'V', (b'Z', b'Z'), 9, (2, 2, 1, run)),
                (b'reads', b'V', (b'Z', b'Z'), 9, (2, 2, 1, lambda c: run(c, True))),
            ],
            'sfields': [(b'slot', b'I', 0x49)],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, target = root / 'Index.java', root / 'classes.dex'
            target.write_bytes(dex)
            # The long arm has a physical middle block [b, a]. It must
            # not be paired with the entire short arm [a, b].
            pair = 'a(); b(flag ? 1 : 0);'
            swap = 'b(flag ? 1 : 0); a();'
            for short, long, expected in ((pair, pair * 2, False), (swap, pair * 2, True),
                                          (pair, swap + pair, True)):
                src.write_text(f"""
                    package p;
                    public class Index {{
                        static native void a();
                        static native void b(int n);
                        static volatile int slot;
                        static void reads(boolean x, boolean flag) {{
                            if (x) {{ {short.replace('a();', '{ int t = slot; }')} return; }}
                            {long.replace('a();', '{ int t = slot; }')}
                        }}
                        static void run(boolean x, boolean flag) {{
                            if (x) {{ {short} return; }}
                            {long}
                        }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_invokes(model, root)['order_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual({s[1] for s in shifts}, {'run', 'reads'} if expected else set(),
                                 (short, long, shifts))

    def test_effects_repeated_in_exclusive_branches_keep_their_local_order(self):
        import struct
        from test_corpus import _build_custom_dex

        owner = b'Lp/Repeated;'

        def run(c):
            def call(name):
                return struct.pack('<BBHH', 0x71, 0, c['m'][(owner, name, b'V', ())], 0)
            a, b = call(b'a'), call(b'b')
            return b'\x38\x00\x09\x00' + a + b + b'\x0e\x00' + b + a + b'\x0e\x00'

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'a', b'V', (), 0x109, None), (b'b', b'V', (), 0x109, None),
                (b'run', b'V', (b'I',), 9, (1, 1, 0, run)),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, target = root / 'Repeated.java', root / 'classes.dex'
            target.write_bytes(dex)
            for swap in (False, True):
                # The source puts the x == 0 arm first. The physical DEX
                # order is the opposite, but only the swap changes a path.
                src.write_text(f"""
                    package p;
                    public class Repeated {{
                        static native void a();
                        static native void b();
                        static void run(int x) {{
                            if (x == 0) {{ {'a(); b();' if swap else 'b(); a();'} return; }}
                            a(); b();
                        }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_invokes(model, root)['order_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual([(s[1], s[3][0]) for s in shifts],
                                 [('run', 'block_effect_order')] if swap else [], shifts)

    def test_repeated_calls_bind_the_receiver_and_argument_order_to_each_path(self):
        import struct
        from test_corpus import _build_custom_dex

        owner, obj = b'Lp/Pair;', b'Ljava/lang/Object;'
        sb = b'Ljava/lang/StringBuilder;'
        emit = (owner, b'emit', b'V', (obj,))
        use = (owner, b'use', b'V', ())
        append = (sb, b'append', sb, (obj,))

        def pair(target, op, left, right):
            def body(c):
                def call(arg):
                    size, regs = (1, arg) if target != append else (2, arg << 4)
                    return struct.pack('<BBHH', op, size << 4, c['m'][target], regs)
                return call(left) + call(right) + b'\x0e\x00'
            return body

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': obj,
            'virtuals': [(b'use', b'V', (), 0x101, None)],
            'directs': [
                (b'emit', b'V', (obj,), 0x109, None),
                (b'args', b'V', (obj, obj), 9, (2, 2, 1, pair(emit, 0x71, 0, 1))),
                (b'receivers', b'V', (owner, owner), 9, (2, 2, 1, pair(use, 0x6e, 0, 1))),
                (b'build', b'V', (sb, obj, obj), 9, (3, 3, 2, pair(append, 0x6e, 1, 2))),
            ],
        }], extra_methods=[append])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, target = root / 'Pair.java', root / 'classes.dex'
            target.write_bytes(dex)
            for swapped in (False, True):
                x, y = ('b', 'a') if swapped else ('a', 'b')
                src.write_text(f"""
                    package p;
                    public class Pair {{
                        static native void emit(Object x);
                        native void use();
                        static void args(Object a, Object b) {{ emit({x}); emit({y}); }}
                        static void receivers(Pair a, Pair b) {{ {x}.use(); {y}.use(); }}
                        static void build(StringBuilder s, Object a, Object b) {{
                            s.append({x}); s.append({y});
                        }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_invokes(model, root)['order_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual({s[1] for s in shifts}, {'args', 'receivers', 'build'} if swapped else set(), shifts)
                self.assertTrue(all(s[3][0] == 'call_input_order' for s in shifts), shifts)

    def test_field_and_array_reads_keep_their_position_relative_to_a_call(self):
        import struct
        from test_corpus import _build_custom_dex

        owner, obj = b'Lp/ReadOrder;', b'Ljava/lang/Object;'
        tick = (owner, b'tick', b'V', ())
        use = (owner, b'use', b'V', (obj,))

        def both(c):
            return (
                struct.pack('<BBH', 0x60, 0, c['f'][owner, b's', b'I'])
                + struct.pack('<BBHH', 0x71, 0, c['m'][tick], 0)
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][use], 1)
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][use], 2)
                + b'\x0f\x00'
            )

        def read(kind):
            def body(c):
                insn = {
                    'static': struct.pack('<BBH', 0x60, 0, c['f'][owner, b's', b'I']),
                    'instance': struct.pack('<BBH', 0x52, 0x10, c['f'][owner, b'i', b'I']),
                    'length': b'\x21\x10',
                    'element': b'\x44\x00\x01\x02',
                }[kind]
                return insn + struct.pack('<BBHH', 0x71, 0, c['m'][tick], 0) + b'\x0f\x00'
            return body

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': obj,
            'sfields': [(b's', b'I', 0x49)], 'ifields': [(b'i', b'I', 0x41)],
            'directs': [
                (b'tick', b'V', (), 0x109, None),
                (b'use', b'V', (obj,), 0x109, None),
                (b'both', b'I', (obj, obj), 9, (3, 2, 1, both)),
                (b'getS', b'I', (), 9, (1, 0, 0, read('static'))),
                (b'getI', b'I', (owner,), 9, (2, 1, 0, read('instance'))),
                (b'length', b'I', (b'[I',), 9, (2, 1, 0, read('length'))),
                (b'element', b'I', (b'[I', b'I'), 9, (3, 2, 0, read('element'))),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, target = root / 'ReadOrder.java', root / 'classes.dex'
            target.write_bytes(dex)
            for swapped in (False, True):
                def body(expr):
                    return f'tick(); return {expr};' if swapped else f'int x = {expr}; tick(); return x;'

                src.write_text(f"""
                    package p;
                    public class ReadOrder {{
                        static volatile int s;
                        volatile int i;
                        static native void tick();
                        static native void use(Object x);
                        static int both(Object a, Object b) {{
                            tick();
                            int v = s;
                            {"use(b); use(a);" if swapped else "use(a); use(b);"}
                            return v;
                        }}
                        static int getS() {{ {body("s")} }}
                        static int getI(ReadOrder a) {{ {body("a.i")} }}
                        static int length(int[] a) {{ {body("a.length")} }}
                        static int element(int[] a, int k) {{ {body("a[k]")} }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_invokes(model, root)['order_shifts']
                finally:
                    _reset_util_hooks()
                expected = {'getS', 'getI', 'length', 'element'} if swapped else set()
                self.assertEqual({s[1] for s in shifts}, expected | {'both'}, shifts)
                self.assertEqual(len(shifts), len(expected) + 1)
                self.assertTrue(all(s[3][0] == 'read_order' for s in shifts if s[1] != 'both'), shifts)
                both_shift = next(s[3] for s in shifts if s[1] == 'both')
                if swapped:
                    self.assertEqual(both_shift[0], 'call_input_order')
                    self.assertEqual(both_shift[-1][0], 'read_order')
                else:
                    self.assertEqual(both_shift[0], 'read_order')

    def test_anonymous_callbacks_require_an_unambiguous_enclosing_method_and_hierarchy(self):
        import struct
        from test_corpus import _build_custom_dex
        from droidasc.gates import cfg_check, const_check, expr_check, invoke_check

        owner, obj = b'Lp/Factory;', b'Ljava/lang/Object;'
        interface = b'Ljava/util/function/IntBinaryOperator;'
        target = (owner, b'emit', b'I', (b'I', b'I'))
        init = (obj, b'<init>', b'V', ())

        def fixture(names):
            def make(c):
                result = bytearray()
                for name in names:
                    result.extend(struct.pack('<BBH', 0x22, 0, c['t'][name]))
                    result.extend(struct.pack('<BBHH', 0x70, 0x10, c['m'][name, b'<init>', b'V', ()], 0))
                return bytes(result) + b'\x11\x00'

            def apply(c, name):
                return (
                    struct.pack('<BBHH', 0x6e, 0x20, c['m'][name, b'visit', b'V', (b'I',)], 0x21)
                    + b'\x12\x70'  # v0 = 7, v1 = this, v2 = x, v3 = y
                    + struct.pack('<BBHH', 0x71, 0x20, c['m'][target], 2)
                    + b'\x0a\x00\x91\x00\x00\x03\x0f\x00'  # return emit(x, 7) - y
                )

            classes = [{
                'desc': owner, 'access': 1, 'super': obj,
                'directs': [
                    (b'emit', b'I', (b'I', b'I'), 0x109, None),
                    (b'make', interface, (), 9, (1, 0, 1, make)),
                ],
            }]
            for name in names:
                classes.append({
                    'desc': name, 'access': 0x10, 'super': obj, 'interfaces': [interface],
                    'directs': [(b'<init>', b'V', (), 0x10000, (1, 1, 1, lambda c:
                        struct.pack('<BBHH', 0x70, 0x10, c['m'][init], 0) + b'\x0e\x00'))],
                    'virtuals': [
                        (b'visit', b'V', (b'I',), 1, (2, 2, 0, lambda c: b'\x0e\x00')),
                        (b'applyAsInt', b'I', (b'I', b'I'), 1, (4, 3, 2, lambda c, n=name: apply(c, n))),
                    ],
                })
            return _build_custom_dex(classes, extra_methods=[init])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, target_path = root / 'Factory.java', root / 'classes.dex'
            for changed in (False, True):
                body = ('int r = emit(y, 91); visit(x); return r + y;' if changed
                        else 'visit(x); return emit(x, 7) - y;')
                src.write_text(f"""
                    package p;
                    import java.util.function.IntBinaryOperator;
                    public class Factory {{
                        static native int emit(int a, int b);
                        static IntBinaryOperator make() {{
                            return new IntBinaryOperator() {{
                                public void visit(int x) {{}}
                                public int applyAsInt(int x, int y) {{ {body} }}
                            }};
                        }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                target_path.write_bytes(fixture([b'Lp/Factory$7;']))
                model = _load_dex_model(str(target_path), 'classes.dex')
                try:
                    for check, gate in [
                        (compare_invokes, 'provenance_shifts'),
                        (const_check.compare_consts, 'const_shifts'),
                        (expr_check.compare_expr_and_scopes, 'arith_shifts'),
                        (cfg_check.compare_cfg, None),
                    ]:
                        result = check(model, root)
                        self.assertEqual(result['stats']['anonymous_bodies_matched'], 1)
                        if check is compare_invokes:
                            order = {r[1] for r in result['order_shifts'] if r[0] == 'p/Factory$1'}
                            self.assertEqual(order, {'applyAsInt'} if changed else set(), result['order_shifts'])
                        if gate:
                            names = {r[1] for r in result[gate] if r[0] == 'p/Factory$1'}
                            self.assertEqual(names, {'applyAsInt'} if changed else set(), result[gate])

                    # Neither the ordinal suffix nor the callback's contents
                    # distinguish two matching implementations.
                    cn = 'p/Factory$1'
                    info = parse_class_file((root / (cn + '.class')).read_bytes())
                    outer = parse_class_file((root / 'p/Factory.class').read_bytes())
                    known = {'p/Factory': outer}
                    match = invoke_check._anonymous_callbacks
                    self.assertEqual(match(model, known, {cn: info}), {cn: 'Lp/Factory$7;'})
                    for unrelated in (
                        dict(info, interfaces=['java/lang/Runnable']),
                        dict(info, anonymous=False),
                        dict(info, enclosing_method=('p/Factory', 'emit', '(II)I')),
                    ):
                        self.assertFalse(match(model, known, {cn: unrelated}))
                    self.assertFalse(match(model, known, {cn: info, 'p/Factory$2': info}))
                finally:
                    _reset_util_hooks()
            target_path.write_bytes(fixture([b'Lp/Factory$7;', b'Lp/Factory$8;']))
            model = _load_dex_model(str(target_path), 'classes.dex')
            try:
                self.assertFalse(match(model, known, {cn: info}))
            finally:
                _reset_util_hooks()

    def test_anonymous_callbacks_pair_same_block_multi_implementations_and_catch_swaps(self):
        import struct
        from test_corpus import _build_custom_dex
        from droidasc.gates import cfg_check, const_check, expr_check, invoke_check

        owner, obj = b'Lp/Multi;', b'Ljava/lang/Object;'
        iface = b'Ljava/lang/Runnable;'
        init = (obj, b'<init>', b'V', ())
        sink_a = (owner, b'a', b'V', (b'I',))
        sink_b = (owner, b'b', b'V', (b'I',))

        def make_all(c):
            out = bytearray()
            for name in (b'Lp/Multi$7;', b'Lp/Multi$8;'):
                out.extend(struct.pack('<BBH', 0x22, 0, c['t'][name]))
                out.extend(struct.pack('<BBHH', 0x70, 0x10, c['m'][name, b'<init>', b'V', ()], 0))
                out.extend(struct.pack('<BBHH', 0x71, 0x10, c['m'][owner, b'reg', b'V', (iface,)], 0))
            return bytes(out) + b'\x0e\x00'

        def run_body(c, lit):
            return (
                struct.pack('<BB', 0x12, (lit & 0xF) << 4)
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink_a], 0)
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink_b], 0)
                + b'\x0e\x00'
            )

        classes = [{
            'desc': owner, 'access': 1, 'super': obj,
            'directs': [
                (b'a', b'V', (b'I',), 0x109, None),
                (b'b', b'V', (b'I',), 0x109, None),
                (b'reg', b'V', (iface,), 0x109, None),
                (b'wire', b'V', (), 9, (1, 0, 1, make_all)),
            ],
        }]
        for name, lit in ((b'Lp/Multi$7;', 1), (b'Lp/Multi$8;', 2)):
            classes.append({
                'desc': name, 'access': 0x10, 'super': obj, 'interfaces': [iface],
                'directs': [(b'<init>', b'V', (), 0x10000, (1, 1, 1, lambda c:
                    struct.pack('<BBHH', 0x70, 0x10, c['m'][init], 0) + b'\x0e\x00'))],
                'virtuals': [(b'run', b'V', (), 1, (2, 1, 1, lambda c, v=lit: run_body(c, v)))],
            })
        dex_bytes = _build_custom_dex(classes, extra_methods=[init])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, target_path = root / 'Multi.java', root / 'classes.dex'
            target_path.write_bytes(dex_bytes)
            for swapped in (False, True):
                body2 = 'b(2); a(2);' if swapped else 'a(2); b(2);'
                src.write_text(f"""
                    package p;
                    public class Multi {{
                        static native void a(int x);
                        static native void b(int x);
                        static native void reg(Runnable r);
                        static void wire() {{
                            reg(new Runnable() {{ public void run() {{ a(1); b(1); }} }});
                            reg(new Runnable() {{ public void run() {{ {body2} }} }});
                        }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(target_path), 'classes.dex')
                try:
                    inv = compare_invokes(model, root)
                    cst = const_check.compare_consts(model, root)
                    exp = expr_check.compare_expr_and_scopes(model, root)
                    cfg = cfg_check.compare_cfg(model, root)
                    for r in (inv, cst, exp, cfg):
                        self.assertEqual(r['stats']['anonymous_bodies_matched'], 2)
                    order = {r[0] for r in inv['order_shifts']}
                    self.assertEqual(order, {'p/Multi$2'} if swapped else set(), inv['order_shifts'])
                finally:
                    _reset_util_hooks()

    def test_evaluation_order_check_catches_call_and_write_swaps(self):
        import hashlib
        import struct
        import zlib
        from dex_fixture import uleb

        raw_strings = [
            b'<init>',
            b'I',
            b'II',
            b'IL',
            b'IZ',
            b'Lp/Ord;',
            b'Ljava/lang/Object;',
            b'V',
            b'VI',
            b'VL',
            b'[I',
            b'a',
            b'b',
            b'branchCalls',
            b'f',
            b'iputVsCall',
            b'sputVsCall',
            b'aputVsCall',
            b'arrayLitOk',
            b'sf',
            b'straightCalls',
        ]
        strings = sorted(set(raw_strings))
        sidx = {s: i for i, s in enumerate(strings)}
        type_descs = sorted(
            [b'I', b'Lp/Ord;', b'Ljava/lang/Object;', b'V', b'[I'],
            key=lambda d: sidx[d],
        )
        tidx = {d: i for i, d in enumerate(type_descs)}
        proto_specs = sorted(
            [
                (b'I', b'I', ()),
                (b'II', b'I', (b'I',)),
                (b'IL', b'I', (b'[I',)),
                (b'V', b'V', ()),
                (b'VL', b'V', (b'[I',)),
            ],
            key=lambda p: (tidx[p[1]], tuple(tidx[x] for x in p[2])),
        )
        pidx = {(p[1], p[2]): i for i, p in enumerate(proto_specs)}
        field_specs = sorted(
            [
                (b'Lp/Ord;', b'f', b'I'),
                (b'Lp/Ord;', b'sf', b'I'),
            ],
            key=lambda f: (tidx[f[0]], sidx[f[1]], tidx[f[2]]),
        )
        fidx = {(f[0], f[1], f[2]): i for i, f in enumerate(field_specs)}
        method_specs = sorted(
            [
                (b'Ljava/lang/Object;', b'<init>', (b'V', ())),
                (b'Lp/Ord;', b'<init>', (b'V', ())),
                (b'Lp/Ord;', b'a', (b'I', ())),
                (b'Lp/Ord;', b'aputVsCall', (b'V', (b'[I',))),
                (b'Lp/Ord;', b'arrayLitOk', (b'I', ())),
                (b'Lp/Ord;', b'b', (b'I', ())),
                (b'Lp/Ord;', b'branchCalls', (b'I', (b'I',))),
                (b'Lp/Ord;', b'iputVsCall', (b'V', ())),
                (b'Lp/Ord;', b'sputVsCall', (b'V', ())),
                (b'Lp/Ord;', b'straightCalls', (b'I', ())),
            ],
            key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[m[2]]),
        )
        midx = {(m[0], m[1], m[2]): i for i, m in enumerate(method_specs)}

        buf = bytearray(112)
        sections = [(0, 1, 0)]

        def section(kind, size, data, align=4):
            if size == 0:
                return 0
            buf.extend(b'\0' * (-len(buf) % align))
            off = len(buf)
            sections.append((kind, size, off))
            buf.extend(data)
            return off

        string_ids = section(1, len(strings), bytes(4 * len(strings)))
        type_ids = section(2, len(type_descs), b''.join(struct.pack('<I', sidx[d]) for d in type_descs))
        proto_ids = section(3, len(proto_specs), bytes(12 * len(proto_specs)))
        field_ids = section(
            4,
            len(field_specs),
            b''.join(struct.pack('<HHI', tidx[c], tidx[t], sidx[n]) for c, n, t in field_specs),
        )
        method_ids = section(
            5,
            len(method_specs),
            b''.join(struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in method_specs),
        )
        class_defs = section(6, 1, bytes(32))
        data_off = len(buf)

        type_lists_bytes = bytearray()
        param_offs = []
        buf.extend(b'\0' * (-len(buf) % 4))
        tl_base = len(buf)
        tl_count = sum(1 for _, _, ps in proto_specs if ps)
        for _, _, ps in proto_specs:
            if not ps:
                param_offs.append(0)
            else:
                type_lists_bytes.extend(b'\0' * (-(tl_base + len(type_lists_bytes)) % 4))
                param_offs.append(tl_base + len(type_lists_bytes))
                type_lists_bytes.extend(struct.pack('<I', len(ps)))
                for pd in ps:
                    type_lists_bytes.extend(struct.pack('<H', tidx[pd]))
        if tl_count:
            sections.append((0x1001, tl_count, next(o for o in param_offs if o)))
            buf.extend(type_lists_bytes)
        for i, (sh, rt, _) in enumerate(proto_specs):
            struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[rt], param_offs[i])

        sdata = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
        soff = section(0x2002, len(strings), sdata, align=1)
        for i, s in enumerate(strings):
            struct.pack_into('<I', buf, string_ids + 4 * i, soff)
            soff += len(uleb(len(s))) + len(s) + 1

        call_a = struct.pack('<BBHH', 0x71, 0x00, midx[(b'Lp/Ord;', b'a', (b'I', ()))], 0)
        call_b = struct.pack('<BBHH', 0x71, 0x00, midx[(b'Lp/Ord;', b'b', (b'I', ()))], 0)
        call_obj_init = struct.pack('<BBHH', 0x70, 0x10, midx[(b'Ljava/lang/Object;', b'<init>', (b'V', ()))], 0)
        iput_f = struct.pack('<BBH', 0x59, 0x10, fidx[(b'Lp/Ord;', b'f', b'I')])  # iput v0, v1, f
        sput_sf = struct.pack('<BBH', 0x67, 0x00, fidx[(b'Lp/Ord;', b'sf', b'I')])  # sput v0, sf
        aput_i = struct.pack('<BBBB', 0x4B, 0x00, 0x01, 0x00)  # aput v0, v1, v0
        filled_arr = struct.pack('<BBHH', 0x24, 0x20, tidx[b'[I'], 0x0010)  # filled-new-array {v0, v1}, [I

        m_bodies = {
            # <init>: a(), b(), then Object.<init>() on `this` (v0)
            b'<init>': (1, 1, 1, call_a + call_b + call_obj_init + b'\x0e\x00', True),
            b'a': (1, 0, 0, b'\x12\x10\x0f\x00', True),
            b'b': (1, 0, 0, b'\x12\x20\x0f\x00', True),
            # straightCalls: a(), b(), add, return
            b'straightCalls': (2, 0, 0, call_a + b'\x0a\x00' + call_b + b'\x0a\x01\xb0\x10\x0f\x00', True),
            # iputVsCall: this.f = 1; a();
            b'iputVsCall': (2, 1, 0, b'\x12\x10' + iput_f + call_a + b'\x0e\x00', False),
            # sputVsCall: sf = 1; a();
            b'sputVsCall': (1, 0, 0, b'\x12\x10' + sput_sf + call_a + b'\x0e\x00', True),
            # aputVsCall: arr[0] = 0; a();
            b'aputVsCall': (2, 1, 0, b'\x12\x00' + aput_i + call_a + b'\x0e\x00', True),
            # arrayLitOk: new int[]{a(), b()}[0] -> DEX evaluates a(), b(), filled-new-array
            b'arrayLitOk': (2, 0, 2, call_a + b'\x0a\x00' + call_b + b'\x0a\x01' + filled_arr + b'\x0c\x00\x12\x01\x44\x00\x00\x01\x0f\x00', True),
            # branchCalls(int p0): if (p0 == 0) goto +9; a(); b(); return v0+v1; :end return 0
            b'branchCalls': (
                3, 1, 0,
                struct.pack('<BBh', 0x38, 0x02, 9) + call_a + b'\x0a\x00' + call_b + b'\x0a\x01\xb0\x10\x0f\x00\x12\x00\x0f\x00',
                True,
            ),
        }

        directs = []
        virtuals = []
        for (c, n, pr), m_id in midx.items():
            if c != b'Lp/Ord;':
                continue
            regs, ins_sz, outs_sz, insns, is_dir_or_stat = m_bodies[n]
            fl = 0x10001 if n == b'<init>' else (0x0009 if is_dir_or_stat else 0x0001)
            (directs if is_dir_or_stat else virtuals).append((m_id, n, fl, regs, ins_sz, outs_sz, insns))
        directs.sort()
        virtuals.sort()

        buf.extend(b'\0' * (-len(buf) % 4))
        first_code = len(buf)
        code_offs = {}
        for _, n, _, regs, ins_sz, outs_sz, insns in directs + virtuals:
            buf.extend(b'\0' * (-len(buf) % 4))
            code_offs[n] = len(buf)
            buf.extend(struct.pack('<HHHHII', regs, ins_sz, outs_sz, 0, 0, len(insns) // 2) + insns)
        sections.append((0x2001, len(directs) + len(virtuals), first_code))

        cd_bytes = bytearray(uleb(1) + uleb(1) + uleb(len(directs)) + uleb(len(virtuals)))
        cd_bytes.extend(uleb(fidx[(b'Lp/Ord;', b'sf', b'I')]) + uleb(0x0009))
        cd_bytes.extend(uleb(fidx[(b'Lp/Ord;', b'f', b'I')]) + uleb(0x0001))
        prev_m = 0
        for m_id, n, fl, *_ in directs:
            cd_bytes.extend(uleb(m_id - prev_m) + uleb(fl) + uleb(code_offs[n]))
            prev_m = m_id
        prev_m = 0
        for m_id, n, fl, *_ in virtuals:
            cd_bytes.extend(uleb(m_id - prev_m) + uleb(fl) + uleb(code_offs[n]))
            prev_m = m_id
        cd_off = section(0x2000, 1, bytes(cd_bytes), align=1)
        struct.pack_into(
            '<IIIIIIII', buf, class_defs,
            tidx[b'Lp/Ord;'], 0x0001, tidx[b'Ljava/lang/Object;'], 0, 0xFFFFFFFF, 0, cd_off, 0,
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
            len(strings), string_ids, len(type_descs), type_ids, len(proto_specs), proto_ids,
            len(field_specs), field_ids, len(method_specs), method_ids, 1, class_defs,
            len(buf) - data_off, data_off,
        )
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
        dex_bytes = bytes(buf)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(dex_bytes)
            (t / 'src' / 'p').mkdir(parents=True)
            cls_ok = t / 'cls_ok'
            cls_bad = t / 'cls_bad'
            cls_ok.mkdir()
            cls_bad.mkdir()

            # 1) Exact matching evaluation order (including pre-super Object.<init> and `new int[]{a(), b()}`) -> 0 shifts
            (t / 'src' / 'p' / 'Ord.java').write_text(
                'package p;\n'
                'public class Ord {\n'
                '    public static int sf;\n'
                '    public int f;\n'
                '    public Ord() { a(); b(); }\n'
                '    public static int a() { return 1; }\n'
                '    public static int b() { return 2; }\n'
                '    public static int straightCalls() { return a() + b(); }\n'
                '    public void iputVsCall() { this.f = 1; a(); }\n'
                '    public static void sputVsCall() { sf = 1; a(); }\n'
                '    public static void aputVsCall(int[] arr) { arr[0] = 0; a(); }\n'
                '    public static int arrayLitOk() { return (new int[] { a(), b() })[0]; }\n'
                '    public static int branchCalls(int x) { if (x != 0) { return a() + b(); } return 0; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(cls_ok), str(t / 'src' / 'p' / 'Ord.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                ok_res = compare_invokes(model, cls_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['overload_shifts'], [])
            self.assertEqual(ok_res['missing_or_extra'], [])
            self.assertEqual(ok_res['order_shifts'], [])

            # 2) Swapped evaluation order in all 6 methods (with identical call multisets!) -> all 6 caught!
            (t / 'src' / 'p' / 'Ord.java').write_text(
                'package p;\n'
                'public class Ord {\n'
                '    public static int sf;\n'
                '    public int f;\n'
                '    public Ord() { b(); a(); }\n'
                '    public static int a() { return 1; }\n'
                '    public static int b() { return 2; }\n'
                '    public static int straightCalls() { return b() + a(); }\n'
                '    public void iputVsCall() { a(); this.f = 1; }\n'
                '    public static void sputVsCall() { a(); sf = 1; }\n'
                '    public static void aputVsCall(int[] arr) { a(); arr[0] = 0; }\n'
                '    public static int arrayLitOk() { return (new int[] { a(), b() })[0]; }\n'
                '    public static int branchCalls(int x) { if (x != 0) { return b() + a(); } return 0; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(cls_bad), str(t / 'src' / 'p' / 'Ord.java')], check=True)
            model2 = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                bad_res = compare_invokes(model2, cls_bad)
            finally:
                _reset_util_hooks()
            self.assertEqual(bad_res['overload_shifts'], [])
            self.assertEqual(bad_res['missing_or_extra'], [])
            caught_methods = {m_n for _, m_n, _, _ in bad_res['order_shifts']}
            self.assertEqual(
                caught_methods,
                {'<init>', 'straightCalls', 'iputVsCall', 'sputVsCall', 'aputVsCall', 'branchCalls'},
            )

    def test_invoke_super_ancestor_and_pre_super_empty_init_guards(self):
        import struct
        from test_corpus import _build_custom_dex

        # 1) Build DEX with:
        #    - Grand (m()I), Mid extends Grand (empty <init>()V, inherits Grand.m),
        #      SubEmpty extends Mid:
        #        * <init>(): calls step() BEFORE Mid.<init>()V (empty chain -> pre_super_empty_init)
        #        * callSuper(): invoke-super Grand->m()I (non-interface ancestor -> invoke_super_ancestor)
        #        * callItf(): invoke-super ItfA->dm()I (interface super -> MUST NOT match ItfB.super.dm()!)
        #    - DirtyBase (non-empty <init>()V writing LOG), SubDirty extends DirtyBase:
        #        * <init>(): calls step() BEFORE DirtyBase.<init>()V (non-empty chain -> MUST flag order_shift if super() hoisted!)
        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ItfA;',
                    'access': 0x0601,
                    'super': b'Ljava/lang/Object;',
                    'virtuals': [(b'dm', b'I', (), 0x0001, (1, 1, 0, lambda c: b'\x12\x10\x0f\x00'))],
                },
                {
                    'desc': b'Lp/ItfB;',
                    'access': 0x0601,
                    'super': b'Ljava/lang/Object;',
                    'virtuals': [(b'dm', b'I', (), 0x0001, (1, 1, 0, lambda c: b'\x12\x20\x0f\x00'))],
                },
                {
                    'desc': b'Lp/Grand;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'LOG', b'I', 0x0009)],
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, lambda c: struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000) + b'\x0e\x00')),
                        (b'step', b'V', (), 0x0009, (1, 0, 0, lambda c: b'\x12\x10' + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lp/Grand;', b'LOG', b'I')]) + b'\x0e\x00')),
                    ],
                    'virtuals': [(b'm', b'I', (), 0x0001, (1, 1, 0, lambda c: b'\x12\x70\x0f\x00'))],
                },
                {
                    'desc': b'Lp/Mid;',
                    'access': 0x0001,
                    'super': b'Lp/Grand;',
                    'directs': [
                        (b'<init>', b'V', (), 0x10001, (1, 1, 1, lambda c: struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/Grand;', b'<init>', b'V', ())], 0x0000) + b'\x0e\x00')),
                    ],
                    'virtuals': [(b'm', b'I', (), 0x0001, (1, 1, 0, lambda c: b'\x13\x00\x08\x00\x0f\x00'))],
                },
                {
                    'desc': b'Lp/SubEmpty;',
                    'access': 0x0001,
                    'super': b'Lp/Mid;',
                    'interfaces': [b'Lp/ItfA;', b'Lp/ItfB;'],
                    'directs': [
                        (
                            b'<init>', b'V', (), 0x10001,
                            (
                                1, 1, 1,
                                lambda c: (
                                    struct.pack('<BBHH', 0x71, 0x00, c['m'][(b'Lp/Grand;', b'step', b'V', ())], 0x0000)
                                    + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/Mid;', b'<init>', b'V', ())], 0x0000)
                                    + b'\x0e\x00'
                                ),
                            ),
                        ),
                    ],
                    'virtuals': [
                        (
                            b'callSuper', b'I', (), 0x0001,
                            (2, 1, 1, lambda c: struct.pack('<BBHH', 0x6F, 0x10, c['m'][(b'Lp/Grand;', b'm', b'I', ())], 0x0001) + b'\x0a\x00\x0f\x00'),
                        ),
                        (
                            b'callItf', b'I', (), 0x0001,
                            (2, 1, 1, lambda c: struct.pack('<BBHH', 0x6F, 0x10, c['m'][(b'Lp/ItfA;', b'dm', b'I', ())], 0x0001) + b'\x0a\x00\x0f\x00'),
                        ),
                    ],
                },
                {
                    'desc': b'Lp/DirtyBase;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (
                            b'<init>', b'V', (), 0x10001,
                            (
                                2, 1, 1,
                                lambda c: (
                                    struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0001)
                                    + b'\x12\x20'
                                    + struct.pack('<BBH', 0x67, 0x00, c['f'][(b'Lp/Grand;', b'LOG', b'I')])
                                    + b'\x0e\x00'
                                ),
                            ),
                        ),
                    ],
                },
                {
                    'desc': b'Lp/SubDirty;',
                    'access': 0x0001,
                    'super': b'Lp/DirtyBase;',
                    'directs': [
                        (
                            b'<init>', b'V', (), 0x10001,
                            (
                                1, 1, 1,
                                lambda c: (
                                    struct.pack('<BBHH', 0x71, 0x00, c['m'][(b'Lp/Grand;', b'step', b'V', ())], 0x0000)
                                    + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/DirtyBase;', b'<init>', b'V', ())], 0x0000)
                                    + b'\x0e\x00'
                                ),
                            ),
                        ),
                    ],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)
            src_d = t / 'src' / 'p'
            src_d.mkdir(parents=True)
            cls_d = t / 'cls'
            cls_d.mkdir()
            (src_d / 'ItfA.java').write_text('package p;\npublic interface ItfA { default int dm() { return 1; } }\n')
            (src_d / 'ItfB.java').write_text('package p;\npublic interface ItfB { default int dm() { return 2; } }\n')
            (src_d / 'Grand.java').write_text('package p;\npublic class Grand { public static int LOG; public static void step() { LOG = 1; } public int m() { return 7; } }\n')
            (src_d / 'Mid.java').write_text('package p;\npublic class Mid extends Grand { public int m() { return 8; } }\n')
            # SubEmpty: implicit super() hoisted before Grand.step() (allowed as pre_super_empty_init),
            # super.m() (allowed as invoke_super_ancestor), and ItfB.super.dm() (MUST fail vs ItfA.super.dm()!)
            (src_d / 'SubEmpty.java').write_text(
                'package p;\n'
                'public class SubEmpty extends Mid implements ItfA, ItfB {\n'
                '    public SubEmpty() { Grand.step(); }\n'
                '    public int callSuper() { return super.m(); }\n'
                '    public int dm() { return ItfA.super.dm(); }\n'
                '    public int callItf() { return ItfB.super.dm(); }\n'
                '}\n'
            )
            (src_d / 'DirtyBase.java').write_text('package p;\npublic class DirtyBase { public DirtyBase() { Grand.LOG = 2; } }\n')
            # SubDirty: implicit super() hoisted before Grand.step() when DirtyBase.<init> is NOT empty -> MUST flag order_shift!
            (src_d / 'SubDirty.java').write_text('package p;\npublic class SubDirty extends DirtyBase { public SubDirty() { Grand.step(); } }\n')
            subprocess.run([JAVAC, '-d', str(cls_d), *[str(f) for f in src_d.glob('*.java')]], check=True)

            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                res = compare_invokes(model, cls_d)
            finally:
                _reset_util_hooks()

            # 1) SubEmpty.callSuper accepted via invoke_super_ancestor; SubEmpty.callItf rejected!
            self.assertEqual(res['noise']['invoke_super_ancestor'], 1)
            self.assertEqual(
                [(c, m) for c, m, *_ in (res['overload_shifts'] + res['missing_or_extra'])],
                [('p/SubEmpty', 'callItf')],
            )
            # 2) SubEmpty.<init> accepted in pre_super_empty_init; SubDirty.<init> caught as order_shift!
            self.assertEqual(res['stats']['pre_super_empty_init_methods'], 1)
            self.assertEqual([(c, m) for c, m, *_ in res['order_shifts']], [('p/SubDirty', '<init>')])

    def test_jar_stubs_preserve_dex_annotation_defaults_without_inventing_missing_ones(self):
        r8_jar = Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar'
        if not r8_jar.exists():
            return
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src = t / 'src'
            cls = t / 'cls'
            dex_d = t / 'dex'
            for d in (src / 'p', cls, dex_d):
                d.mkdir(parents=True)
            (src / 'p' / 'Tag.java').write_text(
                'package p;\n'
                'import java.lang.annotation.*;\n'
                '@Retention(RetentionPolicy.RUNTIME)\n'
                'public @interface Tag {\n'
                '    String opt() default "x";\n'
                '    int count() default 1;\n'
                '    String[] items() default {};\n'
                '    String req();\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '--release', '17', '-d', str(cls), str(src / 'p' / 'Tag.java')], check=True)
            subprocess.run(
                ['java', '-cp', str(r8_jar), 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d), str(cls / 'p' / 'Tag.class')],
                check=True,
            )
            stubs_jar = t / 'stubs.jar'
            model = _load_dex_model(str(dex_d / 'classes.dex'), 'classes.dex')
            try:
                from tests.java_invoke_check import build_stubs
                build_stubs(model, stubs_jar)
            finally:
                _reset_util_hooks()

            use_ok = t / 'UseOk.java'
            use_ok.write_text('package p;\n@Tag(req = "ok")\npublic class UseOk {}\n', encoding='utf-8')
            out_d = t / 'out'
            out_d.mkdir()
            r_ok = subprocess.run(
                [JAVAC, '--release', '17', '-cp', str(stubs_jar), '-d', str(out_d), str(use_ok)],
                capture_output=True, text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

            use_bad = t / 'UseBad.java'
            use_bad.write_text('package p;\n@Tag\npublic class UseBad {}\n', encoding='utf-8')
            r_bad = subprocess.run(
                [JAVAC, '--release', '17', '-cp', str(stubs_jar), '-d', str(out_d), str(use_bad)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            self.assertIn('req', r_bad.stderr)

    def test_jar_stubs_emit_jvms_generic_signatures_and_reject_stale_ones(self):
        """build_stubs emits JVMS 4.7.9 Signature attributes from DEX @Signature annotations (solving cross-DEX generic stubs) while omitting stale R8-narrowed signatures."""
        import hashlib
        import struct
        import zlib
        from dex_fixture import uleb
        from tests.java_invoke_check import build_stubs

        # Build a pure-Python DEX with:
        # 1) `Lp/Fn1;` (`public interface Fn1<P, R> { R invoke(P p); }`) carrying class & method @dalvik.annotation.Signature
        # 2) `Lp/Holder;` with valid generic field `items: Ljava/util/List;` (`Ljava/util/List<Ljava/lang/String;>;`)
        #    AND stale R8-narrowed field `stale: Ljava/util/ArrayList;` (`Ljava/util/List<Ljava/lang/String;>;` -- erasure mismatch!)
        raw_strings = [
            b'(',
            b'(Ljava/lang/Object;)Ljava/lang/Object;',
            b'(TP;)TR;',
            b'<P:Ljava/lang/Object;R:Ljava/lang/Object;>Ljava/lang/Object;',
            b'<init>',
            b'L',
            b'LL',
            b'Ldalvik/annotation/Signature;',
            b'Ljava/lang/Object;',
            b'Ljava/util/ArrayList;',
            b'Ljava/util/List;',
            b'Ljava/util/List<Ljava/lang/String;>;',
            b'Lp/Fn1;',
            b'Lp/Holder;',
            b'V',
            b'invoke',
            b'items',
            b'stale',
            b'value',
        ]
        strings = sorted(set(raw_strings))
        sidx = {s: i for i, s in enumerate(strings)}
        type_descs = sorted(
            [
                b'Ldalvik/annotation/Signature;',
                b'Ljava/lang/Object;',
                b'Ljava/util/ArrayList;',
                b'Ljava/util/List;',
                b'Lp/Fn1;',
                b'Lp/Holder;',
                b'V',
            ],
            key=lambda d: sidx[d],
        )
        tidx = {d: i for i, d in enumerate(type_descs)}
        proto_specs = sorted(
            [
                (b'LL', b'Ljava/lang/Object;', (b'Ljava/lang/Object;',)),
                (b'V', b'V', ()),
            ],
            key=lambda p: (tidx[p[1]], tuple(tidx[x] for x in p[2])),
        )
        pidx = {(p[1], p[2]): i for i, p in enumerate(proto_specs)}
        field_specs = sorted(
            [
                (b'Lp/Holder;', b'items', b'Ljava/util/List;'),
                (b'Lp/Holder;', b'stale', b'Ljava/util/ArrayList;'),
            ],
            key=lambda f: (tidx[f[0]], sidx[f[1]], tidx[f[2]]),
        )
        fidx = {f: i for i, f in enumerate(field_specs)}
        method_specs = sorted(
            [
                (b'Lp/Fn1;', b'invoke', (b'Ljava/lang/Object;', (b'Ljava/lang/Object;',))),
                (b'Lp/Holder;', b'<init>', (b'V', ())),
            ],
            key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[m[2]]),
        )
        midx = {m: i for i, m in enumerate(method_specs)}

        buf = bytearray(112)
        sections = [(0, 1, 0)]

        def section(kind, size, data, align=4):
            if size == 0:
                return 0
            buf.extend(b'\0' * (-len(buf) % align))
            off = len(buf)
            sections.append((kind, size, off))
            buf.extend(data)
            return off

        string_ids = section(1, len(strings), bytes(4 * len(strings)))
        type_ids = section(2, len(type_descs), b''.join(struct.pack('<I', sidx[d]) for d in type_descs))
        proto_ids = section(3, len(proto_specs), bytes(12 * len(proto_specs)))
        field_ids = section(
            4, len(field_specs), b''.join(struct.pack('<HHI', tidx[c], tidx[t], sidx[n]) for c, n, t in field_specs)
        )
        method_ids = section(
            5, len(method_specs), b''.join(struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in method_specs)
        )
        class_defs = section(6, 2, bytes(64))
        data_off = len(buf)

        # type_list for (Ljava/lang/Object;)
        buf.extend(b'\0' * (-len(buf) % 4))
        tl_off = len(buf)
        buf.extend(struct.pack('<IH', 1, tidx[b'Ljava/lang/Object;']))
        sections.append((0x1001, 1, tl_off))
        for i, (sh, ret, ps) in enumerate(proto_specs):
            struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[ret], tl_off if ps else 0)

        # string_data_items
        sdata = bytearray()
        soffs = []
        base_s = len(buf)
        for s in strings:
            soffs.append(base_s + len(sdata))
            sdata.extend(uleb(len(s)) + s + b'\0')
        section(0x2002, len(strings), bytes(sdata), align=1)
        for i, off in enumerate(soffs):
            struct.pack_into('<I', buf, string_ids + 4 * i, off)

        # code_item for Holder.<init>
        buf.extend(b'\0' * (-len(buf) % 4))
        code_off = len(buf)
        buf.extend(struct.pack('<HHHHII', 1, 1, 0, 0, 0, 1) + b'\x0e\x00')
        sections.append((0x2001, 1, code_off))

        # annotation_items for @Signature
        def enc_str_val(s_b: bytes) -> bytes:
            si = sidx[s_b]
            raw = si.to_bytes(2, 'little')
            return bytes([0x17 | ((len(raw) - 1) << 5)]) + raw

        def sig_ann_item(sig_bytes: bytes) -> bytes:
            return (
                b'\x02'  # VISIBILITY_SYSTEM
                + uleb(tidx[b'Ldalvik/annotation/Signature;'])
                + uleb(1)
                + uleb(sidx[b'value'])
                + b'\x1c'
                + uleb(1)
                + enc_str_val(sig_bytes)
            )

        ann_blobs = [
            sig_ann_item(b'<P:Ljava/lang/Object;R:Ljava/lang/Object;>Ljava/lang/Object;'),
            sig_ann_item(b'(TP;)TR;'),
            sig_ann_item(b'Ljava/util/List<Ljava/lang/String;>;'),
        ]
        ann_offs = []
        first_ann = len(buf)
        for ab in ann_blobs:
            ann_offs.append(len(buf))
            buf.extend(ab)
        sections.append((0x2004, len(ann_blobs), first_ann))

        buf.extend(b'\0' * (-len(buf) % 4))
        first_aset = len(buf)
        aset_offs = []
        for ao in ann_offs:
            aset_offs.append(len(buf))
            buf.extend(struct.pack('<II', 1, ao))
        sections.append((0x1003, len(aset_offs), first_aset))

        buf.extend(b'\0' * (-len(buf) % 4))
        adir1 = len(buf)
        m_inv_idx = midx[(b'Lp/Fn1;', b'invoke', (b'Ljava/lang/Object;', (b'Ljava/lang/Object;',)))]
        buf.extend(struct.pack('<4I2I', aset_offs[0], 0, 1, 0, m_inv_idx, aset_offs[1]))
        adir2 = len(buf)
        f_items_idx = fidx[(b'Lp/Holder;', b'items', b'Ljava/util/List;')]
        f_stale_idx = fidx[(b'Lp/Holder;', b'stale', b'Ljava/util/ArrayList;')]
        buf.extend(
            struct.pack(
                '<4I4I',
                0,
                2,
                0,
                0,
                f_items_idx,
                aset_offs[2],
                f_stale_idx,
                aset_offs[2],
            )
        )
        sections.append((0x2006, 2, adir1))

        # class_data_items
        cd1_off = len(buf)
        buf.extend(uleb(0) + uleb(0) + uleb(0) + uleb(1) + uleb(m_inv_idx) + uleb(0x0401) + uleb(0))
        cd2_off = len(buf)
        m_init_idx = midx[(b'Lp/Holder;', b'<init>', (b'V', ()))]
        buf.extend(
            uleb(0)
            + uleb(2)
            + uleb(1)
            + uleb(0)
            + uleb(f_items_idx)
            + uleb(0x0001)
            + uleb(f_stale_idx - f_items_idx)
            + uleb(0x0001)
            + uleb(m_init_idx)
            + uleb(0x10001)
            + uleb(code_off)
        )
        sections.append((0x2000, 2, cd1_off))

        struct.pack_into(
            '<8I',
            buf,
            class_defs,
            tidx[b'Lp/Fn1;'],
            0x0601,
            tidx[b'Ljava/lang/Object;'],
            0,
            0xFFFFFFFF,
            adir1,
            cd1_off,
            0,
        )
        struct.pack_into(
            '<8I',
            buf,
            class_defs + 32,
            tidx[b'Lp/Holder;'],
            0x0001,
            tidx[b'Ljava/lang/Object;'],
            0,
            0xFFFFFFFF,
            adir2,
            cd2_off,
            0,
        )

        buf.extend(b'\0' * (-len(buf) % 4))
        map_off = len(buf)
        sections.append((0x1000, 1, map_off))
        buf.extend(struct.pack('<I', len(sections)))
        for k, sz, off in sections:
            buf.extend(struct.pack('<HHII', k, 0, sz, off))

        buf[0:8] = b'dex\n035\0'
        struct.pack_into('<I', buf, 32, len(buf))
        struct.pack_into('<I', buf, 36, 112)
        struct.pack_into('<I', buf, 40, 0x12345678)
        struct.pack_into('<I', buf, 52, map_off)
        struct.pack_into('<II', buf, 56, len(strings), string_ids)
        struct.pack_into('<II', buf, 64, len(type_descs), type_ids)
        struct.pack_into('<II', buf, 72, len(proto_specs), proto_ids)
        struct.pack_into('<II', buf, 80, len(field_specs), field_ids)
        struct.pack_into('<II', buf, 88, len(method_specs), method_ids)
        struct.pack_into('<II', buf, 96, 2, class_defs)
        struct.pack_into('<II', buf, 104, len(buf) - data_off, data_off)
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_file = t / 'classes.dex'
            dex_file.write_bytes(bytes(buf))
            stubs_jar = t / 'stubs.jar'
            model = _load_dex_model(str(dex_file), 'classes.dex')
            try:
                build_stubs(model, stubs_jar)
            finally:
                _reset_util_hooks()

            caller = t / 'Caller.java'
            caller.write_text(
                'package p;\n'
                'import java.util.ArrayList;\n'
                'public class Caller {\n'
                '    public String call(Fn1<Integer, String> fn, Holder h) {\n'
                '        String first = h.items.get(0);\n'
                '        ArrayList raw = h.stale;\n'
                '        return fn.invoke(raw.size()) + first;\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            out_d = t / 'out'
            out_d.mkdir()
            res = subprocess.run(
                [JAVAC, '--release', '17', '-cp', str(stubs_jar), '-d', str(out_d), str(caller)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_call_provenance_gate_catches_receiver_arg_and_null_shifts(self):
        import hashlib
        import struct
        import zlib
        from dex_fixture import uleb

        raw_strings = [
            b'<init>',
            b'Lp/ProvProbe;',
            b'Ljava/lang/Object;',
            b'Ljava/lang/String;',
            b'V',
            b'VL',
            b'VLL',
            b'VZ',
            b'Z',
            b'mArgSwap',
            b'mCollapsedNull',
            b'mRecvNull',
            b'mRecvParam',
            b'mSpuriousNull',
            b'pair',
            b'ping',
            b'use',
        ]
        strings = sorted(set(raw_strings))
        sidx = {s: i for i, s in enumerate(strings)}
        type_descs = sorted(
            [b'Lp/ProvProbe;', b'Ljava/lang/Object;', b'Ljava/lang/String;', b'V', b'Z'],
            key=lambda d: sidx[d],
        )
        tidx = {d: i for i, d in enumerate(type_descs)}
        proto_specs = sorted(
            [
                (b'V', b'V', ()),
                (b'VL', b'V', (b'Lp/ProvProbe;',)),
                (b'VL', b'V', (b'Ljava/lang/Object;',)),
                (b'VLL', b'V', (b'Ljava/lang/String;', b'Ljava/lang/String;')),
                (b'VZ', b'V', (b'Z',)),
            ],
            key=lambda p: (tidx[p[1]], tuple(tidx[x] for x in p[2])),
        )
        pidx = {(p[1], p[2]): i for i, p in enumerate(proto_specs)}

        p_void = (b'V', ())
        p_probe = (b'V', (b'Lp/ProvProbe;',))
        p_obj = (b'V', (b'Ljava/lang/Object;',))
        p_2str = (b'V', (b'Ljava/lang/String;', b'Ljava/lang/String;'))
        p_bool = (b'V', (b'Z',))

        method_specs = sorted(
            [
                (b'Ljava/lang/Object;', b'<init>', p_void),
                (b'Lp/ProvProbe;', b'mArgSwap', p_2str),
                (b'Lp/ProvProbe;', b'mCollapsedNull', p_bool),
                (b'Lp/ProvProbe;', b'mRecvNull', p_void),
                (b'Lp/ProvProbe;', b'mRecvParam', p_probe),
                (b'Lp/ProvProbe;', b'mSpuriousNull', p_bool),
                (b'Lp/ProvProbe;', b'pair', p_2str),
                (b'Lp/ProvProbe;', b'ping', p_void),
                (b'Lp/ProvProbe;', b'use', p_obj),
            ],
            key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[m[2]]),
        )
        midx = {(m[0], m[1], m[2]): i for i, m in enumerate(method_specs)}

        buf = bytearray(112)
        sections = [(0, 1, 0)]

        def section(kind, size, data, align=4):
            buf.extend(b'\0' * (-len(buf) % align))
            off = len(buf)
            sections.append((kind, size, off))
            buf.extend(data)
            return off

        string_ids = section(1, len(strings), bytes(4 * len(strings)))
        type_ids = section(2, len(type_descs), b''.join(struct.pack('<I', sidx[d]) for d in type_descs))
        proto_ids = section(3, len(proto_specs), bytes(12 * len(proto_specs)))
        method_ids = section(
            5,
            len(method_specs),
            b''.join(struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in method_specs),
        )
        class_defs = section(6, 1, bytes(32))
        data_off = len(buf)

        type_lists_bytes = bytearray()
        param_offs = []
        buf.extend(b'\0' * (-len(buf) % 4))
        tl_count = sum(1 for _, _, ps in proto_specs if ps)
        tl_base = len(buf)
        for _, _, ps in proto_specs:
            if not ps:
                param_offs.append(0)
            else:
                type_lists_bytes.extend(b'\0' * (-(tl_base + len(type_lists_bytes)) % 4))
                param_offs.append(tl_base + len(type_lists_bytes))
                type_lists_bytes.extend(struct.pack('<I', len(ps)))
                for pd in ps:
                    type_lists_bytes.extend(struct.pack('<H', tidx[pd]))
        sections.append((0x1001, tl_count, param_offs[[i for i, o in enumerate(param_offs) if o][0]]))
        buf.extend(type_lists_bytes)
        for i, (sh, rt, _) in enumerate(proto_specs):
            struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[rt], param_offs[i])

        sdata = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
        soff = section(0x2002, len(strings), sdata, align=1)
        for i, s in enumerate(strings):
            struct.pack_into('<I', buf, string_ids + 4 * i, soff)
            soff += len(uleb(len(s))) + len(s) + 1

        def ins_call(op, regs, m_key):
            argc = len(regs)
            padded = list(regs) + [0] * (5 - argc)
            c, d, e, f, g = padded
            w = c | (d << 4) | (e << 8) | (f << 12)
            return struct.pack('<BBHH', op, (argc << 4) | g, midx[m_key], w)

        # mCollapsedNull(boolean p1):regs=3(v0,p0=v1,p1=v2)
        # 0: if-eqz v2, +6 (-> 6)
        # 2: new-instance v0, Object (2 words: 0x22, v0, tidx[Object])
        # 4: invoke-direct {v0}, Object.<init> (3 words -> 7! so branch +7 -> 7, goto +2 -> 9)
        m_collapsed_insns = (
            struct.pack('<BBh', 0x38, 2, 7)  # u=0: if-eqz v2, +7 -> u=7
            + struct.pack('<BBH', 0x22, 0, tidx[b'Ljava/lang/Object;'])  # u=2: new-instance v0, Object
            + ins_call(0x70, [0], (b'Ljava/lang/Object;', b'<init>', p_void))  # u=4..6
            + struct.pack('<Bb', 0x28, 2)  # u=7? wait: u=2+2=4, 4+3=7! so goto is at u=7 -> +2 -> u=9, and if-eqz jumps +8 -> u=8!
        )
        # Re-align mCollapsedNull cleanly:
        # u=0 (len 2): if-eqz v2, +8 -> u=8
        # u=2 (len 2): new-instance v0, Object
        # u=4 (len 3): invoke-direct {v0}, Object.<init>
        # u=7 (len 1): goto +2 -> u=9
        # u=8 (len 1): const/4 v0, 0
        # u=9 (len 3): invoke-virtual {v1, v0}, ProvProbe.use(Object)
        # u=12 (len 1): return-void
        m_collapsed_insns = (
            struct.pack('<BBh', 0x38, 2, 8)
            + struct.pack('<BBH', 0x22, 0, tidx[b'Ljava/lang/Object;'])
            + ins_call(0x70, [0], (b'Ljava/lang/Object;', b'<init>', p_void))
            + struct.pack('<Bb', 0x28, 2)
            + b'\x12\x00'
            + ins_call(0x6E, [1, 0], (b'Lp/ProvProbe;', b'use', p_obj))
            + b'\x0e\x00'
        )
        bodies = {
            b'ping': (1, 1, 0, b'\x0e\x00'),
            b'use': (2, 2, 0, b'\x0e\x00'),
            b'pair': (3, 3, 0, b'\x0e\x00'),
            b'mRecvNull': (
                1, 1, 1,
                ins_call(0x6E, [0], (b'Lp/ProvProbe;', b'ping', p_void)) + b'\x0e\x00',
            ),
            b'mRecvParam': (
                2, 2, 1,
                ins_call(0x6E, [0], (b'Lp/ProvProbe;', b'ping', p_void)) + b'\x0e\x00',
            ),
            b'mArgSwap': (
                3, 3, 3,
                ins_call(0x6E, [0, 1, 2], (b'Lp/ProvProbe;', b'pair', p_2str)) + b'\x0e\x00',
            ),
            b'mCollapsedNull': (3, 2, 2, m_collapsed_insns),
            b'mSpuriousNull': (
                2, 2, 1,
                ins_call(0x6E, [0], (b'Lp/ProvProbe;', b'ping', p_void)) + b'\x0e\x00',
            ),
        }
        v_methods = sorted([(midx[(c, n, pr)], n) for c, n, pr in method_specs if c == b'Lp/ProvProbe;'])
        buf.extend(b'\0' * (-len(buf) % 4))
        first_code = len(buf)
        code_offs = {}
        for _, n in v_methods:
            buf.extend(b'\0' * (-len(buf) % 4))
            code_offs[n] = len(buf)
            regs, ins_sz, outs_sz, insns_b = bodies[n]
            buf.extend(struct.pack('<HHHHII', regs, ins_sz, outs_sz, 0, 0, len(insns_b) // 2) + insns_b)
        sections.append((0x2001, len(v_methods), first_code))

        cdata = bytearray()
        cdata.extend(uleb(0) + uleb(0) + uleb(0) + uleb(len(v_methods)))
        prev_m = 0
        for m_id, n in v_methods:
            cdata.extend(uleb(m_id - prev_m) + uleb(0x0001) + uleb(code_offs[n]))
            prev_m = m_id
        cd_off = section(0x2000, 1, bytes(cdata), align=1)

        struct.pack_into(
            '<8I',
            buf,
            class_defs,
            tidx[b'Lp/ProvProbe;'],
            0x0001,
            tidx[b'Ljava/lang/Object;'],
            0,
            0xFFFFFFFF,
            0,
            cd_off,
            0,
        )
        buf.extend(b'\0' * (-len(buf) % 4))
        map_off = len(buf)
        sections.append((0x1000, 1, map_off))
        buf.extend(struct.pack('<I', len(sections)))
        for k, sz, off in sections:
            buf.extend(struct.pack('<HHII', k, 0, sz, off))
        buf[0:8] = b'dex\n035\0'
        struct.pack_into('<I', buf, 32, len(buf))
        struct.pack_into('<I', buf, 36, 112)
        struct.pack_into('<I', buf, 40, 0x12345678)
        struct.pack_into('<I', buf, 52, map_off)
        struct.pack_into('<II', buf, 56, len(strings), string_ids)
        struct.pack_into('<II', buf, 64, len(type_descs), type_ids)
        struct.pack_into('<II', buf, 72, len(proto_specs), proto_ids)
        struct.pack_into('<II', buf, 80, 0, 0)
        struct.pack_into('<II', buf, 88, len(method_specs), method_ids)
        struct.pack_into('<II', buf, 96, 1, class_defs)
        struct.pack_into('<II', buf, 104, len(buf) - data_off, data_off)
        buf[12:32] = hashlib.sha1(buf[32:]).digest()
        struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(bytes(buf))

            # 1) Faithful Java source -> 0 provenance_shifts
            src_good = t / 'good_src'
            out_good = t / 'good_out'
            src_good.mkdir()
            out_good.mkdir()
            (src_good / 'ProvProbe.java').write_text(
                'package p;\n'
                'public class ProvProbe {\n'
                '    public void ping() {}\n'
                '    public void use(Object o) {}\n'
                '    public void pair(String a, String b) {}\n'
                '    public void mRecvNull() { this.ping(); }\n'
                '    public void mRecvParam(ProvProbe other) { this.ping(); }\n'
                '    public void mArgSwap(String a, String b) { this.pair(a, b); }\n'
                '    public void mCollapsedNull(boolean c) { Object x = c ? new Object() : null; this.use(x); }\n'
                '    public void mSpuriousNull(boolean c) { this.ping(); }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_good), str(src_good / 'ProvProbe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                good_res = compare_invokes(model, out_good)
            finally:
                _reset_util_hooks()
            self.assertEqual(good_res['overload_shifts'], [])
            self.assertEqual(good_res['order_shifts'], [])
            self.assertEqual(good_res['provenance_shifts'], [])

            # 2) Mutated Java source with all 5 provenance bugs (zero overload/order diffs!)
            src_bad = t / 'bad_src'
            out_bad = t / 'bad_out'
            src_bad.mkdir()
            out_bad.mkdir()
            (src_bad / 'ProvProbe.java').write_text(
                'package p;\n'
                'public class ProvProbe {\n'
                '    public void ping() {}\n'
                '    public void use(Object o) {}\n'
                '    public void pair(String a, String b) {}\n'
                '    public void mRecvNull() { ((ProvProbe) null).ping(); }\n'
                '    public void mRecvParam(ProvProbe other) { other.ping(); }\n'
                '    public void mArgSwap(String a, String b) { this.pair(b, a); }\n'
                '    public void mCollapsedNull(boolean c) { Object x = c ? new Object() : null; this.use(null); }\n'
                '    public void mSpuriousNull(boolean c) { ProvProbe r = c ? this : null; r.ping(); }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_bad), str(src_bad / 'ProvProbe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                bad_res = compare_invokes(model, out_bad)
            finally:
                _reset_util_hooks()
            self.assertEqual(bad_res['overload_shifts'], [])
            self.assertEqual(bad_res['order_shifts'], [])
            by_method = {m_n: detail for _, m_n, _, _, detail in bad_res['provenance_shifts']}
            self.assertEqual(
                set(by_method),
                {'mRecvNull', 'mRecvParam', 'mArgSwap', 'mCollapsedNull', 'mSpuriousNull'},
            )
            self.assertEqual(by_method['mRecvNull'][:2], ('disjoint', 'receiver'))
            self.assertEqual(by_method['mRecvParam'][:2], ('disjoint', 'receiver'))
            self.assertEqual(by_method['mArgSwap'][:2], ('disjoint', 'arg#0'))
            self.assertEqual(by_method['mCollapsedNull'][0], 'collapsed_to_null')
            self.assertEqual(by_method['mSpuriousNull'][0], 'spurious_null')

    def test_string_concat_factory_gate_verifies_operand_types_and_recipes(self):
        import struct
        from tests.test_corpus import _build_custom_dex

        def _sb_init_const(c, lit: bytes):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][lit])
                + struct.pack('<BBHH', 0x70, 0x20, m_init, 0x0010)
            )

        def _sb_tostr_ret(c):
            m_ts = c['m'][(b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ())]
            return struct.pack('<BBHH', 0x6E, 0x10, m_ts, 0x0000) + b'\x0c\x00\x11\x00'

        # 1) mCharAsInt(char p2): new StringBuilder("v=").append((int) p2).toString()
        def fn_char_as_int(c):
            m_app_i = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            return _sb_init_const(c, b'v=') + struct.pack('<BBHH', 0x6E, 0x20, m_app_i, 0x0020) + _sb_tostr_ret(c)

        # 2) mByteShort(byte p2, short p3): new StringBuilder("bs=").append((int)p2).append("\x01").append((int)p3).toString()
        def fn_byte_short(c):
            m_app_i = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            m_app_s = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            return (
                _sb_init_const(c, b'bs=')
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_i, 0x0020)
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'\x01'])
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_s, 0x0010)
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_i, 0x0030)
                + _sb_tostr_ret(c)
            )

        # 3) mBool(boolean p2): new StringBuilder("z=").append(p2).toString()
        def fn_bool(c):
            m_app_z = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Z',))]
            return _sb_init_const(c, b'z=') + struct.pack('<BBHH', 0x6E, 0x20, m_app_z, 0x0020) + _sb_tostr_ret(c)

        # 4) mCharArr(char[] p2): new StringBuilder("ca=").append(p2).toString()
        def fn_char_arr(c):
            m_app_ca = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'[C',))]
            return _sb_init_const(c, b'ca=') + struct.pack('<BBHH', 0x6E, 0x20, m_app_ca, 0x0020) + _sb_tostr_ret(c)

        # 5) mSubSeq(CharSequence p2): new StringBuilder().append(p2, 0, 1).toString()
        def fn_subseq(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init0 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            m_app_cs = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/CharSequence;', b'I', b'I'))]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x10, m_init0, 0x0000)
                + b'\x12\x01\x12\x12'  # v1=0, v2=1; param cs is v3
                + struct.pack('<BBHH', 0x6E, 0x40, m_app_cs, 0x2130)
                + _sb_tostr_ret(c)
            )

        # 6) mCapInit(int p2, String p3): new StringBuilder(p2).append(p3).toString()
        def fn_cap_init(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_initi = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',))]
            m_app_s = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x20, m_initi, 0x0020)
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_s, 0x0030)
                + _sb_tostr_ret(c)
            )

        # 7) mDynStrInit(String p2, int p3): new StringBuilder(p2).append(p3).toString()
        def fn_dyn_str_init(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_inits = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',))]
            m_app_i = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            return (
                struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x20, m_inits, 0x0020)
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_i, 0x0030)
                + _sb_tostr_ret(c)
            )

        # 8) mRecipe(int p2): new StringBuilder("k=").append(p2).toString()
        def fn_recipe(c):
            m_app_i = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            return _sb_init_const(c, b'k=') + struct.pack('<BBHH', 0x6E, 0x20, m_app_i, 0x0020) + _sb_tostr_ret(c)

        # 9) mCseConst(String p2, int p3): const-string v1, "/"; new StringBuilder().append(v1).append(p3).toString()
        def fn_cse_const(c):
            t_sb = c['t'][b'Ljava/lang/StringBuilder;']
            m_init0 = c['m'][(b'Ljava/lang/StringBuilder;', b'<init>', b'V', ())]
            m_app_s = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',))]
            m_app_i = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',))]
            return (
                struct.pack('<BBH', 0x1A, 0x01, c['s'][b'/'])
                + struct.pack('<BBH', 0x22, 0x00, t_sb)
                + struct.pack('<BBHH', 0x70, 0x10, m_init0, 0x0000)
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_s, 0x0010)
                + struct.pack('<BBHH', 0x6E, 0x20, m_app_i, 0x0030)
                + _sb_tostr_ret(c)
            )

        # 10) mObj(Object p2): new StringBuilder("o=").append(p2).toString() (JDK 15+ javac emits String.valueOf(Object) + indy)
        def fn_obj(c):
            m_app_o = c['m'][(b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/Object;',))]
            return _sb_init_const(c, b'o=') + struct.pack('<BBHH', 0x6E, 0x20, m_app_o, 0x0020) + _sb_tostr_ret(c)

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ConcatProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_strings': [b'v=', b'bs=', b'\x01', b'z=', b'ca=', b'k=', b'/', b'o='],
                    'directs': [
                        (b'mCharAsInt', b'Ljava/lang/String;', (b'C',), 0x0009, (3, 1, 2, fn_char_as_int)),
                        (b'mByteShort', b'Ljava/lang/String;', (b'B', b'S'), 0x0009, (4, 2, 2, fn_byte_short)),
                        (b'mBool', b'Ljava/lang/String;', (b'Z',), 0x0009, (3, 1, 2, fn_bool)),
                        (b'mCharArr', b'Ljava/lang/String;', (b'[C',), 0x0009, (3, 1, 2, fn_char_arr)),
                        (b'mSubSeq', b'Ljava/lang/String;', (b'Ljava/lang/CharSequence;',), 0x0009, (4, 1, 4, fn_subseq)),
                        (b'mCapInit', b'Ljava/lang/String;', (b'I', b'Ljava/lang/String;'), 0x0009, (4, 2, 2, fn_cap_init)),
                        (b'mDynStrInit', b'Ljava/lang/String;', (b'Ljava/lang/String;', b'I'), 0x0009, (4, 2, 2, fn_dyn_str_init)),
                        (b'mRecipe', b'Ljava/lang/String;', (b'I',), 0x0009, (3, 1, 2, fn_recipe)),
                        (b'mCseConst', b'Ljava/lang/String;', (b'Ljava/lang/String;', b'I'), 0x0009, (4, 2, 2, fn_cse_const)),
                        (b'mObj', b'Ljava/lang/String;', (b'Ljava/lang/Object;',), 0x0009, (3, 1, 2, fn_obj)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', ()),
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'I',)),
                (b'Ljava/lang/StringBuilder;', b'<init>', b'V', (b'Ljava/lang/String;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'I',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Z',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'[C',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/String;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/Object;',)),
                (b'Ljava/lang/StringBuilder;', b'append', b'Ljava/lang/StringBuilder;', (b'Ljava/lang/CharSequence;', b'I', b'I')),
                (b'Ljava/lang/StringBuilder;', b'toString', b'Ljava/lang/String;', ()),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(dex_bytes)

            # A) Faithful source (including StringConcatFactory with \u0001 literal -> \x02 bootstrap constant & byte/short -> I)
            src_good = t / 'good_src'
            out_good = t / 'good_out'
            src_good.mkdir()
            out_good.mkdir()
            (src_good / 'ConcatProbe.java').write_text(
                'package p;\n'
                'public class ConcatProbe {\n'
                '    public static String mCharAsInt(char c) { return "v=" + ((int) c); }\n'
                '    public static String mByteShort(byte b, short s) { return "bs=" + b + "\\u0001" + s; }\n'
                '    public static String mBool(boolean z) { return "z=" + z; }\n'
                '    public static String mCharArr(char[] ca) { StringBuilder sb = new StringBuilder("ca="); sb.append(ca); return sb.toString(); }\n'
                '    public static String mSubSeq(CharSequence cs) { StringBuilder sb = new StringBuilder(); sb.append(cs, 0, 1); return sb.toString(); }\n'
                '    public static String mCapInit(int cap, String s) { StringBuilder sb = new StringBuilder(cap); sb.append(s); return sb.toString(); }\n'
                '    public static String mDynStrInit(String s, int x) { StringBuilder sb = new StringBuilder(s); sb.append(x); return sb.toString(); }\n'
                '    public static String mRecipe(int x) { return "k=" + x; }\n'
                '    public static String mCseConst(String unused, int x) { String sep = "/"; return sep + x; }\n'
                '    public static String mObj(Object obj) { return "o=" + obj; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_good), str(src_good / 'ConcatProbe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                good_res = compare_invokes(model, out_good)
            finally:
                _reset_util_hooks()
            self.assertEqual(good_res['overload_shifts'], [])
            self.assertEqual(good_res['missing_or_extra'], [])
            self.assertEqual(good_res['order_shifts'], [])

            # B) Mutated source exercising EVERY former StringConcatFactory blindspot
            src_bad = t / 'bad_src'
            out_bad = t / 'bad_out'
            src_bad.mkdir()
            out_bad.mkdir()
            (src_bad / 'ConcatProbe.java').write_text(
                'package p;\n'
                'public class ConcatProbe {\n'
                '    public static String mCharAsInt(char c) { return "v=" + c; }\n'
                '    public static String mByteShort(byte b, short s) { return "bs=" + b + "\\u0001" + s; }\n'
                '    public static String mBool(boolean z) { return "z=" + (z ? 1 : 0); }\n'
                '    public static String mCharArr(char[] ca) { return "ca=" + ca; }\n'
                '    public static String mSubSeq(CharSequence cs) { return "" + cs; }\n'
                '    public static String mCapInit(int cap, String s) { return "" + s; }\n'
                '    public static String mDynStrInit(String s, int x) { return s + x; }\n'
                '    public static String mRecipe(int x) { return x + "k="; }\n'
                '    public static String mCseConst(String wrongVar, int x) { return wrongVar + x; }\n'
                '    public static String mObj(Object obj) { return obj + "o="; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_bad), str(src_bad / 'ConcatProbe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                bad_res = compare_invokes(model, out_bad)
            finally:
                _reset_util_hooks()
            flagged = {m_n for _, m_n, _, _, _ in bad_res['overload_shifts']} | {
                m_n for _, m_n, _, _, _ in bad_res['missing_or_extra']
            }
            self.assertEqual(
                flagged,
                {'mCharAsInt', 'mBool', 'mCharArr', 'mSubSeq', 'mCapInit', 'mDynStrInit', 'mRecipe', 'mCseConst', 'mObj'},
            )

    def test_mechanical_provenance_and_order_rules_with_negative_counterexamples(self):
        import struct
        from tests.test_corpus import _build_custom_dex

        # M1: mUnary([I p1, int p2): Character.isHighSurrogate((char) p1[0]); System.arraycopy(p1, 0, p1, 0, p1.length)
        def fn_unary(c):
            m_surr = c['m'][(b'Ljava/lang/Character;', b'isHighSurrogate', b'Z', (b'C',))]
            m_ac = c['m'][(b'Ljava/lang/System;', b'arraycopy', b'V', (b'Ljava/lang/Object;', b'I', b'Ljava/lang/Object;', b'I', b'I'))]
            return (
                b'\x12\x00'  # const/4 v0, 0
                + struct.pack('<BBBB', 0x44, 0x01, 0x02, 0x00)  # aget v1, v2(p0), v0
                + b'\x8e\x11'  # int-to-char v1, v1
                + struct.pack('<BBHH', 0x71, 0x10, m_surr, 0x0001)
                + b'\x21\x21'  # array-length v1, v2(p0)
                + struct.pack('<BBHH', 0x71, 0x51, m_ac, 0x0202)  # arraycopy(v2, v0, v2, v0, v1)
                + b'\x0e\x00'
            )

        # M2: mPrimType(int p0): Array.newInstance(int.class, p0) via DEX const-class I
        def fn_prim_type(c):
            m_ni = c['m'][(b'Ljava/lang/reflect/Array;', b'newInstance', b'Ljava/lang/Object;', (b'Ljava/lang/Class;', b'I'))]
            return (
                struct.pack('<BBH', 0x1C, 0x00, c['t'][b'I'])
                + struct.pack('<BBHH', 0x71, 0x20, m_ni, 0x0010)
                + b'\x0c\x00\x11\x00'
            )

        # M3: mBigUnbox(BigInteger p0, BigInteger p1): sinkInt(p0.intValue()) via Number.intValue()
        def fn_big_unbox(c):
            m_iv = c['m'][(b'Ljava/lang/Number;', b'intValue', b'I', ())]
            m_si = c['m'][(b'Lp/MechProbe;', b'sinkInt', b'V', (b'I',))]
            return (
                struct.pack('<BBHH', 0x6E, 0x10, m_iv, 0x0001)  # p0 is v1
                + b'\x0a\x00'
                + struct.pack('<BBHH', 0x71, 0x10, m_si, 0x0000)
                + b'\x0e\x00'
            )

        # M4: mBoolDiamond(Map p0, boolean p1, boolean p2): p0.put("k", Boolean.valueOf(!p1))
        def fn_bool_diamond(c):
            m_bv = c['m'][(b'Ljava/lang/Boolean;', b'valueOf', b'Ljava/lang/Boolean;', (b'Z',))]
            m_put = c['m'][(b'Ljava/util/Map;', b'put', b'Ljava/lang/Object;', (b'Ljava/lang/Object;', b'Ljava/lang/Object;'))]
            return (
                struct.pack('<BBBB', 0xDF, 0x00, 0x03, 0x01)  # xor-int/lit8 v0, v3(p1), 1
                + struct.pack('<BBHH', 0x71, 0x10, m_bv, 0x0000)
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x1A, 0x01, c['s'][b'mBoolDiamond'])
                + struct.pack('<BBHH', 0x72, 0x30, m_put, 0x0012)  # p0 is v2
                + b'\x0e\x00'
            )

        # M6: mCloneOrder(Object[] p0, List p1): p1.getClass(); sinkArr((Object[]) p0.clone())
        def fn_clone_order(c):
            m_cl = c['m'][(b'Ljava/lang/Object;', b'clone', b'Ljava/lang/Object;', ())]
            m_sa = c['m'][(b'Lp/MechProbe;', b'sinkArr', b'V', (b'[Ljava/lang/Object;',))]
            return (
                struct.pack('<BBHH', 0x6E, 0x10, m_cl, 0x0001)  # p0 is v1
                + b'\x0c\x00'
                + struct.pack('<BBH', 0x1F, 0x00, c['t'][b'[Ljava/lang/Object;'])
                + struct.pack('<BBHH', 0x71, 0x10, m_sa, 0x0000)
                + b'\x0e\x00'
            )

        def fn_nop(_c):
            return b'\x0e\x00'

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/MechProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'CUSTOM_TYPE', b'Ljava/lang/Class;', 0x0009)],
                    'directs': [
                        (b'sinkInt', b'V', (b'I',), 0x0009, (1, 1, 0, fn_nop)),
                        (b'sinkArr', b'V', (b'[Ljava/lang/Object;',), 0x0009, (1, 1, 0, fn_nop)),
                        (b'mUnary', b'V', (b'[I', b'I'), 0x0009, (4, 2, 5, fn_unary)),
                        (b'mPrimType', b'Ljava/lang/Object;', (b'I',), 0x0009, (2, 1, 2, fn_prim_type)),
                        (b'mBigUnbox', b'V', (b'Ljava/math/BigInteger;', b'Ljava/math/BigInteger;'), 0x0009, (3, 2, 1, fn_big_unbox)),
                        (b'mBoolDiamond', b'V', (b'Ljava/util/Map;', b'Z', b'Z'), 0x0009, (5, 3, 3, fn_bool_diamond)),
                        (b'mCloneOrder', b'V', (b'[Ljava/lang/Object;', b'Ljava/util/List;'), 0x0009, (3, 2, 1, fn_clone_order)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/lang/Character;', b'isHighSurrogate', b'Z', (b'C',)),
                (b'Ljava/lang/System;', b'arraycopy', b'V', (b'Ljava/lang/Object;', b'I', b'Ljava/lang/Object;', b'I', b'I')),
                (b'Ljava/lang/reflect/Array;', b'newInstance', b'Ljava/lang/Object;', (b'Ljava/lang/Class;', b'I')),
                (b'Ljava/lang/Number;', b'intValue', b'I', ()),
                (b'Ljava/lang/Boolean;', b'valueOf', b'Ljava/lang/Boolean;', (b'Z',)),
                (b'Ljava/util/Map;', b'put', b'Ljava/lang/Object;', (b'Ljava/lang/Object;', b'Ljava/lang/Object;')),
                (b'Ljava/lang/Object;', b'clone', b'Ljava/lang/Object;', ()),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(dex_bytes)

            # A) Faithful source exercising M1, M2, M3, M4, M6 -> 0 shifts across all gates
            src_good = t / 'good_src'
            out_good = t / 'good_out'
            src_good.mkdir()
            out_good.mkdir()
            (src_good / 'MechProbe.java').write_text(
                'package p;\n'
                'import java.lang.reflect.Array;\n'
                'import java.math.BigInteger;\n'
                'import java.util.List;\n'
                'import java.util.Map;\n'
                'public class MechProbe {\n'
                '    public static Class<?> CUSTOM_TYPE;\n'
                '    public static void sinkInt(int v) {}\n'
                '    public static void sinkArr(Object[] a) {}\n'
                '    public static void mUnary(int[] arr, int wrong) {\n'
                '        Character.isHighSurrogate((char) arr[0]);\n'
                '        Object poly = arr;\n'
                '        System.arraycopy(arr, 0, arr, 0, Array.getLength(poly));\n'
                '    }\n'
                '    public static Object mPrimType(int n) { return Array.newInstance(int.class, n); }\n'
                '    public static void mBigUnbox(BigInteger a, BigInteger b) { sinkInt(a.intValue()); }\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public static void mBoolDiamond(Map m, boolean z1, boolean z2) { m.put("mBoolDiamond", !z1); }\n'
                '    public static void mCloneOrder(Object[] arr, List<?> list) {\n'
                '        list.getClass();\n'
                '        sinkArr(arr.clone());\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_good), str(src_good / 'MechProbe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                good_res = compare_invokes(model, out_good)
            finally:
                _reset_util_hooks()
            self.assertEqual(good_res['overload_shifts'], [])
            self.assertEqual(good_res['missing_or_extra'], [])
            self.assertEqual(good_res['order_shifts'], [])
            self.assertEqual(good_res['provenance_shifts'], [])

            # B) Negative counterexamples proving real semantic bugs are NEVER masked by M1..M4, M6
            src_bad = t / 'bad_src'
            out_bad = t / 'bad_out'
            src_bad.mkdir()
            out_bad.mkdir()
            (src_bad / 'MechProbe.java').write_text(
                'package p;\n'
                'import java.lang.reflect.Array;\n'
                'import java.math.BigInteger;\n'
                'import java.util.List;\n'
                'import java.util.Map;\n'
                'public class MechProbe {\n'
                '    public static Class<?> CUSTOM_TYPE;\n'
                '    public static void sinkInt(int v) {}\n'
                '    public static void sinkArr(Object[] a) {}\n'
                '    public static void mUnary(int[] arr, int wrong) {\n'
                '        Character.isHighSurrogate((char) wrong);\n'
                '        System.arraycopy(arr, 0, arr, 0, arr.length);\n'
                '    }\n'
                '    public static Object mPrimType(int n) { return Array.newInstance(CUSTOM_TYPE, n); }\n'
                '    public static void mBigUnbox(BigInteger a, BigInteger b) { sinkInt(b.intValue()); }\n'
                '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                '    public static void mBoolDiamond(Map m, boolean z1, boolean z2) { m.put("mBoolDiamond", false); }\n'
                '    public static void mCloneOrder(Object[] arr, List<?> list) {\n'
                '        sinkArr(arr);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_bad), str(src_bad / 'MechProbe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                bad_res = compare_invokes(model, out_bad)
            finally:
                _reset_util_hooks()
            prov_flagged = {m_n for _, m_n, _, _, _ in bad_res['provenance_shifts']}
            self.assertEqual(prov_flagged, {'mUnary', 'mPrimType', 'mBigUnbox', 'mBoolDiamond'})
            miss_flagged = {m_n for _, m_n, _, _, _ in bad_res['missing_or_extra']}
            self.assertIn('mCloneOrder', miss_flagged)

            # C) Additional M4 negative counterexamples: `!z2` (wrong boolean param) and `null`
            for bad_expr, expected_rhs in [('!z2', ['PARAM#2']), ('null', ['NULL_ZERO'])]:
                tag = 'z2' if bad_expr == '!z2' else 'null'
                src_c = t / f'c_{tag}_src'
                out_c = t / f'c_{tag}_out'
                src_c.mkdir()
                out_c.mkdir()
                (src_c / 'MechProbe.java').write_text(
                    'package p;\n'
                    'import java.util.Map;\n'
                    'public class MechProbe {\n'
                    '    @SuppressWarnings({"unchecked", "rawtypes"})\n'
                    f'    public static void mBoolDiamond(Map m, boolean z1, boolean z2) {{ m.put("mBoolDiamond", {bad_expr}); }}\n'
                    '}\n',
                    encoding='utf-8',
                )
                subprocess.run([JAVAC, '-d', str(out_c), str(src_c / 'MechProbe.java')], check=True)
                model = _load_dex_model(str(dex_path), 'classes.dex')
                try:
                    c_res = compare_invokes(model, out_c)
                finally:
                    _reset_util_hooks()
                self.assertEqual(len(c_res['provenance_shifts']), 1)
                self.assertEqual(c_res['provenance_shifts'][0][4][0], 'disjoint')
                self.assertEqual(c_res['provenance_shifts'][0][4][3], expected_rhs)

    def test_call_result_ordinals_follow_emitted_twins_and_retained_synthetics(self):
        import struct
        from tests.test_corpus import _build_custom_dex

        cls = b'Lp/Reads;'
        obj, string = b'Ljava/lang/Object;', b'Ljava/lang/String;'
        sink = (b'consume', b'V', (obj,))
        twins = [(b'read', string, ()), (b'read', obj, ())]
        overloads = [(b'pick', string, (string,)), (b'pick', obj, (obj,))]

        def body(pair):
            def code(c):
                def call(method, arg=0):
                    count = len(method[2])
                    return struct.pack('<BBHH', 0x71, count << 4, c['m'][(cls, *method)], arg if count else 0)
                return (
                    call(pair[0], 2) + b'\x0c\x00'
                    + call(pair[1], 3) + b'\x0c\x01'
                    + call(sink, 1) + b'\x0e\x00'
                )
            return code

        dex = _build_custom_dex([{
            'desc': cls, 'access': 1, 'super': obj,
            'directs': [
                (*sink, 0x109, None), (*twins[0], 0x109, None), (*twins[1], 0x109, None),
                (*overloads[0], 0x1109, None), (*overloads[1], 0x109, None),
                (b'twin', b'V', (), 9, (2, 0, 1, body(twins))),
                (b'overloaded', b'V', (string, obj), 9, (4, 2, 1, body(overloads))),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            for value, shifts in [('second', set()), ('first', {'twin', 'overloaded'})]:
                src = root / 'Reads.java'
                src.write_text("""
                    package p;
                    public class Reads {
                        static native void consume(Object x);
                        static native String read_11();
                        static native Object read();
                        static native String pick(String s);
                        static native Object pick(Object o);
                        static void twin() {
                            String first = read_11();
                            Object second = read();
                            consume(VALUE);
                        }
                        static void overloaded(String s, Object o) {
                            String first = pick(s);
                            Object second = pick(o);
                            consume(VALUE);
                        }
                    }
                """.replace('VALUE', value), encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    result = compare_invokes(model, root)
                finally:
                    _reset_util_hooks()
                self.assertEqual({r[1] for r in result['provenance_shifts']}, shifts)

    def test_retained_bridge_uses_one_spelling_across_concrete_receivers(self):
        import struct
        from tests.test_corpus import _build_custom_dex

        obj = b'Ljava/lang/Object;'
        base, left, right, reader = (b'Lp/' + n + b';' for n in (b'Base', b'Left', b'Right', b'Reader'))
        read = (b'read', obj, ())
        sink = (b'consume', b'V', (obj,))

        def code(c):
            def call(owner, reg, dest):
                return struct.pack('<BBHHBB', 0x6e, 0x10, c['m'][(owner, *read)], reg, 0x0c, dest)

            return (
                call(base, 2, 0) + call(base, 3, 1)
                + call(reader, 4, 0) + call(reader, 4, 1)
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][(reader, *sink)], 1)
                + b'\x0e\x00'
            )

        dex = _build_custom_dex([
            {'desc': base, 'access': 1, 'super': obj, 'virtuals': [(*read, 0x1141, None)]},
            {'desc': left, 'access': 1, 'super': base},
            {'desc': right, 'access': 1, 'super': base},
            {'desc': reader, 'access': 1, 'super': obj, 'virtuals': [(*read, 0x101, None)],
             'directs': [(*sink, 0x109, None),
                         (b'run', b'V', (left, right, reader), 9, (5, 3, 1, code))]},
        ])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            for value, expected in [('second', []), ('first', ['run'])]:
                src = root / 'Reader.java'
                src.write_text("""
                    package p;
                    class Base { public native Object read(); }
                    class Left extends Base {}
                    class Right extends Base {}
                    class Reader {
                        public native Object read();
                        static native void consume(Object x);
                        static void run(Left l, Right r, Reader x) {
                            l.read();
                            r.read();
                            Object first = x.read();
                            Object second = x.read();
                            consume(VALUE);
                        }
                    }
                """.replace('VALUE', value), encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    result = compare_invokes(model, root)
                finally:
                    _reset_util_hooks()
                self.assertEqual([r[1] for r in result['provenance_shifts']], expected)

    def test_handler_can_only_reuse_a_flag_preserved_throughout_the_try(self):
        from droidasc.gates.invoke_check import _dex_reaching_bit

        # v0 = 1; try { sget vX, field; } catch (...) { ... }
        blocks = [[(0, 1, 0, 0x12)], [(1, 3, 2, 0x60)], [(3, 4, 6, 0x0D)]]
        preds = {0: set(), 1: {0}, 2: set()}
        for dst, expected in [(3, 1), (0, None)]:
            buf = bytes((0x12, 0x10, 0x60, dst, 0, 0, 0x0D, 1))
            bit = _dex_reaching_bit(buf, blocks, preds, {2: [(1, 3)]}, {2}, 0)
            self.assertEqual(bit, expected)

    def test_conditional_null_assignment_is_not_a_boolean_arm(self):
        import struct
        from tests.test_corpus import _build_custom_dex

        owner = b'Lp/Flags;'
        obj = b'Ljava/lang/Object;'
        sink = (b'consume', b'V', (obj,))

        def body(c):
            # Skip a single zero store using a goto, as in Clash
            # MenuItemWrapperICS.setActionProvider. The previous value
            # is a reference unrelated to the object being tested.
            return (b'\x38\x01\x03\x00\x28\x02\x12\x00'
                    + struct.pack('<BBHH', 0x71, 0x10, c['m'][(owner, *sink)], 0)
                    + b'\x0e\x00')

        names = ('same', 'dropped', 'other', 'tested')
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': obj,
            'directs': [(*sink, 0x109, None)] + [
                (name.encode(), b'V', (obj, obj, obj), 9, (3, 3, 1, body))
                for name in names
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            src = root / 'Flags.java'
            src.write_text("""
                package p;
                class Flags {
                    static native void consume(Object arg);
                    static void same(Object a, Object b, Object c) {
                        if (b == null) a = null;
                        consume(a);
                    }
                    static void dropped(Object a, Object b, Object c) { consume(null); }
                    static void other(Object a, Object b, Object c) { consume(c); }
                    static void tested(Object a, Object b, Object c) { consume(b); }
                }
            """, encoding='utf-8')
            subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
            model = _load_dex_model(str(dex_file), 'classes.dex')
            try:
                result = compare_invokes(model, root)
            finally:
                _reset_util_hooks()
            self.assertEqual({r[1] for r in result['provenance_shifts']}, {'dropped', 'other', 'tested'})

    def test_copied_boolean_arms_require_the_same_reaching_bit_on_every_path(self):
        import struct
        from tests.test_corpus import _build_custom_dex

        cls = b'Lp/Flags;'
        obj = b'Ljava/lang/Object;'
        sink = (b'consume', b'V', (b'Z',))

        def body(mode):
            def code(c):
                # v0 = 0, v1 = 1. The operand of the first arm can instead
                # be a parameter, including via just one of its predecessors.
                prefix = b'\x12\x00\x12\x11'
                if mode == 'rewrite':
                    prefix += b'\x01\x41'
                if mode == 'merge':
                    prefix += b'\x38\x05\x03\x00\x01\x41'
                tail = struct.pack('<BBHH', 0x71, 0x10, c['m'][(cls, *sink)], 2)
                return (
                    prefix
                    + (b'\x39\x03\x03\x00\x28\x04' if mode == 'jump' else b'\x38\x03\x05\x00')
                    + b'\x02\x02\x01\x00'       # move/from16 v2, v1
                    + b'\x28\x02\x01\x02'       # goto :join; move v2, v0
                    + b'\xdf\x02\x02\x01'       # xor-int/lit8 v2, v2, 1
                    + tail + b'\x0e\x00'
                )
            return code

        variants = ('bits', 'jump', 'rewrite', 'merge')
        dex = _build_custom_dex([{
            'desc': cls, 'access': 1, 'super': obj,
            'directs': [(*sink, 0x109, None)] + [
                (name.encode(), b'V', (b'Z', b'Z', b'Z'), 9, (6, 3, 1, body(name)))
                for name in variants
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dex_file = root / 'classes.dex'
            dex_file.write_bytes(dex)
            for pred, expected in [('a', {'rewrite', 'merge'}), ('c', set(variants))]:
                src = root / 'Flags.java'
                src.write_text('package p; class Flags { static native void consume(boolean arg);'
                               + ''.join('static void %s(boolean a, boolean b, boolean c) { consume(!%s); }'
                                         % (method, pred) for method in variants) + '}', encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
                model = _load_dex_model(str(dex_file), 'classes.dex')
                try:
                    result = compare_invokes(model, root)
                finally:
                    _reset_util_hooks()
                self.assertEqual({r[1] for r in result['provenance_shifts']}, expected)

    def test_definition_site_provenance_and_bipartite_multi_call_arg_matching(self):
        import struct
        from tests.test_corpus import _build_custom_dex

        # Item 1: fine-grained IFIELD, CALL_RET (including same-callee ordinal #0 vs #1),
        # depth-2 COMPUTED, and 1-to-1 bipartite call-site argument tuple matching.
        def fn_src_a(_c):
            return b'\x12\x10\x0f\x00'

        def fn_src_b(_c):
            return b'\x12\x20\x0f\x00'

        def fn_read_next(_c):
            return b'\x12\x30\x0f\x00'

        def fn_sink_pair(_c):
            return b'\x0e\x00'

        def fn_log_val(_c):
            return b'\x0e\x00'

        def fn_fields(c):
            f_fx = c['f'][(b'Lp/FineProv;', b'fx', b'I')]
            f_fy = c['f'][(b'Lp/FineProv;', b'fy', b'I')]
            m_sink = c['m'][(b'Lp/FineProv;', b'sinkPair', b'V', (b'I', b'I'))]
            return (
                struct.pack('<BBH', 0x52, 0x20, f_fx)               # iget v0, v2(this), fx
                + struct.pack('<BBH', 0x52, 0x21, f_fy)             # iget v1, v2(this), fy
                + struct.pack('<BBHH', 0x71, 0x20, m_sink, 0x0010)  # sinkPair(v0, v1)
                + b'\x0e\x00'
            )

        def fn_calls(c):
            m_a = c['m'][(b'Lp/FineProv;', b'srcA', b'I', ())]
            m_b = c['m'][(b'Lp/FineProv;', b'srcB', b'I', ())]
            m_sink = c['m'][(b'Lp/FineProv;', b'sinkPair', b'V', (b'I', b'I'))]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_a, 0)
                + b'\x0a\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_b, 0)
                + b'\x0a\x01'
                + struct.pack('<BBHH', 0x71, 0x20, m_sink, 0x0010)
                + b'\x0e\x00'
            )

        def fn_same_callee_ord(c):
            m_rn = c['m'][(b'Lp/FineProv;', b'readNext', b'I', ())]
            m_sink = c['m'][(b'Lp/FineProv;', b'sinkPair', b'V', (b'I', b'I'))]
            return (
                struct.pack('<BBHH', 0x71, 0x00, m_rn, 0)
                + b'\x0a\x00'
                + struct.pack('<BBHH', 0x71, 0x00, m_rn, 0)
                + b'\x0a\x01'
                + struct.pack('<BBHH', 0x71, 0x20, m_sink, 0x0010)
                + b'\x0e\x00'
            )

        def fn_two_logs(c):
            f_fx = c['f'][(b'Lp/FineProv;', b'fx', b'I')]
            f_fy = c['f'][(b'Lp/FineProv;', b'fy', b'I')]
            m_log = c['m'][(b'Lp/FineProv;', b'logVal', b'V', (b'I',))]
            return (
                struct.pack('<BBH', 0x52, 0x10, f_fx)
                + struct.pack('<BBHH', 0x71, 0x10, m_log, 0x0000)
                + struct.pack('<BBH', 0x52, 0x10, f_fy)
                + struct.pack('<BBHH', 0x71, 0x10, m_log, 0x0000)
                + b'\x0e\x00'
            )

        def fn_computed(c):
            m_sink = c['m'][(b'Lp/FineProv;', b'sinkPair', b'V', (b'I', b'I'))]
            # p0=v2(a), p1=v3(b), p2=v4(c): v0 = a + b, v1 = a * c, sinkPair(v0, v1)
            return (
                struct.pack('<BBBB', 0x90, 0, 2, 3)
                + struct.pack('<BBBB', 0x92, 1, 2, 4)
                + struct.pack('<BBHH', 0x71, 0x20, m_sink, 0x0010)
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/FineProv;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [
                        (b'fx', b'I', 0x0001),
                        (b'fy', b'I', 0x0001),
                    ],
                    'directs': [
                        (b'srcA', b'I', (), 0x0009, (1, 0, 0, fn_src_a)),
                        (b'srcB', b'I', (), 0x0009, (1, 0, 0, fn_src_b)),
                        (b'readNext', b'I', (), 0x0009, (1, 0, 0, fn_read_next)),
                        (b'sinkPair', b'V', (b'I', b'I'), 0x0009, (2, 2, 0, fn_sink_pair)),
                        (b'logVal', b'V', (b'I',), 0x0009, (1, 1, 0, fn_log_val)),
                        (b'mComputed', b'V', (b'I', b'I', b'I'), 0x0009, (5, 3, 2, fn_computed)),
                    ],
                    'virtuals': [
                        (b'mFields', b'V', (), 0x0001, (3, 1, 2, fn_fields)),
                        (b'mCalls', b'V', (), 0x0001, (3, 1, 2, fn_calls)),
                        (b'mSameOrd', b'V', (), 0x0001, (3, 1, 2, fn_same_callee_ord)),
                        (b'mTwoLogs', b'V', (), 0x0001, (2, 1, 1, fn_two_logs)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)

            src_ok = t / 'ok_src'
            out_ok = t / 'ok_out'
            src_ok.mkdir()
            out_ok.mkdir()
            (src_ok / 'FineProv.java').write_text(
                'package p;\n'
                'public class FineProv {\n'
                '    public int fx;\n'
                '    public int fy;\n'
                '    public static int srcA() { return 1; }\n'
                '    public static int srcB() { return 2; }\n'
                '    public static int readNext() { return 3; }\n'
                '    public static void sinkPair(int x, int y) {}\n'
                '    public static void logVal(int x) {}\n'
                '    public static void mComputed(int a, int b, int c) { sinkPair(a + b, a * c); }\n'
                '    public void mFields() { sinkPair(this.fx, this.fy); }\n'
                '    public void mCalls() { sinkPair(srcA(), srcB()); }\n'
                '    public void mSameOrd() { int x = readNext(); int y = readNext(); sinkPair(x, y); }\n'
                '    public void mTwoLogs() { logVal(this.fx); logVal(this.fy); }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_ok), str(src_ok / 'FineProv.java')], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                ok_res = compare_invokes(model, out_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['provenance_shifts'], [])

            src_bad = t / 'bad_src'
            out_bad = t / 'bad_out'
            src_bad.mkdir()
            out_bad.mkdir()
            (src_bad / 'FineProv.java').write_text(
                'package p;\n'
                'public class FineProv {\n'
                '    public int fx;\n'
                '    public int fy;\n'
                '    public static int srcA() { return 1; }\n'
                '    public static int srcB() { return 2; }\n'
                '    public static int readNext() { return 3; }\n'
                '    public static void sinkPair(int x, int y) {}\n'
                '    public static void logVal(int x) {}\n'
                '    public static void mComputed(int a, int b, int c) { sinkPair(a * c, a + b); }\n'
                '    public void mFields() { sinkPair(this.fy, this.fx); }\n'
                '    public void mCalls() { sinkPair(srcB(), srcA()); }\n'
                '    public void mSameOrd() { int x = readNext(); int y = readNext(); sinkPair(y, x); }\n'
                '    public void mTwoLogs() { logVal(this.fx); logVal(this.fx); }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(out_bad), str(src_bad / 'FineProv.java')], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                bad_res = compare_invokes(model, out_bad)
            finally:
                _reset_util_hooks()
            flagged = {m_n for _, m_n, _, _, _ in bad_res['provenance_shifts']}
            self.assertEqual(flagged, {'mComputed', 'mFields', 'mCalls', 'mSameOrd', 'mTwoLogs'})

    def test_integer_add_zero_keeps_the_original_call_argument(self):
        import struct
        from test_corpus import _build_custom_dex

        owner = b'Lp/Offset;'
        sink = owner, b'sink', b'V', (b'I',)
        # v2=x and v3=y. The first two additions have literal operands.
        # The others read a zero register (on either side, including /2addr).
        add = {
            'small': b'\xd8\x00\x02\x00',
            'wideLiteral': b'\xd0\x20\x00\x00',
            'pair': b'\x12\x01\x90\x00\x01\x02',
            'inPlace': b'\x12\x00\xb0\x20',
            'merged': b'\xd8\x00\x02\x00',
        }

        as_float = owner, b'sinkFloat', b'V', (b'F',)

        def body(ops, dest=sink):
            return lambda c: ops + struct.pack('<BBHH', 0x71, 0x10, c['m'][dest], 0) + b'\x0e\x00'

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'sink', b'V', (b'I',), 0x109, None),
                (b'sinkFloat', b'V', (b'F',), 0x109, None),
                (b'signed', b'V', (b'F',), 9, (1, 1, 1, body(b'', as_float))),
            ] + [
                (name.encode(), b'V', (b'I', b'I'), 9, (4, 2, 1, body(code)))
                for name, code in add.items()
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'Offset.java'
            target = root / 'classes.dex'
            target.write_bytes(dex)
            for expressions, changed in (
                (('x + 0', 'x + 0', '0 + x', 'x', 'x + 0'), False),
                (('y + 0', 'x + 1', 'x + y', 'x + (y == 0 ? 0 : 1)', 'x + (y < 0 ? 0 : y)'), True),
            ):
                methods = [
                    f'static void {name}(int x, int y) {{ sink({expr}); }}'
                    for name, expr in zip(add, expressions)
                ]
                # Adding +0.0f changes the sign of -0.0f.
                methods.append('static native void sinkFloat(float a);')
                arg = 'x + 0.0f' if changed else 'x'
                methods.append(f'static void signed(float x) {{ sinkFloat({arg}); }}')
                source.write_text(
                    'package p; public class Offset { static native void sink(int a);\n'
                    + '\n'.join(methods) + '\n}\n', encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(source)], check=True)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    result = compare_invokes(model, root)
                finally:
                    _reset_util_hooks()
                shifts = result['provenance_shifts']
                self.assertEqual({r[1] for r in shifts}, (set(add) | {'signed'}) if changed else set(), shifts)

    def test_add_zero_requires_a_literal_on_every_incoming_edge(self):
        import struct
        from test_corpus import _build_custom_dex

        owner = b'Lp/JoinOffset;'
        sink = owner, b'sink', b'V', (b'I',)

        # v2=x and v3=y. Both v0 and v1 are zero before the branch.
        # One arm skips the move into v0, the other copies either 0 or y.
        def code(src, add):
            return lambda c: (
                b'\x12\x00\x12\x01\x38\x03\x03\x00'
                + bytes((0x01, src << 4)) + add
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 0) + b'\x0e\x00'
            )

        cases = {
            'pair': code(1, b'\x90\x00\x02\x00'),
            'update': code(1, b'\xb0\x20'),
            'changed': code(3, b'\x90\x00\x02\x00'),
            'changedUpdate': code(3, b'\xb0\x20'),
        }
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'sink', b'V', (b'I',), 0x109, None)] + [
                (name.encode(), b'V', (b'I', b'I'), 9, (4, 2, 1, body))
                for name, body in cases.items()
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'classes.dex'
            path.write_bytes(dex)
            java = root / 'JoinOffset.java'
            java.write_text(
                'package p; public class JoinOffset { static native void sink(int a);\n'
                + '\n'.join(f'static void {name}(int x, int y) {{ sink(x); }}' for name in cases)
                + '\n}\n', encoding='utf-8')
            subprocess.run([JAVAC, '-d', str(root), str(java)], check=True)
            model = _load_dex_model(str(path), 'classes.dex')
            try:
                shifts = compare_invokes(model, root)['provenance_shifts']
            finally:
                _reset_util_hooks()
            self.assertEqual({r[1] for r in shifts}, {'changed', 'changedUpdate'}, shifts)

    def test_left_zero_must_still_be_on_the_stack_after_a_call(self):
        import struct
        from test_corpus import _build_custom_dex

        owner = b'Lp/StackOffset;'
        top = owner, b'top', b'I', (b'I', b'I')
        sink = owner, b'sink', b'V', (b'I',)

        def body(c):
            return (
                b'\x12\x00\x28\x01'  # v0 = 0 in the preceding block
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][top], 0x32)
                + b'\x0a\x01\xb0\x10'  # v1 = top(x, y), v0 += v1
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 0) + b'\x0e\x00'
            )

        calls = {
            'nested': 'sink(0 + top(x, y));',
            'nonzero': 'sink(1 + top(x, y));',
            'reused': 'int z = 0; z = y; sink(z + top(x, y));',
        }
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'top', b'I', (b'I', b'I'), 0x109, None),
                (b'sink', b'V', (b'I',), 0x109, None),
            ] + [(name.encode(), b'V', (b'I', b'I'), 9, (4, 2, 2, body)) for name in calls],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / 'classes.dex'
            path.write_bytes(dex)
            src = root / 'StackOffset.java'
            src.write_text(
                'package p; public class StackOffset { static native int top(int x, int y);\n'
                'static native void sink(int a);\n'
                + '\n'.join(f'static void {name}(int x, int y) {{ {call} }}' for name, call in calls.items())
                + '\n}\n', encoding='utf-8')
            subprocess.run([JAVAC, '-d', str(root), str(src)], check=True)
            model = _load_dex_model(str(path), 'classes.dex')
            try:
                shifts = compare_invokes(model, root)['provenance_shifts']
            finally:
                _reset_util_hooks()
            self.assertEqual({r[1] for r in shifts}, {'nonzero', 'reused'}, shifts)

    def test_zero_initialized_loop_counter_is_not_the_current_input(self):
        import struct
        from test_corpus import _build_custom_dex

        owner = b'Lp/Counter;'
        read = owner, b'read', b'I', ()
        sink = owner, b'sink', b'V', (b'I',)

        def loop(c):
            return (
                b'\x12\x00'                                    # 0 total = 0
                + struct.pack('<BBHH', 0x71, 0, c['m'][read], 0)
                + b'\x0a\x01\x3a\x01\x07\x00'                  # 4 n = read(), 5 if n < 0 goto 12
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 1)
                + b'\xb0\x10\x28\xf6\x0e\x00'                  # 10 total += n, 11 goto 1, 12 return
            )

        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'read', b'I', (), 0x109, None),
                (b'sink', b'V', (b'I',), 0x109, None),
                (b'loop', b'V', (), 9, (2, 0, 1, loop)),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'Counter.java'
            target = root / 'classes.dex'
            target.write_bytes(dex)
            for arg in ('n', 'total'):
                source.write_text(f"""
                    package p;
                    public class Counter {{
                        static native int read();
                        static native void sink(int n);
                        static void loop() {{
                            int total = 0;
                            while (true) {{
                                int n = read();
                                if (n < 0) return;
                                sink({arg});
                                total += n;
                            }}
                        }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(source)], check=True)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    shifts = compare_invokes(model, root)['provenance_shifts']
                finally:
                    _reset_util_hooks()
                self.assertEqual([r[1] for r in shifts], ['loop'] if arg == 'total' else [], shifts)

    def test_signed_long_comparison_keeps_both_operand_sources(self):
        import struct
        from test_corpus import _build_custom_dex

        owner = b'Lp/Compare;'
        compare = (b'Ljava/lang/Long;', b'compare', b'I', (b'J', b'J'))
        sink = (owner, b'sink', b'V', (b'I',))

        def body(kind):
            def code(c):
                # v1:v2=x, v3:v4=y, v5:v6=z. The comparison writes v0.
                ops = b'\x31\x00\x01\x03'
                if kind == 'explicit':
                    ops = struct.pack('<BBHH', 0x71, 0x40, c['m'][compare], 0x4321) + b'\x0a\x00'
                if kind == 'nested':
                    ops += b'\xd9\x00\x00\x0e'  # rsub-int/lit8 v0, v0, 14
                if kind == 'againstZero':
                    ops = b'\x16\x03\x00\x00' + ops
                return ops + struct.pack('<BBHH', 0x71, 0x10, c['m'][sink], 0) + b'\x0e\x00'
            return code

        alternatives = {
            'direct': ('Long.compare(x, y)', 'Long.compare(y, x)'),
            'nested': ('14 - Long.compare(x, y)', '14 - Long.compare(x, z)'),
            'explicit': ('Long.compare(x, y)', 'Long.compare(x, z)'),
            'unsigned': ('Long.compare(x, y)', 'Long.compareUnsigned(x, y)'),
            'againstZero': ('Long.compare(x, 0L)', 'Long.compare(x, 1L)'),
        }
        dex = _build_custom_dex([{
            'desc': owner, 'access': 1, 'super': b'Ljava/lang/Object;',
            'directs': [(b'sink', b'V', (b'I',), 0x109, None)] + [
                (name.encode(), b'V', (b'J', b'J', b'J'), 9, (7, 6, 4, body(name)))
                for name in alternatives
            ],
        }], extra_methods=[compare])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / 'Compare.java'
            target = root / 'classes.dex'
            target.write_bytes(dex)
            for changed in (0, 1):
                methods = [
                    f'static void {name}(long x, long y, long z) {{ sink({values[changed]}); }}'
                    for name, values in alternatives.items()
                ]
                source.write_text(
                    'package p; public class Compare { static native void sink(int a);\n'
                    + '\n'.join(methods) + '\n}\n', encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(source)], check=True)
                model = _load_dex_model(str(target), 'classes.dex')
                try:
                    result = compare_invokes(model, root)
                finally:
                    _reset_util_hooks()
                shifts = result['provenance_shifts']
                expected = set(alternatives) - {'unsigned'} if changed else set()
                self.assertEqual({r[1] for r in shifts}, expected, shifts)
                missing = result['missing_or_extra']
                self.assertEqual({r[1] for r in missing}, {'unsigned'} if changed else set(), missing)

    def test_repeated_long_comparisons_reach_a_bounded_summary(self):
        from droidasc.gates.invoke_check import _long_compare_result

        # A loop can widen a result to long and feed the next comparison.
        x = frozenset({('PARAM', 0)})
        y = frozenset({('PARAM', 1)})
        first = _long_compare_result(x, y)
        self.assertNotEqual(first, _long_compare_result(y, x))
        second = _long_compare_result(first, y)
        self.assertNotEqual(first, second)
        self.assertEqual(second, _long_compare_result(second, y))

    def test_long_bitwise_not_and_const_expr_subhead_with_counterexamples(self):
        """Gate 3 matches DEX `not-long` (`~x`) against javac `ldc2_w -1L; lxor` and DEX un-folded `(0 + 1)` index against `buf[1]`, while rejecting `x ^ 2L` and `buf[dynIdx]`."""
        import struct
        from test_corpus import _build_custom_dex

        def fn_nop(_c):
            return b'\x0e\x00'

        def fn_long_not_and_const_idx(c):
            m_sink = c['m'][(b'Lp/NotProbe;', b'sink', b'V', (b'J', b'B'))]
            # regs=6, ins=4 -> v2..v3 = x(J), v4 = buf([B), v5 = dynIdx(I)
            # v0..v1 = ~x (`not-long v0, v2`); v2 = 0 + 1 (`const/4 v2, 0; add-int/lit8 v2, v2, 1`); v2 = buf[v2]
            return (
                b'\x7e\x20'                                  # not-long v0, v2
                + b'\x12\x02'                                # const/4 v2, 0
                + struct.pack('<BBBB', 0xD8, 2, 2, 1)        # add-int/lit8 v2, v2, 1
                + struct.pack('<BBBB', 0x48, 2, 4, 2)        # aget-byte v2, v4(buf), v2
                + struct.pack('<BBHH', 0x71, 0x30, m_sink, 0x0210)  # invoke-static sink(v0,v1,v2)
                + b'\x0e\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/NotProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'sink', b'V', (b'J', b'B'), 0x0009, (1, 3, 0, fn_nop)),
                        (b'probe', b'V', (b'J', b'[B', b'I'), 0x0009, (6, 4, 3, fn_long_not_and_const_idx)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)

            for sub_nm, expr_s, expected in (
                ('ok', 'sink(~x, buf[0 + 1]);', set()),
                ('bad_xor', 'sink(x ^ 2L, buf[1]);', {'probe'}),
                ('bad_idx', 'sink(~x, buf[dynIdx + 1]);', {'probe'}),
            ):
                sdir = t / f'{sub_nm}_src'
                odir = t / f'{sub_nm}_out'
                sdir.mkdir()
                odir.mkdir()
                (sdir / 'NotProbe.java').write_text(
                    'package p;\n'
                    'public class NotProbe {\n'
                    '    public static void sink(long a, byte b) {}\n'
                    f'    public static void probe(long x, byte[] buf, int dynIdx) {{ {expr_s} }}\n'
                    '}\n',
                    encoding='utf-8',
                )
                subprocess.run([JAVAC, '-d', str(odir), str(sdir / 'NotProbe.java')], check=True)
                model = _load_dex_model(str(dex_p), 'classes.dex')
                try:
                    res = compare_invokes(model, odir)
                finally:
                    _reset_util_hooks()
                self.assertEqual({m_n for _, m_n, _, _, _ in res['provenance_shifts']}, expected, sub_nm)

    def test_compile_clean_sources_recovers_collateral_files_past_poison_pills(self):
        """A Phase-2 failing poison-pill file in a batch must not suppress `.class` output for clean siblings."""
        from droidasc.gates.invoke_check import compile_clean_sources

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            src = work / 'src' / 'p'
            src.mkdir(parents=True)
            stubs = work / 'stubs'
            stubs.mkdir()
            out = work / 'classes'

            # 70 clean files (> old 64-file fallback cap) + 2 poison-pill files in the same chunk.
            clean_paths = []
            for i in range(70):
                fp = src / f'Good{i}.java'
                fp.write_text(f'package p; public class Good{i} {{ public int v() {{ return {i}; }} }}\n', encoding='utf-8')
                clean_paths.append(str(fp))
            for i in range(2):
                fp = src / f'Poison{i}.java'
                fp.write_text(
                    f'package p; public class Poison{i} {{ public int bad() {{ return missingSym{i}; }} }}\n',
                    encoding='utf-8',
                )
                clean_paths.append(str(fp))

            compiled, missing = compile_clean_sources(
                JAVAC, work / 'src', clean_paths, stubs, '', out, work, jobs=1,
            )
            self.assertEqual(compiled, 70)
            self.assertEqual(sorted(missing), ['p/Poison0.class', 'p/Poison1.class'])
            for i in range(70):
                self.assertTrue((out / 'p' / f'Good{i}.class').exists())

    def test_same_sig_literal_order_and_explicit_stringbuilder_order(self):
        """Gate 2 catches swapping repeated same-signature calls/aputs with distinct literal
        arguments and explicit StringBuilder append/toString swaps while preserving 0 FPs."""
        import os
        import shutil
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, compare_invokes

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache' / 'asc-tools' / 'r8-8.7.18.jar')
        if not os.path.isfile(r8_jar) or not shutil.which('javac'):
            self.skipTest('javac or R8_JAR not available')

        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            src_d = work / 'src' / 'p'
            cls_d = work / 'cls'
            dex_d = work / 'dex'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            dex_d.mkdir()
            orig_java = (
                'package p;\n'
                'public class LitOrderProbe {\n'
                '    public void set(int k, int v) {}\n'
                '    public void bindLong(int idx, long v) {}\n'
                '    public void twoSets() { set(12, 0); set(13, 0); }\n'
                '    public void twoBinds(long a, long b) { bindLong(9, a); bindLong(10, b); }\n'
                '    public void twoAputs(int[] arr) { arr[48] = 551; arr[69] = 550; }\n'
                '    public String sbSwap(String a) {\n'
                '        StringBuilder sb = new StringBuilder();\n'
                '        sb.append("[");\n'
                '        sb.append(a);\n'
                '        return sb.toString();\n'
                '    }\n'
                '    public String sbAppendToString(String a) {\n'
                '        StringBuilder sb = new StringBuilder();\n'
                '        sb.append(a);\n'
                '        String res = sb.toString();\n'
                '        return res;\n'
                '    }\n'
                '}\n'
            )
            (src_d / 'LitOrderProbe.java').write_text(orig_java, encoding='utf-8')
            subprocess.run([JAVAC, '--release', '17', '-d', str(cls_d), str(src_d / 'LitOrderProbe.java')], check=True)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(dex_d),
                 str(cls_d / 'p' / 'LitOrderProbe.class')],
                check=True,
            )
            dp = dex_d / 'classes.dex'

            # 1) Faithful Java -> 0 order shifts
            s_ok = work / 'ok_src' / 'p'
            o_ok = work / 'ok_out'
            s_ok.mkdir(parents=True)
            o_ok.mkdir()
            (s_ok / 'LitOrderProbe.java').write_text(orig_java, encoding='utf-8')
            subprocess.run([JAVAC, '--release', '17', '-d', str(o_ok), str(s_ok / 'LitOrderProbe.java')], check=True)
            m1 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_ok = compare_invokes(m1, o_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(r_ok['order_shifts'], [], r_ok['order_shifts'])

            # 2) Swapped Java -> ALL FIVE methods must be flagged!
            bad_java = (
                'package p;\n'
                'public class LitOrderProbe {\n'
                '    public void set(int k, int v) {}\n'
                '    public void bindLong(int idx, long v) {}\n'
                '    public void twoSets() { set(13, 0); set(12, 0); }\n'
                '    public void twoBinds(long a, long b) { bindLong(10, b); bindLong(9, a); }\n'
                '    public void twoAputs(int[] arr) { arr[69] = 550; arr[48] = 551; }\n'
                '    public String sbSwap(String a) {\n'
                '        StringBuilder sb = new StringBuilder();\n'
                '        sb.append(a);\n'
                '        sb.append("[");\n'
                '        return sb.toString();\n'
                '    }\n'
                '    public String sbAppendToString(String a) {\n'
                '        StringBuilder sb = new StringBuilder();\n'
                '        String res = sb.toString();\n'
                '        sb.append(a);\n'
                '        return res;\n'
                '    }\n'
                '}\n'
            )
            s_bad = work / 'bad_src' / 'p'
            o_bad = work / 'bad_out'
            s_bad.mkdir(parents=True)
            o_bad.mkdir()
            (s_bad / 'LitOrderProbe.java').write_text(bad_java, encoding='utf-8')
            subprocess.run([JAVAC, '--release', '17', '-d', str(o_bad), str(s_bad / 'LitOrderProbe.java')], check=True)
            m2 = _load_dex_model(str(dp), 'classes.dex')
            try:
                r_bad = compare_invokes(m2, o_bad)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _ in r_bad['order_shifts']}
            self.assertEqual(
                flagged,
                {'twoSets', 'twoBinds', 'twoAputs', 'sbSwap', 'sbAppendToString'},
                r_bad['order_shifts'],
            )

    def test_stage1_commit3_unreachable_and_synth_invoke_rules_with_counterexamples(self):
        """Verify M1 (JLS const dead arm, literal cmp-long dead arm, unreachable checked catch) and M2 (AscStatic null ref, holdsLock guard) with negative counterexamples."""
        import struct
        from test_corpus import _build_custom_dex

        sink_m = (b'Lp/Sink;', b'hit', b'V', ())
        forname_m = (b'Ljava/lang/Class;', b'forName', b'Ljava/lang/Class;', (b'Ljava/lang/String;',))

        # Build custom DEX with:
        # 1) Lp/Sink; { static void hit(); static final boolean FLAG_F = false; static final boolean FLAG_T = true; static boolean MUT_F; }
        # 2) Lp/Reach; {
        #      deadFinal(): sget-boolean FLAG_F; if-eqz +4; invoke-static Sink.hit(); return-void
        #      liveFinal(): sget-boolean FLAG_T; if-eqz +4; invoke-static Sink.hit(); return-void
        #      mutField():  sget-boolean MUT_F;  if-eqz +4; invoke-static Sink.hit(); return-void
        #      deadLong():  const-wide/16 v0,0; const-wide/16 v2,0; cmp-long v0,v0,v2; if-lez v0,+4; invoke-static Sink.hit(); return-void
        #      deadCheckedCatch(): try [sget-boolean MUT_F] catch (ClassNotFoundException) { invoke-static Sink.hit(); }
        #      liveCheckedCatch(): try [invoke-static Class.forName("x")] catch (ClassNotFoundException) { invoke-static Sink.hit(); }
        #      liveRuntimeCatch(): try [sget-boolean MUT_F] catch (RuntimeException) { invoke-static Sink.hit(); }
        #      withMonExit(Object o): monitor-enter o; monitor-exit o; return-void
        #      noMonExit(Object o): return-void
        #    }
        # 3) Lp/IfaceNull; { public static final Object REF = null; <clinit> { Sink.hit(); } }
        def _dead_final(c):
            return (
                struct.pack('<BBH', 0x63, 0, c['f'][(b'Lp/Sink;', b'FLAG_F', b'Z')])
                + struct.pack('<BBh', 0x38, 0, 5)
                + struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0)
                + b'\x0e\x00'
            )

        def _live_final(c):
            return (
                struct.pack('<BBH', 0x63, 0, c['f'][(b'Lp/Sink;', b'FLAG_F', b'Z')])
                + struct.pack('<BBh', 0x39, 0, 5)
                + struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0)
                + b'\x0e\x00'
            )

        def _mut_field(c):
            return (
                struct.pack('<BBH', 0x63, 0, c['f'][(b'Lp/Sink;', b'MUT_F', b'Z')])
                + struct.pack('<BBh', 0x38, 0, 5)
                + struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0)
                + b'\x0e\x00'
            )

        def _dead_long(c):
            return (
                struct.pack('<BBh', 0x16, 0, 0)
                + struct.pack('<BBh', 0x16, 2, 0)
                + struct.pack('<BBBB', 0x31, 0, 0, 2)
                + struct.pack('<BBh', 0x3D, 0, 5)
                + struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0)
                + b'\x0e\x00'
            )

        def _dead_checked_catch(c):
            insns = (
                struct.pack('<BBH', 0x63, 0, c['f'][(b'Lp/Sink;', b'MUT_F', b'Z')])
                + b'\x0e\x00'
                + b'\x0d\x00'
                + struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0)
                + b'\x0e\x00'
            )
            return (insns, [(0, 2, [(c['t'][b'Ljava/lang/ClassNotFoundException;'], 3)], None)])

        def _live_checked_catch(c):
            insns = (
                struct.pack('<BBH', 0x1A, 0, c['s'][b'x'])
                + struct.pack('<BBHH', 0x71, 0x10, c['m'][forname_m], 0)
                + b'\x0e\x00'
                + b'\x0d\x00'
                + struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0)
                + b'\x0e\x00'
            )
            return (insns, [(0, 5, [(c['t'][b'Ljava/lang/ClassNotFoundException;'], 6)], None)])

        def _live_runtime_catch(c):
            insns = (
                struct.pack('<BBH', 0x63, 0, c['f'][(b'Lp/Sink;', b'MUT_F', b'Z')])
                + b'\x0e\x00'
                + b'\x0d\x00'
                + struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0)
                + b'\x0e\x00'
            )
            return (insns, [(0, 2, [(c['t'][b'Ljava/lang/RuntimeException;'], 3)], None)])

        def _with_mon_exit(c):
            return b'\x1d\x00\x1e\x00\x0e\x00'

        def _no_mon_exit(c):
            return b'\x0e\x00'

        def _iface_clinit(c):
            return struct.pack('<BBHH', 0x71, 0, c['m'][sink_m], 0) + b'\x0e\x00'

        dex_bytes = _build_custom_dex(
            [
                {
                    'desc': b'Lp/Sink;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [
                        (b'FLAG_F', b'Z', 0x0019),
                        (b'MUT_F', b'Z', 0x0009),
                    ],
                    'directs': [(b'hit', b'V', (), 0x0109, None)],
                },
                {
                    'desc': b'Lp/Reach;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'extra_strings': [b'x'],
                    'extra_types': [b'Ljava/lang/ClassNotFoundException;', b'Ljava/lang/RuntimeException;'],
                    'directs': [
                        (b'deadFinal', b'V', (), 0x0009, (1, 0, 0, _dead_final)),
                        (b'liveFinal', b'V', (), 0x0009, (1, 0, 0, _live_final)),
                        (b'mutField', b'V', (), 0x0009, (1, 0, 0, _mut_field)),
                        (b'deadLong', b'V', (), 0x0009, (4, 0, 0, _dead_long)),
                        (b'deadCheckedCatch', b'V', (), 0x0009, (1, 0, 0, _dead_checked_catch)),
                        (b'liveCheckedCatch', b'V', (), 0x0009, (1, 0, 1, _live_checked_catch)),
                        (b'liveRuntimeCatch', b'V', (), 0x0009, (1, 0, 0, _live_runtime_catch)),
                        (b'withMonExit', b'V', (b'Ljava/lang/Object;',), 0x0009, (1, 1, 0, _with_mon_exit)),
                        (b'noMonExit', b'V', (b'Ljava/lang/Object;',), 0x0009, (1, 1, 0, _no_mon_exit)),
                    ],
                },
                {
                    'desc': b'Lp/IfaceNull;',
                    'access': 0x0601,
                    'super': b'Ljava/lang/Object;',
                    'sfields': [(b'REF', b'Ljava/lang/Object;', 0x0019)],
                    'directs': [(b'<clinit>', b'V', (), 0x10008, (0, 0, 0, _iface_clinit))],
                },
            ],
            extra_methods=[forname_m],
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex_bytes)
            src_d = t / 'src' / 'p'
            cls_d = t / 'cls'
            src_d.mkdir(parents=True)
            cls_d.mkdir()
            (src_d / 'Test.java').write_text(
                'package p;\n'
                'class Sink {\n'
                '    public static final boolean FLAG_F = false;\n'
                '    public static final boolean FLAG_T = true;\n'
                '    public static boolean MUT_F;\n'
                '    public static native void hit();\n'
                '}\n'
                'class Reach {\n'
                '    public static void deadFinal() { if (Sink.FLAG_F) Sink.hit(); }\n'
                '    public static void liveFinal() { }\n'
                '    public static void mutField() { }\n'
                '    public static void deadLong() { if (((long) 0) > 0L) Sink.hit(); }\n'
                '    public static void deadCheckedCatch() { boolean b = Sink.MUT_F; }\n'
                '    public static void liveCheckedCatch() { try { Class.forName("x"); } catch (ClassNotFoundException e) {} }\n'
                '    public static void liveRuntimeCatch() { boolean b = Sink.MUT_F; }\n'
                '    public static void withMonExit(Object o) { if (!Thread.holdsLock(o)) throw new IllegalMonitorStateException(); }\n'
                '    public static void noMonExit(Object o) { if (!Thread.holdsLock(o)) throw new IllegalMonitorStateException(); }\n'
                '}\n'
                'interface IfaceNull {\n'
                '    public static final Object REF = null;\n'
                '    boolean ASC_INITIALISED = AscStatic.done();\n'
                '    final class AscStatic {\n'
                '        static { Sink.hit(); }\n'
                '        static boolean done() { return true; }\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-J-Duser.language=en', '-d', str(cls_d), str(src_d / 'Test.java')], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                res = compare_invokes(model, cls_d)
            finally:
                _reset_util_hooks()
            flagged = {(c, m) for c, m, *_ in res['missing_or_extra']}
            # Positive cases accepted: deadFinal, deadLong, deadCheckedCatch, withMonExit, IfaceNull.<clinit>
            # Counterexamples MUST all be flagged: liveFinal, mutField, liveCheckedCatch, liveRuntimeCatch, noMonExit
            self.assertEqual(
                flagged,
                {
                    ('p/Reach', 'liveFinal'),
                    ('p/Reach', 'mutField'),
                    ('p/Reach', 'liveCheckedCatch'),
                    ('p/Reach', 'liveRuntimeCatch'),
                    ('p/Reach', 'noMonExit'),
                },
                res['missing_or_extra'],
            )

    def test_build_stubs_reconciles_generic_method_and_raw_concrete_override_sigs(self):
        """build_stubs must:
        1) omit `<T>` method Signature on a stub method when an ancestor declares the same
           erased method without `<T>` (preventing `reference to findViewById is ambiguous`),
        2) strip `<...>` from a superinterface entry in a stub class Signature when that class
           declares a concrete non-Signature method implementing the interface's class-tvar method
           (preventing `Sub is not abstract and does not override abstract method`)."""
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, build_stubs

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and Path(r8_jar).is_file()):
            self.skipTest('javac/java/R8_JAR required')

        def strip_method_sig_from_class(cls_bytes: bytes, target_mname: str) -> bytes:
            mv = memoryview(cls_bytes)
            pos = 8
            cp_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            utf8s = {}
            idx = 1
            while idx < cp_cnt:
                tag = mv[pos]
                pos += 1
                if tag == 1:
                    ln = struct.unpack_from('>H', mv, pos)[0]
                    pos += 2
                    utf8s[idx] = bytes(mv[pos : pos + ln]).decode('utf-8', 'replace')
                    pos += ln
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
                    raise ValueError(f'unexpected cp tag {tag}')
                idx += 1
            pos += 6  # access, this, super
            itf_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2 + 2 * itf_cnt
            fld_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            for _ in range(fld_cnt):
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                for _ in range(ac):
                    al = struct.unpack_from('>I', mv, pos + 2)[0]
                    pos += 6 + al
            out = bytearray(cls_bytes[:pos])
            m_cnt = struct.unpack_from('>H', mv, pos)[0]
            out.extend(mv[pos : pos + 2])
            pos += 2
            for _ in range(m_cnt):
                m_hdr = bytes(mv[pos : pos + 6])
                _, name_idx, _ = struct.unpack('>HHH', m_hdr)
                mname = utf8s.get(name_idx, '')
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                kept_attrs = []
                for _ in range(ac):
                    an_idx, al = struct.unpack_from('>HI', mv, pos)
                    a_raw = bytes(mv[pos : pos + 6 + al])
                    pos += 6 + al
                    if mname == target_mname and utf8s.get(an_idx) == 'Signature':
                        continue
                    kept_attrs.append(a_raw)
                out.extend(m_hdr)
                out.extend(struct.pack('>H', len(kept_attrs)))
                for a in kept_attrs:
                    out.extend(a)
            out.extend(mv[pos:])
            return bytes(out)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s_in, c_in, d_in, s_use, c_use = (
                root / 's_in' / 'p', root / 'c_in', root / 'd_in', root / 's_use' / 'p', root / 'c_use'
            )
            for p in (s_in, c_in, d_in, s_use, c_use):
                p.mkdir(parents=True)
            (s_in / 'Defs.java').write_text(
                'package p;\n'
                'public class Defs {\n'
                '    public static class Base {\n'
                '        public <T extends CharSequence> T find(int id) { return null; }\n'
                '    }\n'
                '    public static class Mid extends Base {\n'
                '        @Override public <T extends CharSequence> T find(int id) { return super.find(id); }\n'
                '    }\n'
                '    public interface Iface<V extends CharSequence> {\n'
                '        void accept(V v);\n'
                '    }\n'
                '    public static abstract class Holder<V extends CharSequence> implements Iface<V> {\n'
                '        public V get() { return null; }\n'
                '        @Override public void accept(V v) {}\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(['javac', '--release', '17', '-d', str(c_in), str(s_in / 'Defs.java')], check=True)
            # Simulate R8 stripping @Signature from Base.find and Holder.accept
            for cname, mname in (('Defs$Base.class', 'find'), ('Defs$Holder.class', 'accept')):
                p_cls = c_in / 'p' / cname
                p_cls.write_bytes(strip_method_sig_from_class(p_cls.read_bytes(), mname))
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(d_in)]
                + [str(p) for p in sorted((c_in / 'p').glob('*.class'))],
                check=True,
            )
            stub_jar = root / 'stubs.jar'
            model = _load_dex_model(str(d_in / 'classes.dex'), 'classes.dex')
            try:
                build_stubs(model, stub_jar)
            finally:
                _reset_util_hooks()
            # Now compile callers against stubs.jar:
            # 1) Child extending Mid calling `this.find(1)` must NOT get `reference to find is ambiguous`
            # 2) Concrete extending Holder<String> must NOT get `does not override abstract method accept(String)`
            (s_use / 'Use.java').write_text(
                'package p;\n'
                'public class Use extends Defs.Mid {\n'
                '    public String run() { return ((String) this.find(1)); }\n'
                '    public static final class Concrete extends Defs.Holder<String> {\n'
                '        public String check() { return this.get(); }\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '-J-Duser.language=en', '-cp', str(stub_jar), '-d', str(c_use), str(s_use / 'Use.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, rc.stderr)

    def test_build_stubs_lone_bridge_interface_reconciliation(self):
        """build_stubs must reconcile an R8-merged lone ACC_BRIDGE method implementing a
        parameterized superinterface's class-tvar method (e.g. UIAssem.getReceiverForHostVM):
        1) strip `<...>` from the superinterface in the class Signature,
        2) clear ACC_BRIDGE on that matched lone bridge method,
        3) drop `<...>` method Signature on concrete generic overrides of that interface's
           methods (JLS §4.8),
        4) NEVER strip `<...>` from the superclass or clear lone bridges overriding a
           generic superclass method (preserving `Class<? extends BaseCell<Item>>` and
           PowerCell-style subclasses)."""
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        import zipfile
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, build_stubs

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and Path(r8_jar).is_file()):
            self.skipTest('javac/java/R8_JAR required')

        def delete_nonbridge_keep_bridge(cls_bytes: bytes, target_mname: str) -> bytes:
            mv = memoryview(cls_bytes)
            pos = 8
            cp_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            utf8s = {}
            idx = 1
            while idx < cp_cnt:
                tag = mv[pos]
                pos += 1
                if tag == 1:
                    ln = struct.unpack_from('>H', mv, pos)[0]
                    pos += 2
                    utf8s[idx] = bytes(mv[pos : pos + ln]).decode('utf-8', 'replace')
                    pos += ln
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
                    raise ValueError(f'unexpected cp tag {tag}')
                idx += 1
            pos += 6
            itf_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2 + 2 * itf_cnt
            fld_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            for _ in range(fld_cnt):
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                for _ in range(ac):
                    al = struct.unpack_from('>I', mv, pos + 2)[0]
                    pos += 6 + al
            out = bytearray(cls_bytes[:pos])
            m_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            kept_methods = []
            for _ in range(m_cnt):
                m_start = pos
                mflags, name_idx, _ = struct.unpack_from('>HHH', mv, pos)
                mname = utf8s.get(name_idx, '')
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                for _ in range(ac):
                    al = struct.unpack_from('>I', mv, pos + 2)[0]
                    pos += 6 + al
                if mname == target_mname and not (mflags & 0x0040):
                    continue
                kept_methods.append(bytes(mv[m_start:pos]))
            out.extend(struct.pack('>H', len(kept_methods)))
            for m in kept_methods:
                out.extend(m)
            out.extend(mv[pos:])
            return bytes(out)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s_in, c_in, d_in, s_use, c_use = (
                root / 's_in' / 'p', root / 'c_in', root / 'd_in', root / 's_use' / 'p', root / 'c_use'
            )
            for p in (s_in, c_in, d_in, s_use, c_use):
                p.mkdir(parents=True)
            (s_in / 'Defs.java').write_text(
                'package p;\n'
                'public class Defs {\n'
                '    public interface Marker {}\n'
                '    public interface State {}\n'
                '    public interface Host<R extends Marker> {\n'
                '        R getReceiver();\n'
                '        <S extends State> String subscribe(S s, R r);\n'
                '    }\n'
                '    public static abstract class UIBase implements Host<UIBase>, Marker {\n'
                '        @Override public UIBase getReceiver() { return this; }\n'
                '        @Override public <S extends State> String subscribe(S s, UIBase r) { return ""; }\n'
                '    }\n'
                '    public static abstract class BaseCell<T extends Marker> {\n'
                '        public void bind(T item) {}\n'
                '    }\n'
                '    public static final class SubItem implements Marker {}\n'
                '    public static class SubCell extends BaseCell<SubItem> {\n'
                '        @Override public void bind(SubItem item) {}\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(['javac', '--release', '17', '-d', str(c_in), str(s_in / 'Defs.java')], check=True)
            # Simulate R8 merging the covariant/specialized method into the bridge and deleting the non-bridge:
            for cname, mname in (('Defs$UIBase.class', 'getReceiver'), ('Defs$SubCell.class', 'bind')):
                p_cls = c_in / 'p' / cname
                p_cls.write_bytes(delete_nonbridge_keep_bridge(p_cls.read_bytes(), mname))
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(d_in)]
                + [str(p) for p in sorted((c_in / 'p').glob('*.class'))],
                check=True,
            )
            stub_jar = root / 'stubs.jar'
            model = _load_dex_model(str(d_in / 'classes.dex'), 'classes.dex')
            try:
                build_stubs(model, stub_jar)
            finally:
                _reset_util_hooks()

            with zipfile.ZipFile(stub_jar) as zf:
                uibase_cls = zf.read('p/Defs$UIBase.class')
                subcell_cls = zf.read('p/Defs$SubCell.class')
            # UIBase stripped `<LUIBase;>` from superinterface Host, cleared ACC_BRIDGE on getReceiver,
            # while SubCell preserved `<Lp/Defs$SubItem;>` on superclass BaseCell and ACC_BRIDGE on bind.
            self.assertIn(b'Lp/Defs$Host;', uibase_cls)
            self.assertNotIn(b'Lp/Defs$Host<Lp/Defs$UIBase;>;', uibase_cls)
            self.assertEqual(parse_class_file(uibase_cls)['methods'][('getReceiver', '()Lp/Defs$Marker;')][0], 0x0001)
            self.assertIn(b'Lp/Defs$BaseCell<Lp/Defs$SubItem;>;', subcell_cls)
            self.assertEqual(parse_class_file(subcell_cls)['methods'][('bind', '(Lp/Defs$Marker;)V')][0], 0x0041)

            (s_use / 'Use.java').write_text(
                'package p;\n'
                'public final class Use extends Defs.UIBase {\n'
                '    public Class<? extends Defs.BaseCell<Defs.SubItem>> cellClass() {\n'
                '        return Defs.SubCell.class;\n'
                '    }\n'
                '    public static final class LeafCell extends Defs.SubCell {}\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '-J-Duser.language=en', '-cp', str(stub_jar), '-d', str(c_use), str(s_use / 'Use.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, rc.stderr)

    def test_singleton_enum_r8_specialized_init_equiv_and_counterexamples(self):
        """R8-specialized single-constant enum `<init>()V` passing exact sole constant name & ordinal 0
        to `Enum.<init>(String, int)` is proven equivalent to javac's `super($enum$name, $enum$ordinal)`,
        while multi-constant enums, mismatched string literals, non-zero ordinals, or renamed constants still alert.
        """
        import struct
        from test_corpus import _build_custom_dex

        def make_enum_dex(cls_desc: bytes, field_names: list, init_str: bytes, init_ord: int):
            enum_init_ref = (b'Ljava/lang/Enum;', b'<init>', b'V', (b'Ljava/lang/String;', b'I'))

            def init_code(c):
                s_idx = c['s'][init_str]
                m_idx = c['m'][enum_init_ref]
                # regs=3, ins=1 (p0=v2=this); v0=const-string, v1=const/4 init_ord, invoke-direct {v2, v0, v1}
                return (
                    struct.pack('<BBH', 0x1A, 0, s_idx)
                    + struct.pack('<BB', 0x12, ((init_ord & 0xF) << 4) | 1)
                    + struct.pack('<BBHH', 0x70, 0x30, m_idx, (1 << 8) | (0 << 4) | 2)
                    + b'\x0e\x00'
                )

            return _build_custom_dex(
                [
                    {
                        'desc': cls_desc,
                        'access': 0x4011,  # ACC_PUBLIC | ACC_FINAL | ACC_ENUM
                        'super': b'Ljava/lang/Enum;',
                        'extra_strings': [init_str],
                        'sfields': [(fn, cls_desc, 0x4019) for fn in field_names],
                        'directs': [
                            (b'<init>', b'V', (), 0x10002, (3, 1, 3, init_code)),
                        ],
                    }
                ],
                extra_methods=[enum_init_ref],
            )

        def run_case(cls_name: str, field_names: list, init_str: bytes, init_ord: int, java_src: str):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dex_p = root / 'classes.dex'
                dex_p.write_bytes(make_enum_dex(f'Lp/{cls_name};'.encode(), field_names, init_str, init_ord))
                src_p = root / 'p' / f'{cls_name}.java'
                src_p.parent.mkdir(parents=True)
                src_p.write_text(java_src, encoding='utf-8')
                out_dir = root / 'out'
                out_dir.mkdir()
                subprocess.run(['javac', '-d', str(out_dir), str(src_p)], check=True, capture_output=True)
                model = _load_dex_model(str(dex_p), 'classes.dex')
                try:
                    return compare_invokes(model, out_dir)['provenance_shifts']
                finally:
                    _reset_util_hooks()

        # Positive: exact 1-constant enum with matching string "ONLY" and ordinal 0 -> 0 shifts
        pos = run_case(
            'Solo', [b'ONLY'], b'ONLY', 0,
            'package p;\npublic enum Solo { ONLY; }\n',
        )
        self.assertEqual(pos, [], pos)

        # Counterexample 1: 2-constant enum -> MUST still alert
        neg_multi = run_case(
            'Two', [b'ONLY', b'SECOND'], b'ONLY', 0,
            'package p;\npublic enum Two { ONLY, SECOND; }\n',
        )
        self.assertTrue(neg_multi, 'Multi-constant enum <init> must still alert')

        # Counterexample 2: DEX <init> passes wrong string literal -> MUST still alert
        neg_str = run_case(
            'BadStr', [b'ONLY'], b'WRONG', 0,
            'package p;\npublic enum BadStr { ONLY; }\n',
        )
        self.assertTrue(neg_str, 'Wrong const-string literal in singleton enum <init> must still alert')

        # Counterexample 3: DEX <init> passes non-zero ordinal -> MUST still alert
        neg_ord = run_case(
            'BadOrd', [b'ONLY'], b'ONLY', 1,
            'package p;\npublic enum BadOrd { ONLY; }\n',
        )
        self.assertTrue(neg_ord, 'Non-zero ordinal in singleton enum <init> must still alert')

        # Counterexample 4: Java renamed the enum constant -> MUST still alert
        neg_rename = run_case(
            'Renamed', [b'ONLY'], b'ONLY', 0,
            'package p;\npublic enum Renamed { OTHER; }\n',
        )
        self.assertTrue(neg_rename, 'Renamed Java enum constant must still alert')

    def test_bool01_prov_exemption_restricted_to_boolean_slots(self):
        """Gate 10 0/1 boolean-materialization provenance exemption must apply only to
        boolean (`Z`) parameter slots, never letting a `{NULL_ZERO, CONST}` int argument
        silently match an unrelated `PARAM`."""
        import struct
        import subprocess
        import tempfile
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, compare_invokes
        from test_corpus import _build_custom_dex

        sink_z = (b'Lp/SlotProbe;', b'sinkZ', b'V', (b'Z',))
        sink_i = (b'Lp/SlotProbe;', b'sinkI', b'V', (b'I',))

        # DEX: if (p0 == 0) v0 = 0 else v0 = 1; sinkZ(v0);
        def fn_bool_slot(c):
            m = c['m'][sink_z]
            # regs=2, ins=1 (v1=p0)
            return (
                b'\x38\x01\x04\x00'  # u=0..1: if-eqz v1 -> u=4
                + b'\x12\x10'        # u=2: const/4 v0, 1
                + b'\x28\x02'        # u=3: goto u=5
                + b'\x12\x00'        # u=4: const/4 v0, 0
                + struct.pack('<BBHH', 0x71, 0x10, m, 0)  # u=5..7: invoke-static {v0} sinkZ
                + b'\x0e\x00'        # u=8: return-void
            )

        # DEX: if (p0 == 0) v0 = 0 else v0 = 5; sinkI(v0);
        def fn_int_slot(c):
            m = c['m'][sink_i]
            # regs=2, ins=1 (v1=p0)
            return (
                b'\x38\x01\x04\x00'  # u=0..1: if-eqz v1 -> u=4
                + b'\x12\x50'        # u=2: const/4 v0, 5
                + b'\x28\x02'        # u=3: goto u=5
                + b'\x12\x00'        # u=4: const/4 v0, 0
                + struct.pack('<BBHH', 0x71, 0x10, m, 0)  # u=5..7: invoke-static {v0} sinkI
                + b'\x0e\x00'        # u=8: return-void
            )

        dex_bytes = _build_custom_dex([{
            'desc': b'Lp/SlotProbe;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'sinkZ', b'V', (b'Z',), 0x0009, (1, 1, 0, lambda _: b'\x0e\x00')),
                (b'sinkI', b'V', (b'I',), 0x0009, (1, 1, 0, lambda _: b'\x0e\x00')),
                (b'passZ', b'V', (b'Z',), 0x0009, (2, 1, 1, fn_bool_slot)),
                (b'passI', b'V', (b'I',), 0x0009, (2, 1, 1, fn_int_slot)),
            ],
        }])

        def run_java(java_src: str):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dex_p = root / 'classes.dex'
                dex_p.write_bytes(dex_bytes)
                src_p = root / 'p' / 'SlotProbe.java'
                src_p.parent.mkdir(parents=True)
                src_p.write_text(java_src, encoding='utf-8')
                out_dir = root / 'out'
                out_dir.mkdir()
                subprocess.run(['javac', '-d', str(out_dir), str(src_p)], check=True, capture_output=True)
                model = _load_dex_model(str(dex_p), 'classes.dex')
                try:
                    return compare_invokes(model, out_dir)['provenance_shifts']
                finally:
                    _reset_util_hooks()

        # Positive: Z slot accepts direct boolean param matching 0/1 diamond, and I slot matches {0, 5}
        ok = run_java(
            'package p;\n'
            'public class SlotProbe {\n'
            '    public static void sinkZ(boolean b) {}\n'
            '    public static void sinkI(int x) {}\n'
            '    public static void passZ(boolean flag) { sinkZ(flag); }\n'
            '    public static void passI(int x) { int k = (x != 0) ? 5 : 0; sinkI(k); }\n'
            '}\n'
        )
        self.assertEqual(ok, [], ok)

        # Counterexample: I slot replaces `{0, 5}` constant with `PARAM(0)` -> MUST alert!
        bad = run_java(
            'package p;\n'
            'public class SlotProbe {\n'
            '    public static void sinkZ(boolean b) {}\n'
            '    public static void sinkI(int x) {}\n'
            '    public static void passZ(boolean flag) { sinkZ(flag); }\n'
            '    public static void passI(int x) { sinkI(x); }\n'
            '}\n'
        )
        self.assertEqual({s[1] for s in bad}, {'passI'}, bad)

    def test_non_dollar_synthetic_fields_preserve_distinct_provenance(self):
        """R8/Kotlin captured lambda fields carry ACC_SYNTHETIC (0x1000) with ordinary
        non-`$` names (`a`, `b`); Gate 10 must keep their distinct `(decl, name)`
        provenance instead of collapsing them to bare `'IFIELD'`, while still collapsing
        javac-generated `$`-named synthetic fields like `this$0`."""
        import struct
        import subprocess
        import tempfile
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, compare_invokes
        from test_corpus import _build_custom_dex

        sink = (b'Lp/SynProbe;', b'sink', b'V', (b'Ljava/lang/String;',))

        # DEX: sink(this.a); where both `a` and `b` are ACC_PUBLIC | ACC_FINAL | ACC_SYNTHETIC (0x1011)
        def fn_run(c):
            f_a = c['f'][(b'Lp/SynProbe;', b'a', b'Ljava/lang/String;')]
            m_s = c['m'][sink]
            # regs=2, ins=1 (v1=this): iget-object v0, v1, f_a; invoke-static {v0} sink; return-void
            return (
                struct.pack('<BBH', 0x54, 0x10, f_a)
                + struct.pack('<BBHH', 0x71, 0x10, m_s, 0)
                + b'\x0e\x00'
            )

        dex_bytes = _build_custom_dex([{
            'desc': b'Lp/SynProbe;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
            'ifields': [
                (b'a', b'Ljava/lang/String;', 0x1011),
                (b'b', b'Ljava/lang/String;', 0x1011),
            ],
            'directs': [
                (b'sink', b'V', (b'Ljava/lang/String;',), 0x0009, (1, 1, 0, lambda _: b'\x0e\x00')),
            ],
            'virtuals': [
                (b'run', b'V', (), 0x0001, (2, 1, 1, fn_run)),
            ],
        }])

        def run_java(java_src: str):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dex_p = root / 'classes.dex'
                dex_p.write_bytes(dex_bytes)
                src_p = root / 'p' / 'SynProbe.java'
                src_p.parent.mkdir(parents=True)
                src_p.write_text(java_src, encoding='utf-8')
                out_dir = root / 'out'
                out_dir.mkdir()
                subprocess.run(['javac', '-d', str(out_dir), str(src_p)], check=True, capture_output=True)
                model = _load_dex_model(str(dex_p), 'classes.dex')
                try:
                    return compare_invokes(model, out_dir)['provenance_shifts']
                finally:
                    _reset_util_hooks()

        ok = run_java(
            'package p;\n'
            'public class SynProbe {\n'
            '    public final String a;\n'
            '    public final String b;\n'
            '    public SynProbe(String a, String b) { this.a = a; this.b = b; }\n'
            '    public static void sink(String s) {}\n'
            '    public void run() { sink(this.a); }\n'
            '}\n'
        )
        self.assertEqual(ok, [], ok)

        bad = run_java(
            'package p;\n'
            'public class SynProbe {\n'
            '    public final String a;\n'
            '    public final String b;\n'
            '    public SynProbe(String a, String b) { this.a = a; this.b = b; }\n'
            '    public static void sink(String s) {}\n'
            '    public void run() { sink(this.b); }\n'
            '}\n'
        )
        self.assertEqual({s[1] for s in bad}, {'run'}, bad)

    def test_build_stubs_erases_parameterized_params_overriding_nosig_ancestor(self):
        """build_stubs must mirror decompile._reconcile_method_generic for non-`<T>`
        methods with parameterized parameters:
        1) Positive: when an APK ancestor interface declares `setRequestInfo(Box)` without
           `@Signature`, a stub class implementing `setRequestInfo(Box<?>)` erases its
           parameter signature to raw `setRequestInfo(Box)` so subclasses overriding raw
           `setRequestInfo(Box)` compile cleanly (no JLS §8.4.8.1 name clash), while
           preserving a generic return type if present.
        2) Counterexample: when the ancestor interface retains `@Signature` on
           `keepGeneric(Box<?>)`, the stub class MUST keep `keepGeneric(Box<?>)`."""
        import os
        import shutil
        import struct
        import subprocess
        import tempfile
        import zipfile
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, build_stubs

        r8_jar = os.environ.get('R8_JAR') or str(Path.home() / '.cache/asc-tools/r8-8.7.18.jar')
        if not (shutil.which('javac') and shutil.which('java') and Path(r8_jar).is_file()):
            self.skipTest('javac/java/R8_JAR required')

        def strip_method_sig(cls_bytes: bytes, target_mname: str) -> bytes:
            mv = memoryview(cls_bytes)
            pos = 8
            cp_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            utf8s = {}
            idx = 1
            while idx < cp_cnt:
                tag = mv[pos]
                pos += 1
                if tag == 1:
                    ln = struct.unpack_from('>H', mv, pos)[0]
                    pos += 2
                    utf8s[idx] = bytes(mv[pos : pos + ln]).decode('utf-8', 'replace')
                    pos += ln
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
                    raise ValueError(f'unexpected cp tag {tag}')
                idx += 1
            pos += 6
            itf_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2 + 2 * itf_cnt
            fld_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            for _ in range(fld_cnt):
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                for _ in range(ac):
                    al = struct.unpack_from('>I', mv, pos + 2)[0]
                    pos += 6 + al
            out = bytearray(cls_bytes[:pos])
            m_cnt = struct.unpack_from('>H', mv, pos)[0]
            out.extend(mv[pos : pos + 2])
            pos += 2
            for _ in range(m_cnt):
                m_hdr = bytes(mv[pos : pos + 6])
                _, name_idx, _ = struct.unpack('>HHH', m_hdr)
                mname = utf8s.get(name_idx, '')
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                kept = []
                for _ in range(ac):
                    an_idx, al = struct.unpack_from('>HI', mv, pos)
                    a_raw = bytes(mv[pos : pos + 6 + al])
                    pos += 6 + al
                    if mname == target_mname and utf8s.get(an_idx) == 'Signature':
                        continue
                    kept.append(a_raw)
                out.extend(m_hdr)
                out.extend(struct.pack('>H', len(kept)))
                for a in kept:
                    out.extend(a)
            out.extend(mv[pos:])
            return bytes(out)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s_in, c_in, d_in, s_use, c_use = (
                root / 's_in' / 'p', root / 'c_in', root / 'd_in', root / 's_use' / 'p', root / 'c_use'
            )
            for p in (s_in, c_in, d_in, s_use, c_use):
                p.mkdir(parents=True)
            (s_in / 'ReqDefs.java').write_text(
                'package p;\n'
                'import java.util.List;\n'
                'public class ReqDefs {\n'
                '    public static class Box<T> {}\n'
                '    public interface Iface {\n'
                '        void setRequestInfo(Box<?> b);\n'
                '        List<String> transform(Box<?> b);\n'
                '        void keepGeneric(Box<?> b);\n'
                '    }\n'
                '    public static class Base implements Iface {\n'
                '        @Override public void setRequestInfo(Box<?> b) {}\n'
                '        @Override public List<String> transform(Box<?> b) { return null; }\n'
                '        @Override public void keepGeneric(Box<?> b) {}\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(['javac', '--release', '17', '-d', str(c_in), str(s_in / 'ReqDefs.java')], check=True)
            # Simulate R8 stripping @Signature from Iface.setRequestInfo and Iface.transform
            # while keeping @Signature on Iface.keepGeneric.
            itf_cls = c_in / 'p' / 'ReqDefs$Iface.class'
            raw_itf = strip_method_sig(itf_cls.read_bytes(), 'setRequestInfo')
            raw_itf = strip_method_sig(raw_itf, 'transform')
            itf_cls.write_bytes(raw_itf)
            subprocess.run(
                ['java', '-cp', r8_jar, 'com.android.tools.r8.D8', '--min-api', '26', '--output', str(d_in)]
                + [str(p) for p in sorted((c_in / 'p').glob('*.class'))],
                check=True,
            )
            stub_jar = root / 'stubs.jar'
            model = _load_dex_model(str(d_in / 'classes.dex'), 'classes.dex')
            try:
                build_stubs(model, stub_jar)
            finally:
                _reset_util_hooks()

            # Check emitted stub signatures on ReqDefs$Base:
            # - setRequestInfo: erased completely (no Signature attr)
            # - transform: param erased to raw Box, generic return List<String> preserved!
            # - keepGeneric: parameterized param Box<?> preserved!
            with zipfile.ZipFile(stub_jar) as zf:
                base_bytes = zf.read('p/ReqDefs$Base.class')
            mv = memoryview(base_bytes)
            pos = 8
            cp_cnt = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            utf8s = {}
            idx = 1
            while idx < cp_cnt:
                tag = mv[pos]
                pos += 1
                if tag == 1:
                    ln = struct.unpack_from('>H', mv, pos)[0]
                    pos += 2
                    utf8s[idx] = bytes(mv[pos : pos + ln]).decode('utf-8', 'replace')
                    pos += ln
                elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                    pos += 4
                elif tag in (5, 6):
                    pos += 8
                    idx += 1
                elif tag in (7, 8, 16, 19, 20):
                    pos += 2
                elif tag == 15:
                    pos += 3
                idx += 1
            pos += 6
            pos += 2 + 2 * struct.unpack_from('>H', mv, pos)[0]
            fc = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            for _ in range(fc):
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                for _ in range(ac):
                    pos += 6 + struct.unpack_from('>I', mv, pos + 2)[0]
            mc = struct.unpack_from('>H', mv, pos)[0]
            pos += 2
            sigs = {}
            for _ in range(mc):
                _, ni, _ = struct.unpack_from('>HHH', mv, pos)
                mn = utf8s[ni]
                pos += 6
                ac = struct.unpack_from('>H', mv, pos)[0]
                pos += 2
                msig = None
                for _ in range(ac):
                    ani, al = struct.unpack_from('>HI', mv, pos)
                    if utf8s.get(ani) == 'Signature':
                        msig = utf8s[struct.unpack_from('>H', mv, pos + 6)[0]]
                    pos += 6 + al
                sigs[mn] = msig
            self.assertIsNone(sigs['setRequestInfo'], sigs)
            self.assertEqual(sigs['transform'], '(Lp/ReqDefs$Box;)Ljava/util/List<Ljava/lang/String;>;', sigs)
            self.assertEqual(sigs['keepGeneric'], '(Lp/ReqDefs$Box<*>;)V', sigs)

            # Compile a subclass overriding raw `setRequestInfo(Box)` and `transform(Box)` + generic `keepGeneric(Box<?>)`
            (s_use / 'Sub.java').write_text(
                'package p;\n'
                'import java.util.List;\n'
                'public class Sub extends ReqDefs.Base {\n'
                '    @Override public void setRequestInfo(ReqDefs.Box b) {}\n'
                '    @Override public List<String> transform(ReqDefs.Box b) { return null; }\n'
                '    @Override public void keepGeneric(ReqDefs.Box<?> b) {}\n'
                '}\n',
                encoding='utf-8',
            )
            rc = subprocess.run(
                ['javac', '-J-Duser.language=en', '-cp', str(stub_jar), '-d', str(c_use), str(s_use / 'Sub.java')],
                capture_output=True, text=True,
            )
            self.assertEqual(rc.returncode, 0, rc.stderr)

    def test_gate10_bit01_boolean_diamond_into_int_byte_slots_and_counterexamples(self):
        """Gate 10 accepts `{0, 1}` boolean-diamond materialization into `I`/`B`/`S`/`C`
        call slots ONLY when one side is strictly `{0, 1}` (`_BIT01`), the other side is a
        `bool_arm_conds` materialization (`_BOOL_MAT`), AND the condition provenance matches
        a branch condition on the `{0, 1}` side. Non-1 constants (`{0, 2}`), direct `int`
        parameters (not `_BOOL_MAT`), wrong-condition diamonds, and collapsed constants MUST alert."""
        import struct
        import subprocess
        import tempfile
        from droidasc.gates.invoke_check import _load_dex_model, _reset_util_hooks, compare_invokes
        from tests.test_corpus import _build_custom_dex

        def fn_nop(_c):
            return b'\x0e\x00'

        # DEX `{0, 1}` into `sinkByte(B)` where DEX has an extra `int-to-byte` in the arm so
        # d_bool_arm_conds doesn't trigger (stays strictly `_BIT01`), while JVM's `p0 ? (byte)1 : 0`
        # triggers `bool_arm_conds` (`_BOOL_MAT` + `PARAM#0`).
        def _make_dex_bit_diamond(val_hi: int):
            def fn(c):
                m_sink = c['m'][(b'Lp/BitProbe;', b'sinkByte', b'V', (b'B',))]
                # regs=3, ins=2 -> v1=p0(Z), v2=p1(I), v0=tmp
                # 0000: if-eqz v1(p0) -> +4 (0004)
                # 0002: const/4 v0, val_hi
                # 0003: int-to-byte v0, v0  (prevents d_bool_arm_conds -> stays {0, val_hi})
                # 0004: goto +2 (0006)
                # 0005: const/4 v0, 0
                # 0006: invoke-static sinkByte(v0)
                # 0009: return-void
                return (
                    b'\x38\x01\x05\x00'                                  # 0000: if-eqz v1 -> 0005
                    + bytes([0x12, (val_hi << 4) | 0])                   # 0002: const/4 v0, val_hi
                    + b'\x8d\x00'                                        # 0003: int-to-byte v0, v0
                    + b'\x28\x02'                                        # 0004: goto 0006
                    + b'\x12\x00'                                        # 0005: const/4 v0, 0
                    + struct.pack('<BBHH', 0x71, 0x10, m_sink, 0)        # 0006: invoke-static sinkByte(v0)
                    + b'\x0e\x00'                                        # 0009: return-void
                )
            return fn

        # DEX `d_bool_arm_conds` (`_BOOL_MAT` + `PARAM#0`) into `sinkInt(I)` while JVM builds
        # `{0, 1}` via hoisted `int one = 1; int v = p0 ? one : 0;` (so JVM is `_BIT01`!).
        def fn_dex_bool_mat(c):
            m_sink = c['m'][(b'Lp/BitProbe;', b'sinkInt', b'V', (b'I',))]
            # regs=3, ins=2 -> v1=p0(Z), v2=p1(I), v0=tmp
            # 0000: if-eqz v1 -> +3 (0003)
            # 0002: const/4 v0, 1
            # 0003: goto +2 (0005)
            # 0004: const/4 v0, 0
            # 0005: invoke-static sinkInt(v0)
            # 0008: return-void
            return (
                b'\x38\x01\x04\x00'                                      # 0000: if-eqz v1 -> 0004
                + b'\x12\x10'                                            # 0002: const/4 v0, 1
                + b'\x28\x02'                                            # 0003: goto 0005
                + b'\x12\x00'                                            # 0004: const/4 v0, 0
                + struct.pack('<BBHH', 0x71, 0x10, m_sink, 0)            # 0005: invoke-static sinkInt(v0)
                + b'\x0e\x00'                                            # 0008: return-void
            )

        dex_bytes = _build_custom_dex([{
            'desc': b'Lp/BitProbe;', 'access': 0x0001, 'super': b'Ljava/lang/Object;',
            'directs': [
                (b'sinkByte', b'V', (b'B',), 0x0009, (1, 1, 0, fn_nop)),
                (b'sinkInt', b'V', (b'I',), 0x0009, (1, 1, 0, fn_nop)),
                (b'okDex01ToJvmMat', b'V', (b'Z', b'I'), 0x0009, (3, 2, 1, _make_dex_bit_diamond(1))),
                (b'okDexMatToJvm01', b'V', (b'Z', b'I'), 0x0009, (3, 2, 1, fn_dex_bool_mat)),
                (b'badNonOneConst', b'V', (b'Z', b'I'), 0x0009, (3, 2, 1, _make_dex_bit_diamond(2))),
                (b'badDirectIntParam', b'V', (b'Z', b'I'), 0x0009, (3, 2, 1, _make_dex_bit_diamond(1))),
                (b'badWrongCond', b'V', (b'Z', b'I'), 0x0009, (3, 2, 1, _make_dex_bit_diamond(1))),
                (b'badCollapsedZero', b'V', (b'Z', b'I'), 0x0009, (3, 2, 1, fn_dex_bool_mat)),
            ],
        }])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dp = root / 'bit01.dex'
            dp.write_bytes(dex_bytes)
            src_dir = root / 'src' / 'p'
            cls_dir = root / 'cls'
            src_dir.mkdir(parents=True)
            cls_dir.mkdir(parents=True)
            (src_dir / 'BitProbe.java').write_text(
                'package p;\n'
                'public class BitProbe {\n'
                '    public static void sinkByte(byte b) {}\n'
                '    public static void sinkInt(int x) {}\n'
                '    public static void okDex01ToJvmMat(boolean p0, int p1) {\n'
                '        byte v = p0 ? (byte) 1 : (byte) 0;\n'
                '        sinkByte(v);\n'
                '    }\n'
                '    public static void okDexMatToJvm01(boolean p0, int p1) {\n'
                '        int one = 1;\n'
                '        int v = p0 ? one : 0;\n'
                '        sinkInt(v);\n'
                '    }\n'
                '    public static void badNonOneConst(boolean p0, int p1) {\n'
                '        byte v = p0 ? (byte) 1 : (byte) 0;\n'
                '        sinkByte(v);\n'
                '    }\n'
                '    public static void badDirectIntParam(boolean p0, int p1) {\n'
                '        sinkByte((byte) p1);\n'
                '    }\n'
                '    public static void badWrongCond(boolean p0, int p1) {\n'
                '        byte v = (p1 != 0) ? (byte) 1 : (byte) 0;\n'
                '        sinkByte(v);\n'
                '    }\n'
                '    public static void badCollapsedZero(boolean p0, int p1) {\n'
                '        if (p0) { sinkInt(0); } else { sinkInt(0); }\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(['javac', '-d', str(cls_dir), str(src_dir / 'BitProbe.java')], check=True)
            model = _load_dex_model(str(dp), 'classes.dex')
            try:
                res = compare_invokes(model, cls_dir)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, _, _, _ in res['provenance_shifts']}
            self.assertNotIn('okDex01ToJvmMat', flagged, res['provenance_shifts'])
            self.assertNotIn('okDexMatToJvm01', flagged, res['provenance_shifts'])
            self.assertIn('badNonOneConst', flagged, res['provenance_shifts'])
            self.assertIn('badDirectIntParam', flagged, res['provenance_shifts'])
            self.assertIn('badWrongCond', flagged, res['provenance_shifts'])
            self.assertIn('badCollapsedZero', flagged, res['provenance_shifts'])


if __name__ == '__main__':
    unittest.main()
