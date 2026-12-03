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

    def test_corpus_dex_has_zero_overload_shifts(self):
        res = run_invoke_check(str(CORPUS_DEX), jobs=2)
        self.assertGreater(res['compiled_top_files'], 0)
        self.assertGreater(res['stats']['compared_methods'], 50)
        self.assertEqual(res['overload_shifts'], [])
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



if __name__ == '__main__':
    unittest.main()
