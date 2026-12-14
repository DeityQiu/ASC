"""Unit and corpus tests for tests/java_const_check.py."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from dex_fixture import uleb  # noqa: E402
from java_const_check import (  # noqa: E402
    _load_dex_model,
    _reset_util_hooks,
    compare_consts,
    decode_mutf8_units,
    parse_class_consts,
    run_const_check,
)
from java_semantic_stats import rewrite_nested  # noqa: E402
from test_roundtrip import JAVAC, _works  # noqa: E402

CORPUS_DEX = TESTS_DIR / 'corpus' / 'corpus.dex'


def _build_const_probe_dex() -> bytes:
    """Build a valid DEX probing 1-ULP float/double, -0.0f, lone surrogate, and '$' strings."""
    raw_strings = [
        b'D',
        b'F',
        b'L',
        b'Lp/ConstProbe;',
        b'Ljava/lang/Object;',
        b'Ljava/lang/String;',
        b'android.view.View$AttachInfo',
        b'mDollar',
        b'mDouble',
        b'mFloat',
        b'mNegZero',
        b'mSurrogate',
        b'x\xed\xa0\x80y',  # "x\ud800y" in MUTF-8
    ]
    # DEX string table is sorted by UTF-16 code units:
    strings = sorted(set(raw_strings), key=lambda b: decode_mutf8_units(b))
    sidx = {s: i for i, s in enumerate(strings)}

    type_descs = sorted(
        [b'D', b'F', b'Lp/ConstProbe;', b'Ljava/lang/Object;', b'Ljava/lang/String;'],
        key=lambda d: sidx[d],
    )
    tidx = {d: i for i, d in enumerate(type_descs)}

    proto_specs = sorted(
        [
            (b'F', b'F', ()),
            (b'D', b'D', ()),
            (b'L', b'Ljava/lang/String;', ()),
        ],
        key=lambda p: (tidx[p[1]], ()),
    )
    pidx = {p[1]: i for i, p in enumerate(proto_specs)}

    method_specs = sorted(
        [
            (b'Lp/ConstProbe;', b'mDollar', b'Ljava/lang/String;'),
            (b'Lp/ConstProbe;', b'mDouble', b'D'),
            (b'Lp/ConstProbe;', b'mFloat', b'F'),
            (b'Lp/ConstProbe;', b'mNegZero', b'F'),
            (b'Lp/ConstProbe;', b'mSurrogate', b'Ljava/lang/String;'),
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
    proto_ids = section(
        3,
        len(proto_specs),
        b''.join(struct.pack('<III', sidx[sh], tidx[rt], 0) for sh, rt, _ in proto_specs),
    )
    method_ids = section(
        5,
        len(method_specs),
        b''.join(struct.pack('<HHI', tidx[c], pidx[rt], sidx[n]) for c, n, rt in method_specs),
    )
    class_defs = section(6, 1, bytes(32))
    data_off = len(buf)

    sdata = bytearray()
    soffs = []
    base_s = len(buf)
    for s in strings:
        soffs.append(base_s + len(sdata))
        u16_len = len(decode_mutf8_units(s)) // 2
        sdata.extend(uleb(u16_len) + s + b'\0')
    section(0x2002, len(strings), bytes(sdata), align=1)
    for i, off in enumerate(soffs):
        struct.pack_into('<I', buf, string_ids + 4 * i, off)

    bodies = {
        # const/high16 v0, 0x3f80 (1.0f); return v0
        b'mFloat': (2, 1, 0, struct.pack('<BBH', 0x15, 0, 0x3F80) + b'\x0f\x00'),
        # const/high16 v0, 0x8000 (-0.0f); return v0
        b'mNegZero': (2, 1, 0, struct.pack('<BBH', 0x15, 0, 0x8000) + b'\x0f\x00'),
        # const-wide/high16 v0, 0x3ff0 (1.0d); return-wide v0
        b'mDouble': (3, 1, 0, struct.pack('<BBH', 0x19, 0, 0x3FF0) + b'\x10\x00'),
        # const-string v0, "x\ud800y"; return-object v0
        b'mSurrogate': (
            2,
            1,
            0,
            struct.pack('<BBH', 0x1A, 0, sidx[b'x\xed\xa0\x80y']) + b'\x11\x00',
        ),
        # const-string v0, "android.view.View$AttachInfo"; return-object v0
        b'mDollar': (
            2,
            1,
            0,
            struct.pack('<BBH', 0x1A, 0, sidx[b'android.view.View$AttachInfo']) + b'\x11\x00',
        ),
    }

    virtuals = sorted([(midx[m], m[1]) for m in method_specs])
    buf.extend(b'\0' * (-len(buf) % 4))
    first_code = len(buf)
    code_offs = {}
    for _, n in virtuals:
        buf.extend(b'\0' * (-len(buf) % 4))
        code_offs[n] = len(buf)
        regs, ins_sz, outs_sz, insns = bodies[n]
        buf.extend(struct.pack('<HHHHII', regs, ins_sz, outs_sz, 0, 0, len(insns) // 2) + insns)
    sections.append((0x2001, len(virtuals), first_code))

    cdata = bytearray(uleb(0) + uleb(0) + uleb(0) + uleb(len(virtuals)))
    prev_m = 0
    for m_id, n in virtuals:
        cdata.extend(uleb(m_id - prev_m) + uleb(0x0001) + uleb(code_offs[n]))
        prev_m = m_id
    class_data = section(0x2000, 1, bytes(cdata), align=1)
    struct.pack_into(
        '<IIIIIIII',
        buf,
        class_defs,
        tidx[b'Lp/ConstProbe;'],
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
class ConstCheckTests(unittest.TestCase):
    def test_mutf8_units_preserve_null_and_lone_surrogates(self):
        # Null '\0', lone high surrogate 0xD800, and paired emoji 0xD83D 0xDE00
        raw = b'a\xc0\x80\xed\xa0\x80\xed\xa0\xbd\xed\xb8\x80z'
        u16 = decode_mutf8_units(raw)
        units = struct.unpack(f'>{len(u16) // 2}H', u16)
        self.assertEqual(units, (0x0061, 0x0000, 0xD800, 0xD83D, 0xDE00, 0x007A))

    def test_rewrite_nested_preserves_string_char_and_comment_literals(self):
        src = (
            'Class<?> c = Class.forName("android.view.View$AttachInfo");\n'
            'int x = android.os.Build$VERSION.SDK_INT;\n'
            'String q = "escaped \\"java.util.Map$Entry\\" stay";\n'
        )
        out = rewrite_nested(src)
        self.assertIn('"android.view.View$AttachInfo"', out)
        self.assertIn('"escaped \\"java.util.Map$Entry\\" stay"', out)
        self.assertIn('android.os.Build.VERSION.SDK_INT', out)

    def test_parse_class_consts_extracts_exact_bit_patterns_and_concat(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'ConstSample.java'
            src.write_text(
                'public class ConstSample {\n'
                '    public static final float NEG_ZERO = -0.0f;\n'
                '    public String fmt(int x) {\n'
                '        float f = -0.0f;\n'
                '        double d = 1.5;\n'
                '        return "pre:" + x + ":" + f + ":" + d + ":post";\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            res = subprocess.run([JAVAC, '-d', tmp, str(src)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            parsed = parse_class_consts((Path(tmp) / 'ConstSample.class').read_bytes())
            self.assertEqual(parsed['field_cvals'][('NEG_ZERO', 'F')], ('F', 0x80000000))
            _, mconsts, _ = parsed['methods'][('fmt', '(I)Ljava/lang/String;')]
            self.assertIn(('F', 0x80000000, 'const'), mconsts)
            self.assertIn(('D', 0x3FF8000000000000, 'const'), mconsts)
            self.assertIn(('S', decode_mutf8_units(b'pre:'), 'concat'), mconsts)
            self.assertIn(('S', decode_mutf8_units(b':post'), 'concat'), mconsts)

    def test_integers_are_checked_at_their_uses_before_range_exemptions(self):
        from test_corpus import _build_custom_dex

        cls = b'Lp/Use;'
        send = (b'send', b'V', (b'I', b'I'))
        field = (cls, b'flags', b'I')

        def arguments(c):
            return (
                b'\x12\x00\x12\x11'  # v0 = 0, v1 = 1
                + struct.pack('<BBHH', 0x71, 0x20, c['m'][(cls, *send)], 0x10)
                + b'\x0e\x00'
            )

        def payload(c):
            return (
                b'\x12\x30' + struct.pack('<BBH', 0x23, 0, c['t'][b'[B'])
                + struct.pack('<BBi', 0x26, 0, 5) + b'\x11\x00\x00\x00'
                + struct.pack('<HHIbbbB', 0x300, 1, 3, -1, 1, 2, 0)
            )

        def mixed(c):
            return (
                b'\x12\x10' + struct.pack('<BBH', 0x23, 1, c['t'][b'[F'])
                + b'\x12\x02\x4b\x02\x01\x02'  # float[0] = +0.0f
                + struct.pack('<BBHH', 0x24, 0x10, c['t'][b'[I'], 0)
                + b'\x0c\x00\x11\x00'
            )

        def store(c):
            return b'\x12\x10' + struct.pack('<BBH', 0x67, 0, c['f'][field]) + b'\x0e\x00'

        dex = _build_custom_dex([{
            'desc': cls, 'access': 1, 'super': b'Ljava/lang/Object;',
            'sfields': [(b'flags', b'I', 9)],
            'directs': [
                (*send, 0x109, None),
                (b'args', b'V', (), 9, (2, 0, 2, arguments)),
                (b'put', b'V', (), 9, (1, 0, 0, store)),
                (b'data', b'[B', (), 9, (1, 0, 0, payload)),
                (b'mixed', b'[I', (b'[F',), 9, (4, 1, 1, mixed)),
                (b'filled', b'[I', (), 9, (2, 0, 2, lambda c: (
                    b'\x12\x10\x12\x21' + struct.pack('<BBHH', 0x24, 0x20, c['t'][b'[I'], 0x10)
                    + b'\x0c\x00\x11\x00'
                ))),
                (b'range', b'[I', (), 9, (2, 0, 2, lambda c: (
                    b'\x12\x10\x12\x21' + struct.pack('<BBHH', 0x25, 2, c['t'][b'[I'], 0)
                    + b'\x0c\x00\x11\x00'
                ))),
                (b'side', b'I', (b'I',), 9, (2, 1, 0, lambda _: (
                    b'\x12\x10\x98\x00\x00\x01\x0f\x00'
                ))),
                (b'mask', b'I', (b'I',), 9, (2, 1, 0, lambda _: (
                    b'\xdd\x00\x01\x0f\xde\x00\x00\x10\x0f\x00'  # (x & 15) | 16
                ))),
                (b'index', b'I', (b'[I',), 9, (2, 1, 0, lambda _: (
                    b'\x12\x00\x44\x00\x01\x00\x0f\x00'
                ))),
                (b'lower', b'I', (b'I',), 9, (2, 1, 0, lambda _: (
                    b'\x12\x30\x35\x01\x04\x00\x12\x10\x0f\x00\x12\x00\x0f\x00'
                ))),
                (b'sub', b'I', (b'I',), 9, (1, 1, 0, lambda _: b'\xd8\x00\x00\xfd\x0f\x00')),
                (b'shift', b'I', (b'I',), 9, (1, 1, 0, lambda _: b'\xe0\x00\x00\x22\x0f\x00')),
                (b'code', b'I', (), 9, (1, 0, 0, lambda _: b'\x12\x00\x0f\x00')),
                (b'both', b'I', (b'I', b'I'), 9, (3, 2, 0, lambda _: (
                    b'\x12\x10\x33\x01\x07\x00\x12\x20\x33\x02\x04\x00'
                    b'\x12\x10\x0f\x00\x12\x00\x0f\x00'
                ))),
                (b'arm', b'I', (b'I', b'I'), 9, (3, 2, 0, lambda _: (
                    b'\x38\x01\x04\x00\x01\x10\x28\x02\x12\x00\xb0\x20\x0f\x00'
                ))),
                (b'wide', b'J', (b'J',), 9, (4, 2, 0, lambda _: (
                    b'\x16\x00\x01\x00\xa0\x00\x02\x00\x10\x00'  # x & 1L
                ))),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / 'Use.java'
            p = root / 'classes.dex'
            p.write_bytes(dex)
            for bad in (False, True):
                f.write_text(f"""
                    package p;
                    public class Use {{
                        static int flags;
                        static native void send(int a, int b);
                        static void args() {{ send({ '1, 0' if bad else '0, 1' }); }}
                        static void put() {{ flags = {0 if bad else 1}; }}
                        static byte[] data() {{ return new byte[] {{-1, {'2, 1' if bad else '1, 2'}}}; }}
                        static int[] mixed(float[] f) {{
                            float[] fs = new float[1];
                            fs[0] = 0.0f;
                            return new int[] {{ {0 if bad else 1} }};
                        }}
                        static int[] filled() {{ return new int[] {{ {'2, 1' if bad else '1, 2'} }}; }}
                        static int[] range() {{ return new int[] {{ {'2, 1' if bad else '1, 2'} }}; }}
                        static int side(int x) {{ return {'x << 1' if bad else '1 << x'}; }}
                        static int mask(int x) {{ return (x & {16 if bad else '(7 + 8)'}) | 16; }}
                        static int index(int[] a) {{ return a[{1 if bad else 0}]; }}
                        static int lower(int x) {{ return x <= {3 if bad else 2} ? 1 : 0; }}
                        static int sub(int x) {{ return x - {4 if bad else 3}; }}
                        static int shift(int x) {{ return x << {3 if bad else 2}; }}
                        static int code() {{ return {1 if bad else 0}; }}
                        static int both(int x, int y) {{ return x == {2 if bad else 1} && y == {1 if bad else 2} ? 1 : 0; }}
                        static int arm(int x, int y) {{ return ((x == 0) ? {1 if bad else 0} : x) + y; }}
                        static long wide(long x) {{ return x & {0 if bad else 1}L; }}
                    }}
                """, encoding='utf-8')
                subprocess.run([JAVAC, '-d', str(root), str(f)], check=True)
                model = _load_dex_model(str(p), 'classes.dex')
                try:
                    result = compare_consts(model, root)
                finally:
                    _reset_util_hooks()
                expected = {'args', 'put', 'mask', 'index', 'lower', 'sub', 'shift', 'code', 'wide', 'both', 'arm', 'data', 'side', 'filled', 'range', 'mixed'}
                self.assertEqual({s[1] for s in result['const_shifts']}, expected if bad else set(),
                                 result['const_shifts'])
                stats = result['stats']
                self.assertEqual(
                    stats['compared_methods'],
                    stats['exact_match_methods'] + stats['sugar_equivalent_methods']
                    + len(result['const_shifts']) + len(result['dead_dex_consts']),
                )
                if bad:
                    args = next(s for s in result['const_shifts'] if s[1] == 'args')
                    self.assertEqual({c[2] for c in args[4]}, {'use:arg/send/2/0/I', 'use:arg/send/2/1/I'})

    def test_boolean_arm_copies_keep_their_own_integer_comparison(self):
        from test_corpus import _build_custom_dex

        owner = b'Lp/Flags;'
        predicate = (owner, b'flag', b'Z', ())
        consume = (owner, b'tick', b'V', ())

        def branch(c, copy):
            return (
                b'\x12\x00\x12\x11'                                 # result = 0, one = 1
                + struct.pack('<BBHH', 0x71, 0, c['m'][predicate], 0)
                + b'\x0a\x02'                                       # v2 = flag()
                + struct.pack('<BBh', 0x33, 0x12, 2 + len(copy) // 2)
                + copy                                              # if (v2 == one) result = one
                + b'\x38\x00\x05\x00'                               # if (result == 0) return
                + struct.pack('<BBHH', 0x71, 0, c['m'][consume], 0)
                + b'\x0e\x00'
            )

        dex = _build_custom_dex([{
            'desc': owner, 'super': b'Ljava/lang/Object;', 'access': 1,
            'directs': [
                (b'flag', b'Z', (), 0x109, None), (b'tick', b'V', (), 0x109, None),
                (b'shortCopy', b'V', (), 9, (3, 0, 0, lambda c: branch(c, b'\x01\x10'))),
                (b'longCopy', b'V', (), 9, (3, 0, 0, lambda c: branch(c, b'\x02\x00\x01\x00'))),
            ],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / 'classes.dex'
            p.write_bytes(dex)
            src = root / 'Flags.java'
            body = """
                static void NAME() {
                    int pc = 0, result = 0;
                    boolean probe = false;
                    for (;;) switch (pc) {
                        case 0: probe = flag(); pc = 1; continue;
                        case 1: if (probe == true) result = 1; pc = 2; continue;
                        default: if (result != LIMIT) tick(); return;
                    }
                }
            """
            for limit in (0, 1, 2):
                src.write_text(
                    'package p; class Flags { static native boolean flag(); static native void tick();'
                    + ''.join(body.replace('NAME', n).replace('LIMIT', str(limit))
                              for n in ('shortCopy', 'longCopy')) + '}',
                    encoding='utf-8',
                )
                subprocess.run([JAVAC, '-d', tmp, str(src)], check=True)
                try:
                    result = compare_consts(_load_dex_model(str(p), 'classes.dex'), root)
                finally:
                    _reset_util_hooks()
                self.assertEqual({s[1] for s in result['const_shifts']},
                                 {'shortCopy', 'longCopy'} if limit else set(),
                                 result['const_shifts'])

    def test_joined_mask_arms_are_paired_by_the_opposite_operand(self):
        from droidasc.gates.const_check import _IntegerUses

        def masks(dex, *arms):
            uses = _IntegerUses(dex)
            for mask, values in arms:
                uses.binary('I_OR', ('INT_PHI', frozenset(values), False), ('LIT_I', mask))
            return uses

        # A materialized boolean adds a 1 only to the first use. Different
        # sets of constant arms at a second use must not cancel this out.
        expected = masks(True, (2, [0]), (4, [0, 2]))
        actual = masks(False, (2, [0, 1]), (4, [0]))
        self.assertFalse(list(expected.differences(actual)))
        other = masks(False, (2, [2]), (4, [0, 2]))
        self.assertTrue(list(expected.differences(other)))
        swapped = masks(False, (2, [1]), (4, [0]))
        self.assertTrue(list(masks(True, (2, [0]), (4, [1])).differences(swapped)))

    def test_corpus_dex_has_zero_const_shifts(self):
        res = run_const_check(str(CORPUS_DEX), jobs=2)
        self.assertGreater(res['compiled_top_files'], 0)
        self.assertGreater(res['stats']['compared_methods'], 50)
        self.assertEqual(res['field_const_shifts'], [])
        self.assertEqual(res['const_shifts'], [])

    def test_tightened_const_check_catches_1ulp_negzero_surrogate_and_dollar_shifts(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            cls_src = t / 'cls_src'
            cls_out = t / 'cls_out'
            cls_src.mkdir()
            cls_out.mkdir()
            dex_path.write_bytes(_build_const_probe_dex())
            (cls_src / 'ConstProbe.java').write_text(
                'package p;\n'
                'public class ConstProbe {\n'
                '    public float mFloat() { return 1.0000001f; }\n'
                '    public float mNegZero() { return 0.0f; }\n'
                '    public double mDouble() { return 1.0000000000000002; }\n'
                '    public String mSurrogate() { return "x\\ufffdy"; }\n'
                '    public String mDollar() { return "android.view.View.AttachInfo"; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(cls_out), str(cls_src / 'ConstProbe.java')], check=True)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                res = compare_consts(model, cls_out)
            finally:
                _reset_util_hooks()
            flagged = {m_name for _, m_name, _, _, _ in res['const_shifts']}
            self.assertEqual(
                flagged,
                {'mFloat', 'mNegZero', 'mDouble', 'mSurrogate', 'mDollar'},
            )

    def test_cfg_const_fold_accepts_cross_branch_fold_and_rejects_unfolded_drift(self):
        from test_corpus import _build_custom_dex

        def neg_zero_branch(c):
            # v0 = 0 (0.0f); if (p0 == 0) goto ret; v1 = -1; v1 = int-to-float v1; v0 = v0 * v1; ret: return v0
            return (
                b'\x12\x00'
                + b'\x38\x02\x06\x00'
                + b'\x12\xf1'
                + b'\x82\x11'
                + b'\xc8\x10'
                + b'\x0f\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/FoldProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'foldOk', b'F', (b'I',), 0x0009, (3, 1, 0, neg_zero_branch)),
                        (b'foldDrift', b'F', (b'I',), 0x0009, (3, 1, 0, neg_zero_branch)),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)
            src_f = t / 'FoldProbe.java'
            cls_d = t / 'cls'
            cls_d.mkdir()
            src_f.write_text(
                'package p;\n'
                'public class FoldProbe {\n'
                '    public static float foldOk(int p) { float v = 0.0f; if (p != 0) v = 0.0f * ((float) -1); return v; }\n'
                '    public static float foldDrift(int p) { float v = 0.0f; if (p != 0) v = -0.5f; return v; }\n'
                '}\n'
            )
            subprocess.run([JAVAC, '-d', str(cls_d), str(src_f)], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                res = compare_consts(model, cls_d)
            finally:
                _reset_util_hooks()
            self.assertEqual([m for _, m, *_ in res['const_shifts']], ['foldDrift'])


if __name__ == '__main__':
    unittest.main()
