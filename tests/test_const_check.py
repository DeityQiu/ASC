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
