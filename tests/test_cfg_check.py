"""Unit and corpus tests for tests/java_cfg_check.py."""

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

import java_cfg_check as cfg_mod  # noqa: E402
from java_invoke_check import _load_dex_model, _reset_util_hooks  # noqa: E402
from test_corpus import _build_custom_dex  # noqa: E402
from test_roundtrip import JAVAC  # noqa: E402

CORPUS_DEX = TESTS_DIR / 'corpus' / 'corpus.dex'


def _compile_java(tmp: Path, sources: dict) -> Path:
    src_d = tmp / 'src'
    cls_d = tmp / 'cls'
    src_d.mkdir(parents=True, exist_ok=True)
    cls_d.mkdir(parents=True, exist_ok=True)
    files = []
    for rel, code in sources.items():
        fp = src_d / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(code, encoding='utf-8')
        files.append(str(fp))
    subprocess.run([JAVAC, '--release', '17', '-d', str(cls_d), *files], check=True)
    return cls_d


def _build_sample_dex() -> bytes:
    """Build DEX matching `orig_java` for `p.Sample` in pure Python (no external D8/R8 required)."""
    def nop_ret(_c):
        return b'\x0e\x00'

    def loop_m(c):
        # int i = 0; while (i < n) { a(); i++; }
        ma = c['m'][(b'Lp/Sample;', b'a', b'V', ())]
        return (
            b'\x12\x00'  # 0000: const/4 v0, 0
            + b'\x35\x10\x08\x00'  # 0001: if-ge v0, v1 (p0), +8 -> 0009
            + struct.pack('<BBHH', 0x71, 0x00, ma, 0x0000)  # 0003: invoke-static a()
            + b'\xd8\x00\x00\x01'  # 0006: add-int/lit8 v0, v0, 1
            + b'\x28\xf9'  # 0008: goto -7 -> 0001
            + b'\x0e\x00'  # 0009: return-void
        )

    def noloop_m(c):
        # if (n > 0) a();
        ma = c['m'][(b'Lp/Sample;', b'a', b'V', ())]
        return (
            b'\x3d\x00\x05\x00'  # 0000: if-lez v0, +5 -> 0005
            + struct.pack('<BBHH', 0x71, 0x00, ma, 0x0000)
            + b'\x0e\x00'
        )

    def ord_cond(c):
        # if (x < y) a();
        ma = c['m'][(b'Lp/Sample;', b'a', b'V', ())]
        return (
            b'\x35\x10\x05\x00'  # 0000: if-ge v0, v1, +5 -> 0005
            + struct.pack('<BBHH', 0x71, 0x00, ma, 0x0000)
            + b'\x0e\x00'
        )

    def long_cond(c):
        # if (x < y) a();  (x=v0..v1, y=v2..v3 -> regs=5, ins=4: v1..v2=x, v3..v4=y)
        ma = c['m'][(b'Lp/Sample;', b'a', b'V', ())]
        return (
            b'\x31\x00\x01\x03'  # 0000: cmp-long v0, v1, v3
            + b'\x3b\x00\x05\x00'  # 0002: if-gez v0, +5 -> 0007
            + struct.pack('<BBHH', 0x71, 0x00, ma, 0x0000)
            + b'\x0e\x00'
        )

    def sw_fn(c):
        # switch (x) { case 10: a(); break; case 20: b(); break; }
        ma = c['m'][(b'Lp/Sample;', b'a', b'V', ())]
        mb = c['m'][(b'Lp/Sample;', b'b', b'V', ())]
        return (
            struct.pack('<BBi', 0x2c, 0x00, 12)  # 0000: sparse-switch v0, +12 -> 000c
            + b'\x0e\x00'  # 0003: return-void (default)
            + struct.pack('<BBHH', 0x71, 0x00, ma, 0x0000)  # 0004: case 10 -> a()
            + b'\x0e\x00'  # 0007: return-void
            + struct.pack('<BBHH', 0x71, 0x00, mb, 0x0000)  # 0008: case 20 -> b()
            + b'\x0e\x00'  # 000b: return-void
            # 000c: sparse-switch-payload (ident=0x0200, size=2, keys=[10,20], targets=[+4,+8])
            + struct.pack('<HHiiII', 0x0200, 2, 10, 20, 4, 8)
        )

    def mutex_branches(c):
        # if (x > 0) a(); else b();
        ma = c['m'][(b'Lp/Sample;', b'a', b'V', ())]
        mb = c['m'][(b'Lp/Sample;', b'b', b'V', ())]
        return (
            b'\x3d\x00\x06\x00'  # 0000: if-lez v0, +6 -> 0006
            + struct.pack('<BBHH', 0x71, 0x00, ma, 0x0000)  # 0002: a()
            + b'\x0e\x00'  # 0005: return-void
            + struct.pack('<BBHH', 0x71, 0x00, mb, 0x0000)  # 0006: b()
            + b'\x0e\x00'  # 0009: return-void
        )

    def seq_reach(c):
        # if (x > 0) a(); b();
        ma = c['m'][(b'Lp/Sample;', b'a', b'V', ())]
        mb = c['m'][(b'Lp/Sample;', b'b', b'V', ())]
        return (
            b'\x3d\x00\x05\x00'  # 0000: if-lez v0, +5 -> 0005
            + struct.pack('<BBHH', 0x71, 0x00, ma, 0x0000)  # 0002: a()
            + struct.pack('<BBHH', 0x71, 0x00, mb, 0x0000)  # 0005: b()
            + b'\x0e\x00'
        )

    return _build_custom_dex(
        [
            {
                'desc': b'Lp/Sample;',
                'access': 0x0001,
                'super': b'Ljava/lang/Object;',
                'directs': [
                    (b'a', b'V', (), 0x0009, (0, 0, 0, nop_ret)),
                    (b'b', b'V', (), 0x0009, (0, 0, 0, nop_ret)),
                    (b'longCond', b'V', (b'J', b'J'), 0x0009, (5, 4, 0, long_cond)),
                    (b'loopM', b'V', (b'I',), 0x0009, (2, 1, 0, loop_m)),
                    (b'mutexBranches', b'V', (b'I',), 0x0009, (1, 1, 0, mutex_branches)),
                    (b'noLoopM', b'V', (b'I',), 0x0009, (1, 1, 0, noloop_m)),
                    (b'ordCond', b'V', (b'I', b'I'), 0x0009, (2, 2, 0, ord_cond)),
                    (b'seqReach', b'V', (b'I',), 0x0009, (1, 1, 0, seq_reach)),
                    (b'swKeys', b'V', (b'I',), 0x0009, (1, 1, 0, sw_fn)),
                    (b'swSwap', b'V', (b'I',), 0x0009, (1, 1, 0, sw_fn)),
                ],
            }
        ]
    )


def _build_pure_dex() -> bytes:
    """Build DEX matching `orig_java` for `p.Pure` in pure Python (no external D8/R8 required)."""
    def exact_math(_c):
        # regs: v0, v1, v2=a, v3=b -> if (b == 0) return a; return (a / b) * 31 + (a % b);
        return (
            b'\x39\x03\x03\x00'  # 0000: if-nez v3, +3 -> 0003
            + b'\x0f\x02'  # 0002: return v2
            + b'\x93\x00\x02\x03'  # 0003: div-int v0, v2, v3
            + b'\xda\x00\x00\x1f'  # 0005: mul-int/lit8 v0, v0, 31
            + b'\x94\x01\x02\x03'  # 0007: rem-int v1, v2, v3
            + b'\x90\x00\x00\x01'  # 0009: add-int v0, v0, v1
            + b'\x0f\x00'  # 000b: return v0
        )

    def neg_zero_keep(_c):
        # neg-float v0, v0; return v0
        return b'\x7f\x00\x0f\x00'

    def branch_polarity(_c):
        # if (x > 0) return x + 10; else return x - 10;
        return (
            b'\x3d\x01\x05\x00'  # 0000: if-lez v1, +5 -> 0005
            + b'\xd8\x00\x01\x0a'  # 0002: add-int/lit8 v0, v1, 10
            + b'\x0f\x00'  # 0004: return v0
            + b'\xd8\x00\x01\xf6'  # 0005: add-int/lit8 v0, v1, -10
            + b'\x0f\x00'  # 0007: return v0
        )

    def sum_prefix(_c):
        # regs: v0=s, v1=i, v2=lim, v3=n: lim = n & 7; for (i=0; i<lim; i++) s+=i; return s;
        return (
            b'\x12\x00'  # 0000: const/4 v0, 0
            + b'\x12\x01'  # 0001: const/4 v1, 0
            + b'\xdd\x02\x03\x07'  # 0002: and-int/lit8 v2, v3, 7
            + b'\x35\x21\x06\x00'  # 0004: if-ge v1, v2, +6 -> 000a
            + b'\xb0\x10'  # 0006: add-int/2addr v0, v1
            + b'\xd8\x01\x01\x01'  # 0007: add-int/lit8 v1, v1, 1
            + b'\x28\xfb'  # 0009: goto -5 -> 0004
            + b'\x0f\x00'  # 000a: return v0
        )

    def bump_array(_c):
        # regs: v0=tmp, v1=idx0, v2=arr: if (arr != null && arr.length > 0) arr[0] += 5;
        return (
            b'\x38\x02\x0b\x00'  # 0000: if-eqz v2, +11 -> 000b
            + b'\x21\x20'  # 0002: array-length v0, v2
            + b'\x3d\x00\x08\x00'  # 0003: if-lez v0, +8 -> 000b
            + b'\x12\x01'  # 0005: const/4 v1, 0
            + b'\x44\x00\x02\x01'  # 0006: aget v0, v2, v1
            + b'\xd8\x00\x00\x05'  # 0008: add-int/lit8 v0, v0, 5
            + b'\x4b\x00\x02\x01'  # 000a: aput v0, v2, v1 (2 words -> 000c)
            + b'\x0e\x00'  # 000c: return-void
        )

    def bump_array_fixed(_c):
        return (
            b'\x38\x02\x0c\x00'  # 0000: if-eqz v2, +12 -> 000c
            + b'\x21\x20'  # 0002: array-length v0, v2
            + b'\x3d\x00\x09\x00'  # 0003: if-lez v0, +9 -> 000c
            + b'\x12\x01'  # 0005: const/4 v1, 0
            + b'\x44\x00\x02\x01'  # 0006: aget v0, v2, v1
            + b'\xd8\x00\x00\x05'  # 0008: add-int/lit8 v0, v0, 5
            + b'\x4b\x00\x02\x01'  # 000a: aput v0, v2, v1
            + b'\x0e\x00'  # 000c: return-void
        )

    def must_be_non_neg(c):
        # regs: v0=exc/res, v1=x: if (x < 0) throw new IllegalArgumentException(); return x * 2;
        iae_t = c['t'][b'Ljava/lang/IllegalArgumentException;']
        iae_init = c['m'][(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', ())]
        return (
            b'\x3b\x01\x07\x00'  # 0000: if-gez v1, +7 -> 0007
            + struct.pack('<BBH', 0x22, 0x00, iae_t)  # 0002: new-instance v0, IllegalArgumentException
            + struct.pack('<BBHH', 0x70, 0x10, iae_init, 0x0000)  # 0004: invoke-direct {v0}, <init>()V
            + b'\x27\x00'  # 0007->wait 0004+3=0007! so if-gez target is +8 -> 0008!
        )

    def must_be_non_neg_fixed(c):
        iae_t = c['t'][b'Ljava/lang/IllegalArgumentException;']
        iae_init = c['m'][(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', ())]
        return (
            b'\x3b\x01\x08\x00'  # 0000: if-gez v1, +8 -> 0008
            + struct.pack('<BBH', 0x22, 0x00, iae_t)  # 0002: new-instance v0
            + struct.pack('<BBHH', 0x70, 0x10, iae_init, 0x0000)  # 0004: invoke-direct {v0}, <init>()V
            + b'\x27\x00'  # 0007: throw v0
            + b'\xda\x00\x01\x02'  # 0008: mul-int/lit8 v0, v1, 2
            + b'\x0f\x00'  # 000a: return v0
        )

    return _build_custom_dex(
        [
            {
                'desc': b'Lp/Pure;',
                'access': 0x0001,
                'super': b'Ljava/lang/Object;',
                'directs': [
                    (b'branchPolarity', b'I', (b'I',), 0x0009, (2, 1, 0, branch_polarity)),
                    (b'bumpArray', b'V', (b'[I',), 0x0009, (3, 1, 0, bump_array_fixed)),
                    (b'exactMath', b'I', (b'I', b'I'), 0x0009, (4, 2, 0, exact_math)),
                    (b'mustBeNonNeg', b'I', (b'I',), 0x0009, (2, 1, 1, must_be_non_neg_fixed)),
                    (b'negZeroKeep', b'F', (b'F',), 0x0009, (1, 1, 0, neg_zero_keep)),
                    (b'sumPrefix', b'I', (b'I',), 0x0009, (4, 1, 0, sum_prefix)),
                ],
            }
        ],
        extra_methods=[(b'Ljava/lang/IllegalArgumentException;', b'<init>', b'V', ())],
    )


class CfgCheckTests(unittest.TestCase):
    @unittest.skipUnless(JAVAC, 'javac required')
    def test_corpus_dex_passes_static_and_differential_cfg_gate(self):
        res = cfg_mod.run_cfg_check(str(CORPUS_DEX), jobs=2, differential=True)
        self.assertGreater(res['stats']['compared_methods'], 150)
        self.assertEqual(res['cond_shifts'], [])
        self.assertEqual(res['switch_shifts'], [])
        self.assertEqual(res['loop_shifts'], [])
        self.assertEqual(res['path_shifts'], [])
        self.assertGreaterEqual(res['differential']['stats']['executed_methods'], 10)
        self.assertEqual(res['differential']['diff_shifts'], [])

    @unittest.skipUnless(JAVAC, 'javac required')
    def test_static_cfg_catches_loop_cond_switch_and_path_mutations(self):
        orig_java = {
            'p/Sample.java': (
                'package p;\n'
                'public class Sample {\n'
                '    public static void a() {}\n'
                '    public static void b() {}\n'
                '    public static void loopM(int n) {\n'
                '        int i = 0;\n'
                '        while (i < n) { a(); i++; }\n'
                '    }\n'
                '    public static void noLoopM(int n) {\n'
                '        if (n > 0) { a(); }\n'
                '    }\n'
                '    public static void ordCond(int x, int y) {\n'
                '        if (x < y) { a(); }\n'
                '    }\n'
                '    public static void longCond(long x, long y) {\n'
                '        if (x < y) { a(); }\n'
                '    }\n'
                '    public static void swKeys(int x) {\n'
                '        switch (x) {\n'
                '            case 10: a(); break;\n'
                '            case 20: b(); break;\n'
                '        }\n'
                '    }\n'
                '    public static void swSwap(int x) {\n'
                '        switch (x) {\n'
                '            case 10: a(); break;\n'
                '            case 20: b(); break;\n'
                '        }\n'
                '    }\n'
                '    public static void mutexBranches(int x) {\n'
                '        if (x > 0) { a(); } else { b(); }\n'
                '    }\n'
                '    public static void seqReach(int x) {\n'
                '        if (x > 0) { a(); }\n'
                '        b();\n'
                '    }\n'
                '}\n'
            )
        }
        mutated_java = {
            'p/Sample.java': (
                'package p;\n'
                'public class Sample {\n'
                '    public static void a() {}\n'
                '    public static void b() {}\n'
                '    public static void loopM(int n) {\n'
                '        if (0 < n) { a(); }\n'
                '    }\n'
                '    public static void noLoopM(int n) {\n'
                '        while (n > 0) { a(); n--; }\n'
                '    }\n'
                '    public static void ordCond(int x, int y) {\n'
                '        if (x == y) { a(); }\n'
                '    }\n'
                '    public static void longCond(long x, long y) {\n'
                '        if (((int) x) < ((int) y)) { a(); }\n'
                '    }\n'
                '    public static void swKeys(int x) {\n'
                '        switch (x) {\n'
                '            case 10: a(); break;\n'
                '            case 30: b(); break;\n'
                '        }\n'
                '    }\n'
                '    public static void swSwap(int x) {\n'
                '        switch (x) {\n'
                '            case 10: b(); break;\n'
                '            case 20: a(); break;\n'
                '        }\n'
                '    }\n'
                '    public static void mutexBranches(int x) {\n'
                '        if (x > 0) { a(); }\n'
                '        b();\n'
                '    }\n'
                '    public static void seqReach(int x) {\n'
                '        if (x > 0) { a(); return; }\n'
                '        b();\n'
                '    }\n'
                '}\n'
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(_build_sample_dex())
            clean_cls = _compile_java(t / 'ok', orig_java)
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                ok_res = cfg_mod.compare_cfg(model, clean_cls)
            finally:
                _reset_util_hooks()
            self.assertEqual(ok_res['loop_shifts'], [])
            self.assertEqual(ok_res['cond_shifts'], [])
            self.assertEqual(ok_res['switch_shifts'], [])
            self.assertEqual(ok_res['path_shifts'], [])

            bad_cls = _compile_java(t / 'bad', mutated_java)
            model2 = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                bad_res = cfg_mod.compare_cfg(model2, bad_cls)
            finally:
                _reset_util_hooks()

            self.assertEqual(
                {(m, d[0]) for _, m, _, d in bad_res['loop_shifts']},
                {('loopM', 'loop_lost'), ('noLoopM', 'spurious_loop_added')},
            )
            self.assertEqual(
                {(m, d[0]) for _, m, _, d in bad_res['cond_shifts']},
                {('ordCond', 'single_cond_kind_shift'), ('longCond', 'domain_lost')},
            )
            self.assertEqual(
                {(m, d[0]) for _, m, _, d in bad_res['switch_shifts']},
                {('swKeys', 'case_keys_differ'), ('swSwap', 'case_target_swapped')},
            )
            self.assertEqual(
                {(m, d[0]) for _, m, _, d in bad_res['path_shifts']},
                {('mutexBranches', 'branch_fallthrough_leak'), ('seqReach', 'reachable_path_severed')},
            )

    @unittest.skipUnless(JAVAC, 'javac required')
    def test_differential_execution_catches_branch_loop_array_and_exception_bugs(self):
        orig_java = {
            'p/Pure.java': (
                'package p;\n'
                'public class Pure {\n'
                '    public static int exactMath(int a, int b) {\n'
                '        if (b == 0) return a;\n'
                '        return (a / b) * 31 + (a % b);\n'
                '    }\n'
                '    public static float negZeroKeep(float x) {\n'
                '        return -x;\n'
                '    }\n'
                '    public static int branchPolarity(int x) {\n'
                '        return x > 0 ? (x + 10) : (x - 10);\n'
                '    }\n'
                '    public static int sumPrefix(int n) {\n'
                '        int s = 0;\n'
                '        for (int i = 0; i < (n & 7); i++) s += i;\n'
                '        return s;\n'
                '    }\n'
                '    public static void bumpArray(int[] arr) {\n'
                '        if (arr != null && arr.length > 0) arr[0] += 5;\n'
                '    }\n'
                '    public static int mustBeNonNeg(int x) {\n'
                '        if (x < 0) throw new IllegalArgumentException();\n'
                '        return x * 2;\n'
                '    }\n'
                '}\n'
            )
        }
        mutated_java = {
            'p/Pure.java': (
                'package p;\n'
                'public class Pure {\n'
                '    public static int exactMath(int a, int b) {\n'
                '        if (b == 0) return a;\n'
                '        return (a / b) * 31 + (a % b);\n'
                '    }\n'
                '    public static float negZeroKeep(float x) {\n'
                '        return 0.0f - x;\n'
                '    }\n'
                '    public static int branchPolarity(int x) {\n'
                '        return x >= 0 ? (x + 10) : (x - 10);\n'
                '    }\n'
                '    public static int sumPrefix(int n) {\n'
                '        int s = 0;\n'
                '        for (int i = 0; i <= (n & 7); i++) s += i;\n'
                '        return s;\n'
                '    }\n'
                '    public static void bumpArray(int[] arr) {\n'
                '        if (arr != null && arr.length > 0) arr[0] += 4;\n'
                '    }\n'
                '    public static int mustBeNonNeg(int x) {\n'
                '        if (x < 0) return -1;\n'
                '        return x * 2;\n'
                '    }\n'
                '}\n'
            )
        }
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(_build_pure_dex())
            cls_ok = _compile_java(t / 'ok', orig_java)
            m_ok = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                r_ok = cfg_mod.compare_differential(m_ok, cls_ok)
            finally:
                _reset_util_hooks()
            self.assertEqual(r_ok['stats']['executed_methods'], 6)
            self.assertEqual(r_ok['diff_shifts'], [])

            cls_bad = _compile_java(t / 'bad', mutated_java)
            m_bad = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                r_bad = cfg_mod.compare_differential(m_bad, cls_bad)
            finally:
                _reset_util_hooks()
            flagged = {m for _, m, *_ in r_bad['diff_shifts']}
            self.assertEqual(
                flagged,
                {'negZeroKeep', 'branchPolarity', 'sumPrefix', 'bumpArray', 'mustBeNonNeg'},
            )

    @unittest.skipUnless(
        JAVAC and __import__('droidasc.asc_client.inputs', fromlist=['_d8_command'])._d8_command(),
        'javac and d8 (D8, R8_JAR, or Android SDK) required',
    )
    def test_tinydex_matches_openjdk_via_d8_forward_oracle(self):
        """Independent forward-oracle test (zero dadguard involvement):
        compile Java -> .class with javac -> classes.dex with D8 (--debug and --release),
        and verify bit-for-bit agreement between TinyDexInterpreter and OpenJDK."""
        import zipfile
        from droidasc.asc_client import inputs

        oracle_java = {
            'oracle/DexOracleSuite.java': (
                'package oracle;\n'
                'public class DexOracleSuite {\n'
                '    public static int intDivRemCorner(int a, int b) {\n'
                '        int q = a / b;\n'
                '        int r = a % b;\n'
                '        return q * 31 + r;\n'
                '    }\n'
                '    public static long longDivRemCorner(long a, long b) {\n'
                '        long q = a / b;\n'
                '        long r = a % b;\n'
                '        return q * 31L + r;\n'
                '    }\n'
                '    public static int shiftMasking(int x, int s, long y, int ls) {\n'
                '        int ri = (x << s) ^ (x >> s) ^ (x >>> s);\n'
                '        long rl = (y << ls) ^ (y >> ls) ^ (y >>> ls);\n'
                '        return ri ^ (int) (rl ^ (rl >>> 32));\n'
                '    }\n'
                '    public static long primitiveCasts(int i, long j, float f, double d) {\n'
                '        long acc = ((byte) i) + ((short) i) + ((char) i) + ((int) j);\n'
                '        acc = acc * 31L + ((int) f) + ((long) f);\n'
                '        acc = acc * 31L + ((int) d) + ((long) d);\n'
                '        acc = acc * 31L + Float.floatToRawIntBits((float) d);\n'
                '        return acc;\n'
                '    }\n'
                '    public static int floatCmpAndRem(float a, float b) {\n'
                '        int mask = 0;\n'
                '        if (a < b) mask |= 1;\n'
                '        if (a <= b) mask |= 2;\n'
                '        if (a > b) mask |= 4;\n'
                '        if (a >= b) mask |= 8;\n'
                '        if (a == b) mask |= 16;\n'
                '        if (!(a < b)) mask |= 32;\n'
                '        if (!(a > b)) mask |= 64;\n'
                '        int remBits = Float.floatToRawIntBits(a % b);\n'
                '        int negBits = Float.floatToRawIntBits(-a);\n'
                '        return (mask * 131) ^ remBits ^ negBits;\n'
                '    }\n'
                '    public static long doubleCmpAndRem(double a, double b) {\n'
                '        long mask = 0L;\n'
                '        if (a < b) mask |= 1L;\n'
                '        if (a <= b) mask |= 2L;\n'
                '        if (a > b) mask |= 4L;\n'
                '        if (a >= b) mask |= 8L;\n'
                '        if (a == b) mask |= 16L;\n'
                '        if (!(a < b)) mask |= 32L;\n'
                '        if (!(a > b)) mask |= 64L;\n'
                '        long remBits = Double.doubleToRawLongBits(a % b);\n'
                '        long negBits = Double.doubleToRawLongBits(-a);\n'
                '        return (mask * 131L) ^ remBits ^ negBits;\n'
                '    }\n'
                '    public static int arrayExceptionOrder(int[] arr, int idx, int allocSize) {\n'
                '        arr[idx] += 7;\n'
                '        int[] tmp = new int[allocSize];\n'
                '        return arr[idx] + tmp.length;\n'
                '    }\n'
                '    public static int fillArrayLiteral(int sel) {\n'
                '        int[] table = new int[] { -128, -1, 0, 127, Integer.MIN_VALUE, Integer.MAX_VALUE };\n'
                '        return table[sel];\n'
                '    }\n'
                '    public static int packedAndSparseSwitch(int k) {\n'
                '        int p;\n'
                '        switch (k & 3) {\n'
                '            case 0: p = 11; break;\n'
                '            case 1: p = 22; break;\n'
                '            case 2: p = 33; break;\n'
                '            default: p = 44; break;\n'
                '        }\n'
                '        switch (k) {\n'
                '            case Integer.MIN_VALUE: return p + 1000;\n'
                '            case -100: return p + 2000;\n'
                '            case 0: return p + 3000;\n'
                '            case 100: return p + 4000;\n'
                '            case Integer.MAX_VALUE: return p + 5000;\n'
                '            default: return p - k;\n'
                '        }\n'
                '    }\n'
                '    public static int tryCatchDispatch(int mode, int[] arr) {\n'
                '        try {\n'
                '            if (mode == 0) return 100 / mode;\n'
                '            if (mode == 1) return arr[99];\n'
                '            if (mode == 2) throw new IllegalStateException("boom");\n'
                '            return arr.length + mode;\n'
                '        } catch (ArithmeticException e) {\n'
                '            return 701;\n'
                '        } catch (ArrayIndexOutOfBoundsException e) {\n'
                '            return 702;\n'
                '        }\n'
                '    }\n'
                '    public static String rangeHelper(long a, double b, int c, long d, String e) {\n'
                '        if (e == null) return "null:" + (a + c + d);\n'
                '        return e + ":" + (a ^ d) + ":" + (b > 0.0) + ":" + e.length();\n'
                '    }\n'
                '    public static String rangeCaller(long a, double b, int c, long d, String e) {\n'
                '        return rangeHelper(a + 1L, -b, c * 3, d - 1L, e);\n'
                '    }\n'
                '}\n'
            )
        }
        d8_cmd = inputs._d8_command()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            cls_dir = _compile_java(t / 'java', oracle_java)
            jar_path = t / 'oracle.jar'
            with zipfile.ZipFile(jar_path, 'w') as zf:
                for cf in sorted(cls_dir.rglob('*.class')):
                    zf.write(cf, cf.relative_to(cls_dir).as_posix())

            for mode_flag in ('--debug', '--release'):
                with self.subTest(d8_mode=mode_flag):
                    out_dir = t / f'dex_{mode_flag.lstrip("-")}'
                    out_dir.mkdir(parents=True, exist_ok=True)
                    subprocess.run(
                        [*d8_cmd, mode_flag, '--min-api', '26', '--output', str(out_dir), str(jar_path)],
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    dex_path = out_dir / 'classes.dex'
                    self.assertTrue(dex_path.is_file())
                    model = _load_dex_model(str(dex_path), 'classes.dex')
                    try:
                        res = cfg_mod.compare_differential(model, cls_dir, max_methods=50)
                        # A short count can be the first visible symptom of a JVM timeout
                        # or a mismatch on a method's first vector. Preserve the evidence.
                        details = {'stats': dict(res['stats']), 'first_shift': res['diff_shifts'][:1]}
                        self.assertEqual(res['stats']['executed_methods'], 12, details)
                        self.assertGreaterEqual(res['stats']['compared_cases'], 120, details)
                        self.assertEqual(res['diff_shifts'], [])

                        # Explicit multi-arg corner cases (null-before-bounds priority, MIN_VALUE/-1, NaN/-0.0)
                        interp = cfg_mod.TinyDexInterpreter(model['cls_records'])
                        dex_obj, _, cdef, _ = model['cls_records']['Loracle/DexOracleSuite;']
                        by_name = {m.name: m for m in cdef.methods}

                        # ((int[]) null)[-1] must raise NullPointerException, NOT ArrayIndexOutOfBoundsException
                        npe_out = interp.execute_case(
                            dex_obj, by_name['arrayExceptionOrder'], ['[I', 'I', 'I'], 'I', [None, -1, -5]
                        )
                        self.assertEqual(npe_out, {'status': 'exc', 'exc': 'java.lang.NullPointerException'})
                        oob_out = interp.execute_case(
                            dex_obj, by_name['arrayExceptionOrder'], ['[I', 'I', 'I'], 'I', [[10], -1, -5]
                        )
                        self.assertEqual(
                            oob_out, {'status': 'exc', 'exc': 'java.lang.ArrayIndexOutOfBoundsException'}
                        )
                        nas_out = interp.execute_case(
                            dex_obj, by_name['arrayExceptionOrder'], ['[I', 'I', 'I'], 'I', [[10], 0, -5]
                        )
                        self.assertEqual(
                            nas_out, {'status': 'exc', 'exc': 'java.lang.NegativeArraySizeException'}
                        )
                        # Integer.MIN_VALUE / -1 == Integer.MIN_VALUE and Integer.MIN_VALUE % -1 == 0
                        min_div = interp.execute_case(
                            dex_obj, by_name['intDivRemCorner'], ['I', 'I'], 'I', [-0x80000000, -1]
                        )
                        self.assertEqual(min_div['status'], 'ret')
                        self.assertEqual(min_div['value'], ((-0x80000000 * 31) & 0xFFFFFFFF) - 0x100000000)
                    finally:
                        _reset_util_hooks()

    def test_mechanical_cross_block_const_cmp_rule_with_negative_counterexample(self):
        # M7: Cross-block proven-constant `cmp-long` (JLS §15.28 constant folding across short-circuit &&)
        def fn_const_long_ok(_c):
            # v0..v1 = 0L; if (p0(v3) == 0) goto L_end (+6); cmp-long v2, v0, v0; if-ltz v2, L_end (+3); return v3; L_end: return 0
            return (
                b'\x16\x00\x00\x00'          # u=0: const-wide/16 v0, 0
                + b'\x38\x03\x07\x00'        # u=2: if-eqz v3(p0), +7 -> u=9
                + b'\x31\x02\x00\x00'        # u=4: cmp-long v2, v0, v0 (in block 1!)
                + b'\x3c\x02\x03\x00'        # u=6: if-gtz v2, +3 -> u=9
                + b'\x0f\x03'                # u=8: return v3
                + b'\x12\x02\x0f\x02'        # u=9: const/4 v2, 0; return v2
            )

        def fn_param_long_real(_c):
            # p0..p1 (v3..v4) is non-constant long parameter; p2 (v5) is boolean flag!
            # v0..v1 = 0L; if (v5 == 0) goto L_end; cmp-long v2, v3, v0; if-ltz v2, L_end; return v5; L_end: return 0
            return (
                b'\x16\x00\x00\x00'          # u=0: const-wide/16 v0, 0
                + b'\x38\x05\x07\x00'        # u=2: if-eqz v5(p2), +7 -> u=9
                + b'\x31\x02\x03\x00'        # u=4: cmp-long v2, v3(paramLong), v0
                + b'\x3a\x02\x03\x00'        # u=6: if-ltz v2, +3 -> u=9
                + b'\x0f\x05'                # u=8: return v5
                + b'\x12\x02\x0f\x02'        # u=9: const/4 v2, 0; return v2
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/ConstCmpProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'constLongFolded', b'I', (b'I',), 0x0009, (4, 1, 0, fn_const_long_ok)),
                        (b'paramLongMustNotFold', b'I', (b'J', b'I'), 0x0009, (6, 3, 0, fn_param_long_real)),
                    ],
                }
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)
            cls_d = _compile_java(
                t / 'j',
                {
                    'p/ConstCmpProbe.java': (
                        'package p;\n'
                        'public class ConstCmpProbe {\n'
                        '    public static int constLongFolded(int x) {\n'
                        '        if (x != 0 && (0L <= 0L)) return x;\n'
                        '        return 0;\n'
                        '    }\n'
                        '    // Negative counterexample: buggy Java lost `paramLong >= 0L`!\n'
                        '    public static int paramLongMustNotFold(long paramLong, int x) {\n'
                        '        if (x != 0) return x;\n'
                        '        return 0;\n'
                        '    }\n'
                        '}\n'
                    )
                },
            )
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                res = cfg_mod.compare_cfg(model, cls_d)
            finally:
                _reset_util_hooks()
            cond_methods = {m_n for _, m_n, _, _ in res['cond_shifts']}
            self.assertNotIn('constLongFolded', cond_methods)
            self.assertIn('paramLongMustNotFold', cond_methods)


if __name__ == '__main__':
    unittest.main()
