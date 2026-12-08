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
    def test_corpus_dex_passes_all_five_new_gates_with_zero_shifts(self):
        res = run_expr_check(str(CORPUS_DEX), jobs=1)
        self.assertGreaterEqual(res['stats']['compared_methods'], 190)
        self.assertEqual(res['arith_shifts'], [])
        self.assertEqual(res['array_shifts'], [])
        self.assertEqual(res['return_shifts'], [])
        self.assertEqual(res['monitor_shifts'], [])
        self.assertEqual(res['try_shifts'], [])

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
            self.assertEqual(ret_by_m, {'mRetRef': 'collapsed_return_to_null', 'mRetBool': 'disjoint_return'})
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


if __name__ == '__main__':
    unittest.main()
