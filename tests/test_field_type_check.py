"""Unit tests for tests/java_field_type_check.py."""
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

from dex_fixture import uleb  # noqa: E402
from tests.java_field_type_check import (  # noqa: E402
    compare_fields_and_types,
    parse_class_fields_and_types,
    run_field_type_check,
)
from tests.java_invoke_check import _load_dex_model, _reset_util_hooks  # noqa: E402

CORPUS_DEX = ROOT / 'tests' / 'corpus' / 'corpus.dex'
JAVAC = shutil.which('javac')


def _works(tool) -> bool:
    if not tool:
        return False
    try:
        return subprocess.run([tool, '-version'], capture_output=True).returncode == 0
    except OSError:
        return False


def _build_field_type_probe_dex() -> bytes:
    """Build a DEX with p/Super and p/Sub probing field hiding, direction, static, and type ops."""
    raw_strings = [
        b'I',
        b'Ljava/lang/CharSequence;',
        b'Ljava/lang/Integer;',
        b'Ljava/lang/Number;',
        b'Ljava/lang/Object;',
        b'Ljava/lang/String;',
        b'Lp/Sub;',
        b'Lp/Super;',
        b'V',
        b'VL',
        b'hidden',
        b'inherited',
        b'mCastShift',
        b'mClassShift',
        b'mDirShift',
        b'mHiddenShift',
        b'mInheritedOk',
        b'mInstOfShift',
        b'sField',
    ]
    strings = sorted(set(raw_strings))
    sidx = {s: i for i, s in enumerate(strings)}
    type_descs = sorted(
        [
            b'I',
            b'Ljava/lang/CharSequence;',
            b'Ljava/lang/Integer;',
            b'Ljava/lang/Number;',
            b'Ljava/lang/Object;',
            b'Ljava/lang/String;',
            b'Lp/Sub;',
            b'Lp/Super;',
            b'V',
        ],
        key=lambda d: sidx[d],
    )
    tidx = {d: i for i, d in enumerate(type_descs)}
    proto_specs = sorted(
        [(b'I', b'I', ()), (b'V', b'V', ()), (b'VL', b'I', (b'Ljava/lang/Object;',))],
        key=lambda p: (tidx[p[1]], tuple(tidx[x] for x in p[2])),
    )
    pidx = {(p[1], p[2]): i for i, p in enumerate(proto_specs)}
    p_int = (b'I', ())
    p_void = (b'V', ())
    p_obj_int = (b'I', (b'Ljava/lang/Object;',))

    field_specs = sorted(
        [
            (b'Lp/Super;', b'I', b'hidden'),
            (b'Lp/Super;', b'I', b'inherited'),
            (b'Lp/Sub;', b'I', b'hidden'),
            (b'Lp/Sub;', b'I', b'sField'),
        ],
        key=lambda f: (tidx[f[0]], sidx[f[2]], tidx[f[1]]),
    )
    fidx = {f: i for i, f in enumerate(field_specs)}

    method_specs = sorted(
        [
            (b'Lp/Sub;', b'mCastShift', p_obj_int),
            (b'Lp/Sub;', b'mClassShift', p_int),
            (b'Lp/Sub;', b'mDirShift', p_void),
            (b'Lp/Sub;', b'mHiddenShift', p_int),
            (b'Lp/Sub;', b'mInheritedOk', p_int),
            (b'Lp/Sub;', b'mInstOfShift', p_obj_int),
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
    field_ids = section(
        4,
        len(field_specs),
        b''.join(struct.pack('<HHI', tidx[c], tidx[ft], sidx[fn]) for c, ft, fn in field_specs),
    )
    _ = field_ids
    method_ids = section(
        5,
        len(method_specs),
        b''.join(struct.pack('<HHI', tidx[c], pidx[pr], sidx[n]) for c, n, pr in method_specs),
    )
    _ = method_ids
    class_defs = section(6, 2, bytes(64))
    data_off = len(buf)

    buf.extend(b'\0' * (-len(buf) % 4))
    tl_off = len(buf)
    sections.append((0x1001, 1, tl_off))
    buf.extend(struct.pack('<IH', 1, tidx[b'Ljava/lang/Object;']))
    for i, (sh, rt, ps) in enumerate(proto_specs):
        struct.pack_into('<III', buf, proto_ids + 12 * i, sidx[sh], tidx[rt], tl_off if ps else 0)

    sdata = b''.join(uleb(len(s)) + s + b'\0' for s in strings)
    soff = section(0x2002, len(strings), sdata, align=1)
    for i, s in enumerate(strings):
        struct.pack_into('<I', buf, string_ids + 4 * i, soff)
        soff += len(uleb(len(s))) + len(s) + 1

    # DEX method bodies on Lp/Sub;:
    # - mHiddenShift(): iget v0, p0, Lp/Super;->hidden:I ; return v0
    # - mInheritedOk(): iget v0, p0, Lp/Super;->inherited:I ; return v0
    # - mDirShift():    iget v0, p0, Lp/Super;->inherited:I ; return-void
    # - mInstOfShift(Object p1): instance-of v0, p1, Ljava/lang/String; ; return v0
    # - mClassShift():  const-class v0, Ljava/lang/String; ; const/4 v0, 0 ; return v0
    # - mCastShift(Object p1): check-cast p1, Ljava/lang/String; ; const/4 v0, 0 ; return v0
    bodies = {
        b'mHiddenShift': (
            2, 1, 0,
            struct.pack('<BBH', 0x52, 0x10, fidx[(b'Lp/Super;', b'I', b'hidden')]) + b'\x0f\x00',
        ),
        b'mInheritedOk': (
            2, 1, 0,
            struct.pack('<BBH', 0x52, 0x10, fidx[(b'Lp/Super;', b'I', b'inherited')]) + b'\x0f\x00',
        ),
        b'mDirShift': (
            2, 1, 0,
            struct.pack('<BBH', 0x52, 0x10, fidx[(b'Lp/Super;', b'I', b'inherited')]) + b'\x0e\x00',
        ),
        b'mInstOfShift': (
            2, 2, 0,
            struct.pack('<BBH', 0x20, 0x10, tidx[b'Ljava/lang/String;']) + b'\x0f\x00',
        ),
        b'mClassShift': (
            2, 1, 0,
            struct.pack('<BBH', 0x1C, 0x00, tidx[b'Ljava/lang/String;']) + b'\x12\x00\x0f\x00',
        ),
        b'mCastShift': (
            2, 2, 0,
            struct.pack('<BBH', 0x1F, 0x01, tidx[b'Ljava/lang/String;']) + b'\x12\x00\x0f\x00',
        ),
    }

    buf.extend(b'\0' * (-len(buf) % 4))
    first_code = len(buf)
    code_offs = {}
    for _, n, _ in method_specs:
        buf.extend(b'\0' * (-len(buf) % 4))
        code_offs[n] = len(buf)
        regs, ins_sz, outs_sz, insns = bodies[n]
        buf.extend(struct.pack('<HHHHII', regs, ins_sz, outs_sz, 0, 0, len(insns) // 2) + insns)
    sections.append((0x2001, len(method_specs), first_code))

    cdefs_order = [
        (b'Lp/Super;', b'Ljava/lang/Object;'),
        (b'Lp/Sub;', b'Lp/Super;'),
    ]
    first_cd = None
    for idx_cd, (cdesc, sdesc) in enumerate(cdefs_order):
        s_fields = sorted(
            fidx[(c, ft, fn)] for c, ft, fn in field_specs if c == cdesc and fn == b'sField'
        )
        i_fields = sorted(
            fidx[(c, ft, fn)] for c, ft, fn in field_specs if c == cdesc and fn != b'sField'
        )
        v_methods = sorted(
            (midx[(c, n, pr)], n) for c, n, pr in method_specs if c == cdesc
        )
        cd_bytes = bytearray(
            uleb(len(s_fields)) + uleb(len(i_fields)) + uleb(0) + uleb(len(v_methods))
        )
        prev_f = 0
        for f_id in s_fields:
            cd_bytes.extend(uleb(f_id - prev_f) + uleb(0x0009))
            prev_f = f_id
        prev_f = 0
        for f_id in i_fields:
            cd_bytes.extend(uleb(f_id - prev_f) + uleb(0x0001))
            prev_f = f_id
        prev_m = 0
        for m_id, n in v_methods:
            cd_bytes.extend(uleb(m_id - prev_m) + uleb(0x0001) + uleb(code_offs[n]))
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
        len(field_specs),
        field_ids,
        len(method_specs),
        method_ids,
        2,
        class_defs,
        len(buf) - data_off,
        data_off,
    )
    buf[12:32] = hashlib.sha1(buf[32:]).digest()
    struct.pack_into('<I', buf, 8, zlib.adler32(buf[12:]) & 0xFFFFFFFF)
    return bytes(buf)


@unittest.skipUnless(_works(JAVAC), 'needs a JDK')
class FieldTypeCheckTests(unittest.TestCase):
    def test_parse_class_fields_and_types_extracts_ops_and_prim_class(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'Sample.java'
            src.write_text(
                'public class Sample {\n'
                '    public int x;\n'
                '    public Object run(Object o) {\n'
                '        if (o instanceof String) {\n'
                '            this.x = ((String) o).length();\n'
                '            return new int[]{this.x, int.class.hashCode(), String.class.hashCode()};\n'
                '        }\n'
                '        return new Object();\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', tmp, str(src)], check=True)
            parsed = parse_class_fields_and_types((Path(tmp) / 'Sample.class').read_bytes())
            self.assertEqual(parsed['this'], 'Sample')
            _, fops, tops, _ = parsed['methods'][('run', '(Ljava/lang/Object;)Ljava/lang/Object;')]
            self.assertIn(('iput', 'Sample', 'x', 'I'), fops)
            self.assertIn(('iget', 'Sample', 'x', 'I'), fops)
            self.assertIn(('sget', 'java/lang/Integer', 'TYPE', 'Ljava/lang/Class;'), fops)
            self.assertIn(('instance_of', 'Ljava/lang/String;'), tops)
            self.assertIn(('check_cast', 'Ljava/lang/String;'), tops)
            self.assertIn(('new_array', '[I'), tops)
            self.assertIn(('const_class', 'Ljava/lang/String;'), tops)
            self.assertIn(('new', 'Ljava/lang/Object;'), tops)

    def test_corpus_dex_has_zero_field_and_type_shifts(self):
        res = run_field_type_check(str(CORPUS_DEX), jobs=2)
        self.assertGreater(res['stats']['compared_methods'], 50)
        self.assertEqual(res['field_shifts'], [])
        self.assertEqual(res['field_missing_or_extra'], [])
        self.assertEqual(res['type_shifts'], [])
        self.assertEqual(res['type_missing_or_extra'], [])

    def test_verifier_catches_field_hiding_direction_and_type_shifts(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_path = t / 'classes.dex'
            dex_path.write_bytes(_build_field_type_probe_dex())
            (t / 'src' / 'p').mkdir(parents=True)
            cls_out = t / 'cls_out'
            cls_out.mkdir()
            (t / 'src' / 'p' / 'Super.java').write_text(
                'package p;\n'
                'public class Super {\n'
                '    public int hidden;\n'
                '    public int inherited;\n'
                '}\n',
                encoding='utf-8',
            )
            # Mutated Java version:
            # - mHiddenShift: reads this.hidden (Sub.hidden!) instead of ((Super) this).hidden
            # - mInheritedOk: reads this.inherited (resolves to Super.inherited -> valid sugar!)
            # - mDirShift: writes this.inherited = 0 (iput) instead of reading (iget)
            # - mInstOfShift: instanceof CharSequence instead of instanceof String
            # - mClassShift: Integer.class.hashCode() instead of String.class
            # - mCastShift: ((Integer) o) instead of ((String) o)
            (t / 'src' / 'p' / 'Sub.java').write_text(
                'package p;\n'
                'public class Sub extends Super {\n'
                '    public int hidden;\n'
                '    public static int sField;\n'
                '    public int mHiddenShift() { return this.hidden; }\n'
                '    public int mInheritedOk() { return this.inherited; }\n'
                '    public void mDirShift() { this.inherited = 0; }\n'
                '    public int mInstOfShift(Object o) { return (o instanceof CharSequence) ? 1 : 0; }\n'
                '    public int mClassShift() { Class<?> c = Integer.class; return c == null ? 1 : 0; }\n'
                '    public int mCastShift(Object o) { Integer x = (Integer) o; return x == null ? 0 : 0; }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run(
                [JAVAC, '-d', str(cls_out), str(t / 'src' / 'p' / 'Super.java'), str(t / 'src' / 'p' / 'Sub.java')],
                check=True,
            )
            model = _load_dex_model(str(dex_path), 'classes.dex')
            try:
                res = compare_fields_and_types(model, cls_out)
            finally:
                _reset_util_hooks()
            f_shifts = {m_name for _, m_name, _, _, _ in res['field_shifts']}
            t_shifts = {m_name for _, m_name, _, _, _ in res['type_shifts']}
            self.assertEqual(f_shifts, {'mHiddenShift', 'mDirShift'})
            self.assertEqual(t_shifts, {'mInstOfShift', 'mClassShift', 'mCastShift'})
            self.assertEqual(res['field_sugar']['receiver_hierarchy'], 1)
            self.assertEqual(res['field_missing_or_extra'], [])
            self.assertEqual(res['type_missing_or_extra'], [])

    def test_decompiler_preserves_unread_check_cast_and_cast_call_order(self):
        from dadguard.decompiler.consttype import type_constants
        from dadguard.decompiler.instruction import (
            AssignExpression,
            CastExpression,
            CheckCastExpression,
            ConditionalExpression,
            ConditionalZExpression,
            Constant,
            FillArrayExpression,
            InvokeInstruction,
            SwitchExpression,
            Variable,
        )
        from droidasc.asc_client.asc_handler import AscHandler

        # 1) End-to-end DEX -> ASC -> javac -> java_field_type_check on probe DEX:
        #    mCastShift has an unread `check-cast p1, Ljava/lang/String;` that must
        #    survive dead_code_elimination because p1 may be non-null at runtime.
        with tempfile.TemporaryDirectory() as tmp:
            dex_path = Path(tmp) / 'classes.dex'
            dex_bytes = _build_field_type_probe_dex()
            dex_path.write_bytes(dex_bytes)
            sub_src = AscHandler().getclass(dex_bytes, 'Lp/Sub;')
            self.assertIn('(String) p1', sub_src)
            res = run_field_type_check(str(dex_path), jobs=1)
            self.assertEqual(res['field_shifts'], [])
            self.assertEqual(res['type_shifts'], [])
            self.assertEqual(res['type_missing_or_extra'], [])

        # 2) Null check-cast (`(String) 0`) has no side effect and types 0 as `null`:
        zero_cst = Constant(0, 'I', 0)
        null_cast = CheckCastExpression(zero_cst, 'String', 'Ljava/lang/String;')
        self.assertFalse(null_cast.has_side_effect())
        lhs = Variable(1)
        lhs.type = 'Ljava/lang/String;'
        assign = AssignExpression(lhs, null_cast)

        class _SingleNodeGraph:
            entry = None

            def __init__(self, ins):
                class _N:
                    def get_ins(self_inner):
                        return [ins]

                self.entry = _N()
                self.rpo = [self.entry]

        type_constants(_SingleNodeGraph(assign), 'V')
        self.assertEqual(null_cast.var_map[null_cast.arg].cst, 'null')

        # 3) Compound wrappers forward child side effects so register_propagation
        #    cannot reorder wrapped calls across intervening side effects:
        recv = Variable(2)
        recv.type = 'Ljava/util/Map;'
        key = Variable(3)
        key.type = 'Ljava/lang/Object;'
        call = InvokeInstruction(
            'java/util/Map',
            'remove',
            recv,
            'Ljava/lang/Object;',
            ['Ljava/lang/Object;'],
            [key],
            ('java/util/Map', 'remove', '(Ljava/lang/Object;)Ljava/lang/Object;'),
        )
        tmp_obj = Variable(4)
        tmp_obj.type = 'Ljava/lang/Object;'
        cast_call = CheckCastExpression(tmp_obj, 'Integer', 'Ljava/lang/Integer;')
        cast_call.replace(tmp_obj.v, call)
        self.assertTrue(cast_call.has_side_effect())

        tmp_int = Variable(5)
        tmp_int.type = 'I'
        int_call = InvokeInstruction(
            'p/Sub', 'step', recv, 'I', [], [], ('p/Sub', 'step', '()I')
        )
        prim_cast = CastExpression('(long)', 'J', tmp_int)
        prim_cast.replace(tmp_int.v, int_call)
        self.assertTrue(prim_cast.has_side_effect())

        cond = ConditionalExpression('==', tmp_int, Constant(1, 'I', 1))
        cond.replace(tmp_int.v, int_call)
        self.assertTrue(cond.has_side_effect())

        condz = ConditionalZExpression('==', tmp_int)
        condz.replace(tmp_int.v, int_call)
        self.assertTrue(condz.has_side_effect())

        sw = SwitchExpression(tmp_int, {})
        sw.replace(tmp_int.v, int_call)
        self.assertTrue(sw.has_side_effect())
        self.assertTrue(FillArrayExpression(recv, None).has_side_effect())

    def test_verified_dex_upcast_does_not_cross_pair_with_unrelated_downcast(self):
        from test_corpus import _build_custom_dex

        def upcast_plus_downcast(c):
            # p0: Object, p1: Object
            # check-cast p0, Ljava/util/Set;
            # if (p1 == null) goto skip;
            # check-cast p0, Ljava/lang/Iterable;  <-- provably redundant upcast across branch!
            # skip: return-object p0
            return (
                struct.pack('<BBH', 0x1F, 0x00, c['t'][b'Ljava/util/Set;'])
                + b'\x38\x01\x04\x00'
                + struct.pack('<BBH', 0x1F, 0x00, c['t'][b'Ljava/lang/Iterable;'])
                + b'\x11\x00'
            )

        def real_cast_shift(c):
            # p0: Object -> check-cast p0, Ljava/lang/String; return-object p0
            return struct.pack('<BBH', 0x1F, 0x00, c['t'][b'Ljava/lang/String;']) + b'\x11\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/UpProbe;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'upcastOk', b'Ljava/lang/Object;', (b'Ljava/lang/Object;', b'Ljava/lang/Object;'), 0x0009, (2, 2, 0, upcast_plus_downcast)),
                        (b'badShift', b'Ljava/lang/Object;', (b'Ljava/lang/Object;',), 0x0009, (1, 1, 0, real_cast_shift)),
                    ],
                }
            ],
            extra_methods=[
                (b'Ljava/util/Set;', b'x', b'Ljava/lang/Iterable;', ()),
                (b'Ljava/lang/String;', b'x', b'Ljava/lang/Integer;', ()),
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)
            src_f = t / 'UpProbe.java'
            cls_d = t / 'cls'
            cls_d.mkdir()
            src_f.write_text(
                'package p;\n'
                'import java.util.Set;\n'
                'public class UpProbe {\n'
                '    public static Object upcastOk(Object a, Object b) {\n'
                '        Set<?> s = (Set<?>) a;\n'
                '        if (b != null) { Iterable<?> it = (Iterable<?>) s; return (Integer) b; }\n'
                '        return s;\n'
                '    }\n'
                '    public static Object badShift(Object a) { return (Integer) a; }\n'
                '}\n'
            )
            subprocess.run([JAVAC, '-d', str(cls_d), str(src_f)], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                res = compare_fields_and_types(model, cls_d)
            finally:
                _reset_util_hooks()
            self.assertEqual([m for _, m, *_ in res['type_shifts']], ['badShift'])

    @unittest.skipUnless(JAVAC, 'javac required')
    def test_inlined_anon_subclass_resolves_package_private_super_field(self):
        """An inlined anonymous subclass (`@anon:p/Task$1`) in the same package must inherit package-private fields (`ModernAsyncTask$WorkerRunnable.mParams`)."""
        from test_corpus import _build_custom_dex

        def obj_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def worker_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/Task$Worker;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def anon_call(c):
            # iget v0, p0 (v1), Lp/Task$Worker;->mParams:I; return v0
            return struct.pack('<BBH', 0x52, 0x10, c['f'][(b'Lp/Task$Worker;', b'mParams', b'I')]) + b'\x0f\x00'

        def task_run(c):
            # new-instance v0, Lp/Task$1; invoke-direct v0, Lp/Task$1;-><init>()V; invoke-virtual v0, Lp/Task$Worker;->call()I; move-result v0; return v0
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lp/Task$1;'])
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/Task$1;', b'<init>', b'V', ())], 0x0000)
                + struct.pack('<BBHH', 0x6e, 0x10, c['m'][(b'Lp/Task$Worker;', b'call', b'I', ())], 0x0000)
                + b'\x0a\x00\x0f\x00'
            )

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/Task;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'run', b'I', (), 0x0009, (1, 0, 0, task_run))],
                },
                {
                    'desc': b'Lp/Task$Worker;',
                    'access': 0x0409,
                    'super': b'Ljava/lang/Object;',
                    'ifields': [(b'mParams', b'I', 0x0000)],  # package-private!
                    'directs': [(b'<init>', b'V', (), 0x10000, (1, 1, 1, obj_init))],
                    'virtuals': [(b'call', b'I', (), 0x0401, None)],
                },
                {
                    'desc': b'Lp/Task$1;',
                    'access': 0x0000,
                    'super': b'Lp/Task$Worker;',
                    'directs': [(b'<init>', b'V', (), 0x10000, (1, 1, 1, worker_init))],
                    'virtuals': [(b'call', b'I', (), 0x0001, (2, 1, 0, anon_call))],
                },
            ],
            extra_methods=[(b'Ljava/lang/Object;', b'<init>', b'V', ())],
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)
            src_f = t / 'Task.java'
            cls_d = t / 'cls'
            cls_d.mkdir()
            src_f.write_text(
                'package p;\n'
                'public class Task {\n'
                '    public static abstract class Worker {\n'
                '        int mParams;\n'
                '        public abstract int call();\n'
                '    }\n'
                '    public static int run() {\n'
                '        Worker w = new Worker() {\n'
                '            @Override public int call() { return this.mParams; }\n'
                '        };\n'
                '        return w.call();\n'
                '    }\n'
                '}\n'
            )
            subprocess.run([JAVAC, '-d', str(cls_d), str(src_f)], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                res = compare_fields_and_types(model, cls_d)
            finally:
                _reset_util_hooks()
            self.assertEqual(res['field_shifts'], [])

    def test_mechanical_type_rules_with_negative_counterexamples(self):
        import struct
        from test_corpus import _build_custom_dex

        def obj_init(c):
            return (
                struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Ljava/lang/Object;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        # Nested depth-1 anonymous class Lp/Outer$1 -> Lp/Outer$1$1 vs named Lp/Outer$NamedHelper
        def anon1_run(c):
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lp/Outer$1$1;'])
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/Outer$1$1;', b'<init>', b'V', ())], 0x0000)
                + struct.pack('<BBHH', 0x72, 0x10, c['m'][(b'Ljava/lang/Runnable;', b'run', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def outer_nested_anon(c):
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lp/Outer$1;'])
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/Outer$1;', b'<init>', b'V', ())], 0x0000)
                + struct.pack('<BBHH', 0x72, 0x10, c['m'][(b'Ljava/lang/Runnable;', b'run', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        def outer_named_helper(c):
            return (
                struct.pack('<BBH', 0x22, 0x00, c['t'][b'Lp/Outer$NamedHelper;'])
                + struct.pack('<BBHH', 0x70, 0x10, c['m'][(b'Lp/Outer$NamedHelper;', b'<init>', b'V', ())], 0x0000)
                + b'\x0e\x00'
            )

        # Cast rule M5b: DEX has check-cast String on Object param p0 (actually String field/local),
        # while Java has ((CharSequence) null) overload disambiguation vs non-null ((CharSequence) p0)
        def outer_null_disambig(c):
            return (
                struct.pack('<BBH', 0x1F, 0x00, c['t'][b'Ljava/lang/String;'])  # check-cast v0(p0), String
                + b'\x12\x01'  # const/4 v1, 0 (null)
                + struct.pack(
                    '<BBHH',
                    0x71,
                    0x20,
                    c['m'][(b'Lp/Outer;', b'sink', b'V', (b'Ljava/lang/CharSequence;', b'Ljava/lang/String;'))],
                    0x0001,
                )
                + b'\x0e\x00'
            )

        def nop_ret(_c):
            return b'\x0e\x00'

        dex = _build_custom_dex(
            [
                {
                    'desc': b'Lp/Outer;',
                    'access': 0x0001,
                    'super': b'Ljava/lang/Object;',
                    'directs': [
                        (b'sink', b'V', (b'Ljava/lang/CharSequence;', b'Ljava/lang/String;'), 0x0009, (2, 2, 0, nop_ret)),
                        (b'nestedAnon', b'V', (), 0x0009, (1, 0, 1, outer_nested_anon)),
                        (b'makeNamed', b'V', (), 0x0009, (1, 0, 1, outer_named_helper)),
                        (b'nullCast', b'V', (b'Ljava/lang/Object;',), 0x0009, (2, 1, 2, outer_null_disambig)),
                    ],
                },
                {
                    'desc': b'Lp/Outer$1;',
                    'access': 0x0000,
                    'super': b'Ljava/lang/Object;',
                    'interfaces': [b'Ljava/lang/Runnable;'],
                    'directs': [(b'<init>', b'V', (), 0x10000, (1, 1, 1, obj_init))],
                    'virtuals': [(b'run', b'V', (), 0x0001, (1, 1, 1, anon1_run))],
                },
                {
                    'desc': b'Lp/Outer$1$1;',
                    'access': 0x0000,
                    'super': b'Ljava/lang/Object;',
                    'interfaces': [b'Ljava/lang/Runnable;'],
                    'directs': [(b'<init>', b'V', (), 0x10000, (1, 1, 1, obj_init))],
                    'virtuals': [(b'run', b'V', (), 0x0001, (1, 1, 0, nop_ret))],
                },
                {
                    'desc': b'Lp/Outer$NamedHelper;',
                    'access': 0x0009,
                    'super': b'Ljava/lang/Object;',
                    'directs': [(b'<init>', b'V', (), 0x10001, (1, 1, 1, obj_init))],
                },
            ],
            extra_methods=[
                (b'Ljava/lang/Object;', b'<init>', b'V', ()),
                (b'Ljava/lang/Runnable;', b'run', b'V', ()),
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / 'classes.dex'
            dex_p.write_bytes(dex)

            # A) Faithful nested anonymous class + ((CharSequence) null) disambiguation -> 0 type_shifts
            src_good = t / 'good_src'
            cls_good = t / 'good_cls'
            src_good.mkdir()
            cls_good.mkdir()
            (src_good / 'Outer.java').write_text(
                'package p;\n'
                'public class Outer {\n'
                '    public static class NamedHelper {}\n'
                '    public static void sink(CharSequence a, String b) {}\n'
                '    public static void sink(Integer a, String b) {}\n'
                '    public static void nestedAnon() {\n'
                '        new Runnable() {\n'
                '            @Override public void run() {\n'
                '                new Runnable() {\n'
                '                    @Override public void run() {}\n'
                '                }.run();\n'
                '            }\n'
                '        }.run();\n'
                '    }\n'
                '    public static void makeNamed() { new NamedHelper(); }\n'
                '    public static void nullCast(Object x) {\n'
                '        String s = (String) x;\n'
                '        sink((Integer) null, s);\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(cls_good), str(src_good / 'Outer.java')], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                good_res = compare_fields_and_types(model, cls_good)
            finally:
                _reset_util_hooks()
            self.assertEqual(good_res['type_shifts'], [])
            self.assertEqual(good_res['type_missing_or_extra'], [])

            # B) Negative counterexamples:
            # 1) Missing NamedHelper allocation when NamedHelper.class is uncompiled must NOT be
            #    swallowed as an inlined anonymous class -> type_missing_or_extra MUST fire!
            # 2) Non-null checkcast `(CharSequence) x` instead of `(String) x` is NOT `aconst_null; checkcast`
            #    -> type_shifts MUST fire!
            src_bad = t / 'bad_src'
            cls_bad = t / 'bad_cls'
            src_bad.mkdir()
            cls_bad.mkdir()
            (src_bad / 'Outer.java').write_text(
                'package p;\n'
                'public class Outer {\n'
                '    public static void sink(CharSequence a, String b) {}\n'
                '    public static void sink(Integer a, String b) {}\n'
                '    public static void makeNamed() { new Object() {}; }\n'
                '    public static void nullCast(Object x) {\n'
                '        sink((Integer) x, "");\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            subprocess.run([JAVAC, '-d', str(cls_bad), str(src_bad / 'Outer.java')], check=True)
            model = _load_dex_model(str(dex_p), 'classes.dex')
            try:
                bad_res = compare_fields_and_types(model, cls_bad)
            finally:
                _reset_util_hooks()
            shift_methods = {m_n for _, m_n, _, _, _ in bad_res['type_shifts']}
            self.assertIn('nullCast', shift_methods)
            self.assertIn('makeNamed', shift_methods)


if __name__ == '__main__':
    unittest.main()
