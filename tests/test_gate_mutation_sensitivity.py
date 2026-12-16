"""Self-contained semantic mutation sensitivity regression test for Droid ASC's 16 equivalence gates.

Decompiles `tests/corpus/corpus.dex` without any external APK, generates a fixed deterministic
set of single-point compilable Java mutations across all 12 mutation categories via
`droidasc.gates.mutation_audit`, compiles all mutated classes in a single in-JVM
`javax.tools.ToolProvider` batch, runs all 16 equivalence gates on non-colliding class batches,
and enforces the monotonic sensitivity invariant: adding future equivalence rules must never drop
any previously-detected mutation.
"""
import collections
from pathlib import Path
import random
import shutil
import subprocess
import tempfile
import unittest

from dadguard.decompiler import util
from droidasc.asc_client.apk.dex_reader import list_dex_classes
from droidasc.asc_client.asc_handler import AscHandler
from droidasc.gates import invoke_check as ic
from droidasc.gates.mutation_audit import (
    CANONICAL_16_GATE_MAP,
    MUTATION_KINDS,
    _find_javac,
    apply_mutation,
    classify_equivalent_mutation,
    compare_two_evaluations,
    generate_mutations_for_source,
    group_shifts_by_top_bin,
    run_16_gates_on_dir,
)
from droidasc.gates.semantic_stats import DECLARED

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DEX = ROOT / 'tests' / 'corpus' / 'corpus.dex'

LOCKED_DETECTED_MUTATIONS = frozenset({
    'arith_bit_op:corpus/Basics:math:+=>-',
    'arith_bit_op:corpus/Control:cached:+=>-',
    'arith_bit_op:corpus/Flow:boolToWide:-=>+',
    'cmp_bound:corpus/Basics:ternNest:>==>>',
    'cmp_bound:corpus/Control:continues:<=><=',
    'cmp_bound:corpus/Control:eitherKind:<=><=',
    'cmp_bound:corpus/Control:fetch:>=>>=',
    'cmp_bound:corpus/Control:lateConstructor:<==><',
    'cmp_bound:corpus/Flow:finLoop:<=><=',
    'cmp_eq:corpus/Flow:closeQuietly:===>!=',
    'cond_negate:corpus/Control:guarded:p3 != null=>!(p3 != null)',
    'cond_negate:corpus/Control:retry:p1 < 0=>!(p1 < 0)',
    'cond_negate:corpus/Control:stateful:p3 == null=>!(p3 == null)',
    'cond_negate:corpus/Flow:closeQuietly:!"bio == null".equals(v4_6.getMessage())=>!(!"bio == null".equals(v4_6.getMessage()))',
    'delete_assign:corpus/Flow:negShort:v3_1 = (~ v3_1);=>/* deleted */',
    'int_literal_delta:corpus/Control:stateful:1=>2',
    'int_literal_delta:corpus/Control:switchInIf:5=>6',
    'int_literal_delta:corpus/Flow:closeQuietly:3=>4',
    'int_literal_delta:corpus/Flow:seek:0=>1',
    'move_sync:corpus/Basics:syncb:sync{ this.flags = (this.flags + 2); ... }=>this.flags = (this.flags + 2);; sync{ ... }',
    'move_try:corpus/Control:ignored:try{ v3_4 = p3.trim(); ... }=>v3_4 = p3.trim();; try{ ... }',
    'replace_return_val:corpus/Basics:sparse:1=>p1',
    'replace_return_val:corpus/Control:lateConstructor:v2_1.append(v0_3.getName()).append(v0_3.getParent(=>p3',
    'replace_return_val:corpus/Flow:catchCondCall:100=>p3',
    'replace_return_val:corpus/Flow:charAsIntOverload:v0_1.toString()=>p3',
    'replace_return_val:corpus/Flow:charOrEof:"" + ((char) v2_5)=>p2',
    'replace_return_val:corpus/Flow:charOrEof:new StringBuilder("end:").append(v2_5).toString()=>p2',
    'swap_operands:corpus/Basics:shifts:v2_0 >> 2=>2 >> v2_0',
    'swap_operands:corpus/Flow:finLoop:10 / (v3_0 - 1)=>(v3_0 - 1) / 10',
    'swap_operands:corpus/Flow:fl:1.0f / p2=>p2 / 1.0f',
    'swap_side_effects:corpus/Basics:<clinit>:v0_2[1] = "b"; | SARR = v0_2;=>SARR = v0_2; | v0_2[1] = "b";',
    'swap_side_effects:corpus/Flow:<init>:this.b = 2; | Flow.Fin.seen(this);=>Flow.Fin.seen(this); | this.b = 2;',
    'swap_side_effects:corpus/Flow:<init>:this.tag = "h"; | ((Flow.Base) this).tag = p2;=>((Flow.Base) this).tag = p2; | this.tag = "h";',
})

# Positions are zero-based within an identical key, in generator order
# before shuffling. A line can contain several occurrences of the same op.
# These are the 36 sites behind the 33 keys in the original seeded sample.
_LOCKED_POSITIONS = {
    'cmp_eq:corpus/Flow:closeQuietly:===>!=': (2, 3),
    'int_literal_delta:corpus/Control:switchInIf:5=>6': (0, 1),
    'int_literal_delta:corpus/Control:stateful:1=>2': (1,),
    'arith_bit_op:corpus/Basics:math:+=>-': (4, 6),
    'arith_bit_op:corpus/Control:cached:+=>-': (3,),
}
LOCKED_SITES = frozenset(
    (key, occurrence)
    for key in LOCKED_DETECTED_MUTATIONS
    for occurrence in _LOCKED_POSITIONS.get(key, (0,))
)

_BATCH_DRIVER_JAVA = """\
import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.List;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

public class BatchMutCompiler {
    public static void main(String[] args) throws Exception {
        String baseCp = args[0];
        List<String> jobs = Files.readAllLines(new File(args[1]).toPath());
        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        for (String line : jobs) {
            if (line.isEmpty()) continue;
            String[] parts = line.split("\\t");
            String id = parts[0];
            String outDir = parts[1];
            String srcFile = parts[2];
            new File(outDir).mkdirs();
            List<String> cmd = Arrays.asList(
                "--release", "17", "-g:none", "-nowarn", "-Xlint:none",
                "-implicit:none", "-cp", baseCp, "-d", outDir, srcFile
            );
            int rc = jc.run(null, null, System.err, cmd.toArray(new String[0]));
            System.out.println(id + "\\t" + rc);
        }
    }
}
"""


def _find_java(javac_bin: str) -> str:
    cand = Path(javac_bin).parent / 'java'
    if cand.is_file():
        return str(cand)
    found = shutil.which('java')
    if not found:
        raise RuntimeError('java not found')
    return found


def _corpus_candidates(src_by_rel, seed, per_kind_cap):
    """Keep the seeded sample and independently exercise the locked sites."""
    pools = {kind: [] for kind in MUTATION_KINDS}
    counts = collections.Counter()
    for path in sorted(src_by_rel):
        for c in generate_mutations_for_source(src_by_rel[path]):
            key = f'{c.kind}:{path}:{c.method_name}:{c.before_snippet}=>{c.after_snippet}'
            site = (key, counts[key])
            counts[key] += 1
            pools[c.kind].append((site, path, c))

    rng = random.Random(seed)
    for pool in pools.values():
        rng.shuffle(pool)
        for i, (site, path, candidate) in enumerate(pool):
            if i < per_kind_cap or site in LOCKED_SITES:
                yield site, path, candidate


def run_corpus_mutation_suite(seed: int = 20261208, per_kind_cap: int = 6) -> dict:
    raw = CORPUS_DEX.read_bytes()
    handler = AscHandler()
    javac_bin = _find_javac()
    java_bin = _find_java(javac_bin)

    with tempfile.TemporaryDirectory(prefix='asc_mut_reg_') as tmp:
        tp = Path(tmp)
        src_dir = tp / 'src'
        base_cls = tp / 'base_cls'
        drv_dir = tp / 'drv'
        src_dir.mkdir()
        base_cls.mkdir()
        drv_dir.mkdir()

        jfiles = []
        src_by_rel = {}
        for cname in sorted(list_dex_classes(raw)):
            if handler.member_owner(raw, cname) is not None:
                continue
            s = handler.getclass(raw, cname)
            dec = DECLARED.search(s)
            pkg_rel = (
                '/'.join(util.java_name(p) for p in cname[1:-1].rsplit('/', 1)[0].split('/'))
                if '/' in cname[1:-1]
                else ''
            )
            short = dec.group(1) if dec else util.java_name(cname[1:-1].rsplit('/', 1)[-1])
            fp = src_dir / pkg_rel / f'{short}.java'
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(s, encoding='utf-8')
            jfiles.append(str(fp))
            rel_no_ext = fp.relative_to(src_dir).with_suffix('').as_posix()
            src_by_rel[rel_no_ext] = s

        subprocess.run(
            [javac_bin, '--release', '17', '-g:none', '-nowarn', '-d', str(base_cls)] + jfiles,
            check=True,
            capture_output=True,
            text=True,
        )

        selected = list(_corpus_candidates(src_by_rel, seed, per_kind_cap))

        drv_java = drv_dir / 'BatchMutCompiler.java'
        drv_java.write_text(_BATCH_DRIVER_JAVA, encoding='utf-8')
        subprocess.run([javac_bin, '--release', '17', '-d', str(drv_dir), str(drv_java)], check=True, capture_output=True)

        jobs_lines = []
        mut_meta = {}
        for idx, (site, rel_no_ext, mut) in enumerate(selected):
            m_src_f = tp / f'm_{idx:03d}_src' / f'{rel_no_ext}.java'
            m_out_d = tp / f'm_{idx:03d}_cls'
            m_src_f.parent.mkdir(parents=True, exist_ok=True)
            m_src_f.write_text(apply_mutation(src_by_rel[rel_no_ext], mut), encoding='utf-8')
            jobs_lines.append(f'{idx}\t{m_out_d}\t{m_src_f}')
            mut_meta[idx] = (site, rel_no_ext, mut, m_out_d)

        jobs_txt = tp / 'jobs.txt'
        jobs_txt.write_text('\n'.join(jobs_lines), encoding='utf-8')
        r_comp = subprocess.run(
            [java_bin, '-cp', str(drv_dir), 'BatchMutCompiler', str(base_cls), str(jobs_txt)],
            check=True,
            capture_output=True,
            text=True,
        )
        compiled_ids = []
        for ln in r_comp.stdout.splitlines():
            parts = ln.strip().split('\t')
            if len(parts) == 2 and parts[1] == '0':
                idx = int(parts[0])
                _, rel_no_ext, _, m_out_d = mut_meta[idx]
                if (m_out_d / f'{rel_no_ext}.class').is_file():
                    compiled_ids.append(idx)

        # Pack compiled single-class outputs into non-colliding class batches to minimize gate calls
        eval_batches = []
        for idx in compiled_ids:
            _, rel_no_ext, _, m_out_d = mut_meta[idx]
            placed = False
            for used_rels, b_items in eval_batches:
                if rel_no_ext not in used_rels:
                    used_rels.add(rel_no_ext)
                    b_items.append(idx)
                    placed = True
                    break
            if not placed:
                eval_batches.append(({rel_no_ext}, [idx]))

        model = ic._load_dex_model(str(CORPUS_DEX), 'all')
        dex_desc_of_bin = model['dex_desc_of_bin']
        bin_name_of = model['bin_name_of']
        base_raw = run_16_gates_on_dir(model, base_cls, str(base_cls))
        base_by_top = group_shifts_by_top_bin(base_raw, dex_desc_of_bin, bin_name_of)

        detected_sites = set()
        compiled_sites = set()
        detected_count = 0
        by_kind = collections.Counter()
        det_by_kind = collections.Counter()

        for b_i, (_used_rels, b_items) in enumerate(eval_batches):
            merged_cls = tp / f'merged_batch_{b_i:02d}'
            merged_cls.mkdir()
            for idx in b_items:
                _, _rel, _, m_out_d = mut_meta[idx]
                for cf in m_out_d.rglob('*.class'):
                    dst = merged_cls / cf.relative_to(m_out_d)
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(cf, dst)
            m_raw = run_16_gates_on_dir(model, merged_cls, str(base_cls))
            m_by_top = group_shifts_by_top_bin(m_raw, dex_desc_of_bin, bin_name_of)

            for idx in b_items:
                site, rel_no_ext, mut, _ = mut_meta[idx]
                compiled_sites.add(site)
                by_kind[mut.kind] += 1
                b_map = base_by_top.get(rel_no_ext, {})
                m_map = m_by_top.get(rel_no_ext, {})
                hit = False
                for gk in set(b_map) | set(m_map):
                    if collections.Counter(m_map.get(gk, [])) - collections.Counter(b_map.get(gk, [])):
                        _ = CANONICAL_16_GATE_MAP[gk]
                        hit = True
                        break
                if hit:
                    detected_count += 1
                    detected_sites.add(site)
                    det_by_kind[mut.kind] += 1

        return {
            'compiled_count': len(compiled_ids),
            'detected_count': detected_count,
            'compiled_by_kind': dict(by_kind),
            'detected_by_kind': dict(det_by_kind),
            'compiled_sites': compiled_sites,
            'detected_sites': detected_sites,
            'compiled_keys': {key for key, _ in compiled_sites},
            'detected_keys': {key for key, _ in detected_sites},
        }


class GateMutationSensitivityTests(unittest.TestCase):
    def test_git_comparison_keeps_input_paths_relative_to_the_caller(self):
        import os
        import sys
        from unittest.mock import patch
        from droidasc.gates import mutation_audit as audit

        classpath = os.pathsep.join(('libs/android.jar', 'extra classes'))

        def run(cmd, **options):
            if cmd[0] == 'git':
                self.assertEqual(cmd[1:3], ['archive', ref])
                return subprocess.CompletedProcess(cmd, 0, stdout=b'archive')
            if cmd[0] == 'tar':
                (Path(options['cwd']) / 'droidasc' / 'gates').mkdir(parents=True)
                return subprocess.CompletedProcess(cmd, 0)
            self.assertEqual(cmd[0], sys.executable)
            checkout = Path(options['env']['PYTHONPATH'])
            self.assertNotEqual(checkout, audit.ROOT)
            self.assertEqual(Path(cmd[1]), checkout / 'droidasc' / 'gates' / 'mutation_audit.py')
            self.assertTrue(Path(cmd[1]).is_file())
            # The manifest can itself refer to a relative APK and compile directory.
            self.assertEqual(Path(options.get('cwd') or '.').resolve(), Path.cwd())
            self.assertEqual(cmd[cmd.index('--bench-dir') + 1], 'example')
            self.assertEqual(cmd[cmd.index('--classpath') + 1], classpath)
            self.assertEqual(cmd[cmd.index('--workers') + 1], '1')
            Path(cmd[cmd.index('--out') + 1]).write_text('{}', encoding='utf-8')
            return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

        for ref in ('HEAD', 'fix/comparison/branch'):
            with self.subTest(ref=ref), patch.object(subprocess, 'run', side_effect=run):
                result = audit.evaluate_benchmark_at_git_ref(ref, Path('example'), classpath, workers=1)
                self.assertEqual(result, {})

    def test_limit_mutation_workers_for_both_sides_of_a_comparison(self):
        import contextlib
        import io
        import json
        from unittest.mock import patch
        from droidasc.gates import mutation_audit as audit

        item = dict(id=0, kind='int_literal_delta', top_bin='pkg/C', method_name='f', line=1,
                    before='2', after='3', detected=False, equivalent_reason=None)
        report = dict(apk='test.apk', results=[item], total_mutations=1,
                      detected_mutations=0, overall_detection_rate_pct=0)
        with tempfile.TemporaryDirectory() as tmp:
            output = str(Path(tmp) / 'eval.json')
            parameters = ['--bench-dir', tmp, '--classpath', tmp, '--workers', '1']
            compare = ['audit', 'eval', *parameters, '--out', output, '--compare-git-ref', 'HEAD']
            check = ['audit', 'check-regression', *parameters, '--baseline-eval', output]
            with (
                contextlib.redirect_stdout(io.StringIO()),
                patch.object(audit, 'evaluate_compiled_mutation_benchmark', return_value=report) as run,
                patch.object(audit, 'evaluate_benchmark_at_git_ref', return_value=report) as ref,
            ):
                with patch('sys.argv', compare):
                    audit.main()
                self.assertEqual(json.loads(Path(output).read_text())['head'], report)
                self.assertEqual(ref.call_args.kwargs['workers'], 1)
                with patch('sys.argv', check):
                    audit.main()
                self.assertEqual([call.kwargs['workers'] for call in run.call_args_list], [1, 1])
                for limit in ('0', '-1'):
                    with (
                        patch('sys.argv', check + ['--workers', limit]),
                        contextlib.redirect_stderr(io.StringIO()),
                        self.assertRaises(SystemExit) as error,
                    ):
                        audit.main()
                    self.assertEqual(error.exception.code, 2)
                self.assertEqual(run.call_count, 2)

    def test_mutation_comparison_matches_sites_before_counting_losses(self):
        def sample(mid, detected):
            return dict(id=mid, kind='int_literal_delta', top_bin='p/Test', method_name='f',
                        line=mid + 2, before='1', after='2', equivalent_reason=None,
                        detected=detected, gates=['const'] if detected else [],
                        raw_lists=['operand_shifts'] if detected else [])

        def report(*items):
            return dict(apk='example.apk', results=list(items), total_mutations=len(items),
                        detected_mutations=sum(row['detected'] for row in items),
                        overall_detection_rate_pct=50.0)

        left, right = sample(4, True), sample(8, False)
        locked = report(left, right)
        self.assertEqual(compare_two_evaluations(locked, report(right, left))['regressed_count'], 0)
        same_score = compare_two_evaluations(locked, report(sample(8, True), sample(4, False)))
        self.assertEqual([r['id'] for r in same_score['regressed']], [4])
        self.assertEqual([r['id'] for r in same_score['gained']], [8])

        for key, value in (
            ('kind', 'arith_bit_op'), ('line', 19), ('method_name', 'g'),
            ('top_bin', 'q/Other'), ('before', '3'), ('after', '4'),
            ('equivalent_reason', 'equiv_add_sub_zero'),
        ):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                compare_two_evaluations(locked, report(dict(left, **{key: value}), right))

        for message, edited in (
            ('APK', dict(locked, apk='another.apk')),
            ('duplicate', report(left, right, right)),
            ('no mutations', report()),
            ('invalid', report(dict(left, id='4'), right)),
            ('invalid', report(dict(left, detected=1), right)),
            ('equivalent_reason', report({k: v for k, v in left.items() if k != 'equivalent_reason'}, right)),
            ('IDs', report(left, right, sample(9, False))),
            ('IDs', report(left)),
            ('IDs', report(left, sample(9, False))),
            ('total_mutations', dict(locked, total_mutations=3)),
            ('detected_mutations', dict(locked, detected_mutations=2)),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                compare_two_evaluations(locked, edited)
            with self.subTest(base=message), self.assertRaisesRegex(ValueError, message):
                compare_two_evaluations(edited, locked)

    def test_locked_sites_survive_new_literals_and_duplicate_snippets(self):
        path = 'corpus/Control'
        src = {path: 'class Control { int stateful(int x) { return x + 1 + 1 + 1; } }'}
        key = 'int_literal_delta:corpus/Control:stateful:1=>2'
        fixed = list(_corpus_candidates(src, seed=0, per_kind_cap=0))
        self.assertEqual([(k, f) for k, f, _ in fixed], [((key, 1), path)])
        self.assertEqual(fixed[0][2].start, src[path].index('1', src[path].index('1') + 1))

        src['a/Extra'] = 'class Extra { int g(int x) { return x + 1 + 2 + 3; } }'
        for seed in (0, 1, 20261208):
            chosen = list(_corpus_candidates(src, seed, per_kind_cap=3))
            self.assertEqual(chosen.count(fixed[0]), 1)
            self.assertTrue(any(f == 'a/Extra' for _, f, _ in chosen))

    def test_dollar_names_use_the_longest_source_owner_in_the_manifest(self):
        # A.java, A$Api.java and A$Api$V2.java are separate compilation units.
        owners = frozenset({'p/A', 'p/A$Api', 'p/A$Api$V2', 'p/$Bridge', 'p$/B'})
        rows = [
            ('p/A$Inner', 'f'), ('p/A$Api', 'g'), ('p/A$Api$1', 'h'),
            ('Lq/obfuscated;', 'i'), ('p/$Bridge', 'j'), ('p$/B$1', 'k'),
            ('p/AB$Api', 'no prefix match'),
        ]
        groups = group_shifts_by_top_bin(
            {'order': rows}, {}, {'Lq/obfuscated;': 'p/A$Api$V2$Helper'}, owners,
        )
        self.assertEqual(set(groups), owners)
        for owner, indices in [('p/A', [0]), ('p/A$Api', [1, 2]), ('p/A$Api$V2', [3]),
                               ('p/$Bridge', [4]), ('p$/B', [5])]:
            self.assertCountEqual(groups[owner]['order'], [repr(rows[i]) for i in indices])

    def test_dollar_siblings_do_not_steal_each_others_mutations(self):
        import json
        from unittest.mock import patch
        from droidasc.gates import mutation_audit as audit

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'compile_meta.json').write_text('{"sampled_dex_entries": ["classes.dex"]}')
            rows = [
                {'id': i, 'batch': 'batch_00', 'top_bin': name, 'kind': 'replace_call_arg',
                 'method_name': 'f', 'line': 1, 'before': 'p0', 'after': 'p1'}
                for i, name in enumerate(('p/A', 'p/A$One', 'p/A$Two'))
            ]
            (root / 'manifest.json').write_text(json.dumps({
                'apk': 'probe.apk', 'apk_path': 'probe.apk', 'persist_work_dir': tmp,
                'batches': ['batch_00'], 'mutations': rows,
            }))
            old = ('p/A$Two', 'f', 'original')
            new = ('p/A$One$Inner', 'f', 'changed')
            with patch.object(ic, '_load_dex_model', return_value={'dex_desc_of_bin': {}, 'bin_name_of': {}}), \
                    patch.object(audit, 'run_16_gates_on_dir', side_effect=[
                        {'provenance': [old]}, {'provenance': [old, new]},
                    ]):
                result = audit.evaluate_compiled_mutation_benchmark(root, '', workers=1)
            self.assertEqual([m['detected'] for m in result['results']], [False, True, False])

    def test_corpus_mutation_sensitivity_does_not_regress(self):
        res = run_corpus_mutation_suite(seed=20261208, per_kind_cap=6)
        # Every one of the 12 mutation categories must produce compilable single-point mutations
        for kind in MUTATION_KINDS:
            self.assertGreaterEqual(res['compiled_by_kind'].get(kind, 0), 1, f'No compiled mutations for {kind}')
        # Total detected count must never drop below the locked 34/58 baseline
        self.assertGreaterEqual(res['detected_count'], 34, res)
        self.assertEqual(len(LOCKED_SITES), 36)
        self.assertEqual(LOCKED_SITES - res['compiled_sites'], set(), 'Missing locked mutation sites')
        self.assertEqual(LOCKED_SITES - res['detected_sites'], set(), 'Undetected locked mutation sites')
        # Keep the original key-based check too.
        active_locked = LOCKED_DETECTED_MUTATIONS & res['compiled_keys']
        self.assertGreaterEqual(len(active_locked), 30)
        missing = sorted(active_locked - res['detected_keys'])
        self.assertEqual(missing, [], f'Gate sensitivity regressed on locked mutations: {missing}')

    def test_classify_equivalent_mutation_is_conservative(self):
        # Positive provably-equivalent mutations
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'int_literal_delta',
                'line': 2,
                'orig_source': 'class A {\n  Object f() { return new java.util.ArrayList<>(16); }\n}\n',
                'mut_source': 'class A {\n  Object f() { return new java.util.ArrayList<>(17); }\n}\n',
            }),
            'equiv_initial_capacity_hint',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'arith_bit_op',
                'before': '-',
                'after': '+',
                'line': 2,
                'orig_source': 'class A {\n  int f(int x) { return x - -2147483648; }\n}\n',
                'mut_source': 'class A {\n  int f(int x) { return x + -2147483648; }\n}\n',
            }),
            'equiv_twos_complement_min_value',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'arith_bit_op',
                'before': '+',
                'after': '-',
                'line': 2,
                'orig_source': 'class A {\n  int f(int x) { return x + 0; }\n}\n',
                'mut_source': 'class A {\n  int f(int x) { return x - 0; }\n}\n',
            }),
            'equiv_add_sub_zero',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'arith_bit_op',
                'before': '<<',
                'after': '>>',
                'line': 2,
                'orig_source': 'class A {\n  int f(int x) { return x << 0; }\n}\n',
                'mut_source': 'class A {\n  int f(int x) { return x >> 0; }\n}\n',
            }),
            'equiv_shift_by_zero',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'arith_bit_op',
                'before': '&',
                'after': '|',
                'line': 2,
                'orig_source': 'class A {\n  int f(int x) { return x & x; }\n}\n',
                'mut_source': 'class A {\n  int f(int x) { return x | x; }\n}\n',
            }),
            'equiv_idempotent_bit_op',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'cmp_bound',
                'line': 2,
                'orig_source': 'class A {\n  int f(int a, int b) { if (a < b) { a = b; } return a; }\n}\n',
                'mut_source': 'class A {\n  int f(int a, int b) { if (a <= b) { a = b; } return a; }\n}\n',
            }),
            'equiv_idempotent_minmax_bound',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'swap_side_effects',
                'method_name': '<init>',
                'line': 3,
                'orig_source': 'class A { int x, y;\n  A(int p1, int p2) {\n    this.x = p1;\n    this.y = p2;\n  }\n}\n',
                'mut_source': 'class A { int x, y;\n  A(int p1, int p2) {\n    this.y = p2; this.x = p1;\n  }\n}\n',
            }),
            'equiv_independent_ctor_field_inits',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'swap_side_effects',
                'method_name': 'f',
                'line': 3,
                'orig_source': 'class A {\n  Object[] f(Object a, Object b) {\n    Object[] v = new Object[3];\n    v[0] = a;\n    v[1] = b;\n    return v;\n  }\n}\n',
                'mut_source': 'class A {\n  Object[] f(Object a, Object b) {\n    Object[] v = new Object[3];\n    v[1] = b; v[0] = a;\n    return v;\n  }\n}\n',
            }),
            'equiv_distinct_const_array_inits',
        )

        # Negative counterexamples: MUST return None (not equivalent!)
        # 1. Custom constructor integer arg is NOT a collection initial-capacity hint
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'int_literal_delta',
                'line': 2,
                'orig_source': 'class A {\n  Object f() { return new CustomRingBuffer(16); }\n}\n',
                'mut_source': 'class A {\n  Object f() { return new CustomRingBuffer(17); }\n}\n',
            })
        )
        # 2. Floating-point `-0.0f + 0.0f` (+0.0f) vs `-0.0f - 0.0f` (-0.0f) is NOT equivalent in IEEE-754
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'arith_bit_op',
                'before': '+',
                'after': '-',
                'line': 3,
                'orig_source': 'class A {\n  float f() {\n    float x = -0.0f;\n    return x + 0;\n  }\n}\n',
                'mut_source': 'class A {\n  float f() {\n    float x = -0.0f;\n    return x - 0;\n  }\n}\n',
            })
        )
        # 3. Floating-point min/max clamp `<` vs `<=` differs on `-0.0f` vs `+0.0f`
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'cmp_bound',
                'line': 3,
                'orig_source': 'class A {\n  float f() {\n    float a = -0.0f; float b = 0.0f;\n    if (a < b) { a = b; }\n    return a;\n  }\n}\n',
                'mut_source': 'class A {\n  float f() {\n    float a = -0.0f; float b = 0.0f;\n    if (a <= b) { a = b; }\n    return a;\n  }\n}\n',
            })
        )
        # 4. Constructor field writes involving a method call or same-field overwrite are NOT equivalent
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'swap_side_effects',
                'method_name': '<init>',
                'line': 3,
                'orig_source': 'class A { int x;\n  A(int p1, int p2) {\n    this.x = p1;\n    this.x = p2;\n  }\n}\n',
                'mut_source': 'class A { int x;\n  A(int p1, int p2) {\n    this.x = p2; this.x = p1;\n  }\n}\n',
            })
        )
        # 5. Array element stores without provable local allocation & in-bounds indices may differ on AIOOBE/NPE
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'swap_side_effects',
                'method_name': 'f',
                'line': 2,
                'orig_source': 'class A {\n  void f(int[] v) { v[5] = 1;\n    v[6] = 2; }\n}\n',
                'mut_source': 'class A {\n  void f(int[] v) { v[6] = 2; v[5] = 1; }\n}\n',
            })
        )

    def test_classify_move_try_equivalent_rules_and_counterexamples(self):
        # Positive E1: pure non-throwing local/this-field statement moved across opening `try {`
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A { boolean flag;\n  void f() {\n    this.flag = true;\n    try { work(); } finally { this.flag = false; }\n  }\n}\n',
                'mut_source': 'class A { boolean flag;\n  void f() {\n    try { this.flag = true; work(); } finally { this.flag = false; }\n  }\n}\n',
            }),
            'equiv_try_nonthrowing_open',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f() {\n    int x = 0;\n    try { x = 1; work(); } catch (Throwable t) { throw t; }\n  }\n}\n',
                'mut_source': 'class A {\n  void f() {\n    int x = 0;\n    x = 1; try { work(); } catch (Throwable t) { throw t; }\n  }\n}\n',
            }),
            'equiv_try_nonthrowing_open',
        )
        # Positive E2: pure non-throwing statement moved across closing `}` with unconditional-exit catch & no finally
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f(int n) {\n    int i = 0;\n    try { work(i); i++; } catch (IOException e) { throw new RuntimeException(e); }\n  }\n}\n',
                'mut_source': 'class A {\n  void f(int n) {\n    int i = 0;\n    try { work(i); } catch (IOException e) { throw new RuntimeException(e); } i++;\n  }\n}\n',
            }),
            'equiv_try_nonthrowing_close_no_fallthrough',
        )
        # Positive E3: unchecked-only statement moved across opening `try {` with checked-only catch & no finally
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f(byte[] a, byte[] b) {\n    a[3] = b[3];\n    try { work(a); } catch (UnknownHostException e) { return; }\n  }\n}\n',
                'mut_source': 'class A {\n  void f(byte[] a, byte[] b) {\n    try { a[3] = b[3]; work(a); } catch (UnknownHostException e) { return; }\n  }\n}\n',
            }),
            'equiv_try_checked_only_open',
        )
        self.assertEqual(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f(Object x) {\n    x.getClass();\n    try { work(x); } catch (IOException e) {}\n  }\n}\n',
                'mut_source': 'class A {\n  void f(Object x) {\n    try { x.getClass(); work(x); } catch (IOException e) {}\n  }\n}\n',
            }),
            'equiv_try_checked_only_open',
        )

        # Negative counterexample 1: catch falls through -> closing move runs on exception path (NON-EQUIVALENT!)
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 4,
                'orig_source': 'class A {\n  boolean f() {\n    boolean ret = false;\n    try { work(); ret = true; } catch (UnknownHostException e) {}\n    return ret;\n  }\n}\n',
                'mut_source': 'class A {\n  boolean f() {\n    boolean ret = false;\n    try { work(); } catch (UnknownHostException e) {} ret = true;\n    return ret;\n  }\n}\n',
            })
        )
        # Negative counterexample 2: closing move across `finally` (NON-EQUIVALENT!)
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 4,
                'orig_source': 'class A { int s;\n  void f() {\n    try { work(); this.s = 1; } finally { log(this.s); }\n  }\n}\n',
                'mut_source': 'class A { int s;\n  void f() {\n    try { work(); } finally { log(this.s); } this.s = 1;\n  }\n}\n',
            })
        )
        # Negative counterexample 3: non-`this` field store across `finally` can throw NPE (NON-EQUIVALENT!)
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f(Box b) {\n    b.flag = true;\n    try { work(b); } finally { b.flag = false; }\n  }\n}\n',
                'mut_source': 'class A {\n  void f(Box b) {\n    try { b.flag = true; work(b); } finally { b.flag = false; }\n  }\n}\n',
            })
        )
        # Negative counterexample 4: array access moved into `catch (Exception)` can be caught (NON-EQUIVALENT!)
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f(byte[] a, byte[] b) {\n    a[3] = b[3];\n    try { work(a); } catch (Exception e) { return; }\n  }\n}\n',
                'mut_source': 'class A {\n  void f(byte[] a, byte[] b) {\n    try { a[3] = b[3]; work(a); } catch (Exception e) { return; }\n  }\n}\n',
            })
        )
        # Negative counterexample 5: method call moved out of `try/catch (IOException)` (NON-EQUIVALENT!)
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f() {\n    try { readFile(); work(); } catch (IOException e) { return; }\n  }\n}\n',
                'mut_source': 'class A {\n  void f() {\n    readFile(); try { work(); } catch (IOException e) { return; }\n  }\n}\n',
            })
        )
        # Negative counterexample 6: division compound assignment `/=` can throw ArithmeticException (NON-EQUIVALENT!)
        self.assertIsNone(
            classify_equivalent_mutation({
                'kind': 'move_try',
                'line': 3,
                'orig_source': 'class A {\n  void f(int x, int y) {\n    x /= y;\n    try { work(x); } catch (Throwable t) { return; }\n  }\n}\n',
                'mut_source': 'class A {\n  void f(int x, int y) {\n    try { x /= y; work(x); } catch (Throwable t) { return; }\n  }\n}\n',
            })
        )


if __name__ == '__main__':
    unittest.main()
