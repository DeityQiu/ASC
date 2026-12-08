"""export and grep: every class of an APK, in worker processes."""
import os
from pathlib import Path
import tempfile
import unittest
import zipfile

from droidasc.asc_client import export

CORPUS = Path(__file__).resolve().parent / 'corpus'


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls._orig_cache_dir = os.environ.get('DROIDASC_CACHE_DIR')
        os.environ['DROIDASC_CACHE_DIR'] = str(cls.dir / 'private_cache')
        cls.apk = str(cls.dir / 'app.apk')
        with zipfile.ZipFile(cls.apk, 'w', zipfile.ZIP_DEFLATED) as out:
            out.writestr('classes.dex', (CORPUS / 'corpus.dex').read_bytes())
            # the same classes again: written once
            out.writestr('classes2.dex', (CORPUS / 'corpus.dex').read_bytes())
            out.writestr('res/raw/note.txt', b'plain file')
            out.writestr('res/raw/Note.txt', b'another, the name differs in case')
            out.writestr('assets/skipped.bin', b'not a resource')

    @classmethod
    def tearDownClass(cls):
        if cls._orig_cache_dir is None:
            os.environ.pop('DROIDASC_CACHE_DIR', None)
        else:
            os.environ['DROIDASC_CACHE_DIR'] = cls._orig_cache_dir
        cls.tmp.cleanup()

    def test_sources_and_resources_are_written(self):
        out = self.dir / 'out'
        result = export.export(self.apk, str(out), threads=3)
        self.assertEqual(result['failed'], [])
        sources = sorted(
            path.relative_to(out / 'sources').as_posix()
            for path in (out / 'sources').rglob('*.java')
        )
        # top-level classes only: member classes are inside their outer class
        self.assertIn('corpus/Control.java', sources)
        self.assertIn('corpus/Flow.java', sources)
        self.assertFalse([name for name in sources if '$' in name and name.startswith('corpus/Flow$')])
        self.assertEqual(result['classes'], len(sources))
        text = (out / 'sources' / 'corpus' / 'Flow.java').read_text(encoding='utf-8')
        self.assertIn('package corpus;', text)
        self.assertIn('enum Dir {', text)
        self.assertTrue(text.endswith('\n'))
        # both resource files are there whatever the file system does with case
        written = sorted(path.name for path in (out / 'res' / 'raw').iterdir())
        self.assertEqual(len(written), 2)
        self.assertEqual(result['resources'], 2)
        self.assertEqual(
            sorted((out / 'res' / 'raw' / name).read_bytes() for name in written),
            [b'another, the name differs in case', b'plain file'],
        )
        self.assertFalse((out / 'assets').exists())
        self.assertFalse((out / 'export-errors.txt').exists())

    def test_prefix_and_switches(self):
        out = self.dir / 'only'
        result = export.export(self.apk, str(out), prefix='Lcorpus/Con', threads=2, res=False)
        self.assertEqual(
            [path.name for path in (out / 'sources').rglob('*.java')], ['Control.java']
        )
        self.assertEqual(result['classes'], 1)
        self.assertFalse((out / 'res').exists())
        none = self.dir / 'none'
        result = export.export(self.apk, str(none), threads=2, sources=False)
        self.assertEqual(result['classes'], 0)
        self.assertFalse((none / 'sources').exists())

    def test_a_bare_dex_exports_too(self):
        out = self.dir / 'dex'
        result = export.export(str(CORPUS / 'corpus.dex'), str(out), threads=2)
        self.assertTrue((out / 'sources' / 'corpus' / 'Basics.java').exists())
        self.assertEqual(result['resources'], 0)

    def test_names_a_file_system_cannot_take(self):
        self.assertEqual(
            export.source_path('o', 'Lcom/x/Main;'), os.path.join('o', 'sources', 'com', 'x', 'Main.java')
        )
        path = export.source_path('o', 'La/con/b:c*;')
        self.assertEqual(path, os.path.join('o', 'sources', 'a', 'con_', 'b_c_.java'))
        long_name = export.source_path('o', 'La/%s;' % ('x' * 400))
        self.assertLess(len(os.path.basename(long_name).encode('utf-8')), 255)
        self.assertNotEqual(long_name, export.source_path('o', 'La/%s;' % ('x' * 399 + 'y')))

    def test_a_name_is_written_once(self):
        target = str(self.dir / 'once' / 'A.java')
        self.assertTrue(export._write_new(target, 'first', 'La;'))
        self.assertFalse(export._write_new(target, 'second', 'La;'))
        self.assertEqual(Path(target).read_text(), 'first\n')

    def test_case_colliding_package_directories_preserve_all_files(self):
        root = self.dir / 'case_pkg'
        # Reproduce the exact race order: La/b; creates lowercase `sources/a/`,
        # then LA/a; writes into `sources/A/a.java`, then La/a; writes `sources/a/a.java`.
        cases = [
            ('La/b;', 'class b in a'),
            ('LA/a;', 'class a in A'),
            ('La/a;', 'class a in a'),
            ('LA/A;', 'class A in A'),
            ('La/A;', 'class A in a'),
        ]
        for desc, body in cases:
            self.assertTrue(
                export._write_new(export.source_path(str(root), desc), body, desc, root=str(root)),
                desc,
            )
        for desc, body in cases:
            self.assertFalse(
                export._write_new(export.source_path(str(root), desc), 'dup', desc, root=str(root)),
                desc,
            )
        java_files = list((root / 'sources').rglob('*.java'))
        self.assertEqual(len(java_files), 5)
        self.assertEqual(
            sorted(f.read_text() for f in java_files),
            sorted(body + '\n' for _, body in cases),
        )

    def test_grep(self):
        found = list(export.grep(self.apk, 'synchronized (', threads=3))
        self.assertEqual(found[-1], (None, []))
        classes = {name for name, _ in found[:-1]}
        self.assertIn('Lcorpus/Control;', classes)
        lines = dict(found[:-1])['Lcorpus/Control;']
        self.assertTrue(all(hit and 'synchronized (' in text for _, text, hit in lines))
        # the same class in the second DEX is reported for it as well
        self.assertEqual([name for name, _ in found[:-1]].count('Lcorpus/Control;'), 2)

    def test_grep_options(self):
        found = list(export.grep(
            self.apk, r'SYNCHRONIZED \(\w+\)', regex=True, ignore_case=True,
            prefix='Lcorpus/Basics', threads=2, context=1,
        ))[:-1]
        self.assertEqual({name for name, _ in found}, {'Lcorpus/Basics;'})
        lines = found[0][1]
        self.assertTrue(any(hit for _, _, hit in lines))
        self.assertTrue(any(not hit for _, _, hit in lines))   # the context
        numbers = [number for number, _, _ in lines]
        self.assertEqual(numbers, sorted(numbers))
        with self.assertRaises(Exception):
            list(export.grep(self.apk, '(', regex=True))
        self.assertEqual(list(export.grep(self.apk, 'no such text anywhere', threads=2)), [(None, [])])

    def test_multi_dex_siblings_parallel_and_disk_cache_equivalence(self):
        from droidasc.asc_client import siblings

        dex1 = (CORPUS / 'corpus.dex').read_bytes()
        dex2 = (CORPUS / 'corpus_enum.dex').read_bytes()
        dex3 = (CORPUS / 'corpus_enum_bodies.dex').read_bytes()
        multi_apk = str(self.dir / 'multi3.apk')
        with zipfile.ZipFile(multi_apk, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('classes.dex', dex1)
            zf.writestr('classes2.dex', dex2)
            zf.writestr('classes3.dex', dex3)

        ref = siblings.Siblings([lambda: [dex1], lambda: [dex2], lambda: [dex3]])
        ref_tables = ref.tables()
        ref_roots = ref.roots()
        ref_inner = ref.inner_info()
        ref_classes = dict(ref._hierarchy())
        ref_wanted = dict(ref._constructions())

        siblings._OF_APK.clear()
        cold = siblings.of_apk(multi_apk)
        self.assertEqual(cold.tables(), ref_tables)
        self.assertEqual(cold.roots(), ref_roots)
        self.assertEqual(cold.inner_info(), ref_inner)
        self.assertEqual(cold._classes, ref_classes)
        self.assertEqual(cold._wanted, ref_wanted)

        # Warm reload from asc-siblings-*.pkl must succeed with zero DEX loader calls
        siblings._OF_APK.clear()
        warm = siblings.of_apk(multi_apk)
        warm.loaders = [lambda: (_ for _ in ()).throw(AssertionError('loader called on warm cache'))] * 3
        self.assertEqual(warm.tables(), ref_tables)
        self.assertEqual(warm.roots(), ref_roots)
        self.assertEqual(warm.inner_info(), ref_inner)
        self.assertEqual(warm._classes, ref_classes)
        self.assertEqual(warm._wanted, ref_wanted)

        # Mutating DEX content at a new APK produces a distinct fingerprint digest
        multi_apk2 = str(self.dir / 'multi2.apk')
        with zipfile.ZipFile(multi_apk2, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('classes.dex', dex1)
            zf.writestr('classes2.dex', dex2)
        siblings._OF_APK.clear()
        other = siblings.of_apk(multi_apk2)
        self.assertNotEqual(other._apk_info[2], warm._apk_info[2])
        self.assertEqual(len(other.tables()), 2)

    def test_disk_cache_security_permissions_tamper_owner_forged_header_and_cli(self):
        import json
        import subprocess
        import sys
        from unittest import mock
        import zlib
        from droidasc.asc_client import disk_cache, siblings, throws
        from droidasc.asc_client.asc_handler import AscHandler

        dex1 = (CORPUS / 'corpus.dex').read_bytes()
        dex2 = (CORPUS / 'corpus_enum.dex').read_bytes()
        apk_path = str(self.dir / 'sec_multi.apk')
        with zipfile.ZipFile(apk_path, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('classes.dex', dex1)
            zf.writestr('classes2.dex', dex2)

        def decompile_sample():
            siblings._OF_APK.clear()
            h = AscHandler(False)
            h.siblings = siblings.of_apk(apk_path)
            h.siblings.prewarm()
            return h.getclass(dex1, 'Lcorpus/Control;')

        with tempfile.TemporaryDirectory() as xdg_root:
            env_patch = {
                'DROIDASC_CACHE_DIR': '',
                'XDG_CACHE_HOME': xdg_root,
                'DROIDASC_NO_CACHE': '',
                'DROIDASC_CACHE_MAX_MB': '256',
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                disk_cache.set_enabled(True)
                cdir = disk_cache.get_cache_dir()
                self.assertEqual(cdir, Path(xdg_root) / 'droidasc')

                golden_src = decompile_sample()
                cache_files = sorted(cdir.glob('asc-cache-*.json.zl'))
                self.assertGreaterEqual(len(cache_files), 2)  # siblings + throws

                if os.name != 'nt' and hasattr(os, 'getuid'):
                    self.assertEqual(cdir.lstat().st_mode & 0o777, 0o700)
                    for cf in cache_files:
                        self.assertEqual(cf.lstat().st_mode & 0o777, 0o600)

                # Every cache entry must be pure compressed UTF-8 JSON (never pickle)
                for cf in cache_files:
                    env_obj = json.loads(zlib.decompress(cf.read_bytes()).decode('utf-8'))
                    self.assertIn(env_obj['kind'], ('siblings', 'throws'))
                    self.assertEqual(env_obj['code_hash'], disk_cache.code_hash(env_obj['kind']))

                # 1. Corrupt/tamper cache files (binary garbage + bad JSON schema) -> must rebuild identically
                cache_files[0].write_bytes(b'not valid zlib or json!!')
                bad_env = {
                    'schema': disk_cache.CACHE_SCHEMA_VERSION,
                    'kind': 'siblings',
                    'code_hash': disk_cache.code_hash('siblings'),
                    'key': 'tampered',
                    'payload': {'tables': 'wrong_type'},
                }
                cache_files[1].write_bytes(zlib.compress(json.dumps(bad_env).encode('utf-8')))
                self.assertEqual(decompile_sample(), golden_src)

                # 2. Version / code_hash mismatch -> must miss, rebuild, and preserve exact output
                for cf in sorted(cdir.glob('asc-cache-*.json.zl')):
                    env_obj = json.loads(zlib.decompress(cf.read_bytes()).decode('utf-8'))
                    env_obj['code_hash'] = '0' * 32
                    cf.write_bytes(zlib.compress(json.dumps(env_obj).encode('utf-8')))
                    if os.name != 'nt':
                        os.chmod(cf, 0o600)
                self.assertEqual(decompile_sample(), golden_src)

                # 3. Foreign owner (`st_uid != getuid()`) & group-writable permissions & symlink -> rejected
                if os.name != 'nt' and hasattr(os, 'getuid'):
                    for cf in sorted(cdir.glob('asc-cache-*.json.zl')):
                        os.chmod(cf, 0o644)
                    # With 0644, read_json must reject every entry (None)
                    for cf in sorted(cdir.glob('asc-cache-*.json.zl')):
                        parts = cf.name[len('asc-cache-'):-len('.json.zl')].split('-', 1)
                        self.assertIsNone(disk_cache.read_json(parts[0], parts[1]))
                    self.assertEqual(decompile_sample(), golden_src)

                    real_fstat = os.fstat

                    def foreign_fstat(fd):
                        st = real_fstat(fd)
                        vals = list(st)
                        vals[4] = st.st_uid + 1  # st_uid
                        return os.stat_result(vals)

                    with mock.patch('os.fstat', side_effect=foreign_fstat):
                        for cf in sorted(cdir.glob('asc-cache-*.json.zl')):
                            parts = cf.name[len('asc-cache-'):-len('.json.zl')].split('-', 1)
                            self.assertIsNone(disk_cache.read_json(parts[0], parts[1]))
                        self.assertEqual(decompile_sample(), golden_src)

                    # Symlink cache directory must be rejected
                    sym_dir = Path(xdg_root) / 'sym_cache'
                    sym_dir.symlink_to(cdir)
                    with mock.patch.dict(os.environ, {'DROIDASC_CACHE_DIR': str(sym_dir)}, clear=False):
                        self.assertFalse(disk_cache.write_json('throws', 'abc123', {}))
                        self.assertIsNone(disk_cache.read_json('throws', 'abc123'))

                # 4. Forged identical DEX header SHA-1 + identical length must NOT collide keys
                forged_a = bytearray(dex2)
                forged_b = bytearray(dex2)
                fake_sha1 = b'\xaa' * 20
                forged_a[12:32] = fake_sha1
                forged_b[12:32] = fake_sha1
                # Flip trailing byte well past the 112-byte DEX header while keeping identical length & header SHA-1
                forged_b[-1] ^= 0xFF
                self.assertEqual(len(forged_a), len(forged_b))
                self.assertEqual(forged_a[:112], forged_b[:112])
                self.assertNotEqual(siblings.fingerprint(bytes(forged_a)), siblings.fingerprint(bytes(forged_b)))

                apk_fa = str(self.dir / 'forged_a.apk')
                apk_fb = str(self.dir / 'forged_b.apk')
                with zipfile.ZipFile(apk_fa, 'w', zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr('classes.dex', dex1)
                    zf.writestr('classes2.dex', bytes(forged_a))
                with zipfile.ZipFile(apk_fb, 'w', zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr('classes.dex', dex1)
                    zf.writestr('classes2.dex', bytes(forged_b))
                siblings._OF_APK.clear()
                sib_fa = siblings.of_apk(apk_fa)
                siblings._OF_APK.clear()
                sib_fb = siblings.of_apk(apk_fb)
                self.assertNotEqual(sib_fa._apk_info[2], sib_fb._apk_info[2])
                self.assertNotEqual(sib_fa._apk_info[3], sib_fb._apk_info[3])

                # 5. Size cap pruning, `--no-cache`, and `droidasc cache --clear --json`
                for i in range(6):
                    disk_cache.write_json('throws', f'pad{i:04d}', {'LCls;': {'m()V': ['Ljava/io/IOException;'] * 50}})
                before_total = disk_cache.cache_status()['total_bytes']
                self.assertGreater(before_total, 400)
                pruned = disk_cache.prune_cache(max_bytes=before_total // 2)
                self.assertGreater(pruned['removed_files'], 0)
                self.assertLessEqual(pruned['remaining_bytes'], before_total // 2)

                cli_env = os.environ.copy()
                cli_env['DROIDASC_CACHE_DIR'] = str(Path(xdg_root) / 'nocache_dir')
                cli_env.pop('DROIDASC_NO_CACHE', None)
                main_py = str(Path(__file__).resolve().parent.parent / 'main.py')
                rc_nc = subprocess.run(
                    [sys.executable, main_py, 'getclass', apk_path, 'Lcorpus/Control;', '--no-cache'],
                    env=cli_env, capture_output=True, text=True, check=True,
                )
                self.assertEqual(rc_nc.stdout.rstrip('\n'), golden_src.rstrip('\n'))
                self.assertFalse((Path(xdg_root) / 'nocache_dir').exists())

                cli_env['DROIDASC_CACHE_DIR'] = str(cdir)
                rc_st = subprocess.run(
                    [sys.executable, main_py, 'cache', '--json'],
                    env=cli_env, capture_output=True, text=True, check=True,
                )
                st_json = json.loads(rc_st.stdout)
                self.assertGreater(st_json['files'], 0)
                rc_cl = subprocess.run(
                    [sys.executable, main_py, 'cache', '--clear', '--json'],
                    env=cli_env, capture_output=True, text=True, check=True,
                )
                cl_json = json.loads(rc_cl.stdout)
                self.assertEqual(cl_json['action'], 'cleared')
                self.assertEqual(cl_json['files'], 0)


if __name__ == '__main__':
    unittest.main()
