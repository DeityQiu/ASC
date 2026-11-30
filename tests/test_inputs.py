"""Inputs other than a plain APK: a bare DEX, nested DEX files, bundles, jars."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from droidasc.asc_client import inputs
from droidasc.asc_client.apk_handler import ApkHandler

CORPUS = Path(__file__).resolve().parent / 'corpus'


def _zip(path, files, method=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, 'w', method) as out:
        for name, data in files.items():
            out.writestr(name, data)
    return str(path)


class InputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.saved = os.environ.get('DROIDASC_CACHE')
        os.environ['DROIDASC_CACHE'] = str(self.dir / 'cache')
        self.addCleanup(self._restore)
        self.dex = (CORPUS / 'corpus.dex').read_bytes()
        self.other = (CORPUS / 'corpus_nodesugar.dex').read_bytes()

    def _restore(self):
        if self.saved is None:
            os.environ.pop('DROIDASC_CACHE', None)
        else:
            os.environ['DROIDASC_CACHE'] = self.saved

    def classes(self, path):
        return ApkHandler(inputs.prepare(str(path)), max_workers=2).list_classes()

    def test_a_bare_dex_file_is_read_where_it_is(self):
        path = CORPUS / 'corpus.dex'
        self.assertEqual(inputs.prepare(str(path)), str(path))
        names = self.classes(path)
        self.assertIn('Lcorpus/Control;', names)
        hit = ApkHandler(str(path)).get_class_dex('Lcorpus/Flow;')
        self.assertEqual(hit[0], 'classes.dex')
        self.assertEqual(hit[1], self.dex)

    def test_an_apk_is_not_looked_into(self):
        path = _zip(self.dir / 'app.apk', {'classes.dex': self.dex})
        self.assertEqual(inputs.prepare(path), path)
        self.assertFalse((self.dir / 'cache').exists())
        # nor an APK under another name
        other = _zip(self.dir / 'app.zip', {'classes.dex': self.dex})
        self.assertEqual(inputs.prepare(other), other)

    def test_dex_files_in_subdirectories(self):
        path = _zip(self.dir / 'app.apk', {
            'classes.dex': self.other,
            'assets/payload.dex': self.dex,
            'assets/packed.dex': b'not a dex at all',
        })
        names = self.classes(path)
        self.assertEqual(names.count('Lcorpus/Control;'), 2)
        # a class that is only in the nested one is found, after the others
        only = _zip(self.dir / 'only.apk', {
            'classes.dex': b'dex\n035\x00' + b'\x00' * 200,
            'assets/payload.dex': self.dex,
        })
        hit = ApkHandler(only).get_class_dex('Lcorpus/Control;')
        self.assertEqual(hit[0], 'assets/payload.dex')
        self.assertIsNone(ApkHandler(only).get_class_dex('Lcorpus/Missing;'))

    def test_a_bundle_of_apks(self):
        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(method=method):
                work = self.dir / ('bundle%d' % method)
                work.mkdir()
                base = _zip(work / 'base.apk', {
                    'classes.dex': self.dex, 'AndroidManifest.xml': b'manifest',
                    'resources.arsc': b'table',
                })
                split = _zip(work / 'split_config.arm64.apk', {
                    'lib/arm64-v8a/x.so': b'so', 'AndroidManifest.xml': b'split',
                })
                feature = _zip(work / 'feature.apk', {'classes.dex': self.other})
                bundle = self.dir / ('app%d.xapk' % method)
                with zipfile.ZipFile(bundle, 'w', method) as out:
                    for inner in (split, feature, base):
                        out.write(inner, os.path.basename(inner))
                    out.writestr('manifest.json', '{}')
                prepared = inputs.prepare(str(bundle))
                self.assertNotEqual(prepared, str(bundle))
                with zipfile.ZipFile(prepared) as made:
                    self.assertEqual(
                        sorted(made.namelist()),
                        ['AndroidManifest.xml', 'classes.dex', 'classes2.dex', 'resources.arsc'],
                    )
                    # the base's code and manifest, not a split's
                    self.assertEqual(made.read('classes.dex'), self.dex)
                    self.assertEqual(made.read('AndroidManifest.xml'), b'manifest')
                self.assertEqual(self.classes(bundle).count('Lcorpus/Control;'), 2)
                # made once
                stamp = os.stat(prepared).st_mtime_ns
                self.assertEqual(inputs.prepare(str(bundle)), prepared)
                self.assertEqual(os.stat(prepared).st_mtime_ns, stamp)

    def test_a_bundle_without_code_is_an_error(self):
        inner = _zip(self.dir / 'x.apk', {'res/a.xml': b''})
        bundle = self.dir / 'empty.apks'
        with zipfile.ZipFile(bundle, 'w') as out:
            out.write(inner, 'x.apk')
        with self.assertRaises(inputs.UnsupportedInput):
            inputs.prepare(str(bundle))

    def test_class_files_without_d8_say_what_is_missing(self):
        jar = _zip(self.dir / 'lib.jar', {'a/B.class': b'\xca\xfe\xba\xbe' + b'\x00' * 20})
        saved = {name: os.environ.pop(name, None) for name in ('D8', 'R8_JAR', 'ANDROID_HOME', 'ANDROID_SDK_ROOT', 'PATH')}
        os.environ['PATH'] = ''
        try:
            with self.assertRaises(inputs.UnsupportedInput) as raised:
                inputs.prepare(jar)
        finally:
            for name, value in saved.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
        self.assertIn('d8', str(raised.exception))
        self.assertIn('R8_JAR', str(raised.exception))


def _javac():
    home = os.environ.get('JAVA_HOME')
    if home and (Path(home) / 'bin' / 'javac').exists():
        return str(Path(home) / 'bin' / 'javac')
    return shutil.which('javac')


@unittest.skipUnless(
    inputs._d8_command() and _javac(), 'needs d8 (D8, R8_JAR or an SDK) and a JDK'
)
class ClassFileTests(unittest.TestCase):
    def test_jar_and_aar(self):
        with tempfile.TemporaryDirectory() as tmp:
            saved = os.environ.get('DROIDASC_CACHE')
            os.environ['DROIDASC_CACHE'] = str(Path(tmp) / 'cache')
            try:
                classes = Path(tmp) / 'classes'
                subprocess.run(
                    [_javac(), '--release', '17', '-nowarn', '-d', str(classes),
                     str(CORPUS / 'src' / 'corpus' / 'Control.java')],
                    check=True, capture_output=True,
                )
                jar = Path(tmp) / 'lib.jar'
                with zipfile.ZipFile(jar, 'w') as out:
                    for path in sorted(classes.rglob('*.class')):
                        out.write(path, path.relative_to(classes).as_posix())
                aar = Path(tmp) / 'lib.aar'
                with zipfile.ZipFile(aar, 'w') as out:
                    out.write(jar, 'classes.jar')
                    out.writestr('AndroidManifest.xml', b'')
                for path in (jar, aar):
                    with self.subTest(path=path.name):
                        names = ApkHandler(inputs.prepare(str(path))).list_classes()
                        self.assertIn('Lcorpus/Control;', names)
                        self.assertIn('Lcorpus/Control$Level;', names)
            finally:
                if saved is None:
                    os.environ.pop('DROIDASC_CACHE', None)
                else:
                    os.environ['DROIDASC_CACHE'] = saved


if __name__ == '__main__':
    unittest.main()
