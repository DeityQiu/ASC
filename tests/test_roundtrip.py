"""
Decompile, recompile, run: the decompiled corpus.Control must compile and
behave like the original.

Syntax checks cannot see a dropped statement or a block that ends in the
wrong place; running the code does. Needs a JDK (JAVA_HOME or PATH) and is
skipped without one.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_corpus import CORPUS, decompile


def _tool(name):
    home = os.environ.get('JAVA_HOME')
    if home and (Path(home) / 'bin' / name).exists():
        return str(Path(home) / 'bin' / name)
    return shutil.which(name)


def _works(tool):
    # macOS ships a `javac` stub that only asks to install a JDK
    try:
        return bool(tool) and subprocess.run(
            [tool, '-version'], capture_output=True, timeout=30
        ).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


JAVAC, JAVA = _tool('javac'), _tool('java')


@unittest.skipUnless(_works(JAVAC) and _works(JAVA), 'needs a JDK')
class RoundTripTests(unittest.TestCase):
    def _run(self, tmp, name, control_source):
        classes = Path(tmp) / name
        classes.mkdir()
        driver = CORPUS / 'roundtrip' / 'RoundTrip.java'
        compiled = subprocess.run(
            [JAVAC, '-J-Duser.language=en', '-nowarn', '-d', str(classes),
             str(control_source), str(driver)],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(compiled.returncode, 0, compiled.stderr)
        # a wrongly rebuilt loop may never end
        ran = subprocess.run(
            [JAVA, '-cp', str(classes), 'RoundTrip'],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(ran.returncode, 0, ran.stderr)
        return ran.stdout

    def test_decompiled_control_flow_behaves_like_the_original(self):
        self._check()

    def test_fallback_structuring_behaves_like_the_original(self):
        # what methods the statement tree refuses go through
        import test_corpus

        mode = os.environ.get('ASC_STRUCTURE')
        os.environ['ASC_STRUCTURE'] = 'dad'
        saved = dict(test_corpus._sources)
        test_corpus._sources.clear()
        try:
            self._check()
        finally:
            if mode is None:
                del os.environ['ASC_STRUCTURE']
            else:
                os.environ['ASC_STRUCTURE'] = mode
            test_corpus._sources.clear()
            test_corpus._sources.update(saved)

    def _check(self):
        with tempfile.TemporaryDirectory() as tmp:
            decompiled = Path(tmp) / 'src' / 'corpus' / 'Control.java'
            decompiled.parent.mkdir(parents=True)
            decompiled.write_text(decompile('corpus.dex', 'Control'), encoding='utf-8')
            original = CORPUS / 'src' / 'corpus' / 'Control.java'
            expected = self._run(tmp, 'original', original)
            self.assertTrue(expected.strip())
            self.assertEqual(self._run(tmp, 'decompiled', decompiled), expected)


if __name__ == '__main__':
    unittest.main()
