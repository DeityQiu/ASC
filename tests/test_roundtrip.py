"""
Decompile, recompile, run: the decompiled corpus classes (Control, Basics,
Flow) must compile and behave like the originals.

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
    def _run(self, tmp, name, sources):
        classes = Path(tmp) / name
        classes.mkdir()
        driver = CORPUS / 'roundtrip' / 'RoundTrip.java'
        compiled = subprocess.run(
            [JAVAC, '-J-Duser.language=en', '-nowarn', '-d', str(classes),
             *map(str, sources), str(driver)],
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

    def test_state_machines_behave_like_the_original(self):
        # What the statement tree cannot say is written as a state machine
        # (structure.dispatch). Here every method is, which makes the corpus
        # a test of it: no Java source compiles to a graph that needs one.
        from test_corpus import _sources

        saved = dict(_sources)
        _sources.clear()
        os.environ['ASC_STRUCTURE'] = 'dispatch'
        try:
            self._check()
        finally:
            del os.environ['ASC_STRUCTURE']
            _sources.clear()
            _sources.update(saved)

    def test_loops_as_state_machines_behave_like_the_original(self):
        # A loop with several ways in is written as a state machine among
        # the statements of its method (structure._Knot). Here every loop
        # is: the code before and after stays as it is, the loop's blocks
        # (try blocks and synchronized blocks among them) are cases.
        from test_corpus import _sources

        saved = dict(_sources)
        _sources.clear()
        os.environ['ASC_STRUCTURE'] = 'knot'
        try:
            self._check()
        finally:
            del os.environ['ASC_STRUCTURE']
            _sources.clear()
            _sources.update(saved)

    def test_obfuscated_names_come_back_from_the_mapping(self):
        # corpus_obfuscated.dex has every class, field and method renamed.
        # Decompiled with its mapping file it must compile against the
        # driver, which uses the original names, and behave the same:
        # any name that is not put back, or put back wrongly, shows.
        from droidasc.asc_client import names as names_module
        from droidasc.asc_client.apk.dex_reader import list_dex_classes
        from droidasc.asc_client.asc_handler import AscHandler

        dex = (CORPUS / 'corpus_obfuscated.dex').read_bytes()
        names = names_module.parse_mapping(str(CORPUS / 'corpus_obfuscated_mapping.txt'))
        handler = AscHandler()
        handler.names = names
        with tempfile.TemporaryDirectory() as tmp:
            decompiled = []
            for descriptor in list_dex_classes(dex):
                shown = names.cls(descriptor) or descriptor
                if handler.member_owner(dex, descriptor) is not None:
                    continue
                if shown.startswith('Ljava/'):
                    continue  # (a stub R8 put in for java.lang.Record)
                path = Path(tmp) / 'src' / (shown[1:-1].replace('-', '_') + '.java')
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(handler.getclass(dex, descriptor), encoding='utf-8')
                decompiled.append(path)
            original = [
                CORPUS / 'src' / 'corpus' / (name + '.java')
                for name in ('Control', 'Basics', 'Flow', 'Named')
            ] + [CORPUS / 'src' / 'kotlin' / 'Metadata.java']
            expected = self._run(tmp, 'original', original)
            self.assertEqual(self._run(tmp, 'decompiled', decompiled), expected)

    def _check(self):
        with tempfile.TemporaryDirectory() as tmp:
            # (member classes are written inside their outer class)
            decompiled, original = [], []
            for name in ('Control', 'Basics', 'Flow', 'Named'):
                path = Path(tmp) / 'src' / 'corpus' / (name + '.java')
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(decompile('corpus.dex', name), encoding='utf-8')
                decompiled.append(path)
                original.append(CORPUS / 'src' / 'corpus' / (name + '.java'))
            # (the annotation Named carries: the same source for both)
            metadata = CORPUS / 'src' / 'kotlin' / 'Metadata.java'
            decompiled.append(metadata)
            original.append(metadata)
            # a synthetic class javac makes for Flow's enum (Flow-IA in the
            # DEX): the decompiled Flow refers to it
            path = Path(tmp) / 'src' / 'corpus' / 'Flow_IA.java'
            path.write_text(decompile('corpus.dex', 'Flow-IA'), encoding='utf-8')
            decompiled.append(path)
            expected = self._run(tmp, 'original', original)
            self.assertTrue(expected.strip())
            self.assertEqual(self._run(tmp, 'decompiled', decompiled), expected)


if __name__ == '__main__':
    unittest.main()
