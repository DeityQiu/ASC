"""Unit and corpus tests for tests/java_invoke_check.py."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import sys

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(ROOT), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from java_invoke_check import (  # noqa: E402
    is_boxing,
    is_string_builder,
    parse_class_file,
    run_invoke_check,
    split_params,
)
from test_roundtrip import JAVAC, _works  # noqa: E402

CORPUS_DEX = TESTS_DIR / 'corpus' / 'corpus.dex'


@unittest.skipUnless(_works(JAVAC), 'needs a JDK')
class InvokeCheckTests(unittest.TestCase):
    def test_split_params_and_sugar_predicates(self):
        self.assertEqual(
            split_params('(ILjava/lang/String;[J)Ljava/lang/Object;'),
            (('I', 'Ljava/lang/String;', '[J'), 'Ljava/lang/Object;'),
        )
        self.assertTrue(is_boxing('java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'))
        self.assertTrue(is_boxing('java/lang/Integer', 'intValue', '()I'))
        self.assertFalse(is_boxing('java/lang/Integer', 'parseInt', '(Ljava/lang/String;)I'))
        self.assertTrue(is_string_builder('java/lang/StringBuilder', 'append'))
        self.assertFalse(is_string_builder('java/lang/StringBuilder', 'setLength'))

    def test_parse_class_file_extracts_invokes_and_lambdas(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / 'Sample.java'
            src.write_text(
                'import java.util.function.IntUnaryOperator;\n'
                'public class Sample {\n'
                '    static int twice(int x) { return x * 2; }\n'
                '    public int run(int v) {\n'
                '        IntUnaryOperator fn = y -> twice(y + 1);\n'
                '        return fn.applyAsInt(Integer.valueOf(v));\n'
                '    }\n'
                '}\n',
                encoding='utf-8',
            )
            res = subprocess.run([JAVAC, '-d', tmp, str(src)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            parsed = parse_class_file((Path(tmp) / 'Sample.class').read_bytes())
            self.assertEqual(parsed['this'], 'Sample')
            _, run_invs = parsed['methods'][('run', '(I)I')]
            kinds = [item[0] for item in run_invs]
            self.assertIn('indy', kinds)
            self.assertIn(('static', 'java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'), run_invs)
            indy = [item for item in run_invs if item[0] == 'indy'][0]
            self.assertEqual(indy[1], 'java/lang/invoke/LambdaMetafactory')
            self.assertEqual(indy[5][1], 'Sample')
            self.assertTrue(indy[5][2].startswith('lambda$'))

    def test_corpus_dex_has_zero_overload_shifts(self):
        res = run_invoke_check(str(CORPUS_DEX), jobs=2)
        self.assertGreater(res['compiled_top_files'], 0)
        self.assertGreater(res['stats']['compared_methods'], 50)
        self.assertEqual(res['overload_shifts'], [])


if __name__ == '__main__':
    unittest.main()
