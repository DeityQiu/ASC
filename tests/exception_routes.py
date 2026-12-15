"""Compare Java exception paths against generated DEX exception tables.

Run directly with a JDK on PATH. This deliberately stays out of the quick
unittest suite. The two minimal regressions live in test_corpus.py.
"""
import argparse
from itertools import product
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_corpus import AscHandler, _build_custom_dex


# A filter's letter denotes the exception type, and its position in the
# string is its priority. T denotes an untyped catch-all.
TYPES = {
    'N': b'Ljava/lang/NullPointerException;',
    'S': b'Ljava/lang/IllegalStateException;',
    'E': b'Ljava/lang/Exception;',
}
CALLS = [(b'LProbe;', name, b'V', ()) for name in (b'a', b'b', b'c', b'recover')]


def layouts(exhaustive):
    """Yield (filters on a/b/c/recover, bind exception, reuse first handler)."""
    for outside in ('E', 'T', 'NE', 'SE', 'NS', 'ST', 'NT', 'NSE', 'NST'):
        for center in ('', 'N', 'S', 'NS', 'E', 'T', 'NE', 'SE', 'NT', 'ST', 'NSE', 'NST', 'SNE'):
            if center == outside:
                continue
            for recovery in (('', 'E', 'S', 'T', 'SE') if 'N' in outside + center else ('',)):
                for bind in (True, False):
                    yield (outside, center, outside, recovery), bind, False

    # The broad handler and N use the same code. S still has priority
    # over the broad handler, even if it occurs between the two entries.
    for outside in ('', 'N', 'S', 'E', 'T', 'NE', 'SE', 'ST', 'NSE', 'SN', 'NST'):
        for center in ('NSE', 'NST', 'SNE', 'SNT', 'NS', 'ST', 'SE'):
            for bind in (True, False):
                yield (outside, center, outside, ''), bind, True

    choices = ('', 'E', 'T', 'N', 'S', 'NE', 'SE', 'NS', 'ST', 'NT', 'NSE', 'NST', 'SNE', 'SNT')
    asymmetric = [
        ((left, center, right, recovery), bind, False)
        for left, center, right in product(choices, repeat=3) if left != right
        for recovery in (('', 'E', 'S', 'T', 'SE', 'ST') if 'N' in left + center + right else ('',))
        for bind in (False, True)
    ]
    yield from asymmetric if exhaustive else random.Random(20261214).sample(asymmetric, 1920)


def method(filters, bind, reuse):
    def build(c):
        def call(i):
            return struct.pack('<HHH', 0x71, c['m'][CALLS[i]], 0)

        code = call(0) + call(1) + call(2) + b'\x12\x00\x0f\x00'  # return 0
        targets = {}
        for result, letter in enumerate('NSET', 1):
            if reuse and letter in 'ET':
                targets[letter] = targets['N']
                continue
            targets[letter] = len(code) // 2
            if bind:
                code += b'\x0d\x00'  # move-exception v0
            if letter == 'N':
                code += call(3)
            code += bytes((0x12, result << 4, 0x0f, 0))  # const/4 and return

        ranges = []
        for pc, keys in zip((0, 3, 6, targets['N'] + int(bind)), filters):
            if keys:
                typed = [(c['t'][TYPES[k]], targets[k]) for k in keys if k != 'T']
                ranges.append((pc, 3, typed, targets['T'] if 'T' in keys else None))
        return code, ranges

    return build


def expected(layout):
    """Interpret the first matching clause at the failing call and at recovery."""
    filters, _, reuse = layout

    def route(site, failure):
        matches = ('NET', 'SET', 'ET', 'T')[failure - 1]
        for letter in filters[site - 1]:
            if letter in matches:
                if reuse and letter in 'ET':
                    return 1
                return 'NSET'.index(letter) + 1
        return -failure

    for site, failure, recovery in product(range(4), range(1, 5), range(5)):
        value = route(site, failure) if site else 0
        path = (123, 1, 12, 123)[site]
        if value == 1:
            path = path * 10 + 4
            if recovery:
                value = route(4, recovery)
        yield (site, failure, recovery), f'{value},{path}'


PROBE = """
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

class Probe {
    static int site, failure, recovery, path;
    static void raise(int kind) {
        switch (kind) {
            case 1: throw new NullPointerException();
            case 2: throw new IllegalStateException();
            case 3: throw new IllegalArgumentException();
            case 4: throw new Error();
        }
    }
    static void step(int n) {
        path = 10 * path + n;
        if (site == n) raise(failure);
    }
    static void a() { step(1); }
    static void b() { step(2); }
    static void c() { step(3); }
    static void recover() { step(4); raise(recovery); }

    static int invoke(Method method) throws Throwable {
        path = 0;
        try {
            return (Integer) method.invoke(null);
        } catch (InvocationTargetException e) {
            Class<?> type = e.getCause().getClass();
            if (type == NullPointerException.class) return -1;
            if (type == IllegalStateException.class) return -2;
            if (type == IllegalArgumentException.class) return -3;
            if (type == Error.class) return -4;
            throw e;
        }
    }

    public static void main(String[] args) throws Throwable {
        for (Method m : Cases.class.getDeclaredMethods()) {
            if (!m.getName().startsWith("path_")) continue;
            StringBuilder results = new StringBuilder(m.getName());
            for (site = 0; site <= 3; site++)
                for (failure = 1; failure <= 4; failure++)
                    for (recovery = 0; recovery <= 4; recovery++)
                        results.append(" ").append(invoke(m)).append(",").append(path);
            System.out.println(results);
        }
    }
}
"""


def check_batch(root, batch, offset):
    methods = [
        (f'path_{i}'.encode(), b'I', (), 9, (1, 0, 0, method(*layout)))
        for i, layout in enumerate(batch, offset)
    ]
    dex = _build_custom_dex([{
        'desc': b'LCases;', 'access': 1, 'super': b'Ljava/lang/Object;',
        'directs': methods, 'extra_types': tuple(TYPES.values()),
    }], extra_methods=CALLS)
    for mode in ('auto', 'dispatch'):
        with patch.dict(os.environ, {'ASC_STRUCTURE': mode}):
            src = AscHandler().getclass(dex, 'LCases;')
        (root / 'Cases.java').write_text(src, encoding='utf-8')
        subprocess.run(
            ['javac', '-encoding', 'UTF-8', 'Cases.java', 'Probe.java'],
            cwd=root, check=True, timeout=300,
        )
        result = subprocess.run(
            ['java', '-cp', '.', 'Probe'], cwd=root, check=True, timeout=120,
            stdout=subprocess.PIPE, text=True,
        )
        remaining = {f'path_{i}': layout for i, layout in enumerate(batch, offset)}
        for row in result.stdout.splitlines():
            name, *actual = row.split()
            layout = remaining.pop(name)
            wanted = list(expected(layout))
            if len(actual) != len(wanted):
                raise AssertionError((mode, name, layout, 'wrong result count'))
            for (inputs, reference), found in zip(wanted, actual):
                if found != reference:
                    raise AssertionError((mode, name, layout, inputs, reference, found))
        if remaining:
            raise AssertionError((mode, 'missing methods', sorted(remaining)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exhaustive', action='store_true', help='include every asymmetric layout')
    cases = list(layouts(parser.parse_args().exhaustive))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / 'Probe.java').write_text(PROBE, encoding='utf-8')
        for start in range(0, len(cases), 320):
            check_batch(root, cases[start:start + 320], start)
            print(f'Checked {min(start + 320, len(cases))}/{len(cases)} layouts', flush=True)
    print(f'OK ({len(cases) * 80 * 2:,} Java executions)')
