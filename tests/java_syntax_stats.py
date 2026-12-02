"""Count how much decompiled output is not syntactically valid Java.

    python tests/java_syntax_stats.py                     # the test corpus
    python tests/java_syntax_stats.py app.apk --sample 50 # N random classes per DEX

Each class is decompiled, written to its own file and parsed with
`javac --should-stop=at=PARSE`, which stops after the parser: only syntax is
checked, never symbols or types. Needs a JDK (JAVA_HOME or PATH); it is a
manual measurement, not part of the test suite.
"""
import argparse
import collections
import mmap
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from droidasc.asc_client import siblings  # noqa: E402
from droidasc.asc_client.apk.dex_reader import list_dex_classes  # noqa: E402
from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries  # noqa: E402
from droidasc.asc_client.asc_handler import AscHandler  # noqa: E402
from droidasc.asc_client.dex_container import iter_logical_dex_buffers  # noqa: E402

CORPUS = ROOT / 'tests' / 'corpus'
SEED = 7
ERROR_LINE = re.compile(r'^(.*\.java):(\d+): error: (.*)$')
BATCH = 400


def javac():
    home = os.environ.get('JAVA_HOME')
    if home and (Path(home) / 'bin' / 'javac').exists():
        return str(Path(home) / 'bin' / 'javac')
    found = shutil.which('javac')
    if not found:
        sys.exit('javac not found; set JAVA_HOME')
    return found


def corpus_dexes():
    for path in sorted(CORPUS.glob('*.dex')):
        yield path.name, path.read_bytes()


def apk_dexes(apk):
    with open(apk, 'rb') as fp:
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        for entry in _parse_cd_dex_entries(mm):
            data = _inflate_dex(mm, entry)
            for dex_name, buf in iter_logical_dex_buffers(entry[0], data):
                yield dex_name, bytes(buf)
        mm.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('apk', nargs='?', help='APK to sample; default is the test corpus')
    parser.add_argument('--sample', type=int, default=0,
                        help='random classes per DEX (default: every class)')
    parser.add_argument('--top', type=int, default=15)
    parser.add_argument('--show', type=int, default=0, help='print the first N raw errors')
    args = parser.parse_args()

    handler = AscHandler()
    if args.apk:
        # (the bodies of an enum's constants may be in another DEX)
        handler.siblings = siblings.of_apk(args.apk)
    compiler = javac()
    errors = collections.defaultdict(list)  # file -> [message]
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        files = {}
        for dex_name, buf in (apk_dexes(args.apk) if args.apk else corpus_dexes()):
            names = list(list_dex_classes(buf))
            if args.sample and len(names) > args.sample:
                names = random.Random(SEED).sample(names, args.sample)
            for name in names:
                if handler.member_owner(buf, name) is not None:
                    continue  # written inside its outer class
                path = Path(tmp) / ('c%06d.java' % total)
                path.write_text(handler.getclass(buf, name), encoding='utf-8')
                files[str(path)] = '%s %s' % (dex_name, name)
                total += 1
        paths = sorted(files)
        for start in range(0, len(paths), BATCH):
            result = subprocess.run(
                [compiler, '-J-Duser.language=en', '--should-stop=ifError=PARSE', '--should-stop=ifNoError=PARSE', '-proc:none',
                 '-Xmaxerrs', '1000000', '-encoding', 'UTF-8', '-d', str(Path(tmp) / 'out'),
                 *paths[start:start + BATCH]],
                capture_output=True, text=True,
            )
            for line in result.stderr.split('\n'):
                match = ERROR_LINE.match(line)
                if match:
                    errors[files.get(match.group(1), match.group(1))].append(match.group(3))

    count = sum(len(messages) for messages in errors.values())
    print('classes=%d classes_with_syntax_errors=%d (%.1f%%) syntax_errors=%d' % (
        total, len(errors), 100.0 * len(errors) / max(total, 1), count))
    kinds = collections.Counter(message for messages in errors.values() for message in messages)
    for message, number in kinds.most_common(args.top):
        print('%6d  %s' % (number, message))
    shown = 0
    for name in sorted(errors):
        for message in errors[name]:
            if shown >= args.show:
                return 0
            print('%s: %s' % (name, message))
            shown += 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
