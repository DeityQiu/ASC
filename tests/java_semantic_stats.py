#!/usr/bin/env python3
"""Count what javac's type checker says about decompiled classes.

    python tests/java_semantic_stats.py app.apk --classpath android.jar

java_syntax_stats.py stops after the parser. This goes one phase further:
every class of a DEX (`--dex all`: of all of them) is decompiled into a source tree, the files
that parse are compiled together with the framework on the class path, and
the errors are grouped. It is the only measure of type errors on real code
(a boolean passed as an int, `throw 0`, an int assigned to an object).

Needs a JDK and a jar with the Android framework classes: `android.jar`
from an SDK platform, or `org.robolectric:android-all` from Maven Central.
Without --classpath every framework type is a missing symbol and javac
never gets to the method bodies.

Read the numbers with two things in mind. Classes that do not parse are
left out, so whatever refers to them is a "cannot find symbol". And nested
framework classes are renamed for the run (`Map$Entry` -> `Map.Entry`),
since ASC still prints the binary name (docs/ROADMAP.md, P4).
"""
import argparse
import collections
from concurrent.futures import ProcessPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ERROR = re.compile(r'^(\S+\.java):\d+: error: (.*)$', re.M)
NESTED = re.compile(r'(?<![\w.$])((?:android|java|javax|dalvik)\.[\w.]*[A-Z]\w*(?:\$[A-Z]\w*)+)(?![\w$])')
BATCH = 400


def javac():
    home = os.environ.get('JAVA_HOME')
    if home and (Path(home) / 'bin' / 'javac').exists():
        return str(Path(home) / 'bin' / 'javac')
    found = shutil.which('javac')
    if not found:
        sys.exit('javac not found; set JAVA_HOME')
    return found


def kind(message):
    text = re.split(r'[:;]', message)[0]
    text = re.sub(r'variable \S+', 'variable V', text)
    text = re.sub(r'reference to \S+', 'reference to M', text)
    text = re.sub(r'(method|constructor) \S+', r'\1 M', text)
    text = re.sub(r' in (class|enum|interface) \S+', '', text)
    if message.startswith('incompatible types: '):
        detail = message.split(': ', 1)[1]
        simple = ('int', 'boolean', 'long', 'float', 'double', 'char', 'byte', 'short')
        words = [word if word in simple else 'T' for word in re.findall(r'[\w.$\[\]]+', detail)
                 if word not in ('cannot', 'be', 'converted', 'to', 'possible', 'lossy', 'conversion', 'from')]
        if len(words) == 2:
            text = 'incompatible types: %s -> %s' % tuple(words)
    return text[:70]


DECLARED = re.compile(
    r'^(?:(?:public|protected|private|abstract|final|static|strictfp)\s+|/\*.*?\*/\s*)*'
    r'(?:class|interface|enum|@interface|record)\s+([^\s<{(]+)', re.M)


def _decompile(job):
    """The classes of one DEX as source files; the paths written."""
    apk, entry, work = job
    from droidasc.asc_client.apk.dex_reader import list_dex_classes
    from droidasc.asc_client import siblings
    from droidasc.asc_client.asc_handler import AscHandler

    buf = zipfile.ZipFile(apk).read(entry)
    handler = AscHandler()
    # (the bodies of an enum's constants may be in another DEX)
    handler.siblings = siblings.of_apk(apk)
    files = []
    for name in list_dex_classes(buf):
        if handler.member_owner(buf, name) is not None:
            continue  # written inside its outer class
        try:
            source = handler.getclass(buf, name)
        except Exception:
            continue
        source = NESTED.sub(lambda match: match.group(1).replace('$', '.'), source)
        # (the file is called what the class is in the source: a name
        # Java does not take is written as another, util.java_name)
        declared = DECLARED.search(source)
        package = name[1:-1].rsplit('/', 1)[0] if '/' in name else ''
        short = declared.group(1) if declared else name[1:-1].rsplit('/', 1)[-1]
        path = Path(work) / 'src' / package / (short + '.java')
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            continue  # (the same class in a second DEX)
        path.write_text(source, encoding='utf-8')
        files.append(str(path))
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('apk')
    parser.add_argument('--classpath', help='jar with the Android framework classes')
    parser.add_argument('--dex', default='classes.dex',
                        help="the DEX to take, or 'all': an application in several "
                             'has classes of one that use those of another')
    parser.add_argument('--top', type=int, default=25)
    parser.add_argument('--keep', help='directory to leave the sources and javac output in')
    args = parser.parse_args()

    compiler = javac()
    work = Path(args.keep or tempfile.mkdtemp(prefix='asc-semantic-'))
    shutil.rmtree(work / 'src', ignore_errors=True)
    try:
        with zipfile.ZipFile(args.apk) as package:
            entries = [args.dex]
            if args.dex == 'all':
                entries = sorted(
                    name for name in package.namelist()
                    if re.fullmatch(r'classes\d*\.dex', name)
                )
        files = []
        with ProcessPoolExecutor(min(len(entries), os.cpu_count() or 1)) as pool:
            for written in pool.map(
                _decompile, [(args.apk, entry, str(work)) for entry in entries]
            ):
                files.extend(written)
        base = [compiler, '-J-Duser.language=en', '-proc:none', '-nowarn', '-encoding', 'UTF-8',
                '-Xmaxerrs', '1000000', '-d', str(work / 'out')]
        unparsed = set()
        for start in range(0, len(files), BATCH):
            result = subprocess.run(base + ['--should-stop=ifError=PARSE', '--should-stop=ifNoError=PARSE'] + files[start:start + BATCH],
                                    capture_output=True, text=True)
            unparsed.update(match.group(1) for match in ERROR.finditer(result.stderr))
        parsed = [path for path in files if path not in unparsed]
        listing = work / 'files.txt'
        listing.write_text('\n'.join(parsed), encoding='utf-8')
        command = base + ['-J-Xmx4g']
        if args.classpath:
            command += ['-cp', args.classpath]
        result = subprocess.run(command + ['@%s' % listing], capture_output=True, text=True)
        (work / 'errors.txt').write_text(result.stderr, encoding='utf-8')
        kinds = collections.Counter(kind(match.group(2)) for match in ERROR.finditer(result.stderr))
        failing = {match.group(1) for match in ERROR.finditer(result.stderr)}
        print('classes=%d parsed=%d compiled_without_error=%d semantic_errors=%d' % (
            len(files), len(parsed), len(parsed) - len(failing), sum(kinds.values())))
        for message, number in kinds.most_common(args.top):
            print('%6d  %s' % (number, message))
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
