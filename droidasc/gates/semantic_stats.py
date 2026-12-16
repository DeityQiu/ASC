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

javac is run with --should-stop=ifError=FLOW, so that a class with an
error is still checked through to the end, and more than once where it
gives up on the way (check_all): its plain count of errors is that of the
classes it happened to get to.

Classes that do not parse are left out, so references to them can yield
"cannot find symbol". Compile the names emitted by ASC. It distinguishes
framework members such as Map.Entry from top-level declarations containing
a literal dollar sign, including ones supplied by the APK.
"""
import argparse
import collections
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

ERROR = re.compile(r'^(\S+\.java):\d+: error: (.*)$', re.M)
NESTED = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/'
    r'|(?<![\w.$])((?:android|java|javax|dalvik)\.[\w.]*[A-Z]\w*(?:\$[A-Z]\w*)+)(?![\w$])'
)
BATCH = 400


def rewrite_nested(source: str) -> str:
    """Convert old exports that used binary names for framework members.

    For legacy callers only. Modern ASC output already uses source names
    for members. A remaining '$' may be part of a top-level class name.
    """
    return NESTED.sub(lambda m: m.group(1).replace('$', '.') if m.group(1) else m.group(0), source)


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


BLOCK = re.compile(r'^(\S+\.java):\d+: (?:error|warning): ', re.M)
ATTRIBUTED = re.compile(r'^\[attribute (\S+)\]$', re.M)
CRASH = 'An exception has occurred in the compiler'


def platform_sources(files, src):
    """Top-level platform dollar names referenced by another source file.

    With an SDK member Host.Callback on the class path, javac may ignore an
    APK's Host$Callback.java on the source path. Even an indirect user can
    then see a different parent. Name the declaration in every batch. A
    hit in a comment can only cause an extra explicit input.
    """
    names = collections.defaultdict(list)
    for path in files:
        if '$' not in Path(path).name:
            continue
        rel = Path(path).relative_to(src)
        if rel.parts[0] in ('android', 'java', 'javax', 'dalvik'):
            names[rel.stem.encode('utf-8')].append(path)
    if not names:
        return []
    pattern = re.compile(b'|'.join(re.escape(name) for name in sorted(names, key=len, reverse=True)))
    needed = set()
    for path in files:
        source = Path(path).read_bytes()
        if b'$' in source:
            for name in set(pattern.findall(source)):
                needed.update(f for f in names[name] if f != path)
    return [f for f in files if f in needed]


def with_platform(files, declarations):
    if not declarations:
        return files
    named = set(files)
    return list(files) + [f for f in declarations if f not in named]


def check_all(command, files, work, jobs=4):
    """
    javac over all the files, and what it says of each: (the errors as
    javac prints them, the files it gave up in, how often it was run).

    One run is not enough. javac checks class after class, and there are
    errors it does not survive: an assertion of its own fails (`void
    cannot be dereferenced` in front of a generic call does it, in every
    version tried), and without -XDdev it says nothing of that, prints
    the errors it had found so far and their number, and leaves the
    classes it had not got to unchecked. One such class early in the
    list, and most of an app counts as free of errors.

    So: what javac had finished when it gave up is kept, and it is run
    again on the classes it had not got to, without the one it gave up
    in. The files are shared out over `jobs` such series of runs.
    """
    unchecked = []  # (what no run got through, should that happen)
    by_class = {}
    for path in files:
        relative = Path(path).relative_to(work / 'src').with_suffix('')
        by_class['.'.join(relative.parts)] = path

    def file_of(name):
        while name and name not in by_class:
            name = name.rpartition('.')[0]
        return by_class.get(name)

    declarations = platform_sources(files, work / 'src')
    if declarations:
        # Concurrent checks name the same declarations. Emit no shared classes.
        command = command + ['--should-stop=ifNoError=FLOW']

    def check(number, chunk):
        # (the files of the chunk are named, the rest is found by
        # -sourcepath where one of these needs it: only what is named is
        # checked through, so a run costs what its chunk does)
        remaining, gave_up, kept, runs, stuck = list(chunk), [], [], 0, False
        listing = work / ('files%d.txt' % number)
        while remaining and runs < 256:
            runs += 1
            listing.write_text('\n'.join(with_platform(remaining, declarations)), encoding='utf-8')
            output = subprocess.run(
                command + ['-sourcepath', str(work / 'src'), '@%s' % listing],
                capture_output=True, text=True,
            ).stderr
            crashed = CRASH in output
            said = output.split(CRASH)[0]
            among = set(remaining)
            checked = list(dict.fromkeys(
                file_of(name) for name in ATTRIBUTED.findall(said)
            ))
            # (javac also checks classes it found by -sourcepath, among
            # those named: where it gives up in one of them, the named
            # ones it had got to are all through)
            outside = crashed and bool(checked) and checked[-1] not in among
            checked = [path for path in checked if path in among]
            last = checked[-1] if crashed and checked and not outside else None
            finished = among if not crashed else set(checked) - {last}
            wanted = finished | ({last} if last else set())
            # (the errors of a file: from its line to the next file's)
            starts = [match.start() for match in BLOCK.finditer(said)]
            for position, start in enumerate(starts):
                stop = starts[position + 1] if position + 1 < len(starts) else len(said)
                block = re.split(
                    r'^(?:Note: .*|\d+ (?:errors?|warnings?)|\[\w+ \S+\])$',
                    said[start:stop], flags=re.M,
                )[0]
                if BLOCK.match(block).group(1) in wanted:
                    kept.append(block)
            if not crashed:
                remaining = []
                break
            if last is not None:
                gave_up.append(last)
            if not wanted:
                # (given up before any of these was through: once more
                # the other way round, then no more)
                if stuck:
                    break
                stuck = True
                remaining.reverse()
                continue
            stuck = False
            remaining = [path for path in remaining if path not in wanted]
        unchecked.extend(remaining)
        listing.unlink(missing_ok=True)
        return ''.join(kept), gave_up, runs

    jobs = max(1, min(jobs, len(files)))
    size = max(1, -(-len(files) // jobs))
    chunks = [files[i : i + size] for i in range(0, len(files), size)]
    with ThreadPoolExecutor(jobs) as pool:
        found = list(pool.map(check, range(len(chunks)), chunks))
    (work / 'files.txt').write_text('\n'.join(files), encoding='utf-8')
    return (
        ''.join(one[0] for one in found),
        [path for one in found for path in one[1]] + unchecked,
        sum(one[2] for one in found),
    )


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
        # (the file is called what the class is in the source: a name
        # Java does not take is written as another, util.java_name)
        declared = DECLARED.search(source)
        if '/' in name:
            package = name[1:-1].rsplit('/', 1)[0]
        elif source.startswith('package asc_unnamed;'):
            package = 'asc_unnamed'
        else:
            package = ''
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
        command = base + ['-J-Xmx3g', '--should-stop=ifError=FLOW', '-XDdev',
                          '-XDverboseCompilePolicy']
        if args.classpath:
            command += ['-cp', args.classpath]
        report, gave_up, runs = check_all(command, parsed, work)
        (work / 'errors.txt').write_text(report, encoding='utf-8')
        result = argparse.Namespace(stderr=report)
        if gave_up:
            print('javac gave up in %d files (%d runs): %s' % (
                len(gave_up), runs, ' '.join(Path(path).name for path in gave_up[:8])))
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
