"""Rebuild the corpus DEX files from the Java sources.

corpus.dex is a normal D8 release build. corpus_nodesugar.dex is built with
--no-desugaring so lambdas, string concatenation and records stay as
invoke-custom call sites. corpus_obfuscated.dex is an R8 build that only
renames, with corpus_obfuscated_mapping.txt saying what everything was called.
corpus_enum.dex and corpus_enum_bodies.dex are one enum and the bodies of its
constants, apart.

Both are committed so the test suite needs no Java toolchain. Rerun this
only when the sources change:

    R8_JAR=/path/to/r8.jar python tests/corpus/build.py

Needs a JDK 17+ (JAVA_HOME or PATH) and an R8 jar from
https://storage.googleapis.com/r8-releases/raw/<version>/r8.jar .
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
MIN_API = '34'


def tool(name):
    home = os.environ.get('JAVA_HOME')
    if home and (Path(home) / 'bin' / name).exists():
        return str(Path(home) / 'bin' / name)
    found = shutil.which(name)
    if not found:
        sys.exit(f'{name} not found; set JAVA_HOME')
    return found


def main():
    r8 = os.environ.get('R8_JAR')
    if not r8 or not Path(r8).is_file():
        sys.exit('set R8_JAR to an r8.jar')
    sources = sorted(str(p) for p in (HERE / 'src').rglob('*.java'))
    with tempfile.TemporaryDirectory() as tmp:
        classes = Path(tmp) / 'classes'
        classes.mkdir()
        subprocess.run(
            [tool('javac'), '--release', '17', '-g', '-nowarn', '-d', str(classes), *sources],
            check=True,
        )
        class_files = sorted(str(p) for p in classes.rglob('*.class'))
        for name, extra in (('corpus.dex', []), ('corpus_nodesugar.dex', ['--no-desugaring'])):
            out = Path(tmp) / name
            out.mkdir()
            subprocess.run(
                [tool('java'), '-cp', r8, 'com.android.tools.r8.D8', '--release',
                 '--min-api', MIN_API, *extra, '--output', str(out), *class_files],
                check=True,
            )
            shutil.copyfile(out / 'classes.dex', HERE / name)
            print(f'wrote {HERE / name}')
        # An enum in one DEX and the bodies of its constants in another,
        # as the classes of an app are shared out over its DEX files.
        for name, wanted in (
            ('corpus_enum.dex', ['Flow$Op.class']),
            ('corpus_enum_bodies.dex', ['Flow$Op$1.class', 'Flow$Op$2.class']),
        ):
            out = Path(tmp) / name
            out.mkdir()
            subprocess.run(
                [tool('java'), '-cp', r8, 'com.android.tools.r8.D8', '--release',
                 '--min-api', MIN_API, '--classpath', str(classes),
                 '--output', str(out),
                 *[str(classes / 'corpus' / one) for one in wanted]],
                check=True,
            )
            shutil.copyfile(out / 'classes.dex', HERE / name)
            print(f'wrote {HERE / name}')
        # The same classes with every name obfuscated, and the mapping file
        # that says what each was called: what `--mapping` is tested on.
        # (Nothing is optimised or removed; R8 has no core library here and
        # is told not to mind, the names are all this build is for.)
        rules = Path(tmp) / 'rules.pro'
        rules.write_text(
            '-dontoptimize\n-dontshrink\n-dontwarn **\n-ignorewarnings\n'
            '-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*,Exceptions\n'
            '-keep,allowobfuscation class corpus.** { *; }\n'
            '-keepclassmembers enum * { public static **[] values(); '
            'public static ** valueOf(java.lang.String); }\n'
        )
        out = Path(tmp) / 'obfuscated'
        out.mkdir()
        mapping = Path(tmp) / 'mapping.txt'
        subprocess.run(
            [tool('java'), '-cp', r8, 'com.android.tools.r8.R8', '--release',
             '--min-api', MIN_API, '--pg-conf', str(rules),
             '--pg-map-output', str(mapping), '--output', str(out), *class_files],
            check=True,
        )
        shutil.copyfile(out / 'classes.dex', HERE / 'corpus_obfuscated.dex')
        # (without the header: it has the build's date and R8's hash in it)
        lines = [line for line in mapping.read_text().splitlines() if not line.startswith('#')]
        (HERE / 'corpus_obfuscated_mapping.txt').write_text('\n'.join(lines) + '\n')
        print(f'wrote {HERE / "corpus_obfuscated.dex"} and its mapping')


if __name__ == '__main__':
    main()
