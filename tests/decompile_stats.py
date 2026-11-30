"""Batch-decompile classes from an APK and report how often decompilation fails.

    python tests/decompile_stats.py app.apk [--sample N] [--jobs N] [--dump out.json]

Reports three numbers that every decompiler change should be judged by:
classes that raised, methods reported with a failure marker, and classes
carrying a rebuild warning. --sample takes N random classes per DEX (fixed
seed, so two runs pick the same classes); --dump writes a per-class digest of
the source so two checkouts can be compared class by class.
"""
import argparse
import collections
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import mmap
from pathlib import Path
import random
import re
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from droidasc.asc_client.apk.dex_reader import list_dex_classes  # noqa: E402
from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries  # noqa: E402
from droidasc.asc_client.dex_container import iter_logical_dex_buffers  # noqa: E402

FAILED_METHOD = '// ASC: decompile failed: '
WARNING = '// ASC: warning: '
SEED = 7


def _scan_entry(job):
    apk, entry, sample = job
    from droidasc.asc_client.asc_handler import AscHandler

    handler = AscHandler()
    # methods the statement tree (structure.py) refused, by reason: they go
    # through the older structuring, which may leave `// ASC: goto` markers
    from dadguard.decompiler import decompile as dad

    structured = {'methods': 0, 'refused': []}
    if not getattr(dad.DvMethod, '_stats_wrapped', False):
        original = dad.DvMethod.process

        def process(method, doAST=False):
            method.tree_refused = None
            result = original(method, doAST=doAST)
            if getattr(method, 'start_block', None) is not None:
                counts = dad.DvMethod._stats_counts
                counts['methods'] += 1
                if method.tree_refused:
                    counts['refused'].append(
                        '%s%s (%s->%s)' % (
                            '' if method.tree is not None else 'OLD STRUCTURING: ',
                            method.tree_refused, method.cls_name, method.name))
            return result

        dad.DvMethod.process = process
        dad.DvMethod._stats_wrapped = True
    dad.DvMethod._stats_counts = structured
    with open(apk, 'rb') as fp:
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        data = _inflate_dex(mm, entry)
        mm.close()
    rows = []
    for dex_name, buf in iter_logical_dex_buffers(entry[0], data):
        buf = bytes(buf)
        names = list(list_dex_classes(buf))
        if sample and len(names) > sample:
            names = random.Random(SEED).sample(names, sample)
        for name in names:
            started = time.perf_counter()
            error = None
            source = ''
            try:
                source = handler.getclass(buf, name)
            except Exception as exc:
                frame = traceback.extract_tb(exc.__traceback__)[-1]
                error = '%s: %s @ %s:%d' % (
                    type(exc).__name__, str(exc)[:80], Path(frame.filename).name, frame.lineno)
            reasons = [
                line.split(FAILED_METHOD, 1)[1]
                for line in source.split('\n') if FAILED_METHOD in line
            ]
            refused, structured['refused'] = structured['refused'], []
            methods, structured['methods'] = structured['methods'], 0
            rows.append({
                'methods': methods,
                'fallbacks': refused,
                'markers': source.count('// ASC: goto') + source.count('// ASC: incomplete'),
                'monitors': source.count('// monitor-'),
                'dex': dex_name,
                'class': name,
                'error': error,
                'failed_methods': reasons,
                'warnings': source.count(WARNING),
                'seconds': time.perf_counter() - started,
                'digest': hashlib.sha1(source.encode('utf-8', 'replace')).hexdigest(),
                # Local variable declarations are emitted in set order, which
                # varies between runs; this digest ignores line order so two
                # checkouts can still be compared.
                'digest_unordered': hashlib.sha1(
                    '\n'.join(sorted(source.split('\n'))).encode('utf-8', 'replace')
                ).hexdigest(),
            })
    return rows


def _bucket(text):
    # fold volatile details so identical failure kinds group together
    return re.sub(r"0x[0-9a-fA-F]+|\d{2,}|'[^']*'", 'N', text)[:110]


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('apk')
    parser.add_argument('--sample', type=int, default=0,
                        help='random classes per DEX (default: every class)')
    parser.add_argument('--jobs', type=int, default=8)
    parser.add_argument('--dump', help='write per-class results as JSON')
    parser.add_argument('--top', type=int, default=15)
    args = parser.parse_args()

    with open(args.apk, 'rb') as fp:
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        entries = _parse_cd_dex_entries(mm)
        mm.close()
    jobs = [(args.apk, entry, args.sample) for entry in entries]
    rows = []
    with ProcessPoolExecutor(max(1, min(args.jobs, len(jobs) or 1))) as pool:
        for part in pool.map(_scan_entry, jobs):
            rows.extend(part)

    crashed = [row for row in rows if row['error']]
    failed = [reason for row in rows for reason in row['failed_methods']]
    print('classes=%d class_errors=%d failed_methods=%d classes_with_failed_methods=%d '
          'classes_with_warnings=%d seconds=%.1f' % (
              len(rows), len(crashed), len(failed),
              sum(1 for row in rows if row['failed_methods']),
              sum(1 for row in rows if row['warnings']),
              sum(row['seconds'] for row in rows)))
    fallbacks = [reason for row in rows for reason in row['fallbacks']]
    print('methods=%d state_machines=%d old_structuring=%d goto_or_incomplete_markers=%d' % (
        sum(row['methods'] for row in rows),
        sum(1 for reason in fallbacks if not reason.startswith('OLD')),
        sum(1 for reason in fallbacks if reason.startswith('OLD')),
        sum(row['markers'] for row in rows)))
    for title, items in (('class errors', [row['error'] for row in crashed]),
                         ('failed methods', failed),
                         ('written as a state machine, because',
                          [reason.split(' (', 1)[0] for reason in fallbacks])):
        if not items:
            continue
        print('-- %s' % title)
        for text, count in collections.Counter(map(_bucket, items)).most_common(args.top):
            print('%6d  %s' % (count, text))
    if args.dump:
        with open(args.dump, 'w', encoding='utf-8') as fp:
            json.dump(rows, fp)
    return 1 if crashed else 0


if __name__ == '__main__':
    sys.exit(main())
