"""
Every class at once: export to a directory, and search in the sources.

Nothing is indexed and nothing is kept: both walk the DEX files in worker
processes, decompile class after class and write, or match, each one as it
comes. A member class is part of the text of its outer class and is not
visited on its own.

A DEX file is shared out between the workers by class (worker i of n takes
every n-th class): an app with one big DEX is done in parallel as well.
"""

import hashlib
import os
import re

from droidasc.asc_client.apk.loader import _inflate_dex, is_dex
from droidasc.asc_client.apk.worker import _get_worker_apk_mm
from droidasc.asc_client.dex_container import iter_logical_dex_buffers

FAILED = "// ASC: class failed: "


def _top_level_classes(handler, dex_buf, prefix, share, shares):
    from droidasc.asc_client.apk.dex_reader import list_dex_classes

    names = list(list_dex_classes(dex_buf, prefix=prefix))
    for position, name in enumerate(names):
        if position % shares != share:
            continue
        if handler.member_owner(dex_buf, name) is None:
            yield name


_WORKER_NAMES = {}
_WORKER_HANDLERS = {}
_WORKER_DEX_BUFS = {}


def _names(spec):
    """The Names of spec = (input path, mapping file, project file), read
    once in each worker."""
    if spec is None:
        return None
    if spec not in _WORKER_NAMES:
        from droidasc.asc_client import names

        _WORKER_NAMES.clear()
        _WORKER_NAMES[spec] = names.load_for(*spec)
    return _WORKER_NAMES[spec]


def _sources(apk_path, entry, prefix, share, shares, names=None):
    """(dex name, class, source or None, error or None) for one share of
    the top-level classes of one DEX entry."""
    from droidasc.asc_client import resources, siblings
    from droidasc.asc_client.asc_handler import AscHandler

    siblings._IN_WORKER = True
    d_key = (apk_path, entry)
    logical_bufs = _WORKER_DEX_BUFS.get(d_key)
    if logical_bufs is None:
        _WORKER_DEX_BUFS.clear()
        for existing_handler in _WORKER_HANDLERS.values():
            existing_handler.evict_dex_caches()
        mm = _get_worker_apk_mm(apk_path)
        data = _inflate_dex(mm, entry)
        logical_bufs = [
            (dex_name, bytes(dex_buf))
            for dex_name, dex_buf in iter_logical_dex_buffers(entry[0], data)
            if is_dex(dex_buf)
        ]
        _WORKER_DEX_BUFS[d_key] = logical_bufs
    h_key = (apk_path, names)
    handler = _WORKER_HANDLERS.get(h_key)
    if handler is None:
        _WORKER_HANDLERS.clear()
        handler = AscHandler(False)
        handler.resource_names = resources.names_for(apk_path)
        handler.names = _names(names)
        # (an enum is written with the bodies of its constants, which may be
        # in another DEX of the app; and such a body is not a file of its own)
        handler.siblings = siblings.of_apk(apk_path)
        _WORKER_HANDLERS[h_key] = handler
    for dex_name, dex_buf in logical_bufs:
        for name in _top_level_classes(handler, dex_buf, prefix, share, shares):
            try:
                yield dex_name, name, handler.getclass(dex_buf, name), None
            except Exception as error:  # one class must not stop the rest
                yield dex_name, name, None, "%s: %s" % (type(error).__name__, error)


# -- export -------------------------------------------------------------------

_UNSAFE = re.compile(r'[\x00-\x1f<>:"|?*\\]')
_RESERVED = {"con", "prn", "aux", "nul"} | {"com%d" % n for n in range(1, 10)} | {
    "lpt%d" % n for n in range(1, 10)
}


def _safe(part : str) -> str:
    """A path component any file system takes."""
    part = _UNSAFE.sub("_", part).rstrip(". ") or "_"
    if part.lower() in _RESERVED:
        part += "_"
    if len(part.encode("utf-8")) > 200:
        digest = hashlib.sha1(part.encode("utf-8")).hexdigest()[:10]
        part = part.encode("utf-8")[:180].decode("utf-8", "ignore") + "~" + digest
    return part


def source_path(root : str, descriptor : str) -> str:
    """Where the class goes: sources/com/example/Main.java"""
    parts = [_safe(part) for part in descriptor[1:-1].split("/")]
    return os.path.join(root, "sources", *parts[:-1], parts[-1] + ".java")


def _exact_case_exists(path: str, root: str = None) -> bool:
    """Whether every path component from `path` up to `root` matches on-disk case."""
    cur = os.path.abspath(path)
    stop = os.path.abspath(root) if root else os.path.dirname(cur)
    while True:
        parent, base = os.path.split(cur)
        if not base or parent == cur:
            break
        try:
            if base not in os.listdir(parent):
                return False
        except OSError:
            return False
        if cur == stop or parent == stop:
            break
        cur = parent
    return True


def _write_new(path : str, data, name : str, root : str = None) -> bool:
    """
    Write a file that is not there yet (text or bytes). A second one of
    the same name (the same class in another DEX file) is left out: False.
    Two whose names (or package directories) differ only in case cannot both
    have their name on a file system that ignores case: the later one gets a
    suffix made of its full name.
    """
    parent = os.path.dirname(path)
    os.makedirs(parent, exist_ok=True)
    if isinstance(data, str):
        if not data.endswith("\n"):
            data += "\n"
        data = data.encode("utf-8", "replace")
    # If an ancestor directory already exists on disk with different case
    # (e.g. `sources/a0` exists when writing `sources/A0/a.java`), reserve
    # the unsuffixed filename inside `a0/` for package `a0` and suffix `A0`
    # immediately so `LA0/a;` never squats on `La0/a;`'s slot.
    if root and not _exact_case_exists(parent, root):
        digest = hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:6]
        stem, extension = os.path.splitext(path)
        suffixed = stem + "~" + digest + extension
        try:
            with open(suffixed, "xb") as fp:
                fp.write(data)
            return True
        except FileExistsError:
            return False
    for attempt in range(2):
        try:
            with open(path, "xb") as fp:
                fp.write(data)
            return True
        except FileExistsError:
            if attempt or _exact_case_exists(path, root):
                return False
            digest = hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:6]
            stem, extension = os.path.splitext(path)
            path = stem + "~" + digest + extension
    return False


def _export_worker(apk_path, entry, out_dir, prefix, share, shares, names=None):
    written, failed = 0, []
    known = _names(names)
    for _dex_name, name, source, error in _sources(
        apk_path, entry, prefix, share, shares, names
    ):
        if source is None:
            failed.append((name, error))
            source = "%s%s\n// %s\n" % (FAILED, name, error)
        # (the file is called what the class is called in it)
        shown = (known.cls(name) if known else None) or name
        if (
            "/" not in shown[1:-1]
            and source.startswith("package asc_unnamed;")
        ):
            shown = "Lasc_unnamed/" + shown[1:]
        if _write_new(source_path(out_dir, shown), source, name, root=out_dir):
            written += 1
    return written, failed


def _resource_worker(apk_path, entries, out_dir):
    """Write the files of res/: binary XML decoded, the rest as it is."""
    from droidasc.asc_client import resources
    from droidasc.asc_client.manifest_handler import decode_xml

    mm = _get_worker_apk_mm(apk_path)
    table = resources.load(apk_path)
    written, failed = 0, []
    for entry in entries:
        name = entry[0]
        try:
            data = _inflate_dex(mm, entry)
            if name.endswith(".xml") and data[:2] == b"\x03\x00":
                data = decode_xml(data, table).encode("utf-8")
            target = os.path.join(out_dir, *[_safe(part) for part in name.split("/")])
            if _write_new(target, data, name, root=out_dir):
                written += 1
        except Exception as error:
            failed.append((name, "%s: %s" % (type(error).__name__, error)))
    return written, failed


def _tasks(apk_path, threads):
    import mmap

    from droidasc.asc_client.apk.loader import _iter_entries, _parse_cd_dex_entries

    with open(apk_path, "rb") as fp:
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            dex = _parse_cd_dex_entries(mm, nested=True)
            other = [] if is_dex(mm) else [entry for _, entry in _iter_entries(mm)]
        finally:
            mm.close()
    # big DEX files first; multiple fine-grained shares per worker prevent
    # giant straggler classes from idling 7/8 cores while workers reuse warm state
    dex.sort(key=lambda entry: -entry[1])
    if threads <= 1:
        shares = 1
    else:
        shares = max(1, (min(threads, 16) * 4) // max(1, min(len(dex), threads)))
    return dex, shares, other


def _pool(threads):
    from concurrent.futures import ProcessPoolExecutor

    from droidasc.asc_client.apk import worker

    return ProcessPoolExecutor(
        max_workers=threads, mp_context=worker._process_pool_context()
    )


def export(
    apk_path, out_dir, prefix=None, threads=8, sources=True, res=True, progress=None,
    names=None,
):
    """
    Write the decompiled classes, the manifest and the resources of an APK
    under out_dir. Returns {'classes': n, 'resources': n, 'failed': [...]}.
    """
    import sys
    from concurrent.futures import as_completed

    os.makedirs(out_dir, exist_ok=True)
    dex, shares, other = _tasks(apk_path, threads)
    if sources and dex and threads > 1:
        try:
            import gc
            from droidasc.asc_client import siblings

            siblings.of_apk(apk_path).prewarm()
            siblings._OF_APK.clear()
            gc.collect()
        except Exception:
            pass
    result = {"classes": 0, "resources": 0, "failed": []}
    sys.stdout.flush()
    sys.stderr.flush()
    with _pool(threads) as pool:
        futures = {}
        if sources:
            for entry in dex:
                for share in range(shares):
                    future = pool.submit(
                        _export_worker, apk_path, entry, out_dir, prefix, share, shares, names
                    )
                    futures[future] = "classes"
        if res:
            files = [entry for entry in other if entry[0].startswith("res/")]
            size = max(1, len(files) // (threads * 4) + 1)
            for start in range(0, len(files), size):
                future = pool.submit(
                    _resource_worker, apk_path, files[start:start + size], out_dir
                )
                futures[future] = "resources"
        done = 0
        for future in as_completed(futures):
            written, failed = future.result()
            result[futures[future]] += written
            result["failed"].extend(failed)
            done += 1
            if progress is not None:
                progress(done, len(futures), result)
    if res:
        _write_tables(apk_path, out_dir, result)
    if result["failed"]:
        with open(os.path.join(out_dir, "export-errors.txt"), "w", encoding="utf-8", errors="replace") as fp:
            for name, error in sorted(result["failed"]):
                fp.write("%s\t%s\n" % (name, error))
    return result


def _write_tables(apk_path, out_dir, result):
    """AndroidManifest.xml and the list of resources.arsc."""
    from droidasc.asc_client import resources
    from droidasc.asc_client.manifest_handler import get_manifest_xml

    try:
        xml = get_manifest_xml(apk_path, pretty=True)
        with open(os.path.join(out_dir, "AndroidManifest.xml"), "w", encoding="utf-8", errors="replace", newline="\n") as fp:
            fp.write(xml if xml.endswith("\n") else xml + "\n")
    except Exception as error:
        if resources.read_apk_entry_or_none(apk_path, "AndroidManifest.xml") is not None:
            result["failed"].append(("AndroidManifest.xml", str(error)))
    table = resources.load(apk_path)
    if table is not None:
        with open(os.path.join(out_dir, "resources.txt"), "w", encoding="utf-8", errors="replace", newline="\n") as fp:
            for number, kind, name in table.entries():
                fp.write(resources.describe(table, number, kind, name) + "\n")


# -- search -------------------------------------------------------------------


def _grep_worker(apk_path, entry, prefix, share, shares, pattern, flags, context, names=None):
    matcher = re.compile(pattern, flags)
    found, failed = [], []
    for _dex_name, name, source, error in _sources(
        apk_path, entry, prefix, share, shares, names
    ):
        if source is None:
            failed.append((name, error))
            continue
        if not matcher.search(source):
            continue
        lines = source.split("\n")
        hits = [number for number, line in enumerate(lines) if matcher.search(line)]
        shown = set()
        for number in hits:
            shown.update(range(max(0, number - context), min(len(lines), number + context + 1)))
        found.append((name, [(number + 1, lines[number], number in hits) for number in sorted(shown)]))
    return found, failed


def _dex_has_prefix(apk_path, entry, prefix):
    import mmap
    from droidasc.asc_client.apk.dex_reader import list_dex_classes

    with open(apk_path, "rb") as fp:
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            data = _inflate_dex(mm, entry)
            for _dname, dbuf in iter_logical_dex_buffers(entry[0], data):
                if is_dex(dbuf) and any(True for _ in list_dex_classes(dbuf, prefix=prefix)):
                    return True
        finally:
            mm.close()
    return False


def grep(
    apk_path, pattern, regex=False, ignore_case=False, prefix=None, threads=8, context=0,
    names=None, limit=None,
):
    """
    Yield (class, [(line number, text, is a match)]) for the classes whose
    decompiled source has pattern, as the workers finish; then
    (None, failures).
    """
    import sys
    from concurrent.futures import as_completed

    if not regex:
        pattern = re.escape(pattern)
    flags = re.IGNORECASE if ignore_case else 0
    re.compile(pattern, flags)  # say so now if it is not a pattern
    dex, shares, _ = _tasks(apk_path, threads)
    if prefix and names is None and len(dex) > 1:
        dex = [entry for entry in dex if _dex_has_prefix(apk_path, entry, prefix)]
        if dex:
            shares = max(1, min(threads, 16) // max(1, min(len(dex), threads)))
    if dex and threads > 1:
        try:
            import gc
            from droidasc.asc_client import siblings

            siblings.of_apk(apk_path).prewarm()
            siblings._OF_APK.clear()
            gc.collect()
        except Exception:
            pass
    failures = []
    yielded = 0
    sys.stdout.flush()
    sys.stderr.flush()
    pool = _pool(threads)
    try:
        futures = [
            pool.submit(
                _grep_worker, apk_path, entry, prefix, share, shares, pattern, flags,
                context, names,
            )
            for entry in dex
            for share in range(shares)
        ]
        stop_early = False
        for future in as_completed(futures):
            found, failed = future.result()
            failures.extend(failed)
            for item in sorted(found):
                yield item
                yielded += 1
                if limit is not None and yielded >= limit:
                    stop_early = True
                    break
            if stop_early:
                for pending in futures:
                    pending.cancel()
                break
    finally:
        pool.shutdown(wait=not (limit is not None and yielded >= (limit or 0)), cancel_futures=True)
    yield None, failures
