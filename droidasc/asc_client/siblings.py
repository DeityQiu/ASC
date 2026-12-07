"""
The other DEX files of an app.

A class is decompiled out of the DEX file it is in, and most of what is
asked while that is done is asked of that file. One thing is not in it:
an enum's constant with a body (`RED { ... }`) is a class of its own, and
with the classes of an app shared out over several DEX files the enum is
often in one and that class in another. The enum is not written without
it: it does not say what the constant is made with.

The same goes for any member class: `Outer$Inner` is written inside
`Outer`, wherever the two are, and what refers to it calls it
`Outer.Inner` whether or not `Outer` is in the DEX it is in itself.

A Siblings is given a way to read every DEX of the app and reads each
once, for the classes flagged as enums and what they extend, and for
its outermost packages (what a field is written as depends on them, and
must not depend on the DEX the class reading it is in). The buffer of a
file is read again when a class of it is wanted, and the last ones are
kept.
"""

import bisect
import hashlib
import os
import pickle
import struct
import tempfile
import zlib

from droidasc.asc_client.apk.dex_reader import (
    class_table,
    enum_classes,
    inner_class_info,
    list_dex_classes,
    package_roots,
)

ENUM = "Ljava/lang/Enum;"
SIBLINGS_CACHE_VERSION = 1
_IN_WORKER = False
_U16_FROM = struct.Struct("<H").unpack_from
_U32_FROM = struct.Struct("<I").unpack_from


def fingerprint(dex_buf):
    """What tells one DEX from another: its length and SHA-1 signature."""
    return len(dex_buf), bytes(memoryview(dex_buf)[12:32])


def _siblings_cache_path(cache_digest: str) -> str:
    return os.path.join(tempfile.gettempdir(), "asc-siblings-%s.pkl" % cache_digest)


def _peek_entry_head(mm, entry) -> bytes:
    """Decompress at most the first 112 bytes of a DEX entry (~5 us)."""
    from droidasc.asc_client.apk.loader import _LH_SIG, _WHOLE_FILE

    _name, uncomp_size, comp_size, lh_off, comp_method = entry
    if lh_off == _WHOLE_FILE:
        return bytes(memoryview(mm)[: min(112, len(mm))])
    if lh_off < 0 or lh_off + 30 > len(mm) or mm[lh_off : lh_off + 4] != _LH_SIG:
        return b""
    name_len = _U16_FROM(mm, lh_off + 26)[0]
    extra_len = _U16_FROM(mm, lh_off + 28)[0]
    data_off = lh_off + 30 + name_len + extra_len
    if data_off >= len(mm):
        return b""
    if comp_method == 8:
        end = min(len(mm), data_off + min(comp_size, 1024))
        return zlib.decompressobj(-15).decompress(memoryview(mm)[data_off:end], 112)
    size = comp_size if comp_method == 0 else (uncomp_size or comp_size)
    return bytes(memoryview(mm)[data_off : min(len(mm), data_off + min(size, 112))])


def _peek_apk_fingerprint(apk_path: str, mm, entries: list):
    """Return ``(cache_digest, exact_marks_or_None)`` from 112-byte DEX headers without full inflation."""
    parts = []
    exact_marks = []
    all_exact = True
    for entry in entries:
        head = _peek_entry_head(mm, entry)
        if len(head) >= 0x40 and head[:4] == b"dex\n":
            file_sz, hdr_sz = _U32_FROM(head, 32)[0], _U32_FROM(head, 36)[0]
            sha1 = bytes(head[12:32])
            parts.append((entry[0], entry[1], entry[2], file_sz, sha1))
            uncomp = entry[1] or entry[2]
            if hdr_sz == 0x70 and (not uncomp or file_sz == uncomp):
                exact_marks.append(repr((file_sz, sha1)))
            else:
                all_exact = False
        else:
            all_exact = False
            parts.append((entry[0], entry[1], entry[2], entry[3], entry[4]))
    if not all_exact:
        try:
            st = os.stat(apk_path)
            parts.append((st.st_size, st.st_mtime_ns))
        except OSError:
            pass
    digest = hashlib.sha1(
        repr((SIBLINGS_CACHE_VERSION, parts)).encode("utf-8")
    ).hexdigest()[:20]
    return digest, (exact_marks if all_exact and exact_marks else None)


def _extract_buffer_bundle(buf: bytes, need_hierarchy_and_wanted: bool, need_throws: bool):
    """Extract all cross-DEX tables from one logical DEX buffer in a single pass."""
    mark = fingerprint(buf)
    enums_d = enum_classes(buf)
    pkgs, clss = package_roots(buf)
    enc, ch, nn, ex = inner_class_info(buf)
    dex_names = list(list_dex_classes(buf))
    if need_hierarchy_and_wanted:
        ct_classes, ct_others = class_table(buf, {})
        from droidasc.asc_client import asc_handler
        from droidasc.asc_client.constructions import Constructions

        asc_handler._lazy_import()
        dex_obj = asc_handler._DEX.parse(memoryview(buf), "dex")
        con = Constructions(dex_obj, asc_handler._FindRefManager(dex_obj))
        sup_map = con.superclasses()
        abroad_list = list(con.wanted_abroad())
    else:
        ct_classes, ct_others, sup_map, abroad_list = {}, set(), {}, []
    if need_throws:
        from droidasc.asc_client import throws

        th_scan = throws.scan(buf)
    else:
        th_scan = None
    return (
        mark,
        enums_d,
        pkgs,
        clss,
        enc,
        ch,
        nn,
        ex,
        dex_names,
        ct_classes,
        ct_others,
        sup_map,
        abroad_list,
        th_scan,
    )


def _scan_apk_dex_worker(args):
    """Top-level worker for multi-process cold APK DEX scanning (one inflate per DEX entry)."""
    global _IN_WORKER
    _IN_WORKER = True
    apk_path, index, entry, need_hw, need_throws = args
    from droidasc.asc_client.apk.loader import _inflate_dex
    from droidasc.asc_client.apk.worker import _get_worker_apk_mm
    from droidasc.asc_client.dex_container import iter_logical_dex_buffers

    items = []
    try:
        mm = _get_worker_apk_mm(apk_path)
        data = _inflate_dex(mm, entry)
        for _, buffer in iter_logical_dex_buffers(entry[0], data):
            buf = buffer if isinstance(buffer, bytes) else bytes(buffer)
            try:
                items.append(_extract_buffer_bundle(buf, need_hw, need_throws))
            except Exception:
                continue
    except Exception:
        pass
    return index, items


class Siblings:
    def __init__(self, loaders, kept : int = 4, _apk_info=None):
        """loaders: for each DEX entry of the app a function without
        arguments giving its DEX buffers (one, or those of a container)."""
        self.loaders = list(loaders)
        self.kept = kept
        self._apk_info = _apk_info  # (apk_path, entries, cache_digest, exact_marks_or_None)
        self._cache_checked = False
        self._tables = None
        self._mark_set = None
        self._roots = set(), set()
        self._wanted = None
        self._thrown = None
        self._classes = None
        self._where = {}
        self._outlines = {}
        self._parsed = {}  # where a DEX is -> it parsed, the last used
        self._places = {}  # a member class, or a class with members -> where it is
        self._members = []  # the classes with `$` in their name, sorted
        self._inner = None  # (enclosing, children, non_nested, excluded_pairs)
        self._buffers = {}  # index of a loader -> its buffers, the last used

    def _try_load_disk_cache(self) -> bool:
        if self._cache_checked or self._apk_info is None:
            return self._tables is not None
        self._cache_checked = True
        cache_digest = self._apk_info[2]
        if not cache_digest:
            return False
        path = _siblings_cache_path(cache_digest)
        try:
            with open(path, "rb") as fp:
                state = pickle.load(fp)
            (
                self._tables,
                roots0,
                roots1,
                self._places,
                self._members,
                self._inner,
                self._classes,
                self._where,
                self._wanted,
            ) = state
            self._roots = (set(roots0), set(roots1))
            self._mark_set = frozenset(mark for _, mark, _ in self._tables)
            return True
        except Exception:
            return False

    def _save_disk_cache(self):
        if self._apk_info is None or not self._apk_info[2]:
            return
        if self._tables is None or self._classes is None or self._wanted is None:
            return
        path = _siblings_cache_path(self._apk_info[2])
        tmp_path = "%s.%d" % (path, os.getpid())
        try:
            state = (
                self._tables,
                self._roots[0],
                self._roots[1],
                self._places,
                self._members,
                self._inner,
                self._classes,
                self._where,
                self._wanted,
            )
            with open(tmp_path, "wb") as fp:
                pickle.dump(state, fp, protocol=pickle.HIGHEST_PROTOCOL)
            os.replace(tmp_path, path)
        except OSError:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def _merge_bundles(self, indexed_bundles, include_hw: bool, include_throws: bool):
        tables = []
        every = {}
        enclosing, children, seen_ch, non_nested, excluded = {}, {}, {}, set(), set()
        roots0, roots1 = set(), set()
        h_every, h_named, h_where = {}, set(), {}
        c_above, c_asked = {}, []
        th_scans = []

        for index, items in indexed_bundles:
            for (
                mark,
                enums_d,
                pkgs,
                clss,
                enc,
                ch,
                nn,
                ex,
                dex_names,
                ct_classes,
                ct_others,
                sup_map,
                abroad_list,
                th_scan,
            ) in items:
                place = (index, mark)
                tables.append((index, mark, enums_d))
                roots0.update(pkgs)
                roots1.update(clss)
                for k, v in enc.items():
                    enclosing.setdefault(k, v)
                for k, vals in ch.items():
                    lst = children.get(k)
                    if lst is None:
                        lst = children[k] = []
                        seen_set = seen_ch[k] = set()
                    else:
                        seen_set = seen_ch[k]
                    for item in vals:
                        if item not in seen_set:
                            seen_set.add(item)
                            lst.append(item)
                non_nested.update(nn)
                excluded.update(ex)
                for name in dex_names:
                    every.setdefault(name, place)
                if include_hw:
                    for name, found in ct_classes.items():
                        if name not in h_every:
                            h_every[name] = found
                            h_where[name] = place
                    h_named |= ct_others
                    for name, superclass in sup_map.items():
                        c_above.setdefault(name, superclass)
                    c_asked.extend(abroad_list)
                if include_throws and th_scan is not None:
                    th_scans.append(th_scan)

        places, members = {}, []
        for name, place in every.items():
            if name in enclosing:
                places[name] = place
                outer = enclosing[name][0]
                if outer in every:
                    places[outer] = every[outer]
            start = max(1, name.rfind('/') + 1)
            cut = name.find('$', start)
            if cut < 0:
                continue
            members.append(name)
            places[name] = place
            while cut > 0:
                outer = name[:cut] + ';'
                if outer in every:
                    places[outer] = every[outer]
                cut = name.find('$', cut + 1)
        members.sort()
        self._roots = (roots0, roots1)
        self._places, self._members = places, members
        self._inner = (enclosing, children, non_nested, excluded)
        self._tables = tables
        self._mark_set = frozenset(mark for _, mark, _ in tables)

        if len(tables) <= 1:
            self._where = {}
            self._classes = {}
            self._wanted = {}
        elif include_hw:
            kept, queue = {}, [name for name in h_named if name in h_every]
            while queue:
                name = queue.pop()
                if name in kept:
                    continue
                found = kept[name] = h_every[name]
                for above in (found[0],) + found[1]:
                    if above in h_every and above not in kept:
                        queue.append(above)
            self._where = {name: h_where[name] for name in kept}
            self._classes = kept

            wanted = {}
            for made, owner, constructor in c_asked:
                seen = 0
                while made is not None and made != owner and seen < 64:
                    if made in c_above:
                        wanted.setdefault(made, {}).setdefault(constructor, owner)
                    made = c_above.get(made)
                    seen += 1
            self._wanted = wanted

        if include_throws and th_scans:
            from droidasc.asc_client import throws

            marks = [repr(mark) for _, mark, _ in tables]
            self._thrown = throws.from_scans(th_scans, marks)

    def _compute_apk_unified(self, want_throws: bool = False):
        """Run unified single-inflation scan across APK DEX entries (parallel on multi-DEX)."""
        if self._try_load_disk_cache():
            if want_throws and self._thrown is None:
                self.thrown()
            return
        apk_path, entries, _digest, exact_marks = self._apk_info
        n_entries = len(entries)
        if n_entries <= 1:
            # Single-DEX entry: zero pool overhead.
            items = []
            for index in range(len(self.loaders)):
                bufs = self._load(index)
                need_hw = len(bufs) > 1
                for buffer in bufs:
                    try:
                        items.append(_extract_buffer_bundle(buffer, need_hw, False))
                    except Exception:
                        continue
                if items:
                    self._merge_bundles([(index, items)], need_hw, False)
                    items = []
            if self._tables is None:
                self._merge_bundles([], False, False)
            if want_throws:
                self.thrown()
            return

        from droidasc.asc_client import throws

        cached_thrown = throws.load_cached(exact_marks) if exact_marks else None
        if cached_thrown is not None:
            self._thrown = cached_thrown
        scan_throws = want_throws and (cached_thrown is None)

        tasks = sorted(
            (
                (apk_path, idx, entry, True, scan_throws)
                for idx, entry in enumerate(entries)
            ),
            key=lambda t: -(t[2][1] or t[2][2] or 0),
        )
        workers = min(4 if (scan_throws and n_entries >= 8) else 8, n_entries)
        results = None
        if not _IN_WORKER and n_entries >= 2:
            try:
                from concurrent.futures import ProcessPoolExecutor
                from droidasc.asc_client.apk import worker as _worker

                with ProcessPoolExecutor(
                    max_workers=workers,
                    mp_context=_worker._process_pool_context(),
                ) as pool:
                    results = list(pool.map(_scan_apk_dex_worker, tasks))
            except Exception:
                results = None
        if results is None:
            from concurrent.futures import ThreadPoolExecutor

            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_scan_apk_dex_worker, tasks))

        results.sort(key=lambda pair: pair[0])
        self._merge_bundles(results, True, scan_throws)
        self._save_disk_cache()
        if want_throws and self._thrown is None:
            self.thrown()

    def prewarm(self):
        """Compute and atomically persist both `asc-siblings` and `asc-throws` caches."""
        if self._apk_info is not None:
            self._compute_apk_unified(want_throws=True)
            if self._classes is None:
                self.cls("")
            if self._wanted is None:
                self.wanted("")
            self._save_disk_cache()
            self.thrown()
        else:
            self.tables()
            self.cls("")
            self.wanted("")
            self.thrown()

    def has_dex(self, dex_buf) -> bool:
        self.tables()
        if self._mark_set is None:
            self._mark_set = frozenset(mark for _, mark, _ in self._tables)
        return fingerprint(dex_buf) in self._mark_set

    def _load(self, index):
        found = self._buffers.pop(index, None)
        if found is None:
            try:
                found = [
                    buffer if isinstance(buffer, bytes) else bytes(buffer)
                    for buffer in self.loaders[index]()
                ]
            except Exception:
                found = []
            while len(self._buffers) >= self.kept:
                del self._buffers[next(iter(self._buffers))]
        self._buffers[index] = found
        return found

    def tables(self):
        """[(index of the loader, fingerprint, {enum class: what it
        extends})] for every DEX of the app."""
        if self._tables is None:
            if self._try_load_disk_cache():
                return self._tables
            if self._apk_info is not None and len(self._apk_info[1]) >= 2:
                # Auto-include throws on cold multi-DEX APK scans so all 4 cross-DEX
                # passes share one parallel inflation pass.
                self._compute_apk_unified(want_throws=True)
                return self._tables
            indexed = []
            for index in range(len(self.loaders)):
                items = []
                for buffer in self._load(index):
                    try:
                        items.append(_extract_buffer_bundle(buffer, False, False))
                    except Exception:
                        continue
                indexed.append((index, items))
            self._merge_bundles(indexed, False, False)
        return self._tables

    def place(self, descriptor):
        """Where a class of the app is, None if it has none of that
        name. Asked for a member class and for what may be the outer
        class of one (`buffer` takes what this gives)."""
        self.tables()
        return self._places.get(descriptor)

    def inner_info(self):
        """Merged (enclosing, children, non_nested, excluded_pairs) over all DEXes."""
        self.tables()
        return self._inner

    def members(self, prefix):
        """The classes of the app whose descriptor starts with prefix
        (`Lcom/example/Outer$`)."""
        self.tables()
        names = self._members
        start = end = bisect.bisect_left(names, prefix)
        while end < len(names) and names[end].startswith(prefix):
            end += 1
        return names[start:end]

    def cls(self, descriptor):
        """
        (superclass or None, interfaces, access flags) of a class of the
        app, None if it is not known. Known are the classes a DEX names
        that another one has, and what they extend and implement: what a
        DEX has itself it knows, and of the rest nothing is asked.
        """
        if self._classes is None:
            if not self._try_load_disk_cache() or self._classes is None:
                if self._apk_info is not None and len(self._apk_info[1]) >= 2:
                    self._compute_apk_unified(want_throws=True)
                elif len(self.tables()) <= 1:
                    self._where = {}
                    self._classes = {}
                else:
                    self._classes = self._hierarchy()
                    self._save_disk_cache()
        return self._classes.get(descriptor)

    def outline(self, descriptor):
        """
        (superclass, interfaces, ((method name, descriptor, access
        flags))) of a class `cls` knows, as Constructions.outline has it
        for a class of its DEX; None for any other. The DEX the class is
        in is read for it, and the answer kept.
        """
        known = self.cls(descriptor)
        if known is None:
            return None
        if descriptor not in self._outlines:
            found = None
            try:
                from droidasc.asc_client import asc_handler
                from droidasc.asc_client.constructions import methods_of

                asc_handler._lazy_import()
                place = self._where[descriptor]
                dex = self._parsed.get(place)
                if dex is None:
                    buffer = self.buffer(place)
                    dex = asc_handler._DEX.parse(memoryview(buffer), "dex")
                    while len(self._parsed) >= self.kept:
                        del self._parsed[next(iter(self._parsed))]
                    self._parsed[place] = dex
                found = (known[0], tuple(known[1]), methods_of(dex, descriptor))
            except Exception:
                found = None
            self._outlines[descriptor] = found
        return self._outlines[descriptor]

    def signatures(self, descriptor):
        """Return ``(class_sig_or_None, {(m_name, param_tuple, ret_desc): method_sig})``
        for a known sibling-DEX class ``descriptor``."""
        if self.cls(descriptor) is None:
            return None, {}
        cache = self.__dict__.setdefault('_dex_sigs', {})
        if descriptor not in cache:
            found = (None, {})
            try:
                from droidasc.asc_client import asc_handler
                from droidasc.asc_client.constructions import dex_signatures

                asc_handler._lazy_import()
                place = self._where[descriptor]
                dex = self._parsed.get(place)
                if dex is None:
                    buffer = self.buffer(place)
                    dex = asc_handler._DEX.parse(memoryview(buffer), "dex")
                    while len(self._parsed) >= self.kept:
                        del self._parsed[next(iter(self._parsed))]
                    self._parsed[place] = dex
                found = dex_signatures(dex, descriptor)
            except Exception:
                found = (None, {})
            cache[descriptor] = found
        return cache[descriptor]

    def poly_methods(self, descriptor):
        """frozenset of `(name, param_tuple, ret_desc)` unconstrained `<T> T`
        polymorphic-return methods declared on a known sibling-DEX class."""
        cache = self.__dict__.setdefault('_poly_methods', {})
        if descriptor not in cache:
            from dadguard.decompiler import signature as sig_mod

            _, m_sigs = self.signatures(descriptor)
            cache[descriptor] = frozenset(
                key for key, msig in m_sigs.items() if sig_mod.returns_unconstrained_type_variable(msig)
            )
        return cache[descriptor]

    def field_names(self, descriptor):
        """Tuple of field names declared by a class `cls` knows, or `()`."""
        if self.cls(descriptor) is None:
            return ()
        cache = self.__dict__.setdefault('_fields', {})
        if descriptor not in cache:
            found = ()
            try:
                from droidasc.asc_client import asc_handler

                asc_handler._lazy_import()
                place = self._where[descriptor]
                dex = self._parsed.get(place)
                if dex is None:
                    buffer = self.buffer(place)
                    dex = asc_handler._DEX.parse(memoryview(buffer), "dex")
                    while len(self._parsed) >= self.kept:
                        del self._parsed[next(iter(self._parsed))]
                    self._parsed[place] = dex
                cls_obj = dex.get_class(descriptor)
                if cls_obj is not None:
                    found = tuple(f.name for f in cls_obj.fields)
            except Exception:
                found = ()
            cache[descriptor] = found
        return cache[descriptor]

    def _hierarchy(self):
        every, named, shared, where = {}, set(), {}, {}
        for index in range(len(self.loaders)):
            for buffer in self._load(index):
                try:
                    classes, others = class_table(buffer, shared)
                    place = (index, fingerprint(buffer))
                except Exception:
                    continue
                for name, found in classes.items():
                    if name not in every:
                        every[name] = found
                        where[name] = place
                named |= others
        kept, queue = {}, [name for name in named if name in every]
        while queue:
            name = queue.pop()
            if name in kept:
                continue
            found = kept[name] = every[name]
            for above in (found[0],) + found[1]:
                if above in every and above not in kept:
                    queue.append(above)
        self._where = {name: where[name] for name in kept}
        return kept

    def thrown(self):
        """What the methods of the app are to declare they throw
        (throws.py): its `of(class, name, descriptor)`. Worked out over
        all the DEX files when first asked, or read from where another
        process left it."""
        if self._thrown is None:
            from droidasc.asc_client import throws

            marks = [repr(mark) for _, mark, _ in self.tables()]
            if self._thrown is not None:
                return self._thrown
            cached = throws.load_cached(marks)
            if cached is not None:
                self._thrown = cached
                return self._thrown

            def buffers():
                for index in range(len(self.loaders)):
                    yield from self._load(index)

            self._thrown = throws.for_buffers(buffers, marks)
        return self._thrown

    def wanted(self, descriptor):
        """
        {constructor descriptor: class whose constructor it is} for the
        constructors of classes further up that are run on objects of a
        class somewhere in the app, in another DEX than the class is in
        (constructions.py has what this is about, and the same for one
        DEX). Every DEX is searched for it, once, when first asked.
        """
        if self._wanted is None:
            if not self._try_load_disk_cache() or self._wanted is None:
                if self._apk_info is not None and len(self._apk_info[1]) >= 2:
                    self._compute_apk_unified(want_throws=True)
                elif len(self.tables()) <= 1:
                    self._wanted = {}
                else:
                    self._wanted = self._constructions()
                    self._save_disk_cache()
        return self._wanted.get(descriptor, {})

    def _constructions(self):
        from droidasc.asc_client import asc_handler
        from droidasc.asc_client.constructions import Constructions

        asc_handler._lazy_import()
        above, asked = {}, []
        for index in range(len(self.loaders)):
            for buffer in self._load(index):
                try:
                    dex = asc_handler._DEX.parse(memoryview(buffer), "dex")
                    found = Constructions(dex, asc_handler._FindRefManager(dex))
                except Exception:
                    continue
                for name, superclass in found.superclasses().items():
                    above.setdefault(name, superclass)
                asked.extend(found.wanted_abroad())
        # an object of `made` is constructed by `owner`'s constructor:
        # `made` and every class between the two needs one like it
        wanted = {}
        for made, owner, constructor in asked:
            seen = 0
            while made is not None and made != owner and seen < 64:
                if made in above:
                    wanted.setdefault(made, {}).setdefault(constructor, owner)
                made = above.get(made)
                seen += 1
        return wanted

    def roots(self, names=None):
        """
        (the outermost packages of the app, its classes without a
        package): dex_reader.package_roots. A field of any of its classes
        may be in the way of either.
        names: what says how the classes are called where that is not
        what the DEX calls them (its `cls(descriptor)`); the files are
        read again for it, once.
        """
        if names is None:
            self.tables()
            return self._roots
        held = getattr(self, '_named_roots', None)
        if held is None or held[0] is not names:
            found = set(), set()
            for index in range(len(self.loaders)):
                for buffer in self._load(index):
                    try:
                        packages, classes = package_roots(buffer, names.cls)
                    except Exception:
                        continue
                    found[0].update(packages)
                    found[1].update(classes)
            held = self._named_roots = (names, found)
        return held[1]

    def enums(self, dex_buf):
        """
        ({class flagged as an enum: what it extends} over the app, the
        DEX given first; {such a class of another DEX: where it is}).
        """
        own = fingerprint(dex_buf)
        try:
            above = dict(enum_classes(dex_buf))
        except Exception:
            above = {}
        elsewhere = {}
        for index, mark, table in self.tables():
            if mark == own:
                continue
            for descriptor, superclass in table.items():
                if descriptor not in above:
                    above[descriptor] = superclass
                    elsewhere[descriptor] = (index, mark)
        return above, elsewhere

    def buffer(self, place):
        """The DEX at a place `enums` gave, or None."""
        index, mark = place
        for buffer in self._load(index):
            if fingerprint(buffer) == mark:
                return buffer
        return None


def bodies(above):
    """{class: the enum it is a constant's body of} out of {enum class:
    what it extends}: what extends a class that extends Enum."""
    return {
        descriptor: superclass
        for descriptor, superclass in above.items()
        if above.get(superclass) == ENUM
    }


_OF_APK = {}


def of_apk(apk_path : str):
    """The Siblings of the DEX files of an APK (those at its top), read
    through a mapping of the file. One for a path in a process."""
    found = _OF_APK.get(apk_path)
    if found is None:
        from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries
        from droidasc.asc_client.apk.worker import _get_worker_apk_mm
        from droidasc.asc_client.dex_container import iter_logical_dex_buffers

        def loader(entry):
            def load():
                # (the mapping of this process, opened again if another
                # file was read in between)
                mm = _get_worker_apk_mm(apk_path)
                data = _inflate_dex(mm, entry)
                return [buffer for _, buffer in iter_logical_dex_buffers(entry[0], data)]

            return load

        apk_info = None
        try:
            mm = _get_worker_apk_mm(apk_path)
            entries = _parse_cd_dex_entries(mm)
            digest, exact_marks = _peek_apk_fingerprint(apk_path, mm, entries)
            apk_info = (apk_path, entries, digest, exact_marks)
        except Exception:
            entries = []
        _OF_APK.clear()
        found = _OF_APK[apk_path] = Siblings(
            [loader(entry) for entry in entries], _apk_info=apk_info
        )
    return found
