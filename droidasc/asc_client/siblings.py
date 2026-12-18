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
import struct
import zlib

from droidasc.asc_client import disk_cache
from droidasc.asc_client.apk.dex_reader import (
    class_table,
    enum_classes,
    inner_class_info,
    list_dex_classes,
    package_roots,
)

ENUM = "Ljava/lang/Enum;"
_IN_WORKER = False
_U16_FROM = struct.Struct("<H").unpack_from
_U32_FROM = struct.Struct("<I").unpack_from
_FINGERPRINT_MEMO = {}


def fingerprint(dex_buf):
    """What tells one DEX from another: its length and cryptographic SHA-256 digest."""
    if isinstance(dex_buf, bytes):
        hit = _FINGERPRINT_MEMO.get(id(dex_buf))
        if hit is not None and hit[0] is dex_buf:
            return hit[1]
        mark = (len(dex_buf), hashlib.sha256(dex_buf).digest()[:20])
        if len(_FINGERPRINT_MEMO) >= 8:
            _FINGERPRINT_MEMO.clear()
        _FINGERPRINT_MEMO[id(dex_buf)] = (dex_buf, mark)
        return mark
    mv = memoryview(dex_buf)
    return len(mv), hashlib.sha256(mv).digest()[:20]


def _entry_data_slice(mm, entry):
    """Return ``(data_off, data_len, lh_meta)`` for a ZIP entry, or ``(0, len(mm), None)`` for bare DEX."""
    from droidasc.asc_client.apk.loader import _LH_SIG, _WHOLE_FILE

    _name, uncomp_size, comp_size, lh_off, comp_method = entry
    if lh_off == _WHOLE_FILE:
        return 0, len(mm), None
    if lh_off < 0 or lh_off + 30 > len(mm) or mm[lh_off : lh_off + 4] != _LH_SIG:
        return -1, 0, None
    flags_lh = _U16_FROM(mm, lh_off + 6)[0]
    crc_lh = _U32_FROM(mm, lh_off + 14)[0]
    comp_lh = _U32_FROM(mm, lh_off + 18)[0]
    uncomp_lh = _U32_FROM(mm, lh_off + 22)[0]
    name_len = _U16_FROM(mm, lh_off + 26)[0]
    extra_len = _U16_FROM(mm, lh_off + 28)[0]
    data_off = lh_off + 30 + name_len + extra_len
    if data_off > len(mm):
        return -1, 0, None
    raw_len = comp_size if comp_method in (0, 8) else (uncomp_size or comp_size)
    data_len = max(0, min(len(mm) - data_off, raw_len))
    return data_off, data_len, [flags_lh, crc_lh, comp_lh, uncomp_lh]


def _peek_entry_head(mm, entry, data_off: int, data_len: int) -> bytes:
    """Decompress at most the first 112 bytes of a DEX entry (~5 us)."""
    from droidasc.asc_client.apk.loader import _WHOLE_FILE

    if entry[3] == _WHOLE_FILE:
        return bytes(memoryview(mm)[: min(112, len(mm))])
    if data_off < 0 or data_len <= 0:
        return b""
    if entry[4] == 8:
        end = data_off + min(data_len, 1024)
        try:
            return zlib.decompressobj(-15).decompress(memoryview(mm)[data_off:end], 112)
        except zlib.error:
            return b""
    return bytes(memoryview(mm)[data_off : data_off + min(data_len, 112)])


def _sample_sha256(mm, data_off: int, data_len: int) -> str:
    """Hash raw entry bytes (full SHA-256 if <= 32 KB, else 3 x 4 KB boundary/mid slices)."""
    if data_off < 0 or data_len <= 0:
        return ""
    mv = memoryview(mm)
    h = hashlib.sha256()
    if data_len <= 32768:
        h.update(mv[data_off : data_off + data_len])
    else:
        win = 4096
        mid = data_off + (data_len - win) // 2
        end = data_off + data_len - win
        h.update(mv[data_off : data_off + win])
        h.update(mv[mid : mid + win])
        h.update(mv[end : end + win])
    return h.hexdigest()[:32]


def _peek_apk_fingerprint(_apk_path: str, mm, entries: list):
    """Build collision-resistant cache keys from ZIP CRC-32, sizes, boundary SHA-256, and DEX headers."""
    from droidasc.asc_client import platform_api
    from droidasc.asc_client.apk.loader import _WHOLE_FILE, _parse_cd_dex_crcs

    cd_crcs = _parse_cd_dex_crcs(mm)
    entry_parts = []
    for entry in entries:
        name, uncomp_size, comp_size, lh_off, comp_method = entry
        if lh_off == _WHOLE_FILE:
            full_sha = hashlib.sha256(memoryview(mm)).hexdigest()
            entry_parts.append(["raw_dex", name, len(mm), full_sha])
            continue
        data_off, data_len, lh_meta = _entry_data_slice(mm, entry)
        head = _peek_entry_head(mm, entry, data_off, data_len)
        sample_hash = _sample_sha256(mm, data_off, data_len)
        crc_cd = cd_crcs.get(lh_off, -1)
        entry_parts.append([
            "zip_dex",
            name,
            int(crc_cd),
            int(uncomp_size),
            int(comp_size),
            int(comp_method),
            int(lh_off),
            lh_meta,
            head.hex(),
            sample_hash,
        ])
    apk_payload = [len(mm), str(platform_api.get().source), entry_parts]
    digest = disk_cache.make_key("siblings", apk_payload)
    entry_fps = [repr(part) for part in entry_parts]
    return digest, (entry_fps if entry_fps else None)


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
        raw = disk_cache.read_json("siblings", cache_digest)
        if not isinstance(raw, dict):
            return False
        try:
            raw_tables = raw["tables"]
            if not isinstance(raw_tables, list):
                return False
            tables = []
            places_list = []
            for item in raw_tables:
                if not isinstance(item, list) or len(item) != 3:
                    return False
                idx, raw_mark, enums_d = item
                if (
                    not isinstance(idx, int)
                    or not isinstance(raw_mark, list)
                    or len(raw_mark) != 2
                    or not isinstance(raw_mark[0], int)
                    or not isinstance(raw_mark[1], str)
                    or not isinstance(enums_d, dict)
                ):
                    return False
                if not all(isinstance(k, str) and isinstance(v, str) for k, v in enums_d.items()):
                    return False
                mark = (raw_mark[0], bytes.fromhex(raw_mark[1]))
                tables.append((idx, mark, enums_d))
                places_list.append((idx, mark))

            roots = raw["roots"]
            if (
                not isinstance(roots, list)
                or len(roots) != 2
                or not all(isinstance(r, list) and all(isinstance(s, str) for s in r) for r in roots)
            ):
                return False

            n_places = len(places_list)
            raw_places = raw["places"]
            if not isinstance(raw_places, dict):
                return False
            places = {}
            for k, pid in raw_places.items():
                if not isinstance(k, str) or not isinstance(pid, int) or pid < 0 or pid >= n_places:
                    return False
                places[k] = places_list[pid]

            members = raw["members"]
            if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
                return False

            raw_inner = raw["inner"]
            if not isinstance(raw_inner, list) or len(raw_inner) != 4:
                return False
            raw_enc, raw_ch, raw_nn, raw_ex = raw_inner
            if (
                not isinstance(raw_enc, dict)
                or not isinstance(raw_ch, dict)
                or not isinstance(raw_nn, list)
                or not isinstance(raw_ex, list)
            ):
                return False
            enclosing = {}
            for k, v in raw_enc.items():
                if (
                    not isinstance(k, str)
                    or not isinstance(v, list)
                    or len(v) != 2
                    or not isinstance(v[0], str)
                    or not (v[1] is None or isinstance(v[1], str))
                ):
                    return False
                enclosing[k] = (v[0], v[1])
            children = {}
            for k, vals in raw_ch.items():
                if not isinstance(k, str) or not isinstance(vals, list) or not all(isinstance(x, str) for x in vals):
                    return False
                children[k] = list(vals)
            if not all(isinstance(x, str) for x in raw_nn):
                return False
            non_nested = set(raw_nn)
            excluded = set()
            for pair in raw_ex:
                if not isinstance(pair, list) or len(pair) != 2 or not all(isinstance(x, str) for x in pair):
                    return False
                excluded.add((pair[0], pair[1]))

            raw_classes = raw["classes"]
            if not isinstance(raw_classes, dict):
                return False
            classes = {}
            for k, v in raw_classes.items():
                if (
                    not isinstance(k, str)
                    or not isinstance(v, list)
                    or len(v) != 3
                    or not (v[0] is None or isinstance(v[0], str))
                    or not isinstance(v[1], list)
                    or not all(isinstance(x, str) for x in v[1])
                    or not isinstance(v[2], int)
                ):
                    return False
                classes[k] = (v[0], tuple(v[1]), v[2])

            raw_where = raw["where"]
            if not isinstance(raw_where, dict):
                return False
            where = {}
            for k, pid in raw_where.items():
                if not isinstance(k, str) or not isinstance(pid, int) or pid < 0 or pid >= n_places:
                    return False
                where[k] = places_list[pid]

            raw_wanted = raw["wanted"]
            if not isinstance(raw_wanted, dict):
                return False
            wanted = {}
            for k, cmap in raw_wanted.items():
                if not isinstance(k, str) or not isinstance(cmap, dict):
                    return False
                if not all(isinstance(ck, str) and isinstance(cv, str) for ck, cv in cmap.items()):
                    return False
                wanted[k] = dict(cmap)

            thrown_obj = None
            raw_thrown = raw.get("thrown")
            if raw_thrown is not None:
                if not isinstance(raw_thrown, dict):
                    return False
                from droidasc.asc_client import throws

                th_table = {}
                for cls, mmap in raw_thrown.items():
                    if not isinstance(cls, str) or not isinstance(mmap, dict):
                        return False
                    clean_m = {}
                    for sig, excs in mmap.items():
                        if not isinstance(sig, str) or not isinstance(excs, list) or not all(isinstance(e, str) for e in excs):
                            return False
                        clean_m[sig] = excs
                    th_table[cls] = clean_m
                thrown_obj = throws.Thrown(th_table)

            self._tables = tables
            self._roots = (set(roots[0]), set(roots[1]))
            self._places = places
            self._members = members
            self._inner = (enclosing, children, non_nested, excluded)
            self._classes = classes
            self._where = where
            self._wanted = wanted
            if thrown_obj is not None:
                self._thrown = thrown_obj
            self._mark_set = frozenset(mark for _, mark, _ in tables)
            return True
        except (KeyError, ValueError, TypeError):
            return False

    def _save_disk_cache(self):
        if self._apk_info is None or not self._apk_info[2]:
            return
        if self._tables is None or self._classes is None or self._wanted is None:
            return
        place_to_id = {
            (idx, mark): pid for pid, (idx, mark, _) in enumerate(self._tables)
        }
        try:
            enc, ch, nn, ex = self._inner
            payload = {
                "tables": [
                    [idx, [mark[0], mark[1].hex()], enums_d]
                    for idx, mark, enums_d in self._tables
                ],
                "roots": [sorted(self._roots[0]), sorted(self._roots[1])],
                "places": {
                    k: place_to_id[pl]
                    for k, pl in self._places.items()
                    if pl in place_to_id
                },
                "members": self._members,
                "inner": [
                    {k: [v[0], v[1]] for k, v in enc.items()},
                    ch,
                    sorted(nn),
                    sorted([a, b] for a, b in ex),
                ],
                "classes": {
                    k: [v[0], list(v[1]), int(v[2])]
                    for k, v in self._classes.items()
                },
                "where": {
                    k: place_to_id[pl]
                    for k, pl in self._where.items()
                    if pl in place_to_id
                },
                "wanted": self._wanted,
                "thrown": self._thrown.table if self._thrown is not None else None,
            }
            disk_cache.write_json("siblings", self._apk_info[2], payload)
        except Exception:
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
                enc_info = enclosing.get(name)
                if enc_info is not None:
                    outer = enc_info[0]
                    if outer in h_every and outer not in kept:
                        queue.append(outer)
                start = max(1, name.rfind('/') + 1)
                cut = name.find('$', start)
                while cut > 0:
                    outer = name[:cut] + ';'
                    if outer in h_every and outer not in kept:
                        queue.append(outer)
                    cut = name.find('$', cut + 1)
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

            marks = (
                self._apk_info[3]
                if (self._apk_info is not None and self._apk_info[3])
                else [repr(mark) for _, mark, _ in tables]
            )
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

    def defining_dex(self, descriptor):
        """Read the same sibling definition used for the class outline."""
        from droidasc.asc_client import asc_handler

        if self.cls(descriptor) is None:
            return None
        asc_handler._lazy_import()
        place = self._where[descriptor]
        dex = self._parsed.pop(place, None)
        if dex is None:
            buffer = self.buffer(place)
            dex = asc_handler._DEX.parse(memoryview(buffer), "dex")
            while len(self._parsed) >= self.kept:
                old_key = next(iter(self._parsed))
                old_dex = self._parsed.pop(old_key)
                if hasattr(old_dex, "close"):
                    old_dex.close()
        self._parsed[place] = dex
        return dex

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
                from droidasc.asc_client.constructions import methods_of

                dex = self.defining_dex(descriptor)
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
                from droidasc.asc_client.constructions import dex_signatures

                dex = self.defining_dex(descriptor)
                found = dex_signatures(dex, descriptor)
            except Exception:
                found = (None, {})
            cache[descriptor] = found
        return cache[descriptor]

    def field_signatures(self, descriptor):
        """Return ``{(f_name, f_desc): field_sig}`` for a known sibling-DEX class ``descriptor``."""
        if self.cls(descriptor) is None:
            return {}
        cache = self.__dict__.setdefault('_dex_field_sigs', {})
        if descriptor not in cache:
            found = {}
            try:
                from droidasc.asc_client.constructions import dex_field_signatures

                dex = self.defining_dex(descriptor)
                found = dex_field_signatures(dex, descriptor)
            except Exception:
                found = {}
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
                dex = self.defining_dex(descriptor)
                cls_obj = dex.get_class(descriptor)
                if cls_obj is not None:
                    found = tuple(f.name for f in cls_obj.fields)
            except Exception:
                found = ()
            cache[descriptor] = found
        return cache[descriptor]

    def declared_fields(self, descriptor):
        """Tuple of `(name, type_descriptor)` pairs declared by `descriptor`, or `()`."""
        if self.cls(descriptor) is None:
            return ()
        cache = self.__dict__.setdefault('_declared_fields', {})
        if descriptor not in cache:
            found = ()
            try:
                dex = self.defining_dex(descriptor)
                cls_obj = dex.get_class(descriptor)
                if cls_obj is not None:
                    found = tuple((f.name, f.type.descriptor) for f in cls_obj.fields)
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
        enc_map = self._inner[0] if self._inner is not None else {}
        while queue:
            name = queue.pop()
            if name in kept:
                continue
            found = kept[name] = every[name]
            for above in (found[0],) + found[1]:
                if above in every and above not in kept:
                    queue.append(above)
            enc_info = enc_map.get(name)
            if enc_info is not None:
                outer = enc_info[0]
                if outer in every and outer not in kept:
                    queue.append(outer)
            start = max(1, name.rfind('/') + 1)
            cut = name.find('$', start)
            while cut > 0:
                outer = name[:cut] + ';'
                if outer in every and outer not in kept:
                    queue.append(outer)
                cut = name.find('$', cut + 1)
        self._where = {name: where[name] for name in kept}
        return kept

    def thrown(self):
        """What the methods of the app are to declare they throw
        (throws.py): its `of(class, name, descriptor)`. Worked out over
        all the DEX files when first asked, or read from where another
        process left it."""
        if self._thrown is None:
            from droidasc.asc_client import throws

            self.tables()
            if self._thrown is not None:
                return self._thrown
            marks = (
                self._apk_info[3]
                if (self._apk_info is not None and self._apk_info[3])
                else [repr(mark) for _, mark, _ in self._tables]
            )
            cached = throws.load_cached(marks)
            if cached is not None:
                self._thrown = cached
                self._save_disk_cache()
                return self._thrown

            def buffers():
                for index in range(len(self.loaders)):
                    yield from self._load(index)

            self._thrown = throws.for_buffers(buffers, marks)
            self._save_disk_cache()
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
