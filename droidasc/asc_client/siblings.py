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

from droidasc.asc_client.apk.dex_reader import (
    class_table,
    enum_classes,
    inner_class_info,
    list_dex_classes,
    package_roots,
)

ENUM = "Ljava/lang/Enum;"


def fingerprint(dex_buf):
    """What tells one DEX from another: its length and SHA-1 signature."""
    return len(dex_buf), bytes(memoryview(dex_buf)[12:32])


class Siblings:
    def __init__(self, loaders, kept : int = 4):
        """loaders: for each DEX entry of the app a function without
        arguments giving its DEX buffers (one, or those of a container)."""
        self.loaders = list(loaders)
        self.kept = kept
        self._tables = None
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
            tables = []
            every = {}  # (all the names, while the files are read)
            enclosing, children, non_nested, excluded = {}, {}, set(), set()
            for index in range(len(self.loaders)):
                for buffer in self._load(index):
                    try:
                        mark = fingerprint(buffer)
                        tables.append((index, mark, enum_classes(buffer)))
                        packages, classes = package_roots(buffer)
                        self._roots[0].update(packages)
                        self._roots[1].update(classes)
                        enc, ch, nn, ex = inner_class_info(buffer)
                        for k, v in enc.items():
                            enclosing.setdefault(k, v)
                        for k, vals in ch.items():
                            lst = children.setdefault(k, [])
                            for item in vals:
                                if item not in lst:
                                    lst.append(item)
                        non_nested.update(nn)
                        excluded.update(ex)
                        for name in list_dex_classes(buffer):
                            every.setdefault(name, (index, mark))
                    except Exception:
                        continue
            # What is kept of the names: the classes called `Outer$...`
            # (or linked by @EnclosingClass/@EnclosingMethod), and those
            # that are the `Outer` of one. The rest (most, of an app with
            # a hundred thousand classes) is never asked for.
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
            self._places, self._members = places, members
            self._inner = (enclosing, children, non_nested, excluded)
            self._tables = tables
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
            self._classes = self._hierarchy()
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

            def buffers():
                for index in range(len(self.loaders)):
                    yield from self._load(index)

            marks = [repr(mark) for _, mark, _ in self.tables()]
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
            self._wanted = self._constructions()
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

        try:
            entries = _parse_cd_dex_entries(_get_worker_apk_mm(apk_path))
        except Exception:
            entries = []
        _OF_APK.clear()
        found = _OF_APK[apk_path] = Siblings([loader(entry) for entry in entries])
    return found
