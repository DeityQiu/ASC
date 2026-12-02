"""
The other DEX files of an app.

A class is decompiled out of the DEX file it is in, and most of what is
asked while that is done is asked of that file. One thing is not in it:
an enum's constant with a body (`RED { ... }`) is a class of its own, and
with the classes of an app shared out over several DEX files the enum is
often in one and that class in another. The enum is not written without
it: it does not say what the constant is made with.

A Siblings is given a way to read every DEX of the app and reads each
once, for the classes flagged as enums and what they extend, and for
its outermost packages (what a field is written as depends on them, and
must not depend on the DEX the class reading it is in). The buffer of a
file is read again when a class of it is wanted, and the last ones are
kept.
"""

from droidasc.asc_client.apk.dex_reader import enum_classes, package_roots

ENUM = "Ljava/lang/Enum;"


def fingerprint(dex_buf):
    """What tells one DEX from another: its length and SHA-1 signature."""
    return len(dex_buf), bytes(memoryview(dex_buf)[12:32])


class Siblings:
    def __init__(self, loaders, kept : int = 2):
        """loaders: for each DEX entry of the app a function without
        arguments giving its DEX buffers (one, or those of a container)."""
        self.loaders = list(loaders)
        self.kept = kept
        self._tables = None
        self._roots = set(), set()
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
            for index in range(len(self.loaders)):
                for buffer in self._load(index):
                    try:
                        tables.append((index, fingerprint(buffer), enum_classes(buffer)))
                        packages, classes = package_roots(buffer)
                        self._roots[0].update(packages)
                        self._roots[1].update(classes)
                    except Exception:
                        continue
            self._tables = tables
        return self._tables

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
