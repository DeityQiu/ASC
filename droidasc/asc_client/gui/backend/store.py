import os
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries
from droidasc.asc_client.dex_container import iter_logical_dex_buffers
from droidasc.asc_core.findrefs.findrefs_manager import FindRefManager
from droidasc.asc_core.utils.tinydex import DEX

from .search import (
    _GUI_MP_LOCK,
    _debug_log,
    _multiprocessing_state,
    _restore_sys_modules,
    _snapshot_sys_modules,
    dalvik_to_dot,
    get_effective_search_workers,
    search,
    search_members,
)


_OBJECT_METHODS = {
    ("toString", "()Ljava/lang/String;"), ("hashCode", "()I"),
    ("equals", "(Ljava/lang/Object;)Z"), ("finalize", "()V"),
    ("clone", "()Ljava/lang/Object;"), ("getClass", "()Ljava/lang/Class;"),
}


class GuiDexStore:
    def __init__(
        self,
        apk_path : str,
        max_workers : int = 20,
        debug : bool = False,
        search_executor = None,
    ):
        self.apk_path = apk_path
        self.max_workers = max_workers
        self.debug = debug
        self.search_executor = search_executor

        self.entries = []
        self.dex_buffers = {}
        self.class_to_dex = {}
        self.class_names = []
        self.package_children = {}
        self.package_classes = {}
        self.findref_managers = {}
        self.source_cache = {}
        self._source_lock = threading.Lock()
        self._names = None

    def _resource_names(self):
        """How resource ids are called (resources.arsc, read when asked)."""
        if self._names is None:
            from droidasc.asc_client import resources

            self._names = resources.names_for(self.apk_path)
        return self._names

    def _known_names(self):
        """Names and comments kept for this input (names.py), or None."""
        if not hasattr(self, "_loaded_names"):
            from droidasc.asc_client import names

            self._names_error = None
            try:
                self._loaded_names = names.load_for(self._project_input())
            except Exception as error:
                # (a project file that cannot be read is not written over)
                self._loaded_names = None
                self._names_error = "%s: %s" % (type(error).__name__, error)
        return self._loaded_names

    # -- names and comments the reader gives (kept next to the input) -------

    def _project_input(self):
        from droidasc.asc_client import inputs

        return inputs.original_of(self.apk_path)

    def project_path(self):
        from droidasc.asc_client import names

        return names.project_path(self._project_input())

    def _editable_names(self):
        from droidasc.asc_client import names

        known = self._known_names()
        if getattr(self, "_names_error", None):
            raise ValueError(
                "the project file %s cannot be read (%s); nothing is changed"
                % (self.project_path(), self._names_error)
            )
        if known is None:
            known = self._loaded_names = names.Names()
        return known

    def _names_changed(self):
        """Write the project file; every source is to be made again."""
        self._loaded_names.save(self.project_path())
        with self._source_lock:
            # (a source being made right now has the old names: not kept)
            self._names_generation = getattr(self, "_names_generation", 0) + 1
            self.source_cache.clear()

    def shown_class(self, dalvik_class : str) -> str:
        """The descriptor a class goes by."""
        known = self._known_names()
        return known.shown(dalvik_class) if known else dalvik_class

    def class_label(self, dalvik_class : str) -> str:
        return dalvik_to_dot(self.shown_class(dalvik_class)).rsplit(".", 1)[-1]

    def shown_member(self, kind : str, owner : str, name : str, descriptor : str) -> str:
        known = self._known_names()
        if not known:
            return name
        if kind == "method":
            return known.method(owner, name, descriptor) or name
        return known.field(owner, name, descriptor) or name

    def _outline(self, dalvik_class : str):
        dex_name = self.class_to_dex.get(dalvik_class)
        if dex_name is None:
            return None
        cache = self.__dict__.setdefault("_outlines", {})
        if dalvik_class not in cache:
            from droidasc.asc_client.asc_handler import AscHandler

            with _GUI_MP_LOCK:
                snapshot = _snapshot_sys_modules()
                try:
                    cache[dalvik_class] = AscHandler(False).class_outline(
                        self.dex_buffers[dex_name], dalvik_class
                    )
                finally:
                    _restore_sys_modules(snapshot)
        return cache[dalvik_class]

    _NOT_INHERITED = 0x2 | 0x8 | 0x10000  # private, static, constructor

    def declaring_classes(self, kind : str, owner : str, name : str, descriptor : str):
        """
        The classes of this APK a member used through owner is declared in.
        A field: the nearest one. A method: the topmost ones, since every
        override of a method has to be called what the method is (names
        are looked up from a class upwards, so naming the top names all).
        The second value says whether a class above them is not in the APK:
        what is declared there cannot be seen.
        """
        descriptor = (descriptor or "").replace(" ", "")
        key = (name, descriptor)
        outside = [False]
        seen = {}

        def tops(current, depth=0):
            if current in seen:
                return seen[current]
            seen[current] = []
            outline = self._outline(current)
            if outline is None:
                if current != "Ljava/lang/Object;":
                    outside[0] = True
                return []
            supers, methods, fields = outline
            if kind == "field":
                if key in fields:
                    found = [current]
                else:
                    found = []
                    for above in supers:
                        found = found or (tops(above, depth + 1) if depth < 64 else [])
            else:
                flags = methods.get(key)
                if flags is not None and flags & self._NOT_INHERITED:
                    found = [current]
                else:
                    found = []
                    for above in supers:
                        for one in tops(above, depth + 1) if depth < 64 else []:
                            if one not in found:
                                found.append(one)
                    if not found and flags is not None:
                        found = [current]
            seen[current] = found
            return found

        return tops(owner), outside[0]

    def rename(self, kind : str, owner : str, name : str, descriptor : str, new_name : str):
        """
        Call a class ('class', descriptor), a field or a method something
        else, everywhere, and keep that in the project file; an empty name
        takes it back. Returns what to tell the reader. ValueError says
        why not.
        """
        known = self._editable_names()
        if kind == "class":
            if owner not in self.class_to_dex:
                raise ValueError("%s is not a class of this APK" % dalvik_to_dot(owner))
            known.rename_class(owner, new_name)
            self._names_changed()
            return "%s is now %s" % (dalvik_to_dot(owner), dalvik_to_dot(known.shown(owner)))
        if name in ("<init>", "<clinit>"):
            raise ValueError("a constructor is called what its class is: rename the class")
        descriptor = (descriptor or "").replace(" ", "")
        if kind == "method" and (name, descriptor) in _OBJECT_METHODS:
            raise ValueError("%s is a method of java.lang.Object" % name)
        declared, outside = self.declaring_classes(kind, owner, name, descriptor)
        if not declared:
            raise ValueError(
                "%s->%s is not declared in this APK" % (dalvik_to_dot(owner), name)
            )
        for declaring in declared:
            known.rename((kind, declaring, name, descriptor), new_name)
        self._names_changed()
        where = ", ".join(dalvik_to_dot(declaring) for declaring in declared)
        said = "%s %s of %s is now %s" % (kind, name, where, new_name or name)
        if kind == "method" and outside and new_name:
            said += " (if it overrides a method from outside the APK, it no longer does by name)"
        return said

    def comment_of(self, key : str) -> str:
        known = self._known_names()
        return known.comments.get(key, "") if known else ""

    def set_comment(self, key : str, text : str):
        self._editable_names().comment(key, text)
        self._names_changed()

    def _open_apk(self):
        import mmap

        fp = open(self.apk_path, "rb")
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        return fp, mm

    def _siblings(self):
        """The DEX files of the app, for what a class of one has in
        another (siblings.py). Made again when other files are loaded."""
        from droidasc.asc_client.siblings import Siblings

        buffers = list(self.dex_buffers.values())
        held = getattr(self, "_siblings_of", None)
        if held is None or held[0] != [id(buffer) for buffer in buffers]:
            held = self._siblings_of = (
                [id(buffer) for buffer in buffers],
                Siblings([lambda one=one: [one] for one in buffers], kept=len(buffers) + 1),
            )
        return held[1]

    def _load_worker_count(self, total : int):
        workers = self.max_workers
        if workers is None or workers <= 0:
            workers = os.cpu_count() or 4
        return min(total, workers)

    def load(self, progress_callback = None):
        fp, mm = self._open_apk()
        try:
            entries = _parse_cd_dex_entries(mm, nested=True)
            entries.sort(key=lambda item: item[2])
            self.entries = entries
            total = len(entries)
            _debug_log(
                self.debug,
                "runtime",
                f"load start apk={self.apk_path} dex={total}",
            )
            if total == 0:
                self.class_names = []
                return

            def load_entry(entry):
                # mmap is read-only and each task copies/decompresses only its
                # own ZIP range, so DEX entries can load concurrently.
                data = _inflate_dex(mm, entry)
                logical = []
                # One physical DEX 041 entry may expose several logical DEXes;
                # index each one under its synthetic stable name.
                for dex_name, dex_buf in iter_logical_dex_buffers(entry[0], data):
                    dex = DEX.parse(memoryview(dex_buf), dex_name)
                    classes = [
                        dex.classes[class_idx].fullname
                        for class_idx in range(len(dex.classes))
                    ]
                    logical.append((dex_name, dex_buf, dex, classes))
                return entry, logical

            done = 0
            class_count = 0
            workers = self._load_worker_count(total)
            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = [executor.submit(load_entry, entry) for entry in entries]
                for future in as_completed(futures):
                    entry, logical = future.result()
                    for dex_name, dex_buf, dex, classes in logical:
                        self.dex_buffers[dex_name] = dex_buf
                        self.findref_managers[dex_name] = FindRefManager(
                            dex,
                            self.debug,
                        )
                        for class_name in classes:
                            self.class_to_dex.setdefault(class_name, dex_name)
                        class_count += len(classes)
                    done += 1
                    if progress_callback is not None:
                        progress_callback(done, total, entry[0], class_count)

            self.class_names = sorted(self.class_to_dex)
            self._build_package_index()
            _debug_log(
                self.debug,
                "runtime",
                f"load done dex={len(self.entries)} classes={len(self.class_names)}",
            )
        finally:
            mm.close()
            fp.close()

    def _build_package_index(self):
        package_children = {"": set()}
        package_classes = {}

        # Build both adjacency and class buckets once. Tree expansion can then
        # stay lazy without rescanning every class for each opened package.
        for class_name in self.class_names:
            if class_name.startswith("L") and class_name.endswith(";"):
                body = class_name[1:-1]
            else:
                body = class_name
            parts = body.split("/")
            pkg_path = ""

            for part in parts[:-1]:
                next_path = f"{pkg_path}/{part}" if pkg_path else part
                package_children.setdefault(pkg_path, set()).add(next_path)
                package_children.setdefault(next_path, set())
                pkg_path = next_path

            package_classes.setdefault(pkg_path, []).append(class_name)

        self.package_children = {
            pkg: sorted(children, key=lambda item: item.lower())
            for pkg, children in package_children.items()
        }
        self.package_classes = {}
        for pkg_path, classes in package_classes.items():
            classes.sort(
                key=lambda item: item.split("/")[-1].rstrip(";").lower()
            )
            self.package_classes[pkg_path] = classes

    def iter_root_packages(self):
        return self.package_children.get("", [])

    def iter_child_packages(self, pkg_path : str):
        return self.package_children.get(pkg_path, [])

    def iter_package_classes(self, pkg_path : str):
        return self.package_classes.get(pkg_path, [])

    def iter_filtered_classes(self, keyword : str, limit : int):
        keyword = (keyword or "").strip().lower()
        if not keyword:
            return []

        known = self._known_names()
        renamed = known.classes if known else {}
        ret = []
        for class_name in self.class_names:
            if keyword not in dalvik_to_dot(class_name).lower():
                # (or what the reader calls it)
                if not renamed or keyword not in dalvik_to_dot(known.shown(class_name)).lower():
                    continue
            ret.append(class_name)
            if len(ret) >= limit:
                break
        return ret

    def get_source(self, dalvik_class : str):
        dex_name, source, _references = self.get_source_with_metadata(dalvik_class)
        return dex_name, source

    def get_source_with_metadata(self, dalvik_class : str):
        # Cache lookup and publication are protected separately from the slow
        # decompile so unrelated cached classes are never blocked.
        with self._source_lock:
            old = self.source_cache.get(dalvik_class)
            if old is not None:
                _debug_log(
                    self.debug,
                    "runtime",
                    f"source cache hit class={dalvik_class}",
                )
                return old

        dex_name = self.class_to_dex.get(dalvik_class)
        if dex_name is None:
            raise ValueError(f"class not indexed: {dalvik_class}")

        dex_buf = self.dex_buffers[dex_name]
        generation = getattr(self, "_names_generation", 0)
        _debug_log(
            self.debug,
            "runtime",
            f"source start class={dalvik_class} dex={dex_name} "
            f"{_multiprocessing_state()}",
        )
        from droidasc.asc_client.asc_handler import AscHandler

        # AscHandler imports optional decompiler dependencies which can replace
        # sys.modules entries with stubs. Process spawning must not observe that
        # transient graph, hence the shared lock and exact snapshot restoration.
        with _GUI_MP_LOCK:
            snapshot = _snapshot_sys_modules()
            try:
                handler = AscHandler(self.debug)
                handler.resource_names = self._resource_names()
                handler.names = self._known_names()
                handler.siblings = self._siblings()
                source, references = handler.getclass_with_metadata(
                    dex_buf, dalvik_class
                )
            finally:
                _restore_sys_modules(snapshot)
        ret = (dex_name, source, references)
        with self._source_lock:
            if generation == getattr(self, "_names_generation", 0):
                self.source_cache[dalvik_class] = ret
        _debug_log(
            self.debug,
            "runtime",
            f"source done class={dalvik_class} dex={dex_name} "
            f"{_multiprocessing_state()}",
        )
        return ret

    def search_members(self, find_type : str, value : str, limit : int = 5000):
        return search_members(self, find_type, value, limit)

    def get_effective_search_workers(self, requested = None):
        return get_effective_search_workers(self, requested)

    def search(
        self,
        find_type : str,
        value : str,
        class_name = None,
        fuzzy_class : bool = False,
        exact_member : bool = False,
        max_workers = None,
        progress_callback = None,
        result_callback = None,
    ):
        return search(
            self,
            find_type,
            value,
            class_name,
            fuzzy_class,
            exact_member,
            max_workers,
            progress_callback,
            result_callback,
        )
