import copy
import importlib.util
import os
import sys
import types
from collections import defaultdict


_DexManager = None
_FindRefManager = None
_decompile_dex_bytes = None
_decompile_dex_bytes_with_metadata = None
_DEX = None


def _install_pure_python_mutf8_shim():
    if "mutf8.cmutf8" in sys.modules:
        return

    # Some mutf8 distributions ship the Python implementation but not the
    # optional native module imported by Androguard. Mirror only its two APIs.
    pkg_spec = importlib.util.find_spec("mutf8")
    if pkg_spec is None or not pkg_spec.submodule_search_locations:
        return

    pkg_dir = pkg_spec.submodule_search_locations[0]
    py_impl = os.path.join(pkg_dir, "mutf8.py")
    mod_spec = importlib.util.spec_from_file_location("_asc_client_mutf8_py", py_impl)
    if mod_spec is None or mod_spec.loader is None:
        return

    module = importlib.util.module_from_spec(mod_spec)
    mod_spec.loader.exec_module(module)

    shim = types.ModuleType("mutf8.cmutf8")
    shim.decode_modified_utf8 = module.decode_modified_utf8
    shim.encode_modified_utf8 = module.encode_modified_utf8
    sys.modules["mutf8.cmutf8"] = shim


def _lazy_import():
    global _DexManager, _FindRefManager, _decompile_dex_bytes, _decompile_dex_bytes_with_metadata, _DEX
    if _DexManager is not None:
        return

    # Core/decompiler imports are large and optional for listclass/findrefs
    # startup. Resolve them once, only when source decompilation is requested.
    _install_pure_python_mutf8_shim()
    from droidasc.asc_core.core.dex.dex_manager import DexManager
    from droidasc.asc_core.findrefs.findrefs_manager import FindRefManager
    from droidasc.asc_core.utils.tinydex import DEX
    from droidasc.asc_core.utils.decompiler import decompile_dex_bytes, decompile_dex_bytes_with_metadata

    _DexManager = DexManager
    _FindRefManager = FindRefManager
    _decompile_dex_bytes = decompile_dex_bytes
    _decompile_dex_bytes_with_metadata = decompile_dex_bytes_with_metadata
    _DEX = DEX


class AscHandler:
    def __init__(self, debug : bool = False):
        self.debug = debug

    def evict_dex_caches(self):
        for attr in ("_ref_managers", "_constructed", "_elsewhere_sets", "_elsewhere", "_enum_tables"):
            d = self.__dict__.get(attr)
            if isinstance(d, dict):
                d.clear()

    @staticmethod
    def _warning_header(warnings : list) -> str:
        # Problems found while rebuilding the class (e.g. an undecodable
        # opcode) mean the source below may be wrong; say so at the top.
        # (what could not be read from the DEX comes with a marker of its own)
        return "".join(
            f"{warning}\n" if warning.startswith("// ASC: ") else f"// ASC: warning: {warning}\n"
            for warning in warnings
        )

    # the sorted class names of the DEX looked at last: finding the member
    # classes of one class after another must not list the DEX each time
    _names_of = (None, [], frozenset())

    @classmethod
    def _classes_with_prefix(cls, dex_buf, prefix : str) -> list:
        import bisect
        from droidasc.asc_client.apk.dex_reader import list_dex_classes

        key = (id(dex_buf), len(dex_buf))
        if cls._names_of[0] != key:
            names = sorted(list_dex_classes(dex_buf))
            cls._names_of = (key, names, frozenset(names))
        names = cls._names_of[1]
        if not prefix:
            return names
        start = bisect.bisect_left(names, prefix)
        end = start
        while end < len(names) and names[end].startswith(prefix):
            end += 1
        return names[start:end]

    _signature_types_of = (None, frozenset())

    @classmethod
    def _signature_types(cls, dex_buf) -> frozenset:
        """type_ids indices that occur as a field type or in a method prototype."""
        import struct

        key = (id(dex_buf), len(dex_buf))
        if cls._signature_types_of[0] == key:
            return cls._signature_types_of[1]
        found = set()
        try:
            proto_size, proto_off, field_size, field_off = struct.unpack_from("<4I", dex_buf, 0x48)
            for _, type_idx, _ in struct.iter_unpack(
                "<HHI", bytes(dex_buf[field_off : field_off + field_size * 8])
            ):
                found.add(type_idx)
            for _, return_idx, parameters_off in struct.iter_unpack(
                "<3I", bytes(dex_buf[proto_off : proto_off + proto_size * 12])
            ):
                found.add(return_idx)
                if parameters_off:
                    (count,) = struct.unpack_from("<I", dex_buf, parameters_off)
                    found.update(
                        struct.unpack_from("<%dH" % count, dex_buf, parameters_off + 4)
                    )
        except Exception:
            pass
        cls._signature_types_of = (key, frozenset(found))
        return cls._signature_types_of[1]

    def _ref_manager(self, dex_buf):
        """(parsed DEX, FindRefManager) cached per DEX buffer (capacity 8)."""
        cache = self.__dict__.setdefault("_ref_managers", {})
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]))
        if key not in cache:
            if len(cache) >= 8:
                cache.clear()
            _lazy_import()
            dex = _DEX.parse(memoryview(dex_buf), "dex")
            cache[key] = (dex, _FindRefManager(dex))
        return cache[key]

    def _elsewhere_set(self, dex_buf) -> frozenset:
        """Precompute the set of `$`-member classes in ``dex_buf`` referenced outside their outermost home."""
        cache = self.__dict__.setdefault("_elsewhere_sets", {})
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]))
        cached = cache.get(key)
        if cached is not None:
            return cached
        if len(cache) >= 8:
            cache.clear()
        self._classes_with_prefix(dex_buf, "")
        defined_set = self._names_of[2]
        defined_members = {}
        for d in defined_set:
            start = max(1, d.rfind("/") + 1)
            cut = d.find("$", start)
            if cut > 0:
                defined_members[d] = d[:cut]
        if not defined_members:
            cache[key] = frozenset()
            return cache[key]
        found_elsewhere = set()
        try:
            dex, refs = self._ref_manager(dex_buf)
            tidx_targets = {}
            n_types = dex.header.types[1]
            for tidx in range(n_types):
                tdesc = dex.get_type(tidx).descriptor
                if "$" not in tdesc:
                    continue
                core = tdesc.lstrip("[")
                if core in defined_members:
                    tidx_targets.setdefault(tidx, []).append(core)
                pos = core.find("L", 1)
                while pos != -1:
                    sub = core[pos:]
                    if sub in defined_members and sub != core:
                        tidx_targets.setdefault(tidx, []).append(sub)
                    pos = core.find("L", pos + 1)
            if tidx_targets:
                scanner = refs._get_code_scanner()
                offsets, marks = [], []
                scanner._scan_code_item_dense(
                    b"\x1c\x1f\x20\x22\x23\x24\x25",
                    set(tidx_targets),
                    True,
                    offsets,
                    marks,
                )
                for mids, tidx in zip(refs.insn_locator.locate(offsets), marks):
                    if mids is None:
                        continue
                    targets = [d for d in tidx_targets[tidx] if d not in found_elsewhere]
                    if not targets:
                        continue
                    for mid in mids if isinstance(mids, list) else [mids]:
                        owner = dex.methods[mid].cls.fullname
                        for d in targets:
                            home = defined_members[d]
                            if owner[:-1] != home and not owner.startswith(home + "$"):
                                found_elsewhere.add(d)
        except Exception:
            pass
        res = frozenset(found_elsewhere)
        cache[key] = res
        return res

    def _named_elsewhere(self, dex_buf, descriptor : str) -> bool:
        """
        Whether code outside the class a member class is written in refers
        to it (creates it, casts to it). Such a class cannot be written
        where it is created, as an anonymous class or a lambda: the other
        class would name something that is not there.
        """
        self._classes_with_prefix(dex_buf, "")
        start = max(1, descriptor.rfind("/") + 1)
        cut = descriptor.find("$", start)
        if cut > 0 and descriptor in self._names_of[2]:
            return descriptor in self._elsewhere_set(dex_buf)
        cache = self.__dict__.setdefault("_elsewhere", {})
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]))
        if cache.get("dex") != key:
            cache.clear()
            cache["dex"] = key
        if descriptor in cache:
            return cache[descriptor]
        found = False
        try:
            dex, refs = self._ref_manager(dex_buf)
            query = {"type": descriptor}
            refs.find_ref(query, True)
            # (the outermost class it is written in, and that one's members)
            home = descriptor[: cut if cut > 0 else -1]
            for methods in query.get("type") or ():
                if methods is None:
                    continue
                for method in methods if isinstance(methods, list) else [methods]:
                    owner = dex.methods[method].cls.fullname
                    if owner[:-1] != home and not owner.startswith(home + "$"):
                        found = True
                        break
                if found:
                    break
        except Exception:
            found = False
        cache[descriptor] = found
        return found

    def _constructions(self, dex_buf):
        """Which constructors are run on the objects of each class of the
        DEX (constructions.py), or None. Found once for a DEX."""
        cache = self.__dict__.setdefault("_constructed", {})
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]))
        if key not in cache:
            if len(cache) >= 8:
                cache.clear()
            try:
                _lazy_import()
                from droidasc.asc_client.constructions import Constructions

                dex, refs = self._ref_manager(dex_buf)
                cache[key] = Constructions(dex, refs)
            except Exception:
                cache[key] = None
        return cache[key]

    def _thrown(self, dex_buf):
        """What the methods are to declare they throw (throws.py): of the
        app where `self.siblings` says what that is, else of this DEX."""
        app = getattr(self, "siblings", None)
        if app is not None:
            return app.thrown()
        cache = self.__dict__.setdefault("_throws", {})
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]))
        if key not in cache:
            if len(cache) >= 8:
                cache.clear()
            from droidasc.asc_client import throws

            cache[key] = throws.for_buffers(lambda: [dex_buf], [repr(key)])
        return cache[key]

    def _package_roots(self, dex_buf):
        """(the outermost packages of the app, its classes without a
        package): of this DEX and, where `self.siblings` says which they
        are, of the others."""
        cache = self.__dict__.setdefault("_roots", {})
        # (by the names the classes go by: a package a mapping file
        # calls something else is not in the way under its DEX name)
        names = getattr(self, "names", None)
        if not (names and names.classes):
            names = None
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]), id(names))
        if key not in cache:
            if len(cache) >= 8:
                cache.clear()
            from droidasc.asc_client.apk.dex_reader import package_roots

            found = set(), set()
            try:
                every = [package_roots(dex_buf, names.cls if names else None)]
                app = getattr(self, "siblings", None)
                if app is not None:
                    every.append(app.roots(names))
                for packages, classes in every:
                    found[0].update(packages)
                    found[1].update(classes)
            except Exception:
                pass
            cache[key] = found
        return cache[key]

    def _enum_bodies(self, dex_buf):
        """
        ({class: the enum it is a constant's body of}, {enum: those
        classes}, {such a class or enum of another DEX: where it is}).
        Found once for a DEX. The other DEX files of the app are looked
        at if `self.siblings` says which they are (siblings.py).
        """
        cache = self.__dict__.setdefault("_bodies", {})
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]))
        if key not in cache:
            if len(cache) >= 8:
                cache.clear()
            from droidasc.asc_client import siblings
            from droidasc.asc_client.apk.dex_reader import enum_classes

            app = getattr(self, "siblings", None)
            try:
                if app is not None:
                    above, elsewhere = app.enums(dex_buf)
                else:
                    above, elsewhere = enum_classes(dex_buf), {}
                owners = siblings.bodies(above)
            except Exception:
                owners, elsewhere = {}, {}
            bodies = {}
            for body, owner in owners.items():
                bodies.setdefault(owner, []).append(body)
            for found in bodies.values():
                found.sort()
            # (of the classes elsewhere only these are asked for)
            elsewhere = {
                descriptor: place
                for descriptor, place in elsewhere.items()
                if descriptor in owners or descriptor in bodies
            }
            cache[key] = (owners, bodies, elsewhere)
        return cache[key]

    def _inner_info(self, dex_buf):
        """
        (lookup_fn, children_dict, enclosing_dict) from InnerClass / EnclosingClass /
        EnclosingMethod / MemberClasses / SourceFile of this DEX (and siblings).
        """
        cache = self.__dict__.setdefault("_inner_tables", {})
        app = getattr(self, "siblings", None)
        key = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]), id(app))
        if key not in cache:
            if len(cache) >= 8:
                cache.clear()
            from droidasc.asc_client.apk.dex_reader import inner_class_info

            try:
                if app is not None and hasattr(app, "has_dex") and app.has_dex(dex_buf):
                    s_enc, s_ch, s_nn, s_ex = app.inner_info()
                    if len(app.tables()) <= 1:
                        enc, children, non_nested, excluded = s_enc, s_ch, s_nn, s_ex
                    else:
                        own_enc, _, _, _ = inner_class_info(dex_buf)
                        if all(s_enc.get(k) == v for k, v in own_enc.items()):
                            enc = s_enc
                        else:
                            enc = dict(s_enc, **own_enc)
                        children, non_nested, excluded = s_ch, s_nn, s_ex
                    excl_by_cls = getattr(app, "_excl_by_cls", None)
                    if excl_by_cls is None:
                        excl_by_cls = {}
                        for c_desc, p_desc in excluded:
                            excl_by_cls.setdefault(c_desc, set()).add(p_desc)
                        app._excl_by_cls = excl_by_cls
                else:
                    enc, children, non_nested, excluded = inner_class_info(dex_buf)
                    if app is not None:
                        s_enc, s_ch, s_nn, s_ex = app.inner_info()
                        enc = dict(s_enc, **enc)
                        merged_ch = {k: list(v) for k, v in s_ch.items()}
                        for k, vals in children.items():
                            lst = merged_ch.setdefault(k, [])
                            seen_items = set(lst)
                            for item in vals:
                                if item not in seen_items:
                                    seen_items.add(item)
                                    lst.append(item)
                        children = merged_ch
                        non_nested = non_nested | s_nn
                        excluded = excluded | s_ex
                    excl_by_cls = {}
                    for c_desc, p_desc in excluded:
                        excl_by_cls.setdefault(c_desc, set()).add(p_desc)
            except Exception:
                enc, children, non_nested, excluded = {}, {}, set(), set()
                excl_by_cls = {}

            def lookup(descriptor):
                found = enc.get(descriptor)
                if found is not None:
                    return found
                if descriptor in non_nested:
                    return False
                ex = excl_by_cls.get(descriptor)
                if ex:
                    return ("exclude", ex)
                return None

            cache[key] = (lookup, children, enc)
        return cache[key]

    def member_owner(self, dex_buf : bytes, dalvik_class : str):
        """The class this one is written inside of, or None."""
        from dadguard.decompiler import util

        self._classes_with_prefix(dex_buf, "")
        defined = self._names_of[2]
        names = getattr(self, "names", None)
        owners, _, elsewhere = self._enum_bodies(dex_buf)
        inner_lookup, _, inner_enc = self._inner_info(dex_buf)
        if not (names and names.classes):
            if (
                "$" not in dalvik_class
                and dalvik_class not in owners
                and dalvik_class not in inner_enc
            ):
                return None
            names = None
        # (by the names the classes go by, as when they are written)
        app = getattr(self, "siblings", None)
        util.set_class_lookup(
            lambda descriptor: descriptor in defined
            or descriptor in elsewhere
            or (app is not None and app.place(descriptor) is not None)
        )
        util.set_body_lookup(owners.get)
        util.set_inner_lookup(inner_lookup)
        if names:
            util.set_class_names(names.cls, names.original_class)
        try:
            found = util.nested_parent(dalvik_class)
        finally:
            util.set_class_lookup(None)
            util.set_body_lookup(None)
            util.set_inner_lookup(None)
            util.set_class_names(None)
        return found[0] if found else None

    def class_outline(self, dex_buf : bytes, dalvik_class : str):
        """
        What a class declares, without decompiling it:
        (superclass and interfaces, {(method name, descriptor): access
        flags}, {(field name, type)}); None if the DEX has no such class.
        """
        _lazy_import()
        from droidasc.asc_client.apk.dex_reader import _dex_defines_class
        from droidasc.asc_core.utils import decompiler

        self._classes_with_prefix(dex_buf, "")
        if dalvik_class not in self._names_of[2]:
            return None
        rebuilt = _DexManager(memoryview(dex_buf), debug=False).extract_and_rebuild(dalvik_class)
        loaded = decompiler.DEX(bytes(rebuilt)).get_class(dalvik_class)
        if loaded is None:
            return None
        supers = [loaded.get_superclassname()] + list(loaded.get_interfaces() or ())
        methods = {
            (method.get_name(), method.get_descriptor().replace(" ", "")): method.get_access_flags()
            for method in loaded.get_methods()
        }
        fields = {
            (field.get_name(), field.get_descriptor().replace(" ", ""))
            for field in loaded.get_fields()
        }
        return [name for name in supers if name], methods, fields

    def _class_tree(self, dex_buf : bytes, dalvik_class : str):
        """
        Token stream of the class with its member classes written inside
        it, and the warnings of all the rebuilds. A class is a member of
        `Outer` if it is called `Outer$Something` and no class between the
        two exists in this DEX (`Outer$Something$Else` belongs to
        `Outer$Something` when that exists).
        """
        from droidasc.asc_client.apk.dex_reader import _dex_defines_class, list_dex_classes
        from droidasc.asc_core.utils import decompiler
        from dadguard.decompiler import util

        self._classes_with_prefix(dex_buf, "")
        defined_set = self._names_of[2]

        def exists(descriptor):
            return descriptor in defined_set

        owners, bodies, elsewhere = self._enum_bodies(dex_buf)
        inner_lookup, inner_children, _ = self._inner_info(dex_buf)

        app = getattr(self, "siblings", None)

        def abroad(descriptor):
            # where a class is that another DEX of the app has: a member
            # class or the class it is a member of, the body of an enum's
            # constant or that enum
            if app is None:
                return None
            return elsewhere.get(descriptor) or app.place(descriptor)

        def named(descriptor):
            # what a name may be a member of, or one: a class of this DEX
            # or of another
            return exists(descriptor) or abroad(descriptor) is not None

        warnings = []

        def rebuild(descriptor):
            source_buf = dex_buf
            if not exists(descriptor):
                # (a member class, in another DEX of the app)
                place = abroad(descriptor)
                other = app.buffer(place) if place is not None else None
                if other is not None:
                    source_buf = other
            manager = _DexManager(memoryview(source_buf), debug=self.debug)
            rebuilt = manager.extract_and_rebuild(descriptor)
            warnings.extend(manager.warnings)
            return rebuilt

        def members_of(descriptor):
            candidates = self._classes_with_prefix(dex_buf, descriptor[:-1] + "$")
            if names and names.classes:
                # (by what the classes go by: the members of `Outer` are
                # the classes called `Outer$...`, whatever the DEX calls
                # either)
                called = names.classes_called(util.shown_descriptor(descriptor)[:-1] + "$")
                candidates = candidates + [
                    name for name in called if name not in candidates and exists(name)
                ]
            # (and the bodies of an enum's constants, whatever they are
            # called)
            candidates = candidates + [
                name for name in bodies.get(descriptor, ()) if name not in candidates
            ]
            candidates = candidates + [
                name for name in inner_children.get(descriptor, ()) if name not in candidates
            ]
            if app is not None:
                # (and its members in the other DEX files of the app)
                candidates = candidates + [
                    name
                    for name in app.members(descriptor[:-1] + "$")
                    if name not in candidates
                ]
            found = []
            for name in candidates:
                parent = util.nested_parent(name)
                if parent is not None and parent[0] == descriptor:
                    found.append(name)
            return found

        from droidasc.asc_client.apk.dex_reader import _find_type_idx
        from dadguard.decompiler import inline

        def named_in_signatures(descriptor):
            # whether an anonymous or lambda class has to keep a name: it
            # is the type of a field or parameter, or code of another
            # class names it (R8 has classes share them)
            if not exists(descriptor):
                # (of another DEX of the app: what names it there is not
                # looked at, so it keeps its name)
                return True
            if app is not None and app.cls(descriptor) is not None:
                return True
            try:
                type_idx = _find_type_idx(dex_buf, descriptor.encode("utf-8"))
            except Exception:
                return True
            if type_idx in self._signature_types(dex_buf):
                return True
            return self._named_elsewhere(dex_buf, descriptor)

        from dadguard.decompiler import enums

        def load_class(descriptor):
            # another class of this DEX, parsed but not decompiled
            if not exists(descriptor):
                return None
            rebuilt = _DexManager(memoryview(dex_buf), debug=False).extract_and_rebuild(descriptor)
            return decompiler.DEX(bytes(rebuilt)).get_class(descriptor)

        names = getattr(self, "names", None)
        inline.named_in_signatures = named_in_signatures
        util.set_class_lookup(named)
        util.set_body_lookup(owners.get)
        util.set_inner_lookup(inner_lookup)
        constructions = self._constructions(dex_buf)
        if constructions is not None:
            constructions.app = app
        util.set_constructions(constructions)
        util.set_package_roots(*self._package_roots(dex_buf))
        try:
            util.set_thrown(self._thrown(dex_buf).of)
        except Exception:
            util.set_thrown(None)
        util.set_field_lookup(
            constructions.all_field_names if constructions is not None else None
        )
        util.set_field_overload_lookup(
            constructions.field_overload_name if constructions is not None else None
        )
        # (how resource ids are called, if whoever opened the APK said so)
        util.set_resource_names(getattr(self, "resource_names", None))
        # (what the enums of this DEX say is the same for every class of it)
        caches = self.__dict__.setdefault("_enum_tables", {})
        fingerprint = (len(dex_buf), bytes(memoryview(dex_buf)[8:32]))
        if fingerprint not in caches and len(caches) >= 8:
            caches.clear()
        enums.set_class_loader(load_class, caches.setdefault(fingerprint, {}))
        # other names for classes and members, and comments (names.py)
        if names:
            def supers(descriptor):
                loaded = load_class(descriptor)
                if loaded is None:
                    return ()
                found = [loaded.get_superclassname()] + list(loaded.get_interfaces() or ())
                return [name for name in found if name]

            names.supers = supers
            util.set_class_names(names.cls, names.original_class)
            util.set_method_names(names.method)
            util.set_field_names(names.field)
        seen_top_info = {}
        seen_full_types = {}
        seen_unnamed_simples = set()
        in_collector = [False]

        def collect_type(atype, res):
            if in_collector[0]:
                return
            seen_full_types.setdefault(res, set()).add(atype)
            if atype.startswith("Ljava/lang/") and "/" not in atype[11:]:
                return
            in_collector[0] = True
            try:
                top_d = atype
                while True:
                    parent = util.nested_parent(top_d)
                    if parent is None:
                        break
                    top_d = parent[0]
                if top_d != atype:
                    top_full = util.get_type(top_d)
                    if "." in top_full and not top_full.startswith("asc_unnamed."):
                        pkg, simple = top_full.rsplit(".", 1)
                        seen_top_info.setdefault(top_full, (top_d, pkg, simple))
                    elif not top_full.startswith("asc_unnamed."):
                        seen_unnamed_simples.add(top_full.split(".", 1)[0])
                else:
                    shown = util.class_alias(atype) or atype
                    if "/" not in shown:
                        if not res.startswith("asc_unnamed."):
                            seen_unnamed_simples.add(res.split(".", 1)[0])
                        return
                    raw_pkg = shown[1 : shown.rfind("/")]
                    pkg = ".".join(util.java_name(seg) for seg in raw_pkg.split("/"))
                    if not res.startswith(pkg + "."):
                        return
                    rem = res[len(pkg) + 1 :]
                    if "." in rem:
                        simple = rem.split(".", 1)[0]
                        top_full = f"{pkg}.{simple}"
                        raw_head = shown[max(1, shown.rfind("/") + 1) : -1].split("$", 1)[0]
                        top_desc = f"L{raw_pkg}/{raw_head};"
                    else:
                        simple = rem
                        top_full = res
                        top_desc = atype
                    seen_top_info.setdefault(top_full, (top_desc, pkg, simple))
            finally:
                in_collector[0] = False

        try:
            util.set_type_collector(collect_type)
            tree = decompiler.decompile_class_tree(rebuild, dalvik_class, members_of)
            util.set_type_collector(None)
            if tree is not None and names:
                from droidasc.asc_client import names as names_module

                tree = names_module.apply(
                    tree, names, dalvik_class, util.java_name, util.field_name
                )
            outer = util.nested_parent(dalvik_class)
            if tree is not None and outer is not None:
                # shown on its own, out of the class it is declared in
                note = ("COMMENT", [("COMMENT", "// member class of %s\n" % util.get_type(outer[0]))])
                position = 1 if tree and tree[0][0] == "PACKAGE" else 0
                tree = tree[:position] + [note] + tree[position:]
            if tree is not None and seen_top_info:
                from droidasc.asc_client import platform_api
                from droidasc.asc_core.utils.imports import simplify_imports

                plat = platform_api.get()

                def outline_any(desc):
                    if constructions is not None:
                        tidx = constructions._type_index(desc)
                        if tidx is not None and tidx in constructions.superclass:
                            sup_idx = constructions.superclass[tidx]
                            sup = (
                                None
                                if sup_idx == 0xFFFFFFFF
                                else constructions.dex.get_type(sup_idx).descriptor
                            )
                            itfs = tuple(
                                constructions.dex.get_type(i).descriptor
                                for i in constructions.interfaces.get(tidx, ())
                            )
                            return (sup, itfs, ())
                    if app is not None:
                        scls = app.cls(desc)
                        if scls is not None:
                            return (scls[0], tuple(scls[1]), ())
                    pcls = plat.cls(desc)
                    if pcls is not None:
                        return (pcls[1], pcls[2], ())
                    found = enums.outline(desc)
                    if found is None and constructions is not None:
                        try:
                            found = constructions.outline(desc)
                        except Exception:
                            found = None
                    return found

                def can_import_external(top_desc, cu_pkg_dot, simple):
                    if simple in seen_unnamed_simples:
                        return False
                    if cu_pkg_dot:
                        same_cand = (
                            ("L%s;" % simple)
                            if cu_pkg_dot == util.UNNAMED_PKG_QUALIFIER and util.unnamed_pkg_relocated()
                            else ("L%s/%s;" % (cu_pkg_dot.replace(".", "/"), simple))
                        )
                        orig_same = (
                            util._class_shown_as(same_cand) if names else None
                        ) or same_cand
                        if named(orig_same):
                            return False
                    orig = (
                        util._class_shown_as(top_desc) if names else None
                    ) or top_desc
                    if exists(orig):
                        if constructions is not None:
                            tidx = constructions._type_index(orig)
                            if tidx is not None:
                                return bool(constructions.flags.get(tidx, 0) & 0x1)
                        return True
                    if app is not None:
                        scls = app.cls(orig)
                        if scls is not None:
                            return bool(scls[2] & 0x1)
                        if abroad(orig) is not None:
                            return True
                    return bool(
                        plat.cls(top_desc) is not None
                        or top_desc.startswith(util._PLATFORM)
                    )

                tree = simplify_imports(
                    tree,
                    dalvik_class,
                    seen_top_info,
                    seen_full_types,
                    outline_fn=outline_any,
                    field_names_fn=constructions.field_names if constructions is not None else None,
                    members_of_fn=members_of,
                    class_exists_fn=named,
                    platform_members_fn=plat.member_names,
                    external_importable_fn=can_import_external,
                )
        finally:
            util.set_type_collector(None)
            util.set_class_lookup(None)
            util.set_body_lookup(None)
            util.set_inner_lookup(None)
            util.set_package_roots(None)
            util.set_thrown(None)
            util.set_field_lookup(None)
            util.set_field_overload_lookup(None)
            util.set_resource_names(None)
            util.set_class_names(None)
            util.set_method_names(None)
            util.set_field_names(None)
            if names:
                names.supers = None
            inline.named_in_signatures = None
            enums.set_class_loader(None)
        return tree, warnings

    def getclass(self, dex_buf : bytes, dalvik_class : str) -> str:
        _lazy_import()
        from droidasc.asc_core.utils import decompiler

        tree, warnings = self._class_tree(dex_buf, dalvik_class)
        if tree is None:
            return f"Error: Class {dalvik_class} not found in the reconstructed DEX."
        return self._warning_header(warnings) + decompiler.source_of(tree)

    def getclass_with_metadata(self, dex_buf : bytes, dalvik_class : str):
        _lazy_import()
        from droidasc.asc_core.utils import decompiler

        tree, warnings = self._class_tree(dex_buf, dalvik_class)
        if tree is None:
            return f"Error: Class {dalvik_class} not found in the reconstructed DEX.", []
        source, references = decompiler._source_with_member_references(tree)

        class manager:  # (the header code below reads manager.warnings)
            pass

        manager.warnings = warnings
        header = self._warning_header(manager.warnings)
        if header:
            shift = len(header)
            # reference spans are source offsets; keep them aligned with the text
            references = [
                (ref[0] + shift, ref[1] + shift) + tuple(ref[2:])
                for ref in references
            ]
            source = header + source
        return source, references

    def _format_method(self, dex, midx : int, include_descriptor : bool = False) -> str:
        method = dex.methods[midx]
        ret = f"{method.cls.fullname}->{method.name}"
        if not include_descriptor:
            return ret
        proto = method.prototype
        descriptor = "(" + "".join(item.descriptor for item in proto.parameters_type) + ")"
        descriptor += dex.get_type(proto.return_type_idx).descriptor
        return ret + descriptor

    def _format_matched_name(
        self, dex, find_type : str, idx : int, include_descriptor : bool = False,
    ) -> str:
        if find_type == "string":
            return str(dex.strings[idx])
        if find_type == "type":
            return dex.types[idx].descriptor
        if find_type == "method":
            return self._format_method(dex, idx, include_descriptor=include_descriptor)
        field = dex.fields[idx]
        ret = f"{field.cls.fullname}->{field.name}"
        return f"{ret}:{field.type.descriptor}" if include_descriptor else ret

    def _format_owner(
        self, dex, owner_kind : str, owner_idx : int, include_descriptor : bool = False,
    ) -> str:
        if owner_kind == "class":
            return dex.types[owner_idx].descriptor
        if owner_kind == "field":
            field = dex.fields[owner_idx]
            ret = f"{field.cls.fullname}->{field.name}"
            return f"{ret}:{field.type.descriptor}" if include_descriptor else ret
        return self._format_method(dex, owner_idx, include_descriptor=include_descriptor)

    def findrefs(
        self, dex_name : str, dex_buf : bytes, find_type : str, find : dict,
        aggregate : bool = True, regex : bool = False, signatures : bool = False,
    ) -> list:
        """Search one DEX.

        regex: treat string/type/member names as regular expressions instead
        of literal text. signatures: in aggregate mode, print method and field
        descriptors so overloads can be told apart.
        """
        from droidasc.asc_core.findrefs.findrefs_manager import FindRefManager
        from droidasc.asc_core.utils.tinydex import DEX

        dex = DEX.parse(memoryview(dex_buf), dex_name)
        ref_manager = FindRefManager(dex, regex=regex)
        if find_type in ("extends", "impl"):
            # class hierarchy lookup: the result is the list of subclasses /
            # implementers, there is no containing method
            type_idxs = ref_manager.find_ref(copy.deepcopy(find)) or []
            return [f"{dex_name} | {dex.types[idx].descriptor}" for idx in type_idxs]
        # find_ref rewrites the selected query list with containing method
        # indexes. Keep the caller's query reusable across DEX workers.
        query = copy.deepcopy(find)
        matched_idxs = ref_manager.find_ref(query, True)
        mids = query[find_type]
        meta_hits = (
            ref_manager.find_string_metadata_refs()
            if find_type == "string"
            else []
        )
        if not aggregate:
            ret = []
            occurrences = defaultdict(int)
            # matched_idxs and mids are parallel arrays. One matched item may
            # belong to several methods, hence the list normalization below.
            for i in range(len(mids)):
                midx = mids[i]
                if midx is None:
                    continue
                idx = matched_idxs[i]
                if isinstance(midx, list):
                    midxs = midx
                else:
                    midxs = [midx]
                matched = self._format_matched_name(
                    dex, find_type, idx, include_descriptor=True
                )
                for mid in midxs:
                    key = (("method", mid), idx)
                    occurrence = occurrences[key]
                    occurrences[key] += 1
                    ret.append(
                        f"{dex_name} | {self._format_method(dex, mid, include_descriptor=True)} | "
                        f"matched=({matched}) | occurrence={occurrence}"
                    )
            for owner_kind, owner_idx, idx in meta_hits:
                key = ((owner_kind, owner_idx), idx)
                occurrence = occurrences[key]
                occurrences[key] += 1
                matched = self._format_matched_name(
                    dex, find_type, idx, include_descriptor=True
                )
                owner_text = self._format_owner(
                    dex, owner_kind, owner_idx, include_descriptor=True
                )
                ret.append(
                    f"{dex_name} | {owner_text} | "
                    f"matched=({matched}) | occurrence={occurrence}"
                )
            return ret

        _KIND_ORDER = {"class": 0, "field": 1, "method": 2}
        grouped = defaultdict(set)
        # Aggregate mode collapses repeated targets per containing owner while
        # preserving deterministic owner/target ordering in the output.
        for i in range(len(mids)):
            midx = mids[i]
            if midx is None:
                continue
            idx = matched_idxs[i]
            if isinstance(midx, list):
                midxs = midx
            else:
                midxs = [midx]
            for mid in midxs:
                grouped[(_KIND_ORDER["method"], "method", mid)].add(idx)
        for owner_kind, owner_idx, idx in meta_hits:
            grouped[(_KIND_ORDER[owner_kind], owner_kind, owner_idx)].add(idx)

        ret = []
        for _, owner_kind, owner_idx in sorted(grouped):
            # Without descriptors several overloads print the same text;
            # list each distinct name once.
            names = dict.fromkeys(
                self._format_matched_name(
                    dex, find_type, idx, include_descriptor=signatures
                )
                for idx in sorted(grouped[(_KIND_ORDER[owner_kind], owner_kind, owner_idx)])
            )
            matched = "; ".join(names)
            owner_text = self._format_owner(
                dex, owner_kind, owner_idx, include_descriptor=signatures
            )
            ret.append(f"{dex_name} | {owner_text} | matched=({matched})")
        return ret
