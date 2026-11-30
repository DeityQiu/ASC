"""
What else can be opened besides an APK.

An APK and a bare .dex file are read where they are (apk/loader.py). The
other formats are made into a plain APK-shaped zip first, once, in a cache
directory, and that is what the rest of the program opens:

* a bundle of APKs (.xapk, .apks, .apkm: a zip with base.apk and its
  splits): the DEX files of all of them, the manifest and resource table of
  the base;
* Java class files (.jar, .aar, .class): converted with d8, if there is one.

`prepare(path)` gives the path to open. For an APK that is the path itself,
after looking at four bytes and the file name.
"""

import os

# (hashlib, zipfile and the rest are imported where a conversion needs
# them: this module is on the start-up path of every command)

from droidasc.asc_client.apk.loader import (
    _inflate_dex,
    _iter_entries,
    _parse_top_dex_entries,
    is_dex,
)

_CLASS_MAGIC = b"\xca\xfe\xba\xbe"
_KEPT = ("AndroidManifest.xml", "resources.arsc")


class UnsupportedInput(ValueError):
    pass


def _cache_path(path : str, suffix : str) -> str:
    import hashlib
    import tempfile

    stat = os.stat(path)
    key = "%s|%d|%d" % (os.path.abspath(path), stat.st_size, stat.st_mtime_ns)
    name = hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:20]
    directory = os.environ.get("DROIDASC_CACHE") or os.path.join(
        tempfile.gettempdir(), "droidasc-cache"
    )
    os.makedirs(directory, exist_ok=True)
    return os.path.join(directory, name + suffix)


def _dex_name(number : int) -> str:
    return "classes.dex" if number == 1 else "classes%d.dex" % number


def _write_apk(target : str, dex_files, extras) -> str:
    """dex_files: [bytes]; extras: {name: bytes}. Stored, so opening it
    again costs nothing."""
    import zipfile

    temporary = "%s.%d.tmp" % (target, os.getpid())
    with zipfile.ZipFile(temporary, "w", zipfile.ZIP_STORED) as out:
        for number, data in enumerate(dex_files, 1):
            out.writestr(_dex_name(number), data)
        for name, data in extras.items():
            out.writestr(name, data)
    os.replace(temporary, target)
    return target


def _from_bundle(path : str, mm, apk_entries) -> str:
    target = _cache_path(path, ".bundle.apk")
    if os.path.exists(target):
        return target
    inner = []
    for entry in apk_entries:
        data = _inflate_dex(mm, entry)
        try:
            dex = _parse_top_dex_entries(data)
        except ValueError:
            continue
        inner.append((entry[0], data, dex))
    # the base first: it has the manifest and the code; splits have
    # resources and native libraries, sometimes code
    inner.sort(
        key=lambda item: (
            os.path.basename(item[0]) != "base.apk",
            -sum(entry[1] for entry in item[2]),
            item[0],
        )
    )
    dex_files, extras = [], {}
    for name, data, dex in inner:
        for entry in sorted(dex, key=lambda entry: (len(entry[0]), entry[0])):
            dex_files.append(_inflate_dex(data, entry))
        for wanted in _KEPT:
            if wanted not in extras:
                for name_bytes, entry in _iter_entries(data):
                    if name_bytes == wanted.encode("ascii"):
                        extras[wanted] = _inflate_dex(data, entry)
                        break
    if not dex_files:
        raise UnsupportedInput("no DEX file in any APK of %s" % path)
    return _write_apk(target, dex_files, extras)


def _d8_command():
    """The command line that runs d8, or None."""
    import shutil

    explicit = os.environ.get("D8")
    if explicit:
        return [explicit]
    found = shutil.which("d8")
    if found:
        return [found]
    jar = os.environ.get("R8_JAR")
    java = shutil.which("java")
    home = os.environ.get("JAVA_HOME")
    if home and os.path.exists(os.path.join(home, "bin", "java")):
        java = os.path.join(home, "bin", "java")
    if jar and os.path.isfile(jar) and java:
        return [java, "-cp", jar, "com.android.tools.r8.D8"]
    for root in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")):
        tools = os.path.join(root, "build-tools") if root else None
        if tools and os.path.isdir(tools):
            for version in sorted(os.listdir(tools), reverse=True):
                candidate = os.path.join(tools, version, "d8")
                if os.path.exists(candidate):
                    return [candidate]
    return None


def _from_classes(path : str, class_input : str) -> str:
    target = _cache_path(path, ".classes.apk")
    if os.path.exists(target):
        return target
    command = _d8_command()
    if command is None:
        raise UnsupportedInput(
            "%s holds Java class files, which have to be converted to DEX first. "
            "No d8 was found: put it on PATH, or set D8 to it, or R8_JAR to an "
            "r8.jar (with java on PATH), or ANDROID_HOME to an SDK." % path
        )
    import subprocess
    import tempfile

    with tempfile.TemporaryDirectory() as work:
        # (API 26 has everything class files use natively: nothing is
        # desugared, the code stays as javac wrote it)
        result = subprocess.run(
            command + ["--release", "--min-api", "26", "--output", work, class_input],
            capture_output=True, text=True,
        )
        produced = sorted(
            (name for name in os.listdir(work) if name.endswith(".dex")),
            key=lambda name: (len(name), name),
        )
        if result.returncode != 0 or not produced:
            # (what it says, without the stack trace)
            said = [
                line.strip()
                for line in (result.stderr or "").splitlines()
                if line.strip() and not line.strip().startswith(("at ", "..."))
            ]
            raise UnsupportedInput(
                "d8 could not convert %s: %s" % (path, " | ".join(said[-3:])[:600])
            )
        dex_files = []
        for name in produced:
            with open(os.path.join(work, name), "rb") as fp:
                dex_files.append(fp.read())
    return _write_apk(target, dex_files, {})


# {the file that is opened: the input it was made from}
_origins = {}


def original_of(path : str) -> str:
    """The input a prepared file stands for (itself, if it is the input):
    what a project file is kept next to."""
    return _origins.get(path, path)


def prepare(path : str) -> str:
    """The file to open for path (see the module text)."""
    prepared = _prepare(path)
    if prepared != path:
        _origins[prepared] = path
    return prepared


def _prepare(path : str) -> str:
    with open(path, "rb") as fp:
        head = fp.read(8)
    if is_dex(head):
        return path
    if head[:4] == _CLASS_MAGIC:
        return _from_classes(path, path)
    if head[:2] != b"PK" or path.lower().endswith(".apk"):
        return path

    import mmap

    with open(path, "rb") as fp:
        mm = mmap.mmap(fp.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            try:
                if _parse_top_dex_entries(mm):
                    return path  # an APK under another name
                names = list(_iter_entries(mm))
            except ValueError:
                return path
            apks = [entry for name, entry in names if name.lower().endswith(b".apk")]
            if apks:
                return _from_bundle(path, mm, apks)
            if any(name == b"classes.jar" for name, _ in names):
                # an .aar: the code is the jar inside
                import tempfile

                with tempfile.TemporaryDirectory() as work:
                    jar = os.path.join(work, "classes.jar")
                    entry = next(entry for name, entry in names if name == b"classes.jar")
                    with open(jar, "wb") as out:
                        out.write(_inflate_dex(mm, entry))
                    return _from_classes(path, jar)
            if any(name.endswith(b".class") for name, _ in names):
                return _from_classes(path, path)
        finally:
            mm.close()
    return path
