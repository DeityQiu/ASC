"""
User-private, non-executable disk cache for cross-DEX metadata (`siblings`, `throws`).

Security invariants:
1. Stored only under a user-private directory (`$DROIDASC_CACHE_DIR`, else
   `$XDG_CACHE_HOME/droidasc` or `~/.cache/droidasc` on POSIX, `%LOCALAPPDATA%\\droidasc\\cache`
   on Windows) created with mode `0700`; never in world-writable `/tmp`.
2. On POSIX, both the cache directory (`lstat`, rejecting symlinks) and every cache
   file (`O_NOFOLLOW` + `fstat`) must be owned by `os.getuid()` and have zero group/other
   permission bits (`0700` for directory, `0600` for files). Any mismatch falls back to
   in-memory recomputation.
3. Payloads are serialized strictly as zlib-compressed UTF-8 JSON (`json.loads` /
   `json.dumps` with bounded decompression size) — never `pickle` or `marshal`.
4. Cache keys incorporate the SHA-256 content hash of the Python modules that build the
   tables, so code edits invalidate stale entries automatically without manual version bumps.
"""

import hashlib
import json
import os
from pathlib import Path
import stat
import time
import zlib

CACHE_SCHEMA_VERSION = 2
DEFAULT_MAX_CACHE_MB = 256
_MAX_COMPRESSED_BYTES = 128 * 1024 * 1024
_MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024
_FILE_PREFIX = "asc-cache-"
_FILE_SUFFIX = ".json.zl"

_FORCE_DISABLED = False
_CODE_HASH_CACHE = {}

_CLIENT_DIR = Path(__file__).resolve().parent
_REPO_DIR = _CLIENT_DIR.parents[1]
_DEC_DIR = _REPO_DIR / "dadguard" / "decompiler"
_GATES_DIR = _REPO_DIR / "droidasc" / "gates"
_KIND_SOURCE_FILES = {
    "siblings": (
        _CLIENT_DIR / "disk_cache.py",
        _CLIENT_DIR / "siblings.py",
        _CLIENT_DIR / "throws.py",
        _CLIENT_DIR / "platform_api.py",
        _CLIENT_DIR / "constructions.py",
        _CLIENT_DIR / "dex_container.py",
        _CLIENT_DIR / "apk" / "dex_reader.py",
        _CLIENT_DIR / "apk" / "loader.py",
    ),
    "throws": (
        _CLIENT_DIR / "disk_cache.py",
        _CLIENT_DIR / "throws.py",
        _CLIENT_DIR / "platform_api.py",
        _CLIENT_DIR / "apk" / "dex_reader.py",
    ),
    "verify": (
        _CLIENT_DIR / "disk_cache.py",
        _REPO_DIR / "droidasc" / "mcp_server.py",
        _DEC_DIR / "decompile.py",
        _DEC_DIR / "writer.py",
        _DEC_DIR / "treewriter.py",
        _DEC_DIR / "sugar.py",
        _DEC_DIR / "consttype.py",
        _DEC_DIR / "regions.py",
        _DEC_DIR / "enums.py",
        _DEC_DIR / "signature.py",
        _DEC_DIR / "imports.py",
        _GATES_DIR / "__init__.py",
        _GATES_DIR / "semantic_stats.py",
        _GATES_DIR / "invoke_check.py",
        _GATES_DIR / "const_check.py",
        _GATES_DIR / "field_type_check.py",
        _GATES_DIR / "cfg_check.py",
        _GATES_DIR / "expr_check.py",
    ),
}


def set_enabled(enabled: bool) -> None:
    """Enable or disable the disk cache for this process and child workers."""
    global _FORCE_DISABLED
    _FORCE_DISABLED = not bool(enabled)
    if _FORCE_DISABLED:
        os.environ["DROIDASC_NO_CACHE"] = "1"
    else:
        os.environ.pop("DROIDASC_NO_CACHE", None)


def is_enabled() -> bool:
    """Return True when disk caching is active."""
    if _FORCE_DISABLED:
        return False
    flag = os.environ.get("DROIDASC_NO_CACHE", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return False
    return max_cache_bytes() > 0


def max_cache_bytes() -> int:
    """Return maximum total cache size in bytes (`DROIDASC_CACHE_MAX_MB`, default 256 MB)."""
    raw = os.environ.get("DROIDASC_CACHE_MAX_MB", "").strip()
    if not raw:
        return DEFAULT_MAX_CACHE_MB * 1024 * 1024
    try:
        mb = float(raw)
    except ValueError:
        return DEFAULT_MAX_CACHE_MB * 1024 * 1024
    if mb <= 0:
        return 0
    return int(mb * 1024 * 1024)


def get_cache_dir() -> Path:
    """Resolve the user-private cache directory path."""
    override = os.environ.get("DROIDASC_CACHE_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            return Path(local_app) / "droidasc" / "cache"
        return Path.home() / ".cache" / "droidasc"
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "droidasc"
    return Path.home() / ".cache" / "droidasc"


def code_hash(kind: str) -> str:
    """SHA-256 digest of the source modules generating `kind` tables (auto-rotates on edits)."""
    files = _KIND_SOURCE_FILES.get(kind, (_CLIENT_DIR / "disk_cache.py",))
    stat_sig = []
    for p in files:
        try:
            st = p.stat()
            stat_sig.append((str(p), st.st_mtime_ns, st.st_size))
        except OSError:
            stat_sig.append((str(p), -1, -1))
    sig_tup = tuple(stat_sig)
    cached = _CODE_HASH_CACHE.get(kind)
    if cached is not None and cached[0] == sig_tup:
        return cached[1]

    h = hashlib.sha256()
    h.update(f"schema={CACHE_SCHEMA_VERSION}:kind={kind}\n".encode("utf-8"))
    try:
        import droidasc

        ver = getattr(droidasc, "__version__", "")
        h.update(f"version={ver}\n".encode("utf-8"))
    except Exception:
        pass
    for p in files:
        h.update(p.name.encode("utf-8") + b"\0")
        try:
            h.update(p.read_bytes())
        except OSError:
            h.update(b"<missing>")
        h.update(b"\0")
    digest = h.hexdigest()[:32]
    _CODE_HASH_CACHE[kind] = (sig_tup, digest)
    return digest


def make_key(kind: str, fingerprint_data) -> str:
    """Build a collision-resistant SHA-256 cache key mixing `code_hash(kind)` and `fingerprint_data`."""
    h = hashlib.sha256()
    h.update(f"{CACHE_SCHEMA_VERSION}:{kind}:{code_hash(kind)}:".encode("utf-8"))
    h.update(
        json.dumps(fingerprint_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return h.hexdigest()[:32]


def _is_posix() -> bool:
    return os.name != "nt" and hasattr(os, "getuid")


def _ensure_secure_dir(create: bool) -> Path | None:
    """Return validated `0700` user-owned cache directory, or `None` if unsafe/unavailable."""
    cdir = get_cache_dir()
    try:
        if create:
            cdir.mkdir(parents=True, mode=0o700, exist_ok=True)
        st = os.lstat(cdir)
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode):
        # Reject symlinks, regular files, FIFOs, etc.
        return None
    if _is_posix():
        if st.st_uid != os.getuid():
            return None
        if (st.st_mode & 0o077) != 0:
            try:
                os.chmod(cdir, 0o700)
                st = os.lstat(cdir)
            except OSError:
                return None
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
                return None
    return cdir


def _entry_path(cdir: Path, kind: str, key_digest: str) -> Path:
    safe_kind = "".join(ch for ch in kind if ch.isalnum() or ch in ("_", "-"))
    safe_key = "".join(ch for ch in key_digest if ch.isalnum())
    return cdir / f"{_FILE_PREFIX}{safe_kind}-{safe_key}{_FILE_SUFFIX}"


def read_json(kind: str, key_digest: str):
    """Read and validate pure-data JSON payload for `(kind, key_digest)`, or `None` on miss/hazard."""
    if not is_enabled() or not key_digest:
        return None
    cdir = _ensure_secure_dir(create=False)
    if cdir is None:
        return None
    path = _entry_path(cdir, kind, key_digest)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None
        if _is_posix():
            if fst.st_uid != os.getuid():
                return None
            if (fst.st_mode & 0o077) != 0:
                return None
        if fst.st_size <= 0 or fst.st_size > _MAX_COMPRESSED_BYTES:
            return None
        chunks = []
        rem = fst.st_size
        while rem > 0:
            buf = os.read(fd, min(rem, 1 << 20))
            if not buf:
                break
            chunks.append(buf)
            rem -= len(buf)
        raw = b"".join(chunks)
    except OSError:
        return None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    try:
        decomp = zlib.decompressobj()
        text_bytes = decomp.decompress(raw, _MAX_DECOMPRESSED_BYTES)
        if decomp.unconsumed_tail:
            return None
        text_bytes += decomp.flush()
        if len(text_bytes) > _MAX_DECOMPRESSED_BYTES:
            return None
        envelope = json.loads(text_bytes.decode("utf-8"))
    except (zlib.error, UnicodeDecodeError, ValueError, TypeError):
        return None

    if not isinstance(envelope, dict):
        return None
    if (
        envelope.get("schema") != CACHE_SCHEMA_VERSION
        or envelope.get("kind") != kind
        or envelope.get("code_hash") != code_hash(kind)
        or envelope.get("key") != key_digest
        or "payload" not in envelope
    ):
        return None
    try:
        now = time.time()
        os.utime(path, (now, now))
    except OSError:
        pass
    return envelope["payload"]


def write_json(kind: str, key_digest: str, payload) -> bool:
    """Atomically write `payload` as `0600` compressed JSON and enforce `max_cache_bytes()`."""
    if not is_enabled() or not key_digest:
        return False
    budget = max_cache_bytes()
    if budget <= 0:
        return False
    cdir = _ensure_secure_dir(create=True)
    if cdir is None:
        return False
    try:
        envelope = {
            "schema": CACHE_SCHEMA_VERSION,
            "kind": kind,
            "code_hash": code_hash(kind),
            "key": key_digest,
            "payload": payload,
        }
        raw_json = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        compressed = zlib.compress(raw_json, level=1)
    except (TypeError, ValueError, zlib.error):
        return False
    if len(compressed) > min(budget, _MAX_COMPRESSED_BYTES):
        return False

    path = _entry_path(cdir, kind, key_digest)
    tmp_path = cdir / f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = -1
    try:
        fd = os.open(tmp_path, flags, 0o600)
        if _is_posix():
            os.fchmod(fd, 0o600)
        view = memoryview(compressed)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return False

    prune_cache(budget, _cdir=cdir)
    return True


def prune_cache(max_bytes: int | None = None, _cdir: Path | None = None) -> dict:
    """Evict oldest cache files when total size exceeds `max_bytes`."""
    budget = max_cache_bytes() if max_bytes is None else max_bytes
    cdir = _cdir or _ensure_secure_dir(create=False)
    if cdir is None:
        return {"removed_files": 0, "freed_bytes": 0, "remaining_bytes": 0}
    uid = os.getuid() if _is_posix() else None
    items = []
    total = 0
    try:
        for entry in os.scandir(cdir):
            name = entry.name
            if not (name.startswith(_FILE_PREFIX) and name.endswith(_FILE_SUFFIX)):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if uid is not None and st.st_uid != uid:
                continue
            total += st.st_size
            items.append((st.st_mtime_ns, name, entry.path, st.st_size))
    except OSError:
        return {"removed_files": 0, "freed_bytes": 0, "remaining_bytes": 0}

    removed = 0
    freed = 0
    if total > budget:
        items.sort(key=lambda t: (t[0], t[1]))
        for _mtime, _name, fpath, sz in items:
            if total <= budget:
                break
            try:
                os.unlink(fpath)
                total -= sz
                freed += sz
                removed += 1
            except OSError:
                continue
    return {"removed_files": removed, "freed_bytes": freed, "remaining_bytes": total}


def cache_status() -> dict:
    """Return current cache directory, enabled flag, file count, and byte usage."""
    cdir = get_cache_dir()
    secure = _ensure_secure_dir(create=False)
    files = 0
    total = 0
    if secure is not None:
        uid = os.getuid() if _is_posix() else None
        try:
            for entry in os.scandir(secure):
                if not (entry.name.startswith(_FILE_PREFIX) and entry.name.endswith(_FILE_SUFFIX)):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and (uid is None or st.st_uid == uid):
                    files += 1
                    total += st.st_size
        except OSError:
            pass
    return {
        "cache_dir": str(cdir),
        "enabled": is_enabled(),
        "max_bytes": max_cache_bytes(),
        "files": files,
        "total_bytes": total,
    }


def clear_cache() -> dict:
    """Remove all user-owned `asc-cache-*` files in `get_cache_dir()`."""
    cdir = _ensure_secure_dir(create=False)
    removed = 0
    freed = 0
    if cdir is not None:
        uid = os.getuid() if _is_posix() else None
        try:
            for entry in os.scandir(cdir):
                name = entry.name
                if not (
                    (name.startswith(_FILE_PREFIX) and name.endswith(_FILE_SUFFIX))
                    or (name.startswith("." + _FILE_PREFIX) and ".tmp." in name)
                ):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    if uid is not None and st.st_uid != uid:
                        continue
                    os.unlink(entry.path)
                    removed += 1
                    freed += st.st_size
                except OSError:
                    continue
        except OSError:
            pass
    return {
        "cache_dir": str(get_cache_dir()),
        "removed_files": removed,
        "freed_bytes": freed,
    }
