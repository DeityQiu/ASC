import mmap
import struct
import zlib


_U16_FROM = struct.Struct("<H").unpack_from
_U32_FROM = struct.Struct("<I").unpack_from
_CD_SIG = b"PK\x01\x02"
_LH_SIG = b"PK\x03\x04"
_EOCD_SIG = b"PK\x05\x06"
_ZIP64_LOCATOR_SIG = b"PK\x06\x07"
_ZIP64_EOCD_SIG = b"PK\x06\x06"
_U64_FROM = struct.Struct("<Q").unpack_from
_DEX_SUFFIX = b".dex"
_SLASH = ord("/")
_DEFLATE_CHUNK = 1 << 19


def _find_eocd(mm : mmap.mmap) -> int:
    # EOCD can only be followed by a 65535-byte ZIP comment and its 22-byte
    # fixed header, so searching the whole APK is unnecessary.
    search_start = max(0, len(mm) - 65536 - 22)
    return mm.rfind(_EOCD_SIG, search_start)


def _zip64_central_directory(mm, eocd_idx : int, cd_off : int, cd_size : int):
    # ZIP64: the 32-bit EOCD fields are saturated and the real values live in
    # the ZIP64 end-of-central-directory record, found through the locator
    # that sits right before the classic EOCD.
    locator = eocd_idx - 20
    if locator < 0 or mm[locator:locator + 4] != _ZIP64_LOCATOR_SIG:
        raise ValueError("ZIP64 locator not found")
    record = _U64_FROM(mm, locator + 8)[0]
    if mm[record:record + 4] != _ZIP64_EOCD_SIG:
        raise ValueError("ZIP64 end of central directory not found")
    return _U64_FROM(mm, record + 48)[0], _U64_FROM(mm, record + 40)[0]


_DEX_MAGIC = b"dex\n"
# local-header offset of the one entry a bare DEX file is
_WHOLE_FILE = -1


def is_dex(data) -> bool:
    return len(data) >= 8 and data[:4] == _DEX_MAGIC


def _parse_nested_dex_entries(mm : mmap.mmap):
    """
    The .dex files that are not at the top of the APK: `assets/x.dex` and
    the like, loaded by the app itself at run time. Their names carry the
    path. Costs a walk over the whole central directory, which the entries
    at the top are found without; and what is called .dex there need not be
    one (packers keep theirs encrypted), so readers check with is_dex.
    """
    if is_dex(mm):
        return []
    return [
        entry
        for name_bytes, entry in _iter_entries(mm)
        if name_bytes.endswith(_DEX_SUFFIX) and _SLASH in name_bytes
    ]


def _parse_cd_dex_entries(mm : mmap.mmap, nested : bool = False):
    """
    The DEX entries of an APK; of a bare .dex file, the file itself.
    nested: also those in subdirectories (_parse_nested_dex_entries).
    """
    if is_dex(mm):
        return [("classes.dex", len(mm), len(mm), _WHOLE_FILE, 0)]
    entries = _parse_top_dex_entries(mm)
    if nested:
        entries = entries + _parse_nested_dex_entries(mm)
    return entries


def _parse_top_dex_entries(mm : mmap.mmap):
    eocd_idx = _find_eocd(mm)
    if eocd_idx < 0:
        raise ValueError("EOCD not found")

    cd_size = _U32_FROM(mm, eocd_idx + 12)[0]
    cd_off = _U32_FROM(mm, eocd_idx + 16)[0]
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        cd_off, cd_size = _zip64_central_directory(mm, eocd_idx, cd_off, cd_size)
    cd_end = cd_off + cd_size
    entries = []
    seen_names = set()
    pos = cd_off

    # APKs normally name DEX files classes*.dex. Searching those bytes avoids
    # walking every resource entry in a large central directory.
    while True:
        pos = mm.find(b"classes", pos, cd_end)
        if pos < 0:
            break
        header_off = pos - 46
        pos += 7
        if header_off < cd_off or mm[header_off:header_off + 4] != _CD_SIG:
            continue

        name_len = _U16_FROM(mm, header_off + 28)[0]
        name_start = pos - 7
        name_end = name_start + name_len
        if name_end > cd_end:
            continue

        name_bytes = mm[name_start:name_end]
        if (
            not name_bytes.endswith(_DEX_SUFFIX)
            or _SLASH in name_bytes
            or name_bytes in seen_names
        ):
            continue

        seen_names.add(name_bytes)
        # name, uncompressed size, compressed size, local-header offset,
        # compression method. Keep this tuple compact: it crosses processes.
        entries.append((
            name_bytes.decode("utf-8", errors="ignore"),
            _U32_FROM(mm, header_off + 24)[0],
            _U32_FROM(mm, header_off + 20)[0],
            _U32_FROM(mm, header_off + 42)[0],
            _U16_FROM(mm, header_off + 10)[0],
        ))

    if entries:
        return entries

    # Fall back to a complete central-directory walk for valid but unusual ZIP
    # layouts where the name search cannot recover an entry header.
    ptr = cd_off
    while ptr + 46 <= cd_end:
        if mm[ptr:ptr + 4] != _CD_SIG:
            break

        name_len = _U16_FROM(mm, ptr + 28)[0]
        extra_len = _U16_FROM(mm, ptr + 30)[0]
        comment_len = _U16_FROM(mm, ptr + 32)[0]
        name_start = ptr + 46
        name_end = name_start + name_len
        name_bytes = mm[name_start:name_end]
        if name_bytes.endswith(_DEX_SUFFIX) and _SLASH not in name_bytes:
            entries.append((
                name_bytes.decode("utf-8", errors="ignore"),
                _U32_FROM(mm, ptr + 24)[0],
                _U32_FROM(mm, ptr + 20)[0],
                _U32_FROM(mm, ptr + 42)[0],
                _U16_FROM(mm, ptr + 10)[0],
            ))

        ptr = name_end + extra_len + comment_len

    return entries


def _parse_cd_dex_crcs(mm : mmap.mmap) -> dict:
    """Return ``{local_header_off: crc32_uint32}`` for top-level DEX entries from the ZIP central directory."""
    if is_dex(mm):
        return {}
    try:
        cd_off, cd_end = _central_directory(mm)
    except ValueError:
        return {}
    crcs = {}
    pos = cd_off
    while True:
        pos = mm.find(b"classes", pos, cd_end)
        if pos < 0:
            break
        header_off = pos - 46
        pos += 7
        if header_off < cd_off or mm[header_off:header_off + 4] != _CD_SIG:
            continue
        name_len = _U16_FROM(mm, header_off + 28)[0]
        name_start = header_off + 46
        name_end = name_start + name_len
        if name_end > cd_end:
            continue
        name_bytes = mm[name_start:name_end]
        if name_bytes.endswith(_DEX_SUFFIX) and _SLASH not in name_bytes:
            lh_off = _U32_FROM(mm, header_off + 42)[0]
            crcs[lh_off] = _U32_FROM(mm, header_off + 16)[0]
    if crcs:
        return crcs
    ptr = cd_off
    while ptr + 46 <= cd_end:
        if mm[ptr:ptr + 4] != _CD_SIG:
            break
        name_len = _U16_FROM(mm, ptr + 28)[0]
        extra_len = _U16_FROM(mm, ptr + 30)[0]
        comment_len = _U16_FROM(mm, ptr + 32)[0]
        name_end = ptr + 46 + name_len
        name_bytes = mm[ptr + 46:name_end]
        if name_bytes.endswith(_DEX_SUFFIX) and _SLASH not in name_bytes:
            crcs[_U32_FROM(mm, ptr + 42)[0]] = _U32_FROM(mm, ptr + 16)[0]
        ptr = name_end + extra_len + comment_len
    return crcs


def _central_directory(mm : mmap.mmap):
    eocd_idx = _find_eocd(mm)
    if eocd_idx < 0:
        raise ValueError("EOCD not found")
    cd_size = _U32_FROM(mm, eocd_idx + 12)[0]
    cd_off = _U32_FROM(mm, eocd_idx + 16)[0]
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        cd_off, cd_size = _zip64_central_directory(mm, eocd_idx, cd_off, cd_size)
    return cd_off, cd_off + cd_size


def _iter_entries(mm : mmap.mmap):
    """Every entry of the central directory: (name bytes, entry tuple)."""
    ptr, cd_end = _central_directory(mm)
    while ptr + 46 <= cd_end:
        if mm[ptr:ptr + 4] != _CD_SIG:
            break
        name_len = _U16_FROM(mm, ptr + 28)[0]
        extra_len = _U16_FROM(mm, ptr + 30)[0]
        comment_len = _U16_FROM(mm, ptr + 32)[0]
        name_end = ptr + 46 + name_len
        name_bytes = mm[ptr + 46:name_end]
        yield name_bytes, (
            name_bytes.decode("utf-8", errors="ignore"),
            _U32_FROM(mm, ptr + 24)[0],
            _U32_FROM(mm, ptr + 20)[0],
            _U32_FROM(mm, ptr + 42)[0],
            _U16_FROM(mm, ptr + 10)[0],
        )
        ptr = name_end + extra_len + comment_len


def _find_entry(mm : mmap.mmap, name : bytes):
    """The entry tuple of the file called name, or None."""
    for name_bytes, entry in _iter_entries(mm):
        if name_bytes == name:
            return entry
    return None


def _inflate_deflate_chunks(comp_view, stop_event):
    if stop_event is None:
        # A single call is about 4% faster when cancellation is unnecessary.
        return zlib.decompress(comp_view, -15)
    decomp = zlib.decompressobj(-15)
    out = bytearray()
    pos = 0
    total = len(comp_view)
    while pos < total:
        if stop_event.is_set():
            return None
        end = min(pos + _DEFLATE_CHUNK, total)
        out.extend(decomp.decompress(comp_view[pos:end]))
        pos = end
    out.extend(decomp.flush())
    if stop_event.is_set():
        return None
    return bytes(out)


def _inflate_dex(mm : mmap.mmap, entry, stop_event = None):
    _name, uncomp_size, comp_size, local_header_off, comp_method = entry
    if local_header_off == _WHOLE_FILE:
        return bytes(mm[:])
    if mm[local_header_off:local_header_off + 4] != _LH_SIG:
        raise ValueError("bad local header signature")

    name_len = _U16_FROM(mm, local_header_off + 26)[0]
    extra_len = _U16_FROM(mm, local_header_off + 28)[0]
    # File data starts after the variable local filename and extra fields, not
    # at the corresponding central-directory record.
    data_off = local_header_off + 30 + name_len + extra_len
    if comp_method == 8:
        comp_view = memoryview(mm)[data_off:data_off + comp_size]
        data = _inflate_deflate_chunks(comp_view, stop_event)
        if data is None:
            return None
    else:
        # Android only asks "is it DEFLATE?" and reads everything else as
        # stored, taking the length from the uncompressed size. Hardened APKs
        # rely on that: they write a bogus method (and compressed size) that
        # stricter tools reject while the device loads the file normally.
        size = comp_size if comp_method == 0 else (uncomp_size or comp_size)
        data = bytes(memoryview(mm)[data_off:data_off + size])

    if uncomp_size and len(data) != uncomp_size:
        raise ValueError(f"size mismatch: expect {uncomp_size}, got {len(data)}")
    return data
