import struct


_U32_FROM = struct.Struct("<I").unpack_from


def _skip_uleb128(buf, off : int) -> int:
    while buf[off] & 0x80:
        off += 1
    return off + 1


def _read_string_data_bytes(buf, str_off : int) -> bytes:
    # The leading uleb128 stores UTF-16 code-unit count, not byte length.
    # Reading to the terminating NUL is therefore required for MUTF-8.
    ptr = _skip_uleb128(buf, str_off)
    end = buf.find(b"\x00", ptr)
    if end < 0:
        raise ValueError("unterminated string_data_item")
    return buf[ptr:end]


def _find_type_idx(buf, target_bytes : bytes) -> int:
    if len(buf) < 0x70 or buf[:3] != b"dex":
        return -1

    string_ids_size = _U32_FROM(buf, 0x38)[0]
    string_ids_off = _U32_FROM(buf, 0x3C)[0]
    type_ids_size = _U32_FROM(buf, 0x40)[0]
    type_ids_off = _U32_FROM(buf, 0x44)[0]

    if string_ids_size == 0 or type_ids_size == 0:
        return -1
    if string_ids_off + string_ids_size * 4 > len(buf):
        raise ValueError("bad string_ids range")
    if type_ids_off + type_ids_size * 4 > len(buf):
        raise ValueError("bad type_ids range")

    left = 0
    right = type_ids_size - 1
    # type_ids follows string-id order. DEX MUTF-8 bytes preserve UTF-16
    # code-unit ordering, so compare encoded descriptors without decoding.
    while left <= right:
        mid = (left + right) >> 1
        str_idx = _U32_FROM(buf, type_ids_off + (mid << 2))[0]
        if str_idx >= string_ids_size:
            raise ValueError("bad type_id->string_idx")
        str_off = _U32_FROM(buf, string_ids_off + (str_idx << 2))[0]
        if str_off >= len(buf):
            raise ValueError("bad string_data_off")

        cls_bytes = _read_string_data_bytes(buf, str_off)
        if cls_bytes == target_bytes:
            return mid
        if cls_bytes < target_bytes:
            left = mid + 1
        else:
            right = mid - 1

    return -1


def _class_defs_contains_type_idx(buf, type_idx : int) -> bool:
    class_defs_size = _U32_FROM(buf, 0x60)[0]
    class_defs_off = _U32_FROM(buf, 0x64)[0]

    if class_defs_size == 0:
        return False

    class_defs_end = class_defs_off + (class_defs_size << 5)
    if class_defs_end > len(buf):
        raise ValueError("bad class_defs range")

    needle = type_idx.to_bytes(4, "little")
    pos = buf.find(needle, class_defs_off, class_defs_end)
    while pos != -1:
        # The same four bytes may occur in another class_def field. class_idx
        # is valid only at the first word of each 32-byte class_def_item.
        if ((pos - class_defs_off) & 0x1F) == 0:
            return True
        pos = buf.find(needle, pos + 1, class_defs_end)
    return False


def _dex_defines_class(buf, target_bytes : bytes) -> bool:
    type_idx = _find_type_idx(buf, target_bytes)
    if type_idx < 0:
        return False
    return _class_defs_contains_type_idx(buf, type_idx)


def _decode_name(raw_name : bytes) -> str:
    try:
        return raw_name.decode("utf-8")
    except UnicodeDecodeError:
        # Surrogate-pair MUTF-8 is invalid strict UTF-8. Import the fallback
        # only for such names so ordinary listclass startup stays cheap.
        from droidasc.asc_core.utils.tinydex import _decode_mutf8_fallback

        return _decode_mutf8_fallback(raw_name)


def list_dex_classes(buf, prefix : str = None, prefix_bytes : bytes = None):
    if len(buf) < 0x70 or buf[:3] != b"dex":
        raise ValueError("invalid DEX header")

    string_ids_size = _U32_FROM(buf, 0x38)[0]
    string_ids_off = _U32_FROM(buf, 0x3C)[0]
    type_ids_size = _U32_FROM(buf, 0x40)[0]
    type_ids_off = _U32_FROM(buf, 0x44)[0]
    class_defs_size = _U32_FROM(buf, 0x60)[0]
    class_defs_off = _U32_FROM(buf, 0x64)[0]

    if class_defs_size == 0:
        return []
    if string_ids_off + string_ids_size * 4 > len(buf):
        raise ValueError("bad string_ids range")
    if type_ids_off + type_ids_size * 4 > len(buf):
        raise ValueError("bad type_ids range")
    if class_defs_off + class_defs_size * 32 > len(buf):
        raise ValueError("bad class_defs range")

    names = []
    append = names.append
    class_defs_end = class_defs_off + class_defs_size * 32
    for class_def_off in range(class_defs_off, class_defs_end, 32):
        type_idx = _U32_FROM(buf, class_def_off)[0]
        if type_idx >= type_ids_size:
            raise ValueError("bad class_def->type_idx")
        string_idx = _U32_FROM(buf, type_ids_off + (type_idx << 2))[0]
        if string_idx >= string_ids_size:
            raise ValueError("bad type_id->string_idx")
        string_off = _U32_FROM(buf, string_ids_off + (string_idx << 2))[0]
        if string_off >= len(buf):
            raise ValueError("bad string_data_off")
        try:
            raw_name = _read_string_data_bytes(buf, string_off)
        except IndexError as error:
            raise ValueError("bad string_data_off") from error

        # ASCII prefixes can be rejected before decoding every class name.
        if prefix_bytes is not None:
            if raw_name.startswith(prefix_bytes):
                append(_decode_name(raw_name))
        else:
            name = _decode_name(raw_name)
            if prefix is None or name.startswith(prefix):
                append(name)
    return names


_ACC_ENUM = 0x4000


def enum_classes(buf) -> dict:
    """
    {class flagged as an enum: what it extends}, by descriptor.

    That is an enum, extending java.lang.Enum, and the body of a constant
    (`RED { ... }`): a class extending the enum. It is called `Color$1`,
    until an obfuscator calls it something else and leaves out what said
    where it was declared; what it extends is still there.
    """
    if len(buf) < 0x70 or buf[:3] != b"dex":
        return {}
    string_ids_off = _U32_FROM(buf, 0x3C)[0]
    type_ids_off = _U32_FROM(buf, 0x44)[0]
    class_defs_size = _U32_FROM(buf, 0x60)[0]
    class_defs_off = _U32_FROM(buf, 0x64)[0]

    def name(type_idx):
        string_idx = _U32_FROM(buf, type_ids_off + (type_idx << 2))[0]
        return _decode_name(
            _read_string_data_bytes(
                buf, _U32_FROM(buf, string_ids_off + (string_idx << 2))[0]
            )
        )

    found = {}
    try:
        for offset in range(class_defs_off, class_defs_off + class_defs_size * 32, 32):
            if _U32_FROM(buf, offset + 4)[0] & _ACC_ENUM:
                above = _U32_FROM(buf, offset + 8)[0]
                if above != 0xFFFFFFFF:
                    found[name(_U32_FROM(buf, offset)[0])] = name(above)
    except (IndexError, struct.error):
        return {}
    return found


def package_roots(buf, shown=None):
    """
    What the names of the classes of a DEX start with, as two sets: its
    outermost packages (`com` of `Lcom/example/Main;`), and the classes
    it has without a package (the outer one of a member class).
    shown(descriptor): what a class goes by where that is another name
    (a mapping file's), or None.
    """
    packages, classes = set(), set()
    for name in list_dex_classes(buf):
        if shown is not None:
            name = shown(name) or name
        cut = name.find("/")
        if cut > 0:
            packages.add(name[1:cut])
        else:
            cut = name.find("$")
            classes.add(name[1 : cut if cut > 0 else -1])
    return packages, classes


_PLATFORM_PREFIXES = (b"Ljava/", b"Ljavax/", b"Landroid/", b"Ldalvik/")


def class_table(buf, names=None):
    """
    ({class of the DEX: (superclass or None, interfaces, access flags)},
    {classes it names and does not have}), by descriptor; those of the
    platform are left out of the second.
    names: a dict the descriptors are taken from where it has them, so
    that the tables of several DEX files share them.
    """
    if len(buf) < 0x70 or buf[:3] != b"dex":
        return {}, set()
    if names is None:
        names = {}
    string_ids_off = _U32_FROM(buf, 0x3C)[0]
    type_ids_size = _U32_FROM(buf, 0x40)[0]
    type_ids_off = _U32_FROM(buf, 0x44)[0]
    class_defs_size = _U32_FROM(buf, 0x60)[0]
    class_defs_off = _U32_FROM(buf, 0x64)[0]
    types = [None] * type_ids_size
    named = set()
    for index in range(type_ids_size):
        string_idx = _U32_FROM(buf, type_ids_off + (index << 2))[0]
        raw = bytes(
            _read_string_data_bytes(
                buf, _U32_FROM(buf, string_ids_off + (string_idx << 2))[0]
            )
        )
        if raw[:1] != b"L":
            continue
        name = _decode_name(raw)
        name = types[index] = names.setdefault(name, name)
        if not raw.startswith(_PLATFORM_PREFIXES) or raw.startswith(
            (b"Landroid/support/", b"Landroid/arch/")
        ):
            named.add(name)
    unpack_u16 = struct.Struct("<H").unpack_from
    found = {}
    for offset in range(class_defs_off, class_defs_off + class_defs_size * 32, 32):
        name = types[_U32_FROM(buf, offset)[0]]
        above = _U32_FROM(buf, offset + 8)[0]
        listed = _U32_FROM(buf, offset + 12)[0]
        interfaces = ()
        if listed:
            interfaces = tuple(
                types[unpack_u16(buf, listed + 4 + 2 * position)[0]]
                for position in range(_U32_FROM(buf, listed)[0])
            )
        found[name] = (
            None if above == 0xFFFFFFFF else types[above],
            interfaces,
            _U32_FROM(buf, offset + 4)[0],
        )
        named.discard(name)
    return found, named


_U16_FROM = struct.Struct("<H").unpack_from
_INNER_CLASS_ANN = "Ldalvik/annotation/InnerClass;"
_ENCLOSING_CLASS_ANN = "Ldalvik/annotation/EnclosingClass;"
_ENCLOSING_METHOD_ANN = "Ldalvik/annotation/EnclosingMethod;"
_MEMBER_CLASSES_ANN = "Ldalvik/annotation/MemberClasses;"
_WANTED_INNER_ANNS = frozenset(
    (
        _INNER_CLASS_ANN,
        _ENCLOSING_CLASS_ANN,
        _ENCLOSING_METHOD_ANN,
        _MEMBER_CLASSES_ANN,
    )
)


def inner_class_info(buf):
    """
    Extract inner-class metadata from a DEX buffer:
      (enclosing, children, non_nested, excluded_pairs)
    - enclosing: {cls_desc: (outer_desc, simple_name)}
    - children: {outer_desc: [cls_desc, ...]}
    - non_nested: {cls_desc} definitively top-level despite '$' in name
    - excluded_pairs: {(cls_desc, candidate_outer_desc)} ruled out by
      @MemberClasses or differing .java/.kt SourceFile attributes
    """
    if len(buf) < 0x70 or buf[:3] != b"dex":
        return {}, {}, set(), set()

    from droidasc.asc_core.utils.dex_parser import parse_annotation_item
    from droidasc.asc_core.utils.leb128 import read_uleb128_fast

    buf_len = len(buf)
    string_ids_size = _U32_FROM(buf, 0x38)[0]
    string_ids_off = _U32_FROM(buf, 0x3C)[0]
    type_ids_size = _U32_FROM(buf, 0x40)[0]
    type_ids_off = _U32_FROM(buf, 0x44)[0]
    method_ids_size = _U32_FROM(buf, 0x58)[0]
    method_ids_off = _U32_FROM(buf, 0x5C)[0]
    class_defs_size = _U32_FROM(buf, 0x60)[0]
    class_defs_off = _U32_FROM(buf, 0x64)[0]

    str_cache = {}
    type_cache = {}

    def get_str(sidx):
        res = str_cache.get(sidx)
        if res is None:
            if sidx >= string_ids_size:
                return ""
            soff = _U32_FROM(buf, string_ids_off + (sidx << 2))[0]
            res = _decode_name(_read_string_data_bytes(buf, soff))
            str_cache[sidx] = res
        return res

    def get_type_desc(tidx):
        res = type_cache.get(tidx)
        if res is None:
            if tidx >= type_ids_size:
                return ""
            sidx = _U32_FROM(buf, type_ids_off + (tidx << 2))[0]
            res = get_str(sidx)
            type_cache[tidx] = res
        return res

    dummy = set()
    ann_cache = {}
    enclosing = {}
    children = {}
    member_classes = {}
    has_inner_meta = set()
    cls_flags = {}
    cls_source = {}
    seen_in_outer = set()

    try:
        end_off = class_defs_off + class_defs_size * 32
        for off in range(class_defs_off, end_off, 32):
            cidx = _U32_FROM(buf, off)[0]
            flags = _U32_FROM(buf, off + 4)[0]
            sidx = _U32_FROM(buf, off + 16)[0]
            ann_dir_off = _U32_FROM(buf, off + 20)[0]
            cname = get_type_desc(cidx)
            if not cname:
                continue
            cls_flags[cname] = flags
            cls_source[cname] = get_str(sidx) if sidx != 0xFFFFFFFF else None

            if not (0 < ann_dir_off + 4 <= buf_len):
                continue
            cls_ann_off = _U32_FROM(buf, ann_dir_off)[0]
            if not (0 < cls_ann_off + 4 <= buf_len):
                continue
            cnt = _U32_FROM(buf, cls_ann_off)[0]
            enc_desc = None
            from_method = False
            inner_name = None
            saw_inner = False
            for j in range(cnt):
                aoff = _U32_FROM(buf, cls_ann_off + 4 + (j << 2))[0]
                if not (0 < aoff < buf_len):
                    continue
                parsed = ann_cache.get(aoff)
                if parsed is None:
                    if aoff + 2 <= buf_len:
                        tidx, _ = read_uleb128_fast(buf, aoff + 1)
                        tdesc = get_type_desc(tidx)
                    else:
                        tdesc = ""
                    if tdesc in _WANTED_INNER_ANNS:
                        ann = parse_annotation_item(
                            buf, aoff, dummy, dummy, dummy, dummy
                        )["annotation"]
                        parsed = (tdesc, ann["elements"])
                    else:
                        parsed = ("", ())
                    ann_cache[aoff] = parsed
                tdesc, elems = parsed
                if tdesc == _INNER_CLASS_ANN:
                    saw_inner = True
                    for n_idx, ev in elems:
                        if get_str(n_idx) == "name":
                            inner_name = get_str(ev[-1]) if ev[0] == 0x17 else None
                elif tdesc == _ENCLOSING_CLASS_ANN:
                    saw_inner = True
                    for n_idx, ev in elems:
                        if get_str(n_idx) == "value" and ev[0] == 0x18:
                            enc_desc = get_type_desc(ev[-1])
                elif tdesc == _ENCLOSING_METHOD_ANN:
                    saw_inner = True
                    for n_idx, ev in elems:
                        if get_str(n_idx) == "value" and ev[0] == 0x1A:
                            midx = ev[-1]
                            if midx < method_ids_size:
                                mc_idx = _U16_FROM(buf, method_ids_off + (midx << 3))[0]
                                enc_desc = get_type_desc(mc_idx)
                                from_method = True
                elif tdesc == _MEMBER_CLASSES_ANN:
                    for n_idx, ev in elems:
                        if get_str(n_idx) == "value" and ev[0] == 0x1C:
                            members = frozenset(
                                get_type_desc(item[-1])
                                for item in ev[-1]
                                if item[0] == 0x18
                            )
                            member_classes[cname] = members

            if saw_inner:
                has_inner_meta.add(cname)
            if enc_desc and enc_desc != cname:
                simple = None
                if (
                    not from_method
                    and inner_name
                    and (enc_desc, inner_name) not in seen_in_outer
                ):
                    simple = inner_name
                if not simple:
                    prefix = enc_desc[:-1] + "$"
                    if cname.startswith(prefix) and cname[len(prefix) : -1]:
                        simple = cname[len(prefix) : -1]
                    else:
                        simple = inner_name or cname[max(1, cname.rfind("/") + 1) : -1]
                seen_in_outer.add((enc_desc, simple))
                enclosing[cname] = (enc_desc, simple)
                children.setdefault(enc_desc, []).append(cname)
    except Exception:
        return {}, {}, set(), set()

    non_nested = set()
    excluded_pairs = set()
    for cname, flags in cls_flags.items():
        if cname in has_inner_meta or (flags & 0x1000):
            continue
        start = max(1, cname.rfind("/") + 1)
        if "$" not in cname[start:-1]:
            continue
        short = cname[start:-1]
        sf = cls_source.get(cname)
        if sf in (short + ".java", short + ".kt"):
            non_nested.add(cname)
            continue
        sf_is_src = bool(sf and sf.endswith((".java", ".kt")))
        cut = cname.rfind("$")
        while cut > start:
            cand = cname[:cut] + ";"
            if cand in cls_flags:
                if cand in member_classes and cname not in member_classes[cand]:
                    excluded_pairs.add((cname, cand))
                elif sf_is_src:
                    cand_sf = cls_source.get(cand)
                    if cand_sf and cand_sf.endswith((".java", ".kt")) and cand_sf != sf:
                        excluded_pairs.add((cname, cand))
            cut = cname.rfind("$", start, cut)

    return enclosing, children, non_nested, excluded_pairs

