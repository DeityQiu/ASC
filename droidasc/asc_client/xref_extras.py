"""Fast binary APK/DEX helpers for resource xrefs, JNI native symbols, and DEX patch offsets."""

from __future__ import annotations

import re
import struct
import zipfile
from typing import Dict, List, Optional, Set, Tuple

from droidasc.asc_client import manifest_handler, resources
from droidasc.asc_client.throws import _opcode_lengths
from droidasc.asc_core.utils.tinydex import DEX as TinyDEX, read_uleb128_fast

_U16 = struct.Struct("<H").unpack_from
_I16 = struct.Struct("<h").unpack_from
_U32 = struct.Struct("<I").unpack_from
_I32 = struct.Struct("<i").unpack_from
_CODE_HDR = struct.Struct("<HHHHII").unpack_from

_ACC_NATIVE = 0x0100

_ACCESS_METHOD_FLAGS = (
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0040, "bridge"),
    (0x0080, "varargs"),
    (0x0100, "native"),
    (0x0400, "abstract"),
    (0x0800, "strictfp"),
    (0x1000, "synthetic"),
    (0x10000, "constructor"),
    (0x20000, "declared-synchronized"),
)


def _format_method_access(flags: int) -> str:
    return " ".join(name for bit, name in _ACCESS_METHOD_FLAGS if flags & bit)


def list_apk_native_libraries(apk_path: str) -> Dict[str, List[str]]:
    """Return `{abi: [sorted .so filenames]}` from `lib/<abi>/*.so` entries in an APK."""
    if not zipfile.is_zipfile(apk_path):
        return {}
    by_abi: Dict[str, Set[str]] = {}
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for name in zf.namelist():
                if not (name.startswith("lib/") and name.endswith(".so")):
                    continue
                parts = name.split("/")
                if len(parts) == 3 and parts[1] and parts[2]:
                    by_abi.setdefault(parts[1], set()).add(parts[2])
    except (OSError, zipfile.BadZipFile):
        return {}
    return {abi: sorted(libs) for abi, libs in sorted(by_abi.items())}


def _jni_escape(text: str) -> str:
    out: List[str] = []
    for ch in text:
        code = ord(ch)
        if (48 <= code <= 57) or (65 <= code <= 90) or (97 <= code <= 122):
            out.append(ch)
        elif ch == "/":
            out.append("_")
        elif ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        else:
            raw_u16 = ch.encode("utf-16-le")
            for off in range(0, len(raw_u16), 2):
                unit = _U16(raw_u16, off)[0]
                out.append(f"_0{unit:04x}")
    return "".join(out)


def jni_mangle_method(class_desc: str, method_name: str, method_desc: str) -> Tuple[str, str]:
    """Compute JNI Specification Chapter 2 short and overloaded-long C export symbol names."""
    cls_internal = class_desc[1:-1] if (class_desc.startswith("L") and class_desc.endswith(";")) else class_desc
    short_sym = f"Java_{_jni_escape(cls_internal)}_{_jni_escape(method_name)}"
    close_paren = method_desc.find(")")
    args_desc = method_desc[1:close_paren] if (method_desc.startswith("(") and close_paren >= 1) else ""
    long_sym = f"{short_sym}__{_jni_escape(args_desc)}"
    return short_sym, long_sym


def locate_original_dex_methods(dex_buf, class_desc: str) -> Dict[Tuple[str, str], dict]:
    """Map `(method_name, method_desc)` to original `classesN.dex` `code_item` offsets."""
    mv = memoryview(dex_buf)
    tdex = TinyDEX.parse(mv)
    tcls = tdex.get_class(class_desc)
    if tcls is None:
        return {}
    found: Dict[Tuple[str, str], dict] = {}
    for m in tcls.methods:
        pr = m.prototype
        ps = "".join(pt.descriptor for pt in pr.parameters_type)
        rs = tdex.get_type(pr.return_type_idx).descriptor
        mdesc = f"({ps}){rs}"
        coff = m.code_offset
        if coff > 0 and coff + 16 <= len(mv):
            regs, ins_sz, outs_sz, tries_sz, dbg_off, insns_units = _CODE_HDR(mv, coff)
            found[(m.name, mdesc)] = {
                "code_item_offset": coff,
                "insns_offset": coff + 16,
                "insns_units": insns_units,
                "insns_byte_size": insns_units * 2,
                "registers": regs,
                "ins_size": ins_sz,
                "outs_size": outs_sz,
                "tries_size": tries_sz,
                "debug_info_offset": dbg_off,
            }
        else:
            found[(m.name, mdesc)] = {
                "code_item_offset": None,
                "insns_offset": None,
                "insns_units": 0,
                "insns_byte_size": 0,
                "outs_size": 0,
                "debug_info_offset": None,
            }
    return found


def scan_dex_native_methods(
    dex_name: str,
    dex_buf,
    class_name: Optional[str] = None,
    fuzzy_class: bool = False,
    value: Optional[str] = None,
    exact: bool = False,
    regex: bool = False,
) -> List[dict]:
    """Scan a DEX buffer for `ACC_NATIVE` methods and return JNI symbol metadata."""
    from droidasc.cli import _format_class_name

    mv = memoryview(dex_buf)
    tdex = TinyDEX.parse(mv, dex_name)
    cls_exact = None
    cls_sub = None
    if class_name:
        if fuzzy_class:
            cls_sub = class_name.strip().replace(".", "/").lower()
        else:
            cls_exact = _format_class_name(class_name)

    rx = re.compile(value) if (regex and value) else None
    val_clean = value.strip() if value else None

    hits: List[dict] = []
    for ci in range(tdex.header.classes[1]):
        cd = tdex.classes[ci]
        cdesc = cd.fullname
        if cls_exact and cdesc != cls_exact:
            continue
        if cls_sub and cls_sub not in cdesc.lower():
            continue
        if cd.class_data_off == 0:
            continue
        for m in cd.methods:
            if not (m.access_flags & _ACC_NATIVE):
                continue
            mname = m.name
            if val_clean:
                if rx is not None:
                    if not rx.search(mname):
                        continue
                elif exact:
                    if mname != val_clean:
                        continue
                else:
                    if val_clean not in mname:
                        continue
            pr = m.prototype
            ps = "".join(pt.descriptor for pt in pr.parameters_type)
            rs = tdex.get_type(pr.return_type_idx).descriptor
            mdesc = f"({ps}){rs}"
            short_sym, long_sym = jni_mangle_method(cdesc, mname, mdesc)
            hits.append(
                {
                    "dex_entry": dex_name,
                    "class_id": cdesc,
                    "owner": f"{cdesc}->{mname}{mdesc}",
                    "method_id": f"{cdesc}->{mname}{mdesc}",
                    "matched": mname,
                    "access": _format_method_access(m.access_flags),
                    "jni_short_symbol": short_sym,
                    "jni_long_symbol": long_sym,
                }
            )
    return hits


def resolve_resource_query(
    apk_path: str,
    value: str,
    exact: bool = False,
    regex: bool = False,
) -> Tuple[Dict[int, Optional[Tuple[str, str]]], List[dict]]:
    """Resolve a hex/decimal ID or `R.type.name` / `@type/name` / `name` query into 32-bit resource IDs."""
    if value is None or not str(value).strip():
        raise ValueError("find_xrefs(find_type='resource') requires a non-empty 'value' (e.g. '0x7f110024' or 'R.string.app_name').")
    raw = str(value).strip()
    table = resources.load(apk_path)

    # 1. Numeric resource ID (hex 0x... or decimal)
    if not regex:
        try:
            num = int(raw, 0) & 0xFFFFFFFF
        except ValueError:
            num = None
        if num is not None:
            found = table.name(num) if table is not None else None
            meta = {"id": f"0x{num:08x}"}
            if found is not None:
                meta["type"], meta["name"] = found[0], found[1]
            return {num: found}, [meta]

    if table is None:
        raise ValueError(
            f"Cannot resolve symbolic resource '{raw}': resources.arsc not found in input."
        )

    # 2. Symbolic forms: R.<type>.<name>, @<type>/<name>, ?<type>/<name>, <type>/<name>, or <name>
    req_type: Optional[str] = None
    name_pat = raw
    is_qualified = False
    if not regex:
        if raw.startswith("R.") and raw.count(".") >= 2:
            _, req_type, name_pat = raw.split(".", 2)
            is_qualified = True
        elif (raw.startswith("@") or raw.startswith("?")) and "/" in raw:
            t_part, name_pat = raw[1:].split("/", 1)
            if t_part.startswith("android:"):
                t_part = t_part[len("android:") :]
            req_type = t_part
            is_qualified = True
        elif "/" in raw:
            req_type, name_pat = raw.split("/", 1)
            is_qualified = True

    use_exact = exact or is_qualified
    rx = re.compile(name_pat) if regex else None
    needle_low = name_pat.lower()

    target_map: Dict[int, Optional[Tuple[str, str]]] = {}
    metas: List[dict] = []
    for num, kind, rname in table.entries():
        if req_type and kind != req_type:
            continue
        full_sym = f"{kind}/{rname}"
        if rx is not None:
            ok = bool(rx.search(rname) or rx.search(full_sym) or rx.search(f"R.{kind}.{rname}"))
        elif use_exact:
            ok = (rname == name_pat)
        else:
            ok = (needle_low in rname.lower())
        if ok:
            target_map[num] = (kind, rname)
            metas.append({"id": f"0x{num:08x}", "type": kind, "name": rname})

    return target_map, metas


def _format_res_matched(res_id: int, res_pair: Optional[Tuple[str, str]]) -> str:
    if res_pair:
        return f"0x{res_id:08x} (R.{res_pair[0]}.{res_pair[1]})"
    return f"0x{res_id:08x}"


def _scan_method_insns_for_ids(
    mv: memoryview,
    insns_off: int,
    insns_units: int,
    target_set: Set[int],
    fast_needles: Optional[Tuple[bytes, ...]],
) -> List[Tuple[int, int]]:
    """Return `[(code_unit_pc, matched_uint32), ...]` in a single method's bytecode."""
    byte_len = insns_units * 2
    end_off = insns_off + byte_len
    if end_off > len(mv) or byte_len <= 0:
        return []

    if fast_needles is not None:
        raw_slice = bytes(mv[insns_off:end_off])
        if not any(n in raw_slice for n in fast_needles):
            return []

    oplen = _opcode_lengths()
    hits: List[Tuple[int, int]] = []
    pos = insns_off
    while pos + 2 <= end_off:
        w0 = _U16(mv, pos)[0]
        op = w0 & 0xFF
        unit_pc = (pos - insns_off) >> 1
        if op == 0x00:
            if w0 == 0x0100 and pos + 8 <= end_off:
                sz = _U16(mv, pos + 2)[0]
                first_key = _I32(mv, pos + 4)[0]
                for i in range(sz):
                    val = (first_key + i) & 0xFFFFFFFF
                    if val in target_set:
                        hits.append((unit_pc, val))
                pos += (4 + sz * 2) * 2
                continue
            if w0 == 0x0200 and pos + 4 <= end_off:
                sz = _U16(mv, pos + 2)[0]
                if pos + 4 + sz * 8 <= end_off:
                    for i in range(sz):
                        val = _U32(mv, pos + 4 + i * 4)[0]
                        if val in target_set:
                            hits.append((unit_pc, val))
                pos += (2 + sz * 4) * 2
                continue
            if w0 == 0x0300 and pos + 8 <= end_off:
                ew = _U16(mv, pos + 2)[0]
                sz = _U32(mv, pos + 4)[0]
                if ew == 4 and pos + 8 + sz * 4 <= end_off:
                    for i in range(sz):
                        val = _U32(mv, pos + 8 + i * 4)[0]
                        if val in target_set:
                            hits.append((unit_pc, val))
                total_bytes = ew * sz
                pos += 8 + ((total_bytes + 1) & ~1)
                continue
            pos += 2
            continue

        step_units = oplen[op]
        if step_units <= 0:
            pos += 2
            continue

        if op == 0x14 and pos + 6 <= end_off:
            val = _U32(mv, pos + 2)[0]
            if val in target_set:
                hits.append((unit_pc, val))
        elif op == 0x15 and pos + 4 <= end_off:
            val = (_U16(mv, pos + 2)[0] << 16) & 0xFFFFFFFF
            if val in target_set:
                hits.append((unit_pc, val))
        elif op == 0x13 and pos + 4 <= end_off:
            val = _I16(mv, pos + 2)[0] & 0xFFFFFFFF
            if val in target_set:
                hits.append((unit_pc, val))
        elif op == 0x12:
            nib = (w0 >> 12) & 0xF
            val = (nib - 16 if nib >= 8 else nib) & 0xFFFFFFFF
            if val in target_set:
                hits.append((unit_pc, val))
        elif op == 0x17 and pos + 6 <= end_off:
            val = _I32(mv, pos + 2)[0] & 0xFFFFFFFF
            if val in target_set:
                hits.append((unit_pc, val))

        pos += step_units * 2
    return hits


def _read_encoded_int(mv: memoryview, pos: int, byte_count: int) -> int:
    raw = bytes(mv[pos : pos + byte_count])
    signed = int.from_bytes(raw, "little", signed=True)
    return signed & 0xFFFFFFFF


def _skip_or_collect_encoded_value(
    mv: memoryview, pos: int, target_set: Set[int], collected: List[int]
) -> int:
    hdr = mv[pos]
    pos += 1
    vtype = hdr & 0x1F
    varg = (hdr >> 5) & 0x7
    if vtype == 0x04:  # VALUE_INT
        n = varg + 1
        val = _read_encoded_int(mv, pos, n)
        if val in target_set:
            collected.append(val)
        return pos + n
    if vtype in (0x00, 0x02, 0x03, 0x06, 0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B):
        return pos + (1 if vtype == 0x00 else varg + 1)
    if vtype in (0x1E, 0x1F):
        return pos
    if vtype == 0x1C:  # VALUE_ARRAY
        arr_sz, c = read_uleb128_fast(mv, pos)
        pos += c
        for _ in range(arr_sz):
            pos = _skip_or_collect_encoded_value(mv, pos, target_set, collected)
        return pos
    if vtype == 0x1D:  # VALUE_ANNOTATION
        _t_idx, c = read_uleb128_fast(mv, pos)
        pos += c
        ann_sz, c = read_uleb128_fast(mv, pos)
        pos += c
        for _ in range(ann_sz):
            _name_idx, c = read_uleb128_fast(mv, pos)
            pos += c
            pos = _skip_or_collect_encoded_value(mv, pos, target_set, collected)
        return pos
    return pos


def _is_r_self_definition(class_desc: str, field_desc: str) -> bool:
    if field_desc != "I":
        return False
    inner = class_desc[1:-1] if (class_desc.startswith("L") and class_desc.endswith(";")) else class_desc
    base = inner.rsplit("/", 1)[-1]
    return base == "R" or base.startswith("R$")


def scan_dex_resource_refs(
    dex_name: str,
    dex_buf,
    target_map: Dict[int, Optional[Tuple[str, str]]],
) -> List[dict]:
    """Scan one DEX buffer for bytecode & static-initializer references to `target_map` resource IDs."""
    if not target_map:
        return []
    target_set = set(target_map.keys())
    fast_needles: Optional[Tuple[bytes, ...]] = None
    if len(target_set) <= 16 and all(v >= 0x00010000 for v in target_set):
        needles: List[bytes] = [b"\x00\x01"]  # packed-switch-payload
        for val in target_set:
            needles.append(val.to_bytes(4, "little"))
            if (val & 0xFFFF) == 0:
                needles.append(((val >> 16) & 0xFFFF).to_bytes(2, "little"))
        fast_needles = tuple(dict.fromkeys(needles))

    mv = memoryview(dex_buf)
    tdex = TinyDEX.parse(mv, dex_name)
    results: List[dict] = []

    for ci in range(tdex.header.classes[1]):
        cd = tdex.classes[ci]
        cdesc = cd.fullname
        # 1. Static field initializers (`static_values_off` at class_def_off + 28)
        static_off = _U32(mv, cd._class_def_off + 28)[0]
        if static_off > 0 and cd.class_data_off > 0:
            static_fields = [f for f in cd.fields if f.is_static]
            try:
                arr_sz, c = read_uleb128_fast(mv, static_off)
                pos = static_off + c
                for f_idx in range(min(arr_sz, len(static_fields))):
                    vals: List[int] = []
                    pos = _skip_or_collect_encoded_value(mv, pos, target_set, vals)
                    if vals:
                        sf = static_fields[f_idx]
                        fdesc = sf.type.descriptor
                        if _is_r_self_definition(cdesc, fdesc):
                            continue
                        owner = f"{cdesc}->{sf.name}:{fdesc}"
                        for occ, val in enumerate(vals):
                            rpair = target_map.get(val)
                            results.append(
                                {
                                    "dex_entry": dex_name,
                                    "kind": "dex_field",
                                    "owner": owner,
                                    "owner_kind": "field",
                                    "owner_class_id": cdesc,
                                    "resource_id": f"0x{val:08x}",
                                    "matched": _format_res_matched(val, rpair),
                                    "occurrence": occ,
                                }
                            )
            except (IndexError, ValueError, struct.error):
                pass

        if cd.class_data_off == 0:
            continue

        # 2. Method bytecodes
        for m in cd.methods:
            coff = m.code_offset
            if coff <= 0 or coff + 16 > len(mv):
                continue
            insns_units = _U32(mv, coff + 12)[0]
            mhits = _scan_method_insns_for_ids(mv, coff + 16, insns_units, target_set, fast_needles)
            if not mhits:
                continue
            pr = m.prototype
            ps = "".join(pt.descriptor for pt in pr.parameters_type)
            rs = tdex.get_type(pr.return_type_idx).descriptor
            owner = f"{cdesc}->{m.name}({ps}){rs}"
            occ_by_id: Dict[int, int] = {}
            for unit_pc, val in mhits:
                occ = occ_by_id.get(val, 0)
                occ_by_id[val] = occ + 1
                rpair = target_map.get(val)
                results.append(
                    {
                        "dex_entry": dex_name,
                        "kind": "dex_method",
                        "owner": owner,
                        "owner_kind": "method",
                        "owner_class_id": cdesc,
                        "code_unit": unit_pc,
                        "resource_id": f"0x{val:08x}",
                        "matched": _format_res_matched(val, rpair),
                        "occurrence": occ,
                    }
                )
    return results


def _scan_single_axml(
    file_path: str,
    raw: bytes,
    target_map: Dict[int, Optional[Tuple[str, str]]],
) -> List[dict]:
    if len(raw) < 16 or _U16(raw, 0)[0] != 0x0003:
        return []
    mv = memoryview(raw)
    hdr_size = _U16(mv, 2)[0]
    file_size = min(len(mv), _U32(mv, 4)[0])
    target_set = set(target_map.keys())

    spool: Optional[resources.StringPool] = None
    attr_res_map: List[int] = []
    hits: List[dict] = []
    occ_by_id: Dict[int, int] = {}

    pos = hdr_size
    while pos + 8 <= file_size:
        ctype = _U16(mv, pos)[0]
        chdr = _U16(mv, pos + 2)[0]
        csize = _U32(mv, pos + 4)[0]
        if csize < 8 or pos + csize > file_size:
            break
        if ctype == resources.RES_STRING_POOL and spool is None:
            try:
                spool = resources.StringPool(mv, pos)
            except Exception:
                spool = None
        elif ctype == 0x0180:  # RES_XML_RESOURCE_MAP_TYPE
            attr_res_map = [
                _U32(mv, off)[0] for off in range(pos + chdr, pos + csize - 3, 4)
            ]
        elif ctype == 0x0102 and pos + chdr + 20 <= pos + csize:  # RES_XML_START_ELEMENT_TYPE
            xml_line = _U32(mv, pos + 8)[0]
            ext = pos + chdr
            _ns_idx, elem_idx = struct.unpack_from("<ii", mv, ext)
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", mv, ext + 8)
            elem_name = spool.get(elem_idx) if (spool is not None and elem_idx >= 0) else None
            abase = ext + attr_start
            if attr_size >= 20:
                for i in range(attr_count):
                    aoff = abase + i * attr_size
                    if aoff + 20 > pos + csize:
                        break
                    _a_ns, a_name, _a_raw = struct.unpack_from("<iii", mv, aoff)
                    _tv_sz, _r0, tv_type, tv_data = struct.unpack_from("<HBBI", mv, aoff + 12)
                    attr_name = spool.get(a_name) if (spool is not None and a_name >= 0) else None

                    # Attribute resource ID itself (e.g. R.attr.*)
                    if 0 <= a_name < len(attr_res_map) and attr_res_map[a_name] in target_set:
                        rid = attr_res_map[a_name]
                        occ = occ_by_id.get(rid, 0)
                        occ_by_id[rid] = occ + 1
                        hits.append(
                            {
                                "dex_entry": file_path,
                                "kind": "xml",
                                "owner": f"{file_path}:<{elem_name or '?'}>",
                                "owner_kind": "xml",
                                "file_path": file_path,
                                "xml_line": xml_line,
                                "element": elem_name,
                                "attribute": attr_name,
                                "resource_id": f"0x{rid:08x}",
                                "matched": _format_res_matched(rid, target_map.get(rid)),
                                "occurrence": occ,
                            }
                        )

                    # Attribute value reference (@type/name or ?attr/name)
                    if tv_type in (0x01, 0x02, 0x07, 0x08) and tv_data in target_set:
                        occ = occ_by_id.get(tv_data, 0)
                        occ_by_id[tv_data] = occ + 1
                        hits.append(
                            {
                                "dex_entry": file_path,
                                "kind": "xml",
                                "owner": f"{file_path}:<{elem_name or '?'}>",
                                "owner_kind": "xml",
                                "file_path": file_path,
                                "xml_line": xml_line,
                                "element": elem_name,
                                "attribute": attr_name,
                                "resource_id": f"0x{tv_data:08x}",
                                "matched": _format_res_matched(tv_data, target_map.get(tv_data)),
                                "occurrence": occ,
                            }
                        )
        pos += csize
    return hits


def scan_apk_xml_resource_refs(
    apk_path: str,
    target_map: Dict[int, Optional[Tuple[str, str]]],
) -> List[dict]:
    """Scan `AndroidManifest.xml` and all `res/**/*.xml` binary AXML entries for `target_map` IDs."""
    if not target_map or not zipfile.is_zipfile(apk_path):
        return []
    hits: List[dict] = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            xml_names = [
                n
                for n in zf.namelist()
                if n == "AndroidManifest.xml" or (n.startswith("res/") and n.endswith(".xml"))
            ]
            for name in xml_names:
                try:
                    raw = zf.read(name)
                except Exception:
                    continue
                hits.extend(_scan_single_axml(name, raw, target_map))
    except (OSError, zipfile.BadZipFile):
        return []
    return hits


def attach_xml_source_line(apk_path: str, item: dict, table, xml_cache: Dict[str, List[str]]) -> None:
    """Populate `line` and `line_text` on an XML resource xref hit by decoding the XML once."""
    fpath = item.get("file_path")
    if not fpath:
        return
    lines = xml_cache.get(fpath)
    if lines is None:
        try:
            with zipfile.ZipFile(apk_path) as zf:
                raw = zf.read(fpath)
            decoded = manifest_handler.decode_xml(raw, table=table, pretty=True)
            lines = decoded.splitlines()
        except Exception:
            lines = []
        xml_cache[fpath] = lines
    if not lines:
        return

    rid_hex = item.get("resource_id", "")
    matched = item.get("matched", "")
    needles: List[str] = []
    if "(R." in matched and matched.endswith(")"):
        # "0x7f100137 (R.string.no_profile_selected)" -> "@string/no_profile_selected" and "?string/..."
        sym = matched.split("(R.", 1)[1][:-1]
        if "." in sym:
            rt, rn = sym.split(".", 1)
            needles.extend([f"@{rt}/{rn}", f"?{rt}/{rn}", f":{rn}="])
    if len(rid_hex) == 10:
        needles.append(rid_hex[2:].lower())
        needles.append(rid_hex[2:].upper())
    attr = item.get("attribute")
    elem = item.get("element")
    occ = item.get("occurrence", 0)
    cand_lines: List[int] = []
    elem_cand_lines: List[int] = []
    for idx, ln in enumerate(lines, 1):
        if any(n in ln for n in needles) or (attr and f":{attr}=" in ln and len(needles) == 0):
            cand_lines.append(idx)
            if elem and f"<{elem}" in ln:
                elem_cand_lines.append(idx)
    if cand_lines:
        if occ < len(cand_lines) and (not elem or f"<{elem}" in lines[cand_lines[occ] - 1]):
            chosen = cand_lines[occ]
        elif elem_cand_lines:
            chosen = elem_cand_lines[0]
        else:
            chosen = cand_lines[min(occ, len(cand_lines) - 1)]
        item["line"] = chosen
        item["line_text"] = lines[chosen - 1].strip()


_ID_ITEM = struct.Struct("<HHI")


def class_member_ids(dex_buf, class_desc: str, kind: str = "method") -> List[Tuple[str, str]]:
    """Every `(name, descriptor)` one DEX names on `class_desc` in its
    method_ids (or field_ids) table: members the class defines and members
    other code refers to (inherited or platform ones included)."""
    mv = memoryview(dex_buf)
    tdex = TinyDEX.parse(mv)
    try:
        wanted = [
            idx for idx in range(tdex.header.types[1])
            if tdex.get_type(idx).descriptor == class_desc
        ]
        if not wanted:
            return []
        wanted = set(wanted)
        off, size = tdex.header.methods if kind == "method" else tdex.header.fields
        found = []
        for idx, (class_idx, second, name_idx) in enumerate(
            _ID_ITEM.iter_unpack(mv[off : off + size * 8])
        ):
            if class_idx not in wanted:
                continue
            name = str(tdex.strings[name_idx])
            if kind == "method":
                proto = tdex.get_prototype(second)
                desc = "(%s)%s" % (
                    "".join(item.descriptor for item in proto.parameters_type),
                    tdex.get_type(proto.return_type_idx).descriptor,
                )
            else:
                desc = tdex.get_type(second).descriptor
            found.append((name, desc))
        return found
    finally:
        tdex.close()
