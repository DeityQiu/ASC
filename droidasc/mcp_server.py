"""Agent-facing structured query engine and headless stdio MCP server for Droid ASC."""

import bisect
from collections import Counter, OrderedDict
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile


_ASC_COMMENT_RE = re.compile(
    r"(//\s*ASC:[^\n]*|/\*\s*(?:ASC:|not in the DEX:|by the constructor of )[\s\S]*?\*/)"
)
_JAVAC_ERR_RE = re.compile(r"^(.+?\.java):(\d+):\s+error:\s+(.+)$", re.M)
_DECLARED_TYPE_RE = re.compile(
    r"(?m)^\s*(?:public\s+|protected\s+|private\s+|abstract\s+|final\s+|static\s+|strictfp\s+)*"
    r"(?:class|interface|@interface|enum)\s+([A-Za-z_$][\w$]*)\b"
)
_LIBRARY_PREFIXES = (
    "android.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "java.",
    "javax.",
    "dalvik.",
    "com.google.",
    "org.jetbrains.",
    "org.intellij.",
    "org.apache.",
    "org.slf4j.",
    "org.chromium.",
    "org.bouncycastle.",
    "org.conscrypt.",
    "okhttp3.",
    "okio.",
    "retrofit2.",
    "io.reactivex.",
    "io.grpc.",
    "io.netty.",
    "io.flutter.",
    "com.squareup.",
    "com.fasterxml.",
    "com.bumptech.glide.",
    "com.airbnb.lottie.",
)


def _format_class_descriptor(name: str) -> str:
    if not name:
        raise ValueError("Class name cannot be empty")
    name = name.strip()
    if name.startswith("L") and name.endswith(";"):
        return name.replace(".", "/")
    name = name.replace(".", "/")
    if not name.startswith("L"):
        name = "L" + name
    if not name.endswith(";"):
        name = name + ";"
    return name


def _confidence_of(text: str, compile_info: dict = None) -> dict:
    markers = [m.group(0).strip() for m in _ASC_COMMENT_RE.finditer(text)]
    decompiled_cleanly = (
        "// ASC: decompile failed" not in text
        and "// ASC: class failed:" not in text
    )
    is_missing_abstract_stub = (
        "/* not in the DEX: the class has no code for this method" in text
    )
    is_state_machine = (
        "// ASC: control flow no Java statement can say, written as a state machine"
        in text
    )
    is_partial_state_machine = (
        "// ASC: a loop here is entered at several places" in text
    )
    has_overbroad_try = (
        "// ASC: a try block here also covers code the bytecode does not protect"
        in text
    )
    has_unstructured_locks = (
        "// monitor-enter(" in text or "// monitor-exit(" in text
    )
    has_pre_super_statements = (
        "// ASC: bytecode runs statement(s) before " in text
    )
    has_asc_synthetic = bool(
        markers
        or has_unstructured_locks
        or "asc_rethrow(" in text
        or "AscThrows.<" in text
        or "AscCmp.cmp" in text
        or "class AscCmp" in text
        or "AscClass.of(" in text
        or "class AscClass" in text
        or "asc_unnamed." in text
        or "class AscStatic " in text
        or "asc_end: {" in text
    )
    conf = {
        "decompiled_cleanly": decompiled_cleanly,
        "is_missing_abstract_stub": is_missing_abstract_stub,
        "has_asc_synthetic": has_asc_synthetic,
        "is_state_machine": is_state_machine,
        "is_partial_state_machine": is_partial_state_machine,
        "has_overbroad_try": has_overbroad_try,
        "has_unstructured_locks": has_unstructured_locks,
        "has_pre_super_statements": has_pre_super_statements,
        "compile_status": "not_checked",
        "gate_status": "not_checked",
        "has_gate_shifts": None,
        "asc_markers": list(dict.fromkeys(markers)),
    }
    if compile_info is not None:
        conf["compile_status"] = compile_info["status"]
        conf["compile_diagnostics"] = compile_info["diagnostics"]
        if "gate_status" in compile_info:
            conf["gate_status"] = compile_info["gate_status"]
            conf["has_gate_shifts"] = compile_info.get("has_gate_shifts")
            if "gate_shifts" in compile_info:
                conf["gate_shifts"] = compile_info["gate_shifts"]
    return conf


def _decode_bridge_forward_target(dex, dm) -> tuple:
    """Inspect a DEX method's raw instructions and return `(invoke_op, target_method_id)` for its primary call."""
    import struct
    from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes

    off = getattr(dm, "_code_off", 0) or 0
    buf = dex.buf
    if off <= 0 or off + 16 > len(buf):
        return None, None
    insns_size = struct.unpack_from("<I", buf, off + 12)[0]
    pos = off + 16
    end = min(len(buf), pos + insns_size * 2)
    calls = []
    while pos + 2 <= end:
        op = buf[pos]
        if op == 0x00 and buf[pos + 1] in (1, 2, 3) and pos + 4 <= end:
            kind = buf[pos + 1]
            cnt = struct.unpack_from("<H", buf, pos + 2)[0]
            if kind == 1:
                units = cnt * 2 + 4
            elif kind == 2:
                units = cnt * 4 + 2
            else:
                w = struct.unpack_from("<H", buf, pos + 2)[0]
                sz = struct.unpack_from("<I", buf, pos + 4)[0] if pos + 8 <= end else 0
                units = (w * sz + 1) // 2 + 4
            pos += max(2, units * 2)
            continue
        if op in (0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78) and pos + 4 <= end:
            midx = struct.unpack_from("<H", buf, pos + 2)[0]
            try:
                tm = dex.get_method(midx)
                tpr = tm.prototype
                tp_s = "".join(pt.descriptor for pt in tpr.parameters_type)
                tr_s = dex.get_type(tpr.return_type_idx).descriptor
                calls.append((op, f"{tm.cls.fullname}->{tm.name}({tp_s}){tr_s}"))
            except Exception:
                pass
        known = dvm_opcodes.get(op)
        pos += (known.oplen if known is not None else 1) * 2
    if not calls:
        return None, None
    for op, tid in calls:
        if not tid.endswith(";-><init>()V"):
            return op, tid
    return calls[-1]


def _collect_omitted_dex_methods(asc_handler, dex_buf: bytes, top_desc: str, emitted_methods: list) -> list:
    """Return metadata entries for DEX synthetic/bridge methods omitted from rendered Java source."""
    try:
        dex, _ = asc_handler._ref_manager(dex_buf)
    except Exception:
        return []
    emitted_ids = {m["method_id"] for m in emitted_methods}
    emitted_owners = {m["class_id"] for m in emitted_methods} | {top_desc}

    unit_classes = [top_desc]
    try:
        for cand in asc_handler._classes_with_prefix(dex_buf, top_desc[:-1] + "$"):
            if cand not in unit_classes and asc_handler.member_owner(dex_buf, cand) == top_desc:
                unit_classes.append(cand)
        _, bodies, _ = asc_handler._enum_bodies(dex_buf)
        for cand in bodies.get(top_desc, ()):
            if cand not in unit_classes:
                unit_classes.append(cand)
    except Exception:
        pass

    omitted = []
    for c_desc in unit_classes:
        dcls = dex.get_class(c_desc)
        if dcls is None:
            continue
        inlined_owner = c_desc != top_desc and c_desc not in emitted_owners
        for dm in dcls.methods:
            d_name = dm.name
            pr = dex.get_prototype(dm.proto_idx)
            p_str = "".join(p.descriptor for p in pr.parameters_type)
            r_str = dex.get_type(pr.return_type_idx).descriptor
            d_desc = f"({p_str}){r_str}"
            mid = f"{c_desc}->{d_name}{d_desc}"
            if mid in emitted_ids:
                continue
            flags = dm.access_flags
            is_bridge = bool(flags & 0x0040)
            is_synthetic = bool(flags & 0x1000)
            inv_op, forwards_to = _decode_bridge_forward_target(dex, dm)
            if inlined_owner:
                reason = "inlined_anonymous_or_lambda"
            elif inv_op in (0x6F, 0x75) and (is_bridge or is_synthetic):
                reason = "redundant_default_interface_bridge"
            elif is_bridge:
                reason = "synthetic_erasure_bridge"
            else:
                reason = "synthetic_omitted"
            marker = f"// ASC: omitted {reason} {mid}" + (
                f" -> forwards to {forwards_to}" if forwards_to else ""
            )
            conf = _confidence_of(marker)
            conf["omitted_in_source"] = True
            conf["omitted_reason"] = reason
            conf["forwards_to"] = forwards_to
            omitted.append(
                {
                    "method_id": mid,
                    "class_id": c_desc,
                    "dex_name": d_name,
                    "java_name": d_name,
                    "descriptor": d_desc,
                    "omitted_in_source": True,
                    "omitted_reason": reason,
                    "is_bridge": is_bridge,
                    "is_synthetic": is_synthetic,
                    "forwards_to": forwards_to,
                    "start_line": None,
                    "end_line": None,
                    "line_count": 0,
                    "char_start": None,
                    "char_end": None,
                    "source": marker + "\n",
                    "confidence": conf,
                    "callees": [forwards_to] if forwards_to else [],
                    "fields": [],
                    "strings": [],
                }
            )
    return omitted


def _find_javac() -> str:
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        cand = os.path.join(java_home, "bin", "javac")
        if os.path.isfile(cand):
            return cand
    return shutil.which("javac")


def _run_class_gates(apk_path: str, dex_entry: str, class_desc: str, out_dir: Path, full_cp: str) -> dict:
    """Run all 9 bytecode + static CFG equivalence gates against `out_dir` for `class_desc`."""
    try:
        import tests.java_cfg_check as cfg_mod
        import tests.java_const_check as cc
        import tests.java_field_type_check as ft
        import tests.java_invoke_check as ic
    except Exception:
        return {"gate_status": "gate_checker_unavailable", "has_gate_shifts": None}

    dex_arg = dex_entry or "all"
    model = ic._load_dex_model(apk_path, dex_arg)
    try:
        prefix = class_desc[:-1] + "$"
        sub_records = {
            d: rec
            for d, rec in model["cls_records"].items()
            if d == class_desc or d.startswith(prefix)
        }
        sub_model = dict(model, cls_records=sub_records)
        inv = ic.compare_invokes(sub_model, out_dir, classpath=full_cp)
        cst = cc.compare_consts(sub_model, out_dir, classpath=full_cp)
        ftc = ft.compare_fields_and_types(sub_model, out_dir, classpath=full_cp)
        cfg = cfg_mod.compare_cfg(sub_model, out_dir, classpath=full_cp)
    finally:
        ic._reset_util_hooks()

    buckets = {
        "overload": inv["overload_shifts"],
        "order": inv["order_shifts"],
        "const": cst["const_shifts"],
        "field_const": cst["field_const_shifts"],
        "field": ftc["field_shifts"],
        "type": ftc["type_shifts"],
        "cond": cfg["cond_shifts"],
        "switch": cfg["switch_shifts"],
        "loop": cfg["loop_shifts"],
        "path": cfg["path_shifts"],
    }
    counts = {k: len(v) for k, v in buckets.items()}
    per_method = {}
    for k, items in buckets.items():
        if k == "field_const":
            continue
        for entry in items:
            if isinstance(entry, (tuple, list)) and len(entry) >= 3:
                mkey = (entry[1], entry[2])
                per_method.setdefault(mkey, Counter())[k] += 1

    has_shifts = any(c > 0 for c in counts.values())
    return {
        "gate_status": "shifts_detected" if has_shifts else "verified_zero_shifts",
        "has_gate_shifts": has_shifts,
        "gate_compared_methods": inv["stats"]["compared_methods"],
        "gate_shifts": counts,
        "per_method_shifts": {mk: dict(cnt) for mk, cnt in per_method.items()},
    }


def _verify_java_compile(
    full_source: str,
    line_range: tuple = None,
    apk_path: str = None,
    dex_entry: str = None,
    class_desc: str = None,
    stubs_cache: dict = None,
) -> dict:
    """Run `javac` on `full_source` (generating `.class` + running 9 equivalence gates if classpath available, else `PARSE`)."""
    compiler = _find_javac()
    if not compiler:
        return {
            "status": "javac_unavailable",
            "diagnostics": [],
            "gate_status": "compile_unavailable",
            "has_gate_shifts": None,
        }

    src_to_compile = full_source
    try:
        from tests.java_semantic_stats import rewrite_nested

        src_to_compile = rewrite_nested(full_source)
    except Exception:
        pass

    pkg_match = re.search(r"(?m)^\s*package\s+([A-Za-z0-9_.$]+)\s*;", src_to_compile)
    pkg_rel = pkg_match.group(1).replace(".", "/") if pkg_match else ""
    cls_match = _DECLARED_TYPE_RE.search(src_to_compile)
    short_name = cls_match.group(1) if cls_match else "Decompiled"

    cp = os.environ.get("ASC_CLASSPATH") or os.environ.get("CP")
    # For self-contained pure-Java classes (e.g. corpus.dex), even without ASC_CLASSPATH we can try standard JDK compilation!
    try_full_compile = bool(cp or apk_path)
    with tempfile.TemporaryDirectory() as tmp:
        src_path = Path(tmp) / pkg_rel / f"{short_name}.java"
        out_dir = Path(tmp) / "out"
        src_path.parent.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        src_path.write_text(src_to_compile, encoding="utf-8")

        base_cmd = [
            compiler,
            "-J-Duser.language=en",
            "-proc:none",
            "-implicit:none",
            "-nowarn",
            "-encoding",
            "UTF-8",
            "-d",
            str(out_dir),
        ]
        effective_cp = cp or ""
        if try_full_compile:
            cmd = list(base_cmd)
            if effective_cp:
                cmd += ["-cp", effective_cp]
            cmd.append(str(src_path))
            ok_label, err_label = "compiled_ok", "compile_error"
        else:
            cmd = base_cmd + [
                "--should-stop=ifError=PARSE",
                "--should-stop=ifNoError=PARSE",
                str(src_path),
            ]
            ok_label, err_label = "syntax_ok", "syntax_error"

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except Exception as exc:
            return {
                "status": "compile_check_failed",
                "diagnostics": [{"line": 0, "message": str(exc)}],
                "gate_status": "compile_failed",
                "has_gate_shifts": None,
            }

        # Fallback: if sibling APK symbols were needed, lazily build/reuse DEX stubs.jar once for this session
        if try_full_compile and proc.returncode != 0 and apk_path:
            try:
                import tests.java_invoke_check as ic

                cache = stubs_cache if stubs_cache is not None else {}
                stubs_jar = cache.get("jar")
                if not stubs_jar or not os.path.isfile(stubs_jar):
                    stub_dir = tempfile.mkdtemp(prefix="asc_mcp_stubs_")
                    stubs_jar = os.path.join(stub_dir, "stubs.jar")
                    m_all = ic._load_dex_model(apk_path, dex_entry or "all")
                    try:
                        ic.build_stubs(m_all, Path(stubs_jar))
                    finally:
                        ic._reset_util_hooks()
                    cache["jar"] = stubs_jar
                effective_cp = f"{effective_cp}:{stubs_jar}" if effective_cp else stubs_jar
                shutil.rmtree(out_dir, ignore_errors=True)
                out_dir.mkdir(parents=True, exist_ok=True)
                proc = subprocess.run(
                    base_cmd + ["-cp", effective_cp, str(src_path)],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
            except Exception:
                pass

        # If no ASC_CLASSPATH was set and full compile hit missing Android SDK types, fall back cleanly to PARSE check
        if not cp and try_full_compile and proc.returncode != 0:
            p_parse = subprocess.run(
                base_cmd
                + [
                    "--should-stop=ifError=PARSE",
                    "--should-stop=ifNoError=PARSE",
                    str(src_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            diags_p = [
                {"line": int(m.group(2)), "message": m.group(3).strip()}
                for m in _JAVAC_ERR_RE.finditer(p_parse.stderr)
                if line_range is None or (line_range[0] <= int(m.group(2)) <= line_range[1])
            ]
            return {
                "status": "syntax_ok" if not diags_p else "syntax_error",
                "diagnostics": diags_p[:50],
                "gate_status": "syntax_only_no_classpath",
                "has_gate_shifts": None,
            }

        diags = []
        for m in _JAVAC_ERR_RE.finditer(proc.stderr):
            ln = int(m.group(2))
            if line_range is not None and not (line_range[0] <= ln <= line_range[1]):
                continue
            diags.append({"line": ln, "message": m.group(3).strip()})

        res = {
            "status": ok_label if not diags and proc.returncode == 0 else err_label,
            "diagnostics": diags[:50],
            "gate_status": "compile_failed",
            "has_gate_shifts": None,
        }
        if res["status"] == "compiled_ok" and apk_path and class_desc:
            gate_info = _run_class_gates(apk_path, dex_entry, class_desc, out_dir, effective_cp)
            res.update(gate_info)
        return res


def _line_starts(text: str) -> list:
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _offset_to_line_col(starts: list, offset: int) -> tuple:
    line_idx = bisect.bisect_right(starts, max(0, offset)) - 1
    return line_idx + 1, (max(0, offset) - starts[line_idx]) + 1


def _extract_tree_methods_and_refs(tree, header: str, top_class_desc: str):
    """Flatten `tree` once while recording exact method spans, metadata, and member references."""
    from droidasc.asc_core.utils import decompiler as dec_mod

    source_body, raw_refs = dec_mod._source_with_member_references(tree)
    shift = len(header)
    full_source = header + source_body if header else source_body
    refs = (
        [(r[0] + shift, r[1] + shift) + tuple(r[2:]) for r in raw_refs]
        if shift
        else list(raw_refs)
    )
    starts = _line_starts(full_source)
    lines_list = full_source.splitlines()

    method_spans = []
    cursor = shift

    def walk_sections(sections, current_owner_desc: str):
        nonlocal cursor
        owner_desc = current_owner_desc
        for section in sections:
            if not isinstance(section, tuple) or len(section) < 2:
                continue
            skind, tokens = section[0], section[1]
            if skind == "PROTOTYPE":
                for tok in tokens:
                    if (
                        len(tok) >= 4
                        and tok[0] == "NAME_PROTOTYPE"
                        and isinstance(tok[3], str)
                        and tok[3].startswith("L")
                    ):
                        owner_desc = tok[3]
            if skind == "NESTED_CLASS":
                walk_nested_tokens(tokens, owner_desc)
                continue
            sec_start = cursor
            proto_info = []
            measure_tokens(tokens, proto_info)
            sec_end = cursor
            if skind == "METHOD":
                method_spans.append((sec_start, sec_end, owner_desc, proto_info))

    def walk_nested_tokens(tokens, current_owner_desc: str):
        nonlocal cursor
        owner_desc = current_owner_desc
        for tok in tokens:
            if not isinstance(tok, tuple) or len(tok) < 2:
                continue
            tkind, tval = tok[0], tok[1]
            if isinstance(tval, list):
                if tkind == "PROTOTYPE":
                    for sub in tval:
                        if (
                            len(sub) >= 4
                            and sub[0] == "NAME_PROTOTYPE"
                            and isinstance(sub[3], str)
                            and sub[3].startswith("L")
                        ):
                            owner_desc = sub[3]
                    measure_tokens(tval, [])
                elif tkind == "METHOD":
                    s0 = cursor
                    pinfo = []
                    measure_tokens(tval, pinfo)
                    s1 = cursor
                    method_spans.append((s0, s1, owner_desc, pinfo))
                else:
                    walk_nested_tokens(tval, owner_desc)
            else:
                cursor += len(str(tval))

    def measure_tokens(tokens, proto_info: list):
        nonlocal cursor
        for tok in tokens:
            if len(tok) < 2:
                continue
            tkind, tval = tok[0], tok[1]
            if isinstance(tval, list):
                measure_tokens(tval, proto_info)
                continue
            s_val = str(tval)
            if tkind == "NAME_METHOD_PROTOTYPE" and len(tok) >= 3:
                m_obj = tok[2]
                proto_info.append(
                    (
                        dec_mod._dalvik_class_name(m_obj.cls_name),
                        m_obj.name,
                        m_obj.triple[2].replace(" ", ""),
                        s_val,
                    )
                )
            cursor += len(s_val)

    walk_sections(tree, top_class_desc)

    methods = []
    for s0, s1, fallback_owner, pinfo in method_spans:
        raw_slice = full_source[s0:s1]
        lead_ws = len(raw_slice) - len(raw_slice.lstrip("\n"))
        adj_s0 = min(s1, s0 + lead_ws)
        adj_s1 = s1
        while adj_s1 > adj_s0 and full_source[adj_s1 - 1] == "\n":
            adj_s1 -= 1
        start_line, _ = _offset_to_line_col(starts, adj_s0)
        end_line, _ = _offset_to_line_col(starts, max(adj_s0, adj_s1 - 1))
        m_text = full_source[adj_s0:s1]

        if pinfo:
            c_desc, d_name, d_desc, j_name = pinfo[0]
        else:
            c_desc = fallback_owner
            d_name, d_desc, j_name = "<unknown>", "()V", "<unknown>"
            m_failed = re.search(r"->([A-Za-z0-9_$<>]+)\s*(\([^)\n]*\)\S+)", m_text)
            if m_failed:
                d_name = m_failed.group(1)
                j_name = d_name
                d_desc = m_failed.group(2).replace(" ", "")
            elif "static\n" in m_text or m_text.lstrip().startswith("static"):
                d_name, d_desc, j_name = "<clinit>", "()V", "static"
            else:
                m_sig = re.search(r"([A-Za-z_$][\w$]*)\s*\(", m_text)
                if m_sig:
                    j_name = m_sig.group(1)
                    d_name = j_name

        method_id = f"{c_desc}->{d_name}{d_desc}"
        callees = []
        fields_used = []
        strings_used = []
        for r in refs:
            rs, re_off, rkind = r[0], r[1], r[2]
            if rs < adj_s0 or re_off > s1:
                continue
            if rkind == "method" and not r[6]:
                callees.append(f"{r[3]}->{r[4]}{r[5].replace(' ', '')}")
            elif rkind == "field" and not r[6]:
                fields_used.append(f"{r[3]}->{r[4]}:{r[5].replace(' ', '')}")
            elif rkind == "string":
                strings_used.append(r[4])

        methods.append(
            {
                "method_id": method_id,
                "class_id": c_desc,
                "dex_name": d_name,
                "java_name": j_name,
                "descriptor": d_desc,
                "omitted_in_source": False,
                "start_line": start_line,
                "end_line": end_line,
                "line_count": max(1, end_line - start_line + 1),
                "char_start": adj_s0,
                "char_end": s1,
                "source": m_text,
                "confidence": _confidence_of(m_text),
                "callees": list(dict.fromkeys(callees)),
                "fields": list(dict.fromkeys(fields_used)),
                "strings": list(dict.fromkeys(strings_used)),
            }
        )

    return {
        "class_id": top_class_desc,
        "source": full_source,
        "lines": lines_list,
        "line_starts": starts,
        "line_count": len(lines_list),
        "methods": methods,
        "references": refs,
        "confidence": _confidence_of(full_source),
    }


def _parse_method_target(target: str):
    """Parse `Lpkg/Cls;->name(desc)ret` or `pkg.Cls->name` into (class_desc, method_selector)."""
    if "->" not in target:
        raise ValueError(
            "Method target must be 'Lpkg/Cls;->name(desc)ret' or 'pkg.Cls->name'"
        )
    cls_part, m_part = target.split("->", 1)
    return _format_class_descriptor(cls_part), m_part.strip()


def _selector_matches_method(selector_clean: str, d_name: str, j_name: str, d_desc: str) -> bool:
    full_sel = f"{d_name}{d_desc}"
    java_sel = f"{j_name}{d_desc}"
    params_part = d_desc[: d_desc.index(")") + 1] if ")" in d_desc else ""
    if selector_clean in (full_sel, java_sel):
        return True
    if "(" in selector_clean and selector_clean.endswith(")") and selector_clean in (
        f"{d_name}{params_part}",
        f"{j_name}{params_part}",
    ):
        return True
    if "(" not in selector_clean and selector_clean in (d_name, j_name):
        return True
    return False


class AgentSession:
    """Warm in-memory APK/DEX analysis session backing both `droidasc mcp` and CLI `--json`."""

    def __init__(
        self,
        apk_path: str,
        input_path: str = None,
        mapping: str = None,
        project: str = None,
        threads: int = 8,
        cache_classes: int = 64,
    ):
        from droidasc.asc_client import inputs, names, resources, siblings
        from droidasc.asc_client.apk_handler import ApkHandler
        from droidasc.asc_client.asc_handler import AscHandler

        self.input_path = input_path or apk_path
        self.apk_path = inputs.prepare(apk_path)
        self.mapping_path = mapping
        self.project_file = project or names.project_path(self.input_path)
        self.threads = max(1, threads)
        self.cache_limit = max(8, cache_classes)

        self.apk_handler = ApkHandler(self.apk_path, debug=False, max_workers=self.threads)
        self.asc_handler = AscHandler(False)
        self.asc_handler.resource_names = resources.names_for(self.apk_path)
        self.asc_handler.siblings = siblings.of_apk(self.apk_path)
        self._reload_names()

        self._all_classes = None
        self._class_cache = OrderedDict()
        self._member_index = {}

    def _names_spec(self):
        if self.mapping_path or os.path.exists(self.project_file):
            return (self.input_path, self.mapping_path, self.project_file)
        return None

    def _reload_names(self):
        from droidasc.asc_client import names

        if self.mapping_path or os.path.exists(self.project_file):
            self.names = names.load_for(self.input_path, self.mapping_path, self.project_file)
        else:
            self.names = None
        self.asc_handler.names = self.names

    def invalidate_cache(self):
        self._class_cache.clear()
        self._reload_names()

    def _ensure_classes(self) -> list:
        if self._all_classes is None:
            self._all_classes = self.apk_handler.list_classes(None)
        return self._all_classes

    def _locate_class_dex(self, class_name: str):
        """Resolve `class_name` (descriptor, dotted name, mapped name, or dotted nested name) to `(desc, dex_name, dex_buf)`."""
        desc = _format_class_descriptor(class_name)
        hit = self.apk_handler.get_class_dex(desc)
        if hit is None and self.names:
            orig = self.names.original_class(desc)
            if orig is not None:
                desc = orig
                hit = self.apk_handler.get_class_dex(desc)
        if hit is None and "." in class_name and "$" not in desc:
            # Try converting trailing package segments to `$` for dotted nested classes (`pkg.Outer.Inner` -> `Lpkg/Outer$Inner;`)
            body = desc[1:-1]
            while "/" in body:
                head, tail = body.rsplit("/", 1)
                body = f"{head}${tail}"
                cand = f"L{body};"
                hit = self.apk_handler.get_class_dex(cand)
                if hit is not None:
                    desc = cand
                    break
        if hit is None:
            raise ValueError(f"Class {desc} not found in APK.")
        return desc, hit[0], hit[1]

    def get_apk_summary(self) -> dict:
        t0 = time.perf_counter()
        classes = self._ensure_classes()
        dex_count = (
            len(getattr(self.asc_handler.siblings, "loaders", ()) or ())
            if self.asc_handler.siblings
            else 1
        ) or 1
        manifest_info = {}
        try:
            from droidasc.asc_client.manifest_handler import get_manifest_xml

            xml_text = get_manifest_xml(self.apk_path, pretty=True)
            root = ET.fromstring(xml_text)
            AND_NS = "{http://schemas.android.com/apk/res/android}"
            manifest_info["package"] = root.attrib.get("package")
            manifest_info["version_name"] = root.attrib.get(AND_NS + "versionName")
            manifest_info["version_code"] = root.attrib.get(AND_NS + "versionCode")
            uses_sdk = root.find("uses-sdk")
            if uses_sdk is not None:
                manifest_info["min_sdk"] = uses_sdk.attrib.get(AND_NS + "minSdkVersion")
                manifest_info["target_sdk"] = uses_sdk.attrib.get(AND_NS + "targetSdkVersion")
            perms = [
                el.attrib.get(AND_NS + "name")
                for el in root.findall("uses-permission")
                if el.attrib.get(AND_NS + "name")
            ]
            manifest_info["permissions"] = perms[:100]
            manifest_info["permission_count"] = len(perms)
            app_el = root.find("application")
            if app_el is not None:
                manifest_info["application_class"] = app_el.attrib.get(AND_NS + "name")
                exported = []
                main_activity = None
                for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                    for comp in app_el.findall(tag):
                        cname = comp.attrib.get(AND_NS + "name")
                        exp = comp.attrib.get(AND_NS + "exported")
                        intents = comp.findall("intent-filter")
                        if main_activity is None and tag in ("activity", "activity-alias"):
                            for itf in intents:
                                actions = {
                                    a.attrib.get(AND_NS + "name") for a in itf.findall("action")
                                }
                                cats = {
                                    c.attrib.get(AND_NS + "name") for c in itf.findall("category")
                                }
                                if (
                                    "android.intent.action.MAIN" in actions
                                    and "android.intent.category.LAUNCHER" in cats
                                ):
                                    main_activity = (
                                        comp.attrib.get(AND_NS + "targetActivity") or cname
                                    )
                                    break
                        if exp == "true" or (exp is None and bool(intents)):
                            exported.append({"type": tag, "name": cname})
                manifest_info["main_activity"] = main_activity
                manifest_info["exported_components"] = exported[:50]
                manifest_info["exported_component_count"] = len(exported)
        except Exception:
            pass
        return {
            "apk_path": self.input_path,
            "dex_count": dex_count,
            "total_classes": len(classes),
            "manifest": manifest_info,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def get_package_tree(
        self, prefix: str = None, offset: int = 0, limit: int = 200
    ) -> dict:
        t0 = time.perf_counter()
        classes = self._ensure_classes()
        counts = Counter()
        for desc in classes:
            shown = (self.names.cls(desc) if self.names else None) or desc
            inner = shown[1:-1]
            pkg = inner.rsplit("/", 1)[0].replace("/", ".") if "/" in inner else ""
            if prefix and not pkg.startswith(prefix.strip().rstrip(".")):
                continue
            counts[pkg] += 1
        ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        offset = max(0, int(offset))
        limit = max(1, min(2000, int(limit)))
        total_pkgs = len(ranked)
        page = ranked[offset : offset + limit]
        items = [
            {
                "package": pkg,
                "class_count": cnt,
                "is_likely_library": any(
                    pkg == lp[:-1] or pkg.startswith(lp) for lp in _LIBRARY_PREFIXES
                ),
            }
            for pkg, cnt in page
        ]
        next_off = offset + len(items)
        return {
            "total_classes": len(classes),
            "total_packages": total_pkgs,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total_pkgs,
            "next_offset": next_off if next_off < total_pkgs else None,
            "packages": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def list_classes(
        self,
        prefix: str = None,
        query: str = None,
        regex: bool = False,
        offset: int = 0,
        limit: int = 200,
    ) -> dict:
        t0 = time.perf_counter()
        offset = max(0, int(offset))
        limit = max(1, min(5000, int(limit)))
        norm_prefix = None
        if prefix:
            p = prefix.strip()
            norm_prefix = p if p.startswith("L") else ("L" + p.replace(".", "/"))
        all_cls = self._ensure_classes()
        matched = (
            [c for c in all_cls if c.startswith(norm_prefix)]
            if norm_prefix
            else list(all_cls)
        )
        if query:
            if regex:
                rx = re.compile(query)
                matched = [
                    c
                    for c in matched
                    if rx.search(c)
                    or (self.names and self.names.cls(c) and rx.search(self.names.cls(c)))
                ]
            else:
                needle = query.lower().replace(".", "/")
                matched = [
                    c
                    for c in matched
                    if needle in c.lower()
                    or (
                        self.names
                        and self.names.cls(c)
                        and needle in self.names.cls(c).lower()
                    )
                ]
        total = len(matched)
        page = matched[offset : offset + limit]
        items = []
        for desc in page:
            shown = (self.names.cls(desc) if self.names else None) or desc
            items.append(
                {
                    "class_id": desc,
                    "java_name": shown[1:-1].replace("/", "."),
                }
            )
        next_off = offset + len(items)
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "next_offset": next_off if next_off < total else None,
            "classes": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def _resolve_and_load_class(self, class_name: str) -> dict:
        cand_desc = _format_class_descriptor(class_name)
        cached = self._class_cache.get(cand_desc)
        if cached is not None:
            self._class_cache.move_to_end(cand_desc)
            return cached

        desc, dex_name, dex_buf = self._locate_class_dex(class_name)
        cached = self._class_cache.get(desc)
        if cached is not None:
            self._class_cache.move_to_end(desc)
            return cached

        tree, warnings = self.asc_handler._class_tree(bytes(dex_buf), desc)
        if tree is None:
            raise ValueError(f"Class {desc} could not be reconstructed from {dex_name}.")
        header = self.asc_handler._warning_header(warnings)
        parsed = _extract_tree_methods_and_refs(tree, header, desc)
        omitted = _collect_omitted_dex_methods(
            self.asc_handler, bytes(dex_buf), desc, parsed["methods"]
        )
        if omitted:
            parsed["methods"].extend(omitted)
        parsed["dex_name"] = dex_name
        self._class_cache[desc] = parsed
        while len(self._class_cache) > self.cache_limit:
            self._class_cache.popitem(last=False)
        return parsed

    def list_methods(self, class_name: str) -> dict:
        t0 = time.perf_counter()
        info = self._resolve_and_load_class(class_name)
        items = []
        for m in info["methods"]:
            entry = {
                "method_id": m["method_id"],
                "class_id": m["class_id"],
                "dex_name": m["dex_name"],
                "java_name": m["java_name"],
                "descriptor": m["descriptor"],
                "omitted_in_source": bool(m.get("omitted_in_source")),
                "start_line": m["start_line"],
                "end_line": m["end_line"],
                "line_count": m["line_count"],
                "confidence": m["confidence"],
            }
            if m.get("omitted_in_source"):
                entry["omitted_reason"] = m.get("omitted_reason")
                entry["is_bridge"] = m.get("is_bridge", False)
                entry["is_synthetic"] = m.get("is_synthetic", False)
                entry["forwards_to"] = m.get("forwards_to")
            items.append(entry)
        return {
            "class_id": info["class_id"],
            "dex_entry": info["dex_name"],
            "method_count": len(items),
            "omitted_method_count": sum(1 for it in items if it["omitted_in_source"]),
            "methods": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def _parse_single_class_def(self, class_name: str):
        from droidasc.asc_client import asc_handler as ah_mod

        desc, dex_name, dex_buf = self._locate_class_dex(class_name)
        ah_mod._lazy_import()
        from dadguard.core.dex import DEX as DadDex

        rebuilt_bytes = ah_mod._DexManager(memoryview(dex_buf), debug=False).extract_and_rebuild(desc)
        if not rebuilt_bytes:
            raise ValueError(f"Class {desc} could not be parsed from {dex_name}.")
        classes = DadDex(bytes(rebuilt_bytes)).get_classes()
        if not classes:
            raise ValueError(f"Class {desc} definition missing in rebuilt DEX.")
        return desc, dex_name, classes[0]

    def list_fields(self, class_name: str) -> dict:
        from dadguard.decompiler import decompile as dec_cls, util

        t0 = time.perf_counter()
        desc, dex_name, cdef = self._parse_single_class_def(class_name)
        items = []
        for f in cdef.get_fields():
            raw_name = f.get_name()
            f_desc = f.get_descriptor().replace(" ", "")
            alias = (
                self.names.field(desc, raw_name, f_desc) if self.names else None
            ) or util.field_name(raw_name)
            init_val = dec_cls.field_initializer(f)
            items.append(
                {
                    "field_id": f"{desc}->{raw_name}:{f_desc}",
                    "class_id": desc,
                    "dex_name": raw_name,
                    "java_name": alias,
                    "descriptor": f_desc,
                    "access": f.get_access_flags_string(),
                    "initial_value": init_val,
                }
            )
        return {
            "class_id": desc,
            "dex_entry": dex_name,
            "field_count": len(items),
            "fields": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def get_dalvik_bytecode(
        self, target: str = None, class_name: str = None, method: str = None
    ) -> dict:
        from dadguard.decompiler import util

        t0 = time.perf_counter()
        if target and "->" in target:
            cls_in, selector = _parse_method_target(target)
        elif class_name:
            cls_in = class_name
            selector = method.strip() if method else None
        else:
            raise ValueError(
                "Provide target='Lpkg/Cls;->name(desc)ret' or class_name (with optional method)."
            )

        desc, dex_name, cdef = self._parse_single_class_def(cls_in)
        selector_clean = selector.replace(" ", "") if selector else None
        out_methods = []
        for enc in cdef.get_methods():
            d_name = enc.get_name()
            d_desc = enc.get_descriptor().replace(" ", "")
            j_name = (
                (self.names.method(desc, d_name, d_desc) if self.names else None)
                or util.java_name(d_name)
            )
            if selector_clean and not _selector_matches_method(
                selector_clean, d_name, j_name, d_desc
            ):
                continue
            code = enc.get_code()
            insns = []
            tries = []
            regs = 0
            ins_sz = 0
            if code is not None:
                regs = code.registers_size
                ins_sz = code.ins_size
                byte_off = 0
                for ins in enc.get_instructions():
                    try:
                        ops = ins.get_output(byte_off)
                    except Exception:
                        ops = "<operands unavailable>"
                    insns.append(f"{byte_off // 2:04x}: {ins.get_name()} {ops}".rstrip())
                    byte_off += ins.get_length()
                for tr in getattr(code, "tries", ()) or ():
                    tries.append(
                        {
                            "start_unit": tr.get_start_addr(),
                            "unit_count": tr.get_insn_count(),
                        }
                    )
            out_methods.append(
                {
                    "method_id": f"{desc}->{d_name}{d_desc}",
                    "access": enc.get_access_flags_string(),
                    "registers": regs,
                    "ins_size": ins_sz,
                    "instruction_count": len(insns),
                    "tries": tries,
                    "instructions": insns,
                }
            )
        if selector_clean and not out_methods:
            raise ValueError(f"Method '{selector}' not found in {desc}.")
        return {
            "class_id": desc,
            "dex_entry": dex_name,
            "method_count": len(out_methods),
            "methods": out_methods,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def get_class_source(
        self,
        class_name: str,
        start_line: int = 1,
        max_lines: int = 500,
        include_methods: bool = True,
        verify_compile: bool = False,
    ) -> dict:
        t0 = time.perf_counter()
        info = self._resolve_and_load_class(class_name)
        total_lines = info["line_count"]
        s_line = max(1, int(start_line))
        m_lines = max(1, min(5000, int(max_lines))) if max_lines else total_lines
        e_line = min(total_lines, s_line + m_lines - 1)
        sliced = "\n".join(info["lines"][s_line - 1 : e_line])
        if sliced and info["source"].endswith("\n"):
            sliced += "\n"
        conf = dict(info["confidence"])
        if verify_compile:
            stubs_cache = self.__dict__.setdefault("_stubs_cache", {})
            cinfo = _verify_java_compile(
                info["source"],
                apk_path=self.apk_path,
                dex_entry=info["dex_name"],
                class_desc=info["class_id"],
                stubs_cache=stubs_cache,
            )
            self._reload_names()
            conf["compile_status"] = cinfo["status"]
            conf["compile_diagnostics"] = cinfo["diagnostics"]
            conf["gate_status"] = cinfo.get("gate_status", "not_checked")
            conf["has_gate_shifts"] = cinfo.get("has_gate_shifts")
            if "gate_shifts" in cinfo:
                conf["gate_shifts"] = cinfo["gate_shifts"]
                conf["gate_compared_methods"] = cinfo.get("gate_compared_methods", 0)
        res = {
            "class_id": info["class_id"],
            "dex_entry": info["dex_name"],
            "total_lines": total_lines,
            "start_line": s_line,
            "end_line": e_line,
            "has_more": e_line < total_lines,
            "next_start_line": (e_line + 1) if e_line < total_lines else None,
            "confidence": conf,
            "source": sliced,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if include_methods:
            res["methods"] = [
                {
                    "method_id": m["method_id"],
                    "java_name": m["java_name"],
                    "descriptor": m["descriptor"],
                    "omitted_in_source": bool(m.get("omitted_in_source")),
                    **(
                        {
                            "omitted_reason": m.get("omitted_reason"),
                            "is_bridge": m.get("is_bridge", False),
                            "is_synthetic": m.get("is_synthetic", False),
                            "forwards_to": m.get("forwards_to"),
                        }
                        if m.get("omitted_in_source")
                        else {}
                    ),
                    "start_line": m["start_line"],
                    "end_line": m["end_line"],
                    "confidence": m["confidence"],
                }
                for m in info["methods"]
            ]
        return res

    def get_method_source(
        self,
        target: str = None,
        class_name: str = None,
        method: str = None,
        verify_compile: bool = False,
    ) -> dict:
        t0 = time.perf_counter()
        if target and "->" in target:
            cls_in, selector = _parse_method_target(target)
        elif class_name and method:
            cls_in = class_name
            selector = method.strip()
        else:
            raise ValueError(
                "Provide either target='Lpkg/Cls;->name(desc)ret' or both class_name and method."
            )

        selector_clean = selector.replace(" ", "")
        info = self._resolve_and_load_class(cls_in)
        matches = [
            m
            for m in info["methods"]
            if _selector_matches_method(
                selector_clean, m["dex_name"], m["java_name"], m["descriptor"]
            )
        ]

        if not matches:
            raise ValueError(
                f"Method '{selector}' not found in {info['class_id']}. "
                f"Available: {[m['dex_name'] + m['descriptor'] for m in info['methods'][:20]]}"
            )

        cls_compile = None
        if verify_compile:
            stubs_cache = self.__dict__.setdefault("_stubs_cache", {})
            cls_compile = _verify_java_compile(
                info["source"],
                apk_path=self.apk_path,
                dex_entry=info["dex_name"],
                class_desc=info["class_id"],
                stubs_cache=stubs_cache,
            )
            self._reload_names()
        out_matches = []
        for m in matches:
            m_conf = dict(m["confidence"])
            if cls_compile is not None:
                if m["start_line"] is not None and m["end_line"] is not None:
                    m_diags = [
                        d
                        for d in cls_compile["diagnostics"]
                        if m["start_line"] <= d["line"] <= m["end_line"]
                    ]
                else:
                    m_diags = []
                if cls_compile["status"] in ("compiled_ok", "syntax_ok") or not m_diags:
                    m_conf["compile_status"] = (
                        "compiled_ok"
                        if cls_compile["status"].startswith("compile")
                        else cls_compile["status"]
                    )
                    if (
                        cls_compile["status"] == "compile_error"
                        and not m_diags
                    ):
                        m_conf["compile_status"] = "method_clean_class_has_other_errors"
                else:
                    m_conf["compile_status"] = cls_compile["status"]
                m_conf["compile_diagnostics"] = m_diags
                if cls_compile.get("gate_status") in ("verified_zero_shifts", "shifts_detected"):
                    per_m = cls_compile.get("per_method_shifts", {})
                    m_shifts = (
                        per_m.get((m["dex_name"], m["descriptor"]))
                        or per_m.get((m["java_name"], m["descriptor"]))
                        or {}
                    )
                    has_m_shifts = bool(m_shifts)
                    m_conf["gate_status"] = (
                        "shifts_detected" if has_m_shifts else "verified_zero_shifts"
                    )
                    m_conf["has_gate_shifts"] = has_m_shifts
                    m_conf["gate_shifts"] = m_shifts
                else:
                    m_conf["gate_status"] = cls_compile.get("gate_status", "not_checked")
                    m_conf["has_gate_shifts"] = cls_compile.get("has_gate_shifts")
            item_out = {
                "method_id": m["method_id"],
                "class_id": m["class_id"],
                "dex_name": m["dex_name"],
                "java_name": m["java_name"],
                "descriptor": m["descriptor"],
                "omitted_in_source": bool(m.get("omitted_in_source")),
                "start_line": m["start_line"],
                "end_line": m["end_line"],
                "line_count": m["line_count"],
                "confidence": m_conf,
                "callees": m["callees"],
                "fields": m["fields"],
                "strings": m["strings"],
                "source": m["source"],
            }
            if m.get("omitted_in_source"):
                item_out["omitted_reason"] = m.get("omitted_reason")
                item_out["is_bridge"] = m.get("is_bridge", False)
                item_out["is_synthetic"] = m.get("is_synthetic", False)
                item_out["forwards_to"] = m.get("forwards_to")
            out_matches.append(item_out)

        return {
            "class_id": info["class_id"],
            "dex_entry": info["dex_name"],
            "matched_count": len(out_matches),
            "matches": out_matches,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def find_xrefs(
        self,
        find_type: str,
        value: str = None,
        class_name: str = None,
        fuzzy_class: bool = False,
        exact: bool = False,
        regex: bool = False,
        offset: int = 0,
        limit: int = 50,
        include_source_lines: bool = False,
    ) -> dict:
        from droidasc.cli import _build_member_find, _format_class_name

        t0 = time.perf_counter()
        offset = max(0, int(offset))
        limit = max(1, min(1000, int(limit)))

        expected_desc = None
        if find_type in ("method", "field") and value and "->" in value and not class_name:
            c_part, m_part = value.split("->", 1)
            class_name = c_part
            exact = True
            if find_type == "method" and "(" in m_part:
                value, expected_desc = (
                    m_part[: m_part.index("(")],
                    m_part[m_part.index("(") :].replace(" ", ""),
                )
            elif find_type == "field" and ":" in m_part:
                value, expected_desc = m_part.split(":", 1)
            else:
                value = m_part

        if find_type == "string":
            query = {"string": value or ""}
        elif find_type == "type":
            v = value or ""
            if not regex and "." in v and "/" not in v:
                v = v.replace(".", "/")
            query = {"type": v}
        elif find_type in ("extends", "impl"):
            query = {find_type: _format_class_name(value)}
        elif find_type == "method":
            query = _build_member_find("method", class_name, fuzzy_class, value, exact)
        elif find_type == "field":
            query = _build_member_find("field", class_name, fuzzy_class, value, exact)
        else:
            raise ValueError(f"Unsupported find_type: {find_type}")

        raw_hits = []
        if find_type in ("extends", "impl"):
            for _dex_name, lines in self.apk_handler.for_each_findrefs(
                find_type, query, regex=regex, signatures=True
            ):
                for ln in lines or ():
                    parts = [p.strip() for p in ln.split("|")]
                    if len(parts) >= 2:
                        raw_hits.append({"dex_entry": parts[0], "class_id": parts[1]})
        else:
            use_non_agg = bool(include_source_lines or expected_desc)
            for _dex_name, lines in self._iter_findrefs_mode(
                find_type, query, regex=regex, aggregate=not use_non_agg
            ):
                for ln in lines or ():
                    parsed = self._parse_findref_line(ln, aggregated=not use_non_agg)
                    if parsed is None:
                        continue
                    if expected_desc:
                        m_str = parsed["matched"]
                        if find_type == "method" and not m_str.endswith(expected_desc):
                            continue
                        if find_type == "field" and not m_str.endswith(":" + expected_desc):
                            continue
                    raw_hits.append(parsed)

        total = len(raw_hits)
        page = raw_hits[offset : offset + limit]
        if include_source_lines and find_type not in ("extends", "impl"):
            for item in page:
                self._attach_source_location(item, find_type)

        next_off = offset + len(page)
        return {
            "find_type": find_type,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "next_offset": next_off if next_off < total else None,
            "results": page,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def _iter_findrefs_mode(self, find_type: str, query: dict, regex: bool, aggregate: bool):
        if aggregate:
            yield from self.apk_handler.for_each_findrefs(
                find_type, query, regex=regex, signatures=True
            )
            return
        from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
        from droidasc.asc_client.apk import worker as _worker
        from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries
        from droidasc.asc_client.dex_container import iter_logical_dex_buffers

        fp, mm = self.apk_handler._open_apk()
        try:
            entries = _parse_cd_dex_entries(mm, nested=True)
            entries.sort(key=lambda x: x[2])
            if len(entries) <= 1 or self.threads <= 1:
                for entry in entries:
                    data = _inflate_dex(mm, entry)
                    for dex_name, dex_buf in iter_logical_dex_buffers(entry[0], data):
                        lines = self.asc_handler.findrefs(
                            dex_name,
                            bytes(dex_buf),
                            find_type,
                            query,
                            aggregate=False,
                            regex=regex,
                            signatures=True,
                        )
                        if lines:
                            yield dex_name, lines
                return
        finally:
            mm.close()
            fp.close()

        sys.stdout.flush()
        sys.stderr.flush()
        with ProcessPoolExecutor(
            max_workers=min(len(entries), self.threads),
            mp_context=_worker._process_pool_context(),
        ) as ex:
            futures = {
                ex.submit(
                    _worker._findrefs_worker,
                    self.apk_path,
                    entry,
                    find_type,
                    query,
                    False,
                    regex,
                    True,
                ): entry[0]
                for entry in entries
            }
            while futures:
                done, _ = wait(list(futures.keys()), return_when=FIRST_COMPLETED)
                for fut in done:
                    futures.pop(fut)
                    dex_name, lines, *_ = fut.result()
                    if lines:
                        yield dex_name, lines

    @staticmethod
    def _parse_findref_line(line: str, aggregated: bool) -> dict:
        parts = line.split(" | ")
        if len(parts) < 3:
            return None
        dex_entry = parts[0].strip()
        owner = parts[1].strip()
        matched_part = parts[2].strip()
        if matched_part.startswith("matched=(") and matched_part.endswith(")"):
            matched_val = matched_part[len("matched=(") : -1]
        else:
            matched_val = matched_part
        owner_cls = owner.split("->", 1)[0] if "->" in owner else owner
        owner_kind = (
            "class"
            if "->" not in owner
            else ("method" if "(" in owner.split("->", 1)[1] else "field")
        )
        res = {
            "dex_entry": dex_entry,
            "owner": owner,
            "owner_kind": owner_kind,
            "owner_class_id": owner_cls,
            "matched": matched_val,
        }
        if not aggregated and len(parts) >= 4 and parts[3].startswith("occurrence="):
            try:
                res["occurrence"] = int(parts[3].split("=", 1)[1])
            except ValueError:
                res["occurrence"] = 0
        return res

    def _attach_source_location(self, item: dict, find_type: str):
        owner_cls = item.get("owner_class_id")
        if not owner_cls:
            return
        try:
            info = self._resolve_and_load_class(owner_cls)
        except Exception:
            # If owner_cls is an inlined anonymous/member class, fall back to its enclosing top-level owner
            if "$" in owner_cls:
                try:
                    outer = owner_cls.split("$", 1)[0] + ";"
                    info = self._resolve_and_load_class(outer)
                except Exception:
                    return
            else:
                return
        owner = item["owner"]
        occ = item.get("occurrence", 0)
        matched = item["matched"]

        enc_m = None
        if item["owner_kind"] == "method":
            for m in info["methods"]:
                if m["method_id"] == owner:
                    enc_m = m
                    break

        if enc_m is not None and enc_m.get("omitted_in_source"):
            item["omitted_in_source"] = True
            item["omitted_reason"] = enc_m.get("omitted_reason")
            item["forwards_to"] = enc_m.get("forwards_to")
            item["line"] = None
            item["column"] = None
            item["line_text"] = enc_m["source"].strip()
            return

        hit_offsets = []
        s_lo = enc_m["char_start"] if enc_m and enc_m["char_start"] is not None else 0
        s_hi = enc_m["char_end"] if enc_m and enc_m["char_end"] is not None else len(info["source"])
        for r in info["references"]:
            rs, re_off, rkind = r[0], r[1], r[2]
            if rs < s_lo or re_off > s_hi:
                continue
            if find_type == "method" and rkind == "method" and not r[6]:
                cand = f"{r[3]}->{r[4]}{r[5].replace(' ', '')}"
                if cand == matched:
                    hit_offsets.append(rs)
            elif find_type == "field" and rkind == "field" and not r[6]:
                cand = f"{r[3]}->{r[4]}:{r[5].replace(' ', '')}"
                if cand == matched:
                    hit_offsets.append(rs)
            elif find_type == "string" and rkind == "string":
                if r[4] == matched:
                    hit_offsets.append(rs)
            elif find_type == "type" and rkind == "class" and not r[6]:
                if r[3] == matched:
                    hit_offsets.append(rs)

        if hit_offsets:
            chosen = hit_offsets[occ] if occ < len(hit_offsets) else hit_offsets[0]
            line_no, col_no = _offset_to_line_col(info["line_starts"], chosen)
            item["line"] = line_no
            item["column"] = col_no
            if 1 <= line_no <= len(info["lines"]):
                item["line_text"] = info["lines"][line_no - 1].strip()
        elif enc_m is not None:
            item["line"] = enc_m["start_line"]
            item["column"] = 1
            if 1 <= enc_m["start_line"] <= len(info["lines"]):
                item["line_text"] = info["lines"][enc_m["start_line"] - 1].strip()

    def get_manifest(
        self,
        max_lines: int = None,
        component_type: str = None,
        only_exported: bool = False,
    ) -> dict:
        from droidasc.asc_client.manifest_handler import get_manifest_xml

        t0 = time.perf_counter()
        xml = get_manifest_xml(self.apk_path, pretty=True)
        if component_type:
            root = ET.fromstring(xml)
            AND_NS = "{http://schemas.android.com/apk/res/android}"
            app_el = root.find("application")
            tags = (
                ("activity", "activity-alias")
                if component_type == "activity"
                else (component_type,)
            )
            comps = []
            if app_el is not None:
                for tag in tags:
                    for comp in app_el.findall(tag):
                        cname = comp.attrib.get(AND_NS + "name")
                        exp_attr = comp.attrib.get(AND_NS + "exported")
                        intents = comp.findall("intent-filter")
                        is_exp = exp_attr == "true" or (
                            exp_attr is None and bool(intents)
                        )
                        if only_exported and not is_exp:
                            continue
                        actions = [
                            a.attrib.get(AND_NS + "name")
                            for itf in intents
                            for a in itf.findall("action")
                            if a.attrib.get(AND_NS + "name")
                        ]
                        comps.append(
                            {
                                "type": tag,
                                "name": cname,
                                "exported": is_exp,
                                "permission": comp.attrib.get(AND_NS + "permission"),
                                "actions": actions,
                            }
                        )
            return {
                "component_type": component_type,
                "only_exported": bool(only_exported),
                "count": len(comps),
                "components": comps,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        lines = xml.splitlines()
        total = len(lines)
        if max_lines:
            kept = lines[: max(1, int(max_lines))]
            xml_out = "\n".join(kept) + ("\n" if kept else "")
        else:
            xml_out = xml
        return {
            "total_lines": total,
            "returned_lines": len(xml_out.splitlines()),
            "xml": xml_out,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def get_resources(
        self,
        ids: list = None,
        res_type: str = None,
        name: str = None,
        list_files: bool = False,
        file_path: str = None,
        offset: int = 0,
        limit: int = 100,
    ) -> dict:
        from droidasc.asc_client import manifest_handler, resources

        t0 = time.perf_counter()
        if file_path:
            if not zipfile.is_zipfile(self.apk_path):
                raise ValueError("Input is a bare DEX, not an APK archive.")
            with zipfile.ZipFile(self.apk_path) as zf:
                raw = zf.read(file_path)
            is_xml = file_path.endswith(".xml")
            text = None
            if is_xml:
                try:
                    text = manifest_handler.decode_xml(
                        raw, table=resources.load(self.apk_path), pretty=True
                    )
                except Exception:
                    text = raw.decode("utf-8", errors="replace")
            else:
                text = raw.decode("utf-8", errors="replace")
            return {
                "file_path": file_path,
                "byte_length": len(raw),
                "content": text,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        if list_files:
            if not zipfile.is_zipfile(self.apk_path):
                return {
                    "total": 0,
                    "offset": 0,
                    "limit": limit,
                    "has_more": False,
                    "next_offset": None,
                    "files": [],
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }
            wanted = name.lower() if name else None
            with zipfile.ZipFile(self.apk_path) as zf:
                entries = [
                    n
                    for n in zf.namelist()
                    if (n.startswith("res/") or n.startswith("assets/"))
                    and (wanted is None or wanted in n.lower())
                ]
            offset = max(0, int(offset))
            limit = max(1, min(2000, int(limit)))
            total = len(entries)
            page = entries[offset : offset + limit]
            next_off = offset + len(page)
            return {
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": next_off < total,
                "next_offset": next_off if next_off < total else None,
                "files": page,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        table = resources.load(self.apk_path)
        if table is None:
            raise ValueError("resources.arsc not found or not readable.")
        matched = []
        if ids:
            for text in ids:
                num = int(str(text), 0)
                found = table.name(num)
                if found is None:
                    matched.append({"id": f"0x{num:08x}", "found": False})
                else:
                    desc_line = resources.describe(table, num, *found)
                    val = (
                        desc_line.split("\t", 2)[2]
                        if desc_line.count("\t") >= 2
                        else None
                    )
                    matched.append(
                        {
                            "id": f"0x{num:08x}",
                            "found": True,
                            "type": found[0],
                            "name": found[1],
                            "value": val,
                        }
                    )
        else:
            wanted = name.lower() if name else None
            for num, kind, rname in table.entries():
                if res_type and kind != res_type:
                    continue
                if wanted is not None and wanted not in rname.lower():
                    continue
                desc_line = resources.describe(table, num, kind, rname)
                val = (
                    desc_line.split("\t", 2)[2] if desc_line.count("\t") >= 2 else None
                )
                matched.append(
                    {
                        "id": f"0x{num:08x}",
                        "type": kind,
                        "name": rname,
                        "value": val,
                    }
                )
        offset = max(0, int(offset))
        limit = max(1, min(2000, int(limit)))
        total = len(matched)
        page = matched[offset : offset + limit]
        next_off = offset + len(page)
        return {
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "next_offset": next_off if next_off < total else None,
            "resources": page,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def rename_symbol(
        self, target: str = None, new_name: str = "", import_mapping: str = None
    ) -> dict:
        from droidasc.asc_client import names

        known = (
            names.Names.load(self.project_file)
            if os.path.exists(self.project_file)
            else names.Names()
        )
        if import_mapping:
            known.merge(names.parse_mapping(import_mapping))
            known.save(self.project_file)
            self.invalidate_cache()
            return {
                "project_file": self.project_file,
                "imported_mapping": import_mapping,
                "classes": len(known.classes),
                "fields": len(known.fields),
                "methods": len(known.methods),
            }
        parsed = names.parse_target(target)
        known.rename(parsed, new_name or "")
        known.save(self.project_file)
        self.invalidate_cache()
        return {
            "project_file": self.project_file,
            "target": target,
            "new_name": new_name or None,
        }

    def set_comment(self, target: str, text: str = "") -> dict:
        from droidasc.asc_client import names

        known = (
            names.Names.load(self.project_file)
            if os.path.exists(self.project_file)
            else names.Names()
        )
        parsed = names.parse_target(target)
        if parsed[0] == "class":
            key = parsed[1]
        elif parsed[0] == "field":
            key = "%s->%s:%s" % parsed[1:]
        elif parsed[0] == "method":
            key = "%s->%s%s" % parsed[1:]
        else:
            raise ValueError(
                "Specify class, Lcls;->field:type, or Lcls;->method(args)type"
            )
        known.comment(key, text or "")
        known.save(self.project_file)
        self.invalidate_cache()
        return {
            "project_file": self.project_file,
            "target": key,
            "comment": text or None,
        }

    def list_names(self) -> dict:
        from droidasc.asc_client import names

        known = (
            names.Names.load(self.project_file)
            if os.path.exists(self.project_file)
            else names.Names()
        )
        if self.mapping_path:
            known.merge(names.parse_mapping(self.mapping_path))
        data = known.to_json()
        return {
            "project_file": self.project_file,
            "classes": data["classes"],
            "fields": data["fields"],
            "methods": data["methods"],
            "comments": data["comments"],
        }

    def search_source(
        self,
        pattern: str,
        scope: str = "code",
        prefix: str = None,
        regex: bool = False,
        ignore_case: bool = False,
        context: int = 0,
        names_only: bool = False,
        offset: int = 0,
        limit: int = 50,
    ) -> dict:
        from droidasc.asc_client import export

        t0 = time.perf_counter()
        norm_prefix = None
        if prefix:
            p = prefix.strip()
            if p:
                norm_prefix = p if p.startswith("L") else ("L" + p.replace(".", "/"))

        if scope == "class":
            res = self.list_classes(
                prefix=norm_prefix, query=pattern, regex=regex, offset=offset, limit=limit
            )
            return {
                "pattern": pattern,
                "scope": "class",
                "prefix": norm_prefix,
                "total": res["total"],
                "offset": res["offset"],
                "limit": res["limit"],
                "has_more": res["has_more"],
                "next_offset": res["next_offset"],
                "matches": res["classes"],
                "errors": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        if scope in ("method", "field"):
            if scope not in self._member_index:
                from droidasc.asc_client import asc_handler as ah_mod
                from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries
                from droidasc.asc_client.dex_container import iter_logical_dex_buffers

                ah_mod._lazy_import()
                entries_list = []
                fp, mm = self.apk_handler._open_apk()
                try:
                    for entry in _parse_cd_dex_entries(mm, nested=True):
                        data = _inflate_dex(mm, entry)
                        for dname, dbuf in iter_logical_dex_buffers(entry[0], data):
                            tdex = ah_mod._DEX.parse(memoryview(dbuf), dname)
                            for ci in range(tdex.header.classes[1]):
                                cd = tdex.classes[ci]
                                cdesc = cd.fullname
                                if scope == "method":
                                    for m in cd.methods:
                                        pr = tdex.get_prototype(m.proto_idx)
                                        ps = "".join(
                                            pt.descriptor for pt in pr.parameters_type
                                        )
                                        rs = tdex.get_type(pr.return_type_idx).descriptor
                                        entries_list.append((cdesc, m.name, f"({ps}){rs}"))
                                else:
                                    for f in cd.fields:
                                        entries_list.append((cdesc, f.name, f.type.descriptor))
                finally:
                    mm.close()
                    fp.close()
                # Also filter to actual declared members via cdef when needed; method_ids on defined_set is fast, deduplicated:
                self._member_index[scope] = list(dict.fromkeys(entries_list))

            flags = re.IGNORECASE if ignore_case else 0
            rx = re.compile(pattern, flags) if regex else None
            needle = pattern.lower() if ignore_case else pattern
            sep = "" if scope == "method" else ":"
            found = []
            for cls_desc, mname, mdesc in self._member_index[scope]:
                if norm_prefix and not cls_desc.startswith(norm_prefix):
                    continue
                cand = mname.lower() if (not rx and ignore_case) else mname
                ok = bool(rx.search(mname)) if rx else (needle in cand)
                if ok:
                    found.append(
                        {
                            "class_id": cls_desc,
                            "member_id": f"{cls_desc}->{mname}{sep}{mdesc}",
                            "dex_name": mname,
                            "descriptor": mdesc,
                        }
                    )
            offset = max(0, int(offset))
            limit = max(1, min(500, int(limit)))
            total = len(found)
            page = found[offset : offset + limit]
            next_off = offset + len(page)
            return {
                "pattern": pattern,
                "scope": scope,
                "prefix": norm_prefix,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": next_off < total,
                "next_offset": next_off if next_off < total else None,
                "matches": page,
                "errors": [],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }

        matches = []
        errors = []
        for cls_desc, lines in export.grep(
            self.apk_path,
            pattern,
            regex=regex,
            ignore_case=ignore_case,
            prefix=norm_prefix,
            threads=max(1, self.threads),
            context=max(0, int(context)),
            names=self._names_spec(),
        ):
            if cls_desc is None:
                for failed_cls, err_msg in lines:
                    errors.append({"class_id": failed_cls, "error": err_msg})
                continue
            if names_only:
                matches.append({"class_id": cls_desc})
            else:
                matches.append(
                    {
                        "class_id": cls_desc,
                        "lines": [
                            {"line": num, "text": txt, "is_match": bool(hit)}
                            for num, txt, hit in lines
                        ],
                    }
                )
        offset = max(0, int(offset))
        limit = max(1, min(500, int(limit)))
        total = len(matches)
        page = matches[offset : offset + limit]
        next_off = offset + len(page)
        return {
            "pattern": pattern,
            "scope": "code",
            "prefix": norm_prefix,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "next_offset": next_off if next_off < total else None,
            "matches": page,
            "errors": errors,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }


MCP_TOOLS = [
    {
        "name": "get_apk_summary",
        "description": "Return APK package metadata, SDK versions, main launcher activity, permissions, exported components, DEX count, and total class count.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_package_tree",
        "description": "Return all packages in the APK sorted by class count with `is_likely_library` hints for fast triage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string", "description": "Optional package prefix filter (e.g. 'com.example')."},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 200},
            },
        },
    },
    {
        "name": "list_classes",
        "description": "List classes in the APK with optional package prefix, substring/regex query, and pagination.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string", "description": "Package or class prefix (e.g. 'com.example' or 'Lcom/example/')."},
                "query": {"type": "string", "description": "Substring or regex filter on class names."},
                "regex": {"type": "boolean", "default": False},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 200},
            },
        },
    },
    {
        "name": "list_methods",
        "description": "List all methods declared in a class with canonical Dalvik method IDs (Lpkg/Cls;->name(desc)ret), 1-based line ranges, and decompilation confidence flags.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "class_name": {"type": "string", "description": "Class name (dotted 'com.example.Foo' or descriptor 'Lcom/example/Foo;')."},
            },
            "required": ["class_name"],
        },
    },
    {
        "name": "list_fields",
        "description": "List all fields declared in a class directly from DEX with canonical field IDs (Lpkg/Cls;->name:Type), access flags, and static initializers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "class_name": {"type": "string"},
            },
            "required": ["class_name"],
        },
    },
    {
        "name": "get_method_source",
        "description": "Decompile and return a single method (or overload set) with exact 1-based line numbers, callees, fields, strings, and confidence metadata (`decompiled_cleanly`, `has_asc_synthetic`, `is_state_machine`, plus optional `verify_compile=true` `javac` check).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Canonical method ID 'Lpkg/Cls;->name(desc)ret' or 'pkg.Cls->name'."},
                "class_name": {"type": "string", "description": "Class name if `target` is omitted."},
                "method": {"type": "string", "description": "Method name or 'name(desc)ret' if `target` is omitted."},
                "verify_compile": {"type": "boolean", "default": False, "description": "Run javac check (`FLOW` if ASC_CLASSPATH/CP set, else `PARSE`) and attach diagnostics."},
            },
        },
    },
    {
        "name": "get_class_source",
        "description": "Decompile a class and return a paginated 1-based line range (`start_line`, `max_lines`), method index, and confidence metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "class_name": {"type": "string"},
                "start_line": {"type": "integer", "default": 1},
                "max_lines": {"type": "integer", "default": 500},
                "include_methods": {"type": "boolean", "default": True},
                "verify_compile": {"type": "boolean", "default": False},
            },
            "required": ["class_name"],
        },
    },
    {
        "name": "get_dalvik_bytecode",
        "description": "Disassemble raw Dalvik bytecode instructions for a single method (`target` or `class_name` + `method`) or entire class (`class_name`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "class_name": {"type": "string"},
                "method": {"type": "string"},
            },
        },
    },
    {
        "name": "find_xrefs",
        "description": "Search cross-references across all DEXes for a method, field, string, type, superclass (`extends`), or interface (`impl`), with pagination and optional caller source-line resolution (`include_source_lines=true`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "find_type": {"type": "string", "enum": ["method", "field", "string", "type", "extends", "impl"]},
                "value": {"type": "string", "description": "Target name, literal string, type, or full 'Lpkg/Cls;->member...' ID."},
                "class_name": {"type": "string", "description": "Declaring class filter for method/field queries."},
                "fuzzy_class": {"type": "boolean", "default": False},
                "exact": {"type": "boolean", "default": False},
                "regex": {"type": "boolean", "default": False},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 50},
                "include_source_lines": {"type": "boolean", "default": False},
            },
            "required": ["find_type"],
        },
    },
    {
        "name": "get_manifest",
        "description": "Decode AndroidManifest.xml as pretty-printed XML, or filter declared components (`component_type`, `only_exported`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_lines": {"type": "integer"},
                "component_type": {"type": "string", "enum": ["activity", "service", "receiver", "provider"]},
                "only_exported": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "get_resources",
        "description": "Query resources.arsc entries (`ids`, `res_type`, `name`), list `res/` & `assets/` files (`list_files=true`), or decode a specific binary XML / text resource file (`file_path`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ids": {"type": "array", "items": {"type": "string"}},
                "res_type": {"type": "string"},
                "name": {"type": "string"},
                "list_files": {"type": "boolean", "default": False},
                "file_path": {"type": "string"},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 100},
            },
        },
    },
    {
        "name": "rename_symbol",
        "description": "Persist a rename for a class, field ('Lcls;->field:type'), or method ('Lcls;->method(args)ret') in <apk>.asc.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "new_name": {"type": "string"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "set_comment",
        "description": "Persist an analysis comment on a class, field, or method in <apk>.asc.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "text": {"type": "string"},
            },
            "required": ["target", "text"],
        },
    },
    {
        "name": "search_source",
        "description": "Search symbols in fast binary DEX tables (`scope='class'|'method'|'field'`) or search decompiled Java code (`scope='code'`, best paired with `prefix`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "scope": {"type": "string", "enum": ["code", "class", "method", "field"], "default": "code"},
                "prefix": {"type": "string"},
                "regex": {"type": "boolean", "default": False},
                "ignore_case": {"type": "boolean", "default": False},
                "context": {"type": "integer", "default": 0},
                "names_only": {"type": "boolean", "default": False},
                "offset": {"type": "integer", "default": 0},
                "limit": {"type": "integer", "default": 50},
            },
            "required": ["pattern"],
        },
    },
]


class StdioMcpServer:
    """JSON-RPC 2.0 MCP server supporting both newline-delimited and Content-Length stdio framing."""

    def __init__(self, session: AgentSession):
        self.session = session

    def dispatch_tool(self, name: str, arguments: dict) -> dict:
        args = arguments or {}
        if name == "get_apk_summary":
            return self.session.get_apk_summary()
        if name == "get_package_tree":
            return self.session.get_package_tree(
                prefix=args.get("prefix"),
                offset=args.get("offset", 0),
                limit=args.get("limit", 200),
            )
        if name == "list_classes":
            return self.session.list_classes(
                prefix=args.get("prefix"),
                query=args.get("query"),
                regex=args.get("regex", False),
                offset=args.get("offset", 0),
                limit=args.get("limit", 200),
            )
        if name == "list_methods":
            return self.session.list_methods(args["class_name"])
        if name == "list_fields":
            return self.session.list_fields(args["class_name"])
        if name == "get_method_source":
            return self.session.get_method_source(
                target=args.get("target"),
                class_name=args.get("class_name"),
                method=args.get("method"),
                verify_compile=args.get("verify_compile", False),
            )
        if name == "get_class_source":
            return self.session.get_class_source(
                class_name=args["class_name"],
                start_line=args.get("start_line", 1),
                max_lines=args.get("max_lines", 500),
                include_methods=args.get("include_methods", True),
                verify_compile=args.get("verify_compile", False),
            )
        if name == "get_dalvik_bytecode":
            return self.session.get_dalvik_bytecode(
                target=args.get("target"),
                class_name=args.get("class_name"),
                method=args.get("method"),
            )
        if name == "find_xrefs":
            return self.session.find_xrefs(
                find_type=args["find_type"],
                value=args.get("value"),
                class_name=args.get("class_name"),
                fuzzy_class=args.get("fuzzy_class", False),
                exact=args.get("exact", False),
                regex=args.get("regex", False),
                offset=args.get("offset", 0),
                limit=args.get("limit", 50),
                include_source_lines=args.get("include_source_lines", False),
            )
        if name == "get_manifest":
            return self.session.get_manifest(
                max_lines=args.get("max_lines"),
                component_type=args.get("component_type"),
                only_exported=args.get("only_exported", False),
            )
        if name == "get_resources":
            return self.session.get_resources(
                ids=args.get("ids"),
                res_type=args.get("res_type"),
                name=args.get("name"),
                list_files=args.get("list_files", False),
                file_path=args.get("file_path"),
                offset=args.get("offset", 0),
                limit=args.get("limit", 100),
            )
        if name == "rename_symbol":
            return self.session.rename_symbol(
                args["target"], args.get("new_name", "")
            )
        if name == "set_comment":
            return self.session.set_comment(args["target"], args.get("text", ""))
        if name == "search_source":
            return self.session.search_source(
                pattern=args["pattern"],
                scope=args.get("scope", "code"),
                prefix=args.get("prefix"),
                regex=args.get("regex", False),
                ignore_case=args.get("ignore_case", False),
                context=args.get("context", 0),
                names_only=args.get("names_only", False),
                offset=args.get("offset", 0),
                limit=args.get("limit", 50),
            )
        raise KeyError(f"Unknown tool: {name}")

    def handle_message(self, msg: dict):
        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if msg_id is None:
            return None

        if method == "initialize":
            client_proto = params.get("protocolVersion") or "2024-11-05"
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": {
                        "tools": {},
                        "resources": {},
                    },
                    "serverInfo": {
                        "name": "droidasc-mcp",
                        "version": "1.0.0",
                    },
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}
        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "resources": [
                        {
                            "uri": "droidasc://guide/asc-comments",
                            "name": "Droid ASC Synthetic Constructs & Agent Guide",
                            "mimeType": "text/markdown",
                        }
                    ]
                },
            }
        if method == "resources/read":
            uri = params.get("uri", "")
            guide_path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                "docs",
                "AGENT_GUIDE.md",
            )
            text = (
                Path(guide_path).read_text(encoding="utf-8")
                if os.path.exists(guide_path)
                else "See docs/AGENT_GUIDE.md."
            )
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": [
                        {"uri": uri, "mimeType": "text/markdown", "text": text}
                    ]
                },
            }
        if method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments") or {}
            try:
                payload = self.dispatch_tool(tname, targs)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, ensure_ascii=False),
                            }
                        ],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            except Exception as exc:
                err_payload = {"error": f"{type(exc).__name__}: {exc}"}
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False),
                            }
                        ],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, instream=None, outstream=None):
        inp = instream or sys.stdin.buffer
        out = outstream or sys.stdout.buffer
        while True:
            first = inp.readline()
            if not first:
                break
            stripped = first.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(b"content-length:"):
                length = int(stripped.split(b":", 1)[1].strip())
                while True:
                    hdr = inp.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                body = inp.read(length)
                if not body:
                    break
                msg = json.loads(body.decode("utf-8"))
                resp = self.handle_message(msg)
                if resp is not None:
                    encoded = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                    out.write(
                        f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
                        + encoded
                    )
                    out.flush()
            else:
                msg = json.loads(stripped.decode("utf-8"))
                resp = self.handle_message(msg)
                if resp is not None:
                    encoded = (json.dumps(resp, ensure_ascii=False) + "\n").encode(
                        "utf-8"
                    )
                    out.write(encoded)
                    out.flush()
