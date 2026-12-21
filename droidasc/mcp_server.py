"""Agent-facing structured query engine and headless stdio MCP server for Droid ASC."""

import bisect
from collections import Counter, OrderedDict
from contextlib import nullcontext
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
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
    r"(?m)^(?:\s|/\*.*?\*/)*(?:public\s+|protected\s+|private\s+|abstract\s+|final\s+|static\s+|strictfp\s+|sealed\s+|non-sealed\s+)*"
    r"(?:class|interface|@interface|enum|record)\s+([^\s<{;(,]+)"
)
_JAVA_LITERAL_OR_COMMENT_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/'
)
_NESTED_PLATFORM_RE = re.compile(
    _JAVA_LITERAL_OR_COMMENT_RE.pattern
    + r"|(?<![\w.$])((?:android|java|javax|dalvik)\.[\w.]*[A-Z]\w*(?:\$[A-Z]\w*)+)(?![\w$])"
)
_ANDROID_IMPORT_RE = re.compile(r"(?m)^\s*import\s+(?:static\s+)?(?:android|dalvik)\.")


def _platform_members(classpath: str, owners: set) -> dict:
    """Read InnerClasses from the first definition of each SDK class."""
    from droidasc.gates.invoke_check import parse_class_header

    pending = {name.replace(".", "/") + ".class": name for name in owners}
    members = {}
    for part in classpath.split(os.pathsep):
        if not part or not pending:
            continue
        path = Path(part)
        try:
            with (nullcontext(path) if path.is_dir() else zipfile.ZipFile(path)) as entry:
                for key in list(pending):
                    try:
                        data = (entry / key).read_bytes() if isinstance(entry, Path) else entry.read(key)
                    except (FileNotFoundError, KeyError):
                        continue
                    owner = pending.pop(key)
                    declared = set()
                    header = parse_class_header(data, declared_members=declared)
                    if header and header[0] == owner.replace(".", "/"):
                        members[owner] = declared
        except (OSError, zipfile.BadZipFile, struct.error, IndexError, TypeError, ValueError):
            # Keep literal names if membership cannot be established.
            continue
    return members


def _rewrite_nested_platform_names(source: str, classpath: str) -> str:
    """Use a dotted name only for members actually declared by their SDK owner."""
    if not classpath or "$" not in source:
        return source
    candidates = {m[1] for m in _NESTED_PLATFORM_RE.finditer(source) if m[1]}
    if not candidates:
        return source
    chains = {}
    owners = set()
    for name in candidates:
        outer, *parts = name.split("$")
        chain = []
        for part in parts:
            owners.add(outer)
            chain.append((outer, part))
            outer += "$" + part
        chains[name] = chain
    members = _platform_members(classpath, owners)
    confirmed = {
        name for name, chain in chains.items()
        if all(part in members.get(owner, ()) for owner, part in chain)
    }
    return _NESTED_PLATFORM_RE.sub(
        lambda m: m[1].replace("$", ".") if m[1] in confirmed else m[0], source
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
    if name.startswith("["):
        return name.replace(".", "/")
    if name.startswith("L") and name.endswith(";"):
        return name.replace(".", "/")
    return "L" + name.replace(".", "/") + ";"


# What the top of a class says of parts of the DEX that could not be read
# (droidasc/asc_core/core/dex/dex_manager.py writes them). Unreadable debug
# info costs the names of locals and the line numbers, nothing of the code, so
# it is listed in `asc_markers` and changes no tier. Anything else that could
# not be read is something the source lacks.
_DEBUG_INFO_MARKER = "// ASC: debug info unreadable:"
_DEX_DATA_MARKER = "// ASC: DEX data unreadable:"
_METHOD_BODY_MARKER = "// ASC: method body unreadable:"

_SPECIFIC_SYNTHETIC_FLAGS = (
    "has_unreadable_dex_data",
    "is_missing_abstract_stub",
    "is_state_machine",
    "is_partial_state_machine",
    "has_overbroad_try",
    "has_unstructured_locks",
    "has_native_constructor",
    "has_pre_super_statements",
)


def _load_mutation_baseline_summary() -> dict:
    p = Path(__file__).resolve().parent / "gates" / "mutation_baseline_summary.json"
    return json.loads(p.read_text(encoding="utf-8"))


_MUTATION_BASELINE_SUMMARY = _load_mutation_baseline_summary()
_MUT_NE_PCT_1DP = f"{_MUTATION_BASELINE_SUMMARY['non_equiv_pct']:.1f}%"


def _has_unstructured_locks(source: str) -> bool:
    if "// monitor-" not in source:
        return False
    return any(
        match[0].startswith(("// monitor-enter(", "// monitor-exit("))
        for match in _JAVA_LITERAL_OR_COMMENT_RE.finditer(source)
    )


def _has_native_constructor(source: str) -> bool:
    if "// ASC: DEX ACC_NATIVE constructor" not in source:
        return False
    return any(
        match[0].startswith("// ASC: DEX ACC_NATIVE constructor")
        for match in _JAVA_LITERAL_OR_COMMENT_RE.finditer(source)
    )


def _compute_fidelity(conf: dict) -> str:
    """Compute truthful tiered fidelity: 'verified', 'verified_synthetic', 'clean_unverified', 'synthetic', 'degraded', or 'failed'.

    Note: 'verified' means clean structuring + javac compilation + 0 shifts across all 16 static
    equivalence gates; 'verified_synthetic' means an ASC synthetic construct that likewise compiled
    cleanly with 0 shifts across all 16 gates (single-point mutation detection rate tracked in
    `droidasc/gates/mutation_baseline_summary.json`; heuristic static check, not a formal proof).
    """
    if not conf.get("decompiled_cleanly", True):
        return "failed"
    # A monitor left as a comment or a DEX ACC_NATIVE constructor compile
    # placeholder has no behavior-equivalent Java body, even when javac compiles
    # cleanly and gate checks skip the native/no-code method.
    if conf.get("has_unstructured_locks") or conf.get("has_native_constructor"):
        return "degraded"
    # Part of the class could not be read from the DEX and is not in the source.
    if conf.get("has_unreadable_dex_data"):
        return "degraded"
    if conf.get("compile_status") in ("compile_error", "syntax_error") or conf.get("has_gate_shifts"):
        return "degraded"
    is_verified = (
        conf.get("compile_status") in ("compiled_ok", "compiled_ok_isolated_sibling")
        and conf.get("gate_status") == "verified_zero_shifts"
        and not conf.get("has_gate_shifts")
    )
    if (
        conf.get("omitted_in_source")
        or conf.get("has_asc_synthetic")
        or any(conf.get(f) for f in _SPECIFIC_SYNTHETIC_FLAGS)
        or any(not m.startswith(_DEBUG_INFO_MARKER) for m in conf.get("asc_markers") or ())
    ):
        return "verified_synthetic" if is_verified else "synthetic"
    return "verified" if is_verified else "clean_unverified"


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
    has_unstructured_locks = _has_unstructured_locks(text)
    has_native_constructor = _has_native_constructor(text)
    has_pre_super_statements = (
        "// ASC: bytecode runs statement(s) before " in text
    )
    has_unreadable_dex_data = any(
        m.startswith((_DEX_DATA_MARKER, _METHOD_BODY_MARKER)) for m in markers
    )
    has_asc_synthetic = bool(
        any(not m.startswith(_DEBUG_INFO_MARKER) for m in markers)
        or has_unstructured_locks
        or has_native_constructor
        or "asc_rethrow(" in text
        or "AscThrows.<" in text
        or "AscCmp.cmp" in text
        or "class AscCmp" in text
        or "AscClass.of(" in text
        or "class AscClass" in text
        or "asc_unnamed." in text
        or "package asc_unnamed;" in text
        or "class AscStatic " in text
        or "asc_end: {" in text
    )
    conf = {
        "fidelity": "clean_unverified",
        "decompiled_cleanly": decompiled_cleanly,
        "has_unreadable_dex_data": has_unreadable_dex_data,
        "is_missing_abstract_stub": is_missing_abstract_stub,
        "has_asc_synthetic": has_asc_synthetic,
        "is_state_machine": is_state_machine,
        "is_partial_state_machine": is_partial_state_machine,
        "has_overbroad_try": has_overbroad_try,
        "has_unstructured_locks": has_unstructured_locks,
        "has_native_constructor": has_native_constructor,
        "has_pre_super_statements": has_pre_super_statements,
        "compile_status": "not_checked",
        "gate_status": "not_checked",
        "has_gate_shifts": None,
        "asc_markers": list(dict.fromkeys(markers)),
    }
    if compile_info is not None:
        conf["compile_status"] = compile_info["status"]
        if compile_info.get("diagnostics"):
            conf["compile_diagnostics"] = compile_info["diagnostics"]
        elif "diagnostics" in compile_info:
            conf["compile_diagnostics"] = compile_info["diagnostics"]
        if compile_info.get("syntax_status"):
            conf["syntax_status"] = compile_info["syntax_status"]
        if compile_info.get("compile_unavailable_reason"):
            conf["compile_unavailable_reason"] = compile_info["compile_unavailable_reason"]
        if "gate_status" in compile_info:
            conf["gate_status"] = compile_info["gate_status"]
            conf["has_gate_shifts"] = compile_info.get("has_gate_shifts")
            if "gate_shifts" in compile_info:
                conf["gate_shifts"] = compile_info["gate_shifts"]
            if "monitor_breakdown" in compile_info:
                conf["monitor_breakdown"] = compile_info["monitor_breakdown"]
            if compile_info.get("gate_unavailable_reason"):
                conf["gate_unavailable_reason"] = compile_info["gate_unavailable_reason"]
    conf["fidelity"] = _compute_fidelity(conf)
    return conf


def _compact_confidence(
    conf: dict,
    include_markers: bool = True,
    include_fidelity: bool = False,
) -> dict:
    """Strip default/unremarkable fields from `conf`. With `include_fidelity`
    the result always starts with `fidelity`, one of the six tiers: a missing
    key would not say whether the source is unverified, degraded or synthetic."""
    out = {}
    if include_fidelity:
        out["fidelity"] = conf.get("fidelity") or _compute_fidelity(conf)
    if not conf.get("decompiled_cleanly", True):
        out["decompiled_cleanly"] = False
    has_specific = False
    for flag in _SPECIFIC_SYNTHETIC_FLAGS:
        if conf.get(flag):
            out[flag] = True
            has_specific = True
    if conf.get("has_asc_synthetic") and not has_specific:
        out["has_asc_synthetic"] = True
    cs = conf.get("compile_status", "not_checked")
    if cs and cs != "not_checked":
        out["compile_status"] = cs
    if conf.get("syntax_status"):
        out["syntax_status"] = conf["syntax_status"]
    if conf.get("compile_unavailable_reason"):
        out["compile_unavailable_reason"] = conf["compile_unavailable_reason"]
    if conf.get("compile_diagnostics"):
        out["compile_diagnostics"] = conf["compile_diagnostics"]
    gs = conf.get("gate_status", "not_checked")
    if gs and gs != "not_checked":
        out["gate_status"] = gs
    if conf.get("has_gate_shifts") is not None:
        out["has_gate_shifts"] = conf["has_gate_shifts"]
    if conf.get("gate_unavailable_reason"):
        out["gate_unavailable_reason"] = conf["gate_unavailable_reason"]
    # only the gates that found something: a gate at 0 says what
    # `gate_status`/`has_gate_shifts` already say (`verbose` lists all of them)
    shifted = {gate: n for gate, n in (conf.get("gate_shifts") or {}).items() if n}
    if shifted:
        out["gate_shifts"] = shifted
    if conf.get("monitor_breakdown") and any(conf["monitor_breakdown"].values()):
        out["monitor_breakdown"] = conf["monitor_breakdown"]
    if "gate_compared_methods" in conf:
        out["gate_compared_methods"] = conf["gate_compared_methods"]
    if include_markers and conf.get("asc_markers"):
        out["asc_markers"] = conf["asc_markers"]
    return out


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
            is_native = bool(flags & 0x0100)
            is_abstract = bool(flags & 0x0400)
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
                    "is_native": is_native,
                    "is_abstract": is_abstract,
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
        cand = os.path.join(java_home, "bin", "javac" + (".exe" if os.name == "nt" else ""))
        if os.path.isfile(cand):
            return cand
    return shutil.which("javac")


def _find_android_classpath() -> str:
    cp = os.environ.get("ASC_CLASSPATH") or os.environ.get("CP")
    if cp:
        return cp
    sdk_roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        os.path.expanduser("~/Library/Android/sdk"),
        os.path.expanduser("~/Android/Sdk"),
        "/opt/android-sdk",
    ]
    for root in sdk_roots:
        if not root:
            continue
        platforms = os.path.join(root, "platforms")
        if not os.path.isdir(platforms):
            continue
        jars = []
        for entry in os.listdir(platforms):
            jar = os.path.join(platforms, entry, "android.jar")
            if os.path.isfile(jar):
                m = re.search(r"(\d+)", entry)
                jars.append((int(m.group(1)) if m else 0, entry, jar))
        if jars:
            jars.sort()
            return jars[-1][2]
    return ""


def _suggest_methods(selector: str, candidates: list, max_items: int = 5) -> list:
    """Return up to `max_items` closest `method_id` strings for a missing method query."""
    q_raw = selector.strip()
    q_base = q_raw.split("(", 1)[0].strip().lower()
    scored = []
    seen = set()
    for mid, d_name, j_name, d_desc, is_primary in candidates:
        if mid in seen:
            continue
        seen.add(mid)
        dn = (d_name or "").lower()
        jn = (j_name or "").lower()
        ratio = max(
            difflib.SequenceMatcher(None, q_base, dn).ratio(),
            difflib.SequenceMatcher(None, q_base, jn).ratio() if jn else 0.0,
            difflib.SequenceMatcher(None, q_raw.lower(), f"{dn}{d_desc.lower()}").ratio(),
        )
        if q_base and (q_base in dn or q_base in jn or dn in q_base):
            ratio += 0.35
        if is_primary:
            ratio += 0.05
        scored.append((-ratio, 0 if is_primary else 1, len(mid), mid))
    scored.sort()
    return [item[3] for item in scored[:max_items]]


def _run_class_gates(
    apk_path: str,
    dex_entry: str,
    class_desc: str,
    out_dir: Path,
    full_cp: str,
    model: dict = None,
    base_cache: dict = None,
    full_source: str = None,
    only_methods=None,
) -> dict:
    """Run all 16 bytecode, provenance, CFG, expression/scope, and branch-polarity equivalence gates against `out_dir` for `class_desc`."""
    try:
        from droidasc.gates import (
            _apply_util_hooks,
            _load_targeted_dex_model,
            _reset_util_hooks,
            compare_cfg,
            compare_consts,
            compare_expr_and_scopes,
            compare_fields_and_types,
            compare_invokes,
        )
    except Exception as exc:
        return {
            "gate_status": "unavailable",
            "has_gate_shifts": None,
            "gate_unavailable_reason": f"Failed to load droidasc.gates checkers: {type(exc).__name__}: {exc}",
        }

    if model is None:
        model = _load_targeted_dex_model(apk_path, [class_desc], base_cache=base_cache)
    try:
        _apply_util_hooks(model)
        prefix = class_desc[:-1] + "$"
        sub_records = {
            d: rec
            for d, rec in model["cls_records"].items()
            if d == class_desc or d.startswith(prefix)
        }
        sub_model = dict(model, cls_records=sub_records)
        inv = compare_invokes(model, out_dir, classpath=full_cp, only_methods=only_methods)
        cst = compare_consts(sub_model, out_dir, classpath=full_cp, only_methods=only_methods)
        ftc = compare_fields_and_types(model, out_dir, classpath=full_cp)
        cfg = compare_cfg(sub_model, out_dir, classpath=full_cp)
        exp = compare_expr_and_scopes(model, out_dir, classpath=full_cp, only_methods=only_methods)
    finally:
        _reset_util_hooks()

    buckets = {
        "overload": inv["overload_shifts"],
        "order": inv["order_shifts"],
        "provenance": inv.get("provenance_shifts", []),
        "const": cst["const_shifts"],
        "field_const": cst["field_const_shifts"],
        "field": ftc["field_shifts"],
        "type": ftc["type_shifts"],
        "cond": cfg["cond_shifts"],
        "switch": cfg["switch_shifts"],
        "loop": cfg["loop_shifts"],
        "path": cfg["path_shifts"],
        "arith": exp["arith_shifts"],
        "array": exp["array_shifts"],
        "return": exp["return_shifts"],
        "monitor": exp["monitor_shifts"],
        "try": exp["try_shifts"],
        "polarity": exp["polarity_shifts"],
    }
    counts = {k: len(v) for k, v in buckets.items()}
    dex_desc_of_bin = model.get("dex_desc_of_bin", {})
    per_method = {}
    per_class = {}
    for k, items in buckets.items():
        for entry in items:
            if not isinstance(entry, (tuple, list)) or not entry:
                continue
            b0 = entry[0]
            edesc = b0 if (isinstance(b0, str) and b0.startswith("L") and b0.endswith(";")) else dex_desc_of_bin.get(b0)
            if edesc:
                per_class.setdefault(edesc, Counter())[k] += 1
            if k == "field_const":
                continue
            if len(entry) >= 3:
                mkey = f"{entry[1]}{entry[2]}"
                if edesc:
                    per_method.setdefault(f"{edesc}->{mkey}", Counter())[k] += 1
                if edesc is None or edesc == class_desc:
                    per_method.setdefault(mkey, Counter())[k] += 1

    has_unstructured_src = bool(full_source and _has_unstructured_locks(full_source))
    mon_structured = 0
    mon_degraded = 0
    for entry in buckets["monitor"]:
        det = entry[3] if isinstance(entry, (tuple, list)) and len(entry) >= 4 else None
        if (
            has_unstructured_src
            and isinstance(det, (tuple, list))
            and len(det) >= 3
            and det[0] == "monitor_presence_shift"
            and det[2] < det[1]
        ):
            mon_degraded += 1
        else:
            mon_structured += 1
    monitor_breakdown = {
        "structured_shift": mon_structured,
        "degraded_presence": mon_degraded,
    }

    has_shifts = any(c > 0 for c in counts.values())
    return {
        "gate_status": "shifts_detected" if has_shifts else "verified_zero_shifts",
        "has_gate_shifts": has_shifts,
        "gate_compared_methods": inv["stats"]["compared_methods"],
        "gate_shifts": counts,
        "monitor_breakdown": monitor_breakdown,
        "per_method_shifts": {mk: dict(cnt) for mk, cnt in per_method.items()},
        "per_class_shifts": {ck: dict(cnt) for ck, cnt in per_class.items()},
    }


def _verify_java_compile(
    full_source: str,
    line_range: tuple = None,
    apk_path: str = None,
    dex_entry: str = None,
    class_desc: str = None,
    stubs_cache: dict = None,
    only_methods=None,
) -> dict:
    """Run `javac` on `full_source` (generating targeted `.class` stubs + running all 16 equivalence gates)."""
    compiler = _find_javac()
    if not compiler:
        return {
            "status": "unavailable",
            "compile_unavailable_reason": (
                "javac not found; install a JDK (11+) and set JAVA_HOME or add javac to PATH."
            ),
            "diagnostics": [],
            "gate_status": "unavailable",
            "gate_unavailable_reason": "Requires compiled .class output from javac.",
            "has_gate_shifts": None,
        }

    cp = _find_android_classpath()
    src_to_compile = _rewrite_nested_platform_names(full_source, cp)
    pkg_match = re.search(r"(?m)^\s*package\s+([A-Za-z0-9_.$]+)\s*;", src_to_compile)
    pkg_rel = pkg_match.group(1).replace(".", "/") if pkg_match else ""
    cls_match = _DECLARED_TYPE_RE.search(src_to_compile)
    short_name = cls_match.group(1) if cls_match else "Decompiled"

    try_full_compile = bool(cp or apk_path)
    with tempfile.TemporaryDirectory() as tmp:
        src_path = Path(tmp) / pkg_rel / f"{short_name}.java"
        out_dir = Path(tmp) / "out"
        stubs_jar_path = Path(tmp) / "stubs.jar"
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

        def run_parse_only():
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
            return [
                {"line": int(m.group(2)), "message": m.group(3).strip()}
                for m in _JAVAC_ERR_RE.finditer(p_parse.stderr)
                if line_range is None or (line_range[0] <= int(m.group(2)) <= line_range[1])
            ]

        if not try_full_compile:
            diags_p = run_parse_only()
            return {
                "status": "syntax_error" if diags_p else "unavailable",
                "syntax_status": "syntax_error" if diags_p else "syntax_ok",
                "compile_unavailable_reason": (
                    "Android framework classpath (android.jar) not configured; set ASC_CLASSPATH "
                    "or ANDROID_HOME for full type-checked compilation."
                ),
                "diagnostics": diags_p[:50],
                "gate_status": "unavailable",
                "gate_unavailable_reason": "Requires full javac compilation with android.jar.",
                "has_gate_shifts": None,
            }

        targeted_model = None
        base_cache = stubs_cache if stubs_cache is not None else {}
        effective_cp = cp or ""
        if apk_path and class_desc:
            try:
                from droidasc.gates import _load_targeted_dex_model, _reset_util_hooks, build_stubs

                targeted_model = _load_targeted_dex_model(
                    apk_path,
                    [class_desc],
                    source_text=src_to_compile,
                    base_cache=base_cache,
                )
                try:
                    build_stubs(targeted_model, stubs_jar_path)
                finally:
                    _reset_util_hooks()
                effective_cp = (
                    f"{stubs_jar_path}{os.pathsep}{effective_cp}"
                    if effective_cp
                    else str(stubs_jar_path)
                )
            except Exception:
                targeted_model = None

        cmd = list(base_cmd)
        if effective_cp:
            cmd += ["-cp", effective_cp]
        cmd.append(str(src_path))
        ok_label, err_label = "compiled_ok", "compile_error"

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except Exception as exc:
            return {
                "status": "unavailable",
                "compile_unavailable_reason": f"javac execution failed: {type(exc).__name__}: {exc}",
                "diagnostics": [],
                "gate_status": "unavailable",
                "gate_unavailable_reason": "javac execution failed.",
                "has_gate_shifts": None,
            }

        if not cp and try_full_compile and proc.returncode != 0:
            diags_p = run_parse_only()
            return {
                "status": "syntax_error" if diags_p else "unavailable",
                "syntax_status": "syntax_error" if diags_p else "syntax_ok",
                "compile_unavailable_reason": (
                    "Android framework classpath (android.jar) not found; set ASC_CLASSPATH=/path/to/android.jar "
                    "or ANDROID_HOME to enable full type-checked compilation (javac syntax PARSE check ran)."
                ),
                "diagnostics": diags_p[:50],
                "gate_status": "unavailable",
                "gate_unavailable_reason": "Full javac compilation requires android.jar (set ASC_CLASSPATH or ANDROID_HOME).",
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
            gate_info = _run_class_gates(
                apk_path,
                dex_entry,
                class_desc,
                out_dir,
                effective_cp,
                model=targeted_model,
                base_cache=base_cache,
                full_source=full_source,
                only_methods=only_methods,
            )
            res.update(gate_info)
        elif (
            res["status"] == "compile_error"
            and apk_path
            and class_desc
            and diags
            and line_range is None
        ):
            # Sound sibling-method isolation: stub ONLY failing member bodies /
            # failing declarations / failing nested types in a temp copy so
            # untouched clean sibling methods compile verbatim and run all 16 gates.
            from droidasc.gates.sibling_isolate import isolate_failing_methods_for_verify

            cur_iso = src_to_compile
            cur_err_lines = [d["line"] for d in diags]
            acc_excl = []
            iso_ok = False
            iso_out_dir = Path(tmp) / "iso_out"
            iso_src_path = Path(tmp) / "iso_src" / pkg_rel / f"{short_name}.java"
            iso_src_path.parent.mkdir(parents=True, exist_ok=True)
            for _ in range(3):
                nxt_iso, ex_rngs = isolate_failing_methods_for_verify(cur_iso, cur_err_lines)
                if nxt_iso is None or nxt_iso == cur_iso:
                    break
                cur_iso = nxt_iso
                acc_excl.extend(ex_rngs)
                shutil.rmtree(iso_out_dir, ignore_errors=True)
                iso_out_dir.mkdir(parents=True, exist_ok=True)
                iso_src_path.write_text(cur_iso, encoding="utf-8")
                iso_cmd = list(base_cmd[:-2]) + ["-d", str(iso_out_dir)]
                if effective_cp:
                    iso_cmd += ["-cp", effective_cp]
                iso_cmd.append(str(iso_src_path))
                try:
                    iso_proc = subprocess.run(iso_cmd, capture_output=True, text=True, timeout=60)
                except Exception:
                    break
                if iso_proc.returncode == 0:
                    iso_ok = True
                    break
                cur_err_lines = [int(m.group(2)) for m in _JAVAC_ERR_RE.finditer(iso_proc.stderr)]
                if not cur_err_lines:
                    break
            if iso_ok:
                gate_info = _run_class_gates(
                    apk_path,
                    dex_entry,
                    class_desc,
                    iso_out_dir,
                    effective_cp,
                    model=targeted_model,
                    base_cache=base_cache,
                    full_source=full_source,
                    only_methods=only_methods,
                )
                res.update(gate_info)
                res["isolated_sibling_verify"] = True
                res["excluded_line_ranges"] = [list(r) for r in acc_excl]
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
                m_acc = getattr(m_obj, "access", None) or ()
                proto_info.append(
                    (
                        dec_mod._dalvik_class_name(m_obj.cls_name),
                        m_obj.name,
                        m_obj.triple[2].replace(" ", ""),
                        s_val,
                        "native" in m_acc,
                        "abstract" in m_acc,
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
            c_desc, d_name, d_desc, j_name, is_native, is_abstract = pinfo[0]
        else:
            c_desc = fallback_owner
            d_name, d_desc, j_name = "<unknown>", "()V", "<unknown>"
            sig_hdr = m_text.split("{", 1)[0]
            is_native = bool(re.search(r"\bnative\b", sig_hdr))
            is_abstract = bool(re.search(r"\babstract\b", sig_hdr))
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
                "is_native": is_native,
                "is_abstract": is_abstract,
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

    _apply_unreadable_method_markers(header, methods)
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


def _apply_unreadable_method_markers(header: str, methods: list) -> None:
    """The lines at the top of a class that say a method lost its body or
    its try blocks name the method; its own text does not say it. Its
    confidence has to: a method without its body is `failed`, one without
    its try blocks is `degraded`."""
    if _METHOD_BODY_MARKER not in header and _DEX_DATA_MARKER not in header:
        return
    by_id = {}
    for m in methods:
        by_id.setdefault(m["method_id"], m)
    for line in header.splitlines():
        for marker in (_METHOD_BODY_MARKER, _DEX_DATA_MARKER):
            if not line.startswith(marker + " "):
                continue
            rest = line[len(marker) + 1 :]
            close = rest.find(")")
            end = rest.find(": ", close) if close >= 0 and "->" in rest[:close] else -1
            m = by_id.get(rest[:end]) if end >= 0 else None
            if m is None:
                continue
            conf = m["confidence"]
            conf["asc_markers"] = list(dict.fromkeys(conf["asc_markers"] + [line]))
            conf["has_asc_synthetic"] = True
            conf["has_unreadable_dex_data"] = True
            if marker == _METHOD_BODY_MARKER:
                conf["decompiled_cleanly"] = False
            conf["fidelity"] = _compute_fidelity(conf)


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


class AmbiguousClassName(ValueError):
    """A short class name that several classes of the APK have."""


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
        self._search_cache = OrderedDict()
        self._dex_catalog = None
        self._dex_buf_cache = OrderedDict()
        self._short_names = None
        self._short_name_hits = {}
        self._code_index = None

    # whether this process has decompiled a class (see search_source)
    _scan_warm = False

    # Set by the server: called as checkpoint(done, total) where a long
    # tool can be stopped with nothing left half-done. It raises
    # RequestCancelled if the client has cancelled the request.
    checkpoint = None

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
        self._search_cache.clear()
        self._short_names = None
        self._short_name_hits.clear()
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
        if hit is None and desc.startswith("Lasc_unnamed/"):
            # Synthetic display package `asc_unnamed` maps back to canonical default-package DEX descriptor.
            cand_root = "L" + desc[len("Lasc_unnamed/"):]
            hit = self.apk_handler.get_class_dex(cand_root)
            if hit is not None:
                desc = cand_root
            else:
                desc = cand_root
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
            found = self._classes_by_short_name(class_name)
            if len(found) == 1:
                desc = found[0]
                hit = self.apk_handler.get_class_dex(desc)
                if hit is not None:
                    self._short_name_hits[class_name.strip()] = desc
            elif found:
                raise AmbiguousClassName(
                    f"Class name '{class_name.strip()}' is ambiguous: {len(found)} classes match. "
                    f"Candidates: {found[:5]}. Pass one of these class ids."
                )
        if hit is None:
            near = self._closest_class_ids(class_name)
            hint = f" Closest candidates: {near}." if near else ""
            raise ValueError(f"Class {desc} not found in APK.{hint}")
        return desc, hit[0], hit[1]

    def _short_name_index(self) -> dict:
        """`$`-suffixes of the last path segment of every class id (and of its
        renamed alias) -> class ids: `Inner`, `Outer$Inner` for `La/Outer$Inner;`."""
        if self._short_names is None:
            index = {}
            for desc in self._ensure_classes():
                shown = [desc]
                alias = self.names.cls(desc) if self.names else None
                if alias and alias != desc:
                    shown.append(alias)
                for text in shown:
                    parts = text[1:-1].rsplit("/", 1)[-1].split("$")
                    for start in range(len(parts)):
                        key = "$".join(parts[start:])
                        if key and not key.isdigit():
                            index.setdefault(key, []).append((text, desc))
            self._short_names = index
        return self._short_names

    def _classes_by_short_name(self, class_name: str) -> list:
        """Class ids `class_name` names without (all of) its package:
        `HeadersReader`, `http1.HeadersReader`, `Outer.Inner`, `Outer$Inner`."""
        body = _format_class_descriptor(class_name)[1:-1]
        if not body or body.startswith("["):
            return []
        segments = body.split("/")
        index = self._short_name_index()
        found = {}
        # the last k segments may be nesting written with dots (`Outer.Inner`)
        for nested in range(1, len(segments) + 1):
            tail = "$".join(segments[-nested:])
            lead = "/".join(segments[:-nested])
            wanted = (lead + "/" if lead else "") + tail
            for shown, desc in index.get(tail, ()):
                inner = shown[1:-1]
                if inner == wanted or inner.endswith(("/" + wanted, "$" + wanted)):
                    found.setdefault(desc, None)
        return sorted(found, key=lambda d: (d.count("$"), len(d), d))

    def _closest_class_ids(self, class_name: str, max_items: int = 5) -> list:
        wanted = _format_class_descriptor(class_name)[1:-1].replace("$", "/").rsplit("/", 1)[-1]
        index = self._short_name_index()
        keys = difflib.get_close_matches(wanted, list(index), n=max_items, cutoff=0.6)
        if len(keys) < max_items:
            low = wanted.lower()
            keys += [k for k in index if k not in keys and low == k.lower()]
        out = []
        for key in keys:
            for _shown, desc in index[key]:
                if desc not in out:
                    out.append(desc)
        return out[:max_items]

    def short_name_resolution(self, class_name) -> str:
        """The class id `class_name` was resolved to by its short name in this
        session, None if it was (or would have been) taken as written."""
        if not isinstance(class_name, str):
            return None
        return self._short_name_hits.get(class_name.strip())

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
        from droidasc.asc_client import xref_extras

        res = {
            "apk_path": self.input_path,
            "dex_count": dex_count,
            "total_classes": len(classes),
            "manifest": manifest_info,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        native_libs = xref_extras.list_apk_native_libraries(self.apk_path)
        if native_libs:
            res["native_libraries"] = native_libs
        return res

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
        items = []
        for pkg, cnt in page:
            is_lib = any(pkg == lp[:-1] or pkg.startswith(lp) for lp in _LIBRARY_PREFIXES)
            ent = {"package": pkg, "class_count": cnt}
            if is_lib:
                ent["is_likely_library"] = True
            items.append(ent)
        next_off = offset + len(items)
        res = {
            "total_classes": len(classes),
            "total_packages": total_pkgs,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total_pkgs,
            "packages": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if next_off < total_pkgs:
            res["next_offset"] = next_off
        return res

    def list_classes(
        self,
        prefix: str = None,
        query: str = None,
        regex: bool = False,
        offset: int = 0,
        limit: int = 200,
        verbose: bool = False,
    ) -> dict:
        t0 = time.perf_counter()
        offset = max(0, int(offset))
        limit = max(1, min(5000, int(limit)))
        norm_prefix = None
        if prefix:
            p = prefix.strip()
            norm_prefix = p if p.startswith("L") else ("L" + p.replace(".", "/"))
        all_cls = self._ensure_classes()
        if norm_prefix:
            matched = [
                c
                for c in all_cls
                if c.startswith(norm_prefix)
                or (
                    self.names
                    and self.names.cls(c)
                    and self.names.cls(c).startswith(norm_prefix)
                )
            ]
        else:
            matched = list(all_cls)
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
        renamed_map = {}
        if verbose:
            items = []
            for desc in page:
                shown = (self.names.cls(desc) if self.names else None) or desc
                items.append(
                    {
                        "class_id": desc,
                        "java_name": shown[1:-1].replace("/", "."),
                    }
                )
        else:
            items = list(page)
            if self.names:
                for desc in page:
                    alias = self.names.cls(desc)
                    if alias and alias != desc:
                        renamed_map[desc] = alias[1:-1].replace("/", ".")
        next_off = offset + len(items)
        res = {
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "classes": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if next_off < total:
            res["next_offset"] = next_off
        if renamed_map:
            res["renamed"] = renamed_map
        return res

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

    def _format_method_groups(
        self,
        info: dict,
        offset: int = 0,
        limit: int = 100,
        include_nested: bool = True,
        verbose: bool = False,
    ) -> tuple:
        primary_cid = info["class_id"]
        by_cid = OrderedDict()
        by_cid[primary_cid] = []
        for m in info["methods"]:
            cid = m["class_id"]
            if not include_nested and cid != primary_cid:
                continue
            by_cid.setdefault(cid, []).append(m)
        if not by_cid[primary_cid]:
            by_cid.pop(primary_cid, None)

        ordered = [m for grp_ms in by_cid.values() for m in grp_ms]
        total = len(ordered)
        omitted_total = sum(1 for m in ordered if m.get("omitted_in_source"))
        offset = max(0, int(offset))
        limit = max(1, min(1000, int(limit)))
        page = ordered[offset : offset + limit]

        paged_groups = OrderedDict()
        for m in page:
            paged_groups.setdefault(m["class_id"], []).append(m)

        groups = []
        for cid, gms in paged_groups.items():
            grp = {"class_id": cid}
            if self.names:
                alias = self.names.cls(cid)
                if alias and alias != cid:
                    grp["java_name"] = alias[1:-1].replace("/", ".")
            if cid != primary_cid:
                grp["nested"] = (
                    "lambda" if "ExternalSyntheticLambda" in cid else "inner"
                )
            formatted_ms = []
            for m in gms:
                if verbose:
                    entry = {
                        "method_id": m["method_id"],
                        "class_id": m["class_id"],
                        "dex_name": m["dex_name"],
                        "java_name": m["java_name"],
                        "descriptor": m["descriptor"],
                        "is_native": bool(m.get("is_native")),
                        "is_abstract": bool(m.get("is_abstract")),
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
                    formatted_ms.append(entry)
                else:
                    parts = [f"{m['dex_name']}{m['descriptor']}"]
                    if m["start_line"] is not None:
                        parts.append(f"L{m['start_line']}-{m['end_line']}")
                    tags = []
                    jname = m.get("java_name")
                    dname = m["dex_name"]
                    if jname and jname != dname and dname not in ("<init>", "<clinit>"):
                        tags.append(f"java_name={jname}")
                    if m.get("is_native"):
                        tags.append("native")
                    if m.get("is_abstract"):
                        tags.append("abstract")
                    if m.get("omitted_in_source"):
                        reason = m.get("omitted_reason") or "true"
                        tags.append(f"omitted:{reason}")
                        if m.get("is_bridge"):
                            tags.append("bridge")
                        if m.get("is_synthetic"):
                            tags.append("synthetic")
                        if m.get("forwards_to"):
                            tags.append(f"->{m['forwards_to']}")
                    _SHORT_FLAGS = {
                        "has_pre_super_statements": "pre_super",
                        "is_missing_abstract_stub": "missing_abstract",
                        "is_partial_state_machine": "partial_sm",
                        "is_state_machine": "state_machine",
                        "has_overbroad_try": "overbroad_try",
                        "has_unstructured_locks": "unstructured_locks",
                        "has_native_constructor": "native_ctor",
                        "has_unreadable_dex_data": "unreadable_dex_data",
                        "has_asc_synthetic": "asc_synthetic",
                    }
                    c_comp = _compact_confidence(m["confidence"], include_markers=False)
                    for fk, fv in c_comp.items():
                        short_fk = _SHORT_FLAGS.get(fk, fk)
                        tags.append(short_fk if fv is True else f"{short_fk}={fv}")
                    if tags:
                        parts.append("[" + ",".join(tags) + "]")
                    formatted_ms.append(" ".join(parts))
            grp["methods"] = formatted_ms
            groups.append(grp)
        return groups, total, omitted_total, offset, limit, len(page)

    def list_methods(
        self,
        class_name: str,
        offset: int = 0,
        limit: int = 100,
        include_nested: bool = True,
        verbose: bool = False,
    ) -> dict:
        t0 = time.perf_counter()
        info = self._resolve_and_load_class(class_name)
        groups, total, omitted_total, offset, limit, page_len = self._format_method_groups(
            info,
            offset=offset,
            limit=limit,
            include_nested=include_nested,
            verbose=verbose,
        )
        next_off = offset + page_len
        res = {
            "class_id": info["class_id"],
            "dex_entry": info["dex_name"],
            "method_count": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "groups": groups,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if omitted_total:
            res["omitted_method_count"] = omitted_total
        if next_off < total:
            res["next_offset"] = next_off
        return res

    def _parse_single_class_def(self, class_name: str):
        from droidasc.asc_client import asc_handler as ah_mod

        desc, dex_name, dex_buf = self._locate_class_dex(class_name)
        ah_mod._lazy_import()
        from dadguard.core.dex import DEX as DadDex

        manager = ah_mod._DexManager(memoryview(dex_buf), debug=False)
        rebuilt_bytes = manager.extract_and_rebuild(desc)
        if not rebuilt_bytes:
            raise ValueError(f"Class {desc} could not be parsed from {dex_name}.")
        classes = DadDex(bytes(rebuilt_bytes)).get_classes()
        if not classes:
            raise ValueError(f"Class {desc} definition missing in rebuilt DEX.")
        # what of the class could not be read from the DEX, for the callers
        # that list its fields or its bytecode to pass on
        self._last_class_def_warnings = [
            w if w.startswith("// ASC: ") else f"// ASC: warning: {w}" for w in manager.warnings
        ]
        return desc, dex_name, classes[0]

    def _with_class_def_warnings(self, result: dict) -> dict:
        warnings = self.__dict__.get("_last_class_def_warnings")
        if warnings:
            result["warnings"] = warnings
        return result

    def list_fields(self, class_name: str, verbose: bool = False) -> dict:
        from dadguard.decompiler import decompile as dec_cls, util

        t0 = time.perf_counter()
        desc, dex_name, cdef = self._parse_single_class_def(class_name)
        fields = list(cdef.get_fields())
        ov_map = util.build_field_overload_map(
            [(f.get_name(), f.get_descriptor().replace(" ", "")) for f in fields],
            desc,
        )
        items = []
        for f in fields:
            raw_name = f.get_name()
            f_desc = f.get_descriptor().replace(" ", "")
            alias = (
                (self.names.field(desc, raw_name, f_desc) if self.names else None)
                or ov_map.get((raw_name, f_desc))
                or util.field_name(raw_name)
            )
            init_val = dec_cls.field_initializer(f)
            acc = f.get_access_flags_string()
            fid = f"{desc}->{raw_name}:{f_desc}"
            if verbose:
                items.append(
                    {
                        "field_id": fid,
                        "class_id": desc,
                        "dex_name": raw_name,
                        "java_name": alias,
                        "descriptor": f_desc,
                        "access": acc,
                        "initial_value": init_val,
                    }
                )
            else:
                ent = {"field_id": fid}
                if acc:
                    ent["access"] = acc
                if alias and alias != raw_name:
                    ent["java_name"] = alias
                if init_val is not None:
                    ent["initial_value"] = init_val
                items.append(ent)
        return self._with_class_def_warnings({
            "class_id": desc,
            "dex_entry": dex_name,
            "field_count": len(items),
            "fields": items,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        })

    def get_dalvik_bytecode(
        self,
        target: str = None,
        class_name: str = None,
        method: str = None,
        include_hex: bool = False,
        offset: int = 0,
        limit: int = 200,
    ) -> dict:
        import struct
        from dadguard.decompiler import util
        from droidasc.asc_client import xref_extras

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
        class_def_warnings = self.__dict__.get("_last_class_def_warnings")
        _, _, orig_dex_buf = self._locate_class_dex(desc)
        orig_locs = xref_extras.locate_original_dex_methods(orig_dex_buf, desc)
        orig_mv = memoryview(orig_dex_buf)
        selector_clean = selector.replace(" ", "") if selector else None
        out_methods = []
        all_cands = []
        for enc in cdef.get_methods():
            d_name = enc.get_name()
            d_desc = enc.get_descriptor().replace(" ", "")
            j_name = (
                (self.names.method(desc, d_name, d_desc) if self.names else None)
                or util.java_name(d_name)
            )
            mid = f"{desc}->{d_name}{d_desc}"
            all_cands.append((mid, d_name, j_name, d_desc, True))
            if selector_clean and not _selector_matches_method(
                selector_clean, d_name, j_name, d_desc
            ):
                continue
            orig_meta = orig_locs.get((d_name, d_desc), {})
            code_item_off = orig_meta.get("code_item_offset")
            insns_off = orig_meta.get("insns_offset")
            code = enc.get_code()
            insns = []
            tries = []
            regs = 0
            ins_sz = 0
            outs_sz = orig_meta.get("outs_size", 0)
            byte_off = 0
            if code is not None:
                regs = code.registers_size
                ins_sz = code.ins_size
                outs_sz = getattr(code, "outs_size", outs_sz)
                for ins in enc.get_instructions():
                    ins_len = ins.get_length()
                    try:
                        ops = ins.get_output(byte_off)
                    except Exception:
                        ops = "<operands unavailable>"
                    asm_line = f"{byte_off // 2:04x}: {ins.get_name()} {ops}".rstrip()
                    if include_hex:
                        if insns_off is not None and insns_off + byte_off + ins_len <= len(orig_mv):
                            raw_ins = orig_mv[insns_off + byte_off : insns_off + byte_off + ins_len]
                            file_off = insns_off + byte_off
                        else:
                            raw_ins = memoryview(ins.get_raw())
                            file_off = byte_off
                        even_len = len(raw_ins) - (len(raw_ins) % 2)
                        hex_units = " ".join(
                            f"{struct.unpack_from('<H', raw_ins, j)[0]:04x}"
                            for j in range(0, even_len, 2)
                        )
                        insns.append(f"[0x{file_off:08x}] {hex_units} | {asm_line}")
                    else:
                        insns.append(asm_line)
                    byte_off += ins_len
                handler_by_rel = {}
                if getattr(code, "handlers", None) is not None:
                    hbase = code.handlers.get_off()
                    for eh in code.handlers.get_list() or ():
                        handler_by_rel[eh.get_off() - hbase] = eh
                for tr in getattr(code, "tries", ()) or ():
                    s_unit = tr.get_start_addr()
                    u_cnt = tr.get_insn_count()
                    eh = handler_by_rel.get(tr.get_handler_off())
                    typed_handlers = []
                    catch_all_unit = None
                    if eh is not None:
                        for pair in eh.get_handlers() or ():
                            typed_handlers.append(
                                {
                                    "type": code.CM.get_type(pair.get_type_idx()),
                                    "handler_unit": pair.get_addr(),
                                }
                            )
                        if eh.get_size() <= 0:
                            catch_all_unit = eh.get_catch_all_addr()
                    tr_obj = {
                        "start_unit": s_unit,
                        "end_unit": s_unit + u_cnt,
                        "unit_count": u_cnt,
                        "handlers": typed_handlers,
                    }
                    if catch_all_unit is not None:
                        tr_obj["catch_all_unit"] = catch_all_unit
                    tries.append(tr_obj)
            total_insns = len(insns)
            eff_off = max(0, int(offset or 0))
            raw_lim = 200 if limit is None else int(limit)
            if raw_lim <= 0:
                sliced_insns = insns[eff_off:]
            else:
                eff_lim = min(5000, max(1, raw_lim))
                sliced_insns = insns[eff_off : eff_off + eff_lim]
            next_off = eff_off + len(sliced_insns)
            m_entry = {
                "method_id": f"{desc}->{d_name}{d_desc}",
                "access": enc.get_access_flags_string(),
                "code_item_offset": code_item_off,
                "insns_offset": insns_off,
                "insns_byte_size": orig_meta.get("insns_byte_size", byte_off),
                "registers": regs,
                "ins_size": ins_sz,
                "outs_size": outs_sz,
                "instruction_count": total_insns,
                "offset": eff_off,
                "returned_instructions": len(sliced_insns),
                "has_more": next_off < total_insns,
                "tries": tries,
                "instructions": sliced_insns,
            }
            if next_off < total_insns:
                m_entry["next_offset"] = next_off
            out_methods.append(m_entry)
        if selector_clean and not out_methods:
            near = _suggest_methods(selector, all_cands, max_items=5)
            hint = f" Closest candidates: {near}." if near else ""
            raise ValueError(
                f"Method '{selector}' not found in {desc}.{hint} "
                f"Use list_methods(class_name='{desc}') to list all methods."
            )
        result = {
            "class_id": desc,
            "dex_entry": dex_name,
            "method_count": len(out_methods),
            "methods": out_methods,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if class_def_warnings:
            result["warnings"] = class_def_warnings
        return result

    def _apk_verify_digest(self) -> str:
        cached = self.__dict__.get("_cached_apk_verify_digest")
        if cached:
            return cached
        sib = getattr(self.asc_handler, "siblings", None)
        apk_info = getattr(sib, "_apk_info", None) if sib is not None else None
        if apk_info and len(apk_info) >= 3 and apk_info[2]:
            digest = str(apk_info[2])
        else:
            try:
                raw = Path(self.apk_path).read_bytes()
                digest = hashlib.sha256(raw).hexdigest()[:32]
            except OSError:
                digest = str(self.apk_path)
        self._cached_apk_verify_digest = digest
        return digest

    def _top_verifiable_info(self, info: dict) -> dict:
        cid = info["class_id"]
        if "$" not in cid:
            return info
        from dadguard.decompiler import util

        cls_set = self.__dict__.get("_class_desc_set")
        if cls_set is None:
            cls_set = set(self._ensure_classes())
            self._class_desc_set = cls_set
        top_cid = cid
        cur = cid
        while "$" in cur:
            np = util.nested_parent(cur)
            if not np:
                break
            parent_d = np[0]
            if parent_d in cls_set:
                top_cid = parent_d
            cur = parent_d
        if top_cid != cid:
            try:
                top_info = self._resolve_and_load_class(top_cid)
                if top_info.get("dex_name") == info.get("dex_name"):
                    return top_info
            except Exception:
                pass
        return info

    _VERIFY_CACHE_TAG = "g16_v4"

    def _verify_cache_key(self, info: dict) -> str:
        from droidasc.asc_client import disk_cache

        src_sha = info.get("_source_sha256")
        if not src_sha:
            src_sha = hashlib.sha256(info["source"].encode("utf-8")).hexdigest()[:32]
            info["_source_sha256"] = src_sha
        return disk_cache.make_key("verify", [self._VERIFY_CACHE_TAG, self._apk_verify_digest(), info["class_id"], src_sha])

    def _lookup_cached_verify(self, info: dict):
        v_info = self._top_verifiable_info(info)
        mem = v_info.get("_cached_verify")
        if isinstance(mem, dict):
            return mem
        from droidasc.asc_client import disk_cache

        raw = disk_cache.read_json("verify", self._verify_cache_key(v_info))
        if isinstance(raw, dict) and (raw.get("status") == "compiled_ok" or raw.get("isolated_sibling_verify")):
            v_info["_cached_verify"] = raw
            return raw
        return None

    def _verify_or_load_class(self, info: dict) -> dict:
        v_info = self._top_verifiable_info(info)
        if _find_javac():
            cached = self._lookup_cached_verify(v_info)
            if cached is not None:
                return cached
        stubs_cache = self.__dict__.setdefault("_stubs_cache", {})
        cinfo = _verify_java_compile(
            v_info["source"],
            apk_path=self.apk_path,
            dex_entry=v_info["dex_name"],
            class_desc=v_info["class_id"],
            stubs_cache=stubs_cache,
        )
        self._reload_names()
        if (
            cinfo.get("status") == "compiled_ok" or cinfo.get("isolated_sibling_verify")
        ) and cinfo.get("gate_status") in (
            "verified_zero_shifts",
            "shifts_detected",
        ):
            v_info["_cached_verify"] = cinfo
            from droidasc.asc_client import disk_cache

            disk_cache.write_json("verify", self._verify_cache_key(v_info), cinfo)
        return cinfo

    def _method_verify_cache_key(self, v_info: dict, target_methods: frozenset) -> str:
        from droidasc.asc_client import disk_cache

        src_sha = v_info.get("_source_sha256")
        if not src_sha:
            src_sha = hashlib.sha256(v_info["source"].encode("utf-8")).hexdigest()[:32]
            v_info["_source_sha256"] = src_sha
        m_sig = sorted(f"{c}->{n}" for c, n in target_methods)
        return disk_cache.make_key(
            "verify",
            [self._VERIFY_CACHE_TAG, "m", self._apk_verify_digest(), v_info["class_id"], src_sha] + m_sig,
        )

    def _lookup_cached_method_verify(self, info: dict, matches: list):
        cls_hit = self._lookup_cached_verify(info)
        if cls_hit is not None:
            return cls_hit
        v_info = self._top_verifiable_info(info)
        target_methods = frozenset(
            {(m["class_id"], m["dex_name"]) for m in matches}
            | {(m["class_id"], m["java_name"]) for m in matches}
        )
        mcache = v_info.get("_cached_method_verify")
        if isinstance(mcache, dict) and target_methods in mcache:
            return mcache[target_methods]
        from droidasc.asc_client import disk_cache

        raw = disk_cache.read_json("verify", self._method_verify_cache_key(v_info, target_methods))
        if isinstance(raw, dict) and (raw.get("status") == "compiled_ok" or raw.get("isolated_sibling_verify")):
            v_info.setdefault("_cached_method_verify", {})[target_methods] = raw
            return raw
        return None

    def _verify_or_load_methods(self, info: dict, matches: list) -> dict:
        v_info = self._top_verifiable_info(info)
        if len(v_info.get("methods", ())) <= 12:
            return self._verify_or_load_class(info)
        if _find_javac():
            cached = self._lookup_cached_method_verify(info, matches)
            if cached is not None:
                return cached
        target_methods = frozenset(
            {(m["class_id"], m["dex_name"]) for m in matches}
            | {(m["class_id"], m["java_name"]) for m in matches}
        )
        stubs_cache = self.__dict__.setdefault("_stubs_cache", {})
        cinfo = _verify_java_compile(
            v_info["source"],
            apk_path=self.apk_path,
            dex_entry=v_info["dex_name"],
            class_desc=v_info["class_id"],
            stubs_cache=stubs_cache,
            only_methods=target_methods,
        )
        self._reload_names()
        if (
            cinfo.get("status") == "compiled_ok" or cinfo.get("isolated_sibling_verify")
        ) and cinfo.get("gate_status") in (
            "verified_zero_shifts",
            "shifts_detected",
        ):
            v_info.setdefault("_cached_method_verify", {})[target_methods] = cinfo
            from droidasc.asc_client import disk_cache

            disk_cache.write_json("verify", self._method_verify_cache_key(v_info, target_methods), cinfo)
        return cinfo

    @staticmethod
    def _apply_class_verify(conf: dict, cinfo: dict, explicit_verify: bool, verbose: bool, class_id: str = None) -> None:
        eff_cinfo = cinfo
        if (
            class_id
            and "per_class_shifts" in cinfo
            and cinfo.get("status") == "compiled_ok"
            and cinfo.get("gate_status") in ("verified_zero_shifts", "shifts_detected")
        ):
            prefix_c = class_id[:-1] + "$"
            sub_cnt = Counter()
            for ck, cdict in cinfo["per_class_shifts"].items():
                if ck == class_id or ck.startswith(prefix_c):
                    for gk, gv in cdict.items():
                        sub_cnt[gk] += gv
            base_gs = {gk: 0 for gk in cinfo.get("gate_shifts", ())}
            base_gs.update(sub_cnt)
            has_sub = any(v > 0 for v in base_gs.values())
            eff_cinfo = dict(
                cinfo,
                gate_status="shifts_detected" if has_sub else "verified_zero_shifts",
                has_gate_shifts=has_sub,
                gate_shifts=base_gs,
            )
        if not explicit_verify and not verbose:
            if (
                eff_cinfo.get("status") == "compiled_ok"
                and eff_cinfo.get("gate_status") == "verified_zero_shifts"
            ):
                tmp = dict(conf, compile_status="compiled_ok", gate_status="verified_zero_shifts", has_gate_shifts=False)
                conf["fidelity"] = _compute_fidelity(tmp)
            return
        conf["compile_status"] = eff_cinfo["status"]
        if eff_cinfo.get("diagnostics"):
            conf["compile_diagnostics"] = eff_cinfo["diagnostics"]
        if eff_cinfo.get("syntax_status"):
            conf["syntax_status"] = eff_cinfo["syntax_status"]
        if eff_cinfo.get("compile_unavailable_reason"):
            conf["compile_unavailable_reason"] = eff_cinfo["compile_unavailable_reason"]
        conf["gate_status"] = eff_cinfo.get("gate_status", "not_checked")
        conf["has_gate_shifts"] = eff_cinfo.get("has_gate_shifts")
        if eff_cinfo.get("gate_unavailable_reason"):
            conf["gate_unavailable_reason"] = eff_cinfo["gate_unavailable_reason"]
        if "gate_shifts" in eff_cinfo:
            conf["gate_shifts"] = eff_cinfo["gate_shifts"]
            conf["gate_compared_methods"] = eff_cinfo.get("gate_compared_methods", 0)
        conf["fidelity"] = _compute_fidelity(conf)

    def _apply_method_verify(self, info: dict, m: dict, m_conf: dict, cls_compile: dict, explicit_verify: bool, verbose: bool) -> None:
        v_info = self._top_verifiable_info(info)
        s_ln, e_ln = m["start_line"], m["end_line"]
        if v_info is not info:
            s_ln, e_ln = None, None
            for tm in v_info.get("methods", ()):
                if (
                    tm["class_id"] == m["class_id"]
                    and tm["dex_name"] == m["dex_name"]
                    and tm["descriptor"] == m["descriptor"]
                ):
                    s_ln, e_ln = tm["start_line"], tm["end_line"]
                    break
        if s_ln is not None and e_ln is not None:
            m_diags = [
                d
                for d in cls_compile.get("diagnostics", ())
                if s_ln <= d["line"] <= e_ln
            ]
        else:
            m_diags = []
        per_m = cls_compile.get("per_method_shifts", {})
        mcid = m["class_id"]
        d_key = f"{m['dex_name']}{m['descriptor']}"
        j_key = f"{m['java_name']}{m['descriptor']}"
        qd_key = f"{mcid}->{d_key}"
        qj_key = f"{mcid}->{j_key}"
        if any("->" in str(pk) for pk in per_m):
            m_shifts = per_m.get(qd_key) or per_m.get(qj_key) or {}
        else:
            m_shifts = (
                per_m.get(d_key)
                or per_m.get(j_key)
                or per_m.get((m["dex_name"], m["descriptor"]))
                or per_m.get((m["java_name"], m["descriptor"]))
                or {}
            )
        has_m_shifts = bool(m_shifts)
        is_iso_verify = bool(cls_compile.get("isolated_sibling_verify"))
        excl_ranges = cls_compile.get("excluded_line_ranges") or ()
        is_excluded_by_iso = bool(
            is_iso_verify
            and s_ln is not None
            and e_ln is not None
            and any(a <= s_ln <= b or a <= e_ln <= b or (s_ln <= a and b <= e_ln) for a, b in excl_ranges)
        )
        is_clean_iso_sibling = bool(
            is_iso_verify
            and not is_excluded_by_iso
            and not m_diags
            and cls_compile.get("gate_status") in ("verified_zero_shifts", "shifts_detected")
        )

        if not explicit_verify and not verbose:
            if (
                (cls_compile.get("status") == "compiled_ok" or is_clean_iso_sibling)
                and cls_compile.get("gate_status") in ("verified_zero_shifts", "shifts_detected")
                and not has_m_shifts
                and not m_diags
            ):
                cs_tag = "compiled_ok" if cls_compile.get("status") == "compiled_ok" else "compiled_ok_isolated_sibling"
                tmp = dict(m_conf, compile_status=cs_tag, gate_status="verified_zero_shifts", has_gate_shifts=False)
                m_conf["fidelity"] = _compute_fidelity(tmp)
            return

        if is_clean_iso_sibling:
            m_conf["compile_status"] = "compiled_ok_isolated_sibling"
        elif cls_compile["status"] in ("compiled_ok", "syntax_ok") or (
            cls_compile["status"] == "compile_error" and not m_diags and not is_excluded_by_iso
        ):
            if cls_compile["status"] == "compile_error" and not m_diags:
                m_conf["compile_status"] = "method_clean_class_has_other_errors"
            else:
                m_conf["compile_status"] = cls_compile["status"]
        else:
            m_conf["compile_status"] = cls_compile["status"]
        if m_diags or verbose:
            m_conf["compile_diagnostics"] = m_diags
        if cls_compile.get("syntax_status"):
            m_conf["syntax_status"] = cls_compile["syntax_status"]
        if cls_compile.get("compile_unavailable_reason"):
            m_conf["compile_unavailable_reason"] = cls_compile["compile_unavailable_reason"]
        if (cls_compile.get("status") == "compiled_ok" or is_clean_iso_sibling) and cls_compile.get("gate_status") in (
            "verified_zero_shifts",
            "shifts_detected",
        ):
            m_conf["gate_status"] = "shifts_detected" if has_m_shifts else "verified_zero_shifts"
            m_conf["has_gate_shifts"] = has_m_shifts
            if m_shifts or verbose:
                m_conf["gate_shifts"] = m_shifts
        else:
            m_conf["gate_status"] = "compile_failed" if (is_excluded_by_iso or m_diags) else cls_compile.get("gate_status", "not_checked")
            m_conf["has_gate_shifts"] = None if (is_excluded_by_iso or m_diags) else cls_compile.get("has_gate_shifts")
            if cls_compile.get("gate_unavailable_reason"):
                m_conf["gate_unavailable_reason"] = cls_compile["gate_unavailable_reason"]
        m_conf["fidelity"] = _compute_fidelity(m_conf)

    def get_class_source(
        self,
        class_name: str,
        start_line: int = 1,
        max_lines: int = None,
        max_bytes: int = None,
        include_methods: bool = False,
        verify_compile: bool = False,
        verbose: bool = False,
    ) -> dict:
        t0 = time.perf_counter()
        info = self._resolve_and_load_class(class_name)
        total_lines = info["line_count"]
        s_line = max(1, int(start_line or 1))

        if max_lines is None and max_bytes is None:
            m_lines = 5000
            eff_max_bytes = 24000
        elif max_lines is not None and int(max_lines) == 0:
            m_lines = max(1, total_lines)
            eff_max_bytes = max(0, int(max_bytes)) if max_bytes else 0
        elif max_lines is not None:
            m_lines = max(1, min(5000, int(max_lines)))
            eff_max_bytes = max(0, int(max_bytes)) if max_bytes else 0
        else:
            raw_mb = int(max_bytes)
            eff_max_bytes = max(0, raw_mb)
            m_lines = max(1, total_lines) if eff_max_bytes == 0 else 5000

        max_end = min(total_lines, s_line + m_lines - 1)
        if eff_max_bytes > 0 and s_line <= max_end:
            used_b = 0
            e_line = s_line - 1
            for ln_idx in range(s_line - 1, max_end):
                ln_b = len(info["lines"][ln_idx].encode("utf-8")) + 1
                if e_line >= s_line and used_b + ln_b > eff_max_bytes:
                    break
                used_b += ln_b
                e_line = ln_idx + 1
        else:
            e_line = max_end

        sliced = "\n".join(info["lines"][s_line - 1 : e_line])
        if sliced and info["source"].endswith("\n"):
            sliced += "\n"
        conf = dict(info["confidence"])
        cinfo = self._verify_or_load_class(info) if verify_compile else self._lookup_cached_verify(info)
        if cinfo is not None:
            self._apply_class_verify(conf, cinfo, explicit_verify=verify_compile, verbose=verbose, class_id=info["class_id"])
        comp_conf = (
            conf
            if verbose
            else _compact_confidence(conf, include_markers=True, include_fidelity=True)
        )
        res = {
            "class_id": info["class_id"],
            "dex_entry": info["dex_name"],
            "total_lines": total_lines,
            "start_line": s_line,
            "end_line": e_line,
            "byte_length": len(sliced.encode("utf-8")),
            "has_more": e_line < total_lines,
            "confidence": comp_conf,
            "source": sliced,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if e_line < total_lines:
            res["next_start_line"] = e_line + 1
        if include_methods:
            groups, _, _, _, _, _ = self._format_method_groups(
                info, offset=0, limit=1000, include_nested=True, verbose=verbose
            )
            res["groups"] = groups
        return res

    def get_method_source(
        self,
        target: str = None,
        class_name: str = None,
        method: str = None,
        start_line: int = None,
        end_line: int = None,
        match: str = None,
        regex: bool = False,
        context_lines: int = 4,
        full: bool = False,
        include_refs: bool = False,
        verify_compile: bool = False,
        verbose: bool = False,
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
            cands = [
                (
                    m["method_id"],
                    m["dex_name"],
                    m["java_name"],
                    m["descriptor"],
                    m["class_id"] == info["class_id"],
                )
                for m in info["methods"]
            ]
            near = _suggest_methods(selector, cands, max_items=5)
            hint = f" Closest candidates: {near}." if near else ""
            raise ValueError(
                f"Method '{selector}' not found in {info['class_id']}.{hint} "
                f"Use list_methods(class_name='{info['class_id']}') to list all methods."
            )

        cls_compile = (
            self._verify_or_load_methods(info, matches)
            if verify_compile
            else self._lookup_cached_method_verify(info, matches)
        )
        rx_match = None
        if match is not None and str(match) != "":
            rx_match = re.compile(str(match) if regex else re.escape(str(match)))
        ctx_n = max(0, min(50, int(context_lines if context_lines is not None else 4)))
        has_line_slice = start_line is not None or end_line is not None

        out_matches = []
        for m in matches:
            m_conf = dict(m["confidence"])
            if cls_compile is not None:
                self._apply_method_verify(
                    info, m, m_conf, cls_compile, explicit_verify=verify_compile, verbose=verbose
                )

            comp_m_conf = (
                m_conf
                if verbose
                else _compact_confidence(m_conf, include_markers=True, include_fidelity=True)
            )

            raw_src = m["source"]
            m_lines = raw_src.splitlines()
            m_count = len(m_lines)
            m_start = m["start_line"]
            m_end = m["end_line"]
            extra_meta = {}
            rendered_src = raw_src

            if not m.get("omitted_in_source") and m_start is not None and m_end is not None:
                if rx_match is not None:
                    hits = [idx for idx, ln in enumerate(m_lines) if rx_match.search(ln)]
                    intervals = []
                    for idx in hits:
                        lo = max(0, idx - ctx_n)
                        hi = min(m_count - 1, idx + ctx_n)
                        if intervals and lo <= intervals[-1][1] + 1:
                            intervals[-1][1] = max(intervals[-1][1], hi)
                        else:
                            intervals.append([lo, hi])
                    hunks = []
                    hunk_texts = []
                    for lo, hi in intervals:
                        h_txt = "\n".join(f"{m_start + k}: {m_lines[k]}" for k in range(lo, hi + 1))
                        hunks.append(
                            {
                                "start_line": m_start + lo,
                                "end_line": m_start + hi,
                                "source": h_txt,
                            }
                        )
                        hunk_texts.append(h_txt)
                    rendered_src = ("\n// ...\n".join(hunk_texts) + "\n") if hunk_texts else ""
                    extra_meta["sliced"] = True
                    extra_meta["match_count"] = len(hits)
                    extra_meta["snippets"] = hunks
                elif has_line_slice:
                    use_cls_rel = m_start == 1 or (
                        (start_line is not None and int(start_line) >= m_start)
                        or (end_line is not None and int(end_line) >= m_start)
                    )
                    if use_cls_rel:
                        lo_c = max(m_start, int(start_line) if start_line is not None else m_start)
                        hi_c = min(m_end, int(end_line) if end_line is not None else m_end)
                    else:
                        s_rel = max(1, int(start_line) if start_line is not None else 1)
                        e_rel = max(s_rel, int(end_line) if end_line is not None else m_count)
                        lo_c = min(m_end, m_start + s_rel - 1)
                        hi_c = min(m_end, m_start + e_rel - 1)
                    if hi_c < lo_c:
                        rendered_src = ""
                    else:
                        sl_part = m_lines[lo_c - m_start : hi_c - m_start + 1]
                        rendered_src = "\n".join(sl_part) + ("\n" if sl_part else "")
                    extra_meta["sliced"] = True
                    extra_meta["slice_start_line"] = lo_c
                    extra_meta["slice_end_line"] = hi_c
                    extra_meta["has_more"] = hi_c < m_end
                    if hi_c < m_end:
                        extra_meta["next_start_line"] = hi_c + 1
                elif not full and (m_count > 120 or len(raw_src) > 6000):
                    head_n = min(25, m_count)
                    byte_len = len(raw_src.encode("utf-8"))
                    preview = "\n".join(m_lines[:head_n])
                    rendered_src = (
                        f"{preview}\n"
                        f"        // ... [outlined {m_count} lines ({byte_len} B), L{m_start}-L{m_end}; "
                        f"pass start_line/end_line, match='...', or full=true]\n"
                    )
                    extra_meta["outlined"] = True
                    extra_meta["signature"] = m_lines[0].strip() if m_lines else m["method_id"]
                    extra_meta["byte_length"] = byte_len
                    if m["callees"]:
                        extra_meta["callees"] = m["callees"][:40]
                    if m["fields"]:
                        extra_meta["fields"] = m["fields"][:30]
                    if m["strings"]:
                        extra_meta["strings"] = m["strings"][:40]

            if verbose:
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
                    "confidence": comp_m_conf,
                    "callees": m["callees"],
                    "fields": m["fields"],
                    "strings": m["strings"],
                    **extra_meta,
                    "source": rendered_src,
                }
            else:
                item_out = {
                    "method_id": m["method_id"],
                    "start_line": m["start_line"],
                    "end_line": m["end_line"],
                    "line_count": m["line_count"],
                    "confidence": comp_m_conf,
                    **extra_meta,
                    "source": rendered_src,
                }
                if m.get("java_name") and m["java_name"] != m["dex_name"] and m["dex_name"] not in ("<init>", "<clinit>"):
                    item_out["java_name"] = m["java_name"]
                if include_refs:
                    if m["callees"]:
                        item_out["callees"] = m["callees"]
                    if m["fields"]:
                        item_out["fields"] = m["fields"]
                    if m["strings"]:
                        item_out["strings"] = m["strings"]
            if m.get("omitted_in_source"):
                item_out["omitted_in_source"] = True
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
        verbose: bool = False,
        compact: bool = False,
    ) -> dict:
        """compact (what the MCP tool asks for unless `verbose`): one row per
        referring owner with a `count` instead of one per occurrence, and a
        `matched` / `dex_entry` every row shares given once, beside `results`."""
        from droidasc.cli import _build_member_find, _format_class_name

        t0 = time.perf_counter()
        offset = max(0, int(offset))
        limit = max(1, min(1000, int(limit)))

        if find_type in ("string", "type", "extends", "impl", "resource"):
            if value is None or not str(value).strip():
                raise ValueError(
                    f"find_xrefs(find_type='{find_type}') requires a non-empty 'value' argument."
                )
        elif find_type in ("method", "field"):
            has_val = value is not None and str(value).strip() != ""
            has_cls = class_name is not None and str(class_name).strip() != ""
            if not has_val and not has_cls:
                raise ValueError(
                    f"find_xrefs(find_type='{find_type}') requires a non-empty 'value' or 'class_name' argument."
                )

        if find_type == "native":
            return self._find_native_xrefs(
                value=value,
                class_name=class_name,
                fuzzy_class=fuzzy_class,
                exact=exact,
                regex=regex,
                offset=offset,
                limit=limit,
                include_source_lines=include_source_lines,
                t0=t0,
                compact=compact and not verbose,
            )
        if find_type == "resource":
            return self._find_resource_xrefs(
                value=value,
                exact=exact,
                regex=regex,
                offset=offset,
                limit=limit,
                include_source_lines=include_source_lines,
                verbose=verbose,
                t0=t0,
            )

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

        shared = {}
        if (
            compact
            and not verbose
            and not include_source_lines
            and find_type not in ("extends", "impl")
        ):
            # one row per owner: where in the owner each occurrence is only
            # matters with source lines, which keep a row per occurrence
            counted = "occurrence" in raw_hits[0] if raw_hits else False
            by_owner = OrderedDict()
            for hit in raw_hits:
                key = (hit["dex_entry"], hit["owner"], hit["matched"])
                row = by_owner.get(key)
                if row is None:
                    row = by_owner[key] = {
                        "dex_entry": hit["dex_entry"], "owner": hit["owner"], "matched": hit["matched"],
                    }
                    if counted:
                        row["count"] = 0
                if counted:
                    row["count"] += 1
            raw_hits = list(by_owner.values())
            for key in ("dex_entry", "matched"):
                values = {hit[key] for hit in raw_hits}
                if len(values) == 1 and len(raw_hits) > 1:
                    shared[key] = values.pop()

        total = len(raw_hits)
        page = [
            {k: v for k, v in it.items() if k not in shared}
            for it in raw_hits[offset : offset + limit]
        ]
        if include_source_lines and find_type not in ("extends", "impl"):
            for item in page:
                self._attach_source_location(item, find_type)
        if not verbose and find_type not in ("extends", "impl"):
            for item in page:
                item.pop("owner_class_id", None)
                item.pop("owner_kind", None)

        next_off = offset + len(page)
        res = {
            "find_type": find_type,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            **shared,
            "results": page,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if next_off < total:
            res["next_offset"] = next_off
        if total == 0 and find_type in ("method", "field") and class_name and not fuzzy_class and not regex:
            res.update(
                self._xref_target_status(find_type, class_name, value, exact, expected_desc)
            )
            res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return res

    def _xref_target_status(
        self, find_type: str, class_name: str, name: str, exact: bool, expected_desc: str
    ) -> dict:
        """Why a member query has no hits: `target_found` says whether any
        DEX defines or refers to the member at all; when none does, the
        closest member ids of the class follow."""
        from droidasc.asc_client import xref_extras

        desc = _format_class_descriptor(class_name)
        try:
            desc = self._locate_class_dex(class_name)[0]
        except ValueError:
            pass
        members = OrderedDict()
        for _dex_name, dex_buf in self._iter_all_logical_dex():
            for item in xref_extras.class_member_ids(dex_buf, desc, find_type):
                members.setdefault(item, None)
        sep = "" if find_type == "method" else ":"
        name = (name or "").strip()

        def hit(m_name, m_desc):
            if name and (m_name != name if exact else name not in m_name):
                return False
            return not expected_desc or m_desc == expected_desc

        if any(hit(*item) for item in members):
            return {"target_found": True}
        out = {"target_found": False}
        if not members:
            out["hint"] = (
                f"No DEX defines or refers to any {find_type} of {desc}; "
                "check the class with list_classes(query=...)."
            )
            return out
        selector = name + (sep + expected_desc if expected_desc else "")
        near = _suggest_methods(
            selector, [(f"{desc}->{n}{sep}{d}", n, None, d, True) for n, d in members]
        )
        out["candidates"] = near
        out["hint"] = (
            f"{desc} has no {find_type} '{selector}' (neither defined nor referenced); "
            "`candidates` are its closest member ids."
        )
        return out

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

    def _iter_all_logical_dex(self):
        from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries, is_dex
        from droidasc.asc_client.dex_container import iter_logical_dex_buffers

        fp, mm = self.apk_handler._open_apk()
        try:
            entries = _parse_cd_dex_entries(mm, nested=True)
            entries.sort(key=lambda x: x[2])
            for entry in entries:
                data = _inflate_dex(mm, entry)
                for dex_name, dex_buf in iter_logical_dex_buffers(entry[0], data):
                    if is_dex(dex_buf):
                        yield dex_name, dex_buf
        finally:
            mm.close()
            fp.close()

    def _find_native_xrefs(
        self,
        value: str,
        class_name: str,
        fuzzy_class: bool,
        exact: bool,
        regex: bool,
        offset: int,
        limit: int,
        include_source_lines: bool,
        t0: float,
        compact: bool = False,
    ) -> dict:
        """compact: `method_id`, `access` and `jni_short_symbol` per method;
        `class_id`, `owner` and `matched` only repeat parts of `method_id`.
        `jni_long_symbol` stays where the short one is not enough: a class
        with two native methods of one name exports the long form (JNI
        spec, "Resolving Native Method Names")."""
        from droidasc.asc_client import xref_extras

        v_str = value
        c_str = class_name
        expected_desc = None
        if v_str and "->" in v_str and not c_str:
            c_str, m_part = v_str.split("->", 1)
            exact = True
            if "(" in m_part:
                v_str = m_part[: m_part.index("(")]
                expected_desc = m_part[m_part.index("(") :].replace(" ", "")
            else:
                v_str = m_part

        raw_hits = []
        for dex_name, dex_buf in self._iter_all_logical_dex():
            for hit in xref_extras.scan_dex_native_methods(
                dex_name,
                dex_buf,
                class_name=c_str,
                fuzzy_class=fuzzy_class,
                value=v_str,
                exact=exact,
                regex=regex,
            ):
                if expected_desc and not hit["method_id"].endswith(expected_desc):
                    continue
                raw_hits.append(hit)

        total = len(raw_hits)
        page = [dict(it) for it in raw_hits[offset : offset + limit]]
        overloaded = Counter((it["class_id"], it["matched"]) for it in raw_hits)
        shared = {}
        if include_source_lines:
            for item in page:
                try:
                    info = self._resolve_and_load_class(item["class_id"])
                except Exception:
                    continue
                for m in info["methods"]:
                    if m["method_id"] == item["method_id"] and m["start_line"] is not None:
                        item["line"] = m["start_line"]
                        if 1 <= m["start_line"] <= len(info["lines"]):
                            item["line_text"] = info["lines"][m["start_line"] - 1].strip()
                        break
        if compact:
            for item in page:
                if overloaded[(item["class_id"], item["matched"])] < 2:
                    del item["jni_long_symbol"]
                for key in ("class_id", "owner", "matched"):
                    del item[key]
            if len(page) > 1 and len({item["dex_entry"] for item in raw_hits}) == 1:
                shared["dex_entry"] = page[0]["dex_entry"]
                for item in page:
                    del item["dex_entry"]

        next_off = offset + len(page)
        res = {
            "find_type": "native",
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            **shared,
            "results": page,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if next_off < total:
            res["next_offset"] = next_off
        return res

    def _attach_resource_source_location(self, item: dict) -> None:
        owner_cls = item.get("owner_class_id")
        if not owner_cls:
            return
        try:
            info = self._resolve_and_load_class(owner_cls)
        except Exception:
            if "$" in owner_cls:
                try:
                    info = self._resolve_and_load_class(owner_cls.split("$", 1)[0] + ";")
                except Exception:
                    return
            else:
                return

        enc_m = None
        if item.get("owner_kind") == "method":
            for m in info["methods"]:
                if m["method_id"] == item["owner"]:
                    enc_m = m
                    break

        s_line = enc_m["start_line"] if (enc_m and enc_m["start_line"]) else 1
        e_line = enc_m["end_line"] if (enc_m and enc_m["end_line"]) else len(info["lines"])
        rid_hex = item.get("resource_id", "")
        needles = []
        if rid_hex:
            try:
                num = int(rid_hex, 16)
                signed_num = num - (1 << 32) if (num & 0x80000000) else num
                needles.extend([str(signed_num), str(num), rid_hex.lower(), rid_hex.upper()])
            except ValueError:
                pass
        matched = item.get("matched", "")
        if "(R." in matched and matched.endswith(")"):
            needles.append("R." + matched.split("(R.", 1)[1][:-1])

        hit_lines = []
        for lno in range(max(1, s_line), min(len(info["lines"]), e_line) + 1):
            txt = info["lines"][lno - 1]
            if any(n in txt for n in needles):
                hit_lines.append(lno)
        occ = item.get("occurrence", 0)
        if hit_lines:
            chosen = hit_lines[occ] if occ < len(hit_lines) else hit_lines[0]
            item["line"] = chosen
            item["line_text"] = info["lines"][chosen - 1].strip()
        elif enc_m is not None and enc_m["start_line"]:
            item["line"] = enc_m["start_line"]
            item["line_text"] = info["lines"][enc_m["start_line"] - 1].strip()

    def _find_resource_xrefs(
        self,
        value: str,
        exact: bool,
        regex: bool,
        offset: int,
        limit: int,
        include_source_lines: bool,
        verbose: bool,
        t0: float,
    ) -> dict:
        from droidasc.asc_client import resources, xref_extras

        target_map, res_metas = xref_extras.resolve_resource_query(
            self.apk_path, value, exact=exact, regex=regex
        )
        raw_hits = []
        if target_map:
            for dex_name, dex_buf in self._iter_all_logical_dex():
                raw_hits.extend(
                    xref_extras.scan_dex_resource_refs(dex_name, dex_buf, target_map)
                )
            raw_hits.extend(
                xref_extras.scan_apk_xml_resource_refs(self.apk_path, target_map)
            )

        total = len(raw_hits)
        page = [dict(it) for it in raw_hits[offset : offset + limit]]
        if include_source_lines and page:
            xml_cache = {}
            table = resources.load(self.apk_path)
            for item in page:
                if item.get("owner_kind") == "xml":
                    xref_extras.attach_xml_source_line(
                        self.apk_path, item, table, xml_cache
                    )
                else:
                    self._attach_resource_source_location(item)
        if not verbose:
            for item in page:
                item.pop("owner_class_id", None)
                item.pop("owner_kind", None)

        next_off = offset + len(page)
        res = {
            "find_type": "resource",
            "resolved_resources": res_metas,
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "results": page,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if next_off < total:
            res["next_offset"] = next_off
        return res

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
        start_line: int = None,
        max_lines: int = None,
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
            all_lines = text.splitlines()
            total_lines = len(all_lines)
            out = {
                "file_path": file_path,
                "byte_length": len(raw),
                "total_lines": total_lines,
            }
            if start_line is not None or max_lines is not None:
                s_ln = max(1, int(start_line or 1))
                m_ln = max(1, min(5000, int(max_lines))) if max_lines else total_lines
                e_ln = min(total_lines, s_ln + m_ln - 1)
                sliced = "\n".join(all_lines[s_ln - 1 : e_ln])
                if sliced and text.endswith("\n"):
                    sliced += "\n"
                out["start_line"] = s_ln
                out["end_line"] = e_ln
                out["has_more"] = e_ln < total_lines
                if e_ln < total_lines:
                    out["next_start_line"] = e_ln + 1
                out["content"] = sliced
            else:
                out["content"] = text
            out["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            return out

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
                    val = resources.simple_value(table, num, found[0])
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
                val = resources.simple_value(table, num, kind)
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
        out = {
            "total": total,
            "offset": offset,
            "limit": limit,
            "has_more": next_off < total,
            "next_offset": next_off if next_off < total else None,
            "resources": page,
        }
        if total == 0 and not ids and name:
            near = self._closest_resource_names(table, name, res_type)
            if near:
                out["candidates"] = near
        out["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return out

    @staticmethod
    def _closest_resource_names(table, name: str, res_type: str = None, max_items: int = 5) -> list:
        """Up to `max_items` `type/name` entries closest to a name nothing
        matched: of the asked type or holding the name first, then the rest."""
        wanted = name.lower()
        words = [w for w in re.split(r"[^a-z0-9]+", wanted) if len(w) >= 3]
        scored = []
        for _num, kind, rname in table.entries():
            low = rname.lower()
            score = difflib.SequenceMatcher(None, wanted, low).ratio()
            if words:
                score += 0.5 * sum(1 for w in words if w in low) / len(words)
            if score < 0.5:
                continue
            other = 0 if (not res_type or kind == res_type or wanted in low) else 1
            scored.append((other, -score, kind, rname))
        out = []
        for _other, _score, kind, rname in sorted(scored):
            entry = f"{kind}/{rname}"
            if entry not in out:
                out.append(entry)
                if len(out) == max_items:
                    break
        return out

    def _canonicalize_parsed_target(self, known, parsed: tuple) -> tuple:
        kind = parsed[0]
        owner = parsed[1]
        orig = known.original_class(owner) or (
            self.names.original_class(owner) if self.names else None
        )
        if orig is not None:
            owner = orig
        if kind == "class":
            return ("class", owner)
        return (kind, owner, parsed[2], parsed[3])

    @staticmethod
    def _target_canonical_key(parsed: tuple) -> str:
        if parsed[0] == "class":
            return parsed[1]
        if parsed[0] == "field":
            return "%s->%s:%s" % parsed[1:]
        if parsed[0] == "method":
            return "%s->%s%s" % parsed[1:]
        raise ValueError(
            "Specify class ('com.pkg.Cls' or 'Lcom/pkg/Cls;'), field ('Lcls;->field:type'), or method ('Lcls;->method(args)ret')."
        )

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
        if target is None or not str(target).strip():
            raise ValueError("Provide either 'target' or 'import_mapping'.")
        parsed = self._canonicalize_parsed_target(known, names.parse_target(target))
        known.rename(parsed, new_name or "")
        known.save(self.project_file)
        self.invalidate_cache()
        return {
            "project_file": self.project_file,
            "canonical_id": self._target_canonical_key(parsed),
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
        parsed = self._canonicalize_parsed_target(known, names.parse_target(target))
        key = self._target_canonical_key(parsed)
        known.comment(key, text or "")
        known.save(self.project_file)
        self.invalidate_cache()
        return {
            "project_file": self.project_file,
            "canonical_id": key,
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

    def _ensure_dex_catalog(self) -> list:
        if self._dex_catalog is not None:
            return self._dex_catalog
        from droidasc.asc_client.apk.dex_reader import list_dex_classes
        from droidasc.asc_client.apk.loader import _inflate_dex, _parse_cd_dex_entries, is_dex
        from droidasc.asc_client.dex_container import iter_logical_dex_buffers

        catalog = []
        fp, mm = self.apk_handler._open_apk()
        try:
            entries = _parse_cd_dex_entries(mm, nested=True)
            entries.sort(key=lambda x: x[2])
            for entry in entries:
                data = _inflate_dex(mm, entry)
                for l_idx, (dname, dbuf) in enumerate(iter_logical_dex_buffers(entry[0], data)):
                    if not is_dex(dbuf):
                        continue
                    catalog.append((entry, l_idx, dname, tuple(list_dex_classes(dbuf))))
        finally:
            mm.close()
            fp.close()
        self._dex_catalog = catalog
        return catalog

    def _load_dex_bytes(self, entry, logical_idx: int) -> bytes:
        key = (entry[0], entry[2], logical_idx)
        cached = self._dex_buf_cache.get(key)
        if cached is not None:
            self._dex_buf_cache.move_to_end(key)
            return cached
        from droidasc.asc_client.apk.loader import _inflate_dex
        from droidasc.asc_client.dex_container import iter_logical_dex_buffers

        fp, mm = self.apk_handler._open_apk()
        try:
            data = _inflate_dex(mm, entry)
            chosen = None
            for idx, (_dname, dbuf) in enumerate(iter_logical_dex_buffers(entry[0], data)):
                if idx == logical_idx:
                    chosen = bytes(dbuf)
                    break
        finally:
            mm.close()
            fp.close()
        if chosen is None:
            raise ValueError(f"Logical DEX {entry[0]}#{logical_idx} not found.")
        self._dex_buf_cache[key] = chosen
        while len(self._dex_buf_cache) > 4:
            self._dex_buf_cache.popitem(last=False)
        return chosen

    def _code_search_index(self):
        """What every class names in its DEX (code_prefilter.Index), read
        once per session: about a second for 28,000 classes."""
        if self._code_index is None:
            from dadguard.decompiler.writer import string as written
            from droidasc.asc_client import code_prefilter
            from droidasc.asc_core.utils.tinydex import DEX

            index = code_prefilter.Index()
            for dex_name, dex_buf in self._iter_all_logical_dex():
                dex = DEX.parse(memoryview(dex_buf), dex_name)
                try:
                    strings = [str(dex.strings[i]) for i in range(dex.header.strings[1])]
                finally:
                    dex.close()
                index.add_dex(dex_buf, strings, written)
            self._code_index = index
        return self._code_index

    def _other_names_text(self) -> str:
        """(the lower-case words, the text of the renames and comments) of
        every name a source can show that no DEX has: resource names
        (`/* R.string.app_name */`), and the renames and comments of the
        mapping and the project file."""
        from droidasc.asc_client import code_prefilter, resources

        words = set()
        table = resources.load(self.apk_path) if zipfile.is_zipfile(self.apk_path) else None
        if table is not None:
            for _number, kind, name in table.entries():
                words.update(code_prefilter.pieces(kind))
                words.update(code_prefilter.pieces(name))
        text = ""
        if self.names:
            text = json.dumps(self.names.to_json(), ensure_ascii=False).lower()
            words.update(code_prefilter.pieces(text))
        return "\n".join(sorted(words)), text

    # classes a worker takes at a time: what a search that has to stop
    # (time, limit, cancellation) waits for is the batches in hand
    SCAN_BATCH = 2

    def _scans_in_parallel(self, classes: int) -> bool:
        """Whether the classes left of a code search are worth worker
        processes, and these can be had: they are forks of this process
        (the session, the candidates and the pattern are theirs without
        being sent), which asc_client/apk/worker.py allows only on POSIX
        and from a process with one thread."""
        if self.threads <= 1 or classes < 8 * self.SCAN_BATCH:
            return False
        from droidasc.asc_client.apk import worker

        return worker._process_pool_context() is not None

    def _scan_class(self, scan, idx: int):
        """(None, a match or an error of candidate idx; whether it was
        decompiled here). A class written inside another candidate is that
        one's to search."""
        cands, cand_set, matcher, names_only, ctx = scan
        entry, l_idx, _dname, cdesc = cands[idx]
        cached_cls = self._class_cache.get(cdesc)
        decompiled = False
        if cached_cls is not None:
            source = cached_cls["source"]
        else:
            try:
                dex_bytes = self._load_dex_bytes(entry, l_idx)
                owner = self.asc_handler.member_owner(dex_bytes, cdesc)
                if owner is not None and owner in cand_set:
                    return None, False
                source = self.asc_handler.getclass(dex_bytes, cdesc)
                decompiled = True
            except Exception as exc:
                return {"class_id": cdesc, "error": f"{type(exc).__name__}: {exc}"}, True
        if not matcher.search(source):
            return None, decompiled
        if names_only:
            return {"class_id": cdesc}, decompiled
        src_lines = source.split("\n")
        hit_nums = [num for num, ln in enumerate(src_lines) if matcher.search(ln)]
        shown = set()
        for num in hit_nums:
            shown.update(range(max(0, num - ctx), min(len(src_lines), num + ctx + 1)))
        hit_set = set(hit_nums)
        line_items = []
        for num in sorted(shown):
            ent = {"line": num + 1, "text": src_lines[num]}
            if ctx > 0:
                ent["is_match"] = num in hit_set
            line_items.append(ent)
        return {"class_id": cdesc, "lines": line_items}, decompiled

    def _scan_on_workers(self, state, scan, take, stop):
        """Go on with a code search from state["next_idx"] on self.threads
        forks of this process, SCAN_BATCH classes at a time, taking the
        batches in the order of the candidates: next_idx is at all times
        the number of candidates searched, as in the loop of one process.

        Returns why it stopped (None: no candidate is left). It looks at
        the clock, the limit and the client every 50 ms; when it has to
        stop it hands out no more batches and waits for those the workers
        have begun: one each, and one more the pool has already passed on.
        What it overruns `max_seconds` by is the time of two batches, well
        under a second unless a class among them is very large."""
        from collections import deque
        from concurrent.futures import ProcessPoolExecutor, TimeoutError as NotYet
        from concurrent.futures.process import BrokenProcessPool
        from droidasc.asc_client.apk import worker

        global _SCAN
        cands = scan[0]
        total = len(cands)
        handed = state["next_idx"]
        batches = deque()  # (future, first candidate, one past the last)
        stop_reason = None
        _SCAN = (self, scan)
        sys.stdout.flush()
        sys.stderr.flush()
        pool = ProcessPoolExecutor(
            max_workers=self.threads, mp_context=worker._process_pool_context()
        )
        try:
            while True:
                while not stop_reason and handed < total and len(batches) < self.threads * 3:
                    end = min(total, handed + self.SCAN_BATCH)
                    batches.append((pool.submit(_scan_batch, handed, end), handed, end))
                    handed = end
                if not batches:
                    break
                future, start, end = batches[0]
                try:
                    results = future.result(timeout=0.05)
                except NotYet:
                    results = None
                except BrokenProcessPool:
                    # (a worker was killed: the loop of one process goes
                    # on from next_idx at the next call)
                    stop_reason = stop_reason or "workers_lost"
                    break
                if results is not None:
                    batches.popleft()
                    for found in results:
                        take(found)
                    state["next_idx"] = end
                    if end >= total:
                        state["exhausted"] = True
                if self.checkpoint is not None:
                    self.checkpoint(state["next_idx"], total)
                if not stop_reason and not state["exhausted"]:
                    stop_reason = stop()
                    if stop_reason:
                        # the batches no worker has begun are given up
                        while batches and batches[-1][0].cancel():
                            batches.pop()
                            handed = batches[-1][2] if batches else state["next_idx"]
        finally:
            _SCAN = None
            pool.shutdown(wait=True, cancel_futures=True)
        return None if state["exhausted"] else stop_reason


    def _prefilter_code_search(self, pattern: str, regex: bool, flags: int, candidates: list):
        """(the candidates whose source can hold a match, the pieces of the
        pattern that said so) or (candidates, why not): see code_prefilter."""
        from droidasc.asc_client import code_prefilter, platform_api

        if regex:
            literals = code_prefilter.required_literals(pattern, flags)
            if not literals:
                return candidates, "off: the regex has no literal text every match must contain"
        else:
            literals = [pattern]
        try:
            index = self._code_search_index()
            if flags & re.IGNORECASE and index.folds_oddly():
                return candidates, "off: ignore_case, and the app has letters with more than one lower case"
            found, used, direct = index.candidates(
                literals, platform_api.get(), *self._other_names_text()
            )
        except Exception as exc:
            return candidates, f"off: {type(exc).__name__}: {exc}"
        if found is None:
            why = sorted(set(used.values())) or ["no run of 3+ letters or digits"]
            return candidates, (
                "off: the pattern has no part only a DEX reference can produce (" + ", ".join(why) + ")"
            )
        # a class is written inside the class that holds it: keep what
        # holds a candidate, as far up as the search goes
        where = {c[3]: c for c in candidates}
        keep, likely = set(), set()
        # (the classes that name the text themselves first, then those
        # that only use one of them: a match is found sooner, the set of
        # matches is the same)
        for numbers, group in ((direct, likely), (found, keep)):
            for number in sorted(numbers):
                desc = index.classes[number]
                while desc in where and desc not in group:
                    group.add(desc)
                    entry, l_idx = where[desc][0], where[desc][1]
                    try:
                        desc = self.asc_handler.member_owner(self._load_dex_bytes(entry, l_idx), desc)
                    except Exception:
                        return candidates, "off: the class that holds a candidate could not be told"
        keep |= likely
        ordered = [c for c in candidates if c[3] in likely]
        ordered += [c for c in candidates if c[3] in keep and c[3] not in likely]
        return ordered, used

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
        max_seconds: float = None,
        verbose: bool = False,
        resume_token: str = None,
        cursor: bool = False,
        prefilter: bool = True,
    ) -> dict:
        """prefilter=False: decompile every class in scope, as before
        code_prefilter (what tests/compare_code_prefilter.py compares with).

        scope="code" keeps two positions apart. `offset` pages through
        the matches a scan has found. How far the scan has come is the
        server's to remember: a scan that stopped early (limit or time)
        hands out a `resume_token`, and the same search called again with
        it goes on from there and returns the matches that follow the ones
        already returned. cursor: answer with `resume_token` (what the MCP
        tool does); without it an unfinished scan gives `next_offset`, for
        a caller that starts over each time (`droidasc grep --json`)."""
        t0 = time.perf_counter()
        norm_prefix = None
        if prefix:
            p = prefix.strip()
            if p:
                norm_prefix = p if p.startswith("L") else ("L" + p.replace(".", "/"))

        if scope == "class":
            res = self.list_classes(
                prefix=norm_prefix,
                query=pattern,
                regex=regex,
                offset=offset,
                limit=limit,
                verbose=verbose,
            )
            out = {
                "pattern": pattern,
                "scope": "class",
                "prefix": norm_prefix,
                "total": res["total"],
                "offset": res["offset"],
                "limit": res["limit"],
                "has_more": res["has_more"],
                "matches": res["classes"],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            if res.get("next_offset") is not None:
                out["next_offset"] = res["next_offset"]
            if res.get("renamed"):
                out["renamed"] = res["renamed"]
            return out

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
                self._member_index[scope] = list(dict.fromkeys(entries_list))

            flags = re.IGNORECASE if ignore_case else 0
            rx = re.compile(pattern, flags) if regex else None
            needle = pattern.lower() if ignore_case else pattern
            sep = "" if scope == "method" else ":"
            found = []
            for cls_desc, mname, mdesc in self._member_index[scope]:
                if norm_prefix and not (
                    cls_desc.startswith(norm_prefix)
                    or (
                        self.names
                        and self.names.cls(cls_desc)
                        and self.names.cls(cls_desc).startswith(norm_prefix)
                    )
                ):
                    continue
                alias = None
                if self.names:
                    alias = (
                        self.names.method(cls_desc, mname, mdesc)
                        if scope == "method"
                        else self.names.field(cls_desc, mname, mdesc)
                    )
                cand = mname.lower() if (not rx and ignore_case) else mname
                alias_cand = (
                    (alias.lower() if (not rx and ignore_case) else alias)
                    if alias
                    else None
                )
                ok = (
                    bool(rx.search(mname) or (alias and rx.search(alias)))
                    if rx
                    else (needle in cand or (alias_cand and needle in alias_cand))
                )
                if ok:
                    mid = f"{cls_desc}->{mname}{sep}{mdesc}"
                    if verbose:
                        item = {
                            "class_id": cls_desc,
                            "member_id": mid,
                            "dex_name": mname,
                            "descriptor": mdesc,
                        }
                        if alias and alias != mname:
                            item["java_name"] = alias
                        found.append(item)
                    else:
                        item = {"member_id": mid}
                        if alias and alias != mname:
                            item["java_name"] = alias
                        found.append(item)
            offset = max(0, int(offset))
            limit = max(1, min(500, int(limit)))
            total = len(found)
            page = found[offset : offset + limit]
            next_off = offset + len(page)
            out = {
                "pattern": pattern,
                "scope": scope,
                "prefix": norm_prefix,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": next_off < total,
                "matches": page,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            if next_off < total:
                out["next_offset"] = next_off
            return out

        flags = re.IGNORECASE if ignore_case else 0
        matcher = re.compile(pattern if regex else re.escape(pattern), flags)
        ctx = max(0, int(context))
        offset = max(0, int(offset))
        limit = max(1, min(500, int(limit)))
        need = offset + limit

        cache_key = (
            pattern,
            "code",
            norm_prefix or "",
            bool(regex),
            bool(ignore_case),
            ctx,
            bool(names_only),
            bool(prefilter),
        )
        state = self._search_cache.get(cache_key)
        search_id = hashlib.sha1(repr(cache_key).encode("utf-8")).hexdigest()[:8]
        if resume_token:
            # "<search id>-<matches already returned>"
            token_id, _, returned = str(resume_token).rpartition("-")
            if token_id != search_id or not returned.isdigit():
                raise ValueError(
                    "resume_token is not of this search: pass it with the same pattern, "
                    "prefix, regex, ignore_case, context and names_only as the call that returned it."
                )
            if state is None:
                raise ValueError(
                    "resume_token has expired (the server keeps the last 32 searches of a "
                    "session, and none across a restart or a rename): start the search again without it."
                )
            offset = int(returned)
            need = offset + limit
        was_cached_hit = False
        if state is not None:
            self._search_cache.move_to_end(cache_key)
            if state["exhausted"] or len(state["matches"]) >= need:
                was_cached_hit = True
        else:
            candidates = []
            for entry, l_idx, dname, cls_tuple in self._ensure_dex_catalog():
                for cdesc in cls_tuple:
                    if norm_prefix and not (
                        cdesc.startswith(norm_prefix)
                        or (
                            self.names
                            and self.names.cls(cdesc)
                            and self.names.cls(cdesc).startswith(norm_prefix)
                        )
                    ):
                        continue
                    candidates.append((entry, l_idx, dname, cdesc))
            # (cand_set stays all of them: a member class is left to the
            # class that holds it wherever that one is searched)
            cand_set = {c[3] for c in candidates}
            in_scope = len(candidates)
            if prefilter:
                candidates, prefilter = self._prefilter_code_search(pattern, regex, flags, candidates)
            else:
                prefilter = "off: not asked for"
            state = {
                "candidates": candidates,
                "cand_set": cand_set,
                "next_idx": 0,
                "matches": [],
                "errors": [],
                "exhausted": len(candidates) == 0,
                "prefilter": prefilter,
                "in_scope": in_scope,
            }
            self._search_cache[cache_key] = state
            while len(self._search_cache) > 32:
                self._search_cache.popitem(last=False)

        stop_reason = None
        cands = state["candidates"]
        deadline = t0 + max_seconds if max_seconds and max_seconds > 0 else None
        scan = (cands, state["cand_set"], matcher, names_only, ctx)

        def take(found):
            """What one class gave: None, a match, or an error."""
            if found is None:
                return
            state["errors" if "error" in found else "matches"].append(found)

        def stop():
            if len(state["matches"]) >= need:
                return "limit_reached"
            if deadline is not None and time.perf_counter() >= deadline:
                return "time_budget_reached"
            return None

        if state["next_idx"] >= len(cands):
            state["exhausted"] = True
        # (enough is found already: a page of a search that was scanned further)
        scanning = not state["exhausted"] and len(state["matches"]) < need
        parallel = scanning and self._scans_in_parallel(len(cands) - state["next_idx"])
        # The first class goes through this process, so that the tables of
        # the APK are read once and the workers are born with them.
        while scanning and not state["exhausted"] and not stop_reason and (not parallel or not self._scan_warm):
            idx = state["next_idx"]
            if self.checkpoint is not None:
                # (between two classes: what is found so far stays with
                # the search, which a later call can go on with)
                self.checkpoint(idx, len(cands))
            found, decompiled = self._scan_class(scan, idx)
            self._scan_warm = self._scan_warm or decompiled
            take(found)
            state["next_idx"] = idx + 1
            if state["next_idx"] >= len(cands):
                state["exhausted"] = True
                break
            stop_reason = stop()
        if scanning and parallel and not state["exhausted"] and not stop_reason:
            stop_reason = self._scan_on_workers(state, scan, take, stop)

        page = state["matches"][offset : offset + limit]
        next_off = offset + len(page)
        has_more = (next_off < len(state["matches"])) or (not state["exhausted"])
        out = {
            "pattern": pattern,
            "scope": "code",
            "prefix": norm_prefix,
            "total": len(state["matches"]) if state["exhausted"] else len(state["matches"]),
            "total_is_exact": state["exhausted"],
            "scanned_classes": state["next_idx"],
            "candidate_classes": len(cands),
            "classes_in_scope": state["in_scope"],
            "prefilter": state["prefilter"],
            "stopped_early": not state["exhausted"],
            "cached": was_cached_hit,
            "offset": offset,
            "limit": limit,
            "has_more": has_more,
            "matches": page,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        if stop_reason:
            out["stop_reason"] = stop_reason
        if cursor:
            # one way on, never two: the token while the scan is unfinished
            # (it also pages through matches found beyond this page), the
            # offset once all matches are known
            if not state["exhausted"]:
                out["resume_token"] = f"{search_id}-{next_off}"
            elif has_more:
                out["next_offset"] = next_off
        elif has_more:
            out["next_offset"] = next_off
        if state["errors"]:
            out["errors"] = state["errors"][:20]
        return out


MCP_TOOLS = [
    {
        "name": "get_apk_summary",
        "description": "Call first: package, SDKs, main_activity, exported components, permissions, class count, native_libraries.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_package_tree",
        "description": "Packages by class count (`prefix`='com.a'): [{package, class_count, is_likely_library?}].",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "list_classes",
        "description": "DEX class IDs ('Lcom/a/B;') by `prefix`/`query` (+`regex`): `classes` (+`renamed`; `verbose`: java_name).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prefix": {"type": "string"},
                "query": {"type": "string"},
                "regex": {"type": "boolean"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "verbose": {"type": "boolean"},
            },
        },
    },
    {
        "name": "list_methods",
        "description": "Methods of `class_name` by `class_id` (outer, inner/lambda): 'm(desc)ret Lstart-end [flags]'. Any `class_name`: ID, dotted or unique short name (`resolved_class_id`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "class_name": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "include_nested": {"type": "boolean"},
                "verbose": {"type": "boolean"},
            },
            "required": ["class_name"],
        },
    },
    {
        "name": "list_fields",
        "description": "DEX fields of `class_name`: [{field_id ('Lcls;->f:Type'), access?, java_name?, initial_value?}].",
        "inputSchema": {
            "type": "object",
            "properties": {
                "class_name": {"type": "string"},
                "verbose": {"type": "boolean"},
            },
            "required": ["class_name"],
        },
    },
    {
        "name": "get_method_source",
        "description": f"Method Java (`target` or `class_name`+`method`). Outlines >120L (`match`/`start_line`..`end_line`/`full=true`). `fidelity` (always set): `verified`|`verified_synthetic` (`verify_compile`/cached 16 gates: ~{_MUT_NE_PCT_1DP} 1-pt mut detect, not proof)|`clean_unverified`|`synthetic`|`degraded`|`failed`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "class_name": {"type": "string"},
                "method": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
                "match": {"type": "string"},
                "regex": {"type": "boolean"},
                "context_lines": {"type": "integer"},
                "full": {"type": "boolean"},
                "include_refs": {"type": "boolean"},
                "verify_compile": {"type": "boolean"},
                "verbose": {"type": "boolean"},
            },
        },
    },
    {
        "name": "get_class_source",
        "description": f"Class Java by `max_bytes` (default 24000) or `start_line`+`max_lines`. `verify_compile` runs javac+16 gates (`verified`: ~{_MUT_NE_PCT_1DP} 1-pt mut detect, not proof).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "class_name": {"type": "string"},
                "start_line": {"type": "integer"},
                "max_lines": {"type": "integer"},
                "max_bytes": {"type": "integer"},
                "include_methods": {"type": "boolean"},
                "verify_compile": {"type": "boolean"},
                "verbose": {"type": "boolean"},
            },
            "required": ["class_name"],
        },
    },
    {
        "name": "get_dalvik_bytecode",
        "description": "Dalvik by `offset`/`limit` (200) + patch offsets (`code_item_offset`, `insns_offset`), `tries`; `include_hex`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "class_name": {"type": "string"},
                "method": {"type": "string"},
                "include_hex": {"type": "boolean"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "find_xrefs",
        "description": "FAST DEX/XML xrefs (<200ms). Target in `value`. Rows: owner+`count`; `include_source_lines` (line+snippet) or `verbose`: one per use. 0 hits: see `target_found`. `native`: JNI symbols.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "find_type": {
                    "type": "string",
                    "enum": ["method", "field", "string", "type", "extends", "impl", "resource", "native"],
                },
                "value": {"type": "string"},
                "class_name": {"type": "string"},
                "fuzzy_class": {"type": "boolean"},
                "exact": {"type": "boolean"},
                "regex": {"type": "boolean"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "include_source_lines": {"type": "boolean"},
                "verbose": {"type": "boolean"},
            },
            "required": ["find_type"],
        },
    },
    {
        "name": "get_manifest",
        "description": "AndroidManifest.xml: `component_type`+`only_exported` lists components, else raw `xml` (`max_lines`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_lines": {"type": "integer"},
                "component_type": {"type": "string", "enum": ["activity", "service", "receiver", "provider"]},
                "only_exported": {"type": "boolean"},
            },
        },
    },
    {
        "name": "get_resources",
        "description": "resources.arsc by `ids` or `res_type`/`name`; `list_files` (res/, assets/); `file_path`: XML/text (`start_line`/`max_lines`).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ids": {"type": "array", "items": {"type": "string"}},
                "res_type": {"type": "string"},
                "name": {"type": "string"},
                "list_files": {"type": "boolean"},
                "file_path": {"type": "string"},
                "start_line": {"type": "integer"},
                "max_lines": {"type": "integer"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
            },
        },
    },
    {
        "name": "rename_symbol",
        "description": "Persist rename (`target`+`new_name`, empty resets) or `import_mapping` (ProGuard/R8 path) in `<apk>.asc.json`; DEX IDs never change.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "new_name": {"type": "string"},
                "import_mapping": {"type": "string"},
            },
        },
    },
    {
        "name": "set_comment",
        "description": "Save `//` note on `target` (class/field/method ID) in `<apk>.asc.json`, kept across sessions and `export` (empty deletes).",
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
        "description": "PREFER `find_xrefs`! `pattern` by `scope`: class/method/field (DEX names, fast) or code (Java grep). A code scan stopped early returns `resume_token`: pass it back for the next matches; `offset` pages a finished scan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "scope": {"type": "string", "enum": ["code", "class", "method", "field"]},
                "prefix": {"type": "string"},
                "regex": {"type": "boolean"},
                "ignore_case": {"type": "boolean"},
                "context": {"type": "integer"},
                "names_only": {"type": "boolean"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "max_seconds": {"type": "number"},
                "resume_token": {"type": "string"},
            },
            "required": ["pattern"],
        },
    },
]

_MCP_ALLOWED_ARGS = {
    t["name"]: frozenset(t["inputSchema"].get("properties", {}).keys()) | {"verbose"}
    for t in MCP_TOOLS
}


_SERVER_VERSION = None


def _package_version(root: Path) -> str:
    """The version of the code that is running: a source checkout says it in
    pyproject.toml (an older install of the package may be around as well),
    an installed package in its metadata."""
    try:
        found = re.search(
            r'(?m)^version\s*=\s*"([^"]+)"', (root / "pyproject.toml").read_text(encoding="utf-8")
        )
        if found:
            return found.group(1)
    except OSError:
        pass
    try:
        from importlib import metadata

        return metadata.version("droidasc")
    except Exception:
        return "0+unknown"


def server_version() -> str:
    """`<package version>+g<git short hash>[.dirty]` for a git checkout, the
    package version alone otherwise: what `serverInfo.version` reports, so a
    remote deployment can be checked against the commit it should run."""
    global _SERVER_VERSION
    if _SERVER_VERSION is None:
        root = Path(__file__).resolve().parent.parent
        version = _package_version(root)
        if (root / ".git").exists():
            def git(*args):
                return subprocess.run(
                    ["git", "-C", str(root), *args],
                    capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
                )
            try:
                head = git("rev-parse", "--short", "HEAD")
                if head.returncode == 0 and head.stdout.strip():
                    version += "+g" + head.stdout.strip()
                    dirty = git("status", "--porcelain", "--untracked-files=no")
                    if dirty.returncode == 0 and dirty.stdout.strip():
                        version += ".dirty"
            except (OSError, subprocess.SubprocessError):
                pass
        _SERVER_VERSION = version
    return _SERVER_VERSION


# (session, (candidates, their set, pattern, names_only, context)) of the
# code search that has forked the workers: theirs by the fork
_SCAN = None


def _scan_batch(start: int, end: int):
    """In a worker: what the candidates start..end-1 of the search gave."""
    session, scan = _SCAN
    return [session._scan_class(scan, idx)[0] for idx in range(start, end)]


class RequestCancelled(BaseException):
    """The client took back the request being run (`notifications/cancelled`).
    Not an Exception: the `except Exception` of a tool must not turn it
    into the result of the tool."""


def _request_key(request_id):
    # (1 and "1" are two ids, 1 and 1.0 one)
    return (isinstance(request_id, str), request_id)


class _Inbox:
    """The messages of the client, one JSON object a line or behind
    `Content-Length` headers. `next` waits for one; `poll` takes in what has
    arrived without waiting, where the stream is a pipe or a socket of a
    POSIX system (elsewhere it does nothing, and a cancellation is seen
    when the request it is for has been answered)."""

    def __init__(self, stream):
        self.stream = stream
        self.waiting = []      # (message or text of the error, framed)
        self._buffer = b""
        self._missing = 0      # bytes of a body still to come
        self._ended = False
        self._fd = None
        if os.name != "nt":
            try:
                self._fd = stream.fileno()
            except (AttributeError, OSError, ValueError):
                self._fd = None

    def _parse(self):
        while True:
            buffer = self._buffer.lstrip(b"\r\n")
            self._buffer = buffer
            self._missing = 0
            if not buffer:
                return
            if buffer[:15].lower() == b"content-length:":
                end, skip = buffer.find(b"\r\n\r\n"), 4
                other = buffer.find(b"\n\n")
                if other >= 0 and (end < 0 or other < end):
                    end, skip = other, 2
                if end < 0:
                    if self._ended:
                        self._buffer = b""
                    return
                try:
                    length = int(buffer[15 : buffer.index(b"\n")].strip())
                except ValueError:
                    self._buffer = buffer[end + skip :]
                    self.waiting.append(("Content-Length is not a number", True))
                    continue
                body = buffer[end + skip : end + skip + length]
                if len(body) < length and not self._ended:
                    self._missing = length - len(body)
                    return
                self._buffer = buffer[end + skip + length :]
                framed = True
            else:
                end = buffer.find(b"\n")
                if end < 0:
                    if not self._ended:
                        return
                    end = len(buffer)
                body = buffer[:end].strip()
                self._buffer = buffer[end + 1 :]
                framed = False
            if not body:
                continue
            try:
                self.waiting.append((json.loads(body.decode("utf-8")), framed))
            except ValueError as exc:
                self.waiting.append((f"Parse error: {exc}", framed))

    def _read(self):
        """Wait for some bytes; False at the end of the stream."""
        if self._fd is not None:
            data = os.read(self._fd, 1 << 16)
        elif self._missing:
            data = self.stream.read(self._missing)
        else:
            data = self.stream.readline()
        if not data:
            self._ended = True
        self._buffer += data
        self._parse()
        return bool(data)

    def next(self):
        """The next message, or None when the client has gone."""
        while not self.waiting:
            if self._ended or not self._read():
                break
        return self.waiting.pop(0) if self.waiting else None

    def poll(self):
        if self._fd is None or self._ended:
            return
        import select

        try:
            while select.select([self._fd], [], [], 0)[0]:
                if not self._read():
                    break
        except (OSError, ValueError):
            # (a file, or a descriptor select cannot watch: do without)
            self._fd = None


class StdioMcpServer:
    """JSON-RPC 2.0 MCP server supporting both newline-delimited and Content-Length stdio framing."""

    def __init__(self, session: AgentSession):
        self.session = session
        self._inbox = None
        self._out = None
        self._running = None  # (id, framed, progress token) of the request being run
        self._last_poll = self._last_progress = 0.0

    def dispatch_tool(self, name: str, arguments: dict) -> dict:
        args = dict(arguments or {})
        written = args.get("class_name")
        if not written and isinstance(args.get("target"), str) and "->" in args["target"]:
            written = args["target"].split("->", 1)[0]
        if (
            name == "find_xrefs"
            and written
            and not args.get("fuzzy_class")
            and not args.get("regex")
        ):
            # a member query matches raw DEX names: give it the class id a
            # short name stands for (a platform class stays as written)
            try:
                args["class_name"] = self.session._locate_class_dex(written)[0]
            except AmbiguousClassName:
                raise
            except ValueError:
                pass
        payload = self._dispatch(name, args)
        resolved = self.session.short_name_resolution(written)
        if (
            resolved
            and name not in ("rename_symbol", "set_comment")
            and isinstance(payload, dict)
        ):
            payload = {"resolved_class_id": resolved, **payload}
        return payload

    def _dispatch(self, name: str, args: dict) -> dict:
        allowed = _MCP_ALLOWED_ARGS.get(name)
        if allowed is not None:
            unknown = set(args.keys()) - allowed
            if unknown:
                raise ValueError(
                    f"Unknown argument(s) for '{name}': {sorted(unknown)}. "
                    f"Allowed arguments: {sorted(allowed)}."
                )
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
                verbose=args.get("verbose", False),
            )
        if name == "list_methods":
            return self.session.list_methods(
                args["class_name"],
                offset=args.get("offset", 0),
                limit=args.get("limit", 100),
                include_nested=args.get("include_nested", True),
                verbose=args.get("verbose", False),
            )
        if name == "list_fields":
            return self.session.list_fields(
                args["class_name"],
                verbose=args.get("verbose", False),
            )
        if name == "get_method_source":
            return self.session.get_method_source(
                target=args.get("target"),
                class_name=args.get("class_name"),
                method=args.get("method"),
                start_line=args.get("start_line"),
                end_line=args.get("end_line"),
                match=args.get("match"),
                regex=args.get("regex", False),
                context_lines=args.get("context_lines", 4),
                full=args.get("full", False),
                include_refs=args.get("include_refs", False),
                verify_compile=args.get("verify_compile", False),
                verbose=args.get("verbose", False),
            )
        if name == "get_class_source":
            return self.session.get_class_source(
                class_name=args["class_name"],
                start_line=args.get("start_line", 1),
                max_lines=args.get("max_lines"),
                max_bytes=args.get("max_bytes"),
                include_methods=args.get("include_methods", False),
                verify_compile=args.get("verify_compile", False),
                verbose=args.get("verbose", False),
            )
        if name == "get_dalvik_bytecode":
            return self.session.get_dalvik_bytecode(
                target=args.get("target"),
                class_name=args.get("class_name"),
                method=args.get("method"),
                include_hex=args.get("include_hex", False),
                offset=args.get("offset", 0),
                limit=args.get("limit", 200),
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
                verbose=args.get("verbose", False),
                compact=True,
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
                start_line=args.get("start_line"),
                max_lines=args.get("max_lines"),
            )
        if name == "rename_symbol":
            return self.session.rename_symbol(
                target=args.get("target"),
                new_name=args.get("new_name", ""),
                import_mapping=args.get("import_mapping"),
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
                max_seconds=args.get("max_seconds", 15.0),
                verbose=args.get("verbose", False),
                resume_token=args.get("resume_token"),
                cursor=True,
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
                        "version": server_version(),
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
                                "text": json.dumps(
                                    payload, ensure_ascii=False, separators=(",", ":")
                                ),
                            }
                        ],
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
                                "text": json.dumps(
                                    err_payload, ensure_ascii=False, separators=(",", ":")
                                ),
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

    # --- the conversation ---------------------------------------------------
    #
    # One thread reads, runs and answers: a tool call is not put on a
    # worker thread (the decompiler keeps state in its modules, and the
    # process pools of asc_client/apk/worker.py fork only from a process
    # with one thread). What a long call can do is look at what the client
    # has sent meanwhile, at the points where it can stop cleanly: see
    # `_checkpoint`, and "Cancelling and waiting" in docs/AGENT_GUIDE.md.

    def _write(self, message: dict, framed: bool):
        encoded = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if framed:
            encoded = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii") + encoded
        else:
            encoded += b"\n"
        self._out.write(encoded)
        self._out.flush()

    def _take_cancellations(self) -> bool:
        """Act on the `notifications/cancelled` that have arrived: a request
        still waiting is dropped unanswered; True if the one being run is
        among them."""
        inbox = self._inbox
        inbox.poll()
        current = self._running[0] if self._running else None
        cancelled, waiting = set(), []
        for item in inbox.waiting:
            message = item[0]
            if (
                isinstance(message, dict)
                and message.get("method") == "notifications/cancelled"
                and "id" not in message
            ):
                cancelled.add(_request_key((message.get("params") or {}).get("requestId")))
            else:
                waiting.append(item)
        if cancelled:
            inbox.waiting.clear()
            inbox.waiting.extend(
                item for item in waiting
                if not (
                    isinstance(item[0], dict)
                    and "method" in item[0]
                    and item[0].get("id") is not None
                    and _request_key(item[0]["id"]) in cancelled
                )
            )
        return current is not None and _request_key(current) in cancelled

    def _checkpoint(self, done=None, total=None):
        """Called by a long tool where it can stop: raises RequestCancelled
        if the client has cancelled the request, and tells it how far the
        work is if it asked (`_meta.progressToken`)."""
        if self._running is None:
            return
        now = time.monotonic()
        if now - self._last_poll < 0.05:
            return
        self._last_poll = now
        if self._take_cancellations():
            raise RequestCancelled(self._running[0])
        token = self._running[2]
        if token is not None and total and now - self._last_progress >= 1.0:
            self._last_progress = now
            self._write(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": token, "progress": done or 0, "total": total},
                },
                self._running[1],
            )

    def serve_stdio(self, instream=None, outstream=None):
        self._inbox = inbox = _Inbox(instream or sys.stdin.buffer)
        self._out = outstream or sys.stdout.buffer
        self.session.checkpoint = self._checkpoint
        try:
            while True:
                item = inbox.next()
                if item is None:
                    break
                message, framed = item
                if not isinstance(message, dict):
                    # (not JSON, or not an object: there is no id to answer to)
                    self._write(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(message)}},
                        framed,
                    )
                    continue
                params = message.get("params")
                meta = params.get("_meta") if isinstance(params, dict) else None
                token = meta.get("progressToken") if isinstance(meta, dict) else None
                self._last_poll = self._last_progress = 0.0
                if message.get("id") is not None and "method" in message:
                    self._running = (message["id"], framed, token)
                try:
                    # (cancelled while it waited behind another request?)
                    self._checkpoint()
                    response = self.handle_message(message)
                except RequestCancelled:
                    # the protocol asks for no response to a cancelled request
                    response = None
                finally:
                    self._running = None
                if response is not None:
                    self._write(response, framed)
        finally:
            self.session.checkpoint = None
            self._inbox = None
