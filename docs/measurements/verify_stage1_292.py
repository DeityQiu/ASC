#!/usr/bin/env python3
"""Mechanically verify every DEX PC, opcode, and constant cited in stage1-292-individual.tsv.

Reads `docs/measurements/stage1-292-individual.tsv` and verifies every row's
`instruction_level_reason` against the actual full Dalvik disassembly of the
exact `(apk, class, method, desc)` inside `<apks-dir>/<apk>.apk`.
"""
from __future__ import annotations

import argparse
import csv
import os
import re
import struct
import sys
import zipfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from droidasc.asc_client.apk import dex_reader
from droidasc.asc_core.models.dvm_opcode import opcodes as dvm_opcodes
from droidasc.asc_core.utils.leb128 import read_sleb128, read_uleb128_fast
from droidasc.asc_core.utils.tinydex import DEX

_H = struct.Struct("<H").unpack_from
_I = struct.Struct("<I").unpack_from
_b = struct.Struct("<b").unpack_from
_h = struct.Struct("<h").unpack_from
_i = struct.Struct("<i").unpack_from
_q = struct.Struct("<q").unpack_from

# Dalvik opcode prefixes commonly cited in audit notes
_DALVIK_OP_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:@)?([0-9a-f]{4})"
    r"(?:\s*:\s*|\s+)"
    r"((?:if-[a-z]+|rem-[a-z0-9/-]+|div-[a-z0-9/-]+|add-[a-z0-9/-]+|sub-[a-z0-9/-]+|"
    r"mul-[a-z0-9/-]+|and-[a-z0-9/-]+|or-[a-z0-9/-]+|xor-[a-z0-9/-]+|shl-[a-z0-9/-]+|"
    r"shr-[a-z0-9/-]+|ushr-[a-z0-9/-]+|iget(?:-[a-z]+)?|iput(?:-[a-z]+)?|"
    r"sget(?:-[a-z]+)?|sput(?:-[a-z]+)?|aget(?:-[a-z]+)?|aput(?:-[a-z]+)?|"
    r"invoke-[a-z0-9/-]+|monitor-enter|monitor-exit|const(?:-[a-z0-9]+)?(?:/[a-z0-9]+)?|"
    r"move(?:-[a-z0-9/-]+)?|return(?:-[a-z]+)?|check-cast|instance-of|new-instance|"
    r"new-array|filled-new-array|array-length|throw|goto(?:/[0-9]+)?|cmp[lg]?-[a-z]+|"
    r"int-to-[a-z]+|long-to-[a-z]+|float-to-[a-z]+|double-to-[a-z]+|neg-[a-z]+|not-[a-z]+|"
    r"packed-switch|sparse-switch|nop))"
)

_TRY_RANGE_RE = re.compile(r"\[([0-9a-f]{4})\.\.([0-9a-f]{4})\)")
_ENGLISH_HEX_WORDS = frozenset({"dead", "beef", "cafe", "fade", "face", "feed", "deaf", "babe", "bead", "cede", "code"})
_LARGE_CONST_RE = re.compile(r"(?<![A-Za-z0-9_.:/x-])(-?\d{5,})(?![A-Za-z0-9_])")


def _unmap_cls_cands(cls_internal: str) -> set[str]:
    s = cls_internal[len("asc_unnamed/"):] if cls_internal.startswith("asc_unnamed/") else cls_internal
    parts = s.split("/")
    out_parts = []
    for p in parts:
        segs = p.split("$")
        out_segs = []
        for seg in segs:
            if not seg:
                out_segs.append(seg)
                continue
            seg2 = re.sub(r"_+$", "", seg)
            if seg2.startswith("_") and len(seg2) > 1 and (seg2[1].isdigit() or ord(seg2[1]) > 127):
                seg2 = seg2[1:]
            out_segs.append(seg2)
        out_parts.append("$".join(out_segs))
    c1 = "L" + "/".join(out_parts) + ";"
    return {c1, c1.replace("$$", "$"), "L" + cls_internal + ";"}


def _unmap_type_desc(td: str) -> str:
    def repl(m):
        inner = m.group(1)
        s = inner[len("asc_unnamed/"):] if inner.startswith("asc_unnamed/") else inner
        parts = s.split("/")
        out_parts = []
        for p in parts:
            segs = p.split("$")
            out_segs = []
            for seg in segs:
                if not seg:
                    out_segs.append(seg)
                    continue
                seg2 = re.sub(r"_+$", "", seg)
                if seg2.startswith("_") and len(seg2) > 1 and (seg2[1].isdigit() or ord(seg2[1]) > 127):
                    seg2 = seg2[1:]
                out_segs.append(seg2)
            out_parts.append("$".join(out_segs))
        return "L" + "/".join(out_parts).replace("$$", "$") + ";"
    return re.sub(r"L([^;]+);", repl, td)


def _method_desc(dex: DEX, m) -> str:
    p = m.prototype
    ps = "".join(t.descriptor for t in p.parameters_type)
    rt = dex.get_type(p.return_type_idx).descriptor
    return f"({ps}){rt}"


def _disasm_method(dex: DEX, method) -> dict:
    """Return pc->op_name, all integer constants, and try ranges for a DEX method."""
    off = method._code_off
    if off == 0:
        return {"pc_ops": {}, "consts": set(), "tries": set(), "insns_size": 0}
    buf = dex.buf
    tries_size = _H(buf, off + 6)[0]
    insns_size = _I(buf, off + 12)[0]
    start = off + 16
    end = start + insns_size * 2

    tries = set()
    if tries_size > 0:
        t_off = end + (2 if (insns_size & 1) else 0)
        for ti in range(tries_size):
            s_u = _I(buf, t_off + 8 * ti)[0]
            c_u = _H(buf, t_off + 8 * ti + 4)[0]
            tries.add((s_u, s_u + c_u))

    pc_ops: dict[int, str] = {}
    consts: set[int] = set()
    pos = start
    while pos < end:
        u = (pos - start) // 2
        op = buf[pos]
        if op == 0x00 and buf[pos + 1] in (1, 2, 3):
            kind, count = buf[pos + 1], _H(buf, pos + 2)[0]
            units = (
                count * 2 + 4
                if kind == 1
                else (count * 4 + 2 if kind == 2 else (_I(buf, pos + 4)[0] * count + 1) // 2 + 4)
            )
            pc_ops[u] = f"payload/{kind}"
            pos += units * 2
            continue
        known = dvm_opcodes.get(op)
        if known is None:
            break
        pc_ops[u] = known.name
        if op == 0x12:
            val = buf[pos + 1] >> 4
            if val >= 8:
                val -= 16
            consts.add(val)
        elif op in (0x13, 0x16):
            consts.add(_h(buf, pos + 2)[0])
        elif op in (0x14, 0x17):
            v = _i(buf, pos + 2)[0]
            consts.add(v)
            consts.add(v & 0xFFFFFFFF)
        elif op == 0x15:
            v = _h(buf, pos + 2)[0] << 16
            consts.add(v)
            consts.add(v & 0xFFFFFFFF)
        elif op == 0x18:
            v = _q(buf, pos + 2)[0]
            consts.add(v)
            consts.add(v & 0xFFFFFFFFFFFFFFFF)
        elif op == 0x19:
            v = _h(buf, pos + 2)[0] << 48
            consts.add(v)
        elif 0xD0 <= op <= 0xD7:
            consts.add(_h(buf, pos + 2)[0])
        elif 0xD8 <= op <= 0xE2:
            consts.add(_b(buf, pos + 3)[0])
        pos += known.oplen * 2

    return {"pc_ops": pc_ops, "consts": consts, "tries": tries, "insns_size": insns_size}


def _op_matches(cited: str, actual: str) -> bool:
    if cited == actual:
        return True
    # Allow family shorthand like `rem-int` for `rem-int/2addr` or `const` for `const/4`, `iget` for `iget-object`
    if actual.startswith(cited + "/") or actual.startswith(cited + "-"):
        return True
    if cited.startswith(actual + "/") or cited.startswith(actual + "-"):
        return True
    return False


def verify_tsv(tsv_path: Path, apks_dir: Path) -> tuple[int, int, list[dict]]:
    rows = list(csv.DictReader(tsv_path.open(encoding="utf-8"), delimiter="\t"))
    by_apk = defaultdict(list)
    for r in rows:
        by_apk[r["apk"]].append(r)

    mismatches: list[dict] = []
    verified_rows = 0
    skipped_rows = 0

    for apk, recs in sorted(by_apk.items()):
        apk_path = apks_dir / f"{apk}.apk"
        if not apk_path.is_file():
            skipped_rows += len(recs)
            print(f"SKIP {apk}: {apk_path} not found ({len(recs)} rows skipped)", file=sys.stderr)
            continue
        cand_map = defaultdict(list)
        for r in recs:
            for c in _unmap_cls_cands(r["class"]):
                cand_map[c].append(r)

        dis_by_idx: dict[int, dict] = {}
        clinit_consts_by_cls: dict[str, set[int]] = defaultdict(set)
        with zipfile.ZipFile(apk_path) as zf:
            for dn in sorted(n for n in zf.namelist() if n.endswith(".dex") and "/" not in n):
                buf = zf.read(dn)
                clss = set(dex_reader.list_dex_classes(buf))
                hits = set(cand_map.keys()) & clss
                if not hits:
                    continue
                dex = DEX.parse(memoryview(buf), "dex")
                for ci in range(len(dex.classes)):
                    cdef = dex.classes[ci]
                    if cdef.fullname not in hits:
                        continue
                    # Also collect <clinit> constants for static-table proofs
                    for m in cdef.methods:
                        if str(m.name) == "<clinit>":
                            clinit_consts_by_cls[cdef.fullname].update(_disasm_method(dex, m)["consts"])
                    for r in cand_map[cdef.fullname]:
                        idx = int(r["idx"])
                        if idx in dis_by_idx:
                            continue
                        unmapped_d = _unmap_type_desc(r["desc"])
                        mname_raw = r["method"]
                        m_cands = {mname_raw}
                        if mname_raw.startswith("_") and len(mname_raw) > 1 and ord(mname_raw[1]) > 127:
                            m_cands.add(mname_raw[1:])
                        if "_" in mname_raw:
                            m_cands.add(mname_raw.replace("_", "-"))
                        for m in cdef.methods:
                            mn = str(m.name)
                            md = _method_desc(dex, m)
                            is_r8_enum_init = (
                                mn == "<init>"
                                and r["method"] == "<init>"
                                and r["desc"].startswith("(Ljava/lang/String;I")
                                and md == "(" + r["desc"][len("(Ljava/lang/String;I"):]
                            )
                            if (mn in m_cands or mn.replace("-", "_") == mname_raw) and (
                                md == r["desc"] or md == unmapped_d or is_r8_enum_init
                            ):
                                d = _disasm_method(dex, m)
                                d["dex_cls"] = cdef.fullname
                                dis_by_idx[idx] = d
                                break

        for r in recs:
            idx = int(r["idx"])
            reason = r["instruction_level_reason"]
            d = dis_by_idx.get(idx)
            if d is None:
                mismatches.append({
                    "idx": idx, "apk": apk, "cls": r["class"], "method": r["method"], "desc": r["desc"],
                    "kind": "method_not_found", "cited": f"{r['class']}.{r['method']}{r['desc']}", "actual": None,
                })
                continue
            verified_rows += 1
            pc_ops = d["pc_ops"]
            # 1) Check every cited `PC: opcode` pair
            for m in _DALVIK_OP_RE.finditer(reason):
                if m.group(1).lower() in _ENGLISH_HEX_WORDS and not reason[max(0, m.start() - 1):m.start()].startswith("@") and ":" not in m.group(0):
                    continue
                pc = int(m.group(1), 16)
                cited_op = m.group(2)
                actual_op = pc_ops.get(pc)
                if actual_op is None or not _op_matches(cited_op, actual_op):
                    mismatches.append({
                        "idx": idx, "apk": apk, "cls": r["class"], "method": r["method"], "desc": r["desc"],
                        "kind": "pc_op_mismatch", "cited": f"{m.group(1)}:{cited_op}", "actual": actual_op,
                    })
            # 2) Check every cited DEX try range `[start..end)` (skip javac PC ranges if preceded by javap)
            for m in _TRY_RANGE_RE.finditer(reason):
                prefix = reason[max(0, m.start() - 25):m.start()].lower()
                if "javap" in prefix or "javac" in prefix or "try[" in prefix and pc_ops.get(int(m.group(1), 16)) is None:
                    # Still verify if hex-4 (DEX try ranges are always 4-digit hex)
                    pass
                s_u, e_u = int(m.group(1), 16), int(m.group(2), 16)
                if d["tries"] and (s_u, e_u) not in d["tries"]:
                    # Allow sub-range if start is valid PC and end <= insns_size only? No, flag exact try mismatch!
                    mismatches.append({
                        "idx": idx, "apk": apk, "cls": r["class"], "method": r["method"], "desc": r["desc"],
                        "kind": "try_range_mismatch",
                        "cited": f"[{m.group(1)}..{m.group(2)})",
                        "actual": sorted(f"[{a:04x}..{b:04x})" for a, b in d["tries"]),
                    })
            # 3) Check every large integer constant (>= 5 digits, e.g. XOR masks, bit masks, PatchProxy IDs)
            all_consts = d["consts"] | clinit_consts_by_cls.get(d["dex_cls"], set())
            for m in _LARGE_CONST_RE.finditer(reason):
                val = int(m.group(1))
                # Skip line numbers or folded result constants explicitly prefixed with `=` or `ldc2_w` or `ldc` or `PatchProxy`
                ctx_before = reason[max(0, m.start() - 18):m.start()]
                if any(tok in ctx_before for tok in ("=", "ldc2_w ", "ldc ", "PatchProxy ", "sz=", "J:", "L", "C:")):
                    continue
                if val not in all_consts and (val & 0xFFFFFFFF) not in all_consts:
                    mismatches.append({
                        "idx": idx, "apk": apk, "cls": r["class"], "method": r["method"], "desc": r["desc"],
                        "kind": "const_mismatch", "cited": str(val), "actual": sorted(c for c in all_consts if abs(c) >= 10000)[:10],
                    })

    return verified_rows, skipped_rows, mismatches


def _default_apks_dir() -> Path:
    env_dir = os.environ.get("ASC_APKS_DIR") or os.environ.get("APKS_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / "Downloads"


def main() -> int:
    ap = argparse.ArgumentParser(description="Mechanically verify DEX PC/opcode/constant citations in stage1-292-individual.tsv.")
    ap.add_argument("--tsv", type=Path, default=ROOT / "docs/measurements/stage1-292-individual.tsv")
    ap.add_argument(
        "--apks-dir",
        type=Path,
        default=_default_apks_dir(),
        help="Directory containing <apk>.apk files (default: $ASC_APKS_DIR, $APKS_DIR, or ~/Downloads).",
    )
    args = ap.parse_args()
    n, skipped, mismatches = verify_tsv(args.tsv, args.apks_dir)
    print(f"Verified {n} rows; skipped={skipped}; mismatches={len(mismatches)}")
    for mm in mismatches:
        print(
            f"  MISMATCH #{mm['idx']} [{mm['apk']}] {mm.get('cls','')}.{mm.get('method','')} "
            f"| {mm['kind']} | cited={mm.get('cited')} | actual={mm.get('actual')}"
        )
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
