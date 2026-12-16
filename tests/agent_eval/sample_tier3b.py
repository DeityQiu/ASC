#!/usr/bin/env python3
"""Deterministic fixed-seed stratified method sampler for Tier-3b neutral RE benchmark.

Samples methods purely from raw Dalvik DEX bytecode structural features — NEVER
inspecting Droid ASC or jadx decompiler output — so Tier-3b has zero selection bias.

Strata (2 methods per stratum x 4 strata x 4 APKs = 32 methods):
  1. `try_catch`: tries_size > 0, no monitor-enter, 30..250 code units
  2. `synchronized`: ACC_SYNCHRONIZED or monitor-enter, 20..250 code units
  3. `switch`: packed-switch or sparse-switch, 30..250 code units
  4. `loop_large`: backward branch (loop) AND >= 60 code units (<= 250), no tries/monitor/switch

Usage:
  python3 tests/agent_eval/sample_tier3b.py --out tests/agent_eval/tier3b_sample_manifest.json
"""

from __future__ import annotations

import argparse
import json
import random
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from dadguard.core.dex import DEX

SEED = 20261216

APKS = [
    ("clash", "Clash.apk"),
    ("kernelsu", "KernelSU_v0.9.5_11872-release.apk"),
    ("mt", "MT2.26.4.apk"),
    ("reqable", "reqable-app-android-arm64.apk"),
]

STRATA = ("try_catch", "synchronized", "switch", "loop_large")
PER_STRATUM = 2


def _is_readable_identifier(name: str) -> bool:
    """Keep ASCII class/method names so prompts can name targets unambiguously without Unicode rendering issues."""
    return all(32 <= ord(ch) < 127 for ch in name)


def _classify_method(cls_desc: str, m) -> Dict[str, Any] | None:
    mname = m.get_name()
    if mname in ("<init>", "<clinit>"):
        return None
    if not _is_readable_identifier(cls_desc) or not _is_readable_identifier(mname):
        return None
    flags = m.get_access_flags()
    # Skip synthetic / bridge / abstract / native
    if flags & (0x1000 | 0x0040 | 0x0400 | 0x0100):
        return None
    code = m.get_code()
    if code is None:
        return None
    insns_size = code.get_length()
    if insns_size < 20 or insns_size > 250:
        return None

    has_try = bool(code.get_tries())
    is_sync_flag = bool(flags & (0x0020 | 0x20000))
    has_mon = is_sync_flag
    has_switch = False
    has_back_edge = False

    off = 0
    for ins in code.get_bc().get_instructions():
        op = ins.get_name()
        if op == "monitor-enter":
            has_mon = True
        elif op in ("packed-switch", "sparse-switch"):
            has_switch = True
        elif op.startswith(("goto", "if-")):
            out = ins.get_output()
            # Branch targets in dadguard output have signed hex offset like `+005h` or `-012h`
            if "-" in out and out.rstrip().endswith("h"):
                has_back_edge = True
        off += ins.get_length() // 2

    stratum = None
    if has_mon and 20 <= insns_size <= 250:
        stratum = "synchronized"
    elif has_switch and 30 <= insns_size <= 250:
        stratum = "switch"
    elif has_try and not has_mon and 30 <= insns_size <= 250:
        stratum = "try_catch"
    elif has_back_edge and 60 <= insns_size <= 250 and not has_try and not has_mon and not has_switch:
        stratum = "loop_large"

    if stratum is None:
        return None
    return {
        "class_desc": cls_desc,
        "method_name": mname,
        "descriptor": m.get_descriptor(),
        "insns_size": insns_size,
        "stratum": stratum,
        "has_try": has_try,
        "has_monitor": has_mon,
        "has_switch": has_switch,
        "has_back_edge": has_back_edge,
    }


def sample_apk(apk_path: Path, apk_tag: str, rng: random.Random) -> Dict[str, Any]:
    pools: Dict[str, List[Dict[str, Any]]] = {s: [] for s in STRATA}
    with zipfile.ZipFile(apk_path) as zf:
        dex_names = sorted(n for n in zf.namelist() if n.endswith(".dex"))
        for dname in dex_names:
            dvm = DEX(zf.read(dname))
            for c in dvm.get_classes():
                cdesc = c.get_name()
                for m in c.get_methods():
                    rec = _classify_method(cdesc, m)
                    if rec is not None:
                        rec["apk_tag"] = apk_tag
                        rec["dex_entry"] = dname
                        pools[rec["stratum"]].append(rec)

    selected: List[Dict[str, Any]] = []
    pool_sizes: Dict[str, int] = {}
    used_classes = set()
    for s in STRATA:
        # Sort canonically before RNG shuffle so order is 100% deterministic across platforms/runs.
        pool = sorted(pools[s], key=lambda r: (r["dex_entry"], r["class_desc"], r["method_name"], r["descriptor"]))
        pool_sizes[s] = len(pool)
        rng.shuffle(pool)
        picked = []
        for item in pool:
            if item["class_desc"] in used_classes:
                continue
            used_classes.add(item["class_desc"])
            picked.append(item)
            if len(picked) >= PER_STRATUM:
                break
        selected.extend(picked)
    return {"pool_sizes": pool_sizes, "selected": selected}


def main() -> int:
    ap = argparse.ArgumentParser(description="Fixed-seed neutral stratified DEX sampler for Tier-3b.")
    ap.add_argument("--apk-dir", default=str(Path.home() / "Downloads"))
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "tier3b_sample_manifest.json"))
    args = ap.parse_args()

    rng = random.Random(args.seed)
    apk_dir = Path(args.apk_dir)
    manifest: Dict[str, Any] = {
        "seed": args.seed,
        "strata": list(STRATA),
        "per_stratum_per_apk": PER_STRATUM,
        "pool_sizes": {},
        "samples": [],
    }
    idx = 0
    for tag, fname in APKS:
        res = sample_apk(apk_dir / fname, tag, rng)
        manifest["pool_sizes"][tag] = res["pool_sizes"]
        for item in res["selected"]:
            idx += 1
            item["id"] = f"T3B_{idx:02d}"
            manifest["samples"].append(item)

    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Sampled {len(manifest['samples'])} methods (seed={args.seed}) -> {out_p}")
    for tag, ps in manifest["pool_sizes"].items():
        print(f"  {tag}: {ps}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
