#!/usr/bin/env python3
"""Reusable MCP latency and full-APK export performance benchmark for Droid ASC.

Measures:
  1. MCP server cold-cache and warm-disk-cache latency (startup, first method,
     in-memory cached method, verify_compile cold/warm) and peak process-tree RSS.
  2. Multi-threaded `droidasc export` wall-clock time, peak RSS, and emitted
     `.java` file count.

Usage:
  python3 tests/agent_eval/bench_perf.py --check-regression
  python3 tests/agent_eval/bench_perf.py --mcp-only --quick --check-regression
  python3 tests/agent_eval/bench_perf.py --update-baseline
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASELINE_PATH = Path(__file__).resolve().parent / "perf_baseline.json"

DEFAULT_MCP_CASES: List[Tuple[str, str, str, str]] = [
    ("Clash", "Clash.apk", "com.github.kr328.clash.MainActivity", "onCreate"),
    ("MT2.26.4", "MT2.26.4.apk", "bin.mt.plus.Main", "onCreate"),
]

DEFAULT_EXPORT_CASES: List[Tuple[str, str]] = [
    ("Clash", "Clash.apk"),
    ("KernelSU", "KernelSU_v0.9.5_11872-release.apk"),
    ("reqable", "reqable-app-android-arm64.apk"),
    ("MT2.26.4", "MT2.26.4.apk"),
]

MCP_CHECKED_METRICS = (
    "total_cold_first_ms",
    "verify_cold_ms",
)


def _sample_tree_rss_mb(root_pid: int) -> float:
    try:
        out = subprocess.check_output(["ps", "-eo", "pid=,ppid=,rss="], text=True)
    except Exception:
        return 0.0
    children: Dict[int, List[int]] = {}
    rss_kb: Dict[int, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        pid, ppid, rss = int(parts[0]), int(parts[1]), int(parts[2])
        children.setdefault(ppid, []).append(pid)
        rss_kb[pid] = rss
    if root_pid not in rss_kb:
        return 0.0
    stack = [root_pid]
    seen = set()
    total_kb = 0
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        total_kb += rss_kb.get(p, 0)
        stack.extend(children.get(p, ()))
    return total_kb / 1024.0


def _run_with_rss(cmd: List[str], env: Dict[str, str], cwd: Path) -> Tuple[int, float, float, str, str]:
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, env=env, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    peak = [0.0]
    done = threading.Event()

    def poller() -> None:
        while not done.is_set():
            v = _sample_tree_rss_mb(proc.pid)
            if v > peak[0]:
                peak[0] = v
            time.sleep(0.05)

    th = threading.Thread(target=poller, daemon=True)
    th.start()
    out, err = proc.communicate()
    done.set()
    th.join(timeout=1.0)
    dt = time.perf_counter() - t0
    return proc.returncode, dt, peak[0], out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def bench_mcp(
    repo_dir: Path,
    apk_dir: Path,
    cases: List[Tuple[str, str, str, str]],
    python_exe: str = sys.executable,
    label: str = "HEAD",
) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    for name, apk_file, cls_name, method_name in cases:
        apk = apk_dir / apk_file
        if not apk.exists():
            raise FileNotFoundError(f"Missing benchmark APK: {apk}")
        with tempfile.TemporaryDirectory(prefix=f"mcp_bench_{label}_{name}_") as td:
            cache_dir = Path(td) / "cache"
            cache_dir.mkdir(mode=0o700)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(repo_dir)
            env["DROIDASC_CACHE_DIR"] = str(cache_dir)

            def run_session() -> Dict[str, Any]:
                t_start = time.perf_counter()
                proc = subprocess.Popen(
                    [python_exe, "-m", "droidasc.cli", "mcp", str(apk)],
                    cwd=str(repo_dir),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                )
                peak = [0.0]
                done = threading.Event()

                def poller() -> None:
                    while not done.is_set():
                        v = _sample_tree_rss_mb(proc.pid)
                        if v > peak[0]:
                            peak[0] = v
                        time.sleep(0.03)

                th = threading.Thread(target=poller, daemon=True)
                th.start()

                rpc_id = 0

                def rpc(method: str, params: Dict[str, Any]) -> Tuple[Dict[str, Any], float]:
                    nonlocal rpc_id
                    rpc_id += 1
                    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                    req = json.dumps({"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}) + "\n"
                    t0 = time.perf_counter()
                    proc.stdin.write(req.encode("utf-8"))
                    proc.stdin.flush()
                    line = proc.stdout.readline()
                    ms = (time.perf_counter() - t0) * 1000.0
                    if not line:
                        raise RuntimeError(f"EOF on {method}: {proc.stderr.read().decode('utf-8', 'replace')}")
                    return json.loads(line.decode("utf-8")), ms

                rpc(
                    "initialize",
                    {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "bench", "version": "1"}},
                )
                assert proc.stdin is not None
                proc.stdin.write(
                    (json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n").encode("utf-8")
                )
                proc.stdin.flush()
                rpc("tools/list", {})
                startup_ms = (time.perf_counter() - t_start) * 1000.0

                r_m1, t_m1 = rpc("tools/call", {"name": "get_method_source", "arguments": {"class_name": cls_name, "method": method_name}})
                if r_m1.get("result", {}).get("isError"):
                    raise RuntimeError(f"get_method_source failed on {name}: {r_m1}")
                _, t_m1_mem = rpc("tools/call", {"name": "get_method_source", "arguments": {"class_name": cls_name, "method": method_name}})
                r_ver, t_ver = rpc(
                    "tools/call",
                    {"name": "get_method_source", "arguments": {"class_name": cls_name, "method": method_name, "verify_compile": True}},
                )
                if r_ver.get("result", {}).get("isError"):
                    raise RuntimeError(f"verify_compile failed on {name}: {r_ver}")
                _, t_ver_warm = rpc(
                    "tools/call",
                    {"name": "get_method_source", "arguments": {"class_name": cls_name, "method": method_name, "verify_compile": True}},
                )

                proc.stdin.close()
                proc.wait(timeout=10)
                done.set()
                th.join(timeout=1.0)
                return {
                    "startup_ms": round(startup_ms, 1),
                    "first_method_ms": round(t_m1, 1),
                    "total_cold_first_ms": round(startup_ms + t_m1, 1),
                    "in_mem_method_ms": round(t_m1_mem, 2),
                    "verify_cold_ms": round(t_ver, 1),
                    "verify_warm_ms": round(t_ver_warm, 1),
                    "peak_rss_mb": round(peak[0], 1),
                }

            cold = run_session()
            warm = run_session()
            results[name] = {
                "apk": apk_file,
                "class_name": cls_name,
                "method": method_name,
                "cold_cache": cold,
                "warm_disk_cache": warm,
            }
            print(
                f"MCP [{label}] {name}: cold_first={cold['total_cold_first_ms']}ms "
                f"verify_cold={cold['verify_cold_ms']}ms warm_first={warm['total_cold_first_ms']}ms "
                f"rss={cold['peak_rss_mb']}MB",
                flush=True,
            )
    return results


def bench_export(
    repo_dir: Path,
    apk_dir: Path,
    cases: List[Tuple[str, str]],
    threads: int = 8,
    python_exe: str = sys.executable,
    label: str = "HEAD",
) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    for name, apk_file in cases:
        apk = apk_dir / apk_file
        if not apk.exists():
            raise FileNotFoundError(f"Missing benchmark APK: {apk}")
        with tempfile.TemporaryDirectory(prefix=f"exp_bench_{label}_{name}_") as td:
            cache_dir = Path(td) / "cache"
            cache_dir.mkdir(mode=0o700)
            out_dir = Path(td) / "out"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(repo_dir)
            env["DROIDASC_CACHE_DIR"] = str(cache_dir)
            rc, dt, peak, _out, err = _run_with_rss(
                [python_exe, "-m", "droidasc.cli", "export", str(apk), "-o", str(out_dir), "--threads", str(threads)],
                env=env,
                cwd=repo_dir,
            )
            n_java = sum(1 for _ in out_dir.rglob("*.java")) if out_dir.exists() else 0
            results[name] = {
                "apk": apk_file,
                "rc": rc,
                "wall_sec": round(dt, 2),
                "peak_rss_mb": round(peak, 1),
                "java_files": n_java,
            }
            print(
                f"EXPORT [{label}] {name}: rc={rc} wall={dt:.2f}s peak_rss={peak:.1f}MB java={n_java}",
                flush=True,
            )
            if rc != 0:
                raise RuntimeError(f"export failed on {name} (rc={rc}): {err[:400]}")
    return results


def check_regressions(
    measured: Dict[str, Any],
    baseline_doc: Dict[str, Any],
    threshold: float = 0.20,
    min_abs_ms: float = 50.0,
    min_abs_sec: float = 0.5,
) -> List[Dict[str, Any]]:
    """Return list of timing regressions exceeding `threshold` (e.g. 0.20 = +20%)."""
    base_cur = baseline_doc.get("current", {})
    regressions: List[Dict[str, Any]] = []

    for app, mdata in (measured.get("mcp") or {}).items():
        bdata = (base_cur.get("mcp") or {}).get(app)
        if not bdata:
            continue
        for mode in ("cold_cache", "warm_disk_cache"):
            m_mode = mdata.get(mode) or {}
            b_mode = bdata.get(mode) or {}
            for key in MCP_CHECKED_METRICS:
                if key not in m_mode or key not in b_mode:
                    continue
                cur_v = float(m_mode[key])
                base_v = float(b_mode[key])
                delta = cur_v - base_v
                if base_v <= 0 or delta < min_abs_ms:
                    continue
                ratio = delta / base_v
                if ratio > threshold:
                    regressions.append({
                        "suite": "mcp",
                        "app": app,
                        "metric": f"{mode}.{key}",
                        "baseline": base_v,
                        "measured": cur_v,
                        "pct_change": round(ratio * 100.0, 1),
                    })

    for app, mdata in (measured.get("export") or {}).items():
        bdata = (base_cur.get("export") or {}).get(app)
        if not bdata:
            continue
        if int(mdata.get("rc", 1)) != 0:
            regressions.append({
                "suite": "export",
                "app": app,
                "metric": "rc",
                "baseline": 0,
                "measured": mdata.get("rc"),
                "pct_change": None,
            })
            continue
        cur_v = float(mdata["wall_sec"])
        base_v = float(bdata["wall_sec"])
        delta = cur_v - base_v
        if base_v > 0 and delta >= min_abs_sec:
            ratio = delta / base_v
            if ratio > threshold:
                regressions.append({
                    "suite": "export",
                    "app": app,
                    "metric": "wall_sec",
                    "baseline": base_v,
                    "measured": cur_v,
                    "pct_change": round(ratio * 100.0, 1),
                })

    return regressions


def _git_short_head(repo_dir: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=str(repo_dir), text=True
        ).strip()
    except Exception:
        return "unknown"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Benchmark Droid ASC MCP latency and full-APK export speed.")
    p.add_argument("--apk-dir", default=str(Path.home() / "Downloads"), help="Directory containing benchmark APKs.")
    p.add_argument("--baseline", default=str(DEFAULT_BASELINE_PATH), help="Path to perf_baseline.json.")
    p.add_argument("--mcp-only", action="store_true", help="Run only MCP cold/warm latency benchmarks.")
    p.add_argument("--export-only", action="store_true", help="Run only full-APK export benchmarks.")
    p.add_argument("--quick", action="store_true", help="Run only Clash.apk for fast local sanity checks.")
    p.add_argument("--threads", type=int, default=8, help="Thread count for `droidasc export`.")
    p.add_argument("--threshold", type=float, default=None, help="Slowdown fraction triggering failure (default from baseline, 0.20).")
    p.add_argument("--check-regression", action="store_true", help="Exit 1 if any checked timing metric regresses past threshold.")
    p.add_argument("--update-baseline", action="store_true", help="Write measured results into --baseline JSON.")
    p.add_argument("--out", help="Optional path to write full measurement JSON.")
    return p


def main(argv: List[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    apk_dir = Path(args.apk_dir)
    baseline_path = Path(args.baseline)
    baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8")) if baseline_path.exists() else {}

    mcp_cases = DEFAULT_MCP_CASES[:1] if args.quick else DEFAULT_MCP_CASES
    export_cases = DEFAULT_EXPORT_CASES[:1] if args.quick else DEFAULT_EXPORT_CASES

    measured: Dict[str, Any] = {
        "commit": _git_short_head(REPO_ROOT),
        "export_threads": args.threads,
    }
    if not args.export_only:
        measured["mcp"] = bench_mcp(REPO_ROOT, apk_dir, mcp_cases)
    if not args.mcp_only:
        measured["export"] = bench_export(REPO_ROOT, apk_dir, export_cases, threads=args.threads)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(measured, indent=2) + "\n", encoding="utf-8")

    if args.update_baseline:
        updated = dict(baseline_doc)
        updated["schema_version"] = 1
        updated["commit"] = measured["commit"]
        updated["export_threads"] = args.threads
        cur = dict(updated.get("current") or {})
        if "mcp" in measured:
            cur.setdefault("mcp", {}).update(measured["mcp"])
        if "export" in measured:
            cur.setdefault("export", {}).update(measured["export"])
        updated["current"] = cur
        baseline_path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
        print(f"Updated baseline: {baseline_path}")

    if args.check_regression:
        thresh = args.threshold if args.threshold is not None else float(baseline_doc.get("default_regression_threshold", 0.20))
        min_ms = float(baseline_doc.get("min_regression_abs_ms", 50.0))
        min_sec = float(baseline_doc.get("min_regression_abs_sec", 0.5))
        regs = check_regressions(measured, baseline_doc, threshold=thresh, min_abs_ms=min_ms, min_abs_sec=min_sec)
        if regs:
            print(f"PERF REGRESSION DETECTED (threshold={thresh * 100:.0f}%):", file=sys.stderr)
            for r in regs:
                print(
                    f"  - {r['suite']}:{r['app']}.{r['metric']} "
                    f"baseline={r['baseline']} measured={r['measured']} (+{r['pct_change']}%)",
                    file=sys.stderr,
                )
            return 1
        print(f"PERF CHECK OK (0 regressions > {thresh * 100:.0f}% vs {baseline_doc.get('commit', 'baseline')})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
