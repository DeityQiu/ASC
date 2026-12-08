#!/usr/bin/env python3
"""Instrumented CLI harness for `jadx` (v1.5.x) reverse-engineering evaluation.

Wraps `jadx` full/single-class decompilation plus bounded file listing, regex
grep, and line-paginated file reads over `jadx` output directories so every
tool invocation and exact UTF-8 response byte count delivered to the agent is
recorded deterministically to a JSONL log.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List


def _next_seq(log_path: Path) -> int:
    if not log_path.exists():
        return 1
    count = 0
    with open(log_path, "r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                count += 1
    return count + 1


def _emit_and_log(
    log_path: Path,
    apk_tag: str,
    tool: str,
    arguments: Dict[str, Any],
    payload: Dict[str, Any],
    elapsed_ms: float,
    is_error: bool = False,
    task_id: str = "",
) -> int:
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    payload_bytes = len(text.encode("utf-8"))
    log_path.parent.mkdir(parents=True, exist_ok=True)
    seq = _next_seq(log_path)
    entry: Dict[str, Any] = {
        "seq": seq,
        "kind": "tool_call",
        "apk_tag": apk_tag,
        "tool": tool,
        "arguments": arguments,
        "payload_bytes": payload_bytes,
        "rpc_response_bytes": payload_bytes,
        "elapsed_ms": round(elapsed_ms, 2),
        "is_error": is_error,
    }
    if task_id:
        entry["task_id"] = task_id
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    sys.stdout.write(text + "\n")
    return 1 if is_error else 0


def _jadx_bin() -> str:
    found = shutil.which("jadx") or "/opt/homebrew/bin/jadx"
    if not os.path.exists(found):
        raise FileNotFoundError("jadx binary not found on PATH or /opt/homebrew/bin/jadx")
    return found


def _jadx_env() -> Dict[str, str]:
    env = dict(os.environ)
    if not env.get("JAVA_OPTS"):
        env["JAVA_OPTS"] = "-Xmx8g"
    return env


def _cmd_decompile(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    out_dir = Path(os.path.abspath(args.out_dir))
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [_jadx_bin(), "-d", str(out_dir), "-j", str(max(1, args.threads))]
    if args.no_res:
        cmd.append("--no-res")
    if args.no_src:
        cmd.append("--no-src")
    if args.show_bad_code:
        cmd.append("--show-bad-code")
    if args.fallback:
        cmd.append("-f")
    cmd.append(os.path.abspath(args.apk))
    timed_out = False
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, env=_jadx_env(), timeout=args.timeout
        )
        rc = proc.returncode
        out_txt = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = 124
        s_out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        s_err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        out_txt = s_out + "\n" + s_err
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    java_files = sum(1 for _ in (out_dir / "sources").rglob("*.java")) if (out_dir / "sources").exists() else 0
    res_files = sum(1 for p in (out_dir / "resources").rglob("*") if p.is_file()) if (out_dir / "resources").exists() else 0
    tail_lines = out_txt.strip().splitlines()[-15:]
    payload = {
        "returncode": rc,
        "timed_out": timed_out,
        "out_dir": str(out_dir),
        "java_file_count": java_files,
        "resource_file_count": res_files,
        "jadx_log_tail": tail_lines,
    }
    return _emit_and_log(
        Path(args.log),
        args.apk_tag,
        "jadx_decompile",
        {
            "no_res": args.no_res,
            "no_src": args.no_src,
            "threads": args.threads,
            "show_bad_code": args.show_bad_code,
            "fallback": args.fallback,
        },
        payload,
        elapsed_ms,
        # jadx returns non-zero when >=1 method fails to decompile even though output is written
        is_error=(java_files == 0 and res_files == 0 and rc != 0),
        task_id=getattr(args, "task_id", ""),
    )


def _cmd_single_class(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    timed_out = False
    with tempfile.TemporaryDirectory(prefix="jadx_sc_") as tmp_dir:
        cmd = [
            _jadx_bin(),
            "-j",
            str(max(1, args.threads)),
            "--single-class",
            args.class_name,
            "--single-class-output",
            tmp_dir,
        ]
        if args.show_bad_code:
            cmd.append("--show-bad-code")
        if args.fallback:
            cmd.append("-f")
        cmd.append(os.path.abspath(args.apk))
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, env=_jadx_env(), timeout=args.timeout
            )
            err_str = proc.stderr.strip()[:400]
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            s_err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            err_str = f"TIMEOUT after {args.timeout}s: " + s_err.strip()[:350]
        java_files = sorted(Path(tmp_dir).rglob("*.java"))
        src_text = java_files[0].read_text(encoding="utf-8", errors="replace") if java_files else ""
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    lines = src_text.splitlines()
    start = max(1, args.start_line)
    end = min(len(lines), start + max(1, args.max_lines) - 1)
    sliced = [f"{i}: {lines[i - 1]}" for i in range(start, end + 1)] if lines else []
    payload = {
        "class_name": args.class_name,
        "fallback": args.fallback,
        "timed_out": timed_out,
        "total_lines": len(lines),
        "start_line": start,
        "end_line": end,
        "source": "\n".join(sliced),
        "stderr": err_str if not lines else "",
    }
    return _emit_and_log(
        Path(args.log),
        args.apk_tag,
        "jadx_single_class",
        {
            "class_name": args.class_name,
            "fallback": args.fallback,
            "show_bad_code": args.show_bad_code,
            "start_line": args.start_line,
            "max_lines": args.max_lines,
        },
        payload,
        elapsed_ms,
        is_error=(len(lines) == 0),
        task_id=getattr(args, "task_id", ""),
    )


def _cmd_list_files(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    out_dir = Path(os.path.abspath(args.out_dir))
    base = out_dir / args.subdir if args.subdir else out_dir
    matches: List[str] = []
    total = 0
    q = args.query or ""
    has_glob = any(ch in q for ch in "*?[")
    if base.exists():
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(out_dir).as_posix()
            if q:
                if has_glob and not fnmatch.fnmatch(rel, q):
                    continue
                if not has_glob and q.lower() not in rel.lower():
                    continue
            total += 1
            if len(matches) < args.limit:
                matches.append(rel)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    payload = {
        "total_matches": total,
        "returned": len(matches),
        "files": matches,
    }
    return _emit_and_log(
        Path(args.log),
        args.apk_tag,
        "jadx_list_files",
        {"subdir": args.subdir, "query": q, "limit": args.limit},
        payload,
        elapsed_ms,
        task_id=getattr(args, "task_id", ""),
    )


def _cmd_grep(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    out_dir = Path(os.path.abspath(args.out_dir))
    base = out_dir / args.subdir if args.subdir else out_dir
    flags = re.IGNORECASE if args.ignore_case else 0
    rx = re.compile(args.pattern, flags) if args.regex else re.compile(re.escape(args.pattern), flags)
    hits: List[Dict[str, Any]] = []
    total_hits = 0
    if base.exists():
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(out_dir).as_posix()
            if args.path_prefix and not rel.startswith(args.path_prefix):
                continue
            if p.suffix.lower() in {".png", ".webp", ".jpg", ".jpeg", ".gif", ".so", ".arsc", ".dex", ".ogg", ".ttf"}:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    total_hits += 1
                    if len(hits) < args.limit:
                        hits.append({
                            "file": rel,
                            "line": lineno,
                            "snippet": line.strip()[:220],
                        })
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    payload = {
        "total_hits": total_hits,
        "returned": len(hits),
        "hits": hits,
    }
    return _emit_and_log(
        Path(args.log),
        args.apk_tag,
        "jadx_grep",
        {
            "pattern": args.pattern,
            "regex": args.regex,
            "ignore_case": args.ignore_case,
            "subdir": args.subdir,
            "path_prefix": args.path_prefix,
            "limit": args.limit,
        },
        payload,
        elapsed_ms,
        task_id=getattr(args, "task_id", ""),
    )


def _cmd_read_file(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    out_dir = Path(os.path.abspath(args.out_dir))
    target = (out_dir / args.rel_path).resolve()
    if out_dir.resolve() not in target.parents and target != out_dir.resolve():
        return _emit_and_log(
            Path(args.log),
            args.apk_tag,
            "jadx_read_file",
            {"rel_path": args.rel_path},
            {"error": "path escapes out_dir"},
            (time.perf_counter() - t0) * 1000.0,
            is_error=True,
            task_id=getattr(args, "task_id", ""),
        )
    if not target.is_file():
        return _emit_and_log(
            Path(args.log),
            args.apk_tag,
            "jadx_read_file",
            {"rel_path": args.rel_path},
            {"error": f"file not found: {args.rel_path}"},
            (time.perf_counter() - t0) * 1000.0,
            is_error=True,
            task_id=getattr(args, "task_id", ""),
        )
    lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, args.start_line)
    end = min(len(lines), start + max(1, args.max_lines) - 1)
    numbered = [f"{i}: {lines[i - 1]}" for i in range(start, end + 1)] if lines else []
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    payload = {
        "file": args.rel_path,
        "total_lines": len(lines),
        "start_line": start,
        "end_line": end,
        "content": "\n".join(numbered),
    }
    return _emit_and_log(
        Path(args.log),
        args.apk_tag,
        "jadx_read_file",
        {
            "rel_path": args.rel_path,
            "start_line": args.start_line,
            "max_lines": args.max_lines,
        },
        payload,
        elapsed_ms,
        task_id=getattr(args, "task_id", ""),
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Instrumented jadx 1.5.x CLI harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_dec = sub.add_parser("decompile")
    sp_dec.add_argument("--apk", required=True)
    sp_dec.add_argument("--apk-tag", required=True)
    sp_dec.add_argument("--out-dir", required=True)
    sp_dec.add_argument("--log", required=True)
    sp_dec.add_argument("--no-res", action="store_true")
    sp_dec.add_argument("--no-src", action="store_true")
    sp_dec.add_argument("--threads", type=int, default=8)
    sp_dec.add_argument("--timeout", type=int, default=300)
    sp_dec.add_argument("--show-bad-code", action="store_true")
    sp_dec.add_argument("--fallback", action="store_true")

    sp_sc = sub.add_parser("single_class")
    sp_sc.add_argument("--apk", required=True)
    sp_sc.add_argument("--apk-tag", required=True)
    sp_sc.add_argument("--class-name", required=True)
    sp_sc.add_argument("--log", required=True)
    sp_sc.add_argument("--threads", type=int, default=8)
    sp_sc.add_argument("--timeout", type=int, default=300)
    sp_sc.add_argument("--show-bad-code", action="store_true")
    sp_sc.add_argument("--fallback", action="store_true")
    sp_sc.add_argument("--start-line", type=int, default=1)
    sp_sc.add_argument("--max-lines", type=int, default=200)

    sp_ls = sub.add_parser("list_files")
    sp_ls.add_argument("--out-dir", required=True)
    sp_ls.add_argument("--apk-tag", required=True)
    sp_ls.add_argument("--log", required=True)
    sp_ls.add_argument("--subdir", default="")
    sp_ls.add_argument("--query", default="")
    sp_ls.add_argument("--limit", type=int, default=200)

    sp_gr = sub.add_parser("grep")
    sp_gr.add_argument("--out-dir", required=True)
    sp_gr.add_argument("--apk-tag", required=True)
    sp_gr.add_argument("--pattern", required=True)
    sp_gr.add_argument("--log", required=True)
    sp_gr.add_argument("--regex", action="store_true")
    sp_gr.add_argument("--ignore-case", action="store_true")
    sp_gr.add_argument("--subdir", default="sources")
    sp_gr.add_argument("--path-prefix", default="")
    sp_gr.add_argument("--limit", type=int, default=100)

    sp_rf = sub.add_parser("read_file")
    sp_rf.add_argument("--out-dir", required=True)
    sp_rf.add_argument("--apk-tag", required=True)
    sp_rf.add_argument("--rel-path", required=True)
    sp_rf.add_argument("--log", required=True)
    sp_rf.add_argument("--start-line", type=int, default=1)
    sp_rf.add_argument("--max-lines", type=int, default=200)
    for sp_sub in (sp_dec, sp_sc, sp_ls, sp_gr, sp_rf):
        sp_sub.add_argument("--task-id", default="")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "decompile":
        return _cmd_decompile(args)
    if args.cmd == "single_class":
        return _cmd_single_class(args)
    if args.cmd == "list_files":
        return _cmd_list_files(args)
    if args.cmd == "grep":
        return _cmd_grep(args)
    if args.cmd == "read_file":
        return _cmd_read_file(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
