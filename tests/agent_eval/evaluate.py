#!/usr/bin/env python3
"""Deterministic programmatic grader and telemetry summarizer for Phase 3B RE eval.

Evaluates agent answer sheets against `tests/agent_eval/questions.json` and
aggregates tool invocation counts, response byte budgets, and wall-clock tool
time from `mcp_harness.py` or `jadx_harness.py` JSONL logs.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple


DEFAULT_QUESTIONS_PATH = Path(__file__).resolve().parent / "questions.json"


def normalize_java_class(raw: Any) -> str:
    """Normalize Dalvik descriptor or dotted/inner Java class name (`Lpkg/Outer$Inner;` -> `pkg.Outer.Inner`)."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if s.startswith("L") and s.endswith(";"):
        s = s[1:-1]
    s = s.replace("/", ".").replace("$", ".")
    parts = [p[:-1] if (len(p) >= 2 and p.endswith("_") and "$" not in p) else p for p in s.split(".") if p]
    return ".".join(parts)


def normalize_java_member(raw: Any) -> str:
    """Normalize method or field simple name (`foo(I)V` or `Lpkg/Cls;->foo` -> `foo`)."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if "->" in s:
        s = s.split("->", 1)[1]
    if "(" in s:
        s = s.split("(", 1)[0]
    if ":" in s:
        s = s.split(":", 1)[0]
    if "." in s:
        s = s.rsplit(".", 1)[-1]
    if len(s) >= 2 and s.endswith("_"):
        s = s[:-1]
    return s


def normalize_java_class_method(raw: Any) -> str:
    """Normalize `Lpkg/Cls;->m(desc)ret`, `pkg.Cls#m`, or `pkg.Cls.m()` -> `pkg.Cls.m`."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if "->" in s:
        cls_part, mem_part = s.split("->", 1)
        return f"{normalize_java_class(cls_part)}.{normalize_java_member(mem_part)}"
    if "#" in s:
        cls_part, mem_part = s.split("#", 1)
        return f"{normalize_java_class(cls_part)}.{normalize_java_member(mem_part)}"
    if "(" in s:
        s = s.split("(", 1)[0]
    if "." not in s:
        return normalize_java_member(s)
    cls_part, mem_part = s.rsplit(".", 1)
    return f"{normalize_java_class(cls_part)}.{normalize_java_member(mem_part)}"


def normalize_res_name(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    for prefix in ("R.string.", "@string/", "string/"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    return s


def grade_field(spec: Dict[str, Any], actual: Any) -> Tuple[bool, Any, Any]:
    """Return `(passed, normalized_expected, normalized_actual)` for one schema field."""
    ftype = spec["type"]
    expected = spec["value"]

    if ftype == "exact_str":
        if isinstance(actual, str):
            act_norm = actual if (isinstance(expected, str) and expected != expected.strip()) else actual.strip()
        else:
            act_norm = actual
        return (act_norm == expected), expected, act_norm

    if ftype == "java_class":
        exp_norm = normalize_java_class(expected)
        act_norm = normalize_java_class(actual)
        return (act_norm == exp_norm), exp_norm, act_norm

    if ftype == "java_member":
        exp_norm = normalize_java_member(expected)
        act_norm = normalize_java_member(actual)
        return (act_norm == exp_norm), exp_norm, act_norm

    if ftype == "java_class_method":
        exp_norm = normalize_java_class_method(expected)
        act_norm = normalize_java_class_method(actual)
        return (act_norm == exp_norm), exp_norm, act_norm

    if ftype == "res_name":
        exp_norm = normalize_res_name(expected)
        act_norm = normalize_res_name(actual)
        return (act_norm == exp_norm), exp_norm, act_norm

    if ftype == "int":
        if isinstance(actual, bool):
            return False, int(expected), actual
        try:
            act_int = int(actual)
        except (TypeError, ValueError):
            return False, int(expected), actual
        return (act_int == int(expected)), int(expected), act_int

    if ftype == "bool":
        if isinstance(actual, bool):
            return (actual is bool(expected)), bool(expected), actual
        return False, bool(expected), actual

    if ftype == "str_list_sorted":
        exp_norm = sorted(str(x).strip() for x in expected)
        if not isinstance(actual, list):
            return False, exp_norm, actual
        act_norm = sorted(str(x).strip() for x in actual)
        return (act_norm == exp_norm), exp_norm, act_norm

    if ftype == "str_list_ordered":
        exp_norm = [str(x).strip() for x in expected]
        if not isinstance(actual, list):
            return False, exp_norm, actual
        act_norm = [str(x).strip() for x in actual]
        return (act_norm == exp_norm), exp_norm, act_norm

    if ftype == "class_list_sorted":
        exp_norm = sorted(normalize_java_class(x) for x in expected)
        if not isinstance(actual, list):
            return False, exp_norm, actual
        act_norm = sorted(normalize_java_class(x) for x in actual)
        return (act_norm == exp_norm), exp_norm, act_norm

    raise ValueError(f"Unsupported ground_truth field type: {ftype}")


def grade_answers(questions_doc: Dict[str, Any], answers: Dict[str, Any]) -> Dict[str, Any]:
    """Grade an agent's `{task_id: {...}}` answers dictionary against `questions_doc`."""
    tasks = questions_doc["tasks"]
    task_results: List[Dict[str, Any]] = []
    passed_tasks = 0
    total_fields = 0
    passed_fields = 0
    by_category: Dict[str, Dict[str, int]] = {}
    by_apk: Dict[str, Dict[str, int]] = {}

    for task in tasks:
        tid = task["id"]
        cat = task["category"]
        apk_tag = task["apk_tag"]
        by_category.setdefault(cat, {"total_tasks": 0, "passed_tasks": 0, "total_fields": 0, "passed_fields": 0})
        by_apk.setdefault(apk_tag, {"total_tasks": 0, "passed_tasks": 0, "total_fields": 0, "passed_fields": 0})
        by_category[cat]["total_tasks"] += 1
        by_apk[apk_tag]["total_tasks"] += 1

        submitted = answers.get(tid)
        if not isinstance(submitted, dict):
            submitted = {}

        candidate_rubrics = [task["ground_truth"]] + list(task.get("valid_alternatives") or [])
        best_outcomes: Dict[str, Any] = {}
        best_passed_count = -1
        best_ok = False
        for rubric in candidate_rubrics:
            cur_outcomes: Dict[str, Any] = {}
            cur_passed = 0
            cur_ok = True
            for fname, spec in rubric.items():
                ok, exp_val, act_val = grade_field(spec, submitted.get(fname))
                if ok:
                    cur_passed += 1
                else:
                    cur_ok = False
                cur_outcomes[fname] = {
                    "passed": ok,
                    "expected": exp_val,
                    "actual": act_val,
                }
            if cur_ok or cur_passed > best_passed_count:
                best_outcomes = cur_outcomes
                best_passed_count = cur_passed
                best_ok = cur_ok
                if cur_ok:
                    break

        field_count = len(task["ground_truth"])
        total_fields += field_count
        by_category[cat]["total_fields"] += field_count
        by_apk[apk_tag]["total_fields"] += field_count
        passed_fields += best_passed_count
        by_category[cat]["passed_fields"] += best_passed_count
        by_apk[apk_tag]["passed_fields"] += best_passed_count
        field_outcomes = best_outcomes
        task_ok = best_ok

        if task_ok:
            passed_tasks += 1
            by_category[cat]["passed_tasks"] += 1
            by_apk[apk_tag]["passed_tasks"] += 1

        task_results.append({
            "id": tid,
            "apk_tag": apk_tag,
            "category": cat,
            "passed": task_ok,
            "fields": field_outcomes,
        })

    total_tasks = len(tasks)
    return {
        "total_tasks": total_tasks,
        "passed_tasks": passed_tasks,
        "task_accuracy": round(passed_tasks / total_tasks, 4) if total_tasks else 0.0,
        "total_fields": total_fields,
        "passed_fields": passed_fields,
        "field_accuracy": round(passed_fields / total_fields, 4) if total_fields else 0.0,
        "by_apk": by_apk,
        "by_category": by_category,
        "tasks": task_results,
    }


def summarize_telemetry(log_path: Path) -> Dict[str, Any]:
    """Summarize tool call counts, response bytes, and tool execution time from JSONL log."""
    tool_calls = 0
    error_calls = 0
    payload_bytes = 0
    rpc_response_bytes = 0
    handshake_bytes = 0
    total_elapsed_ms = 0.0
    per_tool_counts: Counter[str] = Counter()
    per_tool_bytes: Counter[str] = Counter()
    per_apk_calls: Counter[str] = Counter()
    per_apk_bytes: Counter[str] = Counter()
    per_task_calls: Counter[str] = Counter()
    per_task_bytes: Counter[str] = Counter()

    if log_path.exists():
        with open(log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                kind = rec.get("kind")
                if kind == "handshake":
                    handshake_bytes += int(rec.get("initialize_bytes", 0)) + int(rec.get("tools_list_bytes", 0))
                    total_elapsed_ms += float(rec.get("elapsed_ms", 0.0))
                elif kind == "tool_call":
                    tool_calls += 1
                    if rec.get("is_error"):
                        error_calls += 1
                    p_bytes = int(rec.get("payload_bytes", 0))
                    r_bytes = int(rec.get("rpc_response_bytes", p_bytes))
                    payload_bytes += p_bytes
                    rpc_response_bytes += r_bytes
                    total_elapsed_ms += float(rec.get("elapsed_ms", 0.0))
                    tname = str(rec.get("tool", "unknown"))
                    apk_tag = str(rec.get("apk_tag", "unknown"))
                    per_tool_counts[tname] += 1
                    per_tool_bytes[tname] += p_bytes
                    per_apk_calls[apk_tag] += 1
                    per_apk_bytes[apk_tag] += p_bytes
                    tid = rec.get("task_id")
                    if tid:
                        per_task_calls[str(tid)] += 1
                        per_task_bytes[str(tid)] += p_bytes

    return {
        "tool_calls": tool_calls,
        "error_calls": error_calls,
        "payload_bytes": payload_bytes,
        "rpc_response_bytes": rpc_response_bytes,
        "handshake_bytes": handshake_bytes,
        "total_context_bytes_including_handshake": payload_bytes + handshake_bytes,
        "total_tool_elapsed_ms": round(total_elapsed_ms, 2),
        "per_apk_calls": dict(per_apk_calls),
        "per_apk_payload_bytes": dict(per_apk_bytes),
        "per_task_calls": dict(per_task_calls),
        "per_task_payload_bytes": dict(per_task_bytes),
        "per_tool_calls": dict(per_tool_counts.most_common()),
        "per_tool_payload_bytes": dict(per_tool_bytes.most_common()),
    }


def evaluate_run(
    questions_path: Path,
    answers_path: Path,
    log_path: Path | None = None,
) -> Dict[str, Any]:
    questions_doc = json.loads(questions_path.read_text(encoding="utf-8"))
    answers_doc = json.loads(answers_path.read_text(encoding="utf-8"))
    grading = grade_answers(questions_doc, answers_doc)
    telemetry = summarize_telemetry(log_path) if log_path is not None else None
    return {
        "benchmark": questions_doc.get("benchmark"),
        "grading": grading,
        "telemetry": telemetry,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Grade Phase 3B agent reverse-engineering evaluation runs")
    p.add_argument("--questions", default=str(DEFAULT_QUESTIONS_PATH), help="Path to questions.json")
    p.add_argument("--asc-answers", help="Path to droidasc mcp agent answers JSON")
    p.add_argument("--asc-log", help="Path to droidasc mcp JSONL telemetry log")
    p.add_argument("--jadx-answers", help="Path to jadx agent answers JSON")
    p.add_argument("--jadx-log", help="Path to jadx JSONL telemetry log")
    p.add_argument("--out", help="Optional path to write full comparison JSON")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    qpath = Path(args.questions)
    report: Dict[str, Any] = {"questions_path": str(qpath), "runs": {}}
    if args.asc_answers:
        report["runs"]["droidasc_mcp"] = evaluate_run(
            qpath,
            Path(args.asc_answers),
            Path(args.asc_log) if args.asc_log else None,
        )
    if args.jadx_answers:
        report["runs"]["jadx_cli"] = evaluate_run(
            qpath,
            Path(args.jadx_answers),
            Path(args.jadx_log) if args.jadx_log else None,
        )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
