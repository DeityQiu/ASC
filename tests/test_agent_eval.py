"""Unit tests for the Phase 3B end-to-end agent RE benchmark (`tests/agent_eval/`)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tests.agent_eval import evaluate


class TestAgentEvalSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.questions_doc = json.loads(
            evaluate.DEFAULT_QUESTIONS_PATH.read_text(encoding="utf-8")
        )

    def test_questions_schema_integrity(self) -> None:
        tasks = self.questions_doc["tasks"]
        self.assertEqual(len(tasks), 18)
        ids = [t["id"] for t in tasks]
        self.assertEqual(len(ids), len(set(ids)))
        categories = {t["category"] for t in tasks}
        self.assertEqual(
            categories,
            {"entry_point", "string_xref", "validation_condition", "call_chain"},
        )
        apk_counts = {}
        for task in tasks:
            apk_counts[task["apk_tag"]] = apk_counts.get(task["apk_tag"], 0) + 1
            schema_keys = set(task["answer_schema"].keys())
            gt_keys = set(task["ground_truth"].keys())
            self.assertEqual(schema_keys, gt_keys, f"Schema mismatch on {task['id']}")
            for alt in task.get("valid_alternatives", []):
                self.assertEqual(set(alt.keys()), gt_keys, f"Alt mismatch on {task['id']}")
        self.assertEqual(apk_counts, {"clash": 9, "kernelsu": 9})

    def test_identifier_normalizers_handle_descriptors_and_asc_escapes(self) -> None:
        self.assertEqual(
            evaluate.normalize_java_class("Lme/weishu/kernelsu/Natives$Profile;"),
            "me.weishu.kernelsu.Natives.Profile",
        )
        self.assertEqual(evaluate.normalize_java_class("p3.i_"), "p3.i")
        self.assertEqual(
            evaluate.normalize_java_member("Lcom/example/Foo;->bar_(I)V"),
            "bar",
        )
        self.assertEqual(
            evaluate.normalize_java_class_method("LU0/b;->M()Ljava/lang/String;"),
            "U0.b.M",
        )
        self.assertEqual(
            evaluate.normalize_res_name("R.string.no_profile_selected"),
            "no_profile_selected",
        )

    def test_canonical_ground_truth_and_k5_alternative_score_100_percent(self) -> None:
        canonical_answers = {}
        for task in self.questions_doc["tasks"]:
            canonical_answers[task["id"]] = {
                k: spec["value"] for k, spec in task["ground_truth"].items()
            }
        res = evaluate.grade_answers(self.questions_doc, canonical_answers)
        self.assertEqual(res["passed_tasks"], 18)
        self.assertEqual(res["task_accuracy"], 1.0)
        self.assertEqual(res["passed_fields"], res["total_fields"])

        # K5 alternative (Lf3/c_;->k) must pass as a coherent pair, while mixed ("T2.a", "k") must fail
        alt_answers = dict(canonical_answers)
        alt_answers["K5"] = {
            "class_name": "Lf3/c_;",
            "method_name": "k",
            "required_natives_bool_method": "becomeManager",
            "min_kernel_version": 11071,
        }
        res_alt = evaluate.grade_answers(self.questions_doc, alt_answers)
        self.assertEqual(res_alt["passed_tasks"], 18)

        bad_mix = dict(canonical_answers)
        bad_mix["K5"] = {
            "class_name": "T2.a",
            "method_name": "k",
            "required_natives_bool_method": "becomeManager",
            "min_kernel_version": 11071,
        }
        res_bad = evaluate.grade_answers(self.questions_doc, bad_mix)
        self.assertEqual(res_bad["passed_tasks"], 17)

    def test_telemetry_summarizer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "sample.jsonl"
            records = [
                {
                    "seq": 0,
                    "kind": "handshake",
                    "apk_tag": "clash",
                    "initialize_bytes": 164,
                    "tools_list_bytes": 5980,
                    "elapsed_ms": 42.0,
                },
                {
                    "seq": 1,
                    "kind": "tool_call",
                    "apk_tag": "clash",
                    "tool": "find_xrefs",
                    "arguments": {"find_type": "string", "value": "foo"},
                    "payload_bytes": 500,
                    "rpc_response_bytes": 580,
                    "elapsed_ms": 120.5,
                    "is_error": False,
                },
            ]
            log_path.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n",
                encoding="utf-8",
            )
            summary = evaluate.summarize_telemetry(log_path)
            self.assertEqual(summary["tool_calls"], 1)
            self.assertEqual(summary["error_calls"], 0)
            self.assertEqual(summary["payload_bytes"], 500)
            self.assertEqual(summary["handshake_bytes"], 6144)
            self.assertEqual(summary["total_context_bytes_including_handshake"], 6644)

    def test_tier2_questions_schema_and_ground_truth_100_percent(self) -> None:
        tier2_path = evaluate.DEFAULT_QUESTIONS_PATH.with_name("questions_tier2.json")
        tier2_doc = json.loads(tier2_path.read_text(encoding="utf-8"))
        tasks = tier2_doc["tasks"]
        self.assertEqual(len(tasks), 12)
        self.assertEqual([t["id"] for t in tasks], [f"T{i:02d}" for i in range(1, 13)])
        apk_counts = {}
        canonical = {}
        for task in tasks:
            apk_counts[task["apk_tag"]] = apk_counts.get(task["apk_tag"], 0) + 1
            schema_keys = set(task["answer_schema"].keys())
            gt_keys = set(task["ground_truth"].keys())
            self.assertEqual(schema_keys, gt_keys, f"Schema mismatch on {task['id']}")
            for alt in task.get("valid_alternatives", []):
                self.assertEqual(set(alt.keys()), gt_keys, f"Alt mismatch on {task['id']}")
            canonical[task["id"]] = {
                k: spec["value"] for k, spec in task["ground_truth"].items()
            }
        self.assertEqual(
            apk_counts,
            {"mt": 2, "weixin": 2, "rednote": 2, "kernelsu": 2, "clash": 4},
        )
        res = evaluate.grade_answers(tier2_doc, canonical)
        self.assertEqual(res["passed_tasks"], 12)
        self.assertEqual(res["total_fields"], 62)
        self.assertEqual(res["passed_fields"], 62)
        self.assertEqual(res["task_accuracy"], 1.0)

    def test_tier3_tier3b_and_adversarial_questions_schema_and_exact_str_whitespace(self) -> None:
        # Verify exact_str preserves intentional leading/trailing whitespace in expected values.
        ok, exp, act = evaluate.grade_field({"type": "exact_str", "value": "No System TLS: "}, "No System TLS: ")
        self.assertTrue(ok)
        self.assertEqual(act, exp)
        bad, _, _ = evaluate.grade_field({"type": "exact_str", "value": "No System TLS: "}, "No System TLS:")
        self.assertFalse(bad)

        specs = [
            ("questions_tier3.json", 20, 91),
            ("questions_tier3b.json", 32, 119),
            ("questions_tier3b_adversarial.json", 10, 40),
        ]
        for fname, exp_tasks, exp_fields in specs:
            doc = json.loads(evaluate.DEFAULT_QUESTIONS_PATH.with_name(fname).read_text(encoding="utf-8"))
            tasks = doc["tasks"]
            self.assertEqual(len(tasks), exp_tasks, fname)
            canonical = {}
            for task in tasks:
                schema_keys = set(task["answer_schema"].keys())
                gt_keys = set(task["ground_truth"].keys())
                self.assertEqual(schema_keys, gt_keys, f"{fname}:{task['id']}")
                self.assertTrue(task.get("bytecode_evidence"), f"Missing bytecode_evidence on {fname}:{task['id']}")
                canonical[task["id"]] = {k: spec["value"] for k, spec in task["ground_truth"].items()}
            res = evaluate.grade_answers(doc, canonical)
            self.assertEqual(res["passed_tasks"], exp_tasks, fname)
            self.assertEqual(res["total_fields"], exp_fields, fname)
            self.assertEqual(res["passed_fields"], exp_fields, fname)
            self.assertEqual(res["task_accuracy"], 1.0, fname)

        manifest = json.loads(
            evaluate.DEFAULT_QUESTIONS_PATH.with_name("tier3b_sample_manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["seed"], 20261216)
        self.assertEqual(len(manifest["samples"]), 32)

    def test_bench_perf_checks_verify_cold_ms_regression(self) -> None:
        from tests.agent_eval import bench_perf

        self.assertIn("verify_cold_ms", bench_perf.MCP_CHECKED_METRICS)
        baseline = {
            "current": {
                "mcp": {
                    "MT2.26.4": {
                        "cold_cache": {"total_cold_first_ms": 6000.0, "verify_cold_ms": 20000.0},
                        "warm_disk_cache": {"total_cold_first_ms": 3500.0, "verify_cold_ms": 0.4},
                    }
                }
            }
        }
        regressed = {
            "mcp": {
                "MT2.26.4": {
                    "cold_cache": {"total_cold_first_ms": 6000.0, "verify_cold_ms": 59300.0},
                    "warm_disk_cache": {"total_cold_first_ms": 3500.0, "verify_cold_ms": 0.4},
                }
            }
        }
        regs = bench_perf.check_regressions(regressed, baseline, threshold=0.20)
        self.assertEqual(len(regs), 1, regs)
        self.assertEqual(regs[0]["metric"], "cold_cache.verify_cold_ms")

        ok = {
            "mcp": {
                "MT2.26.4": {
                    "cold_cache": {"total_cold_first_ms": 6000.0, "verify_cold_ms": 18374.0},
                    "warm_disk_cache": {"total_cold_first_ms": 3500.0, "verify_cold_ms": 0.4},
                }
            }
        }
        self.assertEqual(bench_perf.check_regressions(ok, baseline, threshold=0.20), [])


if __name__ == "__main__":
    unittest.main()
