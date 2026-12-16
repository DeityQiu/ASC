"""Reconcile the checked-in reports using only the Python standard library."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

GATES = (
    "overload missing_or_extra order provenance const field_const field type "
    "cond switch loop path arith array return monitor try polarity"
).split()


def rows(root, report):
    with (root / (report + ".tsv")).open(encoding="utf-8", newline="") as src:
        table = csv.DictReader(src, delimiter="\t", strict=True)
        header = table.fieldnames
        assert header and all(header) and len(set(header)) == len(header), report
        for row in table:
            assert None not in row and None not in row.values(), (report, row)
            yield row


def index(data, *names):
    result = {}
    for row in data:
        key = tuple(row[n] for n in names)
        assert key not in result, key
        result[key] = row
    return result


def count(row, key):
    return int(row[key])


def check_audit(folder, apk, expected, final):
    """Check a local copy of the audit output without publishing source fragments."""
    import hashlib
    audit = json.loads((folder / f"{apk}.json").read_text(encoding="utf-8"))
    fields = "id kind top_bin method_name line before after equivalent_reason".split()
    records = sorted(audit["results"], key=lambda r: r["id"])
    assert len(records) == audit["total_mutations"]
    assert [r["id"] for r in records] == list(range(len(records)))
    assert sum(bool(r["detected"]) for r in records) == audit["detected_mutations"]
    assert {r["kind"] for r in records} == {op for a, op in expected if a == apk}
    for op in {r["kind"] for r in records}:
        items = [r for r in records if r["kind"] == op]
        raw = json.dumps([[r[k] for k in fields] for r in items], ensure_ascii=True, separators=(",", ":"))
        row = expected[apk, op]
        assert hashlib.sha256(raw.encode("ascii")).hexdigest() == row["sha256"], (apk, op)
        assert {r["id"] for r in items} == ids(row["ids"])
        assert {r["id"] for r in items if r["equivalent_reason"]} == ids(row["equivalents"])
        column = "final_detected" if final else "initial_detected"
        assert {r["id"] for r in items if r["detected"]} == ids(row[column]), (apk, op, column)


def ids(text):
    if text == "-":
        return set()
    numbers = [int(n) for n in text.split(",")]
    assert numbers == sorted(set(numbers)) and min(numbers) >= 0
    return set(numbers)


def check_ids(root, results, first, last, before, after):
    samples = index(rows(root, "mutation-ids"), "apk", "operator")
    transitions = index(rows(root, "mutation-transitions"), "apk", "id")
    seen = {}
    assert samples.keys() == {
        (apk, op) for (stage, apk, op), row in results.items()
        if stage == first and apk != "all" and op != "all" and count(row, "raw_total")
    }
    for (apk, op), sample in samples.items():
        assert len(bytes.fromhex(sample["sha256"])) == 32
        group, equiv = ids(sample["ids"]), ids(sample["equivalents"])
        old, new = ids(sample["initial_detected"]), ids(sample["final_detected"])
        assert old <= new <= group and equiv <= group
        used = seen.setdefault(apk, set())
        assert used.isdisjoint(group)
        used.update(group)
        for stage, detected in ((first, old), (last, new)):
            row = results[stage, apk, op]
            assert count(row, "raw_total") == len(group)
            assert count(row, "non_equiv_total") == len(group - equiv)
            assert count(row, "raw_detected") == len(detected)
            assert count(row, "non_equiv_detected") == len(detected - equiv)
        for ident in new - old:
            change = transitions.pop((apk, str(ident)))
            assert change["operator"] == op
            assert (change["equivalent_reason"] not in ("", "-")) == (ident in equiv)
    assert not transitions
    for apk, used in seen.items():
        assert used == set(range(count(results[first, apk, "all"], "raw_total")))
        if before:
            check_audit(before, apk, samples, False)
        if after:
            check_audit(after, apk, samples, True)
    print(f"Reconciled {sum(map(len, seen.values()))} mutation IDs across {len(seen)} applications")


def check_summary(path, results, stage, apks, operators):
    """Cross-check the published headline, per-APK and per-operator metrics."""
    summary = json.loads(path.read_text(encoding="utf-8"))
    assert set(summary["per_apk"]) == apks
    assert set(summary["by_kind"]) == operators
    for apk in apks | {"all"}:
        row = results[stage, apk, "all"]
        data = summary if apk == "all" else summary["per_apk"][apk]
        key = "equivalent_total" if apk == "all" else "equiv"
        assert data[key] == count(row, "raw_total") - count(row, "non_equiv_total")
        for basis in ("raw", "non_equiv"):
            for name in ("total", "detected", "pct"):
                key = basis + "_" + name
                assert data[key] == float(row[key]), (apk, key)
    for operator in operators:
        row = results[stage, "all", operator]
        for basis in ("raw", "non_equiv"):
            values = [count(row, basis + "_" + key) for key in ("detected", "total")]
            values.append(float(row[basis + "_pct"]))
            assert summary["by_kind"][operator][basis] == values, (operator, basis)
    print(f"Matched published totals for {len(apks)} APKs and {len(operators)} operators")


def mutations(root, before=None, after=None, summary=None):
    results = index(rows(root, "mutation-stages"), "stage", "apk", "operator")
    stages = list(dict.fromkeys(k[0] for k in results))
    assert stages[0] == "c62d350" and stages[-1] == "D19"
    apks = {k[1] for k in results} - {"all"}
    operators = {k[2] for k in results} - {"all"}
    assert len(stages) == 32 and len(apks) == 4 and len(operators) == 12
    assert len(results) == len(stages) * (len(apks) + 1) * (len(operators) + 1)
    gains = Counter()
    for row in index(rows(root, "mutation-transitions"), "apk", "id").values():
        assert row["transition"] == "gain" and row["stage"] in stages
        for apk in (row["apk"], "all"):
            for op in (row["operator"], "all"):
                for basis in ("raw", "non_equiv"):
                    if basis == "raw" or row["equivalent_reason"] in ("", "-"):
                        gains[row["stage"], apk, op, basis] += 1
    previous = stages[0]
    for stage in stages:
        total = results[stage, "all", "all"]
        assert count(total, "raw_total") == 4822
        assert count(total, "non_equiv_total") == 4758
        for apk in apks | {"all"}:
            for op in operators | {"all"}:
                current = results[stage, apk, op]
                prior = results[previous, apk, op]
                for basis in ("raw", "non_equiv"):
                    found = count(current, basis + "_detected")
                    size = count(current, basis + "_total")
                    assert 0 <= found <= size == count(prior, basis + "_total")
                    if size:
                        assert round(100 * found / size, 2) == float(current[basis + "_pct"])
                    assert count(current, basis + "_loss") == 0
                    delta = found - count(prior, basis + "_detected")
                    assert delta == count(current, basis + "_gain")
                    assert delta == gains[stage, apk, op, basis], (stage, apk, op, basis)
                    for metric in (basis + "_detected", basis + "_total"):
                        if apk == "all":
                            assert count(current, metric) == sum(
                                count(results[stage, a, op], metric) for a in apks
                            )
                        if op == "all":
                            assert count(current, metric) == sum(
                                count(results[stage, apk, o], metric) for o in operators
                            )
        previous = stage
    for op, target in [("all", 90), ("int_literal_delta", 80), ("replace_call_arg", 80)]:
        row = results[previous, "all", op]
        assert 100 * count(row, "non_equiv_detected") >= target * count(row, "non_equiv_total")
    check_ids(root, results, stages[0], previous, before, after)
    if summary:
        check_summary(summary, results, stages[-1], apks, operators)
    print(f"Mutations verified across {len(stages)} stages")


def apk_metrics(root):
    samples = index(rows(root, "apk-inputs"), "key")
    apps = index(rows(root, "apk-stages"), "key", "stage")
    assert len(samples) == 14
    assert sum(count(r, "dex_selected") for r in samples.values()) == 35
    obstacles = index(rows(root, "compiler-stops"), "key", "stage", "status", "path")
    stops = Counter((k, s, issue) for k, s, issue, _ in obstacles)
    for (key,), row in samples.items():
        final = apps[key, "final"]
        assert row["apk"] == final["apk"]
        assert row["render_tree"] == final["render_tree"]
        assert row["gate_tree"] == final["gate_tree"]
        assert len(row["sha256"]) == len(row["source_digest"]) == 64
        assert row["source_check"] in ("primary", "identical", "rebuilt")
        assert count(row, "repeated_target") == 0
        assert count(row, "parse_errors") == count(final, "parse_errors")
        for phase in ("before", "final"):
            stage = "base" if (key, "base") in apps else "archive"
            metric = apps[key, stage if phase == "before" else "final"]
            assert stops[key, phase, "unparsed"] == count(metric, "parse_errors")
            assert stops[key, phase, "gave_up"] == count(metric, "flow_stopped")
        if row["source_check"] == "identical":
            assert count(row, "files_changed") == 0
    for (key, stage), row in apps.items():
        assert 0 <= count(row, "clean") <= count(row, "files")
        if stage != "final":
            continue
        assert count(row, "compiled_top") + count(row, "missing_class") == count(row, "clean")
        assert count(row, "monitor") == count(row, "structured_shift") + count(row, "degraded_presence")
        for scope in ("all_", "body_"):
            if row[scope + "total"]:
                levels = ("verified", "clean_unverified", "synthetic", "degraded", "failed")
                assert sum(count(row, scope + k) for k in levels) == count(row, scope + "total")
    return apps



def revisions(root, runs):
    known = {r["tree"] for r in runs.values()}
    known.update({
        "7e2f4372bf8782a91967db4e809845ad71bb8e6d",  # c62d350
        "240e7099e6f02cbf0d2e7d18f75242062ca656a8",  # 28b7215
        "93b3b31acaf289151cc6fd890ebb4a83744762b8",  # 8d075d9
    })
    tested = index(rows(root, "tested-versions"), "measured_tree")
    assert len(tested) == 38
    variants = Counter()
    for (tree,), record in tested.items():
        assert runs[record["commit"],]["tree"] == record["tested_tree"]
        assert count(record, "code_files") == 111
        assert len(bytes.fromhex(record["code_digest"])) == 32
        doc, test = record["changed_outside_code"].split(",")
        assert doc == "docs/ROADMAP.md"
        variants[test] += 1
        assert tree not in known
        known.add(tree)
    assert variants == {"tests/test_gate_mutation_sensitivity.py": 37, "tests/test_corpus.py": 1}
    overlays = {}
    for row in rows(root, "intermediate-versions"):
        tree, commit = row["tree"], row["reference_commit"]
        assert (commit,) in runs and count(row, "compared_files") == 111
        assert row["path"] in {
            "dadguard/decompiler/structure.py", "droidasc/gates/invoke_check.py",
        }
        assert row["committed_sha256"] != row["measured_sha256"]
        assert isinstance(json.loads(row["replacement_json"]), str)
        assert 1 <= count(row, "first_line") <= count(row, "last_line")
        edits = overlays.setdefault(tree, {})
        assert edits.setdefault("commit", commit) == commit
        last = edits.get(row["path"])
        assert last is None or count(row, "last_line") < last
        edits[row["path"]] = count(row, "first_line")
    assert len(overlays) == 6 and known.isdisjoint(overlays)
    for source in root.glob("*.tsv"):
        for row in rows(root, source.stem):
            for key, value in row.items():
                if (key == "tree" or key.endswith("_tree")) and value not in ("", "-"):
                    assert value in known or value in overlays, (source.name, key, value)
    print(f"Accounted for {len(overlays)} intermediate versions")


def repair_proof(root, apps, inputs):
    proof = index(rows(root, "repair-proof"), "key")
    edits = index(rows(root, "repair-files"), "key", "path")
    assert proof.keys() == inputs.keys()
    assert all((key,) in inputs for key, path in edits)
    for (key,), row in proof.items():
        src, final = inputs[key,], apps.get((key, "pre-header"), apps[key, "pre-alias"])
        previous_gates = apps[key, "pre-scope"]
        for column in ("render_tree", "files", "clean", "compiled_top", "missing_class", "sem_errors", "compared", "cfg_compared"):
            assert previous_gates[column] == final[column]
        assert count(row, "dex") == count(src, "dex_selected")
        assert count(row, "dex") + count(row, "other_dex") == count(src, "dex_total")
        assert count(row, "concrete") == count(src, "dex_concrete")
        assert count(row, "try_methods") == count(src, "try_methods")
        assert count(row, "owners") <= count(row, "multi_lock") <= count(row, "try_methods")
        assert count(row, "lock_edits") <= count(row, "checked_files")
        assert count(row, "linked_methods") <= count(row, "other_multi_lock")
        assert count(row, "additional_owners") <= count(row, "linked_owners")
        assert count(row, "files") == count(final, "files")
        assert row["render_tree"] == final["render_tree"]
        changed = [r for (app, path), r in edits.items() if app == key]
        assert len(changed) == count(row, "changed")
        assert count(row, "lock_edits") == sum(count(r, "lock_changed") for r in changed)
        assert count(row, "null_files") == sum(count(r, "null_calls") > 0 for r in changed)
        assert count(row, "null_calls") == sum(count(r, "null_calls") for r in changed)
        assert max(count(row, n) for n in ("receiver_candidates", "enum_candidates")) <= count(row, "rechecked")
        assert count(row, "rechecked") <= count(row, "files")
        assert count(row, "choice_edits") <= count(row, "choice_candidates") <= count(row, "choice_files")
        assert count(row, "choice_files") <= count(row, "files")
        for reason, column in (
            ("receiver_copy", "receiver_edits"),
            ("enum_slots", "enum_edits"),
            ("constructor_choice", "choice_edits"),
        ):
            assert sum(r["additional_change"] == reason for r in changed) == count(row, column)
        assert 0 <= count(row, "throws_extra") <= count(row, "throws_declared")
        assert count(row, "direct_owners") <= count(row, "concrete")
        assert count(row, "other_dex_checked") == (count(row, "other_dex") if count(row, "throws_extra") else 0)
        assert 0 <= count(row, "exception_edits") <= count(row, "exception_files") <= count(row, "files")
        assert count(row, "implicit_candidates") <= count(row, "pre_super_markers") <= count(row, "files")
        assert count(row, "implicit_candidates") <= count(row, "constructor_files") <= count(row, "files")
        assert count(row, "constructor_edits") <= count(row, "implicit_candidates")
        assert count(row, "constructor_edits") <= count(row, "calls_added")
        assert sum(count(r, "exception_changed") for r in changed) == count(row, "exception_edits")
        assert sum(count(r, "super_calls_added") > 0 for r in changed) == count(row, "constructor_edits")
        assert sum(count(r, "super_calls_added") for r in changed) == count(row, "calls_added")
        candidates = count(row, "retry_prefix") + count(row, "retry_other")
        assert 0 <= candidates <= count(row, "try_methods")
        assert 0 <= count(row, "linked_retry_methods") <= count(row, "other_retry_candidates")
        if not count(row, "linked_retry_methods"):
            assert count(row, "retry_owners") <= candidates
        assert count(row, "retry_files") <= count(row, "retry_checked") <= count(row, "files")
        assert sum(count(r, "retry_calls") > 0 for r in changed) == count(row, "retry_files")
        assert sum(count(r, "retry_calls") for r in changed) == count(row, "retry_calls")
        assert 0 <= count(row, "guard_sites") <= count(row, "try_methods")
        assert 0 <= count(row, "trailer_sites") <= count(row, "try_methods")
        assert 0 <= count(row, "linked_access_methods") <= count(row, "other_access_candidates")
        assert count(row, "guard_files") + count(row, "trailer_files") <= count(row, "access_checked") <= count(row, "files")
        assert sum(count(r, "guard_read") for r in changed) == count(row, "guard_files")
        assert sum(count(r, "second_release") > 0 for r in changed) == count(row, "trailer_files")
        assert sum(count(r, "second_release") for r in changed) == count(row, "trailer_calls")
        access = apps.get((key, "pre-access"))
        assert bool(access) == bool(count(row, "guard_files") + count(row, "trailer_files"))
        if access:
            assert access["gate_tree"] == previous_gates["gate_tree"]
        previous = apps.get((key, "pre-retry"))
        assert bool(previous) == bool(count(row, "retry_calls"))
        if previous:
            assert previous["gate_tree"] == previous_gates["gate_tree"]
        before = apps.get((key, "pre-repair"))
        if changed:
            assert src["source_check"] == "rebuilt" and count(src, "files_changed") == len(changed)
            assert before and row["prior_render_tree"] == src["prior_render_tree"] == before["render_tree"]
            assert before["gate_tree"] == previous_gates["gate_tree"]
        else:
            assert not before and row["render_tree"] == row["prior_render_tree"]
        for item in changed:
            for step in ("before", "after"):
                assert 0 <= count(item, "compiled_" + step) <= count(item, "clean_" + step) <= 1
            first, lock, typed, choice, throws, ctor, retried, last = (
                item[name + "_sha256"] for name in ("prior", "lock", "null", "choice", "throws", "super", "retry", "final")
            )
            assert all(len(bytes.fromhex(v)) == 32 for v in (first, lock, typed, choice, throws, ctor, retried, last))
            assert first != last
            assert (first != lock) == bool(count(item, "lock_changed"))
            assert (lock != typed) == (count(item, "null_calls") > 0)
            assert item["additional_change"] in ("-", "receiver_copy", "enum_slots", "constructor_choice")
            assert (typed != choice) == (item["additional_change"] != "-")
            assert int(choice != throws) == count(item, "exception_changed")
            if choice == throws:
                assert count(item, "wrappers_added") == count(item, "catch_markers_removed") == 0
            assert (throws != ctor) == (count(item, "super_calls_added") > 0)
            assert item["super_change"] in ("-", "explicit_only", "scope_review")
            assert (item["super_change"] != "-") == (throws != ctor)
            assert (ctor != retried) == (count(item, "retry_calls") > 0)
            assert count(item, "guard_read") in (0, 1)
            assert (retried != last) == bool(count(item, "guard_read") + count(item, "second_release"))
            types = item["added_imports"]
            if types != "-":
                assert len(set(types.split(","))) <= count(item, "null_calls")
    routes = index(rows(root, "retry-routes"), "key", "dex", "method_idx")
    paths = Counter()
    grouped = Counter()
    for (key, _dex, _method), row in routes.items():
        assert (key,) in proof
        grouped[key] += 1
        assert count(row, "start") <= count(row, "call_pc") <= count(row, "end") - 3
        assert count(row, "catch_pc") >= 0
        status = row["route"]
        assert status in ("locked_dispatch", "shared_loop", "callback_loop")
        if status != "callback_loop":
            assert row["path"] == row["line"] == row["old_status"] == row["status"] == "-"
            continue
        path = key, row["path"]
        paths[path] += 1
        assert count(row, "line") > 0
        assert row["old_status"] in ("no_class", "unprotected")
        assert row["status"] in ("no_class", "loop")
        assert (row["status"] == "loop") == bool(count(edits[path], "compiled_after"))
        if row["status"] == "loop":
            assert count(row, "back") == count(row, "load") < count(row, "call")
            assert count(row, "handler") != count(row, "call")
        if row["old_status"] == "unprotected":
            assert count(row, "old_call") >= 0
    assert paths == Counter({k: count(r, "retry_calls") for k, r in edits.items() if count(r, "retry_calls")})
    for (key,), row in proof.items():
        assert grouped[key] == count(row, "retry_prefix")
    print(f"Verified {len(routes)} self-protection candidates, including {sum(paths.values())} new loops")
    print(f"Verified {len(edits)} source files affected by the final decompiler fixes")


def register_proof(root, apps, inputs):
    proof = index(rows(root, "register-proof"), "key")
    files = index(rows(root, "register-files"), "key", "path")
    assert proof.keys() == inputs.keys()
    assert all((key,) in proof for key, _ in files)
    assert len({r["checked_tree"] for r in proof.values()}) == 1
    for (key,), item in proof.items():
        src = inputs[key,]
        previous = apps.get((key, "pre-names"))
        final = apps[key, "pre-sum"]
        assert count(item, "concrete") == count(src, "dex_concrete")
        assert count(item, "candidates") <= count(item, "concrete")
        assert count(item, "linked") <= count(item, "other_candidates") <= count(item, "other_concrete")
        assert bool(count(item, "owners")) == bool(count(item, "rendered"))
        assert count(item, "changed") <= count(item, "rendered") <= count(final, "files")
        changes = [r for (k, _), r in files.items() if k == key]
        assert count(item, "changed") == len(changes)
        assert sum(count(r, "markers") for r in changes) == count(item, "markers")
        assert bool(changes) == bool(previous)
        if previous:
            assert item["checked_tree"] == final["gate_tree"] == final["render_tree"]
            assert count(src, "files_changed") == len(changes)
            assert src["prior_render_tree"] == previous["render_tree"]
            assert previous["files"] == final["files"]
            assert count(final, "clean") - count(previous, "clean") == count(item, "gained") - count(item, "lost")
        else:
            assert not count(item, "gained") and not count(item, "lost")
        for row in changes:
            assert row["before_clean"] in {"0", "1"} and row["after_clean"] in {"0", "1"}
            assert row["before_sha256"] != row["after_sha256"]
            assert len(bytes.fromhex(row["before_sha256"])) == len(bytes.fromhex(row["after_sha256"])) == 32
    tested = {r["tree"] for r in rows(root, "test-runs")}
    note_tree, = {r["note_tree"] for r in proof.values()}
    assert note_tree in tested
    assert sum(count(r, "static_candidates") for r in proof.values()) == 47
    noted = {pair for pair, row in files.items() if row["noted_source_sha256"] != "-"}
    assert noted == {("r", "v2/k_.java")}
    for (key,), row in proof.items():
        assert count(row, "static_candidates") <= count(row, "candidates") + count(row, "linked")
        assert count(row, "static_owners") <= count(row, "owners")
        assert count(row, "static_rendered") <= count(row, "rendered")
        assert count(row, "static_markers") == sum(k == key for k, _ in noted)
        assert count(row, "static_markers") <= count(row, "static_rendered")
    for (key, path), row in files.items():
        if (key, path) in noted:
            assert count(row, "markers") == 0 and row["before_clean"] == row["after_clean"] == "0"
            assert row["after_sha256"] != row["noted_source_sha256"]
            assert len(bytes.fromhex(row["noted_source_sha256"])) == 32
            assert len(bytes.fromhex(row["identical_class_sha256"])) == 32
        else:
            assert count(row, "markers") > 0 and row["identical_class_sha256"] == "-"
    print(f"Verified {len(files)} files with register name changes")


def header_proof(root, apps, inputs):
    proof = index(rows(root, "header-proof"), "key")
    files = index(rows(root, "header-files"), "key", "path")
    aliases = index(rows(root, "header-aliases"), "key", "binary")
    assert proof.keys() == inputs.keys()
    assert all((key,) in inputs for key, _ in [*files, *aliases])
    assert len({r["checked_tree"] for r in proof.values()}) == 1
    for (key,), row in proof.items():
        src, final = inputs[key,], apps[key, "pre-lock"]
        assert count(row, "dex") == count(src, "dex_total")
        assert count(row, "selected_dex") == count(src, "dex_selected")
        assert count(row, "possible") <= count(row, "enums") <= count(row, "classes")
        assert count(row, "annotated") <= count(row, "classes")
        assert count(row, "linked") <= count(row, "candidates") <= count(row, "enum_refs")
        assert bool(count(row, "owners")) == bool(count(row, "rendered"))
        assert count(row, "files_changed") <= count(row, "rendered") <= count(final, "files")
        assert count(row, "headers_before") + count(row, "new_types") == count(row, "headers_after")
        assert count(row, "different") <= count(row, "headers_after")
        assert count(row, "throws_types") <= count(row, "declarations")
        assert count(row, "different") <= sum(count(row, c) for c in (
            "new_types", "throws_types", "field_changes", "method_changes", "other_changes", "byte_only"))
        for c in ("jar_before", "jar_built"):
            assert len(bytes.fromhex(row[c])) == 32
        if count(row, "different"):
            assert row["jar_before"] != row["jar_built"]
        rebuild = int(bool(count(row, "different") or count(row, "files_changed")))
        assert count(row, "recompiled") == rebuild == int((key, "pre-header") in apps)
        if rebuild:
            assert row["checked_tree"] == apps[key, "pre-alias"]["render_tree"] == apps[key, "pre-alias"]["gate_tree"]
            if (key, "pre-names") not in apps:
                assert count(row, "files_changed") == count(src, "files_changed")
        assert count(row, "field_changes") == sum(k == key for k, _ in aliases)
        assert count(row, "files_changed") == sum(k == key for k, _ in files)
    for row in files.values():
        assert row["before_sha256"] != row["after_sha256"]
        assert len(bytes.fromhex(row["before_sha256"])) == len(bytes.fromhex(row["after_sha256"])) == 32
        assert row["before_clean"] in {"0", "1"} and row["after_clean"] in {"0", "1"}
    for row in aliases.values():
        old, new = json.loads(row["removed"]), json.loads(row["added"])
        assert old != new
        assert all(len(field) == 3 for field in old + new)
    independent = index(rows(root, "header-isolation"), "path", "variant")
    assert len(independent) == 8
    for (path, variant), value in independent.items():
        assert variant in {"old", "stub", "source", "both"}
        assert value["key"] == "m"
        old = independent[path, "old"]
        assert (value["java_sha256"] != old["java_sha256"]) == (variant in {"source", "both"})
        assert (value["jar_sha256"] != old["jar_sha256"]) == (variant in {"stub", "both"})
        ok = variant in {"source", "both"} if path.endswith("ContainerOptions.java") else variant == "stub"
        assert value["generated"] == str(int(ok))
        assert (value["first_error"] == "-") == ok
    trials = index(rows(root, "throws-isolation"), "key", "path")
    diagnostics = {(r["key"], r["path"]) for r in rows(root, "compile-loss")
                   if r["reason"] == "stub_throws" and r["key"] in "BRTzw" and r["path"].endswith(".java")}
    assert diagnostics == trials.keys()
    for (key, path), row in trials.items():
        h = proof[key,]
        assert h["jar_before"] == row["prior_jar"] and h["jar_built"] == row["new_jar"]
        assert row["prior_jar"] != row["new_jar"] and row["prior_ok"] == "0"
        assert row["new_ok"] == row["final_same_source"] == row["final_class"] == "1"
        assert len(bytes.fromhex(row["java_sha256"])) == len(bytes.fromhex(row["isolated_class"])) == 32
        old = json.loads(row["prior_errors"])
        assert old and all("is never thrown" in d for d in old) and not json.loads(row["new_errors"])
        removed = json.loads(row["removed"])
        assert removed and all(n > 0 for n in removed.values())
    print(f"Checked compilation results for {len(trials)} unchanged Java sources with both sets of dependencies")
    print(f"Checked dependency records for {len(proof)} applications and {len(files)} changed source file(s)")


def source_checks(root, apps):
    inputs = index(rows(root, "apk-inputs"), "key")
    before = index(rows(root, "before-lock-versions"), "key")
    assert inputs.keys() == before.keys()
    for (key,), item in before.items():
        assert item["render_tree"] == apps[key, "pre-lock"]["render_tree"]
    inputs = {k: {**r, **before[k]} for k, r in inputs.items()}
    enums = index(rows(root, "enum-reads"), "key")
    ctors = index(rows(root, "constructor-proof"), "key")
    interfaces = index(rows(root, "interface-proof"), "key")
    copies = index(rows(root, "literal-proof"), "key")
    scope = index(rows(root, "scope-versions"), "key")
    assert inputs.keys() == scope.keys()
    for (key,), step in scope.items():
        assert step["render_tree"] == apps[key, "pre-scope"]["render_tree"]
        assert step["source_check"] in {"identical", "rebuilt", "primary"}
        final = inputs[key,]
        if (key, "pre-names") in apps:
            assert final["source_check"] == "rebuilt"
            if (key, "pre-header") not in apps:
                assert step["render_tree"] == final["prior_render_tree"]
            else:
                assert step["render_tree"] == apps[key, "pre-header"]["render_tree"]
        elif (key, "pre-header") in apps:
            assert step["render_tree"] == final["prior_render_tree"]
            assert final["source_check"] == "rebuilt"
        else:
            assert all(step[n] == final[n] for n in step)
    header_proof(root, apps, inputs)
    register_proof(root, apps, inputs)
    inputs = {k: {**r, **scope[k]} for k, r in inputs.items()}
    repair_proof(root, apps, inputs)
    assert inputs.keys() == ctors.keys() == enums.keys() == interfaces.keys() == copies.keys()
    for (key,), row in inputs.items():
        enum = enums[key,]
        assert count(enum, "selected") == count(row, "dex_selected")
        assert count(enum, "total") == count(row, "dex_total")
        assert 0 <= count(enum, "implicit_here") <= count(enum, "implicit") <= count(enum, "enum")
        assert count(enum, "changed_here") == count(enum, "changed") == 0
        ctor = ctors[key,]
        candidates = sum(count(ctor, col) for col in ("switches", "payload", "uncertain"))
        assert 0 <= count(ctor, "owners") <= candidates <= count(ctor, "constructors")
        examined = count(ctor, "files_examined")
        changed = 0 if ctor["changed"] == "-" else len(ctor["changed"].split(","))
        assert changed == count(ctor, "files_changed") <= examined
        direct = interfaces[key,]
        assert count(direct, "dex_all") == count(row, "dex_total")
        assert count(direct, "dex_selected") == count(row, "dex_selected")
        assert count(direct, "default_selected") <= count(direct, "defaults")
        assert count(direct, "direct_selected") <= count(direct, "direct_all")
        absent = direct["uncompiled_calls"]
        missing = 0 if absent == "-" else len(absent.split(","))
        assert count(direct, "calls_verified") + missing == count(direct, "direct_selected")
        assert count(direct, "class_files") >= count(direct, "interface_helpers")
        assert count(direct, "files_clean") <= count(direct, "files_changed") == count(direct, "owners")
        if not (count(direct, "defaults") or count(direct, "private_methods")):
            assert count(direct, "interface_helpers") == count(direct, "stub_files") == 0
        else:
            assert count(direct, "stub_files") > 0
        copied = copies[key,]
        assert count(copied, "dex") == count(row, "dex_selected")
        assert count(copied, "concrete") == count(row, "dex_concrete")
        assert count(copied, "candidates") <= count(copied, "try_methods") == count(row, "try_methods")
        assert count(copied, "owners") <= min(count(copied, "selected"), count(copied, "candidates"))
        assert count(copied, "compiled") <= count(copied, "clean") <= count(copied, "changed")
        assert count(copied, "changed") <= count(copied, "files")
        edited = copied["edited"]
        assert count(copied, "changed") == (0 if edited == "-" else len(edited.split(",")))
        prior = apps.get((key, "pre-repair"))
        newer = apps.get((key, "pre-source"))
        if newer:
            assert row["source_check"] == "rebuilt"
            if not prior:
                assert newer["render_tree"] == row["prior_render_tree"]
            if count(copied, "changed"):
                assert copied["checked_tree"] == newer["render_tree"]
        elif count(copied, "changed"):
            assert copied["checked_tree"] == (prior or row)["render_tree"]
            if not prior:
                assert copied["previous_tree"] == row["prior_render_tree"]
                assert row["source_check"] == "rebuilt"
                assert count(row, "files_changed") == count(copied, "changed")
        elif not prior and (changed or count(direct, "stub_files")):
            paths = {p for part in (direct, ctor) for p in part["changed"].split(",") if p != "-"}
            assert row["source_check"] == "rebuilt" and count(row, "files_changed") == len(paths)
        if ctor["verification"] == "excluded":
            assert examined == candidates == 0
        elif ctor["verification"] == "full":
            assert examined == count(apps[key, "final"], "files")
        else:
            assert ctor["verification"] == "targeted" and 0 < examined <= count(apps[key, "final"], "files")


def platform_names(root, apps):
    groups = index(rows(root, "platform-proof"), "key")
    sites = index(rows(root, "platform-sites"), "key", "path")
    assert len(groups) == 14 and len(sites) == 27
    for (key,), group in groups.items():
        members = [r for (app, _), r in sites.items() if app == key]
        assert count(group, "files") == count(apps[key, "final"], "files")
        assert count(group, "members") + count(group, "candidates") <= count(group, "definitions")
        assert count(group, "referenced") <= count(group, "candidates")
        assert group["render_tree"] == apps.get((key, "pre-repair"), apps[key, "pre-scope"])["render_tree"]
        assert len(members) == count(group, "changed")
        if members:
            assert group["prior_render_tree"] == apps[key, "pre-source"]["render_tree"]
            assert group["prior_render_tree"] != group["render_tree"]
        for stage in ("before", "after"):
            name = "clean_" + stage
            assert sum(count(r, name) for r in members) == count(group, name)
            for row in members:
                assert 0 <= count(row, "compiled_" + stage) <= count(row, name) <= 1
                assert row["prior_sha256"] != row["raw_sha256"]
                for digest in ("prior_sha256", "raw_sha256"):
                    assert len(bytes.fromhex(row[digest])) == 32
    sdk = groups["A",]
    assert sdk["cj_parent_before"].endswith("/BiometricAuthenticator$AuthenticationCallback")
    assert sdk["cj_parent_after"].endswith("/BiometricPrompt$AuthenticationCallback")
    assert count(sites["A", "cj.java"], "compiled_after") == 1



def verify_varargs(root, apps):
    totals = index(rows(root, "varargs"), "key")
    sites = index(rows(root, "varargs-sites"), "key", "dex", "method_index")
    by_class = index(sites.values(), "key", "class_file", "compiled_name", "descriptor")
    assert len(totals) == 14 and len(by_class) == len(sites)
    assert {r["key"] for r in sites.values()} <= {k for k, in totals}
    for (key,), rec in totals.items():
        assert (key, "final") in apps
        assert 0 < count(rec, "dex") <= count(rec, "defined")
        affected = [r for r in sites.values() if r["key"] == key]
        assert len(affected) == count(rec, "methods")
        assert len({r["class_file"] for r in affected}) == count(rec, "classes")
        assert count(rec, "classes") <= count(rec, "stubs")
        assert count(rec, "methods") + count(rec, "dex_valid") <= count(rec, "defined")
        assert sum(count(r, "selected") for r in affected) == count(rec, "selected")
        assert len(bytes.fromhex(rec["before_sha256"])) == len(bytes.fromhex(rec["after_sha256"])) == 32
        assert (rec["before_sha256"] != rec["after_sha256"]) == bool(affected)
    for row in sites.values():
        old, new = count(row, "old_flags"), count(row, "new_flags")
        assert count(row, "dex_flags") & 128 and old & 128 and old ^ new == 128
        assert count(row, "offset") > 0 and count(row, "selected") in (0, 1)
        for raw, compiled in (
            (row["owner"][1:-1], row["class_file"][:-6]),
            (row["name"], row["compiled_name"]),
            (row["signature"], row["descriptor"]),
        ):
            assert raw.replace("_", "") == compiled.replace("_", "")
        for field in ("signature", "descriptor"):
            args, result = row[field].split(")")
            assert args[0] == "(" and result
            params = re.findall(r"\[*(?:L[^;]+;|[ZBCSIFJD])", args[1:])
            assert "".join(params) == args[1:]
            assert not params or not params[-1].startswith("[")
    match, = [r for r in sites.values() if r["key"] == "t" and r["owner"] == "LX/91Z;"
              and r["name"] == "LJIIIZ" and r["signature"] == "()V"]
    assert match["dex"] == "classes5.dex" and match["class_file"] == "X/_91Z.class"
    assert [count(match, k) for k in ("dex_flags", "old_flags", "new_flags")] == [0x91, 0x81, 0x01]
    callers = index(rows(root, "varargs-callers"), "key", "path")
    contrasts = Counter(r["contrast"] for r in callers.values())
    assert contrasts == {"type_check": 6, "single_flag": 2}
    for (key, _), caller in callers.items():
        assert key == "t" and len(bytes.fromhex(caller["java_sha256"])) == 32
        assert count(caller, "line") > 0
        record = by_class[key, caller["class_file"], caller["method"], caller["descriptor"]]
        assert all(caller[field] == record[field] for field in ("old_flags", "new_flags"))
        single = caller["contrast"] == "single_flag"
        assert (caller["single_before"], caller["single_after"]) == (("1", "0") if single else ("-", "-"))
        assert count(caller, "clean_before") == int(single) and count(caller, "clean_after") == 1
        assert count(caller, "compiled_before") == 0
        assert count(caller, "compiled_after") in (0, 1)

    batch = index(rows(root, "varargs-batch"), "key", "path")
    assert len(batch) == 111 and callers.keys() <= batch.keys()
    assert sum(count(r, "clean_before") for r in batch.values()) == 105
    assert sum(count(r, "compiled_after") for r in batch.values()) == 99
    for ident, row in batch.items():
        assert ident[0] == "t" and len(bytes.fromhex(row["java_sha256"])) == 32
        if ident in callers:
            for field in ("contrast", "java_sha256", "clean_before", "compiled_after"):
                assert callers[ident][field] == row[field], (ident, field)
            assert row["compiled_after"] == "1"
        else:
            assert row["contrast"] == "batch" and row["clean_before"] == "1"
        assert row["compiled_after"] in ("0", "1")
        assert (row["isolated_after"] == "-") == (row["compiled_after"] == "1")
        assert (row["first_error"] != "-") == (row["isolated_after"] == "0")
    assert Counter(r["isolated_after"] for r in batch.values()) == {"-": 99, "0": 11, "1": 1}
    print(f"Checked {len(sites)} variable-arity flags against DEX descriptors")


def earlier_results(root, apps):
    earlier = index(rows(root, "polarity-history"), "key")
    cases = index(rows(root, "polarity-keys"), "key", "binary", "method", "descriptor")
    baseline = {(r["key"], r["binary"], r["method"], r["descriptor"]): r
                for r in rows(root, "polarity") if r["stage"] == "before"}
    assert len(earlier) == 14 and len(baseline) == 303
    counts = Counter()
    for sig, row in cases.items():
        key = sig[0]
        old = row["earlier_index"] != "-"
        new = row["before_id"] != "-"
        assert (old or new) and new == (sig in baseline)
        assert old == (row["earlier_predicate"] != "-")
        assert new == (row["before_predicate"] != "-")
        assert (row["change"] == "both") == (old and new)
        if new:
            assert row["before_id"] == baseline[sig]["id"]
            assert row["before_predicate"] == baseline[sig]["observed"]
        counts[key, "earlier"] += old
        counts[key, "before"] += new
        counts[key, "common"] += old and new
        counts[key, "earlier_only"] += old and not new
        counts[key, "before_only"] += new and not old
    for (key,), sample in earlier.items():
        base = apps[key, "base" if (key, "base") in apps else "archive"]
        assert all(count(sample, v) == count(base, v) for v in ("clean", "files", "compared"))
        assert len(bytes.fromhex(sample["earlier_json_sha256"])) == 32
        assert count(sample, "before") == count(base, "polarity")
        for name in ("earlier", "before", "common", "earlier_only", "before_only"):
            assert counts[key, name] == count(sample, name)
        local = [int(r["earlier_index"]) for r in cases.values()
                 if r["key"] == key and r["earlier_index"] != "-"]
        assert sorted(local) == list(range(count(sample, "earlier")))
    assert sum(count(v, "earlier") for v in earlier.values()) == 299
    assert sum(count(v, "common") for v in earlier.values()) == 298


def investigations(root, apps):
    earlier_results(root, apps)
    platform_names(root, apps)
    verify_varargs(root, apps)
    before = Counter()
    after = Counter()
    provenance = index(rows(root, "provenance"), "case")
    assert len(provenance) == 74
    methods = index(rows(root, "compiled-members"), "id")
    prior = {r["id"]: r for r in rows(root, "gate-sites") if r["stage"] == "before"}
    kept = set()
    for (case,), row in provenance.items():
        key, gate = case[0], row["gate"]
        assert apps[key, "base"]["apk"] == row["app"]
        site = row["before_id"]
        source, entry = prior[site], methods[site,]
        assert (source["key"], source["gate"], source["binary"], source["method"], source["descriptor"]) == (
            key, gate, row["binary_name"], row["method"], row["descriptor"]
        )
        assert row["resolution"] == entry["resolution"] == "direct"
        assert entry["compiled_method"] == row["method"]
        assert row["final_id"] == (source["final_id"] or "-") == (entry["final_alert"] or "-")
        if row["final_id"] != "-":
            kept.add(case)
        assert row["classification"] and row["evidence"]
        before[key, gate] += count(row, "c62d350")
        after[key, gate] += count(row, "after_A")
    for key in "PCKrM":
        assert before[key, "provenance"] == count(apps[key, "base"], "provenance")
        assert after[key, "provenance"] == count(apps[key, "A"], "provenance")
    assert before["K", "return"] == before["K", "array"] == 2
    assert kept == {"M10", "M13", "M35", "M44", "M46", "M49", "M52", "M53", "Ka1"}

    fixed = index(rows(root, "b-gates"), "key", "stage")
    delta = Counter()
    probes = index(
        (r for r in rows(root, "boundary-probes") if r["probe"] == "B5"),
        "apk", "binary", "method", "descriptor",
    )
    assert len(probes) == 4333
    names = {r["apk"]: k for (k, stage), r in apps.items() if stage == "base"}
    statuses = {"identical", "boundaries", "permutation", "other_events", "no_method", "no_class"}
    orders = {
        (r["key"], r["binary"], r["method"], r["descriptor"])
        for r in rows(root, "gate-sites") if r["stage"] == "final" and r["gate"] == "order"
    }
    for (apk, binary, method, descriptor), probe in probes.items():
        key = names[apk]
        assert count(probe, "clean") == count(apps[key, "B5a"], "clean")
        assert probe["class_source_changed"] == "1"
        assert probe["late_order_flag"] == probe["rechecked_same_gate"] == "0"
        assert probe["late_events"] in statuses and probe["final_events"] in statuses
        assert count(probe, "final_order_flag") == int((key, binary, method, descriptor) in orders)
        changes = Counter()
        for step, name in (("late", "late_delta"), ("final", "subsequent_delta")):
            raw_delta = probe[name]
            if raw_delta != "-":
                for amount, *event in json.loads(raw_delta):
                    assert event and type(amount) is int and amount
                    changes[json.dumps(event)] += amount
            assert any(changes.values()) == (probe[step + "_events"] in {"other_events", "no_class", "no_method"})
    reviewed = index(rows(root, "order-review"), "key", "binary", "method", "descriptor")
    exceptional = {
        (names[app], b, m, d) for (app, b, m, d), p in probes.items()
        if p["late_events"] != "permutation" or p["final_events"] != "permutation"
    }
    assert reviewed.keys() == exceptional
    assert len({row["id"] for row in reviewed.values()}) == len(reviewed)
    assert Counter(r["reason"] for r in reviewed.values()) == {
        "reuse": 35, "switch": 29, "enum_alias": 11, "concat": 3,
        "boundaries": 2, "capture": 1, "cmpg": 1, "finally": 1,
    }
    totals = Counter()
    for (key, b, m, d), row in reviewed.items():
        probe = probes[apps[key, "B5a"]["apk"], b, m, d]
        assert row["late"] == probe["late_events"] and row["final"] == probe["final_events"]
        if row["reason"] != "reuse":
            assert row["field_reads"] == "-"
            continue
        assert row["dex"] != "-" and probe["subsequent_delta"] == "-"
        fields = json.loads(row["field_reads"])
        removed = Counter()
        for owner, field, desc, pcs, first, late, last in fields:
            assert 0 < len(set(pcs)) == len(pcs) == last == late < first
            assert pcs == sorted(pcs)
            removed[owner, field, desc] += first - late
            totals.update(fields=1, before=first, after=last)
        for change, event, op, owner, field, desc in json.loads(probe["late_delta"]):
            assert (event, op) == ("fget", "iget")
            removed[owner, field, desc] += change
        assert not any(removed.values())
    assert totals == {"fields": 45, "before": 275, "after": 215}
    found = set()
    for event in rows(root, "b-transitions"):
        if event["delta"] == "new":
            assert event["record"] in {"direct", "boundary-probes", "boundary-findings"}
            assert event["reason"] and event["evidence"]
            if event["record"] == "boundary-probes":
                apk = apps[event["key"], "B5a"]["apk"]
                location = (apk, event["binary"], event["method"], event["descriptor"])
                assert event["stage"] == "B5" and event["gate"] == "order"
                assert location not in found
                found.add(location)
                probe = probes[location]
                assert event["reason"] == probe["disposition"]
                assert event["evidence"] == "{event_or_index} · {dex} / {jvm}".format(**probe)
        assert event["delta"] in ("new", "gone")
        sign = 1 if event["delta"] == "new" else -1
        delta[event["key"], event["stage"], event["gate"]] += sign * count(event, "occurrences")
    assert found == probes.keys()
    assert len(fixed) == 30
    for key in "PCKrM":
        previous = fixed[key, "A"]
        for stage in ("B2", "B3", "B4", "B5a", "B5"):
            current = fixed[key, stage]
            for name in ("render_tree", "files", "clean"):
                assert previous[name] == current[name]
            for gate in GATES:
                change = count(current, gate) - count(previous, gate)
                assert change == delta.pop((key, stage, gate), 0), (key, stage, gate)
            previous = current
        for name in ("files", "clean", *GATES):
            assert count(fixed[key, "B5a"], name) == count(apps[key, "B5a"], name), (key, name)
    assert not delta
    findings = index(rows(root, "boundary-findings"), "id")
    assert len(findings) == 37 and all(r["reason"] and r["evidence"] for r in findings.values())
    columns = ("key", "gate", "binary", "method", "descriptor")
    new = index(
        (r for r in rows(root, "new-sites") if (r["from"], r["to"]) == ("A", "B5a")), *columns
    )
    final = index((r for r in rows(root, "gate-sites") if r["stage"] == "final"), *columns)
    assert len(new) == len(findings)
    for (label,), row in findings.items():
        signature = tuple(row[n] for n in columns)
        step = new.pop(signature)
        assert step["reason"] == row["reason"]
        assert step["explanation"] == label + " · " + row["evidence"]
        assert row["clean"] == step["clean_after"] and row["compared"] == step["compared_after"]
        assert row["final"] == ("flagged" if signature in final else "not_flagged")
        assert row["after_B5c"] in {"flagged", "not_flagged"}
    assert not new
    polarities = index(rows(root, "polarity"), "stage", "id")
    expected = {(r["stage"], r["id"]) for r in rows(root, "gate-sites") if r["gate"] == "polarity"}
    assert polarities.keys() == expected
    assert all(r["predicate_match"] == "same" for r in polarities.values())
    for (stage, site), row in polarities.items():
        if stage == "final":
            assert row["replay_tree"] == apps[row["key"], "final"]["gate_tree"], site
            assert row["dex_count"] and row["jvm_count"]
    choice = polarities["final", "Rp17"]
    assert choice["signal"] == "branch_write_reversed"
    assert json.loads(choice["observed"])[1:] == [1, 0]
    print(f"Checked {len(provenance)} source cases, {len(fixed)} fixed builds and {len(polarities)} predicates")



def sites(root, apps):
    signals = index(rows(root, "gate-sites"), "stage", "id")
    members = index(rows(root, "compiled-members"), "id")
    assert {i for stage, i in signals if stage == "before"} == {k[0] for k in members}
    counts = Counter()
    buckets = Counter()
    for (stage, site), row in signals.items():
        key, gate = row["key"], row["gate"]
        cause, state = row["signal"], row["disposition"]
        assert state != "pending" and cause
        counts[key, stage, gate] += 1
        buckets[gate, cause, stage] += 1
        if stage == "before":
            buckets[gate, cause, state] += 1
            compiled = members[site,]
            assert (compiled["binary"], compiled["prior_method"], compiled["descriptor"]) == (
                row["binary"], row["method"], row["descriptor"]
            )
            if state == "retained":
                new = signals["final", row["final_id"]]
                for name in ("gate", "key", "binary", "method", "descriptor"):
                    assert new[name] == row[name], site
                assert new["disposition"] == "retained"
    for (key, stage), sample in apps.items():
        if stage in ("base", "archive", "final"):
            which = "final" if stage == "final" else "before"
            for gate in GATES:
                assert counts[key, which, gate] == count(sample, gate), (key, stage, gate)
    for row in rows(root, "gate-buckets"):
        gate, cause = row["gate"], row["signal"]
        for field in ("before", "retained", "no_class", "not_flagged", "final"):
            assert buckets.pop((gate, cause, field), 0) == count(row, field)
    assert not buckets
    # The roadmap groups net increases by the ID in the final measurement.
    # A match of aggregate counts alone would miss swapped or mislabelled sites.
    introduced = {
        site: row for (stage, site), row in signals.items()
        if stage == "final" and row["disposition"] == "added"
    }
    assert len(introduced) == 304
    for row in rows(root, "new-sites"):
        if row["from"] not in ("archive", "base") or row["to"] != "final":
            continue
        site = row["after_id"]
        assert site in introduced, site
        expected = introduced.pop(site)
        for field in ("key", "gate", "binary", "method", "descriptor"):
            assert row[field] == expected[field], (site, field)
        assert count(row, "occurrences") == 1
    assert not introduced, list(introduced)[:5]
    print(f"Compared {len(members)} prior sites with {len(signals) - len(members)} final sites")


def changes(root, apps):
    changes = index(rows(root, "gate-transitions"), "key", "from", "to", "gate")
    additions = Counter()
    for site in rows(root, "new-sites"):
        where = tuple(site[k] for k in ("key", "from", "to", "gate"))
        additions[where] += count(site, "occurrences")
        assert where in changes
        assert site["reason"] and site["reason"] != "-"
        assert site["explanation"] and site["explanation"] != "-"
        for phase, side in (("from", "before"), ("to", "after")):
            metric = apps[site["key"], site[phase]]
            for field in ("clean", "compared"):
                assert site[field + "_" + side] == metric[field], where
    for (key, start, end, gate), row in changes.items():
        assert count(row, "before") == count(apps[key, start], gate)
        assert count(row, "after") == count(apps[key, end], gate)
        assert count(row, "added") == additions[key, start, end, gate]
        assert count(row, "added") - count(row, "removed") == count(row, "after") - count(row, "before")
    rising = [
        row for (_, start, end, _), row in changes.items()
        if start in {"base", "archive"} and end == "final" and count(row, "after") > count(row, "before")
    ]
    assert len(rising) == 20 and sum(count(row, "added") for row in rising) == 198
    columns = ("key", "from", "to", "result", "path")
    losses = index(rows(root, "compile-loss"), *columns)
    transitions = index(rows(root, "file-transitions"), *columns)
    assert losses.keys() == {k for k in transitions if k[3] in {"new_error", "new_missing"}}
    isolated = index(rows(root, "isolated-classes"), "key", "from", "to", "path")
    assert isolated.keys() == {(k, x, y, p) for k, x, y, issue, p in losses if issue == "new_missing"}
    for test in isolated.values():
        assert test["previous_class"] in {"0", "1"} and test["generated"] in {"0", "1"}
        assert test["source"] in {"same", "changed", "absent"}
        if test["previous_class"] == "1" and test["generated"] == "1":
            assert test["compare"] in {"same", "changed"}
        if test["generated"] == "1":
            assert test["first_error"] == "-"
    assert all(row["reason"] and row["evidence"] for row in losses.values())
    files = Counter((r["key"], r["from"], r["to"], r["result"]) for r in rows(root, "file-transitions"))
    for key, stage in apps:
        if stage != "final":
            continue
        start = "base" if (key, "base") in apps else "archive"
        order = (start, "A", "B5a", "B-late", "pre-source", "pre-repair", "pre-review", "pre-retry", "pre-access", "pre-scope", "pre-header", "pre-alias", "pre-names", "pre-sum", "pre-lock", "final")
        here = [s for s in order if (key, s) in apps]
        steps = set(zip(here, here[1:])) | {(start, "final")}
        for earlier, later in steps:
            one, two = apps[key, earlier], apps[key, later]
            for gate in GATES:
                if count(one, gate) != count(two, gate):
                    assert (key, earlier, later, gate) in changes
            for field, gain, loss in (
                ("clean", "recovered", "new_error"), ("missing_class", "new_missing", "new_compiled")
            ):
                delta = files[key, earlier, later, gain] - files[key, earlier, later, loss]
                assert delta == count(two, field) - count(one, field), (key, earlier, later, field)
    print(f"Reconciled {len(changes)} gate transitions")


def exception_paths(root):
    def sequence(values):
        return [int(v) for v in values.split(",")]

    signals = index(rows(root, "gate-sites"), "stage", "id")
    retries = index(rows(root, "retry-sites"), "id")
    scope = index(rows(root, "retained-scopes"), "id")
    targets = index(rows(root, "retry-routes"), "key", "dex", "method_idx")
    expected = {(name,) for (stage, name), r in signals.items()
                if stage == "before" and r["gate"] in ("try", "monitor") and r["disposition"] == "retained"}
    assert scope.keys() == expected
    for (name,), r in scope.items():
        for stage, site in (("before", name), ("final", r["final_id"])):
            row = signals[stage, site]
            assert row["disposition"] == "retained"
            for field in ("key", "gate", "binary", "method", "descriptor"):
                assert row[field] == r[field]
        assert r["final_id"] == signals["before", name]["final_id"]
        proof = json.loads(r["dex_evidence"])
        assert proof and r["explanation"]
        if r["reason"] == "shared_target":
            assert r["gate"] == "try"
            for start, end, original, address, fallback in proof:
                assert start < end and address >= 0 and original != fallback
                assert fallback in ("Ljava/lang/Throwable;", "Ljava/lang/Exception;", "Ljava/lang/RuntimeException;")
        elif r["reason"] == "retry":
            assert r["key"] == "T" and (name,) in retries
            assert proof == [p for p, handler in json.loads(retries[name,]["dex_pc"]) if handler is not None]
        else:
            assert min(sequence(r["java_lines"])) > 0
            assert all(isinstance(n, int) and n >= 0 for n in proof)
    assert retries.keys() == {(name,) for (stage, name), r in signals.items()
                              if stage == "before" and r["key"] == "T" and r["signal"] == "guard_handler"}
    for (name,), r in retries.items():
        old = signals["before", name]
        assert all(old[k] == r[k] for k in ("binary", "method", "descriptor"))
        pairs = json.loads(r["dex_pc"])
        assert count(r, "dex_calls") == len(pairs)
        self_protected = [n for n, handler in pairs if handler is not None]
        assert count(r, "protected") == len(self_protected)
        assert all(n == hp + 1 for n, hp in pairs if hp is not None)
        route = targets["T", r["dex"], r["method_idx"]]
        assert count(route, "call_pc") in self_protected
        assert r["status"] == "equal" and len(bytes.fromhex(r["class_sha256"])) == 32
        paths = json.loads(r["paths"])
        assert len(paths) == count(r, "jvm_calls") == len(pairs)
        assert count(r, "loops") == len(self_protected) == sum(kind == "loop" for _, kind, _, _ in paths)
        for call, kind, path, switches in paths:
            if kind == "loop":
                assert path[-1] == call and len(path) > 1
                assert all((pc, dest) in set(zip(path, path[1:])) for pc, value, dest in switches)
    assert len(retries) == 84 and sum(count(r, "protected") for r in retries.values()) == 87
    print(f"Checked {len(scope)} retained scope alerts and {len(retries)} callback methods")


def call_replay(root, runs):
    rows_by_key = index(rows(root, "call-replay"), "id", "probe_tree")
    versions = {"8d075d9": "93b3b31acaf289151cc6fd890ebb4a83744762b8", "c62d350": "7e2f4372bf8782a91967db4e809845ad71bb8e6d"}
    versions.update({c[:7]: v["tree"] for (c,), v in runs.items() if c[:7] in ("afd3613", "029b0ab")})
    reports = list(rows(root, "apk-stages"))
    final = {v["gate_tree"] for v in reports if v["stage"] == "final"}
    assert len(final) == 1
    versions["final"] = final.pop()
    assert len(versions) == 5 and len(rows_by_key) == 10
    for name, canonical in [("ws22", [567, 581]), ("Ts260", [5, 8, 9, 12])]:
        baseline = rows_by_key[name, versions["final"]]
        assert baseline["key"] == name[0] and baseline["original_class_sha256"] != baseline["final_class_sha256"]
        assert [int(p) for p in baseline["dex_pc"].split(",")] == canonical
        for col in ("final_lines", "final_pc"):
            values = [int(p) for p in baseline[col].split(",")]
            assert len(values) == len(canonical) and sorted(set(values)) == values
        for version, tree in versions.items():
            row = rows_by_key[name, tree]
            assert all(row[k] == baseline[k] for k in baseline if k not in ("probe_tree", "result"))
            if name == "ws22":
                assert row["result"] == ("constant" if version == "8d075d9" else "variable")
            else:
                assert row["result"] == ("read" if version in ("029b0ab", "final") else "empty")
    print(f"Matched two archived call differences across {len(versions)} code versions")


def current_locks(root, apps, routes):
    summary = index(rows(root, "monitor-files"), "key")
    locks = index(rows(root, "monitor-current"), "id")
    assert summary.keys() == {(key,) for key, stage in apps if stage == "final"}
    assert {r["id"] for r in locks.values() if r["reason"] == "unguarded_cast"} == {"A14", "A21"}
    assert {r["id"] for r in locks.values() if r["reason"] == "second_release"} == {f"tm{i}" for i in range(5)}
    sites = {(r["key"], r["gate"], r["binary"], r["method"], r["descriptor"])
             for r in rows(root, "gate-sites") if r["stage"] == "final"}
    for (key,), sample in summary.items():
        final = apps[key, "final"]
        group = [r for r in locks.values() if r["key"] == key]
        for col in ("files", "clean", "compared", "monitor", "degraded_presence", "missing_or_extra"):
            assert sample[col] == final[col], (key, col)
        assert len(group) == count(sample, "methods")
        assert sum(len(r["comments"].split(",")) for r in group) == count(sample, "comments")
    distinct = set()
    for (ident,), record in locks.items():
        key = record["key"]
        signature = record["binary"], record["method"], record["descriptor"]
        assert record["fidelity"] == "degraded" and record["compiled"] == "1"
        assert all(part.isdigit() for col in ("enter_pc", "exit_pc", "comments") for part in record[col].split(","))
        assert (key, *signature) not in distinct
        distinct.add((key, *signature))
        for gate in ("monitor", "missing_or_extra"):
            assert count(record, gate) == int((key, gate, *signature) in sites)
        if record["reason"] == "unguarded_cast":
            old = routes[ident,]
            assert key == "A" and record["monitor"] == "1"
            assert (old["owner"], old["method"], old["descriptor"]) == signature
            assert count(old, "comments_after") == len(record["comments"].split(","))
            assert (old["enters"], old["exits"]) == (record["enter_pc"], record["exit_pc"])
        elif record["reason"] == "unguarded_hook":
            assert key == "T" and ident in ("Tm0", "Tm1", "Tm2")
            assert record["monitor"] == "1" and record["missing_or_extra"] == "0"
            assert len(record["comments"].split(",")) == 3
            assert record["enter_pc"] == "2"
            assert record["exit_pc"] == ("7,13" if ident == "Tm2" else "9,15")
        else:
            assert key == "t" and record["reason"] == "second_release"
            assert record["monitor"] == "0" and record["missing_or_extra"] == "1"
    assert {r["id"] for r in locks.values() if r["reason"] == "unguarded_hook"} == {f"Tm{i}" for i in range(3)}
    print(f"Checked {len(locks)} methods with unresolved monitor operations")


def alias_comparison(apps, root):
    before = {key: r for (key, stage), r in apps.items() if stage == "pre-alias"}
    assert before.keys() == {key for key, stage in apps if stage == "final"}
    stable = [g for g in GATES if g not in ("arith", "array", "return", "monitor", "try", "polarity")]
    for key, prior in before.items():
        final = apps.get((key, "pre-names"), apps[key, "pre-sum"])
        assert prior["gate_tree"] != final["gate_tree"]
        for col in ("render_tree", "files", "clean", "compiled_top", "missing_class",
                    "sem_errors", "compared", "cfg_compared", *stable):
            assert prior[col] == final[col], (key, col)
    assert not any(r["gate"] in stable and r["from"] == "pre-alias" for r in rows(root, "gate-transitions"))
    enum_calls(root, before)


def enum_calls(root, keys):
    """Each alert can involve more than one enum. Count changes once per signature."""
    samples = index(rows(root, "apk-inputs"), "key")
    calls = index(rows(root, "enum-replay"), "key", "gate", "binary", "method", "descriptor",
                  "owner", "name", "prototype")
    affected, external = {}, set()
    for ident, r in calls.items():
        key, gate = ident[:2]
        assert key in keys and gate in {"arith", "array", "return", "monitor", "try", "polarity"}
        selected = samples[key,]["entries"].split(",")
        assert r["caller_dex"] in selected
        assert r["name"] in ("values", "valueOf") and r["alias"].startswith("asc_" + r["name"])
        for prefix, sig in (("owner", "prototype"), ("class_owner", "class_prototype")):
            parts = "()[" if r["name"] == "values" else "(Ljava/lang/String;)"
            assert r[sig] == parts + "L" + r[prefix] + ";"
        assert count(r, "class_index") >= 0 and count(r, "code_offset") > 0
        assert min(count(r, "dex_calls"), count(r, "class_calls")) > 0
        assert r["result"] in {"added", "removed", "changed"}
        assert affected.setdefault(ident[:5], r["result"]) == r["result"]
        assert count(r, "selected") == int(r["declaration_dex"] in selected)
        if not count(r, "selected"):
            external.add(ident[:5])
    assert affected.keys() == external
    transitions = index((r for r in rows(root, "gate-transitions") if r["from"] == "pre-alias"), "key", "gate")
    counts = Counter((ident[0], ident[1], status) for ident, status in affected.items() if status != "changed")
    for (key, gate), r in transitions.items():
        for field in ("added", "removed"):
            assert counts.pop((key, gate, field), 0) == count(r, field)
    assert not counts
    print(f"Verified enum references for {len(affected)} gate changes")


def comparison_inputs(root):
    """Check individual ordered long inputs where arithmetic consumed a comparison."""
    items = index(rows(root, "comparison-inputs"), "key", "binary", "method", "descriptor", "side", "comparison_pc")
    affected = {
        (r["key"], r["binary"], r["method"], r["descriptor"])
        for r in rows(root, "provenance-sites")
        if r["key"] in {"B", "t"} and "compare_long" in r["step"].split(",")
    }
    assert affected == {k[:4] for k in items}
    totals = Counter()
    paths = Counter()
    groups = {}
    digests = {}
    for site, r in items.items():
        name = site[:4]
        side = r["side"]
        assert side in {"DEX", "JVM"}
        assert count(r, "literal") in {-1, 0, 1}
        pc = count(r, "comparison_pc")
        assert 0 <= count(r, "call_pc") < pc and 0 <= count(r, "literal_pc") < pc
        assert r["producer"].endswith(")J")
        fingerprint = (r["dex"], r["class_sha256"])
        assert len(bytes.fromhex(fingerprint[1])) == 32
        assert digests.setdefault(name, fingerprint) == fingerprint
        if r["route"] == "slot_36":
            assert (side, pc, count(r, "call_pc")) == ("JVM", 531, 502)
        elif r["route"] == "branch_22_to_144":
            assert (side, pc, count(r, "literal_pc")) == ("DEX", 183, 18)
        else:
            assert r["route"] == "direct"
        totals[side] += 1
        paths[r["route"]] += 1
        groups.setdefault((name, side), Counter())[r["producer"], r["literal"]] += 1
    repeated = ("android/widget/ExpandableListView.getPackedPositionForChild:(II)J", "0")
    for name in affected:
        dex, jvm = groups[name, "DEX"], groups[name, "JVM"]
        if name == ("B", "o/getShouldDismissToBottom", "e", "(Ljava/lang/String;)V"):
            assert jvm == dex + Counter({repeated: 5})
        else:
            assert jvm == dex, name
    assert paths == Counter(direct=205, slot_36=1, branch_22_to_144=1)
    assert totals == Counter(DEX=101, JVM=106) and len(affected) == 43
    print(f"Reconciled {len(items)} ordered long comparisons in {len(affected)} methods")


def provenance_comparison(apps, root, runs, repeats):
    """Three source rules were replayed without a new compile."""
    summary = index(rows(root, "provenance-replay"), "key")
    sites = index(rows(root, "provenance-sites"), "key", "binary", "method", "descriptor")
    assert summary.keys() == {(k,) for k, s in apps if s == "final"}
    versions = {r["tree"] for (k,), r in runs.items() if k in repeats}
    stages = ("before", "zero", "compare", "final")
    trees = [{r[c + "_tree"] for r in summary.values()} for c in stages[1:]]
    assert all(len(t) == 1 for t in trees)
    replayed = set().union(*trees)
    assert len(replayed) == 3 and replayed <= versions
    positions = Counter()
    previous = set()
    actual = set()
    for site, row in sites.items():
        key = site[0]
        assert (key,) in summary
        for stage in stages:
            value = row[stage]
            if value != "-":
                assert json.loads(value)
                positions[key, stage] += 1
        assert any(row[n] != "-" for n in stages)
        if row["before"] != "-":
            previous.add(site)
        if row["final"] != "-":
            actual.add(site)
        steps = []
        for a, b, prefix, label in zip(
            stages, stages[1:], ("zero", "long", "incoming"), ("add_zero", "compare_long", "incoming_zero")
        ):
            if row[a] != row[b]:
                kind = "new" if row[a] == "-" else "removed" if row[b] == "-" else "changed"
                assert row["explanation"] and row["explanation"] != "-", site
                positions[key, prefix + "_" + kind] += 1
                steps.append(label)
        assert row["step"] == (",".join(steps) or "same")
    cols = ("key", "binary", "method", "descriptor")
    end = [r for r in rows(root, "gate-sites") if r["stage"] == "final" and r["gate"] == "provenance"]
    latest = set(index(end, *cols))
    post_sites = index((r for r in rows(root, "new-sites")
                        if r["from"] == "pre-lock" and r["gate"] == "provenance"), *cols)
    assert latest - actual == post_sites.keys()
    moves = index((r for r in rows(root, "gate-transitions")
                   if r["from"] == "pre-lock" and r["gate"] == "provenance"), "key")
    for (key,) in summary:
        up = sum(x[0] == key for x in latest - actual)
        down = sum(x[0] == key for x in actual - latest)
        if up or down:
            entry = moves.pop((key,))
            assert count(entry, "added") == up and count(entry, "removed") == down
    assert not moves
    changes = index((r for r in rows(root, "gate-transitions") if r["from"] == "pre-sum"), "key", "gate")
    additions = [r for r in rows(root, "new-sites") if r["from"] == "pre-sum"]
    assert (actual - previous) == index(additions, *cols).keys()
    for (key,), stats in summary.items():
        first, last = apps[key, "pre-sum"], apps[key, "pre-lock"]
        assert stats["before_tree"] == first["gate_tree"] and stats["final_tree"] == last["gate_tree"]
        assert stats["before_tree"] not in replayed
        ratings = {s + n for s in ("all_", "body_") for n in ("verified", "clean_unverified", "degraded")}
        for field in first.keys() - {"stage", "gate_tree", "provenance"} - ratings:
            assert first[field] == last[field], (key, field)
        for name in ("clean", "compared"):
            assert stats[name] == first[name]
        assert stats["before"] == first["provenance"] and stats["final"] == last["provenance"]
        for name in list(stats)[7:]:
            assert count(stats, name) == positions[key, name], (key, name)
        added = sum(s[0] == key for s in actual - previous)
        removed = sum(s[0] == key for s in previous - actual)
        for prefix in ("all_", "body_"):
            rating = prefix + "degraded"
            if first[rating] or last[rating]:
                assert -removed <= count(last, rating) - count(first, rating) <= added
        if added or removed:
            entry = changes.pop((key, "provenance"))
            assert count(entry, "added") == added and count(entry, "removed") == removed
    assert not changes
    print(f"Reconciled all three provenance rules on {len(summary)} samples for {len(sites)} method signatures")


def monitor_coverage(root, apps, runs):
    """Validate re-rendering beyond the set of classes javac emitted."""
    coverage = index(rows(root, "monitor-coverage"), "key")
    edits = index(rows(root, "monitor-edits"), "key", "path")
    recovered = index(rows(root, "monitor-recovered"), "key", "owner", "method", "descriptor")
    prior = index(rows(root, "before-lock-versions"), "key")
    sources = index(rows(root, "apk-inputs"), "key")
    assert coverage.keys() == sources.keys() == prior.keys()
    assert len({r["checked_tree"] for r in coverage.values()}) == 1
    assert set(r["checked_tree"] for r in coverage.values()) <= {r["tree"] for r in runs.values()}
    totals = Counter()
    blocks = Counter()
    for (key, owner, name, descriptor), row in recovered.items():
        file = edits[key, row["path"]]
        assert row["path"] == owner.split("$")[0] + ".java"
        assert count(file, "before_compiled") == 0
        assert row["dex"] in sources[key,]["entries"].split(",")
        assert count(row, "method_idx") > 0 and count(row, "old_line") > 0 and count(row, "new_line") > 0
        for col in ("enter_pc", "exit_pc", "comments"):
            positions = [int(x) for x in row[col].split(",")]
            assert positions == sorted(set(positions))
            assert positions[0] >= (count(row, "old_line") if col == "comments" else 0)
        entries = count(row, "sync_blocks")
        assert entries == len(row["enter_pc"].split(","))
        kind = row["reason"]
        if kind == "inline_markers":
            assert key == "R" and len(row["exit_pc"].split(",")) == 2 * entries
        elif kind == "class_literal":
            assert (key, name, row["enter_pc"], row["exit_pc"]) == ("T", "Ho", "501", "515,520,524")
        else:
            assert kind == "cleanup_copy"
            assert (key, name, descriptor, row["enter_pc"]) == ("R", "invoke", "(J)V", "80,565,668")
        totals[kind] += 1
        blocks[kind] += entries
    assert totals == Counter(inline_markers=14, class_literal=1, cleanup_copy=1)
    assert blocks == Counter(inline_markers=24, class_literal=1, cleanup_copy=3)
    for (key, path), row in edits.items():
        assert (key,) in coverage
        assert len(row["before_sha256"]) == len(row["after_sha256"]) == 64
        assert row["before_sha256"] != row["after_sha256"]
        methods = [r for r in recovered.values() if r["key"] == key and r["path"] == path]
        # Reconcile diagnostics on both the whole file and the method ranges.
        observed = []
        by_method = []
        for field, size, start, stop in (
            ("prior_diagnostics", "before_errors", "old_line", "old_end"),
            ("current_diagnostics", "after_errors", "new_line", "new_end"),
        ):
            diagnostics = [] if row[field] == "-" else json.loads(row[field])
            assert len(diagnostics) == count(row, size)
            assert all(i > 0 and message for i, message in diagnostics)
            observed.append(Counter(message for i, message in diagnostics))
            assert all(0 < count(m, start) < count(m, stop) for m in methods)
            by_method.append([
                Counter(msg for i, msg in diagnostics if count(m, start) <= i <= count(m, stop))
                for m in methods
            ])
        assert observed[0] == observed[1] and by_method[0] == by_method[1]
        assert count(row, "changed_statements") == int(path.endswith("/SnapshotStateObserver.java"))
        assert count(row, "before_methods") == len(methods)
        assert count(row, "before_comments") == sum(len(r["comments"].split(",")) for r in methods)
        assert count(row, "after_methods") == count(row, "after_comments") == 0
        assert count(row, "after_sync") >= sum(count(r, "sync_blocks") for r in methods)
        if methods:
            assert row["direct_literals"] == row["lock_constants"] == "-"
        else:
            replacements = json.loads(row["direct_literals"])
            assert replacements and row["before_sync"] == row["after_sync"]
            assert len(replacements) <= count(row, "after_sync")
            shift = 0
            constants = json.loads(row["lock_constants"])
            assert len(constants) == len(replacements)
            assert count(row, "before_compiled") == count(row, "after_compiled") == 1
            for pair, (owner, load, enter, new_load, new_enter) in zip(replacements, constants):
                old_line, lock, new_line, register, literal, mode = pair
                assert 0 <= load < enter and 0 <= new_load < new_enter
                assert owner.replace("/", ".") == literal[:-6] or owner.split("/")[-1] == literal[:-6]
                assert mode in {"kept", "elided"}
                shift += mode == "elided"
                assert 0 < old_line < lock and lock == new_line + shift and new_line > 0
                assert register.isidentifier() and literal.endswith(".class")
        before, after = count(row, "before_errors"), count(row, "after_errors")
        added, removed = count(row, "added_errors"), count(row, "removed_errors")
        assert after - before == added - removed
        assert 0 <= added <= after and 0 <= removed <= before
        assert (after == 0) == (count(row, "after_clean") == 1)
        assert (before == 0) == (count(row, "before_clean") == 1)
    for (key,), group in coverage.items():
        original = prior[key,]
        active = sources[key,]
        pre = apps[key, "pre-lock"]
        after = apps[key, "final"]
        assert pre["render_tree"] == original["render_tree"]
        assert after["gate_tree"] == group["checked_tree"] == active["gate_tree"]
        assert group["concrete"] == active["dex_concrete"]
        assert count(group, "candidates") <= count(group, "concrete")
        assert count(group, "linked") <= count(group, "other_candidates") <= count(group, "other_concrete")
        files = [r for (k, _), r in edits.items() if key == k]
        assert len(files) == count(group, "changed") <= count(group, "rendered") <= count(after, "files")
        for column in ("before_comments", "after_comments"):
            assert count(group, column) == sum(count(r, column) for r in files)
        assert count(after, "clean") - count(pre, "clean") == count(group, "gained") - count(group, "lost")
        if files:
            assert active["source_check"] == "rebuilt" and count(active, "files_changed") == len(files)
            assert active["prior_render_tree"] == pre["render_tree"]
            assert after["render_tree"] == group["checked_tree"]
        else:
            assert all(active[k] == v for k, v in original.items())
            assert count(group, "gained") == count(group, "lost") == 0
            for col in ("render_tree", "files", "clean", "compiled_top", "missing_class",
                        "sem_errors", "compared", "cfg_compared", *GATES):
                assert after[col] == pre[col], (key, col)
    print(f"Verified {len(edits)} source edits including {len(recovered)} methods outside class comparison")


def main():
    if not __debug__:
        raise SystemExit("Run without -O so that all assertions are checked.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path(__file__).parent)
    parser.add_argument("--before", type=Path, help="Optional directory of original per-APK audit JSON files")
    parser.add_argument("--after", type=Path, help="Optional directory of final per-APK audit JSON files")
    parser.add_argument("--summary", type=Path, help="Compare published mutation_baseline_summary.json")
    args = parser.parse_args()
    root = args.directory
    mutations(root, args.before, args.after, args.summary)
    apps = apk_metrics(root)
    source_checks(root, apps)
    investigations(root, apps)
    sites(root, apps)
    changes(root, apps)
    runs = index(rows(root, "test-runs"), "commit")
    assert runs and all(r["outcome"] == "OK" and r["exit_code"] == "0" for r in runs.values())
    revisions(root, runs)
    repeated = index(rows(root, "mutation-rechecks"), "commit", "apk")
    measured = index(rows(root, "mutation-stages"), "stage", "apk", "operator")
    samples = {"Postern", "Clash", "KernelSU", "MT2_subset"}
    commits = {k for k, _ in repeated}
    assert len(commits) == 8 and repeated.keys() == {(k, a) for k in commits for a in samples}
    for (revision, apk), row in repeated.items():
        original = measured["D19", apk, "all"]
        assert row["tree"] == runs[revision,]["tree"] and row["baseline_tree"] == original["tree"]
        assert row["baseline_total"] == row["current_total"] == original["raw_total"]
        assert row["baseline_detected"] == row["current_detected"] == original["raw_detected"]
        assert count(row, "exit_code") == count(row, "regressed") == count(row, "gained") == 0
        assert count(row, "workers") == 1
    routes = index(rows(root, "monitor-routes"), "id")
    assert sum(bool(r["legacy_id"]) for r in routes.values()) == 27
    assert sum(int(r["comments_dv_c62d350"]) > 0 for r in routes.values()) == 43
    assert all(r["comments_after"].isdigit() and r["gate_after"] for r in routes.values())
    exception_paths(root)
    call_replay(root, runs)
    current_locks(root, apps, routes)
    monitor_coverage(root, apps, runs)
    alias_comparison(apps, root)
    provenance_comparison(apps, root, runs, commits)
    comparison_inputs(root)
    print(f"Read {len(runs)} completed test runs and {len(routes)} monitor routes")


if __name__ == "__main__":
    main()
