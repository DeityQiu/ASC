"""Regression tests for the MCP service audit findings (one test group per finding)."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DEX = ROOT / "tests" / "corpus" / "corpus.dex"
sys.path.insert(0, str(ROOT / "tests"))

import test_resources as arsc_fixture  # noqa: E402


def _resource_table() -> bytes:
    # types: 1 string, 2 id, 3 dimen
    strings = arsc_fixture._type(1, {0: (0, 0x03, 1), 2: (1, 0x03, 0), 3: (6, 0x03, 3)})
    ids = arsc_fixture._type(2, {5: (2, 0x12, 0)})
    dimens = arsc_fixture._type(3, {0: ("compact", 4, 0x05, (16 << 8) | 1), 1: (5, 0x01, 0x7F010002)})
    return arsc_fixture._table(
        ["Hello", "My App", "Mon appli", "two\nlines"],
        ["string", "id", "dimen"],
        ["app_name", "greeting", "toolbar", "title", "margin", "alias", "multiline"],
        [strings, ids, dimens],
    )


class AuditFixTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._env_patch = mock.patch.dict(
            os.environ, {"DROIDASC_CACHE_DIR": str(self.tmp / "asc_cache")}
        )
        self._env_patch.start()
        self.apk = self.tmp / "corpus.apk"
        with zipfile.ZipFile(self.apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", CORPUS_DEX.read_bytes())
            zf.writestr("resources.arsc", _resource_table())
            zf.writestr("assets/config.json", '{"env":"prod"}\n')

    def tearDown(self):
        self._env_patch.stop()
        self._tmp.cleanup()

    def server(self, apk=None, **options):
        from droidasc.mcp_server import AgentSession, StdioMcpServer

        options.setdefault("threads", 1)
        return StdioMcpServer(AgentSession(str(apk or self.apk), **options))

    def call(self, server, name, arguments):
        """One real `tools/call` round trip through the JSON-RPC handler."""
        response = server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": name, "arguments": arguments}}
        )
        result = response["result"]
        return json.loads(result["content"][0]["text"]), result["isError"]

    def cli(self, *arguments):
        done = subprocess.run(
            [sys.executable, str(ROOT / "main.py"), *arguments],
            capture_output=True, text=True, encoding="utf-8", env=dict(os.environ),
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout


class ResourceValueTests(AuditFixTestCase):
    """A1: `get_resources` reported `value: null` for every entry."""

    def cli_value(self, number):
        line = self.cli("getres", str(self.apk), "--id", number).rstrip("\n")
        if " = " not in line:
            return None
        return line.split(" = ", 1)[1].replace("\\n", "\n").replace("\\\\", "\\")

    def test_values_match_the_cli_for_every_id(self):
        server = self.server()
        listed, is_error = self.call(server, "get_resources", {})
        self.assertFalse(is_error)
        self.assertEqual(listed["total"], 6)
        by_id = {row["id"]: row for row in listed["resources"]}
        self.assertEqual(by_id["0x7f010000"]["value"], "My App")
        self.assertEqual(by_id["0x7f010003"]["value"], "two\nlines")
        self.assertEqual(by_id["0x7f030001"]["value"], "@string/greeting")
        self.assertIsNone(by_id["0x7f020005"]["value"])
        for number, row in by_id.items():
            looked_up, _ = self.call(server, "get_resources", {"ids": [number]})
            self.assertEqual(looked_up["resources"][0]["value"], row["value"], number)
            self.assertEqual(row["value"], self.cli_value(number), number)

    def test_type_and_name_filters_carry_values(self):
        server = self.server()
        typed, _ = self.call(server, "get_resources", {"res_type": "string", "limit": 2})
        self.assertEqual([r["value"] for r in typed["resources"]], ["My App", "Hello"])
        named, _ = self.call(server, "get_resources", {"res_type": "string", "name": "app_name"})
        self.assertEqual(named["resources"], [
            {"id": "0x7f010000", "type": "string", "name": "app_name", "value": "My App"}
        ])
        as_json = json.loads(self.cli("getres", str(self.apk), "--id", "0x7f010000", "--json"))
        self.assertEqual(as_json["resources"][0]["value"], "My App")


class MissingXrefTargetTests(AuditFixTestCase):
    """A2: a member that does not exist looked the same as one nobody calls."""

    def method_ids(self, server, class_name):
        listed, _ = self.call(server, "list_methods", {"class_name": class_name, "include_nested": False})
        return [
            listed["class_id"] + "->" + line.split(" ", 1)[0]
            for line in listed["groups"][0]["methods"]
        ]

    def test_missing_method_is_told_apart_from_an_uncalled_one(self):
        server = self.server()
        ids = self.method_ids(server, "corpus.Basics")
        states = {}
        for method_id in ids:
            found, is_error = self.call(server, "find_xrefs", {"find_type": "method", "value": method_id})
            self.assertFalse(is_error, found)
            if found["total"]:
                self.assertNotIn("target_found", found)
                states.setdefault("called", method_id)
            else:
                # defined in the DEX, only never invoked
                self.assertIs(found["target_found"], True, method_id)
                self.assertNotIn("candidates", found)
                states.setdefault("uncalled", method_id)
        self.assertEqual(set(states), {"called", "uncalled"})

        name = states["called"].split("->")[1].split("(")[0]
        missing, _ = self.call(server, "find_xrefs", {
            "find_type": "method", "value": "Lcorpus/Basics;->%sX()Ljava/lang/String;" % name,
        })
        self.assertEqual(missing["total"], 0)
        self.assertIs(missing["target_found"], False)
        self.assertLessEqual(len(missing["candidates"]), 5)
        self.assertTrue(set(missing["candidates"]) <= set(ids))
        self.assertTrue(any("->%s(" % name in c for c in missing["candidates"]))

        # the same name with a descriptor the class does not have
        wrong, _ = self.call(server, "find_xrefs", {
            "find_type": "method", "value": states["called"].split("(")[0] + "(JJJJ)V",
        })
        self.assertIs(wrong["target_found"], False)
        self.assertIn(states["called"], wrong["candidates"])

        by_name, _ = self.call(server, "find_xrefs", {
            "find_type": "method", "class_name": "corpus.Basics", "value": "noSuchMethodAtAll",
        })
        self.assertIs(by_name["target_found"], False)
        self.assertTrue(by_name["candidates"])

    def test_missing_field_and_missing_class(self):
        server = self.server()
        listed, _ = self.call(server, "list_fields", {"class_name": "corpus.Basics"})
        field_ids = [f["field_id"] for f in listed["fields"]]
        self.assertTrue(field_ids)
        missing, _ = self.call(server, "find_xrefs", {
            "find_type": "field", "value": "Lcorpus/Basics;->noSuchField:I",
        })
        self.assertIs(missing["target_found"], False)
        self.assertTrue(set(missing["candidates"]) <= set(field_ids))
        for field_id in field_ids:
            found, _ = self.call(server, "find_xrefs", {"find_type": "field", "value": field_id})
            if not found["total"]:
                self.assertIs(found["target_found"], True, field_id)

        nowhere, _ = self.call(server, "find_xrefs", {
            "find_type": "method", "value": "Lno/such/Cls;->run()V",
        })
        self.assertIs(nowhere["target_found"], False)
        self.assertNotIn("candidates", nowhere)
        self.assertIn("Lno/such/Cls;", nowhere["hint"])

    def test_platform_method_that_is_only_referenced_counts_as_found(self):
        server = self.server()
        called, _ = self.call(server, "find_xrefs", {
            "find_type": "method", "value": "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;",
        })
        self.assertGreater(called["total"], 0)
        missing, _ = self.call(server, "find_xrefs", {
            "find_type": "method", "value": "Ljava/lang/StringBuilder;->toStrin()Ljava/lang/String;",
        })
        self.assertIs(missing["target_found"], False)
        self.assertIn("Ljava/lang/StringBuilder;->toString()Ljava/lang/String;", missing["candidates"])


FIDELITY_TIERS = {"verified", "verified_synthetic", "clean_unverified", "synthetic", "degraded", "failed"}


class FidelityAlwaysPresentTests(AuditFixTestCase):
    """A3: compact `confidence` left `fidelity` out for synthetic, degraded and failed output."""

    CLEAN = {"status": "compiled_ok", "gate_status": "verified_zero_shifts", "has_gate_shifts": False}

    def test_compact_confidence_names_each_of_the_six_tiers(self):
        from droidasc import mcp_server as ms

        samples = {
            "verified": ("int f() { return 1; }", self.CLEAN),
            "verified_synthetic": ("// ASC: bytecode runs statement(s) before super(...)\n", self.CLEAN),
            "clean_unverified": ("int f() { return 1; }", None),
            "synthetic": ("// ASC: bytecode runs statement(s) before super(...)\n", None),
            "degraded": ("void f() { // monitor-enter(v0)\n}", self.CLEAN),
            "failed": ("// ASC: decompile failed\n", None),
        }
        self.assertEqual(set(samples), FIDELITY_TIERS)
        for tier, (text, compiled) in samples.items():
            with self.subTest(tier=tier):
                full = ms._confidence_of(text, compiled)
                self.assertEqual(full["fidelity"], tier)
                compact = ms._compact_confidence(full, include_fidelity=True)
                self.assertEqual(next(iter(compact)), "fidelity")
                self.assertEqual(compact["fidelity"], tier)

    def test_every_corpus_class_and_method_reports_a_tier(self):
        server = self.server()
        classes, _ = self.call(server, "list_classes", {"prefix": "corpus", "limit": 500})
        seen = set()
        for class_id in classes["classes"]:
            if "$" in class_id:
                continue
            compact, is_error = self.call(server, "get_class_source", {"class_name": class_id, "max_lines": 1})
            self.assertFalse(is_error, compact)
            verbose, _ = self.call(server, "get_class_source", {"class_name": class_id, "max_lines": 1, "verbose": True})
            self.assertIn(compact["confidence"].get("fidelity"), FIDELITY_TIERS, class_id)
            self.assertEqual(compact["confidence"]["fidelity"], verbose["confidence"]["fidelity"], class_id)
            listed, _ = self.call(server, "list_methods", {"class_name": class_id, "limit": 1000})
            for group in listed["groups"]:
                for line in group["methods"]:
                    method_id = group["class_id"] + "->" + line.split(" ", 1)[0]
                    got, is_error = self.call(server, "get_method_source", {"target": method_id, "start_line": 1, "end_line": 1})
                    self.assertFalse(is_error, got)
                    for match in got["matches"]:
                        tier = match["confidence"].get("fidelity")
                        self.assertIn(tier, FIDELITY_TIERS, method_id)
                        seen.add(tier)
        # the corpus has plain and synthetic methods: both used to differ only by a missing key
        self.assertLessEqual({"clean_unverified", "synthetic"}, seen)

    def test_cached_verification_promotes_synthetic_members_too(self):
        from droidasc.mcp_server import AgentSession

        server = self.server()
        listed, _ = self.call(server, "list_methods", {"class_name": "corpus.Flow", "limit": 1000})
        tiers = {}
        for group in listed["groups"]:
            for line in group["methods"]:
                method_id = group["class_id"] + "->" + line.split(" ", 1)[0]
                got, _ = self.call(server, "get_method_source", {"target": method_id, "start_line": 1, "end_line": 1})
                tiers[method_id] = got["matches"][0]["confidence"]["fidelity"]
        synthetic = [m for m, tier in tiers.items() if tier == "synthetic"]
        plain = [m for m, tier in tiers.items() if tier == "clean_unverified"]
        self.assertTrue(synthetic and plain, tiers)

        cached = dict(self.CLEAN, gate_shifts={"order": 0}, per_method_shifts={}, per_class_shifts={})
        with mock.patch.object(AgentSession, "_lookup_cached_method_verify", return_value=cached), \
                mock.patch.object(AgentSession, "_lookup_cached_verify", return_value=cached):
            for method_id, expected in ((synthetic[0], "verified_synthetic"), (plain[0], "verified")):
                got, _ = self.call(server, "get_method_source", {"target": method_id, "start_line": 1, "end_line": 1})
                self.assertEqual(got["matches"][0]["confidence"]["fidelity"], expected, method_id)
            whole, _ = self.call(server, "get_class_source", {"class_name": "corpus.Flow", "max_lines": 1})
            self.assertEqual(whole["confidence"]["fidelity"], "verified_synthetic")


class ShortClassNameTests(AuditFixTestCase):
    """B4: `class_name: "Basics"` was `Class LBasics; not found`, without candidates."""

    def test_a_unique_short_name_resolves_in_every_class_tool(self):
        server = self.server()
        calls = (
            ("list_methods", {"class_name": "Basics"}),
            ("list_fields", {"class_name": "Basics"}),
            ("get_class_source", {"class_name": "Basics", "max_lines": 1}),
            ("get_method_source", {"class_name": "Basics", "method": "<init>"}),
            ("get_method_source", {"target": "Basics-><init>"}),
            ("get_dalvik_bytecode", {"class_name": "Basics", "limit": 1}),
        )
        for name, arguments in calls:
            with self.subTest(tool=name, arguments=arguments):
                got, is_error = self.call(server, name, arguments)
                self.assertFalse(is_error, got)
                self.assertEqual(got["resolved_class_id"], "Lcorpus/Basics;")
                self.assertEqual(got["class_id"], "Lcorpus/Basics;")
        # a name taken as written is not reported as resolved
        full, _ = self.call(server, "list_fields", {"class_name": "corpus.Basics"})
        self.assertNotIn("resolved_class_id", full)

    def test_nested_and_partly_qualified_names(self):
        server = self.server()
        for written in ("Basics.Nested", "Basics$Nested", "Nested"):
            with self.subTest(written=written):
                got, is_error = self.call(server, "list_fields", {"class_name": written})
                self.assertFalse(is_error, got)
                self.assertEqual(got["resolved_class_id"], "Lcorpus/Basics$Nested;")
        got, _ = self.call(server, "list_fields", {"class_name": "corpus.Basics.Nested"})
        self.assertEqual(got["class_id"], "Lcorpus/Basics$Nested;")

    def test_find_xrefs_takes_the_short_name_too(self):
        server = self.server()
        ids = MissingXrefTargetTests.method_ids(self, server, "corpus.Basics")
        for method_id in ids:
            full, _ = self.call(server, "find_xrefs", {"find_type": "method", "value": method_id})
            if full["total"]:
                break
        name = method_id.split("->")[1].split("(")[0]
        short, is_error = self.call(server, "find_xrefs", {
            "find_type": "method", "class_name": "Basics", "value": name, "exact": True,
        })
        self.assertFalse(is_error, short)
        self.assertEqual(short["resolved_class_id"], "Lcorpus/Basics;")
        self.assertGreaterEqual(short["total"], full["total"])
        # a class the APK only refers to stays as written
        platform, is_error = self.call(server, "find_xrefs", {
            "find_type": "method", "class_name": "java.lang.StringBuilder", "value": "toString",
        })
        self.assertFalse(is_error, platform)
        self.assertGreater(platform["total"], 0)
        self.assertNotIn("resolved_class_id", platform)

    def test_ambiguous_and_unknown_names_list_candidates(self):
        server = self.server()
        classes, _ = self.call(server, "list_classes", {"limit": 500})
        lambdas = [c for c in classes["classes"] if c.endswith("$$ExternalSyntheticLambda0;")]
        self.assertGreater(len(lambdas), 1)
        for name, arguments in (
            ("list_methods", {"class_name": "ExternalSyntheticLambda0"}),
            ("find_xrefs", {"find_type": "method", "class_name": "ExternalSyntheticLambda0", "value": "run"}),
        ):
            got, is_error = self.call(server, name, arguments)
            self.assertTrue(is_error, got)
            self.assertIn("ambiguous: %d classes match" % len(lambdas), got["error"])
            listed = [c for c in lambdas if c in got["error"]]
            self.assertEqual(len(listed), min(5, len(lambdas)))

        got, is_error = self.call(server, "list_methods", {"class_name": "Basic"})
        self.assertTrue(is_error)
        self.assertIn("Class LBasic; not found in APK.", got["error"])
        self.assertIn("Lcorpus/Basics;", got["error"])
        self.assertLessEqual(got["error"].count("';") + got["error"].count(";'"), 10)

    def test_writes_do_not_take_short_names(self):
        server = self.server()
        self.call(server, "list_fields", {"class_name": "Basics"})
        got, _ = self.call(server, "set_comment", {"target": "Basics->x:I", "text": ""})
        self.assertNotIn("resolved_class_id", got)


class ServerVersionTests(AuditFixTestCase):
    """B9: `serverInfo.version` was a fixed "1.0.0"."""

    def test_initialize_reports_package_version_and_commit(self):
        import re
        from droidasc import mcp_server as ms

        package = re.search(
            r'(?m)^version\s*=\s*"([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        ).group(1)
        answer = self.server().handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        version = answer["result"]["serverInfo"]["version"]
        self.assertEqual(version, ms.server_version())
        self.assertNotEqual(version, "1.0.0")
        self.assertTrue(version == package or version.startswith(package + "+g"), version)
        if (ROOT / ".git").exists():
            head = subprocess.run(
                ["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                capture_output=True, text=True,
            ).stdout.strip()
            self.assertRegex(version, r"^%s\+g%s(\.dirty)?$" % (re.escape(package), head))

    def test_a_tree_without_git_reports_the_package_version_alone(self):
        from droidasc import mcp_server as ms

        with mock.patch.object(ms, "_SERVER_VERSION", None), \
                mock.patch.object(ms.Path, "exists", return_value=False):
            self.assertRegex(ms.server_version(), r"^\d+(\.\w+)+$")


class ResourceNameCandidateTests(AuditFixTestCase):
    """B10: a resource name nothing matches left the agent guessing."""

    def test_no_hit_lists_the_closest_names(self):
        server = self.server()
        got, is_error = self.call(server, "get_resources", {"name": "application_name"})
        self.assertFalse(is_error, got)
        self.assertEqual(got["total"], 0)
        self.assertEqual(got["candidates"][0], "string/app_name")
        self.assertLessEqual(len(got["candidates"]), 5)
        typo, _ = self.call(server, "get_resources", {"res_type": "string", "name": "greetings"})
        self.assertEqual(typo["candidates"][0], "string/greeting")
        # the name exists, under another type than the one asked for
        other, _ = self.call(server, "get_resources", {"res_type": "string", "name": "toolbar"})
        self.assertEqual(other["total"], 0)
        self.assertEqual(other["candidates"][0], "id/toolbar")

    def test_hits_and_hopeless_names_get_no_candidates(self):
        server = self.server()
        hit, _ = self.call(server, "get_resources", {"name": "app_name"})
        self.assertEqual(hit["total"], 1)
        self.assertNotIn("candidates", hit)
        nothing, _ = self.call(server, "get_resources", {"name": "zzzzqqqqxxxx"})
        self.assertEqual(nothing["total"], 0)
        self.assertNotIn("candidates", nothing)
        by_id, _ = self.call(server, "get_resources", {"ids": ["0x7f990000"]})
        self.assertNotIn("candidates", by_id)


class XrefOwnerAggregationTests(AuditFixTestCase):
    """B7: one row per occurrence repeated the same owner and target many times."""

    def field_ids(self, server):
        for class_name in ("corpus.Basics", "corpus.Flow", "corpus.Control"):
            listed, _ = self.call(server, "list_fields", {"class_name": class_name})
            for field in listed["fields"]:
                yield field["field_id"]

    def test_compact_rows_are_owners_with_counts(self):
        server = self.server()
        repeated = 0
        for field_id in self.field_ids(server):
            query = {"find_type": "field", "value": field_id, "limit": 1000}
            compact, _ = self.call(server, "find_xrefs", query)
            verbose, _ = self.call(server, "find_xrefs", dict(query, verbose=True))
            per_owner = {}
            for row in verbose["results"]:
                self.assertEqual(row["matched"], field_id)
                self.assertIn("occurrence", row)
                per_owner[row["owner"]] = per_owner.get(row["owner"], 0) + 1
            self.assertEqual(compact["total"], len(per_owner), field_id)
            got = {}
            for row in compact["results"]:
                self.assertNotIn(row["owner"], got)
                got[row["owner"]] = row["count"]
                self.assertEqual(row.get("matched", compact.get("matched")), field_id)
                self.assertEqual(row.get("dex_entry", compact.get("dex_entry")), "classes.dex")
            self.assertEqual(got, per_owner, field_id)
            if len(per_owner) > 1:
                # what every row shares is said once
                self.assertEqual(compact["matched"], field_id)
                self.assertEqual(compact["dex_entry"], "classes.dex")
                self.assertEqual(set(compact["results"][0]), {"owner", "count"})
            if verbose["total"] > compact["total"]:
                repeated += 1
                self.assertLess(
                    len(json.dumps(compact["results"])), len(json.dumps(verbose["results"]))
                )
        self.assertGreater(repeated, 0)

    def test_source_lines_keep_a_row_per_occurrence(self):
        server = self.server()
        for field_id in self.field_ids(server):
            query = {"find_type": "field", "value": field_id, "limit": 1000}
            compact, _ = self.call(server, "find_xrefs", query)
            if any(row["count"] > 1 for row in compact["results"]):
                break
        else:
            self.fail("no field with two uses in one method")
        lines, _ = self.call(server, "find_xrefs", dict(query, include_source_lines=True))
        self.assertEqual(lines["total"], sum(row["count"] for row in compact["results"]))
        self.assertNotIn("matched", lines)
        for row in lines["results"]:
            self.assertEqual(row["matched"], field_id)
            self.assertIn("occurrence", row)

    def test_pagination_counts_owners(self):
        server = self.server()
        query = {"find_type": "method", "class_name": "java.lang.StringBuilder", "value": "append"}
        everything, _ = self.call(server, "find_xrefs", dict(query, limit=1000))
        self.assertGreater(everything["total"], 3)
        owners = []
        offset = 0
        while True:
            page, _ = self.call(server, "find_xrefs", dict(query, limit=2, offset=offset))
            owners += [row["owner"] for row in page["results"]]
            if not page["has_more"]:
                break
            offset = page["next_offset"]
        self.assertEqual(owners, [row["owner"] for row in everything["results"]])
        self.assertEqual(len(owners), len(set(owners)))


class NativeXrefCompactTests(AuditFixTestCase):
    """B7: native rows said the method id three times and always carried the long JNI symbol."""

    def hits(self, dex_name, *_args, **_options):
        from droidasc.asc_client import xref_extras

        rows = []
        for name, desc in (("open", "(I)V"), ("open", "(Ljava/lang/String;)V"), ("close", "()V")):
            short, long_ = xref_extras.jni_mangle_method("Lpkg/Lib;", name, desc)
            rows.append({
                "dex_entry": dex_name, "class_id": "Lpkg/Lib;",
                "owner": "Lpkg/Lib;->%s%s" % (name, desc), "method_id": "Lpkg/Lib;->%s%s" % (name, desc),
                "matched": name, "access": "public native",
                "jni_short_symbol": short, "jni_long_symbol": long_,
            })
        return rows

    def test_long_symbol_only_for_overloaded_natives(self):
        from droidasc.asc_client import xref_extras

        server = self.server()
        with mock.patch.object(xref_extras, "scan_dex_native_methods", side_effect=self.hits):
            compact, is_error = self.call(server, "find_xrefs", {"find_type": "native"})
            verbose, _ = self.call(server, "find_xrefs", {"find_type": "native", "verbose": True})
            one, _ = self.call(server, "find_xrefs", {"find_type": "native", "limit": 1, "offset": 2})
        self.assertFalse(is_error, compact)
        self.assertEqual(compact["total"], 3)
        self.assertEqual(compact["dex_entry"], "classes.dex")
        by_id = {row["method_id"]: row for row in compact["results"]}
        self.assertEqual(
            by_id["Lpkg/Lib;->open(I)V"],
            {"method_id": "Lpkg/Lib;->open(I)V", "access": "public native",
             "jni_short_symbol": "Java_pkg_Lib_open", "jni_long_symbol": "Java_pkg_Lib_open__I"},
        )
        self.assertEqual(
            by_id["Lpkg/Lib;->open(Ljava/lang/String;)V"]["jni_long_symbol"],
            "Java_pkg_Lib_open__Ljava_lang_String_2",
        )
        self.assertEqual(
            by_id["Lpkg/Lib;->close()V"],
            {"method_id": "Lpkg/Lib;->close()V", "access": "public native",
             "jni_short_symbol": "Java_pkg_Lib_close"},
        )
        for row in verbose["results"]:
            self.assertEqual(
                set(row),
                {"dex_entry", "class_id", "owner", "method_id", "matched", "access",
                 "jni_short_symbol", "jni_long_symbol"},
            )
        # a page of one row keeps its own dex_entry
        self.assertEqual(one["results"][0]["dex_entry"], "classes.dex")
        self.assertNotIn("dex_entry", one)
        self.assertLess(len(json.dumps(compact)), len(json.dumps(verbose)))


class CompactGateShiftTests(AuditFixTestCase):
    """B7: a clean verification listed all 17 gates at 0 in compact confidence."""

    GATES = ("overload", "order", "provenance", "const", "field_const", "field", "type", "cond",
             "switch", "loop", "path", "arith", "array", "return", "monitor", "try", "polarity")

    def test_only_gates_with_shifts_are_listed(self):
        from droidasc import mcp_server as ms

        zero = dict.fromkeys(self.GATES, 0)
        clean = ms._confidence_of("int f() { return 1; }", {
            "status": "compiled_ok", "gate_status": "verified_zero_shifts",
            "has_gate_shifts": False, "gate_shifts": zero,
        })
        compact = ms._compact_confidence(clean, include_fidelity=True)
        self.assertEqual(compact, {
            "fidelity": "verified", "compile_status": "compiled_ok",
            "gate_status": "verified_zero_shifts", "has_gate_shifts": False,
        })
        # the full dictionary still has every gate
        self.assertEqual(clean["gate_shifts"], zero)

        shifted = ms._confidence_of("int f() { return 1; }", {
            "status": "compiled_ok", "gate_status": "shifts_detected",
            "has_gate_shifts": True, "gate_shifts": {**zero, "order": 2, "try": 1},
        })
        compact = ms._compact_confidence(shifted, include_fidelity=True)
        self.assertEqual(compact["fidelity"], "degraded")
        self.assertIs(compact["has_gate_shifts"], True)
        self.assertEqual(compact["gate_shifts"], {"order": 2, "try": 1})

    def test_verify_compile_round_trip(self):
        server = self.server()
        compact, is_error = self.call(server, "get_class_source", {
            "class_name": "corpus.Named", "verify_compile": True, "max_lines": 1,
        })
        self.assertFalse(is_error, compact)
        conf = compact["confidence"]
        self.assertIn(conf.get("gate_status"), ("verified_zero_shifts", "shifts_detected"), conf)
        self.assertTrue(all(conf.get("gate_shifts", {}).values()))
        self.assertEqual(bool(conf.get("gate_shifts")), conf["has_gate_shifts"])
        self.assertIn("gate_compared_methods", conf)
        verbose, _ = self.call(server, "get_class_source", {
            "class_name": "corpus.Named", "verify_compile": True, "max_lines": 1, "verbose": True,
        })
        self.assertEqual(set(verbose["confidence"]["gate_shifts"]), set(self.GATES))


class SearchResumeTests(AuditFixTestCase):
    """B6: `next_offset` of an unfinished scan mixed result paging with scan progress."""

    QUERY = {"pattern": "return", "scope": "code", "prefix": "corpus", "names_only": True}

    def everything(self):
        got, is_error = self.call(self.server(), "search_source", dict(self.QUERY, limit=500))
        self.assertFalse(is_error, got)
        self.assertTrue(got["total_is_exact"])
        self.assertNotIn("resume_token", got)
        self.assertNotIn("next_offset", got)
        return [m["class_id"] for m in got["matches"]]

    def follow(self, server, **options):
        found, calls, token = [], 0, None
        while True:
            arguments = dict(self.QUERY, **options)
            if token:
                arguments["resume_token"] = token
            got, is_error = self.call(server, "search_source", arguments)
            self.assertFalse(is_error, got)
            calls += 1
            found += [m["class_id"] for m in got["matches"]]
            if got["total_is_exact"]:
                self.assertNotIn("resume_token", got)
                self.assertFalse(got["has_more"])
                return found, calls
            # an unfinished scan has one way on, and it is not an offset
            self.assertTrue(got["has_more"])
            self.assertNotIn("next_offset", got)
            self.assertLess(got["scanned_classes"], got["candidate_classes"])
            token = got["resume_token"]
            self.assertLess(calls, 500)

    def test_tokens_walk_a_scan_stopped_by_the_limit(self):
        everything = self.everything()
        self.assertGreater(len(everything), 3)
        found, calls = self.follow(self.server(), limit=1)
        self.assertEqual(found, everything)
        self.assertGreaterEqual(calls, len(everything))

    def test_tokens_walk_a_scan_stopped_by_the_time_budget(self):
        everything = self.everything()
        found, calls = self.follow(self.server(), limit=500, max_seconds=1e-9)
        self.assertEqual(found, everything)
        self.assertGreater(calls, 2)

    def test_offset_pages_a_finished_scan(self):
        everything = self.everything()
        server = self.server()
        self.call(server, "search_source", dict(self.QUERY, limit=500))
        first, _ = self.call(server, "search_source", dict(self.QUERY, limit=2))
        self.assertTrue(first["cached"])
        self.assertEqual(first["next_offset"], 2)
        self.assertNotIn("resume_token", first)
        rest, _ = self.call(server, "search_source", dict(self.QUERY, limit=500, offset=first["next_offset"]))
        self.assertEqual([m["class_id"] for m in first["matches"] + rest["matches"]], everything)

    def test_a_token_of_another_or_forgotten_search_is_refused(self):
        server = self.server()
        first, _ = self.call(server, "search_source", dict(self.QUERY, limit=1))
        token = first["resume_token"]
        other, is_error = self.call(server, "search_source", dict(self.QUERY, pattern="void", resume_token=token))
        self.assertTrue(is_error)
        self.assertIn("not of this search", other["error"])
        garbage, is_error = self.call(server, "search_source", dict(self.QUERY, resume_token="50"))
        self.assertTrue(is_error)
        server.session.invalidate_cache()
        gone, is_error = self.call(server, "search_source", dict(self.QUERY, limit=1, resume_token=token))
        self.assertTrue(is_error)
        self.assertIn("expired", gone["error"])

    def test_the_cli_session_keeps_next_offset(self):
        session = self.server().session
        got = session.search_source("return", scope="code", prefix="corpus", limit=1)
        self.assertTrue(got["stopped_early"])
        self.assertEqual(got["next_offset"], 1)
        self.assertNotIn("resume_token", got)


class CodePrefilterTests(AuditFixTestCase):
    """B5: a code search decompiled every class in scope, whatever it looked for."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "compare_code_prefilter", Path(__file__).with_name("compare_code_prefilter.py")
        )
        cls.compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.compare)

    def test_a_prefiltered_search_returns_what_the_full_scan_returns(self):
        session = self.server().session
        sources, failed = self.compare.decompile_all(session)
        self.assertEqual(failed, [])
        self.assertGreater(len(sources), 5)
        patterns = self.compare.FIXED + self.compare.drawn_patterns(sources, 70, 7)
        differ, tally = self.compare.compare(session, sources, patterns, full=2)
        self.assertEqual(differ, [])
        # (the corpus is seven classes of plain words, most of them the
        # decompiler's own: the share prefiltered says little here, see
        # compare_code_prefilter.py for an app)
        self.assertGreater(tally["patterns"], 80)
        self.assertGreater(tally["prefiltered"], 10)
        self.assertLess(tally["decompiled"], tally["in_scope"])

    def test_every_word_of_every_source_is_accounted_for(self):
        """Stronger than a sample of patterns: see compare_code_prefilter.unaccounted."""
        session = self.server().session
        sources, _ = self.compare.decompile_all(session)
        self.assertEqual(session._code_search_index().unread, set())
        runs, pairs, lost = self.compare.unaccounted(session, sources)
        self.assertEqual(lost, {})
        self.assertGreater(runs, 100)

    def test_words_joined_by_a_hyphen_or_a_slash_are_looked_up_in_the_dex(self):
        """`Content-Length`: `content` and `length` are both words the
        decompiler has, but it writes neither `-` nor `/` between two words
        of its own, except in the literals that have them (`invoke-super`)."""
        from droidasc.asc_client import code_prefilter, platform_api

        self.assertIn("content", code_prefilter.decompiler_vocabulary().split("\n"))
        self.assertIn("length", code_prefilter.decompiler_vocabulary().split("\n"))
        self.assertIn("invoke-super", code_prefilter.decompiler_text())
        self.assertNotIn("content-length", code_prefilter.decompiler_text())
        index = self.server().session._code_search_index()
        platform = platform_api.get()
        for literal, used in (
            ("Content-Length", ["content-length"]),
            ("return x", None),                  # (a space: `return this`)
            ("invoke-super", None),              # (a literal of the decompiler)
            ("content.length", None),            # (`.` is Java's)
            ("Content-Length: 0", ["content-length"]),
            ("charset=utf-8", None),             # (`utf-8` is a literal of the decompiler)
            ("q=0.8, max-age=0", ["max-age"]),   # (whatever each of the two is alone)
        ):
            found, said, _direct = index.candidates([literal], platform)
            if used is None:
                self.assertIsNone(found, literal)
            else:
                self.assertEqual(said, used)
                self.assertEqual(found, set())   # (no string of the corpus has the two together)
        # a comment or a rename of the project may have the pair as it is
        found, _said, _direct = index.candidates(["Content-Length"], platform, "", "// sends content-length")
        self.assertIsNone(found)

    def test_the_result_says_whether_and_by_what_it_was_prefiltered(self):
        server = self.server()
        used, _ = self.call(server, "search_source", {"pattern": "int labelledContinue(", "names_only": True})
        self.assertEqual(used["prefilter"], ["labelledcontinue"])  # (`int` is the decompiler's)
        self.assertLess(used["candidate_classes"], used["classes_in_scope"])
        self.assertTrue(used["total_is_exact"])
        self.assertGreater(used["total"], 0)
        for arguments, why in (
            ({"pattern": "return this"}, "decompiler"),
            ({"pattern": r"\w+\(\)", "regex": True}, "no run of 3+ letters"),
            ({"pattern": "foo|StringBuilder", "regex": True}, "no literal text"),
            ({"pattern": "0x7f"}, "number"),
            ({"pattern": "it"}, "short"),
        ):
            got, is_error = self.call(server, "search_source", dict(arguments, names_only=True, limit=1))
            self.assertFalse(is_error, got)
            self.assertIsInstance(got["prefilter"], str, arguments)
            self.assertTrue(got["prefilter"].startswith("off: "), got["prefilter"])
            self.assertIn(why, got["prefilter"])
            self.assertEqual(got["candidate_classes"], got["classes_in_scope"])

    def test_a_regex_is_prefiltered_by_the_text_every_match_holds(self):
        from droidasc.asc_client.code_prefilter import required_literals

        self.assertEqual(required_literals(r"getPackageInfo\(.*, 64\)"), ["getPackageInfo(", ", 64)"])
        self.assertEqual(required_literals(r"(?:Secret|Private)Key"), ["Key"])
        self.assertEqual(required_literals(r"(foo)?bar+"), ["ba"])
        self.assertEqual(required_literals(r"foo|bar"), [])
        self.assertEqual(required_literals(r"fo*"), ["f"])
        self.assertEqual(required_literals(r"[Ff]oo(bar)"), ["oo"])
        self.assertEqual(required_literals(r"(unclosed"), [])
        got, _ = self.call(
            self.server(), "search_source",
            {"pattern": r"\w+ labelledContinue\(.*getSimpleName", "regex": True, "names_only": True},
        )
        self.assertEqual(got["prefilter"], ["labelledcontinue", "getsimplename"])

    def test_a_class_that_cannot_be_read_stays_a_candidate(self):
        from unittest import mock

        from droidasc.asc_client import code_prefilter

        def unreadable(self, offset, refs):
            raise ValueError("opcode 0x3e")

        session = self.server().session
        with mock.patch.object(code_prefilter.DexScan, "_code", unreadable):
            index = session._code_search_index()
        self.assertGreater(len(index.unread), 40)
        got = session.search_source("getPackageInfoNowhere", scope="code", names_only=True, max_seconds=None)
        self.assertEqual(got["prefilter"], ["getpackageinfonowhere"])
        self.assertGreaterEqual(got["candidate_classes"], len(index.unread))
        self.assertEqual(got["total"], 0)

    def test_a_search_that_ignores_case_gives_up_on_letters_with_two_lower_cases(self):
        from droidasc.asc_client import code_prefilter

        index = code_prefilter.Index()
        self.assertFalse(index.folds_oddly())
        index._dexes.append(("la\u017fer\n", None, {}, {}, frozenset(), []))
        index._odd = None
        self.assertTrue(index.folds_oddly())
        self.assertIsNotNone(re.search("laser", "la\u017fer", re.IGNORECASE))


@unittest.skipIf(os.name == "nt", "the server polls its input with select(), which Windows has for sockets only")
class CancellationTests(AuditFixTestCase):
    """B8: a request could not be cancelled; the server read nothing while it ran a tool."""

    SEARCH = {"pattern": "return", "scope": "code", "names_only": True, "limit": 500, "max_seconds": 60}

    @staticmethod
    def line(message):
        return (json.dumps(message) + "\n").encode("utf-8")

    @staticmethod
    def frame(message):
        body = json.dumps(message).encode("utf-8")
        return b"Content-Length: %d\r\n\r\n" % len(body) + body

    def request(self, number, arguments=None, meta=None):
        params = {"name": "search_source", "arguments": arguments or self.SEARCH}
        if meta:
            params["_meta"] = meta
        return {"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": params}

    def cancel(self, number):
        return {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": number}}

    def serve(self, server, data=b"", during=None):
        """Serve what a client writes to a pipe: `data` before the server
        starts, and what `during(write)` writes while a tool runs."""
        import io

        read_end, write_end = os.pipe()
        os.write(write_end, data)
        state = {"open": True}

        def close():
            if state["open"]:
                state["open"] = False
                os.close(write_end)

        if during is None:
            close()
        else:
            during(lambda more: os.write(write_end, more), close)
        out = io.BytesIO()
        try:
            with os.fdopen(read_end, "rb", buffering=0) as stream:
                server.serve_stdio(stream, out)
        finally:
            close()
        answers, written = [], out.getvalue()
        while written:
            if written.startswith(b"Content-Length:"):
                head, _, written = written.partition(b"\r\n\r\n")
                length = int(head.split(b":")[1])
                body, written = written[:length], written[length:]
            else:
                body, _, written = written.partition(b"\n")
            answers.append(json.loads(body))
        return answers

    def test_a_request_cancelled_while_it_runs_is_stopped_and_not_answered(self):
        import time

        server = self.server()
        session = server.session
        decompile, calls = session.asc_handler.getclass, []

        def during(write, close):
            def getclass(dex, cdesc):
                calls.append(cdesc)
                if len(calls) == 2:
                    # the client changes its mind, and asks something else
                    write(self.line(self.cancel(1)) + self.line({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
                    close()
                    time.sleep(0.06)
                return decompile(dex, cdesc)

            session.asc_handler.getclass = getclass

        answers = self.serve(server, self.line(self.request(1)), during)
        self.assertEqual([a["id"] for a in answers], [2])
        self.assertEqual(len(calls), 2)  # (stopped at the next class, not at the end)
        # what was scanned is kept: the same search goes on from there
        session.asc_handler.getclass = decompile
        (state,) = session._search_cache.values()
        self.assertFalse(state["exhausted"])
        self.assertGreaterEqual(state["next_idx"], 2)
        again = session.search_source("return", scope="code", names_only=True, limit=500)
        self.assertTrue(again["total_is_exact"])
        whole = self.server().session.search_source("return", scope="code", names_only=True, limit=500)
        self.assertEqual(again["matches"], whole["matches"])

    def test_a_request_cancelled_before_it_starts_is_dropped(self):
        for encode in (self.line, self.frame):
            server = self.server()
            ran = []
            server.dispatch_tool = lambda name, arguments: ran.append(arguments) or {"ok": True}
            data = b"".join(encode(m) for m in (
                self.request(1), self.request("1"), self.cancel("1"), self.cancel(7),
                {"jsonrpc": "2.0", "id": 3, "method": "ping"},
            ))
            answers = self.serve(server, data)
            # request 1 is being run when the cancellation of "1" is read:
            # another id, so 1 is answered and "1" never runs
            self.assertEqual([a["id"] for a in answers], [1, 3])
            self.assertEqual(len(ran), 1)

    def test_a_cancellation_of_a_finished_or_unknown_request_changes_nothing(self):
        server = self.server()

        def during(write, close):
            def tool(name, arguments):
                # request 1 has been answered when its cancellation comes
                write(self.line(self.cancel(1)) + self.line({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
                close()
                return {"ok": True}

            server.dispatch_tool = tool

        data = b"".join(self.line(m) for m in (
            {"jsonrpc": "2.0", "id": 1, "method": "ping"}, self.cancel(99), self.request(2),
        ))
        self.assertEqual([a["id"] for a in self.serve(server, data, during)], [1, 2, 3])

    def test_progress_is_reported_to_a_client_that_asked(self):
        import io

        from droidasc import mcp_server as ms

        clock = iter(range(0, 10 ** 6, 2))
        for meta, expected in (({"progressToken": "tok-1"}, True), (None, False)):
            server = self.server()
            out = io.BytesIO()
            with mock.patch.object(ms.time, "monotonic", lambda: next(clock)):
                server.serve_stdio(io.BytesIO(self.line(self.request(5, meta=meta))), out)
            messages = [json.loads(line) for line in out.getvalue().splitlines()]
            progress = [m["params"] for m in messages if m.get("method") == "notifications/progress"]
            self.assertEqual(messages[-1]["id"], 5)
            result = json.loads(messages[-1]["result"]["content"][0]["text"])
            self.assertTrue(result["total_is_exact"])
            if not expected:
                self.assertEqual(progress, [])
                continue
            self.assertGreater(len(progress), 2)
            self.assertEqual({p["progressToken"] for p in progress}, {"tok-1"})
            self.assertEqual({p["total"] for p in progress}, {result["candidate_classes"]})
            done = [p["progress"] for p in progress]
            self.assertEqual(done, sorted(set(done)))

    def test_a_line_that_is_not_json_is_answered_and_the_server_goes_on(self):
        server = self.server()
        answers = self.serve(server, b"{not json\n" + self.line({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
        self.assertEqual(answers[0]["error"]["code"], -32700)
        self.assertIsNone(answers[0]["id"])
        self.assertEqual(answers[1], {"jsonrpc": "2.0", "id": 2, "result": {}})

    def test_messages_arrive_whole_however_they_are_cut(self):
        from droidasc.mcp_server import _Inbox

        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        data = self.frame(ping) + self.line(ping) + self.frame(ping).replace(b"\r\n", b"\n") + self.frame(ping)
        for size in (1, 7, len(data)):
            read_end, write_end = os.pipe()
            with os.fdopen(read_end, "rb", buffering=0) as stream:
                inbox, got = _Inbox(stream), []
                for start in range(0, len(data), size):
                    os.write(write_end, data[start : start + size])
                    inbox.poll()
                    got += inbox.waiting
                    del inbox.waiting[:]
                os.close(write_end)
                self.assertIsNone(inbox.next())
            self.assertEqual(got, [(ping, True), (ping, False), (ping, True), (ping, True)], size)


_SLOW_SERVER = """
import sys, time, os
from droidasc import mcp_server as ms
one = ms.AgentSession._scan_class
def slow(self, scan, idx):
    time.sleep(0.2)
    with open(os.environ["SCAN_PIDS"], "a") as log:
        log.write("%d\\n" % os.getpid())
    return one(self, scan, idx)
ms.AgentSession._scan_class = slow
ms.StdioMcpServer(ms.AgentSession(sys.argv[1], threads=int(sys.argv[2]))).serve_stdio()
"""


@unittest.skipIf(os.name == "nt", "worker processes are forks, and the server polls its input with select()")
class ParallelScanTests(AuditFixTestCase):
    """A code search the prefilter leaves alone went whole to export.grep:
    Clash, `Content-Length`, max_seconds=3 answered after 7.5 s (44 s on a
    slower host with --threads 2), could not be cancelled, reported no
    progress, and a search stopped by `limit` said scanned_classes: 0.

    The server is a process of its own here, as in use: its workers are
    forks, which a test runner with threads or Tk loaded may not make.
    Every class takes 0.2 s more than it needs (54 classes: 11 s for one
    process, 5.5 s for two)."""

    PATTERN = {"scope": "code", "names_only": True, "limit": 500}

    def start(self, threads=2):
        import selectors

        self.pids = self.tmp / "pids"
        self.pids.write_text("")
        self.proc = subprocess.Popen(
            [sys.executable, "-c", _SLOW_SERVER, str(self.apk), str(threads)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=str(ROOT),
            env=dict(os.environ, SCAN_PIDS=str(self.pids), PYTHONPATH=str(ROOT)),
        )
        self.addCleanup(self.stop)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.proc.stdout, selectors.EVENT_READ)
        self.pending = b""

    def stop(self):
        self.selector.close()
        self.proc.stdin.close()
        self.proc.wait(timeout=30)
        self.proc.stdout.close()

    def send(self, message):
        self.proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def search(self, number, token=None, progress=None, **arguments):
        params = {"name": "search_source", "arguments": dict(self.PATTERN, **arguments)}
        if token:
            params["arguments"]["resume_token"] = token
        if progress:
            params["_meta"] = {"progressToken": progress}
        self.send({"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": params})

    def read(self, timeout):
        """The next message of the server, or None if none comes in time."""
        import time

        end = time.monotonic() + timeout
        while b"\n" not in self.pending:
            left = end - time.monotonic()
            if left <= 0 or not self.selector.select(left):
                return None
            data = os.read(self.proc.stdout.fileno(), 1 << 16)
            if not data:
                return None
            self.pending += data
        line, _, self.pending = self.pending.partition(b"\n")
        return json.loads(line)

    def result(self, message):
        return json.loads(message["result"]["content"][0]["text"])

    def worker_pids(self):
        return {int(pid) for pid in self.pids.read_text().split()} - {self.proc.pid}

    def expected(self, pattern):
        got = self.server().session.search_source(pattern, scope="code", names_only=True, limit=500, max_seconds=None)
        self.assertTrue(got["total_is_exact"])
        self.assertTrue(got["prefilter"].startswith("off: "), got["prefilter"])
        self.assertGreater(got["candidate_classes"], 50)
        return [m["class_id"] for m in got["matches"]]

    def test_the_time_limit_holds_and_the_tokens_reach_every_class_once(self):
        import time

        expected = self.expected("return")
        self.assertGreater(len(expected), 3)
        self.start()
        found, token, calls, scanned = [], None, 0, 0
        while True:
            started = time.monotonic()
            self.search(calls + 1, token, pattern="return", max_seconds=0.5)
            got = self.result(self.read(10))
            took = time.monotonic() - started
            calls += 1
            # 0.5 s, and the batches the workers had begun: two of 2
            # classes of 0.2 s, one of which may take a second to decompile
            self.assertLess(took, 0.5 + 2.0, got)
            found += [m["class_id"] for m in got["matches"]]
            if got["total_is_exact"]:
                break
            self.assertEqual(got["stop_reason"], "time_budget_reached")
            self.assertGreater(got["scanned_classes"], scanned)  # (it says how far it is, and it advances)
            self.assertLess(got["scanned_classes"], got["candidate_classes"])
            scanned = got["scanned_classes"]
            token = got["resume_token"]
            self.assertLess(calls, 30)
        self.assertGreater(calls, 2)
        self.assertEqual(found, expected)
        self.assertEqual(got["scanned_classes"], got["candidate_classes"])
        # workers did it, two for each call (the server itself only the first class)
        self.assertGreaterEqual(len(self.worker_pids()), 2)

    def test_a_search_stopped_by_its_limit_says_how_far_it_came(self):
        expected = self.expected("return")
        self.start()
        self.search(1, pattern="return", limit=2, max_seconds=30)
        first = self.result(self.read(10))
        self.assertEqual(first["stop_reason"], "limit_reached")
        self.assertEqual([m["class_id"] for m in first["matches"]], expected[:2])
        self.assertGreater(first["scanned_classes"], 0)
        self.assertLess(first["scanned_classes"], first["candidate_classes"])
        self.search(2, first["resume_token"], pattern="return", max_seconds=30)
        rest = self.result(self.read(10))
        self.assertTrue(rest["total_is_exact"])
        self.assertEqual([m["class_id"] for m in first["matches"] + rest["matches"]], expected)

    def test_it_reports_progress_and_can_be_cancelled(self):
        import time

        expected = self.expected("void")
        self.start()
        self.search(1, progress="p", pattern="void", max_seconds=30)
        progress = []
        started_wait = time.monotonic()
        end = started_wait + 6.0
        while time.monotonic() < end:
            if len(progress) >= 2 or (progress and time.monotonic() - started_wait >= 2.5):
                break
            message = self.read(min(0.5, end - time.monotonic()))
            if message is not None:
                self.assertEqual(message.get("method"), "notifications/progress", message)
                progress.append(message["params"])
        self.assertGreaterEqual(len(progress), 1)
        self.assertEqual({p["progressToken"] for p in progress}, {"p"})
        if len(progress) >= 2:
            self.assertGreater(progress[-1]["progress"], progress[0]["progress"])
        self.assertLess(progress[-1]["progress"], progress[-1]["total"])
        started = time.monotonic()
        self.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
        self.send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        answer = self.read(10)
        while answer is not None and "method" in answer:
            answer = self.read(10)
        self.assertEqual(answer, {"jsonrpc": "2.0", "id": 2, "result": {}})  # (and nothing for id 1)
        self.assertLess(time.monotonic() - started, 5.0)
        # what was scanned is kept, and the same search ends where a whole one does
        self.search(3, pattern="void", max_seconds=30)
        rest = self.result(self.read(10))
        self.assertTrue(rest["total_is_exact"])
        self.assertEqual([m["class_id"] for m in rest["matches"]], expected)
        self.assertGreaterEqual(len(self.worker_pids()), 2)

    def test_one_thread_keeps_to_the_limit_too(self):
        import time

        self.start(threads=1)
        started = time.monotonic()
        self.search(1, pattern="return", max_seconds=0.5)
        got = self.result(self.read(10))
        self.assertLess(time.monotonic() - started, 0.5 + 2.0)
        self.assertEqual(got["stop_reason"], "time_budget_reached")
        self.assertGreater(got["scanned_classes"], 0)
        started = time.monotonic()
        self.search(2, got["resume_token"], pattern="return", max_seconds=0.5)
        more = self.result(self.read(10))
        self.assertLess(time.monotonic() - started, 0.5 + 2.0)
        self.assertGreater(more["scanned_classes"], got["scanned_classes"])
        self.assertEqual(self.worker_pids(), set())


if __name__ == "__main__":
    unittest.main()
