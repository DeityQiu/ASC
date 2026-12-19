"""Tests for Droid ASC headless stdio MCP server and structured --json CLI interface."""

import builtins
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DEX = ROOT / "tests" / "corpus" / "corpus.dex"


class McpAndJsonTests(unittest.TestCase):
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
            zf.writestr("assets/config.json", '{"env":"prod"}\n')

    def tearDown(self):
        self._env_patch.stop()
        self._tmp.cleanup()

    def test_mcp_stdio_single_copy_budget_and_framing(self):
        from droidasc.mcp_server import AgentSession, StdioMcpServer

        session = AgentSession(str(self.apk), threads=2)
        server = StdioMcpServer(session)

        req1 = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            }
        ).encode("utf-8")
        notif = json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            }
        ).encode("utf-8")
        req2 = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
            }
        ).encode("utf-8")
        req3 = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "resources/read",
                "params": {"uri": "droidasc://guide/asc-comments"},
            }
        ).encode("utf-8")

        in_buf = io.BytesIO(
            f"Content-Length: {len(req1)}\r\n\r\n".encode("ascii")
            + req1
            + f"Content-Length: {len(notif)}\r\n\r\n".encode("ascii")
            + notif
            + f"Content-Length: {len(req2)}\r\n\r\n".encode("ascii")
            + req2
            + f"Content-Length: {len(req3)}\r\n\r\n".encode("ascii")
            + req3
        )
        out_buf = io.BytesIO()
        server.serve_stdio(in_buf, out_buf)

        responses = []
        raw_frames = []
        stream = io.BytesIO(out_buf.getvalue())
        while True:
            hdr = stream.readline()
            if not hdr:
                break
            if hdr.lower().startswith(b"content-length:"):
                n = int(hdr.split(b":", 1)[1].strip())
                stream.readline()
                body = stream.read(n)
                raw_frames.append(body)
                responses.append(json.loads(body.decode("utf-8")))

        self.assertEqual([r["id"] for r in responses], [1, 2, 3])
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "droidasc-mcp")
        # Point 8: tools/list full JSON-RPC packet stays <= 6 KB
        self.assertLessEqual(len(raw_frames[1]), 6000)
        tools = responses[1]["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        self.assertEqual(
            tool_names,
            {
                "get_apk_summary",
                "get_package_tree",
                "list_classes",
                "list_methods",
                "list_fields",
                "get_method_source",
                "get_class_source",
                "get_dalvik_bytecode",
                "find_xrefs",
                "get_manifest",
                "get_resources",
                "rename_symbol",
                "set_comment",
                "search_source",
            },
        )
        for t in tools:
            self.assertTrue(t.get("description"), f"Missing description on {t['name']}")
        self.assertIn("ASC", responses[2]["result"]["contents"][0]["text"])

        # Newline-delimited JSON-RPC framing & Point 1 single-copy payload (no structuredContent duplication)
        nl_in = io.BytesIO(
            (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {
                            "name": "list_classes",
                            "arguments": {"prefix": "corpus", "offset": 0, "limit": 2},
                        },
                    }
                )
                + "\n"
                + json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "list_methods",
                            "arguments": {"class_name": "corpus.Basics"},
                        },
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
        nl_out = io.BytesIO()
        server.serve_stdio(nl_in, nl_out)
        lines = [
            json.loads(line)
            for line in nl_out.getvalue().decode("utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(lines), 2)
        for resp in lines:
            self.assertNotIn("structuredContent", resp["result"])
            self.assertEqual(len(resp["result"]["content"]), 1)

        p_cls = json.loads(lines[0]["result"]["content"][0]["text"])
        self.assertEqual(len(p_cls["classes"]), 2)
        self.assertTrue(all(isinstance(c, str) and c.startswith("Lcorpus/") for c in p_cls["classes"]))
        self.assertGreater(p_cls["total"], 2)
        self.assertTrue(p_cls["has_more"])

        p_meths = json.loads(lines[1]["result"]["content"][0]["text"])
        self.assertEqual(p_meths["class_id"], "Lcorpus/Basics;")
        self.assertGreaterEqual(len(p_meths["groups"]), 1)
        g0 = p_meths["groups"][0]
        self.assertEqual(g0["class_id"], "Lcorpus/Basics;")
        first_sig = g0["methods"][0].split(" ", 1)[0]
        first_mid = f"{g0['class_id']}->{first_sig}"

        # Single-method retrieval, exact 1-based line slice match, and truthful clean_unverified tier
        msrc = session.get_method_source(target=first_mid)
        self.assertEqual(msrc["matched_count"], 1)
        m0 = msrc["matches"][0]
        self.assertEqual(m0["confidence"], {"fidelity": "clean_unverified"})
        self.assertNotIn("callees", m0)
        self.assertNotIn("fields", m0)
        self.assertNotIn("strings", m0)
        msrc_refs = session.get_method_source(class_name="corpus.Basics", method="concat", include_refs=True)
        self.assertTrue(any(k in msrc_refs["matches"][0] for k in ("callees", "fields", "strings")))
        csrc = session.get_class_source(
            "Lcorpus/Basics;", start_line=m0["start_line"], max_lines=m0["line_count"]
        )
        self.assertNotIn("methods", csrc)
        self.assertNotIn("groups", csrc)
        self.assertEqual(csrc["source"].splitlines(), m0["source"].splitlines())

    def test_grouped_list_methods_pagination_verbose_and_closest_error(self):
        from droidasc.mcp_server import AgentSession

        session = AgentSession(str(self.apk), threads=2)
        # Basics has inner enum Color (`Lcorpus/Basics$Color;`): verify outer-first grouping by class_id
        lm = session.list_methods("corpus.Basics")
        cids = [g["class_id"] for g in lm["groups"]]
        self.assertEqual(cids[0], "Lcorpus/Basics;")
        if len(cids) > 1:
            self.assertTrue(all(g.get("nested") in ("inner", "lambda") for g in lm["groups"][1:]))

        # Pagination (offset/limit) & include_nested=False
        p1 = session.list_methods("corpus.Basics", offset=0, limit=2)
        p2 = session.list_methods("corpus.Basics", offset=2, limit=2)
        self.assertTrue(p1["has_more"])
        self.assertEqual(p1["next_offset"], 2)
        m_p1 = [m for g in p1["groups"] for m in g["methods"]]
        m_p2 = [m for g in p2["groups"] for m in g["methods"]]
        self.assertEqual(len(m_p1), 2)
        self.assertNotEqual(m_p1, m_p2)

        outer_only = session.list_methods("corpus.Basics", include_nested=False)
        self.assertEqual([g["class_id"] for g in outer_only["groups"]], ["Lcorpus/Basics;"])

        # verbose=True returns expanded dictionaries with full method_id & 12-field confidence
        v_lm = session.list_methods("corpus.Basics", limit=2, verbose=True)
        vm0 = v_lm["groups"][0]["methods"][0]
        self.assertIn("method_id", vm0)
        self.assertIn("decompiled_cleanly", vm0["confidence"])

        # Point 4: missing method suggests <= 5 closest candidates + list_methods hint
        with self.assertRaises(ValueError) as ctx:
            session.get_method_source(class_name="corpus.Basics", method="conct")
        msg = str(ctx.exception)
        self.assertIn("list_methods", msg)
        self.assertIn("Lcorpus/Basics;->concat(", msg)
        # Ensure at most 5 candidates are listed
        cand_part = msg.split("Closest candidates: [", 1)[1].split("].", 1)[0]
        cands = [x.strip() for x in cand_part.split(",") if x.strip()]
        self.assertLessEqual(len(cands), 5)

    def test_search_source_early_stop_pagination_and_cache(self):
        from droidasc.mcp_server import AgentSession

        session = AgentSession(str(self.apk), threads=1)
        # Limit=1 stops immediately without scanning all classes in corpus.dex
        r1 = session.search_source("public", scope="code", prefix="corpus", limit=1)
        self.assertEqual(len(r1["matches"]), 1)
        self.assertTrue(r1["stopped_early"])
        self.assertEqual(r1["stop_reason"], "limit_reached")
        self.assertLess(r1["scanned_classes"], r1["candidate_classes"])
        self.assertFalse(r1["cached"])

        # Repeat identical query hits session cache without scanning further classes
        r1_cached = session.search_source("public", scope="code", prefix="corpus", limit=1)
        self.assertTrue(r1_cached["cached"])
        self.assertEqual(r1_cached["matches"], r1["matches"])
        self.assertEqual(r1_cached["scanned_classes"], r1["scanned_classes"])

        # Next page (offset=1, limit=1) resumes from cached cursor
        r2 = session.search_source("public", scope="code", prefix="corpus", offset=1, limit=1)
        self.assertEqual(len(r2["matches"]), 1)
        self.assertNotEqual(r2["matches"][0]["class_id"], r1["matches"][0]["class_id"])

    def test_verify_compile_graceful_unavailable_reasons(self):
        from droidasc.mcp_server import AgentSession, _find_javac

        session = AgentSession(str(self.apk), threads=1)

        # 1. Missing javac -> status='unavailable' + explicit compile_unavailable_reason (no exception)
        with mock.patch("droidasc.mcp_server._find_javac", return_value=None):
            res_no_javac = session.get_method_source(
                class_name="corpus.Basics", method="concat", verify_compile=True
            )
        conf1 = res_no_javac["matches"][0]["confidence"]
        self.assertEqual(conf1["compile_status"], "unavailable")
        self.assertIn("javac not found", conf1["compile_unavailable_reason"])
        self.assertEqual(conf1["gate_status"], "unavailable")

        if not _find_javac():
            return

        # 2. Simulate pip-installed package where `tests.*` harness is absent:
        #    `droidasc.gates` is bundled in the wheel, so all 15 gates run and promote fidelity -> 'verified'!
        real_import = builtins.__import__

        def block_tests_import(name, *args, **kwargs):
            if name == "tests" or name.startswith("tests."):
                raise ImportError("No module named 'tests'")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=block_tests_import):
            res_pip = session.get_method_source(
                class_name="corpus.Basics", method="concat", verify_compile=True
            )
        conf_pip = res_pip["matches"][0]["confidence"]
        self.assertEqual(conf_pip["compile_status"], "compiled_ok")
        self.assertEqual(conf_pip["gate_status"], "verified_zero_shifts")
        self.assertIs(conf_pip["has_gate_shifts"], False)
        self.assertEqual(conf_pip["fidelity"], "verified")

        # 3. Simulate Android class when android.jar (ASC_CLASSPATH / ANDROID_HOME) is missing
        with mock.patch("droidasc.mcp_server._find_android_classpath", return_value=""), mock.patch(
            "builtins.__import__", side_effect=block_tests_import
        ):
            from droidasc.mcp_server import _verify_java_compile

            c_no_sdk = _verify_java_compile(
                "package demo;\nimport android.os.Bundle;\npublic class Act { public void f(Bundle b) {} }\n",
                apk_path=str(self.apk),
            )
        self.assertEqual(c_no_sdk["status"], "unavailable")
        self.assertEqual(c_no_sdk["syntax_status"], "syntax_ok")
        self.assertIn("android.jar", c_no_sdk["compile_unavailable_reason"])

    def test_rename_comment_persistence_stable_dex_ids_and_export(self):
        from droidasc.mcp_server import AgentSession

        # Session 1: rename class, method, and field + attach comment
        s1 = AgentSession(str(self.apk), threads=2)
        orig_mid = "Lcorpus/Basics;->concat(ILjava/lang/String;J)Ljava/lang/String;"
        fields1 = s1.list_fields("Lcorpus/Basics;")["fields"]
        orig_fid = fields1[0]["field_id"]

        r_cls = s1.rename_symbol("Lcorpus/Basics;", "corpus.RenamedBasics")
        self.assertTrue(os.path.isfile(str(self.apk) + ".asc.json"))
        self.assertEqual(r_cls["canonical_id"], "Lcorpus/Basics;")

        # Subsequent rename/comment even via renamed class alias resolves to raw DEX canonical_id!
        r_m = s1.rename_symbol(
            "corpus.RenamedBasics->concat(ILjava/lang/String;J)Ljava/lang/String;",
            "joinStrings",
        )
        self.assertEqual(r_m["canonical_id"], orig_mid)
        s1.rename_symbol(orig_fid, "renamedFieldSlot")
        r_c = s1.set_comment("corpus.RenamedBasics->concat(ILjava/lang/String;J)Ljava/lang/String;", "persisted audit note")
        self.assertEqual(r_c["canonical_id"], orig_mid)

        # Session 2 (fresh process/session state): verify persistence & immutable raw DEX IDs
        s2 = AgentSession(str(self.apk), threads=2)
        ms2 = s2.get_method_source(class_name="corpus.RenamedBasics", method="joinStrings")
        self.assertEqual(ms2["class_id"], "Lcorpus/Basics;")
        m0 = ms2["matches"][0]
        self.assertEqual(m0["method_id"], orig_mid)
        self.assertEqual(m0["java_name"], "joinStrings")
        self.assertIn("joinStrings(", m0["source"])
        self.assertIn("// persisted audit note", m0["source"])

        lm2 = s2.list_methods("Lcorpus/Basics;")
        self.assertEqual(lm2["groups"][0]["class_id"], "Lcorpus/Basics;")
        self.assertEqual(lm2["groups"][0]["java_name"], "corpus.RenamedBasics")
        self.assertTrue(
            any(
                line.startswith("concat(ILjava/lang/String;J)Ljava/lang/String;")
                and "java_name=joinStrings" in line
                for line in lm2["groups"][0]["methods"]
            )
        )

        # Verify `droidasc export` writes renamed file & renamed symbols/comments
        export_dir = self.tmp / "exported"
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "main.py"),
                "export",
                str(self.apk),
                "-o",
                str(export_dir),
                "--no-res",
                "--prefix",
                "corpus",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        exported_java = export_dir / "sources" / "corpus" / "RenamedBasics.java"
        self.assertTrue(exported_java.is_file())
        java_txt = exported_java.read_text(encoding="utf-8")
        self.assertIn("class RenamedBasics", java_txt)
        self.assertIn("joinStrings(", java_txt)
        self.assertIn("renamedFieldSlot", java_txt)
        self.assertIn("// persisted audit note", java_txt)

    def test_package_tree_fields_dalvik_resources_xrefs_and_cli_json(self):
        from droidasc.mcp_server import AgentSession

        session = AgentSession(str(self.apk), threads=2)
        pkgs = session.get_package_tree()
        self.assertEqual(pkgs["packages"][0]["package"], "corpus")
        self.assertNotIn("is_likely_library", pkgs["packages"][0])

        enum_methods = session.list_methods("corpus.Basics.Color")
        self.assertEqual(enum_methods["class_id"], "Lcorpus/Basics$Color;")

        dalvik = session.get_dalvik_bytecode(class_name="corpus.Basics", method="concat")
        self.assertEqual(dalvik["method_count"], 1)
        self.assertTrue(dalvik["methods"][0]["instructions"][0].startswith("0000:"))

        res_files = session.get_resources(list_files=True)
        self.assertIn("assets/config.json", res_files["files"])
        cfg_file = session.get_resources(file_path="assets/config.json")
        self.assertIn('"env":"prod"', cfg_file["content"])

        m_hits = session.search_source("concat", scope="method")
        self.assertTrue(
            any(h["member_id"].startswith("Lcorpus/Basics;->concat(") for h in m_hits["matches"])
        )

        xrefs = session.find_xrefs(
            find_type="type",
            value="java/lang/StringBuilder",
            limit=5,
            include_source_lines=True,
        )
        self.assertGreater(xrefs["total"], 0)
        self.assertNotIn("owner_class_id", xrefs["results"][0])
        self.assertTrue(any(r.get("line") is not None and r["line"] >= 1 for r in xrefs["results"]))

        # CLI --json checks & stdio subprocess
        r1 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "main.py"),
                "listclass",
                str(self.apk),
                "--prefix",
                "corpus",
                "--limit",
                "2",
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        d1 = json.loads(r1.stdout)
        self.assertEqual(len(d1["classes"]), 2)
        self.assertTrue(d1["has_more"])

        mcp_req = (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "get_apk_summary", "arguments": {}},
                }
            )
            + "\n"
        )
        r5 = subprocess.run(
            [sys.executable, str(ROOT / "main.py"), "mcp", str(self.apk)],
            cwd=ROOT,
            input=mcp_req,
            capture_output=True,
            text=True,
            check=True,
        )
        d5 = json.loads(r5.stdout.strip())
        self.assertEqual(d5["id"], 1)
        self.assertNotIn("structuredContent", d5["result"])
        self.assertGreater(json.loads(d5["result"]["content"][0]["text"])["total_classes"], 2)

    def test_omitted_bridges_and_live_gate_confidence(self):
        import struct
        from droidasc.mcp_server import AgentSession, _find_javac
        from tests.test_corpus import _build_custom_dex

        session = AgentSession(str(self.apk), threads=2)
        res = session.get_method_source(
            class_name="corpus.Basics", method="concat", verify_compile=True
        )
        m0 = res["matches"][0]
        if _find_javac():
            self.assertEqual(m0["confidence"]["compile_status"], "compiled_ok")
            self.assertEqual(m0["confidence"]["gate_status"], "verified_zero_shifts")
            self.assertIs(m0["confidence"]["has_gate_shifts"], False)

        def sup_init(c):
            m = c["m"][(b"Ljava/lang/Object;", b"<init>", b"V", ())]
            return struct.pack("<BBHH", 0x70, 0x10, m, 0x0000) + b"\x0e\x00"

        def ret_7(_c):
            return b"\x12\x70\x0f\x00"

        def compat_bridge(c):
            m_itf = c["m"][(b"Lpkg/Itf;", b"m", b"I", ())]
            return (
                struct.pack("<BBHH", 0x6F, 0x10, m_itf, 0x0000)
                + b"\x0a\x00"
                + b"\x0f\x00"
            )

        bridge_dex = _build_custom_dex(
            [
                {
                    "desc": b"Lpkg/Itf;",
                    "access": 0x0601,
                    "super": b"Ljava/lang/Object;",
                    "virtuals": [(b"m", b"I", (), 0x0001, (1, 1, 0, ret_7))],
                },
                {
                    "desc": b"Lpkg/Base;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "interfaces": [b"Lpkg/Itf;"],
                    "directs": [(b"<init>", b"V", (), 0x10001, (1, 1, 1, sup_init))],
                },
                {
                    "desc": b"Lpkg/Sub;",
                    "access": 0x0001,
                    "super": b"Lpkg/Base;",
                    "interfaces": [b"Lpkg/Itf;"],
                    "directs": [(b"<init>", b"V", (), 0x10001, (1, 1, 1, sup_init))],
                    "virtuals": [(b"m", b"I", (), 0x1041, (1, 1, 1, compat_bridge))],
                },
            ],
            extra_methods=[(b"Ljava/lang/Object;", b"<init>", b"V", ())],
        )
        bridge_apk = self.tmp / "bridge.apk"
        with zipfile.ZipFile(bridge_apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", bridge_dex)

        bsess = AgentSession(str(bridge_apk), threads=1)
        sub_cls = bsess.get_class_source("Lpkg/Sub;")
        self.assertNotIn("Itf.super.m", sub_cls["source"])

        # Compact list_methods shows omitted bridge & forwards_to in 1-line summary
        lm_compact = bsess.list_methods("Lpkg/Sub;")
        self.assertEqual(lm_compact["omitted_method_count"], 1)
        self.assertTrue(
            any("m()I [omitted:redundant_default_interface_bridge" in s and "->Lpkg/Itf;->m()I" in s for s in lm_compact["groups"][0]["methods"])
        )

        # verbose=True returns expanded omitted bridge dict
        lm = bsess.list_methods("Lpkg/Sub;", verbose=True)
        omitted = [m for m in lm["groups"][0]["methods"] if m["omitted_in_source"]]
        self.assertEqual(len(omitted), 1)
        self.assertEqual(omitted[0]["method_id"], "Lpkg/Sub;->m()I")
        self.assertEqual(omitted[0]["forwards_to"], "Lpkg/Itf;->m()I")

        bm = bsess.get_method_source(target="Lpkg/Sub;->m()I")["matches"][0]
        self.assertTrue(bm["omitted_in_source"])
        self.assertEqual(bm["forwards_to"], "Lpkg/Itf;->m()I")

    def test_clinit_if_true_marker_reported_in_mcp_asc_markers(self):
        import struct
        from droidasc.mcp_server import AgentSession
        try:
            from tests.test_corpus import _build_custom_dex
        except ImportError:
            from test_corpus import _build_custom_dex

        def clinit_throw(c):
            t_err = c["t"][b"Ljava/lang/NoClassDefFoundError;"]
            m_init = c["m"][(b"Ljava/lang/NoClassDefFoundError;", b"<init>", b"V", ())]
            return (
                struct.pack("<BBH", 0x22, 0x00, t_err)
                + struct.pack("<BBHH", 0x70, 0x10, m_init, 0x0000)
                + b"\x27\x00"
            )

        stub_dex = _build_custom_dex(
            [
                {
                    "desc": b"Lpkg/ApiOutline;",
                    "access": 0x0011,
                    "super": b"Ljava/lang/Object;",
                    "directs": [(b"<clinit>", b"V", (), 0x10008, (1, 0, 1, clinit_throw))],
                }
            ],
            extra_methods=[(b"Ljava/lang/NoClassDefFoundError;", b"<init>", b"V", ())],
        )
        stub_apk = self.tmp / "outline.apk"
        with zipfile.ZipFile(stub_apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", stub_dex)

        osess = AgentSession(str(stub_apk), threads=1)
        m_info = osess.get_method_source(target="Lpkg/ApiOutline;-><clinit>()V")["matches"][0]
        expected_marker = "// ASC: unconditional <clinit> throw wrapped for javac (JLS 14.21)"
        self.assertIn(expected_marker, m_info["source"])
        self.assertTrue(m_info["confidence"].get("has_asc_synthetic"))
        self.assertIn(expected_marker, m_info["confidence"].get("asc_markers", []))

    def test_omitted_final_field_emits_asc_marker_and_list_fields_preserves_final(self):
        """Omitted ACC_FINAL emits // ASC: comment + /* final */ in source while list_fields keeps final."""
        import struct
        from droidasc.mcp_server import AgentSession
        try:
            from tests.test_corpus import _build_custom_dex
        except ImportError:
            from test_corpus import _build_custom_dex

        # Constructor has early return on p1 == 0 before assigning `final int count`
        def init_early_ret(c):
            m_obj_init = c["m"][(b"Ljava/lang/Object;", b"<init>", b"V", ())]
            f_cnt = c["f"][(b"Lpkg/FinalGap;", b"count", b"I")]
            return (
                struct.pack("<BBHH", 0x70, 0x10, m_obj_init, 0x0000)
                + struct.pack("<BBh", 0x39, 0x01, 3)  # if-nez p1, +3 -> iput
                + b"\x0e\x00"  # return-void before assigning count!
                + struct.pack("<BBH", 0x59, 0x01, f_cnt)  # iput p1, p0, count
                + b"\x0e\x00"
            )

        fg_dex = _build_custom_dex(
            [
                {
                    "desc": b"Lpkg/FinalGap;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "ifields": [(b"count", b"I", 0x0011)],  # ACC_PUBLIC | ACC_FINAL
                    "directs": [(b"<init>", b"V", (b"I",), 0x10001, (2, 2, 1, init_early_ret))],
                }
            ],
            extra_methods=[(b"Ljava/lang/Object;", b"<init>", b"V", ())],
        )
        fg_apk = self.tmp / "final_gap.apk"
        with zipfile.ZipFile(fg_apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", fg_dex)

        fsess = AgentSession(str(fg_apk), threads=1)
        cls_res = fsess.get_class_source("Lpkg/FinalGap;")
        marker = "// ASC: DEX ACC_FINAL omitted for javac definite-assignment"
        self.assertIn(marker, cls_res["source"])
        self.assertIn("/* final */ public int count;", cls_res["source"])
        self.assertTrue(cls_res["confidence"].get("has_asc_synthetic"))
        self.assertIn(marker, cls_res["confidence"].get("asc_markers", []))

        fields_compact = fsess.list_fields("Lpkg/FinalGap;")
        self.assertEqual(len(fields_compact["fields"]), 1)
        self.assertIn("final", fields_compact["fields"][0]["access"].split())
        fields_verbose = fsess.list_fields("Lpkg/FinalGap;", verbose=True)
        self.assertIn("final", fields_verbose["fields"][0]["access"].split())

    def test_l_prefixed_package_name_normalization_in_mcp_and_cli(self):
        """Packages/classes starting with capital L (e.g. L2.k) normalize to LL2/k;, not L2/k;."""
        from droidasc.cli import _format_class_name
        from droidasc.mcp_server import AgentSession, _format_class_descriptor
        try:
            from tests.test_corpus import _build_custom_dex
        except ImportError:
            from test_corpus import _build_custom_dex

        for fn in (_format_class_descriptor, _format_class_name):
            self.assertEqual(fn("L2.k"), "LL2/k;")
            self.assertEqual(fn("L2/k"), "LL2/k;")
            self.assertEqual(fn("LL2/k;"), "LL2/k;")
            self.assertEqual(fn("LinearLayout"), "LLinearLayout;")
            self.assertEqual(fn("La;"), "La;")
            self.assertEqual(fn("[LL2/k;"), "[LL2/k;")

        l2_dex = _build_custom_dex(
            [
                {
                    "desc": b"LL2/k;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "directs": [(b"ping", b"I", (), 0x0009, (1, 0, 0, lambda _c: b"\x12\x70\x0f\x00"))],
                }
            ]
        )
        l2_apk = self.tmp / "l2_pkg.apk"
        with zipfile.ZipFile(l2_apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", l2_dex)

        lsess = AgentSession(str(l2_apk), threads=1)
        res_dot = lsess.get_class_source("L2.k")
        res_slash = lsess.get_class_source("L2/k")
        self.assertEqual(res_dot["class_id"], "LL2/k;")
        self.assertEqual(res_slash["class_id"], "LL2/k;")
        self.assertIn("return 7;", res_dot["source"])

    def test_phase3c_dalvik_patch_offsets_tries_resource_native_and_mapping_mcp(self):
        """Phase 3C: DEX patch offsets/hex, full tries handlers, resource & native xrefs, import_mapping, arg guards."""
        import struct
        from droidasc.mcp_server import AgentSession, StdioMcpServer
        try:
            from tests.test_corpus import _build_custom_dex
        except ImportError:
            from test_corpus import _build_custom_dex
        from test_resources import _pool, _table, _type

        # 1. Build a custom DEX with:
        #    - a method using const/high16 0x7f010000 (R.string.app_name) + const 0x7f010002 (R.string.greeting)
        #    - a native method check_sig(String, byte[])Z
        def use_res_fn(_c):
            return (
                struct.pack("<BBH", 0x15, 0x00, 0x7F01)  # const/high16 v0, 0x7f010000
                + struct.pack("<BBI", 0x14, 0x01, 0x7F010002)  # const v1, 0x7f010002
                + b"\x90\x00\x00\x01"  # add-int v0, v0, v1
                + b"\x0f\x00"  # return v0
            )

        p3c_dex = _build_custom_dex(
            [
                {
                    "desc": b"Lp3c/a;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "directs": [
                        (b"loadRes", b"I", (), 0x0009, (2, 0, 0, use_res_fn)),
                        (b"check_sig", b"Z", (b"Ljava/lang/String;", b"[B"), 0x0109, None),  # public static native
                    ],
                }
            ]
        )

        # 2. Build a minimal resources.arsc + binary AXML layout referencing @string/greeting (0x7f010002)
        strings_chunk = _type(1, {0: (0, 0x03, 1), 2: (1, 0x03, 0)})
        arsc_bytes = _table(
            ["Hello", "My App"],
            ["string"],
            ["app_name", "greeting"],
            [strings_chunk],
            utf8=True,
        )

        axml_pool = _pool(["TextView", "text"], utf8=False)
        res_map = struct.pack("<HHI", 0x0180, 8, 16) + struct.pack("<II", 0, 0x0101014F)
        # RES_XML_START_ELEMENT_TYPE (0x0102): header=16, line=7, ext(20) + 1 attr(20) => size=56
        attr = struct.pack("<iiiHBBI", -1, 1, -1, 8, 0, 0x01, 0x7F010002)
        start_elem = (
            struct.pack("<HHIII", 0x0102, 16, 56, 7, 0xFFFFFFFF)
            + struct.pack("<iiHHHHHH", -1, 0, 20, 20, 1, 0, 0, 0)
            + attr
        )
        axml_body = axml_pool + res_map + start_elem
        axml_bytes = struct.pack("<HHI", 0x0003, 8, 8 + len(axml_body)) + axml_body

        p3c_apk = self.tmp / "p3c.apk"
        with zipfile.ZipFile(p3c_apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", p3c_dex)
            zf.writestr("resources.arsc", arsc_bytes)
            zf.writestr("res/layout/main.xml", axml_bytes)
            zf.writestr("lib/arm64-v8a/libdemo.so", b"\x7fELF")
            zf.writestr("assets/lines.txt", "line1\nline2\nline3\nline4\n")

        sess = AgentSession(str(p3c_apk), threads=1)
        srv = StdioMcpServer(sess)

        # Summary includes native_libraries
        summary = srv.dispatch_tool("get_apk_summary", {})
        self.assertEqual(summary.get("native_libraries"), {"arm64-v8a": ["libdemo.so"]})

        # Dalvik bytecode patch offsets & raw hex code units match original classes.dex slice
        bc = srv.dispatch_tool(
            "get_dalvik_bytecode",
            {"class_name": "Lp3c/a;", "method": "loadRes", "include_hex": True},
        )
        m_bc = bc["methods"][0]
        self.assertIsNotNone(m_bc["code_item_offset"])
        self.assertEqual(m_bc["insns_offset"], m_bc["code_item_offset"] + 16)
        ins0_off = m_bc["insns_offset"]
        expected_w0 = struct.unpack_from("<H", p3c_dex, ins0_off)[0]
        self.assertTrue(
            m_bc["instructions"][0].startswith(f"[0x{ins0_off:08x}] {expected_w0:04x}"),
            m_bc["instructions"][0],
        )

        # Full tries handler metadata on corpus.dex try/catch methods
        corpus_sess = AgentSession(str(self.apk), threads=1)
        flow_bc = corpus_sess.get_dalvik_bytecode(class_name="corpus.Control")
        all_tries = [tr for m in flow_bc["methods"] for tr in m["tries"]]
        self.assertGreater(len(all_tries), 0)
        self.assertTrue(
            any(tr.get("handlers") or ("catch_all_unit" in tr) for tr in all_tries),
            f"Expected typed handlers or catch_all_unit in {all_tries[:3]}",
        )
        for tr in all_tries:
            self.assertEqual(tr["end_unit"], tr["start_unit"] + tr["unit_count"])
            self.assertIn("handlers", tr)

        # Resource xrefs: const/high16 (0x7f010000) and const + binary XML (R.string.greeting = 0x7f010002)
        rx_hi = srv.dispatch_tool(
            "find_xrefs",
            {"find_type": "resource", "value": "R.string.app_name", "include_source_lines": True},
        )
        self.assertEqual(rx_hi["total"], 1)
        self.assertEqual(rx_hi["results"][0]["owner"], "Lp3c/a;->loadRes()I")
        self.assertIn("app_name", rx_hi["results"][0].get("line_text", ""))

        rx_both = srv.dispatch_tool(
            "find_xrefs",
            {"find_type": "resource", "value": "0x7f010002"},
        )
        self.assertEqual(rx_both["total"], 2)
        kinds = {r["kind"] for r in rx_both["results"]}
        self.assertEqual(kinds, {"dex_method", "xml"})

        # Native JNI method enumeration & standard JNI mangled export symbols
        nx = srv.dispatch_tool("find_xrefs", {"find_type": "native"})
        self.assertEqual(nx["total"], 1)
        nhit = nx["results"][0]
        self.assertEqual(nhit["method_id"], "Lp3c/a;->check_sig(Ljava/lang/String;[B)Z")
        self.assertEqual(nhit["jni_short_symbol"], "Java_p3c_a_check_1sig")
        # one native method of that name: the short symbol is the exported one,
        # the long form is a `verbose` detail
        self.assertEqual(set(nhit), {"dex_entry", "method_id", "access", "jni_short_symbol"})
        nhit_v = srv.dispatch_tool("find_xrefs", {"find_type": "native", "verbose": True})["results"][0]
        self.assertEqual(nhit_v["owner"], nhit["method_id"])
        self.assertEqual(
            nhit_v["jni_long_symbol"],
            "Java_p3c_a_check_1sig__Ljava_lang_String_2_3B",
        )

        # Compact list_methods tags [native] modifier without reading class source
        lm_nat = srv.dispatch_tool("list_methods", {"class_name": "Lp3c/a;"})
        self.assertTrue(
            any("check_sig(Ljava/lang/String;[B)Z" in s and "[native]" in s for s in lm_nat["groups"][0]["methods"]),
            lm_nat["groups"][0]["methods"],
        )

        # Paginated get_dalvik_bytecode (offset/limit)
        bc_p1 = srv.dispatch_tool(
            "get_dalvik_bytecode",
            {"class_name": "Lp3c/a;", "method": "loadRes", "offset": 0, "limit": 2},
        )
        m_p1 = bc_p1["methods"][0]
        self.assertEqual(m_p1["instruction_count"], 4)
        self.assertEqual(m_p1["returned_instructions"], 2)
        self.assertTrue(m_p1["has_more"])
        self.assertEqual(m_p1["next_offset"], 2)
        bc_p2 = srv.dispatch_tool(
            "get_dalvik_bytecode",
            {"class_name": "Lp3c/a;", "method": "loadRes", "offset": 2, "limit": 2},
        )
        m_p2 = bc_p2["methods"][0]
        self.assertEqual(m_p2["returned_instructions"], 2)
        self.assertFalse(m_p2["has_more"])

        # Paginated get_resources(file_path=..., start_line=2, max_lines=2)
        res_slice = srv.dispatch_tool(
            "get_resources",
            {"file_path": "assets/lines.txt", "start_line": 2, "max_lines": 2},
        )
        self.assertEqual(res_slice["total_lines"], 4)
        self.assertEqual(res_slice["start_line"], 2)
        self.assertEqual(res_slice["end_line"], 3)
        self.assertTrue(res_slice["has_more"])
        self.assertEqual(res_slice["content"], "line2\nline3\n")

        # Dynamic ProGuard/R8 mapping.txt import over MCP rename_symbol(import_mapping=...)
        map_file = self.tmp / "p3c.mapping"
        map_file.write_text(
            "com.demo.NativeAuth -> p3c.a:\n"
            "    int loadResources() -> loadRes\n",
            encoding="utf-8",
        )
        imp_res = srv.dispatch_tool("rename_symbol", {"import_mapping": str(map_file)})
        self.assertEqual(imp_res["classes"], 1)
        self.assertEqual(imp_res["methods"], 1)
        src_after = srv.dispatch_tool("get_class_source", {"class_name": "Lp3c/a;"})
        self.assertIn("class NativeAuth", src_after["source"])
        self.assertIn("loadResources()", src_after["source"])

        # Argument guards: unknown parameter names & empty string value rejected cleanly
        with self.assertRaises(ValueError):
            srv.dispatch_tool("find_xrefs", {"find_type": "string", "target": "oops"})
        with self.assertRaises(ValueError):
            srv.dispatch_tool("find_xrefs", {"find_type": "string", "value": ""})

        # CLI subprocess checks for --dalvik --hex and findrefs resource/native --json
        cli_hex = subprocess.run(
            [
                sys.executable,
                "-m",
                "droidasc.cli",
                "getclass",
                str(p3c_apk),
                "Lp3c/a;",
                "--method",
                "loadRes",
                "--dalvik",
                "--hex",
                "--json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        cli_hex_obj = json.loads(cli_hex.stdout)
        self.assertEqual(cli_hex_obj["methods"][0]["insns_offset"], ins0_off)

        cli_nat = subprocess.run(
            [
                sys.executable,
                "-m",
                "droidasc.cli",
                "findrefs",
                str(p3c_apk),
                "native",
                "--json",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(json.loads(cli_nat.stdout)["total"], 1)

    def test_tiered_fidelity_disk_cache_promotion_and_method_slicing_byte_budget(self):
        """Tiered fidelity ('clean_unverified' -> 'verified' + disk_cache), method slicing/match/outline, and class max_bytes."""
        import struct
        from droidasc.mcp_server import AgentSession, StdioMcpServer, _find_javac
        try:
            from tests.test_corpus import _build_custom_dex
        except ImportError:
            from test_corpus import _build_custom_dex

        s1 = AgentSession(str(self.apk), threads=1)
        m_unv = s1.get_method_source(class_name="corpus.Basics", method="concat")["matches"][0]
        self.assertEqual(m_unv["confidence"], {"fidelity": "clean_unverified"})

        if _find_javac():
            m_ver = s1.get_method_source(
                class_name="corpus.Basics", method="concat", verify_compile=True, verbose=True
            )["matches"][0]
            self.assertEqual(m_ver["confidence"]["fidelity"], "verified")
            self.assertEqual(m_ver["confidence"]["gate_status"], "verified_zero_shifts")

            # Verify inner member class `verify_compile=True` compiles via enclosing top-level class
            # and exposes all 16 gates (including Gate 16 `polarity`).
            c_inner = s1.get_class_source("Lcorpus/Basics$Color;", verify_compile=True, verbose=True)
            self.assertEqual(c_inner["confidence"]["compile_status"], "compiled_ok")
            self.assertEqual(c_inner["confidence"]["gate_status"], "verified_zero_shifts")
            self.assertIn("polarity", c_inner["confidence"]["gate_shifts"])
            self.assertEqual(len(c_inner["confidence"]["gate_shifts"]), 17)

            # Fresh session without verify_compile=True promotes clean method automatically via disk_cache (kind='verify'),
            # while whole-class confidence on Basics truthfully preserves its pre-super synthetic marker!
            s2 = AgentSession(str(self.apk), threads=1)
            m_cached = s2.get_method_source(class_name="corpus.Basics", method="concat")["matches"][0]
            self.assertEqual(m_cached["confidence"], {"fidelity": "verified"})
            c_basics = s2.get_class_source("Lcorpus/Basics;")
            self.assertTrue(c_basics["confidence"].get("has_pre_super_statements"))
            self.assertNotEqual(c_basics["confidence"].get("fidelity"), "verified")

        # Build a synthetic APK with a >130-line method + >520-line (<24 KB) medium class
        def make_long_method(c):
            s_boot = c["s"][b"/dev/block/by-name/init_boot"]
            s_cmd = c["s"][b"getprop ro.product.first_api_level"]
            m_len = c["m"][(b"Ljava/lang/String;", b"length", b"I", ())]
            code = bytearray()
            code += struct.pack("<BBH", 0x1A, 0x00, s_boot)
            code += struct.pack("<BBHH", 0x6E, 0x10, m_len, 0x0000)
            code += b"\x0a\x01"  # move-result v1
            for k in range(135):
                # Conditional branch chain forcing >130 structured Java lines: `if (p0 == k) { v1 += k+1; }`
                code += struct.pack("<BBH", 0x13, 0x02, k)  # const/16 v2, k
                code += struct.pack("<BBh", 0x33, 0x23, 4)  # if-ne v3(p0), v2, +4
                code += struct.pack("<BBBB", 0xD8, 0x01, 0x01, (k % 60) + 1)
            code += struct.pack("<BBH", 0x1A, 0x00, s_cmd)
            code += struct.pack("<BBHH", 0x6E, 0x10, m_len, 0x0000)
            code += b"\x0a\x02\xb0\x21\x0f\x01"  # v1 += v2; return v1
            return bytes(code)

        def make_small_method(val):
            return lambda _c: struct.pack("<BBH", 0x13, 0x00, val) + b"\x0f\x00"

        directs = [(b"bigFlow", b"I", (b"I",), 0x0009, (4, 1, 1, make_long_method))]
        for idx in range(55):
            directs.append((f"helper{idx}".encode(), b"I", (), 0x0009, (1, 0, 0, make_small_method(idx + 1))))

        med_dex = _build_custom_dex(
            [
                {
                    "desc": b"Lerg/MediumCls;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "directs": directs,
                    "extra_strings": [
                        b"/dev/block/by-name/init_boot",
                        b"getprop ro.product.first_api_level",
                    ],
                }
            ],
            extra_methods=[(b"Ljava/lang/String;", b"length", b"I", ())],
        )
        med_apk = self.tmp / "med.apk"
        with zipfile.ZipFile(med_apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", med_dex)

        esess = AgentSession(str(med_apk), threads=1)
        esrv = StdioMcpServer(esess)

        # 1. Medium class (>520 lines, <24 KB) returns completely in ONE get_class_source call!
        cls_one = esrv.dispatch_tool("get_class_source", {"class_name": "Lerg/MediumCls;"})
        self.assertGreater(cls_one["total_lines"], 500)
        self.assertLess(cls_one["byte_length"], 24000)
        self.assertFalse(cls_one["has_more"])
        self.assertEqual(cls_one["end_line"], cls_one["total_lines"])
        self.assertEqual(cls_one["confidence"], {"fidelity": "clean_unverified"})
        if _find_javac():
            cls_ver = esrv.dispatch_tool(
                "get_class_source", {"class_name": "Lerg/MediumCls;", "verify_compile": True}
            )
            self.assertEqual(cls_ver["confidence"]["fidelity"], "verified")
            self.assertEqual(
                AgentSession(str(med_apk), threads=1).get_class_source("Lerg/MediumCls;")["confidence"],
                {"fidelity": "verified"},
            )

        # Explicit small max_bytes paginates cleanly on whole-line boundaries
        cls_p1 = esrv.dispatch_tool("get_class_source", {"class_name": "Lerg/MediumCls;", "max_bytes": 1500})
        self.assertTrue(cls_p1["has_more"])
        self.assertLessEqual(cls_p1["byte_length"], 1505)
        self.assertEqual(cls_p1["next_start_line"], cls_p1["end_line"] + 1)

        # 2. >120-line method auto-outlines by default with strings, callees, signature, and hint
        m_out = esrv.dispatch_tool(
            "get_method_source", {"class_name": "Lerg/MediumCls;", "method": "bigFlow"}
        )["matches"][0]
        self.assertTrue(m_out.get("outlined"))
        self.assertGreater(m_out["line_count"], 120)
        self.assertIn("/dev/block/by-name/init_boot", m_out.get("strings", []))
        self.assertIn("getprop ro.product.first_api_level", m_out.get("strings", []))
        self.assertLess(len(m_out["source"]), m_out["byte_length"])

        # 3. `match` snippet search extracts matching hunks with exact class line numbers
        m_snip = esrv.dispatch_tool(
            "get_method_source",
            {
                "class_name": "Lerg/MediumCls;",
                "method": "bigFlow",
                "match": "init_boot|first_api_level",
                "regex": True,
                "context_lines": 2,
            },
        )["matches"][0]
        self.assertTrue(m_snip.get("sliced"))
        self.assertEqual(m_snip["match_count"], 2)
        self.assertIn("init_boot", m_snip["source"])
        self.assertIn("first_api_level", m_snip["source"])

        # 4. `start_line`..`end_line` slice & `full=True` full body override
        m_full = esrv.dispatch_tool(
            "get_method_source",
            {"class_name": "Lerg/MediumCls;", "method": "bigFlow", "full": True},
        )["matches"][0]
        self.assertFalse(m_full.get("outlined", False))
        m_slice = esrv.dispatch_tool(
            "get_method_source",
            {
                "class_name": "Lerg/MediumCls;",
                "method": "bigFlow",
                "start_line": m_full["start_line"],
                "end_line": m_full["start_line"] + 9,
            },
        )["matches"][0]
        self.assertTrue(m_slice.get("sliced"))
        self.assertEqual(len(m_slice["source"].splitlines()), 10)
        self.assertEqual(
            m_slice["source"].splitlines(),
            m_full["source"].splitlines()[:10],
        )

    def test_unstructured_monitors_are_degraded_even_with_a_clean_compile(self):
        from droidasc import mcp_server as ms

        clean = {"status": "compiled_ok", "gate_status": "verified_zero_shifts", "has_gate_shifts": False}
        for snippet in (
            "void f() { // monitor-enter(v0)\n}",
            "synchronized (a) {}\n// ASC: second release in DEX.\n// monitor-exit(a)\n",
            "// ASC: control flow no Java statement can say, written as a state machine\nvoid f() { // monitor-enter(v0)\nasc_rethrow(e); }",
        ):
            for result in (None, clean):
                with self.subTest(snippet=snippet, result=result):
                    info = ms._confidence_of(snippet, result)
                    self.assertEqual(info["fidelity"], "degraded")
                    self.assertNotEqual(info["fidelity"], "verified_synthetic")
                    self.assertTrue(info["has_unstructured_locks"])
                    small = ms._compact_confidence(info, include_fidelity=True)
                    self.assertTrue(small["has_unstructured_locks"])
                    self.assertEqual(small["fidelity"], "degraded")

        for snippet in (
            'return "// monitor-exit(v0)";',
            r'return "embedded \" // monitor-enter(v0)";',
            '/* quoted // monitor-exit(x) */ synchronized (x) {}',
            'synchronized (x) {} // example: // monitor-enter(x)',
        ):
            with self.subTest(snippet=snippet):
                info = ms._confidence_of(snippet, clean)
                self.assertFalse(info["has_unstructured_locks"])
                self.assertEqual(info["fidelity"], "verified")
        synthetic = ms._confidence_of("// ASC: generated local\nsynchronized (x) {}")
        self.assertEqual(synthetic["fidelity"], "synthetic")
        self.assertEqual(ms._compact_confidence(synthetic, include_fidelity=True)["fidelity"], "synthetic")

        # Synthetic constructs that pass javac + all 16 gates are distinguished as `verified_synthetic`;
        # unverified, unavailable-gate, or failing/shifted synthetic outputs are never promoted.
        syn_ver = ms._confidence_of("// ASC: generated local\nsynchronized (x) {}", clean)
        self.assertEqual(syn_ver["fidelity"], "verified_synthetic")
        compact_sv = ms._compact_confidence(syn_ver, include_fidelity=True)
        self.assertEqual(compact_sv.get("fidelity"), "verified_synthetic")
        self.assertTrue(compact_sv.get("has_asc_synthetic"))

        for unverified_res in (
            {"status": "compiled_ok", "gate_status": "unavailable", "has_gate_shifts": None},
            {"status": "unavailable", "gate_status": "not_checked", "has_gate_shifts": None},
        ):
            syn_unv = ms._confidence_of("// ASC: generated local\nsynchronized (x) {}", unverified_res)
            self.assertEqual(syn_unv["fidelity"], "synthetic", unverified_res)

        for bad_res in (
            {"status": "compile_error", "gate_status": "not_checked", "has_gate_shifts": None},
            {"status": "compiled_ok", "gate_status": "shifts_detected", "has_gate_shifts": True},
        ):
            syn_bad = ms._confidence_of("// ASC: generated local\nsynchronized (x) {}", bad_res)
            self.assertEqual(syn_bad["fidelity"], "degraded", bad_res)
            self.assertEqual(ms._compact_confidence(syn_bad, include_fidelity=True)["fidelity"], "degraded")
        failed = ms._confidence_of("// ASC: decompile failed\n// monitor-exit(v0)")
        self.assertEqual(failed["fidelity"], "failed")

    def test_native_constructors_are_degraded_and_not_gate_counted(self):
        import shutil
        import subprocess
        import tempfile
        from droidasc import mcp_server as ms
        from droidasc.asc_client import asc_handler
        from droidasc.gates import invoke_check, expr_check
        from tests.test_corpus import _build_custom_dex

        clean = {"status": "compiled_ok", "gate_status": "verified_zero_shifts", "has_gate_shifts": False}
        placeholder = (
            "/* native */ public Foo(int p1) {\n"
            "    // ASC: DEX ACC_NATIVE constructor; Java forbids native <init>, body is a non-equivalent compile placeholder\n"
            '    throw new java.lang.UnsatisfiedLinkError("native <init>");\n'
            "}\n"
        )
        for res in (None, clean):
            info = ms._confidence_of(placeholder, res)
            self.assertEqual(info["fidelity"], "degraded")
            self.assertNotIn(info["fidelity"], ("verified", "verified_synthetic"))
            self.assertTrue(info["has_native_constructor"])
            compact = ms._compact_confidence(info, include_fidelity=True)
            self.assertTrue(compact["has_native_constructor"])
            self.assertEqual(compact["fidelity"], "degraded")

        # String literal or non-marker text must not trigger has_native_constructor.
        lit_info = ms._confidence_of('String s = "// ASC: DEX ACC_NATIVE constructor";', clean)
        self.assertFalse(lit_info["has_native_constructor"])
        self.assertNotEqual(lit_info["fidelity"], "degraded")

        # End-to-end: decompile ACC_NATIVE <init>, compile with javac, verify gates skip it (compared_methods == 0).
        dex = _build_custom_dex([
            {
                "desc": b"Lpkg/NativeCtorOnly;", "access": 1, "super": b"Ljava/lang/Object;",
                "directs": [
                    (b"<init>", b"V", (b"I",), 0x10101, None),  # ACC_PUBLIC | ACC_NATIVE | ACC_CONSTRUCTOR
                ],
            },
        ])
        h = asc_handler.AscHandler()
        src = h.getclass(dex, "Lpkg/NativeCtorOnly;")
        self.assertIn("body is a non-equivalent compile placeholder", src)
        self.assertEqual(ms._confidence_of(src, clean)["fidelity"], "degraded")
        if shutil.which("javac"):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                dex_path = root / "classes.dex"
                dex_path.write_bytes(dex)
                pkg = root / "pkg"
                pkg.mkdir()
                jf = pkg / "NativeCtorOnly.java"
                jf.write_text(src, encoding="utf-8")
                out_cls = root / "cls"
                out_cls.mkdir()
                rc = subprocess.run(
                    ["javac", "-J-Duser.language=en", "-d", str(out_cls), str(jf)],
                    capture_output=True, text=True,
                )
                self.assertEqual(rc.returncode, 0, f"{rc.stderr}\n{src}")
                model = invoke_check._load_dex_model(str(dex_path), "all")
                inv = invoke_check.compare_invokes(model, out_cls)
                exp = expr_check.compare_expr_and_scopes(model, out_cls)
                self.assertEqual(inv["stats"]["compared_methods"], 0)
                self.assertEqual(exp["stats"]["compared_methods"], 0)

    def test_verify_cache_schema_bump_invalidates_pre_upgrade_entries(self):
        import hashlib
        from droidasc import mcp_server as ms
        from droidasc.asc_client import disk_cache

        with tempfile.TemporaryDirectory() as tmp:
            old_env = os.environ.get("DROIDASC_CACHE_DIR")
            os.environ["DROIDASC_CACHE_DIR"] = tmp
            try:
                sess = ms.AgentSession.__new__(ms.AgentSession)
                sess._apk_verify_digest = lambda: "deadbeef1234"
                sess._top_verifiable_info = lambda info: info
                src = "// ASC: generated local\npublic class C { void f() {} }"
                info = {"class_id": "LC;", "source": src}
                src_sha = hashlib.sha256(src.encode("utf-8")).hexdigest()[:32]
                legacy_key = disk_cache.make_key("verify", ["g16", "deadbeef1234", "LC;", src_sha])
                new_key = sess._verify_cache_key(info)
                self.assertNotEqual(legacy_key, new_key)
                # Write a legacy pre-upgrade cache entry carrying stale `"fidelity": "synthetic"`.
                disk_cache.write_json(
                    "verify",
                    legacy_key,
                    {
                        "status": "compiled_ok",
                        "gate_status": "verified_zero_shifts",
                        "has_gate_shifts": False,
                        "fidelity": "synthetic",
                    },
                )
                # Upgrade must miss the legacy entry and force fresh recomputation.
                self.assertIsNone(sess._lookup_cached_verify(info))
                # Fresh entry written under the current tag is found and derives `verified_synthetic`.
                fresh = {
                    "status": "compiled_ok",
                    "gate_status": "verified_zero_shifts",
                    "has_gate_shifts": False,
                }
                disk_cache.write_json("verify", new_key, fresh)
                hit = sess._lookup_cached_verify(info)
                self.assertEqual(hit, fresh)
                conf = ms._confidence_of(src)
                ms.AgentSession._apply_class_verify(conf, hit, explicit_verify=False, verbose=False)
                self.assertEqual(conf["fidelity"], "verified_synthetic")
                # Even with a zero-shift verify cache hit, `// monitor-` code stays `degraded`.
                mon_conf = ms._confidence_of("// ASC: state machine\nvoid f() { // monitor-enter(v0)\n}")
                ms.AgentSession._apply_class_verify(mon_conf, hit, explicit_verify=False, verbose=False)
                self.assertEqual(mon_conf["fidelity"], "degraded")
            finally:
                if old_env is None:
                    os.environ.pop("DROIDASC_CACHE_DIR", None)
                else:
                    os.environ["DROIDASC_CACHE_DIR"] = old_env

    def test_verify_compile_restores_package_root_hooks_for_suffixed_fields(self):
        """verify_compile must restore util package-root hooks after build_stubs resets them."""
        import struct

        from droidasc.mcp_server import AgentSession, _find_javac
        from tests.test_corpus import _build_custom_dex

        if not _find_javac():
            self.skipTest("javac unavailable")

        def sup_init(c):
            m = c["m"][(b"Ljava/lang/Object;", b"<init>", b"V", ())]
            return struct.pack("<BBHH", 0x70, 0x10, m, 0x0000) + b"\x0e\x00"

        def get_c(c):
            f_c = c["f"][(b"Lp/Holder;", b"c", b"I")]
            return struct.pack("<BBH", 0x52, 0x10, f_c) + b"\x0f\x00"

        dex_bytes = _build_custom_dex(
            [
                {
                    "desc": b"Lc/Marker;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "directs": [(b"<init>", b"V", (), 0x10001, (1, 1, 1, sup_init))],
                },
                {
                    "desc": b"Lp/Holder;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "ifields": [(b"c", b"I", 0x0001)],
                    "directs": [(b"<init>", b"V", (), 0x10001, (1, 1, 1, sup_init))],
                    "virtuals": [(b"getC", b"I", (), 0x0001, (2, 1, 0, get_c))],
                },
            ],
            extra_methods=[(b"Ljava/lang/Object;", b"<init>", b"V", ())],
        )
        apk_p = self.tmp / "pkg_root_field_verify.apk"
        with zipfile.ZipFile(apk_p, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", dex_bytes)

        sess = AgentSession(str(apk_p), threads=1)
        res = sess.get_method_source(class_name="p.Holder", method="getC", verify_compile=True)
        m0 = res["matches"][0]
        self.assertIn("this.c_", m0["source"])
        self.assertEqual(m0["confidence"]["compile_status"], "compiled_ok")
        self.assertEqual(m0["confidence"]["gate_status"], "verified_zero_shifts")
        self.assertIs(m0["confidence"]["has_gate_shifts"], False)
        self.assertEqual(m0["confidence"]["fidelity"], "verified")

    def test_declared_type_re_matches_synthetic_comment_record_and_unicode(self):
        from droidasc import mcp_server as ms

        for src, expected in [
            ("package fy3;\n/* synthetic */ public final class b_ implements Runnable {}\n", "b_"),
            ("package p;\n/* synthetic bridge */ public record Pair(int x) {}\n", "Pair"),
            ("package l;\npublic final class _ۙۛܺ {}\n", "_ۙۛܺ"),
        ]:
            m = ms._DECLARED_TYPE_RE.search(src)
            self.assertIsNotNone(m, src)
            self.assertEqual(m.group(1), expected)

    def test_mutation_disclosure_synced_with_baseline_summary_and_monitor_breakdown(self):
        from droidasc import mcp_server as ms

        root = Path(__file__).resolve().parents[1]
        summary_p = root / "droidasc" / "gates" / "mutation_baseline_summary.json"
        self.assertTrue(summary_p.is_file(), f"Missing {summary_p}")
        s = json.loads(summary_p.read_text(encoding="utf-8"))

        ne_2dp = f"{s['non_equiv_pct']:.2f}%"
        raw_2dp = f"{s['raw_pct']:.2f}%"
        ne_1dp = f"~{s['non_equiv_pct']:.1f}%"

        # 1) MCP tool descriptions read directly from mutation_baseline_summary.json
        by_name = {t["name"]: t["description"] for t in ms.MCP_TOOLS}
        self.assertIn(ne_1dp, by_name["get_method_source"])
        self.assertIn(ne_1dp, by_name["get_class_source"])

        # 2) docs/AGENT_GUIDE.md has zero drifted figures across all disclosure occurrences
        guide_txt = (root / "docs" / "AGENT_GUIDE.md").read_text(encoding="utf-8")
        self.assertGreaterEqual(guide_txt.count(ne_2dp), 4, f"Expected >=4 occurrences of {ne_2dp} in AGENT_GUIDE.md")
        self.assertGreaterEqual(guide_txt.count(raw_2dp), 3, f"Expected >=3 occurrences of {raw_2dp} in AGENT_GUIDE.md")
        self.assertIn(f"`{s['non_equiv_detected']:,} / {s['non_equiv_total']:,}`", guide_txt)
        self.assertIn(f"`{s['raw_detected']:,} / {s['raw_total']:,}`", guide_txt)
        # A whole-file count can pass even when the prose describing
        # verified results still quotes an earlier run.
        paragraphs = guide_txt.splitlines()
        verified, = [line for line in paragraphs if line.startswith('- **`"fidelity": "verified"`')]
        for prefix in ('Droid ASC decompiles', '| `get_method_source` |', '| `get_class_source` |'):
            row, = [line for line in paragraphs if line.startswith(prefix)]
            self.assertIn(ne_2dp, row)
            self.assertIn(raw_2dp, row)
        for key in ('raw', 'non_equiv'):
            found, total = s[key + '_detected'], s[key + '_total']
            rate = s[key + '_pct']
            self.assertEqual(rate, round(100 * found / total, 2))
            self.assertIn(f"`{rate:.2f}%` (`{found:,} / {total:,}`)", verified)
            for index, suffix in enumerate(('_detected', '_total')):
                self.assertEqual(sum(row[key + suffix] for row in s['per_apk'].values()),
                                 s[key + suffix])
                self.assertEqual(sum(row[key][index] for row in s['by_kind'].values()),
                                 s[key + suffix])
        self.assertEqual(s['raw_total'] - s['non_equiv_total'], s['equivalent_total'])
        for operator in ('int_literal_delta', 'replace_call_arg'):
            rate = s['by_kind'][operator]['non_equiv'][2]
            self.assertIn(f"`{rate:.2f}%` for `{operator}`", verified)

        # Verify the figures on the named line. Two operators or APKs can
        # have the same percentage while differing in the denominator.
        def check_rate_row(name, raw, filtered):
            def cell(values):
                found, total, rate = values
                self.assertEqual(rate, round(100 * found / total, 2), name)
                return f"`{rate:.2f}%` (`{found:,} / {total:,}`)"

            row, = [line for line in paragraphs if line.startswith(f"| `{name}` |")]
            self.assertEqual(
                [item.strip() for item in row.split("|")[-4:-1]],
                [str(raw[1] - filtered[1]), cell(raw), cell(filtered)],
                name,
            )

        def counts(record, group):
            return [record[group + suffix] for suffix in ("_detected", "_total", "_pct")]

        self.assertEqual(set(s["per_apk"]), {"Clash", "KernelSU", "Postern", "MT2_subset"})
        for apk, record in [*s["per_apk"].items(), ("All four", s)]:
            check_rate_row(apk, counts(record, "raw"), counts(record, "non_equiv"))
        for operator, record in s["by_kind"].items():
            check_rate_row(operator, record["raw"], record["non_equiv"])

        # 3) _confidence_of / _compact_confidence preserves monitor_breakdown split (structured_shift vs degraded_presence)
        conf_deg = ms._confidence_of(
            "public void f() { // monitor-enter(v0)\n}",
            compile_info={
                "status": "compiled_ok",
                "gate_status": "shifts_detected",
                "has_gate_shifts": True,
                "gate_shifts": {"monitor": 1},
                "monitor_breakdown": {"structured_shift": 0, "degraded_presence": 1},
            },
        )
        compact_deg = ms._compact_confidence(conf_deg, include_fidelity=True)
        self.assertEqual(
            compact_deg.get("monitor_breakdown"),
            {"structured_shift": 0, "degraded_presence": 1},
        )

    def test_all_emitted_asc_markers_documented_in_agent_guide(self):
        """Every `// ASC:` and `/* ASC:` marker emitted by dadguard/ or droidasc/
        must be documented in docs/AGENT_GUIDE.md Section 4."""
        import ast
        import re

        root = Path(__file__).resolve().parents[1]
        guide = (root / "docs" / "AGENT_GUIDE.md").read_text(encoding="utf-8")
        self.assertIn("## 4.", guide)

        marker_re = re.compile(r"(?://|/\*)\s*ASC:\s*([^\n*]+)")
        emitted = set()
        for pkg in ("dadguard", "droidasc"):
            for p in sorted((root / pkg).rglob("*.py")):
                if "gates" in p.parts:
                    continue
                tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=str(p))
                for node in ast.walk(tree):
                    if (
                        isinstance(node, ast.Constant)
                        and isinstance(node.value, str)
                        and "ASC:" in node.value
                    ):
                        if p.name == "mcp_server.py" and "ASC: omitted" not in node.value:
                            continue
                        for m in marker_re.finditer(node.value):
                            raw = m.group(0).strip()
                            if raw == "// ASC:":
                                continue
                            emitted.add(raw)
        emitted.add("// ASC: switch selects the string argument to a common constructor")
        emitted.add("// ASC: identical constructor call in every switch arm")

        missing = sorted(m for m in emitted if m not in guide)
        self.assertEqual(missing, [], f"Undocumented ASC markers in AGENT_GUIDE.md: {missing}")

    def test_asc_unnamed_relocation_preserves_raw_dex_ids_and_reflection_strings(self):
        """Synthetic `asc_unnamed` relocation is display-only: MCP IDs, queries,
        xrefs, search, `.asc.json` rename keys, and reflection string literals
        (`Class.forName(\"x\")`) must stay pinned to raw DEX descriptors."""
        import struct
        from droidasc.mcp_server import AgentSession
        try:
            from tests.test_corpus import _build_custom_dex
        except ImportError:
            from test_corpus import _build_custom_dex

        def ret_7(ctx):
            return struct.pack("<BB", 0x12, 0x70) + struct.pack("<BB", 0x0F, 0x00)

        def call_x_and_forname(ctx):
            # const-class v1, Lx;
            # const-string v0, "x"
            # invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
            # invoke-static {}, Lx;->m()I
            # move-result v0
            # return v0
            return (
                struct.pack("<BBH", 0x1C, 0x01, ctx["t"][b"Lx;"])
                + struct.pack("<BBH", 0x1A, 0x00, ctx["s"][b"x"])
                + struct.pack(
                    "<BBHH",
                    0x71,
                    0x10,
                    ctx["m"][(b"Ljava/lang/Class;", b"forName", b"Ljava/lang/Class;", (b"Ljava/lang/String;",))],
                    0x0000,
                )
                + struct.pack(
                    "<BBHH",
                    0x71,
                    0x00,
                    ctx["m"][(b"Lx;", b"m", b"I", ())],
                    0x0000,
                )
                + struct.pack("<BB", 0x0A, 0x00)
                + struct.pack("<BB", 0x0F, 0x00)
            )

        dex = _build_custom_dex(
            [
                {
                    "desc": b"Lx;",
                    "access": 0x1,
                    "super": b"Ljava/lang/Object;",
                    "directs": [(b"m", b"I", (), 0x9, (1, 0, 0, ret_7))],
                },
                {
                    "desc": b"Lx$Inner;",
                    "access": 0x9,
                    "super": b"Ljava/lang/Object;",
                    "directs": [(b"k", b"I", (), 0x9, (1, 0, 0, ret_7))],
                },
                {
                    "desc": b"Lp/Use;",
                    "access": 0x1,
                    "super": b"Ljava/lang/Object;",
                    "directs": [(b"call", b"I", (), 0x9, (2, 0, 1, call_x_and_forname))],
                },
            ],
            extra_fields=[(b"Lp/Use;", b"x", b"I")],
            extra_methods=[
                (b"Ljava/lang/Class;", b"forName", b"Ljava/lang/Class;", (b"Ljava/lang/String;",)),
                (b"Lx;", b"m", b"I", ()),
            ],
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk_file = root / "mixed.apk"
            proj_file = root / "mixed.apk.asc.json"
            with zipfile.ZipFile(apk_file, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("classes.dex", dex)

            session = AgentSession(str(apk_file), threads=1)
            # 1) Querying by raw DEX descriptor `Lx;` and display alias `asc_unnamed.x` both return `Lx;`
            cls_raw = session.get_class_source("Lx;")
            self.assertEqual(cls_raw["class_id"], "Lx;")
            self.assertIn("package asc_unnamed;", cls_raw["source"])
            cls_disp = session.get_class_source("asc_unnamed.x")
            self.assertEqual(cls_disp["class_id"], "Lx;")
            inner_disp = session.get_class_source("asc_unnamed.x.Inner")
            self.assertEqual(inner_disp["class_id"], "Lx$Inner;")

            # 2) Method query by raw descriptor keeps raw `method_id` & `class_id`
            m_res = session.get_method_source(target="Lx;->m()I")
            self.assertEqual(m_res["class_id"], "Lx;")
            self.assertEqual(m_res["matched_count"], 1)
            m0 = m_res["matches"][0]
            self.assertEqual(m0["method_id"], "Lx;->m()I")

            # 3) Named-package caller displays `asc_unnamed.x` in code, NEVER rewrites `"x"` string literal
            use_res = session.get_class_source("Lp/Use;")
            self.assertIn("asc_unnamed.x.m()", use_res["source"])
            self.assertIn('Class.forName("x")', use_res["source"])
            self.assertNotIn('Class.forName("asc_unnamed.x")', use_res["source"])

            # 4) find_xrefs works with raw `Lx;` and returns raw caller IDs
            xm = session.find_xrefs("method", "m", class_name="Lx;")
            self.assertTrue(
                any("Lp/Use;" in str(r) for r in xm.get("matches", xm.get("results", []))),
                xm,
            )
            xt = session.find_xrefs("type", "Lx;")
            self.assertTrue(
                any("Lp/Use;" in str(r) for r in xt.get("matches", xt.get("results", []))),
                xt,
            )

            # 5) search_source & list_classes report raw `Lx;`, never `Lasc_unnamed/x;`
            sc = session.search_source("x", scope="class")
            sc_text = json.dumps(sc)
            self.assertIn("Lx;", sc_text)
            self.assertNotIn("Lasc_unnamed/x;", sc_text)
            lc = session.list_classes()
            self.assertIn("Lx;", lc["classes"])
            self.assertNotIn("Lasc_unnamed/x;", lc["classes"])

            # 6) rename_symbol writes raw DEX descriptor `Lx;` into `<apk>.asc.json`
            session.rename_symbol("Lx;", "com.app.RenamedX")
            proj_data = json.loads(proj_file.read_text(encoding="utf-8"))
            self.assertIn("Lx;", json.dumps(proj_data))
            self.assertNotIn("Lasc_unnamed/x;", json.dumps(proj_data))

    def test_overloaded_fields_emit_asc_comment_preserve_raw_dex_ids_and_reflection(self):
        """Overloaded same-class DEX fields (`a:B`, `a:I`, `a:Ljava/lang/String;`) must:
        1) emit `// ASC:` provenance comments with original name and type descriptor,
        2) keep raw DEX `Lcls;->name:type` IDs in list_fields, find_xrefs, search, and .asc.json renames,
        3) rewrite disambiguated `a__f1`/`a__f2` declarations & accesses on rename_symbol,
        4) never alter reflection string literals like `getDeclaredField("a")`."""
        import struct
        import tempfile
        import zipfile
        from droidasc.mcp_server import AgentSession

        try:
            from tests.test_corpus import _build_custom_dex
        except ImportError:
            from test_corpus import _build_custom_dex

        def read_fields_and_reflect(ctx):
            # v0 = Holder.a (B), v1 = Holder.a (I), v2 = Holder.a (String),
            # v3 = Holder.class.getDeclaredField("a"), return v1
            f_b = ctx["f"][(b"Lpkg/Holder;", b"a", b"B")]
            f_i = ctx["f"][(b"Lpkg/Holder;", b"a", b"I")]
            f_s = ctx["f"][(b"Lpkg/Holder;", b"a", b"Ljava/lang/String;")]
            t_h = ctx["t"][b"Lpkg/Holder;"]
            s_a = ctx["s"][b"a"]
            m_gdf = ctx["m"][(b"Ljava/lang/Class;", b"getDeclaredField", b"Ljava/lang/reflect/Field;", (b"Ljava/lang/String;",))]
            return (
                struct.pack("<BBH", 0x60, 0x00, f_i)          # sget v0, Lpkg/Holder;->a:I
                + struct.pack("<BBH", 0x62, 0x01, f_s)        # sget-object v1, Lpkg/Holder;->a:Ljava/lang/String;
                + struct.pack("<BBH", 0x64, 0x02, f_b)        # sget-byte v2, Lpkg/Holder;->a:B
                + struct.pack("<BBH", 0x1C, 0x03, t_h)        # const-class v3, Lpkg/Holder;
                + struct.pack("<BBH", 0x1A, 0x04, s_a)        # const-string v4, "a"
                + struct.pack("<BBHH", 0x6E, 0x20, m_gdf, 0x0043)  # invoke-virtual {v3, v4}, Class.getDeclaredField
                + struct.pack("<BB", 0x0F, 0x00)              # return v0
            )

        dex = _build_custom_dex(
            [
                {
                    "desc": b"Lpkg/Holder;",
                    "access": 0x1,
                    "super": b"Ljava/lang/Object;",
                    "sfields": [
                        (b"a", b"B", 0x9),
                        (b"a", b"I", 0x9),
                        (b"a", b"Ljava/lang/String;", 0x9),
                    ],
                    "directs": [
                        (b"readAll", b"I", (), 0x9, (5, 0, 2, read_fields_and_reflect)),
                    ],
                },
            ],
            extra_fields=[
                (b"Lpkg/Holder;", b"a", b"B"),
                (b"Lpkg/Holder;", b"a", b"I"),
                (b"Lpkg/Holder;", b"a", b"Ljava/lang/String;"),
            ],
            extra_methods=[
                (b"Ljava/lang/Class;", b"getDeclaredField", b"Ljava/lang/reflect/Field;", (b"Ljava/lang/String;",)),
            ],
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk_file = root / "overloaded.apk"
            proj_file = root / "overloaded.apk.asc.json"
            with zipfile.ZipFile(apk_file, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("classes.dex", dex)

            session = AgentSession(str(apk_file), threads=1)

            # 1) Declarations emit `// ASC:` comments with original DEX name + type descriptor
            cls_res = session.get_class_source("Lpkg/Holder;")
            src = cls_res["source"]
            self.assertIn("// ASC: overloaded DEX field a:I", src, src)
            self.assertIn("// ASC: overloaded DEX field a:Ljava/lang/String;", src, src)
            self.assertIn("a__f1", src, src)
            self.assertIn("a__f2", src, src)
            # Reflection string literal MUST stay `"a"`, never rewritten to `a__f1`/`a__f2`
            self.assertIn('getDeclaredField("a")', src, src)
            self.assertNotIn('getDeclaredField("a__f', src, src)

            # 2) list_fields keeps raw DEX `Lcls;->name:type` in `field_id` while exposing `java_name`
            lf = session.list_fields("Lpkg/Holder;", verbose=True)
            by_id = {f["field_id"]: f for f in lf["fields"]}
            self.assertEqual(
                set(by_id.keys()),
                {
                    "Lpkg/Holder;->a:B",
                    "Lpkg/Holder;->a:I",
                    "Lpkg/Holder;->a:Ljava/lang/String;",
                },
            )
            self.assertEqual(by_id["Lpkg/Holder;->a:B"]["dex_name"], "a")
            self.assertEqual(by_id["Lpkg/Holder;->a:B"]["java_name"], "a")
            self.assertEqual(by_id["Lpkg/Holder;->a:I"]["dex_name"], "a")
            self.assertEqual(by_id["Lpkg/Holder;->a:I"]["java_name"], "a__f1")
            self.assertEqual(by_id["Lpkg/Holder;->a:Ljava/lang/String;"]["dex_name"], "a")
            self.assertEqual(by_id["Lpkg/Holder;->a:Ljava/lang/String;"]["java_name"], "a__f2")

            # 3) find_xrefs uses raw DEX name + type and separates distinct overloaded fields
            xi = session.find_xrefs("field", "Lpkg/Holder;->a:I", include_source_lines=True)
            xs = session.find_xrefs("field", "Lpkg/Holder;->a:Ljava/lang/String;", include_source_lines=True)
            self.assertEqual(xi["total"], 1, xi)
            self.assertEqual(xs["total"], 1, xs)
            self.assertEqual(xi["results"][0]["matched"], "Lpkg/Holder;->a:I")
            self.assertEqual(xs["results"][0]["matched"], "Lpkg/Holder;->a:Ljava/lang/String;")
            self.assertIn("a__f1", xi["results"][0].get("line_text", ""))
            self.assertIn("a__f2", xs["results"][0].get("line_text", ""))
            xstr = session.find_xrefs("string", "a", exact=True)
            self.assertEqual(xstr["total"], 1, xstr)
            ss = session.search_source("a", scope="field")
            ss_text = json.dumps(ss)
            self.assertIn("Lpkg/Holder;->a:I", ss_text)
            self.assertIn("Lpkg/Holder;->a:Ljava/lang/String;", ss_text)
            self.assertNotIn("a__f1", ss_text)
            self.assertNotIn("a__f2", ss_text)

            # 4) rename_symbol stores raw DEX `Lcls;->a:Ljava/lang/String;` in .asc.json and updates code
            session.rename_symbol("Lpkg/Holder;->a:Ljava/lang/String;", "labelStr")
            proj_data = json.loads(proj_file.read_text(encoding="utf-8"))
            self.assertEqual(
                proj_data.get("fields"),
                {"Lpkg/Holder;->a:Ljava/lang/String;": "labelStr"},
            )
            self.assertNotIn("a__f2", json.dumps(proj_data))
            src_renamed = session.get_class_source("Lpkg/Holder;")["source"]
            self.assertIn("public static String labelStr;", src_renamed, src_renamed)
            self.assertIn("Holder.labelStr", src_renamed, src_renamed)
            self.assertNotIn("a__f2", src_renamed, src_renamed)
            # Other overloads and reflection string remain intact
            self.assertIn("a__f1", src_renamed, src_renamed)
            self.assertIn('getDeclaredField("a")', src_renamed, src_renamed)

    def test_sibling_method_isolation_verifies_clean_siblings_and_keeps_failing_degraded(self):
        """Isolated sibling verification upgrades clean sibling methods to 'verified', catches mutated clean siblings as 'degraded', and never promotes failing methods."""
        import struct
        from droidasc.gates.sibling_isolate import isolate_failing_methods_for_verify
        from droidasc.mcp_server import AgentSession, _verify_java_compile
        from test_corpus import _build_custom_dex

        # 1) Unit checks on isolate_failing_methods_for_verify
        sample_src = (
            "package p;\n"
            "import missing.pkg.Ghost;\n"
            "@GhostAnnot\n"
            "public class Demo {\n"
            "    public static int good(int a, int b)\n"
            "    {\n"
            "        return a + b;\n"
            "    }\n"
            "    public static int broken(int a)\n"
            "    {\n"
            "        return Ghost.call(a);\n"
            "    }\n"
            "    public static class BadInner extends MissingBase {\n"
            "        public void innerM() {}\n"
            "    }\n"
            "}\n"
        )
        # Error on top-level class header -> must refuse isolation
        self.assertEqual(isolate_failing_methods_for_verify(sample_src, [4]), (None, []))
        # Errors on missing import (L2), annotation (L3), broken body (L11), and nested class header (L13)
        iso, excl = isolate_failing_methods_for_verify(sample_src, [2, 3, 11, 13])
        self.assertIsNotNone(iso)
        self.assertEqual(iso.count("\n"), sample_src.count("\n"))
        self.assertIn("return a + b;", iso)
        self.assertIn("throw new java.lang.RuntimeException();", iso)
        self.assertNotIn("Ghost.call", iso)
        self.assertNotIn("BadInner", iso)
        # Excluded ranges cover broken() [9..12] and BadInner [13..15], NEVER good() [5..8]
        self.assertFalse(any(a <= 5 <= b or a <= 8 <= b for a, b in excl), excl)
        self.assertTrue(any(a <= 11 <= b for a, b in excl), excl)
        self.assertTrue(any(a <= 14 <= b for a, b in excl), excl)

        # 2) End-to-end _verify_java_compile + _apply_method_verify against a real DEX
        #    DEX has Lp/IsoProbe; with:
        #      goodAdd(II)I  -> add-int v0, v1, v2; return v0
        #      mutated(II)I  -> add-int v0, v1, v2; return v0   (Java mutates to a - b -> must be CAUGHT!)
        #      broken(I)I    -> return v0                       (Java references missing symbol -> fails javac!)
        add_body = (3, 2, 0, lambda c: struct.pack("<BBBB", 0x90, 0, 1, 2) + b"\x0f\x00")
        id_body = (1, 1, 0, lambda c: b"\x0f\x00")
        dex_bytes = _build_custom_dex(
            [
                {
                    "desc": b"Lp/IsoProbe;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "directs": [
                        (b"goodAdd", b"I", (b"I", b"I"), 0x0009, add_body),
                        (b"mutated", b"I", (b"I", b"I"), 0x0009, add_body),
                        (b"broken", b"I", (b"I",), 0x0009, id_body),
                    ],
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dex_p = t / "classes.dex"
            dex_p.write_bytes(dex_bytes)
            java_src = (
                "package p;\n"
                "public class IsoProbe {\n"
                "    public static int goodAdd(int a, int b)\n"
                "    {\n"
                "        return a + b;\n"
                "    }\n"
                "    public static int mutated(int a, int b)\n"
                "    {\n"
                "        return a - b;\n"
                "    }\n"
                "    public static int broken(int a)\n"
                "    {\n"
                "        return MissingSymbol.nope(a);\n"
                "    }\n"
                "}\n"
            )
            cinfo = _verify_java_compile(
                java_src,
                apk_path=str(dex_p),
                dex_entry="classes.dex",
                class_desc="Lp/IsoProbe;",
            )
            # Class as a whole still honestly reports compile_error, while isolated sibling verify succeeded
            self.assertEqual(cinfo["status"], "compile_error", cinfo)
            self.assertTrue(cinfo.get("isolated_sibling_verify"), cinfo)
            self.assertEqual(cinfo.get("gate_status"), "shifts_detected", cinfo)

            # Check per-method fidelity via _apply_method_verify
            sess = AgentSession(str(dex_p))
            fake_info = {"class_id": "Lp/IsoProbe;", "source": java_src, "methods": []}
            m_good = {"class_id": "Lp/IsoProbe;", "dex_name": "goodAdd", "java_name": "goodAdd", "descriptor": "(II)I", "start_line": 3, "end_line": 6}
            m_mut = {"class_id": "Lp/IsoProbe;", "dex_name": "mutated", "java_name": "mutated", "descriptor": "(II)I", "start_line": 7, "end_line": 10}
            m_brk = {"class_id": "Lp/IsoProbe;", "dex_name": "broken", "java_name": "broken", "descriptor": "(I)I", "start_line": 11, "end_line": 14}

            c_good = {"decompiled_cleanly": True}
            sess._apply_method_verify(fake_info, m_good, c_good, cinfo, explicit_verify=True, verbose=False)
            self.assertEqual(c_good["fidelity"], "verified", c_good)
            self.assertEqual(c_good["compile_status"], "compiled_ok_isolated_sibling")
            self.assertEqual(c_good["gate_status"], "verified_zero_shifts")

            c_mut = {"decompiled_cleanly": True}
            sess._apply_method_verify(fake_info, m_mut, c_mut, cinfo, explicit_verify=True, verbose=False)
            self.assertEqual(c_mut["fidelity"], "degraded", c_mut)
            self.assertTrue(c_mut.get("has_gate_shifts"), c_mut)

            c_brk = {"decompiled_cleanly": True}
            sess._apply_method_verify(fake_info, m_brk, c_brk, cinfo, explicit_verify=True, verbose=False)
            self.assertEqual(c_brk["fidelity"], "degraded", c_brk)
            self.assertEqual(c_brk["compile_status"], "compile_error")
            self.assertEqual(c_brk["gate_status"], "compile_failed")

    def test_method_scoped_verify_on_large_class_preserves_soundness_and_cache_isolation(self):
        """Large classes (>12 methods) use method-scoped gate verification without polluting full-class cache."""
        import struct
        from droidasc.mcp_server import AgentSession, _find_javac, _verify_java_compile
        from test_corpus import _build_custom_dex

        if not _find_javac():
            self.skipTest("javac unavailable")
        add_body = (3, 2, 0, lambda c: struct.pack("<BBBB", 0x90, 0, 1, 2) + b"\x0f\x00")
        directs = [(f"m{i}".encode(), b"I", (b"I", b"I"), 0x0009, add_body) for i in range(15)]
        dex_bytes = _build_custom_dex(
            [
                {
                    "desc": b"Lp/LargeCls;",
                    "access": 0x0001,
                    "super": b"Ljava/lang/Object;",
                    "directs": directs,
                }
            ]
        )
        methods_java = "\n".join(
            f"    public static int m{i}(int a, int b) {{ return a {'-' if i == 14 else '+'} b; }}"
            for i in range(15)
        )
        src_mut = f"package p;\npublic class LargeCls {{\n{methods_java}\n}}\n"
        with tempfile.TemporaryDirectory() as td:
            dex_p = Path(td) / "classes.dex"
            dex_p.write_bytes(dex_bytes)

            cinfo_m0 = _verify_java_compile(
                src_mut,
                apk_path=str(dex_p),
                dex_entry="classes.dex",
                class_desc="Lp/LargeCls;",
                only_methods=frozenset({("Lp/LargeCls;", "m0")}),
            )
            self.assertEqual(cinfo_m0["status"], "compiled_ok", cinfo_m0)
            self.assertEqual(cinfo_m0["gate_status"], "verified_zero_shifts", cinfo_m0)
            self.assertEqual(cinfo_m0["gate_compared_methods"], 1, cinfo_m0)

            cinfo_m14 = _verify_java_compile(
                src_mut,
                apk_path=str(dex_p),
                dex_entry="classes.dex",
                class_desc="Lp/LargeCls;",
                only_methods=frozenset({("Lp/LargeCls;", "m14")}),
            )
            self.assertEqual(cinfo_m14["status"], "compiled_ok", cinfo_m14)
            self.assertEqual(cinfo_m14["gate_status"], "shifts_detected", cinfo_m14)
            self.assertGreater(cinfo_m14["gate_shifts"]["arith"], 0, cinfo_m14)

            # Verify AgentSession keeps method-scoped verify separate from full-class cache
            sess = AgentSession(str(dex_p))
            r_m0 = sess.get_method_source(class_name="p.LargeCls", method="m0", verify_compile=True)
            self.assertEqual(r_m0["matches"][0]["confidence"]["fidelity"], "verified", r_m0)
            cls_info = sess._resolve_and_load_class("p.LargeCls")
            self.assertIsNone(cls_info.get("_cached_verify"))
            self.assertTrue(cls_info.get("_cached_method_verify"))


if __name__ == "__main__":
    unittest.main()
