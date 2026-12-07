"""Tests for Droid ASC headless stdio MCP server and structured --json CLI interface."""

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DEX = ROOT / "tests" / "corpus" / "corpus.dex"


class McpAndJsonTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.apk = self.tmp / "corpus.apk"
        with zipfile.ZipFile(self.apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", CORPUS_DEX.read_bytes())
            zf.writestr("assets/config.json", '{"env":"prod"}\n')

    def tearDown(self):
        self._tmp.cleanup()

    def test_mcp_stdio_newline_and_content_length_framing(self):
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
        stream = io.BytesIO(out_buf.getvalue())
        while True:
            hdr = stream.readline()
            if not hdr:
                break
            if hdr.lower().startswith(b"content-length:"):
                n = int(hdr.split(b":", 1)[1].strip())
                stream.readline()
                responses.append(json.loads(stream.read(n).decode("utf-8")))

        self.assertEqual([r["id"] for r in responses], [1, 2, 3])
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "droidasc-mcp")
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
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
        self.assertIn("ASC", responses[2]["result"]["contents"][0]["text"])

        # Newline-delimited JSON-RPC framing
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
        p_cls = lines[0]["result"]["structuredContent"]
        self.assertEqual(len(p_cls["classes"]), 2)
        self.assertGreater(p_cls["total"], 2)
        self.assertTrue(p_cls["has_more"])

        p_meths = lines[1]["result"]["structuredContent"]
        self.assertEqual(p_meths["class_id"], "Lcorpus/Basics;")
        self.assertGreater(len(p_meths["methods"]), 3)
        first_mid = p_meths["methods"][0]["method_id"]
        self.assertTrue(first_mid.startswith("Lcorpus/Basics;->"))

        # Single-method retrieval, exact 1-based line slice match, and optional javac compile check
        msrc = session.get_method_source(target=first_mid, verify_compile=True)
        self.assertEqual(msrc["matched_count"], 1)
        m0 = msrc["matches"][0]
        csrc = session.get_class_source(
            "Lcorpus/Basics;", start_line=m0["start_line"], max_lines=m0["line_count"]
        )
        self.assertEqual(csrc["source"].splitlines(), m0["source"].splitlines())
        self.assertTrue(m0["confidence"]["decompiled_cleanly"])
        self.assertIn(
            m0["confidence"]["compile_status"],
            ("compiled_ok", "syntax_ok", "javac_unavailable"),
        )

    def test_package_tree_fields_dalvik_resources_and_symbol_scopes(self):
        from droidasc.mcp_server import AgentSession

        session = AgentSession(str(self.apk), threads=2)
        pkgs = session.get_package_tree()
        self.assertGreaterEqual(pkgs["total_packages"], 1)
        self.assertEqual(pkgs["packages"][0]["package"], "corpus")
        self.assertFalse(pkgs["packages"][0]["is_likely_library"])

        fields = session.list_fields("corpus.Basics")
        self.assertEqual(fields["class_id"], "Lcorpus/Basics;")
        self.assertGreater(fields["field_count"], 0)
        self.assertTrue(fields["fields"][0]["field_id"].startswith("Lcorpus/Basics;->"))

        # Dotted nested class fallback (`corpus.Basics.Color` -> `Lcorpus/Basics$Color;`)
        enum_methods = session.list_methods("corpus.Basics.Color")
        self.assertEqual(enum_methods["class_id"], "Lcorpus/Basics$Color;")

        dalvik = session.get_dalvik_bytecode(class_name="corpus.Basics", method="concat")
        self.assertEqual(dalvik["method_count"], 1)
        self.assertGreater(dalvik["methods"][0]["instruction_count"], 2)
        self.assertTrue(dalvik["methods"][0]["instructions"][0].startswith("0000:"))

        res_files = session.get_resources(list_files=True)
        self.assertIn("assets/config.json", res_files["files"])
        cfg_file = session.get_resources(file_path="assets/config.json")
        self.assertIn('"env":"prod"', cfg_file["content"])

        m_hits = session.search_source("concat", scope="method")
        self.assertTrue(
            any(h["member_id"].startswith("Lcorpus/Basics;->concat(") for h in m_hits["matches"])
        )

    def test_xrefs_with_caller_source_lines_and_rename_comment_roundtrip(self):
        from droidasc.mcp_server import AgentSession

        session = AgentSession(str(self.apk), threads=2)
        methods = session.list_methods("Lcorpus/Basics;")["methods"]
        xrefs = session.find_xrefs(
            find_type="type",
            value="java/lang/StringBuilder",
            limit=5,
            include_source_lines=True,
        )
        self.assertGreater(xrefs["total"], 0)
        self.assertTrue(
            any(r.get("line") is not None and r["line"] >= 1 for r in xrefs["results"])
        )

        target_mid = methods[0]["method_id"]
        session.set_comment(target_mid, "agent audit marker")
        updated = session.get_method_source(target=target_mid)["matches"][0]
        self.assertIn("// agent audit marker", updated["source"])

    def test_cli_json_mode_and_mcp_subcommand(self):
        # 1. listclass --json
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

        # 2. getclass --method --verify-compile --json
        r2 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "main.py"),
                "getclass",
                str(self.apk),
                "corpus.Basics",
                "--method",
                "concat",
                "--verify-compile",
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        d2 = json.loads(r2.stdout)
        self.assertEqual(d2["matched_count"], 1)
        self.assertTrue(d2["matches"][0]["method_id"].startswith("Lcorpus/Basics;->concat("))
        self.assertIn(
            d2["matches"][0]["confidence"]["compile_status"],
            ("compiled_ok", "syntax_ok", "javac_unavailable"),
        )

        # 3. findrefs with trailing --source-lines --json
        r3 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "main.py"),
                "findrefs",
                str(self.apk),
                "type",
                "java.lang.StringBuilder",
                "--source-lines",
                "--limit",
                "3",
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        d3 = json.loads(r3.stdout)
        self.assertGreater(d3["total"], 0)
        self.assertLessEqual(len(d3["results"]), 3)
        self.assertTrue(any(item.get("line") for item in d3["results"]))

        # 4. grep --scope method --json and grep --json
        r4 = subprocess.run(
            [
                sys.executable,
                str(ROOT / "main.py"),
                "grep",
                str(self.apk),
                "class Basics",
                "--prefix",
                "corpus",
                "--json",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        d4 = json.loads(r4.stdout)
        self.assertEqual(d4["total"], 1)
        self.assertEqual(d4["matches"][0]["class_id"], "Lcorpus/Basics;")

        # 5. End-to-end `droidasc mcp <apk>` stdio subprocess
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
        self.assertGreater(d5["result"]["structuredContent"]["total_classes"], 2)

    def test_omitted_bridges_and_live_gate_confidence(self):
        import struct
        from droidasc.mcp_server import AgentSession, _find_javac
        from tests.test_corpus import _build_custom_dex

        # 1. Live 9-gate confidence check on corpus.Basics (`verify_compile=True`)
        session = AgentSession(str(self.apk), threads=2)
        res = session.get_method_source(
            class_name="corpus.Basics", method="concat", verify_compile=True
        )
        m0 = res["matches"][0]
        if _find_javac():
            self.assertEqual(m0["confidence"]["compile_status"], "compiled_ok")
            self.assertEqual(m0["confidence"]["gate_status"], "verified_zero_shifts")
            self.assertIs(m0["confidence"]["has_gate_shifts"], False)

        # 2. Redundant default-interface compatibility bridge (`ACC_BRIDGE | ACC_SYNTHETIC`
        #    forwarding via `invoke-super Lpkg/Itf;->m()I`) is omitted from Java source
        #    text yet listed in `list_methods` and `get_method_source` with `forwards_to`!
        def sup_init(c):
            m = c["m"][(b"Ljava/lang/Object;", b"<init>", b"V", ())]
            return struct.pack("<BBHH", 0x70, 0x10, m, 0x0000) + b"\x0e\x00"

        def ret_7(_c):
            return b"\x12\x70\x0f\x00"

        def base_m(_c):
            return b"\x12\x30\x0f\x00"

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
        lm = bsess.list_methods("Lpkg/Sub;")
        omitted = [m for m in lm["methods"] if m["omitted_in_source"]]
        self.assertEqual(len(omitted), 1)
        self.assertEqual(omitted[0]["method_id"], "Lpkg/Sub;->m()I")
        self.assertEqual(omitted[0]["omitted_reason"], "redundant_default_interface_bridge")
        self.assertTrue(omitted[0]["is_bridge"])
        self.assertTrue(omitted[0]["is_synthetic"])
        self.assertEqual(omitted[0]["forwards_to"], "Lpkg/Itf;->m()I")

        # Direct get_method_source on the omitted bridge returns its forwarding metadata cleanly
        bm = bsess.get_method_source(target="Lpkg/Sub;->m()I")["matches"][0]
        self.assertTrue(bm["omitted_in_source"])
        self.assertEqual(bm["forwards_to"], "Lpkg/Itf;->m()I")


if __name__ == "__main__":
    unittest.main()
