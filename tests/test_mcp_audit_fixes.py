"""Regression tests for the MCP service audit findings (one test group per finding)."""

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


if __name__ == "__main__":
    unittest.main()
