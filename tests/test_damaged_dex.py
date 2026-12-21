"""A DEX dumped from the memory of a packed app has offsets that point nowhere.

Each test damages one thing of tests/dex_fixture.make_rich_dex() and asks for
the class: what cannot be read is left out and said at the top of the source,
everything else is written as for the undamaged DEX, and no tool fails.
"""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import dex_fixture as fixture  # noqa: E402

CLASS = "Lexample/Rich;"
GUARDED, PLAIN, RUN = (CLASS + "->" + name for name in ("guarded()I", "plain()I", "run()V"))

DEBUG = "// ASC: debug info unreadable:"
DATA = "// ASC: DEX data unreadable:"
BODY = "// ASC: method body unreadable:"

DEBUG_DAMAGE = (
    "debug_info_off outside the file",
    "debug_info_item cut off by the end of the file",
    "debug_info_item with a string index of nothing",
    "debug_info_item with a register the method lacks",
)

# name of the damage: (the marker at the top of the class, what the marker
# says, the methods written as in the undamaged DEX)
EXPECTED = {
    **{name: (DEBUG, "1 method(s) of Lexample/Rich; (run: ", (GUARDED, PLAIN, RUN)) for name in DEBUG_DAMAGE},
    "annotations_off outside the file": (
        DATA, "the annotations of the class and of its members are left out", (GUARDED, PLAIN, RUN)),
    "annotation_item with a type index of nothing": (
        DATA, "an annotation of the class is left out", (GUARDED, PLAIN, RUN)),
    "static_values_off outside the file": (
        DATA, "the initial values of the static fields are left out", (GUARDED, PLAIN, RUN)),
    "interfaces_off outside the file": (
        DATA, "the interfaces of the class are left out", (PLAIN, RUN)),
    "map_off outside the file": (None, None, (GUARDED, PLAIN, RUN)),
    "try_items run past the end of the file": (
        DATA, GUARDED + ": its try blocks are left out", (PLAIN, RUN)),
    "catch handler with a type index of nothing": (
        DATA, GUARDED + ": its try blocks are left out", (PLAIN, RUN)),
    "code_off outside the file": (BODY, PLAIN + ": code_off 0x3fee11c is outside the file", (GUARDED, RUN)),
    "instructions run past the end of the file": (BODY, PLAIN + ": the 2147483647 code units", (GUARDED, RUN)),
    "instruction with a string index of nothing": (
        BODY, RUN + ": an instruction names string index 65520", (GUARDED, PLAIN)),
    "class_data_off outside the file": (
        DATA, "the members of the class after the first 0 field(s) and 0 method(s) are left out", ()),
}


class DamagedDexTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._env_patch = mock.patch.dict(
            os.environ, {"DROIDASC_CACHE_DIR": str(self.tmp / "asc_cache")}
        )
        self._env_patch.start()
        self._servers = {}

    def tearDown(self):
        self._env_patch.stop()
        self._tmp.cleanup()

    def server(self, damage=None):
        """An MCP server on an APK whose one DEX has that damage."""
        from droidasc.mcp_server import AgentSession, StdioMcpServer

        if damage not in self._servers:
            dex = fixture.make_rich_dex()[0] if damage is None else fixture.make_damaged_dex(damage)
            apk = self.tmp / ("%d.apk" % len(self._servers))
            with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("classes.dex", dex)
            self._servers[damage] = StdioMcpServer(AgentSession(str(apk), threads=1))
        return self._servers[damage]

    def call(self, damage, name, arguments):
        response = self.server(damage).handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": name, "arguments": arguments}}
        )
        result = response["result"]
        answer = json.loads(result["content"][0]["text"])
        self.assertFalse(result["isError"], "%s on %r: %s" % (name, damage, answer))
        return answer

    def class_source(self, damage):
        return self.call(damage, "get_class_source", {"class_name": CLASS})

    def method(self, damage, method_id):
        found = self.call(damage, "get_method_source", {"target": method_id})
        self.assertEqual(found["matched_count"], 1, (damage, method_id))
        return found["matches"][0]


class FixtureTests(unittest.TestCase):
    def test_every_damage_is_expected_and_changes_the_file(self):
        self.assertEqual(set(fixture.DAMAGE), set(EXPECTED))
        clean = fixture.make_rich_dex()[0]
        for name in fixture.DAMAGE:
            damaged = fixture.make_damaged_dex(name)
            self.assertEqual(len(damaged), len(clean), name)
            self.assertNotEqual(damaged, clean, name)

    def test_the_undamaged_class_is_written_whole_and_says_nothing(self):
        from droidasc.asc_client.asc_handler import AscHandler

        source = AscHandler().getclass(fixture.make_rich_dex()[0], CLASS)
        for expected in (
            "@Deprecated\npublic class Rich implements Runnable {",
            "public static final int COUNT = 7;",
            "} catch (Exception v0) {",
            "public static int plain()\n    {\n        return 2;\n    }",
            "public void run()\n    {\n        return;\n    }",
        ):
            self.assertIn(expected, source)
        for marker in (DEBUG, DATA, BODY, "// ASC: warning:"):
            self.assertNotIn(marker, source)


class SourceTests(DamagedDexTestCase):
    def test_each_damage_leaves_out_what_it_broke_and_says_so(self):
        clean = self.class_source(None)["source"]
        clean_methods = {m: self.method(None, m)["source"] for m in (GUARDED, PLAIN, RUN)}
        for damage, (marker, says, unchanged) in EXPECTED.items():
            with self.subTest(damage=damage):
                source = self.class_source(damage)["source"]
                first = source.split("\n", 1)[0]
                if marker is None:
                    # (nothing of this class is read through the map)
                    self.assertEqual(source, clean)
                else:
                    self.assertTrue(first.startswith(marker + " "), first)
                    self.assertIn(says, first)
                    self.assertEqual(source.count("// ASC: ") - clean.count("// ASC: ") <= 1, True)
                self.assertIn("class Rich", source)
                for method_id in unchanged:
                    self.assertEqual(
                        self.method(damage, method_id)["source"], clean_methods[method_id], method_id
                    )

    def test_unreadable_debug_info_changes_nothing_but_the_first_line(self):
        clean = self.class_source(None)["source"]
        for damage in DEBUG_DAMAGE:
            with self.subTest(damage=damage):
                first, rest = self.class_source(damage)["source"].split("\n", 1)
                self.assertTrue(first.startswith(DEBUG + " 1 method(s) of Lexample/Rich; (run: "), first)
                self.assertTrue(first.endswith(
                    "names of local variables and line numbers are missing, the code is not affected"), first)
                self.assertEqual(rest, clean)

    def test_the_reason_names_the_offset(self):
        reasons = {
            "debug_info_off outside the file": "debug_info_off 0x3fee11c is outside the file (0x",
            "debug_info_item cut off by the end of the file": "runs past the end of the file",
            "debug_info_item with a string index of nothing": "string index 65534 is outside the table (16 entries)",
            "debug_info_item with a register the method lacks": "register v9 of 2",
            "annotations_off outside the file": "annotations_off 0x3fee11c is outside the file",
            "annotation_item with a type index of nothing": "type index 65535 is outside the table (9 entries)",
            "static_values_off outside the file": "static_values_off 0x3fee11c is outside the file",
            "interfaces_off outside the file": "interfaces_off 0x3fee11c is outside the file",
            "try_items run past the end of the file": "the 65535 try_item(s) at 0x",
            "catch handler with a type index of nothing": "type index 127 is outside the table (9 entries)",
            "class_data_off outside the file": "class_data_off 0x3fee11c is outside the file",
        }
        for damage, reason in reasons.items():
            with self.subTest(damage=damage):
                self.assertIn(reason, self.class_source(damage)["source"].split("\n", 1)[0])

    def test_what_is_left_out_is_not_in_the_source(self):
        gone = {
            "annotations_off outside the file": "@Deprecated",
            "annotation_item with a type index of nothing": "@Deprecated",
            "static_values_off outside the file": "COUNT = 7",
            "interfaces_off outside the file": "implements Runnable",
            "try_items run past the end of the file": "catch (Exception",
            "catch handler with a type index of nothing": "catch (Exception",
            "code_off outside the file": "return 2;",
            "instructions run past the end of the file": "return 2;",
            "class_data_off outside the file": "COUNT",
        }
        clean = self.class_source(None)["source"]
        for damage, text in gone.items():
            with self.subTest(damage=damage):
                self.assertIn(text, clean)
                self.assertNotIn(text, self.class_source(damage)["source"])

    def test_a_method_without_its_body_is_still_declared(self):
        self.assertEqual(
            self.method("code_off outside the file", PLAIN)["source"], "    public static int plain();\n")
        self.assertEqual(
            self.method("instruction with a string index of nothing", RUN)["source"], "    public void run();\n")


class ConfidenceTests(DamagedDexTestCase):
    def test_unreadable_debug_info_keeps_the_tier(self):
        clean = self.class_source(None)["confidence"]
        for damage in DEBUG_DAMAGE:
            with self.subTest(damage=damage):
                confidence = self.class_source(damage)["confidence"]
                self.assertEqual(confidence["fidelity"], clean["fidelity"])
                self.assertNotIn("has_unreadable_dex_data", confidence)
                self.assertTrue(confidence["asc_markers"][0].startswith(DEBUG), confidence)
                self.assertEqual(confidence["asc_markers"][1:], clean["asc_markers"])
                # the method that lost its debug info is as clean as it was
                self.assertEqual(self.method(damage, RUN)["confidence"], {"fidelity": "clean_unverified"})

    def test_a_class_that_only_lost_debug_info_is_clean(self):
        from droidasc import mcp_server

        text = DEBUG + " 3 method(s) of La; (b: debug_info_off 0x3fee11c is outside the file)\nclass a {\n}\n"
        confidence = mcp_server._confidence_of(text)
        self.assertEqual(confidence["fidelity"], "clean_unverified")
        self.assertFalse(confidence["has_asc_synthetic"])
        self.assertFalse(confidence["has_unreadable_dex_data"])
        self.assertEqual(len(confidence["asc_markers"]), 1)
        verified = dict(confidence, compile_status="compiled_ok", gate_status="verified_zero_shifts",
                        has_gate_shifts=False)
        self.assertEqual(mcp_server._compute_fidelity(verified), "verified")

    def test_unreadable_data_is_degraded(self):
        for damage, (marker, _says, _unchanged) in EXPECTED.items():
            if marker not in (DATA, BODY):
                continue
            with self.subTest(damage=damage):
                confidence = self.class_source(damage)["confidence"]
                self.assertEqual(confidence["fidelity"], "degraded")
                self.assertIs(confidence["has_unreadable_dex_data"], True)
                self.assertTrue(confidence["asc_markers"][0].startswith(marker), confidence)

    def test_a_method_without_its_body_is_failed_and_the_others_are_not(self):
        for damage, method_id, others in (
            ("code_off outside the file", PLAIN, (RUN,)),
            ("instructions run past the end of the file", PLAIN, (RUN,)),
            ("instruction with a string index of nothing", RUN, (PLAIN,)),
        ):
            with self.subTest(damage=damage):
                confidence = self.method(damage, method_id)["confidence"]
                self.assertEqual(confidence["fidelity"], "failed")
                self.assertIs(confidence["decompiled_cleanly"], False)
                self.assertTrue(confidence["asc_markers"][0].startswith(BODY + " " + method_id + ": "))
                for other in others:
                    self.assertEqual(self.method(damage, other)["confidence"], {"fidelity": "clean_unverified"})

    def test_a_method_without_its_try_blocks_is_degraded(self):
        for damage in ("try_items run past the end of the file", "catch handler with a type index of nothing"):
            with self.subTest(damage=damage):
                confidence = self.method(damage, GUARDED)["confidence"]
                self.assertEqual(confidence["fidelity"], "degraded")
                self.assertIs(confidence["has_unreadable_dex_data"], True)
                self.assertEqual(self.method(damage, PLAIN)["confidence"], {"fidelity": "clean_unverified"})

    def test_the_markers_are_the_ones_the_rebuild_writes(self):
        from droidasc import mcp_server
        from droidasc.asc_core.core.dex import dex_manager

        self.assertEqual(mcp_server._DEBUG_INFO_MARKER, dex_manager.DEBUG_INFO_MARKER)
        self.assertEqual(mcp_server._DEX_DATA_MARKER, dex_manager.DEX_DATA_MARKER)
        self.assertEqual(mcp_server._METHOD_BODY_MARKER, dex_manager.METHOD_BODY_MARKER)
        self.assertEqual(
            (DEBUG, DATA, BODY),
            (dex_manager.DEBUG_INFO_MARKER, dex_manager.DEX_DATA_MARKER, dex_manager.METHOD_BODY_MARKER),
        )


class ToolTests(DamagedDexTestCase):
    def test_no_tool_fails_on_any_damage(self):
        for damage, (marker, _says, _unchanged) in EXPECTED.items():
            with self.subTest(damage=damage):
                self.class_source(damage)
                listed = self.call(damage, "list_methods", {"class_name": CLASS})
                fields = self.call(damage, "list_fields", {"class_name": CLASS})
                bytecode = self.call(damage, "get_dalvik_bytecode", {"class_name": CLASS})
                self.call(damage, "get_apk_summary", {})
                self.assertEqual(self.call(damage, "list_classes", {})["total"], 1)
                members_lost = damage == "class_data_off outside the file"
                self.assertEqual(listed["method_count"], 1 if members_lost else 3)
                self.assertEqual(fields["field_count"], 0 if members_lost else 1)
                self.assertEqual(bytecode["method_count"], 0 if members_lost else 3)
                for method in bytecode["methods"]:
                    self.method(damage, method["method_id"])
                    one = self.call(damage, "get_dalvik_bytecode", {"target": method["method_id"]})
                    self.assertEqual(one["method_count"], 1)
                # what could not be read is said by the tools that do not
                # show the source, too
                for answer in (fields, bytecode):
                    if marker is None:
                        self.assertNotIn("warnings", answer)
                    else:
                        self.assertEqual(len(answer["warnings"]), 1)
                        self.assertTrue(answer["warnings"][0].startswith(marker + " "))

    def test_the_bytecode_of_the_other_methods_is_the_same(self):
        def listing(damage):
            return {
                method["method_id"]: (method["instructions"], method["tries"])
                for method in self.call(damage, "get_dalvik_bytecode", {"class_name": CLASS})["methods"]
            }

        clean = listing(None)
        self.assertEqual(clean[PLAIN], (["0000: const/4 v0, 2", "0001: return v0"], []))
        for damage, (_marker, _says, unchanged) in EXPECTED.items():
            with self.subTest(damage=damage):
                found = listing(damage)
                for method_id in unchanged:
                    self.assertEqual(found[method_id], clean[method_id], method_id)
        # a method without its body has no instructions and no place in the file
        lost = self.call("code_off outside the file", "get_dalvik_bytecode", {"target": PLAIN})["methods"][0]
        self.assertEqual((lost["instructions"], lost["code_item_offset"]), ([], None))
        # a method without its try blocks keeps its instructions
        untried = listing("try_items run past the end of the file")[GUARDED]
        self.assertEqual(untried, (clean[GUARDED][0], []))

    def test_the_fields_keep_their_values_unless_the_values_are_what_broke(self):
        for damage in EXPECTED:
            if damage == "class_data_off outside the file":
                continue
            with self.subTest(damage=damage):
                field = self.call(damage, "list_fields", {"class_name": CLASS})["fields"][0]
                self.assertEqual(field["field_id"], CLASS + "->COUNT:I")
                if damage == "static_values_off outside the file":
                    self.assertNotEqual(field.get("initial_value"), "7")
                else:
                    self.assertEqual(field["initial_value"], "7")

    def test_a_code_search_finds_the_class_and_reports_no_error(self):
        for damage in EXPECTED:
            if damage == "class_data_off outside the file":
                continue
            with self.subTest(damage=damage):
                found = self.call(damage, "search_source", {"pattern": "callToMethod", "scope": "code"})
                self.assertNotIn("errors", found)
                self.assertEqual([match["class_id"] for match in found["matches"]], [CLASS])
        found = self.call("class_data_off outside the file", "search_source",
                          {"pattern": "AbstractMethodError", "scope": "code"})
        self.assertNotIn("errors", found)
        self.assertEqual([match["class_id"] for match in found["matches"]], [CLASS])


class RebuildTests(unittest.TestCase):
    """What the rebuilt DEX of a class holds."""

    def rebuilt(self, damage):
        from droidasc.asc_core.core.dex.dex_manager import DexManager

        dex = fixture.make_rich_dex()[0] if damage is None else fixture.make_damaged_dex(damage)
        manager = DexManager(memoryview(dex))
        return bytes(manager.extract_and_rebuild(CLASS)), manager.warnings

    def code_items(self, dex):
        """{method name: (tries_size, debug_info_off)} of the methods with code."""
        from droidasc.asc_core.utils.tinydex import DEX
        import struct

        found = {}
        # (the one class of the rebuilt DEX: its type ids are not sorted, so
        # it is not looked up by name)
        for method in DEX.parse(dex).classes[0].methods:
            if method.code_offset:
                found[method.name] = struct.unpack_from("<HI", dex, method.code_offset + 6)
        return found

    def test_the_rebuilt_dex_of_the_undamaged_class_has_its_debug_info(self):
        dex, warnings = self.rebuilt(None)
        self.assertEqual(warnings, [])
        items = self.code_items(dex)
        self.assertEqual(sorted(items), ["guarded", "plain", "run"])
        self.assertEqual(items["guarded"], (1, 0))
        self.assertNotEqual(items["run"][1], 0)

    def test_a_method_whose_debug_info_is_given_up_is_rebuilt_with_offset_zero(self):
        clean, _ = self.rebuilt(None)
        for damage in DEBUG_DAMAGE:
            with self.subTest(damage=damage):
                dex, warnings = self.rebuilt(damage)
                self.assertEqual(len(warnings), 1)
                self.assertEqual(self.code_items(dex)["run"], (0, 0))
                # nothing of the item that was given up is in the rebuilt DEX
                self.assertNotIn(b"msg\0", dex)
                self.assertIn(b"msg\0", clean)
                self.assertLess(len(dex), len(clean))

    def test_a_method_whose_try_blocks_are_given_up_is_rebuilt_without_them(self):
        for damage in ("try_items run past the end of the file", "catch handler with a type index of nothing"):
            with self.subTest(damage=damage):
                dex, _ = self.rebuilt(damage)
                self.assertEqual(self.code_items(dex)["guarded"], (0, 0))

    def test_a_method_whose_code_is_given_up_is_rebuilt_without_code(self):
        for damage, lost in (
            ("code_off outside the file", "plain"),
            ("instructions run past the end of the file", "plain"),
            ("instruction with a string index of nothing", "run"),
        ):
            with self.subTest(damage=damage):
                dex, _ = self.rebuilt(damage)
                self.assertEqual(sorted(self.code_items(dex)), sorted({"guarded", "plain", "run"} - {lost}))

    def test_a_class_def_outside_the_file_is_the_only_failure_of_the_class(self):
        from droidasc.asc_core.core.dex.dex_manager import DexManager
        from droidasc.asc_core.utils.dex_parser import DexItemError
        from droidasc.asc_core.utils.tinydex import DEX

        dex = fixture.make_rich_dex()[0]
        manager = DexManager(memoryview(dex))
        manager.dex.header.classes = (len(dex) - 8, 1)
        manager.dex.get_class = lambda name: DEX.parse(dex).get_class(name)
        with self.assertRaisesRegex(DexItemError, "class_def_item of Lexample/Rich; at 0x[0-9a-f]+ is outside the file"):
            manager.extract_and_rebuild(CLASS)


class ReaderTests(unittest.TestCase):
    """dex_parser.read_*: an item is read whole or not at all."""

    def limits(self, size):
        from droidasc.asc_core.utils.dex_parser import DexLimits

        return DexLimits(size, strings=16, types=9, protos=2, fields=1, methods=4)

    def test_debug_info_is_read_as_before(self):
        from droidasc.asc_core.utils import dex_parser

        data = b"\x01\x00\x03\x00\x10\x07\x0e\x00"
        strings, types = set(), set()
        plain = dex_parser.parse_debug_info(data, 0, strings, types)
        info, read_strings, read_types = dex_parser.read_debug_info(data, 0, self.limits(len(data)), 2, 3)
        self.assertEqual(info, plain)
        self.assertEqual((set(read_strings), set(read_types)), (strings, types))
        self.assertEqual((strings, types), ({15}, {6}))

    def test_debug_info_that_is_not_debug_info_is_refused(self):
        from droidasc.asc_core.utils.dex_parser import DexItemError, read_debug_info

        cases = {
            "outside the file": (b"\x01\x00\x00", 3),
            "runs past the end of the file": (b"\x01\x00\x03\x00", 0),
            "string index 99 is outside the table": (b"\x01\x01\x64\x00", 0),
            "type index 99 is outside the table": (b"\x01\x00\x03\x00\x01\x64\x00", 0),
            "register v2 of 2": (b"\x01\x00\x05\x02\x00", 0),
            "does not end": (b"\x01\x00" + b"\x0e" * 6000 + b"\x00", 0),
        }
        for reason, (data, off) in cases.items():
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(DexItemError, reason):
                    read_debug_info(data, off, self.limits(len(data)), 2, 3)
        # (a long item of a long method is one)
        data = b"\x01\x00" + b"\x0e" * 6000 + b"\x00"
        self.assertEqual(len(read_debug_info(data, 0, self.limits(len(data)), 2, 100)[0]["opcodes"]), 6001)

    def test_values_that_are_not_values_are_refused(self):
        from droidasc.asc_core.utils.dex_parser import DexItemError, read_annotation_item, read_encoded_array

        limits = self.limits(64)
        self.assertEqual(read_encoded_array(b"\x01\x04\x07", 0, limits)[0], [(4, b"\x07")])
        self.assertEqual(set(read_encoded_array(b"\x01\x17\x0f", 0, limits)[1][0]), {15})
        for reason, data in {
            "runs past the end of the file": b"\x02\x04\x07",
            "string index 16 is outside the table": b"\x01\x17\x10",
            "type index 9 is outside the table": b"\x01\x18\x09",
            "field index 1 is outside the table": b"\x01\x19\x01",
            "method index 4 is outside the table": b"\x01\x1a\x04",
        }.items():
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(DexItemError, reason):
                    read_encoded_array(data, 0, limits)
        with self.assertRaisesRegex(DexItemError, "runs past the end of the file"):
            # (an int of four bytes, two of them in the file)
            read_encoded_array(b"\x01\x64\x07\x07", 0, limits)
        item, refs = read_annotation_item(b"\x01\x04\x01\x0f\x17\x0e", 0, limits)
        self.assertEqual(item["annotation"]["type_idx"], 4)
        self.assertEqual((set(refs[0]), set(refs[1])), ({15, 14}, {4}))
        with self.assertRaisesRegex(DexItemError, "annotation_item at 0x0: type index 65535"):
            read_annotation_item(b"\x01\xff\xff\x03\x00", 0, limits)

    def test_what_an_item_names_comes_in_the_order_it_names_it(self):
        from droidasc.asc_core.utils.dex_parser import read_encoded_array

        _, refs = read_encoded_array(b"\x03\x17\x0f\x17\x02\x17\x09", 0, self.limits(64))
        self.assertEqual(list(refs[0]), [15, 2, 9])


class PrefilterTests(unittest.TestCase):
    """The code search asks the same question of the DEX as the rebuild."""

    def named(self, damage):
        from droidasc.asc_client.code_prefilter import DexScan
        from droidasc.asc_core.utils.tinydex import DEX

        dex = fixture.make_rich_dex()[0] if damage is None else fixture.make_damaged_dex(damage)
        strings = DEX.parse(dex).strings
        scan = DexScan(dex, [strings[i] for i in range(len(strings))])
        ((_name, _above, _interfaces, named),) = list(scan.classes())
        return None if named is None else {scan.strings[i] for i in named}

    def test_a_class_with_unreadable_debug_info_or_code_is_still_known(self):
        clean = self.named(None)
        self.assertIn("msg", clean)
        self.assertIn("token", clean)
        for damage in DEBUG_DAMAGE[:3]:
            with self.subTest(damage=damage):
                # (what the debug info named is not in the source either)
                self.assertEqual(self.named(damage), clean - {"msg", "Ljava/lang/String;"})
        # A debug_info_item the scan can read and the rebuild gives up for
        # what the scan does not look at (a register): the scan then knows
        # of more names than the source has, which loses no match.
        self.assertEqual(self.named(DEBUG_DAMAGE[3]), clean)
        for damage in ("code_off outside the file", "instructions run past the end of the file"):
            with self.subTest(damage=damage):
                self.assertEqual(self.named(damage), clean)
        self.assertEqual(self.named("map_off outside the file"), clean)

    def test_a_class_the_scan_cannot_read_is_kept_in_every_search(self):
        for damage in ("annotations_off outside the file", "static_values_off outside the file",
                       "class_data_off outside the file"):
            with self.subTest(damage=damage):
                self.assertIsNone(self.named(damage))


if __name__ == "__main__":
    unittest.main()
