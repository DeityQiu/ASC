import mmap
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import zipfile

from dex_fixture import make_dex
from droidasc.asc_client import apk_handler
from droidasc.asc_client.apk import dex_reader, loader, worker


class LoaderTests(unittest.TestCase):
    def test_stored_and_deflated_entries_round_trip(self):
        payload = make_dex()
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            with self.subTest(compression=compression):
                with tempfile.TemporaryDirectory() as directory:
                    apk = Path(directory) / "fixture.apk"
                    with zipfile.ZipFile(apk, "w", compression=compression) as archive:
                        archive.writestr("classes.dex", payload)
                        archive.writestr("assets/classes2.dex", b"ignored")

                    with apk.open("rb") as fp, mmap.mmap(
                        fp.fileno(), 0, access=mmap.ACCESS_READ
                    ) as mm:
                        entries = loader._parse_cd_dex_entries(mm)
                        self.assertEqual([entry[0] for entry in entries], ["classes.dex"])
                        self.assertEqual(loader._inflate_dex(mm, entries[0]), payload)

    def test_deflate_cancellation_and_malformed_apk_are_clean(self):
        payload = make_dex()
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "fixture.apk"
            with zipfile.ZipFile(
                apk, "w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                archive.writestr("classes.dex", payload)

            with apk.open("rb") as fp, mmap.mmap(
                fp.fileno(), 0, access=mmap.ACCESS_READ
            ) as mm:
                entry = loader._parse_cd_dex_entries(mm)[0]
                cancelled = threading.Event()
                cancelled.set()
                self.assertIsNone(loader._inflate_dex(mm, entry, cancelled))

        with self.assertRaisesRegex(ValueError, "EOCD not found"):
            loader._parse_cd_dex_entries(b"broken")


class DexReaderTests(unittest.TestCase):
    def test_class_lookup_and_listing_share_the_same_string_reader(self):
        dex = make_dex()

        self.assertTrue(dex_reader._dex_defines_class(dex, b"Lexample/Test;"))
        self.assertFalse(dex_reader._dex_defines_class(dex, b"Lexample/Missing;"))
        self.assertEqual(dex_reader.list_dex_classes(dex), ["Lexample/Test;"])
        self.assertEqual(
            dex_reader.list_dex_classes(
                dex,
                prefix="Lexample",
                prefix_bytes=b"Lexample",
            ),
            ["Lexample/Test;"],
        )
        self.assertEqual(
            dex_reader.list_dex_classes(
                dex,
                prefix="Lmissing",
                prefix_bytes=b"Lmissing",
            ),
            [],
        )

    def test_invalid_header_preserves_lookup_and_listing_contracts(self):
        self.assertEqual(dex_reader._find_type_idx(b"broken", b"LTest;"), -1)
        with self.assertRaisesRegex(ValueError, "invalid DEX header"):
            dex_reader.list_dex_classes(b"broken")


class WorkerTests(unittest.TestCase):
    def tearDown(self):
        worker._close_worker_apk()

    def test_worker_reuses_and_closes_its_process_local_mmap(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "fixture.apk"
            apk.write_bytes(b"mapped")

            first = worker._get_worker_apk_mm(str(apk))
            second = worker._get_worker_apk_mm(str(apk))
            self.assertIs(first, second)

            worker._close_worker_apk()
            self.assertIsNone(worker._WORKER_APK_PATH)
            self.assertIsNone(worker._WORKER_APK_FP)
            self.assertIsNone(worker._WORKER_APK_MM)

    def test_process_context_keeps_windows_on_spawn_default(self):
        if os.name == "nt":
            self.assertIsNone(worker._process_pool_context())


class FacadeTests(unittest.TestCase):
    def test_public_facade_does_not_reexport_moved_private_helpers(self):
        self.assertTrue(hasattr(apk_handler, "ApkHandler"))
        self.assertFalse(hasattr(apk_handler, "_inflate_dex"))
        self.assertFalse(hasattr(apk_handler, "_parse_cd_dex_entries"))
        self.assertFalse(hasattr(apk_handler, "_findrefs_worker"))

    def test_single_dex_lookup_avoids_a_useless_thread_pool(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "fixture.apk"
            with zipfile.ZipFile(
                apk, "w", compression=zipfile.ZIP_DEFLATED
            ) as archive:
                archive.writestr("classes.dex", make_dex())

            handler = apk_handler.ApkHandler(str(apk), max_workers=8)
            with mock.patch.object(apk_handler, "ThreadPoolExecutor") as executor:
                dex_name, dex = handler.get_class_dex("Lexample/Test;")

            executor.assert_not_called()
            self.assertEqual(dex_name, "classes.dex")
            self.assertTrue(dex.startswith(b"dex"))

            with self.assertRaises(ValueError):
                apk_handler.ApkHandler(
                    str(apk), max_workers=0
                ).get_class_dex("Lexample/Test;")


if __name__ == "__main__":
    unittest.main()


class HardenedArchiveTests(unittest.TestCase):
    """Archives that Android loads but a strict ZIP reader rejects."""

    def _apk(self, directory, compression=zipfile.ZIP_STORED, force_zip64=False):
        apk = Path(directory) / "fixture.apk"
        with zipfile.ZipFile(apk, "w", compression=compression) as archive:
            if force_zip64:
                with archive.open("classes.dex", "w", force_zip64=True) as entry:
                    entry.write(make_dex())
            else:
                archive.writestr("classes.dex", make_dex())
        return apk

    def test_unknown_compression_method_is_read_as_stored(self):
        import struct

        payload = bytes(make_dex())
        with tempfile.TemporaryDirectory() as directory:
            apk = self._apk(directory)
            data = bytearray(apk.read_bytes())
            central = data.rfind(b"PK\x01\x02")
            local = data.find(b"PK\x03\x04")
            # method 0x1234 and a wrong compressed size, in both headers
            for header, method_off, size_off in ((central, 10, 20), (local, 8, 18)):
                struct.pack_into("<H", data, header + method_off, 0x1234)
                struct.pack_into("<I", data, header + size_off, 7)
            apk.write_bytes(data)

            with apk.open("rb") as fp, mmap.mmap(
                fp.fileno(), 0, access=mmap.ACCESS_READ
            ) as mm:
                entry = loader._parse_cd_dex_entries(mm)[0]
                self.assertEqual(entry[4], 0x1234)
                self.assertEqual(loader._inflate_dex(mm, entry), payload)
            self.assertEqual(
                apk_handler.ApkHandler(str(apk)).list_classes(), ["Lexample/Test;"]
            )

    def test_zip64_central_directory_is_located(self):
        import struct

        payload = bytes(make_dex())
        with tempfile.TemporaryDirectory() as directory:
            apk = self._apk(directory)
            data = bytearray(apk.read_bytes())
            eocd = data.rfind(b"PK\x05\x06")
            entries, cd_size, cd_off = struct.unpack_from("<HII", data, eocd + 10)
            record_off = eocd
            record = struct.pack(
                "<4sQHHIIQQQQ", b"PK\x06\x06", 44, 45, 45, 0, 0,
                entries, entries, cd_size, cd_off)
            locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, record_off, 1)
            # saturate the 32-bit fields so only the ZIP64 record is usable
            struct.pack_into("<II", data, eocd + 12, 0xFFFFFFFF, 0xFFFFFFFF)
            apk.write_bytes(bytes(data[:eocd]) + record + locator + bytes(data[eocd:]))

            with apk.open("rb") as fp, mmap.mmap(
                fp.fileno(), 0, access=mmap.ACCESS_READ
            ) as mm:
                entries = loader._parse_cd_dex_entries(mm)
                self.assertEqual([entry[0] for entry in entries], ["classes.dex"])
                self.assertEqual(loader._inflate_dex(mm, entries[0]), payload)

    def test_saturated_offsets_without_zip64_record_are_rejected(self):
        import struct

        with tempfile.TemporaryDirectory() as directory:
            apk = self._apk(directory)
            data = bytearray(apk.read_bytes())
            eocd = data.rfind(b"PK\x05\x06")
            struct.pack_into("<I", data, eocd + 16, 0xFFFFFFFF)
            with self.assertRaisesRegex(ValueError, "ZIP64 locator not found"):
                loader._parse_cd_dex_entries(bytes(data))
