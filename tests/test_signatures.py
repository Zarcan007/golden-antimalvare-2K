import io
import sys
import types
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


events = types.ModuleType("watchdog.events")
events.FileSystemEventHandler = type("FileSystemEventHandler", (), {})
observers = types.ModuleType("watchdog.observers")
observers.Observer = type("Observer", (), {})
watchdog = types.ModuleType("watchdog")
watchdog.events = events
watchdog.observers = observers
sys.modules.setdefault("watchdog", watchdog)
sys.modules.setdefault("watchdog.events", events)
sys.modules.setdefault("watchdog.observers", observers)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import neon_antimalvare as scanner


class SignatureDatabaseTests(unittest.TestCase):
    def test_normalizes_sha256_and_decodes_byte_signatures(self):
        digest = "A" * 64
        hashes, patterns, version = scanner.parse_signature_db({
            "version": 2,
            "sha256": {digest: "sample"},
            "byte_signatures": [{"name": "sample bytes", "hex": "414243"}],
        })

        self.assertEqual(hashes, {digest.lower(): "sample"})
        self.assertEqual(patterns, [("sample bytes", b"ABC")])
        self.assertEqual(version, "2")

    def test_rejects_empty_byte_signatures(self):
        with self.assertRaisesRegex(ValueError, "cannot be empty"):
            scanner.parse_signature_db({"byte_signatures": [{"hex": ""}]})

    def test_rejects_non_object_and_malformed_hash_entries(self):
        with self.assertRaisesRegex(ValueError, "JSON object"):
            scanner.parse_signature_db([])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            scanner.parse_signature_db({"sha256": {"not-a-hash": "sample"}})

    def test_malformed_database_falls_back_to_builtin_rules(self):
        with TemporaryDirectory() as directory:
            db_file = Path(directory) / "signatures.json"
            db_file.write_text("[]", encoding="utf-8")
            with patch.object(scanner, "DB_FILE", db_file):
                hashes, patterns, version = scanner.load_db()

        self.assertEqual(hashes, {})
        self.assertEqual(version, "builtin")
        self.assertEqual(scanner._scan_bytes(b"ordinary file", (hashes, patterns, version))[0], "unknown")

    def test_rejects_an_oversized_byte_signature(self):
        raw_hex = "41" * (scanner.MAX_BYTE_SIGNATURE_SIZE + 1)
        with self.assertRaisesRegex(ValueError, "4096-byte limit"):
            scanner.parse_signature_db({"byte_signatures": [{"hex": raw_hex}]})


class NestedArchiveTests(unittest.TestCase):
    @staticmethod
    def make_zip(filename, content):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(filename, content)
        return stream.getvalue()

    def test_scans_signatures_in_nested_zip_members(self):
        nested = self.make_zip("eicar.txt", scanner.EICAR)
        outer = self.make_zip("inner.zip", nested)
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "outer.zip"
            archive.write_bytes(outer)
            result = scanner.scan_file(archive)

        self.assertEqual(result[4], "high")
        self.assertIn("inner.zip!eicar.txt", result[2])

    def test_stops_at_configured_nested_archive_depth(self):
        content = self.make_zip("eicar.txt", scanner.EICAR)
        for index in range(scanner.MAX_ARCHIVE_DEPTH + 1):
            content = self.make_zip(f"level-{index}.zip", content)
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "outer.zip"
            archive.write_bytes(content)
            result = scanner.scan_file(archive)

        self.assertEqual(result[4], "unknown")


class ConfigMigrationTests(unittest.TestCase):
    def test_moves_existing_settings_to_the_new_product_directory(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            legacy = root / "GoldenAntiMalvare2K"
            target = root / "NeonAntiMalvare2K"
            legacy.mkdir()
            (legacy / "signatures.json").write_text("{}", encoding="utf-8")
            with patch.object(scanner, "LEGACY_CONFIG", legacy), patch.object(scanner, "CONFIG", target):
                scanner.migrate_config()

            self.assertFalse(legacy.exists())
            self.assertEqual((target / "signatures.json").read_text(encoding="utf-8"), "{}")


if __name__ == "__main__":
    unittest.main()
