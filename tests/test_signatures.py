import sys
import types
import unittest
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
import golden_antimalvare as scanner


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


if __name__ == "__main__":
    unittest.main()
