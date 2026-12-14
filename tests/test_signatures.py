import hashlib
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

    def test_detects_signatures_split_across_read_chunks(self):
        with TemporaryDirectory() as directory:
            sample = Path(directory) / "chunk-boundary.bin"
            sample.write_bytes(b"A" * (1024 * 1024 - 10) + scanner.EICAR)
            result = scanner.scan_file(sample)

        self.assertEqual(result[4], "high")

    def test_reports_incomplete_when_nested_archive_depth_is_exceeded(self):
        content = self.make_zip("eicar.txt", scanner.EICAR)
        for index in range(scanner.MAX_ARCHIVE_DEPTH + 2):
            content = self.make_zip(f"level-{index}.zip", content)
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "outer.zip"
            archive.write_bytes(content)
            result = scanner.scan_file(archive)

        self.assertEqual(result[4], "error")
        self.assertEqual(result[3], "Scan incomplete")

    def test_reports_incomplete_when_archive_size_budget_is_exceeded(self):
        archive_bytes = self.make_zip("sample.txt", b"0123456789")
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "limited.zip"
            archive.write_bytes(archive_bytes)
            with patch.object(scanner, "MAX_ARCHIVE_TOTAL_SIZE", 5):
                result = scanner.scan_file(archive)

        self.assertEqual(result[4], "error")
        self.assertEqual(result[3], "Scan incomplete")


class CompatibilityDownloadTests(unittest.TestCase):
    def test_discovers_wine_and_proton_download_directories(self):
        with TemporaryDirectory() as directory:
            home = Path(directory)
            wine_prefix = home / "custom-wine"
            wine_downloads = wine_prefix / "drive_c/users/alice/Downloads"
            proton_prefix = home / ".steam/steam/steamapps/compatdata/123/pfx"
            proton_downloads = proton_prefix / "drive_c/users/player/Downloads"
            wine_downloads.mkdir(parents=True)
            proton_downloads.mkdir(parents=True)

            roots = scanner.compatibility_download_roots(
                home=home,
                env={"WINEPREFIX": str(wine_prefix)},
                platform="linux",
            )

        self.assertEqual(set(roots), {wine_downloads, proton_downloads})

    def test_discovers_crossover_bottle_downloads_on_macos(self):
        with TemporaryDirectory() as directory:
            home = Path(directory)
            downloads = (
                home / "Library/Application Support/CrossOver/Bottles/Office/"
                "drive_c/users/alice/Downloads"
            )
            downloads.mkdir(parents=True)
            roots = scanner.compatibility_download_roots(home=home, env={}, platform="darwin")

        self.assertEqual(roots, [downloads])

    def test_does_not_add_compatibility_roots_on_windows(self):
        self.assertEqual(
            scanner.compatibility_download_roots(home="/tmp/empty", env={}, platform="win32"),
            [],
        )


class ReleaseUpdateTests(unittest.TestCase):
    def make_release(self, name="GoldenAntiMalvare2KSetup.exe", **overrides):
        asset = {
            "name": name,
            "browser_download_url": (
                "https://github.com/Zarcan007/golden-antimalvare-2K/"
                "releases/download/v0.7.0/" + name
            ),
            "digest": "sha256:" + "a" * 64,
        }
        release = {
            "tag_name": "v0.7.0",
            "draft": False,
            "prerelease": False,
            "assets": [asset],
            "html_url": "https://github.com/Zarcan007/golden-antimalvare-2K/releases/tag/v0.7.0",
        }
        release.update(overrides)
        return release

    def test_selects_platform_asset_from_a_new_stable_release(self):
        windows_update = scanner.parse_latest_release(
            self.make_release(), current_version="0.6.0", platform="windows"
        )
        self.assertEqual(windows_update["version"], "0.7.0")
        self.assertEqual(windows_update["name"], "GoldenAntiMalvare2KSetup.exe")
        self.assertEqual(windows_update["sha256"], "a" * 64)

        linux_release = self.make_release(
            name="golden-antimalvare-2k_0.7.0_all.deb"
        )
        linux_update = scanner.parse_latest_release(
            linux_release, current_version="0.6.0", platform="linux"
        )
        self.assertEqual(linux_update["name"], "golden-antimalvare-2k_0.7.0_all.deb")

        macos_release = self.make_release(
            name="GoldenAntiMalvare2K-macOS.dmg", tag_name="v0.8.0"
        )
        macos_update = scanner.parse_latest_release(
            macos_release, current_version="0.7.0", platform="darwin"
        )
        self.assertEqual(macos_update["name"], "GoldenAntiMalvare2K-macOS.dmg")
        self.assertEqual(macos_update["version"], "0.8.0")

    def test_skips_current_draft_and_prerelease_versions(self):
        self.assertIsNone(scanner.parse_latest_release(self.make_release(), "0.7.0", "windows"))
        with self.assertRaisesRegex(ValueError, "not stable"):
            scanner.parse_latest_release(self.make_release(prerelease=True), "0.6.0", "windows")
        with self.assertRaisesRegex(ValueError, "not stable"):
            scanner.parse_latest_release(self.make_release(draft=True), "0.6.0", "windows")

    def test_handles_release_without_an_asset_for_this_platform(self):
        release = self.make_release(
            name="GoldenAntiMalvare2K-macOS.dmg", tag_name="v0.8.0"
        )
        update = scanner.parse_latest_release(release, "0.7.0", "windows")
        self.assertEqual(update["version"], "0.8.0")
        self.assertFalse(update["asset_available"])

    def test_rejects_missing_digest_and_untrusted_asset_url(self):
        release = self.make_release()
        release["assets"][0]["digest"] = None
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            scanner.parse_latest_release(release, "0.6.0", "windows")

        release = self.make_release()
        release["assets"][0]["browser_download_url"] = "https://example.com/installer.exe"
        with self.assertRaisesRegex(ValueError, "official GitHub"):
            scanner.parse_latest_release(release, "0.6.0", "windows")

    def test_downloads_only_when_github_digest_matches(self):
        payload = b"verified installer"
        asset = {
            "name": "GoldenAntiMalvare2KSetup.exe",
            "url": (
                "https://github.com/Zarcan007/golden-antimalvare-2K/"
                "releases/download/v0.7.0/GoldenAntiMalvare2KSetup.exe"
            ),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

        class Response(io.BytesIO):
            headers = {"Content-Length": str(len(payload))}

            def geturl(self):
                return "https://objects.githubusercontent.com/release-assets/file"

        with TemporaryDirectory() as directory:
            with patch.object(scanner.urllib.request, "urlopen", side_effect=lambda *args, **kwargs: Response(payload)):
                downloaded = scanner.download_release_asset(asset, directory)
            self.assertEqual(downloaded.read_bytes(), payload)

            asset["sha256"] = "0" * 64
            with patch.object(scanner.urllib.request, "urlopen", side_effect=lambda *args, **kwargs: Response(payload)):
                with self.assertRaisesRegex(ValueError, "does not match"):
                    scanner.download_release_asset(asset, directory)
            self.assertEqual(list(Path(directory).glob("*.part")), [])

    def test_rejects_untrusted_redirect_and_asset_path(self):
        payload = b"installer"
        asset = {
            "name": "GoldenAntiMalvare2KSetup.exe",
            "url": (
                "https://github.com/Zarcan007/golden-antimalvare-2K/"
                "releases/download/v0.7.0/GoldenAntiMalvare2KSetup.exe"
            ),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

        class RedirectedResponse(io.BytesIO):
            headers = {"Content-Length": str(len(payload))}

            def geturl(self):
                return "https://example.com/installer.exe"

        with TemporaryDirectory() as directory:
            with patch.object(scanner.urllib.request, "urlopen", return_value=RedirectedResponse(payload)):
                with self.assertRaisesRegex(ValueError, "untrusted host"):
                    scanner.download_release_asset(asset, directory)
            self.assertEqual(list(Path(directory).iterdir()), [])

            asset["name"] = "../installer.exe"
            with self.assertRaisesRegex(ValueError, "filename"):
                scanner.download_release_asset(asset, directory)


if __name__ == "__main__":
    unittest.main()
