import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import zipfile

SCRIPT = Path(__file__).with_name("extract_zips.py").resolve()


class ZipExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def archive(self, filename, members):
        with zipfile.ZipFile(self.root / filename, "w") as archive:
            for name, contents in members.items():
                archive.writestr(name, contents)

    def run_extractor(self, event=None):
        env = dict(os.environ)
        env.pop("GITHUB_EVENT_PATH", None)
        if event is not None:
            path = self.root / "event.json"
            path.write_text(json.dumps(event), encoding="utf-8")
            env["GITHUB_EVENT_PATH"] = str(path)
        return subprocess.run(["python3", str(SCRIPT)], cwd=self.root, env=env, capture_output=True, text=True)

    def test_release_archive_is_not_extracted(self):
        self.archive("node-checker-windows.zip", {"node-checker/node-checker-windows-amd64.exe": b"EXE"})
        self.archive("upload.zip", {"wrapper/example.txt": b"example"})
        event = {"commits": [{"added": ["node-checker-windows.zip", "upload.zip"]}]}
        result = self.run_extractor(event)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "node-checker-windows-amd64.exe").exists())
        self.assertEqual((self.root / "example.txt").read_bytes(), b"example")

    def test_manual_scan_also_skips_release_archive(self):
        self.archive("node-checker-windows.zip", {"node-checker/node-checker-windows-amd64.exe": b"EXE"})
        result = self.run_extractor()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "node-checker-windows-amd64.exe").exists())

    def test_traversal_rejected(self):
        self.archive("upload.zip", {"../escape.txt": b"escape"})
        result = self.run_extractor()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root.parent / "escape.txt").exists())

    def test_existing_file_not_overwritten(self):
        (self.root / "example.txt").write_text("old", encoding="utf-8")
        self.archive("upload.zip", {"wrapper/example.txt": b"new"})
        result = self.run_extractor()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "example.txt").read_text(encoding="utf-8"), "old")


if __name__ == "__main__":
    unittest.main()
