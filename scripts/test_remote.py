#!/usr/bin/env python3
"""Unit tests for scripts/remote.py issue matching and atomic artifact restore."""
import base64
import os
import stat
import tempfile
import unittest
from pathlib import Path

import remote


class RemoteHelperTests(unittest.TestCase):
    def test_issue_matching_requires_exact_title_body_marker_and_bot_author(self):
        pat = "REMOTE_EXEC_RESULT 12345"
        good = {
            "number": 1,
            "title": pat,
            "body": f"{pat}\n\ncommit: `abc1234`\n",
            "author": {"is_bot": True, "login": "app/github-actions"},
        }
        self.assertTrue(remote._is_matching_result_issue(good, pat))
        self.assertFalse(remote._is_matching_result_issue({**good, "author": {"is_bot": False, "login": "someone"}}, pat))
        self.assertFalse(remote._is_matching_result_issue({**good, "body": "spoofed body"}, pat))
        self.assertFalse(remote._is_matching_result_issue({**good, "title": "REMOTE_EXEC_RESULT 99999"}, pat))
        self.assertTrue(remote._is_matching_result_issue({**good, "author": {"is_bot": True, "login": "github-actions[bot]"}}, pat))

    def test_restore_artifact_atomic_replace_and_symlink_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                target = Path("out/result.txt")
                target.parent.mkdir(mode=0o700)
                target.write_bytes(b"old-content")

                # Bad size must leave existing file untouched.
                bad_b64 = base64.b64encode(b"new-data").decode("ascii")
                with self.assertRaises(ValueError):
                    remote.restore_artifact("out/result.txt", 999, bad_b64, {"out/result.txt"})
                self.assertEqual(target.read_bytes(), b"old-content")

                # Valid restore replaces atomically with 0600 mode and leaves no temp file.
                n = remote.restore_artifact("out/result.txt", len(b"new-data"), bad_b64, {"out/result.txt"})
                self.assertEqual(n, len(b"new-data"))
                self.assertEqual(target.read_bytes(), b"new-data")
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                self.assertEqual([p.name for p in target.parent.iterdir()], ["result.txt"])

                # Symlink target must not be followed.
                victim = Path("victim.txt")
                victim.write_bytes(b"keep-me")
                link = Path("out/link.txt")
                link.symlink_to(victim)
                remote.restore_artifact("out/link.txt", len(b"replaced"), base64.b64encode(b"replaced").decode("ascii"), {"out/link.txt"})
                self.assertEqual(victim.read_bytes(), b"keep-me")
                self.assertFalse(link.is_symlink())
                self.assertEqual(link.read_bytes(), b"replaced")
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
