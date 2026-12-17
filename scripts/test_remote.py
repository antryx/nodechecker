import base64
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import remote


class RemoteExitTest(unittest.TestCase):
    def run_main(self, conclusion, body, capture=False):
        response = mock.Mock(returncode=0, stdout="[]", stderr="")
        output = io.StringIO()
        with mock.patch.object(sys, "argv", ["remote.py", "--keep-issue", "sh", "false"]), \
             mock.patch.object(remote, "gh", return_value=response), \
             mock.patch.object(remote, "resolve_branch", return_value=("test", "test")), \
             mock.patch.object(remote, "ensure_branch_exists"), \
             mock.patch.object(remote, "dispatch"), \
             mock.patch.object(remote, "latest_run_id", return_value=42), \
             mock.patch.object(remote, "wait_run", return_value=conclusion), \
             mock.patch.object(remote, "find_result_issue", return_value=1), \
             mock.patch.object(remote, "read_issue", return_value=body), \
             contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                remote.main()
            return (result.exception.code, output.getvalue()) if capture else result.exception.code

    def test_console_backticks_do_not_truncate_output(self):
        body = "exit_code: `0`\n\n```console\nfirst\n```\nlast\n```\n"
        code, output = self.run_main("success", body, capture=True)
        self.assertEqual(code, 0)
        self.assertIn("last", output)

    def test_console_artifact_lines_are_not_restored(self):
        body = "exit_code: `0`\n```console\nARTIFACT fake 3 YWJj\n```\n"
        with mock.patch.object(remote, "restore_artifact") as restore:
            self.assertEqual(self.run_main("success", body), 0)
            restore.assert_not_called()

    def test_missing_output_block_fails_closed(self):
        self.assertIsInstance(self.run_main("success", "exit_code: `0`\n"), str)

    def test_console_cannot_supply_missing_exit_code(self):
        body = "```console\nexit_code: `0`\n```\n"
        self.assertEqual(self.run_main("success", body), 1)

    def test_exit_requires_success_and_valid_command_status(self):
        for conclusion, status, expected in [("success", "0", 0), ("success", "1", 1),
                                              ("failure", "0", 1), ("success", "n/a", 1)]:
            with self.subTest(conclusion=conclusion, status=status):
                self.assertEqual(self.run_main(conclusion, f"exit_code: `{status}`\n```console\n\n```\n"), expected)
        self.assertEqual(self.run_main("success", "no status\n```console\n\n```\n"), 1)


class ArtifactSafetyTest(unittest.TestCase):
    def test_paths_size_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(remote.restore_artifact("dir/file", "3", "YWJj", {"dir/file"}), 3)
                with open("dir/file", "rb") as f:
                    self.assertEqual(f.read(), b"abc")
                for path, size, allowed in [
                    ("../escape", "3", {"../escape"}),
                    ("/tmp/escape", "3", {"/tmp/escape"}),
                    ("dir/file", "4", {"dir/file"}),
                    ("dir/file", "3", set()),
                ]:
                    with self.subTest(path=path, size=size), self.assertRaises(ValueError):
                        remote.restore_artifact(path, size, "YWJj", allowed)
                os.symlink("dir", "link")
                with self.assertRaises(OSError):
                    remote.restore_artifact("link/file", "3", "YWJj", {"link/file"})
                os.symlink("file", "dir/link")
                with self.assertRaises(OSError):
                    remote.restore_artifact("dir/link", "3", "YWJj", {"dir/link"})
            finally:
                os.chdir(old)

    def test_atomic_replace_preserves_existing_on_error_and_leaves_no_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.getcwd()
            os.chdir(tmp)
            try:
                target = Path("out/result.txt")
                target.parent.mkdir(mode=0o700)
                target.write_bytes(b"old-content")

                encoded = base64.b64encode(b"new-data").decode("ascii")
                with self.assertRaises(ValueError):
                    remote.restore_artifact("out/result.txt", 999, encoded, {"out/result.txt"})
                self.assertEqual(target.read_bytes(), b"old-content")

                n = remote.restore_artifact("out/result.txt", len(b"new-data"), encoded, {"out/result.txt"})
                self.assertEqual(n, len(b"new-data"))
                self.assertEqual(target.read_bytes(), b"new-data")
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                self.assertEqual([p.name for p in target.parent.iterdir()], ["result.txt"])
            finally:
                os.chdir(old)


class RemoteIdentityTest(unittest.TestCase):
    def test_concurrent_runs_are_matched_by_nonce_branch_and_event(self):
        runs = [
            {"databaseId": 1, "displayTitle": "REMOTE_EXEC other", "event": "workflow_dispatch", "headBranch": "branch"},
            {"databaseId": 2, "displayTitle": "REMOTE_EXEC token", "event": "push", "headBranch": "branch"},
            {"databaseId": 3, "displayTitle": "REMOTE_EXEC token", "event": "workflow_dispatch", "headBranch": "other"},
            {"databaseId": 4, "displayTitle": "REMOTE_EXEC token", "event": "workflow_dispatch", "headBranch": "branch"},
        ]
        with mock.patch.object(remote, "gh", return_value=mock.Mock(returncode=0, stdout=json.dumps(runs))):
            self.assertEqual(remote.latest_run_id("branch", "token"), 4)

    def test_duplicate_marker_fails_closed(self):
        item = {"databaseId": 1, "displayTitle": "REMOTE_EXEC token", "event": "workflow_dispatch", "headBranch": "branch"}
        with mock.patch.object(remote, "gh", return_value=mock.Mock(returncode=0, stdout=json.dumps([item, item]))):
            with self.assertRaises(SystemExit):
                remote.latest_run_id("branch", "token")

    def test_issue_matching_requires_exact_title_body_marker_and_bot_author(self):
        pat = "REMOTE_EXEC_RESULT 12345"
        good = {
            "number": 1,
            "title": pat,
            "body": f"{pat}\n\ncommit: `abc1234`\n",
            "author": {"is_bot": True, "login": "app/github-actions"},
        }
        self.assertTrue(remote._is_matching_result_issue(good, pat))
        self.assertTrue(remote._is_matching_result_issue({**good, "author": {"is_bot": True, "login": "github-actions[bot]"}}, pat))
        self.assertFalse(remote._is_matching_result_issue({**good, "author": {"is_bot": False, "login": "someone"}}, pat))
        self.assertFalse(remote._is_matching_result_issue({**good, "body": "spoofed body"}, pat))
        self.assertFalse(remote._is_matching_result_issue({**good, "title": "REMOTE_EXEC_RESULT 99999"}, pat))


class RemoteTimeoutTest(unittest.TestCase):
    def test_timeout_min_validation(self):
        for bad in ("0", "-5", "abc"):
            with self.subTest(raw=bad), self.assertRaises(Exception):
                remote._positive_int(bad)
        self.assertEqual(remote._positive_int("15"), 15)

    def test_wait_run_enforces_custom_timeout(self):
        resp = mock.Mock(returncode=0, stdout=json.dumps({"status": "in_progress", "conclusion": ""}))
        with mock.patch.object(remote, "gh", return_value=resp), \
             mock.patch.object(remote.time, "monotonic", side_effect=[0, 1, 2, 121]), \
             mock.patch.object(remote.time, "sleep"), \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                remote.wait_run(99, timeout_sec=120)
        self.assertIn(">2m", str(exc.exception))

    def test_wait_run_handles_subprocess_timeout(self):
        with mock.patch.object(remote, "gh", side_effect=remote.subprocess.TimeoutExpired("gh", 120)), \
             mock.patch.object(remote.time, "monotonic", return_value=0), \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                remote.wait_run(99, timeout_sec=120)
        self.assertIn(">2m", str(exc.exception))

    def test_parse_artifact_lines_handles_spaces_and_empty(self):
        items = remote.parse_artifact_lines("ARTIFACT my dir/a.txt 5 aGVsbG8=\nARTIFACT empty.txt 0 \n")
        self.assertEqual(items, [("my dir/a.txt", "5", "aGVsbG8="), ("empty.txt", "0", "")])
        with self.assertRaises(SystemExit):
            remote.validate_artifact_requests(["./config.yaml"])
        with self.assertRaises(SystemExit):
            remote.validate_artifact_requests(["a,b.txt"])

    def test_main_rejects_empty_fuzz_and_bench_args(self):
        for mode in ("fuzz", "bench"):
            with self.subTest(mode=mode), \
                 mock.patch.object(sys, "argv", ["remote.py", mode]), \
                 self.assertRaises(SystemExit) as exc:
                remote.main()
            self.assertIn("缺少命令参数", str(exc.exception))

    def test_main_passes_timeout_min_to_wait_run(self):
        response = mock.Mock(returncode=0, stdout="[]", stderr="")
        body = "exit_code: `0`\n```console\nok\n```\n"
        with mock.patch.object(sys, "argv", ["remote.py", "--keep-issue", "--timeout-min", "7", "sh", "true"]), \
             mock.patch.object(remote, "gh", return_value=response), \
             mock.patch.object(remote, "resolve_branch", return_value=("test", "test")), \
             mock.patch.object(remote, "ensure_branch_exists"), \
             mock.patch.object(remote, "dispatch"), \
             mock.patch.object(remote, "latest_run_id", return_value=42), \
             mock.patch.object(remote, "wait_run", return_value="success") as wait_mock, \
             mock.patch.object(remote, "find_result_issue", return_value=1), \
             mock.patch.object(remote, "read_issue", return_value=body), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                remote.main()
        self.assertEqual(result.exception.code, 0)
        wait_mock.assert_called_once_with(42, timeout_sec=420)


if __name__ == "__main__":
    unittest.main()
