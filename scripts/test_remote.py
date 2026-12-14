import contextlib
import io
import sys
import unittest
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
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            old = os.getcwd()
            os.chdir(tmp)
            try:
                self.assertEqual(remote.restore_artifact('dir/file', '3', 'YWJj', {'dir/file'}), 3)
                with open('dir/file', 'rb') as f:
                    self.assertEqual(f.read(), b'abc')
                for path, size, allowed in [('../escape','3',{'../escape'}), ('/tmp/escape','3',{'/tmp/escape'}), ('dir/file','4',{'dir/file'}), ('dir/file','3',set())]:
                    with self.subTest(path=path, size=size), self.assertRaises(ValueError):
                        remote.restore_artifact(path, size, 'YWJj', allowed)
                os.symlink('dir', 'link')
                with self.assertRaises(OSError):
                    remote.restore_artifact('link/file', '3', 'YWJj', {'link/file'})
                os.symlink('file', 'dir/link')
                with self.assertRaises(OSError):
                    remote.restore_artifact('dir/link', '3', 'YWJj', {'dir/link'})
            finally:
                os.chdir(old)


class RemoteIdentityTest(unittest.TestCase):
    def test_concurrent_runs_are_matched_by_nonce_branch_and_event(self):
        import json
        runs = [
            {"databaseId": 1, "displayTitle": "REMOTE_EXEC other", "event": "workflow_dispatch", "headBranch": "branch"},
            {"databaseId": 2, "displayTitle": "REMOTE_EXEC token", "event": "push", "headBranch": "branch"},
            {"databaseId": 3, "displayTitle": "REMOTE_EXEC token", "event": "workflow_dispatch", "headBranch": "other"},
            {"databaseId": 4, "displayTitle": "REMOTE_EXEC token", "event": "workflow_dispatch", "headBranch": "branch"},
        ]
        with mock.patch.object(remote, "gh", return_value=mock.Mock(returncode=0, stdout=json.dumps(runs))):
            self.assertEqual(remote.latest_run_id("branch", "token"), 4)

    def test_duplicate_marker_fails_closed(self):
        import json
        item = {"databaseId": 1, "displayTitle": "REMOTE_EXEC token", "event": "workflow_dispatch", "headBranch": "branch"}
        with mock.patch.object(remote, "gh", return_value=mock.Mock(returncode=0, stdout=json.dumps([item, item]))):
            with self.assertRaises(SystemExit):
                remote.latest_run_id("branch", "token")


if __name__ == "__main__":
    unittest.main()
