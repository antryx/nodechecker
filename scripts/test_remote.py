import contextlib
import io
import sys
import unittest
from unittest import mock

import remote


class RemoteExitTest(unittest.TestCase):
    def run_main(self, conclusion, body):
        response = mock.Mock(returncode=0, stdout="[]", stderr="")
        with mock.patch.object(sys, "argv", ["remote.py", "--keep-issue", "sh", "false"]), \
             mock.patch.object(remote, "gh", return_value=response), \
             mock.patch.object(remote, "resolve_branch", return_value=("test", "test")), \
             mock.patch.object(remote, "ensure_branch_exists"), \
             mock.patch.object(remote, "dispatch"), \
             mock.patch.object(remote, "latest_run_id", return_value=42), \
             mock.patch.object(remote, "wait_run", return_value=conclusion), \
             mock.patch.object(remote, "find_result_issue", return_value=1), \
             mock.patch.object(remote, "read_issue", return_value=body), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as result:
                remote.main()
            return result.exception.code

    def test_exit_requires_success_and_valid_command_status(self):
        for conclusion, status, expected in [("success", "0", 0), ("success", "1", 1),
                                              ("failure", "0", 1), ("success", "n/a", 1)]:
            with self.subTest(conclusion=conclusion, status=status):
                self.assertEqual(self.run_main(conclusion, f"exit_code: `{status}`\n"), expected)
        self.assertEqual(self.run_main("success", "no status"), 1)


if __name__ == "__main__":
    unittest.main()
