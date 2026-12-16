import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class RunBatSafetyTest(unittest.TestCase):
    def setUp(self):
        self.raw = (ROOT / "run.bat").read_bytes()
        self.text = self.raw.decode("utf-8")
        self.lines = self.text.splitlines()

    def test_utf8_no_bom_and_crlf(self):
        self.assertFalse(self.raw.startswith(b"\xef\xbb\xbf"))
        self.assertGreater(self.raw.count(b"\r\n"), 0)
        self.assertEqual(self.raw.count(b"\n"), self.raw.count(b"\r\n"))

    def test_disable_delayed_expansion_by_default_and_balanced(self):
        self.assertIn("setlocal EnableExtensions DisableDelayedExpansion", self.lines)
        enable_count = sum(1 for ln in self.lines if ln.strip().lower() == "setlocal enabledelayedexpansion")
        end_count = sum(1 for ln in self.lines if ln.strip().lower() == "endlocal")
        # Each temporary EnableDelayedExpansion scope must be matched by endlocal
        # (the run_error branch exits its scope explicitly before goto).
        self.assertEqual(end_count, enable_count + 1)

    def test_no_unquoted_positional_or_args_expansions(self):
        bad_echo = re.compile(r"(?i)^\s*echo\b.*%(?:~[a-z]*\d|ARGS%|CFG%)")
        bad_nested_set = re.compile(r'(?i)^\s*set\s+"ARGS=.*%~f1')
        for lineno, line in enumerate(self.lines, 1):
            self.assertIsNone(bad_echo.search(line), f"run.bat:{lineno} unescaped echo: {line}")
            self.assertIsNone(bad_nested_set.search(line), f"run.bat:{lineno} broken quote in set ARGS: {line}")

        # Every positional expansion must sit inside double quotes without nested quotes breaking it.
        pos_re = re.compile(r"%~[a-z]*\d")
        for lineno, line in enumerate(self.lines, 1):
            if not pos_re.search(line):
                continue
            self.assertRegex(line, r'"[^"]*%~[a-z]*\d[^"]*"', f"run.bat:{lineno} unquoted positional arg: {line}")


if __name__ == "__main__":
    unittest.main()
