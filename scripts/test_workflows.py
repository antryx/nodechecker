import pathlib
import re
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class WorkflowSafetyTest(unittest.TestCase):
    def test_compile_gate_fails_on_first_pipeline(self):
        text = (ROOT / ".github/workflows/go-ci.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?s)- name: Compile and vet\s+working-directory: src\s+shell: bash -eo pipefail \{0\}")
        result = subprocess.run(["bash", "-eo", "pipefail", "-c", "false | cat; true | cat"], check=False)
        self.assertNotEqual(result.returncode, 0)

    def test_issue_publication_is_explicit_opt_in(self):
        text = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?s)publish_results:.*?type: boolean\s+default: false")
        self.assertIn("if: ${{ always() && inputs.publish_results }}", text)
        self.assertRegex(text, r"(?s)- name: Upload diagnostic logs\s+if: \$\{\{ always\(\) && inputs.diagnostics \}\}")


if __name__ == "__main__":
    unittest.main()
