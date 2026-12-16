import pathlib
import json
import os
import tempfile
import textwrap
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

    def test_issue_aggregation_skips_malformed_trace_shapes(self):
        text = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        script = textwrap.dedent(text.split("          python3 - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
        with tempfile.TemporaryDirectory() as directory:
            traces = pathlib.Path(directory) / "crash-logs/run/node-traces"
            traces.mkdir(parents=True)
            malformed = [[], {"unlock": {}}, {"unlock": [None]},
                         {"unlock": [{"platform": "netflix", "evidence": []}]},
                         {"landing_country": 12, "unlock": []}]
            for i, data in enumerate(malformed):
                (traces / f"bad{i}.json").write_text(json.dumps(data), encoding="utf-8")
            (traces / "good.json").write_text(json.dumps({"unlock": [{
                "platform": "chatgpt_web", "outcome": "unlocked", "reason": "session_ok"
            }]}), encoding="utf-8")
            result = subprocess.run(["python3", "-c", script], cwd=directory,
                                    env={**os.environ, "RUN_URL": "https://example.invalid/run"},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            body = (pathlib.Path(directory) / "issue-body.md").read_text(encoding="utf-8")
            self.assertIn("chatgpt_web unlocked - session_ok -: 1", body)

    def test_issue_publication_is_explicit_opt_in(self):
        text = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?s)publish_results:.*?type: boolean\s+default: false")
        self.assertIn("if: ${{ always() && inputs.publish_results }}", text)
        self.assertRegex(text, r"(?s)- name: Upload diagnostic logs\s+if: \$\{\{ always\(\) && inputs.diagnostics \}\}")

    def test_issue_create_failure_runs_warning_under_pipefail(self):
        text = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        block = textwrap.dedent(
            text.split("          OLD_ISSUES=", 1)[1].split("\n\n      - name: Upload result artifact", 1)[0]
        )
        script = "OLD_ISSUES=" + block
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = pathlib.Path(directory) / "bin"
            bin_dir.mkdir()
            closed_log = pathlib.Path(directory) / "closed.log"
            gh_stub = bin_dir / "gh"
            gh_stub.write_text(
                f"""#!/usr/bin/env bash
if [ "$1" = "issue" ] && [ "$2" = "list" ]; then
  echo "123"
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "create" ]; then
  exit 1
fi
if [ "$1" = "issue" ] && [ "$2" = "close" ]; then
  echo "$@" >> "{closed_log}"
  exit 0
fi
exit 0
""",
                encoding="utf-8",
            )
            gh_stub.chmod(0o755)
            result = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", script],
                cwd=directory,
                env={**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("::warning::", result.stdout)
            self.assertFalse(closed_log.exists(), "old issue must not be closed when create fails")


if __name__ == "__main__":
    unittest.main()
