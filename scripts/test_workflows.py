import pathlib
import json
import os
import tempfile
import textwrap
import subprocess
import unittest
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


class WorkflowSafetyTest(unittest.TestCase):
    def test_go_ci_watches_scripts_and_windows_entrypoints(self):
        text = (ROOT / ".github/workflows/go-ci.yml").read_text(encoding="utf-8")
        for event in ("push", "pull_request"):
            block_lines = []
            for line in text.split(f"  {event}:\n", 1)[1].splitlines():
                if line and not line.startswith("    "):
                    break
                block_lines.append(line)
            block = "\n".join(block_lines)
            for path in ("src/**", "scripts/**", "run.bat", ".github/workflows/go-ci.yml", ".github/workflows/node-checker-run.yml"):
                self.assertIn(f"- '{path}'", block, f"{event} does not watch {path}")

    def test_compile_gate_fails_on_first_pipeline(self):
        text = (ROOT / ".github/workflows/go-ci.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?s)- name: Compile and vet\s+working-directory: src\s+shell: bash -eo pipefail \{0\}")
        result = subprocess.run(["bash", "-eo", "pipefail", "-c", "false | cat; true | cat"], check=False)
        self.assertNotEqual(result.returncode, 0)

    def test_release_package_includes_config_documentation(self):
        workflow = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        step = workflow.split("      - name: Package tracked source and verify contents\n", 1)[1]
        script = textwrap.dedent(step.split("          python3 - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
        expected = {"README.md", "run.bat", "config.yaml", "docs/config.md", "node-checker-windows-amd64.exe"}
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for name in expected - {"node-checker-windows-amd64.exe"}:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((ROOT / name).read_bytes())
            runner = root / "runner"
            runner.mkdir()
            (runner / "node-checker-windows-amd64.exe").write_bytes(b"test executable")
            result = subprocess.run(["python3", "-c", script], cwd=root,
                                    env={**os.environ, "RUNNER_TEMP": str(runner)},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(root / "node-checker-windows.zip") as archive:
                self.assertEqual(set(archive.namelist()), {"node-checker/" + name for name in expected})
                self.assertEqual(archive.read("node-checker/docs/config.md"), (ROOT / "docs/config.md").read_bytes())
                self.assertIn("](docs/config.md)", archive.read("node-checker/README.md").decode("utf-8"))

    def test_windows_build_copies_config_documentation(self):
        raw = (ROOT / "src/build.bat").read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        self.assertGreater(raw.count(b"\r\n"), 0)
        self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"))
        text = raw.decode("utf-8")
        self.assertIn('if not exist "..\\docs\\config.md" (', text)
        self.assertIn('if not exist "release\\docs" mkdir "release\\docs"', text)
        self.assertIn('copy /Y "..\\docs\\config.md" "release\\docs\\" >nul', text)

    def test_issue_aggregation_skips_malformed_trace_shapes(self):
        text = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        script = textwrap.dedent(text.split("          python3 - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
        with tempfile.TemporaryDirectory() as directory:
            traces = pathlib.Path(directory) / "logs/example.com/2026-12-18_1200/node-traces"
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
            text.split("          OLD_ISSUES=", 1)[1].split("\n\n      - name:", 1)[0]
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

    def test_go_ci_failure_issue_is_reused_instead_of_spawning_new_ones(self):
        text = (ROOT / ".github/workflows/go-ci.yml").read_text(encoding="utf-8")
        body = text.rsplit("          EXISTING=", 1)[1].split("\n\n  windows-exporter:", 1)[0]
        script = "EXISTING=" + body
        # 标题里不能再带 run id：带 id 就只能每次新开一条，攒一堆已关闭记录。
        self.assertEqual(text.count('--title "Go CI failure"'), 2,
                         "编译门与 test 任务都应复用同一条失败 Issue")
        self.assertNotIn('--title "Go CI failure $GITHUB_RUN_ID"', text)

        cases = {
            # 已有开放 issue：追加评论，不新建
            "existing": ("42", ["issue comment 42"], ["issue create"]),
            # 没有开放 issue：新建一条
            "empty": ("", ["issue create --title Go CI failure"], ["issue comment"]),
        }
        for name, (listed, must_call, must_not_call) in cases.items():
            with tempfile.TemporaryDirectory() as directory:
                bin_dir = pathlib.Path(directory) / "bin"
                bin_dir.mkdir()
                calls = pathlib.Path(directory) / "calls.log"
                stub = bin_dir / "gh"
                stub.write_text(
                    "#!/usr/bin/env bash\n"
                    f'echo "$@" >> "{calls}"\n'
                    'if [ "$1" = "issue" ] && [ "$2" = "list" ]; then\n'
                    f"  [ -n '{listed}' ] && echo '{listed}'\n"
                    "  exit 0\n"
                    "fi\n"
                    "exit 0\n",
                    encoding="utf-8",
                )
                stub.chmod(0o755)
                ci_feedback = pathlib.Path(directory) / "ci-feedback.md"
                ci_feedback.write_text("CI failed: example", encoding="utf-8")
                result = subprocess.run(
                    ["bash", "-eo", "pipefail", "-c", script],
                    cwd=directory,
                    env={**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
                         "RUNNER_TEMP": directory, "GITHUB_RUN_ID": "1"},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                logged = calls.read_text(encoding="utf-8")
                for want in must_call:
                    self.assertIn(want, logged, f"{name}: {logged}")
                for unwanted in must_not_call:
                    self.assertNotIn(unwanted, logged, f"{name}: {logged}")

    def test_issue_aggregation_audit_categories_and_noise_filters(self):
        text = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        script = textwrap.dedent(text.split("          python3 - <<'PY'\n", 1)[1].split("\n          PY", 1)[0])
        with tempfile.TemporaryDirectory() as directory:
            run_dir = pathlib.Path(directory) / "logs/_runs/2026-12-17_1200"
            traces = run_dir / "node-traces"
            traces.mkdir(parents=True)
            # 覆盖：#N 去重、节点名含 auth/407 不串类、「协议或密码不匹配」归入 refused_or_reset
            (run_dir / "failed-nodes.log").write_text(
                "\n".join([
                    "#1 auth-407-node | 类型=ss | 入口=1.2.3.4:443 | 来源=a | 尝试=2次 | 失败分类=network | 原因=连接被对端提前关闭（协议或密码不匹配）",
                    "#1 dup | 类型=ss | 入口=1.2.3.4:443 | 来源=a | 尝试=2次 | 失败分类=network | 原因=连接超时",
                    "#2 normal | 类型=http | 入口=1.2.3.4:443 | 来源=a | 尝试=1次 | 失败分类=network | 原因=认证失败（密码 / UUID 错误）",
                ]) + "\n",
                encoding="utf-8",
            )
            # 覆盖：中性「已过滤 N 条日志」标题、去掉 raw_407/raw_429 裸数字误报、「内核节点解析」归入 parse
            (traces / "001_a.json").write_text(json.dumps({
                "type": "ss",
                "attempts": 1,
                "stages": [{"name": "第 1 次尝试 · 内核节点解析", "elapsed_ms": 1, "ok": True}],
                "kernel_logs": [
                    "--- 第 1 次尝试期间的进程级内核日志（已过滤 123 条日志，仍可能包含并发共享日志） ---",
                    'time="2026-12-17T00:00:00.407Z" level=debug msg="port 14290 ok"',
                    'time="2026-12-17T00:00:01.000Z" level=warn msg="HTTP 407 proxy auth required"',
                ],
                "unlock": [],
            }), encoding="utf-8")
            result = subprocess.run(["python3", "-c", script], cwd=directory,
                                    env={**os.environ, "RUN_URL": "https://example.invalid/run"},
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            body = (pathlib.Path(directory) / "issue-body.md").read_text(encoding="utf-8")
            self.assertIn("failed_lines=2 auth:1 refused_or_reset:1", body)
            self.assertIn("stage parse: ok=1 fail=0", body)
            self.assertIn("filtered=123", body)
            self.assertNotIn("raw_407:", body)
            self.assertNotIn("raw_429:", body)
            self.assertIn("http_407:1", body)


if __name__ == "__main__":
    unittest.main()
