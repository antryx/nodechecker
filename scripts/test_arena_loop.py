import argparse
import contextlib
import io
import json
import os
import re
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import arena_loop as loop


ROOT = Path(__file__).resolve().parent.parent
SHA = "a" * 40
LOG = """[就绪] 共载入 132 个节点（严格 1:1 模式）
[导出模式] 按来源拆分：2 个来源各自导出一份 CSV
[警告] https://private.example/sub?token=SECRET
[1/132] × node-secret (vless) | 0.00 MB/s | endpoint-secret
[汇总] 共 132 行：存活 7（未测速）、不可达 125、重测 14（含预检总用时 12.3s）
[失败分布] 超时 100 / 认证失败 10 / 其他 5 / 其余 10
[诊断] 节点链路 132/132 份
[完成] 2 份 CSV → output
"""


class EvidenceTest(unittest.TestCase):
    def test_aggregate_only_and_no_speed(self):
        evidence = loop.parse_evidence(LOG, outcome="success", run_id=42, sha=SHA, attempt=1)
        self.assertEqual(evidence["conclusion"], "success")
        self.assertTrue(evidence["summary_found"])
        self.assertEqual((evidence["parsed_nodes"], evidence["rows"], evidence["alive"], evidence["dead"]), (132, 132, 7, 125))
        self.assertEqual((evidence["sources"], evidence["csv_files"], evidence["retried"]), (2, 2, 14))
        self.assertFalse(evidence["speed"]["enabled"])
        self.assertEqual(evidence["failure_reasons"], {"超时": 100, "认证失败": 10, "其他": 5, "其余": 10})
        self.assertEqual(evidence["trace"], {"written": 132, "total": 132})
        for secret in ("private.example", "SECRET", "node-secret", "endpoint-secret"):
            self.assertNotIn(secret, loop.json_text(evidence))
            self.assertNotIn(secret, loop.render_summary(evidence))

    def test_speed_cancelled_and_budget_fields(self):
        text = "[汇总] 共 10 行：存活 3（带宽>0 2，零带宽 1，测速失败 1）、不可达 6、重测 2、已取消 1、预算截断 2（含预检总用时 3.5s）"
        evidence = loop.parse_evidence(text, outcome="success")
        self.assertTrue(evidence["summary_found"])
        self.assertEqual(evidence["speed"], {"enabled": True, "bandwidth_positive": 2, "zero_bandwidth": 1, "failed": 1})
        self.assertEqual((evidence["cancelled"], evidence["budget_truncated"], evidence["elapsed_seconds"]), (1, 2, 3.5))

    def test_zero_alive_is_valid_checker_success(self):
        evidence = loop.parse_evidence("[汇总] 共 2 行：存活 0（未测速）、不可达 2、重测 1", outcome="success")
        self.assertEqual((evidence["conclusion"], evidence["alive"]), ("success", 0))

    def test_success_without_valid_summary_is_not_ok(self):
        for text in ("", "[汇总] 共 2 行：存活 1", "[汇总] 共 10 行：存活 2（未测速）、不可达 3、重测 0"):
            with self.subTest(text=text):
                evidence = loop.parse_evidence(text, outcome="success")
                self.assertFalse(evidence["summary_found"])
                self.assertEqual(evidence["conclusion"], "failure")
        self.assertEqual(loop.parse_evidence("", outcome="failure")["conclusion"], "failure")
        self.assertEqual(loop.parse_evidence("", outcome="skipped")["conclusion"], "skipped")
        self.assertEqual(loop.parse_evidence("", outcome="unknown")["conclusion"], "neutral")

    def test_ansi_and_unknown_failure_labels(self):
        text = "\x1b[32m[汇总] 共 1 行：存活 0（未测速）、不可达 1、重测 0\x1b[0m\n[失败分布] 超时 1 / node-secret 99"
        evidence = loop.parse_evidence(text, outcome="success")
        self.assertTrue(evidence["summary_found"])
        self.assertEqual(evidence["failure_reasons"], {"超时": 1})

    def test_invalid_attempt_is_rejected(self):
        for value in ("bad", 0, -1):
            with self.subTest(value=value), self.assertRaises(loop.LoopError):
                loop.parse_evidence("", attempt=value)


class CheckBridgeTest(unittest.TestCase):
    def setUp(self):
        self.evidence = loop.parse_evidence(LOG, outcome="success", run_id=42, sha=SHA, attempt=1)

    def test_publish_creates_then_updates_same_check(self):
        with mock.patch.object(loop, "find_check", return_value=None), \
             mock.patch.object(loop, "gh", return_value='{"id": 9, "html_url": "https://example.invalid/9"}') as gh:
            result = loop.publish_check("owner/repo", self.evidence, "https://example.invalid/run")
        self.assertEqual(result["id"], 9)
        call = gh.call_args
        self.assertEqual(call.args[:3], ("api", "--method", "POST"))
        self.assertEqual(call.args[3], "repos/owner/repo/check-runs")
        payload = json.loads(call.kwargs["data"])
        self.assertEqual(payload["external_id"], "arena-loop:42:1")
        self.assertEqual(payload["conclusion"], "success")
        self.assertNotIn("node-secret", payload["output"]["text"])

        with mock.patch.object(loop, "find_check", return_value={"id": 9}), \
             mock.patch.object(loop, "gh", return_value='{"id": 9}') as gh:
            loop.publish_check("owner/repo", self.evidence, "https://example.invalid/run")
        self.assertEqual(gh.call_args.args[2:4], ("PATCH", "repos/owner/repo/check-runs/9"))

    def test_readback_rejects_wrong_run_or_sha(self):
        output = {"status": "completed", "conclusion": "success",
                  "output": {"text": "```json\n" + loop.json_text(self.evidence) + "\n```"}}
        with mock.patch.object(loop, "find_check", return_value=output):
            self.assertEqual(loop.read_evidence("owner/repo", SHA, 42, 1)["alive"], 7)
            with self.assertRaises(loop.LoopError):
                loop.read_evidence("owner/repo", SHA, 99, 1)
            with self.assertRaises(loop.LoopError):
                loop.read_evidence("owner/repo", "b" * 40, 42, 1)
            with self.assertRaises(loop.LoopError):
                loop.read_evidence("owner/repo", SHA, 42, 2)

    def test_readback_rejects_unsafe_or_inconsistent_evidence(self):
        for mutation in ({"failure_reasons": {"node-secret": 3}}, {"rows": 999}, {"summary_found": False},
                         {"privacy": "raw"}, {"checker_outcome": "failure"}):
            with self.subTest(mutation=mutation):
                evidence = {**self.evidence, **mutation}
                output = {"status": "completed", "conclusion": "success",
                          "output": {"text": "```json\n" + loop.json_text(evidence) + "\n```"}}
                with mock.patch.object(loop, "find_check", return_value=output), self.assertRaises(loop.LoopError):
                    loop.read_evidence("owner/repo", SHA, 42, 1)

    def test_report_writes_json_and_step_summary_without_network(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "checker.log"
            log.write_text(LOG, encoding="utf-8")
            output = root / "nested" / "evidence.json"
            summary = root / "summary.md"
            args = argparse.Namespace(log=str(log), outcome="success", sha=SHA, run_id="42", attempt="1",
                                      output=str(output), publish_check=False)
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(loop.report(args), 0)
            self.assertEqual(json.loads(output.read_text())["alive"], 7)
            self.assertIn("存活：7", summary.read_text())
            self.assertNotIn("node-secret", summary.read_text())


class LoopGateTest(unittest.TestCase):
    def test_cloud_refuses_dirty_or_mismatched_head(self):
        args = argparse.Namespace(branch="arena/test", subscription_url=[], speed=False, timeout=30, poll_interval=1)
        for state in ({"clean": False, "remote_sha": SHA, "local_sha": SHA},
                      {"clean": True, "remote_sha": "b" * 40, "local_sha": SHA}):
            with self.subTest(state=state), mock.patch.object(loop, "current_branch", return_value="arena/test"), \
                 mock.patch.object(loop, "local_state", return_value=state), \
                 mock.patch.object(loop, "gh") as gh, self.assertRaises(loop.LoopError):
                loop.cloud(args)
            gh.assert_not_called()

    def test_cloud_correlates_new_run_and_never_publishes(self):
        args = argparse.Namespace(branch="arena/test", subscription_url=[], speed=False, timeout=30, poll_interval=1)
        state = {"clean": True, "remote_sha": SHA, "local_sha": SHA}
        evidence = loop.parse_evidence(LOG, outcome="success", run_id=42, sha=SHA, attempt=1)
        selected = {"id": 42, "head_sha": SHA, "status": "completed", "conclusion": "success", "run_attempt": 1}
        dispatch_id = "f" * 32
        runs = [{"databaseId": 41, "event": "workflow_dispatch", "headSha": SHA, "displayTitle": "Arena loop other"},
                {"databaseId": 42, "event": "workflow_dispatch", "headSha": SHA, "displayTitle": f"Arena loop {dispatch_id}"}]
        with mock.patch.object(loop, "current_branch", return_value="arena/test"), \
             mock.patch.object(loop, "local_state", return_value=state), \
             mock.patch.object(loop, "repo_slug", return_value="owner/repo"), \
             mock.patch.object(loop, "list_runs", side_effect=[[], runs]), \
             mock.patch.object(loop, "get_run", return_value=selected), \
             mock.patch.object(loop, "read_evidence", return_value=evidence), \
             mock.patch.object(loop.uuid, "uuid4", return_value=type("ID", (), {"hex": dispatch_id})()), \
             mock.patch.object(loop, "gh") as gh, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(loop.cloud(args), 0)
        call = gh.call_args.args
        self.assertIn(f"dispatch_id={dispatch_id}", call)
        self.assertIn("publish_results=false", call)
        self.assertIn("build_package=false", call)
        self.assertIn("no_speed=true", call)
        self.assertNotIn("issue", call)
        self.assertFalse(any("release_tag" in str(item) for item in call))

    def test_cloud_dispatch_fields_are_declared_workflow_inputs(self):
        # GitHub 会以 422 拒绝 workflow_dispatch 中未声明的 input；这里提前在本地拦住。
        workflow = (ROOT / ".github" / "workflows" / "node-checker-run.yml").read_text(encoding="utf-8")
        dispatch = workflow.split("workflow_dispatch:", 1)[1].split("\npermissions:", 1)[0]
        declared = set(re.findall(r"^      ([a-z_]+):\s*$", dispatch, re.M))
        args = argparse.Namespace(branch="arena/test", subscription_url=["https://example.com/sub"], speed=False,
                                  timeout=30, poll_interval=1)
        state = {"clean": True, "remote_sha": SHA, "local_sha": SHA}
        dispatch_id = "e" * 32
        runs = [{"databaseId": 42, "event": "workflow_dispatch", "headSha": SHA,
                 "displayTitle": f"Arena loop {dispatch_id}"}]
        selected = {"id": 42, "head_sha": SHA, "status": "completed", "conclusion": "success", "run_attempt": 1}
        evidence = loop.parse_evidence(LOG, outcome="success", run_id=42, sha=SHA, attempt=1)
        with mock.patch.object(loop, "current_branch", return_value="arena/test"), \
             mock.patch.object(loop, "local_state", return_value=state), \
             mock.patch.object(loop, "repo_slug", return_value="owner/repo"), \
             mock.patch.object(loop, "list_runs", side_effect=[[], runs]), \
             mock.patch.object(loop, "get_run", return_value=selected), \
             mock.patch.object(loop, "read_evidence", return_value=evidence), \
             mock.patch.object(loop.uuid, "uuid4", return_value=type("ID", (), {"hex": dispatch_id})()), \
             mock.patch.object(loop, "gh") as gh, contextlib.redirect_stdout(io.StringIO()):
            loop.cloud(args)
        call = gh.call_args.args
        sent = {call[i + 1].split("=", 1)[0] for i, item in enumerate(call[:-1]) if item == "-f"}
        self.assertTrue(sent, "cloud() 没有发送任何 dispatch 字段")
        self.assertNotIn("keep_mihomo_logs", sent)
        self.assertEqual(sorted(sent - declared), [], "cloud() 发送了 workflow 未声明的字段")

    def test_cloud_uses_secret_without_distinguishing_repo_visibility(self):
        args = argparse.Namespace(branch="arena/test", subscription_url=[], speed=False, timeout=30, poll_interval=1)
        state = {"clean": True, "remote_sha": SHA, "local_sha": SHA}
        evidence = loop.parse_evidence(LOG, outcome="success", run_id=42, sha=SHA, attempt=1)
        selected = {"id": 42, "head_sha": SHA, "status": "completed", "conclusion": "success", "run_attempt": 1}
        dispatch_id = "f" * 32
        runs = [{"databaseId": 42, "event": "workflow_dispatch", "headSha": SHA, "displayTitle": f"Arena loop {dispatch_id}"}]
        with mock.patch.object(loop, "current_branch", return_value="arena/test"), \
             mock.patch.object(loop, "local_state", return_value=state), \
             mock.patch.object(loop, "repo_slug", return_value="owner/public-repo"), \
             mock.patch.object(loop, "list_runs", side_effect=[[], runs]), \
             mock.patch.object(loop, "get_run", return_value=selected), \
             mock.patch.object(loop, "read_evidence", return_value=evidence), \
             mock.patch.object(loop.uuid, "uuid4", return_value=type("ID", (), {"hex": dispatch_id})()), \
             mock.patch.object(loop, "gh") as gh, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(loop.cloud(args), 0)
        call = gh.call_args.args
        self.assertIn("workflow", call)
        self.assertFalse(any(str(item).startswith("subscription_url=") for item in call))

    def test_subscription_inputs_reject_credentials_without_echoing_them(self):
        for value in ("https://user:fakepass@example.com/sub", "https://example.com/sub?token=fake-token",
                      "https://example.com/sub?api_key=fake-key", "https://example.com/token/fakevalue",
                      "https://example.com/sub/AbCdEf1234567890", "https://example.com/sub#token=fakevalue"):
            with self.subTest(value=value), self.assertRaises(loop.LoopError) as raised:
                loop.validate_subscription_inputs([value])
            self.assertNotIn(value, str(raised.exception))
            self.assertNotIn("fake", str(raised.exception))
        for value in ("https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml",
                      "https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/cfmem.txt",
                      "example.com/sub?flag=meta"):
            with self.subTest(value=value):
                loop.validate_subscription_inputs([value])

    def test_cloud_refuses_other_branch(self):
        args = argparse.Namespace(branch="other", subscription_url=[], speed=False, timeout=30, poll_interval=1)
        with mock.patch.object(loop, "current_branch", return_value="arena/test"), \
             mock.patch.object(loop, "local_state") as state, self.assertRaises(loop.LoopError):
            loop.cloud(args)
        state.assert_not_called()

    def test_cloud_rejects_unrelated_same_sha_run(self):
        args = argparse.Namespace(branch="arena/test", subscription_url=[], speed=False, timeout=1, poll_interval=1)
        state = {"clean": True, "remote_sha": SHA, "local_sha": SHA}
        other = [{"databaseId": 41, "event": "workflow_dispatch", "headSha": SHA, "displayTitle": "Node Checker Run"}]
        with mock.patch.object(loop, "current_branch", return_value="arena/test"), \
             mock.patch.object(loop, "local_state", return_value=state), \
             mock.patch.object(loop, "repo_slug", return_value="owner/repo"), \
             mock.patch.object(loop, "list_runs", side_effect=[[], other]), \
             mock.patch.object(loop.time, "monotonic", side_effect=[0, 0, 2]), \
             mock.patch.object(loop.time, "sleep"), mock.patch.object(loop, "gh"), \
             self.assertRaisesRegex(loop.LoopError, "没有误选历史运行"):
            loop.cloud(args)

    def test_ci_requires_all_four_jobs(self):
        checks = [{"name": name, "status": "completed", "conclusion": "success"} for name in loop.REQUIRED_CI]
        self.assertTrue(loop.ci_state(checks)["ready"])
        checks[-1]["conclusion"] = "failure"
        self.assertFalse(loop.ci_state(checks)["ready"])
        self.assertEqual(loop.ci_state([])["missing"], sorted(loop.REQUIRED_CI))

    def test_status_never_claims_readiness_for_old_run(self):
        state = {"branch": "arena/test", "local_sha": SHA, "remote_sha": "b" * 40, "clean": False}
        selected = {"id": 42, "head_sha": "b" * 40, "status": "completed", "conclusion": "success",
                    "html_url": "https://example.invalid/run", "run_attempt": 1}
        with mock.patch.object(loop, "local_state", return_value=state), \
             mock.patch.object(loop, "repo_slug", return_value="owner/repo"), \
             mock.patch.object(loop, "gh_json", return_value=[]), \
             mock.patch.object(loop, "checks_for", return_value=[]), \
             mock.patch.object(loop, "get_run", return_value=selected), \
             mock.patch.object(loop, "read_evidence", return_value=None):
            result = loop.status("arena/test", 42)
        self.assertFalse(result["ready_for_decision"])
        self.assertFalse(result["cloud_evidence_ready"])
        self.assertEqual(result["merge_release"], "manual")


class TaskBridgeTest(unittest.TestCase):
    def test_documentation_lists_artifact_analysis_task(self):
        guide = (ROOT / "docs/arena-loop.md").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/analyze_artifact.py --run-id <正整数>", guide)
        self.assertIn('--command "python3 scripts/analyze_artifact.py --run-id 123456789"', guide)
        self.assertIn("不校验产物 SHA256", guide)

    def test_safe_commands_and_problem_text(self):
        for command in ("go test ./internal/parser -run 'TestA|TestB' -count=1", "go vet ./...", "go mod verify",
                        "python3 -m unittest discover -s scripts -p 'test_*.py'", "git diff --check", "gofmt -l .",
                        "python3 scripts/analyze_artifact.py --run-id 51002794661"):
            with self.subTest(command=command):
                self.assertEqual(loop.validate_task_command(command), command)
        for command in ("env", "cat .env", "go test ./... && echo done", "go test ./... | cat", "go test ./... > out",
                        "go test ./...; echo done", "go test ./... $(cat .env)", "go test ./... -token=FAKE",
                        "go test -exec 'sh -c id' ./...", "go test -args --password FAKE", "go vet -vettool=custom ./...",
                        "gofmt -l -w .", "git diff --check --ext-diff", "python3 scripts/analyze_artifact.py --run-id 0",
                        "python3 scripts/analyze_artifact.py --run-id 42 --output /tmp/out", "python3 scripts/other.py"):
            with self.subTest(command=command), self.assertRaises(loop.LoopError):
                loop.validate_task_command(command)
        for value in ("复现 password=FAKE", "复现 vless://FAKE@node.example:443", "复现 --token FAKE", "复现 private key: FAKE"):
            with self.subTest(value=value), self.assertRaises(loop.LoopError):
                loop.safe_task_text(value, "问题")
        self.assertEqual(loop.safe_task_text("复现 1.2.3.4 的 vless 超时", "问题"), "复现 1.2.3.4 的 vless 超时")

    def test_task_evidence_redacts_output_and_keeps_exit_code(self):
        text = ("FAIL 1.2.3.4 vless\npassword=FAKE_PASSWORD\nAuthorization: Bearer FAKE_HEADER\n"
                "https://user:FAKE_URL@example.com/sub?token=FAKE_QUERY\n{\"api_key\":\"FAKE_JSON\"}\n"
                "123e4567-e89b-12d3-a456-426614174000\n--api-key FAKE_FLAG\nFAKE_USER@node.example:443\n"
                "-----BEGIN PRIVATE KEY-----\nFAKE_PRIVATE_BLOCK_1234567890\n-----END PRIVATE KEY-----")
        evidence = loop.parse_task_evidence(text, outcome="failure", exit_code="1", job_status="failure",
                                            problem="复现超时", command="go test ./internal/parser -count=1",
                                            expected="测试通过", task_id="f" * 32, run_id=42, sha=SHA, attempt=1)
        self.assertEqual((evidence["kind"], evidence["conclusion"], evidence["exit_code"]), ("arena-task", "failure", 1))
        self.assertIn("FAIL 1.2.3.4 vless", evidence["output"])
        for secret in ("FAKE_PASSWORD", "FAKE_HEADER", "FAKE_URL", "FAKE_QUERY", "FAKE_JSON", "123e4567", "FAKE_FLAG", "FAKE_USER", "FAKE_PRIVATE"):
            self.assertNotIn(secret, evidence["output"])
        self.assertIn("node.example:443", evidence["output"])
        self.assertNotIn("FAKE_PASSWORD", loop.render_task_evidence(evidence))

    def test_task_exec_runs_directly_in_expected_directory(self):
        for command, cwd, tokens in (
            ("go test ./internal/parser -run 'TestA|TestB' -count=1", ROOT / "src", ["go", "test", "./internal/parser", "-run", "TestA|TestB", "-count=1"]),
            ("python3 -m unittest discover -s scripts -p 'test_*.py'", ROOT, [loop.sys.executable, "-m", "unittest", "discover", "-s", "scripts", "-p", "test_*.py"]),
            ("git diff --check", ROOT, ["git", "diff", "--check"]),
        ):
            args = argparse.Namespace(command=command, problem="复现", expected="通过", task_id="f" * 32)
            with self.subTest(command=command), mock.patch.object(loop.subprocess, "run", return_value=type("Result", (), {"returncode": 7})()) as runner:
                self.assertEqual(loop.task_exec(args), 7)
            runner.assert_called_once_with(tokens, cwd=cwd, check=False)

    def test_task_output_truncation_and_control_characters(self):
        text = "\n".join(["first", "x" * 13000, "last\x00"])
        evidence = loop.parse_task_evidence(text, outcome="success", exit_code=0)
        self.assertTrue(evidence["output_truncated"])
        self.assertLessEqual(len(evidence["output"]), loop.TASK_OUTPUT_LIMIT)
        self.assertNotIn("\x00", evidence["output"])
        self.assertIn("last", evidence["output"])
        self.assertNotIn("x" * 100, evidence["output"])

    def test_task_report_writes_safe_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "out.txt"
            log.write_text("ok\npassword=FAKE", encoding="utf-8")
            output = root / "evidence.json"
            args = argparse.Namespace(log=str(log), outcome="success", exit_code="0", job_status="success",
                                      problem="复现", command="go test ./...", expected="通过", task_id="f" * 32,
                                      sha=SHA, run_id="42", attempt="1", output=str(output), publish_check=False)
            with mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(loop.task_report(args), 0)
            evidence = json.loads(output.read_text())
            self.assertEqual(evidence["conclusion"], "success")
            self.assertNotIn("FAKE", evidence["output"])

    def test_task_check_publish_and_readback(self):
        evidence = loop.parse_task_evidence("ok", outcome="success", exit_code=0, problem="复现",
                                             command="go test ./...", task_id="f" * 32, run_id=42, sha=SHA, attempt=1)
        with mock.patch.object(loop, "find_check", return_value=None), \
             mock.patch.object(loop, "gh", return_value='{"id": 9}') as gh:
            loop.publish_task_check("owner/repo", evidence, "https://example.invalid/run")
        payload = json.loads(gh.call_args.kwargs["data"])
        self.assertEqual(payload["name"], loop.TASK_CHECK_NAME)
        self.assertEqual(payload["external_id"], "arena-task:42:1")
        check = {"status": "completed", "conclusion": "success",
                 "output": {"text": "```json\n" + loop.json_text(evidence) + "\n```"}}
        with mock.patch.object(loop, "find_check", return_value=check):
            self.assertEqual(loop.read_task_evidence("owner/repo", SHA, 42, 1, "f" * 32)["exit_code"], 0)
            with self.assertRaises(loop.LoopError):
                loop.read_task_evidence("owner/repo", SHA, 42, 1, "e" * 32)

    def test_remote_only_task_is_explicit_and_never_creates_issue(self):
        args = argparse.Namespace(branch="arena/test", problem="复现远程基线", command="go test ./...", expected="通过",
                                  remote_only=True, timeout=30, poll_interval=1, json=False)
        state = {"clean": False, "remote_sha": "b" * 40, "local_sha": SHA}
        selected = {"id": 42, "head_sha": "b" * 40, "status": "completed", "conclusion": "success", "run_attempt": 1}
        dispatch_id = "f" * 32
        runs = [{"databaseId": 42, "event": "workflow_dispatch", "headSha": "b" * 40, "displayTitle": f"ARENA_TASK {dispatch_id}"}]
        evidence = loop.parse_task_evidence("ok", outcome="success", exit_code=0, problem="复现远程基线",
                                             command="go test ./...", task_id=dispatch_id, run_id=42, sha="b" * 40, attempt=1)
        with mock.patch.object(loop, "current_branch", return_value="arena/test"), \
             mock.patch.object(loop, "local_state", return_value=state), \
             mock.patch.object(loop, "repo_slug", return_value="owner/repo"), \
             mock.patch.object(loop, "list_runs", side_effect=[[], runs]), \
             mock.patch.object(loop, "get_run", return_value=selected), \
             mock.patch.object(loop, "read_task_evidence", return_value=evidence), \
             mock.patch.object(loop.uuid, "uuid4", return_value=type("ID", (), {"hex": dispatch_id})()), \
             mock.patch.object(loop, "gh") as gh, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(loop.task(args), 0)
        call = gh.call_args.args
        self.assertIn("go-ci.yml", call)
        self.assertIn("arena_report=true", call)
        self.assertIn("extra_command=go test ./...", call)
        self.assertFalse(any("artifact_paths" in str(item) or "issue" in str(item) for item in call))

    def test_default_task_refuses_uncommitted_work(self):
        args = argparse.Namespace(branch="arena/test", problem="复现", command="go test ./...", expected="",
                                  remote_only=False, timeout=30, poll_interval=1, json=False)
        state = {"clean": False, "remote_sha": "b" * 40, "local_sha": SHA}
        with mock.patch.object(loop, "current_branch", return_value="arena/test"), \
             mock.patch.object(loop, "local_state", return_value=state), mock.patch.object(loop, "gh") as gh, \
             self.assertRaisesRegex(loop.LoopError, "未提交"):
            loop.task(args)
        gh.assert_not_called()


class WorkflowWiringTest(unittest.TestCase):
    def test_safe_check_is_independent_of_issue_publication(self):
        workflow = (ROOT / ".github/workflows/node-checker-run.yml").read_text(encoding="utf-8")
        self.assertIn("run-name: ${{ inputs.dispatch_id && format('Arena loop {0}', inputs.dispatch_id) || github.workflow }}", workflow)
        self.assertIn("dispatch_id:", workflow)
        self.assertIn("公开/私人订阅同规则", workflow)
        self.assertIn("含 token/密码/API key 的链接请用 Secrets.SUBSCRIPTION_URL", workflow)
        self.assertIn("checks: write", workflow)
        self.assertIn("id: checker", workflow)
        self.assertIn("CHECKER_OUTCOME: ${{ steps.checker.outcome }}", workflow)
        self.assertIn("python3 scripts/arena_loop.py report --log checker.log --output arena-evidence.json --publish-check", workflow)
        self.assertIn("arena-evidence.json", workflow.split("name: node-checker-result", 1)[1])
        self.assertIn("ref: ${{ github.sha }}", workflow.split("  run-checker:", 1)[1].split("  package:", 1)[0])
        self.assertIn("default: false", workflow.split("publish_results:", 1)[1].split("diagnostics:", 1)[0])

    def test_go_ci_arena_task_uses_check_not_issue(self):
        workflow = (ROOT / ".github/workflows/go-ci.yml").read_text(encoding="utf-8")
        self.assertIn("arena_report:", workflow)
        self.assertIn("arena_task:", workflow)
        self.assertIn("arena_expected:", workflow)
        self.assertIn("ARENA_TASK {0}", workflow)
        remote = workflow.split("  remote:", 1)[1]
        self.assertIn("checks: write", remote)
        self.assertIn("if: ${{ always() && !inputs.arena_report }}", remote)
        self.assertIn("if: ${{ always() && inputs.arena_report }}", remote)
        self.assertIn("if [ \"$ARENA_REPORT\" = \"true\" ]; then", remote)
        self.assertIn("timeout 50m python3 scripts/arena_loop.py task-exec", remote)
        self.assertIn("timeout 50m bash -c \"$CMD\"", remote)
        self.assertIn("python3 scripts/arena_loop.py task-report", remote)
        self.assertIn("--publish-check", remote)


if __name__ == "__main__":
    unittest.main()
