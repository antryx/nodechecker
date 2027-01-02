#!/usr/bin/env python3
"""Arena ↔ GitHub verification loop. Never commits, pushes, merges or releases."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode
import uuid
from arena_redact import (
    LoopError,
    TASK_TEXT_LIMIT,
    safe_task_text,
    sanitize_task_text,
    validate_subscription_inputs,
    validate_task_command,
    validate_task_id,
)
from arena_evidence import (
    OUTCOMES,
    TASK_OUTPUT_LIMIT,
    display,
    external_id,
    json_text,
    parse_evidence,
    parse_task_evidence,
    positive_id,
    read_log_tail,
    render_summary,
    render_task_evidence,
    valid_sha,
    validate_evidence,
    validate_task_evidence,
)

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = "node-checker-run.yml"
TASK_WORKFLOW = "go-ci.yml"
CHECK_NAME = "Arena / node-checker"
TASK_CHECK_NAME = "Arena / verification"
REQUIRED_CI = {"compile", "test", "python-tests", "windows-exporter"}


def run(args, *, cwd=ROOT, data=None, capture=True):
    proc = subprocess.run([str(a) for a in args], cwd=cwd, input=data,
                          text=True, capture_output=capture, check=False)
    if proc.returncode:
        message = (proc.stderr or proc.stdout or "").strip() if capture else ""
        raise LoopError(message or f"命令退出码 {proc.returncode}: {args[0]}")
    return proc.stdout.strip() if capture and proc.stdout else ""


def git(*args):
    return run(["git", *args])


def gh(*args, data=None):
    return run(["gh", *args], data=data)


def gh_json(*args):
    text = gh(*args)
    try:
        return json.loads(text) if text else {}
    except json.JSONDecodeError as exc:
        raise LoopError("GitHub 返回的 JSON 无法解析") from exc


def current_branch():
    branch = git("branch", "--show-current")
    if not branch:
        raise LoopError("当前是 detached HEAD；请在当前工作分支上运行")
    return branch


def remote_sha(branch):
    line = git("ls-remote", "origin", f"refs/heads/{branch}")
    return line.split()[0] if line else None


def repo_slug():
    slug = gh("repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
    if not slug or len(slug.split("/")) != 2:
        raise LoopError("无法识别 GitHub 仓库")
    return slug


def task_exec(args):
    command = args.command or os.environ.get("ARENA_COMMAND") or os.environ.get("CMD") or ""
    problem = args.problem or os.environ.get("ARENA_TASK") or ""
    expected = args.expected or os.environ.get("ARENA_EXPECTED") or ""
    task_id = args.task_id or os.environ.get("ARENA_TASK_ID") or ""
    validate_task_id(task_id)
    safe_task_text(problem, "问题描述")
    if expected:
        safe_task_text(expected, "期望结果")
    command = validate_task_command(command)
    tokens = shlex.split(command)
    executable = tokens[0]
    cwd = ROOT / "src" if executable in {"go", "gofmt"} else ROOT
    if executable in {"python", "python3"}:
        tokens[0] = sys.executable
    result = subprocess.run(tokens, cwd=cwd, check=False)
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


def local_state(branch):
    return {
        "branch": branch,
        "local_sha": git("rev-parse", "HEAD"),
        "remote_sha": remote_sha(branch),
        "clean": not bool(git("status", "--porcelain")),
    }


def scan():
    print(git("status", "--short", "--branch"))
    run(["git", "diff", "--check"], capture=False)
    stats = git("diff", "--stat")
    if stats:
        print(stats)
    return 0


def verify(skip_go=False):
    run(["git", "diff", "--check"], capture=False)
    run([sys.executable, "-m", "unittest", "discover", "-s", "scripts", "-p", "test_*.py", "-q"], capture=False)
    if skip_go:
        print("[跳过] Go；仅 Python 与 diff 已验证")
        return 0
    if not shutil.which("go") or not shutil.which("gofmt"):
        raise LoopError("未找到 Go / gofmt；安装工具链后重试，或用 --skip-go 明确跳过")
    unformatted = run(["gofmt", "-l", "."], cwd=ROOT / "src")
    if unformatted:
        raise LoopError(f"以下 Go 文件未格式化:\n{unformatted}")
    run(["go", "mod", "verify"], cwd=ROOT / "src", capture=False)
    run(["go", "test", "./...", "-count=1"], cwd=ROOT / "src", capture=False)
    run(["go", "test", "-race", "./...", "-count=1"], cwd=ROOT / "src", capture=False)
    run(["go", "vet", "./..."], cwd=ROOT / "src", capture=False)
    with tempfile.TemporaryDirectory(prefix="arena-loop-build-") as directory:
        run(["go", "build", "-o", str(Path(directory) / "node-checker"), "."], cwd=ROOT / "src", capture=False)
    return 0


def check_url(repo, sha, name=CHECK_NAME):
    query = urlencode({"check_name": name, "per_page": 100})
    return f"repos/{repo}/commits/{sha}/check-runs?{query}"


def find_check(repo, sha, run_id, attempt, name=CHECK_NAME, prefix="arena-loop"):
    data = gh_json("api", check_url(repo, sha, name))
    for item in data.get("check_runs", []):
        if item.get("name") == name and item.get("external_id") == external_id(run_id, attempt, prefix):
            return item
    return None


def publish_check(repo, evidence, details_url):
    if not evidence["head_sha"] or not evidence["run_id"] or not evidence["run_attempt"]:
        raise LoopError("发布安全 Check 需要 head_sha、run_id 与 run_attempt")
    payload = {
        "name": CHECK_NAME,
        "head_sha": evidence["head_sha"],
        "status": "completed",
        "conclusion": evidence["conclusion"],
        "external_id": external_id(evidence["run_id"], evidence["run_attempt"]),
        "details_url": details_url,
        "output": {
            "title": "Arena 节点检测证据",
            "summary": render_summary(evidence),
            "text": "```json\n" + json_text(evidence) + "\n```",
        },
    }
    existing = find_check(repo, evidence["head_sha"], evidence["run_id"], evidence["run_attempt"])
    endpoint = f"repos/{repo}/check-runs/{existing['id']}" if existing else f"repos/{repo}/check-runs"
    method = "PATCH" if existing else "POST"
    result = gh("api", "--method", method, endpoint, "--input", "-", data=json.dumps(payload, ensure_ascii=False))
    return json.loads(result)


def read_evidence(repo, sha, run_id, attempt):
    sha = valid_sha(sha)
    run_id = positive_id(run_id, "run_id")
    attempt = positive_id(attempt, "run_attempt")
    check = find_check(repo, sha, run_id, attempt)
    if not check:
        return None
    text = (check.get("output") or {}).get("text") or ""
    match = re.search(r"```json\s*\n(.*?)\n```", text, re.S)
    if not match:
        raise LoopError("安全 Check 存在，但没有可解析的结构化证据")
    try:
        evidence = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        raise LoopError("安全 Check 中的证据 JSON 无法解析") from exc
    validate_evidence(evidence)
    if str(evidence.get("run_id")) != str(run_id) or evidence.get("head_sha") != sha or evidence.get("run_attempt") != attempt:
        raise LoopError("安全 Check 与所请求的 run/attempt/SHA 不一致")
    if check.get("status") != "completed" or check.get("conclusion") != evidence.get("conclusion"):
        raise LoopError("安全 Check 尚未完成，或其结论与证据不一致")
    return evidence


def publish_task_check(repo, evidence, details_url):
    if not evidence["head_sha"] or not evidence["run_id"] or not evidence["run_attempt"] or not evidence["task_id"]:
        raise LoopError("发布任务 Check 需要 head_sha、run_id、run_attempt 与 task_id")
    payload = {
        "name": TASK_CHECK_NAME,
        "head_sha": evidence["head_sha"],
        "status": "completed",
        "conclusion": evidence["conclusion"],
        "external_id": external_id(evidence["run_id"], evidence["run_attempt"], "arena-task"),
        "details_url": details_url,
        "output": {
            "title": "Arena 验证任务证据",
            "summary": f"任务 {evidence['task_id']}：{evidence['conclusion']}；退出码 {display(evidence['exit_code'])}",
            "text": "```json\n" + json_text(evidence) + "\n```",
        },
    }
    existing = find_check(repo, evidence["head_sha"], evidence["run_id"], evidence["run_attempt"], TASK_CHECK_NAME, "arena-task")
    endpoint = f"repos/{repo}/check-runs/{existing['id']}" if existing else f"repos/{repo}/check-runs"
    method = "PATCH" if existing else "POST"
    result = gh("api", "--method", method, endpoint, "--input", "-", data=json.dumps(payload, ensure_ascii=False))
    return json.loads(result)


def read_task_evidence(repo, sha, run_id, attempt, task_id=None):
    sha = valid_sha(sha)
    run_id = positive_id(run_id, "run_id")
    attempt = positive_id(attempt, "run_attempt")
    check = find_check(repo, sha, run_id, attempt, TASK_CHECK_NAME, "arena-task")
    if not check:
        return None
    text = (check.get("output") or {}).get("text") or ""
    match = re.search(r"```json\s*\n(.*?)\n```", text, re.S)
    if not match:
        raise LoopError("任务 Check 存在，但没有可解析的结构化证据")
    try:
        evidence = json.loads(match.group(1))
    except json.JSONDecodeError as exc:
        raise LoopError("任务 Check 中的证据 JSON 无法解析") from exc
    validate_task_evidence(evidence)
    if str(evidence.get("run_id")) != str(run_id) or evidence.get("head_sha") != sha or evidence.get("run_attempt") != attempt:
        raise LoopError("任务 Check 与所请求的 run/attempt/SHA 不一致")
    if task_id is not None and evidence.get("task_id") != task_id:
        raise LoopError("任务 Check 与所请求的任务关联标识不一致")
    if check.get("status") != "completed" or check.get("conclusion") != evidence.get("conclusion"):
        raise LoopError("任务 Check 尚未完成，或其结论与证据不一致")
    for key in ("problem", "expected", "command"):
        evidence[key] = sanitize_task_text(evidence[key])[:TASK_TEXT_LIMIT]
    output = sanitize_task_text(evidence["output"])
    if len(output) > TASK_OUTPUT_LIMIT:
        output = output[-TASK_OUTPUT_LIMIT:]
        newline = output.find("\n")
        output = output[newline + 1:] if newline >= 0 else "[超长单行输出已隐藏]"
        evidence["output_truncated"] = True
    evidence["output"] = output
    return evidence


def task_report(args):
    text, truncated = read_log_tail(Path(args.log))
    outcome = args.outcome or os.environ.get("ARENA_RUN_OUTCOME") or "unknown"
    exit_code = args.exit_code if args.exit_code is not None else os.environ.get("ARENA_EXIT_CODE")
    sha = args.sha or os.environ.get("GITHUB_SHA") or None
    run_id = args.run_id or os.environ.get("GITHUB_RUN_ID") or None
    attempt = args.attempt or os.environ.get("GITHUB_RUN_ATTEMPT") or None
    task_id = args.task_id or os.environ.get("ARENA_TASK_ID") or None
    problem = args.problem or os.environ.get("ARENA_TASK") or ""
    command = args.command or os.environ.get("ARENA_COMMAND") or ""
    expected = args.expected or os.environ.get("ARENA_EXPECTED") or ""
    job_status = args.job_status or os.environ.get("ARENA_JOB_STATUS") or None
    evidence = parse_task_evidence(text, outcome=outcome, exit_code=exit_code, job_status=job_status,
                                   problem=problem, command=command, expected=expected, task_id=task_id,
                                   run_id=run_id, sha=sha, attempt=attempt, truncated=truncated)
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json_text(evidence) + "\n", encoding="utf-8")
    markdown = render_task_evidence(evidence)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(markdown + "\n\n")
    if args.publish_check:
        repo = os.environ.get("GITHUB_REPOSITORY") or repo_slug()
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        if not run_id:
            raise LoopError("发布任务 Check 需要 run_id")
        result = publish_task_check(repo, evidence, f"{server}/{repo}/actions/runs/{run_id}")
        print(f"安全任务 Check: {result.get('html_url', TASK_CHECK_NAME)}")
    print(markdown)
    return 1 if evidence["conclusion"] == "failure" else 0


def report(args):
    log = Path(args.log)
    text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
    outcome = args.outcome or os.environ.get("CHECKER_OUTCOME") or "unknown"
    sha = args.sha or os.environ.get("GITHUB_SHA") or None
    run_id = args.run_id or os.environ.get("GITHUB_RUN_ID") or None
    attempt = args.attempt or os.environ.get("GITHUB_RUN_ATTEMPT") or None
    evidence = parse_evidence(text, outcome=outcome, run_id=run_id, sha=sha, attempt=attempt)
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json_text(evidence) + "\n", encoding="utf-8")
    markdown = render_summary(evidence)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(markdown + "\n\n")
    if args.publish_check:
        repo = os.environ.get("GITHUB_REPOSITORY") or repo_slug()
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        if not run_id:
            raise LoopError("发布安全 Check 需要 run_id")
        result = publish_check(repo, evidence, f"{server}/{repo}/actions/runs/{run_id}")
        print(f"安全 Check: {result.get('html_url', CHECK_NAME)}")
    print(markdown)
    return 1 if evidence["conclusion"] == "failure" else 0


def get_run(repo, run_id):
    return gh_json("api", f"repos/{repo}/actions/runs/{run_id}")


def list_runs(branch, workflow=WORKFLOW):
    return gh_json("run", "list", "--workflow", workflow, "--branch", branch, "--limit", "100",
                   "--json", "databaseId,headSha,status,conclusion,event,url,displayTitle")


def checks_for(repo, sha):
    try:
        data = gh_json("api", f"repos/{repo}/commits/{sha}/check-runs?per_page=100")
    except LoopError as exc:
        if "HTTP 404" in str(exc) or "HTTP 422" in str(exc):
            return []  # local-only commits are not visible to GitHub yet
        raise
    return [{"id": item.get("id"), "name": item.get("name"), "status": item.get("status"),
             "conclusion": item.get("conclusion")}
            for item in sorted(data.get("check_runs", []), key=lambda item: item.get("id", 0), reverse=True)]


def ci_state(checks):
    latest = {}
    for item in checks:
        name = item["name"]
        if name in REQUIRED_CI and name not in latest:
            latest[name] = item
    missing = sorted(REQUIRED_CI - latest.keys())
    failed = sorted(name for name, item in latest.items() if item["status"] != "completed" or item["conclusion"] != "success")
    return {"ready": not missing and not failed, "missing": missing, "failed_or_pending": failed}


def status(branch, run_id=None):
    run_id = positive_id(run_id, "run_id")
    state = local_state(branch)
    repo = repo_slug()
    prs = gh_json("pr", "list", "--state", "open", "--head", branch,
                  "--json", "number,headRefOid,url")
    matching_pr = next((p for p in prs if p.get("headRefOid") == state["local_sha"]), None)
    checks = checks_for(repo, state["local_sha"])
    ci = ci_state(checks)
    selected = get_run(repo, run_id) if run_id else None
    if not selected:
        runs = list_runs(branch)
        selected = get_run(repo, runs[0]["databaseId"]) if runs else None
    evidence = None
    if selected:
        evidence = read_evidence(repo, selected["head_sha"], selected["id"], selected.get("run_attempt", 1))
    same_sha = state["remote_sha"] == state["local_sha"]
    cloud_ready = bool(selected and selected.get("head_sha") == state["local_sha"]
                       and selected.get("status") == "completed" and selected.get("conclusion") == "success" and evidence
                       and evidence.get("conclusion") == "success")
    return {
        **state,
        "remote_matches_local": same_sha,
        "open_pr": matching_pr,
        "ci": ci,
        "ci_scope": "local HEAD only; uncommitted changes are not represented",
        "run": ({"id": selected["id"], "sha": selected["head_sha"], "status": selected["status"],
                 "conclusion": selected.get("conclusion"), "url": selected.get("html_url")} if selected else None),
        "evidence": evidence,
        "cloud_evidence_ready": cloud_ready,
        "ready_for_decision": bool(state["clean"] and same_sha and matching_pr and ci["ready"] and cloud_ready),
        "merge_release": "manual",
    }


def cloud(args):
    branch = current_branch()
    if args.branch and args.branch != branch:
        raise LoopError("云测只能在当前工作分支触发，不会切换到其他分支")
    state = local_state(branch)
    if not state["clean"] or state["remote_sha"] != state["local_sha"]:
        raise LoopError("拒绝云测：工作区有未提交改动，或本地/远程 SHA 不一致；先经你批准提交并推送当前分支，再重试")
    repo = repo_slug()
    validate_subscription_inputs(args.subscription_url)
    dispatch_id = uuid.uuid4().hex
    title = f"Arena loop {dispatch_id}"
    before = {item["databaseId"] for item in list_runs(branch)}
    inputs = ["-f", f"dispatch_id={dispatch_id}", "-f", "publish_results=false", "-f", "diagnostics=false",
              "-f", "build_package=false", "-f", f"no_speed={'false' if args.speed else 'true'}"]
    if args.subscription_url:
        inputs.extend(["-f", "subscription_url=" + ",".join(args.subscription_url)])
    try:
        gh("workflow", "run", WORKFLOW, "--ref", branch, *inputs)
    except LoopError as exc:
        message = str(exc)
        for url in args.subscription_url:
            message = message.replace(url, "[已隐藏]")
        raise LoopError(message) from exc
    deadline = time.monotonic() + args.timeout
    found = None
    while time.monotonic() < deadline:
        candidates = [item for item in list_runs(branch) if item["databaseId"] not in before
                      and item.get("event") == "workflow_dispatch" and item.get("headSha") == state["local_sha"]
                      and item.get("displayTitle") == title]
        if len(candidates) > 1:
            raise LoopError("检测到多个相同关联标识的运行，拒绝猜测；请用 status --run-id 指定要读的运行")
        if candidates:
            found = candidates[0]["databaseId"]
            break
        time.sleep(args.poll_interval)
    if found is None:
        raise LoopError(f"触发后未找到唯一的新运行；关联标识：{dispatch_id}；没有误选历史运行")
    print(f"Actions run: {found} / dispatch: {dispatch_id}", flush=True)
    while time.monotonic() < deadline:
        selected = get_run(repo, found)
        if selected.get("head_sha") != state["local_sha"]:
            raise LoopError("关联运行的 SHA 与本地不一致；拒绝用它证明当前代码")
        if selected.get("status") == "completed":
            evidence = read_evidence(repo, selected["head_sha"], selected["id"], selected.get("run_attempt", 1))
            if not evidence:
                raise LoopError("云端运行已结束，但没有安全证据 Check；不能把流程成功当作节点结论")
            print(render_summary(evidence))
            return 0 if selected.get("conclusion") == "success" and evidence["conclusion"] == "success" else 1
        time.sleep(args.poll_interval)
    raise LoopError(f"等待 Actions run {found} 超时；可用 status --run-id {found} 继续读取")


def task(args):
    branch = current_branch()
    if args.branch and args.branch != branch:
        raise LoopError("验证任务只能在当前工作分支触发，不会切换到其他分支")
    problem = safe_task_text(args.problem, "问题描述")
    command = validate_task_command(args.command)
    expected = safe_task_text(args.expected, "期望结果") if args.expected else ""
    state = local_state(branch)
    if args.remote_only:
        expected_sha = state["remote_sha"]
        if not expected_sha:
            raise LoopError("远程分支不存在，无法运行远程基线任务")
    else:
        if not state["clean"] or state["remote_sha"] != state["local_sha"]:
            raise LoopError("拒绝验证本地改动：工作区有未提交改动，或本地/远程 SHA 不一致；可用 --remote-only 明确只跑远程基线")
        expected_sha = state["local_sha"]
    repo = repo_slug()
    task_id = uuid.uuid4().hex
    title = f"ARENA_TASK {task_id}"
    before = {item["databaseId"] for item in list_runs(branch, TASK_WORKFLOW)}
    inputs = ["-f", f"extra_command={command}", "-f", f"dispatch_id={task_id}", "-f", "arena_report=true",
              "-f", f"arena_task={problem}"]
    if expected:
        inputs.extend(["-f", f"arena_expected={expected}"])
    gh("workflow", "run", TASK_WORKFLOW, "--ref", branch, *inputs)
    deadline = time.monotonic() + args.timeout
    found = None
    while time.monotonic() < deadline:
        candidates = [item for item in list_runs(branch, TASK_WORKFLOW) if item["databaseId"] not in before
                      and item.get("event") == "workflow_dispatch" and item.get("headSha") == expected_sha
                      and item.get("displayTitle") == title]
        if len(candidates) > 1:
            raise LoopError("检测到多个相同任务标识的运行，拒绝猜测")
        if candidates:
            found = candidates[0]["databaseId"]
            break
        time.sleep(args.poll_interval)
    if found is None:
        raise LoopError(f"触发后未找到唯一任务运行；关联标识：{task_id}；没有误选历史运行")
    print(f"Actions task: {found} / {task_id} / SHA {expected_sha}" + (" / 仅远程基线" if args.remote_only else ""), flush=True)
    while time.monotonic() < deadline:
        selected = get_run(repo, found)
        if selected.get("head_sha") != expected_sha:
            raise LoopError("任务运行的 SHA 与预期不一致；拒绝用它证明当前代码")
        if selected.get("status") == "completed":
            evidence = read_task_evidence(repo, selected["head_sha"], selected["id"], selected.get("run_attempt", 1), task_id)
            if not evidence:
                raise LoopError("任务运行已结束，但没有安全任务 Check；不能把流程成功当作验证结论")
            print(json_text(evidence) if args.json else render_task_evidence(evidence))
            return 0 if selected.get("conclusion") == "success" and evidence["conclusion"] == "success" else 1
        time.sleep(args.poll_interval)
    raise LoopError(f"等待任务 run {found} 超时；可用 task-status --run-id {found} 继续读取")


def task_status(args):
    repo = repo_slug()
    run_id = positive_id(args.run_id, "run_id")
    if run_id is None:
        raise LoopError("task-status 需要 --run-id")
    selected = get_run(repo, run_id)
    if selected.get("status") != "completed":
        raise LoopError(f"任务 run {run_id} 尚未完成；当前状态：{selected.get('status')}")
    title = selected.get("display_title") or selected.get("name") or ""
    task_id = title[len("ARENA_TASK "):] if title.startswith("ARENA_TASK ") else args.task_id
    evidence = read_task_evidence(repo, selected["head_sha"], selected["id"], selected.get("run_attempt", 1), task_id)
    if not evidence:
        raise LoopError("该运行没有 Arena 任务 Check；不会用 Actions success 冒充验证结果")
    print(json_text(evidence) if args.json else render_task_evidence(evidence))
    return 0 if selected.get("conclusion") == "success" and evidence["conclusion"] == "success" else 1


def print_status(result):
    print(f"分支: {result['branch']}")
    print(f"本地 SHA: {result['local_sha']}")
    print(f"远程 SHA: {result['remote_sha'] or '不存在'}")
    print(f"工作区: {'干净' if result['clean'] else '有未提交改动'}")
    print(f"开放 PR: {result['open_pr']['url'] if result['open_pr'] else '没有与本地 SHA 对应的开放 PR'}")
    print(f"CI（本地 HEAD；不含未提交改动）: {'通过' if result['ci']['ready'] else '未就绪'}")
    if result["ci"]["missing"]:
        print("  缺少: " + ", ".join(result["ci"]["missing"]))
    if result["ci"]["failed_or_pending"]:
        print("  未通过/进行中: " + ", ".join(result["ci"]["failed_or_pending"]))
    if result["run"]:
        run_info = result["run"]
        comparison = "与本地相同" if run_info["sha"] == result["local_sha"] else "与本地不同"
        print(f"最近检测: {run_info['id']} / {run_info['conclusion'] or run_info['status']} / {run_info['url']}")
        print(f"  检测 SHA: {run_info['sha']}（{comparison}）")
    if result["evidence"]:
        print(render_summary(result["evidence"]))
    else:
        print("安全云端证据: 不可用（不会把 Actions success 当作节点结论）")
    print(f"可交给你决定 merge/release: {'是' if result['ready_for_decision'] else '否'}；本工具不会自动执行")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    sub.add_parser("scan", help="检查工作区与 diff（不修改文件）")
    verification = sub.add_parser("verify", help="运行 Python、Go、race、vet、build 与 diff 检查")
    verification.add_argument("--skip-go", action="store_true", help="仅验证 Python 与 diff；不会声称 Go 已通过")
    reporting = sub.add_parser("report", help="从 checker.log 提取安全汇总，可写入 GitHub Check")
    reporting.add_argument("--log", default="checker.log")
    reporting.add_argument("--outcome", choices=sorted(OUTCOMES))
    reporting.add_argument("--sha")
    reporting.add_argument("--run-id")
    reporting.add_argument("--attempt")
    reporting.add_argument("--output")
    reporting.add_argument("--publish-check", action="store_true")
    github = sub.add_parser("status", help="只读查询本地/远程 SHA、PR、CI 和安全证据")
    github.add_argument("--branch")
    github.add_argument("--run-id")
    github.add_argument("--json", action="store_true")
    dispatch = sub.add_parser("cloud", help="仅在干净且已推送的当前分支触发检测；默认不测速、不发布 Issue")
    dispatch.add_argument("--branch")
    dispatch.add_argument("--subscription-url", action="append", default=[], help="可填不含凭据的订阅；含 token/密码/API key 的链接一律用仓库 Secret")
    dispatch.add_argument("--speed", action="store_true", help="开启下载测速（默认关闭）")
    dispatch.add_argument("--timeout", type=int, default=6000)
    dispatch.add_argument("--poll-interval", type=int, default=10)
    verification_task = sub.add_parser("task", help="把问题和验证命令发到 Actions，等待安全 Check 回传")
    verification_task.add_argument("--problem", required=True)
    verification_task.add_argument("--command", required=True)
    verification_task.add_argument("--expected")
    verification_task.add_argument("--branch")
    verification_task.add_argument("--remote-only", action="store_true", help="只验证远程分支基线，不代表本地未提交改动")
    verification_task.add_argument("--timeout", type=int, default=3600)
    verification_task.add_argument("--poll-interval", type=int, default=10)
    verification_task.add_argument("--json", action="store_true")
    task_execution = sub.add_parser("task-exec", help="Actions 内部：校验并直接执行允许的验证命令，不经 shell")
    task_execution.add_argument("--command")
    task_execution.add_argument("--problem")
    task_execution.add_argument("--expected")
    task_execution.add_argument("--task-id")
    task_reporting = sub.add_parser("task-report", help="Actions 内部：从命令输出生成脱敏任务 Check")
    task_reporting.add_argument("--log", required=True)
    task_reporting.add_argument("--outcome", choices=sorted(OUTCOMES))
    task_reporting.add_argument("--exit-code")
    task_reporting.add_argument("--job-status")
    task_reporting.add_argument("--problem")
    task_reporting.add_argument("--command")
    task_reporting.add_argument("--expected")
    task_reporting.add_argument("--task-id")
    task_reporting.add_argument("--sha")
    task_reporting.add_argument("--run-id")
    task_reporting.add_argument("--attempt")
    task_reporting.add_argument("--output")
    task_reporting.add_argument("--publish-check", action="store_true")
    task_read = sub.add_parser("task-status", help="按 run ID 读取任务 Check 的脱敏证据")
    task_read.add_argument("--run-id", required=True)
    task_read.add_argument("--task-id")
    task_read.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.operation == "scan":
            return scan()
        if args.operation == "verify":
            return verify(args.skip_go)
        if args.operation == "report":
            return report(args)
        if args.operation == "status":
            result = status(args.branch or current_branch(), args.run_id)
            if args.json:
                print(json_text(result))
            else:
                print_status(result)
            return 0
        if args.operation == "cloud":
            if args.timeout <= 0 or args.poll_interval <= 0:
                raise LoopError("timeout 与 poll-interval 必须大于 0")
            return cloud(args)
        if args.operation == "task":
            if args.timeout <= 0 or args.poll_interval <= 0:
                raise LoopError("timeout 与 poll-interval 必须大于 0")
            return task(args)
        if args.operation == "task-exec":
            return task_exec(args)
        if args.operation == "task-report":
            return task_report(args)
        if args.operation == "task-status":
            return task_status(args)
    except (LoopError, OSError) as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
