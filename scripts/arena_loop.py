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
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit
import uuid

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = "node-checker-run.yml"
TASK_WORKFLOW = "go-ci.yml"
CHECK_NAME = "Arena / node-checker"
TASK_CHECK_NAME = "Arena / verification"
REQUIRED_CI = {"compile", "test", "python-tests", "windows-exporter"}
SAFE_REASONS = {
    "解析失败", "预算耗尽", "已取消", "认证失败", "超时", "DNS无结果",
    "握手/TLS", "连接拒绝", "连接重置", "提前关闭", "QUIC失败", "IPv6禁用",
    "其他", "其余",
}
OUTCOMES = {"success", "failure", "cancelled", "skipped", "unknown"}
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SECRET_URL_KEYS = {
    "token", "accesstoken", "authtoken", "refreshtoken", "apikey", "key", "secret", "clientsecret",
    "password", "passwd", "pass", "pwd", "auth", "authorization", "uuid", "signature", "sign", "sig",
    "session", "sessionid", "sessiontoken", "credential", "credentials", "privatekey", "passphrase",
    "code", "ticket", "jwt", "bearer", "id", "api", "authkey",
}
SECRET_PATH_WORDS = {"token", "secret", "password", "passwd", "apikey", "auth", "uuid", "key", "credential", "session", "jwt"}
TASK_OUTPUT_LIMIT = 12000
TASK_TEXT_LIMIT = 400
TASK_SECRET = re.compile(r"(?i)\b(?:token|access[ _-]?token|auth[ _-]?token|refresh[ _-]?token|api[ _-]?key|api|key|secret|client[ _-]?secret|password|passwd|pass|pwd|passphrase|auth|authorization|cookie|session[ _-]?(?:id|token)|uuid|private[ _-]?key|signature|sign)\s*[:=]\s*[^\s,;]+")
TASK_STRUCTURED_SECRET = re.compile(r'''(?i)(["']?(?:token|access[ _-]?token|auth[ _-]?token|refresh[ _-]?token|api[ _-]?key|api|key|secret|client[ _-]?secret|password|passwd|pass|pwd|passphrase|auth|authorization|cookie|session[ _-]?(?:id|token)|uuid|private[ _-]?key|signature|sign)["']?\s*:\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,}]+)''')
TASK_HEADER = re.compile(r"(?im)\b(authorization|proxy-authorization|x-api-key|x-auth-token|cookie|set-cookie)\s*:\s*[^\r\n]+")
TASK_BEARER = re.compile(r"(?i)\b(bearer)\s+[a-z0-9._~+/-]+=*")
TASK_UUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
TASK_USERINFO = re.compile(r"(?i)([a-z0-9._%+-]+):([^@\s/:]+)@([a-z0-9.-]+|\[[0-9a-f:]+\])")
TASK_USERHOST = re.compile(r"(?i)([a-z0-9._%+-]+)@([a-z0-9.-]+|\[[0-9a-f:]+\]):([0-9]+)\b")
TASK_PRIVATE_KEY = re.compile(r"(?is)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
TASK_PRIVATE_KEY_TAIL = re.compile(r"(?im)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[^\n]*(?:\n[A-Za-z0-9+/=_-]{16,})*")
TASK_CREDENTIAL_FLAG = re.compile(r"(?i)(--?(?:token|access[_-]?token|auth[_-]?token|refresh[_-]?token|api[_-]?key|api|key|secret|client[_-]?secret|password|passwd|pass|pwd|passphrase|auth|authorization|cookie|session[_-]?(?:id|token)|uuid|private[_-]?key|signature|sign))\s+[^\s,;]+")
TASK_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
TASK_URL = re.compile(r"(?i)[a-z][a-z0-9+.-]*://[^\s\"'<>]+")


class LoopError(Exception):
    pass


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


def url_key(value):
    return re.sub(r"[^a-z0-9]", "", unquote(value).lower())


def credential_key(value):
    key = url_key(value)
    return key in SECRET_URL_KEYS or key.endswith(("token", "secret", "password", "passwd", "apikey", "signature", "credential"))


def opaque_path_segment(value):
    value = unquote(value)
    if len(value) < 16 or "." in value:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", value):
        return True
    if len(value) >= 20 and re.fullmatch(r"[A-Za-z0-9_-]+", value):
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9_-]+", value) and any(c.isdigit() for c in value)
                and any(c.isalpha() for c in value))


def validate_subscription_inputs(urls):
    for raw in urls:
        value = raw.strip()
        if not value:
            raise LoopError("订阅 URL 不能为空")
        try:
            parsed = urlsplit(value if "://" in value else "https://" + value)
        except ValueError as exc:
            raise LoopError("订阅 URL 无法解析；如含凭据请改用仓库 Secret SUBSCRIPTION_URL") from exc
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise LoopError("订阅必须是 HTTP(S) URL；如含凭据请改用仓库 Secret SUBSCRIPTION_URL")
        if parsed.username is not None or parsed.password is not None:
            raise LoopError("订阅 URL 含用户信息；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        if any(credential_key(key) or opaque_path_segment(value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)):
            raise LoopError("订阅 URL 含凭据参数；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        parts = [part for part in parsed.path.split("/") if part]
        if any(url_key(part) in SECRET_PATH_WORDS and index + 1 < len(parts) for index, part in enumerate(parts)):
            raise LoopError("订阅 URL 路径含凭据；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        if any(opaque_path_segment(part) for part in parts):
            raise LoopError("订阅 URL 路径疑似含令牌；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")
        if parsed.fragment and ("=" in parsed.fragment or opaque_path_segment(parsed.fragment) or credential_key(parsed.fragment)):
            raise LoopError("订阅 URL 片段疑似含凭据；请改用仓库 Secret SUBSCRIPTION_URL，不能写入公开 workflow input")


def sanitize_task_url(match):
    raw = match.group(0)
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "[链接已隐藏]"
    if parsed.scheme.lower() in ("http", "https") and parsed.hostname:
        host = parsed.hostname
        if ":" in host:
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port:
            host += f":{port}"
        return f"{parsed.scheme.lower()}://{host}/[已隐藏]"
    return "[链接已隐藏]"


def sanitize_task_text(text):
    text = ANSI.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = TASK_CONTROL.sub("", text)
    text = TASK_PRIVATE_KEY.sub("[私钥已隐藏]", text)
    text = TASK_PRIVATE_KEY_TAIL.sub("[私钥已隐藏]", text)
    text = TASK_URL.sub(sanitize_task_url, text)
    text = TASK_HEADER.sub(lambda match: match.group(1) + ": [已隐藏]", text)
    text = TASK_BEARER.sub(lambda match: match.group(1) + " [已隐藏]", text)
    text = TASK_STRUCTURED_SECRET.sub(lambda match: match.group(1) + "[已隐藏]", text)
    text = TASK_SECRET.sub(lambda match: re.sub(r"([:=])\s*.*$", r"\1 [已隐藏]", match.group(0)), text)
    text = TASK_CREDENTIAL_FLAG.sub(lambda match: match.group(1) + " [已隐藏]", text)
    text = TASK_USERINFO.sub("[已隐藏]@\\3", text)
    text = TASK_USERHOST.sub("[已隐藏]@\\2:\\3", text)
    return TASK_UUID.sub("[已隐藏]", text)


def safe_task_text(value, field):
    value = value.strip()
    if not value or len(value) > TASK_TEXT_LIMIT or "\n" in value or "\r" in value:
        raise LoopError(f"{field} 必须是 1–{TASK_TEXT_LIMIT} 字的单行文本")
    if (TASK_HEADER.search(value) or TASK_BEARER.search(value) or TASK_SECRET.search(value) or TASK_STRUCTURED_SECRET.search(value)
            or TASK_UUID.search(value) or TASK_USERINFO.search(value) or TASK_USERHOST.search(value) or TASK_CREDENTIAL_FLAG.search(value)
            or TASK_PRIVATE_KEY.search(value) or TASK_PRIVATE_KEY_TAIL.search(value)):
        raise LoopError(f"{field} 疑似含凭据；请移除凭据后再发送到 Actions")
    for match in TASK_URL.finditer(value):
        try:
            parsed = urlsplit(match.group(0))
        except ValueError as exc:
            raise LoopError(f"{field} 含无法解析的链接") from exc
        if parsed.scheme.lower() not in ("http", "https"):
            raise LoopError(f"{field} 含代理分享链接；请不要把原始节点链接发送到 Actions")
        try:
            validate_subscription_inputs([match.group(0)])
        except LoopError as exc:
            raise LoopError(f"{field} 含疑似凭据链接；请移除凭据后再发送到 Actions") from exc
    return value


def validate_task_command(command):
    command = command.strip()
    if not command or len(command) > TASK_TEXT_LIMIT or "\n" in command or "\r" in command:
        raise LoopError(f"验证命令必须是 1–{TASK_TEXT_LIMIT} 字的单行文本")
    if any(char in command for char in ("$", "`", "\x00")):
        raise LoopError("验证命令不能包含 shell 展开、命令替换或控制字符")
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError as exc:
        raise LoopError("验证命令引号不完整") from exc
    if any(token in {";", "&", "&&", "||", "|", "<", ">", ">>", "<<"} for token in tokens):
        raise LoopError("验证命令不能包含 shell 管道、重定向或串联；请拆成独立任务")
    if not tokens:
        raise LoopError("验证命令不能为空")
    executable = tokens[0]
    allowed = (executable == "go" and len(tokens) > 1 and (tokens[1] in {"test", "vet", "build"} or tokens[1:3] == ["mod", "verify"]))
    allowed = allowed or (executable in {"python3", "python"} and len(tokens) > 2 and tokens[1] == "-m" and tokens[2] == "unittest")
    allowed = allowed or (executable in {"python3", "python"} and len(tokens) == 4
                         and tokens[1:3] == ["scripts/analyze_artifact.py", "--run-id"]
                         and re.fullmatch(r"[1-9][0-9]{0,19}", tokens[3]))
    allowed = allowed or (executable == "git" and tokens[1:3] == ["diff", "--check"])
    allowed = allowed or (executable == "gofmt" and len(tokens) > 1 and tokens[1] == "-l")
    if not allowed:
        raise LoopError("仅允许 go test/vet/build/mod verify、python -m unittest、产物分析、git diff --check 或 gofmt -l")
    if any(token.startswith(("-exec", "-toolexec", "-vettool", "-overlay", "--ext-diff", "--textconv", "--output")) for token in tokens):
        raise LoopError("验证命令不能使用 exec、toolexec、vettool、overlay 或外部 diff 注入命令")
    if executable == "gofmt" and "-w" in tokens:
        raise LoopError("验证命令不能让 gofmt 修改工作区；请只使用 gofmt -l")
    if (TASK_SECRET.search(command) or TASK_STRUCTURED_SECRET.search(command) or TASK_HEADER.search(command) or TASK_BEARER.search(command)
            or TASK_UUID.search(command) or TASK_USERINFO.search(command) or TASK_USERHOST.search(command) or TASK_CREDENTIAL_FLAG.search(command)
            or TASK_PRIVATE_KEY.search(command) or TASK_PRIVATE_KEY_TAIL.search(command)):
        raise LoopError("验证命令疑似含凭据；请移除凭据后再发送到 Actions")
    for match in TASK_URL.finditer(command):
        try:
            parsed = urlsplit(match.group(0))
        except ValueError as exc:
            raise LoopError("验证命令含无法解析的链接") from exc
        if parsed.scheme.lower() not in ("http", "https"):
            raise LoopError("验证命令含代理分享链接；请不要把原始节点链接发送到 Actions")
        try:
            validate_subscription_inputs([match.group(0)])
        except LoopError as exc:
            raise LoopError("验证命令含疑似凭据链接；请移除凭据后再发送到 Actions") from exc
    return command


def validate_task_id(value):
    if not value or not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", str(value)):
        raise LoopError("任务关联标识无效；请使用 Arena 生成的标识")
    return value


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


def match_int(pattern, text):
    match = re.search(pattern, text)
    return int(match.group(1)) if match else None


def match_float(pattern, text):
    match = re.search(pattern, text)
    return float(match.group(1)) if match else None


def positive_id(value, name):
    if value is None:
        return None
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]+", str(value)) or int(value) <= 0:
        raise LoopError(f"{name} 必须是正整数")
    return int(value)


def valid_sha(value):
    if value is not None and not re.fullmatch(r"[0-9a-fA-F]{40}", value):
        raise LoopError("head_sha 必须是完整的 40 位提交 SHA")
    return value.lower() if value else None


def parse_evidence(text, *, outcome="unknown", run_id=None, sha=None, attempt=None):
    if outcome not in OUTCOMES:
        raise LoopError(f"未知 checker 结论: {outcome}")
    run_id = positive_id(run_id, "run_id")
    attempt = positive_id(attempt, "run_attempt")
    sha = valid_sha(sha)
    text = ANSI.sub("", text)
    summary = re.search(r"(?m)^\[汇总\] (.+)$", text)
    summary_line = summary.group(1) if summary else ""
    rows = match_int(r"共 (\d+) 行", summary_line)
    alive = match_int(r"存活 (\d+)", summary_line)
    dead = match_int(r"不可达 (\d+)", summary_line)
    retried = match_int(r"重测 (\d+)", summary_line)
    cancelled = match_int(r"已取消 (\d+)", summary_line) or 0
    summary_found = bool(summary and all(value is not None for value in (rows, alive, dead, retried))
                         and rows == alive + dead + cancelled)
    distribution = re.search(r"(?m)^\[失败分布\] (.+)$", text)
    failures = {}
    if distribution:
        for part in distribution.group(1).split(" / "):
            item = re.fullmatch(r"(.+?)\s+(\d+)", part.strip())
            if item and item.group(1) in SAFE_REASONS:
                failures[item.group(1)] = int(item.group(2))
    trace = re.search(r"(?m)^\[诊断\] 节点链路 (\d+)/(\d+) 份$", text)
    if outcome == "success" and summary_found:
        conclusion = "success"
    elif outcome == "success":
        conclusion = "failure"  # checker exited 0 but no verifiable summary: never call it OK
    elif outcome == "failure":
        conclusion = "failure"
    elif outcome in ("cancelled", "skipped"):
        conclusion = outcome
    else:
        conclusion = "neutral"
    return {
        "schema_version": 1,
        "privacy": "aggregate_only",
        "run_id": str(run_id) if run_id is not None else None,
        "run_attempt": int(attempt) if attempt is not None else None,
        "head_sha": sha,
        "checker_outcome": outcome,
        "conclusion": conclusion,
        "summary_found": summary_found,
        "parsed_nodes": match_int(r"(?m)^\[就绪\] 共载入 (\d+) 个节点", text),
        "sources": match_int(r"(?m)^\[导出模式\] 按来源拆分：(\d+) 个来源", text),
        "rows": rows,
        "alive": alive,
        "dead": dead,
        "retried": retried,
        "cancelled": cancelled,
        "budget_truncated": match_int(r"预算截断 (\d+)", summary_line) or 0,
        "speed": {
            "enabled": (False if "未测速" in summary_line else True) if summary_found else None,
            "bandwidth_positive": match_int(r"带宽>0 (\d+)", summary_line),
            "zero_bandwidth": match_int(r"零带宽 (\d+)", summary_line),
            "failed": match_int(r"测速失败 (\d+)", summary_line),
        },
        "elapsed_seconds": match_float(r"含预检总用时 ([0-9.]+)s", summary_line),
        "csv_files": match_int(r"(?m)^\[完成\] (\d+) 份 CSV", text),
        "failure_reasons": failures,
        "trace": {"written": int(trace.group(1)), "total": int(trace.group(2))} if trace else None,
    }


def json_text(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)


def display(value):
    return "未知" if value is None else str(value)


def render_summary(evidence):
    parts = [
        "## Arena / node-checker",
        f"- 检测进程：`{evidence['checker_outcome']}`；证据：`{'完整' if evidence['summary_found'] else '缺失'}`",
        f"- 解析节点：{display(evidence['parsed_nodes'])}；输出行：{display(evidence['rows'])}；CSV：{display(evidence['csv_files'])}",
        f"- 存活：{display(evidence['alive'])}；不可达：{display(evidence['dead'])}；重测：{display(evidence['retried'])}",
    ]
    if evidence["speed"]["enabled"] is False:
        parts.append("- 带宽测速：关闭；存活不等于已测速")
    elif evidence["speed"]["enabled"] is True:
        speed = evidence["speed"]
        parts.append(f"- 带宽>0：{display(speed['bandwidth_positive'])}；零带宽：{display(speed['zero_bandwidth'])}；测速失败：{display(speed['failed'])}")
    if evidence["failure_reasons"]:
        parts.append("- 失败分布：" + " / ".join(f"{k} {v}" for k, v in evidence["failure_reasons"].items()))
    if evidence["checker_outcome"] == "success" and not evidence["summary_found"]:
        parts.append("- 检测进程退出 0，但缺少汇总；不能据此判断节点可用性。")
    parts.append("- 仅汇总数字与固定失败类别；不含节点名、入口、订阅 URL 或原始日志。")
    return "\n".join(parts)


def check_url(repo, sha, name=CHECK_NAME):
    query = urlencode({"check_name": name, "per_page": 100})
    return f"repos/{repo}/commits/{sha}/check-runs?{query}"


def external_id(run_id, attempt, prefix="arena-loop"):
    return f"{prefix}:{run_id}:{attempt}"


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


def validate_evidence(evidence):
    if not isinstance(evidence, dict) or evidence.get("schema_version") != 1 or evidence.get("privacy") != "aggregate_only":
        raise LoopError("安全 Check 的证据版本或隐私模式不受支持")
    if evidence.get("checker_outcome") not in OUTCOMES or evidence.get("conclusion") not in {"success", "failure", "cancelled", "skipped", "neutral"}:
        raise LoopError("安全 Check 的检测结论无效")
    for field in ("parsed_nodes", "sources", "rows", "alive", "dead", "retried", "cancelled", "budget_truncated", "csv_files"):
        value = evidence.get(field)
        if value is not None and (type(value) is not int or value < 0):
            raise LoopError(f"安全 Check 的 {field} 不是非负整数")
    if type(evidence.get("summary_found")) is not bool:
        raise LoopError("安全 Check 缺少有效汇总标记")
    if evidence["summary_found"]:
        counts = [evidence.get(key) for key in ("rows", "alive", "dead", "retried")]
        if any(type(value) is not int for value in counts) or evidence.get("cancelled") is None:
            raise LoopError("安全 Check 缺少有效汇总计数")
        if counts[0] != counts[1] + counts[2] + evidence["cancelled"]:
            raise LoopError("安全 Check 的汇总计数不一致")
    if evidence["conclusion"] == "success" and (not evidence["summary_found"] or evidence["checker_outcome"] != "success"):
        raise LoopError("安全 Check 标为成功，但没有完整的检测汇总")
    failures = evidence.get("failure_reasons")
    if not isinstance(failures, dict) or any(key not in SAFE_REASONS or type(value) is not int or value < 0 for key, value in failures.items()):
        raise LoopError("安全 Check 包含不允许的失败类别或计数")
    speed = evidence.get("speed")
    if not isinstance(speed, dict) or (speed.get("enabled") is not None and type(speed["enabled"]) is not bool):
        raise LoopError("安全 Check 的测速状态无效")
    for field in ("bandwidth_positive", "zero_bandwidth", "failed"):
        value = speed.get(field)
        if value is not None and (type(value) is not int or value < 0):
            raise LoopError(f"安全 Check 的测速计数 {field} 无效")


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


def parse_task_evidence(text, *, outcome="unknown", exit_code=None, job_status=None, problem="", command="", expected="",
                        task_id=None, run_id=None, sha=None, attempt=None, truncated=False):
    if outcome not in OUTCOMES:
        raise LoopError(f"未知任务结论: {outcome}")
    if exit_code not in (None, ""):
        try:
            exit_code = int(exit_code)
        except (TypeError, ValueError) as exc:
            raise LoopError("任务 exit_code 必须是整数") from exc
    else:
        exit_code = None
    if task_id is not None:
        validate_task_id(task_id)
    run_id = positive_id(run_id, "run_id")
    attempt = positive_id(attempt, "run_attempt")
    sha = valid_sha(sha)
    if outcome == "success" and exit_code == 0:
        conclusion = "success"
    elif outcome == "failure" or job_status == "failure" or (exit_code is not None and exit_code != 0):
        conclusion = "failure"
    elif outcome == "cancelled" or job_status == "cancelled":
        conclusion = "cancelled"
    elif outcome == "skipped":
        conclusion = "skipped"
    else:
        conclusion = "neutral"
    text = ANSI.sub("", text)
    truncated = bool(truncated or len(text) > TASK_OUTPUT_LIMIT)
    output = sanitize_task_text(text)
    if len(output) > TASK_OUTPUT_LIMIT:
        output = output[-TASK_OUTPUT_LIMIT:]
        newline = output.find("\n")
        if newline >= 0:
            output = output[newline + 1:]
        else:
            output = "[超长单行输出已隐藏]"
        truncated = True
    return {
        "schema_version": 1,
        "kind": "arena-task",
        "privacy": "redacted_tail",
        "task_id": task_id,
        "run_id": str(run_id) if run_id is not None else None,
        "run_attempt": attempt,
        "head_sha": sha,
        "problem": sanitize_task_text(problem)[:TASK_TEXT_LIMIT],
        "expected": sanitize_task_text(expected)[:TASK_TEXT_LIMIT],
        "command": sanitize_task_text(command)[:TASK_TEXT_LIMIT],
        "step_outcome": outcome,
        "job_status": job_status,
        "exit_code": exit_code,
        "conclusion": conclusion,
        "output": output,
        "output_truncated": truncated,
    }


def render_task_evidence(evidence):
    parts = [
        "## Arena / verification",
        f"- 任务：{evidence['task_id'] or '未知'}；结论：`{evidence['conclusion']}`；退出码：{display(evidence['exit_code'])}",
        f"- 问题：{evidence['problem'] or '未提供'}",
        f"- 命令：`{evidence['command'] or '未提供'}`",
    ]
    if evidence["expected"]:
        parts.append(f"- 期望：{evidence['expected']}")
    if evidence["output_truncated"]:
        parts.append("- 输出已截断，仅回传末尾。")
    if evidence["output"]:
        parts.extend(["```text", evidence["output"], "```"])
    parts.append("- 仅回传脱敏输出；不创建 Issue，不回传凭据。")
    return "\n".join(parts)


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


def validate_task_evidence(evidence):
    if not isinstance(evidence, dict) or evidence.get("schema_version") != 1 or evidence.get("kind") != "arena-task" or evidence.get("privacy") != "redacted_tail":
        raise LoopError("任务 Check 的证据版本或隐私模式不受支持")
    if evidence.get("conclusion") not in {"success", "failure", "cancelled", "skipped", "neutral"} or evidence.get("step_outcome") not in OUTCOMES:
        raise LoopError("任务 Check 的结论无效")
    if evidence.get("exit_code") is not None and type(evidence["exit_code"]) is not int:
        raise LoopError("任务 Check 的退出码无效")
    if type(evidence.get("output_truncated")) is not bool:
        raise LoopError("任务 Check 缺少输出截断标记")
    for key in ("problem", "expected", "command", "output"):
        if not isinstance(evidence.get(key), str):
            raise LoopError(f"任务 Check 的 {key} 无效")
    if len(evidence["output"]) > TASK_OUTPUT_LIMIT:
        raise LoopError("任务 Check 的输出超过安全上限")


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


def read_log_tail(path, limit=TASK_OUTPUT_LIMIT * 4):
    if not path.exists():
        return "", False
    with path.open("rb") as stream:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        stream.seek(max(0, size - limit))
        data = stream.read()
    if size > limit:
        _, newline, remainder = data.partition(b"\n")
        data = remainder if newline else b""
    return data.decode("utf-8", errors="replace"), size > limit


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
              "-f", "keep_mihomo_logs=false", "-f", "build_package=false", "-f", f"no_speed={'false' if args.speed else 'true'}"]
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
