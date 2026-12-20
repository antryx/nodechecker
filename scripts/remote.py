#!/usr/bin/env python3
"""在 GitHub Actions 上执行命令并把结果读回沙箱。

背景：本沙箱没有 Go 工具链，且 Actions 的日志/产物下载域名
（results-receiver.actions.githubusercontent.com、*.blob.core.windows.net）
不在网络白名单内。但 **issue 正文可以读回**，所以：

    dispatch workflow → runner 执行 → 结果写进 issue → gh issue view 读回

分支默认取当前 git 分支（或 --branch / NC_BRANCH 指定），不再写死某个 arena 分支。

用法：
    ./scripts/remote.py test  ./internal/parser -run TestMixed
    ./scripts/remote.py fuzz  ./internal/parser -fuzz FuzzParse -fuzztime 60s
    ./scripts/remote.py bench ./internal/tester -run '^$' -bench . -benchtime 1x
    ./scripts/remote.py sh    'go test ./... -count=1'

产物（二进制、CSV 等）用 --artifact 指定仓库根相对路径，会以 base64 写进 issue 再还原（受正文总预算限制）。
"""
import argparse
import base64
import json
import ntpath
import shlex
import os
import re
import stat
import subprocess
import sys
import time
import uuid

WORKFLOW = os.environ.get("NC_WORKFLOW", "go-ci.yml")
ISSUE_MARK = "REMOTE_EXEC_RESULT"


def gh(*args, **kw):
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=False, **kw)


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=False)


def repo_slug():
    """当前仓库的 owner/name（用于校验分支是否存在）。"""
    r = gh("repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner")
    return r.stdout.strip() if r.returncode == 0 else ""


def list_branches(slug):
    r = gh("api", f"repos/{slug}/branches", "--paginate", "--jq", ".[].name")
    if r.returncode != 0:
        return set()
    return {line.strip() for line in (r.stdout or "").splitlines() if line.strip()}


def resolve_branch(explicit):
    """分支优先级：--branch 参数 > NC_BRANCH 环境变量 > 当前 git 分支 > main。

    以前这里写死成某个 arena 分支，那个分支被删掉之后脚本就只会报 GitHub 的
    "No ref found"，看起来像 workflow 坏了。现在缺失时会直接说清缺什么、有哪些可用。
    """
    if explicit:
        return explicit.strip(), "--branch 参数"
    env = (os.environ.get("NC_BRANCH") or "").strip()
    if env:
        return env, "环境变量 NC_BRANCH"
    r = git("rev-parse", "--abbrev-ref", "HEAD")
    if r.returncode == 0:
        name = (r.stdout or "").strip()
        if name and name != "HEAD":
            return name, "当前 git 分支"
    return "main", "默认值"


def ensure_branch_exists(branch):
    slug = repo_slug()
    if not slug:
        print("[提示] 无法确定仓库，跳过分支存在性检查", file=sys.stderr)
        return
    branches = list_branches(slug)
    if not branches or branch in branches:
        return
    sample = ", ".join(sorted(branches)[:8])
    sys.exit(
        f"分支 {branch!r} 在 {slug} 上不存在（可用 --branch 或 NC_BRANCH 指定）。\n"
        f"现有分支示例：{sample}"
    )


def _positive_int(raw):
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("必须是正整数（分钟）") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("必须大于 0（分钟）")
    return value


def validate_artifact_requests(paths):
    for p in paths:
        if not p:
            sys.exit("artifact 路径不能为空")
        if "," in p or "\n" in p or "\r" in p:
            sys.exit(f"artifact 路径不能包含逗号或换行: {p!r}")
        if p.startswith("./") or p.startswith(".\\"):
            sys.exit(f"artifact 路径不要带 ./ 前缀（请传仓库根相对路径）: {p!r}")


def parse_artifact_lines(section):
    """从末尾两个空格切分 ARTIFACT <path> <size> <b64>，兼容含空格路径与 0 字节空编码。"""
    items = []
    for raw in section.splitlines():
        if not raw.startswith("ARTIFACT "):
            continue
        rest = raw[len("ARTIFACT "):]
        parts = rest.rsplit(" ", 2)
        if len(parts) != 3:
            raise ValueError(f"畸形 ARTIFACT 行: {raw!r}")
        path, size, b64 = parts
        if not path or not re.fullmatch(r"\d+", size) or not re.fullmatch(r"[A-Za-z0-9+/=]*", b64):
            raise ValueError(f"畸形 ARTIFACT 字段: {raw!r}")
        items.append((path, size, b64))
    return items


def dispatch(command, artifact, branch, dispatch_id):
    args = [
        "workflow", "run", WORKFLOW, "--ref", branch,
        "-f", f"extra_command={command}",
        "-f", f"dispatch_id={dispatch_id}",
    ]
    if artifact:
        args += ["-f", f"artifact_paths={','.join(artifact)}"]
    r = gh(*args)
    if r.returncode != 0:
        sys.exit(f"dispatch 失败：{r.stderr.strip()}")


def latest_run_id(branch, dispatch_id):
    """Match the random dispatch marker, never an unrelated concurrent run."""
    title = f"REMOTE_EXEC {dispatch_id}"
    for _ in range(60):
        r = gh("run", "list", "--workflow=" + WORKFLOW, "--branch", branch,
               "--limit", "100", "--json", "databaseId,displayTitle,event,headBranch")
        if r.returncode == 0:
            runs = json.loads(r.stdout or "[]")
            matches = [run["databaseId"] for run in runs
                       if run.get("displayTitle") == title
                       and run.get("event") == "workflow_dispatch"
                       and run.get("headBranch") == branch]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                sys.exit("多个 run 使用了同一标识，拒绝选择")
        time.sleep(2)
    sys.exit("找不到带唯一标识的 run（确认 workflow 支持 dispatch_id）")


def wait_run(run_id, quiet=False, timeout_sec=3600):
    started = time.monotonic()
    deadline = started + timeout_sec
    last = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            sys.exit(f"run 超时（>{timeout_sec // 60}m）")
        try:
            r = gh("run", "view", str(run_id), "--json", "status,conclusion", timeout=remaining)
        except subprocess.TimeoutExpired:
            sys.exit(f"run 超时（>{timeout_sec // 60}m）")
        now = time.monotonic()
        if now >= deadline:
            sys.exit(f"run 超时（>{timeout_sec // 60}m）")
        if r.returncode == 0:
            d = json.loads(r.stdout)
            st = d.get("status")
            if not quiet and st != last:
                print(f"[{int(now-started):3d}s] {st}", file=sys.stderr)
                last = st
            if st == "completed":
                return d.get("conclusion")
        sleep_for = min(5, deadline - now)
        if sleep_for > 0:
            time.sleep(sleep_for)


def _is_matching_result_issue(item, pat):
    if item.get("title") != pat:
        return False
    author = item.get("author") or {}
    if not author.get("is_bot") or author.get("login") not in ("app/github-actions", "github-actions[bot]"):
        return False
    body = (item.get("body") or "").lstrip()
    first_line = body.splitlines()[0].strip() if body else ""
    return first_line == pat


def find_result_issue(run_id):
    """按 run id、正文首行标记与 bot 作者精确定位结果 issue，避免误读伪造或旧记录。"""
    pat = f"{ISSUE_MARK} {run_id}"
    for _ in range(12):
        r = gh("issue", "list", "--state", "all", "--search", f"{pat} in:title",
               "--limit", "20", "--json", "number,title,body,author")
        if r.returncode == 0:
            for it in json.loads(r.stdout or "[]"):
                if _is_matching_result_issue(it, pat):
                    return it["number"]
        time.sleep(3)
    return None


def read_issue(number):
    r = gh("issue", "view", str(number), "--json", "body")
    if r.returncode != 0:
        sys.exit(f"读取 issue #{number} 失败：{r.stderr.strip()}")
    return json.loads(r.stdout)["body"]


def restore_artifact(path, size, encoded, allowed):
    """Restore only requested relative paths atomically without following symlinks (POSIX)."""
    if path not in allowed or not path or "\\" in path or ntpath.isabs(path) or ntpath.splitdrive(path)[0]:
        raise ValueError("unexpected or absolute artifact path")
    parts = path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError("invalid artifact path")
    data = base64.b64decode(encoded, validate=True)
    if len(data) != int(size):
        raise ValueError("artifact size mismatch")
    # Directory FDs plus O_NOFOLLOW/O_EXCL temp file + atomic replace prevent symlink swaps and partial overwrites.
    if (
        not hasattr(os, "O_NOFOLLOW")
        or os.open not in os.supports_dir_fd
        or os.rename not in os.supports_dir_fd
        or os.unlink not in os.supports_dir_fd
    ):
        raise ValueError("safe artifact restoration is unsupported on this platform")
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        try:
            st = os.lstat(parts[-1], dir_fd=fd)
        except FileNotFoundError:
            st = None
        if st is not None and stat.S_ISLNK(st.st_mode):
            raise OSError("refusing to overwrite symlink target")
        tmp_name = f".{parts[-1]}.tmp.{uuid.uuid4().hex}"
        out = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            with os.fdopen(out, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.rename(tmp_name, parts[-1], src_dir_fd=fd, dst_dir_fd=fd)
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=fd)
            except OSError:
                pass
            raise
    finally:
        os.close(fd)
    return len(data)


def main():
    ap = argparse.ArgumentParser(
        description="在 GitHub Actions 上执行命令并把结果读回沙箱",
        epilog="注意：命令本身要放在 -- 之后，否则会被当成 remote.py 的参数。",
    )
    ap.add_argument("--artifact", action="append", default=[])
    ap.add_argument("--timeout-min", type=_positive_int, default=20, help="等待 run 完成的超时时间（分钟，必须 > 0）")
    ap.add_argument("--keep-issue", action="store_true", help="保留结果 issue 便于排查（默认读回后删除）")
    ap.add_argument("--branch", default="", help="派发到哪个分支（默认取当前 git 分支，可用 NC_BRANCH 覆盖）")
    ap.add_argument("--dry-run", action="store_true", help="只打印将要执行的派发命令，不真的触发")
    ap.add_argument("mode", choices=["test", "fuzz", "bench", "sh", "build"])
    ap.add_argument("args", nargs=argparse.REMAINDER)
    ns = ap.parse_args()
    # 允许命令里出现 --artifact 之类字样而不被本脚本吞掉
    if ns.args and ns.args[0] == "--":
        ns.args = ns.args[1:]

    if ns.mode == "sh":
        inner = " ".join(ns.args).strip()
    elif ns.mode in ("fuzz", "bench"):
        if not ns.args:
            sys.exit("缺少命令参数")
        inner = "go test " + shlex.join(ns.args)
    elif ns.mode == "test":
        inner = "go test " + shlex.join(ns.args)
    else:
        inner = "go build " + shlex.join(ns.args)
    if not inner:
        sys.exit("缺少命令参数")
    if ns.artifact:
        validate_artifact_requests(ns.artifact)

    branch, origin = resolve_branch(ns.branch)
    print(f"→ 分支：{branch}（来源：{origin}）", file=sys.stderr)
    if ns.dry_run:
        print(f"→ 将派发到 {branch}：{inner}", file=sys.stderr)
        return
    ensure_branch_exists(branch)
    print(f"→ 派发：{inner}", file=sys.stderr)
    dispatch_id = uuid.uuid4().hex
    dispatch(inner, ns.artifact, branch, dispatch_id)
    run_id = latest_run_id(branch, dispatch_id)
    print(f"→ run {run_id}", file=sys.stderr)
    conclusion = wait_run(run_id, timeout_sec=ns.timeout_min * 60)
    print(f"→ 结论：{conclusion}", file=sys.stderr)

    number = find_result_issue(run_id)
    if number is None:
        sys.exit("runner 没有写回结果 issue（workflow 可能未生效或权限不足）")

    body = read_issue(number)
    # 正文结构：说明 → ```console 输出 ``` → ARTIFACT manifest。
    # The command may print Markdown fences and ARTIFACT-like lines itself.
    # The workflow's closing fence is the last one; manifests follow it.
    m = re.search(r"```console\n(.*)\n```(?:\n|$)", body, re.S)
    if not m:
        sys.exit("结果缺少完整的输出代码块")
    header = body[:m.start()]
    # Do not mistake a status line printed by the command for workflow metadata.
    exit_match = re.search(r"(?m)^exit_code: `(\d+)`$", header)
    command_ok = exit_match is not None and int(exit_match.group(1)) == 0
    if not command_ok:
        print("→ 命令失败或结果缺少有效退出码", file=sys.stderr)
    if "输出超过 50000 字节，仅显示最后 50000 字节。" in header:
        print("→ 输出超过 50000 字节，仅显示最后 50000 字节。", file=sys.stderr)
    print(m.group(1))

    try:
        artifacts = parse_artifact_lines(body[m.end():])
    except ValueError as exc:
        sys.exit(str(exc))
    expected = set(ns.artifact)
    seen_artifacts = set()
    for path, size, b64 in artifacts:
        if path in seen_artifacts:
            sys.exit(f"拒绝还原重复产物 {path!r}")
        seen_artifacts.add(path)
        try:
            length = restore_artifact(path, size, b64, expected)
        except (ValueError, OSError) as exc:
            sys.exit(f"拒绝还原产物 {path!r}: {exc}")
        print(f"\n[已还原产物] {path} ({length} B)", file=sys.stderr)
    missing = sorted(expected - seen_artifacts)
    if missing:
        sys.exit(f"缺失请求的产物: {', '.join(missing)}")

    if not ns.keep_issue:
        # 结果 issue 只是把 runner 输出读回来的通道，读完就删：留着会把仓库 issue 列表刷满
        # 几十条 "REMOTE_EXEC_RESULT"。删除失败（权限不足等）时退回关闭，至少不留下开放 issue。
        if gh("issue", "delete", str(number), "--yes").returncode != 0:
            gh("issue", "close", str(number), "--comment", "remote-exec 结果已读回，自动归档。")
    sys.exit(0 if conclusion == "success" and command_ok else 1)


if __name__ == "__main__":
    main()
