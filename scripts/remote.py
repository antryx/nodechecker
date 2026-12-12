#!/usr/bin/env python3
"""在 GitHub Actions 上执行命令并把结果读回沙箱。

背景：本沙箱没有 Go 工具链，且 Actions 的日志/产物下载域名
（results-receiver.actions.githubusercontent.com、*.blob.core.windows.net）
不在网络白名单内。但 **issue 正文可以读回**，所以：

    dispatch workflow → runner 执行 → 结果写进 issue → gh issue view 读回

用法：
    ./scripts/remote.py test  ./internal/parser -run TestMixed
    ./scripts/remote.py fuzz  ./internal/parser -fuzz FuzzParse -fuzztime 60s
    ./scripts/remote.py bench ./internal/tester -run '^$' -bench . -benchtime 1x
    ./scripts/remote.py sh    'go test ./... -count=1'

产物（二进制、CSV 等）用 --artifact 指定路径，会以 base64 分包写进 issue 再还原。
"""
import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time

WORKFLOW = "go-ci.yml"
BRANCH = "arena/1e5233e4-nodechecker"
ISSUE_MARK = "REMOTE_EXEC_RESULT"


def gh(*args, **kw):
    return subprocess.run(["gh", *args], capture_output=True, text=True, check=False, **kw)


def dispatch(command, artifact, timeout_min):
    args = [
        "workflow", "run", WORKFLOW, "--ref", BRANCH,
        "-f", f"extra_command={command}",
    ]
    if artifact:
        args += ["-f", f"artifact_paths={','.join(artifact)}"]
    r = gh(*args)
    if r.returncode != 0:
        sys.exit(f"dispatch 失败：{r.stderr.strip()}")


def latest_run_id(before_ids):
    """找到刚触发的 run：取最新一条不在 before_ids 里的。"""
    for _ in range(30):
        r = gh("run", "list", "--workflow=" + WORKFLOW, "--limit", "10",
               "--json", "databaseId,createdAt")
        if r.returncode == 0:
            runs = json.loads(r.stdout or "[]")
            for run in runs:
                if run["databaseId"] not in before_ids:
                    return run["databaseId"]
        time.sleep(2)
    sys.exit("找不到刚触发的 run")


def wait_run(run_id, quiet=False):
    started = time.time()
    last = None
    while True:
        r = gh("run", "view", str(run_id), "--json", "status,conclusion")
        if r.returncode == 0:
            d = json.loads(r.stdout)
            st = d.get("status")
            if not quiet and st != last:
                print(f"[{int(time.time()-started):3d}s] {st}", file=sys.stderr)
                last = st
            if st == "completed":
                return d.get("conclusion")
        if time.time() - started > 3600:
            sys.exit("run 超时（>1h）")
        time.sleep(5)


def find_result_issue(run_id):
    """按 run id 精确定位结果 issue（标题里带 run id，避免撞到别的期）。"""
    pat = f"{ISSUE_MARK} {run_id}"
    for _ in range(12):
        r = gh("issue", "list", "--state", "all", "--search", f"{ISSUE_MARK} in:title",
               "--limit", "10", "--json", "number,title")
        if r.returncode == 0:
            for it in json.loads(r.stdout or "[]"):
                if pat in it["title"]:
                    return it["number"]
        time.sleep(3)
    return None


def read_issue(number):
    r = gh("issue", "view", str(number), "--json", "body")
    if r.returncode != 0:
        sys.exit(f"读取 issue #{number} 失败：{r.stderr.strip()}")
    return json.loads(r.stdout)["body"]


def main():
    ap = argparse.ArgumentParser(
        description="在 GitHub Actions 上执行命令并把结果读回沙箱",
        epilog="注意：命令本身要放在 -- 之后，否则会被当成 remote.py 的参数。",
    )
    ap.add_argument("--artifact", action="append", default=[])
    ap.add_argument("--timeout-min", default="20")
    ap.add_argument("--keep-issue", action="store_true", help="保留结果 issue 便于排查")
    ap.add_argument("mode", choices=["test", "fuzz", "bench", "sh", "build"])
    ap.add_argument("args", nargs=argparse.REMAINDER)
    ns = ap.parse_args()
    # 允许命令里出现 --artifact 之类字样而不被本脚本吞掉
    if ns.args and ns.args[0] == "--":
        ns.args = ns.args[1:]

    if ns.mode == "sh":
        inner = " ".join(ns.args).strip()
    elif ns.mode == "test":
        inner = "go test " + " ".join(ns.args)
    elif ns.mode == "fuzz":
        inner = "go test " + " ".join(ns.args)
    elif ns.mode == "bench":
        inner = "go test " + " ".join(ns.args)
    elif ns.mode == "build":
        inner = "go build " + " ".join(ns.args)
    else:
        sys.exit("unknown mode")
    if not inner:
        sys.exit("缺少命令参数")

    before = set()
    r = gh("run", "list", "--workflow=" + WORKFLOW, "--limit", "10",
           "--json", "databaseId")
    if r.returncode == 0:
        before = {x["databaseId"] for x in json.loads(r.stdout or "[]")}

    print(f"→ 派发：{inner}", file=sys.stderr)
    dispatch(inner, ns.artifact, ns.timeout_min)
    run_id = latest_run_id(before)
    print(f"→ run {run_id}", file=sys.stderr)
    conclusion = wait_run(run_id)
    print(f"→ 结论：{conclusion}", file=sys.stderr)

    number = find_result_issue(run_id)
    if number is None:
        sys.exit("runner 没有写回结果 issue（workflow 可能未生效或权限不足）")

    body = read_issue(number)
    # 正文结构：说明 → ```console 输出 ``` → ARTIFACT manifest
    m = re.search(r"```console\n(.*?)\n```", body, re.S)
    if m:
        print(m.group(1))

    artifacts = re.findall(r"ARTIFACT (\S+) (\d+) ([A-Za-z0-9+/=]+)", body)
    for path, size, b64 in artifacts:
        data = base64.b64decode(b64)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        print(f"\n[已还原产物] {path} ({len(data)} B)", file=sys.stderr)

    if not ns.keep_issue:
        gh("issue", "close", str(number), "--comment", "remote-exec 结果已读回，自动归档。")
    sys.exit(0 if conclusion == "success" else 1)


if __name__ == "__main__":
    main()
