"""证据解析与渲染（从 arena_loop.py 拆出，行为不变）。

只做解析与渲染（read_log_tail 只读本地文件）：不调用 gh/git/subprocess，也不访问网络。arena_loop.py 会重新导出需要的名字。
"""

import json
import os
import re
from arena_redact import (
    ANSI,
    LoopError,
    TASK_TEXT_LIMIT,
    sanitize_task_text,
    validate_task_id,
)


SAFE_REASONS = {
    "解析失败", "预算耗尽", "已取消", "认证失败", "超时", "DNS无结果",
    "握手/TLS", "连接拒绝", "连接重置", "提前关闭", "QUIC失败", "IPv6禁用",
    "其他", "其余",
}


OUTCOMES = {"success", "failure", "cancelled", "skipped", "unknown"}


TASK_OUTPUT_LIMIT = 12000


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


def external_id(run_id, attempt, prefix="arena-loop"):
    return f"{prefix}:{run_id}:{attempt}"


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
