#!/usr/bin/env python3
"""Read a public node-checker artifact and emit aggregate-only CSV evidence."""

import argparse
import base64
import csv
import io
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import urllib.error
import urllib.request
import zipfile


ARTIFACT_NAME = "node-checker-result"
API = "https://api.github.com"
MAX_ARCHIVE = 20 * 1024 * 1024
MAX_MEMBER = 5 * 1024 * 1024
MAX_TOTAL = 20 * 1024 * 1024
KNOWN_HEADERS = {
    "节点", "协议", "入口地址", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区", "落地IP",
    "核心归属", "接入用途", "网段特征", "匿名属性", "滥用信号", "核验覆盖", "ASN/机构",
    "ChatGPT网页", "Gemini", "Claude", "Netflix", "Disney+",
}
CORE_HEADERS = {"节点", "协议", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区"}
PLATFORMS = ("ChatGPT网页", "Gemini", "Claude", "Netflix", "Disney+")
RISK_COLUMNS = ("核心归属", "接入用途", "网段特征", "匿名属性", "滥用信号", "核验覆盖", "ASN/机构")
PROTOCOLS = {
    "ss", "ssr", "vmess", "vless", "trojan", "hysteria", "hysteria2", "hy2", "tuic", "wireguard",
    "wg", "anytls", "mieru", "mierus", "snell", "socks4", "socks5", "socks5h", "http", "https",
    "ssh", "masque", "shadowsocks", "unknown",
}
SOURCE_MARKERS = {
    "v2free": ("v2rayfree", "v2free", "free-nodes"), "shaoyouvip": ("shaoyouvip",), "cfmem": ("cfmem",),
    "clashstair": ("clashstair",), "jichangx": ("jichangx",),
}
FAILURE_REASONS = {
    "解析失败", "预算耗尽", "已取消", "认证失败", "超时", "DNS无结果", "握手/TLS", "连接拒绝",
    "连接重置", "提前关闭", "QUIC失败", "IPv6禁用", "其他", "其余",
}


class ArtifactError(Exception):
    pass


def positive_run_id(value):
    if not re.fullmatch(r"[1-9][0-9]{0,19}", str(value)):
        raise ArtifactError("run ID 必须是正整数")
    return str(value)


def repo_slug():
    value = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not value:
        try:
            result = subprocess.run(["gh", "repo", "view", "--json", "nameWithOwner", "--jq", ".nameWithOwner"],
                                    capture_output=True, text=True, check=False)
            value = result.stdout.strip() if result.returncode == 0 else ""
        except OSError:
            value = ""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
        raise ArtifactError("无法识别 GitHub 仓库")
    return value


def github_token():
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        return token
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return None
    # actions/checkout persists the job token in Git's extraheader. Read it only
    # in memory on Actions; never print it or forward it to artifact storage.
    try:
        result = subprocess.run(["git", "config", "--get", "http.https://github.com/.extraheader"],
                                capture_output=True, text=True, check=False)
        match = re.fullmatch(r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]+)\s*", result.stdout.strip())
        if result.returncode == 0 and match:
            decoded = base64.b64decode(match.group(1), validate=True).decode()
            if ":" in decoded:
                return decoded.split(":", 1)[1] or None
    except (OSError, ValueError, UnicodeDecodeError):
        pass
    return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_response(request, limit, stage, opener=None, keep_redirect=False):
    try:
        with (opener.open(request, timeout=45) if opener else urllib.request.urlopen(request, timeout=45)) as response:
            length = response.headers.get("Content-Length")
            if length and length.isdigit() and int(length) > limit:
                raise ArtifactError("产物超过安全大小上限")
            chunks = []
            size = 0
            while True:
                chunk = response.read(min(65536, limit + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
                if size > limit:
                    raise ArtifactError("产物超过安全大小上限")
            return b"".join(chunks)
    except urllib.error.HTTPError as exc:
        if keep_redirect and 300 <= exc.code < 400:
            raise
        raise ArtifactError(f"{stage} HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise ArtifactError(f"{stage} 网络读取失败") from None


def api_get(url, limit=MAX_ARCHIVE):
    if urlsplit_host(url) != "api.github.com":
        raise ArtifactError("仅允许 GitHub API 地址")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "nodechecker-arena",
               "X-GitHub-Api-Version": "2022-11-28"}
    token = github_token()
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(NoRedirect)
    stage = "GitHub 产物列表" if "/runs/" in url else "GitHub 产物下载" if "/artifacts/" in url else "GitHub API"
    try:
        return read_response(req, limit, stage, opener, keep_redirect=True)
    except urllib.error.HTTPError as exc:
        location = exc.headers.get("Location", "")
        host = urlsplit_host(location)
        if (not location.startswith("https://") or not host
                or not (host.endswith(".blob.core.windows.net") or host == "results-receiver.actions.githubusercontent.com")):
            raise ArtifactError(f"{stage} HTTP {exc.code}") from None
        # The public API returns a signed storage URL. Do not forward GitHub-specific
        # headers to that different host; they are unnecessary and can break signing.
        storage = urllib.request.Request(location, headers={"User-Agent": "nodechecker-arena"})
        return read_response(storage, limit, "产物存储")


def urlsplit_host(url):
    from urllib.parse import urlsplit
    return urlsplit(url).hostname


def fetch_artifact(repo, run_id):
    run_id = positive_run_id(run_id)
    listing = json.loads(api_get(f"{API}/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100", 1024 * 1024))
    if not isinstance(listing, dict) or not isinstance(listing.get("artifacts"), list):
        raise ArtifactError("GitHub 产物列表格式无效")
    matches = [item for item in listing["artifacts"] if isinstance(item, dict)
               and item.get("name") == ARTIFACT_NAME and item.get("expired") is False
               and type(item.get("id")) is int and item["id"] > 0]
    if len(matches) != 1:
        raise ArtifactError("未找到唯一且未过期的 node-checker-result 产物")
    artifact_id = matches[0]["id"]
    data = api_get(f"{API}/repos/{repo}/actions/artifacts/{artifact_id}/zip")
    return artifact_id, data


def source_label(name, index):
    lower = name.lower()
    for label, markers in SOURCE_MARKERS.items():
        if any(marker in lower for marker in markers):
            return label
    return f"source_{index}"


def number(value):
    try:
        n = float(value.strip())
    except (AttributeError, ValueError):
        return None
    return n if math.isfinite(n) and n >= 0 else None


def safe_count(value):
    return value if type(value) is int and value >= 0 else None


def safe_evidence(data):
    if not isinstance(data, dict):
        return None
    result = {key: safe_count(data.get(key)) for key in
              ("parsed_nodes", "sources", "rows", "alive", "dead", "retried", "csv_files", "cancelled", "budget_truncated")}
    if type(data.get("run_id")) is str and re.fullmatch(r"[1-9][0-9]{0,19}", data["run_id"]):
        result["run_id"] = data["run_id"]
    speed = data.get("speed")
    if isinstance(speed, dict):
        result["speed"] = {key: safe_count(speed.get(key)) for key in ("bandwidth_positive", "zero_bandwidth", "failed")}
        result["speed"]["enabled"] = speed.get("enabled") if type(speed.get("enabled")) is bool else None
    reasons = data.get("failure_reasons")
    if isinstance(reasons, dict):
        result["failure_reasons"] = {key: safe_count(value) for key, value in reasons.items() if key in FAILURE_REASONS}
    return result


def merge_counts(target, source):
    for key, value in source.items():
        target[key] = target.get(key, 0) + value


def aggregate(summaries):
    totals = {"ttfb_positive": 0, "bandwidth_positive": 0, "bandwidth_zero": 0,
              "bandwidth_zero_alive": 0, "bandwidth_invalid": 0, "p95_positive": 0,
              "protocols": {}, "regions": {}, "platforms": {}, "risk": {}}
    for item in summaries:
        for key in ("ttfb_positive", "bandwidth_positive", "bandwidth_zero", "bandwidth_zero_alive",
                    "bandwidth_invalid", "p95_positive"):
            totals[key] += item[key]
        merge_counts(totals["protocols"], item["protocols"])
        merge_counts(totals["regions"], item["regions"])
        for key in ("platforms", "risk"):
            for name, counts in item[key].items():
                merge_counts(totals[key].setdefault(name, {}), counts)
    totals["protocols"] = dict(sorted(totals["protocols"].items()))
    totals["regions"] = dict(sorted(totals["regions"].items()))
    return totals


def csv_summary(raw, label):
    rows = []
    try:
        text = raw.decode("utf-8-sig")
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        headers = next(reader, [])
        if not CORE_HEADERS.issubset(headers):
            raise ArtifactError("CSV 缺少核心表头")
        for row in reader:
            rows.append(row)
            if len(rows) > 100000:
                raise ArtifactError("CSV 行数超过安全上限")
    except (UnicodeDecodeError, csv.Error):
        raise ArtifactError("CSV 无法按 UTF-8 解析") from None
    positions = {name: headers.index(name) for name in headers if name in KNOWN_HEADERS}
    protocols, regions = {}, {}
    platforms = {name: {"yes": 0, "no": 0, "unknown": 0} for name in PLATFORMS if name in positions}
    risk = {name: {"observed": 0, "unknown": 0} for name in RISK_COLUMNS if name in positions}
    bandwidth, ttfb, p95 = [], [], []
    bandwidth_zero = bandwidth_zero_alive = bandwidth_invalid = bad_width = 0
    for row in rows:
        if len(row) != len(headers):
            bad_width += 1
            continue
        protocol = row[positions["协议"]].strip().lower()
        protocol = protocol if protocol in PROTOCOLS else "other"
        protocols[protocol] = protocols.get(protocol, 0) + 1
        region = row[positions["地区"]].strip()
        match = re.search(r"(?:^|\s)([A-Z]{2})(?:$|\s)", region)
        if match:
            code = match.group(1)
            regions[code] = regions.get(code, 0) + 1
        bw = number(row[positions["带宽(MB/s)"]])
        latency = number(row[positions["TTFB(ms)"]])
        if bw is None:
            bandwidth_invalid += 1
        elif bw == 0:
            bandwidth_zero += 1
            if latency is not None and latency > 0:
                bandwidth_zero_alive += 1
        else:
            bandwidth.append(bw)
        for value, target in ((latency, ttfb), (number(row[positions["P95(ms)"]]), p95)):
            if value is not None and value > 0:
                target.append(value)
        for name, counts in platforms.items():
            value = row[positions[name]].strip()
            if value.startswith("√"):
                counts["yes"] += 1
            elif value == "×":
                counts["no"] += 1
            else:
                counts["unknown"] += 1
        for name, counts in risk.items():
            value = row[positions[name]].strip()
            if value and value not in {"-", "未知", "未核全"}:
                counts["observed"] += 1
            else:
                counts["unknown"] += 1
    return {
        "source": label, "rows": len(rows), "bad_width": bad_width, "bom": raw.startswith(b"\xef\xbb\xbf"),
        "columns": len(headers), "headers": [h if h in KNOWN_HEADERS else "[unknown]" for h in headers],
        "protocols": dict(sorted(protocols.items())), "regions": dict(sorted(regions.items())),
        "ttfb_positive": len(ttfb), "ttfb_min": min(ttfb) if ttfb else None,
        "ttfb_median": round(statistics.median(ttfb), 2) if ttfb else None,
        "bandwidth_positive": len(bandwidth), "bandwidth_zero": bandwidth_zero,
        "bandwidth_zero_alive": bandwidth_zero_alive, "bandwidth_invalid": bandwidth_invalid,
        "bandwidth_max": max(bandwidth) if bandwidth else None,
        "bandwidth_median_positive": round(statistics.median(bandwidth), 2) if bandwidth else None,
        "p95_positive": len(p95), "platforms": platforms, "risk": risk,
    }


def analyze_archive(data, run_id, artifact_id):
    if len(data) > MAX_ARCHIVE:
        raise ArtifactError("产物超过安全大小上限")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ArtifactError("产物不是有效 ZIP") from None
    with archive:
        infos = [item for item in archive.infolist() if not item.is_dir()]
        if len(infos) > 100 or sum(item.file_size for item in infos) > MAX_TOTAL:
            raise ArtifactError("产物成员超出安全上限")
        csvs = [item for item in infos if item.filename.lower().endswith(".csv")]
        evidence_files = [item for item in infos if Path(item.filename).name == "arena-evidence.json"]
        if not csvs:
            raise ArtifactError("产物中未找到 CSV")
        if len(evidence_files) > 1:
            raise ArtifactError("产物中存在多个安全证据文件")
        summaries = []
        for index, item in enumerate(csvs, 1):
            if item.file_size > MAX_MEMBER:
                raise ArtifactError("CSV 超过安全大小上限")
            summaries.append(csv_summary(archive.read(item), source_label(Path(item.filename).name, index)))
        evidence = None
        if evidence_files:
            item = evidence_files[0]
            if item.file_size > MAX_MEMBER:
                raise ArtifactError("安全证据文件超过上限")
            try:
                evidence = safe_evidence(json.loads(archive.read(item)))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ArtifactError("安全证据文件无法解析") from None
    summaries.sort(key=lambda item: item["source"])
    headers = summaries[0]["headers"]
    total_rows = sum(item["rows"] for item in summaries)
    totals = aggregate(summaries)
    speed_matches = bool(evidence and evidence.get("speed") and
                         evidence["speed"].get("bandwidth_positive") == totals["bandwidth_positive"] and
                         evidence["speed"].get("zero_bandwidth") == totals["bandwidth_zero_alive"])
    return {
        "run_id": positive_run_id(run_id), "artifact_id": artifact_id, "csv_files": len(summaries),
        "rows": total_rows, "headers": headers,
        "headers_consistent": all(item["headers"] == headers for item in summaries),
        "all_bom": all(item["bom"] for item in summaries),
        "bad_width": sum(item["bad_width"] for item in summaries),
        "evidence": evidence,
        "evidence_matches": bool(evidence and evidence.get("run_id") == positive_run_id(run_id)
                                and evidence.get("rows") == total_rows
                                and evidence.get("csv_files") == len(summaries)),
        "speed_matches": speed_matches, "totals": totals, "sources": summaries,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args(argv)
    try:
        run_id = positive_run_id(args.run_id)
        repo = repo_slug()
        artifact_id, data = fetch_artifact(repo, run_id)
        result = analyze_archive(data, run_id, artifact_id)
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
        return 0
    except (ArtifactError, json.JSONDecodeError) as exc:
        print(f"[错误] {exc if isinstance(exc, ArtifactError) else 'GitHub 返回的 JSON 无法解析'}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
