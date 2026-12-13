#!/usr/bin/env python3
"""把一次 node-checker 运行的产物整理成 GitHub Issue 正文。

两种模式：

  full     默认。内联每份 CSV（单文件与总量都有上限）、build.log 末尾、完整诊断分布
           与日志末尾，和历史上的一贯行为一致。
  summary  可选。只发布聚合指标与诊断分布：行数、存活数、带宽/TTFB 分档、协议分布、
           地区分布、各平台解锁成功率，以及按固定枚举聚合的诊断分布。
           不含节点名、入口地址、落地 IP、CSV 明细与原始日志。
  none     不生成正文（workflow 里直接跳过发布）。

用法：
  python3 scripts/ci_report.py --mode summary --out issue-body.md
环境变量 RUN_URL 提供本次运行链接（workflow 里注入）。
"""
import argparse
import collections
import csv as csvlib
import glob
import json
import os
import pathlib
import re
import sys

MAX = 55_000
TOTAL_BUDGET = 60_000

# 带宽/TTFB 分档：只报区间计数，不暴露单个节点的具体数值组合。
# 非解锁列：节点身份/性能/归属信息。这些列的单元格不是 √/×/- 判定，不能算进解锁成功率。
# 名单与 src/internal/exporter/csv.go 的表头保持一致（其余列按配置动态追加，都是解锁列）。
META_COLUMNS = {
    "节点", "协议", "入口地址", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区", "落地IP",
    "核心归属", "接入用途", "IP标签",
}

BW_BUCKETS = [
    (0.0, "0（未测出）"),
    (1.0, "<1"),
    (5.0, "1–5"),
    (10.0, "5–10"),
    (20.0, "10–20"),
    (50.0, "20–50"),
    (float("inf"), "≥50"),
]
TTFB_BUCKETS = [
    (100.0, "<100"),
    (300.0, "100–300"),
    (600.0, "300–600"),
    (1000.0, "600–1000"),
    (float("inf"), "≥1000"),
]


def load_trace(path):
    """读取逐节点 trace；半写/损坏/被裁掉的文件直接跳过，不让一份坏文件吞掉全部聚合。"""
    try:
        return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return None


def _bucket(value, buckets):
    for limit, label in buckets:
        # 第一个档位是「0（未测出）」：0 表示没测出，归到这一档而不是「<1」。
        if (value <= limit) if limit == 0 else (value < limit):
            return label
    return buckets[-1][1]


def _num(text):
    try:
        return float(str(text).strip())
    except (TypeError, ValueError):
        return None


def render_csv(parts):
    files = sorted(glob.glob("output/**/*.csv", recursive=True))
    if not files:
        parts += ["### 结果", "", "未生成 CSV。", ""]
    for path in files:
        text = pathlib.Path(path).read_text(encoding="utf-8-sig")
        if len(text) > MAX:
            text = text[:MAX] + "\n... [截断]"
        parts += [f"### {path}", "", "```csv", text.rstrip(), "```", ""]

def render_build_log(parts):
    build = pathlib.Path("build.log")
    if build.exists() and build.stat().st_size:
        tail = build.read_text(errors="replace").splitlines()[-60:]
        parts += ["### build.log（末尾 60 行）", "", "```text", "\n".join(tail), "```", ""]

def render_diagnostics(parts):
    # Only aggregate predefined diagnostic categories; never publish raw
    # traces, node names, endpoints, or arbitrary error strings here.
    import collections, json
    groups = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        for item in data.get("unlock", []):
            platform = item.get("platform", "")
            if platform not in ("chatgpt_web", "chatgpt_android", "chatgpt_ios"):
                continue
            error = item.get("error", "")
            allowed_reasons = {
                "unsupported_region", "ip_blocked", "region_conflict", "static_region",
                "missing_country", "invalid_response", "challenge_or_forbidden", "challenge",
                "rate_limited", "http_error", "request_error", "timeout", "insufficient_evidence",
                "session_ok", "session_timeout", "session_request_error", "session_unverified",
                "session_foreign_redirect", "document_only", "mobile_region_ok",
                "missing_mobile_evidence", "unexpected_mobile_status",
            }
            reason = item.get("reason", "")
            if reason not in allowed_reasons:
                reason = next((label for fragment, label in [
                    ("缺少有效国家信息", "missing_country"),
                    ("缺少可用性证据", "missing_mobile_evidence"),
                    ("状态不明确", "unexpected_mobile_status"),
                    ("地区证据不一致", "region_conflict"),
                    ("静态名单", "static_region"),
                    ("遇到验证", "challenge_or_forbidden"),
                    ("HTTP 429", "rate_limited"),
                ] if fragment in error), "other")
            note = item.get("note") or "-"
            if note not in ("-", "风控未验证", "地区支持"):
                note = "other"
            src = item.get("region_source") or "-"
            if src not in ("-", "openai_compliance", "chatgpt_trace"):
                src = "other"
            outcome = item.get("outcome", "unknown")
            if outcome not in ("unlocked", "restricted", "network_error", "skipped", "unknown"):
                outcome = "unknown"
            groups[(platform, outcome, note, reason, src)] += 1
    if groups:
        parts += ["### ChatGPT 诊断类别汇总（platform outcome note reason region_source）", "", "```text"]
        parts += [f"{platform} {outcome} {note} {reason} {src}: {count}" for (platform, outcome, note, reason, src), count in sorted(groups.items())]
        parts += ["```", ""]

    # Netflix per-title probe distribution: fixed title IDs, fixed enum codes,
    # fixed byte buckets, and ISO-2 region only (never raw evidence/error text).
    nf_ids = {"70143836", "81280792", "80027042", "81040344", "80018499", "80197526"}
    nf_codes = {
        "ok_strong", "ok_meta", "oh_no", "country_unavailable", "nsez_403", "page_404",
        "http_404", "http_403", "rate_limited", "challenge", "generic_meta", "id_unbound",
        "remind_me", "truncated", "empty", "no_og", "timeout", "neterr", "read_error",
        "foreign_redirect", "skipped",
    }
    nf_buckets = {"none", "lt64k", "lt128k", "lt256k", "lt512k", "lt768k", "lt1m", "lt2m", "ge2m"}
    nf_reasons = {"netflix_licensed_ok", "netflix_originals_only", "netflix_geo_blocked", "insufficient_evidence", "challenge", "rate_limited", "request_error", "http_error", "timeout", "foreign_redirect"}
    nf_token_re = re.compile(r"^(\d{8})=([a-z0-9_]+)\.([a-z0-9]+)\.([a-z0-9]+)$")
    nf_titles = collections.Counter()
    nf_rows = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        landing = data.get("landing_country") or "-"
        if not re.fullmatch(r"[A-Z]{2}|-", landing):
            landing = "-"
        for item in data.get("unlock", []):
            if item.get("platform") != "netflix":
                continue
            outcome = item.get("outcome", "unknown")
            if outcome not in ("unlocked", "restricted", "network_error", "skipped", "unknown"):
                outcome = "unknown"
            note = item.get("note") or "-"
            if note not in ("-", "仅自制"):
                note = "other"
            reason = item.get("reason") or "-"
            if reason not in nf_reasons:
                reason = "other"
            region = item.get("region") or landing
            if not re.fullmatch(r"[A-Z]{2}|-", region):
                region = "-"
            nf_rows[(outcome, note, reason, region)] += 1
            seen = set()
            for field in ("evidence", "error"):
                for raw in re.findall(r"(?:\[| )([0-9]{8}=[A-Za-z0-9_.]+)(?= |\])", item.get(field, "")):
                    m = nf_token_re.fullmatch(raw)
                    if not m or m.group(1) in seen:
                        continue
                    tid, code, bb, mb = m.groups()
                    seen.add(tid)
                    if tid not in nf_ids:
                        continue
                    if code not in nf_codes:
                        code = "http_other" if re.fullmatch(r"http_\d{3}", code) else "other"
                    if bb not in nf_buckets:
                        bb = "other"
                    if mb not in nf_buckets:
                        mb = "other"
                    nf_titles[(tid, code, bb, mb, region, outcome, note)] += 1
    if nf_rows or nf_titles:
        parts += ["### Netflix 节点判定分布（outcome note reason 地区）", "", "```text"]
        parts += [f"{o} {n} {r} {reg}: {c}" for (o, n, r, reg), c in sorted(nf_rows.items())]
        parts += ["```", "", "### Netflix 逐标题探针分布（title code 读取档 标记档 地区 outcome note）", "", "```text"]
        parts += [f"{tid} {code} {bb} {mb} {reg} {o} {n}: {c}" for (tid, code, bb, mb, reg, o, n), c in sorted(nf_titles.items())]
        parts += ["```", ""]

    # Diagnostics use a fixed allowlist, never publish arbitrary trace fields.
    focus = {"claude", "bilibili_hkmctw", "bilibili_tw", "bahamut", "gemini", "tiktok", "youtube", "disney"}
    allowed_reasons = {"challenge", "static_region_inconclusive", "http_error", "forbidden_ambiguous", "rate_limited", "invalid_response", "business_error", "insufficient_evidence", "no_region", "missing_flags", "contradictory_flags", "invalid_region", "suspect_region", "policy_region_blocked", "bot_detected", "foreign_redirect", "request_error", "region_conflict", "region_ambiguous", "contradictory_pages", "consent_redirect", "signin_redirect", "gemini_region_ok", "gemini_region_corroborated", "timeout", "region_blocked", "ip_blocked", "forbidden_location", "client_auth_error", "coming_soon", "tiktok_region_ok", "login_wall", "soft_block_shell", "truncated_state", "invalid_state", "empty_scope", "youtube_premium_ok", "youtube_no_premium", "youtube_premium_unverified", "country_unverified", "disney_session_ok", "disney_web_anomaly", "bilibili_pgc_ok", "bilibili_vip_unverified", "catalog_unavailable", "entitlement_unverified", "no_stream", "scope_mismatch", "api_region_blocked", "api_region_allowed", "api_forbidden_ambiguous"}
    allowed_outcomes = {"unlocked", "restricted", "network_error", "skipped", "unknown"}
    summary = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        for item in data.get("unlock", []):
            platform = item.get("platform", "")
            if platform not in focus:
                continue
            outcome = item.get("outcome", "unknown")
            reason = item.get("reason", "")
            summary[(platform, outcome if outcome in allowed_outcomes else "unknown", reason if reason in allowed_reasons else "none")] += 1
    if summary:
        parts += ["### 重点服务诊断汇总", "", "```text"]
        parts += [f"{platform} {outcome} {reason}: {count}" for (platform, outcome, reason), count in sorted(summary.items())]
        parts += ["```", ""]

    # Gemini 地区与页内结构分布：仅接受固定枚举、计数与 ISO-2/3，不输出原始正文。
    gem_reasons = {
        "policy_region_blocked", "gemini_region_ok", "gemini_region_corroborated",
        "region_conflict", "region_ambiguous", "contradictory_pages", "suspect_region",
        "contradictory_flags", "invalid_region", "no_region", "insufficient_evidence",
        "bot_detected", "rate_limited", "challenge", "consent_redirect", "signin_redirect",
        "foreign_redirect", "http_error", "request_error", "timeout", "skipped", "-",
    }
    gem_buckets = "none|lt64k|lt128k|lt256k|lt512k|lt768k|lt1m|lt2m|ge2m"
    gem_full_re = re.compile(
        r"^(app|root):(shell|marketing|none)/(both|main|alt|main_alt_split|main_multi|alt_multi|main_alt_multi|alt_in_main_multi)/"
        r"([A-Z]{3}|-)\.m(\d{1,2})\.(\d)\.a(\d{1,2})\.(\d)\.ed([tfm])\.xg([tfm])\.(" + gem_buckets + r")$"
    )
    gem_short_re = re.compile(r"^(app|root):([a-z_]+)\.(" + gem_buckets + r")$")
    gem_cross_re = re.compile(r"^cross:land=([A-Z]{2}|-)\.gpol=([A-Z]{2}|ambig|err|-)\.d(\d)\.cf=([A-Z]{2}|-)$")
    greg = collections.Counter()
    gstruct = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        landing = data.get("landing_country") or "-"
        if not re.fullmatch(r"[A-Z]{2}|-", landing):
            landing = "-"
        for item in data.get("unlock", []):
            if item.get("platform") != "gemini":
                continue
            outcome = item.get("outcome", "unknown")
            if outcome not in allowed_outcomes:
                outcome = "unknown"
            reason = item.get("reason") or "-"
            if reason not in gem_reasons:
                reason = "other"
            region = item.get("page_region") or item.get("region") or "-"
            if not re.fullmatch(r"[A-Z]{3}|-", region):
                region = "-"
            gpol, gcf = "-", "-"
            mblock = re.search(r"\[([^\[\]]*)\]\s*$", item.get("evidence", ""))
            if mblock:
                for tok in mblock.group(1).split():
                    mf = gem_full_re.fullmatch(tok)
                    if mf:
                        pg, kind, src, preg, mc, md, ac, ad, ed, xg, bb = mf.groups()
                        gstruct[(pg, kind, src, preg, f"{min(int(mc),99)}.{md}", f"{min(int(ac),99)}.{ad}", ed, xg, bb)] += 1
                        continue
                    ms = gem_short_re.fullmatch(tok)
                    if ms and (ms.group(2) in gem_reasons or ms.group(2) in ("none", "parsed")):
                        gstruct[(ms.group(1), "-", ms.group(2), "-", "-", "-", "-", "-", ms.group(3))] += 1
                        continue
                    mx = gem_cross_re.fullmatch(tok)
                    if mx:
                        gpol, gcf = mx.group(2), mx.group(4)
            greg[(outcome, reason, landing, region, gpol, gcf)] += 1
    if greg:
        parts += ["### Gemini 页面地区分布（outcome reason 落地 页面地区 Google自识别 CF边缘）", "", "```text"]
        parts += [f"{o} {r} {land} {reg} {gp} {cf}: {c}" for (o, r, land, reg, gp, cf), c in sorted(greg.items())]
        parts += ["```", ""]
    if gstruct:
        parts += ["### Gemini 页内结构分布（page kind src region main匹配.去重 alt匹配.去重 ed xg 字节档）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(gstruct.items())]
        parts += ["```", ""]

    # TikTok 结构与跨源分布：仅接受固定枚举、ISO-2 与有界计数；绝不输出原始 HTML/URL/错误串。
    tt_reasons = {
        "tiktok_region_ok", "region_blocked", "suspect_region", "region_conflict",
        "soft_block_shell", "bot_detected", "challenge", "forbidden_ambiguous", "rate_limited",
        "login_wall", "no_region", "invalid_region", "invalid_state", "empty_scope",
        "truncated_state", "insufficient_evidence", "foreign_redirect", "http_error",
        "request_error", "timeout", "-",
    }
    tt_codes = (
        "ok|region_blocked|login_wall|soft_block_shell|bot_detected|challenge|rate_limited|forbidden|"
        "http_error|foreign_redirect|neterr|timeout|no_region|invalid_region|invalid_state|"
        "truncated_state|missing_state|empty_scope|not_probed"
    )
    tt_full_re = re.compile(
        r"^(explore|root):(rehydration|sigi)/(content|context_only|empty|-)/(" + tt_codes + r")/"
        r"([A-Z]{2}|-)\.s(\d{1,2})\.(other|nonstd|none)\.(" + gem_buckets + r")$"
    )
    tt_short_re = re.compile(r"^(explore|root):(" + tt_codes + r")\.(" + gem_buckets + r")$")
    tt_cross_re = re.compile(r"^cross:land=([A-Z]{2}|-)\.gpol=([A-Z]{2}|ambig|err|skip)\.d(\d)$")
    tt_rows = collections.Counter()
    tt_struct = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        landing = data.get("landing_country") or "-"
        if not re.fullmatch(r"[A-Z]{2}|-", landing):
            landing = "-"
        for item in data.get("unlock", []):
            if item.get("platform") != "tiktok":
                continue
            outcome = item.get("outcome", "unknown")
            if outcome not in allowed_outcomes:
                outcome = "unknown"
            reason = item.get("reason") or "-"
            if reason not in tt_reasons:
                reason = "other"
            region = item.get("page_region") or item.get("region") or "-"
            if not re.fullmatch(r"[A-Z]{2}|-", region):
                region = "-"
            gpol = "skip" if outcome == "unlocked" else "-"
            mblock = re.search(r"\[([^\[\]]*)\]\s*$", item.get("evidence", ""))
            if mblock:
                for tok in mblock.group(1).split():
                    mf = tt_full_re.fullmatch(tok)
                    if mf:
                        pg, st, sc, code, preg, ns, bot, bb = mf.groups()
                        tt_struct[(pg, st, sc, code, preg, f"s{min(int(ns),99)}", bot, bb)] += 1
                        continue
                    ms = tt_short_re.fullmatch(tok)
                    if ms:
                        tt_struct[(ms.group(1), "-", "-", ms.group(2), "-", "-", "-", ms.group(3))] += 1
                        continue
                    mx = tt_cross_re.fullmatch(tok)
                    if mx:
                        gpol = mx.group(2)
            tt_rows[(outcome, reason, landing, region, gpol)] += 1
    if tt_rows:
        parts += ["### TikTok 判定与跨源分布（outcome reason 落地 TikTok自识别 Google自识别）", "", "```text"]
        parts += [f"{o} {r} {land} {reg} {gp}: {c}" for (o, r, land, reg, gp), c in sorted(tt_rows.items())]
        parts += ["```", ""]
    if tt_struct:
        parts += ["### TikTok 页内结构分布（page state scope code 地区 数据scope数 bot 字节档）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(tt_struct.items())]
        parts += ["```", ""]

    # YouTube /premium 与 sw.js_data 结构分布：仅固定枚举、ISO-2、note/source 白名单与有界计数，
    # 绝不发布原始 HTML、重定向 query、客户端 IP 或 GFE/JA3 串。
    yt_reasons = {
        "youtube_premium_ok", "youtube_no_premium", "youtube_premium_unverified",
        "region_blocked", "suspect_region", "region_conflict", "region_ambiguous",
        "country_unverified", "no_region", "invalid_region", "insufficient_evidence",
        "bot_detected", "challenge", "forbidden_ambiguous", "rate_limited",
        "consent_redirect", "signin_redirect", "foreign_redirect", "http_error",
        "request_error", "timeout", "-",
    }
    yt_notes = {"-", "无会员", "会员未核实"}
    yt_sources = {
        "-", "youtube_premium", "youtube_premium+sw", "youtube_premium+gpol",
        "youtube_premium_secondary+sw", "youtube_premium_secondary+gpol",
        "youtube_sw+gpol", "youtube_premium+sw+gpol",
        "youtube_google_cn_redirect", "youtube_google_cn_redirect+sw",
        "youtube_google_cn_redirect+gpol",
    }
    yt_codes = (
        "bot_detected|consent_redirect|signin_redirect|challenge|forbidden|rate_limited|"
        "http_error|foreign_redirect|neterr|timeout|google_cn"
    )
    yt_full_re = re.compile(
        r"^prem:(full|partial|none)/(yes|no_prem|unverified|none)/([A-Z]{2}|-)\."
        r"m(\d)\.d(\d)\.([A-Z]{2}|-|ambig|invalid)\.cn([01])\.(" + gem_buckets + r")$"
    )
    yt_short_re = re.compile(r"^prem:(" + yt_codes + r")\.(" + gem_buckets + r")$")
    yt_sw_re = re.compile(
        r"^sw:(ok|ambig|invalid|html|oversize|empty|http|neterr|skip)\.([A-Z]{2}|-)\.(" + gem_buckets + r")$"
    )
    yt_cross_re = re.compile(r"^cross:land=([A-Z]{2}|-)\.gpol=([A-Z]{2}|ambig|err|skip)\.d(\d)$")
    yt_rows = collections.Counter()
    yt_struct = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        landing = data.get("landing_country") or "-"
        if not re.fullmatch(r"[A-Z]{2}|-", landing):
            landing = "-"
        for item in data.get("unlock", []):
            if item.get("platform") != "youtube":
                continue
            outcome = item.get("outcome", "unknown")
            if outcome not in allowed_outcomes:
                outcome = "unknown"
            reason = item.get("reason") or "-"
            if reason not in yt_reasons:
                reason = "other"
            note = item.get("note") or "-"
            if note not in yt_notes:
                note = "other"
            src = item.get("region_source") or "-"
            if src not in yt_sources:
                src = "other" if src != "-" else "-"
            region = item.get("page_region") or item.get("region") or "-"
            if not re.fullmatch(r"[A-Z]{2}|-", region):
                region = "-"
            gpol = "-"
            sw_state, sw_reg = "-", "-"
            mblock = re.search(r"\[([^\[\]]*)\]\s*$", item.get("evidence", ""))
            if mblock:
                for tok in mblock.group(1).split():
                    mf = yt_full_re.fullmatch(tok)
                    if mf:
                        ident, offer, preg, mc, md, sec, cn, bb = mf.groups()
                        yt_struct[(ident, offer, preg, f"m{mc}.d{md}", sec, f"cn{cn}", sw_state, sw_reg, bb, "-")] += 1
                        continue
                    ms = yt_short_re.fullmatch(tok)
                    if ms:
                        yt_struct[("code:" + ms.group(1), "-", "-", "-", "-", "-", sw_state, sw_reg, ms.group(2), "-")] += 1
                        continue
                    mw = yt_sw_re.fullmatch(tok)
                    if mw:
                        sw_state, sw_reg, sw_bb = mw.groups()
                        yt_struct[("sw", "-", "-", "-", "-", "-", sw_state, sw_reg, "-", sw_bb)] += 1
                        continue
                    mx = yt_cross_re.fullmatch(tok)
                    if mx:
                        gpol = mx.group(2)
            yt_rows[(outcome, note, reason, landing, region, gpol, sw_state, sw_reg, src)] += 1
    if yt_rows:
        parts += ["### YouTube 判定与跨源分布（outcome note reason 落地 候选区 Google自识别 sw状态 sw区 source）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(yt_rows.items())]
        parts += ["```", ""]
    if yt_struct:
        parts += ["### YouTube /premium 与 sw 结构分布（身份/code 报价 主区 m.d 次级 cn sw状态 sw区 prem字节档 sw字节档）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(yt_struct.items())]
        parts += ["```", ""]

    # B站限定番剧多季只读诊断：仅固定枚举、公开季号、有界业务码/跳数与字节档；
    # 绝不发布原始 JSON/errors、zone 的 addr/IP/经纬度/ISP、buvid、session 或 CDN URL。
    bili_reasons = {
        "-", "bilibili_pgc_ok", "bilibili_vip_unverified", "region_blocked",
        "challenge", "rate_limited", "foreign_redirect", "signin_redirect",
        "forbidden_ambiguous", "timeout", "request_error", "http_error",
        "entitlement_unverified", "scope_mismatch", "catalog_unavailable",
        "no_stream", "invalid_response", "business_error", "insufficient_evidence",
    }
    bili_notes = {"-", "会员未验证"}
    bili_sources = {"-", "bilibili_pgc+zone"}
    bili_scopes = r"hkmctw|tw|hkmo|cn|none"
    bili_zone_re = re.compile(
        r"^zone:(ok|other_cc|no_cc|challenge|rate_limited|forbidden|http_error|foreign_redirect|invalid_json|neterr|timeout|skip|none)\."
        r"([A-Z]{2}|-)\.(" + gem_buckets + r")$"
    )
    bili_ssn_re = re.compile(
        r"^ssn([1-3]):(ok|not_found|challenge|rate_limited|forbidden|http_error|foreign_redirect|invalid_json|business_error|neterr|timeout|skip|none)\."
        r"c(-?\d{1,8}|-)\.ss(\d{1,8}|-)\.(" + bili_scopes + r")\.a([tf])\.f(\d)\.v(\d)\.(" + gem_buckets + r")$"
    )
    bili_pg_re = re.compile(
        r"^pg([1-3]):(ok|challenge|rate_limited|forbidden|http_error|foreign_redirect|signin_redirect|loop|neterr|timeout|skip|none)\."
        r"h(\d)\.b([01-])\.(" + bili_scopes + r")\.ss(\d{1,8}|-)\.s(ssr_next|ssr|next|init|none)\.c([01])([01])\.(" + gem_buckets + r")$"
    )
    bili_pl_re = re.compile(
        r"^pl([1-3]):(whole|preview|area_block|paywall|login_required|not_found|risk_control|rate_limited|forbidden|http_error|foreign_redirect|invalid_json|no_stream|business_error|neterr|timeout|skip|none)\."
        r"c(-?\d{1,8}|-)\.d(whole|preview|none|-)\.r(AREA|VIP|PAY|LOGIN|DRM|OTHER|NONE|-)\.v(\d|\+)\.a([01-])\.f(v2s|v2|v1s|v1|ssr|-)\.(" + gem_buckets + r")$"
    )
    bili_rows = collections.Counter()
    bili_struct = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        landing = data.get("landing_country") or "-"
        if not re.fullmatch(r"[A-Z]{2}|-", landing):
            landing = "-"
        for item in data.get("unlock", []):
            platform = item.get("platform", "")
            if platform not in ("bilibili_hkmctw", "bilibili_tw"):
                continue
            outcome = item.get("outcome", "unknown")
            if outcome not in allowed_outcomes:
                outcome = "unknown"
            reason = item.get("reason") or "-"
            if reason not in bili_reasons:
                reason = "other"
            note = item.get("note") or "-"
            if note not in bili_notes:
                note = "other"
            src = item.get("region_source") or "-"
            if src not in bili_sources:
                src = "other" if src != "-" else "-"
            region = item.get("region") or "-"
            if region not in ("HK", "MO", "TW", "HK/MO/TW", "-"):
                region = "other"
            zsum = "-"
            mblock = re.search(r"\[([^\[\]]*)\]\s*$", item.get("evidence", ""))
            if mblock:
                for tok in mblock.group(1).split():
                    mz = bili_zone_re.fullmatch(tok)
                    if mz:
                        zcode, zcc, bb = mz.groups()
                        zsum = f"{zcode}.{zcc}"
                        bili_struct[(platform, "zone", zcode, zcc, "-", "-", "-", "-", bb)] += 1
                        continue
                    ms = bili_ssn_re.fullmatch(tok)
                    if ms:
                        idx, code, bc, ss, scope, al, fr, vp, bb = ms.groups()
                        bili_struct[(platform, f"ssn{idx}", code, scope, f"c{bc}", f"ss{ss}", f"a{al}", f"f{fr}v{vp}", bb)] += 1
                        continue
                    mg = bili_pg_re.fullmatch(tok)
                    if mg:
                        idx, code, hops, ap, scope, ss, psrc, ac, vc, bb = mg.groups()
                        bili_struct[(platform, f"pg{idx}", code, scope, f"h{hops}.b{ap}", f"ss{ss}", f"s{psrc}", f"c{ac}{vc}", bb)] += 1
                        continue
                    mp = bili_pl_re.fullmatch(tok)
                    if mp:
                        idx, code, bc, det, rsn, vids, ap, fmt, bb = mp.groups()
                        bili_struct[(platform, f"pl{idx}", code, f"d{det}", f"r{rsn}", f"c{bc}", f"v{vids}.a{ap}", f"f{fmt}", bb)] += 1
            bili_rows[(platform, outcome, note, reason, landing, region, src, zsum)] += 1
    if bili_rows:
        parts += ["### B站限定番剧判定分布（列 outcome note reason 落地 地区/片单 source zone摘要）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(bili_rows.items())]
        parts += ["```", ""]
    if bili_struct:
        parts += ["### B站探针结构分布（列 probe code 附加1 附加2 附加3 附加4 附加5 字节档）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(bili_struct.items())]
        parts += ["```", ""]

    # Disney+ 匿名会话/只读旁证/回退诊断：仅接受固定枚举、note/source 白名单、ISO-2 与有界计数；
    # 绝不发布原始 HTML/JSON、errors 文案、assertion/refresh/access token、clientApiKey 或跳转 query。
    dsn_reasons = {
        "-", "disney_session_ok", "disney_web_anomaly", "region_blocked", "ip_blocked",
        "forbidden_location", "region_conflict", "challenge", "rate_limited",
        "forbidden_ambiguous", "client_auth_error", "coming_soon", "no_region",
        "invalid_region", "insufficient_evidence", "business_error", "invalid_response",
        "foreign_redirect", "http_error", "request_error", "timeout",
    }
    dsn_notes = {"-", "网页异常"}
    dsn_sources = {
        "-", "disney_bam_session", "disney_bam_session+pub",
        "disney_bam_session+web", "disney_bam_session+pub+web",
    }
    dsn_web_codes = r"ok|challenge|rate_limited|forbidden|cf_country|http_error|foreign_redirect|loop|neterr|timeout|skip|none"
    dsn_api_codes = (
        r"session_ok|unsupported|loc_forbidden|loc_unreliable|pub_ok|grant_ok|token_ok|challenge|"
        r"rate_limited|client_auth|bad_request|forbidden|cf_country|http_error|redirect|invalid_json|"
        r"truncated|no_session|no_grant|no_region|nonstd_region|conflict|neterr|timeout|skip|none"
    )
    dsn_web_re = re.compile(
        r"^web:(" + dsn_web_codes + r")\.h(\d{3}|-)\.n(\d)\.i([01])\.u([01])([01])\.v([01])\.e([01])\."
        r"l([A-Z]{2}|-)\.r([A-Z]{2}|-)\.c([12]|-)\.k(none|page_same|page_new)\.(" + gem_buckets + r")$"
    )
    dsn_api_re = re.compile(
        r"^(reg|reg2|pub|dev|tok|gql):(" + dsn_api_codes + r")\.h(\d{3}|-)\.s([tf-])\."
        r"([A-Z]{2}|empty|nonstd|conflict|-)\.m(acc|grant|prior|-)\."
        r"e(none|loc_forbidden|loc_unreliable|rate|auth_client|bad_request|other)\."
        r"k(builtin|page|-)\.(" + gem_buckets + r")$"
    )
    dsn_rows = collections.Counter()
    dsn_struct = collections.Counter()
    for trace in glob.glob("crash-logs/*/node-traces/*.json"):
        data = load_trace(trace)
        if data is None:
            continue
        landing = data.get("landing_country") or "-"
        if not re.fullmatch(r"[A-Z]{2}|-", landing):
            landing = "-"
        for item in data.get("unlock", []):
            if item.get("platform") != "disney":
                continue
            outcome = item.get("outcome", "unknown")
            if outcome not in allowed_outcomes:
                outcome = "unknown"
            reason = item.get("reason") or "-"
            if reason not in dsn_reasons:
                reason = "other"
            note = item.get("note") or "-"
            if note not in dsn_notes:
                note = "other"
            src = item.get("region_source") or "-"
            if src not in dsn_sources:
                src = "other" if src != "-" else "-"
            region = item.get("region") or "-"
            if not re.fullmatch(r"[A-Z]{2}|-", region):
                region = "-"
            sums = {"web": "-", "reg": "-", "reg2": "-", "pub": "-", "dev": "-", "tok": "-", "gql": "-"}
            mblock = re.search(r"\[([^\[\]]*)\]\s*$", item.get("evidence", ""))
            if mblock:
                for tok in mblock.group(1).split():
                    mw = dsn_web_re.fullmatch(tok)
                    if mw:
                        code, hc, hops, ident, upath, ppath, vdeny, efalse, lcc, rcc, cnbl, ksrc, bb = mw.groups()
                        sums["web"] = f"{code}.i{ident}.u{upath}{ppath}{vdeny}{efalse}.{lcc}/{rcc}.c{cnbl}.k{ksrc}"
                        dsn_struct[("web", code, f"i{ident}", f"u{upath}{ppath}.v{vdeny}.e{efalse}", f"{lcc}/{rcc}", f"c{cnbl}.k{ksrc}.n{hops}", bb)] += 1
                        continue
                    ma = dsn_api_re.fullmatch(tok)
                    if ma:
                        leg, code, hc, sup, cc, minted, ek, ksrc, bb = ma.groups()
                        sums[leg] = f"{code}.s{sup}.{cc}.m{minted}.e{ek}.k{ksrc}"
                        dsn_struct[(leg, code, f"s{sup}.{cc}", f"m{minted}", f"e{ek}", f"k{ksrc}.h{hc}", bb)] += 1
            dsn_rows[(outcome, note, reason, landing, region, src, sums["reg"], sums["reg2"], sums["pub"], sums["dev"], sums["tok"], sums["gql"], sums["web"])] += 1
    if dsn_rows:
        parts += ["### Disney+ 判定分布（outcome note reason 落地 地区 source reg reg2 pub dev tok gql web）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(dsn_rows.items())]
        parts += ["```", ""]
    if dsn_struct:
        parts += ["### Disney+ 探针结构分布（probe code 支持/地区 授权 错误类 key/HTTP或网页标记 字节档）", "", "```text"]
        parts += [f"{' '.join(k)}: {c}" for k, c in sorted(dsn_struct.items())]
        parts += ["```", ""]

def render_logs(parts):
    timing = pathlib.Path("comparison-timing.txt")
    if timing.exists():
        parts += ["### 比较耗时", "", "```text", timing.read_text().strip(), "```", ""]
    for log in sorted(pathlib.Path(".").glob("checker*.log")):
        lines = log.read_text(errors="replace").splitlines()
        preflight = [line for line in lines if "[预检]" in line]
        tail = lines[-60:]
        parts += [f"### {log}（预检摘要和末尾 60 行）", "", "```text", "\n".join(preflight + tail), "```", ""]

def csv_metrics(path):
    """从一份 CSV 里算出可公开的聚合指标（绝不返回行级数据）。"""
    try:
        rows = list(csvlib.reader(pathlib.Path(path).read_text(encoding="utf-8-sig").splitlines()))
    except (OSError, UnicodeDecodeError, csvlib.Error):
        return None
    if not rows:
        return None
    header, body = rows[0], [r for r in rows[1:] if r]
    index = {name: i for i, name in enumerate(header)}

    def column(name):
        i = index.get(name)
        return [r[i] if i is not None and i < len(r) else "" for r in body]

    bandwidth = [_num(v) for v in column("带宽(MB/s)")]
    ttfb = [_num(v) for v in column("TTFB(ms)")]
    measured_bw = [v for v in bandwidth if v is not None]
    measured_ttfb = [v for v in ttfb if v is not None]

    protocols = collections.Counter(v for v in column("协议") if v)
    regions = collections.Counter(v for v in column("地区") if v and v != "-")

    unlock = {}
    for name in header:
        if name in META_COLUMNS:
            continue
        cells = [c.strip() for c in column(name) if c.strip()]
        if not cells:
            continue
        ok = sum(1 for c in cells if c.startswith("√"))
        no = sum(1 for c in cells if c.startswith("×"))
        unknown = sum(1 for c in cells if c.startswith("-"))
        unlock[name] = (ok, no, unknown)

    positive = sorted(v for v in measured_bw if v > 0)
    return {
        "rows": len(body),
        "bw_ok": len(positive),
        "bw_median": positive[len(positive) // 2] if positive else 0.0,
        "bw_buckets": collections.Counter(_bucket(v, BW_BUCKETS) for v in measured_bw),
        "ttfb_buckets": collections.Counter(_bucket(v, TTFB_BUCKETS) for v in measured_ttfb),
        "ttfb_ok": sum(1 for v in measured_ttfb if v > 0),
        "protocols": protocols,
        "regions": regions,
        "unlock": unlock,
    }


def render_summary(parts):
    """聚合口径的公开摘要：没有节点名、入口地址、落地 IP，也没有 CSV 明细。"""
    files = sorted(glob.glob("output/**/*.csv", recursive=True))
    if not files:
        parts += ["### 结果", "", "未生成 CSV。", ""]
    totals = collections.Counter()
    for path in files:
        metrics = csv_metrics(path)
        if metrics is None:
            parts += [f"### {path}", "", "CSV 无法解析（可能为空或残缺）。", ""]
            continue
        rows, bw_ok, ttfb_ok = metrics["rows"], metrics["bw_ok"], metrics["ttfb_ok"]
        totals["rows"] += rows
        totals["bw_ok"] += bw_ok
        totals["ttfb_ok"] += ttfb_ok
        parts += [
            f"### {path}",
            "",
            f"- 节点行数：{rows}",
            f"- 带宽测出：{bw_ok}（{_pct(bw_ok, rows)}），中位带宽 {metrics['bw_median']:.2f} MB/s",
            f"- 延迟测出：{ttfb_ok}（{_pct(ttfb_ok, rows)}）",
            "",
        ]
        if metrics["bw_buckets"]:
            parts += ["带宽分布（MB/s）：", "", "```text"]
            parts += [f"{label}: {count}" for label, count in _ordered_buckets(metrics["bw_buckets"], BW_BUCKETS)]
            parts += ["```", ""]
        if metrics["ttfb_buckets"]:
            parts += ["TTFB 分布（ms）：", "", "```text"]
            parts += [f"{label}: {count}" for label, count in _ordered_buckets(metrics["ttfb_buckets"], TTFB_BUCKETS)]
            parts += ["```", ""]
        if metrics["protocols"]:
            parts += ["协议分布：", "", "```text"]
            parts += [f"{name}: {count}" for name, count in metrics["protocols"].most_common()]
            parts += ["```", ""]
        if metrics["regions"]:
            parts += ["地区分布（前 10）：", "", "```text"]
            parts += [f"{name}: {count}" for name, count in metrics["regions"].most_common(10)]
            parts += ["```", ""]
        if metrics["unlock"]:
            parts += ["解锁成功率（√ 已解锁 / × 判定未解锁；- 表示没测出结论）：", "", "```text"]
            for name, (ok, no, unknown) in metrics["unlock"].items():
                decided = ok + no
                rate = f"{ok * 100 / decided:.0f}%" if decided else "n/a"
                parts += [f"{name}: √{ok} ×{no} -{unknown} → {rate}"]
            parts += ["```", ""]
    if len(files) > 1:
        parts += [f"合计：{totals['rows']} 行，带宽测出 {totals['bw_ok']}，延迟测出 {totals['ttfb_ok']}。", ""]

    render_diagnostics(parts)

    parts += [
        "### 明细与产物",
        "",
        "CSV 明细、运行日志与逐节点诊断只放在本次运行的 artifact（`node-checker-result`，保留 14 天）里，"
        "不内联到公开 Issue。需要在这里看到 CSV 时，用 `publish_mode: full` 重新触发。",
        "",
    ]


def _pct(part, total):
    """百分比：分母为 0 时给「-」，避免 0/0 变成 nan。"""
    return f"{part * 100 / total:.0f}%" if total else "-"


def _ordered_buckets(counter, buckets):
    """按预设顺序输出分档，缺档补 0，避免阅读时顺序随机。"""
    return [(label, counter.get(label, 0)) for _, label in buckets]


def fit_budget(parts, budget=TOTAL_BUDGET):
    """全局预算：按顺序装入，超预算就停止并指向 artifact；始终保留开头的运行链接。"""
    body = "\n".join(parts)
    if len(body) > budget:
        kept, used = [], 0
        for chunk in parts:
            if used + len(chunk) + 1 > budget - 200:
                break
            kept.append(chunk)
            used += len(chunk) + 1
        kept.append("\n... [正文超出 Issue 上限，其余 CSV / 日志见本次运行的 artifact]")
        body = "\n".join(kept)
    return body

def main(argv=None):
    parser = argparse.ArgumentParser(description="把 node-checker 产物整理成 Issue 正文")
    parser.add_argument("--mode", choices=["full", "summary", "none"], default="full")
    parser.add_argument("--out", default="issue-body.md", help="正文输出路径")
    parser.add_argument("--run-url", default=os.environ.get("RUN_URL", ""), help="本次运行链接")
    parser.add_argument("--budget", type=int, default=TOTAL_BUDGET, help="正文总长度上限")
    args = parser.parse_args(argv)

    if args.mode == "none":
        print("publish_mode=none：不生成 Issue 正文。")
        return 0

    parts = [f"运行：{args.run_url}", ""]
    if args.mode == "full":
        parts += ["发布模式：full（内联 CSV 与日志）", ""]
        render_csv(parts)
        render_build_log(parts)
        render_diagnostics(parts)
        render_logs(parts)
    else:
        parts += ["发布模式：summary（聚合口径，CSV 明细见 artifact）", ""]
        render_summary(parts)

    body = fit_budget(parts, args.budget)
    pathlib.Path(args.out).write_text(body, encoding="utf-8")
    print(f"已写出 {args.out}（mode={args.mode}，{len(body)} 字符）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
