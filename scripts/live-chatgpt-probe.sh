#!/usr/bin/env bash
# 实测：两个真实订阅的全部节点，单独跑 ChatGPT 三列（web/android/ios）+ IP 情报。
# 目的：验证「三列是否共用同一套判定」以及「三列结论是否互相一致」。
#
# 故意不测带宽/延迟（-no-speed），只跑解锁，尽量多拿到存活节点样本。
# 匿名模式：检测器本身不使用任何登录态，这里也不注入 cookie。
set -u
SUB_B="https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/sub"
SUB_A="https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"
SUBS="$SUB_A,$SUB_B"

go build -o /tmp/nc . || { echo BUILD_FAILED; exit 1; }
rm -rf crash-logs out-cg; mkdir -p out-cg
START=$(date +%s)
/tmp/nc -u "$SUBS" -c ../config.yaml -o out-cg/cg.csv \
  -no-speed -no-progress -no-color -debug \
  -platforms chatgpt_web,chatgpt_android,chatgpt_ios,ip_native,ip_usage,ip_badges \
  > /tmp/cg.log 2>&1
echo "exit=$? elapsed=$(( $(date +%s) - START ))s"
tail -8 /tmp/cg.log
echo

python3 - <<'PY'
import glob, json, collections

tr = []
for p in glob.glob("crash-logs/*/node-traces/*.json"):
    try:
        tr.append(json.load(open(p, encoding="utf-8")))
    except Exception as e:
        print("BAD", p, e)
tr.sort(key=lambda d: d.get("index", 0))

def stage(d, prefix):
    for s in d.get("stages") or []:
        det = s.get("detail") or ""
        if det.startswith(prefix):
            return det
    return "-"

alive = [d for d in tr if d.get("landing_country") not in (None, "", "-")]
print(f"traces={len(tr)}  有落地国家={len(alive)}")

# ---- 三列并排：同一个节点上 web / android / ios 各是什么 ----
print("\n### 同节点三列并排（land | web | android | ios）")
rows = []
for d in tr:
    m = {it.get("platform"): it for it in d.get("unlock") or []}
    if not m:
        continue
    def cell(pid):
        it = m.get(pid)
        if not it:
            return "无"
        oc = it.get("outcome")
        rs = it.get("reason") or "-"
        sym = {"unlocked": "√", "restricted": "×", "unknown": "-", "skipped": "s",
               "observed": "?"}.get(oc, "?")
        reg = it.get("region") or ""
        return f"{sym}{(' '+reg) if reg else ''}[{rs}]"
    land = d.get("landing_country") or "-"
    rows.append((d.get("index"), land, cell("chatgpt_web"), cell("chatgpt_android"), cell("chatgpt_ios")))
    print(f"  #{d['index']:>03} {land:<3} | {rows[-1][2]:<34} | {rows[-1][3]:<34} | {rows[-1][4]}")

# ---- 一致性统计：三列结论是否相同 ----
print("\n### 三列结论一致率（只看三列都有结果的节点）")
ct = collections.Counter()
detail = collections.Counter()
for _, land, w, a, i in rows:
    def sym(x):
        return x[0] if x and x != "无" else "?"
    sw, sa, si = sym(w), sym(a), sym(i)
    key = (sw, sa, si)
    ct[key] += 1
    if sw == sa == si:
        detail[("一致", key)] += 1
    else:
        detail[("分歧", key)] += 1

same = sum(v for (k, _), v in detail.items() if k == "一致")
diff = sum(v for (k, _), v in detail.items() if k == "分歧")
print(f"  完全一致 {same} 个节点，存在分歧 {diff} 个节点")
print("  明细：")
for (kind, key), v in sorted(detail.items(), key=lambda x: -x[1]):
    print(f"    {kind}  web={key[0]} android={key[1]} ios={key[2]}  n={v}")

# ---- reason 分布：三列各自的判定理由 ----
print("\n### 三列 reason 分布")
for pid in ["chatgpt_web", "chatgpt_android", "chatgpt_ios"]:
    c = collections.Counter()
    for d in tr:
        for it in d.get("unlock") or []:
            if it.get("platform") == pid:
                c[(it.get("outcome"), it.get("reason") or "-")] += 1
    print(f"  {pid}:")
    for k, v in c.most_common():
        print(f"      {k[0]:<10} {k[1]:<28} n={v}")

# ---- 关键：同一节点上 android/ios 给 √ 而 web 给 × / - 的情况 ----
print("\n### 重点：web 受限但 android 或 ios 给 √ 的节点")
found = 0
for idx, land, w, a, i in rows:
    if w.startswith("×") or w.startswith("-"):
        if a.startswith("√") or i.startswith("√"):
            found += 1
            print(f"  #{idx:>03} land={land} web={w}  android={a}  ios={i}")
if found == 0:
    print("  （无）")

# ---- IP 信息辅助（trace 里只有 status/evidence，没有 CSV 的原始文本）----
print("\n### IP 情报（取自 trace 的 status + evidence 摘要）")
for d in tr:
    m = {it.get("platform"): it for it in d.get("unlock") or []}
    if not m:
        continue
    def rv(pid):
        it = m.get(pid)
        if not it:
            return "无"
        ev = (it.get("evidence") or "")[:38]
        st = it.get("status") or it.get("outcome") or "-"
        return f"{st}/{ev}" if ev else st
    print(f"  #{d['index']:>03} land={d.get('landing_country') or '-':<3}")
    for pid in ("ip_native", "ip_usage", "ip_badges"):
        print(f"      {pid:<10} {rv(pid)}")
PY

echo
echo "===== 三列 CSV（含 IP 情报列）====="
cat out-cg/*.csv 2>/dev/null
