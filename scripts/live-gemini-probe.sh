#!/usr/bin/env bash
# 定向复现：把 Gemini 判 × 的完整 evidence（不截断）、落地 IP、节点 server 一起打出来，
# 用于判定「页面地区 CHN / IRN 与落地 IT / GB 不一致」到底是
#   (a) 同一个上游被多条订阅重复收录（免费订阅常见），还是
#   (b) 检测器把别的节点的 Google 国家串了（共享缓存串味）。
# 关键对照：落地 IP + server 主机是否重复、gpol 与 cf 是否在同一条链路上给出不同答案。
set -u
SUB_B="https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/sub"
SUB_A="https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"
SUBS="$SUB_A,$SUB_B"

go build -o /tmp/nc . || { echo BUILD_FAILED; exit 1; }
rm -rf crash-logs out3; mkdir -p out3
START=$(date +%s)
# 保留 chatgpt_web：Gemini 的 cfCC 独立信号复用 ChatGPT 的 Cloudflare trace 单飞结果，
# 关掉它就不是同一条判定链了。
/tmp/nc -u "$SUBS" -c ../config.yaml -o out3/g.csv -no-speed -no-progress -no-color -debug \
  -platforms gemini,chatgpt_web > /tmp/g.log 2>&1
echo "exit=$? elapsed=$(( $(date +%s) - START ))s"
tail -5 /tmp/g.log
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

def stage_ip(d):
    for s in d.get("stages") or []:
        det = s.get("detail") or ""
        if det.startswith("ip="):
            return det
    return "-"

print(f"traces={len(tr)}")
print("\n### 每个节点的 server / 落地 IP / Gemini 完整证据")
for d in tr:
    ul = d.get("unlock") or []
    g = next((i for i in ul if i.get("platform") == "gemini"), None)
    if not g:
        continue
    srv = (d.get("server") or "-").split("@")[-1]
    print(f"\n#{d['index']:>03} {d.get('name')}")
    print(f"     type={d.get('type')} server={srv}  {stage_ip(d)}")
    print(f"     land={d.get('landing_country') or '-'} out={g.get('outcome')} "
          f"reason={g.get('reason') or '-'} page={g.get('page_region') or '-'} region={g.get('region') or '-'}")
    print(f"     ev={g.get('evidence') or '-'}")

print("\n### 重复上游检测：同一 server:port 出现在几个节点")
cnt = collections.Counter()
for d in tr:
    cnt[(d.get("server") or "-").split("@")[-1]] += 1
for s, n in cnt.most_common():
    if n > 1:
        print(f"  {n}× {s}")

print("\n### 交叉表：落地国 × Gemini(page_region, outcome, reason)")
ct = collections.Counter()
for d in tr:
    for it in d.get("unlock") or []:
        if it.get("platform") == "gemini":
            ct[(d.get("landing_country") or "-", it.get("page_region") or "-",
                it.get("outcome"), it.get("reason") or "-")] += 1
for k, v in sorted(ct.items()):
    print(f"  land={k[0]:<3} page={k[1]:<6} {k[2]:<11} {k[3]:<24} n={v}")
PY

echo
echo "===== Gemini 列在 CSV 里的样子 ====="
python3 - <<'PY'
import glob, csv
for p in sorted(glob.glob("out3/*.csv")):
    rows = list(csv.DictReader(open(p, encoding="utf-8-sig")))
    print(f"-- {p} rows={len(rows)}")
    for r in rows:
        print(f"  {r.get('地区'):<8} gemini={r.get('Gemini'):<6} chatgpt={r.get('ChatGPT网页'):<6} {r.get('节点')}")
PY
