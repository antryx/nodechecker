#!/usr/bin/env bash
# 定向实验：只跑解锁（不做带宽测速），抓 trace 里的判定证据，核对
#   - IT/NL/SE 等支持地区上的 Gemini 判 × 是真是假（page_region / evidence）
#   - Disney 的 forbidden_location × 是"出口被拒"还是"地区未开放"
#   - 复用行跨来源摊派是否一致
set -u
SUB_B="https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/sub"
SUB_A="https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"
SUBS="$SUB_A,$SUB_B"

go build -o /tmp/nc . || { echo BUILD_FAILED; exit 1; }
rm -rf crash-logs out2; mkdir -p out2
START=$(date +%s)
/tmp/nc -u "$SUBS" -c ../config.yaml -o out2/u.csv -no-speed -no-progress -no-color -debug \
  -platforms gemini,disney,netflix,chatgpt_web,claude > /tmp/u.log 2>&1
echo "exit=$? elapsed=$(( $(date +%s) - START ))s"
tail -6 /tmp/u.log
echo

python3 - <<'PY'
import glob, json, collections, csv, os

tr = []
for p in glob.glob("crash-logs/*/node-traces/*.json"):
    try:
        tr.append(json.load(open(p, encoding="utf-8")))
    except Exception as e:
        print("BAD", p, e)
tr.sort(key=lambda d: d.get("index", 0))
print(f"traces={len(tr)}  landing非'-'={sum(1 for d in tr if d.get('landing_country') not in (None,'','-'))}")

def show(platform, keys, title):
    print(f"\n### {title}")
    for d in tr:
        for it in d.get("unlock", []):
            if it.get("platform") != platform:
                continue
            print(f"  #{d['index']:>03} land={d.get('landing_country') or '-':<3} "
                  f"out={it.get('outcome'):<13} reason={it.get('reason') or '-':<24} "
                  + " ".join(f"{k}={it.get(k) or '-'}" for k in keys)
                  + f"  ev={ (it.get('evidence') or '')[:150] }")

show("gemini", ["region", "page_region", "region_source"], "Gemini")
show("disney", ["region", "region_source", "note"], "Disney+")
show("netflix", ["region", "region_source", "note"], "Netflix")
print()

# 逐节点把 4 个平台并排，只看落地国家不是 '-' 的（真测过的）
print("### 存活节点并排（落地 | Gemini | Disney | Netflix | ChatGPT）")
for d in tr:
    if d.get("landing_country") in (None, "", "-"):
        continue
    m = {it.get("platform"): it for it in d.get("unlock", [])}
    def cell(p):
        it = m.get(p)
        if not it:
            return "-"
        oc, rs = it.get("outcome"), it.get("reason") or "-"
        sym = {"unlocked": "√", "restricted": "×"}.get(oc, "-")
        if oc == "unlocked" and it.get("region"):
            sym += " " + str(it["region"])
        return f"{sym}[{rs}]"
    print(f"  #{d['index']:>03} {d.get('landing_country'):<3} | {cell('gemini'):<32} | "
          f"{cell('disney'):<34} | {cell('netflix'):<34} | {cell('chatgpt_web')}")

# 交叉表：落地国 × Gemini 结论
print("\n### 交叉表：落地国 × Gemini(outcome/reason)")
ct = collections.Counter()
for d in tr:
    for it in d.get("unlock", []):
        if it.get("platform") == "gemini":
            ct[(d.get("landing_country") or "-", it.get("page_region") or "-", it.get("outcome"), it.get("reason") or "-")] += 1
for k, v in sorted(ct.items()):
    print(f"  land={k[0]:<3} page={k[1]:<6} {k[2]:<11} {k[3]:<24} n={v}")
PY

echo
echo "===== 解锁 CSV ====="
cat out2/*.csv 2>/dev/null
echo
echo "===== 关键日志行 ====="
grep -E "复用|预算|警告|提示" /tmp/u.log | head -20
