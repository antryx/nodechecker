#!/usr/bin/env bash
# 实测脚本：两份真实订阅的全流程（构建 → 静态校验 → 在线校验 → 全量检测 → 结果统计）
# 设计给 go-ci.yml 的 remote job 使用（工作目录已是 src/）。
# 输出尽量放在末尾：远程回传只保留 out.txt 的最后 50000 字节。
set -u

SUB_B="https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/sub"
SUB_A="https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"
SUBS="$SUB_A,$SUB_B"

echo "===== 0. 环境 ====="
go version
pwd
echo

echo "===== 1. 构建 ====="
if ! go build -o /tmp/nc . ; then echo "BUILD_FAILED"; exit 1; fi
echo "build ok"
/tmp/nc -version
echo

echo "===== 2. 静态校验（不联网，只看配置语义） ====="
/tmp/nc -validate -c ../config.yaml -u "$SUBS" 2>&1 | tail -50
echo

echo "===== 3. 在线校验（-validate -online，实拉两个订阅） ====="
/tmp/nc -validate -online -c ../config.yaml -u "$SUBS" 2>&1 | tail -30
echo

echo "===== 4. 全量检测（默认配置：10 项解锁 + 带宽测速 + 失败重测） ====="
rm -rf out crash-logs
mkdir -p out
START=$(date +%s)
/tmp/nc -u "$SUBS" -c ../config.yaml -o out/result.csv -no-progress -no-color -debug > /tmp/run.log 2>&1
RC=$?
END=$(date +%s)
echo "checker_exit=$RC elapsed=$((END-START))s"
echo
echo "--- 运行日志末尾 45 行 ---"
tail -45 /tmp/run.log
echo
echo "--- 产出文件 ---"
ls -la out/ 2>/dev/null
find crash-logs -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort
echo "trace_files=$(find crash-logs -name '*.json' -path '*node-traces*' 2>/dev/null | wc -l)"
echo

echo "===== 5. CSV 逐列统计 ====="
python3 - <<'PY'
import csv, glob, collections, os, sys

files = sorted(glob.glob("out/**/*.csv", recursive=True))
if not files:
    print("NO_CSV")
    sys.exit(0)
for path in files:
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    head, body = rows[0], rows[1:]
    print(f"\n### {path}  rows={len(body)}  cols={len(head)}")
    print("headers: " + " | ".join(head))
    print("file_mode=%o" % (os.stat(path).st_mode & 0o777))
    # 存活判定：带宽 > 0 或 地区不是 "-"
    alive = 0
    for r in body:
        bw = r[head.index("带宽(MB/s)")]
        reg = r[head.index("地区")]
        if (bw not in ("0.00", "0", "")) or (reg not in ("-", "")):
            alive += 1
    print(f"alive={alive}/{len(body)}")
    meta = {"节点", "协议", "入口地址", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区", "落地IP"}
    print("每列取值分布（解锁/情报列）：")
    for i, col in enumerate(head):
        if col in meta:
            continue
        c = collections.Counter(r[i] for r in body)
        unk = c.get("-", 0)
        lock = c.get("×", 0)
        oks = sum(v for k, v in c.items() if k.startswith("√"))
        raw = sum(v for k, v in c.items() if k not in ("-", "×") and not k.startswith("√"))
        regions = sorted({k.split(" ")[-1] for k in c if k.startswith("√") and " " in k})
        print(f"  {col:<10} √={oks:<3} ×={lock:<3} -={unk:<3} 其他={raw:<3} 地区={','.join(regions) or '-'}")
PY
echo

echo "===== 6. trace 里的判定原因分布 ====="
python3 - <<'PY'
import glob, json, collections

rows = collections.defaultdict(collections.Counter)
src = collections.defaultdict(collections.Counter)
landing = collections.Counter()
bad = 0
for p in glob.glob("crash-logs/*/node-traces/*.json"):
    try:
        d = json.load(open(p, encoding="utf-8"))
    except Exception:
        bad += 1
        continue
    lc = d.get("landing_country") or "-"
    landing[lc] += 1
    for it in d.get("unlock", []):
        pid = it.get("platform", "?")
        rows[pid][(it.get("outcome", "?"), it.get("reason") or "-")] += 1
        src[pid][it.get("region_source") or "-"] += 1
print(f"unparsable_traces={bad}")
print("landing_country:", dict(sorted(landing.items(), key=lambda kv: -kv[1])))
for pid in sorted(rows):
    print(f"\n[{pid}]")
    for (oc, rs), n in sorted(rows[pid].items(), key=lambda kv: -kv[1]):
        print(f"  {n:>3}  outcome={oc:<14} reason={rs}")
    print("  region_source:", dict(src[pid]))
PY
echo

echo "===== 7. 完整 CSV（末尾回传） ====="
for f in $(ls out/*.csv 2>/dev/null); do
  echo "--- $f ---"
  cat "$f"
  echo
done
