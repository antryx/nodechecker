#!/usr/bin/env bash
# 订阅回归矩阵：用 5 条公开订阅（覆盖 base64 / Clash YAML / 明文链接三种输入形态，
# 以及主流协议与失败类别）跑一遍全链路，用于改动后的快速回归。
#
# 用法：
#   scripts/verify-matrix.sh [输出目录]
#
# 环境变量：
#   NC_CONCURRENT    并发节点数，默认 32（实测 16→32 可省约 10 秒）
#   NC_NODE_TIMEOUT  单节点整轮预算（秒），默认 60
#   NC_SPEED=1       打开下载测速（默认关闭，关闭后快一倍）
#   NC_DEBUG=0       关闭 -debug（默认开启，输出逐节点链路用于排查）
#
# 输出：<目录>/csv/{v2free,shaoyouvip,cfmem,clashstair,jichangx}_<时间>.csv
#       <目录>/matrix.log（完整控制台输出）、<目录>/logs/（debug 链路）
# 期望：CSV 5 份，输出行数与诊断链路数量一致。
# 订阅内容会随时间漂移，行数/存活数以本次实测为准，不固定历史基线。
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
module=$(cd "$here/../src" && pwd)
out=${1:-$(mktemp -d "${TMPDIR:-/tmp}/nc-matrix.XXXXXX")}
mkdir -p "$out"
out=$(cd "$out" && pwd)

echo "→ 构建 $module/nc"
(cd "$module" && go build -o "$out/nc" .)

args=(-c "$here/verify-matrix.yaml" -no-progress -no-color
      -n "${NC_CONCURRENT:-32}" -node-timeout "${NC_NODE_TIMEOUT:-60}"
      -o 'csv/{source}.csv')
[ "${NC_SPEED:-0}" = "1" ] || args+=(-no-speed)
[ "${NC_DEBUG:-1}" = "1" ] && args+=(-debug)

echo "→ 运行矩阵，输出目录：$out"
cd "$out"
set +e
"$out/nc" "${args[@]}" 2>&1 | tee matrix.log
rc=${PIPESTATUS[0]}
set -e

echo
echo "=== 覆盖率摘要 ==="
# 用 csv 模块解析，而不是 awk -F,：节点名里带逗号（如 "D.C._01:1"）时 awk 的列会整体错位，
# 之前就因此把存活数算错过（docs/optimization-review.md §3.3）。
python3 - "$out" <<'PYSUM'
import collections, csv, glob, os, re, sys

root = sys.argv[1]
files = sorted(glob.glob(os.path.join(root, "csv", "*.csv")))
if not files:
    print("（没有生成 CSV）")
    raise SystemExit(0)

print("%-12s %6s %6s %8s %10s  %s" % ("来源", "行数", "存活", "存活率", "最高带宽", "协议分布"))
total_rows = total_alive = 0
all_protos = set()
for path in files:
    name = re.sub(r"_\d{8}_\d{6}\.csv$", "", os.path.basename(path))
    with open(path, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    cols = list(rows[0].keys()) if rows else []
    bw_col = next((c for c in cols if c.startswith("带宽")), None)
    alive = 0
    bwmax = 0.0
    dist = collections.Counter()
    for row in rows:
        try:
            if float(row.get("TTFB(ms)") or 0) > 0:
                alive += 1
        except ValueError:
            pass
        if bw_col:
            try:
                bwmax = max(bwmax, float(row.get(bw_col) or 0))
            except ValueError:
                pass
        proto = (row.get("协议") or "").strip()
        if proto:
            dist[proto] += 1
            all_protos.add(proto)
    total_rows += len(rows)
    total_alive += alive
    pct = "%.0f%%" % (100.0 * alive / len(rows)) if rows else "-"
    print("%-12s %6d %6d %8s %10s  %s" % (
        name, len(rows), alive, pct,
        "%.2f" % bwmax if bwmax else "-",
        " ".join("%s:%d" % kv for kv in dist.most_common()),
    ))
print("-" * 66)
print("%-12s %6d %6d" % ("合计", total_rows, total_alive))
print("协议并集：" + ",".join(sorted(all_protos)))
PYSUM
grep -aE '^\[汇总|^\[失败分布|^\[诊断' matrix.log | tail -3 || true

exit "$rc"
