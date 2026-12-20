#!/usr/bin/env bash
# 订阅回归矩阵：用 5 条公开订阅（覆盖 base64 / Clash YAML / 明文链接三种输入形态、
# 9 种协议、8 类失败原因）跑一遍全链路，用于改动后的快速回归。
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
# 期望（2026-12-20 基线）：246 行、存活 171、CSV 5 份、[诊断] 节点链路与行数一致。
# 订阅内容会随时间漂移，行数/存活数变化属正常；判断是否退化请看「存活率」与「失败分布」的结构有没有突变。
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
# CSV 列不固定（协议/入口地址列可在配置里开关），按表头定位带宽与 TTFB 列
printf '%-12s %6s %6s %8s %10s  %s\n' 来源 行数 存活 存活率 最高带宽 协议分布
total_rows=0
total_alive=0
for f in csv/*.csv; do
	[ -e "$f" ] || continue
	name=$(basename "$f" | sed -E 's/_[0-9]{8}_[0-9]{6}\.csv$//')
	read -r rows alive bwmax protos <<<"$(awk -F, '
		FNR==1 { for (i=1;i<=NF;i++) { if ($i ~ /^带宽/) b=i; if ($i=="TTFB(ms)") t=i; if ($i=="协议") p=i } next }
		{ rows++; if (t && $t+0 > 0) alive++; if (b && $b+0 > max) max=$b+0
		  if (p) { n=$p; gsub(/"/, "", n); cnt[n]++ } }
		END {
			out = ""
			for (k in cnt) out = out sprintf("%s:%d ", k, cnt[k])
			printf "%d %d %.2f %s\n", rows, alive, max+0, out
		}' "$f")"
	total_rows=$((total_rows + rows))
	total_alive=$((total_alive + alive))
	pct=$(awk -v a="$alive" -v r="$rows" 'BEGIN { if (r>0) printf "%.0f%%", 100*a/r; else print "-" }')
	[ "$bwmax" = "0.00" ] && bwmax="-"
	printf '%-12s %6s %6s %8s %10s  %s\n' "$name" "$rows" "$alive" "$pct" "$bwmax" "$protos"
done
echo "------------------------------------------------------------------"
printf '%-12s %6s %6s\n' 合计 "$total_rows" "$total_alive"
echo -n "协议并集："
awk -F, 'FNR>1 { print $2 }' csv/*.csv 2>/dev/null | sed 's/"//g' | sort -u | paste -sd, -
grep -aE '^\[汇总|^\[失败分布|^\[诊断' matrix.log | tail -3 || true

exit "$rc"
