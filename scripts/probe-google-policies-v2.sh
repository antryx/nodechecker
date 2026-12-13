#!/usr/bin/env bash
# 取证 v2（只读）：修正 v1 的正则转义 bug。
# Go 侧真实正则是 raw string：
#   `\d,\d,200,\\?"([A-Z]{3})\\?"`
# 语义：数字,数字,200,任意可选反斜杠,可选引号,三个大写字母,...
# 即匹配 `1,2,200,"USA"` 或 `1,2,200,\"USA\"` 这类序列化片段。
#
# 要回答三件事：
#   Q1 该正则是否真的在页面里命中？（v1 因双层转义误报 0）
#   Q2 命中出现在「访问者国家」字段的上下文里，还是页面静态数据里？
#   Q3 首个命中的字节偏移是否 > 512 KiB —— 即检查器的 512 KiB 截断会不会
#      把国家字段切掉（这会解释为什么很多节点 gpol 拿不到，也会影响
#      「凡是拿到 gpol 的都可信吗」这个判断）。
set -u
UA="clash.meta/1.19.34"
URL="https://policies.google.com/terms?hl=en-US"
LIMIT=524288

echo "===== 0. 环境 ====="
date -u +"utc=%Y-%m-%dT%H:%M:%SZ"
echo -n "runner 出口: "; curl -s --max-time 15 https://ipinfo.io/country 2>/dev/null; echo
curl -s --max-time 15 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -E '^loc=' || true

echo
echo "===== 1. 完整抓取（不设上限），记录真实大小 ====="
FULL=/tmp/policies_full.html
curl -s -o "$FULL" --max-time 45 -A "$UA" -H 'Accept-Language: en-US,en;q=0.9' "$URL" 2>/dev/null
FSIZE=$(wc -c < "$FULL" 2>/dev/null || echo 0)
echo "full bytes=$FSIZE   (检查器读取上限=$LIMIT)"

echo
echo "===== 2. 正确正则的命中分析（全量 body）====="
python3 - "$FULL" "$LIMIT" <<'PY'
import re, sys, collections

path, limit = sys.argv[1], int(sys.argv[2])
body = open(path, "rb").read().decode("utf-8", "replace")
print(f"body chars={len(body)}")

# Go: `\d,\d,200,\\?"([A-Z]{3})\\?"`
#   \\  -> 字面反斜杠
#   ?   -> 可选
# 所以 Python 等价写法是 r'\d,\d,200,\\?"([A-Z]{3})\\?"'
re_main = re.compile(r'\d,\d,200,\\?"([A-Z]{3})\\?"')

m = list(re_main.finditer(body))
codes = [x.group(1) for x in m]
print(f"\n[Q1] 主正则命中 {len(m)} 次, 去重={sorted(set(codes))}, distinct={len(set(codes))}")

if m:
    first = m[0].start()
    print(f"[Q3] 首个命中偏移={first}  (是否 > {limit}: {first > limit})")
    print(f"     最后一个命中偏移={m[-1].start()}")
    print(f"     命中中落在 {limit} 字节之后的数量 = {sum(1 for x in m if x.start() > limit)}")

    print("\n[Q2] 每处命中上下文 (±90)：")
    for i, x in enumerate(m[:10]):
        s, e = max(0, x.start() - 90), min(len(body), x.end() + 90)
        ctx = body[s:e].replace("\n", "\\n")
        print(f"  [{i}] off={x.start()} {x.group(0)!r}")
        print(f"      ...{ctx}...")

# 反证：如果 0 命中，检查页面是否用别的形态携带国家
print("\n--- 备用：所有 `数字,数字,<code>,` 形态（不限 200）---")
alt = re.findall(r'\d,\d,(\d{2,3}),\\?"([A-Z]{3})\\?"', body)
print(f"  数量={len(alt)}  状态码分布={collections.Counter(a for a,_ in alt).most_common(8)}")
print(f"  国家码去重(前 30)={sorted(set(c for _,c in alt))[:30]}")

print("\n--- 备用：直接找 USA / 国名字段线索 ---")
for pat in [r'\\"USA\\"', r'"USA"', r'country_code', r'"[A-Z]{2}"', r'region', r'geoip']:
    n = len(re.findall(pat, body))
    print(f"  {pat!r}: {n}")
PY

echo
echo "===== 3. 模拟检查器的截断读取（512 KiB）====="
head -c $LIMIT "$FULL" > /tmp/policies_trunc.html
python3 - /tmp/policies_trunc.html <<'PY'
import re, sys
body = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
m = re.findall(r'\d,\d,200,\\?"([A-Z]{3})\\?"', body)
print(f"截断到 512 KiB 后：命中 {len(m)} 次, 去重={sorted(set(m))}")
print("→ 若这里为 0 而全量为 1，说明 512 KiB 截断正是多数节点拿不到 gpol 的原因。")
PY

echo
echo "===== 4. 稳定性：再取 2 次 ====="
for i in 1 2; do
  curl -s -o /tmp/pf$i.html --max-time 45 -A "$UA" -H 'Accept-Language: en-US,en;q=0.9' "$URL" 2>/dev/null
  python3 - /tmp/pf$i.html $i <<'PY'
import re, sys
body = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
m = re.findall(r'\d,\d,200,\\?"([A-Z]{3})\\?"', body)
off = [x.start() for x in re.finditer(r'\d,\d,200,\\?"([A-Z]{3})\\?"', body)]
print(f"  try{sys.argv[2]}: bytes={len(body)} matches={len(m)} distinct={sorted(set(m))} first_off={off[0] if off else '-'}")
PY
done
