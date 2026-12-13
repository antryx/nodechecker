#!/usr/bin/env bash
# 取证（只读，不改生产代码）：验证 getGoogleCountryEvidence 的正则
#   reGooglePoliciesAlpha3 = `\d,\d,200,\\?"([A-Z]{3})\\?"`
# 从 policies.google.com/terms 里抓到的三元组，是否真的是「访问者所在国」。
#
# 判据：在 runner 这个「干净出口」上独立测出真实国家（ipinfo / ipapi / Cloudflare trace），
# 再看正则的命中集合是否唯一且等于该国家。
#   - 若唯一且相等  → 解析器 OK：IT 节点上的 gpol=CN 是 Google 的真实分类（两个地理库分歧）
#   - 若多值/不等   → 解析器有取数缺陷，补遗 §2.1 的定性要上调严重度
#
# 关键细节：模拟检查器自己的请求条件 —— 同样的 URL（含 ?hl=en-US）、同样的 UA、
# 同样的 512 KiB 上限，避免「我测的和它测的不是同一个响应」。
set -u
UA="clash.meta/1.19.34"
URL="https://policies.google.com/terms?hl=en-US"

echo "===== 0. 环境 ====="
date -u +"utc=%Y-%m-%dT%H:%M:%SZ"

echo
echo "===== 1. runner 自己的出口国家（三个独立来源）====="
echo -n "ipinfo.io      : "; curl -s --max-time 15 https://ipinfo.io/country 2>/dev/null || echo "(fail)"
echo -n "ipapi(ip-api)  : "; curl -s --max-time 15 "http://ip-api.com/json/?fields=status,countryCode,query" 2>/dev/null || echo "(fail)"
echo
echo "Cloudflare trace (loc=):"
curl -s --max-time 15 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -E '^(ip|loc)=' || echo "(fail)"

echo
echo "===== 2. 抓 policies 页（与检查器同条件）====="
BODY=/tmp/policies.html
CODE=$(curl -s -o "$BODY" -w '%{http_code}' --max-time 20 \
  -A "$UA" -H 'Accept-Language: en-US,en;q=0.9' \
  --max-filesize 524288 "$URL" 2>/dev/null || echo "curl_err")
echo "http=$CODE bytes=$(wc -c < "$BODY" 2>/dev/null || echo 0)"
echo "final_url=$(curl -s -o /dev/null -w '%{url_effective}' -L --max-time 20 -A "$UA" "$URL" 2>/dev/null)"
echo "--- 页面前 300 字节（确认不是挑战页/重定向页）---"
head -c 300 "$BODY" 2>/dev/null | tr -d '\r'; echo

echo
echo "===== 3. 正则命中详情（含上下文）====="
python3 - "$BODY" <<'PY'
import re, sys, collections, json

body = open(sys.argv[1], "rb").read().decode("utf-8", "replace")

# 与 registry.go:422 逐字一致
re_main = re.compile(r'\\d,\\d,200,\\\\?"([A-Z]{3})\\\\?"')
# 再放宽一层：不管前导 \d,\d,200, 的所有 "XXX" 三元组，用来看页面里有多少干扰项
re_all3 = re.compile(r'\\?"([A-Z]{3})\\?"')

VALID = None
try:
    # 尽量用仓库自己的 ISO 表判断有效性
    import subprocess
    pass
except Exception:
    pass

m = list(re_main.finditer(body))
print(f"主正则命中次数 = {len(m)}")
codes = [x.group(1) for x in m]
print(f"命中码序列（前 20）= {codes[:20]}")
print(f"去重集合 = {sorted(set(codes))}   distinct={len(set(codes))}")

print("\n--- 每一处命中的上下文（±60 字符）---")
for i, x in enumerate(m[:12]):
    s = max(0, x.start() - 60)
    e = min(len(body), x.end() + 60)
    ctx = body[s:e].replace("\n", "\\n")
    print(f"  [{i}] {x.group(0)!r}\n      ...{ctx}...")

print("\n--- 页面里所有 \"XXX\" 形态三元组（前 40 个去重）---")
all3 = collections.Counter(x.group(1) for x in re_all3.finditer(body))
print(f"总数={sum(all3.values())} 去重={len(all3)}")
print(f"  {list(all3.items())[:40]}")

print("\n--- 是否出现明确的「地区/国家」字段名 ---")
for key in ["region", "country", "geo", "gl", "countryCode", "region_code"]:
    n = len(re.findall(key, body, re.I))
    if n:
        print(f"  {key!r}: {n} 次")
PY

echo
echo "===== 4. 稳定性：同一请求再取 2 次，看命中集合是否漂移 ====="
for i in 1 2; do
  C=$(curl -s -o /tmp/p$i.html -w '%{http_code}' --max-time 20 -A "$UA" \
      -H 'Accept-Language: en-US,en;q=0.9' --max-filesize 524288 "$URL" 2>/dev/null || echo err)
  echo -n "  try$i http=$C bytes=$(wc -c < /tmp/p$i.html 2>/dev/null || echo 0) matches="
  python3 - /tmp/p$i.html <<'PY'
import re, sys
body = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
m = re.findall(r'\\d,\\d,200,\\\\?"([A-Z]{3})\\\\?"', body)
print(f"{len(m)} distinct={sorted(set(m))}")
PY
done

echo
echo "===== 5. 结论判据 ====="
python3 - "$BODY" <<'PY'
import re, sys
body = open(sys.argv[1], "rb").read().decode("utf-8", "replace")
m = re.findall(r'\\d,\\d,200,\\\\?"([A-Z]{3})\\\\?"', body)
uniq = sorted(set(m))
print(f"主正则 distinct = {uniq}  (共 {len(m)} 次命中)")
if len(uniq) == 1:
    print("→ 该页面在干净出口上只给出 1 个有效国家码，检查器的「必须有唯一值」前提成立。")
    print(f"→ 请人工核对 {uniq[0]} 是否 == 上面 §1 测到的 runner 真实国家：相等即证明")
    print("   解析器取的是「访问者所在国」，而非页面里某个静态表。")
else:
    print("→ 多值，检查器会判 ambiguous 并拒绝使用；需检查是否有干扰项。")
PY
