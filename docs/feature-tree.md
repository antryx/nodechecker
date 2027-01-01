# 功能树（v1.24.0 之后，12-29 复测）

一句话定位：**把一批代理节点跑一遍，输出「通不通 / 多快 / 出口 IP 干不干净 / ChatGPT 与 Claude 能不能用」的 CSV 报表**。
没有 GUI、没有常驻进程、不修改订阅，一切都是「一次性批处理 + 落地文件」。

代码规模（本次逐文件统计，非估算）：生产 **19,251 行 / 32 个文件**，测试 **19,438 行 / 142 个文件**（**502 个 Go 测试 + 65 个 Python 测试**），测试行数略多于实现；Go 1.27.5。

| 包 | 生产 | 文件 | 测试 | 文件 | Test |
| --- | ---: | ---: | ---: | ---: | ---: |
| `main`（仓库根 `src/`） | 1,035 | 1 | 552 | 6 | 18 |
| `internal/parser` | 6,465 | 11 | 4,098 | 34 | 118 |
| `internal/unlock` | 5,082 | 4 | 5,821 | 33 | 121 |
| `internal/tester` | 2,284 | 1 | 3,743 | 22 | 89 |
| `internal/validate` | 767 | 1 | 1,083 | 10 | 30 |
| `internal/preflight` | 744 | 1 | 795 | 8 | 25 |
| `internal/exporter` | 743 | 3 | 1,710 | 13 | 44 |
| `internal/debuglog` | 713 | 4 | 782 | 6 | 20 |
| `internal/progressbar` | 477 | 3 | 146 | 2 | 10 |
| `internal/config` | 438 | 1 | 258 | 2 | 11 |
| `internal/proxyclient` | 334 | 1 | 274 | 5 | 6 |
| `internal/redact` | 169 | 1 | 176 | 1 | 10 |
| **合计** | **19,251** | **32** | **19,438** | **142** | **502** |

---

## 1. 总功能树

```
node-checker
├── 入口层 main.go（1,035 行 / 18 个开关）
│   ├── CLI 解析与覆盖                → cliOverrides / applyCLIOverrides（-f / -u 可重复且支持逗号）
│   ├── 配置定位                      → -c → exe 同级 config.yaml → 内置默认值
│   ├── 静态校验                      → -validate（可选 -online 实拉订阅）
│   ├── 运行前安全边界                → 超时/重试/并发/限速上限，与 validate 共用同一批常量
│   ├── 启动横幅 / 来源清单 / 参数行 / 增强项清单
│   ├── 逐节点进度打印 + 汇总 + 失败分布（按 FailureReason 枚举，不做中文子串匹配）
│   └── 收尾：失败明细落盘、链路自检、按来源分文件导出
│
├── 输入 internal/parser（6,465 行 / 11 文件）
│   ├── 来源编排 ParseSources：远程订阅（有界并发，按书写顺序归位）/ 本地文件 / 手贴节点，三路合并
│   ├── 拉取与格式识别（loader.go 2,365 行，7 级判定）
│   │   ├── 0 整段 ssd://（ShadowsocksD，85 行）
│   │   ├── 1 自动剥离最多 3 层整体 Base64
│   │   ├── 2 带注释的 Sing-Box / Xray JSON
│   │   ├── 3 结构化 YAML / JSON（Clash-Meta、SIP008、Xray、Sing-Box）
│   │   ├── 4 混合内容：顶级 proxies: 与块外分享链接交错
│   │   ├── 5 行级混合（严格逐行保序）：分享链接 / [Proxy] 段 / QuanX [server_local] /
│   │   │   单行 YAML Flow / 单行 Xray JSON / 内联 Base64 块
│   │   └── 6 兜底：从 HTML / Markdown 富文本里正则捞链接
│   ├── 分享链接协议表（nodekey.go，31 个别名 / 25 类 scheme）：ss / ssr / ssd / vmess / vless / trojan /
│   │   hysteria(2) / tuic(5) / juicity / anytls / wireguard / mierus / snell / ssh / socks4|5(h) /
│   │   http(s) / openvpn / sudoku / masque / trusttunnel
│   ├── 转换 convert.go + convert_extra.go（2,564 行）：URI ↔ Mihomo 配置
│   ├── 归一化 normalize.go（752 行）：别名映射、类型收敛、Clash ↔ Mihomo 兼容
│   ├── 1:1 行位语义：解析失败也保留一行（ParseError），绝不静默丢行
│   └── 诊断：每来源独立告警、错误文案脱敏
│
├── 检测 internal/tester（2,284 行 / 单文件）
│   ├── Runner：worker 池 + 三级闸门 speedPipeSem → heavySem → speedSem（排队不计入预算）
│   ├── 同配置去重：仅名字不同的行共享一次拨号，输出仍 1:1（ReusedRowCount 上报）
│   ├── 单节点预算 node_timeout_sec：各阶段共享，耗尽即截断并打 Truncated
│   ├── 四阶段流水线（见 §2）
│   ├── 失败分类 FailureReason（11 类）：none / timeout / refused / reset / dns / tls /
│   │   quic / closed / auth / ipv6_disabled / other
│   ├── 重测：retry_dead（仅瞬态）/ retry_zero_speed（只重跑测速）/ max_attempts，退避 700ms×N
│   └── 诊断链路 NodeTrace：每阶段耗时 + 平台逐项结果（无内核日志，见 §7）
│
├── 探测与测量
│   ├── proxyclient（334 行）：Mihomo 内核封装，单节点独立传输层，关闭即释放
│   ├── preflight（744 行）：并发 16 域名、每域名 ≤16 IP、DNS 汇合窗口 250ms，把可达 IP 钉进全局 hosts
│   ├── TTFB 冷启动探测（httptrace 分段：TCP / TLS / 首字节）
│   ├── 落地 IP / 地区识别（Cloudflare trace + api.ip.sb + ipwho.is 三源交叉）
│   └── 下载测速（1.5s 稳态目标窗口、读满即止、多流、死源看门狗、CDN 回退链）
│
├── 解锁 / 情报 internal/unlock（5,082 行 / 4 文件）
│   ├── registry.go（1,054 行）：Register / ActivePlatformIDs / 分类 Risk|AI / 去重 / 超时与重试收敛
│   ├── RunAllTraced：5 个 ip_* 共用一次「出口 IP 画像」（一个信号量位 + 单飞 + 进程级缓存）；
│   │   AI 平台各占一位并发跑，平台级超时 + 仅瞬态重试（challenge / 4xx 不重试）
│   ├── ip_quality.go（2,585 行）：多源仲裁、限流冷却、缓存准入、CleanIP 归一化模型
│   ├── core_ai.go（1,143 行）：ChatGPT 网页版与 Claude 的多路证据交叉
│   ├── tls_client.go（300 行）：指纹化 TLS 客户端（绕过部分风控页）
│   └── 检测器 7 项（见 §3）
│
├── 校验 internal/validate（767 行）
│   ├── 9 组检查：normalized / inputs / network / latency / speed / unlock / output / advanced / proxy_env
│   ├── 未知字段、平台 ID 拼错（最接近建议）、路径合法性、边界与溢出
│   └── -online：实拉每个订阅，报 HTTP 状态与可解析节点数
│
├── 输出 internal/exporter（743 行）
│   ├── csv.go（306 行）：列顺序固定、UTF-8 BOM、临时文件 + 原子落盘（硬链接，绝不覆盖旧文件）
│   ├── split.go（274 行）：按来源各写一份 CSV，{source}/{time} 占位符
│   └── bucket.go（163 行）：桶名 = 别名 → 域名+路径片段 → 短哈希，绝不把凭据写进文件名
│
├── 可观测性
│   ├── debuglog（713 行）：logs/<桶>/<时间>/（README/env.txt/failed-nodes.log/node-traces/）
│   │   与程序级 logs/_runs/<时间>/（panic.txt）；Windows ACL 加固（acl_windows 105 行）
│   ├── progressbar（477 行）：单行进度条（200ms 刷新、与日志共用锁）、ANSI 颜色、Windows 代码页适配
│   └── redact（169 行）：订阅凭据 / URL 脱敏，贯穿控制台、日志、校验输出
│
└── 工程支撑
    ├── CI go-ci.yml：compile（build+vet 30s 闸门）/ python-tests / test（-race 全包 + gofmt +
    │   Windows 交叉编译）/ windows-exporter（Windows 上跑 exporter+validate+debuglog）/ remote（dispatch 远程执行）
    ├── CI govulncheck.yml：push / PR / 每周一 cron
    ├── node-checker-run.yml：run-checker（真实订阅矩阵 + 证据审计）/ package / publish_release
    ├── scripts/：verify-matrix.sh（5 条真实订阅回归）、analyze_artifact.py（证据审计）、
    │   remote.py（借 Actions 当算力）、arena_loop.py（验证闭环，只读不 merge/release）+ 5 个测试文件
    └── run.bat / build.bat：Windows 双击入口（带参数分流）与本地打包（release/ 目录）
```

---

## 2. 四阶段流水线（单节点维度）

| 阶段 | 做什么 | 关键常量 / 约束 |
| --- | --- | --- |
| 0 预检 `preflight` | 域名并行解析 + TCP 采样，把可达 IP 钉进全局 hosts | 16 域名并发、每域名 ≤16 IP、250ms DNS 汇合窗口；只提示不判死 |
| 1a 冷启动探活 | 轻量连通探测，**不占 heavySem**，让死节点快速排空 | worker ≤ `min(concurrent,12)×3` |
| 1b TTFB | 一次冷启动 HTTP 探测，主源失败切备用，共享同一预算 | `cp.cloudflare.com/generate_204` → `www.gstatic.com/generate_204`，5000ms |
| 2 落地识别 | 多源查出口 IP 与地区码 | `-no-geo` 跳过，但**不关** ip_* 情报 |
| 3 解锁 / 情报 | 按 `unlock.platforms` 并发跑检测器 | 并发 8、每平台 10s、重试 2；5 个 ip_* 共享一次画像 |
| 4 下载测速 | 多流读同一源，稳态窗口读满即止 | 预热 500ms/128KB、稳态 ≥500ms、目标窗口 1500ms、最小 256KB；响应头超时 `min(timeout,3s)`；750ms 内不足 128KB 判定死源换下一个；`download_mb` 20、`streams` 2 |

加锁顺序固定 `speedPipeSem → heavySem → speedSem`；排队时间一律不计入单节点预算。`node_timeout_sec=180` 是四阶段共享的总预算，耗尽即截断并保留已得结果。

---

## 3. 检测器清单（`-list-platforms` 输出 7 项，全部公开）

| 配置 ID | CSV 列名 | 分类 | 判定依据（简） |
| --- | --- | --- | --- |
| `ip_native` | 核心归属 | Risk | RIR 登记国 vs 定位国 + ASN 类型 → 原生 / 广播 / 不适用 / Bogon / 未知 |
| `ip_usage` | 接入用途 | Risk | ASN 库 + WHOIS 机构 + rDNS 三层证据 → 住宅 / 移动 / 机房 / 企业 / 教育 / 政府 / CDN / 公共DNS |
| `ip_subnet` | 网段特征 | Risk | 运营商网段内的托管痕迹 → 正常 / ISP段托管 / 代理商网段 / 非ISP子段 |
| `ip_anon` | 匿名属性 | Risk | Tor 出口表、隐私中继、住宅代理特征 → 无 / Tor / 隐私中继 / 住宅代理 / 疑似代理 / 未核全 |
| `ip_abuse` | 滥用信号 | Risk | ippure / Scamalytics / StopForumSpam → 无 / 高危滥用 / 滥用举报 / 单源高分 / 未核全 |
| `chatgpt_web` | ChatGPT网页 | AI | 合规接口判定地区 + 网页端响应交叉，双重证据一致才下结论 |
| `claude` | Claude | AI | 网页端 + bootstrap statsig + API 地区三路，风控页转 trace 兜底 |

**网络上真正会碰到的域名（生产代码全量）**

| 用途 | 端点 |
| --- | --- |
| 延迟探针 | `cp.cloudflare.com`、`www.gstatic.com` |
| 落地识别 | `cp.cloudflare.com/cdn-cgi/trace`、`api.ip.sb/geoip`、`ipwho.is` |
| IP 情报 | `ip-api.com`（免费明文，可换 `pro.ip-api.com`）、`ipinfo.io`、`my.ippure.com`、`scamalytics.com`、`api.stopforumspam.org`、`check.torproject.org`、`stat.ripe.net`（prefix-overview / whois） |
| 测速 | `speed.cloudflare.com`、`cachefly.cachefly.net`、`proof.ovh.net` |
| AI 判定 | `chatgpt.com`、`api.openai.com`、`auth.openai.com`、`cdn.oaistatic.com`、`claude.ai`、`api.anthropic.com` |

刻意没有的能力：0-100 的「纯净度」黑盒打分（无法自证）、任何需要登录态才能验证的结论。CSV 里的 `√` 只代表**本次匿名探针通过**。

---

## 4. 配置树（`config.yaml` 7 大类，括号内为默认值）

```
inputs:     subscriptions [] / local_files [] / manual_nodes [] / source_names {} /
            sub_user_agent "clash.meta/<版本>" / sub_timeout_sec 25 / sub_proxy "" /
            expand_providers true / allow_private_hosts false
network:    concurrent 12 / speed_concurrent 4 / node_timeout_sec 180 / enable_ipv6 false /
            preflight true / dns_servers [223.5.5.5, 119.29.29.29, 1.1.1.1, 8.8.8.8]
latency:    enabled true / probe_url / fallback_probe_url / timeout_ms 5000
speedtest:  enabled true / download_url / fallback_urls [cachefly, proof.ovh] / download_mb 20 /
            timeout_sec 10 / streams 2 / total_speed_limit_mib_s 0 / skip_if_dead true
unlock:     enabled true / concurrent 8 / timeout_sec 10 / retries 2 /
            platforms [ip_native ip_usage ip_subnet ip_anon ip_abuse chatgpt_web claude] /
            ip_api_url / ip_https_url
output:     csv_file "output/{source}_{time}.csv" / utf8_bom true / include_type_column true /
            include_server_column false / include_ip_column false / show_unlock_region true
advanced:   retry{enabled,retry_dead,retry_zero_speed,max_attempts 2} /
            logs{enabled false,dir "logs",capture_panic,capture_node_error} /
            progress_bar{enabled,use_color} / debug false
```

规模上限常量集中在 `config` 包（`MaxSpeedDownloadMB`、`MaxNodeTimeoutSec`、`MaxSpeedStreams 64`、`MaxUnlockRetries`、`MaxTotalSpeedLimitMiBS`…），`main` 与 `validate` 引用同一批常量 —— 结构性保证「校验通过 ≠ 运行时崩」。根目录 `config.yaml` 与 `DefaultConfig()` 的一致性有测试守护。

---

## 5. CLI 表面（18 个开关）

| 类别 | 开关 |
| --- | --- |
| 输入 | `-c` 配置路径、`-f` 本地文件（可重复/逗号）、`-u` 订阅（可重复/逗号） |
| 输出 | `-o` CSV 路径（支持 `{source}` `{time}`） |
| 规模 | `-n` 节点并发、`-node-timeout` 单节点预算 |
| 阶段开关 | `-no-speed` `-no-unlock` `-no-geo` `-no-preflight` `-no-retry` |
| 平台 | `-platforms` 覆盖列表、`-list-platforms` 列目录 |
| 校验 | `-validate`（+ `-online`） |
| 可观测性 | `-debug` `-no-progress` `-no-color` |
| 其他 | `-version` |

退出码：`-validate` 有错误或订阅实拉失败 → 1；未读到任何节点 → 1；CSV 写盘失败 → 1；中断 → 先保存已完成结果再 → 1。

---

## 6. 输出契约

- 默认 **12 列**：`节点, 协议, 带宽(MB/s), TTFB(ms), 地区, 核心归属, 接入用途, 网段特征, 匿名属性, 滥用信号, ChatGPT网页, Claude`。
- 列顺序固定「基础列 → 地区 → 落地IP（可选）→ Risk 类 → AI 类」，与 `unlock.platforms` 书写顺序无关。
- 单元格语义：`√` / `√ US`（`show_unlock_region`）/ `×` 明确锁区 / `-` 未测出（≠ 锁区）/ Risk 列输出标签词。
  - 节点不可达时所有解锁列一律 `-`，绝不写 `×`（没测 ≠ 被封）。
- 文件：分源各一份 `output/<来源>_<时间>.csv`；来源 → 文件名/目录名的映射与 `logs/` 完全一致，便于按来源对账。
- 失败节点明细同时写「全量」与「分来源」两份视图，是刻意的冗余。

---

## 7. 这一轮树上消失的分支（v1.24.0 → 12-29）

| 消失的分支 | 留下的痕迹 |
| --- | --- |
| Mihomo 内核日志采集（`kernellog` 整包 + `tester` 采集链 + `debug_log_max_per_node` / `debug_keep_mihomo_logs`） | `NodeTrace` 只剩 stages + 平台逐项证据；README/env.txt 文案同步 |
| `ip_coverage` 隐藏检测器 + `PlatformDef.Hidden` | 「隐藏项」概念消失：7 项全部公开，`-list-platforms` 即全集 |
| `ip_asn` 可选列 + `OptionalBlank` / `Result.AllowEmpty` | CSV 空单元格分支归一为 `-`；ASN 仍在 `ip_usage` / `ip_native` 内部使用 |
| `random_speed_url` | `speedTestURLOrder(cfg)` 单参，回退链语义唯一 |
| hetzner 备用测速源 | 回退链只剩 cachefly + proof.ovh |
| `-diagnostics` 纯别名 | 只剩 `-debug` 与 `advanced.logs.enabled` 两个入口 |
| Netflix / Disney+ / Gemini（§3.14 已删） | 平台 10 → 7，CSV 15 → 12 |

保留但**已实测过成本**：QuanX `[server_local]`（边际 ~30 行）与 SSD `ssd://`（85 行 + 3 处接线）——合计 0.6% 代码，删了会让对应格式订阅静默变成 0 节点，决定保留。

---

## 8. 结构观察

**耦合热点（三文件占生产代码 37.6%）**

| 文件 | 行数 | 为什么大 |
| --- | ---: | --- |
| `unlock/ip_quality.go` | 2,585 | 一个出口 IP 画像要同时喂 5 个 Risk 列，含多源仲裁、限速冷却、缓存准入 |
| `parser/loader.go` | 2,365 | 7 级格式判定 + 25 类 scheme + 保序容错，全在一层 |
| `tester/tester.go` | 2,284 | 四阶段 + 三级闸门 + 预算截断 + 重测 + 逐阶段诊断，单文件 |

**测试重心**：`unlock` 121、`parser` 118、`tester` 89、`exporter` 44 —— 四个包占 Go 测试的 74%，与「判定逻辑风险最高」一致；`redact`、`proxyclient`、`progressbar` 依赖人工核对。

**刻意的取舍（不是缺口）**
- 一次性批处理：无守护进程、无定时任务、不写回订阅。
- 单一延迟指标 TTFB：P95 与 TTFB 秩相关 0.75、信息重叠一半以上，实测删除。
- 只有 7 个检测项：Netflix / Disney+ / Gemini 实测几乎不提供额外判别信息。
- 情报列共用一次画像：删列省 0 时间，只省 CSV 宽度。

**真实缺口（功能树上确实没有的分支）**
1. 无 GUI / Web 界面，Windows 用户靠 `run.bat` 双击。
2. 无跨平台发布包：Release 只有 Windows zip（CI 里的 Linux 构建只用于云端跑测）。
3. 无历史趋势：每次运行都是独立快照，没有「同一节点多次结果对比」。
