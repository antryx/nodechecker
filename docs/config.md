# 配置里的判定规则与算法说明

`config.yaml` 只保留「这个键是干什么的、单位是什么、默认值为什么是这个」这类直接说明；
需要理解**结果是怎么算出来的**时看这里。改完配置记得先跑一次
`node-checker-windows-amd64.exe -validate -c config.yaml`（不联网的静态检查）。

---

## 0. 输入格式与协议支持

`inputs.subscriptions` / `local_files` / `manual_nodes` 三类来源可同时填写，按顺序合并测试，格式自动识别：

- **Clash / Mihomo YAML**：含 `proxy-providers` 时可自动展开拉取（`inputs.expand_providers`）
- **V2Ray / Base64 订阅与单行分享链接**：`ss` / `ssr` / `vmess` / `vless` / `trojan` / `anytls` / `hysteria` / `hysteria2` / `tuic` / `wg` / `mieru` / `snell` / `socks5` / `http`
- **Surfboard / Surge / Loon / Quantumult X INI**：`[Proxy]` / `[Server]` 段
- **Sing-Box JSON、Xray/V2Ray JSON、SIP008 JSON、SSD（`ssd://`）**

拉取远程订阅时的安全边界（`inputs.allow_private_hosts`）：

- 默认在拨号层校验目标 IP，只放行公网与本机回环 `127.0.0.1` / `::1`；`10/8`、`172.16/12`、`192.168/16`、`100.64/10`、`169.254/16`（云元数据）、`198.18/15` 等私网/保留段一律拒绝。
- 配了 `inputs.sub_proxy` 时，先在本地解析并校验，再把**校验过的 IP** 交给代理 CONNECT（保留 Host 与 TLS SNI），每个请求（含重定向）都重新校验。
- `inputs.allow_private_hosts: true` 关闭上述拦截，两种场景才需要：订阅放在局域网设备上；或希望由代理自己解析订阅域名。
- `expand_providers` 展开的 provider 一律只走公网且不支持前置代理；混合 Clash `proxies`、provider 与裸分享链接按文档顺序保留。单个 provider 失败会警告，但不丢弃其他有效节点；`-validate -online` 将其标为部分失败并返回非零退出码。
- 基础落地 IP/地区默认开启，可用 `network.skip_geo: true` 或 `-no-geo` 关闭；它不关闭 `ip_*` 风险情报。`-no-unlock` 关闭媒体/AI 与全部 `ip_*`，但不关闭基础落地探测。若关闭延迟且 `speedtest.skip_if_dead: true`，即使跳过基础落地，也可能使用配置的探测地址确认连通。

---

## 1. 延迟：TTFB 与 P95 采样口径

| 列 | 含义 | 采样方式 |
|---|---|---|
| `TTFB(ms)` | 首次冷启动建连耗时：TCP + 代理握手 + TLS 握手 + HTTP 首字节响应 | **只测第 1 次** |
| `P95(ms)` | 复用连接连续采样后的 95 分位 RTT | 尽量复用同一连接，共 `latency.ping_count` 次 |

- 本组数据代表「跑测这一瞬间的稳定性」，**不反映全天/晚高峰波动**；想看长期波动，请在不同时段重复运行并对比。
- P95 只统计成功样本：失败/超时不计入；偶发重连样本会被剔除，若服务端持续返回 `Connection: close` 超过剔除上限则回退计入。
- 成功样本少于 20 次时 P95 显示 `-`，**不会拿 TTFB 顶替**。
- 采样成本是 `ping_count × 一个 RTT`（串行）：30 次在 130ms 的链路上约 4 秒，这是延迟阶段最大的开销。实测把 `ping_count` 降到 20 能省 23% 时间，但 37% 的节点 P95 会变动 20% 以上，所以默认保持 30。
- 主探测地址失败时会用 `fallback_probe_url` 再确认 1 次，两次**共享** `timeout_ms` 这份预算：首源已经把预算耗光（典型是真死节点挂满 5s）时不再发起备用探测（实测这条路在 60 个节点上救回 0 个、白等 183s）；首源快速失败时仍会做第二意见。

---

## 2. 下载测速：测速源选择与流量上限

- 主测速源是 `speedtest.download_url`；被目标节点屏蔽时按 `fallback_urls` 顺序回退。
- 若用 Cloudflare 测速源，程序会自动把 `bytes=` 参数对齐到 `download_mb`。
- `random_speed_url: true` 时，每个节点从「主源 + 回退源」池里随机挑一个源，把整批节点均摊到不同 CDN，避免压同一个边缘节点导致结果一起偏低；被选中的源失败后**仍按原回退链**继续尝试。
- 带宽数值 = **500ms 预热之后、至多 1.5 秒窗口**内的平均速率，不含 TCP/代理/TLS 握手与响应头。窗口读满立即收尾，不再把单源预算下完。
  - 同一作业内的新旧对照（3 条订阅、215 节点、32 并发，5 次重复）：测速阶段 **-13%~-23%**、估算流量 **-17%**、整体墙钟 **-9%~-18%**。
  - 数值本身：≥10MB/s 的节点 **不变**（比值 0.98，构造上它们先读满 `download_mb`）；<2MB/s 的慢节点 **+27%**（原来被"含爬坡的 4s 截断窗口"压低）。
  - 试过但没采用：把预热缩到 200ms、或把稳态门槛抬到 1.5s、或把 `download_mb` 提到 64，都会让快节点数值下降或白耗流量（详见优化评审文档）。
- `download_mb` 是**每次尝试、单个测速源**的读取上限（安全阀），不是目标值，也不是网络总流量硬上限。20MB 对应约 13MB/s；协议开销、备用地址和重测都会额外增加实际流量。
- 单源有两次"及时止损"：**响应头 3 秒**没到就换下一个源；正文开始输出后 **750ms 仍不足 128KB**（约 0.17MB/s）判定该源无用，立即换源。两项都只影响"换源时机"，不影响带宽计算窗口。
- `total_speed_limit_mib_s` 的单位是 **MiB/s**（1024×1024 字节/秒），不是 Mbps；`0` 表示不限速。
- `streams` 是单节点并发下载流数，默认 **2**。单条 TCP 流会被拥塞窗口/RTT 限制在 `cwnd/RTT` 附近，实测同批节点用 2 条流时 ≥10MB/s 的读数高 **7%~20%**（三次独立对照），而 `download_mb` 总上限不变、耗时不变。4 条流只在万兆环境有意义，且更容易被服务端限速。

---

## 3. 流媒体 / AI 解锁判定

通用符号：

- `√`：可用（若测到访问国家会显示成 `√ US` 这类，可用 `output.show_unlock_region: false` 关掉）
- `×`：确认被锁 / 不可用
- `-`：没测出来（连不上、超时、风控、出错），**不代表一定被锁**

### ChatGPT 网页版（`chatgpt_web`）

- 合规接口返回国家，或返回 `cookie_consent_required`（缺国家时回退服务边缘地区）且匿名会话通过 → `√`
- 会话探测未通过、但首页文档壳仍可达 → 仍为 `√`
- 两个来源的国家互相冲突 → `-`
- 网页被 403 / 验证 / 限流 → `-(风控)`
- 两条链路都超时/报错/外跳 → `-`

### IP 情报来源（默认 5 列）

- 明文源 `ip-api.com`：免费版只支持 HTTP（HTTPS 需付费 Pro），中间人可见/可篡改其内容。已知落地 IP 时，`ip-api.com` / `pro.ip-api.com` 会自动改为 `/json/<ip>` 直查；自定义域名保持原样，也支持 `{ip}` 模板。
- HTTPS 伴生源 `ipinfo.io`：匿名约 5 万次/月、无需 key，与 ip-api 并发双查互相印证。已知落地 IP 时自动改为 `/<ip>/json` 直查；`"off"` 只关闭 HTTPS 源，不会关闭明文源。
- 两源都设为 `"off"` 时，IP 相关列会退化成 `未知` / `未核全`，其余检测不受影响。
- `核验覆盖` 不再是公开检测项或默认 CSV 列。`-debug` 会在已有 IP 情报项的 `evidence` 中记录 `coverage=有效源数/总数`（IPv4 通常为 `/5`，IPv6 通常为 `/3`；有额外适用源时分母可增加）。它不是纯净度，不触发额外请求；没有有效出口 IP 或来源冲突时不报告覆盖。
- 如需 CSV 列，在 `unlock.platforms` 显式列出 `ip_coverage`，或用 `-platforms ip_coverage`；它不出现在 `-list-platforms`。不输出该列不会减少其他 IP 列共享的情报请求。
- 平台只接受正式 ID；例如 ChatGPT 写 `chatgpt_web`、Disney+ 写 `disney`、接入用途写 `ip_usage`。大小写和首尾空白不影响识别，但不接受其他别名。
- 原始评分不提供 CSV 列；底层 IPPure（0~100，IPv6 不覆盖）与 Scamalytics（0~100）评分仍参与风险判定，`-debug` 的 IP 证据中仍可看到 `ippure(fraud=...)`、`scamalytics(fraud=...)`。`ip_asn` 仍是公开可选项。
- `unlock.retries` 对 IP 风险数据源按失败源生效；成功源不重复，IP 情报列共享同一画像，不按列放大请求。明确 HTTP 状态（如 429/503）不盲目重试。
- 这些结果只代表**测试那一刻**的匿名探测情况，不等同于账号实际登录、订阅或播放一定没问题。

---

## 4. 诊断日志：开关如何展开、文件放在哪

`advanced.debug: true`（等价命令行 `-debug`）是总开关，会自动展开为：

```
logs.enabled            = true    # 落盘
logs.capture_node_error = true    # 失败明细
debug_keep_mihomo_logs  = true    # 逐节点链路 + 内核日志
```

- 只想单项控制就别开 `advanced.debug`，直接写 `logs.*` / `debug_keep_mihomo_logs`。
- 命令行 `-debug` 优先级更高；两者任一为真即视为详细诊断。
- `-diagnostics`（等价 `advanced.logs.enabled: true`）只记录崩溃堆栈与失败原因，**不写逐节点链路**。
- 内核控制台输出始终静默，但内部日志流仍会被捕获；若内核直接以错误值返回而不打日志，内核日志可能为空。
- 诊断链路含节点名、入口地址与订阅来源，分享前请自行脱敏。

目录结构（`advanced.logs.dir`，默认 `logs`）：

```
logs/
├── <来源名>/2026-12-19_1713/   README.md  env.txt  failed-nodes.log  node-traces/
└── _runs/2026-12-19_1713/      README.md  env.txt  failed-nodes.log  panic.txt
```

- 一级目录是「一条来源一个」，名字取 `inputs.source_names` 的别名；未配别名时取「域名 + 路径中有意义的片段」，仍无法区分时补 4 位哈希。名字只由该订阅链接自身决定，增删其它订阅不会让已有目录改名。
- 二级目录是「每次运行一个」，精确到分钟；同一分钟重跑会落 `-2`，不会覆盖。
- 程序级信息（运行摘要、启动阶段 panic、没有归属的节点链路）在 `_runs/` 下。

---

## 5. CSV 导出口径

- **严格 1:1**：输入 N 个节点就输出 N 行，不去重、不漏报，重复配置的节点保留各自的来源行（但只拨号测一次，结果复用）。
- 「协议」列的取值来自节点里**声明**的协议类型，并以此为基准真实建立代理栈；声明写错时会真实连不上并写明原因，不会静默猜测或修正。
- 多订阅时每个来源始终单独导出一份 CSV（`output.csv_file` 支持 `{source}` 与 `{time}` 占位符），不生成合并总表。
- 子目录直接写在 `output.csv_file`，例如 `output/batch/{source}_{time}.csv`；命令行 `-o` 也支持同样的路径。
