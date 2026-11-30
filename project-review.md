# node-checker 项目 Review

**对象**：`antryx/nodechecker` @ `main`（v1.4.2 / Mihomo v1.19.34），src 下 48 个 Go 文件，约 10.8k 行业务代码 + 3.2k 行测试
**结论**：这是一个**远超"个人脚本"水准**的小工具——工程纪律、语义严谨性和防御性设计都在平均线以上；主要问题不在"写得对不对"，而在**可维护性（巨石函数）**、**仓库卫生（二进制入库）**和**几处"名存实亡的配置项"**。

| 维度 | 评价 | 备注 |
|---|---|---|
| 功能完整度 | ★★★★☆ | 解析覆盖面、测速、解锁、IP 画像都齐，缺报告格式与历史对比 |
| 正确性 / 语义严谨 | ★★★★★ | "没测"和"锁死"严格区分，这点同类工具 90% 做错 |
| 代码结构 | ★★★☆☆ | 模块划分清晰，但单函数/单文件过大 |
| 测试 | ★★★★☆ | 102 个用例、含历史 bug 回归；缺 race / 覆盖率门槛 |
| 文档 | ★★★★★ | README 4.6KB + config.yaml 12KB 注释，把坑都写清楚了 |
| 工程化 / 发布 | ★★☆☆☆ | 无 release 流水线，二进制直接入库 |
| 安全 / 隐私 | ★★★★☆ | 脱敏、CSV 注入防护、SSRF 防护都有；扣分在明文 HTTP 的 GeoIP |

---

## 一、做得好的地方

### 1. 输出语义的严谨性是核心竞争力
`-`（没测/无结果）、`×`（明确锁区）、`√`（解锁）三者分开，并且**节点不通时所有解锁列强制填 `-`**（`internal/exporter/csv.go:139-146`），代码里还有注释解释为什么绝不能填 `×`。这是大量"解锁检测脚本"的经典误报源，作者显然被坑过并写进了设计。

### 2. 严格 1:1 的"不出假账"原则
输入 N 个节点 → 输出 N 行，不去重、不静默丢弃、保留订阅里的提示节点（`tester.RunAll` 返回与 entries 等长的切片）。同类工具常见的"测失败就消失"在这里被显式禁止，并且被 `TestRunAllReportsCancelledQueuedNodesToProgress`、`TestClashDuplicateNamesAndMalformedEntriesPreserved` 等测试锁死。

### 3. 防御性安全设计（这点最出乎意料）
- **CSV 公式注入**：`safeCSVText` 给 `= + - @` 开头的节点名加 `'` 前缀，防 Excel 执行恶意订阅内容（`exporter/csv.go:181`）。
- **订阅凭据脱敏**：`redact` 包把 URL 压成 `scheme://host/[已隐藏]`，并对已知 token 做原子替换（`redact/redact.go:44`），诊断日志分享出去不会带 token。
- **Provider 拉取的 SSRF 防护**：拨号时逐个 IP 校验 `IsPrivate/IsLoopback/IsLinkLocal/100.64/198.18`，重定向再校验一次（`parser/loader.go:282-310`）。
- **panic 脱敏**：`main.go:180-186` 先落盘再 `panic("程序异常，详情已脱敏…")`，避免把含节点信息的原始 panic 打到终端。

### 4. `-validate` 是真正的产品级功能，不是摆设
`validate` 包用 `KnownFields(true)` 抓拼写错误的配置键，对平台 ID 做 **Levenshtein 近似建议**（`validate.go:645`），并按 错误/警告/建议 三级给出"问题 + 建议"，退出码也区分。一个"跑一次要十分钟"的测速工具，前置静态校验的价值非常高。

### 5. 资源治理有实测意识
- 测速用**独立信号量**（`Network.SpeedConcurrent`）而不是复用节点并发，避免多节点抢本地带宽导致读数偏低。
- 全局总带宽限速用 **token bucket 挂在 `countingConn.Read` 上**（`proxyclient/client.go:196`），是字节级而非请求级。
- 下载前 `Peek(512)` 识别 HTML 劫持页并判失败（`tester.go:643`）、要求至少 32KB 真实响应体，避免"403 页面算成功"。
- 主测速源失败自动切 cachefly / hetzner / ovh 备用源。

### 6. 解析广度 + 顺序保持
Clash/Mihomo YAML、provider 自动展开、V2Ray Base64、单条分享链接、Sing-Box、Xray JSON、SIP008、SSD、Surge/Surfboard/QuanX INI 都能吃，且全部走"保序"路径。1700 行的 `convert.go` 虽然大，但换来了"用户手里任何格式都能测"。

### 7. 诊断链路
`-debug` 能给每个节点输出"第 N 次尝试 / 各阶段耗时 / 每个平台耗时与错误"，还能抓进程级内核日志；失败原因做了中文化归类（`classifyRequestError`：连接被重置 / TLS 握手失败 / 认证失败…）。这对"为什么这个节点不通"的排查是刚需。

### 8. 测试与 CI 的真实水位
102 个 `Test*`，命名能看出是**针对真实事故写的回归测试**（`audit_regression_test.go`、`review_regression_test.go`）；`go-ci.yml` 跑 gofmt + `go test ./...` + `go vet` + Windows 交叉编译，全部通过（run 46403655631，6m33s）。

### 9. 文档密度
README 直接把坑写在正文里："Netflix 页面可用 ≠ 完整片库"、"部分 IP 查询走明文 HTTP 不可作为安全判断"、"download_mb 不是流量硬上限"、"旧 Git 历史里的凭据不会因为删文件而消失"。这种诚实度很少见。

---

## 二、值得改进的地方

### 🔴 高优先级

**1) 巨石函数，审阅和测试成本高**
| 位置 | 行数 |
|---|---|
| `parser/convert.go` 整文件 | 1709（19 个函数） |
| `ConvertSingBoxOutbounds` | 373 |
| `main()` | 346 |
| `ParseProxyLinksAndConvert` | 254 |
| `convertXrayOutbound` | 254 |
| `ip_quality.go: buildIPProfile` | 189 |

`main()` 里混了参数解析、配置合并、日志初始化、进度条、导出、退出码——**完全无法单测**。建议先抽 `run(cfg) (exitCode int)`，再按协议把 `convert.go` 拆成 `singbox/ xray/ clash/ uri/` 子包。这一步做完，后续所有改动的风险都会显著下降。

**2) 二进制直接入库 + `extract-zips` 自动提交**
仓库根目录提交了 `node-checker-windows-amd64.exe`（49MB）和 `node-checker-windows.zip`（18MB）；同时 `.github/workflows/extract-zips.yml` 会在任何 `**.zip` push 时解压并 `git add -A && git push`（`contents: write`）。问题：
- 仓库体积与 clone 成本永久化，且二进制与源码版本容易脱节；
- 自动解压+自动提交是一个"任何能 push 的人都能借刀"的口子，且会污染历史。
建议：删掉这两个文件并 `git rm --cached`，改用 tag 触发的 release workflow 上传 artifact（或 goreleaser）；`extract-zips` 若只是临时上传通道，应删除或改为 `workflow_dispatch` 手动触发。

**3) 明文 HTTP 调 ip-api.com**
`unlock/ip_quality.go:357` 用 `http://ip-api.com/...` 拉 `proxy/hosting/mobile/reverse`，这些字段直接影响"机房 IP / 代理标签"的判定。链路上任何人（或劫持的 Wi-Fi）都能篡改结果，而用户在 CSV 里看到的是 `机房 IP`/`代理`这种"权威结论"。README 已承认，但承认不等于解决：
- 首选：删掉该源，只用 https 源（ipwho.is / RIStat / ipinfo）；
- 次选：结果里标记"该列来自明文源，仅供参照"；
- 或退化为"只在 https 源缺失 ASN 时使用，且不给风险标签加权"。

### 🟡 中优先级

**4) 名存实亡的配置项**
- `output.split_by_source`：`main.go:152-154` 无论用户写什么都强制置 true 并打印警告——那这个开关就不该存在，或者改成"两种模式都支持"。现在用户改配置→看到警告→改回去，是纯粹的困惑。
- 已废弃但仍占位的：`inputs.deduplicate`、`unlock.netflix_distinguish_originals`、`advanced.retry.speed_retry_delta`、`output.print_table`、`output.split_write_merged`。
建议：一次性清理，用 `-validate` 给出"该配置项已在 v1.5 移除"的明确提示，而不是留一堆注释说"配了也没用"。死字段越攒越多，读配置的人会越来越不敢动。

**5) 测速结果缺少"是否触顶"信息**
默认 `download_mb=20` + `timeout_sec=10` + `streams=1`。我们这次实测里 `cf加速|美国二` 拿到 20.75 MB/s（≈20MB/0.96s），几乎可以确定是**下载字节预算先耗尽**而不是链路极限——但 CSV 里它和"真跑到瓶颈"的节点看起来一模一样。
建议加两列：`实际下载字节` 与 `是否触顶(预算/超时/正常结束)`；或对高带宽节点自动放大预算。这是"测速类工具"最容易误导用户的点，比多加几个解锁平台值得多。

**6) 无法识别"伪信息节点"，白烧流量**
订阅里常混 `剩余流量：72.04 GB`、`套餐到期：2026-12-01` 这类纯文本占位节点。严格 1:1 会把它们当真节点测：本次 36 行里至少 6 行是这类，每行 20MB 下载 + 30 次延迟采样。建议加 `inputs.skip_placeholder_nodes`（默认开），用正则白名单识别并只输出"信息行"不测速——既省流量也省时间，同时不破坏"1:1 不丢行"的哲学（行还在，只是标记 `信息节点`）。

**7) 诊断日志权限 0644**
`debuglog` 写 `env.txt`/节点 trace/`index.md` 都是 `0o644`（`debuglog.go:74,95,140,234,243`），内容含节点地址、错误链、系统信息。多用户机器上等于对全机可见。建议 `0o600`（目录 `0o700`）。

**8) 破解不了的"依赖地缘"**
所有探测端点（`cp.cloudflare.com`、`gstatic`、`chatgpt.com`、`netflix.com`、`disney` API…）都是硬编码。用户在网络受限环境（比如中国大陆直连）里跑，会得到满屏 `-`，但程序无法自检"是我的端点被墙了还是节点不行"。建议加一个启动自检：**不经代理**探测各端点可达性，不可达的列在报告开头声明"该平台本次未测"。

### 🟢 低优先级 / 洁癖项

**9) 依赖与构建体积**：`mihomo` 全量内核带进 150+ 间接依赖（tailscale、zerotier、tun、wintun…），产物 49MB、CI 6 分钟。若只做"代理客户端 + HTTP"，可考虑 build tag 或换 `sing-box` 精简构建。

**10) 版本号多处硬编码**：`main.go:26` 的 `AppVersion` 与 `config.go:147/263` 的 `clash.meta/v1.19.34` 各写一遍，升级内核时容易只改一处。建议 `const Version = "v1.4.2"` + 由 `-ldflags -X` 注入。

**11) module path 是占位符**：`module github.com/user/node-checker`，与实际仓库 `antryx/nodechecker` 不一致。私有仓库无碍，但一旦被 `go get` 或开源就会别扭。

**12) 缺 LICENSE**：私有仓库可选；如果打算发布二进制给别人用，建议补 MIT（并注意 mihomo 的 GPL 传染性——这一点值得单独确认，见下）。

**13) CI 可加的三件事**：`go test -race ./...`（并发代码不少：信号量、atomic、sync.Map）、覆盖率门槛、`golangci-lint`。

**14) 依赖库混用**：同一仓库里 `encoding/json` 与 `goccy/go-json`、`gopkg.in/yaml.v3` 与 `goccy/go-yaml` 并存。不影响正确性，但让"新代码该用哪个"没有答案。

---

## 三、如果只做五件事（按投入产出排序）

1. **删二进制 + 上 release 流水线**（半天）——仓库立刻瘦下来，版本可追溯。
2. **拆 `main()` 为 `run(cfg)` + 拆 `convert.go`**（2~3 天）——为后面所有改动降风险。
3. **修明文 HTTP GeoIP**（1 小时）——真实安全缺陷，改动极小。
4. **测速加"是否触顶 + 实际字节"两列**（半天）——直接提升报告可信度，也是本次实测暴露的问题。
5. **清理死配置项 + 加 `skip_placeholder_nodes`**（1 天）——用户体感提升最明显（省 1/6 流量和几分钟）。

---

## 四、附：本次实测（36 节点）暴露的产品层面观察

- 33/36 可用，但报告里**看不出哪些数字是被预算截断的**（见 5）。
- 3 个失败节点的错误信息质量很高（"连接被对端提前关闭（协议或密码不匹配）"、"CRYPTO_ERROR 0x12a 证书指纹不匹配"），可以直接定位到"该删了这个节点"——这部分设计非常成功。
- 新加坡四个节点 Gemini 全 `×`，是真实的地区性封锁信号，不是误报；说明解锁探测的判定链路是可靠的。
- 报告里没法直接对比"上次跑的结果"，每次都要人肉看 CSV（若有 `--baseline prev.csv` 输出差异会很有用）。
