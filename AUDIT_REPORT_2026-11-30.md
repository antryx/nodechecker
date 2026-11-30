# node-checker 全文件代码审计报告

- 审计日期：2026-11-30（UTC）
- 审计对象：`antryx/nodechecker` 分支 `arena/7eef9b16-nodechecker`，基线提交 `c60ea9a`（main 的 PR #4 合并提交）
- 审计范围：仓库中除 `node-checker-windows-amd64.exe`、`node-checker-windows.zip` 之外的 **全部 65 个受版本控制的文件**（15,657 行 / 535,741 字节），逐文件通读。
- 补充实测：2026-11-30 11:40 UTC 用仓库自带的 `Node Checker Run` 工作流，在 GitHub Runner 上以 **本次审计的同一份源码（c60ea9a）** 对一个真实订阅（36 个节点）做了完整跑测，结果见 §7。
  - Go 源码 27 个（10,840 行）+ 测试 21 个（3,169 行，102 个 `Test*`）
  - 配置/脚本：`config.yaml`、`run.bat`、`src/build.bat`、`src/run.bat`、`src/config.yaml`、`src/nodes.example.txt`
  - 文档：`README.md`、`src/README.md`、`src/internal/debuglog/ISSUE_TEMPLATE.md`、`.github/ZIP_UPLOAD.md`
  - CI/自动化：`.github/workflows/*.yml`（3 个）、`.github/scripts/extract_zips.py`
  - 依赖清单：`src/go.mod`、`src/go.sum`、`src/.gitignore`

---

## 0. 方法与限制（请先读）

**做了什么**

1. 逐文件人工通读全部 65 个文件（含全部测试），对每一处逻辑做正确性、并发、安全、隐私、文档一致性审查。
2. 静态扫描：CRLF/BOM/UTF-8 合法性、尾随空白、`TODO/FIXME`、`panic/os.Exit/log.Fatal`、`unsafe/exec/reflect`、`go:build` 标签、硬编码凭据模式、死代码（函数引用计数）、`go.mod`↔`go.sum` 一致性、Python 脚本语法。
3. 对三处依赖库语义做了源码级核对（通过 GitHub API 读取对应版本源码），避免凭记忆下结论：
   - `metacubex/mihomo v1.19.34`：确认内核 **支持** `ssr` 出站（`adapter/parser.go`）；确认 `log.UnSubscribe` 会关闭订阅 channel（`common/observable`），`kernellog.Capture` 的停止函数不会死锁；确认 `dns.Resolver.Invalid()` 的语义是「有 nameserver 则返回 true」（命名反直觉，但 `proxyclient/client.go:49` 的用法是对的）。
   - `biter777/countries v1.7.5`：确认 `ByName()` 同时接受 alpha-2 / alpha-3 / 国家名，`alpha3ToAlpha2`、`formatRegion` 的用法正确。
4. 核对了 GitHub 上 CI 的实际状态（见 §6）。

**没能在沙箱里做的（环境限制，非代码问题）**

- 沙箱没有 Go 工具链，且 `go.dev` / `proxy.golang.org` 不在出站白名单，因此 **无法本地运行** `go test`、`go vet`、`go build -race`、`staticcheck`、`govulncheck`。相关结论依赖：(a) GitHub Actions 对同一份 `src/` 的成功运行（见 §6），(b) 人工审查。
- `.exe` / `.zip` 按要求未审计，因此 **没有验证** 发布的二进制是否与源码一致（建议见 §8）。
- 另一个分支（`arena/508099ac-nodechecker`）上两次最新推送的 Go CI 在「Run tests」步骤失败，日志存储域不在白名单，无法读取失败原因；这些提交不在本次审计范围内，但建议作者查看。

---

## 1. 总体结论

**这是一份质量明显高于同类「机场测速脚本」平均水平的代码库，没有发现会阻断发布的高危缺陷。** 主要优点：严格的 1:1 保序设计有测试兜底；测试覆盖面广（102 个用例，几乎每个回归修复都有对应断言）；多处安全细节（CSV 公式注入防护、provider 拉取的 SSRF 防护、原子写文件、输出路径与输入文件冲突检测、Windows 保留名、诊断日志脱敏）都做对了。

需要处理的问题集中在三类：

1. **「× / -」语义在约 30 个区域/综合流媒体检测器里与 README 承诺不一致**（HTTP 4xx/5xx、登录页被当成「锁区」），这是用户最容易误读的结果，建议优先修。§7 实测中新加坡 4 个节点 Gemini 全部「×」而同区 cf 加速节点「√」，与该缺陷的行为完全吻合。
2. **健壮性边角**：worker goroutine 无 recover、延迟采样「连续失败提前退出」逻辑与注释不符、`run.bat` 把 `.yaml` 节点文件当成配置文件；实测还暴露出同一节点 ChatGPT 三列互相矛盾（地区来源不统一 + 同 IP 并发触发风控）、Netflix 固定片目在英国/台湾得到「-」。
3. **仓库/CI 卫生**：50 MB 二进制直接入库、ZIP 自动展开工作流可静默覆盖任意仓库文件且不触发 CI、`x/net`/`x/crypto` 版本偏旧。

| 严重度 | 数量 | 说明 |
|---|---|---|
| 高（可直接导致安全/数据损失） | 0 | — |
| 中（功能性错误、误导性结果、明显健壮性缺口） | 12 | 见 §2（M-11、M-12 来自 §7 实测） |
| 低（文档/注释漂移、代码卫生、边角启发式） | 24 | 见 §3（L-23、L-24 来自 §7 实测） |

---

## 2. 中等严重度发现（建议修复）

### M-1 约 30 个解锁检测器把 HTTP 错误显示为「×（锁区）」，与 README 语义相悖

- **位置**：`src/internal/unlock/regional_media.go`（B站×3、巴哈姆特、KKTV、HamiVideo、LINE TV、4GTV、Catchplay+、TVB、Viu、HBOGoAsia、Abema、DMM、U-NEXT、TVer、Telasa、Radiko、HBO Max、Hulu、PrimeVideo、Paramount+、Discovery+、Peacock、DAZN、ESPN+、Hotstar），`core_media.go`（YouTube、Spotify、YouTube_CDN、GooglePlay、Steam、Gemini 部分），`core_ai.go`（MetaAI ≥400、Copilot ≥400）。
- **问题**：README 明确写道「平台请求出错也显示 `-`，`×` 表示检测判定未解锁」。Disney+、Netflix、ChatGPT、Claude、TikTok 确实按此实现（返回 `StatusError` → `-`），但上述检测器对 `code != 200` / `code >= 400` 一律 `return fmtLocked()`。典型误判：被限流（429）、Cloudflare 403、站点 5xx、临时 502 都会在 CSV 里变成「×」。
- **影响**：用户据此认为某平台「锁区」而淘汰节点；排障时也无法区分「没测出来」与「真锁区」。
- **建议**：引入一个统一辅助函数，例如 `statusOrLocked(code int) (Result, bool)`：`code` 为 2xx/3xx 继续判定；403/401 且正文含明确地区封锁特征 → `Locked`；429 / 5xx / 其他 → `StatusError`。`TestErrorCellIsNotLocked` 已经定义了 `-` 的语义，只需把这些检测器对齐。

### M-2 worker goroutine 内 panic 会直接杀掉整个进程，且不会写崩溃日志

- **位置**：`src/main.go:181-186`（`defer recover` 只覆盖主 goroutine）；`src/internal/tester/tester.go:134`（每个 worker 一个 goroutine，内部无 recover）；`src/internal/unlock/registry.go:254`（每个平台再开 goroutine）。
- **问题**：`proxyclient.New` 内部对 `adapter.ParseProxy` 做了 recover，但 Mihomo 的 `DialContext`、各协议握手、解锁检测器中的类型断言/切片操作若 panic，均发生在子 goroutine，`main` 的 `recover` 捕获不到，进程直接以 Go 默认堆栈退出，`panic.txt` 不会生成。这与 `advanced.crash_log.capture_panic` 的承诺（「捕获未预期 panic 并写盘」）不一致。
- **建议**：在 `RunAll` 的 worker 循环和 `RunAllTraced` 的平台 goroutine 中各加一层 `defer func(){ if r := recover(); r != nil { 写入 sink; 把该节点/平台标记为失败 } }()`，然后继续处理后续节点（1:1 语义下其余节点仍能出结果）。

### M-3 延迟采样「连续 3 次失败提前退出」实际只在「从未成功过」时生效

- **位置**：`src/internal/tester/tester.go:463-475`。
- **问题**：注释写「连续 3 轮全失败则提前跳出」，代码是 `if len(samples) == 0 && i >= 2 { break }`。若首包成功后连接中途断掉（常见于劣质入口），剩余 `ping_count - 1` 次都要各自等满 `timeout_ms`：默认 30 × 5 s ≈ **150 s** 占用一个并发槽位。
- **建议**：改为记录 `consecutiveFailures`，连续 ≥3 次失败即 `break`；并补一条测试（现有 `TestAuditP95Requires20ActualSamples` 用的是 503 快速失败，覆盖不到超时场景）。

### M-4 `run.bat` 把拖入的 `.yaml/.yml` 一律当作配置文件，Clash 节点 YAML 无法作为输入

- **位置**：`run.bat:13-14`（`src/run.bat` 同样）。
- **问题**：README / `config.yaml` 都把「Clash / Mihomo YAML」列为受支持的本地节点文件格式，但脚本先判断扩展名 `.yaml/.yml` 就 `goto set_config`，用户把 `clash.yaml` 拖到脚本上会得到「配置存在错误」而不是测速。只有同时拖入两个 yaml 时第二个才会被当成节点文件（且顺序决定谁是配置）。
- **建议**：仅在「尚未指定配置且文件名是 `config*.yaml`」或「参数形如 `-c xxx`」时才当作配置；其余一律 `-f`。或者在 `[节点]` 提示中明确说明「yaml 会被当作配置」。

### M-5 测试会访问真实公网第三方服务（非封闭测试）

- **位置**：`src/internal/tester/tester.go:585`（`detectLandingGeo` 固定请求 `cp.cloudflare.com`、`api.ip.sb`、`ipwho.is`）；`tester_test.go` 的 `TestEndToEndRunnerStrictCountAndMetrics`、`TestRegionAssignmentAndFailureKind`、`TestRetryZeroSpeed` 都走完整 `RunAll` → 阶段 2。
- **问题**：在无外网环境这些测试每个节点要等 3 × 8 s 超时（CI 上则真实出网）；结果也依赖第三方可用性。`TestLandingGeoUsesHTTPSFallback` 已经示范了用 `httptest` + 自定义 `DialContext` 劫持域名的做法。
- **建议**：给 `Runner` 增加可注入的 geo 探测 URL 列表（或 `geoProbe func`），E2E 测试指向本地 httptest；同时在 `go-ci.yml` 里加 `go test -race ./...`（另一个分支的 workflow 已有这一步，main 的没有）。

### M-6 订阅拉取每次新建 `http.Transport` 且从不关闭；UA 回退最多拉 5 次

- **位置**：`src/internal/parser/loader.go:219-259`；`loadFromRemoteURL` 的 4 个 UA 候选 + `flag=meta` 重试。
- **问题**：每个 Transport 独立连接池，空闲连接要等 GC/90 s 才释放；一个订阅解析不到节点时会被完整下载最多 5 次（每次上限 64 MiB），对有限流的机场面板不友好，也放大流量。
- **建议**：`defer transport.CloseIdleConnections()`；UA 回退时先用首个响应的 `Content-Type`/`subscription-userinfo` 判断是否已是 Clash YAML，避免无谓重拉；`flag=meta` 仅在响应是 Base64 且解析为空时尝试。

### M-7 多 provider 展开顺序不确定，破坏「按书写顺序输出」承诺

- **位置**：`src/internal/parser/loader.go:993`（`for _, rawProv := range provMap`）。
- **问题**：Go map 遍历随机。一个 Clash 配置含 ≥2 个 `proxy-providers` 时，每次运行节点顺序不同，拆分 CSV 的行序也随之变化。README 强调「原顺序保留」。
- **建议**：按 key 排序后再遍历（一行 `slices.Sorted(maps.Keys(provMap))`），或保留 YAML 原始顺序。

### M-8 ZIP 自动展开工作流可静默覆盖仓库中除 `.git/.github` 外的任意文件，且 bot 提交不触发 CI

- **位置**：`.github/workflows/extract-zips.yml:9,25`（`contents: write`、`git add -A && git push`）；`.github/scripts/extract_zips.py:31-39`。
- **问题**：脚本对 zip-slip、符号链接、体积、`.git/.github` 都做了防护，这点做得很好。但 ZIP 内若含 `README.md`、`config.yaml`、`src/**/*.go`，会直接覆盖仓库文件并由 bot 提交；`GITHUB_TOKEN` 的推送不会再触发 `go-ci.yml`，被替换的源码不会经过任何检查。触发条件是有写权限的协作者推送 zip，所以不是远程攻击面，但属于「误操作即静默破坏」的类型。
- **建议**：在 `safe_destination` 中拒绝覆盖 **已存在** 的文件（除非显式白名单如 `*.exe`、`*.zip`、`run.bat`、`config.yaml`、`README.md`），或只允许写入新文件；用 PAT / `workflow_dispatch` + `gh` 推送以便触发 CI，或在工作流末尾手动 `gh workflow run go-ci.yml`。

### M-9 50 MB 可执行文件与 18 MB ZIP 直接提交进 Git

- **位置**：仓库根 `node-checker-windows-amd64.exe`（49.9 MB）、`node-checker-windows.zip`（18.3 MB）；`.github/ZIP_UPLOAD.md` 描述的流程会把每次发布的 zip 都提交进来；没有 `.gitattributes`/LFS，没有根目录 `.gitignore`。
- **影响**：每次发布仓库体积 +50～70 MB，克隆变慢，历史无法瘦身；GitHub 软限制（建议 <1 GB，单文件 <100 MB 硬限制）迟早会被撞上。
- **建议**：二进制改走 GitHub Releases（`gh release create` 附带 exe/zip），仓库只保留源码；`ZIP_UPLOAD.md` 流程改为「展开后删除 zip」或迁移到 Release 附件；增加根 `.gitignore`（`output/`、`crash-logs/`、`checker.log`、`*.exe`、`*.zip`）。

### M-10 `golang.org/x/net v0.35.0`、`golang.org/x/crypto v0.33.0` 版本偏旧

- **位置**：`src/go.mod:139` 等（均为 indirect，由 mihomo 传递引入）。
- **问题**：这两个版本是 2025 年初的。据 Go 官方漏洞库，`x/net < v0.36.0` 存在 IPv6 zone-id 代理绕过（CVE-2025-22870），`x/crypto < v0.35.0` 存在 SSH 握手 DoS（CVE-2025-22869）。本项目自身把 `Transport.Proxy` 置空、不直接用 ssh，**实际暴露面很小**，但 mihomo 的 `ssh` 出站与 `httpproxy` 依赖仍在二进制里。
- **建议**：`cd src && go get golang.org/x/net@latest golang.org/x/crypto@latest && go mod tidy`；在 CI 里加 `govulncheck ./...`（沙箱内无法执行，请在有 Go 的环境运行一次）。

### M-11 同一节点的 ChatGPT 网页/安卓/iOS 三列互相矛盾（地区来源不统一 + 同 IP 并发请求触发风控）

- **位置**：`src/internal/unlock/core_ai.go:95-140`（网页：`api.openai.com/compliance` 的 `country` → `chatgpt.com/cdn-cgi/trace` → 落地国）、`:168-215`（安卓：`android.chat.openai.com/.../server_status` + `android.chat.openai.com/cdn-cgi/trace`）、`:223-262`（iOS：`ios.chat.openai.com` 同理）；三者在 `RunAllTraced` 中由同一个出口 IP **同时**发出（`unlock.concurrent=8`）。
- **实测证据（§7）**：35 个可用节点里有 5 个出现 `× √ -`、`× √ ×`、`× × √` 这类同一平台三列不一致；全部集中在「广播 IP」的 HK 信息节点上。机制：OpenAI 合规接口按自己的地理库判定为 HK（→ `×`），而 `android/ios.chat.openai.com` 的 Cloudflare 边缘 `loc=` 对同一 IP 给出非 HK（→ `√`）；另一列则因并发请求被 Cloudflare 挑战/限流而得到 `-`。
- **影响**：用户无法判断该节点到底能不能用 ChatGPT；三列同时请求同一厂商也更容易触发风控（`validate.go` 自己就提醒了「尤其 ChatGPT」）。
- **建议**：(1) 在 `SharedEnv` 中只解析一次 OpenAI 地区（优先合规接口 `country`，其次 `chatgpt.com/cdn-cgi/trace`，结果与来源写入 Note），三列共用；(2) 在 `RunAllTraced` 中按目标 host 做串行化（或按平台家族分组限并发），避免同一出口对 OpenAI/Google/Netflix 同时打 3～5 个请求。

### M-12 Netflix 探测使用两个固定片目 ID，在英国、台湾等Netflix 正常运营的地区得到「-」

- **位置**：`src/internal/unlock/core_media.go:101-117`（`detectNetflix` 固定探测 `/title/70143836` 与 `/title/81280792`）。
- **实测证据（§7）**：Netflix 列 30 个 `√`、6 个 `-`、0 个 `×`；6 个 `-` 恰好是全部 2 个英国节点 + 全部 3 个台湾节点 + 1 个死节点。英国与台湾都是 Netflix 正式运营市场，`-` 说明这两个片目在当地不可用或页面缺少工具认可的证据（`probeNetflixTitle` 对 404 / 缺 `og:title` / 含挑战页 / 截断一律返回错误）。
- **影响**：对英国、台湾出口的节点，Netflix 列永远无法给出确定结论，用户只能看到 `-`。
- **建议**：改用两个在全球所有 Netflix 市场都上线的自制剧 ID 作为「Netflix 是否可达」的证据，再用一个非自制片目区分「完整片库」；并在 `-debug` 的 unlock trace 中把具体失败原因（HTTP 状态 / 证据缺失类型）写清楚，便于按地区校正。

---

## 3. 低严重度发现（建议择机处理）

### 文档 / 注释与行为不一致

- **L-1** `src/internal/debuglog/debuglog.go:133`：`index.md` 写「`node-traces/` 仅 `-debug` 生成」，但 `main.go:268` 传入 `debugMode || sink.Enabled()`，`tester.go:315` 只要有崩溃日志目录就会生成逐节点 trace。`-crash-log` 单独开启时也会生成。
- **L-2** `src/internal/validate/validate.go:540`：提示「程序连接节点时会忽略系统代理，但订阅拉取会受影响」。实际 `loader.go:219` 创建的 `http.Transport{Proxy: nil}` 同样 **忽略** 环境变量代理。要么改文案，要么让订阅拉取默认 `ProxyFromEnvironment`（并继续在 validate 里提示）。
- **L-3** `src/main.go:63` `-all-platforms` 帮助文本说「流媒体 + AI + CleanIP 属性」，但 `ActivePlatformIDs` 的全开只包含非 Risk 类，IP 归属三项仍需显式列出（`config.yaml` 注释是对的，flag 文案不对）。
- **L-4** `src/internal/parser/convert.go:828`：`ParseProxyLinksAndConvert` 注释仍写「去重后的节点列表, 批次级别去重掉的节点数量」，`batchDeduped` 永远为 0、`appendUnique` 并不去重；同文件 `:981` 残留 `TODO: 使用配置文件控制`（无协议 IP:Port 行会一拆三生成 HTTPS/HTTP/SOCKS5 三个节点，与 1:1 承诺冲突，目前仅 `ConvertProtocolMap` 走这条路径且总是带协议，属于半死代码）。
- **L-5** `src/internal/parser/loader.go:456` 注释称「处理局部带缩进的 proxies 块」，但 `convert.go:1318` 只匹配列首 `proxies:`，缩进块不会被命中（缩进块由步骤 3 的结构化解析覆盖，因此功能上无碍）。
- **L-6** `src/internal/validate/validate.go:68` 注释「并额外校验命令行覆盖项」，`Config()` 并不接收任何 CLI 参数。

### 结果语义 / 边角启发式

- **L-7** `src/internal/exporter/split.go:152`：把「来源解析到 0 个节点」也计入 `failed`，`main.go` 随即 `os.Exit(1)`，`run.bat` 显示「检测失败」——哪怕其他来源的 CSV 都正常写出。建议区分「部分来源无节点（警告，退出 0）」与「写入失败（错误）」。
- **L-8** `src/internal/exporter/csv.go:75`：平台列表同时含别名与规范 ID（如 `chatgpt` 与 `chatgpt_web`）时，`seenPID` 以原始字符串去重，会产出两个同名「ChatGPT网页」列；`RunAllTraced` 也会重复探测。`validate` 的重复检查用的是规范化后的 ID，故不会提示。
- **L-9** `src/internal/unlock/regional_media.go:497` `detectRadiko`：用 `!strings.Contains(s, "OUT")` 判定在日区，`ABOUT`/`THROUGHOUT` 等都会误判为「不在日本」；`class="([A-Z0-9]+)"` 匹配任意大写 class。建议改用官方 `https://radiko.jp/v2/api/geo/area.txt`（返回 `OUT` 或 `JP13` 等地区码）。
- **L-10** `regional_media.go:697` `detectHotstar`：URL 中任意两字母路径段（非 `en`）都算解锁地区；`detectDMM` 用 `"JP"` 子串；`detectESPN` 用 `"page"` 子串。证据偏弱，建议收紧。
- **L-11** `src/internal/unlock/registry.go:340-401` `doRequestRead` 只解压 `gzip/br`；服务端若返回 `deflate`/`zstd`（请求头只声明了 gzip, br，概率低），正则会在压缩字节上匹配而失败。可在 `Content-Encoding` 未识别时直接返回错误。
- **L-12** `registry.go:313-338` `isTransientNetError` 把任何 `*net.OpError`（含 `connection refused`）视为瞬时错误，`retries=2` 时对明确拒绝的端口也会请求 3 次。
- **L-13` `SharedEnv.googleOnce/chatGPTOnce`：首次超时会把空结果永久缓存到该节点生命周期内，后续平台无法再取 Google 国家码。可在结果为空时允许重试一次。
- **L-14** `src/internal/parser/url_utils.go:15` `EnsureScheme` 对无协议头的 URL 默认补 `http://`，包括从订阅 YAML 中提取的 provider 地址——凭据会以明文 HTTP 传输。建议默认 `https://`，仅对 `127.0.0.1/localhost` 补 `http://`。
- **L-15** `src/internal/tester/tester.go:712` `adjustCloudflareBytesParam` 用 `rawURL[:idx]` 重写 URL，会丢掉 `bytes=` 之后的其他查询参数。
- **L-16** `src/internal/debuglog/debuglog.go:215-219` 节点 trace 文件名只替换了 `\/:*?"<>|` 与空格，控制字符、尾部点号未处理；写入失败被 `_ =` 吞掉。Windows 上含控制字符的节点名会静默丢日志。
- **L-17** `src/internal/config/config.go:Normalize` 对 `Network.Concurrent`、`SpeedTest.Streams`、`Unlock.Retries`、`Latency.PingCount` 只做下界修正，没有上界（`-n 100000` 会直接开 10 万 worker），仅靠 `-validate` 的警告。

### 代码卫生

- **L-18** `src/main.go:487` `truncateConsoleName` 与 `src/internal/progressbar/progressbar.go:261` `truncate` 完全重复；`validate.suggestPlatform` 的别名表与 `unlock.normalizePlatformAlias` 重复维护。
- **L-19** `main.go` 中 `%-24s`/`%-8s` 按字节填充，CJK 节点名会错位；宽度计算把所有非 ASCII 当 2 列（组合字符、全角标点不准）。纯显示问题。
- **L-20** `src/internal/tester/tester_test.go:210-220` 「顺带验证 UTF-8 BOM」只是 `WriteFile` 后 `ReadFile` 再检查前缀，是恒真断言，没有测试价值（真正的 BOM 行为在 `exporter/csv_test.go` 中已覆盖）。
- **L-21** `src/go.mod:1` module 路径是占位符 `github.com/user/node-checker`，与仓库 `antryx/nodechecker` 不一致；不影响构建，但影响 `go install`/引用。
- **L-22** `README.md`≡`src/README.md`、`config.yaml`≡`src/config.yaml`、`run.bat` 与 `src/run.bat` 仅 EXE 路径不同：三组手工同步的副本，目前一致（`TestBundledAndFallbackDefaultsMatch` 只守护 `src/config.yaml` 的 5 个字段），长期会漂移。建议根目录只保留一份并用符号链接/构建脚本拷贝。

### 其他观察（不需要改，记录备查）

- `core_media.go:182` Disney+ 的 `Bearer ...` 与 `regional_media.go:231` Catchplay 的 `Basic ...` 是公开解锁检测脚本中广为流传的固定前端令牌，不是本项目/用户凭据，但可能随时失效，建议在失败时归为 `-` 而不是 `×`（Disney 已是 `-`，Catchplay 非法响应会落到 `×`，归入 M-1 一并处理）。
- `.github/workflows/node-checker-run.yml:100` `actions/upload-artifact@v4` 未像其他 action 那样按 commit SHA 固定；`issues: write` 把 CSV（含节点名）与日志尾部发到 issue，注释已说明仅限私有仓库，正确。
- `src/.gitignore` 里的 `/verify_5subs.yaml` 暗示本地存在含 5 个订阅凭据的文件，未入库，正常。
- **L-23**（实测发现）`src/internal/tester/tester.go:560-585` `classifyRequestError` 没有 QUIC/证书钉扎相关关键词：唯一的失败节点报错 `CRYPTO_ERROR 0x12a (local): certificate fingerprints do not match`（hysteria2 证书指纹 pin 不匹配）落入默认分支，只显示「请求失败: …」原文。建议补 `certificate`/`fingerprint`/`CRYPTO_ERROR`/`no recent network activity` 等模式，归类为「证书/指纹校验失败」或「QUIC 空闲超时」。
- **L-24**（实测发现）`redact.URL` 对 **所有** URL 都隐藏路径，包括公开的探测地址：控制台里显示 `Get "https://cp.cloudflare.com/[已隐藏]"`，而 CSV 状态列写的是完整 `https://cp.cloudflare.com/generate_204`，两边不一致且控制台信息更难定位。建议只对已注册的订阅 host / 含凭据的 URL 脱敏，对配置里的探测/测速地址保留路径。

---

## 4. 做得好的地方（审计中确认有效的防护）

1. **CSV 公式注入防护**（`exporter/csv.go:180-203`）：`= + - @` 及制表/换行前缀统一加 `'`，并有 `TestCSVFormulaProtection` 覆盖含前导空格的情况。
2. **provider 自动展开的 SSRF 防护**（`parser/loader.go:201-320`）：仅 http(s)、拨号前解析并拒绝私网/环回/链路本地/CGNAT/基准测试段、重定向逐跳复检、配置了前置代理时直接拒绝展开；有 `TestProviderPolicyVsExplicitSubscription`。
3. **输出安全**：临时文件 + `os.Rename` 原子替换（失败时清理临时文件）、输出路径与输入节点文件同文件时拒绝写入、Windows 保留设备名处理、同名来源 `_2/_3` 后缀。
4. **死节点语义**：节点不可达时所有解锁列填 `-` 而非 `×`，并有专门的回归测试 `TestDeadNodeUnlockCellsAreDash`。
5. **诊断脱敏**（`redact/`）：URL 只留 host、`token=/password=`/结构化密钥字段打码、注册过的订阅查询参数值与长路径段打码、`env.txt` 隐藏工作目录与命令行；`WriteNodeTrace` 先复制再脱敏，不污染并发对象。
6. **传输层明确禁用系统代理**（`proxyclient/client.go:108`、`loader.go:219`），避免用户的 Clash 环境变量把测速流量再绕一层。
7. **Mihomo 解析 panic 被 recover 并转为可读错误**（`proxyclient/client.go:72-82`），畸形节点行保留占位（`ParseError`）而不是整批丢失。
8. **响应读取处处有上限**（订阅 64 MiB、解锁 8 KiB～2 MiB、geo 4/8 KiB）、下载测速有 HTML 伪装识别与最小有效字节阈值、Netflix 识别截断并归为 `-`。
9. **CI**：action 全部按 SHA 固定（除上述一处）、`gofmt -l` 门禁、跨平台构建验证；`extract_zips.py` 的 zip-slip/符号链接/体积/大小写冲突防护完整。

---

## 5. 文档一致性核对（README / config.yaml ↔ 代码）

| README / config 陈述 | 代码行为 | 结论 |
|---|---|---|
| 默认 9 项检测器、16 列；全开 42 媒体 + 3 IP = 52 列 | 注册 45 个平台（42 非 Risk + 3 Risk）；表头 6 固定 + 平台 + 状态 | ✅ 一致 |
| P95 只用成功样本，<20 显示 `-` | `measureLatencySuite`、`csv.go` 同阈值 | ✅ |
| MetaAI/Claude 挑战页、TikTok 登录页显示 `-` | 对应检测器返回 `StatusError` | ✅ |
| 「平台请求出错也显示 `-`」 | 约 30 个检测器非 200 → `×` | ❌ 见 M-1 |
| provider 仅公网、检查解析与重定向、有前置代理不展开 | `fetchProvider`/`dialPublicProvider` | ✅ |
| 支持 `ssr` 分享链接 | Mihomo v1.19.34 确有 `ssr` 出站（已核对源码） | ✅ |
| 「本地节点文件支持 .yaml」 | `run.bat` 会把 `.yaml` 当配置 | ❌ 见 M-4 |
| `node-traces/` 仅 `-debug` 生成 | `-crash-log` 亦生成 | ❌ 见 L-1 |
| 系统代理环境变量「订阅拉取会受影响」 | 订阅拉取同样忽略 | ❌ 见 L-2 |
| `-all-platforms` 含 CleanIP 属性 | Risk 类需显式列出 | ❌ 见 L-3 |

其余（`{time}`/`{source}` 占位符、`split_by_source=false` 被忽略、`netflix_distinguish_originals` 弃用、Windows 文件名说明、ip-api 明文 HTTP 提示）均与代码一致。

---

## 6. 测试与 CI 评估

- **规模**：21 个测试文件、3,169 行、102 个测试函数，覆盖 config / validate / parser / tester / unlock / exporter / debuglog / redact / kernellog / progressbar 十个包；无 `t.Skip`，全部用 `t.TempDir`/`httptest`（除 M-5 所述 geo 探测）。
- **质量**：大量表驱动用例；回归测试以 `audit_*`/`review_regression_*`/`registry_timeout_test` 等形式固化了历次修复（Netflix 不编造地区、Disney 不确定响应归 `-`、NewClient 不设 `Client.Timeout`、ECH 凭据大小写、Afrihost `host.` 标签边界等）。`TestCaptureStopIsFastIdempotentAndNilSafe` 有效守护了 kernellog 的退订不会阻塞。
- **缺口**：无 `-race`（main 分支的 `go-ci.yml` 没有这一步，另一分支的 workflow 有）；无 `govulncheck`/`staticcheck`；M-3 的超时提前退出路径无测试；M-1 的「非 200 → -」语义只有 Disney/Netflix/TikTok/Claude 有测试。
- **CI 实际状态（GitHub API 查询，2026-11-30）**：`src/` 在 HEAD 与 `b3f1be6ff`（PR #2 合并）完全相同，仅 `.github/workflows/node-checker-run.yml` 有改动；`b3f1be6ff` 的 Go CI（gofmt + test + vet + Windows 构建）**成功**。因此本报告审计的 Go 代码至少通过了一次完整 CI。PR #4 合并提交本身因 `paths: src/**` 过滤未触发 CI（符合预期）。
- **提醒**：同日 11:11/11:17 推送到 `arena/508099ac-nodechecker` 的两个后续提交（`feat: speed-cap transparency…`、`test: fix call sites…`）Go CI 在「Run tests」失败，日志无法在沙箱内获取；这两个提交不在本次范围，但说明 main 之后的工作流/代码正在变动，合并前请确认。

---

## 7. 实测验证：对一个真实订阅的完整跑测

- **方式**：沙箱无 Go 工具链、不能访问订阅站点（出站白名单仅 GitHub/npm/PyPI），因此使用仓库自带的 `.github/workflows/node-checker-run.yml`（`workflow_dispatch`，私有仓库），在 GitHub Runner 上从 `main`（= 本次审计提交 `c60ea9a`，`src/` 完全相同）编译 Linux 版并运行，订阅链接通过 `subscription_url` 输入传入。
- **运行记录**：run `46411386189`，2026-11-30 11:39:54 → 11:41:40 UTC，全部步骤成功；结果发布在 issue #8（含 CSV 全文与日志尾部 60 行）。Artifact（完整 `checker.log` + `output/`）因 GitHub 结果存储域不在白名单，沙箱内无法下载，以下分析基于 issue 中的 CSV 与日志。
- **配置**：仓库默认 `config.yaml`（9 个检测器、并发 12/4、`ping_count=30`、`download_mb=20`），未做任何改动。

### 7.1 结果概览

| 项目 | 实测 |
|---|---|
| 输入节点 / 输出行数 | 36 / 36（严格 1:1，CSV 顺序 = 订阅顺序；控制台按完成顺序打印） |
| 可用 / 不可用 | 35 / 1 |
| 协议 | 35 × vless，1 × hysteria2 |
| CSV 列数 | 16（与 README「默认 16 列」一致） |
| 输出文件名 | `twj9slcji9aulpfk.yun7.de.csv`（只含域名，路径 token 未泄露；控制台来源标签显示 `https://…/[已隐藏]`） |
| 耗时 | 整个 job 约 1 分 46 秒（含编译、36 节点 × 延迟 + 落地 + 9 项解锁 + 20 MB 测速） |
| 带宽 | 2.68 ～ 21.24 MB/s，中位数 5.42（cf 加速节点 ≈ 21 MB/s，P95 ≈ 72 ms） |
| 地区 | HK 8、US 8、SG 6、DE 3、JP 3、TW 3、GB 2、PH 2、死节点 1 |
| IP 归属 | 原生 20 / 广播 15；接入用途：机房 29、企业 6；标签：「代理」6、「代理/高危滥用」3（均为日本出口） |
| 失败节点 | `日本樱花10gbps🌸hy2`（hysteria2）：`CRYPTO_ERROR 0x12a (local): certificate fingerprints do not match` → 自动重测 1 次后仍失败，按设计保留该行，所有解锁列为 `-` |

订阅中有 6 个「剩余流量 / 套餐到期 / 官网地址」类信息节点，按 README 约定原样保留并真实探测（它们都指向可用的 HK 入口）。

### 7.2 实测确认正确的审计结论

- **1:1 保序、死节点填 `-`、文件名只取域名、16 列表头、信息节点保留、自动重测与 `↻重测` 标记**：全部与代码和 README 一致。
- **L-19（控制台对齐）**：日志里 CJK 节点名经 `%-24s` 字节填充后列明显错位（`【6x】透传专线|台湾              (vless   )` 与 `【3x】中转|日本樱花🇯🇵            (vless   )` 不可对齐），纯显示问题但肉眼可见。
- **失败分类**：唯一死节点的原因是订阅侧 hysteria2 证书指纹 pin 与服务端证书不一致（不是工具解析错误——节点配置被原样交给 Mihomo，由 QUIC 层报出），`classifyRequestError` 未能归类（→ L-23）。
- **IP 归属三列**对「广播 IP」HK 节点、日本「代理/高危滥用」出口给出了有区分度的结果，与设计一致。

### 7.3 实测暴露的新问题（已补入 §2 / §3）

- **M-11**：35 个可用节点中 5 个的 ChatGPT 网页/安卓/iOS 三列互相矛盾（`× √ -`、`× √ ×`、`× × √`），全部是「广播 IP」的 HK 信息节点；三个检测器各用不同地区来源，且从同一 IP 并发请求 OpenAI。
- **M-12**：Netflix 列在 **全部英国（2）与台湾（3）节点** 上为 `-`，其余地区全部确定（30 `√`，0 `×`）——两个固定片目 ID 在这些市场没有给出可用证据。
- **M-1 的实证**：Gemini 列 4 个 `×` 恰好是 4 个新加坡「中转/透传」节点，而同区 `cf加速|中转新加坡01` 为 `√`。Gemini 在新加坡正式运营，`×` 更可能来自 Google 对数据中心 IP 的 403/429/跳转登录页（`detectGemini` 对 `code != 200` 与「200 但无地区标记」都返回 `fmtLocked()`），而非真实锁区。按 README 语义应显示 `-`。要完全坐实需看 `-debug` 的 unlock trace（Artifact 在沙箱内不可得）。
- **L-23 / L-24**：错误分类缺 QUIC/证书指纹模式；控制台把公开探测 URL 的路径也脱敏成 `[已隐藏]`。

### 7.4 本次实测未能覆盖的审计项

M-2（子协程 panic，本次无 panic）、M-3（采样中途断连，本次无此类节点）、M-4（`run.bat` 拖拽，Linux Runner 不适用）、M-5～M-10（测试封闭性、Transport 泄漏、provider 顺序、仓库卫生、依赖版本）——这些是代码/仓库层面的问题，与运行结果无关，结论不变。

---

## 8. 建议的处理顺序

1. **M-1**（统一非 200 → `-`）：影响面最大、改动机械，一处辅助函数 + 补测试；§7 实测的新加坡 Gemini「×」是直接证据。
1b. **M-11**（OpenAI 地区只解析一次 + 按厂商串行化）、**M-12**（更换 Netflix 片目 ID）：直接影响默认 9 列中 4 列的可信度。
2. **M-2 / M-3**（worker recover、连续失败提前退出）：健壮性，各约 10 行。
3. **M-4**（`run.bat` yaml 判定）+ **L-7**（空来源不算失败）：直接影响双击用户。
4. **M-8 / M-9**（二进制出库、ZIP 工作流防覆盖）：仓库卫生，越早做历史越干净。
5. **M-5**（测试去公网）+ CI 加 `-race` 与 `govulncheck`；随后 **M-10** 升级 `x/net`/`x/crypto`。
6. 其余 L 级按顺手程度处理；L-1～L-6 的注释/文案建议随下一次相关改动一并修正；L-23/L-24 随下一次触碰 `classifyRequestError` / `redact` 时顺手改。

在有 Go 1.27 的环境中建议额外执行一次：
```powershell
cd src
go vet ./...
go test -race -count=1 ./...
govulncheck ./...
go build -trimpath -ldflags="-s -w" -o ..\node-checker-windows-amd64.exe .   # 与仓库内 exe 做 hash 比对，确认发布物与源码一致
```

---

*报告由逐文件人工审查 + 一次真实订阅跑测（GitHub Actions run 46411386189 / issue #8，私有仓库）生成；所有「位置」均为 `路径:行号`，对应提交 `c60ea9a`。订阅链接仅用于触发该次工作流，未写入仓库任何文件。*

## 9. 后续优化与再次实测（2026-11-30）

本节记录对本报告的部分修复，并不表示全部审计项已关闭：

- M-2：节点检测和平台检测增加 panic 隔离；节点仍保留失败行，启用崩溃日志时记录节点检测堆栈。平台 panic 转为检测错误。
- M-3：延迟采样无论之前是否成功，连续三次失败后停止，并在成功后重置计数。
- M-4：拖入 `config.yaml` / `config.yml` 作为配置，其他 YAML 作为节点文件；任意名称的配置可用命令行 `-c` 指定。
- M-6/M-7：订阅请求结束后关闭空闲连接；provider 解析顺序固定为名称排序。
- M-8：ZIP 自动解包不覆盖已存在文件，保留其他已有安全检查。此措施不等于对所有上传内容进行安全审查。
- M-1（部分）：B站请求、YouTube、YouTube CDN、Google Play、Gemini 的部分非成功 HTTP 响应改为未知而非直接判定锁区；其他检测器尚需逐个复核。
- L-12/L-15/L-23：连接拒绝不再按瞬态错误重试；Cloudflare 测速链接调整字节数时保留其他参数和片段；证书指纹及 QUIC 失败增加分类。
- 校正文档/代理环境提示，增加相关单元回归测试，并为 CI 保留失败诊断。版本更新为 v1.4.3。

GitHub Actions Go CI 运行 **46414826793**：gofmt、`go test ./...`、`go vet ./...` 和 Windows amd64 交叉编译均通过。订阅复测运行 **46414826730**（结果 issue #12）：读取 36 个节点、导出 36 行，其中 35 个可用、1 个不可用；不可用的 `日本樱花10gbps🌸hy2` 仍为 TLS 证书指纹不匹配，现已归类为证书/握手失败。可用节点测速约 0.92–29.61 MB/s，中位数 6.04 MB/s；这是该时点 GitHub Runner 环境下的结果，不代表其他网络或后续时刻。Netflix 仍有 6 行未知（其中一行为不可用节点），不应解读成锁区或已验证播放。

仍待处理：其余平台误判、ChatGPT 多端地区证据不一致、Netflix 固定影片证据不足、依赖升级及其他未列为已修复的审计项。本次没有修复该 Hysteria2 节点的服务端证书或订阅配置，不能据此宣称所有节点均正常。
