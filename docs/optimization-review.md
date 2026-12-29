# node-checker 全项目优化评审

- 评审日期：2026-12-29
- 评审范围：`src/`（35 个非测试文件、23,262 行）、`scripts/`（2,876 行）、`.github/workflows/`（1,259 行）、`config.yaml`、`docs/`
- 约束：**只做"同等功能"的优化**（性能 / 可维护性 / 可靠性 / 构建与测试效率），不新增任何用户可见功能、不改 CSV 口径、不改判定规则。
- 方法：静态通读 + 全仓检索（函数长度、重复实现、错误忽略、测试形态、CI 结构）。本机没有 Go 工具链，**本轮没有改任何代码**；下文每条建议都标注了可在 Actions 上执行的定向验证命令（见 `docs/arena-loop.md`）。

---

## 1. 项目画像

| 维度 | 现状 |
| --- | --- |
| 生产代码 | 23,262 行 / 35 个文件 / 13 个包 |
| 测试代码 | 23,587 行 / 157 个文件 / 589 个 `Test*` |
| 生产代码最重的包 | `unlock` 8,588 行、`parser` 6,465 行、`tester` 2,409 行 |
| 单文件最大 | `unlock/ip_quality.go` 2,640、`parser/loader.go` 2,365、`tester/tester.go` 2,409、`unlock/core_ai.go` 1,953、`unlock/media_disney.go` 1,837、`parser/convert.go` 1,778 |
| 最长函数 | `buildIPProfileWithRetries` 516 行、`testSingleNodeAttempt` 455 行、`main()` 420 行、`convertSingBoxOutboundsAt` 418 行 |
| 测试形态 | 76/157 个文件、237/589 个用例以 `batchN_*` / `pN_test` / `fixed_baseline_*` / `*_regression` 命名；36 处 `time.Sleep`；全仓仅 1 处 `t.Parallel()` |
| CI | `go-ci.yml` 5 个 job：compile(vet) → test / python-tests / windows-exporter / remote；`go test` 与 `go test -race` 各跑一遍完整套件；无 `concurrency` 取消、无 lint job |
| 依赖 | 直接依赖 11 个、间接 130+（Mihomo 全量）；`govulncheck` 每周复扫，无 Dependabot |

**结论三句话**

1. 运行时热路径已经过至少 9 轮定点优化（`batch1`~`batch9`、`fixed_baseline_*` 回归测试即历史），**没有明显"低垂果实"**；剩余性能收益集中在两个真实热点：**脱敏（redact）**和**内核日志采集**。
2. 当前最大成本在**结构性可维护性**：巨型文件、以"哪次评审修的"命名的测试、CI 重复执行整套用例、默认值/阈值散落三处。
3. 建议分 3 批落地，全部是行为等价改动，可用现有 Arena→Actions 闭环验证。

---

## 2. 优化点总表

| 编号 | 优先级 | 主题 | 主要文件 | 收益 | 风险 |
| --- | --- | --- | --- | --- | --- |
| P0-1 | P0 | 默认值/阈值单一真源 | `config.go`、`validate.go` | 消除漂移 | 极低 |
| P0-2 | P0 | 单飞（singleflight）收敛为通用实现 | `registry.go`、`core_ai.go`、`ip_quality.go` | 减 ~200 行、消阻塞风险 | 低 |
| P0-3 | P0 | `redact.Text` 快速路径 + 内核日志去重 | `redact.go`、`kernellog.go` | `-debug` 下 CPU 明显下降 | 中（需差分测试） |
| P0-4 | P0 | 删除仅测试使用的生产包装/死参数 | `tester.go`、`ip_quality.go`、`convert_extra.go` | 少一条"第二入口" | 极低 |
| P0-5 | P0 | `main()` 拆分 | `main.go` | 可读/可测 | 低 |
| P1-1 | P1 | 巨型文件按职责拆分 | 6 个大文件 | 认知负担、冲突面 | 低（纯搬移） |
| P1-2 | P1 | 测试命名与去重、启用并行 | 76 个批次命名文件 | 新人可定位、跑得更快 | 中 |
| P1-3 | P1 | CI 去重与提速 | `go-ci.yml` | 省一半 go test 时长 | 低 |
| P1-4 | P1 | 脱敏策略 Go/Python 一致性护栏 | `redact.go`、`arena_loop.py` | 防两侧漏检 | 低 |
| P1-5 | P1 | 文档口径自动化 | `README.md`、`docs/config.md` | 防"16 列"之类漂移 | 低 |
| P2-1 | P2 | 静态检查（staticcheck） | CI | 拦住死代码/无效赋值 | 低 |
| P2-2 | P2 | Dependabot | `.github/` | 依赖更新有节奏 | 低 |
| P2-3 | P2 | `scripts/` 重复工具函数合并 | `remote.py`、`arena_loop.py` | 减重复 | 低 |

> 工作量口径：S ≤ 半天、M ≈ 1~2 天、L ≥ 3 天（含评审与回归）。

---

## 3. P0（先做，低风险高收益）

### P0-1 配置默认值的"单一真源"（S）

**证据**

- `src/internal/config/config.go:172` `DefaultConfig()` 给出完整默认值；
- `src/internal/config/config.go:335` 起 `Normalize()` 用**字面量**重复了同一批默认值：`Concurrent = 12`(337)、`SpeedConcurrent = 4`(340)、`SubTimeoutSec = 25`(347)、`PingCount = 30`(363)、`TimeoutMS = 5000`(366)、`DownloadMB = 20`(369)、`TimeoutSec = 10`(372)、`Streams = 1`(375)、`Unlock.Concurrent = 8`(378)、`Unlock.TimeoutSec = 10`(381)、`MaxAttempts = 2`(409)、`DebugLogMaxPerNode = 200`(418)；
- `TestBundledConfigMatchesDefaults`（`config_test.go:62`）只比对 **config.yaml ↔ DefaultConfig**，`Normalize` 的这 12 个字面量完全不受守护。

**问题**：把"默认并发 12"改成 16 时，只要忘了改 `Normalize`，**空配置/半份配置**就会拿到 12，而随包 `config.yaml` 拿到 16 —— 这正是现有测试覆盖不到的那一半输入。

**建议**：在 `config` 包内定义一组未导出的常量（如 `defaultConcurrent = 12`），`DefaultConfig()` 与 `Normalize()` 都引用它们；补一个 `TestNormalizeDefaultsMatchDefaultConfig`：只比较 `Normalize` 会**填充**的那些标量字段（并发、超时、采样次数、重试次数等）与 `DefaultConfig()` 是否一致；列表字段（`FallbackURLs` 等）与 `Enabled` 这类"零值即合法关"的开关不参与比较。

**验证**：`go test ./internal/config -run 'TestBundledConfigMatchesDefaults|TestNormalizeDefaultsMatchDefaultConfig' -count=1`

---

### P0-2 五份手写单飞（singleflight）收敛为一个通用实现（M）

**证据**：同一套"成功才缓存 + 失败不留 pending + 等待者按 ctx 退出"的逻辑被手写了 5 遍：

| 位置 | 函数 |
| --- | --- |
| `unlock/registry.go:403` | `getGoogleCountryEvidence` |
| `unlock/registry.go:493` | `getChatGPTTrace` |
| `unlock/core_ai.go:153` | `probeChatGPTRegion` |
| `unlock/core_ai.go:521` | `probeChatGPTWeb` |
| `unlock/ip_quality.go:469` | `getOrFetchIPProfileWithRetries` |

每个 `SharedEnv` 因此背上 5 组 `xxxMu sync.Mutex` + `xxxPending chan struct{}` 字段（`registry.go:326-355`），每份实现都要自己保证 `pending = nil; close(pending)` 成对出现。

**问题**：

1. 单点漏写 `close(pending)` 或漏写 `= nil`，就会让**同节点其他平台**一直等到各自 `unlock.timeout_sec` 到期（`detectWithRetry` 每次都新建 ctx，所以表现为"这一节点所有平台都超时"，最难排查）；
2. 5 份实现已经出现细微差异（有的缓存"有效值"，有的缓存"有结果"，有的把 ctx 错误也写回），后续改动极易只改到其中 2~3 份；
3. 包里已有 `goSafe` / `goSafeSend`（`registry.go:1042`）专门解决"panic 后不回传"的问题，但这 5 处没有用上。

**建议**：抽一个 `type onceValue[T any]`（字段：`mu`、`pending chan struct{}`、`val T`、`ok bool`），提供 `Do(ctx, fn) (T, error)`：入口拿锁 → 已缓存直接返回 → 有 pending 则等待/`ctx.Done` → 自己当 leader，**用 `defer` 统一 `pending = nil; close(pending)`**（panic 时也必定释放）。5 个调用点各自只保留"怎么取、成功判据是什么"。

**收益**：`unlock` 包净减约 150~200 行重复控制流；把"必定释放 pending"从 5 处约定变成 1 处编译期保证。

**风险**：单飞语义敏感（不能缓存失败、不能被取消的 follower 影响 leader）。落地时**先**用现有回归测试跑一遍（`go test ./internal/unlock -count=1`，含 `batch1/fixed_baseline/p2` 等），再加 1 个针对性用例：leader panic / leader ctx 取消后，follower 必须能重新发起而不是永久等待。

---

### P0-3 脱敏热路径：快速路径 + 内核日志去重（M）

**证据**

- `src/internal/redact/redact.go:141` `Text()` 每次调用都固定跑 **11 条正则 + 1 个 `strings.Replacer`**（`:12-22` 的定义），无论输入里有没有可疑内容；
- `src/internal/kernellog/kernellog.go:62` 对**每条保留的内核日志**调用 `redact.Text(raw)`；
- 而内核日志是 `log.Subscribe()` 的全局流，**每个并发子任务各订阅一次**（`kernellog.go:45`，`tester.go:1080` 每次尝试一次）。即：N 个并发节点 × 同一批全局日志行 × 11 条正则，**同一行被脱敏 N 次**；
- 另外 `debuglog.WriteNodeTrace`（`debuglog.go:458` 起）还会对链路里的每个 stage/unlock 字段再跑一遍 `redact.Text`。

**问题**：`-debug`（内核日志 + 逐节点链路全开）是本项目最重的诊断模式，而它的 CPU 成本里有一块是**纯粹重复的脱敏**，随节点数线性放大，且与网络无关，纯属浪费。

**建议**（两步，可分开上）：

1. **快速路径**：11 条正则里有 10 条的命中必然包含 `:`、`=`、`@`、`/`、`-` 之一，所以 `Text()` 可先做一次廉价判断：**若输入不含这 5 个字符，就跳过这 10 条正则**（`bearer <token>` 是唯一例外，需额外用大小写不敏感的 `"bearer"` 子串判断兜住）；订阅掩码用的 `strings.Replacer` 仍然照常执行（它本身就是一次线性扫描，且键可能是纯字母数字）。要保证等价性，补一个**差分测试**：对 `testdata` 里的真实日志样本 + 随机字节串（fuzz），断言"快速路径结果 == 全量路径结果"。
2. **内核日志去重**：在 `kernellog` 里维护一个"最近若干行（原始行 → 已脱敏行）"的小 LRU（同一行在同一毫秒内被多个订阅者拿到是常态），命中即复用；或把脱敏上移到共享的订阅分发层，让每个物理日志行只脱敏一次。

**收益**：`-debug` 下可观测的 CPU 下降（预估 5~20%，取决于并发节点数与日志量）；前一步对普通运行的控制台/CSV 路径同样有效（`safeCSVText` 每个单元格都调 `Text`）。

**风险**：脱敏漏检属于安全相关问题，不接受"看起来差不多"。必须：差分测试 + 保留现有全部脱敏回归用例 + 明确"快速路径只做跳过、不改写"。

**验证**：`go test ./internal/redact ./internal/kernellog ./internal/debuglog -count=1`；再加 `-race` 跑一次全量。

---

### P0-4 清掉"只为测试存在"的生产入口与死参数（S）

**证据**

| 位置 | 情况 |
| --- | --- |
| `tester/tester.go:1350` `measureLatencySuite` | 生产路径已改为 `probeColdConnect` + `sampleKeepAliveRTT`，该函数**只被 4 个测试文件调用** |
| `unlock/ip_quality.go:1191` `isTransportAbortErr(ctx, err)` | 函数体里有一句 `_ = ctx`（`:1206`），参数完全未使用 |
| `parser/convert_extra.go:496` `parseECHParam` | 生产路径统一走 `parseECHParamChecked`（注释已写明），此包装**只被测试调用** |

**问题**：这类"第二入口"会让后来者以为生产有两条路径（尤其 `measureLatencySuite` 与真实顺序不一致时，测试通过 ≠ 生产顺序正确），也让静态检查噪声变大。

**建议**：把仅测试使用的包装移到对应 `_test.go`（或让测试直接调用底层函数）；`isTransportAbortErr` 去掉 `ctx` 参数并同步调用点。行为零变化。

**收益**：生产代码更"名副其实"；为 P2-1 的 staticcheck 铺路。

---

### P0-5 拆分 `main()`（M）

**证据**：`src/main.go:83` 的 `main()` 长 420 行，内部串了 8 段互不相同的职责：参数解析 → `-validate` 分支 → 配置加载 + 7 组边界校验（6 个 `if` + `speedTestRuntimeBoundsError`） → 脱敏登记 → 调试日志初始化 → 平台 ID 校验 → 解析订阅 → 预检 → 跑测 → 失败明细落盘 → 拆分导出 → 收尾日志。

**问题**：它是全项目**最难单测**的函数（现有测试只能通过 `os.Pipe` 抓 stdout 间接验证），任何一处改动都要通读 420 行确认前后依赖。

**建议**：按现有语义切成纯函数/小方法（不改行为、不改输出文案）：

```
main()            → 解析 → 分派
runValidate()     ← 现 -validate 分支（含 -online）
loadEffectiveConfig() ← 加载 + CLI 覆盖 + 7 组边界校验（返回 error 而不是 os.Exit）
runChecks(...)    ← 预检 + RunAll + 失败明细 + 导出
```

把 `os.Exit` 收敛到 `main` 一处，其余返回 `error`，即可对"边界校验失败"这类路径做表驱动测试（目前只能跑子进程）。

**风险**：纯搬移 + 改控制流，需保证退出码与文案逐字不变（现有 `main_*_test.go` 覆盖了大部分文案）。

---

## 4. P1（结构调整，收益大但不紧急）

### P1-1 巨型文件按职责拆文件（L，可分批）

包内拆文件**不改任何导出 API**，是最安全的"结构优化"：

| 现在 | 建议拆法（同包内） |
| --- | --- |
| `tester/tester.go` 2,409 | `runner.go`（RunAll/分组/并发）、`budget.go`（nodeBudget/重测）、`latency.go`、`speed.go`、`geo.go`、`trace.go` |
| `unlock/ip_quality.go` 2,640 | `profile.go`（抓取编排）、`profile_sources.go`（各数据源）、`profile_model.go`（评分模型）、`profile_cache.go`（冷却/缓存） |
| `unlock/registry.go` 1,075 | `registry.go`（注册表）+ `dispatch.go`（RunAllTraced/重试）+ `singleflight.go`（P0-2） |
| `parser/loader.go` 2,365 | `fetch.go`（网络/内网防护）、`detect.go`（格式识别）、`parse_lines.go`、`parse_yaml.go`、`providers.go` |
| `parser/convert.go` 1,778 + `convert_extra.go` 786 | 按协议拆：`convert_ssr.go`、`convert_vmess.go`、`convert_vless.go`、`convert_xray.go`、`convert_singbox.go` |
| `unlock/core_ai.go` 1,953 / `media_disney.go` 1,837 | 每个平台：`*_probe.go`（请求）+ `*_evaluate.go`（判定） |

**建议节奏**：一次只搬一个主题 + `gofmt` + `go build ./...`，用 `git mv` 保留历史；不要在同一次提交里改逻辑。

**收益**：单文件认知负担下降；review diff 从"整文件"缩小到"几百行"；多人并行时冲突面显著变小。

### P1-2 测试：命名、去重、并行（M~L）

**证据**

- 157 个测试文件、589 个 `Test*`、23,587 行；其中 **76 个文件 / 237 个用例 / 8,336 行**以历史批次命名（`batch1_audit_test.go`、`batch3_optimization_test.go`、`fixed_baseline_regression_test.go`、`p6_test.go`、`review_regression_test.go`…）；
- 36 处 `time.Sleep`（如 `tester/batch3_regression_test.go:193` 睡 800ms）；
- 全仓仅 **1** 处 `t.Parallel()`；无 `t.Setenv`，但存在 `os.Stdout` 替换（`batch1_audit_test.go`）与包级缓存/全局 resolver。

**问题**：文件名记录的是"哪次评审修的"，不是"测什么"——新人想知道"延迟预算有没有被测"必须 `grep` 内容；同时同一行为常在 3~4 个批次文件里各有一份近似用例。

**建议**

1. **命名约定**：新增测试一律 `<包>_<行为>_test.go`（例如 `tester_budget_test.go`），并在 CI 加一个 10 行的 `scripts/check_test_naming.py` 防止再新增 `batchN_*`；
2. **收敛**：把 76 个批次文件的用例按行为归并到行为文件（可分批做，先做 `tester`、`exporter`）；
3. **保留可追溯性**：新增 `docs/regressions.md`，用一张表把 `batchN / pN / fixed_baseline` 映射到"行为 + 当前所在文件"，删除文件不等于丢失历史；
4. **减少固定 sleep**：把"等 X 发生"的 `time.Sleep` 换成带超时的轮询辅助（`waitFor(t, timeout, cond)`），既快又稳；
5. **按包并行**：对纯函数/表驱动测试加 `t.Parallel()`（`parser`、`exporter`、`config` 优先），全局状态相关的包（`proxyclient`、`unlock` 的缓存）保持串行。

**收益**：本地/CI 反馈更快；回归定位从"翻 76 个文件"降到"看 1 个行为文件"。

**风险**：中等（要逐个包确认全局状态）。建议先只做"命名守卫 + 文档索引"两步，收敛放到后面独立批次。

### P1-3 CI 去重与提速（S~M）

**证据**（`.github/workflows/go-ci.yml`）

- `:158` `go test ./... -count=1`，`:162` `go test -race ./... -count=1` —— **完整套件跑两遍**，race 版本身就会执行全部用例；
- 无 `concurrency:` 段：同一分支连续 push 会并行跑多份完整 CI（浪费 runner，还可能重复往同一条 "Go CI failure" issue 追加评论）；
- `windows-exporter`（`:218`）只跑 `exporter / validate / debuglog` 三个包，`parser`、`tester` 的平台相关逻辑在 Windows 上没有测试覆盖（虽然已有 Windows 构建）；
- `compile` job 的 `go build` 与 `test` job 的 `Build Windows executable` 有部分重复（可接受，compile 是快速闸门）。

**建议**

1. 去掉 plain `go test`，只保留 `go test -race ./... -count=1`（或反之：plain 只跑 `./internal/...` 里的"快包"），并显式加 `-timeout 10m`；
2. 加 `concurrency: { group: ci-${{ github.ref }}, cancel-in-progress: true }`；
3. 把 `windows-exporter` 扩到 `./internal/parser ./internal/exporter ./internal/validate ./internal/debuglog -run 'Windows|Path|CSV'`（现有 Windows 专属用例名都含 `Windows`/`Path`/`CSV`，如 `TestWindowsCSVPathValidation`、`TestSplitWindowsReservedSource`；先用 `-run` 控范围，避免 Windows runner 变慢）。

**收益**：go test 墙钟大约减半；并发 push 不再互相堆叠。

**验证**：改动只影响 CI，用一次 `workflow_dispatch` 跑 `python-tests` + `test` 即可确认。

### P1-4 脱敏策略的一致性护栏（S）

**证据**：同一套"要脱敏什么"的规则存在两份独立实现：

- Go：`src/internal/redact/redact.go:12-22`（11 条正则 + 订阅掩码）；
- Python：`scripts/arena_loop.py:40-51`（`TASK_SECRET` / `TASK_STRUCTURED_SECRET` / `TASK_HEADER` / `TASK_UUID` / `TASK_USERINFO` … 共 12 条 `TASK_*` 正则，另有 ANSI 控制符过滤）。

两边都没有"同一输入必须得到同一结论"的测试。

**建议**：新建 `scripts/redaction_vectors.json`（输入 + 必须被抹掉的关键字），Go 侧加 `TestRedactionVectors`、Python 侧在 `test_arena_loop.py` 里读同一份文件。正则实现允许各自维护，但**样例必须双向通过**。

**收益**：任一侧新增/遗漏规则会立刻显性失败，而不是等到某次公开回传里泄露。

### P1-5 文档口径自动化（S）

**证据**：`README.md:29` 写死"默认会测 **10 项**（CSV 共 **16 列**）"；`docs/config.md` 里也有大量"默认 X 秒 / 默认 Y 次"的口径。目前只有 `config.yaml ↔ DefaultConfig` 有测试守护（`config_test.go:62`），**列数与平台数没有任何守护**。

**建议**：加一个测试，用 `unlock.AllPlatformDefs()` + `config.DefaultConfig()` 算出"默认平台数 / 默认列数"，再去读 `README.md` 断言对应句式；或把 README 这句话改成"见 `-list-platforms` 输出"。前者更稳，后者更省事。

**收益**：改默认平台列表时，文档不会静默过期。

---

## 5. P2（工具链与流程）

### P2-1 引入 staticcheck（S）

现状只有 `go vet`（`go-ci.yml:81`）。本项目已经出现过多类"静态检查一眼可见"的信号：未使用参数（`ip_quality.go:1206` 的 `_ = ctx`）、仅测试使用的生产函数（P0-4）、Go 1.22 之后多余的 `def := def`（`registry.go:618` 等）。

建议新增独立 workflow（不阻塞主 CI，失败写一条 issue，与 `govulncheck.yml` 同款式），先用 `staticcheck ./... -checks=all,-ST1000,-ST1003` 跑出基线，再按包逐步清零。**不要**一次性接入 golangci-lint 全量默认 linter，否则会淹没在风格噪声里。

### P2-2 Dependabot（S）

`go.mod` 直接依赖 11 个、间接 130+，目前只有每周 `govulncheck` 被动发现漏洞。建议加 `.github/dependabot.yml`：`gomod`（weekly，分组）、`github-actions`（weekly）、`pip`（monthly）。配合 `compile` 快速闸门，升级失败的反馈成本很低。

### P2-3 `scripts/` 内部重复（S~M）

- `scripts/remote.py` 与 `scripts/arena_loop.py` 各自实现了 `run/git/gh/repo_slug`、分支解析、`:run-id` 轮询；`remote.py` 更像 legacy（`arena_loop.py` 已是主入口）。
- `arena_loop.py` 单文件 1,055 行，混合了"脱敏""命令白名单""evidence 解析""GitHub API""CLI"。

建议：抽 `scripts/_gh.py`（`run/git/gh/repo_slug`）供两者复用；`arena_loop.py` 按职责拆成 `sanitize.py` / `evidence.py` / `ghops.py` / `cli.py`；在 `docs/arena-loop.md` 里明确 `remote.py` 的定位（legacy 或等价入口）。Python 测试（65 个）已存在，重构成败可即时验证（`python3 -m unittest discover -s scripts -p 'test_*.py'`）。

---

## 6. 明确"不建议做"的优化

记录在此，避免下一轮重复讨论：

1. **不要**去掉 `cloneUnlockResults`（`tester.go` 内）与 `RunAll.finish`（`tester.go:273` 起）的逐行复制。它是"1:1 输出 + 相同配置复用检测"的契约，去掉会引入共享 map 写入。
2. **不要**为了"省几次请求"合并 `detectLandingGeo` 与解锁探测的 HTTP 请求——两者对"同一响应内 IP 与地区必须同源"有硬约束（`tester.go:1867` 注释），合并会破坏这个判定前提。
3. **不要**把 `redact` 的 11 条正则换成第三方库或"通用 PII 引擎"：现有规则被大量回归测试逐条锁定，收益不抵风险。
4. **不要**删掉 `batch*` / `fixed_baseline*` 测试来"减少重复"——它们是真实回归的护栏；只做重命名/归并/索引。
5. **不要**给 `http.Client` 重新加硬编码 `Timeout`（`registry.go:375-378` 注释已解释为什么不能加），也不要给 `http.Transport` 加固定 `ResponseHeaderTimeout`，否则用户调大 `unlock.timeout_sec` 会被静默覆盖。
6. **暂不建议**为了减小二进制去裁剪 Mihomo 的间接依赖（tailscale/zerotier 等）：收益是体积，风险是协议覆盖回退，与"不新增功能"的目标也不冲突，优先级放到最后。

---

## 7. 建议的落地顺序（每批一个 PR / 一次定向验证）

| 批次 | 内容 | 预计改动量 | 验证命令（Actions） |
| --- | --- | --- | --- |
| Batch 10 | P0-1 常量收敛 + P0-4 删死代码/死参数 | ~150 行 | `go test ./internal/config ./internal/parser ./internal/tester -count=1` |
| Batch 11 | P0-2 单飞通用化 | ~250 行（净减 150） | `go test ./internal/unlock -count=1`（含 batch/fixed_baseline 回归）+ `-race` |
| Batch 12 | P0-3 脱敏快速路径 + 内核日志去重 | ~150 行 + 差分测试 | `go test ./internal/redact ./internal/kernellog ./internal/debuglog -count=1` |
| Batch 13 | P0-5 `main()` 拆分 | ~300 行（纯搬移） | `go test . -count=1` |
| Batch 14 | P1-3 CI 去重 + P1-5 文档口径测试 | ~40 行 | `workflow_dispatch`（compile + test + python-tests） |
| Batch 15+ | P1-1 文件拆分、P1-2 测试收敛（各自独立批次） | 大 | 每次 `go build ./... && gofmt -l` + 全量测试 |

每批完成后建议都跑一次 `python3 scripts/arena_loop.py scan`（`git diff --check`）与 `gofmt -l`，保持与 CI 同口径。

---

## 8. 附：本轮评审的高信号检索结果（可复现）

```bash
# 超长函数
python3 - <<'EOF'
import re,pathlib
for p in pathlib.Path('src').rglob('*.go'):
    if p.name.endswith('_test.go'): continue
    ls=p.read_text(errors='ignore').splitlines()
    st=[i for i,l in enumerate(ls) if l.startswith('func ')]
    for j,i in enumerate(st):
        e=st[j+1] if j+1<len(st) else len(ls)
        if e-i>150: print(e-i, p, i+1)
EOF

# 被忽略的错误 / 未使用参数
grep -rn "_ = ctx\|_ = domain" src --include=*.go | grep -v _test

# 测试形态
grep -rh "^func Test" src --include=*_test.go | wc -l          # 589
grep -rl "t.Parallel()" src --include=*_test.go | wc -l        # 1
grep -rc "time.Sleep" src --include=*_test.go | awk -F: '{s+=$2} END{print s}'  # 36

# CI 里两遍完整测试
grep -n "go test" .github/workflows/go-ci.yml                  # :158 / :162（含 -count=1）
```
