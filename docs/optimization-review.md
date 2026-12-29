# node-checker 优化评审（实测校准版）

- 日期：2026-12-29
- 上一版：同日早间的纯静态评审（已被本版取代）
- 本轮实测环境：GitHub Actions `ubuntu-latest`（4 vCPU）、`go1.27.5 linux/amd64`、模块缓存命中
- 实测手段：
  1. `go-ci.yml` 的 `remote` 入口（`workflow_dispatch`）跑 3 次：矩阵 + 阶段分析、`go test`/`-race` 计时、`redact` 微基准；
  2. `scripts/verify-matrix.sh` + `scripts/verify-matrix.yaml` 的 5 条**真实公开订阅**（v2free / shaoyouvip / cfmem / clashstair / jichangx），32 并发、单节点预算 60s、关闭测速；
  3. 直接解析运行产物：218 份 node-traces（stage 耗时、kernel 日志、unlock 行）、5 份 CSV（23,788 个待脱敏字符串）。
- 本轮没有改产品代码。实验用的临时 benchmark/测试文件在运行内创建并删除，未进仓库。

---

## 1. 一句话结论

真实跑完 218 个节点后，**原报告"性能有大量低垂果实"的判断要打折，"结构冗余"的判断要保持**，并且实测暴露了两个静态阅读看不见的问题：**矩阵脚本自己的统计口径是错的**、**多数单飞（singleflight）的等待通道永远不可能有等待者**。按"奥卡姆、非必要不增实体"，建议把方案从 13 项收缩到 6 项，其中 3 项是删代码。

---

## 2. 实测数据

### 2.1 构建与测试

| 项目 | 实测 |
| --- | --- |
| `go build ./...`（模块缓存命中） | 64.1s |
| `go test ./... -count=1` | 119.9s（tester 46.0s、unlock 33.5s、parser 4.1s，其余 <0.4s） |
| `go test -race ./... -count=1` | 153.6s（tester 47.4s、unlock 42.5s） |
| race 相对 plain 的增量 | +33.7s（race 同样执行全部用例） |

### 2.2 真实订阅矩阵（5 条公开订阅、218 节点、32 并发、无测速、预算 60s）

| 指标 | 结果 |
| --- | --- |
| 解析/导出行数 | 218 行 / 5 份 CSV，1:1，16 列 |
| 存活 | 123（56%） |
| 不可达 | 95：认证失败 24 / 提前关闭 19 / 超时 15~16 / DNS 9 / 其余 27~28（TLS 6、拒绝 6、IPv6 禁用 6…） |
| 自动重测 | 65~66 次，**转活 0 次** |
| 相同配置复用 | 37 行 |
| 单次墙钟（程序自报，含预检） | 50.8s / 62.6s |
| 各来源存活率 | shaoyouvip 100%、cfmem 67%、clashstair 50%、jichangx 30%、v2free 25% |
| 相同配置多次运行的墙钟 | 61s / 83s / 98s / 84s / 100s → **网络波动 > 任何代码级优化**，不要用单次墙钟下结论 |

### 2.3 阶段耗时（218 个节点的 stage 累加，来自 node-traces）

| 阶段 | 累计节点时间 | 占比 |
| --- | --- | --- |
| 阶段1 延迟采样（TTFB + P95 采样） | 913~925s | ~65% |
| 阶段3 流媒体 / AI 解锁 | 407~429s | ~30% |
| 阶段2 落地 IP / 地区 | 66~77s | ~5% |
| 单次尝试（153 个节点） | 3.89s/节点 | — |
| 两次尝试（65 个节点） | 5.07s/节点 | 重测多花 77s 节点时间 |

### 2.4 `-debug` 的代价

| 指标 | 实测 |
| --- | --- |
| 218 个节点产生的日志 | 2.2 MB，218 份 trace，13,421 行内核日志，920 行 unlock 记录 |
| 内核日志密度 | 平均 62 行/trace（噪声过滤后） |
| 对墙钟的影响 | 无法从多次运行中分辨（网络波动 ±30%） |

### 2.5 脱敏（`redact.Text`）的真实成本

| 场景 | 耗时 |
| --- | --- |
| 100 字符内核日志行 | **58µs**，33 次分配 |
| 22 字符 CSV 单元格（节点名） | 13.5µs |
| 550 字符长行 | 272µs |
| 其中 `structuredSecrets` | 25.5µs（44%） |
| 其中 `secrets` | 9.9µs（17%） |
| `headerSecrets` / `bareUser*` / `urls` | 4.3 / 2.9 / 2.6µs |

按真实负载折算：13,421 行内核日志 × 58µs ≈ **0.8s CPU**，加上 stage/unlock/CSV 共 23,788 次调用 ≈ **1.5s CPU**——对一轮 ~50s 的运行是 **1%~3%**，不是瓶颈；对 5,000 节点级订阅才会到秒级。

---

## 3. 我的看法哪里变了

### 3.1 撤回：原 P0-3「Text 快速路径」方案（**实测证明原方案无效**）

原方案错在两处：

1. **判据无效**：我提议"字符串不含 `:`/`=`/`@`/`/`/`-` 就跳过"。但内核日志行几乎必含 `=` 或 `:`，`-` 出现在节点名里也很常见 → 快速路径对**最贵的调用路径永远不生效**；
2. **收益高估**：即便完全跳过，整轮也只省 ~1~3%。

**实测出来的正确修法**：给每条正则加"必要条件"门（不新增抽象，只提前排除不可能的输入）：

```go
if strings.Contains(s, "-----BEGIN") { privateKeyBlocks / privateKeyTails }
if strings.Contains(s, "://")        { urls }
if kw(low)                           { headerSecrets, structuredSecrets, secrets }
if strings.Contains(low, "bearer")   { bearerSecrets }
if strings.ContainsRune(s, '@')      { bareUserInfo, bareUserHost }
if strings.ContainsRune(s, '-')      { bareUUIDs }
```

在**真实语料 23,788 条（内核日志 + stage 详情 + 解锁证据 + CSV 全部单元格）上验证**：

| | 现状 | 加必要门后 | 变化 |
| --- | --- | --- | --- |
| 处理 23,788 条 | 623.9ms | 170.9ms | **3.65×** |
| 分配次数 | 717,288 | 94,622 | **-87%** |
| 分配字节 | 33.3MB | 5.8MB | **-82%** |
| 输出差异 | — | **0 条** | 逐字节相同 |

结论：**值得做，但定位是"删掉无用功 + 少 87% 分配"，不是"让程序变快 3 倍"**。优先级 P2，顺手做，别为它单开一轮。

### 3.2 收紧：单飞（singleflight）不是 5 份，而是 **4 份纯摆设 + 1 份真需要**

按生产调用点统计（非测试）：

| 函数 | 生产调用点 | pending 通道会有等待者吗 |
| --- | --- | --- |
| `probeChatGPTRegion` | 1 处（`core_ai.go:138`） | **不会** |
| `probeChatGPTWeb` | 1 处（`core_ai.go:318`） | **不会** |
| `getGoogleCountryEvidence` | 1 处（`core_ai.go:1218`，Gemini） | **不会** |
| `getOrFetchIPProfileWithRetries` | 1 处（`registry.go:659`）+ 7 个 ip_* 检测器（同一线程） | **不会** |
| `getChatGPTTrace` | 2 处（`core_ai.go:173`、`:1211`，ChatGPT 与 Gemini 并发） | 会 |

前 4 处的 `pending chan struct{}` + 等待循环 + `close(pending)` 是**永远走不到的分支**，但带来了 8 个结构体字段、4 份"漏写 close 就卡住"的约定。

建议：**删掉这 4 处的 pending 机制，只保留 `sync.Mutex` + 值缓存**（线程安全不变，第二次调用直接命中缓存）；`getChatGPTTrace` 二选一：保留现有单飞，或直接允许重复请求（一个 16KB 的 `/cdn-cgi/trace` GET，无需去重）。净减约 100 行、-8 字段，**不引入泛型 `onceValue[T]`**，符合奥卡姆。

### 3.3 新增：`verify-matrix.sh` 的统计结果是错的（实测，且影响每次评审）

第 1 次运行的原样输出：

```
协议分布：trojan:1 D.C._01:1 D.C._02:1 vless:11 ...
```

`D.C._01` 不是协议——节点名 `美国_Washington,D.C._01` 里的逗号让 `awk -F,` 的列整体错位。同一个脚本里"存活"也有三套口径：

| 口径 | 数值 |
| --- | --- |
| 脚本（`TTFB>0`） | 121 / 119 |
| 程序 `[汇总]` | 123 |

也就是说：**这个项目的验收脚本会稳定给出错误的分来源协议分布与存活数**，而它正是每次改动后"看一眼有没有退化"的依据。

修法（净删代码）：删掉 20 行 awk，改用 Python 的 `csv` 模块（`scripts/` 本来就是 Python 生态，`test_*.py` 已存在），总存活直接引用程序的 `[汇总]` 行，分来源存活明确写成"TTFB>0 或任一解锁列 √"。

### 3.4 量化后的重测策略（原报告的"猜测"变成数字）

- 65 次重测，**0 次转活**；
- 被重测节点的阶段1 平均 5.07s，未重测节点 3.89s → 重测在这批真实节点上多花 **77s 节点时间**（≈总节点时间的 5.5%，折算墙钟约 2~3s）；
- 现在的 `isNonRetryableDeadError` 只排除 parse/budget/cancelled/认证/IPv6；DNS、TLS、拒绝、提前关闭都会重测。

建议（口径变了再改不迟）：把 `retry_dead` 限定在真正的瞬态错误（超时、连接重置、提前关闭），DNS 无结果 / 拒绝 / 握手失败不重测。收益小、风险低；**不要**直接关掉 `retry_zero_speed`——本轮矩阵关闭了测速，没有它的数据。

### 3.5 确认：CI 把整套用例跑了两遍（实测 120s + 154s）

`go test ./...` 与 `go test -race ./...` 都会执行全部用例；plain 的 119.9s 是纯重复（race 只多 33.7s）。建议只保留 `-race`（或 plain 只跑 `config/redact/exporter/validate` 这类快包），并显式 `-timeout 10m`。省约 2 分钟，且不影响任何覆盖。

### 3.6 撤回（奥卡姆）：上一版里"增加实体"的 5 条

| 撤回项 | 理由 |
| --- | --- |
| 新增 staticcheck workflow | `go vet` 已在 CI；新工具 + 新 workflow + issue 模板 = 三份新实体，收益未验证 |
| 新增 `.github/dependabot.yml` | `govulncheck` 每周扫已覆盖"能不能跑"；本轮同提交重跑 govulncheck **通过**（12-28 的失败未能复现），没有证据要求加依赖机器人 |
| 新增 `redaction_vectors.json` + 两侧测试 | 为一个"理论上的漂移"引入共享数据文件；真实语料差分测试（3.1）已经能覆盖 Go 侧 |
| 新增 `check_test_naming.py` | 命名是审美问题，加守卫脚本不解决任何运行时问题 |
| 批量拆分 6 个巨型文件 | 一次新增 15+ 文件，review 面更大；改为"改到哪个文件就在那儿顺手拆一块" |
| `main()` 拆分 | 保留为 P2 可读性事项，不单独立项 |

另外，上一版"默认值三处字面量"仍然成立，但实现方式改为 **`Normalize()` 直接复用 `DefaultConfig()` 的字段**，不新增 12 个常量。

---

## 4. 现在的清单（6 项，按方向分类）

| # | 方向 | 改动 | 实测依据 | 预期 | 风险 |
| --- | --- | --- | --- | --- | --- |
| 1 | **更准** | `verify-matrix.sh` 摘要用 `csv` 模块，存活口径统一 | 真实输出出现 `D.C._01:1`；121/119 vs 123 | 验收数据可信 | 极低 |
| 2 | **更简洁** | 删 4 处不可达的 pending 单飞（保留 mutex+缓存） | 4 个函数各 1 个生产调用点 | -100 行、-8 字段 | 低（需并发用例） |
| 3 | **更高效** | CI 去掉重复的 plain `go test` | 119.9s vs 153.6s | -2 分钟/次 | 极低 |
| 4 | **更高效** | `redact` 每条正则加必要条件门 | 23,788 条真实语料 0 差异、3.65×、分配 -87% | 大订阅/-debug 下省秒级 | 低（差分测试兜底） |
| 5 | **更高效** | `retry_dead` 只对瞬态错误生效 | 65 次重测 0 转活，多花 77s 节点时间 | -5% 节点时间 | 低 |
| 6 | **更简洁** | `Normalize()` 复用 `DefaultConfig()` 的字段 | 12 处字面量与默认值重复 | 防漂移，-12 处字面量 | 极低 |

排序即建议执行顺序；1、3、6 可以合并成一个小 PR（~30 行），2 单独一个（约 100 行），4 单独一个（~40 行 + 差分测试），5 单独一个（~10 行）。

---

## 5. 未覆盖 / 存疑（下一轮该测什么）

1. **下载测速路径完全没测**：矩阵默认 `-no-speed`。带宽计算、`download_mb` 预算、`retry_zero_speed`、`total_speed_limit_mib_s` 都没有实测数据。这是当前最大盲区。
2. **Windows 真实运行没测**：CI 的 Windows job 只跑 `exporter/validate/debuglog` 三个包的单测；`logs` 目录 ACL、控制台颜色、CSV 在 Excel 里的实际打开效果仍靠人肉验证。
3. **govulncheck 12-28 的失败无法复现**：今天对同一提交重跑通过，可能是漏洞库或网络瞬时问题，不建议据此改依赖。
4. **墙钟不可作为优化指标**：同一配置重复运行 61~100s，波动来自远端节点；判断优化要看 trace 里的 stage 累计时间与 benchmark，而不是"这轮跑了多少秒"。

---

## 6. 复现方式

```bash
# 1) 真实订阅矩阵 + 阶段分析（约 5 分钟，含构建）
gh workflow run go-ci.yml --ref <branch> -f extra_command="$(cat <脚本>)"

# 2) 只跑测试与计时
cd src && /usr/bin/time -f '%e' go test ./... -count=1
cd src && /usr/bin/time -f '%e' go test -race ./... -count=1

# 3) 本地矩阵（需要 Go 与网络）
NC_DEBUG=1 NC_SPEED=0 NC_CONCURRENT=32 NC_NODE_TIMEOUT=60 bash scripts/verify-matrix.sh /tmp/mx
```

> 本轮实验产生的 4 条 `REMOTE_EXEC_RESULT` Issue 已删除，未在仓库留下临时文件。
