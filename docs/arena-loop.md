# Arena ↔ GitHub 验证闭环操作指南

项目最终目标：**输入订阅链接 → 解析节点 → 真实探测 → 导出正确的 CSV 结果**。验证闭环是：**Arena 扫描/写复现任务 → Actions 自动执行 → 结果回传 Arena → Arena 分析、修复并安排回归**。工具不会提交、推送、合并、打标签或发布 Release。

## 默认分工：本地轻跑，Actions 重跑，Arena 分析

| 环节 | 默认职责 |
| --- | --- |
| Arena 本地 | 读 diff、定位原因、运行最小定向测试；需要时复现未提交改动。默认不重复完整订阅探测。 |
| GitHub Actions | 运行耗时的完整订阅、真实网络探测、必要的 Windows/CI 回归；自动生成 CSV、日志与精简证据。 |
| Arena 回传分析 | 先读安全 Check；只在失败或证据不足时读取相关日志片段，再决定修复和下一轮同场景回归。 |

- **并行不等于重复**：本地可同时做轻量定位，Actions 做完整验证；不要默认在两边跑相同全套。只有怀疑环境差异，或本地依赖阻塞时，才用同一提交、同一命令和同一输入对照。
- **省 token 的重点是少读、少重复**：执行测试本身不等于消耗大量模型 token；反复轮询、读取完整日志/CSV、重复全套才贵。默认只读结构化汇总；失败时先取首个错误、必要上下文或末尾少量行。完整日志和 CSV 留在 artifact，按需定位，不默认贴进对话。
- **必须能定位证据**：记录 run ID、attempt、完整 commit SHA、命令/输入标识和退出码；凭据不能出现在公开输入或回传中。输入可用来源别名或脱敏标识，不必回传原始订阅 URL。
- **最终验收不只看 CI 绿灯**：应确认解析数量、输出行数、CSV 生成及表头/行数/脱敏；外部节点存活数会变化，不是稳定的回归断言。检测进程成功但 0 节点存活仍是有效证据；进程退出 0 却没有有效汇总，不能据此宣称成功。

## 1. 本地：扫描和验证

在仓库根目录执行：

```bash
python3 scripts/arena_loop.py scan
python3 scripts/arena_loop.py verify
```

- `scan` 只读：显示工作区状态、`git diff --stat`，并执行 `git diff --check`。
- `verify` 运行 Python 测试、`gofmt -l`、`go mod verify`、全部 Go 测试、race、vet 和临时目录构建。构建产物不会写入仓库。
- 如果当前环境没有 Go，可用 `python3 scripts/arena_loop.py verify --skip-go` 明确只跑 Python 和 diff；它不会声称 Go 已通过。
- 本地默认只做与当前问题有关的最小验证；`verify` 是需要完整本地检查时才用的显式命令，不是每次分析都必须跑。
- 复现问题时先保留失败证据；修复后用同一命令或同一输入重新验证。外部订阅会变化，公开节点存活数不是稳定的回归断言。

## 2. Arena → Actions：把问题和验证任务发出去

这才是代码问题的闭环入口：Arena 写出问题、复现命令和期望结果，交给已注册的 `Go CI` 工作流；Actions 执行后，通过 `Arena / verification` GitHub Check 回传退出码、SHA、任务标识和脱敏输出，Arena 再分析结果并决定下一步修改。新任务模式不创建 Issue，也不回传原始凭据。

```bash
python3 scripts/arena_loop.py task \
  --problem "复现：CSV 仍输出旧评分列" \
  --command "go test ./internal/exporter -run TestCSVRemovedScoreColumnsCannotBeExported -count=1" \
  --expected "旧评分列不出现，默认 CSV 仍为 16 列"
python3 scripts/arena_loop.py task-status --run-id 123456789
```

- 默认只验证干净且已推送的当前分支，避免把远程旧代码误当成本地修改。
- `--remote-only` 可明确只跑远程分支基线；即使本地有未提交改动也能做远程复现，但结果会标注“仅远程基线”，不能证明本地补丁。远程分支必须已包含本任务入口；尚未推送的新工作流不能用来验证当前工作区。
- 任务命令限制为 `go test/vet/build/mod verify`、`python3 -m unittest`、`python3 scripts/analyze_artifact.py --run-id <正整数>`、`git diff --check`、`gofmt -l`；不允许 shell 串联、重定向、命令替换、`-exec`/`-toolexec`/`-vettool`/`-overlay` 注入或凭据参数。Arena 模式直接执行已校验的参数，不经过 shell；Go 命令在 `src/` 执行，其余命令在仓库根目录执行。
- 问题描述、命令和输出都会脱敏；token、API key、密码、UUID、私钥不能写进公开 workflow input。节点 IP、协议等普通信息不受此限制。
- `task` 默认等待最多 60 分钟；超时后可用 `task-status --run-id` 继续取同一任务的 Check。不要反复手工轮询或把整份 Actions 日志贴进 Arena；先看 Check，只有失败或证据不足才取关键片段。

## 3. GitHub：节点实测

本地修改仍在工作区时，云端不会自动看到它。只有你明确批准提交、推送当前分支后，才运行：

```bash
python3 scripts/arena_loop.py cloud
```

工具会先核对：

1. 工作区是否干净；
2. 本地 HEAD 是否等于当前分支的 `origin` HEAD；
3. 新触发的 Actions run 是否具有本次唯一关联标识且 SHA 相同。

任一条件不满足会停止，不会用历史或并发运行冒充当前代码。`cloud` 默认关闭下载测速、诊断、Issue 发布和打包；不会传 `release_tag`。默认等待最多 100 分钟；可用 `--timeout` 调整。需要测速可加 `--speed`。公开与私人订阅一视同仁：不含凭据的 URL 可用 `--subscription-url`；含 token、API key、密码、UUID 等凭据，或路径疑似令牌的 URL，必须放仓库 Secret `SUBSCRIPTION_URL`，不能写入公开可见的 workflow input。未传 `--subscription-url` 时，公开或私有仓库都使用该 Secret。

## 4. 节点证据回传：不靠 Issue，也不依赖产物下载域名

`Node Checker Run` 会从 `checker.log` 提取结构化汇总，写入 `arena-evidence.json`，并创建或更新名为 `Arena / node-checker` 的 GitHub Check。它只包含：

- 解析节点数、输出行数、存活/不可达/重测、CSV 份数；
- 是否测速、测速失败数、固定失败类别、预算截断与可选 trace 数；
- run ID、attempt、commit SHA 和检测进程结论。

Check 不包含节点名、入口地址、订阅 URL、凭据或原始日志；它只回传这些汇总。节点名、协议、入口地址、落地 IP 等普通检测数据可以公开；token、API key、密码、UUID、私钥等凭据不能回传。原始节点分享链接也可能含凭据，不作为公开报告字段。检查结论与节点存活分开：检测流程成功但 0 个节点存活，仍是有效证据；检测进程退出 0 但没有有效汇总，则标为失败，不能据此判断节点可用性。

CSV、`checker.log` 仍按原工作流上传为 artifact；公开仓库的 artifact 可被仓库读者访问。公开与私人订阅使用同一脱敏规则；CSV 会隐藏嵌在名称等文本中的常见凭据，但保留节点协议、入口地址和落地 IP。安全 Check 通过 `api.github.com` 回读；它不创建 Issue，也不调用旧的 `scripts/remote.py` Issue 回传。旧的 Go CI 失败 Issue 逻辑未改，本工具不会触发它。

当前节点 Check 只回传上述汇总，不读取或校验 CSV 表头、逐行内容或 artifact SHA256；CSV 份数或 artifact 上传成功不能代替导出正确性。需要核验时，可在 Actions 远程任务中运行 `python3 scripts/analyze_artifact.py --run-id <正整数>`：它读取 `node-checker-result` 产物，只回传脱敏的表头、行数、BOM、行宽及汇总统计，并与安全证据对账；Arena 不需要读取完整 CSV。它不校验产物 SHA256；如需校验完整性，应另行核对 SHA256。

在 Actions 中分析指定运行（替换为实际 run ID）：

```bash
python3 scripts/arena_loop.py task \
  --problem "校验节点 CSV 导出" \
  --command "python3 scripts/analyze_artifact.py --run-id 123456789" \
  --expected "表头、行数、BOM、行宽与安全证据一致"
```

可读取指定运行的安全 Check：

```bash
python3 scripts/arena_loop.py status --run-id 50938639873
python3 scripts/arena_loop.py status --json
```

旧运行如果没有安全 Check，会明确显示“证据不可用”，不会从 Actions 的 `success` 推断节点存活。`status` 也会显示本地/远程 SHA、开放 PR、四项 Go CI 检查，以及是否有与当前 SHA 对应的云端证据。

## 5. 你决定 merge / release

只有工作区干净、本地与远程 SHA 相同、有对应开放 PR、四项 Go CI 通过且同 SHA 的云端安全证据通过时，工具才显示“可交给你决定”。它仍然不会执行 merge 或 release；最后由你决定是否合并、是否发布，以及是否需要先处理剩余风险。
