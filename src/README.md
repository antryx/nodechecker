# node-checker 源码说明（开发者）

面向使用者的文档在仓库根目录的 `README.md`；本文件只讲开发相关的内容。

## 目录

| 路径 | 说明 |
|---|---|
| `go.mod` / `go.sum` | Go 模块定义（module `github.com/antryx/nodechecker`），Go 版本以 `go.mod` 为准 |
| `main.go` | 命令行入口：参数解析、配置加载、调度各包完成测速与导出 |
| `main_cli_test.go` / `main_source_log_test.go` | 覆盖 CLI 参数合并与来源日志 |
| `cmd/subconvert` | 辅助订阅转换命令行工具（把分享链接或混合文本转换为 Mihomo YAML） |
| `build.bat` | Windows 一键编译，见下文 |
| `nodes.example.txt` | 示例节点文件（占位地址），可拖给 `release\run.bat` 做冒烟测试 |
| `internal/` | 业务包，`internal` 保证不会被外部模块导入 |

`internal/` 各包职责：

| 包 | 职责 |
|---|---|
| `config` | `config.yaml` 读取、默认值、未知字段校验 |
| `parser` | 订阅 / 本地节点文件的加载与解析，各类协议链接 ↔ mihomo 配置的转换，保持输入顺序与数量 |
| `preflight` | 测速前对服务器域名做可达性预检：解析全部 IP、逐个 TCP 探测，把可达 IP 钉进 mihomo 全局 hosts；不改变节点数量与顺序 |
| `proxyclient` | 初始化 mihomo 日志级别与 DNS、创建代理拨号连接 |
| `tester` | 单节点连通性、延迟（TTFB / P95）、带宽测速与失败重试，产出 `NodeReport` |
| `unlock` | 流媒体 / AI 解锁与 IP 归属检测器及其注册表 |
| `exporter` | CSV 导出、按来源拆分、CSV 注入防护 |
| `validate` | `-validate`：不发网络请求的静态配置检查 |
| `debuglog` | `crash-logs/` 诊断日志；`ISSUE_TEMPLATE.md` 通过 `go:embed` 嵌入并复制到每次运行的日志目录，正文与 `.github/ISSUE_TEMPLATE/bug_report.md`（去掉 front matter）保持一致，由测试守护 |
| `redact` | 诊断文本脱敏（订阅链接、凭据等） |
| `progressbar` | Windows / Linux / macOS 通用的单行进度条 |
| `kernellog` | 采集 mihomo 内核日志流 |

## 编译与本地运行

安装 Go 后（版本以 `go.mod` 为准；若本机 Go 较旧，Go 会按 `go.mod` 自动下载匹配的工具链），在本目录执行：

```bat
build.bat
```

等价于：

```bat
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=amd64
go build -trimpath -ldflags="-s -w" -o release\node-checker-windows-amd64.exe .
```

`build.bat` 编译完成后会把仓库根目录的 `README.md`、`run.bat`、`config.yaml` 一并复制到 `release\`，所以 `release\` 可以直接双击 `run.bat` 运行，布局与 Release ZIP 完全一致。

> 根目录的 `README.md` / `run.bat` / `config.yaml` 是唯一真源（CI 打包也直接读取它们），`src` 下不再保留副本；`internal/config` 的测试会加载根目录 `config.yaml` 并核对它与代码内默认值一致。修改默认配置请只改根目录那一份。

## 测试与静态检查

与 `.github/workflows/go-ci.yml` 保持一致的命令：

```bat
go mod verify
gofmt -l .
go test ./...
go test -race ./internal/preflight ./internal/parser ./internal/unlock ./internal/tester ./internal/progressbar -count=1
go vet ./...
```

## 发布流程

Windows 发布包由 GitHub Actions 的 **Node Checker Run**（勾选 `build_package`）生成：在 `src` 下运行 `go test ./...` 并交叉编译，然后把根目录的 `README.md`、`run.bat`、`config.yaml` 与 EXE 一起打成 `node-checker-windows.zip`，同时生成 `.sha256` 校验文件。产物只作为 Actions artifact 或 Release 附件提供，不提交到仓库。
