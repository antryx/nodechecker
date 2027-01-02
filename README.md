# node-checker

一个放在 Windows 电脑上用的节点测速工具：检查代理节点**能不能连、有多快、出口 IP 干净不干净**，生成可以直接用 Excel / WPS 打开的 CSV 表格。

## 快速开始（3 步）

1. **下载解压**：去 [Releases 页面](https://github.com/antryx/nodechecker/releases/latest) 下载 `node-checker-windows.zip`，完整解压到一个文件夹。
2. **填入订阅**：用记事本打开 `config.yaml`，把订阅链接填进 `inputs.subscriptions`：
   ```yaml
   inputs:
     subscriptions:
       - "https://example.com/你的订阅链接"
     source_names:
       "https://example.com/你的订阅链接": "我的订阅" # 可选：CSV 文件名用这个名字
   ```
   没有订阅链接也可以把本地节点文件（txt / yaml 等）拖到 `run.bat` 上运行。
3. **运行并看结果**：双击 `run.bat`，去同级目录的 **`output\`** 文件夹打开最新的 `.csv`。

## 结果怎么看

- 每个输入来源单独生成一份 `output\来源名_时间.csv`，默认不覆盖旧文件。
- 输出行数与解析出的节点数 1:1；同配置（仅名字不同）的节点只拨号一次、结果复用。规则细节见 [`docs/config.md`](docs/config.md) §5。

默认测 5 项，CSV 共 10 列：节点、协议、带宽(MB/s)、TTFB(ms)、地区，以及下面 5 个 IP 信息列：

| 列 | 可能的取值 |
|---|---|
| `核心归属` | `原生` / `广播` / `不适用` / `Bogon` / `未知` |
| `接入用途` | `住宅` / `移动` / `机房` / `企业` / `教育` / `政府` / `CDN` / `公共DNS` / `未知` |
| `网段特征` | `正常` / `ISP段托管` / `代理商网段` / `非ISP子段` / `未知` |
| `匿名属性` | `无` / `Tor` / `隐私中继` / `住宅代理` / `疑似代理` / `未核全` |
| `滥用信号` | `无` / `高危滥用` / `滥用举报` / `单源高分` / `未核全` |

读结果时注意：

- `-` 表示没有可用结论（未测、连不上、情报源不可用），**不是“有风险”**。
- `带宽=0.00`、`TTFB=0` 是常见的失败或未测占位值，**不能据此判死**，存活节点也可能出现。控制台会单列“存活但测速失败”的节点数。
- IP 列的 `无` 表示“没有满足该列的标签条件”，不代表所有来源都没有高分。细节见 [`docs/config.md`](docs/config.md) §3。
- 结果只代表**测试那一刻**的匿名探测情况，不等于账号登录、订阅或播放一定没问题。

> ECH 的 `domain+DoH` / 纯 DoH resolver 在当前 Mihomo v1.19.35 中不可表达，会标为解析失败而不是静默回退系统 DNS。详见 [`docs/config.md`](docs/config.md) §0。

## 常用命令行

平时双击 `run.bat` 就够了。想跳过某项或排查问题，在程序目录打开 PowerShell 运行：

| 命令 | 作用 |
|---|---|
| `.\node-checker-windows-amd64.exe -validate -c config.yaml` | 检查配置有没有写错（不联网） |
| `.\node-checker-windows-amd64.exe -validate -online -c config.yaml` | 检查配置，并试拉一下订阅 |
| `.\node-checker-windows-amd64.exe -c config.yaml -no-speed` | 不测下载速度（更快，省流量） |
| `.\node-checker-windows-amd64.exe -c config.yaml -no-unlock` | 关闭全部 `ip_*` 情报列；仍探测基础落地 IP/地区 |
| `.\node-checker-windows-amd64.exe -c config.yaml -no-geo` | 跳过基础落地 IP/地区探测；不关闭 `ip_*` 情报 |
| `.\node-checker-windows-amd64.exe -list-platforms` | 查看公开检测项 ID |
| `.\node-checker-windows-amd64.exe -c config.yaml -platforms ip_native,ip_usage` | 只测指定的几个情报列 |
| `.\node-checker-windows-amd64.exe -c config.yaml -n 20` | 并发数改为 20 |
| `.\node-checker-windows-amd64.exe -c config.yaml -debug` | 开启详细日志（保存到 `logs\`） |
| `.\node-checker-windows-amd64.exe -u "订阅链接1" -u "订阅链接2"` | 临时用命令行追加订阅 |
| `.\node-checker-windows-amd64.exe -version` | 查看版本 |

其他开关（并发、超时、测速源、输出列等）见 `config.yaml` 里的中文注释；判定规则与算法口径见 [`docs/config.md`](docs/config.md)。

## 注意事项（隐私与流量）

- **别泄露订阅链接**：真实订阅不要提交到公开仓库；分享 `config.yaml` 或 `logs\` 前先脱敏。
- **会消耗流量**：下载测速会实际下载文件。流量紧张可以加 `-no-speed`，或在 `config.yaml` 调小 `download_mb`。
- **会访问第三方服务**：默认会把出口 IP 发给第三方查询服务，其中 `ip-api.com` 的免费端点是**明文 HTTP**；RIPEstat 在代理失败时会尝试**本机直连兜底**。完整清单见 [`docs/config.md`](docs/config.md) §3。
- **关闭方式**：`-no-geo` 跳过基础落地 IP/地区探测；`-no-unlock` 关闭全部 `ip_*` 风险情报；两者可同用。`unlock.ip_api_url: "off"` 只关闭 `ip-api.com` 明文源。若关闭延迟且 `speedtest.skip_if_dead: true`，仍可能请求探测地址确认连通（见 `docs/config.md` §0）。
- **云端运行（Actions）**：私密订阅只放在仓库 Secrets 的 `SUBSCRIPTION_URL`，不要填进手动输入框，也不要勾选 `publish_results`（公开仓库的 Issue 所有人都能看到）。

## 进阶：校验压缩包 / 自己编译

**校验下载的 ZIP**（PowerShell，两行输出一致即未损坏）：

```powershell
(Get-FileHash .\node-checker-windows.zip -Algorithm SHA256).Hash.ToLower()
(Get-Content .\node-checker-windows.zip.sha256).Split(' ')[0]
```

**自己编译**：需要 Go（版本见 `src/go.mod`），在 `src\` 目录双击 `build.bat`，产物输出到 `src\release\`。开发细节见 [src/README.md](src/README.md)。
