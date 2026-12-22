# node-checker

一个放在 Windows 电脑上用的节点测速工具：检查代理节点**能不能连、有多快、IP 干净不干净、能不能用 ChatGPT / Gemini / Claude / Netflix / Disney+**，最后生成可以直接用 Excel / WPS 打开的 CSV 表格。

## 快速开始（3 步）

1. **下载解压**  
   去 [Releases 页面](https://github.com/antryx/nodechecker/releases/latest) 下载 `node-checker-windows.zip`，完整解压到一个文件夹。
2. **填入订阅或节点**  
   用记事本打开文件夹里的 `config.yaml`，把订阅链接填进 `inputs.subscriptions`：
   ```yaml
   inputs:
     subscriptions:
       - "https://example.com/你的订阅链接"
     source_names:
       "https://example.com/你的订阅链接": "我的订阅" # 可选：CSV 文件名会用这个名字
   ```
   > 没有订阅链接也可以直接把本地节点文件（txt / yaml 等）**拖到 `run.bat` 上**运行。常见协议（`ss`、`ssr`、`vmess`、`vless`、`trojan`、`hysteria2`、`tuic`、`wireguard`、Clash YAML 等）都支持。
3. **运行并看结果**  
   双击 `run.bat`，等它跑完，去同级目录的 **`output\`** 文件夹打开最新的 `.csv` 文件就行了。

## 结果怎么看

每个输入来源会单独生成一份 `output\来源名_时间.csv`（默认不覆盖旧文件；解析后的节点槽位数与输出行数一致，顺序不变）。要放进子目录，直接改 `output.csv_file`，例如 `output/batch/{source}_{time}.csv`。
同一物理行粘连的完整分享 URI 会分别保留，因此物理行数不一定等于节点数。相同配置（仅名字不同）的节点会复用同一次检测结果、不重复拨号，但仍逐行保留；因此“输出行数 1:1”不等于“每行独立拨号”。

> ECH 的 `domain+DoH` / 纯 DoH resolver 在当前 Mihomo v1.19.35 中不可表达，会保留该节点槽位并标为 `Unsupported format` 解析失败，不会静默回退到系统 DNS；静态 Base64 ECH ConfigList 仍可使用。

默认会测 **10 项**（CSV 共 **16 列**）：

- **连接与速度**：延迟（TTFB / P95）、下载速度（MB/s）。延迟成功采样少于 20 次时 P95 显示 `-`。
  `带宽=0.00`、`TTFB=0`、`P95=-` 是常见的失败、未测或样本不足占位值，**不是充分必要条件的“死亡哨兵”**：存活节点也可能出现它们。`TTFB=0` 表示未取得有效延迟值，不代表真实 0ms；控制台会单列存活但测速失败的节点数，CSV 的 `0.00` 不区分“未测得”与真实零速。请结合控制台摘要及 `-debug` trace 判断，不要仅凭单个数值把节点判死。
- **5 个常用平台解锁**：`ChatGPT`、`Gemini`、`Claude`、`Netflix`、`Disney+`。
  - `√`：本次探针通过，不代表账号登录、全部片库或其他功能已验证（如果测到了访问国家，会显示成 `√ US`、`√ JP` 这样；想只看勾叉可以在 `config.yaml` 把 `show_unlock_region` 改成 `false`）。`风控未验证` 等限定会保留在诊断 trace 中，CSV 不额外展开备注。
  - `√(仅自制)`：Netflix 仅确认自有片单可用，不代表授权片库完整解锁；有地区证据时会显示为 `√(仅自制) TH`。
  - `×`：确认被锁 / 不可用
  - `-`：没测出来（节点连不上、超时、风控拦截或出错，**不代表一定被锁**）
- **默认 5 列 IP 信息**（单列单义，方便在 Excel 里筛选）：
  - `核心归属`：`原生` / `广播` / `不适用` / `Bogon` / `未知`
  - `接入用途`：`住宅` / `移动` / `机房` / `企业` / `教育` / `政府` / `CDN` / `公共DNS` / `未知`
  - `网段特征`：`正常` / `ISP段托管` / `代理商网段` / `非ISP子段` / `未知`
  - `匿名属性`：`无` / `Tor` / `隐私中继` / `住宅代理` / `疑似代理` / `未核全`
  - `滥用信号`：`无` / `高危滥用` / `滥用举报` / `单源高分` / `未核全`

IP 信息列在节点未测或情报源不可用时也可能显示 `-`；这表示“没有可用结论”，不是上述标签之一。

> IP 列的 `无` 表示“当前没有满足该列标签条件”，不代表所有来源都没有高分或阈值命中。`-debug` trace 中的 `flagged` 是单源诊断命中数，可能与最终 `无` 标签同时出现；应查看各源证据，不要把它解释为多源印证。情报源覆盖（`coverage=有效源数/总数`）默认只在 `-debug` 诊断中显示，不占默认 CSV 列。

> `config.yaml` 里可选开启 `ip_asn`，多导出 ASN/机构。原始 IP 分数不提供 CSV 列；默认风险判定仍会使用可用的分数，排查时可在 `-debug` 诊断中查看。
> 这些结果只代表**测试那一刻**的匿名探测情况，不等同于账号实际登录、订阅或播放一定没问题。

## 常用命令行

平时直接双击 `run.bat` 就够了。如果想跳过某项或排查问题，可以在程序目录打开 PowerShell 运行：

| 命令 | 作用 |
|---|---|
| `.\node-checker-windows-amd64.exe -validate -c config.yaml` | 检查配置有没有写错（不联网） |
| `.\node-checker-windows-amd64.exe -validate -online -c config.yaml` | 检查配置，并顺便试拉一下订阅 |
| `.\node-checker-windows-amd64.exe -c config.yaml -no-speed` | 只测延迟和解锁，不测下载速度（更快省流量） |
| `.\node-checker-windows-amd64.exe -c config.yaml -no-unlock` | 关闭媒体/AI 解锁和所有 `ip_*` 风险情报；仍探测基础落地 IP/地区 |
| `.\node-checker-windows-amd64.exe -c config.yaml -no-geo` | 跳过基础落地 IP/地区探测；不关闭 `ip_*` 风险情报（可与 `-no-unlock` 同用） |
| `.\node-checker-windows-amd64.exe -list-platforms` | 查看公开检测项 ID |
| `.\node-checker-windows-amd64.exe -c config.yaml -platforms chatgpt_web,netflix` | 只测指定的几个项目 |
| `.\node-checker-windows-amd64.exe -c config.yaml -n 20` | 把并发数改成 20 |
| `.\node-checker-windows-amd64.exe -c config.yaml -debug` | 开启详细日志（保存到 `logs\`） |
| `.\node-checker-windows-amd64.exe -u "订阅链接1" -u "订阅链接2"` | 临时用命令行追加订阅 |
| `.\node-checker-windows-amd64.exe -version` | 查看软件版本 |

更多开关（并发、超时、测速源、只输出某几列等）直接看 `config.yaml` 里的中文注释即可；
各个判定规则与算法口径（P95 怎么采样、测速源怎么回退、解锁怎么判、日志目录怎么排）见 [`docs/config.md`](docs/config.md)。

## 注意事项（隐私与流量）

- **别泄露订阅链接**：真实订阅链接不要提交到公开仓库，分享 `config.yaml` 或 `logs\` 日志前先检查脱敏。
- **会消耗流量**：下载测速会实际下载文件；流量紧张可以加 `-no-speed`，或在 `config.yaml` 调小 `download_mb`。
- **会查第三方 IP 服务**：基础落地 IP/地区探测默认开启，使用 Cloudflare（两个端点）、`api.ip.sb`、`ipwho.is`；`-no-unlock` **不会关闭**这组探测。要跳过基础探测，可加 `-no-geo` 或设 `network.skip_geo: true`；关闭延迟采样时，若 `speedtest.skip_if_dead: true`，仍可能请求配置的主/备用探测地址，仅确认连通，不查询落地 IP/地区。独立的 `ip_*` 风险情报默认开启，会把出口 IP 发给 `ip-api.com`（免费版是明文 HTTP）、`ipinfo.io`、`ippure`、RIPEstat（代理失败时会尝试本机直连兜底）、Scamalytics、StopForumSpam、Tor Exit List 等服务；可在 `platforms` 中移除所有 `ip_*` 项，或用 `-no-unlock` 关闭媒体/AI 解锁和全部 `ip_*`。`unlock.ip_api_url: "off"` 仅关闭 `ip-api.com` 明文源。若希望同时关闭基础探测与风险情报，请用 `-no-geo -no-unlock`；已配置的延迟/连通探测与下载测速不受这两个开关影响。
- **云端运行（Actions）**：私密订阅只放在仓库 Secrets 的 `SUBSCRIPTION_URL`，不要填进手动输入框，也不要勾选 `publish_results`（公开仓库发的 Issue 所有人都能看见）。

## 进阶：校验压缩包 / 自己编译

**校验下载的 ZIP**（PowerShell，两行输出一致就说明没损坏）：

```powershell
(Get-FileHash .\node-checker-windows.zip -Algorithm SHA256).Hash.ToLower()
(Get-Content .\node-checker-windows.zip.sha256).Split(' ')[0]
```

**自己编译**：需要 Go（版本见 `src/go.mod`），在 `src\` 目录双击 `build.bat`，产物会输出到 `src\release\`。开发相关细节见 [src/README.md](src/README.md)。
