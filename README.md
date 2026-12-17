# node-checker：Windows 节点测速

检测代理节点的连接、延迟、下载速度、IP 归属及媒体和 AI 服务解锁情况，结果保存为 Excel / WPS 可打开的 CSV。

## 开始使用

1. 从 [GitHub Releases](https://github.com/antryx/nodechecker/releases/latest) 下载并完整解压 `node-checker-windows.zip`（程序包只作为 Release 附件发布，不放在仓库源码里）。编辑 `config.yaml`，在 `inputs.subscriptions` 下填写订阅链接，也可以填写本地节点文件（节点文件格式示例见源码仓库的 `src/nodes.example.txt`，为占位地址，仅用于演示格式）。
2. 双击 `run.bat`，程序先检查配置，再开始检测。也可拖入节点文件（包括 YAML）；拖入名为 `config.yaml` 或 `config.yml` 的文件会作为程序配置，其他名称的配置请通过命令行 `-c` 指定。
3. 完成后在程序所在文件夹的 `output` 中查看结果。默认每个订阅或本地文件一份 CSV，不生成合并总表。

节点输入支持 Mihomo（Clash Meta）内核可识别的常见分享链接（如 `ss`、`ssr`、`vmess`、`vless`、`trojan`、`hysteria` / `hysteria2`、`tuic`、`wireguard`、`socks` / `http` 等）以及 Clash / mihomo YAML 配置，以内核实际解析结果为准；非节点文本可能被跳过；能识别出节点槽位但格式损坏或协议不支持的记录会作为失败行保留。`inputs.manual_nodes` 里无法识别的写法也会在 `-validate` 时给出警告。

```yaml
inputs:
  subscriptions:
    - "https://example.com/your-subscription"
  source_names:
    "https://example.com/your-subscription": "我的订阅"
```

### 解锁列的符号与判定口径

`√` 表示已确认可用，`×` 表示检测判定未解锁，`-` 表示没测出结论（节点不可达、请求出错或证据不足）。各项细则：

- **通用口径（1:1 与符号语义）**：
  - 一个来源输入 N 个节点，输出 N 行，原顺序保留；不可用节点和订阅中的提示节点也保留。不可用节点的地区及未检测的解锁列显示 `-`；平台请求出错也显示 `-`，`×` 表示检测判定未解锁。
- **Claude**：先探 `claude.ai/login`（带浏览器 TLS 指纹，官方多域名/多语言 `app-unavailable-in-region` 跳转直接判 `×`）；仅在遇 `cf-mitigated: challenge` 软风控或静态受限地区待复核时并发调用无凭据 `GET api.anthropic.com/v1/models` 与 `GET claude.ai/api/bootstrap` 交叉校验（`bootstrap` 返 `403` `permission_error` / `region_unavailable` 或 API 返 `403` `forbidden` / `Request not allowed` 判 `×`，API `401` 放行且无 `region_unavailable` 时显示纯 `√` + 国家码，内部备注 `风控未验证` 仅供诊断日志区分）；非验证页的 `403` 硬封锁、外跳或异常页显示 `-` 而不被 API 洗白；
- **Gemini**：Gemini 先核对页面身份与页面政策地区（ISO-3）：页面明确给出 Gemini 专属不支持/不可用文案显示 `×`；支持地区（含 EU 功能标为 `false` 或缺失）显示 `√`；受限区候选或跨源冲突会结合同节点 `policies.google.com` 自识别国家、服务边缘国家与落地国交叉核验，主备正则多值、双页结论互斥或受限属性冲突显示 `-`（中国大陆官方仅 Workspace 开放，匿名判受限不代表 Workspace 账号不可登录），遇 `/sorry/`、429 或同意页跳转也显示 `-`；
- **Disney+**：
  - Disney+ 并发使用桌面浏览器 TLS 请求 `www.disneyplus.com/`（同平台 `www`/`disneyplus.com`、`preview.disneyplus.com` 标准 HTTPS 手工至多 4 跳，读取上限 1 MiB）与匿名 `disney.api.edge.bamgrid.com/graph/v1/device/graphql` `registerDevice`（现行网页端主路径，全程不带账号、邮箱或密码）：只读精确路径 `extensions.sdk.session.inSupportedLocation`（严格 JSON 布尔）与 `location.countryCode`（兼容同级 `extensions.sdk.countryCode`），且判解锁还须同次响应实际签发匿名设备授权（`extensions.sdk.token.accessToken` 或 `data.registerDevice` 的 `token`/`grant`）；成立时以 `Bearer <accessToken>` 只读查询 `/v1/public/graphql` `globalization` 作旁证，普通旁证失败不抹杀已成立会话。
  - 内置公开 `disney&browser&` 键遇鉴权/参数类失败且首页（`window.server_path` 或 `#app-config`）给出不同且前缀校验通过的公开浏览器键时重试一次；`registerDevice` 未获有效会话（含仅该路径传输错/截断；超时、取消、风控、限流、外跳与明确位置拒绝除外，且 `/devices` 首步失败即停）时再回退 `/devices → /token → refreshToken`。
  - 会话明确 `inSupportedLocation=false` 且国家码为严格 ISO-2、CloudFront 明确按访问国家封锁，或 API 无阳性结论且同站不可用路径与去脚本可见地区拒绝文案双重印证时显示 `×`；结构化 `unreliable-location`、只读接口明确位置拒绝，或已获受支持市场/会话旁证时令牌腿返回 `forbidden-location` 显示 `×`（记 `ip_blocked`，区分出口/代理拒绝与国家未开放），无旁证的结构化 `forbidden-location` 记 `forbidden_location`。
  - 设备会话与只读接口均受支持而营销页跳转/展示不可用时显示 `√(网页异常) CC`，缺只读旁证或 `errors` 与 `inSupportedLocation=true` / 多源国家互斥时显示 `-`；绝不读取 `geoOverrides`/`cmsRegionsEnabled`/任意 `"region"`，不保留历史 `JP` 特判，无同次匿名授权、缺有效 ISO-2 国家（含 `UK`/`XX`/`AN`）、仅 `/preview` 预热信号、普通 `invalid_client`/非位置 `unauthorized_client`、无国家结论的泛 403/CloudFront 通用拦截、WAF/PerimeterX/Cloudflare 验证、429、外站/降级跳转、超时/截断/传输失败均显示 `-`，营销页单独失败不覆盖 API 阳性结论；短期令牌与页内 key 不写入日志，匿名会话可用不等于账号登录、订阅/当地支付或具体片库实际播放；
- **Netflix**：
  - Netflix 并发核对多部授权片与自有片的匿名标题页：正向需非通用 `og:title` 与绑定该影片 ID 的 `og:url`/canonical，且正文中较晚出现的 `Oh no!`、国家不可用文案或 `NSEZ-403` 优先判负；任一授权片成立显示 `√`，授权片池均明确不可用而自有片成立时也显示 `√`（CSV 不区分片源类型，受区域片单差异影响），全部探针均见 Netflix 阻断标记显示 `×`，证据不足、响应截断或传输失败显示 `-`。
  - 解锁地区优先取页面请求国家，其次取同源 `X-Originating-Url`/跳转中的 ISO 国家段（拒绝语言码且不默认填 US）；页面成立不等于完整片库或实际登录播放，这些网络侧信号均不等同于实际登录和播放。

## 结果与文件名

默认启用 11 项检测：6 项正交 IP 情报（`ip_native`、`ip_usage`、`ip_subnet`、`ip_anon`、`ip_abuse`、`ip_coverage`）与 5 项媒体/AI 解锁检测（`chatgpt_web`、`gemini`、`claude`、`netflix`、`disney`），另有 3 项默认注释的可选审计列（`ip_pure_score`、`ip_scam_score`、`ip_asn`）。默认 CSV 为 17 列（含 `协议` 列）；IP 情报会查询第三方服务并暴露节点出口 IP。可在 `config.yaml` 中调整检测项；开启更多检测项会增加请求和可能的检测耗时。已移除的其他平台（含旧合并列 `ip_badges`）无法检测，配置中若列出未知或已下线的平台 ID，`-validate` 会报错并给出修正建议。`ping_count` 默认 30 次，P95 仅使用成功的延迟样本，成功样本少于 20 次时显示 `-`；结果反映测试时的网络状况。

6 项 IP 情报始终独立输出。如果已知落地 IP，只采用报告该 IP 的自查来源；若落地 IP 未知且多个有效自查来源报告不同 IP，不按响应速度或多数票选取：`核心归属`、`接入用途`、`网段特征` 显示“未知”，`匿名属性`、`滥用信号`、`核验覆盖` 显示 `-`（未确认），诊断原因为 `ip_source_conflict`。仅一个来源成功时仍可使用该来源，无法保证它与其他服务访问所用出口相同；超时或失败的来源不构成冲突。

`output.show_unlock_region` 默认 `true`：解锁成功且地区来自平台自身访问者证据时，在符号与括号备注后附严格两位国家码，例如 `√ CH`、`√ US`、`√(网页异常) IT`。注意 `地区支持`、`风控未验证`、`仅自制` 三个备注按设计不写进 CSV（Netflix 的「仅自制」在 CSV 里就是纯 `√ IT`），因此带括号的备注实际只会出现 `网页异常`（覆盖 ChatGPT 网页、Claude 的 `bootstrap statsig` / `claude.ai` trace、Gemini 精确 ISO-3 转 ISO-2、Netflix 页面请求国家/同源地区 URL，以及 Disney+ BAM 匿名设备会话自报国家（须同次签发匿名授权，`disney_bam_session` 及 `+pub`/`+web` 组合））。`×`、`-`、`核心归属` 等直接取值列不变；无独立访问者地区来源或未注明来源的结果（包括旧版 `anthropic_api` 落地国回退）保持纯 `√` / `√(备注)`，`UK`、`XX`、`AN` 等非严格代码不展示，也不改变解锁判定。设为 `false` 可恢复只输出符号与备注。以上结论均不验证账号登录、订阅状态或实际播放。

订阅配置了 `source_names` 别名时，CSV 使用别名命名；没有别名时只用订阅域名，不包含链接路径或参数。同一次测试中域名或别名相同时会加 `_2`、`_3` 等编号。不同次运行即使在同一秒生成同名文件，也会在时间戳后追加 `_2`、`_3` 避免覆盖；分源导出使用硬链接原子发布，输出文件系统不支持硬链接时会安全报错而不会覆盖旧文件。Unix 新建 CSV 默认仅当前用户可读写（0600，受更严格 umask 约束）；如需共享，请自行调整权限。诊断日志只做尽力脱敏，仍可能包含节点名称、IP、SNI 或本机信息，分享前请检查。为防止 Excel/WPS 把恶意节点名当作公式，以 `=`、`+`、`-` 或 `@` 等开头的外部文本可能会添加单引号前缀（单独的 `-` 占位符不变）。

随包 `config.yaml` 的 `output.csv_file` 为 `output/{source}_{time}.csv`，按来源和导出时间分别命名；未配置时程序回退到 `output/{source}_{time}.csv`。分源导出的文件名自带秒级时间戳：文件名含 `{time}` 时沿用该时间戳，文件名不含时（包括 `{time}` 只出现在目录中、或 `-o output/result.csv`）会在扩展名前补 `_YYYYMMDD_HHMMSS`。相对路径基于当前工作目录；双击 `run.bat` 时工作目录为脚本所在目录。注意分源导出会**重写文件名**：模板中不含 `{source}` 时（例如 `-o output/result.csv`），文件名会被整段替换为该来源名，而不是保留 `result.csv`。实际结果如 `output/raw.githubusercontent.com_20261213_104210.csv`；只有目录部分被保留，同名来源自动加 `_2`、`_3` 编号。想让文件名可预测，请在模板里显式写 `{source}`。分源导出时文件名还会补时间戳，除非文件名中已含本次时间戳。诊断日志保存在 `crash-logs`（可配置），每个来源一个 `域名或文件名_时间戳` 目录；另有 `运行_时间戳` 目录存放程序级日志和全局失败摘要。时间戳冲突时自动增加序号。逐节点诊断中的内核日志来自进程级日志流，可能包含并发测试的其他节点，不能作为节点专属记录。

## 常用命令

在程序所在目录打开 PowerShell：

```powershell
.\node-checker-windows-amd64.exe -validate -c config.yaml
.\node-checker-windows-amd64.exe -c config.yaml
.\node-checker-windows-amd64.exe -list-platforms
```

### 命令行参数

- `-validate` 不测速，并会按正常运行时相同的规则先应用本次命令行参数，再校验最终生效配置。例如 `-c config.yaml -n 24 -no-speed -validate` 会校验 24 个节点并发且关闭带宽测速的配置。拉取订阅时默认只放行公网与本机回环地址，`169.254.169.254` 等云元数据地址与 10/172.16/192.168/100.64 等内网段会被拒绝（订阅确实在局域网设备上时再设 `inputs.allow_private_hosts: true`）。配置 `inputs.sub_proxy` 时，默认在本机解析并校验每次请求的目标 IP，再让可信代理连接该 IP，HTTP Host 与 HTTPS SNI 保留原域名。HTTP(S) 前置代理对 HTTP 订阅也须支持 CONNECT 到目标端口；这会将目标 DNS 查询暴露给本地解析器，并要求代理遵守目标地址。回环地址仍被允许，经远程代理时指代理侧回环；因此回环不是安全隔离，订阅及代理都必须可信。设 `allow_private_hosts: true` 会关闭目标 IP 拦截，并由代理解析目标。自动展开的 provider 不支持前置代理
- `-u` 支持重复传入（如 `-u URL1 -u URL2`）以追加多个订阅；单次 `-u` 的英文逗号可能是分隔符，也可能是 URL 内容，程序按每段是否像 URL 开头保守判断。查询串或片段后的裸域名存在歧义，会作为原 URL 的一部分；多个订阅建议分别传多次 `-u` 或写完整的 `http://` / `https://`。末尾逗号保留为最后一条 URL 的内容，避免截断有效参数。
- `-f` 和 `-u` 会在配置文件已有来源后追加；`output.split_subdir` 仅支持 `csv_file` 所在目录下的相对子目录名，禁止 `..`、绝对路径、盘符、Windows 保留名（如 `CON`/`NUL`/`COM1`）及非法字符，且目录与日志权限收紧为仅当前用户可读写（`0700`/`0600`）
- `-debug` 生成的 `env.txt` 会记录程序版本与运行环境，但默认隐藏工作目录与命令行以防泄露本机路径、订阅链接与凭据
- `-o` 覆盖 CSV 路径，正数 `-n` 覆盖节点并发
- `-no-speed`、`-no-unlock`、`-no-retry`、`-no-preflight` 只负责关闭对应功能（`retry_dead` 会跳过解析失败、预算耗尽及明确的代理认证失败；启用预检时，会对每个域名按 TCP 建连 RTT 升序钉住可达 IP，并在 DNS 首个有效响应后再等待短暂汇合窗口；预检提示「DNS 无结果 / 全部不可达」仅用于在非 UDP 节点主探测失败且未返回目标 HTTP 状态码时跳过冗余备用探测，绝不仅凭预检直接判死；冷探活阶段最多并发 `min(concurrent*3, 36)` 以快速排空不可达节点，后续采样/落地/解锁仍受 `network.concurrent` 限制）
- 默认 `unlock.concurrent` 为 `8`（与 `-validate` 建议的 `4~8` 一致）；远程订阅与 `proxy-providers` 展开支持最多 4 路有界并发拉取，且严格保持原有顺序，遇到确定性 HTTP 404/410 或非法地址协议时不再轮询 UA 或追加 `flag=meta`
- 检测结束后会打印一行 `[汇总]`（总行数、存活/带宽>0/零带宽/不可达/重测及总用时）和 `[失败分布]` 简表，无需开启 `-debug` 即可了解整体情况
- `-node-timeout 120` 覆盖单节点整轮检测的总预算（秒，`0` 表示不限制，默认取 `network.node_timeout_sec`）
- `-debug` 逐节点记录完整执行链路到 `crash-logs/`
- `-crash-log` 强制开启崩溃与运行日志
- `-no-progress` 与 `-no-color` 分别关闭实时进度条与彩色输出（适合日志重定向或老旧终端）
- `-version` 打印程序及内置 Mihomo 内核版本
- `-validate -online` 会在静态校验之后额外实拉每个订阅，按正常运行的 URL 处理、UA 和 flag=meta 回退策略拉取，报告最后一次尝试的 HTTP 状态码、体积与可解析节点数（不加 `-online` 时完全不联网，空订阅或死链也可能显示「通过」）
- `-platforms a,b` 只启用指定的解锁检测平台 ID（覆盖 `unlock.platforms`）；`-list-platforms` 可查看全部 ID
- 若同时指定 `-platforms` 和 `-no-unlock`，以 `-no-unlock` 为准。要修改延迟采样或其他选项，可查看 `config.yaml` 的注释。部分订阅可能限制请求或随时变化；失败结果不代表其他网络环境一定无法使用。

## 从源码编译

`src` 包含源码、Go 模块文件和测试，开发者说明见 `src/README.md`。仓库要求 **Go ≥ 1.27.5**（见 `src/go.mod`，CI 用 `go-version-file` 自动对齐）；没有 Go 环境时直接用 Releases 里的预编译二进制即可。安装 Go 后在 `src` 目录运行 `go test ./...`；双击 `build.bat` 可构建 Windows 64 位程序，编译产物位于 `src\release`，脚本同时会把仓库根目录的 `README.md`、`run.bat`、`config.yaml` 复制进去，因此 `src\release` 可直接双击 `run.bat` 运行，布局与 Release ZIP 一致。根目录的这三个文件是唯一真源，请勿在 `src` 下另放副本。

自动展开的 provider 仅允许直接访问公网 HTTP(S) 地址，并在拨号时检查解析结果及重定向；配置订阅前置代理时出于安全原因不自动展开 provider。主动配置的本地或内网订阅仍可使用。

## 校验发布包

发布包 `node-checker-windows.zip` 和 `node-checker-windows.zip.sha256` 只放在 [GitHub Releases](https://github.com/antryx/nodechecker/releases/latest)，不会提交到仓库，因此 GitHub 自动生成的源码压缩包里不会再嵌套发布 ZIP。Windows 运行包只含 EXE、`run.bat`、`config.yaml` 和使用说明；源码请下载 Release 页面自动生成的 Source code 压缩包。下载运行包与校验文件到同一目录后，先核对 SHA-256；不一致说明文件损坏或被替换，请勿运行。

Windows PowerShell：

```powershell
(Get-FileHash .\node-checker-windows.zip -Algorithm SHA256).Hash.ToLower()
(Get-Content .\node-checker-windows.zip.sha256).Split(' ')[0]
```

Linux/macOS：

```bash
sha256sum -c node-checker-windows.zip.sha256
```

维护者可通过 GitHub Actions 的 **Node Checker Run** 手动构建发布 ZIP。留空 `release_tag` 时，ZIP 和校验文件只作为 Actions artifact 保存；指定已有版本标签（如 `v1.5.0`）时，工作流会校验哈希并将两者上传到该 Release。生成文件不会提交回仓库。

## 维护者须知

### 持续集成与依赖更新

- **Go CI**（`go-ci.yml`）：每次推送或 PR 运行 `gofmt` 检查、`go test ./...`、检测器竞态测试、`go vet` 与 Windows 构建；失败时自动创建 `Go CI failure <run>` Issue。根目录 `config.yaml` 也在触发路径内，因为它必须与 `config.DefaultConfig()` 一致，由测试守护。
- **govulncheck**（`govulncheck.yml`）：推送到 `main`、PR 及每周一定时扫描 Go 依赖的已知可达漏洞，不阻塞 Go CI；变红时自动创建 Issue 附完整输出。
- **Dependabot**（`dependabot.yml`）：每周一为 `src/go.mod` 与 GitHub Actions 提交依赖升级 PR；`metacubex/mihomo` 及其同组织依赖、`golang.org/x/*` 各自分组，减少 PR 数量。

### 问题反馈

用户提 Issue 时会套用 `.github/ISSUE_TEMPLATE/bug_report.md`（版本、环境、脱敏后的配置、`crash-logs/` 诊断目录）。Go CI 失败时会自动创建 `Go CI failure <run>` Issue 并附日志尾部，修复后请手动关闭。

## 隐私与流量提示

检测时会访问第三方服务，出口 IP 会暴露给相应服务。IP 情报检测默认开启，导出 6 个正交主列（`核心归属`、`接入用途`、`网段特征`、`匿名属性`、`滥用信号`、`核验覆盖`，另提供可选审计列 `ip_pure_score`/`ip_scam_score`/`ip_asn`）；会并发查询 ip-api.com 免费 HTTP 接口（未加密，可能被链路观察或篡改）与 ipinfo.io 免费 HTTPS 接口（加密、无需 key、约 5 万次/月），并按需查询 ippure、RIPEstat WHOIS、scamalytics.com、api.stopforumspam.org 以及 Tor Project 官方出口列表（仅覆盖 IPv4，进程内缓存）。已知落地 IP 时，默认 `ip-api.com` / `pro.ip-api.com`（`/json/<ip>`）、`ipinfo.io`（`/<ip>/json`）以及含 `{ip}` 占位符的模板会直接按目标 IP 查询，以避免多 IP SNAT 出口池或双栈漂移导致的响应丢弃；自定义域名保持原地址。结果受情报源覆盖与准确性限制，不应作为高可信安全判断；`核验覆盖` 按协议族动态计算（IPv4 满分 `5/5源`，IPv6 不含 ippure 与 torlist 满分 `3/3源`），通用风险源少于 2 个且无命中时 `匿名属性`/`滥用信号` 显示 `未核全`；欺诈分不再推导代理标签，仅区分多源印证/实证信号（`高危滥用`、`滥用举报`、`Tor`、`住宅代理`）与单源提示（`单源高分`、`疑似代理`），非营利/学术/公共机构子网标记为中性的 `非ISP子段`。介意明文 HTTP 时可将 `unlock.ip_api_url` 设为 `off`，或换成兼容的 HTTPS 服务（ip-api Pro 需付费）；`unlock.ip_https_url: off` 只关闭 HTTPS 伴生源。RIPEstat WHOIS 与仅在并发源未返回 ASN 时兜底触发的 RIPEstat `prefix-overview`，在生产节点代理查询失败时可能从运行本机直接查询，将被测出口 IP 发给 RIPEstat；该直连不使用系统代理环境变量。节点测速产生实际流量；`download_mb` 限制的是每轮各并发流读取的响应体总量，并非网络总字节硬上限：协议开销、缓冲、失败后的备用地址和重试都会增加实际流量。订阅链接可能包含访问凭据，请勿分享配置或诊断日志；旧 Git 历史里的凭据不会因删除当前文件而消失。

GitHub Actions 的 Node Checker Run 默认不将结果发布为 Issue；仅确认可公开时才勾选 `publish_results`。勾选后 CSV 和控制台摘要会写入 Issue，在公开仓库中任何人可见；关闭 Issue 也不会删除其内容。无论是否发布 Issue，工作流日志和结果 artifact 仍可能包含节点名称与检测结果，启用 `diagnostics` 时还会上传可能包含入口地址、落地 IP 或 SNI 的诊断 artifact（保留 3 天）；结果 artifact 保留 14 天。仓库读者可能访问这些资料，请勿在公开仓库中使用私人订阅，触发参数也不可用于保密。
