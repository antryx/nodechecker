# node-checker：Windows 节点测速

检测代理节点的连接、延迟、下载速度、IP 归属及媒体和 AI 服务解锁情况，结果保存为 Excel / WPS 可打开的 CSV。

## 开始使用

1. 从 [GitHub Releases](https://github.com/antryx/nodechecker/releases/latest) 下载并完整解压 `node-checker-windows.zip`（程序包只作为 Release 附件发布，不放在仓库源码里）。编辑 `config.yaml`，在 `inputs.subscriptions` 下填写订阅链接，也可以填写本地节点文件（节点文件格式示例见源码仓库的 `src/nodes.example.txt`，为占位地址，仅用于演示格式）。
2. 双击 `run.bat`，程序先检查配置，再开始检测。也可拖入节点文件（包括 YAML）；拖入名为 `config.yaml` 或 `config.yml` 的文件会作为程序配置，其他名称的配置请通过命令行 `-c` 指定。
3. 完成后在程序所在文件夹的 `output` 中查看结果。默认每个订阅或本地文件一份 CSV，不生成合并总表。

节点输入支持 Mihomo（Clash Meta）内核可识别的常见分享链接（如 `ss`、`ssr`、`vmess`、`vless`、`trojan`、`hysteria` / `hysteria2`、`tuic`、`wireguard`、`socks` / `http` 等）以及 Clash / mihomo YAML 配置，以内核实际解析结果为准；订阅或文件中无法识别的行会被跳过，`inputs.manual_nodes` 里无法识别的写法则会在 `-validate` 时给出警告。

```yaml
inputs:
  subscriptions:
    - "https://example.com/your-subscription"
  source_names:
    "https://example.com/your-subscription": "我的订阅"
```

一个来源输入 N 个节点，输出 N 行，原顺序保留；不可用节点和订阅中的提示节点也保留。不可用节点的地区及未检测的解锁列显示 `-`；平台请求出错也显示 `-`，`×` 表示检测判定未解锁。Claude 若返回挑战页或缺少登录页标记则显示 `-`；Gemini 先核对页面身份与页面政策地区（ISO-3）：页面明确给出 Gemini 专属不支持/不可用文案显示 `×`；支持地区（含 EU 功能标为 `false` 或缺失）显示 `√`；受限区候选或跨源冲突会结合同节点 `policies.google.com` 自识别国家、服务边缘国家与落地国交叉核验，主备正则多值、双页结论互斥或受限属性冲突显示 `-`（中国大陆官方仅 Workspace 开放，匿名判受限不代表 Workspace 账号不可登录），遇 `/sorry/`、429 或同意页跳转也显示 `-`；TikTok 使用桌面浏览器 TLS 指纹读取 `/explore`，只从服务端水合状态 `__UNIVERSAL_DATA_FOR_REHYDRATION__` 的 `__DEFAULT_SCOPE__["webapp.app-context"].region`（旧版兼容 `SIGI_STATE` 的 `AppContext.appContext["$region"]`）取严格 ISO-2 访问者地区，且须同时存在非上下文的内容 scope（不采用创作者 `user.region`、视频 `locationCreated`、`service-region` 的 PoP/服务栈或 AB 实验地区表，也不回退到全文首个 `"region"`）；成立显示 `√`。同站跳转 `/about`、`unavailable` 路径或剥离水合 JSON 后的可见页面明确声明 TikTok 当前地区不可用时显示 `×`；访问地区为国际版停用/封禁的 `CN`/`HK`/`IN` 时，还需同节点落地国或 `policies.google.com` 自识别国家印证才显示 `×`，未印证显示 `-`。`/explore` 遇登录墙、仅 `app-context` 的软风控空壳或状态缺失时回退一次 `/`；双页仍只有空壳、验证/WAF/429、登录墙、外站跳转或状态未闭合/地区非法时显示 `-`（空壳与验证计入状态备注的风控，登录墙与证据缺失计入证据不足）ChatGPT 三端共享同节点的合规接口与服务边缘地区证据（冲突或缺失显示 `-`）：网页端另用浏览器 TLS 指纹探测 `chatgpt.com` 匿名会话接口，通过且地区受支持显示 `√`；地区受支持但网页会话/首页返回 403 验证、WAF 拒绝或 429 显示 `-`（状态备注计为风控）；会话端点异常但首页可达或探测未完成时显示 `√(风控未验证)`。安卓与 iOS 端核对各自 `server_status/v1` 与有效地区证据，健康且地区受支持显示 `√(地区支持)`（未验证登录与 Play Integrity / App Attest）；移动端状态不明确、遇验证或缺少有效地区显示 `-`；OpenAI 明确返回不支持国家/地区或 IP/代理限制时显示 `×`，不代表账号一定不能使用。开启 `-debug` 后，逐节点诊断记录可区分未知、网络错误和跳过，并在部分检测项注明证据来源；日志分享前请检查隐私信息。这些情况不代表锁区或可用。YouTube 使用桌面浏览器 TLS 指纹与无国家绑定的 `SOCS=CAI; PREF=hl=en`（配合进程内 CookieJar，不内置固定 `YSC`/`CONSENT`/`GPS` 或内嵌国家码的 `VISITOR_PRIVACY_METADATA`）流式读取 `/premium?hl=en`（上限 1.2 MiB，确证后提前停读），并发轻量读取同节点 `www.youtube.com/sw.js_data`（≤64 KiB，仅在校验 `yt.sw.adr` 结构后读取严格 ISO-2，不记录其回显的客户端 IP 或 GFE/JA3 串）。完整 `/premium` 身份需 YouTube shell 配合标题、canonical/`og:url` 或 Unlimited/Premium 报价结构，侧边栏指南中的 `SPunlimited`/`YouTube Premium` 或脚本内帮助/FAQ 同句文案不单独构成报价或不可用横幅：身份与报价成立、主地区多值一致且与已完成的 `sw` 不冲突时显示 `√ CC`；页面明确声明当前国家/地区/区域不提供 Premium（如 RU）时显示 `√(无会员) CC`（区分免费含广告 YouTube 与会员可售）；明确提示 `couldn't verify your country`、`This offer is not available` 或完整页面无报价且无横幅，且非 CN 地区获 `sw` 或 `policies.google.com` 独立印证时显示 `√(会员未核实) CC`，未印证显示 `-`；中国大陆绑定信号（`GL=CN`、`www.google.cn` 页内标记或跳 `www.google.cn`）须获 `sw=CN`、`policies=CN` 或落地国 `CN` 印证才显示 `×`，单一 CN 信号未印证保持 `-`，绝不归入 `无会员`。遇 `/sorry/` 或 reCAPTCHA、`consent.youtube.com`、Google 登录跳转、WAF/429/403/其他异常 HTTP、外站或降级跳转、传输失败、多地区或 `/premium` 与 `sw`/`policies` 冲突均显示 `-`；`sw` 成功不能单独把 `/premium` 风控或失败扭转为 `√`，也不能仅凭地区码判定。Spotify 并发使用三路**匿名只读**证据（绝不传 email、绝不向注册端点 POST 资料）：① 桌面浏览器 TLS 请求 `www.spotify.com/premium/` 并同站 HTTPS 手工跟随至多 4 跳（支持相对 `Location`），分别核对路径市场段与 `sp_m` / `spot` Cookie（`tr-tr` 等市场-语言值取首段，英国 storefront 保留段 `uk`/`sp_m=uk` 仅在该国家槽位映射 `GB`，`/ua-uk/` 第二段 `uk` 仍作语言；`us-es`/`br-pt`/`pt-br`/`es-419` 等歧义组合不单独定国；`INT`/`row`/其他非 ISO-2 不作国家，`api`/`accounts` 与输出仍只接受严格 ISO-2）；② 只读 `GET spclient.wg.spotify.com/signup/public/v1/account/?validate=1&key=…`（带 `X-Client-Id`）：`is_country_launched:false` 或 `status` 为 `120`/`320` 显示 `×`；`is_country_launched:true` 或正常字段校验码 `1`/`20`/`311` 且访问国有效时显示 `√ CC`（区分字段缺失与 `false`，key/鉴权失效与未知业务码不当作锁区或放行）；③ 无 key 的 `accounts.spotify.com/status` 仅从 `sp-bootstrap-data`（或顶层 JSON）读取 `geoLocationCountryCode`，不扫国家下拉表。网页落入 `/why-not-available/`（含 `/int/why-not-available/`）不单独判 `×`（2026-02 官方社区确认过多个已上线市场网页误跳）：注册校验支持且 Accounts 不冲突时显示 `√(网页异常) CC`，获 `CN`/`RU` 独立访问国印证显示 `×`，否则显示 `-`；注册端点未给出结论时，仅当无挑战/阻断页且非 `CN`/`RU` 的网页市场与 Accounts 地区一致（或同次完整网页路径与 Cookie 双信号一致）显示 `√(注册未核实) CC`。遇 `/recaptcha/fraud`、WAF 挑战、429、无国家结论的 403/登录跳转、异常 HTTP、外站或降级跳转、传输失败、多源国家冲突或缺有效访问国均显示 `-`。市场/注册可用不等于账号资料国可改区、当地支付可购 Premium、家庭组地址核验通过或曲目/有声书目录可播；B站港澳台与 B站台湾采用多季**匿名只读**核对（全程 GET，不带 `SESSDATA`/`access_key`/登录 Cookie，不带 `try_look` 或 PGC 禁用的 `from_client=BROWSER`）：港澳台列只使用明确含台的「僅限港澳台」样本（如 `ep183799` DARLING、`ss37804` 摇曳露营 S2、`ep717525` 间谍教室；常见脚本里的 `ep678506` 实为仅港澳，不用于含台列判负），台湾列使用「僅限台灣」样本（`ep268176` 巨人 S3 Part.2、`ss33088` 辉夜姬 S2；旧样本 `ep285145` 实为港澳台共用，已停用）。每季并发读取 `view/web/season` 与桌面浏览器 TLS 播放页（同站 HTTPS 至多 3 跳，解析 `playurlSSRData`/`__playinfo__`、`__NEXT_DATA__` 的 `simple/season` 水合数据、`__INITIAL_STATE__` 及去脚本可见文案），动态挑选已发布免费正片并使用当季 `aid`/`cid`（跳过预告、未发布集与采访板块；`areas` 出品国不作授权依据；元数据标题范围与本列冲突按 `scope_mismatch` 显示 `-`），必要时经匿名 `finger/spi` 预热 `buvid` 后只读请求 `pgc/player/web/v2/playurl`（仅带 `cid` 遇 `-400` 去 `cid` 重试一次；仅 HTTP 404 或非 DASH `flv_info` 回退 legacy `playurl`）。匿名返回 `PLAY_WHOLE`（或显式 `is_preview:0`）且具真实视频流、无地区阻断或短试看残片时显示 `√`（`accept_quality`/`support_formats` 在试看响应中同样列出会员清晰度，不作权益依据）；`AREA_LIMIT`、`AreaLimitPanel(is_block=true)`、匹配标题范围内的可见地区拒绝文案，或 `-10403`/`10004001` 等携带明确地区拒绝文案时显示 `×`。仅见大会员/付费试看、付费短残片或带会员旁证的权限拒绝时，须获同节点 `x/web-interface/zone` 自识别落入本列范围，或经标题范围配合 `AreaLimitPanel(is_block=false)` / `area_limit` 与会员旁证印证才显示 `√(会员未验证)`；裸 `-10403`、未印证试看/权限码显示 `-`（诊断记为 `entitlement_unverified`），`zone` 明确在范围外时不凭匿名试看判解锁。`view/web/season` 在锁区与下架时均可回 `-404`，无 `AreaLimitPanel`/地区证据时归入 `-`（`catalog_unavailable`）；`-352`/`-412`/HTTP 412/WAF、`-509`/`-799`/429、无地区结论的 403、外站/降级/登录跳转、传输失败/截断/超时均显示 `-`。同节点 `zone` 仅把无歧义电话区号（`852`/`853`/`886`/`86` 等；`1`/`7` 等共享区号不猜国）或精确地区名映射为 ISO-2，绝不记录 `addr`/IP/经纬度/ISP，也不会把「中國台灣」误判为中国大陆；解锁且 `zone` 落入本列范围时输出 `√ HK` / `√(会员未验证) TW`（`bilibili_pgc+zone`），无 `zone` 或 `zone` 在范围外时 `HK/MO/TW`、`TW` 仅作片单标签而保持纯 `√` / `√(会员未验证)`。匿名整集可解析不等于登录、大会员/单集购买权益或 CDN 实际起播；Disney+ 并发使用桌面浏览器 TLS 请求 `www.disneyplus.com/`（同平台 `www`/`disneyplus.com`、`preview.disneyplus.com` 标准 HTTPS 手工至多 4 跳，读取上限 1 MiB）与匿名 `disney.api.edge.bamgrid.com/graph/v1/device/graphql` `registerDevice`（现行网页端主路径，全程不带账号、邮箱或密码）：只读精确路径 `extensions.sdk.session.inSupportedLocation`（严格 JSON 布尔）与 `location.countryCode`（兼容同级 `extensions.sdk.countryCode`），且判解锁还须同次响应实际签发匿名设备授权（`extensions.sdk.token.accessToken` 或 `data.registerDevice` 的 `token`/`grant`）；成立时以 `Bearer <accessToken>` 只读查询 `/v1/public/graphql` `globalization` 作旁证，普通旁证失败不抹杀已成立会话。内置公开 `disney&browser&` 键遇鉴权/参数类失败且首页（`window.server_path` 或 `#app-config`）给出不同且前缀校验通过的公开浏览器键时重试一次；`registerDevice` 未获有效会话（含仅该路径传输错/截断；超时、取消、风控、限流、外跳与明确位置拒绝除外，且 `/devices` 首步失败即停）时再回退 `/devices → /token → refreshToken`。会话明确 `inSupportedLocation=false` 且国家码为严格 ISO-2、CloudFront 明确按访问国家封锁，或 API 无阳性结论且同站不可用路径与去脚本可见地区拒绝文案双重印证时显示 `×`；结构化 `unreliable-location`、只读接口明确位置拒绝，或已获受支持市场/会话旁证时令牌腿返回 `forbidden-location` 显示 `×`（记 `ip_blocked`，区分出口/代理拒绝与国家未开放），无旁证的结构化 `forbidden-location` 记 `forbidden_location`。设备会话与只读接口均受支持而营销页跳转/展示不可用时显示 `√(网页异常) CC`，缺只读旁证或 `errors` 与 `inSupportedLocation=true` / 多源国家互斥时显示 `-`；绝不读取 `geoOverrides`/`cmsRegionsEnabled`/任意 `"region"`，不保留历史 `JP` 特判，无同次匿名授权、缺有效 ISO-2 国家（含 `UK`/`XX`/`AN`）、仅 `/preview` 预热信号、普通 `invalid_client`/非位置 `unauthorized_client`、无国家结论的泛 403/CloudFront 通用拦截、WAF/PerimeterX/Cloudflare 验证、429、外站/降级跳转、超时/截断/传输失败均显示 `-`，营销页单独失败不覆盖 API 阳性结论；短期令牌与页内 key 不写入日志，匿名会话可用不等于账号登录、订阅/当地支付或具体片库实际播放；Netflix 并发核对多部授权片与自有片的匿名标题页：正向需非通用 `og:title` 与绑定该影片 ID 的 `og:url`/canonical，且正文中较晚出现的 `Oh no!`、国家不可用文案或 `NSEZ-403` 优先判负；任一授权片成立显示 `√`，授权片池均明确不可用而自有片成立时显示 `√(仅自制)`（受区域片单差异影响），全部探针均见 Netflix 阻断标记显示 `×`，证据不足、响应截断或传输失败显示 `-`。解锁地区优先取页面请求国家，其次取同源 `X-Originating-Url`/跳转中的 ISO 国家段（拒绝语言码且不默认填 US）；页面成立不等于完整片库或实际登录播放，旧配置 `netflix_distinguish_originals` 已弃用并忽略。这些网络侧信号均不等同于实际登录和播放。

## 结果与文件名

默认启用全部 16 项检测器：3 项 IP 归属和 13 项媒体/AI 解锁，CSV 默认包含 23 列。可在 `config.yaml` 中注释不需要的检测项；开启更多检测项会增加请求和可能的检测耗时。已移除的其他平台无法检测，旧配置中若仍列出这些平台，`-validate` 会发出已移除警告，运行时忽略这些项，请从配置中删除。`ping_count` 默认 30 次，P95 仅使用成功的延迟样本，成功样本少于 20 次时显示 `-`；结果反映测试时的网络状况。

`output.show_unlock_region` 默认 `true`：解锁成功且地区来自平台自身访问者证据时，在符号与括号备注后附严格两位国家码，例如 `√ AT`、`√ DE`、`√(地区支持) JP`、`√(仅自制) IT`、`√(无会员) RU`、`√(会员未核实) TR`、`√ TR`、`√(注册未核实) CA`、`√(网页异常) IT`、`√ HK`、`√(会员未验证) TW`（覆盖 TikTok、ChatGPT 三端、Gemini 精确 ISO-3 转 ISO-2、Netflix 页面请求国家/同源地区 URL、YouTube `/premium` 主地区或经 `sw.js_data`/`policies.google.com` 平台自识别印证的地区、Spotify 只读注册校验国家、Accounts `geoLocationCountryCode` 或受印证的匿名网页市场，B站限定番剧已解锁且同节点 `x/web-interface/zone` 自识别落入对应 `HK`/`MO`/`TW` 范围，以及 Disney+ BAM 匿名设备会话自报国家（须同次签发匿名授权，`disney_bam_session` 及 `+pub`/`+web` 组合，如 `√ IT`、`√ DE`、`√(网页异常) IT`））。`×`、`-`、`核心归属` 等直接取值列不变；Claude（取落地国或边缘 `loc`）、无 `zone` 印证或 `zone` 在范围外的 B站片单标签等无独立访问者地区来源或未注明来源的结果保持纯 `√` / `√(备注)`，`UK`、`XX`、`AN` 等非严格代码不展示，也不影响「状态备注」统计。设为 `false` 可恢复只输出符号与备注。YouTube 匿名网页结论不验证账号登录、Google Payments 资料国/支付国家核验或实际视频播放。

订阅配置了 `source_names` 别名时，CSV 使用别名命名；没有别名时只用订阅域名，不包含链接路径或参数。同一次测试中域名或别名相同时会加 `_2`、`_3` 等编号。不同次运行的同名文件可能被覆盖，需要保留历史结果时请先另存。诊断日志会尽量隐藏订阅链接，但仍可能含节点或本机信息，分享前请检查。为防止 Excel/WPS 把恶意节点名当作公式，以 `=`、`+`、`-` 或 `@` 等开头的外部文本可能会添加单引号前缀（单独的 `-` 占位符不变）。

随包 `config.yaml` 的 `output.csv_file` 为 `output/{source}_{time}.csv`，按来源和导出时间分别命名；未配置时程序回退到 `output/{source}_{time}.csv`。分源导出的文件名自带秒级时间戳：模板含 `{time}` 时沿用模板时间戳，模板不含（例如 `-o output/result.csv`）时会在扩展名前补 `_YYYYMMDD_HHMMSS`。相对路径基于当前工作目录；双击 `run.bat` 时工作目录为脚本所在目录。显式设置其他路径或通过 `-o` 指定路径时，以指定路径为准（但分源导出时文件名仍会补时间戳，除非模板中已含 `{time}`）。诊断日志保存在 `crash-logs`（可配置），每个来源一个 `域名或文件名_时间戳` 目录；另有 `运行_时间戳` 目录存放程序级日志和全局失败摘要。时间戳冲突时自动增加序号。逐节点诊断中的内核日志来自进程级日志流，可能包含并发测试的其他节点，不能作为节点专属记录。

## 常用命令

在程序所在目录打开 PowerShell：

```powershell
.\node-checker-windows-amd64.exe -validate -c config.yaml
.\node-checker-windows-amd64.exe -c config.yaml
.\node-checker-windows-amd64.exe -list-platforms
```

`-validate` 不测速，并会按正常运行时相同的规则先应用本次命令行参数，再校验最终生效配置。例如 `-c config.yaml -n 24 -no-speed -validate` 会校验 24 个节点并发且关闭带宽测速的配置。`-f` 和 `-u` 会在配置文件已有来源后追加；`-o` 覆盖 CSV 路径，正数 `-n` 覆盖节点并发；`-no-speed`、`-no-unlock`、`-no-retry`、`-no-preflight` 只负责关闭对应功能；`-node-timeout 120` 覆盖单节点整轮检测的总预算（秒，`0` 表示不限制，默认取 `network.node_timeout_sec`）；`-debug` 逐节点记录完整执行链路到 `crash-logs/`；`-crash-log` 强制开启崩溃与运行日志；`-no-progress` 与 `-no-color` 分别关闭实时进度条与彩色输出（适合日志重定向或老旧终端）；`-split` 仅作旧命令行兼容保留（默认已按来源拆分导出）；`-version` 打印程序及内置 Mihomo 内核版本。`-platforms a,b` 只启用指定的解锁检测平台 ID（覆盖 `unlock.platforms`；`-list-platforms` 可查看 ID）。若同时指定 `-all-platforms` 或 `-platforms` 和 `-no-unlock`，以 `-no-unlock` 为准。要修改延迟采样或其他选项，可查看 `config.yaml` 的注释。部分订阅可能限制请求或随时变化；失败结果不代表其他网络环境一定无法使用。

## 从源码编译

`src` 包含源码、Go 模块文件和测试，开发者说明见 `src/README.md`。安装 Go（版本以 `src/go.mod` 为准）后，在 `src` 目录运行 `go test ./...`；双击 `build.bat` 可构建 Windows 64 位程序，编译产物位于 `src\release`，脚本同时会把仓库根目录的 `README.md`、`run.bat`、`config.yaml` 复制进去，因此 `src\release` 可直接双击 `run.bat` 运行，布局与 Release ZIP 一致。根目录的这三个文件是唯一真源，请勿在 `src` 下另放副本。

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

检测时会访问第三方服务，出口 IP 会暴露给相应服务。IP 查询为多源并发：ip-api.com 免费 HTTP 接口（未加密，可能被链路观察或篡改）与 ipinfo.io 免费 HTTPS 接口（加密、无需 key、约 5 万次/月，默认开启）并行查询、互相印证；另有 ippure、RIPEstat WHOIS，以及在前述来源未给出欺诈分数时兜底抓取的 scamalytics.com IP 页面。ip-api 结果不应作为高可信安全判断；介意明文 HTTP 无需付费——可注释 `unlock.platforms` 的 ip_native/ip_usage/ip_badges，或把 `unlock.ip_api_url` 换成 `https://pro.ip-api.com/json/?key=你的KEY&fields=...`（付费 Pro），或把 `unlock.ip_https_url` 设为 `off` 仅保留 HTTPS 伴生源（缺少 mobile/proxy/hosting 标记）。保留 `utf8_bom` 与 CSV 注入防护不变。节点测速产生实际流量；`download_mb` 限制的是每轮各并发流读取的响应体总量，并非网络总字节硬上限：协议开销、缓冲、失败后的备用地址和重试都会增加实际流量。订阅链接可能包含访问凭据，请勿分享配置或诊断日志；旧 Git 历史里的凭据不会因删除当前文件而消失。
