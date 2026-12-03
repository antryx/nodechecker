# AutoMergePublicNodes-Optimized 与 Gemini-Config-Checker：两订阅逐节点对照

## 测试范围与边界

- [复跑 Actions 和诊断附件](https://github.com/antryx/nodechecker/actions/runs/47133790285)，本项目提交 `a924d09`。固定对照版本：[AutoMergePublicNodes-Optimized `65462b1`](https://github.com/LeilaoMi/AutoMergePublicNodes-Optimized/tree/65462b1dd71dd0820e4dfd2b1425dc986df1c528)、[Gemini-Config-Checker `cc9e8b9`](https://github.com/MatinSenPai/Gemini-Config-Checker/tree/cc9e8b9dd2ef2db4f591e6373cd484eb2fdd05dc)；两者均为 MIT。
- 两订阅固定提交并核验 SHA-256。node-checker 运行 42 项媒体/AI，禁用延迟、带宽、预检和节点级重试，保留默认平台级超时/重试，启用 `-debug` 与内核日志（最多 5000 行/节点，并发时可能混入其他节点）。三方依次运行，出口、时间、并发和指纹可变，表中差异不是错误的直接证明。
- **AutoMerge** 原完整流程先做连通、延迟和带宽测试，成功后才附加解锁检测；本次没有运行该流程、sing-box 或其独立解析器，只调用原始 `_check_unlocks` 函数并绕过前置门槛。借助本项目解析器及 Mihomo 节点，通过本地 SOCKS → CONNECT 桥调用它的 Netflix 和 ChatGPT 检查。保留原默认整体 4 秒、每请求 2 秒预算；补充 aiohttp 请求结束/异常诊断，没有修改判定函数。测试有别于原版只对前置测试成功的节点运行：弱节点也会出现在表中。
- **Gemini-Config-Checker** 的正式地区检查明确要求 Google 登录态，原工作流还先做连通/延迟测试；本次不登录、不使用账户或 Cookie，也不做连接测速。直接调用其浏览器 `region` 函数做**访客态观察**，不是运行完整项目或其登录态正式检查。为接受空 Cookie，把辅助函数返回的空列表由 JSON `null` 改为 `[]`；原地区判定函数保持不变。使用本项目解析器与节点拨号器，而非原项目 Xray 解析/链路。
- 浏览器以单独用户运行，防火墙规则阻止该用户非环回 IPv4/IPv6 出站，访问 Google 通过节点的本地 SOCKS → CONNECT 桥；SOCKS 只允许所列 Google/Netflix/OpenAI 域名的 443 端口，其他第三方资源被拒绝，可能改变页面加载结果。未做系统级全面防泄漏证明。浏览器使用 `--no-sandbox`、禁用 QUIC 和后台网络；没有登录任何账户。
- 两项目均不是原版完整运行：AutoMerge 跳过前置门槛；Gemini 绕开登录门槛、连接测试和原有节点解析器。访客态下 `ok` **不是登录后可用或地区解锁的证明**，`signin` 也不是地区封锁。浏览器适配每节点上限 65 秒、并发 4；原页面探测上限 50 秒。
- 两个对照使用同一 node-checker 解析器，按节点序号、名称和服务器对齐，是同源解析而非独立解析交叉验证；未复核所有代理配置，也未确认各次实际出口相同。
- 对方原探针没有独立的完整 debug 开关；已记录可用的请求主机、响应状态/异常类别、SOCKS 转发与浏览器阶段结果，不记录 Google 账户、响应正文、请求头或 Cookie。桥接内核 DEBUG 和 node-checker 诊断也随附件保留两天，可能包含公开节点信息。首次运行浏览器因配置目录权限失败，不作为本报告实测结果。

## 结果阅读

- 本项目：`U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过。AutoMerge：`T` / `F` 为原布尔结果；括号为补充记录的 HTTP 状态或异常。**F 把限制、重定向、网络异常、超时都混在一起，不能直接读成受限。** 事件未记录时用 `–`，不代表没有请求。
- Gemini 项目：`signin` 登录页、`ok` 原函数的访客页特征判断、`error` 页面未能判定/超时，均不是登录态地区判定。`ok` 可能只是访客页面含有 “Gemini” 字样；两项页面分开显示。Studio 没有本项目一一对应的检测。

## v2rayfree

- 订阅提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`。16/16 节点同源对齐；两个适配器初始化/浏览器函数异常各 0/0；三程序退出码 0。
- 访客 Studio：signin 11、error 5；访客 Gemini：ok 11、error 5。页面 `error` 已包含在这些统计中，与函数调用异常分开计数。

| 序号 | 本项目 Netflix | AutoMerge Netflix | 本项目 ChatGPT | AutoMerge ChatGPT | 本项目 Gemini | 访客 AI Studio | 访客 Gemini |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ? | F(301) | U | T(200) | U | signin | ok |
| 2 | ? | F(301) | U | T(200) | ? | signin | ok |
| 3 | U | F(301) | U | T(200) | ? | signin | ok |
| 4 | ? | F(301) | U | T(200) | ? | signin | ok |
| 5 | ? | F(301) | U | T(200) | ? | signin | ok |
| 6 | ? | F(301) | U | T(200) | ? | signin | ok |
| 7 | ? | F(301) | U | T(200) | ? | signin | ok |
| 8 | ? | F(301) | U | T(200) | ? | signin | ok |
| 9 | ? | F(301) | U | T(200) | ? | signin | ok |
| 10 | ? | F(301) | U | T(200) | U | signin | ok |
| 11 | ? | F(301) | U | T(200) | ? | signin | ok |
| 12 | ? | F(TimeoutError) | E | F(TimeoutError) | E | error | error |
| 13 | ? | F(ClientOSError) | E | F(ClientOSError) | E | error | error |
| 14 | ? | F(TimeoutError) | E | F(TimeoutError) | E | error | error |
| 15 | ? | F(ProxyError) | E | F(ProxyError) | E | error | error |
| 16 | ? | F(TimeoutError) | E | F(TimeoutError) | E | error | error |

## shaoyouvip

- 订阅提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`。13/13 节点同源对齐；两个适配器初始化/浏览器函数异常各 0/0；三程序退出码 0。
- 访客 Studio：signin 7、error 6；访客 Gemini：ok 8、error 5。页面 `error` 已包含在这些统计中，与函数调用异常分开计数。

| 序号 | 本项目 Netflix | AutoMerge Netflix | 本项目 ChatGPT | AutoMerge ChatGPT | 本项目 Gemini | 访客 AI Studio | 访客 Gemini |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ? | F(301) | U | T(200) | ? | signin | ok |
| 2 | U | F(ClientOSError) | U | F(ClientOSError) | R | signin | ok |
| 3 | ? | F(301) | U | T(200) | E | error | error |
| 4 | U | T(200) | U | T(200) | ? | signin | ok |
| 5 | U | F(ProxyError) | U | F(ProxyError) | R | error | error |
| 6 | U | F(ProxyError) | U | F(ProxyError) | U | error | error |
| 7 | U | F(ClientOSError) | U | F(ClientOSError) | R | error | ok |
| 8 | ? | F(301) | U | T(200) | E | error | error |
| 9 | ? | F(301) | U | T(200) | ? | signin | ok |
| 10 | ? | F(301) | U | T(200) | ? | signin | ok |
| 11 | ? | F(301) | U | T(200) | ? | signin | ok |
| 12 | ? | F(TimeoutError) | E | F(TimeoutError) | E | error | error |
| 13 | ? | T(200) | U | T(200) | U | signin | ok |

## 分别评价与建议

### 1. AutoMergePublicNodes-Optimized

- **Netflix：** v2rayfree 11 个节点拿到 301，原函数因 `allow_redirects=False` 和只认 HTTP 200 全记 F，其中一个本项目为 U；shaoyouvip 六个节点为 301/F，两个为 200/T，另五个为网络错误/F。重定向不一定是不可看，网络异常也不等于受限；反过来 HTTP 200 也未验证页面内容或播放。因此这些布尔结果不应直接替换本项目分级判断。
- **ChatGPT：** v2rayfree 11 个 `U/T(200)`，shaoyouvip 8 个 `U/T(200)`；shaoyouvip 另有四个本项目 U、对方因连接错误为 F。对方从 Cloudflare trace 的 `loc` 与静态不支持地区列表推断，未验证账户、API 或实际服务可用；列表会过期，trace 地区和服务判定也可能不同。差异可能由运行时点、两秒预算或出口变化造成。
- **值得借鉴：** 将可选能力与筛选结果分开输出，避免某个服务拖累节点整体结论；可保存 HTTP 状态、异常和地区证据。但应把超时、重定向、未知地区、风控与明确限制分开，而非默认 `false`；能力检测建议采用明确的可用/受限/未知/网络错误状态。

### 2. Gemini-Config-Checker

- **正式功能值得借鉴**：把 AI Studio 与 Gemini 分开判断，并在用户明确授权、自己本地登录的浏览器中观察登录后页面及异步地区提示，比单次无登录 HTTP 探针更贴近个人实际使用；仍应明确账号、年龄、产品及安全风控影响，不能将其结果推广给所有账号。
- **本次不能给出正式地区解锁率。** v2rayfree 的 11 个访客 Gemini `ok` 同时对应 Studio `signin`，另外 5 个均为页面 `error`；shaoyouvip 访客 Gemini `ok` 为 8 个、`error` 为 5 个，Studio `signin` 为 7 个、`error` 为 6 个。访客 `ok` 与本项目 Gemini 的 U/R/?/E 出现差异，并不说明实际账号可用或任何一方判错。
- 该项目原版浏览器判定根据页面文字、URL 和固定等待窗口推断；页面加载、语言、跳转、代理策略及前置连通门槛都可能改变结果。本次资源域名白名单、跳过前置测试和无登录状态更进一步限制了可比性。建议保留明确的“需登录/超时/可达/受限”而非将访客页面成功当作解锁。

本报告只覆盖列明的探针与固定版本；其余项目尚需继续逐个比较。整个 node-checker 的逐文件逐行审计仍未完成。
