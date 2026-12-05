# NekoSpeed 与 node-checker 媒体/AI 逐节点对照

## 方法和范围

- [Actions 实测与诊断附件](https://github.com/antryx/nodechecker/actions/runs/47127710562)；[NekoSpeed 固定版本](https://github.com/KaWaIDeSuNe/NekoSpeed/tree/6c59f3d19ae0742d5a26e7c419548a2a3f8deb67)，GPL-3.0；本项目测试提交 `2f64e01`。如考虑移植代码需先处理许可证兼容性；下面是功能和判定思路评价，不建议直接复制实现。
- 两份订阅均固定提交并校验 SHA-256。node-checker 运行 42 个媒体/AI 项，禁用带宽、延迟、预检和节点级重试；保留默认平台级超时、重试。启用 `-debug`（包括内核诊断日志）。节点诊断最多 5000 行，并发可能混入其他节点的内核日志。
- **未运行对方完整 CLI/runner**：其媒体任务会强制先测延迟，不符合本次约束。使用该项目原始订阅解析器、Mihomo 节点拨号器，以及未经修改的 17 个 checker 函数，通过独立适配器运行；不存在带宽、延迟或拓扑测试。Steam 非本次媒体/AI 范围，未调用；TikTok 原函数存在但不在其默认媒体清单，本次明确额外调用。两边先后执行、检测目标和并发不同，出口和服务响应可能变化。
- NekoSpeed 的媒体及 AI 两组分别并发，每节点总限 120 秒、节点并发 6、单请求 15 秒；node-checker 节点并发 12。判定逻辑、TLS、重试、超时和运行时间不同；即使状态不一致也不能直接断定哪一方正确，更不能替代真实账户/播放测试。
- 节点按**唯一的名称、服务器、端口、协议**匹配，未核验认证、传输、TLS 等完整配置，也没有确认两次实际出口一致；序号从 1 开始。结果全部唯一匹配，本次两方序号也相同。订阅解析器可能跳过不能解析的条目，节点对齐不等于配置等价。
- 对方 HTTP 客户端源码使用传入节点拨号器、禁用环境代理，未发现 HTTP 直连回退；没有做系统级全路径 fail-closed 验证。巴哈姆特会请求匿名设备 ID、播放 token（不是账户登录）；Spotify 只 GET 注册页面，DAZN 和 Perplexity 有不带用户账户的 POST。没有执行 Steam 或原 runner 的其它功能。
- 对方无原生 checker debug 开关；适配器为其请求助手增加节点序号、HTTP 方法/主机/状态及错误类别日志，且启用 Mihomo DEBUG；并未修改各 checker 的请求和判定。对方诊断上传时仅保留适配器日志白名单；未上传对方未清洗内核日志、响应头、正文、查询参数、token 或上游不受控 Info；原始内核日志没有留存，因此不能回看其中所有细节。node-checker 自身诊断附件可能含公开节点信息，保留两天。

## 表格说明

- 单元格为 `node-checker / NekoSpeed(对方地区)`。本项目 `U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`–` 无对应项；对方 `U` unlock、`P` pending、`C` senttocn、`F` failed、`E` reqfailed、`N` na。对方 F 包含 HTTP/页面特征失败，不能一概等同地区封锁；对方 U 也不一定等于有账户或可播放。
- YouTube 是 Premium 页面检测，本项目 `U` 可能注明无会员；Bilibili 指港澳台番剧；OpenAI 对照本项目 ChatGPT 网页。Llama、Perplexity、Sora、Grok 没有直接对应项，表中记 `–`。地区为对方推断，不保证真实性；空地区不代表无地区。本次 Bilibili 均未给出解锁，且汇总仅接受字母地区码，其固定中文标签 `港澳台地区` 不会显示。

## v2rayfree

- 订阅提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`。
- 本项目 16 节点、对方 16 节点，唯一匹配 16；节点拨号器初始化错误 0；两程序退出码均为 0。
- 对方 17 项 × 16 节点 = 272 条：unlock 114、pending 10、senttocn 0、failed 54、reqfailed 94、na 0。

| 序号 | youtube | netflix | disney_plus | bilibili | tiktok | dazn |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/U(RU) | ?/P | R/U | ?/F | ?/F | ?/F |
| 2 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 3 | R/U(US) | U/U(IT) | R/U | ?/F | ?/F | ?/U |
| 4 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 5 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 6 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 7 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 8 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 9 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 10 | U/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 11 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 12 | E/E | ?/E | E/E | E/E | E/E | S/E |
| 13 | E/E | ?/E | E/E | E/E | E/E | E/E |
| 14 | E/E | ?/E | E/E | E/E | E/E | S/E |
| 15 | E/E | ?/E | E/E | E/E | E/E | E/E |
| 16 | E/E | ?/E | E/E | E/E | E/E | S/E |

| 序号 | abema | bahamut | spotify | openai | copilot | gemini |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | U/U |
| 2 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 3 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 4 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 5 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 6 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 7 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 8 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 9 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 10 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | U/U |
| 11 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 12 | E/E | E/E | E/E | E/E | E/E | E/E |
| 13 | E/E | E/E | E/E | E/E | E/E | E/E |
| 14 | E/E | E/E | E/E | E/E | E/E | E/E |
| 15 | E/E | E/E | E/E | E/E | E/E | E/E |
| 16 | E/E | E/E | E/E | E/E | E/E | E/E |

| 序号 | claude | llama | perplexity | sora | grok |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 2 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 3 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 4 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 5 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 6 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 7 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 8 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 9 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 10 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 11 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 12 | E/E | –/E | –/E | –/E | –/E |
| 13 | E/E | –/E | –/E | –/E | –/E |
| 14 | E/E | –/E | –/E | –/E | –/E |
| 15 | E/E | –/E | –/E | –/E | –/E |
| 16 | E/E | –/E | –/E | –/E | –/E |

## shaoyouvip

- 订阅提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`。
- 本项目 13 节点、对方 13 节点，唯一匹配 13；节点拨号器初始化错误 0；两程序退出码均为 0。
- 对方 17 项 × 13 节点 = 221 条：unlock 104、pending 6、senttocn 0、failed 48、reqfailed 63、na 0。

| 序号 | youtube | netflix | disney_plus | bilibili | tiktok | dazn |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | R/U(US) | ?/P | R/U | ?/F | ?/F | ?/F |
| 2 | U/U(RU) | U/U(DE) | U/U | ?/F | U/F | ?/F |
| 3 | U/U(RU) | ?/E | R/U | ?/F | U/F | ?/F |
| 4 | U/U(US) | U/U(US) | U/U | ?/F | U/F | ?/U |
| 5 | U/E | U/E | R/E | ?/E | U/E | ?/E |
| 6 | U/E | U/E | R/E | ?/E | U/E | ?/E |
| 7 | U/U(RU) | U/U(DE) | U/U | ?/F | U/F | ?/F |
| 8 | U/U(RU) | ?/P | R/U | ?/F | U/F | ?/F |
| 9 | U/U(EE) | ?/P | R/U | ?/F | U/F | ?/F |
| 10 | U/U(RU) | ?/P | R/U | ?/F | U/F | ?/F |
| 11 | U/U(RU) | ?/P | R/U | ?/F | U/F | ?/F |
| 12 | E/E | ?/E | E/E | E/E | E/E | E/E |
| 13 | R/U(US) | ?/P | R/U | ?/F | U/F | ?/F |

| 序号 | abema | bahamut | spotify | openai | copilot | gemini |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/U(JP) | ?/F | U/U | U/U(IT) | U/U | ?/E |
| 2 | ?/U(JP) | ?/F | U/U | U/U(DE) | U/U | R/U |
| 3 | ?/U(JP) | ?/F | U/U | U/E | U/E | E/E |
| 4 | ?/U(JP) | ?/F | U/U | U/U(US) | U/U | U/U |
| 5 | ?/E | ?/E | U/E | U/E | U/E | R/E |
| 6 | ?/E | ?/E | U/E | U/E | U/E | U/E |
| 7 | ?/U(JP) | ?/F | U/U | U/U(DE) | U/U | R/U |
| 8 | ?/U(JP) | ?/F | U/U | U/U(NL) | U/U | E/E |
| 9 | ?/U(JP) | ?/F | U/U | U/U(FI) | U/U | ?/E |
| 10 | ?/U(JP) | ?/F | U/U | U/U(NL) | U/U | ?/E |
| 11 | ?/U(JP) | ?/F | U/U | U/U(NL) | U/U | ?/E |
| 12 | E/E | E/E | E/E | E/E | E/E | E/E |
| 13 | ?/U(JP) | ?/F | U/U | U/U(US) | U/U | U/U |

| 序号 | claude | llama | perplexity | sora | grok |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/F(IT) | –/U | –/U(IT) | –/U(IT) | –/U |
| 2 | ?/F(DE) | –/U | –/U(DE) | –/U(DE) | –/U |
| 3 | ?/E | –/E | –/U | –/U(NL) | –/E |
| 4 | ?/F(US) | –/U | –/U(US) | –/U(US) | –/U |
| 5 | ?/E | –/E | –/E | –/E | –/E |
| 6 | ?/E | –/E | –/E | –/E | –/E |
| 7 | ?/F(DE) | –/U | –/U(DE) | –/U(DE) | –/U |
| 8 | ?/F(NL) | –/U | –/U(NL) | –/U(NL) | –/U |
| 9 | ?/F(FI) | –/U | –/U(FI) | –/U(FI) | –/U |
| 10 | ?/F(NL) | –/U | –/U(NL) | –/U(NL) | –/U |
| 11 | ?/F(NL) | –/U | –/U(NL) | –/U(NL) | –/U |
| 12 | E/E | –/E | –/E | –/E | –/E |
| 13 | ?/F(US) | –/U | –/U(US) | –/U(US) | –/U |

## 差异与值得借鉴的部分

1. **Disney 差异最大，不能把主页可达视为播放解锁。** v2rayfree 有 11 个节点本项目 R、对方 U；shaoyouvip 有 7 个。对方只检查主页不跟随跳转时的 Location、特定文案及状态小于 400；普通主页/重定向可以通过，但不证明内容可播放。本项目的认证和地区信号也可能受到风控，需同一出口、同时间对照服务响应和真实播放。
2. **Abema 的 JP 标签证据不足。** v2rayfree 11、shaoyouvip 10 个节点出现本项目未知/对方 U(JP)。源码只要首页 HTTP 200 就固定写 JP，没有实际核实出口或播放地区。可借鉴项目中分离可达、地区及播放能力的结果结构，但不应照搬固定 JP 的判定。
3. **Netflix 有实质误报风险。** 对方依次请求两个影片页，仅靠是否包含 `Oh no!` 判全解锁或仅自制，不校验 HTTP 状态或确认页面类型，错误页只要不含该字符串就可能被判可看。本次 v2rayfree 的 10 个本项目未知/对方 pending，以及 shaoyouvip 的 6 个，值得逐响应复核，但本次不能单凭差异断定误报。可借鉴“非自制/自制分层”的呈现，而需增加有效页面、状态和边界测试。
4. **TikTok 结果差异不等于谁误判。** shaoyouvip 有 9 个本项目 U/对方 F；对方额外调用的未注册 checker 依赖单个分享页及页面 `region`，无该字段也判 F。应把字段缺失、WAF 或页面结构变化视为证据不足，不能直接当地区封锁。
5. **YouTube 和 AI 判定需加强证据。** 对方 YouTube 页面无地区码即记 `senttocn` 并填 CN；缺失字段不能证明送中。OpenAI 三次请求中只要没有特定封锁关键字就可判 U，没有核验 HTTP 状态或响应类型；错误页可能误报。Claude 对非 200 直接 F，可能只是风控。Llama、Perplexity 对无凭据 401 标为 U，是 API 可达线索，不是账号可用；Sora 根据 trace 国家和静态名单推断，名单时效及个人权限均未验证。Grok 则依赖主页状态与文字。可借鉴对多个 AI 服务的覆盖和把地区来源显示出来，但应分开“可达/地区线索/实际可用”，并测试异常页面。
6. **Bilibili 番剧播放接口值得作为候选信号**：带随机 session 检查指定剧集 playurl 的 `code`，较单纯主页可达更贴近媒体能力；仍需校验 JSON 字段实际存在、地区、剧集授权变化及 WAF，避免空 JSON 的零值 `code` 被当成功。本次两订阅均为本项目未知/对方 F 或网络错误，不能证明其在港澳台真实可播放。
7. **工程上可借鉴**：同一节点并发运行独立 checker 并统一规范化状态、支持额外地区字段、对单项 panic 隔离；但应增加对超时和状态含义的细分、明确探针是否有匿名设备/token 等副作用、避免在结果或日志中泄露服务返回内容。

以上是该固定版本及本次时间窗口的观察，并非对服务真实解锁的认证；其他项目仍需逐个实测。完整代码逐文件逐行审计也尚未完成。
