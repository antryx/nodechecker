# ipcheck-plus 与 node-checker：媒体和 AI 检查对照

## 进度和证据

- 清单 **15/41 已形成对照或审查**，其中 **14/41 有订阅实测**（ProxyKit 的一份订阅只有部分节点匹配）；BestSub 仅离线审查，另有 3 项初筛/源码查看不计入完成。不是清单前 15 项均已完成。
- 上游 [dy0422/ipcheck-plus 固定提交 `a4cddbb57103c1e948bf281fd15c73af1fc04334`](https://github.com/dy0422/ipcheck-plus/tree/a4cddbb57103c1e948bf281fd15c73af1fc04334)，MIT，脚本版本 0.2.0；本项目实测适配器提交 `6d5ff4e`。证据：[双订阅运行及诊断附件](https://github.com/antryx/nodechecker/actions/runs/47350003900)、[完整矩阵分片](https://github.com/antryx/nodechecker/actions/runs/47351262080)、[合成判定边界](https://github.com/antryx/nodechecker/actions/runs/47351356645)。

## 测试范围和限制

- 调用上游原脚本 22 个媒体/AI 服务函数（含 `--full` 增加的 DMM、Bilibili、TVB、Bahamut），不是完整运行主程序、输出仪表盘或上游订阅解析。跳过公网 IP/地理、DNSBL、风险、路由、测速和本地 DNS 查询；上游函数中 `first_ip`、`route_summary` 替换为空，因此不比较出口和路由列。Cloudflare trace 仍由 AI 函数经代理请求，其 IP 不保存；Disney 请求匿名 device assertion，不登录也不保存 assertion。
- 测试时两边顺序运行。上游通过本项目解析器的逐节点 HTTP CONNECT 桥，清空代理环境、禁用 curl 用户配置、明确代理并禁止 bypass，限制初始请求及重定向为 HTTPS。该限制和取消路由查询不同于原脚本。curl 保留默认 TLS 验证；本地坏代理对 22 项均返回 ERROR 或 UNKNOWN，Actions 坏代理对 ChatGPT 返回 UNKNOWN；只是特定故障情景的防直连检查。单请求上限 12 秒，上游适配器全局并发 16 项，与脚本原本串行不同，可能改变结果。上游重定向被 curl `-L` 跟随，HTTP 目标跳转会被本适配器阻止。
- 本项目启用 42 项媒体/AI，关闭速度/延迟、预检和节点级重试，保留默认平台级超时/重试。日志开启 debug 和内核诊断（每节点最多 5000 行，并发时可能混入其他节点）。仅验证同索引、名称、服务器相同，没有核验完整节点配置或实际出口；时间、负载、请求与重试差异均可能影响结果，故不是同时同响应的准确率/真值测试。
- 适配器结果保存节点序号、名称、服务器及每项状态和筛选出的 2–3 位大写地区文本；不保存响应正文、Cookie、设备断言、HTTP 状态码、trace 出口 IP 或完整 URL（服务器字段本身可能是节点 IP）；上游输出中的 detail 也未保留。运行诊断附件可能含公开节点信息，保留两天。地区字段只做格式过滤，没有 ISO 校验；状态相同不等于检测目的或响应内容相同。

## 检测方法与主要发现

1. **YouTube 地区提取有可复现的字段名问题。** 上游匹配 `"countryCode":"XX"` 或 `"GL":"XX"` 后再次提取首个大写双字母；合成输入 `"GL":"US"` 输出 `UNLOCKED/GL`，即键名被误认成地区。另外合成同时包含 `countryCode` 和 `Premium is not available` 时优先判 `UNLOCKED`。实际 v2rayfree 11 项及 shaoyouvip 2 项均输出 GL，其中 10 项本项目为 R。**GL 也是有效 ISO 代码（格陵兰）**；没有保存原始页面，因此不能确定实测 GL 来自键名还是值，也不能断言实际页面含限制词。YouTube 检查的是 Premium 页面，不等于普通视频播放。
2. **ChatGPT 正向条件较弱。** 上游先查 `unsupported_country`、再查 iOS 正文 `VPN`，否则只要 compliance 或 iOS 正文非空即判 UNLOCKED；不校验 HTTP 状态。合成普通错误页可触发 UNLOCKED，不能据此断言此次实测是误报。本轮 v2rayfree 11 项本项目 U/上游 U、shaoyouvip 2 项 U/U，但没有保留 HTTP 状态或正文证明真实功能。
3. **Disney 设备断言不是完整播放资格。** 上游看到设备响应包含 `"assertion"` 即判 UNLOCKED；v2rayfree 有 11 项本项目 R/上游 U，shaoyouvip 1 项 R/U。原脚本未验证完整播放权限；两侧 API 和时间不同，不能断言谁正确。
4. **TikTok 按提取到的地区优先判断。** 上游 v2rayfree 11 项本项目未知/上游 U(IT)，shaoyouvip 1 项未知/U(IT)、1 项 U/U(US)。合成页面同时含地区和 `captcha` 时仍判 U，因为地区分支先于挑战检测；无法证明实测页有挑战。
5. **REACHABLE 不是解锁。** Reddit、Max、Hulu、DAZN、DMM、Bilibili、TVB、Bahamut、Gemini、AI-Studio、Perplexity、Poe 仅检查跟随跳转后的网页 HTTP 状态，401/403 亦明确标为 REACHABLE。Sora、Claude、Copilot、Grok 用 trace 和网页状态：有 trace 地区时甚至 HTTP 000 也可 REACHABLE；无地区时只要状态不是 000 则 REACHABLE。合成 403 在 Gemini、Claude 都为 REACHABLE；此处无实测状态码，不能说具体 REACHABLE 由 403 导致。例如 v2rayfree Claude 11 项本项目未知/上游 P；两边含义不同。
6. **Netflix ORIGINAL 是网页状态推断。** 两个固定标题分别请求；非自制标题 200 且最终 URL 含 `/xx/title/` 判 FULL，否则自制标题 200 就判 ORIGINAL。v2rayfree 为 11 项 ORIGINAL、5 项 ERROR，其中本项目多数 Netflix 为未知；不能由此证明账号或播放实际可用。
7. **失败和不确定较多。** shaoyouvip 286 项中 198 ERROR、44 UNKNOWN；第 5、6 节点本项目部分 U/R 而上游大多失败，可能有时间或网络变化，不可凭此得出工具整体准确率。

## 完整逐节点矩阵

单元格为 `node-checker / ipcheck-plus(地区)`；node-checker：`U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`O` observed、`–` 无可直接对应项。上游：`U` UNLOCKED、`F` FULL、`O` ORIGINAL、`P` REACHABLE、`?` UNKNOWN、`E` ERROR、`B` BLOCKED、`C` CHALLENGE、`A` PARTIAL、`X` 适配错误。上游 `P` 不代表解锁，`O` 不证明实际播放；两边的 U 等字符各自的语义也不必然等价。

Bilibili 上游只检查首页，无法对应本项目大陆/港澳台剧集探针，标 `–`；Reddit、Sora、AI-Studio、Grok、Perplexity、Poe 在本项目无同名项也标 `–`。其余名称相似但探针和判断标准不必相同，尤其网页可达与解锁不能视为一致。上游 ChatGPT 对应本项目网页项、YouTube 对应 Premium、Max 对应 HBO Max、TVB 对应 MyTV Super。

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`，SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；同源匹配 16/16，适配器错误 0，两边退出码 0/0。
- 上游 352 条：ORIGINAL 11、UNLOCKED 55、REACHABLE 176、ERROR 90、UNKNOWN 20。

#### 检测项 1–6

| 序号 | Netflix | DisneyPlus | PrimeVideo | YouTube | TikTok | Reddit |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/O | R/U | U/U(IT) | U/U(GL) | ?/U(IT) | –/P |
| 2 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 3 | U/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 4 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 5 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 6 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 7 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 8 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 9 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 10 | ?/O | R/U | U/U(IT) | U/U(GL) | ?/U(IT) | –/P |
| 11 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 12 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 13 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 14 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 15 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 16 | ?/E | E/? | E/? | E/? | E/E | –/E |

#### 检测项 7–12

| 序号 | Max | Hulu | DAZN | DMM | Bilibili | TVB |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 2 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 3 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 4 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 5 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 6 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 7 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 8 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 9 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 10 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 11 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 12 | E/E | E/E | E/E | E/E | –/E | E/E |
| 13 | E/E | E/E | E/E | E/E | –/E | E/E |
| 14 | E/E | E/E | S/E | E/E | –/E | E/E |
| 15 | E/E | E/E | E/E | E/E | –/E | E/E |
| 16 | E/E | E/E | E/E | E/E | –/E | E/E |

#### 检测项 13–18

| 序号 | Bahamut | ChatGPT | Sora | Claude | Gemini | AI-Studio |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | U/P | –/P |
| 2 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | ?/P | –/P |
| 3 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | ?/P | –/P |
| 4 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | R/P | –/P |
| 5 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | ?/P | –/P |
| 6 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | ?/P | –/P |
| 7 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | R/P | –/P |
| 8 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | ?/P | –/P |
| 9 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | ?/P | –/P |
| 10 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | U/P | –/P |
| 11 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | ?/P | –/P |
| 12 | E/E | E/? | –/E | E/E | E/E | –/E |
| 13 | E/E | E/? | –/E | E/E | E/E | –/E |
| 14 | E/E | E/? | –/E | E/E | E/E | –/E |
| 15 | E/E | E/? | –/E | E/E | E/E | –/E |
| 16 | E/E | E/? | –/E | E/E | E/E | –/E |

#### 检测项 19–22

| 序号 | Copilot | Grok | Perplexity | Poe |
|---:|:---:|:---:|:---:|:---:|
| 1 | U/P(IT) | –/P(IT) | –/P | –/P |
| 2 | U/P(IT) | –/P(IT) | –/P | –/P |
| 3 | U/P(IT) | –/P(IT) | –/P | –/P |
| 4 | U/P(IT) | –/P(IT) | –/P | –/P |
| 5 | U/P(IT) | –/P(IT) | –/P | –/P |
| 6 | U/P(IT) | –/P(IT) | –/P | –/P |
| 7 | U/P(IT) | –/P(IT) | –/P | –/P |
| 8 | U/P(IT) | –/P(IT) | –/P | –/P |
| 9 | U/P(IT) | –/P(IT) | –/P | –/P |
| 10 | U/P(IT) | –/P(IT) | –/P | –/P |
| 11 | U/P(IT) | –/P(IT) | –/P | –/P |
| 12 | E/E | –/E | –/E | –/E |
| 13 | E/E | –/E | –/E | –/E |
| 14 | E/E | –/E | –/E | –/E |
| 15 | E/E | –/E | –/E | –/E |
| 16 | E/E | –/E | –/E | –/E |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`，SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`；同源匹配 13/13，适配器错误 0，两边退出码 0/0。
- 上游 286 条：ORIGINAL 2、UNLOCKED 10、REACHABLE 32、ERROR 198、UNKNOWN 44。

#### 检测项 1–6

| 序号 | Netflix | DisneyPlus | PrimeVideo | YouTube | TikTok | Reddit |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/O | R/U | U/U(IT) | R/U(GL) | ?/U(IT) | –/P |
| 2 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 3 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 4 | U/O | U/U | ?/U(US) | U/U(GL) | U/U(US) | –/P |
| 5 | U/E | R/? | U/? | U/? | U/E | –/E |
| 6 | U/E | R/? | U/? | U/? | U/E | –/E |
| 7 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 8 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 9 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 10 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 11 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 12 | ?/E | E/? | E/? | E/? | E/E | –/E |
| 13 | ?/E | E/? | E/? | E/? | E/E | –/E |

#### 检测项 7–12

| 序号 | Max | Hulu | DAZN | DMM | Bilibili | TVB |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/P | ?/P | ?/P | U/P | –/P | ?/P |
| 2 | E/E | E/E | E/E | E/E | –/E | E/E |
| 3 | E/E | E/E | E/E | E/E | –/E | E/E |
| 4 | U/P | U/P | ?/P | U/P | –/P | ?/P |
| 5 | U/E | ?/E | ?/E | U/E | –/E | ?/E |
| 6 | U/E | ?/E | ?/E | U/E | –/E | ?/E |
| 7 | E/E | E/E | E/E | E/E | –/E | E/E |
| 8 | E/E | E/E | E/E | E/E | –/E | E/E |
| 9 | E/E | E/E | E/E | E/E | –/E | E/E |
| 10 | E/E | E/E | E/E | E/E | –/E | E/E |
| 11 | E/E | E/E | E/E | E/E | –/E | E/E |
| 12 | E/E | E/E | E/E | E/E | –/E | E/E |
| 13 | E/E | E/E | E/E | E/E | –/E | E/E |

#### 检测项 13–18

| 序号 | Bahamut | ChatGPT | Sora | Claude | Gemini | AI-Studio |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/P | U/U(IT) | –/P(IT) | ?/P(IT) | R/P | –/P |
| 2 | E/E | E/? | –/E | E/E | E/E | –/E |
| 3 | E/E | E/? | –/E | E/E | E/E | –/E |
| 4 | ?/P | U/U(US) | –/P(US) | ?/P(US) | ?/P | –/P |
| 5 | ?/E | U/? | –/E | ?/E | U/E | –/E |
| 6 | ?/E | U/? | –/E | ?/E | U/E | –/E |
| 7 | E/E | E/? | –/E | E/E | E/E | –/E |
| 8 | E/E | E/? | –/E | E/E | E/E | –/E |
| 9 | E/E | E/? | –/E | E/E | E/E | –/E |
| 10 | E/E | E/? | –/E | E/E | E/E | –/E |
| 11 | E/E | E/? | –/E | E/E | E/E | –/E |
| 12 | E/E | E/? | –/E | E/E | E/E | –/E |
| 13 | E/E | E/? | –/E | E/E | E/E | –/E |

#### 检测项 19–22

| 序号 | Copilot | Grok | Perplexity | Poe |
|---:|:---:|:---:|:---:|:---:|
| 1 | U/P(IT) | –/P(IT) | –/P | –/P |
| 2 | E/E | –/E | –/E | –/E |
| 3 | E/E | –/E | –/E | –/E |
| 4 | U/P(US) | –/P(US) | –/P | –/P |
| 5 | U/E | –/E | –/E | –/E |
| 6 | U/E | –/E | –/E | –/E |
| 7 | E/E | –/E | –/E | –/E |
| 8 | E/E | –/E | –/E | –/E |
| 9 | E/E | –/E | –/E | –/E |
| 10 | E/E | –/E | –/E | –/E |
| 11 | E/E | –/E | –/E | –/E |
| 12 | E/E | –/E | –/E | –/E |
| 13 | E/E | –/E | –/E | –/E |

## 可借鉴与改进建议

- 可借鉴上游把“可达”“挑战”“未知”“部分可用”和真正的解锁分开展示；继续为节点检测结果保留可审计的分阶段证据。
- ChatGPT 应校验 HTTP 状态及预期 JSON 结构，不以任意非空页面当成功；YouTube/TikTok 等应优先识别挑战和明确限制，再提取结构化地区字段。地区需区分响应字段、实际出口与语言设置。
- Disney 设备断言、Netflix 标题页、服务首页可达分别是不同强度的证据，应避免直接宣称账号、播放或模型可用。保存脱敏 HTTP 状态、阶段和判定理由，避免保存令牌、IP 与正文，以便复核。

本报告仅覆盖固定提交与上述检测范围，不构成上游全仓安全审计。
