# SubLinkPro 与 node-checker：7 项解锁检测对照

## 范围与方法

- [两订阅实测、诊断附件和逐项证据](https://github.com/antryx/nodechecker/actions/runs/47323799959)；[上游固定提交 `16c46d93cf1221ee18c9cdd01c3e184a30469a25`](https://github.com/ZeroDeng01/sublinkPro/tree/16c46d93cf1221ee18c9cdd01c3e184a30469a25)，MIT；本项目实测提交 `44c4b22`。仅是这次、这些节点、这两个固定订阅的观察，不代表长期准确率。
- 上游原流程将解锁检测接入节点测速。本次按不测带宽/延迟的要求，**绕开原测速、任务调度和上游订阅解析**，直接调用上游未改动的 7 个注册 checker；不是完整原版测速流程。用本项目解析的同一快照和节点，逐节点经仅支持 CONNECT 的本地代理桥连接（没有设计直连回退）。并发：节点 4、每节点上游 checker 3；单请求 5 秒；一般最多跟随 5 次重定向，Bahamut 保持其独立 cookie jar 和禁止重定向及内部重试。
- 有意留空上游 `LandingCountry`；完整流程可能传入出口国家，例如 CN 会改变 Gemini 判断及多项返回地区，所以**本次结果不等同完整流程**。重定向到明文 HTTP 时桥会拒绝；适配器和上游直接用 Mihomo 出口并不完全等价。对方延用上游关闭目标 TLS 证书验证的行为，故无法以该测试证明端点身份；本项目不因此被断言采用相同 TLS 策略。
- 本项目启用全部 42 个媒体/AI 平台、平台级默认超时和重试，关闭测速、延迟、预检和节点级重试；开启 debug 和内核日志（每节点最多 5000 行，并发可能混入其他节点）。两边依次运行，时点、网络、并发、重试和出口可能变化；按序号、名称、服务器匹配，未核对完整配置及实际出口 IP。错误可能为连接/超时等，不可当作地区受限。失效代理冒烟测试 7 项均为 error；仅说明这一故障情景，没有证明全部路径都防泄漏。原上游 `services/unlock` 单元测试通过。
- 上游 Disney 会发匿名设备、令牌和 Graph 请求；Bahamut 会生成设备 ID、请求播放令牌；YouTube 使用上游内置 Cookie。这些不是登录账户验证，且会对服务端产生请求。适配器不记录请求/响应正文、Cookie、令牌、鉴权头、URL 路径和查询；仅留方法、主机及状态/错误。上游原始 Reason/Detail 不保存。诊断可能含公开节点信息，附件保留两天。

## 阅读说明

- 每格 `node-checker / SubLinkPro状态(地区)`：本项目 `U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`–` 缺记录；上游 `A` available、`P` partial、`R` restricted、`N` unsupported、`E` error、`?` unknown。地区为空省略，非空仅是上游提供的代码，**不一定可靠或等于实际出口**。状态定义、请求端点和判定条件不同，不能机械等同；上游部分状态例如 Netflix 的 P 是仅 Originals 的推断，不代表登录后实测播放。
- YouTube 对照 YouTube Premium；OpenAI 对照本项目 `chatgpt_web`；其他名称与本项目同名。顺序号只代表固定快照中本项目解析器的索引。

## 主要发现

1. **Claude：实测出现可复现的假阳性边界。** v2rayfree 前 11 个和 shaoyouvip 的第 1、4 个节点，适配器记录 `claude.ai` HTTP 403，上游都判 A，而本项目均为未知。上游先判断最终 URL 是否为 Claude 首页，后检查 403，因此原 URL 的 403 可以命中 available；[隔离单元测试](https://github.com/antryx/nodechecker/actions/runs/47325060763)验证了这一条件。[实测状态证据](https://github.com/antryx/nodechecker/actions/runs/47325170022)。受 TLS 未验证等限制，不应将 403 解释成确定的地区封锁，也不能把 A 当作可登录证明。
2. **OpenAI：判定过于宽松。** 同一批 13 个节点在 iOS 入口实际得到 HTTP 403、compliance 入口 200，上游仍判 A；其逻辑只检查两段正文中特定的 `unsupported_country`/`vpn` 字样，不检查成功状态。独立单元测试确认两端 HTTP 500、普通错误正文也会判 A。这不证明实际 403 的具体原因，也不证明本项目 U 就一定正确。
3. **Gemini：缺少成功标记即判受限。** v2rayfree 有 8 项本项目未知、上游 R，另有 1 项 U/R；shaoyouvip 有 1 项未知/R 和 1 项 U/R。隔离测试确认普通 HTTP 200 页面缺上游标记也会判 R，因此风控页或页面变化可能误报。两边探针不同且不同时，不足以确定实际地区。
4. **Netflix 和 YouTube：语义与地区需谨慎。** v2rayfree 有 10 项本项目未知/上游 P(IT)，shaoyouvip 有 1 项；这是上游根据两个标题页面的文本推断 Originals-only，非订阅和播放测试，提取到 IT 也非 IP 国家验证。YouTube 分别有 9、1 项本项目 R/上游 N，另有 v2rayfree 1 项 U/N；N 为上游 unsupported，可能是页面文字判断而非可购买或账户实际状态。
5. **稳定性差异显著。** shaoyouvip 上游 91 项中 77 项 error；其中第 5、6 节点本项目部分项目有 U/R，而随后上游全项 error。这可能是节点或时点变化，不能从这些数据推断某个检测器更准确。Bahamut 在各 11、2 个非错误结果中均为 N、本项目未知；上游可能将 HTML 拦截页或 token 判断失败视为不支持，不能只凭 N 确定播放区。

## 完整矩阵

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`。基线与适配器退出码 0/0，身份匹配 16/16，适配器错误 0。
- 上游 112 条：unsupported 21、available 25、restricted 21、partial 10、error 35。

| 序号 | Netflix | Disney+ | YouTube Premium | OpenAI / ChatGPT | Gemini | Claude | Bahamut |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/P(IT) | R/R | U/N | U/A | U/R | ?/A | ?/N |
| 2 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 3 | U/A | R/R | R/N | U/A | R/R | ?/A | ?/N |
| 4 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 5 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 6 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 7 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 8 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 9 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 10 | ?/P(IT) | R/R | U/A(US) | U/A | U/A | ?/A | ?/N |
| 11 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 12 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 13 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 14 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 15 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 16 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`。基线与适配器退出码 0/0，身份匹配 13/13，适配器错误 0。
- 上游 91 条：unsupported 3、available 7、restricted 3、partial 1、error 77。

| 序号 | Netflix | Disney+ | YouTube Premium | OpenAI / ChatGPT | Gemini | Claude | Bahamut |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/P(IT) | R/R | R/N | U/A | ?/R | ?/A | ?/N |
| 2 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 3 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 4 | U/A | U/A(US) | U/A(US) | U/A | U/R | ?/A | ?/N |
| 5 | U/E | R/E | U/E | U/E | R/E | ?/E | ?/E |
| 6 | U/E | R/E | U/E | U/E | U/E | ?/E | ?/E |
| 7 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 8 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 9 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 10 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 11 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 12 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |
| 13 | ?/E | E/E | E/E | E/E | E/E | E/E | E/E |

## 建议

- 对上游 Claude：先处理 HTTP 错误/403，再基于规范化最终 URL 和可验证的成功证据判断；对 OpenAI：先校验状态及结构化响应，错误页或缺失关键标记应为未知，而非默认可用。
- Gemini 标记缺失应考虑未知而非直接受限；Bahamut 的通用 HTML 错误页与明确地区提示应分开。Netflix 的国家和 Originals 推断应注明证据来源，避免将字符串或路径中的两字母当成已验证出口国家。
- 不要直接移植上游关闭 TLS 校验的设置；应默认验证证书。对所有服务保留受控、脱敏的判定原因和证据，区分网络故障、风控、缺标记与明确地区限制；需要时再用登录态、账号及播放做单独验证。
