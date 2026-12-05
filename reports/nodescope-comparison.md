# NodeScope 与 node-checker：8 项解锁检测对照

## 进度与方法

- **已形成对照或审查结果 12/41**；其中 **11/41 做过订阅实测对照**（ProxyKit 的一条订阅仅部分节点匹配），BestSub 为离线审查。此前另有 3 项仅初筛或源码查看，不计入上述处理进度；不代表清单前 12 项均已完成。
- [双订阅实测和诊断附件](https://github.com/antryx/nodechecker/actions/runs/47338272637)；[脱敏 HTTP 状态汇总](https://github.com/antryx/nodechecker/actions/runs/47339113108)；[合成响应边界测试](https://github.com/antryx/nodechecker/actions/runs/47339113404)。上游固定提交 [`a57a3407239c88030aa88a524d47da88110ed802`](https://github.com/ccc6yj/nodescope/tree/a57a3407239c88030aa88a524d47da88110ed802)，MIT；本项目实测提交 `a2af50f`。
- 为避免带宽、延迟、节点预检与出口/IP 信息测试，本轮**没有运行上游完整测速流程、订阅解析器或地域查询**，直接调用未经修改的 `check_unlocks`，检测 ChatGPT、Claude、Gemini、YouTube Premium、Netflix、Disney+、TikTok、Bilibili 共 8 项。输入地区为 `None`，且未运行完整流程的 `_apply_region_unlock_guard`；原流程的出口国家黑名单可能让部分 true 变为 false，因此不能等同其完整流程结果。
- 两边先后使用固定快照和本项目解析器；上游检测通过逐节点 CONNECT 桥，而非其原来的 SOCKS5h 代理（仅请求路由包装变化）；每次 `requests.get` 使用独立 session、关闭环境代理读取，保留 Requests 的证书验证和重定向行为。桥只接受 CONNECT，明文 HTTP 重定向会失败，没有设计直连回退。不可用代理的冒烟测试 8 项均 false，仅验证该故障情景，不是系统级防泄漏证明。
- 上游节点并发 4、单节点 8 项并发；每次请求的连接和读取超时各 2.5 秒，并非总耗时上限。Netflix 最多读大约前 128 KiB，TikTok 流式读到地区标记或结束；其他页面按原函数读取。上游内置 GET，包括 Bilibili 播放接口，不登录账号。本项目运行全部 42 项媒体/AI，关闭测速、延迟、预检和节点级重试，保留平台级默认超时和重试。两边端点、超时、并发、运行时点和出口可能不同，差异不能机械视为误判。
- 本项目开启 debug/内核日志（每节点上限 5000 行，并发可能混入其他节点）。上游无完整 debug：适配器只记录请求方法、原目标主机及最终 HTTP 状态/错误、逐项布尔值，不保存路径、查询、正文、Cookie 或头部；附件可能包含公开节点信息，保留两天。两边按索引、名称、服务器匹配，未校验全部配置或实际出口；依赖版本见附件。上游针对 Gemini、YouTube/Netflix 的两项模拟单元测试通过。

## 阅读说明

- 表格每格 `node-checker / NodeScope`；本项目 `U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`–` 缺项；NodeScope `T` 为 true、`F` 为 false。**F 同时涵盖网络/超时、风控、证据不符和限制，不等价于地区封禁；T 也不保证登录或播放。**
- OpenAI 对比本项目 `chatgpt_web`；Claude 是上游未认证 API 对比本项目网页检测；Bilibili 上游对港澳与台湾两个不同剧集取任一成功，对比本项目港澳台另一剧集，均不是严格一对一。YouTube 是 Premium 页面，Netflix 是单个标题。

## 主要发现

1. **Disney 首页可达不等于解锁。** v2rayfree 11 个、shaoyouvip 1 个节点本项目 R/上游 T；汇总中两组分别有 11、2 次 Disney 首页 HTTP 200，上游只判断状态与最终 URL 不包含 `unavailable`。合成测试确认通用 HTTP 200 错误页也会判 true；这不证明真实的 200 是错误页，也不证明本项目 R 一定正确。
2. **Netflix 缺少正向页面证据。** v2rayfree 10 个、shaoyouvip 1 个为本项目未知/上游 T；上游仅用一个标题页、最终 URL、HTTP 200 和前 128 KiB 是否含 `Oh no!` 判断。合成测试中无该字符串的普通挑战页也判 true；没有真实登录或播放验证。
3. **Claude API 401 是鉴权入口线索，不是账户解锁。** v2rayfree 11 个、shaoyouvip 2 个为本项目未知/上游 T，汇总中 API 分别有 11、2 个 HTTP 401。源码在 401 时还要求正文包含 `api-key`，合成测试验证这一分支；API 响应不证明网页可登录、账户有资格或可调用模型。
4. **Gemini 缺少明确反证即可能 true。** 源码以 HTTP 状态、URL、地区码和负面关键词判断；没有命中这些限制时即返回 true。合成普通 200 挑战页可通过，不代表本次真有此类误报。实测 v2rayfree 上游 9 项 F、本项目未知，无法仅从布尔值确定原因。
5. **TikTok、YouTube、Bilibili 语义不同。** TikTok v2rayfree 11 个本项目未知/上游 T，shaoyouvip 1 个同类；上游读取页面中的两位 region 并排除 CN/HK，不等于实测视频播放。YouTube v2rayfree 1 个本项目 U/上游 F；Bilibili 对所有节点均 F，可能是网络、不同剧集或接口响应，不能一概视为地区封锁。
6. **不同时点影响显著。** shaoyouvip 第 5、6 个节点基线仍有部分 U/R，但上游随后 8 项均 F；状态汇总有大量请求错误，不应推断这些服务均被封锁。各项目探针不同且非同时运行。

## 完整矩阵

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；身份匹配 16/16，适配器错误 0，两边退出码 0/0。
- 上游 128 条：true 58、false 70。

| 序号 | ChatGPT | Claude API | Gemini | YouTube Premium | Netflix | Disney+ | TikTok | Bilibili 港澳台 |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/T | ?/T | U/T | U/F | ?/T | R/T | ?/T | ?/F |
| 2 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 3 | U/T | ?/T | ?/F | R/F | U/T | R/T | ?/T | ?/F |
| 4 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 5 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 6 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 7 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 8 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 9 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 10 | U/T | ?/T | U/T | U/T | ?/T | R/T | ?/T | ?/F |
| 11 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 12 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 13 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 14 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 15 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 16 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`；身份匹配 13/13，适配器错误 0，两边退出码 0/0。
- 上游 104 条：true 12、false 92。

| 序号 | ChatGPT | Claude API | Gemini | YouTube Premium | Netflix | Disney+ | TikTok | Bilibili 港澳台 |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/T | ?/T | ?/F | R/F | ?/T | R/T | ?/T | ?/F |
| 2 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 3 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 4 | U/T | ?/T | ?/T | U/T | U/T | U/T | U/T | ?/F |
| 5 | U/F | ?/F | U/F | U/F | U/F | R/F | U/F | ?/F |
| 6 | U/F | ?/F | U/F | U/F | U/F | R/F | U/F | ?/F |
| 7 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 8 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 9 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 10 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 11 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 12 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |
| 13 | E/F | E/F | E/F | E/F | ?/F | E/F | E/F | E/F |

## 建议

- 将请求错误、HTTP 风控、地区限制、页面识别失败和确认可用分开，避免把 false 当“封禁”；HTTP 200 要有服务特定的正向页面或结构化证据。
- 将网页可达、未认证 API 鉴权边界、账号资格和播放能力分层展示；Netflix 等媒体可结合多个稳定标题和明确限制证据，不能把缺少某条错误文案作为充分条件。
- 地区黑名单只作可追溯的辅助线索，注明来源和时效；区分实际出口、CDN 识别地区与服务自身识别地区。对流式读取设置可控上限并保留脱敏的判定原因。

仅覆盖固定版本及本次窗口，完整逐行审计和剩余项目尚未完成。
