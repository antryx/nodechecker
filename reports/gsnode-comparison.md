# GSNode 与 node-checker：媒体和 AI 对照

## 进度与证据

- **17/41 已形成对照或审查，其中 16/41 有订阅实测**（ProxyKit 的一份订阅只有部分节点匹配）；BestSub 仅离线审查。另有 3 项初筛/源码查看不计入完成，不代表清单前 17 项均已完成。
- 上游固定 [gsvps/GSNode `1b32163fcdddec1016922c547cdc6ea7204e19e3`](https://github.com/gsvps/GSNode/tree/1b32163fcdddec1016922c547cdc6ea7204e19e3)，MIT；本项目测试适配器 `f15955b`。[双订阅实测、已有单元测试与合成边界、诊断附件](https://github.com/antryx/nodechecker/actions/runs/47355649222)；[完整脱敏矩阵、HTTP 汇总和部分逐节点路径汇总](https://github.com/antryx/nodechecker/actions/runs/47356965577)。

## 检测范围和限制

- GSNode 是服务器体检程序，本次仅在固定源码 `GSProbe/internal/probe` 调用原 `checkMediaService` 的 18 个媒体/AI 项，不执行 `Services.Run` 的完整调度或其公网 IP 查询，也未运行 CPU/磁盘、DNSBL、回程、测速、延迟、IP 质量、完整 CLI/网页或上游订阅管理。传入空公网 IP 跳过 DNS 解锁方式识别；此外拦截 `/cdn-cgi/trace` 请求，**不作独立出口地理查询**。这会影响 ChatGPT、YouTube、Spotify 的地区字段；平台页面自身提取的地区仍可能保留。适配器将上游状态翻译成英文枚举，地区只保留 2–3 位大写字母，未校验 ISO。异常原文不输出。
- 以本项目解析器和逐节点 HTTP CONNECT 桥发送原探针的 HTTP 请求。为覆盖上游内部新建客户端的情况，适配器替换 Go 默认 transport，明确本地代理、关闭环境代理影响、禁止 HTTP 明文及重定向到 HTTP、拦截 trace；默认 TLS 验证保留。上游每次请求最多 8 秒，适配器单节点上限 110 秒，每节点服务并发 4、节点并发 4；上游原 `Services.Run` 同时启动 18 项，时序不同。坏代理检查 18 项均未标正向；这只是特定失败情景，不证明所有路径均无直连。Disney 会发送匿名设备、令牌交换和 Graph 请求（如果前置响应符合条件），不使用用户账户，不保存 assertion、令牌或响应正文。
- 本项目启用 42 项媒体/AI 探针，关闭测速、延迟、预检及节点级重试，保留平台级默认超时和重试。两边按同索引、名称和服务器匹配，但不验证完整配置或真实出口；先后运行，探针、并发、重试与网络状态均可不同，不能计算准确率或单凭差异判谁正确。
- 适配器记录各服务状态、过滤后的地区、请求方法和 HTTP 状态/错误计数，不保存请求 URL、响应正文、Cookie 或动态令牌；HTTP 汇总合并了同一服务的不同端点、跳转和请求阶段，不能据此区分具体接口，除非结合原函数结构与逐节点计数。节点结果保留名称和服务器（可能是 IP）。本项目 debug/内核诊断每节点最多 5000 行，并发时可能混入其他节点；附件可能含公开节点信息，保留两天。

## 关键结果及判断差异

1. **Disney 的 201 走了首页回退，并非成功完成 API 流程。** 上游只接受设备接口 HTTP 200，其他状态回退首页通用判断。本轮逐节点路径：v2rayfree 11 项、shaoyouvip 2 项均出现一次 POST 201 和一次 GET 200，结果为解锁；其中分别有 11 项、1 项本项目为受限。这个结果来自上游首页回退，不代表 GraphQL、订阅资格或播放成功。另有 v2rayfree 5 项和 shaoyouvip 11 项 POST、GET 均网络错误，上游却标封禁；合成测试也复现 Disney 页面网络失败被转换为封禁。这些失败不能当作真实地区封禁。
2. **ChatGPT 的网页/APP 结果基于弱条件。** 上游检查 compliance 正文是否包含 `unsupported_country`、iOS 状态是否为 403 或正文是否含 `VPN`，并在 compliance 被标受限时用 favicon 再判断。v2rayfree 11 项、shaoyouvip 2 项上游判“仅网页”，本项目网页均为 U；每项可见一次 GET 200、一次 GET 403，但证据不含具体 URL，不能仅凭日志确定哪次请求对应哪个状态。合成测试表明两端都返回 HTTP 500 的普通错误页时，上游仍可能判解锁；本轮未观测 ChatGPT 500，不能当作实测误报。
3. **YouTube 对标记的判断先于 403。** v2rayfree 9 项本项目 R/上游解锁，shaoyouvip 1 项 R/上游解锁；上游针对 Premium 页面检查内容。合成 403 正文包含 `YouTube Premium` 时会先判解锁，再无机会执行 403 分支；本轮 YouTube HTTP 汇总没有 403，不能说实际结果由此触发。
4. **Gemini 与 Claude 的封禁不等于验证过账户。** 上游 Gemini 页面缺固定标记即封禁，合成普通 200 页也判封禁；v2rayfree 上游封禁 11 项（本项目 U 2、R 1、? 8），shaoyouvip 上游封禁 2 项（本项目 U 和 ? 各 1）。上游 Claude 用通用首页判断；v2rayfree 11 次、shaoyouvip 2 次 HTTP 403，上游均标封禁，本项目为未知，但 403 还可能是风控而非地区限制。
5. **通用网页探针强度有限。** Max、Hulu、Paramount+、Apple TV+、Abema、Claude、Copilot、Reddit 等走通用网页判断：200–399 且不含部分限制词即解锁。合成 `captcha please verify` 的 200 页可判解锁，但本轮未保存正文，不能宣称实际页是挑战页。v2rayfree Abema 与 Hulu 各 11 次本项目未知/上游解锁；首页可达不能代表播放或内容许可。
6. **地区不能直接当出口国家。** BBC iPlayer 只要网页通过通用判断便硬编码 `GB`，本轮 13 次输出 GB 不等于确认出口为英国。Netflix 地区解析在 URL 的路径没有国家前缀时默认 US；本轮 13 项上游返回 US，但未保存响应头，不能确定该值是否来自默认分支或真实地区。
7. **其他范围差异。** Netflix 用两标题状态、页面及重定向推断；两个标题 404 即“自制剧”，合成测试验证该分支，不能证明播放。DAZN 调 startup API 判断 `isAllowed`，TikTok 使用通用页加地区字段，Spotify 尝试 country API 后回退账户页；仅网页证据不应等同账户能力。shaoyouvip 234 项中 187 failed、16 blocked，网络失败和时序变化影响明显。

## 完整逐节点矩阵

每格 `node-checker / GSNode状态(地区)`。本项目：`U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`O` observed、`–` 无直接对应项；GSNode：`U` 解锁、`B` 封禁、`F` 失败、`O` 自制剧、`W` 仅网页、`A` 仅APP、`X` 其他。`B` 可包含网络失败，`U` 不一定代表账号/播放/模型可用；同字母不代表同一探针。Apple TV+、BBC iPlayer、Reddit 无对应项目；ChatGPT 对应本项目网页项，YouTube 对应 Premium，Max 对应 HBO Max。

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`，SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；匹配 16/16，适配器错误 0，两边退出码 0/0；拦截 trace 请求 66 次。
- 上游 288 条：unlocked 155、failed 86、web_only 11、blocked 36。

#### 检测项 1–6

| 序号 | Netflix | Disney+ | YouTube Premium | TikTok | Spotify | Prime Video |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/U(US) | R/U | U/U | ?/U(IT) | U/U | U/U |
| 2 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 3 | U/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 4 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 5 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 6 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 7 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 8 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 9 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 10 | ?/U(US) | R/U | U/U | ?/U(IT) | U/U | U/U |
| 11 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 12 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 13 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 14 | ?/F | E/B | E/F | E/F | E/F | S/F |
| 15 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 16 | ?/F | E/B | E/F | E/F | E/F | E/F |

#### 检测项 7–12

| 序号 | Max | Hulu | Paramount+ | Apple TV+ | BBC iPlayer | DAZN |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/F |
| 2 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 3 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/U(IT) |
| 4 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 5 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 6 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 7 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 8 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 9 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 10 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 11 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 12 | E/F | E/F | E/F | –/F | –/F | E/F |
| 13 | E/F | E/F | E/F | –/F | –/F | E/F |
| 14 | E/F | E/F | E/F | –/F | –/F | E/F |
| 15 | E/F | E/F | E/F | –/F | –/F | E/F |
| 16 | E/F | E/F | E/F | –/F | –/F | E/F |

#### 检测项 13–18

| 序号 | Abema | ChatGPT | Claude | Gemini | Microsoft Copilot | Reddit |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/U | U/W | ?/B | U/B | U/U | –/U |
| 2 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 3 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 4 | ?/U | U/W | ?/B | R/B | U/U | –/U |
| 5 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 6 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 7 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 8 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 9 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 10 | ?/U | U/W | ?/B | U/B | U/U | –/U |
| 11 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 12 | E/F | E/F | S/F | E/F | E/F | –/F |
| 13 | E/F | E/F | E/F | E/F | E/F | –/F |
| 14 | E/F | E/F | E/F | E/F | E/F | –/F |
| 15 | E/F | E/F | E/F | E/F | E/F | –/F |
| 16 | E/F | E/F | E/F | E/F | E/F | –/F |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`，SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`；匹配 13/13，适配器错误 0，两边退出码 0/0；拦截 trace 请求 12 次。
- 上游 234 条：unlocked 29、blocked 16、web_only 2、failed 187。

#### 检测项 1–6

| 序号 | Netflix | Disney+ | YouTube Premium | TikTok | Spotify | Prime Video |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/U(US) | R/U | R/U | ?/U(IT) | U/U | U/U |
| 2 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 3 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 4 | U/U(US) | U/U | U/U | U/U(US) | U/U | ?/U |
| 5 | U/F | R/B | U/F | U/F | U/F | U/F |
| 6 | U/F | R/B | U/F | U/F | U/F | U/F |
| 7 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 8 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 9 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 10 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 11 | ?/F | E/B | E/F | E/F | E/F | E/F |
| 12 | ?/F | E/B | E/F | E/F | S/F | E/F |
| 13 | ?/F | E/B | E/F | E/F | E/F | E/F |

#### 检测项 7–12

| 序号 | Max | Hulu | Paramount+ | Apple TV+ | BBC iPlayer | DAZN |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/U | ?/U | U/U(IT) | –/U | –/U(GB) | ?/B |
| 2 | E/F | E/F | E/F | –/F | –/F | E/F |
| 3 | E/F | E/F | E/F | –/F | –/F | E/F |
| 4 | U/U | U/U | U/U(US) | –/U | –/U(GB) | ?/U(US) |
| 5 | U/F | ?/F | ?/F | –/F | –/F | ?/F |
| 6 | U/F | ?/F | ?/F | –/F | –/F | ?/F |
| 7 | E/F | E/F | E/F | –/F | –/F | E/F |
| 8 | E/F | E/F | E/F | –/F | –/F | E/F |
| 9 | E/F | E/F | E/F | –/F | –/F | E/F |
| 10 | E/F | E/F | E/F | –/F | –/F | E/F |
| 11 | E/F | E/F | E/F | –/F | –/F | E/F |
| 12 | E/F | E/F | E/F | –/F | –/F | E/F |
| 13 | E/F | E/F | E/F | –/F | –/F | E/F |

#### 检测项 13–18

| 序号 | Abema | ChatGPT | Claude | Gemini | Microsoft Copilot | Reddit |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/U | U/W | ?/B | ?/B | U/U | –/U |
| 2 | E/F | E/F | E/F | E/F | E/F | –/F |
| 3 | E/F | E/F | E/F | E/F | E/F | –/F |
| 4 | ?/U | U/W | ?/B | U/B | U/U | –/U |
| 5 | ?/F | U/F | ?/F | R/F | U/F | –/F |
| 6 | ?/F | U/F | ?/F | U/F | U/F | –/F |
| 7 | E/F | E/F | E/F | E/F | E/F | –/F |
| 8 | E/F | E/F | E/F | E/F | E/F | –/F |
| 9 | E/F | E/F | E/F | E/F | E/F | –/F |
| 10 | E/F | E/F | E/F | E/F | E/F | –/F |
| 11 | E/F | E/F | E/F | E/F | E/F | –/F |
| 12 | E/F | E/F | E/F | E/F | E/F | –/F |
| 13 | E/F | E/F | E/F | E/F | E/F | –/F |

## 可借鉴与改进建议

- 把“完整、仅自制剧、仅网页、仅 APP、失败”作为独立结果呈现是有用的；但每种状态应附带来源和证据强度，并把无法判断与真实封禁分开。
- 网络失败不能自动降级成封禁；正向判断应先验证 HTTP 状态和预期结构，再判断挑战和地区限制。Disney 设备接口应明确处理 201 和回退状态，避免首页成功掩盖 API 结果。
- 不应以 BBC 硬编码 GB、Netflix 默认 US 或单一服务页面地区代表出口所在地。保存脱敏的阶段、状态码及请求结果，而不保存正文、节点凭据或服务令牌；合成测试覆盖挑战页、错误状态和部分请求失败；上游单元测试也覆盖重定向地区提取。

本报告仅针对固定版本相关源码和以上实验，不构成完整安全审计或对其他版本的结论。
