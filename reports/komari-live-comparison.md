# Komari-Plugin-UnlockTest：双订阅实时探针对照（适配器）

## 范围与结论

- [实时运行 Actions 47363710318](https://github.com/antryx/nodechecker/actions/runs/47363710318) 成功，使用固定的两份订阅逐节点访问真实媒体/AI 服务，**不再复用上次的网络结果**。代码提交 `0b8e36a`。
- 当前有订阅探针实测或适配实测 **18/41**；其中本项目是适配器而非完整 Komari Agent 实测，ProxyKit 一份订阅仅部分节点匹配。之前仅离线审查的 BestSub、OpenAI-Checker、singbox-speedtest **均未算入 18**，仍待补测；这些项目是否能直接做媒体/AI 解锁测试，需依其实际功能区分。
- 这次 Komari 没有直接作为完整插件运行：它是向 VPS Agent 下发命令、解析 stdout 的插件，不读取代理订阅，也不会自己携带和固定底层二进制。为逐节点测试，调用固定 [MediaUnlockTest `dc6c6e6cc490315824d485c668f059535e97ea94`](https://github.com/HsukqiLee/MediaUnlockTest/tree/dc6c6e6cc490315824d485c668f059535e97ea94) 的未经修改的 provider 函数；将所得状态构造成 CLI 风格文本，再交给固定 [Komari 插件 `8b4af6172376229d5fab46ed67bbfd2c656df455`](https://github.com/livingfree2023/Komari-Plugin-UnlockTest/tree/8b4af6172376229d5fab46ed67bbfd2c656df455) 的原解析器。**探针是本次实时执行；CLI 文本是合成的，插件 Agent、原版完整 CLI 和 UI 未进行端到端测试**。
- 插件自身可能调用节点上已有的其他版本，或从动态 latest 地址下载；不能将本次固定引擎结果视为它任意实际部署的结果。插件使用 MIT，图标有独立授权；固定引擎未发现明确许可证，代码复用前需确认。

## 测试方法与限制

- 每份订阅固定原快照：v2rayfree 提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`，SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；shaoyouvip 提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`，SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`。
- node-checker 运行 42 项解锁基线，禁带宽、延迟和预检，禁节点级重试，保留平台级默认重试、超时并启用 debug/crash-log；后续使用相同解析器和 Mihomo 逐节点搭建本地 CONNECT 代理，执行原 provider。先后运行、并发与超时不同，出口及服务状态可能变化；按序号、名称和服务器匹配，未逐字段比较配置。
- 选择默认 Globe/AI 中 19 个曾审查的项目；没有运行包含注册、账户变更、已知绕过代理或测速端点的项目，也没有运行其余未选项目。故并非 Komari 完整默认检测集。每条适配器进程最长 65 秒。只允许 CONNECT，不允许明文 HTTP；这种限制可能导致原始 CLI 可成功而适配器失败。无直连 fallback 的设计已用不可用代理的 Netflix 进行负例验证，但不是所有路径的形式化证明。
- 适配器 debug 日志先可能读取完整响应体，影响资源或时限；上传的 provider 日志只保留方法、主机、状态和错误类型，去除正文、头部、查询参数和令牌。Actions 附件 `komari-live-*` 还包含节点信息、node-checker 诊断等，保留 7 天，访问需谨慎。每个 check-run 的 annotations 保存汇总及逐项数据。
- 合成 parser 输入仅恢复状态及最多三位字母的地区，未恢复原始 Info/错误文本；区域被省略或与真实 CLI 不一致，`Auto` 仅是占位，并非实际 IPv4/IPv6。`YES` 并不证明实际登录、播放或 API 可用；部分 provider 会把超时归为 `Banned`，不是封禁事实。更详细的判断逻辑和离线边界见[原离线审查](komari-comparison.md)。

## 结果汇总

| 订阅 | 节点匹配 | 实际探针条数 | 插件解析 YES | NO | BANNED | ERR |
|---|---:|---:|---:|---:|---:|---:|
| v2rayfree | 16/16 | 304 | 147 | 52 | 13 | 92 |
| shaoyouvip | 13/13 | 247 | 30 | 6 | 24 | 187 |

两边适配器启动错误 0，任务退出码均为 0，但相当多单项是网络/探针错误；shaoyouvip 的 ERR 187 条不可理解为被限制。ERR 包括原 provider 的网络错误、通用错误和 Failed/Unexpected；原始状态数字可在 Actions annotations 与附件查阅。

## 逐节点矩阵

单元格是 `node-checker / 本次 provider 状态经 Komari 解析`。node-checker：U 解锁、R 受限、? 未知、E 网络错误、S 跳过、– 无对应；后者 YES/NO/BANNED/ERR 是解析结果。括号是合成文本恢复的地区，非可靠的节点归属；同名项目探测内容不一定相同（例如 YouTube 与 Premium）。

### v2rayfree

| 序号 | Netflix | Disney+ | Youtube Premium | TikTok | Amazon Prime Video |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/YES(IT) | R/NO | U/NO | ?/NO | U/YES(IT) |
| 2 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 3 | U/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 4 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 5 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 6 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 7 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 8 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 9 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 10 | ?/YES(IT) | R/NO | U/YES(US) | ?/NO | U/YES(IT) |
| 11 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 12 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 13 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 14 | ?/ERR | S/ERR | E/ERR | E/ERR | E/BANNED |
| 15 | ?/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 16 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |

| 序号 | Dazn | Bilibili Anime | Viu.com | OpenAI ChatGPT | Anthropic Claude |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/BANNED | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 2 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 3 | ?/YES(IT) | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 4 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 5 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 6 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 7 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 8 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 9 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 10 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 11 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 12 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 13 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 14 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 15 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 16 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |

| 序号 | Microsoft Copilot | Google Gemini | Quora Poe | Perplexity AI | Mistral AI |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/YES(IT) | U/YES(IT) | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 2 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 3 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 4 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 5 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 6 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 7 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 8 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 9 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 10 | U/YES(IT) | U/YES(US) | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 11 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 12 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 13 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 14 | S/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 15 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 16 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |

| 序号 | x.AI Grok | ByteDance Coze | Moonshot Kimi | Dola AI |
|---:|:---:|:---:|:---:|:---:|
| 1 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 2 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 3 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 4 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 5 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 6 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 7 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 8 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 9 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 10 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 11 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 12 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 13 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 14 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 15 | –/ERR | –/ERR | –/ERR | –/ERR |
| 16 | –/ERR | –/BANNED | –/BANNED | –/ERR |

### shaoyouvip

| 序号 | Netflix | Disney+ | Youtube Premium | TikTok | Amazon Prime Video |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/YES(IT) | R/NO | R/NO | ?/NO | U/YES(IT) |
| 2 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 3 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 4 | U/YES(US) | U/YES(US) | U/YES(US) | U/YES | ?/YES(US) |
| 5 | U/ERR | R/ERR | U/ERR | U/ERR | U/ERR |
| 6 | U/ERR | R/ERR | U/ERR | U/ERR | U/ERR |
| 7 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 8 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 9 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 10 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 11 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 12 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 13 | ?/ERR | E/ERR | E/ERR | E/ERR | E/ERR |

| 序号 | Dazn | Bilibili Anime | Viu.com | OpenAI ChatGPT | Anthropic Claude |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 2 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 3 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 4 | ?/YES(US) | ?/YES(US) | R/NO | U/YES(US) | ?/YES(US) |
| 5 | ?/ERR | ?/ERR | R/ERR | U/ERR | ?/ERR |
| 6 | ?/ERR | ?/ERR | R/ERR | U/ERR | ?/ERR |
| 7 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 8 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 9 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 10 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 11 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 12 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 13 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |

| 序号 | Microsoft Copilot | Google Gemini | Quora Poe | Perplexity AI | Mistral AI |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 2 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 3 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 4 | U/YES(US) | ?/ERR | –/YES(US) | –/YES(US) | –/YES(XX) |
| 5 | U/ERR | U/ERR | –/ERR | –/ERR | –/ERR |
| 6 | U/ERR | U/ERR | –/ERR | –/ERR | –/ERR |
| 7 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 8 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 9 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 10 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 11 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 12 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 13 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |

| 序号 | x.AI Grok | ByteDance Coze | Moonshot Kimi | Dola AI |
|---:|:---:|:---:|:---:|:---:|
| 1 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 2 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 3 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 4 | –/YES(US) | –/YES(US) | –/YES(CN) | –/YES(US) |
| 5 | –/ERR | –/ERR | –/ERR | –/ERR |
| 6 | –/ERR | –/ERR | –/ERR | –/ERR |
| 7 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 8 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 9 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 10 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 11 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 12 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 13 | –/ERR | –/ERR | –/ERR | –/ERR |

## 具体差异与下一步

- v2rayfree 第 1 节点 Netflix 本项目未知、provider 为 YES(IT)；对方按影片页响应和地区推断，不能由此认定播放可用。
- shaoyouvip 第 5、6 节点 ChatGPT 本项目 U、provider ERR；两边先后执行、探针路径和超时不同，不能据此判定哪边正确或把错误解释为封锁。
- Claude 的固定 provider 主要依据 Cloudflare trace 的 loc 和静态名单，并不检测登录/对话；即使 YES 也应与 node-checker 的结果分级比较。
- 尚需在真实 Komari 环境或足够隔离的 Agent 测试环境补完整调度、stdout 和展示链路。若采用原完整二进制，应确认版本以及出口查询、注册和账户请求等副作用，不得把本次适配器结果冒充端到端结果。
