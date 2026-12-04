# Komari-Plugin-UnlockTest 与 node-checker：历史探针结果重放及插件离线审查

> 本文是先前的离线审查，进度及数据均为当时快照。随后已补做两份订阅的实时 provider 适配测试，详见 [实时对照报告](komari-live-comparison.md)；完整 Komari Agent/CLI 端到端测试仍未完成。

## 进度、范围与版本

- **21/41 已形成对照或审查，其中 17/41 有订阅实测**。本项目只重放历史证据，不计作新的订阅实测；ProxyKit 的一份订阅仅部分匹配。
- 插件固定 [livingfree2023/Komari-Plugin-UnlockTest `8b4af6172376229d5fab46ed67bbfd2c656df455`](https://github.com/livingfree2023/Komari-Plugin-UnlockTest/tree/8b4af6172376229d5fab46ed67bbfd2c656df455)，插件代码 MIT；品牌图标适用各自授权与商标限制。
- 插件是 Komari VPS Agent 的调度、快照和展示层，**不是订阅解析器，也不自带固定版本的探针实现**：远端先尝试使用本机支持 `-region` 的 `unlock-test`，否则下载 latest。探针版本依节点、安装状态和时间而异，不能假设与此前测试版本一致。
- [先前 MediaUnlockTest 实测报告](mediaunlock-comparison.md) 和 [原测试 Actions 47124423739](https://github.com/antryx/nodechecker/actions/runs/47124423739)：两份固定订阅分别 16/16 和 13/13 按序号、名称、服务器匹配。由 node-checker 相同的订阅解析和 Mihomo 本地 CONNECT 桥，调用 [MediaUnlockTest `dc6c6e6cc490315824d485c668f059535e97ea94`](https://github.com/HsukqiLee/MediaUnlockTest/tree/dc6c6e6cc490315824d485c668f059535e97ea94) 的 40 个原始 provider；非完整 CLI，原版不能直接读取订阅。明文 HTTP 请求或跳转被桥拒绝；双边测试非同时，超时、重试、TLS 与并发不同；详细探针排除、日志脱敏和失败代理验证见原报告。
- [本次离线重放 Actions 47362776300](https://github.com/antryx/nodechecker/actions/runs/47362776300)：读取该次已保存的脱敏摘要，选取默认 Globe/AI 的 19 项，把历史数字状态和可用地区合成 CLI 风格的 `Auto` 行，然后调用**未修改的插件解析器**；未重新访问订阅、服务、IP 查询，没有启动 Komari、Agent、插件远端 shell 或完整 CLI。附件 `komari-replay-*` 保存 7 天，check-run annotations 包含逐项结果。重跑该 workflow 依赖原运行的短期保留附件；原附件过期后须另行提供同一摘要，不能直接重跑。
- **这些不是 Komari 节点的真实 CLI 输出或新实测**。历史摘要不保留完整 Info、原始报错或 IP 栈；合成 `Auto` 只是解析测试占位，不能当作 IPv4/IPv6 或插件实际双栈结论。历史 provider 的区域在摘要里仅保留字母 1–3 位，数字、其他格式及 Info 未还原；`NO` 同时有 Info 和 Region 时原 CLI 会优先输出 Info，因此重放地区可能与真实 CLI 不一致。默认完整 Globe/AI 项远超这 19 项，我们只回放曾筛选过的安全子集。

## 判定机制对照

| 项目 | 如何得出判断 | 对照注意 |
|---|---|---|
| 调度 | 插件默认 `-region 0,11`，自动双栈、并发 30，远端最多约 240 秒；stdout 由 Agent 返回后解析和缓存。 | 插件自身不发送媒体/AI 探针；节点上实际运行的二进制可以不同。先前 provider 测试无 CLI 的出口 IP 发现、调度、双栈和完整服务集。 |
| Netflix | 固定历史 provider 依据影片页响应和重定向，部分 404 判 Originals Only，缺少 Location 时有默认地区。 | node-checker 结果和页面/帐号播放并非等价；默认地区不应直接视为可信定位。 |
| Disney+ | 历史 provider 检查设备、令牌、网页和 GraphQL 信息。 | 端点或 token 失效、风控、身份差异均可能改变结果；不证明实际账号可播放。 |
| ChatGPT | 历史 provider 先查 `chatgpt.com` Cloudflare trace，再请求首页，识别 VPN 文本、429，之后主要看静态国家列表。 | 非登录聊天/API 功能检测；地区名单不会证明账号可用。 |
| Claude | 历史 provider 基于 `claude.ai` trace 的 loc 和静态支持地区列表。 | 重放 YES 只代表该旧探针的地区推断；不能当作 Claude 真实访问或对话成功。 |
| Gemini | 历史 provider 查 Gemini 网页、HTTP 状态和页面地区字段，再查静态列表。 | 重定向、页面格式变化或网络错误可能被归为失败/未知，与实际登录能力不是同一概念。 |
| 插件解析 | 标准输出 `YES` 作为正向结果；纯大写地区码及部分 CDN 代码也会解析为 YES。`Restricted`、`NO`、`Banned` 为非解锁，`ERR`/`Failed`/`Unexpected` 归为 ERR。双栈只要一栈 YES 即总体 unlocked。 | node-checker 的 U/R/?/E/S 与之不是严格同义；Banned 可能是历史 provider 的超时分类，CDN 代码也不是播放解锁。 |

## 离线验证与边界

- 本地和 Actions 均通过：上游仓库样例文本解析为 33 个服务（IPv4 33、IPv6 25），其中 Disney+ 的 IPv4 NO、IPv6 YES 汇总为 unlocked；另有七类状态、CDN、默认命令和 run ID 校验的合成断言。这是文本解析，不是运行远端命令或浏览器/真实 Komari 集成测试。
- 单个合成 `Auto` ERR 的 `auto.status` 正确为 ERR，`unlocked=false`，但聚合的 `service.region` 是 `NO`，因为失败时聚合逻辑仅检查 IPv4/IPv6；浮窗自身从 `auto` 选择状态，不能据此断言浮窗也显示 NO。应给使用聚合字段的消费者保留错误而不是误标地区或限制。
- 对上游 CLI `--table` 样式的合成表格文本，解析器未识别任何服务；插件默认构造命令未加 `--table`，因此这是格式兼容性边界，不是默认路径必然失败。
- 插件将不同失败态汇总为 `unlocked=false`，展示需注意避免把 ERR 与地区封锁混为一谈；实际错误分支信息仍保存在单栈状态中。

## 重放汇总

| 原订阅证据 | 节点 | 19 项重放条数 | YES | NO | BANNED | ERR |
|---|---:|---:|---:|---:|---:|---:|
| v2rayfree | 16 | 304 | 147 | 52 | 13 | 92 |
| shaoyouvip | 13 | 247 | 141 | 27 | 14 | 65 |

这些只是历史状态经解析器的重放分布，不是当前可用率或真实 Komari 服务端结果；YES 不能证明账户功能，BANNED 不能证明封禁。

## 逐节点对照（历史实测 / 离线重放）

序号与 [原报告](mediaunlock-comparison.md) 一致，匹配仅按序号、名称和服务器，未逐字段验证配置。每格 `node-checker / 插件解析状态`，`U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`–` 无对应项。括号是合成输出恢复的地区，仅为历史探针推断；未恢复 Info。表内没有人工把 ERR 归为 NO。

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
| 14 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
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
| 12 | S/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 13 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 14 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 15 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 16 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |

| 序号 | Microsoft Copilot | Google Gemini | Quora Poe | Perplexity AI | Mistral AI |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/YES(IT) | U/YES(IT) | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 2 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 3 | U/YES(IT) | R/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 4 | U/YES(IT) | R/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 5 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 6 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 7 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 8 | U/YES(IT) | R/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 9 | U/YES(IT) | R/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 10 | U/YES(IT) | U/YES(US) | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 11 | U/YES(IT) | ?/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 12 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 13 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 14 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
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
| 2 | U/YES(DE) | U/YES(DE) | U/NO | U/YES | ?/YES(DE) |
| 3 | ?/YES(DE) | R/NO | U/NO | U/YES | U/BANNED |
| 4 | U/YES(US) | U/YES(US) | U/YES(US) | U/YES | ?/YES(US) |
| 5 | U/ERR | R/ERR | U/ERR | U/ERR | U/ERR |
| 6 | U/ERR | R/ERR | U/ERR | U/ERR | U/ERR |
| 7 | U/YES(DE) | U/YES(DE) | U/NO | U/YES | ?/YES(DE) |
| 8 | ?/YES(DE) | R/NO | U/NO | U/YES | U/YES(NL) |
| 9 | ?/YES(EE) | R/NO | U/YES(EE) | U/YES(CY) | U/YES(EE) |
| 10 | ?/YES(NL) | R/NO | U/NO | U/YES | U/YES(NL) |
| 11 | ?/YES(NL) | R/NO | U/NO | U/YES | U/YES(NL) |
| 12 | ?/ERR | E/ERR | E/ERR | E/ERR | E/BANNED |
| 13 | ?/YES(US) | R/NO | R/NO | U/YES | ?/YES(US) |

| 序号 | Dazn | Bilibili Anime | Viu.com | OpenAI ChatGPT | Anthropic Claude |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/NO | ?/YES(IT) | R/NO | U/YES(IT) | ?/YES(IT) |
| 2 | ?/BANNED | ?/YES(DE) | R/NO | U/YES(DE) | ?/YES(DE) |
| 3 | ?/BANNED | ?/YES(NL) | R/ERR | U/YES(NL) | ?/ERR |
| 4 | ?/YES(US) | ?/YES(US) | R/NO | U/YES(US) | ?/YES(US) |
| 5 | ?/ERR | ?/ERR | R/ERR | U/ERR | ?/ERR |
| 6 | ?/ERR | ?/ERR | R/ERR | U/ERR | ?/ERR |
| 7 | ?/BANNED | ?/YES(DE) | R/NO | U/YES(DE) | ?/YES(DE) |
| 8 | ?/BANNED | ?/YES(NL) | R/NO | U/YES(NL) | ?/YES(NL) |
| 9 | ?/BANNED | ?/YES(FI) | R/YES(HK) | U/YES(FI) | ?/YES(FI) |
| 10 | ?/BANNED | ?/YES(NL) | R/NO | U/YES(NL) | ?/YES(NL) |
| 11 | ?/BANNED | ?/YES(NL) | R/NO | U/YES(NL) | ?/YES(NL) |
| 12 | E/ERR | E/ERR | E/ERR | E/ERR | E/ERR |
| 13 | ?/BANNED | ?/YES(US) | R/NO | U/YES(US) | ?/YES(US) |

| 序号 | Microsoft Copilot | Google Gemini | Quora Poe | Perplexity AI | Mistral AI |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/YES(IT) | R/ERR | –/YES(IT) | –/YES(IT) | –/YES(IT) |
| 2 | U/YES(DE) | R/NO(RU) | –/YES(DE) | –/YES(DE) | –/YES(DE) |
| 3 | U/ERR | E/ERR | –/YES(NL) | –/YES(NL) | –/YES(NL) |
| 4 | U/YES(US) | ?/ERR | –/YES(US) | –/YES(US) | –/YES(XX) |
| 5 | U/ERR | R/ERR | –/ERR | –/ERR | –/ERR |
| 6 | U/ERR | U/ERR | –/ERR | –/ERR | –/ERR |
| 7 | U/YES(DE) | R/NO(RU) | –/YES(DE) | –/YES(DE) | –/YES(DE) |
| 8 | U/YES(NL) | E/ERR | –/YES(NL) | –/YES(NL) | –/YES(NL) |
| 9 | U/YES(FI) | ?/ERR | –/YES(FI) | –/YES(FI) | –/YES(FI) |
| 10 | U/YES(NL) | ?/ERR | –/YES(NL) | –/YES(NL) | –/YES(NL) |
| 11 | U/YES(NL) | ?/ERR | –/YES(NL) | –/YES(NL) | –/YES(NL) |
| 12 | E/ERR | E/ERR | –/ERR | –/ERR | –/ERR |
| 13 | U/YES(US) | U/YES(US) | –/YES(US) | –/YES(US) | –/YES(US) |

| 序号 | x.AI Grok | ByteDance Coze | Moonshot Kimi | Dola AI |
|---:|:---:|:---:|:---:|:---:|
| 1 | –/YES(IT) | –/YES(IT) | –/YES | –/YES(IT) |
| 2 | –/YES(DE) | –/YES(DE) | –/YES | –/YES(DE) |
| 3 | –/YES(NL) | –/YES(DE) | –/YES | –/ERR |
| 4 | –/YES(US) | –/YES(US) | –/YES(CN) | –/YES(US) |
| 5 | –/ERR | –/ERR | –/ERR | –/ERR |
| 6 | –/ERR | –/ERR | –/ERR | –/ERR |
| 7 | –/YES(DE) | –/YES(DE) | –/BANNED | –/YES(DE) |
| 8 | –/YES(NL) | –/YES(DE) | –/YES | –/YES(DE) |
| 9 | –/YES(FI) | –/YES(CY) | –/YES | –/YES(CY) |
| 10 | –/YES(NL) | –/YES(NL) | –/YES | –/YES(NL) |
| 11 | –/YES(NL) | –/YES(NL) | –/YES | –/YES(NL) |
| 12 | –/ERR | –/BANNED | –/BANNED | –/ERR |
| 13 | –/BANNED | –/YES(US) | –/YES | –/YES(US) |

## 可借鉴点与部署注意

1. 快照与探测分离、明确任务生命周期、持久化诊断并按 IPv4/IPv6 保留原始状态，有助于 node-checker 的历史与可观测性；应保留 `unknown/network_error`，避免仅使用红绿布尔值。
2. 远端脚本对 run ID 做白名单校验、用私有运行目录和 per-UID 锁、设置超时，支持取消与恢复日志。但使用已有二进制或下载 `latest` 后直接执行、没有在此命令中校验哈希/签名，并可能复制至 `/usr/bin`；部署前应固定版本、验证制品并评估远程执行授权。审查未运行下载或执行流程。
3. 已固定历史引擎完整 CLI 会执行出口 IP/位置查询；默认地区还包括本轮为避免注册等行为而跳过的服务。启用插件前应审阅真实二进制和选项、网络副作用以及数据留存；不能将安全筛选后的 provider 子集等同默认运行。
4. 非管理员快照源码会过滤隐藏节点、移除原始输出和 IP，写入及 debug 路由要求管理员角色；应在真实 Komari 环境核查权限、RPC 暴露及存储访问控制，未做权限渗透测试。
