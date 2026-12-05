# subs-check 与 node-checker：媒体/AI 检测对照

## 进度与范围

- **已实测对照 10/41 个清单项目**（将本轮算入；AutoMerge 与 Gemini 按两个仓库计数）。这不是“清单前 10 个全部完成”：1-stream/RegionRestrictionCheck、1837620622/ip-quality-check 和 AnixOps-speedtest 此前仅初筛或查看源码，未计入实测对照数。完整逐行审计及剩余项目尚未完成。已实测清单：ProxyKit、NetPulse、MediaUnlockTest、NekoSpeed、AutoMerge、Gemini-Config-Checker、StreamProbe、Smart Selector、SubLinkPro、subs-check。ProxyKit 的 shaoyouvip 仅匹配 9/13 节点，属于部分对照而非全节点完成。
- [本轮两订阅实测和诊断附件](https://github.com/antryx/nodechecker/actions/runs/47326203754)、[关键 HTTP 状态汇总](https://github.com/antryx/nodechecker/actions/runs/47327472274)、[隔离边界测试](https://github.com/antryx/nodechecker/actions/runs/47327234155)；[subs-check 固定提交 `3c320fd58aff5235e16218c050ec5b8ce587e233`](https://github.com/beck-8/subs-check/tree/3c320fd58aff5235e16218c050ec5b8ce587e233)，GPL-3.0；本项目测试提交 `f492424`。代码复用前需评估 GPL 许可兼容性，本报告只讨论判定思路。
- 不测延迟或带宽。上游未修改的 8 个媒体/AI 函数由独立适配器直接调用，**没有运行完整 CLI、订阅解析器、存活测试、重命名、IP 风险或测速流程**。上游 Netflix 默认先访问 Fast.com 测速 API，适配器在 transport 层直接拒绝该请求，**不向 Fast.com 发请求**，使其走标题探针回退路径；因此这一列仅是经过干预的 Netflix fallback，不是上游默认结果。其余 7 项按原函数执行，包含配置示例有列出但默认配置不一定启用的 Claude、Spotify、TikTok。
- 两边使用固定订阅快照和本项目解析器；对方经各节点本地 CONNECT 桥访问，按序号、名称和服务器匹配；不代表完整配置或出口 IP 已核对。对方每节点 8 项并发、节点并发 4；每 HTTP 请求超时 10 秒，使用 Go 默认重定向策略、证书验证及禁用 keep-alive；不同于上游的直接 Mihomo 拨号、可能不同的配置/并发。本项目启用 42 项媒体/AI，关闭测速、延迟、预检和节点级重试，保留平台级默认重试和超时。两边先后运行，响应、出口或节点状态可变化，差异不能直接视为误判。
- Disney 的原函数会发送匿名设备注册和 token 交换/Graph 请求，不登录用户账户；适配器不保存请求/响应正文、Cookie、令牌、认证头或 URL 路径/查询，日志仅保留方法、主机、状态或错误；诊断可能包含公开节点信息，附件保留两天。本项目 debug/内核日志每节点上限 5000 行，并发时可能混入其他节点。
- 不可用代理的冒烟测试 8 项均未给出正向标签；但 Netflix、TikTok、OpenAI 原函数吞掉部分错误，可能返回无标签而非 error，不能以此作为所有场景下防直连的证明。桥只接受 CONNECT，没有设计直连回退；重定向到明文 HTTP 会被拒绝。

## 阅读说明

- 单元格 `node-checker / subs-check状态(上游值)`：本项目 `U` 解锁、`R` 受限、`?` 未知、`E` 网络错误；上游 `F` full、`W` web、`O` originals only、`B` banned、`U` unlocked、`S` soon、`G` 返回非空地区/标签、`N` 无结果、`E` 函数返回错误。Netflix 的 `F/O/B/N` **仅是禁用 Fast.com 后的后备路径结果**。不同探针含义并不等价。
- `G` 只是函数返回了非空字符串，不能一概视为解锁。YouTube 的 `CN` 实际表示源码检测到 google.cn 的送中线索，不是解锁；TikTok 的 `GCP`、`TTP` 是其直接提取的字符串，**不是经过国家码校验的地区**。适配器仅保留 2–3 位大写字母，不保证它们是国家码。`N` 包含请求失败、解析失败或无正向结果，不能当成地区封禁；`B` 是上游标签，也可能是风控或错误页。

## 发现

1. **OpenAI 默认成功条件过宽。** v2rayfree 11 个和 shaoyouvip 2 个节点，上游均为 F，本项目为 U；汇总显示 iOS 端点分别有 11、2 次 HTTP 403，但上游对正文缺少几个黑名单词就可能判通过，不要求 2xx。[隔离测试](https://github.com/antryx/nodechecker/actions/runs/47327234155)确认两个 HTTP 500 普通错误页也会被判 full。403 不自动证明地区限制，也不证明本项目 U 正确。
2. **TikTok 字段缺少语义校验。** v2rayfree 有 10 个 `G(GCP)`，shaoyouvip 有 `G(GCP)` 和 `G(TTP)`；这些不是 ISO 地区代码。隔离测试确认 200 页里的任意 `region: GCP` 会被上游接受。不能以这些结果证明可播放或对应出口地区。
3. **Netflix 后备探针不能等同播放验证。** v2rayfree 9 项本项目未知/后备 F，shaoyouvip 1 项未知/F；该路径按影片页面 HTTP 状态判断，未检查账户或播放。上游默认的 Fast.com 首选逻辑本次未测试；两边的不同时点与不同探针也不能证明谁更准确。
4. **Claude 只用 trace 地区与静态黑名单。** v2rayfree 11 项、shaoyouvip 2 项本项目未知/上游 G；这只表示提取了未在静态名单中的 trace 值，并不验证 Claude 页面、登录或模型访问。地区名单也可能过时。
5. **Spotify URL 语言可被误当国家。** 隔离测试确认 `/en-us/...` 被解析为 `EN` 而不是 `US`；本轮 Spotify 实测返回的是 IT/US，未观察到 EN，因此这是源码与合成测试证明的边界，而不是实测中发生的错误。
6. **错误与限制必须分开。** shaoyouvip 8 项×13 节点共 104 条，其中 57 条上游函数显式 error、33 条无标签，后者还包含吞掉的网络故障。Gemini 的大量 error 伴随重定向和请求错误；不能仅凭它们推断地区不支持。

## 完整矩阵

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；身份匹配 16/16，适配器错误 0，两程序退出码 0/0。
- 上游 128 条：region 45、banned 11、none 17、full 21、error 34。

| 序号 | Netflix 后备 | Disney+ | YouTube Premium | OpenAI / ChatGPT | Gemini | Claude | Spotify | TikTok |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/N | R/B | U/G(RU) | U/F(IT) | U/G(IT) | ?/G(IT) | U/G(IT) | ?/N |
| 2 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 3 | U/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 4 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 5 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 6 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 7 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 8 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 9 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 10 | ?/F | R/B | U/G(US) | U/F(IT) | U/G(US) | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 11 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 12 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 13 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 14 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 15 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 16 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`；身份匹配 13/13，适配器错误 0，两程序退出码 0/0。
- 上游 104 条：region 8、banned 1、error 57、full 4、none 33、unlocked 1。

| 序号 | Netflix 后备 | Disney+ | YouTube Premium | OpenAI / ChatGPT | Gemini | Claude | Spotify | TikTok |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/F | R/B | R/G(CN) | U/F(IT) | ?/E | ?/G(IT) | U/G(IT) | ?/G(GCP) |
| 2 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 3 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 4 | U/F | U/U(US) | U/G(US) | U/F(US) | U/E | ?/G(US) | U/G(US) | U/G(TTP) |
| 5 | U/N | R/E | U/E | U/N | R/E | ?/E | U/E | U/N |
| 6 | U/N | R/E | U/E | U/N | U/E | ?/E | U/E | U/N |
| 7 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 8 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 9 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 10 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 11 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 12 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |
| 13 | ?/N | E/E | E/E | E/N | E/E | E/E | E/E | E/N |

## 建议

- 区分请求错误、HTTP 非成功、服务风控、地区限制和有效内容，不要把黑名单词缺失当正向通过；可参考 OpenAI 多端点分项，但应分别校验状态及响应结构。
- 地区必须校验为有效国家代码，并区分语言、服务内部字段、CDN 地区和实际出口；静态地区名单需标注来源和更新日期。Spotify 路径应解析语言与国家的完整 locale。
- Netflix 应标明 Fast.com 和标题回退的证据差异，不能仅凭单个 HTTP 200 宣称完整解锁。对匿名令牌流程记录脱敏的阶段和错误类别，不保存令牌。
