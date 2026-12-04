# Clash Verge Rev 与 node-checker：12 项解锁对照

## 进度与范围

- **已形成对照或审查结果 14/41**；其中 **13/41 做过订阅实测对照**（ProxyKit 的一条订阅仅部分节点匹配），BestSub 为离线审查。另有 3 项仅初筛或源码查看，未计入此进度；并非清单前 14 项全部完成。
- [双订阅实测与诊断附件](https://github.com/antryx/nodechecker/actions/runs/47347431086)、[完整矩阵证据分片](https://github.com/antryx/nodechecker/actions/runs/47348587092)、[合成响应边界测试](https://github.com/antryx/nodechecker/actions/runs/47348755147)；[上游固定提交 `327f1f103c16ce9a699c11c484c05563eba55bf8`](https://github.com/clash-verge-rev/clash-verge-rev/tree/327f1f103c16ce9a699c11c484c05563eba55bf8)，GPL-3.0；本项目实测提交 `ae217f2`。复用代码前应评估许可证兼容性。
- 原模块共 13 项，其中 Netflix 首先访问 Fast.com 测速 API；本轮遵守不测带宽/延迟要求，**整项 Netflix 未调用**，剩余 12 项通过上游公开的 `check_media_unlock_item` 独立调用，并非运行完整 GUI、上游任务界面或整套 13 项调度。没有使用上游订阅解析、节点选择、出口/IP 信息检测、系统代理或测速功能。上游请求超时上限每项 15 秒，每节点最多并发 4 项，节点并发 4；与原批量函数的并发上限一致，但绕过了原调度。
- 两边使用固定快照和本项目解析器；上游请求经逐节点 HTTP CONNECT 桥，而非 GUI 当前使用的混合端口。适配器按原客户端启用 HTTP/1、cookie jar、Rustls，但**继承了上游关闭证书和主机名验证的设置**，因此本次不能证明目标端点身份，不应直接照搬该设置。桥只接受 CONNECT；跳转到明文 HTTP 会失败。失效代理测试 12 项均 failed；仅验证该情景，不是所有路径均防直连的证明。
- Disney 会执行匿名设备、token 交换和 Graph 请求；Bahamut 会请求设备 ID 和播放 token，不使用用户账户。适配器仅输出脱敏判定和有限地区码，不保存响应正文、Cookie、令牌、请求头、完整 URL 或上游动态错误文本；上游日志未初始化，桥日志仅留连接/内核诊断，无法提供对方的逐请求 HTTP 状态。地区只保留 2–3 个大写字母，原字符串/emoji/非字母标签可能丢失或简化，未校验为真实国家码；详细状态压缩成 yes/no/failed/soon/risky/unsupported/other，可能丢失原因。诊断可能含公开节点信息，附件保留两天。
- 本项目启用 42 项媒体/AI，关闭测速、延迟、预检及节点级重试，保留默认平台级重试/超时，开启 debug 和内核日志（每节点最多 5000 行，并发时可能混入其他节点）。双方按索引、名称和服务器同源匹配，但未校验完整配置或实际出口；两边先后执行，探针、重试、时点、并发及出口可能变化。上游解锁 crate 构建与 `cargo test --lib` 通过；固定版本该 crate 未发现自带测试，不能将构建成功表述为覆盖了服务判定。

## 阅读说明

- 单元格 `node-checker / Clash Verge状态(地区)`：本项目 `U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`–` 无直接对应；上游 `Y` Yes、`N` No、`F` Failed、`A` Soon、`K` Risky、`C` Unsupported Country/Region、`O` 其他。括号中的值是上游响应或页面推断，不保证为真实出口国家；F 包含网络、解析和证据不足，N 也不一定代表账户或播放被封禁。
- Muse AI 在本项目无同名对应，标 `–`；YouTube 为 Premium 页面，ChatGPT 对本项目网页项；Bilibili 使用同一剧集编号但部分请求参数不同，两者并非严格等价。Netflix 本轮没有上游列，不应将其当作已测。

## 主要发现

1. **TikTok 地区不是经过校验的国家。** v2rayfree 有 11 项本项目未知/上游 Y(GCP)，shaoyouvip 有 1 项未知/Y(GCP) 和 1 项 U/Y(TTP)；GCP、TTP 不是 ISO 国家码。上游提取页面任意 `region` 值并用否定关键词推断状态；[离线测试](https://github.com/antryx/nodechecker/actions/runs/47348755147)确认 GCP 会被接受、普通 HTTP 200 挑战页也可被判 Yes。这不证明实际 Y 是由挑战页造成，也不能证明视频可播放。
2. **Spotify 语言可能被当成地区。** 离线测试确认 `/en-us/...` 提取为 EN，且普通 HTTP 200 挑战页可能判 Yes。本轮实际 Spotify 返回 IT/US，并未观测到 EN，不能将合成问题当成实际错误；两边均 U/Y 也不能证明账户播放。
3. **Claude 仅是 trace 地区加静态名单。** v2rayfree 11 项、shaoyouvip 2 项本项目未知/上游 Y；源码没有验证 Claude 网页登录或模型能力，地区名单可能过期。上游客户端未验证 TLS，也限制了对 trace 来源的确认。
4. **ChatGPT 与 Bahamut 源码存在证据不足风险。** ChatGPT 的 compliance 请求只要取到正文且不含 `unsupported_country` 就判 Yes，不先校验 HTTP 成功；Bahamut 只检查 token 正文包含 `animeSn` 字样，未确认其数值非零。这是源码分析，不证明本轮发生相应误报：本轮 Bahamut 均 F，上游 HTTP 状态/正文未留存。
5. **Bilibili 和 Gemini 差异需复核。** v2rayfree 两个 Bilibili 项各 11 次本项目未知/上游 N；上游按 JSON code 判断，其他请求参数和本项目不同，N 不等同实测播放。Gemini 有 8 项未知/N(CHN)，上游根据页面三字地区码和静态名单判断，既不是经过验证的实际出口国家，也无法单凭此表确认真实可用性。
6. **网络波动限制比较。** shaoyouvip 上游 156 项中 134 项 F；第 5、6 节点部分本项目 U/R，之后上游均 F，可能受时点或节点状态变化影响。不能据此比较任一检测器的整体准确率。

## 完整矩阵

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；匹配 16/16，适配器错误 0，两边退出码 0/0。
- 上游 192 条：failed 72、no 51、yes 69。

#### 检测项 1–6

| 序号 | Bilibili 大陆 | Bilibili 港澳台 | ChatGPT Web | Claude | Gemini | Muse AI |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | U/Y(ITA) | –/Y |
| 2 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 3 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 4 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 5 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 6 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 7 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | R/N(CHN) | –/Y |
| 8 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 9 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 10 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | U/Y(USA) | –/Y |
| 11 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | ?/N(CHN) | –/Y |
| 12 | E/F | S/F | E/F | E/F | S/F | –/F |
| 13 | E/F | E/F | E/F | E/F | E/F | –/F |
| 14 | E/F | E/F | E/F | E/F | E/F | –/F |
| 15 | E/F | E/F | E/F | E/F | E/F | –/F |
| 16 | E/F | E/F | E/F | E/F | E/F | –/F |

#### 检测项 7–12

| 序号 | YouTube Premium | Bahamut | Disney+ | Prime Video | Spotify | TikTok |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/F | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 2 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 3 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 4 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 5 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 6 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 7 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 8 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 9 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 10 | U/Y(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 11 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 12 | E/F | E/F | E/F | E/F | E/F | E/F |
| 13 | E/F | E/F | E/F | E/F | E/F | E/F |
| 14 | E/F | E/F | S/F | E/F | E/F | E/F |
| 15 | E/F | E/F | E/F | E/F | E/F | E/F |
| 16 | S/F | E/F | E/F | E/F | E/F | S/F |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`；匹配 13/13，适配器错误 0，两边退出码 0/0。
- 上游 156 条：failed 134、no 7、yes 15。

#### 检测项 1–6

| 序号 | Bilibili 大陆 | Bilibili 港澳台 | ChatGPT Web | Claude | Gemini | Muse AI |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/N | ?/N | U/Y(IT) | ?/Y(IT) | R/N(CHN) | –/Y |
| 2 | E/F | E/F | E/F | E/F | E/F | –/F |
| 3 | E/F | E/F | E/F | E/F | E/F | –/F |
| 4 | ?/N | ?/N | U/Y(US) | ?/Y(US) | U/Y(USA) | –/Y |
| 5 | ?/F | ?/F | U/F | ?/F | U/F | –/F |
| 6 | ?/F | ?/F | U/F | ?/F | U/F | –/F |
| 7 | E/F | E/F | E/F | E/F | E/F | –/F |
| 8 | E/F | E/F | E/F | E/F | E/F | –/F |
| 9 | E/F | E/F | E/F | E/F | E/F | –/F |
| 10 | E/F | E/F | E/F | E/F | E/F | –/F |
| 11 | E/F | E/F | E/F | E/F | E/F | –/F |
| 12 | E/F | E/F | E/F | E/F | E/F | –/F |
| 13 | E/F | E/F | E/F | E/F | E/F | –/F |

#### 检测项 7–12

| 序号 | YouTube Premium | Bahamut | Disney+ | Prime Video | Spotify | TikTok |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | R/N(US) | ?/F | R/N | U/Y(IT) | U/Y(IT) | ?/Y(GCP) |
| 2 | E/F | E/F | E/F | E/F | E/F | E/F |
| 3 | E/F | E/F | E/F | E/F | E/F | E/F |
| 4 | U/Y(US) | ?/F | U/Y(US) | ?/Y(US) | U/Y(US) | U/Y(TTP) |
| 5 | U/F | ?/F | R/F | U/F | U/F | U/F |
| 6 | U/F | ?/F | R/F | U/F | U/F | U/F |
| 7 | E/F | E/F | E/F | E/F | E/F | E/F |
| 8 | E/F | E/F | E/F | E/F | E/F | E/F |
| 9 | E/F | E/F | E/F | E/F | E/F | E/F |
| 10 | E/F | E/F | E/F | E/F | E/F | E/F |
| 11 | E/F | E/F | E/F | E/F | E/F | E/F |
| 12 | E/F | E/F | E/F | E/F | E/F | E/F |
| 13 | E/F | E/F | E/F | E/F | E/F | E/F |

## 建议

- 对服务端点默认验证 TLS 证书与主机名；区分鉴权、风控、网络和真实地区限制。HTTP 状态和响应结构需要作为正向判断的前置条件，不能仅凭错误标记缺失。
- 将页面可达、账号资格与播放能力分层；地区码进行 ISO 校验并保留来源，避免把语言、页面内部字段或 CDN 国家等同于出口国家。
- Bilibili/Disney/Bahamut 的结构化响应应校验类型和值，并保留可审计的脱敏阶段和错误类别，不记录服务令牌。Netflix 首选测速 API 与标题探针要明确分开，以遵守不测速的任务范围。

本报告只覆盖固定提交与上述时间窗口，并非全仓逐文件逐行审计。
