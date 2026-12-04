# lmzmm/miaospeed-web 与 node-checker：双订阅实时对照

## 范围与进度

- 当前 **20/41 有订阅探针实测或适配实测数据**，不是 20/41 完整验收：本项目只覆盖九个媒体/AI 脚本的 API→后端适配链路，不含前端、默认全量流程或测速；Komari 非完整 Agent/CLI，ProxyKit 一份订阅部分匹配，BestSub、OpenAI-Checker、singbox-speedtest 等仍需补订阅实测。未完成项目不计入完整完成数；上述数字只是有部分实测数据的进度。
- Web 固定 [`a2522dd43081e583666fa8f6ac74b569eab464c8`](https://github.com/lmzmm/miaospeed-web/tree/a2522dd43081e583666fa8f6ac74b569eab464c8)，GitHub API 未标明许可证；后端 MiaoSpeed 固定 [`0234a01d9daa5248bc9cf1a7bd63937b7cde2c68`](https://github.com/miaokobot/miaospeed/tree/0234a01d9daa5248bc9cf1a7bd63937b7cde2c68)，AGPL-3.0。调用后端不等于已完成清单中后端项目的独立评估。
- [实测 Actions 47369760664](https://github.com/antryx/nodechecker/actions/runs/47369760664)，测试代码 `eb0bd35`，两个 job 均成功。此前 `47369264492`、`47369497537` 在依赖安装阶段失败，无实测数据；改用 Python 3.11 虚拟环境后通过。

## 方法及重要限制

- 两份固定订阅为 v2rayfree `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`（SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`）和 shaoyouvip `adeb1549f09651d4e5e9343b6c150c33ca37b523`（SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`）。同一快照先跑 node-checker 再跑上游，两者非同时；出口、时间、协议支持、指纹与超时不同都会影响结果。
- node-checker 开启 42 项平台检查及诊断，关闭测速、延迟、预检和节点级重试。Web 侧使用原 FastAPI 应用的 ASGI 请求 `/api/speedtest/parse`、`/api/speedtest` 及任务轮询，由原 WebSocket 客户端调用真实编译的上游 MiaoSpeed 服务端、原 goja 引擎和 Web 自带脚本。仅选 Youtube、Disney+、OpenAI、Claude、Netflix、Bilibili、Copilot、TikTok、Viu 九项；不是浏览器/UI、网络部署、完整默认套件或完整 CLI 测试。
- v2rayfree 的原始订阅经 Web 解析 API 返回 HTTP 400，因此用 node-checker 解析后的原始节点配置导出 Clash JSON 再测试，不能宣称 Web 原生支持该格式；shaoyouvip 则原生解析 13 个节点。转换可能改变支持范围，旧版 Dreamacro Clash 1.11.4 与 node-checker 使用的 Mihomo 并非同一拨号引擎。
- **后续重要补充**：本轮“身份确认”只核对 Web 返回的名称和地址，并未验证后端 Clash vendor 实际创建成功。后续 [MiaoSpeed 直接后端实测](miaospeed-comparison.md) 对同一订阅经 node-checker 转换后，分别有 6/16、8/13 个 vendor 身份为空；这是另一轮测试，不能精确替代本轮 Web 测试的 vendor 状态，但表明本轮 16/16、13/13 不应理解成后端代理均成功。
- 匹配按名称与服务器地址的队列对齐，非配置逐字段校验；随后对每次任务检查返回的名称与地址。为避免多节点最终结果顺序可能与输入不同造成覆盖，逐节点单独提交并并发最多 4 个任务；本次不验证多节点批量结果的顺序风险。任务 `completed` 仅说明任务结束，不等于探针成功或所有节点可用。
- 后端构建所需缺失的嵌入文件以一次性测试 token、系统 CA 和空的未使用 geo/mTLS 文件填充，禁用测速；不是生产部署安全验证。9 个选定脚本未使用 `useHost`/`netcat`；原引擎允许 `useHost` 走宿主，因此不应将本次限定结果推广至任意脚本。不可用 HTTP 代理负例的九项为 `N/A` 或 `N/A1`，无“解锁”显示；这是有限负向测试，非全部绕过路径的证明。
- 原脚本包含 Disney+ 设备/令牌等 POST 请求、YouTube 固定 cookie；未提供用户账户凭据，但会向第三方发送请求。未测试 Spotify 等其他脚本。输出仅保留脱敏显示、索引及完成状态，未记录上游目标 HTTP 状态/响应正文，无法据此判断具体误差产生的线上 HTTP 原因。Actions 附件中的 node-checker 诊断可能含节点信息，保留 7 天、访问应受限；注解仅含脱敏矩阵。

## 实测概览

| 订阅 | 原生解析 HTTP / 节点 | 测试模式 | 节点匹配 | 单节点任务完成及返回身份确认 | 九脚本结果 |
|---|---|---|---:|---:|---:|
| v2rayfree | 400 / 0 | 转换 Clash | 16/16 | 16/16 | 144 |
| shaoyouvip | 200 / 13 | 原生 | 13/13 | 13/13 | 117 |

下表为上游**原显示**频数，N/A 是无结果而非禁用；地区或文本不能证明实际账号登录、播放功能。

| 脚本 | v2rayfree（16） | shaoyouvip（13） |
|---|---|---|
| Youtube | N/A × 6、送中(CN) × 9、解锁(US) × 1 | 送中(CN) × 1、N/A × 11、解锁(US) × 1 |
| Disney+ | N/A1 × 6、失败(IP阻止) × 10 | 失败(IP阻止) × 1、N/A1 × 11、解锁(US) × 1 |
| OpenAI | N/A × 6、解锁(IT) × 10 | 解锁(IT) × 1、N/A × 11、解锁(US) × 1 |
| Claude | N/A × 6、解锁 🇮🇹 × 10 | 解锁 🇮🇹 × 1、N/A × 11、解锁 🇺🇸 × 1 |
| Netflix | N/A × 6、自制(IT) × 9、解锁(IT) × 1 | 自制(IT) × 1、N/A × 11、解锁(US) × 1 |
| Bilibili | N/A × 6、失败 × 10 | 失败 × 2、N/A × 11 |
| Copilot | N/A × 6、解锁(IT) × 10 | 解锁(IT) × 1、N/A × 11、解锁(US) × 1 |
| TikTok | N/A × 6、解锁(gcp-tiktok) × 10 | 解锁(gcp-tiktok) × 1、N/A × 11、解锁(ttp2) × 1 |
| Viu | N/A × 6、解锁 × 10 | 解锁 × 2、N/A × 11 |

## 对照与边界测试

- **Viu**：实时 v2rayfree 10 条、shaoyouvip 2 条上游显示解锁，而 node-checker 同时段基线分别为受限；其余均 N/A。上游脚本检查 `content.history`，而后端 fetch 输出 `redirects`。本地离线 mock 对 `statusCode=200`、`redirects=[…/no-service]` 的真实上游脚本得到 `解锁`；证明该合成路径可能误判，不证明线上请求确实出现该重定向。
- **Claude**：上游在 v2rayfree 10 条及 shaoyouvip 2 条显示解锁、基线为未知。本地 mock：登录接口 403 且 trace `loc=US` 时显示 `解锁 🇺🇸`；登录 200 但缺预期正则字段，以及登录 null 但 trace 非 null，均抛 TypeError。线上未保存 HTTP 状态，不能认定实时解锁条目均为 403。即使显示解锁也不能证明登录/对话成功。
- **OpenAI**：合成两个非空 403 `Access denied` 正文及 trace `loc=US` 时，原脚本因不检查状态、只查关键词而显示 `解锁(US)`。这不是实测服务器响应；真实结果 10+2 条显示解锁与 node-checker U 一致，但两者都不验证账户功能。
- **Disney+**：合成有效设备、令牌及地区 US / supported=true，最后跳转 `/preview`，原脚本仍显示 `解锁(US)`：内层 `const finalUrl` 遮蔽外层变量。实际有 10+1 条显示 `失败(IP阻止)`、1 条解锁、其余 N/A1；不能据 mock 推断线上预览重定向发生。
- **YouTube**：合成两次 200 非预期页面时显示 `解锁(未知)`，但背景色为未知色，文字与颜色含义不一致。实时 v2rayfree 九条 `送中(CN)`、一条 `解锁(US)`，shaoyouvip 各一；国家标记仅为页面启发式结果。
- **TikTok**：实时 v2rayfree 10 条和 shaoyouvip 1 条显示地区 `gcp-tiktok`，另 1 条为 `ttp2`，这些不是可直接当作 ISO 地区码；脚本通过查找第一个 `"region":` 并分割字符串得到值。应校验字段及地区码，而不是把文本原样作为地理事实。
- 以上边界由 `.github/scripts/miaospeed_web/edge.cjs` 在本地 Node.js VM 对固定版本**原 JS**、注入合成 fetch 返回值得到，断言可重跑：`node .github/scripts/miaospeed_web/edge.cjs /path/to/miaospeed-web`。这是脚本逻辑单元测试，不是 goja 引擎/真实 HTTP 的重放。

## 可借鉴与建议

Web 的订阅解析 API、可选脚本、单任务进度与表格展示可借鉴；后端同步 fetch/重试、脚本元数据适合扩展，但需严格限制宿主直连和脚本权限。建议 node-checker 保留 HTTP 状态、重定向链、目标字段及失败原因，分离网络失败、HTTP 拒绝、地区受限和未知；不要仅由非空正文/缺少关键词推断成功，也不要把 IP 地区视为实际播放或账户功能。对批量任务按稳定节点 ID 回填，不依赖并发完成顺序。采纳代码前应先核对许可与第三方接口使用条款。

## 逐节点矩阵

单元格为 `node-checker / Web 原显示`：U=unlocked、R=restricted、?=unknown、E=network_error、S=skipped、O=observed；N/A 等保持原文本，且不直接换算为封禁。由于不同项目探测目标与时刻不同，结果不完全可比。序号为 node-checker 解析顺序，不公开节点名、地址或凭据。

### v2rayfree

| 序号 | Youtube | Disney+ | OpenAI | Claude | Netflix |
|---:|---|---|---|---|---|
| 1 | U/N/A | R/N/A1 | U/N/A | ?/N/A | ?/N/A |
| 2 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 3 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | U/解锁(IT) |
| 4 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 5 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 6 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 7 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 8 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 9 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 10 | U/解锁(US) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 11 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 12 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 13 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 14 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 15 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 16 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |

| 序号 | Bilibili | Copilot | TikTok | Viu |
|---:|---|---|---|---|
| 1 | ?/N/A | U/N/A | ?/N/A | R/N/A |
| 2 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 3 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 4 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 5 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 6 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 7 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 8 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 9 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 10 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 11 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 12 | E/N/A | E/N/A | E/N/A | E/N/A |
| 13 | E/N/A | E/N/A | E/N/A | E/N/A |
| 14 | E/N/A | E/N/A | E/N/A | E/N/A |
| 15 | E/N/A | E/N/A | E/N/A | E/N/A |
| 16 | E/N/A | E/N/A | E/N/A | E/N/A |

### shaoyouvip

| 序号 | Youtube | Disney+ | OpenAI | Claude | Netflix |
|---:|---|---|---|---|---|
| 1 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 2 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 3 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 4 | U/解锁(US) | U/解锁(US) | U/解锁(US) | ?/解锁 🇺🇸 | U/解锁(US) |
| 5 | U/N/A | R/N/A1 | U/N/A | ?/N/A | U/N/A |
| 6 | U/N/A | R/N/A1 | U/N/A | ?/N/A | U/N/A |
| 7 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 8 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 9 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 10 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 11 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 12 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 13 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |

| 序号 | Bilibili | Copilot | TikTok | Viu |
|---:|---|---|---|---|
| 1 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 2 | E/N/A | E/N/A | E/N/A | E/N/A |
| 3 | E/N/A | E/N/A | E/N/A | E/N/A |
| 4 | ?/失败 | U/解锁(US) | U/解锁(ttp2) | R/解锁 |
| 5 | ?/N/A | U/N/A | U/N/A | R/N/A |
| 6 | ?/N/A | U/N/A | U/N/A | R/N/A |
| 7 | E/N/A | E/N/A | E/N/A | E/N/A |
| 8 | E/N/A | E/N/A | E/N/A | E/N/A |
| 9 | E/N/A | E/N/A | E/N/A | E/N/A |
| 10 | E/N/A | E/N/A | E/N/A | E/N/A |
| 11 | E/N/A | E/N/A | E/N/A | E/N/A |
| 12 | E/N/A | E/N/A | E/N/A | E/N/A |
| 13 | E/N/A | E/N/A | E/N/A | E/N/A |
