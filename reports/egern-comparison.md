# Egern 网页测速与解锁组件：媒体/AI 对照

## 进度与证据

- **18/41 已形成对照或审查，其中 17/41 有订阅实测**（ProxyKit 的一份订阅仅部分节点匹配）；BestSub 仅离线审查。另有 3 项仅初筛或源码查看，未计入完成；不代表清单前 18 项均已完成。
- 上游 [jiegebuy/egern-web-speed-widget 固定提交 `32c810f9a31cf451810af3e001a831b988211ff8`](https://github.com/jiegebuy/egern-web-speed-widget/tree/32c810f9a31cf451810af3e001a831b988211ff8)，GPL-3.0；复用代码前需评估许可兼容性。本项目适配器 `39f975b`。[双订阅实测、完整逐项 annotation 和诊断附件](https://github.com/antryx/nodechecker/actions/runs/47358001769)；[离线合成响应测试](https://github.com/antryx/nodechecker/actions/runs/47359156790)。

## 范围与方法

- 上游有网页测速组件和独立的解锁组件；本次**未运行测速组件**。实际执行固定版本未改动的 `scripts/unlock.js` 默认导出，以 `systemMedium` 渲染结果提取 6 个徽标：B站大陆、B站港澳台、ChatGPT Web/iOS、YouTube Premium、Spotify。没有启动 iOS/Egern、安装模块或运行上游订阅程序；这是一层 Node 环境模拟，不是原设备的端到端实测。
- 用 Node 模拟 `ctx.http.get`，通过 curl 和本项目逐节点 HTTP CONNECT 桥请求同一上游 URL，再把 HTTP 状态、正文和最终 URL 适配为脚本预期响应。只运行默认 7000 ms 配置，不收集耗时；跳过 ChatGPT 的 `/cdn-cgi/trace` 请求以避免独立出口地理查询，因此两个 ChatGPT 地区为空，且其检查前置等待不同。YouTube/Spotify 页面或 URL 推断的地区仍保留，但非出口国家验证。
- 适配层禁用环境代理和 curl 用户配置、显式使用本地代理、禁止 bypass，限制初始/跳转 URL 为 HTTPS，保留 TLS 验证；使用 curl 跟随重定向、默认 curl 请求头，最多 2 MiB 正文和 7 秒总请求上限，这些行为未必等同于真实 Egern 的 HTTP、TLS、重定向、请求头和响应上限。原脚本 `Promise.race` 的超时不取消请求，且只包围 `ctx.http.get` 而非后续 `text()`；模拟层在完整收取正文后返回，并由 curl 额外限制请求时间，因此超时和未完成请求的行为也可能不同。
- 适配器只输出状态、规范格式地区以及每项最终 HTTP 状态或错误，不保存响应正文、完整 URL、请求头或 Cookie。`error` 可能是代理、网络、TLS、重定向、正文大小或其他 curl 错误，并不等同于单一错误类型；`missing` 表示组件已因超时等原因给出结果时适配层尚未记录 HTTP 结果，不能假定具体状态。逐项输出从原小组件徽标解析，未捕获其内部私有结果对象。无效代理下 6 项均 ERR；该测试只覆盖特定故障，不能证明所有情况均无直连。
- 本项目启用 42 项媒体/AI、关闭测速、延迟、预检及节点级重试，保留默认平台级超时/重试。两边先后运行，按索引、名称、服务器匹配但未验证完整配置或实际出口；探针、并发、重试和时点不同，不能计算准确率或单凭差异判断谁对。节点结果保存名称和服务器（可能是 IP）；本项目 debug/内核日志每节点上限 5000 行，并发时可能混入其他节点，附件可能含公开节点信息，保留两天。

## 检测逻辑与主要发现

1. **ChatGPT iOS 的 HTTP 403 被判 YES：这是本轮真实观测。** v2rayfree 11 项、shaoyouvip 2 项的 iOS 均为本项目 U/组件 YES，适配器记录最终 HTTP 403。组件不按状态码否定，而在正文含 `request is not allowed. please try again later.` 时判 YES；由于这是其唯一的 iOS YES 分支，结果反映该文本规则，而非账号或模型使用已验证。正文未留存，不能仅凭这一规则确定真实账户是否可用。
2. **ChatGPT Web 可能接受错误页。** 它先排除正文 `unsupported_country`，否则状态小于 500 即 YES（含 401/403）；`Number(response.status) || 200` 还会把缺失/零值当成 200。离线合成 403、缺状态及 `null` 响应都可得到 YES；实际 Web YES 13 项均记录 HTTP 200，未观测 Web 403 或 null，不能将合成风险说成已发生。
3. **B站 JSON code 不检查 HTTP 成功。** 两个剧集接口只按 `code`：0 为 YES、-10403 为 NO、其他为 ERR；合成 HTTP 503 且 `code: 0` 会 YES。本轮两个 B站项目分别有 13 次本项目未知/组件 NO，HTTP 200；这些 NO 在原函数中对应 JSON 数值 -10403。剧集参数、请求时点和本项目不同，并非播放真值。
4. **YouTube Premium 先识别明确限制。** 合成页同时有成功标记和“所在国家不可用”时为 NO，403 成功标记为 ERR。实际 v2rayfree 有 8 项 R/NO(US)、1 项 U/NO(RU)、1 项 R/YES(US)、1 项 U/YES(US)，shaoyouvip 1 项 R/NO(US)、1 项 U/YES(US)；地区是页面字段，不验证实际出口或账户资格。两侧不是同时检测，不能据此判定错误。
5. **Spotify 的 2xx 不是完整播放证明。** 组件对 403/451 或指定限制文本判 NO，其他 2xx 即 YES；合成普通挑战页 200 也能 YES。URL 回退正则可能把 `/en-us/...` 的语言 `EN` 当地区，合成测试已复现；实际 13 个 YES 的地区为 IT/US，未观测 EN，也未保存正文，不能说实际响应是挑战页。
6. **失败与缺失证据需分开。** v2rayfree 96 项中 ERR 30、HTTP 缺记录 12；shaoyouvip 78 项中 ERR 66、HTTP 缺记录 5。shaoyouvip 第 5、6 节点本项目部分项 U，随后组件多为 ERR；可能受节点、时序或模拟层差异影响。

## 完整逐节点矩阵

格式 `node-checker / Egern状态(地区,HTTP)`。本项目：`U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`O` observed。组件：`Y` YES、`N` NO、`X` ERR、`I` ISP、`B` BLOCK；HTTP `err` 为请求错误，`–` 为无记录，不是特定 HTTP 状态。两边状态名相同不代表相同检测或真实账号可用。

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`，SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；匹配 16/16，适配器错误 0，退出码 0/0，跳过 trace 16 次。
- 96 项：NO 31、YES 35、ERR 30。

| 序号 | B站大陆 | B站港澳台 | ChatGPT Web | ChatGPT iOS | YouTube Premium | Spotify |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | U/N(RU,200) | U/Y(IT,200) |
| 2 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 3 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 4 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 5 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 6 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/Y(US,200) | U/Y(IT,200) |
| 7 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 8 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 9 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 10 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | U/Y(US,200) | U/Y(IT,200) |
| 11 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 12 | E/X(err) | S/X(err) | E/X(–) | E/X(–) | E/X(–) | E/X(–) |
| 13 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 14 | S/X(err) | S/X(err) | E/X(–) | E/X(–) | E/X(err) | E/X(–) |
| 15 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 16 | E/X(err) | E/X(–) | E/X(–) | E/X(–) | E/X(–) | E/X(–) |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`，SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`；匹配 13/13，适配器错误 0，退出码 0/0，跳过 trace 13 次。
- 78 项：NO 5、YES 7、ERR 66。

| 序号 | B站大陆 | B站港澳台 | ChatGPT Web | ChatGPT iOS | YouTube Premium | Spotify |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | R/N(US,200) | U/Y(IT,200) |
| 2 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 3 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 4 | ?/N(200) | ?/N(200) | U/Y(200) | U/Y(403) | U/Y(US,200) | U/Y(US,200) |
| 5 | ?/X(err) | ?/X(err) | U/X(err) | U/X(err) | U/X(err) | U/X(err) |
| 6 | ?/X(err) | ?/X(err) | U/X(err) | U/X(err) | U/X(err) | U/X(err) |
| 7 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 8 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 9 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 10 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 11 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |
| 12 | E/X(err) | E/X(–) | E/X(–) | E/X(–) | E/X(–) | E/X(–) |
| 13 | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) | E/X(err) |

## 建议

- ChatGPT iOS 的拒绝/风控提示应与成功分离，Web 应验证 HTTP 成功和预期响应结构，禁止把缺失状态隐式当成 200；B站应同时检查 HTTP 和结构化 JSON。
- 借鉴 YouTube 先检查明确地区限制且成功需正文标记的顺序；对于挑战、空正文和未知格式保留未知，不要以任意 2xx 宣称解锁。
- Spotify 地区应解析结构化字段并区分语言、实际服务地区和出口；超时应取消底层请求，分别保存脱敏阶段和状态码以复核。无登录或播放验证的结果应明确标为推断。

报告仅覆盖固定版本的解锁脚本及上述模拟范围，不构成全仓审计或对真实 Egern 设备运行结果的保证。
