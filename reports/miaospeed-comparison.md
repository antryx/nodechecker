# miaokobot/miaospeed 与 node-checker：直接后端双订阅实测

## 进度与测试对象

- 当前 **21/41 有订阅探针实测或适配实测数据**，不是 21/41 完整验收。本项为后端脚本链路和受控边界的部分实测；仍未验证完整生产部署、测速、UDP、GeoIP、mTLS。此前 Komari 为适配实测、ProxyKit 一订阅部分匹配；BestSub、OpenAI-Checker、singbox-speedtest 等仍需补测，不能将其算作完成。
- [MiaoSpeed `0234a01d9daa5248bc9cf1a7bd63937b7cde2c68`](https://github.com/miaokobot/miaospeed/tree/0234a01d9daa5248bc9cf1a7bd63937b7cde2c68)，AGPL-3.0；[直接后端实测 Actions 47372955486](https://github.com/antryx/nodechecker/actions/runs/47372955486)，测试代码 `bd9ad3d`，两个 job 均成功；前一次独立运行 [47371803510](https://github.com/antryx/nodechecker/actions/runs/47371803510) 也成功。
- 后端自身是通用测试引擎，不包含本轮可直接使用的完整媒体/AI 脚本集合；九个脚本来自固定 [miaospeed-web `a2522dd43081e583666fa8f6ac74b569eab464c8`](https://github.com/lmzmm/miaospeed-web/tree/a2522dd43081e583666fa8f6ac74b569eab464c8)，因此脚本的判定逻辑不能归功于后端本身。上轮 [Web 报告](miaospeed-web-comparison.md) 是另一轮调用，这里直接签名并调用 MiaoSpeed WebSocket，不经 Web API。

## 方法

- 对固定 v2rayfree `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`（SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`）和 shaoyouvip `adeb1549f09651d4e5e9343b6c150c33ca37b523`（SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`），node-checker 先跑 42 项并保留诊断，关闭测速、延迟、预检及节点级重试。
- 上游本身不解析订阅；测试适配器用 node-checker 解析器导出单节点 Clash JSON，将节点名替换为不含敏感信息的唯一序号，直接用上游 `utils.SignRequest` 签名并向本地真实服务端发批量请求。服务端为固定源码编译，启用 Clash vendor、`-connthread 4`、`-nospeed`；缺失的私有 build token、geo/IP、mTLS 文件使用一次性测试材料，系统 CA 替代缺失 CA，未启用空的 geo/mTLS 资源。
- 选择九个来自 Web 项目的原脚本：Youtube、Disney+、OpenAI、Claude、Netflix、Bilibili、Copilot、TikTok、Viu。运行真实远程网络请求，包含 Disney+ 设备/令牌 POST 与 YouTube 固定 cookie；无用户账户凭据。九项只是注入的脚本，不代表后端原生解锁目录或全部功能。
- 逐节点对齐使用请求索引和 `Progress.Index`；另外核对后端 `ProxyInfo.Name` 是否等于唯一替代名。**进度帧到齐不等于 vendor 成功构建，更不等于节点可连接**。输入转换、不同引擎、时间差、目标、并发与重试都会影响结果；与 node-checker 的值不可视为完全等价。
- 不可用 HTTP 代理的九项为 N/A（Disney+ 为 N/A1），无解锁显示；这是指定脚本的有限负例。没有记录对方真实 HTTP 状态或正文，不能推断实时结果的具体服务端响应。注解只含索引、类型及脱敏结果；Actions 附件含 node-checker 诊断，可能含节点信息，保留 7 天，请谨慎控制访问。

## 订阅实测概览

| 订阅 | 输入节点 | 完整进度/最终槽位 | vendor 身份成功 | vendor 身份为空/不符 | 九脚本槽位 |
|---|---:|---:|---:|---:|---:|
| v2rayfree | 16 | 16 / 16 | 10 | 6 | 144 |
| shaoyouvip | 13 | 13 / 13 | 5 | 8 | 117 |

成功创建 vendor 的 15 个节点也不保证连接成功。v2rayfree 失败的是 1、12–16 号（均为 `vless`）；shaoyouvip 失败的是 2、3、7–11 号（`vless`）及 12 号（`hysteria2`）。成功身份分别为 10 个 `ss`，以及 1 个 `ss`、4 个 `http`。这些是**本次转换配置**下的结果，不能断言两协议所有配置必然失败；6+8 个失败节点的全部 126 个脚本槽位是无结果，而非被服务封禁。

shaoyouvip 5、6 号虽 vendor 身份有效，多个脚本仍 N/A；OpenAI 在本轮为 EMPTY。EMPTY 是上游脚本结果的空文本，不能确定是具体哪个异常或网络原因。本轮全部 261 个槽位有返回，不等于 261 次有效服务判定。

## 后端行为与边界证据

1. **完成顺序不是输入顺序**：v2rayfree 最终结果顺序中可识别的 3 号早于 2 号，其余失败槽位身份为空；shaoyouvip 4 号也早于 1 号。上游将结果按完成顺序追加，`Progress.Index` 才对应请求顺序。如果只按最终数组下标回填，结果可能错配；无法识别身份的槽位在最终数组中仅以 0 表示。详见 Actions `MIAOBACK_SUMMARY`。
2. **没有隐式直连的有限负例，但显式 `useHost` 可绕过**：受控本地 204 服务上，错误代理下普通 `netcat` 返回 ERROR，`netcat(...,{useHost:true})` 返回 OK，证实可访问宿主本地网络；同一受控 HTTP URL 的 `fetch(...,{useHost:true})` 返回 NULL。源码中 fetch 的宿主分支把整个 URL 传给 `net.Dial`，本例无法直连；不应据此推断所有 useHost 功能均安全。仅允许运行可信脚本、限制网络和隔离后端。
3. **非选定脚本也运行**：受控测试只请求 `chosen` matrix，但额外放入 `Configs.Scripts` 的 `not-selected` 脚本仍访问了本地测试服务；实际执行范围由全部 media scripts 而非请求的 matrix 列表限制。代码在 `.github/scripts/miaospeed_backend/main.go`，实验只访问本地临时服务。
4. **异常可能被吞成空结果**：受控真实 goja 后端脚本主动抛异常后，结果 `Text` 为空而任务正常完成；不能把空文本解释成地区不支持。此用例与上面订阅中的 EMPTY 同形，但不能据此断定订阅中 EMPTY 的具体原因。
5. **跨主机重定向使用原始目标拨号**：Actions 中 `.github/scripts/miaospeed_backend/redirect_test.go` 对原 `vendors.RequestUnsafe`、两个本地 HTTP 服务及可控 vendor 实测：A 重定向到 B、强制关闭连接后，第二次 dial 仍使用 A 原 URL，最终读到 A 的响应。该测试是受控 vendor 的真实网络测试，不证明每个线上重定向均产生相同结果；但揭示应针对每次跳转的新目标拨号、并验证 HTTPS/SNI 等。
6. **签名与禁速负例**：错误签名被服务端拒绝；`-nospeed` 拒绝速度 matrix。只验证这些路径，不构成完整认证、TLS 或安全审计；本次服务只监听本机并使用临时 token。

## 判定和可借鉴之处

- 本后端通过 `Matrix`/`Macro` 分离测试指标和共享工作，以 Vendor 隔离拨号；脚本运行时提供同步 `fetch`、`netcat`、返回 HTTP 状态/正文/redirects 等。node-checker 可借鉴可插拔探针与共享请求，但应保留结构化错误、来源、状态码、目标与跳转链，同时让脚本能力默认受限。
- Web 脚本中的 Viu 对 `history` 的检查与后端返回的 `redirects` 不一致，可能影响判定；Claude 403、OpenAI 非空错误正文等合成边界详见 [Web 报告](miaospeed-web-comparison.md)，不可直接推定此次线上响应。TikTok `gcp-tiktok`/`ttp` 是脚本提取文本，不是可信 ISO 地区码。
- `ExecScript` 用超时中断 goja；但不能把它当成所有底层网络操作均受严格时限约束的证明。源码中的本地 `netcat` 拨号和读取未显式使用 context 限制，需另做阻塞测试。服务端支持签名、白名单和可选 mTLS；不能把本地测试的弱 token、明文 WS 和临时嵌入材料用于生产。
- 本次仅提供被选脚本的输出及后端行为，不代表播放、账号登录或任何实际权益；license 和依赖许可需在复用前单独核对。

## 逐节点矩阵

每格 `node-checker / 注入脚本显示`；U=unlocked、R=restricted、?=unknown、E=network_error、S=skipped、O=observed。`†` 表示后端 vendor 身份未建立/不符，该行并非有效的逐节点代理解锁判定；EMPTY 为原结果空文本，N/A 并不等于封禁。索引对应 node-checker 的订阅解析顺序。

### v2rayfree

| 序号 | Youtube | Disney+ | OpenAI | Claude | Netflix |
|---:|---|---|---|---|---|
| 1† | U/N/A | R/N/A1 | U/N/A | ?/N/A | ?/N/A |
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
| 12† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 13† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 14† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 15† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 16† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |

| 序号 | Bilibili | Copilot | TikTok | Viu |
|---:|---|---|---|---|
| 1† | ?/N/A | U/N/A | ?/N/A | R/N/A |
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
| 12† | E/N/A | E/N/A | E/N/A | E/N/A |
| 13† | E/N/A | E/N/A | E/N/A | E/N/A |
| 14† | E/N/A | E/N/A | E/N/A | E/N/A |
| 15† | E/N/A | E/N/A | E/N/A | E/N/A |
| 16† | E/N/A | E/N/A | E/N/A | E/N/A |

### shaoyouvip

| 序号 | Youtube | Disney+ | OpenAI | Claude | Netflix |
|---:|---|---|---|---|---|
| 1 | R/送中(CN) | R/失败(IP阻止) | U/解锁(IT) | ?/解锁 🇮🇹 | ?/自制(IT) |
| 2† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 3† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 4 | U/解锁(US) | U/解锁(US) | U/解锁(US) | ?/解锁 🇺🇸 | U/解锁(US) |
| 5 | E/N/A | E/N/A1 | E/EMPTY | E/N/A | ?/N/A |
| 6 | E/N/A | E/N/A1 | E/EMPTY | E/N/A | ?/N/A |
| 7† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 8† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 9† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 10† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 11† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 12† | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |
| 13 | E/N/A | E/N/A1 | E/N/A | E/N/A | ?/N/A |

| 序号 | Bilibili | Copilot | TikTok | Viu |
|---:|---|---|---|---|
| 1 | ?/失败 | U/解锁(IT) | ?/解锁(gcp-tiktok) | R/解锁 |
| 2† | E/N/A | E/N/A | E/N/A | E/N/A |
| 3† | E/N/A | E/N/A | E/N/A | E/N/A |
| 4 | ?/失败 | U/解锁(US) | U/解锁(ttp) | R/解锁 |
| 5 | E/N/A | E/N/A | E/N/A | E/N/A |
| 6 | E/N/A | E/N/A | E/N/A | E/N/A |
| 7† | E/N/A | E/N/A | E/N/A | E/N/A |
| 8† | E/N/A | E/N/A | E/N/A | E/N/A |
| 9† | E/N/A | E/N/A | E/N/A | E/N/A |
| 10† | E/N/A | E/N/A | E/N/A | E/N/A |
| 11† | E/N/A | E/N/A | E/N/A | E/N/A |
| 12† | E/N/A | E/N/A | E/N/A | E/N/A |
| 13 | E/N/A | E/N/A | E/N/A | E/N/A |
