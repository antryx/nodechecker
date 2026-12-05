# lmc999/RegionRestrictionCheck 与 node-checker：双订阅实时对照

## 进度与范围

- 当前 **19/41 有订阅探针实测或适配实测数据**；不是 19 个项目都完整验收。Komari 未做完整 Agent/CLI 端到端测试，ProxyKit 的一份订阅仅部分匹配；BestSub、OpenAI-Checker、singbox-speedtest 等先前仅离线审查的项目仍需补测。本项目为筛选函数的实时适配实测，并非完整脚本执行。
- 上游 [lmc999/RegionRestrictionCheck `b6d4a6f9a87fc6eae6d3e62d0092ececcec8e844`](https://github.com/lmc999/RegionRestrictionCheck/tree/b6d4a6f9a87fc6eae6d3e62d0092ececcec8e844)，GitHub 标识 AGPL-3.0；复用需评估许可。不要与清单里另一个 `xykt/RegionRestrictionCheck` 混淆。
- [实时测试 Actions 47365916179](https://github.com/antryx/nodechecker/actions/runs/47365916179)，适配器提交 `ecc2b7e`；[脱敏 HTTP 证据 Actions 47367069973](https://github.com/antryx/nodechecker/actions/runs/47367069973)，证据代码 `6d02fb0`。两份订阅、双方均在本轮实际发送请求；并非上次结果重放。

## 方法及限制

- 两份固定订阅：v2rayfree 快照 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`，SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；shaoyouvip 快照 `adeb1549f09651d4e5e9343b6c150c33ca37b523`，SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`。
- node-checker 跑 42 项，关闭带宽、延迟、预检和节点级重试，开启 debug/crash-log，保留平台级默认超时和重试；对方从固定脚本提取 **16 个原函数**，只启动选定函数而不是运行主程序。节点按序号、名称、服务器对齐，未逐字段比较配置；两边先后测试，出口变化、指纹、超时与并发均可能造成差异。
- 用本项目解析器和 Mihomo 拨号层为每节点建立本地 CONNECT 代理，所有所选函数的 curl 强制使用该代理，禁止 HTTP 明文 URL、明文重定向和直连回退；`USE_IPV6=0` 选择上游的非 IPv6 分支，不证明节点出口实际为 IPv4。curl 限连接 6 秒、总计 15 秒、不重试（与原脚本默认最多 10 秒、重试 3 次等不同），函数级最长 50 秒，节点并发 4、单节点函数并发 4。正常状态由原函数输出并分类，失败状态保留不替换。
- 无法完整运行原脚本：主程序涉及远端内容下载执行、额外出口查询和其他未审查检测；例如 Netflix 函数包含预置会话标识，TVer 有创建用户请求，因此未执行。Disney+、YouTube 等其他函数也未纳入本轮；没有把未测项目算进矩阵。此范围不是全部媒体或 AI 平台，也不是上游完整默认流程。
- 每次 curl 跟踪先落临时私有文件，仅提取请求主机、退出码及 HTTP 状态后删除；上传的脱敏日志不包含响应体、请求头或查询参数。trace 中状态序列可能包含本地代理 CONNECT、重定向和目标响应，不能把第一项 200 自动当作目标成功。Actions 附件含节点信息与 node-checker 诊断，保留 7 天，访问需谨慎。
- curl 非零表示调用失败，但 `-f` 下 HTTP 4xx/5xx 也会返回非零，不能一概归为网络错误。表中的 `*` 表示至少一次 curl 非零，而不是对原因的判定。负例只能验证指定函数/路径，不能形式化证明全部潜在路径安全。

## 本次结果概览

| 订阅 | 节点匹配 | 原函数条数 | YES | NO | FAILED | OVERSEA_ONLY | YES/NO 且 curl 非零 |
|---|---:|---:|---:|---:|---:|---:|---:|
| v2rayfree | 16/16 | 256 | 46 | 81 | 129 | 0 | 20 |
| shaoyouvip | 13/13 | 208 | 20 | 23 | 164 | 1 | 23 |

这只是上游显示分类，不是解锁率：v2rayfree 的 20 条为 Gemini 5、Claude 5、Peacock 10；shaoyouvip 的 23 条为 Gemini 11、Claude 11、Peacock 1。所有节点适配器启动错误 0；无法把大量 FAILED 或非零 curl 换算为服务封禁。

## 关键判定与可复核证据

1. **Claude 假阳性**：原函数只比较 curl 的 `url_effective`，不检查退出码或 HTTP 状态。在本机及 Actions 的不可用代理负例中，curl exit 7 但函数输出 Yes。实测 v2rayfree 12–16 号、shaoyouvip 除 1、4 号外的 11 个节点均 curl 非零却打印 YES。剩余 11 和 2 个节点虽 curl 为 0，记录的序列为 CONNECT 200、目标 403，仍打印 YES；这不证明 Claude 登录或对话可用。
2. **Gemini 假阴性**：curl 出错时通常输出空字符串，而函数只把以 `curl` 开头的文本视为网络错误；空响应落入 No。本地及 Actions 不可用代理负例 exit 7 却输出 No；实际两订阅分别 5 和 11 个节点出现 NO 且 curl 非零。其余节点虽 target HTTP 200，也只因页面缺少特定标记打印 NO，不能单凭该字段判断可用性。
3. **ChatGPT 判定偏宽**：函数取 API 合规接口和 iOS 页面正文，只看是否含 `unsupported_country`、`VPN`，未检查 HTTP 状态。v2rayfree 1–11 号及 shaoyouvip 1、4 号，API HTTP 200、iOS HTTP 403，原函数均打印 YES；不是账户或 iOS 功能成功。本地合成测试中两个非空 `Access denied` HTML 也产生 YES，证明其仅靠关键词缺失可能误判；合成结果不代表服务真的返回了该正文。
4. **Peacock 文件路径影响本次实测**：原函数使用 `-o dev/null` 而非 `/dev/null`。本测试每函数使用独立临时工作目录且没有 `dev/`，v2rayfree 10 个节点和 shaoyouvip 4 号在接收目标响应时 curl exit 23（写文件失败），函数仍依据有效 URL/HTTP 码显示 NO 或 YES。工作目录不同可能有不同结果；这些状态被标 `*`，不能当可靠解锁判断。
5. **KKTV 与 Abema 响应结构**：本地离线合成 `{"error":"temporarily unavailable"}` 时，两函数因缺少国家字段输出 No；这说明异常正文也可能被误判为地区限制，不代表本次线上结果都是这种情况。

## 逐节点矩阵

每格 `node-checker / 原函数显示`：node-checker 的 U=解锁、R=受限、?=未知、E=网络错误、S=跳过；原函数 YES、NO、FAILED 等保留其文字类别，括号为原函数推测地区，`*` 表示该项至少一次 curl 非零。`*` 不表明是 HTTP 错误、写入错误还是网络错误，具体见证据。不同实现检测功能可能不等价，不可将 YES 视为实际播放或登录成功。

### v2rayfree

| 序号 | ChatGPT | Gemini | Claude | Prime Video |
|---:|:---:|:---:|:---:|:---:|
| 1 | U/YES | U/NO | ?/YES | ?/FAILED |
| 2 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 3 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 4 | U/YES | ?/NO | ?/YES | U/FAILED |
| 5 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 6 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 7 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 8 | U/YES | ?/NO | ?/YES | U/FAILED |
| 9 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 10 | U/YES | U/NO | ?/YES | U/YES(IT) |
| 11 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 12 | E/FAILED* | E/NO* | E/YES* | S/FAILED* |
| 13 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 14 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 15 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 16 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |

| 序号 | Viu.com | Dazn | Bilibili HKMCTW | Abema |
|---:|:---:|:---:|:---:|:---:|
| 1 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 2 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 3 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 4 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 5 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 6 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 7 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 8 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 9 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 10 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 11 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 12 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 13 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 14 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 15 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 16 | E/FAILED* | E/FAILED* | S/FAILED* | E/FAILED* |

| 序号 | Hami Video | 4GTV | KKTV | Paramount+ |
|---:|:---:|:---:|:---:|:---:|
| 1 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 2 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 3 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 4 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 5 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 6 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 7 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 8 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 9 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 10 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 11 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 12 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 13 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 14 | E/FAILED* | E/FAILED* | S/FAILED* | E/FAILED* |
| 15 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 16 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |

| 序号 | Peacock | Hotstar | U-NEXT | LineTV |
|---:|:---:|:---:|:---:|:---:|
| 1 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 2 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 3 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 4 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 5 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 6 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 7 | ?/FAILED* | U/FAILED | U/FAILED | ?/FAILED |
| 8 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 9 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 10 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 11 | ?/NO* | U/FAILED | U/FAILED | ?/FAILED |
| 12 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 13 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 14 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 15 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 16 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |

### shaoyouvip

| 序号 | ChatGPT | Gemini | Claude | Prime Video |
|---:|:---:|:---:|:---:|:---:|
| 1 | U/YES | ?/NO | ?/YES | U/YES(IT) |
| 2 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 3 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 4 | U/YES | ?/NO | ?/YES | ?/YES(US) |
| 5 | U/FAILED* | R/NO* | ?/YES* | U/FAILED* |
| 6 | U/FAILED* | U/NO* | ?/YES* | U/FAILED* |
| 7 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 8 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 9 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 10 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 11 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 12 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |
| 13 | E/FAILED* | E/NO* | E/YES* | E/FAILED* |

| 序号 | Viu.com | Dazn | Bilibili HKMCTW | Abema |
|---:|:---:|:---:|:---:|:---:|
| 1 | R/NO | ?/FAILED | ?/NO | ?/NO |
| 2 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 3 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 4 | R/NO | ?/FAILED | ?/NO | ?/OVERSEA_ONLY(US) |
| 5 | R/FAILED* | ?/FAILED* | ?/FAILED* | ?/FAILED* |
| 6 | R/FAILED* | ?/FAILED* | ?/FAILED* | ?/FAILED* |
| 7 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 8 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 9 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 10 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 11 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 12 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 13 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |

| 序号 | Hami Video | 4GTV | KKTV | Paramount+ |
|---:|:---:|:---:|:---:|:---:|
| 1 | E/FAILED* | ?/NO | R/NO | U/YES(IT) |
| 2 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 3 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 4 | E/FAILED* | ?/NO | R/NO | U/YES(US) |
| 5 | E/FAILED* | ?/FAILED* | R/FAILED* | ?/FAILED* |
| 6 | E/FAILED* | ?/FAILED* | R/FAILED* | ?/FAILED* |
| 7 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 8 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 9 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 10 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 11 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 12 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 13 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |

| 序号 | Peacock | Hotstar | U-NEXT | LineTV |
|---:|:---:|:---:|:---:|:---:|
| 1 | ?/FAILED* | U/FAILED | U/FAILED | ?/FAILED |
| 2 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 3 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 4 | U/YES* | U/NO | U/FAILED | ?/FAILED |
| 5 | ?/FAILED* | U/FAILED* | U/FAILED* | ?/FAILED* |
| 6 | ?/FAILED* | U/FAILED* | U/FAILED* | ?/FAILED* |
| 7 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 8 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 9 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 10 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 11 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 12 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |
| 13 | E/FAILED* | E/FAILED* | E/FAILED* | E/FAILED* |

## 可借鉴与建议

- 分别保留 HTTP 状态、curl 退出码、有效 URL 和判定证据；网络失败、代理失败、页面结构改变、风控拒绝与地区限制不应压成同一个布尔值。
- OpenAI 和 Claude 不应仅因未匹配拒绝关键字或 URL 未跳转就判解锁；先验证传输和 HTTP 状态，再区分网页、APP、API 和账户功能。
- 为地区字段缺失、403 非空页面、空响应和无法写输出文件增加模拟边界测试。将通用边界当成单次实测的解释前，还需对原始请求证据逐项核验。
- 完整脚本、未测平台、真实 IPv6 和用户环境下 CLI 行为仍待验证；该报告不构成全仓安全审计。
