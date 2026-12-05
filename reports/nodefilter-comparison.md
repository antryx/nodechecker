# node-filter 与 node-checker：5 项解锁对照

## 进度与范围

- **已形成对照或审查结果 13/41**；其中 **12/41 做过订阅实测对照**（ProxyKit 的一条订阅仅部分节点匹配），BestSub 为离线审查。此前另有 3 项仅初筛或源码查看，不计入该处理进度；并非清单前 13 项全部完成。
- [双订阅实测、脱敏诊断](https://github.com/antryx/nodechecker/actions/runs/47339657285)、[HTTP 状态汇总](https://github.com/antryx/nodechecker/actions/runs/47340603334)、[合成响应边界测试](https://github.com/antryx/nodechecker/actions/runs/47339657291)；上游固定提交 [`a9a8a0a960f3277e133f97ec414244f7e636677b`](https://github.com/chrysoljq/node-filter/tree/a9a8a0a960f3277e133f97ec414244f7e636677b)，本项目实测提交 `213f25d`。对方 README 声明 MIT，但此固定版本未发现单独的 LICENSE 文件；复制代码前应确认授权文本及适用范围。
- 上游默认把解锁检查连接到节点延迟测试、获取出口 IP 和筛选流程；按既定不测延迟、带宽及 IP 信息的范围，本次**绕开这些流程、订阅解析、去重、机房识别和 Worker**，直接调用未经修改的 `check_unlock`，执行配置中 5 项：ChatGPT、Claude、Gemini、Copilot、YouTube。不是完整 CLI 的筛选结果。
- 两边使用同一固定快照和本项目解析器；上游原函数的 SOCKS5h 请求由包装器替换为逐节点 HTTP CONNECT 桥，每次 GET 使用独立 Requests session，禁用环境代理，保留 TLS 验证及跟随重定向。桥只接受 CONNECT，不支持明文 HTTP 重定向，也没有设计直连回退。失效代理冒烟中 5 项全 false，仅验证该情景，不能证明所有路径防泄漏。
- 上游每节点 5 项**串行**、节点并发 4，每请求超时 10 秒（连接/读取超时，不是总耗时上限），使用浏览器 UA、GET、无登录凭据。本项目启用 42 个媒体/AI 项、关闭测速、延迟、预检和节点级重试，保留默认平台级超时与重试。两边先后执行，探针、超时、并发和出口可能变化；只按索引、名称与服务器同源匹配，未核对完整配置或实际出口。
- 本项目使用 debug/内核日志（每节点最多 5000 行，并发时可能混入其他节点）。对方的 debug 原会输出异常信息；适配器不保存原始异常或响应正文，只记录方法、原目标主机、最终 HTTP 状态/错误与逐项布尔值，不记录路径、查询、Cookie 或请求头。诊断附件可能包含公开节点信息，保留两天；依赖版本见附件。

## 阅读说明

- 每格为 `node-checker / node-filter`：本项目 `U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`–` 缺项；对方 `T` true、`F` false。对方 F 混合了网络/超时、风控和标记不符，不能一律当作地区封禁；T 不代表账号可登录、模型能调用或视频可播放。
- ChatGPT 比较的是本项目 `chatgpt_ios`，但上游 UA 和判定仍不相同；Claude 是 trace 国家名单对比本项目网页检测；Copilot 上游只看主页、本项目还有 API；YouTube 上游只看普通首页 HTTP 200，而本项目检测的含义不同，尤其不能将首页结果当作 Premium 解锁。

## 主要发现

1. **ChatGPT 的 403 也能判 true。** v2rayfree 11 个、shaoyouvip 2 个节点，上游 true、本项目 iOS U；HTTP 汇总中 iOS 端点分别有 11、2 个 403。上游只看正文含 `request is not allowed` 且不含 `disallowed isp`，未验证 HTTP 状态；合成测试确认 HTTP 403 可命中该规则。403 本身不证明具体原因，也不证明本项目 U 一定正确。
2. **YouTube 首页不是 Premium。** v2rayfree 9 项、shaoyouvip 1 项本项目 R/上游 T，上游只要求普通 YouTube 首页 HTTP 200。HTTP 200 可作为页面连通线索，但不能说明 Premium 或地区受限视频可用；合成挑战页也会命中该规则。
3. **Claude 静态名单与字段校验不足。** v2rayfree 11 项、shaoyouvip 2 项本项目未知/上游 T；上游只解析 trace 的 `loc=` 并排除静态名单，不测试网页登录。合成测试确认 HTTP 500 的空 loc、无效 loc 也可能判 true；这只是已验证的边界，不能推断真实测试返回了非法地区。
4. **Gemini 标记依赖与 HTTP 状态缺失。** v2rayfree 的 16 条和 shaoyouvip 的 13 条均为 F；其中 v2rayfree 有 2 项、shaoyouvip 有 1 项本项目 U/F。上游仅寻找两个特定页面字符串，不要求 2xx；合成 403 页面含该标记也会 true。标记缺失或网络变化不等于服务封禁。
5. **Copilot 的主页 200 不能证明完整服务。** v2rayfree 11 项、shaoyouvip 2 项为本项目 U/上游 T；对方只看主页状态，本项目还看另一 API；即便结果相同也不是同等证据。shaoyouvip 第 5、6 节点上游全部 F，而本项目部分为 U/R，可能是时间或节点状态变化，不能归因某项算法。

## 完整矩阵

### v2rayfree

- 快照提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`；身份匹配 16/16，适配器错误 0，两边退出码 0/0。
- 上游 80 条：true 44、false 36。

| 序号 | ChatGPT iOS | Claude | Gemini | Copilot | YouTube 首页 |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/T | ?/T | U/F | U/T | U/T |
| 2 | U/T | ?/T | ?/F | U/T | R/T |
| 3 | U/T | ?/T | ?/F | U/T | R/T |
| 4 | U/T | ?/T | ?/F | U/T | R/T |
| 5 | U/T | ?/T | ?/F | U/T | R/T |
| 6 | U/T | ?/T | ?/F | U/T | R/T |
| 7 | U/T | ?/T | R/F | U/T | R/T |
| 8 | U/T | ?/T | ?/F | U/T | R/T |
| 9 | U/T | ?/T | ?/F | U/T | R/T |
| 10 | U/T | ?/T | U/F | U/T | U/T |
| 11 | U/T | ?/T | ?/F | U/T | R/T |
| 12 | E/F | E/F | E/F | E/F | E/F |
| 13 | E/F | E/F | E/F | E/F | E/F |
| 14 | E/F | E/F | E/F | E/F | E/F |
| 15 | E/F | E/F | E/F | E/F | E/F |
| 16 | E/F | E/F | E/F | E/F | E/F |

### shaoyouvip

- 快照提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`；身份匹配 13/13，适配器错误 0，两边退出码 0/0。
- 上游 65 条：true 8、false 57。

| 序号 | ChatGPT iOS | Claude | Gemini | Copilot | YouTube 首页 |
|---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/T | ?/T | R/F | U/T | R/T |
| 2 | E/F | E/F | E/F | E/F | E/F |
| 3 | E/F | E/F | E/F | E/F | E/F |
| 4 | U/T | ?/T | ?/F | U/T | U/T |
| 5 | U/F | ?/F | R/F | U/F | U/F |
| 6 | U/F | ?/F | U/F | U/F | U/F |
| 7 | E/F | E/F | E/F | E/F | E/F |
| 8 | E/F | E/F | E/F | E/F | E/F |
| 9 | E/F | E/F | E/F | E/F | E/F |
| 10 | E/F | E/F | E/F | E/F | E/F |
| 11 | E/F | E/F | E/F | E/F | E/F |
| 12 | E/F | E/F | E/F | E/F | E/F |
| 13 | E/F | E/F | E/F | E/F | E/F |

## 建议

- 先验证 HTTP 状态、响应来源和结构，再判断服务特定证据；将网络故障、风控、缺失标记、明确地区限制及可用状态分开表示。
- 将首页可达、匿名 API 鉴权边界、账号权限和播放能力分层，不要用普通主页 200 证明会员或模型可用。地区码应验证和规范化，静态名单须标注来源及更新时效。
- 对需要解析正文的检测保留脱敏的证据类别、状态和错误类别，而不是只导出布尔值；不要把未经证实的国家或请求异常直接过滤为不可用。

结论只适用于固定版本、上述适配方式和这次运行窗口，不构成整个项目的逐行审计。
