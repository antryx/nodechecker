# 29 个 GitHub 项目逐项分析：对 node-checker 的借鉴建议

日期：2026-11-30。基线：node-checker v1.4.3，分支 `arena/7eef9b16-nodechecker`（`8901572`）。

## 方法与边界

对 29 个仓库读取 GitHub 元数据、默认分支文件树、README 和下列链接指向的关键文件。链接固定到读取时的默认分支 commit；重点代码是抽样阅读，并非逐字节安全审计。未运行、压测这些第三方项目，也未独立验证 README 的性能及准确率声明。服务页面与订阅网络会变化。优先级是对当前项目的工程价值，不代表整体项目质量。

本项目目前已有 Mihomo 拨号、按源 CSV、1:1 保序、延迟/P95、限流测速、42 个可选媒体/AI 检测、IP 质量标签与错误状态；建议以补证据和可靠性为主，不重复堆功能。原订阅链接不会写入本报告。

## 一、逐项分析

### 1. [KaWaIDeSuNe/NekoSpeed](https://github.com/KaWaIDeSuNe/NekoSpeed) — 高
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/KaWaIDeSuNe/NekoSpeed/blob/6c59f3d19ae0742d5a26e7c419548a2a3f8deb67/internal/tester/speed.go#L23-L87)、[关键文件二](https://github.com/KaWaIDeSuNe/NekoSpeed/blob/6c59f3d19ae0742d5a26e7c419548a2a3f8deb67/internal/unlock/media.go#L78-L104)。
- **做什么：** 测速、流媒体/AI、入口与出口拓扑，支持 JSON、图片和 Web。测速按时间窗口采样、记录每秒曲线；另提及 DDNS 多 IP 预检。
- **值得借鉴：** 可选速度时间序列、入口/出口分列，以及有流量预算的预检。必须经代理实测最终握手；TCP 预检成功不是节点可用。
- **边界/风险：** Netflix 将缺少 Oh no! 当作成功且推断仅自制，挑战页/页面变化可能误判；不能照搬。

### 2. [ccc6yj/nodescope](https://github.com/ccc6yj/nodescope) — 高
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/ccc6yj/nodescope/blob/a57a3407239c88030aa88a524d47da88110ed802/nodescope/tester.py)、[关键文件二](https://github.com/ccc6yj/nodescope/blob/a57a3407239c88030aa88a524d47da88110ed802/README.md)。
- **做什么：** 按入口 TCP、经节点 HTTP、速度、出口/IP、解锁分阶段展示；README 描述 HTML/JSON、流量上限、测速并发与瓶颈标记。
- **值得借鉴：** 增加入口 TCP 与代理 HTTPS 两种命名明确的指标、离线可排序报告；引入带宽瓶颈“可能”提示。
- **边界/风险：** 不要把入口 TCP 成功当作代理成功；IP 质量标签和瓶颈推断均为启发式。

### 3. [moshuiNW/clash-nodepilot](https://github.com/moshuiNW/clash-nodepilot) — 高
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/moshuiNW/clash-nodepilot/blob/2bcb0afbcabaad9b3c05e0f329bb78146985607b/src/core/unlock.mjs#L1-L80)、[关键文件二](https://github.com/moshuiNW/clash-nodepilot/blob/2bcb0afbcabaad9b3c05e0f329bb78146985607b/src/core/engine.mjs)。
- **做什么：** 本地 Web、可排序筛选、Mihomo 内核校验；解锁检查同时使用状态码、正文和重定向。
- **值得借鉴：** 可借鉴状态证据分类和安全取消、失败时保护旧输出；如果做 UI，先本机绑定和安全默认值。
- **边界/风险：** 源码仍用硬编码地区名单；国家代码或 HTTP 状态不等于可登录、可播放。

### 4. [Au1rxx/proxykit](https://github.com/Au1rxx/proxykit) — 高
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/Au1rxx/proxykit/blob/ec7eeb934865e75634c6678d11e4ece2288ce411/internal/server/guard.go#L32-L130)、[关键文件二](https://github.com/Au1rxx/proxykit/blob/ec7eeb934865e75634c6678d11e4ece2288ce411/cmd/proxykit/unlock.go#L143-L178)。
- **做什么：** Go 工具将转换、探测、解锁矩阵分开；服务端 guard 包含授权、并发限制和私网地址过滤。
- **值得借鉴：** 若未来加 Web API，参考令牌鉴权、并发与地址控制；CLI 则可输出节点×平台矩阵。
- **边界/风险：** 项目处于 alpha，部分功能依赖 sing-box；过滤必须防 DNS 重绑定和重定向，不能只检查初始字面 IP。

### 5. [shenguanqing/unlock-checker](https://github.com/shenguanqing/unlock-checker) — 中
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/shenguanqing/unlock-checker/blob/c964d8dfcc8316159200b52c3f3e18e2b832c864/src/checks/chatgpt.js#L37-L86)、[关键文件二](https://github.com/shenguanqing/unlock-checker/blob/c964d8dfcc8316159200b52c3f3e18e2b832c864/src/checks/netflix.js#L41-L100)。
- **做什么：** 按服务拆文件；ChatGPT Web/iOS 保留独立结果；Netflix 使用 fast.com 与影片页多阶段检测。
- **值得借鉴：** 统一共享地区证据，但继续分别显示 Web/安卓/iOS 状态和证据，避免一端成功掩盖其他端。
- **边界/风险：** 其 Web 未匹配 unsupported_country 就判 Yes，Netflix CDN 成功或 404 推断片库/默认 US 均可能误判；不能直接采用。

### 6. [Peters-Pans/streamprobe](https://github.com/Peters-Pans/streamprobe) — 中
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/Peters-Pans/streamprobe/blob/ea79a0531ce88ba33c84ef222aeb6fd7a44196c6/checkers/openai.go#L10-L70)、[关键文件二](https://github.com/Peters-Pans/streamprobe/blob/ea79a0531ce88ba33c84ef222aeb6fd7a44196c6/cmd/netflix.go)。
- **做什么：** 按 Web、iOS、API 列出状态，并支持 JSON 和代理。
- **值得借鉴：** 把平台服务拆成可观察的子端点，暴露错误与测试时间。
- **边界/风险：** 该代码按端点状态码推断可用，API 的 401 可能是未认证而非锁区；只可借鉴拆分方式。

### 7. [beck-8/subs-check](https://github.com/beck-8/subs-check) — 中
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/beck-8/subs-check/blob/3c320fd58aff5235e16218c050ec5b8ce587e233/check/check.go)、[关键文件二](https://github.com/beck-8/subs-check/blob/3c320fd58aff5235e16218c050ec5b8ce587e233/check/platform/openai.go)。
- **做什么：** 订阅合并、测活、测速、媒体检查与导出，配有流水线及代理 DNS、watchdog 测试。
- **值得借鉴：** 对照其阶段化设计和代理连接资源清理测试，为本项目补超时、取消与连接泄漏回归。
- **边界/风险：** 它更偏订阅管理且有过滤/去重；本项目必须默认保留 1:1 与原顺序。

### 8. [55gY/subs-check](https://github.com/55gY/subs-check) — 中
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/55gY/subs-check/blob/4853fef640ed9dc8d9af3d1ec4b9f82006e0aa7a/checker/pipeline.go#L69-L143)、[关键文件二](https://github.com/55gY/subs-check/blob/4853fef640ed9dc8d9af3d1ec4b9f82006e0aa7a/checker/delay.go#L22-L85)。
- **做什么：** beck-8 分支，定义分阶段超时预算、分批处理与预热延迟。
- **值得借鉴：** 按活跃节点/测速并发估算上限，用单独队列隔离测速；保留冷启动 TTFB 和热连接采样两个指标。
- **边界/风险：** 其 DelayTest 不检查响应状态，不能把任意 HTTP 响应当成功；动态预算仍需上下限和取消测试。

### 9. [WhiteDNS/subs-check](https://github.com/WhiteDNS/subs-check) — 中
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/WhiteDNS/subs-check/blob/8c24688052a142aac6b427cb2b9aa92b09018e2a/check/platform/dnsleak.go#L32-L92)、[关键文件二](https://github.com/WhiteDNS/subs-check/blob/8c24688052a142aac6b427cb2b9aa92b09018e2a/check/cloudflare_filter.go#L63-L83)。
- **做什么：** beck-8 分支，增加 DNS 泄漏检查及 Cloudflare 前置节点识别。
- **值得借鉴：** 可作为可选诊断研究 DNS 解析路径、网络出口和节点前置标记。
- **边界/风险：** 需要第三方服务和真实 DNS 参与；“DNS 与出口不同”不必然是泄漏，且不能在默认测试中无提示发送数据。

### 10. [gaochengjun/subs-check](https://github.com/gaochengjun/subs-check) — 低
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/gaochengjun/subs-check/blob/445829f823f23a08f3f4e14f09256d9833691112/check/platfrom/netflix.go#L1-L23)、[关键文件二](https://github.com/gaochengjun/subs-check/blob/445829f823f23a08f3f4e14f09256d9833691112/README.md)。
- **做什么：** 较早的 beck-8 分支，检测流程和订阅转换可作历史对照。
- **值得借鉴：** 仅参考早期组织方式与兼容性需求，不建议作为新检测逻辑依据。
- **边界/风险：** Netflix 仅用单标题状态码推断，且代码较旧；本项目现有多证据路径更谨慎。

### 11. [sinspired/subs-check](https://github.com/sinspired/subs-check) — 中
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/sinspired/subs-check/blob/8055505bf95631bf4dc6beabaa4956567b1c7f4e/check/decay.go)、[关键文件二](https://github.com/sinspired/subs-check/blob/8055505bf95631bf4dc6beabaa4956567b1c7f4e/check/platform/speed_urls.go)。
- **做什么：** beck-8 分支，README 描述高并发流水线、历史结果和动态测速；源码列出多套衰减函数与备用测速地址。
- **值得借鉴：** 研究限流/分阶段背压、动态测速预算、历史比较，并用真实基准决定是否引入。
- **边界/风险：** 仓库已归档；大并发和海量节点是作者描述，不等于本项目实测，不能默认乱序或过滤。

### 12. [chrysoljq/node-filter](https://github.com/chrysoljq/node-filter) — 中
**许可标识：** GitHub 未识别；**证据：** [关键文件一](https://github.com/chrysoljq/node-filter/blob/a9a8a0a960f3277e133f97ec414244f7e636677b/filter/unlock.py#L49-L80)、[关键文件二](https://github.com/chrysoljq/node-filter/blob/a9a8a0a960f3277e133f97ec414244f7e636677b/README.md)。
- **做什么：** 区分入口 IP 快速筛查与经代理的出口 IP 检查，再按 ASN、IP 信息筛选。
- **值得借鉴：** 在报告中明确入口/出口地址和证据来源，筛选作为独立可选导出。
- **边界/风险：** 该源码将网络异常视为未解锁，不能照搬；入口 IP 不等于出口。README 写 MIT，GitHub 未识别独立 LICENSE，应核验授权。

### 13. [PauperZ/SSRSpeedN](https://github.com/PauperZ/SSRSpeedN) — 低
**许可标识：** GPL-3.0；**证据：** [关键文件一](https://github.com/PauperZ/SSRSpeedN/blob/d6ed32b3163739af0914ad970b22f25e9782f041/main.py)、[关键文件二](https://github.com/PauperZ/SSRSpeedN/blob/d6ed32b3163739af0914ad970b22f25e9782f041/README.md)。
- **做什么：** 传统代理测速与图表工具，包含多内核启动和展示思路。
- **值得借鉴：** 可参考测速图片的密度、排序和中文展示；不需要更换当前 Mihomo 拨号方案。
- **边界/风险：** 老项目及捆绑第三方客户端/二进制的维护成本高，应重新审视依赖、许可证和安全性。

### 14. [LeilaoMi/AutoMergePublicNodes-Optimized](https://github.com/LeilaoMi/AutoMergePublicNodes-Optimized) — 高
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/LeilaoMi/AutoMergePublicNodes-Optimized/blob/f2e7e0fee1826fadcffc411c8dae96236a96c982/core/scoring.py#L16-L51)、[关键文件二](https://github.com/LeilaoMi/AutoMergePublicNodes-Optimized/blob/f2e7e0fee1826fadcffc411c8dae96236a96c982/core/tester.py#L31-L76)。
- **做什么：** 通过多层探测生成验证订阅，并按延迟、抖动、速度、历史等做可配置评分。
- **值得借鉴：** 可选单独评分/筛选视图，展示每个分项、权重和缺失值；原始 1:1 CSV 不变。
- **边界/风险：** 公共代理聚合用途与私有订阅不同，不可默认采集、上传或删除节点；评分不是事实，历史样本须满足最小数量。

### 15. [Paimonhub/Nodpai](https://github.com/Paimonhub/Nodpai) — 低
**许可标识：** GitHub 未识别；**证据：** [关键文件一](https://github.com/Paimonhub/Nodpai/blob/0fa0e4554e0e8fb9256ca6b146834be353400ac7/docs/unlock-stream.md)、[关键文件二](https://github.com/Paimonhub/Nodpai/blob/0fa0e4554e0e8fb9256ca6b146834be353400ac7/docs/multi-isp.md)。
- **做什么：** 公开订阅展示与按运营商/解锁进行标注、筛选的文档；所查看仓库未提供检测实现。
- **值得借鉴：** 借鉴“仅标注”和“筛选”两个显式模式及标签命名。
- **边界/风险：** 不能从文档确认实际检测算法、准确度和实现；不应抓取或默认混入公开节点。

### 16. [dy0422/ipcheck-plus](https://github.com/dy0422/ipcheck-plus) — 中
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/dy0422/ipcheck-plus/blob/a4cddbb57103c1e948bf281fd15c73af1fc04334/ipcheck-plus.sh#L1-L40)、[关键文件二](https://github.com/dy0422/ipcheck-plus/blob/a4cddbb57103c1e948bf281fd15c73af1fc04334/README.md)。
- **做什么：** 面向 VPS/代理出口，支持 IPv4/IPv6、HTTP/SOCKS 代理、JSON/HTML、域名解析与路由展示。
- **值得借鉴：** 增加可选结构化导出，区分 IPv4/IPv6 的测试路径、域名解析与落地信息。
- **边界/风险：** 本项目是逐代理拨号，双栈必须保证结果经同一个节点而不是直连机器；脚本结论不可直接套用。

### 17. [adsorgcn/vpscheck](https://github.com/adsorgcn/vpscheck) — 低
**许可标识：** GitHub 未识别；**证据：** [关键文件一](https://github.com/adsorgcn/vpscheck/blob/d75f91b5d285db1f2bcfa4e7fba542b5715b8d7f/vpscheck.sh)、[关键文件二](https://github.com/adsorgcn/vpscheck/blob/d75f91b5d285db1f2bcfa4e7fba542b5715b8d7f/README.md)。
- **做什么：** 服务器综合体检，README 提到回程、测速、历史比较和媒体检查。
- **值得借鉴：** 产品层面可参考历史变化与失败趋势；服务器回程与代理节点不同，优先级低。
- **边界/风险：** README 徽章写 MIT，但协议段写版权归作者且要求转载注明出处，且未识别独立 LICENSE；授权需确认。

### 18. [xykt/IPQuality](https://github.com/xykt/IPQuality) — 中
**许可标识：** AGPL-3.0；**证据：** [关键文件一](https://github.com/xykt/IPQuality/blob/625a7750e34ab10f5f70c9f806e654f6d066ad9a/ip.sh)、[关键文件二](https://github.com/xykt/IPQuality/blob/625a7750e34ab10f5f70c9f806e654f6d066ad9a/README.md)。
- **做什么：** 多数据库 IP 风险、DNSBL、双栈和 JSON 输出。
- **值得借鉴：** 可选展示多个供应商的独立证据与各自时间，不把某一家评分叫作绝对纯净度。
- **边界/风险：** AGPL-3.0；不引入其代码或数据前先确认合规，第三方查询有隐私、限额、费用与数据库更新风险。

### 19. [Genuifx/NetPulse](https://github.com/Genuifx/NetPulse) — 高
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/Genuifx/NetPulse/blob/da780b9cb17d4c50c6816dcc67699510998da8af/netpulse.py#L1-L21)、[关键文件二](https://github.com/Genuifx/NetPulse/blob/da780b9cb17d4c50c6816dcc67699510998da8af/test_native.py#L27-L104)。
- **做什么：** 统一 ok/negative/unknown/error/skipped、值与证据/耗时；有冲突、超时和缺失数据测试。
- **值得借鉴：** 扩展 unlock.Result 为明确状态、证据来源、错误类型、耗时，并提供 JSON；逐项测试未知/冲突。
- **边界/风险：** 该项目的“原生 IP”也是 ASN 注册地和地理归属启发式，不等于 IP 不广播或物理位置，须如实标注。

### 20. [gsvps/GSNode](https://github.com/gsvps/GSNode) — 中
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/gsvps/GSNode/blob/e3bd913bbd9d77d4f020cce91b6096639a232290/GSProbe/internal/probe/ipquality_aggregate.go#L27-L103)、[关键文件二](https://github.com/gsvps/GSNode/blob/e3bd913bbd9d77d4f020cce91b6096639a232290/GSProbe/internal/probe/media_unlock.go)。
- **做什么：** 服务器探针整合多家 IP 数据源，支持模块化检测与报告。
- **值得借鉴：** 借鉴数据源记录、单项失败隔离；若涉及上报，必须默认关闭并明确征得同意。
- **边界/风险：** 源码包含明文 HTTP 的 ip-api 请求；不能把不同来源混成高可信统一事实，也不能默认上传结果。

### 21. [justmysocks-guide/jms-speedtest](https://github.com/justmysocks-guide/jms-speedtest) — 低
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/justmysocks-guide/jms-speedtest/blob/92155fa4a148c33fc4e8595483622b794d2764a3/check.py#L69-L106)、[关键文件二](https://github.com/justmysocks-guide/jms-speedtest/blob/92155fa4a148c33fc4e8595483622b794d2764a3/README.md)。
- **做什么：** 面向特定供应商，多目标连接时间和 AI 可达性；脚本有 3 次采样。
- **值得借鉴：** 在诊断模式提供多个目标、展示目标及样本数，不把单个 204 代表所有服务。
- **边界/风险：** 这是针对指定站点的经验脚本；三次均值不是可靠 P95，AI 页面响应也不证明可使用。

### 22. [sunnyrose1302/vps-streaming-media-unlock-test-script](https://github.com/sunnyrose1302/vps-streaming-media-unlock-test-script) — 低
**许可标识：** AGPL-3.0；**证据：** [关键文件一](https://github.com/sunnyrose1302/vps-streaming-media-unlock-test-script/blob/759874e79b8b7db2fde67b0f5d3628a9b36a3f7b/check.sh)、[关键文件二](https://github.com/sunnyrose1302/vps-streaming-media-unlock-test-script/blob/759874e79b8b7db2fde67b0f5d3628a9b36a3f7b/README.md)。
- **做什么：** 较早的 Shell 流媒体检测合集，逐平台维护请求规则和历史参考数据。
- **值得借鉴：** 适合盘点仍缺的地区性服务，再以官方行为和本地模拟测试重写检测。
- **边界/风险：** 最后推送时间较早，包含预编译 Hulu 文件；旧特征可能失效，避免直接执行远程脚本或引入二进制。

### 23. [HsukqiLee/MediaUnlockTest](https://github.com/HsukqiLee/MediaUnlockTest) — 中
**许可标识：** GitHub 未识别；**证据：** [关键文件一](https://github.com/HsukqiLee/MediaUnlockTest/blob/dc6c6e6cc490315824d485c668f059535e97ea94/pkg/providers/Netflix.go#L10-L60)、[关键文件二](https://github.com/HsukqiLee/MediaUnlockTest/blob/dc6c6e6cc490315824d485c668f059535e97ea94/pkg/providers/ChatGPT.go#L17-L45)。
- **做什么：** Go 服务检测器与监控体系，区分网络、受限和不可用，适合平台清单与测试接口对照。
- **值得借鉴：** 研究统一检测结果接口、按服务分层及监控输出；逐平台建立响应 fixture。
- **边界/风险：** 其 Netflix 使用两个老影片、404 推断 Originals Only、无 Location 默认 US；ChatGPT 依赖静态名单；这些均不应照搬。未发现明确的仓库 LICENSE 文件。

### 24. [nkeonkeo/MediaUnlockTest](https://github.com/nkeonkeo/MediaUnlockTest) — 低
**许可标识：** GitHub 未识别；**证据：** [关键文件一](https://github.com/nkeonkeo/MediaUnlockTest/blob/3b9399c4292ca3709615303a5c32f717e3086d50/netflix.go)、[关键文件二](https://github.com/nkeonkeo/MediaUnlockTest/blob/3b9399c4292ca3709615303a5c32f717e3086d50/ChatGPT.go)。
- **做什么：** Go 版流媒体检测的早期项目，按平台分文件；HsukqiLee 项目 README 说明其基于本项目二次开发。
- **值得借鉴：** 用于溯源和查找更多平台候选，不需要重复移植其旧检查。
- **边界/风险：** 最近推送较早、未发现独立 LICENSE，且服务协议随时间变化；先核授权和实测证据。

### 25. [xykt/RegionRestrictionCheck](https://github.com/xykt/RegionRestrictionCheck) — 中
**许可标识：** AGPL-3.0；**证据：** [关键文件一](https://github.com/xykt/RegionRestrictionCheck/blob/37792f7bf738f02f8673598483e1e2ebe4c72d7c/check.sh)、[关键文件二](https://github.com/xykt/RegionRestrictionCheck/blob/37792f7bf738f02f8673598483e1e2ebe4c72d7c/README.md)。
- **做什么：** 流媒体与地区限制 Shell 脚本，覆盖大量服务，包含 DNS 与地区辅助检查。
- **值得借鉴：** 做平台覆盖清单和未知状态样例库，优先解决现有误判而不是盲目增加平台。
- **边界/风险：** fork 自 lmc999，AGPL-3.0；Shell 和历史脚本可能共享来源，不能当成独立验证来源。

### 26. [livingfree2023/Komari-Plugin-UnlockTest](https://github.com/livingfree2023/Komari-Plugin-UnlockTest) — 中
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/livingfree2023/Komari-Plugin-UnlockTest/blob/8b4af6172376229d5fab46ed67bbfd2c656df455/plugin/lib/parser.js#L91-L100)、[关键文件二](https://github.com/livingfree2023/Komari-Plugin-UnlockTest/blob/8b4af6172376229d5fab46ed67bbfd2c656df455/plugin/lib/probe.js#L187-L260)。
- **做什么：** Komari 的远程任务与解锁矩阵，解析器有 UNKNOWN 状态和原始信息；支持双栈矩阵和任务恢复。
- **值得借鉴：** 借鉴结果矩阵、节点定向复检、任务幂等和历史视图。
- **边界/风险：** 它依赖 Komari 和上游脚本输出；不要为本地 Windows CLI 引入远程执行或网页抓取依赖。

### 27. [sinoser/ProxyChecker](https://github.com/sinoser/ProxyChecker) — 中
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/sinoser/ProxyChecker/blob/d3f95642172c23470bea938cfcdcc118a2571ac5/proxy_check.py#L128-L200)、[关键文件二](https://github.com/sinoser/ProxyChecker/blob/d3f95642172c23470bea938cfcdcc118a2571ac5/README.md)。
- **做什么：** 公共代理健康管理，结果类型拆分错误、IP 信息、检测轮次；有 IP 信息 TTL 缓存。
- **值得借鉴：** 重复出口可用有限 TTL 缓存低敏 IP 信息、设置并发和定向复检，明确检测机器位置。
- **边界/风险：** AI 登录/注册不应凭 HTTP 成功推断；避免无意扫描第三方并限制缓存隐私及过期时间。

### 28. [zeroner37/VPNCheck](https://github.com/zeroner37/VPNCheck) — 中
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/zeroner37/VPNCheck/blob/2844a289f54de2987e74b76d03032041346a87e9/vpncheck.py#L183-L214)、[关键文件二](https://github.com/zeroner37/VPNCheck/blob/2844a289f54de2987e74b76d03032041346a87e9/tests/test_core.py)。
- **做什么：** Windows AI 链路监测，滑动窗口统计延迟/失败并区分多个目标。
- **值得借鉴：** 为 AI 服务提供可选多目标稳定性采样，展示失败比例与样本数，保留 Web/API 各自状态。
- **边界/风险：** 持续监测会增加流量和触发风控；默认单次、需用户主动开启；无凭据不能宣称 API 授权可用。

### 29. [liandu2024/OpenAI-Checker](https://github.com/liandu2024/OpenAI-Checker) — 高
**许可标识：** MIT；**证据：** [关键文件一](https://github.com/liandu2024/OpenAI-Checker/blob/8f2ea424d683c23c9f89f893b162db1cd9aa3ed2/openai.sh#L3-L16)、[关键文件二](https://github.com/liandu2024/OpenAI-Checker/blob/8f2ea424d683c23c9f89f893b162db1cd9aa3ed2/verify.sh#L1-L8)。
- **做什么：** 从 OpenAI 边缘 trace、官方 API 地区文档与 RIR 数据交叉核对，离线快照会声明来源。
- **值得借鉴：** 地区策略以可更新、有时间戳的快照作辅助，冲突或过期显示未知；对政策解析建定期独立测试。
- **边界/风险：** API 官方支持地区并不必然等于 ChatGPT 网页/移动端当前策略；RIR 注册地不等于服务实际判断，不可用地区名单取代实际探测。

## 二、针对本项目的优先改进方案

### P0：先解决现有结果可信度

1. **统一状态与证据**：扩展 `src/internal/unlock/registry.go` 的结果模型，区分可用、明确限制、未知、网络错误、跳过；记录证据种类、来源、错误及耗时。保留 CSV 现有符号兼容，详细信息用可选 JSON/诊断输出。优先参考 NetPulse 的状态设计和节点矩阵。
2. **补齐现存误判**：逐个排查 `src/internal/unlock/regional_media.go`、`core_media.go`、`core_ai.go` 对 403/429/5xx、挑战页、重定向、空正文及超时的分类；只有明确限制证据才输出 ×。基于本地 httptest fixtures 覆盖这些场景，不依赖外网。
3. **ChatGPT 分端证据**：对同一节点共享服务方地区查询结果并保留其来源，同时保留网页、安卓和 iOS 各自请求结果；服务方判定冲突时显示未知或冲突，不用公共 IP 所在地覆盖。验证包括速率限制、服务方 403、未知国家、上下文取消和多端冲突。
4. **Netflix 保守多证据**：研究额外片目、最终 URL、内容特征等，可用作补充而不是保证。正常页需肯定证据，空响应、403 挑战、片目下架或无地区信息保持未知；禁止把 fast.com CDN、404、HTTP 200 或“未见错误字样”单独等同完整解锁。先在不同地区真实验证再改默认判定。

### P1：提高可观测性和可用性

5. **入口 TCP 与经节点 HTTPS 分列**：入口 TCP 反映到代理服务器的握手时间，现有冷启动 TTFB 和热连接 P95 是不同指标；输出成功次数和目标，不能相互替代。动态 DNS 预检仅可选，保留原 SNI/协议配置并验证真正代理握手。
6. **结构化 JSON + 本地 HTML**：在既有 CSV 和严格保序之外增加可选报告，包含时间、测试地点说明、流量预算、样本量、平台证据/错误；敏感字段默认脱敏。HTML 使用本地资源并转义外部输入。
7. **针对性复测**：失败节点或指定平台可单独复测；原始结果与复测结果分别记录，避免默默覆盖。可用“标记/筛选”额外导出，但默认保持 1:1。

### P2：高级功能（用户明确开启）

8. DNS 解析路径和 IPv4/IPv6 分析：需证明每项均通过该节点、标注第三方服务和不确定性；不自动把不同 DNS 判为泄漏。
9. IP 风险分源展示与 TTL 缓存：不合并为虚假精确的总分；允许关闭第三方查询并说明费用、数据来源和隐私。
10. 评分、历史趋势、Web UI：先做可解释的本地数据与可选输出；如做 Web，默认本机监听、令牌鉴权、限制目标和并发、检查重定向及 DNS 重绑定，不自动上传订阅或结果。

## 三、明确不建议直接照搬

- 以 HTTP 200、CDN trace、固定地区表、fast.com 或影片 404 单独判定完整解锁；也不将 API 的 401 直接判锁区。
- 默认去重、过滤或重命名节点；这会破坏本项目现有 1:1 原序契约。可选筛选结果应与原始报告分离。
- 自动运行第三方一键脚本、自动安装未知二进制、无验证更新，或把用户订阅/节点上传到第三方。
- 默认高并发、无预算测速、过度并发查询第三方：可能导致带宽竞争、额外计费和服务限流。

## 四、许可与复用提醒

GitHub 的许可证识别结果仅为初筛，不是完整法律结论。多个仓库是 GPL-3.0 或 AGPL-3.0；MIT 代码也需要保留版权及许可声明。无独立 LICENSE 或声明互相冲突时，移植代码前应联系作者核实。**本项目根目录目前没有明确 LICENSE，但静态链接了 Mihomo；发布和分发义务应单独核对依赖许可证、相应源码与构建说明**，不能因为没有根 LICENSE 就假设可任意闭源或复制。建议优先借鉴公开思路、独立实现并附测试，而不是拷贝代码；本报告不是法律意见。

## 五、复核结果与下一步

这 29 个地址均成功取得 GitHub 仓库元数据与默认分支；本次未修改程序、未运行第三方代码、未测试上述各项目的可用性或性能。当前最值得先做的是 **结果证据模型、现存平台误判、ChatGPT 多端冲突、Netflix 未知原因可诊断化**。若进入开发，应逐项加回归测试，执行 Windows 构建及真实订阅复测后再更新 ZIP。
