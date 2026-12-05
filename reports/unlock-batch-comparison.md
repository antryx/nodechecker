# 20 项目媒体/AI 解锁批量实测与 node-checker 对照

## 进度

- **20/20 逐项处理**：13 个项目在两条公开订阅上真实跑了媒体/AI 解锁检测（其中订阅级全量 2 个、函数级适配 2 个、单出口逐节点抽样 9 个）；7 个项目经源码确认无批量解锁能力或形态不适用，仅做离线审查（构建/测试/源码核查），不冒充实测。
- 上游固定提交、许可证见文末汇总表。实测驱动与工作流在本仓库 `.github/research/unlock-batch/driver.py`、`.github/workflows/unlock-batch-research.yml`；脱敏原始结果在 `results/`（36 个文件，含凭据的转换配置只留在 Actions runner 上，未回传）。
- Actions 记录（UTC 2026-12-05 03:37–04:35）：基线冒烟 [47473827103](https://github.com/antryx/nodechecker/actions/runs/47473827103)、A 批次 [47474349760](https://github.com/antryx/nodechecker/actions/runs/47474349760)、B 批次 [47475454006](https://github.com/antryx/nodechecker/actions/runs/47475454006)、C 批次 [47477439124](https://github.com/antryx/nodechecker/actions/runs/47477439124)、D 批次 [47478524861](https://github.com/antryx/nodechecker/actions/runs/47478524861)。各项目最终数据出处：AnixOps/nodepilot/ProxySprint 取 A 批次，ProxyChecker/xykt 两脚本/nkeonkeo/OpenAI-Checker/shenguanqing/netflix-verify 及 7 个离线项取 B 批次，subs-check-pro 与 1-stream 取 C 批次（修正适配后重跑），UnlockTests 取 D 批次（修正参数后重跑）。

## 方法与范围

- 订阅固定两条，跑前快照并记录 SHA-256（`results/subscriptions.json`，四次运行快照一致）：`free-nodes/v2rayfree`（8552 字节，`9d2d3212…`）、`shaoyouvip/free`（12207 字节，`7e2d4b4e…`）。基线节点数：v2rayfree 33、shaoyouvip 30。
- 基线为本项目 node-checker 只跑解锁：以仓库 `config.yaml` 为底，关 preflight/latency/speedtest/retry，平台限定 14 项媒体/AI（ChatGPT 网页/安卓/iOS、Gemini、Claude、YouTube、TikTok、Netflix、B站大陆/港澳台/台湾、Spotify、Disney+、巴哈姆特），解锁超时 10s、重试 1。逐源单独运行，CSV 在 `results/baseline/{alias}.csv`。
- 单出口脚本类工具无法吃订阅，driver 用本项目 `subconvert` 把订阅转成逐节点 YAML，再为每个样本节点起一个临时 mihomo 单节点代理（mixed 端口），把工具指向该本地代理逐节点跑。样本按基线解锁 `√` 计数排序取前列：每源 3 个（xykt-RRC、nodepilot、shenguanqing、netflix-verify）、2 个（其余单出口）、OpenAI-Checker 6 个。样本序号在 `results/baseline/samples.json`，各批次一致：v2rayfree 取 #3/#4/#5（未知 SS-03/04/05，出口 IT），shaoyouvip 取 #1/#2/#3（DE_1、IT_1、IT_2）。
- 只测媒体/AI 解锁，不测带宽/延迟：AnixOps 用 `-skip-latency/-skip-speed/...` 全关测速项；subs-check-pro 用 `speed-test-url: ''` 关测速；nodepilot/ProxySprint 走其函数级适配，只调解锁/采样函数，不走完整引擎的测活测速阶段。个别工具内部的前置连通性判断（如 IPQuality 的数据库查询）属于其判定流程本身，照常保留。
- 结果脱敏：文本输出统一去 ANSI、掩码 IP、截断；订阅原文与节点凭据不回传。`results/` 中仅剩的“地址信息”为公开订阅的节点名与入口主机（基线 CSV 的协议列与节点名），与既有报告口径一致。

## 基线结果（node-checker，同订阅）

| 平台 | v2rayfree（33 节点）√/×/- | shaoyouvip（30 节点）√/×/- |
|---|---|---|
| ChatGPT 网页/安卓/iOS | 22/2/9（每端相同） | 25/2/3、27/1/2、27/1/2 |
| Gemini | 0/0/33 | 0/0/30 |
| Claude | 0/1/32 | 0/1/29 |
| YouTube | 7/0/26 | 24/0/6 |
| TikTok | 4/0/29 | 25/0/5 |
| Netflix | 3/0/30 | 17/0/13 |
| B站大陆/港澳台/台湾 | 0/24/9（每列相同） | 0/29/1、2/27/1、2/27/1 |
| Spotify | 23/1/9 | 27/2/1 |
| Disney+ | 1/23/9 | 13/15/2 |
| 巴哈姆特 | 0/0/33 | 2/0/28 |

两个值得注意的基线特征：Gemini 与 Claude 在两条订阅上**没有任何 √**（几乎全 `-`，仅各 1 个 `×`），即本项目这两个检测器在本批节点上基本只产出“证据不足”；Disney+ 在 v2rayfree 上 23 个 `×`（明确限制证据）而非 `-`，判定相对果断。

## 逐项目结果

### AnixOps/AnixOps-speedtest（订阅级全量，MIT `7dcb25d`）

构建 `./cmd/speedtest`，以 `-skip-latency -skip-speed -skip-iprisk -skip-dns -skip-ssh -skip-topo -format json -redact` 只跑 availability（Netflix、YouTube Premium、Disney+、Bilibili、OpenAI、Claude、Spotify、TikTok、Wikipedia 共 9 项，无 Gemini）。全量结果在 `results/anixops/{alias}.json`。

- v2rayfree：21 个存活节点在 Netflix/YouTube/Disney+/OpenAI/Spotify/TikTok 全部 `yes`；Claude 全部 `no`，detail 明示 “blocked (possibly a Cloudflare challenge, not a region lock)”；Bilibili 全部 `no`。12 个节点全项 `error`（连接失败）。
- shaoyouvip：存活节点同构（OpenAI 9/30 yes，其余 11/30 yes，Claude/Bilibili 全 `no`）。
- 与基线冲突集中在 Disney+：基线 v2rayfree 有 23 个 `×`，AnixOps 对同批存活节点全部 `yes`；其 Netflix detail 自认 “title page reachable; originals-only lock not distinguished”。即其 availability 是**可达性**口径，Disney+ 主页可达 ≠ 解锁，与本项目的内容证据口径系统性不一致。其 Claude 的 `no` 则诚实标注为挑战页而非地区锁，这一点比直接给“未解锁”更克制。

### sinspired/subs-check-pro（订阅级全量，GPL-3.0 `19cdbcd`）

构建后以常驻服务方式运行：`media-check: true`，平台 openai/gemini/copilot/youtube/tiktok/netflix/disney，`speed-test-url: ''` 关测速，空 cron + 大 interval 使其启动即跑一轮；driver 轮询日志“检测完成”后停进程，回收其输出子目录 `sub/*.yaml` 中的重命名节点名（标签编码判定结果）。

- 最终输出节点数：v2rayfree 15 个唯一名、shaoyouvip 25 个唯一名（经存活+媒体双重过滤后的子集，非全量 33/30）。
- 标签计数（唯一名）：v2rayfree：YT 15、CP 14、NF 14、GPT⁺ 13、TK 13、GM⁻ 3、GM 1、D+ 1；shaoyouvip：YT 25、NF 24、GPT⁺ 20、CP 20、TK 20、GM 12、D+ 12、GM⁻ 6、GPT 1、CP⁻ 1。
- 标签图例（源码 `check/check.go`）：`GPT⁺`=OpenAI 三项全过，`GPT`=仅一项过（web 可用、客户端大概率不可用）；`CP/CP⁻`=Copilot 双项/单项；`GM`=Gemini 正常，`GM⁻`=Gemini 欧盟区特判，`GMˀ`=suspect（本次未出现）；`YT[-地区][⁻]`=YouTube 通过并附识别地区（与节点国家不一致才加后缀），`⁻`=无 Premium；`TK[-地区]`、`NF`、`D+` 为通过标记，缺失即未通过。
- 与基线可对照的整体面貌：GPT⁺ 占比高与基线 ChatGPT 三端 √ 大面积一致；D+ 在 v2rayfree 仅 1/15、shaoyouvip 12/25，与基线 Disney+ 的 √ 分布（1/33、13/30）方向一致（分母不同，不宜直接比率相减）；大量 `YT-CN` 后缀与 xykt/1-stream/UT 的 “YouTube Region: CN” 互相印证（见横向案例）。
- 注意：subs-check-pro 会把节点重命名为“识别地区+标签”，无法从名字逐一对齐基线行；其判定分母是过滤后子集。许可证 GPL-3.0，方法可借鉴、代码不可直接复制进本项目（见可借鉴清单）。

### moshuiNW/clash-nodepilot（函数级适配抽样，GPL-3.0 `2bcb0af`）

其完整引擎固定按 latency→download→upload→unlock 顺序跑且无“只测解锁”开关，driver 改为直接调用与其 Web/API 共用的 `unlock.mjs:checkNode`，逐样本节点实测 11 项服务。

- v2rayfree #3/#4/#5（出口 IT）：ChatGPT/Claude/Spotify 以“出口地区 IT”判 unlocked，Gemini 以 “HTTP 302” 判 unlocked，YouTube/Netflix/Disney/TikTok/PrimeVideo/OpenAI API 以 HTTP 200 判 unlocked，Bilibili 港澳台以“地区限制页面”判 blocked。
- shaoyouvip #2/#3 与上相同；#1（DE_1）YouTube/Netflix/TikTok 为 failed（网络层），但 Disney 仍以 HTTP 200 判 unlocked。
- 与基线差异是判定宽严之别：其兜底链“HTTP 2xx/3xx 即 unlocked”使几乎所有可达服务都判解锁（Claude/Gemini/Disney 均然），而基线在这批节点上对 Claude/Gemini 全 `-`、Disney `×`。其 `normalizeRegion` 两字母白名单与 blocked 文案优先的设计有可借鉴处（见清单），但 HTTP 状态兜底不可移植。

### yyyzl/ProxySprint（函数级适配，无 LICENSE `3fc9e93`）

直接 import 其 `engine.catalog/benchmark`（standalone 模式 + 绝对 `binary_path` 指向 mihomo），只测 ChatGPT/YouTube 两站点在全部节点上的成功率采样。输出在 `results/proxysprint/output.txt`（driver 只保留每源尾部 6000 字符，计数为近似）。

- 截断范围内 78 行结果中 `success_rate=1.0` 有 53 行、`0.0` 有 25 行；样本节点 SS-03 的 YouTube 为 1.0。死节点大面积 0.0，与基线 `-`（不可达）方向一致。
- 必须明示：这是**连通性采样成功率**，不是解锁判定；其 catalog 的地区字段来自配置解析而非服务证据。本轮只把它当作“节点×站点可达性”旁证，不与解锁列直接对比。仓库无 LICENSE（仅 `THIRD_PARTY_NOTICES.md`），代码不可复制。

### sinoser/ProxyChecker（单出口抽样 ×3 profile，MIT `d3f9564`）

经单节点 mihomo 代理逐节点调用其同步引擎 `check_proxy_full`，跑 openai/gemini/claude 三种 profile（各自 service_url + api_url + CF 挑战开关），共 12 次全部 `valid=true`。

- openai profile：service/api 均可达，但 `cf_challenge=true`，仍给 grade A；country=IT/DE 与出口一致。
- gemini profile：service/api 均可达，`cf_challenge=false`，grade A。与基线 Gemini 全 `-` 形成对照：ProxyChecker 的 gemini 判定以可达性为主，基线要求内容证据。
- claude profile：service（claude.ai web）全部不可达（`service_reachable=false`），api 多数可达，grade B/C。与基线 Claude `-` 的方向一致（web 端被挑战/阻断），且其双端点分离能解释“为何有些工具说 Claude 解锁、有些说不可达”——测的端点不同。
- 其 `ScoreAggregator` 多轮打分与 profile 抽象值得借鉴（MIT，可复制代码）；但 grade 把 CF 挑战计入后仍给 A，口径需注意。

### xykt/RegionRestrictionCheck（单出口抽样 ×6，AGPL-3.0 `37792f7`）

`check.sh -P <本地代理> -M 4`，菜单输入 0 只测跨国平台（约 18 项）。6 个样本结果一致性高：

- Disney+ 全 `No`；Netflix 全 `DNS 解锁 / Originals Only (Region: US)`；YouTube Premium `原生解锁 No (Region: CN)`；Spotify Registration 全 `No`；ChatGPT `原生解锁 Yes (Region: US)`；Google Gemini 全 `No`；TikTok `原生解锁 Yes (Region: IT/DE)`；Amazon Prime Video 多数 Yes。
- 与基线：Disney `No` 与基线 `×` 一致；Netflix 给出分级（仅自制、DNS 解锁）而基线在同节点为 `-`；Spotify 的 “Registration” 口径与基线 Spotify √ 冲突（测注册页 vs 测主站，见横向案例）；ChatGPT 识别地区为 US 而出口在 IT，说明其 ChatGPT 地区来源与出口国家不一致（anycast/注册地），与 OpenAI-Checker 的 “IP range outside IT's registered ranges” 提示同源。

### 1-stream/RegionRestrictionCheck（单出口抽样 ×4，AGPL-3.0 `ef841d0`）

**上游 bug（实测确认）**：其 `check.sh` 的 `-F <Function>` 分发块（约 4006 行）位于所有 `*_UnlockTest` 函数定义之前，调用 `-F AI_UnlockTest`/`-F Global_UnlockTest` 必然 `command not found`（rc=127）。driver 改走交互菜单：输入 10 测 AI 平台、输入 0 测跨国平台，`-M 4` 限定 IPv4。

- AI 菜单（#3/#4/DE_1/IT_1）：ChatGPT 全 `No`（与基线 √√√ 及其他全部工具的 Yes 相反，是唯一异类，疑其 ChatGPT 判定方法在本批出口上失效）；Microsoft Copilot 全 `No (Region: )`；Gemini Location 只显示识别地（IT 节点为空、DE_1 为 Germany）；Sora 全 `Yes`；Claude 全 `Yes`。
- Global 菜单：Disney+ `No (Banned)` 与基线 `×` 一致；Netflix `Originals Only (Region: IT)`；YouTube Premium `No (Region: CN)`；TikTok `Yes (Region: IT)`；Amazon Prime Video `Yes`；DE_1 出现 YouTube Premium `Yes (Region: RU)`、Netflix/TikTok `Failed (Network Connection)`，显示该脚本对 DE_1 的网络路径判定不稳定（基线 DE_1 的 Netflix 为 √）。脚本另有 `jq: parse error` 噪音（其解析缺陷，不影响主结果）。
- 许可证 AGPL-3.0；Sora/Copilot 覆盖面可作平台扩充参考，方法只读借鉴。

### xykt/IPQuality（单出口抽样 ×4，AGPL-3.0 `625a775`）

`ip.sh -4 -y -p -n -l cn -x <本地代理>`（`-n` 跳过依赖安装，`-p` 不上传报告链接）。rc=1（邮件端口/IPv6 项所致），但媒体段完整。每源 2 个样本共 4 个节点，媒体段（TikTok/Disney+/Netflix/Youtube/AmazonPV/Reddit/ChatGPT）：

- IT 节点（SS-03/04、IT_1/2）：TikTok 解锁 [IT] 原生、Disney+ 屏蔽、Netflix 仅自制 [IT]、Youtube 中国 [CN]、ChatGPT 解锁 [IT] 原生；AmazonPV 与 Reddit 在两节点间不一致（SS-03 为屏蔽/屏蔽，SS-04 为解锁/屏蔽）。
- DE_1：Netflix 解锁 [DE]、Youtube 禁会员、其余同上。
- 风险段：8 个 IP 数据库对 IT 出口的地区共识为 IT，但代理/VPN/服务器/滥用标记多为“是”，SS-03 出口 IP 质量分被评为“100|建议封禁”（Lite 报告）。多库交叉 + 黑名单计数（有效 423、已标记 27、黑名单 2）是其判定之外的信息层，本项目 `ip_quality` 已有 badges/原生度方向，可参考其共识计数的呈现。
- 许可证 AGPL-3.0，代码不可复制。

### nkeonkeo/MediaUnlockTest（单出口抽样 ×4，无 LICENSE `3b9399c`）

2024-10 后停更。构建 `cli/main.go`，以 `-m 4 --http-proxy` 运行；无 stdin 时菜单默认全区域，rc=2（尾部项错误所致）但结果完整：

- SS-03：ChatGPT YES (Region: IT)、Netflix YES、Amazon Prime Video YES、Spotify NO、Youtube NO、Bilibili Taiwan Only NO、Bahamut Anime ERR（JSON 解析失败）。
- 其余样本同构：Netflix/Netflix CDN YES、ChatGPT YES、Youtube NO、Spotify NO。
- Spotify NO 与基线 √ 冲突的性质与 xykt 相同（注册/账户向端点）；Youtube NO 与基线 `-` 方向一致。无 LICENSE 且已停更，只作年代对照，不建议引入。

### oneclickvirt/UnlockTests（单出口抽样 ×4，Apache-2.0 `4be4ecf`）

Go 工具，结构化输出最适合脚本化。参数踩坑实录：`-timeout` 必须与 `-json/-structured/-table` 同用，且 `-s/-b` 在结构化模式下禁用；最终以 `-m 4 -conc 8 -json -timeout 3m -http-proxy ...` 全量跑（不加 `-test` 过滤，避免名称匹配不确定性），输出 `goecs.unlocktests/v1` JSON（每项含 status/region/unlock_type/info）。

- IT 样本（SS-03/04、IT_1/2）：ChatGPT Yes(it, Native)、Claude Yes(it)、TikTok Yes(it, Native)、Spotify Registration Yes(it, Native)、Amazon Prime Video Yes；Disney+ No (forbidden-location)、Gemini No、Netflix **No**（含 Netflix CDN No / Main Service Unavailable）；YouTube Region No (cn)、YouTube CDN No (MIL)。
- DE_1：大量服务 `Banned`（其 IP 封禁判定），但 Netflix Yes(de, Native)、Spotify Registration Yes。
- 与基线：Disney/Gemini 的 No 与基线 `×/-` 方向一致且更果断；Netflix No 与 netflix-verify 的“完整解锁”直接冲突（见横向案例）；其 `unlock_type: Native/Via DNS` 分级与 xykt 的原生/DNS 区分同构，值得借鉴。Apache-2.0 是本批可复制代码的宽松许可证之一。

### liandu2024/OpenAI-Checker（单出口抽样 ×12，MIT `8f2ea42`）

纯 bash，只测 OpenAI。无代理参数，driver 经 `https_proxy/http_proxy` 环境变量注入——**实测确认其 curl 链路遵循环境代理**，12 个样本全部成功判定：

- 方法实测复现：实时拉取 OpenAI 支持国家清单（188 地区，来自 developers.openai.com）、Cloudflare trace 定 edge geo、RIR 注册段校验；11/12 样本 `SUPPORTED`（IT/DE/NL），shaoyouvip 的 RU_1 为 `NOT SUPPORTED`（与基线 RU_1 ChatGPT ××× 一致）。
- SS-03 的关键细节：edge geo=IT、registry geo=IT 一致，但 “IP range outside IT's registered ranges” → 结论附 “sources disagree — likely a VPN, relay or anycast IP”。即它在给 SUPPORTED 的同时明示证据冲突，这种“判定 + 冲突提示”的输出形态值得借鉴；离线快照兜底并明示亦然。MIT 可复制。

### shenguanqing/unlock-checker（单出口抽样 ×6，GPL-3.0-only `c964d8d`）

Node 工具，`cli/check.js all` 测 11 项。其运行时使用全局 `fetch`、默认不走环境代理（实测确认），driver 用 undici `ProxyAgent` bootstrap 经 `NODE_OPTIONS --import` 注入子进程后跑通：

- SS-03/04/05、IT_1/2 结果一致：Netflix 已完整解锁 IT、Disney+ 不可用（IP 被封禁）、Prime Video 已解锁 IT、YouTube 不可用、TikTok 已解锁但地区标 `GCP`（其地区提取 bug，把云厂商名当国家）、Bilibili 两区不可用、Spotify 已解锁 IT、ChatGPT Web+iOS 已解锁 IT、Gemini 连接失败、Claude 已解锁 IT。
- 与基线：Disney+ 的“IP 被封禁”细分与基线 `×` 吻合（其 Disney 用 BAMTech 三步判定）；Netflix“完整解锁”与 UT 的 No、xykt 的 Originals Only 冲突；YouTube“不可用”与基线 `-` 方向一致。GPL-3.0-only，方法借鉴、代码勿复制。

### sjlleo/netflix-verify（单出口抽样 ×6，GPL-3.0 `3f6643f`）

Go 工具，仅 Netflix。方法为三级标题探针：80018499（地区可看）/80197526（自制剧）/70143836（非自制剧），分级输出。

- 6 个样本（SS-03/04/05、DE_1、IT_1/2）全部输出“完整解锁 Netflix，支持非自制剧的观看”（含地区识别 IT/德国）。
- 与基线及他方冲突最尖锐：同为 SS-03，基线 Netflix=`-`（证据不足）、UT=No、xykt/1-stream/IPQuality=仅自制/Originals Only、shenguanqing=已完整解锁、nodepilot=unlocked (HTTP 200)。三级标题全部通过却与 UT 的 No 矛盾，说明“标题页可达”与“可播放”之间仍有差距（如 70143836 页面可达但播放被限）。对本项目的启示是双向的：基线 `-` 占比过高（v2rayfree 30/33、shaoyouvip 13/30 为 `-` 且 0 个 `×`），标题分级法至少能稳定给出 Originals Only 层面的证据，建议吸收分级但保留内容校验。

### 离线审查 7 项（未做订阅实测）

| 项目 | 结论 | 核查方式 | 许可证 |
|---|---|---|---|
| bestruirui/BestSub | 仅 country/delay/speed 三种 probe，无媒体/AI checker；国家码不能冒充解锁 | 源码 grep 注册表 | GPL-3.0 `723515d` |
| liangxiao1714/singbox-speedtest | sing-box 真实下载测速，CLI 参数全为测速相关，无解锁逻辑 | 源码 grep `add_argument` | 无 LICENSE `01f2333` |
| mmwx-group/mmwX-plugins/speedtest | 测速端，须 `-master/-token` 与主控配对反连，只测下载 | 源码核查配对参数 | MIT（仓根）`bdb8fee` |
| mslxi/Liquid-Glass-Prism-dns | 仅 README/安装脚本/截图，无网关或检测器源码 | 全仓文件清单 | 无 LICENSE `607e1c3` |
| 1837620622/ip-quality-check | Cloudflare Worker，只测访客自身出口，无逐节点输入；媒体仅四项 | `npm install + npm run build` 成功（rc=0） | 无 LICENSE `6246de0` |
| yt1988/unlock-check | 纯静态网页，浏览器内测 150 服务（证据分 Official API/trace/重定向/Guess 四档），CI 无法逐节点复现 | `npm install + npm test` 成功（rc=0） | MIT `12dbcb2` |
| zeroner37/VPNCheck | Windows Win32 GUI，只测当前 Clash 节点对 AI 端点的稳定性，Linux CI 不可运行 | `py_compile` 成功（rc=0） | MIT `284a28` |

## 横向冲突案例（同节点 SS-03，出口 IT）

| 平台 | 基线 | AnixOps | nodepilot | xykt-RRC | 1-stream | IPQuality | UT | shenguanqing | netflix-verify | ProxyChecker |
|---|---|---|---|---|---|---|---|---|---|---|
| ChatGPT | √√√ | yes | unlocked | Yes(US) | **No** | 解锁(IT) | Yes | 已解锁 | — | svc+api 可达(CF) |
| Gemini | - | （不测） | unlocked(302) | No | Location 空 | （不测） | No | 连接失败 | — | svc+api 可达 |
| Claude | - | no(CF) | unlocked(地区) | （不测） | Yes | （不测） | Yes | 已解锁 | — | svc 不可达/api 可达 |
| YouTube | - | yes | unlocked(200) | No(CN) | No(CN) | 中国(CN) | Region No(cn) | 不可用 | — | — |
| TikTok | - | yes | unlocked(200) | Yes(IT) | Yes(IT) | 解锁(IT) | Yes(IT) | 已解锁(GCP 误标) | — | — |
| Netflix | - | yes | unlocked(200) | Originals Only | Originals Only | 仅自制 | **No** | 已完整解锁 | 完整解锁 | — |
| Disney+ | × | **yes** | unlocked(200) | No | No(Banned) | 屏蔽 | No | 不可用(被封禁) | — | — |
| Spotify | √ | yes | unlocked(地区) | No(注册) | — | （不测） | Yes(注册) | 已解锁 | — | — |

归纳五类系统性差异：

1. **Disney+**：除 AnixOps（主页可达即 yes）与 nodepilot（HTTP 200 即 unlocked）外，其余五方与基线一致判不可用/被封。基线 `×` 的内容证据口径在多方对照下成立，AnixOps/nodepilot 的宽松兜底应排除在解锁结论之外。
2. **Netflix**：同一节点出现 `- / No / 仅自制 / 完整解锁` 四档。基线的 `-` 占比过高是短板：xykt/1-stream/IPQuality 三方一致给出“仅自制”层证据，netflix-verify 与 shenguanqing 给“完整解锁”，UT 给 No。四方标题法结论不一致，提示标题页可达性与实际播放权之间存在多级差距；本项目可吸收三级标题证据并保留播放层校验。
3. **Claude**：基线全 `-`；nodepilot（地区）、shenguanqing、1-stream、UT 判 Yes；AnixOps 判 no 并注明 CF 挑战；ProxyChecker 拆出 web 不可达/api 可达。分歧源头是端点选择与 CF 挑战处理。基线应把“CF 挑战”显式记录为证据类别（而非笼统 `-`），并评估 api 端点（api.anthropic.com）作为辅助信号。
4. **Gemini**：基线全 `-`；xykt/UT 判 No，shenguanqing 连接失败，nodepilot 以 302 判解锁（证据最弱），subscheckpro 在过滤后子集上给 GM/GM⁻ 标签，ProxyChecker 以可达性判 svc 可达。基线的保守方向无误，但全 `-` 说明其 Gemini 证据链在本批出口上全部断裂，值得单独排查（对比 subscheckpro 的 gemini.go 判定路径）。
5. **Spotify 与 YouTube 地区**：Spotify 的分歧源于端点（主站 vs 注册页），xykt/nkeonkeo 测注册页得 No、UT 测注册页得 Yes、基线测主站得 √——三方口径互不相同，报告/CSV 应注明证据端点。YouTube 识别地区 CN 在五方独立实现中一致出现（xykt、1-stream、IPQuality、UT、subscheckpro 的 YT-CN），而出口国家为 IT、基线 YouTube 为 `-`；这是跨工具复现的稳定信号，疑似该出口商 IP 段在 YouTube 侧的地理映射为 CN，值得在地区识别中增加 YouTube 自身 geo 作为交叉字段。

## 可借鉴清单（落到本项目）

按优先级排列；标注许可证约束的是“方法借鉴”还是“可复制代码”。

1. **Netflix 三级分级证据**（xykt-RRC / netflix-verify / IPQuality，AGPL/GPL 方法借鉴；UT 的结构化分级为 Apache-2.0 可借鉴实现）：以 80018499/80197526/70143836 三标题分别取证，输出“完整解锁 / 仅自制 / 地区不可用”分级，替代当前大面积 `-`。同时保留播放层内容校验，避免 netflix-verify 式“标题可达即完整解锁”的过度结论——UT 在同节点判 No 是反面提醒，分级证据需与内容证据组合。
2. **OpenAI 地区证据交叉**（OpenAI-Checker，MIT，可复制）：实时拉取 OpenAI 支持国清单（带离线快照兜底并明示）、CF trace edge geo 与 RIR 注册段三方比对；不一致时输出冲突提示（如 “likely VPN/anycast”）而非静默二选一。可直接增强 `chatgpt_web` 的地区归因与备注信息。
3. **Claude/Gemini 的挑战页与双端点分离**（ProxyChecker，MIT，可复制；subscheckpro 的 Gemini AccessSuspect/EU 分级为 GPL 方法借鉴）：记录 `cf_challenge`、service/api 分开判定；Gemini 增加 suspect 中间态与 EU 特判说明。本批基线两平台 0 √ 的现状应借此排查证据链断点（挑战页文案、302 落点、区域重定向）。
4. **ChatGPT 三端分级标签**（subs-check-pro GPT⁺/GPT，GPL 方法借鉴）：其“全过/仅 web 过”分级与本项目 web/android/ios 三列互证；可增加 cookies 与客户端专用端点的信号强度字段（已在三端判定中部分具备），并在备注中标注“仅 web 可用”类信息。
5. **结构化结果 schema 与 unlock_type**（UnlockTests，Apache-2.0，可复制）：每项输出 `status`（含 Banned/RateLimited 等细粒度状态）/`region`/`unlock_type`（Native/Via DNS）/`info`。`Via DNS`（DNS 劫持解锁）与 `Banned`（IP 被封）是本项目当前 CSV 单列符号无法表达的维度，建议在状态备注或扩展列中吸收（注意 1:1 输出约束，需单独评审）。
6. **AI 平台覆盖扩充候选**（方法借鉴）：Sora（1-stream，AGPL）、Copilot 双端点（subs-check-pro，GPL）、Grok/DeepSeek/Kimi 等（UT 与 ProxyChecker profile，Apache/MIT）。按用户需求评估新增 `copilot`/`grok` 等检测器；新增前先验证端点证据强度，避免重蹈 nodepilot 式 HTTP 兜底。
7. **Spotify 双口径注明**（xykt/UT 方法）：主站可用性与注册页可用性分开记录，避免不同工具间结论看似冲突实为测不同端点。
8. **AnixOps 工程做法**（MIT，可复制）：availability 规则 YAML 可扩展、每项带 `confidence` 与 detail、报告 `-redact` 脱敏模式、报告签名与 SBOM。其 `yes/no/error` 三态中 `error` 与 detail 的诚实标注（Claude CF、Netflix originals-only）值得吸收；但其可达即 yes 的判定口径不可移植。
9. **地区规范化与文案优先**（nodepilot，GPL 方法借鉴）：`normalizeRegion` 两字母白名单 + 未知不输出、blocked 文案优先于 HTTP 状态。本项目已有类似纪律，继续保持“HTTP 状态不单独构成解锁证据”。
10. **IP 多库共识计数**（IPQuality，AGPL 方法借鉴）：8 库地区共识 + 风险标记计数 + 黑名单计数的呈现方式，可补充 `ip_quality` badges 的信息密度；不引入其评分（“建议封禁”类结论易误导）。
11. **Disney 判定对齐确认**（shenguanqing，GPL 方法）：其 BAMTech 三步与“IP 被封禁”细分与基线 `×` 结论互证；建议复核本项目 Disney 检测器是否区分“地区限制”与“IP 封禁”两类 `×` 证据，并在备注中注明。
12. **上游脚本集成避坑**（工程经验）：1-stream 的 `-F` 分发顺序 bug、Node `fetch` 不走环境代理（需 undici ProxyAgent 注入）、UT 的参数互斥校验，均已在本轮 driver 中处理；后续若再集成单出口脚本，先验证其参数分发与代理注入路径再批量跑。

## 许可证风险汇总

| 项目 | 固定提交 | 许可证 | 对本项目的约束 |
|---|---|---|---|
| xykt/RegionRestrictionCheck | `37792f7` | AGPL-3.0 | 方法借鉴；代码不可复制 |
| 1-stream/RegionRestrictionCheck | `ef841d0` | AGPL-3.0 | 方法借鉴；代码不可复制（且 `-F` 有 bug） |
| xykt/IPQuality | `625a775` | AGPL-3.0 | 方法借鉴；代码不可复制 |
| sinspired/subs-check-pro | `19cdbcd` | GPL-3.0 | 方法借鉴；代码不可复制 |
| moshuiNW/clash-nodepilot | `2bcb0af` | GPL-3.0 | 方法借鉴；代码不可复制 |
| shenguanqing/unlock-checker | `c964d8d` | GPL-3.0-only | 方法借鉴；代码不可复制 |
| sjlleo/netflix-verify | `3f6643f` | GPL-3.0 | 方法借鉴；代码不可复制 |
| bestruirui/BestSub | `723515d` | GPL-3.0 | 仅审查，无可借鉴解锁代码 |
| oneclickvirt/UnlockTests | `4be4ecf` | Apache-2.0 | 可借鉴代码（保留声明） |
| AnixOps/AnixOps-speedtest | `7dcb25d` | MIT | 可借鉴代码 |
| liandu2024/OpenAI-Checker | `8f2ea42` | MIT | 可借鉴代码 |
| sinoser/ProxyChecker | `d3f9564` | MIT | 可借鉴代码 |
| yt1988/unlock-check | `12dbcb2` | MIT | 浏览器形态，仅方法参考 |
| zeroner37/VPNCheck | `284a28` | MIT | Windows GUI，不可运行，仅审查 |
| mmwx-group/mmwX-plugins | `bdb8fee` | MIT（仓根） | 测速端，无解锁可借鉴 |
| 1837620622/ip-quality-check | `6246de0` | 无 LICENSE | 只可借鉴方法 |
| liangxiao1714/singbox-speedtest | `01f2333` | 无 LICENSE | 只可借鉴方法（内核编排） |
| mslxi/Liquid-Glass-Prism-dns | `607e1c3` | 无 LICENSE | 无源码可借鉴 |
| nkeonkeo/MediaUnlockTest | `3b9399c` | 无 LICENSE | 已停更，只作对照 |
| yyyzl/ProxySprint | `3fc9e93` | 无 LICENSE（仅第三方声明） | 只可借鉴方法 |

## 局限与未尽事项

- 单出口工具样本量小（每源 2–6 个节点），且全部取自基线解锁高分节点（存活且有正向证据），结论是“在存活节点上的判定口径对照”，不是全量成功率比较；订阅级全量只有 AnixOps 与 subs-check-pro。
- subs-check-pro 的重命名输出无法逐节点对齐基线行，其标签统计分母是过滤后子集（v2rayfree 15、shaoyouvip 25 个唯一名）；AnixOps 保留原名，可逐节点对齐。
- ProxySprint 输出经尾部截断，行数统计为近似；其结果本质是可达性采样，不进入解锁胜负比较。
- IPQuality（rc=1）与 nkeonkeo（rc=2）的退出码来自其尾部附属项，主判定段完整，报告按完整段引用。
- 四个批次跨 03:37–04:35 UTC 先后运行，订阅快照 SHA 未变，但节点存活状态存在时间漂移可能；横向冲突案例以同节点多工具结论并置呈现，已注明各自批次出处。
- 本报告不包含任何带宽/延迟结论；个别工具（如 AnixOps）报告中附带的 certificate/SBOM 字段未予引用。

以上仅覆盖固定提交与本轮两条订阅快照，不构成对其他版本、其他订阅或服务当前策略的结论。

## 附录：按可借鉴清单优化检测器并复跑验证（同日后续）

已按上文可借鉴清单落地本项目检测器优化（提交 `d9910cf` 起，含后续修正至 `2b48fee`）：

- **Netflix 分级探针**：授权影片（70143836/81280792）任一 200 且页面证据成立 → `√`；双授权明确不可用（403/404）且自制剧（80197526/80018499）证据成立 → `√(仅自制)`；四探针全 nsez-403 → `×`；其余证据不足/矛盾保持 `-`。初版 2MB 读取上限误杀真实证据（首轮复跑无新增单元格），已改为 4MB 且证据在读取范围内成立即采信（截断只影响授权标记完整性）。
- **Gemini 三态**：`/app` 与根路径双页并发探测（结论优先级不变）；政策地区在封锁名单（CHN/RUS/BLR/CUB/IRN/PRK/SYR）且功能标记非双真 → `×`（`policy_region_blocked`），双标记真 → `-`（`suspect_region`）；非封锁地区仍要求至少一个功能标记为真才 `√`；读取上限 1MB→4MB，功能标记增加序列化子串兜底。
- **Claude**：登录页读取上限 128KB→2MB（登录标记不再被截断）。
- **ChatGPT 网页**：合规接口国家在不支持名单且 trace 不矛盾 → `×`（`unsupported_region`）；仅 trace 证据仍 `-`。
- **Disney+**：`×` 结果补 `Reason`（`forbidden_location` / `unsupported_location`），供诊断输出区分地区限制与 IP 封禁。

验证方式：两条订阅在 GitHub Actions 上以基线适配器（关延迟/测速，14 平台，超时 10s/重试 1）复跑 3 轮；Go CI（gofmt/test/race/vet/Windows 构建）全绿。最终一轮（无 `-debug`，与历史基线同条件）√/×/- 分布与优化前基线对照：

| 平台 | v2rayfree 旧 → 新 | shaoyouvip 旧 → 新 |
|---|---|---|
| Netflix | √3/-30 → **√23/-10**（含 `√(仅自制)`） | √17/-13 → **√21/-9** |
| Gemini | -33 → **×17/-16** | -30 → ×2/-28 |
| Claude | ×1/-32 → ×1/-32（不变） | ×1/-29 → ×1/-29（不变） |
| ChatGPT 网页 | 22/2/9 → 22/2/9（不变） | 25/2/3 → 20/2/8 |
| Disney+ | 1/23/9 → 1/23/9（不变） | 13/15/2 → 10/13/7 |
| YouTube/TikTok/Spotify | 不变 | 同步下移（见下） |

结论：

- **无代码回归**。v2rayfree 节点集稳定，未改动检测器（ChatGPT/Disney/YouTube/TikTok/Spotify/Claude）三轮逐格不变，Netflix/Gemini 的增量在连续三轮复跑中一致出现。
- **Gemini 的 `×` 经轨迹核验属实**：新增 `×` 的页面政策地区为 CHN/RUS/IRN，与上游同源正则（viewer-session 策略层）一致，且与上一轮五方实测中「YouTube 识别 CN」的 IP 段归属现象同源——Google 将这些免费节点出口判为中国大陆，Gemini 政策地区随之封锁。剩余 `-` 主要来自 `/sorry/` 风控、请求错误与功能标记缺失，按保守纪律保留。
- **Claude 仍几乎全 `-`**：轨迹显示绝大多数节点登录页返回 Cloudflare 挑战页，无可用证据，保持 `-`（不以通用文案猜测解锁）。
- shaoyouvip 在未改动检测器上同步下移（YouTube 24→17、TikTok 25→19、Spotify 27→20 等），节点名集与订阅快照未变，判定为免费节点存活状态随时间漂移的运行环境差异，非本次改动引入；中间轮次（`47481597553`）该源曾与旧基线逐格一致。
