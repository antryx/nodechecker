# StreamProbe 与 node-checker：两订阅逐节点媒体/AI 对照

## 方法与范围

- [Actions 原始实测与诊断附件](https://github.com/antryx/nodechecker/actions/runs/47138976698)；[完整证据分片](https://github.com/antryx/nodechecker/actions/runs/47140770773)；本项目测试提交 `1cb1797`。对方固定提交 [`ea79a0531ce88ba33c84ef222aeb6fd7a44196c6`](https://github.com/Peters-Pans/streamprobe/tree/ea79a0531ce88ba33c84ef222aeb6fd7a44196c6)。**许可有冲突**：仓库 LICENSE 和 GitHub 标为 GPL-3.0，README 写 MIT；复用代码之前应请作者澄清，不能假定 MIT。
- 两份公开订阅固定提交并校验 SHA-256。本项目运行 42 项媒体/AI，关闭带宽、延迟、预检与节点级重试，保留默认平台级超时与重试；启用 `-debug` 与内核日志（最多 5000 行/节点，并发时可能混入别的节点）。两程序先后运行；目标、并发、超时、TLS 和出口可能变化，结果差异不能直接等同于误判。
- StreamProbe 原版是单出口工具；本次**没有运行完整 CLI**，调用原 `RunMediaRegion` 十个地区和 `CheckOpenAI` 函数，经本项目解析器、Mihomo 节点及本地 HTTPS CONNECT 桥逐节点调用。60 条地区媒体结果加 4 条 OpenAI 总结/子项 = 64 条/节点；地区中的相同服务重复列出，OpenAI 四项不是四个独立平台。`sa`（南美）单独调用：源码 `RunAllMedia` 实际没有包括它。地区组最多并发 3、节点进程并发 4、单请求 15 秒、每节点进程上限 200 秒，与 CLI `--all` 的地区串行不同。
- 逐节点按序号、名称、服务器匹配；两边共用本项目解析器，不是独立订阅解析的交叉验证，亦未逐字段校验其他客户端的协议实现或实际出口。CONNECT 桥只接受 HTTPS CONNECT，无直连回退设计；不可用代理的冒烟测试中 64 条对方结果全部为网络错误，**不等于系统级完整防泄漏证明**。对方 `HTTPClient` 对无法解析的代理地址可能静默退回无代理，本次始终传入有效的本地代理地址。
- Disney+ 检测会发送匿名设备注册、token 交换和内容查询请求，**不登录用户账户**；Spotify 仅 GET 注册页，DAZN 发送不带账户的 POST。没有调用 IP 信息、测速、延迟或 Steam 探针。服务 token、响应头和正文不写入对方诊断；桥接内核 DEBUG 和本项目诊断可能包含公开节点信息，附件保留两天。
- 对方无可用的完整请求 debug 开关；只在其 HTTP transport 外增加记录方法、主机和状态/错误类别的包装，未改变其 checker 请求和判定；每节点日志已过滤，未上传响应内容、查询字符串或 token。地区字段仅保留 2–3 位字母，上游原始值不符合该格式则不显示。本项目的地域判断及上游提供的地区值均可能不准确。

## 读表说明

- 每个单元格为 `node-checker / StreamProbe(对方地区)`。本项目：`U` 解锁、`R` 受限、`?` 未知、`E` 网络错误、`S` 跳过、`–` 无直接对应。对方：`Y` Yes、`N` No、`F` Failed、`E` Network Error、`W` Web Only、`A` App Only、`O` Originals Only，`H数字` 为原始 HTTP 状态。
- **对方的 Yes 常常仅表示主页 HTTP 200，不保证登录或播放；No/Failed 也可能只是风控或重定向。** 特别是 Disney+ 的 `Network Error` 同时包括设备接口的非 200 HTTP 响应，不能直接认作网络断开。YouTube 对比的是 Premium 页面，而本项目 U 有时表示可访问但无会员；Bilibili Taiwan 官网与本项目所测功能并不完全等价。
- 各表头的 `global`、`na`、`eu`、`jp`、`tw`、`hk`、`kr`、`oa`、`sa`、`sea` 为对方运行分组，不是节点出口地区；同一网站在两个地区组出现时保留两条结果。OpenAI 的 Web/iOS/API 行是对方端点细分，本项目无严格的一对一对应，记 `–`。

## v2rayfree

- 订阅提交 `ac2c63ca545f475d73cc9f866b971dcff26c6f2d`；SHA-256 `2ee58f3d84bad46e694e2a84181704ba7c05a3427d56344b5f63c1e6e0375a1b`。两边 16 个节点，序号/名称/服务器匹配 16，适配器错误 0，两程序退出码均 0。
- 对方 64 条/节点，共 1024 条；原状态分布：Failed 229、HTTP 308 11、HTTP 421 11、Network Error 397、No 100、Yes 276。

### 检测项 1–8

| 序号 | eu/BBC iPlayer | eu/BritBox | eu/Canal+ | eu/Channel 4 | eu/ITV Hub | eu/Rai Play | eu/Sky Go | global/Amazon Prime Video |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 2 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 3 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 4 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 5 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 6 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 7 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 8 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 9 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 10 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 11 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 12 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |
| 13 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |
| 14 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |
| 15 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |
| 16 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |

### 检测项 9–16

| 序号 | global/Dazn | global/Disney+ | global/Netflix | global/Spotify | global/TikTok | global/YouTube Premium | hk/HBO GO Asia | hk/MyTVSuper |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | U/F | E/E | ?/F |
| 2 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 3 | ?/E | R/E | U/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 4 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 5 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 6 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 7 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 8 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 9 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 10 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | U/Y(IT) | E/E | ?/F |
| 11 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 12 | E/E | E/E | ?/E | E/E | E/E | E/E | E/E | E/E |
| 13 | E/E | E/E | ?/E | E/E | E/E | E/E | E/E | E/E |
| 14 | S/E | E/E | ?/E | E/E | E/E | E/E | E/E | E/E |
| 15 | E/E | E/E | ?/E | E/E | E/E | E/E | E/E | E/E |
| 16 | S/E | E/E | ?/E | E/E | E/E | E/E | E/E | E/E |

### 检测项 17–24

| 序号 | hk/Now E | hk/Viu.TV | jp/AbemaTV | jp/DMM TV | jp/Hulu Japan | jp/NHK+ | jp/Niconico | jp/TVer |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 2 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 3 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 4 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 5 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 6 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 7 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 8 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 9 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 10 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 11 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 12 | –/E | –/E | E/E | E/E | –/E | –/E | –/E | E/E |
| 13 | –/E | –/E | E/E | E/E | –/E | –/E | –/E | E/E |
| 14 | –/E | –/E | E/E | E/E | –/E | –/E | –/E | E/E |
| 15 | –/E | –/E | E/E | E/E | –/E | –/E | –/E | E/E |
| 16 | –/E | –/E | E/E | E/E | –/E | –/E | –/E | E/E |

### 检测项 25–32

| 序号 | jp/U-NEXT | kr/Afreeca TV | kr/Coupang Play | kr/Naver TV | kr/Tving | kr/Wavve | na/Crunchyroll | na/ESPN+ |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/Y | –/F | –/Y | –/Y | –/Y | –/Y | –/F | U/F |
| 2 | U/Y | –/F | –/Y | –/Y | –/N | –/Y | –/F | U/F |
| 3 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 4 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 5 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 6 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 7 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 8 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 9 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 10 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 11 | U/Y | –/F | –/F | –/Y | –/N | –/Y | –/F | U/F |
| 12 | E/E | –/E | –/E | –/E | –/E | –/E | –/E | S/E |
| 13 | E/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |
| 14 | E/E | –/E | –/E | –/E | –/E | –/E | –/E | S/E |
| 15 | E/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |
| 16 | E/E | –/E | –/E | –/E | –/E | –/E | –/E | S/E |

### 检测项 33–40

| 序号 | na/FOX | na/HBO Max / Max | na/Hulu | na/Paramount+ | na/Peacock TV | oa/7plus | oa/ABC iView | oa/Binge |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/N |
| 2 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 3 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 4 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 5 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 6 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 7 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 8 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 9 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 10 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 11 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 12 | –/E | E/E | E/E | E/E | S/E | –/E | –/E | –/E |
| 13 | –/E | E/E | E/E | E/E | E/E | –/E | –/E | –/E |
| 14 | –/E | E/E | E/E | E/E | E/E | –/E | –/E | –/E |
| 15 | –/E | E/E | E/E | E/E | E/E | –/E | –/E | –/E |
| 16 | –/E | E/E | E/E | E/E | E/E | –/E | –/E | –/E |

### 检测项 41–48

| 序号 | oa/Channel 10 | oa/Channel 9 | oa/Neon TV | oa/SkyGo NZ | oa/Stan | openai/OpenAI (ChatGPT) | openai/└─ API (api.openai.com) | openai/├─ Web (chat.openai.com) |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 2 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 3 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 4 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 5 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 6 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 7 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 8 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 9 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 10 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 11 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 12 | –/E | –/E | –/E | –/E | –/E | E/E | –/E | –/E |
| 13 | –/E | –/E | –/E | –/E | –/E | E/E | –/E | –/E |
| 14 | –/E | –/E | –/E | –/E | –/E | E/E | –/E | –/E |
| 15 | –/E | –/E | –/E | –/E | –/E | E/E | –/E | –/E |
| 16 | –/E | –/E | –/E | –/E | –/E | E/E | –/E | –/E |

### 检测项 49–56

| 序号 | openai/├─ iOS (ios.chat.openai.com) | sa/DirecTV Go | sa/HBO Max / Max | sa/Star+ | sea/AIS Play | sea/CatchPlay+ | sea/HBO GO Asia | sea/Starhub TV+ |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 2 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 3 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 4 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 5 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 6 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 7 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 8 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 9 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 10 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 11 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 12 | –/E | –/E | E/E | –/E | –/E | E/E | E/E | –/E |
| 13 | –/E | –/E | E/E | –/E | –/E | E/E | E/E | –/E |
| 14 | –/E | –/E | E/E | –/E | –/E | E/E | E/E | –/E |
| 15 | –/E | –/E | E/E | –/E | –/E | E/E | E/E | –/E |
| 16 | –/E | –/E | E/E | –/E | –/E | E/E | E/E | –/E |

### 检测项 57–64

| 序号 | sea/Vidio | sea/meWATCH | tw/Bahamut Anime | tw/Bilibili Taiwan | tw/CatchPlay+ | tw/Hami Video | tw/KKTV | tw/LiTV |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 2 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 3 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 4 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 5 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 6 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 7 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 8 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 9 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 10 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 11 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 12 | –/E | –/E | E/E | E/E | E/E | E/E | E/E | –/E |
| 13 | –/E | –/E | E/E | E/E | E/E | E/E | E/E | –/E |
| 14 | –/E | –/E | E/E | E/E | E/E | E/E | E/E | –/E |
| 15 | –/E | –/E | E/E | E/E | E/E | E/E | E/E | –/E |
| 16 | –/E | –/E | E/E | E/E | E/E | E/E | E/E | –/E |

## shaoyouvip

- 订阅提交 `adeb1549f09651d4e5e9343b6c150c33ca37b523`；SHA-256 `fe9f5e6195365148310a8222eb62a683cbad8d76fbd1b2e5201df25082cf657d`。两边 13 个节点，序号/名称/服务器匹配 13，适配器错误 0，两程序退出码均 0。
- 对方 64 条/节点，共 832 条；原状态分布：Failed 182、HTTP 308 9、HTTP 421 9、Network Error 292、No 71、Yes 269。

### 检测项 1–8

| 序号 | eu/BBC iPlayer | eu/BritBox | eu/Canal+ | eu/Channel 4 | eu/ITV Hub | eu/Rai Play | eu/Sky Go | global/Amazon Prime Video |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 2 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | ?/Y(DE) |
| 3 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 4 | –/Y | –/Y | –/N | –/Y | –/E | –/Y | –/E | ?/Y(US) |
| 5 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | U/E |
| 6 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | U/E |
| 7 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | ?/E |
| 8 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 9 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 10 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | ?/N |
| 11 | –/Y | –/F | –/N | –/Y | –/E | –/Y | –/E | U/N |
| 12 | –/E | –/E | –/E | –/E | –/E | –/E | –/E | E/E |
| 13 | –/Y | –/Y | –/N | –/Y | –/E | –/Y | –/E | ?/Y(US) |

### 检测项 9–16

| 序号 | global/Dazn | global/Disney+ | global/Netflix | global/Spotify | global/TikTok | global/YouTube Premium | hk/HBO GO Asia | hk/MyTVSuper |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | ?/E | R/E | ?/F | U/Y(IT) | ?/N | R/N | E/E | ?/F |
| 2 | ?/E | U/E | U/F | U/Y(DE) | U/Y | U/Y(DE) | E/E | ?/F |
| 3 | ?/E | R/E | ?/F | U/Y(NL) | U/Y | U/F | E/E | ?/F |
| 4 | ?/E | U/E | U/Y | U/Y(US) | U/Y | U/Y(US) | E/E | ?/F |
| 5 | ?/E | R/E | U/E | U/E | U/E | U/E | E/E | ?/E |
| 6 | ?/E | R/E | U/E | U/E | U/E | U/E | E/E | ?/E |
| 7 | ?/E | U/E | U/E | U/E | U/E | U/E | E/E | ?/E |
| 8 | ?/E | R/E | ?/F | U/Y(NL) | U/Y | U/F | E/E | ?/F |
| 9 | ?/E | R/E | ?/F | U/Y(FI) | U/Y | U/F | E/E | ?/F |
| 10 | ?/E | R/E | ?/F | U/Y(NL) | U/Y | U/Y(NL) | E/E | ?/F |
| 11 | ?/E | R/E | ?/F | U/Y(NL) | U/Y | U/Y(NL) | E/E | ?/F |
| 12 | E/E | E/E | ?/E | E/E | E/E | E/E | E/E | E/E |
| 13 | ?/E | R/E | ?/Y | U/Y(US) | U/Y | R/N | E/E | ?/F |

### 检测项 17–24

| 序号 | hk/Now E | hk/Viu.TV | jp/AbemaTV | jp/DMM TV | jp/Hulu Japan | jp/NHK+ | jp/Niconico | jp/TVer |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 2 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 3 | –/E | –/F | ?/E | U/F | –/E | –/F | –/Y | U/Y |
| 4 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 5 | –/E | –/E | ?/E | U/E | –/E | –/E | –/E | U/E |
| 6 | –/E | –/E | ?/E | U/E | –/E | –/E | –/E | U/E |
| 7 | –/E | –/E | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 8 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 9 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 10 | –/F | –/F | ?/Y | E/F | –/Y | –/F | –/Y | U/Y |
| 11 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |
| 12 | –/E | –/E | E/E | E/E | –/E | –/E | –/E | E/E |
| 13 | –/F | –/F | ?/Y | U/F | –/Y | –/F | –/Y | U/Y |

### 检测项 25–32

| 序号 | jp/U-NEXT | kr/Afreeca TV | kr/Coupang Play | kr/Naver TV | kr/Tving | kr/Wavve | na/Crunchyroll | na/ESPN+ |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 2 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 3 | U/E | –/F | –/E | –/E | –/Y | –/E | –/Y | U/F |
| 4 | U/Y | –/F | –/Y | –/Y | –/Y | –/Y | –/Y | U/Y |
| 5 | U/E | –/E | –/E | –/E | –/E | –/E | –/E | U/E |
| 6 | U/E | –/E | –/E | –/E | –/E | –/E | –/E | U/E |
| 7 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/F | U/F |
| 8 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/Y | U/F |
| 9 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/Y | U/F |
| 10 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/Y | U/F |
| 11 | U/Y | –/F | –/F | –/Y | –/Y | –/Y | –/Y | U/F |
| 12 | E/E | –/E | –/E | –/E | –/E | –/E | –/E | S/E |
| 13 | U/Y | –/F | –/Y | –/Y | –/Y | –/Y | –/Y | U/Y |

### 检测项 33–40

| 序号 | na/FOX | na/HBO Max / Max | na/Hulu | na/Paramount+ | na/Peacock TV | oa/7plus | oa/ABC iView | oa/Binge |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 2 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 3 | –/E | U/F | E/F | U/F | ?/F | –/N | –/Y | –/N |
| 4 | –/Y | U/F | U/F | U/N | U/N | –/Y | –/Y | –/F |
| 5 | –/E | U/E | ?/E | ?/E | ?/E | –/E | –/E | –/E |
| 6 | –/E | U/E | ?/E | ?/E | ?/E | –/E | –/E | –/E |
| 7 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/F |
| 8 | –/Y | U/F | ?/F | U/F | ?/F | –/N | –/Y | –/N |
| 9 | –/Y | U/F | ?/F | ?/F | ?/F | –/N | –/Y | –/N |
| 10 | –/Y | U/F | ?/F | ?/F | ?/F | –/N | –/Y | –/N |
| 11 | –/Y | U/F | ?/F | ?/F | ?/F | –/N | –/Y | –/N |
| 12 | –/E | E/E | E/E | E/E | E/E | –/E | –/E | –/E |
| 13 | –/Y | U/F | U/F | U/N | U/N | –/Y | –/Y | –/N |

### 检测项 41–48

| 序号 | oa/Channel 10 | oa/Channel 9 | oa/Neon TV | oa/SkyGo NZ | oa/Stan | openai/OpenAI (ChatGPT) | openai/└─ API (api.openai.com) | openai/├─ Web (chat.openai.com) |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/F | –/Y | –/E | –/Y | –/Y | U/N(IT) | –/H421 | –/H308 |
| 2 | –/F | –/Y | –/E | –/Y | –/Y | U/N(DE) | –/H421 | –/H308 |
| 3 | –/F | –/Y | –/E | –/E | –/Y | ?/E(NL) | –/H421 | –/H308 |
| 4 | –/F | –/Y | –/E | –/Y | –/Y | U/N(US) | –/H421 | –/H308 |
| 5 | –/E | –/E | –/E | –/E | –/E | U/E | –/E | –/E |
| 6 | –/E | –/E | –/E | –/E | –/E | U/E | –/E | –/E |
| 7 | –/F | –/Y | –/E | –/Y | –/Y | U/E | –/E | –/E |
| 8 | –/F | –/Y | –/E | –/Y | –/Y | U/N(NL) | –/H421 | –/H308 |
| 9 | –/F | –/Y | –/E | –/Y | –/Y | U/N(FI) | –/H421 | –/H308 |
| 10 | –/F | –/Y | –/E | –/Y | –/Y | U/N(NL) | –/H421 | –/H308 |
| 11 | –/F | –/Y | –/E | –/Y | –/Y | U/N(NL) | –/H421 | –/H308 |
| 12 | –/E | –/E | –/E | –/E | –/E | E/E | –/E | –/E |
| 13 | –/F | –/Y | –/E | –/Y | –/Y | U/N(US) | –/H421 | –/H308 |

### 检测项 49–56

| 序号 | openai/├─ iOS (ios.chat.openai.com) | sa/DirecTV Go | sa/HBO Max / Max | sa/Star+ | sea/AIS Play | sea/CatchPlay+ | sea/HBO GO Asia | sea/Starhub TV+ |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 2 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 3 | –/E | –/Y | U/F | –/F | –/E | ?/Y | E/E | –/Y |
| 4 | –/N | –/F | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 5 | –/E | –/E | U/E | –/E | –/E | ?/E | E/E | –/E |
| 6 | –/E | –/E | U/E | –/E | –/E | ?/E | E/E | –/E |
| 7 | –/E | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 8 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 9 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 10 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 11 | –/N | –/Y | U/F | –/F | –/F | ?/Y | E/E | –/Y |
| 12 | –/E | –/E | E/E | –/E | –/E | E/E | E/E | –/E |
| 13 | –/N | –/F | U/F | –/F | –/F | ?/Y | E/E | –/Y |

### 检测项 57–64

| 序号 | sea/Vidio | sea/meWATCH | tw/Bahamut Anime | tw/Bilibili Taiwan | tw/CatchPlay+ | tw/Hami Video | tw/KKTV | tw/LiTV |
|---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| 1 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 2 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 3 | –/E | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 4 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 5 | –/E | –/E | ?/E | ?/E | ?/E | ?/E | R/E | –/E |
| 6 | –/E | –/E | ?/E | ?/E | ?/E | ?/E | R/E | –/E |
| 7 | –/Y | –/Y | ?/E | ?/E | ?/E | ?/E | R/E | –/Y |
| 8 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 9 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 10 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 11 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |
| 12 | –/E | –/E | E/E | E/E | E/E | E/E | E/E | –/E |
| 13 | –/Y | –/Y | ?/N | ?/Y | ?/Y | ?/F | R/N | –/Y |

## 值得注意的差异与借鉴

1. **不能把主页 200 当成解锁。** 例如 Abema 在 v2rayfree 11 个、shaoyouvip 9 个节点上为本项目未知/对方 Yes；StreamProbe 的日本区实现只看主页状态 200，并未验证地区或播放。U-NEXT、TVer 等同样采用主页状态。结果可作为“网页可达”线索，不应直接作为可播放证据。
2. **OpenAI 总结过度依赖主页状态。** v2rayfree 11 个节点本项目 U、对方 No；对方细项为 Web `HTTP 308`、iOS `No`、API `HTTP 421`。它不跟随重定向，只有特定的 200/403 组合才判 Yes/Web Only/App Only；其他组合直接 No。308 不等于地区限制，421/403 也可能受代理或风控影响。本次不是实测账号/API 权限。可借鉴 Web、iOS 和 API 分项显示，须把状态码、重定向、风控与真实可用分别表达。
3. **Prime Video 差异需复核：** v2rayfree 11 个本项目 U、对方 No；shaoyouvip 5 个同样组合。对方首页非 200 即 No，且不跟随跳转；本项目使用不同判定与重试，无法仅凭此结果断言哪边误报。
4. **DMM 与 Max 的 `Failed` 不等于地区限制。** DMM 有 11/9 个本项目 U、对方 Failed；北美 Max 有 11/10 个同样组合。对方主要看首页 HTTP 状态，非 200/403/451 归 Failed；之前 MediaUnlockTest 的 DMM 接口差异仍值得进一步用同出口及稳定剧集复核，但本次首页结果无法证明播放能力。
5. **Netflix 地区和分类风险。** 对方不跟随重定向，却从 `resp.Request.URL` 的路径片段推地区；通常该值仍是原始 `/title/...`，缺失时还默认 US，不能当作真实地区。其两个影片有一个 HTTP 200 就 Yes、两个 404 就 Originals Only，也不能确认实际片库或播放。本次地区值过滤可能隐藏上游非地区文字，不应把空值解释为未知之外的含义。
6. **Disney+ 的设备流程可作为分析思路，不建议照搬代码。** 对方进行设备、token、GraphQL 流程，但取得的 refresh token 并未用于后续查询；首步任何非 200 都判 Network Error。两订阅所有对方 Disney 结果均为 Network Error，其中不一定发生网络故障。应区分 HTTP、认证、服务响应及地区限制，并避免日志记录 token。
7. **多区域覆盖值得作为候选清单而非直接移植。** 可以借鉴按地区组织、OpenAI 端点明细、同时输出未知与网络错误；新增服务前应验证具体内容、账号要求、正常/限制/WAF/重定向/超时用例及许可证。`--all` 遗漏南美、README/许可冲突和部分粗糙状态映射也说明文档覆盖与实际行为需分别检查。

本报告只覆盖该固定版本及上述时间窗口；完整逐文件逐行审计和其他项目的对照尚未完成。
