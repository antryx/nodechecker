# node-checker：Windows 节点测速

检测代理节点的连接、延迟、下载速度、IP 归属及媒体和 AI 服务解锁情况，结果保存为 Excel / WPS 可打开的 CSV。

## 开始使用

1. 解压整个文件夹。编辑 `config.yaml`，在 `inputs.subscriptions` 下填写订阅链接，也可以填写本地节点文件。
2. 双击 `run.bat`，程序先检查配置，再开始检测。
3. 完成后在程序所在文件夹的 `output` 中查看结果。默认每个订阅或本地文件一份 CSV，不生成合并总表。

```yaml
inputs:
  subscriptions:
    - "https://example.com/your-subscription"
  source_names:
    "https://example.com/your-subscription": "我的订阅"
```

一个来源输入 N 个节点，输出 N 行，原顺序保留；不可用节点和订阅中的提示节点也保留。不可用节点的地区及未检测的解锁列显示 `-`；平台请求出错也显示 `-`，`×` 表示检测判定未解锁。MetaAI 或 Claude 若返回挑战页则显示 `-`；TikTok 遇到登录页、验证页或缺少地区证据时也显示 `-`。这些情况不代表锁区或可用。Disney+ 使用匿名设备和地区接口，明确限制才判 ×；Netflix 使用影片页面证据，影片缺失或不明确响应显示 -。Netflix 页面可用不等于完整片库，旧配置 `netflix_distinguish_originals` 已弃用并忽略，不再推断“仅自制”。这些网络侧信号均不等同于实际登录和播放。

## 结果与文件名

默认启用 9 项检测器：3 项 IP 归属和 6 项媒体/AI 解锁，CSV 默认包含 17 列（含新增的「测速说明」）。B站大陆、B站港澳台和B站台湾默认不检测；如需检测，可在 `config.yaml` 中取消相应条目的注释。可在 `config.yaml` 开启全部 42 个媒体/AI 检测项；连同 3 项 IP 归属时，CSV 包含 52 列。`ping_count` 默认 30 次，P95 仅使用成功的延迟样本，成功样本少于 20 次时显示 `-`；结果反映测试时的网络状况。

订阅配置了 `source_names` 别名时，CSV 使用别名命名；没有别名时只用订阅域名，不包含链接路径或参数。同一次测试中域名或别名相同时会加 `_2`、`_3` 等编号。不同次运行的同名文件可能被覆盖，需要保留历史结果时请先另存。诊断日志会尽量隐藏订阅链接，但仍可能含节点或本机信息，分享前请检查。为防止 Excel/WPS 把恶意节点名当作公式，以 `=`、`+`、`-` 或 `@` 等开头的外部文本可能会添加单引号前缀（单独的 `-` 占位符不变）。

`output.csv_file` 的默认值是 `output/result.csv`；在按来源拆分模式中，它用于确定目录和扩展名，并不生成合并的 `result.csv`。相对路径基于当前工作目录；双击 `run.bat` 时工作目录为脚本所在目录。显式设置其他路径或通过 `-o` 指定路径时，以指定路径为准。诊断日志有单独的配置目录。逐节点诊断中的内核日志来自进程级日志流，可能包含并发测试的其他节点，不能作为节点专属记录。

## v1.5.0 的变化

- **`测速说明` 列**：每行带宽后面会标明 `正常` / `触顶（已用满下载预算）` / `无速率` / `未测速`。
  `触顶` 代表这一行已经用满 `download_mb` 预算就停了，读数是**下界**，不能当作节点带宽上限来比较；
  想拿到更接近真实上限的数字，可调大 `speedtest.download_mb` 或 `timeout_sec`。可用
  `output.include_speed_note_column: false` 关闭该列。
- **`inputs.skip_placeholder_nodes`（默认关闭，仓库自带 config 已开启）**：识别订阅里夹带的
  「剩余流量：72 GB」「套餐到期：2026-12-01」「官网防失联发布页」这类信息行，只标记不测速，
  省掉每行 30 次延迟采样与最高 20MB 下载流量。行数仍严格 1:1，不会被删除；判定较保守，
  节点名同时含地区或线路关键词（香港、专线、中转…）时一律按真实节点处理。
- **`unlock.allow_insecure_geoip`（默认关闭）**：此前「机房 IP / 代理」等判定会走明文 HTTP 的
  ip-api.com，可被链路篡改。现在默认只用 HTTPS 源（ippure、ipapi.is、RIPEstat WHOIS）；
  确实需要 PTR 反查或 ip-api 的 proxy/hosting 标记时，再显式开启。
- 诊断日志目录与文件权限收紧为 `0700` / `0600`（内容含节点地址与错误链）。
- 内核版本号集中到 `config.CoreVersion` 一处；新增 tag 触发的 release 流水线，二进制不再入库。

## 常用命令

在程序所在目录打开 PowerShell：

```powershell
.\node-checker-windows-amd64.exe -validate -c config.yaml
.\node-checker-windows-amd64.exe -c config.yaml
.\node-checker-windows-amd64.exe -list-platforms
```

`-validate` 不测速。要修改并发、延迟采样或输出选项，可查看 `config.yaml` 的注释。部分订阅可能限制请求或随时变化；失败结果不代表其他网络环境一定无法使用。

## 从源码编译

`src` 包含源码、Go 模块文件和测试。安装 Go 1.27.0 或兼容的自动工具链后，在 `src` 目录运行 `go test ./...`，双击 `build.bat` 可构建 Windows 64 位程序；编译产物位于 `src\release`。

自动展开的 provider 仅允许直接访问公网 HTTP(S) 地址，并在拨号时检查解析结果及重定向；配置订阅前置代理时出于安全原因不自动展开 provider。主动配置的本地或内网订阅仍可使用。

## 隐私与流量提示

检测时会访问第三方服务，出口 IP 会暴露给相应服务。部分 IP 查询使用 ip-api.com 的免费 HTTP 接口：请求及响应未加密，可能被链路观察或篡改，结果不应作为高可信安全判断。节点测速产生实际流量；`download_mb` 限制的是每轮各并发流读取的响应体总量，并非网络总字节硬上限：协议开销、缓冲、失败后的备用地址和重试都会增加实际流量。订阅链接可能包含访问凭据，请勿分享配置或诊断日志；旧 Git 历史里的凭据不会因删除当前文件而消失。
