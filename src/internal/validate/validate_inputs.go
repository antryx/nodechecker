package validate

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/redact"
)

func checkInputs(res *Result, cfg *config.Config) {
	in := cfg.Inputs
	total := len(in.Subscriptions) + len(in.LocalFiles) + len(in.ManualNodes)
	if total == 0 {
		res.add(LevelWarn, "inputs", "三类节点来源全部为空，运行时将提示「未读取到任何待测节点」",
			"在 inputs.subscriptions 填订阅链接，或 inputs.local_files 填节点文件路径，或用命令行 -u / -f 临时指定")
	}

	seen := map[string]int{}
	hostSubs := map[string][]int{}
	var hostOrder []string
	providedSources := 0
	usableSources := 0
	for _, raw := range in.ManualNodes {
		if strings.TrimSpace(raw) != "" {
			providedSources++
			usableSources++
		}
	}
	for i, raw := range in.Subscriptions {
		u := strings.TrimSpace(raw)
		field := fmt.Sprintf("inputs.subscriptions[%d]", i)
		if u == "" {
			res.add(LevelWarn, field, "存在空白的订阅项", "删除该行或补全链接")
			continue
		}
		if strings.ContainsRune(u, ' ') {
			res.add(LevelError, field, "订阅链接包含空格（内容已隐藏）", "链接中间不能有空格，可能是换行粘贴时带入的")
		}
		if !strings.Contains(u, "://") {
			// 与 parser.EnsureScheme 保持同一口径：本机地址补 http，其余补 https。
			res.add(LevelWarn, field, "订阅链接缺少协议头（内容已隐藏）", "建议补成 https:// 开头；运行时本机地址（127.0.0.1 / localhost）按 http 处理，其余按 https 处理")
			u = parser.EnsureScheme(u)
		}
		parsed, err := url.Parse(u)
		if err != nil {
			res.add(LevelError, field, "订阅链接无法解析（内容已隐藏）", "检查链接中是否包含空格、中文引号或未转义字符")
			continue
		}
		if !validURLAuthority(parsed) {
			res.add(LevelError, field, "订阅链接的域名或端口无效（内容已隐藏）", "检查域名与端口（1–65535）")
		}
		providedSources++
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			res.add(LevelWarn, field, fmt.Sprintf("订阅链接使用了不支持的协议 %q（本来源将被跳过）", parsed.Scheme), "运行时仅支持 http:// 或 https:// 订阅，请确认链接协议")
		} else {
			usableSources++
		}
		if _, hasAlias := parser.AliasFor(in.SourceNames, u); !hasAlias {
			// 诊断日志与分源 CSV 都以「来源桶名」分目录；同主机多条订阅只能靠路径片段
			// 或短哈希区分。这里只给建议，不影响运行。
			if h := parsed.Hostname(); h != "" {
				if _, ok := hostSubs[h]; !ok {
					hostOrder = append(hostOrder, h)
				}
				hostSubs[h] = append(hostSubs[h], i)
			}
		}
		if n, dup := seen[u]; dup {
			res.add(LevelWarn, field, fmt.Sprintf("与第 %d 个订阅完全相同（会重复拉取并保留来源行；相同节点配置可复用同一次检测）", n+1),
				"1:1 模式下程序保留全部来源行；若确是笔误请删除")
		} else {
			seen[u] = i
		}
		pathQuery := strings.ToLower(parsed.Path + parsed.RawQuery)
		if strings.Contains(pathQuery, "token=") &&
			(strings.Contains(pathQuery, "token=xxx") || strings.Contains(pathQuery, "your_token")) {
			res.add(LevelWarn, field, "订阅链接里仍是示例占位 token", "把 YOUR_TOKEN 换成机场给你的真实 token")
		}
	}

	for _, h := range hostOrder {
		if idxs := hostSubs[h]; len(idxs) > 1 {
			fields := make([]string, len(idxs))
			for k, idx := range idxs {
				fields[k] = fmt.Sprintf("inputs.subscriptions[%d]", idx)
			}
			res.add(LevelInfo, strings.Join(fields, ", "),
				fmt.Sprintf("%d 条订阅同属主机 %s 且都未配别名：日志目录（logs/<来源名>/）与分源 CSV 只能靠路径片段或 4 位哈希区分", len(idxs), h),
				"在 inputs.source_names 为它们各配一个易读别名（键写订阅链接原文，值写别名），目录与文件名会直接用别名")
		}
	}

	for i, raw := range in.LocalFiles {
		p := strings.TrimSpace(raw)
		field := fmt.Sprintf("inputs.local_files[%d]", i)
		if p == "" {
			res.add(LevelWarn, field, "存在空白的本地文件项", "删除该行或补全路径")
			continue
		}
		info, err := os.Stat(p)
		switch {
		case err != nil:
			res.add(LevelWarn, field, fmt.Sprintf("文件不存在或不可读: %s", p),
				"相对路径是相对「当前工作目录」而不是 exe 所在目录；建议写绝对路径，或把文件放到 exe 同级目录并用文件名")
			continue
		case info.IsDir():
			res.add(LevelError, field, fmt.Sprintf("%s 是一个目录，不是节点文件", p), "请指向具体文件，如 nodes.txt / clash.yaml")
			continue
		}
		if info.Size() == 0 {
			res.add(LevelWarn, field, fmt.Sprintf("文件为空: %s", p), "确认导出节点文件时没有失败")
		}
		providedSources++
		if info.Size() > parser.MaxSubscriptionBytes {
			res.add(LevelWarn, field, fmt.Sprintf("文件超过 %d MiB 读取上限（%.1f MB），本来源将被跳过", parser.MaxSubscriptionBytes>>20, float64(info.Size())/(1024*1024)),
				"请拆分文件或过滤无效节点后再测")
		} else {
			usableSources++
			if info.Size() > 32*1024*1024 {
				res.add(LevelWarn, field, fmt.Sprintf("文件体积较大（%.1f MB），解析可能较慢", float64(info.Size())/(1024*1024)),
					"若只是测试，建议先用少量节点验证流程")
			}
		}
	}
	if providedSources > 0 && usableSources == 0 {
		res.add(LevelError, "inputs", "所有已提供的节点来源均确定不可读取（不支持的协议或超过读取上限）", "请至少保留一个合法的 HTTP(S) 订阅、未超限本地文件或手动节点")
	}

	for i, raw := range in.ManualNodes {
		s := strings.TrimSpace(raw)
		field := fmt.Sprintf("inputs.manual_nodes[%d]", i)
		if s == "" {
			res.add(LevelWarn, field, "存在空白的手动节点项", "删除该行")
			continue
		}
		// 与解析器共用同一份协议清单（通过 parser.IsKnownLinkScheme 查询），避免这里漏掉新协议而误报警告。
		scheme, _, hasScheme := strings.Cut(s, "://")
		ok := hasScheme && parser.IsKnownLinkScheme(scheme)
		isFlowObj := strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")
		if !ok && !strings.Contains(s, "=") && !isFlowObj {
			res.add(LevelWarn, field, fmt.Sprintf("无法识别的节点写法: %s", truncateRunes(s, 40)),
				"应为分享链接（如 vless:// / ss:// / hysteria2://）或 Surge/Surfboard 的 `名字 = 协议, 地址, 端口, ...` 行")
		}
		if strings.ContainsAny(s, "「」“”") {
			res.add(LevelWarn, field, "包含中文引号", "中文引号不是 YAML 的引号，请改用英文双引号并整体转义")
		}
	}

	if in.SubTimeoutSec > config.MaxNodeTimeoutSec {
		res.add(LevelError, "inputs.sub_timeout_sec", fmt.Sprintf("订阅超时超出 64 位时长上限（%d 秒）", in.SubTimeoutSec),
			fmt.Sprintf("请不超过 %d 秒，避免 time.Duration 换算回绕", config.MaxNodeTimeoutSec))
	}
	if len(in.Subscriptions) > 0 && in.SubTimeoutSec < 5 {
		res.add(LevelWarn, "inputs.sub_timeout_sec", fmt.Sprintf("超时时间过短（%d 秒）", in.SubTimeoutSec),
			"机场订阅在国内网络下常常需要 10 秒以上，建议 20~30")
	}
	if in.SubProxy != "" {
		if err := parser.ValidateSubscriptionProxy(in.SubProxy); err != nil {
			res.add(LevelError, "inputs.sub_proxy", fmt.Sprintf("前置代理地址不合法: %s", redact.Text(in.SubProxy)),
				"格式应为 http://127.0.0.1:7890 或 socks5://127.0.0.1:7891")
		}
	}
}

func checkNetwork(res *Result, cfg *config.Config) {
	n := cfg.Network
	// 已删除的配置键：旧配置仍可解析，但值被忽略。
	if n.LegacySkipGeo != nil {
		res.add(LevelWarn, "network.skip_geo", "该配置项已删除，此值被忽略", "跳过基础落地 IP/地区探测请用命令行 -no-geo")
	}
	if n.Concurrent > 64 {
		res.add(LevelWarn, "network.concurrent", fmt.Sprintf("节点并发数偏大（%d）", n.Concurrent),
			"家庭宽带建议 8~16；过高会导致握手互相抢占，所有节点延迟一起变差")
	}
	if n.Concurrent <= 2 {
		res.add(LevelInfo, "network.concurrent", fmt.Sprintf("节点并发数偏小（%d）", n.Concurrent), "节点多时测速会非常慢，建议 8~16")
	}
	if cfg.SpeedTest.Enabled {
		if n.SpeedConcurrent > n.Concurrent {
			res.add(LevelWarn, "network.speed_concurrent", fmt.Sprintf("测速并发（%d）大于节点并发（%d），多节点并行下载会分摊带宽", n.SpeedConcurrent, n.Concurrent),
				"把 speed_concurrent 设为 2~4 通常更稳定")
		}
		if n.SpeedConcurrent >= 8 {
			res.add(LevelWarn, "network.speed_concurrent", fmt.Sprintf("同时测速节点过多（%d）", n.SpeedConcurrent),
				"多个节点同时下载会平分你的宽带，导致每个节点的带宽都被低估，建议 2~4")
		}
	}
	if n.NodeTimeoutSec > config.MaxNodeTimeoutSec {
		res.add(LevelError, "network.node_timeout_sec", fmt.Sprintf("单节点总预算超出 64 位时长上限（%d 秒）", n.NodeTimeoutSec),
			fmt.Sprintf("请设为 0（不限时）或不超过 %d 秒（推荐 120~180）", config.MaxNodeTimeoutSec))
	}
	if n.NodeTimeoutSec > 0 && n.NodeTimeoutSec < 60 {
		res.add(LevelWarn, "network.node_timeout_sec", fmt.Sprintf("单节点总预算过短（%d 秒）", n.NodeTimeoutSec),
			"慢节点（TTFB 2s 左右）正常走完一轮就可能要 100 秒以上，预算太短会在测速阶段把它截断成 0.00；建议 120~180，0 表示不限制")
	}
	if len(n.DNSServers) == 0 {
		res.add(LevelWarn, "network.dns_servers", "未配置 DNS 服务器", "建议保留 223.5.5.5 / 119.29.29.29 / 1.1.1.1 / 8.8.8.8")
	}
	for i, d := range n.DNSServers {
		if !looksLikeIP(d) && !looksLikeDoH(d) {
			res.add(LevelWarn, fmt.Sprintf("network.dns_servers[%d]", i), fmt.Sprintf("不是合法 IP 或 DoH 地址: %s", d), "如 223.5.5.5、8.8.8.8 或 https://dns.google/dns-query")
		}
	}
}

func checkLatency(res *Result, cfg *config.Config) {
	l := cfg.Latency
	if !l.Enabled {
		res.add(LevelInfo, "latency.enabled", "已关闭延迟检测，TTFB 将无法反映真实情况", "除非只需 IP 情报结果，否则建议开启")
	}
	if l.TimeoutMS > config.MaxLatencyTimeoutMS {
		res.add(LevelError, "latency.timeout_ms", fmt.Sprintf("单次探测超时超出安全上限（%d ms，最大 %d）", l.TimeoutMS, config.MaxLatencyTimeoutMS),
			"请改用可表示的毫秒值，避免 time.Duration 换算溢出")
	} else if l.TimeoutMS < 1000 {
		res.add(LevelWarn, "latency.timeout_ms", fmt.Sprintf("单次探测超时过短（%d ms）", l.TimeoutMS), "跨境节点冷启动常需 2~5 秒，建议 3000~5000")
	} else if l.TimeoutMS > 15000 {
		res.add(LevelWarn, "latency.timeout_ms", fmt.Sprintf("单次探测超时过长（%d ms）", l.TimeoutMS), "死节点会长时间占用并发槽位，建议不超过 8000")
	}
	if !validHTTPURL(l.ProbeURL) {
		res.add(LevelError, "latency.probe_url", "主探测地址必须以 http:// 或 https:// 开头", "推荐 https://cp.cloudflare.com/generate_204")
	}
	if !validHTTPURL(l.FallbackProbeURL) {
		res.add(LevelError, "latency.fallback_probe_url", "备用探测地址必须以 http:// 或 https:// 开头", "推荐 https://www.gstatic.com/generate_204")
	}
	if l.Samples <= 1 {
		res.add(LevelInfo, "latency.samples", "只采样 1 次：单次冷启动样本的抖动 p10~p90 约 0.38~1.82 倍，按 TTFB 排序不稳",
			"建议保持默认 2（取两次冷启动的最小值），代价只是每个节点多一次握手")
	}
	if strings.Contains(l.ProbeURL, "gstatic") || strings.Contains(strings.ToLower(l.ProbeURL), "google") {
		res.add(LevelInfo, "latency.probe_url", "使用 Google 探测地址在国内部分网络下会额外增加延迟",
			"国内环境建议用 https://cp.cloudflare.com/generate_204 作为主探测地址")
	}
}

func checkSpeed(res *Result, cfg *config.Config) {
	s := cfg.SpeedTest
	if !s.Enabled {
		res.add(LevelInfo, "speedtest.enabled", "已关闭带宽测速，CSV 中「带宽」列将全部为 0.00", "试试 -no-speed 更快，但报表会失去带宽信息")
		return
	}
	if s.DownloadMB > config.MaxSpeedDownloadMB {
		res.add(LevelError, "speedtest.download_mb", fmt.Sprintf("单次测速响应体预算超出 64 位字节上限（%d MB）", s.DownloadMB),
			fmt.Sprintf("请设为 1~%d（推荐 10~30）", config.MaxSpeedDownloadMB))
	} else if s.DownloadMB > 200 {
		res.add(LevelWarn, "speedtest.download_mb", fmt.Sprintf("单次测速响应体预算过大（%d MB，换源和重测另计）", s.DownloadMB),
			"节点较多且开启重测/换源时会成倍消耗套餐流量，建议 10~30")
	}
	if s.DownloadMB < 5 {
		res.add(LevelInfo, "speedtest.download_mb", fmt.Sprintf("单次测速响应体预算较小（%d MB）", s.DownloadMB), "样本太小会让测速结果抖动，建议 10~30")
	}
	if s.TimeoutSec > config.MaxSpeedTimeoutSec {
		res.add(LevelError, "speedtest.timeout_sec", fmt.Sprintf("单节点测速超时超出 64 位时长上限（%d 秒）", s.TimeoutSec),
			fmt.Sprintf("请设为 1~%d（推荐 8~15）", config.MaxSpeedTimeoutSec))
	} else if s.TimeoutSec > 60 {
		res.add(LevelWarn, "speedtest.timeout_sec", fmt.Sprintf("单节点测速超时过长（%d 秒）", s.TimeoutSec), "建议 8~15 秒，配合 download_mb 共同控制流量与耗时")
	}
	if s.Streams > config.MaxSpeedStreams {
		res.add(LevelError, "speedtest.streams", fmt.Sprintf("单节点并发流数超出安全上限（%d）", s.Streams),
			fmt.Sprintf("请设为 1~%d（多流通常 2~4 已足够）", config.MaxSpeedStreams))
	} else if s.Streams > 4 {
		res.add(LevelWarn, "speedtest.streams", fmt.Sprintf("单节点并发流数过大（%d）", s.Streams), "多流会争抢同一节点带宽，2~4 已足够")
	}
	urls := append([]string{s.DownloadURL}, s.FallbackURLs...)
	nonEmptyURLs := 0
	for i, u := range urls {
		field := "speedtest.download_url"
		if i > 0 {
			field = fmt.Sprintf("speedtest.fallback_urls[%d]", i-1)
		}
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		nonEmptyURLs++
		if !validHTTPURL(u) {
			res.add(LevelError, field, "测速地址不是有效的 HTTP(S) URL（内容已隐藏）", "检查协议、域名和端口")
		}
	}
	if nonEmptyURLs == 0 {
		res.add(LevelError, "speedtest.download_url", "主测速地址与备用测速地址均为空", "填写至少一个可下载的 HTTP(S) 测速地址，或直接使用默认的 speed.cloudflare.com")
	}
}
