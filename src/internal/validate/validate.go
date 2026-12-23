// Package validate 实现 `-validate`：在不发起任何网络请求的前提下静态检查 config.yaml，
// 把「跑到一半才报错」的问题（平台 ID 拼错、文件不存在、URL 写错、并发值越界、YAML 未知字段…）
// 提前统一列出，并给出可执行的修正建议。
package validate

import (
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/unlock"
)

// Level 问题级别
type Level int

const (
	LevelError Level = iota // 会导致运行失败或结果不可信，必须修复
	LevelWarn               // 能跑但很可能不是你想要的效果
	LevelInfo               // 优化建议
)

// String 供测试及调试以 %s / %v 打印可读级别（go vet printf 检查依赖此方法）。
func (l Level) String() string {
	switch l {
	case LevelError:
		return "错误"
	case LevelWarn:
		return "警告"
	default:
		return "建议"
	}
}

// Issue 单条校验结果
type Issue struct {
	Level      Level
	Field      string
	Problem    string
	Suggestion string
}

// Result 校验汇总
type Result struct {
	Issues  []Issue
	Summary []string
}

func (r *Result) add(level Level, field, problem, suggestion string) {
	r.Issues = append(r.Issues, Issue{Level: level, Field: field, Problem: problem, Suggestion: suggestion})
}

// Counts 按级别统计
func (r *Result) Counts() (errCount, warnCount, infoCount int) {
	for _, is := range r.Issues {
		switch is.Level {
		case LevelError:
			errCount++
		case LevelWarn:
			warnCount++
		default:
			infoCount++
		}
	}
	return
}

// OK 是否存在阻断性错误
func (r *Result) OK() bool {
	e, _, _ := r.Counts()
	return e == 0
}

// Config 校验指定配置文件。
func Config(path string) *Result {
	return ConfigWith(path, nil)
}

// ConfigWith 校验指定配置文件，并在语义校验前应用运行时使用的命令行覆盖项。
// applyOverrides 只应修改配置，不应发起网络请求或执行其他运行时副作用。
func ConfigWith(path string, applyOverrides func(*config.Config)) *Result {
	res := &Result{}

	info, err := os.Stat(path)
	if err != nil {
		res.add(LevelError, "config", fmt.Sprintf("配置文件 %s 不存在或不可读: %v", path, err),
			"确认文件名与路径；程序会优先在当前目录查找 config.yaml，其次在 exe 同级目录查找。也可以用 -c 显式指定")
		return res
	}
	if info.IsDir() {
		res.add(LevelError, "config", fmt.Sprintf("指定的路径 %s 是一个目录，不是 config.yaml 文件", path), "请用 -c 指向具体的 .yaml 文件")
		return res
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		res.add(LevelError, "config", fmt.Sprintf("读取配置文件失败: %v", err), "检查文件是否被其他程序占用、是否有读取权限")
		return res
	}
	text := string(raw)
	if strings.Contains(text, "\u00a0") {
		res.add(LevelWarn, "config", "文件中存在不换行空格（NBSP，常见于从网页/微信复制的内容）",
			"请重新输入该处内容，NBSP 会让 YAML 解析出的值带上隐藏字符，导致 URL 或平台 ID 匹配失败")
	}

	// 1) 结构体严格解析：捕获未知字段（多为拼写错误，且默认会被静默忽略）
	var probe config.Config
	dec := yaml.NewDecoder(strings.NewReader(text))
	dec.KnownFields(true)
	if err := dec.Decode(&probe); err != nil && err != io.EOF {
		msg := err.Error()
		if strings.Contains(msg, "field") && strings.Contains(msg, "not found") {
			res.add(LevelError, "config", fmt.Sprintf("存在未知或拼写错误的配置项: %s", msg),
				"对照 config.yaml 注释检查字段名（大小写与下划线都必须一致），或删除该字段使用默认值")
		} else if strings.Contains(strings.ToLower(msg), "tab") {
			res.add(LevelError, "config", fmt.Sprintf("YAML 缩进含制表符（Tab）导致解析失败: %s", msg),
				"YAML 规范禁止用 Tab 缩进，请仅把对应缩进位置的 Tab 替换为 2 个空格")
		} else {
			res.add(LevelError, "config", fmt.Sprintf("YAML 语法解析失败: %s", msg),
				"常见原因：缩进层级不一致、冒号后缺少空格、值里含未加引号的 # 或 :、中文引号。可用在线 YAML 校验器辅助排查")
		}
	}

	cfg, loadErr := config.LoadBytes(raw)
	if loadErr != nil {
		res.add(LevelError, "config", fmt.Sprintf("加载配置失败: %v", loadErr), "先修复上面的 YAML 语法/字段问题")
		return res
	}
	if applyOverrides != nil {
		applyOverrides(cfg)
	}

	// 原始负值会被 Load.Normalize 静默修正；展示最终值时要包含 CLI 覆盖。
	checkNormalizedNegativeValues(res, &probe, cfg)

	// 规范化前的原值用于提示实际截断，运行时仍保持上限 3。
	if probe.Advanced.Retry.MaxAttempts > 3 {
		res.add(LevelWarn, "advanced.retry.max_attempts", fmt.Sprintf("尝试次数 %d 超过上限", probe.Advanced.Retry.MaxAttempts), "程序将按 3 次执行；建议设为 2")
	}
	checkInputs(res, cfg)
	checkNetwork(res, cfg)
	checkLatency(res, cfg)
	checkSpeed(res, cfg)
	checkUnlock(res, cfg)
	checkOutput(res, cfg)
	checkAdvanced(res, cfg)
	checkProxyEnv(res)

	res.Summary = append(res.Summary,
		fmt.Sprintf("节点来源：订阅 %d 个 / 本地文件 %d 个 / 手动粘贴 %d 条",
			len(cfg.Inputs.Subscriptions), len(cfg.Inputs.LocalFiles), len(cfg.Inputs.ManualNodes)),
		fmt.Sprintf("解锁检测：%s（实际生效 %d 项）", onOff(cfg.Unlock.Enabled), activePlatformCount(cfg)),
		fmt.Sprintf("带宽测速：%s（每次尝试单地址预算 %d MB，换源与重测另计）", onOff(cfg.SpeedTest.Enabled), cfg.SpeedTest.DownloadMB),
		fmt.Sprintf("失败自动重测：%s（最多 %d 次尝试）", onOff(cfg.Advanced.Retry.Enabled), max(cfg.Advanced.Retry.MaxAttempts, 1)),
		fmt.Sprintf("诊断日志：%s（目录 %s）", onOff(cfg.Advanced.Logs.Enabled), cfg.Advanced.Logs.Dir),
		fmt.Sprintf("详细诊断：%s（逐节点链路 / 内核日志）", onOff(cfg.Advanced.Debug)),
		"导出模式：始终按来源拆分为独立 CSV",
	)
	return res
}

// 仅提示负值：零值可能有约定含义（例如 node_timeout_sec=0 表示不限时）。
// 不更改运行时的回退策略，也不将本提示作为阻断性错误。
func checkNormalizedNegativeValues(res *Result, raw, effective *config.Config) {
	values := []struct {
		field          string
		raw, effective int
	}{
		{"inputs.sub_timeout_sec", raw.Inputs.SubTimeoutSec, effective.Inputs.SubTimeoutSec},
		{"network.concurrent", raw.Network.Concurrent, effective.Network.Concurrent},
		{"network.speed_concurrent", raw.Network.SpeedConcurrent, effective.Network.SpeedConcurrent},
		{"network.node_timeout_sec", raw.Network.NodeTimeoutSec, effective.Network.NodeTimeoutSec},
		{"latency.ping_count", raw.Latency.PingCount, effective.Latency.PingCount},
		{"latency.timeout_ms", raw.Latency.TimeoutMS, effective.Latency.TimeoutMS},
		{"speedtest.download_mb", raw.SpeedTest.DownloadMB, effective.SpeedTest.DownloadMB},
		{"speedtest.timeout_sec", raw.SpeedTest.TimeoutSec, effective.SpeedTest.TimeoutSec},
		{"speedtest.streams", raw.SpeedTest.Streams, effective.SpeedTest.Streams},
		{"unlock.concurrent", raw.Unlock.Concurrent, effective.Unlock.Concurrent},
		{"unlock.timeout_sec", raw.Unlock.TimeoutSec, effective.Unlock.TimeoutSec},
		{"unlock.retries", raw.Unlock.Retries, effective.Unlock.Retries},
		{"advanced.retry.max_attempts", raw.Advanced.Retry.MaxAttempts, effective.Advanced.Retry.MaxAttempts},
		{"advanced.debug_log_max_per_node", raw.Advanced.DebugLogMaxPerNode, effective.Advanced.DebugLogMaxPerNode},
	}
	for _, v := range values {
		if v.raw < 0 {
			res.add(LevelWarn, v.field, fmt.Sprintf("配置文件中的负值 %d 会被规范化；当前实际值为 %d（含命令行覆盖）", v.raw, v.effective), "确认配置是否为笔误；需要时改为有效值")
		}
	}
}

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
		res.add(LevelInfo, "latency.enabled", "已关闭延迟检测，TTFB / P95 将无法反映真实情况", "除非只需解锁结果，否则建议开启")
	}
	// 安全上限必须无条件校验：运行时对超限 ping_count 是硬报错（见 main.go），
	// 只在启用时报错会让「关闭延迟检测 + 超限」在 -validate 放行、正式运行时退出。
	// 调优警告（过多/偏少）仍只在启用时给出（CON16）。
	if l.PingCount > config.MaxLatencyPingCount {
		res.add(LevelError, "latency.ping_count", fmt.Sprintf("采样次数超出安全上限（%d，最大 %d）", l.PingCount, config.MaxLatencyPingCount),
			fmt.Sprintf("请设为 1~%d；30~50 次通常已足够", config.MaxLatencyPingCount))
	} else if l.Enabled && l.PingCount > 100 {
		res.add(LevelWarn, "latency.ping_count", fmt.Sprintf("采样次数过多（%d）", l.PingCount), "30~50 次已足够，再多只增加耗时")
	}
	if l.Enabled && l.PingCount < 20 {
		res.add(LevelWarn, "latency.ping_count", fmt.Sprintf("采样次数偏少（%d）", l.PingCount),
			"有效样本不足 20 个时不会显示 P95（导出为 -）；建议设 30")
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
	if strings.Contains(l.ProbeURL, "gstatic") || strings.Contains(strings.ToLower(l.ProbeURL), "google") {
		res.add(LevelInfo, "latency.probe_url", "使用 Google 探测地址在国内部分网络下会额外增加延迟",
			"国内环境建议用 https://cp.cloudflare.com/generate_204 作为主探测地址")
	}
}

func checkSpeed(res *Result, cfg *config.Config) {
	s := cfg.SpeedTest
	if math.IsNaN(s.TotalSpeedLimitMiBS) || math.IsInf(s.TotalSpeedLimitMiBS, 0) ||
		s.TotalSpeedLimitMiBS < 0 || s.TotalSpeedLimitMiBS > config.MaxTotalSpeedLimitMiBS {
		res.add(LevelError, "speedtest.total_speed_limit_mib_s", "全局限速必须是有限的非负数值，且不得超出安全上限",
			fmt.Sprintf("请设为 0（不限速）或不超过 %.0f MiB/s", config.MaxTotalSpeedLimitMiBS))
	}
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
	if s.TotalSpeedLimitMiBS > 0 {
		res.add(LevelInfo, "speedtest.total_speed_limit_mib_s", fmt.Sprintf("已开启全局限速（%.1f MiB/s）", s.TotalSpeedLimitMiBS),
			"限速会让所有节点的带宽读数偏低，只有在防止占满家宽时才需要开启")
	}
}

func checkUnlock(res *Result, cfg *config.Config) {
	u := cfg.Unlock
	// timeout_sec / retries 的安全上限必须无条件校验：运行时是硬报错（见 main.go），
	// 只在启用时校验会让「关闭解锁检测 + 超限」在 -validate 放行、正式运行时退出。
	// 平台清单校验与调优警告仍随 Enabled 门控。
	if u.TimeoutSec > config.MaxNodeTimeoutSec {
		res.add(LevelError, "unlock.timeout_sec", fmt.Sprintf("单平台超时超出 64 位时长上限（%d 秒）", u.TimeoutSec),
			fmt.Sprintf("请不超过 %d 秒，避免 time.Duration 换算回绕", config.MaxNodeTimeoutSec))
	}
	if int64(u.Retries) > config.MaxUnlockRetries {
		res.add(LevelError, "unlock.retries", fmt.Sprintf("重试次数超出安全退避范围（%d）", u.Retries),
			fmt.Sprintf("请不超过 %d，避免重试计数或退避时间溢出", config.MaxUnlockRetries))
	}
	if !u.Enabled {
		res.add(LevelInfo, "unlock.enabled", "已关闭解锁检测，CSV 中不会有任何流媒体/AI 列", "除非只关心带宽，否则建议开启")
		return
	}
	platforms := u.Platforms
	if len(platforms) == 0 {
		res.add(LevelError, "unlock.platforms", "未列出任何平台 ID", "至少填写一个平台 ID（用 -list-platforms 查看公开可用 ID）")
	}
	seen := map[string]int{}
	coverageWarned := false
	for i, pid := range platforms {
		field := quotedIndexField("unlock.platforms", i)
		trimmed := strings.TrimSpace(pid)
		if trimmed == "" {
			res.add(LevelWarn, field, "存在空白平台项", "删除该行")
			continue
		}
		def, ok := unlock.GetPlatform(trimmed)
		if !ok {
			res.add(LevelError, field, fmt.Sprintf("未知平台 ID: %q", trimmed), suggestPlatform(trimmed))
			continue
		}
		if n, dup := seen[def.ID]; dup {
			res.add(LevelWarn, field, fmt.Sprintf("平台 %q 重复出现（第 %d 项已存在）", def.ID, n+1),
				"CSV 只输出一列（按规范化 ID 去重），删掉其中一个以免误解")
		} else {
			seen[def.ID] = i
		}
		if def.ID == "ip_coverage" && !coverageWarned {
			res.add(LevelWarn, field, "核验覆盖未列入公开平台清单，当前已显式启用", "如只需诊断，可删除该项并用 -debug 查看 IP 情报源覆盖，不会增加额外请求")
			coverageWarned = true
		}
		if def.Category == unlock.CategoryRisk && !def.Hidden {
			res.add(LevelInfo, field, fmt.Sprintf("平台 %q 属于 IP 属性类检测（依赖外部 IP 情报服务）", def.ID), "若只需要流媒体结果，可以关闭以减少请求量")
		}
	}
	if u.Concurrent > 16 {
		res.add(LevelWarn, "unlock.concurrent", fmt.Sprintf("单节点内并发平台数过大（%d）", u.Concurrent), "过大会触发平台风控（尤其 ChatGPT），建议 4~8")
	}
	if u.TimeoutSec > 25 {
		res.add(LevelWarn, "unlock.timeout_sec", fmt.Sprintf("单平台超时过长（%d 秒）", u.TimeoutSec), "解锁检测是「短请求」，10 秒足够；过长只会让死节点拖慢整体")
	}
	if u.Retries > 3 {
		res.add(LevelWarn, "unlock.retries", fmt.Sprintf("重试次数过多（%d）", u.Retries), "配合全平台检测会产生大量冗余请求，建议 1~2")
	}
}

// Windows drive letters may contain exactly one colon at position 1. Other
// colons and control characters are invalid in Windows file paths.
func hasInvalidWindowsPathChars(path string) bool {
	for i, r := range path {
		if r < 0x20 || strings.ContainsRune(`*?"<>|`, r) {
			return true
		}
		if r == ':' && !(i == 1 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'))) {
			return true
		}
	}
	return false
}

func checkOutput(res *Result, cfg *config.Config) {
	o := cfg.Output
	field := "output.csv_file"

	if of := strings.TrimSpace(o.CSVFile); of == "" {
		res.add(LevelError, field, "输出文件名为空", "填写如 result.csv 或 result_{time}.csv")
	} else {
		staticDir := filepath.Dir(of)
		if staticDir != "." && staticDir != "" && !strings.Contains(staticDir, "{time}") && !strings.Contains(staticDir, "{source}") {
			if info, err := os.Stat(staticDir); err != nil {
				if os.IsNotExist(err) {
					res.add(LevelWarn, field, fmt.Sprintf("输出目录 %s 不存在（程序会自动创建）", staticDir), "若希望改写请在 config.yaml 里调整路径")
				} else {
					res.add(LevelWarn, field, fmt.Sprintf("无法访问输出目录 %s: %v", staticDir, err), "请检查目录权限或路径")
				}
			} else if !info.IsDir() {
				res.add(LevelError, field, fmt.Sprintf("输出目录路径 %s 已存在且不是目录", staticDir), "请删除同名文件或改用其他目录")
			}
		}
		if hasInvalidWindowsPathChars(of) {
			level := LevelError
			// A colon or non-NUL control character may be a valid Unix path.
			// Retain the existing cross-platform errors for * ? " < > |.
			if runtime.GOOS != "windows" && !strings.ContainsRune(of, 0) && !strings.ContainsAny(of, `*?"<>|`) {
				level = LevelWarn
			}
			res.add(level, field, fmt.Sprintf("输出文件名包含 Windows 非法字符: %q", of), "Windows 路径仅允许盘符后的冒号，文件名不能包含控制字符或 * ? \" < > |")
		}
		if !strings.HasSuffix(strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(of, "{time}", "x"), "{source}", "x")), ".csv") {
			res.add(LevelInfo, field, "输出文件后缀不是 .csv", "Excel / WPS 主要通过后缀识别文件类型，建议保持 .csv")
		}
	}
	for key, alias := range cfg.Inputs.SourceNames {
		if strings.TrimSpace(alias) == "" {
			res.add(LevelWarn, "inputs.source_names", fmt.Sprintf("来源别名 %q 的值为空", redact.Source(key)), "填写一个易读的名字，如 机场A")
		}
	}

	if !o.UTF8BOM {
		res.add(LevelWarn, "output.utf8_bom", "已关闭 UTF-8 BOM，Windows 下用 Excel 双击打开很可能中文乱码", "保持 utf8_bom: true")
	}
}

func checkAdvanced(res *Result, cfg *config.Config) {
	a := cfg.Advanced

	if a.Retry.Enabled {
		if !a.Retry.RetryDead && !a.Retry.RetryZeroSpeed {
			res.add(LevelWarn, "advanced.retry.enabled", "启用了重测但两个触发条件都关闭了，等于没开", "打开 retry_dead 或 retry_zero_speed")
		}
		if !a.Retry.RetryDead {
			res.add(LevelInfo, "advanced.retry.retry_dead", "不会重测不可达节点", "机场入口偶尔抖动很常见，建议保持开启")
		}
	} else {
		res.add(LevelInfo, "advanced.retry.enabled", "未启用失败自动重测，偶发抖动会被如实记为 0 分",
			"开启后可以显著减少「明明能用却显示不通」的误判")
	}

	if a.Debug {
		res.add(LevelInfo, "advanced.debug",
			"详细诊断已开启：逐节点链路、失败明细与 Mihomo 内核日志都会落盘",
			"等价于命令行 -debug；仅在排查问题时开启，日常跑测会明显变慢并占用磁盘，日志含节点名与来源，分享前请脱敏")
	}

	if a.Logs.Enabled {
		dir := strings.TrimSpace(a.Logs.Dir)
		if dir == "" {
			res.add(LevelWarn, "advanced.logs.dir", "日志目录为空（程序会回退到默认目录 logs）", "建议显式写 logs 或绝对路径")
		} else if hasInvalidWindowsPathChars(dir) {
			level := LevelError
			if runtime.GOOS != "windows" && !strings.ContainsRune(dir, 0) && !strings.ContainsAny(dir, `*?"<>|`) {
				level = LevelWarn
			}
			res.add(level, "advanced.logs.dir", fmt.Sprintf("日志目录包含 Windows 非法字符: %s", dir), "Windows 路径不能包含控制字符、* ? \" < > | 或盘符之外的 :")
		} else {
			if info, err := os.Stat(dir); err == nil && !info.IsDir() {
				res.add(LevelError, "advanced.logs.dir", "日志路径已存在且不是目录", "请选择一个目录")
			} // 静态校验不创建目录；写权限以实际运行结果为准。
		}
	}

	if a.DebugLogMaxPerNode > 2000 {
		res.add(LevelWarn, "advanced.debug_log_max_per_node", fmt.Sprintf("单节点日志行数上限过大（%d）", a.DebugLogMaxPerNode),
			"节点多时日志体积会很大，200~500 足够定位问题")
	}
}

// checkProxyEnv 提醒系统代理环境变量存在（程序会忽略它）
func checkProxyEnv(res *Result) {
	for _, env := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			res.add(LevelInfo, "env."+env, fmt.Sprintf("检测到系统代理环境变量 %s=%s（程序连接节点和直接拉取订阅时均忽略它）", env, "[已隐藏]"),
				"如需通过代理拉取订阅，请用 inputs.sub_proxy 精确指定")
			break
		}
	}
}

// suggestPlatform 为拼错的平台 ID 给出最接近的正确 ID
func suggestPlatform(input string) string {
	lower := strings.ToLower(strings.TrimSpace(input))
	// 常见拼写纠正仅给建议；不会把它们当作有效 ID。
	shortForms := map[string]string{
		"gpt": "chatgpt_web",
		"ip":  "ip_usage", "ipcategory": "ip_usage",
	}
	if v, ok := shortForms[lower]; ok {
		return fmt.Sprintf("是不是想写 %q？（可用 -list-platforms 查看公开 ID 与列名）", v)
	}
	best := ""
	bestDistance := 1 << 30
	for _, id := range unlock.AllPlatformIDs() {
		if len(lower) >= 3 && strings.Contains(id, lower) {
			return fmt.Sprintf("是不是想写 %q？（可用 -list-platforms 查看公开 ID 与列名）", id)
		}
		d := levenshtein(lower, id)
		if d < bestDistance {
			bestDistance = d
			best = id
		}
	}
	if best != "" && bestDistance <= 3 {
		return fmt.Sprintf("是不是想写 %q？（可用 -list-platforms 查看公开 ID 与列名）", best)
	}

	return "可用 -list-platforms 查看公开内置平台 ID 与对应 CSV 列名"
}

// quotedIndexField 生成形如 unlock.platforms["3"] 的字段名：
// 带引号可以避免 [1] 被误认为是 [10]/[11] 的前缀，也便于用户直接在配置文件里定位。
func quotedIndexField(prefix string, i int) string {
	return fmt.Sprintf("%s[%q]", prefix, strconv.Itoa(i))
}

// activePlatformCount 与运行时（unlock.ActivePlatformIDs / 启动参数行 / CSV 列）使用同一口径，
// 并只统计能解析到内置检测器的 ID，避免拼错的 ID 计入「实际生效」。
func activePlatformCount(cfg *config.Config) int {
	seen := make(map[string]struct{})
	for _, pid := range unlock.ActivePlatformIDs(cfg.Unlock.Enabled, cfg.Unlock.Platforms) {
		if def, ok := unlock.GetPlatform(pid); ok {
			seen[def.ID] = struct{}{}
		}
	}
	return len(seen)
}

func looksLikeIP(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddrPort(s); err == nil {
		return true
	}
	return false
}

func looksLikeDoH(s string) bool {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || !validURLAuthority(u) {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "tls", "quic":
		return true
	default:
		return false
	}
}

func onOff(b bool) string {
	if b {
		return "开启"
	}
	return "关闭"
}

// truncateRunes 按 rune 数截断并追加省略号「…」，用于终端警告里的用户输入片段。
func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

// validURLAuthority 检查 URL 的主机和显式端口；不输出可能包含凭据的 URL。
func validURLAuthority(u *url.URL) bool {
	if u == nil || u.Hostname() == "" {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		return err == nil && n > 0 && n <= 65535
	}
	return true
}

// validHTTPURL 校验探测地址，避免只匹配前缀并泄露 URL 参数。
func validHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && validURLAuthority(u) && u.User == nil
}
