// Package validate 实现 `-validate`：在不发起任何网络请求的前提下静态检查 config.yaml，
// 把「跑到一半才报错」的问题（平台 ID 拼错、文件不存在、URL 写错、并发值越界、YAML 未知字段…）
// 提前统一列出，并给出可执行的修正建议。
package validate

import (
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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
	if strings.ContainsRune(text, '\t') {
		res.add(LevelWarn, "config", "文件中存在制表符（Tab）缩进",
			"YAML 规范禁止用 Tab 缩进，请把 Tab 全部替换为 2 个空格，否则可能出现「解析到一半字段丢失」的诡异问题")
	}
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
		} else {
			res.add(LevelError, "config", fmt.Sprintf("YAML 语法解析失败: %s", msg),
				"常见原因：缩进层级不一致、冒号后缺少空格、值里含未加引号的 # 或 :、中文引号。可用在线 YAML 校验器辅助排查")
		}
	}

	cfg, loadErr := config.Load(path)
	if loadErr != nil {
		res.add(LevelError, "config", fmt.Sprintf("加载配置失败: %v", loadErr), "先修复上面的 YAML 语法/字段问题")
		return res
	}
	if applyOverrides != nil {
		applyOverrides(cfg)
	}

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
	checkCloudflareEnv(res)

	res.Summary = append(res.Summary,
		fmt.Sprintf("节点来源：订阅 %d 个 / 本地文件 %d 个 / 手动粘贴 %d 条",
			len(cfg.Inputs.Subscriptions), len(cfg.Inputs.LocalFiles), len(cfg.Inputs.ManualNodes)),
		fmt.Sprintf("解锁检测：%s（实际生效 %d 项）", onOff(cfg.Unlock.Enabled), activePlatformCount(cfg)),
		fmt.Sprintf("带宽测速：%s（单节点上限 %d MB）", onOff(cfg.SpeedTest.Enabled), cfg.SpeedTest.DownloadMB),
		fmt.Sprintf("失败自动重测：%s（最多 %d 次尝试）", onOff(cfg.Advanced.Retry.Enabled), max(cfg.Advanced.Retry.MaxAttempts, 1)),
		fmt.Sprintf("崩溃日志：%s（目录 %s）", onOff(cfg.Advanced.CrashLog.Enabled), cfg.Advanced.CrashLog.Dir),
		fmt.Sprintf("导出模式：%s", exportMode(cfg)),
	)
	return res
}

func checkInputs(res *Result, cfg *config.Config) {
	in := cfg.Inputs
	total := len(in.Subscriptions) + len(in.LocalFiles) + len(in.ManualNodes)
	if total == 0 {
		res.add(LevelWarn, "inputs", "三类节点来源全部为空，运行时将提示「未读取到任何待测节点」",
			"在 inputs.subscriptions 填订阅链接，或 inputs.local_files 填节点文件路径，或用命令行 -u / -f 临时指定")
	}

	seen := map[string]int{}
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
		if parsed.Host == "" {
			res.add(LevelError, field, "订阅链接缺少域名", "格式应为 https://域名/路径?参数")
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			res.add(LevelWarn, field, fmt.Sprintf("订阅链接使用了非常规协议 %q", parsed.Scheme), "机场订阅一般为 https，请确认没有被改坏")
		}
		if n, dup := seen[u]; dup {
			res.add(LevelWarn, field, fmt.Sprintf("与第 %d 个订阅完全相同（会重复拉取并重复测两遍，输出行数也会翻倍）", n+1),
				"1:1 模式下程序不会去重，若确是笔误请删除；若确实要测两遍请忽略本条")
		} else {
			seen[u] = i
		}
		if strings.Contains(strings.ToLower(parsed.Path+parsed.RawQuery), "token=") &&
			(strings.Contains(strings.ToLower(parsed.Path+parsed.RawQuery), "token=xxx") || strings.Contains(strings.ToLower(parsed.Path+parsed.RawQuery), "your_token")) {
			res.add(LevelWarn, field, "订阅链接里仍是示例占位 token", "把 YOUR_TOKEN 换成机场给你的真实 token")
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
		if info.Size() > 32*1024*1024 {
			res.add(LevelWarn, field, fmt.Sprintf("文件体积较大（%.1f MB），解析可能较慢", float64(info.Size())/(1024*1024)),
				"若只是测试，建议先用少量节点验证流程")
		}
	}

	for i, raw := range in.ManualNodes {
		s := strings.TrimSpace(raw)
		field := fmt.Sprintf("inputs.manual_nodes[%d]", i)
		if s == "" {
			res.add(LevelWarn, field, "存在空白的手动节点项", "删除该行")
			continue
		}
		// 与解析器共用同一份协议清单（parser.protocolSchemes），避免这里漏掉新协议而误报警告。
		scheme, _, hasScheme := strings.Cut(s, "://")
		ok := hasScheme && parser.IsKnownLinkScheme(scheme)
		if !ok && !strings.Contains(s, "=") {
			res.add(LevelWarn, field, fmt.Sprintf("无法识别的节点写法: %s", truncateRunes(s, 40)),
				"应为分享链接（如 vless:// / ss:// / hysteria2://）或 Surge/Surfboard 的 `名字 = 协议, 地址, 端口, ...` 行")
		}
		if strings.ContainsAny(s, "「」“”") {
			res.add(LevelWarn, field, "包含中文引号", "中文引号不是 YAML 的引号，请改用英文双引号并整体转义")
		}
	}

	if len(in.Subscriptions) > 0 && in.SubTimeoutSec < 5 {
		res.add(LevelWarn, "inputs.sub_timeout_sec", fmt.Sprintf("超时时间过短（%d 秒）", in.SubTimeoutSec),
			"机场订阅在国内网络下常常需要 10 秒以上，建议 20~30")
	}
	if in.SubProxy != "" {
		if p, err := url.Parse(in.SubProxy); err != nil || p.Host == "" {
			res.add(LevelError, "inputs.sub_proxy", fmt.Sprintf("前置代理地址不合法: %s", redact.Text(in.SubProxy)),
				"格式应为 http://127.0.0.1:7890 或 socks5://127.0.0.1:7891")
		}
	}
	if in.Deduplicate {
		res.add(LevelWarn, "inputs.deduplicate", "该配置项已弃用（去重功能已移除，此处的 true 会被忽略）",
			"去重会破坏「输入 N 个节点 → 输出 N 行」的严格 1:1 约定；请改回 false，或在 Excel 里自行筛选")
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
	if n.SpeedConcurrent > n.Concurrent {
		res.add(LevelWarn, "network.speed_concurrent", fmt.Sprintf("测速并发（%d）大于节点并发（%d），实际会被节点并发限制", n.SpeedConcurrent, n.Concurrent),
			"把 speed_concurrent 设为不超过 concurrent 的值")
	}
	if n.SpeedConcurrent >= 8 {
		res.add(LevelWarn, "network.speed_concurrent", fmt.Sprintf("同时测速节点过多（%d）", n.SpeedConcurrent),
			"多个节点同时下载会平分你的宽带，导致每个节点的带宽都被低估，建议 2~4")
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
	if l.PingCount > 100 {
		res.add(LevelWarn, "latency.ping_count", fmt.Sprintf("采样次数过多（%d）", l.PingCount), "30~50 次已足够，再多只增加耗时")
	}
	if l.PingCount < 20 {
		res.add(LevelWarn, "latency.ping_count", fmt.Sprintf("采样次数偏少（%d）", l.PingCount),
			"P95 需要至少 20 个样本才有统计意义（n<20 时 P95 几乎等于最大值，每次运行结果会大幅跳动）；建议设 30")
	}
	if l.TimeoutMS < 1000 {
		res.add(LevelWarn, "latency.timeout_ms", fmt.Sprintf("单次探测超时过短（%d ms）", l.TimeoutMS), "跨境节点冷启动常需 2~5 秒，建议 3000~5000")
	}
	if l.TimeoutMS > 15000 {
		res.add(LevelWarn, "latency.timeout_ms", fmt.Sprintf("单次探测超时过长（%d ms）", l.TimeoutMS), "死节点会长时间占用并发槽位，建议不超过 8000")
	}
	if !validHTTPURL(l.ProbeURL) || !validHTTPURL(l.FallbackProbeURL) {
		res.add(LevelError, "latency.probe_url", "探测地址必须以 http:// 或 https:// 开头", "推荐 https://cp.cloudflare.com/generate_204")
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
	if s.DownloadMB > 200 {
		res.add(LevelWarn, "speedtest.download_mb", fmt.Sprintf("单节点测速上限过大（%d MB）", s.DownloadMB),
			"200 个节点 × 100 MB = 20 GB 流量，很容易把机场套餐烧完，建议 10~30")
	}
	if s.DownloadMB < 5 {
		res.add(LevelInfo, "speedtest.download_mb", fmt.Sprintf("单节点测速上限较小（%d MB）", s.DownloadMB), "样本太小会让测速结果抖动，建议 10~30")
	}
	if s.TimeoutSec > 60 {
		res.add(LevelWarn, "speedtest.timeout_sec", fmt.Sprintf("单节点测速超时过长（%d 秒）", s.TimeoutSec), "建议 8~15 秒，配合 download_mb 共同控制流量与耗时")
	}
	if s.Streams > 4 {
		res.add(LevelWarn, "speedtest.streams", fmt.Sprintf("单节点并发流数过大（%d）", s.Streams), "多流会争抢同一节点带宽，2~4 已足够")
	}
	urls := append([]string{s.DownloadURL}, s.FallbackURLs...)
	for i, u := range urls {
		field := "speedtest.download_url"
		if i > 0 {
			field = fmt.Sprintf("speedtest.fallback_urls[%d]", i-1)
		}
		u = strings.TrimSpace(u)
		if u == "" {
			if i == 0 {
				res.add(LevelError, field, "主测速地址为空", "填写一个可下载的大文件地址，或直接使用默认的 speed.cloudflare.com")
			}
			continue
		}
		if !validHTTPURL(u) {
			res.add(LevelError, field, "测速地址不是有效的 HTTP(S) URL（内容已隐藏）", "检查协议、域名和端口")
		}
	}
	if s.TotalSpeedLimitMBps > 0 {
		res.add(LevelInfo, "speedtest.total_speed_limit_mbps", fmt.Sprintf("已开启全局限速（%.1f MB/s）", s.TotalSpeedLimitMBps),
			"限速会让所有节点的带宽读数偏低，只有在防止占满家宽时才需要开启")
	}
}

// retiredPlatforms 已下线的解锁平台。
// 加了它们只给 LevelWarn 而不是 LevelError —— 用户升级后旧配置里往往还留着
// 这些 ID，若按「未知平台」报错会让整份配置不可用（参考 print_table 的处理方式）。
var retiredPlatforms = map[string]string{
	"ai_studio":   "AI Studio（Google 地区判定无法在无凭据时准确检测）",
	"copilot":     "此版本已移除该检测器",
	"meta_ai":     "此版本已移除该检测器",
	"steam":       "此版本已移除该检测器",
	"youtube_cdn": "此版本已移除该检测器",
	"google_play": "此版本已移除该检测器",
	"kktv":        "此版本已移除该检测器",
	"hamivideo":   "此版本已移除该检测器",
	"linetv":      "此版本已移除该检测器",
	"4gtv":        "此版本已移除该检测器",
	"catchplay":   "此版本已移除该检测器",
	"tvb":         "此版本已移除该检测器",
	"viu":         "此版本已移除该检测器",
	"hbogo_asia":  "此版本已移除该检测器",
	"abema":       "此版本已移除该检测器",
	"dmm":         "此版本已移除该检测器",
	"unext":       "此版本已移除该检测器",
	"tver":        "此版本已移除该检测器",
	"telasa":      "此版本已移除该检测器",
	"radiko":      "此版本已移除该检测器",
	"hbomax":      "此版本已移除该检测器",
	"hulu":        "此版本已移除该检测器",
	"prime_video": "此版本已移除该检测器",
	"paramount":   "此版本已移除该检测器",
	"discovery":   "此版本已移除该检测器",
	"peacock":     "此版本已移除该检测器",
	"dazn":        "此版本已移除该检测器",
	"espn":        "此版本已移除该检测器",
	"hotstar":     "此版本已移除该检测器",
	"hbo":         "此版本已移除该检测器",
	"max":         "此版本已移除该检测器",
	"hbo_max":     "此版本已移除该检测器",
	"prime":       "此版本已移除该检测器",
	"primevideo":  "此版本已移除该检测器",
}

func checkUnlock(res *Result, cfg *config.Config) {
	u := cfg.Unlock
	if !u.Enabled {
		res.add(LevelInfo, "unlock.enabled", "已关闭解锁检测，CSV 中不会有任何流媒体/AI 列", "除非只关心带宽，否则建议开启")
		return
	}
	if u.NetflixDistinguishOriginals {
		res.add(LevelWarn, "unlock.netflix_distinguish_originals", "该配置项已弃用（设为 true 会被忽略；页面探针不能证明仅自制）", "删除该配置项")
	}
	if u.EnableAllPlatforms && len(u.Platforms) > 0 {
		res.add(LevelInfo, "unlock.enable_all_platforms", "已开启全部媒体平台；unlock.platforms 仍用于补充 IP 归属等项目",
			"若只想测其中几项，把 enable_all_platforms 改回 false")
	}
	if !u.EnableAllPlatforms && len(u.Platforms) == 0 {
		res.add(LevelError, "unlock.platforms", "既未开启全平台模式，也未列出任何平台 ID", "至少填写一个平台 ID（用 -list-platforms 查看全部可用 ID）")
	}
	// 显式列出的 ID 无论是否全开都逐项检查：全开模式下 IP 归属类只能靠这里显式列出，拼错会静默少列。
	seen := map[string]int{}
	for i, pid := range u.Platforms {
		field := quotedIndexField("unlock.platforms", i)
		trimmed := strings.TrimSpace(pid)
		if trimmed == "" {
			res.add(LevelWarn, field, "存在空白平台项", "删除该行")
			continue
		}
		def, ok := unlock.GetPlatform(trimmed)
		if !ok {
			// 已下线的平台只给警告，不阻断启动：
			// 用户升级后旧配置里可能还留着这些 ID，直接报错会让配置整体不可用。
			if name, retired := retiredPlatforms[strings.ToLower(trimmed)]; retired {
				res.add(LevelWarn, field,
					fmt.Sprintf("平台 %q 已移除（%s），该行会被忽略", trimmed, name),
					"直接从 unlock.platforms 里删除这一行")
				continue
			}
			res.add(LevelError, field, fmt.Sprintf("未知平台 ID: %q", trimmed), suggestPlatform(trimmed))
			continue
		}
		if n, dup := seen[def.ID]; dup {
			res.add(LevelWarn, field, fmt.Sprintf("平台 %q 重复出现（第 %d 项已存在）", def.ID, n+1),
				"重复项会在 CSV 里输出两列同名内容，删掉其中一个")
		} else {
			seen[def.ID] = i
		}
		if def.Category == unlock.CategoryRisk && !u.EnableAllPlatforms {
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

func checkOutput(res *Result, cfg *config.Config) {
	o := cfg.Output
	field := "output.csv_file"

	// 已废弃配置项提示
	if o.PrintTable {
		res.add(LevelWarn, "output.print_table",
			"该配置项已弃用（设为 true 也会被忽略）",
			"终端汇总简表与带宽 Top 摘要已移除，结果只写 CSV；建议从配置文件中删除该行")
	}
	if o.SplitWriteMerged {
		res.add(LevelWarn, "output.split_write_merged",
			"该配置项已弃用（设为 true 也会被忽略）",
			"拆分导出不再生成合并总报表（一个订阅一份 CSV）；建议从配置文件中删除该行")
	}

	if of := strings.TrimSpace(o.CSVFile); of == "" {
		res.add(LevelError, field, "输出文件名为空", "填写如 result.csv 或 result_{time}.csv")
	} else {
		samplePath := strings.ReplaceAll(strings.ReplaceAll(of, "{time}", "x"), "{source}", "x")
		dir := filepath.Dir(samplePath)
		if dir != "." && dir != "" {
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				res.add(LevelWarn, field, fmt.Sprintf("输出目录 %s 不存在（程序会自动创建）", dir), "若希望改写请在 config.yaml 里调整路径")
			}
		}
		if strings.ContainsAny(of, `*?"<>|`) {
			res.add(LevelError, field, fmt.Sprintf("输出文件名包含非法字符: %s", of), "Windows 文件名不能包含 * ? \" < > |")
		}
		if !strings.HasSuffix(strings.ToLower(strings.ReplaceAll(of, "{time}", "x")), ".csv") {
			res.add(LevelInfo, field, "输出文件后缀不是 .csv", "Excel / WPS 主要通过后缀识别文件类型，建议保持 .csv")
		}
	}
	if !o.SplitBySource {
		res.add(LevelWarn, "output.split_by_source", "旧配置 false 已弃用并忽略，程序始终按来源分别导出", "设为 true；不会生成合并总报表")
	} else {
		res.add(LevelInfo, "output.split_by_source", "按订阅源分别导出 CSV", "每个订阅独立成表，不会生成合并总报表")
	}
	if d := strings.TrimSpace(o.SplitSubdir); d != "" && strings.ContainsAny(d, `*?"<>|:`) {
		res.add(LevelError, "output.split_subdir", fmt.Sprintf("拆分导出子目录名包含非法字符: %s", d), "Windows 目录名不能包含非法字符")
	}
	for key, alias := range cfg.Inputs.SourceNames {
		if strings.TrimSpace(alias) == "" {
			res.add(LevelWarn, "inputs.source_names", fmt.Sprintf("来源别名 %q 的值为空", redact.Source(key)), "填写一个易读的名字，如 机场A")
		}
	}

	if !o.UTF8BOM {
		res.add(LevelWarn, "output.utf8_bom", "已关闭 UTF-8 BOM，Windows 下用 Excel 双击打开很可能中文乱码", "保持 utf8_bom: true")
	}
	if o.IncludeStatusColumn {
		res.add(LevelInfo, "output.include_status_column", "已开启「状态备注」列，报表会更啰嗦但便于排查失败原因", "对外分享时可关闭")
	}
	if o.UnlockedSymbol == o.LockedSymbol {
		res.add(LevelError, "output.unlocked_symbol", "解锁与锁定的符号相同，报表将无法区分", "保持默认 √ 与 ×")
	}
	if (o.UnlockedSymbol != "√" && o.UnlockedSymbol != "✓") || (o.LockedSymbol != "×" && o.LockedSymbol != "✗") {
		res.add(LevelInfo, "output.unlocked_symbol", "使用了自定义解锁符号", "Windows 老版本 Excel 对部分符号支持不佳，√ / × 最稳妥")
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

	// 已弃用配置项提示：老用户配置里可能还留着，明确告知它无效，避免误以为生效
	if a.Retry.SpeedRetryDeltaM != 0 {
		res.add(LevelWarn, "advanced.retry.speed_retry_delta",
			fmt.Sprintf("该配置项已弃用（当前值 %.1f 会被忽略）", a.Retry.SpeedRetryDeltaM),
			"重测始终取带宽最大值，此参数从未生效；建议从 config.yaml 中删除该行")
	}

	if a.CrashLog.Enabled {
		dir := strings.TrimSpace(a.CrashLog.Dir)
		if dir == "" {
			res.add(LevelWarn, "advanced.crash_log.dir", "日志目录为空（程序会回退到默认目录 crash-logs）", "建议显式写 crash-logs 或绝对路径")
		} else if strings.ContainsAny(dir, `*?"<>|`) {
			res.add(LevelError, "advanced.crash_log.dir", fmt.Sprintf("日志目录包含非法字符: %s", dir), "Windows 路径不能包含 * ? \" < > |")
		} else {
			if info, err := os.Stat(dir); err == nil && !info.IsDir() {
				res.add(LevelError, "advanced.crash_log.dir", "日志路径已存在且不是目录", "请选择一个目录")
			} // 静态校验不创建目录；写权限以实际运行结果为准。
		}
	}

	if a.DebugLogMaxPerNode > 2000 {
		res.add(LevelWarn, "advanced.debug_log_max_per_node", fmt.Sprintf("单节点日志行数上限过大（%d）", a.DebugLogMaxPerNode),
			"节点多时日志体积会很大，200~500 足够定位问题")
	}
}

// checkCloudflareEnv 提醒代理环境变量可能让测速结果失真
func checkCloudflareEnv(res *Result) {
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
	// 常见别名纠正
	aliases := map[string]string{
		"chatgpt": "chatgpt_web", "gpt": "chatgpt_web", "openai": "chatgpt_web",
		"netflix_originals": "netflix", "disneyplus": "disney", "disney+": "disney",
		"bilibili": "bilibili_hkmctw", "b站": "bilibili_hkmctw", "bili": "bilibili_hkmctw",
		"bahamut_anime": "bahamut", "动画疯": "bahamut",
		"ip": "ip_usage", "ip_type": "ip_usage", "ipcategory": "ip_usage",
		"youtube_premium": "youtube",
	}
	if v, ok := aliases[lower]; ok {
		return fmt.Sprintf("是不是想写 %q？（可用 -list-platforms 查看全部 ID 与列名）", v)
	}
	best := ""
	bestDistance := 1 << 30
	for _, id := range unlock.AllPlatformIDs() {
		d := levenshtein(lower, id)
		if d < bestDistance {
			bestDistance = d
			best = id
		}
	}
	if best != "" && bestDistance <= 3 {
		return fmt.Sprintf("是不是想写 %q？（可用 -list-platforms 查看全部 ID 与列名）", best)
	}

	return "可用 -list-platforms 查看全部内置平台 ID 与对应 CSV 列名"
}

// quotedIndexField 生成形如 unlock.platforms["3"] 的字段名：
// 带引号可以避免 [1] 被误认为是 [10]/[11] 的前缀，也便于用户直接在配置文件里定位。
func quotedIndexField(prefix string, i int) string {
	return fmt.Sprintf("%s[%q]", prefix, strconv.Itoa(i))
}

// activePlatformCount 与运行时（tester.ActivePlatformIDs / 启动参数行 / CSV 列）使用同一口径：
// 全开只含媒体/AI 项，Risk 类需显式列出；这里额外只统计能解析到内置检测器的 ID，避免拼错的 ID 计入「实际生效」。
func activePlatformCount(cfg *config.Config) int {
	n := 0
	for _, pid := range unlock.ActivePlatformIDs(cfg.Unlock.Enabled, cfg.Unlock.EnableAllPlatforms, cfg.Unlock.Platforms) {
		if _, ok := unlock.GetPlatform(pid); ok {
			n++
		}
	}
	return n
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
	l := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "tls://") || strings.HasPrefix(l, "quic://")
}

func exportMode(cfg *config.Config) string {
	if cfg.Output.SplitBySource {
		return "按订阅源拆分导出（每个订阅一份 CSV）"
	}
	return "合并为单份 CSV"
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

// validHTTPURL 校验探测地址，避免只匹配前缀并泄露 URL 参数。
func validHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil
}
