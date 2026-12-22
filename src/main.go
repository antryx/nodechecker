package main

import (
	"context"
	"flag"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/exporter"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/preflight"
	"github.com/antryx/nodechecker/internal/progressbar"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/tester"
	"github.com/antryx/nodechecker/internal/unlock"
	"github.com/antryx/nodechecker/internal/validate"
	mihomolog "github.com/metacubex/mihomo/log"
)

const AppVersion = "v1.23.2 (Mihomo " + config.MihomoVersion + " Core)"

type cliOverrides struct {
	files       []string
	subs        []string
	output      string
	concurrent  int
	nodeTimeout int // 单节点总预算秒数；-1 表示未在命令行指定
	noSpeed     bool
	noUnlock    bool
	noGeo       bool
	noRetry     bool
	diagnostics bool
	debug       bool
	noProgress  bool
	noColor     bool
	noPreflight bool
	platforms   string
}

// nodeBudgetText 把 network.node_timeout_sec 渲染为启动参数行里的可读文本
func nodeBudgetText(sec int) string {
	if sec <= 0 {
		return "不限制"
	}
	return fmt.Sprintf("%ds", sec)
}

// speedTestRuntimeBoundsError 把正常运行与 -validate 共用的安全边界落到
// 同一处常量上。直接运行也不能静默夹紧后继续，否则展示值与实际预算会不一致。
func speedTestRuntimeBoundsError(cfg *config.Config) error {
	s := cfg.SpeedTest
	if math.IsNaN(s.TotalSpeedLimitMiBS) || math.IsInf(s.TotalSpeedLimitMiBS, 0) ||
		s.TotalSpeedLimitMiBS < 0 || s.TotalSpeedLimitMiBS > config.MaxTotalSpeedLimitMiBS {
		return fmt.Errorf("speedtest.total_speed_limit_mib_s 必须是有限的非负数值，且不得超出安全上限")
	}
	if !s.Enabled {
		return nil
	}
	if s.DownloadMB > config.MaxSpeedDownloadMB {
		return fmt.Errorf("speedtest.download_mb (%d) 超出 64 位字节上限（最大 %d MB）", s.DownloadMB, config.MaxSpeedDownloadMB)
	}
	if s.TimeoutSec > config.MaxSpeedTimeoutSec {
		return fmt.Errorf("speedtest.timeout_sec (%d) 超出 64 位时长上限（最大 %d 秒）", s.TimeoutSec, config.MaxSpeedTimeoutSec)
	}
	if s.Streams > config.MaxSpeedStreams {
		return fmt.Errorf("speedtest.streams (%d) 超出安全上限（最大 %d）", s.Streams, config.MaxSpeedStreams)
	}
	return nil
}

func main() {
	var (
		cfgPath        string
		cliFiles       []string
		cliSubs        []string
		cliOut         string
		cliConcurrent  int
		cliNodeTimeout int
		noSpeed        bool
		noUnlock       bool
		noGeo          bool
		listPlatforms  bool
		showVersion    bool
		validateOnly   bool
		validateOnline bool
		debugMode      bool
		noProgress     bool
		noColor        bool
		noRetry        bool
		diagnostics    bool
		noPreflight    bool
		cliPlatforms   string
	)

	flag.StringVar(&cfgPath, "c", "config.yaml", "配置文件路径 (YAML)")
	flag.Func("f", "附加本地节点文件路径（可重复使用，或以英文逗号分隔）", func(v string) error { cliFiles = append(cliFiles, v); return nil })
	flag.Func("u", "附加远程订阅链接 URL（可重复使用，或多个用英文逗号分隔）", func(v string) error { cliSubs = append(cliSubs, v); return nil })
	flag.StringVar(&cliOut, "o", "", "覆盖 CSV 输出文件路径（可含子目录及 {source}、{time} 占位符）")
	flag.IntVar(&cliConcurrent, "n", 0, "覆盖节点检测并发数")
	flag.IntVar(&cliNodeTimeout, "node-timeout", -1, "覆盖单节点整轮检测总预算（秒，0 表示不限制；默认取 config 的 network.node_timeout_sec）")
	flag.BoolVar(&noSpeed, "no-speed", false, "跳过下载带宽测速（仅测 TTFB、P95 与解锁）")
	flag.BoolVar(&noUnlock, "no-unlock", false, "跳过流媒体/AI解锁与 ip_* 风险情报（基础落地 IP/地区仍测）")
	flag.BoolVar(&noGeo, "no-geo", false, "跳过基础落地 IP/地区探测（不关闭 ip_* 风险情报；可与 -no-unlock 同用）")
	flag.BoolVar(&listPlatforms, "list-platforms", false, "列出公开内置解锁检测平台 ID 与对应 CSV 列名")
	flag.BoolVar(&validateOnly, "validate", false, "仅校验配置文件并打印问题清单，不发起任何检测（推荐先跑一次）")
	flag.BoolVar(&validateOnline, "online", false, "配合 -validate 使用：实际拉取每个订阅并报告 HTTP 状态与可解析节点数（默认只做静态检查，不联网）")
	flag.BoolVar(&debugMode, "debug", false, "详细诊断模式：逐个节点记录完整执行链路到日志目录（含内核日志与各平台耗时）")
	flag.BoolVar(&diagnostics, "diagnostics", false, "启用诊断日志（崩溃堆栈 + 失败明细；不含逐节点链路，后者用 -debug；也可在 config.yaml 的 advanced.logs.enabled 开启）")
	flag.BoolVar(&noProgress, "no-progress", false, "关闭实时进度条（日志较多或输出被重定向时使用）")
	flag.BoolVar(&noColor, "no-color", false, "关闭彩色输出（老版本 Windows 控制台或日志重定向时使用）")
	flag.BoolVar(&noRetry, "no-retry", false, "关闭失败节点自动重测")
	flag.BoolVar(&noPreflight, "no-preflight", false, "跳过服务器域名可达性预检（默认最多探测每个域名的 16 个采样 IP，符合条件时固定可达 IP；也可在 config 的 network.preflight 关闭）")
	flag.StringVar(&cliPlatforms, "platforms", "", "只启用指定的解锁检测平台，多个 ID 用英文逗号分隔（覆盖 unlock.platforms；可用 -list-platforms 查看公开 ID）")
	flag.BoolVar(&showVersion, "version", false, "显示程序版本信息")
	flag.Parse()

	if showVersion {
		fmt.Printf("node-checker %s\n", AppVersion)
		return
	}

	if listPlatforms {
		printPlatformCatalog()
		return
	}

	resolvedCfgPath := resolveConfigPath(cfgPath)
	overrides := cliOverrides{
		files:       cliFiles,
		subs:        cliSubs,
		output:      cliOut,
		concurrent:  cliConcurrent,
		nodeTimeout: cliNodeTimeout,
		noSpeed:     noSpeed,
		noUnlock:    noUnlock,
		noGeo:       noGeo,
		noRetry:     noRetry,
		diagnostics: diagnostics,
		noPreflight: noPreflight,
		platforms:   cliPlatforms,
		debug:       debugMode,
		noProgress:  noProgress,
		noColor:     noColor,
	}

	// 即使配置文件无法加载，也要先登记命令行订阅中的凭据用于错误脱敏。
	redact.SetSubscriptionSecrets(collectCLIURLs(cliSubs))

	// -validate：与正常运行共用 CLI 覆盖逻辑，默认只做静态检查、不碰网络；
	// 加 -online 才额外实拉一次订阅，确认「订阅是活的、且能解析出节点」。
	if validateOnly {
		path := resolvedCfgPath
		if path == "" {
			path = cfgPath
		}
		var effectiveCfg *config.Config
		errCount := printValidation(validate.ConfigWith(path, func(cfg *config.Config) {
			applyCLIOverrides(cfg, overrides)
			redact.SetSubscriptionSecrets(append(append([]string(nil), cfg.Inputs.Subscriptions...), cfg.Inputs.SubProxy))
			effectiveCfg = cfg
		}))
		failedSubs := 0
		if validateOnline {
			failedSubs = probeSubscriptionsOnline(effectiveCfg)
		} else {
			fmt.Println("[提示] 本次只做静态检查，没有拉取订阅内容；加 -online 可实测订阅是否可用。")
		}
		if errCount > 0 || failedSubs > 0 {
			os.Exit(1)
		}
		return
	}

	var cfg *config.Config
	var err error
	if resolvedCfgPath != "" {
		cfg, err = config.Load(resolvedCfgPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[错误] %v\n", err)
			fmt.Fprintf(os.Stderr, "[提示] 可以先运行 %s -validate 定位配置问题\n", exeName())
			os.Exit(1)
		}
		fmt.Printf("[配置] 已加载配置文件: %s\n", resolvedCfgPath)
	} else {
		cfg = config.DefaultConfig()
		cfg.Normalize()
		fmt.Println("[提示] 未找到 config.yaml，将使用默认配置与命令行参数运行。")
	}

	applyCLIOverrides(cfg, overrides)
	if cfg.Network.NodeTimeoutSec > config.MaxNodeTimeoutSec {
		fmt.Fprintf(os.Stderr, "[错误] network.node_timeout_sec (%d) 超出 64 位时长上限（最大 %d 秒，0 表示不限制）\n", cfg.Network.NodeTimeoutSec, config.MaxNodeTimeoutSec)
		os.Exit(1)
	}
	if cfg.Inputs.SubTimeoutSec > config.MaxNodeTimeoutSec {
		fmt.Fprintf(os.Stderr, "[错误] inputs.sub_timeout_sec (%d) 超出 64 位时长上限（最大 %d 秒）\n", cfg.Inputs.SubTimeoutSec, config.MaxNodeTimeoutSec)
		os.Exit(1)
	}
	if cfg.Unlock.TimeoutSec > config.MaxNodeTimeoutSec {
		fmt.Fprintf(os.Stderr, "[错误] unlock.timeout_sec (%d) 超出 64 位时长上限（最大 %d 秒）\n", cfg.Unlock.TimeoutSec, config.MaxNodeTimeoutSec)
		os.Exit(1)
	}
	if int64(cfg.Unlock.Retries) > config.MaxUnlockRetries {
		fmt.Fprintf(os.Stderr, "[错误] unlock.retries (%d) 超出安全退避范围（最大 %d）\n", cfg.Unlock.Retries, config.MaxUnlockRetries)
		os.Exit(1)
	}
	if cfg.Latency.TimeoutMS > config.MaxLatencyTimeoutMS {
		fmt.Fprintf(os.Stderr, "[错误] latency.timeout_ms (%d) 超出安全上限（最大 %d ms）\n", cfg.Latency.TimeoutMS, config.MaxLatencyTimeoutMS)
		os.Exit(1)
	}
	if cfg.Latency.PingCount > config.MaxLatencyPingCount {
		fmt.Fprintf(os.Stderr, "[错误] latency.ping_count (%d) 超出安全上限（最大 %d）\n", cfg.Latency.PingCount, config.MaxLatencyPingCount)
		os.Exit(1)
	}
	if err := speedTestRuntimeBoundsError(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "[错误] %v\n", err)
		os.Exit(1)
	}
	redact.SetSubscriptionSecrets(append(append([]string(nil), cfg.Inputs.Subscriptions...), cfg.Inputs.SubProxy))

	// 诊断日志：panic 先落盘再继续抛出，绝不吞异常
	sink, sinkErr := debuglog.Init(debuglog.Options{
		Enabled:      cfg.Advanced.Logs.Enabled,
		Dir:          cfg.Advanced.Logs.Dir,
		CapturePanic: cfg.Advanced.Logs.CapturePanic,
		MaxLogLines:  cfg.Advanced.DebugLogMaxPerNode,
		Version:      AppVersion,
	})
	if sinkErr != nil {
		fmt.Fprintf(os.Stderr, "[警告] 诊断日志初始化失败（不影响检测）: %v\n", sinkErr)
	}
	defer func() {
		if r := recover(); r != nil {
			sink.WritePanic(r)
			panic("程序异常，详情已脱敏；请检查诊断日志") // 非零退出，避免运行时再次输出原始 panic 值
		}
	}()

	// 校验配置中显式填写的平台 ID（全开模式下 IP 归属类也只能靠这里列出，拼错会静默少列），
	// 提示拼写错误但继续执行其余有效项
	if cfg.Unlock.Enabled {
		for _, pid := range cfg.Unlock.Platforms {
			if _, ok := unlock.GetPlatform(pid); !ok {
				fmt.Fprintf(os.Stderr, "[警告] 未知解锁平台 ID %q（可通过 -list-platforms 查看公开内置 ID，或先运行 -validate）\n", pid)
			}
		}
	}

	mihomolog.SetLevel(mihomolog.SILENT) // 解析依赖会将畸形分享链接原文写入警告
	fmt.Println("[加载] 正在读取并解析订阅链接与本地节点...")
	groups, warnings := parser.ParseSources(cfg.Inputs)
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "[警告] %s\n", redact.Text(w))
	}

	// 每个来源独立保存节点日志（logs/<来源桶>/<本次时间>/）；启动阶段 panic 和运行摘要
	// 仍在 logs/_runs/<本次时间>/。
	var sourceSinks []*debuglog.Sink
	if sink.Enabled() {
		sourceSinks = make([]*debuglog.Sink, len(groups))
		buckets := exporter.DeriveSourceBuckets(groups)
		for i, g := range groups {
			indices := make([]int, 0, len(g.Entries))
			for _, entry := range g.Entries {
				indices = append(indices, entry.Index)
			}
			child, err := sink.AddSource(buckets[i], indices)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[警告] 创建来源日志目录失败，改存运行目录: %v\n", err)
			}
			sourceSinks[i] = child
		}
	}

	var entries []parser.NodeEntry
	for _, g := range groups {
		entries = append(entries, g.Entries...)
	}

	if len(entries) == 0 {
		closeDebugLogs(sink, sourceSinks, groups, nil, nil, false)
		fmt.Fprintln(os.Stderr, "\n[提示] 未读取到任何待测节点！")
		fmt.Fprintln(os.Stderr, "  1) 请编辑 config.yaml 中的 inputs.subscriptions / inputs.local_files / inputs.manual_nodes；或")
		fmt.Fprintln(os.Stderr, "  2) 使用命令行参数直接指定，例如:")
		fmt.Fprintf(os.Stderr, "     %s -f nodes.txt -o result.csv\n", exeName())
		fmt.Fprintf(os.Stderr, "     %s -u \"https://example.com/sub\" -o result.csv\n", exeName())
		fmt.Fprintln(os.Stderr, "  3) 先运行 -validate 检查配置是否有问题")
		os.Exit(1)
	}

	activePlatforms := unlock.ActivePlatformIDs(cfg.Unlock.Enabled, cfg.Unlock.Platforms)
	resolvedPlatforms := make(map[string]struct{}, len(activePlatforms))
	for _, pid := range activePlatforms {
		if def, ok := unlock.GetPlatform(pid); ok {
			resolvedPlatforms[def.ID] = struct{}{}
		}
	}
	fmt.Printf("[就绪] 共载入 %d 个节点（严格 1:1 模式：保留行位、不丢弃，相同配置可复用检测结果，原样输出 %d 行）\n", len(entries), len(entries))
	if len(groups) > 1 {
		for i, g := range groups {
			status := fmt.Sprintf("%d 个节点", len(g.Entries))
			if g.Err != "" {
				status = "解析失败: " + g.Err
			} else if len(g.Entries) == 0 {
				status = "无节点"
			}
			fmt.Printf("  来源 %d) %s -> %s\n", i+1, shortSourceLabel(redact.Source(g.Label())), redact.Text(status))
		}
	}
	fmt.Printf("[导出模式] 按来源拆分：%d 个来源各自导出一份 CSV\n", len(groups))
	fmt.Printf("[参数] 节点并发=%d | 测速并发=%d | 延迟采样=%d次 | 每次测速响应体预算=%dMB | 解锁平台=%d项 | 单节点总预算=%s\n",
		cfg.Network.Concurrent,
		cfg.Network.SpeedConcurrent,
		cfg.Latency.PingCount,
		cfg.SpeedTest.DownloadMB,
		len(resolvedPlatforms),
		nodeBudgetText(cfg.Network.NodeTimeoutSec),
	)
	features := make([]string, 0, 3)
	if cfg.Advanced.Retry.Enabled {
		maxAttempts := max(cfg.Advanced.Retry.MaxAttempts, 1)
		if maxAttempts > 1 {
			features = append(features, fmt.Sprintf("失败重测(最多%d次尝试/含首次)", maxAttempts))
		} else {
			features = append(features, "失败重测(仅1次尝试)")
		}
	}
	if cfg.Advanced.Logs.Enabled {
		features = append(features, "诊断日志")
	}
	if cfg.Advanced.ProgressBar.Enabled {
		features = append(features, "实时进度条")
	}
	if cfg.Advanced.Debug {
		features = append(features, "详细诊断")
	}
	if len(features) > 0 {
		fmt.Printf("[增强] %s\n", strings.Join(features, " | "))
	}
	if sink.Enabled() {
		fmt.Printf("[日志] 诊断日志目录: %s\n", sink.RunDir())
	}
	fmt.Println()

	ctx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	runner := tester.NewRunner(cfg)
	runner.SetDiagnostics(sink, cfg.Advanced.Debug)
	// 仅在显式 -debug 且开启 debug_keep_mihomo_logs 时采集 Mihomo 进程级内核日志
	runner.SetKernelLogCapture(cfg.Advanced.Debug && cfg.Advanced.DebugKeepMihomoLogs)

	// 服务器域名可达性预检：在 Mihomo 全局解析器就绪之后、任何节点拨号之前，
	// 把各域名解析出的可达 IP 钉进全局 hosts，避免随机解析到被封锁的 IP 而误判节点不可用。
	runStart := time.Now()
	if cfg.Network.Preflight {
		pfStart := time.Now()
		pf := preflight.Run(ctx, entries, preflight.Options{
			DNSServers: cfg.Network.DNSServers,
			EnableIPv6: cfg.Network.EnableIPv6,
		})
		runner.SetPreflightHints(pf.Hints())
		if summary := pf.Summary(); summary != "" {
			fmt.Printf("[预检] %s（用时 %.1fs）\n", summary, time.Since(pfStart).Seconds())
		}
	}

	bar := progressbar.New(os.Stdout, len(entries), cfg.Advanced.ProgressBar.Enabled, cfg.Advanced.ProgressBar.UseColor)
	bar.Start()
	defer bar.Abort()

	var printMu sync.Mutex
	printedDone := 0
	reports := runner.RunAll(ctx, entries, func(_, total int, rep tester.NodeReport) {
		printMu.Lock()
		defer printMu.Unlock()
		printedDone++
		done := printedDone

		bar.Update(rep.Alive, rep.Retried, redact.Text(rep.Name))
		// 进度条开启时，逐节点日志保持紧凑（详情看 CSV / 日志文件），避免刷屏把进度条顶走
		compact := cfg.Advanced.ProgressBar.Enabled

		retryMark := ""
		if rep.Retried {
			retryMark = " ↻重测"
		}
		if rep.Truncated {
			retryMark += " [预算截断]"
		}
		if rep.Alive {
			if rep.SpeedFailed {
				retryMark += " [测速失败]"
			}
			p95 := "-"
			if rep.P95Samples >= 20 {
				p95 = fmt.Sprintf("%.0f", rep.P95Ms)
			}
			line := fmt.Sprintf("[%3d/%3d] √ %-24s (%-8s) | %6.2f MB/s | TTFB %4.0fms | P95 %4sms | 地区 %s%s",
				done, total,
				truncateConsoleName(progressbar.SanitizeLine(redact.Text(rep.Name)), 24),
				progressbar.SanitizeLine(rep.Type),
				rep.BandwidthMBps,
				rep.TTFBMs,
				p95,
				progressbar.SanitizeLine(rep.Region),
				retryMark,
			)
			if compact {
				bar.Println(strings.TrimSpace(line))
			} else {
				fmt.Println(strings.TrimSpace(line))
			}
		} else {
			reason := progressbar.SanitizeLine(redact.Text(rep.ErrorMsg))
			if reason == "" {
				reason = "不可达"
			}
			line := fmt.Sprintf("[%3d/%3d] × %-24s (%-8s) | 0.00 MB/s   | %s%s",
				done, total,
				truncateConsoleName(progressbar.SanitizeLine(redact.Text(rep.Name)), 24),
				progressbar.SanitizeLine(rep.Type),
				reason,
				retryMark,
			)
			bar.Println(strings.TrimSpace(line))
		}
	})
	bar.Finish()
	wasCancelled := ctx.Err() != nil
	printRunSummaryWithOptions(reports, time.Since(runStart), cfg.SpeedTest.Enabled)

	// 大量失败节点时集中落盘一份明细，方便反馈与自查。
	// 每个失败行会同时写进「根目录 failed-nodes.log（全量总览）」和「所属来源目录 failed-nodes.log（分源视图）」，
	// 内容重复是有意的：前者一次看全，后者配合该来源的 node-traces/ 定位问题 —— 这不是重复写入的 bug。
	if sink.Enabled() && cfg.Advanced.Logs.CaptureNodeError {
		var failedLines []string
		// 按来源攒批后每来源只打开一次日志文件，避免逐节点开关文件。
		failedBySource := make(map[*debuglog.Sink][]string)
		for _, r := range reports {
			if r.Alive {
				continue
			}
			line := fmt.Sprintf("#%d %s | 类型=%s | 入口=%s | 来源=%s | 尝试=%d次 | 失败分类=%s | 原因=%s",
				r.Index,
				progressbar.SanitizeLine(r.Name),
				progressbar.SanitizeLine(r.Type),
				progressbar.SanitizeLine(r.Server),
				progressbar.SanitizeLine(redact.Source(r.Source)),
				max(r.Attempts, 1),
				progressbar.SanitizeLine(r.FailureKind),
				progressbar.SanitizeLine(r.ErrorMsg))
			failedLines = append(failedLines, line)
			if child := sink.SourceForIndex(r.Index); child != sink {
				failedBySource[child] = append(failedBySource[child], line)
			}
		}
		for child, lines := range failedBySource {
			if err := child.AppendFailed(lines); err != nil {
				fmt.Fprintf(os.Stderr, "[警告] 写入来源失败节点日志失败: %v\n", err)
			}
		}
		if err := sink.AppendFailed(failedLines); err != nil {
			fmt.Fprintf(os.Stderr, "[警告] 写入失败节点日志失败: %v\n", err)
		}
	}

	printTraceSelfCheck(sink, entries, cfg.Advanced.Debug)
	if n := runner.ReusedRowCount(); n > 0 {
		fmt.Printf("[提示] 其中 %d 行与前面的节点配置完全相同（仅名字不同），已复用同一次检测结果、未重复拨号\n", n)
	}

	splitRes, splitErr := exporter.WriteSplitBySource(cfg, groups, reports)
	if splitErr != nil {
		exporter.PrintSplitSummary(splitRes)
		closeDebugLogs(sink, sourceSinks, groups, reports, splitRes, cfg.Advanced.Debug)
		// 文案与真实原因对齐：写盘失败 / 全部来源都没有节点，才是整轮失败
		fmt.Fprintf(os.Stderr, "\n[错误] 按订阅源拆分导出失败: %v\n", splitErr)
		os.Exit(1)
	}
	exporter.PrintSplitSummary(splitRes)
	closeDebugLogs(sink, sourceSinks, groups, reports, splitRes, cfg.Advanced.Debug)
	if wasCancelled {
		fmt.Fprintln(os.Stderr, "\n[已中止] 收到中断信号，已保存已完成的结果与日志，但整轮检测未完成。")
		os.Exit(1)
	}
}

// printTraceSelfCheck 在 -debug 运行结束前自检节点链路：每个被测节点都应该恰好留下一份。
// 以前写入错误被 `_ =` 丢弃，数量对不上时只能靠人数目录；现在缺失序号和失败原因都会打出来。
func printTraceSelfCheck(sink *debuglog.Sink, entries []parser.NodeEntry, debugMode bool) {
	if !debugMode || sink == nil || !sink.Enabled() {
		return
	}
	written, errs := sink.TraceStats()
	var missing []string
	for _, e := range entries {
		if _, ok := written[e.Index]; !ok {
			missing = append(missing, fmt.Sprintf("%03d", e.Index))
		}
	}
	fmt.Printf("[诊断] 节点链路 %d/%d 份\n", len(written), len(entries))
	if len(missing) > 0 {
		fmt.Printf("[警告] 以下节点没有写出链路：%s\n", strings.Join(missing, ","))
	}
	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "[警告] 节点链路写入失败 %s\n", e)
	}
}

func closeDebugLogs(sink *debuglog.Sink, sourceSinks []*debuglog.Sink, groups []parser.SourceGroup, reports []tester.NodeReport, splitRes *exporter.SplitResult, debugMode bool) {
	if sink == nil || !sink.Enabled() {
		return
	}
	alive, retried, cancelled := 0, 0, 0
	for _, r := range reports {
		if r.Alive {
			alive++
		} else if r.FailureKind == "cancelled" {
			cancelled++
		}
		if r.Retried {
			retried++
		}
	}
	outDir := ""
	var csvFiles []string
	if splitRes != nil {
		outDir = redact.Text(splitRes.OutputDir)
		// 根日志逐份列出本次 CSV：debug 会自动打开这个目录，只给目录名容易让用户点错文件。
		for _, f := range splitRes.Files {
			if f.Err == nil && f.Rows > 0 {
				csvFiles = append(csvFiles, redact.Text(f.Path))
			}
		}
	}
	if err := sink.Close(debuglog.Summary{
		Total:     len(reports),
		Alive:     alive,
		Dead:      len(reports) - alive - cancelled,
		Cancelled: cancelled,
		Retried:   retried,
		CSVPath:   outDir,
		CSVFiles:  csvFiles,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[警告] 写入日志索引失败: %v\n", err)
	}
	byIndex := make(map[int]tester.NodeReport, len(reports))
	for _, report := range reports {
		byIndex[report.Index] = report
	}
	for i, child := range sourceSinks {
		if child == nil {
			continue
		}
		csvPath := ""
		if splitRes != nil && i < len(splitRes.Files) && splitRes.Files[i].Err == nil && splitRes.Files[i].Rows > 0 {
			csvPath = redact.Text(splitRes.Files[i].Path)
		}
		summary := debuglog.Summary{Total: len(groups[i].Entries), CSVPath: csvPath}
		for _, entry := range groups[i].Entries {
			if report, ok := byIndex[entry.Index]; ok {
				if report.Alive {
					summary.Alive++
				} else if report.FailureKind == "cancelled" {
					summary.Cancelled++
				}
				if report.Retried {
					summary.Retried++
				}
			}
		}
		summary.Dead = summary.Total - summary.Alive - summary.Cancelled
		if err := child.Close(summary); err != nil {
			fmt.Fprintf(os.Stderr, "[警告] 写入来源日志摘要失败: %v\n", err)
		}
		fmt.Printf("[日志] 来源日志: %s\n", child.RunDir())
	}
	if debugMode {
		sink.OpenRunDir()
	}
	fmt.Printf("[日志] 本次运行日志已写入: %s\n", sink.RunDir())
}

// deadReasonBucket 把一次失败归到「失败分布」里的展示分类。
// 分类来自 tester 产出的稳定枚举，这里只做枚举 → 标签的映射：
// 不再对中文文案做子串匹配（旧实现按 contains("超时") 先命中，导致 QUIC 分支永远不可达）。
func deadReasonBucket(r tester.NodeReport) string {
	switch r.FailureKind {
	case "parse":
		return "解析失败"
	case "budget":
		return "预算耗尽"
	case "cancelled":
		return "已取消"
	}
	switch r.FailureReason {
	case tester.ReasonAuth:
		return "认证失败"
	case tester.ReasonTimeout:
		return "超时"
	case tester.ReasonDNS:
		return "DNS无结果"
	case tester.ReasonTLS:
		return "握手/TLS"
	case tester.ReasonRefused:
		return "连接拒绝"
	case tester.ReasonReset:
		return "连接重置"
	case tester.ReasonClosed:
		return "提前关闭"
	case tester.ReasonQUIC:
		return "QUIC失败"
	case tester.ReasonIPv6Disabled:
		return "IPv6禁用"
	}
	return "其他"
}

// maxDeadBuckets 是「失败分布」里逐项列出的分类上限，其余合并成「其余 N」。
const maxDeadBuckets = 4

func printRunSummaryWithOptions(reports []tester.NodeReport, elapsed time.Duration, speedEnabled bool) {
	if len(reports) == 0 {
		return
	}
	alive, bwPos, zeroAlive, speedFailed, retried, truncated, cancelled := 0, 0, 0, 0, 0, 0, 0
	deadBuckets := make(map[string]int)
	for _, r := range reports {
		if r.Retried {
			retried++
		}
		if r.Truncated {
			truncated++
		}
		if r.Alive {
			alive++
			if r.SpeedFailed {
				speedFailed++
			}
			if r.BandwidthMBps > 0 {
				bwPos++
			} else {
				zeroAlive++
			}
			continue
		}
		if r.FailureKind == "cancelled" {
			cancelled++
		} else {
			deadBuckets[deadReasonBucket(r)]++
		}
	}
	dead := len(reports) - alive - cancelled
	if speedEnabled {
		fmt.Printf("[汇总] 共 %d 行：存活 %d（带宽>0 %d，零带宽 %d", len(reports), alive, bwPos, zeroAlive)
		if speedFailed > 0 {
			fmt.Printf("，测速失败 %d", speedFailed)
		}
		fmt.Printf("）、不可达 %d、重测 %d", dead, retried)
	} else {
		fmt.Printf("[汇总] 共 %d 行：存活 %d（未测速）、不可达 %d、重测 %d", len(reports), alive, dead, retried)
	}
	if cancelled > 0 {
		fmt.Printf("、已取消 %d", cancelled)
	}
	if truncated > 0 {
		fmt.Printf("、预算截断 %d", truncated)
	}
	fmt.Printf("（含预检总用时 %.1fs）\n", elapsed.Seconds())
	if dead > 0 {
		type kv struct {
			k string
			v int
		}
		items := make([]kv, 0, len(deadBuckets))
		for k, v := range deadBuckets {
			items = append(items, kv{k: k, v: v})
		}
		slices.SortFunc(items, func(a, b kv) int {
			if a.v != b.v {
				return b.v - a.v
			}
			return strings.Compare(a.k, b.k)
		})
		parts := make([]string, 0, min(maxDeadBuckets, len(items)))
		for i := 0; i < len(items) && i < maxDeadBuckets; i++ {
			parts = append(parts, fmt.Sprintf("%s %d", items[i].k, items[i].v))
		}
		if len(items) > maxDeadBuckets {
			rest := 0
			for _, it := range items[maxDeadBuckets:] {
				rest += it.v
			}
			parts = append(parts, fmt.Sprintf("其余 %d", rest))
		}
		fmt.Printf("[失败分布] %s\n", strings.Join(parts, " / "))
	}
}

// printValidation 以表格形式输出配置校验结果
func printValidation(res *validate.Result) int {
	fmt.Println("==================================================")
	fmt.Println(" 配置文件校验（静态检查，不拉取订阅内容）")
	fmt.Println("==================================================")

	if len(res.Summary) > 0 {
		fmt.Println()
		for _, line := range res.Summary {
			fmt.Printf("  · %s\n", redact.Text(line))
		}
	}

	errCount, warnCount, infoCount := res.Counts()
	fmt.Println()
	if len(res.Issues) == 0 {
		fmt.Println("[通过] 未发现任何问题，配置可以直接运行。")
		fmt.Println("==================================================")
		return 0
	}

	order := []validate.Level{validate.LevelError, validate.LevelWarn, validate.LevelInfo}
	mark := map[validate.Level]string{
		validate.LevelError: "[错误]",
		validate.LevelWarn:  "[警告]",
		validate.LevelInfo:  "[建议]",
	}
	for _, lv := range order {
		printed := false
		for _, is := range res.Issues {
			if is.Level != lv {
				continue
			}
			if !printed {
				fmt.Println()
				printed = true
			}
			fmt.Printf("%s %s\n", mark[is.Level], is.Field)
			fmt.Printf("       问题: %s\n", redact.Text(is.Problem))
			if is.Suggestion != "" {
				fmt.Printf("       建议: %s\n", is.Suggestion)
			}
		}
	}

	fmt.Println()
	fmt.Println("--------------------------------------------------")
	fmt.Printf(" 校验结果: 错误 %d 项 | 警告 %d 项 | 建议 %d 项\n", errCount, warnCount, infoCount)
	if errCount > 0 {
		fmt.Println(" 存在阻断性错误，请先修复后再运行检测。")
	} else if warnCount > 0 {
		fmt.Println(" 没有阻断性错误，可直接运行；建议关注上面的警告项。")
	} else {
		fmt.Println(" 配置健康，可以放心运行。")
	}
	fmt.Println("==================================================")
	return errCount
}

// shortSourceLabel 控制台展示用的来源名（长 URL 截断）
func shortSourceLabel(label string) string {
	if len([]rune(label)) <= 62 {
		return label
	}
	r := []rune(label)
	return string(r[:34]) + "…" + string(r[len(r)-20:])
}

// applyCLIOverrides 对正常运行与 -validate 应用同一套命令行覆盖：
// -f / -u 为追加型输入（配置文件已有来源之后追加），标量选项与关闭类开关保持既有优先级与行为。
func applyCLIOverrides(cfg *config.Config, opts cliOverrides) {
	for _, arg := range opts.files {
		// 先把整个参数当作一个路径：已有文件名本身可能含逗号，不能一律按逗号拆分。
		if fileExists(arg) {
			cfg.Inputs.LocalFiles = append(cfg.Inputs.LocalFiles, arg)
			continue
		}
		cfg.Inputs.LocalFiles = append(cfg.Inputs.LocalFiles, splitCLIValues(arg)...)
	}
	cfg.Inputs.Subscriptions = append(cfg.Inputs.Subscriptions, collectCLIURLs(opts.subs)...)
	if opts.output != "" {
		cfg.Output.CSVFile = opts.output
	}
	if opts.concurrent > 0 {
		cfg.Network.Concurrent = opts.concurrent
	}
	if opts.nodeTimeout >= 0 {
		cfg.Network.NodeTimeoutSec = opts.nodeTimeout
	}
	if opts.noSpeed {
		cfg.SpeedTest.Enabled = false
	}
	if opts.noGeo {
		cfg.Network.SkipGeo = true
	}
	// -platforms 显式指定检测项：覆盖 unlock.platforms；-no-unlock 仍然优先。
	if ids := splitCLIValues(opts.platforms); len(ids) > 0 {
		cfg.Unlock.Enabled = true
		cfg.Unlock.Platforms = ids
	}
	if opts.noUnlock {
		cfg.Unlock.Enabled = false
	}
	if opts.noRetry {
		cfg.Advanced.Retry.Enabled = false
	}
	if opts.diagnostics {
		cfg.Advanced.Logs.Enabled = true
		cfg.Advanced.Logs.CapturePanic = true
		cfg.Advanced.Logs.CaptureNodeError = true
	}
	if opts.debug {
		cfg.Advanced.Debug = true
	}
	if opts.noProgress {
		cfg.Advanced.ProgressBar.Enabled = false
	}
	if opts.noColor {
		cfg.Advanced.ProgressBar.UseColor = false
	}
	if opts.noPreflight {
		cfg.Network.Preflight = false
	}
	// -debug 与 advanced.debug 共用同一个展开点：三个具体开关只在这里定义一次。
	cfg.ApplyDebugBundle()
}

func collectCLIURLs(args []string) []string {
	var out []string
	for _, arg := range args {
		out = append(out, splitURLValues(arg)...)
	}
	return out
}

// splitURLValues 处理 -u 的取值。逗号既是「多个订阅」的分隔符，也可能是订阅 URL 自己的一部分
// （查询串里的 token、路径里的逗号），所以不能无条件拆：
//   - 没有逗号 → 一条链接，原样使用；
//   - 有逗号 → 逐段检查是否每段都「像一个 URL 的开头」（带 :// 或 host 形状）。
//     全部像才按逗号拆成多条；只要有一段不像（例如 ?token=a,b 里的 b、路径里的 y），
//     就认为逗号属于 URL 本身，整串作为一条链接使用。
//
// 查询串或片段中的逗号后若是无协议主机名，保守地视为 URL 一部分；多个 URL 可显式写协议。
// 这样 https://host/sub?token=a,b 不会被腰斩，a.example.com/sub,b.example.com/sub 仍能拆成两条。
func splitURLValues(value string) []string {
	v := strings.TrimSpace(value)
	if v == "" {
		return nil
	}
	if !strings.Contains(v, ",") {
		return []string{v}
	}
	parts := splitCLIValues(v)
	if len(parts) < 2 {
		if len(parts) == 0 {
			return nil
		}
		// A trailing comma can be part of a single URL, not a separator.
		return []string{v}
	}
	for i, part := range parts {
		if !looksLikeURLStart(part) {
			return []string{v}
		}
		// A comma followed by a bare domain inside a query/fragment is ambiguous.
		// Keep it in the URL unless the next URL has an explicit HTTP(S) scheme.
		if i > 0 && strings.ContainsAny(parts[i-1], "?#") && !strings.HasPrefix(strings.ToLower(part), "http://") && !strings.HasPrefix(strings.ToLower(part), "https://") {
			return []string{v}
		}
	}
	// With more than one URL, keep terminal commas on the final value as
	// data: a delimiter at the end is indistinguishable from URL content.
	if trimmed := strings.TrimRight(v, ","); len(trimmed) < len(v) {
		parts[len(parts)-1] += v[len(trimmed):]
	}
	return parts
}

// looksLikeURLStart 判断逗号切开后的某一段是否像一条订阅地址的开头。
func looksLikeURLStart(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		return err == nil && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.Hostname() != ""
	}
	u, err := url.Parse("http://" + s)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsValid()
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if !strings.Contains(host, ".") {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// probeSubscriptionsOnline 实拉每个订阅，报告 HTTP 状态、体积与可解析节点数（-validate -online）。
// 与运行时共用 parser 的拉取策略（超时/前置代理/UA/内网防护），所以结论就是运行时能看到的结果。
func probeSubscriptionsOnline(cfg *config.Config) int {
	if cfg == nil {
		fmt.Println("\n[在线校验] 配置加载失败，跳过在线校验。")
		return 1
	}
	subs := make([]string, 0, len(cfg.Inputs.Subscriptions))
	for _, raw := range cfg.Inputs.Subscriptions {
		if u := strings.TrimSpace(raw); u != "" {
			subs = append(subs, u)
		}
	}
	if len(subs) == 0 {
		fmt.Println("\n[在线校验] 配置里没有任何有效订阅链接，跳过。")
		return 0
	}
	fmt.Printf("\n[在线校验] 实拉 %d 个订阅（单次请求超时 %d 秒）…\n", len(subs), cfg.Inputs.SubTimeoutSec)
	results := make([]parser.ProbeResult, len(subs))
	sem := make(chan struct{}, min(4, len(subs)))
	var wg sync.WaitGroup
	for i, u := range subs {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, subURL string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = parser.ProbeSubscription(subURL, cfg.Inputs)
		}(i, u)
	}
	wg.Wait()
	failed, partial := 0, 0
	for i, u := range subs {
		res := results[i]
		if res.Err != nil {
			failed++
			fmt.Printf("  %d) ✗ %s\n     HTTP %d | %d 字节 | %s\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, redact.Text(res.Err.Error()))
		} else if len(res.ProviderWarnings) > 0 {
			partial++
			fmt.Printf("  %d) ! %s\n     HTTP %d | %d 字节 | 解析出 %d 个节点（有效 %d，无效 %d）| 部分失败：provider 警告 %d 项\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, res.Nodes, res.ValidNodes, res.InvalidNodes, len(res.ProviderWarnings))
		} else if res.InvalidNodes > 0 {
			fmt.Printf("  %d) √ %s\n     HTTP %d | %d 字节 | 解析出 %d 个节点（有效 %d，无效 %d）\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, res.Nodes, res.ValidNodes, res.InvalidNodes)
		} else {
			fmt.Printf("  %d) √ %s\n     HTTP %d | %d 字节 | 解析出 %d 个节点\n", i+1, redact.URL(u), res.StatusCode, res.Bytes, res.Nodes)
		}
		for _, warning := range res.ProviderWarnings {
			fmt.Printf("     [警告] %s\n", redact.Text(warning))
		}
	}
	fmt.Println("--------------------------------------------------")
	if failed > 0 || partial > 0 {
		fmt.Printf(" 在线校验结果: %d/%d 个订阅不可用或部分失败（不可用 %d，部分失败 %d）\n", failed+partial, len(subs), failed, partial)
	} else {
		fmt.Printf(" 在线校验结果: %d 个订阅全部可用\n", len(subs))
	}
	fmt.Println("==================================================")
	return failed + partial
}

func splitCLIValues(value string) []string {
	var values []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			values = append(values, item)
		}
	}
	return values
}

func resolveConfigPath(flagVal string) string {
	if fileExists(flagVal) {
		return flagVal
	}
	// 若默认 config.yaml 在当前工作目录不存在，尝试查找可执行程序同级目录（方便 Windows 双击运行）
	if flagVal == "config.yaml" {
		if exe, err := os.Executable(); err == nil {
			exeCfg := filepath.Join(filepath.Dir(exe), "config.yaml")
			if fileExists(exeCfg) {
				return exeCfg
			}
		}
	} else if flagVal != "" {
		// 用户显式通过 -c 指定了不存在的文件，原样返回以便 Load 报出清晰错误
		return flagVal
	}
	return ""
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func exeName() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Base(exe)
	}
	return "node-checker-windows-amd64.exe" // 与发布包内文件名一致
}

func printPlatformCatalog() {
	defs := unlock.AllPlatformDefs()
	media := len(unlock.MediaPlatformIDs())
	fmt.Printf("公开内置解锁检测器共 %d 项：媒体/AI %d 项，IP 归属/情报类 %d 项。\n全部公开 ID 可在 config.yaml 的 unlock.platforms 中自由增删排序：\n\n",
		len(defs), media, len(defs)-media)
	fmt.Printf("%-18s %-14s %-12s\n", "配置 ID", "CSV 表头列名", "所属分类")
	fmt.Println(strings.Repeat("-", 48))
	for _, d := range defs {
		fmt.Printf("%-18s %-14s %-12s\n", d.ID, d.ColumnName, d.Category)
	}
}

func truncateConsoleName(s string, maxWidth int) string {
	runes := []rune(s)
	w := 0
	var out []rune
	for _, r := range runes {
		rw := 1
		if r > 127 {
			rw = 2
		}
		if w+rw > maxWidth-2 && len(runes) > len(out)+1 {
			out = append(out, '.', '.')
			break
		}
		out = append(out, r)
		w += rw
	}
	return string(out)
}
