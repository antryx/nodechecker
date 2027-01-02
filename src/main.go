package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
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

const AppVersion = "v1.26.1 (Mihomo " + config.MihomoVersion + " Core)"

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
		noPreflight    bool
		cliPlatforms   string
	)

	flag.StringVar(&cfgPath, "c", "config.yaml", "配置文件路径 (YAML)")
	flag.Func("f", "附加本地节点文件路径（可重复使用，或以英文逗号分隔）", func(v string) error { cliFiles = append(cliFiles, v); return nil })
	flag.Func("u", "附加远程订阅链接 URL（可重复使用，或多个用英文逗号分隔）", func(v string) error { cliSubs = append(cliSubs, v); return nil })
	flag.StringVar(&cliOut, "o", "", "覆盖 CSV 输出文件路径（可含子目录及 {source}、{time} 占位符）")
	flag.IntVar(&cliConcurrent, "n", 0, "覆盖节点检测并发数")
	flag.IntVar(&cliNodeTimeout, "node-timeout", -1, "覆盖单节点整轮检测总预算（秒，0 表示不限制；默认取 config 的 network.node_timeout_sec）")
	flag.BoolVar(&noSpeed, "no-speed", false, "跳过下载带宽测速（仅测 TTFB 与 IP 情报）")
	flag.BoolVar(&noUnlock, "no-unlock", false, "跳过 ip_* 风险情报检测（基础落地 IP/地区仍测）")
	flag.BoolVar(&noGeo, "no-geo", false, "跳过基础落地 IP/地区探测（不关闭 ip_* 风险情报；可与 -no-unlock 同用）")
	flag.BoolVar(&listPlatforms, "list-platforms", false, "列出公开内置 IP 情报检测器 ID 与对应 CSV 列名")
	flag.BoolVar(&validateOnly, "validate", false, "仅校验配置文件并打印问题清单，不发起任何检测（推荐先跑一次）")
	flag.BoolVar(&validateOnline, "online", false, "配合 -validate 使用：实际拉取每个订阅并报告 HTTP 状态与可解析节点数（默认只做静态检查，不联网）")
	flag.BoolVar(&debugMode, "debug", false, "详细诊断模式：逐个节点记录完整执行链路到日志目录（各阶段耗时 + 各平台诊断证据）")
	flag.BoolVar(&noProgress, "no-progress", false, "关闭实时进度条（日志较多或输出被重定向时使用）")
	flag.BoolVar(&noColor, "no-color", false, "关闭彩色输出（老版本 Windows 控制台或日志重定向时使用）")
	flag.BoolVar(&noRetry, "no-retry", false, "关闭失败节点自动重测")
	flag.BoolVar(&noPreflight, "no-preflight", false, "跳过服务器域名可达性预检（默认最多探测每个域名的 16 个采样 IP，符合条件时固定可达 IP；也可在 config 的 network.preflight 关闭）")
	flag.StringVar(&cliPlatforms, "platforms", "", "只启用指定的 IP 情报检测器，多个 ID 用英文逗号分隔（覆盖 unlock.platforms；可用 -list-platforms 查看公开 ID）")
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
	if err := speedTestRuntimeBoundsError(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "[错误] %v\n", err)
		os.Exit(1)
	}
	redact.SetSubscriptionSecrets(append(append([]string(nil), cfg.Inputs.Subscriptions...), cfg.Inputs.SubProxy))

	// 诊断日志：panic 先落盘再继续抛出，绝不吞异常
	sink, sinkErr := debuglog.Init(debuglog.Options{
		Enabled: cfg.Advanced.Logs.Enabled,
		Dir:     cfg.Advanced.Logs.Dir,
		Version: AppVersion,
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
				fmt.Fprintf(os.Stderr, "[警告] 未知检测器 ID %q（可通过 -list-platforms 查看公开内置 ID，或先运行 -validate）\n", pid)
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
	fmt.Printf("[参数] 节点并发=%d | 测速并发=%d | 每次测速响应体预算=%dMB | 情报平台=%d项 | 单节点总预算=%s\n",
		cfg.Network.Concurrent,
		cfg.Network.SpeedConcurrent,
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
			line := fmt.Sprintf("[%3d/%3d] √ %-24s (%-8s) | %6.2f MB/s | TTFB %4.0fms | 地区 %s%s",
				done, total,
				truncateConsoleName(progressbar.SanitizeLine(redact.Text(rep.Name)), 24),
				progressbar.SanitizeLine(rep.Type),
				rep.BandwidthMBps,
				rep.TTFBMs,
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
	if sink.Enabled() {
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
