// Package tester 负责单节点检测：代理拨号、延迟采样（TTFB / P95）、落地识别、
// 媒体/AI 解锁检测、带宽测速、失败自动重测与单节点总预算，产出与输入严格 1:1 的 NodeReport。
package tester

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goccy/go-json"
	"github.com/juju/ratelimit"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/kernellog"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/preflight"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
)

// NodeReport 单个节点的完整测速与流媒体解锁报告（严格对应输入的第 Index 个节点）
type NodeReport struct {
	Index         int
	Name          string
	Type          string
	Server        string
	Source        string
	Alive         bool
	ErrorMsg      string
	LandingIP     string
	Region        string  // 落地国家/地区二位码（如 US / JP / HK / TW / SG），失败为 "-"
	BandwidthMBps float64 // 下载带宽 MB/s
	TTFBMs        float64 // 首包响应耗时 ms（冷启动连接）
	P95Ms         float64 // 成功样本的 95 分位 RTT（失败样本不计入）
	P95Samples    int     // 成功采样数；不足 20 时 P95 不可用
	Unlocks       map[string]unlock.Result

	// 冷启动探测的分段耗时（仅 -debug 诊断链路展示，不进 CSV / 控制台）
	ColdTiming ProbeTiming

	// 失败自动重测
	Attempts    int    // 实际尝试次数（含首次）
	Retried     bool   // 是否发生过自动重测
	RetryReason string // 触发重测的原因

	FailureKind string // 失败分类：""（成功）/ network（网络不可达）/ parse（配置无法解析）/ cancelled（手动取消）/ budget（总预算在延迟探测期间耗尽）

	// 单节点总预算（network.node_timeout_sec）耗尽时的截断标记：后续阶段被跳过，已得结果保留，不影响 Alive 结论
	Truncated      bool   // 是否因总预算耗尽而截断
	TruncatedStage string // 被截断的阶段短名：延迟采样 / 落地识别 / 解锁检测 / 带宽测速
	SpeedFailed    bool   // 节点存活且未因预算截断，但下载测速未能测得有效带宽（0 MB/s）
}

// ProgressFunc 节点完成进度回调
type ProgressFunc func(done, total int, report NodeReport)

// Runner 批量节点检测调度器
type Runner struct {
	cfg            *config.Config
	bucket         *ratelimit.Bucket
	heavySem       chan struct{}
	speedSem       chan struct{}
	speedPipeSem   chan struct{} // 限制同时进入重阶段+测速排队的存活节点数，防止 speedSem 拥塞占满全部 probeWorkers 阻塞死节点排空
	preflightHints preflight.Hints
	sink           *debuglog.Sink
	debug          bool
	reused         atomic.Int64 // 因「配置完全相同」而复用检测结果的行数（1:1 输出，但不是逐行拨号）
}

// ReusedRowCount 返回本次运行里复用了别人检测结果的行数（0 表示每行都独立拨号）。
func (r *Runner) ReusedRowCount() int {
	return int(r.reused.Load())
}

// SetDiagnostics 注入崩溃日志写入器与详细诊断开关（-debug）
func (r *Runner) SetDiagnostics(sink *debuglog.Sink, debug bool) {
	r.sink = sink
	r.debug = debug
}

// SetPreflightHints 注入预检阶段得到的不可达/DNS无结果域名提示（不直接判死，仅减少冗余备用探测）。
func (r *Runner) SetPreflightHints(h preflight.Hints) {
	r.preflightHints = h
}

// NewRunner 创建检测调度器
func NewRunner(cfg *config.Config) *Runner {
	proxyclient.SetupMihomo(cfg.Network.DNSServers, cfg.Network.EnableIPv6)

	var bucket *ratelimit.Bucket
	if cfg.SpeedTest.TotalSpeedLimitMBps > 0 {
		bps := cfg.SpeedTest.TotalSpeedLimitMBps * 1024 * 1024
		capBytes := max(int64(bps/5), 64*1024)
		bucket = ratelimit.NewBucketWithRate(bps, capBytes)
	}

	baseConcurrent := max(cfg.Network.Concurrent, 1)
	speedConcurrent := max(cfg.Network.SpeedConcurrent, 1)
	var speedPipeSem chan struct{}
	if pipeCap := computeSpeedPipeCap(cfg); pipeCap > 0 {
		speedPipeSem = make(chan struct{}, pipeCap)
	}

	return &Runner{
		cfg:          cfg,
		bucket:       bucket,
		heavySem:     make(chan struct{}, baseConcurrent),
		speedSem:     make(chan struct{}, speedConcurrent),
		speedPipeSem: speedPipeSem,
	}
}

// computeSpeedPipeCap 计算存活节点从重阶段到测速排队的总并发上限；
// 当 probeWorkers 大于重阶段+测速排队容量时返回上限，留出 probeWorkers 继续排空死节点。
func computeSpeedPipeCap(cfg *config.Config) int {
	if cfg == nil || !cfg.SpeedTest.Enabled {
		return 0
	}
	baseConcurrent := max(cfg.Network.Concurrent, 1)
	speedConcurrent := max(cfg.Network.SpeedConcurrent, 1)
	probeWorkers := baseConcurrent
	if baseConcurrent >= 4 {
		// 先限幅再乘，避免超大 concurrent 导致有符号整数回绕为负数。
		probeWorkers = min(baseConcurrent, 12) * 3
	}
	// 超过 probeWorkers 上限的管道容量不会再收紧限制，直接短路避免加法/乘法回绕。
	if baseConcurrent >= probeWorkers {
		return 0
	}
	speedRoom := max(min(speedConcurrent, probeWorkers)*2, 4)
	if speedRoom >= probeWorkers-baseConcurrent {
		return 0
	}
	pipeCap := baseConcurrent + speedRoom
	if probeWorkers > pipeCap {
		return pipeCap
	}
	return 0
}

// RunAll 并发测试全部节点，返回与 entries 等长且顺序严格一致的结果切片（绝不丢弃任何节点）
func (r *Runner) RunAll(ctx context.Context, entries []parser.NodeEntry, onProgress ProgressFunc) []NodeReport {
	total := len(entries)
	reports := make([]NodeReport, total)
	if total == 0 {
		return reports
	}

	// 同一次运行里配置完全相同（除节点名）的节点指向同一个代理端点：检测一次、结果复制，输出仍严格 1:1。
	// 真实订阅里「同一入口换个名字重复出现」很常见（合并多份订阅时尤其明显），逐行重测纯属浪费带宽与时间。
	// 注意：这里只复用「同时存在」的行，不去重、不删行；ParseError 行与无法序列化的配置一律各自检测。
	groups := groupIdenticalEntries(entries)
	nodeHosts := collectNodeDomainHosts(entries)
	baseConcurrent := max(r.cfg.Network.Concurrent, 1)
	probeWorkers := baseConcurrent
	if baseConcurrent >= 4 {
		// 冷启动探活阶段允许更高并发（默认 12 → 36），避免大量死节点占满并发位拖慢存活节点；
		// 先限幅再乘，防止极大 concurrent 整数回绕为负数导致 workerCount <= 0。
		probeWorkers = min(baseConcurrent, 12) * 3
	}
	workerCount := min(probeWorkers, len(groups))
	jobCh := make(chan int, len(groups))
	for gid := range len(groups) {
		jobCh <- gid
	}
	close(jobCh)

	// finish 把一次检测结果按 1:1 摊回到所有同配置行上
	finish := func(gid int, rep NodeReport, skipped bool, perRowDone func() int64) {
		primaryIndex := entries[groups[gid][0]].Index
		if extra := len(groups[gid]) - 1; extra > 0 && !skipped {
			r.reused.Add(int64(extra))
		}
		for _, idx := range groups[gid] {
			out := rep
			out.Index = entries[idx].Index
			out.Name = entries[idx].Name
			if entries[idx].Server != "" {
				out.Server = entries[idx].Server
			}
			out.Source = entries[idx].Source
			out.Unlocks = cloneUnlockResults(rep.Unlocks)
			// 被复用的行（与上面某行配置完全相同、只是名字不同）没有真正拨号，
			// 但 -debug 承诺「每行都有一份链路」：这里补一份说明性链路，
			// 免得排查时打开 node-traces 只看到行数对不上、以为该节点没测。
			if skipped && r.sink != nil && r.sink.Enabled() && r.debug {
				trace := &debuglog.NodeTrace{
					Index: out.Index, Name: out.Name, Type: out.Type,
					Server: out.Server, Source: out.Source, Attempts: 0,
					Stages: []debuglog.Stage{{Name: "任务取消", OK: false, Detail: "排队期间任务已取消，未开始检测"}},
				}
				if err := r.sink.WriteNodeTrace(trace); err != nil {
					r.sink.RecordTraceFailure(out.Index, out.Name, err)
				}
			} else if out.Index != primaryIndex && r.sink != nil && r.sink.Enabled() && r.debug {
				stub := &debuglog.NodeTrace{
					Index: out.Index, Name: out.Name, Type: out.Type,
					Server: out.Server, Source: out.Source,
					Attempts: max(out.Attempts, 1),
					Stages: []debuglog.Stage{{
						Name: "复用同一入口的检测结果", OK: true,
						Detail: fmt.Sprintf("本行与 #%03d 的代理配置完全相同（仅名字不同），未重复拨号；完整链路见 node-traces/%03d_*.json", primaryIndex, primaryIndex),
					}},
				}
				if err := r.sink.WriteNodeTrace(stub); err != nil {
					r.sink.RecordTraceFailure(out.Index, out.Name, err)
				}
			}
			reports[idx] = out
			cur := int(perRowDone())
			if onProgress != nil {
				onProgress(cur, total, out)
			}
		}
	}

	var doneCount atomic.Int64
	var wg sync.WaitGroup

	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for gid := range jobCh {
				if ctx.Err() != nil {
					rep := deadReportKind(entries[groups[gid][0]], "任务已取消", "cancelled")
					finish(gid, rep, true, func() int64 { return doneCount.Add(1) })
					continue
				}
				rep := r.testSingleNodeSafelyWithHosts(ctx, entries[groups[gid][0]], nodeHosts)
				finish(gid, rep, false, func() int64 { return doneCount.Add(1) })
			}
		}()
	}

	wg.Wait()
	return reports
}

// groupIdenticalEntries 把「除节点名以外配置完全相同」的行归为一组，组内所有行共享一次检测。
//
// 严格约束：
//   - 返回的组按首次出现顺序排列，组内索引升序；所有索引各出现一次，最终报告按原索引写回；
//   - ParseError 行永远单独成组（每行的失败原因不同，且不需要真正拨号）；
//   - 配置无法序列化时退回逐行独立，绝不因为优化而改变结果。
func groupIdenticalEntries(entries []parser.NodeEntry) [][]int {
	groups := make([][]int, 0, len(entries))
	index := make(map[string]int, len(entries))
	for i := range entries {
		key := entryFingerprint(entries[i])
		if key == "" {
			groups = append(groups, []int{i})
			continue
		}
		if gid, ok := index[key]; ok {
			groups[gid] = append(groups[gid], i)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, []int{i})
	}
	return groups
}

// entryFingerprint 生成用于判等节点的稳定指纹；无法生成时返回空串（表示不可复用）。
func entryFingerprint(e parser.NodeEntry) string {
	if e.ParseError != "" || e.RawConfig == nil {
		return ""
	}
	cloned := make(map[string]any, len(e.RawConfig))
	for k, v := range e.RawConfig {
		if k == "name" {
			continue // 节点名不参与连接，允许同名不同名共享一次检测
		}
		cloned[k] = v
	}
	encoded, err := json.Marshal(cloned)
	if err != nil {
		return ""
	}
	return e.Type + "\x00" + string(encoded)
}

// cloneUnlockResults 浅拷贝解锁结果表，避免多行共享同一个 map（下游可能写入或读取后缓存）。
func cloneUnlockResults(src map[string]unlock.Result) map[string]unlock.Result {
	if src == nil {
		return make(map[string]unlock.Result)
	}
	dst := make(map[string]unlock.Result, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// testSingleNodeSafely 把单节点检测中的 panic 限制在该节点：记录失败原因后继续，不影响其他节点。
func (r *Runner) testSingleNodeSafely(ctx context.Context, entry parser.NodeEntry) NodeReport {
	return r.testSingleNodeSafelyWithHosts(ctx, entry, nil)
}

func (r *Runner) testSingleNodeSafelyWithHosts(ctx context.Context, entry parser.NodeEntry, nodeHosts map[string]struct{}) (rep NodeReport) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.sink.WritePanic(recovered)
			rep = deadReportKind(entry, "检测时发生内部异常，请查看崩溃日志", "internal")
		}
	}()
	return r.testSingleNodeWithHosts(ctx, entry, nodeHosts)
}

func deadReportKind(entry parser.NodeEntry, reason string, kind string) NodeReport {
	return NodeReport{
		Index:       entry.Index,
		Name:        entry.Name,
		Type:        entry.Type,
		Server:      entry.Server,
		Source:      entry.Source,
		Alive:       false,
		ErrorMsg:    reason,
		FailureKind: kind,
		Region:      "-",
		Unlocks:     make(map[string]unlock.Result),
	}
}

// nodeBudget 单节点整轮检测的总时间预算（network.node_timeout_sec）。
//
// 各阶段本就有独立超时，但慢节点把「延迟采样 + 落地识别 + 解锁重试 + 测速回退」叠加起来，
// 仍可能占住一个并发位数分钟，进度条长时间停在 n-1/n。预算只在各阶段真正执行时计时：
// 等待测速信号量 speedSem 的排队时间不计入，否则排队靠后的节点会因别人的慢被误截断。
// 预算耗尽后当前阶段的 ctx 立即取消、后续阶段整体跳过；已拿到的结果保留，节点不会因此被判死。
type nodeBudget struct {
	remaining time.Duration
	disabled  bool
}

// nodeBudgetCutNote 解锁项被预算截断时写入 Result.Note 的说明
const nodeBudgetCutNote = "超出单节点总预算，未完成"

func newNodeBudget(total time.Duration) *nodeBudget {
	if total <= 0 {
		return &nodeBudget{disabled: true}
	}
	return &nodeBudget{remaining: total}
}

// context 派生「当前阶段」使用的 ctx；预算关闭时退化为普通可取消 ctx；剩余预算 <= 0 时返回已取消的 ctx。
func (b *nodeBudget) context(parent context.Context) (context.Context, context.CancelFunc) {
	if b.disabled {
		return context.WithCancel(parent)
	}
	if b.remaining <= 0 {
		c, cancel := context.WithCancel(parent)
		cancel()
		return c, cancel
	}
	return context.WithTimeout(parent, b.remaining)
}

// settle 结算一个阶段实际消耗的时间
func (b *nodeBudget) settle(elapsed time.Duration) {
	if b.disabled {
		return
	}
	b.remaining -= elapsed
	if b.remaining < 0 {
		b.remaining = 0
	}
}

func (b *nodeBudget) exhausted() bool {
	return !b.disabled && b.remaining <= 0
}

// markTruncated 预算耗尽时在报告上留下截断标记（只记录，不改变 Alive 结论）。
// 返回 true 表示已标记，调用方应跳过后续阶段。
func (b *nodeBudget) markTruncated(rep *NodeReport, stage string, tr *debuglog.NodeTrace, started time.Time) bool {
	if !b.exhausted() {
		return false
	}
	rep.Truncated = true
	rep.TruncatedStage = stage
	addStage(tr, "单节点总预算耗尽（"+stage+"未完成，后续阶段跳过）", started, false,
		fmt.Sprintf("该阶段耗时 %.1fs", time.Since(started).Seconds()))
	return true
}

// cutUnlockResults 预算在解锁阶段耗尽时，把因 ctx 取消而失败/跳过的平台统一标成「未检测」，
// 避免诊断链路把它们显示成「网络错误」（那是平台的 10s 超时或节点不通的语义，不是预算）。
// 已经得出解锁/锁定结论的平台保持原样。
func cutUnlockResults(unlocks map[string]unlock.Result) {
	for id, res := range unlocks {
		cancelled := res.Status == unlock.StatusSkipped ||
			errors.Is(res.Err, context.DeadlineExceeded) || errors.Is(res.Err, context.Canceled)
		if !cancelled {
			continue
		}
		res.Status = unlock.StatusSkipped
		res.Note = nodeBudgetCutNote
		unlocks[id] = res
	}
}

// testSingleNodeAttempt 单次完整检测（一个节点一轮：延迟 → 落地识别 → 解锁 → 带宽），并把过程写入诊断链路。
// 解锁 trace 与落地国家作为返回值交回，由 testSingleNodeWithHosts 按 mergeLiveRetry 同一规则合并，确保 trace 与 CSV 一致。
func (r *Runner) testSingleNodeAttempt(ctx context.Context, entry parser.NodeEntry, attempt, maxAttempts int, tr *debuglog.NodeTrace) (rep NodeReport, attemptCountry string, attemptUnlock []debuglog.UnlockTraceLine) {
	defer func() {
		if !rep.Alive && rep.ErrorMsg != "" && r.cfg != nil && !r.cfg.Output.IncludeServerColumn {
			rep.ErrorMsg = sanitizeServerFromError(rep.ErrorMsg, rep.Server)
		}
	}()

	if entry.ParseError != "" || entry.RawConfig == nil {
		msg := entry.ParseError
		if msg == "" {
			msg = "节点配置为空或无法解析"
		}
		return deadReportKind(entry, msg, "parse"), "", nil
	}

	parseStart := time.Now()
	pClient, err := proxyclient.New(entry.RawConfig, r.bucket)
	if err != nil {
		return deadReportKind(entry, err.Error(), "parse"), "", nil
	}
	defer pClient.Close()
	var budgetTotal time.Duration
	if r.cfg.Network.NodeTimeoutSec > 0 {
		if r.cfg.Network.NodeTimeoutSec > config.MaxNodeTimeoutSec {
			budgetTotal = time.Duration(config.MaxNodeTimeoutSec) * time.Second
		} else {
			budgetTotal = time.Duration(r.cfg.Network.NodeTimeoutSec) * time.Second
		}
	}
	budget := newNodeBudget(budgetTotal)

	rep = NodeReport{
		Index:    entry.Index,
		Name:     entry.Name,
		Type:     entry.Type,
		Server:   entry.Server,
		Source:   entry.Source,
		Region:   "-",
		Unlocks:  make(map[string]unlock.Result),
		Attempts: attempt,
	}
	if tr != nil {
		tr.Attempts = attempt
		tr.Stages = append(tr.Stages, debuglog.Stage{
			Name:    fmt.Sprintf("第 %d 次尝试 · 内核节点解析", attempt),
			Elapsed: msSince(parseStart),
			OK:      true,
			Detail:  fmt.Sprintf("protocol=%s server=%s", rep.Type, rep.Server),
		})
	}
	if rep.Name == "" {
		rep.Name = pClient.Proxy.Name()
	}
	if rep.Type == "" || rep.Type == "unknown" {
		rep.Type = strings.ToLower(pClient.Proxy.Type().String())
	}

	// 阶段 1a：轻量冷启动探活（不占用 heavySem，使死节点快速排空）
	var (
		latHTTPCli  *http.Client
		latTarget   string
		coldElapsed time.Duration
		coldStart   time.Time
	)
	if r.cfg.Latency.Enabled {
		coldStart = time.Now()
		latCtx, cancelLat := budget.context(ctx)
		latHTTPCli, latTarget, _ = r.probeColdConnect(latCtx, pClient, &rep)
		cancelLat()
		coldElapsed = time.Since(coldStart)
		budget.settle(coldElapsed)
		// 预算在冷启动探测期间就耗尽（只有把预算配得比两次探测超时还短才会发生）：
		// 这是「没测完」，不能报成「节点不可达」，也不该触发不可达重测。
		if budget.exhausted() && !rep.Alive && rep.FailureKind == "network" {
			rep.ErrorMsg = "单节点总预算耗尽（node_timeout_sec），延迟探测未完成"
			rep.FailureKind = "budget"
		}
		if (rep.Alive || rep.FailureKind == "budget") && budget.exhausted() {
			addStage(tr, "阶段1 延迟采样（TTFB / P95）", coldStart, rep.Alive, stage1Detail(&rep))
			budget.markTruncated(&rep, "延迟采样", tr, coldStart)
			return rep, attemptCountry, attemptUnlock
		}
		if !rep.Alive && r.cfg.SpeedTest.SkipIfDead {
			addStage(tr, "阶段1 延迟采样（TTFB / P95）", coldStart, rep.Alive, stage1Detail(&rep))
			return rep, attemptCountry, attemptUnlock
		}
	}

	// 限制同时进入重阶段+测速排队的存活节点总数，使 speedSem 拥塞时仍有 probeWorkers 继续排空死节点。
	// 严格加锁顺序：speedPipeSem → heavySem → speedSem，排队时间均不计入单节点预算。
	if r.speedPipeSem != nil {
		select {
		case r.speedPipeSem <- struct{}{}:
			defer func() { <-r.speedPipeSem }()
		case <-ctx.Done():
			if r.cfg.Latency.Enabled {
				addStage(tr, "阶段1 延迟采样（TTFB / P95）", coldStart, rep.Alive, stage1Detail(&rep))
			}
			if !rep.Alive {
				rep.FailureKind = "cancelled"
				rep.ErrorMsg = "任务已取消"
			}
			return rep, attemptCountry, attemptUnlock
		}
	}

	// 进入重阶段（Keep-Alive RTT 采样 → 落地识别 → 解锁检测）：严格受 concurrent 并发位限制，
	// 排队时间不计入单节点预算，且在进入阶段 4 测速前释放 heavySem。
	earlyExit := false
	releaseHeavy := func() {}
	if r.heavySem != nil {
		select {
		case r.heavySem <- struct{}{}:
			releaseHeavy = func() { <-r.heavySem }
		case <-ctx.Done():
			if r.cfg.Latency.Enabled {
				addStage(tr, "阶段1 延迟采样（TTFB / P95）", coldStart, rep.Alive, stage1Detail(&rep))
			}
			if !rep.Alive {
				rep.FailureKind = "cancelled"
				rep.ErrorMsg = "任务已取消"
			}
			return rep, attemptCountry, attemptUnlock
		}
	}

	func() {
		defer releaseHeavy()

		// 阶段 1b：Keep-Alive 连续 RTT 采样（P95）
		if r.cfg.Latency.Enabled && rep.Alive && latHTTPCli != nil {
			rttStart := time.Now()
			rttCtx, cancelRTT := budget.context(ctx)
			r.sampleKeepAliveRTT(rttCtx, latHTTPCli, latTarget, &rep)
			cancelRTT()
			latHTTPCli.CloseIdleConnections()
			rttElapsed := time.Since(rttStart)
			budget.settle(rttElapsed)
			if tr != nil {
				tr.Stages = append(tr.Stages, debuglog.Stage{
					Name:    "阶段1 延迟采样（TTFB / P95）",
					Elapsed: roundMs(coldElapsed + rttElapsed),
					OK:      rep.Alive,
					Detail:  stage1Detail(&rep),
				})
			}
			if budget.markTruncated(&rep, "延迟采样", tr, rttStart) {
				earlyExit = true
				return
			}
		} else if r.cfg.Latency.Enabled {
			addStage(tr, "阶段1 延迟采样（TTFB / P95）", coldStart, rep.Alive, stage1Detail(&rep))
		}

		// 阶段 2：识别落地 IP 与国家/地区码
		geoStart := time.Now()
		geoCtx, cancelGeo := budget.context(ctx)
		ip, country := r.detectLandingGeo(geoCtx, pClient)
		cancelGeo()
		rep.LandingIP = ip
		if country != "" {
			rep.Region = country
		}
		if country != "" || (!r.cfg.Latency.Enabled && ip != "") {
			rep.Alive = true
			rep.ErrorMsg = ""
			rep.FailureKind = ""
		}
		budget.settle(time.Since(geoStart))
		addStage(tr, "阶段2 落地 IP / 地区识别", geoStart, country != "", fmt.Sprintf("ip=%s loc=%s", rep.LandingIP, rep.Region))
		if budget.exhausted() {
			if !rep.Alive {
				rep.FailureKind = "budget"
				rep.ErrorMsg = "单节点总预算耗尽，落地识别未完成"
			}
			budget.markTruncated(&rep, "落地识别", tr, geoStart)
			earlyExit = true
			return
		}

		// 关闭延迟检测时，单凭 IP 服务失败不能认定节点不可达。
		// 启用 skip_if_dead 且尚无连通证据时，用主/备用探测地址做轻量连通检查，
		// 不记录延迟数值；两者失败才按现有延迟探测策略跳过后续阶段。
		if !r.cfg.Latency.Enabled && !rep.Alive && r.cfg.SpeedTest.SkipIfDead {
			start := time.Now()
			probeCtx, cancelProbe := budget.context(ctx)
			timeout := time.Duration(r.cfg.Latency.TimeoutMS) * time.Millisecond
			cli := pClient.HTTPClient(timeout, 3)
			first := probeHTTPOnceTimed(probeCtx, cli, r.cfg.Latency.ProbeURL, timeout, false)
			ok := first.OK
			if !ok && probeCtx.Err() == nil && !r.shouldSkipFallbackProbe(rep.Type, rep.Server, first.Err) {
				fallback := r.cfg.Latency.FallbackProbeURL
				if fallback == "" {
					fallback = r.cfg.Latency.ProbeURL
				}
				ok = probeHTTPOnceTimed(probeCtx, cli, fallback, timeout, false).OK
			}
			cancelProbe()
			budget.settle(time.Since(start))
			rep.Alive = ok
			addStage(tr, "连通性确认（未采样延迟）", start, ok, "落地识别未成功，使用主/备用探测地址确认")
			if budget.exhausted() {
				if !ok {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，连通性确认未完成"
				}
				budget.markTruncated(&rep, "连通性确认", tr, start)
				earlyExit = true
				return
			}
			if ctx.Err() != nil {
				rep.FailureKind = "cancelled"
				rep.ErrorMsg = "任务已取消"
				earlyExit = true
				return
			}
			if !ok {
				rep.FailureKind = "network"
				rep.ErrorMsg = first.Err
				if rep.ErrorMsg == "" {
					rep.ErrorMsg = "连通性确认失败"
				}
				earlyExit = true
				return
			}
		}

		// 阶段 3：流媒体与 AI 多平台并发解锁检测
		platformIDs := unlock.ActivePlatformIDs(r.cfg.Unlock.Enabled, r.cfg.Unlock.Platforms)
		if len(platformIDs) > 0 && (rep.Alive || !r.cfg.Latency.Enabled || !r.cfg.SpeedTest.SkipIfDead) {
			unlockStart := time.Now()
			unlockCtx, cancelUnlock := budget.context(ctx)
			env := &unlock.SharedEnv{
				BaseTransport:  pClient.Transport,
				RootCtx:        unlockCtx,
				LandingIP:      rep.LandingIP,
				LandingCountry: country,
				IPApiURL:       r.cfg.Unlock.IPApiURL,
				IPHTTPSURL:     r.cfg.Unlock.IPHTTPSURL,
			}
			if tr != nil {
				attemptCountry = country
			}
			var traceMu sync.Mutex
			rep.Unlocks = unlock.RunAllTraced(
				unlockCtx,
				env,
				platformIDs,
				r.cfg.Unlock.Concurrent,
				r.cfg.Unlock.TimeoutSec,
				r.cfg.Unlock.Retries,
				func(res unlock.Result, elapsed time.Duration) {
					if tr == nil {
						return
					}
					errMsg := ""
					if res.Err != nil {
						errMsg = res.Err.Error()
					}
					statusText := "未知"
					switch res.Outcome() {
					case "unlocked":
						statusText = "解锁"
					case "observed":
						statusText = "已获取"
					case "restricted":
						statusText = "锁定"
					case "network_error":
						statusText = "网络错误"
					case "skipped":
						statusText = "未检测"
					}
					line := debuglog.UnlockTraceLine{
						Platform:     res.PlatformID,
						Column:       res.ColumnName,
						Status:       statusText,
						Outcome:      res.Outcome(),
						Reason:       res.Reason,
						Evidence:     res.Evidence,
						RegionSource: res.RegionSource,
						Region:       res.Region,
						PageRegion:   res.PageRegion,
						Note:         res.Note,
						Error:        errMsg,
						ElapsedMs:    float64(elapsed.Microseconds()) / 1000,
					}
					traceMu.Lock()
					replaced := false
					for i := range attemptUnlock {
						if attemptUnlock[i].Platform == res.PlatformID {
							if !isWeakUnlockResult(res) || attemptUnlock[i].Outcome == "unknown" || attemptUnlock[i].Outcome == "network_error" || attemptUnlock[i].Outcome == "skipped" {
								attemptUnlock[i] = line
							}
							replaced = true
							break
						}
					}
					if !replaced {
						attemptUnlock = append(attemptUnlock, line)
					}
					traceMu.Unlock()
				},
			)
			cancelUnlock()
			budget.settle(time.Since(unlockStart))
			addStage(tr, "阶段3 流媒体 / AI 解锁检测", unlockStart, true, fmt.Sprintf("%d 项检测完成", len(rep.Unlocks)))
			if budget.exhausted() {
				cutUnlockResults(rep.Unlocks)
				syncCutUnlockTrace(attemptUnlock, rep.Unlocks)
			}
			if rep.Alive && budget.markTruncated(&rep, "解锁检测", tr, unlockStart) {
				earlyExit = true
				return
			}
		}
	}()
	if earlyExit {
		return rep, attemptCountry, attemptUnlock
	}

	// 阶段 4：受控并发下载测速（独立信号量，避免大量节点同时抢占本地下行带宽导致测速失真）
	// 零带宽自动重测仅重跑阶段 4，复用已测得的延迟、落地与解锁结果，避免重复消耗 30 次 RTT 与全部解锁请求。
	if r.cfg.SpeedTest.Enabled && (rep.Alive || !r.cfg.Latency.Enabled || !r.cfg.SpeedTest.SkipIfDead) {
		for {
			queueStart := time.Now()
			// 排队等测速并发位的时间不计入节点预算：那是别人占着带宽，不是这个节点慢。
			// 排队期间只响应全局取消（ctx），不响应预算。
			var queued time.Duration
			var dlStart time.Time
			var sr speedMeasureResult
			var cancelledWhileQueued bool
			select {
			case r.speedSem <- struct{}{}:
				func() {
					defer func() { <-r.speedSem }()
					queued = time.Since(queueStart)
					dlStart = time.Now()
					speedCtx, cancelSpeed := budget.context(ctx)
					defer cancelSpeed()
					pClient.SetThrottleContext(true, speedCtx)
					defer pClient.SetThrottle(false)
					sr = r.measureDownloadSpeedDetailed(speedCtx, pClient)
				}()
			case <-ctx.Done():
				cancelledWhileQueued = true
			}
			if cancelledWhileQueued {
				break
			}
			budget.settle(time.Since(dlStart))
			rep.BandwidthMBps = sr.mbps
			if rep.BandwidthMBps > 0 {
				rep.Alive = true
				rep.ErrorMsg = ""
				rep.FailureKind = ""
			}
			stageName := "阶段4 下载带宽测速"
			if rep.Attempts > attempt {
				stageName = fmt.Sprintf("阶段4 下载带宽测速（第 %d 次）", rep.Attempts)
			}
			addStage(tr, stageName, dlStart, rep.BandwidthMBps > 0, formatSpeedStageDetail(sr, queued))
			// 已经算出带宽数值就不算截断（下载被预算掐断但已拿到足够字节，数值仍有效）
			if rep.BandwidthMBps > 0 {
				rep.SpeedFailed = false
				break
			}
			if rep.Alive && budget.markTruncated(&rep, "带宽测速", tr, dlStart) {
				break
			}
			if !rep.Alive {
				break
			}
			rep.SpeedFailed = true
			if !r.cfg.Advanced.Retry.Enabled || !r.cfg.Advanced.Retry.RetryZeroSpeed || rep.Attempts >= maxAttempts || ctx.Err() != nil {
				break
			}
			rep.Retried = true
			rep.RetryReason = "带宽为 0"
			if tr != nil {
				tr.Stages = append(tr.Stages, debuglog.Stage{
					Name:   fmt.Sprintf("第 %d 次尝试结论：带宽为 0 → 仅重测带宽", rep.Attempts),
					OK:     false,
					Detail: "复用已获得的延迟、落地与解锁结果",
				})
			}
			// 释放测速并发位后再退避，避免睡眠期间占住 speedSem
			cancelled := false
			select {
			case <-ctx.Done():
				cancelled = true
			case <-time.After(time.Duration(rep.Attempts) * 700 * time.Millisecond):
			}
			if cancelled || ctx.Err() != nil {
				break
			}
			rep.Attempts++
			if tr != nil {
				tr.Attempts = rep.Attempts
			}
		}
	}

	if !rep.Alive && rep.ErrorMsg == "" {
		rep.ErrorMsg = "未确认节点连通性"
		rep.FailureKind = "network"
	}
	return rep, attemptCountry, attemptUnlock
}

// testSingleNode 单节点检测入口：执行首次检测，并按配置对“失败 / 零带宽”节点自动重测
func (r *Runner) testSingleNode(ctx context.Context, entry parser.NodeEntry) NodeReport {
	return r.testSingleNodeWithHosts(ctx, entry, nil)
}

func (r *Runner) testSingleNodeWithHosts(ctx context.Context, entry parser.NodeEntry, nodeHosts map[string]struct{}) NodeReport {
	maxAttempts := 1
	if r.cfg.Advanced.Retry.Enabled {
		maxAttempts = max(r.cfg.Advanced.Retry.MaxAttempts, 1)
	}

	var trace *debuglog.NodeTrace
	if r.sink != nil && r.sink.Enabled() && r.debug {
		trace = &debuglog.NodeTrace{
			Index:  entry.Index,
			Name:   entry.Name,
			Type:   entry.Type,
			Server: entry.Server,
			Source: entry.Source,
		}
		// 落地国家在阶段 2 才确定，延迟到 unlock 结果写入前回填
	}

	var rep NodeReport
	// 链路写入放进 defer：无论是正常结束、预算提前收尾还是 panic 被兜住，
	// 每个节点都必须留下一份 node-traces 文件，否则 -debug 的「逐节点链路」承诺就是假的。
	// 写入错误也不再静默丢弃，交给 sink 汇总到运行结束的自检里。
	if trace != nil {
		defer func() {
			trace.Attempts = max(rep.Attempts, 1)
			if err := r.sink.WriteNodeTrace(trace); err != nil {
				r.sink.RecordTraceFailure(entry.Index, entry.Name, err)
			}
		}()
	}
	hasRep := false
	attemptsMade := 0
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if ctx.Err() != nil {
			if !hasRep {
				rep = deadReportKind(entry, "任务已取消", "cancelled")
			}
			break
		}
		attemptsMade = attempt

		var kernelLines []string
		var kernelStats kernellog.CaptureStats
		stopKernel := func() {}
		if trace != nil && r.cfg.Advanced.DebugKeepMihomoLogs {
			// 为单次尝试的分隔标题预留 1 行，避免 debuglog 按 MaxLogLines 截取末尾时把标题与头部裁掉。
			captureLimit := max(r.cfg.Advanced.DebugLogMaxPerNode-1, 1)
			stopKernel = kernellog.CaptureFiltered(&kernelLines, captureLimit, makeKernelLogFilter(entry, nodeHosts), &kernelStats)
		}

		var curCountry string
		var curUnlock []debuglog.UnlockTraceLine
		cur := func() NodeReport {
			defer stopKernel()
			var rCur NodeReport
			rCur, curCountry, curUnlock = r.testSingleNodeAttempt(ctx, entry, attempt, maxAttempts, trace)
			return rCur
		}()
		attemptsMade = max(attemptsMade, cur.Attempts)

		if trace != nil && (len(kernelLines) > 0 || kernelStats.Filtered > 0) {
			if kernelStats.Filtered > 0 {
				trace.Kernel = append(trace.Kernel, fmt.Sprintf("--- 第 %d 次尝试期间的进程级内核日志（已过滤 %d 条其他节点日志，仍可能包含并发共享日志） ---", attempt, kernelStats.Filtered))
			} else {
				trace.Kernel = append(trace.Kernel, fmt.Sprintf("--- 第 %d 次尝试期间的进程级内核日志（可能包含其他节点，不代表本节点） ---", attempt))
			}
			trace.Kernel = append(trace.Kernel, kernelLines...)
		}

		// 重测结果择优：任一次成功即认为节点可用；带宽取多次尝试中的最高值，并回填重测补全的落地与解锁项。
		// trace.Unlock 与 trace.LandingCountry 严格复用同一规则合并，防止与 CSV 结论分叉。
		switch {
		case !hasRep:
			rep, hasRep = cur, true
			if trace != nil {
				trace.LandingIP = cur.LandingIP
				trace.LandingCountry = curCountry
				trace.Unlock = curUnlock
			}
		case cur.Alive && !rep.Alive:
			if !cur.Retried {
				cur.Retried, cur.RetryReason = rep.Retried, rep.RetryReason
			}
			rep = cur
			if trace != nil {
				trace.LandingIP = cur.LandingIP
				trace.LandingCountry = curCountry
				trace.Unlock = curUnlock
			}
		case cur.Alive && rep.Alive:
			sameExit := rep.LandingIP == "" || cur.LandingIP == "" || rep.LandingIP == cur.LandingIP
			var prevUnlocks map[string]unlock.Result
			if trace != nil && sameExit {
				prevUnlocks = cloneUnlockResults(rep.Unlocks)
			}
			mergeLiveRetry(&rep, cur)
			if trace != nil && sameExit {
				if trace.LandingIP == "" && cur.LandingIP != "" {
					trace.LandingIP = cur.LandingIP
				}
				if trace.LandingCountry == "" && curCountry != "" && rep.LandingIP == cur.LandingIP {
					trace.LandingCountry = curCountry
				}
				trace.Unlock = mergeUnlockTraceLines(trace.Unlock, curUnlock, prevUnlocks, cur.Unlocks)
			}
		}

		if cur.Alive || attemptsMade >= maxAttempts {
			break
		}

		// 判断是否需要整节点重测（零带宽已在阶段 4 内部就地重测，不重跑延迟/落地/解锁）
		// 预算截断（FailureKind=budget / Truncated）以及确定性解析/认证失败不重测。
		reason := ""
		if !cur.Alive && !isNonRetryableDeadError(cur) && r.cfg.Advanced.Retry.RetryDead {
			reason = "不可达"
		}
		if reason == "" {
			break
		}
		if ctx.Err() != nil {
			break
		}
		rep.Retried = true
		rep.RetryReason = reason
		if trace != nil {
			trace.Stages = append(trace.Stages, debuglog.Stage{
				Name:   fmt.Sprintf("第 %d 次尝试结论：%s → 触发自动重测", attempt, reason),
				OK:     false,
				Detail: cur.ErrorMsg,
			})
		}
		// 重测前短暂退避，避开瞬时拥塞
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(attempt) * 700 * time.Millisecond):
		}
	}

	rep.Attempts = max(attemptsMade, 1)
	return rep
}

func isNonRetryableDeadError(cur NodeReport) bool {
	if cur.FailureKind == "parse" || cur.FailureKind == "budget" {
		return true
	}
	return cur.ErrorMsg == "认证失败（密码 / UUID 错误）"
}

func extractDomainHost(server string) string {
	s := strings.TrimSpace(server)
	if s == "" {
		return ""
	}
	host := s
	if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	return host
}

func collectNodeDomainHosts(entries []parser.NodeEntry) map[string]struct{} {
	hosts := make(map[string]struct{})
	for _, e := range entries {
		if h := extractDomainHost(e.Server); h != "" {
			hosts[h] = struct{}{}
		}
	}
	return hosts
}

// makeKernelLogFilter 保守剔除明确属于其他节点的日志：
// 1) "Closing outdated proxy [<other>]"；2) 针对其他节点服务器域名的 "[DNS]" 行。
// 对不含明确节点归属的 REALITY / XTLS / TLS / 拨号报错一律保留，避免漏掉真实故障。
func makeKernelLogFilter(entry parser.NodeEntry, knownHosts map[string]struct{}) func(string) bool {
	selfName := entry.Name
	selfHost := extractDomainHost(entry.Server)
	return func(line string) bool {
		if idx := strings.Index(line, "Closing outdated proxy ["); idx >= 0 {
			rest := line[idx+len("Closing outdated proxy ["):]
			if end := strings.LastIndex(rest, "]"); end >= 0 {
				name := rest[:end]
				if name != "" && name != selfName {
					return false
				}
			}
		}
		if len(knownHosts) > 0 && strings.HasPrefix(line, "[DNS] ") {
			rest := line[len("[DNS] "):]
			host := ""
			for _, pfx := range []string{"cache hit ", "cache miss ", "resolve "} {
				if strings.HasPrefix(rest, pfx) {
					after := rest[len(pfx):]
					if sp := strings.IndexByte(after, ' '); sp >= 0 {
						after = after[:sp]
					}
					host = after
					break
				}
			}
			// 兼容 Mihomo "[DNS] <host> --> [ip] ..." 直出格式
			if host == "" {
				if arrow := strings.Index(rest, " --> "); arrow > 0 {
					host = rest[:arrow]
				}
			}
			host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
			if host != "" && host != selfHost {
				if _, isOther := knownHosts[host]; isOther {
					return false
				}
			}
		}
		return true
	}
}

// mergeLiveRetry 保留首次冷启动和延迟采样作为一个整体，不把不同轮次的 TTFB、P95、
// ColdTiming 拼在一起。带宽取最大；已知出口不一致时不合并地区和解锁结果。
// 任一轮发生预算截断都保留截断标记，避免把未完成的重测误报为完整。
func mergeLiveRetry(rep *NodeReport, cur NodeReport) {
	if cur.BandwidthMBps > rep.BandwidthMBps {
		rep.BandwidthMBps = cur.BandwidthMBps
	}
	if rep.BandwidthMBps > 0 {
		rep.SpeedFailed = false
	}
	if cur.Truncated && !rep.Truncated {
		rep.Truncated, rep.TruncatedStage = true, cur.TruncatedStage
	}
	sameExit := rep.LandingIP == "" || cur.LandingIP == "" || rep.LandingIP == cur.LandingIP
	if !sameExit {
		return
	}
	if rep.LandingIP == "" && cur.LandingIP != "" {
		rep.LandingIP, rep.Region = cur.LandingIP, cur.Region
	} else if rep.LandingIP != "" && rep.LandingIP == cur.LandingIP && (rep.Region == "" || rep.Region == "-") && cur.Region != "" && cur.Region != "-" {
		rep.Region = cur.Region
	}
	if rep.Unlocks == nil {
		rep.Unlocks = make(map[string]unlock.Result, len(cur.Unlocks))
	}
	mergeUnlockResults(rep.Unlocks, cur.Unlocks)
}

func isWeakUnlockResult(r unlock.Result) bool {
	if r.RawValue != "" {
		return r.RawValue == "-" || r.RawValue == "未知" || r.RawValue == "未核全"
	}
	return r.Status != unlock.StatusUnlocked && r.Status != unlock.StatusLocked
}

func mergeUnlockResults(dst, src map[string]unlock.Result) {
	for pid, sr := range src {
		if isWeakUnlockResult(sr) {
			continue
		}
		if dr, ok := dst[pid]; !ok || isWeakUnlockResult(dr) {
			dst[pid] = sr
		}
	}
}

// mergeUnlockTraceLines 按 mergeUnlockResults 的完全相同语义合并 trace 解锁项：
// 已知首次强结论不覆盖，仅在缺项或原项为弱结果而新项为强结果时更新。
func mergeUnlockTraceLines(dst, src []debuglog.UnlockTraceLine, dstRes, srcRes map[string]unlock.Result) []debuglog.UnlockTraceLine {
	idxByPID := make(map[string]int, len(dst))
	out := make([]debuglog.UnlockTraceLine, len(dst))
	copy(out, dst)
	for i, line := range out {
		idxByPID[line.Platform] = i
	}
	for _, sl := range src {
		pid := sl.Platform
		sr, hasSR := srcRes[pid]
		if !hasSR || isWeakUnlockResult(sr) {
			continue
		}
		idx, exists := idxByPID[pid]
		if !exists {
			idxByPID[pid] = len(out)
			out = append(out, sl)
			continue
		}
		if dr, hasDR := dstRes[pid]; !hasDR || isWeakUnlockResult(dr) {
			out[idx] = sl
		}
	}
	return out
}

func syncCutUnlockTrace(lines []debuglog.UnlockTraceLine, unlocks map[string]unlock.Result) {
	for i := range lines {
		res, ok := unlocks[lines[i].Platform]
		if !ok {
			continue
		}
		if res.Status == unlock.StatusSkipped && res.Note == nodeBudgetCutNote {
			lines[i].Status = "未检测"
			lines[i].Outcome = "skipped"
			lines[i].Note = nodeBudgetCutNote
		}
	}
}

// addStage 记录阶段耗时与结果到诊断链路
func addStage(tr *debuglog.NodeTrace, name string, started time.Time, ok bool, detail string) {
	if tr == nil {
		return
	}
	tr.Stages = append(tr.Stages, debuglog.Stage{
		Name:    name,
		Elapsed: msSince(started),
		OK:      ok,
		Detail:  detail,
	})
}

func msSince(started time.Time) float64 {
	return math.Round(float64(time.Since(started).Microseconds())/100) / 10
}

// shouldSkipFallbackProbe 判断冷启动主探测失败后是否应跳过备用探测 URL。
// 1) 代理认证失败：换任何目标 URL 都会失败；
// 2) 预检已确认域名 DNS 无结果或全部采样 IP:port 均 TCP 不可达（仅非 UDP、且排除目标 HTTP 状态码响应）。
func (r *Runner) shouldSkipFallbackProbe(proto, server, firstErr string) bool {
	if firstErr == "认证失败（密码 / UUID 错误）" {
		return true
	}
	if strings.HasPrefix(firstErr, "探测地址返回 HTTP ") {
		return false
	}
	if preflight.IsUDPType(proto) {
		return false
	}
	host := extractDomainHost(server)
	if host == "" {
		return false
	}
	return r.preflightHints.NoAnswer[host] || r.preflightHints.Unreachable[host]
}

// measureLatencySuite 执行首包冷启动探测 (TTFB) + PingCount 轮 Keep-Alive 延迟采样
func (r *Runner) measureLatencySuite(ctx context.Context, pClient *proxyclient.Client, rep *NodeReport) {
	httpCli, targetURL, ok := r.probeColdConnect(ctx, pClient, rep)
	if !ok {
		return
	}
	r.sampleKeepAliveRTT(ctx, httpCli, targetURL, rep)
}

func (r *Runner) probeColdConnect(ctx context.Context, pClient *proxyclient.Client, rep *NodeReport) (*http.Client, string, bool) {
	pingTimeout := time.Duration(r.cfg.Latency.TimeoutMS) * time.Millisecond
	httpCli := pClient.HTTPClient(pingTimeout, 3)

	targetURL := r.cfg.Latency.ProbeURL
	// 第 0 次：冷启动连接（包含代理握手 + TLS 握手 + HTTP 首字节响应 -> TTFB）
	cold := probeHTTPOnceTimed(ctx, httpCli, targetURL, pingTimeout, true)
	ttfbMs, ok, firstErr := cold.Ms, cold.OK, cold.Err
	if !ok {
		if r.shouldSkipFallbackProbe(rep.Type, rep.Server, firstErr) {
			rep.Alive = false
			rep.ErrorMsg = firstErr
			if rep.ErrorMsg == "" {
				rep.ErrorMsg = "连接超时或握手不可达"
			}
			rep.FailureKind = "network"
			rep.ColdTiming = cold.Timing
			return nil, "", false
		}
		// 冷启动失败时，换用备用探测地址再确认 1 次（既排除单站点偶发阻断，又避免死节点重复空耗超时）
		altURL := r.cfg.Latency.FallbackProbeURL
		if altURL == "" {
			altURL = targetURL
		}
		if alt := probeHTTPOnceTimed(ctx, httpCli, altURL, pingTimeout, true); alt.OK {
			cold = alt
			ttfbMs, ok, targetURL = alt.Ms, true, altURL
		} else {
			rep.Alive = false
			rep.ErrorMsg = "连接超时或握手不可达"
			rep.FailureKind = "network"
			if firstErr != "" {
				rep.ErrorMsg = firstErr
			}
			rep.ColdTiming = cold.Timing
			return nil, "", false
		}
	}

	rep.Alive = true
	rep.TTFBMs = math.Round(ttfbMs)
	rep.ColdTiming = cold.Timing
	return httpCli, targetURL, true
}

func (r *Runner) sampleKeepAliveRTT(ctx context.Context, httpCli *http.Client, targetURL string, rep *NodeReport) {
	pingTimeout := time.Duration(r.cfg.Latency.TimeoutMS) * time.Millisecond
	totalCount := r.cfg.Latency.PingCount
	samples := make([]float64, 0, totalCount)

	// 在已建立的 Keep-Alive 连接上执行 PingCount 轮 RTT 采样。
	// 若偶发连接重建（Reused=false），剔除冷启动握手样本以免拉高 P95；
	// 仅在超过丢弃上限（如服务端始终返回 Connection: close）时回退计入，避免样本归零。
	// 连续 3 轮全失败则提前跳出，避免死节点空耗超时。
	consecutiveFailures := 0
	discardedCold := 0
	maxColdDiscards := min(max(totalCount/5, 3), 10)
	for range totalCount {
		if ctx.Err() != nil {
			break
		}
		rtt, pingOK, reused := probeKeepAliveOnce(ctx, httpCli, targetURL, pingTimeout)
		if pingOK {
			consecutiveFailures = 0
			if !reused && discardedCold < maxColdDiscards {
				discardedCold++
				continue
			}
			samples = append(samples, rtt)
			continue
		}
		consecutiveFailures++
		if consecutiveFailures >= 3 {
			break
		}
	}

	rep.Alive = true
	rep.P95Samples = len(samples)
	if len(samples) < 20 {
		return
	}

	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	rep.P95Ms = math.Round(calcPercentile(sorted, 95))
}

func probeKeepAliveOnce(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration) (float64, bool, bool) {
	out := probeHTTPOnceTimedOpts(parentCtx, cli, targetURL, timeout, false, true)
	return out.Ms, out.OK, out.Reused
}

func probeHTTPOnce(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration, traceTTFB bool) (float64, bool) {
	ms, ok, _ := probeHTTPOnceDetail(parentCtx, cli, targetURL, timeout, traceTTFB)
	return ms, ok
}

// probeHTTPOnceDetail 与 probeHTTPOnce 相同，但额外返回失败原因（用于 -debug 诊断链路）
func probeHTTPOnceDetail(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration, traceTTFB bool) (float64, bool, string) {
	out := probeHTTPOnceTimed(parentCtx, cli, targetURL, timeout, traceTTFB)
	return out.Ms, out.OK, out.Err
}

// ProbeTiming 冷启动探测的分段耗时（毫秒，0 表示未捕获到该段）。
// 只在本阶段第 1 次（冷启动）探测时有意义：后续采样复用 Keep-Alive 连接，不会再触发建连 / TLS 事件。
// 分段全部由 net/http 自身的 httptrace 钩子切出，不依赖节点协议的拨号实现（TCP / QUIC 类协议都适用）：
//
//	GetConn ──► TLS 握手开始 ──► TLS 握手完成 ──► GotConn ──► 首字节
//	└──── 隧道建立 ────┘└──── TLS ────┘            └─── 首包 ───┘
type ProbeTiming struct {
	TunnelMs    float64 // GetConn→TLS 握手开始：拨号节点服务器 + 代理协议握手（hysteria2 QUIC / VMess / Trojan / Reality…）；HTTP 探测地址时为 GetConn→GotConn 的全部建连时间
	ConnectMs   float64 // 隧道建立中「TCP 连接节点服务器」的耗时（net.Dialer 钩子；UDP 类协议或钩子未触发时为 0）
	TLSMs       float64 // TLS 握手：出口↔目标站点；HTTP 探测地址恒为 0
	FirstByteMs float64 // 连接就绪（GotConn）→ 首字节：请求发出到目标站点返回首字节
}

// probeOutcome 一次探测的完整结果
type probeOutcome struct {
	Ms     float64
	OK     bool
	Reused bool
	Err    string
	Timing ProbeTiming
}

// timingCollector 并发安全地收集 httptrace 时间点（双栈拨号可能并行触发 Connect 事件，只记最早开始与首次成功）
type timingCollector struct {
	mu           sync.Mutex
	start        time.Time // 发请求的时刻（TTFB 起点，与引入分段前保持一致）
	getConn      time.Time
	connectStart time.Time
	connectDone  time.Time
	tlsStart     time.Time
	tlsDone      time.Time
	connReady    time.Time
	firstByteAt  time.Time
}

func newTimingCollector(start time.Time) *timingCollector {
	return &timingCollector{start: start}
}

func (c *timingCollector) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GetConn: func(string) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.getConn.IsZero() {
				c.getConn = time.Now()
			}
		},
		// ConnectStart/Done 由 net.Dialer 内部触发（internal/nettrace），只包住真正的 TCP connect，
		// 不包含自定义 DialContext 里前后的代理协议握手，所以只作为「其中 TCP 连接耗时」记录
		ConnectStart: func(_, _ string) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.connectStart.IsZero() {
				c.connectStart = time.Now()
			}
		},
		ConnectDone: func(_, _ string, err error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if err == nil && !c.connectStart.IsZero() && c.connectDone.IsZero() {
				c.connectDone = time.Now()
			}
		},
		TLSHandshakeStart: func() {
			c.mu.Lock()
			if c.tlsStart.IsZero() {
				c.tlsStart = time.Now()
			}
			c.mu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			c.mu.Lock()
			// 握手失败（含被超时掐断）时 net/http 同样会回调；失败的握手不算「TLS 耗时」
			if err == nil && !c.tlsStart.IsZero() && c.tlsDone.IsZero() {
				c.tlsDone = time.Now()
			}
			c.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			c.mu.Lock()
			if !info.Reused && c.connReady.IsZero() {
				c.connReady = time.Now()
			}
			c.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			c.mu.Lock()
			if c.firstByteAt.IsZero() {
				c.firstByteAt = time.Now()
			}
			c.mu.Unlock()
		},
	}
}

// snapshot 把收集到的时间点换算成分段耗时；第二个返回值为 发请求→首字节 的总耗时（未收到首字节时为 0）
func (c *timingCollector) snapshot() (ProbeTiming, time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var t ProbeTiming
	switch {
	case c.getConn.IsZero():
	case !c.tlsStart.IsZero():
		t.TunnelMs = roundMs(c.tlsStart.Sub(c.getConn))
	case !c.connReady.IsZero():
		t.TunnelMs = roundMs(c.connReady.Sub(c.getConn))
	}
	if !c.connectStart.IsZero() && !c.connectDone.IsZero() {
		t.ConnectMs = roundMs(c.connectDone.Sub(c.connectStart))
	}
	if !c.tlsStart.IsZero() && !c.tlsDone.IsZero() {
		t.TLSMs = roundMs(c.tlsDone.Sub(c.tlsStart))
	}
	if !c.connReady.IsZero() && !c.firstByteAt.IsZero() {
		t.FirstByteMs = roundMs(c.firstByteAt.Sub(c.connReady))
	}
	var firstByte time.Duration
	if !c.firstByteAt.IsZero() {
		firstByte = c.firstByteAt.Sub(c.start)
	}
	return t, firstByte
}

func roundMs(d time.Duration) float64 {
	return math.Round(float64(d.Microseconds())/100) / 10
}

// probeHTTPOnceTimed 发一次探测请求，返回耗时 / 成功与否 / 中文失败原因 / 冷启动分段计时。
// traceTTFB 为 true 时耗时取首字节（TTFB），否则取整个请求耗时。
func probeHTTPOnceTimed(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration, traceTTFB bool) probeOutcome {
	return probeHTTPOnceTimedOpts(parentCtx, cli, targetURL, timeout, traceTTFB, false)
}

func probeHTTPOnceTimedOpts(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration, traceTTFB, trackReused bool) probeOutcome {
	start := time.Now()
	col := newTimingCollector(start)
	var reused atomic.Bool

	reqCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	if traceTTFB {
		reqCtx = httptrace.WithClientTrace(reqCtx, col.trace())
	} else if trackReused {
		reqCtx = httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				if info.Reused {
					reused.Store(true)
				}
			},
		})
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return probeOutcome{Err: "构造请求失败: " + err.Error()}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0.0.0")

	// 对探测请求禁止重定向，避免登录或劫持页面的 200 被当作成功。
	probeClient := *cli
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := probeClient.Do(req)
	timing, firstByteDur := col.snapshot()
	if err != nil {
		// 失败时也带上已捕获的分段（例如隧道建好了但 TLS 握手失败），诊断链路能看到卡在哪一段
		return probeOutcome{Err: classifyRequestError(err), Timing: timing}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return probeOutcome{Err: fmt.Sprintf("探测地址返回 HTTP %d", resp.StatusCode), Timing: timing}
	}

	elapsed := time.Since(start)
	if traceTTFB && firstByteDur > 0 {
		elapsed = firstByteDur
	}
	ms := float64(elapsed.Microseconds()) / 1000.0
	if ms < 1 {
		ms = 1
	}
	return probeOutcome{Ms: ms, OK: true, Reused: reused.Load(), Timing: timing}
}

// stage1Detail 阶段 1 的诊断明细：失败原因 + 冷启动分段耗时（有数据时才附上）
func stage1Detail(rep *NodeReport) string {
	detail := rep.ErrorMsg
	t := rep.ColdTiming
	if t.TunnelMs <= 0 && t.TLSMs <= 0 && t.FirstByteMs <= 0 {
		return detail
	}
	tunnel := fmt.Sprintf("%.0f", t.TunnelMs)
	if t.ConnectMs > 0 {
		tunnel += fmt.Sprintf("（其中 TCP 连接 %.0f）", t.ConnectMs)
	}
	segments := fmt.Sprintf("TTFB %.0fms = 隧道建立 %s + TLS %.0f + 首包 %.0f", rep.TTFBMs, tunnel, t.TLSMs, t.FirstByteMs)
	if detail != "" {
		return detail + "｜" + segments
	}
	return segments
}

// classifyRequestError 把 net/http 的底层错误翻译成中文，便于在诊断日志里快速定位
func classifyRequestError(err error) string {
	if err == nil {
		return ""
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "context deadline exceeded"), strings.Contains(lower, "timeout"), strings.Contains(lower, "i/o timeout"):
		return "连接超时（可能端口被墙 / 节点不可达）"
	case strings.Contains(lower, "connection refused"):
		return "连接被拒绝（服务端未监听该端口）"
	case strings.Contains(lower, "connection reset"):
		return "连接被重置（可能被中间设备阻断）"
	case strings.Contains(lower, "no such host"), strings.Contains(lower, "dns resolve failed"), strings.Contains(lower, "couldn't find ip"):
		return "域名解析失败（DNS 无结果）"
	case strings.Contains(lower, "tls"), strings.Contains(lower, "x509"), strings.Contains(lower, "handshake"), strings.Contains(lower, "certificate"), strings.Contains(lower, "fingerprint"), strings.Contains(lower, "crypto_error"):
		return "TLS/握手失败（证书或 SNI 不匹配）"
	case strings.Contains(lower, "quic"), strings.Contains(lower, "no recent network activity"):
		return "QUIC 连接失败或超时（可能 UDP 被阻断）"
	case strings.Contains(lower, "unexpected eof"), strings.Contains(lower, "eof"):
		return "连接被对端提前关闭（协议或密码不匹配）"
	case strings.Contains(lower, "authentication"),
		strings.Contains(lower, "unauthorized"),
		strings.Contains(lower, "invalid password"),
		strings.Contains(lower, "need auth"),
		strings.Contains(lower, "auth error"),
		strings.Contains(lower, "auth failed"),
		strings.Contains(lower, "auth_error"),
		strings.Contains(lower, "proxy auth"),
		strings.Contains(lower, "407 proxy"),
		strings.Contains(lower, "http 407"),
		strings.Contains(lower, "status 407"):
		return "认证失败（密码 / UUID 错误）"
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return "请求失败: " + ue.Err.Error()
	}
	return "请求失败: " + err.Error()
}

func sanitizeServerFromError(msg, server string) string {
	msg = strings.TrimSpace(msg)
	server = strings.TrimSpace(server)
	if msg == "" || server == "" {
		return msg
	}
	msg = strings.ReplaceAll(msg, server, "[入口已隐藏]")
	if host, _, err := net.SplitHostPort(server); err == nil {
		host = strings.TrimSpace(host)
		if len(host) >= 4 {
			msg = strings.ReplaceAll(msg, host, "[入口已隐藏]")
		}
	}
	return msg
}

func calcPercentile(sorted []float64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return sorted[0]
	}
	pos := (p / 100.0) * float64(n-1)
	loIdx := int(math.Floor(pos))
	hiIdx := int(math.Ceil(pos))
	if loIdx == hiIdx {
		return sorted[loIdx]
	}
	weight := pos - float64(loIdx)
	return sorted[loIdx]*(1-weight) + sorted[hiIdx]*weight
}

// detectLandingGeo 多源探测节点落地出口 IP 与 ISO-2 地区码（共享 10s 总预算，单源 4s 超时）
func (r *Runner) detectLandingGeo(ctx context.Context, pClient *proxyclient.Client) (ip, country string) {
	geoCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cli := pClient.HTTPClient(4*time.Second, 3)
	// IP 与地区必须来自同一个响应；部分结果只用于保留 IP，不拼接其他出口。
	accept := func(candidateIP, candidateCountry string) bool {
		candidateIP = strings.TrimSpace(candidateIP)
		candidateCountry = strings.ToUpper(strings.TrimSpace(candidateCountry))
		if candidateCountry == "XX" || candidateCountry == "T1" {
			candidateCountry = ""
		}
		if candidateIP != "" && candidateCountry != "" {
			ip, country = candidateIP, candidateCountry
			return true
		}
		if ip == "" && candidateIP != "" {
			ip = candidateIP
		}
		return false
	}
	for _, u := range []string{"https://cp.cloudflare.com/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace"} {
		if geoCtx.Err() != nil {
			return ip, country
		}
		req, err := http.NewRequestWithContext(geoCtx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := cli.Do(req)
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			continue
		}
		var candidateIP, candidateCountry string
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "ip="); ok {
				candidateIP = v
			}
			if v, ok := strings.CutPrefix(line, "loc="); ok {
				candidateCountry = v
			}
		}
		if accept(candidateIP, candidateCountry) {
			return ip, country
		}
	}
	if geoCtx.Err() != nil {
		return ip, country
	}
	if req, err := http.NewRequestWithContext(geoCtx, http.MethodGet, "https://api.ip.sb/geoip", nil); err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0")
		if resp, err := cli.Do(req); err == nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			var res struct {
				IP      string `json:"ip"`
				Country string `json:"country_code"`
			}
			if resp.StatusCode == http.StatusOK && json.Unmarshal(data, &res) == nil && accept(res.IP, res.Country) {
				return ip, country
			}
		}
	}
	if geoCtx.Err() != nil {
		return ip, country
	}
	// HTTPS 备用源只用于获取同一响应中的 IP 和国家；不推断托管/代理属性。
	if req, err := http.NewRequestWithContext(geoCtx, http.MethodGet, "https://ipwho.is/", nil); err == nil {
		if resp, err := cli.Do(req); err == nil {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			var res struct {
				Success bool   `json:"success"`
				Country string `json:"country_code"`
				IP      string `json:"ip"`
			}
			if resp.StatusCode == http.StatusOK && json.Unmarshal(data, &res) == nil && res.Success && accept(res.IP, res.Country) {
				return ip, country
			}
		}
	}
	return ip, country
}

type speedMeasureResult struct {
	mbps       float64
	ok         bool
	connectMs  float64
	transferMs float64
	steady     bool
}

const (
	speedWarmupMinTime  = 500 * time.Millisecond
	speedWarmupMinBytes = 128 * 1024
	speedSteadyMinTime  = 500 * time.Millisecond
	speedSteadyMinBytes = 256 * 1024
)

func speedHeaderTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 0
	}
	if timeout >= 6*time.Second {
		return 4 * time.Second
	}
	return timeout
}

func formatSpeedStageDetail(sr speedMeasureResult, queued time.Duration) string {
	detail := fmt.Sprintf("%.2f MB/s", sr.mbps)
	var meta []string
	if queued >= 100*time.Millisecond {
		meta = append(meta, fmt.Sprintf("排队 %.1fs", queued.Seconds()))
	}
	if sr.ok {
		if sr.connectMs > 0 {
			meta = append(meta, fmt.Sprintf("建连 %.0fms", sr.connectMs))
		}
		if sr.steady {
			meta = append(meta, fmt.Sprintf("稳态 %.2fs", sr.transferMs/1000))
		} else if sr.transferMs > 0 {
			meta = append(meta, fmt.Sprintf("传输 %.2fs", sr.transferMs/1000))
		}
	}
	if len(meta) > 0 {
		detail += " (" + strings.Join(meta, ", ") + ")"
	}
	return detail
}

// measureDownloadSpeed 下载定量数据流并按底层网卡实际字节读取速率计算 MB/s（支持单流/多流及备用 CDN 自动回退）
func (r *Runner) measureDownloadSpeed(ctx context.Context, pClient *proxyclient.Client) float64 {
	return r.measureDownloadSpeedDetailed(ctx, pClient).mbps
}

func (r *Runner) measureDownloadSpeedDetailed(ctx context.Context, pClient *proxyclient.Client) speedMeasureResult {
	maxBytes := int64(r.cfg.SpeedTest.DownloadMB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = 20 * 1024 * 1024
	}
	timeout := time.Duration(r.cfg.SpeedTest.TimeoutSec) * time.Second
	streams := max(r.cfg.SpeedTest.Streams, 1)

	speedCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		speedCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	if pClient != nil {
		restoreThrottle := pClient.BindThrottleContext(speedCtx)
		defer restoreThrottle()
	}
	headerTimeout := speedHeaderTimeout(timeout)

	urls := speedTestURLOrder(r.cfg.SpeedTest, func(n int, swap func(i, j int)) {
		// Fisher–Yates；math/rand/v2 没有 Shuffle，用 IntN 实现
		for i := n - 1; i > 0; i-- {
			j := rand.IntN(i + 1)
			swap(i, j)
		}
	})

	streams, perStreamBytes := downloadStreamBudget(maxBytes, streams)
	deadline, hasDeadline := speedCtx.Deadline()
	for i, dlURL := range urls {
		if speedCtx.Err() != nil {
			return speedMeasureResult{}
		}
		attemptTimeout := timeout
		attemptHeaderTimeout := headerTimeout
		if hasDeadline {
			remaining := time.Until(deadline)
			if remaining <= 200*time.Millisecond {
				return speedMeasureResult{}
			}
			attemptTimeout = remaining
			if i < len(urls)-1 {
				// 为后续备用源保留兜底预算，防止主源 200 后慢速卡死耗光整个测速超时。
				reserve := min(max(timeout/3, headerTimeout), remaining/2)
				attemptTimeout = remaining - reserve
			}
			if attemptHeaderTimeout > attemptTimeout {
				attemptHeaderTimeout = attemptTimeout
			}
		}
		adjusted := adjustCloudflareBytesParam(dlURL, perStreamBytes)
		res := r.tryDownloadStreamsDetailed(speedCtx, pClient, adjusted, perStreamBytes, streams, attemptTimeout, attemptHeaderTimeout)
		if res.ok {
			res.mbps = math.Round(res.mbps*100) / 100
			return res
		}
	}
	return speedMeasureResult{}
}

// speedTestURLOrder 构造测速源尝试顺序：默认 [主测速源] + fallback_urls（去重）。
// random 为 true 时把整个池子随机打乱（每个节点独立打乱一次），让整批节点
// 均摊到不同测速 CDN 上，避免压同一边缘节点导致测速结果一起偏低；
// 主源为空时池子只剩 fallback_urls，同样可用。
func speedTestURLOrder(cfg config.SpeedTestConfig, shuffle func(n int, swap func(i, j int))) []string {
	urls := make([]string, 0, 1+len(cfg.FallbackURLs))
	if u := strings.TrimSpace(cfg.DownloadURL); u != "" {
		urls = append(urls, u)
	}
	for _, u := range cfg.FallbackURLs {
		u = strings.TrimSpace(u)
		if u != "" && !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	if cfg.RandomSpeedURL && len(urls) > 1 && shuffle != nil {
		shuffle(len(urls), func(i, j int) { urls[i], urls[j] = urls[j], urls[i] })
	}
	return urls
}

// downloadStreamBudget 限制单次测速尝试读取的响应体字节数（不含协议开销，见 download_mb 说明）。
func downloadStreamBudget(maxBytes int64, streams int) (int, int64) {
	streams = max(streams, 1)
	if int64(streams) > maxBytes {
		streams = int(maxBytes)
	}
	return streams, maxBytes / int64(streams)
}

// looksLikeHTMLResponse 只拒绝可识别的 HTML 文档，而不是所有文本：部分合法测速文件本身就是纯文本。
func looksLikeHTMLResponse(prefix []byte) bool {
	s := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(string(prefix), "\ufeff")))
	return strings.HasPrefix(s, "<!doctype html") || strings.HasPrefix(s, "<html") || strings.HasPrefix(s, "<head") || strings.HasPrefix(s, "<body")
}

func adjustCloudflareBytesParam(rawURL string, maxBytes int64) string {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Hostname(), "speed.cloudflare.com") || u.Path != "/__down" {
		return rawURL
	}
	query := u.Query()
	if !query.Has("bytes") {
		return rawURL
	}
	query.Set("bytes", fmt.Sprint(maxBytes))
	u.RawQuery = query.Encode()
	return u.String()
}

func (r *Runner) tryDownloadStreamsDetailed(
	parentCtx context.Context,
	pClient *proxyclient.Client,
	dlURL string,
	perStreamBytes int64,
	streams int,
	timeout time.Duration,
	headerTimeout time.Duration,
) speedMeasureResult {
	dlCtx := parentCtx
	if timeout > 0 {
		var cancel context.CancelFunc
		dlCtx, cancel = context.WithTimeout(parentCtx, timeout)
		defer cancel()
	}

	start := time.Now()

	var (
		copiedTotal atomic.Int64
		okCount     atomic.Int32
		wg          sync.WaitGroup

		timingMu        sync.Mutex
		bodyStarted     bool
		bodyStart       time.Time
		wireAtBodyStart uint64
		warmDone        atomic.Bool
		warmStart       time.Time
		wireAtWarm      uint64
		copiedAtWarm    int64
		lastAcceptedEnd time.Time
	)

	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reqCtx, cancelReq := context.WithCancel(dlCtx)
			defer cancelReq()

			var gotBody atomic.Bool
			var headerTimer *time.Timer
			if headerTimeout > 0 {
				headerTimer = time.AfterFunc(headerTimeout, func() {
					if !gotBody.Load() {
						cancelReq()
					}
				})
				defer headerTimer.Stop()
			}

			cli := &http.Client{Transport: pClient.Transport}
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, dlURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/133.0.0.0")
			req.Header.Set("Accept-Encoding", "identity")

			resp, err := cli.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return
			}
			reader := bufio.NewReader(resp.Body)
			prefix, _ := reader.Peek(512)
			if looksLikeHTMLResponse(prefix) {
				return
			}

			gotBody.Store(true)
			if headerTimer != nil {
				headerTimer.Stop()
			}

			// 排除 TCP/代理/TLS 握手、HTTP 响应头与 HTML 嗅探耗时，从首个有效正文块开始计时。
			timingMu.Lock()
			if !bodyStarted {
				bodyStarted = true
				bodyStart = time.Now()
				wireAtBodyStart = pClient.BytesRead.Load()
			}
			timingMu.Unlock()
			okCount.Add(1)

			limited := io.LimitReader(reader, perStreamBytes)
			buf := make([]byte, 64*1024)
			emptyReads := 0
			for {
				nr, readErr := limited.Read(buf)
				if nr > 0 {
					emptyReads = 0
					curCopied := copiedTotal.Add(int64(nr))
					if !warmDone.Load() && curCopied >= speedWarmupMinBytes {
						timingMu.Lock()
						if !warmDone.Load() && bodyStarted && time.Since(bodyStart) >= speedWarmupMinTime {
							warmStart = time.Now()
							wireAtWarm = pClient.BytesRead.Load()
							copiedAtWarm = curCopied
							warmDone.Store(true)
						}
						timingMu.Unlock()
					}
				} else if readErr == nil {
					emptyReads++
					if emptyReads >= 100 {
						break
					}
				}
				if readErr != nil {
					break
				}
			}

			finishedAt := time.Now()
			timingMu.Lock()
			if finishedAt.After(lastAcceptedEnd) {
				lastAcceptedEnd = finishedAt
			}
			timingMu.Unlock()
		}()
	}

	wg.Wait()
	afterBytes := pClient.BytesRead.Load()

	// 以实际响应体字节判断有效下载，不能让 TLS / HTTP 头部构成假成功。
	const minUsefulBytes = 32 * 1024
	totalCopied := copiedTotal.Load()
	if okCount.Load() == 0 || !bodyStarted || totalCopied < minUsefulBytes {
		return speedMeasureResult{}
	}

	end := lastAcceptedEnd
	if end.IsZero() {
		end = time.Now()
	}

	var (
		elapsed    time.Duration
		totalBytes uint64
		steady     bool
	)
	if warmDone.Load() && end.Sub(warmStart) >= speedSteadyMinTime && (totalCopied-copiedAtWarm) >= speedSteadyMinBytes {
		elapsed = end.Sub(warmStart)
		steady = true
		if afterBytes > wireAtWarm {
			totalBytes = afterBytes - wireAtWarm
		} else {
			totalBytes = uint64(totalCopied - copiedAtWarm)
		}
	} else {
		elapsed = end.Sub(bodyStart)
		if afterBytes > wireAtBodyStart {
			totalBytes = afterBytes - wireAtBodyStart
		} else {
			totalBytes = uint64(totalCopied)
		}
	}

	if elapsed <= 0 || totalBytes == 0 {
		return speedMeasureResult{}
	}

	mbPerSec := float64(totalBytes) / elapsed.Seconds() / (1024.0 * 1024.0)
	return speedMeasureResult{
		mbps:       mbPerSec,
		ok:         true,
		connectMs:  roundMs(bodyStart.Sub(start)),
		transferMs: roundMs(elapsed),
		steady:     steady,
	}
}
