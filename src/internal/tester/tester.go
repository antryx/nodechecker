// Package tester 负责单节点检测：代理拨号、TTFB 探测、落地识别、
// IP 情报检测、带宽测速、失败自动重测与单节点总预算，产出与输入严格 1:1 的 NodeReport。
package tester

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/preflight"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
	"github.com/goccy/go-json"
)

// 错误分类的文案常量：既是面向用户的展示文本，也参与控制流（是否重测、是否跳过备用探测）。
// 生产与比较共用同一个常量，避免「改文案 → 判定静默失效」。
const (
	msgProxyAuth    = "认证失败（密码 / UUID 错误）"
	msgIPv6Disabled = "IPv6 入口但 network.enable_ipv6=false，无法测试"
)

// probeUserAgent 是探测与下载请求的 UA，Chrome 版本与全仓指纹统一（config.ChromeVersion）。
const probeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/" + config.ChromeVersion

// FailureReason 是失败原因的稳定分类，由本包在归类错误的那一刻一次性确定；
// 展示方（main 的「失败分布」）只做「枚举 → 标签」的映射，不再对中文文案做子串匹配。
// 之前 main.deadReasonBucket 靠 strings.Contains("超时") 之类的顺序判断，文案重叠时谁先谁赢
// （QUIC 的文案里带「超时」，于是 QUIC 分支永远不可达），改一个字的文案就会让分类静默漂移。
type FailureReason uint8

const (
	ReasonNone FailureReason = iota // 未归类：成功、预算截断、已取消、内部异常、HTTP 非 2xx 等
	ReasonTimeout
	ReasonRefused
	ReasonReset
	ReasonDNS
	ReasonTLS
	ReasonQUIC
	ReasonClosed
	ReasonAuth
	ReasonIPv6Disabled
	ReasonOther // 已确定是请求失败，但不属于上面任何一类（文案带原始错误）
)

// retryBackoffStep 是失败重测的线性退避步长（第 N 次重测等待 N×step）。
const retryBackoffStep = 700 * time.Millisecond

// retryReuseDetail 只列出本次实际已有结果的阶段，避免在前置阶段失败时
// 仍然声称复用了延迟、落地或情报结论。
func retryReuseDetail(rep NodeReport) string {
	var reused []string
	if rep.TTFBMs > 0 {
		reused = append(reused, "延迟")
	}
	if rep.LandingIP != "" && rep.LandingIP != "-" {
		reused = append(reused, "落地")
	}
	if len(rep.Unlocks) > 0 {
		reused = append(reused, "情报")
	}
	if len(reused) == 0 {
		return "仅重测带宽；前置阶段未获得可复用结果"
	}
	return "仅重测带宽；复用已获得的" + strings.Join(reused, "、") + "结果"
}

// NodeReport 单个节点的完整测速与 IP 情报报告（严格对应输入的第 Index 个节点）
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
	Unlocks       map[string]unlock.Result

	// 冷启动探测的分段耗时（仅 -debug 诊断链路展示，不进 CSV / 控制台）
	ColdTiming ProbeTiming

	// rawErr 是 classifyRequestError 翻译前的原始错误，仅详细诊断时采集并写进诊断链路。
	// 中文译文面向普通用户；排查时要靠原始错误区分「译文相同但真因不同」的失败
	// （例如 IPv6 不可用 / DNS 无记录 / TLS 握手被重置，译文可能都写成「连接失败」）。
	rawErr string

	// fallbackNote 记录冷启动失败后「备用探测地址」的结果（仅 -debug 诊断展示）。
	// 备用探测存在的意义是排除「单站点被出口屏蔽」，但它对真死节点是纯等待；
	// 记下来才能用数据判断这条路径救回了多少节点、又空耗了多少秒。
	fallbackNote string

	// 失败自动重测
	Attempts    int    // 实际尝试次数（含首次）
	Retried     bool   // 是否发生过自动重测
	RetryReason string // 触发重测的原因

	FailureKind string // 失败分类：""（成功）/ network（网络不可达）/ parse（配置无法解析）/ cancelled（手动取消）/ budget（总预算在延迟探测期间耗尽）
	// FailureReason 把 FailureKind == "network" 进一步细分（认证 / 超时 / DNS / TLS / …），
	// 供「失败分布」直接按枚举归类；为 ReasonNone 时由展示方兜底成「其他」。
	FailureReason FailureReason

	// 单节点总预算（network.node_timeout_sec）耗尽时的截断标记：后续阶段被跳过，已得结果保留，不影响 Alive 结论
	Truncated      bool   // 是否因总预算耗尽而截断
	TruncatedStage string // 被截断的阶段短名：延迟采样 / 落地识别 / IP 情报检测 / 带宽测速
	SpeedFailed    bool   // 节点存活且未因预算截断，但下载测速未能测得有效带宽（0 MB/s）
}

// ProgressFunc 节点完成进度回调
type ProgressFunc func(done, total int, report NodeReport)

// Runner 批量节点检测调度器
type Runner struct {
	cfg            *config.Config
	heavySem       chan struct{}
	speedSem       chan struct{}
	speedPipeSem   chan struct{} // 限制同时进入重阶段+测速排队的存活节点数；worker 全被存活节点占满时仍可能等待，不承诺保留专用死节点槽位
	preflightHints preflight.Hints
	sink           *debuglog.Sink
	debug          bool
	reused         atomic.Int64 // 因「配置完全相同」而复用检测结果的行数（1:1 输出，但不是逐行拨号）
}

// ReusedRowCount 返回本次运行里复用了别人检测结果的行数（0 表示每行都独立拨号）。
func (r *Runner) ReusedRowCount() int {
	return int(r.reused.Load())
}

// SetDiagnostics 注入崩溃日志写入器与详细诊断开关（-debug）。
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

	baseConcurrent := max(cfg.Network.Concurrent, 1)
	speedConcurrent := max(cfg.Network.SpeedConcurrent, 1)
	var speedPipeSem chan struct{}
	if pipeCap := computeSpeedPipeCap(cfg); pipeCap > 0 {
		speedPipeSem = make(chan struct{}, pipeCap)
	}

	return &Runner{
		cfg:          cfg,
		heavySem:     make(chan struct{}, baseConcurrent),
		speedSem:     make(chan struct{}, speedConcurrent),
		speedPipeSem: speedPipeSem,
	}
}

// computeSpeedPipeCap 计算存活节点从重阶段到测速排队的总并发上限；
// 当 probeWorkers 大于重阶段+测速排队容量时返回上限，以降低测速拥塞占满全部 worker 的概率。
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
	r.reused.Store(0)
	total := len(entries)
	reports := make([]NodeReport, total)
	if total == 0 {
		return reports
	}

	// 同一次运行里配置完全相同（除节点名）的节点指向同一个代理端点：检测一次、结果复制，输出仍严格 1:1。
	// 真实订阅里「同一入口换个名字重复出现」很常见（合并多份订阅时尤其明显），逐行重测纯属浪费带宽与时间。
	// 注意：这里只复用「同时存在」的行，不去重、不删行；ParseError 行与无法序列化的配置一律各自检测。
	groups := groupIdenticalEntries(entries)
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
		noRun := skipped || (rep.FailureKind == "cancelled" && rep.Attempts == 0)
		primaryIndex := entries[groups[gid][0]].Index
		if extra := len(groups[gid]) - 1; extra > 0 && !noRun {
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
			if noRun && r.sink != nil && r.sink.Enabled() && r.debug {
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
				rep := r.testSingleNodeSafely(ctx, entries[groups[gid][0]])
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

// cloneUnlockResults 浅拷贝情报结果表，避免多行共享同一个 map（下游可能写入或读取后缓存）。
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
func (r *Runner) testSingleNodeSafely(ctx context.Context, entry parser.NodeEntry) (rep NodeReport) {
	defer func() {
		if recovered := recover(); recovered != nil {
			r.sink.WriteNodePanic(entry.Index, entry.Name, recovered)
			rep = deadReportKind(entry, "检测时发生内部异常，请查看诊断日志", "internal")
		}
	}()
	return r.testSingleNode(ctx, entry)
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
// 各阶段本就有独立超时，但慢节点把「延迟采样 + 落地识别 + 情报源重试 + 测速回退」叠加起来，
// 仍可能占住一个并发位数分钟，进度条长时间停在 n-1/n。预算只在各阶段真正执行时计时：
// 等待测速信号量 speedSem 的排队时间不计入，否则排队靠后的节点会因别人的慢被误截断。
// 预算耗尽后当前阶段的 ctx 立即取消、后续阶段整体跳过；已拿到的结果保留，节点不会因此被判死。
type nodeBudget struct {
	remaining time.Duration
	disabled  bool
}

// nodeBudgetCutNote 情报项被预算截断时写入 Result.Note 的说明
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

// markRetryBudgetTruncated 统一处理重测退避结束时的预算耗尽。
// 此时不能把尚未完成的带宽测速留成 SpeedFailed，也不能静默 break。
func markRetryBudgetTruncated(rep *NodeReport, b *nodeBudget, stage string, tr *debuglog.NodeTrace, started time.Time) bool {
	if !b.exhausted() {
		return false
	}
	rep.SpeedFailed = false
	if !rep.Alive {
		rep.FailureKind = "budget"
		rep.ErrorMsg = "单节点总预算耗尽，" + stage + "未完成"
	}
	b.markTruncated(rep, stage, tr, started)
	return true
}

// cutUnlockResults 预算在情报阶段耗尽时，把因 ctx 取消而失败/跳过的平台统一标成「未检测」，
// 避免诊断链路把它们显示成「网络错误」（那是单个数据源的超时或节点不通的语义，不是预算）。
// 已经拿到原始值的平台保持原样。
func cutUnlockResults(unlocks map[string]unlock.Result) {
	for id, res := range unlocks {
		// 已得出结论的检测项不会因为后续预算耗尽而被改写。
		if !isWeakUnlockResult(res) {
			continue
		}
		// 本函数只在节点总预算耗尽后调用。此时 Reason=timeout 不再代表
		// “单平台自己的超时”，而可能是父级预算 cancel 的结果，必须统一为未检测。
		cancelled := res.Status == unlock.StatusSkipped || res.Reason == "timeout" ||
			errors.Is(res.Err, context.DeadlineExceeded) || errors.Is(res.Err, context.Canceled)
		if !cancelled {
			continue
		}
		res.Status = unlock.StatusSkipped
		res.Note = nodeBudgetCutNote
		unlocks[id] = res
	}
}

func hasConclusiveUnlock(unlocks map[string]unlock.Result) bool {
	for _, res := range unlocks {
		if !isWeakUnlockResult(res) {
			return true
		}
	}
	return false
}

func (r *Runner) nodeBudgetDuration() time.Duration {
	if r.cfg == nil || r.cfg.Network.NodeTimeoutSec <= 0 {
		return 0
	}
	if r.cfg.Network.NodeTimeoutSec > config.MaxNodeTimeoutSec {
		return time.Duration(config.MaxNodeTimeoutSec) * time.Second
	}
	return time.Duration(r.cfg.Network.NodeTimeoutSec) * time.Second
}
